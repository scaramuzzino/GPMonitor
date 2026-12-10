"""Trasferimenti di file grandi: provider intercambiabili (MinIO/S3, Dropbox, TransferNow), storico e
controllo dei download. Solo stdlib. I link pubblici passano sempre dal portale (portal.py): il link vero
del provider non esce mai, e ogni download viene registrato e contato da noi."""
import base64
import re
import socket
import struct
import zipfile
import datetime
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

CHUNK = 16 * 1024 * 1024          # pezzo di upload browser -> monitor
STATUSES = ("caricamento", "in_coda", "compressione", "in_invio", "attivo", "errore", "revocato", "scaduto", "eliminato")
PURGE_AFTER_DAYS = int(os.environ.get("MON_TX_PURGE_DAYS", "7"))   # file remoto cancellato N giorni dopo la scadenza

SCHEMA = (
    """CREATE TABLE IF NOT EXISTS transfers (
        id TEXT PRIMARY KEY, token TEXT UNIQUE NOT NULL, created INTEGER NOT NULL, created_by TEXT,
        provider TEXT NOT NULL, name TEXT NOT NULL, size INTEGER NOT NULL, sha256 TEXT, ctype TEXT,
        status TEXT NOT NULL, received INTEGER DEFAULT 0, sent INTEGER DEFAULT 0,
        upload_started INTEGER, upload_ms INTEGER, provider_started INTEGER, provider_ms INTEGER,
        remote_id TEXT, remote_meta TEXT, expires INTEGER NOT NULL, pw_hash TEXT, max_downloads INTEGER,
        downloads INTEGER DEFAULT 0, bytes_served INTEGER DEFAULT 0, provider_downloads INTEGER,
        recipients TEXT, message TEXT, source TEXT, error TEXT, revoked_by TEXT, revoked_ts INTEGER,
        purged_ts INTEGER, last_poll INTEGER, notified_dl INTEGER DEFAULT 0)""",
    "CREATE INDEX IF NOT EXISTS idx_transfers_created ON transfers(created)",
    """CREATE TABLE IF NOT EXISTS transfer_downloads (
        id INTEGER PRIMARY KEY AUTOINCREMENT, transfer_id TEXT NOT NULL, ts INTEGER NOT NULL,
        ip TEXT, ua TEXT, status TEXT NOT NULL, bytes INTEGER DEFAULT 0, complete INTEGER DEFAULT 0,
        duration_ms INTEGER, range_start INTEGER DEFAULT 0)""",
    "CREATE INDEX IF NOT EXISTS idx_txdl_tid ON transfer_downloads(transfer_id, ts)",
    """CREATE TABLE IF NOT EXISTS transfer_recipients (
        id INTEGER PRIMARY KEY AUTOINCREMENT, transfer_id TEXT NOT NULL, email TEXT NOT NULL,
        token TEXT UNIQUE NOT NULL, check_status TEXT, sent_ts INTEGER, send_error TEXT, opened_ts INTEGER,
        first_dl_ts INTEGER, last_dl_ts INTEGER, downloads INTEGER DEFAULT 0, last_ip TEXT)""",
    "CREATE INDEX IF NOT EXISTS idx_txrc_tid ON transfer_recipients(transfer_id)",
    # utenti del portale (solo su invito, separati dagli utenti GPMonitor)
    """CREATE TABLE IF NOT EXISTS dl_users (
        id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE NOT NULL, name TEXT, pw_hash TEXT,
        totp_secret TEXT, totp_last INTEGER, status TEXT NOT NULL, quota_bytes INTEGER NOT NULL,
        created INTEGER NOT NULL, invited_by TEXT, invite_hash TEXT, invite_expires INTEGER,
        activated INTEGER, last_login INTEGER, last_ip TEXT, fails INTEGER DEFAULT 0, locked_until INTEGER)""",
    """CREATE TABLE IF NOT EXISTS dl_sessions (
        sid_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, created INTEGER NOT NULL, last INTEGER NOT NULL,
        ip TEXT, ua TEXT)""",
    """CREATE TABLE IF NOT EXISTS dl_keys (
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, label TEXT, alg TEXT NOT NULL,
        pub TEXT NOT NULL, fp TEXT UNIQUE NOT NULL, created INTEGER NOT NULL, revoked_ts INTEGER,
        verified_ts INTEGER, verified_by TEXT)""",
    """CREATE TABLE IF NOT EXISTS dl_audit (
        id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, user_id INTEGER, actor TEXT, action TEXT NOT NULL,
        ip TEXT, ok INTEGER, detail TEXT)""",
)
MIGRATE = (
    ("transfers", "files", "TEXT"), ("transfers", "orig_size", "INTEGER"), ("transfers", "zip_ms", "INTEGER"),
    ("transfers", "retention_days", "INTEGER DEFAULT 7"), ("transfer_downloads", "recipient_id", "INTEGER"),
    ("transfers", "owner_dl", "INTEGER"), ("transfers", "e2e", "TEXT"),
)
DL_QUOTA_DEFAULT_GB = int(os.environ.get("MON_DL_QUOTA_GB", "50"))
DL_INVITE_DAYS = 7
DL_SESSION_IDLE = 2 * 3600
DL_SESSION_MAX = 12 * 3600
E2E_CT_CHUNK = 4 * 1024 * 1024
FP_RE = re.compile(r"^[0-9a-f]{64}$")


def dl_quota_used(c, uid):
    """Spazio occupato da un utente del portale: invii non ancora cancellati dal provider."""
    r = c.execute("SELECT COALESCE(SUM(size),0) FROM transfers WHERE owner_dl=? AND purged_ts IS NULL "
                  "AND status NOT IN ('eliminato')", (uid,)).fetchone()
    return int(r[0] or 0)


def e2e_ct_size(size):
    pt = E2E_CT_CHUNK - 16
    return size + 16 * max(1, -(-size // pt))


def e2e_header_ok(h, size):
    """Validazione strutturale dell'header GPE1 (la crittografia avviene solo nei browser)."""
    try:
        if not isinstance(h, dict) or h.get("v") != 1 or h.get("cs") != E2E_CT_CHUNK or int(h.get("size")) <= 0:
            return False
        if int(size) != e2e_ct_size(int(h["size"])):
            return False
        keys = h.get("keys")
        if not isinstance(keys, list) or not 1 <= len(keys) <= 64:
            return False
        for k in keys:
            if not FP_RE.match(str(k.get("fp") or "")):
                return False
            for f in ("epk", "salt", "iv", "wk"):
                base64.b64decode(str(k.get(f) or ""), validate=True)
        base64.b64decode(str(h.get("prefix") or ""), validate=True)
        return len(json.dumps(h)) <= 64 * 1024
    except Exception:
        return False


def spki_fp(pub_b64):
    """Impronta SHA-256 della chiave pubblica (SPKI DER, base64), come nel browser."""
    der = base64.b64decode(pub_b64, validate=True)
    # P-256 SPKI non compresso = 91 byte con prefisso fisso
    if len(der) != 91 or not der.startswith(bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")):
        raise ValueError("chiave pubblica non P-256")
    return hashlib.sha256(der).hexdigest()
RETENTION_CHOICES = (0, 1, 3, 7, 14, 30, 60, 90)


def init_schema(c):
    for q in SCHEMA:
        c.execute(q)
    for table, col, typ in MIGRATE:
        if col not in [r[1] for r in c.execute("PRAGMA table_info(%s)" % table)]:
            c.execute("ALTER TABLE %s ADD COLUMN %s %s" % (table, col, typ))


def purge_at(t):
    """Quando il file viene tolto dal provider: scadenza (o revoca) + giorni di permanenza scelti."""
    base = t.get("revoked_ts") if t.get("status") == "revocato" and t.get("revoked_ts") else t.get("expires") or 0
    rd = t.get("retention_days")
    return int(base + (PURGE_AFTER_DAYS if rd is None else rd) * 86400)


# ---------------------------------------------------------------- destinatari: sintassi + dominio (MX)

EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                      r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+)$")
_mx_cache = {}


def _resolver():
    try:
        for line in open("/etc/resolv.conf"):
            p = line.split()
            if len(p) >= 2 and p[0] == "nameserver":
                return p[1]
    except OSError:
        pass
    return "1.1.1.1"


def dns_count(domain, qtype, server=None, timeout=3.0):
    """Numero di risposte DNS (MX=15, A=1) per il dominio; -1 se NXDOMAIN, None se il DNS non risponde."""
    qid = secrets.randbits(16)
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(x)]) + x.encode("idna") for x in domain.rstrip(".").split(".")) + b"\0"
    q += struct.pack(">HH", qtype, 1)
    srv = server or _resolver()
    fam = socket.AF_INET6 if ":" in srv else socket.AF_INET
    with socket.socket(fam, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        try:
            s.sendto(q, (srv, 53))
            r = s.recv(4096)
        except OSError:
            return None
    if len(r) < 12 or struct.unpack(">H", r[:2])[0] != qid:
        return None
    flags, an = struct.unpack(">H", r[2:4])[0], struct.unpack(">H", r[6:8])[0]
    if flags & 0xF == 3:
        return -1
    return an if flags & 0xF == 0 else None


def check_email(addr):
    """-> (stato, nota). stato: ok | dominio_senza_mail | dominio_inesistente | non_valido | non_verificato."""
    a = (addr or "").strip()
    m = EMAIL_RE.match(a)
    if not m or ".." in a:
        return "non_valido", "indirizzo non valido"
    dom = m.group(1).lower()
    hit = _mx_cache.get(dom)
    if hit and hit[0] > time.time():
        return hit[1]
    mx = dns_count(dom, 15)
    if mx is None:
        res = ("non_verificato", "DNS non raggiungibile: dominio non verificato")
    elif mx == -1:
        res = ("dominio_inesistente", "il dominio %s non esiste" % dom)
    elif mx > 0:
        res = ("ok", "dominio con server di posta")
    else:
        a_rec = dns_count(dom, 1)
        res = ("ok", "nessun MX, consegna sul record A") if a_rec and a_rec > 0 else \
            ("dominio_senza_mail", "il dominio %s non riceve posta" % dom)
    _mx_cache[dom] = (time.time() + 3600, res)
    return res


def split_recipients(txt):
    out = []
    for e in re.split(r"[,;\s]+", txt or ""):
        e = e.strip().strip("<>").lower()
        if e and e not in out:
            out.append(e)
    return out[:50]


# ---------------------------------------------------------------- ZIP di piu' file (ZIP64, anche oltre 4 GB)

STORE_EXT = {"zip", "gz", "tgz", "bz2", "xz", "7z", "rar", "zst", "jpg", "jpeg", "png", "gif", "webp", "heic",
             "mp4", "mov", "mkv", "avi", "m4v", "webm", "mp3", "m4a", "aac", "flac", "ogg", "pdf", "docx",
             "xlsx", "pptx", "dmg", "iso"}


def safe_member(name):
    parts = [p for p in str(name or "").replace("\\", "/").split("/") if p not in ("", ".", "..")]
    return "/".join(p[:200] for p in parts)[:900] or "file"


def build_zip(src, files, dst, progress=None):
    """src: i file concatenati nell'ordine di 'files' ([{name,size}]). Scrive dst e ne ritorna la dimensione."""
    used, done = set(), 0
    with open(src, "rb") as fin, zipfile.ZipFile(dst, "w", allowZip64=True) as z:
        for f in files:
            name, n = safe_member(f["name"]), int(f["size"])
            base, k = name, 1
            while name in used:
                stem, dot, ext = base.rpartition(".")
                name = "%s (%d).%s" % (stem, k, ext) if dot and stem else "%s (%d)" % (base, k)
                k += 1
            used.add(name)
            zi = zipfile.ZipInfo(name, time.localtime()[:6])
            store = name.rsplit(".", 1)[-1].lower() in STORE_EXT
            zi.compress_type = zipfile.ZIP_STORED if store else zipfile.ZIP_DEFLATED
            if not store:
                zi._compresslevel = 1
            with z.open(zi, "w", force_zip64=n > 2 ** 31) as w:
                left = n
                while left > 0:
                    b = fin.read(min(4 * 1024 * 1024, left))
                    if not b:
                        raise ProviderError("file di appoggio troncato")
                    w.write(b)
                    left -= len(b)
                    done += len(b)
                    if progress:
                        progress(done)
    return os.path.getsize(dst)


# ---------------------------------------------------------------- password, token, ticket

def hash_pw(pw, salt=None, it=200000):
    salt = salt or secrets.token_hex(16)
    d = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), it).hex()
    return "pbkdf2$%d$%s$%s" % (it, salt, d)


def check_pw(pw, stored):
    try:
        _, it, salt, d = stored.split("$")
        return hmac.compare_digest(hash_pw(pw or "", salt, int(it)).split("$")[3], d)
    except Exception:
        return False


def new_ids():
    return secrets.token_hex(6), secrets.token_urlsafe(24)


def ticket(key, token, dl_id, exp):
    msg = ("%s|%s|%d" % (token, dl_id, exp)).encode()
    return "%s.%d.%s" % (dl_id, exp, hmac.new(key, msg, hashlib.sha256).hexdigest()[:40])


def check_ticket(key, token, t, now=None):
    try:
        dl_id, exp, sig = t.split(".")
        exp = int(exp)
        good = ticket(key, token, dl_id, exp).split(".")[2]
        if hmac.compare_digest(good, sig) and exp >= (now or time.time()):
            return int(dl_id)
    except Exception:
        pass
    return None


def access_denied(t, now=None):
    """Motivo per cui il link non e' scaricabile, o None se e' scaricabile."""
    now = now or time.time()
    if t["status"] == "revocato":
        return "link revocato"
    if t["status"] in ("eliminato", "scaduto") or t["expires"] < now:
        return "link scaduto"
    if t["status"] != "attivo":
        return "file non ancora disponibile"
    if t["max_downloads"] and (t["downloads"] or 0) >= t["max_downloads"]:
        return "numero massimo di download raggiunto"
    return None


def public_view(t):
    keys = ("id", "created", "created_by", "provider", "name", "size", "status", "received", "sent", "upload_ms",
            "provider_ms", "expires", "max_downloads", "downloads", "bytes_served", "provider_downloads",
            "recipients", "message", "source", "error", "revoked_by", "revoked_ts", "purged_ts", "token", "sha256",
            "orig_size", "zip_ms", "retention_days")
    d = {k: t.get(k) for k in keys}
    d["has_password"] = bool(t.get("pw_hash"))
    d["e2e"] = bool(t.get("e2e"))
    d["owner_dl"] = t.get("owner_dl")
    try:
        d["files"] = json.loads(t.get("files") or "null")
    except ValueError:
        d["files"] = None
    d["purge_at"] = purge_at(t) if t.get("expires") else None
    return d


# ---------------------------------------------------------------- HTTP helper

def _http(method, url, headers=None, data=None, timeout=120):
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers or {})


class ProviderError(Exception):
    pass


def _chk(code, body, what):
    if code >= 300:
        raise ProviderError("%s: HTTP %s %s" % (what, code, (body or b"")[:300].decode("utf-8", "replace")))


def _slices(path, start, size, chunk=1024 * 1024):
    with open(path, "rb") as f:
        f.seek(start)
        left = size
        while left > 0:
            b = f.read(min(chunk, left))
            if not b:
                break
            left -= len(b)
            yield b


def _read(path, start, size):
    with open(path, "rb") as f:
        f.seek(start)
        return f.read(size)


# ---------------------------------------------------------------- provider base

class Provider:
    id = ""
    label = ""
    caps = {}

    def configured(self):
        return False

    def upload(self, path, key, name, size, progress, opts):
        raise NotImplementedError

    def open(self, t, start=0):
        """Ritorna (response, total_size) con lo stream dei byte a partire da `start`."""
        raise NotImplementedError

    def delete(self, t):
        raise NotImplementedError

    def poll(self, t):
        return {}

    def info(self):
        return {"id": self.id, "label": self.label, "configured": self.configured(), "caps": self.caps}


def _open_url(url, start, headers=None):
    h = dict(headers or {})
    if start:
        h["Range"] = "bytes=%d-" % start
    r = urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=60)
    if start and r.status != 206:
        r.close()
        raise ProviderError("il provider non supporta la ripresa del download")
    return r


# ---------------------------------------------------------------- MinIO / S3 (SigV4)

class S3(Provider):
    id = "minio"
    label = "MinIO (gpminio)"
    caps = {"max_size_gb": None, "native_expiry": False, "native_password": False, "native_max_downloads": False,
            "native_tracking": False, "data_in_fleet": True, "resume_download": True}
    PART = 64 * 1024 * 1024

    def __init__(self, env=os.environ):
        self.endpoint = (env.get("MON_TX_MINIO_ENDPOINT") or "").rstrip("/")
        self.bucket = env.get("MON_TX_MINIO_BUCKET") or "gpmon-transfers"
        self.ak = env.get("MON_TX_MINIO_ACCESS_KEY") or ""
        self.sk = env.get("MON_TX_MINIO_SECRET_KEY") or ""
        self.region = env.get("MON_TX_MINIO_REGION") or "us-east-1"

    def configured(self):
        return bool(self.endpoint and self.ak and self.sk)

    def _sign(self, method, key, query=None, headers=None, now=None):
        u = urllib.parse.urlparse(self.endpoint)
        now = now or datetime.datetime.utcnow()
        amz, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
        path = "/%s/%s" % (self.bucket, urllib.parse.quote(key, safe="/-_.~"))
        q = sorted((query or {}).items())
        cq = "&".join("%s=%s" % (urllib.parse.quote(k, safe="-_.~"), urllib.parse.quote(str(v), safe="-_.~"))
                      for k, v in q)
        h = {"host": u.netloc, "x-amz-date": amz, "x-amz-content-sha256": "UNSIGNED-PAYLOAD"}
        h.update({k.lower(): v for k, v in (headers or {}).items()})
        sh = sorted(h)
        creq = "\n".join([method, path, cq, "".join("%s:%s\n" % (k, str(h[k]).strip()) for k in sh),
                          ";".join(sh), "UNSIGNED-PAYLOAD"])
        scope = "%s/%s/s3/aws4_request" % (day, self.region)
        sts = "\n".join(["AWS4-HMAC-SHA256", amz, scope, hashlib.sha256(creq.encode()).hexdigest()])
        k = ("AWS4" + self.sk).encode()
        for part in (day, self.region, "s3", "aws4_request"):
            k = hmac.new(k, part.encode(), hashlib.sha256).digest()
        sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
        h["Authorization"] = "AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s" % (
            self.ak, scope, ";".join(sh), sig)
        del h["host"]
        return self.endpoint + path + ("?" + cq if cq else ""), h

    def _req(self, method, key, query=None, data=None, headers=None, timeout=600):
        url, h = self._sign(method, key, query, headers)
        return _http(method, url, h, data, timeout)

    def upload(self, path, key, name, size, progress, opts):
        if size <= self.PART:
            code, body, _ = self._req("PUT", key, data=_read(path, 0, size),
                                      headers={"Content-Type": "application/octet-stream"})
            _chk(code, body, "PUT")
            progress(size)
            return {"remote_id": key}
        code, body, _ = self._req("POST", key, {"uploads": ""})
        _chk(code, body, "CreateMultipartUpload")
        uid = body.decode().split("<UploadId>")[1].split("</UploadId>")[0]
        parts, off, n = [], 0, 1
        try:
            while off < size:
                ln = min(self.PART, size - off)
                code, b, hd = self._req("PUT", key, {"partNumber": n, "uploadId": uid}, _read(path, off, ln))
                _chk(code, b, "UploadPart %d" % n)
                parts.append((n, {k.lower(): v for k, v in hd.items()}.get("etag", "")))
                off += ln
                n += 1
                progress(off)
            xml = "<CompleteMultipartUpload>%s</CompleteMultipartUpload>" % "".join(
                "<Part><PartNumber>%d</PartNumber><ETag>%s</ETag></Part>" % p for p in parts)
            code, b, _ = self._req("POST", key, {"uploadId": uid}, xml.encode())
            _chk(code, b, "CompleteMultipartUpload")
            if b"<Error>" in b:
                raise ProviderError("CompleteMultipartUpload: " + b[:300].decode("utf-8", "replace"))
        except Exception:
            self._req("DELETE", key, {"uploadId": uid})
            raise
        return {"remote_id": key}

    def open(self, t, start=0):
        url, h = self._sign("GET", t["remote_id"])
        return _open_url(url, start, h)

    def delete(self, t):
        code, body, _ = self._req("DELETE", t["remote_id"])
        if code not in (200, 204, 404):
            _chk(code, body, "DELETE")


# ---------------------------------------------------------------- Dropbox (app folder, refresh token)

class Dropbox(Provider):
    id = "dropbox"
    label = "Dropbox"
    caps = {"max_size_gb": 350, "native_expiry": False, "native_password": False, "native_max_downloads": False,
            "native_tracking": False, "data_in_fleet": False, "resume_download": True}
    PART = 64 * 1024 * 1024

    def __init__(self, env=os.environ):
        self.app_key = env.get("MON_TX_DROPBOX_APP_KEY") or ""
        self.refresh = env.get("MON_TX_DROPBOX_REFRESH_TOKEN") or ""
        self._tok, self._exp = None, 0
        self._lock = threading.Lock()

    def configured(self):
        return bool(self.app_key and self.refresh)

    def token(self):
        with self._lock:
            if self._tok and time.time() < self._exp - 300:
                return self._tok
            data = urllib.parse.urlencode({"grant_type": "refresh_token", "refresh_token": self.refresh,
                                           "client_id": self.app_key}).encode()
            code, body, _ = _http("POST", "https://api.dropboxapi.com/oauth2/token",
                                  {"Content-Type": "application/x-www-form-urlencoded"}, data, 30)
            _chk(code, body, "token Dropbox")
            j = json.loads(body)
            self._tok, self._exp = j["access_token"], time.time() + int(j.get("expires_in", 14400))
            return self._tok

    def _api(self, ep, obj):
        code, body, _ = _http("POST", "https://api.dropboxapi.com/2/" + ep,
                              {"Authorization": "Bearer " + self.token(), "Content-Type": "application/json"},
                              json.dumps(obj).encode(), 60)
        return code, body

    def _content(self, ep, arg, data):
        h = {"Authorization": "Bearer " + self.token(), "Content-Type": "application/octet-stream",
             "Dropbox-API-Arg": json.dumps(arg)}
        code, body, _ = _http("POST", "https://content.dropboxapi.com/2/" + ep, h, data, 900)
        _chk(code, body, ep)
        return json.loads(body or b"{}")

    def upload(self, path, key, name, size, progress, opts):
        dpath = "/" + key
        commit = {"path": dpath, "mode": "add", "autorename": True, "mute": True}
        if size <= 150 * 1024 * 1024:
            r = self._content("files/upload", commit, _read(path, 0, size))
            progress(size)
            return {"remote_id": r.get("path_lower") or dpath, "remote_meta": {"id": r.get("id")}}
        first = min(self.PART, size)
        sid = self._content("files/upload_session/start", {"close": False}, _read(path, 0, first))["session_id"]
        off = first
        progress(off)
        while size - off > self.PART:
            self._content("files/upload_session/append_v2", {"cursor": {"session_id": sid, "offset": off}},
                          _read(path, off, self.PART))
            off += self.PART
            progress(off)
        r = self._content("files/upload_session/finish", {"cursor": {"session_id": sid, "offset": off},
                                                          "commit": commit}, _read(path, off, size - off))
        progress(size)
        return {"remote_id": r.get("path_lower") or dpath, "remote_meta": {"id": r.get("id")}}

    def open(self, t, start=0):
        code, body = self._api("files/get_temporary_link", {"path": t["remote_id"]})
        _chk(code, body, "get_temporary_link")
        return _open_url(json.loads(body)["link"], start)

    def delete(self, t):
        code, body = self._api("files/delete_v2", {"path": t["remote_id"]})
        if code != 200 and b"not_found" not in (body or b""):
            _chk(code, body, "delete_v2")


# ---------------------------------------------------------------- TransferNow

class TransferNow(Provider):
    id = "transfernow"
    label = "TransferNow"
    caps = {"max_size_gb": 5000, "native_expiry": True, "native_password": True, "native_max_downloads": True,
            "native_tracking": True, "data_in_fleet": False, "resume_download": True}
    API = "https://api.transfernow.net/v1"

    def __init__(self, env=os.environ):
        self.key = env.get("MON_TX_TRANSFERNOW_API_KEY") or ""
        self.region = env.get("MON_TX_TRANSFERNOW_REGION") or "eu-west-1"

    def configured(self):
        return bool(self.key)

    def _call(self, method, path, obj=None, timeout=60):
        h = {"x-api-key": self.key}
        data = None
        if obj is not None:
            h["Content-Type"] = "application/json"
            data = json.dumps(obj).encode()
        code, body, _ = _http(method, self.API + path, h, data, timeout)
        _chk(code, body, "TransferNow %s %s" % (method, path.split("?")[0]))
        return json.loads(body or b"{}") if body else {}

    def upload(self, path, key, name, size, progress, opts):
        end = datetime.datetime.utcfromtimestamp(opts["expires"] + PURGE_AFTER_DAYS * 86400)
        body = {"langCode": "it", "toEmails": [], "files": [{"name": name, "size": size}],
                "subject": name[:120], "message": "", "allowPreview": False, "region": self.region,
                "validityEnd": end.strftime("%Y-%m-%dT%H:%M:%S.000Z")}
        r = self._call("POST", "/transfers", body)
        tid, f = r["transferId"], r["files"][0]
        mp, fid = f["multipartUpload"], f["id"]
        uid = urllib.parse.quote(mp["uploadId"], safe="")
        done = 0
        try:
            for p in mp["parts"]:
                u = self._call("GET", "/transfers/%s/files/%s/parts/%d?uploadId=%s" % (tid, fid, p["partNumber"], uid))
                code, b, _ = _http("PUT", u["uploadUrl"], {}, _read(path, p["start"], p["size"]), 900)
                _chk(code, b, "PUT parte %d" % p["partNumber"])
                done += p["size"]
                progress(done)
            self._call("PUT", "/transfers/%s/files/%s/upload-done?uploadId=%s" % (tid, fid, uid))
            self._call("PUT", "/transfers/%s/upload-done" % tid)
        except Exception:
            try:
                self._call("DELETE", "/transfers/%s" % tid)
            except Exception:
                pass
            raise
        return {"remote_id": tid, "remote_meta": {"file_id": fid}}

    def open(self, t, start=0):
        fid = json.loads(t.get("remote_meta") or "{}").get("file_id")
        u = self._call("GET", "/transfers/%s/files/%s?expiresInSecs=120" % (t["remote_id"], fid))
        return _open_url(u["url"], start, {"Referer": "https://www.transfernow.net"})

    def delete(self, t):
        try:
            self._call("DELETE", "/transfers/%s" % t["remote_id"])
        except ProviderError as e:
            if "HTTP 404" not in str(e):
                raise

    def poll(self, t):
        r = self._call("GET", "/transfers/%s" % t["remote_id"])
        return {"provider_downloads": r.get("downloadsCount"), "provider_status": r.get("status")}


def providers(env=os.environ):
    return {p.id: p for p in (S3(env), Dropbox(env), TransferNow(env))}


def remote_key(t):
    safe = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in t["name"])[:120] or "file"
    return "%s/%s-%s" % (datetime.datetime.utcfromtimestamp(t["created"]).strftime("%Y/%m"), t["id"], safe)
