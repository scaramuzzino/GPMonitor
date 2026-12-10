"""Area utenti del portale dl: solo su invito, password + TOTP, quota di spazio, chiavi pubbliche per la
cifratura end-to-end (la chiave privata non arriva mai qui) e invio di file dal portale verso MinIO.
Nessuna funzione di amministrazione: inviti, quote e sospensioni si gestiscono da GPMonitor."""
import hashlib
import html
import json
import os
import secrets
import shutil
import time
import urllib.parse

import authx
import transfers

COOKIE = "__Host-dls"
STAGING = os.path.join(os.environ.get("MON_DATA_DIR", "/app/data"), "tx-staging")
RESERVE = int(os.environ.get("MON_TX_RESERVE_GB", "50")) * 1024 ** 3
CSP_APP = ("default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; img-src data:; "
           "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
H = hashlib.sha256


def sha(s):
    return H(s.encode()).hexdigest()


def audit(c, uid, actor, action, ip, ok=True, detail=""):
    c.execute("INSERT INTO dl_audit (ts,user_id,actor,action,ip,ok,detail) VALUES (?,?,?,?,?,?,?)",
              (int(time.time()), uid, actor, action, ip, 1 if ok else 0, str(detail)[:400]))


def session_user(h):
    raw = ""
    for part in (h.headers.get("Cookie") or "").split(";"):
        k, _, v = part.strip().partition("=")
        if k == COOKIE:
            raw = v
    if not raw or len(raw) > 100:
        return None
    now = int(time.time())
    with h.db() as c:
        s = c.execute("SELECT * FROM dl_sessions WHERE sid_hash=?", (sha(raw),)).fetchone()
        if not s or s["last"] < now - transfers.DL_SESSION_IDLE or s["created"] < now - transfers.DL_SESSION_MAX:
            if s:
                c.execute("DELETE FROM dl_sessions WHERE sid_hash=?", (s["sid_hash"],))
            return None
        u = c.execute("SELECT * FROM dl_users WHERE id=? AND status='attivo'", (s["user_id"],)).fetchone()
        if not u:
            return None
        if now - s["last"] > 60:
            c.execute("UPDATE dl_sessions SET last=? WHERE sid_hash=?", (now, s["sid_hash"]))
        return dict(u, sid_hash=s["sid_hash"])


def new_session(h, c, uid):
    raw = secrets.token_urlsafe(32)
    now = int(time.time())
    c.execute("DELETE FROM dl_sessions WHERE last<?", (now - transfers.DL_SESSION_MAX,))
    c.execute("INSERT INTO dl_sessions (sid_hash,user_id,created,last,ip,ua) VALUES (?,?,?,?,?,?)",
              (sha(raw), uid, now, now, h.ip(), (h.headers.get("User-Agent") or "")[:300]))
    return "%s=%s; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=%d" % (COOKIE, raw, transfers.DL_SESSION_MAX)


def same_origin(h):
    o = h.headers.get("Origin")
    if not o:
        return True
    host = (h.headers.get("X-Forwarded-Host") or h.headers.get("Host") or "").split(",")[0].strip()
    return urllib.parse.urlparse(o).netloc == host


def form(h, limit=8192):
    n = min(int(h.headers.get("Content-Length") or 0), limit)
    return {k: v[0] for k, v in urllib.parse.parse_qs(h.rfile.read(n).decode("utf-8", "replace")).items()}


def redirect(h, loc, cookie=None):
    h.send_response(303)
    h.hdrs()
    h.send_header("Location", loc)
    if cookie:
        h.send_header("Set-Cookie", cookie)
    h.send_header("Content-Length", "0")
    h.end_headers()


def esc(s):
    return html.escape(str(s or ""))


# ------------------------------------------------------------------------------------------- invito
def invite_user(h, tok):
    if not tok or len(tok) > 80:
        return None
    with h.db() as c:
        u = c.execute("SELECT * FROM dl_users WHERE invite_hash=? AND status IN ('invitato','attivo')",
                      (sha(tok),)).fetchone()
    return dict(u) if u and (u["invite_expires"] or 0) > time.time() else None


def invite_page(h, tok, err="", name=""):
    u = invite_user(h, tok)
    if not u:
        return h.out(*h.page("Invito non valido", "<h1>Invito non valido o scaduto</h1><div class=m>Chiedi un nuovo "
                                                  "invito a chi ti ha invitato.</div>", 410))
    if not u["totp_secret"]:
        with h.db() as c:
            c.execute("UPDATE dl_users SET totp_secret=? WHERE id=? AND totp_secret IS NULL",
                      (authx.totp_new_secret(), u["id"]))
        u = invite_user(h, tok)
    qr = authx.qr_svg(authx.otpauth_uri(u["totp_secret"], u["email"], "GP dl"), scale=4)
    sec = " ".join(u["totp_secret"][i:i + 4] for i in range(0, len(u["totp_secret"]), 4))
    body = ("<h1>Attiva il tuo accesso</h1><div class=m>%s · quota %s</div>"
            "<form method=post action='/invito/%s'>"
            "<input name=name placeholder='Nome e cognome' maxlength=80 value='%s' autocomplete=name>"
            "<input type=password name=pw placeholder='Password (almeno 12 caratteri)' autocomplete=new-password required>"
            "<input type=password name=pw2 placeholder='Ripeti la password' autocomplete=new-password required>"
            "<div class=m style='margin-top:14px'>Inquadra il QR con la tua app di autenticazione "
            "(Google Authenticator, 1Password, Authy…), poi scrivi il codice a 6 cifre.</div>"
            "<div style='background:#fff;border-radius:10px;padding:8px;width:max-content;margin:12px auto'>%s</div>"
            "<div class=m style='text-align:center;font-family:monospace'>%s</div>"
            "<input name=code inputmode=numeric autocomplete=one-time-code placeholder='Codice a 6 cifre' required>"
            "<button type=submit>Attiva</button></form>%s") % (
        esc(u["email"]), h.human(u["quota_bytes"]), esc(tok), esc(name or u.get("name")), qr, sec,
        "<div class=e>%s</div>" % esc(err) if err else "")
    return h.out(*h.page("Attiva il tuo accesso", body))


def invite_post(h, tok):
    if not same_origin(h) or h.limited("inv", h.ip(), 10, 3600):
        return h.out(*h.page("Troppe richieste", "<h1>Troppe richieste</h1>", 429))
    f = form(h)
    u = invite_user(h, tok)
    if not u:
        return invite_page(h, tok)
    pw, name = f.get("pw") or "", (f.get("name") or "").strip()[:80]
    prob = authx.pw_problem(pw, u["email"].split("@")[0])
    if prob or pw != f.get("pw2"):
        return invite_page(h, tok, prob or "le due password non coincidono", name)
    ctr = authx.totp_verify(u["totp_secret"], f.get("code"))
    if ctr is None:
        return invite_page(h, tok, "codice non valido: controlla l'ora del telefono e riprova", name)
    now = int(time.time())
    with h.db() as c:
        ok = c.execute("UPDATE dl_users SET pw_hash=?, name=?, status='attivo', totp_last=?, invite_hash=NULL, "
                       "invite_expires=NULL, activated=COALESCE(activated,?), fails=0, locked_until=NULL "
                       "WHERE id=? AND invite_hash=?",
                       (transfers.hash_pw(pw, it=600000), name or None, ctr, now, u["id"], sha(tok))).rowcount
        if not ok:
            return invite_page(h, tok)
        c.execute("DELETE FROM dl_sessions WHERE user_id=?", (u["id"],))
        audit(c, u["id"], u["email"], "attivazione", h.ip())
        ck = new_session(h, c, u["id"])
    return redirect(h, "/area", ck)


# ------------------------------------------------------------------------------------------- accesso
def login_page(h, err="", email=""):
    body = ("<h1>Accedi</h1><div class=m>Area riservata agli utenti invitati.</div><form method=post action='/accedi'>"
            "<input type=email name=email placeholder='Email' value='%s' autocomplete=username required autofocus>"
            "<input type=password name=pw placeholder='Password' autocomplete=current-password required>"
            "<input name=code inputmode=numeric autocomplete=one-time-code placeholder='Codice MFA a 6 cifre' required>"
            "<button type=submit>Accedi</button></form>%s") % (esc(email), "<div class=e>%s</div>" % esc(err) if err else "")
    return h.out(*h.page("Accedi", body, 401 if err else 200))


def login_post(h):
    ip = h.ip()
    if not same_origin(h):
        return h.notfound()
    f = form(h)
    email = (f.get("email") or "").strip().lower()[:200]
    if h.limited("login", ip, 10, 900) or h.limited("loginu", email, 10, 900):
        return login_page(h, "Troppi tentativi: riprova tra 15 minuti.", email)
    now = int(time.time())
    with h.db() as c:
        u = c.execute("SELECT * FROM dl_users WHERE email=?", (email,)).fetchone()
        u = dict(u) if u else None
        bad = "Email, password o codice non corretti."
        if not u or u["status"] != "attivo" or not u["pw_hash"]:
            transfers.check_pw(f.get("pw") or "", "pbkdf2$600000$00$00")   # tempo costante
            audit(c, u and u["id"], email, "accesso", ip, False, "utente inesistente o non attivo")
            return login_page(h, bad, email)
        if (u["locked_until"] or 0) > now:
            return login_page(h, "Account bloccato temporaneamente per troppi tentativi.", email)
        ctr = None
        if transfers.check_pw(f.get("pw") or "", u["pw_hash"]):
            ctr = authx.totp_verify(u["totp_secret"], f.get("code"), last_counter=u["totp_last"])
        if ctr is None:
            fails = (u["fails"] or 0) + 1
            c.execute("UPDATE dl_users SET fails=?, locked_until=? WHERE id=?",
                      (fails, now + 900 if fails >= 5 else None, u["id"]))
            audit(c, u["id"], email, "accesso", ip, False, "credenziali o codice errati")
            return login_page(h, bad, email)
        c.execute("UPDATE dl_users SET fails=0, locked_until=NULL, totp_last=?, last_login=?, last_ip=? WHERE id=?",
                  (ctr, now, ip, u["id"]))
        audit(c, u["id"], email, "accesso", ip)
        ck = new_session(h, c, u["id"])
    return redirect(h, "/area", ck)


def logout(h):
    u = session_user(h)
    if u and same_origin(h):
        with h.db() as c:
            c.execute("DELETE FROM dl_sessions WHERE sid_hash=?", (u["sid_hash"],))
    return redirect(h, "/accedi", "%s=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0" % COOKIE)


def area(h):
    if not session_user(h):
        return redirect(h, "/accedi")
    body = ("<!doctype html><html lang=it><head><meta charset=utf-8><meta name=viewport content='width=device-width,"
            "initial-scale=1'><meta name=robots content='noindex,nofollow'><title>La mia area</title></head>"
            "<body data-page=area><noscript>Serve JavaScript.</noscript><script src='/s/e2e.js'></script>"
            "<script src='/s/dl.js'></script></body></html>")
    return h.out(200, body, csp=CSP_APP)


# ------------------------------------------------------------------------------------------- API utente
def _json(h, code, obj):
    return h.out(code, json.dumps(obj), "application/json", csp=CSP_APP)


def _body(h, limit=256 * 1024):
    n = int(h.headers.get("Content-Length") or 0)
    if n > limit:
        raise ValueError("richiesta troppo grande")
    return json.loads(h.rfile.read(n) or b"{}")


def _row_tx(t, token=None):
    return {"id": t["id"], "name": t["name"], "size": t["size"], "status": t["status"], "created": t["created"],
            "expires": t["expires"], "downloads": t["downloads"] or 0, "max_downloads": t["max_downloads"],
            "e2e": bool(t["e2e"]), "recipients": t["recipients"], "link": "/t/%s" % (token or t["token"]),
            "protected": bool(t["pw_hash"]), "error": t["error"] if t["status"] == "errore" else None}


def keys_for(c, emails):
    out = []
    for e in emails[:50]:
        u = c.execute("SELECT id,email,name FROM dl_users WHERE email=? AND status='attivo'", (e,)).fetchone()
        ks = [dict(fp=k["fp"], pub=k["pub"], label=k["label"], verified=bool(k["verified_ts"]))
              for k in c.execute("SELECT * FROM dl_keys WHERE user_id=? AND revoked_ts IS NULL ORDER BY id", (u["id"],))] if u else []
        out.append({"email": e, "registered": bool(u), "name": u["name"] if u else None, "keys": ks})
    return out


def check_e2e_recipients(c, header, rcpt):
    """Ogni chiave dell'header deve appartenere a un destinatario registrato; ogni destinatario deve avere almeno
    una chiave nell'header. Errore (str) o None."""
    allowed = {}
    for r in keys_for(c, rcpt):
        if not r["keys"]:
            return "%s non ha una chiave pubblica registrata" % r["email"]
        for k in r["keys"]:
            allowed[k["fp"]] = r["email"]
    covered = set()
    for k in header["keys"]:
        if k["fp"] not in allowed:
            return "chiave non riconosciuta nell'header cifrato"
        covered.add(allowed[k["fp"]])
    miss = [e for e in rcpt if e not in covered]
    return ("manca la chiave di %s" % ", ".join(miss)) if miss else None


def api_get(h, path, q):
    u = session_user(h)
    if not u:
        return _json(h, 401, {"error": "accesso scaduto"})
    with h.db() as c:
        if path == "/api/u/me":
            keys = [dict(fp=k["fp"], label=k["label"], created=k["created"], verified=bool(k["verified_ts"]))
                    for k in c.execute("SELECT * FROM dl_keys WHERE user_id=? AND revoked_ts IS NULL ORDER BY id", (u["id"],))]
            prov = h.PROV.get("minio")
            return _json(h, 200, {"email": u["email"], "name": u["name"], "quota": u["quota_bytes"],
                                  "used": transfers.dl_quota_used(c, u["id"]), "keys": keys,
                                  "can_send": bool(prov and prov.configured()), "chunk": transfers.CHUNK,
                                  "retention": list(transfers.RETENTION_CHOICES)})
        if path == "/api/u/transfers":
            sent = [_row_tx(dict(t)) for t in c.execute(
                "SELECT * FROM transfers WHERE owner_dl=? ORDER BY created DESC LIMIT 200", (u["id"],))]
            recv = [dict(_row_tx(dict(t), t["rtoken"]), sender=t["created_by"]) for t in c.execute(
                "SELECT t.*, r.token AS rtoken FROM transfer_recipients r JOIN transfers t ON t.id=r.transfer_id "
                "WHERE r.email=? AND t.status IN ('attivo','scaduto') ORDER BY t.created DESC LIMIT 200", (u["email"],))]
            return _json(h, 200, {"sent": sent, "received": recv})
        if path == "/api/u/qr":
            fp = (q.get("fp") or [""])[0]
            if not transfers.FP_RE.match(fp):
                return _json(h, 400, {"error": "impronta non valida"})
            return _json(h, 200, {"svg": authx.qr_svg("GPE1-FP:" + fp.upper(), scale=4)})
    return _json(h, 404, {"error": "non trovato"})


def api_post(h, path, q):
    if h.headers.get("X-DL") != "1" or not same_origin(h):
        return _json(h, 403, {"error": "richiesta non consentita"})
    u = session_user(h)
    if not u:
        return _json(h, 401, {"error": "accesso scaduto"})
    ip = h.ip()
    if h.limited("api", u["id"], 600, 600):
        return _json(h, 429, {"error": "troppe richieste"})
    if path == "/api/u/tx/chunk":
        return tx_chunk(h, u, q)
    try:
        b = _body(h)
    except (ValueError, json.JSONDecodeError) as e:
        return _json(h, 400, {"error": str(e)[:100] or "json non valido"})
    with h.db() as c:
        if path == "/api/u/keys":
            try:
                fp = transfers.spki_fp(str(b.get("pub") or ""))
            except Exception:
                return _json(h, 400, {"error": "chiave pubblica non valida"})
            if fp != b.get("fp"):
                return _json(h, 400, {"error": "impronta non corrispondente"})
            if c.execute("SELECT COUNT(*) FROM dl_keys WHERE user_id=? AND revoked_ts IS NULL", (u["id"],)).fetchone()[0] >= 10:
                return _json(h, 400, {"error": "massimo 10 dispositivi: revoca una chiave vecchia"})
            try:
                c.execute("INSERT INTO dl_keys (user_id,label,alg,pub,fp,created) VALUES (?,?,?,?,?,?)",
                          (u["id"], str(b.get("label") or "")[:60], "ECDH-P256", b["pub"], fp, int(time.time())))
            except Exception:
                return _json(h, 409, {"error": "chiave già registrata"})
            audit(c, u["id"], u["email"], "chiave_aggiunta", ip, True, fp[:16])
            return _json(h, 200, {"fp": fp})
        if path == "/api/u/keys/revoke":
            n = c.execute("UPDATE dl_keys SET revoked_ts=? WHERE user_id=? AND fp=? AND revoked_ts IS NULL",
                          (int(time.time()), u["id"], str(b.get("fp") or ""))).rowcount
            audit(c, u["id"], u["email"], "chiave_revocata", ip, bool(n), str(b.get("fp"))[:16])
            return _json(h, 200 if n else 404, {"ok": bool(n)})
        if path == "/api/u/lookup":
            return _json(h, 200, {"results": keys_for(c, transfers.split_recipients(str(b.get("recipients") or "")))})
        if path == "/api/u/check":
            return _json(h, 200, {"results": [dict(zip(("email", "status", "note"), (e,) + transfers.check_email(e)))
                                              for e in transfers.split_recipients(str(b.get("recipients") or ""))[:50]]})
        if path == "/api/u/tx/revoke":
            n = c.execute("UPDATE transfers SET status='revocato', revoked_by=?, revoked_ts=? WHERE id=? AND owner_dl=? "
                          "AND status='attivo'", ("dl:" + u["email"], int(time.time()), str(b.get("id")), u["id"])).rowcount
            audit(c, u["id"], u["email"], "revoca", ip, bool(n), str(b.get("id")))
            return _json(h, 200 if n else 409, {"ok": bool(n)})
        if path == "/api/u/tx/complete":
            t = c.execute("SELECT * FROM transfers WHERE id=? AND owner_dl=?", (str(b.get("id")), u["id"])).fetchone()
            if not t or t["status"] != "caricamento" or t["received"] != t["size"]:
                return _json(h, 409, {"error": "upload incompleto"})
            c.execute("UPDATE transfers SET status='in_coda', upload_ms=? WHERE id=?",
                      (int((time.time() - t["upload_started"]) * 1000), t["id"]))
            return _json(h, 200, {"ok": True})
        if path == "/api/u/tx/init":
            return tx_init(h, c, u, b, ip)
    return _json(h, 404, {"error": "non trovato"})


def tx_init(h, c, u, b, ip):
    prov = h.PROV.get("minio")
    if not prov or not prov.configured():
        return _json(h, 503, {"error": "invio non disponibile"})
    try:
        days, maxd = int(b.get("expires_days") or 7), int(b.get("max_downloads") or 0)
        keep = int(b.get("retention_days") if b.get("retention_days") is not None else 7)
        files = None
        if isinstance(b.get("files"), list) and len(b["files"]) > 1:
            files = [{"name": transfers.safe_member(f.get("name")), "size": int(f.get("size") or 0)} for f in b["files"][:5000]]
            if any(f["size"] < 0 for f in files):
                raise ValueError
        size = sum(f["size"] for f in files) if files else int(b.get("size") or 0)
    except (TypeError, ValueError, AttributeError):
        return _json(h, 400, {"error": "valori non validi"})
    name = os.path.basename(str(b.get("name") or "").replace("\\", "/")).strip()[:180]
    if files and not name.lower().endswith(".zip"):
        name = (name or "trasferimento-%s" % time.strftime("%Y%m%d-%H%M")) + ".zip"
    if not name or size <= 0:
        return _json(h, 400, {"error": "file mancante"})
    if not 1 <= days <= 90 or not 0 <= maxd <= 1000 or keep not in transfers.RETENTION_CHOICES:
        return _json(h, 400, {"error": "scadenza 1-90 giorni, download 0-1000"})
    pw = str(b.get("password") or "")
    if pw and len(pw) < 8:
        return _json(h, 400, {"error": "password di almeno 8 caratteri"})
    rcpt = transfers.split_recipients(str(b.get("recipients") or ""))[:50]
    bad = [(e, transfers.check_email(e)) for e in rcpt]
    bad = ["%s: %s" % (e, r[1]) for e, r in bad if r[0] in ("non_valido", "dominio_inesistente", "dominio_senza_mail")]
    if bad:
        return _json(h, 400, {"error": "destinatari non validi — " + "; ".join(bad)})
    e2e = b.get("e2e")
    if e2e is not None:
        if files or not transfers.e2e_header_ok(e2e, size):
            return _json(h, 400, {"error": "dati di cifratura non validi"})
        if not rcpt:
            return _json(h, 400, {"error": "la cifratura richiede almeno un destinatario registrato"})
        err = check_e2e_recipients(c, e2e, rcpt)
        if err:
            return _json(h, 400, {"error": err})
    used = transfers.dl_quota_used(c, u["id"])
    if used + size > u["quota_bytes"]:
        return _json(h, 413, {"error": "quota superata: usati %s di %s" % (h.human(used), h.human(u["quota_bytes"]))})
    os.makedirs(STAGING, exist_ok=True)
    if shutil.disk_usage(STAGING).free - size < RESERVE:
        return _json(h, 507, {"error": "spazio temporaneo insufficiente, riprova più tardi"})
    tid, token = transfers.new_ids()
    now = int(time.time())
    c.execute("INSERT INTO transfers (id,token,created,created_by,provider,name,size,ctype,status,upload_started,expires,"
              "pw_hash,max_downloads,recipients,message,source,files,orig_size,retention_days,owner_dl,e2e) "
              "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
              (tid, token, now, "dl:" + u["email"], prov.id, name, size, "application/octet-stream" if e2e else
               str(b.get("ctype") or "")[:100], "caricamento", now, now + days * 86400,
               transfers.hash_pw(pw) if pw else None, maxd or None, ", ".join(rcpt)[:2000],
               str(b.get("message") or "")[:1000], "portale", json.dumps(files) if files else None,
               size if files else None, keep, u["id"], json.dumps(e2e) if e2e else None))
    for e in rcpt:
        c.execute("INSERT INTO transfer_recipients (transfer_id,email,token,check_status) VALUES (?,?,?,?)",
                  (tid, e, transfers.new_ids()[1], transfers.check_email(e)[0]))
    audit(c, u["id"], u["email"], "invio_creato", ip, True, "%s %s %d%s" % (tid, name, size, " e2e" if e2e else ""))
    open(os.path.join(STAGING, tid + ".part"), "wb").close()
    return _json(h, 200, {"id": tid, "chunk": transfers.CHUNK, "received": 0})


def tx_chunk(h, u, q):
    tid = (q.get("id") or [""])[0]
    try:
        off, n = int((q.get("off") or ["-1"])[0]), int(h.headers.get("Content-Length") or 0)
    except ValueError:
        return _json(h, 400, {"error": "offset non valido"})
    with h.db() as c:
        t = c.execute("SELECT * FROM transfers WHERE id=? AND owner_dl=?", (tid, u["id"])).fetchone()
    if not t or t["status"] != "caricamento":
        return _json(h, 409, {"error": "trasferimento non in caricamento"})
    if off != t["received"]:
        return _json(h, 409, {"error": "offset errato", "received": t["received"]})
    if n <= 0 or n > transfers.CHUNK or off + n > t["size"]:
        return _json(h, 400, {"error": "pezzo non valido"})
    path = os.path.join(STAGING, tid + ".part")
    with h.lock:
        with open(path, "r+b") as f:
            f.seek(off)
            left = n
            while left > 0:
                d = h.rfile.read(min(1024 * 1024, left))
                if not d:
                    break
                f.write(d)
                left -= len(d)
            f.truncate(off + n - left)
        if left:
            return _json(h, 400, {"error": "pezzo incompleto"})
        with h.db() as c:
            c.execute("UPDATE transfers SET received=? WHERE id=?", (off + n, tid))
    return _json(h, 200, {"received": off + n})
