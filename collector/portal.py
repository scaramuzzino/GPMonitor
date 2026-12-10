"""Portale pubblico di download (es. dl.example.com): solo link con token, password, scadenza e limite di
download. Nessuna funzione di amministrazione. I byte passano da qui: il link del provider non esce mai e ogni
download e' registrato (IP, user agent, byte, completamento)."""
import html
import ipaddress
import json
import os
import sqlite3
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import portal_users
import transfers

DATA_DIR = os.environ.get("MON_DATA_DIR", "/app/data")
DB_PATH = os.path.join(DATA_DIR, "metrics.db")
BIND = os.environ.get("MON_DL_BIND", "127.0.0.1:8891")
KEY = (os.environ.get("MON_TX_TICKET_KEY") or "").encode()
TRUST_PROXY = [ipaddress.ip_network(n) for n in
               (os.environ.get("MON_DL_TRUST_PROXY") or "127.0.0.1/32,172.16.0.0/12").split(",") if n.strip()]
TICKET_TTL = 6 * 3600
PROV = transfers.providers()
_rl_lock = threading.Lock()
_rl = {}     # (kind, key) -> [ts...]
_up_lock = threading.Lock()
STATIC = {"e2e.js": None, "dl.js": None}


def db():
    # autocommit: le risposte partono dentro i blocchi "with", lo stato deve essere gia' scritto
    c = sqlite3.connect(DB_PATH, timeout=30, isolation_level=None)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA busy_timeout=30000")
    return c


def limited(kind, key, n, window):
    now = time.time()
    with _rl_lock:
        L = [t for t in _rl.get((kind, key), []) if t > now - window]
        if len(L) >= n:
            _rl[(kind, key)] = L
            return True
        L.append(now)
        _rl[(kind, key)] = L
        if len(_rl) > 20000:
            _rl.clear()
    return False


def human(n):
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or u == "TB":
            return ("%.1f %s" % (n, u)) if u != "B" else "%d B" % n
        n /= 1024.0


CSS = ("body{margin:0;font:15px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;background:#0d1117;color:#e6edf3;"
       "display:flex;min-height:100vh;align-items:center;justify-content:center}"
       ".c{background:#161b22;border:1px solid #30363d;border-radius:14px;padding:28px 30px;width:min(460px,92vw)}"
       "h1{font-size:18px;margin:0 0 4px}.m{color:#8b949e;font-size:13px}.f{font-size:17px;word-break:break-all;"
       "margin:16px 0 4px}input{width:100%;box-sizing:border-box;padding:10px;border-radius:8px;border:1px solid "
       "#30363d;background:#0d1117;color:#e6edf3;font-size:15px;margin:12px 0 4px}button{width:100%;padding:11px;"
       "border:0;border-radius:8px;background:#238636;color:#fff;font-size:15px;font-weight:600;cursor:pointer;"
       "margin-top:12px}.e{color:#f85149;font-size:13px;margin-top:8px}")


def page(title, body, code=200):
    return code, ("<!doctype html><html lang=it><head><meta charset=utf-8><meta name=viewport "
                  "content='width=device-width,initial-scale=1'><meta name=robots content='noindex,nofollow'>"
                  "<title>%s</title><style>%s</style></head><body><div class=c>%s</div></body></html>"
                  % (html.escape(title), CSS, body))


class H(BaseHTTPRequestHandler):
    server_version = "dl"
    sys_version = ""

    def log_message(self, fmt, *a):
        pass

    def ip(self):
        peer = self.client_address[0]
        try:
            if any(ipaddress.ip_address(peer) in n for n in TRUST_PROXY):
                xff = [x.strip() for x in (self.headers.get("X-Forwarded-For") or "").split(",") if x.strip()]
                if xff:
                    return xff[-1]
        except ValueError:
            pass
        return peer

    lock = _up_lock

    @property
    def PROV(self):
        return PROV

    @staticmethod
    def db():
        return db()

    @staticmethod
    def page(title, body, code=200):
        return page(title, body, code)

    @staticmethod
    def human(n):
        return human(n)

    @staticmethod
    def limited(kind, key, n, window):
        return limited(kind, key, n, window)

    def hdrs(self, csp=None):
        self.send_header("Content-Security-Policy", csp or "default-src 'none'; style-src 'unsafe-inline'; "
                         "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Robots-Tag", "noindex, nofollow")
        self.send_header("Cache-Control", "no-store")

    def out(self, code, body, ctype="text/html; charset=utf-8", extra=None, csp=None):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.hdrs(csp)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(b)

    def notfound(self):
        return self.out(*page("Link non valido", "<h1>Link non valido</h1><div class=m>Controlla di aver copiato "
                                                 "il link completo.</div>", 404))

    def load(self, token):
        """Link generale del trasferimento o link personale di un destinatario."""
        if not token or len(token) > 64:
            return None
        with db() as c:
            r = c.execute("SELECT * FROM transfers WHERE token=?", (token,)).fetchone()
            if r:
                return dict(r, rid=None, rcpt=None, link_token=token)
            rc = c.execute("SELECT id,transfer_id,email FROM transfer_recipients WHERE token=?", (token,)).fetchone()
            r = rc and c.execute("SELECT * FROM transfers WHERE id=?", (rc["transfer_id"],)).fetchone()
        return dict(r, rid=rc["id"], rcpt=rc["email"], link_token=token) if r else None

    def parts(self):
        u = urllib.parse.urlparse(self.path)
        p = u.path.strip("/").split("/")
        return u, p

    def do_HEAD(self):
        return self.notfound()

    def handle_one_request(self):
        try:
            super().handle_one_request()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:
            print("errore portale:", type(e).__name__, str(e)[:200], flush=True)
            try:
                self.out(*page("Errore", "<h1>Servizio momentaneamente non disponibile</h1><div class=m>Riprova tra "
                                         "qualche minuto.</div>", 500))
            except Exception:
                pass

    def do_GET(self):
        u, p = self.parts()
        if p == ["healthz"]:
            return self.out(200, "ok", "text/plain")
        if len(p) == 2 and p[0] == "s" and p[1] in STATIC:
            if STATIC[p[1]] is None:
                STATIC[p[1]] = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), p[1]), "rb").read()
            return self.out(200, STATIC[p[1]], "text/javascript; charset=utf-8",
                            {"Cache-Control": "no-cache"}, csp=portal_users.CSP_APP)
        if p in (["accedi"], ["area"]) or (len(p) == 2 and p[0] == "invito") or p[:2] == ["api", "u"]:
            if limited("uget", self.ip(), 600, 600):
                return self.out(*page("Troppe richieste", "<h1>Troppe richieste</h1>", 429))
            if p == ["accedi"]:
                return portal_users.login_page(self)
            if p == ["area"]:
                return portal_users.area(self)
            if p[0] == "invito":
                return portal_users.invite_page(self, p[1])
            return portal_users.api_get(self, u.path, urllib.parse.parse_qs(u.query))
        if len(p) < 2 or p[0] != "t":
            return self.notfound()
        if limited("get", self.ip(), 120, 600):
            return self.out(*page("Troppe richieste", "<h1>Troppe richieste</h1><div class=m>Riprova tra qualche "
                                                      "minuto.</div>", 429))
        t = self.load(p[1])
        if not t:
            return self.notfound()
        if len(p) == 3 and p[2] == "f":
            return self.stream(t, (urllib.parse.parse_qs(u.query).get("k") or [""])[0])
        return self.landing(t)

    def landing(self, t, err=""):
        why = transfers.access_denied(t)
        if why:
            return self.out(*page("Download non disponibile", "<h1>Download non disponibile</h1><div class=m>%s"
                                  "</div>" % html.escape(why.capitalize()), 410))
        if t["rid"] and not err:
            with db() as c:
                c.execute("UPDATE transfer_recipients SET opened_ts=COALESCE(opened_ts,?) WHERE id=?",
                          (int(time.time()), t["rid"]))
        left = (t["max_downloads"] - (t["downloads"] or 0)) if t["max_downloads"] else None
        exp = time.strftime("%d/%m/%Y %H:%M", time.localtime(t["expires"]))
        body = ("<h1>File condiviso con te</h1><div class=f><b>%s</b></div><div class=m>%s · disponibile fino al %s"
                "%s</div>" % (html.escape(t["name"]), human(t["size"]), exp,
                              (" · %d download rimast%s" % (left, "o" if left == 1 else "i")) if left else ""))
        if t.get("message"):
            body += "<div class=m style='margin-top:10px;white-space:pre-wrap'>%s</div>" % html.escape(t["message"])
        if t["rcpt"]:
            body += "<div class=m style='margin-top:6px'>Link personale per %s</div>" % html.escape(t["rcpt"])
        if t.get("e2e"):
            return self.landing_e2e(t, body)
        body += "<form method=post action='/t/%s'>" % html.escape(t["link_token"])
        if t.get("pw_hash"):
            body += "<input type=password name=pw placeholder='Password' autocomplete=off required autofocus>"
        body += "<button type=submit>Scarica</button></form>"
        if err:
            body += "<div class=e>%s</div>" % html.escape(err)
        return self.out(*page(t["name"], body))

    def landing_e2e(self, t, body):
        """Il file e' cifrato: decifra solo il browser del destinatario, con la chiave privata del dispositivo."""
        body = body.replace("<h1>File condiviso con te</h1>", "<h1>🔒 File cifrato per te</h1>")
        body += ("<div id=e2e data-token='%s' data-pw='%d' data-header='%s'></div><div class=m style='margin-top:12px'>"
                 "Cifrato end-to-end: si decifra solo su un dispositivo con la tua chiave privata.</div>"
                 "<script src='/s/e2e.js'></script><script src='/s/dl.js'></script>") % (
            html.escape(t["link_token"]), 1 if t.get("pw_hash") else 0, html.escape(t["e2e"], quote=True))
        return self.out(*page(t["name"], body), csp=portal_users.CSP_APP)

    def do_POST(self):
        u, p = self.parts()
        if p in (["accedi"], ["esci"]) or (len(p) == 2 and p[0] == "invito") or p[:2] == ["api", "u"]:
            if p == ["accedi"]:
                return portal_users.login_post(self)
            if p == ["esci"]:
                return portal_users.logout(self)
            if p[0] == "invito":
                return portal_users.invite_post(self, p[1])
            return portal_users.api_post(self, u.path, urllib.parse.parse_qs(u.query))
        if len(p) != 2 or p[0] != "t":
            return self.notfound()
        ip = self.ip()
        if limited("post", ip, 30, 600):
            return self.out(*page("Troppe richieste", "<h1>Troppe richieste</h1><div class=m>Riprova tra qualche "
                                                      "minuto.</div>", 429))
        t = self.load(p[1])
        if not t:
            return self.notfound()
        n = min(int(self.headers.get("Content-Length") or 0), 4096)
        form = urllib.parse.parse_qs(self.rfile.read(n).decode("utf-8", "replace"))
        ua = (self.headers.get("User-Agent") or "")[:300]
        now = int(time.time())
        if t.get("pw_hash"):
            if limited("pw", t["id"], 10, 3600) or limited("pwip", ip, 10, 3600):
                return self.landing(t, "Troppi tentativi: riprova più tardi.")
            if not transfers.check_pw((form.get("pw") or [""])[0], t["pw_hash"]):
                with db() as c:
                    c.execute("INSERT INTO transfer_downloads (transfer_id,ts,ip,ua,status,recipient_id) "
                              "VALUES (?,?,?,?,?,?)", (t["id"], now, ip, ua, "password errata", t["rid"]))
                return self.landing(t, "Password errata.")
        with db() as c:
            ok = c.execute("UPDATE transfers SET downloads=COALESCE(downloads,0)+1 WHERE id=? AND status='attivo' "
                           "AND expires>? AND (max_downloads IS NULL OR COALESCE(downloads,0)<max_downloads)",
                           (t["id"], now)).rowcount
            if not ok:
                c.commit()
                return self.landing(self.load(p[1]) or t)
            dl = c.execute("INSERT INTO transfer_downloads (transfer_id,ts,ip,ua,status,recipient_id) "
                           "VALUES (?,?,?,?,?,?)", (t["id"], now, ip, ua, "avviato", t["rid"])).lastrowid
        k = transfers.ticket(KEY, t["link_token"], dl, now + TICKET_TTL)
        self.send_response(303)
        self.hdrs()
        self.send_header("Location", "/t/%s/f?k=%s" % (t["link_token"], urllib.parse.quote(k)))
        self.send_header("Content-Length", "0")
        self.end_headers()

    def stream(self, t, k):
        dl = transfers.check_ticket(KEY, t["link_token"], k) if KEY else None
        if not dl:
            return self.landing(t, "Link di download scaduto: premi di nuovo Scarica.")
        if t["status"] not in ("attivo", "scaduto") or t.get("purged_ts"):
            return self.landing(t)
        start = 0
        rng = self.headers.get("Range") or ""
        if rng.startswith("bytes=") and rng[6:].split("-")[0].isdigit():
            start = int(rng[6:].split("-")[0])
            if start >= t["size"]:
                return self.out(416, "", "text/plain", {"Content-Range": "bytes */%d" % t["size"]})
        t0, sent = time.time(), 0
        try:
            r = PROV[t["provider"]].open(t, start)
        except Exception as e:
            with db() as c:
                c.execute("UPDATE transfer_downloads SET status=? WHERE id=?", ("errore provider: %s" % str(e)[:120], dl))
            return self.out(*page("Errore", "<h1>File momentaneamente non disponibile</h1><div class=m>Riprova tra "
                                            "qualche minuto.</div>", 502))
        fn = urllib.parse.quote(t["name"])
        self.send_response(206 if start else 200)
        self.hdrs()
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Disposition", "attachment; filename*=UTF-8''%s" % fn)
        self.send_header("Content-Length", str(t["size"] - start))
        self.send_header("Accept-Ranges", "bytes")
        if start:
            self.send_header("Content-Range", "bytes %d-%d/%d" % (start, t["size"] - 1, t["size"]))
        self.end_headers()
        try:
            with r:
                while True:
                    b = r.read(256 * 1024)
                    if not b:
                        break
                    self.wfile.write(b)
                    sent += len(b)
        except Exception:
            pass
        done = start + sent >= t["size"]
        with db() as c:
            if start:   # ripresa: nuova riga collegata, non conta come nuovo download
                c.execute("INSERT INTO transfer_downloads (transfer_id,ts,ip,ua,status,bytes,complete,duration_ms,"
                          "range_start,recipient_id) VALUES (?,?,?,?,?,?,?,?,?,?)",
                          (t["id"], int(t0), self.ip(), (self.headers.get("User-Agent") or "")[:300],
                           "ripresa completata" if done else "ripresa interrotta", sent, 1 if done else 0,
                           int((time.time() - t0) * 1000), start, t["rid"]))
            else:
                c.execute("UPDATE transfer_downloads SET status=?,bytes=?,complete=?,duration_ms=? WHERE id=?",
                          ("completato" if done else "interrotto", sent, 1 if done else 0,
                           int((time.time() - t0) * 1000), dl))
            c.execute("UPDATE transfers SET bytes_served=COALESCE(bytes_served,0)+? WHERE id=?", (sent, t["id"]))
            if t["rid"] and done:
                now = int(time.time())
                c.execute("UPDATE transfer_recipients SET first_dl_ts=COALESCE(first_dl_ts,?), last_dl_ts=?, "
                          "downloads=COALESCE(downloads,0)+?, last_ip=? WHERE id=?",
                          (now, now, 0 if start else 1, self.ip(), t["rid"]))


def main():
    if len(KEY) < 32:
        raise SystemExit("MON_TX_TICKET_KEY mancante o troppo corta (min 32 caratteri)")
    host, port = BIND.rsplit(":", 1)
    srv = ThreadingHTTPServer((host, int(port)), H)
    srv.daemon_threads = True
    print("portale download in ascolto su http://%s — provider: %s" % (
        BIND, ", ".join(p.id for p in PROV.values() if p.configured())), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
