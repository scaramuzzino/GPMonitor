#!/usr/bin/env python3
"""Trasferimenti: password, ticket, regole di accesso, firma S3, flusso upload a pezzi e portale (provider finto)."""
import datetime
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
_TMP = tempfile.mkdtemp(prefix="gpmon-tx-")
os.environ["MON_DATA_DIR"] = _TMP
os.environ["MON_TX_TICKET_KEY"] = "k" * 40
import transfers  # noqa: E402


class FakeProvider(transfers.Provider):
    id = "fake"
    label = "Fake"
    caps = {"max_size_gb": 1}

    def __init__(self):
        self.store, self.deleted, self.fail = {}, [], False

    def configured(self):
        return True

    def upload(self, path, key, name, size, progress, opts):
        if self.fail:
            raise transfers.ProviderError("boom")
        with open(path, "rb") as f:
            self.store[key] = f.read()
        progress(size)
        return {"remote_id": key}

    def open(self, t, start=0):
        import io
        return io.BytesIO(self.store[t["remote_id"]][start:])

    def delete(self, t):
        self.deleted.append(t["remote_id"])


class PureTest(unittest.TestCase):
    def test_password(self):
        h = transfers.hash_pw("segretissima")
        self.assertTrue(transfers.check_pw("segretissima", h))
        self.assertFalse(transfers.check_pw("sbagliata", h))
        self.assertFalse(transfers.check_pw("x", "rotto"))

    def test_ticket(self):
        k = b"x" * 32
        t = transfers.ticket(k, "tok", 7, int(time.time()) + 60)
        self.assertEqual(transfers.check_ticket(k, "tok", t), 7)
        self.assertIsNone(transfers.check_ticket(k, "altro", t))
        self.assertIsNone(transfers.check_ticket(b"y" * 32, "tok", t))
        self.assertIsNone(transfers.check_ticket(k, "tok", transfers.ticket(k, "tok", 7, int(time.time()) - 1)))
        self.assertIsNone(transfers.check_ticket(k, "tok", t.replace(".", "x", 1)))

    def test_access_rules(self):
        now = time.time()
        base = {"status": "attivo", "expires": now + 60, "max_downloads": 2, "downloads": 1}
        self.assertIsNone(transfers.access_denied(base, now))
        self.assertIn("massimo", transfers.access_denied(dict(base, downloads=2), now))
        self.assertIn("scaduto", transfers.access_denied(dict(base, expires=now - 1), now))
        self.assertIn("revocato", transfers.access_denied(dict(base, status="revocato"), now))
        self.assertIn("disponibile", transfers.access_denied(dict(base, status="in_invio"), now))
        self.assertIsNone(transfers.access_denied(dict(base, max_downloads=None, downloads=99), now))

    def test_public_view_hides_secrets(self):
        v = transfers.public_view({"id": "a", "pw_hash": "pbkdf2$1$aa$bb", "remote_meta": "{}", "remote_id": "k"})
        self.assertTrue(v["has_password"])
        self.assertNotIn("pw_hash", v)
        self.assertNotIn("remote_id", v)

    def test_email_checks(self):
        self.assertEqual(transfers.check_email("x@@y")[0], "non_valido")
        self.assertEqual(transfers.check_email("a..b@example.com")[0], "non_valido")
        self.assertEqual(transfers.split_recipients("A@x.it; b@y.it a@x.it, <c@z.it>"), ["a@x.it", "b@y.it", "c@z.it"])
        orig = transfers.dns_count
        try:
            transfers._mx_cache.clear()
            transfers.dns_count = lambda d, q, **k: -1
            self.assertEqual(transfers.check_email("u@nx.example")[0], "dominio_inesistente")
            transfers.dns_count = lambda d, q, **k: 0
            self.assertEqual(transfers.check_email("u@nomail.example")[0], "dominio_senza_mail")
            transfers.dns_count = lambda d, q, **k: None
            self.assertEqual(transfers.check_email("u@down.example")[0], "non_verificato")
        finally:
            transfers.dns_count = orig
            transfers._mx_cache.clear()

    def test_safe_member(self):
        self.assertEqual(transfers.safe_member("../../etc/passwd"), "etc/passwd")
        self.assertEqual(transfers.safe_member("/abs\\win\\x.txt"), "abs/win/x.txt")
        self.assertEqual(transfers.safe_member(""), "file")

    def test_s3_sigv4_shape(self):
        s3 = transfers.S3({"MON_TX_MINIO_ENDPOINT": "http://minio:9000", "MON_TX_MINIO_ACCESS_KEY": "AK",
                           "MON_TX_MINIO_SECRET_KEY": "SK", "MON_TX_MINIO_BUCKET": "b"})
        url, h = s3._sign("PUT", "2026/12/x y.bin", {"partNumber": 1, "uploadId": "a~b"},
                          now=datetime.datetime(2026, 12, 10, 12, 0, 0))
        self.assertEqual(url, "http://minio:9000/b/2026/12/x%20y.bin?partNumber=1&uploadId=a~b")
        self.assertTrue(h["Authorization"].startswith(
            "AWS4-HMAC-SHA256 Credential=AK/20261210/us-east-1/s3/aws4_request, "
            "SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="))
        self.assertEqual(h["x-amz-date"], "20261210T120000Z")
        # firma deterministica
        self.assertEqual(h, s3._sign("PUT", "2026/12/x y.bin", {"partNumber": 1, "uploadId": "a~b"},
                                     now=datetime.datetime(2026, 12, 10, 12, 0, 0))[1])

    def test_provider_caps(self):
        p = transfers.providers({})
        self.assertEqual(set(p), {"minio", "dropbox", "transfernow"})
        self.assertFalse(any(x.configured() for x in p.values()))
        self.assertTrue(p["transfernow"].caps["native_max_downloads"])
        self.assertTrue(p["minio"].caps["data_in_fleet"])
        self.assertEqual(p["dropbox"].caps["max_size_gb"], 350)


import app  # noqa: E402
import portal  # noqa: E402


class FlowTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.init_db()
        cls.fake = FakeProvider()
        app.TX_PROV = {"fake": cls.fake}
        portal.PROV = app.TX_PROV
        portal.DB_PATH = app.DB_PATH
        app.TX_RESERVE = 0
        app.TX_PORTAL = "https://dl.test"
        srv = portal.ThreadingHTTPServer(("127.0.0.1", 0), portal.H)
        cls.port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()

    def _upload(self, data, **kw):
        b = dict({"provider": "fake", "name": "../rep ort.pdf", "size": len(data), "expires_days": 3}, **kw)
        code, r = app.tx_create(b, "tester")
        self.assertEqual(code, 200, r)
        tid = r["id"]
        import io
        half = len(data) // 2
        self.assertEqual(app.tx_chunk(tid, 0, half, io.BytesIO(data[:half]))[0], 200)
        code, r = app.tx_chunk(tid, 0, half, io.BytesIO(data[:half]))   # offset sbagliato -> 409 + ripresa
        self.assertEqual((code, r["received"]), (409, half))
        self.assertEqual(app.tx_chunk(tid, half, len(data) - half, io.BytesIO(data[half:]))[0], 200)
        self.assertEqual(app.tx_complete(tid, "tester")[0], 200)
        for _ in range(50):
            if app.tx_get(tid)["status"] != "in_invio":
                break
            time.sleep(0.05)
        return tid

    def _post(self, token, data=b""):
        req = urllib.request.Request("http://127.0.0.1:%d/t/%s" % (self.port, token), data=data, method="POST")

        class NoRedir(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        try:
            r = urllib.request.build_opener(NoRedir).open(req, timeout=5)
            return r.status, r.headers, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read()

    def _get(self, path, headers=None):
        req = urllib.request.Request("http://127.0.0.1:%d%s" % (self.port, path), headers=headers or {})
        try:
            r = urllib.request.urlopen(req, timeout=5)
            return r.status, r.headers, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read()

    def test_upload_download_limits(self):
        data = os.urandom(300000)
        tid = self._upload(data, max_downloads=1)
        t = app.tx_get(tid)
        self.assertEqual(t["status"], "attivo")
        self.assertEqual(t["name"], "rep ort.pdf")
        self.assertFalse(os.path.exists(app.tx_path(tid)))
        self.assertEqual(self._get("/t/" + t["token"])[0], 200)
        code, h, _ = self._post(t["token"])
        self.assertEqual(code, 303)
        loc = h["Location"]
        code, h2, body = self._get(loc)
        self.assertEqual((code, body), (200, data))
        self.assertIn("filename*=UTF-8''rep%20ort.pdf", h2["Content-Disposition"])
        code, h3, part = self._get(loc, {"Range": "bytes=1000-"})    # ripresa: non conta come download
        self.assertEqual((code, part), (206, data[1000:]))
        for _ in range(50):     # il portale registra i byte dopo aver chiuso la risposta
            t = app.tx_get(tid)
            if t["bytes_served"] == 2 * len(data) - 1000:
                break
            time.sleep(0.05)
        self.assertEqual(t["downloads"], 1)
        self.assertEqual(t["bytes_served"], len(data) + len(data) - 1000)
        self.assertEqual(self._post(t["token"])[0], 410)                # limite raggiunto
        d = app.tx_detail(tid)
        self.assertEqual([x["status"] for x in d["downloads"]], ["ripresa completata", "completato"])

    def test_password_revoke_extend_delete(self):
        tid = self._upload(b"abc" * 1000, password="password-lunga")
        t = app.tx_get(tid)
        code, _, body = self._post(t["token"], b"pw=sbagliata")
        self.assertEqual(code, 200)
        self.assertIn("Password errata", body.decode())
        self.assertEqual(app.tx_get(tid)["downloads"], 0)
        self.assertEqual(self._post(t["token"], b"pw=password-lunga")[0], 303)
        admin, op = {"name": "a", "role": "admin"}, {"name": "o", "role": "operator"}
        self.assertEqual(app.tx_action("revoke", {"id": tid}, op, "")[0], 200)
        self.assertEqual(self._post(t["token"], b"pw=password-lunga")[0], 410)
        self.assertEqual(app.tx_action("reactivate", {"id": tid}, op, "")[0], 200)
        e0 = app.tx_get(tid)["expires"]
        self.assertEqual(app.tx_action("extend", {"id": tid, "days": 2}, op, "")[0], 200)
        self.assertEqual(app.tx_get(tid)["expires"], e0 + 2 * 86400)
        self.assertEqual(app.tx_action("delete", {"id": tid}, op, "")[0], 403)
        self.assertEqual(app.tx_action("delete", {"id": tid}, admin, "")[0], 200)
        self.assertIn(t["remote_id"] if t.get("remote_id") else app.tx_get(tid)["remote_id"], self.fake.deleted)
        self.assertEqual(self._post(t["token"], b"pw=password-lunga")[0], 410)

    def test_validation_and_failures(self):
        self.assertEqual(app.tx_create({"provider": "nope", "name": "a", "size": 1}, "t")[0], 400)
        self.assertEqual(app.tx_create({"provider": "fake", "name": "a", "size": 2 * 1024 ** 3}, "t")[0], 400)
        self.assertEqual(app.tx_create({"provider": "fake", "name": "a", "size": 1, "password": "corta"}, "t")[0], 400)
        self.assertEqual(app.tx_create({"provider": "fake", "name": "a", "size": 1, "expires_days": 400}, "t")[0], 400)
        self.fake.fail = True
        tid = self._upload(b"x" * 100)
        self.assertEqual(app.tx_get(tid)["status"], "errore")
        self.assertTrue(os.path.exists(app.tx_path(tid)))              # resta per il nuovo tentativo
        self.fake.fail = False
        self.assertEqual(app.tx_action("retry", {"id": tid}, {"name": "o", "role": "operator"}, "")[0], 200)
        for _ in range(50):
            if app.tx_get(tid)["status"] == "attivo":
                break
            time.sleep(0.05)
        self.assertEqual(app.tx_get(tid)["status"], "attivo")

    def test_portal_rejects_everything_else(self):
        for p in ("/", "/api/transfers", "/t/inesistente", "/login", "/t/../api"):
            self.assertEqual(self._get(p)[0], 404, p)
        code, h, _ = self._get("/t/x" * 1)
        self.assertEqual(h["X-Robots-Tag"], "noindex, nofollow")
        self.assertIn("frame-ancestors 'none'", h["Content-Security-Policy"])
        tid = self._upload(b"q" * 10)
        t = app.tx_get(tid)
        self.assertEqual(self._get("/t/%s/f?k=1.9999999999.deadbeef" % t["token"])[1]["Content-Type"],
                         "text/html; charset=utf-8")

    def test_zip_multi_files(self):
        import zipfile
        a, b2 = os.urandom(70000), b"testo " * 5000
        data = a + b2
        files = [{"name": "cartella/a.bin", "size": len(a)}, {"name": "../b.txt", "size": len(b2)}]
        code, r = app.tx_create({"provider": "fake", "name": "pacco", "files": files, "expires_days": 2}, "tester")
        self.assertEqual(code, 200, r)
        import io
        tid = r["id"]
        self.assertEqual(app.tx_chunk(tid, 0, len(data), io.BytesIO(data))[0], 200)
        self.assertEqual(app.tx_complete(tid, "tester")[0], 200)
        for _ in range(100):
            if app.tx_get(tid)["status"] == "attivo":
                break
            time.sleep(0.05)
        t = app.tx_get(tid)
        self.assertEqual((t["status"], t["name"], t["orig_size"]), ("attivo", "pacco.zip", len(data)))
        z = zipfile.ZipFile(io.BytesIO(self.fake.store[t["remote_id"]]))
        self.assertEqual(z.namelist(), ["cartella/a.bin", "b.txt"])
        self.assertEqual((z.read("cartella/a.bin"), z.read("b.txt")), (a, b2))
        self.assertEqual(t["size"], len(self.fake.store[t["remote_id"]]))
        v = transfers.public_view(t)
        self.assertEqual(len(json.loads(t["remote_meta"])["zip_files"]), 2)
        self.assertIsNotNone(v["zip_ms"])

    def test_mail_body_renders(self):
        got = []
        orig = app.smtp_send
        app.smtp_send = lambda to, subj, text, body: got.append((to, subj, text, body))
        try:
            app.tx_mail({"name": "a<b>.zip", "size": 2048, "expires": 2000000000, "message": "ciao & grazie", "pw_hash": "x"},
                        {"email": "mario@ok.it", "token": "TOK123"})
        finally:
            app.smtp_send = orig
        to, subj, text, body = got[0]
        self.assertEqual(to, "mario@ok.it")
        self.assertIn("/t/TOK123", text)
        self.assertIn("a&lt;b&gt;.zip", body)
        self.assertIn("ciao &amp; grazie", body)
        self.assertIn("password", text)

    def test_recipients_personal_links(self):
        orig = transfers.check_email
        transfers.check_email = lambda e: ("dominio_inesistente", "no") if "bad" in e else ("ok", "ok")
        sent = []
        app.SMTP.update(host="smtp.test", **{"from": "mon@test"})
        orig_mail = app.tx_mail
        app.tx_mail = lambda t, r: sent.append(r["email"])
        try:
            self.assertEqual(app.tx_create({"provider": "fake", "name": "a", "size": 1,
                                            "recipients": "x@ok.it, y@bad.zz"}, "t")[0], 400)
            tid = self._upload(b"r" * 5000, recipients="Mario@ok.it; luca@ok.it mario@ok.it")
            self.assertEqual(sorted(sent), ["luca@ok.it", "mario@ok.it"])
            d = app.tx_detail(tid)
            self.assertEqual([r["email"] for r in d["recipients"]], ["mario@ok.it", "luca@ok.it"])
            with app.db() as c:
                tok = c.execute("SELECT token FROM transfer_recipients WHERE transfer_id=? AND email='luca@ok.it'",
                                (tid,)).fetchone()[0]
            self.assertEqual(self._get("/t/" + tok)[0], 200)
            code, h, _ = self._post(tok)
            self.assertEqual(code, 303)
            self.assertEqual(self._get(h["Location"])[2], b"r" * 5000)
            for _ in range(50):
                r = {x["email"]: x for x in app.tx_detail(tid)["recipients"]}
                if r["luca@ok.it"]["downloads"]:
                    break
                time.sleep(0.05)
            self.assertTrue(r["luca@ok.it"]["opened_ts"] and r["luca@ok.it"]["first_dl_ts"])
            self.assertIsNone(r["mario@ok.it"]["opened_ts"])
            self.assertIn("luca@ok.it", [x["recipient"] for x in app.tx_detail(tid)["downloads"]])
            self.assertEqual(app.tx_get(tid)["downloads"], 1)
            res = app.tx_action("resend", {"id": tid, "rid": r["mario@ok.it"]["id"]}, {"name": "o", "role": "operator"}, "")
            self.assertEqual(res, (200, {"ok": True, "sent": 1}))
        finally:
            transfers.check_email, app.tx_mail = orig, orig_mail
            app.SMTP.update(host="", **{"from": ""})

    def test_retention(self):
        tid = self._upload(b"k" * 10, retention_days=0)
        now = int(time.time())
        app.tx_set(tid, expires=now - 5)
        app.tx_maintenance()
        self.assertEqual(app.tx_get(tid)["status"], "eliminato")
        tid = self._upload(b"k" * 10, retention_days=30)
        app.tx_set(tid, expires=now - 10 * 86400)
        app.tx_maintenance()
        self.assertEqual(app.tx_get(tid)["status"], "scaduto")
        self.assertEqual(transfers.public_view(app.tx_get(tid))["purge_at"], now - 10 * 86400 + 30 * 86400)
        self.assertEqual(app.tx_action("retention", {"id": tid, "retention_days": 3}, {"name": "o", "role": "operator"}, "")[0], 200)
        app.tx_maintenance()
        self.assertEqual(app.tx_get(tid)["status"], "eliminato")
        self.assertEqual(app.tx_create({"provider": "fake", "name": "a", "size": 1, "retention_days": 4}, "t")[0], 400)

    def test_stats(self):
        self._upload(b"s" * 100)
        st = app.tx_stats()
        self.assertEqual(len(st["days"]), 30)
        self.assertTrue(any(p["provider"] == "fake" for p in st["providers"]))
        self.assertIn("bad_password", st["attempts"])

    def test_maintenance_expiry_and_purge(self):
        tid = self._upload(b"z" * 10)
        now = int(time.time())
        app.tx_set(tid, expires=now - 10)
        app.tx_maintenance()
        self.assertEqual(app.tx_get(tid)["status"], "scaduto")
        app.tx_set(tid, expires=now - (transfers.PURGE_AFTER_DAYS + 1) * 86400)
        app.tx_maintenance()
        t = app.tx_get(tid)
        self.assertEqual(t["status"], "eliminato")
        self.assertIn(t["remote_id"], self.fake.deleted)


if __name__ == "__main__":
    unittest.main()


import authx  # noqa: E402
import base64  # noqa: E402
import hashlib  # noqa: E402
import portal_users  # noqa: E402

SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")


def fake_pub():
    der = SPKI_PREFIX + b"\x04" + os.urandom(64)
    return base64.b64encode(der).decode(), hashlib.sha256(der).hexdigest()


def e2e_header(fps, size):
    b = lambda n: base64.b64encode(os.urandom(n)).decode()  # noqa: E731
    return {"v": 1, "alg": "ECDH-P256+HKDF-SHA256+AES-256-GCM", "cs": transfers.E2E_CT_CHUNK, "size": size,
            "prefix": b(8), "keys": [{"fp": fp, "epk": b(65), "salt": b(16), "iv": b(12), "wk": b(48)} for fp in fps]}


class DlUsersTest(unittest.TestCase):
    ADMIN = {"name": "admin", "role": "admin", "elevated": True}

    @classmethod
    def setUpClass(cls):
        app.init_db()
        cls.fake = FakeProvider()
        app.TX_PROV = {"fake": cls.fake}
        portal.PROV = {"minio": cls.fake, "fake": cls.fake}
        portal.DB_PATH = app.DB_PATH
        app.TX_RESERVE = 0
        portal_users.RESERVE = 0
        app.TX_PORTAL = "https://dl.test"
        srv = portal.ThreadingHTTPServer(("127.0.0.1", 0), portal.H)
        cls.port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()

    def req(self, method, path, data=None, headers=None, cookie=None, js=None):
        h = dict(headers or {})
        if cookie:
            h["Cookie"] = cookie
        if js is not None:
            data, h["Content-Type"], h["X-DL"] = json.dumps(js).encode(), "application/json", h.get("X-DL", "1")
        if isinstance(data, dict):
            data = urllib.parse.urlencode(data).encode()
        r = urllib.request.Request("http://127.0.0.1:%d%s" % (self.port, path), data=data, method=method, headers=h)

        class NoRedir(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        try:
            x = urllib.request.build_opener(NoRedir).open(r, timeout=5)
            return x.status, x.headers, x.read()
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read()

    def invite(self, email, quota=1):
        code, r = app.dl_action("invite", {"email": email, "quota_gb": quota}, self.ADMIN, "1.2.3.4")
        self.assertEqual(code, 200, r)
        self.assertFalse(r["mailed"])          # SMTP non configurato nei test: il link si copia a mano
        return r["link"].rsplit("/", 1)[1]

    def activate(self, email, pw="Una-Password-Lunga-42"):
        tok = self.invite(email)
        code, _, body = self.req("GET", "/invito/" + tok)
        self.assertEqual(code, 200)
        self.assertIn(b"<svg", body)
        with sqlite3_conn() as c:
            sec = c.execute("SELECT totp_secret FROM dl_users WHERE email=?", (email,)).fetchone()[0]
        code, _, body = self.req("POST", "/invito/" + tok, {"pw": pw, "pw2": pw, "code": "000000"})
        self.assertIn("Codice non valido".lower(), body.decode().lower())
        code, h, body = self.req("POST", "/invito/" + tok, {"pw": pw, "pw2": pw, "name": "Mario",
                                                            "code": authx.hotp(sec, int(authx.time.time() // 30))})
        self.assertEqual((code, h["Location"]), (303, "/area"), body.decode()[-300:])
        ck = h["Set-Cookie"]
        self.assertIn("HttpOnly", ck)
        self.assertIn("SameSite=Strict", ck)
        self.assertEqual(self.req("GET", "/invito/" + tok)[0], 410)     # invito monouso
        return ck.split(";")[0], sec

    def add_key(self, ck):
        pub, fp = fake_pub()
        code, _, b = self.req("POST", "/api/u/keys", cookie=ck, js={"pub": pub, "fp": fp, "label": "iPhone"})
        self.assertEqual(code, 200, b)
        return fp

    def test_invite_login_keys_quota_e2e(self):
        ck, sec = self.activate("mario@example.com")
        code, _, b = self.req("GET", "/api/u/me", cookie=ck)
        me = json.loads(b)
        self.assertEqual((code, me["email"], me["quota"], me["used"]), (200, "mario@example.com", 1024 ** 3, 0))
        self.assertEqual(self.req("GET", "/api/u/me")[0], 401)
        # CSRF: senza intestazione X-DL o da altra origine -> 403
        self.assertEqual(self.req("POST", "/api/u/keys", cookie=ck, js={}, headers={"X-DL": "0"})[0], 403)
        self.assertEqual(self.req("POST", "/api/u/keys", cookie=ck, js={}, headers={"Origin": "https://evil.test"})[0], 403)
        pub, fp = fake_pub()
        self.assertEqual(self.req("POST", "/api/u/keys", cookie=ck, js={"pub": pub, "fp": "0" * 64})[0], 400)
        self.assertEqual(self.req("POST", "/api/u/keys", cookie=ck, js={"pub": "AAAA", "fp": fp})[0], 400)
        fp_m = self.add_key(ck)
        ck2, _ = self.activate("laura@example.com")
        fp_l = self.add_key(ck2)
        code, _, b = self.req("POST", "/api/u/lookup", cookie=ck, js={"recipients": "laura@example.com, x@example.com"})
        res = json.loads(b)["results"]
        self.assertEqual([r["keys"][0]["fp"] if r["keys"] else None for r in res], [fp_l, None])
        # quota
        code, _, b = self.req("POST", "/api/u/tx/init", cookie=ck, js={"name": "big.bin", "size": 2 * 1024 ** 3})
        self.assertEqual(code, 413, b)
        # e2e: chiave estranea / destinatario senza chiave -> rifiutato
        size = 5000
        ct = transfers.e2e_ct_size(size)
        bad = self.req("POST", "/api/u/tx/init", cookie=ck, js={"name": "s.pdf", "size": ct, "recipients": "laura@example.com",
                                                                  "e2e": e2e_header([fake_pub()[1]], size)})
        self.assertEqual(bad[0], 400)
        self.assertEqual(self.req("POST", "/api/u/tx/init", cookie=ck, js={"name": "s.pdf", "size": ct + 1,
                         "recipients": "laura@example.com", "e2e": e2e_header([fp_l], size)})[0], 400)
        code, _, b = self.req("POST", "/api/u/tx/init", cookie=ck, js={"name": "s.pdf", "size": ct, "recipients": "laura@example.com",
                                                                      "e2e": e2e_header([fp_l], size), "expires_days": 3})
        self.assertEqual(code, 200, b)
        tid = json.loads(b)["id"]
        data = os.urandom(ct)
        self.assertEqual(self.req("POST", "/api/u/tx/chunk?id=%s&off=0" % tid, data=data, cookie=ck,
                                  headers={"X-DL": "1"})[0], 200)
        self.assertEqual(self.req("POST", "/api/u/tx/chunk?id=%s&off=0" % tid, data=data, cookie=ck2,
                                  headers={"X-DL": "1"})[0], 409)          # non e' suo
        self.assertEqual(self.req("POST", "/api/u/tx/complete", cookie=ck, js={"id": tid})[0], 200)
        self.assertEqual(app.tx_get(tid)["status"], "in_coda")
        app.tx_queue()
        for _ in range(50):
            if app.tx_get(tid)["status"] == "attivo":
                break
            time.sleep(0.05)
        t = app.tx_get(tid)
        self.assertEqual((t["status"], t["owner_dl"] is not None, t["created_by"]), ("attivo", True, "dl:mario@example.com"))
        me = json.loads(self.req("GET", "/api/u/me", cookie=ck)[2])
        self.assertEqual(me["used"], ct)
        # il destinatario lo vede tra i ricevuti, con il link personale cifrato
        recv = json.loads(self.req("GET", "/api/u/transfers", cookie=ck2)[2])["received"]
        self.assertEqual([r["id"] for r in recv], [tid])
        self.assertTrue(recv[0]["e2e"])
        code, h, body = self.req("GET", recv[0]["link"])
        self.assertEqual(code, 200)
        self.assertIn(b"data-header=", body)
        self.assertIn("script-src 'self'", h["Content-Security-Policy"])
        code, h, _ = self.req("POST", recv[0]["link"], {"pw": ""})
        self.assertEqual(code, 303)
        code, _, got = self.req("GET", h["Location"])
        self.assertEqual((code, got), (200, data))                         # il portale serve solo ciphertext
        self.assertEqual(self.req("GET", "/s/e2e.js")[0], 200)
        # admin: verifica chiave, sospensione chiude le sessioni
        uid = [u for u in app.dl_users_state()["users"] if u["email"] == "laura@example.com"][0]["id"]
        self.assertEqual(app.dl_action("verify-key", {"id": uid, "fp": fp_l}, self.ADMIN, "x")[0], 200)
        self.assertEqual(app.dl_action("suspend", {"id": uid}, self.ADMIN, "x")[0], 200)
        self.assertEqual(self.req("GET", "/api/u/me", cookie=ck2)[0], 401)
        mid = [u for u in app.dl_users_state()["users"] if u["email"] == "mario@example.com"][0]["id"]
        self.assertEqual(app.dl_action("delete", {"id": mid}, self.ADMIN, "x")[0], 409)   # ha invii presenti
        self.assertTrue(fp_m)

    def test_login_mfa_lockout_and_admin_e2e_check(self):
        ck, sec = self.activate("anna@example.com", "Altra-Password-Lunga-7")
        self.req("POST", "/esci", cookie=ck)
        self.assertEqual(self.req("GET", "/api/u/me", cookie=ck)[0], 401)
        ok = {"email": "anna@example.com", "pw": "Altra-Password-Lunga-7"}
        # stesso codice gia' usato all'attivazione: rifiutato (anti-replay)
        code, _, _ = self.req("POST", "/accedi", dict(ok, code=authx.hotp(sec, int(authx.time.time() // 30))))
        self.assertEqual(code, 401)
        code, h, _ = self.req("POST", "/accedi", dict(ok, code=authx.hotp(sec, int(authx.time.time() // 30) + 1)))
        self.assertEqual(code, 303)
        for _ in range(5):
            self.req("POST", "/accedi", dict(ok, pw="sbagliata", code="123456"))
        code, _, body = self.req("POST", "/accedi", dict(ok, code=authx.hotp(sec, int(authx.time.time() // 30) + 1)))
        self.assertEqual(code, 401)
        self.assertIn("bloccato", body.decode())
        # invio cifrato dall'admin: destinatario non registrato -> rifiutato
        size = 100
        code, r = app.tx_create({"provider": "fake", "name": "a.bin", "size": transfers.e2e_ct_size(size),
                                 "recipients": "nessuno@example.com", "e2e": e2e_header([fake_pub()[1]], size)}, "admin")
        self.assertEqual(code, 400, r)


def sqlite3_conn():
    import sqlite3
    return sqlite3.connect(app.DB_PATH)
