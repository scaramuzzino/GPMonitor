#!/usr/bin/env python3
"""Test di login, MFA obbligatorio, sessioni, ruoli e gestione utenti (server HTTP reale su DB temporaneo)."""
import json
import os
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
_TMP = tempfile.mkdtemp(prefix="gpmon-auth-")
os.environ["MON_DATA_DIR"] = _TMP
import authx  # noqa: E402
import app  # noqa: E402


class _Clock:
    off = 0

    @classmethod
    def time(cls):
        return time.time() + cls.off


authx.time = _Clock


def code(secret):
    """Codice TOTP valido e mai usato: ogni chiamata avanza di 30 s."""
    _Clock.off += 30
    return authx.hotp(secret, int(_Clock.time() // 30))


class Client:
    def __init__(self, base):
        self.base, self.cookie = base, None

    def req(self, method, path, body=None, headers=None):
        h = {"Content-Type": "application/json"}
        if self.cookie:
            h["Cookie"] = self.cookie
        h.update(headers or {})
        data = json.dumps(body).encode() if body is not None else None
        r = urllib.request.Request(self.base + path, data=data, headers=h, method=method)
        try:
            resp = urllib.request.urlopen(r)
        except urllib.error.HTTPError as e:
            resp = e
        sc = resp.headers.get("Set-Cookie")
        if sc:
            v = sc.split(";")[0]
            self.cookie = v if v.split("=", 1)[1] else None
        raw = resp.read()
        try:
            return resp.status, json.loads(raw or b"{}"), resp.headers
        except ValueError:
            return resp.status, {}, resp.headers

    def post(self, path, body=None, **kw):
        return self.req("POST", path, body or {}, **kw)

    def get(self, path):
        return self.req("GET", path)


class TestAuth(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.init_db()
        app.load_users()
        cls.srv = app.ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = "http://127.0.0.1:%d" % cls.srv.server_address[1]
        cls.secrets = {}

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        app._ip_fails.clear()

    def _login(self, un, pw, secret=None):
        c = Client(self.base)
        st, j, _ = c.post("/api/login", {"username": un, "password": pw})
        self.assertEqual(st, 200, j)
        if j["stage"] == "setup":
            secret = j["secret"]
            st, j, _ = c.post("/api/login/step", {"challenge": j["challenge"], "code": code(secret)})
            self.assertEqual(j["stage"], "recovery")
            st, j, _ = c.post("/api/login/step", {"challenge": j["challenge"], "ack": True})
        elif j["stage"] == "mfa":
            st, j, _ = c.post("/api/login/step", {"challenge": j["challenge"], "code": code(secret)})
        return c, j, secret

    def _bootstrap(self):
        if "admin" in self.secrets:
            return
        c = Client(self.base)
        st, j, _ = c.post("/api/register", {"username": "alice", "password": "corta"})
        self.assertEqual(st, 400)
        st, j, _ = c.post("/api/register", {"username": "alice", "password": "Marmotta-Viola-Treno-42"})
        self.assertEqual((st, j["stage"]), (200, "setup"))
        self.assertIn("<svg", j["qr"])
        sec = j["secret"]
        st, j2, _ = c.post("/api/login/step", {"challenge": j["challenge"], "code": "000000"})
        self.assertEqual(st, 401)
        self.assertEqual(j2["left"], 4)
        st, j2, _ = c.post("/api/login/step", {"challenge": j["challenge"], "code": code(sec)})
        self.assertEqual(len(j2["codes"]), 10)
        self.__class__.recovery = j2["codes"]
        self.assertEqual(c.get("/api/me")[0], 401)          # niente sessione prima della fine
        st, j3, _ = c.post("/api/login/step", {"challenge": j["challenge"], "ack": True})
        self.assertEqual((st, j3["stage"]), (200, "done"))
        st, me, _ = c.get("/api/me")
        self.assertEqual((me["name"], me["role"], me["mfa"]), ("alice", "admin", True))
        self.secrets["admin"] = sec
        self.__class__.admin = c

    def test_01_bootstrap_and_register_closed(self):
        self._bootstrap()
        st, j, _ = Client(self.base).post("/api/register", {"username": "intruso", "password": "Marmotta-Viola-Treno-43"})
        self.assertEqual(st, 403)

    def test_02_totp_replay_and_recovery_once(self):
        self._bootstrap()
        c = Client(self.base)
        st, j, _ = c.post("/api/login", {"username": "alice", "password": "Marmotta-Viola-Treno-42"})
        self.assertEqual(j["stage"], "mfa")
        used = authx.hotp(self.secrets["admin"], app.USERS["alice"]["meta"]["totp_last"])
        st, j2, _ = c.post("/api/login/step", {"challenge": j["challenge"], "code": used})
        self.assertEqual(st, 401)                        # codice già usato: rifiutato
        st, j2, _ = c.post("/api/login/step", {"challenge": j["challenge"], "recovery": self.recovery[0]})
        self.assertEqual(j2["stage"], "done")
        c2 = Client(self.base)
        st, j, _ = c2.post("/api/login", {"username": "alice", "password": "Marmotta-Viola-Treno-42"})
        st, j2, _ = c2.post("/api/login/step", {"challenge": j["challenge"], "recovery": self.recovery[0]})
        self.assertEqual(st, 401)                        # codice di recupero monouso
        self.assertEqual(len(app.USERS["alice"]["meta"]["recovery"]), 9)
        app.USERS["alice"]["meta"]["failed"] = 0

    def test_03_lockout_after_five(self):
        self._bootstrap()
        st, j, _ = self.admin.post("/api/users/create", {"username": "luca", "role": "viewer"})
        self.assertEqual(st, 200, j)
        c = Client(self.base)
        for _ in range(5):
            st, _, _ = c.post("/api/login", {"username": "luca", "password": "sbagliata-123456"})
            self.assertEqual(st, 401)
        st, j, _ = c.post("/api/login", {"username": "luca", "password": "sbagliata-123456"})
        self.assertEqual(st, 423)
        st, j, _ = self.admin.post("/api/users/unlock", {"username": "luca"})
        self.assertEqual(st, 200)
        self.assertFalse(app.USERS["luca"]["meta"].get("locked_until"))

    def test_04_new_user_full_flow_and_roles(self):
        self._bootstrap()
        st, j, _ = self.admin.post("/api/users/create", {"username": "opera", "role": "operator",
                                                         "full_name": "Op Era", "email": "op@example.com"})
        tmp = j["temp_password"]
        c = Client(self.base)
        st, j, _ = c.post("/api/login", {"username": "opera", "password": tmp})
        sec = j["secret"]
        st, j, _ = c.post("/api/login/step", {"challenge": j["challenge"], "code": code(sec)})
        st, j, _ = c.post("/api/login/step", {"challenge": j["challenge"], "ack": True})
        self.assertEqual(j["stage"], "password")         # password temporanea: cambio obbligato
        st, j2, _ = c.post("/api/login/step", {"challenge": j["challenge"], "new_password": "opera-troppo"})
        self.assertEqual(st, 400)
        st, j2, _ = c.post("/api/login/step", {"challenge": j["challenge"], "new_password": "Gabbiano-Rosso-Faro-77"})
        self.assertEqual(j2["stage"], "done")
        self.assertEqual(c.post("/api/settings", {})[0], 403)
        self.assertEqual(c.post("/api/remediation/config", {})[0], 403)
        self.assertEqual(c.post("/api/users/create", {"username": "x1x"})[0], 403)
        self.assertNotEqual(c.post("/api/remediation/run", {"dry": True})[0], 403)
        self.assertEqual(c.get("/api/users")[0], 403)
        self.assertEqual(c.get("/api/auth/audit")[0], 403)
        self.__class__.op = (c, sec)

    def test_05_viewer_read_only(self):
        self._bootstrap()
        st, j, _ = self.admin.post("/api/users/create", {"username": "guarda", "role": "viewer"})
        tmp = j["temp_password"]
        c = Client(self.base)
        st, j, _ = c.post("/api/login", {"username": "guarda", "password": tmp})
        sec = j["secret"]
        st, j, _ = c.post("/api/login/step", {"challenge": j["challenge"], "code": code(sec)})
        st, j, _ = c.post("/api/login/step", {"challenge": j["challenge"], "ack": True})
        st, j, _ = c.post("/api/login/step", {"challenge": j["challenge"], "new_password": "Pioggia-Lenta-Valle-19"})
        self.assertEqual(c.get("/api/me")[1]["role"], "viewer")
        for p in ("/api/action", "/api/remediation/run", "/api/ai/analyze", "/api/hosts"):
            self.assertEqual(c.post(p, {})[0], 403, p)
        self.assertEqual(c.post("/api/me/profile", {"full_name": "Guardia"})[0], 200)
        st, j, _ = c.post("/api/me/recovery", {"code": code(sec)})
        self.assertEqual(len(j["codes"]), 10)

    def test_06_elevation_required(self):
        self._bootstrap()
        with sqlite3.connect(app.DB_PATH) as cx:
            cx.execute("UPDATE sessions SET elevated_until=0")
        st, j, _ = self.admin.post("/api/users/create", {"username": "nuovo1", "role": "viewer"})
        self.assertEqual((st, j.get("elevate")), (403, True))
        self.assertEqual(self.admin.post("/api/auth/elevate", {"code": "123456"})[0], 401)
        app.USERS["alice"]["meta"]["failed"] = 0
        self.assertEqual(self.admin.post("/api/auth/elevate", {"code": code(self.secrets["admin"])})[0], 200)
        self.assertEqual(self.admin.post("/api/users/create", {"username": "nuovo1", "role": "viewer"})[0], 200)

    def test_07_reset_mfa_and_disable_revoke_sessions(self):
        self._bootstrap()
        self.assertTrue(hasattr(self, "op"))
        c, _ = self.op
        self.assertEqual(c.get("/api/me")[0], 200)
        self.assertEqual(self.admin.post("/api/users/reset-mfa", {"username": "opera"})[0], 200)
        self.assertEqual(c.get("/api/me")[0], 401)
        st, j, _ = Client(self.base).post("/api/login", {"username": "opera", "password": "Gabbiano-Rosso-Faro-77"})
        self.assertEqual(j["stage"], "setup")            # al prossimo accesso riconfigura l'MFA
        self.assertEqual(self.admin.post("/api/users/disable", {"username": "opera"})[0], 200)
        st, j, _ = Client(self.base).post("/api/login", {"username": "opera", "password": "Gabbiano-Rosso-Faro-77"})
        self.assertEqual(st, 403)
        self.assertEqual(self.admin.post("/api/users/disable", {"username": "alice"})[0], 400)
        self.assertEqual(self.admin.post("/api/users/update", {"username": "alice", "role": "viewer"})[0], 400)

    def test_08_sessions_revoke_audit_origin(self):
        self._bootstrap()
        c, _, _ = self._login("alice", "Marmotta-Viola-Treno-42", self.secrets["admin"])
        st, j, _ = self.admin.get("/api/auth/sessions")
        other = [s for s in j["sessions"] if s["user"] == "alice" and not s["current"]]
        self.assertTrue(other)
        for s in other:
            self.assertEqual(self.admin.post("/api/auth/revoke", {"id": s["id"]})[0], 200)
        self.assertEqual(c.get("/api/me")[0], 401)
        st, j, _ = self.admin.get("/api/auth/audit")
        acts = {e["action"] for e in j["events"]}
        for a in ("bootstrap_admin", "mfa_enrolled", "login_ok", "login_fail", "account_locked",
                  "recovery_used", "user_created", "user_reset_mfa", "session_revoked", "mfa_confirmed"):
            self.assertIn(a, acts)
        st, _, _ = self.admin.post("/api/logout", {}, headers={"Origin": "https://evil.example"})
        self.assertEqual(st, 403)
        st, _, h = self.admin.get("/api/me")
        self.assertEqual(h.get("X-Frame-Options"), "DENY")
        self.assertEqual(h.get("Cache-Control"), "no-store")

    def test_09_legacy_user_migration(self):
        self._bootstrap()
        salt = "ab" * 16
        app.USERS["vecchio"] = {"salt": salt, "hash": authx.hash_pw("corta123", salt, 200_000),
                                "role": "user", "status": "active", "created": 1, "meta": {}}
        app.save_users()
        app.load_users()
        self.assertEqual(app.USERS["vecchio"]["role"], "viewer")
        st, j, _ = Client(self.base).post("/api/login", {"username": "vecchio", "password": "corta123"})
        self.assertEqual(j["stage"], "setup")
        m = app.USERS["vecchio"]["meta"]
        self.assertTrue(m["must_change"])
        self.assertEqual(m["iters"], authx.PBKDF_ITERS)   # rehash a 600k
        self.assertEqual(app.SESSION_TTL, 12 * 3600)

    def test_10_logout(self):
        self._bootstrap()
        c, _, _ = self._login("alice", "Marmotta-Viola-Treno-42", self.secrets["admin"])
        self.assertEqual(c.post("/api/logout")[0], 200)
        self.assertIsNone(c.cookie)


class TestAuthx(unittest.TestCase):
    def test_rfc6238(self):
        import base64
        s = base64.b32encode(b"12345678901234567890").decode()
        self.assertEqual(authx.hotp(s, 1), "287082")

    def test_password_policy(self):
        self.assertIsNotNone(authx.pw_problem("short"))
        self.assertIsNotNone(authx.pw_problem("mario-rossi-lunga", "mario"))
        self.assertIsNotNone(authx.pw_problem("aaaaaaaaaaaaaaa"))
        self.assertIsNone(authx.pw_problem("Marmotta-Viola-Treno-42", "alice"))

    def test_qr_structure(self):
        m = authx.qr_matrix(authx.otpauth_uri(authx.totp_new_secret(), "alice"))
        n = len(m)
        self.assertEqual((n - 17) % 4, 0)
        for y, x in ((0, 0), (0, n - 7), (n - 7, 0)):     # tre finder pattern
            self.assertEqual([m[y][x + i] for i in range(7)], [1] * 7)


if __name__ == "__main__":
    unittest.main()
