#!/usr/bin/env python3
"""
gp-monitor collector + web.
- Interroga i server via SSH (chiave dedicata, comando forzato = sola sonda).
- Calcola i rate dai contatori (rete, pacchetti droppati dal firewall).
- Salva una storia compatta in SQLite con retention limitata.
- Espone /api/latest, /api/history e la dashboard su una porta bindata su rete fidata.
Solo stdlib.
"""
import base64
import hashlib
import hmac
import html
import json
import math
import os
import re
import secrets
import sqlite3
import statistics
import subprocess
import tempfile
import shutil
import urllib.request
import urllib.parse
import threading
import concurrent.futures
import ipaddress
import sys
import time
import xml.etree.ElementTree as ET
from collections import deque
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse, parse_qs
# Security Activity Index engine (funzioni pure, testabili senza DB/SSH)
import authx
import portal_users
import fleet_agents
import fleet_kpi
import fleet_report
import transfers
import remediation
from sai_engine import (
    SAI_WEIGHTS, SECURITY_THRESHOLDS, SAI_HYSTERESIS, SENSITIVE_PORTS,
    safe_rate as _safe_rate, baseline_values as _baseline_values,
    normalized_ratio as _normalized_ratio, sai_score as _sai_score_impl,
    classify_state as _classify_state_impl,
)

# ---------------------------------------------------------------- versione
VERSION = "v4.5"
BUILD_DATE = "2026-08-30 16:45"
AUTHOR = "Stefano Scaramuzzino"
REPORT_EMAIL = os.environ.get("MON_REPORT_EMAIL", "")


# ---------------------------------------------------------------- config
def parse_hosts(spec):
    # formato: "nome1=utente@host1,nome2=utente@host2" (host = IP o hostname raggiungibile in SSH)
    hosts = []
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk or "=" not in chunk:
            continue
        name, target = chunk.split("=", 1)
        hosts.append((name.strip(), target.strip()))
    return hosts


ENV_HOSTS = parse_hosts(os.environ.get("MON_HOSTS", ""))
BIND = os.environ.get("MON_BIND", "127.0.0.1:8888")
INTERVAL = int(os.environ.get("MON_INTERVAL", "15"))
RETENTION_H = int(os.environ.get("MON_RETENTION_HOURS", "48"))
SSH_KEY = os.environ.get("MON_SSH_KEY", "/app/ssh/monitor_ed25519")
ACTION_KEY = os.environ.get("MON_ACTION_KEY", "/app/ssh/action_ed25519")  # canale CONTROLLO (whitelist)
# remediation notturna: chiave SEPARATA, lato host "gpmon-action.py --remediate-only" (solo playbook)
REMEDIATE_KEY = os.environ.get("MON_REMEDIATE_KEY", "/app/ssh/remediate_ed25519")
REM_HOUR = int(os.environ.get("MON_REMEDIATE_HOUR", "3"))            # ora locale della notturna
CI_CONTAINER_RE = re.compile(r"^runner-[a-z0-9]+-project-\d+-concurrent-\d+")  # job GitLab Runner effimeri
# GitLab: analisi codice/README/SBOM per progetto (clona da factory con token dedicato)
GITLAB_URL = os.environ.get("MON_GITLAB_URL", "").replace("https://", "").replace("http://", "").strip("/")
# scheduler: rigenera automaticamente metriche codice + SBOM/CVE di ogni progetto (cadenza giornaliera)
METRICS_INTERVAL_H = int(os.environ.get("MON_METRICS_INTERVAL_H", "24"))


def _gitlab_token():
    if not GITLAB_URL:
        return ""   # integrazione GitLab disattivata finche' MON_GITLAB_URL non e' impostato
    tok = os.environ.get("MON_GITLAB_TOKEN", "").strip()
    if not tok:
        f = os.environ.get("MON_GITLAB_TOKEN_FILE", "/app/ssh/gitlab_token")
        try:
            tok = open(f).read().strip()
        except Exception:
            tok = ""
    return tok
DATA_DIR = os.environ.get("MON_DATA_DIR", "/app/data")
# --- scansione nmap (agentless, on-premise) ---
# ---- Analisi AI della flotta (KPI giornalieri + agenti LLM opzionali, endpoint OpenAI-compatibile)
AI_ENABLED = os.environ.get("MON_AI", "1") not in ("0", "false", "no", "")
AI_LLM_URL = os.environ.get("MON_AI_LLM_URL", "").strip()          # es. https://llm.example.org/v1 (vuoto = solo regole)
AI_LLM_MODEL = os.environ.get("MON_AI_LLM_MODEL", "").strip()
AI_LLM_KEY = os.environ.get("MON_AI_LLM_KEY", "").strip()
AI_LLM_VERIFY_SSL = os.environ.get("MON_AI_LLM_VERIFY_SSL", "1") not in ("0", "false", "no", "")
AI_HOUR = int(os.environ.get("MON_AI_HOUR", "6"))                  # ora locale (MON_TZ) dell'analisi giornaliera
FLEET_RETENTION_DAYS = int(os.environ.get("MON_FLEET_RETENTION_DAYS", "400"))
try:
    from zoneinfo import ZoneInfo
    LOCAL_TZ = ZoneInfo(os.environ.get("MON_TZ", "UTC"))
except Exception:
    LOCAL_TZ = timezone.utc
NMAP_ENABLED = os.environ.get("MON_NMAP", "1") not in ("0", "false", "no", "")
NMAP_INTERVAL_H = int(os.environ.get("MON_NMAP_INTERVAL_HOURS", "6"))   # rescan automatico ogni N ore
NMAP_ERROR_RETRY_S = int(os.environ.get("MON_NMAP_ERROR_RETRY_S", "900"))  # uno scan FALLITO riprova dopo N s (non aspetta l'intervallo pieno)
NMAP_TOP_PORTS = int(os.environ.get("MON_NMAP_TOP_PORTS", "1000"))      # profondità standard
NMAP_DEEP = os.environ.get("MON_NMAP_DEEP", "0") not in ("0", "false", "no", "")  # tutte le 65535 porte
# NB: vulners interroga vulners.com via internet (CPE->CVE) -> NON è più on-premise
NMAP_VULN = os.environ.get("MON_NMAP_VULN", "0") not in ("0", "false", "no", "")
# tetto CVE per porta (0 = nessun tetto -> conteggi onesti; >0 = limita per payload)
NMAP_VULN_CAP = int(os.environ.get("MON_NMAP_VULN_CAP", "0"))
# --- Security Activity Dashboard (SAI) ---
# Retention degli eventi security (coerente con le metriche). Configurabile.
SECURITY_RETENTION_H = int(os.environ.get("MON_SECURITY_RETENTION_HOURS", "48"))
DB_PATH = os.path.join(DATA_DIR, "metrics.db")
KNOWN_HOSTS = os.path.join(DATA_DIR, "known_hosts")
HOSTS_FILE = os.path.join(DATA_DIR, "hosts.json")
USERS_FILE = os.path.join(DATA_DIR, "users.json")
HERE = os.path.dirname(os.path.abspath(__file__))
PROBE_LOCAL = os.path.join(HERE, "monitor-probe.py")

BIND_HOST, _, BIND_PORT = BIND.partition(":")
BIND_PORT = int(BIND_PORT or "8888")

# validazione input della config
NAME_RE = re.compile(r"^[A-Za-z0-9 _.-]{1,32}$")
TARGET_RE = re.compile(r"^[A-Za-z0-9._-]+@[A-Za-z0-9._:-]{2,}$")
USER_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
FORCED_CMD = "/usr/local/bin/monitor-probe.py"

# ---------------------------------------------------------------- auth
SESSION_TTL = int(os.environ.get("MON_SESSION_HOURS", "12")) * 3600       # durata massima sessione
SESSION_IDLE = int(os.environ.get("MON_SESSION_IDLE_MIN", "120")) * 60    # scadenza per inattività
ELEVATE_S = 600            # finestra "conferma MFA" per le azioni sensibili
LOCK_AFTER = 5             # tentativi falliti prima del blocco account
LOCK_S = 15 * 60
CHALLENGE_S = 300          # tempo per completare il secondo fattore
IP_MAX_FAILS, IP_WINDOW = 20, 900
COOKIE = "gpmon_session"
ROLES = ("admin", "operator", "viewer")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,120}\.[A-Za-z]{2,}$")
# POST consentiti all'operatore (operatività sulla flotta, non configurazione/utenti)
OPERATOR_POST = ("/api/action", "/api/ai/analyze", "/api/fleet-op", "/api/scan", "/api/gitlab/analyze",
                 "/api/gitlab/sbom", "/api/backup-", "/api/maintenance", "/api/remediation/run",
                 "/api/remediation/decide", "/api/transfers/")
SELF_POST = ("/api/logout", "/api/me/", "/api/auth/elevate", "/api/auth/revoke")
_users_lock = threading.RLock()
USERS = {}      # username -> {salt, hash, role, status, created, meta{mfa,totp,recovery,...}}
_challenges = {}   # token -> secondo fattore in corso
_ip_fails = {}
SECRET = b""    # chiave per firmare i cookie di sessione (persistita)

# ---------------------------------------------------------------- state
_lock = threading.Lock()
_latest = {}   # name -> enriched snapshot (dict) or {"error": ...}
_prev = {}     # name -> (ts, {counters}) per il calcolo dei rate
HOSTS = []     # [(name, target)] — lista viva, modificabile a caldo dalla config
HOST_DESCR = {}  # name -> descrizione libera del server (editabile da Config)
HOST_PROVIDER = {}  # name -> provider (hetzner/ovh/aws/...) per l'icona in dashboard
# provider ammessi per l'icona in dashboard (slug minuscolo); "" = nessuno
PROVIDERS = {"hetzner", "ovh", "aws", "gcp", "azure", "scaleway", "contabo", "digitalocean", "other"}
_scan_lock = threading.Lock()
_scans_running = set()   # nomi host con una scansione nmap in corso

# ---------------------------------------------------------------- Security Activity Index (SAI)
# SAI = Security Activity Index: intensita' (0-100) dell'attivita' di sicurezza
# anomala osservata sull'host nel periodo corrente. NON e' probabilita' di
# compromissione, NON e' risk score, NON e' CVSS severity. Rappresenta solo
# quanto l'attivita' osservata si discosta dalla baseline dell'host.
# Costanti e funzioni pure in sai_engine.py (importato sopra) per test isolati.
# Deduplicazione eventi: cooldown per non generare un evento ogni 15s durante
# lo stesso attacco. Tipo evento -> secondi di cooldown.
EVENT_COOLDOWN_S = {
    "firewall_spike": 300,
    "ssh_failed_spike": 300,
    "ssh_invalid_spike": 300,
    "fail2ban_ban": 300,
    "new_listen_port": 3600,       # una volta per porta
    "removed_listen_port": 3600,
    "new_inbound_peer": 3600,
    "new_outbound_peer": 3600,
    "connection_spike": 300,
    "scan_exposure_change": 3600,
    "cve_change": 3600,
    "host_security_unknown": 900,
}
# Stato security per-host in memoria (non persistito: ricalcolato a caldo).
# _sec_state[host] = {"state": str, "sai": int, "below_count": int, "last_event_ts": {type: ts}}
_sec_state = {}
_sec_lock = threading.Lock()


def save_hosts():
    """Riscrive la tabella hosts in SQLite (poche righe: delete+insert in transazione)."""
    now = int(time.time())
    with db() as c:
        c.execute("DELETE FROM hosts")
        c.executemany(
            "INSERT INTO hosts (name, target, added, descr, provider) VALUES (?,?,?,?,?)",
            [(n, t, now, HOST_DESCR.get(n), HOST_PROVIDER.get(n)) for n, t in HOSTS],
        )


def _migrate_json(path):
    """Se esiste un vecchio file JSON, lo legge e lo rinomina .migrated (una volta)."""
    try:
        with open(path) as f:
            d = json.load(f)
        os.replace(path, path + ".migrated")
        return d
    except Exception:
        return None


def load_hosts():
    """Carica gli host da SQLite; migra da hosts.json e altrimenti semina da MON_HOSTS."""
    global HOSTS, HOST_DESCR, HOST_PROVIDER
    with db() as c:
        rows = c.execute("SELECT name, target, descr, provider FROM hosts ORDER BY rowid").fetchall()
    HOSTS = [(r["name"], r["target"]) for r in rows]
    HOST_DESCR = {r["name"]: r["descr"] for r in rows if r["descr"]}
    HOST_PROVIDER = {r["name"]: r["provider"] for r in rows if r["provider"]}
    if not HOSTS:  # DB vuoto: prova a migrare il vecchio hosts.json
        arr = _migrate_json(HOSTS_FILE)
        if arr:
            HOSTS = [(h["name"], h["target"]) for h in arr if h.get("name") and h.get("target")]
    if not HOSTS:
        HOSTS = list(ENV_HOSTS)
    save_hosts()


def read_pubkey():
    try:
        with open(SSH_KEY + ".pub") as f:
            return f.read().strip()
    except Exception:
        return None


def read_probe_src():
    try:
        with open(PROBE_LOCAL) as f:
            return f.read()
    except Exception:
        return None


# --- utenti / sessioni --------------------------------------------------
def save_users():
    """Riscrive utenti + segreto di firma in SQLite (delete+insert in transazione)."""
    with db() as c:
        c.execute("DELETE FROM users")
        c.executemany(
            "INSERT INTO users (username,salt,hash,role,status,created,meta) VALUES (?,?,?,?,?,?,?)",
            [(un, r["salt"], r["hash"], r["role"], r["status"], r.get("created"),
              json.dumps(r.get("meta") or {})) for un, r in USERS.items()],
        )
        c.execute("INSERT OR REPLACE INTO kv (k, v) VALUES ('secret', ?)", (SECRET.decode(),))


def load_users():
    """Carica utenti + segreto da SQLite; migra da users.json e genera il segreto se assente."""
    global USERS, SECRET
    with db() as c:
        rows = c.execute("SELECT username,salt,hash,role,status,created,meta FROM users").fetchall()
        secrow = c.execute("SELECT v FROM kv WHERE k='secret'").fetchone()
    USERS = {r["username"]: {"salt": r["salt"], "hash": r["hash"], "role": r["role"],
                             "status": r["status"], "created": r["created"],
                             "meta": json.loads(r["meta"] or "{}")} for r in rows}
    for r in USERS.values():
        if r.get("role") == "user":      # vecchio ruolo -> sola lettura
            r["role"] = "viewer"
    SECRET = secrow["v"].encode() if secrow and secrow["v"] else b""
    if not USERS and not SECRET:  # DB vuoto: prova a migrare il vecchio users.json
        d = _migrate_json(USERS_FILE)
        if d:
            USERS = d.get("users", {}) or {}
            sec = d.get("secret")
            SECRET = sec.encode() if sec else b""
    if not SECRET:
        SECRET = secrets.token_hex(32).encode()
    save_users()  # persiste segreto/migrazione


def set_setting(k, v):
    with db() as c:
        c.execute("INSERT OR REPLACE INTO kv (k, v) VALUES (?, ?)", (k, v))


def load_settings():
    """Impostazioni runtime persistite in kv. Al primo avvio semina da env; poi
    sono modificabili a caldo da /api/settings (nessun restart)."""
    global NMAP_VULN, REPORT_EMAIL, NMAP_INTERVAL_H, NMAP_ERROR_RETRY_S
    with db() as c:
        row = c.execute("SELECT v FROM kv WHERE k='nmap_vuln'").fetchone()
        rowe = c.execute("SELECT v FROM kv WHERE k='report_email'").fetchone()
        rowi = c.execute("SELECT v FROM kv WHERE k='nmap_interval_hours'").fetchone()
        rowr = c.execute("SELECT v FROM kv WHERE k='nmap_error_retry_s'").fetchone()
    if row is None:
        set_setting("nmap_vuln", "1" if NMAP_VULN else "0")  # semina dal default env
    else:
        NMAP_VULN = (row["v"] == "1")
    if rowe is None:
        set_setting("report_email", REPORT_EMAIL)             # semina dal default env
    elif rowe["v"]:
        REPORT_EMAIL = rowe["v"]
    if rowi is None:
        set_setting("nmap_interval_hours", str(NMAP_INTERVAL_H))
    else:
        try:
            NMAP_INTERVAL_H = max(1, min(168, int(rowi["v"])))  # 1h..7gg
        except (TypeError, ValueError):
            pass
    if rowr is None:
        set_setting("nmap_error_retry_s", str(NMAP_ERROR_RETRY_S))
    else:
        try:
            NMAP_ERROR_RETRY_S = max(60, min(86400, int(rowr["v"])))  # 1min..1gg
        except (TypeError, ValueError):
            pass


def hash_pw(pw, salt_hex):
    return authx.hash_pw(pw, salt_hex)


def make_user(username, pw, role, status, **meta):
    salt = secrets.token_hex(16)
    USERS[username] = {
        "salt": salt, "hash": authx.hash_pw(pw, salt),
        "role": role, "status": status, "created": int(time.time()),
        "meta": dict(meta, iters=authx.PBKDF_ITERS, pw_changed=int(time.time())),
    }


def check_pw(rec, pw):
    return authx.check_pw(rec, pw)


def umeta(rec):
    return rec.setdefault("meta", {})


def set_password(rec, pw, must_change=False):
    salt = secrets.token_hex(16)
    rec["salt"], rec["hash"] = salt, authx.hash_pw(pw, salt)
    m = umeta(rec)
    m.update(iters=authx.PBKDF_ITERS, must_change=bool(must_change), pw_changed=int(time.time()))


def role_allows(role, path):
    if role == "admin":
        return True
    if any(path.startswith(p) for p in SELF_POST):
        return True
    return role == "operator" and any(path.startswith(p) for p in OPERATOR_POST)


def audit(actor, action, target="", ip="", ok=True, detail=""):
    now = int(time.time())
    try:
        with db() as c:
            c.execute("INSERT INTO auth_audit (ts,actor,action,target,ip,ok,detail) VALUES (?,?,?,?,?,?,?)",
                      (now, actor or "", action, target or "", ip or "", 1 if ok else 0, (detail or "")[:500]))
            if now % 50 == 0:
                c.execute("DELETE FROM auth_audit WHERE ts < ?", (now - 365 * 86400,))
    except Exception as e:
        print("[auth] audit non scritto:", e, flush=True)


def ip_fail(ip):
    now = time.time()
    _ip_fails[ip] = [t for t in _ip_fails.get(ip, []) if t > now - IP_WINDOW] + [now]


def ip_blocked(ip):
    return len([t for t in _ip_fails.get(ip, []) if t > time.time() - IP_WINDOW]) >= IP_MAX_FAILS


def user_fail(rec, un, ip, why):
    """Conta un fallimento (password o MFA); al quinto blocca l'account per LOCK_S."""
    m = umeta(rec)
    m["failed"] = int(m.get("failed") or 0) + 1
    if m["failed"] >= LOCK_AFTER:
        m["locked_until"], m["failed"] = int(time.time()) + LOCK_S, 0
        audit(un, "account_locked", un, ip, False, "%d tentativi falliti (%s)" % (LOCK_AFTER, why))
    save_users()


def challenge_new(un, stage, **kw):
    now = time.time()
    for k in [k for k, v in _challenges.items() if v["exp"] < now]:
        _challenges.pop(k, None)
    tok = secrets.token_urlsafe(32)
    _challenges[tok] = dict(user=un, stage=stage, exp=now + CHALLENGE_S, tries=0, **kw)
    return tok


def _sid(tok):
    return hashlib.sha256(tok.encode()).hexdigest()


def sess_create(un, ip, ua):
    tok, now = secrets.token_urlsafe(32), int(time.time())
    with db() as c:
        c.execute("DELETE FROM sessions WHERE expires < ? OR last_seen < ?", (now, now - SESSION_IDLE))
        c.execute("INSERT INTO sessions (id,username,created,last_seen,expires,ip,ua,elevated_until) "
                  "VALUES (?,?,?,?,?,?,?,?)", (_sid(tok), un, now, now, now + SESSION_TTL, ip,
                                               (ua or "")[:200], now + ELEVATE_S))
    return tok


def sess_lookup(tok):
    if not tok or len(tok) > 128:
        return None
    sid, now = _sid(tok), int(time.time())
    with db() as c:
        r = c.execute("SELECT * FROM sessions WHERE id=?", (sid,)).fetchone()
        if not r:
            return None
        if r["expires"] < now or r["last_seen"] + SESSION_IDLE < now:
            c.execute("DELETE FROM sessions WHERE id=?", (sid,))
            return None
        if now - r["last_seen"] >= 60:
            c.execute("UPDATE sessions SET last_seen=? WHERE id=?", (now, sid))
        return dict(r)


def sess_revoke(username, except_sid=None):
    with db() as c:
        if except_sid:
            return c.execute("DELETE FROM sessions WHERE username=? AND id<>?", (username, except_sid)).rowcount
        return c.execute("DELETE FROM sessions WHERE username=?", (username,)).rowcount


def sess_list(username=None):
    now = int(time.time())
    with db() as c:
        q = "SELECT * FROM sessions WHERE expires>=? AND last_seen>=?"
        args = [now, now - SESSION_IDLE]
        if username:
            q += " AND username=?"
            args.append(username)
        rows = c.execute(q + " ORDER BY last_seen DESC", args).fetchall()
    return [{"id": r["id"][:16], "user": r["username"], "created": r["created"], "last_seen": r["last_seen"],
             "expires": min(r["expires"], r["last_seen"] + SESSION_IDLE), "ip": r["ip"], "ua": r["ua"]}
            for r in rows]


def cookie_str(token, maxage=SESSION_TTL):
    return "%s=%s; HttpOnly; Path=/; Max-Age=%d; SameSite=Strict" % (COOKIE, token, maxage)


def user_public(un, r):
    m = r.get("meta") or {}
    now = int(time.time())
    return {"name": un, "role": r.get("role"), "status": r.get("status"), "created": r.get("created"),
            "full_name": m.get("full_name", ""), "email": m.get("email", ""), "mfa": bool(m.get("mfa")),
            "mfa_since": m.get("mfa_since"), "recovery_left": len(m.get("recovery") or []),
            "last_login": m.get("last_login"), "last_ip": m.get("last_ip"),
            "locked_until": m.get("locked_until") if (m.get("locked_until") or 0) > now else None,
            "failed": m.get("failed") or 0, "must_change": bool(m.get("must_change")),
            "pw_changed": m.get("pw_changed"), "created_by": m.get("created_by", "")}


# --- enrollment (installazione automatica della sonda) ------------------
def _sshpass_common():
    return [
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "UserKnownHostsFile=%s" % KNOWN_HOSTS,
        "-o", "ConnectTimeout=12",
        "-o", "PreferredAuthentications=password,keyboard-interactive",
        "-o", "PubkeyAuthentication=no",
        "-o", "NumberOfPasswordPrompts=1",
    ]


def enroll_server(target, password):
    """Installa la sonda sul target usando una password di bootstrap USA-E-GETTA
    (mai persistita): copia la sonda, la mette in /usr/local/bin, aggiunge la riga
    a comando forzato per la chiave di monitoraggio, e verifica. Ritorna (ok, msg)."""
    pub = read_pubkey()
    probe = read_probe_src()
    if not pub:
        return False, "chiave pubblica di monitoraggio non trovata nel collector"
    if not probe:
        return False, "sorgente della sonda non trovato nel collector"
    user = target.split("@", 1)[0]
    is_root = (user == "root")
    forced = FORCED_CMD if is_root else ("sudo " + FORCED_CMD)
    akline = ('command="%s",no-agent-forwarding,no-port-forwarding,no-pty,'
              'no-user-rc,no-X11-forwarding %s' % (forced, pub))
    env = dict(os.environ, SSHPASS=password)

    # Passo A (senza sudo): scrive la sonda in /tmp e autorizza la chiave di monitoraggio.
    # stdin = sorgente della sonda; sshpass fornisce la password SSH via env.
    script_a = (
        "set -e; "
        "cat > /tmp/gpmon-probe.py; chmod 755 /tmp/gpmon-probe.py; "
        "mkdir -p ~/.ssh; chmod 700 ~/.ssh; "
        "touch ~/.ssh/authorized_keys; chmod 600 ~/.ssh/authorized_keys; "
        "grep -qF %s ~/.ssh/authorized_keys || printf '%%s\\n' %s >> ~/.ssh/authorized_keys"
        % (_shq(pub), _shq(akline))
    )
    try:
        a = subprocess.run(["sshpass", "-e", "ssh"] + _sshpass_common() + [target, script_a],
                           capture_output=True, text=True, timeout=40, env=env, input=probe)
    except FileNotFoundError:
        return False, "sshpass non installato nel collector (aggiungilo all'immagine)"
    except Exception as e:
        return False, "connessione fallita: %s" % str(e)[:200]
    if a.returncode != 0:
        return False, "bootstrap fallito: %s" % ((a.stderr or "rc=%d" % a.returncode).strip()[:250])

    # Passo B: installa in /usr/local/bin (+ sudoers NOPASSWD se non root).
    # Se non root, sudo -S legge la password da stdin (usata una sola volta).
    if is_root:
        script_b = ("install -m 755 /tmp/gpmon-probe.py %s && rm -f /tmp/gpmon-probe.py" % FORCED_CMD)
        stdin_b = None
    else:
        script_b = (
            "sudo -S -p '' install -m 755 /tmp/gpmon-probe.py %s; "
            "printf '%%s\\n' %s | sudo -n tee /etc/sudoers.d/gpmon >/dev/null; "
            "sudo -n chmod 440 /etc/sudoers.d/gpmon; "
            "rm -f /tmp/gpmon-probe.py"
            % (FORCED_CMD, _shq("%s ALL=(root) NOPASSWD: %s" % (user, FORCED_CMD)))
        )
        stdin_b = password + "\n"
    try:
        b = subprocess.run(["sshpass", "-e", "ssh"] + _sshpass_common() + [target, script_b],
                           capture_output=True, text=True, timeout=40, env=env, input=stdin_b)
    except Exception as e:
        return False, "installazione fallita: %s" % str(e)[:200]
    if b.returncode != 0:
        return False, "installazione fallita: %s" % ((b.stderr or "rc=%d" % b.returncode).strip()[:250])

    # Verifica finale: interroga la sonda con la chiave di monitoraggio (comando forzato).
    try:
        data = ssh_probe(target)
        if not isinstance(data, dict) or "host" not in data:
            return False, "sonda installata ma risposta non valida in verifica"
    except Exception as e:
        return False, "sonda installata ma verifica fallita: %s" % str(e)[:200]
    return True, "sonda installata e verificata (host=%s)" % data.get("host", "?")


def _shq(s):
    """Quoting sicuro per shell POSIX (single-quote)."""
    return "'" + str(s).replace("'", "'\\''") + "'"


def _connect():
    conn = sqlite3.connect(DB_PATH, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=10000")  # attende invece di fallire con 'database is locked'
    conn.execute("PRAGMA journal_mode=WAL")    # reader concorrenti + 1 writer: niente lock reciproco
    conn.execute("PRAGMA synchronous=NORMAL")  # sicuro con WAL, molti meno fsync
    return conn


# Serializza TUTTI gli accessi al DB in-process e rende sicuri i `with db()` ANNIDATI.
# Il collector sonda i 3 host in thread paralleli + il thread nmap + gli handler HTTP
# (ThreadingHTTPServer): piu' writer concorrenti su SQLite -> 'database is locked'
# nonostante WAL/busy_timeout. Peggio: alcuni `with db()` erano annidati (es.
# _detect_port_changes -> _emit_event), cioe' una seconda connessione provava a
# scrivere mentre la prima (stesso thread) teneva gia' il write-lock -> auto-lock.
# Soluzione:
#   - _db_lock RLock: una sola transazione attiva per volta fra i thread (rientrante,
#     quindi l'annidamento nello stesso thread non fa deadlock);
#   - connessione per-thread con contatore di profondita': i `with db()` annidati
#     RIUSANO la stessa connessione (una sola transazione), commit/close solo all'uscita
#     del blocco piu' esterno. Niente piu' auto-lock ne' leak.
_db_lock = threading.RLock()
_db_tls = threading.local()


@contextmanager
def db():
    """Accesso serializzato al DB, sicuro per chiamate annidate. Commit/rollback e
    close() avvengono solo all'uscita del `with db()` piu' esterno del thread."""
    _db_lock.acquire()
    try:
        top = getattr(_db_tls, "conn", None) is None
        if top:
            _db_tls.conn = _connect()
            _db_tls.depth = 0
        _db_tls.depth += 1
        conn = _db_tls.conn
        try:
            yield conn
            if _db_tls.depth == 1:
                conn.commit()
        except Exception:
            if _db_tls.depth == 1:
                conn.rollback()
            raise
        finally:
            _db_tls.depth -= 1
            if _db_tls.depth == 0:
                conn.close()
                _db_tls.conn = None
    finally:
        _db_lock.release()


def init_db():
    os.makedirs(DATA_DIR, exist_ok=True)
    with db() as c:
        transfers.init_schema(c)
        c.execute("""
            CREATE TABLE IF NOT EXISTS metrics (
                host TEXT NOT NULL,
                ts INTEGER NOT NULL,
                mem_used INTEGER, mem_total INTEGER,
                disk_pct INTEGER,
                net_rx_rate REAL, net_tx_rate REAL,
                fw_drop_rate REAL,
                estab INTEGER,
                ssh_failed_1h INTEGER,
                f2b_banned INTEGER,
                cont_running INTEGER, cont_total INTEGER
            )
        """)
        c.execute("CREATE INDEX IF NOT EXISTS idx_metrics_host_ts ON metrics(host, ts)")
        # storico per-mount: metrics tiene solo disk_pct della root (/), mentre le
        # card mostrano TUTTI i mount. Qui storicizziamo ogni filesystem ad ogni
        # poll, per poter fare trend/proiezioni sul disco critico (es. /var/lib/docker).
        c.execute("""
            CREATE TABLE IF NOT EXISTS disk_mounts (
                host TEXT NOT NULL,
                ts INTEGER NOT NULL,
                mount TEXT NOT NULL,
                fstype TEXT,
                used_bytes INTEGER,
                total_bytes INTEGER,
                pct REAL
            )
        """)
        c.execute("CREATE INDEX IF NOT EXISTS idx_disk_mounts_host_mount_ts ON disk_mounts(host, mount, ts)")
        # migrazione: colonne docker aggregate (util CPU% e MEM%) per lo storico del pannello Docker
        have = {r["name"] for r in c.execute("PRAGMA table_info(metrics)")}
        for col in ("dock_cpu", "dock_mem"):
            if col not in have:
                c.execute("ALTER TABLE metrics ADD COLUMN %s REAL" % col)
        # migrazione: colonne security estese per la Security Activity Dashboard.
        # ssh_invalid_1h, f2b_total_failed, in_peers, out_peers, listening_count
        # non erano persistiti (restavano solo in _latest in memoria). Ora li
        # salviamo per calcolare baseline e delta lato collector.
        for col, decl in (("ssh_invalid_1h", "INTEGER"),
                          ("f2b_total_failed", "INTEGER"),
                          ("in_peers", "INTEGER"),
                          ("out_peers", "INTEGER"),
                          ("listening_count", "INTEGER"),
                          ("sai", "INTEGER")):
            if col not in have:
                c.execute("ALTER TABLE metrics ADD COLUMN %s %s" % (col, decl))
        # migrazione: stabilita' e automatismi (sonda v7, blocco "system") per l'Analisi AI
        for col, decl in (("uptime_s", "INTEGER"), ("load_pc", "REAL"), ("reboot_req", "INTEGER"),
                          ("failed_units", "INTEGER"), ("logind_err_1h", "INTEGER"),
                          ("oom_1h", "INTEGER"), ("upgradable", "INTEGER")):
            if col not in have:
                c.execute("ALTER TABLE metrics ADD COLUMN %s %s" % (col, decl))
        # Analisi AI: esiti dei poll (disponibilita'), riepiloghi giornalieri, report degli agenti
        c.execute("""
            CREATE TABLE IF NOT EXISTS poll_stats (
                host TEXT NOT NULL, day TEXT NOT NULL,
                ok INTEGER NOT NULL DEFAULT 0, fail INTEGER NOT NULL DEFAULT 0,
                outages INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (host, day)
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS fleet_daily (
                day TEXT NOT NULL, host TEXT NOT NULL, ts INTEGER NOT NULL,
                final INTEGER NOT NULL DEFAULT 0, data TEXT NOT NULL,
                PRIMARY KEY (day, host)
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS ai_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL, day TEXT NOT NULL, trigger TEXT, status TEXT,
                model TEXT, duration_ms INTEGER, kpi_json TEXT, result_json TEXT
            )
        """)
        c.execute("CREATE INDEX IF NOT EXISTS idx_ai_reports_ts ON ai_reports(ts)")
        # remediation notturna: registro manutenzioni, operazioni, apprendimento dei playbook
        c.execute("""
            CREATE TABLE IF NOT EXISTS maintenance (
                id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT NOT NULL, day_from TEXT NOT NULL,
                day_to TEXT, kind TEXT NOT NULL, scope TEXT NOT NULL, unit TEXT, note TEXT,
                created_by TEXT, created_ts INTEGER
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS remediation_ops (
                id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, day TEXT NOT NULL, run_id TEXT,
                host TEXT NOT NULL, playbook TEXT NOT NULL, arg TEXT, risk TEXT NOT NULL, source TEXT,
                reason TEXT, status TEXT NOT NULL, motivo TEXT, decided_by TEXT, decided_ts INTEGER,
                started INTEGER, duration_ms INTEGER, result_json TEXT
            )
        """)
        c.execute("CREATE INDEX IF NOT EXISTS idx_remediation_ops_ts ON remediation_ops(ts)")
        c.execute("""
            CREATE TABLE IF NOT EXISTS playbook_learn (
                playbook TEXT NOT NULL, host TEXT NOT NULL, data TEXT NOT NULL,
                PRIMARY KEY (playbook, host)
            )
        """)
        # persistenza consolidata in SQLite (prima erano hosts.json / users.json)
        c.execute("""
            CREATE TABLE IF NOT EXISTS hosts (
                name TEXT PRIMARY KEY,
                target TEXT NOT NULL,
                added INTEGER,
                descr TEXT
            )
        """)
        try:
            c.execute("ALTER TABLE hosts ADD COLUMN descr TEXT")
        except Exception:
            pass
        # migrazione: durata massima del fermo escluso (annotazioni automatiche dei riavvii approvati)
        try:
            c.execute("ALTER TABLE maintenance ADD COLUMN max_s INTEGER")
        except Exception:
            pass
        # migrazione: provider del server (hetzner/ovh/aws/...) per l'icona in dashboard
        try:
            c.execute("ALTER TABLE hosts ADD COLUMN provider TEXT")
        except Exception:
            pass
        c.execute("""
            CREATE TABLE IF NOT EXISTS actions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER, actor TEXT, host TEXT, action TEXT, ok INTEGER, output TEXT
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS project_metrics (
                project TEXT PRIMARY KEY, ts INTEGER, data TEXT
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS project_sbom (
                project TEXT PRIMARY KEY, ts INTEGER, data TEXT
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                salt TEXT NOT NULL, hash TEXT NOT NULL,
                role TEXT NOT NULL, status TEXT NOT NULL,
                created INTEGER
            )
        """)
        if "meta" not in [r[1] for r in c.execute("PRAGMA table_info(users)")]:
            c.execute("ALTER TABLE users ADD COLUMN meta TEXT")
        c.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                id TEXT PRIMARY KEY, username TEXT NOT NULL, created INTEGER, last_seen INTEGER,
                expires INTEGER, ip TEXT, ua TEXT, elevated_until INTEGER DEFAULT 0
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS auth_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, actor TEXT, action TEXT,
                target TEXT, ip TEXT, ok INTEGER, detail TEXT
            )
        """)
        c.execute("CREATE INDEX IF NOT EXISTS auth_audit_ts ON auth_audit(ts)")
        c.execute("CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT)")
        # scansioni nmap: una riga (l'ultima) per host
        c.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                host TEXT PRIMARY KEY,
                ts INTEGER,
                duration REAL,
                status TEXT,
                json TEXT
            )
        """)
        # --- Security Activity Dashboard: tabelle derivate ---
        # Eventi security deduplicati (timeline "Security Changes").
        c.execute("""
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                host TEXT NOT NULL,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                value REAL,
                baseline REAL,
                details_json TEXT NOT NULL DEFAULT '{}'
            )
        """)
        c.execute("CREATE INDEX IF NOT EXISTS idx_security_events_host_ts ON security_events(host, ts)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_security_events_ts ON security_events(ts)")
        # Peer di rete osservati per host (per rilevare new/rare peer).
        c.execute("""
            CREATE TABLE IF NOT EXISTS security_peers (
                host TEXT NOT NULL,
                direction TEXT NOT NULL,
                ip TEXT NOT NULL,
                port INTEGER,
                first_seen INTEGER NOT NULL,
                last_seen INTEGER NOT NULL,
                max_connections INTEGER DEFAULT 0,
                PRIMARY KEY(host, direction, ip, port)
            )
        """)
        # Porte in ascolto osservate per host (per rilevare new/removed port).
        c.execute("""
            CREATE TABLE IF NOT EXISTS security_ports (
                host TEXT NOT NULL,
                proto TEXT NOT NULL,
                addr TEXT NOT NULL,
                port INTEGER NOT NULL,
                first_seen INTEGER NOT NULL,
                last_seen INTEGER NOT NULL,
                PRIMARY KEY(host, proto, addr, port)
            )
        """)


# ---------------------------------------------------------------- poller
def ssh_probe(target):
    cmd = [
        "ssh", "-i", SSH_KEY,
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "UserKnownHostsFile=%s" % KNOWN_HOSTS,
        "-o", "ConnectTimeout=8",
        target, "probe",  # ignorato: scatta il comando forzato lato server
    ]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if p.returncode != 0:
        raise RuntimeError((p.stderr or "ssh rc=%d" % p.returncode).strip()[:300])
    return json.loads(p.stdout)


# whitelist AZIONI lato collector (difesa in profondità: l'action-runner la ri-valida)
ACTION_RE = re.compile(
    r"^(docker (restart|stop|start) [A-Za-z0-9][A-Za-z0-9._-]{0,63}"
    r"|gitlab (backup|reconfigure|restart [a-z0-9-]+)"
    r"|mail (restart [a-z0-9-]+|flush)"
    r"|backup( (list|cancel|forget [0-9a-fA-F]{6,64}))?"
    r"|snapshot)$")


def run_action(target, action_str, timeout=120):
    """Esegue un'azione di CONTROLLO su un host via la chiave dedicata a comando forzato.
    action_str diventa SSH_ORIGINAL_COMMAND lato host, dove gpmon-action.py la valida
    contro la whitelist ed esegue solo comandi sicuri. Ritorna il dict JSON del runner."""
    cmd = [
        "ssh", "-i", ACTION_KEY,
        "-o", "IdentitiesOnly=yes",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "UserKnownHostsFile=%s" % KNOWN_HOSTS,
        "-o", "ConnectTimeout=8",
        "-o", "PreferredAuthentications=publickey",
        target, action_str,
    ]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    out = (p.stdout or "").strip()
    try:
        return json.loads(out)
    except Exception:
        return {"ok": False, "error": (p.stderr or out or "errore ssh").strip()[:500]}


def log_action(actor, host, action, ok, output):
    try:
        with db() as c:
            c.execute("INSERT INTO actions (ts,actor,host,action,ok,output) VALUES (?,?,?,?,?,?)",
                      (int(time.time()), actor, host, action, 1 if ok else 0, (output or "")[:2000]))
    except Exception:
        pass


def analyze_project(project_path):
    """Clona shallow un progetto GitLab e calcola metriche codice: righe/linguaggi (cloc)
    + funzioni/classi/moduli (ctags). Pesante → on-demand. Ritorna un dict."""
    tok = _gitlab_token()
    if not tok:
        return {"error": "token GitLab non configurato (metti il PAT in /opt/gp-monitor/ssh/gitlab_token)"}
    if not re.match(r"^[A-Za-z0-9._/-]{1,120}$", project_path):
        return {"error": "path progetto non valido"}
    url = "https://root:%s@%s/%s.git" % (tok, GITLAB_URL, project_path)
    tmp = tempfile.mkdtemp(prefix="gpmon-an-")
    try:
        p = subprocess.run(["git", "-c", "pack.threads=1", "-c", "core.compression=0",
                            "clone", "--depth", "1", "--single-branch", "--quiet", url, tmp],
                           capture_output=True, text=True, timeout=300,
                           env=dict(os.environ, GIT_TERMINAL_PROMPT="0"))
        if p.returncode != 0:
            return {"error": "clone fallito: " + (p.stderr or "").strip()[:200]}
        out = {"project": project_path, "ts": int(time.time())}
        # righe di codice per linguaggio (cloc)
        c = subprocess.run(["cloc", "--json", "--quiet", "--timeout", "90",
                           "--exclude-dir=.git,node_modules,vendor,dist,build,__pycache__", tmp],
                          capture_output=True, text=True, timeout=240)
        try:
            j = json.loads(c.stdout or "{}")
            out["languages"] = sorted(
                [{"lang": k, "files": v["nFiles"], "code": v["code"], "comment": v["comment"], "blank": v["blank"]}
                 for k, v in j.items() if k not in ("header", "SUM")],
                key=lambda x: x["code"], reverse=True)
            s = j.get("SUM", {})
            out["files"], out["code"] = s.get("nFiles"), s.get("code")
            out["comment"], out["blank"] = s.get("comment"), s.get("blank")
        except Exception:
            pass
        # funzioni/classi/moduli (universal-ctags)
        t = subprocess.run(["ctags", "-R", "--output-format=json", "--fields=+K", "-f", "-",
                           "--exclude=.git", "--exclude=node_modules", "--exclude=vendor", tmp],
                          capture_output=True, text=True, timeout=180)
        kinds = {}
        for line in t.stdout.splitlines():
            try:
                k = json.loads(line).get("kind")
                if k:
                    kinds[k] = kinds.get(k, 0) + 1
            except Exception:
                pass
        out["symbols"] = kinds
        out["functions"] = kinds.get("function", 0) + kinds.get("method", 0) + kinds.get("subroutine", 0)
        out["classes"] = kinds.get("class", 0) + kinds.get("struct", 0) + kinds.get("interface", 0)
        out["modules"] = kinds.get("module", 0) + kinds.get("namespace", 0) + kinds.get("package", 0)
        return out
    except subprocess.TimeoutExpired:
        return {"error": "analisi in timeout"}
    except Exception as e:
        return {"error": str(e)[:200]}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def gitlab_readme(project_path, fname=None):
    """Recupera il README (o un file .md specifico) di un progetto e lo rende in HTML via l'API
    /markdown di GitLab. `fname` (opzionale, path repo-relative) permette al viewer di aprire in-place
    gli altri .md linkati dal README, invece di navigare fuori (schermata bianca)."""
    tok = _gitlab_token()
    if not tok:
        return {"error": "token GitLab non configurato"}
    enc = urllib.parse.quote(project_path, safe="")
    base = "https://%s/api/v4/projects/%s" % (GITLAB_URL, enc)
    hdr = {"PRIVATE-TOKEN": tok}
    raw = None
    if fname:
        # normalizza il path repo-relative e blocca il traversal fuori dal repo
        clean = os.path.normpath(fname.lstrip("/")).replace("\\", "/")
        if clean.startswith("..") or clean in (".", ""):
            return {"error": "percorso file non valido"}
        try:
            u2 = base + "/repository/files/" + urllib.parse.quote(clean, safe="") + "/raw"
            raw = urllib.request.urlopen(urllib.request.Request(u2, headers=hdr), timeout=15).read().decode("utf-8", "ignore")
            fname = clean
        except Exception:
            return {"error": "file «%s» non trovato nel progetto" % clean}
    else:
        for cand in ("README.md", "readme.md", "README", "Readme.md", "docs/README.md"):
            try:
                u2 = base + "/repository/files/" + urllib.parse.quote(cand, safe="") + "/raw"
                raw = urllib.request.urlopen(urllib.request.Request(u2, headers=hdr), timeout=15).read().decode("utf-8", "ignore")
                fname = cand
                break
            except Exception:
                continue
    if raw is None:
        return {"error": "README non trovato nel progetto"}
    html = None
    try:
        body = json.dumps({"text": raw, "gfm": True}).encode()
        req = urllib.request.Request("https://%s/api/v4/markdown" % GITLAB_URL, data=body,
                                     headers=dict(hdr, **{"Content-Type": "application/json"}))
        html = json.loads(urllib.request.urlopen(req, timeout=15).read()).get("html")
    except Exception:
        html = None
    return {"project": project_path, "file": fname, "html": html, "raw": None if html else raw}


def _nis2_notes(sev, risky):
    """Note di conformità NIS2 in italiano a partire dal conteggio severità e licenze a rischio."""
    n = []
    if sev.get("CRITICAL"):
        n.append("%d vulnerabilità CRITICHE: remediation prioritaria (NIS2 art. 21 — gestione delle vulnerabilità)." % sev["CRITICAL"])
    if sev.get("HIGH"):
        n.append("%d vulnerabilità ALTE: da pianificare con SLA definito." % sev["HIGH"])
    if not sev.get("CRITICAL") and not sev.get("HIGH"):
        n.append("Nessuna vulnerabilità critica o alta nota: postura di sicurezza adeguata.")
    if risky:
        n.append("Licenze da verificare (copyleft forte / ignote): %s." % ", ".join(risky[:6]))
    n.append("SBOM CycloneDX disponibile: requisito di supply-chain (NIS2 art. 21 §2 lett. d/e).")
    return n


def _summarize_sbom(project_path, data, cyclonedx):
    """Riduce l'output JSON di Trivy a un riepilogo: componenti, CVE per severità, licenze, verdetto NIS2."""
    sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    vulns, pkgs, licenses = [], set(), {}
    ignored = 0
    for res in (data.get("Results") or []):
        ignored += sum(1 for m in (res.get("ModifiedFindings") or []) if (m.get("Type") or "vulnerability") == "vulnerability")
        for v in (res.get("Vulnerabilities") or []):
            s = (v.get("Severity") or "UNKNOWN").upper()
            sev[s] = sev.get(s, 0) + 1
            vulns.append({
                "id": v.get("VulnerabilityID"),
                "pkg": v.get("PkgName"),
                "installed": v.get("InstalledVersion"),
                "fixed": v.get("FixedVersion") or "",
                "severity": s,
                "title": (v.get("Title") or v.get("Description") or "")[:160],
            })
        for pk in (res.get("Packages") or []):
            nm = pk.get("Name")
            if nm:
                pkgs.add((nm, pk.get("Version") or ""))
        for lic in (res.get("Licenses") or []):
            nm = lic.get("Name") or "sconosciuta"
            licenses[nm] = licenses.get(nm, 0) + 1
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
    vulns.sort(key=lambda x: order.get(x["severity"], 5))
    total = sum(sev.values())
    if sev["CRITICAL"] or sev["HIGH"]:
        verdict, vcolor = "Azione richiesta", "bad"
    elif sev["MEDIUM"]:
        verdict, vcolor = "Attenzione", "warn"
    else:
        verdict, vcolor = "Conforme", "ok"
    risky = [l for l in licenses if any(x in l.upper() for x in ("GPL", "AGPL", "SSPL", "UNKNOWN", "SCONOSCIUTA"))]
    return {
        "project": project_path, "ts": int(time.time()),
        "components": len(pkgs), "cve_total": total, "severity": sev, "ignored": ignored,
        "vulns": vulns[:100],
        "licenses": sorted([{"name": k, "count": v} for k, v in licenses.items()], key=lambda x: -x["count"])[:40],
        "risky_licenses": risky[:20],
        "nis2": {"verdict": verdict, "color": vcolor, "notes": _nis2_notes(sev, risky)},
        "cyclonedx": cyclonedx,
    }


def sbom_project(project_path):
    """Clona shallow un progetto e genera SBOM + analisi vulnerabilità/licenze con Trivy.
    Ritorna il riepilogo (componenti/CVE/licenze/verdetto NIS2) + il documento CycloneDX per l'export."""
    tok = _gitlab_token()
    if not tok:
        return {"error": "token GitLab non configurato (metti il PAT in /opt/gp-monitor/ssh/gitlab_token)"}
    if not re.match(r"^[A-Za-z0-9._/-]{1,120}$", project_path):
        return {"error": "path progetto non valido"}
    if not shutil.which("trivy"):
        return {"error": "trivy non presente nell'immagine (ricostruisci il container)"}
    url = "https://root:%s@%s/%s.git" % (tok, GITLAB_URL, project_path)
    tmp = tempfile.mkdtemp(prefix="gpmon-sbom-")
    cache = os.environ.get("TRIVY_CACHE_DIR", "/app/data/trivy-cache")
    env = dict(os.environ, TRIVY_CACHE_DIR=cache, TRIVY_NO_PROGRESS="1", GIT_TERMINAL_PROMPT="0")
    try:
        p = subprocess.run(["git", "-c", "pack.threads=1", "-c", "core.compression=0",
                            "clone", "--depth", "1", "--single-branch", "--quiet", url, tmp],
                           capture_output=True, text=True, timeout=300, env=env)
        if p.returncode != 0:
            return {"error": "clone fallito: " + (p.stderr or "").strip()[:200]}
        # 1) scan vulnerabilità + licenze (JSON dettagliato; Trivy aggiorna il DB CVE via internet)
        # .trivyignore(.yaml) del progetto: i finding esclusi restano visibili come "ignorati"
        ign = []
        for fn in (".trivyignore.yaml", ".trivyignore"):
            if os.path.isfile(os.path.join(tmp, fn)):
                ign = ["--ignorefile", os.path.join(tmp, fn)]
                break
        base = ["trivy", "fs", "--scanners", "vuln,license", "--format", "json", "--quiet", "--timeout", "8m"]
        r = subprocess.run(base + ign + ["--show-suppressed", tmp],
                           capture_output=True, text=True, timeout=600, env=env)
        if r.returncode != 0 and not (r.stdout or "").strip():  # trivy vecchio senza --show-suppressed
            r = subprocess.run(base + ign + [tmp], capture_output=True, text=True, timeout=600, env=env)
        if r.returncode != 0 and not (r.stdout or "").strip():
            return {"error": "trivy fallito: " + (r.stderr or "").strip()[:200]}
        data = json.loads(r.stdout or "{}")
        # 2) documento SBOM CycloneDX (esportabile per la supply-chain)
        cyc = None
        try:
            rc = subprocess.run(["trivy", "fs", "--format", "cyclonedx", "--quiet", "--timeout", "6m", tmp],
                                capture_output=True, text=True, timeout=480, env=env)
            if (rc.stdout or "").strip():
                cyc = rc.stdout
        except Exception:
            cyc = None
        return _summarize_sbom(project_path, data, cyc)
    except subprocess.TimeoutExpired:
        return {"error": "scansione in timeout"}
    except Exception as e:
        return {"error": str(e)[:200]}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def public_iface(nets):
    for n in nets:
        if n["iface"] == "eth0":
            return n
    return nets[0] if nets else None


def enrich(name, data):
    """Aggiunge i rate confrontando con la lettura precedente."""
    ts = data["ts"]
    pub = public_iface(data.get("net") or [])
    fw = (data.get("security") or {}).get("fw_dropped_pkts")
    cur = {
        "rx": pub["rx_bytes"] if pub else 0,
        "tx": pub["tx_bytes"] if pub else 0,
        "fw": fw or 0,
    }
    rates = {"net_rx_rate": 0.0, "net_tx_rate": 0.0, "fw_drop_rate": 0.0}
    with _lock:
        prev = _prev.get(name)
        _prev[name] = (ts, cur)
    if prev:
        pts, pc = prev
        dt = ts - pts
        if dt > 0:
            rates["net_rx_rate"] = max(0.0, (cur["rx"] - pc["rx"]) / dt)
            rates["net_tx_rate"] = max(0.0, (cur["tx"] - pc["tx"]) / dt)
            rates["fw_drop_rate"] = max(0.0, (cur["fw"] - pc["fw"]) / dt) * 60.0  # pkt/min
    data["rates"] = rates
    data["public_iface"] = pub["iface"] if pub else None
    return data


# prune diradato: il DELETE di retention NON gira a ogni insert (4 host × ogni
# 15s) ma al massimo ogni PRUNE_EVERY_S, per non tenere un write-lock inutile
# (con DB grande da 15gg era una causa di 'database is locked').
PRUNE_EVERY_S = int(os.environ.get("MON_PRUNE_EVERY_S", "600"))
_last_prune = 0.0


def persist(name, data):
    disks = data.get("disk") or []
    root = next((d for d in disks if d["target"] == "/"), (disks[0] if disks else None))
    sec = data.get("security") or {}
    conts = data.get("docker")
    # i container dei job CI (GitLab Runner) nascono e muoiono di continuo: non contano come degrado
    stable = [c for c in (conts or []) if not CI_CONTAINER_RE.match(c.get("name") or "")]
    running = sum(1 for c in stable if c.get("state") == "running")
    total = len(stable) if conts is not None else None
    # aggregati docker per lo storico: util CPU% (normalizzata sui core) e util MEM%
    dock_cpu = dock_mem = None
    if conts:
        cpu_sum = sum((c.get("cpu_pct") or 0) for c in conts)
        cpus = data.get("cpus")
        dock_cpu = (cpu_sum / cpus) if cpus else cpu_sum
        dock_mem = sum((c.get("mem_pct") or 0) for c in conts)
    # security estesa: peers e porte in ascolto (conteggi per lo storico SAI)
    flows = data.get("flows") or {}
    listening = sec.get("listening") or []
    r = data["rates"]
    sysh = data.get("system") or {}
    load = sysh.get("load") or None
    load_pc = (load[0] / data["cpus"]) if (load and data.get("cpus")) else None
    fu = sysh.get("failed_units")
    upg = (data.get("packages") or {}).get("upgradable")
    with db() as c:
        c.execute(
            "INSERT INTO metrics (host,ts,mem_used,mem_total,disk_pct,net_rx_rate,"
            "net_tx_rate,fw_drop_rate,estab,ssh_failed_1h,f2b_banned,cont_running,cont_total,"
            "dock_cpu,dock_mem,ssh_invalid_1h,f2b_total_failed,in_peers,out_peers,listening_count,"
            "uptime_s,load_pc,reboot_req,failed_units,logind_err_1h,oom_1h,upgradable) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (name, data["ts"], data["ram"]["used"], data["ram"]["total"],
             (root["use_pct"] if root else None),
             r["net_rx_rate"], r["net_tx_rate"], r["fw_drop_rate"],
             (data.get("conns") or {}).get("estab"),
             sec.get("ssh_failed_1h"), sec.get("f2b_banned"),
             running, total, dock_cpu, dock_mem,
             sec.get("ssh_invalid_1h"), sec.get("f2b_total_failed"),
             flows.get("in_peers"), flows.get("out_peers"), len(listening),
             sysh.get("uptime_s"), load_pc,
             (None if sysh.get("reboot_required") is None else int(bool(sysh["reboot_required"]))),
             (len(fu) if isinstance(fu, list) else None),
             sysh.get("logind_errors_1h"), sysh.get("oom_kills_1h"),
             (len(upg) if isinstance(upg, list) else None)),
        )
        # storico per-mount: una riga per ogni filesystem mostrato nelle card,
        # usando la stessa fonte dati (data["disk"] prodotta dalla sonda).
        if disks:
            c.executemany(
                "INSERT INTO disk_mounts (host,ts,mount,fstype,used_bytes,total_bytes,pct) "
                "VALUES (?,?,?,?,?,?,?)",
                [(name, data["ts"], d.get("target"), d.get("fstype"),
                  d.get("used"), d.get("size"), d.get("use_pct"))
                 for d in disks if d.get("target")],
            )
        cutoff = int(time.time()) - RETENTION_H * 3600
        c.execute("DELETE FROM metrics WHERE ts < ?", (cutoff,))
        # retention per-mount coerente con le metriche (stesso cutoff RETENTION_H)
        c.execute("DELETE FROM disk_mounts WHERE ts < ?", (cutoff,))
        # retention eventi security (coerente con metriche)
        sec_cutoff = int(time.time()) - SECURITY_RETENTION_H * 3600
        c.execute("DELETE FROM security_events WHERE ts < ?", (sec_cutoff,))


_poll_up = {}   # name -> esito dell'ultimo poll (per contare le interruzioni)


def local_day(ts=None):
    return datetime.fromtimestamp(ts if ts is not None else time.time(), LOCAL_TZ).strftime("%Y-%m-%d")


def _day_bounds(day):
    d = datetime.strptime(day, "%Y-%m-%d").replace(tzinfo=LOCAL_TZ)
    start = int(d.timestamp())
    return start, int((d + timedelta(days=1)).timestamp())


def record_poll(name, ok):
    """Conta poll riusciti/falliti per host e giorno: base della disponibilita' %.
    Un'interruzione (outage) e' il passaggio da raggiungibile a non raggiungibile."""
    prev = _poll_up.get(name)
    _poll_up[name] = ok
    outage = 1 if (prev is True and not ok) else 0
    try:
        with db() as c:
            c.execute("INSERT INTO poll_stats (host,day,ok,fail,outages) VALUES (?,?,?,?,?) "
                      "ON CONFLICT(host,day) DO UPDATE SET ok=ok+excluded.ok, fail=fail+excluded.fail, "
                      "outages=outages+excluded.outages",
                      (name, local_day(), 1 if ok else 0, 0 if ok else 1, outage))
    except Exception as e:
        print(f"[poll_stats] {name}: {e}", flush=True)


def _poll_host(name, target):
    # 1) raccolta dato (fatale: se fallisce la sonda, la card va in errore)
    try:
        data = ssh_probe(target)
        data = enrich(name, data)
    except Exception as e:
        with _lock:
            _latest[name] = {"name": name, "error": str(e), "ts": int(time.time())}
        record_poll(name, False)
        return
    record_poll(name, True)
    # 2) pubblica SUBITO il dato buono (RAM/disco/rete/docker visibili)
    with _lock:
        _latest[name] = data
    # 3) persistenza + analisi: best-effort, NON devono MAI declassare la card a
    #    errore (un lock DB transitorio non deve far "sparire" Docker dalla card).
    try:
        persist(name, data)
        security_analyze(name, data)   # Security Activity Dashboard (collector-side)
    except Exception as e:
        print(f"[persist/analyze] {name}: {e}", flush=True)


# ---------------------------------------------------------------- Security Activity Index (SAI) engine
# Tutto collector-side: la sonda resta read-only e invariata. Qui deriviamo
# delta/rate, baseline, SAI, stato e eventi dalle metriche gia' persistite.
# Le funzioni pure (safe_rate, baseline_values, normalized_ratio, sai_score,
# classify_state) sono in sai_engine.py e importate sopra per test isolati.


def _sai_components(host, data, rows):
    """Calcola ogni componente SAI in 0..100. Usa la baseline 1h (piu' reattiva)
    come riferimento principale, con fallback alle soglie assolute se la
    baseline non e' disponibile (host nuovo o pochi campioni)."""
    sec = data.get("security") or {}
    flows = data.get("flows") or {}
    r = data.get("rates") or {}
    now = int(time.time())
    # baseline 1h per le metriche cumulativo-derivate
    bl_fw = _baseline_values(rows, "fw_drop_rate").get(3600, {})
    bl_sshf = _baseline_values(rows, "ssh_failed_1h").get(3600, {})
    bl_sshi = _baseline_values(rows, "ssh_invalid_1h").get(3600, {})
    bl_f2b = _baseline_values(rows, "f2b_banned").get(3600, {})
    # --- firewall: rate pkt/min vs baseline ---
    fw_rate = r.get("fw_drop_rate")
    fw_comp = _normalized_ratio(fw_rate, bl_fw.get("median"))
    # --- ssh failed /h ---
    sshf = sec.get("ssh_failed_1h")
    sshf_comp = _normalized_ratio(sshf, bl_sshf.get("median"))
    # --- ssh invalid /h (segnale piu' forte: scanning/brute) ---
    sshi = sec.get("ssh_invalid_1h")
    sshi_comp = _normalized_ratio(sshi, bl_sshi.get("median"))
    # --- fail2ban: delta banned vs baseline ---
    f2b = sec.get("f2b_banned")
    f2b_comp = _normalized_ratio(f2b, bl_f2b.get("median"))
    # --- new ports: conteggio porte nuove nelle ultime 24h ---
    new_ports = _count_new_ports(host, now - 86400)
    port_comp = min(100, new_ports * SECURITY_THRESHOLDS["new_port_score"])
    # --- network peer anomaly: peer nuovi/rari nelle ultime 6h ---
    peer_anom = _count_new_peers(host, now - 21600)
    peer_comp = min(100, peer_anom * SECURITY_THRESHOLDS["peer_anomaly_score"])
    return {
        "firewall": fw_comp,
        "ssh_failed": sshf_comp,
        "ssh_invalid": sshi_comp,
        "fail2ban": f2b_comp,
        "new_ports": port_comp,
        "network_peer": peer_comp,
        # contesto grezzo per API e drawer
        "_raw": {
            "fw_rate": fw_rate, "ssh_failed_1h": sshf, "ssh_invalid_1h": sshi,
            "f2b_banned": f2b, "new_ports": new_ports, "peer_anomaly": peer_anom,
            "bl_fw": bl_fw.get("median"), "bl_sshf": bl_sshf.get("median"),
            "bl_sshi": bl_sshi.get("median"), "bl_f2b": bl_f2b.get("median"),
        },
        "_available": {
            "firewall": fw_rate is not None,
            "ssh_failed": sshf is not None,
            "ssh_invalid": sshi is not None,
            "fail2ban": f2b is not None,
            "new_ports": True,
            "network_peer": True,
        },
    }


def _sai_score(components):
    """Wrapper per sai_engine.sai_score (vedi sai_engine.py per i test)."""
    return _sai_score_impl(components)


def _classify_state(host, sai, components, raw):
    """Classifica lo stato con hysteresis per evitare oscillazioni ogni 15s.
    Delega la logica pura a sai_engine.classify_state; qui gestisce solo lo
    stato in-memory per-host (protetto da _sec_lock). ACTIVE ATTACK richiede
    SAI alto AND almeno una rule composita (non basta il SAI da solo). Mai
    usare COMPROMISED/INFECTED/BREACHED: GPMonitor non ha le evidenze."""
    with _sec_lock:
        st = _sec_state.setdefault(host, {"state": "unknown", "sai": 0,
                                          "below_count": 0, "last_event_ts": {}})
        return _classify_state_impl(st["state"], sai, raw, st)


def _count_new_ports(host, since):
    """Porte in ascolto apparse dopo `since` (first_seen >= since)."""
    with db() as c:
        return c.execute(
            "SELECT COUNT(*) AS n FROM security_ports WHERE host=? AND first_seen>=?",
            (host, since)).fetchone()["n"]


def _count_new_peers(host, since):
    """Peer di rete apparsi dopo `since` (first_seen >= since)."""
    with db() as c:
        return c.execute(
            "SELECT COUNT(*) AS n FROM security_peers WHERE host=? AND first_seen>=?",
            (host, since)).fetchone()["n"]


def _emit_event(host, event_type, severity, value=None, baseline=None, details=None):
    """Inserisce un evento security con deduplicazione via cooldown. Se esiste
    gia' un evento dello stesso tipo per l'host entro il cooldown, non ne
    creiamo un altro (evita un evento ogni 15s durante lo stesso attacco)."""
    now = int(time.time())
    cd = EVENT_COOLDOWN_S.get(event_type, 300)
    with db() as c:
        last = c.execute(
            "SELECT ts FROM security_events WHERE host=? AND event_type=? "
            "ORDER BY ts DESC LIMIT 1", (host, event_type)).fetchone()
        if last and (now - last["ts"]) < cd:
            return False  # deduplicato: dentro cooldown
        c.execute(
            "INSERT INTO security_events (ts, host, event_type, severity, value, "
            "baseline, details_json) VALUES (?,?,?,?,?,?,?)",
            (now, host, event_type, severity, value, baseline,
             json.dumps(details or {})))
        return True


def _detect_port_changes(host, listening, now):
    """Rileva new/removed listen port confrontando con lo storico security_ports.
    Aggiorna first_seen/last_seen. Una porta e' 'nuova' se first_seen e' adesso
    (non era mai stata osservata). Una porta 'rimossa' se non e' nel campione
    corrente ma era nello storico con last_seen recente."""
    current = set()
    for p in (listening or []):
        proto = p.get("proto") or ""
        addr = p.get("addr") or ""
        port = int(p.get("port") or 0)
        if port <= 0:
            continue
        current.add((proto, addr, port))
    with db() as c:
        known = {row["key"] for row in c.execute(
            "SELECT proto||'|'||addr||'|'||port AS key FROM security_ports WHERE host=?",
            (host,))}
        # nuove porte
        for proto, addr, port in current - known:
            c.execute(
                "INSERT INTO security_ports (host,proto,addr,port,first_seen,last_seen) "
                "VALUES (?,?,?,?,?,?)", (host, proto, addr, port, now, now))
            sev = "high" if port in SENSITIVE_PORTS else "medium"
            _emit_event(host, "new_listen_port", sev,
                        value=port, details={"proto": proto, "addr": addr, "port": port,
                                             "sensitive": port in SENSITIVE_PORTS})
        # porte confermate (update last_seen)
        for proto, addr, port in current & known:
            c.execute(
                "UPDATE security_ports SET last_seen=? WHERE host=? AND proto=? AND addr=? AND port=?",
                (now, host, proto, addr, port))
        # porte rimosse (presenti nello storico, non nel campione, last_seen recente)
        for proto, addr, port in known - current:
            c.execute(
                "UPDATE security_ports SET last_seen=? WHERE host=? AND proto=? AND addr=? AND port=?",
                (now - 1, host, proto, addr, port))


def _detect_peer_anomalies(host, flows, now):
    """Rileva new inbound/outbound peer aggiornando security_peers. Un peer e'
    'nuovo' se non era mai stato osservato (first_seen = now). Non dichiariamo
    il peer malicious: usiamo terminologia 'new'/'rare' (salvo evidenza esterna)."""
    for direction in ("in", "out"):
        for peer in (flows or {}).get(direction, []):
            ip = peer.get("ip")
            port = int(peer.get("port") or 0)
            n = int(peer.get("n") or 0)
            if not ip or port <= 0:
                continue
            with db() as c:
                row = c.execute(
                    "SELECT first_seen, last_seen, max_connections FROM security_peers "
                    "WHERE host=? AND direction=? AND ip=? AND port=?",
                    (host, direction, ip, port)).fetchone()
                if row is None:
                    c.execute(
                        "INSERT INTO security_peers (host,direction,ip,port,first_seen,"
                        "last_seen,max_connections) VALUES (?,?,?,?,?,?,?)",
                        (host, direction, ip, port, now, now, n))
                    _emit_event(host, "new_%bound_peer" % direction, "medium",
                                details={"ip": ip, "port": port, "direction": direction,
                                         "n": n})
                else:
                    c.execute(
                        "UPDATE security_peers SET last_seen=?, max_connections=? "
                        "WHERE host=? AND direction=? AND ip=? AND port=?",
                        (now, max(row["max_connections"], n), host, direction, ip, port))


def _detect_spikes(host, data, rows, raw, bl):
    """Rileva spike rispetto alla baseline per firewall/ssh/fail2ban. Usa
    baseline relativa (current > baseline * multiplier) con un minimo assoluto
    per non scatenare spike su baseline 0 con rumore minimo."""
    th = SECURITY_THRESHOLDS
    now = int(time.time())
    # firewall spike
    fw = raw["fw_rate"]
    if fw is not None and fw >= th["spike_min_absolute"]:
        b = bl.get("bl_fw")
        if b is not None and fw > b * th["spike_multiplier"]:
            _emit_event(host, "firewall_spike", "high", value=fw, baseline=b,
                        details={"rate_per_min": fw, "baseline": b})
        elif b is None and fw >= th["firewall_rate_high"]:
            _emit_event(host, "firewall_spike", "high", value=fw, baseline=None,
                        details={"rate_per_min": fw, "baseline": "n/a (host nuovo)"})
    # ssh failed spike
    sshf = raw["ssh_failed_1h"]
    if sshf is not None and sshf >= th["spike_min_absolute"]:
        b = bl.get("bl_sshf")
        if b is not None and sshf > b * th["spike_multiplier"]:
            _emit_event(host, "ssh_failed_spike", "high", value=sshf, baseline=b)
        elif b is None and sshf >= th["ssh_failed_high"]:
            _emit_event(host, "ssh_failed_spike", "high", value=sshf, baseline=None)
    # ssh invalid spike
    sshi = raw["ssh_invalid_1h"]
    if sshi is not None and sshi >= th["ssh_invalid_warn"]:
        b = bl.get("bl_sshi")
        if b is not None and sshi > b * th["spike_multiplier"]:
            _emit_event(host, "ssh_invalid_spike", "high", value=sshi, baseline=b)
        elif b is None and sshi >= th["ssh_invalid_high"]:
            _emit_event(host, "ssh_invalid_spike", "high", value=sshi, baseline=None)
    # fail2ban ban increment
    f2b = raw["f2b_banned"]
    if f2b is not None and f2b > 0:
        b = bl.get("bl_f2b")
        if b is not None and f2b > b:
            _emit_event(host, "fail2ban_ban", "medium", value=f2b, baseline=b,
                        details={"banned": f2b, "baseline": b})


def security_analyze(name, data):
    """Orchestratore della Security Activity Dashboard. Chiamato in _poll_host
    dopo persist. Calcola componenti SAI, score, stato (con hysteresis) e
    rileva eventi (porte, peer, spike). Tutto collector-side, sonda invariata.
    Target: < 100ms/host su carichi normali."""
    try:
        now = int(data.get("ts") or time.time())
        # ultime 24h di metriche per le baseline
        with db() as c:
            # dict (non sqlite3.Row): sai_engine.baseline_values usa r.get(field)
            rows = [dict(r) for r in c.execute(
                "SELECT ts, fw_drop_rate, ssh_failed_1h, ssh_invalid_1h, f2b_banned "
                "FROM metrics WHERE host=? AND ts>=? ORDER BY ts",
                (name, now - 86400)).fetchall()]
        components = _sai_components(name, data, rows)
        sai, weights = _sai_score(components)
        raw = components["_raw"]
        state = _classify_state(name, sai, components, raw)
        # persist SAI nella metrics row appena scritta (update ultima riga)
        with db() as c:
            c.execute("UPDATE metrics SET sai=? WHERE host=? AND ts=?",
                      (sai, name, data["ts"]))
        # detection eventi
        sec = data.get("security") or {}
        flows = data.get("flows") or {}
        _detect_port_changes(name, sec.get("listening"), now)
        _detect_peer_anomalies(name, flows, now)
        _detect_spikes(name, data, rows, raw, raw)
        # stato UNKNOWN se non ci sono abbastanza dati
        if state == "unknown" and not any(components["_available"].values()):
            _emit_event(name, "host_security_unknown", "low",
                        details={"reason": "telemetria security non disponibile"})
    except Exception:
        # nessun errore di telemetria deve rompere il poller
        pass


def poll_once():
    # in parallelo: un server lento/irraggiungibile non blocca gli altri
    threads = []
    for name, target in list(HOSTS):  # snapshot: la lista può cambiare a caldo
        t = threading.Thread(target=_poll_host, args=(name, target), daemon=True)
        t.start()
        threads.append(t)
    for t in threads:
        t.join(timeout=35)


def poller_loop():
    while True:
        start = time.time()
        poll_once()
        time.sleep(max(1.0, INTERVAL - (time.time() - start)))


# ---------------------------------------------------------------- scansione nmap
def _target_ip(target):
    """'utente@100.1.2.3' -> '100.1.2.3' (rimuove eventuale :porta)."""
    host = target.split("@", 1)[1] if "@" in target else target
    return host.split(":", 1)[0]


def run_nmap(ip):
    """Scansione nmap: versioni servizi (-sV), OS detection (-O) e script NSE.
    Con NMAP_VULN attivo aggiunge 'vulners' (CPE->CVE via vulners.com, richiede
    internet: NON on-premise). -sS/-O richiedono privilegi raw: il container gira
    root con NET_RAW/NET_ADMIN. I timeout scalano con la profondità (-p-)."""
    scope = ["-p-"] if NMAP_DEEP else ["--top-ports", str(NMAP_TOP_PORTS)]
    scripts = "default,vulners" if NMAP_VULN else "default"
    htimeout = "1500s" if NMAP_DEEP else "300s"
    proc_timeout = 1800 if NMAP_DEEP else 600
    cmd = (["nmap", "-sV", "-O", "-T4", "--script", scripts,
            "--host-timeout", htimeout, "--max-retries", "2", "-oX", "-"] + scope + [ip])
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=proc_timeout)
    if not (p.stdout or "").strip():
        raise RuntimeError((p.stderr or "nmap rc=%d" % p.returncode).strip()[:300])
    return parse_nmap_xml(p.stdout)


def _parse_vulners(script_el):
    """Estrae le CVE dall'output strutturato dello script NSE 'vulners':
    table[key=cpe] > table > elem[key in id/cvss/type/is_exploit]."""
    out = []
    for cpe_tbl in script_el.findall("table"):
        for vt in cpe_tbl.findall("table"):
            d = {e.get("key"): (e.text or "").strip() for e in vt.findall("elem")}
            vid = d.get("id")
            if not vid:
                continue
            cvss = None
            try:
                cvss = float(d["cvss"]) if d.get("cvss") else None
            except ValueError:
                cvss = None
            out.append({"id": vid, "cvss": cvss, "type": d.get("type"),
                        "exploit": d.get("is_exploit") == "true"})
    return out


def _dedup_vulns(vulns):
    """Deduplica per CVE tenendo il CVSS più alto e ordina per gravità.
    Nessun tetto se NMAP_VULN_CAP<=0 (conteggi onesti), altrimenti limita al cap."""
    seen = {}
    for v in vulns:
        k = v["id"]
        if k not in seen or (v.get("cvss") or 0) > (seen[k].get("cvss") or 0):
            seen[k] = v
    arr = sorted(seen.values(), key=lambda x: (-(x.get("cvss") or 0), x["id"]))
    return arr if NMAP_VULN_CAP <= 0 else arr[:NMAP_VULN_CAP]


# mappa prodotto -> pacchetto APT (i server sono Ubuntu): remediation via apt-get.
# NB: l'ordine conta (match per sottostringa): i nomi COMPOSTI/specifici vanno PRIMA
# di quelli generici (es. "tomcat"/"coyote" prima di "apache").
_APT_PKG = [
    # --- SSH / remote ---
    ("openssh", "openssh-server"), ("dropbear", "dropbear"),
    # --- web server / proxy (specifici prima dei generici) ---
    ("tomcat", "tomcat9"), ("coyote", "tomcat9"), ("jetty", "jetty9"),
    ("lighttpd", "lighttpd"), ("haproxy", "haproxy"), ("varnish", "varnish"),
    ("squid", "squid"), ("nginx", "nginx"), ("apache", "apache2"), ("httpd", "apache2"),
    # --- mail ---
    ("postfix", "postfix"), ("exim", "exim4"), ("sendmail", "sendmail"),
    ("dovecot", "dovecot-core"), ("cyrus", "cyrus-imapd"),
    # --- database / cache ---
    ("postgresql", "postgresql"), ("mariadb", "mariadb-server"), ("mysql", "mysql-server"),
    ("redis", "redis-server"), ("memcached", "memcached"), ("mongodb", "mongodb-org-server"),
    ("rabbitmq", "rabbitmq-server"),
    # --- ftp ---
    ("vsftpd", "vsftpd"), ("proftpd", "proftpd-basic"), ("pure-ftpd", "pure-ftpd"),
    # --- rete / infra ---
    ("bind", "bind9"), ("unbound", "unbound"), ("dnsmasq", "dnsmasq"),
    ("isc-dhcp", "isc-dhcp-server"), ("dhcpd", "isc-dhcp-server"),
    ("openvpn", "openvpn"), ("strongswan", "strongswan"), ("openswan", "strongswan"),
    ("ipsec", "strongswan"), ("chrony", "chrony"), ("ntpd", "ntp"), ("ntp", "ntp"),
    ("net-snmp", "snmpd"), ("snmp", "snmpd"), ("rsync", "rsync"), ("samba", "samba"),
    ("cups", "cups"), ("mosquitto", "mosquitto"),
    # --- runtime / linguaggi (aggiornabili via apt su Ubuntu) ---
    ("openssl", "openssl"), ("php", "php"),
]
# prodotti applicativi/dipendenze non gestiti da APT: si aggiornano nel progetto
_APP_HINT = {
    # Python (framework/server WSGI-ASGI; il numero di versione è quello del pacchetto pip)
    "werkzeug":  ("Python", "pip install -U werkzeug     # poi aggiorna requirements.txt e ridispiega"),
    "uvicorn":   ("Python", "pip install -U uvicorn"),
    "gunicorn":  ("Python", "pip install -U gunicorn"),
    "fastapi":   ("Python", "pip install -U fastapi"),
    "starlette": ("Python", "pip install -U starlette"),
    "aiohttp":   ("Python", "pip install -U aiohttp"),
    "tornado":   ("Python", "pip install -U tornado"),
    "twisted":   ("Python", "pip install -U twisted"),
    "flask":     ("Python", "pip install -U flask"),
    "django":    ("Python", "pip install -U django"),
    "cheroot":   ("Python", "pip install -U cheroot cherrypy"),
    "cherrypy":  ("Python", "pip install -U cherrypy"),
    "basehttpserver": ("Python", "è il server stdlib di gp-monitor stesso: aggiorna la base image Python del container (Dockerfile) e ridispiega"),
    "simplehttp":     ("Python", "server http stdlib: aggiorna la base image Python e ridispiega"),
    # Go
    "golang":  ("Go", "aggiorna il modulo/binario Go e ricompila: go get -u ./... && go build"),
    "gin":     ("Go", "aggiorna il modulo Go: go get -u && go build"),
    "traefik": ("Go", "aggiorna l'immagine/binario Traefik (release ufficiali) e ridispiega"),
    "caddy":   ("Go", "aggiorna il binario Caddy (release ufficiali) e ridispiega"),
    "envoy":   ("Go/C++", "aggiorna l'immagine Envoy e ridispiega"),
    "prometheus": ("Go", "aggiorna il binario Prometheus (release ufficiali)"),
    "grafana": ("Go", "aggiorna il pacchetto/immagine Grafana (repo ufficiale)"),
    "consul":  ("Go", "aggiorna il binario Consul (HashiCorp releases)"),
    # Node
    "express": ("Node", "npm update express     # poi ridispiega"),
    "fastify": ("Node", "npm update fastify"),
    "node":    ("Node", "npm update (o aggiorna package.json) e ridispiega"),
    # Ruby / Java / .NET
    "puma":      ("Ruby", "bundle update puma"),
    "passenger": ("Ruby", "gem update passenger / bundle update"),
    "kestrel":   (".NET", "aggiorna il runtime .NET e ripubblica l'app"),
    # container runtime
    "docker":     ("Docker", "aggiorna docker-ce dal repo ufficiale Docker; ricrea i container"),
    "containerd": ("Docker", "aggiorna containerd.io dal repo ufficiale Docker"),
}


def _pkg_for_product(product):
    """Mappa un prodotto/servizio (da nmap) al pacchetto APT o a una dipendenza
    applicativa. Ritorna (pkg|None, kind) con kind in apt|app|manual."""
    plow = (product or "").lower().replace(" ", "").replace("/", "")
    # APT prima di _APP_HINT: "gin" (Go Gin) e sottostringa di "n-gin-x" -> nginx e server APT
    for key, pk in _APT_PKG:
        if key in plow:
            return pk, "apt"
    for key in _APP_HINT:
        if key in plow:
            return None, "app"
    return None, "manual"


def _host_packages(host):
    """Dati 'packages' dell'ultima telemetria dell'host (o None)."""
    with _lock:
        d = _latest.get(host)
    return d.get("packages") if isinstance(d, dict) else None


def _backport_status(host, pkg):
    """Stato del pacchetto sul target (dai dati sonda 'packages'):
      'update_available' = c'e' un upgrade da applicare (CVE potenzialmente REALI);
      'patched'          = gia' all'ultima versione disponibile (CVE probabilmente gia'
                           chiuse da backport, o comunque non risolvibili con un update);
      None               = non determinabile (non Debian/Ubuntu, pkg non mappato/assente)."""
    if not (host and pkg):
        return None
    pkgs = _host_packages(host)
    if not pkgs:
        return None
    if pkg in (pkgs.get("upgradable") or []):
        return "update_available"
    if pkg in (pkgs.get("installed") or {}):
        return "patched"
    return None


def _rem_sev(cvss, exploit):
    if exploit or (cvss or 0) >= 9:
        return "high"
    if (cvss or 0) >= 7:
        return "med"
    return "low"


def build_remediation(result, host=None):
    """Genera remediation azionabili DAL risultato dello scan (deterministico, no LLM):
    per ogni servizio con CVE deduce il pacchetto APT o la dipendenza applicativa,
    i comandi concreti e la priorità (exploit noto / CVSS). Se disponibili i dati
    'packages' dell'host, aggiunge il verdetto backport (già all'ultima versione vs
    aggiornamento disponibile)."""
    if not result:
        return None
    items, total_cve, total_expl = [], 0, 0
    for p in result.get("ports", []):
        vulns = p.get("vulns") or []
        if not vulns:
            continue
        total_cve += len(vulns)
        expl = sum(1 for v in vulns if v.get("exploit"))
        total_expl += expl
        maxc = max((v.get("cvss") or 0) for v in vulns)
        product = (p.get("product") or p.get("service") or "").strip()
        plow = product.lower().replace(" ", "").replace("/", "")
        pkg, kind, cmds = None, "manual", []
        # 1) framework applicativi (più specifici) PRIMA di APT: es. "Werkzeug httpd"
        #    contiene "httpd" ma NON è Apache -> va gestito come dipendenza Python.
        hint = None
        for key, val in _APP_HINT.items():
            if key in plow:
                hint = val
                break
        if not hint:
            for key, pk in _APT_PKG:
                if key in plow:
                    pkg = pk
                    break
        if pkg:
            kind = "apt"
            svc = "ssh" if pkg == "openssh-server" else pkg.split("-")[0]
            cmds = [
                "sudo apt-get update",
                "sudo apt-get install --only-upgrade %s" % pkg,
                "# verifica se la CVE è già chiusa dal backport Ubuntu:",
                "apt-get changelog %s | grep -i cve | head" % pkg,
                "sudo systemctl restart %s" % svc,
            ]
            action = ("Aggiorna **%s** via APT. Ubuntu applica i backport di sicurezza "
                      "mantenendo il numero di versione upstream: se dopo l'update la CVE "
                      "resta segnalata è quasi sempre un **falso positivo**." % pkg)
        elif hint:
            kind = "app"
            cmds = [hint[1]]
            action = ("Servizio applicativo **%s** (%s): non si aggiorna via APT, "
                      "aggiorna la dipendenza nel progetto e ridispiega." % (product, hint[0]))
        else:
            action = ("Identifica il fornitore di **%s** (porta %s) e applica "
                      "l'aggiornamento di sicurezza consigliato." % (product or "servizio", p.get("port")))
        cves = sorted(vulns, key=lambda v: (not v.get("exploit"), -(v.get("cvss") or 0)))
        backport = _backport_status(host, pkg)
        items.append({
            "sev": _rem_sev(maxc, expl), "port": p.get("port"), "proto": p.get("proto"),
            "service": product or p.get("service"), "pkg": pkg, "kind": kind,
            "backport": backport,
            "max_cvss": maxc, "exploit": expl, "cve_count": len(vulns),
            "action": action, "commands": cmds,
            "cves": [{"id": v["id"], "cvss": v.get("cvss"), "exploit": bool(v.get("exploit"))}
                     for v in cves[:8]],
        })
    order = {"high": 0, "med": 1, "low": 2}
    bp_order = {"update_available": 0, None: 1, "patched": 2}
    # prima ciò che è davvero azionabile (update disponibile), poi ignoto, infine i già-patchati
    items.sort(key=lambda x: (bp_order.get(x.get("backport"), 1), order.get(x["sev"], 3), -(x["max_cvss"] or 0)))
    n_patched = sum(1 for i in items if i.get("backport") == "patched")
    n_update = sum(1 for i in items if i.get("backport") == "update_available")
    notes = []
    if n_update:
        notes.append("**%d servizio/i con aggiornamento DISPONIBILE**: qui l'update è reale e da applicare." % n_update)
    if n_patched:
        notes.append("**%d servizio/i già all'ultima versione disponibile** (nessun upgrade in coda): "
                     "i relativi CVE sono verosimilmente **già chiusi dai backport** della distro." % n_patched)
    notes += [
        "I rilievi di `vulners` sono **potenziali falsi positivi**: correlano per versione "
        "upstream e NON tengono conto dei backport di Ubuntu (pacchetti `...ubuntuX.Y`). "
        "Verifica sempre con `apt-get changelog <pkg>`.",
        "Dai **priorità** alle CVE con **exploit noto** (⚡) e CVSS ≥ 9.",
        "Base: `sudo apt-get update && sudo apt-get full-upgrade` e reboot se aggiornato il kernel.",
        "Riduci la superficie: filtra/chiudi le porte non necessarie esposte oltre la rete fidata/VPN.",
    ]
    return {"items": items, "notes": notes,
            "totals": {"cve": total_cve, "exploit": total_expl, "services": len(items),
                       "patched_services": n_patched, "update_services": n_update}}


def scan_summary(result, host=None):
    """Riepilogo per il KPI di sicurezza RAG sulla card: CVE deduplicate per id,
    con conteggio criticità / alte / con-exploit e porte aperte.
    **Backport-aware**: se sono disponibili i dati 'packages' dell'host, i CVE dei
    servizi il cui pacchetto è già all'ultima versione disponibile ('patched') NON
    guidano il semaforo (finiscono in `cve_patched`), perché verosimilmente già chiusi
    dai backport della distro. I servizi con upgrade disponibile restano nel conteggio."""
    if not result:
        return None
    def _acc(bucket, vulns):
        for v in vulns:
            k = v.get("id"); c = v.get("cvss") or 0; e = bucket.get(k)
            if e is None or c > (e["cvss"] or 0):
                bucket[k] = {"cvss": c, "exploit": bool(v.get("exploit")) or (e["exploit"] if e else False)}
            elif v.get("exploit"):
                bucket[k]["exploit"] = True
    seen, patched = {}, {}   # confermati (guidano il RAG) / probabilmente già patchati
    aware = bool(host and _host_packages(host))
    for p in result.get("ports", []):
        vulns = p.get("vulns") or []
        if not vulns:
            continue
        pkg, _kind = _pkg_for_product(p.get("product") or p.get("service"))
        bp = _backport_status(host, pkg) if aware else None
        # solo "patched" (pacchetto host all'ultima versione) declassa le CVE: un servizio
        # non verificabile (es. nginx dentro un container) resta nel conteggio
        confirmed = bp != "patched"
        _acc(seen if confirmed else patched, vulns)
    vals = list(seen.values())
    return {
        "cve": len(vals),
        "exploit": sum(1 for v in vals if v["exploit"]),
        "critical": sum(1 for v in vals if (v["cvss"] or 0) >= 9),
        "high": sum(1 for v in vals if 7 <= (v["cvss"] or 0) < 9),
        "cve_patched": len(patched),
        "backport_aware": aware,
        "open_ports": len(result.get("ports", [])),
        "up": bool(result.get("up")),
    }


def annotate_backport(result, host=None):
    """Marca ogni vuln del risultato con `patched: bool` usando i dati 'packages'
    dell'host (backport-aware) MENTRE sono disponibili in memoria. Persistendo il
    flag nel JSON dello scan, anche i consumatori SENZA accesso a `_latest`
    (es. il report via cron `email-report.py`) possono ignorare i CVE già chiusi
    dai backport della distro. Marca anche `result['backport_aware']` a livello scan.
    Mutazione in-place; ritorna il result."""
    if not result:
        return result
    aware = bool(host and _host_packages(host))
    result["backport_aware"] = aware
    for p in result.get("ports", []):
        vulns = p.get("vulns") or []
        if not vulns:
            continue
        pkg, _kind = _pkg_for_product(p.get("product") or p.get("service"))
        bp = _backport_status(host, pkg) if aware else None
        patched = aware and bp == "patched"
        for v in vulns:
            v["patched"] = patched
    return result


def parse_nmap_xml(xml_text):
    """Estrae dall'XML di nmap: stato host, indirizzi, hostname, porte (con servizio,
    versione, CPE e script), OS match e script a livello host."""
    root = ET.fromstring(xml_text)
    fin = root.find("runstats/finished")
    out = {
        "up": False, "addresses": [], "hostnames": [], "ports": [], "os": [],
        "hostscripts": [], "extraports": None,
        "elapsed": float(fin.get("elapsed")) if (fin is not None and fin.get("elapsed")) else None,
        "nmap_version": root.get("version"), "args": root.get("args"),
    }
    hostel = root.find("host")
    if hostel is None:
        return out
    st = hostel.find("status")
    out["up"] = (st is not None and st.get("state") == "up")
    for a in hostel.findall("address"):
        out["addresses"].append({"addr": a.get("addr"), "type": a.get("addrtype"),
                                 "vendor": a.get("vendor")})
    hn = hostel.find("hostnames")
    if hn is not None:
        out["hostnames"] = [h.get("name") for h in hn.findall("hostname") if h.get("name")]
    ports = hostel.find("ports")
    if ports is not None:
        ep = ports.find("extraports")
        if ep is not None:
            out["extraports"] = {"state": ep.get("state"), "count": int(ep.get("count") or 0)}
        for p in ports.findall("port"):
            state = p.find("state")
            svc = p.find("service")
            scripts, vulns = [], []
            for s in p.findall("script"):
                scripts.append({"id": s.get("id"), "output": (s.get("output") or "").strip()})
                if (s.get("id") or "").startswith("vulners"):
                    vulns.extend(_parse_vulners(s))
            out["ports"].append({
                "port": int(p.get("portid")),
                "proto": p.get("protocol"),
                "state": state.get("state") if state is not None else None,
                "reason": state.get("reason") if state is not None else None,
                "service": svc.get("name") if svc is not None else None,
                "product": svc.get("product") if svc is not None else None,
                "version": svc.get("version") if svc is not None else None,
                "extrainfo": svc.get("extrainfo") if svc is not None else None,
                "tunnel": svc.get("tunnel") if svc is not None else None,
                "cpe": [c.text for c in (svc.findall("cpe") if svc is not None else [])],
                "scripts": scripts,
                "vulns": _dedup_vulns(vulns),
            })
    # tengo solo le porte non chiuse (open / open|filtered) per la UI
    out["ports"] = [pp for pp in out["ports"] if pp["state"] and pp["state"] != "closed"]
    out["ports"].sort(key=lambda x: x["port"])
    for m in hostel.findall("os/osmatch"):
        out["os"].append({"name": m.get("name"), "accuracy": int(m.get("accuracy") or 0)})
    out["os"].sort(key=lambda x: -x["accuracy"])
    for s in hostel.findall("hostscript/script"):
        out["hostscripts"].append({"id": s.get("id"), "output": (s.get("output") or "").strip()})
    return out


def save_scan(host, status, result, duration):
    now = int(time.time())
    with db() as c:
        c.execute(
            "INSERT OR REPLACE INTO scans (host, ts, duration, status, json) VALUES (?,?,?,?,?)",
            (host, now, duration, status, json.dumps(result) if result is not None else None))


def get_scan(host):
    with db() as c:
        r = c.execute("SELECT ts, duration, status, json FROM scans WHERE host=?", (host,)).fetchone()
    if not r:
        return None
    return {"ts": r["ts"], "duration": r["duration"], "status": r["status"],
            "result": json.loads(r["json"]) if r["json"] else None}


def do_scan(host, target):
    """Esegue una scansione nmap (sincrona) e la persiste. Un solo scan per host alla volta."""
    with _scan_lock:
        if host in _scans_running:
            return
        _scans_running.add(host)
    start = time.time()
    try:
        result = run_nmap(_target_ip(target))
        annotate_backport(result, host)  # marca i vuln 'patched' finché _latest[host].packages è disponibile
        save_scan(host, "ok", result, round(time.time() - start, 1))
    except Exception as e:
        save_scan(host, "error", {"error": str(e)[:400]}, round(time.time() - start, 1))
    finally:
        with _scan_lock:
            _scans_running.discard(host)


def scan_async(host, target):
    threading.Thread(target=do_scan, args=(host, target), daemon=True).start()


def scan_loop():
    """Scheduler background: rifà la scansione di ogni host quando diventa stantìa
    (> NMAP_INTERVAL_H ore). Sequenziale: una scansione pesante alla volta."""
    if not NMAP_ENABLED:
        return
    time.sleep(25)  # lascia partire poller + web
    while True:
        for name, target in list(HOSTS):
            cur = get_scan(name)
            now = int(time.time())
            if cur is None:
                stale = True
            elif cur["status"] != "ok":
                # uno scan FALLITO non deve bloccare i retry per l'intero intervallo:
                # riprova dopo NMAP_ERROR_RETRY_S (altrimenti un errore transitorio
                # resta "fresco" e lo scheduler lo salta fino a NMAP_INTERVAL_H ore dopo).
                stale = (now - cur["ts"] > NMAP_ERROR_RETRY_S)
            else:
                stale = (now - cur["ts"] > NMAP_INTERVAL_H * 3600)
            with _scan_lock:
                busy = name in _scans_running
            if stale and not busy:
                do_scan(name, target)
        time.sleep(300)  # ricontrolla ogni 5 min


# ---------------------------------------------------------------- Security Activity Dashboard API
def _security_overview():
    """KPI globali + stato per-host. Compatibile con host down/telemetria
    assente: in quel caso stato=unknown e i campi None (NON 0)."""
    now = int(time.time())
    hosts_out = []
    totals = {"active_attack": 0, "elevated": 0, "normal": 0, "unknown": 0,
              "ssh_failed_1h": 0, "ssh_invalid_1h": 0, "f2b_banned": 0,
              "new_ports": 0, "fw_drop_rate": 0.0}
    for name, _t in list(HOSTS):
        with _lock:
            data = _latest.get(name) or {}
        sec = data.get("security") or {}
        flows = data.get("flows") or {}
        r = data.get("rates") or {}
        with _sec_lock:
            st = _sec_state.get(name, {})
        state = st.get("state", "unknown")
        sai = st.get("sai", 0)
        # conteggio nuove porte ultime 24h
        new_ports = _count_new_ports(name, now - 86400)
        listening = sec.get("listening") or []
        h = {
            "host": name,
            "state": state,
            "sai": sai,
            "firewall_rate": r.get("fw_drop_rate"),
            "ssh_failed_1h": sec.get("ssh_failed_1h"),
            "ssh_invalid_1h": sec.get("ssh_invalid_1h"),
            "f2b_banned": sec.get("f2b_banned"),
            "f2b_total_failed": sec.get("f2b_total_failed"),
            "listening_ports": len(listening),
            "new_ports": new_ports,
            "in_peers": flows.get("in_peers"),
            "out_peers": flows.get("out_peers"),
            "estab": (data.get("conns") or {}).get("estab"),
            "last_ts": data.get("ts"),
            "error": data.get("error"),
        }
        hosts_out.append(h)
        if state in totals:
            totals[state] += 1
        # somme globali (None safe: somma solo se presente)
        if h["ssh_failed_1h"] is not None:
            totals["ssh_failed_1h"] += h["ssh_failed_1h"]
        if h["ssh_invalid_1h"] is not None:
            totals["ssh_invalid_1h"] += h["ssh_invalid_1h"]
        if h["f2b_banned"] is not None:
            totals["f2b_banned"] += h["f2b_banned"]
        totals["new_ports"] += new_ports
        if h["firewall_rate"] is not None:
            totals["fw_drop_rate"] += h["firewall_rate"]
    return {"ts": now, "hosts": hosts_out, "totals": totals}


def _security_history(host, minutes):
    """Serie temporale SAI con bucketing per non spedire migliaia di campioni.
    <=1h raw, <=6h bucket 1m, <=24h bucket 5m, <=48h bucket 10m."""
    mins = max(1, min(int(minutes or 60), RETENTION_H * 60))
    since = int(time.time()) - mins * 60
    with db() as c:
        rows = c.execute(
            "SELECT ts, sai, fw_drop_rate, ssh_failed_1h, ssh_invalid_1h, f2b_banned "
            "FROM metrics WHERE host=? AND ts>=? ORDER BY ts", (host, since)).fetchall()
    if mins <= 60:
        bucket = 0       # raw
    elif mins <= 360:
        bucket = 60
    elif mins <= 1440:
        bucket = 300
    else:
        bucket = 600
    points = []
    if bucket == 0:
        for r in rows:
            points.append({"ts": r["ts"], "sai": r["sai"],
                           "fw_rate": r["fw_drop_rate"], "ssh_failed": r["ssh_failed_1h"],
                           "ssh_invalid": r["ssh_invalid_1h"], "f2b_banned": r["f2b_banned"]})
    else:
        # bucket: media dei valori nel bucket, sai = max (picco)
        buckets = {}
        for r in rows:
            b = r["ts"] - (r["ts"] % bucket)
            buckets.setdefault(b, []).append(r)
        for b in sorted(buckets):
            grp = buckets[b]
            def avg(f):
                vals = [g[f] for g in grp if g[f] is not None]
                return round(statistics.mean(vals), 2) if vals else None
            points.append({"ts": b, "sai": max((g["sai"] or 0) for g in grp),
                           "fw_rate": avg("fw_drop_rate"), "ssh_failed": avg("ssh_failed_1h"),
                           "ssh_invalid": avg("ssh_invalid_1h"), "f2b_banned": avg("f2b_banned")})
    return {"host": host, "minutes": mins, "points": points}


def _security_events(host, minutes, limit, event_type):
    """Feed eventi security con filtro per tipo e finestra temporale."""
    mins = max(1, min(int(minutes or 60), SECURITY_RETENTION_H * 60))
    since = int(time.time()) - mins * 60
    lim = max(1, min(int(limit or 200), 1000))
    with db() as c:
        if host:
            q = ("SELECT id,ts,host,event_type,severity,value,baseline,details_json "
                 "FROM security_events WHERE host=? AND ts>=?")
            args = [host, since]
        else:
            q = ("SELECT id,ts,host,event_type,severity,value,baseline,details_json "
                 "FROM security_events WHERE ts>=?")
            args = [since]
        if event_type and event_type != "all":
            q += " AND event_type=?"
            args.append(event_type)
        q += " ORDER BY ts DESC LIMIT ?"
        args.append(lim)
        rows = c.execute(q, args).fetchall()
    return {"events": [{"id": r["id"], "ts": r["ts"], "host": r["host"],
                        "type": r["event_type"], "severity": r["severity"],
                        "value": r["value"], "baseline": r["baseline"],
                        "details": json.loads(r["details_json"] or "{}")} for r in rows]}


def _security_peers(host):
    """Peer di rete storici per host (per il drawer: new/rare/confirmed)."""
    with db() as c:
        rows = c.execute(
            "SELECT direction, ip, port, first_seen, last_seen, max_connections "
            "FROM security_peers WHERE host=? ORDER BY last_seen DESC", (host,)).fetchall()
    now = int(time.time())
    out = []
    for r in rows:
        age = now - r["first_seen"]
        # 'new' = apparso nelle ultime 6h, 'rare' = nelle ultime 24h, altrimenti 'confirmed'
        if age < 21600:
            status = "new"
        elif age < 86400:
            status = "rare"
        else:
            status = "confirmed"
        out.append({"direction": r["direction"], "ip": r["ip"], "port": r["port"],
                    "first_seen": r["first_seen"], "last_seen": r["last_seen"],
                    "max_connections": r["max_connections"], "status": status})
    return {"host": host, "peers": out}


def _security_ports(host):
    """Porte in ascolto storiche + correlazione nmap (listening vs reachable).
    Distingue 'N/A' (scan assente) da '0 CVE' (vulners disattivato) da CVE reali."""
    with db() as c:
        rows = c.execute(
            "SELECT proto, addr, port, first_seen, last_seen "
            "FROM security_ports WHERE host=? ORDER BY port", (host,)).fetchall()
    now = int(time.time())
    # porte raggiungibili dall'ultima scansione nmap
    scan = get_scan(host)
    reachable = {}   # "tcp/443" -> {service, cves, highest_cvss}
    scan_status = "none"
    if scan and scan.get("result"):
        scan_status = scan.get("status", "none")
        for p in (scan["result"].get("ports") or []):
            key = "%s/%d" % (p.get("proto") or "tcp", p.get("port") or 0)
            vulns = p.get("vulns") or []
            reachable[key] = {
                "service": p.get("service"), "product": p.get("product"),
                "version": p.get("version"), "cve_count": len(vulns),
                "highest_cvss": max((v.get("cvss") or 0) for v in vulns) if vulns else None,
                "has_exploit": any(v.get("exploit") for v in vulns),
            }
    out = []
    for r in rows:
        key = "%s/%d" % (r["proto"], r["port"])
        age = now - r["first_seen"]
        is_new = age < 21600
        rc = reachable.get(key)
        out.append({
            "proto": r["proto"], "addr": r["addr"], "port": r["port"],
            "first_seen": r["first_seen"], "last_seen": r["last_seen"],
            "is_new": is_new, "sensitive": r["port"] in SENSITIVE_PORTS,
            "nmap_reachable": rc is not None,
            "nmap_service": rc["service"] if rc else None,
            "nmap_cve_count": rc["cve_count"] if rc else None,
            "nmap_highest_cvss": rc["highest_cvss"] if rc else None,
            "nmap_has_exploit": rc["has_exploit"] if rc else None,
        })
    return {"host": host, "ports": out, "scan_status": scan_status,
            "nmap_enabled": NMAP_ENABLED, "vuln_enabled": NMAP_VULN}


# ---------------------------------------------------------------- web
# ============================================================ trasferimenti di file grandi
TX_HOST = os.environ.get("MON_TX_HOST", "").strip()            # card che mostra l'icona Trasferimenti
TX_PORTAL = os.environ.get("MON_TX_PORTAL_URL", "").rstrip("/")  # es. https://dl.example.com
TX_STAGING = os.path.join(DATA_DIR, "tx-staging")
TX_RESERVE = int(os.environ.get("MON_TX_RESERVE_GB", "50")) * 1024 ** 3   # spazio libero minimo sul monitor
TX_PROV = transfers.providers()
_tx_lock = threading.Lock()
_tx_busy = set()
SMTP = {"host": os.environ.get("MON_SMTP_HOST", "").strip(), "port": int(os.environ.get("MON_SMTP_PORT") or 465),
        "from": os.environ.get("MON_SMTP_FROM", "").strip(), "user": os.environ.get("MON_SMTP_USER", "").strip(),
        "password": os.environ.get("MON_SMTP_PASSWORD", ""),
        "insecure": os.environ.get("MON_SMTP_INSECURE", "1") == "1"}


def smtp_send(to, subject, text, html_body=None):
    if not (SMTP["host"] and SMTP["from"]):
        raise RuntimeError("SMTP non configurato")
    import smtplib
    import ssl
    from email.message import EmailMessage
    from email.utils import formataddr, formatdate, make_msgid
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = formataddr(("GPMonitor Trasferimenti", SMTP["from"])), to, subject
    m["Date"] = formatdate(localtime=True)
    m["Message-ID"] = make_msgid(domain=SMTP["from"].rpartition("@")[2] or None)
    m.set_content(text)
    if html_body:
        m.add_alternative(html_body, subtype="html")
    ctx = ssl.create_default_context()
    if SMTP["insecure"]:     # Mailu interno raggiunto via Tailscale per IP
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    if SMTP["port"] == 465:
        s = smtplib.SMTP_SSL(SMTP["host"], SMTP["port"], context=ctx, timeout=30)
    else:
        s = smtplib.SMTP(SMTP["host"], SMTP["port"], timeout=30)
        s.starttls(context=ctx)
    try:
        if SMTP["password"]:
            s.login(SMTP["user"] or SMTP["from"], SMTP["password"])
        s.send_message(m)
    finally:
        s.quit()


def tx_get(tid):
    with db() as c:
        r = c.execute("SELECT * FROM transfers WHERE id=?", (tid,)).fetchone()
    return dict(r) if r else None


def tx_set(tid, **kw):
    with db() as c:
        c.execute("UPDATE transfers SET %s WHERE id=?" % ",".join("%s=?" % k for k in kw), list(kw.values()) + [tid])


def tx_path(tid):
    return os.path.join(TX_STAGING, tid + ".part")


def tx_state():
    with db() as c:
        rows = [dict(r) for r in c.execute("SELECT * FROM transfers ORDER BY created DESC LIMIT 500")]
        dl = c.execute("SELECT COUNT(*), COALESCE(SUM(bytes),0) FROM transfer_downloads WHERE ts>?",
                       (int(time.time()) - 30 * 86400,)).fetchone()
    return {"host": TX_HOST, "portal": TX_PORTAL, "chunk": transfers.CHUNK, "purge_days": transfers.PURGE_AFTER_DAYS,
            "smtp": bool(SMTP["host"] and SMTP["from"]), "retention_choices": transfers.RETENTION_CHOICES,
            "free": shutil.disk_usage(DATA_DIR).free if os.path.isdir(DATA_DIR) else None,
            "providers": [p.info() for p in TX_PROV.values()],
            "items": [transfers.public_view(r) for r in rows],
            "stats": {"downloads_30d": dl[0], "bytes_30d": dl[1],
                      "active": sum(1 for r in rows if r["status"] == "attivo"),
                      "stored": sum(r["size"] for r in rows if r["status"] in ("attivo", "in_invio"))}}


def tx_detail(tid):
    t = tx_get(tid)
    if not t:
        return None
    with db() as c:
        dls = [dict(r) for r in c.execute(
            "SELECT ts,ip,ua,status,bytes,complete,duration_ms,range_start,recipient_id FROM transfer_downloads "
            "WHERE transfer_id=? ORDER BY id DESC LIMIT 500", (tid,))]
        rc = [dict(r) for r in c.execute(
            "SELECT id,email,check_status,sent_ts,send_error,opened_ts,first_dl_ts,last_dl_ts,downloads,last_ip,token "
            "FROM transfer_recipients WHERE transfer_id=? ORDER BY id", (tid,))]
        names = {r["id"]: r["email"] for r in rc}
        for d in dls:
            d["recipient"] = names.get(d.pop("recipient_id", None))
    for r in rc:
        r["link"] = TX_PORTAL + "/t/" + r.pop("token") if TX_PORTAL else ""
    return {"item": transfers.public_view(t), "downloads": dls, "recipients": rc}


def tx_create(b, user, source="upload"):
    prov = TX_PROV.get(b.get("provider") or "")
    if not prov or not prov.configured():
        return 400, {"error": "provider non configurato"}
    files = None
    try:
        days = int(b.get("expires_days") or 7)
        maxd = int(b.get("max_downloads") or 0)
        keep = int(b.get("retention_days") if b.get("retention_days") is not None else transfers.PURGE_AFTER_DAYS)
        if isinstance(b.get("files"), list) and b["files"]:
            files = [{"name": transfers.safe_member(f.get("name")), "size": int(f.get("size") or 0)}
                     for f in b["files"][:5000]]
            if any(f["size"] < 0 for f in files):
                raise ValueError
        size = sum(f["size"] for f in files) if files else int(b.get("size") or 0)
    except (TypeError, ValueError, AttributeError):
        return 400, {"error": "valori non validi"}
    if files and (len(files) > 1 or b.get("zip")):
        name = os.path.basename(str(b.get("name") or "").replace("\\", "/")).strip()[:180] or \
            "trasferimento-%s" % time.strftime("%Y%m%d-%H%M")
        name = name if name.lower().endswith(".zip") else name + ".zip"
    else:
        name = os.path.basename(str((files[0]["name"] if files else b.get("name")) or "").replace("\\", "/")).strip()[:200]
        files = None
    if keep not in transfers.RETENTION_CHOICES:
        return 400, {"error": "permanenza non valida"}
    if not name or size <= 0:
        return 400, {"error": "file mancante"}
    cap = prov.caps.get("max_size_gb")
    if cap and size > cap * 1024 ** 3:
        return 400, {"error": "%s accetta file fino a %d GB" % (prov.label, cap)}
    os.makedirs(TX_STAGING, exist_ok=True)
    if shutil.disk_usage(TX_STAGING).free - size < TX_RESERVE:
        return 507, {"error": "spazio insufficiente sul monitor per l'appoggio del file"}
    if not 1 <= days <= 365 or not 0 <= maxd <= 10000:
        return 400, {"error": "scadenza 1-365 giorni, download 0-10000"}
    pw = str(b.get("password") or "")
    if pw and len(pw) < 8:
        return 400, {"error": "password di almeno 8 caratteri"}
    rcpt = transfers.split_recipients(str(b.get("recipients") or ""))
    bad = [(e, transfers.check_email(e)) for e in rcpt]
    bad = ["%s: %s" % (e, r[1]) for e, r in bad if r[0] in ("non_valido", "dominio_inesistente", "dominio_senza_mail")]
    if bad:
        return 400, {"error": "destinatari non validi — " + "; ".join(bad)}
    e2e = b.get("e2e")
    if e2e is not None:
        if files or not transfers.e2e_header_ok(e2e, size):
            return 400, {"error": "dati di cifratura non validi"}
        if not rcpt:
            return 400, {"error": "la cifratura richiede almeno un destinatario registrato"}
        with db() as c:
            err = portal_users.check_e2e_recipients(c, e2e, rcpt)
        if err:
            return 400, {"error": err}
    rec = ", ".join(rcpt)[:2000]
    tid, token = transfers.new_ids()
    now = int(time.time())
    with db() as c:
        c.execute("INSERT INTO transfers (id,token,created,created_by,provider,name,size,ctype,status,upload_started,"
                  "expires,pw_hash,max_downloads,recipients,message,source,files,orig_size,retention_days,e2e) "
                  "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                  (tid, token, now, user, prov.id, name, size, str(b.get("ctype") or "")[:100], "caricamento", now,
                   now + days * 86400, transfers.hash_pw(pw) if pw else None, maxd or None, rec,
                   str(b.get("message") or "")[:1000], source, json.dumps(files) if files else None,
                   size if files else None, keep, json.dumps(e2e) if e2e is not None else None))
        for e in rcpt:
            c.execute("INSERT INTO transfer_recipients (transfer_id,email,token,check_status) VALUES (?,?,?,?)",
                      (tid, e, transfers.new_ids()[1], transfers.check_email(e)[0]))
    open(tx_path(tid), "wb").close()
    return 200, {"id": tid, "chunk": transfers.CHUNK, "received": 0}


def tx_chunk(tid, off, length, rfile):
    t = tx_get(tid)
    if not t or t["status"] != "caricamento":
        return 409, {"error": "trasferimento non in caricamento"}
    if off != t["received"]:
        return 409, {"error": "offset errato", "received": t["received"]}
    if length <= 0 or length > transfers.CHUNK or off + length > t["size"]:
        return 400, {"error": "pezzo non valido"}
    with _tx_lock:
        with open(tx_path(tid), "r+b") as f:
            f.seek(off)
            left = length
            while left > 0:
                b = rfile.read(min(1024 * 1024, left))
                if not b:
                    break
                f.write(b)
                left -= len(b)
            f.truncate(off + length - left)
        if left:
            return 400, {"error": "pezzo incompleto"}
        tx_set(tid, received=off + length)
    return 200, {"received": off + length}


def tx_complete(tid, actor):
    t = tx_get(tid)
    if not t or t["status"] not in ("caricamento", "errore"):
        return 409, {"error": "stato non valido"}
    if t["received"] != t["size"] or not os.path.exists(tx_path(tid)):
        return 409, {"error": "upload incompleto", "received": t["received"]}
    if t["status"] == "caricamento":
        tx_set(tid, upload_ms=int((time.time() - t["upload_started"]) * 1000))
    tx_set(tid, status="in_invio", error=None, sent=0)
    threading.Thread(target=tx_push, args=(tid, actor), daemon=True).start()
    return 200, {"ok": True}


def tx_push(tid, actor):
    if tid in _tx_busy:
        return
    _tx_busy.add(tid)
    try:
        t = tx_get(tid)
        prov, path = TX_PROV[t["provider"]], tx_path(tid)
        if t.get("files"):
            files, zpath, z0 = json.loads(t["files"]), os.path.join(TX_STAGING, tid + ".zip"), time.time()
            last_z = [0.0]

            def zprog(n):
                if time.time() - last_z[0] > 2:
                    last_z[0] = time.time()
                    tx_set(tid, sent=n)
            tx_set(tid, status="compressione", sent=0)
            zsize = transfers.build_zip(path, files, zpath, zprog)
            os.remove(path)
            os.replace(zpath, path)
            with db() as c:
                c.execute("UPDATE transfers SET remote_meta=? WHERE id=?", (json.dumps({"zip_files": files}), tid))
            tx_set(tid, files=None, size=zsize, received=zsize, zip_ms=int((time.time() - z0) * 1000), status="in_invio", sent=0)
            t = tx_get(tid)
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for b in iter(lambda: f.read(4 * 1024 * 1024), b""):
                h.update(b)
        t0, last = time.time(), [0.0]

        def progress(n):
            if time.time() - last[0] > 2 or n >= t["size"]:
                last[0] = time.time()
                tx_set(tid, sent=n)
        tx_set(tid, sha256=h.hexdigest(), provider_started=int(t0))
        r = prov.upload(path, transfers.remote_key(t), t["name"], t["size"], progress, t)
        meta = dict(json.loads(t.get("remote_meta") or "{}"), **(r.get("remote_meta") or {}))
        tx_set(tid, status="attivo", sent=t["size"], remote_id=r["remote_id"],
               remote_meta=json.dumps(meta), provider_ms=int((time.time() - t0) * 1000))
        os.remove(path)
        audit(actor, "transfer_sent", "%s %s" % (tid, t["provider"]), "", True, t["name"])
        tx_notify_recipients(tid, actor)
    except Exception as e:
        tx_set(tid, status="errore", error=str(e)[:400])
        audit(actor, "transfer_sent", tid, "", False, str(e)[:300])
    finally:
        _tx_busy.discard(tid)


def _human(n):
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or u == "TB":
            return "%d %s" % (n, u) if u == "B" else "%.1f %s" % (n, u)
        n /= 1024.0


def tx_mail(t, r):
    link = "%s/t/%s" % (TX_PORTAL, r["token"])
    exp = time.strftime("%d/%m/%Y %H:%M", time.localtime(t["expires"]))
    msg = (t.get("message") or "").strip()
    pw = "\nIl file è protetto da password: te la comunicherà il mittente su un altro canale.\n" if t.get("pw_hash") else ""
    if t.get("e2e"):
        pw += ("\nIl file è cifrato end-to-end: aprilo dal dispositivo su cui hai generato la tua chiave "
               "(o ripristina il backup della chiave).\n")
    text = ("Ciao,\n\nti è stato inviato un file: %s (%s).\n%s\nScaricalo da questo link personale, valido fino al %s:\n%s\n%s"
            "\nIl link è personale: ogni download viene registrato.\n" % (
                t["name"], _human(t["size"]), ("\n" + msg + "\n") if msg else "", exp, link, pw))
    e = html.escape
    body = ('<div style="font:15px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;max-width:520px;margin:auto;padding:24px;'
            'background:#0d1117;color:#e6edf3;border-radius:14px"><div style="font-size:13px;color:#a371f7;'
            'letter-spacing:.5px">FILE CONDIVISO CON TE</div><h2 style="margin:6px 0 2px;word-break:break-all">%s</h2>'
            '<div style="color:#8b949e;font-size:13px">%s · disponibile fino al %s</div>%s<p style="margin:22px 0">'
            '<a href="%s" style="background:linear-gradient(135deg,#7c3aed,#2563eb);color:#fff;text-decoration:none;'
            'padding:12px 22px;border-radius:10px;font-weight:600">Scarica il file</a></p><div style="color:#8b949e;'
            'font-size:12px">%sLink personale: ogni download viene registrato.</div></div>') % (
        e(t["name"]), _human(t["size"]), exp,
        ('<p style="white-space:pre-wrap;margin:16px 0 0">%s</p>' % e(msg)) if msg else "", e(link),
        ("Il file è protetto da password: te la comunicherà il mittente su un altro canale.<br>" if t.get("pw_hash") else "")
        + ("🔒 Cifrato end-to-end: si apre solo sul dispositivo con la tua chiave privata.<br>" if t.get("e2e") else ""))
    smtp_send(r["email"], "File condiviso con te: %s" % t["name"], text, body)


def tx_notify_recipients(tid, actor, rid=None):
    t = tx_get(tid)
    if not t or t["status"] != "attivo" or not TX_PORTAL:
        return 0
    with db() as c:
        q = "SELECT * FROM transfer_recipients WHERE transfer_id=?" + (" AND id=?" if rid else " AND sent_ts IS NULL")
        rows = [dict(r) for r in c.execute(q, (tid, rid) if rid else (tid,))]
    n = 0
    for r in rows:
        try:
            tx_mail(t, r)
            with db() as c:
                c.execute("UPDATE transfer_recipients SET sent_ts=?, send_error=NULL WHERE id=?", (int(time.time()), r["id"]))
            n += 1
        except Exception as e:
            with db() as c:
                c.execute("UPDATE transfer_recipients SET send_error=? WHERE id=?", (str(e)[:200], r["id"]))
    if rows:
        audit(actor, "transfer_mail", tid, "", n == len(rows), "%d/%d inviate" % (n, len(rows)))
    return n


def dl_users_state():
    now = int(time.time())
    with db() as c:
        users = []
        for u in c.execute("SELECT * FROM dl_users ORDER BY created DESC"):
            u = dict(u)
            keys = [dict(fp=k["fp"], label=k["label"], created=k["created"], verified_ts=k["verified_ts"],
                         verified_by=k["verified_by"], pub=k["pub"])
                    for k in c.execute("SELECT * FROM dl_keys WHERE user_id=? AND revoked_ts IS NULL ORDER BY id", (u["id"],))]
            users.append({"id": u["id"], "email": u["email"], "name": u["name"], "status": u["status"],
                          "quota": u["quota_bytes"], "used": transfers.dl_quota_used(c, u["id"]),
                          "created": u["created"], "invited_by": u["invited_by"], "activated": u["activated"],
                          "last_login": u["last_login"], "last_ip": u["last_ip"],
                          "invite_pending": bool(u["invite_hash"]) and (u["invite_expires"] or 0) > now,
                          "invite_expires": u["invite_expires"], "locked": (u["locked_until"] or 0) > now,
                          "sent": c.execute("SELECT COUNT(*) FROM transfers WHERE owner_dl=?", (u["id"],)).fetchone()[0],
                          "keys": keys})
        log = [dict(r) for r in c.execute("SELECT a.*, u.email FROM dl_audit a LEFT JOIN dl_users u ON u.id=a.user_id "
                                          "ORDER BY a.id DESC LIMIT 100")]
    return {"users": users, "audit": log, "portal": TX_PORTAL, "smtp": bool(SMTP["host"] and SMTP["from"]),
            "default_quota_gb": transfers.DL_QUOTA_DEFAULT_GB}


def dl_invite_mail(email, name, link, quota, by):
    e = html.escape
    text = ("Ciao%s,\n\n%s ti ha invitato all'area riservata per inviare e ricevere file, anche cifrati end-to-end.\n"
            "Quota: %s.\n\nAttiva l'accesso entro %d giorni da questo link (password + app di autenticazione):\n%s\n"
            % (" " + name if name else "", by, _human(quota), transfers.DL_INVITE_DAYS, link))
    body = ('<div style="font:15px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;max-width:520px;margin:auto;padding:24px;'
            'background:#0d1117;color:#e6edf3;border-radius:14px"><div style="font-size:13px;color:#a371f7;letter-spacing:.5px">'
            'INVITO</div><h2 style="margin:6px 0 2px">Area riservata trasferimenti</h2><p>%s ti ha invitato a inviare e '
            'ricevere file, anche cifrati end-to-end. Quota: <b>%s</b>.</p><p style="margin:22px 0"><a href="%s" '
            'style="background:linear-gradient(135deg,#7c3aed,#2563eb);color:#fff;text-decoration:none;padding:12px 22px;'
            'border-radius:10px;font-weight:600">Attiva l\'accesso</a></p><div style="color:#8b949e;font-size:12px">Il link '
            'vale %d giorni. Ti serve un\'app di autenticazione (Google Authenticator, 1Password, Authy…).</div></div>') % (
        e(by), _human(quota), e(link), transfers.DL_INVITE_DAYS)
    smtp_send(email, "Invito all'area riservata trasferimenti", text, body)


def dl_action(act, b, user, ip):
    now = int(time.time())
    try:
        uid = int(b.get("id") or 0)
    except (TypeError, ValueError):
        uid = 0
    with db() as c:
        u = c.execute("SELECT * FROM dl_users WHERE id=?", (uid,)).fetchone() if uid else None
        if act == "invite":
            email = str(b.get("email") or "").strip().lower()
            st, note = transfers.check_email(email)
            if st in ("non_valido", "dominio_inesistente", "dominio_senza_mail"):
                return 400, {"error": "email non valida: %s" % note}
            try:
                q = float(b.get("quota_gb") or transfers.DL_QUOTA_DEFAULT_GB)
            except (TypeError, ValueError):
                return 400, {"error": "quota non valida"}
            if not 0.1 <= q <= 10240:
                return 400, {"error": "quota tra 0,1 e 10240 GB"}
            if c.execute("SELECT 1 FROM dl_users WHERE email=?", (email,)).fetchone():
                return 409, {"error": "utente già presente"}
            uid = c.execute("INSERT INTO dl_users (email,name,status,quota_bytes,created,invited_by) VALUES (?,?,?,?,?,?)",
                            (email, str(b.get("name") or "").strip()[:80] or None, "invitato", int(q * 1024 ** 3), now,
                             user["name"])).lastrowid
            u = c.execute("SELECT * FROM dl_users WHERE id=?", (uid,)).fetchone()
            act = "resend-invite"
        if not u:
            return 404, {"error": "utente inesistente"}
        u = dict(u)
        res = {"ok": True}
        if act in ("resend-invite", "reset"):
            tok = secrets.token_urlsafe(32)
            fields = "invite_hash=?, invite_expires=?"
            vals = [portal_users.sha(tok), now + transfers.DL_INVITE_DAYS * 86400]
            if act == "reset" or u["status"] == "invitato":
                fields += ", totp_secret=NULL, totp_last=NULL"
            if act == "reset":
                fields += ", status='invitato', pw_hash=NULL"
                c.execute("DELETE FROM dl_sessions WHERE user_id=?", (uid,))
            elif u["status"] != "invitato":
                return 409, {"error": "utente già attivo: usa il reset"}
            c.execute("UPDATE dl_users SET %s WHERE id=?" % fields, vals + [uid])
            link = "%s/invito/%s" % (TX_PORTAL, tok)
            try:
                dl_invite_mail(u["email"], u["name"], link, u["quota_bytes"], user["name"])
                res["mailed"] = True
            except Exception as e:
                res.update(mailed=False, mail_error=str(e)[:160])
            res["link"] = link
        elif act == "quota":
            try:
                q = float(b.get("quota_gb"))
            except (TypeError, ValueError):
                return 400, {"error": "quota non valida"}
            if not 0.1 <= q <= 10240:
                return 400, {"error": "quota tra 0,1 e 10240 GB"}
            c.execute("UPDATE dl_users SET quota_bytes=? WHERE id=?", (int(q * 1024 ** 3), uid))
        elif act == "suspend":
            c.execute("UPDATE dl_users SET status='sospeso' WHERE id=?", (uid,))
            c.execute("DELETE FROM dl_sessions WHERE user_id=?", (uid,))
        elif act == "reactivate":
            if u["status"] != "sospeso":
                return 409, {"error": "utente non sospeso"}
            c.execute("UPDATE dl_users SET status=?, fails=0, locked_until=NULL WHERE id=?",
                      ("attivo" if u["pw_hash"] else "invitato", uid))
        elif act == "unlock":
            c.execute("UPDATE dl_users SET fails=0, locked_until=NULL WHERE id=?", (uid,))
        elif act in ("verify-key", "revoke-key"):
            fp = str(b.get("fp") or "")
            col = "verified_ts=?, verified_by=?" if act == "verify-key" else "revoked_ts=?, verified_by=COALESCE(verified_by,?)"
            if not c.execute("UPDATE dl_keys SET %s WHERE user_id=? AND fp=? AND revoked_ts IS NULL" % col,
                             (now, user["name"], uid, fp)).rowcount:
                return 404, {"error": "chiave inesistente"}
        elif act == "delete":
            if c.execute("SELECT COUNT(*) FROM transfers WHERE owner_dl=? AND purged_ts IS NULL AND status NOT IN "
                         "('eliminato','errore')", (uid,)).fetchone()[0]:
                return 409, {"error": "l'utente ha invii ancora presenti: revocali o attendi la cancellazione, "
                                      "oppure sospendilo"}
            c.execute("DELETE FROM dl_sessions WHERE user_id=?", (uid,))
            c.execute("UPDATE dl_keys SET revoked_ts=COALESCE(revoked_ts,?) WHERE user_id=?", (now, uid))
            c.execute("DELETE FROM dl_users WHERE id=?", (uid,))
        else:
            return 404, {"error": "azione sconosciuta"}
        portal_users.audit(c, uid, "admin:" + user["name"], act, ip, True, u["email"])
    audit(user["name"], "dl_user_" + act.replace("-", "_"), u["email"], ip, True)
    return 200, res


def tx_stats(days=30):
    now = int(time.time())
    since = now - days * 86400
    day = lambda ts: time.strftime("%Y-%m-%d", time.localtime(ts))
    series = {day(now - i * 86400): {"dl": 0, "dl_bytes": 0, "up": 0, "up_bytes": 0} for i in range(days)}
    with db() as c:
        for ts, n, done in c.execute("SELECT ts,bytes,complete FROM transfer_downloads WHERE ts>? AND bytes>0", (since,)):
            d = series.get(day(ts))
            if d:
                d["dl"] += 1 if done else 0
                d["dl_bytes"] += n or 0
        for ts, n in c.execute("SELECT created,size FROM transfers WHERE created>?", (since,)):
            d = series.get(day(ts))
            if d:
                d["up"] += 1
                d["up_bytes"] += n or 0
        prov = [dict(r) for r in c.execute(
            "SELECT provider, COUNT(*) n, COALESCE(SUM(size),0) bytes, SUM(CASE WHEN provider_ms>0 THEN size END) sb, "
            "SUM(CASE WHEN provider_ms>0 THEN provider_ms END) sms, SUM(CASE WHEN upload_ms>0 THEN size END) ub, "
            "SUM(CASE WHEN upload_ms>0 THEN upload_ms END) ums, COALESCE(SUM(downloads),0) downloads "
            "FROM transfers GROUP BY provider")]
        ips = [dict(r) for r in c.execute(
            "SELECT ip, COUNT(*) n, COALESCE(SUM(bytes),0) bytes, MAX(ts) last FROM transfer_downloads "
            "WHERE ts>? AND bytes>0 GROUP BY ip ORDER BY bytes DESC LIMIT 10", (since,))]
        rc = [dict(r) for r in c.execute(
            "SELECT email, COUNT(*) sent, SUM(CASE WHEN opened_ts THEN 1 ELSE 0 END) opened, "
            "SUM(CASE WHEN first_dl_ts THEN 1 ELSE 0 END) downloaded FROM transfer_recipients "
            "GROUP BY email ORDER BY sent DESC LIMIT 10")]
        att = c.execute("SELECT COUNT(*), SUM(complete), SUM(CASE WHEN status='password errata' THEN 1 ELSE 0 END) "
                        "FROM transfer_downloads WHERE ts>?", (since,)).fetchone()
        stat = dict(c.execute("SELECT status, COUNT(*) FROM transfers GROUP BY status").fetchall())
    for p in prov:
        p["mbps_provider"] = round(p["sb"] / p["sms"] * 1000 / 1048576, 1) if p.get("sms") else None
        p["mbps_upload"] = round(p["ub"] / p["ums"] * 1000 / 1048576, 1) if p.get("ums") else None
        for k in ("sb", "sms", "ub", "ums"):
            p.pop(k, None)
    return {"days": [dict(v, day=k) for k, v in sorted(series.items())], "providers": prov, "ips": ips,
            "recipients": rc, "status": stat,
            "attempts": {"total": att[0] or 0, "complete": att[1] or 0, "bad_password": att[2] or 0}}


def tx_remote_delete(t):
    if t.get("remote_id") and not t.get("purged_ts"):
        TX_PROV[t["provider"]].delete(t)
    try:
        os.remove(tx_path(t["id"]))
    except OSError:
        pass


def tx_action(act, b, user, ip):
    tid = str(b.get("id") or "")
    t = tx_get(tid)
    if not t:
        return 404, {"error": "trasferimento inesistente"}
    now = int(time.time())
    if act == "revoke":
        if t["status"] in ("eliminato", "revocato"):
            return 409, {"error": "già %s" % t["status"]}
        tx_set(tid, status="revocato", revoked_by=user["name"], revoked_ts=now)
    elif act == "reactivate":
        if t["status"] not in ("revocato", "scaduto") or t.get("purged_ts"):
            return 409, {"error": "non riattivabile"}
        tx_set(tid, status="attivo", revoked_by=None, revoked_ts=None,
               expires=max(t["expires"], now + 86400))
    elif act == "extend":
        try:
            days = int(b.get("days") or 0)
        except (TypeError, ValueError):
            days = 0
        if not 1 <= days <= 365 or t.get("purged_ts"):
            return 400, {"error": "proroga 1-365 giorni su un file ancora presente"}
        tx_set(tid, expires=max(t["expires"], now) + days * 86400,
               status="attivo" if t["status"] == "scaduto" else t["status"])
    elif act == "limits":
        try:
            maxd = int(b.get("max_downloads") or 0)
        except (TypeError, ValueError):
            return 400, {"error": "valore non valido"}
        kw = {"max_downloads": maxd or None}
        if "password" in b:
            pw = str(b.get("password") or "")
            if pw and len(pw) < 8:
                return 400, {"error": "password di almeno 8 caratteri"}
            kw["pw_hash"] = transfers.hash_pw(pw) if pw else None
        tx_set(tid, **kw)
    elif act == "retry":
        return tx_complete(tid, user["name"])
    elif act == "resend":
        if not SMTP["host"]:
            return 400, {"error": "invio mail non configurato: copia il link personale"}
        rid = int(b.get("rid") or 0) or None
        n = tx_notify_recipients(tid, user["name"], rid)
        return 200, {"ok": True, "sent": n}
    elif act == "retention":
        try:
            keep = int(b.get("retention_days"))
        except (TypeError, ValueError):
            keep = -1
        if keep not in transfers.RETENTION_CHOICES or t.get("purged_ts"):
            return 400, {"error": "permanenza non valida"}
        tx_set(tid, retention_days=keep)
    elif act == "delete":
        if user["role"] != "admin":
            return 403, {"error": "richiede admin"}
        try:
            tx_remote_delete(t)
        except Exception as e:
            return 502, {"error": "cancellazione dal provider fallita: %s" % str(e)[:200]}
        tx_set(tid, status="eliminato", purged_ts=now)
    else:
        return 404, {"error": "azione sconosciuta"}
    audit(user["name"], "transfer_" + act, tid, ip, True, t["name"])
    return 200, {"ok": True}


def tx_share_report(b, user):
    try:
        rid = int(b.get("report_id") or 0)
    except (TypeError, ValueError):
        rid = 0
    r = ai_report(rid or None)
    if not r:
        return 404, {"error": "report non trovato"}
    fleet_report.TZ = LOCAL_TZ
    body = fleet_report.to_pdf(r)
    b = dict(b, name=fleet_report.filename(r, "pdf"), size=len(body), ctype="application/pdf")
    code, res = tx_create(b, user["name"], source="report #%s" % r.get("id"))
    if code != 200:
        return code, res
    with open(tx_path(res["id"]), "wb") as f:
        f.write(body)
    tx_set(res["id"], received=len(body))
    return tx_complete(res["id"], user["name"]) if code == 200 else (code, res)


def tx_maintenance():
    """Scadenze, cancellazione dal provider dopo la scadenza, upload abbandonati, conteggi TransferNow."""
    now = int(time.time())
    with db() as c:
        c.execute("UPDATE transfers SET status='scaduto' WHERE status='attivo' AND expires<?", (now,))
        rows = [dict(r) for r in c.execute(
            "SELECT * FROM transfers WHERE purged_ts IS NULL AND (status IN ('scaduto','revocato') "
            "OR (status='caricamento' AND upload_started<?) OR (status='attivo' AND provider='transfernow' "
            "AND COALESCE(last_poll,0)<?))", (now - 2 * 86400, now - 900))]
    rows = [t for t in rows if t["status"] not in ("scaduto", "revocato") or transfers.purge_at(t) <= now]
    for t in rows:
        try:
            if t["status"] == "caricamento":
                tx_remote_delete(t)
                tx_set(t["id"], status="errore", error="upload interrotto e abbandonato", purged_ts=now)
            elif t["status"] == "attivo":
                p = TX_PROV[t["provider"]].poll(t)
                tx_set(t["id"], last_poll=now, provider_downloads=p.get("provider_downloads"))
            else:
                tx_remote_delete(t)
                tx_set(t["id"], status="eliminato", purged_ts=now)
                audit("sistema", "transfer_purge", t["id"], "", True, t["name"])
        except Exception as e:
            tx_set(t["id"], last_poll=now, error=str(e)[:300])


def tx_queue():
    """Invii caricati dal portale dl (utenti invitati): il push verso il provider lo fa il monitor."""
    with db() as c:
        rows = [dict(r) for r in c.execute("SELECT id,created_by FROM transfers WHERE status='in_coda'")]
    for r in rows:
        with db() as c:
            if not c.execute("UPDATE transfers SET status='in_invio', sent=0, error=NULL WHERE id=? AND status='in_coda'",
                             (r["id"],)).rowcount:
                continue
        threading.Thread(target=tx_push, args=(r["id"], r["created_by"]), daemon=True).start()


def tx_loop():
    last = 0
    while True:
        try:
            tx_queue()
        except Exception as e:
            print("transfers queue error:", str(e)[:200], flush=True)
        if time.time() - last >= 300:
            last = time.time()
            try:
                tx_maintenance()
            except Exception as e:
                print("transfers error:", str(e)[:200], flush=True)
        time.sleep(10)



class Handler(BaseHTTPRequestHandler):
    server_version = "gpmon"
    sys_version = ""
    def log_message(self, *a):
        pass  # niente rumore su stdout

    def end_headers(self):
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if self.path.startswith("/api/") or self.path.startswith("/login"):
            self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def _ip(self):
        """IP del client; dietro Caddy (rete docker) si usa l'ultimo X-Forwarded-For."""
        peer = self.client_address[0]
        try:
            pa = ipaddress.ip_address(peer)
            if pa.is_loopback or pa in ipaddress.ip_network("172.16.0.0/12"):
                xff = (self.headers.get("X-Forwarded-For") or "").split(",")[-1].strip()
                if xff:
                    ipaddress.ip_address(xff)
                    return xff
        except ValueError:
            pass
        return peer

    def _send(self, code, body, ctype, extra=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj), "application/json")

    def _read_json(self):
        try:
            n = int(self.headers.get("Content-Length", "0"))
            return json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return {}

    def _start_mfa(self, un, rec):
        m = umeta(rec)
        if m.get("mfa") and m.get("totp"):
            return {"stage": "mfa", "challenge": challenge_new(un, "mfa")}
        secret = authx.totp_new_secret()
        uri = authx.otpauth_uri(secret, un)
        return {"stage": "setup", "challenge": challenge_new(un, "setup", secret=secret),
                "secret": secret, "uri": uri, "qr": authx.qr_svg(uri)}

    def _auth_public(self, path, b, ip):
        if ip_blocked(ip):
            audit((b.get("username") or "")[:32], "login_blocked_ip", "", ip, False)
            return self._json(429, {"error": "troppi tentativi da questo indirizzo: riprova tra 15 minuti"})
        if path == "/api/register":           # solo il primo amministratore, a DB vuoto
            un, pw = (b.get("username") or "").strip(), b.get("password") or ""
            with _users_lock:
                if USERS:
                    return self._json(403, {"error": "registrazione chiusa: chiedi l'utenza a un amministratore"})
                if not USER_RE.match(un):
                    return self._json(400, {"error": "username non valido (3-32: lettere, cifre, . _ -)"})
                p = authx.pw_problem(pw, un)
                if p:
                    return self._json(400, {"error": p})
                make_user(un, pw, "admin", "active", created_by="setup iniziale")
                save_users()
                audit(un, "bootstrap_admin", un, ip, True)
                return self._json(200, self._start_mfa(un, USERS[un]))
        if path == "/api/login":
            un, pw = (b.get("username") or "").strip()[:64], b.get("password") or ""
            with _users_lock:
                rec = USERS.get(un)
                m = (rec or {}).get("meta") or {}
                if rec and (m.get("locked_until") or 0) > time.time():
                    ip_fail(ip)
                    audit(un, "login_fail", un, ip, False, "account bloccato")
                    return self._json(423, {"error": "account bloccato per troppi tentativi: riprova dopo le %s "
                                            "o chiedi lo sblocco a un amministratore"
                                            % time.strftime("%H:%M", time.localtime(m["locked_until"]))})
                if not rec:
                    authx.hash_pw(pw or "x", "00" * 16)     # tempo costante: non rivela gli utenti esistenti
                if not rec or not check_pw(rec, pw):
                    ip_fail(ip)
                    if rec:
                        user_fail(rec, un, ip, "password")
                    audit(un, "login_fail", un, ip, False, "credenziali errate")
                    return self._json(401, {"error": "credenziali non valide"})
                if rec.get("status") != "active":
                    audit(un, "login_fail", un, ip, False, "account " + str(rec.get("status")))
                    return self._json(403, {"error": "account in attesa di approvazione"
                                            if rec.get("status") == "pending" else "account disattivato"})
                m = umeta(rec)
                if int(m.get("iters") or authx.PBKDF_ITERS_LEGACY) < authx.PBKDF_ITERS:
                    set_password(rec, pw, m.get("must_change", False))       # rehash a 600k iterazioni
                if authx.pw_problem(pw, un):
                    m["must_change"] = True                                   # password vecchia/debole
                m["failed"] = 0
                save_users()
                return self._json(200, self._start_mfa(un, rec))
        # /api/login/step: secondo fattore, configurazione MFA, cambio password obbligato
        tok = b.get("challenge") or ""
        ch = _challenges.get(tok)
        if not ch or ch["exp"] < time.time():
            _challenges.pop(tok, None)
            return self._json(401, {"error": "accesso scaduto: reinserisci utente e password", "restart": True})
        un, st, via = ch["user"], ch["stage"], "TOTP"
        with _users_lock:
            rec = USERS.get(un)
            if not rec or rec.get("status") != "active":
                _challenges.pop(tok, None)
                return self._json(403, {"error": "account non attivo", "restart": True})
            m = umeta(rec)
            if st == "mfa":
                ok = False
                if b.get("recovery"):
                    via = "codice di recupero"
                    ok, left = authx.use_recovery(m.get("recovery") or [], b.get("recovery"))
                    if ok:
                        m["recovery"] = left
                else:
                    c = authx.totp_verify(m.get("totp"), b.get("code"), last_counter=m.get("totp_last"))
                    if c is not None:
                        ok, m["totp_last"] = True, c
                if not ok:
                    return self._step_fail(tok, ch, rec, un, ip, "codice MFA errato")
                if via != "TOTP":
                    audit(un, "recovery_used", un, ip, True, "%d codici rimasti" % len(m["recovery"]))
                save_users()
            elif st == "setup":
                c = authx.totp_verify(ch["secret"], b.get("code"))
                if c is None:
                    return self._step_fail(tok, ch, rec, un, ip, "codice di configurazione errato")
                codes = authx.recovery_codes()
                m.update(mfa=True, totp=ch.pop("secret"), totp_last=c, mfa_since=int(time.time()),
                         recovery=[authx.code_hash(x) for x in codes])
                save_users()
                audit(un, "mfa_enrolled", un, ip, True, "TOTP + 10 codici di recupero")
                ch.update(stage="recovery", exp=time.time() + CHALLENGE_S)
                return self._json(200, {"stage": "recovery", "challenge": tok, "codes": codes})
            elif st == "password":
                npw = b.get("new_password") or ""
                p = authx.pw_problem(npw, un) or ("deve essere diversa dalla precedente" if check_pw(rec, npw) else None)
                if p:
                    return self._json(400, {"error": p, "stage": "password", "challenge": tok})
                set_password(rec, npw)
                save_users()
                audit(un, "password_changed", un, ip, True, "al login")
            if m.get("must_change") and st != "password":
                ch.update(stage="password", exp=time.time() + CHALLENGE_S)
                return self._json(200, {"stage": "password", "challenge": tok})
            _challenges.pop(tok, None)
            m.update(last_login=int(time.time()), last_ip=ip, failed=0)
            save_users()
        stok = sess_create(un, ip, self.headers.get("User-Agent"))
        audit(un, "login_ok", un, ip, True, "MFA " + via)
        return self._json_cookie(200, {"ok": True, "stage": "done"}, cookie_str(stok))

    def _step_fail(self, tok, ch, rec, un, ip, why):
        ch["tries"] += 1
        ip_fail(ip)
        user_fail(rec, un, ip, "MFA")
        audit(un, "mfa_fail", un, ip, False, why)
        if ch["tries"] >= LOCK_AFTER or (umeta(rec).get("locked_until") or 0) > time.time():
            _challenges.pop(tok, None)
            return self._json(401, {"error": "troppi codici errati: ricomincia l'accesso", "restart": True})
        return self._json(401, {"error": why, "stage": ch["stage"], "challenge": tok,
                                "left": LOCK_AFTER - ch["tries"]})

    def _auth_private(self, path, b, user, ip):
        me = user["name"]
        if path == "/api/logout":
            with db() as c:
                c.execute("DELETE FROM sessions WHERE id=?", (self._sess["id"],))
            audit(me, "logout", me, ip, True)
            return 200, {"ok": True}
        with _users_lock:
            rec = USERS.get(me)
            m = umeta(rec)
            if path in ("/api/auth/elevate", "/api/me/recovery"):
                c = authx.totp_verify(m.get("totp"), b.get("code"), last_counter=m.get("totp_last"))
                if c is None:
                    ip_fail(ip)
                    user_fail(rec, me, ip, "conferma MFA")
                    audit(me, "mfa_confirm_fail", me, ip, False, path)
                    return 401, {"error": "codice MFA non valido"}
                m["totp_last"] = c
                if path == "/api/auth/elevate":
                    save_users()
                    with db() as cx:
                        cx.execute("UPDATE sessions SET elevated_until=? WHERE id=?",
                                   (int(time.time()) + ELEVATE_S, self._sess["id"]))
                    audit(me, "mfa_confirmed", me, ip, True, "azioni sensibili per %d min" % (ELEVATE_S // 60))
                    return 200, {"ok": True, "minutes": ELEVATE_S // 60}
                codes = authx.recovery_codes()
                m["recovery"] = [authx.code_hash(x) for x in codes]
                save_users()
                audit(me, "recovery_regenerated", me, ip, True)
                return 200, {"ok": True, "codes": codes}
            if path == "/api/me/password":
                old, new = b.get("old") or "", b.get("new") or ""
                if not check_pw(rec, old):
                    user_fail(rec, me, ip, "cambio password")
                    audit(me, "password_change_fail", me, ip, False, "password attuale errata")
                    return 403, {"error": "password attuale errata"}
                p = authx.pw_problem(new, me) or ("deve essere diversa dalla precedente" if old == new else None)
                if p:
                    return 400, {"error": p}
                set_password(rec, new)
                save_users()
                n = sess_revoke(me, except_sid=self._sess["id"])
                audit(me, "password_changed", me, ip, True, "%d altre sessioni chiuse" % n)
                return 200, {"ok": True, "revoked": n}
            if path == "/api/me/profile":
                fn, em = (b.get("full_name") or "").strip()[:80], (b.get("email") or "").strip()[:120]
                if em and not EMAIL_RE.match(em):
                    return 400, {"error": "email non valida"}
                m.update(full_name=fn, email=em)
                save_users()
                audit(me, "profile_updated", me, ip, True)
                return 200, {"ok": True}
        if path == "/api/auth/revoke":
            sid = (b.get("id") or "")[:16]
            with db() as c:
                r = c.execute("SELECT id, username, ip FROM sessions WHERE substr(id,1,16)=?", (sid,)).fetchone()
                if not r or len(sid) != 16:
                    return 404, {"error": "sessione inesistente"}
                if r["username"] != me and user["role"] != "admin":
                    return 403, {"error": "puoi chiudere solo le tue sessioni"}
                c.execute("DELETE FROM sessions WHERE id=?", (r["id"],))
            audit(me, "session_revoked", r["username"], ip, True, "sessione %s da %s" % (sid, r["ip"]))
            return 200, {"ok": True}
        if not path.startswith("/api/users/"):
            return 404, {"error": "not found"}
        # --- gestione utenti: solo admin, con conferma MFA recente
        if user["role"] != "admin":
            return 403, {"error": "richiede admin"}
        if not user["elevated"]:
            return 403, {"error": "conferma con il codice MFA", "elevate": True}
        act = path.rsplit("/", 1)[1]
        un = (b.get("username") or "").strip()
        with _users_lock:
            admins = sum(1 for r in USERS.values() if r.get("role") == "admin" and r.get("status") == "active")
            if act == "create":
                role = (b.get("role") or "viewer").strip()
                fn, em = (b.get("full_name") or "").strip()[:80], (b.get("email") or "").strip()[:120]
                if not USER_RE.match(un):
                    return 400, {"error": "username non valido (3-32: lettere, cifre, . _ -)"}
                if un in USERS:
                    return 400, {"error": "utente già esistente"}
                if role not in ROLES:
                    return 400, {"error": "ruolo non valido"}
                if em and not EMAIL_RE.match(em):
                    return 400, {"error": "email non valida"}
                tmp = authx.temp_password()
                make_user(un, tmp, role, "active", must_change=True, full_name=fn, email=em, created_by=me)
                save_users()
                audit(me, "user_created", un, ip, True, "ruolo " + role)
                return 200, {"ok": True, "temp_password": tmp}
            rec = USERS.get(un)
            if not rec:
                return 404, {"error": "utente inesistente"}
            m = umeta(rec)
            last_admin = rec.get("role") == "admin" and rec.get("status") == "active" and admins <= 1
            out, detail = {"ok": True}, ""
            if act == "update":
                ch = []
                role = b.get("role")
                if role is not None and role != rec.get("role"):
                    if role not in ROLES:
                        return 400, {"error": "ruolo non valido"}
                    if un == me:
                        return 400, {"error": "non puoi cambiare il tuo ruolo"}
                    if last_admin:
                        return 400, {"error": "è l'ultimo amministratore attivo"}
                    ch.append("ruolo %s→%s" % (rec.get("role"), role))
                    rec["role"] = role
                for k, lim in (("full_name", 80), ("email", 120)):
                    if k in b:
                        v = (b.get(k) or "").strip()[:lim]
                        if k == "email" and v and not EMAIL_RE.match(v):
                            return 400, {"error": "email non valida"}
                        if v != m.get(k, ""):
                            ch.append(k)
                            m[k] = v
                detail = ", ".join(ch) or "nessuna modifica"
            elif act == "approve":
                rec["status"] = "active"
            elif act == "reject":
                if rec.get("status") == "active":
                    return 400, {"error": "utente già attivo: usa Elimina"}
                USERS.pop(un, None)
            elif act in ("disable", "delete"):
                if un == me:
                    return 400, {"error": "non puoi disattivare o eliminare te stesso"}
                if last_admin:
                    return 400, {"error": "è l'ultimo amministratore attivo"}
                if act == "disable":
                    rec["status"] = "disabled"
                else:
                    USERS.pop(un, None)
                detail = "%d sessioni chiuse" % sess_revoke(un)
            elif act in ("enable", "unlock"):
                if act == "enable":
                    rec["status"] = "active"
                m.update(failed=0, locked_until=0)
            elif act == "reset-password":
                tmp = authx.temp_password()
                set_password(rec, tmp, must_change=True)
                m.update(failed=0, locked_until=0)
                out["temp_password"] = tmp
                detail = "%d sessioni chiuse" % sess_revoke(un)
            elif act == "reset-mfa":
                for k in ("totp", "totp_last", "recovery", "mfa_since"):
                    m.pop(k, None)
                m["mfa"] = False
                detail = "%d sessioni chiuse; nuova configurazione al prossimo accesso" % sess_revoke(un)
            else:
                return 404, {"error": "azione sconosciuta"}
            save_users()
        audit(me, "user_" + act.replace("-", "_"), un, ip, True, detail)
        return 200, out

    def _remediation_post(self, path, b, user):
        if path == "/api/remediation/run":
            if _rem_state["running"]:
                return 409, {"error": "remediation già in corso"}
            threading.Thread(target=night_run, args=("manuale", bool(b.get("dry")), bool(b.get("approved_only"))),
                             daemon=True).start()
            return 200, {"started": True}
        if path == "/api/remediation/config":
            cfg = rem_cfg()
            for k in ("enabled", "auto_low", "dry_run"):
                if k in b:
                    cfg[k] = bool(b[k])
            if "max_actions" in b:
                cfg["max_actions"] = max(1, min(50, int(b["max_actions"] or 1)))
            if "hour" in b:
                cfg["hour"] = max(0, min(22, int(b["hour"] or 0)))
            if isinstance(b.get("gates"), dict):
                g = dict(cfg.get("gates") or {})
                for pb, mode in b["gates"].items():
                    if pb in remediation.BY_ID and mode in remediation.GATE_MODES:
                        g[pb] = mode
                cfg["gates"] = g
            set_setting("remediation_cfg", json.dumps(cfg))
            return 200, {"ok": True, "cfg": cfg}
        if path == "/api/remediation/decide":
            oid, dec = int(b.get("id") or 0), b.get("decision")
            if dec == "approve_all":
                with db() as c:
                    n = c.execute("UPDATE remediation_ops SET status='approvata', decided_by=?, decided_ts=? "
                                  "WHERE status IN ('in_attesa','proposta')", (user["name"], int(time.time()))).rowcount
                return 200, {"ok": True, "approved": n}
            with db() as c:
                r = c.execute("SELECT * FROM remediation_ops WHERE id=?", (oid,)).fetchone()
            if not r:
                return 404, {"error": "operazione non trovata"}
            r = dict(r)
            if r["status"] not in REM_OPEN:
                return 400, {"error": "operazione già chiusa (%s)" % r["status"]}
            now = int(time.time())
            if dec == "reject":
                rem_set(oid, status="rifiutata" if r["risk"] != "high" else "archiviata",
                        decided_by=user["name"], decided_ts=now)
                return 200, {"ok": True}
            if dec == "approve":
                rem_set(oid, status="approvata", decided_by=user["name"], decided_ts=now)
                return 200, {"ok": True}
            if dec == "run":
                if _rem_state["running"]:
                    return 409, {"error": "remediation già in corso"}
                rem_set(oid, decided_by=user["name"], decided_ts=now)
                threading.Thread(target=_exec_now, args=(oid, user["name"]), daemon=True).start()
                return 200, {"started": True}
            return 400, {"error": "decisione non valida"}
        if path == "/api/maintenance":
            host = (b.get("host") or "*").strip()
            df, dt = (b.get("day_from") or "").strip(), (b.get("day_to") or "").strip() or None
            kind, scope = b.get("kind"), b.get("scope")
            unit = (b.get("unit") or "").strip() or None
            dre = re.compile(r"^\d{4}-\d{2}-\d{2}$")
            if host != "*" and not any(n == host for n, _ in HOSTS):
                return 400, {"error": "server non valido"}
            if not dre.match(df) or (dt and (not dre.match(dt) or dt < df)):
                return 400, {"error": "date non valide (AAAA-MM-GG)"}
            if kind not in remediation.KINDS or scope not in remediation.SCOPES:
                return 400, {"error": "tipo o ambito non validi"}
            if scope == "unit" and (not unit or not remediation.UNIT_RE.match(unit)):
                return 400, {"error": "unit non valida"}
            with db() as c:
                c.execute("INSERT INTO maintenance (host,day_from,day_to,kind,scope,unit,note,created_by,created_ts) "
                          "VALUES (?,?,?,?,?,?,?,?,?)", (host, df, dt, kind, scope, unit,
                                                         (b.get("note") or "")[:200], user["name"], int(time.time())))
            return 200, {"ok": True, "maint": maint_rows()}
        if path == "/api/maintenance/delete":
            with db() as c:
                c.execute("DELETE FROM maintenance WHERE id=?", (int(b.get("id") or 0),))
            return 200, {"ok": True, "maint": maint_rows()}
        return 404, {"error": "rotta sconosciuta"}

    def _hosts_list(self):
        return [{"name": n, "target": t, "descr": HOST_DESCR.get(n, ""),
                 "provider": HOST_PROVIDER.get(n, "")} for n, t in HOSTS]

    def _json_cookie(self, code, obj, cookie):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if cookie:
            if self.headers.get("X-Forwarded-Proto", "").lower() == "https":
                cookie += "; Secure"
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def _cookie(self, name):
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == name:
                return v
        return None

    def _user(self):
        s = sess_lookup(self._cookie(COOKIE))
        if not s:
            return None
        rec = USERS.get(s["username"])
        if not rec or rec.get("status") != "active" or not (rec.get("meta") or {}).get("mfa"):
            return None          # MFA obbligatorio: senza secondo fattore nessuna sessione vale
        self._sess = s
        return {"name": s["username"], "role": rec.get("role"), "status": rec.get("status"),
                "sid": s["id"][:16], "elevated": (s.get("elevated_until") or 0) > time.time()}

    def _serve_file(self, fname, ctype="text/html; charset=utf-8"):
        try:
            with open(os.path.join(HERE, fname), "rb") as f:
                self._send(200, f.read(), ctype)
        except Exception:
            self._send(500, "%s non trovato" % fname, "text/plain")

    def do_GET(self):
        u = urlparse(self.path)
        # rotte pubbliche (pagina di login / stato auth)
        if u.path == "/login":
            return self._serve_file("login.html")
        if u.path == "/api/authstate":
            return self._json(200, {"needs_setup": len(USERS) == 0})
        # gate: tutto il resto richiede sessione valida
        user = self._user()
        if not user:
            if u.path.startswith("/api/"):
                return self._json(401, {"error": "non autenticato"})
            self.send_response(302)
            self.send_header("Location", "/login")
            self.end_headers()
            return
        if u.path == "/api/remediation":
            return self._json(200, remediation_overview())
        if u.path == "/api/ai/overview":
            return self._json(200, {"kpis": compute_fleet_kpis(), "report": ai_report(),
                                    "state": dict(_ai_state),
                                    "ai": {"enabled": AI_ENABLED, "configured": bool(_ai_chat()),
                                           "model": AI_LLM_MODEL if _ai_chat() else "",
                                           "hour": AI_HOUR, "tz": str(LOCAL_TZ),
                                           "agents": fleet_agents.AGENTS}})
        if u.path == "/api/ai/reports":
            return self._json(200, {"reports": ai_reports()})
        if u.path == "/api/ai/report":
            q = parse_qs(u.query)
            try:
                rid = int((q.get("id") or ["0"])[0])
            except ValueError:
                rid = 0
            r = ai_report(rid) if rid else None
            return self._json(200 if r else 404, r or {"error": "report non trovato"})
        if u.path == "/api/ai/export":
            q = parse_qs(u.query)
            fmt = (q.get("fmt") or ["md"])[0]
            try:
                rid = int((q.get("id") or ["0"])[0])
            except ValueError:
                rid = 0
            r = ai_report(rid or None)
            if not r or fmt not in ("md", "pdf"):
                return self._json(404, {"error": "report non trovato"})
            fleet_report.TZ = LOCAL_TZ
            body = fleet_report.to_pdf(r) if fmt == "pdf" else fleet_report.to_markdown(r)
            ctype = "application/pdf" if fmt == "pdf" else "text/markdown; charset=utf-8"
            return self._send(200, body, ctype, {
                "Content-Disposition": 'attachment; filename="%s"' % fleet_report.filename(r, fmt),
                "Cache-Control": "no-store"})
        if u.path == "/api/transfers":
            return self._json(200, tx_state())
        if u.path == "/api/dlusers":
            if user["role"] != "admin":
                return self._json(403, {"error": "richiede admin"})
            return self._json(200, dl_users_state())
        if u.path == "/e2e.js":
            return self._serve_file("e2e.js", "text/javascript; charset=utf-8")
        if u.path == "/api/transfers/stats":
            return self._json(200, tx_stats())
        if u.path == "/api/transfers/detail":
            d = tx_detail((parse_qs(u.query).get("id") or [""])[0])
            return self._json(200, d) if d else self._json(404, {"error": "trasferimento inesistente"})
        if u.path == "/api/me":
            with _users_lock:
                pub = user_public(user["name"], USERS.get(user["name"]) or {})
            pub.update(user, version=VERSION, build=BUILD_DATE, author=AUTHOR,
                       session_hours=SESSION_TTL // 3600, idle_min=SESSION_IDLE // 60,
                       can_operate=user["role"] in ("admin", "operator"), tx_host=TX_HOST)
            return self._json(200, pub)
        if u.path == "/api/users":
            if user["role"] != "admin":
                return self._json(403, {"error": "richiede admin"})
            with _users_lock:
                lst = [user_public(n, r) for n, r in USERS.items()]
            counts = {}
            for se in sess_list():
                counts[se["user"]] = counts.get(se["user"], 0) + 1
            for x in lst:
                x["sessions"] = counts.get(x["name"], 0)
            lst.sort(key=lambda x: (x["status"] != "pending", x["name"]))
            return self._json(200, {"users": lst, "roles": list(ROLES), "lock_after": LOCK_AFTER})
        if u.path == "/api/auth/sessions":
            lst = sess_list(None if user["role"] == "admin" else user["name"])
            for x in lst:
                x["current"] = x["id"] == user["sid"]
            return self._json(200, {"sessions": lst})
        if u.path == "/api/auth/audit":
            if user["role"] != "admin":
                return self._json(403, {"error": "richiede admin"})
            qs = parse_qs(u.query)
            try:
                lim = max(1, min(2000, int((qs.get("limit") or ["400"])[0])))
            except ValueError:
                lim = 400
            with db() as c:
                rows = [dict(r) for r in c.execute("SELECT * FROM auth_audit ORDER BY id DESC LIMIT ?", (lim,))]
            return self._json(200, {"events": rows})
        if u.path in ("/", "/index.html"):
            return self._serve_file("dashboard.html")
        if u.path == "/api/latest":
            with _lock:
                payload = {
                    "hosts": [n for n, _ in HOSTS],
                    "descr": dict(HOST_DESCR),
                    "provider": dict(HOST_PROVIDER),
                    "interval": INTERVAL,
                    "server_ts": int(time.time()),
                    "data": dict(_latest),
                }
            self._send(200, json.dumps(payload), "application/json")
        elif u.path == "/api/history":
            q = parse_qs(u.query)
            host = (q.get("host") or [""])[0]
            # finestra temporale: 'minutes' ha priorità su 'hours', cap alla retention
            if q.get("minutes"):
                mins = max(1, int(float(q["minutes"][0])))
            else:
                mins = max(1, int(float((q.get("hours") or ["6"])[0]))) * 60
            mins = min(mins, RETENTION_H * 60)
            since = int(time.time()) - mins * 60
            cols = ("ts,mem_used,mem_total,disk_pct,net_rx_rate,net_tx_rate,"
                    "fw_drop_rate,estab,ssh_failed_1h,cont_running,cont_total,"
                    "dock_cpu,dock_mem")

            def fetch(h):
                with db() as c:
                    rows = c.execute(
                        "SELECT %s FROM metrics WHERE host=? AND ts>=? ORDER BY ts" % cols,
                        (h, since)).fetchall()
                data = [dict(r) for r in rows]
                cap = 700  # downsample per non spedire payload enormi
                if len(data) > cap:
                    step = len(data) // cap + 1
                    data = data[::step]
                return data

            if host:  # compat: singolo host -> lista
                self._send(200, json.dumps(fetch(host)), "application/json")
            else:     # tutti gli host -> {host: [righe]}
                out = {n: fetch(n) for n, _ in list(HOSTS)}
                self._send(200, json.dumps(out), "application/json")
        elif u.path == "/api/actions":
            with db() as c:
                rows = c.execute("SELECT ts,actor,host,action,ok,output FROM actions "
                                 "ORDER BY id DESC LIMIT 50").fetchall()
            self._send(200, json.dumps([dict(r) for r in rows]), "application/json")
        elif u.path == "/api/gitlab/metrics":
            q = parse_qs(u.query)
            project = (q.get("project") or [""])[0]
            with db() as c:
                row = c.execute("SELECT data,ts FROM project_metrics WHERE project=?", (project,)).fetchone()
            if row:
                d = json.loads(row["data"])
                d["cached_ts"] = row["ts"]
                self._send(200, json.dumps(d), "application/json")
            else:
                self._json(200, {"none": True})
        elif u.path == "/api/gitlab/readme":
            q = parse_qs(u.query)
            self._json(200, gitlab_readme((q.get("project") or [""])[0], (q.get("file") or [""])[0] or None))
        elif u.path == "/api/gitlab/sbom-summary":
            out = {}
            with db() as c:
                for row in c.execute("SELECT project,data FROM project_sbom"):
                    try:
                        d = json.loads(row["data"])
                    except Exception:
                        continue
                    out[row["project"]] = {"ts": d.get("ts"), "severity": d.get("severity") or {},
                                           "ignored": d.get("ignored"),
                                           "verdict": (d.get("nis2") or {}).get("verdict"),
                                           "color": (d.get("nis2") or {}).get("color")}
            self._json(200, out)
        elif u.path == "/api/gitlab/sbom":
            q = parse_qs(u.query)
            project = (q.get("project") or [""])[0]
            export = (q.get("export") or [""])[0]
            with db() as c:
                row = c.execute("SELECT data,ts FROM project_sbom WHERE project=?", (project,)).fetchone()
            if not row:
                return self._json(200, {"none": True})
            d = json.loads(row["data"])
            if export:
                cyc = d.get("cyclonedx")
                if not cyc:
                    return self._json(404, {"error": "SBOM CycloneDX non disponibile"})
                fn = "sbom-" + re.sub(r"[^A-Za-z0-9._-]", "_", project) + ".cdx.json"
                self._send(200, cyc, "application/json",
                           extra={"Content-Disposition": 'attachment; filename="%s"' % fn})
            else:
                d["has_cyclonedx"] = bool(d.get("cyclonedx"))
                d.pop("cyclonedx", None)          # non rispedire il documento intero nella vista
                d["cached_ts"] = row["ts"]
                self._json(200, d)
        elif u.path == "/api/settings":
            self._json(200, {"nmap_enabled": NMAP_ENABLED, "nmap_vuln": NMAP_VULN,
                             "nmap_deep": NMAP_DEEP, "nmap_top_ports": NMAP_TOP_PORTS,
                             "nmap_interval_hours": NMAP_INTERVAL_H,
                             "nmap_error_retry_s": NMAP_ERROR_RETRY_S,
                             "report_email": REPORT_EMAIL})
        elif u.path == "/api/scans":
            # riepiloghi per il KPI di sicurezza RAG delle card (tutti gli host)
            now = int(time.time())
            out = {}
            with _scan_lock:
                running = set(_scans_running)
            for name, _t in list(HOSTS):
                cur = get_scan(name)
                if cur:
                    s = scan_summary(cur["result"], name) or {}
                    s.update({"ts": cur["ts"], "age": now - cur["ts"],
                              "status": cur["status"], "running": name in running})
                    out[name] = s
                else:
                    out[name] = {"status": "none", "running": name in running}
            self._json(200, {"scans": out, "enabled": NMAP_ENABLED, "vuln": NMAP_VULN})
        elif u.path == "/api/scan":
            q = parse_qs(u.query)
            host = (q.get("host") or [""])[0]
            names = [n for n, _ in HOSTS]
            if not host or host not in names:
                return self._json(404, {"error": "host inesistente"})
            cur = get_scan(host)
            with _scan_lock:
                running = host in _scans_running
            now = int(time.time())
            resp = {"host": host, "running": running, "enabled": NMAP_ENABLED,
                    "interval_hours": NMAP_INTERVAL_H, "deep": NMAP_DEEP,
                    "top_ports": NMAP_TOP_PORTS, "vuln": NMAP_VULN}
            if cur:
                resp.update({"ts": cur["ts"], "age": now - cur["ts"],
                             "duration": cur["duration"], "status": cur["status"],
                             "result": cur["result"]})
                resp["remediation"] = build_remediation(cur["result"], host)
            else:
                resp["status"] = "none"
            self._json(200, resp)
        elif u.path == "/api/hosts":
            self._json(200, {"hosts": self._hosts_list()})
        elif u.path == "/api/setup":
            # info per abilitare un nuovo server: chiave pubblica + riga authorized_keys
            pub = read_pubkey()
            line = ('command="%s",no-agent-forwarding,no-port-forwarding,'
                    'no-pty,no-user-rc,no-X11-forwarding %s' % (FORCED_CMD, pub or "<pubkey>"))
            self._json(200, {
                "pubkey": pub,
                "probe_path": FORCED_CMD,
                "authorized_keys_line": line,
                "note": ("Sul nuovo server: installa la sonda in %s (755) e aggiungi la riga "
                         "sopra a ~/.ssh/authorized_keys dell'utente indicato nel target." % FORCED_CMD),
            })
        elif u.path == "/api/security/overview":
            self._json(200, _security_overview())
        elif u.path == "/api/security/history":
            q = parse_qs(u.query)
            host = (q.get("host") or [""])[0]
            mins = (q.get("minutes") or ["60"])[0]
            if not host or host not in [n for n, _ in HOSTS]:
                return self._json(404, {"error": "host inesistente"})
            self._json(200, _security_history(host, mins))
        elif u.path == "/api/security/events":
            q = parse_qs(u.query)
            host = (q.get("host") or [""])[0]
            mins = (q.get("minutes") or ["60"])[0]
            lim = (q.get("limit") or ["200"])[0]
            etype = (q.get("type") or ["all"])[0]
            self._json(200, _security_events(host, mins, lim, etype))
        elif u.path == "/api/hosts/reboot-check":
            if user["role"] != "admin":
                return self._json(403, {"error": "richiede admin"})
            host = (parse_qs(u.query).get("host") or [""])[0]
            if host not in [n for n, _ in HOSTS]:
                return self._json(404, {"error": "host inesistente"})
            self._json(200, reboot_check(host))
        elif u.path == "/api/security/peers":
            q = parse_qs(u.query)
            host = (q.get("host") or [""])[0]
            if not host or host not in [n for n, _ in HOSTS]:
                return self._json(404, {"error": "host inesistente"})
            self._json(200, _security_peers(host))
        elif u.path == "/api/security/ports":
            q = parse_qs(u.query)
            host = (q.get("host") or [""])[0]
            if not host or host not in [n for n, _ in HOSTS]:
                return self._json(404, {"error": "host inesistente"})
            self._json(200, _security_ports(host))
        else:
            self._send(404, "not found", "text/plain")

    def do_POST(self):
        u = urlparse(self.path)
        # --- rotte pubbliche di autenticazione ---
        origin = self.headers.get("Origin")
        if origin and urlparse(origin).netloc != (self.headers.get("Host") or ""):
            return self._json(403, {"error": "origine non consentita"})
        if u.path in ("/api/register", "/api/login", "/api/login/step"):
            return self._auth_public(u.path, self._read_json(), self._ip())

        # --- gate: il resto richiede sessione (con MFA) e ruolo adeguato ---
        user = self._user()
        if not user:
            return self._json(401, {"error": "non autenticato"})
        if not role_allows(user["role"], u.path):
            return self._json(403, {"error": "operazione non consentita al ruolo %s" % user["role"]})
        if u.path in ("/api/logout", "/api/auth/elevate", "/api/auth/revoke") or \
                u.path.startswith("/api/me/") or u.path.startswith("/api/users/"):
            code, obj = self._auth_private(u.path, self._read_json(), user, self._ip())
            if u.path == "/api/logout":
                return self._json_cookie(code, obj, cookie_str("", 0))
            return self._json(code, obj)

        if u.path.startswith("/api/dlusers/"):
            if user["role"] != "admin":
                return self._json(403, {"error": "richiede admin"})
            if not user["elevated"]:
                return self._json(403, {"error": "conferma con il codice MFA", "elevate": True})
            return self._json(*dl_action(u.path.rsplit("/", 1)[1], self._read_json(), user, self._ip()))

        if u.path.startswith("/api/transfers/"):
            act = u.path.rsplit("/", 1)[1]
            if act == "chunk":
                q = parse_qs(u.query)
                try:
                    off, n = int((q.get("off") or ["-1"])[0]), int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    return self._json(400, {"error": "offset non valido"})
                return self._json(*tx_chunk((q.get("id") or [""])[0], off, n, self.rfile))
            b = self._read_json()
            if act in ("init", "share-report", "delete") and not user["elevated"]:
                return self._json(403, {"error": "conferma con il codice MFA", "elevate": True})
            if act == "init":
                code, res = tx_create(b, user["name"])
                if code == 200:
                    audit(user["name"], "transfer_create", res["id"], self._ip(), True,
                          "%s %s %s" % (b.get("provider"), b.get("name"), b.get("size")))
                return self._json(code, res)
            if act == "check-recipients":
                return self._json(200, {"results": [dict(zip(("email", "status", "note"), (e,) + transfers.check_email(e)))
                                                    for e in transfers.split_recipients(str(b.get("recipients") or ""))]})
            if act == "complete":
                return self._json(*tx_complete(str(b.get("id") or ""), user["name"]))
            if act == "share-report":
                code, res = tx_share_report(b, user)
                audit(user["name"], "transfer_share_report", str(b.get("report_id")), self._ip(), code == 200)
                return self._json(code, res)
            return self._json(*tx_action(act, b, user, self._ip()))

        global HOSTS
        if u.path == "/api/hosts/reboot":
            b = self._read_json()
            name = (b.get("host") or "").strip()
            if user["role"] != "admin":
                return self._json(403, {"error": "richiede admin"})
            if not user["elevated"]:
                return self._json(403, {"error": "conferma con il codice MFA", "elevate": True})
            if name not in [n for n, _ in HOSTS]:
                return self._json(404, {"error": "host inesistente"})
            if (b.get("confirm") or "").strip() != name:
                return self._json(400, {"error": "per confermare scrivi esattamente il nome del server"})
            if _rem_state["running"] or _rem_lock.locked():
                return self._json(409, {"error": "una remediation è in corso: riprova quando finisce"})
            oid = rem_insert("manuale-%d" % int(time.time()),
                             {"host": name, "playbook": "reboot", "arg": None, "risk": "high", "source": "manuale",
                              "reason": "riavvio manuale da %s" % user["name"]}, "pianificata")
            rem_set(oid, decided_by=user["name"], decided_ts=int(time.time()))
            audit(user["name"], "host_reboot", name, self._ip(), True)
            threading.Thread(target=_exec_now, args=(oid, user["name"]), daemon=True).start()
            return self._json(200, {"started": True, "op": oid})

        if u.path == "/api/hosts":
            b = self._read_json()
            name = (b.get("name") or "").strip()
            target = (b.get("target") or "").strip()
            if not NAME_RE.match(name):
                return self._json(400, {"error": "nome non valido (1-32 caratteri: lettere, cifre, spazio, . _ -)"})
            if not TARGET_RE.match(target):
                return self._json(400, {"error": "target non valido: usa utente@host (es. root@100.0.0.1)"})
            provider = (b.get("provider") or "").strip().lower()
            if provider and provider not in PROVIDERS:
                return self._json(400, {"error": "provider non valido (%s)" % ", ".join(sorted(PROVIDERS))})
            with _lock:
                HOSTS = [(n, t) for n, t in HOSTS if n != name] + [(name, target)]
                if provider:
                    HOST_PROVIDER[name] = provider
                save_hosts()
            return self._json(200, {"ok": True, "hosts": self._hosts_list()})

        if u.path == "/api/hosts/order":
            b = self._read_json()
            names = b.get("names") or []
            if not isinstance(names, list):
                return self._json(400, {"error": "names deve essere una lista"})
            with _lock:
                cur = {n: t for n, t in HOSTS}
                ordered = [(n, cur[n]) for n in names if n in cur]
                seen = {n for n, _ in ordered}
                ordered += [(n, t) for n, t in HOSTS if n not in seen]
                HOSTS = ordered
                save_hosts()
            return self._json(200, {"ok": True, "hosts": self._hosts_list()})

        if u.path == "/api/hosts/descr":
            b = self._read_json()
            name = (b.get("name") or "").strip()
            descr = (b.get("descr") or "").strip()[:200]
            if not any(n == name for n, _ in HOSTS):
                return self._json(404, {"error": "server non trovato"})
            with _lock:
                if descr:
                    HOST_DESCR[name] = descr
                else:
                    HOST_DESCR.pop(name, None)
                save_hosts()
            return self._json(200, {"ok": True, "hosts": self._hosts_list()})

        if u.path == "/api/hosts/provider":
            b = self._read_json()
            name = (b.get("name") or "").strip()
            provider = (b.get("provider") or "").strip().lower()
            if provider and provider not in PROVIDERS:
                return self._json(400, {"error": "provider non valido (%s)" % ", ".join(sorted(PROVIDERS))})
            if not any(n == name for n, _ in HOSTS):
                return self._json(404, {"error": "server non trovato"})
            with _lock:
                if provider:
                    HOST_PROVIDER[name] = provider
                else:
                    HOST_PROVIDER.pop(name, None)
                save_hosts()
            return self._json(200, {"ok": True, "hosts": self._hosts_list()})

        if u.path == "/api/action":
            if not role_allows(user["role"], u.path):
                return self._json(403, {"error": "richiede admin"})
            b = self._read_json()
            host = (b.get("host") or "").strip()
            action = (b.get("action") or "").strip()
            if not ACTION_RE.match(action):
                return self._json(400, {"error": "azione non consentita"})
            target = next((t for n, t in HOSTS if n == host), None)
            if not target:
                return self._json(404, {"error": "server non trovato"})
            try:
                res = run_action(target, action)
            except Exception as e:
                res = {"ok": False, "error": str(e)[:300]}
            log_action(user["name"], host, action, res.get("ok"), res.get("output") or res.get("error"))
            return self._json(200, res)

        if u.path.startswith("/api/remediation/") or u.path.startswith("/api/maintenance"):
            if not role_allows(user["role"], u.path):
                return self._json(403, {"error": "richiede admin"})
            b = self._read_json()
            return self._json(*self._remediation_post(u.path, b, user))

        if u.path == "/api/ai/analyze":
            if not role_allows(user["role"], u.path):
                return self._json(403, {"error": "richiede admin"})
            if _ai_state["running"]:
                return self._json(200, {"started": False, "running": True})
            threading.Thread(target=ai_run, args=("manual",), daemon=True).start()
            return self._json(200, {"started": True})
        if u.path == "/api/fleet-op":
            # BACKUP / SNAPSHOT su più server in un colpo solo (restic+rclone -> Dropbox).
            if not role_allows(user["role"], u.path):
                return self._json(403, {"error": "richiede admin"})
            b = self._read_json()
            op = (b.get("op") or "").strip()
            if op not in ("backup", "snapshot"):
                return self._json(400, {"error": "operazione non valida (backup|snapshot)"})
            known = {n: t for n, t in HOSTS}
            req = [str(x).strip() for x in (b.get("hosts") or [])]
            sel = [n for n in req if n in known] if req else list(known.keys())  # vuoto = tutti
            if not sel:
                return self._json(400, {"error": "nessun server valido selezionato"})
            results = []
            for name in sel:
                try:
                    res = run_action(known[name], op)
                except Exception as e:
                    res = {"ok": False, "error": str(e)[:300]}
                log_action(user["name"], name, op, res.get("ok"), res.get("output") or res.get("error"))
                results.append({"host": name, "ok": bool(res.get("ok")),
                                "msg": (res.get("output") or res.get("error") or "")[:500]})
            return self._json(200, {"ok": all(r["ok"] for r in results), "op": op, "results": results})

        if u.path == "/api/backup-history":
            # STORICO snapshot per host (restic snapshots via canale azioni), in parallelo.
            if not role_allows(user["role"], u.path):
                return self._json(403, {"error": "richiede admin"})
            b = self._read_json()
            known = {n: t for n, t in HOSTS}
            req = [str(x).strip() for x in (b.get("hosts") or [])]
            sel = [n for n in req if n in known] if req else list(known.keys())

            def _hist(name):
                try:
                    res = run_action(known[name], "backup list", timeout=130)
                except Exception as e:
                    res = {"ok": False, "error": str(e)[:200]}
                snaps = []
                if res.get("ok"):
                    try:
                        snaps = json.loads(res.get("output") or "[]")
                    except Exception:
                        snaps = []
                return {"host": name, "ok": bool(res.get("ok")), "snapshots": snaps,
                        "error": None if res.get("ok") else (res.get("error") or "")[:200]}

            results = []
            if sel:
                with concurrent.futures.ThreadPoolExecutor(max_workers=min(6, len(sel))) as ex:
                    results = list(ex.map(_hist, sel))
            return self._json(200, {"results": results})

        if u.path == "/api/backup-forget":
            # ELIMINA uno snapshot (restic forget --prune) su un host.
            if not role_allows(user["role"], u.path):
                return self._json(403, {"error": "richiede admin"})
            b = self._read_json()
            host = (b.get("host") or "").strip()
            sid = (b.get("id") or "").strip()
            known = {n: t for n, t in HOSTS}
            if host not in known:
                return self._json(404, {"error": "server non trovato"})
            if not re.match(r"^[0-9a-fA-F]{6,64}$", sid):
                return self._json(400, {"error": "id snapshot non valido"})
            act = "backup forget %s" % sid
            try:
                res = run_action(known[host], act, timeout=260)
            except Exception as e:
                res = {"ok": False, "error": str(e)[:300]}
            log_action(user["name"], host, act, res.get("ok"), res.get("output") or res.get("error"))
            return self._json(200, res)

        if u.path == "/api/backup-cancel":
            # INTERROMPE un backup/snapshot in corso (SIGTERM: repo resta consistente).
            if not role_allows(user["role"], u.path):
                return self._json(403, {"error": "richiede admin"})
            b = self._read_json()
            known = {n: t for n, t in HOSTS}
            req = [str(x).strip() for x in (b.get("hosts") or [])]
            sel = [n for n in req if n in known] if req else list(known.keys())
            if not sel:
                return self._json(400, {"error": "nessun server valido selezionato"})
            results = []
            for name in sel:
                try:
                    res = run_action(known[name], "backup cancel", timeout=40)
                except Exception as e:
                    res = {"ok": False, "error": str(e)[:300]}
                log_action(user["name"], name, "backup cancel", res.get("ok"), res.get("output") or res.get("error"))
                results.append({"host": name, "ok": bool(res.get("ok")),
                                "msg": (res.get("output") or res.get("error") or "")[:300]})
            return self._json(200, {"ok": all(r["ok"] for r in results), "results": results})

        if u.path == "/api/gitlab/analyze":
            if not role_allows(user["role"], u.path):
                return self._json(403, {"error": "richiede admin"})
            b = self._read_json()
            project = (b.get("project") or "").strip()
            res = analyze_project(project)
            if "error" not in res:
                try:
                    with db() as c:
                        c.execute("INSERT INTO project_metrics (project,ts,data) VALUES (?,?,?) "
                                  "ON CONFLICT(project) DO UPDATE SET ts=excluded.ts, data=excluded.data",
                                  (project, res["ts"], json.dumps(res)))
                except Exception:
                    pass
            return self._json(200, res)

        if u.path == "/api/gitlab/sbom":
            if not role_allows(user["role"], u.path):
                return self._json(403, {"error": "richiede admin"})
            b = self._read_json()
            project = (b.get("project") or "").strip()
            res = sbom_project(project)
            if "error" not in res:
                try:
                    with db() as c:
                        c.execute("INSERT INTO project_sbom (project,ts,data) VALUES (?,?,?) "
                                  "ON CONFLICT(project) DO UPDATE SET ts=excluded.ts, data=excluded.data",
                                  (project, res["ts"], json.dumps(res)))
                except Exception:
                    pass
                has = bool(res.get("cyclonedx"))
                res.pop("cyclonedx", None)         # non rispedire il documento intero nella risposta
                res["has_cyclonedx"] = has
            return self._json(200, res)

        if u.path == "/api/settings":
            global NMAP_VULN, REPORT_EMAIL, NMAP_INTERVAL_H, NMAP_ERROR_RETRY_S
            if not role_allows(user["role"], u.path):
                return self._json(403, {"error": "richiede admin"})
            b = self._read_json()
            if "nmap_vuln" in b:
                NMAP_VULN = bool(b.get("nmap_vuln"))
                set_setting("nmap_vuln", "1" if NMAP_VULN else "0")
            if "report_email" in b:
                em = (b.get("report_email") or "").strip()
                if not em or "@" not in em or " " in em:
                    return self._json(400, {"error": "email non valida"})
                REPORT_EMAIL = em
                set_setting("report_email", em)
            if "nmap_interval_hours" in b:
                try:
                    iv = int(b.get("nmap_interval_hours"))
                except (TypeError, ValueError):
                    return self._json(400, {"error": "intervallo non valido"})
                if not (1 <= iv <= 168):
                    return self._json(400, {"error": "intervallo fuori range (1..168 ore)"})
                NMAP_INTERVAL_H = iv
                set_setting("nmap_interval_hours", str(iv))
            if "nmap_error_retry_s" in b:
                try:
                    rv = int(b.get("nmap_error_retry_s"))
                except (TypeError, ValueError):
                    return self._json(400, {"error": "retry non valido"})
                if not (60 <= rv <= 86400):
                    return self._json(400, {"error": "retry fuori range (60..86400 s)"})
                NMAP_ERROR_RETRY_S = rv
                set_setting("nmap_error_retry_s", str(rv))
            return self._json(200, {"ok": True, "nmap_vuln": NMAP_VULN,
                                    "report_email": REPORT_EMAIL,
                                    "nmap_interval_hours": NMAP_INTERVAL_H,
                                    "nmap_error_retry_s": NMAP_ERROR_RETRY_S})

        if u.path == "/api/scan":
            if not role_allows(user["role"], u.path):
                return self._json(403, {"error": "richiede admin"})
            if not NMAP_ENABLED:
                return self._json(400, {"error": "scansione nmap disabilitata"})
            b = self._read_json()
            host = (b.get("host") or "").strip()
            target = dict(HOSTS).get(host)
            if not target:
                return self._json(404, {"error": "host inesistente"})
            with _scan_lock:
                if host in _scans_running:
                    return self._json(200, {"ok": True, "running": True,
                                            "note": "scansione già in corso"})
            scan_async(host, target)   # parte in background; il client fa polling su GET /api/scan
            return self._json(200, {"ok": True, "running": True})

        if u.path == "/api/enroll":
            if not role_allows(user["role"], u.path):
                return self._json(403, {"error": "richiede admin"})
            b = self._read_json()
            name = (b.get("name") or "").strip()
            target = (b.get("target") or "").strip()
            password = b.get("password") or ""   # usata una sola volta, MAI persistita
            if not NAME_RE.match(name):
                return self._json(400, {"error": "nome non valido"})
            if not TARGET_RE.match(target):
                return self._json(400, {"error": "target non valido: usa utente@host"})
            if not password:
                return self._json(400, {"error": "serve la password di bootstrap (usata una volta, mai salvata)"})
            ok, msg = enroll_server(target, password)
            password = None  # scarto subito la credenziale
            if not ok:
                return self._json(400, {"error": msg})
            with _lock:
                HOSTS = [(n, t) for n, t in HOSTS if n != name] + [(name, target)]
                save_hosts()
            return self._json(200, {"ok": True, "message": msg, "hosts": self._hosts_list()})

        self._send(404, "not found", "text/plain")

    def do_DELETE(self):
        u = urlparse(self.path)
        if not self._user():
            return self._json(401, {"error": "non autenticato"})
        if u.path == "/api/hosts":
            name = (parse_qs(u.query).get("name") or [""])[0]
            global HOSTS
            with _lock:
                HOSTS = [(n, t) for n, t in HOSTS if n != name]
                _latest.pop(name, None)
                _prev.pop(name, None)
                save_hosts()
            return self._json(200, {"ok": True, "hosts": self._hosts_list()})
        self._send(404, "not found", "text/plain")


def gitlab_list_projects():
    """Elenca i path di tutti i progetti GitLab via API (paginata)."""
    tok = _gitlab_token()
    if not tok:
        return []
    out, page = [], 1
    while page <= 20:
        try:
            u = "https://%s/api/v4/projects?per_page=100&page=%d&simple=true&order_by=id&sort=asc" % (GITLAB_URL, page)
            req = urllib.request.Request(u, headers={"PRIVATE-TOKEN": tok})
            data = json.loads(urllib.request.urlopen(req, timeout=25).read())
        except Exception:
            break
        if not data:
            break
        out += [p["path_with_namespace"] for p in data if p.get("path_with_namespace")]
        if len(data) < 100:
            break
        page += 1
    return out


def _cached_ts(table, project):
    try:
        with db() as c:
            row = c.execute("SELECT ts FROM %s WHERE project=?" % table, (project,)).fetchone()
        return row["ts"] if row else 0
    except Exception:
        return 0


def _store_metrics(project, res):
    if "error" in res:
        return
    try:
        with db() as c:
            c.execute("INSERT INTO project_metrics (project,ts,data) VALUES (?,?,?) "
                      "ON CONFLICT(project) DO UPDATE SET ts=excluded.ts, data=excluded.data",
                      (project, res["ts"], json.dumps(res)))
    except Exception:
        pass


def _store_sbom(project, res):
    if "error" in res:
        return
    try:
        with db() as c:
            c.execute("INSERT INTO project_sbom (project,ts,data) VALUES (?,?,?) "
                      "ON CONFLICT(project) DO UPDATE SET ts=excluded.ts, data=excluded.data",
                      (project, res["ts"], json.dumps(res)))
    except Exception:
        pass


# ---------------------------------------------------------------- Analisi AI della flotta
# Pipeline: poll -> metrics/poll_stats (48 h) -> fleet_daily (riepilogo giornaliero per host,
# FLEET_RETENTION_DAYS) -> KPI (fleet_kpi, deterministici) -> agenti (fleet_agents, LLM opzionale)
# -> ai_reports. La sonda resta read-only: tutto si calcola qui.
_ROLLUP_COLS = ("ts", "mem_used", "mem_total", "disk_pct", "ssh_failed_1h", "f2b_banned", "cont_running",
                "cont_total", "sai", "uptime_s", "load_pc", "reboot_req", "failed_units", "logind_err_1h",
                "oom_1h", "upgradable")
_ai_lock = threading.Lock()
_ai_state = {"running": False, "started": None, "trigger": None, "last_error": None}


def rollup_host_day(c, host, day, final=False, polls=None):
    start, end = _day_bounds(day)
    rows = [dict(r) for r in c.execute(
        "SELECT %s FROM metrics WHERE host=? AND ts>=? AND ts<? ORDER BY ts" % ",".join(_ROLLUP_COLS),
        (host, start, end))]
    p = polls or c.execute("SELECT ok, fail, outages FROM poll_stats WHERE host=? AND day=?", (host, day)).fetchone()
    if not rows and not p:
        return None
    disks = [(r["mount"], r["mx"]) for r in c.execute(
        "SELECT mount, MAX(pct) mx FROM disk_mounts WHERE host=? AND ts>=? AND ts<? GROUP BY mount",
        (host, start, end))]
    ev = [r["severity"] for r in c.execute(
        "SELECT severity FROM security_events WHERE host=? AND ts>=? AND ts<?", (host, start, end))]
    data = fleet_kpi.rollup_day(rows, dict(p) if p else None, disks, ev, INTERVAL)
    data["day"] = day
    if polls:
        data["estimated"] = True
    c.execute("INSERT OR REPLACE INTO fleet_daily (day,host,ts,final,data) VALUES (?,?,?,?,?)",
              (day, host, int(time.time()), 1 if final else 0, json.dumps(data)))
    return data


def backfill_history():
    """Primo avvio: ricostruisce i riepiloghi dei giorni completi ancora presenti nelle
    metriche grezze (MON_RETENTION_HOURS). Senza poll_stats la disponibilita' e' stimata:
    campioni dell'host rispetto all'host con piu' campioni quel giorno (riferimento di flotta,
    cosi' un fermo del collector non pesa sui server)."""
    now = int(time.time())
    first = local_day(now - RETENTION_H * 3600 + 86400)
    today = local_day(now)
    names = [n for n, _ in list(HOSTS)]
    day, n = first, 0
    with db() as c:
        while day < today:
            start, end = _day_bounds(day)
            have = {r["host"] for r in c.execute("SELECT host FROM fleet_daily WHERE day=?", (day,))}
            todo = [h for h in names if h not in have]
            if todo:
                cnt = {r["host"]: r["n"] for r in c.execute(
                    "SELECT host, COUNT(*) n FROM metrics WHERE ts>=? AND ts<? GROUP BY host", (start, end))}
                ref = max(cnt.values()) if cnt else 0
                for h in todo:
                    if not cnt.get(h):
                        continue
                    if c.execute("SELECT 1 FROM poll_stats WHERE host=? AND day=?", (h, day)).fetchone():
                        rollup_host_day(c, h, day, final=True)
                    else:
                        rollup_host_day(c, h, day, final=True,
                                        polls={"ok": cnt[h], "fail": max(0, ref - cnt[h]), "outages": 0})
                    n += 1
            day = local_day(end + 3600)
    if n:
        print("[ai] backfill: %d riepiloghi giornalieri ricostruiti dalle metriche" % n, flush=True)


def rollup_all():
    """Aggiorna il riepilogo di oggi (parziale) e chiude quello di ieri finche' le
    metriche grezze sono ancora disponibili."""
    now = int(time.time())
    today, yday = local_day(now), local_day(now - 86400)
    with db() as c:
        for name, _t in list(HOSTS):
            rollup_host_day(c, name, today)
            r = c.execute("SELECT final FROM fleet_daily WHERE day=? AND host=?", (yday, name)).fetchone()
            if not r or not r["final"]:
                rollup_host_day(c, name, yday, final=True)
        cut = local_day(now - FLEET_RETENTION_DAYS * 86400)
        c.execute("DELETE FROM fleet_daily WHERE day < ?", (cut,))
        c.execute("DELETE FROM poll_stats WHERE day < ?", (cut,))
        c.execute("DELETE FROM ai_reports WHERE day < ?", (cut,))


def compute_fleet_kpis():
    now = int(time.time())
    since = local_day(now - 31 * 86400)
    names = [n for n, _ in list(HOSTS)]
    by_host, series = {n: [] for n in names}, {}
    with db() as c:
        for r in c.execute("SELECT day, host, data FROM fleet_daily WHERE day>=? ORDER BY day", (since,)):
            if r["host"] not in by_host:
                continue
            d = json.loads(r["data"])
            by_host[r["host"]].append(d)
            series.setdefault(r["day"], []).append(d)
    hk = {}
    with _lock:
        snap = {n: _latest.get(n) or {} for n in names}
    ann = remediation.maint_by_host(maint_rows(), names)
    for n in names:
        remediation.apply_maintenance(by_host[n], ann[n], INTERVAL)
    diag = diag_latest()
    for n in names:
        d = snap[n]
        online = bool(d) and not d.get("error") and now - (d.get("ts") or 0) < max(180, INTERVAL * 10)
        sc = get_scan(n)
        ss = scan_summary(sc["result"], n) if sc and sc.get("result") else None
        k = fleet_kpi.host_kpis(n, by_host[n], d.get("system"), online, ss, now, INTERVAL)
        k["descr"] = HOST_DESCR.get(n, "")
        k["provider"] = HOST_PROVIDER.get(n, "")
        k["probe_v"] = d.get("v")
        k["annotations"] = remediation.annotations_for_agents(ann[n], since)
        k["residual"] = sorted(remediation.residual_scopes(by_host[n][-30:], ann[n]))
        k["residual_days"] = remediation.residual_days(by_host[n][-30:], ann[n])
        if diag.get(n):
            k["diagnosi"] = diag[n]
        k["stability"]["reboots_planned_30d"] = sum(x.get("reboots_planned") or 0 for x in by_host[n][-30:])
        hk[n] = k
    return {"ts": now, "day": local_day(now), "hosts": [hk[n] for n in names],
            "fleet": fleet_kpi.fleet_kpis(hk, series)}


def _ai_chat():
    if not AI_ENABLED:
        return None
    return fleet_agents.make_chat(AI_LLM_URL, AI_LLM_MODEL, AI_LLM_KEY, AI_LLM_VERIFY_SSL)


def ai_run(trigger="manual"):
    """Analisi completa: rollup -> KPI -> agenti -> report salvato. Una alla volta."""
    if not _ai_lock.acquire(blocking=False):
        return False
    t0 = time.time()
    _ai_state.update(running=True, started=int(t0), trigger=trigger, last_error=None)
    try:
        rollup_all()
        k = compute_fleet_kpis()
        chat = _ai_chat()
        res = fleet_agents.run_agents(k, chat, log=lambda m: print("[ai] " + m[:200], flush=True),
                                      ctx=_agents_ctx(k))
        status = "ai" if res["ai_ok"] else ("regole" if not chat else "parziale")
        with db() as c:
            c.execute("INSERT INTO ai_reports (ts,day,trigger,status,model,duration_ms,kpi_json,result_json) "
                      "VALUES (?,?,?,?,?,?,?,?)",
                      (int(time.time()), k["day"], trigger, status, AI_LLM_MODEL if chat else "",
                       int((time.time() - t0) * 1000), json.dumps(k), json.dumps(res)))
        print("[ai] analisi %s completata (%s) in %.1fs" % (trigger, status, time.time() - t0), flush=True)
        return True
    except Exception as e:
        _ai_state["last_error"] = str(e)[:200]
        print("[ai] errore analisi:", str(e)[:300], flush=True)
        return False
    finally:
        _ai_state["running"] = False
        _ai_lock.release()


def _agents_ctx(k):
    """Contesto per gli agenti: annotazioni, catalogo playbook e validatore delle azioni."""
    names = [h["host"] for h in k.get("hosts", [])]
    ann = remediation.maint_by_host(maint_rows(), names)
    now = int(time.time())
    planned = {(x["host"], x["playbook"]) for x in remediation.plan(k, ann, learn_load(), now, local_day(now))}
    residual = {h["host"]: set(h.get("residual") or []) for h in k.get("hosts", [])}
    return {"ann_agents": {h["host"]: h.get("annotations") for h in k.get("hosts", []) if h.get("annotations")},
            "catalog": [{"id": p["id"], "titolo": p["title"], "rischio": remediation.RISK_LABEL[p["risk"]],
                         "quando": p["trigger"]} for p in remediation.CATALOG],
            "validate": lambda acts: remediation.validate_actions(acts, names, ann, planned, residual)}


# ---------------------------------------------------------------- remediation notturna
_rem_lock = threading.Lock()
_rem_state = {"running": False, "started": None, "trigger": None, "dry": False, "current": None, "last_error": None}
REM_DEFAULTS = {"enabled": True, "auto_low": True, "dry_run": False, "max_actions": 12, "hour": REM_HOUR, "gates": {}}
SELF_HOST = os.environ.get("MON_SELF_HOST", "").strip()
REM_OPEN = ("in_attesa", "approvata", "proposta")


def _kv_get(k):
    with db() as c:
        r = c.execute("SELECT v FROM kv WHERE k=?", (k,)).fetchone()
    return r["v"] if r else None


def rem_cfg():
    try:
        d = json.loads(_kv_get("remediation_cfg") or "{}")
    except Exception:
        d = {}
    return dict(REM_DEFAULTS, **{k: v for k, v in d.items() if k in REM_DEFAULTS})


def maint_auto_reboot(oid, host, t0, ms):
    """Riavvio approvato ed eseguito = manutenzione pianificata: il fermo (al massimo la durata
    misurata + 5 min) e i container giu' durante il riavvio non abbassano disponibilita' e stabilita'.
    Idempotente per operazione e ambito."""
    tag = "op #%d" % oid
    d0, d1 = local_day(t0), local_day(t0 + ms // 1000 + 300)
    try:
        with db() as c:
            have = {r["scope"] for r in c.execute("SELECT scope FROM maintenance WHERE created_by='remediation' "
                                                  "AND note LIKE ?", ("%" + tag,))}
            for sc in ("riavvii", "downtime", "container"):
                if sc in have:
                    continue
                c.execute("INSERT INTO maintenance (host,day_from,day_to,kind,scope,unit,note,created_by,created_ts,max_s) "
                          "VALUES (?,?,?,?,?,?,?,?,?,?)",
                          (host, d0, d1 if d1 != d0 else None, "manutenzione", sc, None,
                           "riavvio approvato ed eseguito dalla remediation · " + tag, "remediation",
                           int(time.time()), ms // 1000 + 300))
    except Exception as e:
        print("[rem] annotazione riavvio:", str(e)[:200], flush=True)


def maint_backfill_reboots():
    try:
        with db() as c:
            rows = [dict(r) for r in c.execute("SELECT id,host,started,ts,duration_ms FROM remediation_ops "
                                               "WHERE playbook='reboot' AND status='eseguita'")]
    except Exception:
        return
    for r in rows:
        maint_auto_reboot(r["id"], r["host"], int(r.get("started") or r["ts"]), int(r.get("duration_ms") or 0))


def diag_latest(days=14):
    """{host: [ultimi referti di diagnosi]} per KPI, agenti e dashboard."""
    out = {}
    try:
        with db() as c:
            rows = [dict(r) for r in c.execute(
                "SELECT id,ts,host,arg,result_json FROM remediation_ops WHERE playbook='diagnose' "
                "AND status='eseguita' AND ts>? ORDER BY id DESC", (int(time.time()) - days * 86400,))]
    except Exception:
        return out
    for r in rows:
        try:
            a = (json.loads(r["result_json"] or "{}").get("after") or {})
        except Exception:
            a = {}
        L = out.setdefault(r["host"], [])
        if len(L) < 3:
            L.append({"op": r["id"], "ts": r["ts"], "ambito": r["arg"], "causa": a.get("causa"),
                      "gravita": a.get("gravita"), "da_investigare": bool(a.get("da_investigare")),
                      "suggerito": a.get("suggerito")})
    return out


def diag_followup(oid, x, res):
    """Diagnosi con causa riconducibile al catalogo -> playbook proposto in attesa di approvazione."""
    f = remediation.diag_followup(res)
    if not f:
        return
    pb, arg = f
    if remediation.gate(pb, rem_cfg().get("gates")) == "off":
        return
    with db() as c:
        if c.execute("SELECT 1 FROM remediation_ops WHERE host=? AND playbook=? AND IFNULL(arg,'')=? "
                     "AND status IN ('in_attesa','approvata','proposta')", (x["host"], pb, arg or "")).fetchone():
            return
    cause = ((res.get("after") or {}).get("causa") or "")[:160]
    rem_insert(x.get("run_id") or "diagnosi", {"host": x["host"], "playbook": pb, "arg": arg,
                                                "risk": remediation.BY_ID[pb]["risk"], "source": "diagnosi",
                                                "reason": "diagnosi #%d: %s" % (oid, cause)}, "in_attesa")


def ai_diag_candidates(names):
    """Azioni dell'ultimo report AI (ultime 24 h) senza playbook -> diagnosi in sola lettura."""
    try:
        with db() as c:
            r = c.execute("SELECT result_json FROM ai_reports WHERE ts>? ORDER BY id DESC LIMIT 1",
                          (int(time.time()) - 86400,)).fetchone()
        res = json.loads(r["result_json"]) if r else {}
    except Exception:
        return []
    acts = list((res.get("coordinator") or {}).get("azioni") or [])
    for a in (res.get("agents") or {}).values():
        acts += (a or {}).get("azioni") or []
    return remediation.diagnose_from_ai(acts, set(names))


def diag_recent_keys():
    try:
        with db() as c:
            return {(r["host"], (r["arg"] or "").split("@")[0]) for r in c.execute(
                "SELECT host,arg FROM remediation_ops WHERE playbook='diagnose' AND status IN "
                "('eseguita','fallita','pianificata','in_corso') AND ts>?",
                (int(time.time()) - remediation.DIAG_REPEAT_S,))}
    except Exception:
        return set()


def maint_rows():
    try:
        with db() as c:
            return [dict(r) for r in c.execute("SELECT * FROM maintenance ORDER BY day_from DESC, id DESC")]
    except Exception:
        return []


def learn_load():
    try:
        with db() as c:
            return {(r["playbook"], r["host"]): json.loads(r["data"]) for r in c.execute("SELECT * FROM playbook_learn")}
    except Exception:
        return {}


def learn_save(pb, host, e):
    with db() as c:
        c.execute("INSERT OR REPLACE INTO playbook_learn (playbook,host,data) VALUES (?,?,?)", (pb, host, json.dumps(e)))


def rem_insert(run_id, x, status, motivo=""):
    with db() as c:
        cur = c.execute(
            "INSERT INTO remediation_ops (ts,day,run_id,host,playbook,arg,risk,source,reason,status,motivo) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (int(time.time()), local_day(), run_id, x["host"], x["playbook"], x.get("arg"), x["risk"],
             x.get("source") or "regole", x.get("reason") or "", status, motivo))
        return cur.lastrowid


def rem_set(oid, **kw):
    with db() as c:
        c.execute("UPDATE remediation_ops SET %s WHERE id=?" % ",".join("%s=?" % k for k in kw),
                  list(kw.values()) + [oid])


def run_remediation(target, playbook, arg=None, timeout=3300):
    """Esegue un playbook via la chiave di remediation (lato host: gpmon-action.py --remediate-only)."""
    if playbook != "boot-status" and playbook not in remediation.BY_ID:
        return {"ok": False, "error": "playbook non eseguibile"}
    if arg is not None and not remediation.UNIT_RE.match(arg):
        return {"ok": False, "error": "argomento non valido"}
    cmd = ["ssh", "-i", REMEDIATE_KEY, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
           "-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile=%s" % KNOWN_HOSTS,
           "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=30", "-o", "PreferredAuthentications=publickey",
           target, "remediate %s%s" % (playbook, (" " + arg) if arg else "")]
    pr = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    out = (pr.stdout or "").strip()
    try:
        return json.loads(out.splitlines()[-1])
    except Exception:
        return {"ok": False, "error": (pr.stderr or out or "errore ssh").strip()[:500]}


def _target(host):
    return next((t for n, t in HOSTS if n == host), None)


def _await_reboot(target, before, first_wait=60, limit=1200):
    """Dopo 'remediate reboot': attende il nuovo boot e il ritorno dei container con restart policy."""
    t0, last = time.time(), None
    time.sleep(first_wait)
    while time.time() - t0 < limit:
        try:
            r = run_remediation(target, "boot-status", timeout=40)
        except Exception:
            r = {}
        a = r.get("after") if r.get("ok") else None
        if a and a.get("boot_id") and a["boot_id"] != before.get("boot_id"):
            last = a
            new_down = sorted(set(a.get("containers_down") or []) - set(before.get("containers_down") or []))
            if not new_down:
                return {"ok": True, "changed": True, "before": before, "after": a,
                        "output": "riavviato e tornato su dopo %d s · kernel %s · %s container in esecuzione (prima %s)"
                                  % (int(time.time() - t0), a.get("kernel"), a.get("containers_running"),
                                     before.get("containers_running"))}
        time.sleep(15)
    if last:
        nd = sorted(set(last.get("containers_down") or []) - set(before.get("containers_down") or []))
        return {"ok": False, "changed": True, "before": before, "after": last,
                "error": "tornato su ma container non ripartiti: " + ", ".join(nd)}
    return {"ok": False, "changed": False, "before": before, "after": None,
            "error": "server non tornato raggiungibile entro %d min" % (limit // 60)}


def _local_boot_id():
    try:
        return open("/proc/sys/kernel/random/boot_id").read().strip()
    except Exception:
        return None


_self_cache = {"bid": None, "host": None}


def _self_host():
    """Server che ospita il monitor: MON_SELF_HOST o stesso boot_id del kernel del container."""
    if SELF_HOST:
        return SELF_HOST
    bid = _local_boot_id()
    if bid and _self_cache["bid"] == bid:
        return _self_cache["host"]
    for n, t in HOSTS:
        try:
            a = (run_remediation(t, "boot-status", timeout=30) or {}).get("after") or {}
        except Exception:
            continue
        if bid and a.get("boot_id") == bid:
            _self_cache.update(bid=bid, host=n)
            return n
    return None


def reboot_check(name):
    """Cosa interrompe un riavvio manuale: connessioni attive, container, sessioni del monitor."""
    d = _latest.get(name) or {}
    sysh, fl = d.get("system") or {}, d.get("flows") or {}
    conts = [c for c in (d.get("docker") or []) if not CI_CONTAINER_RE.match(c.get("name") or "")]
    me = _self_host()
    sess = []
    if name == me:
        now = int(time.time())
        with db() as c:
            sess = [{"user": r["username"], "ip": r["ip"], "last_seen": r["last_seen"]} for r in c.execute(
                "SELECT username,ip,last_seen FROM sessions WHERE expires>? AND last_seen>? ORDER BY last_seen DESC",
                (now, now - SESSION_IDLE))]
    with db() as c:
        busy = [dict(r) for r in c.execute(
            "SELECT id,playbook,status FROM remediation_ops WHERE host=? AND status IN ('in_corso','pianificata')",
            (name,))]
    fin = fl.get("in") or []
    return {"host": name, "online": bool(d) and not d.get("error"), "ts": d.get("ts"),
            "uptime_s": sysh.get("uptime_s"), "reboot_required": sysh.get("reboot_required"),
            "reboot_pkgs": sysh.get("reboot_pkgs") or [], "estab": (d.get("conns") or {}).get("estab"),
            "ssh_in": [x for x in fin if x.get("port") == 22], "in": fin[:15], "out": (fl.get("out") or [])[:10],
            "containers": sorted(c.get("name") for c in conts if c.get("state") == "running"),
            "self_host": name == me, "monitor_sessions": sess, "busy_ops": busy,
            "rem_running": bool(_rem_state.get("running")), "rem_current": _rem_state.get("current")}


def _exec_op(oid, x, actor):
    target = _target(x["host"])
    t0 = time.time()
    rem_set(oid, status="in_corso", started=int(t0))
    _rem_state["current"] = "%s · %s" % (x["host"], x["playbook"])
    try:
        res = run_remediation(target, x["playbook"], x.get("arg")) if target else {"ok": False, "error": "server non trovato"}
        if x["playbook"] == "reboot" and res.get("ok"):
            rem_set(oid, result_json=json.dumps(res)[:20000])  # se il riavvio e' del server del monitor: ripresa al boot
            _rem_state["current"] = "%s · attesa ritorno dopo il riavvio" % x["host"]
            res = _await_reboot(target, res.get("before") or {})
    except Exception as e:
        res = {"ok": False, "error": str(e)[:300]}
    return _finish_op(oid, x, res, t0, actor)


def _op_after(oid):
    try:
        with db() as c:
            r = c.execute("SELECT result_json FROM remediation_ops WHERE id=?", (oid,)).fetchone()
        return (json.loads(r["result_json"] or "{}") or {}).get("after") or {}
    except Exception:
        return {}


def _finish_op(oid, x, res, t0, actor):
    ms = int((time.time() - t0) * 1000)
    st = "fallita" if not res.get("ok") else ("eseguita" if res.get("changed") else "nessun_effetto")
    rem_set(oid, status=st, duration_ms=ms, result_json=json.dumps(res)[:20000],
            motivo=(res.get("error") or res.get("output") or "")[-300:] if st == "fallita" else "")
    key = (x["playbook"], x["host"])
    e = remediation.learn_update(learn_load().get(key), st, ms, int(time.time()),
                                 remediation.BY_ID[x["playbook"]].get("suppress", True))
    learn_save(key[0], key[1], e)
    if x["playbook"] == "reboot" and st == "eseguita":
        maint_auto_reboot(oid, x["host"], int(t0), ms)
    if x["playbook"] == "diagnose" and res.get("ok"):
        diag_followup(oid, x, res)
    log_action(actor, x["host"], "remediate %s%s" % (x["playbook"], (" " + x["arg"]) if x.get("arg") else ""),
               res.get("ok"), res.get("output") or res.get("error"))
    _rem_state["current"] = None
    return st


def night_run(trigger="notturna", dry=None, approved_only=False):
    """Fase 1: playbook con gate 'auto' + quelli approvati, un server alla volta (riavvii per
    ultimi, server del monitor in coda), stop al primo errore, limite per notte. Fase 2: dai KPI
    aggiornati accoda in attesa di approvazione i playbook con gate 'approval'."""
    if not _rem_lock.acquire(blocking=False):
        return False
    cfg = rem_cfg()
    dry = cfg["dry_run"] if dry is None else bool(dry)
    run_id = "%s-%d" % (trigger, int(time.time()))
    _rem_state.update(running=True, started=int(time.time()), trigger=trigger, dry=dry, last_error=None)
    if not dry:  # resta nel kv se il monitor si riavvia a metà: rem_resume riprende la sequenza
        set_setting("rem_seq", json.dumps({"run_id": run_id, "trigger": trigger, "dry": False}))
    try:
        if trigger == "notturna" and not dry:
            set_setting("rem_last_night", local_day())
        rollup_all()
        k = compute_fleet_kpis()
        now = int(time.time())
        names = [n for n, _ in HOSTS]
        ann = remediation.maint_by_host(maint_rows(), names)
        learn, gates = learn_load(), cfg.get("gates") or {}
        gate_of = lambda x: remediation.gate(x["playbook"], gates, learn.get((x["playbook"], x["host"])))
        cands = remediation.plan(k, ann, learn, now, local_day(now))
        planned_diag = {(x["host"], (x.get("arg") or "").split("@")[0]) for x in cands if x["playbook"] == "diagnose"}
        cands += [x for x in ai_diag_candidates(names) if (x["host"], x["arg"]) not in planned_diag
                  and not _host_in_maint_today(ann, x["host"])]
        recent = diag_recent_keys()
        cands = [x for x in cands if x["playbook"] != "diagnose"
                 or (x["host"], (x.get("arg") or "").split("@")[0]) not in recent]
        with db() as c:
            approved = [dict(r) for r in c.execute("SELECT * FROM remediation_ops WHERE status='approvata' ORDER BY id")]
        akeys = {(r["host"], r["playbook"], r["arg"]) for r in approved}
        auto = [] if approved_only else [x for x in cands if gate_of(x) == "auto"
                                         and (x["host"], x["playbook"], x.get("arg")) not in akeys]
        todo = [(x, None) for x in auto] + [(r, r["id"]) for r in approved]
        if any(x["playbook"] == "reboot" for x, _ in todo):
            me = _self_host()
            rank = {id(x): i for i, x in enumerate(remediation.exec_order([x for x, _ in todo], me))}
            todo.sort(key=lambda t: rank[id(t[0])])
        n_exec, halted, done = 0, None, []
        actor = "notturna" if trigger == "notturna" else "remediation"

        def run_items(items, post=False):
            nonlocal n_exec, halted
            for x, oid in items:
                is_appr = oid is not None
                if not cfg["enabled"] or (not is_appr and not post and not cfg["auto_low"]):
                    if not is_appr:
                        rem_insert(run_id, x, "saltata", "automatismo disattivato in Config")
                    continue
                ro = x["playbook"] == "diagnose"  # sola lettura: fuori dal limite e dallo stop-al-primo-errore
                over = n_exec >= int(cfg["max_actions"]) and not post  # riavvii post-patch: fuori dal limite
                if (not ro and (halted or over)) or dry:
                    why = ("simulazione" if dry else "sequenza fermata dopo l'errore su %s" % halted if halted
                           else "limite di %s azioni per notte" % cfg["max_actions"])
                    if not is_appr:
                        rem_insert(run_id, x, "simulata" if dry else "saltata", why)
                    continue
                if is_appr:
                    rem_set(oid, run_id=run_id)
                else:
                    oid = rem_insert(run_id, x, "pianificata")
                st = _exec_op(oid, x, actor)
                if x["playbook"] in remediation.PATCH_PBS:
                    done.append({"host": x["host"], "playbook": x["playbook"], "status": st, "after": _op_after(oid)})
                if not ro:
                    n_exec += 1
                    if st == "fallita":
                        halted = x["host"]

        run_items([t for t in todo if t[0]["playbook"] != "reboot"])
        reboots = [t for t in todo if t[0]["playbook"] == "reboot"]
        post = [] if dry else [(x, None) for x in remediation.post_patch_reboots(
            done, {t[0]["host"] for t in reboots}) if gate_of(x) == "auto"]
        if reboots or post:  # tutti i riavvii insieme, il server del monitor per ultimo
            me = _self_host()
            allr = reboots + post
            rank = {id(x): i for i, x in enumerate(remediation.exec_order([x for x, _ in allr], me))}
            allr.sort(key=lambda t: rank[id(t[0])])
            pids = {id(x) for x, _ in post}
            for t in allr:
                run_items([t], post=id(t[0]) in pids)
        if n_exec and not dry:
            time.sleep(45)  # la sonda rilegge lo stato aggiornato
            k = compute_fleet_kpis()
        learn = learn_load()
        allc = remediation.plan(k, ann, learn, int(time.time()), local_day())
        cands2 = [x for x in allc if gate_of(x) == "approval"]
        off = {(x["host"], x["playbook"], x.get("arg")) for x in allc if gate_of(x) == "off"}
        with db() as c:
            open_ = {(r["host"], r["playbook"], r["arg"]): dict(r) for r in c.execute(
                "SELECT * FROM remediation_ops WHERE status IN ('in_attesa','proposta')")}
        keys = set()
        for x in cands2:
            key = (x["host"], x["playbook"], x.get("arg"))
            keys.add(key)
            if dry:
                rem_insert(run_id, x, "simulata", "rischio %s: richiederebbe approvazione"
                           % remediation.RISK_LABEL[x["risk"]])
            elif key in open_:
                rem_set(open_[key]["id"], reason=x["reason"], ts=int(time.time()), risk=x["risk"], status="in_attesa")
            else:
                rem_insert(run_id, x, "in_attesa")
        if not dry:
            for key, r in open_.items():
                if key not in keys:
                    rem_set(r["id"], status="superata",
                            motivo="playbook disattivato" if key in off else "condizione non più presente")
        if trigger == "notturna":
            set_setting("rem_last_night", local_day())
        print("[rem] %s %s: %d eseguite%s" % (trigger, "simulazione" if dry else "reale", n_exec,
                                              (", fermata su " + halted) if halted else ""), flush=True)
        return True
    except Exception as e:
        _rem_state["last_error"] = str(e)[:200]
        print("[rem] errore:", str(e)[:300], flush=True)
        return False
    finally:
        if not dry:
            set_setting("rem_seq", "")
        _rem_state.update(running=False, current=None)
        _rem_lock.release()


def _host_in_maint_today(ann, host):
    return remediation._host_in_maintenance(ann.get(host) or [], local_day())


def rem_resume():
    """All'avvio del monitor chiude le operazioni rimaste 'in corso' (es. riavvio del server del monitor)."""
    maint_backfill_reboots()
    try:
        with db() as c:
            c.execute("UPDATE remediation_ops SET status='in_attesa' WHERE status='proposta'")
            rows = [dict(r) for r in c.execute("SELECT * FROM remediation_ops WHERE status='in_corso'")]
            seq_row = c.execute("SELECT v FROM kv WHERE k='rem_seq'").fetchone()
        try:
            seq = json.loads(seq_row[0]) if seq_row and seq_row[0] else None
        except Exception:
            seq = None
    except Exception as e:
        print("[rem] ripresa:", str(e)[:200], flush=True)
        return
    statuses = []
    for r in rows:
        try:
            res0 = json.loads(r.get("result_json") or "null") or {}
        except Exception:
            res0 = {}
        t0 = r.get("started") or r["ts"]
        if r["playbook"] == "reboot" and res0.get("before"):
            with _rem_lock:
                _rem_state.update(running=True, started=int(time.time()), trigger="ripresa", dry=False,
                                  current="%s · verifica dopo il riavvio" % r["host"])
                try:
                    res = _await_reboot(_target(r["host"]), res0["before"], first_wait=20, limit=900)
                    st = _finish_op(r["id"], r, res, t0, r.get("decided_by") or "notturna")
                    print("[rem] ripresa riavvio %s: %s" % (r["host"], st), flush=True)
                except Exception as e:
                    st = "fallita"
                    rem_set(r["id"], status="fallita", motivo=("ripresa: " + str(e))[:300])
                finally:
                    _rem_state.update(running=False, current=None)
        else:
            st = "fallita"
            rem_set(r["id"], status="fallita", motivo="interrotta: il monitor si è riavviato durante l'esecuzione")
        statuses.append(st)
    if seq:
        with db() as c:
            n_appr = c.execute("SELECT COUNT(*) FROM remediation_ops WHERE status='approvata'").fetchone()[0]
        if remediation.resume_continue(seq, statuses, n_appr):
            print("[rem] ripresa sequenza %s: %d approvate rimaste" % (seq.get("run_id"), n_appr), flush=True)
            night_run(trigger=seq.get("trigger") or "remediation", dry=False, approved_only=True)
        else:
            set_setting("rem_seq", "")
            if n_appr:
                print("[rem] sequenza %s non ripresa (errore o interruzione): %d approvate restano in attesa"
                      % (seq.get("run_id"), n_appr), flush=True)


def _exec_now(oid, actor):
    if not _rem_lock.acquire(blocking=False):
        return
    _rem_state.update(running=True, started=int(time.time()), trigger="manuale", dry=False)
    try:
        with db() as c:
            r = dict(c.execute("SELECT * FROM remediation_ops WHERE id=?", (oid,)).fetchone())
        _exec_op(oid, r, actor)
    except Exception as e:
        _rem_state["last_error"] = str(e)[:200]
    finally:
        _rem_state.update(running=False, current=None)
        _rem_lock.release()


def remediation_overview(limit=400):
    with db() as c:
        ops = [dict(r) for r in c.execute("SELECT * FROM remediation_ops ORDER BY id DESC LIMIT ?", (limit,))]
    for o in ops:
        try:
            o["result"] = json.loads(o.pop("result_json") or "null")
        except Exception:
            o["result"] = None
    cfg = rem_cfg()
    return {"cfg": cfg, "state": dict(_rem_state), "last_night": _kv_get("rem_last_night"),
            "catalog": [dict(p, risk_label=remediation.RISK_LABEL[p["risk"]],
                             gate=remediation.gate(p["id"], cfg.get("gates")),
                             default_gate=remediation.default_gate(p["id"])) for p in remediation.CATALOG],
            "gate_label": remediation.GATE_LABEL,
            "ops": ops, "learn": [{"playbook": k[0], "host": k[1], **v} for k, v in learn_load().items()],
            "maint": maint_rows(), "hosts": [n for n, _ in HOSTS],
            "scopes": remediation.SCOPES, "kinds": remediation.KINDS}


def _report_meta(r):
    res = json.loads(r["result_json"] or "{}")
    kp = json.loads(r["kpi_json"] or "{}") if "kpi_json" in r.keys() else {}
    co = res.get("coordinator") or {}
    return {"id": r["id"], "ts": r["ts"], "day": r["day"], "trigger": r["trigger"], "status": r["status"],
            "model": r["model"], "duration_ms": r["duration_ms"], "titolo": co.get("titolo"),
            "stato": co.get("stato"), "health": (kp.get("fleet") or {}).get("health")}


def ai_report(rid=None):
    with db() as c:
        if rid:
            r = c.execute("SELECT * FROM ai_reports WHERE id=?", (rid,)).fetchone()
        else:
            r = c.execute("SELECT * FROM ai_reports ORDER BY ts DESC LIMIT 1").fetchone()
    if not r:
        return None
    out = _report_meta(r)
    out["result"] = _ai_clean(json.loads(r["result_json"] or "{}"))
    out["kpis"] = json.loads(r["kpi_json"] or "{}")
    return out


def _ai_clean(res):
    """Applica anche ai report già salvati i filtri correnti sulle azioni superflue."""
    agents = res.get("agents") or {}
    for x in list(agents.values()) + [res.get("coordinator") or {}]:
        if isinstance(x, dict) and x.get("azioni"):
            x["azioni"], d = remediation.drop_known_data(x["azioni"])
            if d:
                x["scartate"] = (x.get("scartate") or []) + d
    if res.get("coordinator"):
        fleet_agents._bound_to_agents(res["coordinator"], agents)
    return res


def ai_reports(limit=60):
    with db() as c:
        rows = c.execute("SELECT * FROM ai_reports ORDER BY ts DESC LIMIT ?", (limit,)).fetchall()
    return [_report_meta(r) for r in rows]


def ai_loop():
    """Ogni 5 minuti aggiorna i riepiloghi; una volta al giorno (MON_AI_HOUR, ora locale
    MON_TZ) esegue l'analisi completa. Restart-safe: controlla se il report di oggi c'e' gia'."""
    time.sleep(120)
    try:
        backfill_history()
    except Exception as e:
        print("backfill error:", str(e)[:200], flush=True)
    while True:
        try:
            rollup_all()
            now = datetime.now(LOCAL_TZ)
            rc = rem_cfg()
            if rc["enabled"] and rc["hour"] <= now.hour < rc["hour"] + 2 \
                    and _kv_get("rem_last_night") != local_day():
                night_run("notturna")
            if now.hour >= AI_HOUR:
                with db() as c:
                    done = c.execute("SELECT 1 FROM ai_reports WHERE day=? AND trigger='daily'",
                                     (local_day(),)).fetchone()
                if not done:
                    ai_run("daily")
        except Exception as e:
            print("ai_loop error:", str(e)[:200], flush=True)
        time.sleep(300)


def metrics_loop():
    """Rigenera periodicamente (default giornaliero) metriche codice + SBOM/CVE di ogni progetto.
    Restart-safe: ricontrolla ogni ora e rielabora solo i progetti piu' vecchi dell'intervallo,
    scaglionando i clone/scan per non saturare il container. Il pulsante manuale resta indipendente."""
    if not _gitlab_token():
        return
    time.sleep(90)  # lascia completare il boot prima di clonare/scannare
    while True:
        try:
            interval = METRICS_INTERVAL_H * 3600
            for p in gitlab_list_projects():
                now = int(time.time())
                if now - _cached_ts("project_metrics", p) >= interval:
                    _store_metrics(p, analyze_project(p))
                    time.sleep(5)
                if now - _cached_ts("project_sbom", p) >= interval:
                    _store_sbom(p, sbom_project(p))  # Trivy aggiorna il DB CVE via internet
                    time.sleep(5)
        except Exception as e:
            print("metrics_loop error:", str(e)[:200], flush=True)
        time.sleep(3600)  # ricontrolla la staleness ogni ora


def cli(argv):
    """Emergenza (a monitor fermo): python3 app.py users | unlock U | reset-mfa U | reset-password U"""
    init_db()
    load_users()
    cmd, un = argv[0], (argv[1] if len(argv) > 1 else "")
    if cmd == "users":
        for n, r in sorted(USERS.items()):
            p = user_public(n, r)
            print("%-20s %-9s %-9s mfa=%s" % (n, p["role"], p["status"], "sì" if p["mfa"] else "no"))
        return 0
    rec = USERS.get(un)
    if cmd not in ("unlock", "reset-mfa", "reset-password") or not rec:
        print(cli.__doc__)
        return 2
    m = umeta(rec)
    m.update(failed=0, locked_until=0)
    if cmd == "reset-mfa":
        for k in ("totp", "totp_last", "recovery", "mfa_since"):
            m.pop(k, None)
        m["mfa"] = False
    if cmd == "reset-password":
        tmp = authx.temp_password()
        set_password(rec, tmp, must_change=True)
        print("password temporanea:", tmp)
    rec["status"] = "active" if rec.get("status") == "disabled" else rec.get("status")
    save_users()
    sess_revoke(un)
    audit("cli", "cli_" + cmd.replace("-", "_"), un, "locale", True)
    print("ok:", cmd, un)
    return 0


def main():
    if len(sys.argv) > 1:
        sys.exit(cli(sys.argv[1:]))
    init_db()
    load_hosts()
    load_users()
    load_settings()
    t = threading.Thread(target=poller_loop, daemon=True)
    t.start()
    if NMAP_ENABLED:
        threading.Thread(target=scan_loop, daemon=True).start()
    threading.Thread(target=metrics_loop, daemon=True).start()
    threading.Thread(target=rem_resume, daemon=True).start()
    threading.Thread(target=ai_loop, daemon=True).start()
    threading.Thread(target=tx_loop, daemon=True).start()
    srv = ThreadingHTTPServer((BIND_HOST, BIND_PORT), Handler)
    print("gp-monitor in ascolto su http://%s:%d — hosts=%s interval=%ds retention=%dh"
          % (BIND_HOST, BIND_PORT, ",".join(n for n, _ in HOSTS), INTERVAL, RETENTION_H), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
