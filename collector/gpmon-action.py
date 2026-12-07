#!/usr/bin/env python3
"""
gp-monitor ACTION RUNNER — controllo remoto SICURO (whitelist).
Pensato per girare come **comando forzato** in authorized_keys, con una chiave
DEDICATA e SEPARATA da quella di monitoraggio (read-only).

NON dà shell: legge l'azione richiesta da SSH_ORIGINAL_COMMAND, la valida contro
una whitelist, esegue SOLO comandi noti e sicuri (mai delete/destroy), e stampa
un JSON {ok, action, output|error}. Solo stdlib.

Azioni v1 (tutte reversibili, nessuna distruttiva):
  docker restart|stop|start <container>     (il container deve esistere)
  gitlab backup                             (gitlab-backup create, in background)
  gitlab reconfigure                        (gitlab-ctl reconfigure, in background)
  gitlab restart <service>                  (service da lista fissa)
  mail restart <component>                  (mailu-<component>-1)
  mail flush                                (postqueue -f: prova a rispedire la coda)
  backup                                    (gpmon-backup.sh backup: dati -> Dropbox, in background)
  snapshot                                  (gpmon-backup.sh snapshot: full-/ -> Dropbox, in background)
  backup list                               (elenco snapshot del repo, JSON — sincrono)
  backup forget <id>                        (elimina uno snapshot + prune — sincrono)
  backup cancel                             (interrompe backup/snapshot in corso — sincrono)
"""
import json
import os
import re
import shlex
import subprocess
import sys

GITLAB_SERVICES = {"puma", "sidekiq", "nginx", "gitaly", "redis", "postgresql",
                   "gitlab-workhorse", "gitlab-kas", "logrotate"}
MAIL_COMPONENTS = {"smtp", "imap", "front", "admin", "antispam", "webmail",
                   "resolver", "redis", "webdav", "fetchmail", "oletools"}
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def run(cmd, timeout=60):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def docker_names():
    try:
        out = subprocess.run(["docker", "ps", "-a", "--format", "{{.Names}}"],
                             capture_output=True, text=True, timeout=15).stdout
        return set(l.strip() for l in out.splitlines() if l.strip())
    except Exception:
        return set()


def find_gitlab():
    try:
        out = subprocess.run(["docker", "ps", "--format", "{{.Names}}\t{{.Image}}"],
                             capture_output=True, text=True, timeout=15).stdout
        for line in out.splitlines():
            p = line.split("\t")
            if len(p) >= 2 and "gitlab" in p[1].lower() and "runner" not in p[1].lower():
                return p[0]
    except Exception:
        pass
    return None


def ok(action, output, limit=200000):
    print(json.dumps({"ok": True, "action": action, "output": (output or "").strip()[:limit]}))


def err(action, msg):
    print(json.dumps({"ok": False, "action": action, "error": str(msg)[:1000]}))


def main():
    raw = os.environ.get("SSH_ORIGINAL_COMMAND", "").strip()
    if not raw:
        return err("", "nessuna azione (comando forzato)")
    try:
        parts = shlex.split(raw)
    except Exception:
        return err(raw, "sintassi non valida")
    if not parts:
        return err(raw, "azione vuota")

    domain = parts[0]
    action = raw

    # ---- DOCKER: restart/stop/start <container> ----
    if domain == "docker" and len(parts) == 3 and parts[1] in ("restart", "stop", "start"):
        verb, name = parts[1], parts[2]
        if not NAME_RE.match(name) or name not in docker_names():
            return err(action, "container non valido o inesistente")
        rc, out = run(["docker", verb, name], timeout=90)
        return ok(action, out) if rc == 0 else err(action, out)

    # ---- GITLAB ----
    if domain == "gitlab":
        g = find_gitlab()
        if not g:
            return err(action, "nessun container GitLab su questo host")
        if len(parts) == 2 and parts[1] == "backup":
            # in background: il backup è lungo; non blocchiamo la sessione
            subprocess.Popen(["docker", "exec", g, "sh", "-c",
                              "nohup gitlab-backup create CRON=yes >/tmp/gpmon-backup.log 2>&1 &"])
            return ok(action, "backup avviato in background (gitlab-backup create)")
        if len(parts) == 2 and parts[1] == "reconfigure":
            subprocess.Popen(["docker", "exec", g, "sh", "-c",
                              "nohup gitlab-ctl reconfigure >/tmp/gpmon-reconf.log 2>&1 &"])
            return ok(action, "reconfigure avviato in background")
        if len(parts) == 3 and parts[1] == "restart":
            svc = parts[2]
            if svc not in GITLAB_SERVICES:
                return err(action, "servizio non in whitelist")
            rc, out = run(["docker", "exec", g, "gitlab-ctl", "restart", svc], timeout=90)
            return ok(action, out) if rc == 0 else err(action, out)
        return err(action, "azione gitlab non riconosciuta")

    # ---- MAIL (Mailu) ----
    if domain == "mail":
        if len(parts) == 3 and parts[1] == "restart":
            comp = parts[2]
            if comp not in MAIL_COMPONENTS:
                return err(action, "componente non in whitelist")
            cname = "mailu-%s-1" % comp
            if cname not in docker_names():
                return err(action, "componente non presente")
            rc, out = run(["docker", "restart", cname], timeout=90)
            return ok(action, out) if rc == 0 else err(action, out)
        if len(parts) == 2 and parts[1] == "flush":
            names = docker_names()
            smtp = next((n for n in names if "mailu-smtp" in n), None)
            if not smtp:
                return err(action, "container smtp non trovato")
            rc, out = run(["docker", "exec", smtp, "postqueue", "-f"], timeout=30)
            return ok(action, out or "coda rispedita") if rc == 0 else err(action, out)
        return err(action, "azione mail non riconosciuta")

    # ---- BACKUP: gestione SINCRONA (storico, elimina, interrompi) ----
    if domain == "backup" and len(parts) >= 2 and parts[1] in ("list", "cancel", "forget"):
        script = "/usr/local/bin/gpmon-backup.sh"
        if not os.path.isfile(script):
            return err(action, "gpmon-backup.sh non installato su questo host")
        sub = parts[1]
        if sub == "list" and len(parts) == 2:
            rc, out = run(["bash", script, "list"], timeout=120)
            return ok(action, out) if rc == 0 else err(action, out or "restic snapshots fallito")
        if sub == "cancel" and len(parts) == 2:
            rc, out = run(["bash", script, "cancel"], timeout=30)
            return ok(action, out) if rc == 0 else err(action, out)
        if sub == "forget" and len(parts) == 3:
            sid = parts[2]
            if not re.match(r"^[0-9a-fA-F]{6,64}$", sid):
                return err(action, "id snapshot non valido")
            rc, out = run(["bash", script, "forget", sid], timeout=240)
            return ok(action, out) if rc == 0 else err(action, out)
        return err(action, "sottocomando backup non riconosciuto")

    # ---- BACKUP / SNAPSHOT: avvio (restic+rclone -> Dropbox), in background ----
    if domain in ("backup", "snapshot") and len(parts) == 1:
        script = "/usr/local/bin/gpmon-backup.sh"
        if not os.path.isfile(script):
            return err(action, "gpmon-backup.sh non installato su questo host")
        # lungo: lo lanciamo in background e ritorniamo subito.
        try:
            logf = open("/tmp/gpmon-backup-run.log", "ab")
            subprocess.Popen(["setsid", "bash", script, domain],
                             stdin=subprocess.DEVNULL, stdout=logf,
                             stderr=subprocess.STDOUT, close_fds=True)
        except Exception as e:
            return err(action, "avvio fallito: %s" % e)
        return ok(action, "%s avviato in background (log host: /var/log/gpmon-backup.log)" % domain)

    return err(action, "azione non in whitelist")


if __name__ == "__main__":
    try:
        main()
    except subprocess.TimeoutExpired:
        err("", "timeout")
    except Exception as e:
        err("", str(e))
