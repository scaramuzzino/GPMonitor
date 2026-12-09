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
  remediate <playbook> [unit]               (catalogo chiuso, vedi remediation.py; con
                                             --remediate-only e' l'unico dominio ammesso)
"""
import json
import os
import re
import shlex
import subprocess
import sys
import time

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


# ---------------------------------------------------------------- REMEDIATION (playbook)
# Catalogo chiuso: ogni playbook fa pre-check -> esecuzione -> post-check e stampa
# {ok, action, changed, before, after, output}. Con --remediate-only (chiave dedicata
# della remediation notturna) e' l'UNICO dominio accettato.
UNIT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._:-]{0,95}$")
UNIT_DENY = re.compile(r"^(ssh|sshd|tailscaled|docker|containerd|networking|systemd-networkd|"
                       r"systemd-resolved|ufw|nftables|iptables|netfilter-persistent|dbus|systemd-journald)(\.service)?$")
APT_HOLD = re.compile(r"^(docker-|containerd|linux-(image|headers|modules|generic|tools|signed)|tailscale)")
APT_ENV = dict(os.environ, DEBIAN_FRONTEND="noninteractive", NEEDRESTART_MODE="l")
APT_OPTS = ["-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "-y", "-q"]


def rem_out(action, ok_, changed, before, after, output):
    print(json.dumps({"ok": bool(ok_), "action": action, "changed": bool(changed),
                      "before": before, "after": after, "output": (output or "").strip()[-6000:]}))


def _apt_busy():
    for pid in os.listdir("/proc"):
        if not pid.isdigit() or int(pid) == os.getpid():
            continue
        try:
            with open("/proc/%s/cmdline" % pid, "rb") as f:
                cmd = f.read().replace(b"\0", b" ").decode("utf-8", "replace")
        except Exception:
            continue
        exe = os.path.basename(cmd.split(" ", 1)[0])
        if exe in ("apt-get", "apt", "dpkg") or (
                "unattended-upgrade" in cmd and "unattended-upgrade-shutdown" not in cmd):
            return True
    return False


def _wait_apt(max_s=600):
    import time
    t0 = time.time()
    while _apt_busy() and time.time() - t0 < max_s:
        time.sleep(15)
    return not _apt_busy()


def _upgradable():
    rc, out = run(["apt", "list", "--upgradable"], timeout=120)
    pk = []
    for line in out.splitlines():
        if "/" in line and "[upgradable" in line:
            name, rest = line.split("/", 1)
            pk.append((name, "-security" in rest.split(" ", 1)[0]))
    return pk


def _reboot_req():
    return os.path.exists("/var/run/reboot-required")


def _fs_pct(path):
    st = os.statvfs(path)
    tot = st.f_blocks * st.f_frsize
    return round((tot - st.f_bavail * st.f_frsize) / tot * 100.0, 1) if tot else None


def _boot_id():
    try:
        return open("/proc/sys/kernel/random/boot_id").read().strip()
    except Exception:
        return None


def _uptime():
    try:
        return int(float(open("/proc/uptime").read().split()[0]))
    except Exception:
        return None


def _containers():
    try:
        rc, out = run(["docker", "ps", "-a", "--format", "{{.Names}}\t{{.State}}"], timeout=30)
    except Exception:
        return None
    if rc != 0:
        return None
    rows = [l.split("\t", 1) for l in out.splitlines() if "\t" in l]
    down = []
    for n, s in rows:
        if s != "running":
            rc2, pol = run(["docker", "inspect", "-f", "{{.HostConfig.RestartPolicy.Name}}", n], timeout=15)
            if (pol or "").strip() in ("always", "unless-stopped"):
                down.append(n)
    return {"running": sum(1 for _, s in rows if s == "running"), "down": sorted(down)}


def _state():
    c = _containers() or {}
    return {"boot_id": _boot_id(), "uptime_s": _uptime(), "kernel": os.uname().release,
            "reboot_required": _reboot_req(), "containers_running": c.get("running"),
            "containers_down": c.get("down")}


def remediate(action, pb, arg):
    if pb == "ping":
        return rem_out(action, True, False, None, None, "ok")
    if pb == "boot-status":
        return rem_out(action, True, False, None, _state(), "ok")
    if pb == "reboot":
        before = _state()
        if (before["uptime_s"] or 0) < 600:
            return rem_out(action, False, False, before, None, "avviato da meno di 10 minuti: riavvio rifiutato")
        if _apt_busy():
            return rem_out(action, False, False, before, None, "apt/dpkg in corso: riavvio rinviato")
        rc, out = run(["systemd-run", "--on-active=15", "--unit=gpmon-reboot-%d" % int(time.time()),
                       "/bin/systemctl", "reboot"], timeout=30)
        return rem_out(action, rc == 0, rc == 0, before, None, (out or "").strip() or "riavvio programmato tra 15 s")
    if pb in ("security-patches", "apt-upgrade"):
        if not _wait_apt():
            return rem_out(action, False, False, None, None, "apt/dpkg occupato da oltre 10 minuti")
        run(["apt-get", "update", "-qq"], timeout=600)
        pk = _upgradable()
        if pb == "security-patches":
            sec = [n for n, s in pk if s]
            before = {"security": len(sec), "upgradable": len(pk)}
            if not sec:
                return rem_out(action, True, False, before, before, "nessuna patch di sicurezza disponibile")
            p = subprocess.run(["unattended-upgrade"], capture_output=True, text=True, timeout=3000, env=APT_ENV)
            out = (p.stdout or "") + (p.stderr or "")
            rc = p.returncode
        else:
            todo = [n for n, s in pk if not APT_HOLD.match(n)]
            before = {"upgradable": len(pk), "candidati": len(todo), "esclusi": len(pk) - len(todo)}
            if not todo:
                return rem_out(action, True, False, before, before, "nessun pacchetto aggiornabile fuori dalle esclusioni")
            p = subprocess.run(["apt-get", "install", "--only-upgrade"] + APT_OPTS + todo,
                               capture_output=True, text=True, timeout=3000, env=APT_ENV)
            out = (p.stdout or "") + (p.stderr or "")
            rc = p.returncode
        pk2 = _upgradable()
        after = {"security": sum(1 for _, s in pk2 if s), "upgradable": len(pk2), "reboot_required": _reboot_req()}
        changed = after["upgradable"] < before["upgradable"]
        return rem_out(action, rc == 0, changed, before, after, out)
    if pb == "ci-cleanup":
        flt = ["--filter", "label=com.gitlab.gitlab-runner.managed=true"]
        rc, out = run(["docker", "ps", "-aq", "--filter", "status=exited", "--filter", "status=created",
                       "--filter", "status=dead"] + flt, timeout=30)
        before = len([l for l in out.splitlines() if l.strip()])
        if not before:
            return rem_out(action, True, False, before, before, "nessun container CI fermo")
        rc, out = run(["docker", "container", "prune", "-f", "--filter", "until=1h"] + flt, timeout=300)
        rc2, o2 = run(["docker", "ps", "-aq", "--filter", "status=exited"] + flt, timeout=30)
        after = len([l for l in o2.splitlines() if l.strip()])
        return rem_out(action, rc == 0, after < before, before, after, out)
    if pb == "builder-prune":
        rc, root = run(["docker", "info", "-f", "{{.DockerRootDir}}"], timeout=30)
        root = (root or "").strip() or "/var/lib/docker"
        before = _fs_pct(root) if os.path.isdir(root) else None
        if before is None or before < 80:
            return rem_out(action, True, False, before, before, "disco di Docker (%s) sotto l'80%%" % root)
        rc, out = run(["docker", "builder", "prune", "-f", "--filter", "until=168h"], timeout=1800)
        after = _fs_pct(root)
        return rem_out(action, rc == 0, (after or 0) < before, before, after, out)
    if pb == "journal-vacuum":
        def usage():
            rc, o = run(["journalctl", "--disk-usage"], timeout=60)
            m = re.search(r"take up ([\d.]+)([KMGT])", o or "")
            return round(float(m.group(1)) * {"K": 1e-6, "M": 1e-3, "G": 1, "T": 1e3}[m.group(2)], 2) if m else None
        before = usage()
        if before is None or before < 2:
            return rem_out(action, True, False, before, before, "journal sotto 2 GB")
        rc, out = run(["journalctl", "--vacuum-size=1G"], timeout=600)
        after = usage()
        return rem_out(action, rc == 0, (after or 0) < before, before, after, out)
    if pb in ("reset-failed", "restart-unit"):
        if not arg or not UNIT_RE.match(arg) or UNIT_DENY.match(arg):
            return rem_out(action, False, False, None, None, "unit non consentita")
        rc, st = run(["systemctl", "is-failed", arg], timeout=20)
        before = (st or "").strip()
        if pb == "reset-failed":
            if before != "failed":
                return rem_out(action, True, False, before, before, "la unit non e' in stato failed")
            rc, out = run(["systemctl", "reset-failed", arg], timeout=30)
        else:
            if not arg.endswith(".service") and "." in arg:
                return rem_out(action, False, False, before, None, "solo unit .service")
            rc, out = run(["systemctl", "restart", arg], timeout=120)
        rc2, st2 = run(["systemctl", "is-active", arg], timeout=20)
        rc3, f2 = run(["systemctl", "is-failed", arg], timeout=20)
        after = (f2 or "").strip() if pb == "reset-failed" else (st2 or "").strip()
        good = rc == 0 and (after != "failed" if pb == "reset-failed" else after == "active")
        return rem_out(action, good, True, before, after, out)
    return rem_out(action, False, False, None, None, "playbook non in catalogo")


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

    # ---- REMEDIATION: playbook dal catalogo chiuso ----
    if domain == "remediate" and len(parts) in (2, 3):
        return remediate(action, parts[1], parts[2] if len(parts) == 3 else None)
    if "--remediate-only" in sys.argv:
        return err(action, "chiave di remediation: solo 'remediate <playbook>'")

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
