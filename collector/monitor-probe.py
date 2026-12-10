#!/usr/bin/env python3
"""
gp-monitor probe — READ-ONLY.
Emette su stdout un unico documento JSON con: RAM, DISCO, RETE (contatori),
connessioni, container Docker, e metriche di sicurezza (firewall/ssh/fail2ban).
Solo stdlib. Pensato per girare come comando forzato in authorized_keys.
"""
import json
import os
import re
import shutil
import subprocess
import time

PROBE_VERSION = 9


def run(cmd, timeout=10):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.stdout
    except Exception:
        return ""


def have(binname):
    return shutil.which(binname) is not None


def _which_fw(binname):
    # sotto comando forzato SSH il PATH può essere minimale: cerca anche in sbin
    p = shutil.which(binname)
    if p:
        return p
    for d in ("/usr/sbin", "/sbin", "/usr/local/sbin"):
        cand = os.path.join(d, binname)
        if os.path.exists(cand):
            return cand
    return None


def to_pct(s):
    try:
        return float(str(s).strip().rstrip("%"))
    except Exception:
        return None


def to_int(s):
    try:
        return int(str(s).strip())
    except Exception:
        return None


def hostname():
    try:
        with open("/etc/hostname") as f:
            return f.read().strip()
    except Exception:
        return os.uname().nodename


def ncpu():
    """Numero di CPU online (per normalizzare l'uso CPU dei container)."""
    try:
        return os.cpu_count() or 1
    except Exception:
        return 1


def ram():
    d = {}
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                k, _, v = line.partition(":")
                parts = v.split()
                if parts:
                    d[k] = int(parts[0]) * 1024  # kB -> byte
    except Exception:
        pass
    total = d.get("MemTotal", 0)
    avail = d.get("MemAvailable", 0)
    swt = d.get("SwapTotal", 0)
    swf = d.get("SwapFree", 0)
    return {
        "total": total,
        "available": avail,
        "used": max(0, total - avail),
        "swap_total": swt,
        "swap_used": max(0, swt - swf),
    }


def disk():
    # findmnt -P: coppie chiave="valore", robusto a campi vuoti; --real esclude pseudo-fs
    out = run(["findmnt", "-Pbno", "TARGET,FSTYPE,SIZE,USED,AVAIL,USE%", "--real"])
    res = []
    for line in out.splitlines():
        # la chiave può contenere '%' (es. USE%) → non usare \w che lo esclude
        kv = dict(re.findall(r'([A-Z%]+)="([^"]*)"', line))
        if not kv.get("TARGET"):
            continue
        size = to_int(kv.get("SIZE")) or 0
        used = to_int(kv.get("USED")) or 0
        avail = to_int(kv.get("AVAIL")) or 0
        # calcolo la percentuale dai byte (più robusto del campo USE% di findmnt)
        pct = to_pct(kv.get("USE%"))
        if pct is None:
            pct = round(used / size * 100, 1) if size else 0
        res.append({
            "target": kv.get("TARGET"),
            "fstype": kv.get("FSTYPE"),
            "size": size,
            "used": used,
            "avail": avail,
            "use_pct": pct,
        })
    return res


def net():
    res = []
    try:
        with open("/proc/net/dev") as f:
            lines = f.read().splitlines()[2:]
        for line in lines:
            iface, _, rest = line.partition(":")
            iface = iface.strip()
            f = rest.split()
            if iface == "lo" or len(f) < 16:
                continue
            # /proc/net/dev: rx bytes,packets,... (0,1); tx bytes,packets a (8,9)
            res.append({
                "iface": iface,
                "rx_bytes": int(f[0]), "rx_pkts": int(f[1]),
                "tx_bytes": int(f[8]), "tx_pkts": int(f[9]),
            })
    except Exception:
        pass
    return res


def _ip_kind(ip, iface):
    """Classifica un IPv4: tailscale (CGNAT 100.64/10 o iface tailscale*), private
    (RFC1918), public, oppure loopback/linklocal (scartati a monte)."""
    if iface.startswith("tailscale") or iface == "ts0":
        return "tailscale"
    try:
        o = [int(x) for x in ip.split(".")]
        a, b = o[0], o[1]
    except Exception:
        return "other"
    if a == 127:
        return "loopback"
    if a == 169 and b == 254:
        return "linklocal"
    if a == 100 and 64 <= b <= 127:
        return "tailscale"
    if a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168):
        return "private"
    return "public"


def ipaddrs():
    """IPv4 dell'host per interfaccia, classificati (public/private/tailscale).
    Solo comando di sistema `ip` (niente chiamate esterne: lo scope resta on-premise)."""
    # interfacce virtuali/container: non rappresentano l'identità dell'host -> scartate
    skip = ("docker", "br-", "veth", "virbr", "cni", "flannel", "kube", "cali", "cilium", "lo")
    out = run(["ip", "-o", "-4", "addr", "show"])
    seen, res = set(), []
    for line in out.splitlines():
        parts = line.split()
        if "inet" not in parts:
            continue
        try:
            iface = parts[1]
            ip = parts[parts.index("inet") + 1].split("/")[0]
        except Exception:
            continue
        if iface.startswith(skip):
            continue
        kind = _ip_kind(ip, iface)
        if kind in ("loopback", "linklocal") or ip in seen:
            continue
        seen.add(ip)
        res.append({"ip": ip, "iface": iface, "kind": kind})
    order = {"public": 0, "tailscale": 1, "private": 2, "other": 3}
    res.sort(key=lambda x: order.get(x["kind"], 9))
    return res


def conns():
    out = run(["ss", "-tan"])
    total = estab = 0
    for line in out.splitlines()[1:]:
        total += 1
        if "ESTAB" in line:
            estab += 1
    return {"total": total, "estab": estab}


def _listen_ports():
    """Porte TCP in ascolto: servono a distinguere connessioni in ingresso da quelle in uscita."""
    ports = set()
    out = run(["ss", "-tln"])
    for line in out.splitlines():
        f = line.split()
        if len(f) < 4 or f[0] != "LISTEN":
            continue
        _, _, port = f[3].rpartition(":")
        p = to_int(port)
        if p is not None:
            ports.add(p)
    return ports


def flows(cap=40):
    """Aggrega le connessioni TCP ESTABLISHED per (IP remoto, porta di servizio).
    'in' = qualcuno si connette a una nostra porta in ascolto; 'out' = noi verso un servizio remoto.
    Ritorna i primi `cap` peer per numero di connessioni (per il diagramma di flusso)."""
    listen = _listen_ports()
    inbound, outbound = {}, {}
    out = run(["ss", "-tan"])
    for line in out.splitlines():
        f = line.split()
        if len(f) < 5 or f[0] != "ESTAB":
            continue
        lip, _, lport = f[3].rpartition(":")
        pip, _, pport = f[4].rpartition(":")
        pip = pip.strip("[]")
        lport, pport = to_int(lport), to_int(pport)
        if pip in ("127.0.0.1", "::1", "") or lport is None:
            continue
        if lport in listen:                       # connessione in ingresso verso un nostro servizio
            k = (pip, lport)
            inbound[k] = inbound.get(k, 0) + 1
        else:                                     # connessione in uscita verso un servizio remoto
            k = (pip, pport)
            outbound[k] = outbound.get(k, 0) + 1

    def top(d):
        items = sorted(d.items(), key=lambda kv: kv[1], reverse=True)[:cap]
        return [{"ip": ip, "port": port, "n": n} for (ip, port), n in items]

    res = {"in": top(inbound), "out": top(outbound),
           "in_peers": len(inbound), "out_peers": len(outbound)}
    try:
        cf = container_flows()
    except Exception:
        cf = None
    if cf:
        res.update(cf)
    return res


def _ss_parse(out):
    """ss -tan -> (porte in ascolto, [(ip locale, porta locale, ip remoto, porta remota)] ESTABLISHED)."""
    listen, est = set(), []
    for line in out.splitlines():
        f = line.split()
        if len(f) < 5:
            continue
        lip, _, lport = f[3].rpartition(":")
        pip, _, pport = f[4].rpartition(":")
        lport, pport = to_int(lport), to_int(pport)
        if lport is None:
            continue
        if f[0] == "LISTEN":
            listen.add(lport)
        elif f[0] == "ESTAB" and pport is not None:
            est.append((lip.strip("[]"), lport, pip.strip("[]"), pport))
    return listen, est


_INTERNAL_NETS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10")


def _internal_ip(ip):
    """Indirizzi delle reti Docker/LAN (non internet, non Tailscale)."""
    try:
        import ipaddress
        a = ipaddress.ip_address(ip.split("%")[0])
        if a.version == 6 and a.ipv4_mapped:
            a = a.ipv4_mapped
        return any(a in ipaddress.ip_network(n) for n in _INTERNAL_NETS if ipaddress.ip_network(n).version == a.version)
    except Exception:
        return False


def _bind_kind(hip):
    if hip in ("", "0.0.0.0", "::"):
        return "pub"
    if hip.startswith("127.") or hip == "::1":
        return "local"
    if hip.startswith("100."):
        return "ts"
    return "ip"


def container_flows(cap=60, budget=12.0):
    """Connessioni dei container: il traffico pubblicato passa dal NAT di Docker e non e' visibile
    con ss sull'host. Si legge ss nel namespace di rete di ogni container (nsenter, sola lettura).
    'cin' = connessioni in ingresso a una porta del container (porta = quella pubblicata sull'host
    se esiste), 'cout' = connessioni del container verso l'esterno; 'svcs' = porte pubblicate."""
    nse = shutil.which("nsenter") or ("/usr/bin/nsenter" if os.path.exists("/usr/bin/nsenter") else None)
    if not have("docker"):
        return None
    ids = [l for l in run(["docker", "ps", "-q"]).split() if l]
    if not ids:
        return {"cin": [], "cout": [], "cin_peers": 0, "cout_peers": 0, "svcs": []}
    fmt = ('{{.Name}}|{{.State.Pid}}|{{.HostConfig.NetworkMode}}|'
           '{{index .Config.Labels "com.docker.compose.project"}}|{{json .NetworkSettings.Ports}}')
    out = run(["docker", "inspect", "-f", fmt] + ids, timeout=15)
    try:
        host_ns = os.readlink("/proc/1/ns/net")
    except Exception:
        host_ns = None
    seen_ns, svcs = set(), []
    inbound, outbound = {}, {}
    t0 = time.time()
    for line in out.splitlines():
        parts = line.split("|", 4)
        if len(parts) < 5:
            continue
        name, pid, mode, proj, pj = parts[0].lstrip("/"), to_int(parts[1]) or 0, parts[2], parts[3], parts[4]
        try:
            ports = json.loads(pj) or {}
        except Exception:
            ports = {}
        pub, binds = {}, []
        for cport, lst in ports.items():
            cp = to_int(cport.split("/")[0])
            if cp is None or not cport.endswith("/tcp"):
                continue
            for b in lst or []:
                hp = to_int(b.get("HostPort"))
                if hp is None:
                    continue
                k = _bind_kind(b.get("HostIp") or "")
                pub.setdefault(cp, (hp, k))
                if not any(x["host"] == hp for x in binds):
                    binds.append({"host": hp, "ctr": cp, "bind": k})
        svc = {"name": name, "proj": proj or None, "net": "host" if mode == "host" else "bridge",
               "ports": sorted(binds, key=lambda x: x["host"])}
        svcs.append(svc)
        if not nse or pid <= 0 or mode == "host" or time.time() - t0 > budget:
            continue
        try:
            ns = os.readlink("/proc/%d/ns/net" % pid)
        except Exception:
            continue
        if ns == host_ns or ns in seen_ns:
            continue
        seen_ns.add(ns)
        listen, est = _ss_parse(run([nse, "-t", str(pid), "-n", "ss", "-tan"], timeout=5))
        for lip, lport, pip, pport in est:
            if pip in ("127.0.0.1", "::1", "") or pip.startswith("127."):
                continue
            internal = 1 if _internal_ip(pip) else 0
            if lport in listen:
                hp = lport if internal else pub.get(lport, (lport, ""))[0]   # da internet: porta pubblicata sull'host
                k = (pip, hp, name, internal)
            else:
                k = (pip, pport, name, internal)
            d = inbound if lport in listen else outbound
            d[k] = d.get(k, 0) + 1

    def top(d):
        items = sorted(d.items(), key=lambda kv: kv[1], reverse=True)[:cap]
        return [{"ip": ip, "port": port, "svc": svc, "int": it, "n": n} for (ip, port, svc, it), n in items]

    return {"cin": top(inbound), "cout": top(outbound),
            "cin_peers": len(inbound), "cout_peers": len(outbound), "svcs": svcs}


def docker_images_count():
    if not have("docker"):
        return None
    ids = [l for l in run(["docker", "images", "-q"]).splitlines() if l.strip()]
    return len(set(ids))


def docker_containers():
    if not have("docker"):
        return None
    states = {}
    ps = run(["docker", "ps", "-a", "--format", "{{.Names}}\t{{.State}}\t{{.Status}}"])
    for line in ps.splitlines():
        p = line.split("\t")
        if len(p) < 2:
            continue
        health = ""
        status = p[2] if len(p) > 2 else ""
        m = re.search(r"\((healthy|unhealthy|health: starting|starting)\)", status)
        if m:
            health = m.group(1)
        states[p[0]] = {"state": p[1], "health": health}

    live = {}
    stats = run(
        ["docker", "stats", "--no-stream", "--format",
         "{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.MemPerc}}\t{{.NetIO}}\t{{.BlockIO}}\t{{.PIDs}}"],
        timeout=20,
    )
    for line in stats.splitlines():
        p = line.split("\t")
        if len(p) < 7:
            continue
        live[p[0]] = {
            "cpu_pct": to_pct(p[1]),
            "mem_usage": p[2],
            "mem_pct": to_pct(p[3]),
            "net_io": p[4],
            "blk_io": p[5],
            "pids": to_int(p[6]),
        }

    res = []
    for name, st in states.items():
        row = {"name": name}
        row.update(st)
        row.update(live.get(name, {
            "cpu_pct": None, "mem_usage": None, "mem_pct": None,
            "net_io": None, "blk_io": None, "pids": None,
        }))
        res.append(row)
    res.sort(key=lambda r: r["name"])
    return res


def security():
    sec = {
        "fw_dropped_pkts": 0,
        "ssh_failed_1h": None,
        "ssh_invalid_1h": None,
        "f2b_banned": None,
        "f2b_total_failed": None,
        "listening": [],
    }

    # Firewall: pacchetti bloccati in INGRESSO. Funziona con iptables "puro",
    # Docker (DOCKER-USER) e ufw (che usa catene proprie ufw-*). Si conta:
    #  - il policy-drop delle catene di ingresso (INPUT/FORWARD): "Chain X (policy DROP N packets"
    #  - ogni regola con target DROP/REJECT in QUALSIASI catena, tranne quelle di uscita (output)
    # iptables è spesso in /usr/sbin: con which non basta il PATH minimale del comando forzato.
    ipt = _which_fw("iptables")
    ip6 = _which_fw("ip6tables")
    if ipt:
        dropped = 0
        found = False
        for tool in filter(None, (ipt, ip6)):
            out = run([tool, "-nvxL"])
            cur_is_egress = False
            for line in out.splitlines():
                if line.startswith("Chain "):
                    name = line.split()[1]
                    cur_is_egress = "output" in name.lower() or name == "OUTPUT"
                    m = re.search(r"policy DROP (\d+) packets", line)
                    if m and name in ("INPUT", "FORWARD"):
                        dropped += int(m.group(1))
                        found = True
                    continue
                f = line.split()
                # riga-regola: pkts bytes target ...  (la col. header inizia con "pkts")
                if len(f) >= 3 and f[0].isdigit() and f[2] in ("DROP", "REJECT") and not cur_is_egress:
                    dropped += int(f[0])
                    found = True
        sec["fw_dropped_pkts"] = dropped if found else None

    # Tentativi SSH nell'ultima ora (journald)
    if have("journalctl"):
        j = run(["journalctl", "-u", "ssh.service", "-u", "sshd.service",
                 "--since", "-1h", "-q", "--no-pager"], timeout=20)
        if j:
            sec["ssh_failed_1h"] = j.count("Failed password")
            sec["ssh_invalid_1h"] = j.count("Invalid user")
        else:
            sec["ssh_failed_1h"] = 0
            sec["ssh_invalid_1h"] = 0

    # fail2ban (jail sshd)
    if have("fail2ban-client"):
        s = run(["fail2ban-client", "status", "sshd"])
        mb = re.search(r"Currently banned:\s*(\d+)", s)
        mf = re.search(r"Total failed:\s*(\d+)", s)
        if mb:
            sec["f2b_banned"] = int(mb.group(1))
        if mf:
            sec["f2b_total_failed"] = int(mf.group(1))

    # Porte in ascolto (superficie d'attacco)
    out = run(["ss", "-tulnH"])
    for line in out.splitlines():
        f = line.split()
        if len(f) < 5:
            continue
        proto = f[0]
        local = f[4]
        addr, _, port = local.rpartition(":")
        sec["listening"].append({"proto": proto, "addr": addr, "port": port})
    return sec


# pacchetti di sicurezza rilevanti: se un servizio con CVE mappa su uno di questi
# e il pacchetto e' gia' all'ultima versione, i CVE di vulners sono verosimilmente
# falsi positivi (backport della distro). Lista curata, allineata alla mappa APT del collector.
_SEC_PKGS = [
    "openssh-server", "openssh-client", "openssl", "libssl3", "libssl1.1",
    "nginx", "nginx-core", "apache2", "apache2-bin", "lighttpd", "haproxy", "squid", "varnish",
    "postfix", "exim4", "dovecot-core", "dovecot-imapd", "dovecot-pop3d", "cyrus-imapd",
    "postgresql", "mariadb-server", "mysql-server", "redis-server", "memcached",
    "mongodb-org-server", "rabbitmq-server",
    "vsftpd", "proftpd-basic", "pure-ftpd", "bind9", "unbound", "dnsmasq", "isc-dhcp-server",
    "openvpn", "strongswan", "chrony", "ntp", "snmpd", "rsync", "samba", "cups", "mosquitto",
    "php", "docker-ce", "containerd.io", "tomcat9", "jetty9",
]


def packages():
    """Su Debian/Ubuntu: versioni installate dei pacchetti di sicurezza rilevanti +
    quali hanno un upgrade pendente. Il collector lo usa per capire se un servizio con
    CVE e' gia' all'ultima versione disponibile (probabile falso positivo da backport)
    o ha davvero un aggiornamento da applicare. None su altri OS / gestori diversi da APT."""
    if not (have("dpkg-query") and have("apt-get")):
        return None
    installed = {}
    out = run(["dpkg-query", "-W", "-f=${Package} ${Version}\n"] + _SEC_PKGS, timeout=15)
    for line in out.splitlines():
        f = line.split()
        if len(f) == 2 and f[1]:
            installed[f[0]] = f[1]
    upgradable = []
    # simulazione (-s): non modifica nulla, non richiede rete se le liste apt sono in cache
    sim = run(["apt-get", "-s", "upgrade"], timeout=25)
    for line in sim.splitlines():
        if line.startswith("Inst "):
            parts = line.split()
            if len(parts) >= 2:
                upgradable.append(parts[1])
    return {"installed": installed, "upgradable": sorted(set(upgradable))}


def gitlab_probe():
    """Rileva un'istanza GitLab in container e ne raccoglie metriche/stato (READ-ONLY).
    Ritorna None se sull'host non c'è alcun container GitLab (nessun overhead altrove).
    Rilevamento per immagine (gitlab/gitlab-ce|ee), esclude gitlab-runner."""
    if not have("docker"):
        return None
    cname = None
    for line in run(["docker", "ps", "--format", "{{.Names}}\t{{.Image}}"]).splitlines():
        p = line.split("\t")
        if len(p) >= 2 and "gitlab" in p[1].lower() and "runner" not in p[1].lower():
            cname = p[0]
            break
    if not cname:
        return None

    # Cache su file: i dati profondi (progetti/utenti/backup) cambiano lentamente,
    # quindi si aggiornano ogni CACHE_TTL secondi e NON a ogni giro sonda (che è frequente).
    # La salute in tempo reale del container GitLab resta comunque nella sezione "docker".
    CACHE_FILE = "/tmp/gpmon-gitlab-cache.json"
    CACHE_TTL = 120
    try:
        if time.time() - os.stat(CACHE_FILE).st_mtime < CACHE_TTL:
            with open(CACHE_FILE) as _f:
                cached = json.load(_f)
            if isinstance(cached, dict) and cached.get("container") == cname:
                cached["cached"] = True
                return cached
    except Exception:
        pass

    def G(args, timeout=15):
        return run(["docker", "exec", cname] + args, timeout=timeout)

    out = {"container": cname}

    # --- versione / edizione (es. "gitlab-ce 19.0.8") ---
    vm = G(["head", "-1", "/opt/gitlab/version-manifest.txt"]).strip()
    if vm:
        parts = vm.split()
        out["edition"] = parts[0] if parts else None
        out["version"] = parts[1] if len(parts) > 1 else None

    # --- servizi runit (gitlab-ctl status): due voci per riga, si scarta 'log' ---
    services = {}
    for line in G(["gitlab-ctl", "status"], timeout=20).splitlines():
        for state, name in re.findall(r"(run|down|fail):\s+([a-z0-9\-]+):", line):
            if name == "log":
                continue
            services[name] = state
    if services:
        out["services"] = services
        out["services_up"] = sum(1 for v in services.values() if v == "run")
        out["services_total"] = len(services)
        out["healthy"] = all(v == "run" for v in services.values())

    # --- metriche + liste dal DB in UNA sola query psql -> JSON ---
    sql = (
        "SELECT json_build_object("
        "'projects',(SELECT count(*) FROM projects),"
        "'users',(SELECT count(*) FROM users),"
        "'groups',(SELECT count(*) FROM namespaces WHERE type='Group'),"
        "'db_size',pg_size_pretty(pg_database_size(current_database())),"
        "'projects_list',(SELECT json_agg(x) FROM (SELECT (n.path||'/'||p.path) AS full,"
        " pg_size_pretty(COALESCE(ps.storage_size,0)) AS size, COALESCE(ps.storage_size,0) AS bytes,"
        " p.last_activity_at::date::text AS active,"
        " CASE p.visibility_level WHEN 0 THEN 'private' WHEN 10 THEN 'internal' WHEN 20 THEN 'public' END AS vis"
        " FROM projects p JOIN namespaces n ON n.id=p.namespace_id"
        " LEFT JOIN project_statistics ps ON ps.project_id=p.id"
        " ORDER BY COALESCE(ps.storage_size,0) DESC, p.last_activity_at DESC NULLS LAST LIMIT 100) x),"
        "'users_list',(SELECT json_agg(u) FROM (SELECT username,"
        " CASE WHEN admin THEN 'admin' ELSE 'user' END AS role, state,"
        " otp_required_for_login AS twofa FROM users ORDER BY id LIMIT 60) u)"
        ")"
    )
    raw = G(["gitlab-psql", "-tAc", sql], timeout=25).strip()
    if raw:
        try:
            out["db"] = json.loads(raw)
        except Exception:
            pass

    # --- ultimo backup (nome, dimensione, età in ore) ---
    info = G(["bash", "-lc",
              "f=$(ls -t /var/opt/gitlab/backups/*_gitlab_backup.tar 2>/dev/null | head -1); "
              "if [ -n \"$f\" ]; then printf '%s\\t%s\\t%s' \"$(basename \"$f\")\" "
              "\"$(stat -c %s \"$f\")\" \"$(stat -c %Y \"$f\")\"; fi"]).strip()
    if info:
        pp = info.split("\t")
        if len(pp) == 3:
            try:
                out["backup"] = {"file": pp[0], "size": int(pp[1]),
                                 "age_h": round((time.time() - int(pp[2])) / 3600.0, 1)}
            except Exception:
                out["backup"] = {"file": pp[0]}
    else:
        out["backup"] = None

    try:
        with open(CACHE_FILE, "w") as _f:
            json.dump(out, _f)
    except Exception:
        pass
    return out


def mail_probe():
    """Rileva un mailserver Mailu in container e ne raccoglie stato/metriche (READ-ONLY).
    Ritorna None se non c'è. Cache 120s (dati lenti, non a ogni giro sonda)."""
    if not have("docker"):
        return None
    ps = run(["docker", "ps", "--format", "{{.Names}}\t{{.Image}}\t{{.State}}"])
    mailu = []
    for line in ps.splitlines():
        p = line.split("\t")
        if len(p) >= 3 and "mailu/" in p[1].lower():
            mailu.append(p)
    if not mailu:
        return None

    CACHE = "/tmp/gpmon-mail-cache.json"
    try:
        if time.time() - os.stat(CACHE).st_mtime < 120:
            with open(CACHE) as _f:
                cached = json.load(_f)
            if isinstance(cached, dict):
                cached["cached"] = True
                return cached
    except Exception:
        pass

    out = {"stack": "mailu"}
    # versione dal tag immagine (es. ghcr.io/mailu/postfix:2024.06 -> 2024.06)
    for n, img, st in mailu:
        out["version"] = img.rsplit(":", 1)[1] if ":" in img else None
        break
    # componenti: ruolo -> stato (mailu-smtp-1 -> smtp)
    comps = {}
    for n, img, st in mailu:
        role = n.replace("mailu-", "").rsplit("-", 1)[0] or n
        comps[role] = "run" if st == "running" else st
    out["components"] = comps
    out["components_up"] = sum(1 for v in comps.values() if v == "run")
    out["components_total"] = len(comps)
    out["healthy"] = all(v == "run" for v in comps.values())

    def cont(role):
        for n, img, st in mailu:
            if role in n:
                return n
        return None
    smtp, admin = cont("smtp"), cont("admin")
    # coda postfix
    if smtp:
        q = run(["docker", "exec", smtp, "sh", "-c", "postqueue -p 2>/dev/null | tail -1"]).strip()
        if "is empty" in q:
            out["queue"] = 0
        else:
            m = re.search(r"in\s+(\d+)\s+Request", q)
            out["queue"] = int(m.group(1)) if m else None
    # account/domini/alias dal DB Mailu (via python3 nel container admin)
    if admin:
        try:
            code = ('import sqlite3;c=sqlite3.connect("/data/main.db");'
                    'print(c.execute("SELECT count(*) FROM user").fetchone()[0],'
                    'c.execute("SELECT count(*) FROM domain").fetchone()[0],'
                    'c.execute("SELECT count(*) FROM alias").fetchone()[0])')
            r = run(["docker", "exec", admin, "python3", "-c", code], timeout=15).strip().split()
            if len(r) == 3:
                out["accounts"], out["domains"], out["aliases"] = int(r[0]), int(r[1]), int(r[2])
        except Exception:
            pass
        # lista email account (max 100)
        try:
            code = ("import sqlite3;c=sqlite3.connect('/data/main.db');"
                    "print(chr(10).join(x[0] for x in c.execute('SELECT email FROM user ORDER BY email')))")
            emails = run(["docker", "exec", admin, "python3", "-c", code], timeout=15).strip().splitlines()
            out["accounts_list"] = [e for e in emails if e][:100]
        except Exception:
            pass

    def logcount(cont, pat_re, since="24h"):
        try:
            r = subprocess.run(["docker", "logs", "--since", since, cont],
                               capture_output=True, text=True, timeout=25)
            logs = (r.stdout or "") + (r.stderr or "")
            rx = re.compile(pat_re)
            return sum(1 for ln in logs.splitlines() if rx.search(ln))
        except Exception:
            return None

    # flusso mail ultime 24h (log postfix)
    if smtp:
        out["mail24h"] = {
            "sent": logcount(smtp, r"status=sent"),
            "deferred": logcount(smtp, r"status=deferred"),
            "bounced": logcount(smtp, r"status=bounced"),
        }
    # sospetti spam ultime 24h (azioni rspamd nel log antispam)
    antispam = cont("antispam")
    if antispam:
        out["spam24h"] = logcount(antispam, r"action:\s*(reject|add header|rewrite subject|soft reject|greylist)")

    try:
        with open(CACHE, "w") as _f:
            json.dump(out, _f)
    except Exception:
        pass
    return out


def k8s_detect():
    """Rilevamento simbolico di Kubernetes (nessuna gestione per ora, solo icona)."""
    for b in ("k3s", "kubelet", "kubectl", "microk8s"):
        if have(b):
            return {"detected": True, "kind": b}
    if have("docker"):
        imgs = run(["docker", "ps", "--format", "{{.Image}}"])
        if re.search(r"k8s|kube|k3s|rancher", imgs, re.I):
            return {"detected": True, "kind": "container"}
    return None


def _read(path, limit=None):
    try:
        with open(path, errors="replace") as f:
            return f.read() if limit is None else f.read(limit)
    except Exception:
        return None


def _tail(path, nbytes=65536):
    """Ultimi nbytes di un file di log (economico anche su log grandi)."""
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - nbytes))
            return f.read().decode("utf-8", "replace")
    except Exception:
        return None


def _apt_history(days=7):
    """Esecuzioni apt degli ultimi `days` giorni da /var/log/apt/history.log:
    quante, quante automatiche (unattended-upgrade), pacchetti toccati, ultima."""
    txt = _tail("/var/log/apt/history.log", 262144)
    if txt is None:
        return None
    since = time.time() - days * 86400
    runs, auto, pkgs, last_ts, last_auto_ts = 0, 0, 0, None, None
    for block in txt.split("\n\n"):
        m = re.search(r"^Start-Date:\s*(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})", block, re.M)
        if not m:
            continue
        try:
            ts = time.mktime(time.strptime(m.group(1) + " " + m.group(2), "%Y-%m-%d %H:%M:%S"))
        except Exception:
            continue
        is_auto = "unattended-upgrade" in block
        if ts >= since:
            runs += 1
            auto += 1 if is_auto else 0
            for kind in ("Upgrade:", "Install:"):
                for line in block.splitlines():
                    if line.startswith(kind):
                        pkgs += line.count("),") + 1
        last_ts = max(last_ts or 0, ts)
        if is_auto:
            last_auto_ts = max(last_auto_ts or 0, ts)
    return {"runs_7d": runs, "auto_runs_7d": auto, "pkgs_7d": pkgs,
            "last_ts": int(last_ts) if last_ts else None,
            "last_auto_ts": int(last_auto_ts) if last_auto_ts else None}


def _unattended():
    """Stato degli aggiornamenti automatici (Debian/Ubuntu): abilitati, ultima
    esecuzione dello script e suo esito, dal log di unattended-upgrades."""
    conf = (_read("/etc/apt/apt.conf.d/20auto-upgrades") or "") + \
           (_read("/etc/apt/apt.conf.d/50unattended-upgrades", 4096) or "")
    if not conf and not os.path.exists("/usr/bin/unattended-upgrade"):
        return None
    enabled = bool(re.search(r'Unattended-Upgrade\s+"1"', conf))
    log = _tail("/var/log/unattended-upgrades/unattended-upgrades.log", 131072) or ""
    last_ts, result, errors_7d = None, None, 0
    prev_ts, prev_result = None, None   # ultimo run concluso
    since = time.time() - 7 * 86400
    for line in log.splitlines():
        m = re.match(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),\d+ (\w+) (.*)", line)
        if not m:
            continue
        try:
            ts = time.mktime(time.strptime(m.group(1), "%Y-%m-%d %H:%M:%S"))
        except Exception:
            continue
        level, msg = m.group(2), m.group(3)
        if msg.startswith("Starting unattended upgrades script"):
            if result not in (None, "running"):
                prev_ts, prev_result = last_ts, result
            last_ts, result = ts, "running"
        elif level in ("ERROR", "CRITICAL"):
            result = "error"
            if ts >= since:
                errors_7d += 1
        elif result != "error" and ("All upgrades installed" in msg or "No packages found" in msg):
            result = "ok"
        elif result != "error" and "Packages that will be upgraded" in msg:
            result = "upgrading"
    # apt-daily (--download-only) scrive solo l'intestazione: se non c'e' un
    # unattended-upgrade attivo, vale l'ultimo run concluso
    if result == "running" and not _uu_active():
        last_ts, result = (prev_ts, prev_result) if prev_result else (last_ts, None)
    return {"enabled": enabled, "last_run_ts": int(last_ts) if last_ts else None,
            "last_result": result, "errors_7d": errors_7d}


def _uu_active():
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open("/proc/%s/cmdline" % pid, "rb") as f:
                cmd = f.read().replace(b"\0", b" ").decode("utf-8", "replace")
        except Exception:
            continue
        if "unattended-upgrade" in cmd and "unattended-upgrade-shutdown" not in cmd:
            return True
    return False


def system_health():
    """Stabilita' e automatismi (sola lettura): uptime/boot, carico, riavvio
    richiesto, unit systemd fallite, errori logind e OOM nell'ultima ora, esito
    degli aggiornamenti automatici e attivita' apt recente."""
    res = {"uptime_s": None, "boot_ts": None, "load": None, "reboot_required": None,
           "reboot_pkgs": [], "failed_units": None, "logind_errors_1h": None,
           "oom_kills_1h": None, "unattended": None, "apt": None}
    up = _read("/proc/uptime")
    if up:
        try:
            res["uptime_s"] = int(float(up.split()[0]))
            res["boot_ts"] = int(time.time()) - res["uptime_s"]
        except Exception:
            pass
    la = _read("/proc/loadavg")
    if la:
        try:
            res["load"] = [float(x) for x in la.split()[:3]]
        except Exception:
            pass
    if os.path.isdir("/var/run") or os.path.isdir("/run"):
        res["reboot_required"] = os.path.exists("/var/run/reboot-required")
        pk = _read("/var/run/reboot-required.pkgs") or ""
        res["reboot_pkgs"] = sorted({x.strip() for x in pk.splitlines() if x.strip()})[:20]
    if have("systemctl"):
        out = run(["systemctl", "--failed", "--no-legend", "--plain"], timeout=10)
        res["failed_units"] = [l.split()[0] for l in out.splitlines() if l.strip()][:20]
    if have("journalctl"):
        j = run(["journalctl", "-u", "ssh.service", "-u", "sshd.service", "-u", "systemd-logind.service",
                 "--since", "-1h", "-q", "--no-pager", "-g", "Failed to create session|Timer expired"],
                timeout=15)
        res["logind_errors_1h"] = len([l for l in j.splitlines() if l.strip()])
        k = run(["journalctl", "-k", "--since", "-1h", "-q", "--no-pager", "-g",
                 "Out of memory|oom-kill"], timeout=10)
        res["oom_kills_1h"] = len([l for l in k.splitlines() if "Killed process" in l or "oom-kill" in l])
    res["unattended"] = _unattended()
    res["apt"] = _apt_history()
    return res


def main():
    doc = {
        "v": PROBE_VERSION,
        "host": hostname(),
        "ts": int(time.time()),
        "cpus": ncpu(),
        "ram": ram(),
        "disk": disk(),
        "net": net(),
        "ipaddrs": ipaddrs(),
        "conns": conns(),
        "flows": flows(),
        "docker": docker_containers(),
        "docker_images": docker_images_count(),
        "security": security(),
        "packages": packages(),
        "gitlab": gitlab_probe(),
        "mail": mail_probe(),
        "k8s": k8s_detect(),
        "system": system_health(),
    }
    print(json.dumps(doc, separators=(",", ":")))


if __name__ == "__main__":
    main()
