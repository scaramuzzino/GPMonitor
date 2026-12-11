#!/usr/bin/env python3
"""
Remediation notturna con gate di sicurezza — funzioni pure, testabili senza DB/SSH.

- Catalogo CHIUSO di playbook: l'AI non scrive comandi, puo' solo indicare un id.
  Ogni playbook e' implementato lato host (gpmon-action.py --remediate-only) con
  pre-check, esecuzione e post-check; qui si decide SOLO se e quando proporlo.
- Gate per playbook (configurabile): auto = di notte senza approvazione; approval = solo dopo
  approvazione; off = disattivato. Default: rischio basso auto, medio/alto con approvazione.
  Un fallimento riporta un playbook auto ad approvazione su quell'host.
- Registro manutenzioni: eventi pianificati o gia' risolti esclusi dai KPI e dalle
  azioni (anti falsi positivi).
- Apprendimento: ogni esito aggiorna le statistiche del playbook per host; i trigger
  senza effetto ripetuti vengono sospesi, i fallimenti richiedono approvazione.
Solo stdlib.
"""
import re

RISKS = ("low", "medium", "high")
RISK_LABEL = {"low": "basso", "medium": "medio", "high": "alto"}

CATALOG = [
    {"id": "diagnose", "risk": "low", "title": "Diagnosi anomalia (sola lettura)",
     "descr": "Raccoglie boot, spegnimenti, journal del boot precedente, errori kernel, OOM, logind, rete, "
              "unit fallite e container fermi attorno all'evento e ne deduce la causa. Non modifica nulla.",
     "trigger": "evento non annotato nei KPI o anomalia segnalata dall'AI senza playbook", "suppress": False},
    {"id": "security-patches", "risk": "low", "title": "Patch di sicurezza",
     "descr": "apt-get update + unattended-upgrade (solo origini di sicurezza configurate). Nessun riavvio.",
     "trigger": "ogni notte (chiude il ritardo fra lista pacchetti e aggiornamenti automatici)", "suppress": False},
    {"id": "ci-cleanup", "risk": "low", "title": "Pulizia container CI fermi",
     "descr": "Rimuove i container GitLab Runner terminati da oltre 1 h (label com.gitlab.gitlab-runner.managed).",
     "trigger": "container degradati > 0"},
    {"id": "builder-prune", "risk": "low", "title": "Pulizia cache di build Docker",
     "descr": "docker builder prune (cache piu' vecchia di 7 gg) se il disco di Docker e' oltre l'80%. Non tocca container, immagini e volumi.",
     "trigger": "disco >= 80%"},
    {"id": "journal-vacuum", "risk": "low", "title": "Compattazione journal",
     "descr": "journalctl --vacuum-size=1G se il journal supera 2 GB.",
     "trigger": "disco >= 85%"},
    {"id": "reset-failed", "risk": "low", "title": "Azzera unit fallita nota",
     "descr": "systemctl reset-failed di una unit gia' annotata nel registro manutenzioni.",
     "trigger": "unit fallita presente nel registro"},
    {"id": "restart-unit", "risk": "medium", "title": "Riavvio servizio systemd",
     "descr": "systemctl restart di un servizio (mai ssh, tailscaled, docker, containerd, rete, firewall).",
     "trigger": "errori logind nelle ultime 24 h"},
    {"id": "apt-upgrade", "risk": "medium", "title": "Aggiornamenti non di sicurezza",
     "descr": "Aggiorna i pacchetti rimasti, esclusi Docker/containerd, kernel e Tailscale. Nessun riavvio.",
     "trigger": "pacchetti aggiornabili dopo le patch di sicurezza"},
    {"id": "reboot", "risk": "high", "title": "Riavvio del server",
     "descr": "systemctl reboot programmato (15 s). Un server alla volta: si passa al successivo solo quando "
              "e' tornato su con i container; il server del monitor per ultimo.", "trigger": "riavvio richiesto"},
]
BY_ID = {p["id"]: p for p in CATALOG}
UNIT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._:-]{0,95}$")

GATE_MODES = ("auto", "approval", "off")
GATE_LABEL = {"auto": "automatico di notte", "approval": "con approvazione", "off": "disattivato"}


def default_gate(pb):
    return "auto" if BY_ID[pb]["risk"] == "low" else "approval"


def gate(pb, gates=None, learn_entry=None):
    g = (gates or {}).get(pb)
    if g not in GATE_MODES:
        g = default_gate(pb)
    if g == "auto" and (learn_entry or {}).get("escalated"):
        g = "approval"
    return g


def exec_order(items, self_host=None):
    """Riavvii dopo tutti gli altri playbook, il server del monitor per ultimo (ordine stabile)."""
    def k(x):
        rb = x["playbook"] == "reboot"
        return (rb, rb and x["host"] == self_host)
    return sorted(items, key=k)


PATCH_PBS = ("security-patches", "apt-upgrade")


def post_patch_reboots(done, planned_reboot_hosts=()):
    """Server lasciati con 'riavvio richiesto' dalle patch appena installate nella stessa sequenza:
    candidati al riavvio subito dopo, cosi' non resta un riavvio pendente di giorno.
    done: [{"host","playbook","status","after"}]."""
    skip, out = set(planned_reboot_hosts), []
    for d in done:
        h = d.get("host")
        if d.get("playbook") in PATCH_PBS and d.get("status") in ("eseguita", "nessun_effetto") \
                and (d.get("after") or {}).get("reboot_required") and h not in skip:
            skip.add(h)
            out.append(_cand(h, "reboot", "riavvio richiesto dalle patch appena installate"))
    return out


def resume_continue(seq, resumed_statuses, n_approved):
    """Dopo un riavvio del monitor a metà sequenza: riprendere gli approvati rimasti?
    Solo se una sequenza reale era in corso, nessuna operazione ripresa è fallita
    (stop al primo errore) e restano operazioni approvate."""
    if not seq or seq.get("dry"):
        return False
    if any(st != "eseguita" and st != "nessun_effetto" for st in resumed_statuses):
        return False
    return n_approved > 0


NOOP_SUSPEND = 3          # notti consecutive senza effetto -> trigger sospeso
SUSPEND_DAYS = 7

# ---------------------------------------------------------------- registro manutenzioni
SCOPES = ("tutto", "riavvii", "downtime", "container", "unit", "aggiornamenti")
KINDS = ("manutenzione", "risolto")
_SCOPE_RE = {
    "riavvii": r"riavvi|reboot",
    "downtime": r"downtime|disponibilit|interruzion|non raggiungibil",
    "container": r"container|degrad",
    "aggiornamenti": r"aggiorn|pacchett|upgrad|patch",
}


def covers(m, day):
    return (m.get("day_from") or "") <= day <= (m.get("day_to") or m.get("day_from") or "")


def maint_by_host(rows, hosts):
    """{host: [annotazioni]} ; host '*' vale per tutti."""
    out = {h: [] for h in hosts}
    for m in rows or []:
        for h in (hosts if m.get("host") in ("*", "", None) else [m["host"]]):
            if h in out:
                out[h].append(m)
    return out


def apply_maintenance(days, ann, interval=15):
    """Applica le annotazioni ai riepiloghi giornalieri di UN host (in place).
    manutenzione e risolto: riavvii/downtime/container coperti non abbassano KPI e punteggi;
    restano visibili come *_planned / *_excluded (i KPI espongono anche il valore grezzo).
    max_s (opzionale, es. riavvio approvato): esclude al massimo quella durata di fermo nel
    giorno, cosi' un fermo diverso nello stesso giorno resta conteggiato."""
    for d in days:
        day = d.get("day")
        for m in ann:
            if m.get("kind") not in KINDS or not day or not covers(m, day):
                continue
            sc = m.get("scope")
            if sc in ("tutto", "riavvii") and d.get("reboots"):
                d["reboots_planned"] = (d.get("reboots_planned") or 0) + d["reboots"]
                d["reboots"] = 0
            if sc in ("tutto", "downtime") and d.get("polls_fail"):
                cap = int(m["max_s"]) // max(1, int(interval)) + 1 if m.get("max_s") else None
                excl = d["polls_fail"] if cap is None else min(d["polls_fail"], cap)
                d["polls_fail_planned"] = (d.get("polls_fail_planned") or 0) + excl
                d["polls_fail"] -= excl
                d["outages_excluded"] = (d.get("outages_excluded") or 0) + (
                    (d.get("outages") or 0) if not d["polls_fail"] else min(1, d.get("outages") or 0))
                if d["polls_fail"]:
                    d["downtime_residual"] = True
                d["outages"] = 0 if not d["polls_fail"] else max(0, (d.get("outages") or 0) - 1)
                d["downtime_s"] = d["polls_fail"] * interval
                tot = (d.get("polls_ok") or 0) + d["polls_fail"]
                d["availability_pct"] = round((d.get("polls_ok") or 0) / tot * 100.0, 3) if tot else d.get("availability_pct")
            if sc in ("tutto", "container") and d.get("cont_degraded_pct"):
                d["cont_degraded_planned"] = d["cont_degraded_pct"]
                d["cont_degraded_pct"] = 0.0
    return days


def residual_scopes(days, ann):
    """Ambiti con eventi NON coperti da annotazioni (es. un nuovo downtime dopo uno gia' risolto):
    per questi il validatore non scarta le azioni anche se esiste un'annotazione."""
    res = set()
    for d in days:
        day = d.get("day")

        def cov(scope):
            return any(covers(m, day) and m.get("scope") in ("tutto", scope) for m in ann)
        if (d.get("reboots") or 0) > 0 and not cov("riavvii"):
            res.add("riavvii")
        if (d.get("polls_fail") or 0) > 0 and (d.get("downtime_residual") or not cov("downtime")):
            res.add("downtime")
        if (d.get("cont_degraded_pct") or 0) > 0 and not cov("container"):
            res.add("container")
    return res


def residual_days(days, ann):
    """{ambito: ultimo giorno} degli eventi non coperti (per indirizzare la diagnosi)."""
    out = {}
    for d in days:
        for sc in residual_scopes([d], ann):
            out[sc] = d.get("day")
    return out


def annotations_for_agents(ann, since_day):
    return [{"tipo": m.get("kind"), "ambito": m.get("scope") + ((":" + m["unit"]) if m.get("unit") else ""),
             "dal": m.get("day_from"), "al": m.get("day_to") or m.get("day_from"), "nota": m.get("note") or ""}
            for m in ann if (m.get("day_to") or m.get("day_from") or "") >= since_day]


def _host_in_maintenance(ann, today):
    return any(m.get("kind") == "manutenzione" and m.get("scope") == "tutto" and covers(m, today) for m in ann)


# ---------------------------------------------------------------- apprendimento
def new_learn():
    return {"runs": 0, "ok": 0, "noop": 0, "fail": 0, "consec_noop": 0, "consec_fail": 0,
            "avg_ms": None, "last_ts": None, "last_status": None,
            "suppressed_until": None, "escalated": False, "notes": []}


def _note(e, ts, text):
    e["notes"] = ([{"ts": ts, "text": text}] + (e.get("notes") or []))[:12]


def learn_update(e, status, duration_ms, now, suppress=True):
    """Aggiorna le statistiche di (playbook, host) con l'esito di un'esecuzione reale."""
    e = dict(new_learn(), **(e or {}))
    e["runs"] += 1
    e["last_ts"], e["last_status"] = now, status
    if duration_ms is not None:
        e["avg_ms"] = int(duration_ms if e["avg_ms"] is None else e["avg_ms"] * 0.7 + duration_ms * 0.3)
    if status == "eseguita":
        e["ok"] += 1
        e["consec_noop"] = e["consec_fail"] = 0
        if e.get("escalated"):
            e["escalated"] = False
            _note(e, now, "eseguito con successo dopo approvazione: torna automatico")
    elif status == "nessun_effetto":
        e["noop"] += 1
        e["consec_noop"] += 1
        e["consec_fail"] = 0
        if suppress and e["consec_noop"] >= NOOP_SUSPEND:
            e["consec_noop"] = 0
            e["suppressed_until"] = now + SUSPEND_DAYS * 86400
            _note(e, now, "%d notti senza effetto: trigger considerato falso positivo, sospeso %d gg"
                  % (NOOP_SUSPEND, SUSPEND_DAYS))
    elif status == "fallita":
        e["fail"] += 1
        e["consec_fail"] += 1
        e["consec_noop"] = 0
        if not e.get("escalated"):
            e["escalated"] = True
            _note(e, now, "fallito: su questo host d'ora in poi richiede approvazione")
    return e


# ---------------------------------------------------------------- pianificatore
def _cand(host, pb, reason, arg=None):
    return {"host": host, "playbook": pb, "arg": arg, "risk": BY_ID[pb]["risk"], "reason": reason, "source": "regole"}


def plan(kpis, ann_by_host, learn, now, today):
    """Candidati deterministici dai KPI. learn: {(playbook, host): entry}."""
    out = []
    for h in kpis.get("hosts", []):
        n = h["host"]
        ann = ann_by_host.get(n) or []
        if h.get("online") is False or _host_in_maintenance(ann, today):
            continue
        s, u, c = h.get("stability") or {}, h.get("updates") or {}, h.get("capacity") or {}
        cs = []
        cs.append(_cand(n, "security-patches", "controllo notturno" + (
            " · %d pacchetti aggiornabili" % u["upgradable"] if u.get("upgradable") else "")))
        if u.get("upgradable"):
            cs.append(_cand(n, "apt-upgrade", "%d pacchetti aggiornabili" % u["upgradable"]))
        if s.get("containers_degraded_pct"):
            cs.append(_cand(n, "ci-cleanup", "container degradati %s%% del tempo" % s["containers_degraded_pct"]))
        dm = c.get("disk_max_pct")
        if dm is not None and dm >= 80:
            cs.append(_cand(n, "builder-prune", "disco %s al %.0f%%" % (c.get("disk_max_mount") or "", dm)))
        if dm is not None and dm >= 85:
            cs.append(_cand(n, "journal-vacuum", "disco %s al %.0f%%" % (c.get("disk_max_mount") or "", dm)))
        known_units = {m.get("unit") for m in ann if m.get("scope") == "unit" and m.get("unit")}
        for unit in s.get("failed_units") or []:
            if unit in known_units and UNIT_RE.match(unit):
                cs.append(_cand(n, "reset-failed", "unit %s fallita, annotata come nota" % unit, unit))
        if s.get("logind_errors_24h"):
            cs.append(_cand(n, "restart-unit", "%d errori logind nelle ultime 24 h" % s["logind_errors_24h"],
                            "systemd-logind"))
        if u.get("reboot_required"):
            pk = ", ".join((u.get("reboot_pkgs") or [])[:4])
            cs.append(_cand(n, "reboot", "riavvio richiesto da %d gg%s" % (u.get("reboot_pending_days") or 0,
                                                                            (" (" + pk + ")") if pk else "")))
        rdays = h.get("residual_days") or {}
        for sc in h.get("residual") or []:
            if sc in DIAG_SCOPES:
                day = rdays.get(sc)
                cs.append(_cand(n, "diagnose", "evento non annotato: %s%s" % (sc, (" del " + day) if day else ""),
                                sc + ("@" + day if day and DAY_RE.match(day) else "")))
        for x in cs:
            e = learn.get((x["playbook"], n)) or {}
            if e.get("suppressed_until") and e["suppressed_until"] > now:
                continue
            if e.get("escalated") and x["risk"] == "low":
                x["risk"] = "medium"
                x["reason"] += " · ultimo tentativo fallito: serve approvazione"
            out.append(x)
    order = {p["id"]: i for i, p in enumerate(CATALOG)}
    hosts = [h["host"] for h in kpis.get("hosts", [])]
    out.sort(key=lambda x: (hosts.index(x["host"]) if x["host"] in hosts else 99, order[x["playbook"]]))
    return out


# ---------------------------------------------------------------- diagnosi
DIAG_SCOPES = ("downtime", "riavvii", "container", "unit", "aggiornamenti", "logind", "oom", "generale")
DAY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
DIAG_REPEAT_S = 7 * 86400   # stessa diagnosi (host, ambito) al massimo una volta a settimana
_DIAG_RX = [("logind", r"logind|sessio"), ("oom", r"\boom\b|out of memory|memoria esaurita"),
            ("riavvii", _SCOPE_RE["riavvii"]), ("downtime", _SCOPE_RE["downtime"] + r"|uptime|instabil|affidabil"),
            ("container", _SCOPE_RE["container"]), ("unit", r"\bunit\b|servizi[oi] fallit|failed"),
            ("aggiornamenti", _SCOPE_RE["aggiornamenti"])]


def diag_scope(text):
    for sc, rx in _DIAG_RX:
        if re.search(rx, text or "", re.I):
            return sc
    return "generale"


def diagnose_from_ai(actions, hosts):
    """Azioni AI (gia' validate) su un host reale e senza playbook del catalogo -> diagnosi notturna
    in sola lettura. L'AI non sceglie comandi: si ricava solo l'ambito da indagare."""
    out, seen = [], set()
    for a in actions or []:
        h = a.get("host")
        if h not in hosts or a.get("playbook"):
            continue
        sc = diag_scope(a.get("azione"))
        if (h, sc) in seen:
            continue
        seen.add((h, sc))
        x = _cand(h, "diagnose", "segnalato dall'AI: " + (a.get("azione") or "")[:160], sc)
        x["source"] = "ai"
        out.append(x)
    return out


def diag_followup(res):
    """Dal referto della diagnosi: playbook del catalogo suggerito (o None)."""
    a = (res or {}).get("after") or {}
    pb, arg = a.get("suggerito"), a.get("suggerito_arg")
    if pb not in BY_ID or pb == "diagnose" or (arg is not None and not UNIT_RE.match(str(arg))):
        return None
    return pb, arg


# ---------------------------------------------------------------- validatore azioni AI
_CMD_WORDS = r"(?:docker|systemctl|journalctl|apt-get|apt|df|du|grep|find|kill|pkill|rm|reboot|shutdown|service|ufw|iptables)"
_SAFE_CMDS = [re.compile(p + r"\s*$") for p in (
    r"systemctl (status [\w@.:-]+|--failed|list-timers( [\w@.*:-]+)?)",
    r"journalctl -u [\w@.:-]+( --since ['\"]?[\w :.-]+['\"]?)?( -n \d+)?( --no-pager)?",
    r"apt list --upgradable",
    r"df -h( [\w/.-]+)?",
    r"docker ps( -a)?",
    r"docker logs( --tail \d+)? [\w.-]+",
)]
_SEG_RE = re.compile(r"`([^`]+)`|'([^']+)'|\"([^\"]+)\"|(?:con|esegui(?:re)?|lanciare|usare)\s*:\s*(.+)$", re.I)
_CMD_START = re.compile(r"^\s*(?:sudo\s+)?" + _CMD_WORDS + r"\b")


def _commands(text):
    segs = []
    for m in _SEG_RE.finditer(text or ""):
        s = next(g for g in m.groups() if g)
        for part in re.split(r"\s+(?:e|o|and|poi)\s+|;|&&|\|\|", s):
            if _CMD_START.match(part):
                segs.append(part.strip().rstrip(".,"))
    if not segs and re.search(r"\b" + _CMD_WORDS + r"\s+-{1,2}\w", text or ""):
        segs.append(text)
    return segs


# letture che il monitor fa già a ogni giro: proporle come "azione" non aggiunge informazione
_KNOWN_DATA_CMDS = [re.compile(p + r"\s*$") for p in (
    r"(?:sudo\s+)?apt list --upgradable", r"(?:sudo\s+)?systemctl --failed", r"(?:sudo\s+)?df -h( [\w/.-]+)?")]
_KNOWN_DATA_RE = re.compile(r"\b(apt list --upgradable|systemctl --failed|df -h)\b")


KNOWN_DATA_REASON = "dato già raccolto dal monitor"


def _cmds_in(txt):
    return _commands(txt) or [m.group(1) for m in _KNOWN_DATA_RE.finditer(txt or "")]


def _only_known_data(a, cmds=None):
    cmds = _cmds_in(a.get("azione")) if cmds is None else cmds
    return not a.get("playbook") and bool(cmds) and all(any(p.match(c) for p in _KNOWN_DATA_CMDS) for c in cmds)


def drop_known_data(actions):
    """Per i report già salvati: toglie le azioni che chiedono solo dati già raccolti."""
    kept, dropped = [], []
    for a in actions or []:
        (dropped.append(dict(a, motivo=KNOWN_DATA_REASON)) if _only_known_data(a) else kept.append(a))
    return kept, dropped


def validate_actions(actions, hosts, ann_by_host, playbooks=None, residual=None):
    """Filtra le azioni proposte dagli agenti. Ritorna (tenute, scartate[{...,'motivo'}]).
    playbooks: set di (host, playbook) effettivamente pianificati dal codice.
    residual: {host: set(ambiti)} con eventi non coperti da annotazioni."""
    residual = residual or {}
    kept, dropped, seen = [], [], set()
    hosts = set(hosts)
    for a in actions or []:
        h = a.get("host") or "*"
        txt = a.get("azione") or ""
        why = None
        if h != "*" and h not in hosts:
            why = "server inesistente"
        cmds = _cmds_in(txt)
        if not why:
            bad = [c for c in cmds if not any(p.match(c) for p in _SAFE_CMDS)]
            if bad:
                why = "comando non verificato: " + bad[0][:80]
        if not why and _only_known_data(a, cmds):
            why = KNOWN_DATA_REASON
        if not why and h != "*":
            for m in ann_by_host.get(h) or []:
                sc = m.get("scope")
                if sc in residual.get(h, ()):
                    continue
                rx = m.get("unit") and re.escape(m["unit"]) if sc == "unit" else _SCOPE_RE.get(sc)
                if sc == "tutto" or (rx and re.search(rx, txt, re.I)):
                    why = "evento già annotato (%s %s→%s): %s" % (m.get("kind"), m.get("day_from"),
                                                                 m.get("day_to") or m.get("day_from"), m.get("note") or "")
                    break
        pb = a.get("playbook")
        if pb and (pb not in BY_ID or (playbooks is not None and (h, pb) not in playbooks)):
            a = dict(a, playbook=None)
        key = (h, re.sub(r"\W+", " ", txt.lower()).strip())
        if not why and key in seen:
            why = "duplicato"
        if why:
            dropped.append(dict(a, motivo=why.strip()))
        else:
            seen.add(key)
            kept.append(a)
    return kept, dropped
