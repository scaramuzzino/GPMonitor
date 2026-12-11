#!/usr/bin/env python3
"""
Agenti AI di analisi della flotta — client LLM OpenAI-compatibile (solo stdlib).
Quattro agenti specialisti (stabilita', aggiornamenti/automatismi, sicurezza,
capacita'/resa) commentano i KPI calcolati dal codice; un coordinatore scrive la
sintesi e le azioni prioritarie. Se l'LLM non e' configurato o non risponde,
ogni agente produce comunque una valutazione a regole (deterministica).
L'endpoint e' opzionale e configurabile (qualsiasi server /v1/chat/completions).
"""
import json
import re
import ssl
import time
import urllib.request

AGENTS = [
    {"id": "stability", "name": "Stabilità", "icon": "🩺",
     "focus": "disponibilità, interruzioni, MTBF, riavvii, unit systemd fallite, errori logind, OOM, container degradati"},
    {"id": "updates", "name": "Aggiornamenti & automatismi", "icon": "⚙",
     "focus": "pacchetti da aggiornare, riavvii richiesti e da quanti giorni, aggiornamenti automatici (attivi, ultima esecuzione, esito, errori), attività apt"},
    {"id": "security", "name": "Sicurezza", "icon": "🛡",
     "focus": "SAI (Security Activity Index), eventi di sicurezza alti, CVE con exploit/critiche, tentativi SSH, ban fail2ban"},
    {"id": "capacity", "name": "Capacità & resa", "icon": "📈",
     "focus": "disco (picco e giorni stimati al 90%), RAM media/p95, carico per core, resa (sottoutilizzato/bilanciato/sotto pressione)"},
]
AGENT_IDS = [a["id"] for a in AGENTS]
_SECTION = {"stability": "stability", "updates": "updates", "security": "security", "capacity": "capacity"}
_STATES = ("ok", "attenzione", "critico")
_PRIOS = ("alta", "media", "bassa")

BASE_RULES = (
    "Sei un agente SRE che analizza ogni giorno una flotta di server Linux. "
    "Usa SOLO i dati JSON forniti: non inventare numeri, host, eventi, nomi di unit o container. Cita i server per nome. "
    "Non scrivere comandi shell: al massimo comandi di sola lettura standard (systemctl status <unit>, journalctl -u <unit>) "
    "con nomi presi dai dati. Non proporre di verificare o elencare dati gia' presenti nel JSON (pacchetti aggiornabili, "
    "unit fallite, uso disco): li raccoglie gia' il monitor. Gli aggiornamenti non di sicurezza con automazione ok "
    "non sono un'azione. Se non c'e' un intervento concreto da fare, rispondi con \"azioni\":[]. "
    "Priorita' 'alta' solo per problemi in corso con impatto (server offline, disco quasi pieno, attacco, servizio fermo). Se un intervento e' coperto da un playbook del 'catalogo_playbook', "
    "indica il suo id nel campo playbook: lo esegue il sistema con i propri controlli di sicurezza. "
    "Le 'annotazioni' di un server sono eventi noti (manutenzione pianificata o problema gia' risolto): "
    "non proporre azioni su di essi e non trattarli come problemi aperti. "
    "La disponibilita' e' gia' depurata dai fermi annotati (availability_*_raw e' il valore grezzo): "
    "non segnalare come problema la sola differenza fra i due. Il campo 'diagnosi' contiene i referti "
    "delle diagnosi notturne (causa, gravita, da_investigare): usali, non ripetere la stessa richiesta di indagine. "
    "Se un'anomalia non ha un playbook, lascia vuoto il campo playbook: il sistema accoda una diagnosi in sola lettura. "
    "Scrivi in italiano, frasi brevi e concrete. Un valore null significa 'dato non disponibile'. "
    "Non proporre azioni distruttive; le azioni devono essere verificabili e specifiche. "
    "Rispondi SOLO con un oggetto JSON valido, senza testo prima o dopo."
)
AGENT_SCHEMA = ('{"stato":"ok|attenzione|critico","sintesi":"max 2 frasi",'
                '"evidenze":["fatto con numero e server", "..."],'
                '"azioni":[{"priorita":"alta|media|bassa","host":"nome o *","azione":"...","playbook":"id del catalogo o null"}]}')
COORD_SCHEMA = ('{"titolo":"max 10 parole","stato":"ok|attenzione|critico","sintesi":"3-4 frasi sullo stato della flotta, '
                'su stabilità e resa e sugli automatismi","trend":"migliora|stabile|peggiora|n/d",'
                '"azioni":[{"priorita":"alta|media|bassa","host":"nome o *","azione":"...","agente":"id agente","playbook":"id o null"}]}')


# ---------------------------------------------------------------- input per agente
def agent_input(agent_id, kpis, ctx=None):
    sec = _SECTION[agent_id]
    ctx = ctx or {}
    ann = ctx.get("ann_agents") or {}
    hosts = []
    for h in kpis.get("hosts", []):
        x = {"host": h["host"], "online": h.get("online"), "giorni_osservati": h.get("days_observed"),
             "punteggio": h["scores"].get({"updates": "patch"}.get(sec, sec)), sec: h.get(sec)}
        if ann.get(h["host"]):
            x["annotazioni"] = ann[h["host"]]
        hosts.append(x)
    fleet = kpis.get("fleet", {})
    keep = {
        "stability": ("availability_30d", "availability_7d", "outages_30d", "reboots_30d"),
        "updates": ("upgradable", "reboot_pending", "automation_ok", "automation_known"),
        "security": ("cve_exploit", "events_high_7d", "sai_avg_7d"),
        "capacity": ("disk_worst", "disk_max_pct", "mem_avg_7d", "load_per_core_avg_7d", "efficiency"),
    }[agent_id]
    f = {k: fleet.get(k) for k in keep}
    f["trend_ultimi_giorni"] = (fleet.get("trend") or [])[-7:]
    out = {"flotta": f, "server": hosts}
    if ctx.get("catalog"):
        out["catalogo_playbook"] = ctx["catalog"]
    return out


# ---------------------------------------------------------------- regole (fallback)
def _act(prio, host, text, playbook=None):
    return {"priorita": prio, "host": host, "azione": text, "playbook": playbook}


def rule_agent(agent_id, kpis):
    """Valutazione deterministica: usata senza LLM o se l'LLM fallisce."""
    ev, acts = [], []
    worst = "ok"

    def bump(s):
        nonlocal worst
        if _STATES.index(s) > _STATES.index(worst):
            worst = s
    for h in kpis.get("hosts", []):
        n = h["host"]
        if agent_id == "stability":
            s = h["stability"]
            a = s.get("availability_30d")
            if h.get("online") is False:
                bump("critico"); ev.append("%s non risponde alla sonda" % n)
                acts.append(_act("alta", n, "verificare raggiungibilità SSH/Tailscale e stato del server"))
            if a is not None and a < 99.0:
                bump("attenzione"); ev.append("%s disponibilità 30 gg %.2f%% (%d interruzioni)" % (n, a, s.get("outages_30d") or 0))
            if s.get("failed_units"):
                bump("attenzione"); ev.append("%s unit fallite: %s" % (n, ", ".join(s["failed_units"][:5])))
                acts.append(_act("media", n, "controllare le unit fallite (systemctl --failed)"))
            if s.get("logind_errors_24h"):
                bump("attenzione"); ev.append("%s errori logind nelle ultime 24 h" % n)
                acts.append(_act("alta", n, "riavviare systemd-logind e verificare i login SSH", "restart-unit"))
            if s.get("oom_kills_7d"):
                bump("attenzione"); ev.append("%s %d processi uccisi per memoria in 7 gg" % (n, s["oom_kills_7d"]))
        elif agent_id == "updates":
            u = h["updates"]
            if u.get("upgradable"):
                if u["upgradable"] >= 10:
                    bump("attenzione")
                ev.append("%s %d pacchetti da aggiornare" % (n, u["upgradable"]))
            if u.get("reboot_required"):
                bump("attenzione" if (u.get("reboot_pending_days") or 0) < 7 else "critico")
                ev.append("%s riavvio richiesto da %d gg" % (n, u.get("reboot_pending_days") or 0))
                acts.append(_act("media", n, "pianificare un riavvio in finestra di manutenzione", "reboot"))
            for i in u.get("automation_issues") or []:
                bump("attenzione"); ev.append("%s: %s" % (n, i))
            if u.get("automation") == "attenzione":
                acts.append(_act("media", n, "verificare unattended-upgrades (log e timer apt-daily-upgrade)"))
        elif agent_id == "security":
            s = h["security"]
            if s.get("cve_exploit"):
                bump("attenzione"); ev.append("%s %d CVE con exploit pubblico" % (n, s["cve_exploit"]))
                acts.append(_act("media", n, "applicare gli aggiornamenti dei servizi esposti con CVE"))
            if (s.get("sai_max_7d") or 0) >= 75:
                bump("critico"); ev.append("%s SAI massimo 7 gg %s (attacco)" % (n, s["sai_max_7d"]))
            elif (s.get("sai_max_7d") or 0) >= 40:
                bump("attenzione"); ev.append("%s SAI massimo 7 gg %s" % (n, s["sai_max_7d"]))
            if s.get("events_high_7d"):
                ev.append("%s %d eventi di sicurezza alti in 7 gg" % (n, s["events_high_7d"]))
        elif agent_id == "capacity":
            c = h["capacity"]
            if c.get("disk_max_pct") is not None and c["disk_max_pct"] >= 85:
                bump("critico" if c["disk_max_pct"] >= 92 else "attenzione")
                ev.append("%s disco %s al %.0f%%" % (n, c.get("disk_max_mount") or "", c["disk_max_pct"]))
                acts.append(_act("alta", n, "liberare spazio o ampliare il disco %s" % (c.get("disk_max_mount") or "")))
            if c.get("disk_days_to_90") is not None and c["disk_days_to_90"] < 30:
                bump("attenzione"); ev.append("%s disco al 90%% fra ~%d gg" % (n, c["disk_days_to_90"]))
            if c.get("efficiency") == "sotto pressione":
                bump("attenzione"); ev.append("%s sotto pressione (RAM p95 %s%%, carico/core p95 %s)" % (n, c.get("mem_p95_7d"), c.get("load_per_core_p95_7d")))
            elif c.get("efficiency") == "sottoutilizzato":
                ev.append("%s sottoutilizzato (RAM media %s%%, carico/core %s)" % (n, c.get("mem_avg_7d"), c.get("load_per_core_avg_7d")))
    label = {"ok": "Nessuna criticità rilevata", "attenzione": "Alcuni punti da verificare", "critico": "Criticità da gestire subito"}[worst]
    return {"stato": worst, "sintesi": label + ".", "evidenze": ev[:12], "azioni": acts[:8], "fonte": "regole"}


def rule_coordinator(kpis, agents):
    f = kpis.get("fleet", {})
    states = [a.get("stato", "ok") for a in agents.values()]
    worst = max(states, key=lambda s: _STATES.index(s)) if states else "ok"
    acts = []
    for aid, a in agents.items():
        for x in a.get("azioni") or []:
            acts.append(dict(x, agente=aid))
    acts.sort(key=lambda x: _PRIOS.index(x.get("priorita", "bassa")) if x.get("priorita") in _PRIOS else 2)
    s = "Indice di salute %s/100 su %s server (%s online). Disponibilità 30 gg %s%%, %s pacchetti da aggiornare, %s riavvii pendenti." % (
        f.get("health"), f.get("hosts"), f.get("online"), f.get("availability_30d"), f.get("upgradable"), f.get("reboot_pending"))
    return {"titolo": {"ok": "Flotta stabile", "attenzione": "Flotta stabile, con punti da verificare",
                       "critico": "Flotta con criticità aperte"}[worst],
            "stato": worst, "sintesi": s, "trend": "n/d", "azioni": acts[:6], "fonte": "regole"}


# ---------------------------------------------------------------- LLM
def parse_json_reply(text):
    """Estrae il primo oggetto JSON dalla risposta (tollera ```json ... ```)."""
    if not text:
        raise ValueError("risposta vuota")
    t = re.sub(r"^```(?:json)?|```$", "", text.strip(), flags=re.M).strip()
    i, j = t.find("{"), t.rfind("}")
    if i < 0 or j <= i:
        raise ValueError("nessun JSON nella risposta")
    return json.loads(t[i:j + 1])


def _norm_actions(lst, with_agent=False):
    out = []
    for a in (lst or [])[:8]:
        if not isinstance(a, dict) or not a.get("azione"):
            continue
        p = str(a.get("priorita", "media")).lower()
        x = {"priorita": p if p in _PRIOS else "media", "host": str(a.get("host") or "*")[:40],
             "azione": str(a["azione"])[:300]}
        pb = a.get("playbook")
        x["playbook"] = str(pb)[:40] if pb and str(pb).lower() not in ("null", "none", "") else None
        if with_agent:
            ag = str(a.get("agente") or "")
            x["agente"] = ag if ag in AGENT_IDS else ""
        out.append(x)
    return out


def normalize_agent(d):
    st = str(d.get("stato", "ok")).lower()
    return {"stato": st if st in _STATES else "attenzione",
            "sintesi": str(d.get("sintesi") or "")[:600],
            "evidenze": [str(x)[:300] for x in (d.get("evidenze") or []) if x][:12],
            "azioni": _norm_actions(d.get("azioni")), "fonte": "ai"}


def normalize_coordinator(d):
    st = str(d.get("stato", "ok")).lower()
    tr = str(d.get("trend", "n/d")).lower()
    return {"titolo": str(d.get("titolo") or "")[:120], "stato": st if st in _STATES else "attenzione",
            "sintesi": str(d.get("sintesi") or "")[:1500],
            "trend": tr if tr in ("migliora", "stabile", "peggiora", "n/d") else "n/d",
            "azioni": _norm_actions(d.get("azioni"), with_agent=True), "fonte": "ai"}


def make_chat(url, model, api_key="", verify_ssl=True, timeout=120, max_tokens=900):
    """Ritorna una funzione chat(messages)->str verso un endpoint OpenAI-compatibile.
    url = base ".../v1" (si aggiunge /chat/completions) oppure l'URL completo."""
    if not url or not model:
        return None
    endpoint = url.rstrip("/")
    if not endpoint.endswith("/chat/completions"):
        endpoint += "/chat/completions"
    ctx = None
    if endpoint.startswith("https") and not verify_ssl:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    def chat(messages):
        body = {"model": model, "messages": messages, "temperature": 0.2, "max_tokens": max_tokens,
                "stream": False, "response_format": {"type": "json_object"},
                "chat_template_kwargs": {"enable_thinking": False}}
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = "Bearer " + api_key
            headers["X-API-Key"] = api_key
        req = urllib.request.Request(endpoint, data=json.dumps(body).encode(), headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            data = json.loads(r.read())
        return data["choices"][0]["message"].get("content") or ""
    return chat


def _validate(res, kpis, ctx):
    if not ctx or ctx.get("validate") is None:
        return res
    kept, dropped = ctx["validate"](res.get("azioni") or [])
    res["azioni"], res["scartate"] = kept, dropped
    return res


def _bound_to_agents(coord, agents):
    """Il coordinatore non inventa azioni e non ne alza la priorità: ogni azione attribuita a un agente
    deve avere un corrispettivo fra le azioni (validate) di quell'agente."""
    kept = []
    for a in coord.get("azioni") or []:
        own = (agents.get(a.get("agente")) or {}).get("azioni") if a.get("agente") else None
        if own is None:
            kept.append(a)
        elif not own:
            coord.setdefault("scartate", []).append(dict(a, motivo="non proposta dall'agente"))
        else:
            best = min(_PRIOS.index(x["priorita"]) for x in own if x.get("priorita") in _PRIOS) if any(
                x.get("priorita") in _PRIOS for x in own) else 2
            if a.get("priorita") in _PRIOS and _PRIOS.index(a["priorita"]) < best:
                a = dict(a, priorita=_PRIOS[best])
            kept.append(a)
    coord["azioni"] = kept


def run_agents(kpis, chat=None, log=None, ctx=None):
    """Esegue i 4 agenti + coordinatore. Ritorna {agents, coordinator, ai_ok, errors}.
    ctx (opzionale): ann_agents, catalog, validate(azioni)->(tenute, scartate)."""
    agents, errors = {}, []
    for a in AGENTS:
        t0 = time.time()
        res = None
        if chat:
            try:
                msgs = [{"role": "system", "content": BASE_RULES + " Sei l'agente '%s': ti occupi di %s. Schema di risposta: %s"
                         % (a["name"], a["focus"], AGENT_SCHEMA)},
                        {"role": "user", "content": json.dumps(agent_input(a["id"], kpis, ctx), ensure_ascii=False)}]
                res = normalize_agent(parse_json_reply(chat(msgs)))
            except Exception as e:
                errors.append("%s: %s" % (a["id"], str(e)[:160]))
                if log:
                    log("agente %s: %s" % (a["id"], e))
        if res is None:
            res = rule_agent(a["id"], kpis)
        res = _validate(res, kpis, ctx)
        res["ms"] = int((time.time() - t0) * 1000)
        agents[a["id"]] = res
    coord = None
    if chat:
        try:
            f = dict(kpis.get("fleet", {}))
            f["trend"] = (f.get("trend") or [])[-14:]
            payload = {"flotta": f, "catalogo_playbook": (ctx or {}).get("catalog"), "agenti": {k: {x: v[x] for x in ("stato", "sintesi", "evidenze", "azioni")}
                                               for k, v in agents.items()}}
            msgs = [{"role": "system", "content": BASE_RULES + " Sei il COORDINATORE: unisci le analisi degli agenti "
                     "(id: %s) in un briefing per il responsabile della flotta, con le azioni più importanti in ordine di "
                     "priorità (massimo 6, senza duplicati). Riporta solo azioni proposte dagli agenti, senza alzarne la priorità; "
                     "se gli agenti non ne propongono, \"azioni\":[]. Schema di risposta: %s" % (", ".join(AGENT_IDS), COORD_SCHEMA)},
                    {"role": "user", "content": json.dumps(payload, ensure_ascii=False)}]
            coord = normalize_coordinator(parse_json_reply(chat(msgs)))
        except Exception as e:
            errors.append("coordinatore: %s" % str(e)[:160])
    if coord is None:
        coord = rule_coordinator(kpis, agents)
    coord = _validate(coord, kpis, ctx)
    _bound_to_agents(coord, agents)
    return {"agents": agents, "coordinator": coord,
            "ai_ok": bool(chat) and not errors, "errors": errors}
