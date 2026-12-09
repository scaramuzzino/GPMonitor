#!/usr/bin/env python3
"""
Fleet KPI engine — funzioni pure, testabili senza DB/SSH.
Riassume le metriche di un giorno per host (rollup) e calcola i KPI di
stabilita', aggiornamenti/automatismi, sicurezza, capacita' e resa della flotta.
I numeri li calcola SEMPRE il codice: gli agenti AI li commentano soltanto.
Solo stdlib.
"""
import math
import statistics

# soglie RAG dei punteggi 0-100
SCORE_GREEN = 85
SCORE_AMBER = 65
# pesi dell'indice di salute della flotta (sommano a 1.0)
HEALTH_WEIGHTS = {"stability": 0.35, "patch": 0.25, "security": 0.20, "capacity": 0.20}
# un'esecuzione degli aggiornamenti automatici piu' vecchia di cosi' e' "in ritardo"
UNATTENDED_STALE_H = 36
DISK_TARGET_PCT = 90.0


def _clamp(x, lo=0.0, hi=100.0):
    return max(lo, min(hi, x))


def _avg(vals):
    vals = [v for v in vals if v is not None]
    return (sum(vals) / len(vals)) if vals else None


def _pct(vals, q):
    vals = sorted(v for v in vals if v is not None)
    if not vals:
        return None
    k = (len(vals) - 1) * q
    lo, hi = math.floor(k), math.ceil(k)
    return vals[lo] if lo == hi else vals[lo] + (vals[hi] - vals[lo]) * (k - lo)


def _max(vals):
    vals = [v for v in vals if v is not None]
    return max(vals) if vals else None


def _last(rows, key):
    for r in reversed(rows):
        v = r.get(key)
        if v is not None:
            return v
    return None


def _r(x, nd=1):
    return None if x is None else round(x, nd)


def rag(score):
    if score is None:
        return "grey"
    return "green" if score >= SCORE_GREEN else "amber" if score >= SCORE_AMBER else "red"


def count_reboots(uptimes):
    """Riavvii = quante volte l'uptime riparte da capo fra due campioni consecutivi."""
    n, prev = 0, None
    for u in uptimes:
        if u is None:
            continue
        if prev is not None and u < prev:
            n += 1
        prev = u
    return n


def rollup_day(rows, polls=None, disk_rows=None, events=None, interval=15):
    """Riassunto di UN giorno per UN host.
    rows: campioni metrics (dict, ordinati per ts). polls: {ok, fail, outages}.
    disk_rows: [(mount, pct)]. events: [severity]."""
    polls = polls or {}
    ok, fail = int(polls.get("ok") or 0), int(polls.get("fail") or 0)
    tot = ok + fail
    mem = [(r["mem_used"] / r["mem_total"] * 100.0) if r.get("mem_total") else None for r in rows]
    load = [r.get("load_pc") for r in rows]
    sai = [r.get("sai") for r in rows]
    dmax, dmount = None, None
    for mount, pct in (disk_rows or []):
        if pct is not None and (dmax is None or pct > dmax):
            dmax, dmount = pct, mount
    if dmax is None:
        dmax = _max([r.get("disk_pct") for r in rows])
        dmount = "/" if dmax is not None else None
    # degrado = piu' container fermi (creati ma non in esecuzione) del valore abituale del giorno
    # (moda): ignora gli stack fermi per scelta, i container-job brevi e i container rimossi
    stopped = [max(0, (r.get("cont_total") or 0) - (r.get("cont_running") or 0))
               for r in rows if r.get("cont_total") is not None]
    usual = max(set(stopped), key=stopped.count) if stopped else 0
    cont_down = [1 if v > usual else 0 for v in stopped]
    sev = list(events or [])
    return {
        "samples": len(rows),
        "polls_ok": ok, "polls_fail": fail, "outages": int(polls.get("outages") or 0),
        "availability_pct": _r(ok / tot * 100.0, 3) if tot else None,
        "downtime_s": fail * interval,
        "mem_avg_pct": _r(_avg(mem)), "mem_p95_pct": _r(_pct(mem, 0.95)),
        "load_pc_avg": _r(_avg(load), 3), "load_pc_p95": _r(_pct(load, 0.95), 3),
        "disk_root_max": _max([r.get("disk_pct") for r in rows]),
        "disk_max_pct": _r(dmax), "disk_max_mount": dmount,
        "reboots": count_reboots([r.get("uptime_s") for r in rows]),
        "reboot_required": bool(_last(rows, "reboot_req")) if _last(rows, "reboot_req") is not None else None,
        "failed_units_max": _max([r.get("failed_units") for r in rows]),
        "failed_units_last": _last(rows, "failed_units"),
        "logind_err_max": _max([r.get("logind_err_1h") for r in rows]),
        "oom_max": _max([r.get("oom_1h") for r in rows]),
        "upgradable_last": _last(rows, "upgradable"),
        "ssh_failed_max": _max([r.get("ssh_failed_1h") for r in rows]),
        "f2b_banned_max": _max([r.get("f2b_banned") for r in rows]),
        "sai_avg": _r(_avg(sai)), "sai_max": _max(sai),
        "events_total": len(sev),
        "events_high": sum(1 for s in sev if s in ("high", "critical")),
        "cont_running_last": _last(rows, "cont_running"),
        "cont_total_last": _last(rows, "cont_total"),
        "cont_degraded_pct": _r(sum(cont_down) / len(cont_down) * 100.0) if cont_down else None,
    }


def linear_days_to(values, target):
    """Giorni stimati perche' una serie giornaliera raggiunga `target` (regressione
    lineare). None se la serie non cresce o ha meno di 3 punti."""
    pts = [(i, v) for i, v in enumerate(values) if v is not None]
    if len(pts) < 3:
        return None
    xs, ys = [p[0] for p in pts], [p[1] for p in pts]
    mx, my = statistics.mean(xs), statistics.mean(ys)
    den = sum((x - mx) ** 2 for x in xs)
    if den == 0:
        return None
    slope = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / den
    if slope <= 0.01:          # < 0.01 punti %/giorno: crescita trascurabile
        return None
    cur = ys[-1]
    if cur >= target:
        return 0
    return int(round((target - cur) / slope))


def _weighted_avail(days, raw=False):
    """raw=True: conta anche i fermi esclusi dal registro manutenzioni (valore grezzo)."""
    ok = sum(d.get("polls_ok") or 0 for d in days)
    fail = sum((d.get("polls_fail") or 0) + ((d.get("polls_fail_planned") or 0) if raw else 0) for d in days)
    return (ok / (ok + fail) * 100.0) if (ok + fail) else None


def efficiency_label(mem_avg, load_avg, mem_p95, load_p95):
    """Resa del server: quanto delle risorse viene usato davvero."""
    if mem_avg is None and load_avg is None:
        return "n/d"
    if (mem_p95 or 0) >= 90 or (load_p95 or 0) >= 1.0:
        return "sotto pressione"
    if (mem_avg or 0) < 30 and (load_avg or 0) < 0.2:
        return "sottoutilizzato"
    return "bilanciato"


def automation_status(system, reboot_pending_days, logind_err, now):
    """ok / attenzione / n/d sugli automatismi (aggiornamenti automatici, riavvii)."""
    ua = (system or {}).get("unattended")
    if not ua:
        return "n/d", []
    issues = []
    if not ua.get("enabled"):
        issues.append("aggiornamenti automatici disattivati")
    last = ua.get("last_run_ts")
    if last is None:
        issues.append("nessuna esecuzione registrata degli aggiornamenti automatici")
    elif now - last > UNATTENDED_STALE_H * 3600:
        issues.append("aggiornamenti automatici fermi da %d h" % ((now - last) // 3600))
    if ua.get("last_result") == "error" or (ua.get("errors_7d") or 0) > 0:
        issues.append("errori negli aggiornamenti automatici (%d in 7 gg)" % (ua.get("errors_7d") or 0))
    if reboot_pending_days >= 3:
        issues.append("riavvio richiesto da %d giorni" % reboot_pending_days)
    if logind_err:
        issues.append("errori di sessione logind nelle ultime 24 h")
    return ("attenzione" if issues else "ok"), issues


def host_kpis(name, days, system=None, online=None, scan=None, now=0, interval=15):
    """KPI di un host da una lista di rollup giornalieri (ordinati, il piu' recente
    in fondo) + dato live della sonda (system) + riepilogo dell'ultima scansione."""
    d7, d30 = days[-7:], days[-30:]
    last = days[-1] if days else {}
    avail7, avail30 = _weighted_avail(d7), _weighted_avail(d30)
    raw7, raw30 = _weighted_avail(d7, raw=True), _weighted_avail(d30, raw=True)
    outages30 = sum(d.get("outages") or 0 for d in d30)
    observed_h = sum(((d.get("polls_ok") or 0) + (d.get("polls_fail") or 0)) for d in d30) * interval / 3600.0
    reboots30 = sum(d.get("reboots") or 0 for d in d30)
    system = system or {}
    rr_live = system.get("reboot_required")
    pend = 0
    for d in reversed(days):
        if d.get("reboot_required"):
            pend += 1
        else:
            break
    if rr_live is False:
        pend = 0
    elif rr_live and pend == 0:
        pend = 1
    upg = last.get("upgradable_last")
    failed = system.get("failed_units")
    failed_n = len(failed) if isinstance(failed, list) else last.get("failed_units_last")
    logind = _max([d.get("logind_err_max") for d in days[-1:]]) or 0
    oom7 = sum(d.get("oom_max") or 0 for d in d7)
    auto, auto_issues = automation_status(system, pend, logind, now)
    ua = system.get("unattended") or {}
    apt = system.get("apt") or {}
    sai_avg7 = _avg([d.get("sai_avg") for d in d7])
    sai_max7 = _max([d.get("sai_max") for d in d7])
    ev_high7 = sum(d.get("events_high") or 0 for d in d7)
    exploit = (scan or {}).get("exploit")
    critical = (scan or {}).get("critical")
    disk_series = [d.get("disk_max_pct") for d in days[-14:]]
    disk_now = last.get("disk_max_pct")
    dtf = linear_days_to(disk_series, DISK_TARGET_PCT)
    mem_avg7 = _avg([d.get("mem_avg_pct") for d in d7])
    mem_p95 = _max([d.get("mem_p95_pct") for d in d7])
    load_avg7 = _avg([d.get("load_pc_avg") for d in d7])
    load_p95 = _max([d.get("load_pc_p95") for d in d7])

    # ---- punteggi 0-100 (trasparenti: penalita' esplicite)
    stab = None
    if avail30 is not None:
        stab = 100.0 - (100.0 - avail30) * 20.0 - outages30 * 3.0 - (failed_n or 0) * 5.0 \
            - (10.0 if logind else 0.0) - min(20.0, oom7 * 5.0)
        stab = _clamp(stab)
    patch = 100.0
    if upg is not None:
        patch -= min(40.0, upg * 2.0)
    if pend >= 3:
        patch -= 25.0
    if auto == "attenzione":
        patch -= 25.0
    if critical:
        patch -= min(20.0, critical * 4.0)
    patch = _clamp(patch) if (upg is not None or auto != "n/d") else None
    sec = 100.0 - min(50.0, (exploit or 0) * 5.0) - (sai_avg7 or 0) * 0.5 - min(20.0, ev_high7 * 2.0)
    sec = _clamp(sec)
    cap = None
    if disk_now is not None:
        cap = 100.0 if disk_now < 70 else _clamp(100.0 - (disk_now - 70) * 3.3)
        if dtf is not None and dtf < 30:
            cap -= 20.0
        if (mem_p95 or 0) >= 95:
            cap -= 15.0
        cap = _clamp(cap)
    parts = {"stability": stab, "patch": patch, "security": sec, "capacity": cap}
    wsum = sum(HEALTH_WEIGHTS[k] for k, v in parts.items() if v is not None)
    health = (sum(HEALTH_WEIGHTS[k] * v for k, v in parts.items() if v is not None) / wsum) if wsum else None

    return {
        "host": name,
        "online": online,
        "days_observed": len(days),
        "health": _r(health, 0), "rag": rag(health),
        "scores": {k: _r(v, 0) for k, v in parts.items()},
        "stability": {
            "availability_7d": _r(avail7, 3), "availability_30d": _r(avail30, 3),
            "availability_7d_raw": _r(raw7, 3), "availability_30d_raw": _r(raw30, 3),
            "outages_30d": outages30, "downtime_30d_s": sum(d.get("downtime_s") or 0 for d in d30),
            "outages_excluded_30d": sum(d.get("outages_excluded") or 0 for d in d30),
            "downtime_excluded_30d_s": sum(d.get("polls_fail_planned") or 0 for d in d30) * interval,
            "mtbf_h": _r(observed_h / outages30, 1) if outages30 else None,
            "reboots_30d": reboots30, "uptime_s": system.get("uptime_s"),
            "failed_units": failed if isinstance(failed, list) else None,
            "logind_errors_24h": logind, "oom_kills_7d": oom7,
            "containers": [last.get("cont_running_last"), last.get("cont_total_last")],
            "containers_degraded_pct": last.get("cont_degraded_pct"),
        },
        "updates": {
            "upgradable": upg, "reboot_required": rr_live if rr_live is not None else last.get("reboot_required"),
            "reboot_pending_days": pend, "reboot_pkgs": system.get("reboot_pkgs") or [],
            "unattended_enabled": ua.get("enabled"),
            "unattended_last_run_h": _r((now - ua["last_run_ts"]) / 3600.0, 1) if ua.get("last_run_ts") else None,
            "unattended_last_result": ua.get("last_result"),
            "unattended_errors_7d": ua.get("errors_7d"),
            "apt_runs_7d": apt.get("runs_7d"), "apt_auto_runs_7d": apt.get("auto_runs_7d"),
            "apt_pkgs_7d": apt.get("pkgs_7d"),
            "automation": auto, "automation_issues": auto_issues,
        },
        "security": {
            "sai_avg_7d": _r(sai_avg7), "sai_max_7d": sai_max7, "events_high_7d": ev_high7,
            "cve_exploit": exploit, "cve_critical": critical,
            "ssh_failed_max_7d": _max([d.get("ssh_failed_max") for d in d7]),
            "f2b_banned_max_7d": _max([d.get("f2b_banned_max") for d in d7]),
        },
        "capacity": {
            "disk_max_pct": disk_now, "disk_max_mount": last.get("disk_max_mount"),
            "disk_days_to_90": dtf, "mem_avg_7d": _r(mem_avg7), "mem_p95_7d": mem_p95,
            "load_per_core_avg_7d": _r(load_avg7, 3), "load_per_core_p95_7d": load_p95,
            "efficiency": efficiency_label(mem_avg7, load_avg7, mem_p95, load_p95),
        },
    }


def fleet_kpis(hosts, series=None):
    """Aggregato di flotta da {host: host_kpis}. series: {day: [rollup, ...]} per i trend."""
    hk = list(hosts.values())
    n = len(hk)

    def vals(path):
        out = []
        for h in hk:
            v = h
            for p in path:
                v = (v or {}).get(p)
            out.append(v)
        return out

    health = _avg(vals(("health",)))
    eff = {}
    for h in hk:
        lab = h["capacity"]["efficiency"]
        eff[lab] = eff.get(lab, 0) + 1
    dtf = [(h["capacity"]["disk_days_to_90"], h["host"]) for h in hk if h["capacity"]["disk_days_to_90"] is not None]
    trend = []
    for day in sorted(series or {}):
        rows = series[day]
        ok = sum(r.get("polls_ok") or 0 for r in rows)
        fail = sum(r.get("polls_fail") or 0 for r in rows)
        trend.append({
            "day": day,
            "availability": _r(ok / (ok + fail) * 100.0, 3) if (ok + fail) else None,
            "mem_avg": _r(_avg([r.get("mem_avg_pct") for r in rows])),
            "sai_avg": _r(_avg([r.get("sai_avg") for r in rows])),
            "upgradable": (sum(r.get("upgradable_last") or 0 for r in rows)
                           if any(r.get("upgradable_last") is not None for r in rows) else None),
            "reboots": sum(r.get("reboots") or 0 for r in rows),
        })
    return {
        "hosts": n,
        "online": sum(1 for h in hk if h.get("online")),
        "health": _r(health, 0), "rag": rag(health),
        "scores": {k: _r(_avg([h["scores"][k] for h in hk]), 0) for k in HEALTH_WEIGHTS},
        "availability_30d": _r(_avg(vals(("stability", "availability_30d"))), 3),
        "availability_7d": _r(_avg(vals(("stability", "availability_7d"))), 3),
        "availability_30d_raw": _r(_avg(vals(("stability", "availability_30d_raw"))), 3),
        "availability_7d_raw": _r(_avg(vals(("stability", "availability_7d_raw"))), 3),
        "outages_excluded_30d": sum(v or 0 for v in vals(("stability", "outages_excluded_30d"))),
        "outages_30d": sum(v or 0 for v in vals(("stability", "outages_30d"))),
        "reboots_30d": sum(v or 0 for v in vals(("stability", "reboots_30d"))),
        "upgradable": sum(v or 0 for v in vals(("updates", "upgradable"))),
        "reboot_pending": sum(1 for v in vals(("updates", "reboot_required")) if v),
        "automation_ok": sum(1 for v in vals(("updates", "automation")) if v == "ok"),
        "automation_known": sum(1 for v in vals(("updates", "automation")) if v != "n/d"),
        "cve_exploit": sum(v or 0 for v in vals(("security", "cve_exploit"))),
        "events_high_7d": sum(v or 0 for v in vals(("security", "events_high_7d"))),
        "sai_avg_7d": _r(_avg(vals(("security", "sai_avg_7d")))),
        "disk_worst": min(dtf) if dtf else None,
        "disk_max_pct": _max(vals(("capacity", "disk_max_pct"))),
        "mem_avg_7d": _r(_avg(vals(("capacity", "mem_avg_7d")))),
        "load_per_core_avg_7d": _r(_avg(vals(("capacity", "load_per_core_avg_7d"))), 3),
        "efficiency": eff,
        "trend": trend,
    }
