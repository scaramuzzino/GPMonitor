#!/usr/bin/env python3
"""Test dei KPI di flotta (fleet_kpi) e degli agenti (fleet_agents): funzioni pure,
nessun DB/SSH/LLM. Eseguire: python3 -m unittest discover -s collector/tests"""
import json
import os
import sys
import unittest

COLLECTOR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, COLLECTOR)
import fleet_agents as fa  # noqa: E402
import fleet_kpi as fk  # noqa: E402
import fleet_report as fr  # noqa: E402

NOW = 1_800_000_000


def sample(ts, mem=500, up=1000, **kw):
    r = {"ts": ts, "mem_used": mem, "mem_total": 1000, "disk_pct": 50, "uptime_s": up,
         "load_pc": 0.3, "sai": 10, "cont_running": 2, "cont_total": 2}
    r.update(kw)
    return r


def day(i, **kw):
    d = {"day": "2026-01-%02d" % (i + 1), "polls_ok": 5760, "polls_fail": 0, "outages": 0,
         "reboots": 0, "mem_avg_pct": 50.0, "mem_p95_pct": 60.0, "load_pc_avg": 0.3,
         "load_pc_p95": 0.5, "disk_max_pct": 50.0, "disk_max_mount": "/", "sai_avg": 10.0,
         "sai_max": 20, "events_high": 0, "upgradable_last": 0, "reboot_required": False}
    d.update(kw)
    return d


class TestRollup(unittest.TestCase):
    def test_availability_and_downtime(self):
        r = fk.rollup_day([sample(1)], {"ok": 90, "fail": 10, "outages": 2}, interval=15)
        self.assertAlmostEqual(r["availability_pct"], 90.0)
        self.assertEqual(r["downtime_s"], 150)
        self.assertEqual(r["outages"], 2)

    def test_no_polls_means_unknown_availability(self):
        self.assertIsNone(fk.rollup_day([sample(1)])["availability_pct"])

    def test_reboots_from_uptime_reset(self):
        rows = [sample(1, up=100), sample(2, up=200), sample(3, up=5), sample(4, up=20)]
        self.assertEqual(fk.rollup_day(rows)["reboots"], 1)

    def test_disk_uses_worst_mount(self):
        r = fk.rollup_day([sample(1)], disk_rows=[("/", 40.0), ("/var/lib/docker", 81.0)])
        self.assertEqual((r["disk_max_pct"], r["disk_max_mount"]), (81.0, "/var/lib/docker"))

    def test_missing_values_are_tolerated(self):
        r = fk.rollup_day([{"ts": 1}, {"ts": 2, "mem_total": 0}])
        self.assertIsNone(r["mem_avg_pct"])
        self.assertEqual(r["reboots"], 0)
        self.assertIsNone(r["reboot_required"])

    def test_container_degradation_ignores_stopped_by_design(self):
        rows = [sample(i, cont_running=3, cont_total=8) for i in range(4)]
        self.assertEqual(fk.rollup_day(rows)["cont_degraded_pct"], 0.0)
        rows[1]["cont_running"] = 2   # un container attivo e' caduto
        self.assertEqual(fk.rollup_day(rows)["cont_degraded_pct"], 25.0)
        rows[1].update(cont_running=4, cont_total=9)   # container-job breve
        self.assertEqual(fk.rollup_day(rows)["cont_degraded_pct"], 0.0)
        rows[1].update(cont_running=0, cont_total=5)   # stack rimosso (docker rm)
        self.assertEqual(fk.rollup_day(rows)["cont_degraded_pct"], 0.0)

    def test_events_high(self):
        r = fk.rollup_day([], events=["low", "high", "critical", "medium"])
        self.assertEqual((r["events_total"], r["events_high"]), (4, 2))


class TestKpi(unittest.TestCase):
    def test_days_to_target(self):
        self.assertEqual(fk.linear_days_to([50, 51, 52, 53, 54], 90), 36)
        self.assertIsNone(fk.linear_days_to([60, 60, 60], 90))
        self.assertIsNone(fk.linear_days_to([60, 61], 90))
        self.assertEqual(fk.linear_days_to([88, 90, 92], 90), 0)

    def test_efficiency_labels(self):
        self.assertEqual(fk.efficiency_label(10, 0.05, 20, 0.1), "sottoutilizzato")
        self.assertEqual(fk.efficiency_label(60, 0.4, 95, 0.6), "sotto pressione")
        self.assertEqual(fk.efficiency_label(50, 0.3, 60, 0.5), "bilanciato")
        self.assertEqual(fk.efficiency_label(None, None, None, None), "n/d")

    def test_healthy_host(self):
        sysd = {"reboot_required": False, "failed_units": [],
                "unattended": {"enabled": True, "last_run_ts": NOW - 3600, "last_result": "ok", "errors_7d": 0}}
        k = fk.host_kpis("a", [day(i) for i in range(10)], sysd, True, {"exploit": 0, "critical": 0}, NOW)
        self.assertEqual(k["stability"]["availability_30d"], 100.0)
        self.assertEqual(k["updates"]["automation"], "ok")
        self.assertGreaterEqual(k["health"], 90)
        self.assertEqual(k["rag"], "green")
        self.assertIsNone(k["stability"]["mtbf_h"])

    def test_degraded_host(self):
        days = [day(i) for i in range(5)] + [day(5, polls_ok=5000, polls_fail=760, outages=3, reboot_required=True,
                                                 upgradable_last=25)]
        sysd = {"reboot_required": True, "failed_units": ["a.service"], "logind_errors_1h": 4,
                "unattended": {"enabled": True, "last_run_ts": NOW - 5 * 86400, "last_result": "error", "errors_7d": 2}}
        k = fk.host_kpis("b", days, sysd, True, {"exploit": 4, "critical": 1}, NOW)
        self.assertEqual(k["updates"]["automation"], "attenzione")
        self.assertTrue(any("fermi" in i for i in k["updates"]["automation_issues"]))
        self.assertEqual(k["updates"]["reboot_pending_days"], 1)
        self.assertLess(k["health"], 70)
        self.assertEqual(k["stability"]["outages_30d"], 3)
        self.assertIsNotNone(k["stability"]["mtbf_h"])

    def test_live_reboot_flag_clears_pending(self):
        days = [day(i, reboot_required=True) for i in range(4)]
        k = fk.host_kpis("c", days, {"reboot_required": False}, True, None, NOW)
        self.assertEqual(k["updates"]["reboot_pending_days"], 0)
        k = fk.host_kpis("c", days, {}, True, None, NOW)
        self.assertEqual(k["updates"]["reboot_pending_days"], 4)

    def test_new_host_without_history(self):
        k = fk.host_kpis("new", [], None, None, None, NOW)
        self.assertIsNone(k["stability"]["availability_30d"])
        self.assertIsNone(k["scores"]["stability"])
        self.assertEqual(k["updates"]["automation"], "n/d")
        self.assertIsNotNone(k["health"])   # ricalibrato sui soli punteggi disponibili

    def test_fleet_aggregate_and_trend(self):
        h1 = fk.host_kpis("a", [day(0), day(1)], {}, True, None, NOW)
        h2 = fk.host_kpis("b", [day(0), day(1, polls_ok=50, polls_fail=50, upgradable_last=7)], {}, False, None, NOW)
        series = {"2026-01-01": [day(0), day(0)], "2026-01-02": [day(1), day(1, polls_ok=0, polls_fail=5760)]}
        f = fk.fleet_kpis({"a": h1, "b": h2}, series)
        self.assertEqual((f["hosts"], f["online"]), (2, 1))
        self.assertEqual(f["upgradable"], 7)
        self.assertEqual([t["availability"] for t in f["trend"]], [100.0, 50.0])
        self.assertEqual(sum(f["efficiency"].values()), 2)


class TestAgents(unittest.TestCase):
    def kpis(self):
        bad = {"reboot_required": True, "failed_units": ["x.service"],
               "unattended": {"enabled": False, "last_run_ts": None}}
        hosts = [fk.host_kpis("a", [day(i) for i in range(3)], {}, True, None, NOW),
                 fk.host_kpis("b", [day(i, disk_max_pct=93.0) for i in range(3)], bad, False, {"exploit": 2}, NOW)]
        return {"hosts": hosts, "fleet": fk.fleet_kpis({h["host"]: h for h in hosts})}

    def test_parse_json_reply(self):
        self.assertEqual(fa.parse_json_reply('```json\n{"stato":"ok"}\n```'), {"stato": "ok"})
        self.assertEqual(fa.parse_json_reply('ecco: {"a": 1} fine'), {"a": 1})
        with self.assertRaises(ValueError):
            fa.parse_json_reply("nessun json")

    def test_normalize_rejects_unknown_values(self):
        n = fa.normalize_agent({"stato": "boh", "azioni": [{"priorita": "urgentissima", "azione": "x"}, "junk", {}]})
        self.assertEqual(n["stato"], "attenzione")
        self.assertEqual(n["azioni"], [{"priorita": "media", "host": "*", "azione": "x", "playbook": None}])

    def test_rules_without_llm(self):
        res = fa.run_agents(self.kpis(), chat=None)
        self.assertFalse(res["ai_ok"])
        self.assertEqual(set(res["agents"]), set(fa.AGENT_IDS))
        self.assertEqual(res["agents"]["stability"]["stato"], "critico")      # b offline
        self.assertEqual(res["agents"]["capacity"]["stato"], "critico")       # disco 93%
        self.assertEqual(res["coordinator"]["stato"], "critico")
        self.assertEqual(res["coordinator"]["azioni"][0]["priorita"], "alta")

    def test_llm_failure_falls_back_to_rules(self):
        def broken(_msgs):
            raise OSError("timeout")
        res = fa.run_agents(self.kpis(), chat=broken)
        self.assertFalse(res["ai_ok"])
        self.assertEqual(len(res["errors"]), 5)
        self.assertTrue(all(a["fonte"] == "regole" for a in res["agents"].values()))

    def test_llm_success(self):
        seen = []

        def fake(msgs):
            seen.append(json.loads(msgs[1]["content"]))
            if "COORDINATORE" in msgs[0]["content"]:
                return json.dumps({"titolo": "T", "stato": "attenzione", "sintesi": "S", "trend": "stabile",
                                   "azioni": [{"priorita": "alta", "host": "b", "azione": "riavvia", "agente": "updates"},
                                              {"priorita": "alta", "host": "*", "azione": "verifica", "agente": "security"}]})
            if "aggiornamenti" in msgs[0]["content"].split("Sei l'agente")[1][:80].lower():
                return json.dumps({"stato": "attenzione", "sintesi": "s", "evidenze": ["e"],
                                   "azioni": [{"priorita": "media", "host": "b", "azione": "riavvia"}]})
            return json.dumps({"stato": "ok", "sintesi": "ok", "evidenze": ["e"], "azioni": []})
        res = fa.run_agents(self.kpis(), chat=fake)
        self.assertTrue(res["ai_ok"])
        co = res["coordinator"]
        self.assertEqual([(a["agente"], a["priorita"]) for a in co["azioni"]], [("updates", "media")])
        self.assertEqual(co["scartate"][0]["motivo"], "non proposta dall'agente")
        self.assertEqual(len(seen), 5)
        # ogni specialista riceve solo la propria sezione di KPI
        self.assertIn("updates", seen[1]["server"][0])
        self.assertNotIn("security", seen[1]["server"][0])

    def test_make_chat_requires_config(self):
        self.assertIsNone(fa.make_chat("", "m"))
        self.assertIsNone(fa.make_chat("http://x/v1", ""))


class TestReport(unittest.TestCase):
    def rep(self):
        k = TestAgents().kpis()
        return {"id": 7, "ts": NOW, "day": "2027-01-15", "status": "regole", "model": "",
                "result": fa.run_agents(k, chat=None), "kpis": k}

    def test_markdown(self):
        md = fr.to_markdown(self.rep())
        self.assertIn("# GPMonitor — Analisi della flotta", md)
        self.assertIn("| b (offline) |", md)
        for _, name in fr.AGENTS:
            self.assertIn(name, md)

    def test_pdf_structure(self):
        pdf = fr.to_pdf(self.rep())
        self.assertTrue(pdf.startswith(b"%PDF-1.4"))
        self.assertTrue(pdf.rstrip().endswith(b"%%EOF"))
        xref = int(pdf.rsplit(b"startxref", 1)[1].split()[0])
        self.assertTrue(pdf[xref:].startswith(b"xref"))

    def test_pdf_text_encoding(self):
        self.assertEqual(fr._enc("Capacità — ok → ✦"), "Capacità — ok -> *")
        self.assertEqual(fr._enc("ő"), "o")

    def test_filename(self):
        self.assertEqual(fr.filename({"id": 3, "day": "2027-01-02"}, "pdf"), "gpmonitor-analisi-2027-01-02-3.pdf")


if __name__ == "__main__":
    unittest.main()
