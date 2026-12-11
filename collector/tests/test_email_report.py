import importlib.util, os, time, unittest

_P = os.path.join(os.path.dirname(__file__), "..", "tools", "email-report.py")
_spec = importlib.util.spec_from_file_location("email_report", _P)
er = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(er)


def _rep(acts):
    return {"ts": time.time() - 60, "status": "ai", "model": "m",
            "result": {"coordinator": {"titolo": "Briefing", "stato": "ok", "trend": "stabile", "sintesi": "Tutto regolare.", "azioni": acts},
                       "agents": {"security": {"stato": "ok", "sintesi": "Nessuna minaccia.", "evidenze": ["0 CVE exploit"], "azioni": []}}},
            "kpis": {"fleet": {"health": 97, "online": 6, "hosts": 6, "availability_30d": 100.0, "outages_30d": 1,
                               "upgradable": 1, "reboot_pending": 0, "automation_ok": 6, "automation_known": 6, "scores": {}},
                     "hosts": [{"host": "GP01", "health": 96, "online": True, "stability": {"reboots_30d": 1}, "updates": {"automation": "ok"}}]}}


class EmailReportAI(unittest.TestCase):
    def test_prose_without_actions(self):
        t = "\n".join(er.ai_text(_rep([])))
        for s in ("QUADRO GENERALE", "Tutto regolare.", "Nessuna azione necessaria", "GP01: salute 96",
                  "1 riavvio.", "1 interruzione", "1 pacchetto", "AGENTE SICUREZZA", "0 CVE exploit"):
            self.assertIn(s, t)

    def test_html_actions_escaped(self):
        h = er.ai_section(None, _rep([{"priorita": "alta", "host": "GP01", "azione": "<b>x</b>"}]))
        self.assertIn("&lt;b&gt;x&lt;/b&gt;", h); self.assertIn("ALTA", h); self.assertNotIn("Nessuna azione", h)

    def test_stale_report_omitted(self):
        r = _rep([]); r["ts"] -= 40 * 3600
        self.assertEqual(er.ai_section(None, r), ""); self.assertEqual(er.ai_text(r), [])


if __name__ == "__main__":
    unittest.main()
