import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import remediation as R  # noqa: E402

NOW = 1_800_000_000


def host(name, **kw):
    h = {"host": name, "online": True,
         "stability": {"containers_degraded_pct": 0, "failed_units": [], "logind_errors_24h": 0},
         "updates": {"upgradable": 0, "reboot_required": False},
         "capacity": {"disk_max_pct": 40, "disk_max_mount": "/"}}
    for k, v in kw.items():
        h[k].update(v)
    return h


class GateTest(unittest.TestCase):
    def test_defaults_and_overrides(self):
        self.assertEqual(R.gate("security-patches"), "auto")
        self.assertEqual(R.gate("apt-upgrade"), "approval")
        self.assertEqual(R.gate("reboot"), "approval")
        self.assertEqual(R.gate("reboot", {"reboot": "auto"}), "auto")
        self.assertEqual(R.gate("ci-cleanup", {"ci-cleanup": "off"}), "off")
        self.assertEqual(R.gate("ci-cleanup", {"ci-cleanup": "bogus"}), "auto")
        self.assertEqual(R.gate("ci-cleanup", None, {"escalated": True}), "approval")

    def test_resume_continue(self):
        seq = {"run_id": "remediation-1", "trigger": "remediation", "dry": False}
        self.assertTrue(R.resume_continue(seq, ["eseguita"], 5))
        self.assertTrue(R.resume_continue(seq, [], 2))
        self.assertFalse(R.resume_continue(seq, ["fallita"], 5))
        self.assertFalse(R.resume_continue(seq, ["eseguita"], 0))
        self.assertFalse(R.resume_continue(None, ["eseguita"], 5))
        self.assertFalse(R.resume_continue(dict(seq, dry=True), [], 5))

    def test_reboots_last_self_host_last(self):
        xs = [{"host": "G2", "playbook": "reboot"}, {"host": "G1", "playbook": "reboot"},
              {"host": "G3", "playbook": "security-patches"}, {"host": "G4", "playbook": "reboot"}]
        got = [(x["host"], x["playbook"]) for x in R.exec_order(xs, "G2")]
        self.assertEqual(got, [("G3", "security-patches"), ("G1", "reboot"), ("G4", "reboot"), ("G2", "reboot")])


class PlanTest(unittest.TestCase):
    def test_candidates_and_risks(self):
        k = {"hosts": [host("A", updates={"upgradable": 3, "reboot_required": True}),
                       host("B", capacity={"disk_max_pct": 88})]}
        c = R.plan(k, {}, {}, NOW, "2026-12-08")
        got = {(x["host"], x["playbook"]): x["risk"] for x in c}
        self.assertEqual(got[("A", "security-patches")], "low")
        self.assertEqual(got[("A", "apt-upgrade")], "medium")
        self.assertEqual(got[("A", "reboot")], "high")
        self.assertIn(("B", "builder-prune"), got)
        self.assertIn(("B", "journal-vacuum"), got)

    def test_host_in_maintenance_skipped(self):
        k = {"hosts": [host("A", updates={"upgradable": 3})]}
        ann = {"A": [{"kind": "manutenzione", "scope": "tutto", "day_from": "2026-12-08"}]}
        self.assertEqual(R.plan(k, ann, {}, NOW, "2026-12-08"), [])

    def test_reset_failed_only_for_annotated_unit(self):
        k = {"hosts": [host("A", stability={"failed_units": ["x.service", "y.service"]})]}
        ann = {"A": [{"kind": "risolto", "scope": "unit", "unit": "x.service", "day_from": "2026-12-01"}]}
        c = R.plan(k, ann, {}, NOW, "2026-12-08")
        self.assertEqual([(x["playbook"], x["arg"]) for x in c if x["playbook"] != "security-patches"],
                         [("reset-failed", "x.service")])

    def test_learning_suppresses_and_escalates(self):
        e = None
        for _ in range(R.NOOP_SUSPEND):
            e = R.learn_update(e, "nessun_effetto", 100, NOW)
        self.assertGreater(e["suppressed_until"], NOW)
        self.assertTrue(e["notes"])
        k = {"hosts": [host("A", updates={"upgradable": 1})]}
        c = R.plan(k, {}, {("apt-upgrade", "A"): e}, NOW, "2026-12-08")
        self.assertNotIn("apt-upgrade", [x["playbook"] for x in c])
        g = None
        for _ in range(R.NOOP_SUSPEND):
            g = R.learn_update(g, "nessun_effetto", 100, NOW, suppress=False)
        self.assertIsNone(g["suppressed_until"])
        f = R.learn_update(None, "fallita", 100, NOW)
        c = R.plan(k, {}, {("security-patches", "A"): f}, NOW, "2026-12-08")
        self.assertEqual([x["risk"] for x in c if x["playbook"] == "security-patches"], ["medium"])
        self.assertFalse(R.learn_update(f, "eseguita", 100, NOW)["escalated"])


class MaintenanceTest(unittest.TestCase):
    def test_planned_reboots_and_downtime_excluded(self):
        days = [{"day": "2026-12-07", "reboots": 2, "polls_ok": 90, "polls_fail": 10, "outages": 2,
                 "downtime_s": 150, "cont_degraded_pct": 5.0},
                {"day": "2026-12-08", "reboots": 1, "polls_ok": 100, "polls_fail": 0}]
        ann = [{"kind": "manutenzione", "scope": "tutto", "day_from": "2026-12-07"}]
        R.apply_maintenance(days, ann)
        self.assertEqual(days[0]["reboots"], 0)
        self.assertEqual(days[0]["reboots_planned"], 2)
        self.assertEqual(days[0]["polls_fail"], 0)
        self.assertEqual(days[0]["cont_degraded_pct"], 0.0)
        self.assertEqual(days[1]["reboots"], 1)
        self.assertEqual(R.residual_scopes(days, ann), {"riavvii"})

    def test_resolved_keeps_numbers(self):
        days = [{"day": "2026-12-04", "polls_ok": 10, "polls_fail": 5}]
        R.apply_maintenance(days, [{"kind": "risolto", "scope": "downtime", "day_from": "2026-12-04"}])
        self.assertEqual(days[0]["polls_fail"], 5)


class ValidatorTest(unittest.TestCase):
    ANN = {"G5": [{"kind": "risolto", "scope": "downtime", "day_from": "2026-12-04", "note": "logind"}],
           "G1": [{"kind": "manutenzione", "scope": "riavvii", "day_from": "2026-12-07"}]}

    def v(self, acts, residual=None):
        return R.validate_actions(acts, ["G1", "G2", "G5"], self.ANN, None, residual)

    def test_invented_command_dropped(self):
        k, d = self.v([{"host": "G2", "azione": "Investigare degradazione container con: docker ps --filter status=degraded"}])
        self.assertEqual(k, [])
        self.assertIn("comando non verificato", d[0]["motivo"])

    def test_safe_readonly_command_kept(self):
        k, _ = self.v([{"host": "G2", "azione": "Controllare la unit con 'systemctl status foo.service'"}])
        self.assertEqual(len(k), 1)

    def test_annotated_events_dropped(self):
        k, d = self.v([{"host": "G5", "azione": "Verificare cause downtime"},
                       {"host": "G1", "azione": "Controllare riavvii recenti"},
                       {"host": "G9", "azione": "x"}])
        self.assertEqual(k, [])
        self.assertEqual(len(d), 3)

    def test_new_event_not_hidden_by_annotation(self):
        k, _ = self.v([{"host": "G5", "azione": "Verificare cause downtime"}], {"G5": {"downtime"}})
        self.assertEqual(len(k), 1)

    def test_unplanned_playbook_cleared(self):
        k, _ = R.validate_actions([{"host": "G2", "azione": "patch", "playbook": "reboot"}], ["G2"], {}, set())
        self.assertIsNone(k[0]["playbook"])


if __name__ == "__main__":
    unittest.main()
