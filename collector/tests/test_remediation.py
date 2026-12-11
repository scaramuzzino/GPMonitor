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

    def test_resolved_excluded_but_raw_kept(self):
        days = [{"day": "2026-12-04", "polls_ok": 10, "polls_fail": 5}]
        R.apply_maintenance(days, [{"kind": "risolto", "scope": "downtime", "day_from": "2026-12-04"}])
        self.assertEqual(days[0]["polls_fail"], 0)
        self.assertEqual(days[0]["polls_fail_planned"], 5)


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

    def test_already_collected_data_dropped(self):
        k, d = self.v([{"host": "*", "azione": "Esegui apt list --upgradable per verificare i pacchetti disponibili"},
                       {"host": "G2", "azione": "Controllare con 'systemctl --failed' e 'df -h'"},
                       {"host": "G2", "azione": "Controllare con 'systemctl --failed' e 'journalctl -u foo.service'"}])
        self.assertEqual([x["azione"][:40] for x in k], ["Controllare con 'systemctl --failed' e '"])
        self.assertEqual({x["motivo"] for x in d}, {"dato già raccolto dal monitor"})

    def test_drop_known_data_for_saved_reports(self):
        k, d = R.drop_known_data([{"host": "*", "azione": "Esegui apt list --upgradable per verificare"},
                                  {"host": "*", "azione": "Esegui apt list --upgradable", "playbook": "apt-upgrade"},
                                  {"host": "G2", "azione": "Pianificare un riavvio"}])
        self.assertEqual([x["azione"][:9] for x in k], ["Esegui ap", "Pianifica"])
        self.assertEqual(len(d), 1)

    def test_unplanned_playbook_cleared(self):
        k, _ = R.validate_actions([{"host": "G2", "azione": "patch", "playbook": "reboot"}], ["G2"], {}, set())
        self.assertIsNone(k[0]["playbook"])


class MaintenanceKpiTest(unittest.TestCase):
    def day(self, **kw):
        d = {"day": "2026-12-04", "polls_ok": 5000, "polls_fail": 480, "outages": 1, "downtime_s": 7200,
             "availability_pct": 91.24, "reboots": 0}
        d.update(kw)
        return d

    def test_resolved_downtime_excluded_raw_kept(self):
        import fleet_kpi
        days = [self.day()]
        R.apply_maintenance(days, [{"kind": "risolto", "scope": "downtime", "day_from": "2026-12-04"}])
        self.assertEqual(days[0]["polls_fail"], 0)
        self.assertEqual(days[0]["outages"], 0)
        k = fleet_kpi.host_kpis("h", days, {}, True, None, NOW)
        self.assertEqual(k["stability"]["availability_30d"], 100.0)
        self.assertAlmostEqual(k["stability"]["availability_30d_raw"], 5000 / 5480 * 100, places=2)
        self.assertEqual(k["stability"]["outages_excluded_30d"], 1)
        self.assertEqual(R.residual_scopes(days, [{"kind": "risolto", "scope": "downtime", "day_from": "2026-12-04"}]), set())

    def test_max_s_caps_exclusion_and_leaves_residual(self):
        days = [self.day(polls_fail=100)]
        ann = [{"kind": "manutenzione", "scope": "downtime", "day_from": "2026-12-04", "max_s": 300}]
        R.apply_maintenance(days, ann, 15)
        self.assertEqual(days[0]["polls_fail"], 100 - 21)
        self.assertEqual(days[0]["polls_fail_planned"], 21)
        self.assertIn("downtime", R.residual_scopes(days, ann))
        self.assertEqual(R.residual_days(days, ann), {"downtime": "2026-12-04"})

    def test_max_s_covers_whole_reboot(self):
        days = [self.day(polls_fail=18, outages=1)]
        ann = [{"kind": "manutenzione", "scope": "downtime", "day_from": "2026-12-04", "max_s": 600}]
        R.apply_maintenance(days, ann, 15)
        self.assertEqual((days[0]["polls_fail"], days[0]["outages"]), (0, 0))
        self.assertEqual(R.residual_scopes(days, ann), set())


class DiagnoseTest(unittest.TestCase):
    def test_plan_queues_diagnosis_for_residual_with_day(self):
        h = host("a")
        h["residual"], h["residual_days"] = ["downtime"], {"downtime": "2026-12-04"}
        c = [x for x in R.plan({"hosts": [h]}, {}, {}, NOW, "2026-12-09") if x["playbook"] == "diagnose"]
        self.assertEqual(len(c), 1)
        self.assertEqual(c[0]["arg"], "downtime@2026-12-04")
        self.assertEqual(c[0]["risk"], "low")
        self.assertTrue(R.UNIT_RE.match(c[0]["arg"]))

    def test_diagnose_gate_auto_and_not_suppressed(self):
        self.assertEqual(R.gate("diagnose"), "auto")
        self.assertFalse(R.BY_ID["diagnose"]["suppress"])

    def test_ai_actions_without_playbook_become_diagnosis(self):
        acts = [{"host": "web5", "azione": "Monitorare la disponibilità ridotta e l'uptime anomalo"},
                {"host": "web5", "azione": "verificare instabilità"},
                {"host": "web1", "azione": "patch", "playbook": "security-patches"},
                {"host": "nope", "azione": "x"},
                {"host": "*", "azione": "generale"}]
        out = R.diagnose_from_ai(acts, {"web5", "web1"})
        self.assertEqual([(x["host"], x["arg"], x["source"]) for x in out], [("web5", "downtime", "ai")])

    def test_scope_from_text(self):
        self.assertEqual(R.diag_scope("errori logind"), "logind")
        self.assertEqual(R.diag_scope("riavvii inattesi"), "riavvii")
        self.assertEqual(R.diag_scope("qualcosa di strano"), "generale")

    def test_followup_only_catalog_and_safe_arg(self):
        ok = {"after": {"suggerito": "restart-unit", "suggerito_arg": "systemd-logind.service"}}
        self.assertEqual(R.diag_followup(ok), ("restart-unit", "systemd-logind.service"))
        self.assertIsNone(R.diag_followup({"after": {"suggerito": "rm -rf"}}))
        self.assertIsNone(R.diag_followup({"after": {"suggerito": "diagnose"}}))
        self.assertIsNone(R.diag_followup({"after": {"suggerito": "reset-failed", "suggerito_arg": "a;b c"}}))
        self.assertIsNone(R.diag_followup({}))


class RunnerDiagnoseTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "gaction", os.path.join(os.path.dirname(__file__), "..", "gpmon-action.py"))
        cls.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.m)

    def test_hardware_errors_win(self):
        r = self.m.diag_classify("downtime", {"hw": ["kernel: nvme0: I/O error"], "boots_in_window": [{"prev_clean": True}]})
        self.assertEqual(r["gravita"], "alta")
        self.assertTrue(r["da_investigare"])

    def test_unclean_shutdown(self):
        r = self.m.diag_classify("riavvii", {"boots_in_window": [{"first": "2026-12-04", "prev_clean": False, "line": "b"}]})
        self.assertIn("non pulito", r["causa"])

    def test_planned_reboot_closed(self):
        r = self.m.diag_classify("riavvii", {"boots_in_window": [{"prev_clean": True, "prev_gpmon": True, "line": "b"}]})
        self.assertFalse(r["da_investigare"])
        self.assertIn("pianificato", r["causa"])

    def test_logind_suggests_restart(self):
        r = self.m.diag_classify("logind", {"logind": ["Failed to start session"]})
        self.assertEqual((r["suggerito"], r["suggerito_arg"]), ("restart-unit", "systemd-logind.service"))

    def test_nothing_found_downtime_points_to_network(self):
        r = self.m.diag_classify("downtime", {})
        self.assertIn("solo dal monitor", r["causa"])

    def test_redaction(self):
        l = self.m._redact("sudo[1]: u : COMMAND=/bin/sh -c 'echo x' password=abc token: zzz")
        self.assertNotIn("echo", l)
        self.assertNotIn("abc", self.m._redact("login password=abc"))
        self.assertNotIn("zzz", self.m._redact("x token: zzz"))

    def test_invalid_scope_rejected(self):
        self.assertEqual(self.m.diagnose("rm@x")[0], None)
        self.assertEqual(self.m.diagnose("downtime@2026-1-1")[0], None)


if __name__ == "__main__":
    unittest.main()


class PostPatchRebootTest(unittest.TestCase):
    def test_reboot_after_patches_only_when_required(self):
        done = [{"host": "a", "playbook": "security-patches", "status": "eseguita", "after": {"reboot_required": True}},
                {"host": "a", "playbook": "apt-upgrade", "status": "eseguita", "after": {"reboot_required": True}},
                {"host": "b", "playbook": "security-patches", "status": "eseguita", "after": {"reboot_required": False}},
                {"host": "c", "playbook": "security-patches", "status": "fallita", "after": {"reboot_required": True}},
                {"host": "d", "playbook": "apt-upgrade", "status": "nessun_effetto", "after": {"reboot_required": True}},
                {"host": "e", "playbook": "security-patches", "status": "eseguita", "after": {"reboot_required": True}}]
        out = R.post_patch_reboots(done, planned_reboot_hosts={"e"})
        self.assertEqual([x["host"] for x in out], ["a", "d"])
        self.assertTrue(all(x["playbook"] == "reboot" and x["risk"] == "high" for x in out))

    def test_self_host_last(self):
        out = R.post_patch_reboots([{"host": h, "playbook": "security-patches", "status": "eseguita",
                                     "after": {"reboot_required": True}} for h in ("mon", "x", "y")])
        self.assertEqual([x["host"] for x in R.exec_order(out, "mon")], ["x", "y", "mon"])
