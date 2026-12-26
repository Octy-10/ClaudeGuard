import sys
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import patch

from guard import bridge, config, doctor

if sys.platform == "win32":
    from guard import firewall


@unittest.skipUnless(sys.platform == "win32", "Windows firewall")
class UpdateCoverageTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "WindowsApps"
        self.old, self.current, self.new = [
            self.root / f"Claude_19.39161.{minor}.0_x64__publisher" for minor in (0, 1, 10)
        ]
        for folder in (self.old, self.current, self.new):
            (folder / "app").mkdir(parents=True)
            (folder / "app/claude.exe").touch()
        self.app = str(self.current / "app/claude.exe")
        self.update = str(self.new / "app/claude.exe")
        self.data = {
            "registered": [str(self.current)], "running": [self.app],
            "profiles": [{"name": "Public", "enabled": True}], "network_categories": ["Public"],
            "rules": [self.rule(program, addresses) for _, addresses, program in firewall._expected_scopes([self.app])],
        }
        for name, value in (("get_physical_adapters", ["LAN"]), ("is_admin", True),
                            ("discover_claude_executables", []), ("run_ps_json", (True, self.data, ""))):
            p = patch.object(firewall, name, return_value=value)
            self.addCleanup(p.stop)
            p.start()

    @staticmethod
    def rule(program, remote):
        return dict(id=program + str(remote), enabled="True", direction="Outbound", action="Block",
                    profile="Any", protocol="Any", primary_status="OK", enforcement=[1], local=["Any"],
                    remote=remote, interfaces=["LAN"], program=program)

    def test_deferred_update_warns_without_failing_current_or_tracking_old(self):
        status = firewall.get_status()
        self.assertTrue(status.active)
        self.assertEqual(status.claude_apps, [self.app])
        self.assertEqual([spec[2] for spec in status.pending_rule_specs], [self.update])
        item = doctor._check_killswitch(status, True, [self.app])
        self.assertEqual(item.level, "WARN")
        self.assertTrue(item.repair)
        self.assertEqual(doctor._check_killswitch(status, True, [self.update]).level, "FAIL")

    def test_registered_or_running_new_version_is_required(self):
        for key, value in (("running", [self.update]), ("registered", [str(self.new)])):
            with self.subTest(key=key), patch.dict(self.data, {key: value}):
                status = firewall.get_status()
                self.assertFalse(status.active)
                self.assertEqual(doctor._check_killswitch(status, True).level, "FAIL")
                self.assertEqual([spec[2] for spec in status.missing_rule_specs], [self.update])

    def test_new_registration_does_not_close_a_still_protected_old_process(self):
        self.data["registered"] = [str(self.new)]
        status = firewall.get_status()
        self.assertEqual(doctor._check_killswitch(status, True, [self.app]).level, "WARN")
        self.assertEqual(doctor._check_killswitch(status, True, [self.app, self.update]).level, "FAIL")
        self.data["rules"].pop(0)
        self.assertEqual(doctor._check_killswitch(firewall.get_status(), True, [self.app]).level, "FAIL")

    def test_deployment_hint_when_windowsapps_listing_denied(self):
        self.data["deferred"] = [self.old.name, self.new.name, "../other", self.new.name + "/unexpected"]
        with patch.object(Path, "glob", side_effect=PermissionError):
            status = firewall.get_status()
        self.assertTrue(status.active)
        self.assertEqual([spec[2] for spec in status.pending_rule_specs], [self.update])

    def test_new_adapter_and_failed_staging_preserve_live_repair(self):
        def add(command, **kwargs):
            self.assertIn("@('LAN','Wi-Fi')", command)
            if self.update in command:
                return 1, "", "staging failed"
            for rule in self.data["rules"]:
                rule["interfaces"] = ["LAN", "Wi-Fi"]
            return 0, "", ""

        with (patch.object(firewall, "get_physical_adapters", return_value=["LAN", "Wi-Fi"]),
              patch.object(firewall, "run_ps", side_effect=add) as write,
              patch.object(firewall, "_remove_rules", return_value=(0, "", "")) as remove):
            self.assertFalse(firewall.enable_killswitch(automatic=True)[0])
            self.assertTrue(firewall.get_status().active)
            self.assertEqual(write.call_count, 2)
            remove.assert_called_once()
            self.assertNotIn("-notin", remove.call_args.args[0])

    def test_missing_rules_repaired_and_read_back(self):
        rules = self.data["rules"]
        self.data["rules"] = []
        def add(command, **kwargs):
            if self.update in command:
                self.data["rules"].append(self.rule(self.update, ["Any"]))
            else:
                self.data["rules"].extend(rules)
            return 0, "", ""

        with patch.object(firewall, "run_ps", side_effect=add), patch.object(firewall, "_remove_rules") as remove:
            self.assertTrue(firewall.enable_killswitch(automatic=True)[0])
            self.assertFalse(firewall.get_status().needs_maintenance)
            remove.assert_not_called()

    def test_disabled_profile_is_not_repaired_by_writing_rules(self):
        self.data["profiles"][0]["enabled"] = False
        with patch.object(firewall, "run_ps") as write:
            status = firewall.get_status()
            self.assertFalse(status.needs_maintenance)
            self.assertFalse(firewall.enable_killswitch(automatic=True)[0])
            self.assertEqual(doctor._check_killswitch(status, True, [self.app]).level, "FAIL")
            write.assert_not_called()

    def test_unverified_staging_never_claims_success(self):
        with (patch.object(firewall, "run_ps", return_value=(0, "", "")),
              patch.object(firewall.time, "sleep"),
              patch.object(firewall, "_remove_rules", return_value=(0, "", "")) as remove):
            self.assertFalse(firewall.enable_killswitch(automatic=True)[0])
            remove.assert_called_once()
            self.assertTrue(firewall.get_status().active)

    def test_preinstall_adds_only_new_rule_and_keeps_previous_rules(self):
        def add(command, **kwargs):
            self.assertEqual(command.count("New-NetFirewallRule"), 1)
            self.assertIn(self.update, command)
            self.data["rules"].append(self.rule(self.update, ["Any"]))
            return 0, "", ""

        with patch.object(firewall, "run_ps", side_effect=add) as write, patch.object(firewall, "_remove_rules") as remove:
            self.assertTrue(firewall.enable_killswitch(automatic=True)[0])
            self.assertTrue(firewall.enable_killswitch(automatic=True)[0])
            write.assert_called_once()
            remove.assert_not_called()
            self.assertEqual(doctor._check_killswitch(firewall.get_status(), True).level, "PASS")

    def test_no_rule_deletion_on_unknown_registration(self):
        self.data["registered"] = None
        self.data["rules"].append(self.rule(self.update, ["Any"]))
        with patch.object(firewall, "_remove_rules") as remove, patch.object(firewall, "run_ps") as write:
            self.assertEqual(doctor._check_killswitch(firewall.get_status(), True).level, "UNKNOWN")
            self.assertFalse(firewall.enable_killswitch()[0])
            remove.assert_not_called()
            write.assert_not_called()


@unittest.skipUnless(sys.platform == "win32", "Windows firewall")
class MaintenanceTests(unittest.TestCase):
    def setUp(self):
        self.cfg = config.GuardConfig(protection_enabled=True, auto_kill_claude_on_critical=True, alert_sound=False)
        for name, value in (("load_config", self.cfg), ("is_admin", True), ("system_change_lock", nullcontext(True)),
                            ("enable_killswitch", (True, "ok")), ("run_doctor", None),
                            ("kill_claude_desktop", (True, "ok"))):
            p = patch.object(bridge, name, return_value=value)
            self.addCleanup(p.stop)
            setattr(self, name, p.start())
        self.guard = bridge.GuardBridge()

    @staticmethod
    def report(level):
        item = doctor.CheckItem("killswitch", "断网锁", level, "测试")
        state = doctor.QuickStates(claude_proc_count=1, firewall_needs_maintenance=level != "PASS",
                                   firewall_active=level != "FAIL")
        return doctor.DoctorReport("12:00", {"WARN": "yellow", "FAIL": "red", "PASS": "green"}[level],
                                   doctor.ExitInfo(), True, True, states=state, items=[item])

    def test_maintenance_precedes_critical_action(self):
        self.run_doctor.side_effect = [self.report("FAIL"), self.report("PASS")]
        self.assertEqual(self.guard._run_doctor_unlocked().overall, "green")
        self.enable_killswitch.assert_called_once_with([], automatic=True)
        self.kill_claude_desktop.assert_not_called()

    def test_stale_results_cannot_undo_rescue_or_trigger_close(self):
        self.run_doctor.return_value = self.report("FAIL")
        self.load_config.side_effect = [self.cfg, config.GuardConfig()]
        with self.assertRaises(RuntimeError):
            self.guard._run_doctor_unlocked()
        self.enable_killswitch.assert_not_called()
        self.kill_claude_desktop.assert_not_called()

    def test_partial_rescue_disables_maintenance(self):
        steps = [bridge.StepResult("防火墙断网锁", True, "ok"), bridge.StepResult("DNS", False, "failed")]
        with (patch.object(bridge, "run_rescue", return_value=steps), patch.object(bridge, "save_config") as save,
              patch.object(bridge, "get_autostart_enabled", return_value=False)):
            self.run_doctor.return_value = self.report("WARN")
            self.assertFalse(self.guard.run_rescue()["ok"])
            self.assertFalse(save.call_args.args[0].protection_enabled)
            self.guard._run_doctor_unlocked()
        self.enable_killswitch.assert_not_called()

    def test_staged_failure_does_not_close_or_spin_but_new_active_gap_retries(self):
        self.enable_killswitch.return_value = False, "blocked"
        self.run_doctor.return_value = self.report("WARN")
        self.guard._run_doctor_unlocked()
        self.guard._run_doctor_unlocked()
        self.enable_killswitch.assert_called_once()
        self.kill_claude_desktop.assert_not_called()
        self.run_doctor.return_value = self.report("FAIL")
        self.guard._run_doctor_unlocked()
        self.assertEqual(self.enable_killswitch.call_count, 2)
        self.kill_claude_desktop.assert_called_once()

    def test_auto_close_off_and_maintenance_failure(self):
        self.cfg.auto_kill_claude_on_critical = False
        self.run_doctor.return_value = self.report("FAIL")
        self.enable_killswitch.side_effect = OSError("simulated")
        self.assertEqual(self.guard._run_doctor_unlocked().overall, "red")
        self.assertEqual(self.run_doctor.call_count, 2)
        self.kill_claude_desktop.assert_not_called()

    def test_no_auto_writes_without_valid_opt_in_privileges_or_lock(self):
        self.run_doctor.return_value = self.report("WARN")
        self.cfg.protection_enabled = False
        self.guard._run_doctor_unlocked()
        self.cfg.protection_enabled = True
        self.guard._admin = False
        self.guard._run_doctor_unlocked()
        self.guard._admin = True
        self.cfg.config_warning = "backup"
        self.guard._run_doctor_unlocked()
        self.cfg.config_warning = ""
        self.system_change_lock.return_value = nullcontext(False)
        with self.assertRaises(RuntimeError):
            self.guard._run_doctor_unlocked()
        self.enable_killswitch.assert_not_called()
