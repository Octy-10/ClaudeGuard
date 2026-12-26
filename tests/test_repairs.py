import sys
import unittest
from contextlib import nullcontext
from unittest.mock import patch

from guard import bridge, config, doctor


@unittest.skipUnless(sys.platform == "win32", "Windows system repairs")
class RepairTests(unittest.TestCase):
    def setUp(self):
        def mock(name, **kwargs):
            p = patch.object(bridge, name, **kwargs)
            self.addCleanup(p.stop)
            return p.start()

        mock("load_config", side_effect=config.GuardConfig)
        mock("is_admin", return_value=True)
        mock("get_autostart_enabled", return_value=False)
        mock("system_change_lock", return_value=nullcontext(True))
        self.save = mock("save_config")
        self.scan = mock("run_doctor")
        self.fw = mock("enable_killswitch", return_value=(True, "ok"))
        self.dns = mock("lock_physical_dns", return_value=(True, "ok"))
        self.ipv6 = mock("disable_physical_ipv6", return_value=(True, "ok"))
        self.rtc = mock("enable_webrtc_policies", return_value=(True, "ok"))
        self.guard = bridge.GuardBridge()
        self.guard._monitor.accept(0)
        self.status = doctor.KillSwitchStatus(False, 0, True, [], ["LAN"], [])
        self.guard._last_report = self.report(
            doctor._check_killswitch(self.status, expected=True),
            doctor._evaluate_physical_dns([dict(name="LAN", servers=["192.168.0.1"])], set())[0],
            doctor._evaluate_ipv6([dict(ipv6=True)], None)[0],
            doctor._check_webrtc(doctor.WebRtcPolicyState(False, True, True, {}))[0],
            doctor.CheckItem("timezone", "时区", "INFO", "仅参考"),
            doctor.CheckItem("tun", "TUN", "WARN", "手动处理"),
        )

    @staticmethod
    def report(*items):
        return doctor.DoctorReport("12:00", "yellow", doctor.ExitInfo(), True, True, items=list(items))

    def test_single_only_applies_requested_item(self):
        self.scan.return_value = self.report(doctor.CheckItem("dns_lock", "DNS", "PASS", "ok"),
                                             doctor.CheckItem("tun", "TUN", "WARN", "手动处理"))
        result = self.guard.repair_issues(["dns_lock"])
        self.assertTrue(result["ok"])
        self.dns.assert_called_once_with()
        self.assertFalse(self.fw.called or self.ipv6.called or self.rtc.called or self.save.called)
        self.assertFalse(self.guard.repair_issues(["dns_lock"])["ok"])
        self.dns.assert_called_once()

    def test_batch_continues_after_error_and_persists_firewall(self):
        self.dns.side_effect = OSError("busy")
        self.scan.return_value = self.guard._last_report
        result = self.guard.repair_issues(["dns_lock", "killswitch", "webrtc", "ipv6"])
        self.assertFalse(result["ok"])
        self.assertIn("DNS", result["message"])
        self.assertTrue(self.save.call_args.args[0].protection_enabled)
        for op in (self.fw, self.dns, self.ipv6, self.rtc, self.scan):
            op.assert_called_once()

    def test_no_changes_for_invalid_stale_or_unauthorized_requests(self):
        for ids in (None, [], "dns_lock", [{}], ["dns_lock"] * 2, ["dns_lock", "tun"],
                    ["timezone"], ["kill_claude_app"]):
            self.assertFalse(self.guard.repair_issues(ids)["ok"])
        self.guard._admin = False
        self.assertFalse(self.guard.repair_issues(["dns_lock"])["ok"])
        self.guard._admin = True
        self.guard._monitor.request("网卡变更")
        self.assertFalse(self.guard.repair_issues(["dns_lock"])["ok"])
        self.assertFalse(self.dns.called or self.save.called or self.scan.called)

    def test_only_actionable_findings_offer_repair(self):
        self.status.disabled_profiles = ["Public"]
        undiscovered = doctor.KillSwitchStatus(True, 2, True, [], ["LAN"], [])
        for item in (doctor._check_killswitch(self.status, expected=True),
                     doctor._check_killswitch(undiscovered, running_apps=[r"C:\custom\Claude.exe"]),
                     doctor._evaluate_physical_dns([], set())[0],
                     doctor._evaluate_ipv6([dict(ipv6=False)], "2001:db8::1")[0],
                     doctor._evaluate_ipv6([], None)[0]):
            self.assertFalse(item.repair)

    def test_network_changes_during_recheck_invalidate_success(self):
        def scan(_cfg):
            self.guard._monitor.request("网卡变化")
            return self.report(doctor.CheckItem("dns_lock", "DNS", "PASS", "ok"))

        self.scan.side_effect = scan
        result = self.guard.repair_issues(["dns_lock"])
        self.assertFalse(result["ok"])
        self.assertIsNone(result["report"])
        self.assertIn("复检", result["message"])

    def test_proxy_ipv6_is_reference_after_physical_binding_disabled(self):
        report = self.report(doctor._evaluate_ipv6([dict(ipv6=False)], "2001:db8::1", doctor.TUN_PATH)[0])
        report.states.ipv6_physical_disabled = True
        self.scan.return_value = report
        self.assertTrue(self.guard.repair_issues(["ipv6"])["ok"])

    def test_unverified_changes_are_never_reported_as_success(self):
        original = self.guard._last_report
        for after in (original, self.report(), RuntimeError("offline")):
            with self.subTest(after=type(after)):
                self.guard._last_report = original
                self.scan.side_effect = [after]
                self.assertFalse(self.guard.repair_issues(["webrtc"])["ok"])
        self.assertEqual(self.rtc.call_count, 3)
