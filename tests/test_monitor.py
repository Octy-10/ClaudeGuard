import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from guard import bridge, config, doctor, tray


class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.cfg = config.GuardConfig(protection_enabled=True, alert_sound=False)
        self.fast = dict(tun_up=True, route_ok=True, claude_pids=set(), fw_disabled_hint=[], rule_stamp=1)
        self.report = doctor.DoctorReport("12:00", "green", doctor.ExitInfo(), True, True)
        for key, value in (("load_config", self.cfg), ("probe_fast_local_health", self.fast),
                           ("run_doctor", self.report)):
            patcher = patch.object(bridge, key, return_value=value)
            setattr(self, key, patcher.start())
            self.addCleanup(patcher.stop)
        self.guard = bridge.GuardBridge(on_tray_update=Mock(), on_tray_notify=Mock())
        self.guard._watchdog_tick()

    def test_change_invalidates_green_and_burst_coalesces(self):
        guard = self.guard
        for _ in range(20):
            guard._request_recheck("网络变化")
        self.assertIsNone(guard.get_initial_state()["report"])
        self.assertTrue(guard.get_initial_state()["pending_check"])
        guard._watchdog_tick()
        self.assertEqual(self.run_doctor.call_count, 1)
        guard._monitor.changed_at -= 2
        with guard._op_lock:
            guard._watchdog_tick()
        guard._watchdog_tick()
        guard._watchdog_tick()
        self.assertEqual(self.run_doctor.call_count, 2)
        self.assertEqual(guard.get_initial_state()["report"]["overall"], "green")

    def test_inflight_stale_scan_cannot_close_desktop(self):
        self.cfg.auto_kill_claude_on_critical = True
        def changed(cfg):
            self.guard._request_recheck("网络变化")
            report = doctor.DoctorReport("12:01", "red", doctor.ExitInfo(), False, False,
                                         items=[doctor.CheckItem("tun", "TUN", "FAIL", "断开")])
            report.states.claude_proc_count = 1
            return report
        self.run_doctor.side_effect = changed
        with patch.object(bridge, "kill_claude_desktop") as close:
            payload = self.guard.run_doctor()
            self.assertIsNone(payload["report"])
            close.assert_not_called()

    def test_rules_or_new_process_trigger_full_verification(self):
        self.fast["rule_stamp"] = 2
        self.guard._watchdog_tick()
        self.fast["claude_pids"] = {123}
        self.guard._watchdog_tick()
        self.guard._watchdog_tick()
        self.assertEqual(self.run_doctor.call_count, 3)

    def test_proxy_switch_rechecks_without_waiting_for_a_new_adapter(self):
        self.fast["proxy_processes"] = frozenset({"v2rayn.exe", "sing-box.exe"})
        self.guard._watchdog_tick()
        self.fast["proxy_processes"] = frozenset({"verge-mihomo.exe"})
        self.guard._watchdog_tick()
        self.guard._watchdog_tick()
        self.assertEqual(self.run_doctor.call_count, 3)

    def test_stalled_worker_warns_once_and_does_not_duplicate(self):
        guard = self.guard
        guard._watchdog_thread = Mock()
        guard._monitor.heartbeat -= 120
        with patch.object(guard, "_start_worker") as start:
            guard._check_worker()
            guard._check_worker()
            start.assert_not_called()
            self.assertIsNone(guard.get_initial_state()["report"])
            guard._on_tray_notify.assert_called_once()
            guard._watchdog_thread.is_alive.return_value = False
            guard._check_worker()
            start.assert_called_once()
            guard._stop_watchdog()
            guard._check_worker()
            start.assert_called_once()

    def test_resume_notifies_only_on_wake(self):
        wake = Mock()
        icon = tray.SystemTrayIcon("test", Mock(), [], on_resume=wake)
        icon._wnd_proc(0, 0x218, 0x12, 0)
        wake.assert_called_once()

    def test_time_asleep_is_not_a_hung_worker(self):
        self.guard._watchdog_thread = Mock()
        self.guard._monitor.heartbeat -= 600
        self.guard._on_resume()
        self.guard._check_worker()
        self.guard._on_tray_notify.assert_not_called()
        self.assertTrue(self.guard.get_initial_state()["pending_check"])

    def test_audit_write_failure_does_not_suppress_diagnosis(self):
        self.guard._audit = Mock()
        self.guard._audit.record_report.side_effect = PermissionError()
        result = self.guard.run_doctor()
        self.assertEqual(result["report"]["overall"], "green")
        self.assertIsNone(self.guard._audit)

    def test_purity_drops_result_after_network_switch(self):
        def switched(port):
            self.guard._on_resume()
            return Mock(ip="192.0.2.1")
        with patch.object(bridge, "check_probe_route", return_value=""), \
                patch.object(bridge, "run_purity_check", side_effect=switched):
            self.assertFalse(self.guard.check_ip_purity()["ok"])
            self.assertIsNone(self.guard._last_purity)

    def test_private_audit_is_rotated_and_deduplicated(self):
        from guard.audit import AuditLog
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "events.jsonl"
            audit = AuditLog(path)
            report = self.report
            report.overall = "yellow"
            report.items.append(doctor.CheckItem("dns_lock", "DNS", "WARN", "IP 192.0.2.1", "private"))
            audit.record_report(report)
            audit.record_report(report)
            text = path.read_text(encoding="utf-8")
            self.assertEqual(len(text.splitlines()), 1)
            self.assertIn("dns_lock", text)
            self.assertNotIn("192.0.2.1", text)
            self.assertNotIn("private", text)
            audit.limit = 1
            report.overall = "green"
            report.items.clear()
            audit.record_report(report)
            self.assertTrue(path.with_suffix(".jsonl.1").exists())
            self.assertIn("green", path.read_text(encoding="utf-8"))

    def test_windows_network_events_filter_parameter_noise(self):
        from guard import windows_events

        notify = Mock()
        on_param = Mock()
        events = windows_events.NetworkEvents(notify, on_param)

        events._on_interface_change(None, None, windows_events.MIB_PARAMETER_NOTIFICATION)
        notify.assert_not_called()
        on_param.assert_called_once_with()

        on_param.reset_mock()
        events._on_address_change(None, None, windows_events.MIB_PARAMETER_NOTIFICATION)
        events._on_interface_change(None, None, 3)  # MibInitialNotification
        events._on_address_change(None, None, 3)
        notify.assert_not_called()
        on_param.assert_not_called()

        for ntype in (windows_events.MIB_ADD_INSTANCE, windows_events.MIB_DELETE_INSTANCE):
            events._on_interface_change(None, None, ntype)
            events._on_address_change(None, None, ntype)
        self.assertEqual(notify.call_count, 4)
        notify.assert_called_with("网络接口或地址发生变化")

    def test_parameter_wake_does_not_invalidate_green_when_fast_state_unchanged(self):
        guard = self.guard
        self.assertEqual(self.run_doctor.call_count, 1)
        guard._monitor.wake.clear()

        guard._wake_fast_check()
        self.assertTrue(guard._monitor.wake.is_set())
        self.assertFalse(guard.get_initial_state()["pending_check"])
        self.assertEqual(guard.get_initial_state()["report"]["overall"], "green")

        guard._watchdog_tick()
        self.assertEqual(self.run_doctor.call_count, 1)
        self.assertEqual(guard.get_initial_state()["report"]["overall"], "green")

        self.fast["route_ok"] = False
        guard._wake_fast_check()
        guard._watchdog_tick()
        self.assertEqual(self.run_doctor.call_count, 2)
