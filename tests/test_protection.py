import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from guard import bridge, config, doctor, firewall, probe


class ProtectionTests(unittest.TestCase):
    def test_proxy_ipv6_does_not_prove_a_physical_leak(self):
        for path in (doctor.PROBE_PATH, doctor.TUN_PATH):
            for enabled, level in ((False, "INFO"), (True, "WARN"), (None, "UNKNOWN")):
                with self.subTest(enabled=enabled, path=path):
                    states = [{"name": "LAN", "ipv6": enabled}]
                    self.assertEqual(doctor._evaluate_ipv6(states, "2001:db8::2", path)[0].level, level)
        connection = {"remote": "2606:4700:4700::1111", "kind": "physical"}
        self.assertEqual(doctor._check_connections([connection], True).level, "FAIL")

    def test_desktop_update_needs_coverage_for_the_running_binary(self):
        fw = firewall.KillSwitchStatus(True, 3, True, [], ["Wi-Fi"], [],
                                       claude_apps=[r"C:\old\claude.exe"])
        self.assertEqual(doctor._check_killswitch(fw, True, [r"C:\new\Claude.exe"]).level, "FAIL")
        self.assertEqual(doctor._check_killswitch(fw, True, [r"C:\OLD\Claude.exe"]).level, "PASS")
        fw.error = "timeout"
        self.assertEqual(doctor._check_killswitch(fw, True, [r"C:\new\Claude.exe"]).level, "UNKNOWN")

    def test_udp_bindings_alone_never_trigger_a_critical_alert(self):
        self.assertEqual(doctor._check_udp(["physical"]).level, "INFO")
        self.assertIn("物理网卡", doctor._check_udp(["physical"]).summary)
        self.assertIn("无法", doctor._check_udp(None).summary)

    def test_dns_route_does_not_assume_configured_dns_is_tunneled(self):
        nics = [{"name": "Wi-Fi", "status": "Up", "servers": ["1.1.1.1", "8.8.8.8"]}]
        with patch.object(doctor, "best_interface", side_effect=[3, 4]):
            item, locked, _ = doctor._evaluate_physical_dns(nics, {3})
        self.assertTrue(locked)
        self.assertIn("1/2", item.detail)

    def test_valid_legacy_config_is_recoverable_before_first_save(self):
        with tempfile.TemporaryDirectory() as root, patch.object(config, "STATE_DIR", Path(root)), \
                patch.object(config, "CONFIG_FILE", Path(root) / "config.json"):
            config.CONFIG_FILE.write_text('{"protection_enabled":true}', encoding="utf-8")
            self.assertTrue(config.load_config(seed_snapshot=True).protection_enabled)
            config.CONFIG_FILE.write_text("{bad", encoding="utf-8")
            self.assertTrue(config.load_config().protection_enabled)

    def test_optional_probe_is_not_mandatory_for_a_healthy_windows_tun(self):
        cfg = {"mode": "rule", "ipv6": False, "dns": {"enable": True, "ipv6": False},
               "tun": {"enable": True, "auto-route": True, "strict-route": True}}
        with patch.object(doctor, "read_config", return_value=cfg):
            self.assertEqual(doctor._audit_clash_verge_config().level, "INFO")
            self.assertTrue(doctor.check_probe_route())
            cfg["proxy-groups"] = [{"name": "Guard-Probe"}]
            self.assertEqual(doctor._audit_clash_verge_config().level, "WARN")

    def test_unreadable_adapters_are_not_reported_as_disconnected(self):
        from guard.sysutil import run_ps_json
        def simulate(command, **kwargs):
            fixture = "function Get-NetAdapter { throw 'denied' };"
            return run_ps_json(fixture + command, **kwargs)
        with patch.object(probe, "run_ps_json", side_effect=simulate):
            self.assertTrue(probe.probe_system_snapshot().get("error"))

    def test_verified_tunnel_binds_each_address_family_before_connecting(self):
        from guard import routes
        for ip, family, level, expected in (
            ("1.1.1.1", socket.AF_INET, socket.IPPROTO_IP, bytes([0, 0, 0, 3])),
            ("2606:4700:4700::1111", socket.AF_INET6, socket.IPPROTO_IPV6, bytes([3, 0, 0, 0])),
        ):
            with patch.object(routes, "active_tuns", return_value={3: "TUN"}), \
                    patch.object(routes, "best_interface", return_value=3), \
                    patch.object(socket, "getaddrinfo", return_value=[(family, 1, 6, "", (ip, 443))]), \
                    patch.object(socket, "socket") as create:
                conn = routes.connect_tun(("example.invalid", 443), 2)
                self.assertIs(conn, create.return_value)
                conn.setsockopt.assert_called_once_with(level, 31, expected)
                conn.connect.assert_called_once_with((ip, 443))

    def test_missing_rules_when_enabled_is_critical_but_query_failure_is_unknown(self):
        fw = firewall.KillSwitchStatus(False, 0, True, [], ["Wi-Fi"], [])
        self.assertEqual(doctor._check_killswitch(fw, expected=True).level, "FAIL")
        self.assertEqual(doctor._check_killswitch(fw).level, "WARN")
        fw.error = "timeout"
        self.assertEqual(doctor._check_killswitch(fw, expected=True).level, "UNKNOWN")

    def test_bad_config_uses_last_saved_state_and_warns(self):
        with tempfile.TemporaryDirectory() as root, patch.object(config, "STATE_DIR", Path(root)), \
                patch.object(config, "CONFIG_FILE", Path(root) / "config.json"):
            config.CONFIG_FILE.write_text("{bad", encoding="utf-8")
            self.assertTrue(config.load_config().config_warning)
            saved = config.GuardConfig(monitored_probe_ip="192.0.2.1", protection_enabled=True)
            config.save_config(saved)
            config.CONFIG_FILE.write_text('{"protection_enabled":"false"}', encoding="utf-8")
            recovered = config.load_config()
            self.assertTrue(recovered.config_warning)
            self.assertTrue(recovered.protection_enabled)
            self.assertEqual(recovered.monitored_probe_ip, saved.monitored_probe_ip)
            self.assertNotIn("config_warning", config.CONFIG_FILE.with_suffix(".last-good.json").read_text())

    def test_same_fault_retries_are_bounded_and_relaunch_is_checked(self):
        cfg = config.GuardConfig(auto_kill_claude_on_critical=True, alert_sound=False)
        notify = Mock()
        with patch.object(bridge, "load_config", return_value=cfg), \
                patch.object(bridge, "kill_claude_desktop", return_value=(False, "failed")) as close:
            guard = bridge.GuardBridge(on_tray_notify=notify)
            report = doctor.DoctorReport("12:00", "red", doctor.ExitInfo(), False, False,
                                         items=[doctor.CheckItem("tun", "TUN", "FAIL", "offline")])
            report.states.claude_proc_count = 1
            for _ in range(5):
                guard._sync_tray(report)
            self.assertEqual(close.call_count, 3)
            self.assertEqual(sum(c.args[1] == "TUN: offline" for c in notify.call_args_list), 1)
            report.states.claude_proc_count = 0
            guard._sync_tray(report)
            report.states.claude_proc_count = 1
            guard._sync_tray(report)
            self.assertEqual(close.call_count, 4)

    def test_observed_desktop_routes(self):
        self.assertEqual(doctor._check_connections([], False).level, "INFO")
        self.assertEqual(doctor._check_connections(None, True).level, "UNKNOWN")
        self.assertEqual(doctor._check_connections([{"remote": "127.0.0.1", "kind": "other"}], True).level, "INFO")
        self.assertEqual(doctor._check_connections([{"remote": "1.1.1.1", "kind": "physical"}], True).level, "FAIL")
        self.assertEqual(doctor._check_connections([{"remote": "1.1.1.1", "kind": "tun"}], True).level, "PASS")

    def test_direct_probe_rejects_non_tunnel_before_connect(self):
        from guard import routes
        with patch.object(routes, "active_tuns", return_value={3: "TUN"}), \
                patch.object(routes, "best_interface", return_value=4), \
                patch.object(socket, "getaddrinfo", return_value=[(socket.AF_INET, 1, 6, "", ("1.1.1.1", 443))]), \
                patch.object(socket, "socket") as create:
            with self.assertRaises(OSError):
                routes.connect_tun(("example.invalid", 443), 2)
            create.assert_not_called()

    def test_bad_sample_route_blocks_public_probe_and_keeps_clash_warning(self):
        snapshot = {"procs": ["clash-verge.exe", "verge-mihomo.exe"], "tuns": [{"name": "Tailscale", "status": "Up"}]}
        with (
            patch.object(doctor, "_probe_system_snapshot", return_value=snapshot),
            patch.object(doctor, "get_firewall_status", return_value=firewall.KillSwitchStatus(False, 0, True, [], [], [])),
            patch.object(doctor, "get_webrtc_policy_state", return_value=Mock()),
            patch.object(doctor, "get_current_windows_timezone", return_value="UTC"),
            patch.object(doctor, "_check_old_hklm_run", return_value=False),
            patch.object(doctor, "CLASH_VERGE_RUNTIME_YAML", Path(__file__)),
            patch.object(doctor, "_audit_clash_verge_config", return_value=doctor.CheckItem("clash_config", "Clash", "WARN", "invalid")),
            patch.object(doctor, "tun_route_verified", return_value=False),
            patch.object(doctor, "query_exit_info") as query,
            patch.object(doctor, "_probe_ipv6_egress") as ipv6,
        ):
            report = doctor.run_doctor(config.GuardConfig())
        query.assert_not_called()
        ipv6.assert_not_called()
        levels = {i.id: i.level for i in report.items}
        self.assertEqual(levels["clash_config"], "WARN")
        self.assertEqual(levels["tun"], "UNKNOWN")
        self.assertNotEqual(report.overall, "green")
