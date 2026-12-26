import ctypes
import ssl
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch

from guard import bridge, config, doctor, firewall, hardening, net, probe, purity, ui


class UniversalTunTests(unittest.TestCase):
    def test_tun_regex_matches_universal_clients_and_excludes_teredo(self):
        for name, desc in (
            ("FlClash", "Wintun Userspace Tunnel"),
            ("sing-tun", "sing-box tun"),
            ("v2rayN-TUN", "Wintun Userspace Tunnel"),
            ("WireGuard Tunnel", "WireGuard Tunnel"),
            ("tun0", "TAP-Windows Adapter V9"),
            ("CloudflareWARP", "CloudflareWARP"),
        ):
            self.assertTrue(
                probe._TUN_NAME_RE.search(name) or probe._TUN_DESC_RE.search(desc),
                f"Expected TUN match for {name}/{desc}",
            )
        for bad_name, bad_desc in (
            ("Teredo Tunneling Pseudo-Interface", ""),
            ("vEthernet (Default Switch)", "Hyper-V Virtual Ethernet Adapter"),
            ("WLAN", "Intel(R) Wi-Fi 6E AX211 160MHz"),
        ):
            excluded = probe._TUN_EXCLUDE_RE.search(bad_name) or probe._TUN_EXCLUDE_RE.search(bad_desc)
            matched = probe._TUN_NAME_RE.search(bad_name) or probe._TUN_DESC_RE.search(bad_desc)
            self.assertTrue(excluded or not matched, f"Unexpected TUN match for {bad_name}/{bad_desc}")

    def test_net_direct_tun_transport_uses_target_host_and_ssl_context(self):
        with patch.object(net.http.client, "HTTPSConnection") as connect:
            connection = connect.return_value
            response = connection.getresponse.return_value.__enter__.return_value
            response.status = 200
            response.read.return_value = b'{"ip":"198.51.100.9"}'
            data, err = net.fetch_ip_info(None)
            self.assertEqual(err, "")
            self.assertEqual(data["ip"], "198.51.100.9")
            connect.assert_called_once()
            self.assertEqual(connect.call_args.args, ("ipapi.co", 443))
            self.assertIsInstance(connect.call_args.kwargs["context"], ssl.SSLContext)
            connection.set_tunnel.assert_not_called()

    def test_doctor_runs_all_green_in_universal_tun_mode_without_clash(self):
        snapshot = {
            "procs": ["v2rayn.exe", "xray.exe"],
            "claude_procs": 0,
            "tuns": [{"name": "sing-tun", "status": "Up", "desc": "sing-box tun"}],
            "ipv6": [{"name": "WLAN", "status": "Up", "ipv6": False}],
            "dns": [{"name": "WLAN", "status": "Up", "servers": ["1.1.1.1", "8.8.8.8"]}],
            "old_svc": "",
        }
        fw_ok = firewall.KillSwitchStatus(
            True, 2, True, [], ["WLAN"], [],
            verified_rule_ids=["r1", "r2"],
            claude_apps=[r"C:\Apps\Claude.exe"],
        )
        rtc_ok = hardening.WebRtcPolicyState(True, True, False, {}, False, True, True)
        exit_ok = doctor.ExitInfo(
            ip="198.51.100.9",
            country="United States",
            country_code="US",
            timezone="America/Los_Angeles",
            path=doctor.TUN_PATH,
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            missing_yaml = Path(tmpdir) / "missing-clash.yaml"
            with (
                patch.object(doctor, "CLASH_VERGE_RUNTIME_YAML", missing_yaml),
                patch.object(doctor, "_probe_system_snapshot", return_value=snapshot),
                patch.object(doctor, "tun_route_verified", return_value=True),
                patch.object(doctor, "get_firewall_status", return_value=fw_ok),
                patch.object(doctor, "get_webrtc_policy_state", return_value=rtc_ok),
                patch.object(doctor, "get_current_windows_timezone", return_value="China Standard Time"),
                patch.object(doctor, "_check_old_hklm_run", return_value=False),
                patch.object(doctor, "query_exit_info", return_value=exit_ok) as q_exit,
                patch.object(doctor, "_probe_ipv6_egress", return_value="") as q_v6,
            ):
                report = doctor.run_doctor(config.GuardConfig())

        q_exit.assert_called_once_with(None, doctor.TUN_PATH)
        q_v6.assert_called_once_with(None)
        self.assertEqual(report.overall, "green")
        self.assertFalse(report.states.timezone_matched)
        self.assertEqual(next(i.level for i in report.items if i.id == "timezone"), "INFO")
        self.assertTrue(report.tun_up)
        self.assertEqual(report.exit_info.path, doctor.TUN_PATH)
        self.assertFalse(any(i.id == "clash_config" for i in report.items))

    def test_timezone_is_optional_even_when_unknown_or_unmapped(self):
        for current, target, matched in (
            ("Pacific Standard Time", "America/Los_Angeles", True),
            ("China Standard Time", "America/Los_Angeles", False),
            ("未知", "America/Los_Angeles", False),
            ("China Standard Time", "", False),
            ("China Standard Time", "Europe/Brussels", False),
            ("", "", False),
        ):
            with self.subTest(current=current, target=target):
                item, _, actual = doctor._check_timezone(current, target)
                self.assertEqual(item.level, "INFO")
                self.assertEqual(actual, matched)

    def test_monitored_exit_ip_drift_is_fail_red_alert(self):
        exit_info = doctor.ExitInfo(ip="203.0.113.8", country_code="JP", country="Japan", path=doctor.TUN_PATH)
        cfg = config.GuardConfig(monitored_probe_ip="198.51.100.9")
        item = doctor._check_exit_ip(exit_info, cfg)
        self.assertEqual(item.level, "FAIL")
        self.assertIn("漂移", item.summary)

    def test_conflict_detection_allows_single_proxy_suite_and_flags_multi_or_accelerator(self):
        self.assertEqual(doctor._check_conflicts({"flclash.exe"}, "", False).level, "PASS")
        self.assertEqual(doctor._check_conflicts({"v2rayn.exe", "xray.exe"}, "", False).level, "PASS")
        self.assertEqual(doctor._check_conflicts({"v2rayn.exe", "xray.exe", "sing-box.exe"}, "", False).level, "PASS")
        self.assertEqual(doctor._check_conflicts({"clash-verge.exe", "verge-mihomo.exe"}, "", False).level, "PASS")
        self.assertEqual(doctor._check_conflicts({"clash-verge.exe", "verge-mihomo.exe", "sing-box.exe"}, "", False).level, "WARN")
        self.assertEqual(doctor._check_conflicts({"xray.exe", "sing-box.exe"}, "", False).level, "WARN")
        self.assertEqual(doctor._check_conflicts({"v2rayn.exe", "flclash.exe"}, "", False).level, "WARN")
        self.assertEqual(doctor._check_conflicts({"uu.exe", "flclash.exe"}, "", False).level, "WARN")

    def test_purity_uses_universal_tun_when_clash_probe_absent(self):
        with (
            patch.object(bridge, "check_probe_route", return_value="missing clash"),
            patch.object(bridge, "tun_route_verified", return_value=True),
            patch.object(purity, "_fetch_ippure", return_value=({"ip": "198.51.100.9", "fraudScore": 5}, "")) as ip_score,
            patch.object(purity, "fetch_ip_info", return_value=({"ip": "198.51.100.9"}, "")) as ip_info,
        ):
            res = bridge.GuardBridge().check_ip_purity()
        self.assertTrue(res["ok"])
        self.assertEqual(res["purity"]["path"], doctor.TUN_PATH)
        ip_score.assert_called_once_with(None)
        ip_info.assert_called_once_with(None)

    def test_ui_passes_icon_to_webview_start(self):
        fake_window = MagicMock()
        fake_tray = Mock()
        with (
            patch.object(ui, "SystemTrayIcon", return_value=fake_tray),
            patch.object(ui.webview, "create_window", return_value=fake_window),
            patch.object(ui.webview, "start") as start_mock,
            patch.object(bridge.GuardBridge, "_start_watchdog"),
            patch.object(ui, "is_admin", return_value=False),
        ):
            app_ui = ui.GuardApp()
            app_ui.run()
        start_mock.assert_called_once()
        self.assertEqual(start_mock.call_args.kwargs["icon"], str(ui.ICON_FILE))

    def test_frameless_nccalcsize_zero_borders_and_clamps_maximized_workarea(self):
        params = ui._NCCALCSIZE_PARAMS()
        params.rgrc[0] = ui._RECT(100, 120, 1000, 720)
        lparam = ctypes.addressof(params)

        with patch.object(ui._user32, "IsZoomed", return_value=False):
            ret = ui._frameless_subclass_proc(1, ui.WM_NCCALCSIZE, 1, lparam, 1, 0)
        self.assertEqual(ret, 0)
        self.assertEqual((params.rgrc[0].left, params.rgrc[0].top, params.rgrc[0].right, params.rgrc[0].bottom), (100, 120, 1000, 720))

        def fill_monitor(_mon, info_ptr):
            info = ctypes.cast(info_ptr, ctypes.POINTER(ui._MONITORINFO)).contents
            info.rcWork = ui._RECT(0, 0, 1920, 1032)
            return True

        with (
            patch.object(ui._user32, "IsZoomed", return_value=True),
            patch.object(ui._user32, "MonitorFromWindow", return_value=99),
            patch.object(ui._user32, "GetMonitorInfoW", side_effect=fill_monitor),
        ):
            ret_zoom = ui._frameless_subclass_proc(1, ui.WM_NCCALCSIZE, 1, lparam, 1, 0)
        self.assertEqual(ret_zoom, 0)
        self.assertEqual((params.rgrc[0].left, params.rgrc[0].top, params.rgrc[0].right, params.rgrc[0].bottom), (0, 0, 1920, 1032))

    def test_show_window_uses_sw_restore_without_forcing_normal_state(self):
        app_ui = object.__new__(ui.GuardApp)
        app_ui._window = Mock()
        app_ui._window.native.Handle.ToInt64.return_value = 12345
        app_ui._force_quit = False
        with (
            patch.object(ui._user32, "IsWindowVisible", return_value=True),
            patch.object(ui._user32, "IsIconic", return_value=True),
            patch.object(ui._user32, "ShowWindow", return_value=True) as sw_mock,
            patch.object(ui._user32, "BringWindowToTop", return_value=True),
            patch.object(ui._user32, "SetForegroundWindow", return_value=True),
        ):
            app_ui._show_native()
        app_ui._window.restore.assert_not_called()
        app_ui._window.native.Show.assert_not_called()
        self.assertEqual(sw_mock.call_args.args[1], ui.SW_RESTORE)

    def test_window_command_posts_syscommand_for_native_animations(self):
        app_ui = object.__new__(ui.GuardApp)
        app_ui._window = Mock()
        app_ui._window.native.Handle.ToInt64.return_value = 12345
        with (
            patch.object(ui._user32, "IsZoomed", side_effect=[False, False, True]),
            patch.object(ui._user32, "PostMessageW", return_value=True) as post_mock,
        ):
            self.assertFalse(app_ui.window_command("minimize"))
            self.assertTrue(app_ui.window_command("maximize"))
            self.assertFalse(app_ui.window_command("maximize"))
        cmds = [c.args[1:] for c in post_mock.call_args_list]
        self.assertEqual(
            cmds,
            [
                (ui.WM_SYSCOMMAND, ui.SC_MINIMIZE, 0),
                (ui.WM_SYSCOMMAND, ui.SC_MAXIMIZE, 0),
                (ui.WM_SYSCOMMAND, ui.SC_RESTORE, 0),
            ],
        )

    def test_icon_ico_uses_standard_dib_entries_for_small_sizes_and_png_for_256(self):
        data = ui.ICON_FILE.read_bytes()
        reserved, typ, count = struct.unpack_from("<HHH", data, 0)
        self.assertEqual((reserved, typ, count), (0, 1, 7))
        seen_sizes = []
        for idx in range(count):
            w, h, _, _, planes, bpp, sz, off = struct.unpack_from("<BBBBHHII", data, 6 + idx * 16)
            size = 256 if w == 0 else w
            self.assertEqual(w, h)
            self.assertEqual(planes, 1)
            self.assertEqual(bpp, 32)
            payload = data[off : off + sz]
            if size < 256:
                self.assertEqual(struct.unpack_from("<IiiHH", payload, 0), (40, size, size * 2, 1, 32))
            else:
                self.assertTrue(payload.startswith(b"\x89PNG"))
            seen_sizes.append(size)
        self.assertEqual(seen_sizes, [16, 24, 32, 48, 64, 128, 256])

    def test_set_app_user_model_id_skips_when_frozen_and_applies_in_source_mode(self):
        with (
            patch.object(ui, "sys", Mock(frozen=True)),
            patch.object(ui.ctypes, "WinDLL") as windll_mock,
        ):
            ui._set_app_user_model_id()
        windll_mock.assert_not_called()

        with (
            patch.object(ui, "sys", Mock(frozen=False)),
            patch.object(ui.ctypes, "WinDLL") as windll_mock,
        ):
            ui._set_app_user_model_id()
        windll_mock.assert_called_once_with("shell32")
        windll_mock.return_value.SetCurrentProcessExplicitAppUserModelID.assert_called_once_with(
            ui.APP_USER_MODEL_ID
        )

    def test_apply_window_icon_sets_both_wm_seticon_and_class_icons(self):
        with (
            patch.object(ui._user32, "GetSystemMetrics", side_effect=[32, 16]),
            patch.object(ui._user32, "LoadImageW", side_effect=[1001, 1002]),
            patch.object(ui._user32, "SendMessageW", return_value=0) as send_mock,
            patch.object(ui, "_set_class_long_ptr", return_value=0) as cls_mock,
        ):
            icons = ui._apply_window_icon(12345, native_form=None)
        self.assertEqual(icons, [1001, 1002])
        self.assertEqual(
            [c.args for c in send_mock.call_args_list],
            [
                (12345, ui.WM_SETICON, ui.ICON_BIG, 1001),
                (12345, ui.WM_SETICON, ui.ICON_SMALL, 1002),
            ],
        )
        self.assertEqual(
            [c.args for c in cls_mock.call_args_list],
            [
                (12345, ui.GCLP_HICON, 1001),
                (12345, ui.GCLP_HICONSM, 1002),
            ],
        )

    def test_window_resize_posts_nclbuttondown_with_cursor_lparam(self):
        app_ui = object.__new__(ui.GuardApp)
        app_ui._window = Mock()
        app_ui._window.native.Handle.ToInt64.return_value = 12345
        app_ui._window.native.InvokeRequired = False

        def fake_cursor(pt_ptr):
            pt = ctypes.cast(pt_ptr, ctypes.POINTER(ui.wintypes.POINT)).contents
            pt.x = 640
            pt.y = 480
            return True

        with (
            patch.object(ui._user32, "IsZoomed", return_value=False),
            patch.object(ui._user32, "GetCursorPos", side_effect=fake_cursor),
            patch.object(ui._user32, "ReleaseCapture", return_value=True) as rel_mock,
            patch.object(ui._user32, "PostMessageW", return_value=True) as post_mock,
        ):
            self.assertTrue(app_ui.window_resize("bottom-right"))
        rel_mock.assert_called_once_with()
        post_mock.assert_called_once()
        hwnd_arg, msg_arg, wparam_arg, lparam_arg = post_mock.call_args.args
        self.assertEqual(hwnd_arg.value, 12345)
        self.assertEqual((msg_arg, wparam_arg, lparam_arg), (ui.WM_NCLBUTTONDOWN, 17, (480 << 16) | 640))

        with (
            patch.object(ui._user32, "IsZoomed", return_value=True),
            patch.object(ui._user32, "ReleaseCapture") as rel_zoomed,
            patch.object(ui._user32, "PostMessageW") as post_zoomed,
        ):
            self.assertFalse(app_ui.window_resize("left"))
            self.assertFalse(app_ui.window_resize("invalid-edge"))
        rel_zoomed.assert_not_called()
        post_zoomed.assert_not_called()

    def test_chinese_localization_helpers_and_doctor_labels(self):
        self.assertEqual(config.format_timezone_zh("America/Chicago"), "美国中部时间 · 芝加哥 (UTC-6)")
        self.assertEqual(config.format_timezone_zh("America/Los_Angeles"), "美国太平洋时间 · 洛杉矶 (UTC-8)")
        self.assertEqual(config.format_timezone_zh("China Standard Time"), "北京时间 (UTC+8)")
        self.assertEqual(config.format_timezone_zh("Pacific Standard Time"), "美国太平洋时间 (UTC-8)")
        self.assertEqual(config.format_timezone_zh("Europe/Brussels"), "欧洲/Brussels")

        self.assertEqual(config.format_country_zh("US", "United States"), "美国")
        self.assertEqual(config.format_country_zh("jp", "Japan"), "日本")
        self.assertEqual(config.format_country_zh("ZZ", "Atlantis"), "Atlantis")

        tz_mismatch, expected_tz, matched = doctor._check_timezone("China Standard Time", "America/Los_Angeles")
        self.assertFalse(matched)
        self.assertEqual(expected_tz, "Pacific Standard Time")
        self.assertIn("北京时间", tz_mismatch.summary)
        self.assertIn("美国太平洋时间", tz_mismatch.summary)
        self.assertNotIn("China Standard Time", tz_mismatch.summary)

        exit_item = doctor._check_exit_ip(
            doctor.ExitInfo(ip="107.211.186.245", country="United States", country_code="US", path=doctor.TUN_PATH),
            config.GuardConfig(),
        )
        self.assertEqual(exit_item.summary, "当前出口为 107.211.186.245（美国）")
        self.assertNotIn("United States", exit_item.summary)

        snapshot = {
            "procs": ["v2rayn.exe", "xray.exe"],
            "claude_procs": 0,
            "tuns": [{"name": "sing-tun", "status": "Up", "desc": "sing-box tun"}],
            "ipv6": [{"name": "WLAN", "status": "Up", "ipv6": False}],
            "dns": [{"name": "WLAN", "status": "Up", "servers": ["1.1.1.1"]}],
            "old_svc": "",
        }
        fw_ok = firewall.KillSwitchStatus(True, 2, True, [], ["WLAN"], [], verified_rule_ids=["r1"], claude_apps=[r"C:\Apps\Claude.exe"])
        rtc_ok = hardening.WebRtcPolicyState(True, True, False, {}, False, True, True)
        with patch.object(doctor, "fetch_ip_info", return_value=({
            "ip": "107.211.186.245",
            "country_name": "United States",
            "country_code": "US",
            "timezone": "America/Chicago",
        }, "")):
            exit_info = doctor.query_exit_info(None, doctor.TUN_PATH)
        self.assertEqual(exit_info.timezone, "America/Chicago")
        self.assertEqual(exit_info.timezone_label, "美国中部时间 · 芝加哥 (UTC-6)")

        with (
            patch.object(doctor, "CLASH_VERGE_RUNTIME_YAML", Path(r"C:\nonexistent\clash.yaml")),
            patch.object(doctor, "_probe_system_snapshot", return_value=snapshot),
            patch.object(doctor, "tun_route_verified", return_value=True),
            patch.object(doctor, "get_firewall_status", return_value=fw_ok),
            patch.object(doctor, "get_webrtc_policy_state", return_value=rtc_ok),
            patch.object(doctor, "get_current_windows_timezone", return_value="China Standard Time"),
            patch.object(doctor, "_check_old_hklm_run", return_value=False),
            patch.object(doctor, "query_exit_info", return_value=exit_info),
            patch.object(doctor, "_probe_ipv6_egress", return_value=""),
        ):
            report = doctor.run_doctor(config.GuardConfig())
        self.assertEqual(report.states.timezone_current, "China Standard Time")
        self.assertEqual(report.states.timezone_current_label, "北京时间 (UTC+8)")
        self.assertEqual(report.states.timezone_expected_label, "美国中部时间 (UTC-6)")
        self.assertEqual(report.exit_info.timezone_label, "美国中部时间 · 芝加哥 (UTC-6)")

    def test_v2rayn_with_idle_verge_window_and_ipv6_proxy_exit(self):
        procs = {"clash-verge.exe", "clash-verge-service.exe", "v2rayn.exe", "sing-box.exe", "xray.exe"}
        snapshot = {
            "procs": list(procs), "tuns": [{"name": "singbox_tun", "index": 12, "status": "Up"}],
            "ipv6": [{"name": "WLAN", "status": "Up", "ipv6": False}],
            "dns": [{"name": "WLAN", "status": "Up", "servers": ["1.1.1.1"]}],
        }
        fw = firewall.KillSwitchStatus(True, 3, True, [], ["WLAN"], [], claude_apps=["Claude.exe"])
        with (
            patch.object(doctor, "_probe_system_snapshot", return_value=snapshot),
            patch.object(doctor, "_fast_list_process_names", return_value=(procs, set())),
            patch.object(doctor, "CLASH_VERGE_RUNTIME_YAML", Path(__file__)),
            patch.object(doctor, "_audit_clash_verge_config") as audit,
            patch.object(doctor, "tun_route_verified", return_value=True),
            patch.object(doctor, "get_firewall_status", return_value=fw),
            patch.object(doctor, "get_webrtc_policy_state", return_value=hardening.WebRtcPolicyState(True, True, True, {})),
            patch.object(doctor, "get_current_windows_timezone", return_value="China Standard Time"),
            patch.object(doctor, "_check_old_hklm_run", return_value=False),
            patch.object(doctor, "query_exit_info", return_value=doctor.ExitInfo(ip="192.0.2.2", path=doctor.TUN_PATH)) as query,
            patch.object(doctor, "_probe_ipv6_egress", return_value="2001:db8::2"),
        ):
            report = doctor.run_doctor(config.GuardConfig())
            self.assertTrue(doctor.check_probe_route())
        audit.assert_not_called()
        query.assert_called_once_with(None, doctor.TUN_PATH)
        checks = {i.id: i for i in report.items}
        self.assertNotIn("clash_config", checks)
        self.assertNotIn("Clash", checks["tun"].summary)
        self.assertIn("v2rayN", checks["tun"].summary)
        self.assertEqual(checks["conflicts"].level, "PASS")
        self.assertEqual(checks["ipv6"].level, "INFO")
        self.assertEqual(report.overall, "green")

    def test_two_running_proxy_cores_still_warn(self):
        procs = {"clash-verge.exe", "verge-mihomo.exe", "v2rayn.exe", "sing-box.exe"}
        self.assertEqual(doctor._check_conflicts(procs, "", False).level, "WARN")

    def test_doctor_skips_stale_clash_config_when_v2rayn_is_active(self):
        snapshot = {
            "procs": ["v2rayn.exe", "sing-box.exe", "xray.exe"],
            "claude_procs": 0,
            "tuns": [{"name": "singbox_tun", "status": "Up", "desc": "sing-box tun"}],
            "ipv6": [{"name": "WLAN", "status": "Up", "ipv6": False}],
            "dns": [{"name": "WLAN", "status": "Up", "servers": ["1.1.1.1", "8.8.8.8"]}],
            "old_svc": "",
        }
        fw_ok = firewall.KillSwitchStatus(
            True, 2, True, [], ["WLAN"], [],
            verified_rule_ids=["r1", "r2"],
            claude_apps=[r"C:\Apps\Claude.exe"],
        )
        rtc_ok = hardening.WebRtcPolicyState(True, True, False, {}, False, True, True)
        exit_ok = doctor.ExitInfo(
            ip="198.51.100.9",
            country="United States",
            country_code="US",
            timezone="America/Los_Angeles",
            path=doctor.TUN_PATH,
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            stale_yaml = Path(tmpdir) / "clash-verge.yaml"
            stale_yaml.write_text(
                "mode: rule\nipv6: false\ntun:\n  enable: false\n  auto-route: true\n  strict-route: true\n"
                "dns:\n  enable: true\n  ipv6: false\n",
                encoding="utf-8",
            )
            with (
                patch.object(doctor, "CLASH_VERGE_RUNTIME_YAML", stale_yaml),
                patch.object(doctor, "_probe_system_snapshot", return_value=snapshot),
                patch.object(doctor, "tun_route_verified", return_value=True),
                patch.object(doctor, "get_firewall_status", return_value=fw_ok),
                patch.object(doctor, "get_webrtc_policy_state", return_value=rtc_ok),
                patch.object(doctor, "get_current_windows_timezone", return_value="China Standard Time"),
                patch.object(doctor, "_check_old_hklm_run", return_value=False),
                patch.object(doctor, "query_exit_info", return_value=exit_ok) as q_exit,
                patch.object(doctor, "_probe_ipv6_egress", return_value="") as q_v6,
            ):
                report = doctor.run_doctor(config.GuardConfig())

        q_exit.assert_called_once_with(None, doctor.TUN_PATH)
        q_v6.assert_called_once_with(None)
        self.assertEqual(report.overall, "green")
        self.assertFalse(any(i.id == "clash_config" for i in report.items))

    def test_doctor_skips_stale_clash_config_for_other_proxy_and_idle_clash_service(self):
        fw_ok = firewall.KillSwitchStatus(
            True, 2, True, [], ["WLAN"], [],
            verified_rule_ids=["r1", "r2"],
            claude_apps=[r"C:\Apps\Claude.exe"],
        )
        rtc_ok = hardening.WebRtcPolicyState(True, True, False, {}, False, True, True)
        exit_ok = doctor.ExitInfo(
            ip="198.51.100.12",
            country="United States",
            country_code="US",
            timezone="America/Los_Angeles",
            path=doctor.TUN_PATH,
        )

        for procs in (["flclash.exe", "mihomo.exe", "clash-verge-service.exe"], []):
            snapshot = {
                "procs": procs,
                "claude_procs": 0,
                "tuns": [{"name": "Wintun", "status": "Up", "desc": "Wintun Userspace Tunnel"}],
                "ipv6": [{"name": "WLAN", "status": "Up", "ipv6": False}],
                "dns": [{"name": "WLAN", "status": "Up", "servers": ["1.1.1.1"]}],
                "old_svc": "",
            }
            with tempfile.TemporaryDirectory() as tmpdir, self.subTest(procs=procs):
                stale_yaml = Path(tmpdir) / "clash-verge.yaml"
                stale_yaml.write_text("tun:\n  enable: false\n", encoding="utf-8")
                with (
                    patch.object(doctor, "CLASH_VERGE_RUNTIME_YAML", stale_yaml),
                    patch.object(doctor, "_audit_clash_verge_config") as audit_mock,
                    patch.object(doctor, "_probe_system_snapshot", return_value=snapshot),
                    patch.object(doctor, "tun_route_verified", return_value=True),
                    patch.object(doctor, "get_firewall_status", return_value=fw_ok),
                    patch.object(doctor, "get_webrtc_policy_state", return_value=rtc_ok),
                    patch.object(doctor, "get_current_windows_timezone", return_value="China Standard Time"),
                    patch.object(doctor, "_check_old_hklm_run", return_value=False),
                    patch.object(doctor, "query_exit_info", return_value=exit_ok),
                    patch.object(doctor, "_probe_ipv6_egress", return_value=""),
                ):
                    report = doctor.run_doctor(config.GuardConfig())
                audit_mock.assert_not_called()
                self.assertEqual(report.overall, "green")
                self.assertFalse(any(i.id == "clash_config" for i in report.items))

    def test_doctor_audits_clash_config_when_clash_verge_is_running(self):
        fw_ok = firewall.KillSwitchStatus(
            True, 2, True, [], ["WLAN"], [],
            verified_rule_ids=["r1", "r2"],
            claude_apps=[r"C:\Apps\Claude.exe"],
        )
        rtc_ok = hardening.WebRtcPolicyState(True, True, False, {}, False, True, True)
        exit_ok = doctor.ExitInfo(
            ip="198.51.100.9",
            country="United States",
            country_code="US",
            timezone="America/Los_Angeles",
            path=doctor.TUN_PATH,
        )

        for proc in ("clash-verge.exe", "verge-mihomo.exe", "verge-mihomo-alpha.exe"):
            snapshot = {
                "procs": [proc],
                "claude_procs": 0,
                "tuns": [{"name": "Mihomo", "status": "Up", "desc": "Meta Tunnel"}],
                "ipv6": [{"name": "WLAN", "status": "Up", "ipv6": False}],
                "dns": [{"name": "WLAN", "status": "Up", "servers": ["1.1.1.1"]}],
                "old_svc": "",
            }
            with tempfile.TemporaryDirectory() as tmpdir, self.subTest(proc=proc):
                clash_yaml = Path(tmpdir) / "clash-verge.yaml"
                clash_yaml.write_text(
                    "mode: rule\nipv6: false\ntun:\n  enable: false\n  auto-route: true\n  strict-route: true\n"
                    "dns:\n  enable: true\n  ipv6: false\n",
                    encoding="utf-8",
                )
                with (
                    patch.object(doctor, "CLASH_VERGE_RUNTIME_YAML", clash_yaml),
                    patch.object(doctor, "_probe_system_snapshot", return_value=snapshot),
                    patch.object(doctor, "tun_route_verified", return_value=True),
                    patch.object(doctor, "get_firewall_status", return_value=fw_ok),
                    patch.object(doctor, "get_webrtc_policy_state", return_value=rtc_ok),
                    patch.object(doctor, "get_current_windows_timezone", return_value="China Standard Time"),
                    patch.object(doctor, "_check_old_hklm_run", return_value=False),
                    patch.object(doctor, "query_exit_info", return_value=exit_ok),
                    patch.object(doctor, "_probe_ipv6_egress", return_value=""),
                ):
                    report = doctor.run_doctor(config.GuardConfig())
                self.assertEqual(report.overall, "yellow")
                clash_items = [i for i in report.items if i.id == "clash_config"]
                self.assertEqual(len(clash_items), 1)
                self.assertEqual(clash_items[0].level, "WARN")

    def test_check_probe_route_skips_stale_clash_config_when_clash_not_running(self):
        with (
            patch.object(doctor, "_fast_list_process_names", return_value=({"v2rayn.exe", "sing-box.exe"}, set())),
            patch.object(doctor, "_audit_clash_verge_config") as audit_mock,
        ):
            res = doctor.check_probe_route()
        audit_mock.assert_not_called()
        self.assertEqual(res, "Clash Verge 未运行")

        with (
            patch.object(doctor, "_fast_list_process_names", return_value=({"verge-mihomo.exe"}, set())),
            patch.object(
                doctor,
                "_audit_clash_verge_config",
                return_value=doctor.CheckItem("clash_config", "Clash Verge 配置审计", "PASS", "ok"),
            ) as audit_mock,
        ):
            res_ok = doctor.check_probe_route()
        audit_mock.assert_called_once()
        self.assertEqual(res_ok, "")
