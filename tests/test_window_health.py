import runpy
import sys
import unittest
from pathlib import Path
from contextlib import nullcontext
from unittest.mock import MagicMock, Mock, patch

from guard import bridge, config, doctor, ui
from guard.windows_page import WindowsPage


class WindowHealthTests(unittest.TestCase):
    def test_windowed_executable_help_without_console(self):
        entry = Path(__file__).resolve().parents[1] / "app.py"
        with patch.object(sys, "argv", [str(entry), "--help"]), patch.object(sys, "stdout", None), \
                patch.object(sys, "stderr", None), self.assertRaises(SystemExit) as result:
            runpy.run_path(str(entry), run_name="__main__")
        self.assertEqual(result.exception.code, 0)

    def setUp(self):
        with patch.object(bridge, "load_config", side_effect=config.GuardConfig):
            self.app = ui.GuardApp()
        self.app._window = MagicMock()
        self.form = MagicMock()
        self.form.pywebview_window.real_url = "file:///C:/guard/index.html"

    def test_start_hidden_and_start_monitoring_without_page_load(self):
        with (
            patch.object(ui, "SystemTrayIcon"),
            patch.object(ui.webview, "create_window", return_value=self.app._window) as create,
            patch.object(ui.webview, "start") as start,
            patch.object(self.app._bridge, "_start_watchdog") as monitor,
        ):
            self.app.run()
        self.assertTrue(create.call_args.kwargs["hidden"])
        monitor.assert_called_once()
        start.assert_called_once()

    def test_push_does_not_wait_for_javascript(self):
        self.app._page = Mock()
        self.app._push_state_to_web({"ok": True})
        self.app._window.evaluate_js.assert_not_called()
        self.app._page.send.assert_called_once()

    def test_reload_preserves_visibility_and_limits_retries(self):
        form = self.form
        show, error = Mock(), Mock()
        page = WindowsPage(form, show, error, start_minimized=True)
        page.post = lambda fn: fn()
        page.ready()
        show.assert_not_called()
        page.open()
        show.assert_called_once()
        for _ in range(2):
            page._process_failed(None, Mock(ProcessFailedKind="RenderProcessExited"))
        form.webview.Reload.assert_called_once()
        error.assert_called()
        page.ready()
        show.assert_called_once()
        form.Hide.assert_not_called()

    def test_browser_exit_recreates_control_without_restarting_guard(self):
        form, error = self.form, Mock()
        class Browser:
            def __init__(self, form, window, directory):
                self.webview = MagicMock()
                self.user_data_folder = directory
        form.browser = Browser(form, form.pywebview_window, "test")
        form.webview = form.browser.webview
        page = WindowsPage(form, Mock(), error, start_minimized=False)
        old = form.webview
        page.post = lambda fn: fn()
        page._timer = Mock()
        page._process_failed(None, Mock(ProcessFailedKind="BrowserProcessExited"))
        old.Dispose.assert_called_once()
        self.assertIsNot(old, form.webview)
        form.webview.Reload.assert_not_called()
        self.assertIn("重建", error.call_args.args[0])

    def test_unrelated_navigation_cannot_replace_desktop_page(self):
        page = WindowsPage(self.form, Mock(), Mock(), start_minimized=False)
        args = Mock(Uri="file:///C:/other.html", Cancel=False)
        page._loading(None, args)
        self.assertTrue(args.Cancel)

    def test_stalled_startup_reloads_without_showing_blank_form(self):
        show = Mock()
        page = WindowsPage(self.form, show, Mock(), start_minimized=False)
        page.post = lambda fn: fn()
        page._timer = Mock()
        page._timeout(None, None)
        self.form.webview.Reload.assert_called_once()
        show.assert_not_called()
        page.ready()
        page.ready()
        show.assert_called_once()


class MonitorHealthTests(unittest.TestCase):
    def setUp(self):
        cfg = config.GuardConfig()
        patcher = patch.object(bridge, "load_config", return_value=cfg)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.tray = Mock()
        self.guard = bridge.GuardBridge(on_tray_update=self.tray)

    def test_failed_scan_clears_old_green_until_recovery(self):
        report = doctor.DoctorReport("12:00", "green", doctor.ExitInfo(), True, True)
        self.guard._last_report = report
        with patch.object(bridge, "run_doctor", side_effect=[RuntimeError("probe"), report]):
            failed = self.guard.run_doctor()
            self.assertFalse(failed["ok"])
            self.assertIsNone(failed["report"])
            self.assertTrue(failed["scan_error"])
            self.assertEqual(self.tray.call_args.args[0], "gray")
            self.assertFalse(self.guard.run_doctor()["scan_error"])
            self.assertEqual(self.tray.call_args.args[0], "green")

    def test_busy_then_failed_fast_alert_is_retried_until_confirmed(self):
        # A busy lock, a failed scan, a successful scan, then the same fault.
        self.guard._op_lock = Mock()
        self.guard._op_lock.acquire.side_effect = [False, True, True, True]
        report = doctor.DoctorReport("12:00", "green", doctor.ExitInfo(), True, True)
        with (
            patch.object(bridge, "probe_fast_local_health", return_value={"tun_up": False}),
            patch.object(bridge, "run_doctor", side_effect=[RuntimeError("probe"), report]) as scan,
        ):
            for _ in range(4):
                self.guard._watchdog_tick()
        self.assertEqual(scan.call_count, 2)

    def test_first_scan_runs_even_if_frontend_never_loads(self):
        report = doctor.DoctorReport("12:00", "green", doctor.ExitInfo(), True, True)
        with (
            patch.object(bridge, "probe_fast_local_health", return_value={"tun_up": True, "route_ok": True}),
            patch.object(bridge, "run_doctor", return_value=report) as scan,
            patch.object(self.guard._monitor.wake, "wait", side_effect=lambda **kw: self.guard._stop_watchdog()),
        ):
            self.guard._watchdog_loop()
        scan.assert_called_once()

    def test_partial_enable_keeps_firewall_monitoring(self):
        self.guard._admin = True
        with (
            patch.object(bridge, "system_change_lock", return_value=nullcontext(True)),
            patch.object(bridge, "run_steps", return_value=[
                bridge.StepResult("防火墙断网锁", True, "ok"), bridge.StepResult("DNS", False, "failed"),
            ]),
            patch.object(bridge, "save_config") as save,
            patch.object(self.guard, "_run_doctor_unlocked"),
        ):
            self.assertFalse(self.guard.enable_all_protection()["ok"])
            self.assertTrue(save.call_args.args[0].protection_enabled)
