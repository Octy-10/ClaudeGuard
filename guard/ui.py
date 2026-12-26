"""Claude Guard 现代桌面窗口宿主（pywebview + Edge WebView2 + 自绘标题栏 + 系统托盘）。"""

from __future__ import annotations

import ctypes
import os
import re
import sys
import threading
from ctypes import wintypes
from datetime import datetime
from typing import Any, Callable, Dict, Optional

import webview

from . import __version__
from .audit import AuditLog
from .bridge import GuardBridge, encode_js_push
from .config import APP_NAME, STATE_DIR
from .sysutil import get_bundle_root, is_admin
from .tray import SystemTrayIcon
from .windows_events import NetworkEvents
from .windows_page import WindowsPage

_BUNDLE_ROOT = get_bundle_root()
WEB_DIR = _BUNDLE_ROOT / "web"
INDEX_HTML = WEB_DIR / "index.html"
ICON_FILE = _BUNDLE_ROOT / "assets" / "icon.ico"
SHELL_COLOR = "#F8F8F8"

# Keep a native sizing border, system animations, and Aero Snap around the custom caption.
GWL_STYLE = -16
WS_CAPTION = 0x00C00000
WS_THICKFRAME = 0x00040000
WS_SYSMENU = 0x00080000
WS_MINIMIZEBOX = 0x00020000
WS_MAXIMIZEBOX = 0x00010000
SWP_REFRESH_FRAME = 0x0037  # FRAMECHANGED | NOACTIVATE | NOZORDER | NOMOVE | NOSIZE
WM_NCCALCSIZE = 0x0083
WM_NCDESTROY = 0x0082
WM_NCLBUTTONDOWN = 0x00A1
WM_SYSCOMMAND = 0x0112
SC_MINIMIZE = 0xF020
SC_MAXIMIZE = 0xF030
SC_RESTORE = 0xF120
SW_RESTORE = 9
MONITOR_DEFAULTTONEAREST = 2
DWMWA_USE_IMMERSIVE_DARK_MODE = 20
DWMWA_WINDOW_CORNER_PREFERENCE = 33
DWMWA_BORDER_COLOR = 34
DWMWCP_ROUND = 2
FRAME_COLOR_LIGHT = 0x00DFDFDF  # COLORREF for #DFDFDF
FRAME_COLOR_DARK = 0x002E2E2E   # COLORREF for #2E2E2E

_RESIZE_HT: Dict[str, int] = {
    "left": 10,
    "right": 11,
    "top": 12,
    "top-left": 13,
    "top-right": 14,
    "bottom": 15,
    "bottom-left": 16,
    "bottom-right": 17,
}

WM_SETICON = 0x0080
ICON_SMALL = 0
ICON_BIG = 1
GCLP_HICON = -14
GCLP_HICONSM = -34
IMAGE_ICON = 1
LR_LOADFROMFILE = 0x0010
SM_CXICON = 11
SM_CXSMICON = 49

_SUBCLASSPROC = ctypes.WINFUNCTYPE(
    ctypes.c_ssize_t,
    wintypes.HWND,
    wintypes.UINT,
    wintypes.WPARAM,
    wintypes.LPARAM,
    ctypes.c_size_t,
    ctypes.c_size_t,
)


class _RECT(ctypes.Structure):
    _fields_ = [
        ("left", ctypes.c_long),
        ("top", ctypes.c_long),
        ("right", ctypes.c_long),
        ("bottom", ctypes.c_long),
    ]


class _NCCALCSIZE_PARAMS(ctypes.Structure):
    _fields_ = [("rgrc", _RECT * 3), ("lppos", ctypes.c_void_p)]


class _MONITORINFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("rcMonitor", _RECT),
        ("rcWork", _RECT),
        ("dwFlags", wintypes.DWORD),
    ]


# 使用独立 WinDLL 实例，避免污染 pywebview 共享的 ctypes.windll.user32 签名
_user32 = ctypes.WinDLL("user32")
_user32.LoadImageW.argtypes = [
    wintypes.HINSTANCE, wintypes.LPCWSTR, wintypes.UINT,
    ctypes.c_int, ctypes.c_int, wintypes.UINT,
]
_user32.LoadImageW.restype = wintypes.HANDLE
_user32.SendMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
_user32.SendMessageW.restype = ctypes.c_ssize_t
_user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
_user32.PostMessageW.restype = wintypes.BOOL
_user32.GetSystemMetrics.argtypes = [ctypes.c_int]
_user32.GetSystemMetrics.restype = ctypes.c_int
_user32.GetWindowLongW.argtypes = [wintypes.HWND, ctypes.c_int]
_user32.GetWindowLongW.restype = ctypes.c_long
_user32.SetWindowLongW.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_long]
_user32.SetWindowLongW.restype = ctypes.c_long
_user32.SetWindowPos.argtypes = [
    wintypes.HWND, wintypes.HWND, ctypes.c_int, ctypes.c_int,
    ctypes.c_int, ctypes.c_int, wintypes.UINT,
]
_user32.SetWindowPos.restype = wintypes.BOOL
_user32.IsZoomed.argtypes = [wintypes.HWND]
_user32.IsZoomed.restype = wintypes.BOOL
_user32.IsIconic.argtypes = [wintypes.HWND]
_user32.IsIconic.restype = wintypes.BOOL
_user32.IsWindowVisible.argtypes = [wintypes.HWND]
_user32.IsWindowVisible.restype = wintypes.BOOL
_user32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
_user32.ShowWindow.restype = wintypes.BOOL
_user32.ReleaseCapture.argtypes = []
_user32.ReleaseCapture.restype = wintypes.BOOL
_user32.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]
_user32.GetCursorPos.restype = wintypes.BOOL
_user32.BringWindowToTop.argtypes = [wintypes.HWND]
_user32.BringWindowToTop.restype = wintypes.BOOL
_user32.SetForegroundWindow.argtypes = [wintypes.HWND]
_user32.SetForegroundWindow.restype = wintypes.BOOL
_user32.MonitorFromWindow.argtypes = [wintypes.HWND, wintypes.DWORD]
_user32.MonitorFromWindow.restype = wintypes.HMONITOR
_user32.GetMonitorInfoW.argtypes = [wintypes.HMONITOR, ctypes.POINTER(_MONITORINFO)]
_user32.GetMonitorInfoW.restype = wintypes.BOOL

_set_class_long_ptr = getattr(_user32, "SetClassLongPtrW", _user32.SetClassLongW)
_set_class_long_ptr.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_void_p]
_set_class_long_ptr.restype = ctypes.c_void_p

_comctl32 = ctypes.WinDLL("comctl32")
_comctl32.SetWindowSubclass.argtypes = [wintypes.HWND, _SUBCLASSPROC, ctypes.c_size_t, ctypes.c_size_t]
_comctl32.SetWindowSubclass.restype = wintypes.BOOL
_comctl32.RemoveWindowSubclass.argtypes = [wintypes.HWND, _SUBCLASSPROC, ctypes.c_size_t]
_comctl32.RemoveWindowSubclass.restype = wintypes.BOOL
_comctl32.DefSubclassProc.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
_comctl32.DefSubclassProc.restype = ctypes.c_ssize_t

_dwmapi = ctypes.WinDLL("dwmapi")
_dwmapi.DwmSetWindowAttribute.argtypes = [wintypes.HWND, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD]
_dwmapi.DwmSetWindowAttribute.restype = ctypes.c_long


def _frameless_subclass_proc(hwnd, msg, wparam, lparam, uid, _refdata):
    """移除全部非客户区边框并保留 WS_CAPTION 动画与最大化工作区裁剪，避免任务栏还原时缩水或偏移。"""
    if msg == WM_NCCALCSIZE and wparam:
        if _user32.IsZoomed(hwnd):
            params = _NCCALCSIZE_PARAMS.from_address(lparam)
            mon = _user32.MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST)
            if mon:
                info = _MONITORINFO()
                info.cbSize = ctypes.sizeof(_MONITORINFO)
                if _user32.GetMonitorInfoW(mon, ctypes.byref(info)):
                    params.rgrc[0] = info.rcWork
        return 0
    if msg == WM_NCDESTROY:
        _comctl32.RemoveWindowSubclass(hwnd, _FRAMELESS_PROC_REF, uid)
    return _comctl32.DefSubclassProc(hwnd, msg, wparam, lparam)


def _invoke_ui(native_form: Any, fn: Callable[[], None]) -> None:
    """在 WinForms UI 线程上安全执行窗口句柄与消息操作。"""
    if native_form is not None and getattr(native_form, "InvokeRequired", False):
        from System import Action  # type: ignore[import-not-found]
        native_form.Invoke(Action(fn))
    else:
        fn()


_FRAMELESS_PROC_REF = _SUBCLASSPROC(_frameless_subclass_proc)


APP_USER_MODEL_ID = "ClaudeGuard.Desktop.App"


def _set_app_user_model_id() -> None:
    """仅源码运行态设置独立 AppUserModelID，避免 Win11 沿用 pythonw.exe 图标；打包态保留 exe 自带图标关联。"""
    if getattr(sys, "frozen", False):
        return
    try:
        shell32 = ctypes.WinDLL("shell32")
        shell32.SetCurrentProcessExplicitAppUserModelID.argtypes = [wintypes.LPCWSTR]
        shell32.SetCurrentProcessExplicitAppUserModelID.restype = ctypes.c_long
        shell32.SetCurrentProcessExplicitAppUserModelID(APP_USER_MODEL_ID)
    except Exception:
        pass


def _apply_window_icon(hwnd: wintypes.HWND, native_form: Any = None) -> list[int]:
    """为无边框窗口挂上品牌图标与窗口类图标，确保任务栏、跨权限与 Alt+Tab 均显示盾牌图标。"""
    if not ICON_FILE.exists():
        return []
    path = str(ICON_FILE)
    if native_form is not None:
        try:
            import clr  # type: ignore[import-not-found]
            clr.AddReference("System.Drawing")
            import System.Drawing as _sd  # type: ignore[import-not-found]
            native_form.ShowIcon = True
            native_form.Icon = _sd.Icon(path)
        except Exception:
            pass
    icons: list[int] = []
    for metric, default_size, slot, cls_slot in (
        (SM_CXICON, 32, ICON_BIG, GCLP_HICON),
        (SM_CXSMICON, 16, ICON_SMALL, GCLP_HICONSM),
    ):
        size = _user32.GetSystemMetrics(metric) or default_size
        hicon = _user32.LoadImageW(None, path, IMAGE_ICON, size, size, LR_LOADFROMFILE)
        if hicon:
            _user32.SendMessageW(hwnd, WM_SETICON, slot, hicon)
            _set_class_long_ptr(hwnd, cls_slot, hicon)
            icons.append(int(hicon))
    return icons


class GuardApp:
    """协调 WebView2 窗口、GuardBridge API 与 Windows 原生系统托盘。"""

    def __init__(self, start_minimized: bool = False) -> None:
        self._start_minimized = start_minimized
        self._force_quit = False
        self._update_event = os.environ.pop("CLAUDE_GUARD_READY", "")
        self._startup_timeout: Optional[threading.Timer] = None
        self._hide_notified = False
        self._tray_action_lock = threading.Lock()
        self._window: Optional[webview.Window] = None
        self._page: Optional[WindowsPage] = None
        self._tray: Optional[SystemTrayIcon] = None
        self._window_icons: list[int] = []

        self._bridge = GuardBridge(
            on_tray_update=self._update_tray,
            on_tray_notify=self._notify_tray,
            on_push_state=self._push_state_to_web,
            on_request_quit=self.quit_app,
            on_update_badge=self._on_update_badge,
        )

    def _update_tray(self, color: str, tooltip: str) -> None:
        if self._tray:
            self._tray.update(color, tooltip)

    def _notify_tray(self, title: str, message: str, level: str) -> None:
        if self._tray:
            self._tray.notify(title, message, level=level)

    def _on_update_badge(self, available: bool, version: str) -> None:
        if self._tray:
            self._tray.set_update_badge(available, version)
            self._tray.set_menu_items(
                self._tray_menu_items(is_admin(), update_version=version if available else "")
            )

    def _open_update_modal_from_tray(self) -> None:
        self.show_window()
        self._push_state_to_web({"open_update_modal": True})

    def _push_state_to_web(self, payload: Dict[str, Any]) -> None:
        if self._page and not self._force_quit:
            self._page.send(encode_js_push(payload))

    def _page_error(self, message: str) -> None:
        if not self._force_quit:
            self._bridge._append_log("error", message)
            self._notify_tray(APP_NAME, message, "warn")
            try:
                path = STATE_DIR / "webview.log"
                if path.exists() and path.stat().st_size >= 65536:
                    path.replace(path.with_suffix(".log.1"))
                with path.open("a", encoding="utf-8") as log:
                    log.write(f"{datetime.now():%Y-%m-%d %H:%M:%S} v{__version__} {message}\n")
            except OSError as exc:
                self._bridge._append_log("warn", f"无法保存窗口日志：{exc}")

    def _reload_page(self) -> None:
        if self._page and not self._force_quit:
            self._page.post(self._page.reload)

    def page_ready(self) -> None:
        """前端已绑定事件并可接收状态推送。"""
        if self._page and not self._force_quit:
            self._page.post(self._confirm_ready)

    def _confirm_ready(self) -> None:
        if self._force_quit:
            return
        self._page.ready()
        # 初始状态获取与页面就绪之间可能已完成后台首检。
        self._bridge._push_to_ui()
        if self._startup_timeout:
            self._startup_timeout.cancel()
            self._startup_timeout = None
            from System.Threading import EventWaitHandle

            event = EventWaitHandle.OpenExisting(self._update_event)
            try:
                event.Set()
            finally:
                event.Dispose()

    def _tray_action_async(self, label: str, action: Callable[[], Dict[str, Any]]) -> None:
        """运行一个托盘操作，并在窗口隐藏时也反馈结果。"""
        if self._force_quit:
            return
        if not self._tray_action_lock.acquire(blocking=False):
            self._notify_tray(APP_NAME, "已有托盘操作正在执行，请稍候。", "warn")
            return

        def _worker() -> None:
            try:
                start_msg = f"正在执行「{label}」…"
                self._notify_tray(APP_NAME, start_msg, "info")
                self._push_state_to_web({"ok": True, "message": start_msg, "tray_action": True})
                try:
                    payload = action()
                except Exception as exc:
                    message = f"「{label}」失败，请在日志中查看原因。"
                    self._bridge._append_log("error", f"托盘操作 {label} 失败：{exc}")
                    payload = {"ok": False, "message": message}
                if self._force_quit:
                    return
                message = payload.get("message") or f"「{label}」已结束。"
                self._notify_tray(APP_NAME, message, "error" if payload.get("ok") is False else "info")
                self._push_state_to_web({**payload, "message": message, "tray_action": True})
            finally:
                self._tray_action_lock.release()

        try:
            threading.Thread(target=_worker, name="GuardTrayAction", daemon=True).start()
        except RuntimeError as exc:
            self._tray_action_lock.release()
            self._bridge._append_log("error", f"无法启动托盘操作 {label}：{exc}")
            self._notify_tray(APP_NAME, f"无法启动「{label}」，请查看日志。", "error")

    def _tray_menu_items(
        self, admin: bool, update_version: str = ""
    ) -> list[tuple[str | None, Callable[[], None] | None]]:
        def action(label: str, callback: Callable[[], Dict[str, Any]], *, privileged: bool = False):
            if privileged and not admin:
                return label + "（需管理员权限）", None
            return label, lambda: self._tray_action_async(label, callback)

        items: list[tuple[str | None, Callable[[], None] | None]] = [
            ("打开主界面", self.show_window),
            action("立即运行防泄漏自检", self._bridge.run_doctor),
            (None, None),
            action("开启严格防泄漏保护", self._bridge.enable_all_protection, privileged=True),
            action("关闭防火墙断网锁", lambda: self._bridge.toggle_killswitch(False), privileged=True),
            action("紧急恢复网络", self._bridge.run_rescue, privileged=True),
            (None, None),
        ]
        if update_version:
            clean_ver = update_version.lstrip("vV")
            items.append((f"发现新版本 v{clean_ver}（点击更新）", self._open_update_modal_from_tray))
        items.append(action("检查更新", self._bridge.check_update))
        if not admin:
            items.append(action("以管理员身份重启", self._bridge.elevate))
        items.append(("重载界面", self._reload_page))
        items.append(("退出程序", lambda: threading.Thread(target=self.quit_app).start()))
        return items

    def show_window(self) -> None:
        if self._page and not self._force_quit:
            self._page.post(self._page.open)
        else:
            self._start_minimized = False

    def _show_native(self) -> None:
        if not self._window or self._force_quit:
            return
        native = self._window.native
        hwnd = wintypes.HWND(native.Handle.ToInt64())
        if not _user32.IsWindowVisible(hwnd):
            native.Show()
        if _user32.IsIconic(hwnd):
            _user32.ShowWindow(hwnd, SW_RESTORE)
        _user32.BringWindowToTop(hwnd)
        _user32.SetForegroundWindow(hwnd)

    def _on_closing(self) -> bool:
        if self._force_quit:
            return True
        if self._window:
            try:
                self._window.hide()
            except Exception:
                pass
        if not self._hide_notified and self._tray:
            self._hide_notified = True
            self._tray.notify(APP_NAME, "已最小化到系统托盘持续监控；右键托盘图标可退出。")
        return False

    def _apply_dwm_theme(self, dark: bool) -> None:
        if not self._window or not getattr(self._window, "native", None):
            return
        try:
            hwnd = wintypes.HWND(self._window.native.Handle.ToInt64())
            set_attribute = _dwmapi.DwmSetWindowAttribute
            for attribute, value in (
                (DWMWA_USE_IMMERSIVE_DARK_MODE, 1 if dark else 0),
                (DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND),
                (DWMWA_BORDER_COLOR, FRAME_COLOR_DARK if dark else FRAME_COLOR_LIGHT),
            ):
                data = ctypes.c_uint32(value)
                set_attribute(hwnd, attribute, ctypes.byref(data), ctypes.sizeof(data))
        except Exception:
            pass

    def set_theme_frame(self, dark: bool) -> bool:
        """供前端切换日间/夜间主题时同步 Win11 原生窗口边框与暗色属性。"""
        self._apply_dwm_theme(bool(dark))
        return True

    def _prepare_frame(self) -> None:
        native = getattr(self._window, "native", None) if self._window else None
        if native is None:
            return

        def _apply() -> None:
            self._page = WindowsPage(native, self._show_native, self._page_error, self._start_minimized)
            self._page.attach()
            hwnd = wintypes.HWND(native.Handle.ToInt64())
            _comctl32.SetWindowSubclass(hwnd, _FRAMELESS_PROC_REF, 1, 0)
            style = _user32.GetWindowLongW(hwnd, GWL_STYLE) & 0xFFFFFFFF
            new_style = (
                style | WS_CAPTION | WS_THICKFRAME | WS_SYSMENU | WS_MINIMIZEBOX | WS_MAXIMIZEBOX
            ) & 0xFFFFFFFF
            if new_style >= 0x80000000:
                new_style -= 0x100000000
            _user32.SetWindowLongW(hwnd, GWL_STYLE, new_style)
            _user32.SetWindowPos(hwnd, None, 0, 0, 0, 0, SWP_REFRESH_FRAME)
            self._window_icons = _apply_window_icon(hwnd, native)
            self._apply_dwm_theme(False)

        _invoke_ui(native, _apply)

    def window_command(self, action: str) -> bool:
        """通过原生 WM_SYSCOMMAND 分发标题栏命令，保留系统任务栏与最大/最小化动画。"""
        native = getattr(self._window, "native", None) if self._window else None
        if native is None:
            return False
        hwnd = wintypes.HWND(native.Handle.ToInt64())
        maximized = bool(_user32.IsZoomed(hwnd))
        if action == "maximize":
            _user32.PostMessageW(hwnd, WM_SYSCOMMAND, SC_RESTORE if maximized else SC_MAXIMIZE, 0)
            return not maximized
        if action == "minimize":
            _user32.PostMessageW(hwnd, WM_SYSCOMMAND, SC_MINIMIZE, 0)
            return maximized
        if action == "close":
            self._on_closing()
            return maximized
        return maximized

    def window_resize(self, edge: str) -> bool:
        """触发原生 Win32 8 向边缘/四角拖拽缩放与 Aero Snap。"""
        hit = _RESIZE_HT.get(edge)
        native = getattr(self._window, "native", None) if self._window else None
        if not hit or native is None:
            return False
        hwnd = wintypes.HWND(native.Handle.ToInt64())
        if _user32.IsZoomed(hwnd):
            return False

        def _begin() -> None:
            pt = wintypes.POINT()
            lparam = ((pt.y & 0xFFFF) << 16) | (pt.x & 0xFFFF) if _user32.GetCursorPos(ctypes.byref(pt)) else 0
            _user32.ReleaseCapture()
            _user32.PostMessageW(hwnd, WM_NCLBUTTONDOWN, hit, lparam)

        _invoke_ui(native, _begin)
        return True

    def _on_window_state(self) -> None:
        if self._page and not self._force_quit:
            self._page.send("window.syncCaption?.()")

    def quit_app(self) -> None:
        if self._force_quit:
            return
        self._force_quit = True
        self._bridge._stop_watchdog()
        self._bridge._wait_for_operations()
        if self._tray:
            self._tray.stop()
        if self._window:
            try:
                self._window.destroy()
            except Exception:
                pass

    def run(self) -> None:
        if not INDEX_HTML.exists():
            raise FileNotFoundError(f"未找到前端入口文件: {INDEX_HTML}")

        _set_app_user_model_id()
        admin = is_admin()
        self._tray = SystemTrayIcon(
            tooltip=f"{APP_NAME} — 初始化自检中...",
            on_open=self.show_window,
            on_resume=self._bridge._on_resume,
            menu_items=self._tray_menu_items(admin),
        )
        self._tray.start()

        STATE_DIR.mkdir(parents=True, exist_ok=True)
        self._window = webview.create_window(
            title=f"{APP_NAME}  v{__version__}",
            url=INDEX_HTML.as_uri(),
            js_api=self._bridge,
            width=1100,
            height=800,
            min_size=(660, 460),
            frameless=True,
            hidden=True,
            easy_drag=False,
            background_color=SHELL_COLOR,
        )
        self._window.events.closing += self._on_closing
        self._window.expose(self.window_command, self.window_resize, self.set_theme_frame, self.page_ready)
        self._window.events.before_show += self._prepare_frame
        self._window.events.maximized += self._on_window_state
        self._window.events.restored += self._on_window_state

        events = NetworkEvents(self._bridge._request_recheck, self._bridge._wake_fast_check)
        try:
            try:
                events.start()
            except OSError:
                self._bridge._append_log("warn", "部分网络事件无法订阅，继续使用定时快检。")
            self._bridge._audit = AuditLog(STATE_DIR / "events.jsonl")
            self._bridge._start_watchdog()
            wv_dir = STATE_DIR / ("webview2-admin" if admin else "webview2-user")
            if re.fullmatch(r"Local\\ClaudeGuardReady_[a-f0-9]{32}", self._update_event):
                self._startup_timeout = threading.Timer(45, self.quit_app)
                self._startup_timeout.daemon = True
                self._startup_timeout.start()
            webview.start(
                gui="edgechromium",
                private_mode=False,
                storage_path=str(wv_dir),
                debug=False,
                icon=str(ICON_FILE) if ICON_FILE.exists() else None,
            )
        finally:
            if self._startup_timeout:
                self._startup_timeout.cancel()
            self._bridge._stop_watchdog()
            events.close()
            if self._tray:
                self._tray.stop()
