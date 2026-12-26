"""Windows WebView2 页面生命周期。所有页面状态只在 WinForms 线程上修改。"""

from __future__ import annotations

import time
from typing import Any, Callable
from urllib.parse import unquote


class WindowsPage:
    def __init__(self, form: Any, show: Callable[[], None], error: Callable[[str], None],
                 start_minimized: bool) -> None:
        self._form = form
        self._view = form.webview
        self._show = show
        self._error = error
        self._pending_show = not start_minimized
        self._ready = False
        self._needs_rebuild = False
        self._retry_after = 0.0
        self._timer = None
        self._entry = unquote(form.pywebview_window.real_url)

    def attach(self) -> None:
        from System.Windows.Forms import Timer

        self._timer = Timer()
        self._timer.Interval = 15000
        self._timer.Tick += self._timeout
        self._form.FormClosed += self._closed
        self._watch_view()

    def _watch_view(self) -> None:
        self._timer.Start()
        self._view.CoreWebView2InitializationCompleted += self._initialized
        self._view.NavigationStarting += self._loading
        self._view.NavigationCompleted += self._navigated

    def post(self, fn: Callable[[], None]) -> None:
        """只排队，不让巡检、下载或托盘线程等待渲染进程返回结果。"""
        from System import Action

        def run() -> None:
            try:
                if not self._form.IsDisposed:
                    fn()
            except Exception as exc:
                self._error(f"窗口操作失败（{type(exc).__name__}），请从托盘重载界面。")

        try:
            self._form.BeginInvoke(Action(run))
        except Exception as exc:
            if not self._form.IsDisposed:
                self._error(f"窗口调度失败（{type(exc).__name__}），请重启程序。")

    def send(self, script: str) -> None:
        def execute() -> None:
            if self._ready:
                self._view.ExecuteScriptAsync(script)

        self.post(execute)

    def open(self) -> None:
        if self._ready:
            self._show()
        else:
            self._pending_show = True

    def ready(self) -> None:
        if self._timer:
            self._timer.Stop()
        self._ready = True
        if self._pending_show:
            self._pending_show = False
            self._show()

    def _closed(self, sender, args) -> None:
        self._timer.Dispose()

    def _initialized(self, sender, args) -> None:
        if args.IsSuccess:
            sender.CoreWebView2.ProcessFailed += self._process_failed
        else:
            self._timer.Stop()
            self._error("WebView2 初始化失败，请检查运行时并重启程序。")

    def _loading(self, sender, args) -> None:
        # 只允许本地入口持有桌面 API，防止拖放文件或链接替换主界面。
        if unquote(args.Uri.split("#", 1)[0]) != self._entry:
            args.Cancel = True
            return
        self._ready = False
        self._timer.Stop()
        self._timer.Start()

    def _navigated(self, sender, args) -> None:
        if not args.IsSuccess and str(args.WebErrorStatus) != "OperationCanceled":
            self._recover(f"页面加载失败（{args.WebErrorStatus}）")

    def _timeout(self, sender, args) -> None:
        self._timer.Stop()
        if self._view.CoreWebView2 is None:
            self._error("WebView2 初始化超时，请重启程序。")
        else:
            self._recover("界面启动超时")

    def _process_failed(self, sender, args) -> None:
        kind = str(args.ProcessFailedKind)
        if kind == "BrowserProcessExited":
            self._ready = False
            if self._timer:
                self._timer.Stop()
            self._needs_rebuild = True
            self._recover("WebView2 浏览器进程已退出")
        elif kind in ("RenderProcessExited", "RenderProcessUnresponsive"):
            self._recover(f"WebView2 渲染异常（{kind}）")

    def _recover(self, reason: str) -> None:
        now = time.monotonic()
        if now < self._retry_after:
            self._error(f"{reason}，请从托盘重载界面或重启程序。")
            return
        self._retry_after = now + 60
        action = "重建" if self._needs_rebuild else "重载"
        self._error(f"{reason}，正在自动{action}界面。")
        self.post(self._restore)

    def _restore(self) -> None:
        if not self._needs_rebuild:
            self._view.Reload()
            return
        # 浏览器进程退出后旧控件无法 Reload，保留原窗体、托盘和巡检线程。
        form = self._form
        old = form.browser
        self._view.Dispose()
        form.browser = type(old)(form, form.pywebview_window, old.user_data_folder)
        form.webview = self._view = form.browser.webview
        self._watch_view()
        self._needs_rebuild = False

    def reload(self) -> None:
        self._pending_show = True
        self._restore()
