"""WebView 前后端通信桥接层（GuardBridge）。

设计原则：
- 仅暴露以 JSON 可序列化字典为返回值的公开方法给 `window.pywebview.api`；
- 所有内部状态以下划线开头，避免 pywebview 自省暴露无关对象；
- 通过互斥锁保护系统变更操作，内置后台 60s 看门狗与原生系统托盘联动。
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
import webbrowser
from collections import deque
from dataclasses import asdict, replace
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Deque, Dict, Optional

from . import __version__
from . import macos_protection as mac_protection
from .audit import AuditLog
from .monitor import Monitor
from .clash_config import PROBE_PORT
from .config import (
    APP_NAME,
    CLASH_VERGE_DIR,
    OVERALL_LEVEL_ZH,
    GuardConfig,
    load_config,
    save_config,
)
from .doctor import PROBE_PATH, TUN_PATH, DoctorReport, check_probe_route, run_doctor
from .purity import PurityReport, run_purity_check
from .sysutil import get_bundle_root, is_admin
from .updater import (
    RELEASES_LATEST_URL,
    UpdateInfo,
    apply_update_and_restart,
    check_for_update,
    check_for_macos_update,
    download_update,
    is_allowed_update_url,
)

if sys.platform == "win32":
    from .firewall import disable_killswitch, enable_killswitch
    from .hardening import (
        StepResult, align_timezone_to_iana, clear_webrtc_policies, disable_physical_ipv6,
        enable_webrtc_policies, get_autostart_enabled, kill_claude_desktop, lock_physical_dns,
        play_alert_beep, restore_physical_dns, restore_physical_ipv6, restore_timezone,
        run_rescue, run_steps, set_autostart_enabled,
    )
    from .probe import probe_fast_local_health
    from .routes import tun_route_verified
    from .sysutil import relaunch_as_admin, system_change_lock
else:
    from .macos import default_route_interface, is_tunnel_interface, play_alert_beep, settings_lock as system_change_lock

PROJECT_ROOT = get_bundle_root()
OVERRIDE_SCRIPT_PATH = PROJECT_ROOT / "clash-verge-override.js"
MAC_OVERRIDE_SCRIPT_PATH = PROJECT_ROOT / "clash-macos-probe.js"
AUTHOR_DOUYIN_URL = (
    "https://www.douyin.com/user/"
    "MS4wLjABAAAA1Rwt_jH2HH7M3Ra_FcozWkNv5UYuZQtTjJuzCGvIlJQ?from_tab_name=main"
)


class GuardBridge:
    """暴露给前端 WebView 的安全 API 控制器（无开放 TCP 端口，进程内直连）。"""

    def __init__(
        self,
        on_tray_update: Optional[Callable[[str, str], None]] = None,
        on_tray_notify: Optional[Callable[[str, str, str], None]] = None,
        on_push_state: Optional[Callable[[Dict[str, Any]], None]] = None,
        on_request_quit: Optional[Callable[[], None]] = None,
        on_update_badge: Optional[Callable[[bool, str], None]] = None,
    ) -> None:
        self._cfg: GuardConfig = load_config()
        self._macos = sys.platform == "darwin"
        self._admin: bool = not self._macos and is_admin()
        self._last_report: Optional[DoctorReport] = None
        self._scan_error = ""
        self._last_purity: Optional[PurityReport] = None
        self._last_alert_sig: str = ""
        self._close_attempts = 0
        self._maintenance_retry: dict[bool, float] = {}
        self._maintenance_paused = False
        self._monitor = Monitor()
        self._audit: Optional[AuditLog] = None
        self._op_lock = threading.Lock()
        self._purity_lock = threading.Lock()
        self._update_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._logs: Deque[Dict[str, str]] = deque(maxlen=50)
        self._on_tray_update = on_tray_update
        self._on_tray_notify = on_tray_notify
        self._on_push_state = on_push_state
        self._on_request_quit = on_request_quit
        self._on_update_badge = on_update_badge
        self._watchdog_thread: Optional[threading.Thread] = None
        self._update_thread: Optional[threading.Thread] = None
        self._update_info: Optional[UpdateInfo] = None
        self._update_progress: Optional[Dict[str, Any]] = None
        self._update_notified_version: str = ""

        mode = "macOS" if self._macos else ("管理员模式" if self._admin else "只读普通权限")
        self._append_log("info", f"{APP_NAME} v{__version__} 启动完成（{mode}）")

    # ------------------------------------------------------------------
    # 内部生命周期与状态构建
    # ------------------------------------------------------------------
    def _append_log(self, level: str, message: str) -> None:
        self._logs.appendleft(
            {
                "time": datetime.now().strftime("%H:%M:%S"),
                "level": level,
                "message": message,
            }
        )

    def _build_payload(self, ok: bool = True, message: str = "") -> Dict[str, Any]:
        pending = self._monitor.pending
        report = None if pending else self._last_report
        purity = self._last_purity
        progress = self._update_progress
        return {
            "ok": ok,
            "message": message,
            "app_name": APP_NAME,
            "version": __version__,
            "is_admin": self._admin,
            "platform": "macos" if self._macos else "windows",
            "mac_installed": self._macos and mac_protection.installed(),
            "config": asdict(self._cfg),
            "report": report.to_dict() if report else None,
            "scan_error": self._scan_error,
            "pending_check": pending,
            "starting": self._monitor.last_full is None and not self._scan_error,
            "purity": purity.to_dict() if purity else None,
            "logs": list(self._logs),
            "clash_dir_exists": CLASH_VERGE_DIR.exists(),
            "autostart_enabled": (
                bool(mac_protection.host_command("login-status").get("enabled")) if self._macos else get_autostart_enabled()
            ),
            "update": self._update_info.to_dict() if self._update_info else None,
            "update_progress": dict(progress) if progress else None,
        }

    def _record(self, event: str, **fields) -> None:
        if not self._audit:
            return
        try:
            if event == "scan":
                self._audit.record_report(self._last_report)
            else:
                self._audit.write(event, **fields)
        except OSError:
            self._audit = None
            self._append_log("warn", "无法写入本地事件记录，本次运行仅保留内存日志。")

    def _handle_critical_alert(self, title: str, summary: str, sig: str, *, running: bool) -> None:
        """通知按故障去重，关闭操作按实际进程状态重试。"""
        if sig != self._last_alert_sig:
            self._last_alert_sig = sig
            self._close_attempts = 0
            if self._on_tray_notify:
                self._on_tray_notify(title, summary, "error")
            if self._cfg.alert_sound:
                play_alert_beep()
        if not running or not self._cfg.auto_kill_claude_on_critical:
            self._close_attempts = 0
            return
        if self._close_attempts >= 3 or self._stop_event.is_set() or self._monitor.pending:
            return
        self._close_attempts += 1
        if self._macos:
            result = mac_protection.host_command("claude-quit")
            if result.get("count"):
                self._append_log("warn", "高危联动已请求退出 Claude Desktop。")
            elif not result["ok"]:
                self._append_log("error", result.get("message", "无法退出 Claude Desktop。"))
        else:
            ok, msg = kill_claude_desktop()
            self._record("auto_close", ok=ok, attempt=self._close_attempts)
            if not ok:
                self._append_log("error", msg)
                if self._on_tray_notify and self._close_attempts == 3:
                    self._on_tray_notify(f"{APP_NAME} 自动关闭未完成", msg, "error")
            else:
                self._close_attempts = 0
                if "安全结束" not in msg:
                    return
                self._append_log("warn", f"高危联动已触发：{msg}")
                if self._on_tray_notify:
                    self._on_tray_notify(f"{APP_NAME} 已自动熔断 Claude", msg, "warn")

    def _sync_tray(self, report: DoctorReport) -> None:
        tip_ip = report.exit_info.ip or "出口未知"
        status_zh = OVERALL_LEVEL_ZH.get(report.overall, report.overall)
        tip = f"{APP_NAME}（{status_zh}）· {tip_ip}"
        if self._on_tray_update:
            self._on_tray_update(report.overall, tip)

        if report.overall == "red":
            fails = [f"{i.name}: {i.summary}" for i in report.items if i.level == "FAIL"]
            sig = "|".join(i.id for i in report.items if i.level == "FAIL")
            self._handle_critical_alert(f"{APP_NAME} 防泄漏告警", "\n".join(fails[:2]), sig,
                                        running=report.states.claude_proc_count > 0)
        else:
            self._last_alert_sig = ""
            self._close_attempts = 0

    def _maintain_firewall(self, report: DoctorReport, version: int) -> bool:
        """Run at most one repair per scan, before publishing alerts or closing apps."""
        if (self._macos or not self._admin or self._maintenance_paused or not self._cfg.protection_enabled
                or self._cfg.config_warning or not report.states.firewall_needs_maintenance):
            self._maintenance_retry.clear()
            return False
        # A failed pre-install must never throttle repair of a live coverage gap.
        staged = any(item.id == "killswitch" and item.level == "WARN" for item in report.items)
        if time.monotonic() < self._maintenance_retry.get(staged, 0):
            return False
        with system_change_lock() as acquired:
            if self._stop_event.is_set() or self._monitor.stalled or version != self._monitor.version:
                return False
            if not acquired:
                self._request_recheck("系统设置正在变更")
                return False
            cfg = load_config()
            if cfg.config_warning or not cfg.protection_enabled or cfg.extra_claude_exes != self._cfg.extra_claude_exes:
                self._request_recheck("断网锁配置已变化")
                return False
            try:
                ok, message = enable_killswitch(cfg.extra_claude_exes, automatic=True)
            except Exception as exc:
                ok, message = False, f"{type(exc).__name__}: {exc}"
        self._maintenance_retry[staged] = time.monotonic() + 60
        self._append_log("ok" if ok else "warn", f"断网锁自动维护：{message}")
        self._record("firewall_maintenance", staged=staged, ok=ok)
        return True

    def _run_doctor_unlocked(self, *, maintain: bool = True) -> DoctorReport:
        version = self._monitor.version
        if self._monitor.settle_remaining() or self._monitor.stalled:
            raise RuntimeError("环境变化后正在等待复核")
        try:
            self._cfg = load_config()
            report = run_doctor(self._cfg)
            if maintain and self._maintain_firewall(report, version):
                if version == self._monitor.version and not self._stop_event.is_set():
                    self._cfg = load_config()
                    report = run_doctor(self._cfg)
                    if not report.states.firewall_needs_maintenance:
                        self._maintenance_retry.clear()
        except Exception:
            self._last_report = None
            self._record("scan_failed")
            self._scan_error = "无法核实当前防护状态，请查看日志并重试。"
            if self._on_tray_update:
                self._on_tray_update("gray", f"{APP_NAME}（巡检失败）")
            raise
        if self._stop_event.is_set() or not self._monitor.accept(version):
            self._last_report = None
            raise RuntimeError("巡检期间环境已变化，等待重新核验")
        self._last_report = report
        self._scan_error = ""
        self._sync_tray(report)
        self._record("scan")
        status_zh = OVERALL_LEVEL_ZH.get(report.overall, report.overall)
        self._append_log(
            {"yellow": "warn", "red": "error"}.get(report.overall, "info"),
            f"完成防泄漏自检（耗时 {report.elapsed_ms} ms，状态：{status_zh}）",
        )
        return report

    def _refresh_after_change(self) -> bool:
        try:
            self._run_doctor_unlocked(maintain=False)
            return True
        except Exception as exc:
            self._append_log("error", f"变更后巡检失败：{exc}")
            return False

    def _push_to_ui(self) -> None:
        if self._on_push_state:
            try:
                self._on_push_state(self._build_payload())
            except Exception as exc:
                self._append_log("warn", f"界面状态推送失败：{exc}")

    def _request_recheck(self, reason: str) -> None:
        if not self._stop_event.is_set():
            self._monitor.request(reason)

    def _wake_fast_check(self) -> None:
        if not self._stop_event.is_set():
            self._monitor.wake.set()

    def _on_resume(self) -> None:
        self._monitor.request("系统已从睡眠恢复", resumed=True)

    def _announce_pending(self) -> None:
        reason = self._monitor.take_notice()
        if reason:
            self._append_log("info", reason + "，正在重新核验")
            self._record("recheck", reason=reason)
            if self._on_tray_update:
                self._on_tray_update("gray", f"{APP_NAME}（等待复核）")
            self._push_to_ui()

    def _watchdog_tick(self) -> None:
        monitor = self._monitor
        self._announce_pending()
        if monitor.settle_remaining():
            return
        settings = load_config()
        faults = []
        pids = monitor.last_pids
        reason = ""
        try:
            if self._macos:
                interface = default_route_interface()
                if self._last_report and self._last_report.tun_up and interface and not is_tunnel_interface(interface):
                    faults.append("IPv4 样本路由发生变更")
                if settings.protection_enabled and mac_protection.extension_active() is False:
                    faults.append("Claude Desktop 网络扩展已停用")
            else:
                fast = probe_fast_local_health()
                if not fast["tun_up"]:
                    faults.append("TUN 虚拟网卡已断开")
                elif not fast["route_ok"]:
                    faults.append("目标地址路由待确认")
                if settings.protection_enabled and fast.get("fw_disabled_hint"):
                    faults.append("防火墙档位待核实")
                pids = fast.get("claude_pids", set())
                reason = monitor.fast_changes(fast, settings.protection_enabled)
        except Exception as exc:
            faults.append("本地快检不可用")
            self._append_log("warn", f"本地快检异常：{exc}")

        fault = "；".join(faults)
        if fault != monitor.last_fault:
            reason = fault or "本地快检状态已恢复"
        if reason and not monitor.pending:
            monitor.request(reason, settle=False)
            self._announce_pending()
        retry = 0 < self._close_attempts < 3 and settings.auto_kill_claude_on_critical
        due = monitor.last_full is None or time.monotonic() - monitor.last_full >= settings.poll_interval_sec
        if not (monitor.pending or due or retry or settings.config_warning != self._cfg.config_warning):
            monitor.last_pids = pids
            return
        if not self._op_lock.acquire(blocking=False):
            return
        try:
            if self._stop_event.is_set() or monitor.settle_remaining():
                return
            if monitor.last_pids is not None and pids != monitor.last_pids:
                self._close_attempts = 0
            self._run_doctor_unlocked()
            monitor.last_pids = pids
            monitor.last_fault = fault
        except Exception as exc:
            self._append_log("error", f"后台巡检未完成：{exc}")
        finally:
            self._op_lock.release()
        self._push_to_ui()

    def _watchdog_loop(self) -> None:
        monitor = self._monitor
        while not self._stop_event.is_set():
            monitor.wake.clear()
            monitor.heartbeat = time.monotonic()
            if monitor.stalled:
                monitor.stalled = False
                self._scan_error = ""
                self._record("worker_resumed")
            try:
                self._watchdog_tick()
            except Exception as exc:
                self._append_log("error", f"巡检调度异常：{exc}")
                self._scan_error = "后台巡检异常，正在重试。"
                self._last_report = None
                monitor.last_full = None
                self._record("scan_failed")
                if self._on_tray_update:
                    self._on_tray_update("gray", f"{APP_NAME}（巡检异常）")
                self._push_to_ui()
            if self._stop_event.is_set():
                break
            delay = monitor.settle_remaining() or self._cfg.fast_watch_interval_sec
            monitor.wake.wait(timeout=delay)

    def _start_worker(self) -> None:
        self._watchdog_thread = threading.Thread(target=self._watchdog_loop, name="GuardWatchdog", daemon=True)
        self._watchdog_thread.start()

    def _check_worker(self) -> None:
        if self._stop_event.is_set():
            return
        monitor = self._monitor
        dead = not self._watchdog_thread.is_alive()
        if not dead and time.monotonic() - monitor.heartbeat < monitor.STALL_SECONDS:
            self._announce_pending()
            return
        if not monitor.stalled:
            monitor.stalled = True
            self._scan_error = "后台巡检已停止，正在重启。" if dead else "后台巡检长时间未响应，防护状态待核实。"
            monitor.request("巡检恢复后复核", settle=False)
            self._append_log("error", self._scan_error)
            self._record("worker_stopped" if dead else "worker_stalled")
            if self._on_tray_notify:
                self._on_tray_notify(APP_NAME, self._scan_error, "error")
            if self._on_tray_update:
                self._on_tray_update("gray", f"{APP_NAME}（巡检异常）")
            self._push_to_ui()
        if dead and not self._stop_event.is_set():
            self._start_worker()

    def _start_watchdog(self) -> None:
        if self._stop_event.is_set() or (self._watchdog_thread and self._watchdog_thread.is_alive()):
            return
        initial = load_config(seed_snapshot=True)
        if initial.config_warning:
            self._append_log("warn", initial.config_warning)
        self._start_worker()

        def supervise() -> None:
            while not self._stop_event.wait(timeout=3):
                self._check_worker()

        threading.Thread(target=supervise, name="GuardHealth", daemon=True).start()

        if not (self._update_thread and self._update_thread.is_alive()):
            def _startup_update_check() -> None:
                if self._stop_event.wait(timeout=3.0):
                    return
                self._check_update_internal(silent=True)

            self._update_thread = threading.Thread(target=_startup_update_check, name="GuardUpdateCheck", daemon=True)
            self._update_thread.start()

    def _stop_watchdog(self) -> None:
        self._stop_event.set()
        self._monitor.wake.set()

    def _wait_for_operations(self) -> None:
        with self._op_lock:
            pass

    def _require_admin(self, action_name: str) -> Optional[Dict[str, Any]]:
        if self._macos:
            return self._macos_unavailable(action_name)
        if not self._admin:
            msg = f"{action_name}需要管理员权限，请点击窗口右下角「以管理员重启」"
            self._append_log("warn", msg)
            return self._build_payload(ok=False, message=msg)
        return None

    def _macos_unavailable(self, action_name: str) -> Dict[str, Any]:
        return self._build_payload(ok=False, message=f"请在 macOS 系统对话框批准「{action_name}」。")

    def _apply_macos(self, action_name: str, action: Callable[[], dict], *, refresh: bool = True) -> Dict[str, Any]:
        with self._op_lock, system_change_lock() as acquired:
            if not acquired or self._stop_event.is_set():
                return self._build_payload(ok=False, message="系统变更暂不可用，请稍后重试")
            try:
                result = action()
                ok = result["ok"] is True
                message = result.get("message") or (f"{action_name}完成" if ok else f"{action_name}失败")
                if type(result.get("filter_enabled")) is bool:
                    cfg = load_config()
                    cfg.protection_enabled = result["filter_enabled"]
                    save_config(cfg)
                    self._cfg = cfg
            except (OSError, RuntimeError, ValueError) as exc:
                ok, message = False, f"{action_name}失败：{exc}"
            self._append_log("ok" if ok else "warn", message)
            if refresh:
                self._refresh_after_change()
            return self._build_payload(ok=ok, message=message)

    # ------------------------------------------------------------------
    # 暴露给前端 JS（window.pywebview.api.*）的公开方法
    # ------------------------------------------------------------------
    def get_initial_state(self) -> Dict[str, Any]:
        """首屏加载立即返回静态状态，避免阻塞窗口首次渲染。"""
        return self._build_payload()

    def run_doctor(self) -> Dict[str, Any]:
        """执行一次完整防泄漏自检。"""
        with self._op_lock:
            if self._stop_event.is_set():
                return self._build_payload(ok=False, message="程序正在退出")
            try:
                report = self._run_doctor_unlocked()
            except Exception as exc:
                self._append_log("error", f"手动巡检异常：{exc}")
                return self._build_payload(ok=False, message=self._scan_error or self._monitor.pending or "巡检失败，请查看日志")
            return self._build_payload(ok=True, message=f"自检完成（{report.elapsed_ms} ms）")

    def _repair_targets(self, requested: set[str]) -> dict[str, str]:
        report = self._last_report
        if not report or self._monitor.pending or self._monitor.stalled or self._scan_error:
            return {}
        return {item.id: item.name for item in report.items
                if item.id in requested and item.repair and item.level in ("FAIL", "WARN")}

    def _verify_repairs(self, targets: dict[str, str], failures: list[str]) -> tuple[bool, str]:
        self._stop_event.wait(self._monitor.settle_remaining())
        refreshed = self._refresh_after_change()
        report = self._last_report
        if failures:
            return False, f"执行失败：{'、'.join(failures)}。请查看日志。"
        if not refreshed or not report or self._monitor.pending:
            return False, "修复已执行，复检尚未完成，请等待巡检结果或手动重试。"
        verified = {item.id for item in report.items if item.level == "PASS" or (
            item.id == "ipv6" and item.level == "INFO" and report.states.ipv6_physical_disabled is True
        )}
        remaining = [name for key, name in targets.items() if key not in verified]
        if remaining:
            return False, f"复检未通过：{'、'.join(remaining)}"
        return True, f"已修复并复检所选 {len(targets)} 项"

    def _apply_system(
        self, action_name: str, action: Callable[[], list[StepResult]], *,
        protection_enabled: bool | None = None, repair_ids: set[str] | None = None,
    ) -> Dict[str, Any]:
        denied = self._require_admin(action_name)
        if denied:
            return denied
        with self._op_lock:
            with system_change_lock() as acquired:
                if self._stop_event.is_set() or not acquired:
                    return self._build_payload(ok=False, message="系统变更暂不可用，请稍后重试")
                targets = self._repair_targets(repair_ids) if repair_ids else {}
                if repair_ids and targets.keys() != repair_ids:
                    return self._build_payload(ok=False, message="诊断结果已变化，请重新巡检后选择要修复的项目。")
                try:
                    self._cfg = load_config()
                    steps = action()
                    if not steps or not all(isinstance(step, StepResult) for step in steps):
                        raise ValueError("未返回系统变更结果")
                except Exception as exc:
                    steps = [StepResult(action_name, False, f"{type(exc).__name__}: {exc}")]
                # 快检标记跟随断网锁。其他配置部分失败时仍需监测已启用的防火墙。
                applied = all(step.ok for step in steps) or any(
                    step.label == "防火墙断网锁" and step.ok for step in steps
                )
                if protection_enabled is not None and applied:
                    self._cfg.protection_enabled = protection_enabled
                    self._maintenance_paused = not protection_enabled
                    self._maintenance_retry.clear()
                    try:
                        save_config(self._cfg)
                    except Exception as exc:
                        steps.append(StepResult("保存防护状态", False, f"{type(exc).__name__}: {exc}"))
                failures = [step.label for step in steps if not step.ok]
                for step in steps:
                    self._append_log("ok" if step.ok else "error", step.log())
            if targets:
                ok, message = self._verify_repairs(targets, failures)
                self._append_log("ok" if ok else "warn", message)
            else:
                self._refresh_after_change()
                ok = not failures
                message = steps[0].message if len(steps) == 1 else (
                    f"{action_name}部分失败：{'、'.join(failures)}" if failures else f"{action_name}完成"
                )
            self._record("settings", action=action_name, ok=ok)
            return self._build_payload(ok=ok, message=message)

    def _apply_setting(
        self, label: str, action: Callable[[], tuple[bool, str]], *, protection_enabled: bool | None = None
    ) -> Dict[str, Any]:
        return self._apply_system(label, lambda: run_steps([(label, action)]),
                                  protection_enabled=protection_enabled)

    def _protection_steps(self):
        return {
            "killswitch": ("防火墙断网锁", lambda: enable_killswitch(self._cfg.extra_claude_exes)),
            "dns_lock": ("物理网卡 DNS", lock_physical_dns),
            "ipv6": ("物理网卡 IPv6", disable_physical_ipv6),
            "webrtc": ("WebRTC 策略", enable_webrtc_policies),
        }

    def repair_issues(self, item_ids: list[str]) -> Dict[str, Any]:
        if self._macos or not isinstance(item_ids, list) or not item_ids or not all(isinstance(i, str) for i in item_ids):
            return self._build_payload(ok=False, message="请选择可修复的诊断项")
        requested = set(item_ids)
        actions = self._protection_steps()
        if len(requested) != len(item_ids) or not requested.issubset(actions):
            return self._build_payload(ok=False, message="修复项目无效，请重新巡检")
        selected = [step for key, step in actions.items() if key in requested]
        return self._apply_system("修复诊断项", lambda: run_steps(selected), repair_ids=requested,
                                  protection_enabled=True if "killswitch" in requested else None)

    def enable_all_protection(self) -> Dict[str, Any]:
        if self._macos:
            def enable():
                result = mac_protection.set_filter(True)
                if not result["ok"]:
                    return result
                system = mac_protection.settings_command("network-on")
                if not system["ok"]:
                    return {"ok": False, "filter_enabled": True, "message": f"断网锁已配置。系统网络设置需要处理：{system.get('message', '')}"}
                return {"ok": True, "filter_enabled": True, "message": "断网锁、DNS 和 IPv6 设置已应用。WebRTC 描述文件可在单项开关中安装。"}

            return self._apply_macos("一键配置防护", enable)
        return self._apply_system("一键配置防护", lambda: run_steps(list(self._protection_steps().values())),
                                  protection_enabled=True)

    def toggle_dns_lock(self, enable: bool) -> Dict[str, Any]:
        if self._macos:
            return self._apply_macos("调整 DNS", lambda: mac_protection.settings_command("dns-on" if enable else "dns-off"))
        return self._apply_setting("调整物理网卡 DNS", lambda: (lock_physical_dns if enable else restore_physical_dns)())

    def kill_claude_app(self) -> Dict[str, Any]:
        if self._macos:
            return self._apply_macos("请求退出 Claude Desktop", lambda: mac_protection.host_command("claude-quit"))
        with self._op_lock:
            if self._stop_event.is_set():
                return self._build_payload(ok=False, message="程序正在退出")
            ok, msg = kill_claude_desktop()
            self._append_log("ok" if ok else "error", msg)
            self._refresh_after_change()
            return self._build_payload(ok=ok, message=msg)

    def toggle_killswitch(self, enable: bool) -> Dict[str, Any]:
        if self._macos:
            return self._apply_macos("调整 Claude Desktop 断网锁", lambda: mac_protection.set_filter(bool(enable)))
        def action():
            return enable_killswitch(self._cfg.extra_claude_exes) if enable else disable_killswitch()

        return self._apply_setting("调整防火墙断网锁", action, protection_enabled=enable)

    def toggle_webrtc(self, enable: bool) -> Dict[str, Any]:
        if self._macos:
            return self._apply_macos("打开 WebRTC 配置", lambda: mac_protection.open_profile_settings(bool(enable)))
        return self._apply_setting("调整浏览器 WebRTC 策略", lambda: (enable_webrtc_policies if enable else clear_webrtc_policies)())

    def toggle_ipv6(self, disable: bool) -> Dict[str, Any]:
        if self._macos:
            return self._apply_macos("调整 IPv6", lambda: mac_protection.settings_command("ipv6-on" if disable else "ipv6-off"))
        return self._apply_setting("调整物理网卡 IPv6", lambda: (disable_physical_ipv6 if disable else restore_physical_ipv6)())

    def launch_claude_app(self) -> Dict[str, Any]:
        if not self._macos:
            return self._build_payload(ok=False, message="请通过 Windows 的 Claude 客户端入口启动。")
        return self._apply_macos("通过断网锁启动 Claude", mac_protection.launch_claude)

    def toggle_ip_monitor(self, enable: bool | None = None) -> Dict[str, Any]:
        """设置 Guard-Probe 测试出口的漂移监控。"""
        with self._op_lock:
            if self._stop_event.is_set():
                return self._build_payload(ok=False, message="程序正在退出")
            self._cfg = load_config()
            if enable is None:
                enable = not self._cfg.monitored_probe_ip
            unchanged_message = "出口漂移监控已开启" if enable else "出口漂移监控已停止"
            if enable == bool(self._cfg.monitored_probe_ip):
                return self._build_payload(message=unchanged_message)

            exit_info = None
            if enable:
                try:
                    exit_info = self._run_doctor_unlocked().exit_info
                except Exception as exc:
                    self._append_log("error", f"开启监控前巡检失败：{exc}")
                    return self._build_payload(ok=False, message="未能核实当前出口 IP，请重新巡检")
                if not exit_info.ip or exit_info.path not in (PROBE_PATH, TUN_PATH):
                    return self._build_payload(ok=False, message="请先完成一次自检并取得有效出口 IP")
            with system_change_lock() as acquired:
                if not acquired or self._stop_event.is_set():
                    return self._build_payload(ok=False, message="系统变更暂不可用，请稍后重试")
                current = load_config()
                self._cfg = current
                if enable == bool(current.monitored_probe_ip):
                    return self._build_payload(message=unchanged_message)
                updated = replace(current, monitored_probe_ip=exit_info.ip if exit_info else "")
                try:
                    save_config(updated)
                except OSError as exc:
                    self._append_log("error", f"保存出口漂移监控失败：{exc}")
                    return self._build_payload(ok=False, message="无法保存出口漂移监控设置，请查看日志")
                self._cfg = updated
                msg = f"已开始监控出口 IP {exit_info.ip}" if exit_info else unchanged_message
                self._append_log("ok", msg)
            if not self._refresh_after_change():
                msg += "。巡检未完成，可点击「立即自检」重试"
            return self._build_payload(message=msg)

    def align_timezone(self) -> Dict[str, Any]:
        if self._macos:
            def align_mac():
                info = self._last_report.exit_info if self._last_report else None
                if not info or info.path != PROBE_PATH or not info.timezone:
                    return {"ok": False, "message": "尚未获取已核实的测试出口时区，请先执行自检。"}
                return mac_protection.settings_command("timezone-set", info.timezone)

            return self._apply_macos("对齐系统时区", align_mac)
        def align():
            report = self._last_report
            if not report or report.exit_info.path not in (PROBE_PATH, TUN_PATH) or not report.exit_info.timezone:
                return False, "尚未获取出口 IP 时区，请先执行自检"
            return align_timezone_to_iana(report.exit_info.timezone)

        return self._apply_setting("对齐系统时区", align)

    def restore_timezone(self) -> Dict[str, Any]:
        if self._macos:
            return self._apply_macos("恢复系统时区", lambda: mac_protection.settings_command("timezone-restore"))
        return self._apply_setting("恢复原系统时区", lambda: restore_timezone())

    def run_rescue(self) -> Dict[str, Any]:
        if self._macos:
            return self._apply_macos("紧急恢复", mac_protection.rescue)
        return self._apply_system("紧急恢复", lambda: run_rescue(), protection_enabled=False)

    def toggle_alert_sound(self, enable: bool) -> Dict[str, Any]:
        """开关红灯突发告警时的 Windows 系统提示音。"""
        with self._op_lock, system_change_lock() as acquired:
            if not acquired or self._stop_event.is_set():
                return self._build_payload(ok=False, message="系统变更暂不可用，请稍后重试")
            self._cfg = load_config()
            self._cfg.alert_sound = bool(enable)
            save_config(self._cfg)
            msg = "已开启突发告警系统提示音" if enable else "已关闭突发告警提示音（仅保留通知弹窗）"
            self._append_log("info", msg)
            return self._build_payload(ok=True, message=msg)

    def toggle_auto_kill_claude(self, enable: bool) -> Dict[str, Any]:
        """开关高危红灯告警时自动安全关闭 Claude 桌面端的联动策略。"""
        with self._op_lock, system_change_lock() as acquired:
            if not acquired or self._stop_event.is_set():
                return self._build_payload(ok=False, message="系统变更暂不可用，请稍后重试")
            self._cfg = load_config()
            self._cfg.auto_kill_claude_on_critical = bool(enable)
            save_config(self._cfg)
            msg = (
                "已开启高危联动：巡检确认红色告警时会尝试关闭 Claude 桌面端"
                if enable
                else "已关闭高危自动关闭 Claude 联动"
            )
            self._append_log("info", msg)
            return self._build_payload(ok=True, message=msg)

    def toggle_autostart(self, enable: bool) -> Dict[str, Any]:
        """开关当前用户开机静默最小化到托盘守护（仅写 HKCU\\Run，无系统服务）。"""
        if self._macos:
            def login():
                result = mac_protection.host_command("login-enable" if enable else "login-disable")
                if result.get("approval"):
                    return {"ok": False, "message": "请在系统设置的「登录项与扩展」中批准 Claude Guard。"}
                if result["ok"] and bool(result.get("enabled")) != bool(enable):
                    return {"ok": False, "message": "尚未核实系统登录项设置。"}
                return result
            return self._apply_macos("调整登录自动启动", login, refresh=False)
        with self._op_lock, system_change_lock() as acquired:
            if not acquired or self._stop_event.is_set():
                return self._build_payload(ok=False, message="系统变更暂不可用，请稍后重试")
            ok, msg = set_autostart_enabled(bool(enable))
            self._append_log("ok" if ok else "error", msg)
            return self._build_payload(ok=ok, message=msg)

    def check_ip_purity(self) -> Dict[str, Any]:
        """按已核实回环入口或通用 TUN 通道执行 HTTPS 体检。"""
        with self._purity_lock:
            version = self._monitor.version
            if self._monitor.pending:
                return self._build_payload(ok=False, message="当前网络尚未复核，请稍后再体检")
            error = check_probe_route()
            if not error:
                purity = run_purity_check(PROBE_PORT)
            elif self._macos:
                self._last_purity = None
                return self._build_payload(ok=False, message=error)
            else:
                if not tun_route_verified():
                    self._last_purity = None
                    return self._build_payload(
                        ok=False,
                        message="未核实目标地址的 TUN 路由，已暂停 IP 体检",
                    )
                purity = run_purity_check(None)
            if self._monitor.version != version:
                return self._build_payload(ok=False, message="体检期间网络发生变化，已丢弃本次结果")
            purity.path = PROBE_PATH if not error else TUN_PATH
            self._last_purity = purity
            if not purity.ip:
                message = "未能获取当前出口 IP，请检查代理节点连通性"
                self._append_log("warn", message)
                return self._build_payload(ok=False, message=message)
            score_txt = f"{purity.fraud_score}/100" if purity.fraud_score is not None else "未知"
            self._append_log(
                {"low": "ok", "high": "error"}.get(purity.risk_level, "warn"),
                f"IP 纯净度体检完成（评级 {purity.grade} · IPPure 风险分 {score_txt} · {purity.elapsed_ms}ms）",
            )
            return self._build_payload(
                ok=True,
                message=f"IP 纯净度评级 {purity.grade}（风险分 {score_txt}，耗时 {purity.elapsed_ms}ms）",
            )

    def get_override_script(self) -> Dict[str, Any]:
        """读取订阅分流体检脚本。"""
        path = MAC_OVERRIDE_SCRIPT_PATH if self._macos else OVERRIDE_SCRIPT_PATH
        try:
            content = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            return {"ok": False, "path": str(path), "content": "", "message": f"无法读取 {path.name}"}
        return {
            "ok": True,
            "path": str(path),
            "content": content,
            "message": "读取成功",
        }

    def open_clash_dir(self) -> Dict[str, Any]:
        """在文件资源管理器中打开 Clash Verge 配置目录（或项目目录）。"""
        if self._macos:
            try:
                subprocess.run(["/usr/bin/open", str(CLASH_VERGE_DIR)], check=True, capture_output=True, timeout=5)
            except (OSError, subprocess.SubprocessError):
                return {"ok": False, "message": "无法打开 Clash 配置目录，请先安装并启动 Clash Verge Rev"}
            return {"ok": True, "message": f"已打开目录：{CLASH_VERGE_DIR}"}
        target = CLASH_VERGE_DIR if CLASH_VERGE_DIR.exists() else PROJECT_ROOT
        try:
            os.startfile(str(target))  # type: ignore[attr-defined]
            return {"ok": True, "message": f"已打开目录：{target}"}
        except Exception:
            subprocess.Popen(["explorer", str(target)])
            return {"ok": True, "message": f"已打开目录：{target}"}

    def open_author_page(self) -> Dict[str, Any]:
        """在系统默认浏览器中打开作者抖音主页（仅允许内置白名单地址）。"""
        try:
            if not webbrowser.open(AUTHOR_DOUYIN_URL, new=2):
                os.startfile(AUTHOR_DOUYIN_URL)  # type: ignore[attr-defined]
            return {"ok": True, "message": "已在浏览器中打开作者抖音主页"}
        except Exception as exc:
            return {"ok": False, "message": f"无法打开抖音主页：{exc}"}

    def _check_update_internal(self, *, silent: bool) -> UpdateInfo:
        with self._update_lock:
            info = (check_for_macos_update if self._macos else check_for_update)(__version__)
            self._update_info = info
            if info.available:
                if self._on_update_badge:
                    self._on_update_badge(True, info.latest_version)
                if info.latest_version != self._update_notified_version:
                    self._update_notified_version = info.latest_version
                    self._append_log("info", f"发现新版本 v{info.latest_version}（当前 v{__version__}）")
                    if self._on_tray_notify:
                        self._on_tray_notify(
                            f"{APP_NAME} 发现新版本 v{info.latest_version}",
                            "在主界面下载系统安装包。" if self._macos else "点击主界面右上角红点或托盘菜单可一键自动更新。",
                            "info",
                        )
            else:
                if not info.error and self._on_update_badge:
                    self._on_update_badge(False, "")
                if not silent:
                    if info.error:
                        self._append_log("warn", f"检查更新失败：{info.error}")
                    else:
                        self._append_log("info", f"当前已是最新版本 v{__version__}")
        if silent and info.available and not self._stop_event.is_set():
            self._push_to_ui()
        return info

    def check_update(self) -> Dict[str, Any]:
        """检查 GitHub Releases 是否有新版本。"""
        if self._stop_event.is_set():
            return self._build_payload(ok=False, message="程序正在退出")
        info = self._check_update_internal(silent=False)
        if info.error:
            return self._build_payload(ok=False, message=f"检查更新失败：{info.error}")
        if info.available:
            return self._build_payload(ok=True, message=f"发现新版本 v{info.latest_version}")
        return self._build_payload(ok=True, message=f"当前已是最新版本 v{__version__}")

    def install_update(self) -> Dict[str, Any]:
        """流式下载新版本、校验 SHA-256 并触发覆盖重启。"""
        if self._macos:
            with self._update_lock:
                info = self._update_info
                if not info or not info.available or not is_allowed_update_url(info.download_url):
                    return self._build_payload(ok=False, message="请先检查 macOS 更新。")
                try:
                    if webbrowser.open(info.download_url, new=2):
                        return self._build_payload(message="已打开安装包下载。下载完成后请退出 Guard，再打开安装包更新。")
                except (OSError, webbrowser.Error):
                    pass
                return self._build_payload(ok=False, message="无法打开 macOS 安装包下载地址。")
        if not self._update_lock.acquire(blocking=False):
            return self._build_payload(ok=False, message="更新任务正在进行中，请稍候")
        try:
            if self._stop_event.is_set():
                return self._build_payload(ok=False, message="程序正在退出")
            info = self._update_info
            if not info or not info.available:
                info = check_for_update(__version__)
                self._update_info = info
                if info.error:
                    return self._build_payload(ok=False, message=f"检查更新失败：{info.error}")
                if not info.available:
                    if self._on_update_badge:
                        self._on_update_badge(False, "")
                    return self._build_payload(ok=True, message=f"当前已是最新版本 v{__version__}")
            if not info.can_self_update:
                return self._build_payload(ok=False, message="当前为源码运行模式，请前往 GitHub Release 手动更新")

            dest_dir = Path(sys.executable).resolve().parent
            self._update_progress = {"stage": "downloading", "downloaded": 0, "total": 0, "percent": 0}
            self._push_to_ui()
            last_push = [0.0]

            def _on_progress(downloaded: int, total: int) -> None:
                now = time.monotonic()
                pct = int(downloaded * 100 / total) if total > 0 else 0
                self._update_progress = {
                    "stage": "downloading",
                    "downloaded": downloaded,
                    "total": total,
                    "percent": min(100, pct),
                }
                if (now - last_push[0]) >= 0.25 or (total > 0 and downloaded >= total):
                    last_push[0] = now
                    self._push_to_ui()

            staged = download_update(info, dest_dir, progress_cb=_on_progress)
            self._update_progress = {"stage": "verifying", "downloaded": 1, "total": 1, "percent": 100}
            self._push_to_ui()

            ok, msg = apply_update_and_restart(staged, expected_sha256=info.sha256)
            if not ok:
                staged.unlink(missing_ok=True)
                self._update_progress = None
                self._append_log("error", f"自动更新失败：{msg}")
                self._push_to_ui()
                return self._build_payload(ok=False, message=msg)

            self._update_progress = {"stage": "restarting", "downloaded": 1, "total": 1, "percent": 100}
            self._append_log("ok", f"已校验 v{info.latest_version} 更新包，正在自动覆盖并重启")
            self._push_to_ui()
            if self._on_request_quit:
                threading.Timer(0.2, self._on_request_quit).start()
            return self._build_payload(ok=True, message=msg)
        except Exception as exc:
            self._update_progress = None
            self._append_log("error", f"自动更新失败：{exc}")
            self._push_to_ui()
            return self._build_payload(ok=False, message=f"自动更新失败：{exc}")
        finally:
            self._update_lock.release()

    def open_release_page(self) -> Dict[str, Any]:
        """在浏览器中打开允许的 GitHub Release 下载页。"""
        candidate = (
            self._update_info.release_url
            if self._update_info and self._update_info.release_url
            else RELEASES_LATEST_URL
        )
        url = candidate if is_allowed_update_url(candidate) else RELEASES_LATEST_URL
        try:
            if not webbrowser.open(url, new=2):
                if self._macos:
                    return {"ok": False, "message": "无法打开 GitHub Release 页面"}
                os.startfile(url)  # type: ignore[attr-defined]
            return {"ok": True, "message": "已在浏览器中打开 GitHub Release 页面"}
        except Exception as exc:
            return {"ok": False, "message": f"无法打开下载页：{exc}"}

    def elevate(self) -> Dict[str, Any]:
        """触发 UAC 以管理员身份重启当前应用（带 --handoff 参数平滑交接单实例锁）。"""
        if self._macos:
            return self._macos_unavailable("管理员模式")
        if relaunch_as_admin(str(PROJECT_ROOT / "app.py"), extra_args=["--handoff"]):
            if self._on_request_quit:
                threading.Timer(0.15, self._on_request_quit).start()
            return {"ok": True, "message": "正在以管理员身份重启..."}
        return {"ok": False, "message": "未完成 UAC 管理员提权"}

    def quit_app(self) -> Dict[str, Any]:
        """彻底退出桌面程序与托盘图标。"""
        if self._on_request_quit:
            threading.Timer(0.05, self._on_request_quit).start()
        return {"ok": True, "message": "正在退出"}


def encode_js_push(payload: Dict[str, Any]) -> str:
    """安全序列化状态推送脚本，确保传入 evaluate_js 的数据不会破坏语法。"""
    encoded = json.dumps(payload, ensure_ascii=False)
    return f"window.__onGuardPush && window.__onGuardPush({encoded});"
