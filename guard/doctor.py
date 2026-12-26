"""防泄漏深度自检（Doctor）规则引擎与并发调度器。

架构职责（SoC）：
- 底层系统采集 -> `guard/probe.py`（注册表 0ms + 单次 PowerShell 快照）
- 网络请求与代理回退 -> `guard/net.py`
- 本模块负责诊断结果评估与并发调度。
"""

from __future__ import annotations

import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import datetime
from ipaddress import ip_address
from typing import Any, Dict, List, Optional, Tuple

from .clash_config import PROBE_PORT, has_probe_config, read_config, subscription_probe_issues, tun_dns_issues
from .config import (
    ACCELERATOR_PROCESSES,
    CLASH_VERGE_CORES,
    CLASH_VERGE_RUNTIME_YAML,
    FIREWALL_PROFILE_ZH,
    IANA_TO_WINDOWS_TZ,
    LOCKED_DNS_SERVERS,
    GuardConfig,
    format_country_zh,
    format_timezone_zh,
)
from .net import canonical_ip, fetch_ip_info, fetch_json, verify_proxy_listener
from .proxy_clients import clash_verge_active, proxy_labels

if sys.platform == "win32":
    from .firewall import KillSwitchStatus, get_status as get_firewall_status
    from .hardening import WebRtcPolicyState, get_current_windows_timezone, get_webrtc_policy_state
    from .probe import _fast_list_process_names, check_old_hklm_run, normalize_list, probe_system_snapshot
    from .routes import best_interface, tun_route_verified

    _probe_system_snapshot = probe_system_snapshot
    _check_old_hklm_run = check_old_hklm_run


@dataclass
class CheckItem:
    id: str
    name: str
    level: str  # "PASS" | "WARN" | "FAIL" | "UNKNOWN" | "INFO"
    summary: str
    detail: str = ""
    repair: str = ""


PROBE_PATH = "clash-probe-listener"
TUN_PATH = "system-tun"


@dataclass
class ExitInfo:
    ip: str = ""
    country: str = ""
    country_code: str = ""
    region: str = ""
    city: str = ""
    isp: str = ""
    asn: str = ""
    timezone: str = ""
    timezone_label: str = ""
    is_proxy: Optional[bool] = None
    is_hosting: Optional[bool] = None
    is_mobile: Optional[bool] = None
    error: str = ""
    path: str = ""


@dataclass
class QuickStates:
    """供前端快捷开关卡片直接绑定的结构化状态。"""

    firewall_active: bool = False
    firewall_rule_count: int = 0
    firewall_known: bool = False
    firewall_needs_maintenance: bool = False
    firewall_pending_count: int = 0
    firewall_verified_count: int = 0
    dns_locked: bool = False
    dns_summary: str = ""
    webrtc_ok: bool = False
    ipv6_physical_disabled: Optional[bool] = None
    ipv6_exit_ip: str = ""
    timezone_current: str = ""
    timezone_expected: str = ""
    timezone_current_label: str = ""
    timezone_expected_label: str = ""
    timezone_matched: bool = False
    claude_proc_count: int = 0
    physical_adapters: List[str] = field(default_factory=list)


@dataclass
class DoctorReport:
    checked_at: str
    overall: str  # "green" | "yellow" | "red"
    exit_info: ExitInfo
    tun_up: bool
    mihomo_running: bool
    elapsed_ms: int = 0
    states: QuickStates = field(default_factory=QuickStates)
    items: List[CheckItem] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def query_exit_info(proxy_port: int | None = None, path: str | None = None) -> ExitInfo:
    resolved_path = path if path is not None else (PROBE_PATH if proxy_port is not None else TUN_PATH)
    data, error = fetch_ip_info(proxy_port)
    if not data:
        return ExitInfo(error=error)
    tz = str(data.get("timezone") or "")
    return ExitInfo(
        ip=canonical_ip(data.get("ip")),
        country=str(data.get("country_name") or ""),
        country_code=str(data.get("country_code") or "").upper(),
        region=str(data.get("region") or ""),
        city=str(data.get("city") or ""),
        isp=str(data.get("org") or ""),
        asn=str(data.get("asn") or ""),
        timezone=tz,
        timezone_label=format_timezone_zh(tz),
        path=resolved_path,
    )


_IPV6_PROBE_URLS = (
    "https://api64.ipify.org?format=json",
    "https://api.ip.sb/jsonip",
)


def _probe_ipv6_egress(proxy_port: int | None = None) -> Optional[str]:
    """Return IPv6, an empty string for observed IPv4, or None for unknown."""
    for url in _IPV6_PROBE_URLS:
        data, _ = fetch_json(url, timeout=5.0, proxy_port=proxy_port)
        if not data:
            continue
        if canonical_ip(data.get("ip"), version=4):
            return ""
        v6 = canonical_ip(data.get("ip"), version=6)
        if v6:
            return v6
    return None


def _check_tun(procs_lower: set[str], tuns_raw: List[Dict[str, Any]]) -> Tuple[CheckItem, bool, bool]:
    mihomo_running = not procs_lower.isdisjoint(CLASH_VERGE_CORES)
    up_tuns = [t for t in tuns_raw if str(t.get("status", "")).lower() == "up"]
    tun_up = len(up_tuns) > 0
    client_labels = proxy_labels(procs_lower)

    if tun_up:
        tun_names = ", ".join(str(t.get("name")) for t in up_tuns)
        client_hint = f"（已识别：{' / '.join(client_labels[:2])}）" if client_labels else ""
        return (
            CheckItem("tun", "TUN 虚拟网卡", "PASS", f"TUN 虚拟网卡在线（{tun_names}）{client_hint}"),
            mihomo_running,
            tun_up,
        )

    return (
        CheckItem(
            "tun",
            "TUN 虚拟网卡",
            "FAIL",
            "未检测到活跃的 TUN 虚拟网卡",
            "请在代理软件（Clash Verge / FlClash / Mihomo Party / v2rayN 等）中开启 TUN（虚拟网卡）模式。",
        ),
        mihomo_running,
        tun_up,
    )


def _check_exit_ip(exit_info: ExitInfo, cfg: GuardConfig) -> CheckItem:
    name = "出口 IP 状态"
    if exit_info.error or not exit_info.ip:
        return CheckItem(
            "exit_ip", name, "UNKNOWN", "未获得出口 IP",
            exit_info.error or "请检查代理节点连通性",
        )

    detail = (
        "通过 Clash Guard-Probe 回环通道核验。"
        if exit_info.path == PROBE_PATH
        else "通过当前活跃 TUN 通道实时核验。"
    )
    if cfg.monitored_probe_ip and exit_info.ip != cfg.monitored_probe_ip:
        return CheckItem(
            "exit_ip", name, "FAIL",
            f"出口 IP 发生漂移：当前 {exit_info.ip}，监控基准 {cfg.monitored_probe_ip}",
            detail,
        )
    location = format_country_zh(exit_info.country_code, exit_info.country)
    summary = f"当前出口为 {exit_info.ip}" + (f"（{location}）" if location else "")
    return CheckItem("exit_ip", name, "PASS", summary, detail)


def _check_connections(connections: list | None, running: bool) -> CheckItem:
    name = "Claude Desktop 连接"
    if not running:
        return CheckItem("connections", name, "INFO", "未检测到桌面端进程，暂无连接样本")
    if connections is None:
        return CheckItem("connections", name, "UNKNOWN", "无法读取桌面端 TCP 连接")
    kinds = set()
    for conn in connections:
        try:
            remote = ip_address(conn["remote"])
        except (ValueError, KeyError, TypeError):
            kinds.add("unknown")
            continue
        remote = getattr(remote, "ipv4_mapped", None) or remote
        if remote.is_global and not remote.is_multicast:
            kinds.add(conn.get("kind"))
    if "physical" in kinds:
        return CheckItem("connections", name, "FAIL", "发现桌面端使用物理网卡地址的公网 TCP 连接",
                         "请检查分流与防火墙覆盖。此项依据当前连接的本地源地址判定。")
    if not kinds:
        return CheckItem("connections", name, "INFO", "暂无公网 TCP 样本，本机代理的后续路径未核实")
    if kinds != {"tun"}:
        return CheckItem("connections", name, "UNKNOWN", "部分公网 TCP 连接无法确认网卡归属")
    return CheckItem("connections", name, "PASS", "本次观察到的公网 TCP 连接均使用 TUN 地址",
                     "只覆盖当前快照，不包含 UDP、已断开的连接或代理后续转发。")


def _check_udp(bindings: list | None) -> CheckItem:
    name = "Claude Desktop UDP 端点"
    if bindings is None:
        return CheckItem("udp", name, "INFO", "无法读取本次 UDP 端点快照")
    if "physical" in bindings:
        summary = f"有 {bindings.count('physical')} 个 UDP 端点绑定物理网卡地址"
    else:
        summary = f"观察到 {len(bindings)} 个 UDP 端点，其中 {bindings.count('tun')} 个绑定 TUN 地址"
    return CheckItem("udp", name, "INFO", summary, "本地绑定信息无法确认远端地址或实际转发路径，仅供排查。")


def _check_killswitch(fw: KillSwitchStatus, expected: bool = False, running_apps: list[str] | None = None) -> CheckItem:
    name = "严格模式防火墙断网锁"
    if fw.error:
        return CheckItem("killswitch", name, "UNKNOWN", "无法核对实际生效的规则", fw.error)
    blocked = fw.disabled_profiles or fw.local_rules_blocked_profiles
    repair = "" if blocked else "应用断网锁，限制 Claude 通过物理网卡直连。"
    if fw.active:
        if running_apps and not fw.covers(running_apps):
            return CheckItem("killswitch", name, "FAIL" if expected else "WARN",
                             "正在运行的 Claude Desktop 路径缺少有效拦截规则",
                             "自动扫描未覆盖运行路径。请核对客户端安装位置，必要时在配置的 extra_claude_exes 中补充路径并重新应用断网锁。")
        if not fw.packages_known:
            return CheckItem("killswitch", name, "UNKNOWN", "无法核实 Claude 安装包注册状态",
                             "已保留现有规则。请等待系统更新完成，再重新巡检。")
        if fw.pending_rule_specs:
            return CheckItem("killswitch", name, "WARN", "当前版本已覆盖，新版规则待补齐",
                             f"待更新版本还缺 {len(fw.pending_rule_specs)} 条程序规则。请在切换版本前补齐。",
                             repair="为待更新的 Claude 添加物理网卡拦截规则。")
        if not fw.claude_apps and not running_apps:
            return CheckItem(
                "killswitch", name, "WARN", "已验证地址段拦截，尚无 Claude 程序规则",
                "安装客户端或补充程序路径后，重新应用断网锁以覆盖其他目标地址。",
            )
        return CheckItem(
            "killswitch", name, "PASS", f"已验证 {len(fw.verified_rule_ids)} 条防火墙规则",
            f"覆盖物理网卡：{', '.join(fw.physical_adapters)}",
        )
    if expected and not fw.rule_count and not blocked:
        return CheckItem("killswitch", name, "FAIL", "断网锁已启用，但生效规则全部缺失", repair=repair)
    # Registration can switch before the old process exits. Only program-specific
    # gaps qualify here. A missing address scope or disabled profile stays critical.
    if (not blocked and running_apps and fw.covers(running_apps) and fw.missing_rule_specs
            and all(program != "Any" for _, _, program in fw.missing_rule_specs)):
        return CheckItem("killswitch", name, "WARN", "运行中的桌面端已覆盖，其他程序规则待补齐",
                         "；".join(fw.missing_scopes), repair=repair)
    if fw.rule_count or blocked:
        details = [f"{FIREWALL_PROFILE_ZH.get(profile, profile)} 防火墙未启用" for profile in fw.disabled_profiles]
        details.extend(
            f"{FIREWALL_PROFILE_ZH.get(profile, profile)} 档位策略禁止本地规则"
            for profile in fw.local_rules_blocked_profiles
        )
        details.extend(fw.missing_scopes)
        if fw.diagnostic:
            details.append(fw.diagnostic)
        if blocked:
            details.append("请在 Windows 安全中心核对防火墙状态，受组织策略限制时请联系管理员。")
        return CheckItem("killswitch", name, "FAIL", "断网锁覆盖不完整", "；".join(details), repair=repair)
    return CheckItem("killswitch", name, "WARN", "尚未开启防直连防火墙规则", repair=repair)


def _evaluate_physical_dns(dns_states: List[Dict[str, Any]], tunnels: set[int]) -> Tuple[CheckItem, bool, str]:
    safe_set = set(LOCKED_DNS_SERVERS) | {"1.0.0.1", "8.8.4.4"}
    active_nics = [d for d in dns_states if str(d.get("status", "")).lower() == "up"] or dns_states
    if not active_nics:
        return CheckItem("dns_lock", "物理网卡 DNS 锁定", "WARN", "未检测到活跃物理网卡 DNS 信息"), False, "未检测到网卡"

    unlocked: List[str] = []
    shown_servers: List[str] = []
    for nic in active_nics:
        name = str(nic.get("name", ""))
        srvs = [str(s) for s in normalize_list(nic.get("servers")) if s]
        shown_servers.extend(srvs)
        if not srvs or not all(s in safe_set for s in srvs):
            unlocked.append(f"{name}({', '.join(srvs) or 'DHCP'})")

    uniq_srvs = list(dict.fromkeys(shown_servers))
    summary_text = ", ".join(uniq_srvs[:2]) if uniq_srvs else "DHCP 自动"

    if not unlocked:
        via_tun = sum(best_interface(server) in tunnels for server in uniq_srvs)
        detail = (f"配置的 IPv4 DNS 地址中，{via_tun}/{len(uniq_srvs)} 的系统路由指向在线 TUN。"
                  "此处只核对系统路由，应用自带解析器、加密 DNS 或代理劫持可能改变实际路径。")
        return CheckItem("dns_lock", "物理网卡 DNS 锁定", "PASS", f"IPv4 DNS 配置已核对（{summary_text}）", detail), True, summary_text
    return (
        CheckItem(
            "dns_lock",
            "物理网卡 DNS 锁定",
            "WARN",
            f"物理网卡仍使用本地/未锁定 DNS：{'; '.join(unlocked)}",
            "修改前会备份原 DHCP 或静态配置。依赖内网 DNS 的服务可能受影响。",
            repair=f"将物理网卡 IPv4 DNS 设为 {'、'.join(LOCKED_DNS_SERVERS)}。",
        ),
        False,
        summary_text,
    )


def _evaluate_ipv6(ipv6_states: List[Dict[str, Any]], exit_ip: Optional[str],
                   probe_path: str = "") -> Tuple[CheckItem, Optional[bool]]:
    name = "IPv6 防泄漏"
    enabled = [str(adapter.get("name", "")) for adapter in ipv6_states if adapter.get("ipv6") is True]
    known = bool(ipv6_states) and all(type(adapter.get("ipv6")) is bool for adapter in ipv6_states)
    disabled = False if enabled else (True if known else None)
    if enabled:
        detail = f"仍启用 IPv6 的物理网卡：{', '.join(enabled)}"
        if exit_ip:
            detail += "。探测服务观察到 IPv6 出口，尚不能证明桌面端直连。"
        return CheckItem("ipv6", name, "WARN", "物理网卡仍有 IPv6 绑定", detail,
                         repair="关闭物理网卡的 IPv6 绑定，可能影响仅支持 IPv6 的服务。"), disabled
    if disabled is None:
        return CheckItem("ipv6", name, "UNKNOWN", "无法确认物理网卡 IPv6 绑定状态"), disabled
    if exit_ip:
        if probe_path in (PROBE_PATH, TUN_PATH):
            return CheckItem("ipv6", name, "INFO", "物理网卡 IPv6 已关闭，探测出口使用 IPv6",
                             f"探测服务看到的地址为 {exit_ip}。该结果仅描述探测出口，桌面端直连由连接快照另行检查。"), disabled
        return CheckItem("ipv6", name, "WARN", "检测到 IPv6 出口，探测路径未核实"), disabled
    if exit_ip is None:
        return CheckItem("ipv6", name, "UNKNOWN", "物理网卡 IPv6 已关闭，未取得代理出站结果"), disabled
    return CheckItem("ipv6", name, "PASS", "物理网卡 IPv6 已关闭，本次代理探测使用 IPv4"), disabled


def _check_webrtc(rtc: WebRtcPolicyState) -> Tuple[CheckItem, bool]:
    installed = {
        name: enabled for name, enabled, required in (
            ("Chrome", rtc.chrome_ok, rtc.chrome_required),
            ("Edge", rtc.edge_ok, rtc.edge_required),
            ("Firefox", rtc.firefox_ok, rtc.firefox_required),
        ) if required
    }
    if not installed:
        return CheckItem("webrtc", "浏览器 WebRTC 策略", "UNKNOWN", "未发现支持核对的浏览器"), False
    detail = " | ".join(f"{name}={rtc.details.get(name, '未获取')}" for name in installed)
    if all(installed.values()):
        return CheckItem("webrtc", "浏览器 WebRTC 策略", "PASS", "已核对已安装浏览器的 WebRTC 策略", detail), True
    return CheckItem("webrtc", "浏览器 WebRTC 策略", "WARN", "浏览器 WebRTC 防泄漏策略未完全开启", detail,
                     repair="应用已安装浏览器的 WebRTC 防泄漏策略，可能影响音视频通话。"), False


def _check_timezone(cur_tz: str, exit_tz: str, *, windows: bool = True) -> Tuple[CheckItem, str, bool]:
    expected_tz = IANA_TO_WINDOWS_TZ.get(exit_tz, "") if windows else exit_tz
    item = CheckItem(
        "timezone", "系统时区", "INFO",
        f"本机 {format_timezone_zh(cur_tz) or '未知'} · 出口 {format_timezone_zh(exit_tz) or '未知'}",
        "时区仅供参考，不影响防护状态。可按需手动对齐或恢复。",
    )
    return item, expected_tz, bool(expected_tz and cur_tz == expected_tz)


def _audit_clash_verge_config(*, require_tun_dns: bool = True) -> CheckItem:
    name = "Clash Verge 配置审计"
    try:
        config = read_config(CLASH_VERGE_RUNTIME_YAML)
    except (OSError, ValueError) as exc:
        return CheckItem("clash_config", name, "UNKNOWN", "无法读取 Clash 运行配置", str(exc))

    optional = sys.platform == "win32" and not has_probe_config(config)
    issues = [] if optional else subscription_probe_issues(config)
    if optional and str(config.get("mode", "")).casefold() != "rule":
        issues.append("请在 Clash 使用规则模式")
    if require_tun_dns:
        issues.extend(tun_dns_issues(config))
    if issues:
        return CheckItem("clash_config", name, "WARN", issues[0], "\n".join(issues))
    if optional:
        return CheckItem("clash_config", name, "INFO", "未配置可选的 Guard-Probe 入口，按通用 TUN 路由检查")
    if not verify_proxy_listener(PROBE_PORT):
        return CheckItem(
            "clash_config", name, "WARN", f"无法核实 Mihomo 回环端口 {PROBE_PORT}",
            "请重新应用订阅，确认体检入口只监听 127.0.0.1。",
        )
    return CheckItem("clash_config", name, "PASS", "Guard-Probe 本机体检入口已核实")


def check_probe_route() -> str:
    if sys.platform == "win32":
        procs_lower, _ = _fast_list_process_names()
        if not clash_verge_active(procs_lower):
            return "Clash Verge 未运行"
    item = _audit_clash_verge_config(require_tun_dns=sys.platform != "darwin")
    return "" if item.level == "PASS" else item.summary


def _check_conflicts(procs_lower: set[str], old_svc: str, old_run: bool) -> CheckItem:
    found_conflicts = [f"{label} ({proc})" for proc, label in ACCELERATOR_PROCESSES.items() if proc in procs_lower]
    distinct_families = proxy_labels(procs_lower)
    if len(distinct_families) >= 2:
        found_conflicts.append(f"检测到多个代理进程组：{'、'.join(distinct_families)}")
    residuals = []
    if old_svc:
        old_svc_zh = "已安装" if str(old_svc).lower() == "installed" else old_svc
        residuals.append(f"残留系统服务 cc-hahaeasy（{old_svc_zh}）")
    if old_run:
        residuals.append("残留开机自启项 HKLM\\Run\\cc-hahaeasy")

    all_warn = found_conflicts + residuals
    if all_warn:
        detail = all_warn[1:]
        if len(distinct_families) >= 2:
            detail.append("进程同时存在不代表流量冲突，请核对各客户端的 TUN、系统代理和分流设置。")
        return CheckItem("conflicts", "冲突代理与旧软件残留", "WARN", all_warn[0], "；".join(detail))
    return CheckItem("conflicts", "冲突代理与旧软件残留", "PASS", "无冲突代理、加速器或旧软件残留")


# ----------------------------------------------------------------------
# 并发自检主入口
# ----------------------------------------------------------------------
def run_doctor(cfg: GuardConfig) -> DoctorReport:
    """并发执行通用 TUN 防泄漏自检并返回结构化报告（已配置 Guard-Probe 时优先复用）。"""
    if sys.platform == "darwin":
        from .macos_doctor import run_macos_doctor

        report = run_macos_doctor(cfg)
        if cfg.config_warning:
            report.items.append(CheckItem("config", "防护配置", "WARN", cfg.config_warning))
        return report
    t0 = time.perf_counter()

    with ThreadPoolExecutor(max_workers=3, thread_name_prefix="DoctorProbe") as pool:
        fut_snapshot = pool.submit(_probe_system_snapshot)
        fut_firewall = pool.submit(get_firewall_status, cfg.extra_claude_exes)

        rtc = get_webrtc_policy_state()
        cur_tz = get_current_windows_timezone()
        old_run = _check_old_hklm_run()

        snapshot = fut_snapshot.result()
        fw = fut_firewall.result()

        procs_lower = {str(p).lower() for p in normalize_list(snapshot.get("procs"))}
        clash_running = clash_verge_active(procs_lower)
        clash_item = (
            _audit_clash_verge_config()
            if clash_running and CLASH_VERGE_RUNTIME_YAML.exists()
            else None
        )
        claude_proc_count = int(snapshot.get("claude_procs") or 0)
        tuns_raw = [t for t in normalize_list(snapshot.get("tuns")) if isinstance(t, dict)]
        ipv6_states = [s for s in normalize_list(snapshot.get("ipv6")) if isinstance(s, dict)]
        dns_states = [d for d in normalize_list(snapshot.get("dns")) if isinstance(d, dict)]

        tun_item, mihomo_running, tun_up = _check_tun(procs_lower, tuns_raw)
        interfaces = {t["index"]: t.get("name", "") for t in tuns_raw
                      if t.get("index") and str(t.get("status", "")).lower() == "up"}
        route_ok = tun_up and not snapshot.get("error") and tun_route_verified(interfaces)
        if snapshot.get("error"):
            tun_item = CheckItem("tun", "TUN 虚拟网卡", "UNKNOWN", "无法获取系统网络快照", snapshot["error"])
        elif tun_up and not route_ok:
            tun_item = CheckItem("tun", "TUN 路由", "UNKNOWN", "网卡在线，目标地址样本未全部经过 TUN",
                                 "已暂停通用 TUN 出口查询。请检查路由或分流设置。")
        elif route_ok:
            tun_item.detail = "已核对已知目标 IPv4 地址样本的系统路由，应用实际连接另列。"

        clash_probe_ok = clash_item is not None and clash_item.level == "PASS"
        if clash_probe_ok:
            probe_port: Optional[int] = PROBE_PORT
            probe_path = PROBE_PATH
        elif route_ok:
            probe_port = None
            probe_path = TUN_PATH
        else:
            probe_port = None
            probe_path = ""

        if probe_path:
            fut_exit = pool.submit(query_exit_info, probe_port, probe_path)
            fut_ipv6 = pool.submit(_probe_ipv6_egress, probe_port)
            exit_info = fut_exit.result()
            if not exit_info.ip:
                reason = f"（{exit_info.error}）" if exit_info.error else ""
                exit_info.error = f"出口 IP 查询失败{reason}，请检查当前代理节点能否连通"
            exit_v6 = fut_ipv6.result()
        else:
            exit_info = ExitInfo(error=tun_item.summary)
            exit_v6 = None

    exit_item = _check_exit_ip(exit_info, cfg)
    running_apps = normalize_list(snapshot.get("desktop_paths"))
    fw_item = _check_killswitch(fw, cfg.protection_enabled, running_apps)
    # The process and firewall snapshots are parallel. Retry if a new process
    # appeared between them, before triggering an automatic close.
    new_path = fw.active and bool(running_apps) and not fw.covers(running_apps)
    pending_only = fw.active and not new_path and fw.packages_known and bool(fw.pending_rule_specs)
    dns_item, dns_locked, dns_summary = _evaluate_physical_dns(dns_states, set(interfaces))
    ipv6_item, ipv6_physical_disabled = _evaluate_ipv6(ipv6_states, exit_v6, probe_path)
    webrtc_item, webrtc_ok = _check_webrtc(rtc)
    tz_item, expected_tz, tz_matched = _check_timezone(cur_tz, exit_info.timezone)
    if clash_probe_ok:
        ipv6_item.detail = "\n".join(filter(None, (ipv6_item.detail, "代理侧探测覆盖 Guard-Probe 所选节点。")))
    conflict_item = _check_conflicts(procs_lower, str(snapshot.get("old_svc") or ""), old_run)

    items = [tun_item, exit_item, fw_item, dns_item, ipv6_item, webrtc_item, tz_item]
    if clash_item is not None:
        items.append(clash_item)
    if cfg.config_warning:
        items.append(CheckItem("config", "防护配置", "WARN", cfg.config_warning))
    if not snapshot.get("error"):
        items.append(_check_connections(snapshot.get("connections"), claude_proc_count > 0))
        if claude_proc_count:
            items.append(_check_udp(snapshot.get("udp")))
    items.append(conflict_item)
    levels = {i.level for i in items}
    overall = "red" if "FAIL" in levels else ("yellow" if levels & {"WARN", "UNKNOWN"} else "green")

    return DoctorReport(
        checked_at=datetime.now().strftime("%H:%M:%S"),
        overall=overall,
        exit_info=exit_info,
        tun_up=tun_up,
        mihomo_running=mihomo_running,
        elapsed_ms=int((time.perf_counter() - t0) * 1000),
        states=QuickStates(
            firewall_active=fw_item.level == "PASS" or pending_only,
            firewall_rule_count=fw.rule_count,
            firewall_known=not fw.error and fw.packages_known,
            firewall_needs_maintenance=fw.needs_maintenance or new_path,
            firewall_pending_count=len(fw.pending_rule_specs),
            firewall_verified_count=len(fw.verified_rule_ids),
            dns_locked=dns_locked,
            dns_summary=dns_summary,
            webrtc_ok=webrtc_ok,
            ipv6_physical_disabled=ipv6_physical_disabled,
            ipv6_exit_ip=exit_v6 or "",
            timezone_current=cur_tz,
            timezone_expected=expected_tz,
            timezone_current_label=format_timezone_zh(cur_tz),
            timezone_expected_label=format_timezone_zh(expected_tz or exit_info.timezone),
            timezone_matched=tz_matched,
            claude_proc_count=claude_proc_count,
            physical_adapters=fw.physical_adapters,
        ),
        items=items,
    )
