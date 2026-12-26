"""配置持久化与静态安全规则定义。"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from ipaddress import ip_address
from pathlib import Path
from typing import Any, Dict, List, Optional

APP_NAME = "Claude Guard"
FIREWALL_GROUP = "ClaudeGuard_KillSwitch"
FIREWALL_PROFILE_KEYS = {"Domain": "DomainProfile", "Private": "StandardProfile", "Public": "PublicProfile"}
STATE_DIR = Path.home() / ".claude-guard"
CONFIG_FILE = STATE_DIR / "config.json"
BACKUP_FILE = STATE_DIR / "backup.json"

# Clash Verge Rev 默认配置路径
CLASH_VERGE_DIR = (
    Path.home() / "Library" / "Application Support" if sys.platform == "darwin"
    else Path(os.environ.get("APPDATA", ""))
) / "io.github.clash-verge-rev.clash-verge-rev"
CLASH_VERGE_RUNTIME_YAML = CLASH_VERGE_DIR / "clash-verge.yaml"

# 断网锁使用的 Anthropic 已知 IP 段。
ANTHROPIC_CIDRS_V4: List[str] = [
    "160.79.104.0/21",
    "34.36.57.103/32",
    "34.120.108.227/32",
    "35.190.46.17/32",
]

ANTHROPIC_CIDRS_V6: List[str] = [
    "2607:6bc0::/48",
]

# 物理网卡锁 DNS 时写入的安全境外 DNS（防止回落至本地运营商 DNS）
LOCKED_DNS_SERVERS: List[str] = ["1.1.1.1", "8.8.8.8"]

# 主流代理客户端进程与其所属客户端家族（同家族的壳与内核同时运行不视为冲突）
KNOWN_PROXY_CLIENTS: Dict[str, str] = {
    "verge-mihomo.exe": "Clash Verge (Mihomo)",
    "verge-mihomo-alpha.exe": "Clash Verge (Mihomo Alpha)",
    "clash-verge.exe": "Clash Verge",
    "mihomo.exe": "Mihomo 内核",
    "flclash.exe": "FlClash",
    "mihomo-party.exe": "Mihomo Party",
    "clash-nyanpasu.exe": "Clash Nyanpasu",
    "clash for windows.exe": "Clash for Windows",
    "v2rayn.exe": "v2rayN",
    "v2ray.exe": "V2Ray 内核",
    "xray.exe": "Xray 内核",
    "sing-box.exe": "sing-box",
    "hiddify.exe": "Hiddify",
    "nekoray.exe": "Nekoray",
    "nekobox.exe": "NekoBox",
    "warp-svc.exe": "Cloudflare WARP",
    "tailscaled.exe": "Tailscale",
    "mullvad-daemon.exe": "Mullvad VPN",
    "nordvpn-service.exe": "NordVPN",
    "protonvpnservice.exe": "ProtonVPN",
}

PROXY_CLIENT_FAMILIES: Dict[str, str] = {
    "verge-mihomo.exe": "clash-verge",
    "verge-mihomo-alpha.exe": "clash-verge",
    "clash-verge.exe": "clash-verge",
    "flclash.exe": "flclash",
    "mihomo-party.exe": "mihomo-party",
    "clash-nyanpasu.exe": "clash-nyanpasu",
    "clash for windows.exe": "cfw",
    "v2rayn.exe": "v2rayn",
    "hiddify.exe": "hiddify",
    "nekoray.exe": "nekobox",
    "nekobox.exe": "nekobox",
    "warp-svc.exe": "warp",
    "tailscaled.exe": "tailscale",
    "mullvad-daemon.exe": "mullvad",
    "nordvpn-service.exe": "nordvpn",
    "protonvpnservice.exe": "protonvpn",
}

CLASH_VERGE_PROCESSES: frozenset[str] = frozenset(
    proc for proc, fam in PROXY_CLIENT_FAMILIES.items() if fam == "clash-verge"
)
CLASH_VERGE_CORES = CLASH_VERGE_PROCESSES - {"clash-verge.exe"}

PROXY_CORE_EXECUTABLES: Dict[str, str] = {
    "mihomo.exe": "core:mihomo",
    "v2ray.exe": "core:v2ray",
    "xray.exe": "core:xray",
    "sing-box.exe": "core:sing-box",
}

# 各代理客户端家族在 TUN / 混合模式下合法拉起的配套内核进程，不视为多代理冲突
PROXY_FAMILY_ALLOWED_CORES: Dict[str, set[str]] = {
    "v2rayn": {"xray.exe", "v2ray.exe", "sing-box.exe", "mihomo.exe"},
    "nekobox": {"sing-box.exe", "xray.exe", "v2ray.exe"},
    "hiddify": {"sing-box.exe"},
    "mihomo-party": {"mihomo.exe"},
    "flclash": {"mihomo.exe"},
    "clash-nyanpasu": {"mihomo.exe"},
    "cfw": {"mihomo.exe"},
}

# 游戏加速器与已知旧版残留（始终视为路由/规则冲突风险）
ACCELERATOR_PROCESSES: Dict[str, str] = {
    "cc-hahaeasy-daemon.exe": "cc-hahaeasy 守护服务（残留）",
    "uu.exe": "网易 UU 加速器",
    "leigod.exe": "雷神加速器",
    "xunyou.exe": "迅游加速器",
    "qiyou.exe": "奇游加速器",
}

# 保留历史导出字典名以兼容旧引用
CONFLICT_PROCESSES: Dict[str, str] = {
    **ACCELERATOR_PROCESSES,
    **{k: v for k, v in KNOWN_PROXY_CLIENTS.items() if k not in ("verge-mihomo.exe", "verge-mihomo-alpha.exe", "clash-verge.exe")},
}

# 常用 IANA 时区 -> Windows tzutil 时区 ID 映射
IANA_TO_WINDOWS_TZ: Dict[str, str] = {
    "America/Los_Angeles": "Pacific Standard Time",
    "America/Vancouver": "Pacific Standard Time",
    "America/Denver": "Mountain Standard Time",
    "America/Phoenix": "US Mountain Standard Time",
    "America/Chicago": "Central Standard Time",
    "America/New_York": "Eastern Standard Time",
    "America/Toronto": "Eastern Standard Time",
    "America/Detroit": "Eastern Standard Time",
    "America/Anchorage": "Alaskan Standard Time",
    "Pacific/Honolulu": "Hawaiian Standard Time",
    "Europe/London": "GMT Standard Time",
    "Europe/Dublin": "GMT Standard Time",
    "Europe/Paris": "Romance Standard Time",
    "Europe/Berlin": "W. Europe Standard Time",
    "Europe/Amsterdam": "W. Europe Standard Time",
    "Europe/Zurich": "W. Europe Standard Time",
    "Europe/Stockholm": "W. Europe Standard Time",
    "Europe/Warsaw": "Central European Standard Time",
    "Asia/Tokyo": "Tokyo Standard Time",
    "Asia/Seoul": "Korea Standard Time",
    "Asia/Singapore": "Singapore Standard Time",
    "Asia/Kuala_Lumpur": "Singapore Standard Time",
    "Asia/Taipei": "Taipei Standard Time",
    "Asia/Shanghai": "China Standard Time",
    "Asia/Hong_Kong": "China Standard Time",
    "Asia/Ho_Chi_Minh": "SE Asia Standard Time",
    "Asia/Bangkok": "SE Asia Standard Time",
    "Australia/Sydney": "AUS Eastern Standard Time",
    "Australia/Melbourne": "AUS Eastern Standard Time",
    "UTC": "UTC",
    "Etc/UTC": "UTC",
}

WINDOWS_TZ_ZH: Dict[str, str] = {
    "China Standard Time": "北京时间 (UTC+8)",
    "Taipei Standard Time": "中国台北时间 (UTC+8)",
    "Singapore Standard Time": "新加坡时间 (UTC+8)",
    "Tokyo Standard Time": "日本东京时间 (UTC+9)",
    "Korea Standard Time": "韩国首尔时间 (UTC+9)",
    "Pacific Standard Time": "美国太平洋时间 (UTC-8)",
    "Mountain Standard Time": "美国山地时间 (UTC-7)",
    "US Mountain Standard Time": "美国亚利桑那时间 (UTC-7)",
    "Central Standard Time": "美国中部时间 (UTC-6)",
    "Eastern Standard Time": "美国东部时间 (UTC-5)",
    "Alaskan Standard Time": "美国阿拉斯加时间 (UTC-9)",
    "Hawaiian Standard Time": "美国夏威夷时间 (UTC-10)",
    "GMT Standard Time": "英国伦敦时间 (UTC+0)",
    "Romance Standard Time": "法国巴黎时间 (UTC+1)",
    "W. Europe Standard Time": "中欧西部时间 (UTC+1)",
    "Central European Standard Time": "中欧时间 (UTC+1)",
    "SE Asia Standard Time": "东南亚时间 (UTC+7)",
    "AUS Eastern Standard Time": "澳大利亚东部时间 (UTC+10)",
    "India Standard Time": "印度标准时间 (UTC+5:30)",
    "Russian Standard Time": "莫斯科时间 (UTC+3)",
    "Turkey Standard Time": "土耳其时间 (UTC+3)",
    "Arabian Standard Time": "阿联酋迪拜时间 (UTC+4)",
    "E. South America Standard Time": "巴西利亚时间 (UTC-3)",
    "New Zealand Standard Time": "新西兰时间 (UTC+12)",
    "Atlantic Standard Time": "大西洋时间 (UTC-4)",
    "UTC": "协调世界时 (UTC+0)",
}

IANA_TZ_ZH: Dict[str, str] = {
    "America/Los_Angeles": "美国太平洋时间 · 洛杉矶 (UTC-8)",
    "America/Vancouver": "加拿大太平洋时间 · 温哥华 (UTC-8)",
    "America/Denver": "美国山地时间 · 丹佛 (UTC-7)",
    "America/Phoenix": "美国亚利桑那时间 · 凤凰城 (UTC-7)",
    "America/Chicago": "美国中部时间 · 芝加哥 (UTC-6)",
    "America/New_York": "美国东部时间 · 纽约 (UTC-5)",
    "America/Toronto": "加拿大东部时间 · 多伦多 (UTC-5)",
    "America/Detroit": "美国东部时间 · 底特律 (UTC-5)",
    "America/Anchorage": "美国阿拉斯加时间 (UTC-9)",
    "Pacific/Honolulu": "美国夏威夷时间 (UTC-10)",
    "Europe/London": "英国伦敦时间 (UTC+0)",
    "Europe/Dublin": "爱尔兰都柏林时间 (UTC+0)",
    "Europe/Paris": "法国巴黎时间 (UTC+1)",
    "Europe/Berlin": "德国柏林时间 (UTC+1)",
    "Europe/Amsterdam": "荷兰阿姆斯特丹时间 (UTC+1)",
    "Europe/Zurich": "瑞士苏黎世时间 (UTC+1)",
    "Europe/Stockholm": "瑞典斯德哥尔摩时间 (UTC+1)",
    "Europe/Warsaw": "波兰华沙时间 (UTC+1)",
    "Europe/Madrid": "西班牙马德里时间 (UTC+1)",
    "Europe/Rome": "意大利罗马时间 (UTC+1)",
    "Europe/Vienna": "奥地利维也纳时间 (UTC+1)",
    "Europe/Helsinki": "芬兰赫尔辛基时间 (UTC+2)",
    "Asia/Tokyo": "日本东京时间 (UTC+9)",
    "Asia/Seoul": "韩国首尔时间 (UTC+9)",
    "Asia/Singapore": "新加坡时间 (UTC+8)",
    "Asia/Kuala_Lumpur": "马来西亚吉隆坡时间 (UTC+8)",
    "Asia/Taipei": "中国台北时间 (UTC+8)",
    "Asia/Shanghai": "北京时间 (UTC+8)",
    "Asia/Hong_Kong": "中国香港时间 (UTC+8)",
    "Asia/Ho_Chi_Minh": "越南胡志明时间 (UTC+7)",
    "Asia/Bangkok": "泰国曼谷时间 (UTC+7)",
    "Asia/Jakarta": "印度尼西亚雅加达时间 (UTC+7)",
    "Asia/Manila": "菲律宾马尼拉时间 (UTC+8)",
    "Asia/Dubai": "阿联酋迪拜时间 (UTC+4)",
    "Asia/Kolkata": "印度时间 (UTC+5:30)",
    "Australia/Sydney": "澳大利亚悉尼时间 (UTC+10)",
    "Australia/Melbourne": "澳大利亚墨尔本时间 (UTC+10)",
    "Pacific/Auckland": "新西兰奥克兰时间 (UTC+12)",
    "UTC": "协调世界时 (UTC+0)",
    "Etc/UTC": "协调世界时 (UTC+0)",
}

COUNTRY_CODE_ZH: Dict[str, str] = {
    "US": "美国", "JP": "日本", "SG": "新加坡", "HK": "中国香港", "TW": "中国台湾",
    "CN": "中国大陆", "GB": "英国", "UK": "英国", "DE": "德国", "FR": "法国",
    "NL": "荷兰", "CA": "加拿大", "AU": "澳大利亚", "KR": "韩国", "CH": "瑞士",
    "IE": "爱尔兰", "SE": "瑞典", "NO": "挪威", "FI": "芬兰", "DK": "丹麦",
    "PL": "波兰", "IT": "意大利", "ES": "西班牙", "AT": "奥地利", "BE": "比利时",
    "CZ": "捷克", "RO": "罗马尼亚", "PT": "葡萄牙", "LU": "卢森堡", "TR": "土耳其",
    "RU": "俄罗斯", "UA": "乌克兰", "AE": "阿联酋", "IN": "印度", "VN": "越南",
    "TH": "泰国", "MY": "马来西亚", "ID": "印度尼西亚", "PH": "菲律宾", "NZ": "新西兰",
    "BR": "巴西", "MX": "墨西哥", "AR": "阿根廷", "CL": "智利", "ZA": "南非",
    "IL": "以色列", "IS": "冰岛",
}

OVERALL_LEVEL_ZH: Dict[str, str] = {"green": "正常", "yellow": "警告", "red": "异常"}
FIREWALL_PROFILE_ZH: Dict[str, str] = {"Domain": "域网络", "Private": "专用网络", "Public": "公用网络"}
_IANA_REGION_ZH: Dict[str, str] = {
    "America/": "美洲/",
    "Europe/": "欧洲/",
    "Asia/": "亚洲/",
    "Australia/": "澳洲/",
    "Pacific/": "太平洋/",
    "Africa/": "非洲/",
}


def format_timezone_zh(tz: str) -> str:
    """将 IANA 或 Windows 时区 ID 格式化为直观中文名称，未收录时保留可读地区名。"""
    cleaned = str(tz or "").strip()
    if not cleaned:
        return ""
    if cleaned in IANA_TZ_ZH:
        return IANA_TZ_ZH[cleaned]
    if cleaned in WINDOWS_TZ_ZH:
        return WINDOWS_TZ_ZH[cleaned]
    mapped = IANA_TO_WINDOWS_TZ.get(cleaned, "")
    if mapped in WINDOWS_TZ_ZH:
        return WINDOWS_TZ_ZH[mapped]
    for prefix, zh_prefix in _IANA_REGION_ZH.items():
        if cleaned.startswith(prefix):
            return zh_prefix + cleaned[len(prefix):].replace("_", " ")
    return cleaned


def format_country_zh(country_code: str, fallback: str = "") -> str:
    """按 ISO 国家/地区代码返回中文名称。"""
    code = str(country_code or "").strip().upper()
    return COUNTRY_CODE_ZH.get(code) or str(fallback or "").strip() or str(country_code or "")


@dataclass
class GuardConfig:
    monitored_probe_ip: str = ""
    poll_interval_sec: int = 60
    fast_watch_interval_sec: int = 3
    alert_sound: bool = True
    auto_kill_claude_on_critical: bool = False
    protection_enabled: bool = False
    extra_claude_exes: List[str] = field(default_factory=list)
    config_warning: str = field(default="", init=False)


@dataclass
class SystemBackup:
    original_timezone: Optional[str] = None
    ipv6_disabled_adapters: List[str] = field(default_factory=list)
    dns_backup: Dict[str, List[str]] = field(default_factory=dict)
    webrtc_modified: bool = False
    webrtc_previous: Dict[str, Optional[List[Any]]] = field(default_factory=dict)


def _ensure_state_dir() -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)


def _read_config(path: Path) -> GuardConfig:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("配置根节点无效")
    fields = {f.name for f in GuardConfig.__dataclass_fields__.values() if f.init}
    cfg = GuardConfig(**{k: v for k, v in raw.items() if k in fields})
    if not isinstance(cfg.monitored_probe_ip, str):
        raise ValueError("监控 IP 无效")
    if cfg.monitored_probe_ip:
        ip_address(cfg.monitored_probe_ip)
    if type(cfg.poll_interval_sec) is not int or cfg.poll_interval_sec < 15:
        cfg.poll_interval_sec = GuardConfig.poll_interval_sec
    if type(cfg.fast_watch_interval_sec) is not int or not 2 <= cfg.fast_watch_interval_sec <= 15:
        cfg.fast_watch_interval_sec = GuardConfig.fast_watch_interval_sec
    if any(type(getattr(cfg, key)) is not bool for key in ("auto_kill_claude_on_critical", "alert_sound", "protection_enabled")):
        raise ValueError("开关配置无效")
    if not isinstance(cfg.extra_claude_exes, list) or not all(isinstance(p, str) for p in cfg.extra_claude_exes):
        raise ValueError("附加路径无效")
    return cfg


def _config_data(cfg: GuardConfig) -> dict:
    data = asdict(cfg)
    data.pop("config_warning")
    return data


def load_config(*, seed_snapshot: bool = False) -> GuardConfig:
    snapshot = CONFIG_FILE.with_suffix(".last-good.json")
    try:
        cfg = _read_config(CONFIG_FILE)
    except (OSError, ValueError, RecursionError) as error:
        if isinstance(error, FileNotFoundError) and not snapshot.exists():
            return GuardConfig()
    else:
        if seed_snapshot and not snapshot.exists():
            try:
                _save_json(snapshot, _config_data(cfg))
            except OSError:
                cfg.config_warning = "无法备份当前防护配置，请检查配置目录权限。"
        return cfg
    try:
        cfg = _read_config(snapshot)
        cfg.config_warning = "主配置异常，正在使用上次保存的配置，请核对监控设置。"
    except (OSError, ValueError, RecursionError):
        cfg = GuardConfig()
        cfg.config_warning = "防护配置无法恢复，正在使用默认值，请重新确认监控与联动开关。"
    return cfg


def save_config(cfg: GuardConfig) -> None:
    data = _config_data(cfg)
    _save_json(CONFIG_FILE, data)
    _save_json(CONFIG_FILE.with_suffix(".last-good.json"), data)
    cfg.config_warning = ""


def load_backup() -> SystemBackup:
    _ensure_state_dir()
    if not BACKUP_FILE.exists():
        return SystemBackup()
    try:
        raw = json.loads(BACKUP_FILE.read_text(encoding="utf-8"))
        valid_keys = {f.name for f in SystemBackup.__dataclass_fields__.values()}
        filtered = {k: v for k, v in raw.items() if k in valid_keys}
        backup = SystemBackup(**filtered)
        if not isinstance(backup.dns_backup, dict) or not all(
            isinstance(servers, list) and all(isinstance(server, str) for server in servers)
            for servers in backup.dns_backup.values()
        ):
            raise ValueError("DNS 备份格式无效")
        if not isinstance(backup.ipv6_disabled_adapters, list) or not all(
            isinstance(adapter, str) for adapter in backup.ipv6_disabled_adapters
        ):
            raise ValueError("IPv6 备份格式无效")
        if not isinstance(backup.webrtc_previous, dict):
            raise ValueError("WebRTC 备份格式无效")
        if not all(
            value is None or (isinstance(value, list) and len(value) == 2 and type(value[0]) is int)
            for value in backup.webrtc_previous.values()
        ):
            raise ValueError("WebRTC 备份值类型无效")
        if backup.original_timezone is not None and not isinstance(backup.original_timezone, str):
            raise ValueError("时区备份格式无效")
        return backup
    except (OSError, ValueError, AttributeError, TypeError) as exc:
        raise ValueError(f"无法读取系统备份 {BACKUP_FILE.name}：{exc}") from exc


def save_backup(backup: SystemBackup) -> None:
    _save_json(BACKUP_FILE, asdict(backup))


def _save_json(path: Path, data: Dict[str, Any]) -> None:
    _ensure_state_dir()
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=path.parent, prefix=f".{path.stem}.", suffix=".tmp", delete=False
    ) as file:
        temporary = Path(file.name)
        try:
            json.dump(data, file, ensure_ascii=False, indent=2)
            file.flush()
            os.fsync(file.fileno())
            file.close()
            for attempt in range(5):
                try:
                    temporary.replace(path)
                    break
                except PermissionError:
                    if attempt == 4:
                        raise
                    # Windows readers may briefly hold the destination without share-delete.
                    time.sleep(0.02 * (attempt + 1))
        finally:
            file.close()
            temporary.unlink(missing_ok=True)
