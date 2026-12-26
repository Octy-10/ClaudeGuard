"""Windows 系统状态只读采集层（注册表 0ms 直读 + 单次 PowerShell 网络快照）。

职责单一：只负责采集原始系统事实，不做风控判定或文案拼装。
"""

from __future__ import annotations

import ctypes
import re
import winreg
from ctypes import wintypes
from typing import Any, Dict, List

from .config import CLASH_VERGE_CORES, FIREWALL_PROFILE_KEYS
from .proxy_clients import active_proxy_processes
from .sysutil import CLAUDE_DESKTOP_FILTER, PHYSICAL_ADAPTER_FILTER, run_ps_json

TH32CS_SNAPPROCESS = 0x00000002
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
ERROR_BUFFER_OVERFLOW = 111
GAA_FLAG_FAST_MINIMAL = 0x000F  # SKIP_UNICAST|ANYCAST|MULTICAST|DNS_SERVER
IF_OPER_STATUS_UP = 1
IF_TYPE_SOFTWARE_LOOPBACK = 24
_TUN_NAME_PATTERN = (
    r"Mihomo|Clash|FlClash|sing-?box|sing-?tun|v2ray|xray|WireGuard|Wintun|"
    r"\btun\d*\b|Neko|Hiddify|WARP|Tailscale|Mullvad|Proton"
)
_TUN_DESC_PATTERN = (
    r"Wintun|Meta Tunnel|Mihomo|sing-?tun|WireGuard|TAP-Windows|"
    r"CloudflareWARP|Tailscale|\btun\d*\b"
)
_TUN_EXCLUDE_PATTERN = r"Teredo|Loopback|WAN Miniport|Hyper-V|VMware|VirtualBox|Kernel Debug"
_TUN_NAME_RE = re.compile(_TUN_NAME_PATTERN, re.IGNORECASE)
_TUN_DESC_RE = re.compile(_TUN_DESC_PATTERN, re.IGNORECASE)
_TUN_EXCLUDE_RE = re.compile(_TUN_EXCLUDE_PATTERN, re.IGNORECASE)


class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


class _IP_ADAPTER_ADDRESSES_MIN(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.ULONG),
        ("IfIndex", wintypes.DWORD),
        ("Next", ctypes.c_void_p),
        ("AdapterName", ctypes.c_char_p),
        ("FirstUnicastAddress", ctypes.c_void_p),
        ("FirstAnycastAddress", ctypes.c_void_p),
        ("FirstMulticastAddress", ctypes.c_void_p),
        ("FirstDnsServerAddress", ctypes.c_void_p),
        ("DnsSuffix", wintypes.LPWSTR),
        ("Description", wintypes.LPWSTR),
        ("FriendlyName", wintypes.LPWSTR),
        ("PhysicalAddress", ctypes.c_ubyte * 8),
        ("PhysicalAddressLength", wintypes.DWORD),
        ("Flags", wintypes.DWORD),
        ("Mtu", wintypes.DWORD),
        ("IfType", wintypes.DWORD),
        ("OperStatus", ctypes.c_int),
        ("Ipv6IfIndex", wintypes.DWORD),
    ]


_kernel32 = ctypes.windll.kernel32
_kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
_kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
_kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
_kernel32.Process32FirstW.restype = wintypes.BOOL
_kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
_kernel32.Process32NextW.restype = wintypes.BOOL
_kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
_kernel32.CloseHandle.restype = wintypes.BOOL

_iphlpapi = ctypes.windll.iphlpapi
_iphlpapi.GetAdaptersAddresses.argtypes = [
    wintypes.ULONG,
    wintypes.ULONG,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.POINTER(wintypes.ULONG),
]
_iphlpapi.GetAdaptersAddresses.restype = wintypes.ULONG


def _fast_list_process_names() -> tuple[set[str], set[int]]:
    """纯 Win32 Toolhelp 快照读取运行中进程名（~2ms，零子进程）。"""
    names: set[str] = set()
    claude = set()
    snap = _kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap == INVALID_HANDLE_VALUE:
        return names, claude
    try:
        entry = _PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        if _kernel32.Process32FirstW(snap, ctypes.byref(entry)):
            while True:
                if entry.szExeFile:
                    name = entry.szExeFile.lower()
                    names.add(name)
                    if name == "claude.exe":
                        claude.add(entry.th32ProcessID)
                if not _kernel32.Process32NextW(snap, ctypes.byref(entry)):
                    break
    finally:
        _kernel32.CloseHandle(snap)
    return names, claude


def _adapter_snapshot() -> tuple[dict[int, str], frozenset]:
    """一次遍历同时获得在线隧道及网卡状态，不采集 IP 地址。"""
    buf_len = wintypes.ULONG(32768)
    for _ in range(3):
        buf = ctypes.create_string_buffer(buf_len.value)
        rc = _iphlpapi.GetAdaptersAddresses(0, GAA_FLAG_FAST_MINIMAL, None, buf, ctypes.byref(buf_len))
        if rc == 0:
            interfaces = {}
            states = set()
            ptr = ctypes.addressof(buf)
            while ptr:
                node = _IP_ADAPTER_ADDRESSES_MIN.from_address(ptr)
                fname = node.FriendlyName or ""
                desc = node.Description or ""
                states.add((node.IfIndex, fname, node.OperStatus))
                if (
                    node.IfType != IF_TYPE_SOFTWARE_LOOPBACK
                    and not (_TUN_EXCLUDE_RE.search(fname) or _TUN_EXCLUDE_RE.search(desc))
                    and (_TUN_NAME_RE.search(fname) or _TUN_DESC_RE.search(desc))
                    and node.OperStatus == IF_OPER_STATUS_UP
                ):
                    for index in (node.IfIndex, node.Ipv6IfIndex):
                        if index:
                            interfaces[index] = fname or desc
                ptr = node.Next
            return interfaces, frozenset(states)
        if rc != ERROR_BUFFER_OVERFLOW:
            break
    raise OSError(rc, "无法枚举网络接口")


def active_tuns() -> dict[int, str]:
    return _adapter_snapshot()[0]


def _firewall_rule_stamp() -> int | None:
    # 本地规则键的修改时间只用于提前复核。生效判断始终以 ActiveStore 为准。
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules") as key:
            return winreg.QueryInfoKey(key)[2]
    except OSError:
        return None


def _fast_read_firewall_disabled_hint() -> List[str]:
    """Read local profile hints. The full ActiveStore probe decides actual enforcement."""
    disabled: List[str] = []
    for label, sub in FIREWALL_PROFILE_KEYS.items():
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                rf"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{sub}",
                0,
                winreg.KEY_READ,
            ) as key:
                val, _ = winreg.QueryValueEx(key, "EnableFirewall")
                if not bool(val):
                    disabled.append(label)
        except OSError:
            pass
    return disabled


def probe_fast_local_health() -> Dict[str, Any]:
    """超轻量纯 Win32 本地健康快检（~5ms，零 PowerShell，零外网请求），供 3 秒实时哨兵使用。"""
    from .routes import tun_route_verified

    procs, claude = _fast_list_process_names()
    interfaces, states = _adapter_snapshot()
    return {
        "interfaces": states,
        "rule_stamp": _firewall_rule_stamp(),
        "proxy_processes": active_proxy_processes(procs),
        "mihomo_running": not procs.isdisjoint(CLASH_VERGE_CORES),
        "tun_up": bool(interfaces),
        "tun_names": list(interfaces.values()),
        "route_ok": tun_route_verified(interfaces),
        "claude_pids": claude,
        "fw_disabled_hint": _fast_read_firewall_disabled_hint(),
    }


def normalize_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def read_old_service() -> str:
    old_svc = ""
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services\cc-hahaeasy",
            0,
            winreg.KEY_READ,
        ):
            old_svc = "Installed"
    except OSError:
        old_svc = ""

    return old_svc


def check_old_hklm_run() -> bool:
    """检查是否存在旧版 cc-hahaeasy 开机自启注册表项。"""
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            0,
            winreg.KEY_READ,
        ) as key:
            winreg.QueryValueEx(key, "cc-hahaeasy")
            return True
    except OSError:
        return False


def probe_system_snapshot() -> Dict[str, Any]:
    """单次 PowerShell 采集网卡、DNS、进程并补充旧服务状态。

    仅统计当前交互会话的桌面端安装路径，排除后台服务与命令行工具。
    """
    old_svc = read_old_service()
    ps = (
        "$ErrorActionPreference='SilentlyContinue';"
        "try { $rawProcs = @(Get-Process -ErrorAction Stop);"
        "$allNet = @(Get-NetAdapter -ErrorAction Stop) } catch {"
        "  [Console]::Error.WriteLine($_.Exception.Message); exit 1 };"
        "$procs = @($rawProcs | ForEach-Object { $_.ProcessName + '.exe' } | Select-Object -Unique);"
        f"$desktop = @($rawProcs | Where-Object {{ {CLAUDE_DESKTOP_FILTER} }});"
        "$claudeProcs = $desktop.Count;"
        "$apps = @($desktop | Select-Object -ExpandProperty Path -Unique);"
        "$tuns = @($allNet | Where-Object { "
        f"  -not $_.HardwareInterface -and ($_.Name -match '{_TUN_NAME_PATTERN}' -or $_.InterfaceDescription -match '{_TUN_DESC_PATTERN}') -and "
        f"  ($_.Name -notmatch '{_TUN_EXCLUDE_PATTERN}' -and $_.InterfaceDescription -notmatch '{_TUN_EXCLUDE_PATTERN}') "
        "} | ForEach-Object { [pscustomobject]@{ index=$_.ifIndex; name=[string]$_.Name; status=[string]$_.Status; desc=[string]$_.InterfaceDescription } });"
        f"$phys = @($allNet | Where-Object {{ {PHYSICAL_ADAPTER_FILTER} }});"
        "$connections = @();"
        "if ($claudeProcs) { try {"
        "  $owners = @{}; foreach ($p in $desktop) { $owners[$p.Id] = $true };"
        "  $byAddr = @{};"
        "  foreach ($a in (Get-NetIPAddress -ErrorAction Stop)) {"
        "    $byAddr[$a.IPAddress] = if ($a.InterfaceIndex -in $phys.ifIndex) { 'physical' }"
        "      elseif ($a.InterfaceIndex -in $tuns.index) { 'tun' } else { 'other' }"
        "  };"
        "  $connections = @(Get-NetTCPConnection -ErrorAction Stop | Where-Object {"
        "    $_.State -eq 'Established' -and $owners[[int]$_.OwningProcess]"
        "  } | ForEach-Object { [pscustomobject]@{remote=$_.RemoteAddress;kind=$byAddr[$_.LocalAddress]} });"
        "} catch { $connections = $null };"
        "try {"
        "  $udp = @(Get-NetUDPEndpoint -ErrorAction Stop | Where-Object { $owners[[int]$_.OwningProcess] } |"
        "    ForEach-Object { if ($byAddr[$_.LocalAddress]) { $byAddr[$_.LocalAddress] } else { 'other' } });"
        "} catch { $udp = $null } };"
        "$ipv6 = @($phys | ForEach-Object { "
        "  $b = Get-NetAdapterBinding -Name ([WildcardPattern]::Escape($_.Name)) -ComponentID ms_tcpip6; "
        "  $enabled = if ($null -ne $b -and $null -ne $b.Enabled) { [bool]$b.Enabled }; "
        "  [pscustomobject]@{ name=[string]$_.Name; status=[string]$_.Status; ipv6=$enabled } "
        "});"
        "$dns = @($phys | ForEach-Object { "
        "  $d = Get-DnsClientServerAddress -InterfaceAlias $_.Name -AddressFamily IPv4; "
        "  [pscustomobject]@{ name=[string]$_.Name; status=[string]$_.Status; servers=@($d.ServerAddresses) } "
        "});"
        "[pscustomobject]@{ procs=$procs; claude_procs=$claudeProcs; desktop_paths=$apps; connections=$connections;"
        " udp=$udp; tuns=$tuns; ipv6=$ipv6; dns=$dns } | ConvertTo-Json -Depth 4 -Compress"
    )
    ok, data, error = run_ps_json(ps, timeout=12)
    base: Dict[str, Any] = data if (ok and isinstance(data, dict)) else {
        "procs": [],
        "claude_procs": 0,
        "tuns": [],
        "ipv6": [],
        "dns": [],
        "error": error or "系统网络快照不可用",
    }
    base["old_svc"] = old_svc
    return base
