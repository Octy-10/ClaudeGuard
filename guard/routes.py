"""Windows 本地路由核对及仅通过 TUN 建立的探测连接。"""

import ctypes
import socket
import struct
import time
from ipaddress import ip_address, ip_network

from .config import ANTHROPIC_CIDRS_V4
from .probe import active_tuns

_best = ctypes.WinDLL("iphlpapi").GetBestInterfaceEx
_best.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
_best.restype = ctypes.c_ulong
_SAMPLES = tuple(str(next(iter(ip_network(block).hosts()))) for block in ANTHROPIC_CIDRS_V4)


def best_interface(address: str) -> int:
    ip = ip_address(address)
    if ip.version == 4:
        raw = struct.pack("=HH4s8x", socket.AF_INET, 0, ip.packed)
    else:
        raw = struct.pack("=HHI16sI", socket.AF_INET6, 0, 0, ip.packed, 0)
    index = ctypes.c_ulong()
    return index.value if _best(raw, ctypes.byref(index)) == 0 else 0


def tun_route_verified(interfaces: dict[int, str] | None = None) -> bool:
    try:
        active = active_tuns() if interfaces is None else interfaces
    except OSError:
        return False
    return bool(active) and all(best_interface(ip) in active for ip in _SAMPLES)


def connect_tun(address, timeout, source_address=None):
    """解析一次，按每个目的地址核对路由并绑定接口，保留 HTTPS 原主机名校验。"""
    deadline = time.monotonic() + timeout
    error = OSError("目标路由未通过 TUN 核验，已停止探测")
    for family, kind, proto, _, dest in socket.getaddrinfo(*address, type=socket.SOCK_STREAM):
        index = best_interface(dest[0])
        if not index or index not in active_tuns():
            continue
        if time.monotonic() >= deadline:
            break
        sock = socket.socket(family, kind, proto)
        try:
            sock.settimeout(max(0.01, deadline - time.monotonic()))
            # Windows 的 IP_UNICAST_IF / IPV6_UNICAST_IF 均为 31，字节序不同。
            if family == socket.AF_INET:
                sock.setsockopt(socket.IPPROTO_IP, 31, struct.pack("!I", index))
            else:
                sock.setsockopt(socket.IPPROTO_IPV6, 31, struct.pack("=I", index))
            if source_address:
                sock.bind(source_address)
            sock.connect(dest)
            return sock
        except OSError as exc:
            sock.close()
            error = exc
    raise error
