"""Windows 代理进程归类。客户端窗口、配套内核和后台服务分别处理。"""

from .config import (
    CLASH_VERGE_CORES, CLASH_VERGE_PROCESSES, KNOWN_PROXY_CLIENTS,
    PROXY_CLIENT_FAMILIES, PROXY_CORE_EXECUTABLES, PROXY_FAMILY_ALLOWED_CORES,
)


def active_proxy_processes(names: set[str]) -> set[str]:
    """只保留已知代理进程。其他代理在运行时，单独打开的 Verge 窗口不代表其内核在工作。"""
    active = names.intersection(KNOWN_PROXY_CLIENTS)
    if active.isdisjoint(CLASH_VERGE_CORES):
        if active - CLASH_VERGE_PROCESSES:
            active.discard("clash-verge.exe")
    elif active.isdisjoint(PROXY_FAMILY_ALLOWED_CORES["v2rayn"]):
        active.discard("v2rayn.exe")
    return active


def clash_verge_active(names: set[str]) -> bool:
    return not active_proxy_processes(names).isdisjoint(CLASH_VERGE_PROCESSES)


def proxy_labels(names: set[str]) -> list[str]:
    """同一家族仅显示一次，已识别客户端的配套内核不单独算作冲突。"""
    active = active_proxy_processes(names)
    families = {}
    allowed = set()
    for proc in sorted(active.intersection(PROXY_CLIENT_FAMILIES)):
        family = PROXY_CLIENT_FAMILIES[proc]
        families.setdefault(family, KNOWN_PROXY_CLIENTS[proc])
        allowed.update(PROXY_FAMILY_ALLOWED_CORES.get(family, ()))
    cores = sorted(active.intersection(PROXY_CORE_EXECUTABLES) - allowed)
    return [*families.values(), *(KNOWN_PROXY_CLIENTS[p] for p in cores)]
