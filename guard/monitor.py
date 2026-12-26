"""巡检调度状态。系统回调只登记变化，耗时操作由巡检线程执行。"""

import threading
import time


class Monitor:
    SETTLE_SECONDS = 0.8
    STALL_SECONDS = 90

    def __init__(self):
        self.wake = threading.Event()
        self._lock = threading.Lock()
        self.version = 0
        self.verified = 0
        self.changed_at = 0.0
        self.reason = ""
        self.last_full = None
        self.heartbeat = time.monotonic()
        self.stalled = False
        self.last_fault = ""
        self.last_pids = None
        self.last_scope = None
        self._announced = False

    @property
    def pending(self) -> str:
        return self.reason if self.version != self.verified else ""

    def request(self, reason: str, *, settle: bool = True, resumed: bool = False) -> None:
        with self._lock:
            if resumed:
                self.heartbeat = time.monotonic()
            self.reason = reason
            self.changed_at = time.monotonic() if settle else 0.0
            self.version += 1
            self.wake.set()

    def take_notice(self) -> str:
        with self._lock:
            if not self.pending or self._announced:
                return ""
            self._announced = True
            return self.reason

    def accept(self, version: int) -> bool:
        with self._lock:
            if self.version != version or self.stalled:
                return False
            self.verified = version
            self.last_full = time.monotonic()
            self._announced = False
            return True

    def settle_remaining(self) -> float:
        return max(0.0, self.changed_at + self.SETTLE_SECONDS - time.monotonic()) if self.pending else 0.0

    def fast_changes(self, fast: dict, protected: bool) -> str:
        pids = fast.get("claude_pids", set())
        scope = (fast.get("rule_stamp") if protected else None, fast.get("interfaces"), fast.get("proxy_processes"))
        old = self.last_scope
        self.last_scope = scope
        if old is not None and old != scope:
            if old[2] != scope[2]:
                return "代理客户端或内核运行状态发生变化"
            return "防火墙规则或网卡发生变化"
        if self.last_pids is not None and pids - self.last_pids:
            return "发现新的 Claude 进程"
        return ""
