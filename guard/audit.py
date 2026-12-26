"""仅保存状态变化、诊断项标识和处理结果，避免写入 IP、路径或异常原文。"""

import json
import threading
from datetime import datetime
from pathlib import Path


class AuditLog:
    limit = 256 * 1024

    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.Lock()
        self._last = None

    def record_report(self, report) -> None:
        issues = {i.id: i.level for i in report.items if i.level in {"FAIL", "WARN", "UNKNOWN"}}
        state = (report.overall, issues)
        if state != self._last:
            self.write("scan", status=report.overall, issues=issues)
            self._last = state

    def write(self, event: str, **fields) -> None:
        with self._lock:
            if event == "scan_failed":
                self._last = None
            row = {"time": datetime.now().astimezone().isoformat(timespec="seconds"), "event": event, **fields}
            line = json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n"
            if self.path.exists() and self.path.stat().st_size + len(line.encode()) > self.limit:
                self.path.replace(self.path.with_suffix(".jsonl.1"))
            with self.path.open("a", encoding="utf-8", newline="\n") as stream:
                stream.write(line)
