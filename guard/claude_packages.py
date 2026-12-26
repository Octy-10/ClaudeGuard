"""Distinguish current MSIX program paths from newer, deferred packages."""

import re
import time
from pathlib import Path

from .sysutil import _scan_claude_root


_PACKAGE = re.compile(r"Claude_(\d+\.\d+\.\d+\.\d+)_([a-z0-9]+_[a-z0-9.-]*_[a-z0-9]+)", re.I)


def _package_key(folder: Path):
    match = _PACKAGE.fullmatch(folder.name)
    if match:
        return match[2].casefold(), tuple(map(int, match[1].split(".")))
    return None


def _programs(folder: Path) -> list[str]:
    # The package can be mid-deployment. Do not cache a partial tree for five minutes.
    app = folder / "app"
    if not (app / "claude.exe").is_file():
        return []
    return [str(path) for path in _scan_claude_root(
        folder, app.stat().st_mtime_ns, int(time.monotonic() // 60), True
    ) if path.is_file()]


def package_targets(registered: list[str] | None, running: list[str],
                    configured: list[str], deferred: list[str]) -> tuple[list[str], list[str], bool]:
    """Only registered, running and explicitly configured paths are mandatory.

    The parent WindowsApps directory may deny enumeration even when the user's
    registered package is readable. Never infer the active version from a glob.
    """
    required = {path.casefold(): path for path in configured + running}
    upcoming = {}
    known = registered is not None
    for location in registered or []:
        current = Path(location)
        key = _package_key(current)
        if not current.is_absolute() or not key:
            known = False
            continue
        try:
            programs = _programs(current)
        except OSError:
            programs = []
        if not programs:
            known = False
            continue
        required.update((p.casefold(), p) for p in programs)
        siblings = {current.parent / name for name in deferred if _PACKAGE.fullmatch(name)}
        try:
            siblings.update(current.parent.glob("Claude_*"))
        except OSError:
            pass  # The deployment event still supplies a direct path.
        for sibling in sorted(siblings):
            other = _package_key(sibling)
            if other and other[0] == key[0] and other[1] > key[1]:
                try:
                    upcoming.update((p.casefold(), p) for p in _programs(sibling))
                except OSError:
                    continue
    return list(required.values()), [p for k, p in upcoming.items() if k not in required], known
