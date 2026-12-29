"""Compare requirements.lock with a fresh compile and decide whether it needs a refresh.

A release that came out yesterday is not a reason to turn the weekly check red, so a newer version
counts only once it has been on PyPI for MIN_AGE_DAYS. One exception has no waiting period: when
PyPI lists a known vulnerability in the pinned version and the fresh compile contains the fix, the
check fails at once.

It fails when, for any package:
  * the pinned version has a published advisory that is fixed in a version we could move to
  * a newer version, no newer than the fresh compile picked, is at least MIN_AGE_DAYS old
  * the two files differ in a way that no waiting release explains (added, removed or downgraded)
It also fails when PyPI cannot be read, so an outage never looks like a current lock.

Advisories come from PyPI's own data. A release whose advisory is not published yet looks like any
other release and waits. `pip-audit` in security.yml checks the same lock independently.

Usage: python deploy/scripts/check_lock_freshness.py requirements.lock FRESH_LOCK
"""

from __future__ import annotations

import json
import re
import sys
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

try:
    from packaging.version import Version
except ImportError:  # a bare CI interpreter has pip, which carries its own copy
    from pip._vendor.packaging.version import Version  # type: ignore[assignment]

MIN_AGE_DAYS = 7
PIN = re.compile(r"^([A-Za-z0-9_.-]+)==([^\s\\;]+)", re.MULTILINE)

Fetch = Callable[[str], dict[str, Any]]


def pins(lock_text: str) -> dict[str, str]:
    return dict(PIN.findall(lock_text))


def fetch_pypi(path: str) -> dict[str, Any]:
    url = f"https://pypi.org/pypi/{path}/json"
    with urllib.request.urlopen(url, timeout=30) as response:
        data: dict[str, Any] = json.load(response)
    return data


def settled_version(
    releases: dict[str, list[dict[str, Any]]], pinned: str, fresh: str, cutoff: datetime
) -> str | None:
    """Newest release above `pinned`, up to `fresh`, that was first uploaded before `cutoff`."""
    settled = []
    for text, files in releases.items():
        usable = [f for f in files if not f["yanked"]]
        if not usable:
            continue
        version = Version(text)
        if version.is_prerelease or not Version(pinned) < version <= Version(fresh):
            continue
        if min(datetime.fromisoformat(f["upload_time_iso_8601"]) for f in usable) <= cutoff:
            settled.append(version)
    return str(max(settled)) if settled else None


def fixed_advisories(advisories: list[dict[str, Any]], pinned: str, fresh: str) -> list[str]:
    """Advisories against `pinned` whose fix is no newer than `fresh`."""
    return sorted(
        a["id"]
        for a in advisories
        if not a["withdrawn"]
        and any(Version(pinned) < Version(v) <= Version(fresh) for v in a["fixed_in"])
    )


def compare(
    locked: dict[str, str], fresh: dict[str, str], now: datetime, fetch: Fetch
) -> tuple[list[str], list[str]]:
    """Return (reasons to fail, newer releases that are still waiting)."""
    cutoff = now - timedelta(days=MIN_AGE_DAYS)
    stale: list[str] = []
    waiting: list[str] = []
    unexplained: list[str] = []
    for name in sorted(locked.keys() | fresh.keys()):
        old, new = locked.get(name), fresh.get(name)
        if old == new:
            continue
        if old is None or new is None or Version(new) < Version(old):
            unexplained.append(f"{name}: locked {old or 'nothing'}, fresh {new or 'nothing'}")
            continue
        advisories = fixed_advisories(fetch(f"{name}/{old}")["vulnerabilities"], old, new)
        settled = settled_version(fetch(name)["releases"], old, new, cutoff)
        if advisories:
            stale.append(f"{name} {old} -> {new}: fixes {', '.join(advisories)}, no waiting period")
        elif settled:
            stale.append(f"{name} {old} -> {settled}: out for at least {MIN_AGE_DAYS} days")
        else:
            waiting.append(f"{name} {old} -> {new}: out for less than {MIN_AGE_DAYS} days")
    # A waiting release can add, drop or cap other packages. Without one, the lock itself is off.
    (waiting if waiting else stale).extend(unexplained)
    return stale, waiting


def main(locked_file: str, fresh_file: str) -> int:
    locked = pins(Path(locked_file).read_text(encoding="utf-8"))
    fresh = pins(Path(fresh_file).read_text(encoding="utf-8"))
    if not locked or not fresh:
        print("::error title=lock-freshness::no pinned packages found in one of the files")
        return 1
    stale, waiting = compare(locked, fresh, datetime.now(UTC), fetch_pypi)
    for line in waiting:
        print(f"waiting: {line}")
    for line in stale:
        print(f"stale: {line}")
    if stale:
        print("::warning title=requirements.lock is stale::see the job log for the packages")
        return 1
    print("requirements.lock is current")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
