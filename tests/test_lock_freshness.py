"""The weekly lock-freshness decision, with PyPI replaced by fixed data."""

from __future__ import annotations

import importlib.util
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

SCRIPT = Path(__file__).parent.parent / "deploy" / "scripts" / "check_lock_freshness.py"
_spec = importlib.util.spec_from_file_location("check_lock_freshness", SCRIPT)
assert _spec and _spec.loader
lf = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lf)

NOW = datetime(2026, 12, 28, 12, tzinfo=UTC)


def release(age: timedelta, yanked: bool = False) -> list[dict[str, Any]]:
    return [{"upload_time_iso_8601": (NOW - age).isoformat(), "yanked": yanked}]


def advisory(fixed_in: str, withdrawn: str | None = None) -> dict[str, Any]:
    return {"id": "GHSA-test", "fixed_in": [fixed_in], "withdrawn": withdrawn}


def run(
    releases: dict[str, list[dict[str, Any]]],
    advisories: list[dict[str, Any]] | None = None,
    locked: dict[str, str] | None = None,
    fresh: dict[str, str] | None = None,
) -> tuple[list[str], list[str]]:
    def fetch(path: str) -> dict[str, Any]:
        if "/" in path:
            return {"vulnerabilities": advisories or []}
        return {"releases": releases}

    return lf.compare(locked or {"pkg": "1.0"}, fresh or {"pkg": "1.2"}, NOW, fetch)


def test_same_versions_need_no_lookup() -> None:
    def fetch(path: str) -> dict[str, Any]:
        raise AssertionError(path)

    assert lf.compare({"pkg": "1.0"}, {"pkg": "1.0"}, NOW, fetch) == ([], [])


@pytest.mark.parametrize(
    ("age", "is_stale"),
    [
        (timedelta(days=1), False),
        (timedelta(days=7) - timedelta(seconds=1), False),
        (timedelta(days=7), True),
        (timedelta(days=30), True),
    ],
)
def test_a_release_counts_after_seven_days(age: timedelta, is_stale: bool) -> None:
    stale, waiting = run({"1.2": release(age)})
    assert (bool(stale), bool(waiting)) == (is_stale, not is_stale)


def test_frequent_releases_do_not_hide_an_older_one() -> None:
    stale, _ = run({"1.1": release(timedelta(days=9)), "1.2": release(timedelta(hours=2))})
    assert stale == ["pkg 1.0 -> 1.1: out for at least 7 days"]


def test_yanked_prerelease_and_out_of_range_versions_are_ignored() -> None:
    old = timedelta(days=90)
    stale, waiting = run(
        {
            "0.9": release(old),
            "1.1": release(old, yanked=True),
            "1.2rc1": release(old),
            "1.2": release(timedelta(days=1)),
            "2.0": release(old),
        }
    )
    assert stale == []
    assert len(waiting) == 1


def test_a_security_fix_does_not_wait() -> None:
    stale, waiting = run({"1.2": release(timedelta(hours=1))}, [advisory("1.2")])
    assert stale == ["pkg 1.0 -> 1.2: fixes GHSA-test, no waiting period"]
    assert waiting == []


@pytest.mark.parametrize(
    "entry",
    [advisory("1.2", withdrawn="2026-12-01T00:00:00Z"), advisory("1.3")],
    ids=["withdrawn", "fix out of reach"],
)
def test_advisories_that_a_refresh_cannot_fix_do_not_skip_the_wait(entry: dict[str, Any]) -> None:
    stale, waiting = run({"1.2": release(timedelta(hours=1))}, [entry])
    assert stale == []
    assert len(waiting) == 1


@pytest.mark.parametrize(
    ("locked", "fresh"),
    [
        ({"pkg": "1.0"}, {"pkg": "1.0", "extra": "1.0"}),
        ({"pkg": "1.0", "extra": "1.0"}, {"pkg": "1.0"}),
        ({"pkg": "1.2"}, {"pkg": "1.0"}),
    ],
    ids=["added", "removed", "downgraded"],
)
def test_other_differences_fail_unless_a_waiting_release_explains_them(
    locked: dict[str, str], fresh: dict[str, str]
) -> None:
    stale, waiting = run({}, locked=locked, fresh=fresh)
    assert len(stale) == 1
    assert waiting == []

    stale, waiting = run(
        {"1.2": release(timedelta(days=1))},
        locked={**locked, "young": "1.0"},
        fresh={**fresh, "young": "1.2"},
    )
    assert stale == []
    assert len(waiting) == 2


def test_an_unreadable_pypi_is_an_error_not_a_pass() -> None:
    def fetch(path: str) -> dict[str, Any]:
        raise OSError(path)

    with pytest.raises(OSError, match="pkg"):
        lf.compare({"pkg": "1.0"}, {"pkg": "1.2"}, NOW, fetch)


def test_pins_reads_the_committed_lock() -> None:
    lock = (SCRIPT.parents[2] / "requirements.lock").read_text(encoding="utf-8")
    assert len(lf.pins(lock)) == lock.count("==")
    assert "fastapi" in lf.pins(lock)


def test_an_empty_lock_fails(tmp_path: Path) -> None:
    empty = tmp_path / "empty.lock"
    empty.write_text("# nothing pinned\n", encoding="utf-8")
    assert lf.main(str(empty), str(empty)) == 1
