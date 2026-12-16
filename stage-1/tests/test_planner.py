"""Unit tests for the Stage 1 rolling-horizon shadow-price planner."""

from __future__ import annotations

from app.models import (
    Advisory,
    Deployment,
    Exposure,
    Plan,
    VersionRange,
    parse_version,
)
from app.planner import PlanStateView, compute_plan


def _rels(pkg: str, versions: list[str]) -> dict[str, list[tuple[tuple[int, int, int], str]]]:
    entries = []
    for v in versions:
        vt = parse_version(v)
        assert vt is not None
        entries.append((vt, v))
    entries.sort(key=lambda x: x[0])
    return {pkg: entries}


def _adv(
    aid: str,
    pkg: str,
    ranges: list[tuple[str | None, str | None]],
    severity: int,
    likelihood: int = 50,
    published_day: int = 0,
    exploited_day: int | None = None,
) -> Advisory:
    return Advisory(
        advisory_id=aid,
        package=pkg,
        ranges=[VersionRange.from_raw(i, f) for i, f in ranges],
        severity=severity,
        likelihood=likelihood,
        published_day=published_day,
        exploited_day=exploited_day,
    )


def test_planner_multi_advisory_bundling_and_avoiding_vulnerable_target() -> None:
    """Upgrading to 1.3.0 closes both A1 and A2 and skips 1.2.0 which falls inside A2."""
    dep = Deployment("d1", "t1", criticality=4, windows=[0], packages={"libz": "1.0.0"})
    a1 = _adv("A1", "libz", [("1.0.0", "1.2.0")], severity=80)
    a2 = _adv("A2", "libz", [("1.0.0", "1.3.0")], severity=70)
    a3 = _adv("A3", "libz", [("1.4.0", None)], severity=95)  # 1.4.0 is newly vulnerable!
    state = PlanStateView(
        deployments={"d1": dep},
        advisories={"A1": a1, "A2": a2, "A3": a3},
        releases_by_package=_rels("libz", ["1.0.0", "1.2.0", "1.3.0", "1.4.0"]),
        exposures={
            ("d1", "A1"): Exposure("d1", "A1", opened_day=0, fix_by=30),
            ("d1", "A2"): Exposure("d1", "A2", opened_day=0, fix_by=30),
        },
        plans={},
    )
    upgrades = compute_plan(state, day=0, slots=1)
    # Must choose 1.3.0 (closes A1+A2, avoids A3 on 1.4.0, avoids leaving A2 open on 1.2.0)
    assert upgrades == [{"deployment_id": "d1", "package": "libz", "version": "1.3.0"}]


def test_planner_prioritizes_upcoming_overdue_cliff() -> None:
    """Two deployments with identical today weight; one crosses fix_by tomorrow (5x cliff)."""
    d1 = Deployment("d1", "t1", criticality=3, windows=[0], packages={"liba": "1.0.0"})
    d2 = Deployment("d2", "t1", criticality=3, windows=[0], packages={"libb": "1.0.0"})
    a1 = _adv("A1", "liba", [("1.0.0", "1.1.0")], severity=80, likelihood=10)
    a2 = _adv("A2", "libb", [("1.0.0", "1.1.0")], severity=80, likelihood=10)
    rels = {**_rels("liba", ["1.0.0", "1.1.0"]), **_rels("libb", ["1.0.0", "1.1.0"])}
    state = PlanStateView(
        deployments={"d1": d1, "d2": d2},
        advisories={"A1": a1, "A2": a2},
        releases_by_package=rels,
        exposures={
            # d1 fix_by is far away (day 40), d2 crosses fix_by on day 8 (day 7 -> overdue on day 8!)
            ("d1", "A1"): Exposure("d1", "A1", opened_day=7, fix_by=40),
            ("d2", "A2"): Exposure("d2", "A2", opened_day=0, fix_by=7),
        },
        plans={},
    )
    upgrades = compute_plan(state, day=7, slots=1)
    assert upgrades == [{"deployment_id": "d2", "package": "libb", "version": "1.1.0"}]


def test_planner_prioritizes_high_exploit_likelihood() -> None:
    """Two identical exposures except A2 has high exploit likelihood (850 vs 5)."""
    d1 = Deployment("d1", "t1", criticality=3, windows=[0], packages={"liba": "1.0.0"})
    d2 = Deployment("d2", "t1", criticality=3, windows=[0], packages={"libb": "1.0.0"})
    a1 = _adv("A1", "liba", [("1.0.0", "1.1.0")], severity=80, likelihood=5, published_day=7)
    a2 = _adv("A2", "libb", [("1.0.0", "1.1.0")], severity=80, likelihood=850, published_day=7)
    rels = {**_rels("liba", ["1.0.0", "1.1.0"]), **_rels("libb", ["1.0.0", "1.1.0"])}
    state = PlanStateView(
        deployments={"d1": d1, "d2": d2},
        advisories={"A1": a1, "A2": a2},
        releases_by_package=rels,
        exposures={
            ("d1", "A1"): Exposure("d1", "A1", opened_day=7, fix_by=37),
            ("d2", "A2"): Exposure("d2", "A2", opened_day=7, fix_by=37),
        },
        plans={},
    )
    upgrades = compute_plan(state, day=7, slots=1)
    assert upgrades == [{"deployment_id": "d2", "package": "libb", "version": "1.1.0"}]


def test_planner_window_scarcity_when_uncongested() -> None:
    """When tomorrow has free slots, prefer weekly dep (gap=7) over daily dep (gap=1)
    when weekly_weight * 7 > daily_weight * 1."""
    d_daily = Deployment("d1", "t1", criticality=2, windows=[0, 1, 2, 3, 4, 5, 6], packages={"liba": "1.0.0"})
    d_weekly = Deployment("d2", "t1", criticality=1, windows=[0], packages={"libb": "1.0.0"})
    a1 = _adv("A1", "liba", [("1.0.0", "1.1.0")], severity=80, likelihood=0)  # 160/day, gap=1 -> 160
    a2 = _adv("A2", "libb", [("1.0.0", "1.1.0")], severity=80, likelihood=0)  # 80/day, gap=7 -> 560
    rels = {**_rels("liba", ["1.0.0", "1.1.0"]), **_rels("libb", ["1.0.0", "1.1.0"])}
    state = PlanStateView(
        deployments={"d1": d_daily, "d2": d_weekly},
        advisories={"A1": a1, "A2": a2},
        releases_by_package=rels,
        exposures={
            ("d1", "A1"): Exposure("d1", "A1", opened_day=0, fix_by=30),
            ("d2", "A2"): Exposure("d2", "A2", opened_day=0, fix_by=30),
        },
        plans={0: Plan(day=0, slots=1, upgrades=[])},
    )
    upgrades = compute_plan(state, day=7, slots=1)
    # Tomorrow (day 8) has 1 estimated slot (rounded from 1 * 0.6 = 1), so d1 can be patched tomorrow!
    assert upgrades == [{"deployment_id": "d2", "package": "libb", "version": "1.1.0"}]


def test_planner_rule4_zero_severity_and_negative_gain_still_fills_slots() -> None:
    """Rule 4 requires using available slots for any closing upgrade, even severity=0 or net-negative."""
    d1 = Deployment("d1", "t1", criticality=1, windows=[0], packages={"liba": "1.0.0", "libb": "1.0.0"})
    a_zero = _adv("A0", "liba", [("1.0.0", "1.1.0")], severity=0, likelihood=0)
    a_neg1 = _adv("AN1", "libb", [("1.0.0", "1.1.0")], severity=10, likelihood=0)
    a_neg2 = _adv("AN2", "libb", [("1.1.0", None)], severity=90, likelihood=0)
    rels = {**_rels("liba", ["1.0.0", "1.1.0"]), **_rels("libb", ["1.0.0", "1.1.0"])}
    state = PlanStateView(
        deployments={"d1": d1},
        advisories={"A0": a_zero, "AN1": a_neg1, "AN2": a_neg2},
        releases_by_package=rels,
        exposures={
            ("d1", "A0"): Exposure("d1", "A0", opened_day=0, fix_by=180),
            ("d1", "AN1"): Exposure("d1", "AN1", opened_day=0, fix_by=180),
        },
        plans={},
    )
    # With 1 slot: must pick zero-gain A0 over negative-gain AN1->AN2!
    up1 = compute_plan(state, day=0, slots=1)
    assert up1 == [{"deployment_id": "d1", "package": "liba", "version": "1.1.0"}]

    # With 5 slots: Rule 4 requires filling both closable upgrades (and no more than 2).
    up5 = compute_plan(state, day=0, slots=5)
    assert up5 == [
        {"deployment_id": "d1", "package": "liba", "version": "1.1.0"},
        {"deployment_id": "d1", "package": "libb", "version": "1.1.0"},
    ]

    # With 0 slots: empty list.
    assert compute_plan(state, day=0, slots=0) == []
