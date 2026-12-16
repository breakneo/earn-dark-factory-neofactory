"""Unit tests for the Stage 2 Unified Lagrangian Dual shared-slot planner."""

from __future__ import annotations

from app.models import (
    Advisory,
    Deployment,
    Exposure,
    Freeze,
    Plan,
    Release,
    VersionRange,
)
from app.planner import PlanStateView, compute_plan
from app.versions import parse_ecosystem_version


def _rel(eco: str, pkg: str, ver: str, day: int = 0, yanked_day: int | None = None) -> Release:
    pv = parse_ecosystem_version(eco, ver)
    assert pv is not None
    return Release(eco, pkg, ver, pv, day, yanked_day)


def _adv(
    aid: str,
    eco: str,
    pkg: str,
    ranges: list[tuple[str | None, str | None]],
    severity: int,
    likelihood: int = 50,
    published_day: int = 0,
    exploited_day: int | None = None,
) -> Advisory:
    return Advisory(
        advisory_id=aid,
        ecosystem=eco,
        package=pkg,
        ranges=[VersionRange.from_raw(eco, i, f) for i, f in ranges],
        severity=severity,
        likelihood=likelihood,
        published_day=published_day,
        exploited_day=exploited_day,
    )


def test_shared_slot_beats_higher_single_plain_exposure() -> None:
    """1 shared heron slot covering 4 deployments beats 1 plain slot with higher individual weight."""
    deps = {
        f"d{i}": Deployment(f"d{i}", "t1", criticality=2, windows=[0], packages={("heron", "libh"): "1.0.0"})
        for i in range(1, 5)
    }
    deps["d5"] = Deployment("d5", "t1", criticality=4, windows=[0], packages={("plain", "libp"): "1.0.0"})

    ah = _adv("AH", "heron", "libh", [("1.0", "2.0")], severity=70)  # 4 * (2*70) = 560/day in 1 slot!
    ap = _adv("AP", "plain", "libp", [("1.0.0", "2.0.0")], severity=95)  # 1 * (4*95) = 380/day in 1 slot

    exps = {
        (f"d{i}", "AH"): Exposure(f"d{i}", "AH", opened_day=0, fix_by=30) for i in range(1, 5)
    }
    exps[("d5", "AP")] = Exposure("d5", "AP", opened_day=0, fix_by=30)

    state = PlanStateView(
        deployments=deps,
        advisories={"AH": ah, "AP": ap},
        releases_by_package={
            ("heron", "libh"): [_rel("heron", "libh", "1.0"), _rel("heron", "libh", "2.0")],
            ("plain", "libp"): [_rel("plain", "libp", "1.0.0"), _rel("plain", "libp", "2.0.0")],
        },
        exposures=exps,
        freezes_by_deployment={},
        plans={},
    )
    upgrades = compute_plan(state, day=0, slots=1)
    assert upgrades == [
        {"deployment_id": f"d{i}", "ecosystem": "heron", "package": "libh", "version": "2.0"}
        for i in range(1, 5)
    ]


def test_planner_freeze_lookahead_prioritizes_about_to_freeze_deployment() -> None:
    """Two identical daily-window plain deployments; d2 enters a 7-day freeze tomorrow."""
    d1 = Deployment("d1", "t1", criticality=3, windows=[0, 1, 2, 3, 4, 5, 6], packages={("plain", "liba"): "1.0.0"})
    d2 = Deployment("d2", "t1", criticality=3, windows=[0, 1, 2, 3, 4, 5, 6], packages={("plain", "libb"): "1.0.0"})
    a1 = _adv("A1", "plain", "liba", [("1.0.0", "1.1.0")], severity=80, likelihood=10)
    a2 = _adv("A2", "plain", "libb", [("1.0.0", "1.1.0")], severity=80, likelihood=10)

    state = PlanStateView(
        deployments={"d1": d1, "d2": d2},
        advisories={"A1": a1, "A2": a2},
        releases_by_package={
            ("plain", "liba"): [_rel("plain", "liba", "1.0.0"), _rel("plain", "liba", "1.1.0")],
            ("plain", "libb"): [_rel("plain", "libb", "1.0.0"), _rel("plain", "libb", "1.1.0")],
        },
        exposures={
            ("d1", "A1"): Exposure("d1", "A1", opened_day=0, fix_by=30),
            ("d2", "A2"): Exposure("d2", "A2", opened_day=0, fix_by=30),
        },
        freezes_by_deployment={"d2": [Freeze("d2", from_day=1, until_day=7, day=0)]},
        plans={0: Plan(day=0, slots=2, upgrades=[])},
    )
    upgrades = compute_plan(state, day=0, slots=1)
    assert upgrades == [{"deployment_id": "d2", "ecosystem": "plain", "package": "libb", "version": "1.1.0"}]


def test_planner_skips_yanked_and_frozen_and_preserves_released_spelling() -> None:
    """Skips yanked newest release, skips frozen dep, and emits exact released spelling."""
    d1 = Deployment("d1", "t1", criticality=3, windows=[0], packages={("wren", "pkg"): "1.0.0+build.9"})
    d2 = Deployment("d2", "t1", criticality=5, windows=[0], packages={("wren", "pkg"): "1.0.0"})
    a1 = _adv("A1", "wren", "pkg", [("1.0.0", "1.1.0-1")], severity=80)

    state = PlanStateView(
        deployments={"d1": d1, "d2": d2},
        advisories={"A1": a1},
        releases_by_package={
            ("wren", "pkg"): [
                _rel("wren", "pkg", "1.0.0"),
                _rel("wren", "pkg", "1.1.0-alpha"),
                _rel("wren", "pkg", "1.1.0-1+rel.42"),
                _rel("wren", "pkg", "1.1.0", yanked_day=0),
            ]
        },
        exposures={
            ("d1", "A1"): Exposure("d1", "A1", opened_day=0, fix_by=30),
            ("d2", "A1"): Exposure("d2", "A1", opened_day=0, fix_by=30),
        },
        freezes_by_deployment={"d2": [Freeze("d2", from_day=0, until_day=2, day=0)]},
        plans={},
    )
    upgrades = compute_plan(state, day=0, slots=2)
    # d2 is frozen today; 1.1.0 is yanked; 1.1.0-alpha < 1.1.0-1 (wren numeric > alpha!)
    assert upgrades == [
        {"deployment_id": "d1", "ecosystem": "wren", "package": "pkg", "version": "1.1.0-1+rel.42"}
    ]


def test_planner_shared_slot_rule4_zero_and_negative_fallback() -> None:
    """When slots remain, Rule 4 requires filling even zero-severity or net-negative shared closers."""
    d1 = Deployment("d1", "t1", criticality=1, windows=[0], packages={("crane", "libc"): "1.0-1"})
    d2 = Deployment("d2", "t1", criticality=1, windows=[0], packages={("crane", "libc"): "1.0-1"})
    a_zero = _adv("AZ", "crane", "libc", [("1.0-1", "1.1-1")], severity=0, likelihood=0)
    a_neg1 = _adv("AN1", "crane", "libc", [("1.0-1", "1.1-1")], severity=10, likelihood=0)
    a_neg2 = _adv("AN2", "crane", "libc", [("1.1-1", None)], severity=90, likelihood=0)

    state = PlanStateView(
        deployments={"d1": d1, "d2": d2},
        advisories={"AZ": a_zero, "AN1": a_neg1, "AN2": a_neg2},
        releases_by_package={
            ("crane", "libc"): [_rel("crane", "libc", "1.0-1"), _rel("crane", "libc", "1.1-1")]
        },
        exposures={
            ("d1", "AZ"): Exposure("d1", "AZ", opened_day=0, fix_by=180),
            ("d2", "AN1"): Exposure("d2", "AN1", opened_day=0, fix_by=180),
        },
        freezes_by_deployment={},
        plans={},
    )
    # Both d1 and d2 close via 1.1-1 (sharing 1 slot); with slots=2, Rule 4 requires closing both!
    upgrades = compute_plan(state, day=0, slots=2)
    assert upgrades == [
        {"deployment_id": "d1", "ecosystem": "crane", "package": "libc", "version": "1.1-1"},
        {"deployment_id": "d2", "ecosystem": "crane", "package": "libc", "version": "1.1-1"},
    ]
