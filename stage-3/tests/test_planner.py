"""Unit tests for the Stage 3 Dependency-Aware Unified Lagrangian Dual planner."""

from __future__ import annotations

from app.deps import check_deployment_upgrades_rule3
from app.models import (
    Advisory,
    Deployment,
    Exposure,
    Freeze,
    PackageKey,
    Release,
    Requirement,
    VersionRange,
)
from app.planner import PlanStateView, compute_plan
from app.versions import ParsedVersion, parse_ecosystem_version


def _rel(
    eco: str,
    pkg: str,
    ver: str,
    reqs: list[tuple[str, str | None, str | None]] | None = None,
    day: int = 0,
    yanked_day: int | None = None,
) -> Release:
    pv = parse_ecosystem_version(eco, ver)
    assert pv is not None
    parsed_reqs = [
        Requirement(package=rp, range=VersionRange.from_raw(eco, lo, hi))
        for rp, lo, hi in (reqs or [])
    ]
    return Release(eco, pkg, ver, pv, day, parsed_reqs, yanked_day)


def _adv(
    aid: str,
    eco: str,
    pkg: str,
    ranges: list[tuple[str | None, str | None]],
    severity: int,
    likelihood: int = 100,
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


def _index_releases(
    rels: list[Release],
) -> tuple[dict[tuple[str, str, ParsedVersion], Release], dict[PackageKey, list[Release]]]:
    by_key = {(r.ecosystem, r.package, r.parsed): r for r in rels}
    by_pkg: dict[PackageKey, list[Release]] = {}
    for r in rels:
        by_pkg.setdefault((r.ecosystem, r.package), []).append(r)
    for lst in by_pkg.values():
        lst.sort(key=lambda r: r.parsed)
    return by_key, by_pkg


def test_shared_coordinated_bundle_wave_beats_plain_single_upgrades() -> None:
    """A 3-slot wren bundle across 6 deployments beats 3 plain 1-slot upgrades."""
    rels = [
        _rel("wren", "libz", "1.0.0"),
        _rel("wren", "libz", "1.1.0"),
        _rel("wren", "libz", "2.0.0"),
        _rel("wren", "api", "1.0.0", [("libz", None, "1.1.0")]),
        _rel("wren", "api", "2.0.0", [("libz", "1.1.0", None)]),
        _rel("wren", "worker", "1.0.0", [("libz", None, "1.1.0")]),
        _rel("wren", "worker", "2.0.0", [("libz", "1.1.0", "2.0.0")]),
        _rel("plain", "p1", "1.0.0"),
        _rel("plain", "p1", "1.1.0"),
    ]
    r_map, r_by_pkg = _index_releases(rels)

    deps: dict[str, Deployment] = {}
    exps: dict[tuple[str, str], Exposure] = {}
    for i in range(1, 7):
        did = f"d{i}"
        deps[did] = Deployment(
            did,
            "t1",
            criticality=4,
            windows=[0],
            packages={
                ("wren", "libz"): "1.0.0",
                ("wren", "api"): "1.0.0",
                ("wren", "worker"): "1.0.0",
            },
        )
        exps[(did, "A-WAVE")] = Exposure(did, "A-WAVE", opened_day=0, fix_by=7)

    deps["d9"] = Deployment("d9", "t1", criticality=4, windows=[0], packages={("plain", "p1"): "1.0.0"})
    exps[("d9", "A-PLAIN")] = Exposure("d9", "A-PLAIN", opened_day=0, fix_by=30)

    a_wave = _adv("A-WAVE", "wren", "libz", [(None, "1.1.0")], severity=95, likelihood=900)
    a_plain = _adv("A-PLAIN", "plain", "p1", [("1.0.0", "1.1.0")], severity=80, likelihood=50)

    state = PlanStateView(
        deployments=deps,
        advisories={"A-WAVE": a_wave, "A-PLAIN": a_plain},
        releases=r_map,
        releases_by_package=r_by_pkg,
        exposures=exps,
        freezes_by_deployment={},
        plans={},
    )
    # With exactly 3 slots: must pick the 3-slot wren bundle across all 6 deployments (18 upgrades!)
    upgrades = compute_plan(state, day=0, slots=3)
    assert len(upgrades) == 18
    assert all(u["ecosystem"] == "wren" for u in upgrades)
    # Every deployment must satisfy Rule 3 and upgrade libz to 1.1.0 (not 2.0.0)
    for i in range(1, 7):
        did = f"d{i}"
        d_ups = {u["package"]: r_map[("wren", u["package"], parse_ecosystem_version("wren", u["version"]))] for u in upgrades if u["deployment_id"] == did}
        assert set(d_ups) == {"api", "libz", "worker"}
        assert d_ups["libz"].version == "1.1.0"
        assert check_deployment_upgrades_rule3("wren", deps[did].packages, r_map, d_ups)


def test_min_size_safe_bundle_avoids_unnecessary_plain_companions() -> None:
    """When plain libz 1.1.0 works alone (1 slot) while 2.0.0 needs a companion (2 slots), pick 1.1.0."""
    rels = [
        _rel("plain", "libz", "1.0.0"),
        _rel("plain", "libz", "1.1.0"),
        _rel("plain", "libz", "2.0.0"),
        _rel("plain", "app", "1.0.0", [("libz", None, "2.0.0")]),
        _rel("plain", "app", "2.0.0", [("libz", "1.1.0", None)]),
    ]
    r_map, r_by_pkg = _index_releases(rels)
    dep = Deployment(
        "d1", "t1", criticality=3, windows=[0], packages={("plain", "libz"): "1.0.0", ("plain", "app"): "1.0.0"}
    )
    adv = _adv("A1", "plain", "libz", [(None, "1.1.0")], severity=80)
    state = PlanStateView(
        deployments={"d1": dep},
        advisories={"A1": adv},
        releases=r_map,
        releases_by_package=r_by_pkg,
        exposures={("d1", "A1"): Exposure("d1", "A1", opened_day=0, fix_by=30)},
        freezes_by_deployment={},
        plans={},
    )
    upgrades = compute_plan(state, day=0, slots=5)
    assert upgrades == [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.1.0"}]


def test_untouched_broken_requirement_does_not_block_unrelated_upgrade() -> None:
    """Pre-existing broken requirement between untouched packages A->B must not block upgrading C."""
    rels = [
        _rel("wren", "a", "1.0.0", [("b", "9.0.0", None)]),  # broken against b 1.0.0!
        _rel("wren", "b", "1.0.0"),
        _rel("wren", "c", "1.0.0"),
        _rel("wren", "c", "1.1.0"),
    ]
    r_map, r_by_pkg = _index_releases(rels)
    dep = Deployment(
        "d1",
        "t1",
        criticality=3,
        windows=[0],
        packages={("wren", "a"): "1.0.0", ("wren", "b"): "1.0.0", ("wren", "c"): "1.0.0"},
    )
    adv = _adv("AC", "wren", "c", [("1.0.0", "1.1.0")], severity=80)
    state = PlanStateView(
        deployments={"d1": dep},
        advisories={"AC": adv},
        releases=r_map,
        releases_by_package=r_by_pkg,
        exposures={("d1", "AC"): Exposure("d1", "AC", opened_day=0, fix_by=30)},
        freezes_by_deployment={},
        plans={},
    )
    upgrades = compute_plan(state, day=0, slots=1)
    assert upgrades == [{"deployment_id": "d1", "ecosystem": "wren", "package": "c", "version": "1.1.0"}]


def test_frozen_deployment_excluded_from_shared_bundle() -> None:
    """Frozen deployments are never included in a shared coordinated bundle."""
    rels = [
        _rel("wren", "libz", "1.0.0"),
        _rel("wren", "libz", "1.1.0"),
        _rel("wren", "api", "1.0.0", [("libz", None, "1.1.0")]),
        _rel("wren", "api", "2.0.0", [("libz", "1.1.0", None)]),
    ]
    r_map, r_by_pkg = _index_releases(rels)
    deps = {
        "d1": Deployment("d1", "t1", criticality=4, windows=[0], packages={("wren", "libz"): "1.0.0", ("wren", "api"): "1.0.0"}),
        "d2": Deployment("d2", "t1", criticality=5, windows=[0], packages={("wren", "libz"): "1.0.0", ("wren", "api"): "1.0.0"}),
    }
    adv = _adv("A1", "wren", "libz", [(None, "1.1.0")], severity=90)
    state = PlanStateView(
        deployments=deps,
        advisories={"A1": adv},
        releases=r_map,
        releases_by_package=r_by_pkg,
        exposures={
            ("d1", "A1"): Exposure("d1", "A1", opened_day=0, fix_by=7),
            ("d2", "A1"): Exposure("d2", "A1", opened_day=0, fix_by=7),
        },
        freezes_by_deployment={"d2": [Freeze("d2", from_day=0, until_day=2, day=0)]},
        plans={},
    )
    upgrades = compute_plan(state, day=0, slots=2)
    assert upgrades == [
        {"deployment_id": "d1", "ecosystem": "wren", "package": "api", "version": "2.0.0"},
        {"deployment_id": "d1", "ecosystem": "wren", "package": "libz", "version": "1.1.0"},
    ]
