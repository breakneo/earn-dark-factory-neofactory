"""Unit tests for the Stage 4 Acceptance-Aware & Reliability-Aware Unified Dual planner."""

from __future__ import annotations

from app.deps import check_deployment_upgrades_rule3
from app.models import (
    Acceptance,
    Advisory,
    Deployment,
    DeploymentScanEntry,
    Exposure,
    PackageKey,
    Plan,
    Release,
    Requirement,
    VersionRange,
)
from app.planner import PlanStateView, compute_plan
from app.planner_reliability import infer_reliability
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
    withdrawn_day: int | None = None,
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
        withdrawn_day=withdrawn_day,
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


def test_accepted_exposures_excluded_and_rule4_respects_acceptance() -> None:
    """Accepted-only packages are untouched even with spare slots; withdrawn advisories ignored."""
    rels = [
        _rel("plain", "p1", "1.0.0"),
        _rel("plain", "p1", "1.1.0"),
        _rel("plain", "p2", "1.0.0"),
        _rel("plain", "p2", "1.1.0"),
    ]
    r_map, r_by_pkg = _index_releases(rels)
    deps = {
        "d1": Deployment("d1", "t1", 5, [0, 1, 2, 3, 4, 5, 6], {("plain", "p1"): "1.0.0"}, 0),
        "d2": Deployment("d2", "t1", 2, [0, 1, 2, 3, 4, 5, 6], {("plain", "p2"): "1.0.0"}, 0),
    }
    a1 = _adv("A1", "plain", "p1", [("1.0.0", "1.1.0")], severity=95, exploited_day=0)
    a2 = _adv("A2", "plain", "p2", [("1.0.0", "1.1.0")], severity=50)
    a_w = _adv("AW", "plain", "p1", [("1.0.0", "1.1.0")], severity=99, withdrawn_day=1)

    state = PlanStateView(
        deployments=deps,
        advisories={"A1": a1, "A2": a2, "AW": a_w},
        releases=r_map,
        releases_by_package=r_by_pkg,
        exposures={
            ("d1", "A1"): Exposure("d1", "A1", opened_day=0),
            ("d1", "AW"): Exposure("d1", "AW", opened_day=0),
            ("d2", "A2"): Exposure("d2", "A2", opened_day=0),
        },
        freezes_by_deployment={},
        acceptances_by_key={("d1", "A1"): [Acceptance("d1", "A1", from_day=0, until_day=10, known_day=0)]},
        deployment_scan_history={},
        plans={},
    )
    # Even with 5 slots, d1's only non-withdrawn exposure is accepted -> only d2 is upgraded!
    upgrades = compute_plan(state, day=2, slots=5)
    assert upgrades == [{"deployment_id": "d2", "ecosystem": "plain", "package": "p2", "version": "1.1.0"}]


def test_team_outage_hmm_redirects_plain_slots_and_probes_via_shared() -> None:
    """An outaged team yields scarce plain slots to a healthy team while probing on free shared slots."""
    rels = [
        _rel("plain", "p1", "1.0.0"),
        _rel("plain", "p1", "1.1.0"),
        _rel("wren", "wlib", "1.0.0"),
        _rel("wren", "wlib", "1.1.0"),
    ]
    r_map, r_by_pkg = _index_releases(rels)

    deps: dict[str, Deployment] = {}
    exps: dict[tuple[str, str], Exposure] = {}
    yesterday_upgrades: list[dict[str, str]] = []
    # Team t_out had 4 deployments planned yesterday on day 4, 0 succeeded on day 5!
    for i in range(1, 5):
        did = f"dout{i}"
        deps[did] = Deployment(
            did,
            "t_out",
            criticality=5,
            windows=[0, 1, 2, 3, 4, 5, 6],
            packages={("plain", "p1"): "1.0.0", ("wren", "wlib"): "1.0.0"},
            last_scan_day=0,
        )
        exps[(did, "AP")] = Exposure(did, "AP", opened_day=0)
        exps[(did, "AW")] = Exposure(did, "AW", opened_day=0)
        yesterday_upgrades.append(
            {"deployment_id": did, "ecosystem": "plain", "package": "p1", "version": "1.1.0"}
        )

    # Team t_ok is healthy (lower criticality plain dep + 2 wren deps)
    deps["dok1"] = Deployment(
        "dok1",
        "t_ok",
        criticality=4,
        windows=[0, 1, 2, 3, 4, 5, 6],
        packages={("plain", "p1"): "1.0.0", ("wren", "wlib"): "1.0.0"},
        last_scan_day=5,
    )
    deps["dok2"] = Deployment(
        "dok2",
        "t_ok",
        criticality=4,
        windows=[0, 1, 2, 3, 4, 5, 6],
        packages={("wren", "wlib"): "1.0.0"},
        last_scan_day=5,
    )
    exps[("dok1", "AP")] = Exposure("dok1", "AP", opened_day=0)
    exps[("dok1", "AW")] = Exposure("dok1", "AW", opened_day=0)
    exps[("dok2", "AW")] = Exposure("dok2", "AW", opened_day=0)

    ap = _adv("AP", "plain", "p1", [("1.0.0", "1.1.0")], severity=80)
    aw = _adv("AW", "wren", "wlib", [("1.0.0", "1.1.0")], severity=80)

    plans = {4: Plan(day=4, slots=4, upgrades=yesterday_upgrades)}
    state = PlanStateView(
        deployments=deps,
        advisories={"AP": ap, "AW": aw},
        releases=r_map,
        releases_by_package=r_by_pkg,
        exposures=exps,
        freezes_by_deployment={},
        acceptances_by_key={},
        deployment_scan_history={},
        plans=plans,
    )

    team_curves, _ = infer_reliability(
        deployments=deps, deployment_scan_history={}, plans=plans, day=5
    )
    assert team_curves["t_out"][0] < 0.45
    assert team_curves["t_ok"][0] > 0.90

    # With 2 slots: 1 shared slot for wren/wlib (includes dok1, dok2 AND free probes on dout1..4)
    # + 1 plain slot -> MUST go to healthy dok1 (crit 4) instead of outaged dout1..4 (crit 5)!
    upgrades = compute_plan(state, day=5, slots=2)
    plain_ups = [u for u in upgrades if u["ecosystem"] == "plain"]
    wren_ups = [u for u in upgrades if u["ecosystem"] == "wren"]
    assert plain_ups == [{"deployment_id": "dok1", "ecosystem": "plain", "package": "p1", "version": "1.1.0"}]
    assert len(wren_ups) == 6  # all 6 deployments share 1 wren slot (including free outage probes)


def test_pending_late_scan_deduplication_and_confirmed_failure_retry() -> None:
    """Unscanned planned upgrade discounts priority vs fresh dep; confirmed post-plan scan resets to 1.0."""
    rels = [_rel("plain", "p1", "1.0.0"), _rel("plain", "p1", "1.1.0")]
    r_map, r_by_pkg = _index_releases(rels)
    deps = {
        "d_late": Deployment("d_late", "t1", 4, [0, 1, 2, 3, 4, 5, 6], {("plain", "p1"): "1.0.0"}, 0),
        "d_fresh": Deployment("d_fresh", "t2", 4, [0, 1, 2, 3, 4, 5, 6], {("plain", "p1"): "1.0.0"}, 0),
    }
    ap = _adv("AP", "plain", "p1", [("1.0.0", "1.1.0")], severity=80)
    plans = {
        4: Plan(
            day=4,
            slots=1,
            upgrades=[{"deployment_id": "d_late", "ecosystem": "plain", "package": "p1", "version": "1.1.0"}],
        )
    }

    # Case A: no scan arrived on day 5 -> d_late may be pending late scan -> d_fresh wins the 1 slot!
    state_late = PlanStateView(
        deployments=deps,
        advisories={"AP": ap},
        releases=r_map,
        releases_by_package=r_by_pkg,
        exposures={
            ("d_late", "AP"): Exposure("d_late", "AP", opened_day=0),
            ("d_fresh", "AP"): Exposure("d_fresh", "AP", opened_day=0),
        },
        freezes_by_deployment={},
        acceptances_by_key={},
        deployment_scan_history={},
        plans=plans,
    )
    _, p_open_late = infer_reliability(
        deployments=deps, deployment_scan_history={}, plans=plans, day=5
    )
    assert p_open_late[("d_late", ("plain", "p1"))] < 0.85
    ups_a = compute_plan(state_late, day=5, slots=1)
    assert ups_a == [{"deployment_id": "d_fresh", "ecosystem": "plain", "package": "p1", "version": "1.1.0"}]

    # Case B: a scan dated day 5 DID arrive for d_late still at 1.0.0 -> confirmed failure -> p_open == 1.0!
    deps_b = {
        "d_late": Deployment("d_late", "t1", 4, [0, 1, 2, 3, 4, 5, 6], {("plain", "p1"): "1.0.0"}, 5),
        "d_fresh": Deployment("d_fresh", "t2", 4, [0, 1, 2, 3, 4, 5, 6], {("plain", "p1"): "1.0.0"}, 0),
    }
    scan_hist = {"d_late": [DeploymentScanEntry(seq=10, scan_day=5, known_day=5, packages={("plain", "p1"): "1.0.0"})]}
    _, p_open_conf = infer_reliability(
        deployments=deps_b, deployment_scan_history=scan_hist, plans=plans, day=5
    )
    assert ("d_late", ("plain", "p1")) not in p_open_conf


def test_shared_coordinated_wave_and_dynamic_amended_severity() -> None:
    """Coordinated 3-slot wren bundle wave satisfies Rule 3 across all deployments and beats plain."""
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
    for i in range(1, 5):
        did = f"d{i}"
        deps[did] = Deployment(
            did,
            "t1",
            4,
            [0],
            {("wren", "libz"): "1.0.0", ("wren", "api"): "1.0.0", ("wren", "worker"): "1.0.0"},
            0,
        )
        exps[(did, "AW")] = Exposure(did, "AW", opened_day=0)
    deps["dp"] = Deployment("dp", "t1", 4, [0], {("plain", "p1"): "1.0.0"}, 0)
    exps[("dp", "AP")] = Exposure("dp", "AP", opened_day=0)

    # AW amended up to severity 95 (fix_by = 7 -> urgent!); AP severity 60 (fix_by = 90)
    aw = _adv("AW", "wren", "libz", [(None, "1.1.0")], severity=95, likelihood=800)
    ap = _adv("AP", "plain", "p1", [("1.0.0", "1.1.0")], severity=60, likelihood=50)

    state = PlanStateView(
        deployments=deps,
        advisories={"AW": aw, "AP": ap},
        releases=r_map,
        releases_by_package=r_by_pkg,
        exposures=exps,
        freezes_by_deployment={},
        acceptances_by_key={},
        deployment_scan_history={},
        plans={},
    )
    upgrades = compute_plan(state, day=7, slots=3)
    assert len(upgrades) == 12
    assert all(u["ecosystem"] == "wren" for u in upgrades)
    for i in range(1, 5):
        did = f"d{i}"
        d_ups = {
            u["package"]: r_map[("wren", u["package"], parse_ecosystem_version("wren", u["version"]))]
            for u in upgrades
            if u["deployment_id"] == did
        }
        assert set(d_ups) == {"api", "libz", "worker"}
        assert d_ups["libz"].version == "1.1.0"
        assert check_deployment_upgrades_rule3("wren", deps[did].packages, r_map, d_ups)
