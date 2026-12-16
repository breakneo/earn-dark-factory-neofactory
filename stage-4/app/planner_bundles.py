"""Pre-parsed Rule 3 feasibility checks and minimal coordinated bundle discovery (Stage 4)."""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from typing import Callable, Mapping

from app.models import (
    Advisory,
    Deployment,
    Exposure,
    PackageKey,
    Release,
    VersionRange,
    exposure_weight,
    sla_days_for_severity,
)
from app.planner_dual import EVAL_HORIZON_DAYS, LOSS_MODEL, PLAN_HORIZON_DAYS
from app.planner_reliability import parse_version_cached
from app.versions import ParsedVersion

MAX_COORDINATED_BUNDLE_SIZE = 5
MAX_BUNDLE_DFS_NODES = 250


@dataclass(slots=True)
class DepEcoContext:
    """Pre-parsed per-(deployment, ecosystem) dependency state for fast Rule 3 checks."""

    ecosystem: str
    cur_versions: dict[str, ParsedVersion]
    cur_releases: dict[str, Release]
    incoming_ranges: dict[str, list[VersionRange]]
    installable_newer: dict[str, list[Release]]


@dataclass(frozen=True, slots=True)
class DepBundle:
    """One Rule-3-valid upgrade bundle on a single deployment and ecosystem."""

    deployment_id: str
    ecosystem: str
    upgrades: dict[str, Release]  # pkg -> Release
    signature: frozenset[tuple[str, str, ParsedVersion]]
    suffix_benefits: tuple[float, ...]
    today_weight: int


def build_dep_eco_contexts(
    *,
    eligible_dep_ids: list[str],
    deployments: Mapping[str, Deployment],
    releases: Mapping[tuple[str, str, ParsedVersion], Release],
    unyanked_by_pkg: Mapping[PackageKey, list[Release]],
    get_cov: Callable[[PackageKey, ParsedVersion], tuple[Advisory, ...]],
) -> dict[tuple[str, str], DepEcoContext]:
    """Pre-parse running versions, incoming ranges, and sorted newer releases per (dep, eco)."""
    contexts: dict[tuple[str, str], DepEcoContext] = {}

    for dep_id in eligible_dep_ids:
        dep = deployments[dep_id]
        by_eco: dict[str, dict[str, tuple[ParsedVersion, Release]]] = {}
        for (eco, pkg), ver_str in dep.packages.items():
            pv = parse_version_cached(eco, ver_str)
            if pv is None:
                continue
            rel = releases.get((eco, pkg, pv))
            if rel is None:
                continue
            by_eco.setdefault(eco, {})[pkg] = (pv, rel)

        for eco, pkg_map in by_eco.items():
            cur_versions = {p: pair[0] for p, pair in pkg_map.items()}
            cur_releases = {p: pair[1] for p, pair in pkg_map.items()}
            incoming: dict[str, list[VersionRange]] = {}
            inst_newer: dict[str, list[Release]] = {}

            for pkg, (cur_pv, cur_rel) in pkg_map.items():
                for req in cur_rel.requires:
                    incoming.setdefault(req.package, []).append(req.range)
                un = unyanked_by_pkg.get((eco, pkg))
                if un:
                    idx = bisect_right(un, cur_pv, key=lambda r: r.parsed)
                    if idx < len(un):
                        cands = list(un[idx:])
                        # Sort companion candidates: 0-advisory safe first, newest first -> fleet convergence
                        cands.sort(
                            key=lambda r: (not get_cov((eco, pkg), r.parsed), r.parsed),
                            reverse=True,
                        )
                        inst_newer[pkg] = cands

            contexts[(dep_id, eco)] = DepEcoContext(
                ecosystem=eco,
                cur_versions=cur_versions,
                cur_releases=cur_releases,
                incoming_ranges=incoming,
                installable_newer=inst_newer,
            )

    return contexts


def single_upgrade_valid(ctx: DepEcoContext, pkg: str, target_rel: Release) -> bool:
    """O(1) Rule 3 check for upgrading `pkg -> target_rel` alone on an untouched deployment."""
    for req in target_rel.requires:
        dep_ver = ctx.cur_versions.get(req.package)
        if dep_ver is None or not req.range.contains(dep_ver):
            return False
    inc = ctx.incoming_ranges.get(pkg)
    if inc:
        for rng in inc:
            if not rng.contains(target_rel.parsed):
                return False
    return True


def find_bundle_violations(
    ctx: DepEcoContext,
    existing: Mapping[str, Release],
    added: Mapping[str, Release],
    check_candidates: bool = True,
) -> tuple[bool, list[tuple[str, list[Release]]]]:
    """Fast MRV Rule 3 violation checker on pre-parsed `DepEcoContext`."""
    upgraded: dict[str, Release] = dict(existing)
    upgraded.update(added)

    after_ver = {
        p: (upgraded[p].parsed if p in upgraded else cv) for p, cv in ctx.cur_versions.items()
    }
    after_rel = {
        p: (upgraded[p] if p in upgraded else cr) for p, cr in ctx.cur_releases.items()
    }

    needed_ranges: dict[str, list[VersionRange]] = {}
    need_holder: set[str] = set()

    for u in upgraded:
        for req in after_rel[u].requires:
            v = req.package
            if v not in ctx.cur_versions:
                return False, []
            if not req.range.contains(after_ver[v]):
                if v in upgraded:
                    return False, []
                needed_ranges.setdefault(v, []).append(req.range)

    for p in ctx.cur_versions:
        if p in upgraded:
            continue
        for req in after_rel[p].requires:
            if req.package in upgraded and not req.range.contains(after_ver[req.package]):
                need_holder.add(p)

    violated = set(needed_ranges) | need_holder
    if not violated:
        return True, []
    if not check_candidates:
        return False, []

    inc_from_upg: dict[str, list[VersionRange]] = {}
    for u in upgraded:
        for req in after_rel[u].requires:
            if req.package in violated:
                inc_from_upg.setdefault(req.package, []).append(req.range)

    result: list[tuple[str, list[Release]]] = []
    for w in violated:
        cands_raw = ctx.installable_newer.get(w)
        if not cands_raw or w in existing:
            return False, []
        req_r = needed_ranges.get(w, ())
        inc_r = inc_from_upg.get(w, ())
        filt: list[Release] = []
        for rel in cands_raw:
            if req_r and not all(rng.contains(rel.parsed) for rng in req_r):
                continue
            if inc_r and not all(rng.contains(rel.parsed) for rng in inc_r):
                continue
            ok = True
            for req in rel.requires:
                if req.package not in ctx.cur_versions:
                    ok = False
                    break
                if req.package in upgraded and not req.range.contains(after_ver[req.package]):
                    ok = False
                    break
            if ok:
                filt.append(rel)
        if not filt:
            return False, []
        result.append((w, filt))

    result.sort(key=lambda item: (len(item[1]), item[0]))
    return False, result


def _search_min_size_bundle(
    ctx: DepEcoContext,
    root_pkg: str,
    root_candidates: list[Release],
    max_size: int,
) -> dict[str, Release] | None:
    """Iterative-deepening MRV search finding newest candidate achieving minimum bundle size."""
    if max_size < 2 or not root_candidates:
        return None
    nodes = 0

    def dfs(added: dict[str, Release], limit: int) -> dict[str, Release] | None:
        nonlocal nodes
        nodes += 1
        if nodes > MAX_BUNDLE_DFS_NODES:
            return None
        ok, viols = find_bundle_violations(ctx, {}, added, check_candidates=True)
        if ok:
            return dict(added)
        if not viols or len(added) + len(viols) > limit:
            return None
        w, cands = viols[0]
        for rel in cands:
            added[w] = rel
            sol = dfs(added, limit)
            del added[w]
            if sol is not None:
                return sol
        return None

    for lim in range(2, max_size + 1):
        for root_rel in root_candidates:
            sol = dfs({root_pkg: root_rel}, lim)
            if sol is not None:
                return sol
            if nodes > MAX_BUNDLE_DFS_NODES:
                return None
    return None


def _eval_bundle_benefits(
    *,
    dep: Deployment,
    eco: str,
    chosen: Mapping[str, Release],
    allowed: tuple[int, ...],
    day: int,
    open_by_dep_pkg: Mapping[tuple[str, PackageKey], list[Exposure]],
    advisories: Mapping[str, Advisory],
    get_cov: Callable[[PackageKey, ParsedVersion], tuple[Advisory, ...]],
    get_adv_info: Callable[[Advisory], tuple[int, bool, float]],
    get_acc_until: Callable[[str, str], int | None],
    team_curve: tuple[float, ...],
    pair_p_open: Mapping[tuple[str, PackageKey], float],
) -> tuple[tuple[float, ...], int]:
    """Compute acceptance-aware & reliability-weighted discounted suffix risk reduction."""
    crit = dep.criticality
    eval_end = EVAL_HORIZON_DAYS - 1
    sufs = [0.0] * len(allowed)
    tot_tw = 0

    for pkg, rel in chosen.items():
        pkg_key: PackageKey = (eco, pkg)
        pexps = open_by_dep_pkg.get((dep.deployment_id, pkg_key), ())
        open_by_aid = {e.advisory_id: e for e in pexps}
        cov = get_cov(pkg_key, rel.parsed)
        p_open = pair_p_open.get((dep.deployment_id, pkg_key), 1.0)

        cur_tups: list[tuple[int, bool, float, int, int | None]] = []
        for e in pexps:
            adv = advisories[e.advisory_id]
            sev, is_exp, pp = get_adv_info(adv)
            fb = e.opened_day + sla_days_for_severity(sev)
            acc_u = get_acc_until(dep.deployment_id, e.advisory_id)
            cur_tups.append((sev, is_exp, pp, fb, acc_u))
            if acc_u is None:
                tot_tw += exposure_weight(
                    criticality=crit,
                    severity=sev,
                    exploited=is_exp,
                    overdue=(day > fb),
                    accepted=False,
                )

        after_tups: list[tuple[int, bool, float, int, int | None]] = []
        for adv in cov:
            sev, is_exp, pp = get_adv_info(adv)
            existing = open_by_aid.get(adv.advisory_id)
            if existing is not None:
                fb = existing.opened_day + sla_days_for_severity(sev)
                acc_u = get_acc_until(dep.deployment_id, adv.advisory_id)
            else:
                fb = day + sla_days_for_severity(sev)
                acc_u = None
            after_tups.append((sev, is_exp, pp, fb, acc_u))

        for k, dt in enumerate(allowed):
            val = 0.0
            for sev, is_exp, pp, fb, acc_u in cur_tups:
                val += LOSS_MODEL.interval_cost(
                    crit, sev, is_exp, pp, fb, day, dt, eval_end, accepted_until=acc_u
                )
            for sev, is_exp, pp, fb, acc_u in after_tups:
                val -= LOSS_MODEL.interval_cost(
                    crit, sev, is_exp, pp, fb, day, dt, eval_end, accepted_until=acc_u
                )
            sufs[k] += val * p_open * team_curve[dt]

    return tuple(sufs), tot_tw


def discover_dep_bundles(
    *,
    eligible_dep_ids: list[str],
    deployments: Mapping[str, Deployment],
    advisories: Mapping[str, Advisory],
    open_by_dep_pkg: Mapping[tuple[str, PackageKey], list[Exposure]],
    exposed_pkgs_by_dep: Mapping[str, list[PackageKey]],
    contexts: Mapping[tuple[str, str], DepEcoContext],
    unyanked_by_pkg: Mapping[PackageKey, list[Release]],
    allowed_by_dep: Mapping[str, tuple[int, ...]],
    day: int,
    slots: int,
    get_cov: Callable[[PackageKey, ParsedVersion], tuple[Advisory, ...]],
    get_adv_info: Callable[[Advisory], tuple[int, bool, float]],
    get_acc_until: Callable[[str, str], int | None],
    team_curves: Mapping[str, tuple[float, ...]],
    pair_p_open: Mapping[tuple[str, PackageKey], float],
) -> list[DepBundle]:
    """Discover best single-package and minimal coordinated bundles for unaccepted exposures."""
    pool: list[DepBundle] = []
    max_sz = min(MAX_COORDINATED_BUNDLE_SIZE, slots)
    ones = (1.0,) * PLAN_HORIZON_DAYS

    for dep_id in eligible_dep_ids:
        pkg_keys = exposed_pkgs_by_dep.get(dep_id)
        if not pkg_keys:
            continue
        dep = deployments[dep_id]
        allowed = allowed_by_dep[dep_id]
        tcurve = team_curves.get(dep.team_id, ones)

        for pkg_key in pkg_keys:
            eco, pkg = pkg_key
            ctx = contexts.get((dep_id, eco))
            if ctx is None or pkg not in ctx.cur_versions:
                continue
            cur_pv = ctx.cur_versions[pkg]
            un = unyanked_by_pkg.get(pkg_key)
            if not un:
                continue
            idx = bisect_right(un, cur_pv, key=lambda r: r.parsed)
            if idx >= len(un):
                continue

            # Only target packages with at least one unaccepted open exposure on `day`.
            unaccepted_aids = {
                e.advisory_id
                for e in open_by_dep_pkg[(dep_id, pkg_key)]
                if get_acc_until(dep_id, e.advisory_id) is None
            }
            if not unaccepted_aids:
                continue

            closing_safe: list[Release] = []
            closing_unsafe: list[Release] = []
            for rel in reversed(un[idx:]):
                cov = get_cov(pkg_key, rel.parsed)
                if not cov:
                    closing_safe.append(rel)
                else:
                    cov_ids = {a.advisory_id for a in cov}
                    if any(aid not in cov_ids for aid in unaccepted_aids):
                        closing_unsafe.append(rel)

            if not closing_safe and not closing_unsafe:
                continue

            seen_sigs: set[frozenset[tuple[str, str, ParsedVersion]]] = set()

            def add_bundle(chosen: dict[str, Release]) -> None:
                sig = frozenset((eco, p, r.parsed) for p, r in chosen.items())
                if sig in seen_sigs:
                    return
                seen_sigs.add(sig)
                sufs, tw = _eval_bundle_benefits(
                    dep=dep,
                    eco=eco,
                    chosen=chosen,
                    allowed=allowed,
                    day=day,
                    open_by_dep_pkg=open_by_dep_pkg,
                    advisories=advisories,
                    get_cov=get_cov,
                    get_adv_info=get_adv_info,
                    get_acc_until=get_acc_until,
                    team_curve=tcurve,
                    pair_p_open=pair_p_open,
                )
                pool.append(DepBundle(dep_id, eco, chosen, sig, sufs, tw))

            # (a) O(1) scan across ALL closing_safe for newest 1-package Rule-3-valid upgrade
            best_single_safe: Release | None = None
            for rel in closing_safe:
                if single_upgrade_valid(ctx, pkg, rel):
                    best_single_safe = rel
                    break

            if best_single_safe is not None:
                add_bundle({pkg: best_single_safe})
                continue

            # (b) Check unsafe 1-package upgrades in O(1)
            for rel in closing_unsafe:
                if single_upgrade_valid(ctx, pkg, rel):
                    add_bundle({pkg: rel})
                    break

            # (c) Iterative-deepening min-size coordinated bundle across closing_safe (then unsafe)
            bundle = _search_min_size_bundle(ctx, pkg, closing_safe[:8], max_sz)
            if bundle is not None:
                add_bundle(bundle)
            elif closing_unsafe:
                bundle_u = _search_min_size_bundle(ctx, pkg, closing_unsafe[:4], max_sz)
                if bundle_u is not None:
                    add_bundle(bundle_u)

    return pool
