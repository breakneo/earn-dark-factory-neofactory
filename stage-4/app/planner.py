"""Isolated Stage 4 patch planning module (dependencies, shared slots, acceptances, reliability).

Implements a deterministic, general-purpose Acceptance-Aware & Reliability-Aware Unified
Lagrangian Dual planner:
- Masks accepted-risk days (weight 0 through `accepted_until`, resuming at `accepted_until + 1`)
  and computes dynamic Stage 4 Rule-5 `fix_by` from current amended severities (`app/planner_dual.py`).
- Runs an online two-state Team Availability HMM using `t + 1` scan history plus a deployment-
  correlated sequential Bayes pending-late-scan posterior (`app/planner_reliability.py`).
- Pre-parses per-(deployment, ecosystem) dependency state for O(1) single-upgrade Rule 3 checks
  and iterative-deepening minimal coordinated bundle discovery (`app/planner_bundles.py`).
- Aggregates shared-slot (`wren`/`heron`/`crane`) bundles with subset-closure, cached bundle-level
  UFL surplus per slot, and zero-slot free shared-bundle probing alongside `plain` bundles.
- Guarantees Stage 4 Rules 3 & 4 (excluding exposures accepted on `day`) via an exact MRV fallback.
"""

from __future__ import annotations

from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass
from typing import Mapping

from app.deps import find_min_coordinated_upgrades
from app.models import (
    Acceptance,
    Advisory,
    Deployment,
    DeploymentScanEntry,
    Exposure,
    Freeze,
    PackageKey,
    Plan,
    Release,
    sla_days_for_severity,
)
from app.planner_bundles import (
    DepBundle,
    build_dep_eco_contexts,
    discover_dep_bundles,
    find_bundle_violations,
)
from app.planner_dual import (
    EVAL_HORIZON_DAYS,
    LOSS_MODEL,
    PLAN_HORIZON_DAYS,
    MemberSchedule,
    estimate_future_capacities,
    solve_joint_shadow_prices,
    solve_ufl_package,
)
from app.planner_reliability import infer_reliability, parse_version_cached
from app.versions import ParsedVersion


@dataclass(frozen=True, slots=True)
class PlanStateView:
    """Read-only snapshot passed to the planner for a single planning day."""

    deployments: Mapping[str, Deployment]
    advisories: Mapping[str, Advisory]
    releases: Mapping[tuple[str, str, ParsedVersion], Release]
    releases_by_package: Mapping[PackageKey, list[Release]]
    exposures: Mapping[tuple[str, str], Exposure]
    freezes_by_deployment: Mapping[str, list[Freeze]]
    acceptances_by_key: Mapping[tuple[str, str], list[Acceptance]]
    deployment_scan_history: Mapping[str, list[DeploymentScanEntry]]
    plans: Mapping[int, Plan]


def is_deployment_frozen(state: PlanStateView, deployment_id: str, day: int) -> bool:
    """Return True if any freeze on deployment_id covers `day`."""
    freezes = state.freezes_by_deployment.get(deployment_id)
    return bool(freezes and any(f.covers(day) for f in freezes))


def is_exposure_accepted(
    state: PlanStateView, deployment_id: str, advisory_id: str, day: int
) -> bool:
    """Return True if any acceptance for (deployment_id, advisory_id) covers `day`."""
    accs = state.acceptances_by_key.get((deployment_id, advisory_id))
    return bool(accs and any(a.from_day <= day <= a.until_day for a in accs))


def newer_installable_releases(
    state: PlanStateView,
    ecosystem: str,
    package: str,
    current_parsed: ParsedVersion,
) -> list[Release]:
    """Return non-yanked releases strictly newer than current_parsed, oldest first."""
    entries = state.releases_by_package.get((ecosystem, package))
    if not entries:
        return []
    idx = bisect_right(entries, current_parsed, key=lambda r: r.parsed)
    return [r for r in entries[idx:] if not r.is_yanked]


def _compute_allowed_days(
    state: PlanStateView, day: int
) -> tuple[dict[str, tuple[int, ...]], list[str]]:
    """Compute patchable day offsets dt in 0..PLAN_HORIZON_DAYS-1 per deployment."""
    dow = day % 7
    allowed_by_dep: dict[str, tuple[int, ...]] = {}
    no_freeze_cache: dict[int, tuple[int, ...]] = {}
    eligible_today: list[str] = []

    for dep_id, dep in state.deployments.items():
        wmask = 0
        for w in dep.windows:
            wmask |= 1 << w
        freezes = state.freezes_by_deployment.get(dep_id)
        if freezes:
            al = tuple(
                dt
                for dt in range(PLAN_HORIZON_DAYS)
                if ((wmask >> ((dow + dt) % 7)) & 1)
                and not any(f.covers(day + dt) for f in freezes)
            )
        else:
            cached = no_freeze_cache.get(wmask)
            if cached is None:
                cached = tuple(
                    dt
                    for dt in range(PLAN_HORIZON_DAYS)
                    if (wmask >> ((dow + dt) % 7)) & 1
                )
                no_freeze_cache[wmask] = cached
            al = cached
        allowed_by_dep[dep_id] = al
        if al and al[0] == 0:
            eligible_today.append(dep_id)

    eligible_today.sort()
    return allowed_by_dep, eligible_today


def _compute_shadow_prices(
    *,
    state: PlanStateView,
    day: int,
    slots: int,
    allowed_by_dep: Mapping[str, tuple[int, ...]],
    open_by_dep_pkg: Mapping[tuple[str, PackageKey], list[Exposure]],
    unyanked_by_pkg: Mapping[PackageKey, list[Release]],
    get_adv_info,
    get_acc_until,
    team_curves: Mapping[str, tuple[float, ...]],
    pair_p_open: Mapping[tuple[str, PackageKey], float],
) -> list[float]:
    """Compute rolling-horizon day shadow prices across all patchable exposures."""
    eval_end = EVAL_HORIZON_DAYS - 1
    ones = (1.0,) * PLAN_HORIZON_DAYS
    plain_scheds: list[MemberSchedule] = []
    shared_pkg_mems: dict[PackageKey, list[MemberSchedule]] = defaultdict(list)

    for (dep_id, pkg_key), exps in open_by_dep_pkg.items():
        al = allowed_by_dep.get(dep_id)
        if not al:
            continue
        dep = state.deployments[dep_id]
        eco, _ = pkg_key
        ver_str = dep.packages.get(pkg_key)
        if ver_str is None:
            continue
        cur_pv = parse_version_cached(eco, ver_str)
        if cur_pv is None:
            continue
        un = unyanked_by_pkg.get(pkg_key)
        if not un or un[-1].parsed <= cur_pv:
            continue

        crit = dep.criticality
        p_open = pair_p_open.get((dep_id, pkg_key), 1.0)
        tcurve = team_curves.get(dep.team_id, ones)
        tups = []
        for e in exps:
            adv = state.advisories[e.advisory_id]
            sev, is_exp, pp = get_adv_info(adv)
            fb = e.opened_day + sla_days_for_severity(sev)
            acc_u = get_acc_until(dep_id, e.advisory_id)
            tups.append((sev, is_exp, pp, fb, acc_u))

        sufs_list: list[float] = []
        any_pos = False
        for dt in al:
            v = 0.0
            for sev, is_exp, pp, fb, acc_u in tups:
                v += LOSS_MODEL.interval_cost(
                    crit, sev, is_exp, pp, fb, day, dt, eval_end, accepted_until=acc_u
                )
            v *= p_open * tcurve[dt]
            if v > 0.0:
                any_pos = True
            sufs_list.append(v)

        if not any_pos:
            continue

        sched: MemberSchedule = (al, tuple(sufs_list))
        if eco == "plain":
            plain_scheds.append(sched)
        else:
            shared_pkg_mems[pkg_key].append(sched)

    caps = estimate_future_capacities(state.plans, day, slots)
    return solve_joint_shadow_prices(plain_scheds, list(shared_pkg_mems.values()), caps)


def _rule4_safety_fill(
    *,
    state: PlanStateView,
    eligible_today: list[str],
    open_by_dep_pkg: Mapping[tuple[str, PackageKey], list[Exposure]],
    dep_eco_chosen: dict[tuple[str, str], dict[str, Release]],
    used_shared: set[tuple[str, str, ParsedVersion]],
    upgrades: list[dict[str, str]],
    slots: int,
    slots_used: int,
    get_acc_until,
) -> int:
    """Exact Stage 4 Rule 4 safety net excluding exposures accepted on `day`."""
    if slots_used >= slots:
        return slots_used

    eligible_set = set(eligible_today)
    candidates: list[tuple[str, str, PackageKey, Exposure]] = []
    for (dep_id, pkg_key), exps in open_by_dep_pkg.items():
        if dep_id not in eligible_set:
            continue
        for e in exps:
            if get_acc_until(dep_id, e.advisory_id) is not None:
                continue
            candidates.append((dep_id, e.advisory_id, pkg_key, e))
    candidates.sort(key=lambda x: (x[0], x[1]))

    while slots_used < slots:
        added_any = False
        for dep_id, aid, pkg_key, _ in candidates:
            eco, pkg = pkg_key
            ex = dep_eco_chosen.get((dep_id, eco), {})
            if pkg in ex:
                continue
            dep = state.deployments[dep_id]
            adv = state.advisories[aid]
            sol = find_min_coordinated_upgrades(
                ecosystem=eco,
                dep_packages=dep.packages,
                releases=state.releases,
                releases_by_package=state.releases_by_package,
                existing_dep_upgrades=ex,
                target_pkg=pkg,
                advisory=adv,
                shared_buckets=used_shared,
                remaining_slots=slots - slots_used,
                min_size=1,
            )
            if sol is None:
                continue
            target_ex = dep_eco_chosen[(dep_id, eco)]
            for up_pkg in sorted(sol):
                rel = sol[up_pkg]
                target_ex[up_pkg] = rel
                if eco == "plain":
                    slots_used += 1
                else:
                    bucket = (eco, up_pkg, rel.parsed)
                    if bucket not in used_shared:
                        used_shared.add(bucket)
                        slots_used += 1
                upgrades.append(
                    {
                        "deployment_id": dep_id,
                        "ecosystem": eco,
                        "package": up_pkg,
                        "version": rel.version,
                    }
                )
            added_any = True
            if slots_used >= slots:
                break
        if not added_any:
            break

    return slots_used


def compute_plan(
    state: PlanStateView,
    day: int,
    slots: int,
) -> list[dict[str, str]]:
    """Compute Stage 4 patch upgrades with at most `slots` slots (Rules 3 & 4)."""
    if slots <= 0 or not state.exposures:
        return []

    allowed_by_dep, eligible_today = _compute_allowed_days(state, day)
    if not eligible_today:
        return []

    # Cache active acceptance expiration per (dep_id, adv_id) on `day`.
    acc_cache: dict[tuple[str, str], int | None] = {}

    def get_acc_until(dep_id: str, adv_id: str) -> int | None:
        key = (dep_id, adv_id)
        if key in acc_cache:
            return acc_cache[key]
        accs = state.acceptances_by_key.get(key)
        best: int | None = None
        if accs:
            for a in accs:
                if a.from_day <= day <= a.until_day and (best is None or a.until_day > best):
                    best = a.until_day
        acc_cache[key] = best
        return best

    # Group live non-withdrawn open exposures by (dep_id, pkg_key).
    open_by_dep_pkg: dict[tuple[str, PackageKey], list[Exposure]] = defaultdict(list)
    exposed_pkgs_by_dep: dict[str, set[PackageKey]] = defaultdict(set)
    has_eligible_unaccepted = False
    eligible_set = set(eligible_today)

    for exp in state.exposures.values():
        adv = state.advisories[exp.advisory_id]
        if adv.withdrawn_day is not None:
            continue
        pk: PackageKey = (adv.ecosystem, adv.package)
        open_by_dep_pkg[(exp.deployment_id, pk)].append(exp)
        exposed_pkgs_by_dep[exp.deployment_id].add(pk)
        if (
            not has_eligible_unaccepted
            and exp.deployment_id in eligible_set
            and get_acc_until(exp.deployment_id, exp.advisory_id) is None
        ):
            has_eligible_unaccepted = True

    if not has_eligible_unaccepted:
        return []

    exposed_pkgs_sorted = {did: sorted(pks) for did, pks in exposed_pkgs_by_dep.items()}

    # 1. Infer per-team HMM health curves and per-(dep, pkg) pending-late-scan posteriors.
    team_curves, pair_p_open = infer_reliability(
        deployments=state.deployments,
        deployment_scan_history=state.deployment_scan_history,
        plans=state.plans,
        day=day,
    )

    unyanked_by_pkg: dict[PackageKey, list[Release]] = {
        pk: [r for r in rels if not r.is_yanked]
        for pk, rels in state.releases_by_package.items()
    }

    adv_by_pkg: dict[PackageKey, list[Advisory]] = defaultdict(list)
    for adv in state.advisories.values():
        if adv.withdrawn_day is None:
            adv_by_pkg[(adv.ecosystem, adv.package)].append(adv)

    cov_cache: dict[tuple[PackageKey, ParsedVersion], tuple[Advisory, ...]] = {}

    def get_cov(pkg_key: PackageKey, pv: ParsedVersion) -> tuple[Advisory, ...]:
        key = (pkg_key, pv)
        res = cov_cache.get(key)
        if res is None:
            advs = adv_by_pkg.get(pkg_key)
            res = () if not advs else tuple(a for a in advs if a.matches(pv))
            cov_cache[key] = res
        return res

    adv_info_cache: dict[str, tuple[int, bool, float]] = {}

    def get_adv_info(adv: Advisory) -> tuple[int, bool, float]:
        res = adv_info_cache.get(adv.advisory_id)
        if res is None:
            is_exp = adv.exploited_day is not None and adv.exploited_day <= day
            p_post = 1.0 if is_exp else LOSS_MODEL.posterior_exploit_prob(adv, day)
            res = (adv.severity, is_exp, p_post)
            adv_info_cache[adv.advisory_id] = res
        return res

    # 2. Pre-parse eligible deployment contexts and discover candidate bundles.
    contexts = build_dep_eco_contexts(
        eligible_dep_ids=eligible_today,
        deployments=state.deployments,
        releases=state.releases,
        unyanked_by_pkg=unyanked_by_pkg,
        get_cov=get_cov,
    )
    pool = discover_dep_bundles(
        eligible_dep_ids=eligible_today,
        deployments=state.deployments,
        advisories=state.advisories,
        open_by_dep_pkg=open_by_dep_pkg,
        exposed_pkgs_by_dep=exposed_pkgs_sorted,
        contexts=contexts,
        unyanked_by_pkg=unyanked_by_pkg,
        allowed_by_dep=allowed_by_dep,
        day=day,
        slots=slots,
        get_cov=get_cov,
        get_adv_info=get_adv_info,
        get_acc_until=get_acc_until,
        team_curves=team_curves,
        pair_p_open=pair_p_open,
    )

    # 3. Compute joint day shadow prices lam[0..H-1].
    lam = (
        _compute_shadow_prices(
            state=state,
            day=day,
            slots=slots,
            allowed_by_dep=allowed_by_dep,
            open_by_dep_pkg=open_by_dep_pkg,
            unyanked_by_pkg=unyanked_by_pkg,
            get_adv_info=get_adv_info,
            get_acc_until=get_acc_until,
            team_curves=team_curves,
            pair_p_open=pair_p_open,
        )
        if pool
        else [0.0] * PLAN_HORIZON_DAYS
    )

    # 4. Budgeted Max-Efficiency Greedy with subset-closure & cached bundle UFL surplus.
    dep_eco_chosen: dict[tuple[str, str], dict[str, Release]] = defaultdict(dict)
    used_shared: set[tuple[str, str, ParsedVersion]] = set()
    upgrades: list[dict[str, str]] = []
    slots_used = 0

    ufl_surplus_cache: dict[tuple[int, tuple[tuple[str, tuple[float, ...]], ...]], float] = {}
    scaled_lam_cache: dict[int, list[float]] = {}

    def get_scaled_lam(c: int) -> list[float]:
        res = scaled_lam_cache.get(c)
        if res is None:
            res = [c * lv for lv in lam]
            scaled_lam_cache[c] = res
        return res

    def bundle_compatible(dep_id: str, eco: str, added: Mapping[str, Release]) -> bool:
        ex = dep_eco_chosen.get((dep_id, eco))
        if not ex:
            return True
        if any(p in ex for p in added):
            return False
        ctx = contexts[(dep_id, eco)]
        ok, _ = find_bundle_violations(ctx, ex, added, check_candidates=False)
        return ok

    def commit_dep_bundle(dep_id: str, eco: str, added: Mapping[str, Release]) -> int:
        ex = dep_eco_chosen[(dep_id, eco)]
        added_count = 0
        for pkg, rel in sorted(added.items()):
            if pkg not in ex:
                ex[pkg] = rel
                upgrades.append(
                    {
                        "deployment_id": dep_id,
                        "ecosystem": eco,
                        "package": pkg,
                        "version": rel.version,
                    }
                )
                added_count += 1
        return added_count

    while slots_used < slots and pool:
        slots_left = slots - slots_used
        active_pool: list[DepBundle] = []
        for item in pool:
            ex = dep_eco_chosen.get((item.deployment_id, item.ecosystem))
            if ex and any(p in ex for p in item.upgrades):
                continue
            mc = len(item.upgrades) if item.ecosystem == "plain" else len(item.signature - used_shared)
            if mc <= slots_left:
                active_pool.append(item)
        pool = active_pool
        if not pool:
            break

        # Apply any 0-marginal-slot non-negative shared bundles immediately (FREE + recovery probes)
        free_applied = False
        free_by_de: dict[tuple[str, str], list[DepBundle]] = defaultdict(list)
        for item in pool:
            if (
                item.ecosystem != "plain"
                and not (item.signature - used_shared)
                and item.suffix_benefits[0] >= -1e-9
            ):
                free_by_de[(item.deployment_id, item.ecosystem)].append(item)
        for (did, eco), items in sorted(free_by_de.items()):
            items.sort(key=lambda b: (-b.suffix_benefits[0], -b.today_weight, sorted(b.upgrades)[0]))
            for item in items:
                if bundle_compatible(did, eco, item.upgrades):
                    commit_dep_bundle(did, eco, item.upgrades)
                    free_applied = True
        if free_applied:
            continue

        # Score best plain bundle and best subset-closed shared bundle signature
        best_eff = -1e30
        best_surp = -1e30
        best_tw = -1
        best_tie = ""
        best_is_shared = False
        best_plain_item: DepBundle | None = None
        best_shared_chosen: list[DepBundle] = []

        for item in pool:
            if item.ecosystem != "plain":
                continue
            c = len(item.upgrades)
            if c > slots_left or not bundle_compatible(item.deployment_id, "plain", item.upgrades):
                continue
            al = allowed_by_dep[item.deployment_id]
            sufs = item.suffix_benefits
            c_lam = get_scaled_lam(c)
            bf = 0.0
            for k2 in range(1, len(al)):
                v2 = sufs[k2] - c_lam[al[k2]]
                if v2 > bf:
                    bf = v2
            surp = sufs[0] - bf
            eff = surp / c
            tie = f"plain:{item.deployment_id}:{sorted(item.upgrades)[0]}"
            if (
                eff > best_eff + 1e-9
                or (
                    abs(eff - best_eff) <= 1e-9
                    and (
                        surp > best_surp + 1e-9
                        or (abs(surp - best_surp) <= 1e-9 and (item.today_weight, tie) > (best_tw, best_tie))
                    )
                )
            ):
                best_eff, best_surp, best_tw, best_tie = eff, surp, item.today_weight, tie
                best_is_shared = False
                best_plain_item = item

        shared_by_eco: dict[str, list[DepBundle]] = defaultdict(list)
        for item in pool:
            if item.ecosystem != "plain":
                shared_by_eco[item.ecosystem].append(item)

        for eco, items in shared_by_eco.items():
            pos_by_sig: dict[frozenset[tuple[str, str, ParsedVersion]], list[DepBundle]] = defaultdict(list)
            neg_by_sig: dict[frozenset[tuple[str, str, ParsedVersion]], list[DepBundle]] = defaultdict(list)
            for it in items:
                ns = it.signature - used_shared
                if 0 < len(ns) <= slots_left:
                    if it.suffix_benefits[0] >= -1e-9:
                        pos_by_sig[ns].append(it)
                    else:
                        neg_by_sig[ns].append(it)

            for ns in pos_by_sig:
                c = len(ns)
                unlocked = list(pos_by_sig[ns])
                if c > 1:
                    for ns2, its2 in pos_by_sig.items():
                        if ns2 != ns and len(ns2) < c and ns2 < ns:
                            unlocked.extend(its2)

                by_dep: dict[str, list[DepBundle]] = defaultdict(list)
                for it in unlocked:
                    by_dep[it.deployment_id].append(it)

                chosen_list: list[DepBundle] = []
                tot_tw = 0
                mems_ufl: list[MemberSchedule] = []
                cache_parts: list[tuple[str, tuple[float, ...]]] = []

                for did in sorted(by_dep):
                    d_items = by_dep[did]
                    if len(d_items) > 1:
                        d_items.sort(key=lambda b: (-b.suffix_benefits[0], -b.today_weight))
                    picked_pks: set[str] = set()
                    al = allowed_by_dep[did]
                    for it in d_items:
                        if any(p in picked_pks for p in it.upgrades):
                            continue
                        picked_pks.update(it.upgrades)
                        chosen_list.append(it)
                        tot_tw += it.today_weight
                        mems_ufl.append((al, it.suffix_benefits))
                        cache_parts.append((did, it.suffix_benefits))

                if not chosen_list:
                    continue

                cache_key = (c, tuple(cache_parts))
                surp = ufl_surplus_cache.get(cache_key)
                if surp is None:
                    c_lam = get_scaled_lam(c)
                    p0, _ = solve_ufl_package(mems_ufl, c_lam, PLAN_HORIZON_DAYS, fix_day0=0)
                    p1, _ = solve_ufl_package(mems_ufl, c_lam, PLAN_HORIZON_DAYS, fix_day0=1)
                    surp = p1 - p0
                    ufl_surplus_cache[cache_key] = surp

                eff = surp / c
                tie = f"shared:{eco}:{min(p for _, p, _ in ns)}"
                if (
                    eff > best_eff + 1e-9
                    or (
                        abs(eff - best_eff) <= 1e-9
                        and (
                            surp > best_surp + 1e-9
                            or (abs(surp - best_surp) <= 1e-9 and (tot_tw, tie) > (best_tw, best_tie))
                        )
                    )
                ):
                    best_eff, best_surp, best_tw, best_tie = eff, surp, tot_tw, tie
                    best_is_shared = True
                    best_shared_chosen = chosen_list

            if best_eff < -1e-9:
                for ns, neg_items in neg_by_sig.items():
                    c = len(ns)
                    bn = max(neg_items, key=lambda b: (b.suffix_benefits[0], b.today_weight))
                    surp = bn.suffix_benefits[0]
                    eff = surp / c
                    if eff > best_eff + 1e-9:
                        best_eff, best_surp, best_tw = eff, surp, bn.today_weight
                        best_is_shared = True
                        best_shared_chosen = [bn]

        if best_plain_item is None and not best_shared_chosen:
            break

        if best_is_shared:
            added_buckets: set[tuple[str, str, ParsedVersion]] = set()
            for item in sorted(best_shared_chosen, key=lambda b: b.deployment_id):
                if not bundle_compatible(item.deployment_id, item.ecosystem, item.upgrades):
                    continue
                commit_dep_bundle(item.deployment_id, item.ecosystem, item.upgrades)
                added_buckets.update(item.signature)
            new_b = added_buckets - used_shared
            used_shared.update(new_b)
            slots_used += len(new_b)
            if not added_buckets:
                break
        else:
            assert best_plain_item is not None
            if bundle_compatible(best_plain_item.deployment_id, "plain", best_plain_item.upgrades):
                slots_used += commit_dep_bundle(
                    best_plain_item.deployment_id, "plain", best_plain_item.upgrades
                )
            else:
                pool = [it for it in pool if it is not best_plain_item]

    # 5. Exact Stage 4 Rule 4 safety net whenever slots remain (excludes accepted exposures).
    if slots_used < slots:
        _rule4_safety_fill(
            state=state,
            eligible_today=eligible_today,
            open_by_dep_pkg=open_by_dep_pkg,
            dep_eco_chosen=dep_eco_chosen,
            used_shared=used_shared,
            upgrades=upgrades,
            slots=slots,
            slots_used=slots_used,
            get_acc_until=get_acc_until,
        )

    upgrades.sort(key=lambda u: (u["deployment_id"], u["ecosystem"], u["package"]))
    return upgrades
