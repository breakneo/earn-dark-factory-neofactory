"""Isolated Stage 2 patch planning module (ecosystems, shared slots, yanks, freezes).

Implements a deterministic, general-purpose Unified Lagrangian Dual planner:
- `plain` packages take 1 slot per (deployment, package) upgrade.
- `wren`, `heron`, and `crane` packages share 1 slot per (ecosystem, package,
  canonical_version) across all eligible (windowed, unfrozen) deployments.
- Uses freeze-aware and window-aware O(1) discounted expected exposure loss
  (overdue 5x cliffs + survival-conditioned Bayesian exploit hazard toward 10x)
  coupled with joint single-slot / facility-location day shadow prices.
- Strictly enforces Stage 1 + Stage 2 Rules 3 & 4 (slot-counted), skips yanked
  releases and frozen deployments, and emits canonical released version strings.
"""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from typing import Callable, Mapping

from app.models import (
    Advisory,
    Deployment,
    Exposure,
    Freeze,
    PackageKey,
    Plan,
    Release,
    exposure_weight,
    sla_days_for_severity,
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
from app.versions import ParsedVersion, parse_ecosystem_version


@dataclass(frozen=True, slots=True)
class PlanStateView:
    """Read-only snapshot passed to the planner for a single planning day."""

    deployments: Mapping[str, Deployment]
    advisories: Mapping[str, Advisory]
    releases_by_package: Mapping[PackageKey, list[Release]]
    exposures: Mapping[tuple[str, str], Exposure]
    freezes_by_deployment: Mapping[str, list[Freeze]]
    plans: Mapping[int, Plan]


@dataclass(frozen=True, slots=True)
class _PlainJob:
    deployment_id: str
    package: str
    target_version: str
    allowed_days: tuple[int, ...]
    suffix_benefits: tuple[float, ...]
    today_weight: int
    is_today: bool


@dataclass(frozen=True, slots=True)
class _SharedTodayMember:
    deployment_id: str
    allowed_days: tuple[int, ...]
    suffix_benefits: tuple[float, ...]
    today_weight: int


@dataclass(frozen=True, slots=True)
class _SharedVersionOption:
    release: Release
    members_today: tuple[_SharedTodayMember, ...]


def is_deployment_frozen(state: PlanStateView, deployment_id: str, day: int) -> bool:
    """Return True if any freeze on deployment_id covers `day`."""
    freezes = state.freezes_by_deployment.get(deployment_id)
    if not freezes:
        return False
    return any(f.covers(day) for f in freezes)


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


def _compute_allowed_days_by_deployment(
    state: PlanStateView, day: int
) -> tuple[dict[str, tuple[int, ...]], bool]:
    """Compute patchable day offsets dt in 0..PLAN_HORIZON_DAYS-1 per deployment."""
    dow = day % 7
    allowed_by_dep: dict[str, tuple[int, ...]] = {}
    allowed_no_freeze_cache: dict[int, tuple[int, ...]] = {}
    any_today = False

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
            cached = allowed_no_freeze_cache.get(wmask)
            if cached is None:
                cached = tuple(
                    dt
                    for dt in range(PLAN_HORIZON_DAYS)
                    if (wmask >> ((dow + dt) % 7)) & 1
                )
                allowed_no_freeze_cache[wmask] = cached
            al = cached
        allowed_by_dep[dep_id] = al
        if al and al[0] == 0:
            any_today = True

    return allowed_by_dep, any_today


def _evaluate_dep_target(
    *,
    dep: Deployment,
    pkg_key: PackageKey,
    pkg_exps: list[Exposure],
    target_rel: Release,
    allowed: tuple[int, ...],
    day: int,
    state: PlanStateView,
    get_cov: Callable[[PackageKey, ParsedVersion], tuple[Advisory, ...]],
    get_adv_info: Callable[[Advisory], tuple[int, bool, float]],
) -> tuple[tuple[float, ...], int] | None:
    """Evaluate suffix benefits & today weight if `dep` upgrades `pkg_key` to `target_rel`."""
    open_by_aid = {exp.advisory_id: exp for exp in pkg_exps}
    cov = get_cov(pkg_key, target_rel.parsed)
    cov_ids = {adv.advisory_id for adv in cov}
    if not any(aid not in cov_ids for aid in open_by_aid):
        return None

    crit = dep.criticality
    eval_end = EVAL_HORIZON_DAYS - 1
    cur_tuples: list[tuple[int, bool, float, int]] = []
    today_weight = 0
    for exp in pkg_exps:
        adv = state.advisories[exp.advisory_id]
        sev, is_exp, p_post = get_adv_info(adv)
        cur_tuples.append((sev, is_exp, p_post, exp.fix_by))
        today_weight += exposure_weight(
            criticality=crit,
            severity=sev,
            exploited_day=adv.exploited_day,
            fix_by=exp.fix_by,
            day=day,
        )

    after_tuples: list[tuple[int, bool, float, int]] = []
    for adv in cov:
        sev, is_exp, p_post = get_adv_info(adv)
        existing = open_by_aid.get(adv.advisory_id)
        fb = existing.fix_by if existing is not None else day + sla_days_for_severity(sev)
        after_tuples.append((sev, is_exp, p_post, fb))

    sufs: list[float] = []
    for dt in allowed:
        val = 0.0
        for sev, is_exp, p_post, fb in cur_tuples:
            val += LOSS_MODEL.interval_cost(crit, sev, is_exp, p_post, fb, day, dt, eval_end)
        for sev, is_exp, p_post, fb in after_tuples:
            val -= LOSS_MODEL.interval_cost(crit, sev, is_exp, p_post, fb, day, dt, eval_end)
        sufs.append(val)

    return tuple(sufs), today_weight


def _build_candidates(
    *,
    state: PlanStateView,
    day: int,
    allowed_by_dep: dict[str, tuple[int, ...]],
    get_cov: Callable[[PackageKey, ParsedVersion], tuple[Advisory, ...]],
    get_adv_info: Callable[[Advisory], tuple[int, bool, float]],
) -> tuple[
    list[_PlainJob],
    dict[PackageKey, list[MemberSchedule]],
    dict[PackageKey, list[_SharedVersionOption]],
]:
    """Build single-slot plain jobs and shared-slot package options."""
    exp_by_pkg_dep: dict[PackageKey, dict[str, list[Exposure]]] = {}
    for exp in state.exposures.values():
        if not allowed_by_dep.get(exp.deployment_id):
            continue
        adv = state.advisories[exp.advisory_id]
        pkg_key = (adv.ecosystem, adv.package)
        dep_map = exp_by_pkg_dep.setdefault(pkg_key, {})
        dep_map.setdefault(exp.deployment_id, []).append(exp)

    plain_jobs: list[_PlainJob] = []
    shared_primary_members: dict[PackageKey, list[MemberSchedule]] = {}
    shared_today_options: dict[PackageKey, list[_SharedVersionOption]] = {}

    for pkg_key, dep_map in exp_by_pkg_dep.items():
        eco, pkg = pkg_key
        rels = state.releases_by_package.get(pkg_key)
        if not rels:
            continue
        unyanked = [r for r in rels if not r.is_yanked]
        if not unyanked:
            continue

        # Parse running version once per exposed deployment for this package
        dep_parsed: dict[str, ParsedVersion] = {}
        for dep_id in dep_map:
            dep = state.deployments[dep_id]
            cur_str = dep.packages.get(pkg_key)
            if cur_str is None:
                continue
            pv = parse_ecosystem_version(eco, cur_str)
            if pv is not None:
                dep_parsed[dep_id] = pv
        if not dep_parsed:
            continue

        if eco == "plain":
            for dep_id, cur_pv in dep_parsed.items():
                idx = bisect_right(unyanked, cur_pv, key=lambda r: r.parsed)
                newer = unyanked[idx:]
                if not newer:
                    continue
                dep = state.deployments[dep_id]
                al = allowed_by_dep[dep_id]
                pkg_exps = dep_map[dep_id]

                newest_rel = newer[-1]
                if not get_cov(pkg_key, newest_rel.parsed):
                    res = _evaluate_dep_target(
                        dep=dep,
                        pkg_key=pkg_key,
                        pkg_exps=pkg_exps,
                        target_rel=newest_rel,
                        allowed=al,
                        day=day,
                        state=state,
                        get_cov=get_cov,
                        get_adv_info=get_adv_info,
                    )
                    if res is not None:
                        sufs, tw = res
                        plain_jobs.append(
                            _PlainJob(dep_id, pkg, newest_rel.version, al, sufs, tw, al[0] == 0)
                        )
                else:
                    best_rel: Release | None = None
                    best_sufs: tuple[float, ...] = ()
                    best_tw = 0
                    best_g0 = -1e30
                    best_i = -1
                    for i, rel in enumerate(newer):
                        res = _evaluate_dep_target(
                            dep=dep,
                            pkg_key=pkg_key,
                            pkg_exps=pkg_exps,
                            target_rel=rel,
                            allowed=al,
                            day=day,
                            state=state,
                            get_cov=get_cov,
                            get_adv_info=get_adv_info,
                        )
                        if res is None:
                            continue
                        sufs, tw = res
                        g0 = sufs[0]
                        if (
                            best_rel is None
                            or g0 > best_g0 + 1e-9
                            or (abs(g0 - best_g0) <= 1e-9 and i > best_i)
                        ):
                            best_rel, best_sufs, best_tw, best_g0, best_i = rel, sufs, tw, g0, i
                    if best_rel is not None:
                        plain_jobs.append(
                            _PlainJob(dep_id, pkg, best_rel.version, al, best_sufs, best_tw, al[0] == 0)
                        )
            continue

        # Shared ecosystem (wren / heron / crane)
        min_cur_pv = min(dep_parsed.values())
        idx = bisect_right(unyanked, min_cur_pv, key=lambda r: r.parsed)
        cand_rels = unyanked[idx:]
        if not cand_rels:
            continue

        newest_rel = cand_rels[-1]
        eval_rels = [newest_rel] if not get_cov(pkg_key, newest_rel.parsed) else cand_rels

        best_primary_s0 = -1.0
        best_primary_idx = -1
        best_primary_mems: list[MemberSchedule] = []
        opts_list: list[_SharedVersionOption] = []

        for r_idx, rel in enumerate(eval_rels):
            mems_all: list[MemberSchedule] = []
            mems_today: list[_SharedTodayMember] = []
            tot_s0 = 0.0
            for dep_id, cur_pv in dep_parsed.items():
                if cur_pv >= rel.parsed:
                    continue
                dep = state.deployments[dep_id]
                al = allowed_by_dep[dep_id]
                res = _evaluate_dep_target(
                    dep=dep,
                    pkg_key=pkg_key,
                    pkg_exps=dep_map[dep_id],
                    target_rel=rel,
                    allowed=al,
                    day=day,
                    state=state,
                    get_cov=get_cov,
                    get_adv_info=get_adv_info,
                )
                if res is None:
                    continue
                sufs, tw = res
                if sufs[0] > 0.0:
                    mems_all.append((al, sufs))
                    tot_s0 += sufs[0]
                if al[0] == 0:
                    mems_today.append(_SharedTodayMember(dep_id, al, sufs, tw))

            if mems_today:
                opts_list.append(_SharedVersionOption(rel, tuple(mems_today)))
            if mems_all and (
                tot_s0 > best_primary_s0 + 1e-9
                or (abs(tot_s0 - best_primary_s0) <= 1e-9 and r_idx > best_primary_idx)
            ):
                best_primary_s0 = tot_s0
                best_primary_idx = r_idx
                best_primary_mems = mems_all

        if opts_list:
            shared_today_options[pkg_key] = opts_list
        if best_primary_mems:
            shared_primary_members[pkg_key] = best_primary_mems

    return plain_jobs, shared_primary_members, shared_today_options


def _select_best_shared_option(
    *,
    shared_today_options: dict[PackageKey, list[_SharedVersionOption]],
    shared_primary_members: dict[PackageKey, list[MemberSchedule]],
    phi_no0_by_pk: dict[PackageKey, tuple[float, list[bool]]],
    lam: list[float],
    done_dep_pk: set[tuple[str, PackageKey]],
    used_shared_buckets: set[tuple[str, str, ParsedVersion]],
    slots_left: int,
) -> tuple[float, int, int, PackageKey, Release, list[str], int] | None:
    """Pick the highest-surplus remaining shared-slot upgrade batch fitting `slots_left`."""
    best: tuple[float, int, int, PackageKey, Release, list[str], int] | None = None

    for pkg_key, opts in shared_today_options.items():
        eco, pkg = pkg_key
        phi0, op_no0 = phi_no0_by_pk[pkg_key]
        mems_all = shared_primary_members.get(pkg_key)

        for opt_idx, opt in enumerate(opts):
            bucket = (eco, pkg, opt.release.parsed)
            extra_slots = 0 if bucket in used_shared_buckets else 1
            if extra_slots > slots_left:
                continue

            pos_dids: list[str] = []
            neg_cands: list[tuple[float, int, str]] = []
            rem_pos_mems: list[MemberSchedule] = []
            tot_tw = 0

            for mem in opt.members_today:
                if (mem.deployment_id, pkg_key) in done_dep_pk:
                    continue
                if mem.suffix_benefits[0] >= -1e-9:
                    pos_dids.append(mem.deployment_id)
                    tot_tw += mem.today_weight
                    rem_pos_mems.append((mem.allowed_days, mem.suffix_benefits))
                else:
                    neg_cands.append((mem.suffix_benefits[0], mem.today_weight, mem.deployment_id))

            if pos_dids:
                if mems_all and len(opts) == 1 and extra_slots == 1:
                    phi1, _ = solve_ufl_package(mems_all, lam, PLAN_HORIZON_DAYS, fix_day0=1)
                    surplus = phi1 - phi0
                else:
                    surplus = 0.0
                    for al, sufs in rem_pos_mems:
                        bf = 0.0
                        for k2 in range(1, len(al)):
                            if op_no0[al[k2]] and sufs[k2] > bf:
                                bf = sufs[k2]
                        surplus += sufs[0] - bf
                chosen_dids = pos_dids
            elif neg_cands:
                # Rule 4 fallback when only net-negative closing upgrades remain
                neg_cands.sort(key=lambda x: (-x[0], -x[1], x[2]))
                surplus, tot_tw, did0 = neg_cands[0]
                chosen_dids = [did0]
            else:
                continue

            # Prefer zero-extra-slot positive additions immediately when bucket already open
            cand = (surplus, tot_tw, opt_idx, pkg_key, opt.release, chosen_dids, extra_slots)
            if best is None:
                best = cand
            elif cand[0] > best[0] + 1e-9:
                best = cand
            elif abs(cand[0] - best[0]) <= 1e-9 and (
                (cand[1], cand[2], best[3]) > (best[1], best[2], cand[3])
            ):
                best = cand

    return best


def compute_plan(
    state: PlanStateView,
    day: int,
    slots: int,
) -> list[dict[str, str]]:
    """Compute Stage 2 patch upgrades with at most `slots` slots (Rules 3 & 4)."""
    if slots <= 0 or not state.exposures:
        return []

    allowed_by_dep, any_today = _compute_allowed_days_by_deployment(state, day)
    if not any_today:
        return []

    adv_by_pkg: dict[PackageKey, list[Advisory]] = {}
    for adv in state.advisories.values():
        adv_by_pkg.setdefault((adv.ecosystem, adv.package), []).append(adv)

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

    plain_jobs, shared_primary_members, shared_today_options = _build_candidates(
        state=state,
        day=day,
        allowed_by_dep=allowed_by_dep,
        get_cov=get_cov,
        get_adv_info=get_adv_info,
    )

    plain_today = [j for j in plain_jobs if j.is_today]
    if not plain_today and not shared_today_options:
        return []

    # Fast path when every closable plain job and shared package fits within today's slots
    if len(plain_today) + len(shared_today_options) <= slots and all(
        len(opts) == 1 for opts in shared_today_options.values()
    ):
        lam = [0.0] * PLAN_HORIZON_DAYS
    else:
        caps = estimate_future_capacities(state.plans, day, slots)
        plain_scheds = [(j.allowed_days, j.suffix_benefits) for j in plain_jobs]
        shared_scheds = [shared_primary_members[pk] for pk in sorted(shared_primary_members)]
        lam = solve_joint_shadow_prices(plain_scheds, shared_scheds, caps)

    # Score today's plain jobs by exact Lagrangian surplus
    plain_scored: list[tuple[float, int, str, str, str]] = []
    for pj in plain_today:
        al, sufs = pj.allowed_days, pj.suffix_benefits
        best_future = 0.0
        for k2 in range(1, len(al)):
            v2 = sufs[k2] - lam[al[k2]]
            if v2 > best_future:
                best_future = v2
        surplus = sufs[0] - best_future
        plain_scored.append((surplus, pj.today_weight, pj.deployment_id, pj.package, pj.target_version))
    plain_scored.sort(key=lambda x: (-x[0], -x[1], x[2], x[3]))

    # Precompute baseline UFL schedule (day 0 closed) per shared package
    phi_no0_by_pk: dict[PackageKey, tuple[float, list[bool]]] = {}
    for pk in shared_today_options:
        mems = shared_primary_members.get(pk)
        if mems:
            phi_no0_by_pk[pk] = solve_ufl_package(mems, lam, PLAN_HORIZON_DAYS, fix_day0=0)
        else:
            phi_no0_by_pk[pk] = (0.0, [False] * PLAN_HORIZON_DAYS)

    upgrades: list[dict[str, str]] = []
    done_dep_pk: set[tuple[str, PackageKey]] = set()
    used_shared_buckets: set[tuple[str, str, ParsedVersion]] = set()
    slots_used = 0
    plain_ptr = 0

    while slots_used < slots:
        while (
            plain_ptr < len(plain_scored)
            and (plain_scored[plain_ptr][2], ("plain", plain_scored[plain_ptr][3])) in done_dep_pk
        ):
            plain_ptr += 1

        best_p = plain_scored[plain_ptr] if plain_ptr < len(plain_scored) else None
        best_s = _select_best_shared_option(
            shared_today_options=shared_today_options,
            shared_primary_members=shared_primary_members,
            phi_no0_by_pk=phi_no0_by_pk,
            lam=lam,
            done_dep_pk=done_dep_pk,
            used_shared_buckets=used_shared_buckets,
            slots_left=slots - slots_used,
        )
        if best_p is None and best_s is None:
            break

        pick_shared = False
        if best_p is None:
            pick_shared = True
        elif best_s is not None:
            if best_s[0] > best_p[0] + 1e-9 or (
                abs(best_s[0] - best_p[0]) <= 1e-9 and best_s[1] >= best_p[1]
            ):
                pick_shared = True

        if pick_shared:
            assert best_s is not None
            _, _, _, pk, rel, chosen_dids, extra_slots = best_s
            eco, pkg = pk
            used_shared_buckets.add((eco, pkg, rel.parsed))
            slots_used += extra_slots
            for did in chosen_dids:
                done_dep_pk.add((did, pk))
                upgrades.append(
                    {
                        "deployment_id": did,
                        "ecosystem": eco,
                        "package": pkg,
                        "version": rel.version,
                    }
                )
            if len(shared_today_options[pk]) == 1 and all(
                (m.deployment_id, pk) in done_dep_pk for m in shared_today_options[pk][0].members_today
            ):
                del shared_today_options[pk]
        else:
            assert best_p is not None
            _, _, did, pkg, ver_str = best_p
            plain_ptr += 1
            slots_used += 1
            done_dep_pk.add((did, ("plain", pkg)))
            upgrades.append(
                {
                    "deployment_id": did,
                    "ecosystem": "plain",
                    "package": pkg,
                    "version": ver_str,
                }
            )

    upgrades.sort(key=lambda u: (u["deployment_id"], u["ecosystem"], u["package"]))
    return upgrades
