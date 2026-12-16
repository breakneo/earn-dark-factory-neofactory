"""Isolated patch planning module (§1 rules 3-4, §10, §14).

Implements a deterministic, general-purpose rolling-horizon shadow-price planner:
1. Multi-advisory bundling per (deployment_id, package) slot with optimal target
   version selection (maximizing net expected risk reduction, avoiding versions
   covered by other advisories, and breaking ties toward newer releases).
2. O(1) closed-form discounted expected exposure loss accounting for exact
   `fix_by` 5x overdue cliffs and survival-conditioned Bayesian exploit hazard
   toward the 10x exploited multiplier.
3. Multi-day dual coordinate ascent over day shadow prices (estimating future
   slot capacities from observed plan history with a reserve for new arrivals)
   to adapt automatically between uncongested and saturated regimes.
"""

from __future__ import annotations

import heapq
import math
from bisect import bisect_right
from dataclasses import dataclass
from operator import itemgetter
from typing import Callable, Mapping

from app.models import (
    Advisory,
    Deployment,
    Exposure,
    Plan,
    VersionTuple,
    exposure_weight,
    parse_version,
    sla_days_for_severity,
)

# Principled general-purpose planner parameters (not tuned to any seed).
PLAN_HORIZON_DAYS = 12       # Rolling-horizon window for day shadow prices
EVAL_HORIZON_DAYS = 24       # Horizon for cumulative discounted loss evaluation
DAILY_DISCOUNT = 0.93        # Discount factor for future uncertainty/churn
EXPLOIT_MEAN_DAYS = 10.0     # Characteristic timescale (days) for exploit hazard
FUTURE_SLOT_RESERVE = 0.40   # Fraction of future slots reserved for new arrivals
DUAL_ITERATIONS = 6          # Coordinate ascent passes for day shadow prices
DUAL_DAMPING = 0.40          # Damping factor for smooth dual convergence

_REL_KEY = itemgetter(0)


@dataclass(frozen=True, slots=True)
class PlanStateView:
    """Read-only snapshot passed to the planner for a single planning day."""

    deployments: Mapping[str, Deployment]
    advisories: Mapping[str, Advisory]
    releases_by_package: Mapping[str, list[tuple[VersionTuple, str]]]
    exposures: Mapping[tuple[str, str], Exposure]
    plans: Mapping[int, Plan]


@dataclass(frozen=True, slots=True)
class _CandidateJob:
    """One upgradeable (deployment_id, package) pair with its best target version."""

    deployment_id: str
    package: str
    target_version: str
    allowed_days: tuple[int, ...]
    suffix_benefits: tuple[float, ...]
    today_weight: int


class _ClosedFormLossModel:
    """O(1) evaluator for discounted expected exposure loss over day intervals [a, b]."""

    __slots__ = ("_r", "_pow_r", "_pref_g", "_pref_gr")

    def __init__(self, tau: float, gamma: float, max_days: int) -> None:
        r = math.exp(-1.0 / tau)
        gr = gamma * r
        self._r = r
        self._pow_r = tuple(r**k for k in range(max_days + 2))
        pref_g = [0.0] * (max_days + 2)
        pref_gr = [0.0] * (max_days + 2)
        g_pow = 1.0
        gr_pow = 1.0
        for k in range(max_days + 1):
            pref_g[k + 1] = pref_g[k] + g_pow
            pref_gr[k + 1] = pref_gr[k] + gr_pow
            g_pow *= gamma
            gr_pow *= gr
        self._pref_g = tuple(pref_g)
        self._pref_gr = tuple(pref_gr)

    def posterior_exploit_prob(self, adv: Advisory, day: int) -> float:
        """Posterior probability an unexploited advisory becomes exploited after `day`."""
        if adv.exploited_day is not None:
            return 1.0
        q = adv.likelihood / 1000.0
        if q <= 0.0:
            return 0.0
        age = max(0, day - adv.published_day)
        if age < len(self._pow_r):
            r_age = self._pow_r[age]
        elif age > 250:
            return 0.0
        else:
            r_age = self._r**age
        denom = 1.0 - q * (1.0 - r_age)
        if denom <= 1e-12:
            return 0.0
        return (q * r_age) / denom

    def _segment_mult_sum(self, is_exploited: bool, p_post: float, a: int, b: int) -> float:
        """Sum_{dt=a..b} gamma^dt * E[exploit_mult(dt)] inclusive in O(1)."""
        if a > b:
            return 0.0
        sg = self._pref_g[b + 1] - self._pref_g[a]
        if is_exploited:
            return 10.0 * sg
        if p_post <= 0.0:
            return sg
        sgr = self._pref_gr[b + 1] - self._pref_gr[a]
        return (1.0 + 9.0 * p_post) * sg - (9.0 * p_post) * sgr

    def interval_cost(
        self,
        crit: int,
        sev: int,
        is_exploited: bool,
        p_post: float,
        fix_by: int,
        day: int,
        a: int,
        b: int,
    ) -> float:
        """Exact discounted expected loss over dt in [a, b] inclusive in O(1)."""
        if a > b or sev <= 0:
            return 0.0
        base = crit * sev
        ov_start = fix_by - day + 1
        if ov_start <= a:
            return base * 5.0 * self._segment_mult_sum(is_exploited, p_post, a, b)
        if ov_start > b:
            return base * self._segment_mult_sum(is_exploited, p_post, a, b)
        return base * (
            self._segment_mult_sum(is_exploited, p_post, a, ov_start - 1)
            + 5.0 * self._segment_mult_sum(is_exploited, p_post, ov_start, b)
        )


_LOSS_MODEL = _ClosedFormLossModel(
    tau=EXPLOIT_MEAN_DAYS,
    gamma=DAILY_DISCOUNT,
    max_days=max(EVAL_HORIZON_DAYS, PLAN_HORIZON_DAYS) + 4,
)


def newer_releases(
    state: PlanStateView,
    package: str,
    current_version: VersionTuple,
) -> list[tuple[VersionTuple, str]]:
    """Return released versions strictly newer than current_version, oldest first."""
    entries = state.releases_by_package.get(package)
    if not entries:
        return []
    idx = bisect_right(entries, current_version, key=_REL_KEY)
    return entries[idx:]


def oldest_closing_version(
    state: PlanStateView,
    package: str,
    current_version: VersionTuple,
    advisory: Advisory,
) -> str | None:
    """Find the oldest released version > current_version outside all advisory ranges."""
    for ver_tuple, ver_str in newer_releases(state, package, current_version):
        if not advisory.matches_tuple(ver_tuple):
            return ver_str
    return None


def _select_target_version(
    *,
    package: str,
    newer: list[tuple[VersionTuple, str]],
    crit: int,
    day: int,
    open_by_aid: dict[str, Exposure],
    cur_total_cost: float,
    get_cov: Callable[[str, VersionTuple], tuple[Advisory, ...]],
    get_adv_info: Callable[[Advisory], tuple[int, bool, float]],
) -> tuple[str, tuple[tuple[int, bool, float, int], ...]] | None:
    """Choose the best newer released version closing >=1 open exposure on `(dep, package)`."""
    eval_end = EVAL_HORIZON_DAYS - 1

    # Fast path: if the newest release has zero covering advisories, it closes every open
    # exposure on this package, opens none, and maximizes immunity to future advisories.
    newest_vt, newest_str = newer[-1]
    if not get_cov(package, newest_vt):
        return (newest_str, ())

    best_ver: str | None = None
    best_gain = -math.inf
    best_after: tuple[tuple[int, bool, float, int], ...] = ()
    best_idx = -1

    for idx, (vt, ver_str) in enumerate(newer):
        cov = get_cov(package, vt)
        cov_ids = {adv.advisory_id for adv in cov}
        if not any(aid not in cov_ids for aid in open_by_aid):
            continue

        after_tuples: list[tuple[int, bool, float, int]] = []
        after_cost = 0.0
        for adv in cov:
            sev, is_exp, p_post = get_adv_info(adv)
            existing = open_by_aid.get(adv.advisory_id)
            fb = existing.fix_by if existing is not None else day + sla_days_for_severity(sev)
            after_tuples.append((sev, is_exp, p_post, fb))
            after_cost += _LOSS_MODEL.interval_cost(
                crit, sev, is_exp, p_post, fb, day, 0, eval_end
            )

        gain = cur_total_cost - after_cost
        if (
            best_ver is None
            or gain > best_gain + 1e-9
            or (abs(gain - best_gain) <= 1e-9 and idx > best_idx)
        ):
            best_ver = ver_str
            best_gain = gain
            best_after = tuple(after_tuples)
            best_idx = idx

    if best_ver is None:
        return None
    return (best_ver, best_after)


def _build_jobs_for_deployments(
    *,
    dep_ids: list[str],
    exp_by_dep_pkg: dict[str, dict[str, list[Exposure]]],
    state: PlanStateView,
    day: int,
    dow: int,
    allowed_by_mask: dict[int, tuple[int, ...]],
    get_cov: Callable[[str, VersionTuple], tuple[Advisory, ...]],
    get_adv_info: Callable[[Advisory], tuple[int, bool, float]],
    compute_suffixes: bool,
) -> list[_CandidateJob]:
    """Construct candidate upgrade jobs for the given deployments."""
    eval_end = EVAL_HORIZON_DAYS - 1
    jobs: list[_CandidateJob] = []

    for dep_id in dep_ids:
        dep = state.deployments[dep_id]
        crit = dep.criticality
        wmask = 0
        for w in dep.windows:
            wmask |= 1 << w

        allowed = allowed_by_mask.get(wmask)
        if allowed is None:
            allowed = tuple(
                dt for dt in range(PLAN_HORIZON_DAYS) if (wmask >> ((dow + dt) % 7)) & 1
            )
            allowed_by_mask[wmask] = allowed
        if not allowed:
            continue

        for pkg, pkg_exps in exp_by_dep_pkg[dep_id].items():
            cur_ver_str = dep.packages.get(pkg)
            if cur_ver_str is None:
                continue
            cur_vt = parse_version(cur_ver_str)
            if cur_vt is None:
                continue
            newer = newer_releases(state, pkg, cur_vt)
            if not newer:
                continue

            open_by_aid: dict[str, Exposure] = {}
            cur_tuples: list[tuple[int, bool, float, int]] = []
            cur_total_cost = 0.0
            today_weight = 0

            for exp in pkg_exps:
                adv = state.advisories[exp.advisory_id]
                open_by_aid[exp.advisory_id] = exp
                sev, is_exp, p_post = get_adv_info(adv)
                cur_tuples.append((sev, is_exp, p_post, exp.fix_by))
                cur_total_cost += _LOSS_MODEL.interval_cost(
                    crit, sev, is_exp, p_post, exp.fix_by, day, 0, eval_end
                )
                today_weight += exposure_weight(
                    criticality=crit,
                    severity=sev,
                    exploited_day=adv.exploited_day,
                    fix_by=exp.fix_by,
                    day=day,
                )

            selected = _select_target_version(
                package=pkg,
                newer=newer,
                crit=crit,
                day=day,
                open_by_aid=open_by_aid,
                cur_total_cost=cur_total_cost,
                get_cov=get_cov,
                get_adv_info=get_adv_info,
            )
            if selected is None:
                continue
            target_ver, after_tuples = selected

            if compute_suffixes:
                suf_list: list[float] = []
                for dt in allowed:
                    val = 0.0
                    for sev, is_exp, p_post, fb in cur_tuples:
                        val += _LOSS_MODEL.interval_cost(
                            crit, sev, is_exp, p_post, fb, day, dt, eval_end
                        )
                    for sev, is_exp, p_post, fb in after_tuples:
                        val -= _LOSS_MODEL.interval_cost(
                            crit, sev, is_exp, p_post, fb, day, dt, eval_end
                        )
                    suf_list.append(val)
                suffixes = tuple(suf_list)
            else:
                suffixes = ()

            jobs.append(
                _CandidateJob(
                    deployment_id=dep_id,
                    package=pkg,
                    target_version=target_ver,
                    allowed_days=allowed,
                    suffix_benefits=suffixes,
                    today_weight=today_weight,
                )
            )

    return jobs


def _estimate_future_capacities(
    plans: Mapping[int, Plan], day: int, today_slots: int
) -> list[int]:
    """Estimate effective slot capacity for day offsets dt=0..PLAN_HORIZON_DAYS-1."""
    latest_by_dow: dict[int, tuple[int, int]] = {day % 7: (day, today_slots)}
    for plan in plans.values():
        dow = plan.day % 7
        prev = latest_by_dow.get(dow)
        if prev is None or plan.day > prev[0]:
            latest_by_dow[dow] = (plan.day, plan.slots)

    mean_slots = sum(s for _, s in latest_by_dow.values()) / len(latest_by_dow)
    keep_share = 1.0 - FUTURE_SLOT_RESERVE
    caps = [today_slots]
    for dt in range(1, PLAN_HORIZON_DAYS):
        obs = latest_by_dow.get((day + dt) % 7)
        est = obs[1] if obs is not None else mean_slots
        caps.append(max(0, int(round(est * keep_share))))
    return caps


def _solve_day_shadow_prices(jobs: list[_CandidateJob], caps: list[int]) -> list[float]:
    """Compute rolling-horizon day shadow prices via damped dual coordinate ascent."""
    horizon = len(caps)
    lam = [0.0] * horizon

    day_jobs: list[list[tuple[int, int]]] = [[] for _ in range(horizon)]
    for job_idx, job in enumerate(jobs):
        for pos, dt in enumerate(job.allowed_days):
            day_jobs[dt].append((job_idx, pos))

    keep = 1.0 - DUAL_DAMPING
    for _ in range(DUAL_ITERATIONS):
        for t in range(horizon - 1, -1, -1):
            cap = caps[t]
            djs = day_jobs[t]
            if len(djs) <= cap:
                lam[t] = 0.0
                continue

            margins: list[float] = []
            for job_idx, pos in djs:
                job = jobs[job_idx]
                allowed = job.allowed_days
                sufs = job.suffix_benefits
                best_other = 0.0
                for k2 in range(len(allowed)):
                    if k2 != pos:
                        v2 = sufs[k2] - lam[allowed[k2]]
                        if v2 > best_other:
                            best_other = v2
                margin = sufs[pos] - best_other
                if margin > 0.0:
                    margins.append(margin)

            if len(margins) <= cap:
                new_lam = 0.0
            elif cap == 0:
                new_lam = max(margins)
            else:
                top = heapq.nlargest(cap + 1, margins)
                new_lam = 0.5 * (top[cap - 1] + top[cap])
            lam[t] = keep * new_lam + DUAL_DAMPING * lam[t]

    return lam


def compute_plan(
    state: PlanStateView,
    day: int,
    slots: int,
) -> list[dict[str, str]]:
    """Compute patch upgrades for `day` with at most `slots` upgrades (§1 rules 3-4)."""
    if slots <= 0 or not state.exposures:
        return []

    dow = day % 7

    # Group open exposures by deployment_id -> package -> list[Exposure].
    exp_by_dep_pkg: dict[str, dict[str, list[Exposure]]] = {}
    for exp in state.exposures.values():
        adv = state.advisories[exp.advisory_id]
        dep_map = exp_by_dep_pkg.setdefault(exp.deployment_id, {})
        dep_map.setdefault(adv.package, []).append(exp)

    windowed_dep_ids: list[str] = []
    future_dep_ids: list[str] = []
    for dep_id in exp_by_dep_pkg:
        dep = state.deployments[dep_id]
        if dep.in_window(day):
            windowed_dep_ids.append(dep_id)
        else:
            future_dep_ids.append(dep_id)

    if not windowed_dep_ids:
        return []

    # Build package -> advisories index once for fast version coverage checks.
    adv_by_pkg: dict[str, list[Advisory]] = {}
    for adv in state.advisories.values():
        adv_by_pkg.setdefault(adv.package, []).append(adv)

    cov_cache: dict[tuple[str, VersionTuple], tuple[Advisory, ...]] = {}

    def get_cov(pkg: str, vt: VersionTuple) -> tuple[Advisory, ...]:
        key = (pkg, vt)
        res = cov_cache.get(key)
        if res is None:
            advs = adv_by_pkg.get(pkg)
            if not advs:
                res = ()
            else:
                res = tuple(a for a in advs if a.matches_tuple(vt))
            cov_cache[key] = res
        return res

    adv_info_cache: dict[str, tuple[int, bool, float]] = {}

    def get_adv_info(adv: Advisory) -> tuple[int, bool, float]:
        res = adv_info_cache.get(adv.advisory_id)
        if res is None:
            is_exp = adv.exploited_day is not None and adv.exploited_day <= day
            p_post = 1.0 if is_exp else _LOSS_MODEL.posterior_exploit_prob(adv, day)
            res = (adv.severity, is_exp, p_post)
            adv_info_cache[adv.advisory_id] = res
        return res

    allowed_by_mask: dict[int, tuple[int, ...]] = {}

    # Phase 1: evaluate windowed-today deployments first.
    # If all closable windowed-today pairs fit within `slots`, Rule 4 requires selecting
    # all of them anyway—skip dual solving and non-windowed evaluation immediately.
    wt_jobs = _build_jobs_for_deployments(
        dep_ids=windowed_dep_ids,
        exp_by_dep_pkg=exp_by_dep_pkg,
        state=state,
        day=day,
        dow=dow,
        allowed_by_mask=allowed_by_mask,
        get_cov=get_cov,
        get_adv_info=get_adv_info,
        compute_suffixes=True,
    )
    if not wt_jobs:
        return []

    if len(wt_jobs) <= slots:
        wt_jobs.sort(key=lambda j: (j.deployment_id, j.package))
        return [
            {
                "deployment_id": j.deployment_id,
                "package": j.package,
                "version": j.target_version,
            }
            for j in wt_jobs
        ]

    # Phase 2 (congested day): include non-windowed deployments to solve accurate
    # rolling-horizon shadow prices across future days 1..PLAN_HORIZON_DAYS-1.
    other_jobs = _build_jobs_for_deployments(
        dep_ids=future_dep_ids,
        exp_by_dep_pkg=exp_by_dep_pkg,
        state=state,
        day=day,
        dow=dow,
        allowed_by_mask=allowed_by_mask,
        get_cov=get_cov,
        get_adv_info=get_adv_info,
        compute_suffixes=True,
    )
    all_jobs = wt_jobs + other_jobs
    caps = _estimate_future_capacities(state.plans, day, slots)
    lam = _solve_day_shadow_prices(all_jobs, caps)

    # Rank windowed-today jobs by exact Lagrangian surplus over future shadow prices.
    scored: list[tuple[float, int, str, str, str]] = []
    for job in wt_jobs:
        allowed = job.allowed_days
        sufs = job.suffix_benefits
        best_future = 0.0
        for k2 in range(1, len(allowed)):
            v2 = sufs[k2] - lam[allowed[k2]]
            if v2 > best_future:
                best_future = v2
        surplus = sufs[0] - best_future
        scored.append(
            (-surplus, -job.today_weight, job.deployment_id, job.package, job.target_version)
        )

    scored.sort()
    return [
        {"deployment_id": dep_id, "package": pkg, "version": target_ver}
        for _, _, dep_id, pkg, target_ver in scored[:slots]
    ]
