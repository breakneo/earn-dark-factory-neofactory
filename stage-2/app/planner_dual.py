"""O(1) closed-form expected loss model and Stage 2 UFL/dual shadow-price solver."""

from __future__ import annotations

import heapq
import math
from typing import Mapping

from app.models import Advisory, Plan

# Principled general-purpose planner parameters (not tuned to any seed).
PLAN_HORIZON_DAYS = 12       # Rolling-horizon window for day shadow prices
EVAL_HORIZON_DAYS = 24       # Horizon for cumulative discounted loss evaluation
DAILY_DISCOUNT = 0.93        # Discount factor for future uncertainty/churn
EXPLOIT_MEAN_DAYS = 10.0     # Characteristic timescale (days) for exploit hazard
FUTURE_SLOT_RESERVE = 0.35   # Fraction of future slots reserved for new arrivals
DUAL_ITERATIONS = 6          # Coordinate ascent passes for day shadow prices
DUAL_DAMPING = 0.40          # Damping factor for smooth dual convergence

MemberSchedule = tuple[tuple[int, ...], tuple[float, ...]]


class ClosedFormLossModel:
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
        if adv.exploited_day is not None and adv.exploited_day <= day:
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


LOSS_MODEL = ClosedFormLossModel(
    tau=EXPLOIT_MEAN_DAYS,
    gamma=DAILY_DISCOUNT,
    max_days=max(EVAL_HORIZON_DAYS, PLAN_HORIZON_DAYS) + 4,
)


def estimate_future_capacities(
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


def solve_ufl_package(
    members: list[MemberSchedule],
    lam: list[float],
    horizon: int,
    fix_day0: int | None = None,
) -> tuple[float, list[bool]]:
    """Solve uncapacitated facility location over days 0..horizon-1 for one shared package.

    Opening day t pays shadow price `lam[t]`; each member receives its highest suffix
    reward among open days in its patchable window. When `fix_day0` is 0 or 1, day 0
    is clamped closed or open (at zero price) to compute exact day-0 marginal surplus.
    """
    open_day = [False] * horizon
    cur_best = [0.0] * len(members)
    total_obj = 0.0

    day_mems: list[list[tuple[int, float]]] = [[] for _ in range(horizon)]
    for m_idx, (allowed, sufs) in enumerate(members):
        for k, dt in enumerate(allowed):
            sv = sufs[k]
            if sv > 0.0:
                day_mems[dt].append((m_idx, sv))

    if fix_day0 == 1:
        open_day[0] = True
        for m_idx, sv in day_mems[0]:
            if sv > cur_best[m_idx]:
                total_obj += sv - cur_best[m_idx]
                cur_best[m_idx] = sv

    start_t = 1 if fix_day0 is not None else 0

    # Monotone submodular greedy add pass
    while True:
        best_t = -1
        best_delta = 1e-9
        for t in range(start_t, horizon):
            if open_day[t] or not day_mems[t]:
                continue
            gain = -lam[t]
            for m_idx, sv in day_mems[t]:
                cb = cur_best[m_idx]
                if sv > cb:
                    gain += sv - cb
            if gain > best_delta:
                best_delta = gain
                best_t = t
        if best_t < 0:
            break
        open_day[best_t] = True
        total_obj += best_delta
        for m_idx, sv in day_mems[best_t]:
            if sv > cur_best[m_idx]:
                cur_best[m_idx] = sv

    # Local drop pass removing any facility made redundant by earlier open days
    changed = True
    while changed:
        changed = False
        for t in range(start_t, horizon):
            if not open_day[t]:
                continue
            drop_loss = 0.0
            for m_idx, sv in day_mems[t]:
                if abs(cur_best[m_idx] - sv) <= 1e-9:
                    alt = 0.0
                    allowed, sufs = members[m_idx]
                    for k, dt in enumerate(allowed):
                        if dt != t and open_day[dt] and sufs[k] > alt:
                            alt = sufs[k]
                    drop_loss += sv - alt
            if lam[t] - drop_loss > 1e-9:
                open_day[t] = False
                total_obj += lam[t] - drop_loss
                for m_idx, _ in day_mems[t]:
                    alt = 0.0
                    allowed, sufs = members[m_idx]
                    for k, dt in enumerate(allowed):
                        if open_day[dt] and sufs[k] > alt:
                            alt = sufs[k]
                    cur_best[m_idx] = alt
                changed = True

    return total_obj, open_day


def solve_joint_shadow_prices(
    plain_schedules: list[MemberSchedule],
    shared_pkg_members: list[list[MemberSchedule]],
    caps: list[int],
) -> list[float]:
    """Compute day shadow prices jointly across single-slot plain and shared-slot packages."""
    horizon = len(caps)
    lam = [0.0] * horizon

    plain_day_jobs: list[list[tuple[int, int]]] = [[] for _ in range(horizon)]
    for j_idx, (allowed, _) in enumerate(plain_schedules):
        for pos, dt in enumerate(allowed):
            plain_day_jobs[dt].append((j_idx, pos))

    shared_day_pkgs: list[list[int]] = [[] for _ in range(horizon)]
    for p_idx, members in enumerate(shared_pkg_members):
        present: set[int] = set()
        for allowed, _ in members:
            present.update(allowed)
        for dt in present:
            shared_day_pkgs[dt].append(p_idx)

    keep = 1.0 - DUAL_DAMPING
    for _ in range(DUAL_ITERATIONS):
        pkg_open = [
            solve_ufl_package(members, lam, horizon, fix_day0=None)[1]
            for members in shared_pkg_members
        ]

        for t in range(horizon - 1, -1, -1):
            cap = caps[t]
            margins: list[float] = []

            for j_idx, pos in plain_day_jobs[t]:
                allowed, sufs = plain_schedules[j_idx]
                best_other = 0.0
                for k2 in range(len(allowed)):
                    if k2 != pos:
                        v2 = sufs[k2] - lam[allowed[k2]]
                        if v2 > best_other:
                            best_other = v2
                margin = sufs[pos] - best_other
                if margin > 0.0:
                    margins.append(margin)

            for p_idx in shared_day_pkgs[t]:
                members = shared_pkg_members[p_idx]
                op = pkg_open[p_idx]
                gain_t = 0.0
                for allowed, sufs in members:
                    val_t = 0.0
                    best_other_open = 0.0
                    for k, dt in enumerate(allowed):
                        if dt == t:
                            val_t = sufs[k]
                        elif op[dt] and sufs[k] > best_other_open:
                            best_other_open = sufs[k]
                    if val_t > best_other_open:
                        gain_t += val_t - best_other_open
                if gain_t > 0.0:
                    margins.append(gain_t)

            if len(margins) <= cap:
                new_lam = 0.0
            elif cap == 0:
                new_lam = max(margins)
            else:
                top = heapq.nlargest(cap + 1, margins)
                new_lam = 0.5 * (top[cap - 1] + top[cap])
            lam[t] = keep * new_lam + DUAL_DAMPING * lam[t]

    return lam
