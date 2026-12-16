"""Online Bayesian team availability HMM and pending-late-scan inference (Stage 4)."""

from __future__ import annotations

import math
from functools import lru_cache
from typing import Mapping

from app.models import Deployment, DeploymentScanEntry, PackageKey, Plan
from app.planner_dual import PLAN_HORIZON_DAYS
from app.versions import ParsedVersion, parse_ecosystem_version

# General-purpose Bayesian reliability parameters (no seed-specific tuning).
HMM_LOOKBACK_DAYS = 20          # Recent plan/scan window for online HMM filtering
HMM_P_ENTER_OUTAGE = 0.010      # Daily probability a healthy team enters an outage
HMM_P_RECOVER = 0.250           # Daily probability an outaged team recovers (~4d mean)
HMM_PRIOR_HEALTHY = 0.980       # Initial prior probability a team is healthy
INDEP_FAIL_RATE = 0.100         # Baseline per-upgrade independent failure probability
LATE_SCAN_RATE = 0.080          # Prior probability a deployment change scan is delayed
LATE_SCAN_WINDOW_DAYS = 14      # Stage 4 spec maximum scan lag (days)


@lru_cache(maxsize=16384)
def parse_version_cached(ecosystem: str, version: str) -> ParsedVersion | None:
    """LRU-cached ecosystem version parsing for hot-path planner loops."""
    return parse_ecosystem_version(ecosystem, version)


def infer_reliability(
    *,
    deployments: Mapping[str, Deployment],
    deployment_scan_history: Mapping[str, list[DeploymentScanEntry]],
    plans: Mapping[int, Plan],
    day: int,
) -> tuple[dict[str, tuple[float, ...]], dict[tuple[str, PackageKey], float]]:
    """Estimate per-team availability trajectories and per-(dep, pkg) still-open posteriors.

    Returns:
      - `team_curves[team_id]`: tuple of length `PLAN_HORIZON_DAYS` giving projected
        `P(team healthy on day + dt)` for `dt = 0..PLAN_HORIZON_DAYS - 1`.
      - `pair_p_open[(dep_id, pkg_key)]`: Bayesian posterior `P(still truly vulnerable)`
        for packages recently planned without a subsequent confirming scan (defaults to `1.0`).
    """
    team_ids = sorted({dep.team_id for dep in deployments.values()})
    ones = (1.0,) * PLAN_HORIZON_DAYS
    if not plans or day <= 0:
        return {tid: ones for tid in team_ids}, {}

    lookback_start = max(0, day - HMM_LOOKBACK_DAYS)

    # Index latest scan snapshot (by seq) per (dep_id, scan_day) in the recent window.
    scan_by_dep_day: dict[tuple[str, int], tuple[int, dict[PackageKey, str]]] = {}
    for dep_id, entries in deployment_scan_history.items():
        for entry in entries:
            if entry.scan_day > lookback_start:
                key = (dep_id, entry.scan_day)
                prev = scan_by_dep_day.get(key)
                if prev is None or entry.seq > prev[0]:
                    scan_by_dep_day[key] = (entry.seq, entry.packages)

    # Pre-parse current reported deployment versions once.
    cur_pv: dict[tuple[str, PackageKey], ParsedVersion] = {}
    for dep_id, dep in deployments.items():
        for pk, ver_str in dep.packages.items():
            pv = parse_version_cached(pk[0], ver_str)
            if pv is not None:
                cur_pv[(dep_id, pk)] = pv

    # Collect per-(plan_day, team_id) deployment outcomes using exact scan_day == t + 1.
    team_day_obs: dict[tuple[int, str], dict[str, tuple[int, int, bool]]] = {}
    unscanned_by_dep_day: dict[tuple[str, int], list[PackageKey]] = {}

    for t in range(lookback_start, day):
        plan = plans.get(t)
        if plan is None or not plan.upgrades:
            continue
        lag = day - t
        by_dep_u: dict[str, list[tuple[PackageKey, ParsedVersion]]] = {}
        for u in plan.upgrades:
            dep_id = u["deployment_id"]
            if dep_id not in deployments:
                continue
            pk: PackageKey = (u["ecosystem"], u["package"])
            tpv = parse_version_cached(pk[0], u["version"])
            if tpv is not None:
                by_dep_u.setdefault(dep_id, []).append((pk, tpv))

        for dep_id, items in by_dep_u.items():
            dep = deployments[dep_id]
            scan_pair = scan_by_dep_day.get((dep_id, t + 1))
            scan_t1 = scan_pair[1] if scan_pair is not None else None
            had_scan_t1 = scan_t1 is not None
            n_conf = 0
            unconf_pks: list[PackageKey] = []

            for pk, tpv in items:
                if scan_t1 is not None:
                    v_t1 = scan_t1.get(pk)
                    pv_t1 = parse_version_cached(pk[0], v_t1) if v_t1 is not None else None
                    ok = pv_t1 is not None and pv_t1 >= tpv
                else:
                    ok = False

                if ok:
                    n_conf += 1
                else:
                    cpv = cur_pv.get((dep_id, pk))
                    if cpv is not None and cpv < tpv and lag <= LATE_SCAN_WINDOW_DAYS:
                        if dep.last_scan_day is None or dep.last_scan_day <= t:
                            unconf_pks.append(pk)

            team_day_obs.setdefault((t, dep.team_id), {})[dep_id] = (
                len(items),
                n_conf,
                had_scan_t1,
            )
            if unconf_pks:
                unscanned_by_dep_day[(dep_id, t)] = unconf_pks

    # 1. Two-state forward HMM per team: Healthy (H) vs Outage (O)
    team_curves: dict[str, tuple[float, ...]] = {}
    team_p_healthy_hist: dict[tuple[int, str], float] = {}

    for tid in team_ids:
        p_h = HMM_PRIOR_HEALTHY
        for t in range(lookback_start, day):
            if t > lookback_start:
                p_h = p_h * (1.0 - HMM_P_ENTER_OUTAGE) + (1.0 - p_h) * HMM_P_RECOVER
            obs_map = team_day_obs.get((t, tid))
            if obs_map:
                lag = day - t
                p_late_pend = LATE_SCAN_RATE * max(
                    0.0, (LATE_SCAN_WINDOW_DAYS + 1 - lag) / float(LATE_SCAN_WINDOW_DAYS)
                )
                ll_h = 0.0
                ll_o = 0.0
                for k_tot, n_conf, had_scan_t1 in obs_map.values():
                    if n_conf > 0:
                        ll_h += math.log(max(1e-6, 1.0 - (INDEP_FAIL_RATE**k_tot)))
                        ll_o += math.log(0.01)
                    elif had_scan_t1:
                        ll_h += math.log(max(1e-6, INDEP_FAIL_RATE**k_tot))
                        ll_o += math.log(0.99)
                    else:
                        p_all_f = INDEP_FAIL_RATE**k_tot
                        p_u_h = p_all_f + (1.0 - p_all_f) * p_late_pend
                        ll_h += math.log(max(1e-6, p_u_h))
                        ll_o += math.log(0.99)
                log_h = math.log(max(1e-9, p_h)) + ll_h
                log_o = math.log(max(1e-9, 1.0 - p_h)) + ll_o
                m = max(log_h, log_o)
                eh = math.exp(log_h - m)
                eo = math.exp(log_o - m)
                p_h = eh / (eh + eo)
            team_p_healthy_hist[(t, tid)] = p_h

        # Project P(Healthy) across dt = 0..PLAN_HORIZON_DAYS - 1
        ph = p_h * (1.0 - HMM_P_ENTER_OUTAGE) + (1.0 - p_h) * HMM_P_RECOVER
        curve = [ph]
        for _ in range(1, PLAN_HORIZON_DAYS):
            ph = ph * (1.0 - HMM_P_ENTER_OUTAGE) + (1.0 - ph) * HMM_P_RECOVER
            curve.append(ph)
        team_curves[tid] = tuple(curve)

    # 2. Deployment-correlated sequential Bayes pending-late-scan posterior P(still_open)
    attempts_by_pair: dict[tuple[str, PackageKey], list[tuple[int, int]]] = {}
    for (dep_id, t), pks in unscanned_by_dep_day.items():
        k_dep = len(pks)
        for pk in pks:
            attempts_by_pair.setdefault((dep_id, pk), []).append((t, k_dep))

    pair_p_open: dict[tuple[str, PackageKey], float] = {}
    for (dep_id, pk), att_list in attempts_by_pair.items():
        att_list.sort()
        tid = deployments[dep_id].team_id
        s_open = 1.0
        for t, k_dep in att_list:
            lag = day - t
            p_late_pend = LATE_SCAN_RATE * max(
                0.0, (LATE_SCAN_WINDOW_DAYS + 1 - lag) / float(LATE_SCAN_WINDOW_DAYS)
            )
            p_h_t = team_p_healthy_hist.get((t, tid), 1.0)
            q_t = p_h_t * (1.0 - INDEP_FAIL_RATE)
            p_other_none = (1.0 - q_t) ** max(0, k_dep - 1)
            like_if_fail = p_other_none + (1.0 - p_other_none) * p_late_pend
            open_mass = s_open * (1.0 - q_t) * like_if_fail
            closed_mass = (1.0 - s_open) + s_open * q_t * p_late_pend
            denom = open_mass + closed_mass
            s_open = (open_mass / denom) if denom > 1e-12 else 1.0
        pair_p_open[(dep_id, pk)] = s_open

    return team_curves, pair_p_open
