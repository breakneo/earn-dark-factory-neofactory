"""Isolated Stage 4 patch planning module (dependencies, shared slots, yanks, freezes, acceptances).

Exposes `compute_plan(state: PlanStateView, day: int, slots: int)` implementing the
Stage 4 starting policy (Stage 3 starting policy excluding exposures accepted on `day`)
with a rich read-only `PlanStateView` so Agy Optimizer can incorporate acceptance expirations
and empirical per-deployment/team upgrade reliability cleanly.
"""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from typing import Mapping

from app.deps import check_deployment_upgrades_rule3, find_min_coordinated_upgrades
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
    exposure_weight,
    sla_days_for_severity,
)
from app.versions import ParsedVersion, parse_ecosystem_version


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
    freezes = state.freezes_by_deployment.get(deployment_id)
    return bool(freezes and any(f.covers(day) for f in freezes))


def is_exposure_accepted(
    state: PlanStateView, deployment_id: str, advisory_id: str, day: int
) -> bool:
    accs = state.acceptances_by_key.get((deployment_id, advisory_id))
    return bool(accs and any(a.from_day <= day <= a.until_day for a in accs))


def newer_installable_releases(
    state: PlanStateView,
    ecosystem: str,
    package: str,
    current_parsed: ParsedVersion,
) -> list[Release]:
    entries = state.releases_by_package.get((ecosystem, package))
    if not entries:
        return []
    idx = bisect_right(entries, current_parsed, key=lambda r: r.parsed)
    return [r for r in entries[idx:] if not r.is_yanked]


def compute_plan(
    state: PlanStateView,
    day: int,
    slots: int,
) -> list[dict[str, str]]:
    """Compute Stage 4 patch upgrades following the starting policy."""
    if slots <= 0:
        return []

    candidates: list[tuple[int, str, str, str, str, list[Release]]] = []
    for exp in state.exposures.values():
        if is_exposure_accepted(state, exp.deployment_id, exp.advisory_id, day):
            continue
        dep = state.deployments[exp.deployment_id]
        if not dep.in_window(day) or is_deployment_frozen(state, exp.deployment_id, day):
            continue
        adv = state.advisories[exp.advisory_id]
        if adv.withdrawn_day is not None:
            continue
        cur_ver_str = dep.packages.get((adv.ecosystem, adv.package))
        if cur_ver_str is None:
            continue
        cur_parsed = parse_ecosystem_version(adv.ecosystem, cur_ver_str)
        if cur_parsed is None:
            continue
        closing = [
            rel
            for rel in newer_installable_releases(
                state, adv.ecosystem, adv.package, cur_parsed
            )
            if not adv.matches(rel.parsed)
        ]
        if not closing:
            continue
        fix_by = exp.opened_day + sla_days_for_severity(adv.severity)
        weight = exposure_weight(
            criticality=dep.criticality,
            severity=adv.severity,
            exploited=(adv.exploited_day is not None and adv.exploited_day <= day),
            overdue=(day > fix_by),
            accepted=False,
        )
        candidates.append(
            (-weight, exp.deployment_id, exp.advisory_id, adv.ecosystem, adv.package, closing)
        )

    candidates.sort(key=lambda item: (item[0], item[1], item[2]))

    upgrades: list[dict[str, str]] = []
    dep_eco_upgrades: dict[tuple[str, str], dict[str, Release]] = {}
    shared_buckets: set[tuple[str, str, ParsedVersion]] = set()
    slots_used = 0

    def commit_set(dep_id: str, eco: str, added: Mapping[str, Release]) -> None:
        nonlocal slots_used
        existing = dep_eco_upgrades.setdefault((dep_id, eco), {})
        for pkg in sorted(added):
            rel = added[pkg]
            existing[pkg] = rel
            if eco == "plain":
                slots_used += 1
            else:
                bucket = (eco, pkg, rel.parsed)
                if bucket not in shared_buckets:
                    shared_buckets.add(bucket)
                    slots_used += 1
            upgrades.append(
                {
                    "deployment_id": dep_id,
                    "ecosystem": eco,
                    "package": pkg,
                    "version": rel.version,
                }
            )

    while True:
        added_any = False
        for _, dep_id, _, eco, pkg, closing in candidates:
            existing = dep_eco_upgrades.get((dep_id, eco), {})
            if pkg in existing:
                continue
            dep = state.deployments[dep_id]
            for rel in closing:
                if eco == "plain":
                    if slots_used + 1 > slots:
                        continue
                else:
                    extra = 0 if (eco, pkg, rel.parsed) in shared_buckets else 1
                    if slots_used + extra > slots:
                        continue
                trial = dict(existing)
                trial[pkg] = rel
                if check_deployment_upgrades_rule3(
                    eco, dep.packages, state.releases, trial
                ):
                    commit_set(dep_id, eco, {pkg: rel})
                    added_any = True
                    break

        if added_any:
            continue

        added_coord = False
        for _, dep_id, adv_id, eco, pkg, _ in candidates:
            existing = dep_eco_upgrades.get((dep_id, eco), {})
            if pkg in existing:
                continue
            dep = state.deployments[dep_id]
            adv = state.advisories[adv_id]
            sol = find_min_coordinated_upgrades(
                ecosystem=eco,
                dep_packages=dep.packages,
                releases=state.releases,
                releases_by_package=state.releases_by_package,
                existing_dep_upgrades=existing,
                target_pkg=pkg,
                advisory=adv,
                shared_buckets=shared_buckets,
                remaining_slots=slots - slots_used,
                min_size=2,
            )
            if sol is not None:
                commit_set(dep_id, eco, sol)
                added_coord = True
                break

        if not added_coord:
            break

    return upgrades
