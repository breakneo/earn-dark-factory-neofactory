"""Isolated patch planning module (§1 rules 3-4, §10, §14).

This module exposes a clean, read-only boundary (`compute_plan`) so planning
policies can be iterated or replaced independently of HTTP/storage/state logic.
"""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from typing import Mapping

from app.models import (
    Advisory,
    Deployment,
    Exposure,
    Plan,
    VersionTuple,
    exposure_weight,
    parse_version,
)


@dataclass(frozen=True, slots=True)
class PlanStateView:
    """Read-only snapshot passed to the planner for a single planning day."""

    deployments: Mapping[str, Deployment]
    advisories: Mapping[str, Advisory]
    releases_by_package: Mapping[str, list[tuple[VersionTuple, str]]]
    exposures: Mapping[tuple[str, str], Exposure]
    plans: Mapping[int, Plan]


def newer_releases(
    state: PlanStateView,
    package: str,
    current_version: VersionTuple,
) -> list[tuple[VersionTuple, str]]:
    """Return released versions strictly newer than current_version, oldest first."""
    entries = state.releases_by_package.get(package)
    if not entries:
        return []
    idx = bisect_right(entries, current_version, key=lambda item: item[0])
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


def compute_plan(
    state: PlanStateView,
    day: int,
    slots: int,
) -> list[dict[str, str]]:
    """Compute patch upgrades for `day` with at most `slots` upgrades (§14 starting policy)."""
    if slots <= 0:
        return []

    # Candidate entries: (-weight, deployment_id, advisory_id, package, target_version)
    candidates: list[tuple[int, str, str, str, str]] = []

    for exp in state.exposures.values():
        dep = state.deployments[exp.deployment_id]
        if not dep.in_window(day):
            continue
        adv = state.advisories[exp.advisory_id]
        cur_ver_str = dep.packages.get(adv.package)
        if cur_ver_str is None:
            continue
        cur_ver = parse_version(cur_ver_str)
        if cur_ver is None:
            continue

        target_ver = oldest_closing_version(state, adv.package, cur_ver, adv)
        if target_ver is None:
            continue

        weight = exposure_weight(
            criticality=dep.criticality,
            severity=adv.severity,
            exploited_day=adv.exploited_day,
            fix_by=exp.fix_by,
            day=day,
        )
        candidates.append(
            (-weight, exp.deployment_id, exp.advisory_id, adv.package, target_ver)
        )

    candidates.sort(key=lambda item: (item[0], item[1], item[2]))

    upgrades: list[dict[str, str]] = []
    chosen_dep_pkg: set[tuple[str, str]] = set()

    for _, dep_id, _, pkg, target_ver in candidates:
        if len(upgrades) >= slots:
            break
        key = (dep_id, pkg)
        if key in chosen_dep_pkg:
            continue
        chosen_dep_pkg.add(key)
        upgrades.append(
            {
                "deployment_id": dep_id,
                "package": pkg,
                "version": target_ver,
            }
        )

    return upgrades
