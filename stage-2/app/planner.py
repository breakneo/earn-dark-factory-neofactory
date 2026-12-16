"""Isolated Stage 2 patch planning module (ecosystems, shared slots, yanks, freezes).

Exposes a clean read-only boundary (`compute_plan`) implementing the Stage 2 starting
policy so Agy Optimizer can swap in a higher-performing shared-slot policy cleanly.
"""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from typing import Mapping

from app.models import (
    Advisory,
    Deployment,
    Exposure,
    Freeze,
    PackageKey,
    Plan,
    Release,
    exposure_weight,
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


def compute_plan(
    state: PlanStateView,
    day: int,
    slots: int,
) -> list[dict[str, str]]:
    """Compute Stage 2 patch upgrades following the starting policy."""
    if slots <= 0:
        return []

    # Candidate: (-weight, deployment_id, advisory_id, ecosystem, package, closing_releases)
    candidates: list[tuple[int, str, str, str, str, list[Release]]] = []

    for exp in state.exposures.values():
        dep = state.deployments[exp.deployment_id]
        if not dep.in_window(day) or is_deployment_frozen(state, exp.deployment_id, day):
            continue
        adv = state.advisories[exp.advisory_id]
        pkg_key = (adv.ecosystem, adv.package)
        cur_ver_str = dep.packages.get(pkg_key)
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

        weight = exposure_weight(
            criticality=dep.criticality,
            severity=adv.severity,
            exploited_day=adv.exploited_day,
            fix_by=exp.fix_by,
            day=day,
        )
        candidates.append(
            (-weight, exp.deployment_id, exp.advisory_id, adv.ecosystem, adv.package, closing)
        )

    candidates.sort(key=lambda item: (item[0], item[1], item[2]))

    upgrades: list[dict[str, str]] = []
    chosen_dep_pkg: set[tuple[str, str, str]] = set()
    shared_buckets: set[tuple[str, str, ParsedVersion]] = set()
    slots_used = 0

    for _, dep_id, _, eco, pkg, closing in candidates:
        dep_pkg_key = (dep_id, eco, pkg)
        if dep_pkg_key in chosen_dep_pkg:
            continue

        chosen_rel: Release | None = None
        for rel in closing:
            if eco == "plain":
                if slots_used + 1 <= slots:
                    chosen_rel = rel
                    break
            else:
                bucket = (eco, pkg, rel.parsed)
                extra = 0 if bucket in shared_buckets else 1
                if slots_used + extra <= slots:
                    chosen_rel = rel
                    break

        if chosen_rel is None:
            continue

        chosen_dep_pkg.add(dep_pkg_key)
        if eco == "plain":
            slots_used += 1
        else:
            bucket = (eco, pkg, chosen_rel.parsed)
            if bucket not in shared_buckets:
                shared_buckets.add(bucket)
                slots_used += 1

        upgrades.append(
            {
                "deployment_id": dep_id,
                "ecosystem": eco,
                "package": pkg,
                "version": chosen_rel.version,
            }
        )

    return upgrades
