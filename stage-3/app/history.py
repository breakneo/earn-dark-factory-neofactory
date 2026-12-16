"""Temporal history lookup and `as_of` validation for Stage 3 end-of-day queries."""

from __future__ import annotations

from typing import Any

from app.deps import compute_via_map
from app.models import Deployment, ExposureInterval, PackageKey, exposure_weight
from app.state import StateSnapshot
from app.validation import INT_QUERY_RE, fail_validation


def parse_as_of_param(
    raw_value: str | None, *, min_day: int, max_day: int
) -> int | None:
    """Validate optional `as_of` query parameter against [min_day, max_day]."""
    if raw_value is None:
        return None
    if INT_QUERY_RE.fullmatch(raw_value) is None:
        raise fail_validation("as_of must be an integer day")
    day = int(raw_value)
    if day < min_day or day > max_day:
        raise fail_validation(
            f"as_of must be between {min_day} and {max_day}"
        )
    return day


def deployment_meta_at(
    state: StateSnapshot, deployment_id: str, day: int
) -> tuple[int, list[int]]:
    """Return (criticality, windows) for deployment_id at end of `day`."""
    entries = state.deployment_meta_history.get(deployment_id)
    if not entries:
        dep = state.deployments[deployment_id]
        return dep.criticality, list(dep.windows)
    # Entries are appended in non-decreasing effective_day order; take last <= day
    chosen = entries[0]
    for entry in entries:
        if entry.effective_day <= day:
            chosen = entry
        else:
            break
    return chosen.criticality, list(chosen.windows)


def deployment_scan_at(
    state: StateSnapshot, deployment_id: str, day: int
) -> tuple[dict[PackageKey, str], int | None]:
    """Return (packages, last_scan_day) for deployment_id at end of `day`."""
    entries = state.deployment_scan_history.get(deployment_id)
    if not entries:
        return {}, None
    chosen = None
    for entry in entries:
        if entry.scan_day <= day:
            chosen = entry
        else:
            break
    if chosen is None:
        return {}, None
    return chosen.packages, chosen.scan_day


def deployment_dict_at(
    state: StateSnapshot, dep: Deployment, day: int
) -> dict[str, Any]:
    """Build GET /deployments/{id} payload as of end of `day`."""
    crit, windows = deployment_meta_at(state, dep.deployment_id, day)
    packages, last_scan_day = deployment_scan_at(state, dep.deployment_id, day)
    return {
        "deployment_id": dep.deployment_id,
        "team_id": dep.team_id,
        "criticality": crit,
        "windows": windows,
        "packages": [
            {"ecosystem": eco, "package": pkg, "version": packages[(eco, pkg)]}
            for (eco, pkg) in sorted(packages)
        ],
        "last_scan_day": last_scan_day,
    }


def open_exposure_intervals_at(
    state: StateSnapshot, day: int
) -> dict[tuple[str, str], ExposureInterval]:
    """Return all exposure intervals open at end of `day`, keyed by (dep_id, adv_id)."""
    open_map: dict[tuple[str, str], ExposureInterval] = {}
    for iv in state.exposure_history:
        if iv.open_at_end_of(day):
            open_map[(iv.deployment_id, iv.advisory_id)] = iv
    return open_map


def summary_at(state: StateSnapshot, day: int) -> dict[str, Any]:
    """Compute GET /summary metrics as of end of `day`."""
    open_map = open_exposure_intervals_at(state, day)
    overdue_count = 0
    exploited_count = 0
    total_risk = 0
    crit_cache: dict[str, int] = {}

    for iv in open_map.values():
        crit = crit_cache.get(iv.deployment_id)
        if crit is None:
            crit, _ = deployment_meta_at(state, iv.deployment_id, day)
            crit_cache[iv.deployment_id] = crit
        adv = state.advisories[iv.advisory_id]
        if day > iv.fix_by:
            overdue_count += 1
        if adv.exploited_day is not None and adv.exploited_day <= day:
            exploited_count += 1
        total_risk += exposure_weight(
            criticality=crit,
            severity=adv.severity,
            exploited_day=adv.exploited_day,
            fix_by=iv.fix_by,
            day=day,
        )

    return {
        "day": day,
        "open_exposures": len(open_map),
        "overdue": overdue_count,
        "exploited_open": exploited_count,
        "risk": total_risk,
    }


def build_via_cache_for_day(
    state: StateSnapshot,
    pairs: list[tuple[str, str]],
    day: int | None,
) -> dict[tuple[str, str, str], list[str]]:
    """Compute cached `via` lists for needed (deployment_id, ecosystem) pairs."""
    via_cache: dict[tuple[str, str, str], list[str]] = {}
    computed_dep_eco: set[tuple[str, str]] = set()
    scan_cache: dict[str, dict[PackageKey, str]] = {}

    for did, eco in pairs:
        if (did, eco) in computed_dep_eco:
            continue
        computed_dep_eco.add((did, eco))
        if day is None:
            pkgs = state.deployments[did].packages
        else:
            if did not in scan_cache:
                pkgs, _ = deployment_scan_at(state, did, day)
                scan_cache[did] = pkgs
            pkgs = scan_cache[did]
        vmap = compute_via_map(pkgs, state.releases, eco)
        for pkg, via_list in vmap.items():
            via_cache[(did, eco, pkg)] = via_list
    return via_cache
