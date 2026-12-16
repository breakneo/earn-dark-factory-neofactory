"""Exposure reconciliation helpers for scans and newly published advisories."""

from __future__ import annotations

from app.models import Advisory, Exposure, PackageKey, sla_days_for_severity
from app.state import StateSnapshot
from app.versions import ParsedVersion, parse_ecosystem_version


def compute_advisory_initial_exposures(
    state: StateSnapshot, advisory: Advisory, day: int
) -> list[Exposure]:
    """Compute exposures opened immediately when an advisory is published."""
    fix_by = day + sla_days_for_severity(advisory.severity)
    pkg_key: PackageKey = (advisory.ecosystem, advisory.package)
    opened: list[Exposure] = []
    for dep in state.deployments.values():
        ver_str = dep.packages.get(pkg_key)
        if ver_str is None:
            continue
        parsed_v = parse_ecosystem_version(advisory.ecosystem, ver_str)
        if parsed_v is not None and advisory.matches(parsed_v):
            opened.append(
                Exposure(
                    deployment_id=dep.deployment_id,
                    advisory_id=advisory.advisory_id,
                    opened_day=day,
                    fix_by=fix_by,
                )
            )
    return opened


def compute_scan_exposure_diff(
    state: StateSnapshot,
    deployment_id: str,
    scanned: dict[PackageKey, tuple[str, ParsedVersion]],
    day: int,
) -> tuple[list[str], list[Exposure]]:
    """Return (closed_advisory_ids, opened_exposures), preserving open exposure fix_by."""
    matching_advs: set[str] = set()
    for pkg_key, (_, parsed_v) in scanned.items():
        adv_ids = state.advisories_by_package.get(pkg_key)
        if not adv_ids:
            continue
        for aid in adv_ids:
            if state.advisories[aid].matches(parsed_v):
                matching_advs.add(aid)

    prev_open = {aid for (did, aid) in state.exposures if did == deployment_id}
    closed_ids = [aid for aid in prev_open if aid not in matching_advs]
    opened_exposures = [
        Exposure(
            deployment_id=deployment_id,
            advisory_id=aid,
            opened_day=day,
            fix_by=day + sla_days_for_severity(state.advisories[aid].severity),
        )
        for aid in matching_advs
        if aid not in prev_open
    ]
    return closed_ids, opened_exposures
