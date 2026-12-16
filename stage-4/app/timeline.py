"""Bi-temporal `(as_of, known)` replay, acceptance lookup, and live exposure sync (Stage 4)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.deps import compute_via_map
from app.models import (
    Advisory,
    Deployment,
    Exposure,
    PackageKey,
    VersionRange,
    exposure_weight,
    sla_days_for_severity,
)
from app.state import StateSnapshot
from app.validation import INT_QUERY_RE, fail_validation
from app.versions import ParsedVersion, parse_ecosystem_version


@dataclass(frozen=True, slots=True)
class AdvisorySnapshot:
    active: bool
    ranges: list[VersionRange] | None
    severity: int


@dataclass(frozen=True, slots=True)
class OpenExposureView:
    deployment_id: str
    advisory_id: str
    ecosystem: str
    package: str
    version: str
    opened_day: int
    fix_by: int
    exploited: bool
    overdue: bool
    accepted_until: int | None
    severity: int


def parse_as_of_param(
    raw_value: str | None, *, min_day: int, max_day: int
) -> int | None:
    if raw_value is None:
        return None
    if INT_QUERY_RE.fullmatch(raw_value) is None:
        raise fail_validation("as_of must be an integer day")
    day = int(raw_value)
    if day < min_day or day > max_day:
        raise fail_validation(f"as_of must be between {min_day} and {max_day}")
    return day


def parse_known_param(
    raw_known: str | None,
    *,
    as_of: int | None,
    min_known_day: int,
    max_day: int,
) -> int | None:
    """Validate optional `known` query parameter (checked after `as_of`)."""
    if raw_known is None:
        return None
    if as_of is None:
        raise fail_validation("known requires as_of")
    if INT_QUERY_RE.fullmatch(raw_known) is None:
        raise fail_validation("known must be an integer day")
    known = int(raw_known)
    lower = max(as_of, min_known_day)
    if known < lower or known > max_day:
        raise fail_validation(f"known must be between {lower} and {max_day}")
    return known


def advisory_state_at(adv: Advisory, day: int, known: int) -> AdvisorySnapshot | None:
    """Return advisory's (active, ranges, severity) at end of `day` as known on `known`."""
    chosen = None
    for ev in adv.events:
        if ev.known_day <= known and ev.event_day <= day:
            if chosen is None or (ev.event_day, ev.seq) >= (chosen.event_day, chosen.seq):
                chosen = ev
    if chosen is None:
        return None
    if chosen.kind == "withdraw":
        return AdvisorySnapshot(active=False, ranges=None, severity=chosen.severity)
    return AdvisorySnapshot(active=True, ranges=chosen.ranges, severity=chosen.severity)


def deployment_meta_at(
    state: StateSnapshot, deployment_id: str, day: int, known: int
) -> tuple[int, list[int]]:
    entries = state.deployment_meta_history.get(deployment_id)
    if not entries:
        dep = state.deployments[deployment_id]
        return dep.criticality, list(dep.windows)
    chosen = None
    for entry in entries:
        if entry.known_day <= known and entry.effective_day <= day:
            if chosen is None or (entry.effective_day, entry.seq) >= (
                chosen.effective_day,
                chosen.seq,
            ):
                chosen = entry
    if chosen is None:
        chosen = entries[0]
    return chosen.criticality, list(chosen.windows)


def deployment_scan_at(
    state: StateSnapshot, deployment_id: str, day: int, known: int
) -> tuple[dict[PackageKey, str], int | None]:
    """Return (packages, last_scan_day) for deployment at end of `day` as known on `known`."""
    entries = state.deployment_scan_history.get(deployment_id)
    if not entries:
        return {}, None
    chosen = None
    for entry in entries:
        if entry.known_day <= known and entry.scan_day <= day:
            if chosen is None or (entry.scan_day, entry.seq) >= (
                chosen.scan_day,
                chosen.seq,
            ):
                chosen = entry
    if chosen is None:
        return {}, None
    return chosen.packages, chosen.scan_day


def deployment_dict_at(
    state: StateSnapshot, dep: Deployment, day: int, known: int
) -> dict[str, Any]:
    crit, windows = deployment_meta_at(state, dep.deployment_id, day, known)
    packages, last_scan_day = deployment_scan_at(state, dep.deployment_id, day, known)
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


def accepted_until_at(
    state: StateSnapshot, deployment_id: str, advisory_id: str, day: int, known: int
) -> int | None:
    """Return highest `until` among acceptances covering `day` known by `known`, else None."""
    accs = state.acceptances_by_key.get((deployment_id, advisory_id))
    if not accs:
        return None
    best: int | None = None
    for acc in accs:
        if acc.known_day <= known and acc.from_day <= day <= acc.until_day:
            if best is None or acc.until_day > best:
                best = acc.until_day
    return best


def compute_opened_day_at(
    state: StateSnapshot,
    deployment_id: str,
    adv: Advisory,
    *,
    day: int,
    known: int,
) -> int | None:
    """Compute exact `opened_day` of (deployment_id, adv) at `(day, known)`, or None if not open."""
    adv_snap = advisory_state_at(adv, day, known)
    if adv_snap is None or not adv_snap.active or adv_snap.ranges is None:
        return None

    pkg_key: PackageKey = (adv.ecosystem, adv.package)
    scan_pkgs, _ = deployment_scan_at(state, deployment_id, day, known)
    ver_at_day = scan_pkgs.get(pkg_key)
    if ver_at_day is None:
        return None
    parsed_at_day = parse_ecosystem_version(adv.ecosystem, ver_at_day)
    if parsed_at_day is None or not any(r.contains(parsed_at_day) for r in adv_snap.ranges):
        return None

    # Pre-import day (< import_floor_day) from a Stage 3 upgrade export: use preserved intervals
    if state.has_import_floor and day < state.import_floor_day:
        for iv in state.imported_exposure_history:
            if (
                iv.deployment_id == deployment_id
                and iv.advisory_id == adv.advisory_id
                and iv.open_at_end_of(day)
            ):
                return iv.opened_day
        return None

    # Initialize boundary state before post-import events (seq > 0)
    cur_open = False
    opened_day: int | None = None
    cur_pkg_ver: ParsedVersion | None = None
    adv_active = False
    adv_ranges: list[VersionRange] | None = None

    if state.has_import_floor:
        imp_pkgs = state.imported_dep_packages.get(deployment_id)
        if imp_pkgs is not None:
            v0 = imp_pkgs.get(pkg_key)
            if v0 is not None:
                cur_pkg_ver = parse_ecosystem_version(adv.ecosystem, v0)
        if adv.events and adv.events[0].seq == 0:
            adv_active = True
            adv_ranges = adv.events[0].ranges
        seeded = state.imported_open_at_floor.get((deployment_id, adv.advisory_id))
        if seeded is not None:
            cur_open = True
            opened_day = seeded

    # Merge deployment scans and advisory events (seq > 0, known_day <= known, event_day <= day)
    moments: list[tuple[int, int, str, Any]] = []
    for s in state.deployment_scan_history.get(deployment_id, ()):
        if s.seq > 0 and s.known_day <= known and s.scan_day <= day:
            moments.append((s.scan_day, s.seq, "scan", s.packages.get(pkg_key)))
    for ev in adv.events:
        if ev.seq > 0 and ev.known_day <= known and ev.event_day <= day:
            moments.append((ev.event_day, ev.seq, ev.kind, ev.ranges))
    moments.sort(key=lambda m: (m[0], m[1]))

    for ev_day, _, kind, payload in moments:
        if kind == "scan":
            cur_pkg_ver = (
                parse_ecosystem_version(adv.ecosystem, payload)
                if payload is not None
                else None
            )
        elif kind in ("publish", "amend"):
            adv_active = True
            adv_ranges = payload
        elif kind == "withdraw":
            adv_active = False
            adv_ranges = None

        now_holds = (
            adv_active
            and adv_ranges is not None
            and cur_pkg_ver is not None
            and any(r.contains(cur_pkg_ver) for r in adv_ranges)
        )
        if now_holds and not cur_open:
            cur_open = True
            opened_day = ev_day
        elif not now_holds and cur_open:
            cur_open = False
            opened_day = None

    return opened_day if cur_open else None


def recompute_live_exposures_for_deployment(
    state: StateSnapshot, deployment_id: str
) -> dict[tuple[str, str], Exposure]:
    """Compute exact live open exposures for one deployment after a scan (including late scans)."""
    day = state.highest_accepted_day
    dep = state.deployments[deployment_id]

    candidate_adv_ids: set[str] = {
        aid for (did, aid) in state.exposures if did == deployment_id
    }
    for pkg_key in dep.packages:
        for aid in state.advisories_by_package.get(pkg_key, ()):
            candidate_adv_ids.add(aid)

    live_for_dep: dict[tuple[str, str], Exposure] = {}
    for aid in candidate_adv_ids:
        adv = state.advisories[aid]
        oday = compute_opened_day_at(state, deployment_id, adv, day=day, known=day)
        if oday is not None:
            live_for_dep[(deployment_id, aid)] = Exposure(
                deployment_id=deployment_id, advisory_id=aid, opened_day=oday
            )
    return live_for_dep


def recompute_live_exposures_for_advisory(
    state: StateSnapshot, advisory_id: str
) -> dict[tuple[str, str], Exposure]:
    """Compute exact live open exposures for one advisory after publication/amendment/withdrawal."""
    day = state.highest_accepted_day
    adv = state.advisories[advisory_id]
    if adv.withdrawn_day is not None:
        return {}

    pkg_key: PackageKey = (adv.ecosystem, adv.package)
    candidate_deps: set[str] = {
        did for (did, aid) in state.exposures if aid == advisory_id
    }
    for did, dep in state.deployments.items():
        if pkg_key in dep.packages:
            candidate_deps.add(did)

    live_for_adv: dict[tuple[str, str], Exposure] = {}
    for did in candidate_deps:
        oday = compute_opened_day_at(state, did, adv, day=day, known=day)
        if oday is not None:
            live_for_adv[(did, advisory_id)] = Exposure(
                deployment_id=did, advisory_id=advisory_id, opened_day=oday
            )
    return live_for_adv


def list_open_exposures_at(
    state: StateSnapshot,
    *,
    day: int,
    known: int,
    deployment_ids: list[str] | None = None,
    ecosystem: str | None = None,
) -> list[OpenExposureView]:
    """Evaluate all open exposures at `(day, known)` with exact `fix_by`, `exploited`, `accepted_until`."""
    target_deps = (
        deployment_ids if deployment_ids is not None else sorted(state.deployments)
    )
    adv_snap_cache: dict[str, AdvisorySnapshot | None] = {}
    results: list[OpenExposureView] = []

    for did in target_deps:
        scan_pkgs, _ = deployment_scan_at(state, did, day, known)
        if not scan_pkgs:
            continue
        for (eco, pkg), ver_str in scan_pkgs.items():
            if ecosystem is not None and eco != ecosystem:
                continue
            adv_ids = state.advisories_by_package.get((eco, pkg))
            if not adv_ids:
                continue
            parsed_v = parse_ecosystem_version(eco, ver_str)
            if parsed_v is None:
                continue
            for aid in adv_ids:
                if aid not in adv_snap_cache:
                    adv_snap_cache[aid] = advisory_state_at(
                        state.advisories[aid], day, known
                    )
                snap = adv_snap_cache[aid]
                if snap is None or not snap.active or snap.ranges is None:
                    continue
                if not any(r.contains(parsed_v) for r in snap.ranges):
                    continue
                adv = state.advisories[aid]
                oday = compute_opened_day_at(state, did, adv, day=day, known=known)
                if oday is None:
                    continue
                fix_by = oday + sla_days_for_severity(snap.severity)
                acc_until = accepted_until_at(state, did, aid, day, known)
                is_accepted = acc_until is not None
                exploited = (
                    adv.exploited_day is not None
                    and adv.exploited_known_day is not None
                    and adv.exploited_known_day <= known
                    and adv.exploited_day <= day
                )
                overdue = False if is_accepted else (day > fix_by)
                results.append(
                    OpenExposureView(
                        deployment_id=did,
                        advisory_id=aid,
                        ecosystem=eco,
                        package=pkg,
                        version=ver_str,
                        opened_day=oday,
                        fix_by=fix_by,
                        exploited=exploited,
                        overdue=overdue,
                        accepted_until=acc_until,
                        severity=snap.severity,
                    )
                )
    return results


def summary_at(state: StateSnapshot, day: int, known: int) -> dict[str, Any]:
    """Compute GET /summary metrics at `(day, known)`."""
    views = list_open_exposures_at(state, day=day, known=known)
    crit_cache: dict[str, int] = {}
    overdue_count = 0
    exploited_count = 0
    total_risk = 0
    for v in views:
        crit = crit_cache.get(v.deployment_id)
        if crit is None:
            crit, _ = deployment_meta_at(state, v.deployment_id, day, known)
            crit_cache[v.deployment_id] = crit
        if v.overdue:
            overdue_count += 1
        if v.exploited:
            exploited_count += 1
        total_risk += exposure_weight(
            criticality=crit,
            severity=v.severity,
            exploited=v.exploited,
            overdue=v.overdue,
            accepted=(v.accepted_until is not None),
        )
    return {
        "day": day,
        "open_exposures": len(views),
        "overdue": overdue_count,
        "exploited_open": exploited_count,
        "risk": total_risk,
    }


def build_via_cache(
    state: StateSnapshot,
    pairs: list[tuple[str, str]],
    *,
    day: int | None,
    known: int,
) -> dict[tuple[str, str, str], list[str]]:
    """Compute cached `via` lists for needed `(deployment_id, ecosystem)` pairs."""
    via_cache: dict[tuple[str, str, str], list[str]] = {}
    seen: set[tuple[str, str]] = set()
    scan_cache: dict[str, dict[PackageKey, str]] = {}

    for did, eco in pairs:
        if (did, eco) in seen:
            continue
        seen.add((did, eco))
        if day is None:
            pkgs = state.deployments[did].packages
        else:
            if did not in scan_cache:
                pkgs, _ = deployment_scan_at(state, did, day, known)
                scan_cache[did] = pkgs
            pkgs = scan_cache[did]
        vmap = compute_via_map(pkgs, state.releases, eco)
        for pkg, via_list in vmap.items():
            via_cache[(did, eco, pkg)] = via_list
    return via_cache
