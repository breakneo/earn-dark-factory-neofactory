"""Read-only query projections supporting `via` and `as_of` time-travel (Stage 3)."""

from __future__ import annotations

from typing import Any

from app.errors import ApiError
from app.history import (
    build_via_cache_for_day,
    deployment_dict_at,
    deployment_scan_at,
    open_exposure_intervals_at,
    parse_as_of_param,
    summary_at,
)
from app.models import Caller, exposure_weight
from app.state import StateSnapshot
from app.validation import validate_as_of_only_query, validate_exposures_query


def query_advisory(state: StateSnapshot, advisory_id: str) -> dict[str, Any]:
    advisory = state.advisories.get(advisory_id)
    if advisory is None:
        raise ApiError(404, "not_found", f"Advisory {advisory_id} not found")
    return {"advisory": advisory.to_dict()}


def query_deployment(
    state: StateSnapshot,
    caller: Caller,
    deployment_id: str,
    query_items: list[tuple[str, str]],
) -> dict[str, Any]:
    dep = state.deployments.get(deployment_id)
    if dep is None or (caller.role == "team" and dep.team_id != caller.team_id):
        raise ApiError(404, "not_found", f"Deployment {deployment_id} not found")

    raw_as_of = validate_as_of_only_query(query_items)
    as_of = parse_as_of_param(
        raw_as_of, min_day=state.min_as_of_day, max_day=state.highest_accepted_day
    )
    if as_of is None:
        return {"deployment": dep.to_dict()}
    return {"deployment": deployment_dict_at(state, dep, as_of)}


def query_exposures(
    state: StateSnapshot, caller: Caller, query_items: list[tuple[str, str]]
) -> dict[str, Any]:
    deployment_id, ecosystem, limit, after, raw_as_of = validate_exposures_query(
        query_items
    )
    as_of = parse_as_of_param(
        raw_as_of, min_day=state.min_as_of_day, max_day=state.highest_accepted_day
    )

    if deployment_id is not None:
        dep = state.deployments.get(deployment_id)
        if dep is None or (caller.role == "team" and dep.team_id != caller.team_id):
            raise ApiError(404, "not_found", f"Deployment {deployment_id} not found")

    if as_of is None:
        source_map: dict[tuple[str, str], Any] = state.exposures
        eval_day = state.highest_accepted_day
    else:
        source_map = open_exposure_intervals_at(state, as_of)
        eval_day = as_of

    matching_keys = [
        key
        for key in source_map
        if (deployment_id is None or key[0] == deployment_id)
        and (ecosystem is None or state.advisories[key[1]].ecosystem == ecosystem)
        and (
            caller.role != "team"
            or state.deployments[key[0]].team_id == caller.team_id
        )
        and (after is None or key > after)
    ]
    matching_keys.sort()
    has_more = len(matching_keys) > limit
    page_keys = matching_keys[:limit]

    needed_pairs = [(did, state.advisories[aid].ecosystem) for (did, aid) in page_keys]
    via_cache = build_via_cache_for_day(state, needed_pairs, day=as_of)

    scan_cache: dict[str, dict[tuple[str, str], str]] = {}
    items: list[dict[str, Any]] = []
    for key in page_keys:
        rec = source_map[key]
        did, aid = key
        adv = state.advisories[aid]
        if as_of is None:
            ver_str = state.deployments[did].packages[(adv.ecosystem, adv.package)]
            exploited = adv.exploited_day is not None
        else:
            if did not in scan_cache:
                scan_cache[did], _ = deployment_scan_at(state, did, as_of)
            ver_str = scan_cache[did][(adv.ecosystem, adv.package)]
            exploited = adv.exploited_day is not None and adv.exploited_day <= as_of
        items.append(
            {
                "deployment_id": did,
                "advisory_id": aid,
                "ecosystem": adv.ecosystem,
                "package": adv.package,
                "version": ver_str,
                "via": via_cache.get((did, adv.ecosystem, adv.package), []),
                "opened_day": rec.opened_day,
                "fix_by": rec.fix_by,
                "exploited": exploited,
                "overdue": eval_day > rec.fix_by,
            }
        )
    return {"exposures": items, "has_more": has_more}


def query_summary(
    state: StateSnapshot, query_items: list[tuple[str, str]]
) -> dict[str, Any]:
    raw_as_of = validate_as_of_only_query(query_items)
    as_of = parse_as_of_param(
        raw_as_of, min_day=state.min_as_of_day, max_day=state.highest_accepted_day
    )
    if as_of is not None:
        return summary_at(state, as_of)

    day = state.highest_accepted_day
    overdue_count = 0
    exploited_count = 0
    total_risk = 0
    for exp in state.exposures.values():
        dep = state.deployments[exp.deployment_id]
        adv = state.advisories[exp.advisory_id]
        if day > exp.fix_by:
            overdue_count += 1
        if adv.exploited_day is not None:
            exploited_count += 1
        total_risk += exposure_weight(
            criticality=dep.criticality,
            severity=adv.severity,
            exploited_day=adv.exploited_day,
            fix_by=exp.fix_by,
            day=day,
        )

    return {
        "day": day,
        "open_exposures": len(state.exposures),
        "overdue": overdue_count,
        "exploited_open": exploited_count,
        "risk": total_risk,
    }
