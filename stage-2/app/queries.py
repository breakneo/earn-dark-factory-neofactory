"""Read-only query projections for advisories, deployments, exposures, and summary (Stage 2)."""

from __future__ import annotations

from typing import Any

from app.errors import ApiError
from app.models import Caller, exposure_weight
from app.state import StateSnapshot
from app.validation import validate_exposures_query


def query_advisory(state: StateSnapshot, advisory_id: str) -> dict[str, Any]:
    advisory = state.advisories.get(advisory_id)
    if advisory is None:
        raise ApiError(404, "not_found", f"Advisory {advisory_id} not found")
    return {"advisory": advisory.to_dict()}


def query_deployment(
    state: StateSnapshot, caller: Caller, deployment_id: str
) -> dict[str, Any]:
    dep = state.deployments.get(deployment_id)
    if dep is None or (caller.role == "team" and dep.team_id != caller.team_id):
        raise ApiError(404, "not_found", f"Deployment {deployment_id} not found")
    return {"deployment": dep.to_dict()}


def query_exposures(
    state: StateSnapshot, caller: Caller, query_items: list[tuple[str, str]]
) -> dict[str, Any]:
    deployment_id, ecosystem, limit, after = validate_exposures_query(query_items)

    if deployment_id is not None:
        dep = state.deployments.get(deployment_id)
        if dep is None or (caller.role == "team" and dep.team_id != caller.team_id):
            raise ApiError(404, "not_found", f"Deployment {deployment_id} not found")

    highest_day = state.highest_accepted_day
    matching_keys = [
        key
        for key in state.exposures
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

    items: list[dict[str, Any]] = []
    for key in matching_keys[:limit]:
        exp = state.exposures[key]
        dep = state.deployments[exp.deployment_id]
        adv = state.advisories[exp.advisory_id]
        items.append(
            {
                "deployment_id": exp.deployment_id,
                "advisory_id": exp.advisory_id,
                "ecosystem": adv.ecosystem,
                "package": adv.package,
                "version": dep.packages[(adv.ecosystem, adv.package)],
                "opened_day": exp.opened_day,
                "fix_by": exp.fix_by,
                "exploited": adv.exploited_day is not None,
                "overdue": highest_day > exp.fix_by,
            }
        )
    return {"exposures": items, "has_more": has_more}


def query_summary(state: StateSnapshot) -> dict[str, Any]:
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
