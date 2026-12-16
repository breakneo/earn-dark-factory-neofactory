"""Read-only query projections supporting `via`, `as_of`, `known`, and `accepted_until` (Stage 4)."""

from __future__ import annotations

from typing import Any

from app.errors import ApiError
from app.models import Caller, exposure_weight, sla_days_for_severity
from app.state import StateSnapshot
from app.timeline import (
    accepted_until_at,
    build_via_cache,
    deployment_dict_at,
    list_open_exposures_at,
    parse_as_of_param,
    parse_known_param,
    summary_at,
)
from app.validation import (
    validate_as_of_only_query,
    validate_exposures_query,
    validate_summary_query,
)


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
    return {
        "deployment": deployment_dict_at(
            state, dep, as_of, known=state.highest_accepted_day
        )
    }


def query_exposures(
    state: StateSnapshot, caller: Caller, query_items: list[tuple[str, str]]
) -> dict[str, Any]:
    deployment_id, ecosystem, limit, after, raw_as_of, raw_known = (
        validate_exposures_query(query_items)
    )
    as_of = parse_as_of_param(
        raw_as_of, min_day=state.min_as_of_day, max_day=state.highest_accepted_day
    )
    known = parse_known_param(
        raw_known,
        as_of=as_of,
        min_known_day=state.min_known_day,
        max_day=state.highest_accepted_day,
    )

    if deployment_id is not None:
        dep = state.deployments.get(deployment_id)
        if dep is None or (caller.role == "team" and dep.team_id != caller.team_id):
            raise ApiError(404, "not_found", f"Deployment {deployment_id} not found")

    highest_day = state.highest_accepted_day
    if as_of is None:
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
        page_keys = matching_keys[:limit]

        needed_pairs = [(did, state.advisories[aid].ecosystem) for (did, aid) in page_keys]
        via_cache = build_via_cache(state, needed_pairs, day=None, known=highest_day)

        items: list[dict[str, Any]] = []
        for did, aid in page_keys:
            exp = state.exposures[(did, aid)]
            adv = state.advisories[aid]
            fix_by = exp.opened_day + sla_days_for_severity(adv.severity)
            acc_until = accepted_until_at(state, did, aid, day=highest_day, known=highest_day)
            exploited = adv.exploited_day is not None
            overdue = False if acc_until is not None else (highest_day > fix_by)
            items.append(
                {
                    "deployment_id": did,
                    "advisory_id": aid,
                    "ecosystem": adv.ecosystem,
                    "package": adv.package,
                    "version": state.deployments[did].packages[(adv.ecosystem, adv.package)],
                    "via": via_cache.get((did, adv.ecosystem, adv.package), []),
                    "opened_day": exp.opened_day,
                    "fix_by": fix_by,
                    "exploited": exploited,
                    "overdue": overdue,
                    "accepted_until": acc_until,
                }
            )
        return {"exposures": items, "has_more": has_more}

    # Historical bi-temporal read at (as_of, effective_known)
    effective_known = known if known is not None else highest_day
    if deployment_id is not None:
        allowed_deps = [deployment_id]
    elif caller.role == "team":
        allowed_deps = sorted(
            did for did, d in state.deployments.items() if d.team_id == caller.team_id
        )
    else:
        allowed_deps = sorted(state.deployments)

    views = list_open_exposures_at(
        state,
        day=as_of,
        known=effective_known,
        deployment_ids=allowed_deps,
        ecosystem=ecosystem,
    )
    if after is not None:
        views = [v for v in views if (v.deployment_id, v.advisory_id) > after]
    views.sort(key=lambda v: (v.deployment_id, v.advisory_id))
    has_more = len(views) > limit
    page = views[:limit]

    needed_pairs = [(v.deployment_id, v.ecosystem) for v in page]
    via_cache = build_via_cache(state, needed_pairs, day=as_of, known=effective_known)

    items = [
        {
            "deployment_id": v.deployment_id,
            "advisory_id": v.advisory_id,
            "ecosystem": v.ecosystem,
            "package": v.package,
            "version": v.version,
            "via": via_cache.get((v.deployment_id, v.ecosystem, v.package), []),
            "opened_day": v.opened_day,
            "fix_by": v.fix_by,
            "exploited": v.exploited,
            "overdue": v.overdue,
            "accepted_until": v.accepted_until,
        }
        for v in page
    ]
    return {"exposures": items, "has_more": has_more}


def query_summary(
    state: StateSnapshot, query_items: list[tuple[str, str]]
) -> dict[str, Any]:
    raw_as_of, raw_known = validate_summary_query(query_items)
    as_of = parse_as_of_param(
        raw_as_of, min_day=state.min_as_of_day, max_day=state.highest_accepted_day
    )
    known = parse_known_param(
        raw_known,
        as_of=as_of,
        min_known_day=state.min_known_day,
        max_day=state.highest_accepted_day,
    )
    if as_of is not None:
        return summary_at(
            state,
            day=as_of,
            known=(known if known is not None else state.highest_accepted_day),
        )

    day = state.highest_accepted_day
    overdue_count = 0
    exploited_count = 0
    total_risk = 0
    for (did, aid), exp in state.exposures.items():
        dep = state.deployments[did]
        adv = state.advisories[aid]
        fix_by = exp.opened_day + sla_days_for_severity(adv.severity)
        acc_until = accepted_until_at(state, did, aid, day=day, known=day)
        is_accepted = acc_until is not None
        exploited = adv.exploited_day is not None
        overdue = False if is_accepted else (day > fix_by)
        if overdue:
            overdue_count += 1
        if exploited:
            exploited_count += 1
        total_risk += exposure_weight(
            criticality=dep.criticality,
            severity=adv.severity,
            exploited=exploited,
            overdue=overdue,
            accepted=is_accepted,
        )

    return {
        "day": day,
        "open_exposures": len(state.exposures),
        "overdue": overdue_count,
        "exploited_open": exploited_count,
        "risk": total_risk,
    }
