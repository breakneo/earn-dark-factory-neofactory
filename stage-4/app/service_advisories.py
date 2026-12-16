"""Advisory lifecycle mutation handlers (publish, amend, withdraw, exploit) for Stage 4."""

from __future__ import annotations

from bisect import insort
from typing import TYPE_CHECKING, Any

from app.errors import ApiError
from app.models import Advisory, AdvisoryEvent
from app.timeline import recompute_live_exposures_for_advisory
from app.validation import (
    make_amendment_validator,
    validate_advisory_body,
    validate_exploited_body,
    validate_withdrawal_body,
)

if TYPE_CHECKING:
    from app.service import ExposureService, ResponseTuple


def handle_create_advisory(
    svc: ExposureService,
    auth_headers: list[str],
    idem_headers: list[str],
    raw_body: bytes,
) -> ResponseTuple:
    caller = svc._authenticate(auth_headers)
    svc._require_role(caller, ("feed",))
    ctx, early = svc._prepare_mutation(
        caller=caller,
        path="/advisories",
        idem_headers=idem_headers,
        raw_body=raw_body,
        validator=validate_advisory_body,
    )
    if early is not None:
        return early
    assert ctx is not None

    state = svc._state
    aid = ctx.parsed["advisory_id"]
    if aid in state.advisories:
        return svc._record_refusal(ctx, 409, "already_exists", f"Advisory {aid} already exists")

    day = ctx.parsed["day"]
    eco, pkg = ctx.parsed["ecosystem"], ctx.parsed["package"]
    new_highest = max(state.highest_accepted_day, day)
    seq = state.next_seq
    event = AdvisoryEvent(
        seq=seq, event_day=day, known_day=new_highest, kind="publish",
        ranges=ctx.parsed["ranges"], severity=ctx.parsed["severity"],
    )
    advisory = Advisory(
        advisory_id=aid, ecosystem=eco, package=pkg,
        ranges=ctx.parsed["ranges"], severity=ctx.parsed["severity"],
        likelihood=ctx.parsed["likelihood"], published_day=day,
        events=[event],
    )

    prev_highest = state.highest_accepted_day
    state.advisories[aid] = advisory
    state.highest_accepted_day = new_highest
    try:
        new_live = recompute_live_exposures_for_advisory(state, aid)
        resp_body = {"advisory": advisory.to_dict()}
        rec = svc._make_record(ctx, 201, resp_body)
        svc._store.persist_advisory(
            advisory=advisory,
            event=event,
            live_exposures=list(new_live.values()),
            highest_day=new_highest,
            next_seq=seq + 1,
            rec=rec,
        )
    except Exception:
        state.advisories.pop(aid, None)
        state.highest_accepted_day = prev_highest
        raise

    insort(state.advisories_by_package.setdefault((eco, pkg), []), aid)
    for k, exp in new_live.items():
        state.exposures[k] = exp
    state.next_seq = seq + 1
    state.idempotency[(caller.caller_id, ctx.idem_key)] = rec
    return (201, resp_body)


def handle_amend_advisory(
    svc: ExposureService,
    advisory_id: str,
    auth_headers: list[str],
    idem_headers: list[str],
    raw_body: bytes,
) -> ResponseTuple:
    caller = svc._authenticate(auth_headers)
    svc._require_role(caller, ("feed",))
    state = svc._state
    advisory = state.advisories.get(advisory_id)
    if advisory is None:
        raise ApiError(404, "not_found", f"Advisory {advisory_id} not found")

    ctx, early = svc._prepare_mutation(
        caller=caller,
        path=f"/advisories/{advisory_id}/amendments",
        idem_headers=idem_headers,
        raw_body=raw_body,
        validator=make_amendment_validator(advisory.ecosystem),
    )
    if early is not None:
        return early
    assert ctx is not None

    if advisory.withdrawn_day is not None:
        return svc._record_refusal(ctx, 409, "withdrawn", f"Advisory {advisory_id} is withdrawn")

    day = ctx.parsed["day"]
    new_ranges = ctx.parsed["ranges"] if ctx.parsed["ranges"] is not None else advisory.ranges
    new_sev = ctx.parsed["severity"] if ctx.parsed["severity"] is not None else advisory.severity
    new_highest = max(state.highest_accepted_day, day)
    seq = state.next_seq
    event = AdvisoryEvent(
        seq=seq, event_day=day, known_day=new_highest, kind="amend",
        ranges=new_ranges, severity=new_sev,
    )

    prev = (advisory.ranges, advisory.severity, advisory.amended_day, state.highest_accepted_day)
    advisory.ranges = new_ranges
    advisory.severity = new_sev
    advisory.amended_day = day
    advisory.events.append(event)
    state.highest_accepted_day = new_highest
    try:
        new_live = recompute_live_exposures_for_advisory(state, advisory_id)
        resp_body = {"advisory": advisory.to_dict()}
        rec = svc._make_record(ctx, 200, resp_body)
        svc._store.persist_advisory_revision(
            advisory=advisory,
            event=event,
            new_live_for_adv=list(new_live.values()),
            highest_day=new_highest,
            next_seq=seq + 1,
            rec=rec,
        )
    except Exception:
        advisory.ranges, advisory.severity, advisory.amended_day, state.highest_accepted_day = prev
        advisory.events.pop()
        raise

    for key in [k for k in state.exposures if k[1] == advisory_id]:
        del state.exposures[key]
    for k, exp in new_live.items():
        state.exposures[k] = exp
    state.next_seq = seq + 1
    state.idempotency[(caller.caller_id, ctx.idem_key)] = rec
    return (200, resp_body)


def handle_withdraw_advisory(
    svc: ExposureService,
    advisory_id: str,
    auth_headers: list[str],
    idem_headers: list[str],
    raw_body: bytes,
) -> ResponseTuple:
    caller = svc._authenticate(auth_headers)
    svc._require_role(caller, ("feed",))
    state = svc._state
    advisory = state.advisories.get(advisory_id)
    if advisory is None:
        raise ApiError(404, "not_found", f"Advisory {advisory_id} not found")

    ctx, early = svc._prepare_mutation(
        caller=caller,
        path=f"/advisories/{advisory_id}/withdrawal",
        idem_headers=idem_headers,
        raw_body=raw_body,
        validator=validate_withdrawal_body,
    )
    if early is not None:
        return early
    assert ctx is not None

    if advisory.withdrawn_day is not None:
        return svc._record_refusal(ctx, 409, "withdrawn", f"Advisory {advisory_id} is already withdrawn")

    day = ctx.parsed["day"]
    new_highest = max(state.highest_accepted_day, day)
    seq = state.next_seq
    event = AdvisoryEvent(
        seq=seq, event_day=day, known_day=new_highest, kind="withdraw",
        ranges=None, severity=advisory.severity,
    )

    prev_wday = advisory.withdrawn_day
    prev_highest = state.highest_accepted_day
    advisory.withdrawn_day = day
    advisory.events.append(event)
    state.highest_accepted_day = new_highest
    try:
        resp_body = {"advisory": advisory.to_dict()}
        rec = svc._make_record(ctx, 200, resp_body)
        svc._store.persist_advisory_revision(
            advisory=advisory,
            event=event,
            new_live_for_adv=[],
            highest_day=new_highest,
            next_seq=seq + 1,
            rec=rec,
        )
    except Exception:
        advisory.withdrawn_day = prev_wday
        state.highest_accepted_day = prev_highest
        advisory.events.pop()
        raise

    for key in [k for k in state.exposures if k[1] == advisory_id]:
        del state.exposures[key]
    state.next_seq = seq + 1
    state.idempotency[(caller.caller_id, ctx.idem_key)] = rec
    return (200, resp_body)


def handle_flag_exploited(
    svc: ExposureService,
    advisory_id: str,
    auth_headers: list[str],
    idem_headers: list[str],
    raw_body: bytes,
) -> ResponseTuple:
    caller = svc._authenticate(auth_headers)
    svc._require_role(caller, ("feed",))
    state = svc._state
    advisory = state.advisories.get(advisory_id)
    if advisory is None:
        raise ApiError(404, "not_found", f"Advisory {advisory_id} not found")

    ctx, early = svc._prepare_mutation(
        caller=caller,
        path=f"/advisories/{advisory_id}/exploited",
        idem_headers=idem_headers,
        raw_body=raw_body,
        validator=validate_exploited_body,
    )
    if early is not None:
        return early
    assert ctx is not None

    if advisory.withdrawn_day is not None:
        return svc._record_refusal(ctx, 409, "withdrawn", f"Advisory {advisory_id} is withdrawn")
    if advisory.exploited_day is not None:
        return svc._record_refusal(ctx, 409, "already_exploited", f"Advisory {advisory_id} is already flagged exploited")

    day = ctx.parsed["day"]
    effective_since = ctx.parsed["since"] if ctx.parsed["since"] is not None else day
    if effective_since < advisory.published_day:
        return svc._record_refusal(
            ctx, 409, "before_publication",
            f"since {effective_since} precedes published_day {advisory.published_day}",
        )

    new_highest = max(state.highest_accepted_day, day)
    adv_payload: dict[str, Any] = advisory.to_dict()
    adv_payload["exploited_day"] = effective_since
    resp_body = {"advisory": adv_payload}
    rec = svc._make_record(ctx, 200, resp_body)
    svc._store.persist_exploited(
        advisory_id=advisory_id,
        exploited_day=effective_since,
        exploited_known_day=new_highest,
        highest_day=new_highest,
        rec=rec,
    )

    advisory.exploited_day = effective_since
    advisory.exploited_known_day = new_highest
    state.highest_accepted_day = new_highest
    state.idempotency[(caller.caller_id, ctx.idem_key)] = rec
    return (200, resp_body)
