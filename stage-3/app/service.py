"""Linearizable Stage 3 domain state machine enforcing exact §4 checking order."""

from __future__ import annotations

import asyncio
from bisect import insort
from dataclasses import dataclass
from typing import Any, Callable

from app.errors import ApiError, error_payload
from app.export_import import build_export_document, parse_and_validate_export_document
from app.exposure_sync import (
    compute_advisory_initial_exposures,
    compute_scan_exposure_diff,
)
from app.models import (
    Advisory,
    Caller,
    Deployment,
    DeploymentMetaEntry,
    DeploymentScanEntry,
    Exposure,
    ExposureInterval,
    Freeze,
    IdempotencyRecord,
    PackageKey,
    Plan,
    Release,
)
from app.planner import PlanStateView, compute_plan
from app.queries import (
    query_advisory,
    query_deployment,
    query_exposures,
    query_summary,
)
from app.state import StateSnapshot
from app.storage import SQLiteStore
from app.validation import (
    canonical_json,
    parse_json_object,
    validate_advisory_body,
    validate_change_body,
    validate_exploited_body,
    validate_freeze_body,
    validate_idempotency_key,
    validate_plan_body,
    validate_release_body,
    validate_reset_body,
    validate_scan_body,
    validate_token_body,
    validate_yank_body,
)

ResponseTuple = tuple[int, dict[str, Any] | None]


@dataclass(frozen=True, slots=True)
class _MutationContext:
    caller: Caller
    idem_key: str
    path: str
    canon: str
    parsed: dict[str, Any]


class ExposureService:
    """Single-lock linearizable service backed by durable SQLite storage."""

    def __init__(self, store: SQLiteStore) -> None:
        self._store = store
        self._lock = asyncio.Lock()
        self._state: StateSnapshot = self._store.load_state()

    def close(self) -> None:
        self._store.close()

    # ------------------------------------------------------------------
    # §4 Steps 1-6 shared guards
    # ------------------------------------------------------------------
    def _authenticate(self, auth_headers: list[str]) -> Caller:
        if len(auth_headers) != 1:
            raise ApiError(401, "unauthenticated", "Missing or invalid Authorization header")
        header = auth_headers[0]
        if not header.startswith("Bearer ") or len(header) <= 7:
            raise ApiError(401, "unauthenticated", "Authorization must use Bearer token")
        caller = self._state.active_tokens.get(header[7:])
        if caller is None:
            raise ApiError(401, "unauthenticated", "Unknown authentication token")
        return caller

    @staticmethod
    def _require_role(caller: Caller, allowed_roles: tuple[str, ...]) -> None:
        if caller.role not in allowed_roles:
            raise ApiError(403, "forbidden", f"Role '{caller.role}' is not permitted")

    def _record_refusal(
        self, ctx: _MutationContext, status_code: int, code: str, message: str
    ) -> ResponseTuple:
        body = error_payload(code, message)
        rec = IdempotencyRecord(
            caller_id=ctx.caller.caller_id,
            idempotency_key=ctx.idem_key,
            method="POST",
            path=ctx.path,
            request_body_canonical=ctx.canon,
            status_code=status_code,
            response_body=body,
        )
        self._store.persist_idempotency_only(rec)
        self._state.idempotency[(ctx.caller.caller_id, ctx.idem_key)] = rec
        return (status_code, body)

    def _prepare_mutation(
        self,
        *,
        caller: Caller,
        path: str,
        idem_headers: list[str],
        raw_body: bytes,
        validator: Callable[[dict[str, Any]], dict[str, Any]],
    ) -> tuple[_MutationContext | None, ResponseTuple | None]:
        """Execute §4 Steps 4 (body/key), 5 (idempotency), and 6 (stale_time)."""
        idem_key = validate_idempotency_key(idem_headers)
        raw_obj = parse_json_object(raw_body)
        parsed = validator(raw_obj)
        canon = canonical_json(raw_obj)

        existing = self._state.idempotency.get((caller.caller_id, idem_key))
        if existing is not None:
            if (
                existing.method == "POST"
                and existing.path == path
                and existing.request_body_canonical == canon
            ):
                return None, (existing.status_code, existing.response_body)
            raise ApiError(
                409,
                "idempotency_key_reuse",
                "Idempotency-Key already used with a different request",
            )

        ctx = _MutationContext(
            caller=caller, idem_key=idem_key, path=path, canon=canon, parsed=parsed
        )
        day = parsed["day"]
        if day < self._state.highest_accepted_day:
            return None, self._record_refusal(
                ctx,
                409,
                "stale_time",
                f"day {day} is earlier than highest accepted day {self._state.highest_accepted_day}",
            )
        return ctx, None

    @staticmethod
    def _make_record(
        ctx: _MutationContext, status_code: int, resp_body: dict[str, Any]
    ) -> IdempotencyRecord:
        return IdempotencyRecord(
            caller_id=ctx.caller.caller_id,
            idempotency_key=ctx.idem_key,
            method="POST",
            path=ctx.path,
            request_body_canonical=ctx.canon,
            status_code=status_code,
            response_body=resp_body,
        )

    # ------------------------------------------------------------------
    # Test control endpoints (§4, §13, Upgrades)
    # ------------------------------------------------------------------
    async def reset(self, raw_body: bytes) -> ResponseTuple:
        parsed = validate_reset_body(parse_json_object(raw_body))
        async with self._lock:
            new_state = StateSnapshot(highest_accepted_day=0, min_as_of_day=0)
            for tok, caller in (
                (parsed["feed_token"], Caller(role="feed")),
                (parsed["scanner_token"], Caller(role="scanner")),
                (parsed["ops_token"], Caller(role="ops")),
            ):
                new_state.active_tokens[tok] = caller
                new_state.used_tokens.add(tok)

            for team in parsed["teams"]:
                tid, tok = team["team_id"], team["token"]
                new_state.teams.add(tid)
                new_state.active_tokens[tok] = Caller(role="team", team_id=tid)
                new_state.used_tokens.add(tok)

            for dep in parsed["deployments"]:
                did = dep["deployment_id"]
                wins = list(dep["windows"])
                new_state.deployments[did] = Deployment(
                    deployment_id=did,
                    team_id=dep["team_id"],
                    criticality=dep["criticality"],
                    windows=wins,
                )
                new_state.deployment_meta_history[did] = [
                    DeploymentMetaEntry(
                        effective_day=0,
                        criticality=dep["criticality"],
                        windows=list(wins),
                    )
                ]

            new_state.rebuild_indexes()
            self._store.replace_all(new_state)
            self._state = new_state
            return (204, None)

    async def export_state(self) -> ResponseTuple:
        async with self._lock:
            return (200, build_export_document(self._state))

    async def import_state(self, raw_body: bytes) -> ResponseTuple:
        new_state = parse_and_validate_export_document(parse_json_object(raw_body))
        async with self._lock:
            self._store.replace_all(new_state)
            self._state = new_state
            return (204, None)

    # ------------------------------------------------------------------
    # §5 Tokens
    # ------------------------------------------------------------------
    async def rotate_token(
        self, auth_headers: list[str], idem_headers: list[str], raw_body: bytes
    ) -> ResponseTuple:
        async with self._lock:
            caller = self._authenticate(auth_headers)
            self._require_role(caller, ("ops",))
            ctx, early = self._prepare_mutation(
                caller=caller,
                path="/tokens",
                idem_headers=idem_headers,
                raw_body=raw_body,
                validator=validate_token_body,
            )
            if early is not None:
                return early
            assert ctx is not None

            role, team_id = ctx.parsed["role"], ctx.parsed["team_id"]
            new_token, day = ctx.parsed["token"], ctx.parsed["day"]

            if team_id is not None:
                if team_id not in self._state.teams:
                    return self._record_refusal(ctx, 404, "not_found", f"Unknown team: {team_id}")
                target = Caller(role="team", team_id=team_id)
                resp_body: dict[str, Any] = {"token": {"team_id": team_id, "day": day}}
            else:
                target = Caller(role=role)
                resp_body = {"token": {"role": role, "day": day}}

            if new_token in self._state.used_tokens:
                return self._record_refusal(
                    ctx, 409, "token_taken", "Token is already in use or has been used previously"
                )

            old_token = self._state.caller_to_token.get(target.caller_id)
            new_highest = max(self._state.highest_accepted_day, day)
            rec = self._make_record(ctx, 200, resp_body)
            self._store.persist_token_rotation(
                old_token=old_token,
                new_token=new_token,
                caller_id=target.caller_id,
                highest_day=new_highest,
                rec=rec,
            )

            if old_token is not None:
                self._state.active_tokens.pop(old_token, None)
            self._state.active_tokens[new_token] = target
            self._state.caller_to_token[target.caller_id] = new_token
            self._state.used_tokens.add(new_token)
            self._state.highest_accepted_day = new_highest
            self._state.idempotency[(caller.caller_id, ctx.idem_key)] = rec
            return (200, resp_body)

    # ------------------------------------------------------------------
    # §6 Releases & Stage 2 Yanks
    # ------------------------------------------------------------------
    async def create_release(
        self, auth_headers: list[str], idem_headers: list[str], raw_body: bytes
    ) -> ResponseTuple:
        async with self._lock:
            caller = self._authenticate(auth_headers)
            self._require_role(caller, ("feed",))
            ctx, early = self._prepare_mutation(
                caller=caller,
                path="/releases",
                idem_headers=idem_headers,
                raw_body=raw_body,
                validator=validate_release_body,
            )
            if early is not None:
                return early
            assert ctx is not None

            eco = ctx.parsed["ecosystem"]
            pkg = ctx.parsed["package"]
            ver = ctx.parsed["version"]
            parsed_ver = ctx.parsed["parsed"]
            day = ctx.parsed["day"]

            if (eco, pkg, parsed_ver) in self._state.releases:
                return self._record_refusal(
                    ctx, 409, "already_released", f"Release {eco} {pkg}@{ver} already exists"
                )

            release = Release(
                ecosystem=eco,
                package=pkg,
                version=ver,
                parsed=parsed_ver,
                day=day,
                requires=ctx.parsed["requires"],
            )
            resp_body = {"release": release.to_dict()}
            new_highest = max(self._state.highest_accepted_day, day)
            rec = self._make_record(ctx, 201, resp_body)
            self._store.persist_release(release=release, highest_day=new_highest, rec=rec)

            self._state.releases[(eco, pkg, parsed_ver)] = release
            insort(
                self._state.releases_by_package.setdefault((eco, pkg), []),
                release,
                key=lambda r: r.parsed,
            )
            self._state.highest_accepted_day = new_highest
            self._state.idempotency[(caller.caller_id, ctx.idem_key)] = rec
            return (201, resp_body)

    async def yank_release(
        self, auth_headers: list[str], idem_headers: list[str], raw_body: bytes
    ) -> ResponseTuple:
        async with self._lock:
            caller = self._authenticate(auth_headers)
            self._require_role(caller, ("feed",))
            ctx, early = self._prepare_mutation(
                caller=caller,
                path="/yanks",
                idem_headers=idem_headers,
                raw_body=raw_body,
                validator=validate_yank_body,
            )
            if early is not None:
                return early
            assert ctx is not None

            eco, pkg = ctx.parsed["ecosystem"], ctx.parsed["package"]
            ver, parsed_ver, day = ctx.parsed["version"], ctx.parsed["parsed"], ctx.parsed["day"]

            rel = self._state.releases.get((eco, pkg, parsed_ver))
            if rel is None:
                return self._record_refusal(
                    ctx, 409, "unknown_release", f"Release {eco} {pkg}@{ver} has not been published"
                )
            if rel.yanked_day is not None:
                return self._record_refusal(
                    ctx, 409, "already_yanked", f"Release {eco} {pkg}@{rel.version} is already yanked"
                )

            resp_body = {
                "yank": {
                    "ecosystem": rel.ecosystem,
                    "package": rel.package,
                    "version": rel.version,
                    "day": day,
                }
            }
            new_highest = max(self._state.highest_accepted_day, day)
            rec = self._make_record(ctx, 200, resp_body)
            self._store.persist_yank(
                ecosystem=rel.ecosystem,
                package=rel.package,
                version=rel.version,
                yanked_day=day,
                highest_day=new_highest,
                rec=rec,
            )

            rel.yanked_day = day
            self._state.highest_accepted_day = new_highest
            self._state.idempotency[(caller.caller_id, ctx.idem_key)] = rec
            return (200, resp_body)

    # ------------------------------------------------------------------
    # Stage 2 Freezes
    # ------------------------------------------------------------------
    async def create_freeze(
        self, auth_headers: list[str], idem_headers: list[str], raw_body: bytes
    ) -> ResponseTuple:
        async with self._lock:
            caller = self._authenticate(auth_headers)
            self._require_role(caller, ("team", "ops"))
            ctx, early = self._prepare_mutation(
                caller=caller,
                path="/freezes",
                idem_headers=idem_headers,
                raw_body=raw_body,
                validator=validate_freeze_body,
            )
            if early is not None:
                return early
            assert ctx is not None

            did = ctx.parsed["deployment_id"]
            dep = self._state.deployments.get(did)
            if dep is None or (caller.role == "team" and dep.team_id != caller.team_id):
                return self._record_refusal(ctx, 404, "not_found", f"Deployment {did} not found")

            day = ctx.parsed["day"]
            freeze = Freeze(
                deployment_id=did,
                from_day=ctx.parsed["from_day"],
                until_day=ctx.parsed["until_day"],
                day=day,
            )
            resp_body = {"freeze": freeze.to_dict()}
            new_highest = max(self._state.highest_accepted_day, day)
            rec = self._make_record(ctx, 201, resp_body)
            self._store.persist_freeze(freeze=freeze, highest_day=new_highest, rec=rec)

            self._state.freezes.append(freeze)
            self._state.freezes_by_deployment.setdefault(did, []).append(freeze)
            self._state.highest_accepted_day = new_highest
            self._state.idempotency[(caller.caller_id, ctx.idem_key)] = rec
            return (201, resp_body)

    # ------------------------------------------------------------------
    # §7 Advisories
    # ------------------------------------------------------------------
    async def create_advisory(
        self, auth_headers: list[str], idem_headers: list[str], raw_body: bytes
    ) -> ResponseTuple:
        async with self._lock:
            caller = self._authenticate(auth_headers)
            self._require_role(caller, ("feed",))
            ctx, early = self._prepare_mutation(
                caller=caller,
                path="/advisories",
                idem_headers=idem_headers,
                raw_body=raw_body,
                validator=validate_advisory_body,
            )
            if early is not None:
                return early
            assert ctx is not None

            aid = ctx.parsed["advisory_id"]
            if aid in self._state.advisories:
                return self._record_refusal(
                    ctx, 409, "already_exists", f"Advisory {aid} already exists"
                )

            day = ctx.parsed["day"]
            eco, pkg = ctx.parsed["ecosystem"], ctx.parsed["package"]
            advisory = Advisory(
                advisory_id=aid,
                ecosystem=eco,
                package=pkg,
                ranges=ctx.parsed["ranges"],
                severity=ctx.parsed["severity"],
                likelihood=ctx.parsed["likelihood"],
                published_day=day,
                exploited_day=None,
            )

            pkg_key: PackageKey = (eco, pkg)
            new_exps = compute_advisory_initial_exposures(self._state, advisory, day)
            next_id = self._state.next_interval_id
            new_intervals: list[ExposureInterval] = []
            for exp in new_exps:
                new_intervals.append(
                    ExposureInterval(
                        interval_id=next_id,
                        deployment_id=exp.deployment_id,
                        advisory_id=exp.advisory_id,
                        opened_day=exp.opened_day,
                        fix_by=exp.fix_by,
                        closed_day=None,
                    )
                )
                next_id += 1

            resp_body = {"advisory": advisory.to_dict()}
            new_highest = max(self._state.highest_accepted_day, day)
            rec = self._make_record(ctx, 201, resp_body)
            self._store.persist_advisory(
                advisory=advisory,
                new_intervals=new_intervals,
                highest_day=new_highest,
                rec=rec,
            )

            self._state.advisories[aid] = advisory
            insort(self._state.advisories_by_package.setdefault(pkg_key, []), aid)
            for exp, iv in zip(new_exps, new_intervals):
                key = (exp.deployment_id, exp.advisory_id)
                self._state.exposures[key] = exp
                self._state.exposure_history.append(iv)
                self._state.open_interval_by_key[key] = iv
            self._state.next_interval_id = next_id
            self._state.highest_accepted_day = new_highest
            self._state.idempotency[(caller.caller_id, ctx.idem_key)] = rec
            return (201, resp_body)

    async def flag_exploited(
        self,
        advisory_id: str,
        auth_headers: list[str],
        idem_headers: list[str],
        raw_body: bytes,
    ) -> ResponseTuple:
        async with self._lock:
            caller = self._authenticate(auth_headers)
            self._require_role(caller, ("feed",))
            advisory = self._state.advisories.get(advisory_id)
            if advisory is None:
                raise ApiError(404, "not_found", f"Advisory {advisory_id} not found")

            ctx, early = self._prepare_mutation(
                caller=caller,
                path=f"/advisories/{advisory_id}/exploited",
                idem_headers=idem_headers,
                raw_body=raw_body,
                validator=validate_exploited_body,
            )
            if early is not None:
                return early
            assert ctx is not None

            if advisory.exploited_day is not None:
                return self._record_refusal(
                    ctx, 409, "already_exploited", f"Advisory {advisory_id} is already flagged exploited"
                )

            day = ctx.parsed["day"]
            adv_payload = advisory.to_dict()
            adv_payload["exploited_day"] = day
            resp_body = {"advisory": adv_payload}
            new_highest = max(self._state.highest_accepted_day, day)
            rec = self._make_record(ctx, 200, resp_body)
            self._store.persist_exploited(
                advisory_id=advisory_id,
                exploited_day=day,
                highest_day=new_highest,
                rec=rec,
            )

            advisory.exploited_day = day
            self._state.highest_accepted_day = new_highest
            self._state.idempotency[(caller.caller_id, ctx.idem_key)] = rec
            return (200, resp_body)

    async def get_advisory(
        self, advisory_id: str, auth_headers: list[str]
    ) -> ResponseTuple:
        async with self._lock:
            caller = self._authenticate(auth_headers)
            self._require_role(caller, ("ops",))
            return (200, query_advisory(self._state, advisory_id))

    # ------------------------------------------------------------------
    # §8 Deployments and scans
    # ------------------------------------------------------------------
    async def report_scan(
        self,
        deployment_id: str,
        auth_headers: list[str],
        idem_headers: list[str],
        raw_body: bytes,
    ) -> ResponseTuple:
        async with self._lock:
            caller = self._authenticate(auth_headers)
            self._require_role(caller, ("scanner",))
            dep = self._state.deployments.get(deployment_id)
            if dep is None:
                raise ApiError(404, "not_found", f"Deployment {deployment_id} not found")

            ctx, early = self._prepare_mutation(
                caller=caller,
                path=f"/deployments/{deployment_id}/scans",
                idem_headers=idem_headers,
                raw_body=raw_body,
                validator=validate_scan_body,
            )
            if early is not None:
                return early
            assert ctx is not None

            day = ctx.parsed["day"]
            scanned = ctx.parsed["packages"]
            for (eco, pkg), (ver_str, parsed_v) in scanned.items():
                if (eco, pkg, parsed_v) not in self._state.releases:
                    return self._record_refusal(
                        ctx,
                        409,
                        "unknown_release",
                        f"Release {eco} {pkg}@{ver_str} has not been published",
                    )

            closed_ids, opened_exps = compute_scan_exposure_diff(
                self._state, deployment_id, scanned, day
            )
            closed_intervals = [
                self._state.open_interval_by_key[(deployment_id, aid)]
                for aid in closed_ids
            ]
            next_id = self._state.next_interval_id
            opened_intervals: list[ExposureInterval] = []
            for exp in opened_exps:
                opened_intervals.append(
                    ExposureInterval(
                        interval_id=next_id,
                        deployment_id=exp.deployment_id,
                        advisory_id=exp.advisory_id,
                        opened_day=exp.opened_day,
                        fix_by=exp.fix_by,
                        closed_day=None,
                    )
                )
                next_id += 1

            new_packages: dict[PackageKey, str] = {k: v[0] for k, v in scanned.items()}
            resp_body = {
                "deployment": {
                    "deployment_id": dep.deployment_id,
                    "team_id": dep.team_id,
                    "criticality": dep.criticality,
                    "windows": list(dep.windows),
                    "packages": [
                        {"ecosystem": eco, "package": pkg, "version": new_packages[(eco, pkg)]}
                        for (eco, pkg) in sorted(new_packages)
                    ],
                    "last_scan_day": day,
                }
            }
            new_highest = max(self._state.highest_accepted_day, day)
            rec = self._make_record(ctx, 200, resp_body)
            self._store.persist_scan(
                deployment_id=deployment_id,
                packages=new_packages,
                scan_day=day,
                closed_intervals=closed_intervals,
                opened_intervals=opened_intervals,
                highest_day=new_highest,
                rec=rec,
            )

            dep.packages = new_packages
            dep.last_scan_day = day
            self._state.deployment_scan_history.setdefault(deployment_id, []).append(
                DeploymentScanEntry(scan_day=day, packages=dict(new_packages))
            )
            for iv in closed_intervals:
                iv.closed_day = day
                key = (deployment_id, iv.advisory_id)
                self._state.exposures.pop(key, None)
                self._state.open_interval_by_key.pop(key, None)
            for exp, iv in zip(opened_exps, opened_intervals):
                key = (deployment_id, exp.advisory_id)
                self._state.exposures[key] = exp
                self._state.exposure_history.append(iv)
                self._state.open_interval_by_key[key] = iv
            self._state.next_interval_id = next_id
            self._state.highest_accepted_day = new_highest
            self._state.idempotency[(caller.caller_id, ctx.idem_key)] = rec
            return (200, resp_body)

    async def get_deployment(
        self,
        deployment_id: str,
        auth_headers: list[str],
        query_items: list[tuple[str, str]] | None = None,
    ) -> ResponseTuple:
        async with self._lock:
            caller = self._authenticate(auth_headers)
            self._require_role(caller, ("team", "ops"))
            return (
                200,
                query_deployment(
                    self._state, caller, deployment_id, query_items or []
                ),
            )

    async def change_deployment(
        self,
        deployment_id: str,
        auth_headers: list[str],
        idem_headers: list[str],
        raw_body: bytes,
    ) -> ResponseTuple:
        async with self._lock:
            caller = self._authenticate(auth_headers)
            self._require_role(caller, ("ops",))
            dep = self._state.deployments.get(deployment_id)
            if dep is None:
                raise ApiError(404, "not_found", f"Deployment {deployment_id} not found")

            ctx, early = self._prepare_mutation(
                caller=caller,
                path=f"/deployments/{deployment_id}/changes",
                idem_headers=idem_headers,
                raw_body=raw_body,
                validator=validate_change_body,
            )
            if early is not None:
                return early
            assert ctx is not None

            day = ctx.parsed["day"]
            new_crit = (
                ctx.parsed["criticality"]
                if ctx.parsed["criticality"] is not None
                else dep.criticality
            )
            new_windows = (
                list(ctx.parsed["windows"])
                if ctx.parsed["windows"] is not None
                else list(dep.windows)
            )
            dep_payload = dep.to_dict()
            dep_payload["criticality"] = new_crit
            dep_payload["windows"] = list(new_windows)
            resp_body = {"deployment": dep_payload}
            new_highest = max(self._state.highest_accepted_day, day)
            rec = self._make_record(ctx, 200, resp_body)
            self._store.persist_deployment_change(
                deployment_id=deployment_id,
                effective_day=day,
                criticality=new_crit,
                windows=new_windows,
                highest_day=new_highest,
                rec=rec,
            )

            dep.criticality = new_crit
            dep.windows = new_windows
            self._state.deployment_meta_history.setdefault(deployment_id, []).append(
                DeploymentMetaEntry(
                    effective_day=day,
                    criticality=new_crit,
                    windows=list(new_windows),
                )
            )
            self._state.highest_accepted_day = new_highest
            self._state.idempotency[(caller.caller_id, ctx.idem_key)] = rec
            return (200, resp_body)

    # ------------------------------------------------------------------
    # §9 Exposures, §10 Plans, §11 Summary
    # ------------------------------------------------------------------
    async def list_exposures(
        self, auth_headers: list[str], query_items: list[tuple[str, str]]
    ) -> ResponseTuple:
        async with self._lock:
            caller = self._authenticate(auth_headers)
            self._require_role(caller, ("team", "ops"))
            return (200, query_exposures(self._state, caller, query_items))

    async def create_plan(
        self, auth_headers: list[str], idem_headers: list[str], raw_body: bytes
    ) -> ResponseTuple:
        async with self._lock:
            caller = self._authenticate(auth_headers)
            self._require_role(caller, ("ops",))
            ctx, early = self._prepare_mutation(
                caller=caller,
                path="/plans",
                idem_headers=idem_headers,
                raw_body=raw_body,
                validator=validate_plan_body,
            )
            if early is not None:
                return early
            assert ctx is not None

            day, slots = ctx.parsed["day"], ctx.parsed["slots"]
            if day in self._state.plans:
                return self._record_refusal(
                    ctx, 409, "already_planned", f"Plan for day {day} already exists"
                )

            view = PlanStateView(
                deployments=self._state.deployments,
                advisories=self._state.advisories,
                releases=self._state.releases,
                releases_by_package=self._state.releases_by_package,
                exposures=self._state.exposures,
                freezes_by_deployment=self._state.freezes_by_deployment,
                plans=self._state.plans,
            )
            plan = Plan(
                day=day, slots=slots, upgrades=compute_plan(view, day=day, slots=slots)
            )
            resp_body = {"plan": plan.to_dict()}
            new_highest = max(self._state.highest_accepted_day, day)
            rec = self._make_record(ctx, 201, resp_body)
            self._store.persist_plan(plan=plan, highest_day=new_highest, rec=rec)

            self._state.plans[day] = plan
            self._state.highest_accepted_day = new_highest
            self._state.idempotency[(caller.caller_id, ctx.idem_key)] = rec
            return (201, resp_body)

    async def get_summary(
        self,
        auth_headers: list[str],
        query_items: list[tuple[str, str]] | None = None,
    ) -> ResponseTuple:
        async with self._lock:
            caller = self._authenticate(auth_headers)
            self._require_role(caller, ("ops",))
            return (200, query_summary(self._state, query_items or []))
