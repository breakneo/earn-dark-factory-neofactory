"""Self-verifying state export and strict import validation (§13)."""

from __future__ import annotations

import hashlib
import hmac
from typing import Any

from app.models import (
    Advisory,
    Caller,
    Deployment,
    Exposure,
    IdempotencyRecord,
    Plan,
    Release,
    VersionRange,
    is_valid_id,
    is_valid_package,
    parse_version,
)
from app.state import StateSnapshot
from app.validation import (
    MAX_SQLITE_INT,
    canonical_json,
    fail_validation,
    is_strict_int,
)

EXPORT_FORMAT = "exposure-stage1-export-v1"
EXPORT_CHECKSUM_PREFIX = "exposure-s1-v1:"


def _export_checksum(data: dict[str, Any]) -> str:
    payload = (EXPORT_CHECKSUM_PREFIX + canonical_json(data)).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def build_export_document(state: StateSnapshot) -> dict[str, Any]:
    """Serialize complete service state into a self-verifying export document (§13)."""
    data: dict[str, Any] = {
        "highest_accepted_day": state.highest_accepted_day,
        "teams": sorted(state.teams),
        "active_tokens": {
            tok: state.active_tokens[tok].caller_id
            for tok in sorted(state.active_tokens)
        },
        "used_tokens": sorted(state.used_tokens),
        "deployments": [
            {
                "deployment_id": dep.deployment_id,
                "team_id": dep.team_id,
                "criticality": dep.criticality,
                "windows": list(dep.windows),
                "packages": [
                    {"package": pkg, "version": dep.packages[pkg]}
                    for pkg in sorted(dep.packages)
                ],
                "last_scan_day": dep.last_scan_day,
            }
            for dep in (state.deployments[k] for k in sorted(state.deployments))
        ],
        "releases": [
            rel.to_dict()
            for rel in (state.releases[k] for k in sorted(state.releases))
        ],
        "advisories": [
            adv.to_dict()
            for adv in (state.advisories[k] for k in sorted(state.advisories))
        ],
        "exposures": [
            {
                "deployment_id": exp.deployment_id,
                "advisory_id": exp.advisory_id,
                "opened_day": exp.opened_day,
                "fix_by": exp.fix_by,
            }
            for exp in (state.exposures[k] for k in sorted(state.exposures))
        ],
        "plans": [state.plans[day].to_dict() for day in sorted(state.plans)],
        "idempotency_records": [
            {
                "caller_id": rec.caller_id,
                "idempotency_key": rec.idempotency_key,
                "method": rec.method,
                "path": rec.path,
                "request_body_canonical": rec.request_body_canonical,
                "status_code": rec.status_code,
                "response_body": rec.response_body,
            }
            for rec in (state.idempotency[k] for k in sorted(state.idempotency))
        ],
    }
    return {
        "format": EXPORT_FORMAT,
        "checksum": _export_checksum(data),
        "data": data,
    }


def _valid_day(value: Any) -> bool:
    return is_strict_int(value) and 0 <= value <= MAX_SQLITE_INT


def parse_and_validate_export_document(doc: dict[str, Any]) -> StateSnapshot:
    """Strictly validate an import document produced by GET /_test/export (§13)."""
    if set(doc.keys()) != {"format", "checksum", "data"}:
        raise fail_validation("Invalid export document structure")
    if doc["format"] != EXPORT_FORMAT:
        raise fail_validation("Unsupported export format")
    checksum, data = doc["checksum"], doc["data"]
    if not isinstance(checksum, str) or not isinstance(data, dict):
        raise fail_validation("Invalid export checksum or data")

    if not hmac.compare_digest(checksum, _export_checksum(data)):
        raise fail_validation("Export document integrity check failed")

    expected_keys = {
        "highest_accepted_day",
        "teams",
        "active_tokens",
        "used_tokens",
        "deployments",
        "releases",
        "advisories",
        "exposures",
        "plans",
        "idempotency_records",
    }
    if set(data.keys()) != expected_keys:
        raise fail_validation("Export data keys mismatch")

    highest_day = data["highest_accepted_day"]
    if not _valid_day(highest_day):
        raise fail_validation("Invalid highest_accepted_day")

    teams = _parse_teams(data["teams"])
    used_tokens = _parse_used_tokens(data["used_tokens"])
    active_tokens = _parse_active_tokens(data["active_tokens"], used_tokens, teams)
    releases = _parse_releases(data["releases"])
    deployments = _parse_deployments(data["deployments"], teams, releases)
    advisories = _parse_advisories(data["advisories"])
    exposures = _parse_exposures(data["exposures"], deployments, advisories)
    plans = _parse_plans(data["plans"])
    idempotency = _parse_idempotency(data["idempotency_records"])

    snapshot = StateSnapshot(
        highest_accepted_day=highest_day,
        teams=teams,
        active_tokens=active_tokens,
        used_tokens=used_tokens,
        deployments=deployments,
        releases=releases,
        advisories=advisories,
        exposures=exposures,
        plans=plans,
        idempotency=idempotency,
    )
    snapshot.rebuild_indexes()
    return snapshot


def _parse_teams(raw: Any) -> set[str]:
    if not isinstance(raw, list):
        raise fail_validation("Invalid teams list")
    teams: set[str] = set()
    for tid in raw:
        if not is_valid_id(tid) or tid in teams:
            raise fail_validation("Invalid or duplicate team_id in export")
        teams.add(tid)
    return teams


def _parse_used_tokens(raw: Any) -> set[str]:
    if not isinstance(raw, list):
        raise fail_validation("Invalid used_tokens list")
    tokens: set[str] = set()
    for tok in raw:
        if not isinstance(tok, str) or len(tok) == 0 or tok in tokens:
            raise fail_validation("Invalid or duplicate token in used_tokens")
        tokens.add(tok)
    return tokens


def _parse_active_tokens(
    raw: Any, used_tokens: set[str], teams: set[str]
) -> dict[str, Caller]:
    if not isinstance(raw, dict):
        raise fail_validation("Invalid active_tokens map")
    active: dict[str, Caller] = {}
    seen_callers: set[str] = set()
    for tok, cid in raw.items():
        if not isinstance(tok, str) or tok not in used_tokens or not isinstance(cid, str):
            raise fail_validation("Invalid active_tokens entry")
        if cid in seen_callers:
            raise fail_validation("Duplicate caller in active_tokens")
        try:
            caller = Caller.from_caller_id(cid)
        except ValueError as exc:
            raise fail_validation("Invalid caller_id in active_tokens") from exc
        if caller.role == "team":
            if caller.team_id not in teams:
                raise fail_validation("Team token references unknown team")
        elif caller.role not in ("feed", "scanner", "ops"):
            raise fail_validation("Unknown role in active_tokens")
        seen_callers.add(cid)
        active[tok] = caller
    return active


def _parse_releases(raw: Any) -> dict[tuple[str, str], Release]:
    if not isinstance(raw, list):
        raise fail_validation("Invalid releases list")
    releases: dict[tuple[str, str], Release] = {}
    for item in raw:
        if not isinstance(item, dict) or set(item.keys()) != {"package", "version", "day"}:
            raise fail_validation("Invalid release entry")
        pkg, ver, rday = item["package"], item["version"], item["day"]
        vt = parse_version(ver)
        if not is_valid_package(pkg) or vt is None or not _valid_day(rday):
            raise fail_validation("Invalid release fields")
        if (pkg, ver) in releases:
            raise fail_validation("Duplicate release in export")
        releases[(pkg, ver)] = Release(package=pkg, version=ver, version_tuple=vt, day=rday)
    return releases


def _parse_deployments(
    raw: Any, teams: set[str], releases: dict[tuple[str, str], Release]
) -> dict[str, Deployment]:
    if not isinstance(raw, list):
        raise fail_validation("Invalid deployments list")
    deployments: dict[str, Deployment] = {}
    dep_keys = {"deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day"}
    for item in raw:
        if not isinstance(item, dict) or set(item.keys()) != dep_keys:
            raise fail_validation("Invalid deployment entry")
        did, tid, crit = item["deployment_id"], item["team_id"], item["criticality"]
        if not is_valid_id(did) or did in deployments or tid not in teams:
            raise fail_validation("Invalid deployment_id or team_id")
        if not is_strict_int(crit) or not (1 <= crit <= 5):
            raise fail_validation("Invalid deployment criticality")
        windows = item["windows"]
        if (
            not isinstance(windows, list)
            or not windows
            or len(set(windows)) != len(windows)
            or not all(is_strict_int(w) and 0 <= w <= 6 for w in windows)
        ):
            raise fail_validation("Invalid deployment windows")
        lsd = item["last_scan_day"]
        if lsd is not None and not _valid_day(lsd):
            raise fail_validation("Invalid last_scan_day")
        raw_pkgs = item["packages"]
        if not isinstance(raw_pkgs, list):
            raise fail_validation("Invalid deployment packages")
        pkgs: dict[str, str] = {}
        for pitem in raw_pkgs:
            if not isinstance(pitem, dict) or set(pitem.keys()) != {"package", "version"}:
                raise fail_validation("Invalid deployment package entry")
            pkg, ver = pitem["package"], pitem["version"]
            if not is_valid_package(pkg) or parse_version(ver) is None or pkg in pkgs:
                raise fail_validation("Invalid or duplicate deployment package")
            if (pkg, ver) not in releases:
                raise fail_validation("Deployment package references unknown release")
            pkgs[pkg] = ver
        deployments[did] = Deployment(
            deployment_id=did,
            team_id=tid,
            criticality=crit,
            windows=list(windows),
            packages=pkgs,
            last_scan_day=lsd,
        )
    return deployments


def _parse_advisories(raw: Any) -> dict[str, Advisory]:
    if not isinstance(raw, list):
        raise fail_validation("Invalid advisories list")
    advisories: dict[str, Advisory] = {}
    adv_keys = {
        "advisory_id", "package", "ranges", "severity",
        "likelihood", "published_day", "exploited_day",
    }
    for item in raw:
        if not isinstance(item, dict) or set(item.keys()) != adv_keys:
            raise fail_validation("Invalid advisory entry")
        aid, pkg = item["advisory_id"], item["package"]
        if not is_valid_id(aid) or aid in advisories or not is_valid_package(pkg):
            raise fail_validation("Invalid advisory_id or package")
        raw_ranges = item["ranges"]
        if not isinstance(raw_ranges, list) or not (1 <= len(raw_ranges) <= 10):
            raise fail_validation("Invalid advisory ranges")
        parsed_ranges: list[VersionRange] = []
        for ritem in raw_ranges:
            if not isinstance(ritem, dict) or set(ritem.keys()) != {"introduced", "fixed"}:
                raise fail_validation("Invalid advisory range entry")
            intro, fixed = ritem["introduced"], ritem["fixed"]
            if intro is not None and parse_version(intro) is None:
                raise fail_validation("Invalid introduced version")
            if fixed is not None and parse_version(fixed) is None:
                raise fail_validation("Invalid fixed version")
            vr = VersionRange.from_raw(intro, fixed)
            if (
                vr.introduced_tuple is not None
                and vr.fixed_tuple is not None
                and vr.introduced_tuple >= vr.fixed_tuple
            ):
                raise fail_validation("Invalid advisory range bounds")
            parsed_ranges.append(vr)
        sev, lik = item["severity"], item["likelihood"]
        pday, eday = item["published_day"], item["exploited_day"]
        if not is_strict_int(sev) or not (0 <= sev <= 100):
            raise fail_validation("Invalid advisory severity")
        if not is_strict_int(lik) or not (0 <= lik <= 1000):
            raise fail_validation("Invalid advisory likelihood")
        if not _valid_day(pday) or (eday is not None and not _valid_day(eday)):
            raise fail_validation("Invalid advisory days")
        advisories[aid] = Advisory(
            advisory_id=aid,
            package=pkg,
            ranges=parsed_ranges,
            severity=sev,
            likelihood=lik,
            published_day=pday,
            exploited_day=eday,
        )
    return advisories


def _parse_exposures(
    raw: Any,
    deployments: dict[str, Deployment],
    advisories: dict[str, Advisory],
) -> dict[tuple[str, str], Exposure]:
    if not isinstance(raw, list):
        raise fail_validation("Invalid exposures list")
    exposures: dict[tuple[str, str], Exposure] = {}
    exp_keys = {"deployment_id", "advisory_id", "opened_day", "fix_by"}
    for item in raw:
        if not isinstance(item, dict) or set(item.keys()) != exp_keys:
            raise fail_validation("Invalid exposure entry")
        did, aid = item["deployment_id"], item["advisory_id"]
        oday, fby = item["opened_day"], item["fix_by"]
        if did not in deployments or aid not in advisories or (did, aid) in exposures:
            raise fail_validation("Invalid exposure reference")
        if not _valid_day(oday) or not _valid_day(fby):
            raise fail_validation("Invalid exposure days")
        exposures[(did, aid)] = Exposure(
            deployment_id=did, advisory_id=aid, opened_day=oday, fix_by=fby
        )
    return exposures


def _parse_plans(raw: Any) -> dict[int, Plan]:
    if not isinstance(raw, list):
        raise fail_validation("Invalid plans list")
    plans: dict[int, Plan] = {}
    for item in raw:
        if not isinstance(item, dict) or set(item.keys()) != {"day", "slots", "upgrades"}:
            raise fail_validation("Invalid plan entry")
        pday, slots, upgrades = item["day"], item["slots"], item["upgrades"]
        if not _valid_day(pday) or pday in plans:
            raise fail_validation("Invalid or duplicate plan day")
        if not is_strict_int(slots) or not (0 <= slots <= 1000):
            raise fail_validation("Invalid plan slots")
        if not isinstance(upgrades, list):
            raise fail_validation("Invalid plan upgrades")
        clean_upgrades: list[dict[str, str]] = []
        for up in upgrades:
            if not isinstance(up, dict) or set(up.keys()) != {
                "deployment_id", "package", "version"
            }:
                raise fail_validation("Invalid plan upgrade entry")
            if (
                not is_valid_id(up["deployment_id"])
                or not is_valid_package(up["package"])
                or parse_version(up["version"]) is None
            ):
                raise fail_validation("Invalid plan upgrade fields")
            clean_upgrades.append(
                {
                    "deployment_id": up["deployment_id"],
                    "package": up["package"],
                    "version": up["version"],
                }
            )
        plans[pday] = Plan(day=pday, slots=slots, upgrades=clean_upgrades)
    return plans


def _parse_idempotency(raw: Any) -> dict[tuple[str, str], IdempotencyRecord]:
    if not isinstance(raw, list):
        raise fail_validation("Invalid idempotency_records list")
    records: dict[tuple[str, str], IdempotencyRecord] = {}
    idem_keys = {
        "caller_id", "idempotency_key", "method", "path",
        "request_body_canonical", "status_code", "response_body",
    }
    for item in raw:
        if not isinstance(item, dict) or set(item.keys()) != idem_keys:
            raise fail_validation("Invalid idempotency record entry")
        cid, ikey = item["caller_id"], item["idempotency_key"]
        method, path = item["method"], item["path"]
        req_c, status_c, resp_b = (
            item["request_body_canonical"],
            item["status_code"],
            item["response_body"],
        )
        if (
            not isinstance(cid, str)
            or not isinstance(ikey, str)
            or not (1 <= len(ikey) <= 200)
            or not isinstance(method, str)
            or not isinstance(path, str)
            or not isinstance(req_c, str)
            or not is_strict_int(status_c)
            or not isinstance(resp_b, dict)
            or (cid, ikey) in records
        ):
            raise fail_validation("Invalid idempotency record fields")
        records[(cid, ikey)] = IdempotencyRecord(
            caller_id=cid,
            idempotency_key=ikey,
            method=method,
            path=path,
            request_body_canonical=req_c,
            status_code=status_c,
            response_body=resp_b,
        )
    return records
