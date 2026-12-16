"""Strict JSON parsing and request/query/header validation (Stage 4)."""

from __future__ import annotations

import json
import re
from typing import Any

from app.errors import ApiError
from app.models import (
    PackageKey,
    Requirement,
    VersionRange,
    is_valid_id,
    is_valid_package,
)
from app.versions import ParsedVersion, is_valid_ecosystem, parse_ecosystem_version

INT_QUERY_RE = re.compile(r"\A-?[0-9]+\Z", re.ASCII)
MAX_SQLITE_INT = (1 << 63) - 1


def fail_validation(message: str) -> ApiError:
    return ApiError(422, "validation_failed", message)


def is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _reject_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant: {token}")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def parse_json_object(raw_body: bytes) -> dict[str, Any]:
    """Decode strict JSON object, rejecting NaN/Infinity, duplicate keys, and non-objects."""
    if not raw_body:
        raise fail_validation("Request body must be a JSON object")
    try:
        text = raw_body.decode("utf-8")
        data = json.loads(
            text,
            parse_constant=_reject_constant,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except (UnicodeDecodeError, ValueError, TypeError) as exc:
        raise fail_validation(f"Malformed JSON body: {exc}") from exc
    if not isinstance(data, dict):
        raise fail_validation("Request body must be a JSON object")
    return data


def _require_keys(
    obj: Any, required: set[str], optional: set[str], label: str
) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise fail_validation(f"{label} must be an object")
    actual = set(obj.keys())
    extra = actual - (required | optional)
    if extra:
        raise fail_validation(f"Unexpected field(s) in {label}: {sorted(extra)}")
    missing = required - actual
    if missing:
        raise fail_validation(f"Missing required field(s) in {label}: {sorted(missing)}")
    return obj


def _require_exact_keys(obj: Any, expected: set[str], label: str) -> dict[str, Any]:
    return _require_keys(obj, expected, set(), label)


def _validate_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or len(value) == 0:
        raise fail_validation(f"{field_name} must be a non-empty string")
    return value


def _validate_day(value: Any, field_name: str = "day") -> int:
    if not is_strict_int(value) or value < 0 or value > MAX_SQLITE_INT:
        raise fail_validation(f"{field_name} must be a non-negative integer")
    return value


def _validate_criticality(value: Any) -> int:
    if not is_strict_int(value) or not (1 <= value <= 5):
        raise fail_validation("criticality must be an integer from 1 to 5")
    return value


def _validate_windows(value: Any) -> list[int]:
    if not isinstance(value, list) or len(value) == 0:
        raise fail_validation("windows must be a non-empty list of integers from 0 to 6")
    seen: set[int] = set()
    result: list[int] = []
    for item in value:
        if not is_strict_int(item) or not (0 <= item <= 6):
            raise fail_validation("Each window must be an integer from 0 to 6")
        if item in seen:
            raise fail_validation("windows must contain distinct integers")
        seen.add(item)
        result.append(item)
    return result


def _validate_optional_ecosystem(obj: dict[str, Any]) -> str:
    if "ecosystem" not in obj:
        return "plain"
    eco = obj["ecosystem"]
    if not is_valid_ecosystem(eco):
        raise fail_validation(f"Invalid ecosystem: {eco!r}")
    return eco


def _validate_version(
    ecosystem: str, value: Any, field_name: str = "version"
) -> tuple[str, ParsedVersion]:
    parsed = parse_ecosystem_version(ecosystem, value)
    if parsed is None:
        raise fail_validation(f"{field_name} is not a valid {ecosystem} version")
    return value, parsed


def _validate_range(ecosystem: str, raw: Any) -> VersionRange:
    obj = _require_exact_keys(raw, {"introduced", "fixed"}, "range")
    intro, fixed = obj["introduced"], obj["fixed"]
    intro_p = None
    fixed_p = None
    if intro is not None:
        intro, intro_p = _validate_version(ecosystem, intro, "introduced")
    if fixed is not None:
        fixed, fixed_p = _validate_version(ecosystem, fixed, "fixed")
    if intro_p is not None and fixed_p is not None and intro_p >= fixed_p:
        raise fail_validation("range.introduced must be older than range.fixed")
    return VersionRange(
        introduced=intro,
        fixed=fixed,
        introduced_parsed=intro_p,
        fixed_parsed=fixed_p,
    )


def _validate_ranges_list(ecosystem: str, raw: Any) -> list[VersionRange]:
    if not isinstance(raw, list) or not (1 <= len(raw) <= 10):
        raise fail_validation("ranges must contain 1 to 10 range objects")
    return [_validate_range(ecosystem, r) for r in raw]


def _validate_severity(value: Any) -> int:
    if not is_strict_int(value) or not (0 <= value <= 100):
        raise fail_validation("severity must be an integer from 0 to 100")
    return value


def _validate_requires(
    ecosystem: str, own_package: str, raw: Any
) -> list[Requirement]:
    if not isinstance(raw, list) or len(raw) > 10:
        raise fail_validation("requires must be a list of at most 10 requirements")
    seen: set[str] = set()
    result: list[Requirement] = []
    for item in raw:
        obj = _require_exact_keys(item, {"package", "range"}, "requirement")
        req_pkg = obj["package"]
        if not is_valid_package(req_pkg):
            raise fail_validation("Invalid required package name")
        if req_pkg == own_package:
            raise fail_validation("A release cannot require its own package")
        if req_pkg in seen:
            raise fail_validation(f"Duplicate required package: {req_pkg}")
        rng = _validate_range(ecosystem, obj["range"])
        seen.add(req_pkg)
        result.append(Requirement(package=req_pkg, range=rng))
    return result


def validate_idempotency_key(values: list[str]) -> str:
    if len(values) != 1:
        raise fail_validation("Idempotency-Key header is required")
    key = values[0]
    if not (1 <= len(key) <= 200):
        raise fail_validation("Idempotency-Key must be 1 to 200 characters")
    return key


def validate_reset_body(data: dict[str, Any]) -> dict[str, Any]:
    _require_exact_keys(
        data,
        {"teams", "deployments", "feed_token", "scanner_token", "ops_token"},
        "reset body",
    )
    feed_token = _validate_non_empty_str(data["feed_token"], "feed_token")
    scanner_token = _validate_non_empty_str(data["scanner_token"], "scanner_token")
    ops_token = _validate_non_empty_str(data["ops_token"], "ops_token")

    used_tokens: set[str] = set()
    for name, tok in (("feed_token", feed_token), ("scanner_token", scanner_token), ("ops_token", ops_token)):
        if tok in used_tokens:
            raise fail_validation(f"Duplicate token for {name}")
        used_tokens.add(tok)

    raw_teams = data["teams"]
    if not isinstance(raw_teams, list):
        raise fail_validation("teams must be a list")
    teams: list[dict[str, str]] = []
    team_ids: set[str] = set()
    for item in raw_teams:
        obj = _require_exact_keys(item, {"team_id", "token"}, "team")
        tid = obj["team_id"]
        if not is_valid_id(tid) or tid in team_ids:
            raise fail_validation("Invalid or duplicate team_id")
        tok = _validate_non_empty_str(obj["token"], "team token")
        if tok in used_tokens:
            raise fail_validation("Duplicate token in teams")
        team_ids.add(tid)
        used_tokens.add(tok)
        teams.append({"team_id": tid, "token": tok})

    raw_deps = data["deployments"]
    if not isinstance(raw_deps, list):
        raise fail_validation("deployments must be a list")
    deployments: list[dict[str, Any]] = []
    dep_ids: set[str] = set()
    for item in raw_deps:
        obj = _require_exact_keys(item, {"deployment_id", "team_id", "criticality", "windows"}, "deployment")
        did, tid = obj["deployment_id"], obj["team_id"]
        if not is_valid_id(did) or did in dep_ids:
            raise fail_validation("Invalid or duplicate deployment_id")
        if not is_valid_id(tid) or tid not in team_ids:
            raise fail_validation(f"Deployment {did} references unknown team_id")
        crit = _validate_criticality(obj["criticality"])
        windows = _validate_windows(obj["windows"])
        dep_ids.add(did)
        deployments.append({"deployment_id": did, "team_id": tid, "criticality": crit, "windows": windows})

    return {
        "teams": teams,
        "deployments": deployments,
        "feed_token": feed_token,
        "scanner_token": scanner_token,
        "ops_token": ops_token,
    }


def validate_token_body(data: dict[str, Any]) -> dict[str, Any]:
    keys = set(data.keys())
    if ("role" in keys) == ("team_id" in keys):
        raise fail_validation("Body must specify exactly one of role or team_id")
    if "role" in keys:
        _require_exact_keys(data, {"role", "token", "day"}, "token body")
        role = data["role"]
        if role not in ("feed", "scanner"):
            raise fail_validation("role must be 'feed' or 'scanner'")
        return {"role": role, "team_id": None, "token": _validate_non_empty_str(data["token"], "token"), "day": _validate_day(data["day"])}
    _require_exact_keys(data, {"team_id", "token", "day"}, "token body")
    tid = data["team_id"]
    if not is_valid_id(tid):
        raise fail_validation("Invalid team_id")
    return {"role": None, "team_id": tid, "token": _validate_non_empty_str(data["token"], "token"), "day": _validate_day(data["day"])}


def validate_release_body(data: dict[str, Any]) -> dict[str, Any]:
    _require_keys(data, {"package", "version", "day"}, {"ecosystem", "requires"}, "release body")
    eco = _validate_optional_ecosystem(data)
    pkg = data["package"]
    if not is_valid_package(pkg):
        raise fail_validation("Invalid package name")
    ver, parsed = _validate_version(eco, data["version"])
    day = _validate_day(data["day"])
    reqs = _validate_requires(eco, pkg, data["requires"]) if "requires" in data else []
    return {"ecosystem": eco, "package": pkg, "version": ver, "parsed": parsed, "day": day, "requires": reqs}


def validate_yank_body(data: dict[str, Any]) -> dict[str, Any]:
    _require_keys(data, {"package", "version", "day"}, {"ecosystem"}, "yank body")
    eco = _validate_optional_ecosystem(data)
    pkg = data["package"]
    if not is_valid_package(pkg):
        raise fail_validation("Invalid package name")
    ver, parsed = _validate_version(eco, data["version"])
    return {"ecosystem": eco, "package": pkg, "version": ver, "parsed": parsed, "day": _validate_day(data["day"])}


def validate_freeze_body(data: dict[str, Any]) -> dict[str, Any]:
    _require_exact_keys(data, {"deployment_id", "from", "until", "day"}, "freeze body")
    did = data["deployment_id"]
    if not is_valid_id(did):
        raise fail_validation("Invalid deployment_id")
    day = _validate_day(data["day"], "day")
    from_day = _validate_day(data["from"], "from")
    until_day = _validate_day(data["until"], "until")
    if from_day < day or until_day < from_day:
        raise fail_validation("Freeze requires day <= from <= until")
    return {"deployment_id": did, "from_day": from_day, "until_day": until_day, "day": day}


def validate_acceptance_body(data: dict[str, Any]) -> dict[str, Any]:
    _require_exact_keys(data, {"deployment_id", "advisory_id", "until", "day"}, "acceptance body")
    did, aid = data["deployment_id"], data["advisory_id"]
    if not is_valid_id(did):
        raise fail_validation("Invalid deployment_id")
    if not is_valid_id(aid):
        raise fail_validation("Invalid advisory_id")
    day = _validate_day(data["day"], "day")
    until = _validate_day(data["until"], "until")
    if until < day:
        raise fail_validation("until must be at least day")
    return {"deployment_id": did, "advisory_id": aid, "until_day": until, "day": day}


def validate_advisory_body(data: dict[str, Any]) -> dict[str, Any]:
    _require_keys(data, {"advisory_id", "package", "ranges", "severity", "likelihood", "day"}, {"ecosystem"}, "advisory body")
    eco = _validate_optional_ecosystem(data)
    aid, pkg = data["advisory_id"], data["package"]
    if not is_valid_id(aid):
        raise fail_validation("Invalid advisory_id")
    if not is_valid_package(pkg):
        raise fail_validation("Invalid package name")
    ranges = _validate_ranges_list(eco, data["ranges"])
    severity = _validate_severity(data["severity"])
    likelihood = data["likelihood"]
    if not is_strict_int(likelihood) or not (0 <= likelihood <= 1000):
        raise fail_validation("likelihood must be an integer from 0 to 1000")
    return {
        "advisory_id": aid,
        "ecosystem": eco,
        "package": pkg,
        "ranges": ranges,
        "severity": severity,
        "likelihood": likelihood,
        "day": _validate_day(data["day"]),
    }


def make_amendment_validator(ecosystem: str):
    def _validate(data: dict[str, Any]) -> dict[str, Any]:
        keys = set(data.keys())
        extra = keys - {"day", "ranges", "severity"}
        if extra:
            raise fail_validation(f"Unexpected field(s) in amendment body: {sorted(extra)}")
        if "day" not in keys:
            raise fail_validation("Missing required field: day")
        if "ranges" not in keys and "severity" not in keys:
            raise fail_validation("Amendment must include ranges and/or severity")
        day = _validate_day(data["day"])
        ranges = _validate_ranges_list(ecosystem, data["ranges"]) if "ranges" in keys else None
        severity = _validate_severity(data["severity"]) if "severity" in keys else None
        return {"day": day, "ranges": ranges, "severity": severity}
    return _validate


def validate_withdrawal_body(data: dict[str, Any]) -> dict[str, Any]:
    _require_exact_keys(data, {"day"}, "withdrawal body")
    return {"day": _validate_day(data["day"])}


def validate_exploited_body(data: dict[str, Any]) -> dict[str, Any]:
    _require_keys(data, {"day"}, {"since"}, "exploited body")
    day = _validate_day(data["day"])
    since: int | None = None
    if "since" in data:
        raw_since = data["since"]
        if not is_strict_int(raw_since) or raw_since < 0 or raw_since > day:
            raise fail_validation("since must be an integer from 0 to day")
        since = raw_since
    return {"day": day, "since": since}


def validate_scan_body(data: dict[str, Any]) -> dict[str, Any]:
    _require_exact_keys(data, {"day", "packages"}, "scan body")
    day = _validate_day(data["day"])
    raw_pkgs = data["packages"]
    if not isinstance(raw_pkgs, list):
        raise fail_validation("packages must be a list")
    packages: dict[PackageKey, tuple[str, ParsedVersion]] = {}
    for item in raw_pkgs:
        obj = _require_keys(item, {"package", "version"}, {"ecosystem"}, "scan package")
        eco = _validate_optional_ecosystem(obj)
        pkg = obj["package"]
        if not is_valid_package(pkg):
            raise fail_validation("Invalid package name")
        key = (eco, pkg)
        if key in packages:
            raise fail_validation(f"Duplicate package in scan: {eco} {pkg}")
        ver, parsed = _validate_version(eco, obj["version"])
        packages[key] = (ver, parsed)
    return {"day": day, "packages": packages}


def validate_change_body(data: dict[str, Any]) -> dict[str, Any]:
    keys = set(data.keys())
    extra = keys - {"day", "criticality", "windows"}
    if extra:
        raise fail_validation(f"Unexpected field(s) in change body: {sorted(extra)}")
    if "day" not in keys:
        raise fail_validation("Missing required field: day")
    if "criticality" not in keys and "windows" not in keys:
        raise fail_validation("Change must include criticality and/or windows")
    day = _validate_day(data["day"])
    criticality = _validate_criticality(data["criticality"]) if "criticality" in keys else None
    windows = _validate_windows(data["windows"]) if "windows" in keys else None
    return {"day": day, "criticality": criticality, "windows": windows}


def validate_plan_body(data: dict[str, Any]) -> dict[str, Any]:
    _require_exact_keys(data, {"day", "slots"}, "plan body")
    day = _validate_day(data["day"])
    slots = data["slots"]
    if not is_strict_int(slots) or not (0 <= slots <= 1000):
        raise fail_validation("slots must be an integer from 0 to 1000")
    return {"day": day, "slots": slots}


def validate_as_of_only_query(query_items: list[tuple[str, str]]) -> str | None:
    raw_as_of: str | None = None
    seen = False
    for key, val in query_items:
        if key != "as_of":
            raise fail_validation(f"Unknown query parameter: {key}")
        if seen:
            raise fail_validation("Duplicate query parameter: as_of")
        seen = True
        raw_as_of = val
    return raw_as_of


def validate_summary_query(
    query_items: list[tuple[str, str]],
) -> tuple[str | None, str | None]:
    params: dict[str, str] = {}
    for key, val in query_items:
        if key not in ("as_of", "known"):
            raise fail_validation(f"Unknown query parameter: {key}")
        if key in params:
            raise fail_validation(f"Duplicate query parameter: {key}")
        params[key] = val
    return params.get("as_of"), params.get("known")


def validate_exposures_query(
    query_items: list[tuple[str, str]],
) -> tuple[str | None, str | None, int, tuple[str, str] | None, str | None, str | None]:
    """Parse GET /exposures query parameters (`as_of` and `known` range-checked after limit/after)."""
    params: dict[str, str] = {}
    allowed = {"deployment_id", "ecosystem", "limit", "after", "as_of", "known"}
    for key, val in query_items:
        if key not in allowed:
            raise fail_validation(f"Unknown query parameter: {key}")
        if key in params:
            raise fail_validation(f"Duplicate query parameter: {key}")
        params[key] = val

    deployment_id = params.get("deployment_id")

    ecosystem: str | None = None
    if "ecosystem" in params:
        if not is_valid_ecosystem(params["ecosystem"]):
            raise fail_validation(f"Invalid ecosystem: {params['ecosystem']!r}")
        ecosystem = params["ecosystem"]

    limit = 100
    if "limit" in params:
        raw_limit = params["limit"]
        if INT_QUERY_RE.fullmatch(raw_limit) is None or not (1 <= int(raw_limit) <= 500):
            raise fail_validation("limit must be an integer from 1 to 500")
        limit = int(raw_limit)

    after: tuple[str, str] | None = None
    if "after" in params:
        parts = params["after"].split("/")
        if len(parts) != 2 or not is_valid_id(parts[0]) or not is_valid_id(parts[1]):
            raise fail_validation("after must be '<deployment_id>/<advisory_id>'")
        after = (parts[0], parts[1])

    return deployment_id, ecosystem, limit, after, params.get("as_of"), params.get("known")
