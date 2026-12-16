"""Strict JSON parsing and request/query/header validation (Stage 3)."""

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
    intro = obj["introduced"]
    fixed = obj["fixed"]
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
    """Validate required Idempotency-Key header (1..200 characters, single header)."""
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
    for token_name, token_val in (
        ("feed_token", feed_token),
        ("scanner_token", scanner_token),
        ("ops_token", ops_token),
    ):
        if token_val in used_tokens:
            raise fail_validation(f"Duplicate token for {token_name}")
        used_tokens.add(token_val)

    raw_teams = data["teams"]
    if not isinstance(raw_teams, list):
        raise fail_validation("teams must be a list")
    teams: list[dict[str, str]] = []
    team_ids: set[str] = set()
    for item in raw_teams:
        obj = _require_exact_keys(item, {"team_id", "token"}, "team")
        tid = obj["team_id"]
        if not is_valid_id(tid):
            raise fail_validation("Invalid team_id")
        if tid in team_ids:
            raise fail_validation(f"Duplicate team_id: {tid}")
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
        obj = _require_exact_keys(
            item,
            {"deployment_id", "team_id", "criticality", "windows"},
            "deployment",
        )
        did = obj["deployment_id"]
        if not is_valid_id(did):
            raise fail_validation("Invalid deployment_id")
        if did in dep_ids:
            raise fail_validation(f"Duplicate deployment_id: {did}")
        tid = obj["team_id"]
        if not is_valid_id(tid) or tid not in team_ids:
            raise fail_validation(f"Deployment {did} references unknown team_id")
        crit = _validate_criticality(obj["criticality"])
        windows = _validate_windows(obj["windows"])
        dep_ids.add(did)
        deployments.append(
            {
                "deployment_id": did,
                "team_id": tid,
                "criticality": crit,
                "windows": windows,
            }
        )

    return {
        "teams": teams,
        "deployments": deployments,
        "feed_token": feed_token,
        "scanner_token": scanner_token,
        "ops_token": ops_token,
    }


def validate_token_body(data: dict[str, Any]) -> dict[str, Any]:
    keys = set(data.keys())
    has_role = "role" in keys
    has_team = "team_id" in keys
    if has_role == has_team:
        raise fail_validation("Body must specify exactly one of role or team_id")
    if has_role:
        _require_exact_keys(data, {"role", "token", "day"}, "token body")
        role = data["role"]
        if role not in ("feed", "scanner"):
            raise fail_validation("role must be 'feed' or 'scanner'")
        token = _validate_non_empty_str(data["token"], "token")
        day = _validate_day(data["day"])
        return {"role": role, "team_id": None, "token": token, "day": day}

    _require_exact_keys(data, {"team_id", "token", "day"}, "token body")
    team_id = data["team_id"]
    if not is_valid_id(team_id):
        raise fail_validation("Invalid team_id")
    token = _validate_non_empty_str(data["token"], "token")
    day = _validate_day(data["day"])
    return {"role": None, "team_id": team_id, "token": token, "day": day}


def validate_release_body(data: dict[str, Any]) -> dict[str, Any]:
    _require_keys(
        data, {"package", "version", "day"}, {"ecosystem", "requires"}, "release body"
    )
    ecosystem = _validate_optional_ecosystem(data)
    package = data["package"]
    if not is_valid_package(package):
        raise fail_validation("Invalid package name")
    version, parsed = _validate_version(ecosystem, data["version"])
    day = _validate_day(data["day"])
    requires = (
        _validate_requires(ecosystem, package, data["requires"])
        if "requires" in data
        else []
    )
    return {
        "ecosystem": ecosystem,
        "package": package,
        "version": version,
        "parsed": parsed,
        "day": day,
        "requires": requires,
    }


def validate_yank_body(data: dict[str, Any]) -> dict[str, Any]:
    _require_keys(data, {"package", "version", "day"}, {"ecosystem"}, "yank body")
    ecosystem = _validate_optional_ecosystem(data)
    package = data["package"]
    if not is_valid_package(package):
        raise fail_validation("Invalid package name")
    version, parsed = _validate_version(ecosystem, data["version"])
    day = _validate_day(data["day"])
    return {
        "ecosystem": ecosystem,
        "package": package,
        "version": version,
        "parsed": parsed,
        "day": day,
    }


def validate_freeze_body(data: dict[str, Any]) -> dict[str, Any]:
    _require_exact_keys(data, {"deployment_id", "from", "until", "day"}, "freeze body")
    deployment_id = data["deployment_id"]
    if not is_valid_id(deployment_id):
        raise fail_validation("Invalid deployment_id")
    day = _validate_day(data["day"], "day")
    from_day = _validate_day(data["from"], "from")
    until_day = _validate_day(data["until"], "until")
    if from_day < day:
        raise fail_validation("from must be at least day")
    if until_day < from_day:
        raise fail_validation("until must be at least from")
    return {
        "deployment_id": deployment_id,
        "from_day": from_day,
        "until_day": until_day,
        "day": day,
    }


def validate_advisory_body(data: dict[str, Any]) -> dict[str, Any]:
    _require_keys(
        data,
        {"advisory_id", "package", "ranges", "severity", "likelihood", "day"},
        {"ecosystem"},
        "advisory body",
    )
    ecosystem = _validate_optional_ecosystem(data)
    advisory_id = data["advisory_id"]
    if not is_valid_id(advisory_id):
        raise fail_validation("Invalid advisory_id")
    package = data["package"]
    if not is_valid_package(package):
        raise fail_validation("Invalid package name")
    raw_ranges = data["ranges"]
    if not isinstance(raw_ranges, list) or not (1 <= len(raw_ranges) <= 10):
        raise fail_validation("ranges must contain 1 to 10 range objects")
    ranges = [_validate_range(ecosystem, r) for r in raw_ranges]
    severity = data["severity"]
    if not is_strict_int(severity) or not (0 <= severity <= 100):
        raise fail_validation("severity must be an integer from 0 to 100")
    likelihood = data["likelihood"]
    if not is_strict_int(likelihood) or not (0 <= likelihood <= 1000):
        raise fail_validation("likelihood must be an integer from 0 to 1000")
    day = _validate_day(data["day"])
    return {
        "advisory_id": advisory_id,
        "ecosystem": ecosystem,
        "package": package,
        "ranges": ranges,
        "severity": severity,
        "likelihood": likelihood,
        "day": day,
    }


def validate_exploited_body(data: dict[str, Any]) -> dict[str, Any]:
    _require_exact_keys(data, {"day"}, "exploited body")
    return {"day": _validate_day(data["day"])}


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
    """Extract optional `as_of` from query params, rejecting unknown/duplicate params."""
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


def validate_exposures_query(
    query_items: list[tuple[str, str]],
) -> tuple[str | None, str | None, int, tuple[str, str] | None, str | None]:
    """Parse and validate GET /exposures query parameters (`as_of` range checked after limit/after)."""
    params: dict[str, str] = {}
    allowed = {"deployment_id", "ecosystem", "limit", "after", "as_of"}
    for key, val in query_items:
        if key not in allowed:
            raise fail_validation(f"Unknown query parameter: {key}")
        if key in params:
            raise fail_validation(f"Duplicate query parameter: {key}")
        params[key] = val

    deployment_id = params.get("deployment_id")

    ecosystem: str | None = None
    if "ecosystem" in params:
        raw_eco = params["ecosystem"]
        if not is_valid_ecosystem(raw_eco):
            raise fail_validation(f"Invalid ecosystem: {raw_eco!r}")
        ecosystem = raw_eco

    limit = 100
    if "limit" in params:
        raw_limit = params["limit"]
        if INT_QUERY_RE.fullmatch(raw_limit) is None:
            raise fail_validation("limit must be an integer from 1 to 500")
        limit = int(raw_limit)
        if not (1 <= limit <= 500):
            raise fail_validation("limit must be an integer from 1 to 500")

    after: tuple[str, str] | None = None
    if "after" in params:
        raw_after = params["after"]
        parts = raw_after.split("/")
        if len(parts) != 2 or not is_valid_id(parts[0]) or not is_valid_id(parts[1]):
            raise fail_validation("after must be '<deployment_id>/<advisory_id>'")
        after = (parts[0], parts[1])

    return deployment_id, ecosystem, limit, after, params.get("as_of")
