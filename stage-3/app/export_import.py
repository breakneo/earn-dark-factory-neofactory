"""Self-verifying Stage 3 export and strict Stage 1 / Stage 2 / Stage 3 import."""

from __future__ import annotations

import hashlib
import hmac
from typing import Any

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
    Requirement,
    VersionRange,
    is_valid_id,
    is_valid_package,
)
from app.state import StateSnapshot
from app.validation import (
    MAX_SQLITE_INT,
    canonical_json,
    fail_validation,
    is_strict_int,
)
from app.versions import ParsedVersion, is_valid_ecosystem, parse_ecosystem_version

STAGE1_EXPORT_FORMAT = "exposure-stage1-export-v1"
STAGE1_CHECKSUM_PREFIX = "exposure-s1-v1:"
STAGE2_EXPORT_FORMAT = "exposure-stage2-export-v1"
STAGE2_CHECKSUM_PREFIX = "exposure-s2-v1:"
STAGE3_EXPORT_FORMAT = "exposure-stage3-export-v1"
STAGE3_CHECKSUM_PREFIX = "exposure-s3-v1:"


def _export_checksum(prefix: str, data: dict[str, Any]) -> str:
    payload = (prefix + canonical_json(data)).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def build_export_document(state: StateSnapshot) -> dict[str, Any]:
    """Serialize complete Stage 3 state (including temporal history) into a verified document."""
    sorted_releases = sorted(
        state.releases.values(), key=lambda r: (r.ecosystem, r.package, r.version)
    )
    data: dict[str, Any] = {
        "highest_accepted_day": state.highest_accepted_day,
        "min_as_of_day": state.min_as_of_day,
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
                    {"ecosystem": eco, "package": pkg, "version": dep.packages[(eco, pkg)]}
                    for (eco, pkg) in sorted(dep.packages)
                ],
                "last_scan_day": dep.last_scan_day,
            }
            for dep in (state.deployments[k] for k in sorted(state.deployments))
        ],
        "releases": [
            {
                "ecosystem": rel.ecosystem,
                "package": rel.package,
                "version": rel.version,
                "day": rel.day,
                "requires": [req.to_dict() for req in rel.requires],
                "yanked_day": rel.yanked_day,
            }
            for rel in sorted_releases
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
        "deployment_meta_history": {
            did: [
                {
                    "effective_day": m.effective_day,
                    "criticality": m.criticality,
                    "windows": list(m.windows),
                }
                for m in state.deployment_meta_history[did]
            ]
            for did in sorted(state.deployment_meta_history)
        },
        "deployment_scan_history": {
            did: [
                {
                    "scan_day": s.scan_day,
                    "packages": [
                        {"ecosystem": eco, "package": pkg, "version": s.packages[(eco, pkg)]}
                        for (eco, pkg) in sorted(s.packages)
                    ],
                }
                for s in state.deployment_scan_history[did]
            ]
            for did in sorted(state.deployment_scan_history)
        },
        "exposure_history": [
            {
                "interval_id": iv.interval_id,
                "deployment_id": iv.deployment_id,
                "advisory_id": iv.advisory_id,
                "opened_day": iv.opened_day,
                "fix_by": iv.fix_by,
                "closed_day": iv.closed_day,
            }
            for iv in state.exposure_history
        ],
        "freezes": [f.to_dict() for f in state.freezes],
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
        "format": STAGE3_EXPORT_FORMAT,
        "checksum": _export_checksum(STAGE3_CHECKSUM_PREFIX, data),
        "data": data,
    }


def _valid_day(value: Any) -> bool:
    return is_strict_int(value) and 0 <= value <= MAX_SQLITE_INT


def parse_and_validate_export_document(doc: dict[str, Any]) -> StateSnapshot:
    """Strictly validate a Stage 3, Stage 2, or Stage 1 export document."""
    if set(doc.keys()) != {"format", "checksum", "data"}:
        raise fail_validation("Invalid export document structure")
    fmt, checksum, data = doc["format"], doc["checksum"], doc["data"]
    if not isinstance(checksum, str) or not isinstance(data, dict):
        raise fail_validation("Invalid export checksum or data")

    base_keys = {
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
    if fmt == STAGE3_EXPORT_FORMAT:
        stage = 3
        prefix = STAGE3_CHECKSUM_PREFIX
        expected_keys = base_keys | {
            "min_as_of_day",
            "freezes",
            "deployment_meta_history",
            "deployment_scan_history",
            "exposure_history",
        }
    elif fmt == STAGE2_EXPORT_FORMAT:
        stage = 2
        prefix = STAGE2_CHECKSUM_PREFIX
        expected_keys = base_keys | {"freezes"}
    elif fmt == STAGE1_EXPORT_FORMAT:
        stage = 1
        prefix = STAGE1_CHECKSUM_PREFIX
        expected_keys = base_keys
    else:
        raise fail_validation("Unsupported export format")

    if not hmac.compare_digest(checksum, _export_checksum(prefix, data)):
        raise fail_validation("Export document integrity check failed")
    if set(data.keys()) != expected_keys:
        raise fail_validation("Export data keys mismatch")

    highest_day = data["highest_accepted_day"]
    if not _valid_day(highest_day):
        raise fail_validation("Invalid highest_accepted_day")

    if stage == 3:
        min_as_of = data["min_as_of_day"]
        if not _valid_day(min_as_of) or min_as_of > highest_day:
            raise fail_validation("Invalid min_as_of_day")
    else:
        min_as_of = highest_day

    teams = _parse_teams(data["teams"])
    used_tokens = _parse_used_tokens(data["used_tokens"])
    active_tokens = _parse_active_tokens(data["active_tokens"], used_tokens, teams)
    releases = _parse_releases(data["releases"], stage=stage)
    deployments = _parse_deployments(data["deployments"], teams, releases, stage=stage)
    advisories = _parse_advisories(data["advisories"], stage=stage)
    exposures = _parse_exposures(data["exposures"], deployments, advisories)
    freezes = [] if stage == 1 else _parse_freezes(data["freezes"], deployments)
    plans = _parse_plans(data["plans"], stage=stage)
    idempotency = _parse_idempotency(data["idempotency_records"])

    if stage == 3:
        meta_hist = _parse_meta_history(data["deployment_meta_history"], deployments)
        scan_hist = _parse_scan_history(data["deployment_scan_history"], deployments, releases)
        exp_hist = _parse_exposure_history(data["exposure_history"], deployments, advisories)
    else:
        # Upgrade Stage 1 / Stage 2 snapshot: seed temporal history at D0 = highest_day
        meta_hist = {
            did: [
                DeploymentMetaEntry(
                    effective_day=highest_day,
                    criticality=dep.criticality,
                    windows=list(dep.windows),
                )
            ]
            for did, dep in deployments.items()
        }
        scan_hist = {
            did: [DeploymentScanEntry(scan_day=dep.last_scan_day, packages=dict(dep.packages))]
            for did, dep in deployments.items()
            if dep.last_scan_day is not None
        }
        exp_hist = [
            ExposureInterval(
                interval_id=idx,
                deployment_id=exp.deployment_id,
                advisory_id=exp.advisory_id,
                opened_day=exp.opened_day,
                fix_by=exp.fix_by,
                closed_day=None,
            )
            for idx, exp in enumerate(
                (exposures[k] for k in sorted(exposures)), start=1
            )
        ]

    snapshot = StateSnapshot(
        highest_accepted_day=highest_day,
        min_as_of_day=min_as_of,
        teams=teams,
        active_tokens=active_tokens,
        used_tokens=used_tokens,
        deployments=deployments,
        releases=releases,
        advisories=advisories,
        exposures=exposures,
        deployment_meta_history=meta_hist,
        deployment_scan_history=scan_hist,
        exposure_history=exp_hist,
        freezes=freezes,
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
            raise fail_validation("Invalid or duplicate team_id")
        teams.add(tid)
    return teams


def _parse_used_tokens(raw: Any) -> set[str]:
    if not isinstance(raw, list):
        raise fail_validation("Invalid used_tokens list")
    tokens: set[str] = set()
    for tok in raw:
        if not isinstance(tok, str) or len(tok) == 0 or tok in tokens:
            raise fail_validation("Invalid or duplicate used token")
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


def _parse_range_item(eco: str, ritem: Any) -> VersionRange:
    if not isinstance(ritem, dict) or set(ritem.keys()) != {"introduced", "fixed"}:
        raise fail_validation("Invalid range entry")
    intro, fixed = ritem["introduced"], ritem["fixed"]
    if intro is not None and parse_ecosystem_version(eco, intro) is None:
        raise fail_validation("Invalid introduced version")
    if fixed is not None and parse_ecosystem_version(eco, fixed) is None:
        raise fail_validation("Invalid fixed version")
    vr = VersionRange.from_raw(eco, intro, fixed)
    if (
        vr.introduced_parsed is not None
        and vr.fixed_parsed is not None
        and vr.introduced_parsed >= vr.fixed_parsed
    ):
        raise fail_validation("Invalid range bounds")
    return vr


def _parse_releases(
    raw: Any, *, stage: int
) -> dict[tuple[str, str, ParsedVersion], Release]:
    if not isinstance(raw, list):
        raise fail_validation("Invalid releases list")
    releases: dict[tuple[str, str, ParsedVersion], Release] = {}
    if stage == 1:
        expected = {"package", "version", "day"}
    elif stage == 2:
        expected = {"ecosystem", "package", "version", "day", "yanked_day"}
    else:
        expected = {"ecosystem", "package", "version", "day", "requires", "yanked_day"}
    for item in raw:
        if not isinstance(item, dict) or set(item.keys()) != expected:
            raise fail_validation("Invalid release entry")
        eco = "plain" if stage == 1 else item["ecosystem"]
        pkg, ver, rday = item["package"], item["version"], item["day"]
        yday = None if stage == 1 else item["yanked_day"]
        if not is_valid_ecosystem(eco) or not is_valid_package(pkg) or not _valid_day(rday):
            raise fail_validation("Invalid release fields")
        if yday is not None and not _valid_day(yday):
            raise fail_validation("Invalid release yanked_day")
        parsed = parse_ecosystem_version(eco, ver)
        if parsed is None or (eco, pkg, parsed) in releases:
            raise fail_validation("Invalid or duplicate release")
        reqs: list[Requirement] = []
        if stage == 3:
            raw_reqs = item["requires"]
            if not isinstance(raw_reqs, list) or len(raw_reqs) > 10:
                raise fail_validation("Invalid release requires")
            seen_rp: set[str] = set()
            for ritem in raw_reqs:
                if not isinstance(ritem, dict) or set(ritem.keys()) != {"package", "range"}:
                    raise fail_validation("Invalid requirement entry")
                rpkg = ritem["package"]
                if not is_valid_package(rpkg) or rpkg == pkg or rpkg in seen_rp:
                    raise fail_validation("Invalid requirement package")
                seen_rp.add(rpkg)
                reqs.append(Requirement(package=rpkg, range=_parse_range_item(eco, ritem["range"])))
        releases[(eco, pkg, parsed)] = Release(
            ecosystem=eco,
            package=pkg,
            version=ver,
            parsed=parsed,
            day=rday,
            requires=reqs,
            yanked_day=yday,
        )
    return releases


def _parse_pkg_list(
    raw_pkgs: Any, releases: dict[tuple[str, str, ParsedVersion], Release], *, stage: int
) -> dict[PackageKey, str]:
    if not isinstance(raw_pkgs, list):
        raise fail_validation("Invalid packages list")
    pkg_keys = {"package", "version"} if stage == 1 else {"ecosystem", "package", "version"}
    pkgs: dict[PackageKey, str] = {}
    for pitem in raw_pkgs:
        if not isinstance(pitem, dict) or set(pitem.keys()) != pkg_keys:
            raise fail_validation("Invalid package entry")
        eco = "plain" if stage == 1 else pitem["ecosystem"]
        pkg, ver = pitem["package"], pitem["version"]
        if not is_valid_ecosystem(eco) or not is_valid_package(pkg):
            raise fail_validation("Invalid package ecosystem or name")
        parsed = parse_ecosystem_version(eco, ver)
        if parsed is None or (eco, pkg) in pkgs or (eco, pkg, parsed) not in releases:
            raise fail_validation("Invalid, duplicate, or unreleased package")
        pkgs[(eco, pkg)] = ver
    return pkgs


def _parse_deployments(
    raw: Any,
    teams: set[str],
    releases: dict[tuple[str, str, ParsedVersion], Release],
    *,
    stage: int,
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
        pkgs = _parse_pkg_list(item["packages"], releases, stage=stage)
        deployments[did] = Deployment(
            deployment_id=did,
            team_id=tid,
            criticality=crit,
            windows=list(windows),
            packages=pkgs,
            last_scan_day=lsd,
        )
    return deployments


def _parse_advisories(raw: Any, *, stage: int) -> dict[str, Advisory]:
    if not isinstance(raw, list):
        raise fail_validation("Invalid advisories list")
    advisories: dict[str, Advisory] = {}
    adv_keys = {
        "advisory_id", "package", "ranges", "severity",
        "likelihood", "published_day", "exploited_day",
    }
    if stage >= 2:
        adv_keys.add("ecosystem")
    for item in raw:
        if not isinstance(item, dict) or set(item.keys()) != adv_keys:
            raise fail_validation("Invalid advisory entry")
        aid, pkg = item["advisory_id"], item["package"]
        eco = "plain" if stage == 1 else item["ecosystem"]
        if not is_valid_id(aid) or aid in advisories or not is_valid_ecosystem(eco) or not is_valid_package(pkg):
            raise fail_validation("Invalid advisory fields")
        raw_ranges = item["ranges"]
        if not isinstance(raw_ranges, list) or not (1 <= len(raw_ranges) <= 10):
            raise fail_validation("Invalid advisory ranges")
        parsed_ranges = [_parse_range_item(eco, r) for r in raw_ranges]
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
            ecosystem=eco,
            package=pkg,
            ranges=parsed_ranges,
            severity=sev,
            likelihood=lik,
            published_day=pday,
            exploited_day=eday,
        )
    return advisories


def _parse_exposures(
    raw: Any, deployments: dict[str, Deployment], advisories: dict[str, Advisory]
) -> dict[tuple[str, str], Exposure]:
    if not isinstance(raw, list):
        raise fail_validation("Invalid exposures list")
    exposures: dict[tuple[str, str], Exposure] = {}
    for item in raw:
        if not isinstance(item, dict) or set(item.keys()) != {
            "deployment_id", "advisory_id", "opened_day", "fix_by"
        }:
            raise fail_validation("Invalid exposure entry")
        did, aid = item["deployment_id"], item["advisory_id"]
        oday, fby = item["opened_day"], item["fix_by"]
        if did not in deployments or aid not in advisories or (did, aid) in exposures:
            raise fail_validation("Invalid exposure reference")
        if not _valid_day(oday) or not _valid_day(fby):
            raise fail_validation("Invalid exposure days")
        exposures[(did, aid)] = Exposure(deployment_id=did, advisory_id=aid, opened_day=oday, fix_by=fby)
    return exposures


def _parse_meta_history(
    raw: Any, deployments: dict[str, Deployment]
) -> dict[str, list[DeploymentMetaEntry]]:
    if not isinstance(raw, dict):
        raise fail_validation("Invalid deployment_meta_history")
    result: dict[str, list[DeploymentMetaEntry]] = {}
    for did, entries in raw.items():
        if did not in deployments or not isinstance(entries, list) or not entries:
            raise fail_validation("Invalid deployment_meta_history entry")
        parsed_list: list[DeploymentMetaEntry] = []
        for item in entries:
            if not isinstance(item, dict) or set(item.keys()) != {
                "effective_day", "criticality", "windows"
            }:
                raise fail_validation("Invalid meta history item")
            eday, crit, windows = item["effective_day"], item["criticality"], item["windows"]
            if not _valid_day(eday) or not is_strict_int(crit) or not (1 <= crit <= 5):
                raise fail_validation("Invalid meta history fields")
            if (
                not isinstance(windows, list)
                or not windows
                or len(set(windows)) != len(windows)
                or not all(is_strict_int(w) and 0 <= w <= 6 for w in windows)
            ):
                raise fail_validation("Invalid meta history windows")
            parsed_list.append(DeploymentMetaEntry(effective_day=eday, criticality=crit, windows=list(windows)))
        result[did] = parsed_list
    return result


def _parse_scan_history(
    raw: Any,
    deployments: dict[str, Deployment],
    releases: dict[tuple[str, str, ParsedVersion], Release],
) -> dict[str, list[DeploymentScanEntry]]:
    if not isinstance(raw, dict):
        raise fail_validation("Invalid deployment_scan_history")
    result: dict[str, list[DeploymentScanEntry]] = {}
    for did, entries in raw.items():
        if did not in deployments or not isinstance(entries, list):
            raise fail_validation("Invalid deployment_scan_history entry")
        parsed_list: list[DeploymentScanEntry] = []
        for item in entries:
            if not isinstance(item, dict) or set(item.keys()) != {"scan_day", "packages"}:
                raise fail_validation("Invalid scan history item")
            sday = item["scan_day"]
            if not _valid_day(sday):
                raise fail_validation("Invalid scan_day")
            pkgs = _parse_pkg_list(item["packages"], releases, stage=3)
            parsed_list.append(DeploymentScanEntry(scan_day=sday, packages=pkgs))
        result[did] = parsed_list
    return result


def _parse_exposure_history(
    raw: Any, deployments: dict[str, Deployment], advisories: dict[str, Advisory]
) -> list[ExposureInterval]:
    if not isinstance(raw, list):
        raise fail_validation("Invalid exposure_history")
    result: list[ExposureInterval] = []
    seen_ids: set[int] = set()
    for item in raw:
        if not isinstance(item, dict) or set(item.keys()) != {
            "interval_id", "deployment_id", "advisory_id", "opened_day", "fix_by", "closed_day"
        }:
            raise fail_validation("Invalid exposure_history item")
        iid = item["interval_id"]
        did, aid = item["deployment_id"], item["advisory_id"]
        oday, fby, cday = item["opened_day"], item["fix_by"], item["closed_day"]
        if (
            not is_strict_int(iid)
            or iid < 1
            or iid in seen_ids
            or did not in deployments
            or aid not in advisories
            or not _valid_day(oday)
            or not _valid_day(fby)
            or (cday is not None and not _valid_day(cday))
        ):
            raise fail_validation("Invalid exposure_history fields")
        seen_ids.add(iid)
        result.append(
            ExposureInterval(
                interval_id=iid,
                deployment_id=did,
                advisory_id=aid,
                opened_day=oday,
                fix_by=fby,
                closed_day=cday,
            )
        )
    return result


def _parse_freezes(raw: Any, deployments: dict[str, Deployment]) -> list[Freeze]:
    if not isinstance(raw, list):
        raise fail_validation("Invalid freezes list")
    freezes: list[Freeze] = []
    for item in raw:
        if not isinstance(item, dict) or set(item.keys()) != {"deployment_id", "from", "until", "day"}:
            raise fail_validation("Invalid freeze entry")
        did = item["deployment_id"]
        fday, uday, cday = item["from"], item["until"], item["day"]
        if did not in deployments or not (_valid_day(cday) and _valid_day(fday) and _valid_day(uday)):
            raise fail_validation("Invalid freeze fields")
        if fday < cday or uday < fday:
            raise fail_validation("Invalid freeze day ordering")
        freezes.append(Freeze(deployment_id=did, from_day=fday, until_day=uday, day=cday))
    return freezes


def _parse_plans(raw: Any, *, stage: int) -> dict[int, Plan]:
    if not isinstance(raw, list):
        raise fail_validation("Invalid plans list")
    plans: dict[int, Plan] = {}
    up_keys = (
        {"deployment_id", "package", "version"}
        if stage == 1
        else {"deployment_id", "ecosystem", "package", "version"}
    )
    for item in raw:
        if not isinstance(item, dict) or set(item.keys()) != {"day", "slots", "upgrades"}:
            raise fail_validation("Invalid plan entry")
        pday, slots, upgrades = item["day"], item["slots"], item["upgrades"]
        if not _valid_day(pday) or pday in plans or not is_strict_int(slots) or not (0 <= slots <= 1000):
            raise fail_validation("Invalid plan fields")
        if not isinstance(upgrades, list):
            raise fail_validation("Invalid plan upgrades")
        clean_upgrades: list[dict[str, str]] = []
        for up in upgrades:
            if not isinstance(up, dict) or set(up.keys()) != up_keys:
                raise fail_validation("Invalid plan upgrade entry")
            eco = "plain" if stage == 1 else up["ecosystem"]
            if (
                not is_valid_id(up["deployment_id"])
                or not is_valid_ecosystem(eco)
                or not is_valid_package(up["package"])
                or parse_ecosystem_version(eco, up["version"]) is None
            ):
                raise fail_validation("Invalid plan upgrade fields")
            clean_upgrades.append(
                {
                    "deployment_id": up["deployment_id"],
                    "ecosystem": eco,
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
