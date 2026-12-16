"""Self-verifying Stage 4 export and strict Stage 1 / Stage 2 / Stage 3 / Stage 4 import."""

from __future__ import annotations

import hashlib
import hmac
from typing import Any

from app.import_legacy import (
    parse_active_tokens,
    parse_deployments,
    parse_freezes,
    parse_idempotency,
    parse_pkg_list,
    parse_plans,
    parse_range_item,
    parse_releases,
    parse_teams,
    parse_used_tokens,
    upgrade_legacy_export,
    valid_day,
)
from app.models import (
    Acceptance,
    Advisory,
    AdvisoryEvent,
    DeploymentMetaEntry,
    DeploymentScanEntry,
    Exposure,
    ImportedExposureInterval,
    is_valid_id,
    is_valid_package,
)
from app.state import StateSnapshot
from app.validation import canonical_json, fail_validation, is_strict_int
from app.versions import is_valid_ecosystem

STAGE1_EXPORT_FORMAT = "exposure-stage1-export-v1"
STAGE1_CHECKSUM_PREFIX = "exposure-s1-v1:"
STAGE2_EXPORT_FORMAT = "exposure-stage2-export-v1"
STAGE2_CHECKSUM_PREFIX = "exposure-s2-v1:"
STAGE3_EXPORT_FORMAT = "exposure-stage3-export-v1"
STAGE3_CHECKSUM_PREFIX = "exposure-s3-v1:"
STAGE4_EXPORT_FORMAT = "exposure-stage4-export-v1"
STAGE4_CHECKSUM_PREFIX = "exposure-s4-v1:"


def _export_checksum(prefix: str, data: dict[str, Any]) -> str:
    payload = (prefix + canonical_json(data)).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def build_export_document(state: StateSnapshot) -> dict[str, Any]:
    """Serialize complete Stage 4 bi-temporal state into a self-verifying export document."""
    sorted_releases = sorted(
        state.releases.values(), key=lambda r: (r.ecosystem, r.package, r.version)
    )
    data: dict[str, Any] = {
        "highest_accepted_day": state.highest_accepted_day,
        "min_as_of_day": state.min_as_of_day,
        "min_known_day": state.min_known_day,
        "import_floor_day": state.import_floor_day,
        "has_import_floor": state.has_import_floor,
        "next_seq": state.next_seq,
        "teams": sorted(state.teams),
        "active_tokens": {
            tok: state.active_tokens[tok].caller_id
            for tok in sorted(state.active_tokens)
        },
        "used_tokens": sorted(state.used_tokens),
        "deployments": [
            dep.to_dict()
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
            {
                **adv.to_dict(),
                "exploited_known_day": adv.exploited_known_day,
                "events": [
                    {
                        "seq": ev.seq,
                        "event_day": ev.event_day,
                        "known_day": ev.known_day,
                        "kind": ev.kind,
                        "ranges": [r.to_dict() for r in ev.ranges] if ev.ranges is not None else None,
                        "severity": ev.severity,
                    }
                    for ev in adv.events
                ],
            }
            for adv in (state.advisories[k] for k in sorted(state.advisories))
        ],
        "exposures": [
            {"deployment_id": e.deployment_id, "advisory_id": e.advisory_id, "opened_day": e.opened_day}
            for e in (state.exposures[k] for k in sorted(state.exposures))
        ],
        "deployment_meta_history": {
            did: [
                {
                    "seq": m.seq,
                    "effective_day": m.effective_day,
                    "known_day": m.known_day,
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
                    "seq": s.seq,
                    "scan_day": s.scan_day,
                    "known_day": s.known_day,
                    "packages": [
                        {"ecosystem": eco, "package": pkg, "version": s.packages[(eco, pkg)]}
                        for (eco, pkg) in sorted(s.packages)
                    ],
                }
                for s in state.deployment_scan_history[did]
            ]
            for did in sorted(state.deployment_scan_history)
        },
        "imported_open_at_floor": [
            {"deployment_id": did, "advisory_id": aid, "opened_day": oday}
            for (did, aid), oday in sorted(state.imported_open_at_floor.items())
        ],
        "imported_dep_packages": {
            did: [
                {"ecosystem": eco, "package": pkg, "version": pkgs[(eco, pkg)]}
                for (eco, pkg) in sorted(pkgs)
            ]
            for did, pkgs in sorted(state.imported_dep_packages.items())
        },
        "imported_exposure_history": [
            {
                "deployment_id": iv.deployment_id,
                "advisory_id": iv.advisory_id,
                "opened_day": iv.opened_day,
                "closed_day": iv.closed_day,
            }
            for iv in state.imported_exposure_history
        ],
        "freezes": [f.to_dict() for f in state.freezes],
        "acceptances": [
            {
                "deployment_id": a.deployment_id,
                "advisory_id": a.advisory_id,
                "from": a.from_day,
                "until": a.until_day,
                "known_day": a.known_day,
            }
            for a in state.acceptances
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
        "format": STAGE4_EXPORT_FORMAT,
        "checksum": _export_checksum(STAGE4_CHECKSUM_PREFIX, data),
        "data": data,
    }


def parse_and_validate_export_document(doc: dict[str, Any]) -> StateSnapshot:
    """Strictly validate a Stage 4, Stage 3, Stage 2, or Stage 1 export document."""
    if set(doc.keys()) != {"format", "checksum", "data"}:
        raise fail_validation("Invalid export document structure")
    fmt, checksum, data = doc["format"], doc["checksum"], doc["data"]
    if not isinstance(checksum, str) or not isinstance(data, dict):
        raise fail_validation("Invalid export checksum or data")

    legacy_formats = {
        STAGE1_EXPORT_FORMAT: (1, STAGE1_CHECKSUM_PREFIX, {
            "highest_accepted_day", "teams", "active_tokens", "used_tokens",
            "deployments", "releases", "advisories", "exposures", "plans", "idempotency_records",
        }),
        STAGE2_EXPORT_FORMAT: (2, STAGE2_CHECKSUM_PREFIX, {
            "highest_accepted_day", "teams", "active_tokens", "used_tokens",
            "deployments", "releases", "advisories", "exposures", "freezes", "plans", "idempotency_records",
        }),
        STAGE3_EXPORT_FORMAT: (3, STAGE3_CHECKSUM_PREFIX, {
            "highest_accepted_day", "min_as_of_day", "teams", "active_tokens", "used_tokens",
            "deployments", "releases", "advisories", "exposures", "freezes",
            "deployment_meta_history", "deployment_scan_history", "exposure_history",
            "plans", "idempotency_records",
        }),
    }
    if fmt in legacy_formats:
        stage, prefix, expected_keys = legacy_formats[fmt]
        if not hmac.compare_digest(checksum, _export_checksum(prefix, data)):
            raise fail_validation("Export document integrity check failed")
        if set(data.keys()) != expected_keys:
            raise fail_validation("Export data keys mismatch")
        return upgrade_legacy_export(data, stage=stage)

    if fmt != STAGE4_EXPORT_FORMAT:
        raise fail_validation("Unsupported export format")
    if not hmac.compare_digest(checksum, _export_checksum(STAGE4_CHECKSUM_PREFIX, data)):
        raise fail_validation("Export document integrity check failed")

    s4_keys = {
        "highest_accepted_day", "min_as_of_day", "min_known_day",
        "import_floor_day", "has_import_floor", "next_seq",
        "teams", "active_tokens", "used_tokens", "deployments", "releases",
        "advisories", "exposures", "deployment_meta_history", "deployment_scan_history",
        "imported_open_at_floor", "imported_dep_packages", "imported_exposure_history",
        "freezes", "acceptances", "plans", "idempotency_records",
    }
    if set(data.keys()) != s4_keys:
        raise fail_validation("Stage 4 export data keys mismatch")

    highest_day = data["highest_accepted_day"]
    min_as_of = data["min_as_of_day"]
    min_known = data["min_known_day"]
    imp_floor = data["import_floor_day"]
    has_floor = data["has_import_floor"]
    next_seq = data["next_seq"]
    if (
        not (valid_day(highest_day) and valid_day(min_as_of) and valid_day(min_known) and valid_day(imp_floor))
        or not isinstance(has_floor, bool)
        or not is_strict_int(next_seq) or next_seq < 1
    ):
        raise fail_validation("Invalid Stage 4 export metadata")

    teams = parse_teams(data["teams"])
    used_tokens = parse_used_tokens(data["used_tokens"])
    active_tokens = parse_active_tokens(data["active_tokens"], used_tokens, teams)
    releases = parse_releases(data["releases"], stage=4)
    deployments = parse_deployments(data["deployments"], teams, releases, stage=4)

    advisories = _parse_s4_advisories(data["advisories"])
    exposures = _parse_s4_exposures(data["exposures"], deployments, advisories)
    meta_hist = _parse_s4_meta_history(data["deployment_meta_history"], deployments)
    scan_hist = _parse_s4_scan_history(data["deployment_scan_history"], deployments, releases)
    imp_open, imp_pkgs, imp_hist = _parse_s4_imported_seeds(
        data["imported_open_at_floor"], data["imported_dep_packages"], data["imported_exposure_history"],
        deployments, advisories, releases,
    )
    freezes = parse_freezes(data["freezes"], deployments)
    acceptances = _parse_s4_acceptances(data["acceptances"], deployments, advisories)
    plans = parse_plans(data["plans"], stage=4)
    idempotency = parse_idempotency(data["idempotency_records"])

    snapshot = StateSnapshot(
        highest_accepted_day=highest_day,
        min_as_of_day=min_as_of,
        min_known_day=min_known,
        import_floor_day=imp_floor,
        has_import_floor=has_floor,
        next_seq=next_seq,
        teams=teams,
        active_tokens=active_tokens,
        used_tokens=used_tokens,
        deployments=deployments,
        releases=releases,
        advisories=advisories,
        exposures=exposures,
        deployment_meta_history=meta_hist,
        deployment_scan_history=scan_hist,
        imported_open_at_floor=imp_open,
        imported_dep_packages=imp_pkgs,
        imported_exposure_history=imp_hist,
        freezes=freezes,
        acceptances=acceptances,
        plans=plans,
        idempotency=idempotency,
    )
    snapshot.rebuild_indexes()
    return snapshot


def _parse_s4_advisories(raw: Any) -> dict[str, Advisory]:
    if not isinstance(raw, list):
        raise fail_validation("Invalid advisories list")
    advisories: dict[str, Advisory] = {}
    keys = {
        "advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood",
        "published_day", "exploited_day", "exploited_known_day", "amended_day", "withdrawn_day", "events",
    }
    for item in raw:
        if not isinstance(item, dict) or set(item.keys()) != keys:
            raise fail_validation("Invalid Stage 4 advisory entry")
        aid, eco, pkg = item["advisory_id"], item["ecosystem"], item["package"]
        if not is_valid_id(aid) or aid in advisories or not is_valid_ecosystem(eco) or not is_valid_package(pkg):
            raise fail_validation("Invalid advisory identity")
        ranges = [parse_range_item(eco, r) for r in item["ranges"]] if isinstance(item["ranges"], list) and 1 <= len(item["ranges"]) <= 10 else None
        if ranges is None:
            raise fail_validation("Invalid advisory ranges")
        sev, lik, pday = item["severity"], item["likelihood"], item["published_day"]
        eday, ekday, aday, wday = item["exploited_day"], item["exploited_known_day"], item["amended_day"], item["withdrawn_day"]
        if not is_strict_int(sev) or not (0 <= sev <= 100) or not is_strict_int(lik) or not (0 <= lik <= 1000) or not valid_day(pday):
            raise fail_validation("Invalid advisory numeric fields")
        for opt_d in (eday, ekday, aday, wday):
            if opt_d is not None and not valid_day(opt_d):
                raise fail_validation("Invalid advisory optional day")
        if not isinstance(item["events"], list) or not item["events"]:
            raise fail_validation("Invalid advisory events")
        events: list[AdvisoryEvent] = []
        for ev in item["events"]:
            if not isinstance(ev, dict) or set(ev.keys()) != {"seq", "event_day", "known_day", "kind", "ranges", "severity"}:
                raise fail_validation("Invalid advisory event item")
            if not is_strict_int(ev["seq"]) or not valid_day(ev["event_day"]) or not valid_day(ev["known_day"]) or ev["kind"] not in ("publish", "amend", "withdraw") or not is_strict_int(ev["severity"]) or not (0 <= ev["severity"] <= 100):
                raise fail_validation("Invalid advisory event values")
            ev_ranges = None if ev["ranges"] is None else [parse_range_item(eco, r) for r in ev["ranges"]]
            events.append(AdvisoryEvent(seq=ev["seq"], event_day=ev["event_day"], known_day=ev["known_day"], kind=ev["kind"], ranges=ev_ranges, severity=ev["severity"]))
        advisories[aid] = Advisory(
            advisory_id=aid, ecosystem=eco, package=pkg, ranges=ranges, severity=sev,
            likelihood=lik, published_day=pday, exploited_day=eday, exploited_known_day=ekday,
            amended_day=aday, withdrawn_day=wday, events=events,
        )
    return advisories


def _parse_s4_exposures(raw: Any, deployments: dict, advisories: dict) -> dict[tuple[str, str], Exposure]:
    if not isinstance(raw, list):
        raise fail_validation("Invalid exposures")
    out: dict[tuple[str, str], Exposure] = {}
    for item in raw:
        if not isinstance(item, dict) or set(item.keys()) != {"deployment_id", "advisory_id", "opened_day"}:
            raise fail_validation("Invalid exposure item")
        did, aid, oday = item["deployment_id"], item["advisory_id"], item["opened_day"]
        if did not in deployments or aid not in advisories or (did, aid) in out or not valid_day(oday):
            raise fail_validation("Invalid exposure values")
        out[(did, aid)] = Exposure(deployment_id=did, advisory_id=aid, opened_day=oday)
    return out


def _parse_s4_meta_history(raw: Any, deployments: dict) -> dict[str, list[DeploymentMetaEntry]]:
    if not isinstance(raw, dict):
        raise fail_validation("Invalid deployment_meta_history")
    out: dict[str, list[DeploymentMetaEntry]] = {}
    for did, entries in raw.items():
        if did not in deployments or not isinstance(entries, list) or not entries:
            raise fail_validation("Invalid meta history deployment")
        out[did] = []
        for m in entries:
            if not isinstance(m, dict) or set(m.keys()) != {"seq", "effective_day", "known_day", "criticality", "windows"}:
                raise fail_validation("Invalid meta history entry")
            wins = m["windows"]
            if not is_strict_int(m["seq"]) or not valid_day(m["effective_day"]) or not valid_day(m["known_day"]) or not is_strict_int(m["criticality"]) or not (1 <= m["criticality"] <= 5) or not isinstance(wins, list) or not wins or len(set(wins)) != len(wins) or not all(is_strict_int(w) and 0 <= w <= 6 for w in wins):
                raise fail_validation("Invalid meta history values")
            out[did].append(DeploymentMetaEntry(seq=m["seq"], effective_day=m["effective_day"], known_day=m["known_day"], criticality=m["criticality"], windows=list(wins)))
    return out


def _parse_s4_scan_history(raw: Any, deployments: dict, releases: dict) -> dict[str, list[DeploymentScanEntry]]:
    if not isinstance(raw, dict):
        raise fail_validation("Invalid deployment_scan_history")
    out: dict[str, list[DeploymentScanEntry]] = {}
    for did, entries in raw.items():
        if did not in deployments or not isinstance(entries, list):
            raise fail_validation("Invalid scan history deployment")
        out[did] = []
        for s in entries:
            if not isinstance(s, dict) or set(s.keys()) != {"seq", "scan_day", "known_day", "packages"}:
                raise fail_validation("Invalid scan history entry")
            if not is_strict_int(s["seq"]) or not valid_day(s["scan_day"]) or not valid_day(s["known_day"]):
                raise fail_validation("Invalid scan history values")
            out[did].append(DeploymentScanEntry(seq=s["seq"], scan_day=s["scan_day"], known_day=s["known_day"], packages=parse_pkg_list(s["packages"], releases, stage=4)))
    return out


def _parse_s4_imported_seeds(raw_open: Any, raw_pkgs: Any, raw_hist: Any, deployments: dict, advisories: dict, releases: dict):
    if not isinstance(raw_open, list) or not isinstance(raw_pkgs, dict) or not isinstance(raw_hist, list):
        raise fail_validation("Invalid imported seeds")
    imp_open: dict[tuple[str, str], int] = {}
    for item in raw_open:
        if not isinstance(item, dict) or set(item.keys()) != {"deployment_id", "advisory_id", "opened_day"} or item["deployment_id"] not in deployments or item["advisory_id"] not in advisories or not valid_day(item["opened_day"]):
            raise fail_validation("Invalid imported_open_at_floor item")
        imp_open[(item["deployment_id"], item["advisory_id"])] = item["opened_day"]
    imp_pkgs = {}
    for did, plist in raw_pkgs.items():
        if did not in deployments:
            raise fail_validation("Invalid imported_dep_packages deployment")
        imp_pkgs[did] = parse_pkg_list(plist, releases, stage=4)
    imp_hist: list[ImportedExposureInterval] = []
    for iv in raw_hist:
        if not isinstance(iv, dict) or set(iv.keys()) != {"deployment_id", "advisory_id", "opened_day", "closed_day"} or iv["deployment_id"] not in deployments or iv["advisory_id"] not in advisories or not valid_day(iv["opened_day"]) or (iv["closed_day"] is not None and not valid_day(iv["closed_day"])):
            raise fail_validation("Invalid imported_exposure_history item")
        imp_hist.append(ImportedExposureInterval(deployment_id=iv["deployment_id"], advisory_id=iv["advisory_id"], opened_day=iv["opened_day"], closed_day=iv["closed_day"]))
    return imp_open, imp_pkgs, imp_hist


def _parse_s4_acceptances(raw: Any, deployments: dict, advisories: dict) -> list[Acceptance]:
    if not isinstance(raw, list):
        raise fail_validation("Invalid acceptances list")
    out: list[Acceptance] = []
    for item in raw:
        if not isinstance(item, dict) or set(item.keys()) != {"deployment_id", "advisory_id", "from", "until", "known_day"}:
            raise fail_validation("Invalid acceptance entry")
        did, aid, fday, uday, kday = item["deployment_id"], item["advisory_id"], item["from"], item["until"], item["known_day"]
        if did not in deployments or aid not in advisories or not (valid_day(fday) and valid_day(uday) and valid_day(kday)) or uday < fday:
            raise fail_validation("Invalid acceptance values")
        out.append(Acceptance(deployment_id=did, advisory_id=aid, from_day=fday, until_day=uday, known_day=kday))
    return out
