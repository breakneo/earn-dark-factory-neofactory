"""Strict import/upgrade parser for frozen Stage 1, Stage 2, and Stage 3 exports."""

from __future__ import annotations

from typing import Any

from app.models import (
    Advisory,
    AdvisoryEvent,
    Caller,
    Deployment,
    DeploymentMetaEntry,
    DeploymentScanEntry,
    Exposure,
    Freeze,
    IdempotencyRecord,
    ImportedExposureInterval,
    PackageKey,
    Plan,
    Release,
    Requirement,
    VersionRange,
    is_valid_id,
    is_valid_package,
)
from app.state import StateSnapshot
from app.validation import MAX_SQLITE_INT, fail_validation, is_strict_int
from app.versions import ParsedVersion, is_valid_ecosystem, parse_ecosystem_version


def valid_day(value: Any) -> bool:
    return is_strict_int(value) and 0 <= value <= MAX_SQLITE_INT


def parse_range_item(eco: str, ritem: Any) -> VersionRange:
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


def parse_teams(raw: Any) -> set[str]:
    if not isinstance(raw, list):
        raise fail_validation("Invalid teams list")
    teams: set[str] = set()
    for tid in raw:
        if not is_valid_id(tid) or tid in teams:
            raise fail_validation("Invalid or duplicate team_id")
        teams.add(tid)
    return teams


def parse_used_tokens(raw: Any) -> set[str]:
    if not isinstance(raw, list):
        raise fail_validation("Invalid used_tokens list")
    tokens: set[str] = set()
    for tok in raw:
        if not isinstance(tok, str) or len(tok) == 0 or tok in tokens:
            raise fail_validation("Invalid or duplicate used token")
        tokens.add(tok)
    return tokens


def parse_active_tokens(raw: Any, used_tokens: set[str], teams: set[str]) -> dict[str, Caller]:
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


def parse_releases(raw: Any, *, stage: int) -> dict[tuple[str, str, ParsedVersion], Release]:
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
        if not is_valid_ecosystem(eco) or not is_valid_package(pkg) or not valid_day(rday):
            raise fail_validation("Invalid release fields")
        if yday is not None and not valid_day(yday):
            raise fail_validation("Invalid release yanked_day")
        parsed = parse_ecosystem_version(eco, ver)
        if parsed is None or (eco, pkg, parsed) in releases:
            raise fail_validation("Invalid or duplicate release")
        reqs: list[Requirement] = []
        if stage >= 3:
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
                reqs.append(Requirement(package=rpkg, range=parse_range_item(eco, ritem["range"])))
        releases[(eco, pkg, parsed)] = Release(
            ecosystem=eco, package=pkg, version=ver, parsed=parsed,
            day=rday, requires=reqs, yanked_day=yday,
        )
    return releases


def parse_pkg_list(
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


def parse_deployments(
    raw: Any, teams: set[str], releases: dict[tuple[str, str, ParsedVersion], Release], *, stage: int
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
        if lsd is not None and not valid_day(lsd):
            raise fail_validation("Invalid last_scan_day")
        pkgs = parse_pkg_list(item["packages"], releases, stage=stage)
        deployments[did] = Deployment(
            deployment_id=did, team_id=tid, criticality=crit,
            windows=list(windows), packages=pkgs, last_scan_day=lsd,
        )
    return deployments


def parse_freezes(raw: Any, deployments: dict[str, Deployment]) -> list[Freeze]:
    if not isinstance(raw, list):
        raise fail_validation("Invalid freezes list")
    freezes: list[Freeze] = []
    for item in raw:
        if not isinstance(item, dict) or set(item.keys()) != {"deployment_id", "from", "until", "day"}:
            raise fail_validation("Invalid freeze entry")
        did, fday, uday, cday = item["deployment_id"], item["from"], item["until"], item["day"]
        if did not in deployments or not (valid_day(cday) and valid_day(fday) and valid_day(uday)):
            raise fail_validation("Invalid freeze fields")
        if fday < cday or uday < fday:
            raise fail_validation("Invalid freeze day ordering")
        freezes.append(Freeze(deployment_id=did, from_day=fday, until_day=uday, day=cday))
    return freezes


def parse_plans(raw: Any, *, stage: int) -> dict[int, Plan]:
    if not isinstance(raw, list):
        raise fail_validation("Invalid plans list")
    plans: dict[int, Plan] = {}
    up_keys = {"deployment_id", "package", "version"} if stage == 1 else {"deployment_id", "ecosystem", "package", "version"}
    for item in raw:
        if not isinstance(item, dict) or set(item.keys()) != {"day", "slots", "upgrades"}:
            raise fail_validation("Invalid plan entry")
        pday, slots, upgrades = item["day"], item["slots"], item["upgrades"]
        if not valid_day(pday) or pday in plans or not is_strict_int(slots) or not (0 <= slots <= 1000) or not isinstance(upgrades, list):
            raise fail_validation("Invalid plan fields")
        clean: list[dict[str, str]] = []
        for up in upgrades:
            if not isinstance(up, dict) or set(up.keys()) != up_keys:
                raise fail_validation("Invalid plan upgrade entry")
            eco = "plain" if stage == 1 else up["ecosystem"]
            if not is_valid_id(up["deployment_id"]) or not is_valid_ecosystem(eco) or not is_valid_package(up["package"]) or parse_ecosystem_version(eco, up["version"]) is None:
                raise fail_validation("Invalid plan upgrade fields")
            clean.append({"deployment_id": up["deployment_id"], "ecosystem": eco, "package": up["package"], "version": up["version"]})
        plans[pday] = Plan(day=pday, slots=slots, upgrades=clean)
    return plans


def parse_idempotency(raw: Any) -> dict[tuple[str, str], IdempotencyRecord]:
    if not isinstance(raw, list):
        raise fail_validation("Invalid idempotency_records list")
    records: dict[tuple[str, str], IdempotencyRecord] = {}
    idem_keys = {"caller_id", "idempotency_key", "method", "path", "request_body_canonical", "status_code", "response_body"}
    for item in raw:
        if not isinstance(item, dict) or set(item.keys()) != idem_keys:
            raise fail_validation("Invalid idempotency entry")
        cid, ikey = item["caller_id"], item["idempotency_key"]
        if (
            not isinstance(cid, str) or not isinstance(ikey, str) or not (1 <= len(ikey) <= 200)
            or not isinstance(item["method"], str) or not isinstance(item["path"], str)
            or not isinstance(item["request_body_canonical"], str)
            or not is_strict_int(item["status_code"]) or not isinstance(item["response_body"], dict)
            or (cid, ikey) in records
        ):
            raise fail_validation("Invalid idempotency fields")
        records[(cid, ikey)] = IdempotencyRecord(
            caller_id=cid, idempotency_key=ikey, method=item["method"], path=item["path"],
            request_body_canonical=item["request_body_canonical"],
            status_code=item["status_code"], response_body=item["response_body"],
        )
    return records


def upgrade_legacy_export(data: dict[str, Any], *, stage: int) -> StateSnapshot:
    """Convert a validated Stage 1, Stage 2, or Stage 3 export payload into a Stage 4 StateSnapshot."""
    highest_day = data["highest_accepted_day"]
    if not valid_day(highest_day):
        raise fail_validation("Invalid highest_accepted_day")

    if stage == 3:
        min_as_of = data["min_as_of_day"]
        if not valid_day(min_as_of) or min_as_of > highest_day:
            raise fail_validation("Invalid min_as_of_day")
    else:
        min_as_of = highest_day

    teams = parse_teams(data["teams"])
    used_tokens = parse_used_tokens(data["used_tokens"])
    active_tokens = parse_active_tokens(data["active_tokens"], used_tokens, teams)
    releases = parse_releases(data["releases"], stage=stage)
    deployments = parse_deployments(data["deployments"], teams, releases, stage=stage)

    # Legacy advisories (never amended or withdrawn)
    if not isinstance(data["advisories"], list):
        raise fail_validation("Invalid advisories list")
    adv_keys = {"advisory_id", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day"}
    if stage >= 2:
        adv_keys.add("ecosystem")
    advisories: dict[str, Advisory] = {}
    for item in data["advisories"]:
        if not isinstance(item, dict) or set(item.keys()) != adv_keys:
            raise fail_validation("Invalid advisory entry")
        aid, pkg = item["advisory_id"], item["package"]
        eco = "plain" if stage == 1 else item["ecosystem"]
        if not is_valid_id(aid) or aid in advisories or not is_valid_ecosystem(eco) or not is_valid_package(pkg):
            raise fail_validation("Invalid advisory fields")
        raw_ranges = item["ranges"]
        if not isinstance(raw_ranges, list) or not (1 <= len(raw_ranges) <= 10):
            raise fail_validation("Invalid advisory ranges")
        ranges = [parse_range_item(eco, r) for r in raw_ranges]
        sev, lik, pday, eday = item["severity"], item["likelihood"], item["published_day"], item["exploited_day"]
        if not is_strict_int(sev) or not (0 <= sev <= 100) or not is_strict_int(lik) or not (0 <= lik <= 1000):
            raise fail_validation("Invalid advisory severity/likelihood")
        if not valid_day(pday) or (eday is not None and not valid_day(eday)):
            raise fail_validation("Invalid advisory days")
        advisories[aid] = Advisory(
            advisory_id=aid, ecosystem=eco, package=pkg, ranges=ranges,
            severity=sev, likelihood=lik, published_day=pday,
            exploited_day=eday, exploited_known_day=eday,
            amended_day=None, withdrawn_day=None,
            events=[AdvisoryEvent(seq=0, event_day=pday, known_day=pday, kind="publish", ranges=ranges, severity=sev)],
        )

    if not isinstance(data["exposures"], list):
        raise fail_validation("Invalid exposures list")
    exposures: dict[tuple[str, str], Exposure] = {}
    imported_open_at_floor: dict[tuple[str, str], int] = {}
    for item in data["exposures"]:
        if not isinstance(item, dict) or set(item.keys()) != {"deployment_id", "advisory_id", "opened_day", "fix_by"}:
            raise fail_validation("Invalid exposure entry")
        did, aid, oday, fby = item["deployment_id"], item["advisory_id"], item["opened_day"], item["fix_by"]
        if did not in deployments or aid not in advisories or (did, aid) in exposures or not valid_day(oday) or not valid_day(fby):
            raise fail_validation("Invalid exposure fields")
        exposures[(did, aid)] = Exposure(deployment_id=did, advisory_id=aid, opened_day=oday)
        imported_open_at_floor[(did, aid)] = oday

    freezes = [] if stage == 1 else parse_freezes(data["freezes"], deployments)
    plans = parse_plans(data["plans"], stage=stage)
    idempotency = parse_idempotency(data["idempotency_records"])

    imported_dep_packages = {did: dict(dep.packages) for did, dep in deployments.items()}
    imported_exp_hist: list[ImportedExposureInterval] = []

    if stage == 3:
        meta_hist: dict[str, list[DeploymentMetaEntry]] = {}
        raw_mh = data["deployment_meta_history"]
        if not isinstance(raw_mh, dict):
            raise fail_validation("Invalid deployment_meta_history")
        for did, entries in raw_mh.items():
            if did not in deployments or not isinstance(entries, list) or not entries:
                raise fail_validation("Invalid meta history entry")
            n = len(entries)
            meta_hist[did] = []
            for idx, m in enumerate(entries):
                if not isinstance(m, dict) or set(m.keys()) != {"effective_day", "criticality", "windows"}:
                    raise fail_validation("Invalid meta history item")
                eday, crit, wins = m["effective_day"], m["criticality"], m["windows"]
                if not valid_day(eday) or not is_strict_int(crit) or not (1 <= crit <= 5) or not isinstance(wins, list) or not wins or len(set(wins)) != len(wins) or not all(is_strict_int(w) and 0 <= w <= 6 for w in wins):
                    raise fail_validation("Invalid meta history values")
                meta_hist[did].append(DeploymentMetaEntry(seq=idx - n + 1, effective_day=eday, known_day=eday, criticality=crit, windows=list(wins)))

        scan_hist: dict[str, list[DeploymentScanEntry]] = {}
        raw_sh = data["deployment_scan_history"]
        if not isinstance(raw_sh, dict):
            raise fail_validation("Invalid deployment_scan_history")
        for did, entries in raw_sh.items():
            if did not in deployments or not isinstance(entries, list):
                raise fail_validation("Invalid scan history entry")
            n = len(entries)
            scan_hist[did] = []
            for idx, s in enumerate(entries):
                if not isinstance(s, dict) or set(s.keys()) != {"scan_day", "packages"} or not valid_day(s["scan_day"]):
                    raise fail_validation("Invalid scan history item")
                scan_hist[did].append(DeploymentScanEntry(seq=idx - n + 1, scan_day=s["scan_day"], known_day=s["scan_day"], packages=parse_pkg_list(s["packages"], releases, stage=3)))

        raw_eh = data["exposure_history"]
        if not isinstance(raw_eh, list):
            raise fail_validation("Invalid exposure_history")
        for iv in raw_eh:
            if not isinstance(iv, dict) or set(iv.keys()) != {"interval_id", "deployment_id", "advisory_id", "opened_day", "fix_by", "closed_day"}:
                raise fail_validation("Invalid exposure_history item")
            did, aid, oday, cday = iv["deployment_id"], iv["advisory_id"], iv["opened_day"], iv["closed_day"]
            if did not in deployments or aid not in advisories or not valid_day(oday) or (cday is not None and not valid_day(cday)):
                raise fail_validation("Invalid exposure_history values")
            imported_exp_hist.append(ImportedExposureInterval(deployment_id=did, advisory_id=aid, opened_day=oday, closed_day=cday))
    else:
        meta_hist = {
            did: [DeploymentMetaEntry(seq=0, effective_day=highest_day, known_day=highest_day, criticality=dep.criticality, windows=list(dep.windows))]
            for did, dep in deployments.items()
        }
        scan_hist = {
            did: [DeploymentScanEntry(seq=0, scan_day=dep.last_scan_day, known_day=dep.last_scan_day, packages=dict(dep.packages))]
            for did, dep in deployments.items()
            if dep.last_scan_day is not None
        }

    snapshot = StateSnapshot(
        highest_accepted_day=highest_day,
        min_as_of_day=min_as_of,
        min_known_day=highest_day,
        import_floor_day=highest_day,
        has_import_floor=True,
        next_seq=1,
        teams=teams,
        active_tokens=active_tokens,
        used_tokens=used_tokens,
        deployments=deployments,
        releases=releases,
        advisories=advisories,
        exposures=exposures,
        deployment_meta_history=meta_hist,
        deployment_scan_history=scan_hist,
        imported_open_at_floor=imported_open_at_floor,
        imported_dep_packages=imported_dep_packages,
        imported_exposure_history=imported_exp_hist,
        freezes=freezes,
        acceptances=[],
        plans=plans,
        idempotency=idempotency,
    )
    snapshot.rebuild_indexes()
    return snapshot
