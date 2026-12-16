"""Durable SQLite WAL/FULL persistence engine with bi-temporal events (Stage 4)."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path

from app.models import (
    Acceptance,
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
)
from app.state import StateSnapshot
from app.versions import parse_ecosystem_version


def _enc_pkgs(packages: dict[PackageKey, str]) -> str:
    return json.dumps(
        [{"ecosystem": e, "package": p, "version": v} for (e, p), v in sorted(packages.items())],
        separators=(",", ":"),
    )


def _dec_pkgs(raw: str) -> dict[PackageKey, str]:
    return {(i["ecosystem"], i["package"]): i["version"] for i in json.loads(raw)}


def _enc_reqs(requires: list[Requirement]) -> str:
    return json.dumps([r.to_dict() for r in requires], separators=(",", ":"))


def _dec_reqs(eco: str, raw: str) -> list[Requirement]:
    return [
        Requirement(
            package=i["package"],
            range=VersionRange.from_raw(eco, i["range"]["introduced"], i["range"]["fixed"]),
        )
        for i in json.loads(raw)
    ]


def _enc_ranges(ranges: list[VersionRange] | None) -> str | None:
    if ranges is None:
        return None
    return json.dumps([r.to_dict() for r in ranges], separators=(",", ":"))


def _dec_ranges(eco: str, raw: str | None) -> list[VersionRange] | None:
    if raw is None:
        return None
    return [VersionRange.from_raw(eco, r["introduced"], r["fixed"]) for r in json.loads(raw)]


class SQLiteStore:
    """Durable SQLite persistence engine using WAL + synchronous=FULL."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        os.makedirs(Path(db_path).parent, exist_ok=True)
        self._conn = sqlite3.connect(db_path, isolation_level=None, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=FULL;")
        self._conn.execute("PRAGMA temp_store=MEMORY;")
        self._init_schema()

    def close(self) -> None:
        self._conn.close()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS teams (team_id TEXT PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS active_tokens (token TEXT PRIMARY KEY, caller_id TEXT NOT NULL UNIQUE);
            CREATE TABLE IF NOT EXISTS used_tokens (token TEXT PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS deployments (
                deployment_id TEXT PRIMARY KEY, team_id TEXT NOT NULL,
                criticality INTEGER NOT NULL, windows_json TEXT NOT NULL,
                packages_json TEXT NOT NULL, last_scan_day INTEGER
            );
            CREATE TABLE IF NOT EXISTS releases (
                ecosystem TEXT NOT NULL, package TEXT NOT NULL, version TEXT NOT NULL,
                day INTEGER NOT NULL, requires_json TEXT NOT NULL, yanked_day INTEGER,
                PRIMARY KEY (ecosystem, package, version)
            );
            CREATE TABLE IF NOT EXISTS advisories (
                advisory_id TEXT PRIMARY KEY, ecosystem TEXT NOT NULL, package TEXT NOT NULL,
                ranges_json TEXT NOT NULL, severity INTEGER NOT NULL, likelihood INTEGER NOT NULL,
                published_day INTEGER NOT NULL, exploited_day INTEGER, exploited_known_day INTEGER,
                amended_day INTEGER, withdrawn_day INTEGER
            );
            CREATE TABLE IF NOT EXISTS advisory_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT, advisory_id TEXT NOT NULL,
                seq INTEGER NOT NULL, event_day INTEGER NOT NULL, known_day INTEGER NOT NULL,
                kind TEXT NOT NULL, ranges_json TEXT, severity INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS exposures (
                deployment_id TEXT NOT NULL, advisory_id TEXT NOT NULL, opened_day INTEGER NOT NULL,
                PRIMARY KEY (deployment_id, advisory_id)
            );
            CREATE TABLE IF NOT EXISTS deployment_meta_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT, deployment_id TEXT NOT NULL,
                seq INTEGER NOT NULL, effective_day INTEGER NOT NULL, known_day INTEGER NOT NULL,
                criticality INTEGER NOT NULL, windows_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS deployment_scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT, deployment_id TEXT NOT NULL,
                seq INTEGER NOT NULL, scan_day INTEGER NOT NULL, known_day INTEGER NOT NULL,
                packages_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS imported_seeds (
                kind TEXT NOT NULL, key1 TEXT NOT NULL, key2 TEXT NOT NULL, payload_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS freezes (
                id INTEGER PRIMARY KEY AUTOINCREMENT, deployment_id TEXT NOT NULL,
                from_day INTEGER NOT NULL, until_day INTEGER NOT NULL, day INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS acceptances (
                id INTEGER PRIMARY KEY AUTOINCREMENT, deployment_id TEXT NOT NULL,
                advisory_id TEXT NOT NULL, from_day INTEGER NOT NULL,
                until_day INTEGER NOT NULL, known_day INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS plans (
                day INTEGER PRIMARY KEY, slots INTEGER NOT NULL, upgrades_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS idempotency (
                caller_id TEXT NOT NULL, idempotency_key TEXT NOT NULL,
                method TEXT NOT NULL, path TEXT NOT NULL, request_body_canonical TEXT NOT NULL,
                status_code INTEGER NOT NULL, response_body_json TEXT NOT NULL,
                PRIMARY KEY (caller_id, idempotency_key)
            );
            """
        )

    def load_state(self) -> StateSnapshot:
        state = StateSnapshot()
        cur = self._conn.cursor()

        meta = dict(cur.execute("SELECT key, value FROM meta").fetchall())
        state.highest_accepted_day = int(meta.get("highest_accepted_day", "0"))
        state.min_as_of_day = int(meta.get("min_as_of_day", "0"))
        state.min_known_day = int(meta.get("min_known_day", "0"))
        state.import_floor_day = int(meta.get("import_floor_day", "0"))
        state.has_import_floor = meta.get("has_import_floor", "0") == "1"
        state.next_seq = int(meta.get("next_seq", "1"))

        for (tid,) in cur.execute("SELECT team_id FROM teams"):
            state.teams.add(tid)
        for (tok,) in cur.execute("SELECT token FROM used_tokens"):
            state.used_tokens.add(tok)
        for tok, cid in cur.execute("SELECT token, caller_id FROM active_tokens"):
            state.active_tokens[tok] = Caller.from_caller_id(cid)

        for did, tid, crit, win_j, pkg_j, lsd in cur.execute(
            "SELECT deployment_id, team_id, criticality, windows_json, packages_json, last_scan_day FROM deployments"
        ):
            state.deployments[did] = Deployment(
                deployment_id=did, team_id=tid, criticality=crit,
                windows=json.loads(win_j), packages=_dec_pkgs(pkg_j), last_scan_day=lsd,
            )

        for eco, pkg, ver, rday, req_j, yday in cur.execute(
            "SELECT ecosystem, package, version, day, requires_json, yanked_day FROM releases"
        ):
            parsed = parse_ecosystem_version(eco, ver)
            assert parsed is not None
            state.releases[(eco, pkg, parsed)] = Release(
                ecosystem=eco, package=pkg, version=ver, parsed=parsed,
                day=rday, requires=_dec_reqs(eco, req_j), yanked_day=yday,
            )

        for aid, eco, pkg, rng_j, sev, lik, pday, eday, ekday, aday, wday in cur.execute(
            "SELECT advisory_id, ecosystem, package, ranges_json, severity, likelihood, published_day, exploited_day, exploited_known_day, amended_day, withdrawn_day FROM advisories"
        ):
            state.advisories[aid] = Advisory(
                advisory_id=aid, ecosystem=eco, package=pkg,
                ranges=_dec_ranges(eco, rng_j) or [], severity=sev, likelihood=lik,
                published_day=pday, exploited_day=eday, exploited_known_day=ekday,
                amended_day=aday, withdrawn_day=wday, events=[],
            )

        for aid, seq, eday, kday, kind, rng_j, sev in cur.execute(
            "SELECT advisory_id, seq, event_day, known_day, kind, ranges_json, severity FROM advisory_events ORDER BY id ASC"
        ):
            adv = state.advisories[aid]
            adv.events.append(
                AdvisoryEvent(
                    seq=seq, event_day=eday, known_day=kday, kind=kind,
                    ranges=_dec_ranges(adv.ecosystem, rng_j), severity=sev,
                )
            )

        for did, aid, oday in cur.execute("SELECT deployment_id, advisory_id, opened_day FROM exposures"):
            state.exposures[(did, aid)] = Exposure(deployment_id=did, advisory_id=aid, opened_day=oday)

        for did, seq, eday, kday, crit, win_j in cur.execute(
            "SELECT deployment_id, seq, effective_day, known_day, criticality, windows_json FROM deployment_meta_history ORDER BY id ASC"
        ):
            state.deployment_meta_history.setdefault(did, []).append(
                DeploymentMetaEntry(seq=seq, effective_day=eday, known_day=kday, criticality=crit, windows=json.loads(win_j))
            )

        for did, seq, sday, kday, pkg_j in cur.execute(
            "SELECT deployment_id, seq, scan_day, known_day, packages_json FROM deployment_scan_history ORDER BY id ASC"
        ):
            state.deployment_scan_history.setdefault(did, []).append(
                DeploymentScanEntry(seq=seq, scan_day=sday, known_day=kday, packages=_dec_pkgs(pkg_j))
            )

        for kind, k1, k2, pjson in cur.execute("SELECT kind, key1, key2, payload_json FROM imported_seeds"):
            if kind == "open_floor":
                state.imported_open_at_floor[(k1, k2)] = int(json.loads(pjson))
            elif kind == "dep_pkgs":
                state.imported_dep_packages[k1] = _dec_pkgs(pjson)
            elif kind == "exp_hist":
                obj = json.loads(pjson)
                state.imported_exposure_history.append(
                    ImportedExposureInterval(
                        deployment_id=k1, advisory_id=k2,
                        opened_day=obj["opened_day"], closed_day=obj["closed_day"],
                    )
                )

        for did, fday, uday, cday in cur.execute("SELECT deployment_id, from_day, until_day, day FROM freezes ORDER BY id ASC"):
            state.freezes.append(Freeze(deployment_id=did, from_day=fday, until_day=uday, day=cday))

        for did, aid, fday, uday, kday in cur.execute("SELECT deployment_id, advisory_id, from_day, until_day, known_day FROM acceptances ORDER BY id ASC"):
            state.acceptances.append(Acceptance(deployment_id=did, advisory_id=aid, from_day=fday, until_day=uday, known_day=kday))

        for pday, slots, up_j in cur.execute("SELECT day, slots, upgrades_json FROM plans"):
            state.plans[pday] = Plan(day=pday, slots=slots, upgrades=json.loads(up_j))

        for cid, ikey, method, path, req_c, sc, rj in cur.execute(
            "SELECT caller_id, idempotency_key, method, path, request_body_canonical, status_code, response_body_json FROM idempotency"
        ):
            state.idempotency[(cid, ikey)] = IdempotencyRecord(
                caller_id=cid, idempotency_key=ikey, method=method, path=path,
                request_body_canonical=req_c, status_code=sc, response_body=json.loads(rj),
            )

        state.rebuild_indexes()
        return state

    def replace_all(self, state: StateSnapshot) -> None:
        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            for tbl in (
                "meta", "teams", "active_tokens", "used_tokens", "deployments",
                "releases", "advisories", "advisory_events", "exposures",
                "deployment_meta_history", "deployment_scan_history",
                "imported_seeds", "freezes", "acceptances", "plans", "idempotency",
            ):
                cur.execute(f"DELETE FROM {tbl}")

            cur.executemany(
                "INSERT INTO meta (key, value) VALUES (?, ?)",
                [
                    ("highest_accepted_day", str(state.highest_accepted_day)),
                    ("min_as_of_day", str(state.min_as_of_day)),
                    ("min_known_day", str(state.min_known_day)),
                    ("import_floor_day", str(state.import_floor_day)),
                    ("has_import_floor", "1" if state.has_import_floor else "0"),
                    ("next_seq", str(state.next_seq)),
                ],
            )
            cur.executemany("INSERT INTO teams (team_id) VALUES (?)", [(t,) for t in state.teams])
            cur.executemany("INSERT INTO used_tokens (token) VALUES (?)", [(t,) for t in state.used_tokens])
            cur.executemany(
                "INSERT INTO active_tokens (token, caller_id) VALUES (?, ?)",
                [(t, c.caller_id) for t, c in state.active_tokens.items()],
            )
            cur.executemany(
                "INSERT INTO deployments VALUES (?, ?, ?, ?, ?, ?)",
                [(d.deployment_id, d.team_id, d.criticality, json.dumps(d.windows), _enc_pkgs(d.packages), d.last_scan_day) for d in state.deployments.values()],
            )
            cur.executemany(
                "INSERT INTO releases VALUES (?, ?, ?, ?, ?, ?)",
                [(r.ecosystem, r.package, r.version, r.day, _enc_reqs(r.requires), r.yanked_day) for r in state.releases.values()],
            )
            cur.executemany(
                "INSERT INTO advisories VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [(a.advisory_id, a.ecosystem, a.package, _enc_ranges(a.ranges), a.severity, a.likelihood, a.published_day, a.exploited_day, a.exploited_known_day, a.amended_day, a.withdrawn_day) for a in state.advisories.values()],
            )
            cur.executemany(
                "INSERT INTO advisory_events (advisory_id, seq, event_day, known_day, kind, ranges_json, severity) VALUES (?, ?, ?, ?, ?, ?, ?)",
                [(a.advisory_id, ev.seq, ev.event_day, ev.known_day, ev.kind, _enc_ranges(ev.ranges), ev.severity) for a in state.advisories.values() for ev in a.events],
            )
            cur.executemany(
                "INSERT INTO exposures VALUES (?, ?, ?)",
                [(e.deployment_id, e.advisory_id, e.opened_day) for e in state.exposures.values()],
            )
            cur.executemany(
                "INSERT INTO deployment_meta_history (deployment_id, seq, effective_day, known_day, criticality, windows_json) VALUES (?, ?, ?, ?, ?, ?)",
                [(did, m.seq, m.effective_day, m.known_day, m.criticality, json.dumps(m.windows)) for did, entries in state.deployment_meta_history.items() for m in entries],
            )
            cur.executemany(
                "INSERT INTO deployment_scan_history (deployment_id, seq, scan_day, known_day, packages_json) VALUES (?, ?, ?, ?, ?)",
                [(did, s.seq, s.scan_day, s.known_day, _enc_pkgs(s.packages)) for did, entries in state.deployment_scan_history.items() for s in entries],
            )
            seeds = (
                [("open_floor", did, aid, json.dumps(oday)) for (did, aid), oday in state.imported_open_at_floor.items()]
                + [("dep_pkgs", did, "", _enc_pkgs(pkgs)) for did, pkgs in state.imported_dep_packages.items()]
                + [("exp_hist", iv.deployment_id, iv.advisory_id, json.dumps({"opened_day": iv.opened_day, "closed_day": iv.closed_day})) for iv in state.imported_exposure_history]
            )
            if seeds:
                cur.executemany("INSERT INTO imported_seeds VALUES (?, ?, ?, ?)", seeds)
            cur.executemany(
                "INSERT INTO freezes (deployment_id, from_day, until_day, day) VALUES (?, ?, ?, ?)",
                [(f.deployment_id, f.from_day, f.until_day, f.day) for f in state.freezes],
            )
            cur.executemany(
                "INSERT INTO acceptances (deployment_id, advisory_id, from_day, until_day, known_day) VALUES (?, ?, ?, ?, ?)",
                [(a.deployment_id, a.advisory_id, a.from_day, a.until_day, a.known_day) for a in state.acceptances],
            )
            cur.executemany(
                "INSERT INTO plans VALUES (?, ?, ?)",
                [(p.day, p.slots, json.dumps(p.upgrades)) for p in state.plans.values()],
            )
            cur.executemany(
                "INSERT INTO idempotency VALUES (?, ?, ?, ?, ?, ?, ?)",
                [(r.caller_id, r.idempotency_key, r.method, r.path, r.request_body_canonical, r.status_code, json.dumps(r.response_body, separators=(",", ":"))) for r in state.idempotency.values()],
            )
            cur.execute("COMMIT")
        except Exception:
            cur.execute("ROLLBACK")
            raise

    def _finish_tx(
        self, cur: sqlite3.Cursor, *, highest_day: int, next_seq: int | None, rec: IdempotencyRecord
    ) -> None:
        cur.execute(
            "INSERT INTO meta (key, value) VALUES ('highest_accepted_day', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (str(highest_day),),
        )
        if next_seq is not None:
            cur.execute(
                "INSERT INTO meta (key, value) VALUES ('next_seq', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (str(next_seq),),
            )
        cur.execute(
            "INSERT INTO idempotency VALUES (?, ?, ?, ?, ?, ?, ?)",
            (rec.caller_id, rec.idempotency_key, rec.method, rec.path, rec.request_body_canonical, rec.status_code, json.dumps(rec.response_body, separators=(",", ":"))),
        )

    def _run_tx(self, fn) -> None:
        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            fn(cur)
            cur.execute("COMMIT")
        except Exception:
            cur.execute("ROLLBACK")
            raise

    def persist_idempotency_only(self, rec: IdempotencyRecord) -> None:
        self._run_tx(
            lambda cur: cur.execute(
                "INSERT INTO idempotency VALUES (?, ?, ?, ?, ?, ?, ?)",
                (rec.caller_id, rec.idempotency_key, rec.method, rec.path, rec.request_body_canonical, rec.status_code, json.dumps(rec.response_body, separators=(",", ":"))),
            )
        )

    def persist_token_rotation(self, *, old_token: str | None, new_token: str, caller_id: str, highest_day: int, rec: IdempotencyRecord) -> None:
        def _op(cur: sqlite3.Cursor) -> None:
            if old_token is not None:
                cur.execute("DELETE FROM active_tokens WHERE token = ?", (old_token,))
            cur.execute("INSERT INTO active_tokens VALUES (?, ?)", (new_token, caller_id))
            cur.execute("INSERT INTO used_tokens VALUES (?)", (new_token,))
            self._finish_tx(cur, highest_day=highest_day, next_seq=None, rec=rec)
        self._run_tx(_op)

    def persist_release(self, *, release: Release, highest_day: int, rec: IdempotencyRecord) -> None:
        def _op(cur: sqlite3.Cursor) -> None:
            cur.execute(
                "INSERT INTO releases VALUES (?, ?, ?, ?, ?, ?)",
                (release.ecosystem, release.package, release.version, release.day, _enc_reqs(release.requires), release.yanked_day),
            )
            self._finish_tx(cur, highest_day=highest_day, next_seq=None, rec=rec)
        self._run_tx(_op)

    def persist_yank(self, *, ecosystem: str, package: str, version: str, yanked_day: int, highest_day: int, rec: IdempotencyRecord) -> None:
        def _op(cur: sqlite3.Cursor) -> None:
            cur.execute("UPDATE releases SET yanked_day = ? WHERE ecosystem = ? AND package = ? AND version = ?", (yanked_day, ecosystem, package, version))
            self._finish_tx(cur, highest_day=highest_day, next_seq=None, rec=rec)
        self._run_tx(_op)

    def persist_freeze(self, *, freeze: Freeze, highest_day: int, rec: IdempotencyRecord) -> None:
        def _op(cur: sqlite3.Cursor) -> None:
            cur.execute("INSERT INTO freezes (deployment_id, from_day, until_day, day) VALUES (?, ?, ?, ?)", (freeze.deployment_id, freeze.from_day, freeze.until_day, freeze.day))
            self._finish_tx(cur, highest_day=highest_day, next_seq=None, rec=rec)
        self._run_tx(_op)

    def persist_acceptance(self, *, acceptance: Acceptance, highest_day: int, rec: IdempotencyRecord) -> None:
        def _op(cur: sqlite3.Cursor) -> None:
            cur.execute("INSERT INTO acceptances (deployment_id, advisory_id, from_day, until_day, known_day) VALUES (?, ?, ?, ?, ?)", (acceptance.deployment_id, acceptance.advisory_id, acceptance.from_day, acceptance.until_day, acceptance.known_day))
            self._finish_tx(cur, highest_day=highest_day, next_seq=None, rec=rec)
        self._run_tx(_op)

    def persist_advisory(self, *, advisory: Advisory, event: AdvisoryEvent, live_exposures: list[Exposure], highest_day: int, next_seq: int, rec: IdempotencyRecord) -> None:
        def _op(cur: sqlite3.Cursor) -> None:
            cur.execute(
                "INSERT INTO advisories VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (advisory.advisory_id, advisory.ecosystem, advisory.package, _enc_ranges(advisory.ranges), advisory.severity, advisory.likelihood, advisory.published_day, advisory.exploited_day, advisory.exploited_known_day, advisory.amended_day, advisory.withdrawn_day),
            )
            cur.execute(
                "INSERT INTO advisory_events (advisory_id, seq, event_day, known_day, kind, ranges_json, severity) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (advisory.advisory_id, event.seq, event.event_day, event.known_day, event.kind, _enc_ranges(event.ranges), event.severity),
            )
            if live_exposures:
                cur.executemany("INSERT OR REPLACE INTO exposures VALUES (?, ?, ?)", [(e.deployment_id, e.advisory_id, e.opened_day) for e in live_exposures])
            self._finish_tx(cur, highest_day=highest_day, next_seq=next_seq, rec=rec)
        self._run_tx(_op)

    def persist_advisory_revision(self, *, advisory: Advisory, event: AdvisoryEvent, new_live_for_adv: list[Exposure], highest_day: int, next_seq: int, rec: IdempotencyRecord) -> None:
        def _op(cur: sqlite3.Cursor) -> None:
            cur.execute(
                "UPDATE advisories SET ranges_json = ?, severity = ?, amended_day = ?, withdrawn_day = ? WHERE advisory_id = ?",
                (_enc_ranges(advisory.ranges), advisory.severity, advisory.amended_day, advisory.withdrawn_day, advisory.advisory_id),
            )
            cur.execute(
                "INSERT INTO advisory_events (advisory_id, seq, event_day, known_day, kind, ranges_json, severity) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (advisory.advisory_id, event.seq, event.event_day, event.known_day, event.kind, _enc_ranges(event.ranges), event.severity),
            )
            cur.execute("DELETE FROM exposures WHERE advisory_id = ?", (advisory.advisory_id,))
            if new_live_for_adv:
                cur.executemany("INSERT INTO exposures VALUES (?, ?, ?)", [(e.deployment_id, e.advisory_id, e.opened_day) for e in new_live_for_adv])
            self._finish_tx(cur, highest_day=highest_day, next_seq=next_seq, rec=rec)
        self._run_tx(_op)

    def persist_exploited(self, *, advisory_id: str, exploited_day: int, exploited_known_day: int, highest_day: int, rec: IdempotencyRecord) -> None:
        def _op(cur: sqlite3.Cursor) -> None:
            cur.execute("UPDATE advisories SET exploited_day = ?, exploited_known_day = ? WHERE advisory_id = ?", (exploited_day, exploited_known_day, advisory_id))
            self._finish_tx(cur, highest_day=highest_day, next_seq=None, rec=rec)
        self._run_tx(_op)

    def persist_scan(self, *, deployment_id: str, current_packages: dict[PackageKey, str], last_scan_day: int, scan_entry: DeploymentScanEntry, new_live_for_dep: list[Exposure], highest_day: int, next_seq: int, rec: IdempotencyRecord) -> None:
        def _op(cur: sqlite3.Cursor) -> None:
            cur.execute("UPDATE deployments SET packages_json = ?, last_scan_day = ? WHERE deployment_id = ?", (_enc_pkgs(current_packages), last_scan_day, deployment_id))
            cur.execute("INSERT INTO deployment_scan_history (deployment_id, seq, scan_day, known_day, packages_json) VALUES (?, ?, ?, ?, ?)", (deployment_id, scan_entry.seq, scan_entry.scan_day, scan_entry.known_day, _enc_pkgs(scan_entry.packages)))
            cur.execute("DELETE FROM exposures WHERE deployment_id = ?", (deployment_id,))
            if new_live_for_dep:
                cur.executemany("INSERT INTO exposures VALUES (?, ?, ?)", [(e.deployment_id, e.advisory_id, e.opened_day) for e in new_live_for_dep])
            self._finish_tx(cur, highest_day=highest_day, next_seq=next_seq, rec=rec)
        self._run_tx(_op)

    def persist_deployment_change(self, *, deployment_id: str, meta_entry: DeploymentMetaEntry, highest_day: int, next_seq: int, rec: IdempotencyRecord) -> None:
        def _op(cur: sqlite3.Cursor) -> None:
            win_j = json.dumps(meta_entry.windows)
            cur.execute("UPDATE deployments SET criticality = ?, windows_json = ? WHERE deployment_id = ?", (meta_entry.criticality, win_j, deployment_id))
            cur.execute("INSERT INTO deployment_meta_history (deployment_id, seq, effective_day, known_day, criticality, windows_json) VALUES (?, ?, ?, ?, ?, ?)", (deployment_id, meta_entry.seq, meta_entry.effective_day, meta_entry.known_day, meta_entry.criticality, win_j))
            self._finish_tx(cur, highest_day=highest_day, next_seq=next_seq, rec=rec)
        self._run_tx(_op)

    def persist_plan(self, *, plan: Plan, highest_day: int, rec: IdempotencyRecord) -> None:
        def _op(cur: sqlite3.Cursor) -> None:
            cur.execute("INSERT INTO plans VALUES (?, ?, ?)", (plan.day, plan.slots, json.dumps(plan.upgrades)))
            self._finish_tx(cur, highest_day=highest_day, next_seq=None, rec=rec)
        self._run_tx(_op)
