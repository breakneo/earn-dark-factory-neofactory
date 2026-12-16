"""Durable SQLite WAL/FULL persistence engine (Stage 2)."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path

from app.models import (
    Advisory,
    Caller,
    Deployment,
    Exposure,
    Freeze,
    IdempotencyRecord,
    PackageKey,
    Plan,
    Release,
    VersionRange,
)
from app.state import StateSnapshot
from app.versions import parse_ecosystem_version


def _encode_packages(packages: dict[PackageKey, str]) -> str:
    return json.dumps(
        [
            {"ecosystem": eco, "package": pkg, "version": ver}
            for (eco, pkg), ver in sorted(packages.items())
        ],
        separators=(",", ":"),
    )


def _decode_packages(raw: str) -> dict[PackageKey, str]:
    items = json.loads(raw)
    return {(item["ecosystem"], item["package"]): item["version"] for item in items}


class SQLiteStore:
    """Durable SQLite persistence engine using WAL + synchronous=FULL."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        os.makedirs(Path(db_path).parent, exist_ok=True)
        self._conn = sqlite3.connect(
            db_path, isolation_level=None, check_same_thread=False
        )
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=FULL;")
        self._conn.execute("PRAGMA temp_store=MEMORY;")
        self._init_schema()

    def close(self) -> None:
        self._conn.close()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS teams (
                team_id TEXT PRIMARY KEY
            );
            CREATE TABLE IF NOT EXISTS active_tokens (
                token TEXT PRIMARY KEY,
                caller_id TEXT NOT NULL UNIQUE
            );
            CREATE TABLE IF NOT EXISTS used_tokens (
                token TEXT PRIMARY KEY
            );
            CREATE TABLE IF NOT EXISTS deployments (
                deployment_id TEXT PRIMARY KEY,
                team_id TEXT NOT NULL,
                criticality INTEGER NOT NULL,
                windows_json TEXT NOT NULL,
                packages_json TEXT NOT NULL,
                last_scan_day INTEGER
            );
            CREATE TABLE IF NOT EXISTS releases (
                ecosystem TEXT NOT NULL,
                package TEXT NOT NULL,
                version TEXT NOT NULL,
                day INTEGER NOT NULL,
                yanked_day INTEGER,
                PRIMARY KEY (ecosystem, package, version)
            );
            CREATE TABLE IF NOT EXISTS advisories (
                advisory_id TEXT PRIMARY KEY,
                ecosystem TEXT NOT NULL,
                package TEXT NOT NULL,
                ranges_json TEXT NOT NULL,
                severity INTEGER NOT NULL,
                likelihood INTEGER NOT NULL,
                published_day INTEGER NOT NULL,
                exploited_day INTEGER
            );
            CREATE TABLE IF NOT EXISTS exposures (
                deployment_id TEXT NOT NULL,
                advisory_id TEXT NOT NULL,
                opened_day INTEGER NOT NULL,
                fix_by INTEGER NOT NULL,
                PRIMARY KEY (deployment_id, advisory_id)
            );
            CREATE TABLE IF NOT EXISTS freezes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                deployment_id TEXT NOT NULL,
                from_day INTEGER NOT NULL,
                until_day INTEGER NOT NULL,
                day INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS plans (
                day INTEGER PRIMARY KEY,
                slots INTEGER NOT NULL,
                upgrades_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS idempotency (
                caller_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                request_body_canonical TEXT NOT NULL,
                status_code INTEGER NOT NULL,
                response_body_json TEXT NOT NULL,
                PRIMARY KEY (caller_id, idempotency_key)
            );
            """
        )

    def load_state(self) -> StateSnapshot:
        """Load complete persisted state from SQLite into memory on startup."""
        state = StateSnapshot()
        cur = self._conn.cursor()

        row = cur.execute(
            "SELECT value FROM meta WHERE key = 'highest_accepted_day'"
        ).fetchone()
        state.highest_accepted_day = int(row[0]) if row is not None else 0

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
                deployment_id=did,
                team_id=tid,
                criticality=crit,
                windows=json.loads(win_j),
                packages=_decode_packages(pkg_j),
                last_scan_day=lsd,
            )

        for eco, pkg, ver, rday, yday in cur.execute(
            "SELECT ecosystem, package, version, day, yanked_day FROM releases"
        ):
            parsed = parse_ecosystem_version(eco, ver)
            assert parsed is not None
            state.releases[(eco, pkg, parsed)] = Release(
                ecosystem=eco,
                package=pkg,
                version=ver,
                parsed=parsed,
                day=rday,
                yanked_day=yday,
            )

        for aid, eco, pkg, ranges_j, sev, lik, pday, eday in cur.execute(
            "SELECT advisory_id, ecosystem, package, ranges_json, severity, likelihood, published_day, exploited_day FROM advisories"
        ):
            ranges = [
                VersionRange.from_raw(eco, r["introduced"], r["fixed"])
                for r in json.loads(ranges_j)
            ]
            state.advisories[aid] = Advisory(
                advisory_id=aid,
                ecosystem=eco,
                package=pkg,
                ranges=ranges,
                severity=sev,
                likelihood=lik,
                published_day=pday,
                exploited_day=eday,
            )

        for did, aid, oday, fby in cur.execute(
            "SELECT deployment_id, advisory_id, opened_day, fix_by FROM exposures"
        ):
            state.exposures[(did, aid)] = Exposure(
                deployment_id=did, advisory_id=aid, opened_day=oday, fix_by=fby
            )

        for did, fday, uday, cday in cur.execute(
            "SELECT deployment_id, from_day, until_day, day FROM freezes ORDER BY id ASC"
        ):
            state.freezes.append(
                Freeze(deployment_id=did, from_day=fday, until_day=uday, day=cday)
            )

        for pday, slots, up_j in cur.execute(
            "SELECT day, slots, upgrades_json FROM plans"
        ):
            state.plans[pday] = Plan(
                day=pday, slots=slots, upgrades=json.loads(up_j)
            )

        for cid, ikey, method, path, req_c, status_c, resp_j in cur.execute(
            "SELECT caller_id, idempotency_key, method, path, request_body_canonical, status_code, response_body_json FROM idempotency"
        ):
            state.idempotency[(cid, ikey)] = IdempotencyRecord(
                caller_id=cid,
                idempotency_key=ikey,
                method=method,
                path=path,
                request_body_canonical=req_c,
                status_code=status_c,
                response_body=json.loads(resp_j),
            )

        state.rebuild_indexes()
        return state

    def replace_all(self, state: StateSnapshot) -> None:
        """Atomically replace all persisted tables with the given StateSnapshot."""
        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            for table in (
                "meta",
                "teams",
                "active_tokens",
                "used_tokens",
                "deployments",
                "releases",
                "advisories",
                "exposures",
                "freezes",
                "plans",
                "idempotency",
            ):
                cur.execute(f"DELETE FROM {table}")

            cur.execute(
                "INSERT INTO meta (key, value) VALUES ('highest_accepted_day', ?)",
                (str(state.highest_accepted_day),),
            )
            cur.executemany(
                "INSERT INTO teams (team_id) VALUES (?)",
                [(tid,) for tid in state.teams],
            )
            cur.executemany(
                "INSERT INTO used_tokens (token) VALUES (?)",
                [(tok,) for tok in state.used_tokens],
            )
            cur.executemany(
                "INSERT INTO active_tokens (token, caller_id) VALUES (?, ?)",
                [(tok, c.caller_id) for tok, c in state.active_tokens.items()],
            )
            cur.executemany(
                "INSERT INTO deployments (deployment_id, team_id, criticality, windows_json, packages_json, last_scan_day) VALUES (?, ?, ?, ?, ?, ?)",
                [
                    (
                        d.deployment_id,
                        d.team_id,
                        d.criticality,
                        json.dumps(d.windows),
                        _encode_packages(d.packages),
                        d.last_scan_day,
                    )
                    for d in state.deployments.values()
                ],
            )
            cur.executemany(
                "INSERT INTO releases (ecosystem, package, version, day, yanked_day) VALUES (?, ?, ?, ?, ?)",
                [
                    (r.ecosystem, r.package, r.version, r.day, r.yanked_day)
                    for r in state.releases.values()
                ],
            )
            cur.executemany(
                "INSERT INTO advisories (advisory_id, ecosystem, package, ranges_json, severity, likelihood, published_day, exploited_day) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        a.advisory_id,
                        a.ecosystem,
                        a.package,
                        json.dumps([r.to_dict() for r in a.ranges]),
                        a.severity,
                        a.likelihood,
                        a.published_day,
                        a.exploited_day,
                    )
                    for a in state.advisories.values()
                ],
            )
            cur.executemany(
                "INSERT INTO exposures (deployment_id, advisory_id, opened_day, fix_by) VALUES (?, ?, ?, ?)",
                [
                    (e.deployment_id, e.advisory_id, e.opened_day, e.fix_by)
                    for e in state.exposures.values()
                ],
            )
            cur.executemany(
                "INSERT INTO freezes (deployment_id, from_day, until_day, day) VALUES (?, ?, ?, ?)",
                [
                    (f.deployment_id, f.from_day, f.until_day, f.day)
                    for f in state.freezes
                ],
            )
            cur.executemany(
                "INSERT INTO plans (day, slots, upgrades_json) VALUES (?, ?, ?)",
                [(p.day, p.slots, json.dumps(p.upgrades)) for p in state.plans.values()],
            )
            cur.executemany(
                "INSERT INTO idempotency (caller_id, idempotency_key, method, path, request_body_canonical, status_code, response_body_json) VALUES (?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        rec.caller_id,
                        rec.idempotency_key,
                        rec.method,
                        rec.path,
                        rec.request_body_canonical,
                        rec.status_code,
                        json.dumps(rec.response_body, separators=(",", ":")),
                    )
                    for rec in state.idempotency.values()
                ],
            )
            cur.execute("COMMIT")
        except Exception:
            cur.execute("ROLLBACK")
            raise

    def _insert_idempotency(self, cur: sqlite3.Cursor, rec: IdempotencyRecord) -> None:
        cur.execute(
            "INSERT INTO idempotency (caller_id, idempotency_key, method, path, request_body_canonical, status_code, response_body_json) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                rec.caller_id,
                rec.idempotency_key,
                rec.method,
                rec.path,
                rec.request_body_canonical,
                rec.status_code,
                json.dumps(rec.response_body, separators=(",", ":")),
            ),
        )

    def _set_highest_day(self, cur: sqlite3.Cursor, day: int) -> None:
        cur.execute(
            "INSERT INTO meta (key, value) VALUES ('highest_accepted_day', ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (str(day),),
        )

    def persist_idempotency_only(self, rec: IdempotencyRecord) -> None:
        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            self._insert_idempotency(cur, rec)
            cur.execute("COMMIT")
        except Exception:
            cur.execute("ROLLBACK")
            raise

    def persist_token_rotation(
        self,
        *,
        old_token: str | None,
        new_token: str,
        caller_id: str,
        highest_day: int,
        rec: IdempotencyRecord,
    ) -> None:
        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            if old_token is not None:
                cur.execute("DELETE FROM active_tokens WHERE token = ?", (old_token,))
            cur.execute(
                "INSERT INTO active_tokens (token, caller_id) VALUES (?, ?)",
                (new_token, caller_id),
            )
            cur.execute("INSERT INTO used_tokens (token) VALUES (?)", (new_token,))
            self._set_highest_day(cur, highest_day)
            self._insert_idempotency(cur, rec)
            cur.execute("COMMIT")
        except Exception:
            cur.execute("ROLLBACK")
            raise

    def persist_release(
        self, *, release: Release, highest_day: int, rec: IdempotencyRecord
    ) -> None:
        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            cur.execute(
                "INSERT INTO releases (ecosystem, package, version, day, yanked_day) VALUES (?, ?, ?, ?, ?)",
                (release.ecosystem, release.package, release.version, release.day, release.yanked_day),
            )
            self._set_highest_day(cur, highest_day)
            self._insert_idempotency(cur, rec)
            cur.execute("COMMIT")
        except Exception:
            cur.execute("ROLLBACK")
            raise

    def persist_yank(
        self,
        *,
        ecosystem: str,
        package: str,
        version: str,
        yanked_day: int,
        highest_day: int,
        rec: IdempotencyRecord,
    ) -> None:
        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            cur.execute(
                "UPDATE releases SET yanked_day = ? WHERE ecosystem = ? AND package = ? AND version = ?",
                (yanked_day, ecosystem, package, version),
            )
            self._set_highest_day(cur, highest_day)
            self._insert_idempotency(cur, rec)
            cur.execute("COMMIT")
        except Exception:
            cur.execute("ROLLBACK")
            raise

    def persist_freeze(
        self, *, freeze: Freeze, highest_day: int, rec: IdempotencyRecord
    ) -> None:
        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            cur.execute(
                "INSERT INTO freezes (deployment_id, from_day, until_day, day) VALUES (?, ?, ?, ?)",
                (freeze.deployment_id, freeze.from_day, freeze.until_day, freeze.day),
            )
            self._set_highest_day(cur, highest_day)
            self._insert_idempotency(cur, rec)
            cur.execute("COMMIT")
        except Exception:
            cur.execute("ROLLBACK")
            raise

    def persist_advisory(
        self,
        *,
        advisory: Advisory,
        new_exposures: list[Exposure],
        highest_day: int,
        rec: IdempotencyRecord,
    ) -> None:
        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            cur.execute(
                "INSERT INTO advisories (advisory_id, ecosystem, package, ranges_json, severity, likelihood, published_day, exploited_day) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    advisory.advisory_id,
                    advisory.ecosystem,
                    advisory.package,
                    json.dumps([r.to_dict() for r in advisory.ranges]),
                    advisory.severity,
                    advisory.likelihood,
                    advisory.published_day,
                    advisory.exploited_day,
                ),
            )
            if new_exposures:
                cur.executemany(
                    "INSERT INTO exposures (deployment_id, advisory_id, opened_day, fix_by) VALUES (?, ?, ?, ?)",
                    [(e.deployment_id, e.advisory_id, e.opened_day, e.fix_by) for e in new_exposures],
                )
            self._set_highest_day(cur, highest_day)
            self._insert_idempotency(cur, rec)
            cur.execute("COMMIT")
        except Exception:
            cur.execute("ROLLBACK")
            raise

    def persist_exploited(
        self,
        *,
        advisory_id: str,
        exploited_day: int,
        highest_day: int,
        rec: IdempotencyRecord,
    ) -> None:
        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            cur.execute(
                "UPDATE advisories SET exploited_day = ? WHERE advisory_id = ?",
                (exploited_day, advisory_id),
            )
            self._set_highest_day(cur, highest_day)
            self._insert_idempotency(cur, rec)
            cur.execute("COMMIT")
        except Exception:
            cur.execute("ROLLBACK")
            raise

    def persist_scan(
        self,
        *,
        deployment_id: str,
        packages: dict[PackageKey, str],
        scan_day: int,
        closed_advisory_ids: list[str],
        opened_exposures: list[Exposure],
        highest_day: int,
        rec: IdempotencyRecord,
    ) -> None:
        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            cur.execute(
                "UPDATE deployments SET packages_json = ?, last_scan_day = ? WHERE deployment_id = ?",
                (_encode_packages(packages), scan_day, deployment_id),
            )
            if closed_advisory_ids:
                cur.executemany(
                    "DELETE FROM exposures WHERE deployment_id = ? AND advisory_id = ?",
                    [(deployment_id, aid) for aid in closed_advisory_ids],
                )
            if opened_exposures:
                cur.executemany(
                    "INSERT INTO exposures (deployment_id, advisory_id, opened_day, fix_by) VALUES (?, ?, ?, ?)",
                    [(e.deployment_id, e.advisory_id, e.opened_day, e.fix_by) for e in opened_exposures],
                )
            self._set_highest_day(cur, highest_day)
            self._insert_idempotency(cur, rec)
            cur.execute("COMMIT")
        except Exception:
            cur.execute("ROLLBACK")
            raise

    def persist_deployment_change(
        self,
        *,
        deployment_id: str,
        criticality: int,
        windows: list[int],
        highest_day: int,
        rec: IdempotencyRecord,
    ) -> None:
        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            cur.execute(
                "UPDATE deployments SET criticality = ?, windows_json = ? WHERE deployment_id = ?",
                (criticality, json.dumps(windows), deployment_id),
            )
            self._set_highest_day(cur, highest_day)
            self._insert_idempotency(cur, rec)
            cur.execute("COMMIT")
        except Exception:
            cur.execute("ROLLBACK")
            raise

    def persist_plan(
        self, *, plan: Plan, highest_day: int, rec: IdempotencyRecord
    ) -> None:
        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            cur.execute(
                "INSERT INTO plans (day, slots, upgrades_json) VALUES (?, ?, ?)",
                (plan.day, plan.slots, json.dumps(plan.upgrades)),
            )
            self._set_highest_day(cur, highest_day)
            self._insert_idempotency(cur, rec)
            cur.execute("COMMIT")
        except Exception:
            cur.execute("ROLLBACK")
            raise
