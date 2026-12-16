"""Comprehensive Stage 4 tests: amendments, withdrawals, late exploits/scans, known, acceptances, Stage-3 import."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from app.errors import ApiError
from app.service import ExposureService
from app.storage import SQLiteStore


def _j(obj: Any) -> bytes:
    return json.dumps(obj).encode("utf-8")


def _auth(tok: str) -> list[str]:
    return [f"Bearer {tok}"]


def _run(coro: Any) -> Any:
    return asyncio.run(coro)


def _base_reset() -> dict[str, Any]:
    return {
        "teams": [
            {"team_id": "t1", "token": "tok-t1"},
            {"team_id": "t2", "token": "tok-t2"},
        ],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
        ],
        "feed_token": "tok-feed",
        "scanner_token": "tok-scan",
        "ops_token": "tok-ops",
    }


@pytest.fixture()
def svc(tmp_path: Path) -> ExposureService:
    service = ExposureService(SQLiteStore(str(tmp_path / "s4.db")))
    yield service
    service.close()


def test_amendments_withdrawals_and_dynamic_fix_by(svc: ExposureService) -> None:
    _run(svc.reset(_j(_base_reset())))
    for i, ver in enumerate(["1.0.0", "1.2.0", "1.3.0"]):
        _run(svc.create_release(_auth("tok-feed"), [f"r-{i}"], _j({"package": "libz", "version": ver, "day": 0})))

    st, adv0 = _run(svc.create_advisory(_auth("tok-feed"), ["a1"], _j({
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
        "severity": 75, "likelihood": 100, "day": 2,
    })))
    assert st == 201
    assert adv0["advisory"]["amended_day"] is None
    assert adv0["advisory"]["withdrawn_day"] is None

    # Day 4: d1 runs 1.0.0 (exposed, opened=4, sev=75 -> fix_by=34); d2 runs 1.2.0 (safe)
    _run(svc.report_scan("d1", _auth("tok-scan"), ["s1"], _j({"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]})))
    _run(svc.report_scan("d2", _auth("tok-scan"), ["s2"], _j({"day": 4, "packages": [{"package": "libz", "version": "1.2.0"}]})))

    # Day 12: Amend A1 -> widen range to <1.3.0 AND raise severity to 95 (+7d SLA!)
    st, adv1 = _run(svc.amend_advisory("A1", _auth("tok-feed"), ["am1"], _j({
        "day": 12,
        "ranges": [{"introduced": "1.0.0", "fixed": "1.3.0"}],
        "severity": 95,
    })))
    assert st == 200
    assert adv1["advisory"]["amended_day"] == 12
    assert adv1["advisory"]["severity"] == 95

    # On live day 12:
    # - d1: opened_day stays 4, fix_by dynamically moves to 4 + 7 = 11 -> OVERDUE on day 12!
    # - d2: newly exposed at day 12, opened_day = 12, fix_by = 19 -> NOT overdue
    _, live_exps = _run(svc.list_exposures(_auth("tok-ops"), []))
    by_dep = {e["deployment_id"]: e for e in live_exps["exposures"]}
    assert by_dep["d1"]["opened_day"] == 4 and by_dep["d1"]["fix_by"] == 11 and by_dep["d1"]["overdue"] is True
    assert by_dep["d2"]["opened_day"] == 12 and by_dep["d2"]["fix_by"] == 19 and by_dep["d2"]["overdue"] is False

    # Reading past day 10: A1 still had severity 75 (+30d) and only covered d1!
    _, e10 = _run(svc.list_exposures(_auth("tok-ops"), [("as_of", "10")]))
    assert len(e10["exposures"]) == 1
    assert e10["exposures"][0]["deployment_id"] == "d1"
    assert e10["exposures"][0]["fix_by"] == 34 and e10["exposures"][0]["overdue"] is False

    # Day 14: Withdraw A1 -> closes all exposures; further amend/withdraw/exploit -> 409 withdrawn
    st, adv_w = _run(svc.withdraw_advisory("A1", _auth("tok-feed"), ["w1"], _j({"day": 14})))
    assert st == 200 and adv_w["advisory"]["withdrawn_day"] == 14

    _, live_after_w = _run(svc.list_exposures(_auth("tok-ops"), []))
    assert live_after_w["exposures"] == []
    # Still open at as_of=13!
    _, e13 = _run(svc.list_exposures(_auth("tok-ops"), [("as_of", "13")]))
    assert len(e13["exposures"]) == 2

    st_a, body_a = _run(svc.amend_advisory("A1", _auth("tok-feed"), ["am2"], _j({"day": 15, "severity": 50})))
    assert st_a == 409 and body_a["error"]["code"] == "withdrawn"
    st_w2, body_w2 = _run(svc.withdraw_advisory("A1", _auth("tok-feed"), ["w2"], _j({"day": 15})))
    assert st_w2 == 409 and body_w2["error"]["code"] == "withdrawn"
    st_e, body_e = _run(svc.flag_exploited("A1", _auth("tok-feed"), ["ex1"], _j({"day": 15})))
    assert st_e == 409 and body_e["error"]["code"] == "withdrawn"


def test_late_exploits_late_scans_and_bitemporal_known(tmp_path: Path) -> None:
    db = str(tmp_path / "bitemporal.db")
    svc = ExposureService(SQLiteStore(db))
    try:
        _run(svc.reset(_j(_base_reset())))
        for i, ver in enumerate(["1.0.0", "1.2.0"]):
            _run(svc.create_release(_auth("tok-feed"), [f"r-{i}"], _j({"package": "libz", "version": ver, "day": 0})))

        _run(svc.create_advisory(_auth("tok-feed"), ["a1"], _j({
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": 80, "likelihood": 200, "day": 10,
        })))

        # Day 15: d1 reports libz 1.0.0 (opened=15)
        _run(svc.report_scan("d1", _auth("tok-scan"), ["s15"], _j({"day": 15, "packages": [{"package": "libz", "version": "1.0.0"}]})))
        # Advance highest day to 20 via a plan
        _run(svc.create_plan(_auth("tok-ops"), ["p20"], _j({"day": 20, "slots": 0})))

        # Scan for day 5 (< 20 - 14 = 6) -> 409 stale_time!
        st_stale, b_stale = _run(svc.report_scan("d1", _auth("tok-scan"), ["s-too-late"], _j({"day": 5, "packages": [{"package": "libz", "version": "1.0.0"}]})))
        assert st_stale == 409 and b_stale["error"]["code"] == "stale_time"

        # Late scan for day 12 (>= 20 - 14 = 6) with libz 1.0.0!
        # Pulls d1's opened_day back from 15 to 12 while keeping last_scan_day = 15!
        st_ok, dep_body = _run(svc.report_scan("d1", _auth("tok-scan"), ["s12-late"], _j({"day": 12, "packages": [{"package": "libz", "version": "1.0.0"}]})))
        assert st_ok == 200
        assert dep_body["deployment"]["last_scan_day"] == 15

        # Late exploit validation: since > day -> 422; since < published_day(10) -> 409 before_publication
        with pytest.raises(ApiError) as exc:
            _run(svc.flag_exploited("A1", _auth("tok-feed"), ["e-bad1"], _j({"day": 25, "since": 26})))
        assert exc.value.status_code == 422

        st_bp, b_bp = _run(svc.flag_exploited("A1", _auth("tok-feed"), ["e-bp"], _j({"day": 25, "since": 9})))
        assert st_bp == 409 and b_bp["error"]["code"] == "before_publication"

        # Valid late exploit: flagged on day 25, since day 14!
        st_ex, ex_body = _run(svc.flag_exploited("A1", _auth("tok-feed"), ["e-ok"], _j({"day": 25, "since": 14})))
        assert st_ex == 200 and ex_body["advisory"]["exploited_day"] == 14

        # Check bi-temporal (as_of, known) matrix!
        # 1. as_of=15, known=19 (before day-20 late scan and day-25 exploit): opened=15, exploited=False
        _, e_15_19 = _run(svc.list_exposures(_auth("tok-ops"), [("as_of", "15"), ("known", "19")]))
        assert e_15_19["exposures"][0]["opened_day"] == 15
        assert e_15_19["exposures"][0]["exploited"] is False

        # 2. as_of=15, known=20 (after day-20 late scan, before day-25 exploit): opened=12, exploited=False
        _, e_15_20 = _run(svc.list_exposures(_auth("tok-ops"), [("as_of", "15"), ("known", "20")]))
        assert e_15_20["exposures"][0]["opened_day"] == 12
        assert e_15_20["exposures"][0]["exploited"] is False

        # 3. as_of=15, known=25 (after both): opened=12, exploited=True (14 <= 15)
        _, e_15_25 = _run(svc.list_exposures(_auth("tok-ops"), [("as_of", "15"), ("known", "25")]))
        assert e_15_25["exposures"][0]["opened_day"] == 12
        assert e_15_25["exposures"][0]["exploited"] is True

        # 4. as_of=13, known=25: opened=12, exploited=False (since 14 > 13!)
        _, e_13_25 = _run(svc.list_exposures(_auth("tok-ops"), [("as_of", "13"), ("known", "25")]))
        assert e_13_25["exposures"][0]["opened_day"] == 12
        assert e_13_25["exposures"][0]["exploited"] is False

        # Invalid known queries -> 422
        for bad_q in [
            [("known", "20")],                          # known without as_of
            [("as_of", "15"), ("known", "14")],         # known < as_of
            [("as_of", "15"), ("known", "26")],         # known > highest_day
        ]:
            with pytest.raises(ApiError) as exc:
                _run(svc.get_summary(_auth("tok-ops"), bad_q))
            assert exc.value.status_code == 422

        # Round-trip Stage 4 export -> fresh DB
        _, exported = _run(svc.export_state())
    finally:
        svc.close()

    svc2 = ExposureService(SQLiteStore(str(tmp_path / "reimported.db")))
    try:
        assert _run(svc2.import_state(_j(exported)))[0] == 204
        _, s_15_19 = _run(svc2.get_summary(_auth("tok-ops"), [("as_of", "15"), ("known", "19")]))
        _, s_15_25 = _run(svc2.get_summary(_auth("tok-ops"), [("as_of", "15"), ("known", "25")]))
        assert s_15_19["risk"] == 4 * 80
        assert s_15_25["risk"] == 4 * 80 * 10
    finally:
        svc2.close()


def test_acceptances_risk_overdue_and_planning(svc: ExposureService) -> None:
    _run(svc.reset(_j(_base_reset())))
    _run(svc.create_release(_auth("tok-feed"), ["r1"], _j({"package": "libz", "version": "1.0.0", "day": 0})))
    _run(svc.create_release(_auth("tok-feed"), ["r2"], _j({"package": "libz", "version": "1.2.0", "day": 0})))
    _run(svc.create_advisory(_auth("tok-feed"), ["a1"], _j({
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
        "severity": 95, "likelihood": 200, "day": 0,
    })))  # fix_by = opened + 7

    _run(svc.report_scan("d1", _auth("tok-scan"), ["s1"], _j({"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]})))
    _run(svc.flag_exploited("A1", _auth("tok-feed"), ["e1"], _j({"day": 10})))  # overdue (10 > 7) & exploited!

    # Team t1 cannot accept for t2's d2 -> 404
    st404, b404 = _run(svc.create_acceptance(_auth("tok-t1"), ["ac-404"], _j({
        "deployment_id": "d2", "advisory_id": "A1", "until": 20, "day": 10,
    })))
    assert st404 == 404 and b404["error"]["code"] == "not_found"

    # Non-exposed advisory -> 409 not_exposed
    st409, b409 = _run(svc.create_acceptance(_auth("tok-t1"), ["ac-409"], _j({
        "deployment_id": "d1", "advisory_id": "NOPE", "until": 20, "day": 10,
    })))
    assert st409 == 409 and b409["error"]["code"] == "not_exposed"

    # Valid acceptance until day 15 (and overlapping until day 18 -> accepted_until=18!)
    st1, ac1 = _run(svc.create_acceptance(_auth("tok-t1"), ["ac-1"], _j({
        "deployment_id": "d1", "advisory_id": "A1", "until": 15, "day": 10,
    })))
    assert st1 == 201 and ac1 == {"acceptance": {"deployment_id": "d1", "advisory_id": "A1", "from": 10, "until": 15}}

    st2, _ = _run(svc.create_acceptance(_auth("tok-ops"), ["ac-2"], _j({
        "deployment_id": "d1", "advisory_id": "A1", "until": 18, "day": 10,
    })))
    assert st2 == 201

    # On day 10 (accepted): overdue=False, weight=0, STILL counted in open_exposures and exploited_open!
    _, exps = _run(svc.list_exposures(_auth("tok-ops"), []))
    assert exps["exposures"][0]["accepted_until"] == 18
    assert exps["exposures"][0]["overdue"] is False
    assert exps["exposures"][0]["exploited"] is True
    _, summ = _run(svc.get_summary(_auth("tok-ops"), []))
    assert summ == {"day": 10, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 0}

    # On day 10 (accepted): starting policy leaves d1 off plan -> upgrades == []
    _, p10 = _run(svc.create_plan(_auth("tok-ops"), ["p10"], _j({"day": 10, "slots": 5})))
    assert p10["plan"]["upgrades"] == []

    # On day 19 (after until=18): no longer accepted -> planned AND overdue+risk restored!
    _, p19 = _run(svc.create_plan(_auth("tok-ops"), ["p19"], _j({"day": 19, "slots": 5})))
    assert len(p19["plan"]["upgrades"]) == 1
    _, summ19 = _run(svc.get_summary(_auth("tok-ops"), []))
    assert summ19 == {"day": 19, "open_exposures": 1, "overdue": 1, "exploited_open": 1, "risk": 4 * 95 * 10 * 5}


def test_stage3_export_upgrade_import_enforces_scan_and_known_floors(tmp_path: Path) -> None:
    """Export directly from frozen stage-3 service and import into stage-4."""
    stage3_root = Path(__file__).resolve().parents[2] / "stage-3"
    assert stage3_root.exists()

    script = f"""
import asyncio, json, sys
sys.path.insert(0, {str(stage3_root)!r})
from app.service import ExposureService
from app.storage import SQLiteStore

async def main():
    svc = ExposureService(SQLiteStore({str(tmp_path / 's3.db')!r}))
    await svc.reset(json.dumps({{
        "teams": [{{"team_id": "t1", "token": "tok-t1"}}],
        "deployments": [{{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]}}],
        "feed_token": "tok-feed", "scanner_token": "tok-scan", "ops_token": "tok-ops",
    }}).encode())
    st, adv_resp = await svc.create_advisory(["Bearer tok-feed"], ["s3-a1"], json.dumps({{
        "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
        "ranges": [{{"introduced": "1.0.0", "fixed": "1.2.0"}}],
        "severity": 80, "likelihood": 100, "day": 2,
    }}).encode())
    assert st == 201
    await svc.create_release(["Bearer tok-feed"], ["s3-r1"], json.dumps({{"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 2}}).encode())
    await svc.create_release(["Bearer tok-feed"], ["s3-r2"], json.dumps({{"ecosystem": "wren", "package": "libz", "version": "1.1.0", "day": 2}}).encode())
    await svc.report_scan("d1", ["Bearer tok-scan"], ["s3-sc1"], json.dumps({{
        "day": 3, "packages": [{{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}}]
    }}).encode())
    # Day 6: move to 1.1.0 (still vulnerable -> opened_day MUST stay 3!)
    await svc.report_scan("d1", ["Bearer tok-scan"], ["s3-sc2"], json.dumps({{
        "day": 6, "packages": [{{"ecosystem": "wren", "package": "libz", "version": "1.1.0"}}]
    }}).encode())
    _, exp = await svc.export_state()
    svc.close()
    print(json.dumps({{"export": exp, "adv_resp": adv_resp}}))

asyncio.run(main())
"""
    out = subprocess.check_output([sys.executable, "-c", script], text=True)
    payload = json.loads(out)
    s3_export = payload["export"]
    s3_adv_resp = payload["adv_resp"]
    assert s3_export["format"] == "exposure-stage3-export-v1"
    assert "amended_day" not in s3_adv_resp["advisory"]

    s4 = ExposureService(SQLiteStore(str(tmp_path / "s4_upgraded.db")))
    try:
        assert _run(s4.import_state(_j(s3_export)))[0] == 204

        # Pre-import opened_day=3 preserved!
        _, exps = _run(s4.list_exposures(_auth("tok-ops"), []))
        assert exps["exposures"][0]["opened_day"] == 3
        assert exps["exposures"][0]["accepted_until"] is None

        # Scan dated before D0=6 is 409 stale_time (even though within 14 days!)
        st_sc, b_sc = _run(s4.report_scan("d1", _auth("tok-scan"), ["sc-before"], _j({
            "day": 5, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]
        })))
        assert st_sc == 409 and b_sc["error"]["code"] == "stale_time"

        # known < D0=6 -> 422 validation_failed
        with pytest.raises(ApiError) as exc:
            _run(s4.get_summary(_auth("tok-ops"), [("as_of", "4"), ("known", "5")]))
        assert exc.value.status_code == 422

        # as_of=4 with known=6 WORKS using imported Stage 3 intervals!
        _, s4_past = _run(s4.get_summary(_auth("tok-ops"), [("as_of", "4"), ("known", "6")]))
        assert s4_past == {"day": 4, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 240}

        # Pre-export Stage-3 idempotency replays verbatim (without amended_day/withdrawn_day)!
        st_rep, rep_body = _run(s4.create_advisory(_auth("tok-feed"), ["s3-a1"], _j({
            "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": 80, "likelihood": 100, "day": 2,
        })))
        assert st_rep == 201 and rep_body == s3_adv_resp
        assert "amended_day" not in rep_body["advisory"]
    finally:
        s4.close()
