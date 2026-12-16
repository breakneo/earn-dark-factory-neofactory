"""Comprehensive Stage 3 tests: requires, via, coordinated plans, as_of, Stage-2 upgrade import."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from app.deps import check_deployment_upgrades_rule3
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
        "teams": [{"team_id": "t1", "token": "tok-t1"}],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6]},
        ],
        "feed_token": "tok-feed",
        "scanner_token": "tok-scan",
        "ops_token": "tok-ops",
    }


@pytest.fixture()
def svc(tmp_path: Path) -> ExposureService:
    service = ExposureService(SQLiteStore(str(tmp_path / "s3.db")))
    yield service
    service.close()


def test_release_requires_validation(svc: ExposureService) -> None:
    _run(svc.reset(_j(_base_reset())))

    # Omitted requires defaults to []
    st, body = _run(
        svc.create_release(
            _auth("tok-feed"), ["r0"], _j({"package": "libz", "version": "1.0.0", "day": 0})
        )
    )
    assert st == 201 and body["release"]["requires"] == []

    # Valid requires referencing an unreleased package
    st, body = _run(
        svc.create_release(
            _auth("tok-feed"),
            ["r1"],
            _j({
                "ecosystem": "wren",
                "package": "app",
                "version": "1.0.0",
                "day": 0,
                "requires": [{"package": "future-lib", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}],
            }),
        )
    )
    assert st == 201
    assert body["release"]["requires"] == [
        {"package": "future-lib", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}
    ]

    # Invalid cases -> 422
    bad_payloads = [
        # Self-requirement
        {"package": "app", "version": "1.0.0", "day": 0, "requires": [{"package": "app", "range": {"introduced": None, "fixed": None}}]},
        # Duplicate required package
        {"package": "app", "version": "1.0.0", "day": 0, "requires": [
            {"package": "libz", "range": {"introduced": None, "fixed": None}},
            {"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}},
        ]},
        # More than 10 requirements
        {"package": "app", "version": "1.0.0", "day": 0, "requires": [
            {"package": f"dep-{i}", "range": {"introduced": None, "fixed": None}} for i in range(11)
        ]},
        # Invalid range introduced >= fixed
        {"package": "app", "version": "1.0.0", "day": 0, "requires": [
            {"package": "libz", "range": {"introduced": "2.0.0", "fixed": "2.0.0"}}
        ]},
        # requires is null
        {"package": "app", "version": "1.0.0", "day": 0, "requires": None},
    ]
    for idx, bad in enumerate(bad_payloads):
        with pytest.raises(ApiError) as exc:
            _run(svc.create_release(_auth("tok-feed"), [f"bad-{idx}"], _j(bad)))
        assert exc.value.status_code == 422


def test_via_diamond_cycle_broken_range_and_ecosystem_isolation(svc: ExposureService) -> None:
    _run(svc.reset(_j(_base_reset())))

    # Diamond: api -> mid -> libz, worker -> mid -> libz (with intentionally unsatisfied range on libz!)
    # Pure cycle: cyc-a <-> cyc-b
    # Rooted cycle: root -> rcyc-a <-> rcyc-b
    # Separate ecosystem: crane libz (top-level on its own)
    rels = [
        {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0},
        {"ecosystem": "wren", "package": "mid", "version": "1.0.0", "day": 0,
         "requires": [{"package": "libz", "range": {"introduced": "9.0.0", "fixed": None}}]},
        {"ecosystem": "wren", "package": "worker", "version": "1.0.0", "day": 0,
         "requires": [{"package": "mid", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}]},
        {"ecosystem": "wren", "package": "api", "version": "1.0.0", "day": 0,
         "requires": [{"package": "mid", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}]},
        {"ecosystem": "wren", "package": "cyc-a", "version": "1.0.0", "day": 0,
         "requires": [{"package": "cyc-b", "range": {"introduced": None, "fixed": None}}]},
        {"ecosystem": "wren", "package": "cyc-b", "version": "1.0.0", "day": 0,
         "requires": [{"package": "cyc-a", "range": {"introduced": None, "fixed": None}}]},
        {"ecosystem": "wren", "package": "rcyc-a", "version": "1.0.0", "day": 0,
         "requires": [{"package": "rcyc-b", "range": {"introduced": None, "fixed": None}}]},
        {"ecosystem": "wren", "package": "rcyc-b", "version": "1.0.0", "day": 0,
         "requires": [{"package": "rcyc-a", "range": {"introduced": None, "fixed": None}}]},
        {"ecosystem": "wren", "package": "root", "version": "1.0.0", "day": 0,
         "requires": [{"package": "rcyc-a", "range": {"introduced": None, "fixed": None}}]},
        {"ecosystem": "crane", "package": "libz", "version": "1.0", "day": 0},
    ]
    for i, r in enumerate(rels):
        assert _run(svc.create_release(_auth("tok-feed"), [f"r-{i}"], _j(r)))[0] == 201

    for i, (aid, eco, pkg) in enumerate([
        ("A-LIBZ", "wren", "libz"),
        ("A-CYC", "wren", "cyc-a"),
        ("A-RCYC", "wren", "rcyc-b"),
        ("A-CRANE", "crane", "libz"),
    ]):
        _run(svc.create_advisory(_auth("tok-feed"), [f"a-{i}"], _j({
            "advisory_id": aid, "ecosystem": eco, "package": pkg,
            "ranges": [{"introduced": None, "fixed": None}],
            "severity": 70, "likelihood": 100, "day": 1,
        })))

    _run(svc.report_scan("d1", _auth("tok-scan"), ["s1"], _j({
        "day": 1,
        "packages": [
            {"ecosystem": "wren", "package": p, "version": "1.0.0"}
            for p in ["libz", "mid", "worker", "api", "cyc-a", "cyc-b", "rcyc-a", "rcyc-b", "root"]
        ] + [{"ecosystem": "crane", "package": "libz", "version": "1.0"}],
    })))

    _, exps = _run(svc.list_exposures(_auth("tok-ops"), []))
    by_adv = {e["advisory_id"]: e["via"] for e in exps["exposures"]}
    assert by_adv["A-LIBZ"] == ["api", "worker"]   # diamond, sorted, even with broken range!
    assert by_adv["A-CYC"] == []                    # unrooted cycle -> empty
    assert by_adv["A-RCYC"] == ["root"]             # rooted cycle -> reaches root
    assert by_adv["A-CRANE"] == ["libz"]            # separate ecosystem isolated


def test_coordinated_plan_spec_example(svc: ExposureService) -> None:
    """Exact Stage 3 spec example: api + worker + libz coordinated 3-slot upgrade."""
    _run(svc.reset(_j(_base_reset())))

    rels = [
        {"package": "libz", "version": "1.0.0", "day": 0},
        {"package": "libz", "version": "1.1.0", "day": 0},
        {"package": "libz", "version": "2.0.0", "day": 0},
        {"package": "api", "version": "1.0.0", "day": 0,
         "requires": [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}]},
        {"package": "worker", "version": "1.0.0", "day": 0,
         "requires": [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}]},
        {"package": "api", "version": "2.0.0", "day": 0,
         "requires": [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": None}}]},
        {"package": "worker", "version": "2.0.0", "day": 0,
         "requires": [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": "2.0.0"}}]},
    ]
    for i, r in enumerate(rels):
        assert _run(svc.create_release(_auth("tok-feed"), [f"r-{i}"], _j(r)))[0] == 201

    _run(svc.create_advisory(_auth("tok-feed"), ["a1"], _j({
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": None, "fixed": "1.1.0"}],
        "severity": 90, "likelihood": 200, "day": 1,
    })))
    _run(svc.report_scan("d1", _auth("tok-scan"), ["s1"], _j({
        "day": 1,
        "packages": [
            {"package": "libz", "version": "1.0.0"},
            {"package": "api", "version": "1.0.0"},
            {"package": "worker", "version": "1.0.0"},
        ],
    })))

    # With 2 slots: no set fits -> empty plan
    st2, p2 = _run(svc.create_plan(_auth("tok-ops"), ["p2"], _j({"day": 2, "slots": 2})))
    assert st2 == 201 and p2["plan"]["upgrades"] == []

    # With 3 slots: coordinated set moves api->2.0.0, worker->2.0.0, libz->1.1.0 (NOT 2.0.0!)
    st3, p3 = _run(svc.create_plan(_auth("tok-ops"), ["p3"], _j({"day": 3, "slots": 3})))
    assert st3 == 201
    ups = sorted(p3["plan"]["upgrades"], key=lambda u: u["package"])
    assert ups == [
        {"deployment_id": "d1", "ecosystem": "plain", "package": "api", "version": "2.0.0"},
        {"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.1.0"},
        {"deployment_id": "d1", "ecosystem": "plain", "package": "worker", "version": "2.0.0"},
    ]


def test_as_of_time_travel_across_changes_scans_exploits_and_restart(tmp_path: Path) -> None:
    db = str(tmp_path / "hist.db")
    svc = ExposureService(SQLiteStore(db))
    try:
        _run(svc.reset(_j(_base_reset())))
        for i, r in enumerate([
            {"package": "libz", "version": "1.0.0", "day": 0},
            {"package": "libz", "version": "1.2.0", "day": 0},
            {"package": "app", "version": "1.0.0", "day": 0,
             "requires": [{"package": "libz", "range": {"introduced": None, "fixed": None}}]},
        ]):
            _run(svc.create_release(_auth("tok-feed"), [f"r-{i}"], _j(r)))

        _run(svc.create_advisory(_auth("tok-feed"), ["a1"], _j({
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": 90, "likelihood": 100, "day": 1,
        })))  # fix_by = opened + 7

        # Day 2: d1 scans libz 1.0.0 (via=["libz"], opened=2, fix_by=9, crit=3)
        _run(svc.report_scan("d1", _auth("tok-scan"), ["s2"], _j({
            "day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]
        })))

        # Day 5: d1 scans libz 1.0.0 + app 1.0.0 (via changes to ["app"]!) + crit changes to 5
        _run(svc.report_scan("d1", _auth("tok-scan"), ["s5"], _j({
            "day": 5, "packages": [
                {"package": "libz", "version": "1.0.0"},
                {"package": "app", "version": "1.0.0"},
            ]
        })))
        _run(svc.change_deployment("d1", _auth("tok-ops"), ["c5"], _j({"day": 5, "criticality": 5, "windows": [1]})))

        # Day 10: A1 flagged exploited (also overdue since 10 > 9!)
        _run(svc.flag_exploited("A1", _auth("tok-feed"), ["e10"], _j({"day": 10})))

        # Day 12: d1 upgrades to 1.2.0 -> closes A1
        _run(svc.report_scan("d1", _auth("tok-scan"), ["s12"], _j({
            "day": 12, "packages": [
                {"package": "libz", "version": "1.2.0"},
                {"package": "app", "version": "1.0.0"},
            ]
        })))

        # Export & restart into fresh DB to confirm temporal history persists & round-trips
        _, exported = _run(svc.export_state())
        assert exported["format"] == "exposure-stage4-export-v1"
    finally:
        svc.close()

    svc2 = ExposureService(SQLiteStore(db))
    try:
        # Day 0: before any scan or change
        _, d0 = _run(svc2.get_deployment("d1", _auth("tok-ops"), [("as_of", "0")]))
        assert d0["deployment"]["criticality"] == 3
        assert d0["deployment"]["last_scan_day"] is None
        assert d0["deployment"]["packages"] == []
        _, s0 = _run(svc2.get_summary(_auth("tok-ops"), [("as_of", "0")]))
        assert s0 == {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}

        # Day 2: exposed, via=["libz"], crit=3, not exploited, not overdue -> risk = 3*90 = 270
        _, e2 = _run(svc2.list_exposures(_auth("tok-ops"), [("as_of", "2")]))
        assert len(e2["exposures"]) == 1
        assert e2["exposures"][0]["via"] == ["libz"]
        assert e2["exposures"][0]["exploited"] is False
        assert e2["exposures"][0]["overdue"] is False
        _, s2 = _run(svc2.get_summary(_auth("tok-ops"), [("as_of", "2")]))
        assert s2 == {"day": 2, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 270}

        # Day 5: via=["app"], crit=5 -> risk = 5*90 = 450
        _, e5 = _run(svc2.list_exposures(_auth("tok-ops"), [("as_of", "5")]))
        assert e5["exposures"][0]["via"] == ["app"]
        _, d5 = _run(svc2.get_deployment("d1", _auth("tok-ops"), [("as_of", "5")]))
        assert d5["deployment"]["criticality"] == 5 and d5["deployment"]["windows"] == [1]
        _, s5 = _run(svc2.get_summary(_auth("tok-ops"), [("as_of", "5")]))
        assert s5 == {"day": 5, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 450}

        # Day 10: exploited AND overdue (10 > 9) -> risk = 5*90*10*5 = 22500
        _, e10 = _run(svc2.list_exposures(_auth("tok-ops"), [("as_of", "10")]))
        assert e10["exposures"][0]["exploited"] is True and e10["exposures"][0]["overdue"] is True
        _, s10 = _run(svc2.get_summary(_auth("tok-ops"), [("as_of", "10")]))
        assert s10 == {"day": 10, "open_exposures": 1, "overdue": 1, "exploited_open": 1, "risk": 22500}

        # Day 12: closed -> risk = 0
        _, s12 = _run(svc2.get_summary(_auth("tok-ops"), [("as_of", "12")]))
        assert s12 == {"day": 12, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}

        # Out of range as_of -> 422
        for bad in ["-1", "13", "abc"]:
            with pytest.raises(ApiError) as exc:
                _run(svc2.get_summary(_auth("tok-ops"), [("as_of", bad)]))
            assert exc.value.status_code == 422
    finally:
        svc2.close()


def test_stage2_export_upgrade_import_enforces_min_as_of_and_verbatim_replay(tmp_path: Path) -> None:
    """Export directly from frozen stage-2 service and import into stage-3."""
    stage2_root = Path(__file__).resolve().parents[2] / "stage-2"
    assert stage2_root.exists()

    script = f"""
import asyncio, json, sys
sys.path.insert(0, {str(stage2_root)!r})
from app.service import ExposureService
from app.storage import SQLiteStore

async def main():
    svc = ExposureService(SQLiteStore({str(tmp_path / 's2.db')!r}))
    await svc.reset(json.dumps({{
        "teams": [{{"team_id": "t1", "token": "tok-t1"}}],
        "deployments": [{{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]}}],
        "feed_token": "tok-feed", "scanner_token": "tok-scan", "ops_token": "tok-ops",
    }}).encode())
    st, rel_resp = await svc.create_release(
        ["Bearer tok-feed"], ["s2-r1"],
        json.dumps({{"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 1}}).encode()
    )
    assert st == 201
    await svc.create_advisory(["Bearer tok-feed"], ["s2-a1"], json.dumps({{
        "advisory_id": "A1", "ecosystem": "heron", "package": "libz",
        "ranges": [{{"introduced": "1.0", "fixed": "2.0"}}],
        "severity": 80, "likelihood": 100, "day": 2,
    }}).encode())
    await svc.report_scan("d1", ["Bearer tok-scan"], ["s2-sc1"], json.dumps({{
        "day": 5, "packages": [{{"ecosystem": "heron", "package": "libz", "version": "1.0"}}]
    }}).encode())
    _, exp = await svc.export_state()
    svc.close()
    print(json.dumps({{"export": exp, "rel_resp": rel_resp}}))

asyncio.run(main())
"""
    out = subprocess.check_output([sys.executable, "-c", script], text=True)
    payload = json.loads(out)
    s2_export = payload["export"]
    s2_rel_resp = payload["rel_resp"]
    assert s2_export["format"] == "exposure-stage2-export-v1"
    assert "requires" not in s2_rel_resp["release"]

    s3 = ExposureService(SQLiteStore(str(tmp_path / "s3_upgraded.db")))
    try:
        assert _run(s3.import_state(_j(s2_export)))[0] == 204

        # as_of < D0 (5) MUST be 422 validation_failed!
        with pytest.raises(ApiError) as exc:
            _run(s3.get_summary(_auth("tok-ops"), [("as_of", "4")]))
        assert exc.value.status_code == 422

        # as_of == D0 (5) succeeds and shows heron libz with via=["libz"]
        _, e5 = _run(s3.list_exposures(_auth("tok-ops"), [("as_of", "5")]))
        assert len(e5["exposures"]) == 1
        assert e5["exposures"][0]["ecosystem"] == "heron"
        assert e5["exposures"][0]["via"] == ["libz"]

        # Retrying Stage-2 release replays EXACT Stage-2 response verbatim (without requires)!
        st_rep, rep_body = _run(
            s3.create_release(
                _auth("tok-feed"),
                ["s2-r1"],
                _j({"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 1}),
            )
        )
        assert st_rep == 201 and rep_body == s2_rel_resp
        assert "requires" not in rep_body["release"]
    finally:
        s3.close()
