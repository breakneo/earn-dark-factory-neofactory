"""Comprehensive Stage 2 tests: 4 ecosystems, yanks, freezes, shared slots, and Stage-1 import."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from app.errors import ApiError
from app.service import ExposureService
from app.storage import SQLiteStore
from app.versions import parse_ecosystem_version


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
            {"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
            {"deployment_id": "d3", "team_id": "t2", "criticality": 2, "windows": [0, 1, 2, 3, 4, 5, 6]},
        ],
        "feed_token": "tok-feed",
        "scanner_token": "tok-scan",
        "ops_token": "tok-ops",
    }


@pytest.fixture()
def svc(tmp_path: Path) -> ExposureService:
    service = ExposureService(SQLiteStore(str(tmp_path / "s2.db")))
    yield service
    service.close()


def test_wren_version_rules_and_ordering() -> None:
    p = lambda v: parse_ecosystem_version("wren", v)

    # Critical Stage 2 rule: numeric pre-release identifier is NEWER than alphanumeric!
    assert p("1.0.0-alpha") < p("1.0.0-1")
    assert p("1.0.0-z") < p("1.0.0-0")
    assert p("1.0.0-rc.alpha") < p("1.0.0-rc.2")
    assert p("1.0.0-rc.2") < p("1.0.0-rc.10")
    assert p("1.0.0-rc") < p("1.0.0-rc.1")
    assert p("1.0.0-rc.1") < p("1.0.0")

    # Build metadata ignored for equality & ordering; allows leading zeros and >9 digits
    assert p("1.4.0+001234567890") == p("1.4.0")
    assert p("1.4.0-rc.2+exp.7") == p("1.4.0-rc.2+build-99")
    assert p("1.4.0-01a") is not None  # alphanumeric, valid!

    # Invalid wren versions
    for bad in [
        "1.0",
        "1.0.0-01",         # numeric pre-release with leading zero
        "1.0.0-1234567890", # 10-digit numeric pre-release
        "1.0.0-",
        "1.0.0+",
        "1.0.0-a..b",
        "1.0.0+a+b",
        "1.0.0-" + "a" * 60,  # >64 chars
    ]:
        assert p(bad) is None, f"wren should reject {bad!r}"


def test_heron_version_rules_and_ordering() -> None:
    p = lambda v: parse_ecosystem_version("heron", v)

    # Zero padding & epoch equivalence
    assert p("2") == p("2.0") == p("2.0.0") == p("0!2.0.0.0.0")
    assert p("1!0.1") > p("99.9.9")

    # Suffix ordering: .dev < a < b < rc < none < .post
    chain = [
        "2.0.dev0",
        "2.0.dev5",
        "2.0a0",
        "2.0a2",
        "2.0b0",
        "2.0rc1",
        "2.0",
        "2.0.post0",
        "2.0.post3",
    ]
    for a, b in zip(chain, chain[1:]):
        assert p(a) < p(b), f"Expected {a} < {b}"

    # Invalid heron versions
    for bad in [
        "1.2.3.4.5.6",   # 6 release components
        "2.0.rc1",       # dot before rc
        "2.0post1",      # missing dot before post
        "2.0a1.post1",   # two suffixes
        "2.0rc01",       # leading zero
        "01!2.0",        # leading zero epoch
        "2.0-rc1",
    ]:
        assert p(bad) is None, f"heron should reject {bad!r}"


def test_crane_version_rules_and_ordering() -> None:
    p = lambda v: parse_ecosystem_version("crane", v)

    # Canonical equivalences
    assert p("1.0") == p("1.0-0") == p("0:1.0-00") == p("1.00") == p("1.")
    assert p("1a") == p("1a0")
    assert p("0:1.002-01") == p("1.2-1")

    # Ordering: ~ < end-of-run < A-Z < a-z < . < +
    chain = [
        "1.0~~",
        "1.0~",
        "1.0~rc1",
        "1.0-~",
        "1.0-0~",
        "1.0",
        "1.0-1",
        "1.0A",
        "1.0Z",
        "1.0a",
        "1.0z",
        "1.0.",
        "1.0.1",
        "1.0+dfsg",
        "1.9+dfsg.1",
        "1.10+dfsg.1",
        "1:0.1",
    ]
    for a, b in zip(chain, chain[1:]):
        assert p(a) < p(b), f"Expected {a} < {b}"

    # Verify hash/eq consistency with <
    assert p("1.0-0~") != p("1.0")
    assert hash(p("1.0")) == hash(p("0:1.0-00"))

    # Invalid crane versions
    for bad in [
        "a1.0",            # upstream must start with digit
        "1.0-",            # empty revision
        ":1.0",            # empty epoch
        "01:1.0",          # epoch leading zero
        "1.2-3-4",         # extra hyphen
        "1:2:3",           # extra colon
        "1.0000000001",    # 10-digit run
        "1." + "a" * 63,   # >64 chars
    ]:
        assert p(bad) is None, f"crane should reject {bad!r}"


def test_ecosystems_canonical_equivalence_yanks_and_freezes(svc: ExposureService) -> None:
    _run(svc.reset(_j(_base_reset())))

    # Release heron libz 1.0 and 2.0, plus crane libz 1.0 and 2.0
    for idx, body in enumerate([
        {"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 0},
        {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0},
        {"ecosystem": "heron", "package": "libz", "version": "2.1", "day": 0},
        {"ecosystem": "crane", "package": "libz", "version": "1.0", "day": 0},
        {"ecosystem": "crane", "package": "libz", "version": "2.0", "day": 0},
    ]):
        st, resp = _run(svc.create_release(_auth("tok-feed"), [f"r-{idx}"], _j(body)))
        assert st == 201
        assert resp["release"]["ecosystem"] == body["ecosystem"]

    # Releasing heron 2.0.0 collides with 2.0 -> 409 already_released
    st, resp = _run(
        svc.create_release(
            _auth("tok-feed"),
            ["r-dup"],
            _j({"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 0}),
        )
    )
    assert st == 409 and resp["error"]["code"] == "already_released"

    # Advisory with equal bounds under heron (2.0 == 2.0.0) -> 422
    with pytest.raises(ApiError) as exc:
        _run(
            svc.create_advisory(
                _auth("tok-feed"),
                ["a-bad"],
                _j({
                    "advisory_id": "A-BAD",
                    "ecosystem": "heron",
                    "package": "libz",
                    "ranges": [{"introduced": "2.0", "fixed": "2.0.0"}],
                    "severity": 80,
                    "likelihood": 100,
                    "day": 1,
                }),
            )
        )
    assert exc.value.status_code == 422

    # Valid advisories for heron libz and crane libz
    _run(
        svc.create_advisory(
            _auth("tok-feed"),
            ["a-h"],
            _j({
                "advisory_id": "A-H",
                "ecosystem": "heron",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 80,
                "likelihood": 100,
                "day": 1,
            }),
        )
    )
    _run(
        svc.create_advisory(
            _auth("tok-feed"),
            ["a-c"],
            _j({
                "advisory_id": "A-C",
                "ecosystem": "crane",
                "package": "libz",
                "ranges": [{"introduced": "1.0-0", "fixed": "2.0"}],
                "severity": 70,
                "likelihood": 100,
                "day": 1,
            }),
        )
    )

    # Scan d1 with BOTH heron libz (written as "1.0.0") and crane libz ("1.0-0")
    st, dep_resp = _run(
        svc.report_scan(
            "d1",
            _auth("tok-scan"),
            ["sc-1"],
            _j({
                "day": 2,
                "packages": [
                    {"ecosystem": "heron", "package": "libz", "version": "1.0.0"},
                    {"ecosystem": "crane", "package": "libz", "version": "1.0-0"},
                ],
            }),
        )
    )
    assert st == 200
    # Ordered by (ecosystem, package): crane before heron; version preserved as scanned!
    assert dep_resp["deployment"]["packages"] == [
        {"ecosystem": "crane", "package": "libz", "version": "1.0-0"},
        {"ecosystem": "heron", "package": "libz", "version": "1.0.0"},
    ]

    # Filter exposures by ecosystem
    _, h_exps = _run(svc.list_exposures(_auth("tok-ops"), [("ecosystem", "heron")]))
    assert len(h_exps["exposures"]) == 1
    assert h_exps["exposures"][0]["ecosystem"] == "heron"
    assert h_exps["exposures"][0]["version"] == "1.0.0"

    with pytest.raises(ApiError) as exc:
        _run(svc.list_exposures(_auth("tok-ops"), [("ecosystem", "npm")]))
    assert exc.value.status_code == 422

    # Yank heron libz 2.0 using alias "2.0.0" -> response returns released text "2.0"!
    st, yank_resp = _run(
        svc.yank_release(
            _auth("tok-feed"),
            ["y-1"],
            _j({"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 3}),
        )
    )
    assert st == 200
    assert yank_resp == {
        "yank": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 3}
    }

    # Second yank -> 409 already_yanked
    st, y2 = _run(
        svc.yank_release(
            _auth("tok-feed"),
            ["y-2"],
            _j({"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 3}),
        )
    )
    assert st == 409 and y2["error"]["code"] == "already_yanked"

    # Plan skips yanked 2.0 and upgrades heron libz to 2.1!
    st, p3 = _run(svc.create_plan(_auth("tok-ops"), ["p-3"], _j({"day": 3, "slots": 5})))
    assert st == 201
    heron_ups = [u for u in p3["plan"]["upgrades"] if u["ecosystem"] == "heron"]
    assert heron_ups == [{"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "2.1"}]

    # Scan MAY still report yanked 2.0
    st, _ = _run(
        svc.report_scan(
            "d2",
            _auth("tok-scan"),
            ["sc-d2-yank"],
            _j({"day": 4, "packages": [{"ecosystem": "heron", "package": "libz", "version": "2.0"}]}),
        )
    )
    assert st == 200

    # Freezes: team t1 cannot freeze t2's d3 -> 404 (persisted!)
    st, f_other = _run(
        svc.create_freeze(
            _auth("tok-t1"),
            ["fr-other"],
            _j({"deployment_id": "d3", "from": 5, "until": 7, "day": 4}),
        )
    )
    assert st == 404 and f_other["error"]["code"] == "not_found"

    # Validation: from < day -> 422, until < from -> 422
    with pytest.raises(ApiError) as exc:
        _run(
            svc.create_freeze(
                _auth("tok-t1"),
                ["fr-bad1"],
                _j({"deployment_id": "d1", "from": 3, "until": 5, "day": 4}),
            )
        )
    assert exc.value.status_code == 422

    # Valid freeze on d1 for days 5..6
    st, f_ok = _run(
        svc.create_freeze(
            _auth("tok-t1"),
            ["fr-ok"],
            _j({"deployment_id": "d1", "from": 5, "until": 6, "day": 4}),
        )
    )
    assert st == 201
    assert f_ok == {"freeze": {"deployment_id": "d1", "from": 5, "until": 6, "day": 4}}

    # On day 5 (frozen), d1 gets NO upgrades
    st, p5 = _run(svc.create_plan(_auth("tok-ops"), ["p-5"], _j({"day": 5, "slots": 5})))
    assert st == 201
    assert p5["plan"]["upgrades"] == []

    # On day 7 (after freeze), d1 gets upgrades again
    st, p7 = _run(svc.create_plan(_auth("tok-ops"), ["p-7"], _j({"day": 7, "slots": 5})))
    assert st == 201
    assert len(p7["plan"]["upgrades"]) == 2


def test_shared_slots_starting_policy(svc: ExposureService) -> None:
    _run(svc.reset(_j(_base_reset())))

    for i, body in enumerate([
        {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0},
        {"ecosystem": "wren", "package": "libz", "version": "1.5.0", "day": 0},
        {"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 0},
        {"package": "curl", "version": "1.0.0", "day": 0},
        {"package": "curl", "version": "2.0.0", "day": 0},
    ]):
        _run(svc.create_release(_auth("tok-feed"), [f"r-{i}"], _j(body)))

    # A1 on wren libz fixed in 2.0.0 (high weight on d1), A2 on plain curl (mid weight on d2),
    # A3 on wren libz fixed in 1.5.0 (low weight on d3)
    _run(svc.create_advisory(_auth("tok-feed"), ["a1"], _j({
        "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
        "severity": 90, "likelihood": 100, "day": 1,
    })))
    _run(svc.create_advisory(_auth("tok-feed"), ["a2"], _j({
        "advisory_id": "A2", "package": "curl",
        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
        "severity": 80, "likelihood": 100, "day": 1,
    })))
    _run(svc.create_advisory(_auth("tok-feed"), ["a3"], _j({
        "advisory_id": "A3", "ecosystem": "wren", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.5.0"}],
        "severity": 50, "likelihood": 100, "day": 1,
    })))

    _run(svc.report_scan("d1", _auth("tok-scan"), ["s1"], _j({"day": 1, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]})))
    _run(svc.report_scan("d2", _auth("tok-scan"), ["s2"], _j({"day": 1, "packages": [{"package": "curl", "version": "1.0.0"}]})))
    _run(svc.report_scan("d3", _auth("tok-scan"), ["s3"], _j({"day": 1, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]})))

    # With slots=1:
    # 1. d1 (wren libz -> 2.0.0) uses slot 1
    # 2. d2 (plain curl -> 2.0.0) needs slot 2 -> passed over!
    # 3. d3 (wren libz): 1.5.0 needs slot 2, but 2.0.0 shares slot 1 -> MUST piggyback onto 2.0.0!
    st, plan_resp = _run(svc.create_plan(_auth("tok-ops"), ["p1"], _j({"day": 2, "slots": 1})))
    assert st == 201
    assert plan_resp["plan"]["upgrades"] == [
        {"deployment_id": "d1", "ecosystem": "wren", "package": "libz", "version": "2.0.0"},
        {"deployment_id": "d3", "ecosystem": "wren", "package": "libz", "version": "2.0.0"},
    ]


def test_stage1_export_upgrade_import_preserves_verbatim_idempotency(tmp_path: Path) -> None:
    """Export directly from frozen stage-1 service and import into stage-2."""
    stage1_root = Path(__file__).resolve().parents[2] / "stage-1"
    assert stage1_root.exists()

    # Run stage-1 export in a clean subprocess so sys.modules never collides
    import subprocess
    script = f"""
import asyncio, json, sys
sys.path.insert(0, {str(stage1_root)!r})
from app.service import ExposureService
from app.storage import SQLiteStore

async def main():
    svc = ExposureService(SQLiteStore({str(tmp_path / 's1.db')!r}))
    await svc.reset(json.dumps({{
        "teams": [{{"team_id": "t1", "token": "tok-t1"}}],
        "deployments": [{{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]}}],
        "feed_token": "tok-feed", "scanner_token": "tok-scan", "ops_token": "tok-ops",
    }}).encode())
    st, rel_resp = await svc.create_release(["Bearer tok-feed"], ["s1-k1"], json.dumps({{"package": "libz", "version": "1.0.0", "day": 0}}).encode())
    assert st == 201
    await svc.create_release(["Bearer tok-feed"], ["s1-k2"], json.dumps({{"package": "libz", "version": "1.2.0", "day": 0}}).encode())
    await svc.create_advisory(["Bearer tok-feed"], ["s1-a1"], json.dumps({{
        "advisory_id": "A1", "package": "libz",
        "ranges": [{{"introduced": "1.0.0", "fixed": "1.2.0"}}],
        "severity": 80, "likelihood": 100, "day": 1,
    }}).encode())
    await svc.report_scan("d1", ["Bearer tok-scan"], ["s1-sc1"], json.dumps({{
        "day": 2, "packages": [{{"package": "libz", "version": "1.0.0"}}]
    }}).encode())
    await svc.create_plan(["Bearer tok-ops"], ["s1-p1"], json.dumps({{"day": 3, "slots": 2}}).encode())
    _, exp = await svc.export_state()
    svc.close()
    print(json.dumps({{"export": exp, "rel_resp": rel_resp}}))

asyncio.run(main())
"""
    out = subprocess.check_output([sys.executable, "-c", script], text=True)
    payload = json.loads(out)
    s1_export = payload["export"]
    s1_rel_resp = payload["rel_resp"]
    assert s1_export["format"] == "exposure-stage1-export-v1"
    assert "ecosystem" not in s1_rel_resp["release"]

    # Import Stage-1 document into Stage-2 service
    s2 = ExposureService(SQLiteStore(str(tmp_path / "s2_upgraded.db")))
    try:
        st, _ = _run(s2.import_state(_j(s1_export)))
        assert st == 204

        # Existing deployment & exposure are now in "plain"
        _, dep = _run(s2.get_deployment("d1", _auth("tok-ops")))
        assert dep["deployment"]["packages"] == [
            {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}
        ]
        _, exps = _run(s2.list_exposures(_auth("tok-ops"), []))
        assert exps["exposures"][0]["ecosystem"] == "plain"

        # Retrying Stage-1 request replays EXACT Stage-1 response verbatim (without ecosystem)!
        st_rep, rep_body = _run(
            s2.create_release(
                _auth("tok-feed"),
                ["s1-k1"],
                _j({"package": "libz", "version": "1.0.0", "day": 0}),
            )
        )
        assert st_rep == 201
        assert rep_body == s1_rel_resp
        assert "ecosystem" not in rep_body["release"]

        # New Stage-2 operations continue seamlessly from day 3
        st_y, y_resp = _run(
            s2.yank_release(
                _auth("tok-feed"),
                ["s2-y1"],
                _j({"package": "libz", "version": "1.2.0", "day": 4}),
            )
        )
        assert st_y == 200
        assert y_resp == {"yank": {"ecosystem": "plain", "package": "libz", "version": "1.2.0", "day": 4}}
    finally:
        s2.close()
