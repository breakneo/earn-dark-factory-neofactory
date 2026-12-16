"""Comprehensive unit and domain integration tests for Exposure Stage 1."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from app.errors import ApiError
from app.models import (
    VersionRange,
    exposure_weight,
    is_valid_id,
    is_valid_package,
    sla_days_for_severity,
)
from app.service import ExposureService
from app.storage import SQLiteStore
from app.versions import parse_ecosystem_version


def parse_version(val: Any) -> Any:
    return parse_ecosystem_version("plain", val)


def _j(obj: Any) -> bytes:
    return json.dumps(obj).encode("utf-8")


def _auth(tok: str) -> list[str]:
    return [f"Bearer {tok}"]


def _run(coro: Any) -> Any:
    return asyncio.run(coro)


@pytest.fixture()
def svc(tmp_path: Path) -> ExposureService:
    db = str(tmp_path / "exposure.db")
    store = SQLiteStore(db)
    service = ExposureService(store)
    yield service
    service.close()


def _base_reset_payload() -> dict[str, Any]:
    return {
        "teams": [
            {"team_id": "t1", "token": "tok-t1"},
            {"team_id": "t2", "token": "tok-t2"},
        ],
        "deployments": [
            {
                "deployment_id": "d1",
                "team_id": "t1",
                "criticality": 3,
                "windows": [0, 3],
            },
            {
                "deployment_id": "d2",
                "team_id": "t2",
                "criticality": 5,
                "windows": [1, 4],
            },
        ],
        "feed_token": "tok-feed",
        "scanner_token": "tok-scanner",
        "ops_token": "tok-ops",
    }


def test_version_and_name_validation() -> None:
    assert parse_version("0.0.0").key == (0, 0, 0)
    assert parse_version("1.10.0") > parse_version("1.9.0")
    assert parse_version("999999999.0.1").key == (999999999, 0, 1)

    for bad in [
        "01.0.0",
        "1.00.0",
        "1.0.0\n",
        "1.0",
        "1.0.0.0",
        "1.0.0-alpha",
        "1000000000.0.0",
        "-1.0.0",
        " 1.0.0",
        "1.0.0 ",
        123,
        None,
    ]:
        assert parse_version(bad) is None, f"Should reject {bad!r}"

    assert is_valid_package("libz")
    assert is_valid_package("a" + "-b" * 31 + "c")  # 64 chars
    for bad_pkg in ["", "-libz", "Libz", "lib_z", "libz\n", "a" * 65]:
        assert not is_valid_package(bad_pkg), f"Should reject {bad_pkg!r}"

    assert is_valid_id("A1_.:-z9")
    for bad_id in ["", "a/b", "id\n", "a b", "x" * 65]:
        assert not is_valid_id(bad_id), f"Should reject {bad_id!r}"


def test_sla_and_weight_boundaries() -> None:
    assert sla_days_for_severity(100) == 7
    assert sla_days_for_severity(90) == 7
    assert sla_days_for_severity(89) == 30
    assert sla_days_for_severity(70) == 30
    assert sla_days_for_severity(69) == 90
    assert sla_days_for_severity(40) == 90
    assert sla_days_for_severity(39) == 180
    assert sla_days_for_severity(0) == 180

    # Weight boundaries: exploited, overdue, accepted
    assert exposure_weight(criticality=3, severity=80, exploited=False, overdue=False) == 240
    assert exposure_weight(criticality=3, severity=80, exploited=False, overdue=True) == 1200
    assert exposure_weight(criticality=3, severity=80, exploited=True, overdue=False) == 2400
    assert exposure_weight(criticality=3, severity=80, exploited=True, overdue=True) == 12000
    assert exposure_weight(criticality=3, severity=80, exploited=True, overdue=True, accepted=True) == 0


def test_range_matching() -> None:
    r = VersionRange.from_raw("plain", "1.0.0", "1.2.0")
    assert not r.contains(parse_version("0.9.9"))
    assert r.contains(parse_version("1.0.0"))
    assert r.contains(parse_version("1.1.9"))
    assert not r.contains(parse_version("1.2.0"))

    open_both = VersionRange.from_raw("plain", None, None)
    assert open_both.contains(parse_version("0.0.0"))
    assert open_both.contains(parse_version("999.0.0"))


def test_reset_validation_is_atomic(svc: ExposureService) -> None:
    status, _ = _run(svc.reset(_j(_base_reset_payload())))
    assert status == 204

    # Bad reset must fail 422 and leave existing state untouched
    bad = _base_reset_payload()
    bad["deployments"][0]["criticality"] = True  # bool is not int!
    with pytest.raises(ApiError) as exc:
        _run(svc.reset(_j(bad)))
    assert exc.value.status_code == 422
    assert exc.value.code == "validation_failed"

    # Extra key rejected
    bad_extra = _base_reset_payload()
    bad_extra["extra"] = 1
    with pytest.raises(ApiError) as exc2:
        _run(svc.reset(_j(bad_extra)))
    assert exc2.value.status_code == 422

    # Existing state still intact
    status, body = _run(svc.get_deployment("d1", _auth("tok-t1")))
    assert status == 200
    assert body["deployment"]["criticality"] == 3


def test_section4_checking_order_and_auth(svc: ExposureService) -> None:
    _run(svc.reset(_j(_base_reset_payload())))

    # 1. Token checked before role/path/body
    with pytest.raises(ApiError) as exc:
        _run(svc.report_scan("missing", [], [], b"not-json"))
    assert exc.value.status_code == 401

    # 2. Role checked before path/body
    with pytest.raises(ApiError) as exc:
        _run(svc.report_scan("missing", _auth("tok-ops"), [], b"not-json"))
    assert exc.value.status_code == 403

    # 3. Path ID checked before Idempotency-Key / body
    with pytest.raises(ApiError) as exc:
        _run(svc.report_scan("missing", _auth("tok-scanner"), [], b"not-json"))
    assert exc.value.status_code == 404

    # Team accessing another team's deployment gets 404, not 403
    with pytest.raises(ApiError) as exc:
        _run(svc.get_deployment("d2", _auth("tok-t1")))
    assert exc.value.status_code == 404
    assert exc.value.code == "not_found"

    # 4. Missing Idempotency-Key -> 422
    with pytest.raises(ApiError) as exc:
        _run(svc.create_release(_auth("tok-feed"), [], _j({"package": "libz", "version": "1.0.0", "day": 0})))
    assert exc.value.status_code == 422

    # 5. Repeated key recognised BEFORE stale_time (Step 5 before Step 6)
    s1, b1 = _run(
        svc.create_release(
            _auth("tok-feed"), ["k-rel-1"], _j({"package": "libz", "version": "1.0.0", "day": 2})
        )
    )
    assert s1 == 201
    # Advance highest accepted day to 10
    s2, _ = _run(
        svc.create_release(
            _auth("tok-feed"), ["k-rel-2"], _j({"package": "libz", "version": "1.2.0", "day": 10})
        )
    )
    assert s2 == 201
    # Retry k-rel-1 (day=2 < 10) -> must replay 201, NOT 409 stale_time!
    s3, b3 = _run(
        svc.create_release(
            _auth("tok-feed"), ["k-rel-1"], _j({"day": 2, "version": "1.0.0", "package": "libz"})
        )
    )
    assert s3 == 201
    assert b3 == b1

    # Reusing k-rel-1 with different body -> 409 idempotency_key_reuse
    with pytest.raises(ApiError) as exc:
        _run(
            svc.create_release(
                _auth("tok-feed"), ["k-rel-1"], _j({"package": "libz", "version": "1.3.0", "day": 10})
            )
        )
    assert exc.value.status_code == 409
    assert exc.value.code == "idempotency_key_reuse"

    # Refusal (stale_time) is persisted under its idempotency key!
    s4, b4 = _run(
        svc.create_release(
            _auth("tok-feed"), ["k-stale"], _j({"package": "libz", "version": "1.3.0", "day": 5})
        )
    )
    assert s4 == 409
    assert b4["error"]["code"] == "stale_time"
    # Same key + same body replays 409 stale_time
    s5, b5 = _run(
        svc.create_release(
            _auth("tok-feed"), ["k-stale"], _j({"package": "libz", "version": "1.3.0", "day": 5})
        )
    )
    assert (s5, b5) == (s4, b4)
    # Same key + different body -> 409 idempotency_key_reuse
    with pytest.raises(ApiError) as exc:
        _run(
            svc.create_release(
                _auth("tok-feed"), ["k-stale"], _j({"package": "libz", "version": "1.3.0", "day": 11})
            )
        )
    assert exc.value.code == "idempotency_key_reuse"


def test_token_rotation_and_cross_rotation_idempotency(svc: ExposureService) -> None:
    _run(svc.reset(_j(_base_reset_payload())))

    s1, b1 = _run(
        svc.create_release(
            _auth("tok-feed"), ["feed-k1"], _j({"package": "libz", "version": "1.0.0", "day": 1})
        )
    )
    assert s1 == 201

    # Ops rotates feed token
    sr, br = _run(
        svc.rotate_token(
            _auth("tok-ops"), ["ops-rot-1"], _j({"role": "feed", "token": "tok-feed-2", "day": 5})
        )
    )
    assert sr == 200
    assert br == {"token": {"role": "feed", "day": 5}}

    # Old token is now 401
    with pytest.raises(ApiError) as exc:
        _run(
            svc.create_release(
                _auth("tok-feed"), ["feed-k1"], _j({"package": "libz", "version": "1.0.0", "day": 1})
            )
        )
    assert exc.value.status_code == 401

    # New token retains caller's idempotency history!
    s_rep, b_rep = _run(
        svc.create_release(
            _auth("tok-feed-2"), ["feed-k1"], _j({"package": "libz", "version": "1.0.0", "day": 1})
        )
    )
    assert (s_rep, b_rep) == (s1, b1)

    # Re-issuing old token is 409 token_taken
    s_taken, b_taken = _run(
        svc.rotate_token(
            _auth("tok-ops"), ["ops-rot-2"], _j({"team_id": "t1", "token": "tok-feed", "day": 6})
        )
    )
    assert s_taken == 409
    assert b_taken["error"]["code"] == "token_taken"

    # Cannot rotate ops role
    with pytest.raises(ApiError) as exc:
        _run(
            svc.rotate_token(
                _auth("tok-ops"), ["ops-rot-3"], _j({"role": "ops", "token": "tok-ops-2", "day": 6})
            )
        )
    assert exc.value.status_code == 422


def test_exposure_lifecycle_preserves_opened_day_and_reopens(svc: ExposureService) -> None:
    _run(svc.reset(_j(_base_reset_payload())))

    for i, ver in enumerate(["1.0.0", "1.1.0", "1.2.0"]):
        _run(
            svc.create_release(
                _auth("tok-feed"), [f"r-{i}"], _j({"package": "libz", "version": ver, "day": 0})
            )
        )
    _run(
        svc.create_advisory(
            _auth("tok-feed"),
            ["a-1"],
            _j(
                {
                    "advisory_id": "A1",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                    "severity": 75,
                    "likelihood": 120,
                    "day": 3,
                }
            ),
        )
    )

    # Scan day 4 with 1.0.0 -> opens exposure (opened_day=4, fix_by=34)
    _run(
        svc.report_scan(
            "d1",
            _auth("tok-scanner"),
            ["s-1"],
            _j({"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]}),
        )
    )
    _, exps1 = _run(svc.list_exposures(_auth("tok-t1"), []))
    assert exps1["exposures"] == [
        {
            "deployment_id": "d1",
            "advisory_id": "A1",
            "ecosystem": "plain",
            "package": "libz",
            "version": "1.0.0",
            "via": ["libz"],
            "opened_day": 4,
            "fix_by": 34,
            "exploited": False,
            "overdue": False,
            "accepted_until": None,
        }
    ]

    # Scan day 6 moves 1.0.0 -> 1.1.0 (still vulnerable to A1) -> MUST preserve opened_day=4, fix_by=34!
    _run(
        svc.report_scan(
            "d1",
            _auth("tok-scanner"),
            ["s-2"],
            _j({"day": 6, "packages": [{"package": "libz", "version": "1.1.0"}]}),
        )
    )
    _, exps2 = _run(svc.list_exposures(_auth("tok-t1"), []))
    assert exps2["exposures"][0]["version"] == "1.1.0"
    assert exps2["exposures"][0]["opened_day"] == 4
    assert exps2["exposures"][0]["fix_by"] == 34

    # Scan day 8 moves to 1.2.0 -> closes exposure
    _run(
        svc.report_scan(
            "d1",
            _auth("tok-scanner"),
            ["s-3"],
            _j({"day": 8, "packages": [{"package": "libz", "version": "1.2.0"}]}),
        )
    )
    _, exps3 = _run(svc.list_exposures(_auth("tok-t1"), []))
    assert exps3["exposures"] == []

    # Scan day 10 rolls back to 1.0.0 -> NEW exposure with opened_day=10, fix_by=40
    _run(
        svc.report_scan(
            "d1",
            _auth("tok-scanner"),
            ["s-4"],
            _j({"day": 10, "packages": [{"package": "libz", "version": "1.0.0"}]}),
        )
    )
    _, exps4 = _run(svc.list_exposures(_auth("tok-t1"), []))
    assert exps4["exposures"][0]["opened_day"] == 10
    assert exps4["exposures"][0]["fix_by"] == 40


def test_planner_starting_policy_and_summary_and_export_import(tmp_path: Path) -> None:
    db1 = str(tmp_path / "one.db")
    svc1 = ExposureService(SQLiteStore(db1))
    try:
        _run(svc1.reset(_j(_base_reset_payload())))
        for i, (pkg, ver) in enumerate(
            [
                ("libz", "1.0.0"),
                ("libz", "1.2.0"),
                ("libz", "1.3.0"),
                ("openssl", "2.0.0"),
                ("openssl", "2.1.0"),
            ]
        ):
            _run(
                svc1.create_release(
                    _auth("tok-feed"), [f"rel-{i}"], _j({"package": pkg, "version": ver, "day": 0})
                )
            )
        _run(
            svc1.create_advisory(
                _auth("tok-feed"),
                ["adv-1"],
                _j(
                    {
                        "advisory_id": "A1",
                        "package": "libz",
                        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                        "severity": 75,
                        "likelihood": 100,
                        "day": 1,
                    }
                ),
            )
        )
        _run(
            svc1.create_advisory(
                _auth("tok-feed"),
                ["adv-2"],
                _j(
                    {
                        "advisory_id": "A2",
                        "package": "openssl",
                        "ranges": [{"introduced": None, "fixed": "2.1.0"}],
                        "severity": 95,
                        "likelihood": 300,
                        "day": 1,
                    }
                ),
            )
        )
        # Scan d1 (windows [0, 3]) with both packages
        _run(
            svc1.report_scan(
                "d1",
                _auth("tok-scanner"),
                ["sc-1"],
                _j(
                    {
                        "day": 2,
                        "packages": [
                            {"package": "openssl", "version": "2.0.0"},
                            {"package": "libz", "version": "1.0.0"},
                        ],
                    }
                ),
            )
        )
        # Flag A1 exploited on day 3 -> weight(A1) = 3 * 75 * 10 = 2250 > weight(A2) = 3 * 95 = 285
        _run(
            svc1.flag_exploited(
                "A1", _auth("tok-feed"), ["exp-1"], _j({"day": 3})
            )
        )

        # Plan on day 3 (3 % 7 == 3 in d1.windows) with 1 slot -> upgrades libz to closing version (1.2.0 or 1.3.0)
        st, plan_body = _run(
            svc1.create_plan(_auth("tok-ops"), ["p-1"], _j({"day": 3, "slots": 1}))
        )
        assert st == 201
        assert len(plan_body["plan"]["upgrades"]) == 1
        up = plan_body["plan"]["upgrades"][0]
        assert up["deployment_id"] == "d1" and up["ecosystem"] == "plain" and up["package"] == "libz"
        assert up["version"] in ("1.2.0", "1.3.0")

        # Plan did NOT change what d1 runs (§1 rule 1)
        _, dep_body = _run(svc1.get_deployment("d1", _auth("tok-ops")))
        assert dep_body["deployment"]["packages"] == [
            {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
            {"ecosystem": "plain", "package": "openssl", "version": "2.0.0"},
        ]

        # Summary on day 3
        _, summary = _run(svc1.get_summary(_auth("tok-ops")))
        assert summary == {
            "day": 3,
            "open_exposures": 2,
            "overdue": 0,
            "exploited_open": 1,
            "risk": 2250 + 285,
        }

        # Export from svc1 and import into fresh svc2
        _, exported = _run(svc1.export_state())
        db2 = str(tmp_path / "two.db")
        svc2 = ExposureService(SQLiteStore(db2))
        try:
            # Tampered document fails 422
            bad_doc = json.loads(json.dumps(exported))
            bad_doc["data"]["highest_accepted_day"] = 999
            with pytest.raises(ApiError) as exc:
                _run(svc2.import_state(_j(bad_doc)))
            assert exc.value.status_code == 422

            # Valid import returns 204
            st_imp, _ = _run(svc2.import_state(_j(exported)))
            assert st_imp == 204

            # Replaying plan idempotency key on svc2 returns stored 201
            st_rep, rep_body = _run(
                svc2.create_plan(_auth("tok-ops"), ["p-1"], _j({"day": 3, "slots": 1}))
            )
            assert (st_rep, rep_body) == (201, plan_body)

            # New key for day 3 returns 409 already_planned
            st_dup, dup_body = _run(
                svc2.create_plan(_auth("tok-ops"), ["p-2"], _j({"day": 3, "slots": 1}))
            )
            assert st_dup == 409
            assert dup_body["error"]["code"] == "already_planned"
        finally:
            svc2.close()
    finally:
        svc1.close()


def test_pagination_changes_multirange_and_restart_recovery(tmp_path: Path) -> None:
    db = str(tmp_path / "persist.db")
    svc = ExposureService(SQLiteStore(db))
    try:
        _run(svc.reset(_j(_base_reset_payload())))
        # Advisory published BEFORE any release exists for its package (§7)
        st, _ = _run(
            svc.create_advisory(
                _auth("tok-feed"),
                ["a-pre"],
                _j(
                    {
                        "advisory_id": "A-MULTI",
                        "package": "libx",
                        "ranges": [
                            {"introduced": "1.0.0", "fixed": "1.2.0"},
                            {"introduced": "1.2.0", "fixed": "1.4.0"},
                        ],
                        "severity": 0,
                        "likelihood": 0,
                        "day": 0,
                    }
                ),
            )
        )
        assert st == 201

        for idx, ver in enumerate(["1.0.0", "1.2.0", "1.4.0", "1.5.0"]):
            _run(
                svc.create_release(
                    _auth("tok-feed"),
                    [f"rx-{idx}"],
                    _j({"package": "libx", "version": ver, "day": 1}),
                )
            )

        # Duplicate package in scan -> 422
        with pytest.raises(ApiError) as exc:
            _run(
                svc.report_scan(
                    "d1",
                    _auth("tok-scanner"),
                    ["sc-dup"],
                    _j(
                        {
                            "day": 2,
                            "packages": [
                                {"package": "libx", "version": "1.0.0"},
                                {"package": "libx", "version": "1.2.0"},
                            ],
                        }
                    ),
                )
            )
        assert exc.value.status_code == 422

        # Unknown release in scan -> 409 unknown_release (and does not advance day)
        st_unk, body_unk = _run(
            svc.report_scan(
                "d1",
                _auth("tok-scanner"),
                ["sc-unk"],
                _j({"day": 50, "packages": [{"package": "libx", "version": "9.9.9"}]}),
            )
        )
        assert st_unk == 409
        assert body_unk["error"]["code"] == "unknown_release"

        # Day did NOT advance to 50, so day=2 is still accepted
        st_ok, _ = _run(
            svc.report_scan(
                "d1",
                _auth("tok-scanner"),
                ["sc-d1"],
                _j({"day": 2, "packages": [{"package": "libx", "version": "1.0.0"}]}),
            )
        )
        assert st_ok == 200

        # Same key on different path -> 409 idempotency_key_reuse
        with pytest.raises(ApiError) as exc:
            _run(
                svc.report_scan(
                    "d2",
                    _auth("tok-scanner"),
                    ["sc-d1"],
                    _j({"day": 2, "packages": [{"package": "libx", "version": "1.0.0"}]}),
                )
            )
        assert exc.value.status_code == 409
        assert exc.value.code == "idempotency_key_reuse"

        _run(
            svc.report_scan(
                "d2",
                _auth("tok-scanner"),
                ["sc-d2"],
                _j({"day": 2, "packages": [{"package": "libx", "version": "1.0.0"}]}),
            )
        )

        # Publish advisory AFTER scan -> opened_day is advisory day (3), not scan day (2)
        _run(
            svc.create_advisory(
                _auth("tok-feed"),
                ["a-post"],
                _j(
                    {
                        "advisory_id": "A-POST",
                        "package": "libx",
                        "ranges": [{"introduced": "1.0.0", "fixed": "1.5.0"}],
                        "severity": 90,
                        "likelihood": 500,
                        "day": 3,
                    }
                ),
            )
        )

        # Pagination: ops sees 4 exposures across d1 and d2
        _, page1 = _run(svc.list_exposures(_auth("tok-ops"), [("limit", "2")]))
        assert len(page1["exposures"]) == 2
        assert page1["has_more"] is True
        cursor = f"{page1['exposures'][-1]['deployment_id']}/{page1['exposures'][-1]['advisory_id']}"
        _, page2 = _run(
            svc.list_exposures(_auth("tok-ops"), [("limit", "2"), ("after", cursor)])
        )
        assert len(page2["exposures"]) == 2
        assert page2["has_more"] is False
        assert [
            (e["deployment_id"], e["advisory_id"])
            for e in page1["exposures"] + page2["exposures"]
        ] == [
            ("d1", "A-MULTI"),
            ("d1", "A-POST"),
            ("d2", "A-MULTI"),
            ("d2", "A-POST"),
        ]

        # Team t1 cannot filter by d2 (404)
        with pytest.raises(ApiError) as exc:
            _run(svc.list_exposures(_auth("tok-t1"), [("deployment_id", "d2")]))
        assert exc.value.status_code == 404

        # Invalid limit / after -> 422
        for bad_q in [[("limit", "0")], [("limit", "501")], [("after", "bad")]]:
            with pytest.raises(ApiError) as exc:
                _run(svc.list_exposures(_auth("tok-ops"), bad_q))
            assert exc.value.status_code == 422

        # Change d1 windows & criticality; must NOT change fix_by of open exposures
        st_chg, chg_body = _run(
            svc.change_deployment(
                "d1",
                _auth("tok-ops"),
                ["chg-1"],
                _j({"day": 4, "criticality": 5, "windows": [4]}),
            )
        )
        assert st_chg == 200
        assert chg_body["deployment"]["criticality"] == 5
        assert chg_body["deployment"]["windows"] == [4]

        # On day 4 (4 % 7 == 4, in both d1 and d2 windows):
        # A-POST (weight 5*90=450) beats A-MULTI (weight 0).
        # Also test weight-0 multi-range: close A-POST via scan? Let's just check plan picks 1.5.0 for A-POST!
        st_p, p_body = _run(
            svc.create_plan(_auth("tok-ops"), ["plan-4"], _j({"day": 4, "slots": 10}))
        )
        assert st_p == 201
        assert p_body["plan"]["upgrades"] == [
            {"deployment_id": "d1", "ecosystem": "plain", "package": "libx", "version": "1.5.0"},
            {"deployment_id": "d2", "ecosystem": "plain", "package": "libx", "version": "1.5.0"},
        ]

        # Empty scan closes all exposures on d2
        _run(
            svc.report_scan(
                "d2", _auth("tok-scanner"), ["sc-d2-empty"], _j({"day": 5, "packages": []})
            )
        )
        _, exps_d2 = _run(svc.list_exposures(_auth("tok-t2"), []))
        assert exps_d2["exposures"] == []
    finally:
        svc.close()

    # Reopen from SQLite to simulate abrupt restart recovery
    svc_restarted = ExposureService(SQLiteStore(db))
    try:
        _, dep1 = _run(svc_restarted.get_deployment("d1", _auth("tok-t1")))
        assert dep1["deployment"]["criticality"] == 5
        assert dep1["deployment"]["windows"] == [4]
        _, exps_d1 = _run(svc_restarted.list_exposures(_auth("tok-t1"), []))
        assert [(e["advisory_id"], e["opened_day"], e["fix_by"]) for e in exps_d1["exposures"]] == [
            ("A-MULTI", 2, 182),
            ("A-POST", 3, 10),
        ]
        # Refusal from before restart still replays!
        st_rep, body_rep = _run(
            svc_restarted.report_scan(
                "d1",
                _auth("tok-scanner"),
                ["sc-unk"],
                _j({"day": 50, "packages": [{"package": "libx", "version": "9.9.9"}]}),
            )
        )
        assert st_rep == 409
        assert body_rep["error"]["code"] == "unknown_release"
    finally:
        svc_restarted.close()


def test_validation_strict_edge_cases(svc: ExposureService) -> None:
    _run(svc.reset(_j(_base_reset_payload())))

    # Invalid range introduced >= fixed
    with pytest.raises(ApiError) as exc:
        _run(
            svc.create_advisory(
                _auth("tok-feed"),
                ["k1"],
                _j(
                    {
                        "advisory_id": "A-BAD",
                        "package": "libz",
                        "ranges": [{"introduced": "1.2.0", "fixed": "1.2.0"}],
                        "severity": 50,
                        "likelihood": 50,
                        "day": 0,
                    }
                ),
            )
        )
    assert exc.value.status_code == 422

    # Bool rejected for int fields
    with pytest.raises(ApiError) as exc:
        _run(
            svc.create_plan(
                _auth("tok-ops"), ["k2"], _j({"day": True, "slots": 5})
            )
        )
    assert exc.value.status_code == 422

    # Float rejected for int fields
    with pytest.raises(ApiError) as exc:
        _run(
            svc.create_plan(
                _auth("tok-ops"), ["k3"], _j({"day": 1.0, "slots": 5})
            )
        )
    assert exc.value.status_code == 422

    # NaN rejected
    with pytest.raises(ApiError) as exc:
        _run(
            svc.create_plan(
                _auth("tok-ops"), ["k4"], b'{"day": NaN, "slots": 5}'
            )
        )
    assert exc.value.status_code == 422

    # Duplicate JSON keys rejected
    with pytest.raises(ApiError) as exc:
        _run(
            svc.create_plan(
                _auth("tok-ops"), ["k5"], b'{"day": 1, "day": 2, "slots": 5}'
            )
        )
    assert exc.value.status_code == 422

    # Change with neither criticality nor windows -> 422
    with pytest.raises(ApiError) as exc:
        _run(
            svc.change_deployment(
                "d1", _auth("tok-ops"), ["k6"], _j({"day": 1})
            )
        )
    assert exc.value.status_code == 422

