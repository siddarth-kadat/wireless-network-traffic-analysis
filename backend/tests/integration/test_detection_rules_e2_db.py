"""Integration tests for Detection Rules API, DB parity, RBAC, and live E2 enabled-rule enforcement."""

from __future__ import annotations

from pathlib import Path
from typing import Generator

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select

import backend.src.api.administrator_routes as admin_routes
import backend.src.api.alert_routes as alert_routes
import backend.src.api.auth_routes as auth_routes
import backend.src.api.detection_routes as detection_routes
import backend.src.api.log_routes as log_routes
import backend.src.api.user_routes as user_routes
import backend.src.coordination.engine_coordinator as engine_coord
import backend.src.database.connection as db_conn
import backend.src.database.initialization as db_init
import backend.src.engines.e3_log_alert_storage.storage_engine as storage_engine_mod
from backend.src.api.main import app
from backend.src.database.models import Detection_Result, Detection_Rule, Traffic_Log

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEMO_PCAP_PATH = PROJECT_ROOT / "data" / "uploads" / "3f81644e_demo_wireless_traffic.pcap"


@pytest.fixture
def isolated_rules_db(tmp_path: Path):
    """Factory fixture configuring an isolated SQLite DB with or without default seed."""
    orig_engine = db_conn.engine
    orig_session_local = db_conn.SessionLocal
    patched_modules = [
        db_init,
        engine_coord,
        storage_engine_mod,
        log_routes,
        detection_routes,
        alert_routes,
        admin_routes,
        auth_routes,
        user_routes,
    ]
    orig_refs = {mod: getattr(mod, "SessionLocal", None) for mod in patched_modules}
    created_engines = []

    def _setup(seed_defaults: bool = True):
        db_file = tmp_path / f"rules_test_{'seeded' if seed_defaults else 'empty'}.db"
        db_conn.init_engine(f"sqlite:///{db_file.as_posix()}")
        new_session = db_conn.SessionLocal
        for mod in patched_modules:
            if hasattr(mod, "SessionLocal"):
                setattr(mod, "SessionLocal", new_session)
        # Always seed users when seed_defaults=False via manual helper? Keep completely empty rules!
        db_init.init_database(db_engine=db_conn.engine, seed_defaults=True)
        if not seed_defaults:
            with db_conn.SessionLocal() as session:
                session.query(Detection_Rule).delete()
                session.commit()
        created_engines.append(db_conn.engine)
        return db_file

    yield _setup

    for eng in created_engines:
        if eng is not None:
            eng.dispose()
    db_conn.engine = orig_engine
    db_conn.SessionLocal = orig_session_local
    for mod, ref in orig_refs.items():
        if hasattr(mod, "SessionLocal"):
            setattr(mod, "SessionLocal", ref)


def test_empty_rules_db_and_auth_checks(isolated_rules_db) -> None:
    """Empty detection_rules returns 0 rules cleanly; unauthenticated rule requests return 401."""
    isolated_rules_db(seed_defaults=False)
    client = TestClient(app)

    assert client.get("/api/detection/rules").status_code == 401
    assert client.get("/api/detection/rules/summary").status_code == 401
    assert client.get("/api/detection/rules/1").status_code == 401
    assert client.post("/api/detection/rules/1/toggle").status_code == 401

    admin_hdr = {
        "Authorization": f"Bearer {client.post('/api/auth/login', json={'username': 'admin', 'password': 'admin123'}).json()['access_token']}"
    }
    res = client.get("/api/detection/rules/summary", headers=admin_hdr).json()
    assert res["total"] == 0
    assert res["total_rules"] == 0
    assert res["enabled_count"] == 0
    assert res["disabled_count"] == 0
    assert res["items"] == []


def test_rules_crud_filters_rbac_idempotent_seed_and_e2_enforcement(isolated_rules_db) -> None:
    """Verifies DB parity, idempotent seeding, RBAC, toggle persistence, and live E2 evaluation filtering."""
    isolated_rules_db(seed_defaults=True)
    # Calling init_database again must remain idempotent (still 6 rules, zero duplicates)
    db_init.init_database(db_engine=db_conn.engine, seed_defaults=True)

    client = TestClient(app)
    admin_hdr = {
        "Authorization": f"Bearer {client.post('/api/auth/login', json={'username': 'admin', 'password': 'admin123'}).json()['access_token']}"
    }
    analyst_hdr = {
        "Authorization": f"Bearer {client.post('/api/auth/login', json={'username': 'analyst', 'password': 'analyst123'}).json()['access_token']}"
    }

    summary = client.get("/api/detection/rules/summary", headers=admin_hdr).json()
    assert summary["total_rules"] == 6
    assert summary["enabled_count"] == 6
    assert summary["disabled_count"] == 0
    assert len(summary["items"]) == 6

    # Verify all 6 documented INITIAL_RULES names and E2 RuleLoader algorithm compatibility
    expected_rule_names = [
        "R-WLAN-01 (Deauth Flood Anomaly)",
        "R-WLAN-03 (BSSID Spoofing Vector)",
        "R-WLAN-04 (Handshake Replay Anomaly)",
        "R-WLAN-07 (Probe Request Burst Rate)",
        "R-WLAN-09 (KARMA Adaptive Beacon Response)",
        "R-WLAN-12 (Weak Initialization Vector)",
    ]
    assert [r["rule_name"] for r in summary["items"]] == expected_rule_names
    assert all(r["algorithm"] == "A05" for r in summary["items"])

    # Verify DB parity on every rule
    with db_conn.SessionLocal() as session:
        db_rules = list(session.scalars(select(Detection_Rule).order_by(Detection_Rule.rule_id)).all())
        assert len(db_rules) == 6
        for api_r, db_r in zip(summary["items"], db_rules):
            assert api_r["rule_id"] == str(db_r.rule_id)
            assert api_r["rule_name"] == db_r.rule_name
            assert api_r["severity"] == db_r.severity
            assert api_r["protocol"] == db_r.protocol
            assert api_r["threshold_value"] == db_r.threshold_value
            assert api_r["time_window_seconds"] == db_r.time_window_seconds
            assert api_r["is_enabled"] is bool(db_r.is_enabled)
            assert api_r["algorithm"] != "Not available"

    # Analyst can read rules & details, but cannot toggle (403 Forbidden)
    assert client.get("/api/detection/rules/summary", headers=analyst_hdr).status_code == 200
    assert client.post("/api/detection/rules/6/toggle", headers=analyst_hdr).status_code == 403

    # Search, severity filter, and sorting
    crit = client.get("/api/detection/rules/summary?severity=CRITICAL&sort_by=rule_name&sort_dir=desc", headers=admin_hdr).json()
    assert crit["total"] == 2
    assert all(r["severity"] == "CRITICAL" for r in crit["items"])
    assert crit["items"][0]["rule_name"] > crit["items"][1]["rule_name"]

    searched = client.get("/api/detection/rules/summary?search=R-WLAN-12", headers=admin_hdr).json()
    assert searched["total"] == 1
    assert searched["items"][0]["rule_name"] == "R-WLAN-12 (Weak Initialization Vector)"

    # 1. Process real PCAP with all 6 rules enabled -> 31 * 6 = 186 results (rule 6 evaluated 31 times)
    assert DEMO_PCAP_PATH.exists()
    pcap_bytes = DEMO_PCAP_PATH.read_bytes()
    up_all = client.post(
        "/api/batches/upload",
        files={"file": ("all_rules.pcap", pcap_bytes, "application/octet-stream")},
        headers=admin_hdr,
    )
    assert up_all.status_code == 200
    b_all = up_all.json()
    assert b_all["logs_stored"] == 31
    assert b_all["detection_results_stored"] == 186
    assert b_all["suspicious_matches"] > 0

    # 2. Admin disables Rule 6 (R-WLAN-12) -> persists across refreshes -> E2 skips disabled rule
    rule6_id = searched["items"][0]["rule_id"]
    tog_off = client.post(f"/api/detection/rules/{rule6_id}/toggle", headers=admin_hdr)
    assert tog_off.status_code == 200
    assert tog_off.json()["is_enabled"] is False

    refetched = client.get("/api/detection/rules/summary?is_enabled=false", headers=admin_hdr).json()
    assert refetched["total"] == 1
    assert refetched["disabled_count"] == 1
    assert refetched["enabled_count"] == 5
    assert refetched["items"][0]["rule_id"] == rule6_id

    up_disabled = client.post(
        "/api/batches/upload",
        files={"file": ("rule6_disabled.pcap", pcap_bytes, "application/octet-stream")},
        headers=admin_hdr,
    )
    assert up_disabled.status_code == 200
    b_dis = up_disabled.json()
    assert b_dis["logs_stored"] == 31
    assert b_dis["detection_results_stored"] == 155  # 31 * 5 enabled rules ONLY

    with db_conn.SessionLocal() as session:
        dis_rule6_evals = (
            session.query(Detection_Result)
            .join(Traffic_Log, Detection_Result.log_id == Traffic_Log.log_id)
            .filter(
                Traffic_Log.batch_id == b_dis["internal_id"],
                Detection_Result.rule_id == int(rule6_id),
            )
            .count()
        )
        assert dis_rule6_evals == 0

    # Re-enable Rule 6 cleanly
    tog_on = client.post(f"/api/detection/rules/{rule6_id}/toggle", headers=admin_hdr)
    assert tog_on.status_code == 200
    assert tog_on.json()["is_enabled"] is True
