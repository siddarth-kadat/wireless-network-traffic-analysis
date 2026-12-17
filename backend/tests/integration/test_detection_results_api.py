"""Integration tests for Detection Results API (/api/detection/results) with real PCAP and CSV uploads."""

from __future__ import annotations

from pathlib import Path
from typing import Generator
import uuid

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import func, select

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
from backend.src.database.models import Alert, Detection_Result, Detection_Rule, Log_Batch, Traffic_Log

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEMO_PCAP_PATH = PROJECT_ROOT / "data" / "uploads" / "3f81644e_demo_wireless_traffic.pcap"


@pytest.fixture
def isolated_detection_db(tmp_path: Path) -> Generator[Path, None, None]:
    """Directs SQLAlchemy engine & SessionLocal to a clean temporary SQLite DB."""
    db_file = tmp_path / "detection_results_test.db"
    orig_engine = db_conn.engine
    orig_session_local = db_conn.SessionLocal

    db_conn.init_engine(f"sqlite:///{db_file.as_posix()}")
    new_session = db_conn.SessionLocal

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

    try:
        for mod in patched_modules:
            if hasattr(mod, "SessionLocal"):
                setattr(mod, "SessionLocal", new_session)
        db_init.init_database(db_engine=db_conn.engine)
        yield db_file
    finally:
        if db_conn.engine is not None:
            db_conn.engine.dispose()
        db_conn.engine = orig_engine
        db_conn.SessionLocal = orig_session_local
        for mod, ref in orig_refs.items():
            if hasattr(mod, "SessionLocal"):
                setattr(mod, "SessionLocal", ref)


def test_detection_results_auth_empty_and_real_batch_verification(isolated_detection_db: Path) -> None:
    """Verifies auth, empty DB, PCAP matched results + E4 severity, CSV zero-match batch, and DB parity."""
    client = TestClient(app)

    assert client.get("/api/detection/results").status_code == 401
    assert client.get("/api/detection/results/1").status_code == 401

    admin_hdr = {
        "Authorization": f"Bearer {client.post('/api/auth/login', json={'username': 'admin', 'password': 'admin123'}).json()['access_token']}"
    }
    analyst_hdr = {
        "Authorization": f"Bearer {client.post('/api/auth/login', json={'username': 'analyst', 'password': 'analyst123'}).json()['access_token']}"
    }

    empty_res = client.get("/api/detection/results", headers=admin_hdr)
    assert empty_res.status_code == 200
    assert empty_res.json()["total"] == 0
    assert empty_res.json()["items"] == []

    # 1. Real PCAP upload with suspicious 802.11 traffic (admin)
    assert DEMO_PCAP_PATH.exists(), f"Missing demo PCAP at {DEMO_PCAP_PATH}"
    up_pcap = client.post(
        "/api/batches/upload",
        files={"file": ("demo_wireless_traffic.pcap", DEMO_PCAP_PATH.read_bytes(), "application/octet-stream")},
        headers=admin_hdr,
    )
    assert up_pcap.status_code == 200
    pcap_batch = up_pcap.json()

    # 2. Clean CSV upload with zero rule matches (analyst)
    clean_csv = (
        "timestamp,source_address,destination_address,protocol,packet_length\n"
        "2026-12-01T12:00:00Z,10.20.0.10,10.20.0.1,TCP,64\n"
        "2026-12-01T12:00:01Z,10.20.0.11,10.20.0.1,TCP,128\n"
    ).encode("utf-8")
    up_csv = client.post(
        "/api/batches/upload",
        files={"file": ("clean_tcp.csv", clean_csv, "text/csv")},
        headers=analyst_hdr,
    )
    assert up_csv.status_code == 200
    csv_batch = up_csv.json()

    # Batch-scoped query for PCAP batch (admin)
    res_pcap = client.get(
        f"/api/detection/results?batch_id={pcap_batch['batch_id']}&limit=50",
        headers=admin_hdr,
    ).json()
    assert res_pcap["all_total"] == pcap_batch["detection_results_stored"]
    assert res_pcap["matched_total"] == pcap_batch["suspicious_matches"]
    assert res_pcap["unmatched_total"] == res_pcap["all_total"] - res_pcap["matched_total"]
    assert res_pcap["matched_total"] > 0

    # Matched-only query returns real E4 Alert severity (not fabricated frontend string)
    res_matched = client.get(
        f"/api/detection/results?batch_id={pcap_batch['batch_id']}&matchStatus=true&limit=25",
        headers=admin_hdr,
    ).json()
    assert len(res_matched["items"]) > 0
    first_match = res_matched["items"][0]
    assert first_match["rule_match_status"] is True
    assert first_match["batch_id"] == pcap_batch["batch_id"]
    assert first_match["batch_file_name"] == "demo_wireless_traffic.pcap"
    uuid.UUID(first_match["log_id"])  # must be valid Traffic_Log.log_uuid
    assert first_match["alert_id"] is not None
    assert first_match["alert_severity"] in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")

    # Verify exact match against ORM rows
    with db_conn.SessionLocal() as session:
        dr, rule_row, log_row, batch_row, alert_row = session.execute(
            select(Detection_Result, Detection_Rule, Traffic_Log, Log_Batch, Alert)
            .join(Traffic_Log, Detection_Result.log_id == Traffic_Log.log_id)
            .join(Log_Batch, Traffic_Log.batch_id == Log_Batch.batch_id)
            .join(Detection_Rule, Detection_Result.rule_id == Detection_Rule.rule_id)
            .outerjoin(Alert, Alert.result_id == Detection_Result.result_id)
            .where(Detection_Result.result_uuid == uuid.UUID(first_match["result_id"]))
        ).one()
        assert str(log_row.log_uuid) == first_match["log_id"]
        assert str(batch_row.batch_uuid) == first_match["batch_id"]
        assert rule_row.rule_name == first_match["rule_name"]
        assert bool(dr.rule_match_status) is first_match["rule_match_status"]
        assert str(alert_row.alert_uuid) == first_match["alert_id"]
        assert alert_row.severity == first_match["alert_severity"]

    # Unmatched-only query returns only False verdicts with no alerts
    res_unmatched = client.get(
        f"/api/detection/results?batch_id={pcap_batch['batch_id']}&matchStatus=false&limit=10",
        headers=admin_hdr,
    ).json()
    assert all(item["rule_match_status"] is False and item["alert_id"] is None for item in res_unmatched["items"])

    # Clean CSV batch has 0 suspicious matches and all unmatched evaluations
    res_csv = client.get(
        f"/api/detection/results?batch_id={csv_batch['batch_id']}",
        headers=analyst_hdr,
    ).json()
    assert res_csv["all_total"] == csv_batch["detection_results_stored"]
    assert res_csv["matched_total"] == 0
    assert res_csv["unmatched_total"] == csv_batch["detection_results_stored"]

    # Ownership isolation: analyst cannot access admin PCAP results
    assert (
        client.get(f"/api/detection/results?batch_id={pcap_batch['batch_id']}", headers=analyst_hdr).status_code
        == 403
    )
    assert client.get(f"/api/detection/results/{first_match['result_id']}", headers=analyst_hdr).status_code == 403
