"""Integration tests for System Logs & Security Audit Reports API (/api/system-logs/*)."""

from __future__ import annotations

from datetime import datetime, timezone
import json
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
import backend.src.api.system_logs_routes as system_logs_routes
import backend.src.api.user_routes as user_routes
import backend.src.coordination.engine_coordinator as engine_coord
import backend.src.database.connection as db_conn
import backend.src.database.initialization as db_init
import backend.src.engines.e3_log_alert_storage.storage_engine as storage_engine_mod
from backend.src.api.main import app
from backend.src.database.models import (
    Alert,
    Detection_Result,
    Detection_Rule,
    Log_Batch,
    Processing_Error,
    Traffic_Log,
    User,
)

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEMO_PCAP_PATH = PROJECT_ROOT / "data" / "uploads" / "3f81644e_demo_wireless_traffic.pcap"


@pytest.fixture
def isolated_audit_db(tmp_path: Path) -> Generator[Path, None, None]:
    """Isolates SQLAlchemy engine & SessionLocal to a clean per-test SQLite DB."""
    db_file = tmp_path / "system_logs_audit_test.db"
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
        system_logs_routes,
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


def _auth_header(client: TestClient, username: str, password: str) -> dict[str, str]:
    res = client.post("/api/auth/login", json={"username": username, "password": password})
    assert res.status_code == 200
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_system_logs_auth_empty_db_and_filter_validation(isolated_audit_db: Path) -> None:
    """Requires JWT auth, handles zero-record DB without fake numbers, and rejects invalid filters."""
    client = TestClient(app)

    assert client.get("/api/system-logs/audit-report").status_code == 401
    assert client.get("/api/system-logs/export").status_code == 401

    admin_hdr = _auth_header(client, "admin", "admin123")

    res = client.get("/api/system-logs/audit-report", headers=admin_hdr)
    assert res.status_code == 200
    data = res.json()

    # Zero packets, zero alerts, zero errors (never fallback 4500 or fake BSSIDs)
    assert data["summary"]["packets_analyzed"] == 0
    assert data["summary"]["uploaded_packets_total"] == 0
    assert data["summary"]["batches_count"] == 0
    assert data["summary"]["active_policies_count"] == 6
    assert data["summary"]["total_policies_count"] == 6
    assert data["summary"]["critical_breaches"] == 0
    assert data["summary"]["resolved_incidents"] == 0
    assert data["summary"]["total_alerts"] == 0
    assert data["summary"]["distinct_alerts_verified"] == 0
    assert data["threat_registry"]["total"] == 0
    assert data["threat_registry"]["items"] == []
    assert data["processing_errors"]["total"] == 0
    assert data["processing_errors"]["items"] == []

    # Invalid filter validation (prevents arbitrary SQL / enum spoofing)
    assert client.get("/api/system-logs/audit-report?time_range=INVALID", headers=admin_hdr).status_code == 400
    assert client.get("/api/system-logs/audit-report?severity=BOGUS", headers=admin_hdr).status_code == 400
    assert client.get("/api/system-logs/audit-report?status=FAKE_STATUS", headers=admin_hdr).status_code == 400
    assert client.get("/api/system-logs/audit-report?batch_id=nonexistent-id", headers=admin_hdr).status_code == 404


def test_audit_report_db_parity_ownership_resolved_status_pagination_and_export(
    isolated_audit_db: Path,
) -> None:
    """Verifies DB parity across metrics, 1:1 alert joins, RBAC isolation, status resolution, and JSON export."""
    assert DEMO_PCAP_PATH.exists()
    client = TestClient(app)
    admin_hdr = _auth_header(client, "admin", "admin123")
    analyst_hdr = _auth_header(client, "analyst", "analyst123")

    pcap_bytes = DEMO_PCAP_PATH.read_bytes()

    # Admin uploads wireless PCAP (31 frames, triggers alerts)
    up_admin = client.post(
        "/api/batches/upload",
        files={"file": ("admin_capture.pcap", pcap_bytes, "application/octet-stream")},
        headers=admin_hdr,
    )
    assert up_admin.status_code == 200
    admin_batch_uuid = up_admin.json()["batch_id"]

    # Analyst uploads a partially valid CSV -> 1 persisted Traffic_Log + 1 Processing_Error
    csv_payload = (
        "timestamp,source_address,destination_address,protocol,packet_length\n"
        "2026-12-16T10:00:00Z,10.0.0.5,10.0.0.99,TCP,64\n"
        "INVALID_TS,10.0.0.6,10.0.0.99,TCP,64\n"
    ).encode("utf-8")
    up_analyst = client.post(
        "/api/batches/upload",
        files={"file": ("analyst_partial.csv", csv_payload, "text/csv")},
        headers=analyst_hdr,
    )
    assert up_analyst.status_code == 200
    analyst_batch_uuid = up_analyst.json()["batch_id"]

    # Toggle one rule disabled so active policies reflects 5 / 6 dynamically
    tog_res = client.post("/api/detection/rules/4/toggle", headers=admin_hdr)
    assert tog_res.status_code == 200
    assert tog_res.json()["is_enabled"] is False

    # Move one admin alert to RESOLVED and another to ACKNOWLEDGED to confirm strict RESOLVED counting
    with db_conn.SessionLocal() as session:
        all_alerts = list(session.scalars(select(Alert).order_by(Alert.alert_id.asc())).all())
        assert len(all_alerts) >= 2
        all_alerts[0].alert_status = "RESOLVED"
        all_alerts[1].alert_status = "ACKNOWLEDGED"
        if len(all_alerts) >= 3:
            all_alerts[2].alert_status = "INVESTIGATING"
        session.commit()

        db_total_logs = int(session.scalar(select(func.count(Traffic_Log.log_id))) or 0)
        db_total_alerts = int(session.scalar(select(func.count(Alert.alert_id))) or 0)
        db_distinct_alerts = int(session.scalar(select(func.count(func.distinct(Alert.alert_id)))) or 0)
        db_resolved = int(
            session.scalar(select(func.count(Alert.alert_id)).where(Alert.alert_status == "RESOLVED")) or 0
        )
        db_critical = int(
            session.scalar(select(func.count(Alert.alert_id)).where(Alert.severity == "CRITICAL")) or 0
        )
        db_errors = int(session.scalar(select(func.count(Processing_Error.error_id))) or 0)

    # 1. Admin audit report parity
    admin_rep = client.get("/api/system-logs/audit-report?page=1&limit=1", headers=admin_hdr).json()
    s = admin_rep["summary"]
    assert s["packets_analyzed"] == db_total_logs == 32  # 31 PCAP + 1 valid CSV row
    assert s["uploaded_packets_total"] == 33  # 31 + 2 CSV rows
    assert s["failed_records_total"] == 1
    assert s["active_policies_count"] == 5
    assert s["disabled_policies_count"] == 1
    assert s["total_policies_count"] == 6
    assert s["total_alerts"] == db_total_alerts
    assert s["distinct_alerts_verified"] == db_distinct_alerts == db_total_alerts
    assert s["critical_breaches"] == db_critical
    assert s["resolved_incidents"] == db_resolved == 1  # ACKNOWLEDGED and INVESTIGATING NOT counted
    assert s["processing_errors_count"] == db_errors == 1

    # Pagination check on Threat Registry
    assert len(admin_rep["threat_registry"]["items"]) == 1
    assert admin_rep["threat_registry"]["total"] == db_total_alerts
    assert admin_rep["threat_registry"]["total_pages"] == db_total_alerts

    # Verify Threat Registry fields come from genuine DB joins (real BSSID or None, never fabricated)
    reg_item = admin_rep["threat_registry"]["items"][0]
    assert uuid.UUID(reg_item["alert_id"])
    assert uuid.UUID(reg_item["result_id"])
    assert uuid.UUID(reg_item["log_id"])
    assert reg_item["batch_file_name"] == "admin_capture.pcap"

    # Search filter check (search for rule / file / error)
    err_filtered = client.get(
        "/api/system-logs/audit-report?search=analyst_partial.csv", headers=admin_hdr
    ).json()
    assert err_filtered["processing_errors"]["total"] == 1
    assert err_filtered["processing_errors"]["items"][0]["batch_file_name"] == "analyst_partial.csv"

    # Severity + Status filter check
    resolved_only = client.get(
        "/api/system-logs/audit-report?status=RESOLVED", headers=admin_hdr
    ).json()
    assert resolved_only["threat_registry"]["total"] == 1
    assert resolved_only["threat_registry"]["items"][0]["alert_status"] == "RESOLVED"

    # 2. Analyst RBAC isolation: Analyst sees ONLY analyst_partial.csv (1 log, 0 alerts, 1 error), never admin's 31 PCAP logs/alerts
    analyst_rep = client.get("/api/system-logs/audit-report", headers=analyst_hdr).json()
    assert analyst_rep["generated_by"]["scope"] == "OWNED_BATCHES_ONLY"
    assert analyst_rep["summary"]["packets_analyzed"] == 1
    assert analyst_rep["summary"]["batches_count"] == 1
    assert analyst_rep["summary"]["total_alerts"] == 0
    assert analyst_rep["summary"]["processing_errors_count"] == 1
    assert analyst_rep["processing_batches"][0]["batch_id"] == analyst_batch_uuid

    # Cross-user batch access forbidden for Analyst
    assert (
        client.get(f"/api/system-logs/audit-report?batch_id={admin_batch_uuid}", headers=analyst_hdr).status_code
        == 403
    )

    # 3. JSON Export matches PostgreSQL exactly and exposes zero password hashes
    exp_res = client.get("/api/system-logs/export?time_range=24h", headers=admin_hdr)
    assert exp_res.status_code == 200
    assert "application/json" in exp_res.headers.get("content-type", "")
    exported = json.loads(exp_res.text)
    assert exported["filters_applied"]["time_range"] == "24h"
    assert exported["executive_summary"]["packets_analyzed"] == db_total_logs
    assert exported["executive_summary"]["resolved_incidents"] == db_resolved
    assert exported["policies_summary"]["enabled_rules"] == 5
    assert exported["policies_summary"]["disabled_rules"] == 1
    assert exported["threat_mitigation_registry"]["total_matching"] == db_total_alerts
    assert len(exported["threat_mitigation_registry"]["items"]) == db_total_alerts
    assert "password_hash" not in exp_res.text

    # Re-enable rule 4 cleanly
    assert client.post("/api/detection/rules/4/toggle", headers=admin_hdr).status_code == 200
