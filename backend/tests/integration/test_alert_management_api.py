"""Integration tests for Alert Management API (/api/alerts) with real E2->E4->E3 persistence."""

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
def isolated_alerts_db(tmp_path: Path) -> Generator[Path, None, None]:
    """Directs SQLAlchemy engine & SessionLocal to a fresh temporary SQLite DB."""
    db_file = tmp_path / "alert_management_test.db"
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


def test_alert_management_end_to_end_and_ownership(isolated_alerts_db: Path) -> None:
    """Verifies auth, empty state, real E4->E3 alerts, counts, search, status persistence, export, and ownership."""
    client = TestClient(app)

    # 1. Unauthorized rejections
    assert client.get("/api/alerts").status_code == 401
    assert client.get("/api/alerts/1").status_code == 401
    assert client.patch("/api/alerts/1/status", json={"status": "RESOLVED"}).status_code == 401
    assert client.get("/api/alerts/metrics/summary").status_code == 401
    assert client.get("/api/alerts/export?format=csv").status_code == 401

    admin_hdr = {
        "Authorization": f"Bearer {client.post('/api/auth/login', json={'username': 'admin', 'password': 'admin123'}).json()['access_token']}"
    }
    analyst_hdr = {
        "Authorization": f"Bearer {client.post('/api/auth/login', json={'username': 'analyst', 'password': 'analyst123'}).json()['access_token']}"
    }

    # 2. Empty DB returns zero counts & empty items (no seed alerts)
    empty_res = client.get("/api/alerts", headers=admin_hdr)
    assert empty_res.status_code == 200
    empty_body = empty_res.json()
    assert empty_body["total"] == 0
    assert empty_body["total_alerts"] == 0
    assert empty_body["items"] == []
    assert all(v == 0 for v in empty_body["severity_counts"].values())
    assert all(v == 0 for v in empty_body["status_counts"].values())

    # 3. Real PCAP upload as admin -> generates real E4->E3 alerts
    assert DEMO_PCAP_PATH.exists(), f"Missing demo PCAP at {DEMO_PCAP_PATH}"
    up_admin = client.post(
        "/api/batches/upload",
        files={"file": ("demo_wireless_traffic.pcap", DEMO_PCAP_PATH.read_bytes(), "application/octet-stream")},
        headers=admin_hdr,
    )
    assert up_admin.status_code == 200
    admin_batch = up_admin.json()
    assert admin_batch["alerts_generated"] > 0

    # 4. Upload clean zero-alert CSV as analyst so analyst has 0 alerts & cannot see admin alerts
    clean_csv = (
        "timestamp,source_address,destination_address,protocol,packet_length\n"
        "2026-12-01T10:00:00Z,10.0.0.5,10.0.0.1,TCP,64\n"
    ).encode("utf-8")
    up_analyst = client.post(
        "/api/batches/upload",
        files={"file": ("analyst_clean.csv", clean_csv, "text/csv")},
        headers=analyst_hdr,
    )
    assert up_analyst.status_code == 200

    # Analyst sees 0 alerts (strict ownership isolation)
    analyst_alerts = client.get("/api/alerts", headers=analyst_hdr).json()
    assert analyst_alerts["total"] == 0
    assert analyst_alerts["total_alerts"] == 0

    # Admin sees all generated alerts + exact DB counts
    admin_alerts = client.get("/api/alerts?page=1&limit=10&sort_by=alert_timestamp&sort_dir=desc", headers=admin_hdr).json()
    assert admin_alerts["total_alerts"] == admin_batch["alerts_generated"]
    assert admin_alerts["total"] == admin_batch["alerts_generated"]
    assert len(admin_alerts["items"]) <= 10
    assert sum(admin_alerts["severity_counts"].values()) == admin_alerts["total_alerts"]
    assert admin_alerts["status_counts"]["NEW"] == admin_alerts["total_alerts"]

    first_alert = admin_alerts["items"][0]
    uuid.UUID(first_alert["alert_id"])
    uuid.UUID(first_alert["result_id"])
    uuid.UUID(first_alert["log_id"])
    assert first_alert["batch_id"] == admin_batch["batch_id"]
    assert first_alert["batch_file_name"] == "demo_wireless_traffic.pcap"

    # Analyst cannot access or mutate admin's alert
    assert client.get(f"/api/alerts/{first_alert['alert_id']}", headers=analyst_hdr).status_code == 403
    assert (
        client.patch(
            f"/api/alerts/{first_alert['alert_id']}/status",
            json={"status": "RESOLVED"},
            headers=analyst_hdr,
        ).status_code
        == 403
    )

    # 5. Search & severity filtering & time_range
    if first_alert.get("source_mac"):
        by_mac = client.get(f"/api/alerts?search={first_alert['source_mac']}", headers=admin_hdr).json()
        assert by_mac["total"] >= 1
        assert any(a["alert_id"] == first_alert["alert_id"] for a in by_mac["items"])

    by_sev = client.get(f"/api/alerts?severity={first_alert['severity']}&time_range=24h", headers=admin_hdr).json()
    assert by_sev["total"] == admin_alerts["severity_counts"][first_alert["severity"]]
    assert all(a["severity"] == first_alert["severity"] for a in by_sev["items"])

    # 6. Status update persistence & invalid status rejection
    assert (
        client.patch(
            f"/api/alerts/{first_alert['alert_id']}/status",
            json={"status": "NOT_A_VALID_STATUS"},
            headers=admin_hdr,
        ).status_code
        == 400
    )

    upd = client.patch(
        f"/api/alerts/{first_alert['alert_id']}/status",
        json={"status": "INVESTIGATING"},
        headers=admin_hdr,
    )
    assert upd.status_code == 200
    assert upd.json()["alert_status"] == "INVESTIGATING"

    # Re-fetch from DB confirms persistence across requests
    refetched = client.get(f"/api/alerts/{first_alert['alert_id']}", headers=admin_hdr).json()
    assert refetched["alert_status"] == "INVESTIGATING"

    # Verify DB ORM parity & relational linkage
    with db_conn.SessionLocal() as session:
        a_row, dr_row, r_row, log_row, b_row = session.execute(
            select(Alert, Detection_Result, Detection_Rule, Traffic_Log, Log_Batch)
            .join(Detection_Result, Alert.result_id == Detection_Result.result_id)
            .join(Detection_Rule, Detection_Result.rule_id == Detection_Rule.rule_id)
            .join(Traffic_Log, Detection_Result.log_id == Traffic_Log.log_id)
            .join(Log_Batch, Traffic_Log.batch_id == Log_Batch.batch_id)
            .where(Alert.alert_uuid == uuid.UUID(first_alert["alert_id"]))
        ).one()
        assert a_row.alert_status == "INVESTIGATING"
        assert dr_row.rule_match_status is True
        assert str(dr_row.result_uuid) == refetched["result_id"]
        assert str(log_row.log_uuid) == refetched["log_id"]
        assert str(b_row.batch_uuid) == refetched["batch_id"]
        assert r_row.rule_name == refetched["rule_name"]

        # Retry storing duplicate alert for same result_id via E3 StorageEngine does not duplicate alerts
        storage = storage_engine_mod.StorageEngine()
        dup_res = storage.store_alert(
            {
                "alert_id": str(uuid.uuid4()),
                "result_id": str(dr_row.result_uuid),
                "alert_details": {"duplicate": True},
                "alert_timestamp": a_row.alert_timestamp.isoformat(),
                "severity": a_row.severity,
                "alert_status": "NEW",
            }
        )
        assert dup_res["skipped"] is True
        assert session.scalar(select(func.count(Alert.alert_id))) == admin_batch["alerts_generated"]

    # 7. Export CSV and STIX return real rows
    exp_csv = client.get("/api/alerts/export?format=csv", headers=admin_hdr)
    assert exp_csv.status_code == 200
    assert first_alert["alert_id"] in exp_csv.text

    exp_stix = client.get("/api/alerts/export?format=stix", headers=admin_hdr)
    assert exp_stix.status_code == 200
    bundle = exp_stix.json()
    assert bundle["type"] == "bundle"
    assert len(bundle["objects"]) == admin_batch["alerts_generated"]
