"""Integration tests for Processing History (/api/batches/history) and Batch Audit (/api/batches/{id}/audit)."""

from __future__ import annotations

from pathlib import Path
from typing import Generator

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
from backend.src.database.models import (
    Alert,
    Detection_Result,
    Log_Batch,
    Processing_Error,
    Traffic_Log,
)

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEMO_PCAP_PATH = PROJECT_ROOT / "data" / "uploads" / "3f81644e_demo_wireless_traffic.pcap"


@pytest.fixture
def isolated_history_db(tmp_path: Path) -> Generator[Path, None, None]:
    """Directs SQLAlchemy engine & SessionLocal to an empty temporary SQLite DB."""
    db_file = tmp_path / "batch_history_test.db"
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


def test_empty_history_and_auth_enforcement(isolated_history_db: Path) -> None:
    """Empty database returns 0 items cleanly without sample batches; unauthenticated requests get 401."""
    client = TestClient(app)

    assert client.get("/api/batches/history").status_code == 401
    assert client.get("/api/batches/1/audit").status_code == 401

    login_res = client.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
    headers = {"Authorization": f"Bearer {login_res.json()['access_token']}"}

    empty_res = client.get("/api/batches/history", headers=headers)
    assert empty_res.status_code == 200
    body = empty_res.json()
    assert body["items"] == []
    assert body["total"] == 0
    assert body["page"] == 1
    assert body["total_pages"] == 1


def test_history_pagination_search_sort_and_audit_match_db(isolated_history_db: Path) -> None:
    """Uploads real PCAP, partial CSV, valid CSV, and failed CSV; checks history & audit against DB."""
    client = TestClient(app)
    admin_hdr = {
        "Authorization": f"Bearer {client.post('/api/auth/login', json={'username': 'admin', 'password': 'admin123'}).json()['access_token']}"
    }
    analyst_hdr = {
        "Authorization": f"Bearer {client.post('/api/auth/login', json={'username': 'analyst', 'password': 'analyst123'}).json()['access_token']}"
    }

    # 1. Real PCAP upload (admin)
    assert DEMO_PCAP_PATH.exists(), f"Missing real demo PCAP at {DEMO_PCAP_PATH}"
    up_pcap = client.post(
        "/api/batches/upload",
        files={"file": ("demo_wireless_traffic.pcap", DEMO_PCAP_PATH.read_bytes(), "application/octet-stream")},
        headers=admin_hdr,
    )
    assert up_pcap.status_code == 200
    pcap_batch = up_pcap.json()

    # 2. Partially valid CSV upload (admin): 3 valid + 1 invalid row -> PARTIAL_SUCCESS
    partial_csv = (
        "timestamp,source_address,destination_address,source_mac,destination_mac,protocol,packet_length\n"
        "2026-12-01T10:00:01Z,192.168.1.10,192.168.1.1,02:11:22:33:44:55,02:aa:bb:cc:dd:01,TCP,64\n"
        "2026-12-01T10:00:02Z,192.168.1.11,192.168.1.1,02:11:22:33:44:56,02:aa:bb:cc:dd:01,UDP,96\n"
        "bad-timestamp,192.168.1.12,192.168.1.1,02:11:22:33:44:57,02:aa:bb:cc:dd:01,TCP,64\n"
        "2026-12-01T10:00:03Z,192.168.1.13,192.168.1.1,02:11:22:33:44:58,02:aa:bb:cc:dd:01,TCP,128\n"
    ).encode("utf-8")
    up_partial = client.post(
        "/api/batches/upload",
        files={"file": ("partial_traffic.csv", partial_csv, "text/csv")},
        headers=admin_hdr,
    )
    assert up_partial.status_code == 200
    partial_batch = up_partial.json()
    assert partial_batch["processing_status"] == "PARTIAL_SUCCESS"

    # 3. Valid small CSV upload (analyst)
    analyst_csv = (
        "timestamp,source_address,destination_address,protocol,packet_length\n"
        "2026-12-01T11:00:00Z,10.10.0.5,10.10.0.1,TCP,64\n"
        "2026-12-01T11:00:01Z,10.10.0.6,10.10.0.1,TCP,72\n"
    ).encode("utf-8")
    up_analyst = client.post(
        "/api/batches/upload",
        files={"file": ("analyst_capture.csv", analyst_csv, "text/csv")},
        headers=analyst_hdr,
    )
    assert up_analyst.status_code == 200
    analyst_batch = up_analyst.json()

    # 4. Completely invalid CSV returns HTTP 422
    bad_csv = client.post(
        "/api/batches/upload",
        files={"file": ("broken.csv", b"col1,col2\nfoo,bar\n", "text/csv")},
        headers=admin_hdr,
    )
    assert bad_csv.status_code == 422

    # Pagination across admin's visible 3 batches (admin sees all users' batches)
    page1 = client.get("/api/batches/history?page=1&limit=2&sort_by=total_records&sort_dir=desc", headers=admin_hdr).json()
    assert page1["total"] == 3
    assert page1["total_pages"] == 2
    assert len(page1["items"]) == 2
    assert page1["items"][0]["total_records"] >= page1["items"][1]["total_records"]
    assert page1["items"][0]["batch_id"] == pcap_batch["batch_id"]

    page2 = client.get("/api/batches/history?page=2&limit=2&sort_by=total_records&sort_dir=desc", headers=admin_hdr).json()
    assert len(page2["items"]) == 1
    assert page2["items"][0]["batch_id"] == analyst_batch["batch_id"]

    # Search & Status filter
    search_partial = client.get("/api/batches/history?search=partial_traffic", headers=admin_hdr).json()
    assert search_partial["total"] == 1
    assert search_partial["items"][0]["batch_id"] == partial_batch["batch_id"]
    assert search_partial["items"][0]["traffic_logs_count"] == 3

    status_filtered = client.get("/api/batches/history?statusFilter=PARTIAL_SUCCESS", headers=admin_hdr).json()
    assert status_filtered["total"] == 1
    assert status_filtered["items"][0]["batch_id"] == partial_batch["batch_id"]

    # Ownership isolation in history & audit
    analyst_hist = client.get("/api/batches/history", headers=analyst_hdr).json()
    assert analyst_hist["total"] == 1
    assert analyst_hist["items"][0]["batch_id"] == analyst_batch["batch_id"]
    assert client.get(f"/api/batches/{pcap_batch['batch_id']}/audit", headers=analyst_hdr).status_code == 403

    # Verify audit endpoint counts match direct SQLAlchemy queries per batch
    for b_id in (pcap_batch["batch_id"], partial_batch["batch_id"], analyst_batch["batch_id"]):
        audit_res = client.get(f"/api/batches/{b_id}/audit", headers=admin_hdr)
        assert audit_res.status_code == 200
        audit = audit_res.json()
        internal_id = audit["batch"]["internal_id"]

        with db_conn.SessionLocal() as session:
            db_batch = session.get(Log_Batch, internal_id)
            assert db_batch is not None
            assert str(db_batch.batch_uuid) == audit["batch"]["batch_id"]
            assert db_batch.file_name == audit["batch"]["file_name"]
            assert db_batch.file_format == audit["batch"]["file_format"]
            assert db_batch.processing_status == audit["batch"]["processing_status"]
            assert db_batch.total_records == audit["batch"]["total_records"]
            assert db_batch.processed_records == audit["batch"]["processed_records"]
            assert db_batch.failed_records == audit["batch"]["failed_records"]

            actual_logs = session.scalar(
                select(func.count(Traffic_Log.log_id)).where(Traffic_Log.batch_id == internal_id)
            )
            actual_results = session.scalar(
                select(func.count(Detection_Result.result_id))
                .join(Traffic_Log, Detection_Result.log_id == Traffic_Log.log_id)
                .where(Traffic_Log.batch_id == internal_id)
            )
            actual_alerts = session.scalar(
                select(func.count(Alert.alert_id))
                .join(Detection_Result, Alert.result_id == Detection_Result.result_id)
                .join(Traffic_Log, Detection_Result.log_id == Traffic_Log.log_id)
                .where(Traffic_Log.batch_id == internal_id)
            )
            actual_errors = session.scalar(
                select(func.count(Processing_Error.error_id)).where(
                    Processing_Error.batch_id == internal_id
                )
            )

            assert audit["counts"]["traffic_logs_count"] == actual_logs
            assert audit["counts"]["detection_results_count"] == actual_results
            assert audit["counts"]["alerts_count"] == actual_alerts
            assert audit["counts"]["processing_errors_count"] == actual_errors
            assert len(audit["processing_errors"]) == actual_errors
