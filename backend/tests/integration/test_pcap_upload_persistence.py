"""Integration tests for end-to-end PCAP upload to database persistence.

Validates:
- POST /api/batches/upload route handler processes real demo_wireless_traffic.pcap via E1->E3->E2->E4->E3
- /api/auth/login and /api/auth/me work with User ORM model returned by get_current_user
- Persistence counts (logs_stored, detection_results_count, alerts_generated, errors_stored) are verified
- Database persistence failure raises HTTPException rather than returning false success
- GET /api/logs?batch_id=<uuid> returns only logs for the requested batch
"""

import asyncio
import io
from pathlib import Path
import shutil
from unittest.mock import patch
import uuid

from fastapi import HTTPException, UploadFile
from fastapi.security import HTTPAuthorizationCredentials
import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from backend.src.api import auth_routes, detection_routes, alert_routes, log_routes, user_routes, administrator_routes
from backend.src.coordination import engine_coordinator
from backend.src.database import connection as db_conn, initialization as db_init
from backend.src.database.models import Detection_Result, Log_Batch, Traffic_Log
from backend.src.engines.e3_log_alert_storage import storage_engine as e3_storage
from backend.src.security.authorization import get_current_user


PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEMO_PCAP_PATH = PROJECT_ROOT / "data" / "uploads" / "3f81644e_demo_wireless_traffic.pcap"


@pytest.fixture
def isolated_db(tmp_path: Path):
    """Configures an isolated SQLite test DB and binds all API/engine SessionLocal references."""
    db_file = tmp_path / "test_upload_integration.db"
    test_engine = create_engine(
        f"sqlite:///{db_file.as_posix()}",
        connect_args={"check_same_thread": False},
    )

    @event.listens_for(test_engine, "connect")
    def _fk_pragma(dbapi_con, _):
        dbapi_con.execute("PRAGMA foreign_keys=ON")

    TestSession = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)

    # Save originals
    orig_engine = db_conn.engine
    orig_session = db_conn.SessionLocal
    orig_init_engine = db_init.engine
    orig_init_session = db_init.SessionLocal
    orig_e3_session = e3_storage.SessionLocal
    orig_coord_session = engine_coordinator.SessionLocal
    orig_log_session = log_routes.SessionLocal
    orig_auth_session = auth_routes.SessionLocal
    orig_det_session = detection_routes.SessionLocal
    orig_alert_session = alert_routes.SessionLocal
    orig_user_session = user_routes.SessionLocal
    orig_admin_engine = administrator_routes.engine
    orig_admin_session = administrator_routes.SessionLocal

    # Patch to isolated DB
    db_conn.engine = test_engine
    db_conn.SessionLocal = TestSession
    db_init.engine = test_engine
    db_init.SessionLocal = TestSession
    e3_storage.SessionLocal = TestSession
    engine_coordinator.SessionLocal = TestSession
    log_routes.SessionLocal = TestSession
    auth_routes.SessionLocal = TestSession
    detection_routes.SessionLocal = TestSession
    alert_routes.SessionLocal = TestSession
    user_routes.SessionLocal = TestSession
    administrator_routes.engine = test_engine
    administrator_routes.SessionLocal = TestSession

    db_init.init_database(db_engine=test_engine, seed_defaults=True)

    try:
        yield TestSession
    finally:
        db_conn.engine = orig_engine
        db_conn.SessionLocal = orig_session
        db_init.engine = orig_init_engine
        db_init.SessionLocal = orig_init_session
        e3_storage.SessionLocal = orig_e3_session
        engine_coordinator.SessionLocal = orig_coord_session
        log_routes.SessionLocal = orig_log_session
        auth_routes.SessionLocal = orig_auth_session
        detection_routes.SessionLocal = orig_det_session
        alert_routes.SessionLocal = orig_alert_session
        user_routes.SessionLocal = orig_user_session
        administrator_routes.engine = orig_admin_engine
        administrator_routes.SessionLocal = orig_admin_session
        test_engine.dispose()


def test_auth_me_returns_authenticated_user_profile(isolated_db):
    """Verify /api/auth/login and /api/auth/me work with SQLAlchemy User model."""
    TestSession = isolated_db

    login_res = auth_routes.login(auth_routes.LoginRequest(username="admin", password="admin123"))
    assert login_res.access_token
    assert login_res.user.username == "admin"

    with TestSession() as session:
        creds = HTTPAuthorizationCredentials(scheme="Bearer", credentials=login_res.access_token)
        current_user = get_current_user(credentials=creds, db=session)
        me_res = auth_routes.get_current_authenticated_user(current_user=current_user)
        assert me_res.username == "admin"
        assert me_res.user_id == login_res.user.user_id


def test_real_demo_pcap_upload_persists_all_entities(isolated_db, tmp_path: Path):
    """Upload actual demo_wireless_traffic.pcap and verify E1->E3->E2->E4->E3 persistence."""
    TestSession = isolated_db
    assert DEMO_PCAP_PATH.exists(), f"Missing demo PCAP at {DEMO_PCAP_PATH}"

    pcap_copy = tmp_path / "demo_wireless_traffic.pcap"
    shutil.copyfile(DEMO_PCAP_PATH, pcap_copy)

    login_res = auth_routes.login(auth_routes.LoginRequest(username="admin", password="admin123"))
    token = login_res.access_token
    user_id = login_res.user.user_id

    upload_file = UploadFile(
        filename="demo_wireless_traffic.pcap",
        file=io.BytesIO(pcap_copy.read_bytes()),
    )

    body = asyncio.run(
        log_routes.upload_pcap_batch(
            file=upload_file,
            user_id=str(user_id),
            authorization=f"Bearer {token}",
        )
    )

    assert body["persistence_verified"] is True
    assert body["processing_status"] == "SUCCESS"
    assert body["total_records"] == 31
    assert body["processed_records"] == 31
    assert body["logs_stored"] == 31
    assert body["persisted_records"] == 31
    assert body["detection_results_count"] == 31 * 6
    assert body["errors_stored"] == 0
    assert uuid.UUID(body["batch_id"])

    # Verify DB rows directly
    with TestSession() as session:
        batch = session.get(Log_Batch, body["internal_id"])
        assert batch is not None
        assert str(batch.batch_uuid) == body["batch_id"]
        assert batch.user_id == user_id
        assert batch.total_records == 31
        assert batch.processed_records == 31

        logs = session.query(Traffic_Log).filter(Traffic_Log.batch_id == batch.batch_id).all()
        assert len(logs) == 31

        log_ids = [l.log_id for l in logs]
        results = session.query(Detection_Result).filter(Detection_Result.log_id.in_(log_ids)).all()
        assert len(results) == 31 * 6

    # Verify API log query filters strictly by batch_id UUID
    auth_hdr = f"Bearer {token}"
    logs_api_res = log_routes.get_traffic_logs(
        batch_id=body["batch_id"],
        protocol=None,
        search=None,
        page=1,
        limit=200,
        authorization=auth_hdr,
    )
    assert logs_api_res["total"] == 31
    assert len(logs_api_res["items"]) == 31

    items = logs_api_res["items"]
    # Batch UUID in each log item matches /api/batches/upload batch_id
    assert all(item["batch_id"] == body["batch_id"] for item in items)

    # Packet #1: 802.11 Beacon (L2-only: no IP addresses, MACs preserved, length=63, ssid='Campus_WiFi')
    p1 = items[0]
    assert p1["protocol"] == "802.11_MGMT"
    assert p1["source_address"] is None
    assert p1["destination_address"] is None
    assert p1["source_mac"] == "02:11:22:33:44:55"
    assert p1["destination_mac"] == "ff:ff:ff:ff:ff:ff"
    assert p1["packet_length"] == 63
    assert p1["ssid"] == "Campus_WiFi"
    assert p1["frame_type"] == "Management"
    assert p1["frame_subtype"] == "Beacon"

    # Packet #6: 802.11 Data TCP (has both IP and MAC, length=90, no SSID)
    p6 = items[5]
    assert p6["protocol"] == "TCP"
    assert p6["source_address"] == "192.168.1.10"
    assert p6["destination_address"] == "192.168.1.20"
    assert p6["source_mac"] == "02:11:22:33:44:55"
    assert p6["destination_mac"] == "02:aa:bb:cc:dd:01"
    assert p6["packet_length"] == 90
    assert p6["ssid"] is None

    # Protocol filter accuracy
    tcp_res = log_routes.get_traffic_logs(
        batch_id=body["batch_id"],
        protocol="TCP",
        search=None,
        page=1,
        limit=200,
        authorization=auth_hdr,
    )
    assert tcp_res["total"] == 3
    assert all(item["protocol"] == "TCP" for item in tcp_res["items"])

    # Nonexistent batch UUID must return 0 logs (not all logs)
    missing_res = log_routes.get_traffic_logs(
        batch_id=str(uuid.uuid4()),
        protocol=None,
        search=None,
        page=1,
        limit=25,
        authorization=auth_hdr,
    )
    assert missing_res["total"] == 0


def test_upload_fails_when_e3_persistence_fails(isolated_db, tmp_path: Path):
    """Ensure upload endpoint raises HTTPException if E3 fails to persist traffic logs."""
    pcap_copy = tmp_path / "demo_wireless_traffic.pcap"
    shutil.copyfile(DEMO_PCAP_PATH, pcap_copy)

    login_res = auth_routes.login(auth_routes.LoginRequest(username="admin", password="admin123"))
    auth_hdr = f"Bearer {login_res.access_token}"

    upload_file = UploadFile(
        filename="demo_wireless_traffic.pcap",
        file=io.BytesIO(pcap_copy.read_bytes()),
    )

    with patch.object(
        engine_coordinator.default_engine_coordinator.storage_engine,
        "store_e1_batch",
        side_effect=RuntimeError("Simulated PostgreSQL write failure"),
    ):
        with pytest.raises(HTTPException) as exc_info:
            asyncio.run(
                log_routes.upload_pcap_batch(
                    file=upload_file,
                    user_id=None,
                    authorization=auth_hdr,
                )
            )

    assert exc_info.value.status_code == 500
    assert "Simulated PostgreSQL write failure" in exc_info.value.detail
