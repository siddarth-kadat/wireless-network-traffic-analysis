"""End-to-end integration tests for CSV upload across E1->E3->E2->E4->E3 and API routes.

Covers:
- Valid CSV persistence into log_batches, traffic_logs, detection_results, and alerts
- Partially valid CSV persisting valid logs and row-level processing_errors
- Completely invalid CSV rejected with HTTP 422 without creating a false batch
- CSV and PCAP sharing POST /api/batches/upload seamlessly
- Batch isolation between CSV and PCAP uploads in GET /api/logs
"""

import asyncio
import io
from pathlib import Path
import shutil
import uuid

from fastapi import HTTPException, UploadFile
import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from backend.src.api import (
    administrator_routes,
    alert_routes,
    auth_routes,
    detection_routes,
    log_routes,
    user_routes,
)
from backend.src.coordination import engine_coordinator
from backend.src.database import connection as db_conn, initialization as db_init
from backend.src.database.models import (
    Alert,
    Detection_Result,
    Log_Batch,
    Processing_Error,
    Traffic_Log,
)
from backend.src.engines.e3_log_alert_storage import storage_engine as e3_storage


PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEMO_PCAP_PATH = PROJECT_ROOT / "data" / "uploads" / "3f81644e_demo_wireless_traffic.pcap"


@pytest.fixture
def isolated_csv_db(tmp_path: Path):
    """Isolated SQLite DB fixture bound to all API and engine SessionLocal factories."""
    db_file = tmp_path / "test_csv_e2e.db"
    test_engine = create_engine(
        f"sqlite:///{db_file.as_posix()}",
        connect_args={"check_same_thread": False},
    )

    @event.listens_for(test_engine, "connect")
    def _fk_pragma(dbapi_con, _):
        dbapi_con.execute("PRAGMA foreign_keys=ON")

    TestSession = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)

    originals = (
        db_conn.engine,
        db_conn.SessionLocal,
        db_init.engine,
        db_init.SessionLocal,
        e3_storage.SessionLocal,
        engine_coordinator.SessionLocal,
        log_routes.SessionLocal,
        auth_routes.SessionLocal,
        detection_routes.SessionLocal,
        alert_routes.SessionLocal,
        user_routes.SessionLocal,
        administrator_routes.engine,
        administrator_routes.SessionLocal,
    )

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
        (
            db_conn.engine,
            db_conn.SessionLocal,
            db_init.engine,
            db_init.SessionLocal,
            e3_storage.SessionLocal,
            engine_coordinator.SessionLocal,
            log_routes.SessionLocal,
            auth_routes.SessionLocal,
            detection_routes.SessionLocal,
            alert_routes.SessionLocal,
            user_routes.SessionLocal,
            administrator_routes.engine,
            administrator_routes.SessionLocal,
        ) = originals
        test_engine.dispose()


def test_csv_upload_e2e_persists_logs_detection_results_and_alerts(isolated_csv_db):
    """Tests 15-17: CSV upload runs E1->E3->E2->E4->E3 and persists all entities."""
    TestSession = isolated_csv_db

    login_res = auth_routes.login(auth_routes.LoginRequest(username="admin", password="admin123"))
    token = login_res.access_token
    user_id = login_res.user.user_id

    csv_rows = [
        "timestamp,src_ip,dst_ip,src_mac,dst_mac,protocol,ssid,packet_length,frame_type,frame_subtype",
        "2026-12-01T10:00:00Z,,,02:11:22:33:44:55,ff:ff:ff:ff:ff:ff,802.11_MGMT,Campus_WiFi,63,Management,Beacon",
        "2026-12-01T10:00:01Z,192.168.1.10,192.168.1.1,02:aa:bb:cc:dd:01,02:11:22:33:44:55,UDP,,77,Data,Data",
        "2026-12-01T10:00:02Z,192.168.1.10,192.168.1.20,02:11:22:33:44:55,02:aa:bb:cc:dd:01,TCP,,90,Data,Data",
        "2026-12-01T10:00:03Z,,,de:ad:be:ef:00:01,ff:ff:ff:ff:ff:ff,802.11_MGMT,Rogue_AP,49,Management,Probe Request",
        "2026-12-01T10:00:04Z,,,02:11:22:33:44:55,02:aa:bb:cc:dd:01,802.11_MGMT,,34,Management,Deauthentication",
    ]
    upload_file = UploadFile(
        filename="wireless_traffic.csv",
        file=io.BytesIO("\n".join(csv_rows).encode("utf-8")),
    )

    res = asyncio.run(
        log_routes.upload_pcap_batch(
            file=upload_file,
            user_id=str(user_id),
            authorization=f"Bearer {token}",
        )
    )

    assert res["file_name"] == "wireless_traffic.csv"
    assert res["file_format"] == "csv"
    assert res["processing_status"] == "SUCCESS"
    assert res["total_records"] == 5
    assert res["processed_records"] == 5
    assert res["accepted_rows"] == 5
    assert res["rejected_rows"] == 0
    assert res["logs_stored"] == 5
    assert res["detection_results_stored"] == 5 * 6
    assert res["alerts_generated"] > 0  # Rule 6 (R-WLAN-12) matches 802.11 frames
    assert res["persistence_verified"] is True

    with TestSession() as session:
        batch = session.get(Log_Batch, res["internal_id"])
        assert batch is not None
        assert batch.file_format == "csv"
        assert batch.file_name == "wireless_traffic.csv"

        logs = session.query(Traffic_Log).filter(Traffic_Log.batch_id == batch.batch_id).all()
        assert len(logs) == 5

        log_ids = [l.log_id for l in logs]
        det_results = session.query(Detection_Result).filter(Detection_Result.log_id.in_(log_ids)).all()
        assert len(det_results) == 30

        res_ids = [r.result_id for r in det_results]
        alerts = session.query(Alert).filter(Alert.result_id.in_(res_ids)).all()
        assert len(alerts) == res["alerts_generated"]


def test_partially_valid_csv_persists_valid_rows_and_processing_errors(isolated_csv_db):
    """Partially valid CSV commits valid rows and stores row-level errors in processing_errors."""
    TestSession = isolated_csv_db
    login_res = auth_routes.login(auth_routes.LoginRequest(username="admin", password="admin123"))
    auth_hdr = f"Bearer {login_res.access_token}"

    csv_content = (
        "timestamp,src_ip,dst_ip,protocol,packet_length\n"
        "2026-12-01T10:00:00Z,10.0.0.1,10.0.0.2,TCP,64\n"
        "bad-timestamp,10.0.0.1,10.0.0.2,TCP,64\n"
        "2026-12-01T10:00:02Z,999.999.1.1,10.0.0.2,UDP,80\n"
        "2026-12-01T10:00:03Z,10.0.0.3,10.0.0.4,UDP,120\n"
    )
    upload_file = UploadFile(
        filename="partial_traffic.csv",
        file=io.BytesIO(csv_content.encode("utf-8")),
    )

    res = asyncio.run(
        log_routes.upload_pcap_batch(file=upload_file, user_id=None, authorization=auth_hdr)
    )

    assert res["processing_status"] == "PARTIAL_SUCCESS"
    assert res["total_records"] == 4
    assert res["accepted_rows"] == 2
    assert res["rejected_rows"] == 2
    assert res["logs_stored"] == 2
    assert res["errors_stored"] == 2
    assert len(res["validation_errors"]) == 2

    with TestSession() as session:
        errs = session.query(Processing_Error).filter(Processing_Error.batch_id == res["internal_id"]).all()
        assert len(errs) == 2


def test_completely_invalid_csv_returns_422_without_creating_batch(isolated_csv_db):
    """Completely invalid CSV returns HTTP 422 and creates zero Log_Batch rows."""
    TestSession = isolated_csv_db
    login_res = auth_routes.login(auth_routes.LoginRequest(username="admin", password="admin123"))
    auth_hdr = f"Bearer {login_res.access_token}"

    bad_csv = "col_a,col_b\n1,2\n"
    upload_file = UploadFile(
        filename="missing_headers.csv",
        file=io.BytesIO(bad_csv.encode("utf-8")),
    )

    with pytest.raises(HTTPException) as exc_info:
        asyncio.run(log_routes.upload_pcap_batch(file=upload_file, user_id=None, authorization=auth_hdr))

    assert exc_info.value.status_code == 422
    assert "Missing required CSV column" in exc_info.value.detail

    with TestSession() as session:
        assert session.query(Log_Batch).count() == 0


def test_csv_and_pcap_same_endpoint_and_batch_isolation(isolated_csv_db, tmp_path: Path):
    """Tests 18-20: CSV and PCAP share /api/batches/upload, isolate batches, and preserve PCAP behavior."""
    assert DEMO_PCAP_PATH.exists()
    login_res = auth_routes.login(auth_routes.LoginRequest(username="admin", password="admin123"))
    auth_hdr = f"Bearer {login_res.access_token}"

    pcap_copy = tmp_path / "demo_wireless_traffic.pcap"
    shutil.copyfile(DEMO_PCAP_PATH, pcap_copy)

    # 1. Upload PCAP
    pcap_upload = UploadFile(
        filename="demo_wireless_traffic.pcap",
        file=io.BytesIO(pcap_copy.read_bytes()),
    )
    pcap_res = asyncio.run(log_routes.upload_pcap_batch(file=pcap_upload, user_id=None, authorization=auth_hdr))
    assert pcap_res["file_format"] == "pcap"
    assert pcap_res["logs_stored"] == 31

    # 2. Upload CSV
    csv_content = (
        "timestamp,src_ip,dst_ip,protocol,packet_length\n"
        "2026-12-01T11:00:00Z,10.10.10.1,10.10.10.2,TCP,100\n"
        "2026-12-01T11:00:01Z,10.10.10.3,10.10.10.4,UDP,110\n"
    )
    csv_upload = UploadFile(
        filename="campus_sample.csv",
        file=io.BytesIO(csv_content.encode("utf-8")),
    )
    csv_res = asyncio.run(log_routes.upload_pcap_batch(file=csv_upload, user_id=None, authorization=auth_hdr))
    assert csv_res["file_format"] == "csv"
    assert csv_res["logs_stored"] == 2

    # 3. Verify batch list shows both formats
    batches = log_routes.list_batches(status=None, limit=50, offset=0, authorization=auth_hdr)
    formats = {b["batch_id"]: b["file_format"] for b in batches}
    assert formats[pcap_res["batch_id"]] == "pcap"
    assert formats[csv_res["batch_id"]] == "csv"

    # 4. Verify strict batch isolation in Traffic Explorer API
    pcap_logs = log_routes.get_traffic_logs(
        batch_id=pcap_res["batch_id"], protocol=None, search=None, page=1, limit=200, authorization=auth_hdr
    )
    csv_logs = log_routes.get_traffic_logs(
        batch_id=csv_res["batch_id"], protocol=None, search=None, page=1, limit=200, authorization=auth_hdr
    )

    assert pcap_logs["total"] == 31
    assert all(item["batch_id"] == pcap_res["batch_id"] for item in pcap_logs["items"])

    assert csv_logs["total"] == 2
    assert all(item["batch_id"] == csv_res["batch_id"] for item in csv_logs["items"])
    assert csv_logs["items"][0]["source_mac"] is None
    assert csv_logs["items"][0]["source_address"] == "10.10.10.1"
