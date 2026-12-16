"""Integration tests for JWT auth, batch ownership isolation, and .cap support."""

import asyncio
import io
from pathlib import Path
import uuid

from fastapi import HTTPException, UploadFile
import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap, wrpcapng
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
from backend.src.engines.e3_log_alert_storage import storage_engine as e3_storage


@pytest.fixture
def isolated_auth_db(tmp_path: Path):
    """Isolated SQLite DB fixture bound to all API and engine SessionLocal factories."""
    db_file = tmp_path / "test_auth_cap.db"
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


def _csv_upload(filename: str = "sample.csv", ip: str = "10.0.0.1") -> UploadFile:
    content = (
        "timestamp,src_ip,dst_ip,protocol,packet_length\n"
        f"2026-12-16T12:00:00Z,{ip},10.0.0.254,TCP,64\n"
    )
    return UploadFile(filename=filename, file=io.BytesIO(content.encode("utf-8")))


def test_unauthenticated_requests_return_401(isolated_auth_db):
    """All protected batch and traffic-log endpoints reject missing or invalid tokens with 401."""
    for bad_auth in (None, "", "Bearer invalid.jwt.token"):
        with pytest.raises(HTTPException) as exc_up:
            asyncio.run(
                log_routes.upload_pcap_batch(
                    file=_csv_upload(), user_id="admin", authorization=bad_auth
                )
            )
        assert exc_up.value.status_code == 401

        with pytest.raises(HTTPException) as exc_list:
            log_routes.list_batches(status=None, limit=10, offset=0, authorization=bad_auth)
        assert exc_list.value.status_code == 401

        with pytest.raises(HTTPException) as exc_get:
            log_routes.get_batch(batch_id="1", authorization=bad_auth)
        assert exc_get.value.status_code == 401

        with pytest.raises(HTTPException) as exc_err:
            log_routes.get_batch_errors(batch_id="1", authorization=bad_auth)
        assert exc_err.value.status_code == 401

        with pytest.raises(HTTPException) as exc_logs:
            log_routes.get_traffic_logs(
                batch_id=None, protocol=None, search=None, page=1, limit=25, authorization=bad_auth
            )
        assert exc_logs.value.status_code == 401

        with pytest.raises(HTTPException) as exc_log_id:
            log_routes.get_log_by_id(log_id="1", authorization=bad_auth)
        assert exc_log_id.value.status_code == 401


def test_analyst_ownership_enforced_and_admin_sees_all(isolated_auth_db):
    """Upload user_id cannot be spoofed; analysts are isolated to their own batches while admins see all."""
    admin_login = auth_routes.login(auth_routes.LoginRequest(username="admin", password="admin123"))
    analyst_login = auth_routes.login(auth_routes.LoginRequest(username="analyst", password="analyst123"))

    admin_hdr = f"Bearer {admin_login.access_token}"
    analyst_hdr = f"Bearer {analyst_login.access_token}"
    admin_uid = admin_login.user.user_id
    analyst_uid = analyst_login.user.user_id
    assert admin_uid != analyst_uid

    # 1. Admin uploads a batch
    admin_batch = asyncio.run(
        log_routes.upload_pcap_batch(
            file=_csv_upload("admin_only.csv", "10.1.0.1"),
            user_id=None,
            authorization=admin_hdr,
        )
    )
    assert admin_batch["user_id"] == admin_uid

    # 2. Analyst uploads a batch while trying to spoof user_id=admin_uid -> ownership stays analyst_uid
    analyst_batch = asyncio.run(
        log_routes.upload_pcap_batch(
            file=_csv_upload("analyst_owned.csv", "10.2.0.1"),
            user_id=str(admin_uid),
            authorization=analyst_hdr,
        )
    )
    assert analyst_batch["user_id"] == analyst_uid

    # 3. GET /api/batches scoped per role
    analyst_batches = log_routes.list_batches(status=None, limit=50, offset=0, authorization=analyst_hdr)
    assert [b["batch_id"] for b in analyst_batches] == [analyst_batch["batch_id"]]

    admin_batches = log_routes.list_batches(status=None, limit=50, offset=0, authorization=admin_hdr)
    admin_seen = {b["batch_id"] for b in admin_batches}
    assert admin_batch["batch_id"] in admin_seen
    assert analyst_batch["batch_id"] in admin_seen

    # 4. Analyst cannot access admin batch via UUID or integer ID across batch, error, or log endpoints
    for identifier in (admin_batch["batch_id"], str(admin_batch["internal_id"])):
        with pytest.raises(HTTPException) as exc_b:
            log_routes.get_batch(batch_id=identifier, authorization=analyst_hdr)
        assert exc_b.value.status_code == 403

        with pytest.raises(HTTPException) as exc_e:
            log_routes.get_batch_errors(batch_id=identifier, authorization=analyst_hdr)
        assert exc_e.value.status_code == 403

        with pytest.raises(HTTPException) as exc_l:
            log_routes.get_traffic_logs(
                batch_id=identifier, protocol=None, search=None, page=1, limit=25, authorization=analyst_hdr
            )
        assert exc_l.value.status_code == 403

    # Analyst querying unfiltered /api/logs sees ONLY analyst logs
    analyst_logs = log_routes.get_traffic_logs(
        batch_id=None, protocol=None, search=None, page=1, limit=50, authorization=analyst_hdr
    )
    assert analyst_logs["total"] == 1
    assert analyst_logs["items"][0]["batch_id"] == analyst_batch["batch_id"]

    # Analyst cannot read admin log by UUID or internal ID via /api/logs/{log_id}
    admin_logs = log_routes.get_traffic_logs(
        batch_id=admin_batch["batch_id"], protocol=None, search=None, page=1, limit=50, authorization=admin_hdr
    )
    admin_log_item = admin_logs["items"][0]
    for log_ident in (admin_log_item["log_id"], str(admin_log_item["internal_id"])):
        with pytest.raises(HTTPException) as exc_li:
            log_routes.get_log_by_id(log_id=log_ident, authorization=analyst_hdr)
        assert exc_li.value.status_code == 403

    # Admin can access both batches and logs cleanly
    fetched_by_admin = log_routes.get_batch(batch_id=analyst_batch["batch_id"], authorization=admin_hdr)
    assert fetched_by_admin["user_id"] == analyst_uid


def test_cap_valid_and_invalid_uploads(isolated_auth_db, tmp_path: Path):
    """Valid libpcap and pcapng .cap files ingest cleanly; non-capture .cap files fail with 422."""
    admin_login = auth_routes.login(auth_routes.LoginRequest(username="admin", password="admin123"))
    admin_hdr = f"Bearer {admin_login.access_token}"

    pkt = (
        Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
        / IP(src="192.168.50.10", dst="192.168.50.1")
        / TCP(sport=12345, dport=443)
    )

    # 1. Valid libpcap .cap
    libpcap_cap = tmp_path / "valid_libpcap.cap"
    wrpcap(str(libpcap_cap), [pkt, pkt])
    res_libpcap = asyncio.run(
        log_routes.upload_pcap_batch(
            file=UploadFile(filename="valid_libpcap.cap", file=io.BytesIO(libpcap_cap.read_bytes())),
            user_id=None,
            authorization=admin_hdr,
        )
    )
    assert res_libpcap["file_format"] == "cap"
    assert res_libpcap["processing_status"] == "SUCCESS"
    assert res_libpcap["logs_stored"] == 2

    # 2. Valid pcapng .cap
    pcapng_cap = tmp_path / "valid_pcapng.cap"
    wrpcapng(str(pcapng_cap), [pkt])
    res_pcapng = asyncio.run(
        log_routes.upload_pcap_batch(
            file=UploadFile(filename="valid_pcapng.cap", file=io.BytesIO(pcapng_cap.read_bytes())),
            user_id=None,
            authorization=admin_hdr,
        )
    )
    assert res_pcapng["file_format"] == "cap"
    assert res_pcapng["logs_stored"] == 1

    # 3. Corrupted / unsupported NetMon magic .cap -> HTTP 422
    bad_cap_bytes = b"GMBU" + b"\x00" * 64
    with pytest.raises(HTTPException) as exc_bad:
        asyncio.run(
            log_routes.upload_pcap_batch(
                file=UploadFile(filename="unsupported_netmon.cap", file=io.BytesIO(bad_cap_bytes)),
                user_id=None,
                authorization=admin_hdr,
            )
        )
    assert exc_bad.value.status_code == 422
