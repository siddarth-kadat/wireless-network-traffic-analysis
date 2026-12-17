"""Integration tests for /api/batches/inspect-csv and manual CSV column_mapping upload via TestClient."""

import io
import json
from pathlib import Path

from fastapi.testclient import TestClient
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
from backend.src.api.main import app
from backend.src.coordination import engine_coordinator
from backend.src.database import connection as db_conn, initialization as db_init
from backend.src.engines.e3_log_alert_storage import storage_engine as e3_storage


@pytest.fixture
def isolated_mapping_db(tmp_path: Path):
    """Isolated SQLite DB bound to API & engine SessionLocal factories."""
    db_file = tmp_path / "test_csv_inspect_mapping.db"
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


def test_inspect_csv_auto_confident_vs_manual_mapping_flow(isolated_mapping_db):
    """End-to-end TestClient workflow: inspect-csv detects custom headers -> manual column_mapping persists."""
    client = TestClient(app)

    login_res = client.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
    assert login_res.status_code == 200
    headers = {"Authorization": f"Bearer {login_res.json()['access_token']}"}

    # 1. Inspect Wireshark CSV -> auto_mapping_confident should be True
    ws_csv = (
        "frame.number,frame.time_relative,frame.len,ip.src,ip.dst,tcp.srcport,tcp.dstport,tcp.flags\n"
        "1,0.125,64,192.168.1.10,192.168.1.1,51000,80,0x0002\n"
    ).encode("utf-8")
    insp_ws = client.post(
        "/api/batches/inspect-csv",
        files={"file": ("ws.csv", ws_csv, "text/csv")},
        headers=headers,
    )
    assert insp_ws.status_code == 200
    assert insp_ws.json()["auto_mapping_confident"] is True
    assert insp_ws.json()["inferred_protocol_capable"] is True

    # 2. Inspect custom CSV -> auto_mapping_confident False
    custom_csv = (
        "when_rel,from_node,to_node,kind,bytes_len\n"
        "2.500,10.50.0.1,10.50.0.2,TCP,128\n"
        "3.750,10.50.0.1,10.50.0.3,UDP,96\n"
    ).encode("utf-8")
    insp_cust = client.post(
        "/api/batches/inspect-csv",
        files={"file": ("custom.csv", custom_csv, "text/csv")},
        headers=headers,
    )
    assert insp_cust.status_code == 200
    body_cust = insp_cust.json()
    assert body_cust["auto_mapping_confident"] is False
    assert len(body_cust["preview_rows"]) == 2

    # 3. Upload custom CSV with validated manual column_mapping -> persists through E1->E3->E2->E4
    manual_map = {
        "relative_timestamp": "when_rel",
        "source_address": "from_node",
        "destination_address": "to_node",
        "protocol": "kind",
        "packet_length": "bytes_len",
    }
    up_res = client.post(
        "/api/batches/upload",
        files={"file": ("custom.csv", custom_csv, "text/csv")},
        data={"column_mapping": json.dumps(manual_map)},
        headers=headers,
    )
    assert up_res.status_code == 200
    up_body = up_res.json()
    assert up_body["logs_stored"] == 2
    assert up_body["persistence_verified"] is True

    logs_res = client.get(f"/api/logs?batch_id={up_body['batch_id']}", headers=headers)
    assert logs_res.status_code == 200
    items = logs_res.json()["items"]
    assert len(items) == 2
    assert items[0]["absolute_timestamp_available"] is False
    assert items[0]["timestamp"] is None
    assert items[0]["relative_timestamp"] == 2.5
    assert items[0]["packet_length"] == 128
