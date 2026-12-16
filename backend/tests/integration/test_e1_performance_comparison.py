"""Isolated integration tests for E1 performance comparison API and E2/E3/E4 non-interference.

Uses an isolated temporary SQLite database in `tmp_path` so existing records in
`data/w_ntassoc.db` are never modified or deleted.
"""

from __future__ import annotations

from pathlib import Path
from typing import Generator
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from scapy.layers.dot11 import Dot11, Dot11Deauth, RadioTap
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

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
from backend.src.coordination.engine_coordinator import EngineCoordinator
from backend.src.database.models import Alert, Detection_Result, Log_Batch, Traffic_Log


@pytest.fixture
def isolated_db(tmp_path: Path) -> Generator[Path, None, None]:
    """Directs SQLAlchemy engine & SessionLocal to a fresh temporary SQLite DB."""
    db_file = tmp_path / "isolated_test.db"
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


@pytest.fixture
def multi_packet_pcap(tmp_path: Path) -> Path:
    """Creates a synthetic 40-packet wireless + TCP PCAP file for API tests."""
    pcap_path = tmp_path / "multi_traffic.pcap"
    pkts = []
    for i in range(40):
        if i < 35:
            pkt = (
                RadioTap(present="Channel+dBm_AntSignal", ChannelFrequency=2412, dBm_AntSignal=-58)
                / Dot11(
                    type=0,
                    subtype=12,
                    addr1="ff:ff:ff:ff:ff:ff",
                    addr2="00:14:22:01:23:45",
                    addr3="00:14:22:01:23:45",
                )
                / Dot11Deauth(reason=7)
            )
        else:
            pkt = (
                Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
                / IP(src="192.168.1.50", dst="192.168.1.1")
                / TCP(sport=50000 + i, dport=443, flags="S")
            )
        pkts.append(pkt)
    wrpcap(str(pcap_path), pkts)
    return pcap_path


def test_end_to_end_upload_and_performance_endpoints(
    isolated_db: Path, multi_packet_pcap: Path
) -> None:
    """14. Tests PCAP upload returns real benchmark metrics and performance GET endpoints work."""
    client = TestClient(app)

    login_res = client.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
    assert login_res.status_code == 200
    headers = {"Authorization": f"Bearer {login_res.json()['access_token']}"}

    file_bytes = multi_packet_pcap.read_bytes()
    res1 = client.post(
        "/api/batches/upload",
        files={"file": ("multi_traffic.pcap", file_bytes, "application/octet-stream")},
        data={"user_id": "admin"},
        headers=headers,
    )
    assert res1.status_code == 200
    body1 = res1.json()
    batch_id = body1["batch_id"]
    assert body1["processing_status"] == "SUCCESS"
    assert body1["total_records"] == 40
    assert body1["processed_records"] == 40

    perf = body1["performance_comparison"]
    assert perf is not None
    assert perf["available"] is True
    assert perf["status"] == "completed"
    assert perf["batch_id"] == batch_id
    assert perf["total_records"] == 40
    assert perf["outputs_match"] is True
    assert perf["sequential"]["worker_threads"] == 1
    assert perf["sequential"]["execution_time_ms"] > 0
    assert perf["multithreaded"]["execution_time_ms"] > 0
    assert perf["multithreaded"]["worker_threads"] >= 1
    assert "time_saved_ms" in perf["comparison"]
    assert "improvement_percentage" in perf["comparison"]
    assert "speedup" in perf["comparison"]
    assert perf["interpretation"]

    res_batch_perf = client.get(f"/api/batches/{batch_id}/performance")
    assert res_batch_perf.status_code == 200
    assert res_batch_perf.json()["batch_id"] == batch_id
    assert res_batch_perf.json()["available"] is True

    res_latest_perf = client.get("/api/batches/performance/latest")
    assert res_latest_perf.status_code == 200
    assert res_latest_perf.json()["batch_id"] == batch_id

    res2 = client.post(
        "/api/batches/upload",
        files={"file": ("multi_traffic_repeat.pcap", file_bytes, "application/octet-stream")},
        data={"user_id": "admin"},
        headers=headers,
    )
    assert res2.status_code == 200
    body2 = res2.json()
    assert body2["batch_id"] != batch_id
    assert body2["performance_comparison"]["batch_id"] == body2["batch_id"]

    res_missing = client.get("/api/batches/non-existent-batch-id/performance")
    assert res_missing.status_code == 200
    assert res_missing.json()["available"] is False
    assert res_missing.json()["status"] == "unavailable"


def test_e2_e3_e4_single_execution_and_benchmark_isolation(
    isolated_db: Path, multi_packet_pcap: Path
) -> None:
    """15. Verifies E2/E3/E4 execute exactly once per upload and survive benchmark failures."""
    coordinator = EngineCoordinator()
    summary = coordinator.process_pcap_file(multi_packet_pcap, user_id=1)

    assert summary["processing_status"] == "SUCCESS"
    assert summary["logs_stored"] == 40
    assert summary["rules_evaluated"] >= 40
    assert summary["suspicious_matches"] >= 1
    assert summary["alerts_generated"] >= 1
    assert summary["performance_comparison"]["available"] is True

    internal_batch_id = summary["batch_id"]

    with db_conn.SessionLocal() as session:
        batches = session.query(Log_Batch).all()
        assert len(batches) == 1
        logs = (
            session.query(Traffic_Log)
            .filter(Traffic_Log.batch_id == internal_batch_id)
            .all()
        )
        assert len(logs) == 40

        log_ids = [l.log_id for l in logs]
        det_results = (
            session.query(Detection_Result)
            .filter(Detection_Result.log_id.in_(log_ids))
            .all()
        )
        assert len(det_results) == summary["rules_evaluated"]

        alerts = session.query(Alert).all()
        assert len(alerts) >= 1

    with patch.object(
        coordinator.performance_benchmark,
        "run_comparison",
        side_effect=RuntimeError("Injected benchmark failure"),
    ):
        summary_resilient = coordinator.process_pcap_file(multi_packet_pcap, user_id=1)

    assert summary_resilient["processing_status"] == "SUCCESS"
    assert summary_resilient["logs_stored"] == 40
    assert summary_resilient["performance_comparison"]["available"] is False
    assert summary_resilient["performance_comparison"]["status"] == "failed"
