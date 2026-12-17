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


def test_csv_pcapng_and_consecutive_upload_performance_comparison(
    isolated_db: Path, multi_packet_pcap: Path, tmp_path: Path
) -> None:
    """16. Verifies CSV + PCAPNG uploads return real E1 benchmarks, update latest, and do not duplicate DB rows."""
    from scapy.utils import wrpcapng

    client = TestClient(app)
    login_res = client.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
    assert login_res.status_code == 200
    headers = {"Authorization": f"Bearer {login_res.json()['access_token']}"}

    # 1. Small valid CSV upload
    csv_lines = [
        "timestamp,source_address,destination_address,source_mac,destination_mac,protocol,packet_length,frame_subtype,ssid"
    ]
    for i in range(40):
        csv_lines.append(
            f"2026-12-01T10:00:{i % 60:02d}Z,192.168.1.{(i % 25) + 1},192.168.1.254,"
            f"02:11:22:33:44:{i % 250:02x},ff:ff:ff:ff:ff:ff,802.11_MGMT,128,Deauthentication,BenchNet"
        )
    csv_bytes = ("\n".join(csv_lines) + "\n").encode("utf-8")

    res_csv = client.post(
        "/api/batches/upload",
        files={"file": ("bench_small.csv", csv_bytes, "text/csv")},
        headers=headers,
    )
    assert res_csv.status_code == 200
    body_csv = res_csv.json()
    csv_batch_id = body_csv["batch_id"]
    csv_internal_id = body_csv["internal_id"]
    perf_csv = body_csv["performance_comparison"]

    assert body_csv["file_format"] == "csv"
    assert body_csv["logs_stored"] == 40
    assert perf_csv is not None
    assert perf_csv["available"] is True
    assert perf_csv["status"] == "completed"
    assert perf_csv["input_format"] == "csv"
    assert perf_csv["batch_id"] == csv_batch_id
    assert perf_csv["total_records"] == 40
    assert perf_csv["outputs_match"] is True
    assert perf_csv["sequential"]["execution_time_ms"] > 0
    assert perf_csv["multithreaded"]["execution_time_ms"] > 0
    assert perf_csv["sequential"]["throughput_records_per_second"] > 0
    assert perf_csv["multithreaded"]["throughput_records_per_second"] > 0

    # Benchmark does not duplicate Traffic_Log or Detection_Result rows in DB
    with db_conn.SessionLocal() as session:
        csv_logs = session.query(Traffic_Log).filter(Traffic_Log.batch_id == csv_internal_id).all()
        assert len(csv_logs) == 40
        csv_det_results = (
            session.query(Detection_Result)
            .filter(Detection_Result.log_id.in_([l.log_id for l in csv_logs]))
            .all()
        )
        assert len(csv_det_results) == body_csv["detection_results_stored"]

    # GET /performance and /performance/latest return the CSV benchmark
    assert client.get(f"/api/batches/{csv_batch_id}/performance").json()["batch_id"] == csv_batch_id
    assert client.get("/api/batches/performance/latest").json()["batch_id"] == csv_batch_id

    # 2. PCAP following CSV updates performance_comparison and /performance/latest
    res_pcap = client.post(
        "/api/batches/upload",
        files={"file": ("follow_up.pcap", multi_packet_pcap.read_bytes(), "application/octet-stream")},
        headers=headers,
    )
    assert res_pcap.status_code == 200
    body_pcap = res_pcap.json()
    assert body_pcap["performance_comparison"]["available"] is True
    assert body_pcap["performance_comparison"]["input_format"] == "pcap"
    assert body_pcap["performance_comparison"]["batch_id"] == body_pcap["batch_id"]
    assert client.get("/api/batches/performance/latest").json()["batch_id"] == body_pcap["batch_id"]

    # 3. PCAPNG upload returns benchmark metrics
    pcapng_path = tmp_path / "sample_capture.pcapng"
    wrpcapng(
        str(pcapng_path),
        [
            Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
            / IP(src="10.1.1.2", dst="10.1.1.1")
            / TCP(sport=12345 + i, dport=443, flags="S")
            for i in range(12)
        ],
    )
    res_pcapng = client.post(
        "/api/batches/upload",
        files={"file": ("sample_capture.pcapng", pcapng_path.read_bytes(), "application/octet-stream")},
        headers=headers,
    )
    assert res_pcapng.status_code == 200
    body_pcapng = res_pcapng.json()
    assert body_pcapng["performance_comparison"]["available"] is True
    assert body_pcapng["performance_comparison"]["total_records"] == 12

    # 4. CSV following PCAP/PCAPNG updates /performance/latest back to the new CSV batch
    res_csv2 = client.post(
        "/api/batches/upload",
        files={"file": ("follow_up.csv", csv_bytes, "text/csv")},
        headers=headers,
    )
    assert res_csv2.status_code == 200
    body_csv2 = res_csv2.json()
    assert body_csv2["performance_comparison"]["available"] is True
    assert body_csv2["performance_comparison"]["batch_id"] == body_csv2["batch_id"]
    assert client.get("/api/batches/performance/latest").json()["batch_id"] == body_csv2["batch_id"]

    # 5. Invalid CSV returns HTTP 422 and leaves latest benchmark intact
    res_bad = client.post(
        "/api/batches/upload",
        files={"file": ("invalid.csv", b"foo,bar\n1,2\n", "text/csv")},
        headers=headers,
    )
    assert res_bad.status_code == 422
    assert client.get("/api/batches/performance/latest").json()["batch_id"] == body_csv2["batch_id"]
