"""Regression tests for E2 bulk DetectionBatchResult return, batch lifecycle, and retry idempotency."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import uuid

import pytest
from sqlalchemy import BigInteger, create_engine, event
from sqlalchemy.dialects.postgresql import UUID as _PG_UUID
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.orm import sessionmaker

from backend.src.coordination import engine_coordinator
from backend.src.coordination.engine_coordinator import EngineCoordinator
from backend.src.database import connection as db_conn, initialization as db_init
from backend.src.database.models import (
    Alert,
    Detection_Result,
    Detection_Rule,
    Log_Batch,
    Traffic_Log,
    User,
)
from backend.src.engines.e1_log_processing.log_processor import ProcessedRecord
from backend.src.engines.e2_suspicious_pattern_detection import (
    DetectionBatchResult,
    SuspiciousPatternDetectionEngine,
)
from backend.src.engines.e3_log_alert_storage import storage_engine as e3_storage
from backend.src.engines.e3_log_alert_storage.batch_repository import BatchRepository
from backend.src.engines.e3_log_alert_storage.log_repository import LogRepository
from backend.src.engines.e3_log_alert_storage.rule_repository import RuleRepository
from backend.src.engines.e3_log_alert_storage.storage_engine import StorageEngine
from backend.src.engines.e3_log_alert_storage.user_repository import UserRepository
from backend.src.engines.e4_alert_generation.e4_engine import E4AlertEngine


@compiles(_PG_UUID, "sqlite")
def _compile_pg_uuid_sqlite(type_, compiler, **kw):
    return "CHAR(36)"


@compiles(BigInteger, "sqlite")
def _compile_bigint_sqlite(type_, compiler, **kw):
    return "INTEGER"


@pytest.fixture
def isolated_pipeline_db(tmp_path: Path):
    """Isolated SQLite DB bound to coordinator, storage engine, and database init/connection."""
    db_file = tmp_path / "test_e2_bulk_retry.db"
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
    )

    db_conn.engine = test_engine
    db_conn.SessionLocal = TestSession
    db_init.engine = test_engine
    db_init.SessionLocal = TestSession
    e3_storage.SessionLocal = TestSession
    engine_coordinator.SessionLocal = TestSession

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
        ) = originals
        test_engine.dispose()


def test_e2_bulk_processing_returns_valid_detection_batch_result(isolated_pipeline_db):
    """Bulk branch (>50 records with real StorageEngine) constructs DetectionBatchResult with total_records."""
    TestSession = isolated_pipeline_db
    batch_uuid = uuid.uuid4()
    records = []

    with TestSession() as session:
        user = UserRepository(session).create(
            username=f"bulk_tester_{uuid.uuid4().hex[:6]}",
            password_hash="hash",
            role="analyst",
        )
        batch = BatchRepository(session).create(
            batch_uuid=batch_uuid,
            user_id=user.user_id,
            file_name="bulk_wireless.pcap",
            file_format="pcap",
            processing_status="IN_PROGRESS",
            submitted_at=datetime.now(timezone.utc),
            total_records=60,
            processed_records=60,
        )
        # Keep only one deterministic 802.11 rule active for exact count verification.
        session.query(Detection_Rule).update({"is_enabled": False})
        rule = RuleRepository(session).create(
            rule_name="Bulk_Deauth_Rule",
            suspicious_activity="Deauth Flood",
            protocol="802.11_MGMT",
            detection_condition='{"field": "frame_subtype", "operator": "eq", "value": "Deauthentication"}',
            severity="HIGH",
            is_enabled=True,
        )

        log_repo = LogRepository(session)
        for idx in range(60):
            log_uuid = uuid.uuid4()
            is_match = idx % 2 == 0
            subtype = "Deauthentication" if is_match else "Beacon"
            log_repo.create(
                log_uuid=log_uuid,
                batch_id=batch.batch_id,
                timestamp=datetime.now(timezone.utc),
                source_address="192.168.1.10",
                destination_address="192.168.1.1",
                protocol="802.11_MGMT",
                log_details=f'{{"wireless": {{"frame_subtype": "{subtype}"}}}}',
            )
            records.append(
                ProcessedRecord(
                    log_id=str(log_uuid),
                    batch_id=str(batch_uuid),
                    timestamp=f"2026-11-12T17:00:{idx % 60:02d}+00:00",
                    source_address="192.168.1.10",
                    destination_address="192.168.1.1",
                    source_mac="00:11:22:33:44:55",
                    destination_mac="66:77:88:99:aa:bb",
                    protocol="802.11_MGMT",
                    log_details={"wireless": {"frame_subtype": subtype}},
                )
            )
        session.commit()
        expected_rule_id = rule.rule_id

    storage = StorageEngine()
    alert_engine = E4AlertEngine(storage_sink=storage.store_alert)
    e2_engine = SuspiciousPatternDetectionEngine(
        storage_engine=storage,
        alert_engine=alert_engine,
    )

    result = e2_engine.process_batch(records, persist_results=True, forward_alerts=True)

    assert isinstance(result, DetectionBatchResult)
    assert result.batch_id == str(batch_uuid)
    assert result.total_records == 60
    assert result.metrics.records_processed == 60
    assert result.metrics.matched_results_count == 30
    assert result.metrics.unmatched_results_count == 30
    assert result.metrics.results_stored_e3 == 60
    assert result.metrics.e3_storage_failures == 0
    assert result.metrics.alerts_forwarded_e4 == 30

    with TestSession() as session:
        stored_results = (
            session.query(Detection_Result)
            .filter(Detection_Result.rule_id == expected_rule_id)
            .all()
        )
        assert len(stored_results) == 60
        assert sum(1 for r in stored_results if r.rule_match_status) == 30
        assert session.query(Alert).count() == 30


def test_coordinator_failed_status_and_idempotent_retry(isolated_pipeline_db, tmp_path: Path):
    """Failure during E2 marks batch FAILED (not SUCCESS), and retrying same batch_id creates no duplicates."""
    TestSession = isolated_pipeline_db

    csv_path = tmp_path / "wireshark_sample.csv"
    rows = [
        "frame.number,frame.time_relative,frame.len,ip.src,ip.dst,tcp.srcport,tcp.dstport,tcp.flags"
    ]
    for i in range(1, 11):
        rows.append(f"{i},{0.001 * i:.6f},64,10.0.0.{i},10.0.0.254,{40000 + i},443,0x0002")
    csv_path.write_text("\n".join(rows) + "\n", encoding="utf-8")

    with TestSession() as session:
        user = session.query(User).filter(User.username == "admin").first()
        assert user is not None
        admin_user_id = user.user_id
        enabled_rule_count = (
            session.query(Detection_Rule).filter(Detection_Rule.is_enabled.is_(True)).count()
        )
        assert enabled_rule_count >= 1

    batch_uuid = str(uuid.uuid4())

    # 1. Simulate E2 crash after Phase 2 E3 log persistence.
    failing_coordinator = EngineCoordinator()

    def _boom(*args, **kwargs):
        raise RuntimeError("Simulated E2 bulk failure")

    failing_coordinator.detection_engine.process_batch = _boom  # type: ignore[method-assign]

    with pytest.raises(RuntimeError, match="Simulated E2 bulk failure"):
        failing_coordinator.process_pcap_file(
            file_path=str(csv_path),
            user_id=admin_user_id,
            batch_id=batch_uuid,
        )

    with TestSession() as session:
        batch = session.query(Log_Batch).filter(Log_Batch.batch_uuid == uuid.UUID(batch_uuid)).one()
        assert batch.processing_status == "FAILED"
        assert session.query(Traffic_Log).filter(Traffic_Log.batch_id == batch.batch_id).count() == 10
        assert (
            session.query(Detection_Result)
            .join(Traffic_Log, Detection_Result.log_id == Traffic_Log.log_id)
            .filter(Traffic_Log.batch_id == batch.batch_id)
            .count()
            == 0
        )

    # 2. Retry the existing failed batch using the same batch_uuid.
    retry_coordinator = EngineCoordinator()
    retry_summary = retry_coordinator.process_pcap_file(
        file_path=str(csv_path),
        user_id=admin_user_id,
        batch_id=batch_uuid,
    )

    assert retry_summary["batch_uuid"] == batch_uuid
    assert isinstance(retry_summary["batch_id"], int)
    assert retry_summary["processing_status"] == "SUCCESS"
    assert retry_summary["persistence_verified"] is True
    assert retry_summary["logs_stored"] == 10
    assert retry_summary["detection_results_stored"] == enabled_rule_count * 10

    # 3. Invoke retry again to prove zero duplicate batches, logs, or detection results.
    second_retry = retry_coordinator.process_pcap_file(
        file_path=str(csv_path),
        user_id=admin_user_id,
        batch_id=batch_uuid,
    )
    assert second_retry["processing_status"] == "SUCCESS"
    assert second_retry["logs_stored"] == 10
    assert second_retry["detection_results_stored"] == enabled_rule_count * 10

    with TestSession() as session:
        batches = session.query(Log_Batch).filter(Log_Batch.batch_uuid == uuid.UUID(batch_uuid)).all()
        assert len(batches) == 1
        batch = batches[0]
        assert batch.processing_status == "SUCCESS"
        assert session.query(Traffic_Log).filter(Traffic_Log.batch_id == batch.batch_id).count() == 10
        assert (
            session.query(Detection_Result)
            .join(Traffic_Log, Detection_Result.log_id == Traffic_Log.log_id)
            .filter(Traffic_Log.batch_id == batch.batch_id)
            .count()
            == enabled_rule_count * 10
        )
