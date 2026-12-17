"""Coordination: End-to-End Engine Coordinator.

Coordinates the complete data processing pipeline across all four specialized engines:
1. E1 Log Processing Engine: Ingestion, validation, parsing, concurrency.
2. E3 Log & Alert Storage Engine: Primary SQLite/PostgreSQL persistence gateway.
3. E2 Suspicious Pattern Detection Engine: Deterministic rule evaluation against active DB rules.
4. E4 Alert Generation Engine: Validation, enrichment, deduplication, and alert dispatch.
"""

from __future__ import annotations

import time
import uuid
from pathlib import Path
from typing import Any, Dict, Optional, Union

from sqlalchemy import func, select

from backend.src.common.constants import ProcessingStatus
from backend.src.common.logger import get_logger
from backend.src.database.connection import SessionLocal
from backend.src.engines.e1_log_processing.log_processor import ProcessedRecord
from backend.src.engines.e1_log_processing.performance_benchmark import (
    E1PerformanceBenchmark,
)

from backend.src.database.models import (
    Alert,
    Detection_Result,
    Log_Batch,
    Processing_Error,
    Traffic_Log,
)
from backend.src.engines.e1_log_processing.processing_pipeline import (
    E1DetectionOutput,
    E1ProcessingPipeline,
    E1StorageOutput,
)
from backend.src.engines.e2_suspicious_pattern_detection.detection_engine import (
    SuspiciousPatternDetectionEngine,
)
from backend.src.engines.e2_suspicious_pattern_detection.models import (
    DetectionBatchResult,
)
from backend.src.engines.e3_log_alert_storage.storage_engine import StorageEngine
from backend.src.engines.e3_log_alert_storage.user_repository import UserRepository
from backend.src.engines.e4_alert_generation.e4_engine import E4AlertEngine
from .message_handler import EventType, MessageHandler, default_message_handler

logger = get_logger(__name__)


def resolve_user_id(user_identifier: Optional[Union[int, str]] = None) -> int:
    """Resolve an incoming user identifier (string username, custom ID, or int) to an internal int PK."""
    if isinstance(user_identifier, int) and user_identifier > 0:
        return user_identifier

    if isinstance(user_identifier, str) and user_identifier.strip().isdigit():
        return int(user_identifier.strip())

    try:
        with SessionLocal() as session:
            repo = UserRepository(session)
            if isinstance(user_identifier, str) and user_identifier.strip():
                clean_name = user_identifier.strip()
                # Check direct username match
                user = repo.get_by_username(clean_name)
                if user:
                    return user.user_id
                # Check if it was formatted like 'usr-admin-01' -> fallback to 'admin'
                if "admin" in clean_name.lower():
                    admin_user = repo.get_by_username("admin")
                    if admin_user:
                        return admin_user.user_id
                if "analyst" in clean_name.lower():
                    analyst_user = repo.get_by_username("analyst")
                    if analyst_user:
                        return analyst_user.user_id

            # Fallback to default admin
            admin = repo.get_by_username("admin")
            if admin:
                return admin.user_id

            # Fallback to any user
            all_users = repo.list_all(limit=1)
            if all_users:
                return all_users[0].user_id
    except Exception as exc:
        logger.warning("Could not resolve user_id via database: %s", exc)
        raise ValueError(f"Could not resolve user_id '{user_identifier}' in database: {exc}") from exc

    raise ValueError(f"No valid user found in database for identifier '{user_identifier}'.")


class EngineCoordinator:
    """Coordinates workflows across E1, E2, E3, and E4 engines."""

    def __init__(
        self,
        storage_engine: Optional[StorageEngine] = None,
        alert_engine: Optional[E4AlertEngine] = None,
        detection_engine: Optional[SuspiciousPatternDetectionEngine] = None,
        e1_pipeline: Optional[E1ProcessingPipeline] = None,
        message_handler: Optional[MessageHandler] = None,
        performance_benchmark: Optional[E1PerformanceBenchmark] = None,
    ) -> None:
        """Initializes and wires together all four engines."""
        # 1. E3 Storage Engine
        self.storage_engine = storage_engine or StorageEngine()

        # 2. E4 Alert Generation Engine (wired with E3 storage sink)
        self.alert_engine = alert_engine or E4AlertEngine(
            storage_sink=self.storage_engine.store_alert
        )

        # 3. E2 Suspicious Pattern Detection Engine (wired with E3 and E4)
        self.detection_engine = detection_engine or SuspiciousPatternDetectionEngine(
            storage_engine=self.storage_engine,
            alert_engine=self.alert_engine,
        )

        # 4. E1 Processing Pipeline
        self.e1_pipeline = e1_pipeline or E1ProcessingPipeline()

        # 5. Message & Event Broker
        self.message_handler = message_handler or default_message_handler

        # 6. Isolated E1 Sequential vs Multithreaded Benchmark Service
        self.performance_benchmark = performance_benchmark or E1PerformanceBenchmark(
            max_workers=self.e1_pipeline.concurrent_processor.max_workers,
            chunk_size=self.e1_pipeline.concurrent_processor.chunk_size,
        )

        logger.info("EngineCoordinator successfully initialized and all 4 engines wired.")

    def process_pcap_file(
        self,
        file_path: Union[str, Path],
        user_id: Optional[Union[int, str]] = None,
        batch_id: Optional[str] = None,
        include_benchmark: bool = True,
        column_mapping: Optional[Dict[str, str]] = None,
        capture_start_time: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Executes the complete PCAP ingestion, detection, and alerting lifecycle.

        Workflow sequence:
        1. Validates and parses capture file via E1 (produces detection & storage payloads).
        2. Persists batch metadata, traffic logs, and parser errors into DB via E3.
        3. Dispatches structured records to E2 to evaluate against active detection rules.
        4. E2 evaluates records and persists detection results (matched and unmatched) to E3.
        5. E2 forwards suspicious breaches to E4.
        6. E4 deduplicates and dispatches validated alerts directly to DB via E3.

        Args:
            file_path: Absolute or relative path to PCAP or PCAPNG capture file.
            user_id: Submitting user identifier (string or int).
            batch_id: Optional client-specified batch UUID.

        Returns:
            Dictionary containing comprehensive workflow summary metrics.
        """
        start_time = time.time()
        file_path_obj = Path(file_path).resolve()

        if not file_path_obj.exists():
            raise FileNotFoundError(f"Capture file not found: {file_path_obj}")

        resolved_user_id = resolve_user_id(user_id)
        with SessionLocal() as session:
            user_repo = UserRepository(session)
            db_user = user_repo.get_by_id(resolved_user_id)
            if db_user is None:
                if isinstance(user_id, str) and user_id.strip():
                    db_user = user_repo.get_by_username(user_id.strip())
                if db_user is None:
                    db_user = user_repo.get_by_username("admin")
                if db_user is None:
                    existing_users = user_repo.list_all(limit=1)
                    db_user = existing_users[0] if existing_users else None
                if db_user is None:
                    raise ValueError(
                        f"Cannot persist batch: no valid user exists in database (requested user_id={user_id!r})."
                    )
                resolved_user_id = db_user.user_id

        assigned_batch_uuid = batch_id or str(uuid.uuid4())
        internal_batch_id: Optional[int] = None

        logger.info(
            "Starting coordinated pipeline for file: %s (batch_uuid=%s, user_id=%d)",
            file_path_obj.name,
            assigned_batch_uuid,
            resolved_user_id,
        )

        self.message_handler.publish(
            EventType.PCAP_INGESTION_STARTED,
            batch_id=assigned_batch_uuid,
            payload={"file_path": str(file_path_obj), "user_id": resolved_user_id},
            message=f"PCAP ingestion started for {file_path_obj.name}",
        )

        try:
            # Check if retrying an existing committed batch (preserve records & prevent duplicates)
            retry_ctx: Optional[Dict[str, Any]] = None
            if batch_id and hasattr(self.storage_engine, "get_existing_batch_retry_context"):
                candidate_ctx = self.storage_engine.get_existing_batch_retry_context(assigned_batch_uuid)
                if isinstance(candidate_ctx, dict) and candidate_ctx.get("batch_id"):
                    retry_ctx = candidate_ctx

            if retry_ctx is not None and retry_ctx.get("existing_logs"):
                internal_batch_id = int(retry_ctx["batch_id"])
                resolved_user_id = int(retry_ctx["user_id"])
                total_pkts = int(retry_ctx["total_records"])
                proc_pkts = int(retry_ctx["processed_records"])
                failed_pkts = int(retry_ctx["failed_records"])
                intended_e1_status = (
                    ProcessingStatus.PARTIAL_SUCCESS.value
                    if failed_pkts > 0 and proc_pkts > 0
                    else (ProcessingStatus.SUCCESS.value if proc_pkts > 0 else ProcessingStatus.FAILED.value)
                )
                file_fmt = str(retry_ctx.get("file_format") or "csv")
                performance_comparison = None
                existing_records = [
                    ProcessedRecord(
                        log_id=rec["log_id"],
                        batch_id=rec["batch_id"],
                        timestamp=rec["timestamp"],
                        source_address=rec["source_address"],
                        destination_address=rec["destination_address"],
                        source_mac=rec["source_mac"],
                        destination_mac=rec["destination_mac"],
                        protocol=rec["protocol"],
                        log_details=rec["log_details"],
                    )
                    for rec in retry_ctx["existing_logs"]
                ]
                e2_records_input: Any = existing_records
                existing_result_keys = retry_ctx.get("existing_result_keys") or set()
                mapped_columns: Dict[str, Any] = {}
                protocol_sources: Dict[str, Any] = {}
                timestamp_modes: Dict[str, Any] = {}
                validation_errors: List[str] = []

                logger.info(
                    "[RETRY] Resuming existing batch %s (internal_id=%d): reusing %d committed logs and %d committed detection results.",
                    assigned_batch_uuid,
                    internal_batch_id,
                    len(existing_records),
                    len(existing_result_keys),
                )
                if hasattr(self.storage_engine, "update_batch_status"):
                    self.storage_engine.update_batch_status(
                        internal_batch_id, ProcessingStatus.IN_PROGRESS.value
                    )
            else:
                # ------------------------------------------------------------------
                # Phase 1: E1 Log Processing Engine
                # ------------------------------------------------------------------
                (
                    e1_detection_out,
                    e1_storage_out,
                    parsed_packets,
                    csv_benchmark_input,
                    prod_batch_result,
                ) = self.e1_pipeline.process_file_with_benchmark_inputs(
                    file_path=file_path_obj,
                    batch_id=assigned_batch_uuid,
                    user_id=str(resolved_user_id),
                    column_mapping=column_mapping,
                    capture_start_time=capture_start_time,
                )

                # Isolated E1 Sequential vs Multithreaded Benchmark (PCAP/PCAPNG/CAP & CSV, no DB/E2/E4 side effects)
                performance_comparison = None
                if include_benchmark and (parsed_packets or csv_benchmark_input is not None):
                    prod_e1_ms = (
                        prod_batch_result.execution_time_seconds * 1000.0
                        if prod_batch_result is not None
                        else None
                    )
                    bench_total = (
                        len(parsed_packets)
                        if parsed_packets
                        else (len(csv_benchmark_input.raw_rows) if csv_benchmark_input is not None else 0)
                    )
                    try:
                        if parsed_packets:
                            performance_comparison = self.performance_benchmark.run_comparison(
                                parsed_packets=parsed_packets,
                                batch_id=assigned_batch_uuid,
                                pipeline=self.e1_pipeline,
                                production_e1_time_ms=prod_e1_ms,
                            )
                        elif csv_benchmark_input is not None:
                            performance_comparison = self.performance_benchmark.run_csv_comparison(
                                csv_input=csv_benchmark_input,
                                batch_id=assigned_batch_uuid,
                                pipeline=self.e1_pipeline,
                                production_e1_time_ms=prod_e1_ms,
                            )
                    except Exception as bench_exc:
                        logger.warning(
                            "[BENCHMARK-E1] Performance comparison failed for batch %s: %s",
                            assigned_batch_uuid,
                            bench_exc,
                        )
                        performance_comparison = {
                            "batch_id": assigned_batch_uuid,
                            "available": False,
                            "status": "failed",
                            "total_records": bench_total,
                            "error": str(bench_exc),
                            "outputs_match": False,
                        }
                # Release preloaded raw benchmark inputs before E3/E2/E4 to bound peak memory
                csv_benchmark_input = None
                parsed_packets = []

                total_pkts = e1_detection_out.summary.total_packets_encountered
                proc_pkts = e1_detection_out.summary.successfully_processed_packets
                failed_pkts = e1_detection_out.summary.failed_packets

                logger.info(
                    "[PIPELINE-E1] Ingested file '%s': encountered=%d, parsed=%d, normalized=%d, failed=%d",
                    file_path_obj.name,
                    total_pkts,
                    proc_pkts,
                    len(e1_detection_out.records),
                    failed_pkts,
                )

                self.message_handler.publish(
                    EventType.PCAP_INGESTION_COMPLETED,
                    batch_id=assigned_batch_uuid,
                    payload=e1_detection_out.summary.to_dict(),
                    message=f"E1 processed {len(e1_detection_out.records)} records.",
                )

                # Guard for completely invalid CSV files (do not persist bogus empty batch)
                file_fmt = str(e1_storage_out.batch_metadata.get("file_format", "pcap")).lower()
                if file_fmt == "csv" and proc_pkts == 0:
                    elapsed = time.time() - start_time
                    validation_errs = list(e1_detection_out.summary.errors)
                    if not validation_errs and e1_storage_out.errors:
                        validation_errs = [
                            str(e.get("error_message", "")) for e in e1_storage_out.errors[:50]
                        ]
                    return {
                        "batch_id": None,
                        "batch_uuid": assigned_batch_uuid,
                        "user_id": resolved_user_id,
                        "file_name": file_path_obj.name,
                        "file_format": file_fmt,
                        "processing_status": "FAILED",
                        "total_records": total_pkts,
                        "processed_records": 0,
                        "failed_records": failed_pkts,
                        "accepted_rows": 0,
                        "rejected_rows": failed_pkts,
                        "logs_stored": 0,
                        "errors_stored": 0,
                        "rules_evaluated": 0,
                        "detection_results_stored": 0,
                        "e3_storage_failures": 0,
                        "suspicious_matches": 0,
                        "alerts_generated": 0,
                        "persistence_verified": False,
                        "validation_errors": validation_errs,
                        "duration_seconds": round(elapsed, 3),
                        "performance_comparison": None,
                    }

                # Never mark a batch SUCCESS before E2 and E4 finish: persist as IN_PROGRESS initially
                intended_e1_status = str(
                    e1_storage_out.batch_metadata.get("processing_status", ProcessingStatus.SUCCESS.value)
                )
                e1_storage_out.batch_metadata["processing_status"] = ProcessingStatus.IN_PROGRESS.value

                # ------------------------------------------------------------------
                # Phase 2: E3 Batch & Log Storage
                # ------------------------------------------------------------------
                storage_res = self.storage_engine.store_e1_batch(
                    e1_storage_out,
                    user_id=resolved_user_id,
                )

                internal_batch_id = storage_res["batch_id"]
                logs_stored = storage_res.get("logs_stored", 0)

                logger.info(
                    "[PIPELINE-E3] Persisted batch %d (status=IN_PROGRESS): %d traffic_log rows committed, %d errors recorded",
                    internal_batch_id,
                    logs_stored,
                    storage_res.get("errors_stored", 0),
                )

                self.message_handler.publish(
                    EventType.LOGS_STORED,
                    batch_id=assigned_batch_uuid,
                    payload=storage_res,
                    message=f"E3 stored {logs_stored} logs for batch {internal_batch_id}.",
                )

                e2_records_input = e1_detection_out
                existing_result_keys = set()
                mapped_columns = e1_storage_out.batch_metadata.get("mapped_columns", {})
                protocol_sources = e1_storage_out.batch_metadata.get("protocol_sources", {})
                timestamp_modes = e1_storage_out.batch_metadata.get("timestamp_modes", {})
                validation_errors = list(e1_detection_out.summary.errors)
                for err_rec in e1_storage_out.errors[:50]:
                    msg = str(err_rec.get("error_message", "")).strip()
                    if msg and msg not in validation_errors:
                        validation_errors.append(msg)

            # ------------------------------------------------------------------
            # Phase 3 & 4: E2 Pattern Detection & E4 Alert Generation
            # ------------------------------------------------------------------
            e2_count = len(e2_records_input.records) if hasattr(e2_records_input, "records") else len(e2_records_input)
            self.message_handler.publish(
                EventType.DETECTION_STARTED,
                batch_id=assigned_batch_uuid,
                payload={"records_to_evaluate": e2_count},
                message="E2 detection started.",
            )

            detection_batch_result: DetectionBatchResult = (
                self.detection_engine.process_batch(
                    batch_input=e2_records_input,
                    persist_results=True,
                    forward_alerts=True,
                    existing_result_keys=existing_result_keys or None,
                )
            )

            total_evaluated = detection_batch_result.metrics.rules_evaluated_count
            total_matched = detection_batch_result.metrics.matched_results_count
            detection_results_stored = detection_batch_result.metrics.results_stored_e3
            e3_detection_failures = detection_batch_result.metrics.e3_storage_failures
            alerts_triggered = detection_batch_result.metrics.alerts_forwarded_e4

            logger.info(
                "[PIPELINE-E2 & E4] Evaluated %d records: rules_evaluated=%d, results_stored=%d, matched_outcomes=%d, alerts_dispatched=%d",
                e2_count,
                total_evaluated,
                detection_results_stored,
                total_matched,
                alerts_triggered,
            )

            self.message_handler.publish(
                EventType.DETECTION_COMPLETED,
                batch_id=assigned_batch_uuid,
                payload={
                    "total_evaluated": total_evaluated,
                    "total_matched": total_matched,
                    "matched_results_count": len(detection_batch_result.matched_outcomes),
                    "detection_results_stored": detection_results_stored,
                },
                message=f"E2 evaluation complete. {total_matched} matches found.",
            )

            # ------------------------------------------------------------------
            # Phase 5: Verify DB Persistence, Finalize Batch Status, & Compile Summary
            # ------------------------------------------------------------------
            with SessionLocal() as verify_session:
                persisted_batch = verify_session.get(Log_Batch, internal_batch_id)
                verified_logs_count = int(
                    verify_session.scalar(
                        select(func.count(Traffic_Log.log_id)).where(
                            Traffic_Log.batch_id == internal_batch_id
                        )
                    )
                    or 0
                )
                verified_results_count = int(
                    verify_session.scalar(
                        select(func.count(Detection_Result.result_id))
                        .join(Traffic_Log, Detection_Result.log_id == Traffic_Log.log_id)
                        .where(Traffic_Log.batch_id == internal_batch_id)
                    )
                    or 0
                )
                verified_matched_count = int(
                    verify_session.scalar(
                        select(func.count(Detection_Result.result_id))
                        .join(Traffic_Log, Detection_Result.log_id == Traffic_Log.log_id)
                        .where(
                            Traffic_Log.batch_id == internal_batch_id,
                            Detection_Result.rule_match_status.is_(True),
                        )
                    )
                    or 0
                )
                verified_alerts_count = int(
                    verify_session.scalar(
                        select(func.count(Alert.alert_id))
                        .join(Detection_Result, Alert.result_id == Detection_Result.result_id)
                        .join(Traffic_Log, Detection_Result.log_id == Traffic_Log.log_id)
                        .where(Traffic_Log.batch_id == internal_batch_id)
                    )
                    or 0
                )
                verified_errors_count = int(
                    verify_session.scalar(
                        select(func.count(Processing_Error.error_id)).where(
                            Processing_Error.batch_id == internal_batch_id
                        )
                    )
                    or 0
                )

            if persisted_batch is None:
                raise RuntimeError(
                    f"Database persistence verification failed: Log_Batch {internal_batch_id} not found after commit."
                )

            if proc_pkts > 0 and verified_logs_count == 0:
                raise RuntimeError(
                    f"Database persistence failed: E1 processed {proc_pkts} records, "
                    f"but 0 traffic_logs were committed for batch {assigned_batch_uuid}."
                )

            elapsed = time.time() - start_time

            if total_pkts == 0 or verified_logs_count == 0:
                final_status = ProcessingStatus.FAILED.value if total_pkts == 0 else ProcessingStatus.PARTIAL_SUCCESS.value
            elif e3_detection_failures > 0 or detection_batch_result.metrics.e4_forward_failures > 0:
                final_status = ProcessingStatus.PARTIAL_SUCCESS.value
            else:
                final_status = intended_e1_status

            if hasattr(self.storage_engine, "update_batch_status"):
                self.storage_engine.update_batch_status(internal_batch_id, final_status)

            persistence_verified = persisted_batch is not None and (
                proc_pkts == 0 or verified_logs_count > 0
            )

            summary_dict = {
                "batch_id": internal_batch_id,
                "batch_uuid": assigned_batch_uuid,
                "user_id": resolved_user_id,
                "file_name": file_path_obj.name,
                "file_format": file_fmt,
                "processing_status": final_status,
                "total_records": total_pkts,
                "processed_records": proc_pkts,
                "failed_records": failed_pkts,
                "accepted_rows": proc_pkts,
                "rejected_rows": failed_pkts,
                "logs_stored": verified_logs_count,
                "errors_stored": verified_errors_count,
                "rules_evaluated": total_evaluated if total_evaluated > 0 else verified_results_count,
                "detection_results_stored": verified_results_count,
                "e3_storage_failures": e3_detection_failures,
                "suspicious_matches": verified_matched_count,
                "alerts_generated": verified_alerts_count,
                "persistence_verified": persistence_verified,
                "validation_errors": validation_errors[:50],
                "mapped_columns": mapped_columns,
                "protocol_sources": protocol_sources,
                "timestamp_modes": timestamp_modes,
                "duration_seconds": round(elapsed, 3),
                "performance_comparison": performance_comparison,
            }

            self.message_handler.publish(
                EventType.PIPELINE_COMPLETED,
                batch_id=assigned_batch_uuid,
                payload=summary_dict,
                message=f"Pipeline completed successfully in {elapsed:.2f}s.",
            )

            logger.info(
                "Coordinated processing complete for batch %s in %.3fs: status=%s, logs=%d, results=%d, matches=%d, alerts=%d.",
                assigned_batch_uuid,
                elapsed,
                final_status,
                verified_logs_count,
                verified_results_count,
                verified_matched_count,
                verified_alerts_count,
            )

            return summary_dict

        except Exception as exc:
            if internal_batch_id is not None and hasattr(self.storage_engine, "update_batch_status"):
                try:
                    self.storage_engine.update_batch_status(
                        internal_batch_id, ProcessingStatus.FAILED.value
                    )
                except Exception as status_exc:
                    logger.warning(
                        "Failed to mark batch %s as FAILED after pipeline error: %s",
                        internal_batch_id,
                        status_exc,
                    )
            logger.error(
                "Coordinated pipeline failed for file %s: %s",
                file_path_obj.name,
                exc,
                exc_info=True,
            )
            self.message_handler.publish(
                EventType.PIPELINE_FAILED,
                batch_id=assigned_batch_uuid,
                payload={"error": str(exc)},
                message=f"Pipeline execution failed: {exc}",
            )
            raise


# Shared default coordinator instance
default_engine_coordinator = EngineCoordinator()
