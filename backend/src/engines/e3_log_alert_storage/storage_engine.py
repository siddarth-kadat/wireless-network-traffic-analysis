"""E3: Primary database gateway — Log and Alert Storage Engine.

All persistent operations for E1, E2, and E4 payloads pass through this module.
It owns transaction boundaries: each public method opens, commits, or rolls back
its own unit of work using the SessionLocal factory from the database connection module.

Design principles
-----------------
- E3 never modifies E1, E2, or E4 engine code.
- E3 resolves external engine UUIDs to internal integer/BigInteger PKs.
- Serialization of dict values into Text columns happens here, not in repositories.
- ISO timestamp strings are parsed to timezone-aware datetime objects here.
- Duplicate UUIDs are detected and handled without silent data loss.
- Failed individual records are logged; they do not abort the whole batch.
"""

from __future__ import annotations

import json
import uuid as _uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Generator, List, Optional

from sqlalchemy import insert, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from backend.src.database.connection import SessionLocal, init_engine
from backend.src.database.models import Detection_Result, Processing_Error, Traffic_Log
from backend.src.common.logger import get_logger
from .alert_repository import AlertRepository
from .batch_repository import BatchRepository
from .error_repository import ErrorRepository
from .log_repository import LogRepository
from .result_repository import ResultRepository
from .rule_repository import RuleRepository
from .user_repository import UserRepository

logger = get_logger(__name__)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _parse_datetime(value: Optional[str]) -> datetime:
    """Parse an ISO 8601 timestamp string into a timezone-aware datetime.

    Falls back to UTC now if the value is None or unparseable.

    Args:
        value: ISO 8601 string, e.g. '2026-11-12T17:00:00+00:00' or '...Z'.

    Returns:
        Timezone-aware datetime in UTC.
    """
    if not value:
        return datetime.now(timezone.utc)
    # Replace trailing Z with +00:00 for fromisoformat compatibility (Python < 3.11)
    normalized = value.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except (ValueError, TypeError):
        logger.warning("_parse_datetime: could not parse '%s'; using UTC now.", value)
        return datetime.now(timezone.utc)


def _serialize(value: Any) -> Optional[str]:
    """Serialize a dict or other value to a JSON string for Text columns.

    Returns the value unchanged if it is already a string or None.

    Args:
        value: Arbitrary value (dict, str, None, …).

    Returns:
        JSON string, original string, or None.
    """
    if value is None:
        return None
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, default=str)
    except (TypeError, ValueError):
        return str(value)


def _parse_uuid(value: Optional[str]) -> Optional[_uuid.UUID]:
    """Parse a UUID string into a uuid.UUID object.

    Args:
        value: UUID string or None.

    Returns:
        uuid.UUID object, or None if value is None or invalid.
    """
    if not value:
        return None
    try:
        return _uuid.UUID(str(value))
    except (ValueError, AttributeError):
        return None


# ---------------------------------------------------------------------------
# Session context manager
# ---------------------------------------------------------------------------

@contextmanager
def _session_scope() -> Generator[Session, None, None]:
    """Provide a transactional Session scope.

    Commits on clean exit; rolls back and re-raises on exception.
    Always closes the session in the finally block.
    """
    if SessionLocal is None:
        init_engine()
    session: Session = SessionLocal()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


# ---------------------------------------------------------------------------
# StorageEngine
# ---------------------------------------------------------------------------

class StorageEngine:
    """E3 storage engine — the single persistence gateway for all engines.

    Public methods are transactional: each creates its own Session, commits
    on success, or rolls back on failure.  Repositories are instantiated per
    call and share the same Session within a transaction.

    Usage::

        engine = StorageEngine()
        result = engine.store_e1_batch(storage_output, user_id=1)
    """

    # ------------------------------------------------------------------
    # E1: batch + traffic logs + errors
    # ------------------------------------------------------------------

    def store_e1_batch(
        self,
        storage_output: Dict[str, Any],
        user_id: int,
    ) -> Dict[str, Any]:
        """Persist the complete E1StorageOutput for a processed PCAP file.

        Stores batch metadata, traffic logs, and processing errors atomically.
        Returns a summary dict with internal IDs and counts.

        Args:
            storage_output: E1StorageOutput.batch_metadata / .traffic_logs / .errors
                            as produced by E1ProcessingPipeline.process_file().
                            Accepted as a dict (call storage_output.__dict__ or
                            pass each field directly).
            user_id: Internal integer PK of the submitting user.

        Returns:
            Dict with keys:
                batch_id      : int    — internal batch PK
                batch_uuid    : str    — E1 UUID
                logs_stored   : int    — number of traffic_log rows persisted
                errors_stored : int    — number of processing_error rows persisted
                logs_skipped  : int    — duplicates skipped
                errors_skipped: int    — duplicates skipped

        Raises:
            ValueError: If batch_uuid is missing or invalid.
            SQLAlchemyError: On unrecoverable database errors.
        """
        # Accept E1StorageOutput object or plain dict
        if hasattr(storage_output, "__dict__") and not isinstance(storage_output, dict):
            meta = storage_output.batch_metadata
            raw_logs = storage_output.traffic_logs
            raw_errors = storage_output.errors
        else:
            meta = storage_output.get("batch_metadata", storage_output)
            raw_logs = storage_output.get("traffic_logs", [])
            raw_errors = storage_output.get("errors", [])

        # Parse / validate batch UUID
        batch_uuid_str = str(meta.get("batch_id", ""))
        batch_uuid = _parse_uuid(batch_uuid_str)
        if batch_uuid is None:
            raise ValueError(
                f"store_e1_batch: batch_uuid is missing or invalid: '{batch_uuid_str}'"
            )

        with _session_scope() as session:
            batch_repo = BatchRepository(session)
            log_repo = LogRepository(session)
            error_repo = ErrorRepository(session)

            # ---- Batch ------------------------------------------------
            if batch_repo.exists_by_uuid(batch_uuid):
                logger.warning(
                    "store_e1_batch: batch_uuid=%s already exists; skipping batch creation.",
                    batch_uuid,
                )
                batch = batch_repo.get_by_uuid(batch_uuid)
            else:
                submitted_at = _parse_datetime(meta.get("submitted_at"))
                batch = batch_repo.create(
                    batch_uuid=batch_uuid,
                    user_id=user_id,
                    file_name=str(meta.get("file_name", "")),
                    file_format=str(meta.get("file_format", "")),
                    submitted_at=submitted_at,
                    processing_status=str(meta.get("processing_status", "UNKNOWN")),
                    total_records=int(meta.get("total_records", 0)),
                    processed_records=int(meta.get("processed_records", 0)),
                    failed_records=int(meta.get("failed_records", 0)),
                )

            batch_id: int = batch.batch_id

            # ---- Traffic logs ----------------------------------------
            logs_stored = 0
            logs_skipped = 0
            parsed_log_items: List[Tuple[_uuid.UUID, Dict[str, Any]]] = []
            for raw in raw_logs:
                log_uuid = _parse_uuid(raw.get("log_id"))
                if log_uuid is None:
                    logger.warning(
                        "store_e1_batch: traffic_log missing valid log_id UUID; skipping."
                    )
                    logs_skipped += 1
                    continue
                parsed_log_items.append((log_uuid, raw))

            existing_log_uuids: set[_uuid.UUID] = set()
            if parsed_log_items:
                for start_idx in range(0, len(parsed_log_items), 1000):
                    uuid_slice = [item[0] for item in parsed_log_items[start_idx : start_idx + 1000]]
                    existing_log_uuids.update(
                        session.scalars(
                            select(Traffic_Log.log_uuid).where(Traffic_Log.log_uuid.in_(uuid_slice))
                        ).all()
                    )

            pending_logs: List[Traffic_Log] = []
            for log_uuid, raw in parsed_log_items:
                if log_uuid in existing_log_uuids:
                    logger.debug("store_e1_batch: log_uuid=%s already exists; skipping.", log_uuid)
                    logs_skipped += 1
                    continue
                existing_log_uuids.add(log_uuid)
                pending_logs.append(
                    Traffic_Log(
                        log_uuid=log_uuid,
                        batch_id=batch_id,
                        timestamp=_parse_datetime(raw.get("timestamp")),
                        source_address=str(raw.get("source_address") or ""),
                        destination_address=str(raw.get("destination_address") or ""),
                        protocol=str(raw.get("protocol", "UNKNOWN"))[:20],
                        source_mac=raw.get("source_mac"),
                        destination_mac=raw.get("destination_mac"),
                        log_details=_serialize(raw.get("log_details")),
                    )
                )

            # Flush traffic logs in chunks of 2000 for high-throughput persistence
            for start_idx in range(0, len(pending_logs), 2000):
                chunk = pending_logs[start_idx : start_idx + 2000]
                try:
                    session.add_all(chunk)
                    session.flush()
                    logs_stored += len(chunk)
                except IntegrityError:
                    session.rollback()
                    for obj in chunk:
                        try:
                            session.add(obj)
                            session.flush()
                            logs_stored += 1
                        except IntegrityError:
                            session.rollback()
                            logs_skipped += 1

            # ---- Processing errors -----------------------------------
            errors_stored = 0
            errors_skipped = 0
            parsed_err_items: List[Tuple[_uuid.UUID, Dict[str, Any]]] = []
            for raw in raw_errors:
                error_uuid = _parse_uuid(raw.get("error_id"))
                if error_uuid is None:
                    logger.warning(
                        "store_e1_batch: processing_error missing valid error_id UUID; skipping."
                    )
                    errors_skipped += 1
                    continue
                parsed_err_items.append((error_uuid, raw))

            existing_err_uuids: set[_uuid.UUID] = set()
            if parsed_err_items:
                for start_idx in range(0, len(parsed_err_items), 1000):
                    uuid_slice = [item[0] for item in parsed_err_items[start_idx : start_idx + 1000]]
                    existing_err_uuids.update(
                        session.scalars(
                            select(Processing_Error.error_uuid).where(Processing_Error.error_uuid.in_(uuid_slice))
                        ).all()
                    )

            pending_errors: List[Processing_Error] = []
            for error_uuid, raw in parsed_err_items:
                if error_uuid in existing_err_uuids:
                    errors_skipped += 1
                    continue
                existing_err_uuids.add(error_uuid)
                raw_log_id: Optional[int] = None
                raw_log_uuid_str = raw.get("log_id")
                if raw_log_uuid_str:
                    log_uuid_obj = _parse_uuid(str(raw_log_uuid_str))
                    if log_uuid_obj:
                        raw_log_id = log_repo.get_internal_id_by_uuid(log_uuid_obj)

                pending_errors.append(
                    Processing_Error(
                        error_uuid=error_uuid,
                        batch_id=batch_id,
                        error_type=str(raw.get("error_type", "UnknownError"))[:100],
                        error_message=str(raw.get("error_message", "")),
                        error_timestamp=_parse_datetime(raw.get("error_timestamp")),
                        log_id=raw_log_id,
                    )
                )

            for start_idx in range(0, len(pending_errors), 2000):
                chunk = pending_errors[start_idx : start_idx + 2000]
                session.add_all(chunk)
                session.flush()
                errors_stored += len(chunk)

            logger.info(
                "store_e1_batch: batch_uuid=%s, batch_id=%d, "
                "logs_stored=%d, logs_skipped=%d, errors_stored=%d, errors_skipped=%d",
                batch_uuid,
                batch_id,
                logs_stored,
                logs_skipped,
                errors_stored,
                errors_skipped,
            )

            return {
                "batch_id": batch_id,
                "batch_uuid": str(batch_uuid),
                "logs_stored": logs_stored,
                "errors_stored": errors_stored,
                "logs_skipped": logs_skipped,
                "errors_skipped": errors_skipped,
            }

    # ------------------------------------------------------------------
    # E2: detection rules retrieval
    # ------------------------------------------------------------------

    def get_enabled_rules(self) -> List[Dict[str, Any]]:
        """Retrieve all enabled Detection_Rules for E2.

        Returns:
            List of dicts with Detection_Rule fields:
                rule_id, rule_name, suspicious_activity, protocol,
                detection_condition, threshold_value, time_window_seconds, severity.
        """
        with _session_scope() as session:
            repo = RuleRepository(session)
            rules = repo.get_enabled_rules()
            return [
                {
                    "rule_id": r.rule_id,
                    "rule_name": r.rule_name,
                    "suspicious_activity": r.suspicious_activity,
                    "protocol": r.protocol,
                    "detection_condition": r.detection_condition,
                    "threshold_value": r.threshold_value,
                    "time_window_seconds": r.time_window_seconds,
                    "severity": r.severity,
                }
                for r in rules
            ]

    # ------------------------------------------------------------------
    # E2: store detection result
    # ------------------------------------------------------------------

    def store_detection_result(
        self,
        result_uuid: str,
        log_uuid: str,
        rule_id: int,
        rule_match_status: bool,
        detection_time: str,
        observed_value: Optional[float] = None,
        threshold_value: Optional[float] = None,
        detection_evidence: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """Persist a single Detection_Result supplied by E2.

        E3 input contract (E2 not yet implemented — defined here for integration):

        Required fields
        ---------------
        result_uuid       : str   — UUID4 generated by E2
        log_uuid          : str   — E1-generated log UUID (resolved to log_id)
        rule_id           : int   — Detection_Rule.rule_id integer PK
        rule_match_status : bool  — True = matched / suspicious
        detection_time    : str   — ISO 8601 UTC timestamp

        Optional fields
        ---------------
        observed_value    : float | None
        threshold_value   : float | None
        detection_evidence: dict | str | None  — serialized to JSON Text

        Args:
            result_uuid: E2-generated UUID string.
            log_uuid: E1 log UUID string; resolved to internal log_id.
            rule_id: Integer FK matching detection_rules.rule_id.
            rule_match_status: True if rule matched.
            detection_time: ISO 8601 timestamp string.
            observed_value: Optional observed metric.
            threshold_value: Optional threshold.
            detection_evidence: Optional evidence dict or string.

        Returns:
            Dict with keys:
                result_id   : int  — internal BigInteger PK
                result_uuid : str  — E2 UUID
                skipped     : bool — True if UUID was a duplicate

        Raises:
            ValueError: If result_uuid or log_uuid is missing/invalid, or
                        if the referenced log_uuid does not exist in the database.
        """
        r_uuid = _parse_uuid(result_uuid)
        if r_uuid is None:
            raise ValueError(f"store_detection_result: invalid result_uuid='{result_uuid}'")

        l_uuid = _parse_uuid(log_uuid)
        if l_uuid is None:
            raise ValueError(f"store_detection_result: invalid log_uuid='{log_uuid}'")

        with _session_scope() as session:
            result_repo = ResultRepository(session)
            log_repo = LogRepository(session)

            if result_repo.exists_by_uuid(r_uuid):
                logger.warning(
                    "store_detection_result: result_uuid=%s already exists; skipping.", r_uuid
                )
                existing = result_repo.get_by_uuid(r_uuid)
                return {
                    "result_id": existing.result_id,
                    "result_uuid": str(r_uuid),
                    "skipped": True,
                }

            log_id = log_repo.get_internal_id_by_uuid(l_uuid)
            if log_id is None:
                raise ValueError(
                    f"store_detection_result: log_uuid='{log_uuid}' not found in database."
                )

            result = result_repo.create(
                result_uuid=r_uuid,
                log_id=log_id,
                rule_id=rule_id,
                rule_match_status=rule_match_status,
                detection_time=_parse_datetime(detection_time),
                observed_value=observed_value,
                threshold_value=threshold_value,
                detection_evidence=_serialize(detection_evidence),
            )

            logger.info(
                "store_detection_result: result_uuid=%s, result_id=%d, matched=%s",
                r_uuid,
                result.result_id,
                rule_match_status,
            )
            return {
                "result_id": result.result_id,
                "result_uuid": str(r_uuid),
                "skipped": False,
            }

    def store_detection_results_bulk(
        self, items: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Bulk-persists Detection_Result records with chunked UUID resolution and strict failure tracking."""
        if not items:
            return {"persisted_uuids": set(), "failed_uuids": set(), "stored_count": 0, "failed_count": 0}

        persisted_uuids: set[str] = set()
        failed_uuids: set[str] = set()

        with _session_scope() as session:
            # 1. Batch resolve log_uuid -> internal log_id
            log_uuid_objs: List[_uuid.UUID] = []
            seen_lu: set[_uuid.UUID] = set()
            for it in items:
                lu = _parse_uuid(it.get("log_uuid"))
                if lu and lu not in seen_lu:
                    seen_lu.add(lu)
                    log_uuid_objs.append(lu)

            log_id_map: Dict[_uuid.UUID, int] = {}
            for start_idx in range(0, len(log_uuid_objs), 1000):
                sl = log_uuid_objs[start_idx : start_idx + 1000]
                for row_uuid, row_id in session.execute(
                    select(Traffic_Log.log_uuid, Traffic_Log.log_id).where(
                        Traffic_Log.log_uuid.in_(sl)
                    )
                ).all():
                    log_id_map[row_uuid] = row_id

            # 2. Construct parameterized Core insert dicts in chunks for high-throughput persistence
            dict_rows: List[Tuple[str, Dict[str, Any]]] = []
            for it in items:
                raw_ru = str(it.get("result_uuid") or "")
                ru = _parse_uuid(raw_ru)
                lu = _parse_uuid(it.get("log_uuid"))
                if ru is None or lu is None or lu not in log_id_map:
                    failed_uuids.add(raw_ru)
                    continue
                dict_rows.append((
                    raw_ru,
                    {
                        "result_uuid": ru,
                        "log_id": log_id_map[lu],
                        "rule_id": int(it["rule_id"]),
                        "rule_match_status": bool(it["rule_match_status"]),
                        "detection_time": _parse_datetime(it.get("detection_time")),
                        "observed_value": it.get("observed_value"),
                        "threshold_value": it.get("threshold_value"),
                        "detection_evidence": _serialize(it.get("detection_evidence")),
                    },
                ))

            for start_idx in range(0, len(dict_rows), 5000):
                chunk = dict_rows[start_idx : start_idx + 5000]
                row_dicts = [payload for _, payload in chunk]
                try:
                    session.execute(insert(Detection_Result), row_dicts)
                    session.flush()
                    persisted_uuids.update(ru for ru, _ in chunk)
                except IntegrityError:
                    session.rollback()
                    for ru, payload in chunk:
                        try:
                            session.execute(insert(Detection_Result), [payload])
                            session.flush()
                            persisted_uuids.add(ru)
                        except Exception:
                            session.rollback()
                            failed_uuids.add(ru)

        return {
            "persisted_uuids": persisted_uuids,
            "failed_uuids": failed_uuids,
            "stored_count": len(persisted_uuids),
            "failed_count": len(failed_uuids),
        }

    def update_batch_status(
        self,
        batch_id: int,
        processing_status: str,
        total_records: Optional[int] = None,
        processed_records: Optional[int] = None,
        failed_records: Optional[int] = None,
    ) -> Optional[Dict[str, Any]]:
        """Updates an existing Log_Batch processing_status and optional counters atomically."""
        with _session_scope() as session:
            batch_repo = BatchRepository(session)
            updated = batch_repo.update_status(
                batch_id=batch_id,
                processing_status=processing_status,
                total_records=total_records,
                processed_records=processed_records,
                failed_records=failed_records,
            )
            if updated is None:
                return None
            return {
                "batch_id": updated.batch_id,
                "batch_uuid": str(updated.batch_uuid),
                "processing_status": updated.processing_status,
            }

    def get_existing_batch_retry_context(
        self, batch_uuid: str
    ) -> Optional[Dict[str, Any]]:
        """Inspects an existing batch by UUID so retries reuse committed logs/results without duplication."""
        b_uuid = _parse_uuid(batch_uuid)
        if b_uuid is None:
            return None

        with _session_scope() as session:
            batch = BatchRepository(session).get_by_uuid(b_uuid)
            if batch is None:
                return None

            logs = list(
                session.scalars(
                    select(Traffic_Log)
                    .where(Traffic_Log.batch_id == batch.batch_id)
                    .order_by(Traffic_Log.log_id.asc())
                ).all()
            )
            log_records: List[Dict[str, Any]] = []
            log_id_to_uuid: Dict[int, str] = {}
            for l in logs:
                l_uuid_str = str(l.log_uuid)
                log_id_to_uuid[l.log_id] = l_uuid_str
                parsed_det: Any = {}
                if l.log_details:
                    try:
                        parsed_det = json.loads(l.log_details)
                    except Exception:
                        parsed_det = {}
                raw_det = parsed_det.get("raw_details") if isinstance(parsed_det, dict) else {}
                abs_avail = raw_det.get("absolute_timestamp_available", True) if isinstance(raw_det, dict) else True
                log_records.append({
                    "log_id": l_uuid_str,
                    "batch_id": str(batch.batch_uuid),
                    "timestamp": l.timestamp.isoformat() if (l.timestamp and abs_avail) else None,
                    "source_address": l.source_address or None,
                    "destination_address": l.destination_address or None,
                    "source_mac": l.source_mac,
                    "destination_mac": l.destination_mac,
                    "protocol": l.protocol,
                    "log_details": parsed_det if isinstance(parsed_det, dict) else {},
                })

            existing_result_keys: set[tuple[str, int]] = set()
            if logs:
                log_ids = list(log_id_to_uuid.keys())
                for start_idx in range(0, len(log_ids), 2000):
                    sl = log_ids[start_idx : start_idx + 2000]
                    for res_log_id, res_rule_id in session.execute(
                        select(Detection_Result.log_id, Detection_Result.rule_id).where(
                            Detection_Result.log_id.in_(sl)
                        )
                    ).all():
                        lu_str = log_id_to_uuid.get(res_log_id)
                        if lu_str:
                            existing_result_keys.add((lu_str, res_rule_id))

            return {
                "batch_id": batch.batch_id,
                "batch_uuid": str(batch.batch_uuid),
                "user_id": batch.user_id,
                "file_name": batch.file_name,
                "file_format": batch.file_format,
                "processing_status": batch.processing_status,
                "total_records": batch.total_records,
                "processed_records": batch.processed_records,
                "failed_records": batch.failed_records,
                "existing_logs": log_records,
                "existing_result_keys": existing_result_keys,
            }

    # ------------------------------------------------------------------
    # E4: store alert
    # ------------------------------------------------------------------

    def store_alert(self, alert_dict: Dict[str, Any]) -> Dict[str, Any]:
        """Persist an E4-generated alert payload.

        This method is the callable passed to E4's AlertDispatcher.set_storage_sink().
        E4 calls it with AlertPayload.to_dict().

        Expected keys in alert_dict (from AlertPayload.to_dict()):
            alert_id        : str  — E4-generated UUID (maps to alert_uuid)
            result_id       : str  — E2 result UUID (resolved to internal result_id)
            alert_details   : dict — serialized to JSON Text
            alert_timestamp : str  — ISO 8601 UTC timestamp
            severity        : str  — severity level string
            alert_status    : str  — initial status (e.g. 'NEW')

        Args:
            alert_dict: Alert payload dictionary from AlertPayload.to_dict().

        Returns:
            Dict with keys:
                alert_id    : int  — internal integer PK
                alert_uuid  : str  — E4 UUID
                skipped     : bool — True if UUID was a duplicate

        Raises:
            ValueError: If alert_uuid, result_uuid, or referenced result is invalid.
        """
        alert_uuid_str = str(alert_dict.get("alert_id", ""))
        a_uuid = _parse_uuid(alert_uuid_str)
        if a_uuid is None:
            raise ValueError(f"store_alert: invalid alert_id='{alert_uuid_str}'")

        result_uuid_str = str(alert_dict.get("result_id", ""))
        r_uuid = _parse_uuid(result_uuid_str)
        if r_uuid is None:
            raise ValueError(f"store_alert: invalid result_id='{result_uuid_str}'")

        with _session_scope() as session:
            alert_repo = AlertRepository(session)
            result_repo = ResultRepository(session)

            if alert_repo.exists_by_uuid(a_uuid):
                logger.warning(
                    "store_alert: alert_uuid=%s already exists; skipping.", a_uuid
                )
                existing = alert_repo.get_by_uuid(a_uuid)
                return {
                    "alert_id": existing.alert_id,
                    "alert_uuid": str(a_uuid),
                    "skipped": True,
                }

            # Resolve E2 result UUID → internal result_id integer
            result_id = result_repo.get_internal_id_by_uuid(r_uuid)
            if result_id is None:
                raise ValueError(
                    f"store_alert: result_uuid='{result_uuid_str}' not found in database."
                )

            # Enforce 1-to-0-or-1 cardinality
            if alert_repo.exists_for_result(result_id):
                logger.warning(
                    "store_alert: alert already exists for result_id=%d; skipping.", result_id
                )
                existing = alert_repo.get_by_result_id(result_id)
                return {
                    "alert_id": existing.alert_id,
                    "alert_uuid": str(a_uuid),
                    "skipped": True,
                }

            alert = alert_repo.create(
                alert_uuid=a_uuid,
                result_id=result_id,
                alert_details=_serialize(alert_dict.get("alert_details")),
                alert_timestamp=_parse_datetime(alert_dict.get("alert_timestamp")),
                severity=str(alert_dict.get("severity", "UNKNOWN")),
                alert_status=str(alert_dict.get("alert_status", "NEW")),
            )

            logger.info(
                "store_alert: alert_uuid=%s, alert_id=%d, result_id=%d, severity=%s",
                a_uuid,
                alert.alert_id,
                result_id,
                alert.severity,
            )
            return {
                "alert_id": alert.alert_id,
                "alert_uuid": str(a_uuid),
                "skipped": False,
            }

    # ------------------------------------------------------------------
    # Retrieval helpers
    # ------------------------------------------------------------------

    def get_traffic_logs(
        self,
        batch_uuid: str,
        offset: int = 0,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Return paginated traffic logs for a given batch UUID.

        Args:
            batch_uuid: E1 batch UUID string.
            offset: Records to skip.
            limit: Maximum records to return.

        Returns:
            List of dicts with Traffic_Log fields.

        Raises:
            ValueError: If batch_uuid is invalid or not found.
        """
        b_uuid = _parse_uuid(batch_uuid)
        if b_uuid is None:
            raise ValueError(f"get_traffic_logs: invalid batch_uuid='{batch_uuid}'")

        with _session_scope() as session:
            batch_repo = BatchRepository(session)
            log_repo = LogRepository(session)

            batch_id = batch_repo.get_internal_id_by_uuid(b_uuid)
            if batch_id is None:
                raise ValueError(f"get_traffic_logs: batch_uuid='{batch_uuid}' not found.")

            logs = log_repo.list_by_batch(batch_id, offset=offset, limit=limit)
            return [
                {
                    "log_id": l.log_id,
                    "log_uuid": str(l.log_uuid),
                    "batch_id": l.batch_id,
                    "timestamp": l.timestamp.isoformat(),
                    "source_address": l.source_address,
                    "destination_address": l.destination_address,
                    "source_mac": l.source_mac,
                    "destination_mac": l.destination_mac,
                    "protocol": l.protocol,
                    "log_details": l.log_details,
                }
                for l in logs
            ]

    def get_detection_results(
        self,
        log_uuid: str,
        offset: int = 0,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Return paginated detection results for a given log UUID.

        Args:
            log_uuid: E1 log UUID string.
            offset: Records to skip.
            limit: Maximum records to return.

        Returns:
            List of dicts with Detection_Result fields.

        Raises:
            ValueError: If log_uuid is invalid or not found.
        """
        l_uuid = _parse_uuid(log_uuid)
        if l_uuid is None:
            raise ValueError(f"get_detection_results: invalid log_uuid='{log_uuid}'")

        with _session_scope() as session:
            log_repo = LogRepository(session)
            result_repo = ResultRepository(session)

            log_id = log_repo.get_internal_id_by_uuid(l_uuid)
            if log_id is None:
                raise ValueError(f"get_detection_results: log_uuid='{log_uuid}' not found.")

            results = result_repo.list_by_log(log_id, offset=offset, limit=limit)
            return [
                {
                    "result_id": r.result_id,
                    "result_uuid": str(r.result_uuid),
                    "log_id": r.log_id,
                    "rule_id": r.rule_id,
                    "rule_match_status": r.rule_match_status,
                    "observed_value": r.observed_value,
                    "threshold_value": r.threshold_value,
                    "detection_evidence": r.detection_evidence,
                    "detection_time": r.detection_time.isoformat(),
                }
                for r in results
            ]

    def get_alerts(
        self,
        offset: int = 0,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Return paginated alerts, newest first.

        Args:
            offset: Records to skip.
            limit: Maximum records to return.

        Returns:
            List of dicts with Alert fields.
        """
        with _session_scope() as session:
            repo = AlertRepository(session)
            alerts = repo.list_all(offset=offset, limit=limit)
            return [
                {
                    "alert_id": a.alert_id,
                    "alert_uuid": str(a.alert_uuid),
                    "result_id": a.result_id,
                    "alert_details": a.alert_details,
                    "alert_timestamp": a.alert_timestamp.isoformat(),
                    "severity": a.severity,
                    "alert_status": a.alert_status,
                }
                for a in alerts
            ]

    def get_processing_errors(
        self,
        batch_uuid: str,
        offset: int = 0,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Return paginated processing errors for a batch UUID.

        Args:
            batch_uuid: E1 batch UUID string.
            offset: Records to skip.
            limit: Maximum records to return.

        Returns:
            List of dicts with Processing_Error fields.

        Raises:
            ValueError: If batch_uuid is invalid or not found.
        """
        b_uuid = _parse_uuid(batch_uuid)
        if b_uuid is None:
            raise ValueError(f"get_processing_errors: invalid batch_uuid='{batch_uuid}'")

        with _session_scope() as session:
            batch_repo = BatchRepository(session)
            error_repo = ErrorRepository(session)

            batch_id = batch_repo.get_internal_id_by_uuid(b_uuid)
            if batch_id is None:
                raise ValueError(f"get_processing_errors: batch_uuid='{batch_uuid}' not found.")

            errors = error_repo.list_by_batch(batch_id, offset=offset, limit=limit)
            return [
                {
                    "error_id": e.error_id,
                    "error_uuid": str(e.error_uuid),
                    "batch_id": e.batch_id,
                    "log_id": e.log_id,
                    "error_type": e.error_type,
                    "error_message": e.error_message,
                    "error_timestamp": e.error_timestamp.isoformat(),
                }
                for e in errors
            ]

    # ------------------------------------------------------------------
    # E4 sink adapter
    # ------------------------------------------------------------------

    def get_alert_sink(self) -> Callable[[Dict[str, Any]], Dict[str, Any]]:
        """Return a callable suitable for E4 AlertDispatcher.set_storage_sink().

        E4 calls sink(alert_dict) where alert_dict = AlertPayload.to_dict().

        Returns:
            Bound reference to self.store_alert.
        """
        return self.store_alert
