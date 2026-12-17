"""FastAPI Route Handler: System Logs & Security Audit Reports."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import uuid
from typing import Any, Dict, List, Optional, Tuple

from fastapi import APIRouter, Header, HTTPException, Query, Response, status
from sqlalchemy import String, case, cast, func, or_, select
from sqlalchemy.orm import Session

from backend.src.api.administrator_routes import get_database_telemetry
from backend.src.database import connection as db_conn
from backend.src.database.models import (
    Alert,
    Detection_Result,
    Detection_Rule,
    Log_Batch,
    Processing_Error,
    Traffic_Log,
    User,
)
from backend.src.security.authorization import authenticate_bearer_header, is_admin_user

router = APIRouter(prefix="/api/system-logs", tags=["System Logs & Security Audit Reports"])

_ORIG_SESSION_LOCAL = db_conn.SessionLocal
SessionLocal = _ORIG_SESSION_LOCAL


def _open_session() -> Session:
    factory = SessionLocal if SessionLocal is not _ORIG_SESSION_LOCAL else db_conn.SessionLocal
    if factory is None:
        db_conn.init_engine()
        factory = db_conn.SessionLocal
    return factory()

VALID_TIME_RANGES = {"ALL", "1H", "24H", "7D", "30D", "LAST_1H", "LAST_24H", "LAST_7D", "LAST_30D"}
VALID_SEVERITIES = {"ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"}
VALID_STATUSES = {
    "ALL",
    "NEW",
    "INVESTIGATING",
    "ACKNOWLEDGED",
    "ESCALATED",
    "RESOLVED",
    "FALSE_POSITIVE",
}


def _safe_parse_json(raw_val: Any) -> Any:
    if isinstance(raw_val, str):
        try:
            return json.loads(raw_val)
        except Exception:
            return raw_val
    return raw_val


def _parse_time_range(time_range: Optional[str]) -> Tuple[str, Optional[datetime]]:
    if not isinstance(time_range, str) or not time_range.strip():
        return "ALL", None
    cleaned = time_range.strip().upper()
    if cleaned not in VALID_TIME_RANGES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid time_range '{time_range}'. Allowed: ALL, 1h, 24h, 7d, 30d.",
        )
    if cleaned == "ALL":
        return "ALL", None

    now = datetime.now(timezone.utc)
    if cleaned in ("1H", "LAST_1H"):
        return "1h", now - timedelta(hours=1)
    if cleaned in ("24H", "LAST_24H"):
        return "24h", now - timedelta(hours=24)
    if cleaned in ("7D", "LAST_7D"):
        return "7d", now - timedelta(days=7)
    return "30d", now - timedelta(days=30)


def _validate_filter_choice(value: Optional[str], allowed: set[str], field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        return "ALL"
    cleaned = value.strip().upper()
    if cleaned not in allowed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid {field_name} '{value}'. Allowed: {sorted(allowed)}",
        )
    return cleaned


def _resolve_batch_filter(
    session: Session,
    current_user: User,
    batch_id: Optional[str],
) -> Optional[Log_Batch]:
    if not isinstance(batch_id, str) or not batch_id.strip() or batch_id.strip().upper() == "ALL":
        return None

    clean_bid = batch_id.strip()
    target_batch: Optional[Log_Batch] = None
    try:
        target_batch = session.scalars(
            select(Log_Batch).where(Log_Batch.batch_uuid == uuid.UUID(clean_bid))
        ).first()
    except (ValueError, TypeError):
        pass

    if target_batch is None and clean_bid.isdigit():
        target_batch = session.get(Log_Batch, int(clean_bid))

    if target_batch is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Batch '{batch_id}' not found.",
        )

    if not is_admin_user(current_user) and target_batch.user_id != current_user.user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: You do not have permission to access this batch.",
        )
    return target_batch


def _format_registry_entry(
    alert: Alert,
    dr: Detection_Result,
    rule: Detection_Rule,
    log: Traffic_Log,
    batch: Log_Batch,
) -> Dict[str, Any]:
    alert_details = _safe_parse_json(alert.alert_details)
    det_evidence = _safe_parse_json(dr.detection_evidence)
    log_details = _safe_parse_json(log.log_details)

    details_dict = alert_details if isinstance(alert_details, dict) else {}
    net_ctx = details_dict.get("network_context") if isinstance(details_dict.get("network_context"), dict) else {}
    log_dict = log_details if isinstance(log_details, dict) else {}

    wireless_meta: Dict[str, Any] = {}
    if isinstance(log_dict.get("wireless"), dict):
        wireless_meta = log_dict["wireless"]
    elif isinstance(net_ctx.get("wireless"), dict):
        wireless_meta = net_ctx["wireless"]

    src_ip = log.source_address.strip() if (log.source_address and log.source_address.strip()) else None
    dst_ip = log.destination_address.strip() if (log.destination_address and log.destination_address.strip()) else None
    src_mac = log.source_mac.strip() if (log.source_mac and log.source_mac.strip()) else None
    dst_mac = log.destination_mac.strip() if (log.destination_mac and log.destination_mac.strip()) else None

    raw_bssid = wireless_meta.get("bssid") if wireless_meta.get("bssid") is not None else log_dict.get("bssid")
    bssid = str(raw_bssid).strip() if (raw_bssid is not None and str(raw_bssid).strip()) else None

    raw_ssid = wireless_meta.get("ssid") if wireless_meta.get("ssid") is not None else log_dict.get("ssid")
    ssid = str(raw_ssid).strip() if (raw_ssid is not None and str(raw_ssid).strip()) else None

    return {
        "alert_id": str(alert.alert_uuid),
        "internal_alert_id": alert.alert_id,
        "result_id": str(dr.result_uuid),
        "log_id": str(log.log_uuid),
        "rule_id": str(rule.rule_id),
        "rule_name": rule.rule_name,
        "suspicious_activity": rule.suspicious_activity,
        "severity": alert.severity,
        "alert_status": alert.alert_status,
        "alert_timestamp": alert.alert_timestamp.isoformat() if alert.alert_timestamp else "",
        "detection_timestamp": dr.detection_time.isoformat() if dr.detection_time else "",
        "source_address": src_ip,
        "destination_address": dst_ip,
        "source_mac": src_mac,
        "destination_mac": dst_mac,
        "bssid": bssid,
        "ssid": ssid,
        "protocol": log.protocol or rule.protocol,
        "batch_id": str(batch.batch_uuid),
        "batch_file_name": batch.file_name,
        "batch_file_format": batch.file_format,
        "observed_value": dr.observed_value,
        "threshold_value": dr.threshold_value,
        "detection_evidence": det_evidence,
        "message": (
            details_dict.get("summary_description")
            or details_dict.get("description")
            or details_dict.get("message")
            or ""
        ),
    }


def _build_audit_report_payload(
    session: Session,
    current_user: User,
    *,
    time_range: Optional[str] = "ALL",
    severity: Optional[str] = "ALL",
    alert_status: Optional[str] = "ALL",
    batch_id: Optional[str] = None,
    search: Optional[str] = None,
    page: int = 1,
    limit: int = 15,
    error_page: int = 1,
    error_limit: int = 15,
    batch_limit: int = 15,
    registry_override_limit: Optional[int] = None,
) -> Dict[str, Any]:
    norm_time_range, cutoff = _parse_time_range(time_range)
    norm_severity = _validate_filter_choice(severity, VALID_SEVERITIES, "severity")
    norm_status = _validate_filter_choice(alert_status, VALID_STATUSES, "status")
    target_batch = _resolve_batch_filter(session, current_user, batch_id)

    admin_scope = is_admin_user(current_user)
    clean_search = search.strip() if isinstance(search, str) and search.strip() else None

    # 1. Batch & Traffic Log Ingestion Metrics (E1 / E3)
    batch_filters: List[Any] = []
    if not admin_scope:
        batch_filters.append(Log_Batch.user_id == current_user.user_id)
    if target_batch is not None:
        batch_filters.append(Log_Batch.batch_id == target_batch.batch_id)
    if cutoff is not None:
        batch_filters.append(Log_Batch.submitted_at >= cutoff)

    batch_agg_stmt = select(
        func.count(Log_Batch.batch_id),
        func.coalesce(func.sum(Log_Batch.total_records), 0),
        func.coalesce(func.sum(Log_Batch.processed_records), 0),
        func.coalesce(func.sum(Log_Batch.failed_records), 0),
    )
    for cond in batch_filters:
        batch_agg_stmt = batch_agg_stmt.where(cond)
    b_cnt, uploaded_total, processed_total, failed_total = session.execute(batch_agg_stmt).one()
    b_cnt = int(b_cnt or 0)
    uploaded_total = int(uploaded_total or 0)
    processed_total = int(processed_total or 0)
    failed_total = int(failed_total or 0)

    log_count_stmt = (
        select(func.count(Traffic_Log.log_id))
        .select_from(Traffic_Log)
        .join(Log_Batch, Traffic_Log.batch_id == Log_Batch.batch_id)
    )
    for cond in batch_filters:
        log_count_stmt = log_count_stmt.where(cond)
    packets_analyzed = int(session.scalar(log_count_stmt) or 0)

    fidelity_pct: Optional[float] = None
    if uploaded_total > 0:
        raw_pct = (packets_analyzed / uploaded_total) * 100.0
        fidelity_pct = (
            99.99
            if (packets_analyzed < uploaded_total and round(raw_pct, 2) >= 100.0)
            else round(raw_pct, 2)
        )

    # 2. Policy Metrics (public.detection_rules) & scoped rule evaluations (E2)
    rules = list(session.scalars(select(Detection_Rule).order_by(Detection_Rule.rule_id.asc())).all())
    enabled_rules_count = sum(1 for r in rules if bool(r.is_enabled))
    disabled_rules_count = len(rules) - enabled_rules_count

    dr_scope_filters: List[Any] = []
    if not admin_scope:
        dr_scope_filters.append(Log_Batch.user_id == current_user.user_id)
    if target_batch is not None:
        dr_scope_filters.append(Log_Batch.batch_id == target_batch.batch_id)
    if cutoff is not None:
        dr_scope_filters.append(Detection_Result.detection_time >= cutoff)

    dr_rule_stmt = (
        select(
            Detection_Result.rule_id,
            Detection_Rule.severity,
            func.count(Detection_Result.result_id),
            func.coalesce(
                func.sum(case((Detection_Result.rule_match_status.is_(True), 1), else_=0)),
                0,
            ),
        )
        .select_from(Detection_Result)
        .join(Traffic_Log, Detection_Result.log_id == Traffic_Log.log_id)
        .join(Log_Batch, Traffic_Log.batch_id == Log_Batch.batch_id)
        .join(Detection_Rule, Detection_Result.rule_id == Detection_Rule.rule_id)
        .group_by(Detection_Result.rule_id, Detection_Rule.severity)
    )
    for cond in dr_scope_filters:
        dr_rule_stmt = dr_rule_stmt.where(cond)

    rule_eval_map: Dict[int, Tuple[int, int]] = {}
    e2_total_evals = 0
    e2_matched_evals = 0
    critical_detection_matches = 0
    for rid, r_sev, tot_evals, matched_evals in session.execute(dr_rule_stmt).all():
        t_cnt = int(tot_evals or 0)
        m_cnt = int(matched_evals or 0)
        rule_eval_map[int(rid)] = (t_cnt, m_cnt)
        e2_total_evals += t_cnt
        e2_matched_evals += m_cnt
        if str(r_sev or "").upper() == "CRITICAL":
            critical_detection_matches += m_cnt

    policies_breakdown = [
        {
            "rule_id": str(r.rule_id),
            "rule_name": r.rule_name,
            "protocol": r.protocol,
            "severity": r.severity,
            "is_enabled": bool(r.is_enabled),
            "evaluations_count": rule_eval_map.get(r.rule_id, (0, 0))[0],
            "matches_count": rule_eval_map.get(r.rule_id, (0, 0))[1],
        }
        for r in rules
    ]

    # 3. Alert Metrics (E4 -> E3) - all N:1 joins from Alert (zero duplicate rows)
    alert_base_filters: List[Any] = []
    if not admin_scope:
        alert_base_filters.append(Log_Batch.user_id == current_user.user_id)
    if target_batch is not None:
        alert_base_filters.append(Log_Batch.batch_id == target_batch.batch_id)
    if cutoff is not None:
        alert_base_filters.append(Alert.alert_timestamp >= cutoff)

    alert_agg_stmt = (
        select(
            func.count(Alert.alert_id),
            func.count(func.distinct(Alert.alert_id)),
            func.coalesce(func.sum(case((func.upper(Alert.severity) == "CRITICAL", 1), else_=0)), 0),
            func.coalesce(func.sum(case((func.upper(Alert.severity) == "HIGH", 1), else_=0)), 0),
            func.coalesce(func.sum(case((func.upper(Alert.severity) == "MEDIUM", 1), else_=0)), 0),
            func.coalesce(func.sum(case((func.upper(Alert.severity) == "LOW", 1), else_=0)), 0),
            func.coalesce(func.sum(case((func.upper(Alert.alert_status) == "NEW", 1), else_=0)), 0),
            func.coalesce(func.sum(case((func.upper(Alert.alert_status) == "INVESTIGATING", 1), else_=0)), 0),
            func.coalesce(func.sum(case((func.upper(Alert.alert_status) == "ACKNOWLEDGED", 1), else_=0)), 0),
            func.coalesce(func.sum(case((func.upper(Alert.alert_status) == "ESCALATED", 1), else_=0)), 0),
            func.coalesce(func.sum(case((func.upper(Alert.alert_status) == "RESOLVED", 1), else_=0)), 0),
            func.coalesce(func.sum(case((func.upper(Alert.alert_status) == "FALSE_POSITIVE", 1), else_=0)), 0),
            func.coalesce(
                func.sum(
                    case(
                        (
                            (func.upper(Alert.severity) == "CRITICAL")
                            & (~func.upper(Alert.alert_status).in_(["RESOLVED", "FALSE_POSITIVE"])),
                            1,
                        ),
                        else_=0,
                    )
                ),
                0,
            ),
        )
        .select_from(Alert)
        .join(Detection_Result, Alert.result_id == Detection_Result.result_id)
        .join(Detection_Rule, Detection_Result.rule_id == Detection_Rule.rule_id)
        .join(Traffic_Log, Detection_Result.log_id == Traffic_Log.log_id)
        .join(Log_Batch, Traffic_Log.batch_id == Log_Batch.batch_id)
    )
    for cond in alert_base_filters:
        alert_agg_stmt = alert_agg_stmt.where(cond)

    a_row = session.execute(alert_agg_stmt).one()
    total_alerts = int(a_row[0] or 0)
    distinct_alerts = int(a_row[1] or 0)
    severity_counts = {
        "CRITICAL": int(a_row[2] or 0),
        "HIGH": int(a_row[3] or 0),
        "MEDIUM": int(a_row[4] or 0),
        "LOW": int(a_row[5] or 0),
    }
    status_counts = {
        "NEW": int(a_row[6] or 0),
        "INVESTIGATING": int(a_row[7] or 0),
        "ACKNOWLEDGED": int(a_row[8] or 0),
        "ESCALATED": int(a_row[9] or 0),
        "RESOLVED": int(a_row[10] or 0),
        "FALSE_POSITIVE": int(a_row[11] or 0),
    }
    unresolved_critical_alerts = int(a_row[12] or 0)
    resolved_incidents = status_counts["RESOLVED"]
    active_open_incidents = (
        status_counts["NEW"]
        + status_counts["INVESTIGATING"]
        + status_counts["ACKNOWLEDGED"]
        + status_counts["ESCALATED"]
    )

    # 4. Filtered Threat Mitigation & Vector Registry
    reg_filters = list(alert_base_filters)
    if norm_severity != "ALL":
        reg_filters.append(func.upper(Alert.severity) == norm_severity)
    if norm_status != "ALL":
        reg_filters.append(func.upper(Alert.alert_status) == norm_status)
    if clean_search:
        s = f"%{clean_search}%"
        reg_filters.append(
            or_(
                cast(Alert.alert_uuid, String).ilike(s),
                cast(Detection_Result.result_uuid, String).ilike(s),
                cast(Traffic_Log.log_uuid, String).ilike(s),
                cast(Log_Batch.batch_uuid, String).ilike(s),
                Detection_Rule.rule_name.ilike(s),
                Detection_Rule.suspicious_activity.ilike(s),
                Traffic_Log.source_address.ilike(s),
                Traffic_Log.destination_address.ilike(s),
                Traffic_Log.source_mac.ilike(s),
                Traffic_Log.destination_mac.ilike(s),
                Traffic_Log.log_details.ilike(s),
                Log_Batch.file_name.ilike(s),
            )
        )

    reg_count_stmt = (
        select(func.count(Alert.alert_id))
        .select_from(Alert)
        .join(Detection_Result, Alert.result_id == Detection_Result.result_id)
        .join(Detection_Rule, Detection_Result.rule_id == Detection_Rule.rule_id)
        .join(Traffic_Log, Detection_Result.log_id == Traffic_Log.log_id)
        .join(Log_Batch, Traffic_Log.batch_id == Log_Batch.batch_id)
    )
    for cond in reg_filters:
        reg_count_stmt = reg_count_stmt.where(cond)
    reg_total = int(session.scalar(reg_count_stmt) or 0)

    eff_limit = registry_override_limit if registry_override_limit is not None else limit
    eff_offset = 0 if registry_override_limit is not None else (page - 1) * eff_limit

    reg_stmt = (
        select(Alert, Detection_Result, Detection_Rule, Traffic_Log, Log_Batch)
        .join(Detection_Result, Alert.result_id == Detection_Result.result_id)
        .join(Detection_Rule, Detection_Result.rule_id == Detection_Rule.rule_id)
        .join(Traffic_Log, Detection_Result.log_id == Traffic_Log.log_id)
        .join(Log_Batch, Traffic_Log.batch_id == Log_Batch.batch_id)
    )
    for cond in reg_filters:
        reg_stmt = reg_stmt.where(cond)
    reg_rows = session.execute(
        reg_stmt.order_by(Alert.alert_timestamp.desc(), Alert.alert_id.desc())
        .offset(eff_offset)
        .limit(eff_limit)
    ).all()
    registry_items = [_format_registry_entry(r[0], r[1], r[2], r[3], r[4]) for r in reg_rows]
    reg_total_pages = max(1, (reg_total + limit - 1) // limit) if reg_total > 0 else 1

    # 5. E1 Processing Batches Audit Table
    batch_rows = list(
        session.scalars(
            select(Log_Batch)
            .where(*batch_filters)
            .order_by(Log_Batch.submitted_at.desc(), Log_Batch.batch_id.desc())
            .limit(batch_limit)
        ).all()
    )
    batch_ids_in_view = [b.batch_id for b in batch_rows]
    err_counts_by_batch: Dict[int, int] = {}
    if batch_ids_in_view:
        for bid, ecnt in session.execute(
            select(Processing_Error.batch_id, func.count(Processing_Error.error_id))
            .where(Processing_Error.batch_id.in_(batch_ids_in_view))
            .group_by(Processing_Error.batch_id)
        ).all():
            err_counts_by_batch[int(bid)] = int(ecnt or 0)

    batches_audit = [
        {
            "batch_id": str(b.batch_uuid),
            "internal_id": b.batch_id,
            "file_name": b.file_name,
            "file_format": b.file_format,
            "submitted_at": b.submitted_at.isoformat() if b.submitted_at else "",
            "processing_status": b.processing_status,
            "total_records": int(b.total_records or 0),
            "processed_records": int(b.processed_records or 0),
            "failed_records": int(b.failed_records or 0),
            "errors_count": err_counts_by_batch.get(b.batch_id, 0),
        }
        for b in batch_rows
    ]

    # 6. E1 / E3 Processing Errors Audit Log
    err_filters: List[Any] = []
    if not admin_scope:
        err_filters.append(Log_Batch.user_id == current_user.user_id)
    if target_batch is not None:
        err_filters.append(Processing_Error.batch_id == target_batch.batch_id)
    if cutoff is not None:
        err_filters.append(Processing_Error.error_timestamp >= cutoff)
    if clean_search:
        s = f"%{clean_search}%"
        err_filters.append(
            or_(
                cast(Processing_Error.error_uuid, String).ilike(s),
                cast(Log_Batch.batch_uuid, String).ilike(s),
                Processing_Error.error_type.ilike(s),
                Processing_Error.error_message.ilike(s),
                Log_Batch.file_name.ilike(s),
            )
        )

    err_total = int(
        session.scalar(
            select(func.count(Processing_Error.error_id))
            .select_from(Processing_Error)
            .join(Log_Batch, Processing_Error.batch_id == Log_Batch.batch_id)
            .where(*err_filters)
        )
        or 0
    )
    err_offset = (error_page - 1) * error_limit
    err_rows = session.execute(
        select(Processing_Error, Log_Batch, Traffic_Log.log_uuid)
        .join(Log_Batch, Processing_Error.batch_id == Log_Batch.batch_id)
        .outerjoin(Traffic_Log, Processing_Error.log_id == Traffic_Log.log_id)
        .where(*err_filters)
        .order_by(Processing_Error.error_timestamp.desc(), Processing_Error.error_id.desc())
        .offset(err_offset)
        .limit(error_limit)
    ).all()
    errors_items = [
        {
            "error_id": str(pe.error_uuid),
            "batch_id": str(lb.batch_uuid),
            "batch_file_name": lb.file_name,
            "log_id": str(log_uuid) if log_uuid is not None else None,
            "error_type": pe.error_type,
            "error_message": pe.error_message,
            "error_timestamp": pe.error_timestamp.isoformat() if pe.error_timestamp else "",
        }
        for pe, lb, log_uuid in err_rows
    ]
    err_total_pages = max(1, (err_total + error_limit - 1) // error_limit) if err_total > 0 else 1

    # Available batches list for UI batch dropdown (strictly accessible to current user)
    available_batch_stmt = (
        select(Log_Batch.batch_uuid, Log_Batch.file_name, Log_Batch.file_format, Log_Batch.submitted_at)
        .order_by(Log_Batch.batch_id.desc())
        .limit(100)
    )
    if not admin_scope:
        available_batch_stmt = available_batch_stmt.where(Log_Batch.user_id == current_user.user_id)
    available_batches = [
        {
            "batch_id": str(bu),
            "file_name": fn,
            "file_format": ff,
            "submitted_at": sa.isoformat() if sa else "",
        }
        for bu, fn, ff, sa in session.execute(available_batch_stmt).all()
    ]

    db_info = get_database_telemetry(session.get_bind())

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "generated_by": {
            "username": current_user.username,
            "role": current_user.role,
            "scope": "ALL_BATCHES" if admin_scope else "OWNED_BATCHES_ONLY",
        },
        "database": db_info,
        "filters_applied": {
            "time_range": norm_time_range,
            "severity": norm_severity,
            "status": norm_status,
            "batch_id": str(target_batch.batch_uuid) if target_batch is not None else "ALL",
            "batch_file_name": target_batch.file_name if target_batch is not None else None,
            "search": clean_search or "",
        },
        "summary": {
            "packets_analyzed": packets_analyzed,
            "uploaded_packets_total": uploaded_total,
            "processed_records_total": processed_total,
            "failed_records_total": failed_total,
            "ingestion_fidelity_pct": fidelity_pct,
            "batches_count": b_cnt,
            "active_policies_count": enabled_rules_count,
            "disabled_policies_count": disabled_rules_count,
            "total_policies_count": len(rules),
            "critical_breaches": severity_counts["CRITICAL"],
            "critical_alerts_total": severity_counts["CRITICAL"],
            "unresolved_critical_alerts": unresolved_critical_alerts,
            "critical_detection_matches": critical_detection_matches,
            "resolved_incidents": resolved_incidents,
            "active_open_incidents": active_open_incidents,
            "false_positive_incidents": status_counts["FALSE_POSITIVE"],
            "total_alerts": total_alerts,
            "distinct_alerts_verified": distinct_alerts,
            "e2_total_evaluations": e2_total_evals,
            "e2_matched_evaluations": e2_matched_evals,
            "e2_unmatched_evaluations": max(0, e2_total_evals - e2_matched_evals),
            "processing_errors_count": err_total,
        },
        "metric_definitions": {
            "packets_analyzed": "Count of successfully parsed and persisted records in public.traffic_logs (distinct from uploaded log_batches.total_records when malformed records fail).",
            "active_policies": "Enabled rules versus total configured rules in public.detection_rules.",
            "critical_breaches": "Persisted E4 alerts with severity=CRITICAL (joins verify 1:1 alert-to-result uniqueness).",
            "resolved_incidents": "Persisted E4 alerts whose alert_status strictly equals RESOLVED (excludes NEW, INVESTIGATING, ACKNOWLEDGED, ESCALATED, and FALSE_POSITIVE).",
        },
        "severity_counts": severity_counts,
        "status_counts": status_counts,
        "policies": policies_breakdown,
        "threat_registry": {
            "total": reg_total,
            "page": page,
            "limit": limit,
            "total_pages": reg_total_pages,
            "items": registry_items,
        },
        "processing_batches": batches_audit,
        "processing_errors": {
            "total": err_total,
            "page": error_page,
            "limit": error_limit,
            "total_pages": err_total_pages,
            "items": errors_items,
        },
        "available_batches": available_batches,
        "audit_limitations": [
            "Historical per-user alert status transitions (e.g., NEW -> ACKNOWLEDGED -> RESOLVED timestamps and actor usernames) and user authentication audit logs are unavailable because the approved 7-entity relational schema stores only the current alert_status and event timestamps.",
            "Batch, detection, error, and alert summaries reflect records currently persisted in PostgreSQL; records outside the selected time range or ownership scope are excluded.",
        ],
    }


@router.get("/audit-report")
def get_system_audit_report(
    time_range: Optional[str] = Query("ALL"),
    severity: Optional[str] = Query("ALL"),
    alert_status: Optional[str] = Query("ALL", alias="status"),
    batch_id: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    page: int = Query(1, ge=1),
    limit: int = Query(15, ge=1, le=200),
    error_page: int = Query(1, ge=1),
    error_limit: int = Query(15, ge=1, le=100),
    batch_limit: int = Query(15, ge=1, le=50),
    authorization: Optional[str] = Header(None),
) -> Dict[str, Any]:
    """Retrieves the complete, real-time PostgreSQL security audit report and system logs."""
    with _open_session() as session:
        current_user = authenticate_bearer_header(authorization, session)
        return _build_audit_report_payload(
            session,
            current_user,
            time_range=time_range,
            severity=severity,
            alert_status=alert_status,
            batch_id=batch_id,
            search=search,
            page=page,
            limit=limit,
            error_page=error_page,
            error_limit=error_limit,
            batch_limit=batch_limit,
        )


@router.get("/export")
def export_system_audit_json(
    time_range: Optional[str] = Query("ALL"),
    severity: Optional[str] = Query("ALL"),
    alert_status: Optional[str] = Query("ALL", alias="status"),
    batch_id: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    authorization: Optional[str] = Header(None),
) -> Response:
    """Downloads a genuine JSON Security Audit Report generated directly from PostgreSQL."""
    with _open_session() as session:
        current_user = authenticate_bearer_header(authorization, session)
        export_cap = 1000
        payload = _build_audit_report_payload(
            session,
            current_user,
            time_range=time_range,
            severity=severity,
            alert_status=alert_status,
            batch_id=batch_id,
            search=search,
            page=1,
            limit=export_cap,
            error_page=1,
            error_limit=100,
            batch_limit=50,
            registry_override_limit=export_cap,
        )

    reg_data = payload["threat_registry"]
    reg_total = int(reg_data["total"])
    export_doc = {
        "system": "NetWatch - Wireless Network Traffic Analysis and Alerting System",
        "report_type": "PostgreSQL Security Audit & System Logs Report",
        "generated_at": payload["generated_at"],
        "generated_by": payload["generated_by"],
        "database": payload["database"],
        "filters_applied": payload["filters_applied"],
        "executive_summary": payload["summary"],
        "metric_definitions": payload["metric_definitions"],
        "alert_severity_counts": payload["severity_counts"],
        "alert_status_counts": payload["status_counts"],
        "policies_summary": {
            "enabled_rules": payload["summary"]["active_policies_count"],
            "disabled_rules": payload["summary"]["disabled_policies_count"],
            "total_rules": payload["summary"]["total_policies_count"],
            "rules": payload["policies"],
        },
        "threat_mitigation_registry": {
            "total_matching": reg_total,
            "exported_count": len(reg_data["items"]),
            "truncated": reg_total > len(reg_data["items"]),
            "items": reg_data["items"],
        },
        "engine_activity_audit": {
            "e1_processing_batches": payload["processing_batches"],
            "e1_e3_processing_errors": payload["processing_errors"],
            "e2_evaluations": {
                "total": payload["summary"]["e2_total_evaluations"],
                "matched": payload["summary"]["e2_matched_evaluations"],
                "unmatched": payload["summary"]["e2_unmatched_evaluations"],
            },
            "e4_alerts_generated": payload["summary"]["total_alerts"],
        },
        "audit_limitations": payload["audit_limitations"],
    }

    filename_ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return Response(
        content=json.dumps(export_doc, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f"attachment; filename=netwatch_security_audit_{filename_ts}.json"},
    )
