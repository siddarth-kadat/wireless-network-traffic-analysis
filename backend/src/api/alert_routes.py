"""FastAPI Route Handler: Security Alerts Triage, Queries, Metrics, and Export."""

from __future__ import annotations

import csv
from datetime import datetime, timedelta, timezone
import io
import json
import uuid
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Header, HTTPException, Query, Response, status
from pydantic import BaseModel
from sqlalchemy import String, case, cast, func, or_, select

from backend.src.database.connection import SessionLocal
from backend.src.database.models import (
    Alert,
    Detection_Result,
    Detection_Rule,
    Log_Batch,
    Traffic_Log,
    User,
)
from backend.src.engines.e3_log_alert_storage.alert_repository import AlertRepository
from backend.src.security.authorization import authenticate_bearer_header, is_admin_user

router = APIRouter(prefix="/api/alerts", tags=["Security Alerts"])

VALID_ALERT_STATUSES = {
    "NEW",
    "INVESTIGATING",
    "ACKNOWLEDGED",
    "ESCALATED",
    "RESOLVED",
    "FALSE_POSITIVE",
}


class AlertStatusUpdate(BaseModel):
    status: str


def _safe_parse_json(raw_val: Any) -> Any:
    if isinstance(raw_val, str):
        try:
            return json.loads(raw_val)
        except Exception:
            return raw_val
    return raw_val


def _format_alert(
    a: Alert,
    dr: Optional[Detection_Result] = None,
    rule: Optional[Detection_Rule] = None,
    log: Optional[Traffic_Log] = None,
    batch: Optional[Log_Batch] = None,
) -> Dict[str, Any]:
    details = _safe_parse_json(a.alert_details)
    det_evidence = _safe_parse_json(dr.detection_evidence) if dr is not None else None
    raw_log_details = _safe_parse_json(log.log_details) if log is not None else None

    details_dict = details if isinstance(details, dict) else {}
    net_ctx = details_dict.get("network_context") if isinstance(details_dict.get("network_context"), dict) else {}

    alert_type = (
        details_dict.get("suspicious_activity")
        or (rule.suspicious_activity if rule is not None else None)
        or details_dict.get("threat_name")
        or details_dict.get("rule_name")
        or "Detected Security Alert"
    )
    message = (
        details_dict.get("summary_description")
        or details_dict.get("description")
        or details_dict.get("message")
        or ""
    )

    src_ip = log.source_address if (log is not None and log.source_address) else net_ctx.get("source_address")
    dst_ip = log.destination_address if (log is not None and log.destination_address) else net_ctx.get("destination_address")
    src_mac = log.source_mac if (log is not None and log.source_mac) else net_ctx.get("source_mac")
    dst_mac = log.destination_mac if (log is not None and log.destination_mac) else net_ctx.get("destination_mac")
    protocol = log.protocol if (log is not None and log.protocol) else (
        net_ctx.get("protocol") or (rule.protocol if rule is not None else None)
    )

    wireless = None
    if isinstance(raw_log_details, dict) and isinstance(raw_log_details.get("wireless"), dict):
        wireless = raw_log_details["wireless"]
    elif isinstance(net_ctx.get("wireless"), dict):
        wireless = net_ctx["wireless"]

    ts_iso = a.alert_timestamp.isoformat() if a.alert_timestamp else ""

    return {
        "alert_id": str(a.alert_uuid),
        "internal_id": a.alert_id,
        "result_id": str(dr.result_uuid) if dr is not None else str(a.result_id),
        "internal_result_id": a.result_id,
        "rule_id": str(rule.rule_id) if rule is not None else (str(dr.rule_id) if dr is not None else None),
        "rule_name": rule.rule_name if rule is not None else details_dict.get("rule_name"),
        "rule_protocol": rule.protocol if rule is not None else None,
        "suspicious_activity": (
            rule.suspicious_activity if rule is not None else details_dict.get("suspicious_activity")
        ),
        "log_id": str(log.log_uuid) if log is not None else details_dict.get("log_id"),
        "internal_log_id": log.log_id if log is not None else None,
        "batch_id": str(batch.batch_uuid) if batch is not None else None,
        "internal_batch_id": batch.batch_id if batch is not None else None,
        "batch_file_name": batch.file_name if batch is not None else None,
        "batch_file_format": batch.file_format if batch is not None else None,
        "source_address": src_ip,
        "destination_address": dst_ip,
        "source_mac": src_mac,
        "destination_mac": dst_mac,
        "protocol": protocol,
        "wireless": wireless,
        "observed_value": dr.observed_value if dr is not None else None,
        "threshold_value": dr.threshold_value if dr is not None else None,
        "detection_time": dr.detection_time.isoformat() if (dr is not None and dr.detection_time) else None,
        "detection_evidence": det_evidence,
        "raw_log_details": raw_log_details,
        "alert_details": details,
        "alert_timestamp": ts_iso,
        "generated_at": ts_iso,
        "severity": a.severity,
        "alert_status": a.alert_status,
        "status": a.alert_status,
        "alert_type": alert_type,
        "message": message,
    }


def _parse_time_range_cutoff(time_range: Optional[str]) -> Optional[datetime]:
    if not isinstance(time_range, str) or not time_range.strip():
        return None
    tr = time_range.strip().lower()
    now = datetime.now(timezone.utc)
    if tr in ("1h", "last_1h"):
        return now - timedelta(hours=1)
    if tr in ("24h", "last_24h"):
        return now - timedelta(hours=24)
    if tr in ("7d", "last_7d"):
        return now - timedelta(days=7)
    if tr in ("30d", "last_30d"):
        return now - timedelta(days=30)
    return None


def _build_base_alert_filters(
    session,
    current_user: User,
    search: Optional[str] = None,
    time_range: Optional[str] = None,
    batch_id: Optional[str] = None,
) -> List[Any]:
    filters: List[Any] = []
    if not is_admin_user(current_user):
        filters.append(Log_Batch.user_id == current_user.user_id)

    cutoff = _parse_time_range_cutoff(time_range)
    if cutoff is not None:
        filters.append(Alert.alert_timestamp >= cutoff)

    if isinstance(batch_id, str) and batch_id.strip():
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
        filters.append(Log_Batch.batch_id == target_batch.batch_id)

    if isinstance(search, str) and search.strip():
        s = f"%{search.strip()}%"
        filters.append(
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
                Log_Batch.file_name.ilike(s),
                Alert.alert_details.ilike(s),
            )
        )
    return filters


def _joined_alert_select():
    return (
        select(Alert, Detection_Result, Detection_Rule, Traffic_Log, Log_Batch)
        .join(Detection_Result, Alert.result_id == Detection_Result.result_id)
        .join(Detection_Rule, Detection_Result.rule_id == Detection_Rule.rule_id)
        .join(Traffic_Log, Detection_Result.log_id == Traffic_Log.log_id)
        .join(Log_Batch, Traffic_Log.batch_id == Log_Batch.batch_id)
    )


def _compute_alert_counts(session, base_filters: List[Any]) -> Dict[str, Any]:
    stmt = (
        select(
            func.count(Alert.alert_id),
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
                            & func.upper(Alert.alert_status).in_(["NEW", "ESCALATED"]),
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
    for cond in base_filters:
        stmt = stmt.where(cond)

    row = session.execute(stmt).one()
    return {
        "total_alerts": int(row[0] or 0),
        "severity_counts": {
            "CRITICAL": int(row[1] or 0),
            "HIGH": int(row[2] or 0),
            "MEDIUM": int(row[3] or 0),
            "LOW": int(row[4] or 0),
        },
        "status_counts": {
            "NEW": int(row[5] or 0),
            "INVESTIGATING": int(row[6] or 0),
            "ACKNOWLEDGED": int(row[7] or 0),
            "ESCALATED": int(row[8] or 0),
            "RESOLVED": int(row[9] or 0),
            "FALSE_POSITIVE": int(row[10] or 0),
        },
        "unacknowledged_criticals": int(row[11] or 0),
    }


def _resolve_accessible_alert(session, alert_identifier: str, current_user: User):
    base_stmt = _joined_alert_select()
    clean_id = alert_identifier.strip()
    row = None
    try:
        a_uuid = uuid.UUID(clean_id)
        row = session.execute(base_stmt.where(Alert.alert_uuid == a_uuid)).first()
    except (ValueError, TypeError):
        pass

    if row is None and clean_id.isdigit():
        row = session.execute(base_stmt.where(Alert.alert_id == int(clean_id))).first()

    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert '{alert_identifier}' not found.",
        )

    batch = row[4]
    if not is_admin_user(current_user) and batch.user_id != current_user.user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: You do not have permission to access this alert.",
        )
    return row


@router.get("")
@router.get("/")
def get_alerts(
    severity: Optional[str] = Query(None),
    status_filter: Optional[str] = Query(None, alias="status"),
    search: Optional[str] = Query(None),
    time_range: Optional[str] = Query(None),
    batch_id: Optional[str] = Query(None),
    sort_by: Optional[str] = Query("alert_timestamp"),
    sort_dir: Optional[str] = Query("desc"),
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=500),
    authorization: Optional[str] = Header(None),
) -> Dict[str, Any]:
    """Retrieve paginated PostgreSQL alerts with severity/status counts and provenance joins."""
    with SessionLocal() as session:
        current_user = authenticate_bearer_header(authorization, session)
        offset = (page - 1) * limit

        base_filters = _build_base_alert_filters(
            session,
            current_user=current_user,
            search=search,
            time_range=time_range,
            batch_id=batch_id,
        )
        counts_summary = _compute_alert_counts(session, base_filters)

        data_filters = list(base_filters)
        if isinstance(severity, str) and severity.strip() and severity.strip().upper() != "ALL":
            data_filters.append(func.upper(Alert.severity) == severity.strip().upper())

        if isinstance(status_filter, str) and status_filter.strip() and status_filter.strip().upper() != "ALL":
            st = status_filter.strip().upper()
            data_filters.append(func.upper(Alert.alert_status) == st)

        count_stmt = (
            select(func.count(Alert.alert_id))
            .select_from(Alert)
            .join(Detection_Result, Alert.result_id == Detection_Result.result_id)
            .join(Detection_Rule, Detection_Result.rule_id == Detection_Rule.rule_id)
            .join(Traffic_Log, Detection_Result.log_id == Traffic_Log.log_id)
            .join(Log_Batch, Traffic_Log.batch_id == Log_Batch.batch_id)
        )
        for cond in data_filters:
            count_stmt = count_stmt.where(cond)
        total = int(session.scalar(count_stmt) or 0)

        sort_map = {
            "alert_timestamp": Alert.alert_timestamp,
            "generated_at": Alert.alert_timestamp,
            "severity": Alert.severity,
            "alert_status": Alert.alert_status,
            "status": Alert.alert_status,
            "rule_name": Detection_Rule.rule_name,
            "alert_id": Alert.alert_id,
        }
        sort_key = sort_by.strip() if isinstance(sort_by, str) and sort_by.strip() else "alert_timestamp"
        sort_col = sort_map.get(sort_key, Alert.alert_timestamp)
        direction = sort_dir.strip().lower() if isinstance(sort_dir, str) and sort_dir.strip() else "desc"
        order_expr = sort_col.asc() if direction == "asc" else sort_col.desc()

        data_stmt = _joined_alert_select()
        for cond in data_filters:
            data_stmt = data_stmt.where(cond)

        rows = session.execute(
            data_stmt.order_by(order_expr, Alert.alert_id.desc()).offset(offset).limit(limit)
        ).all()

        total_pages = max(1, (total + limit - 1) // limit) if total > 0 else 1
        return {
            "total": total,
            "total_alerts": counts_summary["total_alerts"],
            "severity_counts": counts_summary["severity_counts"],
            "status_counts": counts_summary["status_counts"],
            "unacknowledged_criticals": counts_summary["unacknowledged_criticals"],
            "page": page,
            "limit": limit,
            "total_pages": total_pages,
            "items": [_format_alert(r[0], r[1], r[2], r[3], r[4]) for r in rows],
        }


@router.get("/metrics/summary")
def get_alert_metrics_summary(
    authorization: Optional[str] = Header(None),
) -> Dict[str, Any]:
    """Aggregated PostgreSQL alert metrics and time trend for SOC charts."""
    with SessionLocal() as session:
        current_user = authenticate_bearer_header(authorization, session)
        base_filters = _build_base_alert_filters(session, current_user=current_user)
        counts = _compute_alert_counts(session, base_filters)

        # Real day-level severity trend from PostgreSQL alerts
        trend_stmt = (
            _joined_alert_select()
        )
        for cond in base_filters:
            trend_stmt = trend_stmt.where(cond)
        rows = session.execute(
            trend_stmt.order_by(Alert.alert_timestamp.asc()).limit(2000)
        ).all()

        by_day: Dict[str, Dict[str, int]] = {}
        for alert_row, *_ in rows:
            day_key = alert_row.alert_timestamp.strftime("%Y-%m-%d") if alert_row.alert_timestamp else "Unknown"
            bucket = by_day.setdefault(day_key, {"critical": 0, "high": 0, "medium": 0, "low": 0})
            sev_key = str(alert_row.severity or "").lower()
            if sev_key in bucket:
                bucket[sev_key] += 1

        trend = [{"date": day, **vals} for day, vals in sorted(by_day.items())]
        sev_counts = counts["severity_counts"]
        st_counts = counts["status_counts"]

        return {
            "total_alerts": counts["total_alerts"],
            "critical_count": sev_counts["CRITICAL"],
            "high_count": sev_counts["HIGH"],
            "medium_count": sev_counts["MEDIUM"],
            "low_count": sev_counts["LOW"],
            "unresolved_count": st_counts["NEW"] + st_counts["INVESTIGATING"] + st_counts["ESCALATED"],
            "severity_distribution": sev_counts,
            "status_distribution": st_counts,
            "trend": trend,
        }


@router.get("/export")
def export_alerts(
    format: str = Query("csv"),
    severity: Optional[str] = Query(None),
    status_filter: Optional[str] = Query(None, alias="status"),
    search: Optional[str] = Query(None),
    time_range: Optional[str] = Query(None),
    batch_id: Optional[str] = Query(None),
    authorization: Optional[str] = Header(None),
) -> Response:
    """Exports actual PostgreSQL alerts matching filters as CSV or STIX 2.1 JSON."""
    export_fmt = (format or "csv").strip().lower()
    if export_fmt not in ("csv", "stix", "json"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported export format '{format}'. Supported: csv, stix, json.",
        )

    with SessionLocal() as session:
        current_user = authenticate_bearer_header(authorization, session)
        filters = _build_base_alert_filters(
            session,
            current_user=current_user,
            search=search,
            time_range=time_range,
            batch_id=batch_id,
        )
        if isinstance(severity, str) and severity.strip() and severity.strip().upper() != "ALL":
            filters.append(func.upper(Alert.severity) == severity.strip().upper())
        if isinstance(status_filter, str) and status_filter.strip() and status_filter.strip().upper() != "ALL":
            filters.append(func.upper(Alert.alert_status) == status_filter.strip().upper())

        stmt = _joined_alert_select()
        for cond in filters:
            stmt = stmt.where(cond)
        rows = session.execute(stmt.order_by(Alert.alert_timestamp.desc(), Alert.alert_id.desc()).limit(1000)).all()
        formatted = [_format_alert(r[0], r[1], r[2], r[3], r[4]) for r in rows]

    if export_fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow([
            "alert_id",
            "alert_timestamp",
            "severity",
            "alert_status",
            "alert_type",
            "rule_id",
            "rule_name",
            "result_id",
            "log_id",
            "batch_id",
            "batch_file_name",
            "protocol",
            "source_address",
            "destination_address",
            "source_mac",
            "destination_mac",
            "observed_value",
            "threshold_value",
            "message",
        ])
        for item in formatted:
            writer.writerow([
                item["alert_id"],
                item["alert_timestamp"],
                item["severity"],
                item["alert_status"],
                item["alert_type"],
                item["rule_id"],
                item["rule_name"],
                item["result_id"],
                item["log_id"],
                item["batch_id"],
                item["batch_file_name"],
                item["protocol"],
                item["source_address"],
                item["destination_address"],
                item["source_mac"],
                item["destination_mac"],
                item["observed_value"],
                item["threshold_value"],
                item["message"],
            ])
        return Response(
            content=buf.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=netwatch_alerts.csv"},
        )

    stix_objects = [
        {
            "type": "indicator" if export_fmt == "stix" else "alert",
            "spec_version": "2.1",
            "id": f"indicator--{item['alert_id']}",
            "created": item["alert_timestamp"] or datetime.now(timezone.utc).isoformat(),
            "name": item["alert_type"],
            "description": item["message"],
            "severity": item["severity"],
            "status": item["alert_status"],
            "x_netwatch_rule": {"rule_id": item["rule_id"], "rule_name": item["rule_name"]},
            "x_netwatch_provenance": {
                "result_id": item["result_id"],
                "log_id": item["log_id"],
                "batch_id": item["batch_id"],
                "batch_file_name": item["batch_file_name"],
            },
            "x_netwatch_network": {
                "protocol": item["protocol"],
                "source_address": item["source_address"],
                "destination_address": item["destination_address"],
                "source_mac": item["source_mac"],
                "destination_mac": item["destination_mac"],
            },
        }
        for item in formatted
    ]
    bundle = {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "spec_version": "2.1",
        "objects": stix_objects,
    }
    return Response(
        content=json.dumps(bundle, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=netwatch_alerts_stix.json"},
    )


@router.get("/{alert_id}")
def get_alert_by_id(
    alert_id: str,
    authorization: Optional[str] = Header(None),
) -> Dict[str, Any]:
    """Retrieve details and full relational provenance for a single security alert."""
    with SessionLocal() as session:
        current_user = authenticate_bearer_header(authorization, session)
        row = _resolve_accessible_alert(session, alert_id, current_user)
        return _format_alert(row[0], row[1], row[2], row[3], row[4])


@router.patch("/{alert_id}/status")
def update_alert_status(
    alert_id: str,
    update: AlertStatusUpdate,
    authorization: Optional[str] = Header(None),
) -> Dict[str, Any]:
    """Validates and persists triage status for an accessible PostgreSQL alert."""
    new_status = update.status.strip().upper()
    if new_status not in VALID_ALERT_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid alert status '{update.status}'. Allowed: {sorted(VALID_ALERT_STATUSES)}",
        )

    with SessionLocal() as session:
        current_user = authenticate_bearer_header(authorization, session)
        row = _resolve_accessible_alert(session, alert_id, current_user)
        alert_obj = row[0]

        repo = AlertRepository(session)
        repo.update_status(alert_obj.alert_id, new_status)
        session.commit()
        session.refresh(alert_obj)
        return _format_alert(alert_obj, row[1], row[2], row[3], row[4])
