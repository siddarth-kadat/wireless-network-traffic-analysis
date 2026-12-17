"""FastAPI Route Handler: Detection Results and Rules."""

from __future__ import annotations

import json
import uuid
from typing import Any, Dict, List, Optional, Union

from fastapi import APIRouter, Header, HTTPException, Query, status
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
from backend.src.engines.e3_log_alert_storage.rule_repository import RuleRepository
from backend.src.security.authorization import authenticate_bearer_header, is_admin_user

router = APIRouter(prefix="/api/detection", tags=["Detection Rules & Results"])


def _format_rule(r: Detection_Rule) -> Dict[str, Any]:
    return {
        "rule_id": str(r.rule_id),
        "rule_name": r.rule_name,
        "suspicious_activity": r.suspicious_activity,
        "protocol": r.protocol,
        "detection_condition": r.detection_condition,
        "severity": r.severity,
        "threshold_value": r.threshold_value,
        "time_window_seconds": r.time_window_seconds,
        "is_enabled": r.is_enabled,
        "is_active": r.is_enabled,
        "description": r.suspicious_activity,
    }


def _format_result(
    res: Detection_Result,
    rule_row: Optional[Detection_Rule] = None,
    log_row: Optional[Traffic_Log] = None,
    batch_row: Optional[Log_Batch] = None,
    alert_row: Optional[Alert] = None,
) -> Dict[str, Any]:
    evidence = res.detection_evidence
    if isinstance(evidence, str):
        try:
            evidence = json.loads(evidence)
        except Exception:
            pass

    rule_name = rule_row.rule_name if rule_row is not None else ""
    det_iso = res.detection_time.isoformat() if res.detection_time else ""

    return {
        "result_id": str(res.result_uuid),
        "internal_id": res.result_id,
        "log_id": str(log_row.log_uuid) if log_row is not None else str(res.log_id),
        "internal_log_id": res.log_id,
        "batch_id": str(batch_row.batch_uuid) if batch_row is not None else None,
        "internal_batch_id": batch_row.batch_id if batch_row is not None else None,
        "batch_file_name": batch_row.file_name if batch_row is not None else None,
        "batch_file_format": batch_row.file_format if batch_row is not None else None,
        "source_address": log_row.source_address if log_row is not None else None,
        "destination_address": log_row.destination_address if log_row is not None else None,
        "protocol": log_row.protocol if log_row is not None else (rule_row.protocol if rule_row is not None else None),
        "rule_id": str(res.rule_id),
        "rule_name": rule_name,
        "rule_severity": rule_row.severity if rule_row is not None else None,
        "suspicious_activity": rule_row.suspicious_activity if rule_row is not None else None,
        "rule_match_status": bool(res.rule_match_status),
        "is_suspicious": bool(res.rule_match_status),
        "detection_time": det_iso,
        "detection_timestamp": det_iso,
        "observed_value": res.observed_value,
        "threshold_value": res.threshold_value,
        "detection_evidence": evidence,
        "evidence_data": evidence,
        "alert_id": str(alert_row.alert_uuid) if alert_row is not None else None,
        "alert_severity": alert_row.severity if alert_row is not None else None,
        "alert_status": alert_row.alert_status if alert_row is not None else None,
        "alert_timestamp": (
            alert_row.alert_timestamp.isoformat()
            if (alert_row is not None and alert_row.alert_timestamp)
            else None
        ),
    }


def _resolve_batch_for_user(
    session,
    batch_identifier: str,
    current_user: User,
) -> Log_Batch:
    """Resolves a Log_Batch by UUID or integer ID and enforces owner/admin access."""
    clean_id = batch_identifier.strip()
    batch: Optional[Log_Batch] = None
    try:
        b_uuid = uuid.UUID(clean_id)
        batch = session.scalars(select(Log_Batch).where(Log_Batch.batch_uuid == b_uuid)).first()
    except (ValueError, TypeError):
        pass

    if batch is None and clean_id.isdigit():
        batch = session.get(Log_Batch, int(clean_id))

    if batch is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Batch '{batch_identifier}' not found.",
        )

    if not is_admin_user(current_user) and batch.user_id != current_user.user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: You do not have permission to access this batch.",
        )
    return batch


# ==============================================================================
# Detection Rules
# ==============================================================================

@router.get("/rules")
def get_detection_rules() -> List[Dict[str, Any]]:
    """Retrieve all detection rules with their current enablement status."""
    with SessionLocal() as session:
        repo = RuleRepository(session)
        rules = repo.list_all(limit=500)
        return [_format_rule(r) for r in rules]


@router.post("/rules/{rule_id}/toggle")
@router.patch("/rules/{rule_id}/toggle")
def toggle_detection_rule(rule_id: str) -> Dict[str, Any]:
    """Toggle a detection rule's enabled/active state."""
    with SessionLocal() as session:
        repo = RuleRepository(session)
        target_rule = None
        if rule_id.isdigit():
            target_rule = repo.get_by_id(int(rule_id))
        if not target_rule:
            target_rule = repo.get_by_name(rule_id)

        if not target_rule:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Detection rule '{rule_id}' not found.",
            )

        new_state = not target_rule.is_enabled
        updated = repo.set_enabled(target_rule.rule_id, new_state)
        session.commit()
        return _format_rule(updated)


# ==============================================================================
# Detection Results
# ==============================================================================

@router.get("/results")
def get_detection_results(
    batch_id: Optional[str] = Query(None),
    matchStatus: Optional[Union[str, bool]] = Query(None),
    rule_id: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    sort_by: Optional[str] = Query("detection_time"),
    sort_dir: Optional[str] = Query("desc"),
    page: int = Query(1, ge=1),
    limit: int = Query(25, ge=1, le=500),
    authorization: Optional[str] = Header(None),
) -> Dict[str, Any]:
    """Retrieve paginated detection results joined with traffic_logs, log_batches, rules, and alerts."""
    with SessionLocal() as session:
        current_user = authenticate_bearer_header(authorization, session)
        offset = (page - 1) * limit

        base_filters: List[Any] = []
        if not is_admin_user(current_user):
            base_filters.append(Log_Batch.user_id == current_user.user_id)

        if isinstance(batch_id, str) and batch_id.strip():
            resolved_batch = _resolve_batch_for_user(session, batch_id.strip(), current_user)
            base_filters.append(Log_Batch.batch_id == resolved_batch.batch_id)

        if isinstance(rule_id, str) and rule_id.strip():
            clean_rule = rule_id.strip()
            if clean_rule.isdigit():
                base_filters.append(Detection_Result.rule_id == int(clean_rule))
            else:
                base_filters.append(Detection_Rule.rule_name == clean_rule)

        if isinstance(search, str) and search.strip():
            s = f"%{search.strip()}%"
            base_filters.append(
                or_(
                    Detection_Rule.rule_name.ilike(s),
                    Detection_Rule.suspicious_activity.ilike(s),
                    Log_Batch.file_name.ilike(s),
                    Traffic_Log.source_address.ilike(s),
                    Traffic_Log.destination_address.ilike(s),
                    Detection_Result.detection_evidence.ilike(s),
                    cast(Detection_Result.result_uuid, String).ilike(s),
                    cast(Traffic_Log.log_uuid, String).ilike(s),
                    cast(Log_Batch.batch_uuid, String).ilike(s),
                )
            )

        # Single-pass counts (all, matched, unmatched) scoped by active batch/rule/search/ownership filters
        count_stmt = (
            select(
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
        )
        for cond in base_filters:
            count_stmt = count_stmt.where(cond)

        all_total, matched_total = session.execute(count_stmt).one()
        all_total = int(all_total or 0)
        matched_total = int(matched_total or 0)
        unmatched_total = max(0, all_total - matched_total)

        data_filters = list(base_filters)
        if matchStatus is not None and str(matchStatus).strip() != "" and str(matchStatus).strip().upper() != "ALL":
            is_matched = str(matchStatus).strip().lower() in ("true", "1")
            data_filters.append(Detection_Result.rule_match_status.is_(is_matched))
            total = matched_total if is_matched else unmatched_total
        else:
            total = all_total

        sort_map = {
            "detection_time": Detection_Result.detection_time,
            "detection_timestamp": Detection_Result.detection_time,
            "result_id": Detection_Result.result_uuid,
            "internal_id": Detection_Result.result_id,
            "rule_id": Detection_Result.rule_id,
            "rule_name": Detection_Rule.rule_name,
            "rule_match_status": Detection_Result.rule_match_status,
            "is_suspicious": Detection_Result.rule_match_status,
            "observed_value": Detection_Result.observed_value,
            "threshold_value": Detection_Result.threshold_value,
            "batch_id": Log_Batch.batch_id,
        }
        sort_key = sort_by.strip() if isinstance(sort_by, str) and sort_by.strip() else "detection_time"
        sort_col = sort_map.get(sort_key, Detection_Result.result_id)
        if sort_key in ("detection_time", "detection_timestamp"):
            sort_col = Detection_Result.result_id
        direction = sort_dir.strip().lower() if isinstance(sort_dir, str) and sort_dir.strip() else "desc"
        order_expr = sort_col.asc() if direction == "asc" else sort_col.desc()

        data_stmt = (
            select(Detection_Result, Detection_Rule, Traffic_Log, Log_Batch, Alert)
            .join(Traffic_Log, Detection_Result.log_id == Traffic_Log.log_id)
            .join(Log_Batch, Traffic_Log.batch_id == Log_Batch.batch_id)
            .join(Detection_Rule, Detection_Result.rule_id == Detection_Rule.rule_id)
            .outerjoin(Alert, Alert.result_id == Detection_Result.result_id)
        )
        for cond in data_filters:
            data_stmt = data_stmt.where(cond)

        rows = session.execute(
            data_stmt.order_by(order_expr, Detection_Result.result_id.desc()).offset(offset).limit(limit)
        ).all()

        items = [_format_result(r[0], r[1], r[2], r[3], r[4]) for r in rows]
        total_pages = max(1, (total + limit - 1) // limit) if total > 0 else 1
        return {
            "total": total,
            "all_total": all_total,
            "matched_total": matched_total,
            "unmatched_total": unmatched_total,
            "page": page,
            "limit": limit,
            "total_pages": total_pages,
            "items": items,
        }


@router.get("/results/{result_id}")
def get_detection_result_by_id(
    result_id: str,
    authorization: Optional[str] = Header(None),
) -> Dict[str, Any]:
    """Retrieve details for a single detection result by UUID or ID (owner or admin only)."""
    with SessionLocal() as session:
        current_user = authenticate_bearer_header(authorization, session)

        base_stmt = (
            select(Detection_Result, Detection_Rule, Traffic_Log, Log_Batch, Alert)
            .join(Traffic_Log, Detection_Result.log_id == Traffic_Log.log_id)
            .join(Log_Batch, Traffic_Log.batch_id == Log_Batch.batch_id)
            .join(Detection_Rule, Detection_Result.rule_id == Detection_Rule.rule_id)
            .outerjoin(Alert, Alert.result_id == Detection_Result.result_id)
        )

        row = None
        try:
            r_uuid = uuid.UUID(result_id.strip())
            row = session.execute(base_stmt.where(Detection_Result.result_uuid == r_uuid)).first()
        except (ValueError, TypeError):
            pass

        if row is None and result_id.strip().isdigit():
            row = session.execute(
                base_stmt.where(Detection_Result.result_id == int(result_id.strip()))
            ).first()

        if not row:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Detection result '{result_id}' not found.",
            )

        batch_row = row[3]
        if not is_admin_user(current_user) and batch_row.user_id != current_user.user_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: You do not have permission to access this detection result.",
            )

        return _format_result(row[0], row[1], row[2], row[3], row[4])
