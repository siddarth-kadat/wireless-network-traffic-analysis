"""FastAPI Route Handler: Detection Results and Rules."""

from __future__ import annotations

import json
import uuid
from typing import Any, Dict, List, Optional, Union

from fastapi import APIRouter, Body, Header, HTTPException, Query, status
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
from backend.src.engines.e2_suspicious_pattern_detection.rule_loader import RuleLoader
from backend.src.engines.e3_log_alert_storage.rule_repository import RuleRepository
from backend.src.security.authorization import authenticate_bearer_header, is_admin_user

router = APIRouter(prefix="/api/detection", tags=["Detection Rules & Results"])


_RULE_LOADER = RuleLoader()


def _derive_e2_rule_metadata(r: Detection_Rule) -> tuple[str, Any]:
    """Resolves the exact E2 algorithm and parsed condition via RuleLoader without inventing fields."""
    parsed_cond: Any = r.detection_condition
    if isinstance(parsed_cond, str):
        try:
            parsed_cond = json.loads(parsed_cond)
        except Exception:
            pass

    raw_dict = {
        "rule_id": r.rule_id,
        "rule_name": r.rule_name,
        "suspicious_activity": r.suspicious_activity,
        "protocol": r.protocol,
        "detection_condition": r.detection_condition,
        "threshold_value": r.threshold_value,
        "time_window_seconds": r.time_window_seconds,
        "severity": r.severity,
        "is_enabled": bool(r.is_enabled),
    }
    try:
        rule_def = _RULE_LOADER.validate_and_parse_rule(raw_dict)
        return rule_def.algorithm.value, parsed_cond
    except Exception:
        return "Not available", parsed_cond


def _format_rule(
    r: Detection_Rule,
    evaluations_count: Optional[int] = None,
    matches_count: Optional[int] = None,
) -> Dict[str, Any]:
    algorithm, parsed_cond = _derive_e2_rule_metadata(r)
    payload: Dict[str, Any] = {
        "rule_id": str(r.rule_id),
        "internal_id": r.rule_id,
        "rule_name": r.rule_name,
        "suspicious_activity": r.suspicious_activity,
        "protocol": r.protocol,
        "detection_condition": r.detection_condition,
        "parsed_condition": parsed_cond,
        "algorithm": algorithm,
        "severity": r.severity,
        "threshold_value": r.threshold_value,
        "time_window_seconds": r.time_window_seconds,
        "is_enabled": bool(r.is_enabled),
        "is_active": bool(r.is_enabled),
        "description": r.suspicious_activity,
    }
    if evaluations_count is not None:
        payload["evaluations_count"] = evaluations_count
    if matches_count is not None:
        payload["matches_count"] = matches_count
    return payload


def _build_rule_filters(
    search: Optional[str] = None,
    severity: Optional[str] = None,
    is_enabled: Optional[Union[str, bool]] = None,
) -> List[Any]:
    filters: List[Any] = []
    if isinstance(severity, str) and severity.strip() and severity.strip().upper() != "ALL":
        filters.append(func.upper(Detection_Rule.severity) == severity.strip().upper())

    if is_enabled is not None and str(is_enabled).strip() != "" and str(is_enabled).strip().upper() != "ALL":
        enabled_bool = (
            is_enabled
            if isinstance(is_enabled, bool)
            else str(is_enabled).strip().lower() in ("true", "1", "enabled")
        )
        filters.append(Detection_Rule.is_enabled.is_(enabled_bool))

    if isinstance(search, str) and search.strip():
        q = f"%{search.strip()}%"
        filters.append(
            or_(
                Detection_Rule.rule_name.ilike(q),
                Detection_Rule.suspicious_activity.ilike(q),
                Detection_Rule.protocol.ilike(q),
                cast(Detection_Rule.rule_id, String).ilike(q),
            )
        )
    return filters


def _resolve_rule_order(sort_by: Optional[str], sort_dir: Optional[str]) -> Any:
    sort_map = {
        "rule_id": Detection_Rule.rule_id,
        "rule_name": Detection_Rule.rule_name,
        "severity": Detection_Rule.severity,
        "is_enabled": Detection_Rule.is_enabled,
        "is_active": Detection_Rule.is_enabled,
        "protocol": Detection_Rule.protocol,
        "threshold_value": Detection_Rule.threshold_value,
    }
    key = sort_by.strip() if isinstance(sort_by, str) and sort_by.strip() else "rule_id"
    col = sort_map.get(key, Detection_Rule.rule_id)
    direction = sort_dir.strip().lower() if isinstance(sort_dir, str) and sort_dir.strip() else "asc"
    return col.desc() if direction == "desc" else col.asc()


def _get_rule_eval_counts(session, rule_ids: List[int]) -> Dict[int, tuple[int, int]]:
    if not rule_ids:
        return {}
    rows = session.execute(
        select(
            Detection_Result.rule_id,
            func.count(Detection_Result.result_id),
            func.coalesce(
                func.sum(case((Detection_Result.rule_match_status.is_(True), 1), else_=0)),
                0,
            ),
        )
        .where(Detection_Result.rule_id.in_(rule_ids))
        .group_by(Detection_Result.rule_id)
    ).all()
    return {int(rid): (int(tot), int(matched)) for rid, tot, matched in rows}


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
def get_detection_rules(
    search: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    is_enabled: Optional[Union[str, bool]] = Query(None),
    sort_by: Optional[str] = Query("rule_id"),
    sort_dir: Optional[str] = Query("asc"),
    offset: int = Query(0, ge=0),
    limit: int = Query(500, ge=1, le=1000),
    authorization: Optional[str] = Header(None),
) -> List[Dict[str, Any]]:
    """Retrieve detection rules directly from PostgreSQL with optional filter/sort parameters."""
    with SessionLocal() as session:
        authenticate_bearer_header(authorization, session)
        stmt = select(Detection_Rule)
        for cond in _build_rule_filters(search=search, severity=severity, is_enabled=is_enabled):
            stmt = stmt.where(cond)
        order_expr = _resolve_rule_order(sort_by, sort_dir)
        rules = list(
            session.scalars(
                stmt.order_by(order_expr, Detection_Rule.rule_id.asc()).offset(offset).limit(limit)
            ).all()
        )
        counts_map = _get_rule_eval_counts(session, [r.rule_id for r in rules])
        return [
            _format_rule(
                r,
                evaluations_count=counts_map.get(r.rule_id, (0, 0))[0],
                matches_count=counts_map.get(r.rule_id, (0, 0))[1],
            )
            for r in rules
        ]


@router.get("/rules/summary")
def get_detection_rules_summary(
    search: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    is_enabled: Optional[Union[str, bool]] = Query(None),
    sort_by: Optional[str] = Query("rule_id"),
    sort_dir: Optional[str] = Query("asc"),
    page: int = Query(1, ge=1),
    limit: int = Query(25, ge=1, le=500),
    authorization: Optional[str] = Header(None),
) -> Dict[str, Any]:
    """Retrieve paginated PostgreSQL detection rules alongside enabled/disabled/severity counts."""
    with SessionLocal() as session:
        authenticate_bearer_header(authorization, session)

        # Overall counts from detection_rules (plus search/severity if applied, before enabled filter)
        overall_row = session.execute(
            select(
                func.count(Detection_Rule.rule_id),
                func.coalesce(func.sum(case((Detection_Rule.is_enabled.is_(True), 1), else_=0)), 0),
                func.coalesce(func.sum(case((Detection_Rule.is_enabled.is_(False), 1), else_=0)), 0),
                func.coalesce(func.sum(case((func.upper(Detection_Rule.severity) == "CRITICAL", 1), else_=0)), 0),
                func.coalesce(func.sum(case((func.upper(Detection_Rule.severity) == "HIGH", 1), else_=0)), 0),
                func.coalesce(func.sum(case((func.upper(Detection_Rule.severity) == "MEDIUM", 1), else_=0)), 0),
                func.coalesce(func.sum(case((func.upper(Detection_Rule.severity) == "LOW", 1), else_=0)), 0),
            )
        ).one()

        filters = _build_rule_filters(search=search, severity=severity, is_enabled=is_enabled)
        count_stmt = select(func.count(Detection_Rule.rule_id))
        data_stmt = select(Detection_Rule)
        for cond in filters:
            count_stmt = count_stmt.where(cond)
            data_stmt = data_stmt.where(cond)

        total = int(session.scalar(count_stmt) or 0)
        offset = (page - 1) * limit
        order_expr = _resolve_rule_order(sort_by, sort_dir)
        rules = list(
            session.scalars(
                data_stmt.order_by(order_expr, Detection_Rule.rule_id.asc()).offset(offset).limit(limit)
            ).all()
        )
        counts_map = _get_rule_eval_counts(session, [r.rule_id for r in rules])
        items = [
            _format_rule(
                r,
                evaluations_count=counts_map.get(r.rule_id, (0, 0))[0],
                matches_count=counts_map.get(r.rule_id, (0, 0))[1],
            )
            for r in rules
        ]
        total_pages = max(1, (total + limit - 1) // limit) if total > 0 else 1

        return {
            "total": total,
            "total_rules": int(overall_row[0] or 0),
            "enabled_count": int(overall_row[1] or 0),
            "disabled_count": int(overall_row[2] or 0),
            "severity_counts": {
                "CRITICAL": int(overall_row[3] or 0),
                "HIGH": int(overall_row[4] or 0),
                "MEDIUM": int(overall_row[5] or 0),
                "LOW": int(overall_row[6] or 0),
            },
            "page": page,
            "limit": limit,
            "total_pages": total_pages,
            "items": items,
        }


@router.get("/rules/{rule_id}")
def get_detection_rule_by_id(
    rule_id: str,
    authorization: Optional[str] = Header(None),
) -> Dict[str, Any]:
    """Retrieve full PostgreSQL details and E2 algorithm mapping for a single detection rule."""
    with SessionLocal() as session:
        authenticate_bearer_header(authorization, session)
        repo = RuleRepository(session)
        target_rule = repo.get_by_id(int(rule_id)) if rule_id.isdigit() else None
        if not target_rule:
            target_rule = repo.get_by_name(rule_id)
        if not target_rule:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Detection rule '{rule_id}' not found.",
            )
        counts_map = _get_rule_eval_counts(session, [target_rule.rule_id])
        ev_cnt, m_cnt = counts_map.get(target_rule.rule_id, (0, 0))
        return _format_rule(target_rule, evaluations_count=ev_cnt, matches_count=m_cnt)


@router.post("/rules/{rule_id}/toggle")
@router.patch("/rules/{rule_id}/toggle")
def toggle_detection_rule(
    rule_id: str,
    payload: Optional[Dict[str, Any]] = Body(None),
    authorization: Optional[str] = Header(None),
) -> Dict[str, Any]:
    """Toggle or explicitly set a detection rule's enabled state in PostgreSQL (Admin only)."""
    with SessionLocal() as session:
        current_user = authenticate_bearer_header(authorization, session)
        if not is_admin_user(current_user):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: Only administrators can enable or disable detection rules.",
            )

        repo = RuleRepository(session)
        target_rule = repo.get_by_id(int(rule_id)) if rule_id.isdigit() else None
        if not target_rule:
            target_rule = repo.get_by_name(rule_id)

        if not target_rule:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Detection rule '{rule_id}' not found.",
            )

        if isinstance(payload, dict) and "is_enabled" in payload:
            new_state = bool(payload["is_enabled"])
        else:
            new_state = not target_rule.is_enabled

        updated = repo.set_enabled(target_rule.rule_id, new_state)
        session.commit()
        counts_map = _get_rule_eval_counts(session, [updated.rule_id])
        ev_cnt, m_cnt = counts_map.get(updated.rule_id, (0, 0))
        return _format_rule(updated, evaluations_count=ev_cnt, matches_count=m_cnt)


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
