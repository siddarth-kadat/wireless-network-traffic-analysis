"""FastAPI Route Handler: Administrator Telemetry and System Health."""

from __future__ import annotations

from typing import Any, Dict
from fastapi import APIRouter
from sqlalchemy import func, select

from backend.src.database.connection import SessionLocal, engine, init_engine
from backend.src.database.models import (
    Alert,
    Detection_Result,
    Detection_Rule,
    Log_Batch,
    Processing_Error,
    Traffic_Log,
    User,
)

router = APIRouter(prefix="/api/admin", tags=["Administrator & System Health"])


def get_database_telemetry(bind_engine=None) -> Dict[str, str]:
    """Resolves the active SQLAlchemy database dialect, mode, and database name."""
    active_engine = bind_engine
    if active_engine is None:
        try:
            with SessionLocal() as session:
                active_engine = session.get_bind()
        except Exception:
            active_engine = None
    active_engine = active_engine or engine or init_engine()
    dialect_name = active_engine.dialect.name if active_engine else "unknown"
    db_label = (
        "SQLite"
        if dialect_name == "sqlite"
        else "PostgreSQL"
        if "postgresql" in dialect_name
        else dialect_name
    )
    db_mode = (
        "WAL Mode"
        if dialect_name == "sqlite"
        else "PostgreSQL ACID"
        if "postgresql" in dialect_name
        else dialect_name
    )
    raw_db_name = str(active_engine.url.database or "") if active_engine and active_engine.url else ""
    db_name = raw_db_name.rsplit("/", 1)[-1].rsplit("\\", 1)[-1] if raw_db_name else ""
    return {
        "database_type": db_label,
        "database_mode": db_mode,
        "database_name": db_name,
    }


@router.get("/system/status")
@router.get("/metrics")
def get_system_metrics() -> Dict[str, Any]:
    """Provides high-level system, engine, and database operational metrics."""
    with SessionLocal() as session:
        bind_engine = session.get_bind()
        counts = {
            "users": session.scalar(select(func.count(User.user_id))) or 0,
            "batches": session.scalar(select(func.count(Log_Batch.batch_id))) or 0,
            "traffic_logs": session.scalar(select(func.count(Traffic_Log.log_id))) or 0,
            "rules": session.scalar(select(func.count(Detection_Rule.rule_id))) or 0,
            "detection_results": session.scalar(select(func.count(Detection_Result.result_id))) or 0,
            "alerts": session.scalar(select(func.count(Alert.alert_id))) or 0,
            "processing_errors": session.scalar(select(func.count(Processing_Error.error_id))) or 0,
        }

    db_info = get_database_telemetry(bind_engine)

    return {
        "system": "W-NTASSOC Cyber SOC",
        "status": "OPERATIONAL",
        "database_type": db_info["database_type"],
        "database_mode": db_info["database_mode"],
        "database_name": db_info["database_name"],
        "engines": {
            "e1_log_processing": "ONLINE",
            "e2_detection": "ONLINE",
            "e3_storage": "ONLINE",
            "e4_alert_generation": "ONLINE",
        },
        "entity_counts": counts,
    }
