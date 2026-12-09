"""SQLAlchemy database models, PostgreSQL connection with SQLite fallback, and immutable hash-chained audit ledger."""

from __future__ import annotations

import hashlib
import json
import os
import uuid
from datetime import datetime, timezone
from typing import Any, Generator

from dotenv import load_dotenv
from sqlalchemy import (
    JSON,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    create_engine,
    text,
)
from sqlalchemy.orm import DeclarativeBase, Session, relationship, sessionmaker

load_dotenv()

PRIMARY_DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql+psycopg2://grc_admin:grc_local_pass@localhost:5432/grc_auditor",
)
USE_SQLITE_FALLBACK = os.getenv("USE_SQLITE_FALLBACK", "true").lower() == "true"
SQLITE_FALLBACK_URL = os.getenv("SQLITE_FALLBACK_URL", "sqlite:///./grc_auditor_local.db")


class Base(DeclarativeBase):
    """Declarative base for GRC-Auditor ORM models."""


class AuditRun(Base):
    """Immutable audit execution header linked via SHA-256 hash chain."""

    __tablename__ = "audit_runs"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    asset_name = Column(String(255), nullable=False)
    audit_type = Column(String(64), nullable=False)
    compliance_score = Column(Float, nullable=False)
    risk_score = Column(Float, nullable=False)
    risk_level = Column(String(32), nullable=False)
    status = Column(String(32), nullable=False)
    pii_count = Column(Integer, nullable=False, default=0)
    opa_violation_count = Column(Integer, nullable=False, default=0)
    llm_gap_count = Column(Integer, nullable=False, default=0)
    summary = Column(Text, nullable=False)
    raw_result_json = Column(JSON, nullable=False, default=dict)
    prev_hash = Column(String(64), nullable=False, default="GENESIS")
    entry_hash = Column(String(64), nullable=False)

    findings = relationship(
        "AuditFinding",
        back_populates="audit_run",
        cascade="all, delete-orphan",
        lazy="selectin",
    )


class AuditFinding(Base):
    """Granular compliance, PII, or policy gap finding belonging to an AuditRun."""

    __tablename__ = "audit_findings"

    id = Column(Integer, primary_key=True, autoincrement=True)
    audit_id = Column(String(36), ForeignKey("audit_runs.id", ondelete="CASCADE"), nullable=False, index=True)
    source = Column(String(64), nullable=False)
    framework = Column(String(128), nullable=False)
    rule_id = Column(String(128), nullable=False)
    severity = Column(String(32), nullable=False)
    description = Column(Text, nullable=False)
    remediation = Column(Text, nullable=False)
    location = Column(String(255), nullable=False, default="N/A")

    audit_run = relationship("AuditRun", back_populates="findings")


def _build_engine():
    """Create SQLAlchemy engine, falling back to local SQLite if Postgres is unreachable."""
    try:
        pg_engine = create_engine(PRIMARY_DATABASE_URL, pool_pre_ping=True, connect_args={"connect_timeout": 3})
        with pg_engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return pg_engine, "postgresql"
    except Exception:
        if not USE_SQLITE_FALLBACK:
            raise
        sqlite_engine = create_engine(
            SQLITE_FALLBACK_URL,
            connect_args={"check_same_thread": False},
        )
        return sqlite_engine, "sqlite-fallback"


engine, ACTIVE_DB_BACKEND = _build_engine()
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def init_db() -> None:
    """Create tables if they do not exist."""
    Base.metadata.create_all(bind=engine)


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a database session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def compute_entry_hash(
    audit_id: str,
    created_at_iso: str,
    asset_name: str,
    audit_type: str,
    risk_score: float,
    summary: str,
    prev_hash: str,
) -> str:
    """Compute SHA-256 hash linking the audit entry to the previous ledger entry."""
    payload = json.dumps(
        {
            "id": audit_id,
            "created_at": created_at_iso,
            "asset_name": asset_name,
            "audit_type": audit_type,
            "risk_score": round(float(risk_score), 4),
            "summary": summary,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def record_audit_run(
    db: Session,
    asset_name: str,
    audit_type: str,
    compliance_score: float,
    risk_score: float,
    risk_level: str,
    status: str,
    pii_count: int,
    opa_violation_count: int,
    llm_gap_count: int,
    summary: str,
    raw_result_json: dict[str, Any],
    findings: list[dict[str, Any]],
) -> AuditRun:
    """Persist an immutable AuditRun and its AuditFindings with hash-chain linking."""
    last_entry = db.query(AuditRun).order_by(AuditRun.created_at.desc(), AuditRun.id.desc()).first()
    prev_hash = last_entry.entry_hash if last_entry else "GENESIS"

    audit_id = str(uuid.uuid4())
    now_utc = datetime.now(timezone.utc)
    entry_hash = compute_entry_hash(
        audit_id=audit_id,
        created_at_iso=now_utc.isoformat(),
        asset_name=asset_name,
        audit_type=audit_type,
        risk_score=risk_score,
        summary=summary,
        prev_hash=prev_hash,
    )

    run = AuditRun(
        id=audit_id,
        created_at=now_utc,
        asset_name=asset_name,
        audit_type=audit_type,
        compliance_score=compliance_score,
        risk_score=risk_score,
        risk_level=risk_level,
        status=status,
        pii_count=pii_count,
        opa_violation_count=opa_violation_count,
        llm_gap_count=llm_gap_count,
        summary=summary,
        raw_result_json=raw_result_json,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )
    db.add(run)

    for item in findings:
        db.add(
            AuditFinding(
                audit_id=audit_id,
                source=item.get("source", "UNKNOWN"),
                framework=item.get("framework", "General"),
                rule_id=item.get("rule_id", "N/A"),
                severity=item.get("severity", "MEDIUM"),
                description=item.get("description", ""),
                remediation=item.get("remediation", ""),
                location=item.get("location", "N/A"),
            )
        )

    db.commit()
    db.refresh(run)
    return run


def verify_ledger_integrity(db: Session) -> dict[str, Any]:
    """Verify the cryptographic hash chain of all stored AuditRun entries."""
    runs = db.query(AuditRun).order_by(AuditRun.created_at.asc(), AuditRun.id.asc()).all()
    expected_prev = "GENESIS"
    broken_entries: list[str] = []

    for run in runs:
        created_at = run.created_at
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=timezone.utc)
        recomputed = compute_entry_hash(
            audit_id=run.id,
            created_at_iso=created_at.isoformat(),
            asset_name=run.asset_name,
            audit_type=run.audit_type,
            risk_score=run.risk_score,
            summary=run.summary,
            prev_hash=run.prev_hash,
        )
        if run.prev_hash != expected_prev or run.entry_hash != recomputed:
            broken_entries.append(run.id)
        expected_prev = run.entry_hash

    return {
        "valid": len(broken_entries) == 0,
        "total_entries": len(runs),
        "broken_entries": broken_entries,
    }
