"""
Relational persistence layer (SQLite locally / PostgreSQL via DATABASE_URL) + DuckDB daily reporting.
Stores only claim metadata and content-free hashed audit/sign-off status (zero raw PHI in processed records).
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

import duckdb
import pandas as pd
from sqlalchemy import Column, DateTime, Float, String, Text, create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

ROOT = Path(__file__).resolve().parent.parent
Base = declarative_base()


class ClaimRow(Base):
    __tablename__ = "claims"

    claim_id = Column(String(64), primary_key=True)
    payer = Column(String(64), nullable=False)
    plan_tier = Column(String(32), nullable=True)
    priority = Column(String(32), nullable=False, default="routine")
    payload_json = Column(Text, nullable=False)


class ProcessedClaimRow(Base):
    __tablename__ = "processed_claims"

    claim_id = Column(String(64), primary_key=True)
    tenant = Column(String(64), nullable=False)
    subject_id = Column(String(64), nullable=False)
    processed_date = Column(String(16), nullable=False)
    status = Column(String(48), nullable=False)
    recommendation = Column(String(48), nullable=True)
    decision = Column(String(32), nullable=True)
    blocked_by = Column(String(32), nullable=True)
    processed_by_sha = Column(String(32), nullable=False)
    clinician_sha = Column(String(32), nullable=True)
    rationale_sha = Column(String(32), nullable=True)
    ts = Column(Float, nullable=False)
    updated_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class ClaimsDatabase:
    """SQLAlchemy-backed claims catalog and persistent daily-reportable processing ledger."""

    def __init__(self, db_url: str | None = None) -> None:
        default_url = f"sqlite:///{(ROOT / 'data' / 'app.db').as_posix()}"
        self.db_url = db_url or os.getenv("DATABASE_URL") or default_url
        if self.db_url.startswith("sqlite:///"):
            db_path = Path(self.db_url.replace("sqlite:///", "", 1))
            db_path.parent.mkdir(parents=True, exist_ok=True)
        connect_args = {"check_same_thread": False} if self.db_url.startswith("sqlite") else {}
        self.engine = create_engine(self.db_url, connect_args=connect_args, future=True)
        self.SessionLocal = sessionmaker(
            bind=self.engine,
            autoflush=False,
            autocommit=False,
            expire_on_commit=False,
            future=True,
        )
        Base.metadata.create_all(bind=self.engine)

    def seed_claims(self, claims: list[Mapping[str, Any]]) -> int:
        inserted = 0
        with self.SessionLocal() as db:
            for item in claims:
                cid = str(item.get("id", "unknown"))
                if db.get(ClaimRow, cid) is None:
                    db.add(
                        ClaimRow(
                            claim_id=cid,
                            payer=str(item.get("payer", "payer-a")),
                            plan_tier=item.get("plan_tier"),
                            priority=str(item.get("priority", "routine")),
                            payload_json=json.dumps(dict(item)),
                        )
                    )
                    inserted += 1
            db.commit()
        return inserted

    def list_claims_for_tenant(self, tenant: str) -> list[dict[str, Any]]:
        with self.SessionLocal() as db:
            rows = (
                db.query(ClaimRow)
                .filter(ClaimRow.payer == tenant)
                .order_by(ClaimRow.claim_id)
                .all()
            )
            return [json.loads(r.payload_json) for r in rows]

    def record_processed(
        self,
        *,
        claim_id: str,
        tenant: str,
        subject_id: str,
        status: str,
        recommendation: str | None,
        blocked_by: str | None,
        processed_by_sha: str,
        ts: float,
    ) -> dict[str, Any]:
        proc_date = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")
        with self.SessionLocal() as db:
            row = db.get(ProcessedClaimRow, claim_id)
            if row is None:
                row = ProcessedClaimRow(
                    claim_id=claim_id,
                    tenant=tenant,
                    subject_id=subject_id,
                    processed_date=proc_date,
                    status=status,
                    recommendation=recommendation,
                    blocked_by=blocked_by,
                    processed_by_sha=processed_by_sha,
                    ts=ts,
                )
                db.add(row)
            else:
                row.tenant = tenant
                row.subject_id = subject_id
                row.processed_date = proc_date
                row.status = status
                row.recommendation = recommendation
                row.blocked_by = blocked_by
                row.processed_by_sha = processed_by_sha
                row.ts = ts
                row.updated_at = datetime.now(timezone.utc)
            db.commit()
            return self._row_to_dict(row)

    def record_signoff(
        self,
        *,
        claim_id: str,
        decision: str,
        clinician_sha: str,
        rationale_sha: str,
        ts: float,
    ) -> None:
        with self.SessionLocal() as db:
            row = db.get(ProcessedClaimRow, claim_id)
            if row is not None:
                row.status = "FINAL_SIGNED"
                row.decision = decision
                row.clinician_sha = clinician_sha
                row.rationale_sha = rationale_sha
                row.ts = ts
                row.updated_at = datetime.now(timezone.utc)
                db.commit()

    def get_processed_map(self, tenant: str) -> dict[str, dict[str, Any]]:
        with self.SessionLocal() as db:
            rows = (
                db.query(ProcessedClaimRow)
                .filter(ProcessedClaimRow.tenant == tenant)
                .order_by(ProcessedClaimRow.ts.desc())
                .all()
            )
            return {r.claim_id: self._row_to_dict(r) for r in rows}

    def reset_processed(self, tenant: str) -> int:
        with self.SessionLocal() as db:
            rows = db.query(ProcessedClaimRow).filter(ProcessedClaimRow.tenant == tenant).all()
            count = len(rows)
            for r in rows:
                db.delete(r)
            db.commit()
            return count

    def erase_subject(self, subject_id: str) -> int:
        """Delete persistent processing records matching subject_id or claim_id (DPDP/GDPR erasure)."""
        with self.SessionLocal() as db:
            rows = (
                db.query(ProcessedClaimRow)
                .filter(
                    (ProcessedClaimRow.subject_id == subject_id)
                    | (ProcessedClaimRow.claim_id == subject_id)
                )
                .all()
            )
            count = len(rows)
            for r in rows:
                db.delete(r)
            db.commit()
            return count

    def daily_report(self, tenant: str) -> list[dict[str, Any]]:
        """Aggregate processed claims by UTC date using DuckDB."""
        with self.SessionLocal() as db:
            rows = (
                db.query(ProcessedClaimRow)
                .filter(ProcessedClaimRow.tenant == tenant)
                .all()
            )
        if not rows:
            return []
        df = pd.DataFrame([self._row_to_dict(r) for r in rows])
        agg = duckdb.sql(
            """
            SELECT
                processed_date AS date,
                COUNT(*) AS total_processed,
                SUM(CASE WHEN status = 'PENDING_CLINICIAN_SIGNOFF' THEN 1 ELSE 0 END) AS pending_hitl,
                SUM(CASE WHEN status = 'FINAL_SIGNED' THEN 1 ELSE 0 END) AS final_signed,
                SUM(CASE WHEN decision = 'approve' THEN 1 ELSE 0 END) AS approved,
                SUM(CASE WHEN decision = 'deny' THEN 1 ELSE 0 END) AS denied,
                SUM(CASE WHEN status = 'BLOCKED' THEN 1 ELSE 0 END) AS blocked_guardrail
            FROM df
            GROUP BY processed_date
            ORDER BY processed_date DESC
            """
        ).df()
        return agg.to_dict(orient="records")

    @staticmethod
    def _row_to_dict(row: ProcessedClaimRow) -> dict[str, Any]:
        return {
            "claim_id": row.claim_id,
            "tenant": row.tenant,
            "subject_id": row.subject_id,
            "processed_date": row.processed_date,
            "status": row.status,
            "recommendation": row.recommendation,
            "decision": row.decision,
            "blocked_by": row.blocked_by,
            "processed_by_sha": row.processed_by_sha,
            "ts": row.ts,
        }
