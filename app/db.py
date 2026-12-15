"""
Database layer for synthetic FHIR claims, determination drafts, HITL sign-offs, and DPDP/GDPR erasure.
Supports SQLite locally (`data/app.db`) and PostgreSQL in Docker Compose (`DATABASE_URL`).
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from sqlalchemy import Column, DateTime, Float, Integer, String, Text, create_engine
from sqlalchemy.orm import Session, declarative_base, sessionmaker

DATA_DIR = Path(__file__).resolve().parents[1] / "data"
SAMPLE_CLAIMS_PATH = DATA_DIR / "sample_claims.json"
DEFAULT_DB_URL = f"sqlite:///{(DATA_DIR / 'app.db').as_posix()}"

Base = declarative_base()


class ClaimRecord(Base):
    __tablename__ = "claims"

    claim_id = Column(String(64), primary_key=True)
    plan_tier = Column(String(32), nullable=False)
    payer_id = Column(String(64), nullable=False)
    urgency = Column(String(32), nullable=False)
    requested_amount_usd = Column(Float, default=0.0)
    conservative_therapy_weeks = Column(Integer, default=0)
    payload_json = Column(Text, nullable=False)
    updated_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class DeterminationRecord(Base):
    __tablename__ = "determinations"

    claim_id = Column(String(64), primary_key=True)
    recommended_decision = Column(String(64), nullable=False)
    hitl_status = Column(String(32), nullable=False, default="PENDING")
    requires_clinician_hitl = Column(Integer, nullable=False, default=1)
    provider = Column(String(64), nullable=False)
    model = Column(String(64), nullable=False)
    response_json = Column(Text, nullable=False)
    clinician_notes = Column(Text, nullable=True)
    signed_by = Column(String(64), nullable=True)
    updated_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


def _get_engine():
    db_url = os.getenv("DATABASE_URL", DEFAULT_DB_URL)
    connect_args = {"check_same_thread": False} if db_url.startswith("sqlite") else {}
    return create_engine(db_url, connect_args=connect_args, future=True)


engine = _get_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)


def init_db_and_seed() -> int:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    Base.metadata.create_all(bind=engine)
    if not SAMPLE_CLAIMS_PATH.exists():
        return 0
    claims = json.loads(SAMPLE_CLAIMS_PATH.read_text(encoding="utf-8"))
    seeded = 0
    with SessionLocal() as db:
        for item in claims:
            cid = item["claim_id"]
            existing = db.get(ClaimRecord, cid)
            if existing is None:
                db.add(
                    ClaimRecord(
                        claim_id=cid,
                        plan_tier=item.get("plan_tier", "Silver"),
                        payer_id=item.get("payer_id", "USTHP"),
                        urgency=item.get("urgency", "routine"),
                        requested_amount_usd=float(item.get("requested_amount_usd", 0.0)),
                        conservative_therapy_weeks=int(item.get("conservative_therapy_weeks", 0)),
                        payload_json=json.dumps(item),
                    )
                )
                seeded += 1
        db.commit()
    return seeded


def list_claims(allowed_tiers: Optional[list[str]] = None) -> list[dict[str, Any]]:
    init_db_and_seed()
    with SessionLocal() as db:
        rows = db.query(ClaimRecord).order_by(ClaimRecord.claim_id).all()
        results: list[dict[str, Any]] = []
        for r in rows:
            if allowed_tiers and r.plan_tier not in allowed_tiers:
                continue
            results.append(json.loads(r.payload_json))
        return results


def get_claim(claim_id: str) -> Optional[dict[str, Any]]:
    init_db_and_seed()
    with SessionLocal() as db:
        row = db.get(ClaimRecord, claim_id)
        return json.loads(row.payload_json) if row else None


def save_determination(
    claim_id: str,
    recommended_decision: str,
    hitl_status: str,
    requires_clinician_hitl: bool,
    provider: str,
    model: str,
    response_dict: dict[str, Any],
) -> None:
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        rec = db.get(DeterminationRecord, claim_id)
        if rec is None:
            rec = DeterminationRecord(
                claim_id=claim_id,
                recommended_decision=recommended_decision,
                hitl_status=hitl_status,
                requires_clinician_hitl=1 if requires_clinician_hitl else 0,
                provider=provider,
                model=model,
                response_json=json.dumps(response_dict),
            )
            db.add(rec)
        else:
            rec.recommended_decision = recommended_decision
            rec.hitl_status = hitl_status
            rec.requires_clinician_hitl = 1 if requires_clinician_hitl else 0
            rec.provider = provider
            rec.model = model
            rec.response_json = json.dumps(response_dict)
            rec.updated_at = datetime.now(timezone.utc)
        db.commit()


def list_determinations() -> list[dict[str, Any]]:
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        rows = db.query(DeterminationRecord).order_by(DeterminationRecord.updated_at.desc()).all()
        out: list[dict[str, Any]] = []
        for r in rows:
            out.append(
                {
                    "claim_id": r.claim_id,
                    "recommended_decision": r.recommended_decision,
                    "hitl_status": r.hitl_status,
                    "requires_clinician_hitl": bool(r.requires_clinician_hitl),
                    "provider": r.provider,
                    "model": r.model,
                    "clinician_notes": r.clinician_notes,
                    "signed_by": r.signed_by,
                    "updated_at": r.updated_at.isoformat() if r.updated_at else None,
                    "triage": json.loads(r.response_json),
                }
            )
        return out


def signoff_determination(
    claim_id: str,
    decision: str,
    clinician_notes: str,
    signed_by: str,
) -> Optional[dict[str, Any]]:
    with SessionLocal() as db:
        rec = db.get(DeterminationRecord, claim_id)
        if rec is None:
            return None
        rec.hitl_status = decision
        rec.clinician_notes = clinician_notes
        rec.signed_by = signed_by
        rec.updated_at = datetime.now(timezone.utc)
        triage = json.loads(rec.response_json)
        triage["hitl_status"] = decision
        rec.response_json = json.dumps(triage)
        db.commit()
        return {
            "claim_id": rec.claim_id,
            "hitl_status": rec.hitl_status,
            "signed_by": rec.signed_by,
            "clinician_notes": rec.clinician_notes,
            "updated_at": rec.updated_at.isoformat(),
        }


def erase_subject_records(subject_id: str) -> int:
    """Erase determinations linked to a claim_id or patient MRN for DPDP/GDPR Right-to-Erasure."""
    Base.metadata.create_all(bind=engine)
    deleted = 0
    with SessionLocal() as db:
        rows = db.query(DeterminationRecord).all()
        for r in rows:
            if r.claim_id == subject_id or subject_id in r.response_json:
                db.delete(r)
                deleted += 1
        db.commit()
    return deleted
