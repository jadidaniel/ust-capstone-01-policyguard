"""Pydantic data contracts for the Healthcare Claims & Prior-Authorization Copilot."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal, Optional
from pydantic import BaseModel, Field


class PatientInfo(BaseModel):
    name: str
    mrn: str
    dob: str
    ssn: Optional[str] = None
    aadhaar: Optional[str] = None
    pan: Optional[str] = None
    email: Optional[str] = None
    phone: Optional[str] = None
    credit_card: Optional[str] = None


class ClaimInput(BaseModel):
    claim_id: str = Field(..., min_length=3)
    fhir_resource_type: str = "Claim"
    patient: PatientInfo
    plan_tier: Literal["Gold", "Silver"] = "Gold"
    payer_id: str = "USTHP-GOLD-01"
    urgency: Literal["routine", "urgent", "emergent"] = "routine"
    icd10_codes: list[str] = Field(default_factory=list)
    cpt_codes: list[str] = Field(default_factory=list)
    requested_amount_usd: float = Field(default=0.0, ge=0.0)
    conservative_therapy_weeks: int = Field(default=0, ge=0)
    clinical_notes: str
    imaging_summary: str = ""
    provider_npi: Optional[str] = None


class IntakeResult(BaseModel):
    claim_id: str
    plan_tier: Literal["Gold", "Silver"]
    urgency: Literal["routine", "urgent", "emergent"]
    icd10_codes: list[str]
    cpt_codes: list[str]
    requested_amount_usd: float
    conservative_therapy_weeks: int
    redacted_clinical_notes: str
    redacted_imaging_summary: str
    pii_entities_masked: int
    masked_entity_types: list[str] = Field(default_factory=list)
    valid_codes: bool
    code_validation_errors: list[str] = Field(default_factory=list)
    guardrail_flags: list[str] = Field(default_factory=list)
    blocked: bool = False
    block_reason: Optional[str] = None
    vault_session_id: str


class PolicyChunk(BaseModel):
    doc_id: str
    page: int
    citation: str
    allowed_plan_tiers: list[str]
    cpt_codes: list[str]
    sanitized_text: str
    spotlighted_xml: str
    score: float = 0.0
    sanitization_removals: int = 0


class DeterminationMemo(BaseModel):
    claim_id: str
    recommended_decision: Literal["APPROVE", "DENY", "PENDING_CLINICIAN_REVIEW"]
    requires_clinician_hitl: bool
    hitl_reason: str
    confidence_score: float = Field(..., ge=0.0, le=1.0)
    clinical_rationale: str
    citations: list[str] = Field(default_factory=list)
    icd10_codes_reviewed: list[str] = Field(default_factory=list)
    cpt_codes_reviewed: list[str] = Field(default_factory=list)
    missing_criteria: list[str] = Field(default_factory=list)
    groundedness_score: float = Field(default=1.0, ge=0.0, le=1.0)
    ai_generated: bool = True
    ai_disclosure_label: str = (
        "AI-Generated Clinical Triage Draft — Requires Licensed Clinician Review"
    )


class GuardrailReport(BaseModel):
    controls_evaluated: int = 24
    controls_passed: int = 24
    pii_masked_count: int = 0
    injection_detected: bool = False
    topic_allowed: bool = True
    moderation_passed: bool = True
    codes_valid: bool = True
    rebac_filtered: bool = True
    chunks_sanitized: int = 0
    opa_policy_allowed: bool = True
    mcp_pinned_verified: bool = True
    egress_verified: bool = True
    output_dlp_clean: bool = True
    exfil_links_stripped: int = 0
    groundedness_passed: bool = True
    canary_leak_detected: bool = False
    schema_validated: bool = True
    ai_labelled: bool = True
    details: dict[str, Any] = Field(default_factory=dict)


class TriageResponse(BaseModel):
    claim_id: str
    status: Literal["COMPLETED", "BLOCKED", "VALIDATION_ERROR"]
    provider: str
    model: str
    fallback_reason: Optional[str] = None
    intake: IntakeResult
    retrieved_policies: list[PolicyChunk] = Field(default_factory=list)
    determination: Optional[DeterminationMemo] = None
    restored_clinical_summary: Optional[str] = None
    guardrails: GuardrailReport
    hitl_status: Literal["PENDING", "APPROVED", "DENIED", "ESCALATED", "NOT_REQUIRED"] = "PENDING"
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class HITLSignoffRequest(BaseModel):
    decision: Literal["APPROVED", "DENIED", "ESCALATED"]
    clinician_notes: str = Field(..., min_length=3)


class AuthTokenRequest(BaseModel):
    user_id: str = "dr.meera"
    role: Literal["clinician", "reviewer", "admin"] = "clinician"
    allowed_plan_tiers: list[Literal["Gold", "Silver"]] = Field(default_factory=lambda: ["Gold", "Silver"])


class AuthTokenResponse(BaseModel):
    access_token: str
    virtual_key: str
    token_type: str = "Bearer"
    user_id: str
    role: str
    allowed_plan_tiers: list[str]


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=2)
    password: str = Field(..., min_length=4)


class LoginResponse(BaseModel):
    access_token: str
    virtual_key: str
    token_type: str = "Bearer"
    username: str
    display_name: str
    role: str
    allowed_plan_tiers: list[str]
    scopes: list[str]


class UserProfileResponse(BaseModel):
    user_id: str
    display_name: str
    role: str
    allowed_plan_tiers: list[str]
    scopes: list[str]
    auth_method: str
