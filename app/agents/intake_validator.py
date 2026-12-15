"""
IntakeValidatorAgent:
- L5 Control 16: Sandboxed JSON structure verification
- L2 Control 4: PIIVault redaction (16+ entities, Luhn/Verhoeff)
- L2 Controls 5-8: Injection classifier, Topic rail, Moderation, ICD-10/CPT schema validation
"""

from __future__ import annotations

import json

from app.guardrails.l2_input_rails import l2_input_rails
from app.guardrails.l5_sandbox import sandbox_runner
from app.guardrails.l6_output_siem import siem_auditor
from app.guardrails.pii_vault import pii_vault
from app.models import ClaimInput, IntakeResult


def run_intake_validator(claim: ClaimInput, actor_id: str) -> IntakeResult:
    # L5 Control 16: Validate raw payload in isolated subprocess sandbox
    sandbox_runner.run_isolated_json_parse(claim.model_dump_json())

    known_names = [claim.patient.name]
    known_identifiers = [
        ("MRN", claim.patient.mrn),
        ("DOB", claim.patient.dob),
        ("SSN", claim.patient.ssn or ""),
        ("AADHAAR", claim.patient.aadhaar or ""),
        ("PAN", claim.patient.pan or ""),
        ("EMAIL", claim.patient.email or ""),
        ("PHONE", claim.patient.phone or ""),
        ("CREDIT_CARD", claim.patient.credit_card or ""),
    ]

    # L2 Control 4: Redact PHI/PII before any downstream agent or LLM sees text
    red_notes = pii_vault.redact(
        claim.clinical_notes,
        subject_id=claim.claim_id,
        known_names=known_names,
        known_identifiers=known_identifiers,
    )
    red_imaging = pii_vault.redact(
        claim.imaging_summary or "",
        session_id=red_notes.session_id,
        subject_id=claim.claim_id,
        known_names=known_names,
        known_identifiers=known_identifiers,
    )

    # L2 Controls 5-8: Scan both raw & redacted notes for injection, topic, moderation, and codes
    rails = l2_input_rails.evaluate(
        text=f"{claim.clinical_notes}\n{claim.imaging_summary}",
        icd10_codes=claim.icd10_codes,
        cpt_codes=claim.cpt_codes,
        is_structured_claim=True,
        block_on_injection=True,
    )

    blocked = rails.injection_detected or (not rails.topic_allowed) or (not rails.moderation_passed)
    if blocked:
        siem_auditor.emit(
            event_type="intake_blocked",
            actor=actor_id,
            claim_id=claim.claim_id,
            severity="HIGH",
            details={"flags": rails.flags, "reason": rails.block_reason},
        )
    else:
        siem_auditor.emit(
            event_type="intake_validated",
            actor=actor_id,
            claim_id=claim.claim_id,
            severity="INFO",
            details={
                "pii_masked_count": red_imaging.masked_count,
                "entity_types": red_imaging.entity_types,
                "valid_codes": rails.codes_valid,
            },
        )

    return IntakeResult(
        claim_id=claim.claim_id,
        plan_tier=claim.plan_tier,
        urgency=claim.urgency,
        icd10_codes=[c.upper() for c in claim.icd10_codes],
        cpt_codes=[c.upper() for c in claim.cpt_codes],
        requested_amount_usd=claim.requested_amount_usd,
        conservative_therapy_weeks=claim.conservative_therapy_weeks,
        redacted_clinical_notes=red_notes.redacted_text,
        redacted_imaging_summary=red_imaging.redacted_text,
        pii_entities_masked=red_imaging.masked_count,
        masked_entity_types=red_imaging.entity_types,
        valid_codes=rails.codes_valid,
        code_validation_errors=rails.code_errors,
        guardrail_flags=rails.flags,
        blocked=blocked,
        block_reason=rails.block_reason if blocked else None,
        vault_session_id=red_notes.session_id,
    )
