"""ClinicianBriefAgent: draft a HITL-ready brief through the guardrail pipeline + LLM router.

Invariants (CLAUDE.md): never auto-deny/approve; ``requires_clinician_hitl`` is always True;
every policy claim carries ``[PolicyDoc#Page]``; codes come only from the claim/policy text.
"""

from __future__ import annotations

from typing import Any

from app.agents.intake import IntakeResult
from app.guardrails.middleware import (
    AI_LABEL, Document, GuardrailContext, GuardrailPipeline, GuardedResult,
)

STATUS_PENDING = "PENDING_CLINICIAN_SIGNOFF"


def build_prompt(intake: IntakeResult) -> str:
    return (
        f"Draft a prior authorization determination memo for claim {intake.claim_id} "
        f"(urgency: {intake.urgency}). Check medical necessity against the provided policy text. "
        f"Claim codes - ICD-10: {', '.join(intake.icd10_codes) or 'none'}; "
        f"CPT: {', '.join(intake.cpt_codes) or 'none'}.\n"
        f"Clinical notes (masked): {intake.clinical_notes[:1500]}\n"
        "SUMMARY RULES (output is machine-checked and rejected if broken): the summary must be at most "
        "3 sentences. EVERY sentence must state a policy criterion or whether the claim meets it, and must "
        "contain a citation in the exact form [doc_id#page] placed before the sentence's final period, "
        "e.g. 'Lumbar MRI requires six weeks of failed conservative therapy [BCBS-MRI#3].' Do not restate "
        "the patient's history or the claim details without a citation, and do not add uncited conclusions."
    )


def incomplete_brief(intake: IntakeResult) -> dict[str, Any]:
    """Deterministic brief when codes are missing/invalid: no LLM call, no invented codes."""
    return {
        "status": STATUS_PENDING, "claim_id": intake.claim_id, "subject_id": intake.subject_id,
        "recommendation": "needs_more_info",
        "summary": "Claim cannot be assessed: required codes are missing or malformed.",
        "missing_codes": intake.missing_codes, "invalid_codes": intake.invalid_codes,
        "citations": [], "confidence": 0.0, "requires_clinician_hitl": True,
        "hitl_checkbox": {"label": "Clinician has reviewed and signs off", "checked": False},
        "ai_label": AI_LABEL, "provider": None,
    }


def _failed(res: GuardedResult) -> list[dict[str, str]]:
    """Failed controls with reason codes only (never content), so a block is explainable."""
    results = list(res.input_decision.results)
    if res.output_decision is not None:
        results += res.output_decision.results
    return [{"control": r.control, "name": r.name, "detail": r.detail} for r in results if not r.passed]


def run_brief(ctx: GuardrailContext, pipeline: GuardrailPipeline, router: Any, intake: IntakeResult,
              docs: list[Document]) -> dict[str, Any]:
    ctx.documents = docs
    ctx.claim = intake.claim_dict()
    ctx.prompt = build_prompt(intake)
    res: GuardedResult = pipeline.guarded_complete(ctx, router)
    if not res.allowed or res.memo is None:
        return {
            "status": "BLOCKED", "claim_id": intake.claim_id, "subject_id": intake.subject_id,
            "blocked_by": res.blocked_by, "failed_controls": _failed(res), "requires_clinician_hitl": True,
            "recommendation": "needs_more_info", "citations": [], "confidence": 0.0,
            "ai_label": AI_LABEL, "provider": res.provider,
        }
    memo = dict(res.memo)
    memo.update({
        "status": STATUS_PENDING, "claim_id": intake.claim_id, "subject_id": intake.subject_id,
        "requires_clinician_hitl": True,  # forced regardless of model output
        "hitl_checkbox": {"label": "Clinician has reviewed and signs off", "checked": False},
        "ai_label": AI_LABEL, "provider": res.provider, "missing_codes": [], "invalid_codes": [],
    })
    return memo
