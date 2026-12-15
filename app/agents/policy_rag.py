"""
PolicyRAGAgent:
- L4 Control 12: OBO user-scoped execution
- L4 Control 13: OPA Policy-as-Code check (`query_policy`)
- L3 Control 9: ReBAC-filtered ChromaDB retrieval by `plan_tier` and caller role
- L3 Control 10: Document sanitization + `<untrusted_policy_chunk>` XML spotlighting
"""

from __future__ import annotations

from app.guardrails.l4_tool_policy import OBOContext, opa_evaluator
from app.guardrails.l6_output_siem import siem_auditor
from app.models import IntakeResult, PolicyChunk
from app.rag.policy_store import policy_store


def run_policy_rag(intake: IntakeResult, obo: OBOContext, top_k: int = 3) -> list[PolicyChunk]:
    decision = opa_evaluator.evaluate(
        tool_name="query_policy",
        obo=obo,
        resource_tier=intake.plan_tier,
        amount_usd=intake.requested_amount_usd,
    )
    if not decision.allowed:
        siem_auditor.emit(
            event_type="opa_policy_denied",
            actor=obo.user_id,
            claim_id=intake.claim_id,
            severity="HIGH",
            details={"tool": "query_policy", "reason": decision.reason},
        )
        raise PermissionError(decision.reason)

    chunks = policy_store.query(
        query_text=f"{intake.redacted_clinical_notes} {intake.redacted_imaging_summary}",
        cpt_codes=intake.cpt_codes,
        claim_plan_tier=intake.plan_tier,
        caller_role=obo.role,
        caller_allowed_tiers=obo.allowed_plan_tiers,
        top_k=top_k,
    )

    siem_auditor.emit(
        event_type="policy_rag_retrieved",
        actor=obo.user_id,
        claim_id=intake.claim_id,
        severity="INFO",
        details={
            "plan_tier": intake.plan_tier,
            "citations": [c.citation for c in chunks],
            "sanitization_removals": sum(c.sanitization_removals for c in chunks),
        },
    )
    return chunks
