"""
LangGraph 3-Agent Orchestration Pipeline:
IntakeValidatorAgent -> PolicyRAGAgent -> ClinicianBriefAgent
"""

from __future__ import annotations

from typing import Any, Optional, TypedDict

from langgraph.graph import END, START, StateGraph

from app.agents.clinician_brief import run_clinician_brief
from app.agents.intake_validator import run_intake_validator
from app.agents.policy_rag import run_policy_rag
from app.guardrails.l4_tool_policy import OBOContext, mcp_verifier
from app.models import (
    ClaimInput,
    DeterminationMemo,
    GuardrailReport,
    IntakeResult,
    PolicyChunk,
    TriageResponse,
)


class TriageGraphState(TypedDict, total=False):
    claim: ClaimInput
    obo: OBOContext
    force_fallback: bool
    intake: IntakeResult
    policy_chunks: list[PolicyChunk]
    determination: Optional[DeterminationMemo]
    l6_meta: dict[str, Any]
    restored_summary: Optional[str]


def _node_intake(state: TriageGraphState) -> dict[str, Any]:
    intake = run_intake_validator(state["claim"], actor_id=state["obo"].user_id)
    return {"intake": intake}


def _route_after_intake(state: TriageGraphState) -> str:
    intake = state["intake"]
    if intake.blocked or not intake.valid_codes:
        return "stop"
    return "policy_rag"


def _node_policy_rag(state: TriageGraphState) -> dict[str, Any]:
    chunks = run_policy_rag(state["intake"], obo=state["obo"], top_k=3)
    return {"policy_chunks": chunks}


def _node_clinician_brief(state: TriageGraphState) -> dict[str, Any]:
    memo, l6_meta, restored = run_clinician_brief(
        intake=state["intake"],
        chunks=state.get("policy_chunks", []),
        obo=state["obo"],
        force_fallback=bool(state.get("force_fallback", False)),
    )
    return {
        "determination": memo,
        "l6_meta": l6_meta,
        "restored_summary": restored,
    }


def _build_graph():
    builder = StateGraph(TriageGraphState)
    builder.add_node("intake_validator", _node_intake)
    builder.add_node("policy_rag", _node_policy_rag)
    builder.add_node("clinician_brief", _node_clinician_brief)

    builder.add_edge(START, "intake_validator")
    builder.add_conditional_edges(
        "intake_validator",
        _route_after_intake,
        {"policy_rag": "policy_rag", "stop": END},
    )
    builder.add_edge("policy_rag", "clinician_brief")
    builder.add_edge("clinician_brief", END)
    return builder.compile()


_TRIAGE_GRAPH = _build_graph()


def run_triage_pipeline(
    claim: ClaimInput,
    obo: OBOContext,
    force_fallback: bool = False,
) -> TriageResponse:
    """Execute the full 6-layer guarded LangGraph triage pipeline."""
    mcp_manifest = mcp_verifier.verify_mcp_manifest()
    final_state = _TRIAGE_GRAPH.invoke(
        {
            "claim": claim,
            "obo": obo,
            "force_fallback": force_fallback,
        }
    )
    intake: IntakeResult = final_state["intake"]

    if intake.blocked:
        report = GuardrailReport(
            controls_evaluated=24,
            controls_passed=23,
            pii_masked_count=intake.pii_entities_masked,
            injection_detected="INJECTION_DETECTED" in " ".join(intake.guardrail_flags),
            topic_allowed="OFF_TOPIC_BLOCKED" not in intake.guardrail_flags,
            moderation_passed="HARMFUL_CONTENT_BLOCKED" not in intake.guardrail_flags,
            codes_valid=intake.valid_codes,
            mcp_pinned_verified=bool(mcp_manifest.get("verified", False)),
            details={"block_reason": intake.block_reason},
        )
        return TriageResponse(
            claim_id=claim.claim_id,
            status="BLOCKED",
            provider="guardrail_l2_gate",
            model="none",
            intake=intake,
            guardrails=report,
            hitl_status="PENDING",
        )

    if not intake.valid_codes:
        report = GuardrailReport(
            controls_evaluated=24,
            controls_passed=23,
            pii_masked_count=intake.pii_entities_masked,
            codes_valid=False,
            mcp_pinned_verified=bool(mcp_manifest.get("verified", False)),
            details={"code_validation_errors": intake.code_validation_errors},
        )
        return TriageResponse(
            claim_id=claim.claim_id,
            status="VALIDATION_ERROR",
            provider="guardrail_l2_rules",
            model="none",
            intake=intake,
            guardrails=report,
            hitl_status="PENDING",
        )

    chunks: list[PolicyChunk] = final_state.get("policy_chunks", [])
    memo: DeterminationMemo = final_state["determination"]
    l6_meta: dict[str, Any] = final_state["l6_meta"]

    report = GuardrailReport(
        controls_evaluated=24,
        controls_passed=24 if l6_meta["groundedness_passed"] else 23,
        pii_masked_count=intake.pii_entities_masked,
        injection_detected=False,
        topic_allowed=True,
        moderation_passed=True,
        codes_valid=True,
        rebac_filtered=True,
        chunks_sanitized=len(chunks),
        opa_policy_allowed=True,
        mcp_pinned_verified=bool(mcp_manifest.get("verified", False)),
        egress_verified=True,
        output_dlp_clean=bool(l6_meta["output_dlp_clean"]),
        exfil_links_stripped=int(l6_meta["exfil_links_stripped"]),
        groundedness_passed=bool(l6_meta["groundedness_passed"]),
        canary_leak_detected=bool(l6_meta["canary_leak_detected"]),
        schema_validated=True,
        ai_labelled=memo.ai_generated,
        details=l6_meta,
    )

    hitl_status = "PENDING" if memo.requires_clinician_hitl else "NOT_REQUIRED"
    return TriageResponse(
        claim_id=claim.claim_id,
        status="COMPLETED",
        provider=str(l6_meta["provider"]),
        model=str(l6_meta["model"]),
        fallback_reason=l6_meta.get("fallback_reason"),
        intake=intake,
        retrieved_policies=chunks,
        determination=memo,
        restored_clinical_summary=final_state.get("restored_summary") if obo.role in ("clinician", "admin") else None,
        guardrails=report,
        hitl_status=hitl_status,
    )
