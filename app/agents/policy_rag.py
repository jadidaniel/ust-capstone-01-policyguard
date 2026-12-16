"""PolicyRAGAgent: ReBAC-filtered retrieval of top-k medical-necessity clauses."""

from __future__ import annotations

from app.agents.intake import IntakeResult
from app.guardrails.middleware import Document
from app.rag.store import PolicyStore


def run_policy_rag(intake: IntakeResult, store: PolicyStore, *, user_id: str, tenant: str,
                   plan_tier: str | None = None, k: int = 3) -> list[Document]:
    query = "medical necessity criteria prior authorization " + " ".join(intake.cpt_codes + intake.icd10_codes)
    return store.search(query, user_id=user_id, tenant=tenant, plan_tier=plan_tier or intake.plan_tier,
                        cpt_codes=intake.cpt_codes, k=k)
