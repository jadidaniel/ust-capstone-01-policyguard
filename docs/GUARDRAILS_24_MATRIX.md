# 6-Layer, 24-Control Guardrail Matrix (Project 01 — UST HealthProof)

| # | Layer | Control | Code Location |
|---|---|---|---|
| 1 | L1 — AI Gateway | OIDC Auth & Virtual Keys | `app/guardrails/l1_gateway.py` |
| 2 | L1 — AI Gateway | Rate Limits, $ Budgets & Circuit Breaker | `app/guardrails/l1_gateway.py`, `app/llm_router.py` |
| 3 | L1 — AI Gateway | ZDR / Private Endpoints | `app/guardrails/l1_gateway.py`, `app/llm_router.py` |
| 4 | L2 — Input Rails | PII & Secret Redaction (16+ types, Luhn/Verhoeff) | `app/guardrails/pii_vault.py` |
| 5 | L2 — Input Rails | Injection & Jailbreak Classifier | `app/guardrails/l2_input_rails.py` |
| 6 | L2 — Input Rails | Topic Rails | `app/guardrails/l2_input_rails.py` |
| 7 | L2 — Input Rails | Harmful-Content Moderation | `app/guardrails/l2_input_rails.py` |
| 8 | L2 — Input Rails | Business-Domain Rule Pack (HIPAA / ICD-10 / CPT) | `app/guardrails/l2_input_rails.py` |
| 9 | L3 — RAG & Memory | Permission-Aware Retrieval (ReBAC) | `app/guardrails/l3_rag_memory.py`, `app/rag/policy_store.py` |
| 10 | L3 — RAG & Memory | Document Sanitiser + Spotlighting | `app/guardrails/l3_rag_memory.py` |
| 11 | L3 — RAG & Memory | Memory-Write Validation & Erasure | `app/guardrails/l3_rag_memory.py` |
| 12 | L4 — Tool Policy | OBO User-Scoped Tokens | `app/guardrails/l4_tool_policy.py` |
| 13 | L4 — Tool Policy | Cedar / OPA Policy-as-Code | `app/guardrails/l4_tool_policy.py`, `app/guardrails/policies/tool_policy.json` |
| 14 | L4 — Tool Policy | Human-in-the-Loop (HITL) | `app/guardrails/l4_tool_policy.py`, `app/agents/clinician_brief.py` |
| 15 | L4 — Tool Policy | MCP Pinning & Description Scan | `app/guardrails/l4_tool_policy.py` |
| 16 | L5 — Sandbox | MicroVM / Container Isolation | `app/guardrails/l5_sandbox.py`, `Dockerfile`, `docker-compose.prod.yml` |
| 17 | L5 — Sandbox | Egress Allowlist | `app/guardrails/l5_sandbox.py` |
| 18 | L6 — Output & SIEM | Output DLP | `app/guardrails/l6_output_siem.py` |
| 19 | L6 — Output & SIEM | Markdown / Link Exfil Filter | `app/guardrails/l6_output_siem.py` |
| 20 | L6 — Output & SIEM | Groundedness Check | `app/guardrails/l6_output_siem.py` |
| 21 | L6 — Output & SIEM | Canary Detection | `app/guardrails/l6_output_siem.py` |
| 22 | L6 — Output & SIEM | Schema & Encoding Validation | `app/guardrails/l6_output_siem.py` |
| 23 | L6 — Output & SIEM | AI Labelling | `app/guardrails/l6_output_siem.py` |
| 24 | L6 — Output & SIEM | OTel Audit Trail, SIEM & CI/Go-Live Gates | `app/guardrails/l6_output_siem.py`, `tests/test_eval_gate.py` |
