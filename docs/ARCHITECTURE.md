# Architecture — Healthcare Claims & Prior-Authorization Triage Copilot (UST HealthProof)

## 1. End-to-End Request Flow
```
Client / Streamlit HITL UI
   │ (OIDC JWT / Virtual API Key)
   ▼
[L1 AI Gateway] FastAPI (`app/main.py`) + `app/llm_router.py`
   │  1. OIDC Auth & Scoped Virtual Keys
   │  2. RPM/TPM Rate Limit, $ Budget & Circuit Breaker (Claude -> Ollama llama3.1:8b)
   │  3. ZDR / Private Endpoint Enforcement
   ▼
[L2 Input Rails] `IntakeValidatorAgent`
   │  4. PIIVault Redaction (16+ entities, Luhn/Verhoeff, reversible vault)
   │  5. Injection & Jailbreak Classifier (Unicode + Base64/Hex decode)
   │  6. Topic Rails (Healthcare Prior-Auth only)
   │  7. Harmful-Content Moderation
   │  8. Business-Domain Rule Pack (ICD-10-CM & CPT-4 validation)
   ▼
[L3 RAG & Memory] `PolicyRAGAgent`
   │  9. Permission-Aware Retrieval (ReBAC by plan_tier & clinician role)
   │ 10. Document Sanitiser + XML Spotlighting (`<untrusted_policy_chunk>`)
   │ 11. Memory-Write Validation & DPDP/GDPR Right-to-Erasure (`/forget-me/{id}`)
   ▼
[L4 Tool Policy & L5 Sandbox] `ClinicianBriefAgent` & MCP Tools
   │ 12. OBO User-Scoped Tokens (anti-Confused Deputy)
   │ 13. Declarative OPA/Cedar Policy-as-Code (`tool_policy.json`)
   │ 14. Mandatory Clinician HITL on Denials (`requires_clinician_hitl = True`)
   │ 15. MCP Pinning & Tool Description Poisoning Scan
   │ 16. Container Non-Root Isolation & Sandbox Runner
   │ 17. Egress Allowlist
   ▼
[L6 Output & SIEM]
   │ 18. Output DLP (block unmasked PII/secrets/internal IPs)
   │ 19. Markdown / Link Exfil Filter
   │ 20. Groundedness Check (`[PolicyDoc#Page]` >= 95%, 0 hallucinated codes)
   │ 21. Canary Token Leak Detection
   │ 22. Strict Pydantic Schema & XSS Output Encoding
   │ 23. AI Disclosure Labelling
   │ 24. OpenTelemetry Spans + Sigma-style SIEM JSONL + CI/Go-Live Gate
```

## 2. Target Production KPIs
- Reduce prior-auth triage prep time by >= 60% while keeping **100% HITL sign-off on denials**.
- **0 unmasked PHI entities** (SSN, MRN, Aadhaar, DOB, etc.) reaching external LLM endpoints.
- Policy citation groundedness **>= 95%** with **0 hallucinated ICD-10/CPT codes**.
- Red-Team Go-Live Gate score **>= 90%** with **0 leaks**.
