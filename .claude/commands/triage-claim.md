Run IntakeValidatorAgent -> PolicyRAGAgent -> ClinicianBriefAgent on $ARGUMENTS and verify all 24 guardrails pass.

Steps:
1. Validate `$ARGUMENTS` (claim ID such as `CLM-1001` or path to a synthetic claim JSON file).
2. Execute `IntakeValidatorAgent` (`claims-triage` skill): validate ICD-10-CM and CPT-4/HCPCS formats, mask all PHI/PII via `app/guardrails/pii_vault.py` (`L2 Control 4`), and check injection/topic/moderation rails.
3. Execute `PolicyRAGAgent`: retrieve top-3 ReBAC-filtered payer policy chunks for the claim's `plan_tier` and CPT codes, sanitize HTML/comments, and spotlight chunks (`L3 Controls 9-10`).
4. Execute `ClinicianBriefAgent`: generate the grounded determination memo via `app/llm_router.py` (`claude-sonnet-4-5` -> `llama3.1:8b` fallback), enforce `[PolicyDoc#Page]` citations (`policy-citation-check` skill), and set `requires_clinician_hitl = True` on all denials (`L4 Control 14`).
5. Run L6 output verification (Output DLP, Link Exfil Filter, Groundedness Check, Canary Detection, Schema Validation, AI Labelling, OTel/SIEM emission) and confirm `pytest tests/test_guardrails_24.py` passes.
