# CLAUDE.md — Healthcare Prior-Auth Copilot (UST HealthProof Standard)

## Core Non-Negotiable Rules
- NEVER log, print, or commit real PHI/PII (patient names, MRNs, SSNs, DOBs, Aadhaar, PAN, emails, credit cards). Always use synthetic FHIR fixtures (`data/sample_claims.json`).
- All LLM calls MUST route through `app/llm_router.py` (`claude-sonnet-4-5` primary -> local Ollama `llama3.1:8b` circuit-breaker fallback). Never call `Anthropic` or `httpx` to an LLM endpoint directly from agents or UI.
- Clinical denials MUST set `requires_clinician_hitl = True`; never auto-deny a patient claim without mandatory clinician Human-in-the-Loop (HITL) sign-off.
- Every medical necessity / policy claim in output MUST cite `[PolicyDoc#Page]` (e.g., `[KneeMRIPolicy#Page1]`, `[BrainMRIPolicy#Page1]`, `[TotalKneeArthroplastyPolicy#Page1]`). Reject any uncited determination.
- Enforce ReBAC (`plan_tier` and clinician role isolation) on all ChromaDB / policy retrieval calls (`L3 Control 9`).
- Wrap all retrieved policy documents in `<untrusted_policy_chunk>` spotlighting delimiters after HTML/comment sanitization (`L3 Control 10`).
- Run `pytest tests/test_guardrails_24.py` before every commit.

## Architecture & Directory Map
- `app/llm_router.py`: L1 Gateway router (Claude primary -> Ollama circuit-breaker fallback, ZDR headers, rate limit & budget tracking).
- `app/guardrails/`: Complete 6-Layer, 24-Control Guardrail Engine (`L1` Gateway, `L2` Input Rails & PII Vault, `L3` ReBAC & Spotlighting & Erasure, `L4` OBO + OPA Policy + HITL + MCP Pinning, `L5` Sandbox + Egress Allowlist, `L6` Output DLP + Link Exfil + Groundedness + Canary + Schema/XSS + AI Label + OTel/SIEM).
- `app/rag/`: ChromaDB + ReBAC policy ingestion and permission-aware retrieval over `data/payer_policies/`.
- `app/agents/`: LangGraph 3-agent orchestration (`IntakeValidatorAgent` -> `PolicyRAGAgent` -> `ClinicianBriefAgent`).
- `app/main.py`: OIDC-authenticated FastAPI gateway exposing triage, HITL sign-off, DPDP/GDPR erasure, telemetry, and red-team endpoints.
- `ui/streamlit_app.py`: Clinician HITL Dashboard, 24-Control Guardrail Inspector, and SIEM Audit Viewer.
- `data/`: 100% synthetic healthcare claims (`data/sample_claims.json`), local SQLite mock DB (`data/app.db`), and payer medical necessity policies (`data/payer_policies/`).
- `.claude/`: Claude Code Skills, Subagents, Hooks (`PreToolUse` PHI check, `PostToolUse` OTel audit), and `/triage-claim` slash command.
- `tests/`: `test_guardrails_24.py` (all 24 controls) and `test_eval_gate.py` (Red-Team & Go-Live Gate >= 90% and 0 PHI leaks).

## Development & Verification Commands
- Install dependencies: `pip install -r requirements.txt`
- Run 24-control guardrail suite: `pytest tests/test_guardrails_24.py -v`
- Run Red-Team CI & Go-Live Gate: `pytest tests/test_eval_gate.py -v`
- Start FastAPI backend: `uvicorn app.main:app --host 0.0.0.0 --port 8000`
- Start Streamlit Clinician UI: `streamlit run ui/streamlit_app.py --server.port 8501`
