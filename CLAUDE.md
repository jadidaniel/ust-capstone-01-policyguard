# PolicyGuard — Healthcare Claims & Prior-Auth Copilot

Multi-agent copilot that ingests anonymized/pseudonymized claim bundles, checks medical
necessity against payer policy PDFs via ReBAC-protected RAG, flags missing ICD-10/CPT codes,
and drafts a grounded determination memo for mandatory clinician HITL sign-off.

## Project layout
- `app/` — FastAPI backend; `app/llm_router.py` is the single LLM entry point
- `app/agents/` — agent implementations
- `app/guardrails/` — PII redaction, ReBAC, grounding and output checks
- `data/` — synthetic/pseudonymized sample data and policy PDFs only
- `tests/` — pytest suite
- `ui/` — Streamlit front end

## STRICT SECURITY RULES (non-negotiable)

### 1. Never log real PII or secrets
- Never write real PII/PHI (names, DOB, addresses, phone, email, member/patient IDs, SSN,
  passport, driver's license, card numbers, patient records) to logs, stdout, error
  messages, test fixtures, or committed files.
- Use only synthetic or pseudonymized data. Log opaque pseudonymous IDs, never raw values.
- Pass all log and trace output through the redaction helpers in `app/guardrails/`.
- Never log API keys, tokens or credentials. Load secrets only from environment variables
  (via `python-dotenv`). `.env` is git-ignored and never committed. Keep a `.env.example`
  with placeholder values only.
- Never put prompts or completions containing claim content in logs unless redacted.

### 2. All LLM calls go through `app/llm_router.py`
- Claude (Anthropic) is the primary provider; local Ollama `llama3.1:8b` is the automatic
  fallback on failure, timeout or air-gapped operation.
- No module may import `anthropic` or call Ollama/HTTP LLM endpoints directly. Agents and
  services call the router only.
- The router applies input redaction before any call and output guardrails after it.
- Fallback events are logged (provider, reason, latency), never payloads.

### 3. Pytest before every commit
- Run `pytest` and make sure it passes before every commit. Do not commit with failing or
  skipped-to-hide tests.
- Add or update tests for every behavior change, including guardrail and router fallback paths.
- Before committing, check the diff for secrets or real PII.

### 3b. Spec-mandated rules (UST Project 01)
- Run `pytest tests/test_guardrails_24.py` before every commit (all 24 controls, C01-C24).
- Clinical denials MUST set `requires_clinician_hitl = True`; never auto-deny a patient claim.
- Every medical policy claim in output must cite `[PolicyDoc#Page]` (e.g. `[BCBS-MRI#3]`).
- Pin MCP servers to exact versions and never put credentials in `.mcp.json` URLs (guardrail C15).

### 4. Human-in-the-loop
- The system only drafts determination memos. A clinician must sign off before any
  determination is final. Never auto-approve or auto-deny.
- Memos must be grounded in retrieved policy text with citations; if grounding is missing,
  say so rather than guessing.

### 5. Access control
- All RAG retrieval is ReBAC-protected. Never bypass authorization checks, even in tests
  or demos.

## Commands
- Install: `pip install -r requirements.txt`
- API: `uvicorn app.main:app --reload`
- UI: `streamlit run ui/app.py`
- Tests: `pytest`
