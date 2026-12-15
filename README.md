# ust-capstone-01-policyguard
Project 01: Healthcare Claims & Prior-Authorization Triage Copilot (Team PolicyGuard)

Multi-agent copilot: **IntakeValidator -> PolicyRAG (ReBAC) -> ClinicianBrief**, all LLM calls through
`app/llm_router.py` (Claude primary, Ollama fallback), wrapped by the 24-control guardrail pipeline
(`app/guardrails/middleware.py`). Drafts only: every memo requires clinician sign-off.

## Layout
- `app/agents/` intake, policy_rag, clinician_brief (+ `demo_router.py`, offline demo only)
- `app/rag/store.py` ReBAC-first policy store (Chroma adapter optional)
- `app/service.py` gateway + pipeline; `app/main.py` FastAPI (`/healthz`, `/api/v1/triage|signoff|smoke-test`)
- `ui/app.py` Streamlit clinician HITL dashboard
- `.claude/` skills, subagents, slash command `/triage-claim`, hooks; `.mcp.json` pinned MCP servers
- `scripts/` hook scripts (`check_no_phi.py`, `emit_otel_audit.py`), `mint_demo_token.py`
- `data/` synthetic claims, policies, users only

## Run (demo, offline)
```
DEMO_MODE=1 uvicorn app.main:app
TOKEN=$(DEMO_MODE=1 python scripts/mint_demo_token.py alice)
curl -X POST localhost:8000/api/v1/smoke-test -H "Authorization: Bearer $TOKEN"
streamlit run ui/app.py
```
Prod: copy `.env.example` to `.env.prod`, fill secrets, then
`pytest tests/test_guardrails_24.py tests/test_eval_gate.py -v && docker compose -f docker-compose.prod.yml up -d --build`
(put TLS certs in `nginx/certs/`).
