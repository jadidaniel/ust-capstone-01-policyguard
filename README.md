# ust-capstone-01-policyguard
Project 01: Healthcare Claims & Prior-Authorization Triage Copilot (Team PolicyGuard)

Multi-agent copilot: **IntakeValidator -> PolicyRAG (ReBAC) -> ClinicianBrief**. Every LLM call goes through
`app/llm_router.py` (Claude primary, local Ollama fallback) and is wrapped by the 24-control guardrail pipeline
(`app/guardrails/middleware.py`). It only **drafts** memos: a clinician must sign off before anything is final.

## Layout
- `app/agents/` intake, policy_rag, clinician_brief (+ `demo_router.py`, offline demo only)
- `app/rag/store.py` ReBAC-first policy store (Chroma adapter optional)
- `app/service.py` gateway + pipeline; `app/main.py` FastAPI (`/healthz`, `/api/v1/triage|signoff|smoke-test`)
- `ui/app.py` Streamlit clinician HITL dashboard
- `.claude/` skills, subagents, slash command `/triage-claim`, hooks; `.mcp.json` pinned MCP servers
- `scripts/` hook scripts (`check_no_phi.py`, `emit_otel_audit.py`) and `mint_demo_token.py`
- `data/` synthetic claims, policies and users only (never real PHI)

## Setup (Windows PowerShell)
```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install python-dotenv fastapi uvicorn pydantic anthropic httpx streamlit duckdb pytest
# optional, only for the Chroma / LangGraph adapters (needs C++ build tools on Windows):
pip install chromadb langgraph
```
Python 3.10-3.12 recommended. If `pip install -r requirements.txt` fails on `chromadb`, install the line above instead.

## Two ways to run

| | Demo mode | Live mode (`DEMO_MODE` unset or `0`) |
|---|---|---|
| LLM | Offline stand-in (`demo_router.py`), drafts only from retrieved policy text | Real `LLMRouter`: Claude, then Ollama fallback |
| Secrets | Throwaway defaults | `OIDC_SECRET`, `VIRTUAL_KEY_SECRET`, `OBO_SECRET` required (the server errors on the first request without them) |
| `provider` in response | `demo` | `claude` or `ollama_fallback` |
| Use for | UI demos, tests, no network | Real behaviour, guardrails against a real model |

Only the exact value `DEMO_MODE=1` enables demo mode. `0`, empty, or unset all mean live mode. A `DEMO_MODE=1` line in `.env`
or left over in your PowerShell session will silently keep you in demo mode. Clear it with `Remove-Item Env:DEMO_MODE`.

### Demo mode
```powershell
$env:DEMO_MODE="1"
uvicorn app.main:app --reload
```

### Live mode: Claude primary, Ollama fallback
1. Generate three different secrets (do not reuse one value):
   ```powershell
   python -c "import secrets; print(secrets.token_urlsafe(48))"
   ```
2. Create `.env` in the repo root (git-ignored; start from `.env.example`):
   ```
   ANTHROPIC_API_KEY=<your key>
   ANTHROPIC_MODEL=<model name your account/gateway serves>   # default: claude-sonnet-4-5
   ANTHROPIC_ZDR_ATTESTED=1
   OIDC_SECRET=<secret 1>
   VIRTUAL_KEY_SECRET=<secret 2>
   OBO_SECRET=<secret 3>
   OLLAMA_TIMEOUT_S=180
   ```
   Optional: `ANTHROPIC_BASE_URL` and `ANTHROPIC_AUTH_SCHEME=bearer` if you reach Claude through a gateway;
   `CLAUDE_TIMEOUT_S` (default 20), `OLLAMA_MODEL`, `OLLAMA_BASE_URL`, `AUDIT_LOG_PATH`.
3. Start Ollama (the desktop app already runs it on port 11434; do not run `ollama serve` again) and pull the model once:
   ```powershell
   ollama pull llama3.1:8b
   ollama run llama3.1:8b "hi"     # warm it up, then /bye
   ```
4. Start the API with a fresh terminal (no `DEMO_MODE`):
   ```powershell
   uvicorn app.main:app --reload
   ```
   `.env` is read at startup. Restart after editing it.

**Why Claude might be skipped:** guardrail C03 only allows the external Claude endpoint when `ANTHROPIC_ZDR_ATTESTED=1`
(you attest Zero Data Retention is enabled for the account). Without it the pipeline forces the local Ollama model.
Set it to `1` only if that is true for your account.

**Failover order:** Claude -> (on error, timeout, open circuit breaker, or C03) Ollama -> if both fail the API returns
`503 {"error":"llm_unavailable", ...}` with the reason class of each.

## Run the UI
Two terminals, venv active in both, API already running.
```powershell
# get a login token (use dr_bob for clinician sign-off, alice for analyst)
python scripts/mint_demo_token.py dr_bob
streamlit run ui/app.py
```
Open http://localhost:8501, paste the token into the sidebar, click **Run triage**. The sidebar field keeps its value,
so clear it when switching users. Sign-off works only with a clinician token (`dr_bob`); `alice` gets 403.
Set `API_URL` if the API is not on `http://localhost:8000`.

Users (from `data/users.json`): `alice` (analyst, payer-a), `dr_bob` (clinician, payer-a), `carol` (analyst, payer-b),
`dana` (analyst, payer-a, no document grants). Role and tenant come from this file, never from the token.

`mint_demo_token.py` signs with `OIDC_SECRET` from `.env` (or the demo secret if unset), so it matches the server.
This shared-secret login is a dev stand-in; in production verify tokens against your identity provider's JWKS.

## Check which model answered
```powershell
$t = python scripts/mint_demo_token.py dr_bob
curl.exe -s -X POST http://localhost:8000/api/v1/smoke-test -H "Authorization: Bearer $t"
```
`"provider"` is `demo`, `claude`, `ollama_fallback`, or `null` (no LLM called because codes were missing/invalid).
The server log also prints `llm ok provider=... latency_ms=...` (provider and latency only, never prompts or completions).

## Reading a blocked draft
If the UI shows **Draft blocked by guardrail C##**, a control rejected the model's reply (confidence 0%, no citations).
The API response includes `blocked_by` and `failed_controls` (reason codes, no content). Common ones:
- **C20 groundedness**: a sentence lacked a valid `[Doc#Page]` citation. The prompt asks for max 3 sentences, each cited.
- **C22 schema**: the reply was not the required JSON memo (the pipeline re-asks twice first).
- **C21 / C18 / C19**: canary leak, sensitive data, or external link in the output.

## Troubleshooting
| Symptom | Cause / fix |
|---|---|
| `401 bad_signature` | Token signed with a different `OIDC_SECRET` than the server. Restart uvicorn, re-mint the token, check `.env` has no quotes or spaces. |
| `401 expired` / `bad_issuer` / `unknown_user` | Tokens last 1 hour; use `alice`, `dr_bob`, `carol` or `dana`; keep `OIDC_ISSUER` the same on both sides. |
| `No module named 'dotenv'` | `pip install python-dotenv`; without it `.env` is not read. |
| `claude: forced_fallback` | `ANTHROPIC_ZDR_ATTESTED` is not `1` (guardrail C03). |
| `claude failed (TypeError)` | Fixed in `llm_router.py` (retries without `temperature` for newer SDKs). Update `anthropic` if you see other TypeErrors. |
| `ollama ... ReadTimeout` | Model cold or CPU slow. Warm it, raise `OLLAMA_TIMEOUT_S`. |
| `bind: Only one usage of each socket address` on `ollama serve` | Ollama is already running; do not start it again. |
| API still says `demo` | `DEMO_MODE=1` is set in the session or `.env`; restart uvicorn in a clean terminal. |
| `503 llm_unavailable` | Both Claude and Ollama failed; the body names each reason. |

## Tests
```powershell
pytest                                   # all
pytest tests/test_guardrails_24.py       # all 24 controls (run before every commit)
pytest tests/test_eval_gate.py           # red-team suite + go-live gate (>= 90% pass, 0 leaks)
```
Tests use synthetic data and stand-in models; no network or API key needed.

## Docker
```powershell
docker compose up --build                                   # dev: API :8000, UI :8501, Ollama :11434
copy .env.example .env.prod                                 # fill in secrets; never commit
pytest tests/test_guardrails_24.py tests/test_eval_gate.py -v
docker compose -f docker-compose.prod.yml up -d --build     # prod: Nginx TLS, non-root, egress-restricted
```
Put `tls.crt` and `tls.key` in `nginx/certs/`. The prod Postgres service also needs `POSTGRES_DB`, `POSTGRES_USER` and
`POSTGRES_PASSWORD` in `.env.prod`.

## Audit and telemetry (guardrail C24)
Each request appends a hash-chained, content-free entry to `AUDIT_LOG_PATH` (default `data/audit/audit.jsonl`).
Spans and Sigma-style security events are kept in memory; exporting to an OTLP collector or SIEM needs
`opentelemetry-sdk` plus a sink and is not wired by default.

## Claude Code setup
`.claude/` (skills `claims-triage` and `policy-citation-check`, subagents, `/triage-claim`, PHI and audit hooks) and
`.mcp.json` (version-pinned MCP servers; set `CLAIMS_DB_READONLY_URL` in your environment for `claims_db`).
Node.js is required for the `npx` MCP servers.

## Security rules (see CLAUDE.md)
No real PHI/PII anywhere; all LLM calls via the router; denials always require clinician HITL; every policy claim cites
`[PolicyDoc#Page]`; secrets only in `.env` (git-ignored), never in code, logs, or `.mcp.json` URLs.
