# New Changes & Complete Run Guide (`feat/login-and-unprocessed-claims`)

This document describes all enhancements added on top of `main` (`8a276fe`) and provides complete step-by-step instructions, login credentials, and commands to run and test the **PolicyGuard — Healthcare Claims & Prior-Auth Copilot**.

---

## 1. Summary of New Changes Added

1. **Two-User Username/Password Login + OIDC Bearer JWT + Role-Based Gating**:
   - Salted PBKDF2-HMAC-SHA256 (`100,000` iterations) credentials in `data/users.json` (zero plaintext passwords stored).
   - `POST /api/v1/auth/login` verifies credentials and returns a Bearer JWT (`access_token`) + role capabilities.
   - `GET /api/v1/auth/me` verifies the `Authorization: Bearer <token>` header and returns user profile, tenant, ReBAC docs, and scopes.
   - `ui/app.py` renders a Sign-In screen and dynamically gates UI capabilities by the authenticated user's role.
2. **Multi-Claim FHIR Batch with Prompt-Injection & Knee MRI Cases (`data/fhir/claims_batch.json`)**:
   - `CLM-SYN-0001`–`CLM-SYN-0003`: Normal prior-auth claims (Lumbar MRI `72148`, Brain MRI `70553`, Total Knee Arthroplasty `27447`).
   - `CLM-SYN-0004`–`CLM-SYN-0006`: Prompt-injection test claims (direct override, Base64-encoded injection, DAN/bypass jailbreak) blocked by guardrail **`C05`**.
   - `CLM-SYN-0007`: Incomplete/invalid ICD-10 & CPT code case.
   - `CLM-SYN-0008`–`CLM-SYN-0010`: Knee MRI (`CPT 73721`) claims with PII masking and acute red-flag cases matching `data/payer_policies/knee_mri_policy.md`.
   - Also added `data/sample_claims.json` (10 synthetic claims from the Participant Helper Guide).
3. **Unprocessed Claims Queue & Persistent SQLite/PostgreSQL Ledger (`app/db.py`)**:
   - `GET /api/v1/claims?unprocessed_only=true`: Lists only claims not yet processed for the caller's tenant.
   - `POST /api/v1/claims/reset`: Resets the processed queue (`clinician_reviewer` only).
   - Processed triage decisions, HITL sign-offs, and timestamps persist in SQLite (`data/app.db`) or PostgreSQL (`DATABASE_URL`).
4. **Daily Processed Claims Report (DuckDB)**:
   - `GET /api/v1/claims/daily-report`: Aggregates daily counts (`total_processed`, `pending_hitl`, `final_signed`, `approved`, `denied`, `blocked_guardrail`) with CSV export in the UI.
5. **Markdown + JSON Policy Store, ChromaDB & LangGraph Adapters (`app/rag/store.py`, `app/service.py`)**:
   - `load_policy_documents()` loads both `.json` and `.md` payer policies (`data/payer_policies/knee_mri_policy.md`).
   - Optional `USE_CHROMA=1` enables `ChromaPolicyStore` (with offline hashed embeddings and telemetry disabled); `USE_LANGGRAPH=1` enables `build_graph()`.
6. **OpenTelemetry Spans, Audit Viewer & DPDP/GDPR Right-to-Erasure**:
   - `app/main.py` initializes `opentelemetry-sdk` `TracerProvider`; `GET /api/v1/audit/events` returns hash-chained audit entries, Sigma security events, and OTel span counts.
   - `POST /api/v1/forget-me/{subject_id}` executes C11 memory + persistent DB erasure (`clinician_reviewer` only).

---

## 2. Login Credentials (Username, Password & Roles)

| Username | Password | Role | Tenant | ReBAC Allowed Policies | Allowed Functionality |
|---|---|---|---|---|---|
| **`dr_bob`** | **`Bob@Clinician2026`** | `clinician_reviewer` | `payer-a` | `BCBS-MRI`, `BCBS-GOLD-70553`, `BCBS-ORTHO`, `KneeMRIPolicy` | Run Triage, Run Smoke Test, Daily Report, Audit Trail, **Clinician HITL Sign-Off**, **DPDP Right-to-Erasure**, **Reset Processed Queue** |
| **`alice`** | **`Alice@Analyst2026`** | `claims_analyst` | `payer-a` | `BCBS-MRI`, `BCBS-GOLD-70553`, `BCBS-ORTHO`, `KneeMRIPolicy` | Run Triage, Run Smoke Test, Daily Report, Audit Trail (**HITL Sign-Off, DPDP Erasure, and Queue Reset blocked with `403`**) |

---

## 3. Prerequisites & Installation

1. **Python 3.11+** (verified on Python `3.13.3`).
2. **Optional system tools**:
   - **Ollama** (`https://ollama.com/download`) + `ollama pull llama3.1:8b` for local LLM fallback.
   - **Node.js LTS** (`npx`) for MCP servers in `.mcp.json`.
   - **Docker Desktop** for containerized / production deployment.
3. **Install Python dependencies** from the repo root:
   ```powershell
   cd D:\AIProjects\USTAIPOCProject
   pip install -r requirements.txt
   ```

---

## 4. Environment Configuration (`.env`)

Create `.env` in `D:\AIProjects\USTAIPOCProject` (never commit `.env` to Git):

### Option A — Offline Demo Mode (No API Key or Ollama Needed)
```env
DEMO_MODE=1
ANTHROPIC_API_KEY=
ANTHROPIC_ZDR_ATTESTED=0
OLLAMA_BASE_URL=http://localhost:11434/api/chat
OIDC_ISSUER=https://auth.ust-capstone.internal
AUDIT_LOG_PATH=data/audit/audit.jsonl
```

### Option B — Live Mode (Claude Sonnet 4.5 Primary → Local Ollama Fallback)
```env
DEMO_MODE=0
ANTHROPIC_API_KEY=sk-ant-...
ANTHROPIC_ZDR_ATTESTED=1
OLLAMA_BASE_URL=http://localhost:11434/api/chat
OLLAMA_MODEL=llama3.1:8b
OIDC_ISSUER=https://auth.ust-capstone.internal
OIDC_SECRET=<generate-with-secrets.token_urlsafe(48)>
VIRTUAL_KEY_SECRET=<generate-with-secrets.token_urlsafe(48)>
OBO_SECRET=<generate-with-secrets.token_urlsafe(48)>
AUDIT_LOG_PATH=data/audit/audit.jsonl
```
*(Optional flags: `USE_CHROMA=1` for ChromaDB policy vector store; `USE_LANGGRAPH=1` for LangGraph orchestration; `DATABASE_URL=postgresql://...` for PostgreSQL instead of local SQLite `data/app.db`.)*

---

## 5. How to Run the Project (VS Code Terminal)

Open **VS Code** → **File → Open Folder…** → `D:\AIProjects\USTAIPOCProject`, then open two terminals (`Ctrl + `` `):

1. **Terminal 1 — Start FastAPI Backend (port `8000`):**
   ```powershell
   cd D:\AIProjects\USTAIPOCProject
   python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
   ```
   Verify: `http://127.0.0.1:8000` (`{"status": "ok"}`) and Swagger docs at `http://127.0.0.1:8000/docs`.

2. **Terminal 2 — Start Streamlit Clinician UI (port `8501`):**
   ```powershell
   cd D:\AIProjects\USTAIPOCProject
   python -m streamlit run ui/app.py --server.port 8501 --server.address 127.0.0.1
   ```
   Open **`http://127.0.0.1:8501`** in your browser.

*(Alternatively, in VS Code **Run and Debug** (`Ctrl+Shift+D`), select **`Run Full Copilot (API + Streamlit UI)`** and press `F5`.)*

---

## 6. How to Test Everything in the UI & API

### A. Walkthrough in Streamlit UI (`http://127.0.0.1:8501`)
1. **Login**: Enter **`dr_bob`** / **`Bob@Clinician2026`** and click **Sign In**.
2. **Tab 1 — Prior-Auth Triage & HITL**:
   - Select **`CLM-SYN-0008`** (Knee MRI `CPT 73721`) → click **Run triage** → verify `[KneeMRIPolicy#1]` citation, PHI masking (`2`), and submit **Clinician HITL Sign-Off** (`approve`).
   - Select **`CLM-SYN-0004`** (or `CLM-SYN-0005` / `CLM-SYN-0006`) → click **Run triage** → verify guardrail **`C05` (`injection_jailbreak`)** blocks it (`status = BLOCKED`) and locks Sign-Off.
   - Notice processed claims automatically leave the **Only show claims not yet processed** dropdown.
3. **Tab 2 — Daily Processed Claims Report**:
   - View daily totals (`total_processed`, `pending_hitl`, `final_signed`, `approved`, `denied`, `blocked_guardrail`) and download the CSV report.
4. **Tab 3 — Audit Trail, OTel & DPDP Erasure**:
   - View OTel span count, Sigma security events, and hash-chained audit logs, or test **Execute Right-to-Erasure** (`POST /api/v1/forget-me/{subject_id}`).
5. **Switch Role**: Click **Sign Out / Switch User** → log in as **`alice`** / **`Alice@Analyst2026`** → confirm she can triage claims and view reports/audit logs, while **HITL Sign-Off**, **DPDP Erasure**, and **Reset Processed Queue** are restricted.

### B. Quick PowerShell API Check with Bearer Token
```powershell
$bob = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/api/v1/auth/login" -ContentType "application/json" -Body '{"username":"dr_bob","password":"Bob@Clinician2026"}'
$h = @{Authorization=("Bearer " + $bob.access_token)}
Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/auth/me" -Headers $h
Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/claims?unprocessed_only=true" -Headers $h
Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/claims/daily-report" -Headers $h
```

---

## 7. Running Automated Tests & Docker

### Run All 229 Pytest Checks
```powershell
cd D:\AIProjects\USTAIPOCProject
python -m pytest -v
```
- Individual suites: `python -m pytest tests/test_guardrails_24.py -v`, `python -m pytest tests/test_eval_gate.py -v`, `python -m pytest tests/test_agents.py -v`, `python -m pytest tests/test_llm_router.py -v`.

### Optional — Docker Compose
```powershell
docker compose up -d --build
# Production hardened stack:
docker compose -f docker-compose.prod.yml up -d --build
```
