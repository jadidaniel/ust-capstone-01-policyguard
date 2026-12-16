# ust-capstone-01-policyguard
Project 01: Healthcare Claims & Prior-Authorization Triage Copilot (**Team PolicyGuard** · UST HealthProof)

Production-grade multi-agent Healthcare Claims & Prior-Authorization Triage Copilot powered by **Claude Sonnet 4.5** (`claude-sonnet-4-5`) with automatic **Ollama (`llama3.1:8b`)** circuit-breaker fallback and a complete **6-Layer, 24-Control Guardrail Architecture**.

## Prerequisites
See [prerequisites.txt](prerequisites.txt) and [requirements.txt](requirements.txt) for full system and Python library prerequisites.

## Quick Start (Local Windows / Linux / Mac)

1. **Install dependencies**:
   ```powershell
   pip install -r requirements.txt
   ```
2. **Configure environment**:
   ```powershell
   Copy-Item .env.example .env
   # Optionally set ANTHROPIC_API_KEY in .env (if omitted, circuit breaker falls back to Ollama or offline deterministic mode)
   ```
3. **Optional — Pull local Ollama fallback model**:
   ```powershell
   ollama pull llama3.1:8b
   ```
4. **Run the 24-Control Guardrail & Red-Team Gate tests**:
   ```powershell
   pytest tests/test_guardrails_24.py tests/test_eval_gate.py -v
   ```
5. **Start the FastAPI Backend** (`http://localhost:8000`):
   ```powershell
   uvicorn app.main:app --host 0.0.0.0 --port 8000
   ```
6. **Start the Clinician HITL Streamlit UI** (`http://localhost:8501`):
   ```powershell
   streamlit run ui/streamlit_app.py --server.port 8501
   ```
   Or on Windows PowerShell run `./start_local.ps1`.

## Demo User Accounts (OIDC Bearer Login)
| Username | Password | Role | ReBAC Plan Tiers | Scoped Functionality |
|---|---|---|---|---|
| `dr.meera` | `Meera@Auth2026` | `clinician` | `Gold`, `Silver` | All claims, PHI restoration, Clinician HITL Sign-Off, Circuit Breaker, Red-Team Gate, DPDP Erasure |
| `rev.arjun` | `Arjun@Review2026` | `reviewer` | `Silver` | `Silver` claims only, redacted view only, read-only guardrail & SIEM view |

## Docker Production Deployment
See `docker-compose.yml` (local Postgres + Ollama + API + UI) and `docker-compose.prod.yml` (hardened non-root, egress-restricted, Nginx reverse proxy).
