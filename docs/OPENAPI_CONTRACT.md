# OpenAPI Contract (Contract-First Specification)

Base URL: `http://localhost:8000`

## Endpoints
| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/healthz` | Public | Liveness & readiness check (DB, policy index, Circuit Breaker state) |
| `POST` | `/api/v1/auth/login` | Public | Authenticates username/password (`dr.meera` / `rev.arjun`) and issues Bearer JWT + Virtual Key |
| `GET` | `/api/v1/auth/me` | Bearer OIDC / Virtual Key | Returns authenticated user profile, role, ReBAC plan tiers, and scopes |
| `POST` | `/api/v1/auth/token` | Public (Dev Issuer) | Issues OIDC-compatible JWT + scoped Virtual Key for automated tests |
| `GET` | `/api/v1/claims` | Bearer OIDC / Virtual Key | Lists synthetic claims scoped by caller ReBAC `allowed_plan_tiers` |
| `POST` | `/api/v1/triage` | Bearer OIDC / Virtual Key | Runs 6-layer guardrails + 3-agent LangGraph pipeline on a claim |
| `POST` | `/api/v1/smoke-test` | Bearer OIDC / Virtual Key | Runs end-to-end health + guardrail + router smoke verification |
| `GET` | `/api/v1/determinations` | Bearer OIDC / Virtual Key | Lists drafted determinations scoped by caller ReBAC `allowed_plan_tiers` |
| `POST` | `/api/v1/determinations/{claim_id}/signoff` | Bearer OIDC (Clinician/Admin) | Clinician HITL Approve / Deny / Escalate sign-off |
| `POST` | `/api/v1/forget-me/{subject_id}` | Bearer OIDC (Clinician/Admin) | DPDP/GDPR Right-to-Erasure across PII vault, memory, and determinations |
| `GET` | `/api/v1/guardrails/status` | Bearer OIDC / Virtual Key | Live status of all 24 controls, circuit breaker, budget, and MCP pins |
| `POST` | `/api/v1/circuit-breaker/simulate` | Bearer OIDC (Clinician/Admin) | Trips or resets L1 circuit breaker |
| `GET` | `/api/v1/audit/events` | Bearer OIDC / Virtual Key | Recent sanitized SIEM audit events (zero raw PHI) |
| `POST` | `/api/v1/eval/redteam` | Bearer OIDC (Clinician/Admin) | Executes Red-Team probes and computes Go-Live Gate status |
