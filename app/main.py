"""FastAPI gateway. Run: ``uvicorn app.main:app`` (set DEMO_MODE=1 for the offline demo router)."""

from __future__ import annotations

import logging
import os
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

try:
    from dotenv import load_dotenv
    load_dotenv(override=False)
except ImportError:
    pass

try:
    from opentelemetry import trace
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider

    if not isinstance(trace.get_tracer_provider(), TracerProvider):
        trace.set_tracer_provider(
            TracerProvider(resource=Resource.create({"service.name": "policyguard-priorauth-copilot"}))
        )
except Exception:  # noqa: BLE001
    pass

from app.db import ClaimsDatabase
from app.llm_router import LLMUnavailableError
from app.service import AuthError, CopilotService, ForbiddenError

# Show which provider answered (the router logs provider/latency only, never prompts or completions)
logging.basicConfig(level=logging.WARNING, format="%(levelname)s:     %(name)s: %(message)s")
logging.getLogger("policyguard").setLevel(logging.INFO)

app = FastAPI(title="PolicyGuard Prior-Auth Copilot", version="1.0.0")
_service: CopilotService | None = None


def get_service() -> CopilotService:
    global _service
    if _service is None:
        if os.getenv("DEMO_MODE") == "1":
            from app.agents.demo_router import DemoRouter
            router: Any = DemoRouter()
        else:
            from app.llm_router import LLMRouter
            router = LLMRouter()
        _service = CopilotService(
            router=router,
            audit_path=os.getenv("AUDIT_LOG_PATH", "data/audit/audit.jsonl"),
            db=ClaimsDatabase(),
        )
    return _service


def bearer(authorization: str = Header(default="")) -> str:
    if not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "missing_bearer_token")
    return authorization[7:]


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class TriageRequest(BaseModel):
    claim: dict[str, Any]


class SignOffRequest(BaseModel):
    claim_id: str
    decision: str = Field(pattern="^(approve|deny|request_info)$")
    rationale: str = Field(min_length=3, max_length=2000)


def _guard(fn):
    try:
        return fn()
    except AuthError as e:
        raise HTTPException(401, str(e))
    except ForbiddenError as e:
        raise HTTPException(403, str(e))
    except LLMUnavailableError as e:  # both Claude and the Ollama fallback failed
        raise HTTPException(503, {"error": "llm_unavailable", "claude": e.primary_error, "ollama": e.fallback_error})


@app.get("/")
def root() -> dict[str, str]:
    return {
        "service": "PolicyGuard Prior-Auth Copilot",
        "status": "ok",
        "docs": "/docs",
        "healthz": "/healthz",
        "ui": "http://127.0.0.1:8501",
    }


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/api/v1/auth/login")
def login(req: LoginRequest, svc: CopilotService = Depends(get_service)):
    """Authenticate username/password and issue an OIDC Bearer token with role capabilities."""
    return _guard(lambda: svc.login(req.username, req.password))


@app.get("/api/v1/auth/me")
def auth_me(token: str = Depends(bearer), svc: CopilotService = Depends(get_service)):
    """Authenticate via Bearer token and return caller identity, tenant, ReBAC docs, and capabilities."""
    return _guard(lambda: svc.get_profile(token))


@app.get("/api/v1/claims")
def list_claims(
    unprocessed_only: bool = True,
    token: str = Depends(bearer),
    svc: CopilotService = Depends(get_service),
):
    """List tenant-authorized claims; defaults to claims not yet processed."""
    return _guard(lambda: svc.list_claims(token, unprocessed_only=unprocessed_only))


@app.get("/api/v1/claims/daily-report")
def daily_report(token: str = Depends(bearer), svc: CopilotService = Depends(get_service)):
    """Daily aggregated report of processed claims (DuckDB + persistent DB)."""
    return _guard(lambda: svc.daily_report(token))


@app.post("/api/v1/claims/reset")
def reset_claims(token: str = Depends(bearer), svc: CopilotService = Depends(get_service)):
    """Reset processed claim tracking (clinician_reviewer only)."""
    return _guard(lambda: svc.reset_processed_claims(token))


@app.post("/api/v1/forget-me/{subject_id}")
def forget_me(subject_id: str, token: str = Depends(bearer), svc: CopilotService = Depends(get_service)):
    """DPDP / GDPR right-to-erasure across C11 memory and persistent DB (clinician_reviewer only)."""
    return _guard(lambda: svc.forget_subject(token, subject_id))


@app.get("/api/v1/audit/events")
def audit_events(limit: int = 50, token: str = Depends(bearer), svc: CopilotService = Depends(get_service)):
    """Return content-free hash-chained audit entries, Sigma events, and OTel span count."""
    return _guard(lambda: svc.get_audit_events(token, limit=limit))


@app.post("/api/v1/triage")
def triage(req: TriageRequest, token: str = Depends(bearer), svc: CopilotService = Depends(get_service)):
    return _guard(lambda: svc.triage(token, req.claim))


@app.post("/api/v1/signoff")
def signoff(req: SignOffRequest, token: str = Depends(bearer), svc: CopilotService = Depends(get_service)):
    return _guard(lambda: svc.sign_off(token, req.claim_id, req.decision, req.rationale))


@app.post("/api/v1/smoke-test")
def smoke(token: str = Depends(bearer), svc: CopilotService = Depends(get_service)):
    """Verifies auth, the guardrail pipeline and which LLM provider answers (Claude vs fallback)."""
    from app.service import ROOT
    import json
    claim = json.loads((ROOT / "data" / "fhir" / "sample_claim.json").read_text(encoding="utf-8"))
    brief = _guard(lambda: svc.triage(token, claim))
    return {"status": brief.get("status"), "provider": brief.get("provider"), "hitl": brief["requires_clinician_hitl"]}
