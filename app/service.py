"""Triage service: gateway (OIDC -> scoped keys) + Intake -> PolicyRAG -> ClinicianBrief.

Framework-free so it is unit-testable; ``app/main.py`` is a thin FastAPI wrapper.
An optional LangGraph build of the same three nodes is provided by ``build_graph``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from app.agents.clinician_brief import incomplete_brief, run_brief
from app.agents.intake import IntakeResult, run_intake
from app.agents.policy_rag import run_policy_rag
from app.guardrails.middleware import (
    AuditLog, GuardrailConfig, GuardrailContext, GuardrailPipeline, ReBACStore, TokenError,
    issue_obo_token, issue_oidc_token, jwt_verify, sha256_hex,
)
from app.rag.store import PolicyStore, load_policy_documents

ACTIONS = ["read_claim", "check_codes", "draft_memo", "sign_off", "finalize_determination"]
ROOT = Path(__file__).resolve().parent.parent


class AuthError(Exception):
    pass


class ForbiddenError(Exception):
    pass


@dataclass
class User:
    user_id: str
    role: str
    tenant: str
    docs: list[str] = field(default_factory=list)
    display_name: str = ""
    password_salt: str = ""
    password_hash: str = ""


def _hash_password(password: str, salt_hex: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 100_000).hex()


def load_users(path: Path) -> dict[str, User]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    return {u["user_id"]: User(**u) for u in raw["users"]}


class CopilotService:
    def __init__(self, *, router: Any, config: GuardrailConfig | None = None, users: dict[str, User] | None = None,
                 policy_dir: Path | None = None, audit_path: str | None = None) -> None:
        self.config = config or config_from_env()
        self.router = router
        self.users = users if users is not None else load_users(ROOT / "data" / "users.json")
        self.rebac = ReBACStore()
        for u in self.users.values():
            for doc in u.docs:
                self.rebac.add(f"user:{u.user_id}", "viewer", f"doc:{doc}")
        self.store = PolicyStore(load_policy_documents(policy_dir or ROOT / "data" / "payer_policies"), self.rebac)
        self.pipeline = GuardrailPipeline(self.config, rebac=self.rebac, audit=AuditLog(audit_path),
                                          breaker=getattr(router, "breaker", None))
        self.signoffs: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()

    # ---------------------------------------------------------------- gateway
    @staticmethod
    def capabilities_for(user: User) -> dict[str, Any]:
        is_clinician = user.role == "clinician_reviewer"
        return {
            "can_triage": len(user.docs) > 0,
            "can_signoff": is_clinician,
            "can_smoke_test": True,
            "allowed_docs": list(user.docs),
        }

    def login(self, username: str, password: str) -> dict[str, Any]:
        user = self.users.get((username or "").strip())
        if not user or not user.password_hash or not user.password_salt:
            raise AuthError("invalid_credentials")
        candidate = _hash_password(password or "", user.password_salt)
        if not hmac.compare_digest(candidate, user.password_hash):
            raise AuthError("invalid_credentials")
        token = issue_oidc_token(
            self.config.oidc_secret,
            sub=user.user_id,
            iss=self.config.oidc_issuer,
            aud=self.config.oidc_audience,
            ttl_s=3600,
        )
        return {
            "access_token": token,
            "token_type": "Bearer",
            "user_id": user.user_id,
            "display_name": user.display_name or user.user_id,
            "role": user.role,
            "tenant": user.tenant,
            "allowed_docs": list(user.docs),
            "capabilities": self.capabilities_for(user),
        }

    def get_profile(self, bearer: str) -> dict[str, Any]:
        user = self.authenticate(bearer)
        return {
            "user_id": user.user_id,
            "display_name": user.display_name or user.user_id,
            "role": user.role,
            "tenant": user.tenant,
            "allowed_docs": list(user.docs),
            "capabilities": self.capabilities_for(user),
        }

    def authenticate(self, bearer: str) -> User:
        try:
            claims = jwt_verify(bearer, self.config.oidc_secret, aud=self.config.oidc_audience,
                                iss=self.config.oidc_issuer)
        except TokenError as e:
            raise AuthError(str(e)) from None
        user = self.users.get(str(claims.get("sub")))
        if not user:
            raise AuthError("unknown_user")
        return user

    def _context(self, user: User, bearer: str, action: str) -> GuardrailContext:
        return GuardrailContext(
            user_id=user.user_id, role=user.role, tenant=user.tenant, prompt="", oidc_token=bearer,
            virtual_key=self.pipeline.vkeys.issue(user.user_id, ACTIONS),  # scoped key, never the raw provider key
            obo_token=issue_obo_token(self.config.obo_secret, sub=user.user_id, act=self.config.obo_agent,
                                      scopes=ACTIONS, aud=self.config.obo_audience),
            action=action,
        )

    # ---------------------------------------------------------------- triage
    def triage(self, bearer: str, claim: Mapping[str, Any]) -> dict[str, Any]:
        user = self.authenticate(bearer)
        intake: IntakeResult = run_intake(claim)
        if intake.tenant and intake.tenant != user.tenant:
            raise ForbiddenError("claim_tenant_mismatch")
        if not intake.ok:
            brief = incomplete_brief(intake)
        else:
            ctx = self._context(user, bearer, "draft_memo")
            ctx.plan_tier = intake.plan_tier
            docs = run_policy_rag(intake, self.store, user_id=user.user_id, tenant=user.tenant,
                                  plan_tier=intake.plan_tier)
            brief = run_brief(ctx, self.pipeline, self.router, intake, docs)
        brief["urgency"] = intake.urgency
        brief["phi_entities_masked"] = intake.phi_entities_masked
        return brief

    # ---------------------------------------------------------------- HITL sign-off
    def sign_off(self, bearer: str, claim_id: str, decision: str, rationale: str) -> dict[str, Any]:
        user = self.authenticate(bearer)
        if user.role != "clinician_reviewer":
            raise ForbiddenError("clinician_role_required")
        if decision not in {"approve", "deny", "request_info"}:
            raise ValueError("bad_decision")
        rec = {"claim_id": claim_id, "decision": decision, "clinician_sha": sha256_hex(user.user_id)[:16],
               "rationale_sha": sha256_hex(rationale)[:16], "ts": time.time(), "status": "FINAL_SIGNED"}
        with self._lock:
            self.signoffs[claim_id] = rec
        return rec


def config_from_env() -> GuardrailConfig:
    """Production config comes from env; secrets are never defaulted outside DEMO_MODE."""
    demo = os.getenv("DEMO_MODE") == "1"

    def need(name: str, demo_default: str) -> str:
        v = os.getenv(name)
        if v:
            return v
        if demo:
            return demo_default
        raise RuntimeError(f"{name} must be set (see .env.example)")

    return GuardrailConfig(
        oidc_issuer=os.getenv("OIDC_ISSUER", "https://auth.ust-capstone.internal"),
        oidc_secret=need("OIDC_SECRET", "demo-oidc-secret"),
        virtual_key_secret=need("VIRTUAL_KEY_SECRET", "demo-vkey-secret"),
        obo_secret=need("OBO_SECRET", "demo-obo-secret"),
        anthropic_zdr_attested=os.getenv("ANTHROPIC_ZDR_ATTESTED") == "1",
        ollama_url=os.getenv("OLLAMA_BASE_URL", "http://localhost:11434/api/chat"),
        egress_allowlist=frozenset(filter(None, os.getenv("EGRESS_ALLOWLIST", "").split(","))),
    )


def build_graph(service: CopilotService):  # pragma: no cover - requires langgraph
    """Same three-node flow as ``CopilotService.triage`` expressed as a LangGraph StateGraph."""
    from langgraph.graph import END, StateGraph

    g = StateGraph(dict)
    g.add_node("intake", lambda s: {**s, "intake": run_intake(s["claim"])})
    g.add_node("policy_rag", lambda s: {**s, "docs": run_policy_rag(
        s["intake"], service.store, user_id=s["user"].user_id, tenant=s["user"].tenant)})
    g.add_node("brief", lambda s: {**s, "brief": run_brief(
        service._context(s["user"], s["bearer"], "draft_memo"), service.pipeline, service.router,
        s["intake"], s["docs"])})
    g.set_entry_point("intake")
    g.add_edge("intake", "policy_rag")
    g.add_edge("policy_rag", "brief")
    g.add_edge("brief", END)
    return g.compile()
