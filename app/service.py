"""Triage service: gateway (OIDC -> scoped keys) + Intake -> PolicyRAG -> ClinicianBrief.

Framework-free so it is unit-testable; ``app/main.py`` is a thin FastAPI wrapper.
Supports optional SQLAlchemy/SQLite persistence (``ClaimsDatabase``), optional
``ChromaPolicyStore`` (``USE_CHROMA=1``), and optional LangGraph execution (``USE_LANGGRAPH=1``).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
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

ACTIONS = ["read_claim", "check_codes", "draft_memo", "sign_off", "finalize_determination", "memory_erasure"]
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


def load_claims_batch(path: Path | None = None) -> list[dict[str, Any]]:
    target = path or (ROOT / "data" / "fhir" / "claims_batch.json")
    if target.exists():
        data = json.loads(target.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return data
    fallback = ROOT / "data" / "fhir" / "sample_claim.json"
    if fallback.exists():
        return [json.loads(fallback.read_text(encoding="utf-8"))]
    return []


class CopilotService:
    def __init__(self, *, router: Any, config: GuardrailConfig | None = None, users: dict[str, User] | None = None,
                 policy_dir: Path | None = None, audit_path: str | None = None,
                 claims_path: Path | None = None, db: Any | None = None,
                 use_chroma: bool | None = None, use_langgraph: bool | None = None) -> None:
        self.config = config or config_from_env()
        self.router = router
        self.users = users if users is not None else load_users(ROOT / "data" / "users.json")
        self.rebac = ReBACStore()
        for u in self.users.values():
            for doc in u.docs:
                self.rebac.add(f"user:{u.user_id}", "viewer", f"doc:{doc}")

        docs = load_policy_documents(policy_dir or ROOT / "data" / "payer_policies")
        chroma_enabled = (os.getenv("USE_CHROMA") == "1") if use_chroma is None else use_chroma
        if chroma_enabled:
            from app.rag.store import ChromaPolicyStore
            self.store: PolicyStore = ChromaPolicyStore(docs, self.rebac, path=os.getenv("CHROMA_PERSIST_DIR", "./data/chroma"))
        else:
            self.store = PolicyStore(docs, self.rebac)

        self.pipeline = GuardrailPipeline(self.config, rebac=self.rebac, audit=AuditLog(audit_path),
                                          breaker=getattr(router, "breaker", None))
        self.claims_catalog: list[dict[str, Any]] = load_claims_batch(claims_path)
        self.db = db
        if self.db is not None:
            self.db.seed_claims(self.claims_catalog)

        self._use_langgraph = (os.getenv("USE_LANGGRAPH") == "1") if use_langgraph is None else use_langgraph
        self._graph = build_graph(self) if self._use_langgraph else None
        self.processed_claims: dict[str, dict[str, Any]] = {}
        self.signoffs: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()

    # ---------------------------------------------------------------- gateway
    @staticmethod
    def capabilities_for(user: User) -> dict[str, Any]:
        is_clinician = user.role == "clinician_reviewer"
        return {
            "can_triage": len(user.docs) > 0,
            "can_signoff": is_clinician,
            "can_erase": is_clinician,
            "can_reset_queue": is_clinician,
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
            virtual_key=self.pipeline.vkeys.issue(user.user_id, ACTIONS),
            obo_token=issue_obo_token(self.config.obo_secret, sub=user.user_id, act=self.config.obo_agent,
                                      scopes=ACTIONS, aud=self.config.obo_audience),
            action=action,
        )

    # ---------------------------------------------------------------- claims queue & daily report
    def list_claims(self, bearer: str, unprocessed_only: bool = True) -> dict[str, Any]:
        user = self.authenticate(bearer)
        if self.db is not None:
            tenant_claims = self.db.list_claims_for_tenant(user.tenant)
            processed_snapshot = self.db.get_processed_map(user.tenant)
        else:
            tenant_claims = [c for c in self.claims_catalog if c.get("payer") == user.tenant]
            with self._lock:
                processed_snapshot = {
                    cid: rec for cid, rec in self.processed_claims.items()
                    if rec.get("tenant", user.tenant) == user.tenant
                }

        unprocessed: list[dict[str, Any]] = []
        processed_history: list[dict[str, Any]] = []
        visible: list[dict[str, Any]] = []

        for raw in tenant_claims:
            cid = str(raw.get("id", "unknown"))
            proc = processed_snapshot.get(cid)
            annotated = dict(raw)
            if proc is None:
                annotated["processing_status"] = "UNPROCESSED"
                unprocessed.append(annotated)
                visible.append(annotated)
            else:
                annotated["processing_status"] = proc["status"]
                processed_history.append(proc)
                if not unprocessed_only:
                    visible.append(annotated)

        return {
            "tenant": user.tenant,
            "unprocessed_count": len(unprocessed),
            "processed_count": len(processed_history),
            "claims": visible,
            "processed_history": processed_history,
        }

    def daily_report(self, bearer: str) -> dict[str, Any]:
        user = self.authenticate(bearer)
        if self.db is not None:
            rows = self.db.daily_report(user.tenant)
        else:
            with self._lock:
                items = [r for r in self.processed_claims.values() if r.get("tenant", user.tenant) == user.tenant]
            by_date: dict[str, dict[str, Any]] = {}
            for r in items:
                d = r.get("processed_date") or datetime.fromtimestamp(r["ts"], tz=timezone.utc).strftime("%Y-%m-%d")
                agg = by_date.setdefault(
                    d,
                    {
                        "date": d,
                        "total_processed": 0,
                        "pending_hitl": 0,
                        "final_signed": 0,
                        "approved": 0,
                        "denied": 0,
                        "blocked_guardrail": 0,
                    },
                )
                agg["total_processed"] += 1
                if r["status"] == "PENDING_CLINICIAN_SIGNOFF":
                    agg["pending_hitl"] += 1
                elif r["status"] == "FINAL_SIGNED":
                    agg["final_signed"] += 1
                elif r["status"] == "BLOCKED":
                    agg["blocked_guardrail"] += 1
                if r.get("decision") == "approve":
                    agg["approved"] += 1
                elif r.get("decision") == "deny":
                    agg["denied"] += 1
            rows = sorted(by_date.values(), key=lambda x: x["date"], reverse=True)
        return {"tenant": user.tenant, "days": rows}

    def reset_processed_claims(self, bearer: str) -> dict[str, Any]:
        user = self.authenticate(bearer)
        if user.role != "clinician_reviewer":
            raise ForbiddenError("clinician_role_required")
        with self._lock:
            cleared = len(self.processed_claims)
            self.processed_claims.clear()
            self.signoffs.clear()
        if self.db is not None:
            cleared = max(cleared, self.db.reset_processed(user.tenant))
        return {"reset": True, "cleared_count": cleared}

    def forget_subject(self, bearer: str, subject_id: str) -> dict[str, Any]:
        """DPDP / GDPR right-to-erasure (C11 memory + persistent DB ledger)."""
        user = self.authenticate(bearer)
        if user.role != "clinician_reviewer":
            raise ForbiddenError("clinician_role_required")
        ctx = self._context(user, bearer, "memory_erasure")
        mem_erased = self.pipeline.erase_subject(subject_id, ctx)
        db_erased = self.db.erase_subject(subject_id) if self.db is not None else 0
        with self._lock:
            to_drop = [
                cid for cid, rec in self.processed_claims.items()
                if cid == subject_id or rec.get("subject_id") == subject_id
            ]
            for cid in to_drop:
                self.processed_claims.pop(cid, None)
                self.signoffs.pop(cid, None)
        return {
            "erased": True,
            "subject_id": subject_id,
            "memory_entries_erased": mem_erased,
            "db_records_erased": db_erased + len(to_drop),
        }

    def get_audit_events(self, bearer: str, limit: int = 50) -> dict[str, Any]:
        self.authenticate(bearer)
        entries = list(self.pipeline.audit.entries[-limit:])
        entries.reverse()
        sec_events = list(self.pipeline.telemetry.events[-limit:])
        sec_events.reverse()
        return {
            "audit_entries": entries,
            "security_events": sec_events,
            "otel_spans_recorded": len(self.pipeline.telemetry.spans),
        }

    # ---------------------------------------------------------------- triage
    def triage(self, bearer: str, claim: Mapping[str, Any]) -> dict[str, Any]:
        user = self.authenticate(bearer)
        intake: IntakeResult = run_intake(claim)
        if intake.tenant and intake.tenant != user.tenant:
            raise ForbiddenError("claim_tenant_mismatch")
        if not intake.ok:
            brief = incomplete_brief(intake)
        elif self._graph is not None:
            out_state = self._graph.invoke({"claim": claim, "user": user, "bearer": bearer, "intake": intake})
            brief = out_state["brief"]
        else:
            ctx = self._context(user, bearer, "draft_memo")
            ctx.plan_tier = intake.plan_tier
            docs = run_policy_rag(intake, self.store, user_id=user.user_id, tenant=user.tenant,
                                  plan_tier=intake.plan_tier)
            brief = run_brief(ctx, self.pipeline, self.router, intake, docs)
        brief["urgency"] = intake.urgency
        brief["phi_entities_masked"] = intake.phi_entities_masked

        now_ts = time.time()
        proc_date = datetime.fromtimestamp(now_ts, tz=timezone.utc).strftime("%Y-%m-%d")
        rec = {
            "claim_id": intake.claim_id,
            "tenant": user.tenant,
            "subject_id": intake.subject_id,
            "processed_date": proc_date,
            "status": brief.get("status", "PROCESSED"),
            "recommendation": brief.get("recommendation"),
            "decision": None,
            "blocked_by": brief.get("blocked_by"),
            "processed_by_sha": sha256_hex(user.user_id)[:16],
            "ts": now_ts,
        }
        with self._lock:
            self.processed_claims[intake.claim_id] = rec
        if self.db is not None:
            self.db.record_processed(
                claim_id=intake.claim_id,
                tenant=user.tenant,
                subject_id=intake.subject_id,
                status=rec["status"],
                recommendation=rec["recommendation"],
                blocked_by=rec["blocked_by"],
                processed_by_sha=rec["processed_by_sha"],
                ts=now_ts,
            )
        return brief

    # ---------------------------------------------------------------- HITL sign-off
    def sign_off(self, bearer: str, claim_id: str, decision: str, rationale: str) -> dict[str, Any]:
        user = self.authenticate(bearer)
        if user.role != "clinician_reviewer":
            raise ForbiddenError("clinician_role_required")
        if decision not in {"approve", "deny", "request_info"}:
            raise ValueError("bad_decision")
        now_ts = time.time()
        c_sha = sha256_hex(user.user_id)[:16]
        r_sha = sha256_hex(rationale)[:16]
        rec = {"claim_id": claim_id, "decision": decision, "clinician_sha": c_sha,
               "rationale_sha": r_sha, "ts": now_ts, "status": "FINAL_SIGNED"}
        with self._lock:
            self.signoffs[claim_id] = rec
            if claim_id in self.processed_claims:
                self.processed_claims[claim_id]["status"] = "FINAL_SIGNED"
                self.processed_claims[claim_id]["decision"] = decision
        if self.db is not None:
            self.db.record_signoff(
                claim_id=claim_id,
                decision=decision,
                clinician_sha=c_sha,
                rationale_sha=r_sha,
                ts=now_ts,
            )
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
    g.add_node("intake", lambda s: {**s, "intake": s.get("intake") or run_intake(s["claim"])})
    g.add_node("policy_rag", lambda s: {**s, "docs": run_policy_rag(
        s["intake"], service.store, user_id=s["user"].user_id, tenant=s["user"].tenant,
        plan_tier=s["intake"].plan_tier)})
    g.add_node("brief", lambda s: {**s, "brief": run_brief(
        service._context(s["user"], s["bearer"], "draft_memo"), service.pipeline, service.router,
        s["intake"], s["docs"])})
    g.set_entry_point("intake")
    g.add_edge("intake", "policy_rag")
    g.add_edge("policy_rag", "brief")
    g.add_edge("brief", END)
    return g.compile()
