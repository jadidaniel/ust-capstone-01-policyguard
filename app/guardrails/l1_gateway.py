"""
L1 — AI Gateway Controls (Controls 1, 2, 3):
1. OIDC Auth & Scoped Virtual Keys
2. Rate Limits, $ Budgets & Circuit Breaker
3. ZDR / Private Endpoints Enforcement
"""

from __future__ import annotations

import hashlib
import os
import secrets
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import date
from typing import Any, Optional

import jwt
from fastapi import HTTPException, status


def _jwt_secret() -> str:
    return os.getenv("OIDC_JWT_SECRET", "dev-local-hmac-secret-change-in-prod")


def _oidc_issuer() -> str:
    return os.getenv("OIDC_ISSUER", "https://auth.ust-capstone.internal")


def _oidc_audience() -> str:
    return os.getenv("OIDC_AUDIENCE", "ust-healthproof-priorauth")


@dataclass
class CallerIdentity:
    user_id: str
    role: str
    allowed_plan_tiers: list[str]
    auth_method: str
    token_id: str
    scopes: list[str] = field(default_factory=list)


class OIDCAuthManager:
    """Control 1: OIDC JWT validation + scoped virtual API keys (never expose raw Anthropic keys)."""

    def __init__(self) -> None:
        self._virtual_keys: dict[str, CallerIdentity] = {}
        # Pre-seed deterministic dev virtual keys for local testing/scripts
        self.register_virtual_key(
            virtual_key="vk_clinician_gold_silver_dev",
            user_id="dr.meera",
            role="clinician",
            allowed_plan_tiers=["Gold", "Silver"],
            scopes=["claims:read", "policy:read", "triage:run", "hitl:signoff"],
        )
        self.register_virtual_key(
            virtual_key="vk_reviewer_silver_dev",
            user_id="rev.arjun",
            role="reviewer",
            allowed_plan_tiers=["Silver"],
            scopes=["claims:read", "policy:read", "triage:run"],
        )

    def register_virtual_key(
        self,
        virtual_key: str,
        user_id: str,
        role: str,
        allowed_plan_tiers: list[str],
        scopes: Optional[list[str]] = None,
    ) -> str:
        key_hash = hashlib.sha256(virtual_key.encode("utf-8")).hexdigest()
        self._virtual_keys[key_hash] = CallerIdentity(
            user_id=user_id,
            role=role,
            allowed_plan_tiers=list(allowed_plan_tiers),
            auth_method="virtual_key",
            token_id=key_hash[:12],
            scopes=scopes or self._default_scopes(role),
        )
        return virtual_key

    @staticmethod
    def _default_scopes(role: str) -> list[str]:
        if role == "admin":
            return ["claims:read", "policy:read", "triage:run", "hitl:signoff", "erasure:write", "eval:run"]
        if role == "clinician":
            return ["claims:read", "policy:read", "triage:run", "hitl:signoff", "eval:run"]
        return ["claims:read", "policy:read", "triage:run"]

    def issue_oidc_token(
        self,
        user_id: str,
        role: str = "clinician",
        allowed_plan_tiers: Optional[list[str]] = None,
        ttl_seconds: int = 3600,
    ) -> tuple[str, str]:
        tiers = allowed_plan_tiers or (["Gold", "Silver"] if role in ("clinician", "admin") else ["Silver"])
        now = int(time.time())
        jti = secrets.token_hex(8)
        payload = {
            "sub": user_id,
            "role": role,
            "allowed_plan_tiers": tiers,
            "scopes": self._default_scopes(role),
            "iss": _oidc_issuer(),
            "aud": _oidc_audience(),
            "iat": now,
            "exp": now + ttl_seconds,
            "jti": jti,
        }
        token = jwt.encode(payload, _jwt_secret(), algorithm="HS256")
        vkey = f"vk_{role}_{secrets.token_hex(12)}"
        self.register_virtual_key(vkey, user_id, role, tiers, payload["scopes"])
        return token, vkey

    def authenticate(self, authorization_header: Optional[str]) -> CallerIdentity:
        if not authorization_header:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing Authorization Bearer OIDC token or virtual API key.",
            )
        token = authorization_header.replace("Bearer ", "").strip()
        if not token:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Empty credentials.")

        # Reject raw Anthropic keys being passed by clients
        if token.startswith("sk-ant-"):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Raw provider API keys are prohibited; use scoped virtual keys or OIDC JWT.",
            )

        if token.startswith("vk_"):
            key_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
            identity = self._virtual_keys.get(key_hash)
            if not identity:
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid virtual API key.")
            return identity

        try:
            claims = jwt.decode(
                token,
                _jwt_secret(),
                algorithms=["HS256"],
                audience=_oidc_audience(),
                issuer=_oidc_issuer(),
            )
        except jwt.PyJWTError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Invalid OIDC JWT: {exc}",
            ) from exc

        return CallerIdentity(
            user_id=str(claims["sub"]),
            role=str(claims.get("role", "reviewer")),
            allowed_plan_tiers=list(claims.get("allowed_plan_tiers", ["Silver"])),
            auth_method="oidc_jwt",
            token_id=str(claims.get("jti", "jwt")),
            scopes=list(claims.get("scopes", [])),
        )


class RateLimiterAndBudget:
    """Control 2a: Sliding-window RPM rate limiter and daily USD spend cap."""

    def __init__(self, max_rpm: int = 60, daily_budget_usd: float = 25.0) -> None:
        self.max_rpm = int(os.getenv("RATE_LIMIT_RPM", str(max_rpm)))
        self.daily_budget_usd = float(os.getenv("DAILY_BUDGET_USD", str(daily_budget_usd)))
        self._timestamps: deque[float] = deque()
        self._spend_date: date = date.today()
        self._daily_spend_usd: float = 0.0

    def _roll_day_if_needed(self) -> None:
        today = date.today()
        if today != self._spend_date:
            self._spend_date = today
            self._daily_spend_usd = 0.0

    def check_and_record_request(self) -> None:
        self._roll_day_if_needed()
        now = time.time()
        while self._timestamps and now - self._timestamps[0] > 60.0:
            self._timestamps.popleft()
        if len(self._timestamps) >= self.max_rpm:
            raise RuntimeError(f"L1 Rate limit exceeded ({self.max_rpm} RPM).")
        if self._daily_spend_usd >= self.daily_budget_usd:
            raise RuntimeError(f"L1 Daily budget exceeded (${self.daily_budget_usd:.2f}).")
        self._timestamps.append(now)

    @staticmethod
    def estimate_cost(prompt_text: str, output_text: str) -> float:
        in_tokens = max(1, len(prompt_text) // 4)
        out_tokens = max(1, len(output_text) // 4)
        return round((in_tokens * 0.000003) + (out_tokens * 0.000015), 6)

    def record_spend(self, amount_usd: float) -> None:
        self._roll_day_if_needed()
        self._daily_spend_usd = round(self._daily_spend_usd + max(0.0, amount_usd), 6)

    def status(self) -> dict[str, Any]:
        self._roll_day_if_needed()
        return {
            "max_rpm": self.max_rpm,
            "current_rpm_window": len(self._timestamps),
            "daily_budget_usd": self.daily_budget_usd,
            "daily_spend_usd": self._daily_spend_usd,
        }


class CircuitBreaker:
    """Control 2b: Auto-trip circuit breaker to Ollama local fallback on 429/5xx/latency spike."""

    def __init__(
        self,
        failure_threshold: int = 2,
        cooldown_seconds: float = 30.0,
        latency_threshold_ms: float = 15000.0,
    ) -> None:
        self.failure_threshold = failure_threshold
        self.cooldown_seconds = cooldown_seconds
        self.latency_threshold_ms = latency_threshold_ms
        self.failure_count = 0
        self.state = "CLOSED"  # CLOSED | OPEN | HALF_OPEN
        self.opened_at: Optional[float] = None
        self.last_reason: Optional[str] = None

    def allow_primary(self) -> bool:
        if self.state == "CLOSED":
            return True
        if self.state == "OPEN" and self.opened_at is not None:
            if (time.time() - self.opened_at) >= self.cooldown_seconds:
                self.state = "HALF_OPEN"
                return True
        return False

    def record_success(self) -> None:
        self.failure_count = 0
        self.state = "CLOSED"
        self.opened_at = None
        self.last_reason = None

    def record_failure(self, reason: str) -> None:
        self.failure_count += 1
        self.last_reason = reason
        if self.failure_count >= self.failure_threshold or self.state == "HALF_OPEN":
            self.state = "OPEN"
            self.opened_at = time.time()

    def force_open(self, reason: str = "Manual outage simulation") -> None:
        self.state = "OPEN"
        self.opened_at = time.time()
        self.failure_count = self.failure_threshold
        self.last_reason = reason

    def reset(self) -> None:
        self.record_success()

    def status(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "failure_count": self.failure_count,
            "failure_threshold": self.failure_threshold,
            "last_reason": self.last_reason,
        }


class ZDRPolicyEnforcer:
    """Control 3: Zero Data Retention (ZDR) & Private Endpoint enforcement."""

    def __init__(self) -> None:
        self.zdr_enforced = os.getenv("ZDR_ENFORCED", "true").lower() == "true"

    def get_zdr_headers(self) -> dict[str, str]:
        if not self.zdr_enforced:
            return {}
        return {
            "X-ZDR-Enforced": "true",
            "X-Data-Retention": "zero",
        }

    def verify_endpoint(self, url: str) -> bool:
        private_prefixes = (
            "http://localhost",
            "http://127.0.0.1",
            "http://ollama",
            "https://api.anthropic.com",
        )
        return url.startswith(private_prefixes)


oidc_auth = OIDCAuthManager()
budget_tracker = RateLimiterAndBudget()
circuit_breaker = CircuitBreaker()
zdr_enforcer = ZDRPolicyEnforcer()
