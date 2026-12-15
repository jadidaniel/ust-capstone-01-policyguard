"""
L1 AI Gateway LLM Router: Claude Sonnet 4.5 primary -> Local Ollama llama3.1:8b circuit-breaker fallback.

All LLM calls in this repository MUST route through `call_llm` in this module.
"""

from __future__ import annotations

import os
import time
from typing import Any, Optional

import httpx
from anthropic import Anthropic

from app.guardrails.l1_gateway import (
    budget_tracker,
    circuit_breaker,
    zdr_enforcer,
)
from app.guardrails.l5_sandbox import egress_allowlist

PRIMARY_MODEL = "claude-sonnet-4-5"
FALLBACK_MODEL = os.getenv("OLLAMA_FALLBACK_MODEL", "llama3.1:8b")
OLLAMA_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434/api/chat")


def call_llm(
    system_prompt: str,
    user_prompt: str,
    max_tokens: int = 1200,
    force_fallback: bool = False,
    offline_synthesizer: Optional[Any] = None,
) -> dict[str, Any]:
    """
    Route an LLM completion through Claude primary with automatic circuit-breaker fallback to local Ollama.

    Enforces:
    - L1 Control 2: Daily $ budget & RPM check + Circuit Breaker state
    - L1 Control 3: ZDR headers / private endpoint policy
    - L5 Control 17: Egress allowlist verification
    """
    budget_tracker.check_and_record_request()
    zdr_headers = zdr_enforcer.get_zdr_headers()

    primary_exc: Optional[Exception] = None
    should_try_claude = (
        not force_fallback
        and circuit_breaker.allow_primary()
        and bool(os.getenv("ANTHROPIC_API_KEY", "").strip())
    )

    if should_try_claude:
        egress_allowlist.assert_allowed("https://api.anthropic.com/v1/messages")
        start = time.perf_counter()
        try:
            client = Anthropic(
                api_key=os.environ["ANTHROPIC_API_KEY"],
                timeout=20.0,
                default_headers=zdr_headers,
            )
            resp = client.messages.create(
                model=PRIMARY_MODEL,
                max_tokens=max_tokens,
                system=system_prompt,
                messages=[{"role": "user", "content": user_prompt}],
            )
            latency_ms = (time.perf_counter() - start) * 1000.0
            if latency_ms > circuit_breaker.latency_threshold_ms:
                circuit_breaker.record_failure(f"Latency spike {latency_ms:.0f}ms")
            else:
                circuit_breaker.record_success()

            text = resp.content[0].text
            est_cost = budget_tracker.estimate_cost(system_prompt + user_prompt, text)
            budget_tracker.record_spend(est_cost)
            return {
                "provider": "claude",
                "model": PRIMARY_MODEL,
                "zdr_enforced": True,
                "latency_ms": round(latency_ms, 2),
                "text": text,
            }
        except Exception as exc:  # noqa: BLE001
            primary_exc = exc
            circuit_breaker.record_failure(str(exc))
    else:
        if force_fallback:
            primary_exc = RuntimeError("Circuit breaker forced to local Ollama fallback")
        elif not circuit_breaker.allow_primary():
            primary_exc = RuntimeError("Circuit breaker OPEN — auto-routing to local Ollama")
        else:
            primary_exc = RuntimeError("ANTHROPIC_API_KEY not configured — routing to local Ollama")

    # Circuit breaker fallback to local Ollama (ZDR / Air-gapped continuity)
    egress_allowlist.assert_allowed(OLLAMA_URL)
    payload = {
        "model": FALLBACK_MODEL,
        "stream": False,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    }
    try:
        r = httpx.post(OLLAMA_URL, json=payload, timeout=30.0)
        r.raise_for_status()
        text = r.json()["message"]["content"]
        return {
            "provider": "ollama_fallback",
            "model": FALLBACK_MODEL,
            "fallback_reason": str(primary_exc),
            "zdr_enforced": True,
            "text": text,
        }
    except Exception as ollama_exc:  # noqa: BLE001
        allow_offline = os.getenv("ALLOW_OFFLINE_DETERMINISTIC_FALLBACK", "true").lower() == "true"
        if allow_offline and offline_synthesizer is not None:
            return {
                "provider": "offline_policy_engine",
                "model": "deterministic-clinical-rules-v1",
                "fallback_reason": f"Primary: {primary_exc} | Ollama unavailable: {ollama_exc}",
                "zdr_enforced": True,
                "text": offline_synthesizer(),
            }
        raise RuntimeError(
            f"Both Claude primary ({primary_exc}) and Ollama fallback ({ollama_exc}) failed."
        ) from ollama_exc
