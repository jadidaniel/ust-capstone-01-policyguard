"""LLM router: Claude primary, local Ollama fallback.

This is the ONLY module allowed to talk to an LLM provider (see CLAUDE.md).
Agents and services call ``LLMRouter.complete`` / ``complete`` and get back an
``LLMResponse`` that says which provider actually answered.

Security notes
--------------
* The API key is read from ``ANTHROPIC_API_KEY`` and is never logged.
* Prompts and completions are never logged. Only provider, model, latency and
  the *class name* of any error are logged, because exception messages from
  HTTP/SDK clients can echo request content.
* Callers are expected to have run input guardrails (PII redaction etc.,
  see ``app/guardrails/middleware.py``) before calling the router.
"""

from __future__ import annotations

import json
import logging
import os
import time
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

try:  # python-dotenv is optional at import time; env vars still work without it
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:  # pragma: no cover
    pass

logger = logging.getLogger("policyguard.llm_router")

PROVIDER_CLAUDE = "claude"
PROVIDER_OLLAMA = "ollama_fallback"

DEFAULT_CLAUDE_MODEL = "claude-sonnet-4-5"
DEFAULT_OLLAMA_URL = "http://localhost:11434/api/chat"
DEFAULT_OLLAMA_MODEL = "llama3.1:8b"

Message = Mapping[str, str]


class CircuitBreaker:
    """Trips to the local Ollama fallback on 429/5xx, repeated failures or latency spikes."""

    def __init__(
        self,
        failure_threshold: int = 3,
        reset_after_s: float = 30.0,
        latency_ms_threshold: int = 15_000,
        clock: Any = time.monotonic,
    ) -> None:
        self.failure_threshold = failure_threshold
        self.reset_after_s = reset_after_s
        self.latency_ms_threshold = latency_ms_threshold
        self._clock = clock
        self._failures = 0
        self._slow = 0
        self._opened_at: float | None = None
        self._probing = False

    @property
    def state(self) -> str:
        if self._opened_at is None:
            return "closed"
        if self._clock() - self._opened_at >= self.reset_after_s:
            return "half_open"
        return "open"

    def allow(self) -> bool:
        st = self.state
        if st == "closed":
            return True
        if st == "half_open" and not self._probing:
            self._probing = True  # let exactly one probe request through
            return True
        return False

    def _trip(self) -> None:
        self._opened_at = self._clock()
        self._probing = False

    def record_success(self, latency_ms: int) -> None:
        if latency_ms > self.latency_ms_threshold:
            self._slow += 1
            if self._slow >= self.failure_threshold:
                self._trip()
            return
        self._failures = self._slow = 0
        self._opened_at = None
        self._probing = False

    def record_failure(self, status_code: int | None = None) -> None:
        self._failures += 1
        if status_code == 429 or (status_code is not None and status_code >= 500) or (
            self._failures >= self.failure_threshold or self.state == "half_open"
        ):
            self._trip()


class LLMUnavailableError(RuntimeError):
    """Raised when neither Claude nor Ollama could produce an answer."""

    def __init__(self, primary_error: str, fallback_error: str) -> None:
        super().__init__(
            f"All LLM providers failed (claude: {primary_error}; ollama: {fallback_error})"
        )
        self.primary_error = primary_error
        self.fallback_error = fallback_error


@dataclass(frozen=True)
class RouterConfig:
    claude_model: str = DEFAULT_CLAUDE_MODEL
    ollama_url: str = DEFAULT_OLLAMA_URL
    ollama_model: str = DEFAULT_OLLAMA_MODEL
    claude_timeout_s: float = 20.0
    ollama_timeout_s: float = 30.0
    max_tokens: int = 1024
    temperature: float = 0.0
    # Extra headers sent to Anthropic, e.g. Zero-Data-Retention attestation headers
    # agreed with the provider (guardrail C03). JSON object in ANTHROPIC_EXTRA_HEADERS.
    extra_headers: tuple[tuple[str, str], ...] = ()
    # Anthropic-compatible proxy / gateway (e.g. https://llmproxy.ustrnd.com). None = api.anthropic.com
    anthropic_base_url: str | None = None
    # "x-api-key" (Anthropic native) or "bearer" (Authorization: Bearer <key>, common for gateways)
    auth_scheme: str = "x-api-key"

    @classmethod
    def from_env(cls) -> "RouterConfig":
        return cls(
            claude_model=os.getenv("ANTHROPIC_MODEL", DEFAULT_CLAUDE_MODEL),
            ollama_url=os.getenv("OLLAMA_BASE_URL") or os.getenv("OLLAMA_URL", DEFAULT_OLLAMA_URL),
            ollama_model=os.getenv("OLLAMA_MODEL", DEFAULT_OLLAMA_MODEL),
            claude_timeout_s=float(os.getenv("CLAUDE_TIMEOUT_S", "20")),
            ollama_timeout_s=float(os.getenv("OLLAMA_TIMEOUT_S", "30")),
            max_tokens=int(os.getenv("LLM_MAX_TOKENS", "1024")),
            temperature=float(os.getenv("LLM_TEMPERATURE", "0")),
            extra_headers=tuple(json.loads(os.getenv("ANTHROPIC_EXTRA_HEADERS", "{}")).items()),
            anthropic_base_url=(os.getenv("ANTHROPIC_BASE_URL") or "").strip().rstrip("/") or None,
            auth_scheme=os.getenv("ANTHROPIC_AUTH_SCHEME", "x-api-key").strip().lower(),
        )


@dataclass(frozen=True)
class LLMResponse:
    text: str
    provider: str  # "claude" or "ollama"
    model: str
    latency_ms: int
    used_fallback: bool
    fallback_reason: str | None = None  # error class name / reason, never content
    usage: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Shape used by the capstone spec: provider / model / text / fallback_reason."""
        d: dict[str, Any] = {"provider": self.provider, "model": self.model, "text": self.text}
        if self.fallback_reason:
            d["fallback_reason"] = self.fallback_reason
        return d


class LLMRouter:
    """Call Claude first; on any API/network/timeout error fall back to Ollama."""

    def __init__(
        self,
        config: RouterConfig | None = None,
        *,
        api_key: str | None = None,
        anthropic_client: Any | None = None,
        http_client: Any | None = None,
        breaker: CircuitBreaker | None = None,
    ) -> None:
        self.config = config or RouterConfig.from_env()
        self.breaker = breaker or CircuitBreaker()
        self._api_key = api_key if api_key is not None else os.getenv("ANTHROPIC_API_KEY")
        self._anthropic_client = anthropic_client
        self._http_client = http_client

    # ------------------------------------------------------------------ public
    def complete(
        self,
        messages: Sequence[Message],
        *,
        system: str | None = None,
        max_tokens: int | None = None,
        temperature: float | None = None,
        force_fallback: bool = False,
    ) -> LLMResponse:
        """Return a completion and report which provider produced it.

        ``force_fallback`` skips Claude entirely (e.g. guardrail C03 when the
        external endpoint is not ZDR-attested). An open circuit breaker does too.
        """
        msgs = _validate_messages(messages)
        max_tokens = max_tokens or self.config.max_tokens
        temperature = self.config.temperature if temperature is None else temperature

        started = time.monotonic()
        if force_fallback:
            primary_reason = "forced_fallback"
        elif not self.breaker.allow():
            primary_reason = "circuit_open"
        else:
            try:
                text, usage = self._call_claude(msgs, system, max_tokens, temperature)
                resp = LLMResponse(
                    text=text,
                    provider=PROVIDER_CLAUDE,
                    model=self.config.claude_model,
                    latency_ms=_ms_since(started),
                    used_fallback=False,
                    usage=usage,
                )
                self.breaker.record_success(resp.latency_ms)
                logger.info("llm ok provider=claude latency_ms=%d", resp.latency_ms)
                return resp
            except Exception as exc:  # noqa: BLE001 - any API/network/timeout error triggers failover
                primary_reason = _reason(exc)
                self.breaker.record_failure(getattr(exc, "status_code", None))
                logger.warning("claude failed (%s); falling back to ollama", primary_reason)

        fb_started = time.monotonic()
        try:
            text, usage = self._call_ollama(msgs, system, max_tokens, temperature)
        except Exception as exc:  # noqa: BLE001
            fallback_reason = _reason(exc)
            logger.error("ollama fallback failed (%s)", fallback_reason)
            raise LLMUnavailableError(primary_reason, fallback_reason) from None

        resp = LLMResponse(
            text=text,
            provider=PROVIDER_OLLAMA,
            model=self.config.ollama_model,
            latency_ms=_ms_since(fb_started),
            used_fallback=True,
            fallback_reason=primary_reason,
            usage=usage,
        )
        logger.info("llm ok provider=ollama latency_ms=%d", resp.latency_ms)
        return resp

    # --------------------------------------------------------------- providers
    def _get_anthropic_client(self) -> Any:
        if self._anthropic_client is None:
            if not self._api_key:
                raise RuntimeError("no_api_key")
            import anthropic  # lazy so air-gapped installs without the SDK still work

            kwargs: dict[str, Any] = {
                "timeout": self.config.claude_timeout_s,
                "max_retries": 0,  # fail fast; the fallback is our retry strategy
            }
            if self.config.anthropic_base_url:
                kwargs["base_url"] = self.config.anthropic_base_url
            if self.config.auth_scheme == "bearer":
                kwargs["auth_token"] = self._api_key  # sent as Authorization: Bearer
                kwargs["api_key"] = None
            else:
                kwargs["api_key"] = self._api_key
            self._anthropic_client = anthropic.Anthropic(**kwargs)
        return self._anthropic_client

    def _call_claude(
        self,
        msgs: list[dict[str, str]],
        system: str | None,
        max_tokens: int,
        temperature: float,
    ) -> tuple[str, dict[str, int]]:
        client = self._get_anthropic_client()
        kwargs: dict[str, Any] = {
            "model": self.config.claude_model,
            "max_tokens": max_tokens,
            "temperature": temperature,
            "messages": msgs,
        }
        if system:
            kwargs["system"] = system
        if self.config.extra_headers:
            kwargs["extra_headers"] = dict(self.config.extra_headers)
        try:
            resp = client.messages.create(**kwargs)
        except TypeError as exc:
            # Newer Anthropic SDKs/models no longer accept `temperature`; retry once without it.
            if "temperature" not in str(exc):
                raise
            kwargs.pop("temperature", None)
            resp = client.messages.create(**kwargs)

        text = "".join(
            getattr(block, "text", "")
            for block in getattr(resp, "content", [])
            if getattr(block, "type", "text") == "text"
        ).strip()
        if not text:
            raise RuntimeError("empty_response")
        usage_obj = getattr(resp, "usage", None)
        usage = {
            "input_tokens": int(getattr(usage_obj, "input_tokens", 0) or 0),
            "output_tokens": int(getattr(usage_obj, "output_tokens", 0) or 0),
        }
        return text, usage

    def _call_ollama(
        self,
        msgs: list[dict[str, str]],
        system: str | None,
        max_tokens: int,
        temperature: float,
    ) -> tuple[str, dict[str, int]]:
        chat = ([{"role": "system", "content": system}] if system else []) + msgs
        payload = {
            "model": self.config.ollama_model,
            "messages": chat,
            "stream": False,
            "options": {"temperature": temperature, "num_predict": max_tokens},
        }
        client = self._http_client
        owns_client = client is None
        if owns_client:
            import httpx

            client = httpx.Client(timeout=self.config.ollama_timeout_s)
        try:
            r = client.post(self.config.ollama_url, json=payload)
            r.raise_for_status()
            data = r.json()
        finally:
            if owns_client:
                client.close()

        text = ((data.get("message") or {}).get("content") or "").strip()
        if not text:
            raise RuntimeError("empty_response")
        usage = {
            "input_tokens": int(data.get("prompt_eval_count", 0) or 0),
            "output_tokens": int(data.get("eval_count", 0) or 0),
        }
        return text, usage


# ------------------------------------------------------------------- helpers
def _validate_messages(messages: Sequence[Message]) -> list[dict[str, str]]:
    if not messages:
        raise ValueError("messages must not be empty")
    out: list[dict[str, str]] = []
    for m in messages:
        role, content = m.get("role"), m.get("content")
        if role not in ("user", "assistant"):
            raise ValueError("message role must be 'user' or 'assistant' (pass system separately)")
        if not isinstance(content, str) or not content.strip():
            raise ValueError("message content must be a non-empty string")
        out.append({"role": role, "content": content})
    return out


def _reason(exc: BaseException) -> str:
    """Safe, content-free description of an error (class name only)."""
    msg = str(exc)
    if type(exc) is RuntimeError and msg in ("no_api_key", "empty_response"):
        return msg
    return type(exc).__name__


def _ms_since(started: float) -> int:
    return int((time.monotonic() - started) * 1000)


_default_router: LLMRouter | None = None


def complete(messages: Sequence[Message], **kwargs: Any) -> LLMResponse:
    """Module-level convenience wrapper around a lazily created default router."""
    global _default_router
    if _default_router is None:
        _default_router = LLMRouter()
    return _default_router.complete(messages, **kwargs)
