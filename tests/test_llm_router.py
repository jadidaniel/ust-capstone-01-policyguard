"""Tests for app/llm_router.py (Claude primary -> Ollama fallback + circuit breaker). No network."""

from __future__ import annotations

import pytest

from app.llm_router import CircuitBreaker, LLMRouter, LLMUnavailableError, RouterConfig

MSGS = [{"role": "user", "content": "Summarise the policy."}]


class _Block:
    type = "text"

    def __init__(self, text):
        self.text = text


class _Usage:
    input_tokens, output_tokens = 11, 7


class _Resp:
    def __init__(self, text):
        self.content = [_Block(text)]
        self.usage = _Usage()


class HTTPError(Exception):
    def __init__(self, status_code):
        super().__init__(f"http {status_code}")
        self.status_code = status_code


class FakeAnthropic:
    def __init__(self, text="claude answer", exc=None):
        self.calls, self._text, self._exc = [], text, exc
        self.messages = self

    def create(self, **kw):
        self.calls.append(kw)
        if self._exc:
            raise self._exc
        return _Resp(self._text)


class FakeHTTPResponse:
    def __init__(self, data, status=200):
        self._data, self.status = data, status

    def raise_for_status(self):
        if self.status >= 400:
            raise RuntimeError(f"http {self.status}")

    def json(self):
        return self._data


class FakeHTTP:
    def __init__(self, data=None, exc=None, status=200):
        self.calls, self._data, self._exc, self._status = [], data, exc, status

    def post(self, url, json=None):
        self.calls.append((url, json))
        if self._exc:
            raise self._exc
        return FakeHTTPResponse(self._data, self._status)


OLLAMA_OK = {"message": {"content": "ollama answer"}, "prompt_eval_count": 5, "eval_count": 3}


def router(anthropic=None, http=None, key="sk-test-not-real", **kw):
    return LLMRouter(RouterConfig(), api_key=key, anthropic_client=anthropic, http_client=http, **kw)


def test_claude_primary_used_when_healthy():
    a, h = FakeAnthropic(), FakeHTTP(OLLAMA_OK)
    r = router(a, h).complete(MSGS, system="sys")
    assert (r.provider, r.model, r.used_fallback) == ("claude", "claude-sonnet-4-5", False)
    assert r.text == "claude answer" and r.usage == {"input_tokens": 11, "output_tokens": 7}
    assert a.calls[0]["system"] == "sys" and h.calls == []
    assert r.to_dict() == {"provider": "claude", "model": "claude-sonnet-4-5", "text": "claude answer"}


@pytest.mark.parametrize("exc", [TimeoutError("t"), ConnectionError("c"), OSError("n"), ValueError("api"), HTTPError(500)])
def test_any_claude_error_falls_back_to_ollama(exc):
    h = FakeHTTP(OLLAMA_OK)
    r = router(FakeAnthropic(exc=exc), h).complete(MSGS, system="sys")
    assert r.provider == "ollama_fallback" and r.used_fallback and r.text == "ollama answer"
    assert r.fallback_reason == type(exc).__name__
    assert r.to_dict()["fallback_reason"] == type(exc).__name__
    url, payload = h.calls[0]
    assert url == "http://localhost:11434/api/chat"
    assert payload["stream"] is False and payload["model"] == "llama3.1:8b"
    assert payload["messages"][0] == {"role": "system", "content": "sys"}


def test_missing_api_key_goes_straight_to_ollama():
    r = router(None, FakeHTTP(OLLAMA_OK), key="").complete(MSGS)
    assert r.provider == "ollama_fallback" and r.fallback_reason == "no_api_key"


def test_empty_claude_response_falls_back():
    r = router(FakeAnthropic(text="   "), FakeHTTP(OLLAMA_OK)).complete(MSGS)
    assert r.provider == "ollama_fallback" and r.fallback_reason == "empty_response"


def test_force_fallback_skips_claude_entirely():
    a, h = FakeAnthropic(), FakeHTTP(OLLAMA_OK)
    r = router(a, h).complete(MSGS, force_fallback=True)
    assert r.provider == "ollama_fallback" and r.fallback_reason == "forced_fallback" and a.calls == []


def test_circuit_breaker_trips_on_429_then_skips_claude_until_reset():
    t = [0.0]
    br = CircuitBreaker(failure_threshold=3, reset_after_s=30, clock=lambda: t[0])
    a, h = FakeAnthropic(exc=HTTPError(429)), FakeHTTP(OLLAMA_OK)
    r = router(a, h, breaker=br)
    assert r.complete(MSGS).fallback_reason == "HTTPError" and br.state == "open"
    second = r.complete(MSGS)
    assert second.fallback_reason == "circuit_open" and len(a.calls) == 1  # Claude not called again
    t[0] = 31  # half-open probe succeeds -> closed
    a._exc = None
    assert r.complete(MSGS).provider == "claude" and br.state == "closed"


def test_breaker_trips_after_repeated_generic_failures():
    br = CircuitBreaker(failure_threshold=3)
    r = router(FakeAnthropic(exc=TimeoutError()), FakeHTTP(OLLAMA_OK), breaker=br)
    for _ in range(3):
        r.complete(MSGS)
    assert br.state == "open"


def test_zdr_extra_headers_are_sent_to_anthropic():
    a = FakeAnthropic()
    cfg = RouterConfig(extra_headers=(("x-zdr-attested", "true"),))
    LLMRouter(cfg, api_key="sk-test", anthropic_client=a).complete(MSGS)
    assert a.calls[0]["extra_headers"] == {"x-zdr-attested": "true"}


def test_config_reads_spec_env_names(monkeypatch):
    # hermetic: a developer's .env (loaded at import) must not change the expected defaults
    for var in ("ANTHROPIC_MODEL", "OLLAMA_MODEL", "OLLAMA_URL", "ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_SCHEME"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://ollama:11434/api/chat")
    monkeypatch.setenv("ANTHROPIC_EXTRA_HEADERS", '{"x-zdr": "1"}')
    cfg = RouterConfig.from_env()
    assert cfg.ollama_url == "http://ollama:11434/api/chat" and cfg.extra_headers == (("x-zdr", "1"),)
    assert cfg.claude_model == "claude-sonnet-4-5" and cfg.ollama_model == "llama3.1:8b"


def test_both_providers_failing_raises_without_leaking_content():
    with pytest.raises(LLMUnavailableError) as ei:
        router(FakeAnthropic(exc=TimeoutError("secret prompt text")), FakeHTTP(exc=ConnectionError("x"))).complete(MSGS)
    assert "secret prompt text" not in str(ei.value)
    assert ei.value.primary_error == "TimeoutError" and ei.value.fallback_error == "ConnectionError"


def test_ollama_http_error_and_empty_body_are_failures():
    with pytest.raises(LLMUnavailableError):
        router(FakeAnthropic(exc=TimeoutError()), FakeHTTP(OLLAMA_OK, status=500)).complete(MSGS)
    with pytest.raises(LLMUnavailableError):
        router(FakeAnthropic(exc=TimeoutError()), FakeHTTP({"message": {"content": ""}})).complete(MSGS)


@pytest.mark.parametrize(
    "bad",
    [[], [{"role": "system", "content": "x"}], [{"role": "user", "content": ""}], [{"role": "user"}]],
)
def test_message_validation(bad):
    with pytest.raises(ValueError):
        router(FakeAnthropic(), FakeHTTP(OLLAMA_OK)).complete(bad)


class _SpyAnthropicModule:
    """Stands in for the `anthropic` package to capture client construction args."""

    captured: dict = {}

    class Anthropic:
        def __init__(self, **kw):
            _SpyAnthropicModule.captured = kw
            self.messages = FakeAnthropic()


@pytest.mark.parametrize(
    "scheme, expect",
    [("x-api-key", {"api_key": "proxy-key"}), ("bearer", {"auth_token": "proxy-key", "api_key": None})],
)
def test_proxy_base_url_and_auth_scheme(monkeypatch, scheme, expect):
    import sys

    monkeypatch.setitem(sys.modules, "anthropic", _SpyAnthropicModule)
    cfg = RouterConfig(anthropic_base_url="https://llmproxy.ustrnd.com", auth_scheme=scheme)
    r = LLMRouter(cfg, api_key="proxy-key", http_client=FakeHTTP(OLLAMA_OK)).complete(MSGS)
    cap = _SpyAnthropicModule.captured
    assert r.provider == "claude" and cap["base_url"] == "https://llmproxy.ustrnd.com"
    assert all(cap[k] == v for k, v in expect.items())


def test_default_has_no_base_url_override(monkeypatch):
    import sys

    monkeypatch.setitem(sys.modules, "anthropic", _SpyAnthropicModule)
    LLMRouter(RouterConfig(), api_key="k", http_client=FakeHTTP(OLLAMA_OK)).complete(MSGS)
    assert "base_url" not in _SpyAnthropicModule.captured


def test_config_reads_proxy_env(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "https://llmproxy.ustrnd.com/")
    monkeypatch.setenv("ANTHROPIC_AUTH_SCHEME", "Bearer")
    cfg = RouterConfig.from_env()
    assert cfg.anthropic_base_url == "https://llmproxy.ustrnd.com" and cfg.auth_scheme == "bearer"


def test_claude_retries_without_temperature_when_sdk_rejects_it():
    from types import SimpleNamespace

    from app.llm_router import LLMRouter, RouterConfig

    calls = []

    class Msgs:
        def create(self, **kw):
            calls.append(set(kw))
            if "temperature" in kw:
                raise TypeError("Messages.create() got an unexpected keyword argument 'temperature'")
            return SimpleNamespace(content=[SimpleNamespace(type="text", text="ok")],
                                   usage=SimpleNamespace(input_tokens=1, output_tokens=1))

    client = SimpleNamespace(messages=Msgs())
    r = LLMRouter(RouterConfig(), anthropic_client=client)
    resp = r.complete([{"role": "user", "content": "hi"}])
    assert resp.provider == "claude" and resp.text == "ok"
    assert "temperature" in calls[0] and "temperature" not in calls[1]
