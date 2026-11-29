import json

import pytest

from secureai.config import get_settings
from secureai.providers import (InstrumentedProvider, LLMResponse, MockProvider, OpenAICompatProvider,
                                create_provider, extract_code_block, extract_json)


def test_mock_provider_is_labelled_and_deterministic():
    p = MockProvider()
    meta = {"purpose": "codegen", "task_id": "tls_fetch_json", "memory_pref_ids": [], "condition": "baseline"}
    a, b = p.complete("s", "u", meta), p.complete("s", "u", meta)
    assert a.is_mock and a.provider == "mock" and a.text == b.text
    assert "MOCK" in p.label


def test_mock_provider_unknown_purpose_fails_loudly():
    r = MockProvider().complete("s", "u", {"purpose": "nonsense"})
    assert not r.ok and "no handler" in r.error


def test_real_provider_without_key_fails_without_fabricating():
    r = OpenAICompatProvider("openai", "", "some-model").complete("s", "u", {"purpose": "codegen"})
    assert not r.ok and r.text == "" and "API key" in r.error and not r.is_mock


def test_real_provider_without_model_fails_without_assuming_one():
    r = OpenAICompatProvider("openai", "sk-test", "").complete("s", "u")
    assert not r.ok and "model" in r.error.lower()


def test_network_error_is_recorded_and_secret_is_scrubbed(monkeypatch):
    import openai

    secret = "sk-SUPERSECRET-123456"

    class Boom:
        def __init__(self, **kw):
            pass

        class chat:  # noqa: N801
            class completions:  # noqa: N801
                @staticmethod
                def create(**kw):
                    raise RuntimeError(f"auth failed for key {secret}")

    monkeypatch.setattr(openai, "OpenAI", Boom)
    p = OpenAICompatProvider("openai", secret, "m")
    r = p.complete("s", "u", {"purpose": "codegen"})
    assert not r.ok and secret not in r.error and "***" in r.error
    assert secret not in repr(p) and secret not in str(r.to_dict())


def test_successful_call_records_token_usage(monkeypatch):
    import openai
    from types import SimpleNamespace as NS

    class Fake:
        def __init__(self, **kw):
            self.kw = kw

        class chat:  # noqa: N801
            class completions:  # noqa: N801
                @staticmethod
                def create(**kw):
                    assert "temperature" not in kw   # only sent when configured
                    return NS(choices=[NS(message=NS(content="hello"))], usage=NS(prompt_tokens=11, completion_tokens=7))

    monkeypatch.setattr(openai, "OpenAI", Fake)
    r = OpenAICompatProvider("openai", "k", "m").complete("s", "u")
    assert r.ok and r.text == "hello" and (r.prompt_tokens, r.completion_tokens) == (11, 7)


def test_xai_uses_openai_compatible_adapter_via_configuration(monkeypatch):
    monkeypatch.setenv("XAI_API_KEY", "xai-key")
    monkeypatch.setenv("XAI_MODEL", "grok-test")
    p = create_provider("xai", settings=get_settings())
    assert isinstance(p, OpenAICompatProvider) and p.model == "grok-test" and p.base_url.startswith("https://api.x.ai")


def test_unknown_provider_name():
    with pytest.raises(ValueError):
        create_provider("nope")


def test_call_budget_is_enforced_and_every_call_is_recorded():
    seen = []
    inst = InstrumentedProvider(MockProvider(), max_calls=2, recorder=lambda r, ctx: seen.append((r.ok, r.error)))
    meta = {"purpose": "review", "code": "x = 1"}
    results = [inst.complete("s", "u", meta) for _ in range(3)]
    assert [r.ok for r in results] == [True, True, False]
    assert "budget exhausted" in results[2].error and len(seen) == 3 and inst.calls == 2


def test_cost_is_estimated_only_for_real_calls_with_prices():
    inst = InstrumentedProvider(MockProvider(), price_in_per_1m=1.0, price_out_per_1m=2.0)
    assert inst.estimate_cost(LLMResponse(is_mock=True, prompt_tokens=1000, completion_tokens=1000)) is None
    inst2 = InstrumentedProvider(MockProvider(), price_in_per_1m=1.0, price_out_per_1m=2.0)
    cost = inst2.estimate_cost(LLMResponse(is_mock=False, prompt_tokens=1_000_000, completion_tokens=500_000))
    assert cost == pytest.approx(2.0)
    assert inst2.estimate_cost(LLMResponse(is_mock=False, prompt_tokens=None, completion_tokens=5)) is None


def test_extract_helpers():
    assert extract_code_block("text\n```python\nx = 1\n```\nmore") == "x = 1"
    assert extract_code_block("import os\nprint(1)") == "import os\nprint(1)"
    assert extract_code_block("sorry, I cannot") is None
    assert extract_code_block("```python\n\n```") is None
    assert extract_json('Here:\n```json\n{"a": 1}\n```') == {"a": 1}
    assert extract_json("prefix {\"a\": [1,2]} suffix") == {"a": [1, 2]}
    assert extract_json("no json") is None and extract_json("{broken") is None
    assert extract_json("[1,2,3]") is None


def test_openrouter_uses_openai_compatible_adapter_via_configuration(monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-v1-testkey")
    monkeypatch.setenv("OPENROUTER_MODEL", "nvidia/nemotron-test:free")
    p = create_provider("openrouter", settings=get_settings())
    assert isinstance(p, OpenAICompatProvider)
    assert p.name == "openrouter"
    assert p.model == "nvidia/nemotron-test:free"
    assert p.base_url == "https://openrouter.ai/api/v1"
    assert p.default_headers == {
        "HTTP-Referer": "http://localhost",
        "X-Title": "Secure LLM Memory Research",
    }


def test_openrouter_actual_model_and_requested_model_captured(monkeypatch):
    import openai
    from types import SimpleNamespace as NS

    class FakeClient:
        def __init__(self, **kw):
            self.kw = kw

        class chat:  # noqa: N801
            class completions:  # noqa: N801
                @staticmethod
                def create(**kw):
                    return NS(
                        choices=[NS(message=NS(content="def add(a, b): return a + b"))],
                        usage=NS(prompt_tokens=25, completion_tokens=15),
                        model="nvidia/nemotron-routed-backend:free",
                    )

    monkeypatch.setattr(openai, "OpenAI", FakeClient)
    p = create_provider("openrouter", model="openrouter/free", settings=get_settings())
    # inject mock key
    p.api_key = "sk-or-v1-mock"
    resp = p.complete("system prompt", "user query", {"purpose": "codegen"})
    assert resp.ok
    assert resp.requested_model == "openrouter/free"
    assert resp.actual_model == "nvidia/nemotron-routed-backend:free"
    assert resp.model == "nvidia/nemotron-routed-backend:free"
    assert resp.prompt_tokens == 25
    assert resp.completion_tokens == 15
    assert not resp.is_mock


def test_real_provider_never_falls_back_silently_to_mock():
    # When OpenRouter or OpenAI has no key or encounters an error, it must fail loudly and NOT return mock results
    p = create_provider("openrouter", settings=get_settings())
    p.api_key = ""
    resp = p.complete("sys", "user", {"purpose": "codegen"})
    assert not resp.ok
    assert not resp.is_mock
    assert "No API key configured" in resp.error
    assert resp.text == ""


def test_settings_never_expose_keys(monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-supersecret")
    monkeypatch.setenv("GROQ_API_KEY", "gsk-supersecret-groq")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-should-not-appear")
    monkeypatch.setenv("XAI_API_KEY", "")
    s = get_settings()
    assert "sk-should-not-appear" not in repr(s) and "sk-should-not-appear" not in json.dumps(s.summary())
    assert "sk-or-supersecret" not in repr(s) and "sk-or-supersecret" not in json.dumps(s.summary())
    assert "gsk-supersecret-groq" not in repr(s) and "gsk-supersecret-groq" not in json.dumps(s.summary())
    assert s.has_key("openrouter") and s.has_key("groq") and s.has_key("openai") and not s.has_key("xai") and s.has_key("mock")


def test_create_provider_groq(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "gsk-test-key")
    p = create_provider("groq", settings=get_settings())
    assert p.name == "groq"
    assert p.model == "qwen/qwen3.8-27b"
    assert p.api_key == "gsk-test-key"
    assert p.base_url == "https://api.groq.com/openai/v1"
    assert not p.is_mock
