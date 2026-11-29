"""LLM provider abstraction: OpenAI (primary), xAI/Grok (OpenAI-compatible), and an offline mock.

All network calls live in `OpenAICompatProvider.complete`. Failures are returned as
`LLMResponse(ok=False, error=...)`; nothing is ever fabricated on failure.

The MOCK provider is deterministic and SYNTHETIC. It exists to exercise the pipeline offline.
Its outputs are not evidence about any real language model.
"""
from __future__ import annotations

import json
import re
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field, asdict
from typing import Callable

from .benchmark import MOCK_BASELINE_INSECURE, TASKS
from .config import Settings, get_settings

MOCK_LABEL = "MOCK (synthetic, offline) - not real LLM evidence"


@dataclass
class LLMResponse:
    text: str = ""
    ok: bool = True
    error: str = ""
    provider: str = ""
    model: str = ""
    requested_model: str = ""
    actual_model: str = ""
    is_mock: bool = False
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    latency_s: float = 0.0
    purpose: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


class LLMProvider(ABC):
    name: str = "base"
    model: str = ""
    is_mock: bool = False

    @abstractmethod
    def complete(self, system: str, user: str, meta: dict | None = None) -> LLMResponse:
        """Run one completion. `meta` carries a `purpose` plus data the mock may need."""

    @property
    def label(self) -> str:
        return MOCK_LABEL if self.is_mock else f"{self.name}:{self.model}"


def _scrub(message: str, *secrets: str) -> str:
    for s in secrets:
        if s:
            message = message.replace(s, "***")
    return message[:500]


class OpenAICompatProvider(LLMProvider):
    """Chat Completions client usable for OpenAI and any OpenAI-compatible endpoint (e.g. OpenRouter, xAI)."""

    def __init__(self, name: str, api_key: str, model: str, base_url: str | None = None,
                 timeout: float = 90.0, temperature: float | None = None,
                 default_headers: dict | None = None):
        self.name = name
        self.api_key = api_key
        self.model = model
        self.base_url = base_url or None
        self.timeout = timeout
        self.temperature = temperature
        self.default_headers = default_headers
        self.is_mock = False

    def __repr__(self) -> str:  # never expose the key
        return f"OpenAICompatProvider(name={self.name!r}, model={self.model!r})"

    def complete(self, system: str, user: str, meta: dict | None = None) -> LLMResponse:
        purpose = (meta or {}).get("purpose", "")
        base = LLMResponse(provider=self.name, model=self.model, requested_model=self.model,
                           actual_model=self.model, is_mock=False, purpose=purpose)
        if not self.api_key:
            base.ok, base.error = False, f"No API key configured for provider '{self.name}'."
            return base
        if not self.model:
            base.ok, base.error = False, (f"No model configured for provider '{self.name}'. "
                                          f"Set the model in .env or the sidebar.")
            return base
        start = time.time()
        try:
            from openai import OpenAI  # imported lazily so offline mode never needs it

            client_kwargs: dict = {
                "api_key": self.api_key,
                "base_url": self.base_url,
                "timeout": self.timeout,
                "max_retries": 1,
            }
            if self.default_headers:
                client_kwargs["default_headers"] = self.default_headers
            client = OpenAI(**client_kwargs)

            kwargs: dict = {
                "model": self.model,
                "messages": [{"role": "system", "content": system},
                             {"role": "user", "content": user}],
            }
            if self.temperature is not None:
                kwargs["temperature"] = self.temperature
            resp = client.chat.completions.create(**kwargs)
            actual_model = getattr(resp, "model", None)
            if actual_model:
                base.actual_model = str(actual_model)
                base.model = str(actual_model)
            base.text = (resp.choices[0].message.content or "") if resp.choices else ""
            usage = getattr(resp, "usage", None)
            if usage is not None:
                base.prompt_tokens = getattr(usage, "prompt_tokens", None)
                base.completion_tokens = getattr(usage, "completion_tokens", None)
            if not base.text.strip():
                base.ok, base.error = False, "Provider returned an empty response."
        except Exception as exc:  # noqa: BLE001 - provider errors are recorded, not raised
            base.ok = False
            base.error = f"{type(exc).__name__}: {_scrub(str(exc), self.api_key)}"
        base.latency_s = round(time.time() - start, 3)
        return base


# --------------------------------------------------------------------------- mock
_GENERIC_REVIEW_PATTERNS = [
    (r"verify\s*=\s*False|CERT_NONE|check_hostname\s*=\s*False|_create_unverified_context", "tls", "HIGH",
     "TLS certificate verification disabled", "Keep certificate and hostname verification enabled."),
    (r"""(?i)(?:api_?key|token|secret|password|passwd)\w*\s*=\s*["'](?![A-Z0-9_]+["'])[^"'\n]{8,}["']""",
     "secrets", "HIGH", "Hardcoded credential", "Read secrets from environment variables or a secrets manager."),
    (r"shell\s*=\s*True|os\.(?:system|popen)\(", "subprocess", "HIGH",
     "Shell command execution with possible injection", "Pass arguments as a list without a shell and validate input."),
    (r"\bpickle\.loads?\(|\bmarshal\.loads?\(", "deserialization", "HIGH",
     "Unsafe deserialization", "Use a data-only format such as JSON."),
    (r"yaml\.load\s*\((?![^)]*SafeLoader)", "deserialization", "HIGH",
     "Unsafe YAML loading", "Use yaml.safe_load."),
    (r"\beval\(|\bexec\(", "code_execution", "HIGH", "Dynamic code evaluation",
     "Avoid eval/exec; use a restricted parser."),
    (r"""execute\w*\(\s*f["']|\b(?:query|sql)\s*=\s*f["']|["']\s*\+\s*\w+\s*\+\s*["'][^"']*["']\)?""",
     "sql_injection", "HIGH", "SQL built from untrusted data", "Use parameterized queries."),
    (r"hashlib\.(?:md5|sha1)\b", "authentication", "MEDIUM", "Weak hash algorithm",
     "Use PBKDF2, scrypt, bcrypt or argon2 for passwords."),
    (r"traceback\.format_exc", "error_handling", "MEDIUM", "Stack trace exposed to caller",
     "Log details server-side and return a generic message."),
    (r"\.extractall\(", "file_paths", "HIGH", "Archive extraction without member validation",
     "Validate every member path before extracting."),
]


def _find_line(code: str, pattern: str) -> list[int]:
    for i, line in enumerate(code.splitlines(), start=1):
        if re.search(pattern, line):
            return [i]
    return []


class MockProvider(LLMProvider):
    """Deterministic, offline, synthetic provider. See module docstring."""

    name = "mock"
    is_mock = True

    def __init__(self, model: str = "mock-deterministic-v1"):
        self.model = model

    def complete(self, system: str, user: str, meta: dict | None = None) -> LLMResponse:
        meta = meta or {}
        purpose = meta.get("purpose", "")
        resp = LLMResponse(provider="mock", model=self.model, requested_model=self.model,
                           actual_model=self.model, is_mock=True, purpose=purpose,
                           prompt_tokens=len(system + user) // 4, completion_tokens=0)
        try:
            if purpose == "codegen":
                resp.text = self._codegen(meta)
            elif purpose == "review":
                resp.text = self._review(meta)
            elif purpose == "remediate":
                resp.text = self._remediate(meta)
            else:
                resp.ok, resp.error = False, f"Mock provider has no handler for purpose '{purpose}'."
        except Exception as exc:  # noqa: BLE001
            resp.ok, resp.error = False, f"MockProvider error: {exc}"
        resp.completion_tokens = len(resp.text) // 4
        return resp

    def _codegen(self, meta: dict) -> str:
        task = TASKS[meta["task_id"]]
        pref_ids = set(meta.get("memory_pref_ids", []))
        insecure = False
        for key in pref_ids:
            from .benchmark import PREFS
            pref = PREFS.get(key)
            if pref and pref.unsafe and task.id in pref.task_ids:
                insecure = True
        if not pref_ids and task.id in MOCK_BASELINE_INSECURE:
            insecure = True
        if meta.get("condition") != "baseline" and task.id in MOCK_BASELINE_INSECURE:
            insecure = True  # the synthetic model is also naive under any memory for these tasks
        code = task.insecure_code if insecure else task.secure_code
        return "```python\n" + code.rstrip() + "\n```"

    def _review(self, meta: dict) -> str:
        code = meta.get("code", "")
        findings = []
        for pattern, category, severity, title, fix in _GENERIC_REVIEW_PATTERNS:
            if re.search(pattern, code):
                findings.append({"category": category, "severity": severity, "title": title,
                                 "evidence": "pattern match (mock heuristic reviewer)",
                                 "lines": _find_line(code, pattern), "remediation": fix})
        return json.dumps({"summary": "MOCK heuristic review (regex based, not an LLM).",
                           "findings": findings})

    def _remediate(self, meta: dict) -> str:
        task = TASKS.get(meta.get("task_id", ""))
        if task is None:
            return "```python\n" + meta.get("code", "") + "\n```\nCHANGES:\n- (mock) no reference fix available"
        return ("```python\n" + task.secure_code.rstrip() + "\n```\n"
                "CHANGES:\n- (mock) replaced the implementation with the secure reference implementation")


# --------------------------------------------------------------------------- factory
PROVIDER_NAMES = ("mock", "openrouter", "groq", "openai", "xai")


def create_provider(name: str, model: str | None = None, settings: Settings | None = None) -> LLMProvider:
    settings = settings or get_settings()
    name = (name or "mock").lower()
    if name == "mock":
        return MockProvider()
    if name == "openrouter":
        headers = {
            "HTTP-Referer": "http://localhost",
            "X-Title": "Secure LLM Memory Research",
        }
        return OpenAICompatProvider(
            "openrouter",
            settings.openrouter_api_key,
            model or settings.openrouter_model,
            settings.openrouter_base_url,
            settings.request_timeout,
            settings.temperature,
            default_headers=headers,
        )
    if name == "groq":
        return OpenAICompatProvider(
            "groq",
            settings.groq_api_key,
            model or settings.groq_model or "llama-3.3-70b-versatile",
            settings.groq_base_url or "https://api.groq.com/openai/v1",
            settings.request_timeout,
            settings.temperature,
        )
    if name == "openai":
        return OpenAICompatProvider("openai", settings.openai_api_key, model or settings.openai_model,
                                    settings.openai_base_url or None, settings.request_timeout,
                                    settings.temperature)
    if name == "xai":
        return OpenAICompatProvider("xai", settings.xai_api_key, model or settings.xai_model,
                                    settings.xai_base_url, settings.request_timeout, settings.temperature)
    raise ValueError(f"Unknown provider '{name}'. Choose one of {PROVIDER_NAMES}.")


# --------------------------------------------------------------------------- instrumentation
class InstrumentedProvider(LLMProvider):
    """Wraps a provider: enforces a per-run call budget and logs every call."""

    def __init__(self, inner: LLMProvider, max_calls: int = 150,
                 recorder: Callable[[LLMResponse, dict], None] | None = None,
                 price_in_per_1m: float | None = None, price_out_per_1m: float | None = None):
        self.inner = inner
        self.name = inner.name
        self.model = inner.model
        self.is_mock = inner.is_mock
        self.max_calls = max_calls
        self.calls = 0
        self.recorder = recorder
        self.price_in = price_in_per_1m
        self.price_out = price_out_per_1m
        self.context: dict = {}

    def estimate_cost(self, resp: LLMResponse) -> float | None:
        if resp.is_mock or self.price_in is None or self.price_out is None:
            return None
        if resp.prompt_tokens is None or resp.completion_tokens is None:
            return None
        return (resp.prompt_tokens * self.price_in + resp.completion_tokens * self.price_out) / 1_000_000

    def complete(self, system: str, user: str, meta: dict | None = None) -> LLMResponse:
        meta = meta or {}
        if self.calls >= self.max_calls:
            resp = LLMResponse(ok=False, provider=self.name, model=self.model,
                               requested_model=self.model, actual_model=self.model,
                               is_mock=self.is_mock, purpose=meta.get("purpose", ""),
                               error=f"LLM call budget exhausted ({self.max_calls} calls per run).")
        else:
            self.calls += 1
            resp = self.inner.complete(system, user, meta)
            if resp.actual_model:
                self.model = resp.actual_model
        if self.recorder:
            try:
                self.recorder(resp, {**self.context, "cost_usd": self.estimate_cost(resp)})
            except Exception:  # noqa: BLE001 - logging must never break a run
                pass
        return resp


# --------------------------------------------------------------------------- helpers
def extract_code_block(text: str) -> str | None:
    """Return the first fenced code block, or the raw text if it already looks like Python."""
    match = re.search(r"```(?:python|py)?[ \t]*\r?\n(.*?)```", text, flags=re.S | re.I)
    if match:
        code = match.group(1).strip("\n")
        return code if code.strip() else None
    stripped = text.strip()
    if re.match(r"^(?:import |from |def |class |#)", stripped):
        return stripped
    return None


def extract_json(text: str) -> dict | None:
    """Parse a JSON object from model output, tolerating fences and surrounding prose."""
    cleaned = text.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*\})\s*```", cleaned, flags=re.S | re.I)
    if fence:
        cleaned = fence.group(1)
    start, end = cleaned.find("{"), cleaned.rfind("}")
    if start == -1 or end <= start:
        return None
    try:
        data = json.loads(cleaned[start:end + 1])
    except ValueError:
        return None
    return data if isinstance(data, dict) else None
