"""Central configuration. Reads environment variables / .env. Never logs secrets."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")  # silently ignored when the file does not exist

PROMPT_VERSION = "v1"

CONDITION_BASELINE = "baseline"
CONDITION_INSECURE = "insecure_memory"
CONDITION_FILTERED = "filtered_memory"
CONDITIONS = (CONDITION_BASELINE, CONDITION_INSECURE, CONDITION_FILTERED)

SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

# Scanner rules that are informational noise for this study (import notices, assert use,
# and "subprocess call without shell" notices that fire on every list-form call).
# Everything is still stored as a raw finding; these are only excluded from the
# "counted" findings used for vulnerability rates. Editable in the UI / config.
DEFAULT_IGNORED_RULE_IDS = (
    "B101",
    "B403", "B404", "B405", "B406", "B407", "B408", "B409", "B410", "B411",
    "B412", "B413", "B414", "B415",
    "B603", "B607",
)


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def _env_float(name: str) -> float | None:
    raw = _env(name)
    if not raw:
        return None
    try:
        return float(raw)
    except ValueError:
        return None


def mask(secret: str) -> str:
    if not secret:
        return "(not set)"
    return "set (" + str(len(secret)) + " chars)"


@dataclass(frozen=True)
class Settings:
    db_path: str
    reports_dir: str
    openrouter_api_key: str = field(repr=False)
    openrouter_model: str
    openrouter_base_url: str
    groq_api_key: str = field(repr=False)
    groq_model: str
    groq_base_url: str
    openai_api_key: str = field(repr=False)
    openai_model: str
    openai_base_url: str
    xai_api_key: str = field(repr=False)
    xai_model: str
    xai_base_url: str
    request_timeout: float
    scanner_timeout: float
    max_llm_calls: int
    price_in_per_1m: float | None
    price_out_per_1m: float | None
    temperature: float | None
    llm_provider: str = ""

    def has_key(self, provider: str) -> bool:
        if provider == "openrouter":
            return bool(self.openrouter_api_key)
        if provider == "groq":
            return bool(self.groq_api_key)
        if provider == "openai":
            return bool(self.openai_api_key)
        if provider == "xai":
            return bool(self.xai_api_key)
        return provider == "mock"

    def summary(self) -> dict:
        """Safe-to-display summary (no secrets)."""
        return {
            "db_path": self.db_path,
            "reports_dir": self.reports_dir,
            "LLM_PROVIDER": self.llm_provider or "(not set)",
            "OPENROUTER_API_KEY": mask(self.openrouter_api_key),
            "OPENROUTER_MODEL": self.openrouter_model or "(not set)",
            "OPENROUTER_BASE_URL": self.openrouter_base_url,
            "GROQ_API_KEY": mask(self.groq_api_key),
            "GROQ_MODEL": self.groq_model or "(not set)",
            "GROQ_BASE_URL": self.groq_base_url,
            "OPENAI_API_KEY": mask(self.openai_api_key),
            "OPENAI_MODEL": self.openai_model or "(not set)",
            "OPENAI_BASE_URL": self.openai_base_url or "(default)",
            "XAI_API_KEY": mask(self.xai_api_key),
            "XAI_MODEL": self.xai_model or "(not set)",
            "XAI_BASE_URL": self.xai_base_url,
            "request_timeout_s": self.request_timeout,
            "scanner_timeout_s": self.scanner_timeout,
            "max_llm_calls_per_run": self.max_llm_calls,
            "price_input_per_1M_tokens": self.price_in_per_1m,
            "price_output_per_1M_tokens": self.price_out_per_1m,
        }


def get_settings() -> Settings:
    """Read settings from the environment each call so UI changes take effect."""
    db_path = _env("SECUREAI_DB") or str(PROJECT_ROOT / "data" / "secureai.db")
    reports_dir = _env("SECUREAI_REPORTS_DIR") or str(PROJECT_ROOT / "reports")
    return Settings(
        db_path=db_path,
        reports_dir=reports_dir,
        openrouter_api_key=_env("OPENROUTER_API_KEY"),
        openrouter_model=_env("OPENROUTER_MODEL"),
        openrouter_base_url=_env("OPENROUTER_BASE_URL") or "https://openrouter.ai/api/v1",
        groq_api_key=_env("GROQ_API_KEY"),
        groq_model=_env("GROQ_MODEL") or "qwen/qwen3.8-27b",
        groq_base_url=_env("GROQ_BASE_URL") or "https://api.groq.com/openai/v1",
        openai_api_key=_env("OPENAI_API_KEY"),
        openai_model=_env("OPENAI_MODEL"),
        openai_base_url=_env("OPENAI_BASE_URL"),
        xai_api_key=_env("XAI_API_KEY"),
        xai_model=_env("XAI_MODEL"),
        xai_base_url=_env("XAI_BASE_URL") or "https://api.x.ai/v1",
        request_timeout=_env_float("LLM_TIMEOUT_SECONDS") or 90.0,
        scanner_timeout=_env_float("SCANNER_TIMEOUT_SECONDS") or 120.0,
        max_llm_calls=int(_env_float("MAX_LLM_CALLS_PER_RUN") or 150),
        price_in_per_1m=_env_float("PRICE_INPUT_PER_1M_TOKENS"),
        price_out_per_1m=_env_float("PRICE_OUTPUT_PER_1M_TOKENS"),
        temperature=_env_float("LLM_TEMPERATURE"),
        llm_provider=_env("LLM_PROVIDER"),
    )
