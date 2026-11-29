"""Shared UI state: database handle, provider selection (sidebar) and mode banners."""
from __future__ import annotations

from dataclasses import dataclass

import streamlit as st

from secureai.config import Settings, get_settings
from secureai.db import Database
from secureai.providers import PROVIDER_NAMES, InstrumentedProvider, LLMProvider, create_provider
from secureai.scanners import scanner_status

from . import theme


@st.cache_resource(show_spinner=False)
def _db_for(path: str) -> Database:
    return Database(path)


def get_db() -> Database:
    return _db_for(get_settings().db_path)


@st.cache_data(ttl=60, show_spinner=False)
def cached_scanner_status() -> dict:
    return scanner_status()


@dataclass
class ProviderChoice:
    name: str
    model: str
    settings: Settings

    @property
    def is_mock(self) -> bool:
        return self.name == "mock"

    @property
    def has_key(self) -> bool:
        return self.settings.has_key(self.name)

    @property
    def ready(self) -> bool:
        """A real provider is ready only with both a key and a model."""
        return self.is_mock or (self.has_key and bool(self.model))

    def problem(self) -> str:
        if self.is_mock:
            return ""
        if not self.has_key:
            return (f"No API key for '{self.name}'. Add it to .env (see .env.example) or paste a session-only "
                    f"key on the Settings page.")
        if not self.model:
            return f"No model selected for '{self.name}'. Enter a model ID your account supports in the sidebar."
        return ""

    def build(self) -> LLMProvider:
        return create_provider(self.name, self.model or None, self.settings)


def sidebar_provider() -> ProviderChoice:
    settings = get_settings()
    st.sidebar.markdown("### Provider")
    if "provider_name" not in st.session_state and settings.llm_provider in PROVIDER_NAMES:
        st.session_state["provider_name"] = settings.llm_provider
    name = st.sidebar.selectbox("LLM provider", PROVIDER_NAMES, key="provider_name",
                                help="'mock' is an offline synthetic provider. openrouter / groq / openai / xai call real APIs.")
    default_model = {"openrouter": settings.openrouter_model, "groq": settings.groq_model, "openai": settings.openai_model, "xai": settings.xai_model}.get(name, "mock-deterministic-v1")
    model_key = f"model_{name}"
    if model_key not in st.session_state:
        st.session_state[model_key] = default_model
    if name == "mock":
        model = "mock-deterministic-v1"
        st.sidebar.text_input("Model", value=model, disabled=True)
    else:
        model = st.sidebar.text_input("Model ID", key=model_key,
                                      help="A model ID supported by YOUR account. Not assumed by this app.").strip()
    choice = ProviderChoice(name, model, settings)
    if choice.is_mock:
        st.sidebar.markdown(theme.badge("MOCK / OFFLINE", "mock"), unsafe_allow_html=True)
        st.sidebar.caption("Synthetic results. Not evidence about any real LLM.")
    elif choice.ready:
        st.sidebar.markdown(theme.badge("REAL API", "info") + " " + theme.badge("key set", "ok"),
                            unsafe_allow_html=True)
        st.sidebar.caption(f"Calls go to the {name} API (Free tier / rate-limited).")
    else:
        st.sidebar.markdown(theme.badge("REAL API - NOT READY", "bad"), unsafe_allow_html=True)
        st.sidebar.caption(choice.problem())

    sc = cached_scanner_status()
    st.sidebar.markdown("### Scanners")
    for n in ("bandit", "semgrep"):
        ok = sc[n]["available"]
        st.sidebar.markdown(f"{n} " + theme.badge("available" if ok else "unavailable", "ok" if ok else "neutral"),
                            unsafe_allow_html=True)
    return choice


def mode_banner(choice: ProviderChoice) -> None:
    if choice.is_mock:
        theme.banner("<b>MOCK MODE</b> - deterministic offline provider. Outputs are synthetic and exercise the "
                     "pipeline only; they are not evidence about any real language model.", "mock")
    elif choice.ready:
        theme.banner(f"<b>REAL PROVIDER</b> - {choice.name} / {choice.model or '(no model)'}. "
                     "Live API calls to provider endpoints (Free tier / BYOK).", "real")
    else:
        theme.banner("<b>PROVIDER NOT READY</b> - " + choice.problem(), "err")


def instrumented(choice: ProviderChoice, run_id: str = "interactive", max_calls: int = 60) -> InstrumentedProvider:
    """Provider wrapper that logs every call to the llm_calls table and enforces a call budget."""
    from secureai.experiment import make_recorder  # local import keeps page imports light

    inst = InstrumentedProvider(choice.build(), max_calls, make_recorder(get_db()),
                                choice.settings.price_in_per_1m, choice.settings.price_out_per_1m)
    inst.context = {"run_id": run_id}
    return inst


def require_ready(choice: ProviderChoice) -> bool:
    if choice.ready:
        return True
    st.error(choice.problem())
    return False
