"""Page 8: Settings and Documentation."""
from __future__ import annotations

import os
import platform
import sys
from importlib import metadata
from pathlib import Path

import pandas as pd
import streamlit as st

from secureai.config import PROJECT_ROOT, get_settings
from secureai.scanners import SEMGREP_RULES, scanner_status

from . import theme
from .common import cached_scanner_status, instrumented


def _ver(pkg: str) -> str:
    try:
        return metadata.version(pkg)
    except metadata.PackageNotFoundError:
        return ""


def render(choice) -> None:
    theme.page_header("Setup", "Settings and Documentation",
                      "Provider configuration, dependency status and safety notes. Secrets are never displayed.")
    s = get_settings()
    t1, t2, t3, t4 = st.tabs(["Providers", "Dependencies", "Safety notes", "Documentation"])

    with t1:
        st.markdown("#### Effective configuration (secrets masked)")
        st.dataframe(pd.DataFrame([{"setting": k, "value": str(v)} for k, v in s.summary().items()]),
                     width="stretch", hide_index=True)
        st.markdown(
            "Edit a local `.env` file (copy `.env.example`), then restart the app:\n\n"
            "```powershell\nCopy-Item .env.example .env\nnotepad .env\n```\n"
            "Set `OPENROUTER_API_KEY` and `OPENROUTER_MODEL` (e.g. `nvidia/nemotron-3.5-super-vl:free` or any available model). "
            "For Groq set `GROQ_API_KEY` and `GROQ_MODEL` (e.g. `llama-3.3-70b-versatile`). "
            "For OpenAI set `OPENAI_API_KEY` and `OPENAI_MODEL`. For xAI/Grok set `XAI_API_KEY` and `XAI_MODEL`.")
        with st.expander("Session-only API key (not written to disk)"):
            st.caption("Held in this server process's memory until it stops. Prefer `.env` for repeated use.")
            prov = st.selectbox("Provider", ["openrouter", "groq", "openai", "xai"], key="session_key_provider")
            key = st.text_input("API key", type="password", key="session_key_value")
            if st.button("Use for this session", disabled=not key.strip()):
                env_var = "OPENROUTER_API_KEY" if prov == "openrouter" else ("GROQ_API_KEY" if prov == "groq" else ("OPENAI_API_KEY" if prov == "openai" else "XAI_API_KEY"))
                os.environ[env_var] = key.strip()
                st.session_state["session_key_value"] = ""
                st.success("Key set for this process. It is not logged or saved.")
                st.rerun()
        st.markdown("#### Test the selected provider")
        if choice.is_mock:
            st.info("Mock provider selected - nothing to test. It always works offline.")
        elif st.button("Send one tiny test request"):
            if not choice.ready:
                st.error(choice.problem())
            else:
                with st.spinner("Calling provider ..."):
                    resp = instrumented(choice, "connection-test").complete(
                        "Reply with the single word: ok", "ping", {"purpose": "connection_test"})
                if resp.ok:
                    st.success(f"OK in {resp.latency_s}s; tokens in/out {resp.prompt_tokens}/{resp.completion_tokens}.")
                else:
                    st.error(resp.error)

    with t2:
        sc = cached_scanner_status()
        rows = [
            {"component": "Python", "status": "ok", "detail": f"{platform.python_version()} ({sys.executable})"},
            {"component": "OS", "status": "ok", "detail": platform.platform()},
        ]
        for pkg in ("streamlit", "plotly", "pandas", "openai", "python-dotenv", "pytest", "bandit"):
            v = _ver(pkg)
            rows.append({"component": pkg, "status": "ok" if v else "missing", "detail": v or f"pip install {pkg}"})
        rows.append({"component": "bandit (scanner)", "status": "ok" if sc["bandit"]["available"] else "missing",
                     "detail": sc["bandit"].get("version") or "pip install bandit"})
        rows.append({"component": "semgrep (scanner)", "status": "ok" if sc["semgrep"]["available"] else "missing",
                     "detail": sc["semgrep"].get("version") or sc["semgrep"]["detail"]})
        rows.append({"component": "semgrep rules", "status": "ok" if SEMGREP_RULES.exists() else "missing",
                     "detail": str(SEMGREP_RULES)})
        st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)
        if not sc["semgrep"]["available"]:
            st.warning("Semgrep is not available. Install it via `pip install semgrep` or ensure loopback socket permissions / Docker daemon are active. "
                       "Semgrep is then reported as UNAVAILABLE - never as zero findings.")
        if st.button("Re-check scanners"):
            cached_scanner_status.clear()
            st.rerun()

    with t3:
        st.markdown(
            """
- **Generated code is never executed on this machine.** It is parsed and statically scanned only.
  The "functional" check is static (syntax and function signature), so behavioural correctness is not tested.
- **Unsafe experimental memories are isolated** in their own table and are only used by the `insecure_memory` condition.
- **Mock results are synthetic.** The mock provider returns the author's reference snippets; it is labelled everywhere.
- **API keys** are read from environment variables / `.env`, never hardcoded, logged, or shown. `.env` is git-ignored.
- **Failures are recorded, not hidden.** A failed provider call, scanner crash or timeout becomes an explicit error
  or `UNAVAILABLE/FAILED/TIMEOUT/MALFORMED` status and is excluded from denominators with a visible count.
- **Prompt data leaves your machine** when you use a real provider: task text, preferences and generated code are sent to it.
- This is research code, not a hardened product. Do not paste confidential code into a real-provider run.
            """)

    with t4:
        for title, rel in (("Research guide", "docs/RESEARCH_GUIDE.md"), ("README", "README.md")):
            path = Path(PROJECT_ROOT) / rel
            with st.expander(title, expanded=(title == "Research guide")):
                if path.exists():
                    st.markdown(path.read_text(encoding="utf-8"))
                else:
                    st.caption(f"{rel} not found.")
