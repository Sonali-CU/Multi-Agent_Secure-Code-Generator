"""Streamlit entry point.  Run:  python -m streamlit run app.py"""
from __future__ import annotations

import streamlit as st

st.set_page_config(page_title="Secure AI Multi-Agent Research", page_icon="🛡️", layout="wide",
                   initial_sidebar_state="expanded")

from ui import (page_analysis, page_experiment, page_generate, page_memory, page_overview,  # noqa: E402
                page_remediation, page_results, page_settings, theme)
from ui.common import mode_banner, sidebar_provider  # noqa: E402

PAGES = {
    "1  Overview": page_overview,
    "2  Memory Security Lab": page_memory,
    "3  Code Generation": page_generate,
    "4  Security Analysis": page_analysis,
    "5  Remediation & Verification": page_remediation,
    "6  Experiment Lab": page_experiment,
    "7  Results Dashboard": page_results,
    "8  Settings & Docs": page_settings,
}


def main() -> None:
    theme.inject_css()
    st.sidebar.markdown("## 🛡️ SecureAI Lab")
    page = st.sidebar.radio("Navigate", list(PAGES), label_visibility="collapsed")
    choice = sidebar_provider()
    mode_banner(choice)
    try:
        PAGES[page].render(choice)
    except Exception as exc:  # noqa: BLE001 - show a readable error instead of a raw traceback wall
        st.error(f"Unexpected error on this page: {type(exc).__name__}: {exc}")
        with st.expander("Technical details"):
            st.exception(exc)


if __name__ == "__main__":
    main()
