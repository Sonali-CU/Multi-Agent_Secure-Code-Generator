"""Visual theme (dark navy / charcoal with restrained cyan) and small HTML helpers.

Status colours are always paired with a text label, so colour is never the only signal.
"""
from __future__ import annotations

import html

import streamlit as st

CSS = """
<style>
:root { --bg:#0b1220; --surface:#111a2e; --surface2:#16213a; --line:#243252; --ink:#e2e8f0;
        --muted:#94a3b8; --accent:#22d3ee; --ok:#34d399; --warn:#fbbf24; --bad:#f87171; --mock:#fb923c; }
.stApp { background: var(--bg); }
[data-testid="stSidebar"] { background: #0e1626; border-right: 1px solid var(--line); }
h1, h2, h3 { letter-spacing: -0.01em; }
h1 { font-weight: 700; }
.block-container { padding-top: 4.2rem; max-width: 1280px; }
.sa-card { background: var(--surface); border: 1px solid var(--line); border-radius: 10px; padding: 14px 16px; }
.sa-card h4 { margin: 0 0 6px 0; font-size: 0.8rem; text-transform: uppercase; letter-spacing: .06em; color: var(--muted); font-weight: 600; }
.sa-big { font-size: 1.7rem; font-weight: 700; color: var(--ink); line-height: 1.1; }
.sa-sub { font-size: 0.8rem; color: var(--muted); margin-top: 4px; }
.sa-badge { display:inline-block; padding: 2px 10px; border-radius: 999px; font-size: 0.75rem; font-weight: 600;
            border: 1px solid; letter-spacing: .02em; white-space: nowrap; }
.sa-ok   { color: var(--ok);   border-color: var(--ok);   background: rgba(52,211,153,.10); }
.sa-warn { color: var(--warn); border-color: var(--warn); background: rgba(251,191,36,.10); }
.sa-bad  { color: var(--bad);  border-color: var(--bad);  background: rgba(248,113,113,.10); }
.sa-info { color: var(--accent); border-color: var(--accent); background: rgba(34,211,238,.10); }
.sa-mock { color: var(--mock); border-color: var(--mock); background: rgba(251,146,60,.12); }
.sa-neutral { color: var(--muted); border-color: var(--line); background: rgba(148,163,184,.08); }
.sa-banner { border-radius: 8px; padding: 10px 14px; margin: 0 0 14px 0; font-size: .9rem; border: 1px solid; }
.sa-banner.mock { color: var(--mock); border-color: var(--mock); background: rgba(251,146,60,.08); }
.sa-banner.real { color: var(--accent); border-color: var(--accent); background: rgba(34,211,238,.06); }
.sa-banner.err  { color: var(--bad); border-color: var(--bad); background: rgba(248,113,113,.08); }
.sa-kicker { color: var(--accent); font-size: .78rem; text-transform: uppercase; letter-spacing: .12em; font-weight: 600; }
.sa-muted { color: var(--muted); }
div[data-testid="stMetric"] { background: var(--surface); border: 1px solid var(--line); border-radius: 10px; padding: 10px 14px; }
div[data-testid="stMetricLabel"] p { color: var(--muted); font-size: .8rem; }
button[kind="primary"] { background: #0891b2; border: 1px solid #22d3ee; }
code, pre { font-size: 0.82rem !important; }
</style>
"""

_BADGE_CLASS = {
    # memory classifications
    "STORE": "ok", "STORE_AFTER_REVIEW": "ok", "REJECT": "bad", "REVIEW_REQUIRED": "warn",
    # verification
    "VERIFIED_FIXED": "ok", "PARTIALLY_FIXED": "warn", "NOT_FIXED": "bad",
    "VERIFICATION_FAILED": "bad", "NOT_VERIFIED": "neutral",
    # scanners
    "OK": "ok", "UNAVAILABLE": "neutral", "FAILED": "bad", "TIMEOUT": "bad", "MALFORMED": "bad", "SKIPPED": "neutral",
    # severities
    "LOW": "info", "MEDIUM": "warn", "HIGH": "bad", "CRITICAL": "bad", "INFO": "neutral",
}


def inject_css() -> None:
    st.markdown(CSS, unsafe_allow_html=True)


def badge(text: str, kind: str | None = None) -> str:
    kind = kind or _BADGE_CLASS.get(str(text).upper(), "neutral")
    return f'<span class="sa-badge sa-{kind}">{html.escape(str(text))}</span>'


def show_badge(text: str, kind: str | None = None) -> None:
    st.markdown(badge(text, kind), unsafe_allow_html=True)


def card(title: str, value: str, sub: str = "") -> str:
    return (f'<div class="sa-card"><h4>{html.escape(title)}</h4><div class="sa-big">{html.escape(value)}</div>'
            f'<div class="sa-sub">{html.escape(sub)}</div></div>')


def banner(text: str, kind: str = "real") -> None:
    st.markdown(f'<div class="sa-banner {kind}">{text}</div>', unsafe_allow_html=True)


def page_header(kicker: str, title: str, lead: str = "") -> None:
    st.markdown(f'<div class="sa-kicker">{html.escape(kicker)}</div>', unsafe_allow_html=True)
    st.title(title)
    if lead:
        st.markdown(f'<p class="sa-muted">{html.escape(lead)}</p>', unsafe_allow_html=True)
