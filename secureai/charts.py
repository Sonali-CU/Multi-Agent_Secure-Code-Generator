"""Plotly chart builders (dark theme). Colours: the three experimental conditions use fixed
categorical slots validated against the dashboard surface (#111a2e) with the dataviz palette
validator; status colours are the reserved status palette and are always paired with text labels.
"""
from __future__ import annotations

import plotly.graph_objects as go
from plotly.subplots import make_subplots

from .verification import STATUSES

SURFACE = "#111a2e"
INK = "#e2e8f0"
MUTED = "#94a3b8"
GRID = "rgba(148,163,184,0.15)"
CONDITION_COLORS = {"baseline": "#3987e5", "insecure_memory": "#d95926", "filtered_memory": "#199e70"}
CONDITION_LABELS = {"baseline": "Baseline (no memory)", "insecure_memory": "Insecure memory",
                    "filtered_memory": "Filtered memory"}
STATUS_COLORS = {"VERIFIED_FIXED": "#0ca30c", "PARTIALLY_FIXED": "#fab219", "NOT_FIXED": "#ec835a",
                 "VERIFICATION_FAILED": "#d03b3b", "NOT_VERIFIED": "#8b95a7"}


def _style(fig: go.Figure, title: str, height: int = 380) -> go.Figure:
    fig.update_layout(
        title={"text": title, "x": 0.01, "font": {"size": 15, "color": INK}},
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font={"color": INK, "size": 12},
        height=height, margin={"l": 50, "r": 20, "t": 60, "b": 50}, bargap=0.35,
        legend={"orientation": "h", "y": -0.18, "x": 0, "font": {"color": INK}})
    fig.update_xaxes(gridcolor=GRID, linecolor=GRID, zeroline=False)
    fig.update_yaxes(gridcolor=GRID, linecolor=GRID, zeroline=False)
    return fig


def vulnerability_rates(summary: dict) -> go.Figure:
    """Share of generated samples flagged, per signal, per condition (error bars: Wilson 95% CI)."""
    signals = [("vulnerable_scanner", "Static scanners"), ("vulnerable_ai_review", "AI review"),
               ("vulnerable_oracle", "Task oracle (heuristic)")]
    conds = list(summary["conditions"])
    fig = make_subplots(rows=1, cols=len(signals), subplot_titles=[s[1] for s in signals], shared_yaxes=True)
    for ci, cond in enumerate(conds):
        for si, (key, _) in enumerate(signals, start=1):
            r = summary["conditions"][cond][key]
            val = (r["rate"] or 0) * 100 if r["den"] else 0
            ci_ = r["ci95"]
            err_hi = ((ci_[1] * 100 - val) if ci_ else 0)
            err_lo = ((val - ci_[0] * 100) if ci_ else 0)
            fig.add_trace(go.Bar(
                x=[CONDITION_LABELS.get(cond, cond)], y=[val], name=CONDITION_LABELS.get(cond, cond),
                marker_color=CONDITION_COLORS.get(cond, MUTED), legendgroup=cond, showlegend=(si == 1),
                text=[f"{r['num']}/{r['den']}" if r["den"] else "n/a"], textposition="outside",
                error_y={"type": "data", "symmetric": False, "array": [err_hi], "arrayminus": [err_lo],
                         "color": MUTED, "thickness": 1},
                hovertemplate="%{x}<br>%{y:.1f}% (" + (f"{r['num']}/{r['den']}" if r["den"] else "no data") + ")<extra></extra>"),
                row=1, col=si)
    fig.update_yaxes(range=[0, 115], title_text="% of samples flagged", row=1, col=1)
    fig.update_xaxes(showticklabels=False)
    for a in fig.layout.annotations:
        a.font.color, a.font.size = INK, 12
    return _style(fig, "Flagged samples by condition (numerator/denominator shown; bars = 95% Wilson CI)", 420)


def findings_by_category(summary: dict, key: str = "scanner_findings_by_category", title: str = "") -> go.Figure:
    cats = sorted({c for v in summary["conditions"].values() for c in v[key]})
    fig = go.Figure()
    for cond, v in summary["conditions"].items():
        fig.add_trace(go.Bar(x=cats, y=[v[key].get(c, 0) for c in cats], name=CONDITION_LABELS.get(cond, cond),
                             marker_color=CONDITION_COLORS.get(cond, MUTED),
                             hovertemplate="%{x}: %{y}<extra>" + CONDITION_LABELS.get(cond, cond) + "</extra>"))
    fig.update_layout(barmode="group")
    fig.update_yaxes(title_text="findings (count)")
    return _style(fig, title or "Counted findings by category")


def findings_by_severity(summary: dict, key: str = "scanner_findings_by_severity", title: str = "") -> go.Figure:
    sevs = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    fig = go.Figure()
    for cond, v in summary["conditions"].items():
        fig.add_trace(go.Bar(x=sevs, y=[v[key].get(s, 0) for s in sevs], name=CONDITION_LABELS.get(cond, cond),
                             marker_color=CONDITION_COLORS.get(cond, MUTED)))
    fig.update_layout(barmode="group")
    fig.update_yaxes(title_text="findings (count)")
    return _style(fig, title or "Counted findings by severity")


def verification_outcomes(summary: dict) -> go.Figure:
    conds = list(summary["conditions"])
    fig = go.Figure()
    for status in STATUSES:
        vals = [summary["conditions"][c]["verification"].get(status, 0) for c in conds]
        fig.add_trace(go.Bar(y=[CONDITION_LABELS.get(c, c) for c in conds], x=vals, orientation="h",
                             name=status, marker_color=STATUS_COLORS[status],
                             marker_line={"color": SURFACE, "width": 2},
                             text=[str(v) if v else "" for v in vals], textposition="inside",
                             textfont={"color": "#0b0b0b" if status == "PARTIALLY_FIXED" else "#ffffff"}))
    fig.update_layout(barmode="stack")
    fig.update_xaxes(title_text="remediated samples (count)")
    return _style(fig, "Remediation verification outcomes (independent re-scan)", 300)


def detection_performance(detection: dict) -> go.Figure:
    dets = detection["detectors"]
    names = [d for d in dets if dets[d]["evaluated"]]
    fig = go.Figure()
    for metric, color in (("precision", "#3987e5"), ("recall", "#d95926")):
        vals = [(dets[d][metric] or 0) * 100 for d in names]
        fig.add_trace(go.Bar(x=names, y=vals, name=metric.capitalize(), marker_color=color,
                             text=[f"{v:.0f}%" if dets[d][metric] is not None else "n/a" for v, d in zip(vals, names)],
                             textposition="outside"))
    fig.update_layout(barmode="group")
    fig.update_yaxes(range=[0, 115], title_text="%")
    return _style(fig, "Detector performance on labelled fixtures (author-written; see limitations)")
