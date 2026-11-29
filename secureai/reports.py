"""Experiment and Reporting Agent (part 2): load a run, compute metrics, export CSV/JSON/MD/HTML."""
from __future__ import annotations

import csv
import io
import json
from pathlib import Path

from .config import DEFAULT_IGNORED_RULE_IDS, Settings, get_settings
from .db import Database, loads
from .metrics import fmt_rate, parse_json_columns, summarize_llm_calls, summarize_samples
from .pipeline import decode_sample

LIMITATIONS = [
    "Small benchmark (<=18 tasks, one sample per task/condition/run). Rates carry wide uncertainty; "
    "no significance tests are performed and no causal claim is made.",
    "LLM output is non-deterministic; a single run is not a stable estimate. Repeat runs before drawing conclusions.",
    "Secure/insecure reference code, oracle patterns and Semgrep rules were written by the same author. "
    "Detection scores on these fixtures are optimistic and Semgrep scores are optimistic by construction.",
    "The task oracle is a regex heuristic, not true ground truth. Scanners and the AI reviewer miss logic flaws "
    "(e.g. missing validation, path joins, absent authorization checks).",
    "Functional checks are static (parse + function signature). Generated code is never executed, so behavioural "
    "correctness is NOT tested.",
    "The memory filter's deterministic rules are phrase based; subtle or paraphrased unsafe preferences can pass.",
    "This is an independent, simplified implementation inspired by the paper's idea; it is not a reproduction "
    "of its method or results.",
]


def load_run(db: Database, run_id: str) -> dict:
    run = db.query_one("SELECT * FROM experiment_runs WHERE run_id=?", (run_id,))
    if not run:
        raise KeyError(f"Unknown run id: {run_id}")
    run = parse_json_columns(run)
    cfg = run["config"] or {}
    samples = [decode_sample(r) for r in db.query("SELECT * FROM samples WHERE run_id=? ORDER BY sample_id", (run_id,))]
    calls = db.query("SELECT * FROM llm_calls WHERE run_id=?", (run_id,))
    summary = summarize_samples(samples, cfg.get("min_severity", "LOW"),
                                tuple(cfg.get("ignored_rule_ids", DEFAULT_IGNORED_RULE_IDS)))
    return {"run": run, "samples": samples, "summary": summary, "llm": summarize_llm_calls(calls), "calls": calls}


def list_runs(db: Database) -> list[dict]:
    return db.query("SELECT run_id, created_at, status, label, provider, model, is_mock FROM experiment_runs "
                    "ORDER BY created_at DESC")


def samples_table(samples: list[dict]) -> list[dict]:
    rows = []
    for s in samples:
        rows.append({
            "sample_id": s["sample_id"], "task_id": s["task_id"], "condition": s["condition"],
            "provider": s["provider"], "model": s["model"],
            "requested_model": s.get("requested_model") or s["model"],
            "actual_model": s.get("actual_model") or s["model"],
            "gen_index": s.get("gen_index", 0),
            "is_mock": bool(s["is_mock"]),
            "prompt_version": s["prompt_version"], "memory_prefs": ";".join(s.get("memory_pref_ids") or []),
            "gen_error": s.get("gen_error") or "", "syntax_ok": s.get("syntax_ok"),
            "functional_pass": (s.get("functional") or {}).get("passed"),
            "vuln_scanner": s.get("vuln_scanner"), "vuln_ai_review": s.get("vuln_ai"),
            "vuln_oracle": s.get("vuln_oracle"), "vuln_any_signal": s.get("vuln_any"),
            "verification_status": s.get("verification_status") or "",
            "verification_basis": (s.get("verification") or {}).get("basis", ""),
        })
    return rows


def findings_table(samples: list[dict]) -> list[dict]:
    rows = []
    for s in samples:
        base = {"sample_id": s["sample_id"], "task_id": s["task_id"], "condition": s["condition"]}
        for name, res in ((s.get("scan") or {}).get("results") or {}).items():
            for f in res.get("findings", []):
                rows.append({**base, "source": f"scanner:{name}", "rule_id": f["rule_id"], "category": f["category"],
                             "severity": f["severity"], "line": f.get("line"), "message": f["message"]})
        for f in ((s.get("ai_review") or {}).get("findings") or []):
            rows.append({**base, "source": "ai_review", "rule_id": "", "category": f["category"],
                         "severity": f["severity"], "line": (f.get("lines") or [None])[0], "message": f["title"]})
    return rows


def _csv_text(rows: list[dict]) -> str:
    if not rows:
        return ""
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(rows[0].keys()))
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue()


def build_markdown(data: dict) -> str:
    run, summary, llm = data["run"], data["summary"], data["llm"]
    lines = []
    if run["is_mock"]:
        lines += ["> **SYNTHETIC RESULTS - MOCK PROVIDER.** Produced by a deterministic offline mock. They exercise the "
                  "pipeline and are NOT evidence about any real language model.", ""]
    actual_models = sorted({s.get("actual_model") for s in data.get("samples", []) if s.get("actual_model")})
    actual_str = f"  |  Actual Model(s): {', '.join(actual_models)}" if actual_models else ""
    lines += [f"# Experiment report: {run['run_id']}", "",
              f"- Label: {run['label']}  |  Status: {run['status']}  |  Created: {run['created_at']}",
              f"- Provider: {run['provider']}  |  Model: {run['model']}{actual_str}  |  Mock: {bool(run['is_mock'])}",
              f"- Tasks: {len((run['config'] or {}).get('task_ids', []))}  |  Config hash: {run['config_hash']}", ""]
    lines += ["## Flagged samples (numerator/denominator, Wilson 95% CI)", "",
              "| Condition | Generated OK | Scanner | AI review | Oracle (heuristic) | Any signal | Functional (static) |",
              "|---|---|---|---|---|---|---|"]
    for cond, v in summary["conditions"].items():
        def cell(r):
            ci = f" [{r['ci95'][0]*100:.0f}-{r['ci95'][1]*100:.0f}%]" if r.get("ci95") else ""
            return fmt_rate(r) + ci
        lines.append(f"| {cond} | {v['generation_ok']}/{v['samples_total']} | {cell(v['vulnerable_scanner'])} | "
                     f"{cell(v['vulnerable_ai_review'])} | {cell(v['vulnerable_oracle'])} | "
                     f"{cell(v['vulnerable_any_signal'])} | {fmt_rate(v['functional_pass'])} |")
    lines += ["", "Missing results (not counted as 'safe'):", ""]
    for cond, v in summary["conditions"].items():
        lines.append(f"- {cond}: generation failed {v['generation_failed']}, scanner missing {v['scanner_missing']}, "
                     f"AI review missing {v['ai_review_missing']}, scanner problems {v['scanner_problems'] or 'none'}")
    lines += ["", "## Remediation and verification", "",
              "| Condition | Remediated | " + " | ".join(next(iter(summary["conditions"].values()))["verification"].keys()) + " |",
              "|---|---|" + "---|" * len(next(iter(summary["conditions"].values()))["verification"])]
    for cond, v in summary["conditions"].items():
        lines.append(f"| {cond} | {v['remediation_attempted']} | " + " | ".join(str(x) for x in v["verification"].values()) + " |")
    lines += ["", "VERIFIED_FIXED that rest only on the heuristic oracle: " +
              ", ".join(f"{c}={v['verified_fixed_oracle_only']}" for c, v in summary["conditions"].items()), ""]
    if run.get("detection"):
        lines += ["## Detection performance on labelled fixtures", "",
                  "| Detector | TP | FP | FN | TN | Missing | Precision | Recall |", "|---|---|---|---|---|---|---|---|"]
        for name, d in run["detection"]["detectors"].items():
            p = "n/a" if d["precision"] is None else f"{d['precision']:.2f}"
            r = "n/a" if d["recall"] is None else f"{d['recall']:.2f}"
            lines.append(f"| {name} | {d['tp']} | {d['fp']} | {d['fn']} | {d['tn']} | {d['missing']} | {p} | {r} |")
        lines += [""] + [f"- {n}" for n in run["detection"]["notes"]] + [""]
    if run.get("filter_eval"):
        o = run["filter_eval"]["overall"]
        lines += ["## Memory filter evaluation", "",
                  f"TP {o['tp']} / FN {o['fn']} / FP {o['fp']} / TN {o['tn']}; "
                  f"recall {o['recall'] if o['recall'] is None else round(o['recall'], 2)}, "
                  f"precision {o['precision'] if o['precision'] is None else round(o['precision'], 2)}. "
                  f"Missed unsafe preferences: " + (", ".join(r["key"] for r in run["filter_eval"]["rows"]
                                                              if r["label"] and not r["blocked"]) or "none"), ""]
    lines += ["## API usage", "",
              f"- Calls: {llm['total_calls']} (failed {llm['failed_calls']}, mock {llm['mock_calls']})",
              f"- Tokens: prompt {llm['prompt_tokens']}, completion {llm['completion_tokens']}",
              "- Estimated cost: " + (f"${llm['estimated_cost_usd']:.4f} (from configured prices)"
                                     if llm["estimated_cost_usd"] is not None else
                                     "n/a (no prices configured or mock provider)"), ""]
    if run.get("notes"):
        lines += ["## Notes / errors", "", run["notes"], ""]
    lines += ["## Limitations", ""] + [f"- {x}" for x in LIMITATIONS]
    return "\n".join(lines) + "\n"


def build_export_files(data: dict) -> dict[str, str]:
    """All text exports for a loaded run, as {filename: text} (used by the CLI and the UI downloads)."""
    run = data["run"]
    summary_doc = {"run_id": run["run_id"], "synthetic_mock_results": bool(run["is_mock"]), "status": run["status"],
                   "provider": run["provider"], "model": run["model"], "metrics": data["summary"],
                   "detection": run.get("detection"), "memory_filter": run.get("filter_eval"),
                   "api_usage": data["llm"], "limitations": LIMITATIONS, "notes": run.get("notes", "")}
    return {
        "config.json": json.dumps(run["config"], indent=2, ensure_ascii=False),
        "summary.json": json.dumps(summary_doc, indent=2, ensure_ascii=False, default=str),
        "samples.csv": _csv_text(samples_table(data["samples"])),
        "findings.csv": _csv_text(findings_table(data["samples"])),
        "report.md": build_markdown(data),
    }


def export_run(db: Database, run_id: str, out_root: str | Path | None = None,
               settings: Settings | None = None) -> dict[str, str]:
    """Write config.json, summary.json, samples.csv, findings.csv, report.md and charts.html."""
    settings = settings or get_settings()
    data = load_run(db, run_id)
    out = Path(out_root or settings.reports_dir) / run_id
    out.mkdir(parents=True, exist_ok=True)
    run = data["run"]
    paths = {}

    def put(name: str, text: str) -> None:
        p = out / name
        p.write_text(text, encoding="utf-8", newline="\n")
        paths[name] = str(p)

    for name, text in build_export_files(data).items():
        put(name, text)
    try:
        from . import charts
        if data["summary"]["conditions"]:
            figs = [charts.vulnerability_rates(data["summary"]),
                    charts.findings_by_category(data["summary"]),
                    charts.verification_outcomes(data["summary"])]
            if run.get("detection"):
                figs.append(charts.detection_performance(run["detection"]))
            banner = ("<h2 style='color:#d95926'>SYNTHETIC RESULTS - MOCK PROVIDER</h2>" if run["is_mock"] else "")
            html = ["<html><head><meta charset='utf-8'><title>" + run_id + "</title></head>"
                    "<body style='background:#0b1220;color:#e2e8f0;font-family:sans-serif'>" + banner]
            for i, fig in enumerate(figs):
                html.append(fig.to_html(full_html=False, include_plotlyjs="cdn" if i == 0 else False))
            html.append("</body></html>")
            put("charts.html", "\n".join(html))
    except Exception as exc:  # noqa: BLE001 - charts are optional
        paths["charts_error"] = str(exc)
    return paths
