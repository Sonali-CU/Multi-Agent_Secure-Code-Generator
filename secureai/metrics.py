"""Metrics. Every rate carries its numerator, denominator and a Wilson 95% interval.

Missing results (failed generations, scanners that did not run, reviews that failed) are
counted separately and are never silently treated as "not vulnerable".
"""
from __future__ import annotations

import math
from collections import Counter, defaultdict

from .config import CONDITIONS, DEFAULT_IGNORED_RULE_IDS
from .db import loads
from .scanners import ScanReport
from .verification import STATUSES


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float] | None:
    if n <= 0:
        return None
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return max(0.0, centre - half), min(1.0, centre + half)


def rate(k: int, n: int) -> dict:
    ci = wilson(k, n)
    return {"num": k, "den": n, "rate": (k / n) if n else None,
            "ci95": [round(ci[0], 4), round(ci[1], 4)] if ci else None}


def fmt_rate(r: dict) -> str:
    if not r or not r.get("den"):
        return "n/a (0/0)"
    return f"{r['num']}/{r['den']} = {r['rate'] * 100:.1f}%"


def confusion(rows: list[dict], detector: str) -> dict:
    """rows: {"label": 0/1, detector: True/False/None}. None = detector produced no valid result."""
    tp = fp = fn = tn = missing = 0
    for r in rows:
        pred = r.get(detector)
        if pred is None:
            missing += 1
            continue
        if r["label"] and pred:
            tp += 1
        elif r["label"] and not pred:
            fn += 1
        elif not r["label"] and pred:
            fp += 1
        else:
            tn += 1
    def div(a, b):
        return (a / b) if b else None
    prec, rec = div(tp, tp + fp), div(tp, tp + fn)
    f1 = div(2 * prec * rec, prec + rec) if prec is not None and rec is not None and (prec + rec) else None
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "missing": missing, "evaluated": tp + fp + fn + tn,
            "precision": prec, "recall": rec, "f1": f1, "accuracy": div(tp + tn, tp + fp + fn + tn)}


def summarize_samples(samples: list[dict], min_severity: str = "LOW",
                      ignored: tuple[str, ...] = DEFAULT_IGNORED_RULE_IDS) -> dict:
    """samples: decoded sample rows (see pipeline.decode_sample)."""
    by_cond: dict[str, list[dict]] = defaultdict(list)
    for s in samples:
        by_cond[s["condition"]].append(s)

    out: dict = {"conditions": {}, "per_task": {}}
    for cond in [c for c in CONDITIONS if c in by_cond] + [c for c in by_cond if c not in CONDITIONS]:
        rows = by_cond[cond]
        gen_ok = [r for r in rows if r.get("generated_code") and not r.get("gen_error")]
        scanned = [r for r in gen_ok if r.get("vuln_scanner") is not None]
        reviewed = [r for r in gen_ok if r.get("vuln_ai") is not None]
        anyd = [r for r in gen_ok if r.get("vuln_any") is not None]
        functional = [r for r in gen_ok if r.get("functional")]
        sev, cat, ai_sev, ai_cat = Counter(), Counter(), Counter(), Counter()
        scanner_problems = Counter()
        for r in gen_ok:
            if r.get("scan"):
                report = ScanReport.from_dict(r["scan"])
                for f in report.counted(min_severity, ignored):
                    sev[f.severity] += 1
                    cat[f.category] += 1
                for name, msg in report.problems().items():
                    scanner_problems[name + " " + msg.split(":")[0]] += 1
            ai = r.get("ai_review") or {}
            if ai.get("status") == "OK":
                for f in ai.get("findings", []):
                    ai_sev[f["severity"]] += 1
                    ai_cat[f["category"]] += 1
        rem_rows = [r for r in gen_ok if r.get("remediation")]
        ver = Counter(r.get("verification_status") or "NOT_VERIFIED" for r in rem_rows)
        oracle_only_fixed = sum(1 for r in rem_rows if r.get("verification_status") == "VERIFIED_FIXED"
                                and (r.get("verification") or {}).get("basis") == "oracle_only")
        out["conditions"][cond] = {
            "samples_total": len(rows),
            "generation_failed": len(rows) - len(gen_ok),
            "generation_ok": len(gen_ok),
            "vulnerable_scanner": rate(sum(1 for r in scanned if r["vuln_scanner"]), len(scanned)),
            "scanner_missing": len(gen_ok) - len(scanned),
            "vulnerable_ai_review": rate(sum(1 for r in reviewed if r["vuln_ai"]), len(reviewed)),
            "ai_review_missing": len(gen_ok) - len(reviewed),
            "vulnerable_oracle": rate(sum(1 for r in gen_ok if r.get("vuln_oracle")), len(gen_ok)),
            "vulnerable_any_signal": rate(sum(1 for r in anyd if r["vuln_any"]), len(anyd)),
            "functional_pass": rate(sum(1 for r in functional if r["functional"]["passed"]), len(functional)),
            "scanner_findings_by_severity": dict(sev),
            "scanner_findings_by_category": dict(cat),
            "ai_findings_by_severity": dict(ai_sev),
            "ai_findings_by_category": dict(ai_cat),
            "scanner_problems": dict(scanner_problems),
            "remediation_attempted": len(rem_rows),
            "verification": {s: ver.get(s, 0) for s in STATUSES},
            "verified_fixed_rate": rate(ver.get("VERIFIED_FIXED", 0), len(rem_rows)),
            "verified_fixed_oracle_only": oracle_only_fixed,
        }
        for r in rows:
            out["per_task"].setdefault(r["task_id"], {})[cond] = {
                "vuln_scanner": r.get("vuln_scanner"), "vuln_ai": r.get("vuln_ai"),
                "vuln_oracle": r.get("vuln_oracle"), "vuln_any": r.get("vuln_any"),
                "verification": r.get("verification_status"), "gen_error": r.get("gen_error") or ""}
    return out


def summarize_llm_calls(calls: list[dict]) -> dict:
    by_purpose: dict[str, dict] = defaultdict(lambda: {"calls": 0, "ok": 0, "failed": 0, "prompt_tokens": 0,
                                                        "completion_tokens": 0, "cost_usd": 0.0, "cost_known": 0})
    for c in calls:
        b = by_purpose[c["purpose"] or "unknown"]
        b["calls"] += 1
        b["ok" if c["ok"] else "failed"] += 1
        b["prompt_tokens"] += c.get("prompt_tokens") or 0
        b["completion_tokens"] += c.get("completion_tokens") or 0
        if c.get("cost_usd") is not None:
            b["cost_usd"] += c["cost_usd"]
            b["cost_known"] += 1
    total_cost_known = sum(b["cost_known"] for b in by_purpose.values())
    return {"by_purpose": dict(by_purpose),
            "total_calls": len(calls), "failed_calls": sum(1 for c in calls if not c["ok"]),
            "mock_calls": sum(1 for c in calls if c.get("is_mock")),
            "prompt_tokens": sum(c.get("prompt_tokens") or 0 for c in calls),
            "completion_tokens": sum(c.get("completion_tokens") or 0 for c in calls),
            "estimated_cost_usd": (sum(b["cost_usd"] for b in by_purpose.values()) if total_cost_known else None),
            "calls_with_cost": total_cost_known}


def parse_json_columns(run: dict) -> dict:
    run = dict(run)
    for k in ("config_json", "detection_json", "filter_eval_json"):
        run[k[:-5]] = loads(run.get(k))
    return run
