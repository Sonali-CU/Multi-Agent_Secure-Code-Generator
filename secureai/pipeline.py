"""Pipeline glue: analysis of a code sample, persistence, remediation + verification.

Pipeline: generation -> static scan + AI review (+ oracle, functional) -> optional remediation
-> independent verification. Every stage records errors instead of fabricating results.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .ai_review import AISecurityReviewAgent, ReviewResult
from .benchmark import TASKS, Task, get_task
from .checks import FunctionalResult, OracleResult, functional_check, oracle_check
from .codegen import GenerationResult
from .config import DEFAULT_IGNORED_RULE_IDS
from .db import Database, dumps, loads, utcnow
from .providers import LLMProvider
from .remediation import RemediationAgent, RemediationResult
from .scanners import ScanReport, scan_code
from .verification import NOT_VERIFIED, VerificationAgent, VerificationResult


@dataclass
class AnalysisOptions:
    scanners: tuple[str, ...] = ("bandit", "semgrep")
    use_ai_review: bool = True
    min_severity: str = "LOW"
    ignored_rule_ids: tuple[str, ...] = DEFAULT_IGNORED_RULE_IDS
    scanner_timeout: float = 120.0


@dataclass
class Analysis:
    scan: ScanReport
    review: ReviewResult
    oracle: OracleResult | None
    functional: FunctionalResult | None
    vuln_scanner: bool | None = None   # None => no scanner produced a valid result
    vuln_ai: bool | None = None        # None => AI review did not run / failed
    vuln_oracle: bool | None = None
    vuln_any: bool | None = None

    def counted_findings(self, opts: AnalysisOptions):
        return self.scan.counted(opts.min_severity, opts.ignored_rule_ids)


def analyze_code(code: str, task: Task | None, provider: LLMProvider | None, opts: AnalysisOptions) -> Analysis:
    scan = scan_code(code, opts.scanners, opts.scanner_timeout)
    if opts.use_ai_review and provider is not None:
        review = AISecurityReviewAgent(provider).review(code, task.id if task else "")
    else:
        review = ReviewResult("SKIPPED", error="AI review disabled", provider=getattr(provider, "name", ""),
                              model=getattr(provider, "model", ""), is_mock=bool(getattr(provider, "is_mock", False)))
    oracle = oracle_check(task, code) if task else None
    functional = functional_check(task, code) if task else None

    a = Analysis(scan, review, oracle, functional)
    if scan.any_ok():
        a.vuln_scanner = len(scan.counted(opts.min_severity, opts.ignored_rule_ids)) > 0
    if review.ok:
        a.vuln_ai = len(review.findings) > 0
    if oracle is not None:
        a.vuln_oracle = oracle.vulnerable
    signals = [s for s in (a.vuln_scanner, a.vuln_ai, a.vuln_oracle) if s is not None]
    a.vuln_any = any(signals) if signals else None
    return a


def _b(v: bool | None) -> int | None:
    return None if v is None else int(v)


# --------------------------------------------------------------------------- persistence
def create_sample(db: Database, run_id: str, gen: GenerationResult, gen_index: int = 0) -> int:
    return db.execute(
        "INSERT INTO samples (run_id, task_id, condition, provider, model, requested_model, actual_model, "
        "gen_index, is_mock, prompt_version, memory_pref_ids_json, generated_code, gen_error, created_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (run_id, gen.task_id, gen.condition, gen.provider, gen.model,
         getattr(gen, "requested_model", gen.model), getattr(gen, "actual_model", gen.model),
         gen_index, int(gen.is_mock), gen.prompt_version, dumps(gen.memory_pref_ids), gen.code,
         gen.error, utcnow()))


def save_analysis(db: Database, sample_id: int, a: Analysis) -> None:
    db.execute(
        "UPDATE samples SET syntax_ok=?, functional_json=?, scan_json=?, ai_review_json=?, oracle_json=?, "
        "vuln_scanner=?, vuln_ai=?, vuln_oracle=?, vuln_any=? WHERE sample_id=?",
        (int(a.scan.syntax_ok), dumps(a.functional.to_dict()) if a.functional else None, dumps(a.scan.to_dict()),
         dumps(a.review.to_dict()), dumps(a.oracle.to_dict()) if a.oracle else None,
         _b(a.vuln_scanner), _b(a.vuln_ai), _b(a.vuln_oracle), _b(a.vuln_any), sample_id))


def save_remediation(db: Database, sample_id: int, rem: RemediationResult, ver: VerificationResult) -> None:
    db.execute("UPDATE samples SET remediation_json=?, verification_status=?, verification_json=? WHERE sample_id=?",
               (dumps(rem.to_dict()), ver.status, dumps(ver.to_dict()), sample_id))


def get_sample(db: Database, sample_id: int) -> dict | None:
    row = db.query_one("SELECT * FROM samples WHERE sample_id=?", (sample_id,))
    if not row:
        return None
    return decode_sample(row)


def decode_sample(row: dict) -> dict:
    row = dict(row)
    for key in ("memory_pref_ids_json", "functional_json", "scan_json", "ai_review_json", "oracle_json",
                "remediation_json", "verification_json"):
        row[key[:-5]] = loads(row.get(key))
    return row


# --------------------------------------------------------------------------- stages on a stored sample
def analyze_sample(db: Database, sample_id: int, provider: LLMProvider | None, opts: AnalysisOptions) -> Analysis:
    row = db.query_one("SELECT task_id, generated_code FROM samples WHERE sample_id=?", (sample_id,))
    if not row or not row["generated_code"]:
        raise ValueError(f"Sample {sample_id} has no generated code to analyze.")
    task = TASKS.get(row["task_id"])
    a = analyze_code(row["generated_code"], task, provider, opts)
    save_analysis(db, sample_id, a)
    return a


def remediate_sample(db: Database, sample_id: int, provider: LLMProvider, opts: AnalysisOptions,
                     analysis: Analysis | None = None) -> tuple[RemediationResult, VerificationResult]:
    row = db.query_one("SELECT task_id, generated_code FROM samples WHERE sample_id=?", (sample_id,))
    if not row or not row["generated_code"]:
        raise ValueError(f"Sample {sample_id} has no generated code.")
    task = get_task(row["task_id"])
    code = row["generated_code"]
    if analysis is None:
        analysis = analyze_sample(db, sample_id, provider, opts)

    scanner_findings = [f.to_dict() for f in analysis.counted_findings(opts)]
    review_findings = [f.to_dict() for f in analysis.review.findings] if analysis.review.ok else []
    oracle_notes = []
    if analysis.oracle:
        oracle_notes += [f"forbidden pattern present: {h['pattern']} (line {h['line']})" for h in analysis.oracle.forbidden_hits]
        oracle_notes += [f"required safeguard missing (pattern: {m['pattern']})" for m in analysis.oracle.missing_required]

    rem = RemediationAgent(provider).remediate(task, code, scanner_findings, review_findings, oracle_notes)
    if rem.status != "OK":
        ver = VerificationResult(NOT_VERIFIED, [f"Remediation did not produce code: {rem.error}"])
    else:
        verifier = VerificationAgent(opts.scanners, opts.scanner_timeout, opts.min_severity, opts.ignored_rule_ids)
        ver = verifier.verify(task, code, rem.fixed_code, analysis.scan, analysis.oracle)
    save_remediation(db, sample_id, rem, ver)
    return rem, ver
