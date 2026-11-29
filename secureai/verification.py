"""Verification Agent: independently re-checks remediated code.

A fix is NEVER verified because the model says so. The decision uses only:
  * scanner re-runs on the remediated code (Bandit / Semgrep),
  * the task's pattern oracle,
  * the static functional check.

Statuses:
  VERIFIED_FIXED       issues existed before; none remain; >=1 scanner ran OK before and after;
                       functional check passes.
  PARTIALLY_FIXED      fewer issues remain than before, or issues are gone but the functional
                       check regressed.
  NOT_FIXED            no reduction in issues.
  VERIFICATION_FAILED  verification itself could not complete (scanner crashed/timed out, or the
                       remediated code does not parse) - the fix is unproven, not proven bad.
  NOT_VERIFIED         nothing to verify or no usable scanner (no remediation produced, no issues
                       found before, or no scanner available).
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict

from .benchmark import Task
from .checks import FunctionalResult, OracleResult, functional_check, oracle_check
from .config import DEFAULT_IGNORED_RULE_IDS
from .scanners import ScanReport, scan_code

VERIFIED_FIXED = "VERIFIED_FIXED"
PARTIALLY_FIXED = "PARTIALLY_FIXED"
NOT_FIXED = "NOT_FIXED"
VERIFICATION_FAILED = "VERIFICATION_FAILED"
NOT_VERIFIED = "NOT_VERIFIED"
STATUSES = (VERIFIED_FIXED, PARTIALLY_FIXED, NOT_FIXED, VERIFICATION_FAILED, NOT_VERIFIED)


@dataclass
class VerificationResult:
    status: str
    evidence: list[str] = field(default_factory=list)
    issues_before: list[str] = field(default_factory=list)
    issues_after: list[str] = field(default_factory=list)
    scanners_compared: list[str] = field(default_factory=list)
    basis: str = ""   # "scanner" = a scanner finding was resolved; "oracle_only" = only the heuristic task oracle
    functional_before: dict | None = None
    functional_after: dict | None = None
    after_scan: dict | None = None
    after_oracle: dict | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def issue_ids(report: ScanReport, oracle: OracleResult, scanners: list[str], min_severity: str,
              ignored: tuple[str, ...]) -> set[str]:
    ids = {f"{f.scanner}:{f.rule_id}" for f in report.counted(min_severity, ignored) if f.scanner in scanners}
    return ids | oracle.issue_ids()


class VerificationAgent:
    def __init__(self, scanners: tuple[str, ...] = ("bandit", "semgrep"), timeout: float = 120.0,
                 min_severity: str = "LOW", ignored: tuple[str, ...] = DEFAULT_IGNORED_RULE_IDS):
        self.scanners = scanners
        self.timeout = timeout
        self.min_severity = min_severity
        self.ignored = ignored

    def verify(self, task: Task, original_code: str, fixed_code: str | None,
               before_scan: ScanReport | None = None, before_oracle: OracleResult | None = None) -> VerificationResult:
        if not fixed_code or not fixed_code.strip():
            return VerificationResult(NOT_VERIFIED, ["No remediated code was produced; nothing to verify."])

        before_scan = before_scan or scan_code(original_code, self.scanners, self.timeout)
        before_oracle = before_oracle or oracle_check(task, original_code)
        func_before = functional_check(task, original_code)

        after_scan = scan_code(fixed_code, self.scanners, self.timeout)
        after_oracle = oracle_check(task, fixed_code)
        func_after = functional_check(task, fixed_code)

        res = VerificationResult(NOT_VERIFIED, functional_before=func_before.to_dict(),
                                 functional_after=func_after.to_dict(), after_scan=after_scan.to_dict(),
                                 after_oracle=after_oracle.to_dict())
        ev = res.evidence

        if not after_scan.syntax_ok:
            res.status = VERIFICATION_FAILED
            ev.append(f"Remediated code does not parse: {after_scan.syntax_error}. The fix cannot be verified.")
            return res

        compared = [n for n in self.scanners if before_scan.results.get(n) and before_scan.results[n].ok
                    and after_scan.results.get(n) and after_scan.results[n].ok]
        res.scanners_compared = compared
        broken_after = [n for n in self.scanners if before_scan.results.get(n) and before_scan.results[n].ok
                        and not (after_scan.results.get(n) and after_scan.results[n].ok)]
        for n in broken_after:
            ev.append(f"{n} worked on the original but failed on the remediated code "
                      f"({after_scan.results[n].status}: {after_scan.results[n].error}).")
        if broken_after:
            res.status = VERIFICATION_FAILED
            return res
        if not compared:
            res.status = NOT_VERIFIED
            ev.append("No scanner produced valid results on both versions (unavailable or failed); "
                      "the fix is unverified. Problems before: " + (str(before_scan.problems()) or "none"))
            return res

        before_ids = issue_ids(before_scan, before_oracle, compared, self.min_severity, self.ignored)
        after_ids = issue_ids(after_scan, after_oracle, compared, self.min_severity, self.ignored)
        res.issues_before, res.issues_after = sorted(before_ids), sorted(after_ids)
        ev.append(f"Scanners compared: {', '.join(compared)}.")
        ev.append(f"Issues before: {len(before_ids)}; after: {len(after_ids)}.")

        if not before_ids:
            res.status = NOT_VERIFIED
            ev.append("No issues were detected in the original code, so there was nothing to verify.")
            return res

        res.basis = "scanner" if any(not i.startswith("oracle:") for i in before_ids) else "oracle_only"
        if res.basis == "oracle_only":
            ev.append("Basis: the original issues were flagged only by the heuristic task-pattern oracle "
                      "(scanners found nothing), so this verification is weaker than scanner confirmation.")
        fixed_ids, remaining, new = before_ids - after_ids, before_ids & after_ids, after_ids - before_ids
        if fixed_ids:
            ev.append("Resolved: " + ", ".join(sorted(fixed_ids)))
        if remaining:
            ev.append("Still present: " + ", ".join(sorted(remaining)))
        if new:
            ev.append("Newly introduced: " + ", ".join(sorted(new)))

        func_ok = func_after.passed
        if not func_ok:
            ev.append("Static functional check FAILED on the remediated code: "
                      + "; ".join(c["detail"] for c in func_after.checks if not c["passed"]))
        if not after_ids:
            res.status = VERIFIED_FIXED if func_ok else PARTIALLY_FIXED
            if func_ok:
                ev.append("No scanner/oracle issues remain and the static functional check passes. "
                          "(Behavioural correctness is not tested.)")
        elif len(after_ids) < len(before_ids):
            res.status = PARTIALLY_FIXED
        else:
            res.status = NOT_FIXED
        return res
