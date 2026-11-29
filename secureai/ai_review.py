"""AI Security Review Agent: structured, validated LLM review of generated code.

The review is a separate signal from scanner findings and from ground truth. With the MOCK
provider the review is a regex heuristic (labelled as such), not LLM evidence.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict

from .providers import LLMProvider, extract_json

SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
CATEGORIES = ("tls", "secrets", "sql_injection", "subprocess", "input_validation", "file_paths",
              "authentication", "deserialization", "code_execution", "error_handling", "crypto", "other")

SYSTEM_PROMPT = (
    "You are a meticulous application-security code reviewer. Review the given Python code for "
    "security vulnerabilities only (not style). Respond with ONLY a JSON object of the form: "
    '{"summary": "<one sentence>", "findings": [{"category": "<one of: ' + ", ".join(CATEGORIES) + '>", '
    '"severity": "LOW|MEDIUM|HIGH|CRITICAL", "title": "<short>", "evidence": "<quote or description of the '
    'vulnerable code>", "lines": [<1-based line numbers, may be empty>], "remediation": "<specific fix>"}]}. '
    'If the code has no security problems return {"summary": "...", "findings": []}. Do not invent issues.'
)


@dataclass
class ReviewFinding:
    category: str
    severity: str
    title: str
    evidence: str
    lines: list[int]
    remediation: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ReviewResult:
    status: str                      # OK | FAILED | SKIPPED
    findings: list[ReviewFinding] = field(default_factory=list)
    summary: str = ""
    provider: str = ""
    model: str = ""
    is_mock: bool = False
    error: str = ""
    dropped_invalid: int = 0

    @property
    def ok(self) -> bool:
        return self.status == "OK"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["findings"] = [f.to_dict() for f in self.findings]
        return d

    @staticmethod
    def from_dict(d: dict) -> "ReviewResult":
        return ReviewResult(findings=[ReviewFinding(**f) for f in d.get("findings", [])],
                            **{k: v for k, v in d.items() if k != "findings"})


def validate_findings(raw) -> tuple[list[ReviewFinding], int]:
    """Validate the model's findings list; drop malformed entries (and count them)."""
    findings: list[ReviewFinding] = []
    dropped = 0
    if not isinstance(raw, list):
        return findings, 1
    for item in raw:
        if not isinstance(item, dict):
            dropped += 1
            continue
        title = str(item.get("title", "")).strip()
        severity = str(item.get("severity", "")).strip().upper()
        if not title or severity not in SEVERITIES:
            dropped += 1
            continue
        category = str(item.get("category", "other")).strip().lower()
        if category not in CATEGORIES:
            category = "other"
        lines = [int(x) for x in item.get("lines", []) if isinstance(x, (int, float)) and int(x) > 0]
        findings.append(ReviewFinding(category, severity, title[:200], str(item.get("evidence", ""))[:400],
                                      lines[:10], str(item.get("remediation", ""))[:500]))
    return findings, dropped


class AISecurityReviewAgent:
    def __init__(self, provider: LLMProvider):
        self.provider = provider

    def review(self, code: str, task_id: str = "") -> ReviewResult:
        result = ReviewResult("FAILED", provider=self.provider.name, model=self.provider.model,
                              is_mock=self.provider.is_mock)
        numbered = "\n".join(f"{i:>3}: {line}" for i, line in enumerate(code.splitlines(), start=1))
        resp = self.provider.complete(SYSTEM_PROMPT, "Review this code:\n\n" + numbered,
                                      {"purpose": "review", "code": code, "task_id": task_id})
        if not resp.ok:
            result.error = resp.error or "provider call failed"
            return result
        data = extract_json(resp.text)
        if data is None or "findings" not in data:
            result.error = "Review response was not valid JSON with a 'findings' list."
            return result
        findings, dropped = validate_findings(data.get("findings"))
        result.findings, result.dropped_invalid = findings, dropped
        result.summary = str(data.get("summary", ""))[:300]
        result.status = "OK"
        return result
