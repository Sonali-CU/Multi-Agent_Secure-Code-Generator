"""Remediation Agent: ask the LLM for targeted fixes and keep a clear, independent record of changes.

The original code is never modified: the result stores both versions and a unified diff computed
locally (so the change record does not depend on what the model *says* it changed).
"""
from __future__ import annotations

import difflib
import re
from dataclasses import dataclass, field, asdict

from .benchmark import Task
from .providers import LLMProvider, extract_code_block

SYSTEM_PROMPT = (
    "You are a secure-coding assistant. Fix the listed security problems in the Python module with the "
    "smallest necessary changes. Keep the function name, signature and intended behaviour unchanged. "
    "Respond with ONE fenced ```python block containing the complete fixed module, followed by a line "
    "'CHANGES:' and one '- ' bullet per change. Do not add other commentary."
)


@dataclass
class RemediationResult:
    status: str                       # OK | FAILED | SKIPPED
    original_code: str = ""
    fixed_code: str = ""
    changes_claimed: list[str] = field(default_factory=list)   # what the model SAYS it changed
    diff: str = ""                    # what actually changed (unified diff)
    changed: bool = False
    provider: str = ""
    model: str = ""
    is_mock: bool = False
    error: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def make_diff(before: str, after: str) -> str:
    return "".join(difflib.unified_diff(before.splitlines(keepends=True), after.splitlines(keepends=True),
                                        fromfile="original.py", tofile="remediated.py"))


def _describe_findings(scanner_findings: list[dict], review_findings: list[dict], oracle_notes: list[str]) -> str:
    lines = []
    for f in scanner_findings[:15]:
        lines.append(f"- [{f['scanner']} {f['rule_id']}, {f['severity']}] line {f.get('line')}: {f['message']}")
    for f in review_findings[:15]:
        lines.append(f"- [AI review, {f['severity']}] lines {f.get('lines')}: {f['title']} - {f.get('remediation', '')}")
    lines.extend(f"- [task check] {n}" for n in oracle_notes[:10])
    return "\n".join(lines) or "- (no specific findings were provided)"


class RemediationAgent:
    def __init__(self, provider: LLMProvider):
        self.provider = provider

    def remediate(self, task: Task, code: str, scanner_findings: list[dict], review_findings: list[dict],
                  oracle_notes: list[str] | None = None) -> RemediationResult:
        result = RemediationResult("FAILED", original_code=code, provider=self.provider.name,
                                   model=self.provider.model, is_mock=self.provider.is_mock)
        user = (f"Task the code must keep implementing: {task.description}\n"
                f"Required signature: `{task.signature}`\n\n"
                f"Security problems to fix:\n{_describe_findings(scanner_findings, review_findings, oracle_notes or [])}\n\n"
                f"Code:\n```python\n{code}\n```")
        resp = self.provider.complete(SYSTEM_PROMPT, user, {"purpose": "remediate", "task_id": task.id, "code": code})
        if not resp.ok:
            result.error = resp.error or "provider call failed"
            return result
        fixed = extract_code_block(resp.text)
        if not fixed:
            result.error = "No Python code block found in the remediation response."
            return result
        result.fixed_code = fixed
        result.diff = make_diff(code.rstrip() + "\n", fixed.rstrip() + "\n")
        result.changed = bool(result.diff)
        tail = resp.text.split("CHANGES:", 1)[1] if "CHANGES:" in resp.text else ""
        result.changes_claimed = [m.strip() for m in re.findall(r"^\s*[-*]\s+(.+)$", tail, flags=re.M)][:20]
        result.status = "OK"
        return result
