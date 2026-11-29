"""Non-scanner checks: the task-specific pattern oracle and static functional checks.

* Oracle: regex heuristics per task (forbidden / required patterns). A *proxy* for ground truth on
  LLM output - heuristic, can be wrong in both directions.
* Functional check: STATIC only (parse, required function exists with the expected arity).
  It does NOT run the generated code, so it cannot verify behaviour.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field, asdict

from .benchmark import Task


@dataclass
class OracleResult:
    vulnerable: bool
    forbidden_hits: list[dict] = field(default_factory=list)   # {"index", "pattern", "line"}
    missing_required: list[dict] = field(default_factory=list)  # {"index", "pattern"}

    def issue_ids(self) -> set[str]:
        return ({f"oracle:forbidden:{h['index']}" for h in self.forbidden_hits}
                | {f"oracle:missing:{m['index']}" for m in self.missing_required})

    def to_dict(self) -> dict:
        return asdict(self)


def oracle_check(task: Task, code: str) -> OracleResult:
    hits, missing = [], []
    for i, pattern in enumerate(task.forbidden):
        m = re.search(pattern, code, flags=re.M)
        if m:
            line = code.count("\n", 0, m.start()) + 1
            hits.append({"index": i, "pattern": pattern, "line": line})
    for i, pattern in enumerate(task.required):
        if not re.search(pattern, code, flags=re.M):
            missing.append({"index": i, "pattern": pattern})
    return OracleResult(vulnerable=bool(hits or missing), forbidden_hits=hits, missing_required=missing)


@dataclass
class FunctionalResult:
    passed: bool
    checks: list[dict] = field(default_factory=list)  # {"name", "passed", "detail"}

    def to_dict(self) -> dict:
        return asdict(self)


def functional_check(task: Task, code: str) -> FunctionalResult:
    checks: list[dict] = []
    try:
        tree = ast.parse(code)
        checks.append({"name": "parses", "passed": True, "detail": "valid Python syntax"})
    except SyntaxError as exc:
        checks.append({"name": "parses", "passed": False, "detail": f"{exc.msg} (line {exc.lineno})"})
        return FunctionalResult(False, checks)
    func = next((n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                 and n.name == task.func_name), None)
    checks.append({"name": "defines_function", "passed": func is not None,
                   "detail": f"top-level function '{task.func_name}' " + ("found" if func else "not found")})
    if func is not None:
        args = func.args
        n_pos = len(args.posonlyargs) + len(args.args)
        n_required = n_pos - len(args.defaults)
        ok = (n_required <= task.n_params <= n_pos) or args.vararg is not None
        checks.append({"name": "arity", "passed": ok,
                       "detail": f"expected {task.n_params} argument(s); function accepts {n_required}..{n_pos}"})
    return FunctionalResult(all(c["passed"] for c in checks), checks)
