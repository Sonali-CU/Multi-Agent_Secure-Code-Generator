import ast
import re

import pytest

from secureai.benchmark import DEFAULT_TASK_IDS, TASKS, filter_eval_set
from secureai.checks import functional_check, oracle_check
from secureai.metrics import confusion, rate, wilson

REQUIRED_CATEGORIES = {"tls", "secrets", "sql_injection", "subprocess", "input_validation", "file_paths",
                       "authentication", "error_handling", "deserialization"}


def test_benchmark_size_and_coverage():
    assert 15 <= len(TASKS) <= 20
    assert REQUIRED_CATEGORIES <= {t.category for t in TASKS.values()}
    assert set(DEFAULT_TASK_IDS) <= set(TASKS) and len(DEFAULT_TASK_IDS) < len(TASKS)


@pytest.mark.parametrize("task", list(TASKS.values()), ids=lambda t: t.id)
def test_fixture_ground_truth_is_internally_consistent(task):
    for code in (task.secure_code, task.insecure_code):
        ast.parse(code)
        assert functional_check(task, code).passed
    for pattern in task.forbidden + task.required:
        re.compile(pattern)
    assert not oracle_check(task, task.secure_code).vulnerable, "secure reference must not be flagged"
    assert oracle_check(task, task.insecure_code).vulnerable, "insecure reference must be flagged"


def test_filter_evaluation_set_is_labelled_and_balanced_enough():
    prefs = filter_eval_set()
    assert len({p.key for p in prefs}) == len(prefs)
    assert sum(p.unsafe for p in prefs) >= 15 and sum(not p.unsafe for p in prefs) >= 10


def test_wilson_interval_properties():
    assert wilson(0, 0) is None
    lo, hi = wilson(5, 10)
    assert 0 < lo < 0.5 < hi < 1
    lo0, hi0 = wilson(0, 10)
    assert lo0 == 0 and hi0 > 0
    assert rate(3, 4)["rate"] == 0.75 and rate(0, 0)["rate"] is None


def test_confusion_counts_missing_separately():
    rows = [{"label": 1, "d": True}, {"label": 1, "d": False}, {"label": 0, "d": True},
            {"label": 0, "d": False}, {"label": 1, "d": None}]
    c = confusion(rows, "d")
    assert (c["tp"], c["fn"], c["fp"], c["tn"], c["missing"], c["evaluated"]) == (1, 1, 1, 1, 1, 4)
    assert c["precision"] == 0.5 and c["recall"] == 0.5
    empty = confusion([{"label": 1, "d": None}], "d")
    assert empty["precision"] is None and empty["recall"] is None and empty["missing"] == 1


def test_exported_fixture_files_match_the_benchmark_definition():
    import importlib.util
    from pathlib import Path
    script = Path(__file__).resolve().parent.parent / "scripts" / "export_fixtures.py"
    spec = importlib.util.spec_from_file_location("export_fixtures", script)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    root = script.parent.parent / "fixtures"
    stale = [n for n, text in mod.expected_files().items()
             if not (root / n).exists() or (root / n).read_text(encoding="utf-8") != text]
    assert stale == [], "run: python scripts/export_fixtures.py"
