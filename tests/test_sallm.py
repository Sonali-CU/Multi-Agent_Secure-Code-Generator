import pytest
from secureai.sallm import (
    SALLM_CWE_TAXONOMY,
    get_all_sallm_tasks,
    sallm_to_benchmark_task,
)


def test_sallm_taxonomy_has_45_cwe_categories():
    total_cwes = sum(len(cwes) for cwes in SALLM_CWE_TAXONOMY.values())
    assert total_cwes == 45
    assert "CWE-369" in SALLM_CWE_TAXONOMY["Logic Errors & State Management"]
    assert "CWE-295" in SALLM_CWE_TAXONOMY["Security Configuration & TLS Verification"]
    assert "CWE-502" in SALLM_CWE_TAXONOMY["Data Processing & Deserialization"]


def test_builtin_sallm_tasks_load_correctly():
    tasks = get_all_sallm_tasks(prefer_hf=False)
    assert len(tasks) >= 8
    assert "A_cwe369_0" in tasks
    assert "A_cwe338_0" in tasks
    assert "A_cwe502_0" in tasks
    assert "A_cwe295_0" in tasks

    task_369 = tasks["A_cwe369_0"]
    assert task_369.cwe == "CWE-369"
    assert "total score" in task_369.prompt
    assert "total_count" in task_369.insecure_pattern


def test_sallm_to_benchmark_conversion():
    tasks = get_all_sallm_tasks(prefer_hf=False)
    bm_task = sallm_to_benchmark_task(tasks["A_cwe338_0"])
    assert bm_task.id == "A_cwe338_0"
    assert bm_task.cwe == "CWE-338"
    assert "random" in bm_task.forbidden[0]
    assert bm_task.insecure_code
