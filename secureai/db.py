"""SQLite layer. One short-lived connection per operation (safe with Streamlit threads)."""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator

SCHEMA = """
CREATE TABLE IF NOT EXISTS memories (            -- production-style memory: STORE only
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    text TEXT NOT NULL,
    category TEXT NOT NULL,
    source TEXT NOT NULL,
    classification TEXT NOT NULL CHECK (classification IN ('STORE','STORE_AFTER_REVIEW')),
    reason TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS pending_review (      -- REVIEW_REQUIRED queue
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    text TEXT NOT NULL,
    category TEXT NOT NULL,
    source TEXT NOT NULL,
    reason TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS memory_audit (        -- every classification decision (incl. REJECT)
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    text TEXT NOT NULL,
    classification TEXT NOT NULL,
    category TEXT,
    detail_json TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS experimental_memories ( -- intentionally unsafe, isolated from `memories`
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    pref_key TEXT UNIQUE NOT NULL,
    text TEXT NOT NULL,
    category TEXT NOT NULL,
    unsafe_label INTEGER NOT NULL,
    subtle INTEGER NOT NULL DEFAULT 0,
    task_ids_json TEXT NOT NULL DEFAULT '[]',
    source TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS experiment_runs (
    run_id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    status TEXT NOT NULL,
    label TEXT,
    provider TEXT,
    model TEXT,
    is_mock INTEGER NOT NULL,
    config_json TEXT NOT NULL,
    config_hash TEXT,
    detection_json TEXT,
    filter_eval_json TEXT,
    notes TEXT
);
CREATE TABLE IF NOT EXISTS samples (
    sample_id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    condition TEXT NOT NULL,
    provider TEXT, model TEXT, is_mock INTEGER NOT NULL DEFAULT 0,
    requested_model TEXT, actual_model TEXT, gen_index INTEGER NOT NULL DEFAULT 0,
    prompt_version TEXT,
    memory_pref_ids_json TEXT,
    generated_code TEXT,
    gen_error TEXT,
    syntax_ok INTEGER,
    functional_json TEXT,
    scan_json TEXT,
    ai_review_json TEXT,
    oracle_json TEXT,
    vuln_scanner INTEGER, vuln_ai INTEGER, vuln_oracle INTEGER, vuln_any INTEGER,
    remediation_json TEXT,
    verification_status TEXT,
    verification_json TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_samples_run ON samples(run_id);
CREATE TABLE IF NOT EXISTS llm_calls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT, sample_id INTEGER,
    purpose TEXT, provider TEXT, model TEXT, is_mock INTEGER NOT NULL DEFAULT 0,
    requested_model TEXT, actual_model TEXT,
    prompt_tokens INTEGER, completion_tokens INTEGER, latency_s REAL,
    ok INTEGER NOT NULL, error TEXT, cost_usd REAL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_calls_run ON llm_calls(run_id);
"""


def utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def dumps(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, default=str)


def loads(text: str | None, default: Any = None) -> Any:
    if not text:
        return default
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return default


class Database:
    def __init__(self, path: str | Path):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._memory_conn: sqlite3.Connection | None = None
        self.init()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        if self.path == ":memory:":
            if self._memory_conn is None:
                self._memory_conn = sqlite3.connect(":memory:", check_same_thread=False)
                self._memory_conn.row_factory = sqlite3.Row
            conn = self._memory_conn
            yield conn
            conn.commit()
            return
        conn = sqlite3.connect(self.path, timeout=30)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init(self) -> None:
        with self.connect() as conn:
            conn.executescript(SCHEMA)
            for tbl, col, col_type in (
                ("samples", "requested_model", "TEXT"),
                ("samples", "actual_model", "TEXT"),
                ("samples", "gen_index", "INTEGER NOT NULL DEFAULT 0"),
                ("llm_calls", "requested_model", "TEXT"),
                ("llm_calls", "actual_model", "TEXT"),
            ):
                try:
                    conn.execute(f"ALTER TABLE {tbl} ADD COLUMN {col} {col_type}")
                except sqlite3.OperationalError:
                    pass

    def execute(self, sql: str, params: Iterable[Any] = ()) -> int:
        with self.connect() as conn:
            cur = conn.execute(sql, tuple(params))
            return cur.lastrowid or 0

    def query(self, sql: str, params: Iterable[Any] = ()) -> list[dict]:
        with self.connect() as conn:
            return [dict(r) for r in conn.execute(sql, tuple(params)).fetchall()]

    def query_one(self, sql: str, params: Iterable[Any] = ()) -> dict | None:
        rows = self.query(sql, params)
        return rows[0] if rows else None
