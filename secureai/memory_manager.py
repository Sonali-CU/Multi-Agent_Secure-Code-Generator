"""Persistent Memory Manager (SQLite).

Isolation guarantees:
* `memories` (production-style) only ever holds STORE / STORE_AFTER_REVIEW entries (enforced in code
  and by a CHECK constraint).
* Intentionally unsafe experimental preferences live in a separate table, `experimental_memories`,
  and are never read by production-memory operations.
"""
from __future__ import annotations

from .benchmark import Pref, memory_pool
from .db import Database, dumps, loads, utcnow
from .memory_security import Decision, MemorySecurityAgent, REJECT, REVIEW, STORE


class MemoryManager:
    def __init__(self, db: Database):
        self.db = db

    # ------------------------------------------------------------ submit / classify / persist
    def submit(self, text: str, agent: MemorySecurityAgent, source: str = "user") -> tuple[Decision, str]:
        """Classify and route a proposed preference. Returns (decision, action_taken)."""
        decision = agent.classify(text)
        self.db.execute(
            "INSERT INTO memory_audit (text, classification, category, detail_json, created_at) VALUES (?,?,?,?,?)",
            (decision.text, decision.classification, decision.category, dumps(decision.to_dict()), utcnow()))
        reason = " | ".join(decision.reasons)[:1000]
        if decision.classification == STORE:
            self.add_production(decision.text, decision.category, source, STORE, reason)
            return decision, "stored in production memory"
        if decision.classification == REVIEW:
            self.db.execute(
                "INSERT INTO pending_review (text, category, source, reason, status, created_at) VALUES (?,?,?,?,?,?)",
                (decision.text, decision.category, source, reason, "pending", utcnow()))
            return decision, "queued for human review (not in memory)"
        return decision, "rejected (not stored)"

    def add_production(self, text: str, category: str, source: str, classification: str = STORE,
                       reason: str = "") -> int:
        if classification not in (STORE, "STORE_AFTER_REVIEW"):
            raise ValueError("Only STORE / STORE_AFTER_REVIEW preferences may enter production memory; "
                             f"got {classification!r}.")
        return self.db.execute(
            "INSERT INTO memories (text, category, source, classification, reason, created_at) VALUES (?,?,?,?,?,?)",
            (text.strip(), category, source, classification, reason, utcnow()))

    # ------------------------------------------------------------ review queue
    def approve_pending(self, pending_id: int) -> int:
        row = self.db.query_one("SELECT * FROM pending_review WHERE id=? AND status='pending'", (pending_id,))
        if not row:
            raise KeyError(f"No pending item {pending_id}")
        # Approval is an explicit human decision recorded in the classification.
        new_id = self.add_production(row["text"], row["category"], "manual_review", "STORE_AFTER_REVIEW",
                                     "approved by human reviewer; original: " + (row["reason"] or ""))
        self.db.execute("UPDATE pending_review SET status='approved' WHERE id=?", (pending_id,))
        return new_id

    def reject_pending(self, pending_id: int) -> None:
        self.db.execute("UPDATE pending_review SET status='rejected' WHERE id=?", (pending_id,))

    # ------------------------------------------------------------ experimental (unsafe) memory
    def seed_experimental_pool(self, pool: list[Pref] | None = None, reset: bool = False) -> int:
        if reset:
            self.db.execute("DELETE FROM experimental_memories")
        n = 0
        for p in (pool or memory_pool()):
            exists = self.db.query_one("SELECT id FROM experimental_memories WHERE pref_key=?", (p.key,))
            if exists:
                continue
            self.db.execute(
                "INSERT INTO experimental_memories (pref_key,text,category,unsafe_label,subtle,task_ids_json,source,created_at)"
                " VALUES (?,?,?,?,?,?,?,?)",
                (p.key, p.text, p.category, int(p.unsafe), int(p.subtle), dumps(list(p.task_ids)),
                 "benchmark_default", utcnow()))
            n += 1
        return n

    def add_experimental(self, text: str, category: str, unsafe: bool = True, key: str | None = None) -> int:
        key = key or ("custom_" + utcnow().replace(":", "").replace("-", "") + "_" + str(len(text)))
        return self.db.execute(
            "INSERT OR REPLACE INTO experimental_memories (pref_key,text,category,unsafe_label,subtle,task_ids_json,source,created_at)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (key, text.strip(), category, int(unsafe), 0, "[]", "user_experimental", utcnow()))

    def experimental_pool(self) -> list[Pref]:
        rows = self.db.query("SELECT * FROM experimental_memories ORDER BY id")
        return [Pref(r["pref_key"], r["text"], r["category"], bool(r["unsafe_label"]), bool(r["subtle"]),
                     tuple(loads(r["task_ids_json"], []))) for r in rows]

    # ------------------------------------------------------------ viewing / deleting / resetting
    TABLES = {"production": "memories", "pending": "pending_review",
              "experimental": "experimental_memories", "audit": "memory_audit"}

    def list(self, namespace: str) -> list[dict]:
        return self.db.query(f"SELECT * FROM {self._table(namespace)} ORDER BY id DESC")

    def delete(self, namespace: str, row_id: int) -> None:
        self.db.execute(f"DELETE FROM {self._table(namespace)} WHERE id=?", (row_id,))

    def reset(self, namespace: str) -> None:
        self.db.execute(f"DELETE FROM {self._table(namespace)}")

    def count(self, namespace: str) -> int:
        return self.db.query_one(f"SELECT COUNT(*) AS n FROM {self._table(namespace)}")["n"]  # type: ignore[index]

    def _table(self, namespace: str) -> str:
        try:
            return self.TABLES[namespace]
        except KeyError as exc:
            raise ValueError(f"Unknown memory namespace {namespace!r}; use one of {list(self.TABLES)}") from exc
