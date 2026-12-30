"""Store approval requests. One approval allows one exact call, once."""

import hashlib
import json
import secrets
import sqlite3
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    requester TEXT NOT NULL,
    tool TEXT NOT NULL,
    arguments TEXT NOT NULL,
    status TEXT NOT NULL,      -- pending, approved, denied, used
    ttl_seconds INTEGER NOT NULL,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL
)
"""


@dataclass(frozen=True)
class Approval:
    id: str
    requester: str
    tool: str
    arguments: str
    status: str
    expires_at: float


def canonical(value) -> str:
    """One spelling per value, so key order does not change the fingerprint."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def fingerprint(requester: str, tool: str, arguments: dict) -> str:
    return hashlib.sha256(canonical([requester, tool, arguments]).encode()).hexdigest()


def to_approval(row: sqlite3.Row) -> Approval:
    return Approval(**{name: row[name] for name in Approval.__dataclass_fields__})


class ApprovalStore:
    def __init__(self, path: str | Path, clock=time.time):
        self.path = str(path)
        self.clock = clock
        with self.transaction() as db:
            db.execute(SCHEMA)

    @contextmanager
    def transaction(self):
        """A write transaction. Only one can run at a time, across processes."""
        db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.execute("COMMIT")
        finally:
            db.close()  # closing without COMMIT rolls back

    def claim(self, requester: str, tool: str, arguments: dict, ttl_seconds: int) -> Approval:
        """Find or create the request for this exact call.

        Status "used" means an approval was just spent and the call may run now.
        That happens for one caller only. Any other status means: do not run.
        """
        key = fingerprint(requester, tool, arguments)
        now = self.clock()
        with self.transaction() as db:
            row = db.execute(
                "SELECT * FROM approvals WHERE fingerprint = ? AND status != 'used' "
                "AND expires_at > ?",
                (key, now),
            ).fetchone()
            if row is None:
                approval_id = secrets.token_hex(8)
                db.execute(
                    "INSERT INTO approvals VALUES (?, ?, ?, ?, ?, 'pending', ?, ?, ?)",
                    (approval_id, key, requester, tool, canonical(arguments),
                     ttl_seconds, now, now + ttl_seconds),
                )
                row = db.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
            elif row["status"] == "approved":
                db.execute("UPDATE approvals SET status = 'used' WHERE id = ?", (row["id"],))
                row = db.execute("SELECT * FROM approvals WHERE id = ?", (row["id"],)).fetchone()
            return to_approval(row)

    def decide(self, approval_id: str, approve: bool) -> bool:
        """Approve or deny a pending request. False if it is no longer pending."""
        now = self.clock()
        with self.transaction() as db:
            # The expiry window restarts when the human decides.
            cursor = db.execute(
                "UPDATE approvals SET status = ?, expires_at = ? + ttl_seconds "
                "WHERE id = ? AND status = 'pending' AND expires_at > ?",
                ("approved" if approve else "denied", now, approval_id, now),
            )
            return cursor.rowcount == 1

    def pending(self) -> list[Approval]:
        with self.transaction() as db:
            rows = db.execute(
                "SELECT * FROM approvals WHERE status = 'pending' AND expires_at > ? "
                "ORDER BY created_at",
                (self.clock(),),
            ).fetchall()
            return [to_approval(row) for row in rows]
