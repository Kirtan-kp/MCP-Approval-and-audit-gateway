"""Store approval requests. One approval allows one exact call, once."""

import hashlib
import secrets
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path

from mcp_gateway.audit import AuditLog, canonical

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


class SelfApproval(Exception):
    """A requester tried to approve their own call."""


@dataclass(frozen=True)
class Approval:
    id: str
    requester: str
    tool: str
    arguments: str
    status: str
    expires_at: float


def fingerprint(requester: str, tool: str, arguments: dict) -> str:
    return hashlib.sha256(canonical([requester, tool, arguments]).encode()).hexdigest()


def to_approval(row: sqlite3.Row) -> Approval:
    return Approval(**{name: row[name] for name in Approval.__dataclass_fields__})


class ApprovalStore:
    def __init__(self, path: str | Path, clock=time.time):
        self.audit = AuditLog(path, clock)
        self.clock = clock
        with self.audit.transaction() as db:
            db.execute(SCHEMA)

    def claim(self, requester: str, tool: str, arguments: dict, ttl_seconds: int) -> Approval:
        """Find or create the request for this exact call.

        Status "used" means an approval was just spent and the call may run now.
        That happens for one caller only. Any other status means: do not run.
        """
        key = fingerprint(requester, tool, arguments)
        now = self.clock()
        with self.audit.transaction() as db:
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
                self._record(db, "approval_requested", row)
            elif row["status"] == "approved":
                db.execute("UPDATE approvals SET status = 'used' WHERE id = ?", (row["id"],))
                row = db.execute("SELECT * FROM approvals WHERE id = ?", (row["id"],)).fetchone()
                self._record(db, "approval_used", row)
            return to_approval(row)

    def _record(self, db, event: str, row: sqlite3.Row, **extra) -> None:
        self.audit.record(
            db, event, approval=row["id"], requester=row["requester"],
            tool=row["tool"], call=row["fingerprint"], **extra,
        )

    def decide(self, approval_id: str, approve: bool, approver: str = "approver") -> bool:
        """Approve or deny a pending request. False if it is no longer pending."""
        now = self.clock()
        with self.audit.transaction() as db:
            row = db.execute(
                "SELECT requester FROM approvals WHERE id = ?", (approval_id,)
            ).fetchone()
            if approve and row and row["requester"].casefold() == approver.casefold():
                raise SelfApproval
            # The expiry window restarts when the human decides.
            cursor = db.execute(
                "UPDATE approvals SET status = ?, expires_at = ? + ttl_seconds "
                "WHERE id = ? AND status = 'pending' AND expires_at > ?",
                ("approved" if approve else "denied", now, approval_id, now),
            )
            if cursor.rowcount != 1:
                return False
            row = db.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
            event = "approved" if approve else "rejected"
            self._record(db, event, row, approver=approver)
            return True

    def pending(self) -> list[Approval]:
        with self.audit.transaction() as db:
            rows = db.execute(
                "SELECT * FROM approvals WHERE status = 'pending' AND expires_at > ? "
                "ORDER BY created_at",
                (self.clock(),),
            ).fetchall()
            return [to_approval(row) for row in rows]
