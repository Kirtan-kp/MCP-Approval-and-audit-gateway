"""Append-only audit log in which each record includes the previous record's hash.

The newest hash is also saved in a second file, the anchor, so that cutting off
or rewriting the whole chain in the database is noticed too. Someone who can edit
both files can still forge the log: keep a copy of the hash elsewhere for that.
"""

import hashlib
import json
import logging
import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path

logger = logging.getLogger("mcp_gateway")

SCHEMA = """
CREATE TABLE IF NOT EXISTS audit (
    seq INTEGER PRIMARY KEY,
    at REAL NOT NULL,
    event TEXT NOT NULL,
    data TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
)
"""
GENESIS = "0" * 64


class AuditError(Exception):
    """The log does not match its hashes or its anchor."""


def canonical(value) -> str:
    """One spelling per value, so key order does not change a hash."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def record_hash(seq: int, at: float, event: str, data: str, prev_hash: str) -> str:
    return hashlib.sha256(canonical([seq, at, event, data, prev_hash]).encode()).hexdigest()


class AuditLog:
    def __init__(self, path: str | Path, clock=time.time):
        self.path = str(path)
        self.anchor = Path(f"{self.path}.head")
        self.clock = clock
        self.lock = threading.Lock()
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
            if db.total_changes:
                self._save_anchor(db)
        finally:
            db.close()  # closing without COMMIT rolls back

    def record(self, db: sqlite3.Connection, event: str, **data) -> None:
        """Add a record inside the caller's transaction, so both happen or neither."""
        self._check_anchor(db, self._read_anchor())
        last = db.execute("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        seq, prev_hash = (last["seq"] + 1, last["hash"]) if last else (1, GENESIS)
        at, body = self.clock(), canonical(data)
        db.execute(
            "INSERT INTO audit VALUES (?, ?, ?, ?, ?, ?)",
            (seq, at, event, body, prev_hash, record_hash(seq, at, event, body, prev_hash)),
        )

    def write(self, event: str, **data) -> None:
        with self.transaction() as db:
            self.record(db, event, **data)

    def verify(self) -> tuple[int, str]:
        """Check every record. Return the record count and the newest hash."""
        anchor = self._read_anchor()  # read first: the log may grow meanwhile
        with self.transaction() as db:
            prev_hash, count = GENESIS, 0
            for row in db.execute("SELECT * FROM audit ORDER BY seq"):
                count += 1
                expected = record_hash(
                    row["seq"], row["at"], row["event"], row["data"], prev_hash
                )
                if (row["seq"], row["prev_hash"], row["hash"]) != (count, prev_hash, expected):
                    raise AuditError(f"Record {count} was changed, removed or reordered")
                prev_hash = row["hash"]
            self._check_anchor(db, anchor)
        return count, prev_hash

    def _read_anchor(self) -> tuple[int, str] | None:
        with self.lock:
            try:
                seq, digest = self.anchor.read_text(encoding="ascii").split()
                return int(seq), digest
            except FileNotFoundError:
                return None
            except ValueError as exc:
                raise AuditError(f"Anchor file {self.anchor} is damaged") from exc

    def _check_anchor(self, db: sqlite3.Connection, anchor: tuple[int, str] | None) -> None:
        if anchor is None:
            if db.execute("SELECT 1 FROM audit LIMIT 1").fetchone():
                raise AuditError(f"Anchor file {self.anchor} is missing")
            return
        row = db.execute("SELECT hash FROM audit WHERE seq = ?", (anchor[0],)).fetchone()
        if row is None or row["hash"] != anchor[1]:
            raise AuditError("The log does not match its anchor: records were removed or rewritten")

    def _save_anchor(self, db: sqlite3.Connection) -> None:
        last = db.execute("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        if last is None:
            return
        try:
            current = self._read_anchor()
            if current and current[0] >= last["seq"]:
                return
            if current:
                self._check_anchor(db, current)
            with self.lock:
                temporary = self.anchor.with_name(self.anchor.name + ".tmp")
                temporary.write_text(f"{last['seq']} {last['hash']}\n", encoding="ascii")
                os.replace(temporary, self.anchor)
        except (OSError, AuditError):
            # The change is already committed, so report it instead of failing.
            logger.exception("Could not update the audit anchor")


def main() -> None:
    path = os.environ.get("APPROVALS_DB", "approvals.db")
    if not Path(path).exists():
        raise SystemExit(f"No database at {path}")
    log = AuditLog(path)
    try:
        count, head = log.verify()
    except AuditError as exc:
        raise SystemExit(f"FAILED: {exc}") from exc
    with log.transaction() as db:
        for row in db.execute("SELECT * FROM audit ORDER BY seq"):
            when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row["at"]))
            data = json.loads(row["data"])
            details = " ".join(
                f"{key}={data[key]}" for key in ("tool", "approval", "result") if data.get(key)
            )
            print(f"{row['seq']:>4}  {when}  {row['event']:<18} {details}")
    print(f"OK: {count} records, newest hash {head}")
