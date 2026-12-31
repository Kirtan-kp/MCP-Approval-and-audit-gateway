import sqlite3

import pytest

from mcp_gateway.audit import GENESIS, AuditError, AuditLog, record_hash


@pytest.fixture
def log(tmp_path):
    log = AuditLog(tmp_path / "gw.db")
    for tool in ("a", "b", "c"):
        log.write("forwarded", tool=tool)
    return log


def sql(log, statement, *values):
    db = sqlite3.connect(log.path)
    with db:
        db.execute(statement, values)
    db.close()


def test_an_untouched_log_verifies(log):
    count, head = log.verify()
    assert count == 3
    assert log.anchor.read_text().split() == ["3", head]


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE audit SET data = '{\"tool\":\"z\"}' WHERE seq = 2",
        "UPDATE audit SET at = at - 60 WHERE seq = 1",
        "DELETE FROM audit WHERE seq = 2",
        "DELETE FROM audit WHERE seq = 3",
        "DELETE FROM audit",
    ],
)
def test_tampering_is_detected(log, statement):
    sql(log, statement)
    with pytest.raises(AuditError):
        log.verify()


def test_a_consistently_rewritten_chain_is_caught_by_the_anchor(log):
    sql(log, "DELETE FROM audit")
    prev = GENESIS
    for seq in (1, 2, 3):
        digest = record_hash(seq, 1.0, "forwarded", "{}", prev)
        sql(log, "INSERT INTO audit VALUES (?, 1.0, 'forwarded', '{}', ?, ?)", seq, prev, digest)
        prev = digest
    with pytest.raises(AuditError, match="anchor"):
        log.verify()


def test_nothing_is_added_to_a_truncated_log(log):
    sql(log, "DELETE FROM audit WHERE seq = 3")
    with pytest.raises(AuditError):
        log.write("forwarded", tool="d")


def test_a_missing_anchor_is_an_error(log):
    log.anchor.unlink()
    with pytest.raises(AuditError, match="missing"):
        log.verify()
