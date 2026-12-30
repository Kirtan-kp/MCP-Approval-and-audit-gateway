from concurrent.futures import ThreadPoolExecutor

import pytest

from mcp_gateway.approvals import ApprovalStore

ARGS = {"order_id": "A100", "amount": 100}


class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def store(tmp_path, clock):
    return ApprovalStore(tmp_path / "approvals.db", clock)


def claim(store, requester="agent", tool="refund_order", args=ARGS):
    return store.claim(requester, tool, args, 60)


def test_repeating_a_pending_call_keeps_one_request(store):
    assert claim(store).id == claim(store).id
    assert len(store.pending()) == 1


def test_approval_works_exactly_once(store):
    first = claim(store)
    assert store.decide(first.id, approve=True)
    assert claim(store).status == "used"
    again = claim(store)
    assert again.status == "pending"
    assert again.id != first.id


@pytest.mark.parametrize(
    "change",
    [
        {"requester": "someone-else"},
        {"tool": "other_tool"},
        {"args": {"order_id": "A100", "amount": 101}},
        {"args": {"order_id": "A100", "amount": 100, "extra": 1}},
    ],
)
def test_approval_does_not_cover_a_different_call(store, change):
    store.decide(claim(store).id, approve=True)
    assert claim(store, **change).status == "pending"


def test_argument_order_does_not_matter(store):
    store.decide(claim(store).id, approve=True)
    assert claim(store, args={"amount": 100, "order_id": "A100"}).status == "used"


def test_only_one_of_many_simultaneous_retries_runs(store):
    store.decide(claim(store).id, approve=True)
    with ThreadPoolExecutor(8) as pool:
        statuses = list(pool.map(lambda _: claim(store).status, range(8)))
    assert statuses.count("used") == 1


def test_expired_requests_cannot_be_approved_or_used(store, clock):
    first = claim(store)
    clock.now += 61
    assert not store.decide(first.id, approve=True)

    second = claim(store)
    store.decide(second.id, approve=True)
    clock.now += 61
    assert claim(store).status == "pending"


def test_a_denial_holds_and_cannot_be_reversed(store):
    first = claim(store)
    store.decide(first.id, approve=False)
    assert claim(store).status == "denied"
    assert not store.decide(first.id, approve=True)
