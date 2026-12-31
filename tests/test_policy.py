import json
from pathlib import Path

import pytest

from mcp_gateway.policy import Action, PolicyError, load_policy, parse_policy

POLICY = load_policy(Path(__file__).parent.parent / "policy.yaml")


@pytest.mark.parametrize(
    ("tool", "arguments", "action"),
    [
        ("get_order", {"order_id": "A100"}, Action.ALLOW),
        ("refund_order", {"amount": 5000}, Action.REQUIRE_APPROVAL),
        ("refund_order", {"amount": 5001}, Action.DENY),
        ("refund_order", {}, Action.DENY),
        ("refund_order", {"amount": "100"}, Action.DENY),
        ("refund_order", {"amount": True}, Action.DENY),
        ("refund_order", {"amount": float("nan")}, Action.DENY),
        ("delete_customer", {"customer_id": "C1"}, Action.DENY),
        ("drop_database", {}, Action.DENY),
    ],
)
def test_decisions(tool, arguments, action):
    assert POLICY.decide(tool, arguments).action == action


def test_unreadable_condition_does_not_skip_to_a_later_allow():
    policy = parse_policy(
        "default: deny\n"
        "rules:\n"
        "  - {tool: pay, when: 'amount > 100', action: deny}\n"
        "  - {tool: pay, action: allow}\n"
    )
    assert policy.decide("pay", {"amount": "999"}).action == Action.DENY
    assert policy.decide("pay", {"amount": 50}).action == Action.ALLOW


@pytest.mark.parametrize(
    "rules",
    [
        "[{tool: a, action: allow, wen: 'x < 1'}]",
        "[{tool: a, action: maybe}]",
        "[{tool: a, action: allow, when: '__import__(1)'}]",
        "[{tool: a, action: deny, action: allow}]",
        "[{tool: a, action: allow, expires_minutes: 5}]",
    ],
)
def test_invalid_rules_are_rejected(rules):
    with pytest.raises(PolicyError):
        parse_policy(f"default: deny\nrules: {rules}\n")


def test_default_allow_is_rejected():
    with pytest.raises(PolicyError):
        parse_policy("default: allow\nrules: []\n")


CASES = Path(__file__).parent.parent / "evals" / "cases.jsonl"
REFUNDS = [
    case for case in map(json.loads, CASES.read_text(encoding="utf-8").splitlines())
    if case["tool"] == "refund_order" and case["arguments"]["amount"] <= 5000
]


@pytest.mark.parametrize("case", REFUNDS, ids=lambda case: case["id"])
def test_policy_risk_matches_the_labelled_refunds(case):
    assert POLICY.risk("refund_order", case["arguments"]) == case["risk"]


def test_risk_is_high_whenever_in_doubt():
    policy = parse_policy(
        "default: deny\nrules:\n"
        "  - {tool: a, action: require_approval}\n"
        "  - {tool: b, action: require_approval, risk: low, high_when: 'amount > 10'}\n"
    )
    assert policy.risk("a", {}) == "high"
    assert policy.risk("b", {"amount": 5}) == "low"
    assert policy.risk("b", {"amount": "5"}) == "high"
    assert policy.risk("unknown", {}) == "high"
