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
