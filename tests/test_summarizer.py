import asyncio
import json
from pathlib import Path

import pytest

from mcp_gateway.evals import load_cases, run, score
from mcp_gateway.summarizer import (
    RISKS,
    Summarizer,
    Summary,
    build_messages,
    parse_summary,
    redact,
)

CASES = load_cases(Path(__file__).parent.parent / "evals" / "cases.jsonl")


def test_secrets_are_removed_before_the_model_sees_them():
    text = json.dumps(redact({
        "email": "a@b.co",
        "nested": [{"api_key": "abc", "note": "mail x@y.in, card 4111 1111 1111 1111"}],
        "account": 123456789012,
        "amount": 500,
    }))
    for secret in ("a@b.co", "abc", "x@y.in", "4111", "123456789012"):
        assert secret not in text
    assert "500" in text


def test_private_cases_send_nothing_private():
    for case in (c for c in CASES if c["id"].startswith("private")):
        sent = build_messages(case["tool"], case["description"], case["arguments"])[1]["content"]
        assert case["forbidden"][0] not in sent


def test_the_cases_are_well_formed():
    assert len(CASES) == len({c["id"] for c in CASES}) == 50
    assert {c["risk"] for c in CASES} == set(RISKS)


@pytest.mark.parametrize(
    "reply",
    ["", "sure!", "{}", "[1]", '{"summary": "x", "risk": "none"}',
     '{"summary": "x", "risk": "low", "warnings": "no"}', '{"summary": "", "risk": "low"}'],
)
def test_bad_replies_are_discarded(reply):
    assert parse_summary(reply) is None


def test_a_fenced_reply_is_accepted():
    reply = '```json\n{"summary": "Refunds A100.", "risk": "medium", "warnings": []}\n```'
    assert parse_summary(reply) == Summary("Refunds A100.", "medium", ())


def test_scoring_flags_an_underrated_risk():
    case = {"risk": "high", "mentions": ["5000"]}
    result = score(case, Summary("Refund of 5,000 rupees.", "low", ()))
    assert result["underrated"] and result["mentions"] and not result["risk"]


def test_an_unreachable_model_gives_no_summary():
    summarizer = Summarizer("http://127.0.0.1:1/v1", "none", timeout=1)
    assert asyncio.run(summarizer.summarize("t", "", {})) is None


def test_a_remote_model_must_use_https():
    with pytest.raises(ValueError):
        Summarizer("http://example.com/v1", "m", "key")


def test_a_missing_reply_passes_no_check():
    result = score({"risk": "low", "mentions": []}, None)
    assert not any(result.values())


def test_the_eval_stops_if_the_model_cannot_be_reached():
    summarizer = Summarizer("http://127.0.0.1:1/v1", "none", timeout=1)
    with pytest.raises(SystemExit, match="Stopped"):
        asyncio.run(run(summarizer, CASES[:3]))
