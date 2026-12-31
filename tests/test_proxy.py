import asyncio
import json
import logging
import re
import socket
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path

import httpx2
import pytest
import uvicorn
from mcp import Client
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

from mcp_gateway import auth
from mcp_gateway.approvals import ApprovalStore
from mcp_gateway.demo_server import build_server
from mcp_gateway.policy import load_policy
from mcp_gateway.proxy import MAX_BODY_BYTES, build_app
from mcp_gateway.summarizer import Summary

POLICY = load_policy(Path(__file__).parent.parent / "policy.yaml")


@contextmanager
def serve(app):
    """Run an ASGI app on a free local port in a background thread."""
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    server = uvicorn.Server(uvicorn.Config(app, log_level="warning"))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started:
        if not thread.is_alive() or time.monotonic() > deadline:
            raise RuntimeError("test server did not start")
        time.sleep(0.01)
    try:
        yield f"http://127.0.0.1:{sock.getsockname()[1]}/mcp"
    finally:
        server.should_exit = True
        thread.join(timeout=10)


def database(sql):
    db = sqlite3.connect(DB_PATHS[-1])
    with db:
        rows = db.execute(sql).fetchall()
    db.close()
    return rows


DB_PATHS = []
PASSWORD = "test-password"
LOGIN = ("meera", PASSWORD)
SPANS = InMemorySpanExporter()
_provider = TracerProvider()
_provider.add_span_processor(SimpleSpanProcessor(SPANS))
trace.set_tracer_provider(_provider)
TOKENS = {}


def bearer(name="shop-agent"):
    return {"Authorization": f"Bearer {TOKENS[name]}"}


class BearerToken(httpx2.Auth):
    def auth_flow(self, request):
        request.headers["Authorization"] = bearer()["Authorization"]
        yield request


@pytest.fixture(autouse=True)
def secrets_dir(tmp_path):
    folder = tmp_path / "secrets"
    auth.create_keys(folder)
    auth.add_approver(folder, "meera", PASSWORD)
    auth.add_approver(folder, "shop-agent", PASSWORD)
    TOKENS["shop-agent"] = auth.issue_token(folder, "shop-agent")
    return folder


@pytest.fixture
def gateway_url(tmp_path, secrets_dir):
    DB_PATHS.append(tmp_path / "approvals.db")
    store = ApprovalStore(tmp_path / "approvals.db")
    with serve(build_server().streamable_http_app()) as upstream:
        with serve(build_app(upstream, POLICY, store, secrets_dir)) as url:
            yield url


def call(url, name, arguments):
    async def run():
        async with Client(url, auth=BearerToken()) as client:
            return await client.call_tool(name, arguments)

    return asyncio.run(run())


def web(method, gateway_url, path, **kwargs):
    base = gateway_url.removesuffix("/mcp")
    return httpx2.request(method, base + path, trust_env=False, **kwargs)


def decide(gateway_url, approval_id, decision, origin=None):
    return web(
        "POST", gateway_url, f"/approvals/{approval_id}",
        auth=LOGIN, data={"decision": decision},
        headers={"Origin": origin or gateway_url.removesuffix("/mcp")},
    )


def approval_id(result):
    return re.search(r"approval (\w+)", result.content[0].text).group(1)


REFUND = {"order_id": "A100", "amount": 100}


def test_approved_refund_runs_exactly_once(gateway_url):
    first = call(gateway_url, "refund_order", REFUND)
    assert first.is_error
    assert "refund_order" in web("GET", gateway_url, "/approvals", auth=LOGIN).text

    assert decide(gateway_url, approval_id(first), "approve").status_code == 303

    ran = call(gateway_url, "refund_order", REFUND)
    assert not ran.is_error
    assert ran.structured_content["refunded"] == 100

    repeat = call(gateway_url, "refund_order", REFUND)
    assert repeat.is_error
    assert approval_id(repeat) != approval_id(first)
    order = call(gateway_url, "get_order", {"order_id": "A100"})
    assert order.structured_content["refunded"] == 100


def test_denied_refund_does_not_run(gateway_url):
    first = call(gateway_url, "refund_order", REFUND)
    decide(gateway_url, approval_id(first), "deny")
    assert "denied" in call(gateway_url, "refund_order", REFUND).content[0].text


def test_the_whole_story_of_a_refund_is_audited(gateway_url):
    first = call(gateway_url, "refund_order", REFUND)
    decide(gateway_url, approval_id(first), "approve")
    call(gateway_url, "refund_order", REFUND)
    call(gateway_url, "delete_customer", {"customer_id": "C1"})

    rows = database("SELECT event, data FROM audit ORDER BY seq")
    assert [event for event, _ in rows] == [
        "approval_requested", "approved", "approval_used",
        "forwarded", "outcome", "denied_by_policy",
    ]
    assert json.loads(rows[4][1])["result"] == "succeeded"
    assert not any("A100" in data for _, data in rows)


def test_nothing_runs_once_the_audit_log_is_tampered_with(gateway_url):
    call(gateway_url, "get_order", {"order_id": "A100"})
    database("DELETE FROM audit WHERE event = 'outcome'")

    response = httpx2.post(
        gateway_url,
        json={
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "get_order", "arguments": {"order_id": "A100"}},
        },
        headers=bearer(),
        trust_env=False,
    )
    assert response.status_code == 503


def test_approval_page_is_protected(gateway_url):
    pending = approval_id(call(gateway_url, "refund_order", REFUND))

    assert web("GET", gateway_url, "/approvals").status_code == 401
    assert web("GET", gateway_url, "/approvals", auth=("approver", "wrong")).status_code == 401
    assert decide(gateway_url, pending, "approve", origin="http://evil.example").status_code == 403
    assert call(gateway_url, "refund_order", REFUND).is_error


def test_agent_text_is_escaped_on_the_page(gateway_url):
    call(gateway_url, "refund_order", {"order_id": "<script>x</script>", "amount": 1})
    page = web("GET", gateway_url, "/approvals", auth=LOGIN).text
    assert "<script>" not in page
    assert "&lt;script&gt;" in page


def test_tool_call_goes_through_gateway_and_is_logged(gateway_url, caplog):
    caplog.set_level(logging.INFO, logger="mcp_gateway")

    async def run():
        async with Client(gateway_url, auth=BearerToken()) as client:
            tools = await client.list_tools()
            result = await client.call_tool("get_order", {"order_id": "A100"})
            return client.protocol_version, tools, result

    version, tools, result = asyncio.run(run())

    assert version == "2026-07-28"
    assert {t.name for t in tools.tools} == {"get_order", "refund_order", "delete_customer"}
    assert not result.is_error
    assert result.structured_content["total"] == 2500

    lines = [r.getMessage() for r in caplog.records if r.name == "mcp_gateway"]
    calls = [json.loads(line) for line in lines if '"tools/call"' in line]
    assert [(c["tool"], c["status"]) for c in calls] == [("get_order", 200)]
    assert not any("A100" in line for line in lines)


def test_blocked_calls_never_reach_the_server(gateway_url):
    async def run():
        async with Client(gateway_url, auth=BearerToken()) as client:
            results = [
                await client.call_tool(name, args)
                for name, args in [
                    ("refund_order", {"order_id": "A100", "amount": 100}),
                    ("refund_order", {"order_id": "A100", "amount": 9000}),
                    ("delete_customer", {"customer_id": "C1"}),
                ]
            ]
            order = await client.call_tool("get_order", {"order_id": "A100"})
            return results, order

    results, order = asyncio.run(run())

    assert all(r.is_error for r in results)
    assert "approval" in results[0].content[0].text
    assert "policy" in results[1].content[0].text
    assert order.structured_content["refunded"] == 0


@pytest.mark.parametrize(
    ("kwargs", "status"),
    [
        ({"content": b"not json"}, 400),
        ({"content": b'{"method": "tools/list", "x": 1e400}'}, 400),
        ({"content": b'{"method": "tools/list", "method": "tools/call"}'}, 400),
        ({"json": {"method": "resources/read"}}, 404),
        ({"json": {"method": "tools/call", "id": 1, "params": {"name": 5}}}, 400),
        ({"json": [{"method": "tools/call"}]}, 400),
        ({"content": b"x" * (MAX_BODY_BYTES + 1)}, 413),
        ({"json": {}, "headers": {"Origin": "http://evil.example"}}, 403),
    ],
)
def test_bad_requests_are_rejected(gateway_url, kwargs, status):
    kwargs["headers"] = bearer() | kwargs.get("headers", {})
    response = httpx2.post(gateway_url, trust_env=False, **kwargs)
    assert response.status_code == status


def test_unreachable_upstream_returns_502(tmp_path, secrets_dir):
    store = ApprovalStore(tmp_path / "approvals.db")
    with serve(build_app("http://127.0.0.1:1/mcp", POLICY, store, secrets_dir)) as url:
        response = httpx2.post(
            url, json={"method": "tools/list"}, headers=bearer(), trust_env=False
        )
    assert response.status_code == 502


GET_ORDER = {
    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
    "params": {"name": "get_order", "arguments": {"order_id": "A100"}},
}


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer nonsense"}])
def test_calls_without_a_valid_token_are_refused(gateway_url, headers):
    response = httpx2.post(gateway_url, json=GET_ORDER, headers=headers, trust_env=False)
    assert response.status_code == 401
    assert response.headers["www-authenticate"].startswith("Bearer")


def test_nobody_can_approve_their_own_request(gateway_url):
    pending = approval_id(call(gateway_url, "refund_order", REFUND))
    base = gateway_url.removesuffix("/mcp")
    response = web(
        "POST", gateway_url, f"/approvals/{pending}",
        auth=("shop-agent", PASSWORD), data={"decision": "approve"}, headers={"Origin": base},
    )
    assert response.status_code == 403
    assert call(gateway_url, "refund_order", REFUND).is_error


def test_headers_must_match_the_body(gateway_url):
    headers = bearer() | {"Mcp-Name": "delete_customer"}
    response = httpx2.post(gateway_url, json=GET_ORDER, headers=headers, trust_env=False)
    assert response.status_code == 400


def test_calls_are_traced_without_arguments(gateway_url):
    SPANS.clear()
    call(gateway_url, "get_order", {"order_id": "A100"})
    spans = [s for s in SPANS.get_finished_spans() if s.name.startswith("mcp.")]
    attributes = [dict(s.attributes) for s in spans]
    assert any(
        a.get("gateway.tool") == "get_order" and a.get("gateway.requester") == "shop-agent"
        for a in attributes
    )
    assert "A100" not in str(attributes)


def test_a_broken_database_blocks_calls(gateway_url):
    DB_PATHS[-1].write_bytes(b"this is not a database" * 100)
    response = httpx2.post(gateway_url, json=GET_ORDER, headers=bearer(), trust_env=False)
    assert response.status_code == 503


def test_a_slow_server_gives_unknown_outcome_and_no_leaked_token(tmp_path, secrets_dir):
    seen = {}

    async def slow(request):
        seen.update(request.headers)
        await asyncio.sleep(1)
        return JSONResponse({})

    store = ApprovalStore(tmp_path / "slow.db")
    with serve(Starlette(routes=[Route("/mcp", slow, methods=["POST"])])) as upstream:
        with serve(build_app(upstream, POLICY, store, secrets_dir, timeout=0.2)) as url:
            response = httpx2.post(url, json=GET_ORDER, headers=bearer(), trust_env=False)

    assert "Outcome unknown" in response.json()["result"]["content"][0]["text"]
    assert "authorization" not in seen
    db = sqlite3.connect(tmp_path / "slow.db")
    last = db.execute("SELECT data FROM audit ORDER BY seq DESC LIMIT 1").fetchone()[0]
    db.close()
    assert json.loads(last)["result"] == "unknown"


class FakeSummarizer:
    def __init__(self, result):
        self.result = result
        self.calls = []

    async def summarize(self, tool, description, arguments):
        self.calls.append((tool, description, arguments))
        return self.result


@pytest.mark.parametrize(
    ("result", "expected"),
    [
        (Summary("Refunds <b>A100</b>."), "Refunds &lt;b&gt;A100&lt;/b&gt;."),
        (None, "AI summary unavailable"),
    ],
)
def test_the_summary_only_advises(tmp_path, secrets_dir, result, expected):
    fake = FakeSummarizer(result)
    store = ApprovalStore(tmp_path / "llm.db")
    with serve(build_server().streamable_http_app()) as upstream:
        app = build_app(upstream, POLICY, store, secrets_dir, summarizer=fake)
        with serve(app) as url:
            pending = approval_id(call(url, "refund_order", REFUND))
            web("GET", url, "/approvals", auth=LOGIN)
            page = web("GET", url, "/approvals", auth=LOGIN).text
            still_held = call(url, "refund_order", REFUND)
            decide(url, pending, "approve")
            ran = call(url, "refund_order", REFUND)

    assert expected in page
    assert "Risk (from policy): medium" in page
    assert still_held.is_error and not ran.is_error
    assert len(fake.calls) == 1
    assert fake.calls[0][1].startswith("Refund part")
