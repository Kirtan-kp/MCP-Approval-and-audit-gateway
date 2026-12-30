import asyncio
import json
import logging
import socket
import threading
import time
from contextlib import contextmanager
from pathlib import Path

import httpx2
import pytest
import uvicorn
from mcp import Client

from mcp_gateway.demo_server import build_server
from mcp_gateway.policy import load_policy
from mcp_gateway.proxy import MAX_BODY_BYTES, build_app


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


@pytest.fixture
def gateway_url():
    with serve(build_server().streamable_http_app()) as upstream:
        with serve(build_app(upstream, POLICY)) as url:
            yield url


def test_tool_call_goes_through_gateway_and_is_logged(gateway_url, caplog):
    caplog.set_level(logging.INFO, logger="mcp_gateway")

    async def run():
        async with Client(gateway_url) as client:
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
        async with Client(gateway_url) as client:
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
        ({"content": b'{"method": "tools/list", "method": "tools/call"}'}, 400),
        ({"json": {"method": "resources/read"}}, 404),
        ({"json": {"method": "tools/call", "id": 1, "params": {"name": 5}}}, 400),
        ({"json": [{"method": "tools/call"}]}, 400),
        ({"content": b"x" * (MAX_BODY_BYTES + 1)}, 413),
        ({"json": {}, "headers": {"Origin": "http://evil.example"}}, 403),
    ],
)
def test_bad_requests_are_rejected(gateway_url, kwargs, status):
    response = httpx2.post(gateway_url, trust_env=False, **kwargs)
    assert response.status_code == status


def test_unreachable_upstream_returns_502():
    with serve(build_app("http://127.0.0.1:1/mcp", POLICY)) as url:
        response = httpx2.post(url, json={"method": "tools/list"}, trust_env=False)
    assert response.status_code == 502
