import asyncio
import json
import logging
import socket
import threading
import time
from contextlib import contextmanager

import httpx2
import pytest
import uvicorn
from mcp import Client

from mcp_gateway.demo_server import build_server
from mcp_gateway.proxy import MAX_BODY_BYTES, build_app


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
        with serve(build_app(upstream)) as url:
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


@pytest.mark.parametrize(
    ("kwargs", "status"),
    [
        ({"content": b"not json"}, 400),
        ({"json": [{"method": "tools/call"}]}, 400),
        ({"content": b"x" * (MAX_BODY_BYTES + 1)}, 413),
        ({"json": {}, "headers": {"Origin": "http://evil.example"}}, 403),
    ],
)
def test_bad_requests_are_rejected(gateway_url, kwargs, status):
    response = httpx2.post(gateway_url, trust_env=False, **kwargs)
    assert response.status_code == status


def test_unreachable_upstream_returns_502():
    with serve(build_app("http://127.0.0.1:1/mcp")) as url:
        response = httpx2.post(url, json={"method": "tools/list"}, trust_env=False)
    assert response.status_code == 502
