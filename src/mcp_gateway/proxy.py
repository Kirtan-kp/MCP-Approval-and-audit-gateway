"""Pass-through MCP proxy that logs one line per request.

It enforces no policy yet: every well-formed request is forwarded.
"""

import json
import logging
import os
import time
from contextlib import asynccontextmanager

import httpx2
import uvicorn
from starlette.applications import Starlette
from starlette.background import BackgroundTask
from starlette.middleware import Middleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

logger = logging.getLogger("mcp_gateway")

MAX_BODY_BYTES = 1_000_000
# Headers that describe one network hop, so they must not be copied across.
HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "transfer-encoding", "upgrade", "host", "content-length",
}


def forwardable(headers) -> dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() not in HOP_BY_HOP}


def error(status: int, message: str) -> JSONResponse:
    return JSONResponse({"error": message}, status_code=status)


async def read_body(request: Request) -> bytes | None:
    """Read the body, giving up as soon as it passes the size limit."""
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > MAX_BODY_BYTES:
            return None
    return bytes(body)


def log_request(method, tool, status: int, started: float) -> None:
    # Arguments are left out on purpose: they can hold secrets or personal data.
    logger.info(json.dumps({
        "method": method,
        "tool": tool,
        "status": status,
        "ms": round((time.perf_counter() - started) * 1000, 1),
    }))


async def handle(request: Request) -> Response:
    started = time.perf_counter()
    # Agents do not send Origin. Refusing it blocks calls from web pages.
    if "origin" in request.headers:
        return error(403, "Browser requests are not allowed")

    body = await read_body(request)
    if body is None:
        return error(413, "Request body too large")
    try:
        message = json.loads(body)
    except ValueError:
        return error(400, "Body is not valid JSON")
    # A batch could hide several tool calls, so only single messages pass.
    if not isinstance(message, dict):
        return error(400, "Body must be a single JSON-RPC message")

    method = message.get("method")
    params = message.get("params")
    tool = params.get("name") if method == "tools/call" and isinstance(params, dict) else None

    client: httpx2.AsyncClient = request.app.state.client
    upstream_request = client.build_request(
        "POST",
        request.app.state.upstream_url,
        content=body,
        headers=forwardable(request.headers),
    )
    try:
        upstream = await client.send(upstream_request, stream=True)
    except httpx2.HTTPError:
        log_request(method, tool, 502, started)
        return error(502, "Upstream MCP server unavailable")

    log_request(method, tool, upstream.status_code, started)
    return StreamingResponse(
        upstream.aiter_raw(),
        status_code=upstream.status_code,
        headers=forwardable(upstream.headers),
        background=BackgroundTask(upstream.aclose),
    )


def build_app(upstream_url: str) -> Starlette:
    @asynccontextmanager
    async def lifespan(app: Starlette):
        async with httpx2.AsyncClient(timeout=30, trust_env=False) as client:
            app.state.client = client
            yield

    app = Starlette(
        routes=[Route("/mcp", handle, methods=["POST"])],
        middleware=[Middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])],
        lifespan=lifespan,
    )
    app.state.upstream_url = upstream_url
    return app


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    # The HTTP client's own request lines would double up our log.
    logging.getLogger("httpx2").setLevel(logging.WARNING)
    upstream = os.environ.get("UPSTREAM_URL", "http://127.0.0.1:8001/mcp")
    uvicorn.run(build_app(upstream), host="127.0.0.1", port=8000)
