"""MCP proxy that checks every tool call against a policy before forwarding it."""

import json
import logging
import os
import secrets
import sqlite3
import time
from contextlib import asynccontextmanager

import httpx2
import uvicorn
from starlette.applications import Starlette
from starlette.background import BackgroundTask
from starlette.concurrency import run_in_threadpool
from starlette.middleware import Middleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from mcp_gateway import approval_page
from mcp_gateway.approvals import Approval, ApprovalStore
from mcp_gateway.policy import Action, Policy, load_policy

logger = logging.getLogger("mcp_gateway")

MAX_BODY_BYTES = 1_000_000
# Anything else, such as resources or prompts, has no policy and is refused.
ALLOWED_METHODS = {"server/discover", "tools/list", "tools/call"}
# Until authentication exists, every caller counts as the same requester.
REQUESTER = "local-agent"
DEFAULT_APPROVAL_MINUTES = 15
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


def unique_keys(pairs: list) -> dict:
    """Reject repeated keys, which different parsers can read differently."""
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("repeated key")
    return result


def reject_constant(name: str):
    raise ValueError(f"{name} is not valid JSON")


def approval_message(approval: Approval) -> str:
    if approval.status == "denied":
        return f"Blocked: a human denied this call (approval {approval.id}). Do not retry it."
    return (
        f"Waiting for human approval (approval {approval.id}). After it is approved, "
        "call the same tool again with exactly the same arguments."
    )


def blocked(request_id, text: str) -> JSONResponse:
    """Answer as a failed tool call, so the agent can read why."""
    return JSONResponse({
        "jsonrpc": "2.0",
        "id": request_id,
        "result": {
            "resultType": "complete",
            "content": [{"type": "text", "text": text}],
            "isError": True,
        },
    })


def log_request(method, tool, status: int, started: float, decision=None, approval=None) -> None:
    # Arguments are left out on purpose: they can hold secrets or personal data.
    logger.info(json.dumps({
        "method": method,
        "tool": tool,
        "status": status,
        "decision": decision.action if decision else None,
        "rule": decision.rule if decision else None,
        "approval": approval.id if approval else None,
        "approval_status": approval.status if approval else None,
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
        message = json.loads(
            body, object_pairs_hook=unique_keys, parse_constant=reject_constant
        )
    except ValueError:
        return error(400, "Body is not valid JSON")
    # A batch could hide several tool calls, so only single messages pass.
    if not isinstance(message, dict):
        return error(400, "Body must be a single JSON-RPC message")

    method = message.get("method")
    if not isinstance(method, str) or method not in ALLOWED_METHODS:
        log_request(None, None, 404, started)
        return error(404, "Method not supported by this gateway")

    tool = None
    decision = None
    approval = None
    if method == "tools/call":
        request_id = message.get("id")
        params = message.get("params")
        if not isinstance(request_id, (str, int)) or not isinstance(params, dict):
            return error(400, "Malformed tool call")
        tool = params.get("name")
        arguments = params.get("arguments", {})
        if not isinstance(tool, str) or not isinstance(arguments, dict):
            return error(400, "Malformed tool call")
        decision = request.app.state.policy.decide(tool, arguments)
        if decision.action is Action.DENY:
            log_request(method, tool, 200, started, decision)
            return blocked(request_id, f"Blocked by policy: {decision.reason}.")
        if decision.action is Action.REQUIRE_APPROVAL:
            # The approver sees only the arguments, so nothing else may affect the call.
            if set(params) - {"name", "arguments", "_meta"}:
                return error(400, "Unexpected parameters on a call that needs approval")
            minutes = decision.expires_minutes or DEFAULT_APPROVAL_MINUTES
            try:
                approval = await run_in_threadpool(
                    request.app.state.store.claim, REQUESTER, tool, arguments, minutes * 60
                )
            except sqlite3.Error:
                logger.exception("Approval store failed")
                log_request(method, tool, 503, started, decision)
                return error(503, "Approval store unavailable, call blocked")
            # "used" means this request just spent the approval.
            if approval.status != "used":
                log_request(method, tool, 200, started, decision, approval)
                return blocked(request_id, approval_message(approval))

    client: httpx2.AsyncClient = request.app.state.client
    upstream_request = client.build_request(
        "POST",
        request.app.state.upstream_url,
        # Send what was checked, not the original bytes.
        content=json.dumps(message).encode(),
        headers=forwardable(request.headers),
    )
    try:
        upstream = await client.send(upstream_request, stream=True)
    except httpx2.HTTPError:
        log_request(method, tool, 502, started, decision, approval)
        return error(502, "Upstream MCP server unavailable")

    log_request(method, tool, upstream.status_code, started, decision, approval)
    return StreamingResponse(
        upstream.aiter_raw(),
        status_code=upstream.status_code,
        headers=forwardable(upstream.headers),
        background=BackgroundTask(upstream.aclose),
    )


def build_app(
    upstream_url: str, policy: Policy, store: ApprovalStore, approver_password: str
) -> Starlette:
    @asynccontextmanager
    async def lifespan(app: Starlette):
        async with httpx2.AsyncClient(timeout=30, trust_env=False) as client:
            app.state.client = client
            yield

    app = Starlette(
        routes=[Route("/mcp", handle, methods=["POST"]), *approval_page.routes],
        middleware=[Middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])],
        lifespan=lifespan,
    )
    app.state.upstream_url = upstream_url
    app.state.policy = policy
    app.state.store = store
    app.state.approver_password = approver_password
    return app


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    # The HTTP client's own request lines would double up our log.
    logging.getLogger("httpx2").setLevel(logging.WARNING)
    upstream = os.environ.get("UPSTREAM_URL", "http://127.0.0.1:8001/mcp")
    # A missing or invalid policy stops startup: no policy, no gateway.
    policy = load_policy(os.environ.get("POLICY_FILE", "policy.yaml"))
    store = ApprovalStore(os.environ.get("APPROVALS_DB", "approvals.db"))
    password = os.environ.get("APPROVER_PASSWORD")
    if not password:
        password = secrets.token_urlsafe(12)
        print(f"Approver password for this run: {password}")
    print(f"Approval page: http://127.0.0.1:8000/approvals (user: {approval_page.USERNAME})")
    uvicorn.run(build_app(upstream, policy, store, password), host="127.0.0.1", port=8000)
