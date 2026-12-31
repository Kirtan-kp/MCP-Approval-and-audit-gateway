"""MCP proxy that checks every tool call against a policy before forwarding it."""

import json
import logging
import math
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
from mcp_gateway.approvals import Approval, ApprovalStore, fingerprint
from mcp_gateway.audit import AuditError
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


def finite_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("number out of range")
    return value


def tool_result(response: httpx2.Response, request_id) -> str:
    """Read from the server's answer what happened to a tool call."""
    text = response.text
    if response.headers.get("content-type", "").startswith("text/event-stream"):
        payloads = [line[5:] for line in text.splitlines() if line.startswith("data:")]
    else:
        payloads = [text]
    for payload in payloads:
        try:
            message = json.loads(payload)
        except ValueError:
            continue
        if not isinstance(message, dict) or message.get("id") != request_id:
            continue
        if "error" in message:
            return "error"
        result = message.get("result")
        if isinstance(result, dict):
            if result.get("isError"):
                return "tool_error"
            return "input_required" if result.get("resultType") == "input_required" else "succeeded"
    return "unknown"


async def forward_tool_call(
    request: Request, upstream_request: httpx2.Request, request_id, facts: dict
) -> tuple[Response, int]:
    """Record the call, forward it, then record what happened."""
    audit = request.app.state.store.audit
    # No record, no call. This raises before anything is sent.
    await run_in_threadpool(audit.write, "forwarded", **facts)

    try:
        upstream = await request.app.state.client.send(upstream_request)
    except (httpx2.ConnectError, httpx2.ConnectTimeout):
        result, response = "not_sent", error(502, "Upstream MCP server unavailable")
    except httpx2.HTTPError:
        result = "unknown"
        response = blocked(request_id, "Outcome unknown: the call may have run. Do not retry it.")
    else:
        result = tool_result(upstream, request_id)
        headers = forwardable(upstream.headers)
        headers.pop("content-encoding", None)  # .content is already decoded
        response = Response(upstream.content, upstream.status_code, headers)

    try:
        await run_in_threadpool(audit.write, "outcome", result=result, **facts)
    except (sqlite3.Error, AuditError):
        # The call has happened, so the agent still needs its answer.
        logger.exception("Could not record the outcome of a tool call")
    return response, response.status_code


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
            body,
            object_pairs_hook=unique_keys,
            parse_constant=reject_constant,
            parse_float=finite_float,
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
        facts = {
            "requester": REQUESTER,
            "tool": tool,
            "call": fingerprint(REQUESTER, tool, arguments),
            "rule": decision.rule,
        }
        if decision.action is Action.DENY:
            try:
                await run_in_threadpool(
                    request.app.state.store.audit.write,
                    "denied_by_policy", reason=decision.reason, **facts,
                )
            except (sqlite3.Error, AuditError):
                logger.exception("Audit log failed")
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
            except (sqlite3.Error, AuditError):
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
    if method == "tools/call":
        facts["approval"] = approval.id if approval else None
        try:
            response, status = await forward_tool_call(request, upstream_request, request_id, facts)
        except (sqlite3.Error, AuditError):
            logger.exception("Audit log failed")
            response, status = error(503, "Audit log unavailable, call blocked"), 503
        log_request(method, tool, status, started, decision, approval)
        return response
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
    try:
        store.audit.verify()
    except AuditError as exc:
        raise SystemExit(f"Refusing to start, the audit log failed verification: {exc}")
    password = os.environ.get("APPROVER_PASSWORD")
    if not password:
        password = secrets.token_urlsafe(12)
        print(f"Approver password for this run: {password}")
    print(f"Approval page: http://127.0.0.1:8000/approvals (user: {approval_page.USERNAME})")
    uvicorn.run(build_app(upstream, policy, store, password), host="127.0.0.1", port=8000)
