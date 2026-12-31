"""Web page where a human approves or denies pending calls."""

import asyncio
import base64
import binascii
import html
import json
import sqlite3

from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Route

from mcp_gateway import auth
from mcp_gateway.approvals import SelfApproval
from mcp_gateway.audit import AuditError

# Arguments come from the agent, so treat them as hostile: no scripts, no framing.
HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
        "frame-ancestors 'none'"
    ),
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
}
PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta http-equiv="refresh" content="5">
<title>Pending approvals</title>
<style>
body {{ font-family: sans-serif; max-width: 40rem; margin: 2rem auto;
        padding: 0 1rem }}
section {{ border: 1px solid #ccc; border-radius: 8px; padding: 1rem; margin: 1rem 0 }}
pre {{ background: #f4f4f4; padding: .5rem; white-space: pre-wrap;
       word-break: break-all }}
button {{ padding: .4rem 1rem; margin-right: .5rem }}
</style></head><body><h1>Pending approvals</h1>
<p>Signed in as {approver}</p>{items}</body></html>"""
ITEM = """<section><h2>{tool}</h2><p>Requested by {requester}, ID {id}</p>
<pre>{arguments}</pre>{advice}
<form method="post" action="/approvals/{id}">
<button name="decision" value="approve">Approve</button>
<button name="decision" value="deny">Deny</button></form></section>"""


async def signed_in(request: Request) -> str | None:
    """Return the approver's name if the Basic login is correct."""
    scheme, _, encoded = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "basic":
        return None
    try:
        name, _, password = base64.b64decode(encoded, validate=True).decode().partition(":")
    except (binascii.Error, UnicodeDecodeError):
        return None
    ok = await run_in_threadpool(
        auth.check_password, request.app.state.secrets_dir, name, password
    )
    return name if ok else None


def login_required() -> Response:
    return PlainTextResponse(
        "Login required", 401, {"WWW-Authenticate": 'Basic realm="approvals"'}
    )


def advice(request: Request, approval) -> str:
    """Start a summary in the background and show it once it is ready."""
    state = request.app.state
    if state.summarizer is None:
        return ""
    task = state.summaries.get(approval.id)
    if task is None:
        task = state.summaries[approval.id] = asyncio.create_task(
            state.summarizer.summarize(
                approval.tool,
                state.policy.describe(approval.tool),
                json.loads(approval.arguments),
            )
        )
    if not task.done():
        return "<p><em>AI summary is being written...</em></p>"
    result = None if task.cancelled() or task.exception() else task.result()
    if result is None:
        return "<p><em>AI summary unavailable. Check the arguments.</em></p>"
    warnings = "".join(f"<li>{html.escape(w)}</li>" for w in result.warnings)
    return (
        f"<p><strong>AI summary (can be wrong). Risk: {html.escape(result.risk)}</strong><br>"
        f"{html.escape(result.summary)}</p><ul>{warnings}</ul>"
    )


async def list_pending(request: Request) -> Response:
    approver = await signed_in(request)
    if not approver:
        return login_required()
    approvals = await run_in_threadpool(request.app.state.store.pending)
    items = "".join(
        ITEM.format(
            tool=html.escape(a.tool),
            requester=html.escape(a.requester),
            id=html.escape(a.id),
            advice=advice(request, a),
            # json.dumps escapes non-ASCII, so lookalike characters are visible.
            arguments=html.escape(json.dumps(json.loads(a.arguments), indent=2)),
        )
        for a in approvals
    )
    return HTMLResponse(PAGE.format(
        approver=html.escape(approver), items=items or "<p>Nothing waiting.</p>"
    ), headers=HEADERS)


async def decide(request: Request) -> Response:
    approver = await signed_in(request)
    if not approver:
        return login_required()
    # The browser resends the password automatically, even for a form on another
    # site. Only accept posts that came from this page.
    if request.headers.get("origin") != f"http://{request.headers.get('host')}":
        return PlainTextResponse("Cross-site request refused", 403)
    form = await request.form()
    decision = form.get("decision")
    if decision not in ("approve", "deny"):
        return PlainTextResponse("Unknown decision", 400)
    try:
        changed = await run_in_threadpool(
            request.app.state.store.decide,
            request.path_params["approval_id"],
            decision == "approve",
            approver,
        )
    except SelfApproval:
        return PlainTextResponse("You cannot approve your own request", 403)
    except (sqlite3.Error, AuditError):
        return PlainTextResponse("Audit log unavailable, nothing was changed", 503)
    if not changed:
        return PlainTextResponse("This request expired or was already decided", 409)
    return RedirectResponse("/approvals", 303)


routes = [
    Route("/approvals", list_pending, methods=["GET"]),
    Route("/approvals/{approval_id}", decide, methods=["POST"]),
]
