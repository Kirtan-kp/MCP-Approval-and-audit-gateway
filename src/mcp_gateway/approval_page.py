"""Web page where a human approves or denies pending calls."""

import base64
import binascii
import html
import json
import secrets
import sqlite3

from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Route

from mcp_gateway.audit import AuditError

USERNAME = "approver"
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
body {{ font-family: sans-serif; max-width: 40rem; margin: 2rem auto; padding: 0 1rem }}
section {{ border: 1px solid #ccc; border-radius: 8px; padding: 1rem; margin: 1rem 0 }}
pre {{ background: #f4f4f4; padding: .5rem; white-space: pre-wrap; word-break: break-all }}
button {{ padding: .4rem 1rem; margin-right: .5rem }}
</style></head><body><h1>Pending approvals</h1>{items}</body></html>"""
ITEM = """<section><h2>{tool}</h2><p>Requested by {requester}, ID {id}</p><pre>{arguments}</pre>
<form method="post" action="/approvals/{id}">
<button name="decision" value="approve">Approve</button>
<button name="decision" value="deny">Deny</button></form></section>"""


def is_approver(request: Request) -> bool:
    scheme, _, encoded = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "basic":
        return False
    try:
        given = base64.b64decode(encoded, validate=True)
    except binascii.Error:
        return False
    expected = f"{USERNAME}:{request.app.state.approver_password}".encode()
    return secrets.compare_digest(given, expected)


def login_required() -> Response:
    return PlainTextResponse(
        "Login required", 401, {"WWW-Authenticate": 'Basic realm="approvals"'}
    )


async def list_pending(request: Request) -> Response:
    if not is_approver(request):
        return login_required()
    approvals = await run_in_threadpool(request.app.state.store.pending)
    items = "".join(
        ITEM.format(
            tool=html.escape(a.tool),
            requester=html.escape(a.requester),
            id=html.escape(a.id),
            # json.dumps escapes non-ASCII, so lookalike characters are visible.
            arguments=html.escape(json.dumps(json.loads(a.arguments), indent=2)),
        )
        for a in approvals
    )
    return HTMLResponse(PAGE.format(items=items or "<p>Nothing waiting.</p>"), headers=HEADERS)


async def decide(request: Request) -> Response:
    if not is_approver(request):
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
            USERNAME,
        )
    except (sqlite3.Error, AuditError):
        return PlainTextResponse("Audit log unavailable, nothing was changed", 503)
    if not changed:
        return PlainTextResponse("This request expired or was already decided", 409)
    return RedirectResponse("/approvals", 303)


routes = [
    Route("/approvals", list_pending, methods=["GET"]),
    Route("/approvals/{approval_id}", decide, methods=["POST"]),
]
