# MCP Approval and Audit Gateway

A gateway that checks every MCP tool call against a YAML policy before it reaches
the server, and holds risky calls until a human approves them. Agents are not
authenticated yet, so run it only on your own machine.

## Run

```sh
uv sync
uv run demo-shop     # terminal 1, port 8001
uv run mcp-gateway   # terminal 2, port 8000
```

Point an MCP client at `http://127.0.0.1:8000/mcp`. The gateway supports MCP
2026-07-28 over Streamable HTTP. Set `UPSTREAM_URL` to use another server.

## Policy

Rules live in `policy.yaml` (set `POLICY_FILE` to use another file). The first
matching rule wins, and anything unmatched is denied. A `when` condition compares
one numeric argument, for example `amount <= 5000`. Restart the gateway after
editing the file.

## Approvals

1. The gateway prints the approval page address and a password at startup (or set
   `APPROVER_PASSWORD`). The username is `approver`.
2. Run `uv run python scripts/try_refund.py`. The refund is held.
3. Approve it at http://127.0.0.1:8000/approvals.
4. Run the script again. The refund runs once.

An approval covers one requester, one tool and the exact arguments. It is spent
before the call is forwarded, so a call that fails afterwards is never rerun
automatically. Requests are stored, arguments included, in `approvals.db`.

## Test

```sh
uv run pytest
```
