# MCP Approval and Audit Gateway

A gateway that checks every MCP tool call against a YAML policy before it reaches
the server. Calls that need approval are **blocked** until the approval flow is
built. There is no authentication yet, so run it only on your own machine.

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

## Test

```sh
uv run pytest
```
