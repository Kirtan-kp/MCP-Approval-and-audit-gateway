# MCP approval and audit gateway

Week 1: a demo shop MCP server and a pass-through gateway that logs each request.
**No policy or approval is enforced yet**, so run it only on your own machine.

## Run

```sh
uv sync
uv run demo-shop     # terminal 1, port 8001
uv run mcp-gateway   # terminal 2, port 8000
```

Point an MCP client at `http://127.0.0.1:8000/mcp`. The gateway supports MCP
2026-07-28 over Streamable HTTP. Set `UPSTREAM_URL` to use another server.

## Test

```sh
uv run pytest
```
