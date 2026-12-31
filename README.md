# MCP Approval and Audit Gateway

A gateway that checks every MCP tool call against a YAML policy before it reaches
the server, and holds risky calls until a human approves them. It serves plain
HTTP, so run it only on your own machine.

## Set up once

```sh
uv sync
uv run gateway-admin init                  # signing keys in secrets/
uv run gateway-admin add-approver meera    # asks for a password
```

## Run

```sh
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

## Identity

Every call to `/mcp` needs `Authorization: Bearer <token>`. Create a token for an
agent (valid 8 hours) and keep it in an environment variable:

```powershell
$env:GATEWAY_TOKEN = uv run gateway-admin token shop-agent   # PowerShell
```

```sh
export GATEWAY_TOKEN=$(uv run gateway-admin token shop-agent)  # macOS, Linux
```

The token's name is the requester in approvals, logs and audit records. An
approver with the same name cannot approve it. The gateway checks tokens with the
public key only. This development issuer is not an OAuth server: in production,
tokens would come from a company identity provider.

## Approvals

1. Run `uv run python scripts/try_refund.py`. The refund is held.
2. Sign in at http://127.0.0.1:8000/approvals as your approver and approve it.
3. Run the script again. The refund runs once.

An approval covers one requester, one tool and the exact arguments. It is spent
before the call is forwarded, so a call that fails afterwards is never rerun
automatically. Requests are stored, arguments included, in `approvals.db`.

## AI summaries (optional)

The approval page can show a short summary and risk level written by a language
model. It is advice only: it never allows or denies a call, and the raw arguments
stay on the page. It is off unless `LLM_MODEL` is set.

With [Ollama](https://ollama.com), which runs on your computer (PowerShell):

```powershell
ollama pull llama3.2
$env:LLM_MODEL = "llama3.2"
uv run mcp-gateway
```

For another OpenAI-compatible API, also set `LLM_BASE_URL` (https) and
`LLM_API_KEY`. Likely secrets, emails, phone and card fields are redacted first.
Redaction is pattern-based and will miss things, so use a local model for
sensitive data.

Score a model against the 50 labelled cases in `evals/cases.jsonl`:

```sh
uv run eval-summaries --limit 5   # quick check
uv run eval-summaries             # all 50
```

## Tracing and failures

Set `OTEL_CONSOLE=1` before starting the gateway to print OpenTelemetry spans.
Spans carry the requester, tool and decision, never arguments.

If the database or audit log cannot be used, tool calls are blocked. If the server
does not answer within `UPSTREAM_TIMEOUT` seconds (default 30), the outcome is
recorded as unknown and the call is not retried.

## Audit log

Every approval step, policy denial and forwarded call is recorded in
`approvals.db`. Each record includes the hash of the one before it, and the newest
hash is also saved in `approvals.db.head`.

```sh
uv run verify-audit
```

The gateway refuses to start if the log fails verification, and blocks tool calls
if records are removed while it runs. Verification is what catches an edit to an
older record. Someone who can rewrite both files can still forge the log, so copy
the newest hash somewhere else if that matters.

Records hold a hash of the arguments, not the arguments. A `forwarded` record with
no `outcome` means the result is unknown. Repeated calls while a request is still
waiting or rejected are not recorded again.

## Test

```sh
uv run pytest
```
