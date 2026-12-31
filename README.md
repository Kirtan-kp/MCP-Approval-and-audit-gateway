# MCP Approval and Audit Gateway

AI agents can call tools that move money or delete data. This gateway sits between
an agent and an MCP server: it applies a policy to every tool call, holds risky ones
until a human approves them, and keeps a tamper-evident record.

```mermaid
flowchart LR
    A[AI agent] -->|signed token| G[Gateway]
    G -->|allowed or approved| S[MCP server]
    G -->|risky| P[Pending approval]
    H[Human approver] --> P
    G --> L[(Audit log, hash chain)]
```

## What it guarantees

Each of these has tests in `tests/`.

- **An approval covers one requester, one tool and the exact arguments, once.**
  Eight simultaneous retries run the call one time.
- **Changes to past audit records are detected** by a hash chain and a saved head.
- **Failures block.** No valid policy, identity, database or audit log means no call.
- **Nobody approves their own request.**

## Quick start with Docker

```sh
docker compose up --build -d
docker compose run --rm gateway gateway-admin add-approver meera
docker compose run --rm gateway gateway-admin token shop-agent
```

The last command prints a token. Set it as `GATEWAY_TOKEN`, run
`uv run python scripts/try_refund.py`, approve at
http://127.0.0.1:8000/approvals, then run the script again.

The demo server has no published port, so calls cannot go around the gateway.
Stop with `docker compose down`; add `-v` to delete the data too.

## Run without Docker

```sh
uv sync
uv run gateway-admin init                  # signing keys in secrets/
uv run gateway-admin add-approver meera    # asks for a password
uv run demo-shop                           # terminal 1
uv run mcp-gateway                         # terminal 2
```

Create a token in a third terminal:

```powershell
$env:GATEWAY_TOKEN = uv run gateway-admin token shop-agent   # PowerShell
```

```sh
export GATEWAY_TOKEN=$(uv run gateway-admin token shop-agent)  # macOS, Linux
```

## Policy

Rules live in `policy.yaml`. The first match wins and anything unmatched is denied.

```yaml
- tool: refund_order
  when: "amount <= 5000"
  action: require_approval   # or allow, deny
  expires_minutes: 15
  description: "Refund part or all of an order, in rupees"
```

A condition compares one numeric argument. If the argument is missing or not a
number, the call is denied.

## Risk level

The approval page shows a risk level set by code from `policy.yaml`, never by a
model. A rule's `risk` is `high` unless stated, and `high_when` raises it:

```yaml
  risk: medium
  high_when: "amount > 2000"
```

## Why the model does not rate risk

The first version asked the model for a risk level. On the 50 labelled cases, with
that first prompt:

| Measure | llama3.2:3b | qwen2.5:3b |
| --- | --- | --- |
| Risk level correct | 24/50 | 24/50 |
| Risk underrated | 25/50 | 26/50 |
| IDs and amounts mentioned | 43/50 | 7/50 |

Both models called about half the cases safer than labelled, so the design changed:
rules set the risk and the model only describes the call. The labels are this
project's own rubric, not an independent standard.

### Summaries after the change

The new prompt asks only for a summary. One run per model, same 50 cases, counted
out of all 50:

| Measure | llama3.2:3b before | after | qwen2.5:3b before | after |
| --- | --- | --- | --- | --- |
| Usable replies | 49 | 43 | 50 | 50 |
| IDs and amounts mentioned | 43 | 42 | 7 | 35 |

qwen2.5 now names the IDs and amounts far more often. llama3.2 names them about as
often as before but failed to give a usable reply 7 times, which the approver sees
as "AI summary unavailable".

## Audit log

```sh
uv run verify-audit                                  # without Docker
docker compose exec gateway verify-audit             # with Docker
```

Records hold a hash of the arguments, not the arguments. A `forwarded` record with
no `outcome` means the result is unknown.

## AI summaries (optional)

Set `LLM_MODEL` to show the approver a plain-language summary. It never decides
anything. The default endpoint is [Ollama](https://ollama.com) on your computer;
for another OpenAI-compatible API set `LLM_BASE_URL` and `LLM_API_KEY`. Redaction of
secrets is pattern-based and will miss things.

```sh
uv run eval-summaries --limit 5   # quick check
uv run eval-summaries             # 50 labelled cases
```

## Settings

| Variable | Default |
| --- | --- |
| `UPSTREAM_URL` | `http://127.0.0.1:8001/mcp` |
| `UPSTREAM_TIMEOUT` | 30 seconds |
| `POLICY_FILE` | `policy.yaml` |
| `APPROVALS_DB` | `approvals.db` |
| `SECRETS_DIR` | `secrets` |
| `OTEL_CONSOLE` | off; `1` prints trace spans |

## Develop

```sh
uv run ruff check .
uv run pytest
uv run python scripts/load_test.py   # needs GATEWAY_TOKEN and running servers
```

One local run on a 2-CPU Linux machine (500 `get_order` calls, 10 at a time, not
in Docker):

| Path | Calls per second | p50 | p95 | Errors |
| --- | --- | --- | --- | --- |
| Direct to server | 606 | 11 ms | 16 ms | 0 |
| Through gateway | 148 | 18 ms | 147 ms | 0 |

The gateway checks a token, writes two audit records and waits for the full
response. The slower tail likely comes from SQLite allowing one writer at a time,
which has not been profiled.

## Limitations

- Supports MCP 2026-07-28 over Streamable HTTP only; older clients are refused.
- Serves plain HTTP. Put TLS in front before using it beyond one machine.
- Tokens come from a built-in development issuer, not OAuth or single sign-on.
- With Docker, the demo keeps the signing key in the gateway's volume.
- SQLite and in-memory summaries mean one gateway instance.
- Someone who can rewrite both the database and its `.head` file can forge the log.
- Tool responses are not streamed.
