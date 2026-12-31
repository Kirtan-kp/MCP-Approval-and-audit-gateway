"""Ask the gateway for a refund. Run it, approve on the web page, run it again."""

import asyncio
import os

import httpx2
from mcp import Client


class BearerToken(httpx2.Auth):
    def __init__(self, token: str):
        self.token = token

    def auth_flow(self, request):
        request.headers["Authorization"] = f"Bearer {self.token}"
        yield request


async def main() -> None:
    token = os.environ.get("GATEWAY_TOKEN")
    if not token:
        raise SystemExit("Set GATEWAY_TOKEN first (see README.md)")
    async with Client("http://127.0.0.1:8000/mcp", auth=BearerToken(token)) as client:
        result = await client.call_tool("refund_order", {"order_id": "A100", "amount": 100})
        print(result.content[0].text)


if __name__ == "__main__":
    asyncio.run(main())
