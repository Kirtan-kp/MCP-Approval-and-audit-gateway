"""Ask the gateway for a refund. Run it, approve on the web page, run it again."""

import asyncio

from mcp import Client


async def main() -> None:
    async with Client("http://127.0.0.1:8000/mcp") as client:
        result = await client.call_tool("refund_order", {"order_id": "A100", "amount": 100})
        print(result.content[0].text)


asyncio.run(main())
