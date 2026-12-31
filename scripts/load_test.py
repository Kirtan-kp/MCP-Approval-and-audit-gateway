"""Send many get_order calls and report speed and errors.

Needs GATEWAY_TOKEN. To measure the server without the gateway, pass
--url http://127.0.0.1:8001/mcp
"""

import argparse
import asyncio
import os
import statistics
import time

from mcp import Client
from try_refund import BearerToken


async def worker(url: str, auth, count: int, times: list, errors: list) -> None:
    async with Client(url, auth=auth) as client:
        for _ in range(count):
            started = time.perf_counter()
            try:
                result = await client.call_tool("get_order", {"order_id": "A100"})
                if result.is_error:
                    errors.append(result.content[0].text)
            except Exception as exc:  # count every failure, whatever it is
                errors.append(type(exc).__name__)
            times.append((time.perf_counter() - started) * 1000)


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://127.0.0.1:8000/mcp")
    parser.add_argument("--requests", type=int, default=500)
    parser.add_argument("--concurrency", type=int, default=10)
    args = parser.parse_args()

    token = os.environ.get("GATEWAY_TOKEN", "")
    per_worker = max(1, args.requests // args.concurrency)
    times, errors = [], []
    started = time.perf_counter()
    await asyncio.gather(*[
        worker(args.url, BearerToken(token), per_worker, times, errors)
        for _ in range(args.concurrency)
    ])
    elapsed = time.perf_counter() - started

    cuts = statistics.quantiles(times, n=100) if len(times) > 1 else times * 99
    print(f"{len(times)} calls, {args.concurrency} at a time, {len(errors)} errors")
    print(f"{len(times) / elapsed:.0f} calls per second")
    print(f"p50 {cuts[49]:.0f} ms, p95 {cuts[94]:.0f} ms")
    if errors:
        print("First error:", errors[0])
        raise SystemExit(1)


if __name__ == "__main__":
    asyncio.run(main())
