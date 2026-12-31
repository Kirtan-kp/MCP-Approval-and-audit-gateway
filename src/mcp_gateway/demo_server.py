"""A tiny shop MCP server with one safe tool and two risky ones."""

import os

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

PORT = 8001


def build_server() -> MCPServer:
    """Return a new server with its own in-memory data."""
    orders = {"A100": {"customer_id": "C1", "total": 2500, "refunded": 0}}
    customers = {"C1": {"name": "Asha"}}
    server = MCPServer("demo-shop")

    def find_order(order_id: str) -> dict[str, str | int]:
        if order_id not in orders:
            raise ToolError(f"Unknown order: {order_id}")
        return orders[order_id]

    @server.tool()
    def get_order(order_id: str) -> dict[str, str | int]:
        """Look up an order by its ID."""
        return find_order(order_id)

    @server.tool()
    def refund_order(order_id: str, amount: int) -> dict[str, str | int]:
        """Refund part or all of an order, in whole rupees."""
        order = find_order(order_id)
        if not 0 < amount <= order["total"] - order["refunded"]:
            raise ToolError("Amount must be positive and within the unrefunded total")
        order["refunded"] += amount
        return order

    @server.tool()
    def delete_customer(customer_id: str) -> str:
        """Permanently delete a customer."""
        if customers.pop(customer_id, None) is None:
            raise ToolError(f"Unknown customer: {customer_id}")
        return f"Deleted {customer_id}"

    return server


def main() -> None:
    host = os.environ.get("DEMO_HOST", "127.0.0.1")
    build_server().run(transport="streamable-http", host=host, port=PORT)
