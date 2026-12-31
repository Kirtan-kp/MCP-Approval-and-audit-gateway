"""OpenTelemetry setup. Set OTEL_CONSOLE=1 to print each span."""

import os

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, ConsoleSpanExporter

tracer = trace.get_tracer("mcp_gateway")


def setup_tracing() -> None:
    provider = TracerProvider(resource=Resource.create({"service.name": "mcp-gateway"}))
    if os.environ.get("OTEL_CONSOLE") == "1":
        provider.add_span_processor(BatchSpanProcessor(ConsoleSpanExporter()))
    trace.set_tracer_provider(provider)
