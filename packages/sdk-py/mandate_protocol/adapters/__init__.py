"""Drop-in Mandate Protocol v0.5.0 adapters for Python agent frameworks.

Supports plain functions, FastMCP (@mcp.tool()), LangChain (@tool / BaseTool),
OpenAI Chat Completions / Responses API tool_calls, and Anthropic Messages API tool_use blocks.
Zero third-party framework runtime dependencies.
"""

from .anthropic import handle_anthropic_tool_uses
from .decorator import mandate_tool
from .guard import (
    MCP_MANDATE_META_KEY,
    InMemoryAdapterStore,
    MandatedToolCaller,
    MandateGuardConfig,
    create_mandated_tool_caller,
    describe_error_code,
    extract_proof_envelope,
    verify_tool_call,
)
from .openai import handle_openai_tool_calls

__all__ = [
    "MCP_MANDATE_META_KEY",
    "InMemoryAdapterStore",
    "MandateGuardConfig",
    "MandatedToolCaller",
    "create_mandated_tool_caller",
    "describe_error_code",
    "extract_proof_envelope",
    "handle_anthropic_tool_uses",
    "handle_openai_tool_calls",
    "mandate_tool",
    "verify_tool_call",
]
