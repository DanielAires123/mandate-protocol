"""OpenAI Chat Completions (tool_calls) and Responses API (function_call) adapter."""

from __future__ import annotations

import json
from dataclasses import replace
from typing import Any, Callable, Mapping, Sequence

from .guard import (
    MandateGuardConfig,
    make_denial,
    serialize_allow_result,
    verify_tool_call,
)


def _get_field(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _resolve_tool_config(tool_name: str, base: MandateGuardConfig) -> MandateGuardConfig:
    override = base.per_tool.get(tool_name)
    if not override:
        return base
    return replace(base, **override)


def handle_openai_tool_calls(
    tool_calls: Sequence[Any],
    handlers: Mapping[str, Callable[[dict[str, Any]], Any]],
    guard_config: MandateGuardConfig,
) -> list[dict[str, Any]]:
    """Processes OpenAI Chat Completions `tool_calls` or Responses API `function_call` items.

    Returns matching `{"role": "tool", "tool_call_id": ..., "content": ...}` or
    `{"type": "function_call_output", "call_id": ..., "output": ...}` dicts.
    Denials become clean, model-readable JSON error payloads (never raised crashes).
    """
    results: list[dict[str, Any]] = []

    for call in tool_calls:
        call_type = _get_field(call, "type")
        is_responses = call_type == "function_call"

        if is_responses:
            call_id = str(_get_field(call, "call_id", ""))
            tool_name = str(_get_field(call, "name", ""))
            raw_args = _get_field(call, "arguments", "{}")
        else:
            call_id = str(_get_field(call, "id", ""))
            fn_obj = _get_field(call, "function", {})
            tool_name = str(_get_field(fn_obj, "name", ""))
            raw_args = _get_field(fn_obj, "arguments", "{}")

        def wrap(content: str) -> dict[str, Any]:
            if is_responses:
                return {"type": "function_call_output", "call_id": call_id, "output": content}
            return {"role": "tool", "tool_call_id": call_id, "content": content}

        handler = handlers.get(tool_name)
        if handler is None:
            results.append(wrap(json.dumps(make_denial("TARGET_DENIED", f"Unknown tool: {tool_name}"))))
            continue

        try:
            parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
            if not isinstance(parsed_args, dict):
                raise ValueError("Tool arguments must decode to a JSON object")
        except Exception as exc:
            results.append(wrap(json.dumps(make_denial("MANDATE_MALFORMED", f"Invalid tool arguments JSON: {exc}"))))
            continue

        meta = _get_field(call, "_meta")
        mandate_attr = _get_field(call, "_mandate")
        extra = {"_meta": meta} if meta is not None else ({"_mandate": mandate_attr} if mandate_attr is not None else None)

        eff_cfg = _resolve_tool_config(tool_name, guard_config)
        allowed, payload = verify_tool_call(tool_name, parsed_args, eff_cfg, extra=extra)
        if not allowed:
            results.append(wrap(json.dumps(payload)))
            continue

        out = handler(payload["cleanArgs"])
        results.append(wrap(serialize_allow_result(out, payload.get("receiptId"), eff_cfg.include_receipt_id)))

    return results
