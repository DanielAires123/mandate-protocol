"""Anthropic Messages API tool_use -> tool_result adapter."""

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


def handle_anthropic_tool_uses(
    blocks: Sequence[Any],
    handlers: Mapping[str, Callable[[dict[str, Any]], Any]],
    guard_config: MandateGuardConfig,
) -> list[dict[str, Any]]:
    """Processes Anthropic Messages API content blocks (filtering to `tool_use`) into `tool_result` blocks.

    On deny, returns `{"type": "tool_result", "tool_use_id": ..., "is_error": True, "content": ...}`
    with plain-English reason, errorCode, and stepUpPossible.
    """
    results: list[dict[str, Any]] = []

    for block in blocks:
        if _get_field(block, "type") != "tool_use":
            continue

        tool_use_id = str(_get_field(block, "id", ""))
        tool_name = str(_get_field(block, "name", ""))
        raw_input = _get_field(block, "input", {})
        if not isinstance(raw_input, dict):
            denial = make_denial("MANDATE_MALFORMED", "Anthropic tool_use input must be an object")
            results.append({
                "type": "tool_result",
                "tool_use_id": tool_use_id,
                "is_error": True,
                "content": f"{denial['plainEnglishReason']} {json.dumps(denial)}",
            })
            continue

        handler = handlers.get(tool_name)
        if handler is None:
            denial = make_denial("TARGET_DENIED", f"Unknown tool: {tool_name}")
            results.append({
                "type": "tool_result",
                "tool_use_id": tool_use_id,
                "is_error": True,
                "content": f"{denial['plainEnglishReason']} {json.dumps(denial)}",
            })
            continue

        meta = _get_field(block, "_meta")
        mandate_attr = _get_field(block, "_mandate")
        extra = {"_meta": meta} if meta is not None else ({"_mandate": mandate_attr} if mandate_attr is not None else None)

        override = guard_config.per_tool.get(tool_name)
        eff_cfg = replace(guard_config, **override) if override else guard_config

        allowed, payload = verify_tool_call(tool_name, raw_input, eff_cfg, extra=extra)
        if not allowed:
            results.append({
                "type": "tool_result",
                "tool_use_id": tool_use_id,
                "is_error": True,
                "content": f"{payload['plainEnglishReason']} {json.dumps(payload)}",
            })
            continue

        out = handler(payload["cleanArgs"])
        results.append({
            "type": "tool_result",
            "tool_use_id": tool_use_id,
            "content": serialize_allow_result(out, payload.get("receiptId"), eff_cfg.include_receipt_id),
        })

    return results
