"""@mandate_tool decorator for plain functions, FastMCP @mcp.tool(), and LangChain @tool/BaseTool."""

from __future__ import annotations

import functools
import inspect
from typing import Any, Callable, Optional, Union

from .guard import (
    InMemoryAdapterStore,
    MandateGuardConfig,
    strip_proof_fields,
    verify_tool_call,
)


def _is_langchain_tool(obj: Any) -> bool:
    """Duck-type check for LangChain BaseTool / StructuredTool / @tool instances."""
    return (
        not inspect.isfunction(obj)
        and not inspect.ismethod(obj)
        and hasattr(obj, "name")
        and (callable(getattr(obj, "invoke", None)) or callable(getattr(obj, "run", None)))
    )


class _MandatedLangChainToolProxy:
    """Duck-typed wrapper preserving LangChain BaseTool/StructuredTool attributes."""

    def __init__(self, tool: Any, config: MandateGuardConfig) -> None:
        self._tool = tool
        self._config = config
        self.name = getattr(tool, "name", "tool")
        self.description = getattr(tool, "description", "")
        if hasattr(tool, "args_schema"):
            self.args_schema = tool.args_schema

    def _extract_lc_extra(self, config: Optional[dict[str, Any]]) -> Any:
        if not isinstance(config, dict):
            return None
        configurable = config.get("configurable")
        if isinstance(configurable, dict):
            if "mandate" in configurable:
                return configurable["mandate"]
            if "_meta" in configurable:
                return {"_meta": configurable["_meta"]}
        metadata = config.get("metadata")
        if isinstance(metadata, dict):
            return {"_meta": metadata}
        return None

    def invoke(self, tool_input: dict[str, Any], config: Optional[dict[str, Any]] = None, **kwargs: Any) -> Any:
        args = tool_input if isinstance(tool_input, dict) else {"input": tool_input}
        extra = self._extract_lc_extra(config)
        allowed, payload = verify_tool_call(self.name, args, self._config, extra=extra)
        if not allowed:
            return payload
        clean_args = payload["cleanArgs"]
        result = self._tool.invoke(clean_args, config, **kwargs) if config is not None else self._tool.invoke(clean_args, **kwargs)
        if self._config.include_receipt_id and isinstance(result, dict):
            return {**result, "_mandateReceiptId": payload["receiptId"]}
        return result

    def run(self, tool_input: Any, **kwargs: Any) -> Any:
        args = tool_input if isinstance(tool_input, dict) else {"input": tool_input}
        allowed, payload = verify_tool_call(self.name, args, self._config)
        if not allowed:
            return payload
        result = self._tool.run(payload["cleanArgs"], **kwargs)
        if self._config.include_receipt_id and isinstance(result, dict):
            return {**result, "_mandateReceiptId": payload["receiptId"]}
        return result

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        if args and isinstance(args[0], dict):
            return self.invoke(args[0], **kwargs)
        return self.invoke(kwargs)

    def __getattr__(self, item: str) -> Any:
        return getattr(self._tool, item)


def mandate_tool(
    *,
    required_scope: str,
    target: str,
    expected_audience: str,
    trusted_human_keys: Optional[dict[str, str]] = None,
    store: Optional[InMemoryAdapterStore] = None,
    revoked_jtis: Optional[set[str]] = None,
    extract_amount: Optional[Callable[[dict[str, Any]], Optional[Union[int, float, str]]]] = None,
    extract_currency: Optional[Callable[[dict[str, Any]], Optional[str]]] = None,
    extract_intent_params: Optional[Callable[[dict[str, Any]], Optional[dict[str, Any]]]] = None,
    disable_auto_intent_params: bool = False,
    resolve_proof: Optional[Callable[[str, dict[str, Any], Any], Any]] = None,
    now: Optional[Callable[[], int]] = None,
    include_receipt_id: bool = True,
) -> Callable[[Any], Any]:
    """Decorator enforcing Mandate Protocol verification on plain functions, FastMCP @mcp.tool()
    handlers (sync or async), and LangChain @tool / BaseTool objects via duck typing.
    """
    config = MandateGuardConfig(
        required_scope=required_scope,
        target=target,
        expected_audience=expected_audience,
        trusted_human_keys=trusted_human_keys,
        store=store,
        revoked_jtis=revoked_jtis,
        extract_amount=extract_amount,
        extract_currency=extract_currency,
        extract_intent_params=extract_intent_params,
        disable_auto_intent_params=disable_auto_intent_params,
        resolve_proof=resolve_proof,
        now=now,
        include_receipt_id=include_receipt_id,
    )

    def decorator(target_obj: Any) -> Any:
        if _is_langchain_tool(target_obj):
            return _MandatedLangChainToolProxy(target_obj, config)

        sig = inspect.signature(target_obj)
        tool_name = getattr(target_obj, "__name__", "tool")

        def _extract_args_and_extra(call_args: tuple[Any, ...], call_kwargs: dict[str, Any]) -> tuple[dict[str, Any], Any, dict[str, Any]]:
            # Separate explicit _meta / _mandate kwargs before binding so strict signatures still work
            extra_proof: Any = None
            filtered_kwargs = dict(call_kwargs)
            if "_meta" in filtered_kwargs and "_meta" not in sig.parameters:
                extra_proof = {"_meta": filtered_kwargs.pop("_meta")}
            if "_mandate" in filtered_kwargs and "_mandate" not in sig.parameters:
                mandate_val = filtered_kwargs.pop("_mandate")
                if extra_proof is None:
                    extra_proof = {"_mandate": mandate_val}

            bound = sig.bind_partial(*call_args, **filtered_kwargs)
            bound.apply_defaults()

            # Inspect FastMCP Context parameter (ctx / context) if present
            tool_args: dict[str, Any] = {}
            for param_name, val in bound.arguments.items():
                if param_name in ("ctx", "context") and (
                    hasattr(val, "request_context") or hasattr(val, "meta") or hasattr(val, "_meta")
                ):
                    if extra_proof is None:
                        extra_proof = val
                    continue
                if param_name in ("_meta", "_mandate"):
                    if extra_proof is None:
                        extra_proof = {param_name: val}
                    continue
                tool_args[param_name] = val

            return tool_args, extra_proof, filtered_kwargs

        if inspect.iscoroutinefunction(target_obj):
            @functools.wraps(target_obj)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                tool_args, extra_proof, filtered_kwargs = _extract_args_and_extra(args, kwargs)
                allowed, payload = verify_tool_call(tool_name, tool_args, config, extra=extra_proof)
                if not allowed:
                    return payload
                result = await target_obj(*args, **filtered_kwargs)
                if config.include_receipt_id and isinstance(result, dict):
                    return {**result, "_mandateReceiptId": payload["receiptId"]}
                return result

            return async_wrapper

        @functools.wraps(target_obj)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            tool_args, extra_proof, filtered_kwargs = _extract_args_and_extra(args, kwargs)
            allowed, payload = verify_tool_call(tool_name, tool_args, config, extra=extra_proof)
            if not allowed:
                return payload
            result = target_obj(*args, **filtered_kwargs)
            if config.include_receipt_id and isinstance(result, dict):
                return {**result, "_mandateReceiptId": payload["receiptId"]}
            return result

        return sync_wrapper

    return decorator
