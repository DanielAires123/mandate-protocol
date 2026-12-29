"""Core Mandate Protocol verification guard, proof extraction, and state tracking for Python adapters."""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Optional, Union

from ..policy import compute_intent_hash, parse_decimal_to_minor_units
from ..verifier import VerificationResult, sign_agent_request, verify_agent_request

MCP_MANDATE_META_KEY = "protocol.mandate/authorization"
MCP_MANDATE_META_LEGACY_KEY = "mandate"

PLAIN_ENGLISH_REASONS: dict[str, str] = {
    "MANDATE_MISSING": "This tool call is missing a signed human mandate authorization proof.",
    "MANDATE_MALFORMED": "The attached mandate proof is malformed or structurally invalid.",
    "INVALID_MANDATE": "The attached mandate is structurally invalid.",
    "UNTRUSTED_HUMAN_KEY": "The human signer key on this mandate is not trusted by this server.",
    "INVALID_HUMAN_SIGNATURE": "The human signature on this mandate failed cryptographic verification.",
    "INVALID_AGENT_SIGNATURE": "The agent signature on this tool request is invalid.",
    "KEY_BINDING_MISMATCH": "The agent signing this request does not match the agent authorized by the mandate.",
    "MANDATE_EXPIRED": "This mandate has expired and can no longer authorize tool calls.",
    "MANDATE_NOT_YET_VALID": "This mandate is not active yet.",
    "TIMESTAMP_SKEW": "The agent request timestamp is outside the allowed clock skew window.",
    "AUDIENCE_MISMATCH": "This mandate was issued for a different service audience.",
    "SCOPE_DENIED": "This mandate does not grant permission for the requested tool action.",
    "TARGET_DENIED": "This mandate does not allow calling this target tool or endpoint.",
    "CURRENCY_MISMATCH": "The requested currency does not match the mandate's authorized currency.",
    "AMOUNT_EXCEEDED": "This request exceeds the remaining spending budget authorized by the human.",
    "MAX_CALLS_EXCEEDED": "This mandate has reached its maximum allowed number of tool calls.",
    "REPLAY_DETECTED": "This signed agent request nonce was already used (replay blocked).",
    "MANDATE_REVOKED": "This mandate was revoked by the human (kill-switch active).",
    "INTENT_HASH_MISMATCH": "Tool arguments do not match the cryptographically signed intentHash (possible argument tampering or prompt injection).",
    "TIME_WINDOW_DENIED": "This mandate only permits execution during specific UTC hours.",
    "STEP_UP_REQUIRED": "This amount requires a fresh human step-up approval before proceeding.",
}


def describe_error_code(code: str, fallback: Optional[str] = None) -> str:
    return PLAIN_ENGLISH_REASONS.get(code, fallback or "Mandate verification denied this tool call.")


def is_step_up_possible(code: str, mandate: Optional[dict[str, Any]] = None) -> bool:
    if code == "STEP_UP_REQUIRED":
        return True
    if code == "AMOUNT_EXCEEDED" and isinstance(mandate, dict):
        policy = (mandate.get("payload") or {}).get("policy") or {}
        if policy.get("stepUpThreshold") is not None:
            return True
    return False


class InMemoryAdapterStore:
    """Lightweight in-memory store for revocation, replay nonces, and cumulative spend."""

    def __init__(self) -> None:
        self._revoked: dict[str, str] = {}
        self._nonces: set[tuple[str, str]] = set()
        self._spent_minor: dict[str, int] = {}
        self._calls: dict[str, int] = {}

    def revoke(self, jti: str, reason: str = "revoked") -> None:
        self._revoked[jti] = reason

    def is_revoked(self, jti: str) -> bool:
        return jti in self._revoked

    def has_nonce(self, jti: str, nonce: str) -> bool:
        return (jti, nonce) in self._nonces

    def record_usage(self, jti: str, nonce: str, amount_minor: int = 0) -> None:
        self._nonces.add((jti, nonce))
        self._spent_minor[jti] = self._spent_minor.get(jti, 0) + amount_minor
        self._calls[jti] = self._calls.get(jti, 0) + 1

    def get_spent_minor(self, jti: str) -> int:
        return self._spent_minor.get(jti, 0)

    def get_calls(self, jti: str) -> int:
        return self._calls.get(jti, 0)


@dataclass
class MandateGuardConfig:
    """Configuration shared across Python agent-framework adapters."""

    required_scope: str
    target: str
    expected_audience: str
    trusted_human_keys: Optional[dict[str, str]] = None
    store: Optional[InMemoryAdapterStore] = None
    revoked_jtis: Optional[set[str]] = None
    extract_amount: Optional[Callable[[dict[str, Any]], Optional[Union[int, float, str]]]] = None
    extract_currency: Optional[Callable[[dict[str, Any]], Optional[str]]] = None
    extract_intent_params: Optional[Callable[[dict[str, Any]], Optional[dict[str, Any]]]] = None
    disable_auto_intent_params: bool = False
    resolve_proof: Optional[Callable[[str, dict[str, Any], Any], Any]] = None
    now: Optional[Callable[[], int]] = None
    max_timestamp_skew: int = 300
    include_receipt_id: bool = True
    per_tool: dict[str, dict[str, Any]] = field(default_factory=dict)


def _as_envelope(obj: Any) -> Optional[dict[str, Any]]:
    if not isinstance(obj, dict):
        return None
    if isinstance(obj.get("mandate"), dict) and isinstance(obj.get("agentRequest"), dict):
        return {"mandate": obj["mandate"], "agentRequest": obj["agentRequest"]}
    if isinstance(obj.get("mandate"), dict) and isinstance(obj.get("agent_request"), dict):
        return {"mandate": obj["mandate"], "agentRequest": obj["agent_request"]}
    return None


def extract_proof_envelope(source: Any) -> Optional[dict[str, Any]]:
    """Extracts a Mandate envelope from _meta, FastMCP Context, _mandate, or a direct dict."""
    if source is None:
        return None

    # Direct dict checks
    if isinstance(source, dict):
        meta = source.get("_meta")
        if isinstance(meta, dict):
            env = _as_envelope(meta.get(MCP_MANDATE_META_KEY)) or _as_envelope(meta.get(MCP_MANDATE_META_LEGACY_KEY))
            if env is not None:
                return env
        env = _as_envelope(source.get(MCP_MANDATE_META_KEY)) or _as_envelope(source.get(MCP_MANDATE_META_LEGACY_KEY))
        if env is not None:
            return env
        env = _as_envelope(source)
        if env is not None:
            return env
        return _as_envelope(source.get("_mandate"))

    # Duck-typed FastMCP Context: ctx.request_context.meta or ctx.meta
    req_ctx = getattr(source, "request_context", None)
    if req_ctx is not None:
        meta = getattr(req_ctx, "meta", None)
        if meta is not None:
            if isinstance(meta, dict):
                env = extract_proof_envelope(meta)
                if env is not None:
                    return env
            elif hasattr(meta, "model_dump"):
                env = extract_proof_envelope(meta.model_dump())
                if env is not None:
                    return env
            elif hasattr(meta, "__dict__"):
                env = extract_proof_envelope(vars(meta))
                if env is not None:
                    return env

    meta_attr = getattr(source, "meta", None) or getattr(source, "_meta", None)
    if meta_attr is not None:
        env = extract_proof_envelope(meta_attr)
        if env is not None:
            return env

    return None


def strip_proof_fields(args: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in args.items() if k not in ("_mandate", "_meta")}


def make_denial(
    error_code: str,
    reason: str,
    mandate: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    return {
        "allowed": False,
        "denied": True,
        "errorCode": error_code,
        "reason": reason,
        "plainEnglishReason": describe_error_code(error_code, reason),
        "stepUpPossible": is_step_up_possible(error_code, mandate),
    }


def verify_tool_call(
    tool_name: str,
    raw_args: dict[str, Any],
    config: MandateGuardConfig,
    extra: Any = None,
) -> tuple[bool, dict[str, Any]]:
    """Verifies a tool call against the Mandate Protocol Python verifier + optional store.

    Returns (True, allow_meta) or (False, denial_payload).
    """
    clean_args = strip_proof_fields(raw_args)

    envelope = extract_proof_envelope(extra) or extract_proof_envelope(raw_args)
    if envelope is None and config.resolve_proof is not None:
        resolved = config.resolve_proof(tool_name, clean_args, extra)
        envelope = extract_proof_envelope(resolved)

    if envelope is None:
        return False, make_denial("MANDATE_MISSING", "Missing Mandate Protocol authorization proof")

    mandate = envelope["mandate"]
    agent_request = envelope["agentRequest"]
    mp = mandate.get("payload") if isinstance(mandate, dict) else None
    rp = agent_request.get("payload") if isinstance(agent_request, dict) else None
    if not isinstance(mp, dict) or not isinstance(rp, dict):
        return False, make_denial("MANDATE_MALFORMED", "Mandate or agentRequest payload missing", mandate)

    jti = mp.get("jti", "")
    # 1. Revocation check
    if (config.revoked_jtis and jti in config.revoked_jtis) or (
        config.store is not None and config.store.is_revoked(jti)
    ):
        return False, make_denial("MANDATE_REVOKED", f"Mandate {jti!r} has been revoked", mandate)

    # 2. Replay check
    nonce = rp.get("nonce", "")
    if config.store is not None and nonce and config.store.has_nonce(jti, nonce):
        return False, make_denial("REPLAY_DETECTED", f"Nonce {nonce!r} has already been used", mandate)

    # 3. Scope / target check against tool's required_scope & target
    if rp.get("action") != config.required_scope:
        return False, make_denial(
            "SCOPE_DENIED",
            f"Request action {rp.get('action')!r} does not match required scope {config.required_scope!r}",
            mandate,
        )
    if rp.get("target") != config.target:
        return False, make_denial(
            "TARGET_DENIED",
            f"Request target {rp.get('target')!r} does not match expected target {config.target!r}",
            mandate,
        )

    # 4. IntentHash recomputation against live args (defends against argument tampering)
    expected_intent_params: Optional[dict[str, Any]] = None
    if config.extract_intent_params is not None:
        expected_intent_params = config.extract_intent_params(clean_args)
    elif not config.disable_auto_intent_params and (
        (mp.get("policy") or {}).get("intentHash") or rp.get("intentHash")
    ):
        expected_intent_params = clean_args

    if (
        not config.disable_auto_intent_params
        and rp.get("intentHash")
        and expected_intent_params is not None
    ):
        recomputed = compute_intent_hash(config.required_scope, config.target, expected_intent_params)
        if recomputed != rp.get("intentHash"):
            return False, make_denial(
                "INTENT_HASH_MISMATCH",
                "Live tool arguments do not match agentRequest.payload.intentHash (argument tampering detected)",
                mandate,
            )

    # 5. Core cryptographic + policy verification via mandate_protocol.verifier
    effective_now = config.now() if config.now is not None else int(time.time())
    res: VerificationResult = verify_agent_request(
        mandate,
        agent_request,
        expected_audience=config.expected_audience,
        trusted_human_keys=config.trusted_human_keys,
        expected_intent_params=expected_intent_params,
        now=effective_now,
        max_timestamp_skew=config.max_timestamp_skew,
    )
    if not res.valid:
        return False, make_denial(res.error_code or "INVALID_MANDATE", res.reason or "Mandate verification failed", mandate)

    # 6. Cross-check live tool amount/currency + cumulative budget + step-up threshold
    live_amount = config.extract_amount(clean_args) if config.extract_amount else None
    live_currency = config.extract_currency(clean_args) if config.extract_currency else None

    if live_currency is not None and mp.get("currency") is not None:
        if str(live_currency).upper() != str(mp["currency"]).upper():
            return False, make_denial(
                "CURRENCY_MISMATCH",
                f"Currency {live_currency!r} does not match mandate currency {mp['currency']!r}",
                mandate,
            )

    req_amt_raw = rp.get("amountDecimal") if rp.get("amountDecimal") is not None else rp.get("amount")
    if live_amount is not None and req_amt_raw is not None:
        if parse_decimal_to_minor_units(live_amount) != parse_decimal_to_minor_units(req_amt_raw):
            return False, make_denial(
                "INTENT_HASH_MISMATCH",
                "Live tool amount does not match signed agentRequest amount",
                mandate,
            )

    effective_amt_raw = live_amount if live_amount is not None else req_amt_raw
    effective_amt_minor = parse_decimal_to_minor_units(effective_amt_raw) if effective_amt_raw is not None else 0

    policy = mp.get("policy") or {}
    if policy.get("stepUpThreshold") is not None and effective_amt_raw is not None:
        threshold_minor = parse_decimal_to_minor_units(policy["stepUpThreshold"])
        if effective_amt_minor > threshold_minor and not rp.get("stepUpApproved"):
            return False, make_denial(
                "STEP_UP_REQUIRED",
                f"Amount {effective_amt_raw} exceeds step-up threshold {policy['stepUpThreshold']}",
                mandate,
            )

    max_amt_raw = mp.get("maxAmountDecimal") if mp.get("maxAmountDecimal") is not None else mp.get("maxAmount")
    if max_amt_raw is not None:
        max_amt_minor = parse_decimal_to_minor_units(max_amt_raw)
        spent_minor = config.store.get_spent_minor(jti) if config.store is not None else 0
        if spent_minor + effective_amt_minor > max_amt_minor:
            return False, make_denial(
                "AMOUNT_EXCEEDED",
                "Cumulative spend exceeds mandate maxAmount",
                mandate,
            )

    if mp.get("maxCalls") is not None and config.store is not None:
        if config.store.get_calls(jti) + 1 > int(mp["maxCalls"]):
            return False, make_denial(
                "MAX_CALLS_EXCEEDED",
                "Mandate maxCalls limit exceeded",
                mandate,
            )

    if config.store is not None:
        config.store.record_usage(jti, nonce or str(uuid.uuid4()), effective_amt_minor)

    receipt_id = f"rcpt_{uuid.uuid4().hex[:12]}"
    return True, {
        "receiptId": receipt_id,
        "mandate": mandate,
        "agentRequest": agent_request,
        "cleanArgs": clean_args,
    }


def create_mandated_tool_caller(
    *,
    mandate: dict[str, Any],
    agent_key: Any,
    audience: str,
    default_scope: Optional[str] = None,
    default_target: Optional[str] = None,
    now: Optional[Callable[[], int]] = None,
) -> "MandatedToolCaller":
    return MandatedToolCaller(
        mandate=mandate,
        agent_key=agent_key,
        audience=audience,
        default_scope=default_scope,
        default_target=default_target,
        now=now,
    )


class MandatedToolCaller:
    """Agent-side helper that signs tool calls with canonical intentHash binding."""

    def __init__(
        self,
        *,
        mandate: dict[str, Any],
        agent_key: Any,
        audience: str,
        default_scope: Optional[str] = None,
        default_target: Optional[str] = None,
        now: Optional[Callable[[], int]] = None,
    ) -> None:
        self.mandate = mandate
        self.agent_key = agent_key
        self.audience = audience
        self.default_scope = default_scope
        self.default_target = default_target
        self.now = now

    def build_proof(
        self,
        tool_name: str,
        args: dict[str, Any],
        *,
        scope: Optional[str] = None,
        target: Optional[str] = None,
        amount: Optional[Union[int, float]] = None,
        currency: Optional[str] = None,
        nonce: Optional[str] = None,
        timestamp: Optional[int] = None,
    ) -> dict[str, Any]:
        clean = strip_proof_fields(args)
        mp = self.mandate["payload"]
        action = scope or self.default_scope or (mp["scopes"][0] if mp.get("scopes") else tool_name)
        resolved_target = (
            target
            or self.default_target
            or (mp["allowedTargets"][0] if mp.get("allowedTargets") else f"{self.audience.rstrip('/')}/{tool_name}")
        )
        intent_hash = compute_intent_hash(action, resolved_target, clean)

        inferred_amount = amount if amount is not None else (clean.get("amount") if isinstance(clean.get("amount"), (int, float)) else None)
        inferred_currency = currency or (clean.get("currency") if isinstance(clean.get("currency"), str) else None) or mp.get("currency")
        ts = timestamp if timestamp is not None else (self.now() if self.now is not None else int(time.time()))

        req_payload: dict[str, Any] = {
            "method": "MCP_TOOL",
            "target": resolved_target,
            "action": action,
            "timestamp": ts,
            "nonce": nonce or str(uuid.uuid4()),
            "mandateJti": mp["jti"],
            "intentHash": intent_hash,
        }
        if inferred_amount is not None:
            req_payload["amount"] = inferred_amount
        if inferred_currency is not None:
            req_payload["currency"] = inferred_currency

        signed_request = sign_agent_request(
            req_payload,
            self.agent_key.private_key,
            self.agent_key.public_key_b64u,
        )
        envelope = {"mandate": self.mandate, "agentRequest": signed_request}
        meta = {MCP_MANDATE_META_KEY: envelope}
        return {
            "toolName": tool_name,
            "action": action,
            "target": resolved_target,
            "intentHash": intent_hash,
            "envelope": envelope,
            "_meta": meta,
            "meta": {"_meta": meta},
            "args_with_mandate": {**clean, "_mandate": envelope},
        }


def serialize_allow_result(result: Any, receipt_id: Optional[str], include_receipt_id: bool) -> str:
    if isinstance(result, dict):
        enriched = dict(result)
        if include_receipt_id and receipt_id:
            enriched["_mandateReceiptId"] = receipt_id
        return json.dumps(enriched)
    if isinstance(result, str):
        if include_receipt_id and receipt_id:
            return f"{result}\n[mandate_receipt:{receipt_id}]"
        return result
    return json.dumps(result)
