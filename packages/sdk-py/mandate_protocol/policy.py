"""Policy firewall helpers, exact decimal math, and plain-English mandate descriptions."""

from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from typing import Any, Optional, Union

from .canonical import canonicalize, sha256_base64url

AMOUNT_DECIMAL_SCALE = 6


def parse_decimal_to_minor_units(value: Union[str, int, float], scale: int = AMOUNT_DECIMAL_SCALE) -> int:
    """Parses a non-negative decimal string or number into exact integer minor units (scale 6)."""
    if isinstance(value, bool):
        raise ValueError("Amount cannot be a boolean")
    try:
        dec = Decimal(str(value).strip())
    except InvalidOperation as exc:
        raise ValueError(f"Malformed decimal amount: {value!r}") from exc
    if not dec.is_finite() or dec < 0:
        raise ValueError(f"Invalid non-negative decimal amount: {value!r}")
    scaled = dec * (Decimal(10) ** scale)
    if scaled != int(scaled):
        raise ValueError(f"Decimal amount {value!r} exceeds maximum precision of {scale} decimal places")
    return int(scaled)


def compute_intent_hash(action: str, target: str, params: dict[str, Any]) -> str:
    """Computes canonical SHA-256 base64url digest of a human-approved action intent.

    Matches @mandate-protocol/sdk computeIntentHash() byte-for-byte.
    """
    if not isinstance(action, str) or not action:
        raise ValueError("compute_intent_hash requires a non-empty action")
    if not isinstance(target, str) or not target:
        raise ValueError("compute_intent_hash requires a non-empty target")
    if not isinstance(params, dict):
        raise ValueError("compute_intent_hash requires a dict params object")
    canonical = canonicalize({"action": action, "target": target, "params": params})
    return sha256_base64url(canonical)


def is_utc_hour_allowed(hour: int, start_hour: int, end_hour: int) -> bool:
    """Checks whether a UTC hour (0-23) falls inside a configured UtcHourWindow."""
    if not all(isinstance(x, int) and 0 <= x <= 23 for x in (hour, start_hour, end_hour)):
        return False
    if start_hour == end_hour:
        return hour == start_hour
    if start_hour < end_hour:
        return start_hour <= hour < end_hour
    return hour >= start_hour or hour < end_hour


def _format_list(items: list[str]) -> str:
    if not items:
        return "nothing"
    if len(items) == 1:
        return items[0]
    if len(items) == 2:
        return f"{items[0]} and {items[1]}"
    return ", ".join(items[:-1]) + f", and {items[-1]}"


def _format_amount(amount: Optional[Union[int, float]], amount_decimal: Optional[str], currency: Optional[str]) -> Optional[str]:
    if amount is None and amount_decimal is None:
        return None
    raw = amount_decimal if amount_decimal is not None else str(amount)
    return f"{raw} {currency.upper()}" if currency else raw


def describe_mandate(mandate: dict[str, Any]) -> str:
    """Translates a Mandate or SubMandate (signed or raw payload) into plain English."""
    p = mandate["payload"] if isinstance(mandate, dict) and "payload" in mandate else mandate
    is_sub = "parentJti" in p and "depth" in p
    actor = f"Sub-Agent (depth {p['depth']})" if is_sub else "AI Agent"

    scopes_text = _format_list(list(p.get("scopes", [])))
    targets_text = _format_list(list(p.get("allowedTargets", [])))
    sentence = f"Allows {actor} to perform {scopes_text} on {targets_text}"

    budget = _format_amount(p.get("maxAmount"), p.get("maxAmountDecimal"), p.get("currency"))
    if budget is not None:
        sentence += f" up to {budget}"

    max_calls = p.get("maxCalls")
    if max_calls is not None:
        sentence += f" (max {max_calls} {'call' if max_calls == 1 else 'calls'})"

    exp = p.get("exp")
    if isinstance(exp, (int, float)):
        exp_iso = datetime.fromtimestamp(exp, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        sentence += f" until {exp_iso}"

    clauses: list[str] = []
    policy = p.get("policy")
    if isinstance(policy, dict):
        if policy.get("stepUpThreshold") is not None:
            thresh = _format_amount(policy["stepUpThreshold"], None, p.get("currency"))
            clauses.append(f"requires human step-up above {thresh}")
        if policy.get("intentHash"):
            clauses.append("locked to a specific approved intent")
        hours = policy.get("allowedUtcHours")
        if isinstance(hours, dict):
            s = str(hours.get("startHour", 0)).zfill(2)
            e = str(hours.get("endHour", 0)).zfill(2)
            clauses.append(f"only during {s}:00-{e}:00 UTC")
        countries = policy.get("allowedCountries")
        if isinstance(countries, list) and countries:
            clauses.append(f"only from {', '.join(str(c).upper() for c in countries)}")
        velocity = policy.get("velocity")
        if isinstance(velocity, dict):
            v_parts: list[str] = []
            if velocity.get("maxCallsPerWindow") is not None:
                v_parts.append(f"max {velocity['maxCallsPerWindow']} calls")
            if velocity.get("maxAmountPerWindow") is not None:
                v_amt = _format_amount(velocity["maxAmountPerWindow"], None, p.get("currency"))
                if v_amt:
                    v_parts.append(f"max {v_amt}")
            if v_parts:
                clauses.append(f"velocity limit: {' / '.join(v_parts)} per {velocity.get('windowSeconds')}s")

    if clauses:
        sentence += " — " + "; ".join(clauses)

    return sentence + "."
