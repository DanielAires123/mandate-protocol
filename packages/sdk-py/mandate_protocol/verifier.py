"""Mandate signing, verification, attenuation checks, and agent request verification."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Optional, Union

from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from .canonical import canonicalize
from .crypto import (
    normalize_human_public_key,
    sign_ed25519,
    sign_es256,
    verify_ed25519,
    verify_es256,
)
from .policy import compute_intent_hash, is_utc_hour_allowed, parse_decimal_to_minor_units


@dataclass(frozen=True)
class VerificationResult:
    valid: bool
    decision: str
    error_code: Optional[str] = None
    reason: Optional[str] = None


@dataclass(frozen=True)
class AttenuationResult:
    valid: bool
    error_code: Optional[str] = None
    reason: Optional[str] = None


def _has_wildcard_or_invalid(values: Any) -> bool:
    if not isinstance(values, list) or len(values) == 0:
        return True
    for item in values:
        if not isinstance(item, str) or not item.strip() or "*" in item:
            return True
    return False


def sign_mandate(
    payload: dict[str, Any],
    human_private_key: Union[ec.EllipticCurvePrivateKey, str],
) -> dict[str, Any]:
    """Signs a MandatePayload with the human ECDSA P-256 private key (ES256)."""
    sig = sign_es256(canonicalize(payload), human_private_key)
    return {
        "payload": payload,
        "humanSignature": sig,
        "alg": "ES256",
    }


def sign_agent_request(
    payload: dict[str, Any],
    agent_private_key: Union[ed25519.Ed25519PrivateKey, str],
    agent_public_key_b64u: str,
) -> dict[str, Any]:
    """Signs an AgentRequestPayload with the agent Ed25519 private key (EdDSA)."""
    sig = sign_ed25519(canonicalize(payload), agent_private_key)
    return {
        "payload": payload,
        "agentPublicKey": agent_public_key_b64u,
        "agentSignature": sig,
        "alg": "EdDSA",
    }


def verify_mandate(
    signed_mandate: Optional[dict[str, Any]],
    *,
    expected_audience: str,
    trusted_human_keys: Optional[dict[str, str]] = None,
    now: Optional[int] = None,
) -> VerificationResult:
    """Verifies a SignedMandate (structure, audience, trusted human key, ES256 signature, time window)."""
    if not isinstance(signed_mandate, dict) or not isinstance(signed_mandate.get("payload"), dict):
        return VerificationResult(False, "DENY", "MANDATE_MALFORMED", "Missing or malformed mandate payload")

    mp = signed_mandate["payload"]
    if mp.get("version") != "0.1":
        return VerificationResult(False, "DENY", "MANDATE_MALFORMED", "Unsupported mandate version")

    iss = mp.get("iss")
    aud = mp.get("aud")
    sub = mp.get("sub")
    if not isinstance(iss, str) or not iss or not isinstance(aud, str) or not aud:
        return VerificationResult(False, "DENY", "INVALID_MANDATE", "Mandate must include non-empty iss and aud")
    if not isinstance(sub, str) or not sub:
        return VerificationResult(False, "DENY", "MANDATE_MALFORMED", "Mandate must include non-empty sub")
    if "*" in iss or "*" in aud:
        return VerificationResult(False, "DENY", "INVALID_MANDATE", "Wildcards are not allowed in iss or aud")
    if _has_wildcard_or_invalid(mp.get("scopes")):
        return VerificationResult(False, "DENY", "INVALID_MANDATE", "Mandate scopes must be non-empty exact strings without wildcards")
    if _has_wildcard_or_invalid(mp.get("allowedTargets")):
        return VerificationResult(False, "DENY", "INVALID_MANDATE", "Mandate allowedTargets must be non-empty exact strings without wildcards")

    if not expected_audience or aud != expected_audience:
        return VerificationResult(
            False,
            "DENY",
            "AUDIENCE_MISMATCH",
            f"Mandate audience {aud!r} does not match verifier audience {expected_audience!r}",
        )

    embedded_key = mp.get("humanPublicKey")
    if not isinstance(embedded_key, str) or not embedded_key:
        return VerificationResult(False, "DENY", "UNTRUSTED_HUMAN_KEY", "Mandate missing humanPublicKey")

    if not trusted_human_keys or sub not in trusted_human_keys:
        return VerificationResult(False, "DENY", "UNTRUSTED_HUMAN_KEY", f"No trusted human key configured for subject {sub!r}")

    try:
        norm_embedded = normalize_human_public_key(embedded_key)
        norm_trusted = normalize_human_public_key(trusted_human_keys[sub])
    except Exception:
        return VerificationResult(False, "DENY", "UNTRUSTED_HUMAN_KEY", "Malformed ECDSA P-256 human public key")

    if norm_embedded != norm_trusted:
        return VerificationResult(False, "DENY", "UNTRUSTED_HUMAN_KEY", "Embedded humanPublicKey does not match trusted human key")

    sig = signed_mandate.get("humanSignature")
    if not isinstance(sig, str) or not sig:
        return VerificationResult(False, "DENY", "INVALID_HUMAN_SIGNATURE", "Missing humanSignature")

    if not verify_es256(canonicalize(mp), sig, norm_trusted):
        return VerificationResult(False, "DENY", "INVALID_HUMAN_SIGNATURE", "Human ES256 signature verification failed")

    effective_now = int(time.time()) if now is None else now
    nbf = mp.get("nbf", mp.get("iat"))
    exp = mp.get("exp")
    if not isinstance(nbf, (int, float)) or not isinstance(exp, (int, float)):
        return VerificationResult(False, "DENY", "MANDATE_MALFORMED", "Mandate missing numeric iat/exp")
    if effective_now < nbf:
        return VerificationResult(False, "DENY", "MANDATE_NOT_YET_VALID", "Mandate is not yet valid")
    if effective_now >= exp:
        return VerificationResult(False, "DENY", "MANDATE_EXPIRED", "Mandate has expired")

    return VerificationResult(True, "ALLOW")


def verify_attenuation(parent: dict[str, Any], child: dict[str, Any]) -> AttenuationResult:
    """Mathematically verifies that `child` strictly attenuates `parent` (zero privilege escalation)."""
    p = parent["payload"] if "payload" in parent else parent
    c = child["payload"] if "payload" in child else child

    if c.get("parentJti") != p.get("jti"):
        return AttenuationResult(False, "ATTENUATION_VIOLATION", "Child parentJti does not match parent jti")
    if c.get("aud") != p.get("aud"):
        return AttenuationResult(False, "ATTENUATION_VIOLATION", "Child aud must equal parent aud")
    if c.get("sub") != p.get("sub"):
        return AttenuationResult(False, "ATTENUATION_VIOLATION", "Child sub must equal parent sub")

    if _has_wildcard_or_invalid(c.get("scopes")):
        return AttenuationResult(False, "ATTENUATION_VIOLATION", "Child scopes must be non-empty exact strings without wildcards")
    parent_scopes = set(p.get("scopes", []))
    for s in c["scopes"]:
        if s not in parent_scopes:
            return AttenuationResult(False, "ATTENUATION_VIOLATION", f"Scope escalation: {s!r} not in parent scopes")

    if _has_wildcard_or_invalid(c.get("allowedTargets")):
        return AttenuationResult(False, "ATTENUATION_VIOLATION", "Child allowedTargets must be non-empty exact strings without wildcards")
    parent_targets = set(p.get("allowedTargets", []))
    for t in c["allowedTargets"]:
        if t not in parent_targets:
            return AttenuationResult(False, "ATTENUATION_VIOLATION", f"Target escalation: {t!r} not in parent allowedTargets")

    p_nbf = p.get("nbf", p.get("iat"))
    c_nbf = c.get("nbf", c.get("iat"))
    p_exp = p.get("exp")
    c_exp = c.get("exp")
    if c_nbf < p_nbf:
        return AttenuationResult(False, "ATTENUATION_VIOLATION", "Time escalation: child nbf earlier than parent nbf")
    if c_exp > p_exp:
        return AttenuationResult(False, "ATTENUATION_VIOLATION", "TTL escalation: child exp exceeds parent exp")
    if c_nbf >= c_exp:
        return AttenuationResult(False, "ATTENUATION_VIOLATION", "Invalid child time window (nbf >= exp)")

    p_cur = p.get("currency")
    c_cur = c.get("currency")
    if p_cur and c_cur and str(p_cur).upper() != str(c_cur).upper():
        return AttenuationResult(False, "ATTENUATION_VIOLATION", "Currency mismatch between parent and child")

    p_amt_raw = p.get("maxAmountDecimal") if p.get("maxAmountDecimal") is not None else p.get("maxAmount")
    c_amt_raw = c.get("maxAmountDecimal") if c.get("maxAmountDecimal") is not None else c.get("maxAmount")
    if p_amt_raw is not None:
        p_minor = parse_decimal_to_minor_units(p_amt_raw)
        if c_amt_raw is not None:
            c_minor = parse_decimal_to_minor_units(c_amt_raw)
            if c_minor > p_minor:
                return AttenuationResult(False, "ATTENUATION_VIOLATION", "Budget escalation: child maxAmount exceeds parent maxAmount")

    p_calls = p.get("maxCalls")
    c_calls = c.get("maxCalls")
    if p_calls is not None and c_calls is not None and c_calls > p_calls:
        return AttenuationResult(False, "ATTENUATION_VIOLATION", "Call cap escalation: child maxCalls exceeds parent maxCalls")

    p_pol = p.get("policy") or {}
    c_pol = c.get("policy") or {}
    if p_pol.get("intentHash") and c_pol.get("intentHash") and c_pol["intentHash"] != p_pol["intentHash"]:
        return AttenuationResult(False, "ATTENUATION_VIOLATION", "Child cannot override parent policy.intentHash")
    if p_pol.get("stepUpThreshold") is not None and c_pol.get("stepUpThreshold") is not None:
        if parse_decimal_to_minor_units(c_pol["stepUpThreshold"]) > parse_decimal_to_minor_units(p_pol["stepUpThreshold"]):
            return AttenuationResult(False, "ATTENUATION_VIOLATION", "Child policy.stepUpThreshold exceeds parent")
    if p_pol.get("allowedCountries") and c_pol.get("allowedCountries"):
        p_countries = {str(x).upper() for x in p_pol["allowedCountries"]}
        for cc in c_pol["allowedCountries"]:
            if str(cc).upper() not in p_countries:
                return AttenuationResult(False, "ATTENUATION_VIOLATION", f"Child country {cc!r} not allowed by parent")

    return AttenuationResult(True)


def verify_agent_request(
    signed_mandate: dict[str, Any],
    signed_request: dict[str, Any],
    *,
    expected_audience: str,
    trusted_human_keys: Optional[dict[str, str]] = None,
    expected_intent_params: Optional[dict[str, Any]] = None,
    now: Optional[int] = None,
    max_timestamp_skew: int = 300,
) -> VerificationResult:
    """Verifies a SignedMandate + SignedAgentRequest pair end-to-end."""
    effective_now = int(time.time()) if now is None else now
    m_res = verify_mandate(
        signed_mandate,
        expected_audience=expected_audience,
        trusted_human_keys=trusted_human_keys,
        now=effective_now,
    )
    if not m_res.valid:
        return m_res

    mp = signed_mandate["payload"]
    rp = signed_request.get("payload") if isinstance(signed_request, dict) else None
    if not isinstance(rp, dict):
        return VerificationResult(False, "DENY", "MANDATE_MALFORMED", "Malformed agent request payload")

    if signed_request.get("agentPublicKey") != mp.get("agentPublicKey"):
        return VerificationResult(False, "DENY", "KEY_BINDING_MISMATCH", "Agent public key mismatch")
    if rp.get("mandateJti") != mp.get("jti"):
        return VerificationResult(False, "DENY", "KEY_BINDING_MISMATCH", "Request mandateJti mismatch")

    if not verify_ed25519(canonicalize(rp), str(signed_request.get("agentSignature", "")), mp["agentPublicKey"]):
        return VerificationResult(False, "DENY", "INVALID_AGENT_SIGNATURE", "Agent Ed25519 signature verification failed")

    ts = rp.get("timestamp")
    if not isinstance(ts, (int, float)) or abs(effective_now - ts) > max_timestamp_skew:
        return VerificationResult(False, "DENY", "TIMESTAMP_SKEW", "Agent request timestamp outside allowed skew window")

    if rp.get("action") not in mp["scopes"]:
        return VerificationResult(False, "DENY", "SCOPE_DENIED", f"Action {rp.get('action')!r} not in mandate scopes")
    if rp.get("target") not in mp["allowedTargets"]:
        return VerificationResult(False, "DENY", "TARGET_DENIED", f"Target {rp.get('target')!r} not in allowedTargets")

    policy = mp.get("policy") or {}
    if policy.get("intentHash"):
        if rp.get("intentHash") != policy["intentHash"]:
            return VerificationResult(False, "DENY", "INTENT_HASH_MISMATCH", "Request intentHash does not match mandate policy.intentHash")
        if expected_intent_params is not None:
            recomputed = compute_intent_hash(rp["action"], rp["target"], expected_intent_params)
            if recomputed != policy["intentHash"]:
                return VerificationResult(False, "DENY", "INTENT_HASH_MISMATCH", "Recomputed intentHash from live params does not match policy.intentHash")

    hours = policy.get("allowedUtcHours")
    if isinstance(hours, dict):
        utc_hour = time.gmtime(effective_now).tm_hour
        if not is_utc_hour_allowed(utc_hour, hours["startHour"], hours["endHour"]):
            return VerificationResult(False, "DENY", "TIME_WINDOW_DENIED", f"UTC hour {utc_hour} outside allowed window")

    max_amt_raw = mp.get("maxAmountDecimal") if mp.get("maxAmountDecimal") is not None else mp.get("maxAmount")
    req_amt_raw = rp.get("amountDecimal") if rp.get("amountDecimal") is not None else rp.get("amount")
    if max_amt_raw is not None and req_amt_raw is not None:
        if parse_decimal_to_minor_units(req_amt_raw) > parse_decimal_to_minor_units(max_amt_raw):
            return VerificationResult(False, "DENY", "AMOUNT_EXCEEDED", "Request amount exceeds mandate maxAmount")

    return VerificationResult(True, "ALLOW")
