"""Canonical JSON serialization and base64url / SHA-256 utilities.

Produces byte-for-byte identical output to @mandate-protocol/sdk canonical.ts.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
from typing import Any, Union


def to_base64url(data: bytes) -> str:
    """RFC 4648 base64url encoding without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def from_base64url(data: str) -> bytes:
    """RFC 4648 base64url decoding (accepts padded or unpadded input)."""
    normalized = data.strip().replace("+", "-").replace("/", "_")
    pad_len = (-len(normalized)) % 4
    return base64.urlsafe_b64decode(normalized + ("=" * pad_len))


def canonicalize(value: Any) -> str:
    """Deterministic canonical JSON serialization (sorted keys, compact separators).

    Matches TypeScript @mandate-protocol/sdk canonicalize() exactly.
    """
    if value is None or isinstance(value, bool):
        return json.dumps(value)
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            return "null"
        if value.is_integer():
            return str(int(value))
        return json.dumps(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonicalize(item) for item in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value.keys())
        entries = [json.dumps(str(k), ensure_ascii=False) + ":" + canonicalize(value[k]) for k in keys]
        return "{" + ",".join(entries) + "}"
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_bytes(data: Union[str, bytes]) -> bytes:
    """Computes raw SHA-256 digest bytes."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).digest()


def sha256_base64url(data: Union[str, bytes]) -> str:
    """Computes SHA-256 digest encoded as unpadded base64url."""
    return to_base64url(sha256_bytes(data))
