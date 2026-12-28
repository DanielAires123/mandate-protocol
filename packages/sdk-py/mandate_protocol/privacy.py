"""Privacy-preserving pairwise Proof-of-Humanity subject derivation.

Matches @mandate-protocol/sdk privacy.ts byte-for-byte.
"""

from __future__ import annotations

import hmac
from typing import Optional

from .canonical import canonicalize, sha256_base64url
from .crypto import normalize_human_public_key

PAIRWISE_SUBJECT_PREFIX = "did:mandate:pwh:"
PAIRWISE_DOMAIN_TAG = "mandate-v0.1:pairwise-pwh:v1:"


def is_pairwise_subject(sub: str) -> bool:
    """Returns True if sub uses the Mandate pairwise Proof-of-Humanity DID format."""
    return isinstance(sub, str) and sub.startswith(PAIRWISE_SUBJECT_PREFIX) and len(sub) > len(PAIRWISE_SUBJECT_PREFIX)


def derive_pairwise_subject(
    human_public_key_b64u: str,
    audience: str,
    salt: Optional[str] = None,
) -> str:
    """Derives an unlinkable, deterministic per-audience pseudonymous `sub` (`did:mandate:pwh:...`)."""
    if not isinstance(human_public_key_b64u, str) or not human_public_key_b64u.strip():
        raise ValueError("derive_pairwise_subject requires a non-empty human_public_key_b64u")
    if not isinstance(audience, str) or not audience.strip():
        raise ValueError("derive_pairwise_subject requires a non-empty audience")
    if "*" in audience:
        raise ValueError("derive_pairwise_subject: wildcards are not allowed in audience")

    normalized_key = human_public_key_b64u.strip()
    try:
        normalized_key = normalize_human_public_key(normalized_key)
    except Exception:
        pass

    material: dict[str, str] = {
        "aud": audience.strip(),
        "key": normalized_key,
    }
    if salt is not None and len(salt) > 0:
        material["salt"] = salt

    preimage = PAIRWISE_DOMAIN_TAG + canonicalize(material)
    return PAIRWISE_SUBJECT_PREFIX + sha256_base64url(preimage)


def verify_pairwise_subject_binding(
    sub: str,
    human_public_key_b64u: str,
    audience: str,
    salt: Optional[str] = None,
) -> bool:
    """Constant-time verification that `sub` matches the pairwise derivation."""
    if not is_pairwise_subject(sub):
        return False
    expected = derive_pairwise_subject(human_public_key_b64u, audience, salt)
    return hmac.compare_digest(sub, expected)
