"""Mandate Protocol v0.6.0 — Native Python SDK."""

from .canonical import (
    canonicalize,
    from_base64url,
    sha256_base64url,
    sha256_bytes,
    to_base64url,
)
from .crypto import (
    KeyPair,
    generate_ed25519_keypair,
    generate_es256_keypair,
    normalize_human_public_key,
    sign_ed25519,
    sign_es256,
    verify_ed25519,
    verify_es256,
)
from .policy import (
    AMOUNT_DECIMAL_SCALE,
    compute_intent_hash,
    describe_mandate,
    is_utc_hour_allowed,
    parse_decimal_to_minor_units,
)
from .privacy import (
    PAIRWISE_SUBJECT_PREFIX,
    derive_pairwise_subject,
    is_pairwise_subject,
    verify_pairwise_subject_binding,
)
from .verifier import (
    AttenuationResult,
    VerificationResult,
    sign_agent_request,
    sign_mandate,
    verify_agent_request,
    verify_attenuation,
    verify_mandate,
)

__version__ = "0.6.0"

__all__ = [
    "__version__",
    "AMOUNT_DECIMAL_SCALE",
    "AttenuationResult",
    "KeyPair",
    "PAIRWISE_SUBJECT_PREFIX",
    "VerificationResult",
    "canonicalize",
    "compute_intent_hash",
    "derive_pairwise_subject",
    "describe_mandate",
    "from_base64url",
    "generate_ed25519_keypair",
    "generate_es256_keypair",
    "is_pairwise_subject",
    "is_utc_hour_allowed",
    "normalize_human_public_key",
    "parse_decimal_to_minor_units",
    "sha256_base64url",
    "sha256_bytes",
    "sign_agent_request",
    "sign_ed25519",
    "sign_es256",
    "sign_mandate",
    "to_base64url",
    "verify_agent_request",
    "verify_attenuation",
    "verify_ed25519",
    "verify_es256",
    "verify_mandate",
    "verify_pairwise_subject_binding",
]
