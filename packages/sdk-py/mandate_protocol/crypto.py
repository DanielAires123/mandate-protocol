"""Cryptographic primitives (Ed25519 & ECDSA P-256 / ES256) using `cryptography`.

Interoperable with Web Crypto SPKI/PKCS8 base64url keys and IEEE P1363 / ASN.1 DER signatures.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils

from .canonical import from_base64url, to_base64url


@dataclass(frozen=True)
class KeyPair:
    public_key: Union[ec.EllipticCurvePublicKey, ed25519.Ed25519PublicKey]
    private_key: Union[ec.EllipticCurvePrivateKey, ed25519.Ed25519PrivateKey]
    public_key_b64u: str
    private_key_b64u: str
    alg: str


def generate_es256_keypair() -> KeyPair:
    """Generates an ECDSA P-256 (ES256) human keypair exported as SPKI/PKCS8 base64url."""
    priv = ec.generate_private_key(ec.SECP256R1())
    pub = priv.public_key()
    spki = pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pkcs8 = priv.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return KeyPair(
        public_key=pub,
        private_key=priv,
        public_key_b64u=to_base64url(spki),
        private_key_b64u=to_base64url(pkcs8),
        alg="ES256",
    )


def generate_ed25519_keypair() -> KeyPair:
    """Generates an Ed25519 (EdDSA) agent/verifier keypair exported as SPKI/PKCS8 base64url."""
    priv = ed25519.Ed25519PrivateKey.generate()
    pub = priv.public_key()
    spki = pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pkcs8 = priv.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return KeyPair(
        public_key=pub,
        private_key=priv,
        public_key_b64u=to_base64url(spki),
        private_key_b64u=to_base64url(pkcs8),
        alg="EdDSA",
    )


def _load_es256_public_key(key: Union[ec.EllipticCurvePublicKey, str]) -> ec.EllipticCurvePublicKey:
    if isinstance(key, ec.EllipticCurvePublicKey):
        return key
    trimmed = key.strip()
    if "-----BEGIN" in trimmed:
        loaded = serialization.load_pem_public_key(trimmed.encode("utf-8"))
    else:
        loaded = serialization.load_der_public_key(from_base64url(trimmed))
    if not isinstance(loaded, ec.EllipticCurvePublicKey):
        raise ValueError("Expected ECDSA P-256 public key")
    return loaded


def _load_es256_private_key(key: Union[ec.EllipticCurvePrivateKey, str]) -> ec.EllipticCurvePrivateKey:
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return key
    trimmed = key.strip()
    if "-----BEGIN" in trimmed:
        loaded = serialization.load_pem_private_key(trimmed.encode("utf-8"), password=None)
    else:
        loaded = serialization.load_der_private_key(from_base64url(trimmed), password=None)
    if not isinstance(loaded, ec.EllipticCurvePrivateKey):
        raise ValueError("Expected ECDSA P-256 private key")
    return loaded


def _load_ed25519_public_key(key: Union[ed25519.Ed25519PublicKey, str]) -> ed25519.Ed25519PublicKey:
    if isinstance(key, ed25519.Ed25519PublicKey):
        return key
    trimmed = key.strip()
    if "-----BEGIN" in trimmed:
        loaded = serialization.load_pem_public_key(trimmed.encode("utf-8"))
    else:
        loaded = serialization.load_der_public_key(from_base64url(trimmed))
    if not isinstance(loaded, ed25519.Ed25519PublicKey):
        raise ValueError("Expected Ed25519 public key")
    return loaded


def _load_ed25519_private_key(key: Union[ed25519.Ed25519PrivateKey, str]) -> ed25519.Ed25519PrivateKey:
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return key
    trimmed = key.strip()
    if "-----BEGIN" in trimmed:
        loaded = serialization.load_pem_private_key(trimmed.encode("utf-8"), password=None)
    else:
        loaded = serialization.load_der_private_key(from_base64url(trimmed), password=None)
    if not isinstance(loaded, ed25519.Ed25519PrivateKey):
        raise ValueError("Expected Ed25519 private key")
    return loaded


def normalize_human_public_key(key: Union[ec.EllipticCurvePublicKey, str]) -> str:
    """Exports an ECDSA P-256 public key (PEM, base64url SPKI, or key object) as canonical base64url SPKI."""
    pub = _load_es256_public_key(key)
    spki = pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return to_base64url(spki)


def sign_es256(data: Union[str, bytes], private_key: Union[ec.EllipticCurvePrivateKey, str]) -> str:
    """Signs data with ECDSA P-256 SHA-256 and returns a 64-byte IEEE P1363 base64url signature."""
    priv = _load_es256_private_key(private_key)
    raw = data.encode("utf-8") if isinstance(data, str) else data
    der_sig = priv.sign(raw, ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der_sig)
    p1363 = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return to_base64url(p1363)


def verify_es256(
    data: Union[str, bytes],
    signature_b64u: str,
    public_key: Union[ec.EllipticCurvePublicKey, str],
) -> bool:
    """Verifies an ES256 signature (accepts both 64-byte IEEE P1363 and ASN.1 DER encodings)."""
    try:
        pub = _load_es256_public_key(public_key)
        raw = data.encode("utf-8") if isinstance(data, str) else data
        sig_bytes = from_base64url(signature_b64u)
    except Exception:
        return False

    if len(sig_bytes) == 64:
        r = int.from_bytes(sig_bytes[:32], "big")
        s = int.from_bytes(sig_bytes[32:], "big")
        der_sig = utils.encode_dss_signature(r, s)
        try:
            pub.verify(der_sig, raw, ec.ECDSA(hashes.SHA256()))
            return True
        except InvalidSignature:
            pass

    try:
        pub.verify(sig_bytes, raw, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def sign_ed25519(data: Union[str, bytes], private_key: Union[ed25519.Ed25519PrivateKey, str]) -> str:
    """Signs data with Ed25519 and returns a base64url signature."""
    priv = _load_ed25519_private_key(private_key)
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return to_base64url(priv.sign(raw))


def verify_ed25519(
    data: Union[str, bytes],
    signature_b64u: str,
    public_key: Union[ed25519.Ed25519PublicKey, str],
) -> bool:
    """Verifies an Ed25519 base64url signature."""
    try:
        pub = _load_ed25519_public_key(public_key)
        raw = data.encode("utf-8") if isinstance(data, str) else data
        sig_bytes = from_base64url(signature_b64u)
        pub.verify(sig_bytes, raw)
        return True
    except Exception:
        return False
