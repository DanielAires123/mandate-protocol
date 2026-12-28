#!/usr/bin/env python3
"""Generate deterministic Mandate Protocol v0.1 test vectors.

TEST KEYS ONLY. Seeds are fixed so the vectors are reproducible. Never use them in production.
Requires: cryptography >= 41 (tested with 43.0.0).
"""
import base64, hashlib, json, struct
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

def jcs(o) -> bytes:
    # RFC 8785 for the subset used here (ASCII strings, safe integers, no floats).
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()

issuer = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
agent = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(32, 64)))
human = ec.derive_private_key(int.from_bytes(bytes(range(64, 96)), "big"), ec.SECP256R1())
receipt_signer = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(96, 128)))

def ed_pub_b64(k):
    from cryptography.hazmat.primitives import serialization
    return b64u(k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))

def ed_jwk(k):
    return {"kty": "OKP", "crv": "Ed25519", "x": ed_pub_b64(k)}

def thumbprint(jwk):
    return b64u(sha256(jcs({"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"]})))

hn = human.public_key().public_numbers()
human_jwk = {"kty": "EC", "crv": "P-256", "x": b64u(hn.x.to_bytes(32, "big")), "y": b64u(hn.y.to_bytes(32, "big"))}

ISS = "https://vault.example"
RP_ID = "vault.example"
ORIGIN = "https://vault.example"
AUD = "https://api.merchant.example"

agent_jwk = ed_jwk(agent)
agent_kid = thumbprint(agent_jwk)
issuer_jwk = ed_jwk(issuer)
issuer_kid = thumbprint(issuer_jwk)

# ---- credential binding ----
binding_header = {"alg": "EdDSA", "typ": "mandate-credential-binding+jwt", "kid": issuer_kid}
credential_id = b64u(sha256(b"mandate-test-credential")[:16])
binding_payload = {
    "version": "0.1", "iss": ISS, "sub": "h_7f3a9c", "credential_id": credential_id,
    "credential_public_key": human_jwk, "rp_id": RP_ID, "uv_required": True, "registered_at": 1798387200,
}
binding_input = b64u(jcs(binding_header)) + "." + b64u(jcs(binding_payload))
credential_binding = binding_input + "." + b64u(issuer.sign(binding_input.encode()))

# ---- mandate payload ----
header = {"typ": "mandate+jwt", "alg": "webauthn-es256", "ver": "0.1", "mode": "direct"}
payload = {
    "version": "0.1",
    "jti": "m_3nQ8vX2pL0aZ7dK1",
    "iss": ISS,
    "sub": "h_7f3a9c",
    "aud": AUD,
    "agent_pub_key": agent_jwk,
    "scopes": ["payments:charge"],
    "constraints": {
        "maxAmount": "50.00", "maxTotalAmount": "100.00", "currency": "EUR",
        "allowedMerchants": ["merchant:acme"], "maxCalls": 3,
        "rateLimit": {"max": 2, "windowSeconds": 60},
    },
    "iat": 1798473600,
    "exp": 1798474500,
    "nonce": "c7Yp0m3sQ9vB2nL5xR8tKw",
    "revocation_endpoint": ISS + "/v1/revocation",
    "display": {"title": "Allow Acme purchases up to 50 EUR", "description": "Demo agent may charge up to 50 EUR per purchase, 100 EUR total."},
}
h_b64 = b64u(jcs(header))
p_b64 = b64u(jcs(payload))
signing_input = (h_b64 + "." + p_b64).encode("ascii")
challenge = b64u(sha256(signing_input))

client_data = json.dumps({"type": "webauthn.get", "challenge": challenge, "origin": ORIGIN, "crossOrigin": False}, separators=(",", ":")).encode()
flags = 0x01 | 0x04  # UP | UV
auth_data = sha256(RP_ID.encode()) + bytes([flags]) + struct.pack(">I", 0)
wa_sig = human.sign(auth_data + sha256(client_data), ec.ECDSA(hashes.SHA256()))

attestation = {
    "format": "webauthn.get",
    "credential_id": credential_id,
    "authenticator_data": b64u(auth_data),
    "client_data_json": b64u(client_data),
    "signature": b64u(wa_sig),
    "credential_binding": credential_binding,
}
smt = h_b64 + "." + p_b64 + "." + b64u(jcs(attestation))

# ---- HTTP request + RFC 9421 signature ----
body = b'{"amount":"20.00","currency":"EUR","merchant":"merchant:acme"}'
cd = "sha-256=:" + base64.b64encode(sha256(body)).decode() + ":="
created = 1798473610
req_nonce = "q4o1Zt7Yb3Nc8Vx2Lk5MdA"
params = ('("@method" "@target-uri" "content-digest" "x-mandate-token");created=%d;nonce="%s";keyid="%s";alg="ed25519";tag="mandate-v0.1"'
          % (created, req_nonce, agent_kid))
sig_base = "\n".join([
    '"@method": POST',
    '"@target-uri": https://api.merchant.example/v1/charges',
    '"content-digest": ' + cd,
    '"x-mandate-token": ' + smt,
    '"@signature-params": ' + params,
]).encode("ascii")
agent_sig = agent.sign(sig_base)

# ---- MCP request proof ----
mcp_args = {"name": "create_charge", "arguments": {"amount": "20.00", "currency": "EUR", "merchant": "merchant:acme"}}
proof_header = {"alg": "EdDSA", "typ": "mandate-proof+jwt", "kid": agent_kid}
proof_claims = {
    "htm": "MCP", "htu": "tools/call",
    "ath": b64u(sha256(smt.encode("ascii"))),
    "rqh": b64u(sha256(jcs(mcp_args))),
    "iat": created, "nonce": "Z1x2C3v4B5n6M7q8W9e0Rw",
}
proof_input = b64u(jcs(proof_header)) + "." + b64u(jcs(proof_claims))
proof = proof_input + "." + b64u(agent.sign(proof_input.encode()))

# ---- revocation status ----
st_header = {"alg": "EdDSA", "typ": "mandate-status+jwt", "kid": issuer_kid}
st_payload = {"version": "0.1", "iss": ISS, "jti": payload["jti"], "status": "active",
              "issued_at": payload["iat"], "expires_at": payload["exp"], "as_of": 1798473700, "next_update": 1798473730}
st_input = b64u(jcs(st_header)) + "." + b64u(jcs(st_payload))
status_jws = st_input + "." + b64u(issuer.sign(st_input.encode()))

# ---- receipt ----
r_header = {"alg": "EdDSA", "typ": "mandate-receipt+jwt", "kid": thumbprint(ed_jwk(receipt_signer))}
r_payload = {
    "version": "0.1", "receipt_id": "r_9aK2mP7x", "iss": AUD, "iat": 1798473611,
    "mandate_iss": ISS, "jti": payload["jti"], "sub": payload["sub"],
    "mandate_hash": b64u(sha256(smt.encode("ascii"))), "human_mode": "direct",
    "agent_kid": agent_kid, "request_hash": b64u(sha256(jcs({"scope": "payments:charge", "amount": "20.00", "currency": "EUR", "merchant": "merchant:acme"}))),
    "request_nonce": req_nonce,
    "action": {"scope": "payments:charge", "amount": "20.00", "currency": "EUR", "merchant": "merchant:acme"},
    "decision": "accepted", "error": None, "revocation_status": "active",
    "revocation_as_of": 1798473700, "revocation_checked_at": 1798473611,
    "usage_after": {"calls": 1, "totalAmount": "20.00"}, "prev_receipt_hash": None, "result_ref": "charge_123",
}
r_input = b64u(jcs(r_header)) + "." + b64u(jcs(r_payload))
receipt_jws = r_input + "." + b64u(receipt_signer.sign(r_input.encode()))

out = {
    "note": "TEST KEYS ONLY - deterministic seeds, do not use in production",
    "keys": {
        "issuer_ed25519_seed_hex": bytes(range(32)).hex(), "issuer_jwk": issuer_jwk, "issuer_kid": issuer_kid,
        "agent_ed25519_seed_hex": bytes(range(32, 64)).hex(), "agent_jwk": agent_jwk, "agent_kid": agent_kid,
        "human_p256_private_hex": bytes(range(64, 96)).hex(), "human_jwk": human_jwk,
        "receipt_ed25519_seed_hex": bytes(range(96, 128)).hex(), "receipt_jwk": ed_jwk(receipt_signer),
    },
    "credential_binding": {"header": binding_header, "payload": binding_payload, "compact": credential_binding},
    "mandate": {
        "protected_header": header, "protected_b64u": h_b64,
        "payload": payload, "payload_jcs": jcs(payload).decode(), "payload_b64u": p_b64,
        "signing_input_sha256_b64u": challenge,
        "client_data_json_utf8": client_data.decode(),
        "authenticator_data_hex": auth_data.hex(),
        "human_attestation": attestation,
        "smt": smt,
    },
    "http_request": {
        "method": "POST", "target_uri": "https://api.merchant.example/v1/charges",
        "body_utf8": body.decode(), "content_digest": cd,
        "signature_input": "mandate=" + params,
        "signature_base": sig_base.decode(),
        "signature": "mandate=:" + base64.b64encode(agent_sig).decode() + ":=",
    },
    "mcp_proof": {"request_content": mcp_args, "header": proof_header, "claims": proof_claims, "compact": proof},
    "revocation_status": {"header": st_header, "payload": st_payload, "compact": status_jws},
    "execution_receipt": {"header": r_header, "payload": r_payload, "compact": receipt_jws},
}
json.dump(out, open("mandate-v0.1-vectors.json", "w"), indent=2, ensure_ascii=False)
print("written")
