#!/usr/bin/env python3
"""Independently re-verify the generated Mandate v0.1 test vectors."""
import base64, hashlib, json
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature

def d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def jcs(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
def sha(b): return hashlib.sha256(b).digest()

v = json.load(open("mandate-v0.1-vectors.json"))
issuer_pub = ed25519.Ed25519PublicKey.from_public_bytes(d(v["keys"]["issuer_jwk"]["x"]))
agent_pub = ed25519.Ed25519PublicKey.from_public_bytes(d(v["keys"]["agent_jwk"]["x"]))
rcpt_pub = ed25519.Ed25519PublicKey.from_public_bytes(d(v["keys"]["receipt_jwk"]["x"]))
hj = v["keys"]["human_jwk"]
human_pub = ec.EllipticCurvePublicNumbers(int.from_bytes(d(hj["x"]), "big"), int.from_bytes(d(hj["y"]), "big"), ec.SECP256R1()).public_key()

def check_jws(compact, pub):
    h, p, s = compact.split(".")
    pub.verify(d(s), (h + "." + p).encode())
    return json.loads(d(h)), json.loads(d(p))

results = {}
bh, bp = check_jws(v["credential_binding"]["compact"], issuer_pub)
results["credential_binding_issuer_sig"] = True

smt = v["mandate"]["smt"]
h, p, a = smt.split(".")
assert b64u(jcs(json.loads(d(h)))) == h and b64u(jcs(json.loads(d(p)))) == p
results["header_payload_canonical"] = True
att = json.loads(d(a))
cd = d(att["client_data_json"]); cdj = json.loads(cd)
results["challenge_binds_signing_input"] = cdj["challenge"] == b64u(sha((h + "." + p).encode()))
ad = d(att["authenticator_data"])
results["rpid_hash"] = ad[:32] == sha(bp["rp_id"].encode())
results["up_uv_flags"] = bool(ad[32] & 1) and bool(ad[32] & 4)
try:
    human_pub.verify(d(att["signature"]), ad + sha(cd), ec.ECDSA(hashes.SHA256())); results["webauthn_es256_sig"] = True
except InvalidSignature:
    results["webauthn_es256_sig"] = False
bh2, bp2 = check_jws(att["credential_binding"], issuer_pub)
results["binding_matches_payload"] = bp2["sub"] == json.loads(d(p))["sub"] and bp2["credential_id"] == att["credential_id"]

hr = v["http_request"]
agent_pub.verify(base64.b64decode(hr["signature"].split(":")[1]), hr["signature_base"].encode())
results["agent_rfc9421_sig"] = True
results["content_digest_matches_body"] = hr["content_digest"] == "sha-256=:" + base64.b64encode(sha(hr["body_utf8"].encode())).decode() + ":="
results["signature_base_covers_smt"] = ('"x-mandate-token": ' + smt) in hr["signature_base"]

_, pc = check_jws(v["mcp_proof"]["compact"], agent_pub)
results["mcp_proof_sig"] = True
results["mcp_proof_ath"] = pc["ath"] == b64u(sha(smt.encode()))
results["mcp_proof_rqh"] = pc["rqh"] == b64u(sha(jcs(v["mcp_proof"]["request_content"])))
check_jws(v["revocation_status"]["compact"], issuer_pub); results["revocation_status_sig"] = True
check_jws(v["execution_receipt"]["compact"], rcpt_pub); results["receipt_sig"] = True

# negative checks: tamper payload amount
pj = json.loads(d(p)); pj["constraints"]["maxAmount"] = "5000.00"
tampered = h + "." + b64u(jcs(pj))
results["tampered_payload_changes_challenge"] = cdj["challenge"] != b64u(sha(tampered.encode()))
try:
    agent_pub.verify(base64.b64decode(hr["signature"].split(":")[1]), hr["signature_base"].replace(smt, h + "." + b64u(jcs(pj)) + "." + a).encode())
    results["tampered_smt_breaks_agent_sig"] = False
except InvalidSignature:
    results["tampered_smt_breaks_agent_sig"] = True

for k, val in results.items(): print(("PASS" if val else "FAIL"), k)
print("ALL PASS" if all(results.values()) else "SOME FAILED")
