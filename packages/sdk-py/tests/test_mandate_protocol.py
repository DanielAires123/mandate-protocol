"""Unit & cross-language TypeScript <-> Python interoperability tests for mandate_protocol."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

# Allow discovery from the repository root (e.g. CI: python3 -m unittest discover -s packages/sdk-py/tests)
_SDK_PY_ROOT = str(Path(__file__).resolve().parents[1])
if _SDK_PY_ROOT not in sys.path:
    sys.path.insert(0, _SDK_PY_ROOT)

from mandate_protocol import (
    PAIRWISE_SUBJECT_PREFIX,
    __version__,
    canonicalize,
    compute_intent_hash,
    derive_pairwise_subject,
    describe_mandate,
    generate_ed25519_keypair,
    generate_es256_keypair,
    is_pairwise_subject,
    is_utc_hour_allowed,
    parse_decimal_to_minor_units,
    sha256_base64url,
    sign_agent_request,
    sign_ed25519,
    sign_es256,
    sign_mandate,
    verify_agent_request,
    verify_attenuation,
    verify_ed25519,
    verify_es256,
    verify_mandate,
    verify_pairwise_subject_binding,
)


class TestMandateProtocolPythonSdk(unittest.TestCase):
    def test_version(self) -> None:
        self.assertEqual(__version__, "0.6.0")

    def test_canonicalize_and_sha256(self) -> None:
        obj = {"z": 1, "a": {"d": [3, 2, 1], "b": "hello", "c": 10.0}}
        self.assertEqual(canonicalize(obj), '{"a":{"b":"hello","c":10,"d":[3,2,1]},"z":1}')
        h = sha256_base64url(canonicalize(obj))
        self.assertEqual(len(h), 43)

    def test_es256_and_ed25519_roundtrip(self) -> None:
        human = generate_es256_keypair()
        agent = generate_ed25519_keypair()
        msg = "mandate-protocol-v0.4.0"

        h_sig = sign_es256(msg, human.private_key)
        self.assertTrue(verify_es256(msg, h_sig, human.public_key_b64u))
        self.assertFalse(verify_es256(msg + "!", h_sig, human.public_key_b64u))

        a_sig = sign_ed25519(msg, agent.private_key)
        self.assertTrue(verify_ed25519(msg, a_sig, agent.public_key_b64u))
        self.assertFalse(verify_ed25519(msg + "!", a_sig, agent.public_key_b64u))

    def test_pairwise_subject_privacy(self) -> None:
        human = generate_es256_keypair()
        sub_a = derive_pairwise_subject(human.public_key_b64u, "https://merchant-a.example")
        sub_b = derive_pairwise_subject(human.public_key_b64u, "https://merchant-b.example")
        sub_a_salted = derive_pairwise_subject(human.public_key_b64u, "https://merchant-a.example", salt="s1")

        self.assertTrue(is_pairwise_subject(sub_a))
        self.assertTrue(sub_a.startswith(PAIRWISE_SUBJECT_PREFIX))
        self.assertNotEqual(sub_a, sub_b)
        self.assertNotEqual(sub_a, sub_a_salted)
        self.assertTrue(verify_pairwise_subject_binding(sub_a, human.public_key_b64u, "https://merchant-a.example"))
        self.assertFalse(verify_pairwise_subject_binding(sub_a, human.public_key_b64u, "https://merchant-b.example"))

    def test_sign_and_verify_mandate_and_request(self) -> None:
        human = generate_es256_keypair()
        agent = generate_ed25519_keypair()
        now = 1_800_000_000
        aud = "https://api.flights.example"
        sub = derive_pairwise_subject(human.public_key_b64u, aud)
        intent_hash = compute_intent_hash("flights:book", "https://api.flights.example/book", {"to": "MAD", "maxEur": 150})

        payload = {
            "version": "0.1",
            "jti": "jti-py-1",
            "iss": "https://consent.example",
            "aud": aud,
            "sub": sub,
            "humanPublicKey": human.public_key_b64u,
            "agentPublicKey": agent.public_key_b64u,
            "scopes": ["flights:book"],
            "allowedTargets": ["https://api.flights.example/book"],
            "maxAmount": 150,
            "currency": "EUR",
            "maxCalls": 2,
            "iat": now,
            "exp": now + 3600,
            "policy": {"intentHash": intent_hash, "velocity": {"windowSeconds": 60, "maxCallsPerWindow": 2}},
        }
        signed = sign_mandate(payload, human.private_key)
        trusted = {sub: human.public_key_b64u}

        m_res = verify_mandate(signed, expected_audience=aud, trusted_human_keys=trusted, now=now + 10)
        self.assertTrue(m_res.valid)

        req = sign_agent_request(
            {
                "method": "POST",
                "target": "https://api.flights.example/book",
                "action": "flights:book",
                "amount": 120,
                "currency": "EUR",
                "timestamp": now + 10,
                "nonce": "py-nonce-1",
                "mandateJti": "jti-py-1",
                "intentHash": intent_hash,
            },
            agent.private_key,
            agent.public_key_b64u,
        )
        r_ok = verify_agent_request(
            signed,
            req,
            expected_audience=aud,
            trusted_human_keys=trusted,
            expected_intent_params={"maxEur": 150, "to": "MAD"},
            now=now + 10,
        )
        self.assertTrue(r_ok.valid)

        # Prompt-injection argument tampering caught by live intentHash recomputation
        r_tampered = verify_agent_request(
            signed,
            req,
            expected_audience=aud,
            trusted_human_keys=trusted,
            expected_intent_params={"maxEur": 150, "to": "NYC"},
            now=now + 10,
        )
        self.assertFalse(r_tampered.valid)
        self.assertEqual(r_tampered.error_code, "INTENT_HASH_MISMATCH")

        # Plain-English description
        desc = describe_mandate(signed)
        self.assertIn("flights:book", desc)
        self.assertIn("150 EUR", desc)
        self.assertIn("velocity limit", desc)

    def test_verify_attenuation(self) -> None:
        now = 1_800_000_000
        parent = {
            "jti": "root-1",
            "aud": "https://api.shop.example",
            "sub": "human:alice",
            "scopes": ["cart:manage", "payments:create"],
            "allowedTargets": ["https://api.shop.example/cart", "https://api.shop.example/pay"],
            "maxAmount": 200,
            "currency": "EUR",
            "maxCalls": 5,
            "nbf": now,
            "iat": now,
            "exp": now + 3600,
        }
        valid_child = {
            "jti": "sub-1",
            "parentJti": "root-1",
            "depth": 1,
            "aud": "https://api.shop.example",
            "sub": "human:alice",
            "scopes": ["cart:manage"],
            "allowedTargets": ["https://api.shop.example/cart"],
            "maxAmount": 100,
            "currency": "EUR",
            "maxCalls": 2,
            "nbf": now + 10,
            "iat": now + 10,
            "exp": now + 1800,
        }
        self.assertTrue(verify_attenuation(parent, valid_child).valid)

        # Budget escalation rejected
        bad_budget = dict(valid_child, maxAmount=250)
        res_b = verify_attenuation(parent, bad_budget)
        self.assertFalse(res_b.valid)
        self.assertEqual(res_b.error_code, "ATTENUATION_VIOLATION")

        # Scope escalation rejected
        bad_scope = dict(valid_child, scopes=["admin:delete"])
        res_s = verify_attenuation(parent, bad_scope)
        self.assertFalse(res_s.valid)
        self.assertEqual(res_s.error_code, "ATTENUATION_VIOLATION")

    def test_decimal_and_utc_helpers(self) -> None:
        self.assertEqual(parse_decimal_to_minor_units("19.99"), 19_990_000)
        self.assertTrue(is_utc_hour_allowed(10, 9, 17))
        self.assertFalse(is_utc_hour_allowed(18, 9, 17))
        self.assertTrue(is_utc_hour_allowed(23, 22, 6))

    def test_cross_language_interop_with_typescript_sdk(self) -> None:
        """Verifies exact hash & cryptographic signature interoperability with @mandate-protocol/sdk (TS)."""
        sdk_dist = Path(__file__).resolve().parents[2] / "sdk-ts" / "dist" / "src" / "index.js"
        self.assertTrue(sdk_dist.exists(), f"Built TS SDK not found at {sdk_dist}")

        human = generate_es256_keypair()
        agent = generate_ed25519_keypair()
        now = 1_800_000_000
        aud = "https://api.interop.example"
        sample_obj = {"b": 2, "a": [1, "x", {"k2": True, "k1": 42}]}
        intent_params = {"sku": "FLIGHT-LIS-MAD", "qty": 1, "meta": {"cabin": "economy", "bag": False}}

        py_canonical = canonicalize(sample_obj)
        py_sub = derive_pairwise_subject(human.public_key_b64u, aud, salt="interop-salt")
        py_intent = compute_intent_hash("flights:book", "https://api.interop.example/book", intent_params)

        py_payload = {
            "version": "0.1",
            "jti": "jti-interop-py-to-ts",
            "iss": "https://consent.example",
            "aud": aud,
            "sub": py_sub,
            "humanPublicKey": human.public_key_b64u,
            "agentPublicKey": agent.public_key_b64u,
            "scopes": ["flights:book"],
            "allowedTargets": ["https://api.interop.example/book"],
            "maxAmount": 150,
            "currency": "EUR",
            "iat": now,
            "exp": now + 3600,
            "policy": {"intentHash": py_intent},
        }
        py_signed_mandate = sign_mandate(py_payload, human.private_key)
        py_signed_req = sign_agent_request(
            {
                "method": "POST",
                "target": "https://api.interop.example/book",
                "action": "flights:book",
                "amount": 100,
                "currency": "EUR",
                "timestamp": now + 5,
                "nonce": "interop-nonce-1",
                "mandateJti": "jti-interop-py-to-ts",
                "intentHash": py_intent,
            },
            agent.private_key,
            agent.public_key_b64u,
        )

        node_script = f"""
import * as sdk from {json.dumps(sdk_dist.as_uri())};

const sampleObj = {json.dumps(sample_obj)};
const intentParams = {json.dumps(intent_params)};
const pyMandate = {json.dumps(py_signed_mandate)};
const pyReq = {json.dumps(py_signed_req)};
const humanPub = {json.dumps(human.public_key_b64u)};
const aud = {json.dumps(aud)};
const now = {now};

const tsCanonical = sdk.canonicalize(sampleObj);
const tsSub = await sdk.derivePairwiseSubject(humanPub, aud, "interop-salt");
const tsIntent = await sdk.computeIntentHash({{
  action: "flights:book",
  target: "https://api.interop.example/book",
  params: intentParams,
}});

// Verify Python-signed mandate + request inside TypeScript SDK
const pyVerifiedInTs = await sdk.verifyAgentRequest({{
  mandate: pyMandate,
  agentRequest: pyReq,
  now: now + 5,
  expectedAudience: aud,
  trustedHumanKeys: {{ [tsSub]: humanPub }},
  expectedIntentParams: intentParams,
}});

// Also sign a fresh mandate in TypeScript for Python to verify!
const tsHuman = await sdk.generateHumanKeyPair();
const tsAgent = await sdk.generateAgentKeyPair();
const tsPayload = sdk.createMandate({{
  iss: "https://consent.example",
  aud,
  sub: "human:ts-signer",
  humanPublicKey: tsHuman.publicKeyBase64Url,
  agentPublicKey: tsAgent.publicKeyBase64Url,
  scopes: ["payments:create"],
  allowedTargets: ["https://api.interop.example/pay"],
  maxAmount: 99,
  currency: "EUR",
  iat: now,
  exp: now + 3600,
}});
const tsSignedMandate = await sdk.signMandate(tsPayload, tsHuman.privateKey);

console.log(JSON.stringify({{
  tsCanonical,
  tsSub,
  tsIntent,
  pyVerifiedInTsValid: pyVerifiedInTs.valid,
  pyVerifiedInTsError: pyVerifiedInTs.errorCode ?? null,
  tsSignedMandate,
  tsHumanPub: tsHuman.publicKeyBase64Url,
}}));
"""
        proc = subprocess.run(
            ["node", "--input-type=module", "-e", node_script],
            capture_output=True,
            text=True,
            check=True,
        )
        out = json.loads(proc.stdout.strip())

        self.assertEqual(py_canonical, out["tsCanonical"])
        self.assertEqual(py_sub, out["tsSub"])
        self.assertEqual(py_intent, out["tsIntent"])
        self.assertTrue(out["pyVerifiedInTsValid"], f"TS rejected Python mandate: {out['pyVerifiedInTsError']}")

        # Verify TypeScript-signed mandate inside Python SDK!
        ts_verified_in_py = verify_mandate(
            out["tsSignedMandate"],
            expected_audience=aud,
            trusted_human_keys={"human:ts-signer": out["tsHumanPub"]},
            now=now + 5,
        )
        self.assertTrue(ts_verified_in_py.valid, f"Python rejected TS mandate: {ts_verified_in_py}")


if __name__ == "__main__":
    unittest.main()
