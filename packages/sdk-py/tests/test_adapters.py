"""Unit tests for mandate_protocol.adapters (plain functions, FastMCP, LangChain, OpenAI, Anthropic)."""

from __future__ import annotations

import asyncio
import json
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any

_SDK_PY_ROOT = str(Path(__file__).resolve().parents[1])
if _SDK_PY_ROOT not in sys.path:
    sys.path.insert(0, _SDK_PY_ROOT)

from mandate_protocol import (
    derive_pairwise_subject,
    generate_ed25519_keypair,
    generate_es256_keypair,
    sign_mandate,
)
from mandate_protocol.adapters import (
    InMemoryAdapterStore,
    MandateGuardConfig,
    create_mandated_tool_caller,
    handle_anthropic_tool_uses,
    handle_openai_tool_calls,
    mandate_tool,
)

AUDIENCE = "https://tools.travel.example"
SCOPE = "travel:book"
TARGET = "mcp://travel/book_flight"
FIXED_NOW = 1_800_000_000


def _make_fixture(*, max_amount: float = 200.0, step_up_threshold: float | None = None) -> dict[str, Any]:
    human = generate_es256_keypair()
    agent = generate_ed25519_keypair()
    sub = derive_pairwise_subject(human.public_key_b64u, AUDIENCE)
    policy: dict[str, Any] = {}
    if step_up_threshold is not None:
        policy["stepUpThreshold"] = step_up_threshold

    payload: dict[str, Any] = {
        "version": "0.1",
        "jti": "jti-py-adapter-1",
        "iss": "https://consent.example",
        "aud": AUDIENCE,
        "sub": sub,
        "humanPublicKey": human.public_key_b64u,
        "agentPublicKey": agent.public_key_b64u,
        "scopes": [SCOPE],
        "allowedTargets": [TARGET],
        "maxAmount": max_amount,
        "currency": "EUR",
        "maxCalls": 10,
        "iat": FIXED_NOW,
        "exp": FIXED_NOW + 3600,
    }
    if policy:
        payload["policy"] = policy

    mandate = sign_mandate(payload, human.private_key)
    trusted = {sub: human.public_key_b64u}
    store = InMemoryAdapterStore()
    caller = create_mandated_tool_caller(
        mandate=mandate,
        agent_key=agent,
        audience=AUDIENCE,
        default_scope=SCOPE,
        default_target=TARGET,
        now=lambda: FIXED_NOW + 10,
    )
    config = MandateGuardConfig(
        required_scope=SCOPE,
        target=TARGET,
        expected_audience=AUDIENCE,
        trusted_human_keys=trusted,
        store=store,
        extract_amount=lambda a: a.get("amount"),
        extract_currency=lambda a: a.get("currency"),
        now=lambda: FIXED_NOW + 15,
    )
    return {
        "mandate": mandate,
        "trusted": trusted,
        "store": store,
        "caller": caller,
        "config": config,
    }


class TestMandatePythonAdapters(unittest.TestCase):
    def test_mandate_tool_plain_function_and_fastmcp_context(self) -> None:
        fx = _make_fixture(max_amount=150.0)
        calls = 0

        @mandate_tool(
            required_scope=SCOPE,
            target=TARGET,
            expected_audience=AUDIENCE,
            trusted_human_keys=fx["trusted"],
            store=fx["store"],
            extract_amount=lambda a: a.get("amount"),
            extract_currency=lambda a: a.get("currency"),
            now=lambda: FIXED_NOW + 15,
        )
        async def book_flight(destination: str, amount: float, currency: str = "EUR", ctx: Any = None) -> dict[str, Any]:
            nonlocal calls
            calls += 1
            return {"booked": True, "destination": destination, "amount": amount}

        # 1. Allow via FastMCP-shaped ctx.request_context.meta
        args_ok = {"destination": "LIS", "amount": 90.0, "currency": "EUR"}
        proof_ok = fx["caller"].build_proof("book_flight", args_ok)
        fake_ctx = SimpleNamespace(request_context=SimpleNamespace(meta=proof_ok["_meta"]))
        res_ok = asyncio.run(book_flight("LIS", 90.0, "EUR", ctx=fake_ctx))
        self.assertTrue(res_ok["booked"])
        self.assertIn("_mandateReceiptId", res_ok)
        self.assertEqual(calls, 1)

        # 2. Over-budget deny (90 + 80 > 150)
        args_over = {"destination": "MAD", "amount": 80.0, "currency": "EUR"}
        proof_over = fx["caller"].build_proof("book_flight", args_over)
        fake_ctx_over = SimpleNamespace(request_context=SimpleNamespace(meta=proof_over["_meta"]))
        res_over = asyncio.run(book_flight("MAD", 80.0, "EUR", ctx=fake_ctx_over))
        self.assertTrue(res_over["denied"])
        self.assertEqual(res_over["errorCode"], "AMOUNT_EXCEEDED")
        self.assertEqual(calls, 1)

        # 3. Tampered args deny (intentHash)
        proof_t = fx["caller"].build_proof("book_flight", {"destination": "OPO", "amount": 20.0, "currency": "EUR"})
        fake_ctx_t = SimpleNamespace(request_context=SimpleNamespace(meta=proof_t["_meta"]))
        res_t = asyncio.run(book_flight("EVIL", 20.0, "EUR", ctx=fake_ctx_t))
        self.assertTrue(res_t["denied"])
        self.assertEqual(res_t["errorCode"], "INTENT_HASH_MISMATCH")

        # 4. Missing proof deny
        res_missing = asyncio.run(book_flight("OPO", 10.0, "EUR"))
        self.assertTrue(res_missing["denied"])
        self.assertEqual(res_missing["errorCode"], "MANDATE_MISSING")

        # 5. Revoked deny
        fx["store"].revoke(fx["mandate"]["payload"]["jti"], "user kill-switch")
        proof_rev = fx["caller"].build_proof("book_flight", {"destination": "OPO", "amount": 10.0, "currency": "EUR"})
        fake_ctx_rev = SimpleNamespace(request_context=SimpleNamespace(meta=proof_rev["_meta"]))
        res_rev = asyncio.run(book_flight("OPO", 10.0, "EUR", ctx=fake_ctx_rev))
        self.assertTrue(res_rev["denied"])
        self.assertEqual(res_rev["errorCode"], "MANDATE_REVOKED")

    def test_mandate_tool_langchain_duck_typed_tool(self) -> None:
        fx = _make_fixture(max_amount=120.0)

        class FakeLangChainTool:
            name = "book_flight"
            description = "Books a flight"

            def invoke(self, tool_input: dict[str, Any], config: dict[str, Any] | None = None) -> dict[str, Any]:
                return {"lc_booked": True, "to": tool_input["destination"]}

            def run(self, tool_input: dict[str, Any]) -> dict[str, Any]:
                return {"lc_run": True, "to": tool_input["destination"]}

        guarded = mandate_tool(
            required_scope=SCOPE,
            target=TARGET,
            expected_audience=AUDIENCE,
            trusted_human_keys=fx["trusted"],
            store=fx["store"],
            extract_amount=lambda a: a.get("amount"),
            extract_currency=lambda a: a.get("currency"),
            now=lambda: FIXED_NOW + 15,
        )(FakeLangChainTool())

        self.assertEqual(guarded.name, "book_flight")

        # Allow via LangChain config.configurable.mandate
        args_ok = {"destination": "FNC", "amount": 75.0, "currency": "EUR"}
        proof_ok = fx["caller"].build_proof("book_flight", args_ok)
        res = guarded.invoke(args_ok, config={"configurable": {"mandate": proof_ok["meta"]}})
        self.assertTrue(res["lc_booked"])
        self.assertIn("_mandateReceiptId", res)

        # Missing proof deny
        res_miss = guarded.invoke({"destination": "FNC", "amount": 10.0, "currency": "EUR"})
        self.assertTrue(res_miss["denied"])
        self.assertEqual(res_miss["errorCode"], "MANDATE_MISSING")

    def test_handle_openai_tool_calls_chat_and_responses(self) -> None:
        fx = _make_fixture(max_amount=200.0, step_up_threshold=100.0)
        handlers = {"book_flight": lambda a: {"confirmed": True, "to": a["destination"]}}

        ok_args = {"destination": "LIS", "amount": 80.0, "currency": "EUR"}
        ok_proof = fx["caller"].build_proof("book_flight", ok_args)

        step_args = {"destination": "LHR", "amount": 150.0, "currency": "EUR"}
        step_proof = fx["caller"].build_proof("book_flight", step_args)

        tamper_proof = fx["caller"].build_proof("book_flight", {"destination": "OPO", "amount": 30.0, "currency": "EUR"})

        chat_calls = [
            {
                "id": "call_1",
                "type": "function",
                "function": {"name": "book_flight", "arguments": json.dumps(ok_args)},
                "_meta": ok_proof["_meta"],
            },
            {
                "id": "call_2",
                "type": "function",
                "function": {"name": "book_flight", "arguments": json.dumps(step_args)},
                "_meta": step_proof["_meta"],
            },
            {
                "id": "call_3",
                "type": "function",
                "function": {"name": "book_flight", "arguments": json.dumps({"destination": "HACK", "amount": 30.0, "currency": "EUR"})},
                "_meta": tamper_proof["_meta"],
            },
            {
                "id": "call_4",
                "type": "function",
                "function": {"name": "book_flight", "arguments": json.dumps({"destination": "OPO", "amount": 10.0, "currency": "EUR"})},
            },
        ]

        out = handle_openai_tool_calls(chat_calls, handlers, fx["config"])
        self.assertEqual(len(out), 4)
        self.assertEqual(out[0]["role"], "tool")
        self.assertTrue(json.loads(out[0]["content"])["confirmed"])

        d1 = json.loads(out[1]["content"])
        self.assertEqual(d1["errorCode"], "STEP_UP_REQUIRED")
        self.assertTrue(d1["stepUpPossible"])

        d2 = json.loads(out[2]["content"])
        self.assertEqual(d2["errorCode"], "INTENT_HASH_MISMATCH")

        d3 = json.loads(out[3]["content"])
        self.assertEqual(d3["errorCode"], "MANDATE_MISSING")

        # Responses API shape + revocation
        fx["store"].revoke(fx["mandate"]["payload"]["jti"])
        rev_proof = fx["caller"].build_proof("book_flight", {"destination": "LIS", "amount": 20.0, "currency": "EUR"})
        resp_out = handle_openai_tool_calls(
            [
                {
                    "type": "function_call",
                    "call_id": "fc_rev",
                    "name": "book_flight",
                    "arguments": json.dumps({"destination": "LIS", "amount": 20.0, "currency": "EUR"}),
                    "_meta": rev_proof["_meta"],
                }
            ],
            handlers,
            fx["config"],
        )
        self.assertEqual(resp_out[0]["type"], "function_call_output")
        self.assertEqual(resp_out[0]["call_id"], "fc_rev")
        self.assertEqual(json.loads(resp_out[0]["output"])["errorCode"], "MANDATE_REVOKED")

    def test_handle_anthropic_tool_uses(self) -> None:
        fx = _make_fixture(max_amount=150.0)
        handlers = {"book_flight": lambda a: {"pnr": "TP-777", "to": a["destination"]}}

        ok_in = {"destination": "MAD", "amount": 100.0, "currency": "EUR"}
        ok_p = fx["caller"].build_proof("book_flight", ok_in)

        over_in = {"destination": "CDG", "amount": 100.0, "currency": "EUR"}
        over_p = fx["caller"].build_proof("book_flight", over_in)

        tamper_p = fx["caller"].build_proof("book_flight", {"destination": "OPO", "amount": 20.0, "currency": "EUR"})

        blocks = [
            {"type": "text", "text": "Booking your flights now."},
            {"type": "tool_use", "id": "toolu_1", "name": "book_flight", "input": ok_in, "_meta": ok_p["_meta"]},
            {"type": "tool_use", "id": "toolu_2", "name": "book_flight", "input": over_in, "_meta": over_p["_meta"]},
            {
                "type": "tool_use",
                "id": "toolu_3",
                "name": "book_flight",
                "input": {"destination": "EVIL", "amount": 20.0, "currency": "EUR"},
                "_meta": tamper_p["_meta"],
            },
            {"type": "tool_use", "id": "toolu_4", "name": "book_flight", "input": {"destination": "OPO", "amount": 5.0, "currency": "EUR"}},
        ]

        res = handle_anthropic_tool_uses(blocks, handlers, fx["config"])
        self.assertEqual(len(res), 4)
        self.assertEqual(res[0]["type"], "tool_result")
        self.assertNotIn("is_error", res[0])
        self.assertEqual(json.loads(res[0]["content"])["pnr"], "TP-777")

        self.assertTrue(res[1]["is_error"])
        self.assertIn("AMOUNT_EXCEEDED", res[1]["content"])

        self.assertTrue(res[2]["is_error"])
        self.assertIn("INTENT_HASH_MISMATCH", res[2]["content"])

        self.assertTrue(res[3]["is_error"])
        self.assertIn("MANDATE_MISSING", res[3]["content"])


if __name__ == "__main__":
    unittest.main()
