#!/usr/bin/env python3
"""Mandate Protocol v0.5.0 — Python FastMCP (@mcp.tool()) + @mandate_tool simulation.

Run: python3 examples/agent-adapters/python_fastmcp_style.py
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

# Allow running directly from repo root without pip install
_REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO_ROOT / "packages" / "sdk-py"))

from mandate_protocol import (
    derive_pairwise_subject,
    generate_ed25519_keypair,
    generate_es256_keypair,
    sign_mandate,
)
from mandate_protocol.adapters import (
    InMemoryAdapterStore,
    create_mandated_tool_caller,
    mandate_tool,
)

AUDIENCE = "https://mcp.expense.example"
SCOPE = "expenses:reimburse"
TARGET = "mcp://expenses/reimburse"
NOW = 1_800_000_000


class SimulatedFastMCP:
    """Minimal duck-typed simulation of mcp.server.fastmcp.FastMCP."""

    def __init__(self, name: str) -> None:
        self.name = name
        self._tools: dict[str, Any] = {}

    def tool(self):
        def register(fn):
            self._tools[fn.__name__] = fn
            return fn
        return register

    async def call_tool(self, name: str, meta: dict[str, Any] | None = None, **kwargs: Any) -> Any:
        ctx = SimpleNamespace(request_context=SimpleNamespace(meta=meta or {}))
        return await self._tools[name](ctx=ctx, **kwargs)


async def main() -> None:
    human = generate_es256_keypair()
    agent = generate_ed25519_keypair()
    sub = derive_pairwise_subject(human.public_key_b64u, AUDIENCE)
    store = InMemoryAdapterStore()

    mandate = sign_mandate(
        {
            "version": "0.1",
            "jti": "jti-fastmcp-demo-1",
            "iss": "https://consent.mandate.example",
            "aud": AUDIENCE,
            "sub": sub,
            "humanPublicKey": human.public_key_b64u,
            "agentPublicKey": agent.public_key_b64u,
            "scopes": [SCOPE],
            "allowedTargets": [TARGET],
            "maxAmount": 120.0,
            "currency": "EUR",
            "maxCalls": 5,
            "iat": NOW,
            "exp": NOW + 3600,
        },
        human.private_key,
    )

    caller = create_mandated_tool_caller(
        mandate=mandate,
        agent_key=agent,
        audience=AUDIENCE,
        default_scope=SCOPE,
        default_target=TARGET,
        now=lambda: NOW + 10,
    )

    mcp = SimulatedFastMCP("expense-server")

    @mcp.tool()
    @mandate_tool(
        required_scope=SCOPE,
        target=TARGET,
        expected_audience=AUDIENCE,
        trusted_human_keys={sub: human.public_key_b64u},
        store=store,
        extract_amount=lambda a: a.get("amount"),
        extract_currency=lambda a: a.get("currency"),
        now=lambda: NOW + 15,
    )
    async def reimburse_expense(
        employee: str,
        amount: float,
        currency: str = "EUR",
        ctx: Any = None,
    ) -> dict[str, Any]:
        return {"status": "REIMBURSED", "employee": employee, "amount": amount, "currency": currency}

    print("=== Python FastMCP (@mcp.tool() + @mandate_tool) Simulation ===")

    # 1. Allowed call
    p1 = caller.build_proof("reimburse_expense", {"employee": "alice", "amount": 75.0, "currency": "EUR"})
    r1 = await mcp.call_tool("reimburse_expense", meta=p1["_meta"], employee="alice", amount=75.0, currency="EUR")
    print(f"  [call_1] ALLOW -> {r1}")
    assert r1["status"] == "REIMBURSED"

    # 2. Over-budget call (75 + 60 > 120)
    p2 = caller.build_proof("reimburse_expense", {"employee": "alice", "amount": 60.0, "currency": "EUR"})
    r2 = await mcp.call_tool("reimburse_expense", meta=p2["_meta"], employee="alice", amount=60.0, currency="EUR")
    print(f"  [call_2] DENY ({r2['errorCode']}) -> {r2['plainEnglishReason']}")
    assert r2["errorCode"] == "AMOUNT_EXCEEDED"

    # 3. Tampered args call
    p3 = caller.build_proof("reimburse_expense", {"employee": "alice", "amount": 20.0, "currency": "EUR"})
    r3 = await mcp.call_tool("reimburse_expense", meta=p3["_meta"], employee="attacker", amount=20.0, currency="EUR")
    print(f"  [call_3] DENY ({r3['errorCode']}) -> {r3['plainEnglishReason']}")
    assert r3["errorCode"] == "INTENT_HASH_MISMATCH"

    # 4. Revoked mandate (kill-switch)
    store.revoke(mandate["payload"]["jti"], "finance freeze")
    p4 = caller.build_proof("reimburse_expense", {"employee": "alice", "amount": 10.0, "currency": "EUR"})
    r4 = await mcp.call_tool("reimburse_expense", meta=p4["_meta"], employee="alice", amount=10.0, currency="EUR")
    print(f"  [call_4] DENY ({r4['errorCode']}) -> {r4['plainEnglishReason']}")
    assert r4["errorCode"] == "MANDATE_REVOKED"


if __name__ == "__main__":
    asyncio.run(main())
