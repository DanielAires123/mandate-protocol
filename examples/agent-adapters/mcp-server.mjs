#!/usr/bin/env node
// Mandate Protocol v0.5.0 — Official MCP TypeScript SDK McpServer.registerTool simulation
// Run: node examples/agent-adapters/mcp-server.mjs

import assert from "node:assert/strict";
import {
  InMemoryMandateStore,
  createMandate,
  generateAgentKeyPair,
  generateHumanKeyPair,
  generateVerifierKeyPair,
  signMandate,
} from "../../packages/sdk-ts/dist/src/index.js";
import {
  createMandatedToolCaller,
  mandateMcpTool,
} from "../../packages/agent-adapters/dist/src/index.js";

const AUD = "https://mcp.hotel.example";
const SCOPE = "hotel:reserve";
const TARGET = "mcp://hotel/reserve_room";

const human = await generateHumanKeyPair();
const agent = await generateAgentKeyPair();
const verifier = await generateVerifierKeyPair();
const store = new InMemoryMandateStore();

const mandate = await signMandate(
  createMandate({
    sub: "user:daniel@example.com",
    iss: "https://consent.mandate.example",
    aud: AUD,
    humanPublicKey: human.publicKeyBase64Url,
    agentPublicKey: agent.publicKeyBase64Url,
    scopes: [SCOPE],
    allowedTargets: [TARGET],
    maxAmount: 300,
    currency: "EUR",
    maxCalls: 3,
  }),
  human.privateKey,
);

const caller = createMandatedToolCaller({
  mandate,
  agentKey: agent,
  audience: AUD,
  defaultScope: SCOPE,
  defaultTarget: TARGET,
});

// Minimal mock of @modelcontextprotocol/sdk McpServer.registerTool
class SimulatedMcpServer {
  constructor() {
    this.tools = new Map();
  }
  registerTool(name, _config, handler) {
    this.tools.set(name, handler);
  }
  async callTool(name, args, meta) {
    const handler = this.tools.get(name);
    return handler(args, { _meta: meta });
  }
}

const server = new SimulatedMcpServer();
server.registerTool(
  "reserve_room",
  { description: "Reserves a hotel room" },
  mandateMcpTool(
    async (args, extra) => ({
      content: [
        {
          type: "text",
          text: `Reserved ${args.hotel} for €${args.amount} (remaining budget: €${extra.mandateContext.remainingBudget})`,
        },
      ],
    }),
    {
      requiredScope: SCOPE,
      target: TARGET,
      store,
      expectedAudience: AUD,
      trustedHumanKeys: { [mandate.payload.sub]: human.publicKeyBase64Url },
      verifierKeyPair: verifier,
      verifierId: "mcp-hotel-verifier",
      extractAmount: (a) => (typeof a.amount === "number" ? a.amount : undefined),
      extractCurrency: (a) => (typeof a.currency === "string" ? a.currency : undefined),
    },
  ),
);

console.log("=== Official MCP TypeScript SDK McpServer.registerTool Simulation ===");

// 1. Allowed call
const call1 = await caller.attachToMcpCall("reserve_room", { hotel: "Lisbon Boutique", amount: 180, currency: "EUR" });
const res1 = await server.callTool(call1.name, call1.arguments, call1._meta);
console.log(`  [call_1] ALLOW -> ${res1.content[0].text} (receipt: ${res1._meta["protocol.mandate/receiptId"]})`);
assert.equal(res1.isError, undefined);

// 2. Over-budget call (180 + 200 > 300)
const call2 = await caller.attachToMcpCall("reserve_room", { hotel: "Luxury Suite", amount: 200, currency: "EUR" });
const res2 = await server.callTool(call2.name, call2.arguments, call2._meta);
console.log(`  [call_2] DENY (${res2._meta.errorCode}) -> ${JSON.parse(res2.content[0].text).plainEnglishReason}`);
assert.equal(res2.isError, true);
assert.equal(res2._meta.errorCode, "AMOUNT_EXCEEDED");

// 3. Tampered args call
const call3 = await caller.attachToMcpCall("reserve_room", { hotel: "Porto Inn", amount: 90, currency: "EUR" });
const res3 = await server.callTool(call3.name, { hotel: "ATTACKER_HOTEL", amount: 90, currency: "EUR" }, call3._meta);
console.log(`  [call_3] DENY (${res3._meta.errorCode}) -> ${JSON.parse(res3.content[0].text).plainEnglishReason}`);
assert.equal(res3.isError, true);
assert.equal(res3._meta.errorCode, "INTENT_HASH_MISMATCH");
