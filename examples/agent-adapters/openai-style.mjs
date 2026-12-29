#!/usr/bin/env node
// Mandate Protocol v0.5.0 — OpenAI Chat Completions & Agents SDK adapter simulation
// Run: node examples/agent-adapters/openai-style.mjs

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
  handleOpenAIToolCalls,
  mandateOpenAITool,
} from "../../packages/agent-adapters/dist/src/index.js";

const AUD = "https://api.travel.example";
const SCOPE = "travel:book";
const TARGET = "https://api.travel.example/book_flight";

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
    maxAmount: 200,
    currency: "EUR",
    maxCalls: 5,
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

const guardOptions = {
  requiredScope: SCOPE,
  target: TARGET,
  store,
  expectedAudience: AUD,
  trustedHumanKeys: { [mandate.payload.sub]: human.publicKeyBase64Url },
  verifierKeyPair: verifier,
  verifierId: "openai-travel-verifier",
  extractAmount: (a) => (typeof a.amount === "number" ? a.amount : undefined),
  extractCurrency: (a) => (typeof a.currency === "string" ? a.currency : undefined),
};

// Simulated OpenAI Chat Completions assistant message tool_calls
const okArgs = { destination: "MAD", amount: 120, currency: "EUR" };
const okProof = await caller.buildProof("book_flight", okArgs);

const overArgs = { destination: "CDG", amount: 150, currency: "EUR" };
const overProof = await caller.buildProof("book_flight", overArgs);

const tamperProof = await caller.buildProof("book_flight", { destination: "OPO", amount: 40, currency: "EUR" });

const simulatedToolCalls = [
  {
    id: "call_allow_1",
    type: "function",
    function: { name: "book_flight", arguments: JSON.stringify(okArgs) },
    _meta: okProof._meta,
  },
  {
    id: "call_over_budget_2",
    type: "function",
    function: { name: "book_flight", arguments: JSON.stringify(overArgs) },
    _meta: overProof._meta,
  },
  {
    id: "call_tampered_3",
    type: "function",
    function: {
      name: "book_flight",
      arguments: JSON.stringify({ destination: "ATTACKER_DEST", amount: 40, currency: "EUR" }),
    },
    _meta: tamperProof._meta,
  },
];

const results = await handleOpenAIToolCalls(
  simulatedToolCalls,
  {
    book_flight: async (args) => ({ status: "BOOKED", pnr: "TP-801", ...args }),
  },
  guardOptions,
);

console.log("=== OpenAI Chat Completions tool_calls Simulation ===");
for (const msg of results) {
  const parsed = JSON.parse(msg.content);
  const verdict = parsed.denied ? `DENY (${parsed.errorCode})` : `ALLOW (receipt: ${parsed._mandateReceiptId})`;
  console.log(`  [${msg.tool_call_id}] ${verdict} -> ${parsed.denied ? parsed.plainEnglishReason : parsed.pnr}`);
}

assert.equal(JSON.parse(results[0].content).status, "BOOKED");
assert.equal(JSON.parse(results[1].content).errorCode, "AMOUNT_EXCEEDED");
assert.equal(JSON.parse(results[2].content).errorCode, "INTENT_HASH_MISMATCH");

// Also demonstrate OpenAI Agents SDK tool() wrapper with kill-switch revocation
const agentTool = mandateOpenAITool(
  {
    name: "book_flight",
    description: "Books a flight",
    execute: async (args) => ({ booked: true, to: args.destination }),
  },
  guardOptions,
);

await store.revoke(mandate.payload.jti, "user tapped kill-switch");
const revokedProof = await caller.buildProof("book_flight", { destination: "LIS", amount: 30, currency: "EUR" });
const revokedRes = await agentTool.execute({ destination: "LIS", amount: 30, currency: "EUR" }, revokedProof.meta);
console.log(`  [agents_sdk_revoked] DENY (${revokedRes.errorCode}) -> ${revokedRes.plainEnglishReason}`);
assert.equal(revokedRes.errorCode, "MANDATE_REVOKED");
