#!/usr/bin/env node
// Mandate Protocol v0.5.0 — Anthropic Messages API tool_use -> tool_result simulation
// Run: node examples/agent-adapters/anthropic-style.mjs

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
  mandateAnthropicTools,
} from "../../packages/agent-adapters/dist/src/index.js";

const AUD = "https://api.payments.example";
const SCOPE = "payments:send";
const TARGET = "https://api.payments.example/transfer";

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
    maxAmount: 100,
    currency: "EUR",
    maxCalls: 5,
    policy: { stepUpThreshold: 75 },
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

const processAnthropicTools = mandateAnthropicTools(
  {
    send_payment: async (input) => ({ txId: "tx_9912", to: input.recipient, amount: input.amount }),
  },
  {
    requiredScope: SCOPE,
    target: TARGET,
    store,
    expectedAudience: AUD,
    trustedHumanKeys: { [mandate.payload.sub]: human.publicKeyBase64Url },
    verifierKeyPair: verifier,
    verifierId: "anthropic-payments-verifier",
    extractAmount: (a) => (typeof a.amount === "number" ? a.amount : undefined),
    extractCurrency: (a) => (typeof a.currency === "string" ? a.currency : undefined),
  },
);

const okInput = { recipient: "vendor@coffee.pt", amount: 25, currency: "EUR" };
const okProof = await caller.buildProof("send_payment", okInput);

const stepUpInput = { recipient: "airline@tap.pt", amount: 90, currency: "EUR" };
const stepUpProof = await caller.buildProof("send_payment", stepUpInput);

// Simulated Claude Messages API response.content
const simulatedMessageContent = [
  { type: "text", text: "I'll process both payments now." },
  { type: "tool_use", id: "toolu_01_allow", name: "send_payment", input: okInput, _meta: okProof._meta },
  { type: "tool_use", id: "toolu_02_stepup", name: "send_payment", input: stepUpInput, _meta: stepUpProof._meta },
  { type: "tool_use", id: "toolu_03_missing", name: "send_payment", input: { recipient: "unknown", amount: 5, currency: "EUR" } },
];

const toolResults = await processAnthropicTools(simulatedMessageContent);

console.log("=== Anthropic Messages API tool_use -> tool_result Simulation ===");
for (const block of toolResults) {
  const verdict = block.is_error ? "DENY (is_error: true)" : "ALLOW";
  console.log(`  [${block.tool_use_id}] ${verdict} -> ${block.content}`);
}

assert.equal(toolResults.length, 3);
assert.equal(toolResults[0].is_error, undefined);
assert.equal(toolResults[1].is_error, true);
assert.ok(toolResults[1].content.includes("STEP_UP_REQUIRED"));
assert.equal(toolResults[2].is_error, true);
assert.ok(toolResults[2].content.includes("MANDATE_MISSING"));
