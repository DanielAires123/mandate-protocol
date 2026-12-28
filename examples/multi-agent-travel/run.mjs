#!/usr/bin/env node
// Mandate Protocol v0.1.20 — Multi-agent travel delegation example
//
//   Human (ECDSA P-256) ── root mandate: €500 cap, travel:book_flight + travel:book_hotel
//        └── Orchestrator Agent A (Ed25519)
//              └── Specialist Sub-Agent B (Ed25519) ── attenuated: €150 cap, travel:book_flight only
//
// Run (after building the packages):
//   cd packages && npm install && npm run build && cd ..
//   node examples/multi-agent-travel/run.mjs

import assert from "node:assert/strict";
import {
  InMemoryMandateStore,
  ReceiptLedger,
  canonicalize,
  createMandate,
  generateAgentKeyPair,
  generateHumanKeyPair,
  generateVerifierKeyPair,
  issueSubMandate,
  signAgentRequest,
  signEd25519,
  signMandate,
  verifyDelegationChain,
  verifyExecutionReceipt,
} from "../../packages/sdk-ts/dist/src/index.js";

const ISS = "https://consent.mandate.example";
const AUD = "https://travel-api.example";
const FLIGHT = "mcp://travel/book_flight";
const HOTEL = "mcp://travel/book_hotel";
const SUB = "human:traveller@example.com";

const log = (...a) => console.log(...a);
const eur = (n) => `€${n.toFixed(2)}`;

async function main() {
  log("=== Mandate Protocol v0.1.20 — Multi-Agent Travel Delegation ===\n");

  // --- Keys -----------------------------------------------------------------
  const human = await generateHumanKeyPair(); // ECDSA P-256 (passkey-style)
  const agentA = await generateAgentKeyPair(); // Orchestrator
  const agentB = await generateAgentKeyPair(); // Specialist sub-agent
  const verifier = await generateVerifierKeyPair();
  const store = new InMemoryMandateStore();
  const ledger = new ReceiptLedger();

  const verifyOpts = {
    store,
    expectedAudience: AUD,
    trustedHumanKeys: { [SUB]: human.publicKeyBase64Url },
    verifierKeyPair: verifier,
    verifierId: "travel-api-verifier",
  };

  // --- 1. Human signs the root mandate for Orchestrator Agent A ---------------
  const root = await signMandate(
    createMandate({
      iss: ISS,
      aud: AUD,
      sub: SUB,
      humanPublicKey: human.publicKeyBase64Url,
      agentPublicKey: agentA.publicKeyBase64Url,
      scopes: ["travel:book_flight", "travel:book_hotel"],
      allowedTargets: [FLIGHT, HOTEL],
      maxAmountDecimal: "500.00",
      currency: "EUR",
      ttlSeconds: 3600,
    }),
    human.privateKey,
  );
  log(`[1] Human signed root mandate ${root.payload.jti}`);
  log(`    scopes=${JSON.stringify(root.payload.scopes)} cap=${eur(Number(root.payload.maxAmountDecimal))} -> Orchestrator Agent A`);

  // --- 2. Agent A sub-delegates an attenuated mandate to Specialist B ---------
  const subB = await issueSubMandate(
    {
      parent: root,
      delegatePublicKey: agentB.publicKeyBase64Url,
      scopes: ["travel:book_flight"],
      allowedTargets: [FLIGHT],
      maxAmountDecimal: "150.00",
      currency: "EUR",
    },
    agentA.privateKey,
  );
  log(`[2] Agent A issued sub-mandate ${subB.payload.jti} (depth ${subB.payload.depth}) -> Specialist Sub-Agent B`);
  log(`    scopes=${JSON.stringify(subB.payload.scopes)} cap=${eur(Number(subB.payload.maxAmountDecimal))}\n`);

  const bookAsB = (action, target, amount) =>
    signAgentRequest(
      { method: "MCP", action, target, amount, currency: "EUR", mandateJti: subB.payload.jti },
      agentB.privateKey,
      agentB.publicKeyBase64Url,
    );

  // --- (a) Valid €120 flight booking by Sub-Agent B ---------------------------
  const okReq = await bookAsB("travel:book_flight", FLIGHT, 120);
  const ok = await verifyDelegationChain({ ...verifyOpts, rootMandate: root, subMandates: [subB], agentRequest: okReq });
  assert.equal(ok.decision, "ALLOW", ok.reason);
  assert.ok(ok.receipt, "expected a signed receipt");
  assert.equal(await verifyExecutionReceipt(ok.receipt, verifier.publicKeyBase64Url), true);
  const entry = await ledger.append(ok.receipt);
  log(`[a] Sub-Agent B books flight for ${eur(120)} -> ${ok.decision}`);
  log(`    signed receipt ${ok.receipt.payload.receiptId} (depth ${ok.receipt.payload.delegationDepth}, chain ${ok.receipt.payload.chainJtis?.length} JTIs)`);
  log(`    ledger entry #${entry.index} hash=${entry.entryHash.slice(0, 24)}…\n`);

  // --- (b) Escalation attempts ------------------------------------------------
  // b1/b2. Sub-Agent B tries to act beyond its attenuated grant (EUR 300 > EUR 150 cap, or book a hotel).
  const overReq = await bookAsB("travel:book_flight", FLIGHT, 300);
  const over = await verifyDelegationChain({ ...verifyOpts, rootMandate: root, subMandates: [subB], agentRequest: overReq });
  assert.equal(over.decision, "DENY");
  assert.equal(over.errorCode, "AMOUNT_EXCEEDED");
  if (over.receipt) await ledger.append(over.receipt);
  log(`[b1] Sub-Agent B tries a ${eur(300)} flight (its cap is ${eur(150)}) -> ${over.decision} ${over.errorCode}`);

  const hotelReq = await bookAsB("travel:book_hotel", HOTEL, 100);
  const hotel = await verifyDelegationChain({ ...verifyOpts, rootMandate: root, subMandates: [subB], agentRequest: hotelReq });
  assert.equal(hotel.decision, "DENY");
  assert.ok(["SCOPE_DENIED", "TARGET_DENIED"].includes(hotel.errorCode), hotel.errorCode);
  if (hotel.receipt) await ledger.append(hotel.receipt);
  log(`[b2] Sub-Agent B tries travel:book_hotel (not delegated to it) -> ${hotel.decision} ${hotel.errorCode}`);

  // b3. Issuance-time attenuation: A cannot even mint a sub-mandate wider than the root.
  await assert.rejects(
    () =>
      issueSubMandate(
        {
          parent: root,
          delegatePublicKey: agentB.publicKeyBase64Url,
          scopes: ["travel:book_flight", "travel:rent_car"],
          allowedTargets: [FLIGHT],
          maxAmountDecimal: "900.00",
        },
        agentA.privateKey,
      ),
    /attenuation/i,
  );
  log("[b3] Agent A tries to mint a sub-mandate with travel:rent_car and a €900 cap -> rejected at issuance");

  // b4. Verification-time attenuation: a compromised Agent A signs an escalated
  //     sub-mandate (adds a scope the human never granted, raises cap above €500).
  //     The verifier re-checks attenuation on every link and rejects it.
  const forgedPayload = {
    ...subB.payload,
    jti: crypto.randomUUID(),
    scopes: ["travel:book_flight", "travel:book_hotel", "payments:transfer"],
    allowedTargets: [FLIGHT, HOTEL],
    maxAmountDecimal: "5000.00",
  };
  const forged = {
    payload: forgedPayload,
    delegatorSignature: await signEd25519(canonicalize(forgedPayload), agentA.privateKey),
    alg: "EdDSA",
  };
  const forgedReq = await signAgentRequest(
    { method: "MCP", action: "travel:book_hotel", target: HOTEL, amount: 300, currency: "EUR", mandateJti: forgedPayload.jti },
    agentB.privateKey,
    agentB.publicKeyBase64Url,
  );
  const esc = await verifyDelegationChain({ ...verifyOpts, rootMandate: root, subMandates: [forged], agentRequest: forgedReq });
  assert.equal(esc.decision, "DENY");
  assert.equal(esc.errorCode, "ATTENUATION_VIOLATION");
  if (esc.receipt) await ledger.append(esc.receipt);
  log(`[b4] Forged escalated sub-mandate (payments:transfer, €5000 cap) presented by B -> ${esc.decision} ${esc.errorCode}`);
  log(`    reason: ${esc.reason}\n`);

  // --- (c) Human revokes the root mandate: cascade to Sub-Agent B -------------
  await store.revoke(root.payload.jti, "kill-switch pressed by human");
  const afterReq = await bookAsB("travel:book_flight", FLIGHT, 90);
  const after = await verifyDelegationChain({ ...verifyOpts, rootMandate: root, subMandates: [subB], agentRequest: afterReq });
  assert.equal(after.decision, "DENY");
  assert.equal(after.errorCode, "PARENT_MANDATE_REVOKED");
  if (after.receipt) await ledger.append(after.receipt);
  log(`[c] Human revokes root mandate ${root.payload.jti}`);
  log(`    Sub-Agent B books ${eur(90)} flight -> ${after.decision} ${after.errorCode}\n`);

  // --- Ledger integrity -------------------------------------------------------
  const check = await ledger.verify({ expectedVerifierPublicKey: verifier.publicKeyBase64Url });
  assert.equal(check.valid, true, check.reason);
  log(`Ledger: ${ledger.size()} receipts, hash-chain valid=${check.valid}, head=${ledger.getHeadHash().slice(0, 24)}…`);
  log("\nAll multi-agent travel checks passed.");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
