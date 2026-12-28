#!/usr/bin/env node
// Mandate Protocol v0.2.0 — MCP payment guard example
//
// Protects an MCP "payments:create" tool with withMandateGuard, using:
//   - a pairwise privacy subject  did:mandate:pwh:...  (unlinkable across merchants)
//   - a semantic intentHash bound to the human-approved payment (prompt-injection firewall)
//   - v0.2.0: describeMandate() plain-English summary of the mandate
//   - v0.2.0: extractIntentParams recomputes intentHash from the LIVE tool arguments, so a
//     compromised agent that copies the approved intentHash while altering "recipient" is
//     still caught with INTENT_HASH_MISMATCH
//   - a hash-chained ReceiptLedger exported as a Markdown + JSON compliance bundle
//
// Run (after building the packages):
//   cd packages && npm install && npm run build && cd ..
//   node examples/mcp-payment-guard/run.mjs

import assert from "node:assert/strict";
import { mkdir, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  InMemoryMandateStore,
  ReceiptLedger,
  computeIntentHash,
  createMandate,
  describeMandate,
  derivePairwiseSubject,
  encodeMcpMandateMeta,
  generateAgentKeyPair,
  generateHumanKeyPair,
  generateVerifierKeyPair,
  isPairwiseSubject,
  signMandate,
  signAgentRequest,
  verifyPairwiseSubjectBinding,
} from "../../packages/sdk-ts/dist/src/index.js";
import { MandateGuardError, withMandateGuard } from "../../packages/mcp-middleware/dist/src/index.js";

const ISS = "https://consent.mandate.example";
const AUD = "https://mcp.payments.example";
const TARGET = "mcp://payments/create";
const OUT_DIR = join(dirname(fileURLToPath(import.meta.url)), "out");

const log = (...a) => console.log(...a);

async function main() {
  log("=== Mandate Protocol v0.2.0 — MCP Payment Guard ===\n");

  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const verifier = await generateVerifierKeyPair();
  const store = new InMemoryMandateStore();
  const ledger = new ReceiptLedger();

  // --- 1. Pairwise privacy subject -------------------------------------------
  const sub = await derivePairwiseSubject(human.publicKeyBase64Url, AUD);
  const otherMerchantSub = await derivePairwiseSubject(human.publicKeyBase64Url, "https://mcp.other-merchant.example");
  assert.ok(isPairwiseSubject(sub));
  assert.notEqual(sub, otherMerchantSub);
  assert.equal(await verifyPairwiseSubjectBinding({ sub, humanRootPublicKeyBase64Url: human.publicKeyBase64Url, audience: AUD }), true);
  log(`[1] Pairwise subject for ${AUD}:`);
  log(`    ${sub}`);
  log(`    same human at another merchant: ${otherMerchantSub.slice(0, 32)}…  (unlinkable)\n`);

  // --- 2. Human approves one specific payment: €42.50 to merchant "acme-books" --
  const approvedIntent = {
    action: "payments:create",
    target: TARGET,
    params: { merchant: "acme-books", amount: 42.5, currency: "EUR" },
  };
  const intentHash = await computeIntentHash(approvedIntent);

  const mandate = await signMandate(
    createMandate({
      iss: ISS,
      aud: AUD,
      sub,
      humanPublicKey: human.publicKeyBase64Url,
      agentPublicKey: agent.publicKeyBase64Url,
      scopes: ["payments:create"],
      allowedTargets: [TARGET],
      maxAmountDecimal: "100.00",
      currency: "EUR",
      policy: { intentHash },
      ttlSeconds: 3600,
    }),
    human.privateKey,
  );
  log(`[2] Human signed mandate ${mandate.payload.jti} for €42.50 to "acme-books"`);
  log(`    policy.intentHash=${intentHash}`);
  log(`    plain English: ${describeMandate(mandate)}\n`);

  // --- 3. Guard the MCP payment tool ------------------------------------------
  const executed = [];
  const createPayment = withMandateGuard(
    async (args, extra) => {
      executed.push(args);
      return {
        content: [{ type: "text", text: `Paid €${args.amount} to ${args.merchant}` }],
        receiptId: extra.mandateContext.receipt?.payload.receiptId,
      };
    },
    {
      requiredScope: "payments:create",
      target: TARGET,
      store,
      ledger,
      expectedAudience: AUD,
      trustedHumanKeys: { [sub]: human.publicKeyBase64Url },
      extractAmount: (a) => a.amount,
      extractCurrency: (a) => a.currency,
      verifierKeyPair: verifier,
      verifierId: "mcp-payments-verifier",
    },
  );

  const call = async (args, intent) => {
    const agentRequest = await signAgentRequest(
      {
        method: "MCP",
        action: "payments:create",
        target: TARGET,
        amount: args.amount,
        currency: args.currency,
        intentHash: await computeIntentHash(intent),
        mandateJti: mandate.payload.jti,
      },
      agent.privateKey,
      agent.publicKeyBase64Url,
    );
    return createPayment(args, encodeMcpMandateMeta(mandate, agentRequest));
  };

  // --- v0.2.0: the same tool, but the server recomputes intentHash from the live arguments --
  const executedV2 = [];
  const createPaymentV2 = withMandateGuard(
    async (args, extra) => {
      executedV2.push(args);
      return {
        content: [{ type: "text", text: `Paid €${args.amount} to ${args.recipient}` }],
        receiptId: extra.mandateContext.receipt?.payload.receiptId,
      };
    },
    {
      requiredScope: "payments:create",
      target: TARGET,
      store: new InMemoryMandateStore(), // separate budget accounting for this guarded tool
      ledger,
      expectedAudience: AUD,
      trustedHumanKeys: { [sub]: human.publicKeyBase64Url },
      extractAmount: (a) => a.amount,
      extractCurrency: (a) => a.currency,
      // The server hashes what it is ABOUT to execute, not what the agent claims it will execute.
      extractIntentParams: (a) => ({ merchant: a.recipient, amount: a.amount, currency: a.currency }),
      verifierKeyPair: verifier,
      verifierId: "mcp-payments-verifier",
    },
  );

  // The compromised agent copies the human-approved intentHash verbatim into its signed request.
  const callWithCopiedIntent = async (args) => {
    const agentRequest = await signAgentRequest(
      {
        method: "MCP",
        action: "payments:create",
        target: TARGET,
        amount: args.amount,
        currency: args.currency,
        intentHash, // copied from the approved mandate, NOT computed from args
        mandateJti: mandate.payload.jti,
      },
      agent.privateKey,
      agent.publicKeyBase64Url,
    );
    return createPaymentV2(args, encodeMcpMandateMeta(mandate, agentRequest));
  };

  // --- (a) Legitimate payment ---------------------------------------------------
  const okArgs = { merchant: "acme-books", amount: 42.5, currency: "EUR" };
  const ok = await call(okArgs, approvedIntent);
  assert.equal(executed.length, 1);
  log(`[a] Agent pays €42.50 to acme-books -> ALLOW: ${ok.content[0].text} (receipt ${ok.receiptId})`);

  // --- (b) Prompt injection: hijacked amount ------------------------------------
  const hijackedAmount = { merchant: "acme-books", amount: 95, currency: "EUR" };
  await assert.rejects(
    () =>
      call(hijackedAmount, {
        ...approvedIntent,
        params: { ...approvedIntent.params, amount: 95 },
      }),
    (err) => err instanceof MandateGuardError && err.code === "INTENT_HASH_MISMATCH",
  );
  log("[b] Prompt injection changes amount to €95.00 -> DENY INTENT_HASH_MISMATCH");

  // --- (c) Prompt injection: hijacked recipient ---------------------------------
  const hijackedTarget = { merchant: "attacker-wallet", amount: 42.5, currency: "EUR" };
  await assert.rejects(
    () =>
      call(hijackedTarget, {
        ...approvedIntent,
        params: { ...approvedIntent.params, merchant: "attacker-wallet" },
      }),
    (err) => err instanceof MandateGuardError && err.code === "INTENT_HASH_MISMATCH",
  );
  assert.equal(executed.length, 1, "hijacked payments must never reach the tool handler");
  log("[c] Prompt injection redirects payment to attacker-wallet -> DENY INTENT_HASH_MISMATCH");
  log(`    tool handler executed ${executed.length} time(s): only the human-approved payment\n`);

  // --- (d) v0.2.0: argument tampering with a REUSED approved intentHash ---------------------
  // Tool arguments use "recipient" here; the approved intent params use "merchant".
  const honestV2 = { recipient: "acme-books", amount: 42.5, currency: "EUR" };
  const okV2 = await callWithCopiedIntent(honestV2);
  assert.equal(executedV2.length, 1);
  log(`[d] v0.2.0 guard: agent pays €42.50 to acme-books with copied approved intentHash -> ALLOW: ${okV2.content[0].text}`);

  const tamperedV2 = { recipient: "attacker-wallet", amount: 42.5, currency: "EUR" };
  // The agent presents the genuine, human-approved intentHash, but the live arguments pay someone else.
  log("[d] Compromised agent copies the approved intentHash but swaps recipient to attacker-wallet");

  await assert.rejects(
    () => callWithCopiedIntent(tamperedV2),
    (err) => err instanceof MandateGuardError && err.code === "INTENT_HASH_MISMATCH",
  );
  assert.equal(executedV2.length, 1, "tampered payment must never reach the v0.2.0 tool handler");
  log("[d] v0.2.0 guard recomputes intentHash from live arguments -> DENY INTENT_HASH_MISMATCH");
  log(`    v0.2.0 tool handler executed ${executedV2.length} time(s): only the human-approved payment\n`);

  // --- 4. Compliance bundle -----------------------------------------------------
  const check = await ledger.verify({ expectedVerifierPublicKey: verifier.publicKeyBase64Url });
  assert.equal(check.valid, true, check.reason);
  const bundle = await ledger.exportComplianceBundle(
    {
      organization: "Example Payments MCP Server",
      purpose: "Chargeback defense and audit trail",
      generatedBy: "examples/mcp-payment-guard",
    },
    { expectedVerifierPublicKey: verifier.publicKeyBase64Url },
  );
  await mkdir(OUT_DIR, { recursive: true });
  await writeFile(join(OUT_DIR, "compliance-bundle.json"), bundle.json);
  await writeFile(join(OUT_DIR, "compliance-bundle.md"), bundle.markdown);

  log(`[4] Ledger: ${ledger.size()} receipts (${bundle.summary.allowed} allowed, ${bundle.summary.denied} denied), chain valid=${check.valid}`);
  log(`    head=${bundle.chainHeadHash}`);
  log(`    merkleRoot=${bundle.merkleRoot}`);
  log("    exported examples/mcp-payment-guard/out/compliance-bundle.json and .md\n");
  log(bundle.markdown);
  log("All MCP payment guard checks passed.");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
