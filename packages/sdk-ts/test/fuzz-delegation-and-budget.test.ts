import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  canonicalize,
  generateHumanKeyPair,
  generateAgentKeyPair,
  generateVerifierKeyPair,
  createMandate,
  signMandate,
  signEd25519,
  signAgentRequest,
  verifyAgentRequest,
  issueSubMandate,
  verifyDelegationChain,
  parseDecimalToMinorUnits,
  formatMinorUnitsToDecimal,
  resolveExactAmount,
  issueExecutionReceipt,
  ReceiptLedger,
  verifyLedger,
  computeMerkleRoot,
  InMemoryMandateStore,
} from "../src/index.js";
import type {
  SignedSubMandate,
  SubMandatePayload,
  ReceiptLedgerEntry,
  MandatePolicy,
} from "../src/index.js";

function createRng(seed: number) {
  let state = seed >>> 0;
  const next = (): number => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const int = (min: number, max: number): number =>
    min + Math.floor(next() * (max - min + 1));
  const bool = (p = 0.5): boolean => next() < p;
  const pick = <T>(arr: readonly T[]): T => arr[int(0, arr.length - 1)]!;
  const subset = <T>(arr: readonly T[], minSize = 1): T[] => {
    const chosen = arr.filter(() => bool(0.6));
    if (chosen.length < minSize) {
      return arr.slice(0, Math.min(minSize, arr.length));
    }
    return chosen;
  };
  return { next, int, bool, pick, subset };
}

function inUtcWindow(hour: number, w: { startHour: number; endHour: number }): boolean {
  if (w.startHour === w.endHour) return hour === w.startHour;
  if (w.startHour < w.endHour) return hour >= w.startHour && hour < w.endHour;
  return hour >= w.startHour || hour < w.endHour;
}

describe("Fuzz: Delegation attenuation & cascading revocation invariants", () => {
  it("verifyDelegationChain accepts a child sub-mandate ONLY IF every dimension strictly attenuates parent (300 iterations)", async () => {
    const SEED = 0x51a70011;
    const rng = createRng(SEED);
    const human = await generateHumanKeyPair();
    const parentAgent = await generateAgentKeyPair();
    const childAgent = await generateAgentKeyPair();
    // Pick a timestamp whose UTC hour is 10 so windows spanning [0..23] around 10 are easy to align
    const now = 1_760_004_000;
    const currentUtcHour = new Date(now * 1000).getUTCHours();
    const trustedHumanKeys = { "human:alice": human.publicKeyBase64Url };

    const allScopes = ["payments:create", "bookings:read", "bookings:write", "refunds:create"];
    const allTargets = ["merchant:acme", "merchant:airline", "merchant:hotel", "merchant:rail"];
    const allCountries = ["PT", "ES", "FR", "DE", "US"];

    let acceptedCount = 0;
    let rejectedCount = 0;

    for (let i = 0; i < 300; i++) {
      const parentScopes = rng.subset(allScopes, 2);
      const parentTargets = rng.subset(allTargets, 2);
      const parentCountries = rng.subset(allCountries, 2);
      const parentBudget = rng.int(100, 1000);
      const parentMaxCalls = rng.int(5, 50);
      const parentNbf = now - 60;
      const parentExp = now + rng.int(600, 7200);
      const parentStepUp = rng.int(50, parentBudget);
      const parentVelWin = rng.pick([60, 120, 300]);
      const parentVelCalls = rng.int(3, 15);
      const parentVelAmt = rng.int(50, parentBudget);
      const parentStartHour = Math.max(0, currentUtcHour - rng.int(2, 6));
      const parentEndHour = Math.min(23, currentUtcHour + rng.int(2, 6));

      const parentPolicy: MandatePolicy = {
        stepUpThreshold: parentStepUp,
        allowedCountries: parentCountries,
        allowedUtcHours: { startHour: parentStartHour, endHour: parentEndHour },
        velocity: {
          windowSeconds: parentVelWin,
          maxCallsPerWindow: parentVelCalls,
          maxAmountPerWindow: parentVelAmt,
        },
      };

      const rootPayload = createMandate({
        iss: "https://consent.example",
        sub: "human:alice",
        aud: "merchant:acme",
        humanPublicKey: human.publicKeyBase64Url,
        agentPublicKey: parentAgent.publicKeyBase64Url,
        scopes: parentScopes,
        allowedTargets: parentTargets,
        maxAmount: parentBudget,
        currency: "EUR",
        maxCalls: parentMaxCalls,
        nbf: parentNbf,
        iat: parentNbf,
        exp: parentExp,
        policy: parentPolicy,
      });
      const rootMandate = await signMandate(rootPayload, human.privateKey);

      const childScopes = rng.subset(parentScopes, 1);
      const childTargets = rng.subset(parentTargets, 1);
      const childCountries = rng.subset(parentCountries, 1);
      let childBudget = rng.int(10, parentBudget);
      let childMaxCalls = rng.int(1, parentMaxCalls);
      let childNbf = rng.int(parentNbf, now);
      let childExp = rng.int(now + 120, parentExp);
      let childAud = "merchant:acme";
      let childSub = "human:alice";
      let childDepth = 1;
      let childStepUp = rng.int(10, parentStepUp);
      let childVelWin = rng.pick([parentVelWin, parentVelWin * 2]);
      let childVelCalls = rng.int(1, parentVelCalls);
      let childVelAmt = rng.int(10, parentVelAmt);
      let childStartHour = rng.int(parentStartHour, currentUtcHour);
      let childEndHour = rng.int(currentUtcHour + 1, parentEndHour);
      let finalScopes = [...childScopes];
      let finalTargets = [...childTargets];
      let finalCountries = [...childCountries];

      const shouldViolate = rng.bool(0.55);
      if (shouldViolate) {
        const violation = rng.pick([
          "budget",
          "maxCalls",
          "scope",
          "target",
          "exp",
          "nbf",
          "aud",
          "sub",
          "depth",
          "stepUp",
          "country",
          "utcHours",
          "velWin",
          "velCalls",
          "velAmt",
        ] as const);

        switch (violation) {
          case "budget":
            childBudget = parentBudget + rng.int(1, 500);
            break;
          case "maxCalls":
            childMaxCalls = parentMaxCalls + rng.int(1, 20);
            break;
          case "scope":
            finalScopes = [...finalScopes, "admin:escalate"];
            break;
          case "target":
            finalTargets = [...finalTargets, "merchant:evil"];
            break;
          case "exp":
            childExp = parentExp + rng.int(1, 3600);
            break;
          case "nbf":
            childNbf = parentNbf - rng.int(1, 600);
            break;
          case "aud":
            childAud = "merchant:other";
            break;
          case "sub":
            childSub = "human:mallory";
            break;
          case "depth":
            childDepth = 2;
            break;
          case "stepUp":
            childStepUp = parentStepUp + rng.int(1, 200);
            break;
          case "country":
            finalCountries = [...finalCountries, "KP"];
            break;
          case "utcHours":
            childStartHour = parentStartHour;
            childEndHour = (parentEndHour + 2) % 24;
            break;
          case "velWin":
            childVelWin = Math.max(1, parentVelWin - 10);
            break;
          case "velCalls":
            childVelCalls = parentVelCalls + rng.int(1, 10);
            break;
          case "velAmt":
            childVelAmt = parentVelAmt + rng.int(1, 200);
            break;
        }
      }

      const subPayload: SubMandatePayload = {
        version: "0.1",
        jti: `sub-${i}`,
        parentJti: rootPayload.jti,
        rootJti: rootPayload.jti,
        depth: childDepth,
        sub: childSub,
        aud: childAud,
        delegatorPublicKey: parentAgent.publicKeyBase64Url,
        delegatePublicKey: childAgent.publicKeyBase64Url,
        scopes: finalScopes,
        allowedTargets: finalTargets,
        maxAmount: childBudget,
        currency: "EUR",
        maxCalls: childMaxCalls,
        nbf: childNbf,
        iat: now,
        exp: childExp,
        policy: {
          stepUpThreshold: childStepUp,
          allowedCountries: finalCountries,
          allowedUtcHours: { startHour: childStartHour, endHour: childEndHour },
          velocity: {
            windowSeconds: childVelWin,
            maxCallsPerWindow: childVelCalls,
            maxAmountPerWindow: childVelAmt,
          },
        },
      };

      const sig = await signEd25519(canonicalize(subPayload), parentAgent.privateKey);
      const signedSub: SignedSubMandate = {
        payload: subPayload,
        delegatorSignature: sig,
        alg: "EdDSA",
      };

      const reqAction = finalScopes[0]!;
      const reqTarget = finalTargets[0]!;
      const reqAmount = Math.min(5, childBudget, childStepUp, childVelAmt);

      const agentReq = await signAgentRequest(
        {
          mandateJti: subPayload.jti,
          action: reqAction,
          target: reqTarget,
          method: "POST",
          amount: reqAmount,
          currency: "EUR",
          timestamp: now,
        },
        childAgent.privateKey,
        childAgent.publicKeyBase64Url,
      );

      const utcWindowAttenuated = (() => {
        for (let h = 0; h < 24; h++) {
          if (
            inUtcWindow(h, { startHour: childStartHour, endHour: childEndHour }) &&
            !inUtcWindow(h, { startHour: parentStartHour, endHour: parentEndHour })
          ) {
            return false;
          }
        }
        return true;
      })();

      const strictlyAttenuated =
        childDepth === 1 &&
        childAud === rootPayload.aud &&
        childSub === rootPayload.sub &&
        childBudget <= parentBudget &&
        childMaxCalls <= parentMaxCalls &&
        childNbf >= parentNbf &&
        childExp <= parentExp &&
        finalScopes.every((s) => parentScopes.includes(s)) &&
        finalTargets.every((t) => parentTargets.includes(t)) &&
        childStepUp <= parentStepUp &&
        finalCountries.every((c) => parentCountries.includes(c)) &&
        utcWindowAttenuated &&
        childVelWin >= parentVelWin &&
        childVelCalls <= parentVelCalls &&
        childVelAmt <= parentVelAmt;

      const res = await verifyDelegationChain({
        rootMandate,
        subMandates: [signedSub],
        agentRequest: agentReq,
        trustedHumanKeys,
        expectedAudience: "merchant:acme",
        expectedCountry: finalCountries[0]!,
        store: new InMemoryMandateStore(),
        now,
      });

      if (!strictlyAttenuated) {
        assert.equal(
          res.decision,
          "DENY",
          `Escalated child sub-mandate was ALLOWED at iter=${i}, seed=${SEED}`,
        );
        rejectedCount++;
      } else {
        assert.equal(
          res.decision,
          "ALLOW",
          `Valid attenuated child was DENIED at iter=${i}, seed=${SEED}, code=${res.errorCode}, reason=${res.reason}`,
        );
        acceptedCount++;
      }
    }

    assert.ok(rejectedCount > 100, `Expected >100 rejected escalation cases, got ${rejectedCount}`);
    assert.ok(acceptedCount > 80, `Expected >80 accepted attenuated cases, got ${acceptedCount}`);
  });

  it("revoking any ancestor in a random 1..3-hop chain kills all descendants (100 iterations)", async () => {
    const SEED = 0x51a70012;
    const rng = createRng(SEED);
    const human = await generateHumanKeyPair();
    const agents = await Promise.all([
      generateAgentKeyPair(),
      generateAgentKeyPair(),
      generateAgentKeyPair(),
      generateAgentKeyPair(),
    ]);
    const now = 1_760_000_000;
    const trustedHumanKeys = { "human:alice": human.publicKeyBase64Url };

    for (let i = 0; i < 100; i++) {
      const depth = rng.int(1, 3);
      const rootPayload = createMandate({
        iss: "https://consent.example",
        sub: "human:alice",
        aud: "merchant:acme",
        humanPublicKey: human.publicKeyBase64Url,
        agentPublicKey: agents[0]!.publicKeyBase64Url,
        scopes: ["payments:create", "bookings:read"],
        allowedTargets: ["merchant:acme"],
        maxAmount: 500,
        currency: "EUR",
        maxCalls: 20,
        iat: now - 10,
        exp: now + 3600,
      });
      const rootMandate = await signMandate(rootPayload, human.privateKey);

      const subs: SignedSubMandate[] = [];
      let parent: typeof rootMandate | SignedSubMandate = rootMandate;
      for (let d = 1; d <= depth; d++) {
        const sub = await issueSubMandate(
          {
            parent,
            delegatePublicKey: agents[d]!.publicKeyBase64Url,
            scopes: ["payments:create"],
            allowedTargets: ["merchant:acme"],
            maxAmount: 500 - d * 50,
            currency: "EUR",
            maxCalls: 20 - d * 2,
            iat: now - 5,
            exp: now + 3600 - d * 60,
          },
          agents[d - 1]!.privateKey,
        );
        subs.push(sub);
        parent = sub;
      }

      const leafAgent = agents[depth]!;
      const leafJti = subs[subs.length - 1]!.payload.jti;
      const store = new InMemoryMandateStore();

      const reqBefore = await signAgentRequest(
        {
          mandateJti: leafJti,
          action: "payments:create",
          target: "merchant:acme",
          method: "POST",
          amount: 10,
          currency: "EUR",
          timestamp: now,
        },
        leafAgent.privateKey,
        leafAgent.publicKeyBase64Url,
      );
      const allowRes = await verifyDelegationChain({
        rootMandate,
        subMandates: subs,
        agentRequest: reqBefore,
        trustedHumanKeys,
        expectedAudience: "merchant:acme",
        store,
        now,
      });
      assert.equal(allowRes.decision, "ALLOW", `Pre-revocation failed at iter=${i}, seed=${SEED}`);

      const chainJtis = [rootPayload.jti, ...subs.map((s) => s.payload.jti)];
      const revokeIdx = rng.int(0, chainJtis.length - 1);
      store.revoke(chainJtis[revokeIdx]!, "kill-switch", "human:alice");

      const reqAfter = await signAgentRequest(
        {
          mandateJti: leafJti,
          action: "payments:create",
          target: "merchant:acme",
          method: "POST",
          amount: 10,
          currency: "EUR",
          timestamp: now + 1,
        },
        leafAgent.privateKey,
        leafAgent.publicKeyBase64Url,
      );
      const denyRes = await verifyDelegationChain({
        rootMandate,
        subMandates: subs,
        agentRequest: reqAfter,
        trustedHumanKeys,
        expectedAudience: "merchant:acme",
        store,
        now: now + 1,
      });
      assert.equal(denyRes.decision, "DENY", `Revoked ancestor ${revokeIdx} did not block leaf at iter=${i}, seed=${SEED}`);
      const expectedCode = revokeIdx === chainJtis.length - 1 ? "MANDATE_REVOKED" : "PARENT_MANDATE_REVOKED";
      assert.ok(denyRes.errorCode === expectedCode || denyRes.errorCode === "MANDATE_REVOKED", `Expected ${expectedCode} at iter=${i}, got ${denyRes.errorCode}, seed=${SEED}`);
    }
  });
});

describe("Fuzz: Exact decimal parsing & budget conservation", () => {
  it("parseDecimalToMinorUnits & resolveExactAmount never produce float drift or accept malformed strings (500 iterations)", () => {
    const SEED = 0x51a70013;
    const rng = createRng(SEED);

    for (let i = 0; i < 250; i++) {
      const whole = rng.int(0, 9_999_999);
      const fracDigits = rng.int(0, 6);
      let frac = "";
      for (let d = 0; d < fracDigits; d++) frac += String(rng.int(0, 9));
      const str = fracDigits > 0 ? `${whole}.${frac}` : String(whole);

      const expected = BigInt(whole) * 1_000_000n + BigInt(frac.padEnd(6, "0"));
      const parsed = parseDecimalToMinorUnits(str);
      assert.equal(parsed, expected, `Decimal parse mismatch for "${str}" at iter=${i}, seed=${SEED}`);

      const formatted = formatMinorUnitsToDecimal(parsed);
      assert.equal(parseDecimalToMinorUnits(formatted), expected, `Format round-trip mismatch for "${str}" at iter=${i}, seed=${SEED}`);

      const resolved = resolveExactAmount(undefined, str);
      assert.equal(resolved.valid, true);
      assert.equal(resolved.minorUnits, expected);
    }

    const badInputs: Array<string | number> = [
      "",
      " ",
      "-1",
      "-0.01",
      "+10",
      "1e5",
      "1E-2",
      "0.0000001",
      "12.34.56",
      ".5",
      "5.",
      "NaN",
      "Infinity",
      "-Infinity",
      "1_000",
      "1,000",
      "$10",
      "10 EUR",
      "0x10",
      Number.NaN,
      Number.POSITIVE_INFINITY,
      Number.NEGATIVE_INFINITY,
      -0.000001,
    ];
    for (let i = 0; i < 250; i++) {
      const bad = i < badInputs.length
        ? badInputs[i]!
        : rng.pick([
            `-${rng.int(1, 999)}.${rng.int(0, 99)}`,
            `${rng.int(0, 99)}.${String(rng.int(100000, 999999))}${rng.int(1, 9)}`,
            `${rng.int(1, 9)}e${rng.int(1, 9)}`,
            `abc${rng.int(0, 999)}`,
            `${rng.int(1, 99)}..${rng.int(1, 99)}`,
          ]);

      assert.throws(
        () => parseDecimalToMinorUnits(bad),
        `parseDecimalToMinorUnits unexpectedly accepted "${String(bad)}" at iter=${i}, seed=${SEED}`,
      );
      if (typeof bad === "string") {
        const res = resolveExactAmount(undefined, bad);
        assert.equal(res.valid, false, `resolveExactAmount accepted "${bad}" at iter=${i}, seed=${SEED}`);
      } else {
        const res = resolveExactAmount(bad, undefined);
        assert.equal(res.valid, false, `resolveExactAmount accepted ${String(bad)} at iter=${i}, seed=${SEED}`);
      }
    }
  });

  it("budget never overspends or goes negative under 1000 random requests (40 mandates x 25 requests)", async () => {
    const SEED = 0x51a70014;
    const rng = createRng(SEED);
    const human = await generateHumanKeyPair();
    const agent = await generateAgentKeyPair();
    const now = 1_760_000_000;
    const trustedHumanKeys = { "human:alice": human.publicKeyBase64Url };

    for (let mIdx = 0; mIdx < 40; mIdx++) {
      const budgetCents = rng.int(100, 50_000);
      const budgetMinor = BigInt(budgetCents) * 10_000n;
      const budgetDecimal = formatMinorUnitsToDecimal(budgetMinor);

      const payload = createMandate({
        iss: "https://consent.example",
        sub: "human:alice",
        aud: "merchant:acme",
        humanPublicKey: human.publicKeyBase64Url,
        agentPublicKey: agent.publicKeyBase64Url,
        scopes: ["payments:create"],
        allowedTargets: ["merchant:acme"],
        maxAmountDecimal: budgetDecimal,
        currency: "EUR",
        maxCalls: 100,
        iat: now - 10,
        exp: now + 3600,
      });
      const mandate = await signMandate(payload, human.privateKey);
      const store = new InMemoryMandateStore();
      let allowedSumMinor = 0n;

      for (let rIdx = 0; rIdx < 25; rIdx++) {
        const remainingMinor = budgetMinor - allowedSumMinor;
        let reqMinor: bigint;
        const kind = rng.int(0, 4);
        if (kind === 0 && remainingMinor > 0n) {
          reqMinor = remainingMinor;
        } else if (kind === 1) {
          reqMinor = remainingMinor + BigInt(rng.int(1, 500)) * 10_000n;
        } else if (kind === 2) {
          reqMinor = BigInt(rng.int(1, 50_000));
        } else {
          reqMinor = BigInt(rng.int(0, Math.max(100, Math.floor(budgetCents / 3)))) * 10_000n;
        }
        const reqDecimal = formatMinorUnitsToDecimal(reqMinor);

        const req = await signAgentRequest(
          {
            mandateJti: payload.jti,
            action: "payments:create",
            target: "merchant:acme",
            method: "POST",
            amountDecimal: reqDecimal,
            currency: "EUR",
            timestamp: now + rIdx,
          },
          agent.privateKey,
          agent.publicKeyBase64Url,
        );

        const res = await verifyAgentRequest({
          mandate,
          agentRequest: req,
          trustedHumanKeys,
          expectedAudience: "merchant:acme",
          store,
          now: now + rIdx,
        });

        const wouldFit = allowedSumMinor + reqMinor <= budgetMinor;
        if (wouldFit) {
          assert.equal(res.decision, "ALLOW", `Expected ALLOW for ${reqDecimal} with remaining ${formatMinorUnitsToDecimal(remainingMinor)} at m=${mIdx}, r=${rIdx}, seed=${SEED}`);
          allowedSumMinor += reqMinor;
        } else {
          assert.equal(res.decision, "DENY", `Expected DENY (overspend) for ${reqDecimal} with remaining ${formatMinorUnitsToDecimal(remainingMinor)} at m=${mIdx}, r=${rIdx}, seed=${SEED}`);
          assert.equal(res.errorCode, "AMOUNT_EXCEEDED");
        }

        const usage = store.getUsage(payload.jti);
        assert.ok(usage.spent >= 0, `Negative spend at m=${mIdx}, r=${rIdx}, seed=${SEED}`);
        assert.ok(allowedSumMinor <= budgetMinor, `Cumulative spend exceeded budget at m=${mIdx}, r=${rIdx}, seed=${SEED}`);
        assert.equal(
          parseDecimalToMinorUnits(usage.spent),
          allowedSumMinor,
          `Store spent drifted from exact bigint sum at m=${mIdx}, r=${rIdx}, seed=${SEED}`,
        );
      }
    }
  });
});

describe("Fuzz: Hash-chained receipt ledger tamper detection", () => {
  it("detects any random tampering, deletion, reordering, or duplication in the ledger (200 iterations)", async () => {
    const SEED = 0x51a70015;
    const rng = createRng(SEED);
    const verifier = await generateVerifierKeyPair();

    const ledger = new ReceiptLedger();
    for (let i = 0; i < 12; i++) {
      const receipt = await issueExecutionReceipt(
        {
          decision: i % 4 === 0 ? "DENY" : "ALLOW",
          mandateJti: `m-ledger-${i}`,
          humanSub: "human:alice",
          agentPublicKey: "agent-pk",
          action: "payments:create",
          target: "merchant:acme",
          amount: 10 + i * 2.5,
          currency: "EUR",
          requestNonce: `nonce-${i}`,
          mandateHash: `mh-${i}`,
          requestHash: `rh-${i}`,
          verifierId: "verifier-1",
        },
        verifier,
      );
      await ledger.append(receipt, 1_760_000_000 + i);
    }

    const cleanEntries = ledger.getEntries();
    const cleanHeadHash = cleanEntries[cleanEntries.length - 1]!.entryHash;
    const cleanMerkle = await computeMerkleRoot(cleanEntries.map((e) => e.entryHash));
    const cleanCheck = await verifyLedger(cleanEntries, {
      verifySignatures: true,
      expectedVerifierPublicKey: verifier.publicKeyBase64Url,
    });
    assert.equal(cleanCheck.valid, true);
    assert.equal(cleanCheck.headHash, cleanHeadHash);

    for (let i = 0; i < 200; i++) {
      const entries: ReceiptLedgerEntry[] = structuredClone(cleanEntries);
      const targetIdx = rng.int(0, entries.length - 1);
      const mode = i % 7;

      if (mode === 0) {
        entries[targetIdx]!.receipt.payload.amount = (entries[targetIdx]!.receipt.payload.amount ?? 0) + 0.01;
      } else if (mode === 1) {
        entries[targetIdx]!.entryHash = entries[targetIdx]!.entryHash.slice(0, -1) + (entries[targetIdx]!.entryHash.endsWith("A") ? "B" : "A");
      } else if (mode === 2) {
        const origPrev = entries[targetIdx]!.prevHash;
        entries[targetIdx]!.prevHash = (origPrev.startsWith("x") ? "y" : "x") + origPrev.slice(1);
      } else if (mode === 3) {
        // Delete a random entry (tail truncation is caught by headHash/Merkle root; non-tail deletion is caught by verifyLedger directly)
        entries.splice(targetIdx, 1);
      } else if (mode === 4) {
        const other = (targetIdx + rng.int(1, entries.length - 1)) % entries.length;
        [entries[targetIdx], entries[other]] = [entries[other]!, entries[targetIdx]!];
      } else if (mode === 5) {
        entries.splice(targetIdx, 0, structuredClone(entries[targetIdx]!));
      } else {
        entries[targetIdx]!.index = entries[targetIdx]!.index + 1;
      }

      const res = await verifyLedger(entries, {
        verifySignatures: true,
        expectedVerifierPublicKey: verifier.publicKeyBase64Url,
      });
      const currentMerkle = await computeMerkleRoot(entries.map((e) => e.entryHash));

      if (mode === 3 && targetIdx === cleanEntries.length - 1) {
        // Tail truncation leaves a valid prefix, so anchor verification (headHash & Merkle root) must detect it
        assert.notEqual(res.headHash, cleanHeadHash, `Tail truncation kept headHash at iter=${i}, seed=${SEED}`);
        assert.notEqual(currentMerkle, cleanMerkle, `Tail truncation kept Merkle root at iter=${i}, seed=${SEED}`);
      } else {
        assert.equal(res.valid, false, `Tampered ledger accepted at iter=${i}, mode=${mode}, target=${targetIdx}, seed=${SEED}`);
      }
    }
  });
});
