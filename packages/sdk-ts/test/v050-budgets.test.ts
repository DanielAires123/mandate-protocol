import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  FileMandateStore,
  InMemoryMandateStore,
  KvMandateStore,
  convertAmount,
  createMandate,
  signMandate,
  describeMandate,
  generateAgentKeyPair,
  generateHumanKeyPair,
  generateVerifierKeyPair,
  getRecurringBudgetPeriod,
  issueSubMandate,
  signAgentRequest,
  signFxRateTable,
  verifyAgentRequest,
  verifyDelegationChain,
  verifyFxRateTable,
  type KvNamespaceLike,
  type MandateStateStore,
  type MandateUsage,
  type RevocationRecord,
} from "../src/index.js";

const AUD = "https://merchant.example";

function makeMemoryKv(): KvNamespaceLike {
  const map = new Map<string, string>();
  return {
    async get(key: string) {
      return map.get(key) ?? null;
    },
    async put(key: string, value: string) {
      map.set(key, value);
    },
  };
}

test("v0.5.0 recurringBudget: daily, weekly (Monday UTC), and monthly (anchor + clamping) period boundaries", () => {
  // Day boundary: 2026-03-10 23:59:59 UTC vs 2026-03-11 00:00:00 UTC
  const dayBudget = { amount: "50", currency: "EUR", period: "day" as const, timezone: "UTC" as const };
  const pDay1 = getRecurringBudgetPeriod(dayBudget, Date.UTC(2026, 2, 10, 23, 59, 59) / 1000);
  const pDay2 = getRecurringBudgetPeriod(dayBudget, Date.UTC(2026, 2, 11, 0, 0, 0) / 1000);
  assert.equal(pDay1.periodKey, "day:2026-03-10");
  assert.equal(pDay2.periodKey, "day:2026-03-11");

  // Week boundary: Sunday 2026-03-15 23:59:59 UTC vs Monday 2026-03-16 00:00:00 UTC
  const weekBudget = { amount: "100", currency: "EUR", period: "week" as const };
  const pWeekSun = getRecurringBudgetPeriod(weekBudget, Date.UTC(2026, 2, 15, 23, 59, 59) / 1000);
  const pWeekMon = getRecurringBudgetPeriod(weekBudget, Date.UTC(2026, 2, 16, 0, 0, 0) / 1000);
  assert.equal(pWeekSun.periodKey, "week:2026-03-09");
  assert.equal(pWeekMon.periodKey, "week:2026-03-16");

  // Month boundary with default anchor (1st)
  const monthDefault = { amount: "200", currency: "EUR", period: "month" as const };
  assert.equal(
    getRecurringBudgetPeriod(monthDefault, Date.UTC(2026, 0, 31, 23, 59, 59) / 1000).periodKey,
    "month:2026-01-01",
  );
  assert.equal(
    getRecurringBudgetPeriod(monthDefault, Date.UTC(2026, 1, 1, 0, 0, 0) / 1000).periodKey,
    "month:2026-02-01",
  );

  // Month boundary with anchor "15" (and ISO date "2026-01-15")
  const monthAnchor15 = { amount: "200", currency: "EUR", period: "month" as const, anchor: "2026-01-15" };
  assert.equal(
    getRecurringBudgetPeriod(monthAnchor15, Date.UTC(2026, 0, 14, 23, 59, 59) / 1000).periodKey,
    "month:2025-12-15",
  );
  assert.equal(
    getRecurringBudgetPeriod(monthAnchor15, Date.UTC(2026, 0, 15, 0, 0, 0) / 1000).periodKey,
    "month:2026-01-15",
  );

  // Month anchor "31" clamps safely to Feb 28 in non-leap year 2026
  const monthAnchor31 = { amount: "200", currency: "EUR", period: "month" as const, anchor: "31" };
  assert.equal(
    getRecurringBudgetPeriod(monthAnchor31, Date.UTC(2026, 1, 27, 23, 59, 59) / 1000).periodKey,
    "month:2026-01-31",
  );
  assert.equal(
    getRecurringBudgetPeriod(monthAnchor31, Date.UTC(2026, 1, 28, 0, 0, 0) / 1000).periodKey,
    "month:2026-02-28",
  );
});

test("v0.5.0 recurringBudget: denies RECURRING_BUDGET_EXCEEDED before recording usage and resets at period boundary", async () => {
  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const store = new InMemoryMandateStore();
  const jan10 = Math.floor(Date.UTC(2026, 0, 10, 12, 0, 0) / 1000);
  const feb01 = Math.floor(Date.UTC(2026, 1, 1, 0, 0, 0) / 1000);

  const mandate = await signMandate(createMandate({
      iss: "https://wallet.example",
      sub: "user:alice",
      aud: AUD,
      agentPublicKey: agent.publicKeyBase64Url,
      scopes: ["subscriptions:pay"],
      allowedTargets: ["mcp://billing/charge"],
      currency: "EUR",
      iat: jan10 - 60,
      exp: feb01 + 86400 * 30,
      policy: {
        recurringBudget: {
          amount: "200",
          currency: "EUR",
          period: "month",
          timezone: "UTC",
        },
      },
          humanPublicKey: human.publicKeyBase64Url,
    }), human.privateKey);

  // Spend 120 EUR in January -> ALLOW
  const r1 = await signAgentRequest(
    {
      method: "MCP_TOOL",
      target: "mcp://billing/charge",
      action: "subscriptions:pay",
      amount: 120,
      currency: "EUR",
      mandateJti: mandate.payload.jti,
      timestamp: jan10,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const res1 = await verifyAgentRequest({
    mandate,
    agentRequest: r1,
    store,
    now: jan10,
    expectedAudience: AUD,
    trustedHumanKeys: { "user:alice": human.publicKeyBase64Url },
  });
  assert.equal(res1.valid, true);

  // Spend 90 EUR in January (120 + 90 = 210 > 200) -> DENY RECURRING_BUDGET_EXCEEDED
  const r2 = await signAgentRequest(
    {
      method: "MCP_TOOL",
      target: "mcp://billing/charge",
      action: "subscriptions:pay",
      amount: 90,
      currency: "EUR",
      mandateJti: mandate.payload.jti,
      timestamp: jan10 + 10,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const res2 = await verifyAgentRequest({
    mandate,
    agentRequest: r2,
    store,
    now: jan10 + 10,
    expectedAudience: AUD,
    trustedHumanKeys: { "user:alice": human.publicKeyBase64Url },
  });
  assert.equal(res2.valid, false);
  assert.equal(res2.errorCode, "RECURRING_BUDGET_EXCEEDED");
  // Usage must NOT have been recorded on denial
  assert.equal(store.getUsage(mandate.payload.jti).spent, 120);
  assert.equal(store.getPeriodUsage(mandate.payload.jti, "month:2026-01-01").spent, 120);

  // Spend 80 EUR in January (120 + 80 = 200 <= 200) -> ALLOW
  const r3 = await signAgentRequest(
    {
      method: "MCP_TOOL",
      target: "mcp://billing/charge",
      action: "subscriptions:pay",
      amount: 80,
      currency: "EUR",
      mandateJti: mandate.payload.jti,
      timestamp: jan10 + 20,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const res3 = await verifyAgentRequest({
    mandate,
    agentRequest: r3,
    store,
    now: jan10 + 20,
    expectedAudience: AUD,
    trustedHumanKeys: { "user:alice": human.publicKeyBase64Url },
  });
  assert.equal(res3.valid, true);

  // Advance to Feb 1 00:00:00 UTC -> recurring budget resets! 150 EUR -> ALLOW
  const r4 = await signAgentRequest(
    {
      method: "MCP_TOOL",
      target: "mcp://billing/charge",
      action: "subscriptions:pay",
      amount: 150,
      currency: "EUR",
      mandateJti: mandate.payload.jti,
      timestamp: feb01,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const res4 = await verifyAgentRequest({
    mandate,
    agentRequest: r4,
    store,
    now: feb01,
    expectedAudience: AUD,
    trustedHumanKeys: { "user:alice": human.publicKeyBase64Url },
  });
  assert.equal(res4.valid, true);
  assert.equal(store.getPeriodUsage(mandate.payload.jti, "month:2026-02-01").spent, 150);
});

test("v0.5.0 recurringBudget: FileMandateStore persistence, KvMandateStore, and legacy custom store compatibility", async () => {
  const dir = mkdtempSync(join(tmpdir(), "mandate-v050-"));
  try {
    const filePath = join(dir, "state.json");
    const fileStore1 = new FileMandateStore(filePath);
    fileStore1.recordPeriodUsage("jti-1", "month:2026-01-01", 75.5, 1);

    const fileStore2 = new FileMandateStore(filePath);
    assert.deepEqual(fileStore2.getPeriodUsage("jti-1", "month:2026-01-01").spent, 75.5);
    assert.deepEqual(fileStore2.getPeriodUsage("jti-1", "month:2026-02-01").spent, 0);

    const kvStore = new KvMandateStore(makeMemoryKv());
    await kvStore.recordPeriodUsage("jti-2", "day:2026-03-10", 42.25, 2);
    assert.equal((await kvStore.getPeriodUsage("jti-2", "day:2026-03-10")).spent, 42.25);

    // Custom minimal MandateStateStore without getPeriodUsage/recordPeriodUsage still works
    const legacyStore: MandateStateStore = {
      isRevoked: () => false,
      revoke: (jti): RevocationRecord => ({ jti, revokedAt: 0 }),
      getRevocationInfo: () => null,
      hasSeenNonce: () => false,
      recordNonce: () => {},
      getUsage: (): MandateUsage => ({ spent: 0, calls: 0 }),
      recordUsage: (_jti, amt, calls): MandateUsage => ({ spent: amt, calls }),
    };

    const human = await generateHumanKeyPair();
    const agent = await generateAgentKeyPair();
    const now = Math.floor(Date.UTC(2026, 2, 10, 10, 0, 0) / 1000);
    const mandate = await signMandate(createMandate({
        iss: "https://wallet.example",
        sub: "user:bob",
        aud: AUD,
        agentPublicKey: agent.publicKeyBase64Url,
        scopes: ["pay"],
        allowedTargets: ["mcp://shop"],
        currency: "EUR",
        iat: now - 10,
        exp: now + 3600,
        policy: { recurringBudget: { amount: "50", currency: "EUR", period: "day" } },
            humanPublicKey: human.publicKeyBase64Url,
    }), human.privateKey);
    const req = await signAgentRequest(
      { method: "MCP_TOOL", target: "mcp://shop", action: "pay", amount: 60, currency: "EUR", mandateJti: mandate.payload.jti, timestamp: now },
      agent.privateKey,
      agent.publicKeyBase64Url,
    );
    const res = await verifyAgentRequest({
      mandate,
      agentRequest: req,
      store: legacyStore,
      now,
      expectedAudience: AUD,
      trustedHumanKeys: { "user:bob": human.publicKeyBase64Url },
    });
    assert.equal(res.valid, false);
    assert.equal(res.errorCode, "RECURRING_BUDGET_EXCEEDED");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("v0.5.0 recurringBudget: delegation attenuation (cannot exceed or drop parent cap) and describeMandate", async () => {
  const human = await generateHumanKeyPair();
  const rootAgent = await generateAgentKeyPair();
  const subAgent = await generateAgentKeyPair();
  const now = Math.floor(Date.UTC(2026, 2, 10, 10, 0, 0) / 1000);

  const rootMandate = await signMandate(createMandate({
      iss: "https://wallet.example",
      sub: "user:alice",
      aud: AUD,
      agentPublicKey: rootAgent.publicKeyBase64Url,
      scopes: ["orders:pay"],
      allowedTargets: ["mcp://shop"],
      currency: "EUR",
      iat: now - 10,
      exp: now + 86400 * 30,
      policy: {
        recurringBudget: { amount: "200", currency: "EUR", period: "month" },
      },
          humanPublicKey: human.publicKeyBase64Url,
    }), human.privateKey);

  // Plain-English rendering
  const descMonth = describeMandate(rootMandate);
  assert.ok(descMonth.includes("up to €200 per month, resets on the 1st"), `Unexpected description: ${descMonth}`);

  const descWeek = describeMandate({
    ...rootMandate.payload,
    policy: { recurringBudget: { amount: "50", currency: "USD", period: "week" } },
  });
  assert.ok(descWeek.includes("up to $50 per week, resets on Mondays"), `Unexpected description: ${descWeek}`);

  const descDay = describeMandate({
    ...rootMandate.payload,
    policy: { recurringBudget: { amount: "20", currency: "GBP", period: "day" } },
  });
  assert.ok(descDay.includes("up to £20 per day, resets daily at 00:00 UTC"), `Unexpected description: ${descDay}`);

  // Child attempting to exceed parent recurring cap must fail
  await assert.rejects(
    () =>
      issueSubMandate(
        {
          parent: rootMandate,
          delegatePublicKey: subAgent.publicKeyBase64Url,
          scopes: ["orders:pay"],
          allowedTargets: ["mcp://shop"],
          currency: "EUR",
          iat: now,
          nbf: now,
          exp: now + 86400,
          policy: { recurringBudget: { amount: "250", currency: "EUR", period: "month" } },
        },
        rootAgent.privateKey,
      ),
    /exceeds parent/,
  );

  // Child omitting recurringBudget inherits parent's 200 EUR/month cap (cannot drop it)
  const subDropped = await issueSubMandate(
    {
      parent: rootMandate,
      delegatePublicKey: subAgent.publicKeyBase64Url,
      scopes: ["orders:pay"],
      allowedTargets: ["mcp://shop"],
      currency: "EUR",
      iat: now,
      nbf: now,
      exp: now + 86400,
    },
    rootAgent.privateKey,
  );

  const store = new InMemoryMandateStore();
  const reqOver = await signAgentRequest(
    {
      method: "MCP_TOOL",
      target: "mcp://shop",
      action: "orders:pay",
      amount: 210,
      currency: "EUR",
      mandateJti: subDropped.payload.jti,
      timestamp: now,
    },
    subAgent.privateKey,
    subAgent.publicKeyBase64Url,
  );
  const resOver = await verifyDelegationChain({
    rootMandate,
    subMandates: [subDropped],
    agentRequest: reqOver,
    store,
    now,
    expectedAudience: AUD,
    trustedHumanKeys: { "user:alice": human.publicKeyBase64Url },
  });
  assert.equal(resOver.valid, false);
  assert.equal(resOver.errorCode, "RECURRING_BUDGET_EXCEEDED");
});

test("v0.5.0 FX: signFxRateTable (EdDSA & ES256), verifyFxRateTable, and exact bigint ceiling convertAmount", async () => {
  const edIssuer = await generateVerifierKeyPair();
  const esIssuer = await generateHumanKeyPair();
  const now = 1_770_000_000;

  const edTable = await signFxRateTable(
    {
      base: "EUR",
      rates: { USD: "1.10", GBP: "0.85", JPY: "160.5" },
      issuedAt: now - 30,
      expiresAt: now + 300,
      issuer: "https://fx.ecb.example",
      kid: "fx-2026-01",
    },
    edIssuer.privateKey,
    "EdDSA",
  );

  const vEd = await verifyFxRateTable(edTable, {
    trustedFxIssuers: {
      "https://fx.ecb.example": { "fx-2026-01": edIssuer.publicKeyBase64Url },
    },
    now,
    maxRateAgeSeconds: 60,
  });
  assert.equal(vEd.valid, true);

  // ES256 signed FX table
  const esTable = await signFxRateTable(
    {
      base: "USD",
      rates: { EUR: "0.91" },
      issuedAt: now,
      expiresAt: now + 600,
      issuer: "https://fx.es256.example",
      kid: "k1",
    },
    esIssuer.privateKey,
    "ES256",
  );
  const vEs = await verifyFxRateTable(esTable, {
    trustedFxIssuers: { "https://fx.es256.example": esIssuer.publicKeyBase64Url },
    now,
  });
  assert.equal(vEs.valid, true);

  // Reject expired, stale, untrusted, tampered
  const vExpired = await verifyFxRateTable(edTable, {
    trustedFxIssuers: { "https://fx.ecb.example": edIssuer.publicKeyBase64Url },
    now: now + 301,
  });
  assert.equal(vExpired.valid, false);

  const vStale = await verifyFxRateTable(edTable, {
    trustedFxIssuers: { "https://fx.ecb.example": edIssuer.publicKeyBase64Url },
    now,
    maxRateAgeSeconds: 10,
  });
  assert.equal(vStale.valid, false);

  const tampered = { ...edTable, rates: { ...edTable.rates, USD: "9.99" } };
  const vTampered = await verifyFxRateTable(tampered, {
    trustedFxIssuers: { "https://fx.ecb.example": edIssuer.publicKeyBase64Url },
    now,
  });
  assert.equal(vTampered.valid, false);

  // Exact ceiling rounding: 100 USD -> EUR at 1 EUR = 1.10 USD => 90.909090909... -> 90.909091 EUR
  const convCeil = convertAmount("100", "USD", "EUR", edTable);
  assert.equal(convCeil.amount, "90.909091");
  assert.equal(convCeil.minorUnits, 90_909_091n);

  // Exact division: 110 USD -> EUR at 1.10 => exactly 100 EUR (no spurious +1)
  const convExact = convertAmount("110", "USD", "EUR", edTable);
  assert.equal(convExact.amount, "100");
  assert.equal(convExact.minorUnits, 100_000_000n);

  // Cross-currency triangulation: 85 GBP -> USD via base EUR (85 / 0.85 = 100 EUR = 110 USD)
  const convCross = convertAmount("85", "GBP", "USD", edTable);
  assert.equal(convCross.amount, "110");
  assert.equal(convCross.minorUnits, 110_000_000n);
});

test("v0.5.0 FX: verifyAgentRequest enforces cross-currency limits, FX_RATE_UNAVAILABLE, and allowedCurrencies", async () => {
  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const fxIssuer = await generateVerifierKeyPair();
  const now = 1_770_000_000;

  const fxTable = await signFxRateTable(
    {
      base: "EUR",
      rates: { USD: "1.10", GBP: "0.85" },
      issuedAt: now - 10,
      expiresAt: now + 300,
      issuer: "https://fx.example",
      kid: "k1",
    },
    fxIssuer.privateKey,
  );

  const mandate = await signMandate(createMandate({
      iss: "https://wallet.example",
      sub: "user:alice",
      aud: AUD,
      agentPublicKey: agent.publicKeyBase64Url,
      scopes: ["payments:create"],
      allowedTargets: ["mcp://stripe/charge"],
      maxAmount: 100,
      currency: "EUR",
      iat: now - 60,
      exp: now + 3600,
      policy: {
        fx: {
          allowedCurrencies: ["EUR", "USD"],
          maxRateAgeSeconds: 120,
        },
        recurringBudget: {
          amount: "100",
          currency: "EUR",
          period: "day",
        },
      },
          humanPublicKey: human.publicKeyBase64Url,
    }), human.privateKey);

  const store = new InMemoryMandateStore();

  // 1. Without FX table -> FX_RATE_UNAVAILABLE
  const usdReq1 = await signAgentRequest(
    {
      method: "MCP_TOOL",
      target: "mcp://stripe/charge",
      action: "payments:create",
      amount: 55,
      currency: "USD",
      mandateJti: mandate.payload.jti,
      timestamp: now,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const noFxRes = await verifyAgentRequest({
    mandate,
    agentRequest: usdReq1,
    store,
    now,
    expectedAudience: AUD,
    trustedHumanKeys: { "user:alice": human.publicKeyBase64Url },
  });
  assert.equal(noFxRes.valid, false);
  assert.equal(noFxRes.errorCode, "FX_RATE_UNAVAILABLE");

  // 2. Disallowed currency (GBP not in allowedCurrencies) -> CURRENCY_MISMATCH
  const gbpReq = await signAgentRequest(
    {
      method: "MCP_TOOL",
      target: "mcp://stripe/charge",
      action: "payments:create",
      amount: 10,
      currency: "GBP",
      mandateJti: mandate.payload.jti,
      timestamp: now,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const badCcyRes = await verifyAgentRequest({
    mandate,
    agentRequest: gbpReq,
    store,
    now,
    expectedAudience: AUD,
    trustedHumanKeys: { "user:alice": human.publicKeyBase64Url },
    fxRateTable: fxTable,
    trustedFxIssuers: { "https://fx.example": fxIssuer.publicKeyBase64Url },
  });
  assert.equal(badCcyRes.valid, false);
  assert.equal(badCcyRes.errorCode, "CURRENCY_MISMATCH");

  // 3. Valid 55 USD -> converts to exact 50 EUR -> ALLOW, remainingBudget = 50 EUR
  const okRes = await verifyAgentRequest({
    mandate,
    agentRequest: usdReq1,
    store,
    now,
    expectedAudience: AUD,
    trustedHumanKeys: { "user:alice": human.publicKeyBase64Url },
    fxRateTable: fxTable,
    trustedFxIssuers: { "https://fx.example": fxIssuer.publicKeyBase64Url },
  });
  assert.equal(okRes.valid, true);
  assert.equal(okRes.usage?.spent, 50);
  assert.equal(okRes.remainingBudget, 50);

  // 4. Next 66 USD -> converts to 60 EUR (50 + 60 = 110 > 100 EUR) -> AMOUNT_EXCEEDED
  const usdReq2 = await signAgentRequest(
    {
      method: "MCP_TOOL",
      target: "mcp://stripe/charge",
      action: "payments:create",
      amount: 66,
      currency: "USD",
      mandateJti: mandate.payload.jti,
      timestamp: now + 5,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const overRes = await verifyAgentRequest({
    mandate,
    agentRequest: usdReq2,
    store,
    now: now + 5,
    expectedAudience: AUD,
    trustedHumanKeys: { "user:alice": human.publicKeyBase64Url },
    fxRateTable: fxTable,
    trustedFxIssuers: { "https://fx.example": fxIssuer.publicKeyBase64Url },
  });
  assert.equal(overRes.valid, false);
  assert.equal(overRes.errorCode, "AMOUNT_EXCEEDED");
});
