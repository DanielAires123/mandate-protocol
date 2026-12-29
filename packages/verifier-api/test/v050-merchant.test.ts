import assert from "node:assert/strict";
import test from "node:test";
import {
  createMandate,
  signMandate,
  generateAgentKeyPair,
  generateHumanKeyPair,
  generateVerifierKeyPair,
  signAgentRequest,
  signFxRateTable,
} from "@mandate-protocol/sdk";
import { createVerifierApp, startVerifierServer } from "../src/index.js";

const AUD = "https://merchant.example";

test("v0.5.0 Merchant API: Bearer API key auth (constant-time) and dev mode when unset", async () => {
  const authedApp = createVerifierApp({
    audience: AUD,
    merchantApiKey: "super-secret-merchant-key-v050",
  });

  // Missing Authorization header -> 401
  const noAuth = await authedApp.fetch(new Request("http://localhost/v1/merchant/stats"));
  assert.equal(noAuth.status, 401);

  // Wrong Bearer token -> 401
  const badAuth = await authedApp.fetch(
    new Request("http://localhost/v1/merchant/receipts", {
      headers: { authorization: "Bearer wrong-key" },
    }),
  );
  assert.equal(badAuth.status, 401);

  // Non-Bearer scheme -> 401
  const basicAuth = await authedApp.fetch(
    new Request("http://localhost/v1/merchant/events", {
      headers: { authorization: "Basic dXNlcjpwYXNz" },
    }),
  );
  assert.equal(basicAuth.status, 401);

  // Valid Bearer token -> 200
  const okAuth = await authedApp.fetch(
    new Request("http://localhost/v1/merchant/stats", {
      headers: { authorization: "Bearer super-secret-merchant-key-v050" },
    }),
  );
  assert.equal(okAuth.status, 200);

  // Dev mode (merchantApiKey unset) -> open 200
  const devApp = createVerifierApp({ audience: AUD });
  const devRes = await devApp.fetch(new Request("http://localhost/v1/merchant/stats"));
  assert.equal(devRes.status, 200);
});

test("v0.5.0 Merchant API: /v1/merchant/receipts pagination/filters, /v1/merchant/stats, and HTTP 402/503 mappings", async () => {
  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();
  const fxIssuer = await generateVerifierKeyPair();
  const now = Math.floor(Date.now() / 1000);

  const fxTable = await signFxRateTable(
    {
      base: "EUR",
      rates: { USD: "1.10" },
      issuedAt: now - 10,
      expiresAt: now + 600,
      issuer: "https://fx.example",
      kid: "k1",
    },
    fxIssuer.privateKey,
  );

  const app = createVerifierApp({
    audience: AUD,
    trustedHumanKeys: { "user:alice": human.publicKeyBase64Url },
    trustedFxIssuers: { "https://fx.example": fxIssuer.publicKeyBase64Url },
    merchantApiKey: "merchant-key-123",
  });

  const mandate = await signMandate(createMandate({
      iss: "https://wallet.example",
      sub: "user:alice",
      aud: AUD,
      agentPublicKey: agent.publicKeyBase64Url,
      scopes: ["orders:pay"],
      allowedTargets: ["mcp://shop/checkout"],
      currency: "EUR",
      policy: {
        recurringBudget: { amount: "100", currency: "EUR", period: "month" },
        fx: { allowedCurrencies: ["EUR", "USD"] },
      },
          humanPublicKey: human.publicKeyBase64Url,
    }), human.privateKey);

  const authHeaders = {
    "content-type": "application/json",
    authorization: "Bearer merchant-key-123",
  };

  // 1. ALLOW 40 EUR
  const req1 = await signAgentRequest(
    { method: "MCP_TOOL", target: "mcp://shop/checkout", action: "orders:pay", amount: 40, currency: "EUR", mandateJti: mandate.payload.jti },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const v1 = await app.fetch(
    new Request("http://localhost/v1/verify", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ mandate, agentRequest: req1 }),
    }),
  );
  assert.equal(v1.status, 200);

  // 2. ALLOW 55 USD (converts to 50 EUR using signed fxTable -> total 90 EUR)
  const req2 = await signAgentRequest(
    { method: "MCP_TOOL", target: "mcp://shop/checkout", action: "orders:pay", amount: 55, currency: "USD", mandateJti: mandate.payload.jti },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const v2 = await app.fetch(
    new Request("http://localhost/v1/verify", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ mandate, agentRequest: req2, fxRateTable: fxTable }),
    }),
  );
  assert.equal(v2.status, 200);

  // 3. DENY 20 EUR -> RECURRING_BUDGET_EXCEEDED (HTTP 402)
  const req3 = await signAgentRequest(
    { method: "MCP_TOOL", target: "mcp://shop/checkout", action: "orders:pay", amount: 20, currency: "EUR", mandateJti: mandate.payload.jti },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const v3 = await app.fetch(
    new Request("http://localhost/v1/verify", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ mandate, agentRequest: req3 }),
    }),
  );
  assert.equal(v3.status, 402);
  const v3Body = (await v3.json()) as { errorCode: string };
  assert.equal(v3Body.errorCode, "RECURRING_BUDGET_EXCEEDED");

  // 4. DENY 5 USD without FX table -> FX_RATE_UNAVAILABLE (HTTP 503)
  const req4 = await signAgentRequest(
    { method: "MCP_TOOL", target: "mcp://shop/checkout", action: "orders:pay", amount: 5, currency: "USD", mandateJti: mandate.payload.jti },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const v4 = await app.fetch(
    new Request("http://localhost/v1/verify", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ mandate, agentRequest: req4 }),
    }),
  );
  assert.equal(v4.status, 503);
  const v4Body = (await v4.json()) as { errorCode: string };
  assert.equal(v4Body.errorCode, "FX_RATE_UNAVAILABLE");

  // Check /v1/merchant/receipts with pagination & filters
  const page1Res = await app.fetch(
    new Request(`http://localhost/v1/merchant/receipts?audience=${encodeURIComponent(AUD)}&limit=2&offset=0`, {
      headers: authHeaders,
    }),
  );
  assert.equal(page1Res.status, 200);
  const page1 = (await page1Res.json()) as {
    count: number;
    total: number;
    hasMore: boolean;
    nextOffset?: number;
    receipts: Array<{ index: number; audience: string; receipt: { payload: { decision: string } } }>;
  };
  assert.equal(page1.total, 4);
  assert.equal(page1.count, 2);
  assert.equal(page1.hasMore, true);
  assert.equal(page1.nextOffset, 2);
  assert.equal(page1.receipts[0]?.audience, AUD);

  const deniedOnlyRes = await app.fetch(
    new Request(`http://localhost/v1/merchant/receipts?decision=DENY&since=${now - 60}`, {
      headers: authHeaders,
    }),
  );
  const deniedOnly = (await deniedOnlyRes.json()) as { count: number; total: number };
  assert.equal(deniedOnly.total, 2);
  assert.equal(deniedOnly.count, 2);

  // Check /v1/merchant/stats
  const statsRes = await app.fetch(
    new Request(`http://localhost/v1/merchant/stats?audience=${encodeURIComponent(AUD)}`, {
      headers: authHeaders,
    }),
  );
  assert.equal(statsRes.status, 200);
  const stats = (await statsRes.json()) as {
    total: number;
    allowed: number;
    denied: number;
    denialReasons: Record<string, number>;
    totalAllowedSpend: Record<string, string>;
  };
  assert.equal(stats.total, 4);
  assert.equal(stats.allowed, 2);
  assert.equal(stats.denied, 2);
  assert.equal(stats.denialReasons["RECURRING_BUDGET_EXCEEDED"], 1);
  assert.equal(stats.denialReasons["FX_RATE_UNAVAILABLE"], 1);
  assert.equal(stats.totalAllowedSpend["EUR"], "40");
  assert.equal(stats.totalAllowedSpend["USD"], "55");
});

test("v0.5.0 Merchant API: /v1/merchant/events streams live SSE receipt and revocation events over HTTP", async () => {
  const human = await generateHumanKeyPair();
  const agent = await generateAgentKeyPair();

  const running = await startVerifierServer({
    port: 0,
    audience: AUD,
    trustedHumanKeys: { "user:alice": human.publicKeyBase64Url },
    merchantApiKey: "sse-key",
  });

  try {
    const controller = new AbortController();
    const sseRes = await fetch(`${running.baseUrl}/v1/merchant/events?audience=${encodeURIComponent(AUD)}`, {
      headers: { authorization: "Bearer sse-key" },
      signal: controller.signal,
    });
    assert.equal(sseRes.status, 200);
    assert.ok(sseRes.headers.get("content-type")?.includes("text/event-stream"));
    assert.ok(sseRes.body);

    const reader = sseRes.body.getReader();
    const decoder = new TextDecoder();

    const readUntil = async (needle: string): Promise<string> => {
      let buf = "";
      while (!buf.includes(needle)) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
      }
      return buf;
    };

    // 1. Initial connected event
    const initChunk = await readUntil("event: connected");
    assert.ok(initChunk.includes("event: connected"));

    // 2. Trigger a /v1/verify -> should stream event: receipt
    const mandate = await signMandate(createMandate({
        iss: "https://wallet.example",
        sub: "user:alice",
        aud: AUD,
        agentPublicKey: agent.publicKeyBase64Url,
        scopes: ["orders:pay"],
        allowedTargets: ["mcp://shop/checkout"],
        maxAmount: 100,
        currency: "EUR",
            humanPublicKey: human.publicKeyBase64Url,
    }), human.privateKey);
    const req = await signAgentRequest(
      { method: "MCP_TOOL", target: "mcp://shop/checkout", action: "orders:pay", amount: 15, currency: "EUR", mandateJti: mandate.payload.jti },
      agent.privateKey,
      agent.publicKeyBase64Url,
    );
    const verifyRes = await fetch(`${running.baseUrl}/v1/verify`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ mandate, agentRequest: req }),
    });
    assert.equal(verifyRes.status, 200);

    const receiptChunk = await readUntil("event: receipt");
    assert.ok(receiptChunk.includes("event: receipt"));
    assert.ok(receiptChunk.includes(mandate.payload.jti));

    // 3. Trigger /v1/revoke -> should stream event: revocation
    const revokeRes = await fetch(`${running.baseUrl}/v1/revoke`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jti: mandate.payload.jti, reason: "user_kill_switch" }),
    });
    assert.equal(revokeRes.status, 200);

    const revokeChunk = await readUntil("event: revocation");
    assert.ok(revokeChunk.includes("event: revocation"));
    assert.ok(revokeChunk.includes("user_kill_switch"));

    controller.abort();
    await reader.cancel().catch(() => {});
  } finally {
    await running.close();
  }
});
