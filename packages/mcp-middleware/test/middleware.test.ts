import test from "node:test";

const ISS = "https://vault.mandate.example";
const AUD = "https://api.merchant.example";
import assert from "node:assert/strict";
import {
  InMemoryMandateStore,
  MANDATE_HEADERS,
  createMandate,
  decodeReceiptHeader,
  encodeMandateHeaders,
  encodeMcpMandateMeta,
  generateAgentKeyPair,
  generateHumanKeyPair,
  generateVerifierKeyPair,
  signAgentRequest,
  signMandate,
  signCredentialBinding,
  attachCredentialBinding,
  verifyExecutionReceipt,
} from "@mandate-protocol/sdk";
import {
  MandateGuardError,
  createExpressMandateMiddleware,
  createFetchMandateMiddleware,
  withMandateGuard,
  type ExpressLikeRequest,
  type ExpressLikeResponse,
} from "../src/index.js";

test("withMandateGuard allows valid MCP tool call, strips _mandate, and enforces €25 vs €20 block", async () => {
  const [human, agent, verifier] = await Promise.all([
    generateHumanKeyPair(),
    generateAgentKeyPair(),
    generateVerifierKeyPair(),
  ]);
  const store = new InMemoryMandateStore();

  const mandatePayload = createMandate({
    sub: "human:daniel",
    iss: ISS,
    aud: AUD,
    humanPublicKey: human.publicKeyBase64Url,
    agentPublicKey: agent.publicKeyBase64Url,
    scopes: ["payments:create"],
    maxAmount: 20,
    currency: "EUR",
    allowedTargets: ["mcp://billing/charge"],
  });
  const trustedHumanKeys = { "human:daniel": human.publicKeyBase64Url };
  const mandate = await signMandate(mandatePayload, human.privateKey);

  let observedArgs: Record<string, unknown> | undefined;
  const chargeTool = withMandateGuard(
    async (args: { amount: number; currency: string; merchant: string }, extra) => {
      observedArgs = args;
      return {
        charged: args.amount,
        remainingBudget: extra.mandateContext.remainingBudget,
        receiptId: extra.mandateContext.receipt?.payload.receiptId,
      };
    },
    {
      requiredScope: "payments:create",
      target: "mcp://billing/charge",
      store,
      trustedHumanKeys,
      expectedAudience: AUD,
      verifierKeyPair: verifier,
      extractAmount: (a) => a.amount,
      extractCurrency: (a) => a.currency,
    },
  );

  // 1. Missing mandate throws MandateGuardError(MANDATE_MISSING)
  await assert.rejects(
    () => chargeTool({ amount: 10, currency: "EUR", merchant: "Acme" }),
    (err: unknown) => err instanceof MandateGuardError && err.code === "MANDATE_MISSING",
  );

  // 2. Valid €15 call via _meta succeeds
  const req15 = await signAgentRequest(
    {
      method: "MCP_TOOL",
      target: "mcp://billing/charge",
      action: "payments:create",
      amount: 15,
      currency: "EUR",
      mandateJti: mandatePayload.jti,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const res15 = await chargeTool(
    { amount: 15, currency: "EUR", merchant: "Acme", _mandate: { mandate, agentRequest: req15 } },
  );
  assert.equal((res15 as { charged: number }).charged, 15);
  assert.equal((res15 as { remainingBudget: number }).remainingBudget, 5);
  assert.equal("_mandate" in (observedArgs ?? {}), false);

  // 3. Over-limit €25 call fails with AMOUNT_EXCEEDED and includes signed DENY receipt
  const req25 = await signAgentRequest(
    {
      method: "MCP_TOOL",
      target: "mcp://billing/charge",
      action: "payments:create",
      amount: 25,
      currency: "EUR",
      mandateJti: mandatePayload.jti,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  await assert.rejects(
    () => chargeTool({ amount: 25, currency: "EUR", merchant: "Acme" }, encodeMcpMandateMeta(mandate, req25)),
    (err: unknown) =>
      err instanceof MandateGuardError &&
      err.code === "AMOUNT_EXCEEDED" &&
      err.receipt?.payload.decision === "DENY",
  );

  // 4. Argument mismatch attack: agent signs €1 but passes amount: 500 in tool args -> blocked!
  const reqTrick = await signAgentRequest(
    {
      method: "MCP_TOOL",
      target: "mcp://billing/charge",
      action: "payments:create",
      amount: 1,
      currency: "EUR",
      mandateJti: mandatePayload.jti,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  await assert.rejects(
    () => chargeTool({ amount: 500, currency: "EUR", merchant: "Acme" }, encodeMcpMandateMeta(mandate, reqTrick)),
    (err: unknown) => err instanceof MandateGuardError && err.code === "AMOUNT_EXCEEDED",
  );

  // 5. Instant revocation + returnMcpError mode
  store.revoke(mandatePayload.jti, "Emergency stop");
  const softTool = withMandateGuard(async () => ({ ok: true }), {
    requiredScope: "payments:create",
    target: "mcp://billing/charge",
    store,
    trustedHumanKeys,
    expectedAudience: AUD,
    verifierKeyPair: verifier,
    returnMcpError: true,
  });
  const reqAfterRevoke = await signAgentRequest(
    {
      method: "MCP_TOOL",
      target: "mcp://billing/charge",
      action: "payments:create",
      amount: 1,
      currency: "EUR",
      mandateJti: mandatePayload.jti,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  const softRes = await softTool({}, encodeMcpMandateMeta(mandate, reqAfterRevoke));
  assert.equal("isError" in softRes && softRes.isError, true);
  if ("isError" in softRes) {
    assert.equal(softRes._meta.errorCode, "MANDATE_REVOKED");
    assert.ok(softRes._meta.receipt);
    assert.equal(await verifyExecutionReceipt(softRes._meta.receipt, verifier.publicKeyBase64Url), true);
  }
});

test("createFetchMandateMiddleware enforces headers and attaches X-Mandate-Receipt", async () => {
  const [human, agent, verifier] = await Promise.all([
    generateHumanKeyPair(),
    generateAgentKeyPair(),
    generateVerifierKeyPair(),
  ]);
  const store = new InMemoryMandateStore();
  const middleware = createFetchMandateMiddleware({
    requiredScope: "orders:create",
    store,
    trustedHumanKeys: { "human:fetch-user": human.publicKeyBase64Url },
    expectedAudience: AUD,
    verifierKeyPair: verifier,
  });

  const payload = createMandate({
    sub: "human:fetch-user",
    iss: ISS,
    aud: AUD,
    humanPublicKey: human.publicKeyBase64Url,
    agentPublicKey: agent.publicKeyBase64Url,
    scopes: ["orders:create"],
    allowedTargets: ["https://api.store.example/v1/orders"],
  });
  const mandate = await signMandate(payload, human.privateKey);
  const agentReq = await signAgentRequest(
    {
      method: "POST",
      target: "https://api.store.example/v1/orders",
      action: "orders:create",
      mandateJti: payload.jti,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );

  // Valid request
  const okReq = new Request("https://api.store.example/v1/orders", {
    method: "POST",
    headers: encodeMandateHeaders(mandate, agentReq),
  });
  const okRes = await middleware(okReq, async (_req, ctx) => {
    return new Response(JSON.stringify({ sub: ctx.mandate.payload.sub }), { status: 201 });
  });
  assert.equal(okRes.status, 201);
  const receiptHeader = okRes.headers.get(MANDATE_HEADERS.RECEIPT);
  assert.ok(receiptHeader);
  const decodedReceipt = decodeReceiptHeader(receiptHeader);
  assert.ok(decodedReceipt);
  assert.equal(decodedReceipt.payload.decision, "ALLOW");
  assert.equal(await verifyExecutionReceipt(decodedReceipt, verifier.publicKeyBase64Url), true);

  // Missing headers -> 401 with MANDATE_MISSING + DENY receipt
  const missingReq = new Request("https://api.store.example/v1/orders", { method: "POST" });
  const missingRes = await middleware(missingReq, async () => new Response("should not run"));
  assert.equal(missingRes.status, 401);
  const missingBody = (await missingRes.json()) as { error: { code: string } };
  assert.equal(missingBody.error.code, "MANDATE_MISSING");
});

test("createExpressMandateMiddleware verifies and populates req.mandateContext", async () => {
  const [human, agent, verifier] = await Promise.all([
    generateHumanKeyPair(),
    generateAgentKeyPair(),
    generateVerifierKeyPair(),
  ]);
  const store = new InMemoryMandateStore();
  const mw = createExpressMandateMiddleware({
    requiredScope: "crm:read",
    target: "https://api.crm.example/leads",
    store,
    trustedHumanKeys: { "human:express-user": human.publicKeyBase64Url },
    expectedAudience: AUD,
    verifierKeyPair: verifier,
  });

  const payload = createMandate({
    sub: "human:express-user",
    iss: ISS,
    aud: AUD,
    humanPublicKey: human.publicKeyBase64Url,
    agentPublicKey: agent.publicKeyBase64Url,
    scopes: ["crm:read"],
    allowedTargets: ["https://api.crm.example/leads"],
  });
  const mandate = await signMandate(payload, human.privateKey);
  const agentReq = await signAgentRequest(
    {
      method: "GET",
      target: "https://api.crm.example/leads",
      action: "crm:read",
      mandateJti: payload.jti,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );

  const req: ExpressLikeRequest = {
    method: "GET",
    url: "/leads",
    headers: encodeMandateHeaders(mandate, agentReq),
  };
  const setHeaders: Record<string, string> = {};
  let nextCalled = false;
  let statusCode = 200;
  let jsonBody: unknown;
  const res: ExpressLikeResponse = {
    status(code) {
      statusCode = code;
      return this;
    },
    setHeader(name, value) {
      setHeaders[name.toLowerCase()] = value;
    },
    json(body) {
      jsonBody = body;
    },
  };

  await mw(req, res, () => {
    nextCalled = true;
  });
  assert.equal(nextCalled, true);
  assert.equal(statusCode, 200);
  assert.equal(jsonBody, undefined);
  assert.equal(req.mandateContext?.mandate.payload.sub, "human:express-user");
  assert.ok(setHeaders[MANDATE_HEADERS.RECEIPT]);
});

// ---------------------------------------------------------------------------
// Security regression tests (THREAT_MODEL.md §8 audit fixes)
// ---------------------------------------------------------------------------

async function mwFixture() {
  const [human, agent, issuer] = await Promise.all([
    generateHumanKeyPair(),
    generateAgentKeyPair(),
    generateVerifierKeyPair(),
  ]);
  const payload = createMandate({
    sub: "human:mw-sec",
    iss: ISS,
    aud: AUD,
    humanPublicKey: human.publicKeyBase64Url,
    agentPublicKey: agent.publicKeyBase64Url,
    scopes: ["payments:create"],
    maxAmount: 20,
    currency: "EUR",
    allowedTargets: ["mcp://billing/charge"],
  });
  const agentRequest = await signAgentRequest(
    {
      method: "MCP_TOOL",
      target: "mcp://billing/charge",
      action: "payments:create",
      amount: 5,
      currency: "EUR",
      mandateJti: payload.jti,
    },
    agent.privateKey,
    agent.publicKeyBase64Url,
  );
  return { human, agent, issuer, payload, agentRequest };
}

function guardWith(options: Record<string, unknown>) {
  return withMandateGuard(async () => ({ ok: true }), {
    requiredScope: "payments:create",
    target: "mcp://billing/charge",
    store: new InMemoryMandateStore(),
    returnMcpError: true,
    ...(options as object),
  } as unknown as Parameters<typeof withMandateGuard>[1]);
}

test("SECURITY (MCP guard): forged self-signed mandate, wildcards, audience mismatch, unreachable revocation", async () => {
  const f = await mwFixture();
  const victim = await generateHumanKeyPair();
  const args = { amount: 5, currency: "EUR" };

  // 1. Forged: attacker key embedded, victim key pinned
  const forged = await signMandate(f.payload, f.human.privateKey);
  const forgedRes = await guardWith({
    expectedAudience: AUD,
    trustedHumanKeys: { "human:mw-sec": victim.publicKeyBase64Url },
  })({ ...args, _mandate: { mandate: forged, agentRequest: f.agentRequest } });
  assert.equal("isError" in forgedRes && forgedRes._meta.errorCode, "UNTRUSTED_HUMAN_KEY");

  // 1b. No trust anchors configured at all
  const noTrust = await guardWith({ expectedAudience: AUD })(
    { ...args, _mandate: { mandate: forged, agentRequest: f.agentRequest } },
  );
  assert.equal("isError" in noTrust && noTrust._meta.errorCode, "UNTRUSTED_HUMAN_KEY");

  // 1c. Issuer-signed binding accepted through the guard
  const binding = await signCredentialBinding(
    { iss: ISS, sub: "human:mw-sec", humanPublicKey: f.human.publicKeyBase64Url },
    f.issuer.privateKey,
  );
  const bound = attachCredentialBinding(forged, binding);
  const boundRes = await guardWith({
    expectedAudience: AUD,
    trustedIssuers: { [ISS]: f.issuer.publicKeyBase64Url },
  })({ ...args, _mandate: { mandate: bound, agentRequest: f.agentRequest } });
  assert.equal("ok" in boundRes && boundRes.ok, true);

  const trust = { expectedAudience: AUD, trustedHumanKeys: { "human:mw-sec": f.human.publicKeyBase64Url } };

  // 2. Wildcard target crafted outside createMandate
  const wild = await signMandate({ ...f.payload, allowedTargets: ["*"] }, f.human.privateKey);
  const wildRes = await guardWith(trust)({ ...args, _mandate: { mandate: wild, agentRequest: f.agentRequest } });
  assert.equal("isError" in wildRes && wildRes._meta.errorCode, "INVALID_MANDATE");

  // 3. Audience mismatch
  const otherAud = await signMandate({ ...f.payload, aud: "mcp://other-server" }, f.human.privateKey);
  const audRes = await guardWith(trust)({ ...args, _mandate: { mandate: otherAud, agentRequest: f.agentRequest } });
  assert.equal("isError" in audRes && audRes._meta.errorCode, "AUDIENCE_MISMATCH");

  // 4. Unreachable revocation -> fail closed, surfaced as MCP error
  const withRevUrl = await signMandate(
    { ...f.payload, revocationUrl: "https://vault.mandate.example/v1/revocation" },
    f.human.privateKey,
  );
  const revRes = await guardWith({
    ...trust,
    checkRemoteRevocation: async () => {
      throw new Error("revocation service unreachable");
    },
  })({ ...args, _mandate: { mandate: withRevUrl, agentRequest: f.agentRequest } });
  assert.equal("isError" in revRes && revRes._meta.errorCode, "REVOCATION_UNAVAILABLE");
});

test("SECURITY (fetch middleware): forged key -> 401, audience mismatch -> 403, revocation down -> 503", async () => {
  const f = await mwFixture();
  const victim = await generateHumanKeyPair();
  const mandate = await signMandate(f.payload, f.human.privateKey);
  const url = "https://api.store.example/mcp/billing/charge";

  const call = async (mw: ReturnType<typeof createFetchMandateMiddleware>, m = mandate) =>
    mw(new Request(url, { method: "POST", headers: encodeMandateHeaders(m, f.agentRequest) }), async () =>
      new Response("ok"),
    );

  const forgedMw = createFetchMandateMiddleware({
    requiredScope: "payments:create",
    target: "mcp://billing/charge",
    store: new InMemoryMandateStore(),
    expectedAudience: AUD,
    trustedHumanKeys: { "human:mw-sec": victim.publicKeyBase64Url },
  });
  const forgedRes = await call(forgedMw);
  assert.equal(forgedRes.status, 401);
  assert.equal(((await forgedRes.json()) as { error: { code: string } }).error.code, "UNTRUSTED_HUMAN_KEY");

  const okMw = createFetchMandateMiddleware({
    requiredScope: "payments:create",
    target: "mcp://billing/charge",
    store: new InMemoryMandateStore(),
    expectedAudience: AUD,
    trustedHumanKeys: { "human:mw-sec": f.human.publicKeyBase64Url },
  });
  assert.equal((await call(okMw)).status, 200);

  const wrongAudMw = createFetchMandateMiddleware({
    requiredScope: "payments:create",
    target: "mcp://billing/charge",
    store: new InMemoryMandateStore(),
    expectedAudience: "mcp://another-audience",
    trustedHumanKeys: { "human:mw-sec": f.human.publicKeyBase64Url },
  });
  const audRes = await call(wrongAudMw);
  assert.equal(audRes.status, 403);
  assert.equal(((await audRes.json()) as { error: { code: string } }).error.code, "AUDIENCE_MISMATCH");

  const wild = await signMandate({ ...f.payload, scopes: ["payments:*"] }, f.human.privateKey);
  const wildRes = await call(okMw, wild);
  assert.equal(wildRes.status, 400);
  assert.equal(((await wildRes.json()) as { error: { code: string } }).error.code, "INVALID_MANDATE");

  const downMw = createFetchMandateMiddleware({
    requiredScope: "payments:create",
    target: "mcp://billing/charge",
    store: new InMemoryMandateStore(),
    expectedAudience: AUD,
    trustedHumanKeys: { "human:mw-sec": f.human.publicKeyBase64Url },
    checkRemoteRevocation: async () => {
      throw new Error("timeout");
    },
  });
  const downRes = await call(downMw);
  assert.equal(downRes.status, 503);
  assert.equal(((await downRes.json()) as { error: { code: string } }).error.code, "REVOCATION_UNAVAILABLE");
});
