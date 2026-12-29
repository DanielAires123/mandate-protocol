import test from "node:test";
import assert from "node:assert/strict";
import {
  InMemoryMandateStore,
  MCP_MANDATE_META_KEY,
  computeIntentHash,
  createMandate,
  generateAgentKeyPair,
  generateHumanKeyPair,
  generateVerifierKeyPair,
  signMandate,
} from "@mandate-protocol/sdk";
import {
  createMandatedToolCaller,
  handleOpenAIToolCalls,
  mandateAnthropicTools,
  mandateLangChainTool,
  mandateMcpTool,
  mandateOpenAITool,
  type AdapterGuardOptions,
  type MandateDenialPayload,
  type OpenAIChatToolCall,
  type OpenAIResponsesFunctionCall,
} from "../src/index.js";

const AUDIENCE = "https://tools.travel.example";
const SCOPE = "travel:book";
const TARGET = "mcp://travel/book_flight";
const FIXED_NOW = 1_800_000_000;

async function setupFixture(opts?: {
  maxAmount?: number;
  stepUpThreshold?: number;
  pinIntentParams?: Record<string, unknown>;
}) {
  const humanKeys = await generateHumanKeyPair();
  const agentKeys = await generateAgentKeyPair();
  const verifierKeys = await generateVerifierKeyPair();
  const store = new InMemoryMandateStore();

  const pinnedIntentHash = opts?.pinIntentParams
    ? await computeIntentHash({
        action: SCOPE,
        target: TARGET,
        params: opts.pinIntentParams,
      })
    : undefined;

  const payload = createMandate({
    sub: "user:daniel@example.com",
    iss: "https://consent.example",
    aud: AUDIENCE,
    humanPublicKey: humanKeys.publicKeyBase64Url,
    agentPublicKey: agentKeys.publicKeyBase64Url,
    scopes: [SCOPE],
    allowedTargets: [TARGET],
    maxAmount: opts?.maxAmount ?? 250,
    currency: "EUR",
    maxCalls: 10,
    iat: FIXED_NOW,
    ttlSeconds: 3600,
    ...(pinnedIntentHash || opts?.stepUpThreshold !== undefined
      ? {
          policy: {
            ...(pinnedIntentHash ? { intentHash: pinnedIntentHash } : {}),
            ...(opts?.stepUpThreshold !== undefined
              ? { stepUpThreshold: opts.stepUpThreshold }
              : {}),
          },
        }
      : {}),
  });

  const mandate = await signMandate(payload, humanKeys.privateKey);
  const trustedHumanKeys = {
    [payload.sub]: humanKeys.publicKeyBase64Url,
  };

  const caller = createMandatedToolCaller({
    mandate,
    agentKey: agentKeys,
    audience: AUDIENCE,
    defaultScope: SCOPE,
    defaultTarget: TARGET,
    now: () => FIXED_NOW + 10,
  });

  const guardOptions: AdapterGuardOptions<Record<string, unknown>> = {
    requiredScope: SCOPE,
    target: TARGET,
    store,
    expectedAudience: AUDIENCE,
    trustedHumanKeys,
    verifierKeyPair: verifierKeys,
    verifierId: "adapter-test-verifier",
    extractAmount: (a) => (typeof a["amount"] === "number" ? a["amount"] : undefined),
    extractCurrency: (a) => (typeof a["currency"] === "string" ? a["currency"] : undefined),
    now: () => FIXED_NOW + 15,
  };

  return { humanKeys, agentKeys, verifierKeys, store, mandate, caller, guardOptions };
}

test("createMandatedToolCaller builds signed proof with intentHash, _meta, and headers", async () => {
  const { caller, mandate } = await setupFixture();
  const args = { destination: "LIS", amount: 120, currency: "EUR" };
  const proof = await caller.buildProof("book_flight", args);

  const expectedHash = await computeIntentHash({
    action: SCOPE,
    target: TARGET,
    params: args,
  });

  assert.equal(proof.intentHash, expectedHash);
  assert.equal(proof.agentRequest.payload.intentHash, expectedHash);
  assert.equal(proof.agentRequest.payload.mandateJti, mandate.payload.jti);
  assert.ok(proof._meta[MCP_MANDATE_META_KEY]);
  assert.ok(proof.headers["X-Mandate"]);
  assert.ok(proof.headers["X-Mandate-Request"]);
  assert.ok(proof.argsWithMandate["_mandate"]);
});

// =========================================================================
// OpenAI Agents SDK + Chat Completions + Responses API
// =========================================================================

test("mandateOpenAITool (execute & invoke) enforces allow, over-budget, tampered args, revoked, missing proof", async () => {
  const { caller, guardOptions, store, mandate } = await setupFixture({ maxAmount: 200 });
  let executed = 0;

  const guardedDef = mandateOpenAITool(
    {
      name: "book_flight",
      description: "Books a flight",
      execute: async (args: Record<string, unknown>) => {
        executed++;
        return { booked: true, destination: args["destination"], amount: args["amount"] };
      },
    },
    guardOptions,
  );

  // 1. Allow path
  const argsOk = { destination: "MAD", amount: 120, currency: "EUR" };
  const proofOk = await caller.buildProof("book_flight", argsOk);
  const resOk = (await guardedDef.execute(argsOk, proofOk.meta)) as Record<string, unknown>;
  assert.equal(resOk["booked"], true);
  assert.equal(executed, 1);
  assert.equal(typeof resOk["_mandateReceiptId"], "string");

  // 2. Over-budget deny (cumulative 120 + 150 > 200)
  const argsOver = { destination: "CDG", amount: 150, currency: "EUR" };
  const proofOver = await caller.buildProof("book_flight", argsOver);
  const resOver = (await guardedDef.execute(argsOver, proofOver.meta)) as MandateDenialPayload;
  assert.equal(resOver.denied, true);
  assert.equal(resOver.errorCode, "AMOUNT_EXCEEDED");
  assert.ok(resOver.plainEnglishReason.toLowerCase().includes("budget"));
  assert.equal(executed, 1);

  // 3. Tampered args deny (intentHash mismatch)
  const argsSigned = { destination: "OPO", amount: 50, currency: "EUR" };
  const proofSigned = await caller.buildProof("book_flight", argsSigned);
  const argsTampered = { destination: "NYC", amount: 50, currency: "EUR" };
  const resTampered = (await guardedDef.execute(argsTampered, proofSigned.meta)) as MandateDenialPayload;
  assert.equal(resTampered.denied, true);
  assert.equal(resTampered.errorCode, "INTENT_HASH_MISMATCH");
  assert.equal(executed, 1);

  // 4. Missing proof deny
  const resMissing = (await guardedDef.execute({ destination: "OPO", amount: 20, currency: "EUR" })) as MandateDenialPayload;
  assert.equal(resMissing.denied, true);
  assert.equal(resMissing.errorCode, "MANDATE_MISSING");

  // 5. Revoked deny
  await store.revoke(mandate.payload.jti, "user kill-switch");
  const argsAfterRevoke = { destination: "OPO", amount: 20, currency: "EUR" };
  const proofRevoked = await caller.buildProof("book_flight", argsAfterRevoke);
  const resRevoked = (await guardedDef.execute(argsAfterRevoke, proofRevoked.meta)) as MandateDenialPayload;
  assert.equal(resRevoked.denied, true);
  assert.equal(resRevoked.errorCode, "MANDATE_REVOKED");

  // Also test compiled FunctionTool (invoke)
  const fx2 = await setupFixture({ maxAmount: 200 });
  const compiled = mandateOpenAITool(
    {
      type: "function",
      name: "book_flight",
      invoke: async (_ctx, input) => {
        const parsed = typeof input === "string" ? JSON.parse(input) : input;
        return { ok: true, to: parsed.destination };
      },
    },
    fx2.guardOptions,
  );
  const p2 = await fx2.caller.buildProof("book_flight", { destination: "BCN", amount: 90, currency: "EUR" });
  const outCompiled = JSON.parse(
    (await compiled.invoke(p2.meta, JSON.stringify({ destination: "BCN", amount: 90, currency: "EUR" }))) as string,
  );
  assert.equal(outCompiled.ok, true);
  assert.equal(typeof outCompiled._mandateReceiptId, "string");
});

test("handleOpenAIToolCalls supports Chat Completions tool_calls and Responses API function_call", async () => {
  const { caller, guardOptions, store, mandate } = await setupFixture({ maxAmount: 200, stepUpThreshold: 100 });
  const handlers = {
    book_flight: async (args: Record<string, unknown>) => ({ status: "confirmed", to: args["destination"] }),
  };

  const okArgs = { destination: "LIS", amount: 80, currency: "EUR" };
  const okProof = await caller.buildProof("book_flight", okArgs);

  const stepUpArgs = { destination: "LHR", amount: 150, currency: "EUR" };
  const stepUpProof = await caller.buildProof("book_flight", stepUpArgs);

  const tamperedProof = await caller.buildProof("book_flight", { destination: "OPO", amount: 40, currency: "EUR" });

  const chatCalls: OpenAIChatToolCall[] = [
    {
      id: "call_ok",
      type: "function",
      function: { name: "book_flight", arguments: JSON.stringify(okArgs) },
      _meta: okProof._meta,
    },
    {
      id: "call_stepup",
      type: "function",
      function: { name: "book_flight", arguments: JSON.stringify(stepUpArgs) },
      _meta: stepUpProof._meta,
    },
    {
      id: "call_tampered",
      type: "function",
      function: { name: "book_flight", arguments: JSON.stringify({ destination: "HACKED", amount: 40, currency: "EUR" }) },
      _meta: tamperedProof._meta,
    },
    {
      id: "call_missing",
      type: "function",
      function: { name: "book_flight", arguments: JSON.stringify({ destination: "OPO", amount: 10, currency: "EUR" }) },
    },
  ];

  const chatResults = await handleOpenAIToolCalls(chatCalls, handlers, guardOptions);
  assert.equal(chatResults.length, 4);

  const r0 = JSON.parse(chatResults[0]!.content);
  assert.equal(chatResults[0]!.role, "tool");
  assert.equal(chatResults[0]!.tool_call_id, "call_ok");
  assert.equal(r0.status, "confirmed");
  assert.equal(typeof r0._mandateReceiptId, "string");

  const r1 = JSON.parse(chatResults[1]!.content) as MandateDenialPayload;
  assert.equal(r1.denied, true);
  assert.equal(r1.errorCode, "STEP_UP_REQUIRED");
  assert.equal(r1.stepUpPossible, true);

  const r2 = JSON.parse(chatResults[2]!.content) as MandateDenialPayload;
  assert.equal(r2.denied, true);
  assert.equal(r2.errorCode, "INTENT_HASH_MISMATCH");

  const r3 = JSON.parse(chatResults[3]!.content) as MandateDenialPayload;
  assert.equal(r3.denied, true);
  assert.equal(r3.errorCode, "MANDATE_MISSING");

  // Responses API shape + revoked test
  await store.revoke(mandate.payload.jti, "kill switch");
  const revProof = await caller.buildProof("book_flight", { destination: "LIS", amount: 30, currency: "EUR" });
  const respCalls: OpenAIResponsesFunctionCall[] = [
    {
      type: "function_call",
      call_id: "fc_revoked",
      name: "book_flight",
      arguments: JSON.stringify({ destination: "LIS", amount: 30, currency: "EUR" }),
      _meta: revProof._meta,
    },
  ];
  const respResults = await handleOpenAIToolCalls(respCalls, handlers, guardOptions);
  assert.equal(respResults[0]!.type, "function_call_output");
  assert.equal(respResults[0]!.call_id, "fc_revoked");
  const rRev = JSON.parse(respResults[0]!.output) as MandateDenialPayload;
  assert.equal(rRev.errorCode, "MANDATE_REVOKED");
});

// =========================================================================
// Anthropic Messages API
// =========================================================================

test("mandateAnthropicTools handles allow, over-budget, tampered args, revoked, missing proof", async () => {
  const { caller, guardOptions, store, mandate } = await setupFixture({ maxAmount: 150 });
  const processTools = mandateAnthropicTools(
    {
      book_flight: async (input) => ({ pnr: "TP-420", to: input["destination"] }),
    },
    guardOptions,
  );

  const okInput = { destination: "FNC", amount: 100, currency: "EUR" };
  const okProof = await caller.buildProof("book_flight", okInput);

  const overInput = { destination: "PDL", amount: 100, currency: "EUR" };
  const overProof = await caller.buildProof("book_flight", overInput);

  const tamperedProof = await caller.buildProof("book_flight", { destination: "OPO", amount: 30, currency: "EUR" });

  const results = await processTools([
    { type: "text", text: "Let me book those flights." },
    { type: "tool_use", id: "toolu_ok", name: "book_flight", input: okInput, _meta: okProof._meta },
    { type: "tool_use", id: "toolu_over", name: "book_flight", input: overInput, _meta: overProof._meta },
    {
      type: "tool_use",
      id: "toolu_tamper",
      name: "book_flight",
      input: { destination: "ATTACKER", amount: 30, currency: "EUR" },
      _meta: tamperedProof._meta,
    },
    { type: "tool_use", id: "toolu_missing", name: "book_flight", input: { destination: "OPO", amount: 10, currency: "EUR" } },
  ]);

  assert.equal(results.length, 4);
  assert.equal(results[0]!.type, "tool_result");
  assert.equal(results[0]!.tool_use_id, "toolu_ok");
  assert.equal(results[0]!.is_error, undefined);
  const okBody = JSON.parse(results[0]!.content);
  assert.equal(okBody.pnr, "TP-420");
  assert.equal(typeof okBody._mandateReceiptId, "string");

  assert.equal(results[1]!.is_error, true);
  assert.ok(results[1]!.content.includes("AMOUNT_EXCEEDED"));

  assert.equal(results[2]!.is_error, true);
  assert.ok(results[2]!.content.includes("INTENT_HASH_MISMATCH"));

  assert.equal(results[3]!.is_error, true);
  assert.ok(results[3]!.content.includes("MANDATE_MISSING"));

  // Revoked
  await store.revoke(mandate.payload.jti, "revoked by owner");
  const revProof = await caller.buildProof("book_flight", { destination: "OPO", amount: 20, currency: "EUR" });
  const revBlock = await processTools.handleBlock({
    type: "tool_use",
    id: "toolu_revoked",
    name: "book_flight",
    input: { destination: "OPO", amount: 20, currency: "EUR" },
    _meta: revProof._meta,
  });
  assert.equal(revBlock.is_error, true);
  assert.ok(revBlock.content.includes("MANDATE_REVOKED"));
});

// =========================================================================
// LangChain.js
// =========================================================================

test("mandateLangChainTool wraps invoke/func and enforces all 5 security cases", async () => {
  const { caller, guardOptions, store, mandate } = await setupFixture({ maxAmount: 180 });
  const lcTool = mandateLangChainTool(
    {
      name: "book_flight",
      description: "Books a flight",
      invoke: async (input: Record<string, unknown>): Promise<Record<string, unknown>> => ({ booked: true, to: input["destination"] }),
      func: async (input: Record<string, unknown>): Promise<Record<string, unknown>> => ({ booked: true, viaFunc: true, to: input["destination"] }),
    },
    guardOptions,
  );

  // 1. Allow via config.configurable.mandate
  const okArgs = { destination: "LIS", amount: 110, currency: "EUR" };
  const okProof = await caller.buildProof("book_flight", okArgs);
  const resAllow = (await lcTool.invoke!(okArgs, {
    configurable: { mandate: okProof.meta },
  })) as Record<string, unknown>;
  assert.equal(resAllow["booked"], true);
  assert.equal(typeof resAllow["_mandateReceiptId"], "string");

  // Also allow via .func()
  const okArgs2 = { destination: "OPO", amount: 40, currency: "EUR" };
  const okProof2 = await caller.buildProof("book_flight", okArgs2);
  const resFunc = (await lcTool.func!(okArgs2, undefined, {
    metadata: okProof2._meta,
  })) as Record<string, unknown>;
  assert.equal(resFunc["viaFunc"], true);

  // 2. Over-budget deny (110 + 40 + 50 = 200 > 180)
  const overArgs = { destination: "MAD", amount: 50, currency: "EUR" };
  const overProof = await caller.buildProof("book_flight", overArgs);
  const resOver = (await lcTool.invoke!(overArgs, {
    configurable: { mandate: overProof.meta },
  })) as MandateDenialPayload;
  assert.equal(resOver.denied, true);
  assert.equal(resOver.errorCode, "AMOUNT_EXCEEDED");

  // 3. Tampered args deny
  const tProof = await caller.buildProof("book_flight", { destination: "MAD", amount: 10, currency: "EUR" });
  const resTamper = (await lcTool.invoke!(
    { destination: "EVIL", amount: 10, currency: "EUR" },
    { configurable: { mandate: tProof.meta } },
  )) as MandateDenialPayload;
  assert.equal(resTamper.denied, true);
  assert.equal(resTamper.errorCode, "INTENT_HASH_MISMATCH");

  // 4. Missing proof deny
  const resMissing = (await lcTool.invoke!({ destination: "MAD", amount: 10, currency: "EUR" })) as MandateDenialPayload;
  assert.equal(resMissing.denied, true);
  assert.equal(resMissing.errorCode, "MANDATE_MISSING");

  // 5. Revoked deny
  await store.revoke(mandate.payload.jti, "frozen");
  const rProof = await caller.buildProof("book_flight", { destination: "MAD", amount: 10, currency: "EUR" });
  const resRevoked = (await lcTool.invoke!(
    { destination: "MAD", amount: 10, currency: "EUR" },
    { configurable: { mandate: rProof.meta } },
  )) as MandateDenialPayload;
  assert.equal(resRevoked.denied, true);
  assert.equal(resRevoked.errorCode, "MANDATE_REVOKED");
});

// =========================================================================
// Official MCP TypeScript SDK
// =========================================================================

test("mandateMcpTool wraps McpServer.registerTool/tool handler and enforces all 5 security cases", async () => {
  const { caller, guardOptions, store, mandate } = await setupFixture({ maxAmount: 150 });
  const mcpHandler = mandateMcpTool(
    async (args, extra) => ({
      content: [
        {
          type: "text",
          text: `Booked flight to ${args["destination"]} (remaining: ${extra.mandateContext.remainingBudget})`,
        },
      ],
    }),
    guardOptions,
  );

  // 1. Allow path via extra._meta["protocol.mandate/authorization"]
  const okArgs = { destination: "LIS", amount: 90, currency: "EUR" };
  const okCall = await caller.attachToMcpCall("book_flight", okArgs);
  const resOk = await mcpHandler(okCall.arguments, { _meta: okCall._meta });
  assert.equal(resOk.isError, undefined);
  assert.ok((resOk.content[0] as { text: string }).text.includes("Booked flight to LIS"));
  assert.equal(typeof resOk._meta?.["protocol.mandate/receiptId"], "string");

  // 2. Over-budget deny
  const overArgs = { destination: "CDG", amount: 90, currency: "EUR" };
  const overCall = await caller.attachToMcpCall("book_flight", overArgs);
  const resOver = await mcpHandler(overCall.arguments, { _meta: overCall._meta });
  assert.equal(resOver.isError, true);
  assert.equal(resOver._meta?.["errorCode"], "AMOUNT_EXCEEDED");

  // 3. Tampered args deny
  const tCall = await caller.attachToMcpCall("book_flight", { destination: "OPO", amount: 20, currency: "EUR" });
  const resTamper = await mcpHandler(
    { destination: "TAMPERED", amount: 20, currency: "EUR" },
    { _meta: tCall._meta },
  );
  assert.equal(resTamper.isError, true);
  assert.equal(resTamper._meta?.["errorCode"], "INTENT_HASH_MISMATCH");

  // 4. Missing proof deny
  const resMissing = await mcpHandler({ destination: "OPO", amount: 10, currency: "EUR" }, {});
  assert.equal(resMissing.isError, true);
  assert.equal(resMissing._meta?.["errorCode"], "MANDATE_MISSING");

  // 5. Revoked deny
  await store.revoke(mandate.payload.jti, "kill-switch");
  const revCall = await caller.attachToMcpCall("book_flight", { destination: "OPO", amount: 10, currency: "EUR" });
  const resRevoked = await mcpHandler(revCall.arguments, { _meta: revCall._meta });
  assert.equal(resRevoked.isError, true);
  assert.equal(resRevoked._meta?.["errorCode"], "MANDATE_REVOKED");
});

test("compact wire format, resolveProof out-of-band, and perTool overrides work across adapters", async () => {
  const { humanKeys, agentKeys, verifierKeys, store } = await setupFixture({ maxAmount: 300 });

  const payload = createMandate({
    sub: "user:daniel@example.com",
    iss: "https://consent.example",
    aud: AUDIENCE,
    humanPublicKey: humanKeys.publicKeyBase64Url,
    agentPublicKey: agentKeys.publicKeyBase64Url,
    scopes: ["travel:book", "travel:hotel"],
    allowedTargets: ["mcp://travel/book_flight", "mcp://travel/book_hotel"],
    maxAmount: 300,
    currency: "EUR",
    maxCalls: 5,
    iat: FIXED_NOW,
    ttlSeconds: 3600,
  });
  const mandate = await signMandate(payload, humanKeys.privateKey);
  const compactCaller = createMandatedToolCaller({
    mandate,
    agentKey: agentKeys,
    audience: AUDIENCE,
    compact: true,
    now: () => FIXED_NOW + 10,
  });

  const hotelArgs = { hotel: "Lisbon Grand", amount: 110, currency: "EUR" };
  const hotelProof = await compactCaller.buildProof("book_hotel", hotelArgs, {
    scope: "travel:hotel",
    target: "mcp://travel/book_hotel",
  });
  assert.ok(hotelProof.headers["X-Mandate-Token"]?.startsWith("mp1."));
  assert.ok(hotelProof.headers["X-Mandate-Proof"]?.startsWith("mp1."));

  // Out-of-band proof resolution via resolveProof + perTool scope/target override
  const results = await handleOpenAIToolCalls(
    [
      {
        id: "call_hotel_compact",
        type: "function",
        function: { name: "book_hotel", arguments: JSON.stringify(hotelArgs) },
      },
    ],
    {
      book_hotel: async (a) => ({ reserved: a["hotel"] }),
    },
    {
      requiredScope: "travel:book",
      target: "mcp://travel/book_flight",
      store,
      expectedAudience: AUDIENCE,
      trustedHumanKeys: { [payload.sub]: humanKeys.publicKeyBase64Url },
      verifierKeyPair: verifierKeys,
      extractAmount: (a) => (typeof a["amount"] === "number" ? a["amount"] : undefined),
      extractCurrency: (a) => (typeof a["currency"] === "string" ? a["currency"] : undefined),
      resolveProof: () => hotelProof.headers,
      perTool: {
        book_hotel: {
          requiredScope: "travel:hotel",
          target: "mcp://travel/book_hotel",
        },
      },
      now: () => FIXED_NOW + 15,
    },
  );

  const parsed = JSON.parse(results[0]!.content);
  assert.equal(parsed.reserved, "Lisbon Grand");
  assert.equal(typeof parsed._mandateReceiptId, "string");
});
