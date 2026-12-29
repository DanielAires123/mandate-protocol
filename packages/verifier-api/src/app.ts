import {
  InMemoryMandateStore,
  KeyRegistry,
  MANDATE_HEADERS,
  ReceiptLedger,
  WebAuthnRpServer,
  buildRevocationWebhookEvent,
  decodeMandateHeaders,
  encodeReceiptHeader,
  formatMinorUnitsToDecimal,
  generateVerifierKeyPair,
  parseDecimalToMinorUnits,
  signMandateWebhook,
  verifyAgentRequest,
  verifyDelegationChain,
  verifyExecutionReceipt,
  verifyLedger,
  type FxRateTable,
  type KeyPairBundle,
  type ReceiptLedgerEntry,
  type RevocationRecord,
  type SignedAgentRequest,
  type SignedExecutionReceipt,
  type SignedMandate,
  type SignedMandateWebhook,
  type SignedSubMandate,
  type WebAuthnRpServerOptions,
  type WebAuthnVerifyOptions,
} from "@mandate-protocol/sdk";

export interface WebhookSubscription {
  id: string;
  url: string;
  secret: string;
  events: string[];
  createdAt: number;
}

export interface WebhookDeliveryResult {
  subscriptionId: string;
  url: string;
  ok: boolean;
  status?: number;
  error?: string;
}

export type WebhookDeliverFn = (
  url: string,
  payload: SignedMandateWebhook,
) => Promise<{ ok: boolean; status?: number } | Response | void>;

/**
 * Registry for signed kill-switch webhook subscribers (`mandate.revoked`).
 */
export class WebhookRegistry {
  private readonly subscriptions: WebhookSubscription[] = [];

  register(input: { url: string; secret: string; events?: string[] }): WebhookSubscription {
    if (!input.url || typeof input.url !== "string" || !/^https?:\/\//i.test(input.url.trim())) {
      throw new Error("Webhook url must be a valid http(s) URL");
    }
    if (!input.secret || typeof input.secret !== "string" || input.secret.trim().length === 0) {
      throw new Error("Webhook secret must be a non-empty string");
    }
    const events =
      Array.isArray(input.events) && input.events.length > 0
        ? input.events.filter((e): e is string => typeof e === "string" && e.length > 0)
        : ["mandate.revoked"];
    const sub: WebhookSubscription = {
      id: globalThis.crypto.randomUUID(),
      url: input.url.trim(),
      secret: input.secret,
      events,
      createdAt: Math.floor(Date.now() / 1000),
    };
    this.subscriptions.push(sub);
    return { ...sub };
  }

  list(): WebhookSubscription[] {
    return this.subscriptions.map((s) => ({ ...s }));
  }

  getSubscribersFor(eventName: string): WebhookSubscription[] {
    return this.subscriptions
      .filter((s) => s.events.includes("*") || s.events.includes(eventName))
      .map((s) => ({ ...s }));
  }
}

export interface VerifierAppOptions {
  store?: InMemoryMandateStore;
  ledger?: ReceiptLedger;
  keyRegistry?: KeyRegistry;
  verifierKeyPair?: KeyPairBundle;
  verifierKid?: string;
  verifierId?: string;
  webauthnOptions?: WebAuthnVerifyOptions;
  webauthnRp?: WebAuthnRpServer;
  webauthnRpConfig?: WebAuthnRpServerOptions;
  webhookRegistry?: WebhookRegistry;
  /** Optional injectable webhook delivery transport for deterministic testing (defaults to global fetch) */
  deliverWebhook?: WebhookDeliverFn;
  corsOrigin?: string;
  /** Explicitly trusted human keys: sub -> P-256 public key (base64url SPKI or PEM) */
  trustedHumanKeys?: Record<string, string>;
  /** Trusted issuers: iss -> issuer Ed25519 public key (base64url SPKI) */
  trustedIssuers?: Record<string, string>;
  /**
   * This verifier's audience identifier. If omitted, every verification fails closed
   * with AUDIENCE_MISMATCH. Never taken from the request body.
   */
  audience?: string;
  /** Maximum permitted sub-delegation depth (default: 3) */
  maxDelegationDepth?: number;
  /** Optional remote revocation checker */
  checkRemoteRevocation?: (url: string, jti: string) => Promise<boolean>;
  /** DANGEROUS: allow requests when revocation status cannot be determined (default false) */
  allowRevocationFailOpen?: boolean;
  /** Optional default signed FX rate table for cross-currency mandates */
  fxRateTable?: FxRateTable;
  /**
   * Trusted FX issuers: maps FX issuer -> public key (base64url SPKI or PEM),
   * or FX issuer -> { [kid]: publicKey }. Never accepted from caller request bodies.
   */
  trustedFxIssuers?: Record<string, string | Record<string, string>>;
  /**
   * Optional Bearer API key protecting `/v1/merchant/*` endpoints (compared in constant time).
   * If omitted or empty, merchant endpoints are open (dev mode).
   */
  merchantApiKey?: string;
}

export interface VerifierApp {
  fetch: (request: Request) => Promise<Response>;
  store: InMemoryMandateStore;
  ledger: ReceiptLedger;
  keyRegistry: KeyRegistry;
  webauthnRp: WebAuthnRpServer;
  webhookRegistry: WebhookRegistry;
  verifierId: string;
  getVerifierKeyPair: () => Promise<KeyPairBundle>;
}

function jsonResponse(
  body: unknown,
  status = 200,
  corsOrigin = "*",
  extraHeaders?: Record<string, string>,
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "access-control-allow-origin": corsOrigin,
      "access-control-allow-methods": "GET, POST, OPTIONS",
      "access-control-allow-headers": "authorization, content-type, x-mandate, x-mandate-request, x-mandate-chain, x-mandate-token, x-mandate-proof",
      "access-control-expose-headers": "x-mandate-receipt",
      ...(extraHeaders ?? {}),
    },
  });
}

function statusForDeny(errorCode?: string): number {
  switch (errorCode) {
    case "MANDATE_MISSING":
    case "UNTRUSTED_HUMAN_KEY":
    case "INVALID_HUMAN_SIGNATURE":
    case "INVALID_AGENT_SIGNATURE":
    case "INVALID_DELEGATION_SIGNATURE":
    case "KEY_BINDING_MISMATCH":
    case "MANDATE_EXPIRED":
    case "MANDATE_NOT_YET_VALID":
    case "TIMESTAMP_SKEW":
      return 401;
    case "MANDATE_MALFORMED":
    case "INVALID_MANDATE":
      return 400;
    case "REPLAY_DETECTED":
      return 409;
    case "RECURRING_BUDGET_EXCEEDED":
      return 402;
    case "VELOCITY_LIMIT_EXCEEDED":
      return 429;
    case "REVOCATION_CHECK_FAILED":
    case "REVOCATION_UNAVAILABLE":
    case "FX_RATE_UNAVAILABLE":
      return 503;
    default:
      return 403;
  }
}

function timingSafeStringEqual(a: string, b: string): boolean {
  const encoder = new TextEncoder();
  const aBytes = encoder.encode(a);
  const bBytes = encoder.encode(b);
  const maxLen = Math.max(aBytes.length, bBytes.length);
  let diff = aBytes.length ^ bBytes.length;
  for (let i = 0; i < maxLen; i++) {
    diff |= (aBytes[i] ?? 0) ^ (bBytes[i] ?? 0);
  }
  return diff === 0;
}

type MerchantSseEvent =
  | {
      type: "receipt";
      audience: string;
      data: {
        index: number;
        entryHash: string;
        prevHash: string;
        audience: string;
        receipt: SignedExecutionReceipt;
      };
    }
  | {
      type: "revocation";
      data: RevocationRecord;
    };

export function createVerifierApp(options: VerifierAppOptions = {}): VerifierApp {
  const store = options.store ?? new InMemoryMandateStore();
  const ledger = options.ledger ?? new ReceiptLedger();
  const receiptAudiences = new Map<string, string>();
  const sseSubscribers = new Set<(event: MerchantSseEvent) => void>();

  const emitMerchantEvent = (event: MerchantSseEvent): void => {
    for (const listener of sseSubscribers) {
      try {
        listener(event);
      } catch {
        // Ignore broken subscriber listeners
      }
    }
  };

  const isMerchantAuthorized = (request: Request): boolean => {
    const apiKey = options.merchantApiKey;
    if (!apiKey || apiKey.length === 0) {
      // Dev mode: merchant endpoints are open when merchantApiKey is unset
      return true;
    }
    const authHeader = request.headers.get("authorization");
    if (!authHeader) return false;
    const match = /^Bearer\s+(.+)$/i.exec(authHeader.trim());
    if (!match || !match[1]) return false;
    return timingSafeStringEqual(match[1], apiKey);
  };
  const keyRegistry = options.keyRegistry ?? new KeyRegistry();
  const verifierId = options.verifierId ?? "mandate-verifier-cloud-v0.5.0";
  const webhookRegistry = options.webhookRegistry ?? new WebhookRegistry();
  const deliverWebhook: WebhookDeliverFn =
    options.deliverWebhook ??
    (async (targetUrl, signed) => {
      const res = await globalThis.fetch(targetUrl, {
        method: "POST",
        headers: signed.headers,
        body: signed.rawBody,
      });
      return { ok: res.ok, status: res.status };
    });
  const webauthnRp =
    options.webauthnRp ??
    new WebAuthnRpServer(
      options.webauthnRpConfig ?? {
        rpId: "localhost",
        expectedOrigin: "https://localhost",
      },
    );
  const verifierKid = options.verifierKid ?? `${verifierId}-k1`;
  const corsOrigin = options.corsOrigin ?? "*";

  let keyPairPromise: Promise<KeyPairBundle> | null = null;

  const getVerifierKeyPair = (): Promise<KeyPairBundle> => {
    if (!keyPairPromise) {
      keyPairPromise = (options.verifierKeyPair
        ? Promise.resolve(options.verifierKeyPair)
        : generateVerifierKeyPair()
      ).then((kp) => {
        if (!keyRegistry.resolveKey(verifierKid)) {
          keyRegistry.registerKey(verifierKid, kp, { setPrimary: true });
        }
        return kp;
      });
    }
    return keyPairPromise;
  };

  const fetch = async (request: Request): Promise<Response> => {
    const url = new URL(request.url);
    const { pathname } = url;

    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "access-control-allow-origin": corsOrigin,
          "access-control-allow-methods": "GET, POST, OPTIONS",
          "access-control-allow-headers": "content-type, x-mandate, x-mandate-request, x-mandate-chain, x-mandate-token, x-mandate-proof",
          "access-control-expose-headers": "x-mandate-receipt",
        },
      });
    }

    // GET /health
    if (request.method === "GET" && pathname === "/health") {
      const kp = await getVerifierKeyPair();
      return jsonResponse(
        {
          status: "ok",
          version: "0.1",
          sdkVersion: "0.5.0",
          verifierId,
          verifierPublicKey: kp.publicKeyBase64Url,
          ledgerSize: ledger.size(),
          ledgerHeadHash: ledger.getHeadHash(),
        },
        200,
        corsOrigin,
      );
    }

    // GET /.well-known/mandate-jwks.json
    if (request.method === "GET" && pathname === "/.well-known/mandate-jwks.json") {
      await getVerifierKeyPair();
      const jwks = await keyRegistry.toJwks({ includeRetired: true });
      return jsonResponse(jwks, 200, corsOrigin, {
        "cache-control": "public, max-age=300",
      });
    }

    // POST /v1/receipts/verify
    if (request.method === "POST" && pathname === "/v1/receipts/verify") {
      await getVerifierKeyPair();
      let body: {
        receipt?: SignedExecutionReceipt;
        expectedVerifierPublicKey?: string;
        kid?: string;
      };
      try {
        body = (await request.json()) as typeof body;
      } catch {
        return jsonResponse({ valid: false, reason: "Invalid JSON body" }, 400, corsOrigin);
      }

      if (!body.receipt || typeof body.receipt !== "object" || !body.receipt.payload) {
        return jsonResponse({ valid: false, reason: "Field 'receipt' is required" }, 400, corsOrigin);
      }

      let expectedKey = body.expectedVerifierPublicKey;
      if (!expectedKey && body.kid) {
        const entry = keyRegistry.resolveKey(body.kid, { includeRetired: true });
        if (!entry) {
          return jsonResponse(
            { valid: false, reason: `Unknown key id (kid): "${body.kid}"` },
            422,
            corsOrigin,
          );
        }
        expectedKey = entry.publicKeyBase64Url;
      }

      const valid = await verifyExecutionReceipt(body.receipt, expectedKey);
      if (!valid) {
        return jsonResponse(
          {
            valid: false,
            reason: "Execution receipt Ed25519 signature verification failed",
            receiptId: body.receipt.payload.receiptId,
          },
          422,
          corsOrigin,
        );
      }

      return jsonResponse(
        {
          valid: true,
          receiptId: body.receipt.payload.receiptId,
          mandateJti: body.receipt.payload.mandateJti,
          decision: body.receipt.payload.decision,
          verifierId: body.receipt.payload.verifierId,
          ...(body.kid ? { kid: body.kid } : {}),
        },
        200,
        corsOrigin,
      );
    }

    // POST /v1/verify
    if (request.method === "POST" && pathname === "/v1/verify") {
      const kp = await getVerifierKeyPair();
      let body: {
        mandate?: SignedMandate;
        agentRequest?: SignedAgentRequest;
        subMandates?: SignedSubMandate[];
        expectedAction?: string;
        expectedTarget?: string;
        expectedAmount?: number;
        expectedCurrency?: string;
        expectedCountry?: string;
        expectedIntentParams?: Record<string, unknown>;
        fxRateTable?: FxRateTable;
      } = {};

      const contentType = request.headers.get("content-type") ?? "";
      if (contentType.includes("application/json")) {
        try {
          body = (await request.json()) as typeof body;
        } catch {
          return jsonResponse(
            { valid: false, decision: "DENY", errorCode: "MANDATE_MALFORMED", reason: "Invalid JSON body" },
            400,
            corsOrigin,
          );
        }
      }

      const fromHeaders = decodeMandateHeaders(request.headers);
      const mandate = body.mandate ?? fromHeaders?.mandate;
      const agentRequest = body.agentRequest ?? fromHeaders?.agentRequest;
      const subMandates = body.subMandates ?? fromHeaders?.subMandates;

      // Trust anchors and audience come ONLY from server configuration, never from the caller.
      const result = await verifyAgentRequest({
        mandate,
        agentRequest,
        ...(subMandates ? { subMandates } : {}),
        ...(options.maxDelegationDepth !== undefined ? { maxDelegationDepth: options.maxDelegationDepth } : {}),
        store,
        ...(options.audience ? { expectedAudience: options.audience } : {}),
        ...(options.trustedHumanKeys ? { trustedHumanKeys: options.trustedHumanKeys } : {}),
        ...(options.trustedIssuers ? { trustedIssuers: options.trustedIssuers } : {}),
        ...(options.checkRemoteRevocation ? { checkRemoteRevocation: options.checkRemoteRevocation } : {}),
        ...(options.allowRevocationFailOpen !== undefined
          ? { allowRevocationFailOpen: options.allowRevocationFailOpen }
          : {}),
        ...(body.expectedAction ? { expectedAction: body.expectedAction } : {}),
        ...(body.expectedTarget ? { expectedTarget: body.expectedTarget } : {}),
        ...(body.expectedAmount !== undefined ? { expectedAmount: body.expectedAmount } : {}),
        ...(body.expectedCurrency ? { expectedCurrency: body.expectedCurrency } : {}),
        ...(body.expectedCountry ? { expectedCountry: body.expectedCountry } : {}),
        ...(body.expectedIntentParams !== undefined ? { expectedIntentParams: body.expectedIntentParams } : {}),
        ...(options.webauthnOptions ? { webauthnOptions: options.webauthnOptions } : {}),
        ...((body.fxRateTable ?? options.fxRateTable) ? { fxRateTable: body.fxRateTable ?? options.fxRateTable } : {}),
        ...(options.trustedFxIssuers ? { trustedFxIssuers: options.trustedFxIssuers } : {}),
        verifierKeyPair: kp,
        verifierId,
      });

      if (result.receipt) {
        store.saveReceipt(result.receipt);
        const entry = await ledger.append(result.receipt);
        const receiptAud = mandate?.payload?.aud ?? options.audience ?? "";
        receiptAudiences.set(result.receipt.payload.receiptId, receiptAud);
        emitMerchantEvent({
          type: "receipt",
          audience: receiptAud,
          data: {
            index: entry.index,
            entryHash: entry.entryHash,
            prevHash: entry.prevHash,
            audience: receiptAud,
            receipt: entry.receipt,
          },
        });
      }

      const extraHeaders: Record<string, string> = {};
      if (result.receipt) {
        extraHeaders[MANDATE_HEADERS.RECEIPT] = encodeReceiptHeader(result.receipt);
      }

      const status = result.valid ? 200 : statusForDeny(result.errorCode);
      return jsonResponse(result, status, corsOrigin, extraHeaders);
    }

    // POST /v1/verify-chain
    if (request.method === "POST" && pathname === "/v1/verify-chain") {
      const kp = await getVerifierKeyPair();
      let body: {
        rootMandate?: SignedMandate;
        mandate?: SignedMandate;
        subMandates?: SignedSubMandate[];
        agentRequest?: SignedAgentRequest;
        expectedAction?: string;
        expectedTarget?: string;
        expectedAmount?: number;
        expectedCurrency?: string;
        expectedCountry?: string;
        expectedIntentParams?: Record<string, unknown>;
        fxRateTable?: FxRateTable;
      };
      try {
        body = (await request.json()) as typeof body;
      } catch {
        return jsonResponse(
          { valid: false, decision: "DENY", errorCode: "MANDATE_MALFORMED", reason: "Invalid JSON body" },
          400,
          corsOrigin,
        );
      }

      const fromHeaders = decodeMandateHeaders(request.headers);
      const rootMandate = body.rootMandate ?? body.mandate ?? fromHeaders?.mandate;
      const subMandates = body.subMandates ?? fromHeaders?.subMandates ?? [];
      const agentRequest = body.agentRequest ?? fromHeaders?.agentRequest;

      const result = await verifyDelegationChain({
        rootMandate,
        subMandates,
        ...(agentRequest ? { agentRequest } : {}),
        ...(options.maxDelegationDepth !== undefined ? { maxDelegationDepth: options.maxDelegationDepth } : {}),
        store,
        ...(options.audience ? { expectedAudience: options.audience } : {}),
        ...(options.trustedHumanKeys ? { trustedHumanKeys: options.trustedHumanKeys } : {}),
        ...(options.trustedIssuers ? { trustedIssuers: options.trustedIssuers } : {}),
        ...(options.checkRemoteRevocation ? { checkRemoteRevocation: options.checkRemoteRevocation } : {}),
        ...(options.allowRevocationFailOpen !== undefined
          ? { allowRevocationFailOpen: options.allowRevocationFailOpen }
          : {}),
        ...(body.expectedAction ? { expectedAction: body.expectedAction } : {}),
        ...(body.expectedTarget ? { expectedTarget: body.expectedTarget } : {}),
        ...(body.expectedAmount !== undefined ? { expectedAmount: body.expectedAmount } : {}),
        ...(body.expectedCurrency ? { expectedCurrency: body.expectedCurrency } : {}),
        ...(body.expectedCountry ? { expectedCountry: body.expectedCountry } : {}),
        ...(body.expectedIntentParams !== undefined ? { expectedIntentParams: body.expectedIntentParams } : {}),
        ...(options.webauthnOptions ? { webauthnOptions: options.webauthnOptions } : {}),
        ...((body.fxRateTable ?? options.fxRateTable) ? { fxRateTable: body.fxRateTable ?? options.fxRateTable } : {}),
        ...(options.trustedFxIssuers ? { trustedFxIssuers: options.trustedFxIssuers } : {}),
        verifierKeyPair: kp,
        verifierId,
      });

      if (result.receipt) {
        store.saveReceipt(result.receipt);
        const entry = await ledger.append(result.receipt);
        const receiptAud = rootMandate?.payload?.aud ?? options.audience ?? "";
        receiptAudiences.set(result.receipt.payload.receiptId, receiptAud);
        emitMerchantEvent({
          type: "receipt",
          audience: receiptAud,
          data: {
            index: entry.index,
            entryHash: entry.entryHash,
            prevHash: entry.prevHash,
            audience: receiptAud,
            receipt: entry.receipt,
          },
        });
      }

      const extraHeaders: Record<string, string> = {};
      if (result.receipt) {
        extraHeaders[MANDATE_HEADERS.RECEIPT] = encodeReceiptHeader(result.receipt);
      }

      const status = result.valid ? 200 : statusForDeny(result.errorCode);
      return jsonResponse(result, status, corsOrigin, extraHeaders);
    }

    // POST /v1/ledger/verify
    if (request.method === "POST" && pathname === "/v1/ledger/verify") {
      let body: {
        entries?: ReceiptLedgerEntry[];
        verifySignatures?: boolean;
        expectedVerifierPublicKey?: string;
      } = {};
      const contentType = request.headers.get("content-type") ?? "";
      if (contentType.includes("application/json")) {
        try {
          body = (await request.json()) as typeof body;
        } catch {
          return jsonResponse({ valid: false, reason: "Invalid JSON body" }, 400, corsOrigin);
        }
      }

      const entriesToVerify = body.entries ?? ledger.getEntries();
      const verification = await verifyLedger(entriesToVerify, {
        ...(body.verifySignatures !== undefined ? { verifySignatures: body.verifySignatures } : {}),
        ...(body.expectedVerifierPublicKey !== undefined
          ? { expectedVerifierPublicKey: body.expectedVerifierPublicKey }
          : {}),
      });
      return jsonResponse(verification, verification.valid ? 200 : 422, corsOrigin);
    }

    // GET /v1/ledger
    if (request.method === "GET" && pathname === "/v1/ledger") {
      const entries = ledger.getEntries();
      return jsonResponse(
        {
          count: entries.length,
          headHash: ledger.getHeadHash(),
          entries,
        },
        200,
        corsOrigin,
      );
    }

    // POST /v1/webhooks/register
    if (request.method === "POST" && pathname === "/v1/webhooks/register") {
      let body: { url?: string; secret?: string; events?: string[] };
      try {
        body = (await request.json()) as typeof body;
      } catch {
        return jsonResponse({ error: "Invalid JSON body" }, 400, corsOrigin);
      }

      if (!body.url || typeof body.url !== "string" || !body.secret || typeof body.secret !== "string") {
        return jsonResponse({ error: "Fields 'url' and 'secret' are required" }, 400, corsOrigin);
      }

      try {
        const sub = webhookRegistry.register({
          url: body.url,
          secret: body.secret,
          ...(body.events !== undefined ? { events: body.events } : {}),
        });
        return jsonResponse(
          {
            id: sub.id,
            url: sub.url,
            events: sub.events,
            createdAt: sub.createdAt,
          },
          201,
          corsOrigin,
        );
      } catch (err) {
        return jsonResponse(
          { error: err instanceof Error ? err.message : "Invalid webhook subscription" },
          400,
          corsOrigin,
        );
      }
    }

    // POST /v1/revoke
    if (request.method === "POST" && pathname === "/v1/revoke") {
      let body: { jti?: string; reason?: string; revokedBy?: string };
      try {
        body = (await request.json()) as typeof body;
      } catch {
        return jsonResponse({ error: "Invalid JSON body" }, 400, corsOrigin);
      }

      if (!body.jti || typeof body.jti !== "string") {
        return jsonResponse({ error: "Field 'jti' is required" }, 400, corsOrigin);
      }

      const record = store.revoke(body.jti, body.reason, body.revokedBy);
      emitMerchantEvent({ type: "revocation", data: record });
      const subscribers = webhookRegistry.getSubscribersFor("mandate.revoked");
      const webhookDeliveries: WebhookDeliveryResult[] = [];
      if (subscribers.length > 0) {
        const event = buildRevocationWebhookEvent({
          jti: record.jti,
          revokedAt: record.revokedAt,
          ...(record.reason !== undefined ? { reason: record.reason } : {}),
          ...(record.revokedBy !== undefined ? { revokedBy: record.revokedBy } : {}),
        });
        for (const sub of subscribers) {
          try {
            const signed = await signMandateWebhook(event, sub.secret);
            const res = await deliverWebhook(sub.url, signed);
            if (res && typeof res === "object" && "ok" in res) {
              webhookDeliveries.push({
                subscriptionId: sub.id,
                url: sub.url,
                ok: Boolean(res.ok),
                ...("status" in res && typeof res.status === "number" ? { status: res.status } : {}),
              });
            } else {
              webhookDeliveries.push({ subscriptionId: sub.id, url: sub.url, ok: true });
            }
          } catch (err) {
            webhookDeliveries.push({
              subscriptionId: sub.id,
              url: sub.url,
              ok: false,
              error: err instanceof Error ? err.message : "Webhook delivery failed",
            });
          }
        }
      }

      return jsonResponse(
        {
          revoked: true,
          ...record,
          webhooksDelivered: webhookDeliveries.filter((d) => d.ok).length,
          webhookDeliveries,
        },
        200,
        corsOrigin,
      );
    }

    // GET /v1/status/:jti
    if (request.method === "GET" && pathname.startsWith("/v1/status/")) {
      const jti = decodeURIComponent(pathname.slice("/v1/status/".length));
      if (!jti) {
        return jsonResponse({ error: "Missing jti parameter" }, 400, corsOrigin);
      }
      const revoked = store.isRevoked(jti);
      const revocation = store.getRevocationInfo(jti);
      const usage = store.getUsage(jti);
      return jsonResponse(
        {
          jti,
          revoked,
          revocation,
          usage,
        },
        200,
        corsOrigin,
      );
    }

    // GET /v1/receipts
    if (request.method === "GET" && pathname === "/v1/receipts") {
      const jti = url.searchParams.get("jti") ?? undefined;
      const decisionParam = url.searchParams.get("decision");
      const decision =
        decisionParam === "ALLOW" || decisionParam === "DENY" ? decisionParam : undefined;
      const receipts = store.listReceipts({
        ...(jti ? { jti } : {}),
        ...(decision ? { decision } : {}),
      });
      return jsonResponse(
        {
          count: receipts.length,
          receipts,
        },
        200,
        corsOrigin,
      );
    }

    // POST /v1/webauthn/challenge
    if (request.method === "POST" && pathname === "/v1/webauthn/challenge") {
      let body: {
        type?: "registration" | "authentication";
        userId?: string;
        userName?: string;
        ttlSeconds?: number;
      };
      try {
        body = (await request.json()) as typeof body;
      } catch {
        return jsonResponse({ error: "Invalid JSON body" }, 400, corsOrigin);
      }

      if (body.type === "registration") {
        if (!body.userId || !body.userName) {
          return jsonResponse(
            { error: "Fields 'userId' and 'userName' are required for registration challenges" },
            400,
            corsOrigin,
          );
        }
        const challenge = webauthnRp.createRegistrationChallenge({
          userId: body.userId,
          userName: body.userName,
          ...(body.ttlSeconds !== undefined ? { ttlSeconds: body.ttlSeconds } : {}),
        });
        return jsonResponse(challenge, 200, corsOrigin);
      }

      if (body.type === "authentication" || body.type === undefined) {
        const challenge = webauthnRp.createAuthenticationChallenge({
          ...(body.userId !== undefined ? { userId: body.userId } : {}),
          ...(body.ttlSeconds !== undefined ? { ttlSeconds: body.ttlSeconds } : {}),
        });
        return jsonResponse(challenge, 200, corsOrigin);
      }

      return jsonResponse({ error: "Invalid challenge type (use 'registration' or 'authentication')" }, 400, corsOrigin);
    }

    // POST /v1/webauthn/register
    if (request.method === "POST" && pathname === "/v1/webauthn/register") {
      let body: {
        challengeId?: string;
        credentialId?: string;
        clientDataJSON?: string;
        authenticatorData?: string;
        publicKeySpkiBase64Url?: string;
        transports?: string[];
      };
      try {
        body = (await request.json()) as typeof body;
      } catch {
        return jsonResponse({ error: "Invalid JSON body" }, 400, corsOrigin);
      }

      if (
        !body.challengeId ||
        !body.credentialId ||
        !body.clientDataJSON ||
        !body.authenticatorData ||
        !body.publicKeySpkiBase64Url
      ) {
        return jsonResponse(
          {
            error:
              "Fields 'challengeId', 'credentialId', 'clientDataJSON', 'authenticatorData', and 'publicKeySpkiBase64Url' are required",
          },
          400,
          corsOrigin,
        );
      }

      const result = await webauthnRp.verifyRegistration({
        challengeId: body.challengeId,
        credentialId: body.credentialId,
        clientDataJSON: body.clientDataJSON,
        authenticatorData: body.authenticatorData,
        publicKeySpkiBase64Url: body.publicKeySpkiBase64Url,
        ...(body.transports ? { transports: body.transports } : {}),
      });
      return jsonResponse(result, result.valid ? 200 : 400, corsOrigin);
    }

    // POST /v1/webauthn/verify
    if (request.method === "POST" && pathname === "/v1/webauthn/verify") {
      let body: {
        challengeId?: string;
        credentialId?: string;
        clientDataJSON?: string;
        authenticatorData?: string;
        signatureBase64Url?: string;
      };
      try {
        body = (await request.json()) as typeof body;
      } catch {
        return jsonResponse({ error: "Invalid JSON body" }, 400, corsOrigin);
      }

      if (
        !body.challengeId ||
        !body.credentialId ||
        !body.clientDataJSON ||
        !body.authenticatorData ||
        !body.signatureBase64Url
      ) {
        return jsonResponse(
          {
            error:
              "Fields 'challengeId', 'credentialId', 'clientDataJSON', 'authenticatorData', and 'signatureBase64Url' are required",
          },
          400,
          corsOrigin,
        );
      }

      const result = await webauthnRp.verifyAssertion({
        challengeId: body.challengeId,
        credentialId: body.credentialId,
        clientDataJSON: body.clientDataJSON,
        authenticatorData: body.authenticatorData,
        signatureBase64Url: body.signatureBase64Url,
      });
      const status = result.valid
        ? 200
        : result.errorCode === "WEBAUTHN_CLONE_DETECTED"
          ? 403
          : 401;
      return jsonResponse(result, status, corsOrigin);
    }

    // Merchant Dashboard API (/v1/merchant/*)
    // Protected by optional Bearer token (options.merchantApiKey, constant-time compared).
    // If options.merchantApiKey is unset, endpoints are open (dev mode).
    if (pathname.startsWith("/v1/merchant/")) {
      if (!isMerchantAuthorized(request)) {
        return jsonResponse(
          { error: "Unauthorized: valid Bearer API key required" },
          401,
          corsOrigin,
          { "www-authenticate": 'Bearer realm="mandate-merchant-api"' },
        );
      }

      // GET /v1/merchant/receipts?audience=&decision=&since=&limit=&offset=
      if (request.method === "GET" && pathname === "/v1/merchant/receipts") {
        const audienceFilter = url.searchParams.get("audience") || undefined;
        const decisionParam = url.searchParams.get("decision");
        const decisionFilter =
          decisionParam === "ALLOW" || decisionParam === "DENY" ? decisionParam : undefined;
        const sinceParam = url.searchParams.get("since");
        let sinceTs: number | undefined;
        if (sinceParam !== null && sinceParam.trim() !== "") {
          const parsed = Number(sinceParam);
          if (!Number.isFinite(parsed) || parsed < 0) {
            return jsonResponse({ error: "Invalid 'since' query parameter" }, 400, corsOrigin);
          }
          sinceTs = parsed;
        }
        const limitParam = url.searchParams.get("limit");
        let limit = 50;
        if (limitParam !== null && limitParam.trim() !== "") {
          const parsed = Number(limitParam);
          if (!Number.isInteger(parsed) || parsed < 1) {
            return jsonResponse({ error: "Invalid 'limit' query parameter (must be positive integer)" }, 400, corsOrigin);
          }
          limit = Math.min(500, parsed);
        }
        const offsetParam = url.searchParams.get("offset");
        let offset = 0;
        if (offsetParam !== null && offsetParam.trim() !== "") {
          const parsed = Number(offsetParam);
          if (!Number.isInteger(parsed) || parsed < 0) {
            return jsonResponse({ error: "Invalid 'offset' query parameter (must be non-negative integer)" }, 400, corsOrigin);
          }
          offset = parsed;
        }

        const allEntries = ledger.getEntries();
        const filtered = allEntries
          .map((entry) => ({
            index: entry.index,
            entryHash: entry.entryHash,
            prevHash: entry.prevHash,
            audience: receiptAudiences.get(entry.receipt.payload.receiptId) ?? options.audience ?? "",
            receipt: entry.receipt,
          }))
          .filter((item) => {
            if (audienceFilter && item.audience !== audienceFilter) return false;
            if (decisionFilter && item.receipt.payload.decision !== decisionFilter) return false;
            if (sinceTs !== undefined && item.receipt.payload.verifiedAt < sinceTs) return false;
            return true;
          });

        const page = filtered.slice(offset, offset + limit);
        const hasMore = offset + page.length < filtered.length;
        return jsonResponse(
          {
            count: page.length,
            total: filtered.length,
            limit,
            offset,
            hasMore,
            ...(hasMore ? { nextOffset: offset + page.length } : {}),
            receipts: page,
          },
          200,
          corsOrigin,
        );
      }

      // GET /v1/merchant/stats?audience=
      if (request.method === "GET" && pathname === "/v1/merchant/stats") {
        const audienceFilter = url.searchParams.get("audience") || undefined;
        const allEntries = ledger.getEntries();

        let allowed = 0;
        let denied = 0;
        const denialReasons: Record<string, number> = {};
        const spendByCurrencyMinor = new Map<string, bigint>();

        for (const entry of allEntries) {
          const aud = receiptAudiences.get(entry.receipt.payload.receiptId) ?? options.audience ?? "";
          if (audienceFilter && aud !== audienceFilter) continue;

          const p = entry.receipt.payload;
          if (p.decision === "ALLOW") {
            allowed += 1;
            if (p.amount !== undefined && p.amount > 0 && p.currency) {
              const ccy = p.currency.trim().toUpperCase();
              try {
                const prev = spendByCurrencyMinor.get(ccy) ?? 0n;
                spendByCurrencyMinor.set(ccy, prev + parseDecimalToMinorUnits(p.amount));
              } catch {
                // Skip malformed amounts in historical stats
              }
            }
          } else {
            denied += 1;
            const code = p.errorCode ?? "UNKNOWN";
            denialReasons[code] = (denialReasons[code] ?? 0) + 1;
          }
        }

        const totalAllowedSpend: Record<string, string> = {};
        for (const [ccy, minor] of spendByCurrencyMinor.entries()) {
          totalAllowedSpend[ccy] = formatMinorUnitsToDecimal(minor);
        }

        return jsonResponse(
          {
            ...(audienceFilter ? { audience: audienceFilter } : {}),
            total: allowed + denied,
            allowed,
            denied,
            denialReasons,
            totalAllowedSpend,
          },
          200,
          corsOrigin,
        );
      }

      // GET /v1/merchant/events (Server-Sent Events streaming live receipts and revocations)
      if (request.method === "GET" && pathname === "/v1/merchant/events") {
        const audienceFilter = url.searchParams.get("audience") || undefined;
        const encoder = new TextEncoder();
        let listener: ((event: MerchantSseEvent) => void) | undefined;

        const stream = new ReadableStream<Uint8Array>({
          start(controller) {
            const send = (eventName: string, payload: unknown): void => {
              const chunk = `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
              controller.enqueue(encoder.encode(chunk));
            };

            send("connected", { status: "connected", ...(audienceFilter ? { audience: audienceFilter } : {}) });

            listener = (event: MerchantSseEvent) => {
              if (event.type === "receipt") {
                if (audienceFilter && event.audience !== audienceFilter) return;
                send("receipt", event.data);
              } else if (event.type === "revocation") {
                send("revocation", event.data);
              }
            };
            sseSubscribers.add(listener);

            request.signal?.addEventListener("abort", () => {
              if (listener) {
                sseSubscribers.delete(listener);
                listener = undefined;
              }
              try {
                controller.close();
              } catch {
                // Already closed
              }
            });
          },
          cancel() {
            if (listener) {
              sseSubscribers.delete(listener);
              listener = undefined;
            }
          },
        });

        return new Response(stream, {
          status: 200,
          headers: {
            "content-type": "text/event-stream; charset=utf-8",
            "cache-control": "no-cache, no-transform",
            connection: "keep-alive",
            "access-control-allow-origin": corsOrigin,
          },
        });
      }
    }

    return jsonResponse({ error: "Not Found" }, 404, corsOrigin);
  };

  return {
    fetch,
    store,
    ledger,
    keyRegistry,
    webauthnRp,
    webhookRegistry,
    verifierId,
    getVerifierKeyPair,
  };
}
