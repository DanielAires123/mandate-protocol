import {
  InMemoryMandateStore,
  MANDATE_HEADERS,
  ReceiptLedger,
  decodeMandateHeaders,
  encodeReceiptHeader,
  generateVerifierKeyPair,
  verifyAgentRequest,
  verifyDelegationChain,
  verifyLedger,
  type KeyPairBundle,
  type ReceiptLedgerEntry,
  type SignedAgentRequest,
  type SignedMandate,
  type SignedSubMandate,
  type WebAuthnVerifyOptions,
} from "@mandate-protocol/sdk";

export interface VerifierAppOptions {
  store?: InMemoryMandateStore;
  ledger?: ReceiptLedger;
  verifierKeyPair?: KeyPairBundle;
  verifierId?: string;
  webauthnOptions?: WebAuthnVerifyOptions;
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
}

export interface VerifierApp {
  fetch: (request: Request) => Promise<Response>;
  store: InMemoryMandateStore;
  ledger: ReceiptLedger;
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
      "access-control-allow-headers": "content-type, x-mandate, x-mandate-request, x-mandate-chain",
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
    case "REVOCATION_CHECK_FAILED":
    case "REVOCATION_UNAVAILABLE":
      return 503;
    default:
      return 403;
  }
}

export function createVerifierApp(options: VerifierAppOptions = {}): VerifierApp {
  const store = options.store ?? new InMemoryMandateStore();
  const ledger = options.ledger ?? new ReceiptLedger();
  const verifierId = options.verifierId ?? "mandate-verifier-cloud-v0.1.20";
  const corsOrigin = options.corsOrigin ?? "*";

  let keyPairPromise: Promise<KeyPairBundle> | null = options.verifierKeyPair
    ? Promise.resolve(options.verifierKeyPair)
    : null;

  const getVerifierKeyPair = (): Promise<KeyPairBundle> => {
    if (!keyPairPromise) {
      keyPairPromise = generateVerifierKeyPair();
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
          "access-control-allow-headers": "content-type, x-mandate, x-mandate-request, x-mandate-chain",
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
          sdkVersion: "0.1.20",
          verifierId,
          verifierPublicKey: kp.publicKeyBase64Url,
          ledgerSize: ledger.size(),
          ledgerHeadHash: ledger.getHeadHash(),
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
        ...(options.webauthnOptions ? { webauthnOptions: options.webauthnOptions } : {}),
        verifierKeyPair: kp,
        verifierId,
      });

      if (result.receipt) {
        store.saveReceipt(result.receipt);
        await ledger.append(result.receipt);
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
        ...(options.webauthnOptions ? { webauthnOptions: options.webauthnOptions } : {}),
        verifierKeyPair: kp,
        verifierId,
      });

      if (result.receipt) {
        store.saveReceipt(result.receipt);
        await ledger.append(result.receipt);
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
      return jsonResponse(
        {
          revoked: true,
          ...record,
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

    return jsonResponse({ error: "Not Found" }, 404, corsOrigin);
  };

  return {
    fetch,
    store,
    ledger,
    verifierId,
    getVerifierKeyPair,
  };
}
