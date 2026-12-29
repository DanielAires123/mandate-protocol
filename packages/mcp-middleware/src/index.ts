import {
  MANDATE_HEADERS,
  decodeMandateHeaders,
  decodeMcpMandateMeta,
  encodeReceiptHeader,
  parseRfc9421SignatureInput,
  verifyAgentRequest,
  verifyHttpMessageRfc9421,
  type HeaderBag,
  type KeyPairBundle,
  type MandateErrorCode,
  type MandateStateStore,
  type MandateUsage,
  type McpMandateEnvelope,
  type ReceiptLedgerLike,
  type Rfc9421Algorithm,
  type SignedAgentRequest,
  type SignedExecutionReceipt,
  type SignedMandate,
  type SignedSubMandate,
  type WebAuthnVerifyOptions,
} from "@mandate-protocol/sdk";

export interface MandateContext {
  mandate: SignedMandate;
  agentRequest: SignedAgentRequest;
  subMandates?: SignedSubMandate[];
  delegationDepth?: number;
  effectiveAgentPublicKey?: string;
  chainJtis?: string[];
  usage?: MandateUsage;
  remainingBudget?: number;
  receipt?: SignedExecutionReceipt;
}

export class MandateGuardError extends Error {
  public readonly code: MandateErrorCode;
  public readonly statusCode: number;
  public readonly receipt?: SignedExecutionReceipt;

  constructor(code: MandateErrorCode, message: string, receipt?: SignedExecutionReceipt) {
    super(message);
    this.name = "MandateGuardError";
    this.code = code;
    this.statusCode = httpStatusForErrorCode(code);
    if (receipt !== undefined) {
      this.receipt = receipt;
    }
  }

  toJSON() {
    return {
      error: {
        code: this.code,
        message: this.message,
      },
      ...(this.receipt !== undefined ? { receipt: this.receipt } : {}),
    };
  }
}

export function httpStatusForErrorCode(code: MandateErrorCode): number {
  switch (code) {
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
    case "SCOPE_DENIED":
    case "TARGET_DENIED":
    case "CURRENCY_MISMATCH":
    case "AMOUNT_EXCEEDED":
    case "MAX_CALLS_EXCEEDED":
    case "MANDATE_REVOKED":
    case "PARENT_MANDATE_REVOKED":
    case "ATTENUATION_VIOLATION":
    case "DELEGATION_DEPTH_EXCEEDED":
    case "INTENT_HASH_MISMATCH":
    case "TIME_WINDOW_DENIED":
    case "STEP_UP_REQUIRED":
    case "GEO_DENIED":
    case "MULTISIG_QUORUM_NOT_MET":
    default:
      return 403;
  }
}

export interface McpToolExtra {
  _meta?: Record<string, unknown>;
  headers?: HeaderBag;
  mandateContext?: MandateContext;
  [key: string]: unknown;
}

export interface MandateGuardOptions<TArgs = Record<string, unknown>> {
  /** Required scope/action for this MCP tool (e.g. "payments:create") */
  requiredScope: string;
  /** Target URI for this MCP tool (e.g. "mcp://billing/charge") */
  target: string;
  /** Shared state store for revocation, nonces, and cumulative spend */
  store: MandateStateStore;
  /** Optional tamper-evident ReceiptLedger (in-memory, FileReceiptLedger, or KvReceiptLedger) */
  ledger?: ReceiptLedgerLike;
  /** Verifier Ed25519 keypair to sign execution receipts */
  verifierKeyPair?: Pick<KeyPairBundle, "privateKey" | "publicKeyBase64Url">;
  verifierId?: string;
  /** Optional extractor to cross-check tool arguments against signed agentRequest.payload.amount */
  extractAmount?: (args: TArgs) => number | undefined;
  /** Optional extractor to cross-check tool arguments against signed agentRequest.payload.currency */
  extractCurrency?: (args: TArgs) => string | undefined;
  /** Optional extractor for server-observed ISO-2 country code (policy.allowedCountries) */
  extractCountry?: (args: TArgs, extra: McpToolExtra) => string | undefined;
  /**
   * Optional custom extractor returning the live tool arguments to recompute policy.intentHash
   * server-side. When omitted and the mandate specifies policy.intentHash, withMandateGuard
   * automatically uses the clean tool arguments (with _mandate stripped) by default.
   */
  extractIntentParams?: (args: TArgs) => Record<string, unknown> | undefined;
  /**
   * Opt out of automatic default intentHash recomputation from clean tool arguments
   * (default: false — automatic server-side intentHash recomputation is ON by default).
   */
  disableAutoIntentParams?: boolean;
  /** Maximum allowed sub-delegation depth (default: 3) */
  maxDelegationDepth?: number;
  /** Maximum age in seconds for step-up proofs (default: 300) */
  maxStepUpAgeSeconds?: number;
  /** Explicitly trusted human keys: sub -> P-256 public key (base64url SPKI or PEM) */
  trustedHumanKeys?: Record<string, string>;
  /** Trusted issuers: iss -> issuer Ed25519 public key (base64url SPKI) */
  trustedIssuers?: Record<string, string>;
  /**
   * This server's audience identifier. REQUIRED (fail closed with AUDIENCE_MISMATCH if omitted).
   */
  expectedAudience: string;
  /** DANGEROUS: allow requests when the remote revocation check fails (default false = fail closed) */
  allowRevocationFailOpen?: boolean;
  /** Optional remote revocation URL checker */
  checkRemoteRevocation?: (url: string, jti: string) => Promise<boolean>;
  /** Optional WebAuthn Passkey constraints */
  webauthnOptions?: WebAuthnVerifyOptions;
  /** Override current Unix timestamp (seconds) for deterministic testing */
  now?: () => number;
  /**
   * When true, returns a structured MCP `{ isError: true, content: [...], _meta: { errorCode, receipt } }`
   * object instead of throwing MandateGuardError.
   */
  returnMcpError?: boolean;
  /** Optional audit hook called on every ALLOW and DENY decision */
  onDecision?: (result: {
    decision: "ALLOW" | "DENY";
    errorCode?: MandateErrorCode;
    receipt?: SignedExecutionReceipt;
  }) => void | Promise<void>;
}

export interface McpErrorResponse {
  isError: true;
  content: Array<{ type: "text"; text: string }>;
  _meta: {
    errorCode: MandateErrorCode;
    receipt?: SignedExecutionReceipt;
  };
}

/**
 * Drop-in Mandate Protocol v0.3.0 guard for MCP tool handlers.
 * Supports direct mandates, attenuated sub-delegation chains, automatic server-side
 * intentHash recomputation from live tool arguments, policy firewall, and ReceiptLedger logging.
 */
export function withMandateGuard<TArgs extends object, TResult>(
  handler: (args: TArgs, extra: McpToolExtra & { mandateContext: MandateContext }) => Promise<TResult> | TResult,
  options: MandateGuardOptions<TArgs>,
): (args: TArgs & { _mandate?: McpMandateEnvelope }, extra?: McpToolExtra) => Promise<TResult | McpErrorResponse> {
  return async (args: TArgs & { _mandate?: McpMandateEnvelope }, extra: McpToolExtra = {}): Promise<TResult | McpErrorResponse> => {
    const envelope =
      decodeMcpMandateMeta(extra) ??
      (extra.headers ? decodeMandateHeaders(extra.headers) : null) ??
      decodeMcpMandateMeta(args);

    // Strip _mandate FIRST so cleanArgs contains only live tool arguments
    const { _mandate: _dropped, ...cleanArgs } = args;
    const typedCleanArgs = cleanArgs as TArgs;

    const expectedAmount = options.extractAmount ? options.extractAmount(typedCleanArgs) : undefined;
    const expectedCurrency = options.extractCurrency ? options.extractCurrency(typedCleanArgs) : undefined;
    const expectedCountry = options.extractCountry ? options.extractCountry(typedCleanArgs, extra) : undefined;

    let expectedIntentParams: Record<string, unknown> | undefined;
    if (options.extractIntentParams) {
      expectedIntentParams = options.extractIntentParams(typedCleanArgs);
    } else if (
      !options.disableAutoIntentParams &&
      envelope?.mandate?.payload?.policy?.intentHash
    ) {
      expectedIntentParams = cleanArgs as Record<string, unknown>;
    }

    const result = await verifyAgentRequest({
      mandate: envelope?.mandate,
      agentRequest: envelope?.agentRequest,
      ...(envelope?.subMandates ? { subMandates: envelope.subMandates } : {}),
      ...(options.maxDelegationDepth !== undefined ? { maxDelegationDepth: options.maxDelegationDepth } : {}),
      ...(options.maxStepUpAgeSeconds !== undefined ? { maxStepUpAgeSeconds: options.maxStepUpAgeSeconds } : {}),
      store: options.store,
      expectedAudience: options.expectedAudience,
      ...(options.trustedHumanKeys ? { trustedHumanKeys: options.trustedHumanKeys } : {}),
      ...(options.trustedIssuers ? { trustedIssuers: options.trustedIssuers } : {}),
      ...(options.allowRevocationFailOpen !== undefined
        ? { allowRevocationFailOpen: options.allowRevocationFailOpen }
        : {}),
      expectedAction: options.requiredScope,
      expectedTarget: options.target,
      ...(expectedAmount !== undefined ? { expectedAmount } : {}),
      ...(expectedCurrency !== undefined ? { expectedCurrency } : {}),
      ...(expectedCountry !== undefined ? { expectedCountry } : {}),
      ...(expectedIntentParams !== undefined ? { expectedIntentParams } : {}),
      ...(options.checkRemoteRevocation ? { checkRemoteRevocation: options.checkRemoteRevocation } : {}),
      ...(options.webauthnOptions ? { webauthnOptions: options.webauthnOptions } : {}),
      ...(options.verifierKeyPair ? { verifierKeyPair: options.verifierKeyPair } : {}),
      ...(options.verifierId ? { verifierId: options.verifierId } : {}),
      ...(options.now ? { now: options.now() } : {}),
    });

    if (options.ledger && result.receipt) {
      await options.ledger.append(result.receipt, options.now ? options.now() : undefined);
    }

    if (options.onDecision) {
      await options.onDecision({
        decision: result.decision,
        ...(result.errorCode ? { errorCode: result.errorCode } : {}),
        ...(result.receipt ? { receipt: result.receipt } : {}),
      });
    }

    if (!result.valid || !envelope) {
      const code = result.errorCode ?? "MANDATE_MISSING";
      const message = result.reason ?? "Mandate verification failed";
      if (options.returnMcpError) {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: JSON.stringify({ error: { code, message }, receipt: result.receipt ?? null }),
            },
          ],
          _meta: {
            errorCode: code,
            ...(result.receipt ? { receipt: result.receipt } : {}),
          },
        };
      }
      throw new MandateGuardError(code, message, result.receipt);
    }

    const mandateContext: MandateContext = {
      mandate: envelope.mandate,
      agentRequest: envelope.agentRequest,
      ...(envelope.subMandates ? { subMandates: envelope.subMandates } : {}),
      ...(result.delegationDepth !== undefined ? { delegationDepth: result.delegationDepth } : {}),
      ...(result.effectiveAgentPublicKey ? { effectiveAgentPublicKey: result.effectiveAgentPublicKey } : {}),
      ...(result.chainJtis ? { chainJtis: result.chainJtis } : {}),
      ...(result.usage ? { usage: result.usage } : {}),
      ...(result.remainingBudget !== undefined ? { remainingBudget: result.remainingBudget } : {}),
      ...(result.receipt ? { receipt: result.receipt } : {}),
    };

    return handler(typedCleanArgs, {
      ...extra,
      mandateContext,
    });
  };
}

export interface Rfc9421PublicKeyEntry {
  publicKey: string;
  alg: Rfc9421Algorithm;
}

export interface HttpMandateMiddlewareOptions {
  /** Required scope/action (string or per-request resolver) */
  requiredScope: string | ((req: { method: string; url: string }) => string);
  /** Expected target (defaults to request URL if omitted) */
  target?: string | ((req: { method: string; url: string }) => string);
  /** Optional server-observed ISO-2 country code (string or per-request resolver) */
  country?: string | ((req: { method: string; url: string; headers: HeaderBag }) => string | undefined);
  store: MandateStateStore;
  /** Optional tamper-evident ReceiptLedger (in-memory, FileReceiptLedger, or KvReceiptLedger) */
  ledger?: ReceiptLedgerLike;
  /** Maximum allowed sub-delegation depth (default: 3) */
  maxDelegationDepth?: number;
  /** Maximum age in seconds for step-up proofs (default: 300) */
  maxStepUpAgeSeconds?: number;
  verifierKeyPair?: Pick<KeyPairBundle, "privateKey" | "publicKeyBase64Url">;
  verifierId?: string;
  /** Explicitly trusted human keys: sub -> P-256 public key (base64url SPKI or PEM) */
  trustedHumanKeys?: Record<string, string>;
  /** Trusted issuers: iss -> issuer Ed25519 public key (base64url SPKI) */
  trustedIssuers?: Record<string, string>;
  /**
   * This server's audience identifier. REQUIRED (fail closed with AUDIENCE_MISMATCH if omitted).
   */
  expectedAudience: string;
  /** DANGEROUS: allow requests when the remote revocation check fails (default false = fail closed) */
  allowRevocationFailOpen?: boolean;
  checkRemoteRevocation?: (url: string, jti: string) => Promise<boolean>;
  webauthnOptions?: WebAuthnVerifyOptions;
  /**
   * Require RFC 9421 HTTP Message Signatures (Signature-Input, Signature, Content-Digest)
   * on every incoming HTTP request.
   */
  requireRfc9421Signature?: boolean;
  /** Map of RFC 9421 keyid -> { publicKey, alg } for verifying HTTP Message Signatures */
  rfc9421PublicKeys?: Record<string, Rfc9421PublicKeyEntry>;
  /** Maximum age in seconds for RFC 9421 created timestamps (default: 300) */
  rfc9421MaxAgeSeconds?: number;
  now?: () => number;
}

function getHeaderString(
  headers: HeaderBag | Record<string, string | string[] | undefined>,
  name: string,
): string | undefined {
  const lower = name.toLowerCase();
  if (typeof (headers as Headers).get === "function") {
    const v = (headers as Headers).get(lower);
    return v === null ? undefined : v;
  }
  const bag = headers as Record<string, string | string[] | undefined>;
  for (const [k, v] of Object.entries(bag)) {
    if (k.toLowerCase() === lower) {
      return Array.isArray(v) ? v.join(", ") : v;
    }
  }
  return undefined;
}

async function checkRfc9421IfRequired(
  options: HttpMandateMiddlewareOptions,
  method: string,
  url: string,
  headers: HeaderBag | Record<string, string | string[] | undefined>,
  body: string | Uint8Array | undefined,
  fallbackAgentPubKey?: string,
): Promise<{ ok: true } | { ok: false; reason: string }> {
  if (!options.requireRfc9421Signature) return { ok: true };

  const sigInput = getHeaderString(headers, "signature-input");
  if (!sigInput) {
    return { ok: false, reason: "RFC 9421 Signature-Input header is required" };
  }
  const parsed = parseRfc9421SignatureInput(sigInput);
  if (!parsed || !parsed.keyId) {
    return { ok: false, reason: "Malformed RFC 9421 Signature-Input header" };
  }

  let pubKey: string | undefined;
  const entry = options.rfc9421PublicKeys?.[parsed.keyId];
  if (entry) {
    if (parsed.alg && entry.alg !== parsed.alg) {
      return {
        ok: false,
        reason: `RFC 9421 algorithm mismatch for keyid "${parsed.keyId}": expected ${entry.alg}, got ${parsed.alg}`,
      };
    }
    pubKey = entry.publicKey;
  } else if (!options.rfc9421PublicKeys && fallbackAgentPubKey) {
    pubKey = fallbackAgentPubKey;
  }

  if (!pubKey) {
    return { ok: false, reason: `Unknown RFC 9421 keyid "${parsed.keyId}"` };
  }

  const check = await verifyHttpMessageRfc9421({
    method,
    url,
    headers,
    ...(body !== undefined ? { body } : {}),
    publicKey: pubKey,
    expectedKeyId: parsed.keyId,
    ...(options.rfc9421MaxAgeSeconds !== undefined
      ? { maxAgeSeconds: options.rfc9421MaxAgeSeconds }
      : {}),
    ...(options.now ? { now: options.now() } : {}),
  });

  if (!check.valid) {
    return { ok: false, reason: check.reason ?? "RFC 9421 signature verification failed" };
  }
  return { ok: true };
}

/**
 * Standard Web Fetch API middleware (Cloudflare Workers, Next.js App Router, Deno, Bun, Hono, Node 20+).
 */
export function createFetchMandateMiddleware(options: HttpMandateMiddlewareOptions) {
  return async (
    request: Request,
    next: (request: Request, context: MandateContext) => Promise<Response> | Response,
  ): Promise<Response> => {
    const envelope = decodeMandateHeaders(request.headers);

    if (options.requireRfc9421Signature) {
      let bodyBytes: Uint8Array | undefined;
      if (request.body !== null) {
        bodyBytes = new Uint8Array(await request.clone().arrayBuffer());
      }
      const rfcCheck = await checkRfc9421IfRequired(
        options,
        request.method,
        request.url,
        request.headers,
        bodyBytes,
        envelope?.mandate?.payload?.agentPublicKey,
      );
      if (!rfcCheck.ok) {
        const err = new MandateGuardError("INVALID_AGENT_SIGNATURE", rfcCheck.reason);
        return new Response(JSON.stringify(err.toJSON()), {
          status: err.statusCode,
          headers: { "content-type": "application/json" },
        });
      }
    }

    const reqInfo = { method: request.method, url: request.url };
    const expectedAction =
      typeof options.requiredScope === "function"
        ? options.requiredScope(reqInfo)
        : options.requiredScope;
    const expectedTarget = options.target
      ? typeof options.target === "function"
        ? options.target(reqInfo)
        : options.target
      : request.url;
    const expectedCountry = options.country
      ? typeof options.country === "function"
        ? options.country({ ...reqInfo, headers: request.headers })
        : options.country
      : undefined;

    const result = await verifyAgentRequest({
      mandate: envelope?.mandate,
      agentRequest: envelope?.agentRequest,
      ...(envelope?.subMandates ? { subMandates: envelope.subMandates } : {}),
      ...(options.maxDelegationDepth !== undefined ? { maxDelegationDepth: options.maxDelegationDepth } : {}),
      ...(options.maxStepUpAgeSeconds !== undefined ? { maxStepUpAgeSeconds: options.maxStepUpAgeSeconds } : {}),
      store: options.store,
      expectedAudience: options.expectedAudience,
      ...(options.trustedHumanKeys ? { trustedHumanKeys: options.trustedHumanKeys } : {}),
      ...(options.trustedIssuers ? { trustedIssuers: options.trustedIssuers } : {}),
      ...(options.allowRevocationFailOpen !== undefined
        ? { allowRevocationFailOpen: options.allowRevocationFailOpen }
        : {}),
      expectedAction,
      expectedTarget,
      ...(expectedCountry !== undefined ? { expectedCountry } : {}),
      ...(options.checkRemoteRevocation ? { checkRemoteRevocation: options.checkRemoteRevocation } : {}),
      ...(options.webauthnOptions ? { webauthnOptions: options.webauthnOptions } : {}),
      ...(options.verifierKeyPair ? { verifierKeyPair: options.verifierKeyPair } : {}),
      ...(options.verifierId ? { verifierId: options.verifierId } : {}),
      ...(options.now ? { now: options.now() } : {}),
    });

    if (options.ledger && result.receipt) {
      await options.ledger.append(result.receipt, options.now ? options.now() : undefined);
    }

    if (!result.valid || !envelope) {
      const code = result.errorCode ?? "MANDATE_MISSING";
      const err = new MandateGuardError(code, result.reason ?? "Mandate denied", result.receipt);
      const headers = new Headers({ "content-type": "application/json" });
      if (result.receipt) {
        headers.set(MANDATE_HEADERS.RECEIPT, encodeReceiptHeader(result.receipt));
      }
      return new Response(JSON.stringify(err.toJSON()), {
        status: err.statusCode,
        headers,
      });
    }

    const ctx: MandateContext = {
      mandate: envelope.mandate,
      agentRequest: envelope.agentRequest,
      ...(envelope.subMandates ? { subMandates: envelope.subMandates } : {}),
      ...(result.delegationDepth !== undefined ? { delegationDepth: result.delegationDepth } : {}),
      ...(result.effectiveAgentPublicKey ? { effectiveAgentPublicKey: result.effectiveAgentPublicKey } : {}),
      ...(result.chainJtis ? { chainJtis: result.chainJtis } : {}),
      ...(result.usage ? { usage: result.usage } : {}),
      ...(result.remainingBudget !== undefined ? { remainingBudget: result.remainingBudget } : {}),
      ...(result.receipt ? { receipt: result.receipt } : {}),
    };

    const response = await next(request, ctx);
    if (result.receipt) {
      const clonedHeaders = new Headers(response.headers);
      clonedHeaders.set(MANDATE_HEADERS.RECEIPT, encodeReceiptHeader(result.receipt));
      return new Response(response.body, {
        status: response.status,
        statusText: response.statusText,
        headers: clonedHeaders,
      });
    }
    return response;
  };
}

export interface ExpressLikeRequest {
  method: string;
  url: string;
  originalUrl?: string;
  protocol?: string;
  headers: Record<string, string | string[] | undefined>;
  rawBody?: string | Uint8Array;
  body?: unknown;
  mandateContext?: MandateContext;
}

export interface ExpressLikeResponse {
  status(code: number): ExpressLikeResponse;
  setHeader(name: string, value: string): void;
  json(body: unknown): void;
}

export type ExpressNextFunction = (err?: unknown) => void;

/**
 * Zero-dependency Express/Connect HTTP middleware.
 */
export function createExpressMandateMiddleware(options: HttpMandateMiddlewareOptions) {
  return async (
    req: ExpressLikeRequest,
    res: ExpressLikeResponse,
    next: ExpressNextFunction,
  ): Promise<void> => {
    try {
      const envelope = decodeMandateHeaders(req.headers);
      const url = req.originalUrl ?? req.url;

      if (options.requireRfc9421Signature) {
        const fullUrl = /^https?:\/\//i.test(url)
          ? url
          : `${req.protocol ?? "https"}://${getHeaderString(req.headers, "host") ?? "localhost"}${url.startsWith("/") ? url : "/" + url}`;
        const bodyForDigest: string | Uint8Array | undefined =
          req.rawBody !== undefined
            ? req.rawBody
            : typeof req.body === "string" || req.body instanceof Uint8Array
              ? req.body
              : req.body !== undefined
                ? JSON.stringify(req.body)
                : undefined;

        const rfcCheck = await checkRfc9421IfRequired(
          options,
          req.method,
          fullUrl,
          req.headers,
          bodyForDigest,
          envelope?.mandate?.payload?.agentPublicKey,
        );
        if (!rfcCheck.ok) {
          const err = new MandateGuardError("INVALID_AGENT_SIGNATURE", rfcCheck.reason);
          res.status(err.statusCode).json(err.toJSON());
          return;
        }
      }

      const reqInfo = { method: req.method, url };
      const expectedAction =
        typeof options.requiredScope === "function"
          ? options.requiredScope(reqInfo)
          : options.requiredScope;
      const expectedTarget = options.target
        ? typeof options.target === "function"
          ? options.target(reqInfo)
          : options.target
        : undefined;
      const expectedCountry = options.country
        ? typeof options.country === "function"
          ? options.country({ ...reqInfo, headers: req.headers })
          : options.country
        : undefined;

      const result = await verifyAgentRequest({
        mandate: envelope?.mandate,
        agentRequest: envelope?.agentRequest,
        ...(envelope?.subMandates ? { subMandates: envelope.subMandates } : {}),
        ...(options.maxDelegationDepth !== undefined ? { maxDelegationDepth: options.maxDelegationDepth } : {}),
        ...(options.maxStepUpAgeSeconds !== undefined ? { maxStepUpAgeSeconds: options.maxStepUpAgeSeconds } : {}),
        store: options.store,
        expectedAudience: options.expectedAudience,
        ...(options.trustedHumanKeys ? { trustedHumanKeys: options.trustedHumanKeys } : {}),
        ...(options.trustedIssuers ? { trustedIssuers: options.trustedIssuers } : {}),
        ...(options.allowRevocationFailOpen !== undefined
          ? { allowRevocationFailOpen: options.allowRevocationFailOpen }
          : {}),
        expectedAction,
        ...(expectedTarget ? { expectedTarget } : {}),
        ...(expectedCountry !== undefined ? { expectedCountry } : {}),
        ...(options.checkRemoteRevocation
          ? { checkRemoteRevocation: options.checkRemoteRevocation }
          : {}),
        ...(options.webauthnOptions ? { webauthnOptions: options.webauthnOptions } : {}),
        ...(options.verifierKeyPair ? { verifierKeyPair: options.verifierKeyPair } : {}),
        ...(options.verifierId ? { verifierId: options.verifierId } : {}),
        ...(options.now ? { now: options.now() } : {}),
      });

      if (options.ledger && result.receipt) {
        await options.ledger.append(result.receipt, options.now ? options.now() : undefined);
      }

      if (result.receipt) {
        res.setHeader(MANDATE_HEADERS.RECEIPT, encodeReceiptHeader(result.receipt));
      }

      if (!result.valid || !envelope) {
        const code = result.errorCode ?? "MANDATE_MISSING";
        const err = new MandateGuardError(code, result.reason ?? "Mandate denied", result.receipt);
        res.status(err.statusCode).json(err.toJSON());
        return;
      }

      req.mandateContext = {
        mandate: envelope.mandate,
        agentRequest: envelope.agentRequest,
        ...(envelope.subMandates ? { subMandates: envelope.subMandates } : {}),
        ...(result.delegationDepth !== undefined ? { delegationDepth: result.delegationDepth } : {}),
        ...(result.effectiveAgentPublicKey ? { effectiveAgentPublicKey: result.effectiveAgentPublicKey } : {}),
        ...(result.chainJtis ? { chainJtis: result.chainJtis } : {}),
        ...(result.usage ? { usage: result.usage } : {}),
        ...(result.remainingBudget !== undefined
          ? { remainingBudget: result.remainingBudget }
          : {}),
        ...(result.receipt ? { receipt: result.receipt } : {}),
      };
      next();
    } catch (err) {
      next(err);
    }
  };
}
