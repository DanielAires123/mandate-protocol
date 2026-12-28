import {
  MANDATE_HEADERS,
  decodeMandateHeaders,
  decodeMcpMandateMeta,
  encodeReceiptHeader,
  verifyAgentRequest,
  type HeaderBag,
  type KeyPairBundle,
  type MandateErrorCode,
  type MandateStateStore,
  type MandateUsage,
  type McpMandateEnvelope,
  type ReceiptLedger,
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
    case "REVOCATION_CHECK_FAILED":
    case "REVOCATION_UNAVAILABLE":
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
  /** Optional tamper-evident ReceiptLedger; every issued receipt is automatically appended */
  ledger?: ReceiptLedger;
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
   * Optional extractor returning the live tool arguments to recompute policy.intentHash
   * server-side (prevents a compromised agent from copying a valid intentHash while tampering arguments).
   */
  extractIntentParams?: (args: TArgs) => Record<string, unknown> | undefined;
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
 * Drop-in Mandate Protocol v0.1.20 guard for MCP tool handlers.
 * Supports direct mandates, attenuated sub-delegation chains, policy firewall, and automatic ReceiptLedger logging.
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

    const expectedAmount = options.extractAmount ? options.extractAmount(args) : undefined;
    const expectedCurrency = options.extractCurrency ? options.extractCurrency(args) : undefined;
    const expectedCountry = options.extractCountry ? options.extractCountry(args, extra) : undefined;
    const expectedIntentParams = options.extractIntentParams ? options.extractIntentParams(args) : undefined;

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

    // Strip _mandate before forwarding clean tool arguments
    const { _mandate: _dropped, ...cleanArgs } = args;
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

    return handler(cleanArgs as TArgs, {
      ...extra,
      mandateContext,
    });
  };
}

export interface HttpMandateMiddlewareOptions {
  /** Required scope/action (string or per-request resolver) */
  requiredScope: string | ((req: { method: string; url: string }) => string);
  /** Expected target (defaults to request URL if omitted) */
  target?: string | ((req: { method: string; url: string }) => string);
  /** Optional server-observed ISO-2 country code (string or per-request resolver) */
  country?: string | ((req: { method: string; url: string; headers: HeaderBag }) => string | undefined);
  store: MandateStateStore;
  /** Optional tamper-evident ReceiptLedger; every issued receipt is automatically appended */
  ledger?: ReceiptLedger;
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
  now?: () => number;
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
  headers: Record<string, string | string[] | undefined>;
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
