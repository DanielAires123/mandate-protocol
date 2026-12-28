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
  type SignedAgentRequest,
  type SignedExecutionReceipt,
  type SignedMandate,
  type WebAuthnVerifyOptions,
} from "@mandate-protocol/sdk";

export interface MandateContext {
  mandate: SignedMandate;
  agentRequest: SignedAgentRequest;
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
  /** Verifier Ed25519 keypair to sign execution receipts */
  verifierKeyPair?: Pick<KeyPairBundle, "privateKey" | "publicKeyBase64Url">;
  verifierId?: string;
  /** Optional extractor to cross-check tool arguments against signed agentRequest.payload.amount */
  extractAmount?: (args: TArgs) => number | undefined;
  /** Optional extractor to cross-check tool arguments against signed agentRequest.payload.currency */
  extractCurrency?: (args: TArgs) => string | undefined;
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
 * Drop-in Mandate Protocol v0.1 guard for MCP tool handlers.
 * Extracts the signed mandate & agent request from `extra._meta["protocol.mandate/authorization"]`
 * (legacy `_meta.mandate` accepted on read), `extra.headers`, or `args._mandate`,
 * verifies all cryptographic and policy constraints, strips `_mandate` from args, and injects `extra.mandateContext`.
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

    const result = await verifyAgentRequest({
      mandate: envelope?.mandate,
      agentRequest: envelope?.agentRequest,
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
      ...(options.checkRemoteRevocation ? { checkRemoteRevocation: options.checkRemoteRevocation } : {}),
      ...(options.webauthnOptions ? { webauthnOptions: options.webauthnOptions } : {}),
      ...(options.verifierKeyPair ? { verifierKeyPair: options.verifierKeyPair } : {}),
      ...(options.verifierId ? { verifierId: options.verifierId } : {}),
      ...(options.now ? { now: options.now() } : {}),
    });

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
  store: MandateStateStore;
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

    const result = await verifyAgentRequest({
      mandate: envelope?.mandate,
      agentRequest: envelope?.agentRequest,
      store: options.store,
      expectedAudience: options.expectedAudience,
      ...(options.trustedHumanKeys ? { trustedHumanKeys: options.trustedHumanKeys } : {}),
      ...(options.trustedIssuers ? { trustedIssuers: options.trustedIssuers } : {}),
      ...(options.allowRevocationFailOpen !== undefined
        ? { allowRevocationFailOpen: options.allowRevocationFailOpen }
        : {}),
      expectedAction,
      expectedTarget,
      ...(options.checkRemoteRevocation ? { checkRemoteRevocation: options.checkRemoteRevocation } : {}),
      ...(options.webauthnOptions ? { webauthnOptions: options.webauthnOptions } : {}),
      ...(options.verifierKeyPair ? { verifierKeyPair: options.verifierKeyPair } : {}),
      ...(options.verifierId ? { verifierId: options.verifierId } : {}),
      ...(options.now ? { now: options.now() } : {}),
    });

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

      const result = await verifyAgentRequest({
        mandate: envelope?.mandate,
        agentRequest: envelope?.agentRequest,
        store: options.store,
      expectedAudience: options.expectedAudience,
      ...(options.trustedHumanKeys ? { trustedHumanKeys: options.trustedHumanKeys } : {}),
      ...(options.trustedIssuers ? { trustedIssuers: options.trustedIssuers } : {}),
      ...(options.allowRevocationFailOpen !== undefined
        ? { allowRevocationFailOpen: options.allowRevocationFailOpen }
        : {}),
        expectedAction,
        ...(expectedTarget ? { expectedTarget } : {}),
        ...(options.checkRemoteRevocation
          ? { checkRemoteRevocation: options.checkRemoteRevocation }
          : {}),
        ...(options.webauthnOptions ? { webauthnOptions: options.webauthnOptions } : {}),
        ...(options.verifierKeyPair ? { verifierKeyPair: options.verifierKeyPair } : {}),
        ...(options.verifierId ? { verifierId: options.verifierId } : {}),
        ...(options.now ? { now: options.now() } : {}),
      });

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
