import {
  MCP_MANDATE_META_KEY,
  computeIntentHash,
  encodeCompactMandateHeaders,
  encodeCompactMcpMandateMeta,
  encodeMandateHeaders,
  encodeMcpMandateMeta,
  signAgentRequest,
  type KeyPairBundle,
  type McpCompactMandateMeta,
  type McpMandateEnvelope,
  type McpMandateMeta,
  type SignedAgentRequest,
  type SignedMandate,
  type SignedSubMandate,
  type StepUpProof,
} from "@mandate-protocol/sdk";

export interface MandatedToolCallerOptions {
  /** Human-signed root mandate (or delegatable mandate) */
  mandate: SignedMandate;
  /** Executing agent's Ed25519 keypair (or privateKey + publicKeyBase64Url) */
  agentKey: Pick<KeyPairBundle, "privateKey" | "publicKeyBase64Url">;
  /** Target audience URI (e.g. "https://mcp.travel.example") */
  audience: string;
  /** Optional sub-mandate delegation chain */
  subMandates?: SignedSubMandate[];
  /** Default scope/action when not specified per call (defaults to mandate.payload.scopes[0]) */
  defaultScope?: string;
  /** Default target URI template or value (defaults to mandate.payload.allowedTargets[0] or audience + "/" + toolName) */
  defaultTarget?: string | ((toolName: string) => string);
  /** Default currency (defaults to mandate.payload.currency) */
  defaultCurrency?: string;
  /** Emit compact mp1.* wire tokens in headers and _meta (default: false) */
  compact?: boolean;
  /** Optional deterministic clock (Unix seconds) */
  now?: () => number;
}

export interface BuildToolProofOptions {
  /** Scope/action to sign (defaults to defaultScope or mandate.payload.scopes[0]) */
  scope?: string;
  /** Target URI to sign (defaults to defaultTarget or mandate.payload.allowedTargets[0]) */
  target?: string;
  /** Monetary amount to sign (auto-detected from args.amount if numeric and omitted) */
  amount?: number;
  /** Exact decimal amount string */
  amountDecimal?: string;
  /** Currency code (defaults to args.currency or mandate.payload.currency) */
  currency?: string;
  /** Request method label (default: "MCP_TOOL") */
  method?: string;
  /** Custom nonce (auto-generated UUID if omitted) */
  nonce?: string;
  /** Override timestamp (Unix seconds) */
  timestamp?: number;
  /** Optional human step-up proof for high-value actions */
  stepUpProof?: StepUpProof;
  /** Optional ISO-2 country code */
  country?: string;
  /** Custom params object to bind into intentHash (defaults to tool args) */
  intentParams?: Record<string, unknown>;
}

export interface MandatedToolProof {
  toolName: string;
  action: string;
  target: string;
  intentHash: string;
  mandate: SignedMandate;
  agentRequest: SignedAgentRequest;
  subMandates?: SignedSubMandate[];
  envelope: McpMandateEnvelope;
  /** Ready-to-spread MCP _meta object: { _meta: { "protocol.mandate/authorization": ... } } */
  meta: McpMandateMeta | McpCompactMandateMeta;
  /** Just the inner _meta record: { "protocol.mandate/authorization": ... } */
  _meta: Record<string, unknown>;
  /** Ready-to-send HTTP headers (X-Mandate / X-Mandate-Request or X-Mandate-Token / X-Mandate-Proof) */
  headers: Record<string, string>;
  /** Tool arguments with _mandate attached for single-object tool frameworks */
  argsWithMandate: Record<string, unknown>;
}

export interface MandatedToolCaller {
  /** Builds a signed agent request bound to toolName + args via intentHash. */
  buildProof(
    toolName: string,
    args: Record<string, unknown>,
    options?: BuildToolProofOptions,
  ): Promise<MandatedToolProof>;
  /** Convenience helper returning an MCP tools/call params object with _meta attached. */
  attachToMcpCall(
    toolName: string,
    args: Record<string, unknown>,
    options?: BuildToolProofOptions,
  ): Promise<{
    name: string;
    arguments: Record<string, unknown>;
    _meta: Record<string, unknown>;
  }>;
  /** Convenience helper returning args with _mandate attached. */
  attachToArgs<TArgs extends Record<string, unknown>>(
    toolName: string,
    args: TArgs,
    options?: BuildToolProofOptions,
  ): Promise<TArgs & { _mandate: McpMandateEnvelope }>;
}

function stripMetaKeys(args: Record<string, unknown>): Record<string, unknown> {
  const clean: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(args)) {
    if (k === "_mandate" || k === "_meta") continue;
    clean[k] = v;
  }
  return clean;
}

/**
 * Agent-side helper that signs tool calls with a Mandate Protocol agent request
 * cryptographically bound to the tool's arguments via SHA-256 canonical intentHash.
 */
export function createMandatedToolCaller(
  options: MandatedToolCallerOptions,
): MandatedToolCaller {
  const resolveTarget = (toolName: string, explicit?: string): string => {
    if (explicit) return explicit;
    if (typeof options.defaultTarget === "function") {
      return options.defaultTarget(toolName);
    }
    if (typeof options.defaultTarget === "string") {
      return options.defaultTarget;
    }
    const firstAllowed = options.mandate.payload.allowedTargets[0];
    if (firstAllowed) return firstAllowed;
    const base = options.audience.replace(/\/+$/, "");
    return `${base}/${toolName}`;
  };

  const resolveScope = (toolName: string, explicit?: string): string => {
    if (explicit) return explicit;
    if (options.defaultScope) return options.defaultScope;
    const firstScope = options.mandate.payload.scopes[0];
    return firstScope ?? toolName;
  };

  const buildProof = async (
    toolName: string,
    args: Record<string, unknown>,
    callOpts: BuildToolProofOptions = {},
  ): Promise<MandatedToolProof> => {
    const cleanArgs = stripMetaKeys(args);
    const action = resolveScope(toolName, callOpts.scope);
    const target = resolveTarget(toolName, callOpts.target);
    const intentParams = callOpts.intentParams ?? cleanArgs;
    const intentHash = await computeIntentHash({
      action,
      target,
      params: intentParams,
    });

    const inferredAmount =
      callOpts.amount !== undefined
        ? callOpts.amount
        : typeof cleanArgs["amount"] === "number"
          ? cleanArgs["amount"]
          : undefined;

    const inferredCurrency =
      callOpts.currency ??
      (typeof cleanArgs["currency"] === "string" ? cleanArgs["currency"] : undefined) ??
      options.defaultCurrency ??
      options.mandate.payload.currency;

    const activeJti =
      options.subMandates && options.subMandates.length > 0
        ? options.subMandates[options.subMandates.length - 1]!.payload.jti
        : options.mandate.payload.jti;

    const timestamp =
      callOpts.timestamp ??
      (options.now ? options.now() : Math.floor(Date.now() / 1000));

    const agentRequest = await signAgentRequest(
      {
        method: callOpts.method ?? "MCP_TOOL",
        target,
        action,
        mandateJti: activeJti,
        intentHash,
        timestamp,
        ...(callOpts.nonce ? { nonce: callOpts.nonce } : {}),
        ...(inferredAmount !== undefined ? { amount: inferredAmount } : {}),
        ...(callOpts.amountDecimal !== undefined
          ? { amountDecimal: callOpts.amountDecimal }
          : {}),
        ...(inferredCurrency !== undefined ? { currency: inferredCurrency } : {}),
        ...(callOpts.stepUpProof ? { stepUpProof: callOpts.stepUpProof, stepUpApproved: true } : {}),
        ...(callOpts.country !== undefined ? { country: callOpts.country } : {}),
      },
      options.agentKey.privateKey,
      options.agentKey.publicKeyBase64Url,
    );

    const envelope: McpMandateEnvelope = {
      mandate: options.mandate,
      agentRequest,
      ...(options.subMandates && options.subMandates.length > 0
        ? { subMandates: options.subMandates }
        : {}),
    };

    const meta = options.compact
      ? encodeCompactMcpMandateMeta(options.mandate, agentRequest, options.subMandates)
      : encodeMcpMandateMeta(options.mandate, agentRequest, options.subMandates);

    const headers = options.compact
      ? encodeCompactMandateHeaders(options.mandate, agentRequest, options.subMandates)
      : encodeMandateHeaders(options.mandate, agentRequest, options.subMandates);

    return {
      toolName,
      action,
      target,
      intentHash,
      mandate: options.mandate,
      agentRequest,
      ...(options.subMandates && options.subMandates.length > 0
        ? { subMandates: options.subMandates }
        : {}),
      envelope,
      meta,
      _meta: {
        [MCP_MANDATE_META_KEY]: meta._meta[MCP_MANDATE_META_KEY],
      },
      headers,
      argsWithMandate: {
        ...cleanArgs,
        _mandate: envelope,
      },
    };
  };

  return {
    buildProof,
    async attachToMcpCall(toolName, args, callOpts) {
      const proof = await buildProof(toolName, args, callOpts);
      return {
        name: toolName,
        arguments: stripMetaKeys(args),
        _meta: proof._meta,
      };
    },
    async attachToArgs<TArgs extends Record<string, unknown>>(
      toolName: string,
      args: TArgs,
      callOpts?: BuildToolProofOptions,
    ) {
      const proof = await buildProof(toolName, args, callOpts);
      return {
        ...stripMetaKeys(args),
        _mandate: proof.envelope,
      } as TArgs & { _mandate: McpMandateEnvelope };
    },
  };
}
