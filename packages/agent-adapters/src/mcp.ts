import {
  computeIntentHash,
  decodeMandateHeaders,
  decodeMcpMandateMeta,
  type MandateErrorCode,
  type McpMandateEnvelope,
} from "@mandate-protocol/sdk";
import {
  withMandateGuard,
  type McpErrorResponse,
} from "@mandate-protocol/mcp-middleware";
import { describeErrorCode, isStepUpPossible, stripProofFields } from "./guard.js";
import type {
  AdapterGuardOptions,
  MandateDenialPayload,
  McpServerToolExtra,
  McpServerToolHandler,
  McpToolResult,
} from "./types.js";

function isMcpErrorResponse(value: unknown): value is McpErrorResponse {
  return (
    Boolean(value) &&
    typeof value === "object" &&
    (value as McpErrorResponse).isError === true
  );
}

/**
 * Drop-in wrapper for official MCP TypeScript SDK `McpServer.tool()` / `McpServer.registerTool()`
 * callbacks. Reuses `withMandateGuard` from `@mandate-protocol/mcp-middleware`, reading the proof
 * from `extra._meta["protocol.mandate/authorization"]` (or headers / `args._mandate`),
 * enriching denials with plain-English reasons + `stepUpPossible`, and attaching the receipt ID on allow.
 */
export function mandateMcpTool<
  TArgs extends Record<string, unknown> = Record<string, unknown>,
  TResult extends McpToolResult = McpToolResult,
>(
  handler: McpServerToolHandler<TArgs, TResult>,
  guardOptions: AdapterGuardOptions<TArgs>,
): (
  args: TArgs & { _mandate?: McpMandateEnvelope },
  extra?: McpServerToolExtra,
) => Promise<McpToolResult> {
  const guarded = withMandateGuard<TArgs, TResult>(
    async (cleanArgs, extraWithCtx) => {
      const res = await handler(cleanArgs, extraWithCtx as McpServerToolExtra & { mandateContext: typeof extraWithCtx.mandateContext });
      const receiptId = extraWithCtx.mandateContext.receipt?.payload?.receiptId;
      if (guardOptions.includeReceiptId !== false && receiptId && res && typeof res === "object") {
        return {
          ...res,
          _meta: {
            ...(res._meta ?? {}),
            "protocol.mandate/receiptId": receiptId,
          },
        };
      }
      return res;
    },
    {
      ...guardOptions,
      returnMcpError: true,
    },
  );

  return async (
    args: TArgs & { _mandate?: McpMandateEnvelope },
    extra: McpServerToolExtra = {},
  ): Promise<TResult | McpToolResult> => {
    const cleanArgs = stripProofFields((args ?? {}) as TArgs);
    const envelope =
      decodeMcpMandateMeta(extra) ??
      (extra.headers ? decodeMandateHeaders(extra.headers) : null) ??
      decodeMcpMandateMeta(args);

    // Also guard agent-signed intentHash when mandate.policy.intentHash is not pinned
    if (
      envelope &&
      !guardOptions.disableAutoIntentParams &&
      envelope.agentRequest?.payload?.intentHash
    ) {
      const intentParams = guardOptions.extractIntentParams
        ? guardOptions.extractIntentParams(cleanArgs)
        : cleanArgs;
      if (intentParams !== undefined) {
        const recomputed = await computeIntentHash({
          action: guardOptions.requiredScope,
          target: guardOptions.target,
          params: intentParams,
        });
        if (recomputed !== envelope.agentRequest.payload.intentHash) {
          const denial: MandateDenialPayload = {
            allowed: false,
            denied: true,
            errorCode: "INTENT_HASH_MISMATCH",
            reason:
              "Live MCP tool arguments do not match agentRequest.payload.intentHash (argument tampering detected)",
            plainEnglishReason: describeErrorCode("INTENT_HASH_MISMATCH"),
            stepUpPossible: false,
          };
          if (guardOptions.onDecision) {
            await guardOptions.onDecision({
              decision: "DENY",
              errorCode: "INTENT_HASH_MISMATCH",
            });
          }
          return {
            isError: true,
            content: [
              {
                type: "text",
                text: JSON.stringify(denial),
              },
            ],
            _meta: {
              errorCode: "INTENT_HASH_MISMATCH",
              stepUpPossible: false,
            },
          };
        }
      }
    }

    const result = await guarded(args, extra);
    if (isMcpErrorResponse(result)) {
      const code = (result._meta?.errorCode ?? "MANDATE_MISSING") as MandateErrorCode;
      let originalReason = "Mandate verification failed";
      const firstText = result.content?.[0]?.text;
      if (typeof firstText === "string") {
        try {
          const parsed = JSON.parse(firstText) as { error?: { message?: string } };
          if (parsed.error?.message) originalReason = parsed.error.message;
        } catch {
          originalReason = firstText;
        }
      }
      const receiptId = result._meta?.receipt?.payload?.receiptId;
      const stepUpPossible = isStepUpPossible(code, envelope?.mandate);
      const denial: MandateDenialPayload = {
        allowed: false,
        denied: true,
        errorCode: code,
        reason: originalReason,
        plainEnglishReason: describeErrorCode(code, originalReason),
        stepUpPossible,
        ...(receiptId ? { receiptId } : {}),
      };
      return {
        isError: true,
        content: [
          {
            type: "text",
            text: JSON.stringify(denial),
          },
        ],
        _meta: {
          errorCode: code,
          stepUpPossible,
          ...(receiptId ? { "protocol.mandate/receiptId": receiptId } : {}),
          ...(result._meta?.receipt ? { receipt: result._meta.receipt } : {}),
        },
      };
    }

    return result;
  };
}
