import type { MandateContext } from "@mandate-protocol/mcp-middleware";
import {
  attachReceiptToResult,
  executeWithMandateGuard,
  formatSerializedAllow,
  formatSerializedDenial,
} from "./guard.js";
import type {
  AdapterGuardOptions,
  MandateDenialPayload,
  OpenAIChatToolCall,
  OpenAIChatToolResultMessage,
  OpenAIFunctionTool,
  OpenAIFunctionToolDefinition,
  OpenAIResponsesFunctionCall,
  OpenAIResponsesFunctionCallOutput,
  OpenAIToolCall,
  OpenAIToolLike,
  OpenAIToolResult,
} from "./types.js";

function parseJsonArgs(raw: string): { ok: true; value: Record<string, unknown> } | { ok: false; error: string } {
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { ok: false, error: "Tool arguments JSON must decode to an object" };
    }
    return { ok: true, value: parsed as Record<string, unknown> };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Invalid JSON in tool arguments",
    };
  }
}

function isResponsesCall(call: OpenAIToolCall): call is OpenAIResponsesFunctionCall {
  return call.type === "function_call";
}

function resolveToolOptions<TArgs extends Record<string, unknown>>(
  toolName: string,
  base: AdapterGuardOptions<TArgs>,
): AdapterGuardOptions<TArgs> {
  const override = base.perTool?.[toolName];
  if (!override) return base;
  return { ...base, ...override };
}

/**
 * Drop-in wrapper for an OpenAI Agents SDK tool() definition or compiled FunctionTool.
 * Enforces Mandate Protocol verification before running execute()/invoke().
 * Denials return a clean, model-readable MandateDenialPayload (never thrown crashes).
 */
export function mandateOpenAITool<
  TArgs extends Record<string, unknown> = Record<string, unknown>,
  TResult = unknown,
>(
  toolDef: OpenAIFunctionToolDefinition<TArgs, TResult>,
  guardOptions: AdapterGuardOptions<TArgs>,
): OpenAIFunctionToolDefinition<TArgs, TResult | MandateDenialPayload>;
export function mandateOpenAITool<TResult = unknown>(
  toolDef: OpenAIFunctionTool<TResult>,
  guardOptions: AdapterGuardOptions<Record<string, unknown>>,
): OpenAIFunctionTool<TResult | string>;
export function mandateOpenAITool<
  TArgs extends Record<string, unknown> = Record<string, unknown>,
  TResult = unknown,
>(
  toolDef: OpenAIToolLike<TArgs, TResult>,
  guardOptions: AdapterGuardOptions<TArgs>,
): OpenAIToolLike<TArgs, unknown> {
  if ("execute" in toolDef && typeof toolDef.execute === "function") {
    const originalExecute = toolDef.execute;
    return {
      ...toolDef,
      async execute(input: TArgs, context?: unknown, details?: unknown) {
        const guarded = await executeWithMandateGuard(
          toolDef.name,
          (input ?? {}) as TArgs,
          context,
          guardOptions,
          (cleanArgs) => originalExecute(cleanArgs, context, details),
        );
        if (!guarded.allowed) {
          return guarded.denial;
        }
        return attachReceiptToResult(
          guarded.result,
          guarded.info.receiptId,
          guardOptions.includeReceiptId,
        );
      },
    };
  }

  const fnTool = toolDef as OpenAIFunctionTool<TResult>;
  const originalInvoke = fnTool.invoke;
  return {
    ...fnTool,
    async invoke(
      runContext: unknown,
      input: string | Record<string, unknown>,
      details?: unknown,
    ) {
      let argsObj: Record<string, unknown>;
      if (typeof input === "string") {
        const parsed = parseJsonArgs(input);
        if (!parsed.ok) {
          return JSON.stringify({
            allowed: false,
            denied: true,
            errorCode: "MANDATE_MALFORMED",
            reason: parsed.error,
            plainEnglishReason: `Tool arguments were not valid JSON: ${parsed.error}`,
            stepUpPossible: false,
          });
        }
        argsObj = parsed.value;
      } else {
        argsObj = input ?? {};
      }

      const guarded = await executeWithMandateGuard(
        fnTool.name,
        argsObj as TArgs,
        runContext,
        guardOptions,
        (cleanArgs) =>
          originalInvoke(
            runContext,
            typeof input === "string" ? JSON.stringify(cleanArgs) : cleanArgs,
            details,
          ),
      );
      if (!guarded.allowed) {
        return formatSerializedDenial(guarded.denial);
      }
      return formatSerializedAllow(
        guarded.result,
        guarded.info.receiptId,
        guardOptions.includeReceiptId,
      );
    },
  };
}

export type OpenAIToolHandler<TArgs extends Record<string, unknown> = Record<string, unknown>> = (
  args: TArgs,
  context: {
    toolName: string;
    callId: string;
    mandateContext: MandateContext;
  },
) => Promise<unknown> | unknown;

/**
 * Processes an array of OpenAI Chat Completions `tool_calls` or Responses API `function_call`
 * items through Mandate Protocol verification and returns matching tool result messages.
 * Denials become clean, model-readable error messages (never thrown crashes).
 */
export async function handleOpenAIToolCalls(
  toolCalls: OpenAIChatToolCall[],
  handlers: Record<string, OpenAIToolHandler>,
  guardOptions: AdapterGuardOptions<Record<string, unknown>>,
): Promise<OpenAIChatToolResultMessage[]>;
export async function handleOpenAIToolCalls(
  toolCalls: OpenAIResponsesFunctionCall[],
  handlers: Record<string, OpenAIToolHandler>,
  guardOptions: AdapterGuardOptions<Record<string, unknown>>,
): Promise<OpenAIResponsesFunctionCallOutput[]>;
export async function handleOpenAIToolCalls(
  toolCalls: OpenAIToolCall[],
  handlers: Record<string, OpenAIToolHandler>,
  guardOptions: AdapterGuardOptions<Record<string, unknown>>,
): Promise<OpenAIToolResult[]>;
export async function handleOpenAIToolCalls(
  toolCalls: OpenAIToolCall[],
  handlers: Record<string, OpenAIToolHandler>,
  guardOptions: AdapterGuardOptions<Record<string, unknown>>,
): Promise<OpenAIToolResult[]> {
  const results: OpenAIToolResult[] = [];

  for (const call of toolCalls) {
    const isResponses = isResponsesCall(call);
    const callId = isResponses ? call.call_id : call.id;
    const toolName = isResponses ? call.name : call.function.name;
    const rawArguments = isResponses ? call.arguments : call.function.arguments;

    const wrapResult = (payload: string): OpenAIToolResult =>
      isResponses
        ? { type: "function_call_output", call_id: callId, output: payload }
        : { role: "tool", tool_call_id: callId, content: payload };

    const handler = handlers[toolName];
    if (!handler) {
      results.push(
        wrapResult(
          JSON.stringify({
            allowed: false,
            denied: true,
            errorCode: "TARGET_DENIED",
            reason: `Unknown tool: ${toolName}`,
            plainEnglishReason: `Tool "${toolName}" is not registered on this server.`,
            stepUpPossible: false,
          }),
        ),
      );
      continue;
    }

    const parsed = parseJsonArgs(rawArguments);
    if (!parsed.ok) {
      results.push(
        wrapResult(
          JSON.stringify({
            allowed: false,
            denied: true,
            errorCode: "MANDATE_MALFORMED",
            reason: parsed.error,
            plainEnglishReason: `Tool arguments could not be parsed as JSON: ${parsed.error}`,
            stepUpPossible: false,
          }),
        ),
      );
      continue;
    }

    const effectiveOpts = resolveToolOptions(toolName, guardOptions);
    const extra = call._meta
      ? { _meta: call._meta }
      : call._mandate
        ? { _mandate: call._mandate }
        : undefined;

    const guarded = await executeWithMandateGuard(
      toolName,
      parsed.value,
      extra,
      effectiveOpts,
      (cleanArgs, mandateContext) =>
        handler(cleanArgs, { toolName, callId, mandateContext }),
    );

    if (!guarded.allowed) {
      results.push(wrapResult(formatSerializedDenial(guarded.denial)));
    } else {
      results.push(
        wrapResult(
          formatSerializedAllow(
            guarded.result,
            guarded.info.receiptId,
            effectiveOpts.includeReceiptId,
          ),
        ),
      );
    }
  }

  return results;
}
