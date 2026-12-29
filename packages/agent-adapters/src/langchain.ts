import {
  attachReceiptToResult,
  executeWithMandateGuard,
  formatSerializedDenial,
} from "./guard.js";
import type {
  AdapterGuardOptions,
  LangChainRunnableConfig,
  LangChainToolLike,
  MandateDenialPayload,
} from "./types.js";

function extractLangChainExtra(config?: LangChainRunnableConfig): unknown {
  if (!config) return undefined;
  const configurable = config.configurable;
  if (configurable && typeof configurable === "object") {
    if (configurable["mandate"]) return configurable["mandate"];
    if (configurable["_meta"]) return { _meta: configurable["_meta"] };
    if (configurable["headers"]) return { headers: configurable["headers"] };
  }
  if (config.metadata && typeof config.metadata === "object") {
    return { _meta: config.metadata };
  }
  return undefined;
}

export interface MandateLangChainOptions<
  TInput extends Record<string, unknown> = Record<string, unknown>,
> extends AdapterGuardOptions<TInput> {
  /**
   * When true, denials are returned as JSON strings (matching string-returning LangChain tools).
   * When false (default), denials are returned as structured MandateDenialPayload objects.
   */
  returnDenialAsString?: boolean;
}

export type MandatedLangChainTool<
  TInput extends Record<string, unknown> = Record<string, unknown>,
  TOutput = unknown,
> = Omit<LangChainToolLike<TInput, TOutput>, "invoke" | "call" | "func"> & {
  invoke?: (
    input: TInput,
    config?: LangChainRunnableConfig,
  ) => Promise<TOutput | MandateDenialPayload | string>;
  call?: (
    input: TInput,
    config?: LangChainRunnableConfig,
  ) => Promise<TOutput | MandateDenialPayload | string>;
  func?: (
    input: TInput,
    runManager?: unknown,
    config?: LangChainRunnableConfig,
  ) => Promise<TOutput | MandateDenialPayload | string>;
};

/**
 * Drop-in wrapper for LangChain.js `tool()` / `StructuredTool` objects.
 * Wraps `invoke`, `call`, and `func` (whichever exist) with Mandate Protocol verification.
 * Never throws uncaught exceptions on denial — returns clean, model-readable denial results.
 */
export function mandateLangChainTool<
  TInput extends Record<string, unknown> = Record<string, unknown>,
  TOutput = unknown,
>(
  tool: LangChainToolLike<TInput, TOutput>,
  guardOptions: MandateLangChainOptions<TInput>,
): MandatedLangChainTool<TInput, TOutput> {
  const formatDeny = (denial: MandateDenialPayload): MandateDenialPayload | string =>
    guardOptions.returnDenialAsString ? formatSerializedDenial(denial) : denial;

  const runGuarded = async (
    input: TInput,
    config: LangChainRunnableConfig | undefined,
    runner: (cleanArgs: TInput) => Promise<TOutput> | TOutput,
  ): Promise<TOutput | MandateDenialPayload | string> => {
    const extra = extractLangChainExtra(config);
    const guarded = await executeWithMandateGuard(
      tool.name,
      (input ?? {}) as TInput,
      extra,
      guardOptions,
      (cleanArgs) => runner(cleanArgs),
    );
    if (!guarded.allowed) {
      return formatDeny(guarded.denial);
    }
    return attachReceiptToResult(
      guarded.result,
      guarded.info.receiptId,
      guardOptions.includeReceiptId,
    ) as TOutput;
  };

  const wrapped: Record<string, unknown> = { ...tool };

  if (typeof tool.invoke === "function") {
    const origInvoke = tool.invoke.bind(tool);
    wrapped["invoke"] = (input: TInput, config?: LangChainRunnableConfig) =>
      runGuarded(input, config, (cleanArgs) => origInvoke(cleanArgs, config));
  }

  if (typeof tool.call === "function") {
    const origCall = tool.call.bind(tool);
    wrapped["call"] = (input: TInput, config?: LangChainRunnableConfig) =>
      runGuarded(input, config, (cleanArgs) => origCall(cleanArgs, config));
  }

  if (typeof tool.func === "function") {
    const origFunc = tool.func.bind(tool);
    wrapped["func"] = (
      input: TInput,
      runManager?: unknown,
      config?: LangChainRunnableConfig,
    ) =>
      runGuarded(input, config, (cleanArgs) =>
        origFunc(cleanArgs, runManager, config),
      );
  }

  return wrapped as MandatedLangChainTool<TInput, TOutput>;
}
