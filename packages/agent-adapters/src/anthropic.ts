import type { MandateContext } from "@mandate-protocol/mcp-middleware";
import {
  executeWithMandateGuard,
  formatSerializedAllow,
  formatSerializedDenial,
} from "./guard.js";
import type {
  AdapterGuardOptions,
  AnthropicContentBlock,
  AnthropicToolResultBlock,
  AnthropicToolUseBlock,
} from "./types.js";

export type AnthropicToolHandler<
  TArgs extends Record<string, unknown> = Record<string, unknown>,
> = (
  input: TArgs,
  context: {
    toolName: string;
    toolUseId: string;
    mandateContext: MandateContext;
  },
) => Promise<unknown> | unknown;

export interface AnthropicMandatedToolProcessor {
  /** Processes Anthropic content blocks (filters to tool_use) into tool_result blocks. */
  (
    blocks: readonly AnthropicContentBlock[],
    extra?: unknown,
  ): Promise<AnthropicToolResultBlock[]>;
  /** Processes a single tool_use block into a tool_result block. */
  handleBlock(
    block: AnthropicToolUseBlock,
    extra?: unknown,
  ): Promise<AnthropicToolResultBlock>;
  /** Alias for processing an array of Anthropic message content blocks. */
  handleBlocks(
    blocks: readonly AnthropicContentBlock[],
    extra?: unknown,
  ): Promise<AnthropicToolResultBlock[]>;
}

function isToolUseBlock(
  block: AnthropicContentBlock,
): block is AnthropicToolUseBlock {
  return (
    block.type === "tool_use" &&
    typeof (block as AnthropicToolUseBlock).id === "string" &&
    typeof (block as AnthropicToolUseBlock).name === "string"
  );
}

/**
 * Drop-in Anthropic Messages API tool_use -> tool_result processor with Mandate Protocol enforcement.
 * On deny, emits a clean `{ type: "tool_result", tool_use_id, is_error: true, content }` block
 * with the error code, plain-English reason, and whether step-up approval is possible.
 */
export function mandateAnthropicTools(
  handlers: Record<string, AnthropicToolHandler>,
  guardOptions: AdapterGuardOptions<Record<string, unknown>>,
): AnthropicMandatedToolProcessor {
  const handleBlock = async (
    block: AnthropicToolUseBlock,
    extra?: unknown,
  ): Promise<AnthropicToolResultBlock> => {
    const handler = handlers[block.name];
    if (!handler) {
      return {
        type: "tool_result",
        tool_use_id: block.id,
        is_error: true,
        content: JSON.stringify({
          allowed: false,
          denied: true,
          errorCode: "TARGET_DENIED",
          reason: `Unknown tool: ${block.name}`,
          plainEnglishReason: `Tool "${block.name}" is not registered on this server.`,
          stepUpPossible: false,
        }),
      };
    }

    const override = guardOptions.perTool?.[block.name];
    const effectiveOpts = override
      ? { ...guardOptions, ...override }
      : guardOptions;

    const mergedExtra =
      extra ??
      (block._meta
        ? { _meta: block._meta }
        : block._mandate
          ? { _mandate: block._mandate }
          : undefined);

    const guarded = await executeWithMandateGuard(
      block.name,
      block.input ?? {},
      mergedExtra,
      effectiveOpts,
      (cleanArgs, mandateContext) =>
        handler(cleanArgs, {
          toolName: block.name,
          toolUseId: block.id,
          mandateContext,
        }),
    );

    if (!guarded.allowed) {
      return {
        type: "tool_result",
        tool_use_id: block.id,
        is_error: true,
        content: `${guarded.denial.plainEnglishReason} ${formatSerializedDenial(guarded.denial)}`,
      };
    }

    return {
      type: "tool_result",
      tool_use_id: block.id,
      content: formatSerializedAllow(
        guarded.result,
        guarded.info.receiptId,
        effectiveOpts.includeReceiptId,
      ),
    };
  };

  const handleBlocks = async (
    blocks: readonly AnthropicContentBlock[],
    extra?: unknown,
  ): Promise<AnthropicToolResultBlock[]> => {
    const results: AnthropicToolResultBlock[] = [];
    for (const block of blocks) {
      if (!isToolUseBlock(block)) continue;
      results.push(await handleBlock(block, extra));
    }
    return results;
  };

  const processor = Object.assign(
    (blocks: readonly AnthropicContentBlock[], extra?: unknown) =>
      handleBlocks(blocks, extra),
    {
      handleBlock,
      handleBlocks,
    },
  );

  return processor;
}
