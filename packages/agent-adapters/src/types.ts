import type {
  HeaderBag,
  KeyPairBundle,
  MandateErrorCode,
  McpMandateEnvelope,
  McpMandateMeta,
  McpCompactMandateMeta,
  SignedAgentRequest,
  SignedExecutionReceipt,
  SignedMandate,
  SignedSubMandate,
} from "@mandate-protocol/sdk";
import type {
  MandateContext,
  MandateGuardOptions,
  McpToolExtra,
} from "@mandate-protocol/mcp-middleware";

/**
 * Structured, model-readable denial payload returned by adapters when a mandate
 * check fails. Never thrown as an uncaught crash into an agent loop.
 */
export interface MandateDenialPayload {
  allowed: false;
  denied: true;
  errorCode: MandateErrorCode;
  reason: string;
  plainEnglishReason: string;
  stepUpPossible: boolean;
  receiptId?: string;
}

/** Metadata surfaced alongside allowed tool executions. */
export interface MandateAllowInfo {
  receiptId?: string;
  remainingBudget?: number;
  mandateContext: MandateContext;
}

/** Anything an adapter can extract a Mandate proof envelope from. */
export type ProofSource =
  | McpMandateEnvelope
  | McpMandateMeta
  | McpCompactMandateMeta
  | HeaderBag
  | Record<string, unknown>
  | null
  | undefined;

export interface ProofResolutionContext {
  toolName: string;
  args: Record<string, unknown>;
  extra?: unknown;
}

/**
 * Shared guard options for all agent-framework adapters.
 * Extends MandateGuardOptions from @mandate-protocol/mcp-middleware.
 */
export interface AdapterGuardOptions<TArgs = Record<string, unknown>>
  extends MandateGuardOptions<TArgs> {
  /**
   * Optional out-of-band proof resolver (e.g. from agent session context or HTTP headers)
   * for frameworks where the model only supplies tool arguments.
   */
  resolveProof?: (
    ctx: ProofResolutionContext,
  ) => ProofSource | Promise<ProofSource>;
  /**
   * Attach the signed receipt ID on allow results when a verifierKeyPair is configured
   * (default: true).
   */
  includeReceiptId?: boolean;
  /**
   * Optional per-tool overrides for multi-tool dispatchers (OpenAI / Anthropic).
   */
  perTool?: Record<string, Partial<AdapterGuardOptions<TArgs>>>;
}

// ---------------------------------------------------------------------------
// OpenAI Agents SDK + Chat Completions + Responses API structural types
// ---------------------------------------------------------------------------

/** Structural match for @openai/agents tool() definition input. */
export interface OpenAIFunctionToolDefinition<
  TArgs extends Record<string, unknown> = Record<string, unknown>,
  TResult = unknown,
> {
  type?: "function";
  name: string;
  description?: string;
  parameters?: unknown;
  strict?: boolean;
  execute: (
    input: TArgs,
    context?: unknown,
    details?: unknown,
  ) => Promise<TResult> | TResult;
}

/** Structural match for @openai/agents FunctionTool (returned by tool()). */
export interface OpenAIFunctionTool<TResult = unknown> {
  type?: "function";
  name: string;
  description?: string;
  parameters?: unknown;
  strict?: boolean;
  invoke: (
    runContext: unknown,
    input: string | Record<string, unknown>,
    details?: unknown,
  ) => Promise<TResult> | TResult;
}

export type OpenAIToolLike<
  TArgs extends Record<string, unknown> = Record<string, unknown>,
  TResult = unknown,
> = OpenAIFunctionToolDefinition<TArgs, TResult> | OpenAIFunctionTool<TResult>;

/** OpenAI Chat Completions API assistant message tool_call shape. */
export interface OpenAIChatToolCall {
  id: string;
  type: "function";
  function: {
    name: string;
    arguments: string;
  };
  /** Optional Mandate proof carrier attached by the agent runtime */
  _meta?: Record<string, unknown>;
  _mandate?: McpMandateEnvelope;
}

/** OpenAI Chat Completions API tool result message shape. */
export interface OpenAIChatToolResultMessage {
  role: "tool";
  tool_call_id: string;
  content: string;
}

/** OpenAI Responses API function_call output item shape. */
export interface OpenAIResponsesFunctionCall {
  type: "function_call";
  id?: string;
  call_id: string;
  name: string;
  arguments: string;
  /** Optional Mandate proof carrier attached by the agent runtime */
  _meta?: Record<string, unknown>;
  _mandate?: McpMandateEnvelope;
}

/** OpenAI Responses API function_call_output input item shape. */
export interface OpenAIResponsesFunctionCallOutput {
  type: "function_call_output";
  call_id: string;
  output: string;
}

export type OpenAIToolCall = OpenAIChatToolCall | OpenAIResponsesFunctionCall;
export type OpenAIToolResult =
  | OpenAIChatToolResultMessage
  | OpenAIResponsesFunctionCallOutput;

// ---------------------------------------------------------------------------
// Anthropic Messages API structural types
// ---------------------------------------------------------------------------

export interface AnthropicTextBlock {
  type: "text";
  text: string;
}

/** Anthropic Messages API tool_use content block. */
export interface AnthropicToolUseBlock {
  type: "tool_use";
  id: string;
  name: string;
  input: Record<string, unknown>;
  /** Optional Mandate proof carrier attached by the agent runtime */
  _meta?: Record<string, unknown>;
  _mandate?: McpMandateEnvelope;
}

export type AnthropicContentBlock =
  | AnthropicTextBlock
  | AnthropicToolUseBlock
  | { type: string; [key: string]: unknown };

/** Anthropic Messages API tool_result content block. */
export interface AnthropicToolResultBlock {
  type: "tool_result";
  tool_use_id: string;
  content: string;
  is_error?: boolean;
}

// ---------------------------------------------------------------------------
// LangChain.js (@langchain/core/tools) structural types
// ---------------------------------------------------------------------------

export interface LangChainRunnableConfig {
  configurable?: Record<string, unknown>;
  metadata?: Record<string, unknown>;
  tags?: string[];
  [key: string]: unknown;
}

/** Structural match for @langchain/core/tools StructuredTool / tool(). */
export interface LangChainToolLike<
  TInput extends Record<string, unknown> = Record<string, unknown>,
  TOutput = unknown,
> {
  name: string;
  description?: string;
  schema?: unknown;
  invoke?: (
    input: TInput,
    config?: LangChainRunnableConfig,
  ) => Promise<TOutput> | TOutput;
  call?: (
    input: TInput,
    config?: LangChainRunnableConfig,
  ) => Promise<TOutput> | TOutput;
  func?: (
    input: TInput,
    runManager?: unknown,
    config?: LangChainRunnableConfig,
  ) => Promise<TOutput> | TOutput;
  [key: string]: unknown;
}

// ---------------------------------------------------------------------------
// Official MCP TypeScript SDK (@modelcontextprotocol/sdk) structural types
// ---------------------------------------------------------------------------

export interface McpTextContent {
  type: "text";
  text: string;
}

export interface McpToolResult {
  content: Array<McpTextContent | { type: string; [key: string]: unknown }>;
  structuredContent?: Record<string, unknown>;
  isError?: boolean;
  _meta?: Record<string, unknown>;
}

export interface McpServerToolExtra extends McpToolExtra {
  signal?: AbortSignal;
  requestId?: string | number;
  sessionId?: string;
}

export type McpServerToolHandler<
  TArgs extends Record<string, unknown> = Record<string, unknown>,
  TResult extends McpToolResult = McpToolResult,
> = (
  args: TArgs,
  extra: McpServerToolExtra & { mandateContext: MandateContext },
) => Promise<TResult> | TResult;

// Re-export key SDK types for caller ergonomics
export type {
  HeaderBag,
  KeyPairBundle,
  MandateContext,
  MandateErrorCode,
  McpMandateEnvelope,
  McpMandateMeta,
  McpCompactMandateMeta,
  SignedAgentRequest,
  SignedExecutionReceipt,
  SignedMandate,
  SignedSubMandate,
};
