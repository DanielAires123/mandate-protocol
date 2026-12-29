import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { canonicalize, sha256Base64Url } from "./canonical.js";
import { verifyExecutionReceipt } from "./mandate.js";
import type { KvNamespaceLike } from "./stores.js";
import type { SignedExecutionReceipt } from "./types.js";

export const GENESIS_PREV_HASH = "0".repeat(64);
export const LEDGER_PROTOCOL_VERSION = "0.6.0";

export interface ReceiptLedgerEntry {
  index: number;
  prevHash: string;
  entryHash: string;
  appendedAt: number;
  receipt: SignedExecutionReceipt;
}

export interface VerifyLedgerOptions {
  /** Also verify the verifier's Ed25519 signature on every receipt (default: true) */
  verifySignatures?: boolean;
  /** Optional pinned verifier public key that every receipt must be signed by */
  expectedVerifierPublicKey?: string;
}

export interface LedgerVerificationResult {
  valid: boolean;
  count: number;
  headHash: string;
  brokenAtIndex?: number;
  reason?: string;
}

export interface ComplianceBundleMetadata {
  bundleId?: string;
  organization: string;
  purpose: string;
  generatedBy?: string;
  caseReference?: string;
  notes?: string;
  /** Protocol version recorded in the exported bundle (default: "0.6.0") */
  protocolVersion?: string;
}

export interface ComplianceBundle {
  version: string;
  exportedAt: string;
  metadata: ComplianceBundleMetadata & { bundleId: string };
  verification: LedgerVerificationResult;
  chainHeadHash: string;
  merkleRoot: string;
  entryCount: number;
  summary: {
    allowed: number;
    denied: number;
    totalAmountByCurrency: Record<string, number>;
  };
  entries: ReceiptLedgerEntry[];
  /** Self-contained canonical JSON export */
  json: string;
  /** Self-contained human-readable Markdown audit/chargeback defense report */
  markdown: string;
}

/**
 * Common append-only interface satisfied by ReceiptLedger, FileReceiptLedger, and KvReceiptLedger.
 */
export interface ReceiptLedgerLike {
  append(receipt: SignedExecutionReceipt, appendedAt?: number): Promise<ReceiptLedgerEntry>;
}

/**
 * Computes the deterministic hash-chain entry digest:
 *   entryHash = SHA-256-base64url(canonical({ index, prevHash, receipt }))
 */
export async function computeLedgerEntryHash(
  index: number,
  prevHash: string,
  receipt: SignedExecutionReceipt,
): Promise<string> {
  return sha256Base64Url(canonicalize({ index, prevHash, receipt }));
}

/**
 * Computes a binary SHA-256 Merkle root over an ordered list of entry hashes.
 */
export async function computeMerkleRoot(hashes: string[]): Promise<string> {
  if (hashes.length === 0) {
    return GENESIS_PREV_HASH;
  }
  let level = [...hashes];
  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i]!;
      const right = level[i + 1] ?? left;
      next.push(await sha256Base64Url(`${left}:${right}`));
    }
    level = next;
  }
  return level[0]!;
}

/**
 * Verifies a hash-chained execution receipt ledger.
 * Detects any insertion, deletion, reordering, or single-byte modification in any entry or receipt.
 */
export async function verifyLedger(
  entries: ReceiptLedgerEntry[],
  options: VerifyLedgerOptions = {},
): Promise<LedgerVerificationResult> {
  if (!Array.isArray(entries)) {
    return {
      valid: false,
      count: 0,
      headHash: GENESIS_PREV_HASH,
      brokenAtIndex: 0,
      reason: "Ledger entries must be an array",
    };
  }
  if (entries.length === 0) {
    return {
      valid: true,
      count: 0,
      headHash: GENESIS_PREV_HASH,
    };
  }

  const verifySigs = options.verifySignatures ?? true;
  let expectedPrevHash = GENESIS_PREV_HASH;

  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    if (!entry || typeof entry !== "object" || !entry.receipt || !entry.receipt.payload) {
      return {
        valid: false,
        count: entries.length,
        headHash: expectedPrevHash,
        brokenAtIndex: i,
        reason: `Entry at index ${i} is malformed`,
      };
    }
    if (entry.index !== i) {
      return {
        valid: false,
        count: entries.length,
        headHash: expectedPrevHash,
        brokenAtIndex: i,
        reason: `Index discontinuity at position ${i} (expected ${i}, got ${String(entry.index)})`,
      };
    }
    if (entry.prevHash !== expectedPrevHash) {
      return {
        valid: false,
        count: entries.length,
        headHash: expectedPrevHash,
        brokenAtIndex: i,
        reason: `Hash chain broken at index ${i}: prevHash mismatch`,
      };
    }
    const recomputedHash = await computeLedgerEntryHash(entry.index, entry.prevHash, entry.receipt);
    if (entry.entryHash !== recomputedHash) {
      return {
        valid: false,
        count: entries.length,
        headHash: expectedPrevHash,
        brokenAtIndex: i,
        reason: `Tamper detected at index ${i}: entryHash does not match canonical receipt content`,
      };
    }
    if (verifySigs) {
      if (
        options.expectedVerifierPublicKey &&
        entry.receipt.verifierPublicKey !== options.expectedVerifierPublicKey
      ) {
        return {
          valid: false,
          count: entries.length,
          headHash: expectedPrevHash,
          brokenAtIndex: i,
          reason: `Receipt at index ${i} was signed by an unexpected verifier key`,
        };
      }
      const sigOk = await verifyExecutionReceipt(entry.receipt);
      if (!sigOk) {
        return {
          valid: false,
          count: entries.length,
          headHash: expectedPrevHash,
          brokenAtIndex: i,
          reason: `Receipt Ed25519 signature invalid at index ${i}`,
        };
      }
    }
    expectedPrevHash = entry.entryHash;
  }

  return {
    valid: true,
    count: entries.length,
    headHash: expectedPrevHash,
  };
}

/**
 * Exports a self-contained JSON + Markdown compliance / chargeback defense audit bundle
 * with cryptographic chain head hash and Merkle root.
 */
export async function exportComplianceBundle(
  entries: ReceiptLedgerEntry[],
  metadata: ComplianceBundleMetadata,
  verifyOptions?: VerifyLedgerOptions,
): Promise<ComplianceBundle> {
  const exportedAt = new Date().toISOString();
  const bundleId = metadata.bundleId ?? globalThis.crypto.randomUUID();
  const protocolVersion = metadata.protocolVersion ?? LEDGER_PROTOCOL_VERSION;
  const verification = await verifyLedger(entries, verifyOptions);
  const merkleRoot = await computeMerkleRoot(entries.map((e) => e.entryHash));
  const chainHeadHash = entries.length > 0 ? entries[entries.length - 1]!.entryHash : GENESIS_PREV_HASH;

  let allowed = 0;
  let denied = 0;
  const totalAmountByCurrency: Record<string, number> = {};

  for (const e of entries) {
    const p = e.receipt.payload;
    if (p.decision === "ALLOW") {
      allowed++;
      if (p.amount !== undefined && p.amount > 0) {
        const cur = (p.currency ?? "UNSPECIFIED").toUpperCase();
        const prev = totalAmountByCurrency[cur] ?? 0;
        totalAmountByCurrency[cur] = Math.round((prev + p.amount) * 1_000_000) / 1_000_000;
      }
    } else {
      denied++;
    }
  }

  const fullMeta = { ...metadata, bundleId, protocolVersion };
  const summary = { allowed, denied, totalAmountByCurrency };

  const jsonPayload = {
    version: protocolVersion,
    exportedAt,
    metadata: fullMeta,
    verification,
    chainHeadHash,
    merkleRoot,
    entryCount: entries.length,
    summary,
    entries,
  };
  const json = JSON.stringify(jsonPayload, null, 2);

  const currencySummary =
    Object.keys(totalAmountByCurrency).length > 0
      ? Object.entries(totalAmountByCurrency)
          .map(([c, v]) => `${v} ${c}`)
          .join(", ")
      : "None";

  const lines: string[] = [
    `# Mandate Protocol — Compliance & Audit Defense Bundle`,
    ``,
    `- **Bundle ID:** \`${bundleId}\``,
    `- **Protocol Version:** \`${protocolVersion}\``,
    `- **Exported At (UTC):** ${exportedAt}`,
    `- **Organization:** ${metadata.organization}`,
    `- **Purpose:** ${metadata.purpose}`,
    ...(metadata.caseReference ? [`- **Case Reference:** ${metadata.caseReference}`] : []),
    ...(metadata.generatedBy ? [`- **Generated By:** ${metadata.generatedBy}`] : []),
    `- **Ledger Integrity:** ${verification.valid ? "VERIFIED (INTACT)" : `BROKEN at index ${verification.brokenAtIndex}: ${verification.reason}`}`,
    `- **Chain Head Hash:** \`${chainHeadHash}\``,
    `- **Merkle Root:** \`${merkleRoot}\``,
    `- **Receipts:** ${entries.length} total (${allowed} ALLOW, ${denied} DENY)`,
    `- **Authorized Volume:** ${currencySummary}`,
    ``,
    `## Hash-Chained Execution Receipts`,
    ``,
    `| # | Decision | Action | Target | Amount | Mandate JTI | Entry Hash |`,
    `|---|----------|--------|--------|--------|-------------|------------|`,
  ];

  for (const e of entries) {
    const p = e.receipt.payload;
    const amt = p.amount !== undefined ? `${p.amount}${p.currency ? " " + p.currency : ""}` : "—";
    const dec = p.decision === "ALLOW" ? "ALLOW" : `DENY (${p.errorCode ?? "ERR"})`;
    lines.push(
      `| ${e.index} | ${dec} | \`${p.action}\` | \`${p.target}\` | ${amt} | \`${p.mandateJti ?? "—"}\` | \`${e.entryHash.slice(0, 16)}…\` |`,
    );
  }

  if (metadata.notes) {
    lines.push(``, `## Notes`, ``, metadata.notes);
  }

  return {
    ...jsonPayload,
    json,
    markdown: lines.join("\n") + "\n",
  };
}

/**
 * Append-only tamper-evident hash-chained execution receipt ledger.
 */
export class ReceiptLedger implements ReceiptLedgerLike {
  protected readonly entries: ReceiptLedgerEntry[] = [];

  constructor(initialEntries?: ReceiptLedgerEntry[]) {
    if (initialEntries && initialEntries.length > 0) {
      for (const e of initialEntries) {
        this.entries.push(structuredClone(e));
      }
    }
  }

  async append(
    receipt: SignedExecutionReceipt,
    appendedAt: number = Math.floor(Date.now() / 1000),
  ): Promise<ReceiptLedgerEntry> {
    const index = this.entries.length;
    const prevHash = index === 0 ? GENESIS_PREV_HASH : this.entries[index - 1]!.entryHash;
    const entryHash = await computeLedgerEntryHash(index, prevHash, receipt);
    const entry: ReceiptLedgerEntry = {
      index,
      prevHash,
      entryHash,
      appendedAt,
      receipt: structuredClone(receipt),
    };
    this.entries.push(entry);
    return structuredClone(entry);
  }

  getEntries(): ReceiptLedgerEntry[] {
    return this.entries.map((e) => structuredClone(e));
  }

  getHeadHash(): string {
    return this.entries.length === 0
      ? GENESIS_PREV_HASH
      : this.entries[this.entries.length - 1]!.entryHash;
  }

  size(): number {
    return this.entries.length;
  }

  async verify(options?: VerifyLedgerOptions): Promise<LedgerVerificationResult> {
    return verifyLedger(this.entries, options);
  }

  async exportComplianceBundle(
    metadata: ComplianceBundleMetadata,
    verifyOptions?: VerifyLedgerOptions,
  ): Promise<ComplianceBundle> {
    return exportComplianceBundle(this.getEntries(), metadata, verifyOptions);
  }
}

// ---------------------------------------------------------------------------
// Persistent Hash-Chained Receipt Ledgers (v0.3.0)
// ---------------------------------------------------------------------------

interface PersistedLedgerFile {
  version: 1;
  protocolVersion: string;
  entries: ReceiptLedgerEntry[];
}

/**
 * Zero-dependency Node persistent hash-chained execution receipt ledger.
 * Backed by atomic temp-file + fs.renameSync JSON storage so hash-chained receipts
 * survive crashes and restarts. Use `FileReceiptLedger.open()` to verify integrity on load.
 */
export class FileReceiptLedger extends ReceiptLedger {
  private readonly filePath: string;

  constructor(filePath: string) {
    if (!filePath || typeof filePath !== "string") {
      throw new Error("FileReceiptLedger requires a valid filePath");
    }
    super(FileReceiptLedger.readEntriesFromDisk(filePath));
    this.filePath = filePath;
  }

  /**
   * Opens a FileReceiptLedger and immediately verifies its hash-chain integrity on load.
   * Throws if any persisted entry was tampered with or truncated.
   */
  static async open(
    filePath: string,
    verifyOptions?: VerifyLedgerOptions,
  ): Promise<FileReceiptLedger> {
    const ledger = new FileReceiptLedger(filePath);
    const check = await ledger.verify(verifyOptions);
    if (!check.valid) {
      throw new Error(
        `FileReceiptLedger integrity check failed on load at index ${check.brokenAtIndex}: ${check.reason}`,
      );
    }
    return ledger;
  }

  private static readEntriesFromDisk(filePath: string): ReceiptLedgerEntry[] {
    if (!existsSync(filePath)) {
      return [];
    }
    const raw = readFileSync(filePath, "utf8").trim();
    if (!raw) {
      return [];
    }
    const parsed = JSON.parse(raw) as Partial<PersistedLedgerFile> | ReceiptLedgerEntry[];
    if (Array.isArray(parsed)) {
      return parsed;
    }
    if (parsed && Array.isArray(parsed.entries)) {
      return parsed.entries;
    }
    throw new Error(`FileReceiptLedger: invalid ledger format in ${filePath}`);
  }

  private persist(): void {
    const dir = dirname(this.filePath);
    if (dir && !existsSync(dir)) {
      mkdirSync(dir, { recursive: true });
    }
    const payload: PersistedLedgerFile = {
      version: 1,
      protocolVersion: LEDGER_PROTOCOL_VERSION,
      entries: this.entries,
    };
    const suffix = `${process.pid}.${Date.now()}.${Math.random().toString(36).slice(2, 10)}`;
    const tmpPath = `${this.filePath}.${suffix}.tmp`;
    writeFileSync(tmpPath, JSON.stringify(payload, null, 2) + "\n", "utf8");
    renameSync(tmpPath, this.filePath);
  }

  /** Reloads persisted entries from disk. */
  reload(): void {
    const loaded = FileReceiptLedger.readEntriesFromDisk(this.filePath);
    this.entries.length = 0;
    for (const e of loaded) {
      this.entries.push(structuredClone(e));
    }
  }

  override async append(
    receipt: SignedExecutionReceipt,
    appendedAt: number = Math.floor(Date.now() / 1000),
  ): Promise<ReceiptLedgerEntry> {
    const entry = await super.append(receipt, appendedAt);
    this.persist();
    return entry;
  }
}

export interface KvReceiptLedgerOptions {
  /** Key prefix inside the KV namespace (default: "mandate:ledger:") */
  prefix?: string;
  /** Optional explicit key name (default: `${prefix}entries`) */
  key?: string;
}

/**
 * Zero-dependency Cloudflare Workers KV / generic async KV persistent hash-chained receipt ledger.
 */
export class KvReceiptLedger implements ReceiptLedgerLike {
  private readonly kv: KvNamespaceLike;
  private readonly storageKey: string;

  constructor(kv: KvNamespaceLike, options?: KvReceiptLedgerOptions) {
    if (!kv || typeof kv.get !== "function" || typeof kv.put !== "function") {
      throw new Error("KvReceiptLedger requires a KvNamespaceLike object with get() and put()");
    }
    const prefix = options?.prefix ?? "mandate:ledger:";
    this.kv = kv;
    this.storageKey = options?.key ?? `${prefix}entries`;
  }

  private async loadEntries(): Promise<ReceiptLedgerEntry[]> {
    const raw = await this.kv.get(this.storageKey);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as Partial<PersistedLedgerFile> | ReceiptLedgerEntry[];
    if (Array.isArray(parsed)) return parsed;
    if (parsed && Array.isArray(parsed.entries)) return parsed.entries;
    throw new Error("KvReceiptLedger: malformed ledger payload in KV");
  }

  private async saveEntries(entries: ReceiptLedgerEntry[]): Promise<void> {
    const payload: PersistedLedgerFile = {
      version: 1,
      protocolVersion: LEDGER_PROTOCOL_VERSION,
      entries,
    };
    await this.kv.put(this.storageKey, JSON.stringify(payload));
  }

  async append(
    receipt: SignedExecutionReceipt,
    appendedAt: number = Math.floor(Date.now() / 1000),
  ): Promise<ReceiptLedgerEntry> {
    const entries = await this.loadEntries();
    const index = entries.length;
    const prevHash = index === 0 ? GENESIS_PREV_HASH : entries[index - 1]!.entryHash;
    const entryHash = await computeLedgerEntryHash(index, prevHash, receipt);
    const entry: ReceiptLedgerEntry = {
      index,
      prevHash,
      entryHash,
      appendedAt,
      receipt: structuredClone(receipt),
    };
    entries.push(entry);
    await this.saveEntries(entries);
    return structuredClone(entry);
  }

  async getEntries(): Promise<ReceiptLedgerEntry[]> {
    const entries = await this.loadEntries();
    return entries.map((e) => structuredClone(e));
  }

  async getHeadHash(): Promise<string> {
    const entries = await this.loadEntries();
    return entries.length === 0 ? GENESIS_PREV_HASH : entries[entries.length - 1]!.entryHash;
  }

  async size(): Promise<number> {
    const entries = await this.loadEntries();
    return entries.length;
  }

  async verify(options?: VerifyLedgerOptions): Promise<LedgerVerificationResult> {
    const entries = await this.loadEntries();
    return verifyLedger(entries, options);
  }

  async exportComplianceBundle(
    metadata: ComplianceBundleMetadata,
    verifyOptions?: VerifyLedgerOptions,
  ): Promise<ComplianceBundle> {
    const entries = await this.loadEntries();
    return exportComplianceBundle(entries, metadata, verifyOptions);
  }
}
