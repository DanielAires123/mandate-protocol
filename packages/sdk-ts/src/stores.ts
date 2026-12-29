import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import type {
  MandateStateStore,
  MandateUsage,
  RevocationRecord,
  SignedExecutionReceipt,
  VelocityEvent,
} from "./types.js";

interface PersistedMandateState {
  version: 1;
  revocations: Record<string, RevocationRecord>;
  nonces: Record<string, Record<string, number>>;
  usage: Record<string, MandateUsage>;
  receipts: SignedExecutionReceipt[];
  velocityEvents?: Record<string, VelocityEvent[]>;
  periodUsage?: Record<string, Record<string, MandateUsage>>;
}

function emptyState(): PersistedMandateState {
  return {
    version: 1,
    revocations: {},
    nonces: {},
    usage: {},
    receipts: [],
    velocityEvents: {},
    periodUsage: {},
  };
}

/**
 * Zero-dependency Node persistent implementation of MandateStateStore.
 * Backed by a JSON file written atomically via temp-file + fs.rename so
 * revocations, replay nonces, cumulative spend, and receipts survive crashes and restarts.
 */
export class FileMandateStore implements MandateStateStore {
  private readonly filePath: string;
  private state: PersistedMandateState;

  constructor(filePath: string) {
    if (!filePath || typeof filePath !== "string") {
      throw new Error("FileMandateStore requires a valid filePath");
    }
    this.filePath = filePath;
    this.state = this.loadFromDisk();
  }

  private loadFromDisk(): PersistedMandateState {
    if (!existsSync(this.filePath)) {
      return emptyState();
    }
    const raw = readFileSync(this.filePath, "utf8").trim();
    if (!raw) {
      return emptyState();
    }
    const parsed = JSON.parse(raw) as Partial<PersistedMandateState>;
    return {
      version: 1,
      revocations: parsed.revocations && typeof parsed.revocations === "object" ? parsed.revocations : {},
      nonces: parsed.nonces && typeof parsed.nonces === "object" ? parsed.nonces : {},
      usage: parsed.usage && typeof parsed.usage === "object" ? parsed.usage : {},
      receipts: Array.isArray(parsed.receipts) ? parsed.receipts : [],
      velocityEvents: parsed.velocityEvents && typeof parsed.velocityEvents === "object" ? parsed.velocityEvents : {},
      periodUsage: parsed.periodUsage && typeof parsed.periodUsage === "object" ? parsed.periodUsage : {},
    };
  }

  private persist(): void {
    const dir = dirname(this.filePath);
    if (dir && !existsSync(dir)) {
      mkdirSync(dir, { recursive: true });
    }
    const suffix = `${process.pid}.${Date.now()}.${Math.random().toString(36).slice(2, 10)}`;
    const tmpPath = `${this.filePath}.${suffix}.tmp`;
    writeFileSync(tmpPath, JSON.stringify(this.state, null, 2) + "\n", "utf8");
    renameSync(tmpPath, this.filePath);
  }

  /** Reloads state from disk (useful when inspecting external updates). */
  reload(): void {
    this.state = this.loadFromDisk();
  }

  isRevoked(jti: string): boolean {
    return Object.prototype.hasOwnProperty.call(this.state.revocations, jti);
  }

  revoke(jti: string, reason?: string, revokedBy?: string): RevocationRecord {
    const existing = this.state.revocations[jti];
    if (existing) return { ...existing };
    const record: RevocationRecord = {
      jti,
      revokedAt: Math.floor(Date.now() / 1000),
      ...(reason !== undefined ? { reason } : {}),
      ...(revokedBy !== undefined ? { revokedBy } : {}),
    };
    this.state.revocations[jti] = record;
    this.persist();
    return { ...record };
  }

  getRevocationInfo(jti: string): RevocationRecord | null {
    const rec = this.state.revocations[jti];
    return rec ? { ...rec } : null;
  }

  hasSeenNonce(jti: string, nonce: string): boolean {
    const bucket = this.state.nonces[jti];
    if (!bucket) return false;
    const expiresAt = bucket[nonce];
    if (expiresAt === undefined) return false;
    const now = Math.floor(Date.now() / 1000);
    if (expiresAt !== 0 && expiresAt < now) {
      delete bucket[nonce];
      this.persist();
      return false;
    }
    return true;
  }

  recordNonce(jti: string, nonce: string, ttlSeconds = 86400): void {
    let bucket = this.state.nonces[jti];
    if (!bucket) {
      bucket = {};
      this.state.nonces[jti] = bucket;
    }
    const now = Math.floor(Date.now() / 1000);
    // Prune expired entries in this bucket
    for (const [k, exp] of Object.entries(bucket)) {
      if (exp !== 0 && exp < now) {
        delete bucket[k];
      }
    }
    const expiresAt = ttlSeconds > 0 ? now + ttlSeconds : 0;
    bucket[nonce] = expiresAt;
    this.persist();
  }

  getUsage(jti: string): MandateUsage {
    const current = this.state.usage[jti];
    if (!current) {
      return { spent: 0, calls: 0 };
    }
    return { ...current };
  }

  recordUsage(jti: string, amountDelta: number, callsDelta: number): MandateUsage {
    const current = this.state.usage[jti] ?? { spent: 0, calls: 0 };
    const nextSpent = Math.round((current.spent + amountDelta) * 1_000_000) / 1_000_000;
    const next: MandateUsage = {
      spent: nextSpent,
      calls: current.calls + callsDelta,
      lastUsedAt: Math.floor(Date.now() / 1000),
    };
    this.state.usage[jti] = next;
    this.persist();
    return { ...next };
  }

  getVelocityEvents(jti: string, sinceTimestamp: number): VelocityEvent[] {
    const list = this.state.velocityEvents?.[jti];
    if (!Array.isArray(list)) return [];
    return list.filter((e) => e.timestamp >= sinceTimestamp).map((e) => ({ ...e }));
  }

  recordVelocityEvent(jti: string, event: VelocityEvent, pruneBeforeTimestamp?: number): void {
    if (!this.state.velocityEvents) {
      this.state.velocityEvents = {};
    }
    const existing = this.state.velocityEvents[jti] ?? [];
    const next = pruneBeforeTimestamp !== undefined ? existing.filter((e) => e.timestamp >= pruneBeforeTimestamp) : existing;
    next.push({ timestamp: event.timestamp, amount: event.amount });
    this.state.velocityEvents[jti] = next;
    this.persist();
  }

  getPeriodUsage(jti: string, periodKey: string): MandateUsage {
    const current = this.state.periodUsage?.[jti]?.[periodKey];
    if (!current) {
      return { spent: 0, calls: 0 };
    }
    return { ...current };
  }

  recordPeriodUsage(
    jti: string,
    periodKey: string,
    amountDelta: number,
    callsDelta: number,
  ): MandateUsage {
    if (!this.state.periodUsage) {
      this.state.periodUsage = {};
    }
    let bucket = this.state.periodUsage[jti];
    if (!bucket) {
      bucket = {};
      this.state.periodUsage[jti] = bucket;
    }
    const current = bucket[periodKey] ?? { spent: 0, calls: 0 };
    const nextSpent = Math.round((current.spent + amountDelta) * 1_000_000) / 1_000_000;
    const next: MandateUsage = {
      spent: nextSpent,
      calls: current.calls + callsDelta,
      lastUsedAt: Math.floor(Date.now() / 1000),
    };
    bucket[periodKey] = next;
    this.persist();
    return { ...next };
  }

  saveReceipt(receipt: SignedExecutionReceipt): void {
    this.state.receipts.push(receipt);
    this.persist();
  }

  listReceipts(filter?: { jti?: string; decision?: "ALLOW" | "DENY" }): SignedExecutionReceipt[] {
    return this.state.receipts.filter((r) => {
      if (filter?.jti && r.payload.mandateJti !== filter.jti) return false;
      if (filter?.decision && r.payload.decision !== filter.decision) return false;
      return true;
    });
  }
}

/**
 * Minimal Cloudflare Workers KV / generic async key-value namespace interface.
 */
export interface KvNamespaceLike {
  get(key: string): Promise<string | null>;
  put(key: string, value: string, opts?: { expirationTtl?: number }): Promise<void>;
}

export interface KvMandateStoreOptions {
  /** Key prefix to isolate Mandate state inside a shared KV namespace (default: "mandate:") */
  prefix?: string;
}

/**
 * Zero-dependency Cloudflare Workers KV / generic async KV adapter implementing MandateStateStore.
 */
export class KvMandateStore implements MandateStateStore {
  private readonly kv: KvNamespaceLike;
  private readonly prefix: string;

  constructor(kv: KvNamespaceLike, options?: KvMandateStoreOptions) {
    if (!kv || typeof kv.get !== "function" || typeof kv.put !== "function") {
      throw new Error("KvMandateStore requires a KvNamespaceLike object with get() and put()");
    }
    this.kv = kv;
    this.prefix = options?.prefix ?? "mandate:";
  }

  private revKey(jti: string): string {
    return `${this.prefix}rev:${jti}`;
  }

  private nonceKey(jti: string, nonce: string): string {
    return `${this.prefix}nonce:${jti}:${nonce}`;
  }

  private usageKey(jti: string): string {
    return `${this.prefix}usage:${jti}`;
  }

  private velocityKey(jti: string): string {
    return `${this.prefix}vel:${jti}`;
  }

  private periodUsageKey(jti: string, periodKey: string): string {
    return `${this.prefix}period:${jti}:${periodKey}`;
  }

  async isRevoked(jti: string): Promise<boolean> {
    const raw = await this.kv.get(this.revKey(jti));
    return raw !== null;
  }

  async revoke(jti: string, reason?: string, revokedBy?: string): Promise<RevocationRecord> {
    const existing = await this.getRevocationInfo(jti);
    if (existing) return existing;
    const record: RevocationRecord = {
      jti,
      revokedAt: Math.floor(Date.now() / 1000),
      ...(reason !== undefined ? { reason } : {}),
      ...(revokedBy !== undefined ? { revokedBy } : {}),
    };
    await this.kv.put(this.revKey(jti), JSON.stringify(record));
    return record;
  }

  async getRevocationInfo(jti: string): Promise<RevocationRecord | null> {
    const raw = await this.kv.get(this.revKey(jti));
    if (!raw) return null;
    try {
      return JSON.parse(raw) as RevocationRecord;
    } catch {
      return null;
    }
  }

  async hasSeenNonce(jti: string, nonce: string): Promise<boolean> {
    const raw = await this.kv.get(this.nonceKey(jti, nonce));
    if (!raw) return false;
    try {
      const parsed = JSON.parse(raw) as { expiresAt?: number };
      if (parsed.expiresAt && parsed.expiresAt !== 0 && parsed.expiresAt < Math.floor(Date.now() / 1000)) {
        return false;
      }
      return true;
    } catch {
      return true;
    }
  }

  async recordNonce(jti: string, nonce: string, ttlSeconds = 86400): Promise<void> {
    const now = Math.floor(Date.now() / 1000);
    const expiresAt = ttlSeconds > 0 ? now + ttlSeconds : 0;
    const opts = ttlSeconds > 0 ? { expirationTtl: ttlSeconds } : undefined;
    await this.kv.put(this.nonceKey(jti, nonce), JSON.stringify({ expiresAt }), opts);
  }

  async getUsage(jti: string): Promise<MandateUsage> {
    const raw = await this.kv.get(this.usageKey(jti));
    if (!raw) {
      return { spent: 0, calls: 0 };
    }
    try {
      return JSON.parse(raw) as MandateUsage;
    } catch {
      return { spent: 0, calls: 0 };
    }
  }

  async recordUsage(jti: string, amountDelta: number, callsDelta: number): Promise<MandateUsage> {
    const current = await this.getUsage(jti);
    const nextSpent = Math.round((current.spent + amountDelta) * 1_000_000) / 1_000_000;
    const next: MandateUsage = {
      spent: nextSpent,
      calls: current.calls + callsDelta,
      lastUsedAt: Math.floor(Date.now() / 1000),
    };
    await this.kv.put(this.usageKey(jti), JSON.stringify(next));
    return next;
  }

  async getVelocityEvents(jti: string, sinceTimestamp: number): Promise<VelocityEvent[]> {
    const raw = await this.kv.get(this.velocityKey(jti));
    if (!raw) return [];
    try {
      const parsed = JSON.parse(raw) as VelocityEvent[];
      if (!Array.isArray(parsed)) return [];
      return parsed.filter((e) => typeof e.timestamp === "number" && e.timestamp >= sinceTimestamp);
    } catch {
      return [];
    }
  }

  async recordVelocityEvent(jti: string, event: VelocityEvent, pruneBeforeTimestamp?: number): Promise<void> {
    const raw = await this.kv.get(this.velocityKey(jti));
    let list: VelocityEvent[] = [];
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as VelocityEvent[];
        if (Array.isArray(parsed)) list = parsed;
      } catch {
        list = [];
      }
    }
    const next = pruneBeforeTimestamp !== undefined ? list.filter((e) => e.timestamp >= pruneBeforeTimestamp) : list;
    next.push({ timestamp: event.timestamp, amount: event.amount });
    await this.kv.put(this.velocityKey(jti), JSON.stringify(next));
  }

  async getPeriodUsage(jti: string, periodKey: string): Promise<MandateUsage> {
    const raw = await this.kv.get(this.periodUsageKey(jti, periodKey));
    if (!raw) {
      return { spent: 0, calls: 0 };
    }
    try {
      return JSON.parse(raw) as MandateUsage;
    } catch {
      return { spent: 0, calls: 0 };
    }
  }

  async recordPeriodUsage(
    jti: string,
    periodKey: string,
    amountDelta: number,
    callsDelta: number,
  ): Promise<MandateUsage> {
    const current = await this.getPeriodUsage(jti, periodKey);
    const nextSpent = Math.round((current.spent + amountDelta) * 1_000_000) / 1_000_000;
    const next: MandateUsage = {
      spent: nextSpent,
      calls: current.calls + callsDelta,
      lastUsedAt: Math.floor(Date.now() / 1000),
    };
    await this.kv.put(this.periodUsageKey(jti, periodKey), JSON.stringify(next));
    return next;
  }
}
