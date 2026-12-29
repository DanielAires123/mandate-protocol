import type {
  MandateStateStore,
  MandateUsage,
  RevocationRecord,
  SignedExecutionReceipt,
  VelocityEvent,
} from "./types.js";

/**
 * In-memory state store for revocations, replay nonces, cumulative spend/calls, and receipts.
 * Implements MandateStateStore so production deployments can swap in Cloudflare KV/DO, Redis, or Postgres.
 */
export class InMemoryMandateStore implements MandateStateStore {
  private readonly revocations = new Map<string, RevocationRecord>();
  private readonly nonces = new Map<string, Map<string, number>>();
  private readonly usage = new Map<string, MandateUsage>();
  private readonly receipts: SignedExecutionReceipt[] = [];
  private readonly velocityEvents = new Map<string, VelocityEvent[]>();
  private readonly periodUsage = new Map<string, Map<string, MandateUsage>>();

  isRevoked(jti: string): boolean {
    return this.revocations.has(jti);
  }

  revoke(jti: string, reason?: string, revokedBy?: string): RevocationRecord {
    const existing = this.revocations.get(jti);
    if (existing) return existing;
    const record: RevocationRecord = {
      jti,
      revokedAt: Math.floor(Date.now() / 1000),
      ...(reason !== undefined ? { reason } : {}),
      ...(revokedBy !== undefined ? { revokedBy } : {}),
    };
    this.revocations.set(jti, record);
    return record;
  }

  getRevocationInfo(jti: string): RevocationRecord | null {
    return this.revocations.get(jti) ?? null;
  }

  hasSeenNonce(jti: string, nonce: string): boolean {
    const bucket = this.nonces.get(jti);
    if (!bucket) return false;
    const expiresAt = bucket.get(nonce);
    if (expiresAt === undefined) return false;
    if (expiresAt !== 0 && expiresAt < Math.floor(Date.now() / 1000)) {
      bucket.delete(nonce);
      return false;
    }
    return true;
  }

  recordNonce(jti: string, nonce: string, ttlSeconds = 86400): void {
    let bucket = this.nonces.get(jti);
    if (!bucket) {
      bucket = new Map<string, number>();
      this.nonces.set(jti, bucket);
    }
    const expiresAt = ttlSeconds > 0 ? Math.floor(Date.now() / 1000) + ttlSeconds : 0;
    bucket.set(nonce, expiresAt);
  }

  getUsage(jti: string): MandateUsage {
    const current = this.usage.get(jti);
    if (!current) {
      return { spent: 0, calls: 0 };
    }
    return { ...current };
  }

  recordUsage(jti: string, amountDelta: number, callsDelta: number): MandateUsage {
    const current = this.usage.get(jti) ?? { spent: 0, calls: 0 };
    // Round to 6 decimals to avoid IEEE-754 floating point drift on currency additions
    const nextSpent = Math.round((current.spent + amountDelta) * 1_000_000) / 1_000_000;
    const next: MandateUsage = {
      spent: nextSpent,
      calls: current.calls + callsDelta,
      lastUsedAt: Math.floor(Date.now() / 1000),
    };
    this.usage.set(jti, next);
    return { ...next };
  }

  getVelocityEvents(jti: string, sinceTimestamp: number): VelocityEvent[] {
    const list = this.velocityEvents.get(jti);
    if (!list) return [];
    return list.filter((e) => e.timestamp >= sinceTimestamp).map((e) => ({ ...e }));
  }

  recordVelocityEvent(jti: string, event: VelocityEvent, pruneBeforeTimestamp?: number): void {
    const list = this.velocityEvents.get(jti) ?? [];
    const next = pruneBeforeTimestamp !== undefined ? list.filter((e) => e.timestamp >= pruneBeforeTimestamp) : list;
    next.push({ timestamp: event.timestamp, amount: event.amount });
    this.velocityEvents.set(jti, next);
  }

  getPeriodUsage(jti: string, periodKey: string): MandateUsage {
    const bucket = this.periodUsage.get(jti);
    const current = bucket?.get(periodKey);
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
    let bucket = this.periodUsage.get(jti);
    if (!bucket) {
      bucket = new Map<string, MandateUsage>();
      this.periodUsage.set(jti, bucket);
    }
    const current = bucket.get(periodKey) ?? { spent: 0, calls: 0 };
    const nextSpent = Math.round((current.spent + amountDelta) * 1_000_000) / 1_000_000;
    const next: MandateUsage = {
      spent: nextSpent,
      calls: current.calls + callsDelta,
      lastUsedAt: Math.floor(Date.now() / 1000),
    };
    bucket.set(periodKey, next);
    return { ...next };
  }

  saveReceipt(receipt: SignedExecutionReceipt): void {
    this.receipts.push(receipt);
  }

  listReceipts(filter?: { jti?: string; decision?: "ALLOW" | "DENY" }): SignedExecutionReceipt[] {
    return this.receipts.filter((r) => {
      if (filter?.jti && r.payload.mandateJti !== filter.jti) return false;
      if (filter?.decision && r.payload.decision !== filter.decision) return false;
      return true;
    });
  }
}
