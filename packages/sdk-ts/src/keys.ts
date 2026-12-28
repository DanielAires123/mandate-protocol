import { importAgentPublicKey, importHumanPublicKey } from "./crypto.js";
import type { KeyPairBundle } from "./types.js";

export type RegisteredKeyStatus = "active" | "retired";

export interface RegisterKeyInput {
  publicKeyBase64Url: string;
  alg: "ES256" | "EdDSA";
  privateKey?: CryptoKey;
  privateKeyBase64Url?: string;
}

export interface RegisteredKeyEntry {
  kid: string;
  alg: "ES256" | "EdDSA";
  publicKeyBase64Url: string;
  privateKey?: CryptoKey;
  privateKeyBase64Url?: string;
  status: RegisteredKeyStatus;
  createdAt: number;
  retiredAt?: number;
  use: "sig";
}

export interface MandateJwk {
  kid: string;
  kty: "OKP" | "EC";
  crv: "Ed25519" | "P-256";
  alg: "EdDSA" | "ES256";
  use: "sig";
  x: string;
  y?: string;
  status: RegisteredKeyStatus;
}

export interface MandateJwksDocument {
  keys: MandateJwk[];
}

/**
 * Multi-key registry supporting kid-based key rotation, graceful key retirement
 * (so retired keys can still verify historical signatures/receipts), and RFC 7517/8037 JWKS export.
 */
export class KeyRegistry {
  private readonly keys = new Map<string, RegisteredKeyEntry>();
  private primaryKid: string | null = null;

  registerKey(
    kid: string,
    key: KeyPairBundle | RegisterKeyInput,
    options?: { status?: RegisteredKeyStatus; setPrimary?: boolean; createdAt?: number },
  ): RegisteredKeyEntry {
    if (!kid || typeof kid !== "string" || kid.trim().length === 0) {
      throw new Error("KeyRegistry.registerKey requires a non-empty kid");
    }
    if (!key?.publicKeyBase64Url) {
      throw new Error("KeyRegistry.registerKey requires publicKeyBase64Url");
    }
    const status: RegisteredKeyStatus = options?.status ?? "active";
    const entry: RegisteredKeyEntry = {
      kid: kid.trim(),
      alg: key.alg,
      publicKeyBase64Url: key.publicKeyBase64Url,
      ...(key.privateKey !== undefined ? { privateKey: key.privateKey } : {}),
      ...(key.privateKeyBase64Url !== undefined ? { privateKeyBase64Url: key.privateKeyBase64Url } : {}),
      status,
      createdAt: options?.createdAt ?? Math.floor(Date.now() / 1000),
      use: "sig",
    };
    this.keys.set(entry.kid, entry);
    if (status === "active" && (options?.setPrimary || this.primaryKid === null)) {
      this.primaryKid = entry.kid;
    }
    return { ...entry };
  }

  /**
   * Marks a key as retired. Retired keys are no longer chosen for new signatures,
   * but remain resolvable for verifying historical mandates and receipts.
   */
  retireKey(kid: string, retiredAt?: number): RegisteredKeyEntry | null {
    const entry = this.keys.get(kid);
    if (!entry) return null;
    entry.status = "retired";
    entry.retiredAt = retiredAt ?? Math.floor(Date.now() / 1000);
    if (this.primaryKid === kid) {
      const nextActive = [...this.keys.values()].find((k) => k.status === "active");
      this.primaryKid = nextActive?.kid ?? null;
    }
    return { ...entry };
  }

  /**
   * Resolves a key by kid. By default includes retired keys so historical receipts/mandates verify.
   */
  resolveKey(kid: string, options?: { includeRetired?: boolean }): RegisteredKeyEntry | null {
    const entry = this.keys.get(kid);
    if (!entry) return null;
    const includeRetired = options?.includeRetired ?? true;
    if (!includeRetired && entry.status === "retired") {
      return null;
    }
    return { ...entry };
  }

  /**
   * Returns the current active primary key (or the latest active key matching an optional algorithm).
   */
  getActiveKey(alg?: "ES256" | "EdDSA"): RegisteredKeyEntry | null {
    if (this.primaryKid) {
      const primary = this.keys.get(this.primaryKid);
      if (primary && primary.status === "active" && (!alg || primary.alg === alg)) {
        return { ...primary };
      }
    }
    const candidates = [...this.keys.values()].filter(
      (k) => k.status === "active" && (!alg || k.alg === alg),
    );
    const latest = candidates[candidates.length - 1];
    return latest ? { ...latest } : null;
  }

  listKeys(options?: { status?: RegisteredKeyStatus }): RegisteredKeyEntry[] {
    const all = [...this.keys.values()];
    const filtered = options?.status ? all.filter((k) => k.status === options.status) : all;
    return filtered.map((k) => ({ ...k }));
  }

  /**
   * Exports registered public keys as a standard RFC 7517 / RFC 8037 JWKS document
   * suitable for serving at `/.well-known/mandate-jwks.json`.
   */
  async toJwks(options?: { includeRetired?: boolean }): Promise<MandateJwksDocument> {
    const includeRetired = options?.includeRetired ?? true;
    const entries = [...this.keys.values()].filter(
      (k) => includeRetired || k.status === "active",
    );

    const jwks: MandateJwk[] = [];
    for (const entry of entries) {
      const cryptoKey =
        entry.alg === "EdDSA"
          ? await importAgentPublicKey(entry.publicKeyBase64Url)
          : await importHumanPublicKey(entry.publicKeyBase64Url);
      const exported = (await globalThis.crypto.subtle.exportKey("jwk", cryptoKey)) as {
        kty?: string;
        crv?: string;
        x?: string;
        y?: string;
      };
      if (!exported.x) {
        throw new Error(`Failed to export JWK coordinates for key "${entry.kid}"`);
      }
      jwks.push({
        kid: entry.kid,
        kty: entry.alg === "EdDSA" ? "OKP" : "EC",
        crv: entry.alg === "EdDSA" ? "Ed25519" : "P-256",
        alg: entry.alg,
        use: "sig",
        x: exported.x,
        ...(exported.y !== undefined ? { y: exported.y } : {}),
        status: entry.status,
      });
    }

    return { keys: jwks };
  }
}
