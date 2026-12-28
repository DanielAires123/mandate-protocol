import { fromBase64Url, sha256Bytes, toBase64Url, utf8ToBytes } from "./canonical.js";
import { derToP1363, importHumanPublicKey, normalizeHumanPublicKey } from "./crypto.js";

export type WebAuthnRpErrorCode =
  | "WEBAUTHN_CHALLENGE_INVALID"
  | "WEBAUTHN_CHALLENGE_EXPIRED"
  | "WEBAUTHN_TYPE_MISMATCH"
  | "WEBAUTHN_ORIGIN_MISMATCH"
  | "WEBAUTHN_RP_ID_MISMATCH"
  | "WEBAUTHN_USER_PRESENCE_REQUIRED"
  | "WEBAUTHN_USER_VERIFICATION_REQUIRED"
  | "WEBAUTHN_INVALID_AUTH_DATA"
  | "WEBAUTHN_INVALID_PUBLIC_KEY"
  | "WEBAUTHN_CREDENTIAL_EXISTS"
  | "WEBAUTHN_CREDENTIAL_NOT_FOUND"
  | "WEBAUTHN_CLONE_DETECTED"
  | "WEBAUTHN_INVALID_SIGNATURE";

export interface WebAuthnRpServerOptions {
  /** Relying Party ID (e.g. "mandate.example.com" or "localhost") */
  rpId: string;
  /** Expected browser origin(s) (e.g. "https://mandate.example.com") */
  expectedOrigin: string | string[];
  /** Require the authenticator UV (User Verification) flag in addition to UP (default: false) */
  requireUserVerification?: boolean;
  /** Default single-use challenge TTL in seconds (default: 120) */
  defaultChallengeTtlSeconds?: number;
  /** Optional clock override (Unix seconds) for deterministic testing */
  now?: () => number;
}

export interface WebAuthnChallengeRecord {
  challengeId: string;
  challenge: string;
  type: "registration" | "authentication";
  rpId: string;
  userId?: string;
  userName?: string;
  createdAt: number;
  expiresAt: number;
}

export interface StoredWebAuthnCredential {
  credentialId: string;
  userId: string;
  userName: string;
  publicKeySpkiBase64Url: string;
  signCount: number;
  transports?: string[];
  registeredAt: number;
  lastUsedAt?: number;
}

export interface VerifyWebAuthnRegistrationInput {
  challengeId: string;
  credentialId: string;
  /** Raw UTF-8 JSON string or base64url-encoded JSON string */
  clientDataJSON: string;
  /** Base64url-encoded authenticatorData (>= 37 bytes) */
  authenticatorData: string | Uint8Array;
  /** ECDSA P-256 SPKI public key (base64url or PEM) */
  publicKeySpkiBase64Url: string;
  transports?: string[];
}

export interface VerifyWebAuthnRegistrationResult {
  valid: boolean;
  credential?: StoredWebAuthnCredential;
  errorCode?: WebAuthnRpErrorCode;
  reason?: string;
}

export interface VerifyWebAuthnAssertionInput {
  challengeId: string;
  credentialId: string;
  /** Raw UTF-8 JSON string or base64url-encoded JSON string */
  clientDataJSON: string;
  /** Base64url-encoded authenticatorData (>= 37 bytes) */
  authenticatorData: string | Uint8Array;
  /** Base64url-encoded ECDSA P-256 signature (ASN.1 DER or raw 64-byte IEEE P1363) */
  signatureBase64Url: string;
}

export interface VerifyWebAuthnAssertionResult {
  valid: boolean;
  credential?: StoredWebAuthnCredential;
  signCount?: number;
  errorCode?: WebAuthnRpErrorCode;
  reason?: string;
}

function timingSafeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

function timingSafeEqualString(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function decodeClientData(input: string): { rawBytes: Uint8Array<ArrayBuffer>; parsed: Record<string, unknown> } | null {
  const trimmed = input.trim();
  if (trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(trimmed) as Record<string, unknown>;
      return { rawBytes: utf8ToBytes(trimmed), parsed };
    } catch {
      return null;
    }
  }
  try {
    const rawBytes = fromBase64Url(trimmed);
    const decoded = new TextDecoder("utf-8", { fatal: true }).decode(rawBytes);
    const parsed = JSON.parse(decoded) as Record<string, unknown>;
    return { rawBytes, parsed };
  } catch {
    return null;
  }
}

function parseAuthenticatorData(input: string | Uint8Array): {
  bytes: Uint8Array<ArrayBuffer>;
  rpIdHash: Uint8Array;
  flags: number;
  signCount: number;
} | null {
  let bytes: Uint8Array<ArrayBuffer>;
  if (typeof input === "string") {
    try {
      bytes = fromBase64Url(input);
    } catch {
      return null;
    }
  } else {
    const copy = new Uint8Array(input.byteLength);
    copy.set(input);
    bytes = copy;
  }
  if (bytes.length < 37) return null;
  const rpIdHash = bytes.subarray(0, 32);
  const flags = bytes[32]!;
  const view = new DataView(bytes.buffer, bytes.byteOffset + 33, 4);
  const signCount = view.getUint32(0, false); // big-endian uint32 per WebAuthn spec
  return { bytes, rpIdHash, flags, signCount };
}

/**
 * Zero-dependency WebAuthn Relying-Party (RP) Server.
 *
 * Manages single-use cryptographic challenges, ECDSA P-256 passkey registration,
 * assertion verification (origin, rpIdHash, UP/UV flags, WebCrypto ECDSA P-256),
 * and cloned-authenticator `signCount` rollback detection.
 */
export class WebAuthnRpServer {
  public readonly rpId: string;
  private readonly expectedOrigins: Set<string>;
  private readonly requireUserVerification: boolean;
  private readonly defaultChallengeTtlSeconds: number;
  private readonly nowFn: () => number;

  private readonly challenges = new Map<string, WebAuthnChallengeRecord>();
  private readonly credentials = new Map<string, StoredWebAuthnCredential>();

  constructor(options: WebAuthnRpServerOptions) {
    if (!options.rpId || typeof options.rpId !== "string") {
      throw new Error("WebAuthnRpServer requires a non-empty rpId");
    }
    const origins = Array.isArray(options.expectedOrigin)
      ? options.expectedOrigin
      : [options.expectedOrigin];
    if (origins.length === 0 || origins.some((o) => !o || typeof o !== "string")) {
      throw new Error("WebAuthnRpServer requires at least one valid expectedOrigin");
    }
    this.rpId = options.rpId;
    this.expectedOrigins = new Set(origins);
    this.requireUserVerification = options.requireUserVerification ?? false;
    this.defaultChallengeTtlSeconds = options.defaultChallengeTtlSeconds ?? 120;
    this.nowFn = options.now ?? (() => Math.floor(Date.now() / 1000));
  }

  private randomChallenge(): string {
    const bytes = new Uint8Array(32);
    globalThis.crypto.getRandomValues(bytes);
    return toBase64Url(bytes);
  }

  createRegistrationChallenge(input: {
    userId: string;
    userName: string;
    ttlSeconds?: number;
  }): WebAuthnChallengeRecord {
    const now = this.nowFn();
    const ttl = input.ttlSeconds ?? this.defaultChallengeTtlSeconds;
    const record: WebAuthnChallengeRecord = {
      challengeId: globalThis.crypto.randomUUID(),
      challenge: this.randomChallenge(),
      type: "registration",
      rpId: this.rpId,
      userId: input.userId,
      userName: input.userName,
      createdAt: now,
      expiresAt: now + ttl,
    };
    this.challenges.set(record.challengeId, record);
    return { ...record };
  }

  createAuthenticationChallenge(input?: {
    userId?: string;
    ttlSeconds?: number;
  }): WebAuthnChallengeRecord {
    const now = this.nowFn();
    const ttl = input?.ttlSeconds ?? this.defaultChallengeTtlSeconds;
    const record: WebAuthnChallengeRecord = {
      challengeId: globalThis.crypto.randomUUID(),
      challenge: this.randomChallenge(),
      type: "authentication",
      rpId: this.rpId,
      ...(input?.userId !== undefined ? { userId: input.userId } : {}),
      createdAt: now,
      expiresAt: now + ttl,
    };
    this.challenges.set(record.challengeId, record);
    return { ...record };
  }

  async verifyRegistration(
    input: VerifyWebAuthnRegistrationInput,
  ): Promise<VerifyWebAuthnRegistrationResult> {
    const record = this.challenges.get(input.challengeId);
    if (!record || record.type !== "registration") {
      return {
        valid: false,
        errorCode: "WEBAUTHN_CHALLENGE_INVALID",
        reason: "Registration challenge not found, wrong type, or already consumed",
      };
    }
    // Single-use: consume immediately to prevent replay
    this.challenges.delete(input.challengeId);

    const now = this.nowFn();
    if (now > record.expiresAt) {
      return {
        valid: false,
        errorCode: "WEBAUTHN_CHALLENGE_EXPIRED",
        reason: "Registration challenge has expired",
      };
    }

    if (this.credentials.has(input.credentialId)) {
      return {
        valid: false,
        errorCode: "WEBAUTHN_CREDENTIAL_EXISTS",
        reason: `Credential "${input.credentialId}" is already registered`,
      };
    }

    const clientData = decodeClientData(input.clientDataJSON);
    if (!clientData) {
      return {
        valid: false,
        errorCode: "WEBAUTHN_TYPE_MISMATCH",
        reason: "Malformed clientDataJSON",
      };
    }

    if (clientData.parsed["type"] !== "webauthn.create") {
      return {
        valid: false,
        errorCode: "WEBAUTHN_TYPE_MISMATCH",
        reason: `Expected clientData.type "webauthn.create", got "${String(clientData.parsed["type"])}"`,
      };
    }

    if (
      typeof clientData.parsed["challenge"] !== "string" ||
      !timingSafeEqualString(clientData.parsed["challenge"], record.challenge)
    ) {
      return {
        valid: false,
        errorCode: "WEBAUTHN_CHALLENGE_INVALID",
        reason: "clientData.challenge does not match issued registration challenge",
      };
    }

    if (
      typeof clientData.parsed["origin"] !== "string" ||
      !this.expectedOrigins.has(clientData.parsed["origin"])
    ) {
      return {
        valid: false,
        errorCode: "WEBAUTHN_ORIGIN_MISMATCH",
        reason: `Unexpected WebAuthn origin "${String(clientData.parsed["origin"])}"`,
      };
    }

    const authData = parseAuthenticatorData(input.authenticatorData);
    if (!authData) {
      return {
        valid: false,
        errorCode: "WEBAUTHN_INVALID_AUTH_DATA",
        reason: "authenticatorData must be at least 37 bytes",
      };
    }

    const expectedRpIdHash = await sha256Bytes(this.rpId);
    if (!timingSafeEqualBytes(authData.rpIdHash, expectedRpIdHash)) {
      return {
        valid: false,
        errorCode: "WEBAUTHN_RP_ID_MISMATCH",
        reason: "authenticatorData rpIdHash does not match server rpId",
      };
    }

    if ((authData.flags & 0x01) === 0) {
      return {
        valid: false,
        errorCode: "WEBAUTHN_USER_PRESENCE_REQUIRED",
        reason: "WebAuthn UP (User Presence) flag is not set",
      };
    }
    if (this.requireUserVerification && (authData.flags & 0x04) === 0) {
      return {
        valid: false,
        errorCode: "WEBAUTHN_USER_VERIFICATION_REQUIRED",
        reason: "WebAuthn UV (User Verification) flag is required",
      };
    }

    let normalizedPubKey: string;
    try {
      normalizedPubKey = await normalizeHumanPublicKey(input.publicKeySpkiBase64Url);
      await importHumanPublicKey(normalizedPubKey);
    } catch {
      return {
        valid: false,
        errorCode: "WEBAUTHN_INVALID_PUBLIC_KEY",
        reason: "Invalid ECDSA P-256 SPKI public key",
      };
    }

    const credential: StoredWebAuthnCredential = {
      credentialId: input.credentialId,
      userId: record.userId ?? "",
      userName: record.userName ?? "",
      publicKeySpkiBase64Url: normalizedPubKey,
      signCount: authData.signCount,
      ...(input.transports ? { transports: [...input.transports] } : {}),
      registeredAt: now,
    };
    this.credentials.set(credential.credentialId, credential);

    return {
      valid: true,
      credential: { ...credential },
    };
  }

  async verifyAssertion(
    input: VerifyWebAuthnAssertionInput,
  ): Promise<VerifyWebAuthnAssertionResult> {
    const record = this.challenges.get(input.challengeId);
    if (!record || record.type !== "authentication") {
      return {
        valid: false,
        errorCode: "WEBAUTHN_CHALLENGE_INVALID",
        reason: "Authentication challenge not found, wrong type, or already consumed",
      };
    }
    // Single-use: consume immediately
    this.challenges.delete(input.challengeId);

    const now = this.nowFn();
    if (now > record.expiresAt) {
      return {
        valid: false,
        errorCode: "WEBAUTHN_CHALLENGE_EXPIRED",
        reason: "Authentication challenge has expired",
      };
    }

    const credential = this.credentials.get(input.credentialId);
    if (!credential) {
      return {
        valid: false,
        errorCode: "WEBAUTHN_CREDENTIAL_NOT_FOUND",
        reason: `Unknown WebAuthn credential "${input.credentialId}"`,
      };
    }

    const clientData = decodeClientData(input.clientDataJSON);
    if (!clientData) {
      return {
        valid: false,
        errorCode: "WEBAUTHN_TYPE_MISMATCH",
        reason: "Malformed clientDataJSON",
      };
    }

    if (clientData.parsed["type"] !== "webauthn.get") {
      return {
        valid: false,
        errorCode: "WEBAUTHN_TYPE_MISMATCH",
        reason: `Expected clientData.type "webauthn.get", got "${String(clientData.parsed["type"])}"`,
      };
    }

    if (
      typeof clientData.parsed["challenge"] !== "string" ||
      !timingSafeEqualString(clientData.parsed["challenge"], record.challenge)
    ) {
      return {
        valid: false,
        errorCode: "WEBAUTHN_CHALLENGE_INVALID",
        reason: "clientData.challenge does not match issued authentication challenge",
      };
    }

    if (
      typeof clientData.parsed["origin"] !== "string" ||
      !this.expectedOrigins.has(clientData.parsed["origin"])
    ) {
      return {
        valid: false,
        errorCode: "WEBAUTHN_ORIGIN_MISMATCH",
        reason: `Unexpected WebAuthn origin "${String(clientData.parsed["origin"])}"`,
      };
    }

    const authData = parseAuthenticatorData(input.authenticatorData);
    if (!authData) {
      return {
        valid: false,
        errorCode: "WEBAUTHN_INVALID_AUTH_DATA",
        reason: "authenticatorData must be at least 37 bytes",
      };
    }

    const expectedRpIdHash = await sha256Bytes(this.rpId);
    if (!timingSafeEqualBytes(authData.rpIdHash, expectedRpIdHash)) {
      return {
        valid: false,
        errorCode: "WEBAUTHN_RP_ID_MISMATCH",
        reason: "authenticatorData rpIdHash does not match server rpId",
      };
    }

    if ((authData.flags & 0x01) === 0) {
      return {
        valid: false,
        errorCode: "WEBAUTHN_USER_PRESENCE_REQUIRED",
        reason: "WebAuthn UP (User Presence) flag is not set",
      };
    }
    if (this.requireUserVerification && (authData.flags & 0x04) === 0) {
      return {
        valid: false,
        errorCode: "WEBAUTHN_USER_VERIFICATION_REQUIRED",
        reason: "WebAuthn UV (User Verification) flag is required",
      };
    }

    // Verify ECDSA P-256 signature over authenticatorData || SHA-256(clientDataJSON)
    const clientDataHash = await sha256Bytes(clientData.rawBytes);
    const signedPayload = new Uint8Array(authData.bytes.length + clientDataHash.length);
    signedPayload.set(authData.bytes, 0);
    signedPayload.set(clientDataHash, authData.bytes.length);

    let sigBytes: Uint8Array<ArrayBuffer>;
    try {
      const rawSig = fromBase64Url(input.signatureBase64Url);
      sigBytes = rawSig.length === 64 ? rawSig : derToP1363(rawSig, 32);
    } catch {
      return {
        valid: false,
        errorCode: "WEBAUTHN_INVALID_SIGNATURE",
        reason: "Malformed ECDSA signature encoding",
      };
    }

    const cryptoKey = await importHumanPublicKey(credential.publicKeySpkiBase64Url);
    const sigOk = await globalThis.crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      cryptoKey,
      sigBytes,
      signedPayload,
    );
    if (!sigOk) {
      return {
        valid: false,
        errorCode: "WEBAUTHN_INVALID_SIGNATURE",
        reason: "WebAuthn ECDSA P-256 assertion signature verification failed",
      };
    }

    // Cloned-authenticator signCount rollback check (WebAuthn §7.2 step 21)
    if (
      (authData.signCount > 0 || credential.signCount > 0) &&
      authData.signCount <= credential.signCount
    ) {
      return {
        valid: false,
        errorCode: "WEBAUTHN_CLONE_DETECTED",
        reason: `Authenticator signCount rollback/replay detected (stored=${credential.signCount}, received=${authData.signCount})`,
      };
    }

    credential.signCount = authData.signCount;
    credential.lastUsedAt = now;

    return {
      valid: true,
      credential: { ...credential },
      signCount: authData.signCount,
    };
  }

  getCredential(credentialId: string): StoredWebAuthnCredential | undefined {
    const cred = this.credentials.get(credentialId);
    return cred ? { ...cred } : undefined;
  }

  listCredentials(userId?: string): StoredWebAuthnCredential[] {
    const all = Array.from(this.credentials.values());
    const filtered = userId !== undefined ? all.filter((c) => c.userId === userId) : all;
    return filtered.map((c) => ({ ...c }));
  }
}
