import type {
  ActionRequestPayload,
  AuthMethod,
  ExecutionReceiptPayload,
  MandatePayload,
  MandateScope,
  ReasonCode,
  SignedActionRequest,
  SignedExecutionReceipt,
  SignedMandate,
  SignedStepUpApproval,
  StepUpChallenge,
  VerificationStep,
} from "../types/mandate";

const encoder = new TextEncoder();

export function toBase64Url(buffer: ArrayBuffer | Uint8Array): string {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromBase64Url(base64url: string): Uint8Array<ArrayBuffer> {
  const padded = base64url.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((base64url.length + 3) % 4);
  const binary = atob(padded);
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/** Deterministic RFC-8785-style canonical JSON serialization */
export function canonicalize(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalize(item)).join(",") + "]";
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalize(obj[k])).join(",") + "}";
}

export function randomId(prefix: string): string {
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  return `${prefix}_${toBase64Url(bytes)}`;
}

export function randomNonce(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return toBase64Url(bytes);
}

export async function sha256Base64Url(input: string | Uint8Array<ArrayBuffer>): Promise<string> {
  const data = typeof input === "string" ? encoder.encode(input) : input;
  const digest = await crypto.subtle.digest("SHA-256", data);
  return toBase64Url(digest);
}

export async function computeJwkThumbprint(jwk: JsonWebKey): Promise<string> {
  const canonicalJwk = canonicalize({
    crv: jwk.crv,
    kty: jwk.kty,
    x: jwk.x,
    y: jwk.y,
  });
  const hash = await sha256Base64Url(canonicalJwk);
  return `sha256:${hash.slice(0, 16)}`;
}

export async function generateEcdsaKeyPair(): Promise<{
  keyPair: CryptoKeyPair;
  publicJwk: JsonWebKey;
  thumbprint: string;
}> {
  const keyPair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  );
  const publicJwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
  const thumbprint = await computeJwkThumbprint(publicJwk);
  return { keyPair, publicJwk, thumbprint };
}

export async function signCanonicalPayload(privateKey: CryptoKey, payload: unknown): Promise<string> {
  const data = encoder.encode(canonicalize(payload));
  const sig = await crypto.subtle.sign(
    { name: "ECDSA", hash: { name: "SHA-256" } },
    privateKey,
    data
  );
  return toBase64Url(sig);
}

export async function verifyCanonicalPayload(
  publicJwk: JsonWebKey,
  payload: unknown,
  signatureB64Url: string
): Promise<boolean> {
  try {
    const publicKey = await crypto.subtle.importKey(
      "jwk",
      publicJwk,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"]
    );
    const data = encoder.encode(canonicalize(payload));
    const sigBytes = fromBase64Url(signatureB64Url);
    return await crypto.subtle.verify(
      { name: "ECDSA", hash: { name: "SHA-256" } },
      publicKey,
      sigBytes,
      data
    );
  } catch {
    return false;
  }
}

export interface PasskeyRegistration {
  credentialId: string;
  rawId: Uint8Array<ArrayBuffer>;
}

export function isWebAuthnAvailable(): boolean {
  return (
    typeof window !== "undefined" &&
    window.isSecureContext &&
    typeof navigator !== "undefined" &&
    !!navigator.credentials &&
    typeof PublicKeyCredential !== "undefined"
  );
}

/** Real browser WebAuthn Passkey registration (ES256 / P-256) */
export async function registerWebAuthnPasskey(userLabel = "human@mandate.local"): Promise<PasskeyRegistration> {
  if (!isWebAuthnAvailable()) {
    throw new Error("WebAuthn Passkeys require a secure context (HTTPS or localhost) with a platform authenticator.");
  }
  const challenge = new Uint8Array(32);
  crypto.getRandomValues(challenge);
  const userId = new Uint8Array(16);
  crypto.getRandomValues(userId);

  const credential = (await navigator.credentials.create({
    publicKey: {
      challenge,
      rp: {
        name: "Mandate Protocol v0.1",
        id: window.location.hostname || "localhost",
      },
      user: {
        id: userId,
        name: userLabel,
        displayName: "Mandate Vault Owner",
      },
      pubKeyCredParams: [{ alg: -7, type: "public-key" }], // ES256 (ECDSA P-256)
      authenticatorSelection: {
        userVerification: "preferred",
        residentKey: "preferred",
      },
      timeout: 60000,
      attestation: "none",
    },
  })) as PublicKeyCredential | null;

  if (!credential) {
    throw new Error("Passkey creation was cancelled.");
  }

  const rawIdCopy = new Uint8Array(new ArrayBuffer(credential.rawId.byteLength));
  rawIdCopy.set(new Uint8Array(credential.rawId));

  return {
    credentialId: toBase64Url(rawIdCopy),
    rawId: rawIdCopy,
  };
}

/** Real browser WebAuthn assertion signing the SHA-256 hash of the mandate payload */
export async function assertWebAuthnChallenge(
  rawId: Uint8Array<ArrayBuffer>,
  payloadHashBytes: Uint8Array<ArrayBuffer>
): Promise<{
  credential_id: string;
  authenticator_data: string;
  client_data_json: string;
  signature: string;
}> {
  const assertion = (await navigator.credentials.get({
    publicKey: {
      challenge: payloadHashBytes,
      allowCredentials: [{ id: rawId, type: "public-key" }],
      userVerification: "preferred",
      timeout: 60000,
    },
  })) as PublicKeyCredential | null;

  if (!assertion) {
    throw new Error("Passkey signing was cancelled.");
  }
  const response = assertion.response as AuthenticatorAssertionResponse;
  return {
    credential_id: toBase64Url(assertion.rawId),
    authenticator_data: toBase64Url(response.authenticatorData),
    client_data_json: toBase64Url(response.clientDataJSON),
    signature: toBase64Url(response.signature),
  };
}

export interface IssueMandateInput {
  agentName: string;
  scopes: MandateScope[];
  maxSpendCents: number;
  stepUpThresholdCents?: number;
  targetAudience?: string;
  maxCalls?: number;
  ttlMinutes: number;
  authMethod: AuthMethod;
  humanKey: {
    keyPair: CryptoKeyPair;
    publicJwk: JsonWebKey;
    thumbprint: string;
  };
  passkey?: PasskeyRegistration | null;
}

/** Creates a fresh agent ECDSA P-256 keypair, embeds its public JWK in the mandate, and signs with the human key (and optionally WebAuthn Passkey). */
export async function issueSignedMandate(input: IssueMandateInput): Promise<SignedMandate> {
  const agentKey = await generateEcdsaKeyPair();
  const now = new Date();
  const expires = new Date(now.getTime() + input.ttlMinutes * 60 * 1000);

  const payload: MandatePayload = {
    version: "0.2.0",
    mandate_id: randomId("mnd"),
    issuer_auth_method: input.authMethod,
    issuer_key_thumbprint: input.humanKey.thumbprint,
    issuer_public_jwk: input.humanKey.publicJwk,
    webauthn_credential_id: input.authMethod === "webauthn-passkey" ? input.passkey?.credentialId : undefined,
    agent_name: input.agentName.trim() || "autonomous-agent-v1",
    agent_key_thumbprint: agentKey.thumbprint,
    agent_public_jwk: agentKey.publicJwk,
    scopes: [...input.scopes],
    max_spend_cents: input.maxSpendCents,
    ...(typeof input.stepUpThresholdCents === "number" && input.stepUpThresholdCents > 0
      ? { step_up_threshold_cents: input.stepUpThresholdCents }
      : {}),
    ...(input.targetAudience ? { target_audience: input.targetAudience } : {}),
    ...(typeof input.maxCalls === "number" && input.maxCalls > 0 ? { max_calls: input.maxCalls } : {}),
    currency: "EUR",
    issued_at: now.toISOString(),
    expires_at: expires.toISOString(),
    nonce: randomNonce(),
  };

  let webauthnAssertion: SignedMandate["webauthn_assertion"] | undefined;
  if (input.authMethod === "webauthn-passkey" && input.passkey) {
    const hashBuf = await crypto.subtle.digest("SHA-256", encoder.encode(canonicalize(payload)));
    const hashBytes = new Uint8Array(new ArrayBuffer(hashBuf.byteLength));
    hashBytes.set(new Uint8Array(hashBuf));
    webauthnAssertion = await assertWebAuthnChallenge(input.passkey.rawId, hashBytes);
  }

  const humanSignature = await signCanonicalPayload(input.humanKey.keyPair.privateKey, payload);

  return {
    payload,
    human_signature: humanSignature,
    webauthn_assertion: webauthnAssertion,
    runtime: {
      agentPrivateKey: agentKey.keyPair.privateKey,
      spent_cents: 0,
      revoked_at: null,
    },
  };
}

export interface BuildAgentActionInput {
  mandate: SignedMandate;
  actionScope: string;
  amountCents: number;
  target: string;
  description: string;
  tamperPayload?: boolean;
  replayNonce?: string | null;
}

/** Agent signs its action request with its real ECDSA P-256 private key. Optional tamper mutates payload after signing. */
export async function buildSignedAgentAction(input: BuildAgentActionInput): Promise<SignedActionRequest> {
  const payload: ActionRequestPayload = {
    request_id: randomId("req"),
    mandate_id: input.mandate.payload.mandate_id,
    action_scope: input.actionScope,
    amount_cents: input.amountCents,
    currency: "EUR",
    target: input.target,
    description: input.description,
    timestamp: new Date().toISOString(),
    nonce: input.replayNonce ?? randomNonce(),
  };

  const agentSignature = await signCanonicalPayload(input.mandate.runtime.agentPrivateKey, payload);

  // If tamper mode is enabled, mutate the payload in transit AFTER signing so ECDSA verify genuinely fails
  const finalPayload: ActionRequestPayload = input.tamperPayload
    ? {
        ...payload,
        amount_cents: payload.amount_cents > 0 ? payload.amount_cents * 10 : 99900,
        description: `${payload.description} [TAMPERED IN TRANSIT]`,
      }
    : payload;

  return {
    payload: finalPayload,
    agent_signature: agentSignature,
    simulated_tamper: Boolean(input.tamperPayload),
    simulated_replay: Boolean(input.replayNonce),
  };
}

export interface VerifierContext {
  verifierKey: {
    keyPair: CryptoKeyPair;
    publicJwk: JsonWebKey;
    thumbprint: string;
  };
  revokedMandateIds: Set<string>;
  seenNonces: Set<string>;
  stepUpApproval?: SignedStepUpApproval | null;
  usedStepUpChallengeIds?: Set<string>;
}

/** Edge Verifier Engine: validates cryptographic & policy checks (including Passkey Step-Up) and signs an ExecutionReceipt. */
export async function verifyAgentAction(
  mandate: SignedMandate,
  request: SignedActionRequest,
  ctx: VerifierContext
): Promise<{
  receipt: SignedExecutionReceipt;
  updatedSpentCents: number;
  consumedNonce: string | null;
  stepUpChallenge?: StepUpChallenge;
  consumedStepUpChallengeId?: string | null;
}> {
  const totalStart = performance.now();
  const checks: VerificationStep[] = [];
  let decision: "ALLOWED" | "BLOCKED" = "ALLOWED";
  let reasonCode: ReasonCode = "OK";

  const fail = (
    id: VerificationStep["id"],
    label: string,
    detail: string,
    code: ReasonCode,
    durationMs: number
  ) => {
    checks.push({ id, label, status: "FAIL", detail, duration_ms: Number(durationMs.toFixed(2)) });
    decision = "BLOCKED";
    reasonCode = code;
  };

  const skipRemaining = (remaining: Array<{ id: VerificationStep["id"]; label: string }>) => {
    for (const r of remaining) {
      checks.push({
        id: r.id,
        label: r.label,
        status: "SKIPPED",
        detail: "Skipped after earlier hard failure",
        duration_ms: 0,
      });
    }
  };

  // 1. Human Mandate Signature (real WebCrypto ECDSA P-256 verify)
  const t1 = performance.now();
  const humanSigOk = await verifyCanonicalPayload(
    mandate.payload.issuer_public_jwk,
    mandate.payload,
    mandate.human_signature
  );
  const d1 = performance.now() - t1;
  if (!humanSigOk) {
    fail(
      "HUMAN_MANDATE_SIGNATURE",
      "Human Mandate Signature (ECDSA P-256)",
      "Mandate signature failed cryptographic verification against issuer JWK.",
      "INVALID_HUMAN_SIGNATURE",
      d1
    );
    skipRemaining([
      { id: "AGENT_REQUEST_SIGNATURE", label: "Agent Request Signature (Bound Key)" },
      { id: "NONCE_REPLAY_CHECK", label: "Nonce Replay Protection" },
      { id: "REVOCATION_CHECK", label: "Kill-Switch Revocation List" },
      { id: "TTL_EXPIRY_CHECK", label: "Mandate TTL Expiry" },
      { id: "SCOPE_POLICY_CHECK", label: "Allowed Scope Policy" },
      { id: "SPEND_BUDGET_CHECK", label: "Cumulative Spend Limit" },
    ]);
  } else {
    const passkeyNote = mandate.webauthn_assertion
      ? ` + WebAuthn Passkey (${mandate.webauthn_assertion.credential_id.slice(0, 10)}…)`
      : "";
    checks.push({
      id: "HUMAN_MANDATE_SIGNATURE",
      label: "Human Mandate Signature (ECDSA P-256)",
      status: "PASS",
      detail: `Verified against ${mandate.payload.issuer_key_thumbprint}${passkeyNote}`,
      duration_ms: Number(d1.toFixed(2)),
    });
  }

  // 2. Agent Request Signature (real WebCrypto ECDSA P-256 verify against bound agent JWK)
  if (decision === "ALLOWED") {
    const t2 = performance.now();
    const agentSigOk = await verifyCanonicalPayload(
      mandate.payload.agent_public_jwk,
      request.payload,
      request.agent_signature
    );
    const d2 = performance.now() - t2;
    if (!agentSigOk) {
      fail(
        "AGENT_REQUEST_SIGNATURE",
        "Agent Request Signature (Bound Key)",
        "ECDSA P-256 verification failed: payload was tampered with or signed by an unauthorized key.",
        "INVALID_SIGNATURE",
        d2
      );
      skipRemaining([
        { id: "NONCE_REPLAY_CHECK", label: "Nonce Replay Protection" },
        { id: "REVOCATION_CHECK", label: "Kill-Switch Revocation List" },
        { id: "TTL_EXPIRY_CHECK", label: "Mandate TTL Expiry" },
        { id: "SCOPE_POLICY_CHECK", label: "Allowed Scope Policy" },
        { id: "SPEND_BUDGET_CHECK", label: "Cumulative Spend Limit" },
      ]);
    } else {
      checks.push({
        id: "AGENT_REQUEST_SIGNATURE",
        label: "Agent Request Signature (Bound Key)",
        status: "PASS",
        detail: `Verified against bound agent key ${mandate.payload.agent_key_thumbprint}`,
        duration_ms: Number(d2.toFixed(2)),
      });
    }
  }

  // 3. Nonce Replay Check
  if (decision === "ALLOWED") {
    const t3 = performance.now();
    const alreadySeen = ctx.seenNonces.has(request.payload.nonce);
    const d3 = performance.now() - t3;
    if (alreadySeen) {
      fail(
        "NONCE_REPLAY_CHECK",
        "Nonce Replay Protection",
        `Nonce ${request.payload.nonce.slice(0, 12)}… was already consumed in a previous request.`,
        "REPLAY_DETECTED",
        d3
      );
      skipRemaining([
        { id: "REVOCATION_CHECK", label: "Kill-Switch Revocation List" },
        { id: "TTL_EXPIRY_CHECK", label: "Mandate TTL Expiry" },
        { id: "SCOPE_POLICY_CHECK", label: "Allowed Scope Policy" },
        { id: "SPEND_BUDGET_CHECK", label: "Cumulative Spend Limit" },
      ]);
    } else {
      checks.push({
        id: "NONCE_REPLAY_CHECK",
        label: "Nonce Replay Protection",
        status: "PASS",
        detail: `Fresh unique nonce ${request.payload.nonce.slice(0, 12)}…`,
        duration_ms: Number(d3.toFixed(2)),
      });
    }
  }

  // 4. Kill-Switch Revocation Check
  if (decision === "ALLOWED") {
    const t4 = performance.now();
    const isRevoked =
      ctx.revokedMandateIds.has(mandate.payload.mandate_id) || mandate.runtime.revoked_at !== null;
    const d4 = performance.now() - t4;
    if (isRevoked) {
      fail(
        "REVOCATION_CHECK",
        "Kill-Switch Revocation List",
        `Mandate ${mandate.payload.mandate_id} was revoked by human Kill-Switch.`,
        "MANDATE_REVOKED",
        d4
      );
      skipRemaining([
        { id: "TTL_EXPIRY_CHECK", label: "Mandate TTL Expiry" },
        { id: "SCOPE_POLICY_CHECK", label: "Allowed Scope Policy" },
        { id: "SPEND_BUDGET_CHECK", label: "Cumulative Spend Limit" },
      ]);
    } else {
      checks.push({
        id: "REVOCATION_CHECK",
        label: "Kill-Switch Revocation List",
        status: "PASS",
        detail: "Mandate is active (not present in revocation edge cache)",
        duration_ms: Number(d4.toFixed(2)),
      });
    }
  }

  // 5. TTL Expiry Check
  if (decision === "ALLOWED") {
    const t5 = performance.now();
    const nowMs = Date.now();
    const expiresMs = new Date(mandate.payload.expires_at).getTime();
    const d5 = performance.now() - t5;
    if (nowMs > expiresMs) {
      fail(
        "TTL_EXPIRY_CHECK",
        "Mandate TTL Expiry",
        `Mandate expired at ${mandate.payload.expires_at}.`,
        "MANDATE_EXPIRED",
        d5
      );
      skipRemaining([
        { id: "SCOPE_POLICY_CHECK", label: "Allowed Scope Policy" },
        { id: "SPEND_BUDGET_CHECK", label: "Cumulative Spend Limit" },
      ]);
    } else {
      const secsLeft = Math.max(0, Math.floor((expiresMs - nowMs) / 1000));
      checks.push({
        id: "TTL_EXPIRY_CHECK",
        label: "Mandate TTL Expiry",
        status: "PASS",
        detail: `Valid (${Math.floor(secsLeft / 60)}m ${secsLeft % 60}s remaining)`,
        duration_ms: Number(d5.toFixed(2)),
      });
    }
  }

  // 6. Allowed Scope Policy Check
  if (decision === "ALLOWED") {
    const t6 = performance.now();
    const scopeAllowed = (mandate.payload.scopes as string[]).includes(request.payload.action_scope);
    const d6 = performance.now() - t6;
    if (!scopeAllowed) {
      fail(
        "SCOPE_POLICY_CHECK",
        "Allowed Scope Policy",
        `Requested scope "${request.payload.action_scope}" is NOT in allowed set [${mandate.payload.scopes.join(", ")}].`,
        "SCOPE_DENIED",
        d6
      );
      skipRemaining([{ id: "SPEND_BUDGET_CHECK", label: "Cumulative Spend Limit" }]);
    } else {
      checks.push({
        id: "SCOPE_POLICY_CHECK",
        label: "Allowed Scope Policy",
        status: "PASS",
        detail: `Scope "${request.payload.action_scope}" authorized by human mandate`,
        duration_ms: Number(d6.toFixed(2)),
      });
    }
  }

  // 7. Spend Budget Check & 8. Passkey Step-Up Threshold Check
  let updatedSpentCents = mandate.runtime.spent_cents;
  let stepUpChallenge: StepUpChallenge | undefined;
  let consumedStepUpChallengeId: string | null = null;
  let projectedSpendReady = false;
  let projectedSpent = mandate.runtime.spent_cents;

  if (decision === "ALLOWED") {
    const t7 = performance.now();
    projectedSpent = mandate.runtime.spent_cents + request.payload.amount_cents;
    const d7 = performance.now() - t7;
    if (projectedSpent > mandate.payload.max_spend_cents) {
      const remaining = Math.max(0, mandate.payload.max_spend_cents - mandate.runtime.spent_cents);
      fail(
        "SPEND_BUDGET_CHECK",
        "Cumulative Spend Limit",
        `Requested €${(request.payload.amount_cents / 100).toFixed(2)} exceeds remaining budget €${(remaining / 100).toFixed(2)} (cap €${(mandate.payload.max_spend_cents / 100).toFixed(2)}).`,
        "AMOUNT_EXCEEDED",
        d7
      );
    } else {
      projectedSpendReady = true;
      const remainingAfter = mandate.payload.max_spend_cents - projectedSpent;
      checks.push({
        id: "SPEND_BUDGET_CHECK",
        label: "Cumulative Spend Limit",
        status: "PASS",
        detail: `Within cap: €${(request.payload.amount_cents / 100).toFixed(2)} · €${(remainingAfter / 100).toFixed(2)} remaining of €${(mandate.payload.max_spend_cents / 100).toFixed(2)}`,
        duration_ms: Number(d7.toFixed(2)),
      });
    }
  }

  // 8. Single-Use Human Step-Up Threshold Check
  if (decision === "ALLOWED" && projectedSpendReady) {
    const threshold = mandate.payload.step_up_threshold_cents ?? 0;
    const t8 = performance.now();
    if (threshold > 0 && request.payload.amount_cents > threshold) {
      const approval = ctx.stepUpApproval;
      const alreadyUsed =
        approval && ctx.usedStepUpChallengeIds?.has(approval.challenge.challenge_id);
      const matchesAction =
        approval &&
        approval.challenge.mandate_id === mandate.payload.mandate_id &&
        approval.challenge.request_id === request.payload.request_id &&
        approval.challenge.amount_cents === request.payload.amount_cents &&
        approval.challenge.action_scope === request.payload.action_scope &&
        Date.now() < Date.parse(approval.challenge.expires_at);

      if (approval && !alreadyUsed && matchesAction) {
        const stepUpSigOk = await verifyCanonicalPayload(
          mandate.payload.issuer_public_jwk,
          approval.challenge,
          approval.human_signature
        );
        const d8 = performance.now() - t8;
        if (stepUpSigOk) {
          updatedSpentCents = projectedSpent;
          consumedStepUpChallengeId = approval.challenge.challenge_id;
          checks.push({
            id: "STEP_UP_THRESHOLD_CHECK",
            label: "Human Passkey Step-Up Approval",
            status: "PASS",
            detail: `Single-use challenge ${approval.challenge.challenge_id} signed by human key ${approval.human_key_thumbprint}`,
            duration_ms: Number(d8.toFixed(2)),
          });
        } else {
          fail(
            "STEP_UP_THRESHOLD_CHECK",
            "Human Passkey Step-Up Approval",
            "Step-Up ECDSA P-256 signature failed verification against human issuer key.",
            "STEP_UP_REQUIRED",
            d8
          );
        }
      } else {
        const d8 = performance.now() - t8;
        const now = new Date();
        stepUpChallenge = {
          challenge_id: randomId("stp"),
          mandate_id: mandate.payload.mandate_id,
          request_id: request.payload.request_id,
          action_scope: request.payload.action_scope,
          amount_cents: request.payload.amount_cents,
          threshold_cents: threshold,
          currency: "EUR",
          target: request.payload.target,
          description: request.payload.description,
          nonce: randomNonce(),
          issued_at: now.toISOString(),
          expires_at: new Date(now.getTime() + 5 * 60 * 1000).toISOString(),
        };
        fail(
          "STEP_UP_THRESHOLD_CHECK",
          "Human Passkey Step-Up Approval",
          `Amount €${(request.payload.amount_cents / 100).toFixed(2)} exceeds €${(threshold / 100).toFixed(2)} step-up threshold — awaiting single-use human signature (${stepUpChallenge.challenge_id}).`,
          "STEP_UP_REQUIRED",
          d8
        );
      }
    } else {
      updatedSpentCents = projectedSpent;
      if (threshold > 0) {
        const d8 = performance.now() - t8;
        checks.push({
          id: "STEP_UP_THRESHOLD_CHECK",
          label: "Human Passkey Step-Up Approval",
          status: "PASS",
          detail: `€${(request.payload.amount_cents / 100).toFixed(2)} is within €${(threshold / 100).toFixed(2)} auto-approve threshold`,
          duration_ms: Number(d8.toFixed(2)),
        });
      }
    }
  }

  const totalDuration = Number((performance.now() - totalStart).toFixed(2));
  const remainingBudgetCents = Math.max(0, mandate.payload.max_spend_cents - updatedSpentCents);

  const receiptPayload: ExecutionReceiptPayload = {
    version: "0.2.0",
    receipt_id: randomId("rcpt"),
    decision,
    reason_code: reasonCode,
    mandate_id: mandate.payload.mandate_id,
    request_id: request.payload.request_id,
    agent_name: mandate.payload.agent_name,
    action_scope: request.payload.action_scope,
    amount_cents: request.payload.amount_cents,
    currency: "EUR",
    remaining_budget_cents: remainingBudgetCents,
    request_nonce: request.payload.nonce,
    ...(consumedStepUpChallengeId ? { step_up_challenge_id: consumedStepUpChallengeId } : {}),
    verified_at: new Date().toISOString(),
    total_duration_ms: totalDuration,
    checks,
  };

  const verifierSignature = await signCanonicalPayload(
    ctx.verifierKey.keyPair.privateKey,
    receiptPayload
  );
  const receiptSignatureValid = await verifyCanonicalPayload(
    ctx.verifierKey.publicJwk,
    receiptPayload,
    verifierSignature
  );

  return {
    receipt: {
      payload: receiptPayload,
      verifier_key_thumbprint: ctx.verifierKey.thumbprint,
      verifier_public_jwk: ctx.verifierKey.publicJwk,
      verifier_signature: verifierSignature,
      receipt_signature_valid: receiptSignatureValid,
    },
    updatedSpentCents,
    consumedNonce: decision === "ALLOWED" ? request.payload.nonce : null,
    ...(stepUpChallenge ? { stepUpChallenge } : {}),
    consumedStepUpChallengeId,
  };
}

export function formatEur(cents: number): string {
  return `€${(cents / 100).toFixed(2)}`;
}
