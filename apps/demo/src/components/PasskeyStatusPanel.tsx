import { useUx } from "../context/UxContext";
import { useEffect, useState } from "react";
import {
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Fingerprint,
  KeyRound,
  ShieldCheck,
  Trash2,
  AlertTriangle,
} from "lucide-react";
import {
  clearStoredPasskey,
  isPlatformAuthenticatorAvailable,
  isWebAuthnSupported,
  registerDevicePasskey,
  type StoredPasskeyCredential,
} from "../crypto/webauthnPasskey";

interface PasskeyStatusPanelProps {
  passkey: StoredPasskeyCredential | null;
  onPasskeyChange: (cred: StoredPasskeyCredential | null) => void;
  compact?: boolean;
}

export function PasskeyStatusPanel({
  passkey,
  onPasskeyChange,
  compact = false,
}: PasskeyStatusPanelProps) {
  const { mode } = useUx();
  const [platformReady, setPlatformReady] = useState<boolean | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showProofDrawer, setShowProofDrawer] = useState(false);

  const supported = isWebAuthnSupported();

  useEffect(() => {
    let active = true;
    void isPlatformAuthenticatorAvailable().then((ok) => {
      if (active) setPlatformReady(ok);
    });
    return () => {
      active = false;
    };
  }, []);

  const handleRegister = async () => {
    setError(null);
    setBusy(true);
    try {
      const cred = await registerDevicePasskey("owner@mandate.studio");
      onPasskeyChange(cred);
      setShowProofDrawer(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Passkey registration failed or was cancelled.");
    } finally {
      setBusy(false);
    }
  };

  const handleReset = () => {
    clearStoredPasskey();
    onPasskeyChange(null);
    setError(null);
    setShowProofDrawer(false);
  };

  const proof = passkey?.lastProof;

  return (
    <div className={`passkey-panel ${compact ? "compact" : ""} ${passkey ? "registered" : ""}`}>
      <div className="passkey-panel-row">
        <div className="passkey-panel-info">
          <div className={`passkey-icon-badge ${passkey ? "ready" : ""}`}>
            <Fingerprint size={18} />
          </div>
          <div>
            <div className="passkey-panel-title">
              {passkey ? (
                <>
                  <CheckCircle2 size={14} color="var(--status-allow-text)" />
                  <span>Registered passkey on this device</span>
                </>
              ) : (
                <>
                  <KeyRound size={14} color="var(--accent-indigo-hover)" />
                  <span>{mode === "simple" ? "Face ID, Touch ID or Device PIN" : "Device Passkey (WebAuthn ES256)"}</span>
                </>
              )}
            </div>
            <div className="passkey-panel-meta mono">
              {passkey ? (
                <>
                  ID {passkey.credentialId.slice(0, 14)}… · rpId {passkey.rpId} · signCount{" "}
                  <strong>{passkey.signCount}</strong> · {passkey.publicKeySource}
                </>
              ) : !supported ? (
                "WebAuthn unavailable in this browser context — simulated fallback available."
              ) : platformReady === false ? (
                mode === "simple"
                  ? "Your browser doesn’t have Face ID/Touch ID turned on here — no problem, we’ll use a built-in demo approval instead."
                  : "No platform authenticator detected — you can still try registering a security key or use simulated approval."
              ) : (
                mode === "simple"
                  ? "Optional: connect your device’s Face ID, Touch ID, or PIN to approve big purchases for real."
                  : "Register Face ID / Touch ID / Windows Hello for real WebCrypto-verified step-up approvals."
              )}
            </div>
          </div>
        </div>

        <div className="passkey-panel-actions">
          {passkey ? (
            <>
              <button
                type="button"
                className="btn-secondary"
                onClick={() => setShowProofDrawer((v) => !v)}
              >
                <ShieldCheck size={13} />
                {showProofDrawer ? "Hide Proof" : "Technical Proof"}
                {showProofDrawer ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
              </button>
              <button
                type="button"
                className="btn-ghost"
                onClick={handleReset}
                title="Remove stored passkey from this browser"
              >
                <Trash2 size={13} />
                Reset
              </button>
            </>
          ) : (
            <button
              type="button"
              className="btn-primary"
              style={{ width: "auto", padding: "8px 13px", fontSize: 12.5 }}
              onClick={handleRegister}
              disabled={busy || !supported}
            >
              <Fingerprint size={14} />
              {busy ? "Waiting for device prompt…" : mode === "simple" ? "Set up Face ID / PIN" : "Register Passkey"}
            </button>
          )}
        </div>
      </div>

      {error && (
        <div className="passkey-error-banner">
          <AlertTriangle size={14} style={{ flexShrink: 0 }} />
          <span>{error} — you can still use Simulated (no passkey on this device) for approvals.</span>
        </div>
      )}

      {passkey && showProofDrawer && proof && (
        <div className="passkey-proof-drawer">
          <div className="passkey-proof-header">
            <span className="mono" style={{ fontWeight: 600, color: "var(--status-allow-text)" }}>
              WebAuthn {proof.ceremony === "assertion" ? "Assertion" : "Registration"} Verified In-Browser (WebCrypto ECDSA P-256)
            </span>
            <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
              {new Date(proof.verifiedAt).toLocaleTimeString()}
            </span>
          </div>
          <div className="passkey-proof-grid mono">
            <div>
              <span className="proof-k">rpId / rpIdHash</span>
              <span className="proof-v ok">
                {proof.rpId} · {proof.rpIdHashHex.slice(0, 18)}… {proof.rpIdHashVerified ? "✓" : "✗"}
              </span>
            </div>
            <div>
              <span className="proof-k">clientDataJSON.type</span>
              <span className="proof-v ok">{proof.clientDataType} ✓</span>
            </div>
            <div>
              <span className="proof-k">clientDataJSON.origin</span>
              <span className="proof-v ok">
                {proof.origin} {proof.originVerified ? "✓" : "✗"}
              </span>
            </div>
            <div>
              <span className="proof-k">clientDataJSON.challenge</span>
              <span className="proof-v ok">
                {proof.challengeB64Url.slice(0, 22)}… {proof.challengeVerified ? "✓" : "✗"}
              </span>
            </div>
            <div>
              <span className="proof-k">authenticatorData flags</span>
              <span className="proof-v ok">
                0x{proof.flagsByte.toString(16).padStart(2, "0")} · UP={String(proof.userPresent)} · UV={String(proof.userVerified)} ✓
              </span>
            </div>
            <div>
              <span className="proof-k">signCount (monotonic)</span>
              <span className="proof-v ok">
                {proof.previousSignCount} → {proof.signCount} {proof.signCountMonotonic ? "✓" : "✗"}
              </span>
            </div>
            <div>
              <span className="proof-k">Public key</span>
              <span className="proof-v">
                {proof.keyThumbprint} ({proof.publicKeySource})
              </span>
            </div>
            <div>
              <span className="proof-k">ECDSA signature</span>
              <span className="proof-v ok">
                {proof.signatureFormat} · {proof.signatureVerified ? "VERIFIED ✓" : "FAILED ✗"}
              </span>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
