import { useState } from "react";
import { Check, Fingerprint, KeyRound, ChevronDown, ChevronRight, ShieldPlus } from "lucide-react";
import type { AuthMethod, MandateScope, SignedMandate } from "../types/mandate";
import {
  formatEur,
  isWebAuthnAvailable,
  registerWebAuthnPasskey,
  type PasskeyRegistration,
} from "../crypto/mandateCrypto";

const ALL_SCOPES: { id: MandateScope; hint: string }[] = [
  { id: "purchase", hint: "Checkout / spend" },
  { id: "crm:read", hint: "Read contacts" },
  { id: "crm:write", hint: "Update records" },
  { id: "email:draft", hint: "Create drafts" },
];

const TTL_OPTIONS = [1, 5, 15, 60];

const AGENT_PRESETS = ["shopping-assistant-v1", "sales-ops-agent", "travel-concierge-mcp"];

interface MandateSignerProps {
  onIssueMandate: (params: {
    agentName: string;
    scopes: MandateScope[];
    maxSpendCents: number;
    ttlMinutes: number;
    authMethod: AuthMethod;
    passkey: PasskeyRegistration | null;
  }) => Promise<void>;
  latestMandate: SignedMandate | null;
  ready: boolean;
}

export function MandateSigner({ onIssueMandate, latestMandate, ready }: MandateSignerProps) {
  const [agentName, setAgentName] = useState("shopping-assistant-v1");
  const [scopes, setScopes] = useState<MandateScope[]>(["purchase", "crm:read", "email:draft"]);
  const [maxSpendEur, setMaxSpendEur] = useState(20);
  const [ttlMinutes, setTtlMinutes] = useState(15);
  const [authMethod, setAuthMethod] = useState<AuthMethod>("ecdsa-p256-local");
  const [passkey, setPasskey] = useState<PasskeyRegistration | null>(null);
  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [showRawMandate, setShowRawMandate] = useState(false);

  const webAuthnSupported = isWebAuthnAvailable();

  const toggleScope = (scope: MandateScope) => {
    setScopes((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope]
    );
  };

  const handleSign = async () => {
    setErrorMsg(null);
    if (scopes.length === 0) {
      setErrorMsg("Select at least one allowed scope before signing.");
      return;
    }
    setBusy(true);
    try {
      let activePasskey = passkey;
      if (authMethod === "webauthn-passkey" && !activePasskey) {
        activePasskey = await registerWebAuthnPasskey("daniel@mandate-protocol.dev");
        setPasskey(activePasskey);
      }
      await onIssueMandate({
        agentName,
        scopes,
        maxSpendCents: Math.round(maxSpendEur * 100),
        ttlMinutes,
        authMethod,
        passkey: activePasskey,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to sign mandate.";
      setErrorMsg(
        authMethod === "webauthn-passkey"
          ? `Passkey prompt did not complete (${msg}). You can retry or switch to 1-Click Local ECDSA P-256.`
          : msg
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="panel" aria-labelledby="step1-title">
      <div className="panel-header">
        <div className="panel-title-group">
          <span className="step-badge">STEP 1</span>
          <h2 id="step1-title" className="panel-title">
            Human Mandate Signer
          </h2>
        </div>
        <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
          window.crypto.subtle
        </span>
      </div>

      <div className="panel-body">
        <div className="field">
          <label className="field-label" htmlFor="agent-name-input">
            <span>AI Agent Identity</span>
            <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
              binds fresh P-256 key
            </span>
          </label>
          <input
            id="agent-name-input"
            className="text-input mono"
            type="text"
            value={agentName}
            onChange={(e) => setAgentName(e.target.value)}
            placeholder="e.g. shopping-assistant-v1"
          />
          <div className="preset-row">
            {AGENT_PRESETS.map((preset) => (
              <button
                key={preset}
                type="button"
                className="preset-chip"
                onClick={() => setAgentName(preset)}
              >
                {preset}
              </button>
            ))}
          </div>
        </div>

        <div className="field">
          <div className="field-label">
            <span>Allowed Scopes</span>
            <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
              {scopes.length} selected
            </span>
          </div>
          <div className="scope-grid">
            {ALL_SCOPES.map(({ id }) => {
              const selected = scopes.includes(id);
              return (
                <button
                  key={id}
                  type="button"
                  className={`scope-chip ${selected ? "selected" : ""}`}
                  aria-pressed={selected}
                  onClick={() => toggleScope(id)}
                >
                  <span>{id}</span>
                  {selected && <Check size={13} />}
                </button>
              );
            })}
          </div>
        </div>

        <div className="field">
          <div className="field-label">
            <span>Max Spend Limit</span>
            <span className="budget-value tabular">{formatEur(Math.round(maxSpendEur * 100))}</span>
          </div>
          <div className="budget-row">
            <input
              aria-label="Max Spend Limit in Euros"
              className="range-input"
              type="range"
              min={5}
              max={100}
              step={5}
              value={maxSpendEur}
              onChange={(e) => setMaxSpendEur(Number(e.target.value))}
            />
          </div>
        </div>

        <div className="field">
          <div className="field-label">
            <span>Mandate TTL (Expiry)</span>
          </div>
          <div className="segmented">
            {TTL_OPTIONS.map((mins) => (
              <button
                key={mins}
                type="button"
                className={`seg-btn tabular ${ttlMinutes === mins ? "active" : ""}`}
                onClick={() => setTtlMinutes(mins)}
              >
                {mins === 60 ? "1 hour" : `${mins} min`}
              </button>
            ))}
          </div>
        </div>

        <div className="field">
          <div className="field-label">
            <span>Human Signing Method</span>
          </div>
          <div className="segmented two-col">
            <button
              type="button"
              className={`seg-btn ${authMethod === "ecdsa-p256-local" ? "active" : ""}`}
              onClick={() => {
                setAuthMethod("ecdsa-p256-local");
                setErrorMsg(null);
              }}
            >
              <KeyRound size={13} />
              Local ECDSA P-256
            </button>
            <button
              type="button"
              className={`seg-btn ${authMethod === "webauthn-passkey" ? "active" : ""}`}
              onClick={() => {
                setAuthMethod("webauthn-passkey");
                setErrorMsg(null);
              }}
            >
              <Fingerprint size={13} />
              WebAuthn Passkey
            </button>
          </div>

          {authMethod === "webauthn-passkey" && (
            <div className="notice-box info">
              {webAuthnSupported
                ? passkey
                  ? `Passkey registered (${passkey.credentialId.slice(0, 14)}…). Clicking Sign will request a real biometric/OS assertion over the mandate hash.`
                  : "Uses real navigator.credentials.create + get (ES256). Works on HTTPS / localhost with TouchID, FaceID, or Windows Hello."
                : "WebAuthn requires a secure context (HTTPS/localhost). Switch to Local ECDSA P-256 for instant real cryptographic signatures here."}
            </div>
          )}
        </div>

        <button
          type="button"
          className="btn-primary"
          disabled={!ready || busy}
          onClick={handleSign}
        >
          <ShieldPlus size={16} />
          {busy
            ? "Signing with WebCrypto…"
            : authMethod === "webauthn-passkey"
            ? "Sign Mandate with Passkey"
            : "Sign Cryptographic Mandate"}
        </button>

        {errorMsg && (
          <div className="notice-box" role="alert">
            {errorMsg}
          </div>
        )}

        {latestMandate && (
          <div style={{ marginTop: 16 }}>
            <button
              type="button"
              className="btn-ghost"
              style={{ width: "100%", justifyContent: "space-between" }}
              onClick={() => setShowRawMandate((v) => !v)}
            >
              <span className="mono" style={{ fontSize: 11.5 }}>
                Latest Signed Mandate ({latestMandate.payload.mandate_id})
              </span>
              {showRawMandate ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
            </button>

            {showRawMandate && (
              <div className="json-box" style={{ marginTop: 8 }}>
                <pre className="json-pre">
                  {JSON.stringify(
                    {
                      payload: latestMandate.payload,
                      human_signature: latestMandate.human_signature,
                      ...(latestMandate.webauthn_assertion
                        ? { webauthn_assertion: latestMandate.webauthn_assertion }
                        : {}),
                    },
                    null,
                    2
                  )}
                </pre>
              </div>
            )}
          </div>
        )}
      </div>
    </section>
  );
}
