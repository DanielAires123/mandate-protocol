import { useState } from "react";
import {
  Check,
  Fingerprint,
  KeyRound,
  ChevronDown,
  ChevronRight,
  ShieldPlus,
  Sparkles,
  Plane,
  ShoppingBag,
  Terminal,
  Vault,
  FileText,
} from "lucide-react";
import type { AuthMethod, MandateScope, SignedMandate } from "../types/mandate";
import {
  formatEur,
  isWebAuthnAvailable,
  registerWebAuthnPasskey,
  type PasskeyRegistration,
} from "../crypto/mandateCrypto";
import { describeMandatePlainEnglish } from "../utils/describeMandate";

const ALL_SCOPES: { id: MandateScope; hint: string }[] = [
  { id: "purchase", hint: "Checkout / spend" },
  { id: "travel:book_flight", hint: "Book flights" },
  { id: "payments:create", hint: "Create payments" },
  { id: "infra:read_logs", hint: "Read-only logs" },
  { id: "crm:read", hint: "Read contacts" },
  { id: "crm:write", hint: "Update records" },
  { id: "email:draft", hint: "Create drafts" },
];

const TTL_OPTIONS = [10, 15, 30, 60];

interface PolicyPreset {
  id: string;
  label: string;
  subtitle: string;
  agentName: string;
  scopes: MandateScope[];
  maxSpendEur: number;
  ttlMinutes: number;
  stepUpThresholdEur: number;
  targetAudience: string;
  maxCalls: number;
  icon: "plane" | "bag" | "terminal" | "vault";
}

const POLICY_PRESETS: PolicyPreset[] = [
  {
    id: "travel-concierge",
    label: "Travel Concierge",
    subtitle: "€150 cap · 60m · €75 step-up",
    agentName: "travel-concierge-mcp",
    scopes: ["travel:book_flight"],
    maxSpendEur: 150,
    ttlMinutes: 60,
    stepUpThresholdEur: 75,
    targetAudience: "mcp://acme/flights",
    maxCalls: 5,
    icon: "plane",
  },
  {
    id: "shopping-assistant",
    label: "Shopping Assistant",
    subtitle: "€80 cap · 30m · €40 step-up",
    agentName: "shopping-assistant-v1",
    scopes: ["purchase"],
    maxSpendEur: 80,
    ttlMinutes: 30,
    stepUpThresholdEur: 40,
    targetAudience: "mcp://acme/checkout",
    maxCalls: 5,
    icon: "bag",
  },
  {
    id: "devops-readonly",
    label: "DevOps Read-Only",
    subtitle: "€0 cap · 15m · no spend",
    agentName: "devops-observer-bot",
    scopes: ["infra:read_logs"],
    maxSpendEur: 0,
    ttlMinutes: 15,
    stepUpThresholdEur: 0,
    targetAudience: "mcp://prod-cluster/logs",
    maxCalls: 25,
    icon: "terminal",
  },
  {
    id: "treasury-high-security",
    label: "Treasury High-Security",
    subtitle: "€500 cap · 10m · €50 step-up",
    agentName: "treasury-payments-agent",
    scopes: ["payments:create"],
    maxSpendEur: 500,
    ttlMinutes: 10,
    stepUpThresholdEur: 50,
    targetAudience: "mcp://acme/checkout",
    maxCalls: 3,
    icon: "vault",
  },
];

function PresetIcon({ icon }: { icon: PolicyPreset["icon"] }) {
  if (icon === "plane") return <Plane size={13} />;
  if (icon === "bag") return <ShoppingBag size={13} />;
  if (icon === "terminal") return <Terminal size={13} />;
  return <Vault size={13} />;
}

interface MandateSignerProps {
  onIssueMandate: (params: {
    agentName: string;
    scopes: MandateScope[];
    maxSpendCents: number;
    stepUpThresholdCents?: number;
    targetAudience?: string;
    maxCalls?: number;
    ttlMinutes: number;
    authMethod: AuthMethod;
    passkey: PasskeyRegistration | null;
  }) => Promise<void>;
  latestMandate: SignedMandate | null;
  ready: boolean;
}

export function MandateSigner({ onIssueMandate, latestMandate, ready }: MandateSignerProps) {
  const [activePresetId, setActivePresetId] = useState<string | null>("travel-concierge");
  const [agentName, setAgentName] = useState("travel-concierge-mcp");
  const [scopes, setScopes] = useState<MandateScope[]>(["travel:book_flight"]);
  const [maxSpendEur, setMaxSpendEur] = useState(150);
  const [stepUpThresholdEur, setStepUpThresholdEur] = useState(50);
  const [ttlMinutes, setTtlMinutes] = useState(60);
  const [targetAudience, setTargetAudience] = useState("mcp://acme/flights");
  const [maxCalls, setMaxCalls] = useState(5);
  const [authMethod, setAuthMethod] = useState<AuthMethod>("ecdsa-p256-local");
  const [passkey, setPasskey] = useState<PasskeyRegistration | null>(null);
  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [showRawMandate, setShowRawMandate] = useState(false);

  const webAuthnSupported = isWebAuthnAvailable();

  const applyPreset = (preset: PolicyPreset) => {
    setActivePresetId(preset.id);
    setAgentName(preset.agentName);
    setScopes([...preset.scopes]);
    setMaxSpendEur(preset.maxSpendEur);
    setTtlMinutes(preset.ttlMinutes);
    setStepUpThresholdEur(preset.stepUpThresholdEur);
    setTargetAudience(preset.targetAudience);
    setMaxCalls(preset.maxCalls);
    setErrorMsg(null);
  };

  const toggleScope = (scope: MandateScope) => {
    setActivePresetId(null);
    setScopes((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope]
    );
  };

  const handleMaxSpendChange = (nextEur: number) => {
    setActivePresetId(null);
    setMaxSpendEur(nextEur);
    if (nextEur === 0) {
      setStepUpThresholdEur(0);
    } else if (stepUpThresholdEur > nextEur) {
      setStepUpThresholdEur(nextEur);
    }
  };

  const plainEnglishSummary = describeMandatePlainEnglish({
    agentName,
    scopes,
    maxSpendCents: Math.round(maxSpendEur * 100),
    stepUpThresholdCents: maxSpendEur > 0 ? Math.round(stepUpThresholdEur * 100) : 0,
    ttlMinutes,
    targetAudience,
    maxCalls,
  });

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
        stepUpThresholdCents:
          maxSpendEur > 0 && stepUpThresholdEur > 0 ? Math.round(stepUpThresholdEur * 100) : 0,
        targetAudience,
        maxCalls,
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
          window.crypto.subtle · P-256
        </span>
      </div>

      <div className="panel-body">
        {/* 1-Click Policy Presets */}
        <div className="field">
          <div className="field-label">
            <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <Sparkles size={13} color="var(--accent-indigo-hover)" />
              1-Click Policy Presets
            </span>
            <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
              instant templates
            </span>
          </div>
          <div className="policy-preset-grid">
            {POLICY_PRESETS.map((preset) => {
              const active = activePresetId === preset.id;
              return (
                <button
                  key={preset.id}
                  type="button"
                  className={`policy-preset-pill ${active ? "active" : ""}`}
                  onClick={() => applyPreset(preset)}
                >
                  <span className="policy-preset-top">
                    <PresetIcon icon={preset.icon} />
                    <span>{preset.label}</span>
                  </span>
                  <span className="policy-preset-sub mono">{preset.subtitle}</span>
                </button>
              );
            })}
          </div>
        </div>

        {/* Live Plain-English "Digital Power of Attorney" Preview Card */}
        <div className="poa-preview-card" aria-live="polite">
          <div className="poa-preview-head">
            <span className="poa-preview-badge">
              <FileText size={13} />
              Plain-English Permission Preview · Digital Power of Attorney
            </span>
            <span className="mono" style={{ fontSize: 10.5, color: "var(--text-muted)" }}>
              updates live
            </span>
          </div>
          <p className="poa-preview-sentence">{plainEnglishSummary}</p>
        </div>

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
            onChange={(e) => {
              setActivePresetId(null);
              setAgentName(e.target.value);
            }}
            placeholder="e.g. shopping-assistant-v1"
          />
        </div>

        <div className="field">
          <div className="field-label">
            <span>Allowed Scopes</span>
            <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
              {scopes.length} selected
            </span>
          </div>
          <div className="scope-grid">
            {ALL_SCOPES.map(({ id, hint }) => {
              const selected = scopes.includes(id);
              return (
                <button
                  key={id}
                  type="button"
                  className={`scope-chip ${selected ? "selected" : ""}`}
                  aria-pressed={selected}
                  title={hint}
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
            <span className="budget-value tabular">
              {maxSpendEur === 0 ? "€0.00 (Read-Only)" : formatEur(Math.round(maxSpendEur * 100))}
            </span>
          </div>
          <div className="budget-row">
            <input
              aria-label="Max Spend Limit in Euros"
              className="range-input"
              type="range"
              min={0}
              max={500}
              step={5}
              value={maxSpendEur}
              onChange={(e) => handleMaxSpendChange(Number(e.target.value))}
            />
          </div>
        </div>

        <div className="field">
          <div className="field-label">
            <span>Passkey Step-Up Threshold (€)</span>
            <span
              className="mono tabular"
              style={{
                fontSize: 12,
                fontWeight: 600,
                color:
                  maxSpendEur > 0 && stepUpThresholdEur > 0 && stepUpThresholdEur < maxSpendEur
                    ? "var(--status-warn-text)"
                    : "var(--text-muted)",
              }}
            >
              {maxSpendEur === 0
                ? "Disabled (Zero-Spend)"
                : stepUpThresholdEur === 0 || stepUpThresholdEur >= maxSpendEur
                  ? "Off (Auto-Approve up to cap)"
                  : `> ${formatEur(Math.round(stepUpThresholdEur * 100))} requires live sign-off`}
            </span>
          </div>
          <div className="budget-row">
            <input
              aria-label="Passkey Step-Up Threshold in Euros"
              className="range-input"
              type="range"
              min={0}
              max={Math.max(50, maxSpendEur)}
              step={5}
              disabled={maxSpendEur === 0}
              value={Math.min(stepUpThresholdEur, maxSpendEur)}
              onChange={(e) => {
                setActivePresetId(null);
                setStepUpThresholdEur(Number(e.target.value));
              }}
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
                onClick={() => {
                  setActivePresetId(null);
                  setTtlMinutes(mins);
                }}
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
            <div className="helper-note">
              {webAuthnSupported
                ? passkey
                  ? `Passkey registered (${passkey.credentialId.slice(0, 12)}…). Signing will trigger Touch ID / Face ID / Windows Hello.`
                  : "Will register a local platform Passkey and sign the canonical mandate SHA-256 digest."
                : "WebAuthn platform authenticator is unavailable in this browser context. Use Local ECDSA P-256."}
            </div>
          )}
        </div>

        {errorMsg && <div className="error-note">{errorMsg}</div>}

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

        {latestMandate && (
          <div className="json-box">
            <div className="json-box-header">
              <button
                type="button"
                className="btn-ghost"
                style={{ border: "none", background: "transparent", padding: 0 }}
                onClick={() => setShowRawMandate((v) => !v)}
              >
                {showRawMandate ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                <span className="mono">
                  Latest Signed Mandate ({latestMandate.payload.mandate_id})
                </span>
              </button>
              <span className="mono" style={{ fontSize: 11, color: "var(--status-allow-text)" }}>
                ES256 Signed ✓
              </span>
            </div>
            {showRawMandate && (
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
            )}
          </div>
        )}
      </div>
    </section>
  );
}
