import { useMemo, useState } from "react";
import {
  Check,
  Fingerprint,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  X,
} from "lucide-react";
import { describePassRule, describeScopeShort } from "../lib/describe";
import type {
  AuthMode,
  BudgetSchedule,
  Currency,
  MandatePayload,
  PassScope,
  PassTheme,
} from "../lib/types";

export interface CreatePassInput {
  agentName: string;
  theme: PassTheme;
  scopes: PassScope[];
  maxSpendCents: number;
  stepUpThresholdCents?: number;
  currency: Currency;
  budgetSchedule: BudgetSchedule;
  ttlMinutes: number;
  allowedStores: string[];
}

interface CreatePassSheetProps {
  authMode: AuthMode;
  onClose: () => void;
  onCreate: (input: CreatePassInput) => Promise<void>;
}

const ALL_SCOPES: PassScope[] = [
  "travel:book_flight",
  "purchase",
  "payments:create",
  "email:draft",
  "crm:read",
  "infra:read_logs",
];

const PRESETS: Array<{
  id: string;
  label: string;
  sub: string;
  data: CreatePassInput;
}> = [
  {
    id: "travel",
    label: "Travel AI",
    sub: "€150 · 2 hours",
    data: {
      agentName: "Travel Concierge AI",
      theme: "travel",
      scopes: ["travel:book_flight", "purchase", "email:draft"],
      maxSpendCents: 15000,
      stepUpThresholdCents: 8000,
      currency: "EUR",
      budgetSchedule: { kind: "one_time" },
      ttlMinutes: 120,
      allowedStores: ["skyline-air.example", "eurostays.example"],
    },
  },
  {
    id: "shopping",
    label: "Shopping",
    sub: "€200/month",
    data: {
      agentName: "Everyday Shopper AI",
      theme: "shopping",
      scopes: ["purchase"],
      maxSpendCents: 20000,
      stepUpThresholdCents: 9000,
      currency: "EUR",
      budgetSchedule: { kind: "recurring_monthly", reset_day: 1 },
      ttlMinutes: 60 * 24 * 30,
      allowedStores: ["freshmarket.example", "nordicgear.example"],
    },
  },
  {
    id: "readonly",
    label: "Read-Only",
    sub: "€0 · Safe",
    data: {
      agentName: "Inbox & Research AI",
      theme: "readonly",
      scopes: ["email:draft", "crm:read"],
      maxSpendCents: 0,
      currency: "EUR",
      budgetSchedule: { kind: "one_time" },
      ttlMinutes: 60 * 24,
      allowedStores: [],
    },
  },
];

const DURATION_OPTIONS = [
  { label: "1 hour", minutes: 60 },
  { label: "2 hours", minutes: 120 },
  { label: "24 hours", minutes: 60 * 24 },
  { label: "30 days", minutes: 60 * 24 * 30 },
];

export function CreatePassSheet({ authMode, onClose, onCreate }: CreatePassSheetProps) {
  const [agentName, setAgentName] = useState("Travel Concierge AI");
  const [theme, setTheme] = useState<PassTheme>("travel");
  const [scopes, setScopes] = useState<PassScope[]>(["travel:book_flight", "purchase"]);
  const [spendStr, setSpendStr] = useState("150");
  const [stepUpStr, setStepUpStr] = useState("80");
  const [currency, setCurrency] = useState<Currency>("EUR");
  const [recurring, setRecurring] = useState(false);
  const [resetDay, setResetDay] = useState(1);
  const [ttlMinutes, setTtlMinutes] = useState(120);
  const [storesStr, setStoresStr] = useState("skyline-air.example, eurostays.example");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  function applyPreset(preset: (typeof PRESETS)[number]) {
    setAgentName(preset.data.agentName);
    setTheme(preset.data.theme);
    setScopes(preset.data.scopes);
    setSpendStr(String(preset.data.maxSpendCents / 100));
    setStepUpStr(
      preset.data.stepUpThresholdCents ? String(preset.data.stepUpThresholdCents / 100) : ""
    );
    setCurrency(preset.data.currency);
    if (preset.data.budgetSchedule.kind === "recurring_monthly") {
      setRecurring(true);
      setResetDay(preset.data.budgetSchedule.reset_day);
    } else {
      setRecurring(false);
    }
    setTtlMinutes(preset.data.ttlMinutes);
    setStoresStr(preset.data.allowedStores.join(", "));
  }

  function toggleScope(scope: PassScope) {
    setScopes((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope]
    );
  }

  const maxSpendCents = Math.max(0, Math.round((Number.parseFloat(spendStr) || 0) * 100));
  const stepUpCents = stepUpStr.trim()
    ? Math.max(0, Math.round((Number.parseFloat(stepUpStr) || 0) * 100))
    : undefined;
  const allowedStores = useMemo(
    () =>
      storesStr
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean),
    [storesStr]
  );

  const schedule: BudgetSchedule = recurring
    ? { kind: "recurring_monthly", reset_day: resetDay }
    : { kind: "one_time" };

  const previewRule = useMemo(() => {
    const fakePayload: MandatePayload = {
      version: "0.5.0",
      mandate_id: "preview",
      issuer_auth_method: authMode === "passkey" ? "webauthn-passkey" : "ecdsa-p256-local",
      issuer_key_thumbprint: "preview",
      issuer_public_jwk: {},
      agent_name: agentName.trim() || "My AI Assistant",
      agent_key_thumbprint: "preview",
      agent_public_jwk: {},
      scopes,
      max_spend_cents: maxSpendCents,
      step_up_threshold_cents: stepUpCents,
      currency,
      budget_schedule: schedule,
      allowed_stores: allowedStores,
      issued_at: new Date().toISOString(),
      expires_at: new Date(Date.now() + ttlMinutes * 60_000).toISOString(),
      nonce: "preview",
    };
    return describePassRule(fakePayload);
  }, [agentName, authMode, scopes, maxSpendCents, stepUpCents, currency, schedule, allowedStores, ttlMinutes]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!agentName.trim()) {
      setError("Give your assistant a name.");
      return;
    }
    if (scopes.length === 0) {
      setError("Select at least one thing this assistant can do.");
      return;
    }
    setError(null);
    setBusy(true);
    try {
      await onCreate({
        agentName: agentName.trim(),
        theme,
        scopes,
        maxSpendCents,
        stepUpThresholdCents: stepUpCents && stepUpCents > 0 ? stepUpCents : undefined,
        currency,
        budgetSchedule: schedule,
        ttlMinutes: recurring ? Math.max(ttlMinutes, 60 * 24 * 30) : ttlMinutes,
        allowedStores,
      });
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not approve pass.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="sheet-backdrop" role="dialog" aria-modal="true" aria-label="Create AI pass">
      <div className="sheet-panel sheet-tall">
        <div className="sheet-handle" />
        <div className="sheet-header">
          <div>
            <h2 className="sheet-title">New AI Pass</h2>
            <p className="sheet-sub">Set plain-English rules before signing</p>
          </div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Close">
            <X size={20} />
          </button>
        </div>

        <form className="sheet-scroll" onSubmit={handleSubmit}>
          {/* Quick presets */}
          <div className="preset-row">
            {PRESETS.map((p) => (
              <button
                key={p.id}
                type="button"
                className={`preset-pill ${theme === p.data.theme && agentName === p.data.agentName ? "active" : ""}`}
                onClick={() => applyPreset(p)}
              >
                <span className="preset-title">{p.label}</span>
                <span className="preset-sub">{p.sub}</span>
              </button>
            ))}
          </div>

          <label className="field-group">
            <span className="field-label">Assistant name</span>
            <input
              type="text"
              className="field-input"
              value={agentName}
              onChange={(e) => setAgentName(e.target.value)}
              placeholder="e.g. Travel Concierge AI"
              maxLength={48}
            />
          </label>

          <div className="field-group">
            <span className="field-label">Card style</span>
            <div className="chip-row">
              {(["travel", "shopping", "readonly", "custom"] as PassTheme[]).map((t) => (
                <button
                  key={t}
                  type="button"
                  className={`choice-chip ${theme === t ? "selected" : ""}`}
                  onClick={() => setTheme(t)}
                >
                  {t === "travel"
                    ? "Travel"
                    : t === "shopping"
                      ? "Shopping"
                      : t === "readonly"
                        ? "Read-only"
                        : "Custom"}
                </button>
              ))}
            </div>
          </div>

          <div className="field-group">
            <span className="field-label">What it can do</span>
            <div className="chip-row">
              {ALL_SCOPES.map((sc) => {
                const active = scopes.includes(sc);
                return (
                  <button
                    key={sc}
                    type="button"
                    className={`choice-chip ${active ? "selected" : ""}`}
                    onClick={() => toggleScope(sc)}
                  >
                    {active && <Check size={13} />}
                    <span>{describeScopeShort(sc)}</span>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="field-grid-2">
            <label className="field-group">
              <span className="field-label">Spend limit</span>
              <input
                type="number"
                inputMode="decimal"
                min="0"
                step="1"
                className="field-input tabular"
                value={spendStr}
                onChange={(e) => setSpendStr(e.target.value)}
              />
            </label>

            <label className="field-group">
              <span className="field-label">Currency</span>
              <select
                className="field-input"
                value={currency}
                onChange={(e) => setCurrency(e.target.value as Currency)}
              >
                <option value="EUR">EUR (€)</option>
                <option value="USD">USD ($)</option>
                <option value="GBP">GBP (£)</option>
              </select>
            </label>
          </div>

          {/* Recurring toggle */}
          <div className="toggle-row">
            <div className="toggle-copy">
              <span className="field-label" style={{ marginBottom: 0 }}>
                <RefreshCw size={13} style={{ display: "inline", marginRight: 5 }} />
                Recurring monthly budget
              </span>
              <span className="field-hint">
                Automatically resets every month (e.g. €200/month on the 1st)
              </span>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={recurring}
              className={`switch ${recurring ? "on" : ""}`}
              onClick={() => setRecurring((r) => !r)}
            >
              <span className="switch-thumb" />
            </button>
          </div>

          {recurring ? (
            <label className="field-group">
              <span className="field-label">Resets on day of month</span>
              <select
                className="field-input"
                value={resetDay}
                onChange={(e) => setResetDay(Number(e.target.value))}
              >
                {[1, 5, 10, 15, 20, 25, 28].map((d) => (
                  <option key={d} value={d}>
                    Day {d} of each month
                  </option>
                ))}
              </select>
            </label>
          ) : (
            <div className="field-group">
              <span className="field-label">How long it lasts</span>
              <div className="chip-row">
                {DURATION_OPTIONS.map((opt) => (
                  <button
                    key={opt.minutes}
                    type="button"
                    className={`choice-chip ${ttlMinutes === opt.minutes ? "selected" : ""}`}
                    onClick={() => setTtlMinutes(opt.minutes)}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
            </div>
          )}

          <label className="field-group">
            <span className="field-label">Ask for Face ID above (optional)</span>
            <input
              type="number"
              inputMode="decimal"
              min="0"
              step="1"
              className="field-input tabular"
              value={stepUpStr}
              onChange={(e) => setStepUpStr(e.target.value)}
              placeholder="e.g. 80"
            />
          </label>

          <label className="field-group">
            <span className="field-label">Allowed stores (comma-separated, optional)</span>
            <input
              type="text"
              className="field-input"
              value={storesStr}
              onChange={(e) => setStoresStr(e.target.value)}
              placeholder="Leave blank for any store"
            />
          </label>

          {/* Plain-English preview */}
          <div className="rule-preview-box">
            <div className="rule-preview-label">
              <ShieldCheck size={14} />
              <span>Plain-English rule you are signing</span>
            </div>
            <p className="rule-preview-text">{previewRule}</p>
          </div>

          {error && (
            <div className="inline-alert alert-danger" role="alert">
              <span>{error}</span>
            </div>
          )}

          <div className="sheet-sticky-cta">
            <button type="submit" className="btn-primary btn-lg" disabled={busy}>
              {authMode === "passkey" ? <Fingerprint size={20} /> : <Sparkles size={18} />}
              <span>
                {busy
                  ? "Signing mandate…"
                  : authMode === "passkey"
                    ? "Approve with Passkey"
                    : "Approve & Sign Pass"}
              </span>
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
