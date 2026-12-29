import { useMemo, useState } from "react";
import {
  ArrowLeft,
  ArrowRight,
  Check,
  Fingerprint,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  X,
} from "lucide-react";
import {
  describePassRule,
  describeScopeHint,
  describeScopeShort,
  formatDurationWords,
} from "../lib/describe";
import { parseAgentPublicKeyInput } from "../lib/crypto";
import { triggerHaptic } from "../lib/haptics";
import type {
  AuthMode,
  BudgetSchedule,
  Currency,
  MandatePayload,
  PassScope,
  PassTheme,
} from "../lib/types";
import { GlossaryPopover } from "./GlossaryPopover";
import { SheetModal } from "./SheetModal";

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
  agentKeyMode?: "generate" | "paste";
  pastedAgentPublicJwk?: JsonWebKey;
  pastedAgentThumbprint?: string;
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
    label: "Travel assistant",
    sub: "€150 · 2 hours · Flights & hotels",
    data: {
      agentName: "Travel assistant",
      theme: "travel",
      scopes: ["travel:book_flight", "purchase", "email:draft"],
      maxSpendCents: 15000,
      stepUpThresholdCents: 8000,
      currency: "EUR",
      budgetSchedule: { kind: "one_time" },
      ttlMinutes: 120,
      allowedStores: ["Iberia", "Ryanair"],
    },
  },
  {
    id: "shopping",
    label: "Shopping helper",
    sub: "€200/month · Everyday items",
    data: {
      agentName: "Shopping helper",
      theme: "shopping",
      scopes: ["purchase"],
      maxSpendCents: 20000,
      stepUpThresholdCents: 9000,
      currency: "EUR",
      budgetSchedule: { kind: "recurring_monthly", reset_day: 1 },
      ttlMinutes: 60 * 24 * 30,
      allowedStores: ["FreshMarket", "NordicGear"],
    },
  },
  {
    id: "readonly",
    label: "Inbox & research",
    sub: "€0 · No spending allowed",
    data: {
      agentName: "Inbox & research helper",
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

const TTL_OPTIONS = [
  { label: "1 hour", minutes: 60 },
  { label: "2 hours", minutes: 120 },
  { label: "24 hours", minutes: 60 * 24 },
  { label: "30 days", minutes: 60 * 24 * 30 },
];

const QUICK_AMOUNTS = [0, 50, 150, 200];

const STEP_TITLES = [
  "Who is this pass for?",
  "What can it do?",
  "How much can it spend?",
  "For how long & which stores?",
  "Review & approve",
];

export function CreatePassSheet({ authMode, onClose, onCreate }: CreatePassSheetProps) {
  const [step, setStep] = useState(0);
  const [activePreset, setActivePreset] = useState<string>("travel");
  const [agentName, setAgentName] = useState("Travel assistant");
  const [theme, setTheme] = useState<PassTheme>("travel");
  const [scopes, setScopes] = useState<PassScope[]>([
    "travel:book_flight",
    "purchase",
    "email:draft",
  ]);
  const [maxSpend, setMaxSpend] = useState("150");
  const [currency, setCurrency] = useState<Currency>("EUR");
  const [recurringMonthly, setRecurringMonthly] = useState(false);
  const [resetDay, setResetDay] = useState(1);
  const [ttlMinutes, setTtlMinutes] = useState(120);
  const [stepUp, setStepUp] = useState("80");
  const [storesText, setStoresText] = useState("Iberia, Ryanair");
  const [agentKeyMode, setAgentKeyMode] = useState<"generate" | "paste">("generate");
  const [agentKeyInput, setAgentKeyInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  function applyPreset(presetId: string) {
    const p = PRESETS.find((x) => x.id === presetId);
    if (!p) return;
    triggerHaptic("light");
    setActivePreset(presetId);
    setAgentName(p.data.agentName);
    setTheme(p.data.theme);
    setScopes([...p.data.scopes]);
    setMaxSpend(String(Math.round(p.data.maxSpendCents / 100)));
    setCurrency(p.data.currency);
    setRecurringMonthly(p.data.budgetSchedule.kind === "recurring_monthly");
    setResetDay(
      p.data.budgetSchedule.kind === "recurring_monthly" ? p.data.budgetSchedule.reset_day : 1
    );
    setTtlMinutes(p.data.ttlMinutes);
    setStepUp(
      p.data.stepUpThresholdCents ? String(Math.round(p.data.stepUpThresholdCents / 100)) : ""
    );
    setStoresText(p.data.allowedStores.join(", "));
  }

  function toggleScope(scope: PassScope) {
    triggerHaptic("light");
    setActivePreset("custom");
    setScopes((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope]
    );
  }

  const parsedStores = useMemo(
    () =>
      storesText
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean),
    [storesText]
  );

  const maxSpendCents = Math.max(0, Math.round((Number.parseFloat(maxSpend) || 0) * 100));
  const stepUpCents =
    stepUp.trim() === ""
      ? undefined
      : Math.max(0, Math.round((Number.parseFloat(stepUp) || 0) * 100));

  const budgetSchedule: BudgetSchedule = recurringMonthly
    ? { kind: "recurring_monthly", reset_day: Math.min(28, Math.max(1, resetDay)) }
    : { kind: "one_time" };

  const previewRule = useMemo(() => {
    const fakePayload: MandatePayload = {
      version: "0.6.0",
      mandate_id: "preview",
      issuer_auth_method: authMode === "passkey" ? "webauthn-passkey" : "ecdsa-p256-local",
      issuer_key_thumbprint: "preview",
      issuer_public_jwk: {},
      agent_name: agentName.trim() || "Your assistant",
      agent_key_thumbprint: "preview",
      agent_public_jwk: {},
      scopes,
      max_spend_cents: maxSpendCents,
      step_up_threshold_cents:
        stepUpCents && stepUpCents > 0 && stepUpCents < maxSpendCents ? stepUpCents : undefined,
      currency,
      budget_schedule: budgetSchedule,
      allowed_stores: parsedStores,
      issued_at: new Date().toISOString(),
      expires_at: new Date(Date.now() + ttlMinutes * 60_000).toISOString(),
      nonce: "preview",
    };
    return describePassRule(fakePayload, formatDurationWords(ttlMinutes));
  }, [
    agentName,
    authMode,
    budgetSchedule,
    currency,
    maxSpendCents,
    parsedStores,
    scopes,
    stepUpCents,
    ttlMinutes,
  ]);

  function handleNext() {
    setError(null);
    if (step === 0 && !agentName.trim()) {
      setError("Please give your assistant a name.");
      return;
    }
    if (step === 1 && scopes.length === 0) {
      setError("Pick at least one thing this assistant is allowed to do.");
      return;
    }
    triggerHaptic("light");
    setStep((s) => Math.min(STEP_TITLES.length - 1, s + 1));
  }

  async function handleConfirm() {
    setError(null);
    if (!agentName.trim()) {
      setError("Please give your assistant a name.");
      return;
    }
    if (scopes.length === 0) {
      setError("Pick at least one allowed action.");
      return;
    }
    setBusy(true);
    try {
      let pastedAgentPublicJwk: JsonWebKey | undefined;
      let pastedAgentThumbprint: string | undefined;
      if (agentKeyMode === "paste") {
        const parsed = await parseAgentPublicKeyInput(agentKeyInput);
        pastedAgentPublicJwk = parsed.publicJwk;
        pastedAgentThumbprint = parsed.thumbprint;
      }
      await onCreate({
        agentName: agentName.trim(),
        agentKeyMode,
        pastedAgentPublicJwk,
        pastedAgentThumbprint,
        theme,
        scopes,
        maxSpendCents,
        stepUpThresholdCents:
          stepUpCents && stepUpCents > 0 && stepUpCents < maxSpendCents
            ? stepUpCents
            : undefined,
        currency,
        budgetSchedule,
        ttlMinutes,
        allowedStores: parsedStores,
      });
      triggerHaptic("success");
      onClose();
    } catch (err) {
      triggerHaptic("warning");
      setError(err instanceof Error ? err.message : "Could not create pass.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <SheetModal label="Give an assistant permission" onClose={onClose} className="sheet-tall">
      <div className="sheet-header">
        <div>
          <div className="wizard-step-kicker">
            Step {step + 1} of {STEP_TITLES.length}
          </div>
          <h2 className="sheet-title">{STEP_TITLES[step]}</h2>
        </div>
        <button type="button" className="icon-btn" onClick={onClose} aria-label="Close">
          <X size={20} />
        </button>
      </div>

      {/* Progress bar */}
      <div className="wizard-progress" aria-hidden="true">
        {STEP_TITLES.map((_, i) => (
          <span key={i} className={`wizard-bar ${i <= step ? "filled" : ""}`} />
        ))}
      </div>

      <div className="wizard-body">
        {step === 0 && (
          <div className="wizard-step">
            <p className="wizard-hint">
              Start with a ready-made example, or type any assistant name you like.
            </p>
            <div className="preset-stack">
              {PRESETS.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  className={`preset-choice ${activePreset === p.id ? "active" : ""}`}
                  onClick={() => applyPreset(p.id)}
                >
                  <div className="preset-choice-copy">
                    <span className="preset-label">{p.label}</span>
                    <span className="preset-sub">{p.sub}</span>
                  </div>
                  {activePreset === p.id && <Check size={18} aria-hidden="true" />}
                </button>
              ))}
            </div>

            <label className="field-block">
              <span className="field-label">Assistant name</span>
              <input
                type="text"
                className="field-input"
                value={agentName}
                onChange={(e) => {
                  setAgentName(e.target.value);
                  setActivePreset("custom");
                }}
                placeholder="e.g. Travel assistant"
                maxLength={48}
              />
            </label>

            <div className="field-block">
              <span className="field-label">Pass colour</span>
              <div className="chip-row">
                {(["travel", "shopping", "readonly", "custom"] as PassTheme[]).map((t) => (
                  <button
                    key={t}
                    type="button"
                    className={`choice-chip ${theme === t ? "active" : ""}`}
                    onClick={() => setTheme(t)}
                  >
                    {t === "travel"
                      ? "Ocean"
                      : t === "shopping"
                        ? "Teal"
                        : t === "readonly"
                          ? "Slate"
                          : "Violet"}
                  </button>
                ))}
              </div>
            </div>
          </div>
        )}

        {step === 1 && (
          <div className="wizard-step">
            <p className="wizard-hint">
              Choose only what this assistant needs. Everything else is blocked automatically.
            </p>
            <div className="scope-card-list">
              {ALL_SCOPES.map((s) => {
                const active = scopes.includes(s);
                return (
                  <button
                    key={s}
                    type="button"
                    className={`scope-card ${active ? "active" : ""}`}
                    aria-pressed={active}
                    onClick={() => toggleScope(s)}
                  >
                    <div className="scope-card-check" aria-hidden="true">
                      {active && <Check size={15} />}
                    </div>
                    <div className="scope-card-copy">
                      <span className="scope-card-title">{describeScopeShort(s)}</span>
                      <span className="scope-card-hint">{describeScopeHint(s)}</span>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        )}

        {step === 2 && (
          <div className="wizard-step">
            <p className="wizard-hint">
              Set the maximum amount this assistant can spend. Pick €0 for read-only access.
            </p>

            <div className="chip-row">
              {QUICK_AMOUNTS.map((amt) => (
                <button
                  key={amt}
                  type="button"
                  className={`choice-chip ${Number(maxSpend) === amt ? "active" : ""}`}
                  onClick={() => {
                    triggerHaptic("light");
                    setMaxSpend(String(amt));
                  }}
                >
                  {currency === "USD" ? "$" : currency === "GBP" ? "£" : "€"}
                  {amt}
                </button>
              ))}
            </div>

            <div className="field-grid-2">
              <label className="field-block">
                <span className="field-label">Spending limit</span>
                <input
                  type="number"
                  min={0}
                  step={10}
                  className="field-input tabular"
                  value={maxSpend}
                  onChange={(e) => setMaxSpend(e.target.value)}
                />
              </label>

              <label className="field-block">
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

            {maxSpendCents > 0 && (
              <>
                <div className="toggle-card">
                  <div className="toggle-copy">
                    <span className="toggle-title">
                      <RefreshCw size={15} aria-hidden="true" /> Reset limit every month
                    </span>
                    <span className="toggle-sub">
                      Great for monthly budgets like €200/month on the 1st
                    </span>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={recurringMonthly}
                    aria-label="Reset limit every month"
                    className={`switch-pill ${recurringMonthly ? "on" : ""}`}
                    onClick={() => setRecurringMonthly((v) => !v)}
                  >
                    <span className="switch-knob" />
                  </button>
                </div>

                {recurringMonthly && (
                  <label className="field-block">
                    <span className="field-label">Reset on day of month (1 to 28)</span>
                    <input
                      type="number"
                      min={1}
                      max={28}
                      className="field-input tabular"
                      value={resetDay}
                      onChange={(e) =>
                        setResetDay(Math.min(28, Math.max(1, Number(e.target.value) || 1)))
                      }
                    />
                  </label>
                )}

                <div className="field-block">
                  <div className="field-label-row">
                    <label htmlFor="stepup-input" className="field-label">
                      Extra Face ID check above (optional)
                    </label>
                    <GlossaryPopover termKey="extraCheck" />
                  </div>
                  <input
                    id="stepup-input"
                    type="number"
                    min={0}
                    step={10}
                    className="field-input tabular"
                    value={stepUp}
                    onChange={(e) => setStepUp(e.target.value)}
                    placeholder="e.g. 80"
                  />
                </div>
              </>
            )}
          </div>
        )}

        {step === 3 && (
          <div className="wizard-step">
            <div className="field-block">
              <span className="field-label">How long should this pass last?</span>
              <p className="wizard-hint">
                After this time, the pass expires automatically.
              </p>
              <div className="chip-row">
                {TTL_OPTIONS.map((opt) => (
                  <button
                    key={opt.minutes}
                    type="button"
                    className={`choice-chip ${ttlMinutes === opt.minutes ? "active" : ""}`}
                    onClick={() => {
                      triggerHaptic("light");
                      setTtlMinutes(opt.minutes);
                    }}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="field-block">
              <div className="field-label-row">
                <label htmlFor="stores-input" className="field-label">
                  Which stores are allowed? (optional)
                </label>
                <GlossaryPopover termKey="stores" />
              </div>
              <input
                id="stores-input"
                type="text"
                className="field-input"
                value={storesText}
                onChange={(e) => setStoresText(e.target.value)}
                placeholder="e.g. Iberia, Ryanair, or leave blank for any store"
              />
              <div className="chip-row">
                <button
                  type="button"
                  className="choice-chip chip-sm"
                  onClick={() => setStoresText("Iberia, Ryanair")}
                >
                  Iberia, Ryanair
                </button>
                <button
                  type="button"
                  className="choice-chip chip-sm"
                  onClick={() => setStoresText("")}
                >
                  Any store
                </button>
              </div>
            </div>
          </div>
        )}

        {step === 4 && (
          <div className="wizard-step">
            <div className="agent-key-bind-box">
              <div className="field-label">Bind to an AI agent key , for real agent verification</div>
              <div className="seg-row" role="radiogroup" aria-label="Agent key binding">
                <button
                  type="button"
                  className={`seg-pill ${agentKeyMode === "generate" ? "active" : ""}`}
                  onClick={() => setAgentKeyMode("generate")}
                >
                  Generate a test agent key for me
                </button>
                <button
                  type="button"
                  className={`seg-pill ${agentKeyMode === "paste" ? "active" : ""}`}
                  onClick={() => setAgentKeyMode("paste")}
                >
                  Paste my agent&apos;s public key
                </button>
              </div>
              {agentKeyMode === "generate" ? (
                <p className="field-hint">
                  Creates a real ECDSA P-256 keypair for this pass and shows the private key once so you can copy it into the Mandate CLI.
                </p>
              ) : (
                <textarea
                  className="text-input mono"
                  rows={3}
                  value={agentKeyInput}
                  onChange={(e) => setAgentKeyInput(e.target.value)}
                  placeholder='Paste publicJwk JSON or full output of "mandate agent keygen"'
                  aria-label="Agent public key JSON"
                />
              )}
            </div>
            <div className="review-summary-card">
              <div className="review-summary-head">
                <ShieldCheck size={20} aria-hidden="true" />
                <span>Your plain-English rule</span>
              </div>
              <p className="review-summary-sentence">
                “{previewRule} You can stop it anytime.”
              </p>
              <div className="review-summary-foot">
                <Sparkles size={15} aria-hidden="true" />
                <span>Stores only see an anonymous ID and this rule, never your card.</span>
              </div>
            </div>
          </div>
        )}

        {error && (
          <div className="inline-alert alert-danger" role="alert">
            <span>{error}</span>
          </div>
        )}
      </div>

      <div className="wizard-footer">
        {step > 0 && (
          <button
            type="button"
            className="btn-ghost btn-lg"
            onClick={() => {
              setError(null);
              setStep((s) => Math.max(0, s - 1));
            }}
            disabled={busy}
          >
            <ArrowLeft size={18} aria-hidden="true" />
            <span>Back</span>
          </button>
        )}

        {step < STEP_TITLES.length - 1 ? (
          <button type="button" className="btn-primary btn-lg" onClick={handleNext}>
            <span>Continue</span>
            <ArrowRight size={18} aria-hidden="true" />
          </button>
        ) : (
          <button
            type="button"
            className="btn-primary btn-lg"
            onClick={handleConfirm}
            disabled={busy}
          >
            <Fingerprint size={20} aria-hidden="true" />
            <span>
              {busy
                ? "Approving pass…"
                : authMode === "passkey"
                  ? "Approve with Face ID"
                  : "Create this pass"}
            </span>
          </button>
        )}
      </div>
    </SheetModal>
  );
}
