import { useState } from "react";
import { ArrowRight, Fingerprint, ShieldCheck, Sparkles } from "lucide-react";
import { isWebAuthnAvailable } from "../lib/crypto";
import { triggerHaptic } from "../lib/haptics";

interface OnboardingFlowProps {
  onCreatePasskey: () => Promise<void>;
  onContinueDemo: () => Promise<void>;
}

function IllustrationPass() {
  return (
    <svg
      viewBox="0 0 220 140"
      className="onboarding-svg"
      role="img"
      aria-label="Illustration of a €150 travel permission ticket stamped with a seal"
    >
      <rect x="20" y="20" width="166" height="98" rx="14" fill="var(--bg-surface)" stroke="var(--border-strong)" strokeWidth="1.5" />
      <line x1="132" y1="24" x2="132" y2="114" stroke="var(--border-strong)" strokeWidth="1.2" strokeDasharray="3 3" />
      <text x="36" y="64" fill="var(--text-primary)" fontSize="24" fontWeight="600" fontFamily="Fraunces, Georgia, serif">€150</text>
      <text x="36" y="86" fill="var(--text-secondary)" fontSize="12" fontWeight="400" fontFamily="system-ui, sans-serif">Flights · 2h</text>
      <rect x="36" y="98" width="80" height="5" rx="2.5" fill="var(--border-subtle)" />
      <rect x="36" y="98" width="56" height="5" rx="2.5" fill="var(--accent)" />
      <circle cx="159" cy="69" r="18" fill="var(--accent)" />
      <path d="M152 69 l5 5 l10 -11" fill="none" stroke="var(--accent-ink)" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

function IllustrationPrivacy() {
  return (
    <svg
      viewBox="0 0 220 140"
      className="onboarding-svg"
      role="img"
      aria-label="Illustration showing a store checking your signed seal without seeing your card"
    >
      <rect x="18" y="34" width="66" height="72" rx="12" fill="var(--bg-surface)" stroke="var(--border-strong)" strokeWidth="1.5" />
      <circle cx="51" cy="58" r="10" fill="var(--bg-elevated)" stroke="var(--text-secondary)" strokeWidth="1.5" />
      <path d="M35 88 c4 -10 28 -10 32 0" fill="none" stroke="var(--text-secondary)" strokeWidth="1.8" strokeLinecap="round" />
      <line x1="88" y1="70" x2="132" y2="70" stroke="var(--border-strong)" strokeWidth="1.5" strokeDasharray="3 3" />
      <circle cx="110" cy="70" r="14" fill="var(--accent)" />
      <path d="M104 70 l4 4 l8 -9" fill="none" stroke="var(--accent-ink)" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" />
      <rect x="136" y="34" width="66" height="72" rx="12" fill="var(--bg-surface)" stroke="var(--accent)" strokeWidth="1.5" />
      <rect x="148" y="50" width="42" height="7" rx="3.5" fill="var(--accent)" opacity="0.7" />
      <rect x="148" y="66" width="32" height="6" rx="3" fill="var(--border-strong)" />
      <text x="169" y="96" textAnchor="middle" fill="var(--accent)" fontSize="12" fontWeight="600" fontFamily="system-ui, sans-serif">OK</text>
    </svg>
  );
}

function IllustrationStop() {
  return (
    <svg
      viewBox="0 0 220 140"
      className="onboarding-svg"
      role="img"
      aria-label="Illustration of breaking a pass seal with one tap"
    >
      <rect x="24" y="26" width="88" height="88" rx="14" fill="var(--bg-surface)" stroke="var(--status-block-text)" strokeWidth="1.5" />
      <circle cx="68" cy="62" r="19" fill="var(--status-block-text)" />
      <rect x="61" y="55" width="14" height="14" rx="2" fill="var(--bg-canvas)" />
      <text x="68" y="101" textAnchor="middle" fill="var(--status-block-text)" fontSize="12" fontWeight="600" fontFamily="system-ui, sans-serif">STOP</text>
      <rect x="130" y="34" width="68" height="76" rx="12" fill="var(--bg-surface)" stroke="var(--border-strong)" strokeWidth="1.5" />
      <rect x="142" y="48" width="44" height="6" rx="3" fill="var(--border-strong)" />
      <rect x="142" y="61" width="30" height="6" rx="3" fill="var(--border-subtle)" />
      <circle cx="176" cy="92" r="10" fill="var(--accent)" />
      <path d="M172 92 l3 3 l5 -6" fill="none" stroke="var(--accent-ink)" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

function IllustrationPasskey() {
  return (
    <svg
      viewBox="0 0 220 140"
      className="onboarding-svg"
      role="img"
      aria-label="Illustration of a phone secured by Face ID or fingerprint"
    >
      <rect x="74" y="14" width="72" height="112" rx="14" fill="var(--bg-surface)" stroke="var(--border-strong)" strokeWidth="1.5" />
      <rect x="96" y="22" width="28" height="4" rx="2" fill="var(--border-strong)" />
      <circle cx="110" cy="68" r="22" fill="var(--bg-elevated)" stroke="var(--accent)" strokeWidth="1.8" />
      <path d="M101 68 l6 6 l12 -13" fill="none" stroke="var(--accent)" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" />
      <rect x="92" y="106" width="36" height="5" rx="2.5" fill="var(--border-strong)" />
    </svg>
  );
}

const SLIDES = [
  {
    illustration: IllustrationPass,
    badge: "Step 1 of 3 · Clear limits",
    title: "Give AI a spending limit, never your bank card",
    body: "Approve plain-English rules like “My travel assistant can spend up to €150 on flights for 2 hours.” Anything outside your rule is blocked automatically.",
  },
  {
    illustration: IllustrationPrivacy,
    badge: "Step 2 of 3 · Private by default",
    title: "Stores check your rule, not your identity",
    body: "Shops see an anonymous ID and your spending limit, never your name, email, or card number.",
  },
  {
    illustration: IllustrationStop,
    badge: "Step 3 of 3 · Always in control",
    title: "Stop any assistant in one tap",
    body: "Hit Stop anytime to pause one assistant or every assistant at once. Every approval and block is saved in your tamper-proof history.",
  },
] as const;

export function OnboardingFlow({
  onCreatePasskey,
  onContinueDemo,
}: OnboardingFlowProps) {
  const [step, setStep] = useState(0);
  const [busy, setBusy] = useState<"passkey" | "demo" | null>(null);
  const [error, setError] = useState<string | null>(null);

  const webAuthnReady = isWebAuthnAvailable();
  const isFinal = step === SLIDES.length;

  async function handlePasskey() {
    triggerHaptic("light");
    setError(null);
    setBusy("passkey");
    try {
      await onCreatePasskey();
      triggerHaptic("success");
    } catch (err) {
      triggerHaptic("warning");
      const msg =
        err instanceof Error
          ? err.message
          : "Face ID or passkey setup was cancelled or unavailable on this device.";
      setError(msg);
    } finally {
      setBusy(null);
    }
  }

  async function handleDemo() {
    triggerHaptic("light");
    setError(null);
    setBusy("demo");
    try {
      await onContinueDemo();
      triggerHaptic("success");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not set up wallet.");
    } finally {
      setBusy(null);
    }
  }

  if (!isFinal) {
    const slide = SLIDES[step];
    const Illustration = slide.illustration;
    return (
      <div className="onboarding-shell">
        <div className="onboarding-top">
          <div className="brand-pill">
            <ShieldCheck size={16} aria-hidden="true" />
            <span>Mandate Wallet</span>
          </div>
          <button
            type="button"
            className="text-btn"
            onClick={() => setStep(SLIDES.length)}
          >
            Skip
          </button>
        </div>

        <div className="onboarding-card">
          <div className="onboarding-art">
            <Illustration />
          </div>
          <span className="onboarding-badge">{slide.badge}</span>
          <h1 className="onboarding-title">{slide.title}</h1>
          <p className="onboarding-body">{slide.body}</p>
        </div>

        <div className="onboarding-footer">
          <div className="dots-row" aria-label="Welcome progress">
            {SLIDES.map((_, i) => (
              <button
                key={i}
                type="button"
                className={`dot ${i === step ? "active" : ""}`}
                onClick={() => setStep(i)}
                aria-label={`Step ${i + 1} of ${SLIDES.length}`}
              />
            ))}
          </div>

          <button
            type="button"
            className="btn-primary btn-lg"
            onClick={() => {
              triggerHaptic("light");
              setStep((s) => s + 1);
            }}
          >
            <span>{step === SLIDES.length - 1 ? "Set up your lock" : "Next"}</span>
            <ArrowRight size={18} aria-hidden="true" />
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="onboarding-shell">
      <div className="onboarding-top">
        <div className="brand-pill">
          <ShieldCheck size={16} aria-hidden="true" />
          <span>Mandate Wallet</span>
        </div>
        <button type="button" className="text-btn" onClick={() => setStep(SLIDES.length - 1)}>
          Back
        </button>
      </div>

      <div className="onboarding-card">
        <div className="onboarding-art">
          <IllustrationPasskey />
        </div>
        <span className="onboarding-badge">Final step · Lock your wallet</span>
        <h1 className="onboarding-title">Use Face ID or your fingerprint</h1>
        <p className="onboarding-body">
          A passkey uses Face ID or your fingerprint, the same as unlocking your phone, no
          password to remember.
        </p>
        <p className="onboarding-next-note">
          <strong>What happens next:</strong> Your wallet opens with 2 sample passes so you can
          practice approving and blocking safely. No real bank account is connected.
        </p>

        {error && (
          <div className="inline-alert alert-warn" role="alert">
            <span>{error}</span>
          </div>
        )}

        {!webAuthnReady && (
          <div className="inline-alert alert-info">
            <span>
              Face ID / passkeys need a secure phone or desktop browser. You can try every
              feature right now in practice mode below.
            </span>
          </div>
        )}
      </div>

      <div className="onboarding-footer">
        <button
          type="button"
          className="btn-primary btn-lg"
          onClick={handlePasskey}
          disabled={busy !== null}
        >
          <Fingerprint size={20} aria-hidden="true" />
          <span>
            {busy === "passkey" ? "Waiting for Face ID…" : "Turn on Face ID / Passkey"}
          </span>
        </button>

        <button
          type="button"
          className="btn-ghost btn-lg"
          onClick={handleDemo}
          disabled={busy !== null}
        >
          <Sparkles size={18} aria-hidden="true" />
          <span>
            {busy === "demo"
              ? "Opening your wallet…"
              : "Continue with local device key (no Face ID)"}
          </span>
        </button>
      </div>
    </div>
  );
}
