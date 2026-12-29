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
      aria-label="Illustration of a €150 travel spending pass with a protective shield"
    >
      <defs>
        <linearGradient id="obCardGrad" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stopColor="#3b4fd8" stopOpacity="0.45" />
          <stop offset="100%" stopColor="#0f766e" stopOpacity="0.35" />
        </linearGradient>
      </defs>
      <rect x="20" y="20" width="160" height="98" rx="18" fill="url(#obCardGrad)" stroke="#7c8cff" strokeOpacity="0.55" strokeWidth="1.5" />
      <rect x="36" y="38" width="54" height="10" rx="5" fill="#c7d2fe" fillOpacity="0.7" />
      <text x="36" y="76" fill="#ffffff" fontSize="24" fontWeight="700" fontFamily="system-ui, sans-serif">€150</text>
      <text x="102" y="75" fill="#cbd5e1" fontSize="11" fontFamily="system-ui, sans-serif">flights · 2h</text>
      <rect x="36" y="92" width="112" height="8" rx="4" fill="#1e293b" />
      <rect x="36" y="92" width="76" height="8" rx="4" fill="#34d399" />
      <circle cx="176" cy="96" r="24" fill="#0d1324" stroke="#34d399" strokeWidth="2" />
      <path d="M167 96 l6 6 l12 -13" fill="none" stroke="#34d399" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

function IllustrationPrivacy() {
  return (
    <svg
      viewBox="0 0 220 140"
      className="onboarding-svg"
      role="img"
      aria-label="Illustration showing a store checking your rule without seeing your name or card"
    >
      <rect x="18" y="34" width="66" height="72" rx="14" fill="#141c33" stroke="#38bdf8" strokeOpacity="0.55" strokeWidth="1.5" />
      <circle cx="51" cy="58" r="11" fill="#38bdf8" fillOpacity="0.3" stroke="#7dd3fc" strokeWidth="1.5" />
      <path d="M35 88 c4 -10 28 -10 32 0" fill="none" stroke="#7dd3fc" strokeWidth="2" strokeLinecap="round" />
      <line x1="90" y1="70" x2="130" y2="70" stroke="#64748b" strokeWidth="2" strokeDasharray="4 4" />
      <circle cx="110" cy="70" r="15" fill="#0d1324" stroke="#6366f1" strokeWidth="2" />
      <path d="M104 70 l4 4 l8 -9" fill="none" stroke="#a5b4fc" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" />
      <rect x="136" y="34" width="66" height="72" rx="14" fill="#141c33" stroke="#34d399" strokeOpacity="0.55" strokeWidth="1.5" />
      <rect x="148" y="48" width="42" height="9" rx="4.5" fill="#34d399" fillOpacity="0.65" />
      <rect x="148" y="65" width="32" height="7" rx="3.5" fill="#94a3b8" fillOpacity="0.55" />
      <rect x="148" y="79" width="38" height="7" rx="3.5" fill="#94a3b8" fillOpacity="0.4" />
      <text x="169" y="100" textAnchor="middle" fill="#a7f3d0" fontSize="9.5" fontWeight="600" fontFamily="system-ui, sans-serif">RULE OK</text>
    </svg>
  );
}

function IllustrationStop() {
  return (
    <svg
      viewBox="0 0 220 140"
      className="onboarding-svg"
      role="img"
      aria-label="Illustration of a one-tap stop switch and a sealed receipt"
    >
      <rect x="26" y="26" width="90" height="88" rx="22" fill="#2a121b" stroke="#fb7185" strokeOpacity="0.65" strokeWidth="1.8" />
      <circle cx="71" cy="64" r="21" fill="#e11d48" />
      <rect x="63" y="56" width="16" height="16" rx="3" fill="#ffffff" />
      <text x="71" y="102" textAnchor="middle" fill="#fecdd3" fontSize="11" fontWeight="700" fontFamily="system-ui, sans-serif">STOP</text>
      <rect x="132" y="34" width="66" height="76" rx="12" fill="#11182c" stroke="#34d399" strokeOpacity="0.5" strokeWidth="1.5" />
      <rect x="144" y="48" width="42" height="6" rx="3" fill="#cbd5e1" fillOpacity="0.7" />
      <rect x="144" y="61" width="30" height="6" rx="3" fill="#94a3b8" fillOpacity="0.5" />
      <rect x="144" y="74" width="36" height="6" rx="3" fill="#94a3b8" fillOpacity="0.4" />
      <circle cx="178" cy="94" r="10" fill="#10b981" />
      <path d="M174 94 l3 3 l5 -6" fill="none" stroke="#ffffff" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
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
      <rect x="74" y="14" width="72" height="112" rx="16" fill="#121a30" stroke="#818cf8" strokeWidth="2" />
      <rect x="98" y="22" width="24" height="4" rx="2" fill="#475569" />
      <circle cx="110" cy="68" r="22" fill="#1e2952" stroke="#38bdf8" strokeWidth="2" />
      <path d="M100 68 c0 -6 4 -10 10 -10 s10 4 10 10" fill="none" stroke="#7dd3fc" strokeWidth="2.2" strokeLinecap="round" />
      <path d="M104 72 c0 -3.5 2.5 -6 6 -6 s6 2.5 6 6" fill="none" stroke="#c7d2fe" strokeWidth="2.2" strokeLinecap="round" />
      <circle cx="110" cy="75" r="2.2" fill="#34d399" />
      <rect x="92" y="102" width="36" height="7" rx="3.5" fill="#34d399" fillOpacity="0.7" />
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
    body: "Shops see an anonymous ID and your spending limit — never your name, email, or card number.",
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
          A passkey uses Face ID or your fingerprint, the same as unlocking your phone — no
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
              : "Try in practice mode (no Face ID)"}
          </span>
        </button>
      </div>
    </div>
  );
}
