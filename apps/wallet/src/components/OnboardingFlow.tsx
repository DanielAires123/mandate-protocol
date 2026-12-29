import { useState } from "react";
import {
  ArrowRight,
  EyeOff,
  Fingerprint,
  Lock,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { isWebAuthnAvailable } from "../lib/crypto";

interface OnboardingFlowProps {
  onCreatePasskey: () => Promise<void>;
  onContinueDemo: () => Promise<void>;
}

const SLIDES = [
  {
    icon: ShieldCheck,
    accent: "indigo",
    badge: "1 of 3 · Plain-English Limits",
    title: "Give AI a spending limit, not your card",
    body: "Approve simple rules like “My travel assistant can spend up to €150 on flights for the next hour.” Anything outside the rule is automatically blocked.",
  },
  {
    icon: EyeOff,
    accent: "cyan",
    badge: "2 of 3 · Private by Design",
    title: "Stores see an anonymous ID, never you",
    body: "Merchants verify your pass mathematically without ever learning your name, card number, or personal identity.",
  },
  {
    icon: Lock,
    accent: "emerald",
    badge: "3 of 3 · Instant Control",
    title: "Freeze any assistant in one tap",
    body: "Hit the kill-switch anytime to lock one pass or stop every assistant immediately. Every action leaves a tamper-proof receipt.",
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
    setError(null);
    setBusy("passkey");
    try {
      await onCreatePasskey();
    } catch (err) {
      const msg =
        err instanceof Error
          ? err.message
          : "Passkey setup was cancelled or unavailable on this device.";
      setError(msg);
    } finally {
      setBusy(null);
    }
  }

  async function handleDemo() {
    setError(null);
    setBusy("demo");
    try {
      await onContinueDemo();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not initialize wallet.");
    } finally {
      setBusy(null);
    }
  }

  if (!isFinal) {
    const slide = SLIDES[step];
    const Icon = slide.icon;
    return (
      <div className="onboarding-shell">
        <div className="onboarding-top">
          <div className="brand-pill">
            <ShieldCheck size={15} />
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
          <div className={`onboarding-orb orb-${slide.accent}`}>
            <Icon size={38} strokeWidth={1.8} />
          </div>
          <span className="onboarding-badge">{slide.badge}</span>
          <h1 className="onboarding-title">{slide.title}</h1>
          <p className="onboarding-body">{slide.body}</p>
        </div>

        <div className="onboarding-footer">
          <div className="dots-row" aria-label="Onboarding progress">
            {SLIDES.map((_, i) => (
              <button
                key={i}
                type="button"
                className={`dot ${i === step ? "active" : ""}`}
                onClick={() => setStep(i)}
                aria-label={`Screen ${i + 1}`}
              />
            ))}
          </div>

          <button
            type="button"
            className="btn-primary btn-lg"
            onClick={() => setStep((s) => s + 1)}
          >
            <span>{step === SLIDES.length - 1 ? "Set up your wallet" : "Next"}</span>
            <ArrowRight size={18} />
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="onboarding-shell">
      <div className="onboarding-top">
        <div className="brand-pill">
          <ShieldCheck size={15} />
          <span>Mandate Wallet</span>
        </div>
        <button type="button" className="text-btn" onClick={() => setStep(0)}>
          Back
        </button>
      </div>

      <div className="onboarding-card">
        <div className="onboarding-orb orb-indigo">
          <Fingerprint size={42} strokeWidth={1.7} />
        </div>
        <span className="onboarding-badge">Device-Bound Identity</span>
        <h1 className="onboarding-title">Create your passkey</h1>
        <p className="onboarding-body">
          Approve new AI passes and unfreeze locked assistants with Face ID, Touch ID,
          or your device PIN. Your signing key is generated on this device and never
          leaves it.
        </p>

        {error && (
          <div className="inline-alert alert-warn" role="alert">
            <span>{error}</span>
          </div>
        )}

        {!webAuthnReady && (
          <div className="inline-alert alert-info">
            <span>
              Passkeys require HTTPS or localhost with biometric hardware. You can still
              try everything right now in demo mode.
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
          <Fingerprint size={20} />
          <span>
            {busy === "passkey" ? "Waiting for Face ID…" : "Create your passkey"}
          </span>
        </button>

        <button
          type="button"
          className="btn-ghost btn-lg"
          onClick={handleDemo}
          disabled={busy !== null}
        >
          <Sparkles size={17} />
          <span>
            {busy === "demo"
              ? "Setting up wallet…"
              : "Continue without Face ID (demo)"}
          </span>
        </button>
      </div>
    </div>
  );
}
