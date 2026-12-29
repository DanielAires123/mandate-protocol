import { useEffect, useRef, useState } from "react";
import {
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  Compass,
  ShieldCheck,
  Sliders,
  Sparkles,
  Wallet,
  X,
} from "lucide-react";
import { useUx } from "../context/UxContext";
import type { ActiveTab } from "./Header";

interface GuidedTourModalProps {
  onNavigate: (tab: ActiveTab) => void;
}

const STEPS = [
  {
    icon: ShieldCheck,
    badge: "Step 1 of 5",
    title: "Think of this as Apple Pay for AI assistants",
    body: "Instead of handing an AI your credit card or passwords, you give it a temporary Permission Pass with strict rules — like “up to €150 on flights for 1 hour.”",
    tip: "Everything runs live in your browser with real cryptographic security, no account required.",
  },
  {
    icon: Sparkles,
    badge: "Step 2 of 5",
    title: "Try 5 everyday stories first",
    body: "Head to “Try It” to walk through real scenarios step by step — booking a flight, blocking a €9,999 scam, pulling the emergency stop, and approving a big purchase with Face ID.",
    tip: "Each story lets you peek “under the hood” whenever you’re curious.",
  },
  {
    icon: Wallet,
    badge: "Step 3 of 5",
    title: "Manage passes in My Wallet",
    body: "See your active AI permission passes at a glance, watch the remaining budget update live, and tap the red Stop button anytime to cut off an AI immediately.",
    tip: "Works like your phone’s wallet — plus there’s an installable phone Wallet app too.",
  },
  {
    icon: CheckCircle2,
    badge: "Step 4 of 5",
    title: "Every action leaves a tamper-proof receipt",
    body: "Open “Activity” to see a plain-English history of everything your AI tried to do — both approved actions and blocked attempts — sealed so nobody can alter the record.",
    tip: "Great for peace of mind, expense tracking, and dispute proof.",
  },
  {
    icon: Sliders,
    badge: "Step 5 of 5",
    title: "Simple by default, Expert one tap away",
    body: "Stay in Simple mode for clear everyday language. Want to inspect digital signatures, hashes, or code snippets? Flip the Simple / Expert switch in the top bar or open “For developers”.",
    tip: "You can reopen this tour or the Plain-English Glossary anytime from the ? Help button.",
  },
];

export function GuidedTourModal({ onNavigate }: GuidedTourModalProps) {
  const { tourOpen, closeTour } = useUx();
  const [step, setStep] = useState(0);
  const nextBtnRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    if (!tourOpen) return;
    setStep(0);
    const timer = setTimeout(() => nextBtnRef.current?.focus(), 40);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") closeTour();
    };
    document.addEventListener("keydown", onKey);
    return () => {
      clearTimeout(timer);
      document.removeEventListener("keydown", onKey);
    };
  }, [tourOpen, closeTour]);

  if (!tourOpen) return null;

  const current = STEPS[step];
  const Icon = current.icon;
  const isLast = step === STEPS.length - 1;

  return (
    <div
      className="ux-modal-backdrop"
      role="presentation"
      onClick={(e) => {
        if (e.target === e.currentTarget) closeTour();
      }}
    >
      <div
        className="ux-modal ux-tour-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="tour-modal-title"
      >
        <div className="ux-modal-header">
          <div className="ux-tour-badge">
            <Compass size={14} aria-hidden="true" />
            <span>Quick 1-Minute Tour · {current.badge}</span>
          </div>
          <button
            type="button"
            className="ux-icon-btn"
            onClick={closeTour}
            aria-label="Skip tour"
          >
            <X size={18} />
          </button>
        </div>

        <div className="ux-tour-progress" aria-hidden="true">
          {STEPS.map((s, idx) => (
            <span
              key={s.badge}
              className={`ux-tour-dot ${idx === step ? "active" : idx < step ? "done" : ""}`}
            />
          ))}
        </div>

        <div className="ux-tour-body">
          <div className="ux-tour-icon-wrap" aria-hidden="true">
            <Icon size={28} />
          </div>
          <h2 id="tour-modal-title">{current.title}</h2>
          <p className="ux-tour-text">{current.body}</p>
          <p className="ux-tour-tip">{current.tip}</p>
        </div>

        <div className="ux-tour-footer">
          <button type="button" className="ux-btn-ghost" onClick={closeTour}>
            Skip tour
          </button>
          <div className="ux-tour-nav">
            {step > 0 && (
              <button
                type="button"
                className="ux-btn-secondary"
                onClick={() => setStep((s) => s - 1)}
              >
                <ArrowLeft size={16} />
                Back
              </button>
            )}
            {isLast ? (
              <button
                ref={nextBtnRef}
                type="button"
                className="ux-btn-primary"
                onClick={() => {
                  closeTour();
                  onNavigate("stories");
                }}
              >
                Start first story
                <ArrowRight size={16} />
              </button>
            ) : (
              <button
                ref={nextBtnRef}
                type="button"
                className="ux-btn-primary"
                onClick={() => setStep((s) => s + 1)}
              >
                Next
                <ArrowRight size={16} />
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
