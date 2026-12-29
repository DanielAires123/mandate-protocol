import {
  ArrowRight,
  Compass,
  CreditCard,
  Fingerprint,
  GitBranch,
  OctagonX,
  Receipt,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Sparkles,
  Store,
  Wallet,
} from "lucide-react";
import { Explain } from "./Explain";
import { useUx } from "../context/UxContext";
import type { ActiveTab } from "./Header";
import type { StoryId } from "./StoriesTab";

interface HomeTabProps {
  onNavigate: (tab: ActiveTab) => void;
  onStartStory: (storyId: StoryId) => void;
  receiptCount: number;
}

export function HomeTab({ onNavigate, onStartStory, receiptCount }: HomeTabProps) {
  const { mode, setMode, openTour } = useUx();

  return (
    <div className="ux-home">
      {/* Hero */}
      <section className="ux-hero" aria-labelledby="home-hero-title">
        <div className="ux-hero-badge">
          <ShieldCheck size={15} aria-hidden="true" />
          <span>Like Apple Pay &amp; Face ID — built for AI assistants</span>
        </div>

        <h1 id="home-hero-title" className="ux-hero-title">
          Let your AI assistant act for you — safely.
        </h1>

        <p className="ux-hero-lead">
          Give any AI assistant a temporary{" "}
          <Explain term="permission-pass">permission pass</Explain> with a strict spending limit,
          a short time window, and an instant{" "}
          <Explain term="kill-switch">emergency stop</Explain>. Stores check your pass
          automatically, block anything outside your rules, and save a{" "}
          <Explain term="receipt-history">tamper-proof receipt</Explain>.
        </p>

        <div className="ux-hero-actions">
          <button
            type="button"
            className="ux-btn-primary ux-btn-lg"
            onClick={() => onStartStory("book-flight")}
          >
            <Sparkles size={18} aria-hidden="true" />
            Try an interactive story
            <ArrowRight size={18} aria-hidden="true" />
          </button>

          <button
            type="button"
            className="ux-btn-secondary ux-btn-lg"
            onClick={() => onNavigate("wallet")}
          >
            <Wallet size={18} aria-hidden="true" />
            Open My Wallet
          </button>

          <button type="button" className="ux-btn-ghost ux-btn-lg" onClick={openTour}>
            <Compass size={17} aria-hidden="true" />
            Take 1-minute tour
          </button>
        </div>

        <p className="ux-hero-trust">
          Everything runs live right here in your browser with real{" "}
          <Explain term="passkey">passkey-grade security</Explain>. No sign-up, no real money spent.
          {receiptCount > 0 && (
            <>
              {" "}
              You already have <strong>{receiptCount}</strong> saved{" "}
              {receiptCount === 1 ? "receipt" : "receipts"} in{" "}
              <button
                type="button"
                className="ux-inline-link"
                onClick={() => onNavigate("activity")}
              >
                Activity
              </button>
              .
            </>
          )}
        </p>
      </section>

      {/* 3-Step Visual Explainer */}
      <section className="ux-section" aria-labelledby="how-it-works-title">
        <div className="ux-section-head">
          <span className="ux-eyebrow">How it works in 3 steps</span>
          <h2 id="how-it-works-title">Simple rules you control. Enforced by math.</h2>
        </div>

        <div className="ux-steps-grid">
          <article className="ux-step-card">
            <div className="ux-step-num" aria-hidden="true">1</div>
            <div className="ux-step-icon">
              <Fingerprint size={24} aria-hidden="true" />
            </div>
            <h3>You set the rules</h3>
            <p>
              Approve a plain-English pass with Face ID or Touch ID — for example:{" "}
              <em>“My travel assistant can spend up to €150 on flights for the next hour.”</em>
            </p>
          </article>

          <article className="ux-step-card">
            <div className="ux-step-num" aria-hidden="true">2</div>
            <div className="ux-step-icon">
              <CreditCard size={24} aria-hidden="true" />
            </div>
            <h3>Your AI acts within them</h3>
            <p>
              Your assistant books tickets or pays invoices using your pass — without ever seeing
              your bank login, credit card number, or full account access.
            </p>
          </article>

          <article className="ux-step-card">
            <div className="ux-step-num" aria-hidden="true">3</div>
            <div className="ux-step-icon">
              <Store size={24} aria-hidden="true" />
            </div>
            <h3>Stores check — anything else is blocked</h3>
            <p>
              Before taking money, the store checks your pass automatically. Overspending, scams,
              or stopped passes are rejected on the spot, and you get a clear receipt.
            </p>
          </article>
        </div>
      </section>

      {/* Why This Matters — Relatable Scenarios */}
      <section className="ux-section" aria-labelledby="why-matters-title">
        <div className="ux-section-head">
          <span className="ux-eyebrow">Why this matters</span>
          <h2 id="why-matters-title">Pick a real-life situation and see it happen live</h2>
          <p className="ux-section-sub">
            Click any card below to step through the story yourself in under 30 seconds.
          </p>
        </div>

        <div className="ux-stories-preview-grid">
          <button
            type="button"
            className="ux-story-preview-card danger"
            onClick={() => onStartStory("scam-blocked")}
          >
            <div className="ux-story-preview-icon danger">
              <ShieldAlert size={22} aria-hidden="true" />
            </div>
            <h3>AI tricked by a scam</h3>
            <p>
              A shady webpage hides secret text telling your AI to wire €9,999 to a scammer.
              Your pass blocks it automatically.
            </p>
            <span className="ux-story-preview-cta">
              Try this story <ArrowRight size={15} aria-hidden="true" />
            </span>
          </button>

          <button
            type="button"
            className="ux-story-preview-card warn"
            onClick={() => onStartStory("big-purchase")}
          >
            <div className="ux-story-preview-icon warn">
              <Fingerprint size={22} aria-hidden="true" />
            </div>
            <h3>Big purchase pauses for Face ID</h3>
            <p>
              Small buys go through automatically, but a €113 ticket pauses and asks you to confirm
              that exact purchase with Face ID first.
            </p>
            <span className="ux-story-preview-cta">
              Try this story <ArrowRight size={15} aria-hidden="true" />
            </span>
          </button>

          <button
            type="button"
            className="ux-story-preview-card stop"
            onClick={() => onStartStory("emergency-stop")}
          >
            <div className="ux-story-preview-icon stop">
              <OctagonX size={22} aria-hidden="true" />
            </div>
            <h3>AI acts after you said stop</h3>
            <p>
              You change your mind and tap the red Emergency Stop button. The very next action your
              AI tries is blocked in milliseconds.
            </p>
            <span className="ux-story-preview-cta">
              Try this story <ArrowRight size={15} aria-hidden="true" />
            </span>
          </button>

          <button
            type="button"
            className="ux-story-preview-card info"
            onClick={() => onStartStory("helper-ai")}
          >
            <div className="ux-story-preview-icon info">
              <GitBranch size={22} aria-hidden="true" />
            </div>
            <h3>Your AI hires a helper AI</h3>
            <p>
              Your travel assistant hands a smaller €60 pass to a checkout helper — and math
              prevents the helper from ever asking for more.
            </p>
            <span className="ux-story-preview-cta">
              Try this story <ArrowRight size={15} aria-hidden="true" />
            </span>
          </button>
        </div>
      </section>

      {/* Simple vs Expert Callout */}
      <section className="ux-mode-callout" aria-label="Simple and Expert view options">
        <div className="ux-mode-callout-body">
          <div className="ux-mode-callout-icon" aria-hidden="true">
            {mode === "simple" ? <Receipt size={22} /> : <Sliders size={22} />}
          </div>
          <div>
            <h3>
              {mode === "simple"
                ? "You’re in Simple mode — zero jargon, full protection"
                : "You’re in Expert mode — full cryptographic details visible"}
            </h3>
            <p>
              {mode === "simple"
                ? "We keep things in plain English and tuck technical signatures behind “Show technical details”. Are you a developer or security engineer?"
                : "You’re seeing raw digital signatures, hash chains, and protocol fields across the app. Want everyday language instead?"}
            </p>
          </div>
        </div>
        <div className="ux-mode-callout-actions">
          <button
            type="button"
            className="ux-btn-secondary"
            onClick={() => setMode(mode === "simple" ? "expert" : "simple")}
          >
            {mode === "simple" ? "Switch to Expert mode" : "Switch to Simple mode"}
          </button>
          <button
            type="button"
            className="ux-btn-ghost"
            onClick={() => onNavigate("sandbox")}
          >
            Open Developer Workbench →
          </button>
        </div>
      </section>
    </div>
  );
}
