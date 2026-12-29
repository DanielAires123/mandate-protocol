import { ArrowRight } from "lucide-react";
import { Explain } from "./Explain";
import { SealMark } from "./SealMark";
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
      <section className="home-hero" aria-labelledby="home-hero-title">
        <div className="hero-seal-row">
          <SealMark variant="intact" size={20} stamp />
          <span>Signed permission passes for AI</span>
        </div>

        <h1 id="home-hero-title">Spending limits for your AI assistants.</h1>

        <p className="home-hero-sub">
          Stamp a <Explain term="permission-pass">permission pass</Explain>, such as €150 for
          flights until 6 pm, with a one-tap <Explain term="kill-switch">emergency stop</Explain>, and stores
          verify your seal and return a <Explain term="receipt-history">signed receipt</Explain>.
        </p>

        <div className="home-hero-actions">
          <button
            type="button"
            className="btn-primary"
            onClick={() => onStartStory("book-flight")}
          >
            Try a scenario
            <ArrowRight size={15} aria-hidden="true" />
          </button>

          <button
            type="button"
            className="btn-secondary"
            onClick={() => onNavigate("wallet")}
          >
            Open My Wallet
          </button>

          <button type="button" className="ux-btn-ghost" onClick={openTour}>
            1-minute tour
          </button>
        </div>

        <p className="ux-hero-trust">
          <Explain term="passkey">Passkey</Explain> and signature checks run locally in your browser.
          {receiptCount > 0 && (
            <>
              {" "}
              <strong>{receiptCount}</strong> saved {receiptCount === 1 ? "receipt" : "receipts"} in{" "}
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

      <section className="ux-section" aria-labelledby="how-it-works-title">
        <div className="ux-section-head">
          <h2 id="how-it-works-title">How a sealed pass works</h2>
        </div>

        <div className="ux-steps-grid">
          <article className="ux-step-card">
            <div className="ux-step-num" aria-hidden="true">1</div>
            <h3>Stamp a limit</h3>
            <p>Approve €150 on flights for 60 minutes with Face ID or Touch ID.</p>
          </article>

          <article className="ux-step-card">
            <div className="ux-step-num" aria-hidden="true">2</div>
            <h3>Assistant acts safely</h3>
            <p>It presents the signed pass without ever seeing your card or login.</p>
          </article>

          <article className="ux-step-card">
            <div className="ux-step-num" aria-hidden="true">3</div>
            <h3>Stores verify and seal</h3>
            <p>Over-budget, expired, or stopped calls fail before payment.</p>
          </article>
        </div>
      </section>

      <section className="ux-section" aria-labelledby="scenarios-title">
        <div className="ux-section-head">
          <h2 id="scenarios-title">Guided practice scenarios</h2>
        </div>

        <div className="ux-stories-preview-grid">
          <button
            type="button"
            className="ux-story-preview"
            onClick={() => onStartStory("book-flight")}
          >
            <h3>Book a €120 flight</h3>
            <p>Stamp a €150 travel pass, buy a €120 ticket, and inspect the receipt.</p>
            <span className="ux-story-preview-cta">Run scenario</span>
          </button>

          <button
            type="button"
            className="ux-story-preview"
            onClick={() => onStartStory("scam-blocked")}
          >
            <h3>Block a €9,999 prompt injection</h3>
            <p>A hidden webpage note tells the assistant to wire €9,999. Rejected.</p>
            <span className="ux-story-preview-cta">Run scenario</span>
          </button>

          <button
            type="button"
            className="ux-story-preview"
            onClick={() => onStartStory("emergency-stop")}
          >
            <h3>Break the seal instantly</h3>
            <p>Stop an active pass in one click and watch the next charge fail.</p>
            <span className="ux-story-preview-cta">Run scenario</span>
          </button>

          <button
            type="button"
            className="ux-story-preview"
            onClick={() => onStartStory("helper-ai")}
          >
            <h3>Delegate a €60 sub-pass</h3>
            <p>Hand a €60 sub-pass to a checkout helper. It cannot raise the cap.</p>
            <span className="ux-story-preview-cta">Run scenario</span>
          </button>
        </div>
      </section>

      <section className="ux-mode-callout" aria-label="Simple and Expert view options">
        <div className="ux-mode-callout-body">
          <div>
            <h3>{mode === "simple" ? "Simple mode is active" : "Expert mode is active"}</h3>
            <p>
              {mode === "simple"
                ? "Signatures and hashes stay tucked behind expandable details."
                : "Raw signatures, hash chains, and protocol fields are visible on every screen."}
            </p>
          </div>
        </div>
        <div className="ux-mode-callout-actions">
          <button
            type="button"
            className="btn-secondary"
            onClick={() => setMode(mode === "simple" ? "expert" : "simple")}
          >
            {mode === "simple" ? "Switch to Expert mode" : "Switch to Simple mode"}
          </button>
          <button
            type="button"
            className="ux-btn-ghost"
            onClick={() => onNavigate("sandbox")}
          >
            Open developer tools
          </button>
        </div>
      </section>
    </div>
  );
}
