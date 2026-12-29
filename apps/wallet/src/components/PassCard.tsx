import { useEffect, useState } from "react";
import {
  ChevronDown,
  ChevronUp,
  Clock,
  EyeOff,
  Lock,
  Plane,
  QrCode,
  RefreshCw,
  Shield,
  ShoppingBag,
  Sparkles,
  Unlock,
} from "lucide-react";
import {
  describeBudgetSchedule,
  describePassRule,
  formatCountdown,
  formatMoney,
  formatMoneyExact,
  getEffectiveSpentCents,
} from "../lib/describe";
import type { WalletPass } from "../lib/types";
import { GlossaryPopover } from "./GlossaryPopover";

interface PassCardProps {
  pass: WalletPass;
  showTechByDefault: boolean;
  onShare: (pass: WalletPass) => void;
  onToggleFreeze: (pass: WalletPass) => void;
}

export function PassCard({
  pass,
  showTechByDefault,
  onShare,
  onToggleFreeze,
}: PassCardProps) {
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [showTech, setShowTech] = useState(showTechByDefault);

  useEffect(() => {
    setShowTech(showTechByDefault);
  }, [showTechByDefault]);

  useEffect(() => {
    const id = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, []);

  const { payload } = pass;
  const effectiveSpent = getEffectiveSpentCents(pass, new Date(nowMs));
  const remaining = Math.max(0, payload.max_spend_cents - effectiveSpent);
  const pct =
    payload.max_spend_cents > 0
      ? Math.max(0, Math.min(100, (remaining / payload.max_spend_cents) * 100))
      : 100;

  const countdown = formatCountdown(payload.expires_at, nowMs);
  const isReadOnly = payload.max_spend_cents <= 0;
  const isRecurring = payload.budget_schedule.kind === "recurring_monthly";

  const status = pass.frozen
    ? { label: "Stopped", cls: "status-frozen" }
    : countdown.expired
      ? { label: "Expired", cls: "status-expired" }
      : { label: "Active", cls: "status-active" };

  const ThemeIcon =
    pass.theme === "travel"
      ? Plane
      : pass.theme === "shopping"
        ? ShoppingBag
        : pass.theme === "readonly"
          ? Shield
          : Sparkles;

  const themeLabel =
    pass.theme === "travel"
      ? "Travel Pass"
      : pass.theme === "shopping"
        ? "Shopping Pass"
        : pass.theme === "readonly"
          ? "Read-Only Pass"
          : "Custom Pass";

  return (
    <article
      className={`pass-card theme-${pass.theme} ${pass.frozen ? "is-frozen" : ""} ${
        countdown.expired ? "is-expired" : ""
      }`}
      aria-label={`${payload.agent_name} permission pass`}
    >
      <div className="pass-card-top">
        <div className="pass-brand">
          <div className="pass-icon-badge" aria-hidden="true">
            <ThemeIcon size={20} />
          </div>
          <div>
            <div className="pass-kicker">{themeLabel}</div>
            <h3 className="pass-agent-name">{payload.agent_name}</h3>
          </div>
        </div>
        <span className={`pass-status-pill ${status.cls}`}>
          <span className="status-dot" aria-hidden="true" />
          {status.label}
        </span>
      </div>

      <div className="pass-balance-block">
        {isReadOnly ? (
          <div className="pass-amount-row">
            <span className="pass-amount">No spending</span>
            <span className="pass-limit">Read-only access</span>
          </div>
        ) : (
          <div className="pass-amount-row">
            <span className="pass-amount tabular">
              {formatMoneyExact(remaining, payload.currency)}
            </span>
            <span className="pass-limit tabular">
              left of {formatMoney(payload.max_spend_cents, payload.currency)}
            </span>
          </div>
        )}

        <div className="pass-meter-track" aria-hidden="true">
          <div
            className="pass-meter-fill"
            style={{ width: `${pass.frozen ? 0 : pct}%` }}
          />
        </div>
      </div>

      <p className="pass-plain-rule">{describePassRule(payload)}</p>

      <div className="pass-meta-row">
        <span className="pass-chip">
          <Clock size={14} aria-hidden="true" />
          <span>{countdown.label}</span>
        </span>
        {isRecurring && (
          <span className="pass-chip chip-recurring">
            <RefreshCw size={14} aria-hidden="true" />
            <span>
              {describeBudgetSchedule(
                payload.max_spend_cents,
                payload.currency,
                payload.budget_schedule
              )}
            </span>
          </span>
        )}
      </div>

      <div className="pass-privacy-row">
        <span className="pass-privacy-text">
          <EyeOff size={14} aria-hidden="true" />
          <span>Stores see an anonymous ID, not you</span>
        </span>
        <GlossaryPopover termKey="anonymousId" />
      </div>

      <div className="pass-actions">
        <button
          type="button"
          className="btn-glass pass-action-btn"
          onClick={() => onShare(pass)}
          disabled={pass.frozen || countdown.expired}
        >
          <QrCode size={18} aria-hidden="true" />
          <span>Share pass</span>
        </button>

        <button
          type="button"
          className={`pass-action-btn ${pass.frozen ? "btn-unfreeze" : "btn-freeze"}`}
          onClick={() => onToggleFreeze(pass)}
        >
          {pass.frozen ? <Unlock size={18} aria-hidden="true" /> : <Lock size={18} aria-hidden="true" />}
          <span>{pass.frozen ? "Turn back on" : "Stop"}</span>
        </button>
      </div>

      <button
        type="button"
        className="tech-toggle pass-tech-toggle"
        aria-expanded={showTech}
        onClick={() => setShowTech((v) => !v)}
      >
        <span>{showTech ? "Hide technical details" : "Show technical details"}</span>
        {showTech ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
      </button>

      {showTech && (
        <div className="tech-drawer mono">
          <div>
            <span className="tech-k">Pass ID:</span> {payload.mandate_id}
          </div>
          <div>
            <span className="tech-k">Auth:</span> {payload.issuer_auth_method}
          </div>
          <div>
            <span className="tech-k">Scopes:</span> {payload.scopes.join(", ")}
          </div>
          <div>
            <span className="tech-k">Stores:</span>{" "}
            {payload.allowed_stores.length > 0 ? payload.allowed_stores.join(", ") : "Any"}
          </div>
          <div>
            <span className="tech-k">Signature:</span> {pass.human_signature.slice(0, 36)}…
          </div>
        </div>
      )}
    </article>
  );
}
