import { useEffect, useState } from "react";
import {
  BookOpen,
  Clock,
  EyeOff,
  Lock,
  Plane,
  QrCode,
  RefreshCw,
  ShoppingBag,
  Sparkles,
  Unlock,
} from "lucide-react";
import {
  describePassRule,
  formatCountdown,
  formatMoney,
  formatMoneyExact,
  formatOrdinal,
  getEffectiveSpentCents,
} from "../lib/describe";
import type { PassTheme, WalletPass } from "../lib/types";

interface PassCardProps {
  pass: WalletPass;
  onShare: (pass: WalletPass) => void;
  onToggleFreeze: (pass: WalletPass) => void;
}

const THEME_ICON: Record<PassTheme, typeof Plane> = {
  travel: Plane,
  shopping: ShoppingBag,
  readonly: BookOpen,
  custom: Sparkles,
};

const THEME_LABEL: Record<PassTheme, string> = {
  travel: "Travel Pass",
  shopping: "Shopping Pass",
  readonly: "Read-Only Pass",
  custom: "Custom Pass",
};

export function PassCard({ pass, onShare, onToggleFreeze }: PassCardProps) {
  const [nowMs, setNowMs] = useState(() => Date.now());

  useEffect(() => {
    const id = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, []);

  const Icon = THEME_ICON[pass.theme];
  const { payload } = pass;
  const effectiveSpent = getEffectiveSpentCents(pass, new Date(nowMs));
  const maxSpend = payload.max_spend_cents;
  const remaining = Math.max(0, maxSpend - effectiveSpent);
  const pctRemaining = maxSpend > 0 ? Math.max(0, Math.min(100, (remaining / maxSpend) * 100)) : 0;
  const countdown = formatCountdown(payload.expires_at, nowMs);
  const isRecurring = payload.budget_schedule.kind === "recurring_monthly";
  const isLocked = pass.frozen || countdown.expired;

  return (
    <article
      className={`pass-card theme-${pass.theme} ${pass.frozen ? "is-frozen" : ""} ${countdown.expired ? "is-expired" : ""}`}
    >
      <div className="pass-card-shine" aria-hidden="true" />

      <div className="pass-header">
        <div className="pass-brand">
          <div className="pass-icon-badge">
            <Icon size={18} />
          </div>
          <div>
            <div className="pass-type-label">{THEME_LABEL[pass.theme]}</div>
            <h3 className="pass-agent-name">{payload.agent_name}</h3>
          </div>
        </div>

        <div className="pass-status-group">
          {pass.frozen ? (
            <span className="status-pill pill-frozen">
              <Lock size={12} />
              Frozen
            </span>
          ) : countdown.expired ? (
            <span className="status-pill pill-expired">Expired</span>
          ) : (
            <span className="status-pill pill-active">
              <span className="pulse-dot" />
              Active
            </span>
          )}
        </div>
      </div>

      {/* Budget gauge */}
      <div className="pass-budget-block">
        {maxSpend > 0 ? (
          <>
            <div className="pass-budget-numbers">
              <div>
                <span className="pass-amount-large tabular">
                  {formatMoneyExact(remaining, payload.currency)}
                </span>
                <span className="pass-amount-sub">
                  {" "}
                  left of {formatMoney(maxSpend, payload.currency)}
                </span>
              </div>
              {isRecurring && payload.budget_schedule.kind === "recurring_monthly" && (
                <span className="recurring-chip">
                  <RefreshCw size={11} />
                  Resets {formatOrdinal(payload.budget_schedule.reset_day)}
                </span>
              )}
            </div>
            <div className="budget-track" role="progressbar" aria-valuenow={Math.round(pctRemaining)} aria-valuemin={0} aria-valuemax={100}>
              <div
                className={`budget-fill ${pctRemaining < 20 ? "low" : ""}`}
                style={{ width: `${pctRemaining}%` }}
              />
            </div>
          </>
        ) : (
          <div className="pass-readonly-banner">
            <span>Read-only · {formatMoney(0, payload.currency)} spending allowed</span>
          </div>
        )}
      </div>

      {/* Plain-English rule */}
      <p className="pass-rule-text">{describePassRule(payload)}</p>

      {/* Meta strip */}
      <div className="pass-meta-row">
        <span className="meta-chip tabular">
          <Clock size={12} />
          {countdown.label}
        </span>
        <span className="meta-chip privacy-chip">
          <EyeOff size={12} />
          Stores see an anonymous ID, not you
        </span>
      </div>

      {/* Frozen overlay banner */}
      {pass.frozen && (
        <div className="frozen-banner">
          <Lock size={15} />
          <span>Locked by kill-switch. Every request from this assistant is blocked.</span>
        </div>
      )}

      {/* Actions */}
      <div className="pass-actions">
        <button
          type="button"
          className="btn-glass"
          onClick={() => onShare(pass)}
          disabled={countdown.expired}
        >
          <QrCode size={16} />
          <span>Share to AI</span>
        </button>

        <button
          type="button"
          className={pass.frozen ? "btn-unfreeze" : "btn-freeze"}
          onClick={() => onToggleFreeze(pass)}
          disabled={countdown.expired && !pass.frozen}
        >
          {pass.frozen ? (
            <>
              <Unlock size={16} />
              <span>Unfreeze</span>
            </>
          ) : (
            <>
              <Lock size={16} />
              <span>Freeze</span>
            </>
          )}
        </button>
      </div>

      {isLocked && !pass.frozen && (
        <div className="pass-expired-note">Pass expired — create a fresh pass to continue.</div>
      )}
    </article>
  );
}
