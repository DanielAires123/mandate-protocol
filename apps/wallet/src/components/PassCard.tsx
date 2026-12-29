import { useEffect, useState } from "react";
import {
  ChevronDown,
  ChevronUp,
  Lock,
  QrCode,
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
import { SealMark } from "./SealMark";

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
  const isPractice = pass.data_space === "practice";

  const sealVariant = isPractice
    ? "practice"
    : pass.frozen || countdown.expired
      ? "broken"
      : "intact";

  const statusText = isPractice
    ? pass.frozen
      ? "Practice · Stopped"
      : "Practice example"
    : pass.frozen
      ? "Seal broken"
      : countdown.expired
        ? "Expired"
        : pass.payload.issuer_auth_method === "webauthn-passkey"
          ? "Sealed with passkey"
          : "Sealed on device";

  const statusCls = isPractice
    ? "status-practice"
    : pass.frozen || countdown.expired
      ? "status-frozen"
      : "status-active";

  const themeLabel =
    pass.theme === "travel"
      ? "Travel pass"
      : pass.theme === "shopping"
        ? "Shopping pass"
        : pass.theme === "readonly"
          ? "Read-only pass"
          : "Permission pass";

  const metaParts: string[] = [countdown.label];
  if (isRecurring) {
    metaParts.push(
      describeBudgetSchedule(
        payload.max_spend_cents,
        payload.currency,
        payload.budget_schedule
      )
    );
  }
  metaParts.push("Private to stores");

  return (
    <article
      className={`pass-card theme-${pass.theme} ${isPractice ? "is-practice" : ""} ${
        pass.frozen ? "is-frozen" : ""
      } ${countdown.expired ? "is-expired" : ""}`}
      aria-label={`${payload.agent_name} permission pass`}
    >
      <div className="pass-card-top">
        <div>
          <div className="pass-kicker">{themeLabel}</div>
          <h3 className="pass-agent-name">{payload.agent_name}</h3>
        </div>
        <SealMark
          variant={sealVariant}
          size={30}
          stamp={!isPractice && !pass.frozen && !countdown.expired}
          label={statusText}
        />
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

      <div className="pass-ticket-tear" aria-hidden="true" />

      <p className="pass-plain-rule">{describePassRule(payload)}</p>

      <div className="pass-meta-line">
        <span className={`pass-status-inline ${statusCls}`}>{statusText}</span>
        <span>·</span>
        <span>{metaParts.join(" · ")}</span>
      </div>

      <div className="pass-actions">
        <button
          type="button"
          className="btn btn-secondary btn-sm"
          onClick={() => onShare(pass)}
          disabled={pass.frozen || countdown.expired}
        >
          <QrCode size={15} aria-hidden="true" />
          <span>Share pass</span>
        </button>

        <button
          type="button"
          className={`btn btn-sm ${pass.frozen ? "btn-secondary" : "btn-danger-soft"}`}
          onClick={() => onToggleFreeze(pass)}
        >
          {pass.frozen ? (
            <>
              <Unlock size={15} aria-hidden="true" />
              <span>Restore seal</span>
            </>
          ) : (
            <>
              <Lock size={15} aria-hidden="true" />
              <span>Break seal</span>
            </>
          )}
        </button>
      </div>

      <button
        type="button"
        className="pass-tech-toggle"
        onClick={() => setShowTech((v) => !v)}
        aria-expanded={showTech}
      >
        <span>{showTech ? "Hide technical details" : "Technical details"}</span>
        {showTech ? <ChevronUp size={15} aria-hidden="true" /> : <ChevronDown size={15} aria-hidden="true" />}
      </button>

      {showTech && (
        <div className="pass-tech-drawer">
          <div className="tech-row">
            <span className="tech-label">Pass ID</span>
            <code className="tech-val mono">{payload.mandate_id}</code>
          </div>
          <div className="tech-row">
            <span className="tech-label">Agent key</span>
            <code className="tech-val mono">{payload.agent_key_thumbprint}</code>
          </div>
          <div className="tech-row">
            <span className="tech-label">Scopes</span>
            <code className="tech-val mono">{payload.scopes.join(", ")}</code>
          </div>
          <div className="tech-row">
            <span className="tech-label">Signature</span>
            <code className="tech-val mono">{pass.id.slice(0, 24)}…</code>
          </div>
          <div className="tech-row">
            <span className="tech-label">Privacy</span>
            <span className="tech-val">
              <span>Pseudonymous token</span>
            </span>
          </div>
        </div>
      )}
    </article>
  );
}
