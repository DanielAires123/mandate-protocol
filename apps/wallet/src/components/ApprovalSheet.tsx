import { useMemo, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Fingerprint,
  ShieldAlert,
  ShieldCheck,
  Store,
  X,
} from "lucide-react";
import {
  describeScopeShort,
  evaluateRequestAgainstPass,
  formatMoneyExact,
} from "../lib/describe";
import type { AuthMode, PendingRequest, WalletPass } from "../lib/types";

interface ApprovalSheetProps {
  request: PendingRequest;
  pass: WalletPass | undefined;
  authMode: AuthMode;
  onClose: () => void;
  onApprove: (request: PendingRequest, pass: WalletPass, requiresStepUp: boolean) => Promise<void>;
  onRecordBlocked: (
    request: PendingRequest,
    pass: WalletPass | undefined,
    reasonCode: PendingRequest["resolved_reason"],
    headline: string,
    explanation: string
  ) => Promise<void>;
}

export function ApprovalSheet({
  request,
  pass,
  authMode,
  onClose,
  onApprove,
  onRecordBlocked,
}: ApprovalSheetProps) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const evaluation = useMemo(() => {
    if (!pass) return null;
    return evaluateRequestAgainstPass(pass, request);
  }, [pass, request]);

  async function handleConfirm() {
    if (!pass || !evaluation || !evaluation.allowed) return;
    setError(null);
    setBusy(true);
    try {
      await onApprove(request, pass, evaluation.requiresStepUp);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Approval failed or was cancelled.");
    } finally {
      setBusy(false);
    }
  }

  async function handleBlockOrDecline() {
    setBusy(true);
    try {
      if (!pass || !evaluation) {
        await onRecordBlocked(
          request,
          pass,
          "PASS_FROZEN",
          "Blocked — No matching pass",
          "No active pass was found for this assistant."
        );
      } else if (!evaluation.allowed) {
        await onRecordBlocked(
          request,
          pass,
          evaluation.reasonCode,
          evaluation.headline,
          evaluation.explanation
        );
      } else {
        await onRecordBlocked(
          request,
          pass,
          "USER_DECLINED",
          "Declined by you",
          `You declined ${request.agent_name}’s request to pay ${formatMoneyExact(request.amount_cents, request.currency)} at ${request.merchant}.`
        );
      }
      onClose();
    } finally {
      setBusy(false);
    }
  }

  const isBlocked = !pass || !evaluation || !evaluation.allowed;
  const isStepUp = Boolean(evaluation?.allowed && evaluation?.requiresStepUp);

  return (
    <div className="sheet-backdrop" role="dialog" aria-modal="true" aria-label="Review AI request">
      <div className="sheet-panel">
        <div className="sheet-handle" />
        <div className="sheet-header">
          <div className="sheet-badge-wrap">
            {isBlocked ? (
              <span className="sheet-badge badge-danger">
                <ShieldAlert size={14} />
                Auto-Blocked by Policy
              </span>
            ) : isStepUp ? (
              <span className="sheet-badge badge-warn">
                <Fingerprint size={14} />
                Step-Up Passkey Check
              </span>
            ) : (
              <span className="sheet-badge badge-ok">
                <ShieldCheck size={14} />
                Within Pass Rules
              </span>
            )}
          </div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Close">
            <X size={20} />
          </button>
        </div>

        <div className="approval-hero">
          <div className="approval-amount tabular">
            {formatMoneyExact(request.amount_cents, request.currency)}
          </div>
          <div className="approval-merchant">
            <Store size={15} />
            <span>{request.merchant}</span>
            <span className="muted-dot">·</span>
            <span className="mono">{request.merchant_domain}</span>
          </div>
          <p className="approval-desc">{request.description}</p>
        </div>

        <div className="approval-facts">
          <div className="fact-row">
            <span className="fact-label">Assistant</span>
            <span className="fact-value">{request.agent_name}</span>
          </div>
          <div className="fact-row">
            <span className="fact-label">Action</span>
            <span className="fact-value">{describeScopeShort(request.scope)}</span>
          </div>
          {evaluation && (
            <div className="fact-row">
              <span className="fact-label">Pass budget</span>
              <span className="fact-value tabular">
                {formatMoneyExact(evaluation.remainingBeforeCents, request.currency)} available
                {evaluation.allowed && (
                  <> → {formatMoneyExact(evaluation.remainingAfterCents, request.currency)} left</>
                )}
              </span>
            </div>
          )}
        </div>

        {evaluation && (
          <div
            className={`policy-verdict ${
              isBlocked ? "verdict-deny" : isStepUp ? "verdict-warn" : "verdict-ok"
            }`}
          >
            {isBlocked ? (
              <AlertTriangle size={18} />
            ) : (
              <CheckCircle2 size={18} />
            )}
            <div>
              <div className="verdict-title">{evaluation.headline}</div>
              <p className="verdict-body">{evaluation.explanation}</p>
            </div>
          </div>
        )}

        {error && (
          <div className="inline-alert alert-danger" role="alert">
            <span>{error}</span>
          </div>
        )}

        <div className="approval-actions">
          {isBlocked ? (
            <button
              type="button"
              className="btn-danger btn-lg"
              onClick={handleBlockOrDecline}
              disabled={busy}
            >
              <ShieldAlert size={18} />
              <span>{busy ? "Recording receipt…" : "Block & Save Receipt"}</span>
            </button>
          ) : (
            <>
              <button
                type="button"
                className="btn-primary btn-lg"
                onClick={handleConfirm}
                disabled={busy}
              >
                <Fingerprint size={20} />
                <span>
                  {busy
                    ? "Verifying…"
                    : isStepUp
                      ? authMode === "passkey"
                        ? "Approve with Face ID / Passkey"
                        : "Confirm Step-Up (Demo)"
                      : authMode === "passkey"
                        ? "Approve with Passkey"
                        : "Approve Request"}
                </span>
              </button>
              <button
                type="button"
                className="btn-ghost btn-lg"
                onClick={handleBlockOrDecline}
                disabled={busy}
              >
                Decline
              </button>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
