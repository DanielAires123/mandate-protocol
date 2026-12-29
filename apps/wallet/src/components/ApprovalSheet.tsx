import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Fingerprint,
  Lock,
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
import { triggerHaptic } from "../lib/haptics";
import type { AuthMode, PendingRequest, WalletPass } from "../lib/types";
import { ProvenanceBadge } from "./ProvenanceBadge";
import { GlossaryPopover } from "./GlossaryPopover";
import { SheetModal } from "./SheetModal";

interface ApprovalSheetProps {
  request: PendingRequest;
  pass: WalletPass | undefined;
  authMode: AuthMode;
  showTechByDefault: boolean;
  onClose: () => void;
  onApprove: (request: PendingRequest, pass: WalletPass, requiresStepUp: boolean) => Promise<void>;
  onRecordBlocked: (
    request: PendingRequest,
    pass: WalletPass | undefined,
    reasonCode: PendingRequest["resolved_reason"],
    headline: string,
    explanation: string
  ) => Promise<void>;
  onRequestStopPass?: (pass: WalletPass) => void;
}

export function ApprovalSheet({
  request,
  pass,
  authMode,
  showTechByDefault,
  onClose,
  onApprove,
  onRecordBlocked,
  onRequestStopPass,
}: ApprovalSheetProps) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showTech, setShowTech] = useState(showTechByDefault);

  useEffect(() => {
    setShowTech(showTechByDefault);
  }, [showTechByDefault]);

  const evaluation = useMemo(() => {
    if (!pass) return null;
    return evaluateRequestAgainstPass(pass, request);
  }, [pass, request]);

  async function handleConfirm() {
    if (!pass || !evaluation || !evaluation.allowed) return;
    triggerHaptic("light");
    setError(null);
    setBusy(true);
    try {
      await onApprove(request, pass, evaluation.requiresStepUp);
      triggerHaptic("success");
      onClose();
    } catch (err) {
      triggerHaptic("warning");
      setError(err instanceof Error ? err.message : "Approval failed or was cancelled.");
    } finally {
      setBusy(false);
    }
  }

  async function handleBlockOrDecline() {
    triggerHaptic("warning");
    setBusy(true);
    try {
      if (!pass || !evaluation) {
        await onRecordBlocked(
          request,
          pass,
          "PASS_FROZEN",
          "Blocked, no active pass",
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
    <SheetModal label="Review assistant request" onClose={onClose}>
      <div className="sheet-header">
        <div className="sheet-badge-wrap">
          {isBlocked ? (
            <span className="sheet-badge badge-danger">
              <ShieldAlert size={15} aria-hidden="true" />
              Blocked, no money spent
            </span>
          ) : isStepUp ? (
            <span className="sheet-badge badge-warn">
              <Fingerprint size={15} aria-hidden="true" />
              Needs your OK
            </span>
          ) : (
            <span className="sheet-badge badge-ok">
              <ShieldCheck size={15} aria-hidden="true" />
              Allowed by your pass
            </span>
          )}
        </div>
        <button type="button" className="icon-btn" onClick={onClose} aria-label="Close">
          <X size={20} />
        </button>
      </div>

      {/* Bank-notification style summary */}
      <div className="approval-hero">
        <div className="approval-amount tabular">
          {formatMoneyExact(request.amount_cents, request.currency)}
        </div>
        {request.data_space === "practice" && (
            <span className="practice-item-chip">Practice · Scripted example</span>
          )}
          {request.provenance && (
            <ProvenanceBadge provenance={request.provenance} showTech={showTech} compact />
          )}
          <div className="approval-merchant">
          <Store size={16} aria-hidden="true" />
          <span>{request.merchant}</span>
        </div>
        <p className="approval-desc">{request.description}</p>
      </div>

      <div className="approval-facts">
        <div className="fact-row">
          <span className="fact-label">Who</span>
          <span className="fact-value">{request.agent_name}</span>
        </div>
        <div className="fact-row">
          <span className="fact-label">What</span>
          <span className="fact-value">{describeScopeShort(request.scope)}</span>
        </div>
        <div className="fact-row">
          <span className="fact-label">Which store</span>
          <span className="fact-value">{request.merchant}</span>
        </div>
        {evaluation && (
          <div className="fact-row">
            <span className="fact-label">Pass budget</span>
            <span className="fact-value tabular">
              {formatMoneyExact(evaluation.remainingBeforeCents, request.currency)} left
              {evaluation.allowed && (
                <> → {formatMoneyExact(evaluation.remainingAfterCents, request.currency)}</>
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
            <AlertTriangle size={20} aria-hidden="true" />
          ) : isStepUp ? (
            <Fingerprint size={20} aria-hidden="true" />
          ) : (
            <CheckCircle2 size={20} aria-hidden="true" />
          )}
          <div>
            <div className="verdict-title">
              {evaluation.headline}{" "}
              {isStepUp && <GlossaryPopover termKey="extraCheck" />}
            </div>
            <p className="verdict-body">{evaluation.explanation}</p>
            <p className="verdict-next">{evaluation.nextStep}</p>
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
          <>
            <button
              type="button"
              className="btn-danger btn-lg"
              onClick={handleBlockOrDecline}
              disabled={busy}
            >
              <ShieldAlert size={19} aria-hidden="true" />
              <span>{busy ? "Saving to history…" : "Done, keep blocked"}</span>
            </button>
            {pass && !pass.frozen && onRequestStopPass && (
              <button
                type="button"
                className="btn-ghost btn-lg"
                onClick={async () => {
                  await handleBlockOrDecline();
                  onRequestStopPass(pass);
                }}
                disabled={busy}
              >
                <Lock size={17} aria-hidden="true" />
                <span>Also stop {pass.payload.agent_name}</span>
              </button>
            )}
          </>
        ) : (
          <>
            <button
              type="button"
              className="btn-primary btn-lg"
              onClick={handleConfirm}
              disabled={busy}
            >
              <Fingerprint size={20} aria-hidden="true" />
              <span>
                {busy
                  ? "Confirming…"
                  : isStepUp
                    ? authMode === "passkey"
                      ? "Approve with Face ID"
                      : "Approve with local key (no passkey)"
                    : authMode === "passkey"
                      ? "Approve with Face ID"
                      : "Approve"}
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

      <button
        type="button"
        className="tech-toggle"
        aria-expanded={showTech}
        onClick={() => setShowTech((v) => !v)}
      >
        <span>{showTech ? "Hide technical details" : "Show technical details"}</span>
        {showTech ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
      </button>

      {showTech && (
        <div className="tech-drawer mono">
          <div>
            <span className="tech-k">Store domain:</span> {request.merchant_domain}
          </div>
          <div>
            <span className="tech-k">Scope:</span> {request.scope}
          </div>
          <div>
            <span className="tech-k">Reason code:</span> {evaluation?.reasonCode ?? "NO_PASS"}
          </div>
          <div>
            <span className="tech-k">Request ID:</span> {request.id}
          </div>
        </div>
      )}
    </SheetModal>
  );
}
