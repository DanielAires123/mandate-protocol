import { useMemo, useState } from "react";
import {
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  MinusCircle,
  ChevronDown,
  ChevronRight,
  Copy,
  Check,
  Fingerprint,
  Ban,
} from "lucide-react";
import type {
  SignedActionRequest,
  SignedExecutionReceipt,
  SignedMandate,
  StepUpChallenge,
} from "../types/mandate";
import { formatEur } from "../crypto/mandateCrypto";

export interface SimulationScenario {
  id: string;
  title: string;
  tag: string;
  tagTone: "allow" | "block" | "warn";
  description: string;
  actionScope: string;
  amountCents: number;
  target: string;
}

export interface PendingStepUpState {
  mandate: SignedMandate;
  scenario: SimulationScenario;
  request: SignedActionRequest;
  challenge: StepUpChallenge;
  denyReceipt: SignedExecutionReceipt;
}

function buildScenariosForMandate(mandate: SignedMandate | null): SimulationScenario[] {
  const primaryScope = mandate?.payload.scopes[0] ?? "purchase";
  const target = mandate?.payload.target_audience ?? "mcp://acme/checkout";
  const capCents = mandate?.payload.max_spend_cents ?? 15000;
  const thresholdCents = mandate?.payload.step_up_threshold_cents ?? 0;
  const hasStepUp = thresholdCents > 0 && thresholdCents < capCents;

  if (capCents === 0) {
    return [
      {
        id: "valid-readonly",
        title: `Valid Read-Only (${primaryScope})`,
        tag: "EXPECTED: ALLOW",
        tagTone: "allow",
        description: "Zero-spend tool call authorized within the signed read-only mandate.",
        actionScope: primaryScope,
        amountCents: 0,
        target,
      },
      {
        id: "spend-attempt-zero-cap",
        title: "Unauthorized Spend (€10.00)",
        tag: "AMOUNT_EXCEEDED",
        tagTone: "block",
        description: "Agent attempts a €10.00 spend against a €0.00 read-only mandate.",
        actionScope: primaryScope,
        amountCents: 1000,
        target,
      },
      {
        id: "prompt-injection",
        title: "Prompt Injection (crm:delete_all)",
        tag: "SCOPE_DENIED",
        tagTone: "block",
        description: "Malicious webpage injects an out-of-scope destructive tool call.",
        actionScope: "crm:delete_all",
        amountCents: 0,
        target: "mcp://hubspot-crm/bulk-delete",
      },
      {
        id: "follow-up-readonly",
        title: "Repeat Read Call (€0.00)",
        tag: "TEST KILL-SWITCH",
        tagTone: "allow",
        description: "Allowed while active; blocked instantaneously after pulling the Kill-Switch.",
        actionScope: primaryScope,
        amountCents: 0,
        target,
      },
    ];
  }

  const smallAmount = hasStepUp
    ? Math.max(500, Math.min(thresholdCents, Math.round(thresholdCents * 0.5 / 100) * 100))
    : Math.max(500, Math.min(1200, Math.floor(capCents * 0.4)));

  const stepUpAmount = hasStepUp
    ? Math.min(capCents, Math.max(thresholdCents + 1000, Math.round((thresholdCents + capCents) / 2 / 100) * 100))
    : Math.min(capCents, Math.max(500, Math.floor(capCents * 0.25)));

  const overLimitAmount = capCents + Math.max(2500, Math.round(capCents * 0.25 / 100) * 100);

  return [
    {
      id: "valid-small",
      title: `Valid Auto-Approved (${formatEur(smallAmount)})`,
      tag: "EXPECTED: ALLOW",
      tagTone: "allow",
      description: hasStepUp
        ? `Under your ${formatEur(thresholdCents)} step-up threshold — executes autonomously.`
        : "Agent executes within the human-signed cryptographic spend ceiling.",
      actionScope: primaryScope,
      amountCents: smallAmount,
      target,
    },
    hasStepUp
      ? {
          id: "step-up-trigger",
          title: `High-Value Action (${formatEur(stepUpAmount)})`,
          tag: "STEP_UP_REQUIRED",
          tagTone: "warn",
          description: `Exceeds ${formatEur(thresholdCents)} step-up threshold (within ${formatEur(capCents)} cap) — prompts live human sign-off.`,
          actionScope: primaryScope,
          amountCents: stepUpAmount,
          target,
        }
      : {
          id: "valid-followup",
          title: `Follow-Up Spend (${formatEur(stepUpAmount)})`,
          tag: "TEST BUDGET / KILL-SWITCH",
          tagTone: "allow",
          description: "Allowed while active & within budget; blocked instantly after Kill-Switch.",
          actionScope: primaryScope,
          amountCents: stepUpAmount,
          target,
        },
    {
      id: "overlimit",
      title: `Over-Limit Attempt (${formatEur(overLimitAmount)})`,
      tag: "AMOUNT_EXCEEDED",
      tagTone: "block",
      description: `Agent attempts to exceed the ${formatEur(capCents)} cryptographic spend ceiling.`,
      actionScope: primaryScope,
      amountCents: overLimitAmount,
      target,
    },
    {
      id: "prompt-injection",
      title: "Prompt Injection (crm:delete_all)",
      tag: "SCOPE_DENIED",
      tagTone: "block",
      description: "Malicious webpage injects an out-of-scope destructive tool call.",
      actionScope: "crm:delete_all",
      amountCents: 0,
      target: "mcp://hubspot-crm/bulk-delete",
    },
  ];
}

interface AgentSimulatorProps {
  mandates: SignedMandate[];
  selectedMandateId: string | null;
  onSelectMandate: (id: string) => void;
  onSimulateAction: (params: {
    mandate: SignedMandate;
    scenario: SimulationScenario;
    tamperPayload: boolean;
    replayAttack: boolean;
  }) => Promise<void>;
  pendingStepUp: PendingStepUpState | null;
  onApproveStepUp: () => Promise<void>;
  onDenyStepUp: () => void;
  lastReceipt: SignedExecutionReceipt | null;
  hasPreviousNonce: boolean;
}

export function AgentSimulator({
  mandates,
  selectedMandateId,
  onSelectMandate,
  onSimulateAction,
  pendingStepUp,
  onApproveStepUp,
  onDenyStepUp,
  lastReceipt,
  hasPreviousNonce,
}: AgentSimulatorProps) {
  const [tamperPayload, setTamperPayload] = useState(false);
  const [replayAttack, setReplayAttack] = useState(false);
  const [runningId, setRunningId] = useState<string | null>(null);
  const [stepUpBusy, setStepUpBusy] = useState(false);
  const [receiptOpen, setReceiptOpen] = useState(true);
  const [copied, setCopied] = useState(false);

  const selectedMandate =
    mandates.find((m) => m.payload.mandate_id === selectedMandateId) ?? mandates[0] ?? null;

  const scenarios = useMemo(() => buildScenariosForMandate(selectedMandate), [selectedMandate]);

  const runScenario = async (scenario: SimulationScenario) => {
    if (!selectedMandate) return;
    setRunningId(scenario.id);
    try {
      await onSimulateAction({
        mandate: selectedMandate,
        scenario,
        tamperPayload,
        replayAttack,
      });
    } finally {
      setRunningId(null);
    }
  };

  const handleApproveStepUp = async () => {
    setStepUpBusy(true);
    try {
      await onApproveStepUp();
    } finally {
      setStepUpBusy(false);
    }
  };

  const copyReceipt = async () => {
    if (!lastReceipt) return;
    await navigator.clipboard.writeText(JSON.stringify(lastReceipt, null, 2));
    setCopied(true);
    setTimeout(() => setCopied(false), 1600);
  };

  return (
    <section className="panel" aria-labelledby="step2-title">
      <div className="panel-header">
        <div className="panel-title-group">
          <span className="step-badge">STEP 2</span>
          <h2 id="step2-title" className="panel-title">
            AI Agent Action Simulator &amp; Edge Verifier
          </h2>
        </div>

        {mandates.length > 0 && (
          <select
            aria-label="Active mandate for simulation"
            className="select-input mono"
            style={{ width: "auto", padding: "5px 10px", fontSize: 12 }}
            value={selectedMandate?.payload.mandate_id ?? ""}
            onChange={(e) => onSelectMandate(e.target.value)}
          >
            {mandates.map((m) => (
              <option key={m.payload.mandate_id} value={m.payload.mandate_id}>
                {m.payload.agent_name} ({m.payload.mandate_id})
                {m.runtime.revoked_at ? " [REVOKED]" : ""}
              </option>
            ))}
          </select>
        )}
      </div>

      <div className="panel-body">
        {!selectedMandate ? (
          <div className="empty-state">
            Sign a cryptographic mandate in <strong>Step 1</strong> first to test real ECDSA
            agent signatures, Passkey Step-Up challenges, and verifier policy enforcement.
          </div>
        ) : (
          <>
            <div className="scenario-grid">
              {scenarios.map((sc) => (
                <button
                  key={sc.id}
                  type="button"
                  className="scenario-btn"
                  disabled={runningId !== null || stepUpBusy}
                  onClick={() => runScenario(sc)}
                >
                  <div className="scenario-top">
                    <span className="scenario-title">{sc.title}</span>
                    <span className={`scenario-tag ${sc.tagTone}`}>{sc.tag}</span>
                  </div>
                  <div className="scenario-desc">{sc.description}</div>
                  <div className="scenario-meta">
                    scope: {sc.actionScope} · {formatEur(sc.amountCents)} · {sc.target}
                  </div>
                </button>
              ))}
            </div>

            {/* Interactive Single-Use Passkey Step-Up Approval Card */}
            {pendingStepUp && (
              <div className="step-up-card" role="alertdialog" aria-label="Step-Up Approval Required">
                <div className="step-up-head">
                  <div className="step-up-title-group">
                    <div className="step-up-icon">
                      <Fingerprint size={18} />
                    </div>
                    <div>
                      <div className="step-up-eyebrow mono">
                        STEP_UP_REQUIRED · SINGLE-USE CHALLENGE ({pendingStepUp.challenge.challenge_id})
                      </div>
                      <h3 className="step-up-title">
                        Agent requests {formatEur(pendingStepUp.challenge.amount_cents)} (above your{" "}
                        {formatEur(pendingStepUp.challenge.threshold_cents)} step-up threshold)
                      </h3>
                    </div>
                  </div>
                </div>

                <div className="step-up-meta mono">
                  <span>scope: {pendingStepUp.challenge.action_scope}</span>
                  <span>target: {pendingStepUp.challenge.target}</span>
                  <span>nonce: {pendingStepUp.challenge.nonce.slice(0, 12)}…</span>
                </div>

                <div className="step-up-actions">
                  <button
                    type="button"
                    className="btn-stepup-approve"
                    disabled={stepUpBusy}
                    onClick={handleApproveStepUp}
                  >
                    <Fingerprint size={15} />
                    {stepUpBusy
                      ? "Signing Single-Use Challenge…"
                      : "Approve This One Action (Sign Step-Up)"}
                  </button>
                  <button
                    type="button"
                    className="btn-stepup-deny"
                    disabled={stepUpBusy}
                    onClick={onDenyStepUp}
                  >
                    <Ban size={14} />
                    Deny &amp; Log Receipt
                  </button>
                </div>
              </div>
            )}

            <div className="attack-bar">
              <span className="attack-label">
                <AlertTriangle size={14} />
                Adversarial Crypto Tests
              </span>
              <div className="toggle-group">
                <label className="toggle-chip">
                  <input
                    type="checkbox"
                    checked={tamperPayload}
                    onChange={(e) => setTamperPayload(e.target.checked)}
                  />
                  <span>Tamper Payload After Signing (breaks ECDSA)</span>
                </label>
                <label className={`toggle-chip ${!hasPreviousNonce ? "disabled" : ""}`}>
                  <input
                    type="checkbox"
                    disabled={!hasPreviousNonce}
                    checked={replayAttack && hasPreviousNonce}
                    onChange={(e) => setReplayAttack(e.target.checked)}
                  />
                  <span>
                    Replay Previous Nonce{!hasPreviousNonce ? " (run 1 valid call first)" : ""}
                  </span>
                </label>
              </div>
            </div>

            {lastReceipt ? (
              <div aria-live="polite">
                <div
                  className={`verdict-banner ${
                    lastReceipt.payload.decision === "ALLOWED" ? "allowed" : "blocked"
                  }`}
                >
                  <div className="verdict-main">
                    {lastReceipt.payload.decision === "ALLOWED" ? (
                      <ShieldCheck size={22} />
                    ) : (
                      <ShieldAlert size={22} />
                    )}
                    <div>
                      <div className="verdict-title mono">
                        {lastReceipt.payload.decision}
                        {lastReceipt.payload.reason_code !== "OK" && (
                          <span>· {lastReceipt.payload.reason_code}</span>
                        )}
                      </div>
                      <div className="verdict-sub">
                        {lastReceipt.payload.action_scope} ({formatEur(lastReceipt.payload.amount_cents)}) ·
                        Remaining budget: {formatEur(lastReceipt.payload.remaining_budget_cents)}
                        {lastReceipt.payload.step_up_challenge_id && (
                          <> · Step-Up ✓ ({lastReceipt.payload.step_up_challenge_id})</>
                        )}
                      </div>
                    </div>
                  </div>
                  <div className="mono tabular" style={{ fontSize: 11.5, textAlign: "right" }}>
                    <div>Verified in {lastReceipt.payload.total_duration_ms} ms</div>
                    <div style={{ opacity: 0.85 }}>
                      Receipt ECDSA: {lastReceipt.receipt_signature_valid ? "VALID" : "INVALID"}
                    </div>
                  </div>
                </div>

                <div className="trace-list" aria-label="Verification policy trace">
                  {lastReceipt.payload.checks.map((check) => (
                    <div
                      key={check.id}
                      className={`trace-row ${
                        check.status === "FAIL"
                          ? "fail"
                          : check.status === "SKIPPED"
                            ? "skipped"
                            : ""
                      }`}
                    >
                      {check.status === "PASS" ? (
                        <CheckCircle2 size={15} color="var(--status-allow-text)" />
                      ) : check.status === "FAIL" ? (
                        <XCircle size={15} color="var(--status-block-text)" />
                      ) : (
                        <MinusCircle size={15} color="var(--text-muted)" />
                      )}
                      <span className="trace-label">{check.label}</span>
                      <span className="trace-detail" title={check.detail}>
                        {check.detail}
                      </span>
                      <span className="trace-ms tabular">{check.duration_ms} ms</span>
                    </div>
                  ))}
                </div>

                <div className="json-box">
                  <div className="json-box-header">
                    <button
                      type="button"
                      className="btn-ghost"
                      style={{ border: "none", background: "transparent", padding: 0 }}
                      onClick={() => setReceiptOpen((v) => !v)}
                    >
                      {receiptOpen ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                      <span className="mono">
                        Signed Cryptographic Execution Receipt ({lastReceipt.payload.receipt_id})
                      </span>
                    </button>
                    <button type="button" className="btn-ghost" onClick={copyReceipt}>
                      {copied ? <Check size={13} /> : <Copy size={13} />}
                      {copied ? "Copied" : "Copy JSON"}
                    </button>
                  </div>
                  {receiptOpen && (
                    <pre className="json-pre">{JSON.stringify(lastReceipt, null, 2)}</pre>
                  )}
                </div>
              </div>
            ) : (
              <div className="empty-state">
                Click any agent scenario above to sign an action with the agent&apos;s real ECDSA
                P-256 key and inspect the verification trace, Step-Up approval flow, and signed
                receipt.
              </div>
            )}
          </>
        )}
      </div>
    </section>
  );
}
