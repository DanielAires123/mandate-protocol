import { useState } from "react";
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
} from "lucide-react";
import type { SignedExecutionReceipt, SignedMandate } from "../types/mandate";
import { formatEur } from "../crypto/mandateCrypto";

export interface SimulationScenario {
  id: string;
  title: string;
  tag: string;
  tagTone: "allow" | "block";
  description: string;
  actionScope: string;
  amountCents: number;
  target: string;
}

const SCENARIOS: SimulationScenario[] = [
  {
    id: "valid-12",
    title: "Valid Purchase (€12.00)",
    tag: "EXPECTED: ALLOW",
    tagTone: "allow",
    description: "Agent buys an API credit pack within the human-signed cap.",
    actionScope: "purchase",
    amountCents: 1200,
    target: "mcp://stripe-merchant/checkout",
  },
  {
    id: "overlimit-25",
    title: "Over-Limit Purchase (€25.00)",
    tag: "AMOUNT_EXCEEDED",
    tagTone: "block",
    description: "Agent attempts to exceed the €20.00 cryptographic spend ceiling.",
    actionScope: "purchase",
    amountCents: 2500,
    target: "mcp://stripe-merchant/checkout",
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
    id: "valid-5",
    title: "Small Follow-Up (€5.00)",
    tag: "TEST BUDGET / KILL-SWITCH",
    tagTone: "allow",
    description: "Allowed while active & within budget; blocked instantly after Kill-Switch.",
    actionScope: "purchase",
    amountCents: 500,
    target: "mcp://cloud-storage/topup",
  },
];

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
  lastReceipt: SignedExecutionReceipt | null;
  hasPreviousNonce: boolean;
}

export function AgentSimulator({
  mandates,
  selectedMandateId,
  onSelectMandate,
  onSimulateAction,
  lastReceipt,
  hasPreviousNonce,
}: AgentSimulatorProps) {
  const [tamperPayload, setTamperPayload] = useState(false);
  const [replayAttack, setReplayAttack] = useState(false);
  const [runningId, setRunningId] = useState<string | null>(null);
  const [receiptOpen, setReceiptOpen] = useState(true);
  const [copied, setCopied] = useState(false);

  const selectedMandate =
    mandates.find((m) => m.payload.mandate_id === selectedMandateId) ?? mandates[0] ?? null;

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
            agent signatures and verifier policy enforcement.
          </div>
        ) : (
          <>
            <div className="scenario-grid">
              {SCENARIOS.map((sc) => (
                <button
                  key={sc.id}
                  type="button"
                  className="scenario-btn"
                  disabled={runningId !== null}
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

            <div className="attack-bar">
              <span className="attack-label">
                <AlertTriangle size={14} />
                Adversarial Crypto Tests
              </span>
              <div className="toggle-group">
                <label className="toggle-item">
                  <input
                    type="checkbox"
                    checked={tamperPayload}
                    onChange={(e) => setTamperPayload(e.target.checked)}
                  />
                  <span>Tamper Payload in Transit (breaks ECDSA)</span>
                </label>
                <label
                  className="toggle-item"
                  title={
                    hasPreviousNonce
                      ? "Reuses the nonce from the last ALLOWED request"
                      : "Run at least one ALLOWED action first to capture a real nonce to replay"
                  }
                >
                  <input
                    type="checkbox"
                    checked={replayAttack}
                    disabled={!hasPreviousNonce}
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
                P-256 key and inspect the 7-step verification trace &amp; signed receipt.
              </div>
            )}
          </>
        )}
      </div>
    </section>
  );
}
