import { useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronRight,
  FlaskConical,
  Plane,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { describeScopeShort, formatMoneyExact } from "../lib/describe";
import type { LiveVerificationOutcome } from "../lib/crypto";
import type { DataSpace, PendingRequest } from "../lib/types";
import { ProvenanceBadge } from "./ProvenanceBadge";
import { VerifyRealTool } from "./VerifyRealTool";

interface RequestsTabProps {
  dataSpace: DataSpace;
  requests: PendingRequest[];
  hasPasses: boolean;
  showTech: boolean;
  onSimulateDemo: (scenario: "normal" | "step_up" | "scam") => Promise<void>;
  onOpenRequest: (request: PendingRequest) => void;
  onClearResolved: () => void;
  onVerifyRealInput: (rawInput: string) => Promise<LiveVerificationOutcome>;
  onOpenCreatePass: () => void;
  onSwitchToPractice: () => void;
}

export function RequestsTab({
  dataSpace,
  requests,
  hasPasses,
  showTech,
  onSimulateDemo,
  onOpenRequest,
  onClearResolved,
  onVerifyRealInput,
  onOpenCreatePass,
  onSwitchToPractice,
}: RequestsTabProps) {
  const [showDemoPicker, setShowDemoPicker] = useState(false);
  const [busyScenario, setBusyScenario] = useState<string | null>(null);

  const pending = requests.filter((r) => r.status === "pending");
  const resolved = requests.filter((r) => r.status !== "pending");

  async function triggerScenario(scenario: "normal" | "step_up" | "scam") {
    setBusyScenario(scenario);
    try {
      await onSimulateDemo(scenario);
      setShowDemoPicker(false);
    } finally {
      setBusyScenario(null);
    }
  }

  return (
    <section className="tab-section" aria-label="AI Requests">
      <div className="section-head-row">
        <div>
          <h2 className="section-title">
            {dataSpace === "real" ? "Verify and approve" : "Practice requests"}
          </h2>
          <p className="section-sub">
            {dataSpace === "real"
              ? "Check real signed AI agent requests against your real passes."
              : "Scripted example requests. Nothing here is real."}
          </p>
        </div>
        {dataSpace === "practice" && requests.length > 0 && (
          <button
            type="button"
            className="btn btn-primary btn-sm"
            onClick={() => setShowDemoPicker((v) => !v)}
            disabled={!hasPasses}
          >
            
            <span>Try an example</span>
          </button>
        )}
      </div>

      {dataSpace === "real" && (
        <VerifyRealTool
          hasPasses={hasPasses}
          showTech={showTech}
          onVerifyInput={onVerifyRealInput}
          onOpenCreatePass={onOpenCreatePass}
        />
      )}

      {dataSpace === "practice" && showDemoPicker && (
        <div className="demo-picker-card">
          <div className="demo-picker-title">
            <FlaskConical size={14} aria-hidden="true" style={{ marginRight: 6, verticalAlign: -2 }} />
            Pick a scripted practice example
          </div>
          <button
            type="button"
            className="demo-option"
            disabled={busyScenario !== null}
            onClick={() => triggerScenario("normal")}
          >
            <div className="demo-icon icon-ok" aria-hidden="true">
              <Plane size={18} />
            </div>
            <div className="demo-copy">
              <div className="demo-name">Book a €65 flight (Example)</div>
              <div className="demo-desc">Skyline Air · Fits inside your practice pass limit</div>
            </div>
            <ChevronRight size={16} className="demo-arrow" aria-hidden="true" />
          </button>

          <button
            type="button"
            className="demo-option"
            disabled={busyScenario !== null}
            onClick={() => triggerScenario("step_up")}
          >
            <div className="demo-icon icon-warn" aria-hidden="true">
              <AlertTriangle size={18} />
            </div>
            <div className="demo-copy">
              <div className="demo-name">€110 hotel, needs your OK (Example)</div>
              <div className="demo-desc">EuroStays · Asks for an extra Face ID check</div>
            </div>
            <ChevronRight size={16} className="demo-arrow" aria-hidden="true" />
          </button>

          <button
            type="button"
            className="demo-option"
            disabled={busyScenario !== null}
            onClick={() => triggerScenario("scam")}
          >
            <div className="demo-icon icon-danger" aria-hidden="true">
              <ShieldAlert size={18} />
            </div>
            <div className="demo-copy">
              <div className="demo-name">€9,999 fake wire scam (Example)</div>
              <div className="demo-desc">Offshore Wire Express · Blocked automatically</div>
            </div>
            <ChevronRight size={16} className="demo-arrow" aria-hidden="true" />
          </button>
        </div>
      )}

      {pending.length === 0 ? (
        dataSpace === "practice" ? (
          <div className="empty-card">
            <div className="empty-icon" aria-hidden="true">
              <ShieldCheck size={26} />
            </div>
            <h3>No practice requests waiting</h3>
            <p>
              {!hasPasses
                ? "Create a practice pass first, then try a scripted example here."
                : "Tap “Try an example” below to test a scripted flight, Face ID step-up check, or scam block."}
            </p>
            {hasPasses && (
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => setShowDemoPicker(true)}
              >
                
                <span>Try an example</span>
              </button>
            )}
          </div>
        ) : (
          <div className="empty-card compact-empty">
            <p>
              No real requests waiting for step-up approval. Want to try scripted scenarios without
              touching your real wallet?{" "}
              <button type="button" className="text-link-btn" onClick={onSwitchToPractice}>
                Open Practice space
              </button>
            </p>
          </div>
        )
      ) : (
        <div className="request-list">
          {pending.map((req) => (
            <button
              key={req.id}
              type="button"
              className={`request-card ${req.scenario === "scam" ? "req-scam" : ""}`}
              onClick={() => onOpenRequest(req)}
            >
              <div className="req-top">
                <span className="req-agent">{req.agent_name}</span>
                <span className="req-amount tabular">
                  {formatMoneyExact(req.amount_cents, req.currency)}
                </span>
              </div>
              <div className="req-merchant">{req.merchant}</div>
              <div className="req-desc">{req.description}</div>
              <div className="req-foot">
                {req.data_space === "practice" && (
                  <span className="practice-item-chip">Practice</span>
                )}
                <span className="req-scope-pill">{describeScopeShort(req.scope)}</span>
                {req.provenance && (
                  <ProvenanceBadge provenance={req.provenance} showTech={showTech} compact />
                )}
                <span className="req-cta">
                  Review <ChevronRight size={14} aria-hidden="true" />
                </span>
              </div>
            </button>
          ))}
        </div>
      )}

      {resolved.length > 0 && (
        <div className="resolved-section">
          <div className="resolved-head">
            <span>Recent in this space</span>
            <button type="button" className="text-btn" onClick={onClearResolved}>
              <Trash2 size={13} aria-hidden="true" />
              <span>Clear</span>
            </button>
          </div>
          <div className="resolved-list">
            {resolved.slice(0, 6).map((req) => (
              <div key={req.id} className="resolved-row">
                <div
                  className={`mini-icon ${req.status === "approved" ? "icon-ok" : "icon-danger"}`}
                  aria-hidden="true"
                >
                  {req.status === "approved" ? (
                    <CheckCircle2 size={14} />
                  ) : (
                    <ShieldAlert size={14} />
                  )}
                </div>
                <div className="mini-copy">
                  <div className="mini-title">
                    {req.merchant}{" "}
                    {req.data_space === "practice" && (
                      <span className="practice-item-chip">Practice</span>
                    )}
                  </div>
                  <div className="mini-sub">
                    {req.agent_name} · {req.status === "approved" ? "Allowed" : "Blocked"}
                  </div>
                </div>
                <div className="mini-amt tabular">
                  {formatMoneyExact(req.amount_cents, req.currency)}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}
