import { useState } from "react";
import {
  AlertTriangle,
  Bell,
  CheckCircle2,
  ChevronRight,
  Fingerprint,
  Plane,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import { evaluateRequestAgainstPass, formatMoneyExact } from "../lib/describe";
import type { PendingRequest, WalletPass } from "../lib/types";

interface RequestsTabProps {
  requests: PendingRequest[];
  passes: WalletPass[];
  onSimulateDemo: (scenario: "normal" | "step_up" | "scam") => Promise<void>;
  onOpenRequest: (req: PendingRequest) => void;
}

export function RequestsTab({
  requests,
  passes,
  onSimulateDemo,
  onOpenRequest,
}: RequestsTabProps) {
  const [pickerOpen, setPickerOpen] = useState(false);

  const pending = requests.filter((r) => r.status === "pending");
  const resolved = requests.filter((r) => r.status !== "pending").slice(0, 8);

  async function triggerScenario(scenario: "normal" | "step_up" | "scam") {
    setPickerOpen(false);
    await onSimulateDemo(scenario);
  }

  return (
    <section className="tab-section">
      <div className="section-head">
        <div>
          <h2 className="section-title">Requests</h2>
          <p className="section-sub">Review incoming AI actions before money moves</p>
        </div>
        <button
          type="button"
          className="btn-pill-accent"
          onClick={() => setPickerOpen((o) => !o)}
          disabled={passes.length === 0}
        >
          <Sparkles size={14} />
          <span>Try a demo request</span>
        </button>
      </div>

      {pickerOpen && (
        <div className="demo-picker-card">
          <div className="demo-picker-title">Choose a simulated AI request</div>
          <button
            type="button"
            className="demo-option"
            onClick={() => triggerScenario("normal")}
          >
            <div className="demo-icon icon-ok">
              <Plane size={17} />
            </div>
            <div className="demo-copy">
              <div className="demo-name">Normal €65 flight booking</div>
              <div className="demo-desc">skyline-air.example · Within your pass limit</div>
            </div>
            <ChevronRight size={16} />
          </button>

          <button
            type="button"
            className="demo-option"
            onClick={() => triggerScenario("step_up")}
          >
            <div className="demo-icon icon-warn">
              <Fingerprint size={17} />
            </div>
            <div className="demo-copy">
              <div className="demo-name">€110 step-up hotel booking</div>
              <div className="demo-desc">eurostays.example · Triggers Face ID confirmation</div>
            </div>
            <ChevronRight size={16} />
          </button>

          <button
            type="button"
            className="demo-option"
            onClick={() => triggerScenario("scam")}
          >
            <div className="demo-icon icon-danger">
              <ShieldAlert size={17} />
            </div>
            <div className="demo-copy">
              <div className="demo-name">€9,999 scam wire attempt</div>
              <div className="demo-desc">offshore-wire.example · Auto-blocked by policy</div>
            </div>
            <ChevronRight size={16} />
          </button>
        </div>
      )}

      {pending.length === 0 ? (
        <div className="empty-card">
          <div className="empty-icon">
            <Bell size={24} />
          </div>
          <h3>No pending requests</h3>
          <p>
            {passes.length === 0
              ? "Create an AI pass first, then simulate or receive permission requests here."
              : "Tap “Try a demo request” above to test normal approval, Face ID step-up, or scam blocking."}
          </p>
        </div>
      ) : (
        <div className="request-list">
          {pending.map((req) => {
            const pass = passes.find((p) => p.id === req.pass_id);
            const ev = pass ? evaluateRequestAgainstPass(pass, req) : null;
            const blocked = !ev || !ev.allowed;
            const stepUp = Boolean(ev?.allowed && ev?.requiresStepUp);
            return (
              <button
                key={req.id}
                type="button"
                className={`request-card ${blocked ? "req-blocked" : stepUp ? "req-stepup" : "req-ok"}`}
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
                <div className="req-footer">
                  {blocked ? (
                    <span className="req-tag tag-danger">
                      <AlertTriangle size={12} />
                      {ev ? ev.headline : "Blocked"}
                    </span>
                  ) : stepUp ? (
                    <span className="req-tag tag-warn">
                      <Fingerprint size={12} />
                      Step-up required
                    </span>
                  ) : (
                    <span className="req-tag tag-ok">
                      <CheckCircle2 size={12} />
                      Ready to approve
                    </span>
                  )}
                  <span className="req-cta">
                    Review <ChevronRight size={14} />
                  </span>
                </div>
              </button>
            );
          })}
        </div>
      )}

      {resolved.length > 0 && (
        <div className="resolved-block">
          <h3 className="sub-heading">Recently handled</h3>
          <div className="mini-list">
            {resolved.map((req) => (
              <div key={req.id} className="mini-row">
                <div>
                  <div className="mini-title">{req.merchant}</div>
                  <div className="mini-sub">
                    {req.agent_name} · {formatMoneyExact(req.amount_cents, req.currency)}
                  </div>
                </div>
                <span
                  className={`mini-pill ${req.status === "approved" ? "pill-ok" : "pill-deny"}`}
                >
                  {req.status === "approved" ? "Approved" : "Blocked"}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}
