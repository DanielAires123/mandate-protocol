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
import { triggerHaptic } from "../lib/haptics";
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
    triggerHaptic("light");
    setPickerOpen(false);
    await onSimulateDemo(scenario);
  }

  return (
    <section className="tab-section">
      <div className="section-head">
        <div>
          <h2 className="section-title">Requests</h2>
          <p className="section-sub">Check what your assistants want to buy</p>
        </div>
        <button
          type="button"
          className="btn-pill-accent"
          onClick={() => setPickerOpen((o) => !o)}
          disabled={passes.length === 0}
        >
          <Sparkles size={15} aria-hidden="true" />
          <span>Try an example</span>
        </button>
      </div>

      {pickerOpen && (
        <div className="demo-picker-card">
          <div className="demo-picker-title">Pick an example to see how your wallet reacts</div>
          <button
            type="button"
            className="demo-option"
            onClick={() => triggerScenario("normal")}
          >
            <div className="demo-icon icon-ok" aria-hidden="true">
              <Plane size={18} />
            </div>
            <div className="demo-copy">
              <div className="demo-name">Book a €65 flight</div>
              <div className="demo-desc">Skyline Air · Fits inside your pass limit</div>
            </div>
            <ChevronRight size={17} aria-hidden="true" />
          </button>

          <button
            type="button"
            className="demo-option"
            onClick={() => triggerScenario("step_up")}
          >
            <div className="demo-icon icon-warn" aria-hidden="true">
              <Fingerprint size={18} />
            </div>
            <div className="demo-copy">
              <div className="demo-name">€110 hotel — needs your OK</div>
              <div className="demo-desc">EuroStays · Asks for an extra Face ID check</div>
            </div>
            <ChevronRight size={17} aria-hidden="true" />
          </button>

          <button
            type="button"
            className="demo-option"
            onClick={() => triggerScenario("scam")}
          >
            <div className="demo-icon icon-danger" aria-hidden="true">
              <ShieldAlert size={18} />
            </div>
            <div className="demo-copy">
              <div className="demo-name">€9,999 fake wire scam</div>
              <div className="demo-desc">Offshore Wire Express · Blocked automatically</div>
            </div>
            <ChevronRight size={17} aria-hidden="true" />
          </button>
        </div>
      )}

      {pending.length === 0 ? (
        <div className="empty-card">
          <div className="empty-icon" aria-hidden="true">
            <Bell size={26} />
          </div>
          <h3>All caught up</h3>
          <p>
            {passes.length === 0
              ? "Give an assistant permission first, then try a sample request here."
              : "Tap “Try an example” above to test a normal flight, an extra Face ID check, or an automatic scam block."}
          </p>
          {passes.length > 0 && !pickerOpen && (
            <button
              type="button"
              className="btn-primary"
              onClick={() => setPickerOpen(true)}
            >
              <Sparkles size={17} aria-hidden="true" />
              <span>Try an example</span>
            </button>
          )}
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
                      <AlertTriangle size={13} aria-hidden="true" />
                      Blocked
                    </span>
                  ) : stepUp ? (
                    <span className="req-tag tag-warn">
                      <Fingerprint size={13} aria-hidden="true" />
                      Needs your OK
                    </span>
                  ) : (
                    <span className="req-tag tag-ok">
                      <CheckCircle2 size={13} aria-hidden="true" />
                      Allowed
                    </span>
                  )}
                  <span className="req-cta">
                    Open <ChevronRight size={15} aria-hidden="true" />
                  </span>
                </div>
              </button>
            );
          })}
        </div>
      )}

      {resolved.length > 0 && (
        <div className="resolved-block">
          <h3 className="sub-heading">Handled recently</h3>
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
                  {req.status === "approved" ? "Allowed" : "Blocked"}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}
