import { useEffect, useState } from "react";
import {
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  FileCheck2,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { verifyReceiptChain, type ChainVerificationResult } from "../lib/crypto";
import { formatMoneyExact } from "../lib/describe";
import { triggerHaptic } from "../lib/haptics";
import type { DataSpace, ReceiptEntry } from "../lib/types";
import { ProvenanceBadge } from "./ProvenanceBadge";
import { GlossaryPopover } from "./GlossaryPopover";

interface ActivityTabProps {
  receipts: ReceiptEntry[];
  dataSpace: DataSpace;
  showTechByDefault: boolean;
}

export function ActivityTab({ receipts, dataSpace, showTechByDefault }: ActivityTabProps) {
  const [verification, setVerification] = useState<ChainVerificationResult | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});

  useEffect(() => {
    if (showTechByDefault) {
      const next: Record<string, boolean> = {};
      for (const r of receipts) next[r.receipt_id] = true;
      setExpandedIds(next);
    } else {
      setExpandedIds({});
    }
  }, [showTechByDefault, receipts]);

  async function handleVerify() {
    triggerHaptic("light");
    setVerifying(true);
    try {
      const result = await verifyReceiptChain(receipts);
      setVerification(result);
      triggerHaptic(result.valid ? "success" : "error");
    } finally {
      setVerifying(false);
    }
  }

  function toggleRow(id: string) {
    setExpandedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  }

  const ordered = [...receipts].sort((a, b) => b.index - a.index);

  return (
    <section className="tab-section">
      <div className="section-head">
        <div>
          <h2 className="section-title">Activity</h2>
          <p className="section-sub">
            Tamper-proof history <GlossaryPopover termKey="history" />
          </p>
        </div>
        <button
          type="button"
          className="btn-pill-accent"
          onClick={handleVerify}
          disabled={verifying}
        >
          <FileCheck2 size={15} aria-hidden="true" />
          <span>{verifying ? "Checking…" : "Check history"}</span>
        </button>
      </div>

      {verification && (
        <div
          className={`verify-banner ${verification.valid ? "verify-ok" : "verify-bad"}`}
          role="status"
        >
          {verification.valid ? (
            <ShieldCheck size={20} aria-hidden="true" />
          ) : (
            <ShieldAlert size={20} aria-hidden="true" />
          )}
          <div>
            <div className="verify-title">
              {verification.valid ? "Your history is intact" : "History check found a problem"}
            </div>
            <p className="verify-msg">
              {verification.valid
                ? `All ${receipts.length} saved record${receipts.length === 1 ? "" : "s"} match with no tampering.`
                : verification.message}
            </p>
          </div>
        </div>
      )}

      {ordered.length === 0 ? (
        <div className="empty-card">
          <div className="empty-icon" aria-hidden="true">
            <ShieldCheck size={26} />
          </div>
          <h3>{dataSpace === "real" ? "No real activity yet" : "No practice activity yet"}</h3>
          <p>
            {dataSpace === "real" ? "Only your real pass actions and live-verified AI agent requests appear here, never scripted examples." : "Try a scripted example in Practice Requests to see how tamper-proof receipts work."}
          </p>
        </div>
      ) : (
        <div className="receipt-list">
          {ordered.map((r) => {
            const isOpen = Boolean(expandedIds[r.receipt_id]);
            const isBroken = verification?.brokenIndices.includes(r.index) ?? false;
            const timeLabel = new Date(r.timestamp).toLocaleTimeString([], {
              hour: "2-digit",
              minute: "2-digit",
            });
            return (
              <article
                key={r.receipt_id}
                className={`receipt-card ${isBroken ? "receipt-tampered" : ""}`}
              >
                <div className="receipt-main">
                  <div
                    className={`receipt-icon ${
                      r.decision === "ALLOW" ? "icon-ok" : "icon-danger"
                    }`}
                    aria-hidden="true"
                  >
                    {r.decision === "ALLOW" ? (
                      <CheckCircle2 size={18} />
                    ) : (
                      <ShieldAlert size={18} />
                    )}
                  </div>
                  <div className="receipt-copy">
                    <div className="receipt-top-line">
                      <span className="receipt-summary">{r.plain_summary}</span>
                      <span className="receipt-amt tabular">
                        {formatMoneyExact(r.amount_cents, r.currency)}
                      </span>
                    </div>
                    <div className="receipt-detail">{r.detail}</div>
                    <div className="receipt-meta">
                      {r.data_space === "practice" && (
                        <span className="practice-item-chip">Practice</span>
                      )}
                      {r.provenance && (
                        <ProvenanceBadge provenance={r.provenance} showTech={isOpen || showTechByDefault} compact />
                      )}
                      <span
                        className={`receipt-verdict-pill ${
                          r.decision === "ALLOW" ? "pill-ok" : "pill-deny"
                        }`}
                      >
                        {r.decision === "ALLOW" ? "Allowed" : "Blocked"}
                      </span>
                      <span>{r.agent_name}</span>
                      <span>·</span>
                      <span>{timeLabel}</span>
                      {r.step_up_used && (
                        <>
                          <span>·</span>
                          <span className="stepup-tag">Extra Face ID check</span>
                        </>
                      )}
                    </div>
                  </div>
                </div>

                <button
                  type="button"
                  className="tech-toggle"
                  aria-expanded={isOpen}
                  onClick={() => toggleRow(r.receipt_id)}
                >
                  <span>{isOpen ? "Hide technical details" : "Show technical details"}</span>
                  {isOpen ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
                </button>

                {isOpen && (
                  <div className="tech-drawer mono">
                    <div>
                      <span className="tech-k">Receipt ID:</span> {r.receipt_id}
                    </div>
                    <div>
                      <span className="tech-k">Decision:</span> {r.decision} ({r.reason_code})
                    </div>
                    <div>
                      <span className="tech-k">Prev hash:</span> {r.prev_hash}
                    </div>
                    <div>
                      <span className="tech-k">Entry hash:</span> {r.entry_hash}
                    </div>
                    {r.human_signature && (
                      <div>
                        <span className="tech-k">Signature:</span> {r.human_signature.slice(0, 48)}…
                      </div>
                    )}
                  </div>
                )}
              </article>
            );
          })}
        </div>
      )}
    </section>
  );
}
