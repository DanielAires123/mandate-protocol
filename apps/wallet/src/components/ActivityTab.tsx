import { useState } from "react";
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
import type { ReceiptEntry } from "../lib/types";

interface ActivityTabProps {
  receipts: ReceiptEntry[];
}

export function ActivityTab({ receipts }: ActivityTabProps) {
  const [verification, setVerification] = useState<ChainVerificationResult | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [expandedId, setExpandedId] = useState<string | null>(null);

  async function handleVerify() {
    setVerifying(true);
    try {
      const result = await verifyReceiptChain(receipts);
      setVerification(result);
    } finally {
      setVerifying(false);
    }
  }

  const ordered = [...receipts].sort((a, b) => b.index - a.index);

  return (
    <section className="tab-section">
      <div className="section-head">
        <div>
          <h2 className="section-title">Activity</h2>
          <p className="section-sub">Tamper-proof SHA-256 receipt chain</p>
        </div>
        <button
          type="button"
          className="btn-pill-accent"
          onClick={handleVerify}
          disabled={verifying}
        >
          <FileCheck2 size={14} />
          <span>{verifying ? "Checking…" : "Verify receipts"}</span>
        </button>
      </div>

      {verification && (
        <div
          className={`verify-banner ${verification.valid ? "verify-ok" : "verify-bad"}`}
          role="status"
        >
          {verification.valid ? <ShieldCheck size={18} /> : <ShieldAlert size={18} />}
          <div>
            <div className="verify-title">
              {verification.valid ? "Receipt chain verified" : "Chain tampering detected"}
            </div>
            <p className="verify-msg">{verification.message}</p>
          </div>
        </div>
      )}

      {ordered.length === 0 ? (
        <div className="empty-card">
          <div className="empty-icon">
            <ShieldCheck size={24} />
          </div>
          <h3>No receipts yet</h3>
          <p>
            Every approved charge, blocked scam, and pass update leaves a hash-chained
            receipt you can verify anytime.
          </p>
        </div>
      ) : (
        <div className="receipt-list">
          {ordered.map((r) => {
            const isOpen = expandedId === r.receipt_id;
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
                  >
                    {r.decision === "ALLOW" ? (
                      <CheckCircle2 size={17} />
                    ) : (
                      <ShieldAlert size={17} />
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
                      <span>#{r.index}</span>
                      <span>·</span>
                      <span>{r.agent_name}</span>
                      <span>·</span>
                      <span>{timeLabel}</span>
                      {r.step_up_used && (
                        <>
                          <span>·</span>
                          <span className="stepup-tag">Passkey step-up</span>
                        </>
                      )}
                    </div>
                  </div>
                </div>

                <button
                  type="button"
                  className="tech-toggle"
                  onClick={() => setExpandedId(isOpen ? null : r.receipt_id)}
                >
                  <span>Technical details</span>
                  {isOpen ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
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
