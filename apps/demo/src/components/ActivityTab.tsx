import { useState } from "react";
import {
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  FileCheck2,
  Sparkles,
  XCircle,
} from "lucide-react";
import { formatEur } from "../crypto/mandateCrypto";
import { friendlyReasonLabel, friendlyScopeLabel } from "../utils/describeMandate";
import { Explain } from "./Explain";
import { SealMark, SealTicketIllustration } from "./SealMark";
import { useUx } from "../context/UxContext";
import { ProvenanceBadge } from "./ProvenanceBadge";
import type {
  ChainVerificationResult,
  HashChainLedgerEntry,
} from "../types/mandate";

interface ActivityTabProps {
  ledger: HashChainLedgerEntry[];
  chainStatus: ChainVerificationResult;
  onStartStory: () => void;
  onOpenForensicLedger: () => void;
}

export function ActivityTab({
  ledger,
  chainStatus,
  onStartStory,
  onOpenForensicLedger,
}: ActivityTabProps) {
  const { mode, dataSpace } = useUx();
  const [filter, setFilter] = useState<"all" | "allowed" | "blocked">("all");
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const reversed = [...ledger].reverse();
  const allowedCount = ledger.filter((e) => e.receipt.payload.decision === "ALLOWED").length;
  const blockedCount = ledger.length - allowedCount;

  const filtered = reversed.filter((entry) => {
    if (filter === "allowed") return entry.receipt.payload.decision === "ALLOWED";
    if (filter === "blocked") return entry.receipt.payload.decision !== "ALLOWED";
    return true;
  });

  return (
    <div className="ux-activity">
      <div className="ux-page-header">
        <div>
          <span className="ux-eyebrow">Activity &amp; Receipts</span>
          <h1>Everything your AI tried to do</h1>
          <p className="ux-page-lead">
            Every approved action and every automatic block is saved in a{" "}
            <Explain term="receipt-history">tamper-proof history</Explain> so you always have proof.
          </p>
        </div>
        {mode === "expert" && (
          <button
            type="button"
            className="ux-btn-secondary"
            onClick={onOpenForensicLedger}
          >
            <FileCheck2 size={16} aria-hidden="true" />
            Open Forensic Ledger
          </button>
        )}
      </div>

      {/* Integrity Banner */}
      <div
        className={`ux-integrity-strip ${chainStatus.valid ? "valid" : "broken"}`}
        role="status"
        aria-live="polite"
      >
        <SealMark variant={chainStatus.valid ? "verified" : "broken"} size={20} />
        <div>
          <strong>
            {chainStatus.valid
              ? "All receipts verified, nothing has been altered"
              : "Warning: A receipt in this history was tampered with"}
          </strong>
          <p>
            {ledger.length === 0
              ? (dataSpace === "real" ? "No real activity yet. Create a real pass or verify a real AI agent request, scripted Practice examples never appear here." : "No practice activity yet. Try a scripted story to generate example receipts.")
              : `${ledger.length} sealed ${ledger.length === 1 ? "receipt" : "receipts"} (${allowedCount} approved, ${blockedCount} blocked).`}
          </p>
        </div>
      </div>

      {/* Filter Bar */}
      {ledger.length > 0 && (
        <div className="ux-filter-row" role="group" aria-label="Filter receipts">
          <button
            type="button"
            className={`ux-filter-chip ${filter === "all" ? "active" : ""}`}
            onClick={() => setFilter("all")}
          >
            All ({ledger.length})
          </button>
          <button
            type="button"
            className={`ux-filter-chip ${filter === "allowed" ? "active" : ""}`}
            onClick={() => setFilter("allowed")}
          >
            Approved ({allowedCount})
          </button>
          <button
            type="button"
            className={`ux-filter-chip ${filter === "blocked" ? "active" : ""}`}
            onClick={() => setFilter("blocked")}
          >
            Blocked ({blockedCount})
          </button>
        </div>
      )}

      {/* Empty State */}
      {ledger.length === 0 ? (
        <div className="ux-empty-card">
          <SealTicketIllustration variant={dataSpace === "practice" ? "practice" : "empty"} />
          <h2>No receipts yet</h2>
          <p>
            Your assistants have not presented a pass yet. Run a short scenario or verify a real request to see signed receipts land here.
          </p>
          <button type="button" className="ux-btn-primary" onClick={onStartStory}>
            <Sparkles size={16} aria-hidden="true" />
            Try your first story
            <ArrowRight size={16} aria-hidden="true" />
          </button>
        </div>
      ) : (
        <div className="ux-receipt-list">
          {filtered.map((entry) => {
            const p = entry.receipt.payload;
            const isAllowed = p.decision === "ALLOWED";
            const reason = friendlyReasonLabel(p.reason_code);
            const open = mode === "expert" || expandedId === p.receipt_id;

            return (
              <article
                key={p.receipt_id}
                className={`ux-receipt-card ${isAllowed ? "allowed" : "blocked"}`}
              >
                {(entry.dataSpace === "practice" || entry.provenance) && (
                  <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginBottom: 6 }}>
                    {entry.dataSpace === "practice" && <span className="studio-practice-chip">Practice · Example</span>}
                    {entry.provenance && <ProvenanceBadge provenance={entry.provenance} compact />}
                  </div>
                )}
                <div className="ux-receipt-main">
                  <div className={`ux-receipt-status-icon ${isAllowed ? "allowed" : "blocked"}`}>
                    {isAllowed ? (
                      <CheckCircle2 size={20} aria-hidden="true" />
                    ) : (
                      <XCircle size={20} aria-hidden="true" />
                    )}
                  </div>

                  <div className="ux-receipt-body">
                    <div className="ux-receipt-top">
                      <span className={`ux-status-badge ${isAllowed ? "allowed" : "blocked"}`}>
                        {reason.title}
                      </span>
                      <span className="ux-receipt-time">
                        {new Date(p.verified_at).toLocaleTimeString([], {
                          hour: "2-digit",
                          minute: "2-digit",
                          second: "2-digit",
                        })}
                      </span>
                    </div>

                    <h3 className="ux-receipt-title">
                      {friendlyScopeLabel(p.action_scope).replace(/^./, (c) => c.toUpperCase())} —{" "}
                      <strong>{formatEur(p.amount_cents)}</strong>
                    </h3>
                    <p className="ux-receipt-reason">{reason.explanation}</p>
                  </div>
                </div>

                {mode === "simple" && (
                  <button
                    type="button"
                    className="ux-details-toggle"
                    aria-expanded={open}
                    onClick={() =>
                      setExpandedId((prev) => (prev === p.receipt_id ? null : p.receipt_id))
                    }
                  >
                    <span>{open ? "Hide technical details" : "Show technical details"}</span>
                    {open ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
                  </button>
                )}

                {open && (
                  <div className="ux-receipt-tech">
                    <div className="ux-receipt-tech-grid">
                      <div>
                        <span>Receipt ID</span>
                        <code>{p.receipt_id}</code>
                      </div>
                      <div>
                        <span>Reason Code</span>
                        <code>{p.reason_code}</code>
                      </div>
                      <div>
                        <span>Chain Hash</span>
                        <code>{entry.entryHash.slice(0, 20)}…</code>
                      </div>
                      <div>
                        <span>Verified In</span>
                        <code>{p.total_duration_ms.toFixed(1)} ms</code>
                      </div>
                    </div>
                  </div>
                )}
              </article>
            );
          })}
        </div>
      )}
    </div>
  );
}
