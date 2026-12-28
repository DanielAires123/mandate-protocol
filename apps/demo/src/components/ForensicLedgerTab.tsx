import { useState } from "react";
import {
  FileCheck2,
  ShieldAlert,
  ShieldCheck,
  RotateCcw,
  Download,
  FileText,
  SearchCheck,
  Link2,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Sparkles,
} from "lucide-react";
import { formatEur } from "../crypto/mandateCrypto";
import {
  GENESIS_HASH,
  verifyStandaloneJson,
  type StandaloneVerifyResult,
} from "../crypto/studioCrypto";
import type {
  ChainVerificationResult,
  HashChainLedgerEntry,
  SignedMandate,
} from "../types/mandate";

interface ForensicLedgerTabProps {
  ledger: HashChainLedgerEntry[];
  chainStatus: ChainVerificationResult;
  isTampered: boolean;
  mandates: SignedMandate[];
  verifierPublicJwk?: JsonWebKey;
  onTamperEntry: () => void;
  onRestoreChain: () => void;
}

function triggerDownload(filename: string, content: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export function ForensicLedgerTab({
  ledger,
  chainStatus,
  isTampered,
  mandates,
  verifierPublicJwk,
  onTamperEntry,
  onRestoreChain,
}: ForensicLedgerTabProps) {
  const [selectedIndex, setSelectedIndex] = useState<number | null>(null);
  const [verifierInput, setVerifierInput] = useState("");
  const [verifyResult, setVerifyResult] = useState<StandaloneVerifyResult | null>(null);
  const [verifying, setVerifying] = useState(false);

  const headHash = ledger.length > 0 ? ledger[ledger.length - 1].entryHash : GENESIS_HASH;
  const allowCount = ledger.filter((e) => e.receipt.payload.decision === "ALLOWED").length;
  const blockCount = ledger.filter((e) => e.receipt.payload.decision === "BLOCKED").length;
  const selectedEntry = selectedIndex !== null ? ledger[selectedIndex] ?? null : null;

  const handleRunStandaloneVerify = async () => {
    if (!verifierInput.trim()) return;
    setVerifying(true);
    try {
      const res = await verifyStandaloneJson(verifierInput, verifierPublicJwk);
      setVerifyResult(res);
    } finally {
      setVerifying(false);
    }
  };

  const handleLoadLatestReceipt = () => {
    const latest = ledger[ledger.length - 1];
    if (!latest) return;
    setVerifierInput(JSON.stringify(latest.receipt, null, 2));
    setVerifyResult(null);
  };

  const handleLoadLatestMandate = () => {
    const latest = mandates[0];
    if (!latest) return;
    const publicObj = {
      payload: latest.payload,
      human_signature: latest.human_signature,
      ...(latest.webauthn_assertion ? { webauthn_assertion: latest.webauthn_assertion } : {}),
    };
    setVerifierInput(JSON.stringify(publicObj, null, 2));
    setVerifyResult(null);
  };

  const handleMutateByte = () => {
    if (!verifierInput.trim()) return;
    if (verifierInput.includes('"amount_cents":')) {
      setVerifierInput(verifierInput.replace(/"amount_cents":\s*(\d+)/, '"amount_cents": 999999'));
    } else if (verifierInput.includes('"max_spend_cents":')) {
      setVerifierInput(
        verifierInput.replace(/"max_spend_cents":\s*(\d+)/, '"max_spend_cents": 999999')
      );
    } else {
      setVerifierInput(verifierInput.replace(/"EUR"/, '"USD"'));
    }
    setVerifyResult(null);
  };

  const handleExportJson = () => {
    const bundle = {
      schema: "mandate-protocol/forensic-audit-bundle/v0.1.20",
      exported_at: new Date().toISOString(),
      chain_integrity: chainStatus,
      chain_head_hash: headHash,
      genesis_hash: GENESIS_HASH,
      summary: {
        total_receipts: ledger.length,
        allowed: allowCount,
        blocked: blockCount,
      },
      mandates_public: mandates.map((m) => ({
        payload: m.payload,
        human_signature: m.human_signature,
      })),
      hash_chained_ledger: ledger,
    };
    const stamp = new Date().toISOString().slice(0, 10);
    triggerDownload(
      `mandate-forensic-bundle-${stamp}.json`,
      JSON.stringify(bundle, null, 2),
      "application/json"
    );
  };

  const handleExportMarkdown = () => {
    const stamp = new Date().toISOString().slice(0, 10);
    const lines = [
      "# Mandate Protocol v0.1.20 — Forensic Audit & Chargeback Evidence Report",
      "",
      `- **Exported At:** ${new Date().toISOString()}`,
      `- **Chain Integrity Status:** ${chainStatus.valid ? "VERIFIED (INTACT)" : `TAMPER DETECTED AT ENTRY #${chainStatus.brokenIndex}`}`,
      `- **Chain Head SHA-256:** \`${headHash}\``,
      `- **Total Decisions:** ${ledger.length} (${allowCount} ALLOWED · ${blockCount} BLOCKED)`,
      "",
      "## Hash-Chained Execution Receipts",
      "",
      "| # | Timestamp | Source | Decision | Reason | Amount | Entry Hash (SHA-256) |",
      "|---|---|---|---|---|---:|---|",
      ...ledger.map(
        (e) =>
          `| ${e.index} | ${e.timestamp} | ${e.source} | ${e.receipt.payload.decision} | \`${e.receipt.payload.reason_code}\` | ${formatEur(e.receipt.payload.amount_cents)} | \`${e.entryHash.slice(0, 16)}…\` |`
      ),
      "",
      "## Cryptographic Proof Note",
      "",
      "Every receipt above is signed with ECDSA P-256 and chained via SHA-256 over canonical JSON (index, prevHash, receipt_payload, verifier_signature). Any post-hoc database alteration breaks both the hash chain and the ECDSA P-256 signature.",
    ];
    triggerDownload(`mandate-compliance-report-${stamp}.md`, lines.join("\n"), "text/markdown");
  };

  return (
    <div className="studio-section">
      <div className="hero-strip">
        <div>
          <div className="hero-eyebrow">
            <FileCheck2 size={13} />
            Tamper-Evident SHA-256 Receipt Chain · Chargeback &amp; Compliance Evidence
          </div>
          <h1>Forensic Receipt Ledger &amp; Standalone Verifier</h1>
          <p>
            Every ALLOW and DENY decision across Mandate Studio, Delegation DAG, and Red Team Lab is
            cryptographically sealed into a SHA-256 hash chain. Test live database tampering or
            export a verifiable compliance bundle.
          </p>
        </div>

        <div className="export-btn-group">
          <button
            type="button"
            className="btn-secondary"
            onClick={handleExportJson}
            disabled={ledger.length === 0}
          >
            <Download size={14} />
            Export Audit Bundle (.json)
          </button>
          <button
            type="button"
            className="btn-primary"
            onClick={handleExportMarkdown}
            disabled={ledger.length === 0}
          >
            <FileText size={14} />
            Export Compliance Report (.md)
          </button>
        </div>
      </div>

      <div className={`chain-status-bar ${chainStatus.valid ? "valid" : "tampered"}`}>
        <div className="chain-status-main">
          {chainStatus.valid ? (
            <ShieldCheck size={22} color="var(--status-allow-text)" />
          ) : (
            <ShieldAlert size={22} color="var(--status-block-text)" />
          )}
          <div>
            <div className="chain-status-title">
              {chainStatus.valid
                ? `CHAIN INTEGRITY VERIFIED · ${ledger.length} SEALED ENTRIES`
                : `TAMPER DETECTED AT ENTRY #${chainStatus.brokenIndex}`}
            </div>
            <div className="chain-status-sub">
              {chainStatus.reason} · Head{" "}
              <span className="mono">{headHash.slice(0, 20)}…</span>
            </div>
          </div>
        </div>

        <div className="chain-status-actions">
          <div className="chain-counters mono tabular">
            <span className="allow-count">{allowCount} ALLOW</span>
            <span className="block-count">{blockCount} DENY</span>
          </div>
          {!isTampered ? (
            <button
              type="button"
              className="btn-kill"
              onClick={onTamperEntry}
              disabled={ledger.length === 0}
            >
              <AlertTriangle size={14} />
              Tamper Entry #{ledger.length > 1 ? 1 : 0}
            </button>
          ) : (
            <button type="button" className="btn-primary" onClick={onRestoreChain}>
              <RotateCcw size={14} />
              Restore Valid Chain
            </button>
          )}
        </div>
      </div>

      <div className="panel" style={{ marginBottom: 20 }}>
        <div className="panel-header">
          <div className="panel-title-group">
            <Link2 size={16} color="var(--accent-cyan)" />
            <h2 className="panel-title">SHA-256 Hash-Chained Execution Receipts</h2>
          </div>
          <span className="mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>
            genesis: {GENESIS_HASH.slice(0, 12)}…
          </span>
        </div>
        <div className="panel-body">
          {ledger.length === 0 ? (
            <div className="empty-state">
              No execution receipts recorded yet. Trigger an action in{" "}
              <strong>Mandate Studio</strong>, <strong>Delegation DAG</strong>, or{" "}
              <strong>Red Team Lab</strong> to populate the tamper-evident hash chain.
            </div>
          ) : (
            <div className="ledger-list">
              {ledger.map((entry) => {
                const isBroken =
                  !chainStatus.valid &&
                  chainStatus.brokenIndex !== null &&
                  entry.index >= chainStatus.brokenIndex;
                const isExactTamper =
                  !chainStatus.valid && chainStatus.brokenIndex === entry.index;

                return (
                  <button
                    key={`${entry.index}-${entry.receipt.payload.receipt_id}`}
                    type="button"
                    className={`ledger-row ${isExactTamper ? "tampered" : isBroken ? "cascade-broken" : ""} ${
                      selectedIndex === entry.index ? "selected" : ""
                    }`}
                    onClick={() =>
                      setSelectedIndex((prev) => (prev === entry.index ? null : entry.index))
                    }
                  >
                    <div className="ledger-row-top">
                      <div className="ledger-idx mono">#{entry.index}</div>
                      <span
                        className={`scenario-tag ${
                          entry.receipt.payload.decision === "ALLOWED" ? "allow" : "block"
                        }`}
                      >
                        {entry.receipt.payload.decision} · {entry.receipt.payload.reason_code}
                      </span>
                      <span className="ledger-source mono">{entry.source}</span>
                      <span className="ledger-agent">{entry.receipt.payload.agent_name}</span>
                      <span className="ledger-amount mono tabular">
                        {formatEur(entry.receipt.payload.amount_cents)}
                      </span>
                    </div>
                    <div className="ledger-hashes mono">
                      <span>prev: {entry.prevHash.slice(0, 16)}…</span>
                      <span>→</span>
                      <span>hash: {entry.entryHash.slice(0, 16)}…</span>
                      {isExactTamper && (
                        <span className="tamper-badge">HASH MISMATCH · TAMPERED</span>
                      )}
                    </div>
                  </button>
                );
              })}
            </div>
          )}

          {selectedEntry && (
            <div className="json-box" style={{ marginTop: 14 }}>
              <div className="json-box-header">
                <span className="mono" style={{ fontSize: 12 }}>
                  Entry #{selectedEntry.index} · Receipt {selectedEntry.receipt.payload.receipt_id}
                </span>
                <button
                  type="button"
                  className="btn-ghost"
                  onClick={() => {
                    setVerifierInput(JSON.stringify(selectedEntry.receipt, null, 2));
                    setVerifyResult(null);
                  }}
                >
                  Load into Verifier ↓
                </button>
              </div>
              <pre className="json-pre">{JSON.stringify(selectedEntry, null, 2)}</pre>
            </div>
          )}
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          <div className="panel-title-group">
            <SearchCheck size={16} color="var(--accent-indigo-hover)" />
            <h2 className="panel-title">Standalone Browser Cryptographic Verifier</h2>
          </div>
          <div className="verifier-quick-btns">
            <button
              type="button"
              className="btn-ghost"
              onClick={handleLoadLatestMandate}
              disabled={mandates.length === 0}
            >
              Load Latest Mandate
            </button>
            <button
              type="button"
              className="btn-ghost"
              onClick={handleLoadLatestReceipt}
              disabled={ledger.length === 0}
            >
              Load Latest Receipt
            </button>
            <button
              type="button"
              className="btn-ghost"
              onClick={handleMutateByte}
              disabled={!verifierInput.trim()}
            >
              <Sparkles size={12} /> Mutate 1 Field
            </button>
          </div>
        </div>
        <div className="panel-body">
          <p className="muted-copy" style={{ marginBottom: 10 }}>
            Paste any <strong>Signed Mandate</strong>, <strong>Sub-Mandate</strong>, or{" "}
            <strong>Execution Receipt JSON</strong> below to cryptographically verify its ECDSA
            P-256 signature live using <span className="mono">crypto.subtle.verify</span>.
          </p>
          <textarea
            className="verifier-textarea mono"
            rows={8}
            placeholder='{ "payload": { ... }, "human_signature": "..." }'
            value={verifierInput}
            onChange={(e) => {
              setVerifierInput(e.target.value);
              setVerifyResult(null);
            }}
          />
          <div className="verifier-footer">
            <button
              type="button"
              className="btn-primary"
              onClick={handleRunStandaloneVerify}
              disabled={verifying || !verifierInput.trim()}
            >
              <ShieldCheck size={15} />
              {verifying ? "Verifying WebCrypto…" : "Verify ECDSA P-256 Signature"}
            </button>

            {verifyResult && (
              <div className={`verify-pill ${verifyResult.valid ? "valid" : "invalid"}`}>
                {verifyResult.valid ? (
                  <CheckCircle2 size={16} color="var(--status-allow-text)" />
                ) : (
                  <XCircle size={16} color="var(--status-block-text)" />
                )}
                <div>
                  <div className="mono" style={{ fontSize: 12, fontWeight: 600 }}>
                    {verifyResult.valid ? "SIGNATURE VALID" : "VERIFICATION FAILED"} ·{" "}
                    {verifyResult.artifactType} ({verifyResult.durationMs} ms)
                  </div>
                  <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                    {verifyResult.summary}
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
