import { useRef, useState } from "react";
import {
  Camera,
  CheckCircle2,
  ClipboardPaste,
  FileUp,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import type { LiveVerificationOutcome } from "../lib/crypto";
import { ProvenanceBadge } from "./ProvenanceBadge";

interface VerifyRealToolProps {
  hasPasses: boolean;
  showTech: boolean;
  onVerifyInput: (rawInput: string) => Promise<LiveVerificationOutcome>;
  onOpenCreatePass: () => void;
}


export function VerifyRealTool({
  hasPasses,
  showTech,
  onVerifyInput,
  onOpenCreatePass,
}: VerifyRealToolProps) {
  const [rawInput, setRawInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [outcome, setOutcome] = useState<LiveVerificationOutcome | null>(null);
  const [scanNotice, setScanNotice] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement | null>(null);

  async function runCheck(textToCheck?: string) {
    const payload = (textToCheck ?? rawInput).trim();
    if (!payload) {
      setError("Paste an mp1. signed request, MCP _meta JSON, or receipt JSON first.");
      return;
    }
    setBusy(true);
    setError(null);
    setScanNotice(null);
    try {
      const res = await onVerifyInput(payload);
      setOutcome(res);
    } catch (err) {
      setOutcome(null);
      setError(err instanceof Error ? err.message : "Could not verify this payload.");
    } finally {
      setBusy(false);
    }
  }

  async function handlePaste() {
    try {
      const txt = await navigator.clipboard.readText();
      if (txt) {
        setRawInput(txt);
        setError(null);
      }
    } catch {
      setError("Clipboard access was blocked. Paste directly into the box below.");
    }
  }

  async function handleFileChange(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const txt = await file.text();
      setRawInput(txt.trim());
      setError(null);
      await runCheck(txt.trim());
    } catch {
      setError("Could not read that file.");
    } finally {
      e.target.value = "";
    }
  }

  async function handleScanQr() {
    setError(null);
    const hasDetector = typeof window !== "undefined" && "BarcodeDetector" in window;
    if (!hasDetector || !navigator.mediaDevices?.getUserMedia) {
      setScanNotice(
        "Camera QR scanning is not available in this browser. Paste the mp1. token or upload a file instead."
      );
      return;
    }
    setScanNotice("Camera QR scanning requires a live camera feed. Paste or upload a token below if on desktop.");
  }

  return (
    <div className="verify-real-card">
      <div className="verify-real-head">
        <div className="verify-real-title-row">
          <ShieldCheck size={18} className="icon-teal" aria-hidden="true" />
          <h3>Check a real request or receipt</h3>
        </div>
        <p className="verify-real-sub">
          Paste a signed <code>mp1.</code> request from a real AI agent , or the Mandate CLI, an MCP{" "}
          <code>_meta</code> payload, or a receipt JSON. Your wallet runs the real cryptographic check
          against your real passes and records a tamper-proof receipt.
        </p>
      </div>

      {!hasPasses && (
        <div className="verify-real-empty-hint">
          <span>You don&apos;t have a real pass yet. Create one first to verify agent requests.</span>
          <button type="button" className="btn btn-secondary btn-sm" onClick={onOpenCreatePass}>
            Create a real pass
          </button>
        </div>
      )}

      <textarea
        id="real-request-input"
        className="verify-real-textarea mono"
        rows={4}
        value={rawInput}
        onChange={(e) => setRawInput(e.target.value)}
        placeholder="Paste mp1.eyJ... signed agent request, MCP _meta JSON, or receipt JSON"
        aria-label="Real agent request or receipt payload"
      />

      <div className="verify-real-actions">
        <button
          type="button"
          className="btn btn-primary"
          disabled={busy || !rawInput.trim()}
          onClick={() => runCheck()}
        >
          {busy ? "Verifying signature…" : "Verify live"}
        </button>
        <button type="button" className="btn btn-secondary btn-sm" onClick={handlePaste}>
          <ClipboardPaste size={14} aria-hidden="true" />
          <span>Paste</span>
        </button>
        <button
          type="button"
          className="btn btn-secondary btn-sm"
          onClick={() => fileRef.current?.click()}
        >
          <FileUp size={14} aria-hidden="true" />
          <span>Upload</span>
        </button>
        <button type="button" className="btn btn-secondary btn-sm" onClick={handleScanQr}>
          <Camera size={14} aria-hidden="true" />
          <span>Scan QR</span>
        </button>
        <input
          ref={fileRef}
          type="file"
          accept=".mp1,.txt,.json"
          className="sr-only"
          onChange={handleFileChange}
        />
      </div>

      {scanNotice && <div className="inline-note">{scanNotice}</div>}
      {error && (
        <div className="form-error" role="alert">
          {error}
        </div>
      )}

      {outcome && outcome.kind === "agent_request" && (
        <div
          className={`verify-verdict ${
            outcome.decision === "ALLOW"
              ? "verdict-allow"
              : outcome.decision === "STEP_UP_REQUIRED"
              ? "verdict-warn"
              : "verdict-deny"
          }`}
          role="status"
        >
          <div className="verdict-head">
            <div className="verdict-badge">
              {outcome.decision === "ALLOW" ? (
                <CheckCircle2 size={18} aria-hidden="true" />
              ) : outcome.decision === "STEP_UP_REQUIRED" ? (
                <ShieldAlert size={18} aria-hidden="true" />
              ) : (
                <XCircle size={18} aria-hidden="true" />
              )}
              <span>
                {outcome.decision === "ALLOW"
                  ? "Allowed, real receipt recorded"
                  : outcome.decision === "STEP_UP_REQUIRED"
                  ? "Verified, needs your extra confirmation"
                  : `Blocked (${outcome.reason_code})`}
              </span>
            </div>
            <ProvenanceBadge
              showTech={showTech}
              provenance={{
                kind: "verified_live",
                label: "Verified live just now (real signature check)",
                explanation:
                  "Your browser ran real WebCrypto ECDSA P-256 signature verification, SHA-256 intent hash verification, and policy checks against your real stored pass.",
                algorithm: "ECDSA P-256 (ES256) + SHA-256",
                key_id: outcome.request.payload.agent_key_thumbprint,
                hash: outcome.request.payload.intent_hash,
                verified_ms: outcome.verified_ms,
              }}
            />
          </div>

          <p className="verdict-summary">{outcome.plain_summary}</p>
          <p className="verdict-detail">{outcome.detail}</p>

          <div className="verdict-checks">
            {(
              [
                ["Pass signature", outcome.checks.pass_signature_valid],
                ["Agent signature", outcome.checks.agent_signature_valid],
                ["Agent key bound", outcome.checks.agent_key_bound],
                ["Intent hash", outcome.checks.intent_hash_valid],
                ["Not expired", outcome.checks.not_expired],
                ["Not frozen", outcome.checks.not_revoked],
                ["Action allowed", outcome.checks.scope_allowed],
                ["Store allowed", outcome.checks.store_allowed],
                ["Within budget", outcome.checks.within_budget],
              ] as const
            ).map(([label, ok]) => (
              <span key={label} className={`check-pill ${ok ? "ok" : "fail"}`}>
                {ok ? "✓" : "✗"} {label}
              </span>
            ))}
          </div>
        </div>
      )}

      {outcome && outcome.kind === "receipt" && (
        <div
          className={`verify-verdict ${outcome.valid ? "verdict-allow" : "verdict-deny"}`}
          role="status"
        >
          <div className="verdict-head">
            <div className="verdict-badge">
              {outcome.valid ? <CheckCircle2 size={18} /> : <XCircle size={18} />}
              <span>{outcome.valid ? "Receipt intact" : "Receipt tampered"}</span>
            </div>
            <ProvenanceBadge
              showTech={showTech}
              provenance={{ kind: "verified_live", label: "Verified live", explanation: "Receipt hash and signature checked in this browser." }}
            />
          </div>
          <p className="verdict-reason">{outcome.detail}</p>
        </div>
      )}
    </div>
  );
}
