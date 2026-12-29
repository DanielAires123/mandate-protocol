import { useRef, useState } from "react";
import {
  BookOpen,
  Camera,
  CheckCircle2,
  ClipboardPaste,
  FileUp,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import type { SignedMandate } from "../types/mandate";
import {
  verifyRealExternalPayloadInStudio,
  type StudioLiveVerifyResult,
  type WalletPwaPass,
} from "../utils/walletIdbBridge";
import { ProvenanceBadge } from "./ProvenanceBadge";

interface StudioVerifyRealPanelProps {
  realMandates: SignedMandate[];
  walletPasses: WalletPwaPass[];
  onVerifiedResult: (result: StudioLiveVerifyResult) => void;
}

const QUICKSTART_URL =
  "https://github.com/DanielAires123/mandate-protocol/blob/main/docs/REAL_AGENT_QUICKSTART.md";

export function StudioVerifyRealPanel({
  realMandates,
  walletPasses,
  onVerifiedResult,
}: StudioVerifyRealPanelProps) {
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [scanNote, setScanNote] = useState<string | null>(null);
  const [result, setResult] = useState<StudioLiveVerifyResult | null>(null);
  const fileRef = useRef<HTMLInputElement | null>(null);

  async function runVerify(raw?: string) {
    const text = (raw ?? input).trim();
    if (!text) {
      setError("Paste an mp1. signed agent request, MCP _meta JSON, or receipt JSON first.");
      return;
    }
    setBusy(true);
    setError(null);
    setScanNote(null);
    try {
      const res = await verifyRealExternalPayloadInStudio(text, realMandates, walletPasses);
      setResult(res);
      onVerifiedResult(res);
    } catch (err) {
      setResult(null);
      setError(err instanceof Error ? err.message : "Could not verify payload.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card studio-verify-real-card">
      <div className="studio-verify-head">
        <div>
          <h3>
            <ShieldCheck size={18} style={{ verticalAlign: -3, marginRight: 6 }} />
            Check a real request or receipt
          </h3>
          <p className="muted-copy">
            Paste or upload a real <code>mp1.</code> request signed by an AI agent or{" "}
            <code>mandate agent request</code>, an MCP <code>_meta</code> payload, or a receipt JSON.
            Verified live against your real passes , including passes synced from Mandate Wallet on this device.
          </p>
        </div>
        <a
          href={QUICKSTART_URL}
          target="_blank"
          rel="noopener noreferrer"
          className="btn-secondary btn-sm"
        >
          <BookOpen size={14} /> Connect a real AI agent
        </a>
      </div>

      <textarea
        className="studio-verify-textarea mono"
        rows={4}
        value={input}
        onChange={(e) => setInput(e.target.value)}
        placeholder="Paste mp1.eyJ... signed agent request, MCP _meta JSON, or receipt JSON"
        aria-label="Real request or receipt payload"
      />

      <div className="studio-verify-actions">
        <button
          type="button"
          className="btn-secondary"
          disabled={busy || !input.trim()}
          onClick={() => void runVerify()}
        >
          {busy ? "Verifying live…" : "Verify live"}
        </button>
        <button
          type="button"
          className="btn-secondary btn-sm"
          onClick={async () => {
            try {
              const t = await navigator.clipboard.readText();
              if (t) setInput(t);
            } catch {
              setError("Clipboard blocked, paste directly into the box.");
            }
          }}
        >
          <ClipboardPaste size={14} /> Paste
        </button>
        <button
          type="button"
          className="btn-secondary btn-sm"
          onClick={() => fileRef.current?.click()}
        >
          <FileUp size={14} /> Upload file
        </button>
        <button
          type="button"
          className="btn-secondary btn-sm"
          onClick={() => {
            const hasDetector = typeof window !== "undefined" && "BarcodeDetector" in window;
            setScanNote(
              hasDetector
                ? "Camera QR scanning needs an active camera feed. Paste or upload a token below on desktop."
                : "Camera QR scanning is not available in this browser, paste the mp1. token or upload a file."
            );
          }}
        >
          <Camera size={14} /> Scan QR
        </button>
        <input
          ref={fileRef}
          type="file"
          accept=".mp1,.txt,.json"
          style={{ display: "none" }}
          onChange={async (e) => {
            const f = e.target.files?.[0];
            if (!f) return;
            const txt = (await f.text()).trim();
            setInput(txt);
            e.target.value = "";
            await runVerify(txt);
          }}
        />
      </div>

      {scanNote && <p className="muted-copy" style={{ marginTop: 8 }}>{scanNote}</p>}
      {error && (
        <div className="studio-verify-error" role="alert">
          {error}
        </div>
      )}

      {result && (
        <div
          className={`studio-verdict-box ${
            result.decision === "ALLOW"
              ? "ok"
              : result.decision === "STEP_UP_REQUIRED"
              ? "warn"
              : "deny"
          }`}
          role="status"
        >
          <div className="studio-verdict-top">
            <div className="studio-verdict-title">
              {result.decision === "ALLOW" ? (
                <CheckCircle2 size={18} />
              ) : result.decision === "STEP_UP_REQUIRED" ? (
                <ShieldAlert size={18} />
              ) : (
                <XCircle size={18} />
              )}
              <span>
                {result.decision === "ALLOW"
                  ? "Verified & Allowed"
                  : result.decision === "STEP_UP_REQUIRED"
                  ? "Verified. Step-Up Required"
                  : `Blocked (${result.reason_code})`}
              </span>
            </div>
            <ProvenanceBadge
              provenance={{
                kind: "verified_live",
                label: "Verified live just now (real signature check)",
                explanation:
                  "Ran real WebCrypto ECDSA P-256 signature verification, SHA-256 intent hash check, and policy checks in your browser.",
                algorithm: "ECDSA P-256 (ES256) + SHA-256",
                key_id: result.agent_key_thumbprint,
                hash: result.intent_hash,
                verified_ms: result.verified_ms,
              }}
            />
          </div>
          <p className="studio-verdict-summary">{result.plain_summary}</p>
          <p className="studio-verdict-detail">{result.detail}</p>
          <div className="studio-verdict-checks">
            {Object.entries(result.checks).map(([k, ok]) => (
              <span key={k} className={`studio-check-pill ${ok ? "ok" : "fail"}`}>
                {ok ? "✓" : "✗"} {k.replace(/_/g, " ")}
              </span>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
