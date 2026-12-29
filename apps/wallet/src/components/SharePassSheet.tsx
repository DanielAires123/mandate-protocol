import { useMemo, useState } from "react";
import { Check, Copy, EyeOff, QrCode, X } from "lucide-react";
import {
  buildPublicSnapshot,
  encodeCompactQrToken,
  encodeMandateToken,
} from "../lib/crypto";
import { encodeQr } from "../lib/qr";
import type { WalletPass } from "../lib/types";

interface SharePassSheetProps {
  pass: WalletPass;
  onClose: () => void;
}

export function SharePassSheet({ pass, onClose }: SharePassSheetProps) {
  const [format, setFormat] = useState<"token" | "json">("token");
  const [copied, setCopied] = useState(false);

  const compactQrToken = useMemo(() => encodeCompactQrToken(pass), [pass]);
  const fullToken = useMemo(() => encodeMandateToken(pass), [pass]);
  const jsonText = useMemo(
    () => JSON.stringify(buildPublicSnapshot(pass), null, 2),
    [pass]
  );

  const qr = useMemo(() => {
    try {
      return encodeQr(compactQrToken);
    } catch {
      return encodeQr(pass.payload.mandate_id);
    }
  }, [compactQrToken, pass.payload.mandate_id]);

  const activeCopyText = format === "token" ? fullToken : jsonText;

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(activeCopyText);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  }

  const quiet = 4;
  const viewSize = qr.size + quiet * 2;

  return (
    <div className="sheet-backdrop" role="dialog" aria-modal="true" aria-label="Share pass">
      <div className="sheet-panel">
        <div className="sheet-handle" />
        <div className="sheet-header">
          <div>
            <h2 className="sheet-title">Share to {pass.payload.agent_name}</h2>
            <p className="sheet-sub">Scan QR or paste token into your AI assistant</p>
          </div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Close">
            <X size={20} />
          </button>
        </div>

        <div className="qr-stage">
          <div className="qr-frame" aria-label="Mandate QR code">
            <svg
              viewBox={`0 0 ${viewSize} ${viewSize}`}
              className="qr-svg"
              shapeRendering="crispEdges"
            >
              <rect width={viewSize} height={viewSize} fill="#ffffff" />
              {qr.modules.map((row, r) =>
                row.map((dark, c) =>
                  dark ? (
                    <rect
                      key={`${r}-${c}`}
                      x={c + quiet}
                      y={r + quiet}
                      width={1}
                      height={1}
                      fill="#07080d"
                    />
                  ) : null
                )
              )}
            </svg>
          </div>
          <div className="qr-caption">
            <QrCode size={13} />
            <span>
              Public mandate · QR v{qr.version} (ECC-M) · ID {pass.payload.mandate_id}
            </span>
          </div>
        </div>

        <div className="segment-control">
          <button
            type="button"
            className={format === "token" ? "active" : ""}
            onClick={() => setFormat("token")}
          >
            mp1. Token
          </button>
          <button
            type="button"
            className={format === "json" ? "active" : ""}
            onClick={() => setFormat("json")}
          >
            Public JSON
          </button>
        </div>

        <pre className="token-box mono">
          {format === "token"
            ? `${fullToken.slice(0, 180)}… (${fullToken.length} chars)`
            : jsonText.slice(0, 380) + "\n…"}
        </pre>

        <div className="privacy-footnote">
          <EyeOff size={14} />
          <span>Public pass only. Your private signing key never leaves this device.</span>
        </div>

        <button type="button" className="btn-primary btn-lg" onClick={handleCopy}>
          {copied ? <Check size={18} /> : <Copy size={18} />}
          <span>{copied ? "Copied to clipboard" : format === "token" ? "Copy mp1. token" : "Copy public JSON"}</span>
        </button>
      </div>
    </div>
  );
}
