import { useEffect, useMemo, useState } from "react";
import { Check, ChevronDown, ChevronUp, Copy, EyeOff, QrCode, X } from "lucide-react";
import {
  buildPublicSnapshot,
  encodeCompactQrToken,
  encodeMandateToken,
} from "../lib/crypto";
import { triggerHaptic } from "../lib/haptics";
import { encodeQr } from "../lib/qr";
import type { WalletPass } from "../lib/types";
import { GlossaryPopover } from "./GlossaryPopover";
import { SheetModal } from "./SheetModal";

interface SharePassSheetProps {
  pass: WalletPass;
  showTechByDefault: boolean;
  onClose: () => void;
}

export function SharePassSheet({
  pass,
  showTechByDefault,
  onClose,
}: SharePassSheetProps) {
  const [format, setFormat] = useState<"token" | "json">("token");
  const [copied, setCopied] = useState(false);
  const [showTech, setShowTech] = useState(showTechByDefault);

  useEffect(() => {
    setShowTech(showTechByDefault);
  }, [showTechByDefault]);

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

  const activeCopyText = showTech && format === "json" ? jsonText : fullToken;

  async function handleCopy() {
    triggerHaptic("light");
    try {
      await navigator.clipboard.writeText(activeCopyText);
      triggerHaptic("success");
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  }

  const quiet = 4;
  const viewSize = qr.size + quiet * 2;

  return (
    <SheetModal label={`Share pass to ${pass.payload.agent_name}`} onClose={onClose}>
      <div className="sheet-header">
        <div>
          <h2 className="sheet-title">Share with {pass.payload.agent_name}</h2>
          <p className="sheet-sub">
            Scan this code with your assistant, or tap Copy pass code below
          </p>
        </div>
        <button type="button" className="icon-btn" onClick={onClose} aria-label="Close">
          <X size={20} />
        </button>
      </div>

      <div className="qr-stage">
        <div className="qr-frame" role="img" aria-label={`QR code for ${pass.payload.agent_name} pass`}>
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
          <QrCode size={15} aria-hidden="true" />
          <span>Safe to share — only carries the rules you approved</span>
        </div>
      </div>

      <button type="button" className="btn-primary btn-lg" onClick={handleCopy}>
        {copied ? <Check size={19} aria-hidden="true" /> : <Copy size={19} aria-hidden="true" />}
        <span>
          {copied
            ? "Pass code copied"
            : showTech && format === "json"
              ? "Copy technical JSON"
              : "Copy pass code"}
        </span>
      </button>

      <div className="privacy-footnote">
        <EyeOff size={16} aria-hidden="true" />
        <span>
          Your secret signing key stays locked on this phone and is never shared.{" "}
          <GlossaryPopover termKey="deviceKey" />
        </span>
      </div>

      <div className="tech-section">
        <button
          type="button"
          className="tech-toggle"
          aria-expanded={showTech}
          onClick={() => setShowTech((v) => !v)}
        >
          <span>{showTech ? "Hide technical details" : "Show technical details"}</span>
          {showTech ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
        </button>

        {showTech && (
          <div className="tech-panel">
            <div className="tech-meta mono">
              Pass ID: {pass.payload.mandate_id} · QR v{qr.version} (ECC-M)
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
          </div>
        )}
      </div>
    </SheetModal>
  );
}
