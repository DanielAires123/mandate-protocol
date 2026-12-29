import { useState } from "react";
import { CheckCircle2, Fingerprint, FlaskConical, Info, KeyRound, Smartphone, X } from "lucide-react";
import { useUx } from "../context/UxContext";
import type { ProvenanceInfo } from "../utils/walletIdbBridge";

interface ProvenanceBadgeProps {
  provenance: ProvenanceInfo;
  compact?: boolean;
}

export function ProvenanceBadge({ provenance, compact = false }: ProvenanceBadgeProps) {
  const { mode } = useUx();
  const [open, setOpen] = useState(false);

  const tone =
    provenance.kind === "verified_live" || provenance.kind === "passkey_signed" || provenance.kind === "wallet_sync"
      ? "studio-prov-real"
      : provenance.kind === "local_key_fallback"
      ? "studio-prov-fallback"
      : "studio-prov-practice";

  const Icon =
    provenance.kind === "verified_live"
      ? CheckCircle2
      : provenance.kind === "passkey_signed"
      ? Fingerprint
      : provenance.kind === "wallet_sync"
      ? Smartphone
      : provenance.kind === "local_key_fallback"
      ? KeyRound
      : FlaskConical;

  return (
    <span className="studio-prov-wrap">
      <button
        type="button"
        className={`studio-prov-chip ${tone} ${compact ? "compact" : ""}`}
        onClick={(e) => {
          e.stopPropagation();
          setOpen((v) => !v);
        }}
        aria-expanded={open}
      >
        <Icon size={12} aria-hidden="true" />
        <span>{provenance.label}</span>
        <Info size={11} style={{ opacity: 0.7 }} aria-hidden="true" />
      </button>

      {open && (
        <div
          className="studio-prov-popover"
          role="dialog"
          aria-label="Provenance explanation"
          onClick={(e) => e.stopPropagation()}
        >
          <div className="studio-prov-head">
            <strong>{provenance.label}</strong>
            <button
              type="button"
              className="studio-prov-close"
              onClick={() => setOpen(false)}
              aria-label="Close"
            >
              <X size={13} />
            </button>
          </div>
          <p>{provenance.explanation}</p>
          {(mode === "expert" || provenance.algorithm || provenance.key_id || provenance.hash) && (
            <div className="studio-prov-evidence">
              {provenance.algorithm && (
                <div>
                  <span>Algorithm:</span> <code>{provenance.algorithm}</code>
                </div>
              )}
              {provenance.key_id && (
                <div>
                  <span>Key ID:</span> <code>{provenance.key_id}</code>
                </div>
              )}
              {provenance.hash && (
                <div>
                  <span>Hash:</span> <code>{provenance.hash.slice(0, 28)}…</code>
                </div>
              )}
              {typeof provenance.verified_ms === "number" && (
                <div>
                  <span>Timing:</span> <code>{provenance.verified_ms} ms</code>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </span>
  );
}
