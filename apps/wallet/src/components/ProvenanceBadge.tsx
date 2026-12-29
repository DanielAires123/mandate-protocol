import { useState } from "react";
import { CheckCircle2, Fingerprint, FlaskConical, Info, KeyRound, X } from "lucide-react";
import type { ProvenanceInfo } from "../lib/types";

interface ProvenanceBadgeProps {
  provenance: ProvenanceInfo;
  showTech?: boolean;
  compact?: boolean;
}

export function ProvenanceBadge({ provenance, showTech = false, compact = false }: ProvenanceBadgeProps) {
  const [open, setOpen] = useState(false);

  const toneClass =
    provenance.kind === "verified_live" || provenance.kind === "passkey_signed"
      ? "prov-real"
      : provenance.kind === "local_key_fallback"
      ? "prov-fallback"
      : "prov-practice";

  const Icon =
    provenance.kind === "verified_live"
      ? CheckCircle2
      : provenance.kind === "passkey_signed"
      ? Fingerprint
      : provenance.kind === "local_key_fallback"
      ? KeyRound
      : FlaskConical;

  return (
    <span className="prov-wrap">
      <button
        type="button"
        className={`prov-chip ${toneClass} ${compact ? "compact" : ""}`}
        onClick={(e) => {
          e.stopPropagation();
          setOpen((v) => !v);
        }}
        aria-expanded={open}
        title="Tap to see where this came from"
      >
        <Icon size={12} aria-hidden="true" />
        <span>{provenance.label}</span>
        <Info size={11} className="prov-info-icon" aria-hidden="true" />
      </button>

      {open && (
        <div
          className="prov-popover"
          role="dialog"
          aria-label="Provenance details"
          onClick={(e) => e.stopPropagation()}
        >
          <div className="prov-popover-head">
            <strong>{provenance.label}</strong>
            <button
              type="button"
              className="prov-close"
              onClick={() => setOpen(false)}
              aria-label="Close explanation"
            >
              <X size={13} />
            </button>
          </div>
          <p className="prov-popover-body">{provenance.explanation}</p>
          {(showTech || provenance.algorithm || provenance.key_id || provenance.hash) && (
            <div className="prov-evidence">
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
                  <span>Verified in:</span> <code>{provenance.verified_ms} ms</code>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </span>
  );
}
