import { useEffect, useId, useRef, useState } from "react";
import { HelpCircle, X } from "lucide-react";
import { GLOSSARY, type GlossaryKey } from "../content/glossary";

interface GlossaryPopoverProps {
  termKey: GlossaryKey;
  label?: string;
}

export function GlossaryPopover({ termKey, label = "What’s this?" }: GlossaryPopoverProps) {
  const [open, setOpen] = useState(false);
  const popoverId = useId();
  const wrapRef = useRef<HTMLSpanElement | null>(null);
  const entry = GLOSSARY[termKey];

  useEffect(() => {
    if (!open) return;
    function onKey(e: KeyboardEvent) {
      if (e.key === "Escape") setOpen(false);
    }
    function onClickOutside(e: MouseEvent) {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    }
    document.addEventListener("keydown", onKey);
    document.addEventListener("mousedown", onClickOutside);
    return () => {
      document.removeEventListener("keydown", onKey);
      document.removeEventListener("mousedown", onClickOutside);
    };
  }, [open]);

  return (
    <span ref={wrapRef} className="glossary-wrap">
      <button
        type="button"
        className="glossary-trigger"
        aria-expanded={open}
        aria-controls={popoverId}
        onClick={(e) => {
          e.stopPropagation();
          setOpen((v) => !v);
        }}
      >
        <HelpCircle size={14} aria-hidden="true" />
        <span>{label}</span>
      </button>

      {open && (
        <div
          id={popoverId}
          role="region"
          aria-label={entry.term}
          className="glossary-card"
          onClick={(e) => e.stopPropagation()}
        >
          <div className="glossary-head">
            <strong>{entry.term}</strong>
            <button
              type="button"
              className="glossary-close"
              onClick={() => setOpen(false)}
              aria-label="Close explanation"
            >
              <X size={16} />
            </button>
          </div>
          <p className="glossary-short">{entry.short}</p>
          <p className="glossary-detail">{entry.detail}</p>
        </div>
      )}
    </span>
  );
}
