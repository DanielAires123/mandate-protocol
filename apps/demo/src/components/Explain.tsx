import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { HelpCircle, X } from "lucide-react";
import { GLOSSARY } from "../content/glossary";
import { useUx } from "../context/UxContext";

interface ExplainProps {
  term: keyof typeof GLOSSARY | string;
  children?: ReactNode;
}

export function Explain({ term, children }: ExplainProps) {
  const entry = GLOSSARY[term];
  const { mode, openGlossary } = useUx();
  const [open, setOpen] = useState(false);
  const [showTech, setShowTech] = useState(false);
  const wrapRef = useRef<HTMLSpanElement | null>(null);
  const popoverId = useId();

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    const onPointerDown = (e: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener("keydown", onKeyDown);
    document.addEventListener("mousedown", onPointerDown);
    return () => {
      document.removeEventListener("keydown", onKeyDown);
      document.removeEventListener("mousedown", onPointerDown);
    };
  }, [open]);

  if (!entry) {
    return <span>{children ?? term}</span>;
  }

  return (
    <span className="explain-wrap" ref={wrapRef}>
      <button
        type="button"
        className="explain-trigger"
        aria-expanded={open}
        aria-controls={popoverId}
        onClick={() => setOpen((prev) => !prev)}
      >
        <span>{children ?? entry.plainTitle}</span>
        <HelpCircle size={13} aria-hidden="true" className="explain-icon" />
      </button>

      {open && (
        <span
          id={popoverId}
          role="dialog"
          aria-label={`Explanation of ${entry.plainTitle}`}
          className="explain-popover"
        >
          <span className="explain-popover-head">
            <strong>{entry.plainTitle}</strong>
            <button
              type="button"
              className="explain-close"
              aria-label="Close explanation"
              onClick={() => setOpen(false)}
            >
              <X size={14} />
            </button>
          </span>
          <span className="explain-popover-body">{entry.plainDefinition}</span>
          <span className="explain-popover-example">
            <strong>Example:</strong> {entry.example}
          </span>
          {(mode === "expert" || showTech) ? (
            <span className="explain-popover-tech">
              <strong>Technical ({entry.technicalTerm}):</strong> {entry.technicalDefinition}
            </span>
          ) : (
            <button
              type="button"
              className="explain-tech-toggle"
              onClick={() => setShowTech(true)}
            >
              Show technical detail ({entry.technicalTerm})
            </button>
          )}
          <button
            type="button"
            className="explain-all-link"
            onClick={() => {
              setOpen(false);
              openGlossary(entry.id);
            }}
          >
            Open full glossary →
          </button>
        </span>
      )}
    </span>
  );
}
