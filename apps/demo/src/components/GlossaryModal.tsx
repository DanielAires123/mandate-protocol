import { useEffect, useRef, useState } from "react";
import { BookOpen, Search, X } from "lucide-react";
import { GLOSSARY_LIST } from "../content/glossary";
import { useUx } from "../context/UxContext";

export function GlossaryModal() {
  const { glossaryOpen, closeGlossary, highlightedTerm, mode } = useUx();
  const [query, setQuery] = useState("");
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!glossaryOpen) return;
    setQuery("");
    const timer = setTimeout(() => inputRef.current?.focus(), 40);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") closeGlossary();
    };
    document.addEventListener("keydown", onKey);
    return () => {
      clearTimeout(timer);
      document.removeEventListener("keydown", onKey);
    };
  }, [glossaryOpen, closeGlossary]);

  if (!glossaryOpen) return null;

  const q = query.trim().toLowerCase();
  const filtered = GLOSSARY_LIST.filter(
    (item) =>
      !q ||
      item.plainTitle.toLowerCase().includes(q) ||
      item.technicalTerm.toLowerCase().includes(q) ||
      item.plainDefinition.toLowerCase().includes(q)
  );

  return (
    <div
      className="ux-modal-backdrop"
      role="presentation"
      onClick={(e) => {
        if (e.target === e.currentTarget) closeGlossary();
      }}
    >
      <div
        className="ux-modal ux-modal-wide"
        role="dialog"
        aria-modal="true"
        aria-labelledby="glossary-modal-title"
      >
        <div className="ux-modal-header">
          <div className="ux-modal-title-group">
            <BookOpen size={20} className="ux-modal-icon" aria-hidden="true" />
            <div>
              <h2 id="glossary-modal-title">Plain-English Glossary</h2>
              <p className="ux-modal-sub">
                Every security term explained without jargon — plus the technical name if you want it.
              </p>
            </div>
          </div>
          <button
            type="button"
            className="ux-icon-btn"
            onClick={closeGlossary}
            aria-label="Close glossary"
          >
            <X size={18} />
          </button>
        </div>

        <div className="ux-glossary-search">
          <Search size={16} aria-hidden="true" />
          <label htmlFor="glossary-search-input" className="sr-only">
            Search glossary terms
          </label>
          <input
            id="glossary-search-input"
            ref={inputRef}
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search terms like passkey, kill-switch, receipt…"
          />
        </div>

        <div className="ux-glossary-list">
          {filtered.map((item) => (
            <article
              key={item.id}
              className={`ux-glossary-card ${highlightedTerm === item.id ? "highlighted" : ""}`}
            >
              <div className="ux-glossary-card-top">
                <h3>{item.plainTitle}</h3>
                <span className="ux-glossary-tech-pill">Technical: {item.technicalTerm}</span>
              </div>
              <p className="ux-glossary-plain">{item.plainDefinition}</p>
              <p className="ux-glossary-example">
                <strong>In real life:</strong> {item.example}
              </p>
              {mode === "expert" ? (
                <p className="ux-glossary-tech-body">
                  <strong>Under the hood:</strong> {item.technicalDefinition}
                </p>
              ) : (
                <details className="ux-disclosure">
                  <summary>Show technical definition</summary>
                  <p className="ux-glossary-tech-body">{item.technicalDefinition}</p>
                </details>
              )}
            </article>
          ))}
          {filtered.length === 0 && (
            <p className="ux-empty-inline">No matching terms found for “{query}”.</p>
          )}
        </div>
      </div>
    </div>
  );
}
