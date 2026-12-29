import { useState } from "react";
import { BookOpen, ChevronDown, ChevronUp, ShieldCheck, X } from "lucide-react";
import { GLOSSARY, WALLET_FAQ, type GlossaryKey } from "../content/glossary";
import { SheetModal } from "./SheetModal";

interface HelpSheetProps {
  onClose: () => void;
}

const GLOSSARY_ORDER: GlossaryKey[] = [
  "pass",
  "passkey",
  "extraCheck",
  "stop",
  "anonymousId",
  "history",
  "stores",
  "deviceKey",
];

export function HelpSheet({ onClose }: HelpSheetProps) {
  const [openFaq, setOpenFaq] = useState<string | null>(WALLET_FAQ[0].id);

  return (
    <SheetModal label="Help and FAQ" onClose={onClose} className="sheet-tall">
      <div className="sheet-header">
        <div>
          <h2 className="sheet-title">Help &amp; Common Questions</h2>
          <p className="sheet-sub">Plain-English answers — no tech jargon</p>
        </div>
        <button type="button" className="icon-btn" onClick={onClose} aria-label="Close">
          <X size={20} />
        </button>
      </div>

      <div className="help-intro">
        <ShieldCheck size={20} aria-hidden="true" />
        <p>
          <strong>Mandate Wallet</strong> lets you give AI assistants a clear spending
          allowance — like a prepaid card with rules — without ever sharing your real card
          or passwords.
        </p>
      </div>

      <h3 className="help-section-title">Common questions</h3>
      <div className="faq-list">
        {WALLET_FAQ.map((item) => {
          const isOpen = openFaq === item.id;
          return (
            <div key={item.id} className="faq-item">
              <button
                type="button"
                className="faq-question"
                aria-expanded={isOpen}
                onClick={() => setOpenFaq(isOpen ? null : item.id)}
              >
                <span>{item.question}</span>
                {isOpen ? <ChevronUp size={18} /> : <ChevronDown size={18} />}
              </button>
              {isOpen && <p className="faq-answer">{item.answer}</p>}
            </div>
          );
        })}
      </div>

      <h3 className="help-section-title">
        <BookOpen size={16} aria-hidden="true" />
        <span>Plain-English glossary</span>
      </h3>
      <div className="glossary-list">
        {GLOSSARY_ORDER.map((key) => {
          const entry = GLOSSARY[key];
          return (
            <div key={key} className="glossary-list-item">
              <div className="glossary-list-term">{entry.term}</div>
              <p className="glossary-list-short">{entry.short}</p>
            </div>
          );
        })}
      </div>

      <button type="button" className="btn-primary btn-lg" onClick={onClose}>
        Got it
      </button>
    </SheetModal>
  );
}
