import { Download, PlusSquare, Share, Smartphone, X } from "lucide-react";
import { SheetModal } from "./SheetModal";

interface InstallBannerProps {
  canNativeInstall: boolean;
  isIos: boolean;
  onInstall: () => void;
  onDismiss: () => void;
}

export function InstallBanner({
  canNativeInstall,
  isIos,
  onInstall,
  onDismiss,
}: InstallBannerProps) {
  return (
    <div className="install-banner" role="region" aria-label="Install app">
      <div className="install-banner-left">
        <div className="install-banner-icon" aria-hidden="true">
          <Smartphone size={18} />
        </div>
        <div className="install-banner-copy">
          <div className="install-banner-title">Add to your Home Screen</div>
          <div className="install-banner-sub">
            {isIos
              ? "Works like an app, even offline"
              : "Quick access and 1-tap Stop switch"}
          </div>
        </div>
      </div>
      <div className="install-banner-actions">
        <button type="button" className="btn-pill-accent" onClick={onInstall}>
          <Download size={14} aria-hidden="true" />
          <span>{canNativeInstall ? "Install" : "How"}</span>
        </button>
        <button
          type="button"
          className="icon-btn-sm"
          onClick={onDismiss}
          aria-label="Dismiss install banner"
        >
          <X size={16} />
        </button>
      </div>
    </div>
  );
}

export function IosInstallSheet({ onClose }: { onClose: () => void }) {
  return (
    <SheetModal label="Add to Home Screen instructions" onClose={onClose}>
      <div className="sheet-header">
        <div>
          <h2 className="sheet-title">Add to Home Screen</h2>
          <p className="sheet-sub">Keep Mandate Wallet right next to your other apps</p>
        </div>
        <button type="button" className="icon-btn" onClick={onClose} aria-label="Close">
          <X size={20} />
        </button>
      </div>

      <ol className="install-steps">
        <li>
          <span className="step-num">1</span>
          <div>
            <strong>Tap Share</strong> <Share size={15} className="inline-ico" aria-hidden="true" /> in
            your browser toolbar.
          </div>
        </li>
        <li>
          <span className="step-num">2</span>
          <div>
            Scroll down and tap <strong>Add to Home Screen</strong>{" "}
            <PlusSquare size={15} className="inline-ico" aria-hidden="true" />.
          </div>
        </li>
        <li>
          <span className="step-num">3</span>
          <div>
            Tap <strong>Add</strong> — Mandate Wallet opens full-screen and works offline.
          </div>
        </li>
      </ol>

      <button type="button" className="btn-primary btn-lg" onClick={onClose}>
        Got it
      </button>
    </SheetModal>
  );
}
