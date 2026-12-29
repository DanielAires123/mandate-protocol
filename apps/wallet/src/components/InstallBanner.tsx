import { Download, PlusSquare, Share, X } from "lucide-react";

interface InstallBannerProps {
  visible: boolean;
  isIos: boolean;
  canPrompt: boolean;
  onInstall: () => void;
  onDismiss: () => void;
}

export function InstallBanner({
  visible,
  isIos,
  canPrompt,
  onInstall,
  onDismiss,
}: InstallBannerProps) {
  if (!visible) return null;

  return (
    <div className="install-banner">
      <div className="install-banner-copy">
        <div className="install-banner-title">Install Mandate Wallet</div>
        <div className="install-banner-sub">
          {canPrompt
            ? "Add to your home screen for offline passes & instant kill-switch"
            : isIos
              ? "Tap Share → Add to Home Screen for the full app experience"
              : "Install as an app for offline access"}
        </div>
      </div>
      <div className="install-banner-actions">
        <button type="button" className="btn-pill-accent" onClick={onInstall}>
          <Download size={13} />
          <span>Install</span>
        </button>
        <button type="button" className="icon-btn-sm" onClick={onDismiss} aria-label="Dismiss">
          <X size={15} />
        </button>
      </div>
    </div>
  );
}

interface IosInstallSheetProps {
  onClose: () => void;
}

export function IosInstallSheet({ onClose }: IosInstallSheetProps) {
  return (
    <div className="sheet-backdrop" role="dialog" aria-modal="true" aria-label="Install instructions">
      <div className="sheet-panel">
        <div className="sheet-handle" />
        <div className="sheet-header">
          <div>
            <h2 className="sheet-title">Add to Home Screen</h2>
            <p className="sheet-sub">Install Mandate Wallet on iPhone or iPad</p>
          </div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Close">
            <X size={20} />
          </button>
        </div>

        <ol className="ios-steps">
          <li>
            <div className="ios-step-icon">
              <Share size={18} />
            </div>
            <div>
              <strong>1. Tap the Share button</strong>
              <p>In Safari’s bottom toolbar, tap the square with an arrow pointing up.</p>
            </div>
          </li>
          <li>
            <div className="ios-step-icon">
              <PlusSquare size={18} />
            </div>
            <div>
              <strong>2. Tap “Add to Home Screen”</strong>
              <p>Scroll down in the share sheet and select Add to Home Screen.</p>
            </div>
          </li>
          <li>
            <div className="ios-step-icon">
              <Download size={18} />
            </div>
            <div>
              <strong>3. Tap “Add”</strong>
              <p>Mandate opens full-screen like Apple Wallet and works offline.</p>
            </div>
          </li>
        </ol>

        <button type="button" className="btn-primary btn-lg" onClick={onClose}>
          Got it
        </button>
      </div>
    </div>
  );
}
