import { useEffect, useRef, useState } from "react";
import {
  ChevronDown,
  ChevronUp,
  Code2,
  Download,
  Fingerprint,
  HelpCircle,
  Info,
  KeyRound,
  ShieldCheck,
  Smartphone,
  Trash2,
  Upload,
} from "lucide-react";
import { triggerHaptic } from "../lib/haptics";
import type { PublicWalletBackup, ReceiptEntry, WalletIdentity, WalletPass } from "../lib/types";
import { GlossaryPopover } from "./GlossaryPopover";

interface SettingsTabProps {
  identity: WalletIdentity | null;
  passes: WalletPass[];
  receipts: ReceiptEntry[];
  canInstall: boolean;
  isStandalone: boolean;
  showTechByDefault: boolean;
  onToggleShowTech: (next: boolean) => void;
  onOpenHelp: () => void;
  onTriggerInstall: () => void;
  onImportBackup: (passes: WalletPass[], receipts: ReceiptEntry[]) => Promise<void>;
  onResetWallet: () => Promise<void>;
}

export function SettingsTab({
  identity,
  passes,
  receipts,
  canInstall,
  isStandalone,
  showTechByDefault,
  onToggleShowTech,
  onOpenHelp,
  onTriggerInstall,
  onImportBackup,
  onResetWallet,
}: SettingsTabProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [confirmReset, setConfirmReset] = useState(false);
  const [showKeyTech, setShowKeyTech] = useState(showTechByDefault);

  useEffect(() => {
    setShowKeyTech(showTechByDefault);
  }, [showTechByDefault]);

  function handleExport() {
    triggerHaptic("light");
    const backup: PublicWalletBackup = {
      format: "mandate-wallet-backup",
      version: "0.6.0",
      exported_at: new Date().toISOString(),
      note: "Public wallet data and receipts only. Private signing keys never leave the device.",
      identity,
      passes,
      receipts,
    };
    const blob = new Blob([JSON.stringify(backup, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `mandate-wallet-backup-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    triggerHaptic("success");
    setStatusMsg("Backup saved to your device (your secret key stays locked on this phone).");
  }

  async function handleImportFile(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = JSON.parse(text) as Partial<PublicWalletBackup>;
      if (
        parsed.format !== "mandate-wallet-backup" ||
        !Array.isArray(parsed.passes) ||
        !Array.isArray(parsed.receipts)
      ) {
        setStatusMsg("That file doesn’t look like a Mandate Wallet backup.");
        return;
      }
      await onImportBackup(parsed.passes, parsed.receipts);
      triggerHaptic("success");
      setStatusMsg(
        `Restored ${parsed.passes.length} passes and ${parsed.receipts.length} history records.`
      );
    } catch {
      setStatusMsg("Could not read that backup file.");
    } finally {
      e.target.value = "";
    }
  }

  return (
    <section className="tab-section">
      <div className="section-head">
        <div>
          <h2 className="section-title">Settings</h2>
          <p className="section-sub">Security, backups, and help</p>
        </div>
      </div>

      {statusMsg && (
        <div className="inline-alert alert-info" role="status">
          <span>{statusMsg}</span>
        </div>
      )}

      {/* Help & FAQ */}
      <div className="settings-card">
        <div className="settings-row-head">
          <HelpCircle size={18} aria-hidden="true" />
          <span>Help &amp; Common Questions</span>
        </div>
        <p className="settings-desc">
          Plain-English answers about lost phones, privacy, spending limits, and how passes work.
        </p>
        <button type="button" className="btn-glass btn-full" onClick={onOpenHelp}>
          <HelpCircle size={17} aria-hidden="true" />
          <span>Open Help &amp; FAQ</span>
        </button>
      </div>

      {/* Your wallet lock */}
      <div className="settings-card">
        <div className="settings-row-head">
          <KeyRound size={18} aria-hidden="true" />
          <span>Your Wallet Lock</span>
        </div>
        <div className="settings-kv">
          <span>Protection</span>
          <span className="settings-badge">
            <Fingerprint size={14} aria-hidden="true" />
            {identity?.auth_mode === "passkey"
              ? "Face ID / Passkey"
              : "Practice mode on this phone"}
          </span>
        </div>
        <p className="settings-desc">
          Your private signing key is stored only on this phone and never sent to any server.{" "}
          <GlossaryPopover termKey="deviceKey" />
        </p>

        <button
          type="button"
          className="tech-toggle"
          aria-expanded={showKeyTech}
          onClick={() => setShowKeyTech((v) => !v)}
        >
          <span>{showKeyTech ? "Hide technical details" : "Show technical details"}</span>
          {showKeyTech ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
        </button>

        {showKeyTech && (
          <div className="tech-drawer mono">
            <div>
              <span className="tech-k">Method:</span>{" "}
              {identity?.auth_mode === "passkey" ? "WebAuthn Passkey (ES256)" : "Local ECDSA P-256"}
            </div>
            <div>
              <span className="tech-k">Public key ID:</span> {identity?.thumbprint ?? "—"}
            </div>
            <div>
              <span className="tech-k">Key storage:</span> Non-extractable (IndexedDB)
            </div>
          </div>
        )}
      </div>

      {/* Expert preference */}
      <div className="settings-card">
        <div className="toggle-card toggle-card-bare">
          <div className="toggle-copy">
            <span className="toggle-title">
              <Code2 size={17} aria-hidden="true" /> Show technical details by default
            </span>
            <span className="toggle-sub">
              For experts: automatically open raw tokens, hashes, and rule codes across the app.
            </span>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={showTechByDefault}
            aria-label="Show technical details by default"
            className={`switch-pill ${showTechByDefault ? "on" : ""}`}
            onClick={() => {
              triggerHaptic("light");
              onToggleShowTech(!showTechByDefault);
            }}
          >
            <span className="switch-knob" />
          </button>
        </div>
      </div>

      {/* Install PWA */}
      <div className="settings-card">
        <div className="settings-row-head">
          <Smartphone size={18} aria-hidden="true" />
          <span>Add to Home Screen</span>
        </div>
        <p className="settings-desc">
          {isStandalone
            ? "Mandate Wallet is installed on your phone and works offline."
            : "Install Mandate Wallet on your home screen for quick, offline access."}
        </p>
        {!isStandalone && (
          <button type="button" className="btn-glass btn-full" onClick={onTriggerInstall}>
            <Smartphone size={17} aria-hidden="true" />
            <span>{canInstall ? "Install Mandate Wallet" : "How to Add to Home Screen"}</span>
          </button>
        )}
      </div>

      {/* Backup */}
      <div className="settings-card">
        <div className="settings-row-head">
          <ShieldCheck size={18} aria-hidden="true" />
          <span>Save &amp; Restore a Backup</span>
        </div>
        <p className="settings-desc">
          Save a copy of your passes and tamper-proof history to your phone. Your secret signing
          key stays on this device and is never included.
        </p>
        <div className="settings-btn-row">
          <button type="button" className="btn-glass" onClick={handleExport}>
            <Download size={17} aria-hidden="true" />
            <span>Save backup</span>
          </button>
          <button
            type="button"
            className="btn-glass"
            onClick={() => fileInputRef.current?.click()}
          >
            <Upload size={17} aria-hidden="true" />
            <span>Restore backup</span>
          </button>
          <input
            ref={fileInputRef}
            type="file"
            accept="application/json,.json"
            style={{ display: "none" }}
            onChange={handleImportFile}
          />
        </div>
      </div>

      {/* Danger zone */}
      <div className="settings-card danger-card">
        <div className="settings-row-head">
          <Trash2 size={18} aria-hidden="true" />
          <span>Start Over</span>
        </div>
        <p className="settings-desc">
          Erase all passes, history, and your lock from this phone.
        </p>
        {!confirmReset ? (
          <button
            type="button"
            className="btn-danger-outline btn-full"
            onClick={() => setConfirmReset(true)}
          >
            Erase wallet data
          </button>
        ) : (
          <div className="settings-btn-row">
            <button
              type="button"
              className="btn-danger"
              onClick={async () => {
                setConfirmReset(false);
                await onResetWallet();
              }}
            >
              Yes, erase everything
            </button>
            <button
              type="button"
              className="btn-ghost"
              onClick={() => setConfirmReset(false)}
            >
              Cancel
            </button>
          </div>
        )}
      </div>

      {/* About */}
      <div className="settings-card">
        <div className="settings-row-head">
          <Info size={18} aria-hidden="true" />
          <span>About</span>
        </div>
        <div className="settings-kv">
          <span>App</span>
          <span>Mandate Wallet</span>
        </div>
        <div className="settings-kv">
          <span>Version</span>
          <span className="mono">v0.6.0</span>
        </div>
        <div className="settings-kv">
          <span>Saved on this phone</span>
          <span className="tabular">
            {passes.length} passes · {receipts.length} history records
          </span>
        </div>
      </div>
    </section>
  );
}
