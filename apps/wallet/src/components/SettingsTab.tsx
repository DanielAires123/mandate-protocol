import { useRef, useState } from "react";
import {
  Download,
  Fingerprint,
  Info,
  KeyRound,
  ShieldCheck,
  Smartphone,
  Trash2,
  Upload,
} from "lucide-react";
import type { PublicWalletBackup, ReceiptEntry, WalletIdentity, WalletPass } from "../lib/types";

interface SettingsTabProps {
  identity: WalletIdentity | null;
  passes: WalletPass[];
  receipts: ReceiptEntry[];
  canInstall: boolean;
  isStandalone: boolean;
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
  onTriggerInstall,
  onImportBackup,
  onResetWallet,
}: SettingsTabProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [confirmReset, setConfirmReset] = useState(false);

  function handleExport() {
    const backup: PublicWalletBackup = {
      format: "mandate-wallet-backup",
      version: "0.5.0",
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
    setStatusMsg("Exported public backup JSON (private key excluded).");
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
        setStatusMsg("Invalid backup file. Expected a Mandate Wallet JSON backup.");
        return;
      }
      await onImportBackup(parsed.passes, parsed.receipts);
      setStatusMsg(
        `Imported ${parsed.passes.length} passes and ${parsed.receipts.length} receipts.`
      );
    } catch {
      setStatusMsg("Could not read that JSON file.");
    } finally {
      e.target.value = "";
    }
  }

  return (
    <section className="tab-section">
      <div className="section-head">
        <div>
          <h2 className="section-title">Settings</h2>
          <p className="section-sub">Device identity, backup &amp; app controls</p>
        </div>
      </div>

      {statusMsg && (
        <div className="inline-alert alert-info" role="status">
          <span>{statusMsg}</span>
        </div>
      )}

      {/* Identity card */}
      <div className="settings-card">
        <div className="settings-row-head">
          <KeyRound size={17} />
          <span>Device Signing Identity</span>
        </div>
        <div className="settings-kv">
          <span>Protection</span>
          <span className="settings-badge">
            <Fingerprint size={13} />
            {identity?.auth_mode === "passkey" ? "WebAuthn Passkey (ES256)" : "Demo Mode (Local ECDSA)"}
          </span>
        </div>
        <div className="settings-kv">
          <span>Public key ID</span>
          <span className="mono">{identity?.thumbprint ?? "—"}</span>
        </div>
        <div className="settings-kv">
          <span>Private key storage</span>
          <span>Non-extractable (IndexedDB)</span>
        </div>
      </div>

      {/* Install PWA */}
      <div className="settings-card">
        <div className="settings-row-head">
          <Smartphone size={17} />
          <span>Install on Phone</span>
        </div>
        <p className="settings-desc">
          {isStandalone
            ? "Mandate Wallet is installed and running in standalone app mode."
            : "Add Mandate Wallet to your home screen for full-screen offline access."}
        </p>
        {!isStandalone && (
          <button
            type="button"
            className="btn-glass btn-full"
            onClick={onTriggerInstall}
          >
            <Smartphone size={16} />
            <span>{canInstall ? "Install Mandate Wallet" : "How to Add to Home Screen"}</span>
          </button>
        )}
      </div>

      {/* Backup */}
      <div className="settings-card">
        <div className="settings-row-head">
          <ShieldCheck size={17} />
          <span>Backup &amp; Restore</span>
        </div>
        <p className="settings-desc">
          Export your passes and hash-chained receipts as JSON. Your private signing key
          is hardware/device-bound and is never exported.
        </p>
        <div className="settings-btn-row">
          <button type="button" className="btn-glass" onClick={handleExport}>
            <Download size={16} />
            <span>Export JSON</span>
          </button>
          <button
            type="button"
            className="btn-glass"
            onClick={() => fileInputRef.current?.click()}
          >
            <Upload size={16} />
            <span>Import JSON</span>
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
          <Trash2 size={17} />
          <span>Reset Wallet</span>
        </div>
        <p className="settings-desc">
          Erase all local passes, receipts, and your device signing key from IndexedDB.
        </p>
        {!confirmReset ? (
          <button
            type="button"
            className="btn-danger-outline btn-full"
            onClick={() => setConfirmReset(true)}
          >
            Reset wallet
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
              Confirm erase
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
          <Info size={17} />
          <span>About</span>
        </div>
        <div className="settings-kv">
          <span>App</span>
          <span>Mandate Wallet PWA</span>
        </div>
        <div className="settings-kv">
          <span>Protocol Version</span>
          <span className="mono">v0.5.0</span>
        </div>
        <div className="settings-kv">
          <span>Passes / Receipts</span>
          <span className="tabular">
            {passes.length} passes · {receipts.length} receipts
          </span>
        </div>
      </div>
    </section>
  );
}
