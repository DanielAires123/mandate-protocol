import {
  Wallet,
  ShieldCheck,
  GitBranch,
  Flame,
  FileCheck2,
  Terminal,
  Network,
  KeyRound,
  AlertTriangle,
  Store,
  Smartphone,
} from "lucide-react";

export type ActiveTab =
  | "wallet"
  | "sandbox"
  | "merchant"
  | "delegation"
  | "attack-lab"
  | "ledger"
  | "mcp-guard"
  | "architecture";

interface HeaderProps {
  activeTab: ActiveTab;
  onTabChange: (tab: ActiveTab) => void;
  humanKeyThumbprint: string | null;
  ledgerCount: number;
  chainValid: boolean;
}

export function Header({
  activeTab,
  onTabChange,
  humanKeyThumbprint,
  ledgerCount,
  chainValid,
}: HeaderProps) {
  return (
    <header className="top-header">
      <div className="header-inner">
        <div className="brand-group">
          <div className="brand-mark" aria-hidden="true">
            <ShieldCheck size={19} />
          </div>
          <div>
            <div className="brand-title">
              Mandate Studio <span className="version-pill">v0.5.0</span>
            </div>
            <div className="brand-subtitle">
              Cryptographic Human-to-Agent Delegation &amp; Red Team Lab
            </div>
          </div>
        </div>

        <nav className="nav-tabs" aria-label="Main navigation" role="tablist">
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "wallet"}
            className={`nav-tab ${activeTab === "wallet" ? "active" : ""}`}
            onClick={() => onTabChange("wallet")}
          >
            <Wallet size={14} />
            Wallet View
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "sandbox"}
            className={`nav-tab ${activeTab === "sandbox" ? "active" : ""}`}
            onClick={() => onTabChange("sandbox")}
          >
            <ShieldCheck size={14} />
            Mandate Studio
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "merchant"}
            className={`nav-tab ${activeTab === "merchant" ? "active" : ""}`}
            onClick={() => onTabChange("merchant")}
          >
            <Store size={14} />
            Merchant
            <span className="tab-new-pill">New</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "delegation"}
            className={`nav-tab ${activeTab === "delegation" ? "active" : ""}`}
            onClick={() => onTabChange("delegation")}
          >
            <GitBranch size={14} />
            Delegation DAG
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "attack-lab"}
            className={`nav-tab ${activeTab === "attack-lab" ? "active" : ""}`}
            onClick={() => onTabChange("attack-lab")}
          >
            <Flame size={14} />
            Red Team Lab
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "ledger"}
            className={`nav-tab ${activeTab === "ledger" ? "active" : ""}`}
            onClick={() => onTabChange("ledger")}
          >
            <FileCheck2 size={14} />
            Forensic Ledger
            {ledgerCount > 0 && (
              <span className={`tab-badge ${chainValid ? "" : "danger"}`}>{ledgerCount}</span>
            )}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "mcp-guard"}
            className={`nav-tab ${activeTab === "mcp-guard" ? "active" : ""}`}
            onClick={() => onTabChange("mcp-guard")}
          >
            <Terminal size={14} />
            2-Line MCP Guard
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "architecture"}
            className={`nav-tab ${activeTab === "architecture" ? "active" : ""}`}
            onClick={() => onTabChange("architecture")}
          >
            <Network size={14} />
            Architecture
          </button>
        </nav>

        <div className="header-right-actions">
          <a href="./wallet/" className="wallet-pwa-link">
            <Smartphone size={13} />
            <span>Wallet PWA ↗</span>
          </a>

          <div
            className={`crypto-pill ${chainValid ? "" : "tampered"}`}
            title={
              humanKeyThumbprint
                ? `Real browser WebCrypto ECDSA P-256 key ${humanKeyThumbprint}`
                : "Initializing WebCrypto"
            }
          >
            <span className={`pulse-dot ${chainValid ? "" : "danger"}`} />
            {chainValid ? <KeyRound size={12} /> : <AlertTriangle size={12} />}
            <span>
              {humanKeyThumbprint
                ? `v0.5.0 · WebCrypto Active · ${chainValid ? "Chain Verified" : "Chain Tampered"}`
                : "Initializing WebCrypto…"}
            </span>
          </div>
        </div>
      </div>
    </header>
  );
}
