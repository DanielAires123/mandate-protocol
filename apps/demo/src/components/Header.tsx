import { ShieldCheck, Terminal, Network, KeyRound } from "lucide-react";

export type ActiveTab = "sandbox" | "mcp-guard" | "architecture";

interface HeaderProps {
  activeTab: ActiveTab;
  onTabChange: (tab: ActiveTab) => void;
  humanKeyThumbprint: string | null;
}

export function Header({ activeTab, onTabChange, humanKeyThumbprint }: HeaderProps) {
  return (
    <header className="top-header">
      <div className="header-inner">
        <div className="brand-group">
          <div className="brand-mark" aria-hidden="true">
            <ShieldCheck size={19} />
          </div>
          <div>
            <div className="brand-title">
              Mandate Protocol <span className="version-pill">v0.1</span>
            </div>
            <div className="brand-subtitle">
              Signed Human-to-Agent Delegation &amp; Kill-Switch Vault
            </div>
          </div>
        </div>

        <nav className="nav-tabs" aria-label="Main navigation" role="tablist">
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "sandbox"}
            className={`nav-tab ${activeTab === "sandbox" ? "active" : ""}`}
            onClick={() => onTabChange("sandbox")}
          >
            <ShieldCheck size={15} />
            Interactive Sandbox
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "mcp-guard"}
            className={`nav-tab ${activeTab === "mcp-guard" ? "active" : ""}`}
            onClick={() => onTabChange("mcp-guard")}
          >
            <Terminal size={15} />
            2-Line MCP Guard
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "architecture"}
            className={`nav-tab ${activeTab === "architecture" ? "active" : ""}`}
            onClick={() => onTabChange("architecture")}
          >
            <Network size={15} />
            Protocol &amp; Architecture
          </button>
        </nav>

        <div className="crypto-pill" title="Real browser WebCrypto ECDSA P-256 keys active">
          <span className="pulse-dot" />
          <KeyRound size={12} />
          <span>{humanKeyThumbprint ? `WebCrypto ${humanKeyThumbprint}` : "Initializing WebCrypto…"}</span>
        </div>
      </div>
    </header>
  );
}
