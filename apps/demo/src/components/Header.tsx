import { useEffect, useRef, useState } from "react";
import {
  Activity,
  BookOpen,
  ChevronDown,
  Code2,
  Compass,
  FileCheck2,
  Flame,
  GitBranch,
  HelpCircle,
  Home,
  Menu,
  Moon,
  Network,
  ShieldCheck,
  Smartphone,
  Sparkles,
  Store,
  Sun,
  Terminal,
  Wallet,
  X,
} from "lucide-react";
import { useUx } from "../context/UxContext";

export type ActiveTab =
  | "home"
  | "stories"
  | "wallet"
  | "activity"
  | "sandbox"
  | "merchant"
  | "delegation"
  | "attack-lab"
  | "ledger"
  | "mcp-guard"
  | "architecture";

export const DEV_TABS: {
  id: ActiveTab;
  label: string;
  desc: string;
  icon: typeof ShieldCheck;
}[] = [
  {
    id: "sandbox",
    label: "Studio Builder",
    desc: "Custom rules, presets & edge verifier",
    icon: ShieldCheck,
  },
  {
    id: "merchant",
    label: "Merchant Dashboard",
    desc: "Store-side receipts, stats & webhooks",
    icon: Store,
  },
  {
    id: "delegation",
    label: "Delegation DAG",
    desc: "Multi-agent sub-passes & privacy",
    icon: GitBranch,
  },
  {
    id: "attack-lab",
    label: "Red Team Lab",
    desc: "Prompt-injection & replay attacks",
    icon: Flame,
  },
  {
    id: "ledger",
    label: "Forensic Ledger",
    desc: "Hash chain, tamper test & JSON verifier",
    icon: FileCheck2,
  },
  {
    id: "mcp-guard",
    label: "2-Line MCP Guard",
    desc: "Drop-in middleware code snippets",
    icon: Terminal,
  },
  {
    id: "architecture",
    label: "Architecture",
    desc: "Protocol flow & comparisons",
    icon: Network,
  },
];

export function isDeveloperTab(tab: ActiveTab): boolean {
  return DEV_TABS.some((d) => d.id === tab);
}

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
  const { mode, setMode, theme, toggleTheme, openGlossary, openTour } = useUx();
  const [devMenuOpen, setDevMenuOpen] = useState(false);
  const [helpMenuOpen, setHelpMenuOpen] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const devMenuRef = useRef<HTMLDivElement | null>(null);
  const helpMenuRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setDevMenuOpen(false);
        setHelpMenuOpen(false);
        setMobileMenuOpen(false);
      }
    };
    const onClick = (e: MouseEvent) => {
      if (devMenuRef.current && !devMenuRef.current.contains(e.target as Node)) {
        setDevMenuOpen(false);
      }
      if (helpMenuRef.current && !helpMenuRef.current.contains(e.target as Node)) {
        setHelpMenuOpen(false);
      }
    };
    document.addEventListener("keydown", onKey);
    document.addEventListener("mousedown", onClick);
    return () => {
      document.removeEventListener("keydown", onKey);
      document.removeEventListener("mousedown", onClick);
    };
  }, []);

  const activeDev = DEV_TABS.find((d) => d.id === activeTab);

  const selectTab = (tab: ActiveTab) => {
    onTabChange(tab);
    setDevMenuOpen(false);
    setMobileMenuOpen(false);
  };

  return (
    <>
      <header className="top-header">
        <div className="header-inner">
          {/* Brand */}
          <button
            type="button"
            className="brand-group brand-btn"
            onClick={() => selectTab("home")}
            aria-label="Mandate Studio Home"
          >
            <div className="brand-mark" aria-hidden="true">
              <ShieldCheck size={19} />
            </div>
            <div className="brand-text">
              <div className="brand-title">
                Mandate Studio <span className="version-pill">v0.6.0</span>
              </div>
              <div className="brand-subtitle">
                {mode === "simple"
                  ? "Safe permissions for AI assistants"
                  : humanKeyThumbprint
                    ? `WebCrypto ECDSA P-256 · ${chainValid ? "Chain Verified" : "Chain Tampered"}`
                    : "Initializing WebCrypto…"}
              </div>
            </div>
          </button>

          {/* Desktop Primary Nav + For Developers Dropdown */}
          <nav className="nav-tabs desktop-only" aria-label="Main navigation" role="tablist">
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === "home"}
              className={`nav-tab ${activeTab === "home" ? "active" : ""}`}
              onClick={() => selectTab("home")}
            >
              <Home size={15} aria-hidden="true" />
              Home
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === "stories"}
              className={`nav-tab ${activeTab === "stories" ? "active" : ""}`}
              onClick={() => selectTab("stories")}
            >
              <Sparkles size={15} aria-hidden="true" />
              Try It
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === "wallet"}
              className={`nav-tab ${activeTab === "wallet" ? "active" : ""}`}
              onClick={() => selectTab("wallet")}
            >
              <Wallet size={15} aria-hidden="true" />
              My Wallet
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === "activity"}
              className={`nav-tab ${activeTab === "activity" ? "active" : ""}`}
              onClick={() => selectTab("activity")}
            >
              <Activity size={15} aria-hidden="true" />
              Activity
              {ledgerCount > 0 && (
                <span className={`tab-badge ${chainValid ? "" : "danger"}`}>{ledgerCount}</span>
              )}
            </button>

            {/* For Developers Dropdown */}
            <div className="nav-dropdown" ref={devMenuRef}>
              <button
                type="button"
                className={`nav-tab nav-dev-trigger ${activeDev ? "active" : ""}`}
                aria-expanded={devMenuOpen}
                aria-haspopup="menu"
                onClick={() => setDevMenuOpen((v) => !v)}
              >
                <Code2 size={15} aria-hidden="true" />
                <span>{activeDev ? `Dev: ${activeDev.label}` : "For developers"}</span>
                <ChevronDown size={14} aria-hidden="true" />
              </button>

              {devMenuOpen && (
                <div className="nav-dropdown-menu" role="menu" aria-label="Developer tools">
                  <div className="nav-dropdown-header">
                    Developer &amp; Security Workbench
                  </div>
                  {DEV_TABS.map((item) => {
                    const Icon = item.icon;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        role="menuitem"
                        className={`nav-dropdown-item ${activeTab === item.id ? "active" : ""}`}
                        onClick={() => selectTab(item.id)}
                      >
                        <Icon size={16} aria-hidden="true" />
                        <div>
                          <div className="nav-dropdown-label">{item.label}</div>
                          <div className="nav-dropdown-desc">{item.desc}</div>
                        </div>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
          </nav>

          {/* Right Controls: Simple/Expert toggle, Theme, Help, Wallet PWA, Mobile Menu */}
          <div className="header-right-actions">
            <div className="mode-switch" role="group" aria-label="Display complexity">
              <button
                type="button"
                className={`mode-switch-btn ${mode === "simple" ? "active" : ""}`}
                aria-pressed={mode === "simple"}
                onClick={() => setMode("simple")}
              >
                Simple
              </button>
              <button
                type="button"
                className={`mode-switch-btn ${mode === "expert" ? "active" : ""}`}
                aria-pressed={mode === "expert"}
                onClick={() => setMode("expert")}
              >
                Expert
              </button>
            </div>

            <button
              type="button"
              className="header-icon-btn desktop-only"
              onClick={toggleTheme}
              aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
              title={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
            >
              {theme === "dark" ? <Sun size={16} /> : <Moon size={16} />}
            </button>

            <div className="nav-dropdown" ref={helpMenuRef}>
              <button
                type="button"
                className="header-icon-btn"
                aria-label="Help, guided tour, and glossary"
                aria-expanded={helpMenuOpen}
                aria-haspopup="menu"
                onClick={() => setHelpMenuOpen((v) => !v)}
              >
                <HelpCircle size={17} />
              </button>

              {helpMenuOpen && (
                <div className="nav-dropdown-menu nav-dropdown-right" role="menu">
                  <button
                    type="button"
                    role="menuitem"
                    className="nav-dropdown-item"
                    onClick={() => {
                      setHelpMenuOpen(false);
                      openTour();
                    }}
                  >
                    <Compass size={16} aria-hidden="true" />
                    <div>
                      <div className="nav-dropdown-label">Take 1-minute tour</div>
                      <div className="nav-dropdown-desc">Quick walkthrough of Mandate Studio</div>
                    </div>
                  </button>
                  <button
                    type="button"
                    role="menuitem"
                    className="nav-dropdown-item"
                    onClick={() => {
                      setHelpMenuOpen(false);
                      openGlossary();
                    }}
                  >
                    <BookOpen size={16} aria-hidden="true" />
                    <div>
                      <div className="nav-dropdown-label">Plain-English Glossary</div>
                      <div className="nav-dropdown-desc">Every term explained without jargon</div>
                    </div>
                  </button>
                </div>
              )}
            </div>

            <a href="./wallet/" className="wallet-pwa-link desktop-only">
              <Smartphone size={14} aria-hidden="true" />
              <span>Phone App ↗</span>
            </a>

            <button
              type="button"
              className="header-icon-btn mobile-only"
              aria-label={mobileMenuOpen ? "Close developer menu" : "Open developer menu"}
              aria-expanded={mobileMenuOpen}
              onClick={() => setMobileMenuOpen((v) => !v)}
            >
              {mobileMenuOpen ? <X size={18} /> : <Menu size={18} />}
            </button>
          </div>
        </div>

        {/* Mobile Slide-down Drawer for Developer Tools & Phone App */}
        {mobileMenuOpen && (
          <div className="mobile-drawer" role="dialog" aria-label="More tools">
            <div className="mobile-drawer-section">
              <div className="mobile-drawer-heading">For developers</div>
              <div className="mobile-drawer-grid">
                {DEV_TABS.map((item) => {
                  const Icon = item.icon;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      className={`mobile-drawer-item ${activeTab === item.id ? "active" : ""}`}
                      onClick={() => selectTab(item.id)}
                    >
                      <Icon size={16} aria-hidden="true" />
                      <span>{item.label}</span>
                    </button>
                  );
                })}
              </div>
            </div>
            <div className="mobile-drawer-footer">
              <button
                type="button"
                className="mobile-drawer-item"
                onClick={toggleTheme}
              >
                {theme === "dark" ? <Sun size={16} aria-hidden="true" /> : <Moon size={16} aria-hidden="true" />}
                <span>{theme === "dark" ? "Light theme" : "Dark theme"}</span>
              </button>
              <a href="./wallet/" className="wallet-pwa-link">
                <Smartphone size={15} aria-hidden="true" />
                <span>Open Phone Wallet App ↗</span>
              </a>
            </div>
          </div>
        )}
      </header>

      {/* Mobile Bottom Tab Bar */}
      <nav className="mobile-bottom-nav mobile-only" aria-label="Mobile navigation">
        <button
          type="button"
          className={`mobile-nav-item ${activeTab === "home" ? "active" : ""}`}
          onClick={() => selectTab("home")}
        >
          <Home size={20} aria-hidden="true" />
          <span>Home</span>
        </button>
        <button
          type="button"
          className={`mobile-nav-item ${activeTab === "stories" ? "active" : ""}`}
          onClick={() => selectTab("stories")}
        >
          <Sparkles size={20} aria-hidden="true" />
          <span>Try It</span>
        </button>
        <button
          type="button"
          className={`mobile-nav-item ${activeTab === "wallet" ? "active" : ""}`}
          onClick={() => selectTab("wallet")}
        >
          <Wallet size={20} aria-hidden="true" />
          <span>Wallet</span>
        </button>
        <button
          type="button"
          className={`mobile-nav-item ${activeTab === "activity" ? "active" : ""}`}
          onClick={() => selectTab("activity")}
        >
          <Activity size={20} aria-hidden="true" />
          <span>
            Activity{ledgerCount > 0 ? ` (${ledgerCount})` : ""}
          </span>
        </button>
      </nav>
    </>
  );
}
