import { useEffect, useRef, useState } from "react";
import {
  BookOpen,
  ChevronDown,
  Compass,
  FileCheck2,
  Flame,
  GitBranch,
  HelpCircle,
  Menu,
  Moon,
  Network,
  ShieldCheck,
  Smartphone,
  Store,
  Sun,
  Terminal,
  X,
} from "lucide-react";
import { useUx } from "../context/UxContext";
import { SealMark } from "./SealMark";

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
    label: "Studio builder",
    desc: "Custom rules, presets, and edge verifier",
    icon: ShieldCheck,
  },
  {
    id: "merchant",
    label: "Merchant dashboard",
    desc: "Store receipts, stats, and webhooks",
    icon: Store,
  },
  {
    id: "delegation",
    label: "Delegation graph",
    desc: "Multi-agent sub-passes and privacy",
    icon: GitBranch,
  },
  {
    id: "attack-lab",
    label: "Red team lab",
    desc: "Prompt-injection and replay checks",
    icon: Flame,
  },
  {
    id: "ledger",
    label: "Forensic ledger",
    desc: "Hash chain, tamper test, and JSON verifier",
    icon: FileCheck2,
  },
  {
    id: "mcp-guard",
    label: "MCP guard",
    desc: "Drop-in middleware snippets",
    icon: Terminal,
  },
  {
    id: "architecture",
    label: "Architecture",
    desc: "Protocol flow and comparisons",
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
  ledgerCount,
  chainValid,
}: HeaderProps) {
  const { mode, setMode, theme, toggleTheme, dataSpace, requestDataSpace, openGlossary, openTour } = useUx();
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
          <button
            type="button"
            className="brand-group brand-btn"
            onClick={() => selectTab("home")}
            aria-label="Mandate Studio Home"
          >
            <div className="brand-mark" aria-hidden="true">
              <SealMark variant="intact" size={22} />
            </div>
            <div className="brand-title">Mandate Studio</div>
          </button>

          <nav className="nav-primary desktop-only" aria-label="Main navigation" role="tablist">
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === "home"}
              className={`nav-tab ${activeTab === "home" ? "active" : ""}`}
              onClick={() => selectTab("home")}
            >
              Home
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === "stories"}
              className={`nav-tab ${activeTab === "stories" ? "active" : ""}`}
              onClick={() => selectTab("stories")}
            >
              Try It
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === "wallet"}
              className={`nav-tab ${activeTab === "wallet" ? "active" : ""}`}
              onClick={() => selectTab("wallet")}
            >
              My Wallet
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === "activity"}
              className={`nav-tab ${activeTab === "activity" ? "active" : ""}`}
              onClick={() => selectTab("activity")}
            >
              Activity{ledgerCount > 0 ? ` (${ledgerCount})` : ""}
              {!chainValid && ledgerCount > 0 ? " !" : ""}
            </button>

            <div className="nav-dropdown" ref={devMenuRef}>
              <button
                type="button"
                className={`nav-tab nav-dev-trigger ${activeDev ? "active" : ""}`}
                aria-expanded={devMenuOpen}
                aria-haspopup="menu"
                onClick={() => setDevMenuOpen((v) => !v)}
              >
                <span>{activeDev ? activeDev.label : "For developers"}</span>
                <ChevronDown size={14} aria-hidden="true" />
              </button>

              {devMenuOpen && (
                <div className="nav-dropdown-menu dev-dropdown" role="menu" aria-label="Developer tools">
                  <div className="nav-dropdown-header">Developer tools</div>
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
                        <Icon size={15} aria-hidden="true" />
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

          <div className="header-controls">
            <div className="space-switch" role="group" aria-label="Data space">
              <button
                type="button"
                className={`space-switch-btn ${dataSpace === "real" ? "active real" : ""}`}
                onClick={() => requestDataSpace("real")}
              >
                My data
              </button>
              <button
                type="button"
                className={`space-switch-btn ${dataSpace === "practice" ? "active practice" : ""}`}
                onClick={() => requestDataSpace("practice")}
              >
                Practice
              </button>
            </div>

            <div className="mode-toggle desktop-only" role="group" aria-label="Display complexity">
              <button
                type="button"
                className={`mode-btn ${mode === "simple" ? "active" : ""}`}
                aria-pressed={mode === "simple"}
                onClick={() => setMode("simple")}
              >
                Simple
              </button>
              <button
                type="button"
                className={`mode-btn ${mode === "expert" ? "active" : ""}`}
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
              {theme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
            </button>

            <div className="nav-dropdown" ref={helpMenuRef}>
              <button
                type="button"
                className="header-icon-btn"
                aria-label="Help, tour, and glossary"
                aria-expanded={helpMenuOpen}
                aria-haspopup="menu"
                onClick={() => setHelpMenuOpen((v) => !v)}
              >
                <HelpCircle size={15} />
              </button>

              {helpMenuOpen && (
                <div className="nav-dropdown-menu nav-dropdown-right help-dropdown" role="menu">
                  <button
                    type="button"
                    role="menuitem"
                    className="nav-dropdown-item"
                    onClick={() => {
                      setHelpMenuOpen(false);
                      openTour();
                    }}
                  >
                    <Compass size={15} aria-hidden="true" />
                    <div>
                      <div className="nav-dropdown-label">Guided tour</div>
                      <div className="nav-dropdown-desc">Quick overview of how passes work</div>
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
                    <BookOpen size={15} aria-hidden="true" />
                    <div>
                      <div className="nav-dropdown-label">Glossary</div>
                      <div className="nav-dropdown-desc">Plain definitions of protocol terms</div>
                    </div>
                  </button>
                  <a
                    role="menuitem"
                    className="nav-dropdown-item"
                    href="./wallet/"
                    onClick={() => setHelpMenuOpen(false)}
                  >
                    <Smartphone size={15} aria-hidden="true" />
                    <div>
                      <div className="nav-dropdown-label">Phone wallet app</div>
                      <div className="nav-dropdown-desc">Install Mandate Wallet on your phone</div>
                    </div>
                  </a>
                </div>
              )}
            </div>

            <button
              type="button"
              className="header-icon-btn mobile-only mobile-menu-btn"
              aria-label={mobileMenuOpen ? "Close menu" : "Open menu"}
              aria-expanded={mobileMenuOpen}
              onClick={() => setMobileMenuOpen((v) => !v)}
            >
              {mobileMenuOpen ? <X size={18} /> : <Menu size={18} />}
            </button>
          </div>
        </div>
      </header>

      {mobileMenuOpen && (
        <div className="mobile-drawer" role="dialog" aria-label="Navigation menu">
          <div className="mobile-drawer-section">
            <div className="mobile-drawer-label">Navigate</div>
            <button type="button" className={`mobile-nav-item ${activeTab === "home" ? "active" : ""}`} onClick={() => selectTab("home")}>Home</button>
            <button type="button" className={`mobile-nav-item ${activeTab === "stories" ? "active" : ""}`} onClick={() => selectTab("stories")}>Try It</button>
            <button type="button" className={`mobile-nav-item ${activeTab === "wallet" ? "active" : ""}`} onClick={() => selectTab("wallet")}>My Wallet</button>
            <button type="button" className={`mobile-nav-item ${activeTab === "activity" ? "active" : ""}`} onClick={() => selectTab("activity")}>Activity</button>
          </div>
          <div className="mobile-drawer-section">
            <div className="mobile-drawer-label">For developers</div>
            {DEV_TABS.map((item) => (
              <button
                key={item.id}
                type="button"
                className={`mobile-nav-item ${activeTab === item.id ? "active" : ""}`}
                onClick={() => selectTab(item.id)}
              >
                {item.label}
              </button>
            ))}
          </div>
          <div className="mobile-drawer-section mobile-drawer-footer">
            <button type="button" className="mobile-nav-item" onClick={() => setMode(mode === "simple" ? "expert" : "simple")}>
              {mode === "simple" ? "Switch to Expert mode" : "Switch to Simple mode"}
            </button>
            <button type="button" className="mobile-nav-item" onClick={toggleTheme}>
              {theme === "dark" ? "Light theme" : "Dark theme"}
            </button>
            <a className="mobile-nav-item" href="./wallet/">Phone wallet app</a>
          </div>
        </div>
      )}
    </>
  );
}
