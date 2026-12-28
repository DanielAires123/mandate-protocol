import { useState } from "react";
import { Radio, ChevronUp, ChevronDown, Copy, Check } from "lucide-react";
import type { LiveWirePacket } from "../types/mandate";

interface WireInspectorDrawerProps {
  packet: LiveWirePacket | null;
}

export function WireInspectorDrawer({ packet }: WireInspectorDrawerProps) {
  const [open, setOpen] = useState(false);
  const [view, setView] = useState<"mcp" | "http">("mcp");
  const [copied, setCopied] = useState(false);

  const displayText = packet
    ? view === "mcp"
      ? JSON.stringify(packet.mcpJsonRpc, null, 2)
      : Object.entries(packet.httpHeaders)
          .map(([k, v]) => `${k}: ${v}`)
          .join("\n")
    : '// Trigger any action in Mandate Studio, Delegation DAG, or Red Team Lab\n// to inspect the live MCP JSON-RPC _meta["protocol.mandate/authorization"] wire payload.';

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(displayText);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard may be unavailable in restricted contexts
    }
  };

  return (
    <aside className={`wire-drawer ${open ? "open" : ""}`} aria-label="Live Protocol Wire Inspector">
      <div className="wire-drawer-bar" onClick={() => setOpen((v) => !v)}>
        <div className="wire-bar-left">
          <span className={`wire-dot ${packet ? (packet.decision === "ALLOWED" ? "allow" : "block") : ""}`} />
          <Radio size={14} />
          <span className="wire-title">Live Wire Inspector</span>
          {packet ? (
            <span className="mono wire-meta">
              {packet.source} · {packet.decision} ({packet.reasonCode})
            </span>
          ) : (
            <span className="wire-meta">MCP JSON-RPC &amp; HTTP Headers</span>
          )}
        </div>
        <button type="button" className="wire-toggle-btn" aria-expanded={open}>
          {open ? <ChevronDown size={15} /> : <ChevronUp size={15} />}
        </button>
      </div>

      {open && (
        <div className="wire-drawer-body">
          <div className="wire-controls">
            <div className="segmented two-col" style={{ maxWidth: 340 }}>
              <button
                type="button"
                className={`seg-btn ${view === "mcp" ? "active" : ""}`}
                onClick={() => setView("mcp")}
              >
                MCP JSON-RPC (_meta)
              </button>
              <button
                type="button"
                className={`seg-btn ${view === "http" ? "active" : ""}`}
                onClick={() => setView("http")}
              >
                HTTP Headers
              </button>
            </div>
            <button type="button" className="btn-ghost" onClick={handleCopy}>
              {copied ? <Check size={13} /> : <Copy size={13} />}
              {copied ? "Copied" : "Copy Wire Payload"}
            </button>
          </div>
          <pre className="wire-pre mono">{displayText}</pre>
        </div>
      )}
    </aside>
  );
}
