import { useState } from "react";
import { Copy, Check, Terminal, ShieldCheck } from "lucide-react";

type Framework = "mcp" | "express" | "worker";

const SNIPPETS: Record<Framework, { label: string; filename: string; code: string }> = {
  mcp: {
    label: "MCP Server (2-Line Guard)",
    filename: "server.ts",
    code: `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { InMemoryMandateStore } from "@mandate-protocol/sdk";
import { withMandateGuard } from "@mandate-protocol/mcp-middleware"; // Line 1

const store = new InMemoryMandateStore();
const server = new McpServer({ name: "acme-commerce-mcp", version: "1.0.0" });

server.tool(
  "create_checkout",
  { amountCents: z.number(), currency: z.literal("EUR") },
  withMandateGuard(async (args, extra) => { // Line 2
    // Runs ONLY if Human Passkey signature, Agent key binding, Nonce, Kill-Switch, TTL,
    // Audience, Scope, and Cumulative Spend Cap all verify cryptographically.
    return {
      content: [{ type: "text", text: \`Charged €\${(args.amountCents / 100).toFixed(2)} (jti \${extra.mandateContext.mandate.payload.jti})\` }],
    };
  }, {
    requiredScope: "payments:create",
    target: "mcp://acme-commerce/create_checkout",
    expectedAudience: "https://api.acme-commerce.example",
    trustedHumanKeys: { [humanSub]: humanPublicKeySpki },
    store,
    extractAmount: (args) => args.amountCents / 100,
    extractCurrency: (args) => args.currency,
  })
);`,
  },
  express: {
    label: "Express / Node API",
    filename: "routes/checkout.ts",
    code: `import express from "express";
import { InMemoryMandateStore } from "@mandate-protocol/sdk";
import { createExpressMandateMiddleware } from "@mandate-protocol/mcp-middleware"; // Line 1

const app = express();
const store = new InMemoryMandateStore();
app.use(express.json());

app.post(
  "/api/v1/purchase",
  createExpressMandateMiddleware({ // Line 2
    requiredScope: "payments:create",
    target: "https://api.acme-commerce.example/api/v1/purchase",
    expectedAudience: "https://api.acme-commerce.example",
    trustedHumanKeys: { [humanSub]: humanPublicKeySpki },
    store,
  }),
  (req, res) => {
    // req.mandateContext holds the verified mandate, remaining budget, and signed receipt
    res.json({ ok: true, receipt: req.mandateContext?.receipt });
  }
);`,
  },
  worker: {
    label: "Cloudflare Worker (<30ms Edge)",
    filename: "worker.ts",
    code: `import { InMemoryMandateStore } from "@mandate-protocol/sdk";
import { createFetchMandateMiddleware } from "@mandate-protocol/mcp-middleware"; // Line 1

const guard = createFetchMandateMiddleware({ // Line 2
  requiredScope: "payments:create",
  target: "https://api.acme-commerce.example/api/v1/purchase",
  expectedAudience: "https://api.acme-commerce.example",
  trustedHumanKeys: { [humanSub]: humanPublicKeySpki },
  store: new InMemoryMandateStore(),
});

export default {
  fetch(request: Request): Promise<Response> {
    return guard(request, async (_req, ctx) => {
      return Response.json({ status: "executed", receipt: ctx.receipt });
    });
  },
};`,
  },
};

export function McpGuardTab() {
  const [framework, setFramework] = useState<Framework>("mcp");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const copy = async (key: string, text: string) => {
    await navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1600);
  };

  const current = SNIPPETS[framework];

  return (
    <div>
      <div className="hero-strip">
        <div>
          <h1>Drop-In 2-Line MCP &amp; API Guard</h1>
          <p>
            Accept autonomous AI agents on write endpoints without exposing your API to prompt
            injection, runaway spend, or unattributable chargebacks.
          </p>
        </div>
      </div>

      <div className="panel" style={{ marginBottom: 20 }}>
        <div className="panel-header">
          <div className="panel-title-group">
            <Terminal size={16} color="var(--accent-cyan)" />
            <h2 className="panel-title">Install Open-Source Middleware</h2>
          </div>
          <button
            type="button"
            className="btn-ghost"
            onClick={() => copy("install", "npm install @mandate-protocol/mcp-middleware")}
          >
            {copiedKey === "install" ? <Check size={13} /> : <Copy size={13} />}
            {copiedKey === "install" ? "Copied" : "Copy"}
          </button>
        </div>
        <div className="panel-body" style={{ padding: "14px 20px" }}>
          <code className="mono" style={{ fontSize: 13, color: "var(--accent)" }}>
            $ npm install @mandate-protocol/mcp-middleware
          </code>
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          <div className="nav-tabs">
            {(Object.keys(SNIPPETS) as Framework[]).map((fw) => (
              <button
                key={fw}
                type="button"
                className={`nav-tab ${framework === fw ? "active" : ""}`}
                onClick={() => setFramework(fw)}
              >
                {SNIPPETS[fw].label}
              </button>
            ))}
          </div>
          <button
            type="button"
            className="btn-ghost"
            onClick={() => copy(framework, current.code)}
          >
            {copiedKey === framework ? <Check size={13} /> : <Copy size={13} />}
            {copiedKey === framework ? "Copied snippet" : "Copy snippet"}
          </button>
        </div>

        <div className="panel-body">
          <div className="json-box">
            <div className="json-box-header">
              <span className="mono">{current.filename}</span>
              <span className="mono" style={{ color: "var(--status-allow-text)" }}>
                Zero external runtime dependencies · WebCrypto native
              </span>
            </div>
            <pre className="json-pre" style={{ maxHeight: 460 }}>
              {current.code}
            </pre>
          </div>

          <div
            style={{
              marginTop: 16,
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))",
              gap: 12,
            }}
          >
            {[
              "Verifies Human Passkey / ECDSA P-256 mandate signature",
              "Verifies Agent request signature against bound public JWK",
              "Enforces nonce replay protection & instant Kill-Switch KV",
              "Emits a signed Cryptographic Execution Receipt for SOC 2 / disputes",
            ].map((item) => (
              <div
                key={item}
                style={{
                  background: "var(--bg-elevated)",
                  border: "1px solid var(--border-subtle)",
                  borderRadius: "var(--radius-sm)",
                  padding: "11px 13px",
                  display: "flex",
                  gap: 8,
                  alignItems: "flex-start",
                  fontSize: 12,
                  color: "var(--text-secondary)",
                }}
              >
                <ShieldCheck size={15} color="var(--status-allow-text)" style={{ flexShrink: 0, marginTop: 2 }} />
                <span>{item}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
