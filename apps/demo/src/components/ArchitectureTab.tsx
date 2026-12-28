export function ArchitectureTab() {
  const flowSteps = [
    {
      num: "01",
      title: "Human Passkey",
      desc: "Human approves scope, spend cap & TTL using device Passkey (WebAuthn ES256) or local ECDSA P-256 key. Zero biometric orbs.",
    },
    {
      num: "02",
      title: "Signed Mandate",
      desc: "Portable JSON/SD-JWT mandate embeds the Agent's public JWK thumbprint, allowed scopes, spend ceiling, and expiry.",
    },
    {
      num: "03",
      title: "Agent Request Signature",
      desc: "Before calling any MCP tool or API, the AI Agent signs the canonical request + unique nonce with its bound private key.",
    },
    {
      num: "04",
      title: "Edge Verifier (<30ms)",
      desc: "2-line middleware checks Human sig, Agent sig, Nonce replay, Kill-Switch revocation cache, TTL, Scope, and Spend cap.",
    },
    {
      num: "05",
      title: "Signed Receipt",
      desc: "Verifier emits a tamper-evident Cryptographic Execution Receipt for both ALLOWED and BLOCKED calls (audit & chargebacks).",
    },
  ];

  const rows = [
    {
      dim: "Proves Human Intent & Limits",
      mandate: "Yes (Passkey-signed scope + € cap)",
      captcha: "No (only anti-bot friction)",
      worldId: "Identity only (no action limits)",
      ciam: "Per-tenant login only",
    },
    {
      dim: "Cross-Platform Portability",
      mandate: "Yes (works across any MCP / API)",
      captcha: "Per-site challenge",
      worldId: "App-specific ZK proof",
      ciam: "Locked to 1 company tenant",
    },
    {
      dim: "Non-Payment Actions (CRM, Email)",
      mandate: "Native (arbitrary scopes)",
      captcha: "No",
      worldId: "No",
      ciam: "Partial (OAuth scopes)",
    },
    {
      dim: "Special Hardware Required",
      mandate: "None (existing phone/laptop)",
      captcha: "None",
      worldId: "Biometric Orb required",
      ciam: "None",
    },
    {
      dim: "Universal Human Kill-Switch",
      mandate: "1-click instant revocation",
      captcha: "None",
      worldId: "None",
      ciam: "Fragmented per SaaS",
    },
    {
      dim: "Open Standard & Starting Cost",
      mandate: "Open-source · $0 Free tier",
      captcha: "Proprietary",
      worldId: "Proprietary token ecosystem",
      ciam: "Pro from $240–$249/mo",
    },
  ];

  return (
    <div>
      <div className="hero-strip">
        <div>
          <h1>Protocol Flow &amp; Market Positioning</h1>
          <p>
            An open, neutral delegation layer — Let&apos;s Encrypt + Stripe for human-to-agent
            authority — complementary to MCP, Google AP2, and existing payment rails.
          </p>
        </div>
      </div>

      <div className="panel" style={{ marginBottom: 22 }}>
        <div className="panel-header">
          <h2 className="panel-title">End-to-End Cryptographic Delegation Flow</h2>
          <span className="mono" style={{ fontSize: 11.5, color: "var(--accent-cyan)" }}>
            Passkey → Mandate → Agent Sig → Edge Verifier → Signed Receipt
          </span>
        </div>
        <div className="panel-body">
          <div className="flow-grid">
            {flowSteps.map((st) => (
              <div key={st.num} className="flow-node">
                <div className="flow-num">STAGE {st.num}</div>
                <div className="flow-title">{st.title}</div>
                <div className="flow-desc">{st.desc}</div>
              </div>
            ))}
          </div>
          <div className="notice-box info" style={{ marginTop: 0 }}>
            <strong>Kill-Switch Side-Channel:</strong> Revoking a mandate in the Human Vault writes
            its <code className="mono">mandate_id</code> to the Edge Revocation Cache immediately.
            Every subsequent agent request fails Stage 04 with{" "}
            <code className="mono">MANDATE_REVOKED</code> — even if the mandate has remaining budget
            and TTL.
          </div>
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          <h2 className="panel-title">Comparison vs Existing Approaches</h2>
        </div>
        <div className="panel-body" style={{ padding: 0 }}>
          <div style={{ overflowX: "auto" }}>
            <table className="compare-table">
              <thead>
                <tr>
                  <th>Capability</th>
                  <th className="highlight-col">Mandate Protocol v0.1</th>
                  <th>CAPTCHAs / Bot Auth</th>
                  <th>World ID (Orbs)</th>
                  <th>Single-Tenant CIAM (Auth0 / Descope)</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.dim}>
                    <td style={{ fontWeight: 500 }}>{r.dim}</td>
                    <td className="highlight-col">{r.mandate}</td>
                    <td style={{ color: "var(--text-secondary)" }}>{r.captcha}</td>
                    <td style={{ color: "var(--text-secondary)" }}>{r.worldId}</td>
                    <td style={{ color: "var(--text-secondary)" }}>{r.ciam}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}
