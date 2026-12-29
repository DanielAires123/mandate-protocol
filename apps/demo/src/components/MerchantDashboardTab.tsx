import { useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Globe,
  Link2,
  PlugZap,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Store,
  Unplug,
  Webhook,
  X,
  XCircle,
} from "lucide-react";
import type {
  CurrencyCode,
  HashChainLedgerEntry,
  ReasonCode,
  RevocationWebhookEvent,
  SignedExecutionReceipt,
} from "../types/mandate";
import { formatMoney } from "../utils/budgetFx";
import { verifyCanonicalPayload } from "../crypto/mandateCrypto";
import { verifyHashChain } from "../crypto/studioCrypto";

interface MerchantDashboardTabProps {
  ledger: HashChainLedgerEntry[];
  revocationWebhooks: RevocationWebhookEvent[];
  verifierPublicJwk?: JsonWebKey;
}

interface RemoteMerchantStats {
  total_requests?: number;
  allowed?: number;
  denied?: number;
  step_up_required?: number;
  spend_by_currency?: Record<string, number>;
  denials_by_reason?: Record<string, number>;
}

type FeedFilter = "ALL" | "ALLOWED" | "DENIED" | "STEP_UP";

interface DrawerVerification {
  chainValid: boolean;
  chainReason: string;
  sigValid: boolean | null;
  checkedAt: string;
}

export function MerchantDashboardTab({
  ledger,
  revocationWebhooks,
  verifierPublicJwk,
}: MerchantDashboardTabProps) {
  const [apiUrl, setApiUrl] = useState("http://localhost:8787");
  const [connectedUrl, setConnectedUrl] = useState<string | null>(null);
  const [connecting, setConnecting] = useState(false);
  const [apiNotice, setApiNotice] = useState<string | null>(null);
  const [remoteReceipts, setRemoteReceipts] = useState<SignedExecutionReceipt[]>([]);
  const [remoteStats, setRemoteStats] = useState<RemoteMerchantStats | null>(null);
  const [remoteWebhooks, setRemoteWebhooks] = useState<RevocationWebhookEvent[]>([]);
  const [sseConnected, setSseConnected] = useState(false);
  const [filter, setFilter] = useState<FeedFilter>("ALL");

  const [selectedEntry, setSelectedEntry] = useState<HashChainLedgerEntry | null>(null);
  const [drawerVerification, setDrawerVerification] = useState<DrawerVerification | null>(null);
  const [reVerifying, setReVerifying] = useState(false);

  const eventSourceRef = useRef<EventSource | null>(null);

  const disconnectApi = () => {
    if (eventSourceRef.current) {
      eventSourceRef.current.close();
      eventSourceRef.current = null;
    }
    setConnectedUrl(null);
    setSseConnected(false);
    setRemoteReceipts([]);
    setRemoteStats(null);
    setRemoteWebhooks([]);
    setApiNotice(null);
  };

  useEffect(() => {
    return () => {
      if (eventSourceRef.current) {
        eventSourceRef.current.close();
        eventSourceRef.current = null;
      }
    };
  }, []);

  const connectToVerifierApi = async () => {
    const trimmed = apiUrl.trim().replace(/\/+$/, "");
    if (!trimmed) return;
    disconnectApi();
    setConnecting(true);
    setApiNotice(null);

    try {
      const [statsRes, receiptsRes] = await Promise.all([
        fetch(`${trimmed}/v1/merchant/stats`, { headers: { Accept: "application/json" } }),
        fetch(`${trimmed}/v1/merchant/receipts`, { headers: { Accept: "application/json" } }),
      ]);

      if (!statsRes.ok && !receiptsRes.ok) {
        throw new Error(`Verifier API returned HTTP ${statsRes.status} / ${receiptsRes.status}`);
      }

      if (statsRes.ok) {
        const statsJson = (await statsRes.json()) as RemoteMerchantStats;
        setRemoteStats(statsJson);
      }

      if (receiptsRes.ok) {
        const receiptsJson = (await receiptsRes.json()) as
          | SignedExecutionReceipt[]
          | { receipts?: SignedExecutionReceipt[] };
        const list = Array.isArray(receiptsJson)
          ? receiptsJson
          : Array.isArray(receiptsJson.receipts)
          ? receiptsJson.receipts
          : [];
        setRemoteReceipts(list);
      }

      setConnectedUrl(trimmed);

      // Subscribe to SSE /v1/merchant/events
      try {
        const es = new EventSource(`${trimmed}/v1/merchant/events`);
        eventSourceRef.current = es;
        es.onopen = () => setSseConnected(true);
        es.onmessage = (ev) => {
          try {
            const data = JSON.parse(ev.data) as {
              type?: string;
              receipt?: SignedExecutionReceipt;
              webhook?: RevocationWebhookEvent;
            };
            if (data.receipt) {
              setRemoteReceipts((prev) => [data.receipt!, ...prev.slice(0, 99)]);
            }
            if (data.type === "mandate.revoked" && data.webhook) {
              setRemoteWebhooks((prev) => [data.webhook!, ...prev]);
            }
          } catch {
            // Ignore malformed SSE frame
          }
        };
        es.onerror = () => {
          setSseConnected(false);
        };
      } catch {
        setSseConnected(false);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Unable to reach Verifier API";
      setApiNotice(
        `Could not connect to ${trimmed} (${msg}). Defaulting to the local in-browser ledger.`
      );
      setConnectedUrl(null);
    } finally {
      setConnecting(false);
    }
  };

  // Merge local in-browser ledger with any remote Verifier API receipts
  const combinedEntries: HashChainLedgerEntry[] = useMemo(() => {
    if (!connectedUrl || remoteReceipts.length === 0) {
      return [...ledger].reverse();
    }
    const remoteAsEntries: HashChainLedgerEntry[] = remoteReceipts.map((r, i) => ({
      index: ledger.length + i,
      prevHash: "remote-verifier-api",
      entryHash: r.verifier_signature.slice(0, 32),
      source: "verifier-api",
      timestamp: r.payload.verified_at,
      receipt: r,
    }));
    return [...remoteAsEntries, ...[...ledger].reverse()];
  }, [connectedUrl, remoteReceipts, ledger]);

  const allWebhooks = useMemo(
    () => [...remoteWebhooks, ...revocationWebhooks],
    [remoteWebhooks, revocationWebhooks]
  );

  // Metrics
  const stats = useMemo(() => {
    let allowed = 0;
    let denied = 0;
    let stepUp = 0;
    const spendByCurrency: Record<string, number> = {};
    const denialReasons: Record<string, number> = {};
    const agentsMap = new Map<
      string,
      { name: string; total: number; allowed: number; denied: number; spendCents: number }
    >();

    for (const entry of combinedEntries) {
      const p = entry.receipt.payload;
      const isAllowed = p.decision === "ALLOWED";
      const isStepUp = p.reason_code === "STEP_UP_REQUIRED";

      if (isAllowed) {
        allowed++;
        const curr = p.original_currency ?? p.currency ?? "EUR";
        const amt = p.original_amount_cents ?? p.amount_cents;
        spendByCurrency[curr] = (spendByCurrency[curr] ?? 0) + amt;
      } else {
        denied++;
        if (isStepUp) stepUp++;
        denialReasons[p.reason_code] = (denialReasons[p.reason_code] ?? 0) + 1;
      }

      const existing = agentsMap.get(p.agent_name) ?? {
        name: p.agent_name,
        total: 0,
        allowed: 0,
        denied: 0,
        spendCents: 0,
      };
      existing.total++;
      if (isAllowed) {
        existing.allowed++;
        existing.spendCents += p.amount_cents;
      } else {
        existing.denied++;
      }
      agentsMap.set(p.agent_name, existing);
    }

    const topAgents = Array.from(agentsMap.values()).sort((a, b) => b.total - a.total);
    const denialList = Object.entries(denialReasons)
      .map(([reason, count]) => ({ reason: reason as ReasonCode, count }))
      .sort((a, b) => b.count - a.count);

    return {
      total: remoteStats?.total_requests ?? combinedEntries.length,
      allowed: remoteStats?.allowed ?? allowed,
      denied: remoteStats?.denied ?? denied,
      stepUp: remoteStats?.step_up_required ?? stepUp,
      spendByCurrency: remoteStats?.spend_by_currency ?? spendByCurrency,
      denialList,
      maxDenialCount: Math.max(1, ...denialList.map((d) => d.count)),
      topAgents,
    };
  }, [combinedEntries, remoteStats]);

  const filteredEntries = useMemo(() => {
    return combinedEntries.filter((entry) => {
      const p = entry.receipt.payload;
      if (filter === "ALLOWED") return p.decision === "ALLOWED";
      if (filter === "DENIED") return p.decision === "BLOCKED";
      if (filter === "STEP_UP") return p.reason_code === "STEP_UP_REQUIRED";
      return true;
    });
  }, [combinedEntries, filter]);

  // Re-verify hash chain & receipt signature when opening receipt drawer
  const openReceiptDrawer = async (entry: HashChainLedgerEntry) => {
    setSelectedEntry(entry);
    setReVerifying(true);
    try {
      const chainRes = await verifyHashChain(ledger);
      const pubJwk = entry.receipt.verifier_public_jwk ?? verifierPublicJwk;
      let sigValid: boolean | null = null;
      if (pubJwk) {
        sigValid = await verifyCanonicalPayload(
          pubJwk,
          entry.receipt.payload,
          entry.receipt.verifier_signature
        );
      }
      setDrawerVerification({
        chainValid: chainRes.valid,
        chainReason: chainRes.reason,
        sigValid,
        checkedAt: new Date().toISOString(),
      });
    } finally {
      setReVerifying(false);
    }
  };

  return (
    <div className="merchant-dashboard">
      <div className="hero-strip">
        <div>
          <div className="hero-eyebrow">
            Mandate Protocol v0.6.0 · Merchant &amp; MCP Server Operator View
          </div>
          <h1>Merchant Dashboard</h1>
          <p>
            Real-time view of incoming mandated AI requests, denial reasons, multi-currency spend,
            kill-switch revocation webhooks, and verifiable execution receipts.
          </p>
        </div>
        <div className="merchant-source-pill">
          <span className={`pulse-dot ${connectedUrl ? "" : ""}`} />
          <Store size={13} />
          <span>
            {connectedUrl
              ? `Verifier API (${sseConnected ? "SSE Live" : "Polling"})`
              : "Local In-Browser Ledger"}
          </span>
        </div>
      </div>

      {/* Connect to a Verifier API panel */}
      <div className="card merchant-api-bar">
        <div className="merchant-api-row">
          <div className="merchant-api-label">
            <Globe size={15} color="var(--accent-cyan)" />
            <div>
              <div style={{ fontWeight: 600, fontSize: 13 }}>Connect to a Verifier API</div>
              <div style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>
                Reads <code className="mono">GET /v1/merchant/stats</code>,{" "}
                <code className="mono">/v1/merchant/receipts</code> &amp; subscribes to{" "}
                <code className="mono">/v1/merchant/events</code> (SSE). Falls back to local ledger automatically.
              </div>
            </div>
          </div>

          <div className="merchant-api-controls">
            <input
              type="url"
              className="text-input mono"
              style={{ width: 250, fontSize: 12 }}
              value={apiUrl}
              onChange={(e) => setApiUrl(e.target.value)}
              placeholder="http://localhost:8787"
              aria-label="Verifier API base URL"
            />
            {connectedUrl ? (
              <button type="button" className="btn-secondary" onClick={disconnectApi}>
                <Unplug size={13} />
                Disconnect
              </button>
            ) : (
              <button
                type="button"
                className="btn-primary"
                style={{ width: "auto", padding: "8px 14px", fontSize: 12.5 }}
                onClick={connectToVerifierApi}
                disabled={connecting}
              >
                <PlugZap size={13} />
                {connecting ? "Connecting…" : "Connect"}
              </button>
            )}
          </div>
        </div>

        {apiNotice && (
          <div className="merchant-api-notice">
            <AlertTriangle size={14} style={{ flexShrink: 0 }} />
            <span>{apiNotice}</span>
          </div>
        )}
      </div>

      {/* KPI Cards */}
      <div className="merchant-kpi-grid">
        <div className="card merchant-kpi-card">
          <div className="kpi-label">Incoming Requests</div>
          <div className="kpi-value">{stats.total}</div>
          <div className="kpi-sub">All verified AI tool calls</div>
        </div>
        <div className="card merchant-kpi-card allow">
          <div className="kpi-label">Allowed</div>
          <div className="kpi-value">{stats.allowed}</div>
          <div className="kpi-sub">Cryptographically authorized</div>
        </div>
        <div className="card merchant-kpi-card block">
          <div className="kpi-label">Denied / Blocked</div>
          <div className="kpi-value">{stats.denied}</div>
          <div className="kpi-sub">{stats.stepUp} awaiting Passkey Step-Up</div>
        </div>
        <div className="card merchant-kpi-card">
          <div className="kpi-label">Allowed Spend by Currency</div>
          {Object.keys(stats.spendByCurrency).length === 0 ? (
            <div className="kpi-value" style={{ fontSize: 18, color: "var(--text-muted)" }}>
              €0.00
            </div>
          ) : (
            <div className="merchant-currency-list">
              {Object.entries(stats.spendByCurrency).map(([curr, cents]) => (
                <span key={curr} className="currency-chip mono">
                  {curr}: <strong>{formatMoney(cents, curr as CurrencyCode)}</strong>
                </span>
              ))}
            </div>
          )}
          <div className="kpi-sub">Settled spend per currency</div>
        </div>
      </div>

      {/* Middle Analytics Row: Denial Breakdown Bar Chart + Top Agents + Signed Webhooks */}
      <div className="merchant-analytics-grid">
        {/* Denial-Reason Breakdown Bar Chart (pure CSS/SVG) */}
        <div className="card">
          <div className="card-header">
            <div className="card-title">
              <ShieldAlert size={15} color="var(--status-block-text)" />
              Denial-Reason Breakdown
            </div>
            <span className="pill neutral">{stats.denied} total</span>
          </div>
          {stats.denialList.length === 0 ? (
            <div className="empty-state" style={{ padding: "22px 12px" }}>
              No denials recorded yet. Trigger an over-limit, scam, or step-up simulation in Wallet
              View or Mandate Studio.
            </div>
          ) : (
            <div className="denial-bars">
              {stats.denialList.map((item) => {
                const pct = Math.round((item.count / Math.max(1, stats.denied)) * 100);
                const widthPct = Math.max(8, Math.round((item.count / stats.maxDenialCount) * 100));
                const isWarn = item.reason === "STEP_UP_REQUIRED";
                return (
                  <div key={item.reason} className="denial-bar-row">
                    <div className="denial-bar-meta">
                      <span className="mono" style={{ fontSize: 11.5 }}>{item.reason}</span>
                      <span className="mono" style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>
                        {item.count} ({pct}%)
                      </span>
                    </div>
                    <div className="denial-bar-track">
                      <div
                        className={`denial-bar-fill ${isWarn ? "warn" : "block"}`}
                        style={{ width: `${widthPct}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Top Agents / Assistants */}
        <div className="card">
          <div className="card-header">
            <div className="card-title">
              <Activity size={15} color="var(--accent-indigo-hover)" />
              Top Agents / Assistants
            </div>
            <span className="pill neutral">{stats.topAgents.length} seen</span>
          </div>
          {stats.topAgents.length === 0 ? (
            <div className="empty-state" style={{ padding: "22px 12px" }}>
              No agent activity yet.
            </div>
          ) : (
            <div className="merchant-agents-list">
              {stats.topAgents.slice(0, 6).map((ag) => (
                <div key={ag.name} className="merchant-agent-row">
                  <div>
                    <div style={{ fontWeight: 600, fontSize: 13 }}>{ag.name}</div>
                    <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                      {ag.allowed} allowed · {ag.denied} denied
                    </div>
                  </div>
                  <div className="mono" style={{ fontSize: 12.5, fontWeight: 600, color: "var(--status-allow-text)" }}>
                    {formatMoney(ag.spendCents, "EUR")}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Kill-Switch Revocations Received (Signed Webhooks) */}
        <div className="card">
          <div className="card-header">
            <div className="card-title">
              <Webhook size={15} color="var(--status-warn-text)" />
              Kill-Switch Webhooks
            </div>
            <span className="pill warn">{allWebhooks.length} received</span>
          </div>
          {allWebhooks.length === 0 ? (
            <div className="empty-state" style={{ padding: "22px 12px" }}>
              No revocations yet. Hit Freeze / Kill-Switch on any pass to see a signed{" "}
              <code className="mono">mandate.revoked</code> webhook arrive here.
            </div>
          ) : (
            <div className="merchant-webhook-list">
              {allWebhooks.map((wh) => (
                <div key={wh.id} className="merchant-webhook-item">
                  <div className="merchant-webhook-top">
                    <span className="pill block" style={{ fontSize: 10.5 }}>
                      Signed webhook received
                    </span>
                    <span className="mono" style={{ fontSize: 10.5, color: "var(--text-muted)" }}>
                      {new Date(wh.revoked_at).toLocaleTimeString()}
                    </span>
                  </div>
                  <div style={{ fontSize: 12.5, fontWeight: 600, marginTop: 4 }}>
                    mandate.revoked · {wh.agent_name}
                  </div>
                  <div className="mono" style={{ fontSize: 10.5, color: "var(--text-secondary)", marginTop: 2 }}>
                    {wh.mandate_id} · sig {wh.webhook_signature.slice(0, 18)}… ✓
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Live Incoming Mandated Requests Feed */}
      <div className="card">
        <div className="card-header">
          <div className="card-title">
            <Store size={15} color="var(--accent-cyan)" />
            Live Incoming Mandated Requests
          </div>
          <div className="merchant-filter-pills">
            {(["ALL", "ALLOWED", "DENIED", "STEP_UP"] as FeedFilter[]).map((f) => (
              <button
                key={f}
                type="button"
                className={`filter-pill ${filter === f ? "active" : ""}`}
                onClick={() => setFilter(f)}
              >
                {f === "ALL"
                  ? "All"
                  : f === "ALLOWED"
                  ? "Allowed"
                  : f === "DENIED"
                  ? "Denied"
                  : "Step-Up"}
              </button>
            ))}
          </div>
        </div>

        {filteredEntries.length === 0 ? (
          <div className="empty-state" style={{ padding: "28px 16px" }}>
            No matching receipts yet. Run any simulation in Wallet View, Mandate Studio, Delegation
            DAG, or Red Team Lab to populate the live merchant feed.
          </div>
        ) : (
          <div className="merchant-feed-table-wrap">
            <table className="merchant-feed-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Decision</th>
                  <th>Agent</th>
                  <th>Scope</th>
                  <th>Amount</th>
                  <th>Reason</th>
                  <th>Receipt</th>
                </tr>
              </thead>
              <tbody>
                {filteredEntries.map((entry) => {
                  const p = entry.receipt.payload;
                  const isAllowed = p.decision === "ALLOWED";
                  const isStepUp = p.reason_code === "STEP_UP_REQUIRED";
                  return (
                    <tr
                      key={`${entry.index}-${p.receipt_id}`}
                      className="merchant-feed-row"
                      onClick={() => void openReceiptDrawer(entry)}
                    >
                      <td className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                        {new Date(p.verified_at).toLocaleTimeString()}
                      </td>
                      <td>
                        <span
                          className={`pill ${
                            isAllowed ? "allow" : isStepUp ? "warn" : "block"
                          }`}
                        >
                          {isAllowed ? "ALLOWED" : isStepUp ? "STEP-UP" : "DENIED"}
                        </span>
                      </td>
                      <td style={{ fontWeight: 500 }}>{p.agent_name}</td>
                      <td className="mono" style={{ fontSize: 11.5 }}>{p.action_scope}</td>
                      <td className="mono" style={{ fontSize: 12 }}>
                        {p.original_currency && p.original_amount_cents !== undefined ? (
                          <span>
                            {formatMoney(p.original_amount_cents, p.original_currency)}{" "}
                            <span style={{ color: "var(--text-muted)" }}>
                              (≈ {formatMoney(p.amount_cents, p.currency)})
                            </span>
                          </span>
                        ) : (
                          formatMoney(p.amount_cents, p.currency)
                        )}
                      </td>
                      <td className="mono" style={{ fontSize: 11.5 }}>{p.reason_code}</td>
                      <td>
                        <button
                          type="button"
                          className="btn-ghost"
                          style={{ padding: "4px 8px", fontSize: 11.5 }}
                          onClick={(e) => {
                            e.stopPropagation();
                            void openReceiptDrawer(entry);
                          }}
                        >
                          Inspect &amp; Verify
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Receipt Detail Drawer with live Hash-Chain & Signature Re-Verification */}
      {selectedEntry && (
        <div
          className="merchant-drawer-backdrop"
          onClick={() => setSelectedEntry(null)}
          role="dialog"
          aria-modal="true"
          aria-label="Receipt detail and hash-chain verification"
        >
          <div className="merchant-drawer" onClick={(e) => e.stopPropagation()}>
            <div className="merchant-drawer-header">
              <div>
                <div className="mono" style={{ fontSize: 11, color: "var(--accent-cyan)" }}>
                  RECEIPT DETAIL &amp; HASH-CHAIN VERIFICATION
                </div>
                <div style={{ fontWeight: 700, fontSize: 16, marginTop: 2 }}>
                  {selectedEntry.receipt.payload.receipt_id}
                </div>
              </div>
              <button
                type="button"
                className="btn-ghost"
                onClick={() => setSelectedEntry(null)}
                aria-label="Close receipt drawer"
              >
                <X size={16} />
              </button>
            </div>

            <div className="merchant-drawer-body">
              <div className="drawer-verify-box">
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}>
                  <span style={{ fontWeight: 600, fontSize: 13, display: "flex", alignItems: "center", gap: 6 }}>
                    <Link2 size={14} color="var(--accent-indigo-hover)" />
                    Cryptographic Re-Verification
                  </span>
                  <button
                    type="button"
                    className="btn-ghost"
                    style={{ fontSize: 11.5, padding: "4px 8px" }}
                    onClick={() => void openReceiptDrawer(selectedEntry)}
                    disabled={reVerifying}
                  >
                    <RefreshCw size={12} />
                    {reVerifying ? "Verifying…" : "Re-Verify"}
                  </button>
                </div>

                {drawerVerification && (
                  <div className="drawer-verify-rows mono">
                    <div className={`drawer-verify-row ${drawerVerification.chainValid ? "ok" : "bad"}`}>
                      {drawerVerification.chainValid ? <CheckCircle2 size={14} /> : <XCircle size={14} />}
                      <span>Hash Chain: {drawerVerification.chainReason}</span>
                    </div>
                    <div
                      className={`drawer-verify-row ${
                        drawerVerification.sigValid === false ? "bad" : "ok"
                      }`}
                    >
                      {drawerVerification.sigValid === false ? (
                        <XCircle size={14} />
                      ) : (
                        <ShieldCheck size={14} />
                      )}
                      <span>
                        Verifier ECDSA Signature:{" "}
                        {drawerVerification.sigValid === true
                          ? "VALID ✓"
                          : drawerVerification.sigValid === false
                          ? "INVALID ✗"
                          : "Remote key (not locally imported)"}
                      </span>
                    </div>
                    <div className="drawer-hash-meta">
                      <div>prevHash: {selectedEntry.prevHash.slice(0, 36)}…</div>
                      <div>entryHash: {selectedEntry.entryHash.slice(0, 36)}…</div>
                    </div>
                  </div>
                )}
              </div>

              <div className="drawer-section-title">Verification Pipeline Steps</div>
              <div className="drawer-checks-list">
                {selectedEntry.receipt.payload.checks.map((step) => (
                  <div key={step.id} className="drawer-check-item">
                    <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                      {step.status === "PASS" ? (
                        <CheckCircle2 size={13} color="var(--status-allow-text)" />
                      ) : step.status === "FAIL" ? (
                        <XCircle size={13} color="var(--status-block-text)" />
                      ) : (
                        <Clock size={13} color="var(--text-muted)" />
                      )}
                      <span style={{ fontWeight: 600, fontSize: 12.5 }}>{step.label}</span>
                    </div>
                    <div className="mono" style={{ fontSize: 11, color: "var(--text-secondary)", marginTop: 2 }}>
                      {step.detail}
                    </div>
                  </div>
                ))}
              </div>

              <div className="drawer-section-title" style={{ marginTop: 16 }}>
                Signed Execution Receipt JSON
              </div>
              <pre className="json-pre" style={{ maxHeight: 260 }}>
                {JSON.stringify(selectedEntry.receipt, null, 2)}
              </pre>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
