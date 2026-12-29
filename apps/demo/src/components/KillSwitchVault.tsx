import { useEffect, useState } from "react";
import { Power, Clock, KeyRound, Fingerprint, ShieldCheck, ShieldAlert } from "lucide-react";
import type { AuditLogEntry, MandateStatus, SignedMandate } from "../types/mandate";
import { formatEur } from "../crypto/mandateCrypto";
import { formatRecurringResetCountdown } from "../utils/budgetFx";

interface KillSwitchVaultProps {
  mandates: SignedMandate[];
  auditLog: AuditLogEntry[];
  onRevokeMandate: (mandateId: string) => void;
  onInspectReceipt: (entry: AuditLogEntry) => void;
}

function getStatus(mandate: SignedMandate, nowMs: number): MandateStatus {
  if (mandate.runtime.revoked_at) return "REVOKED";
  if (nowMs > new Date(mandate.payload.expires_at).getTime()) return "EXPIRED";
  return "ACTIVE";
}

function formatCountdown(expiresAtIso: string, nowMs: number): string {
  const diffSec = Math.max(0, Math.floor((new Date(expiresAtIso).getTime() - nowMs) / 1000));
  const mins = Math.floor(diffSec / 60);
  const secs = diffSec % 60;
  return `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
}

export function KillSwitchVault({
  mandates,
  auditLog,
  onRevokeMandate,
  onInspectReceipt,
}: KillSwitchVaultProps) {
  const [nowMs, setNowMs] = useState(() => Date.now());

  useEffect(() => {
    const timer = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, []);

  const activeCount = mandates.filter((m) => getStatus(m, nowMs) === "ACTIVE").length;

  return (
    <section className="panel vault-section" aria-labelledby="step3-title">
      <div className="panel-header">
        <div className="panel-title-group">
          <span className="step-badge">STEP 3</span>
          <h2 id="step3-title" className="panel-title">
            Human Kill-Switch Vault &amp; Cryptographic Audit Log
          </h2>
        </div>
        <span className="mono tabular" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
          {activeCount} active · {mandates.length} total mandates · {auditLog.length} events
        </span>
      </div>

      <div className="panel-body">
        {mandates.length === 0 ? (
          <div className="empty-state">No mandates issued yet.</div>
        ) : (
          <div className="vault-grid">
            {mandates.map((m) => {
              const status = getStatus(m, nowMs);
              const remainingCents = Math.max(0, m.payload.max_spend_cents - m.runtime.spent_cents);
              const pct =
                m.payload.max_spend_cents > 0
                  ? Math.round((remainingCents / m.payload.max_spend_cents) * 100)
                  : 0;
              const barTone =
                status !== "ACTIVE" || pct === 0 ? "empty" : pct <= 25 ? "low" : "healthy";

              return (
                <article
                  key={m.payload.mandate_id}
                  className={`mandate-card ${status === "REVOKED" ? "revoked" : ""}`}
                >
                  <div className="mandate-card-head">
                    <div>
                      <div style={{ fontWeight: 600, fontSize: 14.5 }}>{m.payload.agent_name}</div>
                      <div
                        className="mono"
                        style={{
                          fontSize: 11,
                          color: "var(--text-muted)",
                          display: "inline-flex",
                          alignItems: "center",
                          gap: 5,
                          marginTop: 2,
                        }}
                      >
                        {m.payload.issuer_auth_method === "webauthn-passkey" ? (
                          <>
                            <Fingerprint size={12} color="var(--accent-cyan)" /> WebAuthn Passkey
                          </>
                        ) : (
                          <>
                            <KeyRound size={12} color="var(--accent-cyan)" /> ECDSA P-256
                          </>
                        )}
                      </div>
                    </div>

                    <span className={`status-pill ${status.toLowerCase()}`}>
                      {status === "ACTIVE" && <span className="pulse-dot" />}
                      {status}
                    </span>
                  </div>

                  <div className="key-strip">
                    <span>id: {m.payload.mandate_id}</span>
                    <span>·</span>
                    <span>agent: {m.payload.agent_key_thumbprint}</span>
                  </div>

                  {m.payload.recurring_budget && (
                    <div className="recurring-mini-badge mono">
                      ↻ {formatRecurringResetCountdown(m.payload.recurring_budget.next_reset_at, nowMs)} ·{" "}
                      {m.payload.recurring_budget.reset_label}
                    </div>
                  )}

                  <div className="scope-pills">
                    {m.payload.scopes.map((sc) => (
                      <span key={sc} className="scope-pill">
                        {sc}
                      </span>
                    ))}
                  </div>

                  <div>
                    <div
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        fontSize: 12,
                        color: "var(--text-secondary)",
                      }}
                    >
                      <span>Remaining Budget</span>
                      <span className="mono tabular" style={{ color: "var(--text-primary)" }}>
                        {formatEur(remainingCents)} / {formatEur(m.payload.max_spend_cents)}
                      </span>
                    </div>
                    <div className="progress-track">
                      <div className={`progress-fill ${barTone}`} style={{ width: `${pct}%` }} />
                    </div>
                  </div>

                  <div className="mandate-card-footer">
                    <div
                      className="mono tabular"
                      style={{
                        fontSize: 12,
                        color: status === "ACTIVE" ? "var(--text-secondary)" : "var(--text-muted)",
                        display: "inline-flex",
                        alignItems: "center",
                        gap: 6,
                      }}
                    >
                      <Clock size={13} />
                      {status === "REVOKED"
                        ? `Revoked ${new Date(m.runtime.revoked_at!).toLocaleTimeString()}`
                        : status === "EXPIRED"
                        ? "Expired"
                        : `TTL ${formatCountdown(m.payload.expires_at, nowMs)}`}
                    </div>

                    <button
                      type="button"
                      className="btn-kill"
                      disabled={status !== "ACTIVE"}
                      onClick={() => onRevokeMandate(m.payload.mandate_id)}
                    >
                      <Power size={13} />
                      {status === "REVOKED" ? "Revoked" : "Revoke Now (Kill-Switch)"}
                    </button>
                  </div>
                </article>
              );
            })}
          </div>
        )}

        <div>
          <h3 style={{ margin: "4px 0 10px", fontSize: 13.5, fontWeight: 600 }}>
            Chronological Audit Log
          </h3>
          {auditLog.length === 0 ? (
            <div className="empty-state" style={{ padding: 20 }}>
              Every allowed and blocked agent call will appear here with its signed receipt.
            </div>
          ) : (
            <div className="audit-table-wrap">
              <table className="audit-table">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Agent</th>
                    <th>Action / Scope</th>
                    <th>Amount</th>
                    <th>Verdict</th>
                    <th>Receipt</th>
                  </tr>
                </thead>
                <tbody>
                  {auditLog.map((entry) => (
                    <tr key={entry.id}>
                      <td className="mono tabular" style={{ color: "var(--text-muted)" }}>
                        {new Date(entry.timestamp).toLocaleTimeString()}
                      </td>
                      <td className="mono">{entry.agent_name}</td>
                      <td>
                        <span className="mono" style={{ color: "#c7d2fe" }}>
                          {entry.action_scope}
                        </span>
                        {entry.simulated_tamper && (
                          <span
                            className="mono"
                            style={{ marginLeft: 6, fontSize: 10.5, color: "var(--status-warn-text)" }}
                          >
                            [TAMPERED]
                          </span>
                        )}
                        {entry.simulated_replay && (
                          <span
                            className="mono"
                            style={{ marginLeft: 6, fontSize: 10.5, color: "var(--status-warn-text)" }}
                          >
                            [REPLAY]
                          </span>
                        )}
                      </td>
                      <td className="mono tabular">{formatEur(entry.amount_cents)}</td>
                      <td>
                        <span
                          className={`status-pill ${
                            entry.decision === "ALLOWED" ? "active" : "revoked"
                          }`}
                        >
                          {entry.decision === "ALLOWED" ? (
                            <ShieldCheck size={12} />
                          ) : (
                            <ShieldAlert size={12} />
                          )}
                          {entry.decision}
                          {entry.reason_code !== "OK" ? ` · ${entry.reason_code}` : ""}
                        </span>
                      </td>
                      <td>
                        <button
                          type="button"
                          className="btn-ghost mono"
                          onClick={() => onInspectReceipt(entry)}
                        >
                          Inspect
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
