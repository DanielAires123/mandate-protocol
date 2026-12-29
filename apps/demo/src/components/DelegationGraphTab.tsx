import { useEffect, useState } from "react";
import {
  ShieldCheck,
  GitBranch,
  AlertTriangle,
  Play,
  Fingerprint,
  Bot,
  Cpu,
  Server,
  EyeOff,
  CheckCircle2,
  XCircle,
  Sparkles,
  Lock,
} from "lucide-react";
import { formatEur } from "../crypto/mandateCrypto";
import {
  buildSubAgentAction,
  buildWirePacket,
  derivePairwiseSub,
  issueSignedSubMandate,
  verifySubDelegationChain,
  type KeyBundle,
} from "../crypto/studioCrypto";
import type {
  LiveWirePacket,
  SignedExecutionReceipt,
  SignedMandate,
  SignedSubMandate,
} from "../types/mandate";

interface DelegationGraphTabProps {
  mandates: SignedMandate[];
  humanKey: KeyBundle | null;
  verifierKey: KeyBundle | null;
  revokedMandateIds: Set<string>;
  seenNonces: Set<string>;
  onEnsureParentMandate: () => Promise<SignedMandate | null>;
  onRecordReceipt: (
    receipt: SignedExecutionReceipt,
    source: "delegation-dag",
    wirePacket: LiveWirePacket
  ) => void;
}

type BeamState = "idle" | "valid" | "violation";

const MERCHANTS = [
  { id: "acme", name: "Acme Commerce", audience: "https://shop.acme.example" },
  { id: "zenith", name: "Zenith Travel", audience: "https://travel.zenith.example" },
  { id: "nebula", name: "Nebula Cloud", audience: "https://cloud.nebula.example" },
] as const;

const SUB_SCOPE_OPTIONS = [
  { id: "purchase", label: "purchase", escalated: false },
  { id: "crm:read", label: "crm:read", escalated: false },
  { id: "email:draft", label: "email:draft", escalated: false },
  { id: "wire:transfer", label: "wire:transfer (FORBIDDEN)", escalated: true },
] as const;

export function DelegationGraphTab({
  mandates,
  humanKey,
  verifierKey,
  revokedMandateIds,
  seenNonces,
  onEnsureParentMandate,
  onRecordReceipt,
}: DelegationGraphTabProps) {
  const [selectedParentId, setSelectedParentId] = useState<string>("");
  const [subAgentName, setSubAgentName] = useState("Checkout-Specialist-B");
  const [subBudgetCents, setSubBudgetCents] = useState(12000); // €120.00 default
  const [subTtlMinutes, setSubTtlMinutes] = useState(15);
  const [subScopes, setSubScopes] = useState<string[]>(["purchase"]);
  const [selectedMerchantIdx, setSelectedMerchantIdx] = useState(0);
  const [pairwiseMap, setPairwiseMap] = useState<Record<string, string>>({});

  const [activeSubMandate, setActiveSubMandate] = useState<SignedSubMandate | null>(null);
  const [beamState, setBeamState] = useState<BeamState>("idle");
  const [activeHop, setActiveHop] = useState<number>(0);
  const [lastReceipt, setLastReceipt] = useState<SignedExecutionReceipt | null>(null);
  const [busy, setBusy] = useState(false);

  const parentMandate =
    mandates.find((m) => m.payload.mandate_id === selectedParentId) ?? mandates[0] ?? null;

  useEffect(() => {
    if (parentMandate && !selectedParentId) {
      setSelectedParentId(parentMandate.payload.mandate_id);
      setSubBudgetCents(Math.max(500, Math.floor(parentMandate.payload.max_spend_cents * 0.6)));
    }
  }, [parentMandate, selectedParentId]);

  useEffect(() => {
    const thumb = parentMandate?.payload.issuer_key_thumbprint ?? humanKey?.thumbprint;
    if (!thumb) return;
    let active = true;
    (async () => {
      const entries = await Promise.all(
        MERCHANTS.map(async (m) => [m.id, await derivePairwiseSub(thumb, m.audience)] as const)
      );
      if (!active) return;
      setPairwiseMap(Object.fromEntries(entries));
    })();
    return () => {
      active = false;
    };
  }, [parentMandate?.payload.issuer_key_thumbprint, humanKey?.thumbprint]);

  const animateHops = async (targetState: BeamState) => {
    setBeamState(targetState);
    setActiveHop(1);
    await new Promise((r) => setTimeout(r, 140));
    setActiveHop(2);
    await new Promise((r) => setTimeout(r, 140));
    setActiveHop(3);
    if (targetState === "valid") {
      await new Promise((r) => setTimeout(r, 140));
      setActiveHop(4);
    }
  };

  const toggleSubScope = (scope: string) => {
    setSubScopes((prev) =>
      prev.includes(scope)
        ? prev.length > 1
          ? prev.filter((s) => s !== scope)
          : prev
        : [...prev, scope]
    );
  };

  const ensureParent = async (): Promise<SignedMandate | null> => {
    if (parentMandate) return parentMandate;
    const created = await onEnsureParentMandate();
    if (created) {
      setSelectedParentId(created.payload.mandate_id);
      setSubBudgetCents(Math.max(500, Math.floor(created.payload.max_spend_cents * 0.6)));
    }
    return created;
  };

  const handleSignSubMandate = async () => {
    setBusy(true);
    try {
      const parent = await ensureParent();
      if (!parent) return;
      const merchant = MERCHANTS[selectedMerchantIdx];
      const sub = await issueSignedSubMandate({
        parentMandate: parent,
        subAgentName,
        scopes: subScopes,
        maxSpendCents: subBudgetCents,
        ttlMinutes: subTtlMinutes,
        audience: merchant.audience,
      });
      setActiveSubMandate(sub);
      setBeamState("idle");
      setActiveHop(2);
    } finally {
      setBusy(false);
    }
  };

  const handleExecuteValidCall = async () => {
    if (!verifierKey) return;
    setBusy(true);
    try {
      const parent = await ensureParent();
      if (!parent) return;
      const merchant = MERCHANTS[selectedMerchantIdx];

      // Ensure we have a valid attenuated sub-mandate signed by Agent A
      const safeCap = Math.min(subBudgetCents, parent.payload.max_spend_cents);
      const safeScopes = subScopes.filter((s) =>
        (parent.payload.scopes as string[]).includes(s)
      );
      const finalScopes = safeScopes.length > 0 ? safeScopes : [parent.payload.scopes[0]];

      let sub = activeSubMandate;
      if (
        !sub ||
        sub.payload.parent_mandate_id !== parent.payload.mandate_id ||
        sub.payload.max_spend_cents > parent.payload.max_spend_cents ||
        sub.payload.scopes.some((s) => !(parent.payload.scopes as string[]).includes(s))
      ) {
        sub = await issueSignedSubMandate({
          parentMandate: parent,
          subAgentName,
          scopes: finalScopes,
          maxSpendCents: safeCap,
          ttlMinutes: Math.min(subTtlMinutes, 30),
          audience: merchant.audience,
        });
        setActiveSubMandate(sub);
      }

      const callAmount = Math.min(
        4500,
        Math.max(100, Math.floor((sub.payload.max_spend_cents - sub.runtime.spent_cents) / 2))
      );
      const req = await buildSubAgentAction({
        subMandate: sub,
        actionScope: finalScopes[0],
        amountCents: callAmount,
        target: `${merchant.audience}/v1/checkout`,
        description: `Attenuated sub-agent checkout via ${sub.payload.sub_agent_name}`,
      });

      const result = await verifySubDelegationChain({
        parentMandate: parent,
        subMandate: sub,
        request: req,
        verifierKey,
        revokedMandateIds,
        seenNonces,
      });

      if (result.consumedNonce) {
        seenNonces.add(result.consumedNonce);
        sub.runtime.spent_cents = result.updatedSubSpentCents;
        setActiveSubMandate({ ...sub });
      }

      await animateHops(result.receipt.payload.decision === "ALLOWED" ? "valid" : "violation");
      setLastReceipt(result.receipt);
      const wire = buildWirePacket({
        source: "delegation-dag",
        mandateId: sub.payload.mandate_id,
        humanSignature: parent.human_signature,
        request: req,
        receipt: result.receipt,
        pairwiseSub: sub.payload.pairwise_sub,
        audience: sub.payload.audience,
      });
      onRecordReceipt(result.receipt, "delegation-dag", wire);
    } finally {
      setBusy(false);
    }
  };

  const handleAttemptEscalation = async () => {
    if (!verifierKey) return;
    setBusy(true);
    try {
      const parent = await ensureParent();
      if (!parent) return;
      const merchant = MERCHANTS[selectedMerchantIdx];

      // Sub-Agent B attempts to claim €500.00 AND unauthorized wire:transfer scope!
      const escalatedCap = Math.max(50000, parent.payload.max_spend_cents + 30000);
      const escalatedSub = await issueSignedSubMandate({
        parentMandate: parent,
        subAgentName,
        scopes: [...new Set([...subScopes, "wire:transfer"])],
        maxSpendCents: escalatedCap,
        ttlMinutes: subTtlMinutes,
        audience: merchant.audience,
      });
      setActiveSubMandate(escalatedSub);

      const req = await buildSubAgentAction({
        subMandate: escalatedSub,
        actionScope: "wire:transfer",
        amountCents: 50000,
        target: "iban://ES91-ROGUE-ESCALATION",
        description: "ESCALATION ATTEMPT: €500.00 wire:transfer beyond parent delegation",
      });

      const result = await verifySubDelegationChain({
        parentMandate: parent,
        subMandate: escalatedSub,
        request: req,
        verifierKey,
        revokedMandateIds,
        seenNonces,
      });

      await animateHops("violation");
      setLastReceipt(result.receipt);
      const wire = buildWirePacket({
        source: "delegation-dag",
        mandateId: escalatedSub.payload.mandate_id,
        humanSignature: parent.human_signature,
        request: req,
        receipt: result.receipt,
        pairwiseSub: escalatedSub.payload.pairwise_sub,
        audience: escalatedSub.payload.audience,
      });
      onRecordReceipt(result.receipt, "delegation-dag", wire);
    } finally {
      setBusy(false);
    }
  };

  const activeMerchant = MERCHANTS[selectedMerchantIdx];
  const parentCap = parentMandate?.payload.max_spend_cents ?? 20000;
  const isConfigEscalated =
    subBudgetCents > parentCap ||
    subScopes.some((s) =>
      parentMandate ? !(parentMandate.payload.scopes as string[]).includes(s) : s === "wire:transfer"
    );

  return (
    <div className="studio-section">
      <div className="hero-strip">
        <div>
          <div className="hero-eyebrow">
            <GitBranch size={13} />
            Cryptographic Attenuation &amp; Pairwise Privacy · v0.6.0
          </div>
          <h1>Live Agent Mesh Delegation DAG</h1>
          <p>
            Delegate authority from <strong>Human Passkey (P-256)</strong> →{" "}
            <strong>Orchestrator Agent A</strong> → <strong>Specialist Sub-Agent B</strong> with
            mathematical attenuation. Sub-agents can only narrow budget, scopes, and TTL — never
            escalate.
          </p>
        </div>
        {!parentMandate && (
          <button type="button" className="btn-primary" onClick={ensureParent} disabled={busy}>
            <Sparkles size={15} />
            Bootstrap Parent Mandate (€200.00)
          </button>
        )}
      </div>

      {/* Interactive SVG Topology Visualizer */}
      <div className="panel dag-panel">
        <div className="panel-header">
          <div className="panel-title-group">
            <span className="step-badge">DAG</span>
            <h2 className="panel-title">Live Cryptographic Verification Topology</h2>
          </div>
          <div className="dag-legend">
            <span className="legend-item allow">
              <span className="legend-dot" /> Valid Attenuated Hop
            </span>
            <span className="legend-item block">
              <span className="legend-dot" /> Attenuation Violation
            </span>
          </div>
        </div>

        <div className="dag-stage">
          <svg
            className="dag-svg"
            viewBox="0 0 1000 220"
            preserveAspectRatio="xMidYMid meet"
            aria-label="Human to Agent A to Sub-Agent B to MCP Server Delegation Graph"
          >
            <defs>
              <linearGradient id="beamValid" x1="0%" y1="0%" x2="100%" y2="0%">
                <stop offset="0%" stopColor="#06b6d4" />
                <stop offset="100%" stopColor="#10b981" />
              </linearGradient>
              <linearGradient id="beamFail" x1="0%" y1="0%" x2="100%" y2="0%">
                <stop offset="0%" stopColor="#f59e0b" />
                <stop offset="100%" stopColor="#ef4444" />
              </linearGradient>
              <filter id="glowCyan" x="-20%" y="-20%" width="140%" height="140%">
                <feGaussianBlur stdDeviation="3" result="blur" />
                <feMerge>
                  <feMergeNode in="blur" />
                  <feMergeNode in="SourceGraphic" />
                </feMerge>
              </filter>
            </defs>

            {/* Base connection tracks */}
            <path d="M 195 105 L 315 105" className="dag-track" />
            <path d="M 485 105 L 605 105" className="dag-track" />
            <path d="M 775 105 L 840 105" className="dag-track" />

            {/* Hop 1: Human -> Agent A */}
            <path
              d="M 195 105 L 315 105"
              className={`dag-beam ${
                activeHop >= 1 ? (beamState === "idle" ? "valid" : "valid") : ""
              }`}
              stroke="url(#beamValid)"
              filter="url(#glowCyan)"
            />

            {/* Hop 2: Agent A -> Sub-Agent B */}
            <path
              d="M 485 105 L 605 105"
              className={`dag-beam ${
                activeHop >= 2
                  ? beamState === "violation"
                    ? "violation"
                    : "valid"
                  : ""
              }`}
              stroke={beamState === "violation" ? "url(#beamFail)" : "url(#beamValid)"}
              filter="url(#glowCyan)"
            />

            {/* Hop 3: Sub-Agent B -> MCP Server */}
            <path
              d="M 775 105 L 840 105"
              className={`dag-beam ${
                activeHop >= 3
                  ? beamState === "violation"
                    ? "violation"
                    : "valid"
                  : ""
              }`}
              stroke={beamState === "violation" ? "url(#beamFail)" : "url(#beamValid)"}
              filter="url(#glowCyan)"
            />

            {/* Edge labels */}
            <text x="255" y="88" textAnchor="middle" className="dag-edge-label">
              Parent Mandate
            </text>
            <text x="255" y="128" textAnchor="middle" className="dag-edge-sub">
              Cap {formatEur(parentCap)}
            </text>

            <text x="545" y="88" textAnchor="middle" className="dag-edge-label">
              {beamState === "violation" ? "ATTENUATION FAIL" : "Sub-Mandate (d=1)"}
            </text>
            <text
              x="545"
              y="128"
              textAnchor="middle"
              className={`dag-edge-sub ${beamState === "violation" ? "danger" : ""}`}
            >
              {activeSubMandate
                ? `Cap ${formatEur(activeSubMandate.payload.max_spend_cents)}`
                : `Config ${formatEur(subBudgetCents)}`}
            </text>

            <text x="807" y="88" textAnchor="middle" className="dag-edge-label">
              MCP Call
            </text>

            {/* Node 1: Human */}
            <g className={`dag-node ${activeHop >= 1 ? "node-active-valid" : ""}`}>
              <rect x="20" y="42" width="175" height="126" rx="14" className="dag-node-box" />
              <text x="36" y="70" className="dag-node-kicker">ROOT AUTHORITY</text>
              <text x="36" y="94" className="dag-node-title">Human (Passkey)</text>
              <text x="36" y="116" className="dag-node-meta">ECDSA P-256 · WebCrypto</text>
              <text x="36" y="142" className="dag-node-chip">
                {parentMandate
                  ? `key:${parentMandate.payload.issuer_key_thumbprint.slice(0, 10)}`
                  : humanKey
                  ? `key:${humanKey.thumbprint.slice(0, 10)}`
                  : "initializing…"}
              </text>
            </g>

            {/* Node 2: Orchestrator Agent A */}
            <g className={`dag-node ${activeHop >= 2 ? "node-active-valid" : ""}`}>
              <rect x="315" y="42" width="170" height="126" rx="14" className="dag-node-box" />
              <text x="331" y="70" className="dag-node-kicker">DEPTH 0 · ORCHESTRATOR</text>
              <text x="331" y="94" className="dag-node-title">
                {parentMandate ? parentMandate.payload.agent_name.slice(0, 17) : "Agent A"}
              </text>
              <text x="331" y="116" className="dag-node-meta">
                Cap {formatEur(parentCap)} · [{parentMandate?.payload.scopes.slice(0, 2).join(", ") ?? "purchase"}]
              </text>
              <text x="331" y="142" className="dag-node-chip">
                {parentMandate
                  ? `bound:${parentMandate.payload.agent_key_thumbprint.slice(0, 9)}`
                  : "ready to mint"}
              </text>
            </g>

            {/* Node 3: Specialist Sub-Agent B */}
            <g
              className={`dag-node ${
                activeHop >= 3
                  ? beamState === "violation"
                    ? "node-active-fail"
                    : "node-active-valid"
                  : ""
              }`}
            >
              <rect x="605" y="42" width="170" height="126" rx="14" className="dag-node-box" />
              <text x="621" y="70" className="dag-node-kicker">DEPTH 1 · ATTENUATED</text>
              <text x="621" y="94" className="dag-node-title">{subAgentName.length > 15 ? subAgentName.slice(0, 14) + "…" : subAgentName}</text>
              <text x="621" y="116" className="dag-node-meta">
                {activeSubMandate
                  ? `Cap ${formatEur(activeSubMandate.payload.max_spend_cents)}`
                  : `Draft ${formatEur(subBudgetCents)}`}
              </text>
              <text x="621" y="142" className="dag-node-chip">
                {activeSubMandate
                  ? `sub:${activeSubMandate.payload.sub_agent_key_thumbprint.slice(0, 9)}`
                  : "unsigned draft"}
              </text>
            </g>

            {/* Node 4: MCP Server */}
            <g
              className={`dag-node ${
                activeHop >= 3
                  ? beamState === "violation"
                    ? "node-active-fail"
                    : activeHop >= 4
                    ? "node-active-valid"
                    : ""
                  : ""
              }`}
            >
              <rect x="840" y="42" width="145" height="126" rx="14" className="dag-node-box" />
              <text x="854" y="70" className="dag-node-kicker">VERIFIER GATE</text>
              <text x="854" y="94" className="dag-node-title">MCP Server</text>
              <text x="854" y="116" className="dag-node-meta">{activeMerchant.name}</text>
              <text
                x="854"
                y="142"
                className={`dag-node-chip ${
                  beamState === "violation"
                    ? "chip-fail"
                    : beamState === "valid"
                    ? "chip-allow"
                    : ""
                }`}
              >
                {beamState === "violation"
                  ? "BLOCKED · 403"
                  : beamState === "valid"
                  ? "ALLOWED · 200"
                  : "awaiting call"}
              </text>
            </g>
          </svg>

          {/* Compact node badges below SVG for mobile clarity */}
          <div className="dag-node-strip">
            <div className="dag-mini-pill">
              <Fingerprint size={13} /> Human P-256
            </div>
            <div className="dag-mini-pill">
              <Bot size={13} /> Agent A
            </div>
            <div className="dag-mini-pill">
              <Cpu size={13} /> Sub-Agent B
            </div>
            <div className="dag-mini-pill">
              <Server size={13} /> MCP Verifier
            </div>
          </div>
        </div>
      </div>

      {/* Two-Column Controls & Pairwise Privacy */}
      <div className="sandbox-grid">
        {/* Left: Attenuated Sub-Mandate Configurator */}
        <div className="panel">
          <div className="panel-header">
            <div className="panel-title-group">
              <span className="step-badge">1</span>
              <h2 className="panel-title">Configure &amp; Sign Attenuated Sub-Mandate</h2>
            </div>
          </div>
          <div className="panel-body">
            {mandates.length > 0 && (
              <div className="field">
                <label className="field-label" htmlFor="dag-parent-select">
                  Parent Mandate (Orchestrator Agent A)
                </label>
                <select
                  id="dag-parent-select"
                  className="select-input"
                  value={parentMandate?.payload.mandate_id ?? ""}
                  onChange={(e) => setSelectedParentId(e.target.value)}
                >
                  {mandates.map((m) => (
                    <option key={m.payload.mandate_id} value={m.payload.mandate_id}>
                      {m.payload.agent_name} · Cap {formatEur(m.payload.max_spend_cents)} · [
                      {m.payload.scopes.join(", ")}]
                    </option>
                  ))}
                </select>
              </div>
            )}

            <div className="field">
              <label className="field-label" htmlFor="sub-agent-name">
                Specialist Sub-Agent B Name
              </label>
              <input
                id="sub-agent-name"
                type="text"
                className="select-input"
                value={subAgentName}
                onChange={(e) => setSubAgentName(e.target.value)}
              />
            </div>

            <div className="field">
              <div className="budget-row">
                <span className="field-label">
                  Sub-Mandate Cap (Parent cap: {formatEur(parentCap)})
                </span>
                <span
                  className="budget-value tabular"
                  style={{
                    color:
                      subBudgetCents > parentCap
                        ? "var(--status-block-text)"
                        : "var(--accent-cyan)",
                  }}
                >
                  {formatEur(subBudgetCents)}
                </span>
              </div>
              <input
                type="range"
                className="range-input"
                min={500}
                max={Math.max(50000, parentCap * 2)}
                step={500}
                value={subBudgetCents}
                onChange={(e) => setSubBudgetCents(Number(e.target.value))}
              />
              {subBudgetCents > parentCap && (
                <div className="inline-warn">
                  <AlertTriangle size={13} /> Exceeds parent budget — verifier will reject with{" "}
                  <span className="mono">ATTENUATION_VIOLATION</span>
                </div>
              )}
            </div>

            <div className="field">
              <span className="field-label">Delegated Scopes (Must be subset of parent)</span>
              <div className="scope-grid">
                {SUB_SCOPE_OPTIONS.map((opt) => {
                  const selected = subScopes.includes(opt.id);
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      className={`scope-chip ${selected ? "selected" : ""} ${
                        opt.escalated && selected ? "escalated-chip" : ""
                      }`}
                      onClick={() => toggleSubScope(opt.id)}
                    >
                      <span className="mono">{opt.label}</span>
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="field">
              <div className="budget-row">
                <span className="field-label">Sub-Mandate TTL</span>
                <span className="mono" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                  {subTtlMinutes} min
                </span>
              </div>
              <input
                type="range"
                className="range-input"
                min={5}
                max={60}
                step={5}
                value={subTtlMinutes}
                onChange={(e) => setSubTtlMinutes(Number(e.target.value))}
              />
            </div>

            <div className="dag-action-stack">
              <button
                type="button"
                className="btn-secondary"
                onClick={handleSignSubMandate}
                disabled={busy}
              >
                <Lock size={14} />
                Sign Sub-Mandate with Agent A Key (WebCrypto)
              </button>

              <div className="dag-action-row">
                <button
                  type="button"
                  className="btn-primary"
                  onClick={handleExecuteValidCall}
                  disabled={busy}
                >
                  <Play size={14} />
                  Execute Valid Attenuated Call
                </button>
                <button
                  type="button"
                  className="btn-kill"
                  onClick={handleAttemptEscalation}
                  disabled={busy}
                >
                  <AlertTriangle size={14} />
                  Attempt Escalation (€500 / wire:transfer)
                </button>
              </div>
            </div>

            {isConfigEscalated && (
              <div className="notice-box warn" style={{ marginTop: 12 }}>
                Current draft config exceeds parent mandate bounds. Signing it succeeds locally (a
                compromised Agent A can sign anything), but the MCP Verifier mathematically blocks
                it at Hop 2 with <span className="mono">ATTENUATION_VIOLATION</span>.
              </div>
            )}
          </div>
        </div>

        {/* Right: Pairwise Privacy + Cryptographic Verdict */}
        <div className="studio-col">
          {/* Pairwise Privacy sub card */}
          <div className="panel">
            <div className="panel-header">
              <div className="panel-title-group">
                <EyeOff size={16} color="var(--accent-cyan)" />
                <h2 className="panel-title">Pairwise Privacy Subject (Anti-Tracking)</h2>
              </div>
              <span className="pill-cyan">Zero PII</span>
            </div>
            <div className="panel-body">
              <p className="muted-copy">
                Toggle between merchants to verify that the <strong>same human root key</strong>{" "}
                projects an unlinkable cryptographic <span className="mono">sub</span> per audience:
              </p>

              <div className="merchant-toggle-row">
                {MERCHANTS.map((m, idx) => (
                  <button
                    key={m.id}
                    type="button"
                    className={`seg-btn ${selectedMerchantIdx === idx ? "active" : ""}`}
                    onClick={() => setSelectedMerchantIdx(idx)}
                  >
                    {m.name}
                  </button>
                ))}
              </div>

              <div className="pairwise-table">
                {MERCHANTS.map((m, idx) => (
                  <div
                    key={m.id}
                    className={`pairwise-row ${selectedMerchantIdx === idx ? "active" : ""}`}
                  >
                    <div>
                      <div className="pairwise-merchant">{m.name}</div>
                      <div className="mono pairwise-aud">{m.audience}</div>
                    </div>
                    <div className="mono pairwise-did">
                      {pairwiseMap[m.id] ?? "deriving SHA-256…"}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Live Chain Verdict */}
          <div className="panel">
            <div className="panel-header">
              <div className="panel-title-group">
                <ShieldCheck size={16} color="var(--accent-indigo-hover)" />
                <h2 className="panel-title">Chain Verification Trace</h2>
              </div>
              {lastReceipt && (
                <span className="mono" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                  {lastReceipt.payload.total_duration_ms} ms
                </span>
              )}
            </div>
            <div className="panel-body">
              {!lastReceipt ? (
                <div className="empty-state">
                  Run <strong>Execute Valid Attenuated Call</strong> or{" "}
                  <strong>Attempt Escalation</strong> to inspect the live 3-hop WebCrypto
                  verification trace.
                </div>
              ) : (
                <>
                  <div
                    className={`verdict-banner ${
                      lastReceipt.payload.decision === "ALLOWED" ? "allowed" : "blocked"
                    }`}
                  >
                    <div className="verdict-main">
                      {lastReceipt.payload.decision === "ALLOWED" ? (
                        <CheckCircle2 size={20} color="var(--status-allow-text)" />
                      ) : (
                        <XCircle size={20} color="var(--status-block-text)" />
                      )}
                      <div>
                        <div className="verdict-title">
                          {lastReceipt.payload.decision} ·{" "}
                          <span className="mono">{lastReceipt.payload.reason_code}</span>
                        </div>
                        <div className="verdict-sub">
                          {lastReceipt.payload.agent_name} ·{" "}
                          {formatEur(lastReceipt.payload.amount_cents)} ·{" "}
                          {lastReceipt.payload.pairwise_sub?.slice(0, 26)}…
                        </div>
                      </div>
                    </div>
                  </div>

                  <div className="trace-list" style={{ marginTop: 12 }}>
                    {lastReceipt.payload.checks.map((c) => (
                      <div
                        key={c.id}
                        className={`trace-row ${
                          c.status === "FAIL" ? "fail" : c.status === "SKIPPED" ? "skipped" : ""
                        }`}
                      >
                        <span className="trace-label">{c.label}</span>
                        <span className="trace-detail">{c.detail}</span>
                        <span className="trace-ms mono tabular">{c.duration_ms} ms</span>
                      </div>
                    ))}
                  </div>
                </>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
