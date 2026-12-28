import { useEffect, useRef, useState } from "react";
import { Header, type ActiveTab } from "./components/Header";
import { MandateSigner } from "./components/MandateSigner";
import { AgentSimulator, type SimulationScenario } from "./components/AgentSimulator";
import { KillSwitchVault } from "./components/KillSwitchVault";
import { McpGuardTab } from "./components/McpGuardTab";
import { ArchitectureTab } from "./components/ArchitectureTab";
import {
  buildSignedAgentAction,
  generateEcdsaKeyPair,
  issueSignedMandate,
  verifyAgentAction,
  type PasskeyRegistration,
} from "./crypto/mandateCrypto";
import type {
  AuditLogEntry,
  AuthMethod,
  MandateScope,
  SignedExecutionReceipt,
  SignedMandate,
} from "./types/mandate";

interface KeyBundle {
  keyPair: CryptoKeyPair;
  publicJwk: JsonWebKey;
  thumbprint: string;
}

export function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>("sandbox");
  const [humanKey, setHumanKey] = useState<KeyBundle | null>(null);
  const [verifierKey, setVerifierKey] = useState<KeyBundle | null>(null);
  const [mandates, setMandates] = useState<SignedMandate[]>([]);
  const [selectedMandateId, setSelectedMandateId] = useState<string | null>(null);
  const [lastReceipt, setLastReceipt] = useState<SignedExecutionReceipt | null>(null);
  const [auditLog, setAuditLog] = useState<AuditLogEntry[]>([]);
  const [lastAllowedNonce, setLastAllowedNonce] = useState<string | null>(null);

  const revokedIdsRef = useRef<Set<string>>(new Set());
  const seenNoncesRef = useRef<Set<string>>(new Set());

  useEffect(() => {
    let active = true;
    (async () => {
      const [hKey, vKey] = await Promise.all([generateEcdsaKeyPair(), generateEcdsaKeyPair()]);
      if (!active) return;
      setHumanKey(hKey);
      setVerifierKey(vKey);
    })();
    return () => {
      active = false;
    };
  }, []);

  const handleIssueMandate = async (params: {
    agentName: string;
    scopes: MandateScope[];
    maxSpendCents: number;
    ttlMinutes: number;
    authMethod: AuthMethod;
    passkey: PasskeyRegistration | null;
  }) => {
    if (!humanKey) return;
    const signed = await issueSignedMandate({
      ...params,
      humanKey,
    });
    setMandates((prev) => [signed, ...prev]);
    setSelectedMandateId(signed.payload.mandate_id);
  };

  const handleSimulateAction = async (params: {
    mandate: SignedMandate;
    scenario: SimulationScenario;
    tamperPayload: boolean;
    replayAttack: boolean;
  }) => {
    if (!verifierKey) return;

    const actionReq = await buildSignedAgentAction({
      mandate: params.mandate,
      actionScope: params.scenario.actionScope,
      amountCents: params.scenario.amountCents,
      target: params.scenario.target,
      description: params.scenario.title,
      tamperPayload: params.tamperPayload,
      replayNonce: params.replayAttack ? lastAllowedNonce : null,
    });

    const { receipt, updatedSpentCents, consumedNonce } = await verifyAgentAction(
      params.mandate,
      actionReq,
      {
        verifierKey,
        revokedMandateIds: revokedIdsRef.current,
        seenNonces: seenNoncesRef.current,
      }
    );

    if (consumedNonce) {
      seenNoncesRef.current.add(consumedNonce);
      setLastAllowedNonce(consumedNonce);
    }

    if (updatedSpentCents !== params.mandate.runtime.spent_cents) {
      setMandates((prev) =>
        prev.map((m) =>
          m.payload.mandate_id === params.mandate.payload.mandate_id
            ? { ...m, runtime: { ...m.runtime, spent_cents: updatedSpentCents } }
            : m
        )
      );
    }

    setLastReceipt(receipt);
    setAuditLog((prev) => [
      {
        id: receipt.payload.receipt_id,
        timestamp: receipt.payload.verified_at,
        mandate_id: params.mandate.payload.mandate_id,
        agent_name: params.mandate.payload.agent_name,
        action_scope: params.scenario.actionScope,
        amount_cents: actionReq.payload.amount_cents,
        description: params.scenario.title,
        decision: receipt.payload.decision,
        reason_code: receipt.payload.reason_code,
        receipt,
        simulated_tamper: params.tamperPayload,
        simulated_replay: params.replayAttack,
      },
      ...prev,
    ]);
  };

  const handleRevokeMandate = (mandateId: string) => {
    revokedIdsRef.current.add(mandateId);
    const revokedAt = new Date().toISOString();
    setMandates((prev) =>
      prev.map((m) =>
        m.payload.mandate_id === mandateId
          ? { ...m, runtime: { ...m.runtime, revoked_at: revokedAt } }
          : m
      )
    );
  };

  const handleInspectReceipt = (entry: AuditLogEntry) => {
    setLastReceipt(entry.receipt);
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  return (
    <div className="app-shell">
      <Header
        activeTab={activeTab}
        onTabChange={setActiveTab}
        humanKeyThumbprint={humanKey?.thumbprint ?? null}
      />

      <main className="main-content">
        {activeTab === "sandbox" && (
          <>
            <div className="hero-strip">
              <div>
                <h1>Cryptographic Human-to-Agent Delegation Sandbox</h1>
                <p>
                  Sign a €20.00 mandate with real browser WebCrypto (ECDSA P-256 or WebAuthn
                  Passkey), watch an AI agent sign requests with its bound key, test over-limit &amp;
                  prompt-injection blocks, and pull the instant Kill-Switch.
                </p>
              </div>
            </div>

            <div className="sandbox-grid">
              <MandateSigner
                onIssueMandate={handleIssueMandate}
                latestMandate={mandates[0] ?? null}
                ready={Boolean(humanKey && verifierKey)}
              />

              <AgentSimulator
                mandates={mandates}
                selectedMandateId={selectedMandateId}
                onSelectMandate={setSelectedMandateId}
                onSimulateAction={handleSimulateAction}
                lastReceipt={lastReceipt}
                hasPreviousNonce={Boolean(lastAllowedNonce)}
              />
            </div>

            <KillSwitchVault
              mandates={mandates}
              auditLog={auditLog}
              onRevokeMandate={handleRevokeMandate}
              onInspectReceipt={handleInspectReceipt}
            />
          </>
        )}

        {activeTab === "mcp-guard" && <McpGuardTab />}

        {activeTab === "architecture" && <ArchitectureTab />}
      </main>
    </div>
  );
}
