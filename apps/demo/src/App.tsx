import { useCallback, useEffect, useRef, useState } from "react";
import { Share2, Check, CheckCircle2, XCircle, X, Info } from "lucide-react";
import { Header, isDeveloperTab, type ActiveTab } from "./components/Header";
import { HomeTab } from "./components/HomeTab";
import { StoriesTab, type StoryId } from "./components/StoriesTab";
import { ActivityTab } from "./components/ActivityTab";
import { GlossaryModal } from "./components/GlossaryModal";
import { GuidedTourModal } from "./components/GuidedTourModal";
import { useUx } from "./context/UxContext";
import { WalletViewTab } from "./components/WalletViewTab";
import { MandateSigner } from "./components/MandateSigner";
import {
  AgentSimulator,
  type PendingStepUpState,
  type SimulationScenario,
} from "./components/AgentSimulator";
import { KillSwitchVault } from "./components/KillSwitchVault";
import { DelegationGraphTab } from "./components/DelegationGraphTab";
import { AttackLabTab } from "./components/AttackLabTab";
import { ForensicLedgerTab } from "./components/ForensicLedgerTab";
import { McpGuardTab } from "./components/McpGuardTab";
import { ArchitectureTab } from "./components/ArchitectureTab";
import { MerchantDashboardTab } from "./components/MerchantDashboardTab";
import { PasskeyStatusPanel } from "./components/PasskeyStatusPanel";
import {
  loadStoredPasskey,
  type StoredPasskeyCredential,
  type VerifiedWebAuthnProof,
  type WebAuthnAssertionEnvelope,
} from "./crypto/webauthnPasskey";
import { WireInspectorDrawer } from "./components/WireInspectorDrawer";
import {
  buildSignedAgentAction,
  formatEur,
  generateEcdsaKeyPair,
  issueSignedMandate,
  signRevocationWebhook,
  verifyAgentAction,
  verifyCanonicalPayload,
  type PasskeyRegistration,
} from "./crypto/mandateCrypto";
import {
  appendLedgerEntry,
  buildWirePacket,
  decodeMandateSnapshot,
  encodeMandateSnapshot,
  signStepUpChallenge,
  verifyHashChain,
  type KeyBundle,
} from "./crypto/studioCrypto";
import { describeMandatePlainEnglish } from "./utils/describeMandate";
import type {
  AuditLogEntry,
  AuthMethod,
  ChainVerificationResult,
  HashChainLedgerEntry,
  LedgerSource,
  LiveWirePacket,
  MandateScope,
  PublicMandateSnapshot,
  RecurringPeriod,
  RevocationWebhookEvent,
  SignedExecutionReceipt,
  SignedMandate,
} from "./types/mandate";

export function App() {
  const { mode, setMode } = useUx();
  const [activeTab, setActiveTab] = useState<ActiveTab>(() => {
    if (typeof window === "undefined") return "home";
    const tabParam = new URLSearchParams(window.location.search).get("tab") as ActiveTab | null;
    const validTabs: ActiveTab[] = [
      "home", "stories", "wallet", "activity", "sandbox", "merchant",
      "delegation", "attack-lab", "ledger", "mcp-guard", "architecture",
    ];
    return tabParam && validTabs.includes(tabParam) ? tabParam : "home";
  });
  const [activeStoryId, setActiveStoryId] = useState<StoryId>("book-flight");
  const [humanKey, setHumanKey] = useState<KeyBundle | null>(null);
  const [verifierKey, setVerifierKey] = useState<KeyBundle | null>(null);
  const [mandates, setMandates] = useState<SignedMandate[]>([]);
  const [selectedMandateId, setSelectedMandateId] = useState<string | null>(null);
  const [lastReceipt, setLastReceipt] = useState<SignedExecutionReceipt | null>(null);
  const [auditLog, setAuditLog] = useState<AuditLogEntry[]>([]);
  const [lastAllowedNonce, setLastAllowedNonce] = useState<string | null>(null);
  const [pendingStepUp, setPendingStepUp] = useState<PendingStepUpState | null>(null);
  const [showExplainer, setShowExplainer] = useState(true);

  // v0.2.0 Forensic Hash-Chained Ledger & Live Wire Inspector
  const [ledger, setLedger] = useState<HashChainLedgerEntry[]>([]);
  const [cleanLedgerBackup, setCleanLedgerBackup] = useState<HashChainLedgerEntry[] | null>(null);
  const [chainStatus, setChainStatus] = useState<ChainVerificationResult>({
    valid: true,
    checkedCount: 0,
    brokenIndex: null,
    reason: "Genesis state (0 entries)",
  });
  const [latestWirePacket, setLatestWirePacket] = useState<LiveWirePacket | null>(null);
  const [shareCopied, setShareCopied] = useState(false);
  const [devicePasskey, setDevicePasskey] = useState<StoredPasskeyCredential | null>(() =>
    loadStoredPasskey()
  );
  const [revocationWebhooks, setRevocationWebhooks] = useState<RevocationWebhookEvent[]>([]);

  // Shared URL-hash Mandate Snapshot verification banner
  const [sharedSnapshot, setSharedSnapshot] = useState<{
    snapshot: PublicMandateSnapshot;
    valid: boolean;
  } | null>(null);

  const revokedIdsRef = useRef<Set<string>>(new Set());
  const seenNoncesRef = useRef<Set<string>>(new Set());
  const usedStepUpIdsRef = useRef<Set<string>>(new Set());
  const ledgerQueueRef = useRef<Promise<void>>(Promise.resolve());
  const ledgerRef = useRef<HashChainLedgerEntry[]>([]);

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

  // Verify any #mandate=... URL-hash snapshot on load
  useEffect(() => {
    const checkHash = async () => {
      const decoded = decodeMandateSnapshot(window.location.hash);
      if (!decoded) return;
      const valid = await verifyCanonicalPayload(
        decoded.payload.issuer_public_jwk,
        decoded.payload,
        decoded.human_signature
      );
      setSharedSnapshot({ snapshot: decoded, valid });
    };
    void checkHash();
    window.addEventListener("hashchange", checkHash);
    return () => window.removeEventListener("hashchange", checkHash);
  }, []);

  // Re-verify hash chain whenever ledger changes
  useEffect(() => {
    let active = true;
    (async () => {
      const status = await verifyHashChain(ledger);
      if (active) setChainStatus(status);
    })();
    return () => {
      active = false;
    };
  }, [ledger]);

  const recordReceiptToLedger = useCallback(
    (receipt: SignedExecutionReceipt, source: LedgerSource, wirePacket: LiveWirePacket) => {
      setLatestWirePacket(wirePacket);
      ledgerQueueRef.current = ledgerQueueRef.current.then(async () => {
        const base = ledgerRef.current;
        const entry = await appendLedgerEntry(base, receipt, source);
        const next = [...base, entry];
        ledgerRef.current = next;
        setLedger(next);
      });
    },
    []
  );

  const handleIssueMandate = async (params: {
    agentName: string;
    scopes: MandateScope[];
    maxSpendCents: number;
    stepUpThresholdCents?: number;
    targetAudience?: string;
    maxCalls?: number;
    ttlMinutes: number;
    recurringPeriod?: RecurringPeriod | null;
    authMethod: AuthMethod;
    passkey: PasskeyRegistration | null;
    passkeyCredential?: StoredPasskeyCredential | null;
    webauthnEnvelope?: WebAuthnAssertionEnvelope | null;
  }) => {
    if (!humanKey) return;
    const signed = await issueSignedMandate({
      ...params,
      humanKey,
    });
    setMandates((prev) => [signed, ...prev]);
    setSelectedMandateId(signed.payload.mandate_id);
    setPendingStepUp(null);
  };

  const handleAddMandate = useCallback((signed: SignedMandate) => {
    setMandates((prev) => [signed, ...prev]);
    setSelectedMandateId(signed.payload.mandate_id);
  }, []);

  const handleStartStory = useCallback((storyId: StoryId) => {
    setActiveStoryId(storyId);
    setActiveTab("stories");
    window.scrollTo({ top: 0, behavior: "smooth" });
  }, []);

  const handleEnsureParentMandate = useCallback(async (): Promise<SignedMandate | null> => {
    if (!humanKey) return null;
    const signed = await issueSignedMandate({
      agentName: "Orchestrator-Agent-A",
      scopes: ["purchase", "payments:create", "crm:read", "email:draft"],
      maxSpendCents: 20000,
      stepUpThresholdCents: 5000,
      ttlMinutes: 30,
      authMethod: "ecdsa-p256-local",
      passkey: null,
      humanKey,
    });
    setMandates((prev) => [signed, ...prev]);
    setSelectedMandateId(signed.payload.mandate_id);
    return signed;
  }, [humanKey]);

  const handleSimulateAction = async (params: {
    mandate: SignedMandate;
    scenario: SimulationScenario;
    tamperPayload: boolean;
    replayAttack: boolean;
  }) => {
    if (!verifierKey) return;
    const { mandate, scenario, tamperPayload, replayAttack } = params;
    setPendingStepUp(null);

    const request = await buildSignedAgentAction({
      mandate,
      actionScope: scenario.actionScope,
      amountCents: scenario.amountCents,
      currency: scenario.currency ?? "EUR",
      target: scenario.target,
      description: scenario.description,
      replayNonce: replayAttack && lastAllowedNonce ? lastAllowedNonce : undefined,
      tamperPayload,
    });

    const result = await verifyAgentAction(mandate, request, {
      verifierKey,
      revokedMandateIds: revokedIdsRef.current,
      seenNonces: seenNoncesRef.current,
      usedStepUpChallengeIds: usedStepUpIdsRef.current,
    });

    // If the action triggered a single-use Passkey Step-Up challenge, surface the interactive approval card
    if (result.receipt.payload.reason_code === "STEP_UP_REQUIRED" && result.stepUpChallenge) {
      setLastReceipt(result.receipt);
      setPendingStepUp({
        mandate,
        scenario,
        request,
        challenge: result.stepUpChallenge,
        denyReceipt: result.receipt,
      });
      return;
    }

    if (result.consumedNonce) {
      seenNoncesRef.current.add(result.consumedNonce);
      setLastAllowedNonce(result.consumedNonce);
    }

    if (result.updatedSpentCents !== mandate.runtime.spent_cents) {
      setMandates((prev) =>
        prev.map((m) =>
          m.payload.mandate_id === mandate.payload.mandate_id
            ? { ...m, runtime: { ...m.runtime, spent_cents: result.updatedSpentCents } }
            : m
        )
      );
    }

    setLastReceipt(result.receipt);
    setAuditLog((prev) => [
      {
        id: result.receipt.payload.receipt_id,
        timestamp: result.receipt.payload.verified_at,
        mandate_id: mandate.payload.mandate_id,
        agent_name: mandate.payload.agent_name,
        action_scope: scenario.actionScope,
        amount_cents: scenario.amountCents,
        description: scenario.description,
        decision: result.receipt.payload.decision,
        reason_code: result.receipt.payload.reason_code,
        receipt: result.receipt,
        simulated_tamper: tamperPayload,
        simulated_replay: replayAttack,
      },
      ...prev,
    ]);

    const wire = buildWirePacket({
      source: "sandbox",
      mandateId: mandate.payload.mandate_id,
      humanSignature: mandate.human_signature,
      request,
      receipt: result.receipt,
    });
    recordReceiptToLedger(result.receipt, "sandbox", wire);
  };

  const handleApproveStepUp = async (options?: {
    approvalMode: "webauthn-passkey" | "simulated-local";
    webauthnProof?: VerifiedWebAuthnProof;
  }) => {
    if (!pendingStepUp || !humanKey || !verifierKey) return;
    const { mandate, scenario, request, challenge } = pendingStepUp;
    // Fetch latest mandate runtime state (e.g. if revoked in the meantime)
    const latestMandate =
      mandates.find((m) => m.payload.mandate_id === mandate.payload.mandate_id) ?? mandate;

    const approval = await signStepUpChallenge(challenge, humanKey, options);
    const result = await verifyAgentAction(latestMandate, request, {
      verifierKey,
      revokedMandateIds: revokedIdsRef.current,
      seenNonces: seenNoncesRef.current,
      stepUpApproval: approval,
      usedStepUpChallengeIds: usedStepUpIdsRef.current,
    });

    if (result.consumedStepUpChallengeId) {
      usedStepUpIdsRef.current.add(result.consumedStepUpChallengeId);
    }
    if (result.consumedNonce) {
      seenNoncesRef.current.add(result.consumedNonce);
      setLastAllowedNonce(result.consumedNonce);
    }
    if (result.updatedSpentCents !== latestMandate.runtime.spent_cents) {
      setMandates((prev) =>
        prev.map((m) =>
          m.payload.mandate_id === latestMandate.payload.mandate_id
            ? { ...m, runtime: { ...m.runtime, spent_cents: result.updatedSpentCents } }
            : m
        )
      );
    }

    setPendingStepUp(null);
    setLastReceipt(result.receipt);
    setAuditLog((prev) => [
      {
        id: result.receipt.payload.receipt_id,
        timestamp: result.receipt.payload.verified_at,
        mandate_id: latestMandate.payload.mandate_id,
        agent_name: latestMandate.payload.agent_name,
        action_scope: scenario.actionScope,
        amount_cents: scenario.amountCents,
        description: `${scenario.description} [Passkey Step-Up Approved]`,
        decision: result.receipt.payload.decision,
        reason_code: result.receipt.payload.reason_code,
        receipt: result.receipt,
      },
      ...prev,
    ]);

    const wire = buildWirePacket({
      source: "sandbox",
      mandateId: latestMandate.payload.mandate_id,
      humanSignature: latestMandate.human_signature,
      request,
      receipt: result.receipt,
    });
    recordReceiptToLedger(result.receipt, "sandbox", wire);
  };

  const handleDenyStepUp = () => {
    if (!pendingStepUp) return;
    const { mandate, scenario, request, denyReceipt } = pendingStepUp;
    setPendingStepUp(null);
    setLastReceipt(denyReceipt);
    setAuditLog((prev) => [
      {
        id: denyReceipt.payload.receipt_id,
        timestamp: denyReceipt.payload.verified_at,
        mandate_id: mandate.payload.mandate_id,
        agent_name: mandate.payload.agent_name,
        action_scope: scenario.actionScope,
        amount_cents: scenario.amountCents,
        description: `${scenario.description} [Step-Up Denied by Human]`,
        decision: denyReceipt.payload.decision,
        reason_code: denyReceipt.payload.reason_code,
        receipt: denyReceipt,
      },
      ...prev,
    ]);

    const wire = buildWirePacket({
      source: "sandbox",
      mandateId: mandate.payload.mandate_id,
      humanSignature: mandate.human_signature,
      request,
      receipt: denyReceipt,
    });
    recordReceiptToLedger(denyReceipt, "sandbox", wire);
  };

  const handleUpdateMandateSpent = useCallback((mandateId: string, updatedSpentCents: number) => {
    setMandates((prev) =>
      prev.map((m) =>
        m.payload.mandate_id === mandateId
          ? { ...m, runtime: { ...m.runtime, spent_cents: updatedSpentCents } }
          : m
      )
    );
  }, []);

  const handleRevokeMandate = (mandateId: string) => {
    revokedIdsRef.current.add(mandateId);
    const revokedAt = new Date().toISOString();
    const targetMandate = mandates.find((m) => m.payload.mandate_id === mandateId);
    setMandates((prev) =>
      prev.map((m) =>
        m.payload.mandate_id === mandateId
          ? { ...m, runtime: { ...m.runtime, revoked_at: revokedAt } }
          : m
      )
    );
    if (targetMandate && verifierKey) {
      void signRevocationWebhook(targetMandate, verifierKey).then((wh) => {
        setRevocationWebhooks((prev) => [wh, ...prev]);
      });
    }
  };

  const handleInspectReceipt = (entry: AuditLogEntry) => {
    setLastReceipt(entry.receipt);
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  const handleTamperEntry = () => {
    if (ledger.length === 0 || cleanLedgerBackup) return;
    setCleanLedgerBackup(structuredClone(ledger));
    const targetIdx = ledger.length > 1 ? 1 : 0;
    const tampered = ledger.map((e, i) =>
      i === targetIdx
        ? {
            ...e,
            receipt: {
              ...e.receipt,
              payload: {
                ...e.receipt.payload,
                amount_cents: 1,
                decision: "ALLOWED" as const,
              },
            },
          }
        : e
    );
    ledgerRef.current = tampered;
    setLedger(tampered);
  };

  const handleRestoreChain = () => {
    if (!cleanLedgerBackup) return;
    ledgerRef.current = cleanLedgerBackup;
    setLedger(cleanLedgerBackup);
    setCleanLedgerBackup(null);
  };

  const handleShareMandateSnapshot = async () => {
    const active =
      mandates.find((m) => m.payload.mandate_id === selectedMandateId) ?? mandates[0];
    if (!active) return;
    const encoded = encodeMandateSnapshot(active);
    window.location.hash = `mandate=${encoded}`;
    const shareUrl = window.location.href;
    try {
      await navigator.clipboard.writeText(shareUrl);
    } catch {
      // Clipboard fallback
    }
    setShareCopied(true);
    setTimeout(() => setShareCopied(false), 2200);
  };

  return (
    <div className="app-shell">
      <Header
        activeTab={activeTab}
        onTabChange={setActiveTab}
        humanKeyThumbprint={humanKey?.thumbprint ?? null}
        ledgerCount={ledger.length}
        chainValid={chainStatus.valid}
      />

      {sharedSnapshot && (
        <div className={`snapshot-banner ${sharedSnapshot.valid ? "valid" : "invalid"}`}>
          <div className="snapshot-banner-inner">
            <div style={{ display: "flex", alignItems: "flex-start", gap: 10 }}>
              {sharedSnapshot.valid ? (
                <CheckCircle2 size={18} color="var(--status-allow-text)" style={{ marginTop: 2, flexShrink: 0 }} />
              ) : (
                <XCircle size={18} color="var(--status-block-text)" style={{ marginTop: 2, flexShrink: 0 }} />
              )}
              <div>
                <div style={{ fontWeight: 600, fontSize: 13 }}>
                  {sharedSnapshot.valid
                    ? "Shared Mandate URL Snapshot Cryptographically Verified (ECDSA P-256 · Zero Backend)"
                    : "Shared Mandate URL Snapshot FAILED Signature Verification"}
                </div>
                <div className="snapshot-poa">
                  {describeMandatePlainEnglish(sharedSnapshot.snapshot)}
                </div>
                <div className="mono" style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>
                  {sharedSnapshot.snapshot.payload.mandate_id} ·{" "}
                  {sharedSnapshot.snapshot.payload.agent_name} · Cap{" "}
                  {formatEur(sharedSnapshot.snapshot.payload.max_spend_cents)} · Scopes [
                  {sharedSnapshot.snapshot.payload.scopes.join(", ")}] · Public key only (no private keys)
                </div>
              </div>
            </div>
            <button
              type="button"
              className="btn-ghost"
              onClick={() => {
                setSharedSnapshot(null);
                history.replaceState(null, "", window.location.pathname + window.location.search);
              }}
              aria-label="Dismiss shared snapshot banner"
            >
              <X size={14} />
            </button>
          </div>
        </div>
      )}

      <main className="main-content">
        {isDeveloperTab(activeTab) && mode === "simple" && (
          <div className="ux-dev-banner" role="note">
            <span>
              <strong>Developer view:</strong> You’re looking at an advanced tool. Want full
              protocol fields and live network packets visible?
            </span>
            <button
              type="button"
              className="ux-btn-secondary ux-btn-sm"
              onClick={() => setMode("expert")}
            >
              Switch to Expert mode
            </button>
          </div>
        )}

        {activeTab === "home" && (
          <HomeTab
            onNavigate={(tab) => {
              setActiveTab(tab);
              window.scrollTo({ top: 0, behavior: "smooth" });
            }}
            onStartStory={handleStartStory}
            receiptCount={ledger.length}
          />
        )}

        {activeTab === "stories" && (
          <StoriesTab
            initialStoryId={activeStoryId}
            humanKey={humanKey}
            verifierKey={verifierKey}
            devicePasskey={devicePasskey}
            revokedMandateIds={revokedIdsRef.current}
            seenNonces={seenNoncesRef.current}
            usedStepUpIds={usedStepUpIdsRef.current}
            onAddMandate={handleAddMandate}
            onRevokeMandate={handleRevokeMandate}
            onRecordReceipt={recordReceiptToLedger}
            onOpenActivity={() => {
              setActiveTab("activity");
              window.scrollTo({ top: 0, behavior: "smooth" });
            }}
          />
        )}

        {activeTab === "activity" && (
          <ActivityTab
            ledger={ledger}
            chainStatus={chainStatus}
            onStartStory={() => handleStartStory("book-flight")}
            onOpenForensicLedger={() => setActiveTab("ledger")}
          />
        )}

        {activeTab === "wallet" && (
          <WalletViewTab
            mandates={mandates}
            selectedMandateId={selectedMandateId}
            onSelectMandate={setSelectedMandateId}
            humanKey={humanKey}
            verifierKey={verifierKey}
            revokedMandateIds={revokedIdsRef.current}
            seenNonces={seenNoncesRef.current}
            usedStepUpChallengeIds={usedStepUpIdsRef.current}
            ledger={ledger}
            onIssueMandate={handleIssueMandate}
            onRevokeMandate={handleRevokeMandate}
            onUpdateMandateSpent={handleUpdateMandateSpent}
            onRecordReceipt={recordReceiptToLedger}
            devicePasskey={devicePasskey}
            onDevicePasskeyChange={setDevicePasskey}
          />
        )}

        {activeTab === "sandbox" && (
          <>
            {showExplainer && (
              <div className="explainer-bar" role="note">
                <div className="explainer-bar-text">
                  <Info size={14} color="var(--accent-cyan)" style={{ flexShrink: 0 }} />
                  <span>
                    <strong>What is this?</strong> A digital power of attorney for AI agents — sign
                    strict spending &amp; scope limits with WebCrypto, test live prompt-injection
                    attacks, and audit every receipt.
                  </span>
                </div>
                <button
                  type="button"
                  className="explainer-dismiss"
                  onClick={() => setShowExplainer(false)}
                  aria-label="Dismiss explainer"
                >
                  <X size={14} />
                </button>
              </div>
            )}

            <div className="hero-strip">
              <div>
                <div className="hero-eyebrow">
                  Mandate Protocol v0.6.0 · Real Browser WebAuthn Passkeys, Recurring FX Budgets &amp; Merchant Dashboard
                </div>
                <h1>Cryptographic Human-to-Agent Delegation Studio</h1>
                <p>
                  Sign a scoped, budget-capped mandate with real browser WebCrypto, approve
                  high-value actions with single-use Passkey Step-Up challenges, or share a
                  verifiable zero-backend mandate snapshot via URL.
                </p>
              </div>
              {mandates.length > 0 && (
                <button
                  type="button"
                  className="btn-secondary"
                  onClick={handleShareMandateSnapshot}
                  title="Encodes the active signed mandate (public key only — zero private keys) into a shareable URL hash"
                >
                  {shareCopied ? <Check size={14} /> : <Share2 size={14} />}
                  {shareCopied ? "Shareable URL Copied ✓" : "Share Mandate URL"}
                </button>
              )}
            </div>

            <PasskeyStatusPanel
              passkey={devicePasskey}
              onPasskeyChange={setDevicePasskey}
            />

            <div className="sandbox-grid">
              <MandateSigner
                onIssueMandate={handleIssueMandate}
                latestMandate={mandates[0] ?? null}
                ready={Boolean(humanKey && verifierKey)}
                devicePasskey={devicePasskey}
                onDevicePasskeyChange={setDevicePasskey}
              />

              <AgentSimulator
                mandates={mandates}
                selectedMandateId={selectedMandateId}
                onSelectMandate={(id) => {
                  setSelectedMandateId(id);
                  setPendingStepUp(null);
                }}
                onSimulateAction={handleSimulateAction}
                pendingStepUp={pendingStepUp}
                onApproveStepUp={handleApproveStepUp}
                onDenyStepUp={handleDenyStepUp}
                lastReceipt={lastReceipt}
                hasPreviousNonce={Boolean(lastAllowedNonce)}
                devicePasskey={devicePasskey}
                onDevicePasskeyChange={setDevicePasskey}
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

        {activeTab === "merchant" && (
          <MerchantDashboardTab
            ledger={ledger}
            revocationWebhooks={revocationWebhooks}
            verifierPublicJwk={verifierKey?.publicJwk}
          />
        )}

        {activeTab === "delegation" && (
          <DelegationGraphTab
            mandates={mandates}
            humanKey={humanKey}
            verifierKey={verifierKey}
            revokedMandateIds={revokedIdsRef.current}
            seenNonces={seenNoncesRef.current}
            onEnsureParentMandate={handleEnsureParentMandate}
            onRecordReceipt={recordReceiptToLedger}
          />
        )}

        {activeTab === "attack-lab" && (
          <AttackLabTab
            mandates={mandates}
            verifierKey={verifierKey}
            revokedMandateIds={revokedIdsRef.current}
            seenNonces={seenNoncesRef.current}
            onEnsureParentMandate={handleEnsureParentMandate}
            onRevokeMandate={handleRevokeMandate}
            onRecordReceipt={recordReceiptToLedger}
          />
        )}

        {activeTab === "ledger" && (
          <ForensicLedgerTab
            ledger={ledger}
            chainStatus={chainStatus}
            isTampered={Boolean(cleanLedgerBackup)}
            mandates={mandates}
            verifierPublicJwk={verifierKey?.publicJwk}
            onTamperEntry={handleTamperEntry}
            onRestoreChain={handleRestoreChain}
          />
        )}

        {activeTab === "mcp-guard" && <McpGuardTab />}

        {activeTab === "architecture" && <ArchitectureTab />}
      </main>

      {(mode === "expert" || isDeveloperTab(activeTab)) && (
        <WireInspectorDrawer packet={latestWirePacket} />
      )}
      <GlossaryModal />
      <GuidedTourModal
        onNavigate={(tab) => {
          setActiveTab(tab);
          window.scrollTo({ top: 0, behavior: "smooth" });
        }}
      />
    </div>
  );
}
