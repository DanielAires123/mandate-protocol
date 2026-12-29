import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { CheckCircle2, X, XCircle } from "lucide-react";
import { Header, isDeveloperTab, type ActiveTab } from "./components/Header";
import { HomeTab } from "./components/HomeTab";
import { StoriesTab, type StoryId } from "./components/StoriesTab";
import { ActivityTab } from "./components/ActivityTab";
import { GlossaryModal } from "./components/GlossaryModal";
import { GuidedTourModal } from "./components/GuidedTourModal";
import { useUx } from "./context/UxContext";
import {
  readSameOriginWalletRealData,
  walletReceiptToHashChainEntry,
  type StudioLiveVerifyResult,
  type WalletPwaPass,
  type WalletPwaReceipt,
} from "./utils/walletIdbBridge";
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
  const {
    mode,
    setMode,
    dataSpace,
    requestDataSpace,
    pendingSpaceSwitch,
    confirmSpaceSwitch,
    cancelSpaceSwitch,
  } = useUx();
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
  const [sandboxStep, setSandboxStep] = useState<1 | 2 | 3>(1);
  const [humanKey, setHumanKey] = useState<KeyBundle | null>(null);
  const [verifierKey, setVerifierKey] = useState<KeyBundle | null>(null);
  const [realMandates, setRealMandates] = useState<SignedMandate[]>([]);
  const [practiceMandates, setPracticeMandates] = useState<SignedMandate[]>([]);
  const [walletPwaPasses, setWalletPwaPasses] = useState<WalletPwaPass[]>([]);
  const [walletPwaReceipts, setWalletPwaReceipts] = useState<WalletPwaReceipt[]>([]);
  const [selectedMandateId, setSelectedMandateId] = useState<string | null>(null);
  const [lastReceipt, setLastReceipt] = useState<SignedExecutionReceipt | null>(null);
  const [auditLog, setAuditLog] = useState<AuditLogEntry[]>([]);
  const [lastAllowedNonce, setLastAllowedNonce] = useState<string | null>(null);
  const [pendingStepUp, setPendingStepUp] = useState<PendingStepUpState | null>(null);
    // v0.2.0 Forensic Hash-Chained Ledger & Live Wire Inspector
  const [realLedger, setRealLedger] = useState<HashChainLedgerEntry[]>([]);
  const [practiceLedger, setPracticeLedger] = useState<HashChainLedgerEntry[]>([]);
  const [cleanLedgerBackup, setCleanLedgerBackup] = useState<HashChainLedgerEntry[] | null>(null);
  const [chainStatus, setChainStatus] = useState<ChainVerificationResult>({
    valid: true,
    checkedCount: 0,
    brokenIndex: null,
    reason: "Genesis state (0 entries)",
  });
  const [latestWirePacket, setLatestWirePacket] = useState<LiveWirePacket | null>(null);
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
  const realLedgerRef = useRef<HashChainLedgerEntry[]>([]);
  const practiceLedgerRef = useRef<HashChainLedgerEntry[]>([]);
  const PRACTICE_ONLY_TABS: ActiveTab[] = ["stories", "delegation", "attack-lab", "mcp-guard"];
  const effectiveSpace = PRACTICE_ONLY_TABS.includes(activeTab) ? "practice" : dataSpace;
  const mandates = effectiveSpace === "real" ? realMandates : practiceMandates;
  const setMandates = effectiveSpace === "real" ? setRealMandates : setPracticeMandates;
  const syncedWalletLedgerEntries = useMemo(
    () => walletPwaReceipts.map(walletReceiptToHashChainEntry),
    [walletPwaReceipts]
  );
  const ledger = useMemo(
    () =>
      effectiveSpace === "real"
        ? [...syncedWalletLedgerEntries, ...realLedger]
        : practiceLedger,
    [effectiveSpace, syncedWalletLedgerEntries, realLedger, practiceLedger]
  );
  const setLedger = effectiveSpace === "real" ? setRealLedger : setPracticeLedger;

  const refreshWalletSync = useCallback(async () => {
    const synced = await readSameOriginWalletRealData();
    setWalletPwaPasses(synced.passes);
    setWalletPwaReceipts(synced.receipts);
  }, []);

  useEffect(() => {
    void refreshWalletSync();
  }, [refreshWalletSync]);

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
      const isPracticeSource =
        effectiveSpace === "practice" ||
        source === "red-team-lab" ||
        source === "delegation-dag";
      const targetSpace = isPracticeSource ? "practice" : "real";
      ledgerQueueRef.current = ledgerQueueRef.current.then(async () => {
        const refObj = targetSpace === "real" ? realLedgerRef : practiceLedgerRef;
        const base = refObj.current;
        const rawEntry = await appendLedgerEntry(base, receipt, source);
        const entry: HashChainLedgerEntry = {
          ...rawEntry,
          dataSpace: targetSpace,
          provenance:
            targetSpace === "practice"
              ? {
                  kind: "scripted_example",
                  label: "Example request (scripted)",
                  explanation:
                    "Real WebCrypto verification executed on a scripted Practice scenario. Never mixed into your real ledger.",
                  algorithm: "ECDSA P-256 (ES256) + SHA-256",
                  hash: rawEntry.entryHash,
                  verified_ms: receipt.payload.total_duration_ms,
                }
              : {
                  kind: "verified_live",
                  label: "Verified live just now (real signature check)",
                  explanation:
                    "Verified live with WebCrypto in your browser and recorded to your real local ledger.",
                  algorithm: "ECDSA P-256 (ES256) + SHA-256",
                  hash: rawEntry.entryHash,
                  verified_ms: receipt.payload.total_duration_ms,
                },
        };
        const next = [...base, entry];
        refObj.current = next;
        if (targetSpace === "real") setRealLedger(next);
        else setPracticeLedger(next);
      });
    },
    [effectiveSpace]
  );

  const handleVerifiedRealResult = useCallback(
    (result: StudioLiveVerifyResult) => {
      if (result.kind !== "agent_request") return;
      if (result.decision === "ALLOW" && result.matched_source === "studio") {
        setRealMandates((prev) =>
          prev.map((m) =>
            m.payload.mandate_id === result.mandate_id
              ? { ...m, runtime: { ...m.runtime, spent_cents: m.runtime.spent_cents + result.amount_cents } }
              : m
          )
        );
      }
      const fakeReceipt: SignedExecutionReceipt = {
        payload: {
          version: "0.5.0",
          receipt_id: `rcpt_live_${Date.now()}`,
          decision: result.decision === "ALLOW" ? "ALLOWED" : "BLOCKED",
          reason_code: (result.reason_code as SignedExecutionReceipt["payload"]["reason_code"]) || "OK",
          mandate_id: result.mandate_id,
          request_id: `req_live_${Date.now()}`,
          agent_name: result.agent_name,
          action_scope: result.action,
          amount_cents: result.amount_cents,
          currency: (result.currency as "EUR" | "USD" | "GBP") || "EUR",
          remaining_budget_cents: 0,
          request_nonce: `nonce_${Date.now()}`,
          verified_at: new Date().toISOString(),
          total_duration_ms: result.verified_ms,
          checks: [],
        },
        verifier_key_thumbprint: verifierKey?.thumbprint ?? "studio-browser-verifier",
        verifier_signature: result.intent_hash,
        receipt_signature_valid: true,
      };
      ledgerQueueRef.current = ledgerQueueRef.current.then(async () => {
        const base = realLedgerRef.current;
        const rawEntry = await appendLedgerEntry(base, fakeReceipt, "wallet");
        const entry: HashChainLedgerEntry = {
          ...rawEntry,
          dataSpace: "real",
          provenance: {
            kind: "verified_live",
            label: "Verified live just now (real signature check)",
            explanation:
              "Verified a real signed external agent request with WebCrypto ECDSA P-256 and recorded it to your real ledger.",
            algorithm: "ECDSA P-256 (ES256) + SHA-256",
            key_id: result.agent_key_thumbprint,
            hash: result.intent_hash,
            verified_ms: result.verified_ms,
          },
        };
        const next = [...base, entry];
        realLedgerRef.current = next;
        setRealLedger(next);
      });
    },
    [verifierKey]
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
    const tagged: SignedMandate = {
      ...signed,
      dataSpace: effectiveSpace,
      provenance:
        effectiveSpace === "practice"
          ? {
              kind: "practice_sample",
              label: "Example pass (practice data)",
              explanation: "Created in Practice space. Never mixes with your real passes.",
              algorithm: "ECDSA P-256 (ES256)",
              key_id: humanKey.thumbprint,
            }
          : signed.webauthn_assertion
          ? {
              kind: "passkey_signed",
              label: "Signed with your passkey on this device",
              explanation: "Approved with your real device passkey and signed with WebCrypto.",
              algorithm: "WebAuthn Passkey + ECDSA P-256 (ES256)",
              key_id: humanKey.thumbprint,
            }
          : {
              kind: "local_key_fallback",
              label: "Simulated approval without a device passkey",
              explanation: "Signed with a real local ECDSA P-256 browser key (no passkey registered).",
              algorithm: "ECDSA P-256 (ES256) local key",
              key_id: humanKey.thumbprint,
            },
    };
    setMandates((prev) => [tagged, ...prev]);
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
    // Fetch latest mandate runtime state , e.g. if revoked in the meantime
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
    (effectiveSpace === "real" ? realLedgerRef : practiceLedgerRef).current = tampered;
    setLedger(tampered);
  };

  const handleRestoreChain = () => {
    if (!cleanLedgerBackup) return;
    (effectiveSpace === "real" ? realLedgerRef : practiceLedgerRef).current = cleanLedgerBackup;
    setLedger(cleanLedgerBackup);
    setCleanLedgerBackup(null);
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
                    ? "Shared Mandate URL Snapshot Cryptographically Verified using local ECDSA P-256"
                    : "Shared Mandate URL Snapshot FAILED Signature Verification"}
                </div>
                <div className="snapshot-poa">
                  {describeMandatePlainEnglish(sharedSnapshot.snapshot)}
                </div>
                <div className="mono" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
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
                history.replaceState, null, "", window.location.pathname + window.location.search;
              }}
              aria-label="Dismiss shared snapshot banner"
            >
              <X size={14} />
            </button>
          </div>
        </div>
      )}

      {/* Calm, unmistakable Practice top bar */}
      {effectiveSpace === "practice" && (
        <div className="practice-bar" role="status">
          <div className="space-banner-inner">
            <span>
              <span className="practice-tag-label">Practice</span>
              Example data. Nothing here is real.
              {PRACTICE_ONLY_TABS.includes(activeTab) ? " This tool runs in Practice." : ""}
            </span>
            <button
              type="button"
              className="space-banner-switch"
              onClick={() => {
                if (PRACTICE_ONLY_TABS.includes(activeTab)) setActiveTab("wallet");
                requestDataSpace("real");
              }}
            >
              Switch to My data
            </button>
          </div>
        </div>
      )}

      {pendingSpaceSwitch && (
        <div className="studio-space-modal-backdrop" role="dialog" aria-modal="true" aria-label="Switch data space">
          <div className="studio-space-modal">
            <h3>
              {pendingSpaceSwitch === "practice"
                ? "Switch to Practice space?"
                : "Switch to My data?"}
            </h3>
            <p>
              {pendingSpaceSwitch === "practice"
                ? "Practice is a completely separate sandbox with scripted AI stories, fake merchants, and sample passes. Nothing you do in Practice will ever mix with your real data."
                : "My data shows only passes you created, real agent requests you verified, and real passes synced from Mandate Wallet on this device."}
            </p>
            <div className="studio-space-modal-actions">
              <button type="button" className="btn-secondary" onClick={cancelSpaceSwitch}>
                Stay here
              </button>
              <button type="button" className="btn-primary" onClick={confirmSpaceSwitch}>
                {pendingSpaceSwitch === "practice" ? "Open Practice" : "Open My data"}
              </button>
            </div>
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
            walletPwaPasses={walletPwaPasses}
            onRefreshWalletSync={refreshWalletSync}
            onVerifiedRealResult={handleVerifiedRealResult}
          />
        )}

        {activeTab === "sandbox" && (
          <>
            

            <div className="hero-strip">
              <div>
                <h1>Developer sandbox</h1>
                <p>Sign passes and verify calls.</p>
              </div>
            </div>
            <details className="panel" style={{ padding: "10px 16px", marginBottom: 12 }}>
              <summary className="field-label" style={{ cursor: "pointer" }}>
                <span>Device passkey ({devicePasskey ? "active" : "optional"})</span>
                <span className="mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>expand</span>
              </summary>
              <div style={{ marginTop: 10 }}><PasskeyStatusPanel
              passkey={devicePasskey}
              onPasskeyChange={setDevicePasskey}
            /></div>
            </details>

            <div className="merchant-filter-tabs" role="tablist" aria-label="Sandbox steps" style={{ marginBottom: 16 }}>
              <button type="button" role="tab" aria-selected={sandboxStep === 1} className={`filter-tab ${sandboxStep === 1 ? "active" : ""}`} onClick={() => setSandboxStep(1)}>
                1. Sign pass
              </button>
              <button type="button" role="tab" aria-selected={sandboxStep === 2} className={`filter-tab ${sandboxStep === 2 ? "active" : ""}`} onClick={() => setSandboxStep(2)}>
                2. Simulate agent
              </button>
              <button type="button" role="tab" aria-selected={sandboxStep === 3} className={`filter-tab ${sandboxStep === 3 ? "active" : ""}`} onClick={() => setSandboxStep(3)}>
                3. Active passes ({mandates.length})
              </button>
            </div>
            {sandboxStep === 1 && (<MandateSigner
                onIssueMandate={handleIssueMandate}
                latestMandate={mandates[0] ?? null}
                ready={Boolean(humanKey && verifierKey)}
                devicePasskey={devicePasskey}
                onDevicePasskeyChange={setDevicePasskey}
              />)}
            {sandboxStep === 2 && (<AgentSimulator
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
              />)}
            {sandboxStep === 3 && (<KillSwitchVault
              mandates={mandates}
              auditLog={auditLog}
              onRevokeMandate={handleRevokeMandate}
              onInspectReceipt={handleInspectReceipt}
            />)}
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
