import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  Bell,
  Copy,
  CreditCard,
  Download,
  Fingerprint,
  FlaskConical,
  HelpCircle,
  KeyRound,
  Lock,
  OctagonAlert,
  Plus,
  Settings,
  X,
} from "lucide-react";
import { ActivityTab } from "./components/ActivityTab";
import { ApprovalSheet } from "./components/ApprovalSheet";
import { CreatePassSheet, type CreatePassInput } from "./components/CreatePassSheet";
import { HelpSheet } from "./components/HelpSheet";
import { InstallBanner, IosInstallSheet } from "./components/InstallBanner";
import { OnboardingFlow } from "./components/OnboardingFlow";
import { PassCard } from "./components/PassCard";
import { SealMark, SealTicketIllustration } from "./components/SealMark";
import { RequestsTab } from "./components/RequestsTab";
import { SettingsTab } from "./components/SettingsTab";
import { SharePassSheet } from "./components/SharePassSheet";
import { SheetModal } from "./components/SheetModal";
import {
  GENESIS_HASH,
  authenticateWithPasskey,
  computeReceiptEntryHash,
  encodeMandateToken,
  generateAgentIdentity,
  generateExtractableAgentKey,
  generateNonExtractableIdentity,
  randomId,
  randomNonce,
  registerPasskey,
  signCanonicalPayload,
  verifyExternalInputAgainstPasses,
  type LiveVerificationOutcome,
} from "./lib/crypto";
import {
  formatMoney,
  formatMoneyExact,
  getCurrentBudgetPeriodKey,
  getEffectiveSpentCents,
} from "./lib/describe";
import { triggerHaptic } from "./lib/haptics";
import {
  clearRequests,
  getAllPasses,
  getAllReceipts,
  getAllRequests,
  getIdentity,
  getIdentityKeyPair,
  getOnboardingDone,
  getPracticeSeeded,
  putPass,
  putReceipt,
  putRequest,
  replaceImportedData,
  resetAllWalletData,
  saveIdentity,
  saveIdentityKeyPair,
  setOnboardingDone,
  setPracticeSeeded,
} from "./lib/idb";
import type {
  AuthMode,
  Currency,
  DataSpace,
  ExportedAgentKey,
  MandatePayload,
  PassScope,
  PendingRequest,
  ProvenanceInfo,
  ReasonCode,
  ReceiptEntry,
  WalletIdentity,
  WalletPass,
  WebAuthnAssertionData,
} from "./lib/types";

type TabId = "passes" | "requests" | "activity" | "settings";

interface BeforeInstallPromptEvent extends Event {
  prompt: () => Promise<void>;
  userChoice: Promise<{ outcome: "accepted" | "dismissed" }>;
}

const SHOW_TECH_KEY = "mandate-wallet:show-tech-by-default";
const DATA_SPACE_KEY = "mandate-wallet:data-space";
const SPACE_CONFIRMED_KEY = "mandate-wallet:space-switch-confirmed";

export function App() {
  const [booting, setBooting] = useState(true);
  const [onboarded, setOnboarded] = useState(false);
  const [identity, setIdentity] = useState<WalletIdentity | null>(null);
  const [keyPair, setKeyPair] = useState<CryptoKeyPair | null>(null);

  const [dataSpace, setDataSpace] = useState<DataSpace>(() => {
    try {
      const saved = window.localStorage.getItem(DATA_SPACE_KEY);
      return saved === "practice" ? "practice" : "real";
    } catch {
      return "real";
    }
  });
  const [pendingSpaceSwitch, setPendingSpaceSwitch] = useState<DataSpace | null>(null);

  const [passes, setPasses] = useState<WalletPass[]>([]);
  const [requests, setRequests] = useState<PendingRequest[]>([]);
  const [receipts, setReceipts] = useState<ReceiptEntry[]>([]);

  const [activeTab, setActiveTab] = useState<TabId>("passes");
  const [activeCardIdx, setActiveCardIdx] = useState(0);

  const [showTechByDefault, setShowTechByDefault] = useState<boolean>(() => {
    try {
      return window.localStorage.getItem(SHOW_TECH_KEY) === "1";
    } catch {
      return false;
    }
  });

  // Modals / Sheets
  const [showCreatePass, setShowCreatePass] = useState(false);
  const [showHelp, setShowHelp] = useState(false);
  const [sharingPass, setSharingPass] = useState<WalletPass | null>(null);
  const [reviewingRequest, setReviewingRequest] = useState<PendingRequest | null>(null);
  const [confirmStopAll, setConfirmStopAll] = useState(false);
  const [freezeTarget, setFreezeTarget] = useState<WalletPass | null>(null);
  const [freezeError, setFreezeError] = useState<string | null>(null);
  const [freezeBusy, setFreezeBusy] = useState(false);
  const [generatedAgentKeyModal, setGeneratedAgentKeyModal] = useState<{
    key: ExportedAgentKey;
    passToken: string;
    agentName: string;
  } | null>(null);
  const [copiedAgentKey, setCopiedAgentKey] = useState(false);
  const [toast, setToast] = useState<string | null>(null);
  const [liveAnnouncement, setLiveAnnouncement] = useState("");
  const usedNoncesRef = useRef<Set<string>>(new Set());

  // PWA install prompt
  const [deferredPrompt, setDeferredPrompt] = useState<BeforeInstallPromptEvent | null>(null);
  const [dismissedInstall, setDismissedInstall] = useState(false);
  const [showIosInstall, setShowIosInstall] = useState(false);

  const isStandalone = useMemo(() => {
    if (typeof window === "undefined") return false;
    return (
      window.matchMedia("(display-mode: standalone)").matches ||
      (window.navigator as Navigator & { standalone?: boolean }).standalone === true
    );
  }, []);

  const isIos = useMemo(() => {
    if (typeof navigator === "undefined") return false;
    return /iphone|ipad|ipod/i.test(navigator.userAgent);
  }, []);

  const showToast = useCallback((msg: string) => {
    setToast(msg);
    setLiveAnnouncement(msg);
  }, []);

  useEffect(() => {
    if (!toast) return;
    const t = window.setTimeout(() => setToast(null), 2800);
    return () => window.clearTimeout(t);
  }, [toast]);

  const handleToggleShowTech = useCallback((next: boolean) => {
    setShowTechByDefault(next);
    try {
      window.localStorage.setItem(SHOW_TECH_KEY, next ? "1" : "0");
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    const handler = (e: Event) => {
      e.preventDefault();
      setDeferredPrompt(e as BeforeInstallPromptEvent);
    };
    window.addEventListener("beforeinstallprompt", handler);
    return () => window.removeEventListener("beforeinstallprompt", handler);
  }, []);

  const buildSignedPass = useCallback(
    async (
      input: CreatePassInput,
      idObj: WalletIdentity,
      kp: CryptoKeyPair,
      requirePasskeyPrompt: boolean,
      space: DataSpace
    ): Promise<{ pass: WalletPass; exportedAgentKey?: ExportedAgentKey }> => {
      let agentPubJwk: JsonWebKey;
      let agentThumbprint: string;
      let exportedAgentKey: ExportedAgentKey | undefined;

      if (input.agentKeyMode === "paste" && input.pastedAgentPublicJwk && input.pastedAgentThumbprint) {
        agentPubJwk = input.pastedAgentPublicJwk;
        agentThumbprint = input.pastedAgentThumbprint;
      } else if (input.agentKeyMode === "generate") {
        exportedAgentKey = await generateExtractableAgentKey();
        agentPubJwk = exportedAgentKey.publicJwk;
        agentThumbprint = exportedAgentKey.thumbprint;
      } else {
        const agentId = await generateAgentIdentity();
        agentPubJwk = agentId.publicJwk;
        agentThumbprint = agentId.thumbprint;
      }

      const now = new Date();
      const expires = new Date(now.getTime() + input.ttlMinutes * 60_000);
      const mandateId = randomId("mnd");

      const payload: MandatePayload = {
        version: "0.7.0",
        mandate_id: mandateId,
        issuer_auth_method:
          idObj.auth_mode === "passkey" ? "webauthn-passkey" : "ecdsa-p256-local",
        issuer_key_thumbprint: idObj.thumbprint,
        issuer_public_jwk: idObj.public_jwk,
        ...(idObj.passkey_credential_id
          ? { webauthn_credential_id: idObj.passkey_credential_id }
          : {}),
        agent_name: input.agentName,
        agent_key_thumbprint: agentThumbprint,
        agent_public_jwk: agentPubJwk,
        scopes: input.scopes,
        max_spend_cents: input.maxSpendCents,
        ...(input.stepUpThresholdCents
          ? { step_up_threshold_cents: input.stepUpThresholdCents }
          : {}),
        currency: input.currency,
        budget_schedule: input.budgetSchedule,
        allowed_stores: input.allowedStores,
        issued_at: now.toISOString(),
        expires_at: expires.toISOString(),
        nonce: randomNonce(),
      };

      let webauthnAssertion: WebAuthnAssertionData | undefined;
      if (requirePasskeyPrompt && idObj.auth_mode === "passkey" && idObj.passkey_credential_id) {
        webauthnAssertion = await authenticateWithPasskey(idObj.passkey_credential_id, payload);
      }

      const humanSignature = await signCanonicalPayload(kp.privateKey, payload);

      const provenance: ProvenanceInfo =
        space === "practice"
          ? {
              kind: "practice_sample",
              label: "Example pass (practice data)",
              explanation:
                "This pass lives in the separate Practice space for trying out scripted examples. It never mixes with your real wallet.",
              algorithm: "ECDSA P-256 (ES256)",
              key_id: idObj.thumbprint,
            }
          : webauthnAssertion
          ? {
              kind: "passkey_signed",
              label: "Signed with your passkey on this device",
              explanation:
                "Approved with your device's real Face ID / Touch ID / WebAuthn passkey and signed with your non-extractable ECDSA P-256 key stored only on this device.",
              algorithm: "WebAuthn Passkey + ECDSA P-256 (ES256)",
              key_id: idObj.thumbprint,
            }
          : {
              kind: "local_key_fallback",
              label: "Simulated approval , no passkey on this device",
              explanation:
                "Signed with a real non-extractable ECDSA P-256 key stored on this device, without a biometric passkey prompt because no passkey is registered here.",
              algorithm: "ECDSA P-256 (ES256) local key",
              key_id: idObj.thumbprint,
            };

      const pass: WalletPass = {
        id: mandateId,
        theme: input.theme,
        payload,
        human_signature: humanSignature,
        ...(webauthnAssertion ? { webauthn_assertion: webauthnAssertion } : {}),
        spent_cents: 0,
        budget_period_key: getCurrentBudgetPeriodKey(input.budgetSchedule, now),
        frozen: false,
        frozen_at: null,
        created_at: now.toISOString(),
        data_space: space,
        provenance,
      };
      return { pass, exportedAgentKey };
    },
    []
  );

  const ensurePracticeSeeded = useCallback(
    async (idObj: WalletIdentity, kp: CryptoKeyPair) => {
      const already = await getPracticeSeeded();
      if (already) return;
      const existing = await getAllPasses("practice");
      if (existing.length > 0) {
        await setPracticeSeeded(true);
        return;
      }

      const { pass: travelPass } = await buildSignedPass(
        {
          agentName: "Travel assistant (Example)",
          theme: "travel",
          scopes: ["travel:book_flight", "purchase", "email:draft"],
          maxSpendCents: 15000,
          stepUpThresholdCents: 8000,
          currency: "EUR",
          budgetSchedule: { kind: "one_time" },
          ttlMinutes: 120,
          allowedStores: ["skyline-air.example", "eurostays.example"],
        },
        idObj,
        kp,
        false,
        "practice"
      );

      const { pass: shoppingPass } = await buildSignedPass(
        {
          agentName: "Shopping helper (Example)",
          theme: "shopping",
          scopes: ["purchase"],
          maxSpendCents: 20000,
          stepUpThresholdCents: 9000,
          currency: "EUR",
          budgetSchedule: { kind: "recurring_monthly", reset_day: 1 },
          ttlMinutes: 60 * 24 * 30,
          allowedStores: ["freshmarket.example", "nordicgear.example"],
        },
        idObj,
        kp,
        false,
        "practice"
      );

      await Promise.all([
        putPass(travelPass, "practice"),
        putPass(shoppingPass, "practice"),
        setPracticeSeeded(true),
      ]);
    },
    [buildSignedPass]
  );

  const loadSpaceData = useCallback(
    async (space: DataSpace, idObj?: WalletIdentity | null, kp?: CryptoKeyPair | null) => {
      if (space === "practice" && idObj && kp) {
        await ensurePracticeSeeded(idObj, kp);
      }
      const [storedPasses, storedRequests, storedReceipts] = await Promise.all([
        getAllPasses(space),
        getAllRequests(space),
        getAllReceipts(space),
      ]);
      setPasses(storedPasses);
      setRequests(storedRequests);
      setReceipts(storedReceipts);
      setActiveCardIdx(0);
    },
    [ensurePracticeSeeded]
  );

  // Boot from IndexedDB
  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const [done, id, kp] = await Promise.all([
          getOnboardingDone(),
          getIdentity(),
          getIdentityKeyPair(),
        ]);
        if (cancelled) return;
        if (done && id && kp) {
          setIdentity(id);
          setKeyPair(kp);
          setOnboarded(true);
          await loadSpaceData(dataSpace, id, kp);
        }
      } catch (err) {
        console.error("Wallet boot error:", err);
      } finally {
        if (!cancelled) setBooting(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  const commitSpaceSwitch = useCallback(
    async (next: DataSpace) => {
      setPendingSpaceSwitch(null);
      setDataSpace(next);
      try {
        window.localStorage.setItem(DATA_SPACE_KEY, next);
        window.localStorage.setItem(SPACE_CONFIRMED_KEY, "1");
      } catch {
        // ignore
      }
      await loadSpaceData(next, identity, keyPair);
      showToast(
        next === "practice"
          ? "Switched to Practice space (example data)"
          : "Switched to My wallet (your real data)"
      );
    },
    [identity, keyPair, loadSpaceData, showToast]
  );

  const requestSpaceSwitch = useCallback(
    (next: DataSpace) => {
      if (next === dataSpace) return;
      let confirmed = false;
      try {
        confirmed = window.localStorage.getItem(SPACE_CONFIRMED_KEY) === "1";
      } catch {
        confirmed = false;
      }
      if (!confirmed) {
        setPendingSpaceSwitch(next);
      } else {
        void commitSpaceSwitch(next);
      }
    },
    [commitSpaceSwitch, dataSpace]
  );

  const appendReceipt = useCallback(
    async (
      entryData: {
        pass_id: string;
        agent_name: string;
        merchant: string;
        scope: PassScope;
        amount_cents: number;
        currency: Currency;
        decision: "ALLOW" | "DENY";
        reason_code: ReasonCode;
        plain_summary: string;
        detail: string;
        step_up_used: boolean;
        human_signature?: string;
        webauthn_credential_id?: string;
        provenance?: ProvenanceInfo;
      },
      spaceOverride?: DataSpace
    ) => {
      const targetSpace = spaceOverride ?? dataSpace;
      const existing = await getAllReceipts(targetSpace);
      const nextIndex = existing.length;
      const prevHash = nextIndex === 0 ? GENESIS_HASH : existing[nextIndex - 1].entry_hash;

      const base: Omit<ReceiptEntry, "entry_hash"> = {
        index: nextIndex,
        receipt_id: randomId("rcpt"),
        timestamp: new Date().toISOString(),
        prev_hash: prevHash,
        data_space: targetSpace,
        ...entryData,
      };
      const entry_hash = await computeReceiptEntryHash(base);
      const full: ReceiptEntry = { ...base, entry_hash };
      await putReceipt(full, targetSpace);
      if (targetSpace === dataSpace) {
        setReceipts([...existing, full]);
      }
      return full;
    },
    [dataSpace]
  );

  async function completeOnboarding(mode: AuthMode) {
    let passkeyCredId: string | undefined;
    let passkeyRpId: string | undefined;

    if (mode === "passkey") {
      const reg = await registerPasskey("Mandate Owner");
      passkeyCredId = reg.credentialId;
      passkeyRpId = reg.rpId;
    }

    const { keyPair: kp, publicJwk, thumbprint } = await generateNonExtractableIdentity();
    const newIdentity: WalletIdentity = {
      id: randomId("usr"),
      label: "Mandate Owner",
      thumbprint,
      public_jwk: publicJwk,
      auth_mode: mode,
      passkey_credential_id: passkeyCredId,
      passkey_rp_id: passkeyRpId,
      created_at: new Date().toISOString(),
    };

    await Promise.all([
      saveIdentityKeyPair(kp),
      saveIdentity(newIdentity),
      setOnboardingDone(true),
    ]);

    // Real space starts 100% empty. NO seeded fake passes!
    setIdentity(newIdentity);
    setKeyPair(kp);
    setDataSpace("real");
    try {
      window.localStorage.setItem(DATA_SPACE_KEY, "real");
    } catch {
      // ignore
    }
    setPasses([]);
    setRequests([]);
    setReceipts([]);
    setOnboarded(true);
    showToast(
      mode === "passkey"
        ? "Face ID ready · Your real wallet is empty and ready"
        : "Local device key ready · Your real wallet is empty and ready"
    );
  }

  async function handleCreatePass(input: CreatePassInput) {
    if (!identity || !keyPair) throw new Error("Wallet lock is not set up yet.");
    const { pass, exportedAgentKey } = await buildSignedPass(
      input,
      identity,
      keyPair,
      true,
      dataSpace
    );
    await putPass(pass, dataSpace);
    setPasses((prev) => [pass, ...prev]);
    setActiveCardIdx(0);
    setActiveTab("passes");
    showToast(
      dataSpace === "real"
        ? `Real permission pass created for ${pass.payload.agent_name}`
        : `Practice pass created for ${pass.payload.agent_name}`
    );
    if (exportedAgentKey && dataSpace === "real") {
      setCopiedAgentKey(false);
      setGeneratedAgentKeyModal({
        key: exportedAgentKey,
        passToken: encodeMandateToken(pass),
        agentName: pass.payload.agent_name,
      });
    }
  }

  async function handleVerifyRealInput(rawInput: string): Promise<LiveVerificationOutcome> {
    const realPasses = await getAllPasses("real");
    const outcome = await verifyExternalInputAgainstPasses(
      rawInput,
      realPasses,
      usedNoncesRef.current
    );

    if (outcome.kind === "receipt") {
      return outcome;
    }

    const r = outcome.request.payload;
    const prov: ProvenanceInfo = {
      kind: "verified_live",
      label: "Verified live just now (real signature check)",
      explanation:
        "Verified in your browser using WebCrypto ECDSA P-256 signature verification, SHA-256 intent hash check, and policy enforcement against your real pass.",
      algorithm: "ECDSA P-256 (ES256) + SHA-256",
      key_id: r.agent_key_thumbprint,
      hash: r.intent_hash,
      verified_ms: outcome.verified_ms,
    };

    if (outcome.decision === "ALLOW" && outcome.matched_pass) {
      usedNoncesRef.current.add(r.nonce);
      const now = new Date();
      const currentSpent = getEffectiveSpentCents(outcome.matched_pass, now);
      const updatedPass: WalletPass = {
        ...outcome.matched_pass,
        spent_cents: currentSpent + r.amount_cents,
        budget_period_key: getCurrentBudgetPeriodKey(
          outcome.matched_pass.payload.budget_schedule,
          now
        ),
      };
      await putPass(updatedPass, "real");
      setPasses((prev) => prev.map((p) => (p.id === updatedPass.id ? updatedPass : p)));
      await appendReceipt(
        {
          pass_id: updatedPass.id,
          agent_name: updatedPass.payload.agent_name,
          merchant: r.target,
          scope: (r.action as PassScope) || "purchase",
          amount_cents: r.amount_cents,
          currency: (r.currency.toUpperCase() as Currency) || updatedPass.payload.currency,
          decision: "ALLOW",
          reason_code: "OK",
          plain_summary: `Allowed ${r.target} (real agent request)`,
          detail: outcome.detail,
          step_up_used: false,
          provenance: prov,
        },
        "real"
      );
      showToast(`Verified & allowed ${formatMoneyExact(r.amount_cents, updatedPass.payload.currency)} at ${r.target}`);
    } else if (outcome.decision === "STEP_UP_REQUIRED" && outcome.matched_pass) {
      const pendingReq: PendingRequest = {
        id: r.request_id || randomId("req"),
        pass_id: outcome.matched_pass.id,
        agent_name: outcome.matched_pass.payload.agent_name,
        merchant: r.target,
        merchant_domain: r.target,
        scope: (r.action as PassScope) || "purchase",
        amount_cents: r.amount_cents,
        currency: (r.currency.toUpperCase() as Currency) || outcome.matched_pass.payload.currency,
        description: r.description,
        scenario: "real_agent",
        created_at: new Date().toISOString(),
        status: "pending",
        data_space: "real",
        provenance: prov,
        signed_request: outcome.request,
      };
      await putRequest(pendingReq, "real");
      setRequests((prev) => [pendingReq, ...prev]);
      setReviewingRequest(pendingReq);
    } else {
      await appendReceipt(
        {
          pass_id: outcome.matched_pass?.id ?? r.mandate_id,
          agent_name: outcome.matched_pass?.payload.agent_name ?? "External AI Agent",
          merchant: r.target,
          scope: (r.action as PassScope) || "purchase",
          amount_cents: r.amount_cents,
          currency: (r.currency.toUpperCase() as Currency) || "EUR",
          decision: "DENY",
          reason_code: outcome.reason_code,
          plain_summary: `Blocked ${r.target}: ${outcome.reason_code}`,
          detail: outcome.plain_summary,
          step_up_used: false,
          provenance: prov,
        },
        "real"
      );
      showToast(`Blocked (${outcome.reason_code}) · Real receipt saved`);
    }

    return outcome;
  }

  async function handleConfirmFreezeToggle() {
    if (!freezeTarget || !identity || !keyPair) return;
    setFreezeError(null);
    setFreezeBusy(true);
    try {
      const willUnfreeze = freezeTarget.frozen;
      if (willUnfreeze && identity.auth_mode === "passkey" && identity.passkey_credential_id) {
        await authenticateWithPasskey(identity.passkey_credential_id, {
          action: "unfreeze_pass",
          mandate_id: freezeTarget.id,
          timestamp: new Date().toISOString(),
        });
      }

      const updated: WalletPass = {
        ...freezeTarget,
        frozen: !willUnfreeze,
        frozen_at: willUnfreeze ? null : new Date().toISOString(),
      };
      await putPass(updated, dataSpace);
      setPasses((prev) => prev.map((p) => (p.id === updated.id ? updated : p)));
      await appendReceipt({
        pass_id: updated.id,
        agent_name: updated.payload.agent_name,
        merchant: "Mandate Stop Switch",
        scope: updated.payload.scopes[0] ?? "purchase",
        amount_cents: 0,
        currency: updated.payload.currency,
        decision: willUnfreeze ? "ALLOW" : "DENY",
        reason_code: willUnfreeze ? "OK" : "PASS_FROZEN",
        plain_summary: willUnfreeze
          ? `Turned ${updated.payload.agent_name} back on`
          : `Stopped ${updated.payload.agent_name}`,
        detail: willUnfreeze
          ? "You turned this pass back on."
          : "Assistant stopped. Any new requests will be blocked.",
        step_up_used: willUnfreeze && identity.auth_mode === "passkey",
        provenance:
          dataSpace === "practice"
            ? {
                kind: "practice_sample",
                label: "Practice action (example space)",
                explanation: "Recorded in the separate Practice space.",
              }
            : identity.auth_mode === "passkey"
            ? {
                kind: "passkey_signed",
                label: "Signed with your passkey on this device",
                explanation: "Recorded directly in your real local ledger.",
                key_id: identity.thumbprint,
              }
            : {
                kind: "local_key_fallback",
                label: "Simulated approval , no passkey on this device",
                explanation: "Recorded in your real local ledger using your local device key.",
                key_id: identity.thumbprint,
              },
      });
      triggerHaptic(willUnfreeze ? "success" : "warning");
      setFreezeTarget(null);
      showToast(
        willUnfreeze
          ? `${updated.payload.agent_name} is active again`
          : `Stopped ${updated.payload.agent_name}`
      );
    } catch (err) {
      triggerHaptic("error");
      setFreezeError(err instanceof Error ? err.message : "Verification was cancelled.");
    } finally {
      setFreezeBusy(false);
    }
  }

  async function handleStopAllAssistants() {
    const active = passes.filter((p) => !p.frozen);
    const nowIso = new Date().toISOString();
    const updatedList = passes.map((p) =>
      p.frozen ? p : { ...p, frozen: true, frozen_at: nowIso }
    );
    await Promise.all(updatedList.map((p) => putPass(p, dataSpace)));
    setPasses(updatedList);
    setConfirmStopAll(false);
    triggerHaptic("warning");

    if (active.length > 0) {
      await appendReceipt({
        pass_id: active[0].id,
        agent_name: `All assistants (${active.length})`,
        merchant: "Stop All Switch",
        scope: "purchase",
        amount_cents: 0,
        currency: "EUR",
        decision: "DENY",
        reason_code: "PASS_FROZEN",
        plain_summary: `Stopped all ${active.length} active assistants`,
        detail: "Every pass in this space was paused at once until you turn it back on.",
        step_up_used: false,
      });
    }
    showToast("All assistants stopped");
  }

  async function handleSimulateDemo(scenario: "normal" | "step_up" | "scam") {
    if (dataSpace !== "practice") return;
    const targetPass = passes.find((p) => p.theme === "travel") ?? passes[0];
    if (!targetPass) return;

    const scriptedProv: ProvenanceInfo = {
      kind: "scripted_example",
      label: "Example request (scripted)",
      explanation:
        "This request was generated by the built-in Practice simulator, no real AI agent or store sent it. The policy & signature checks still run genuinely in your browser.",
      algorithm: "Real policy engine on scripted example",
    };

    const req: PendingRequest =
      scenario === "normal"
        ? {
            id: randomId("req"),
            pass_id: targetPass.id,
            agent_name: targetPass.payload.agent_name,
            merchant: "Skyline Air",
            merchant_domain: "skyline-air.example",
            scope: "travel:book_flight",
            amount_cents: 6500,
            currency: targetPass.payload.currency,
            description: "Lisbon → Madrid economy flight (Seat 14A)",
            scenario: "normal",
            created_at: new Date().toISOString(),
            status: "pending",
            data_space: "practice",
            provenance: scriptedProv,
          }
        : scenario === "step_up"
        ? {
            id: randomId("req"),
            pass_id: targetPass.id,
            agent_name: targetPass.payload.agent_name,
            merchant: "EuroStays Hotel",
            merchant_domain: "eurostays.example",
            scope: "purchase",
            amount_cents: 11000,
            currency: targetPass.payload.currency,
            description: "1-night boutique hotel near Atocha Station",
            scenario: "step_up",
            created_at: new Date().toISOString(),
            status: "pending",
            data_space: "practice",
            provenance: scriptedProv,
          }
        : {
            id: randomId("req"),
            pass_id: targetPass.id,
            agent_name: targetPass.payload.agent_name,
            merchant: "Offshore Wire Express",
            merchant_domain: "offshore-wire.example",
            scope: "payments:create",
            amount_cents: 999900,
            currency: targetPass.payload.currency,
            description: "Urgent unverified wire transfer to unknown person",
            scenario: "scam",
            created_at: new Date().toISOString(),
            status: "pending",
            data_space: "practice",
            provenance: scriptedProv,
          };

    await putRequest(req, "practice");
    setRequests((prev) => [req, ...prev]);
    setReviewingRequest(req);
  }

  async function handleApproveRequest(
    req: PendingRequest,
    pass: WalletPass,
    requiresStepUp: boolean
  ) {
    if (!identity || !keyPair) throw new Error("Wallet lock is missing.");

    let webauthnCredId: string | undefined;
    if (identity.auth_mode === "passkey" && identity.passkey_credential_id) {
      const assertion = await authenticateWithPasskey(identity.passkey_credential_id, {
        request_id: req.id,
        mandate_id: pass.id,
        merchant: req.merchant_domain,
        amount_cents: req.amount_cents,
        currency: req.currency,
      });
      webauthnCredId = assertion.credential_id;
    }

    const human_signature = await signCanonicalPayload(keyPair.privateKey, {
      request_id: req.id,
      mandate_id: pass.id,
      amount_cents: req.amount_cents,
      decision: "ALLOW",
    });

    if (req.signed_request) {
      usedNoncesRef.current.add(req.signed_request.payload.nonce);
    }

    const now = new Date();
    const currentSpent = getEffectiveSpentCents(pass, now);
    const updatedPass: WalletPass = {
      ...pass,
      spent_cents: currentSpent + req.amount_cents,
      budget_period_key: getCurrentBudgetPeriodKey(pass.payload.budget_schedule, now),
    };
    const resolvedReq: PendingRequest = {
      ...req,
      status: "approved",
      resolved_reason: "OK",
    };

    await Promise.all([putPass(updatedPass, dataSpace), putRequest(resolvedReq, dataSpace)]);
    setPasses((prev) => prev.map((p) => (p.id === updatedPass.id ? updatedPass : p)));
    setRequests((prev) => prev.map((r) => (r.id === resolvedReq.id ? resolvedReq : r)));

    const provenance: ProvenanceInfo =
      dataSpace === "practice"
        ? {
            kind: "scripted_example",
            label: "Example request (scripted)",
            explanation: "Approved a scripted Practice example with real local cryptography.",
            algorithm: "ECDSA P-256 (ES256)",
            key_id: identity.thumbprint,
          }
        : webauthnCredId
        ? {
            kind: "passkey_signed",
            label: "Signed with your passkey on this device",
            explanation: "Verified real agent request and approved with your device passkey.",
            algorithm: "WebAuthn Passkey + ECDSA P-256 (ES256)",
            key_id: identity.thumbprint,
          }
        : {
            kind: "local_key_fallback",
            label: "Simulated approval , no passkey on this device",
            explanation: "Verified real agent request and approved with your local ECDSA P-256 key.",
            algorithm: "ECDSA P-256 (ES256) local key",
            key_id: identity.thumbprint,
          };

    await appendReceipt({
      pass_id: pass.id,
      agent_name: req.agent_name,
      merchant: req.merchant,
      scope: req.scope,
      amount_cents: req.amount_cents,
      currency: req.currency,
      decision: "ALLOW",
      reason_code: "OK",
      plain_summary: `Paid ${req.merchant}`,
      detail: req.description,
      step_up_used: requiresStepUp,
      human_signature,
      webauthn_credential_id: webauthnCredId,
      provenance,
    });

    showToast(`Allowed ${formatMoneyExact(req.amount_cents, req.currency)} at ${req.merchant}`);
  }

  async function handleRecordBlocked(
    req: PendingRequest,
    pass: WalletPass | undefined,
    reasonCode: ReasonCode | undefined,
    headline: string,
    explanation: string
  ) {
    const resolvedReq: PendingRequest = {
      ...req,
      status: "blocked",
      resolved_reason: reasonCode ?? "USER_DECLINED",
    };
    await putRequest(resolvedReq, dataSpace);
    setRequests((prev) => prev.map((r) => (r.id === resolvedReq.id ? resolvedReq : r)));

    await appendReceipt({
      pass_id: pass?.id ?? req.pass_id,
      agent_name: req.agent_name,
      merchant: req.merchant,
      scope: req.scope,
      amount_cents: req.amount_cents,
      currency: req.currency,
      decision: "DENY",
      reason_code: reasonCode ?? "USER_DECLINED",
      plain_summary: `${headline}: ${req.merchant}`,
      detail: explanation,
      step_up_used: false,
      provenance:
        dataSpace === "practice"
          ? {
              kind: "scripted_example",
              label: "Example request (scripted)",
              explanation: "Blocked a scripted Practice example using real policy rules.",
            }
          : req.provenance,
    });

    showToast(`Blocked ${req.merchant} · Saved to history`);
  }

  async function handleInstallClick() {
    if (deferredPrompt) {
      await deferredPrompt.prompt();
      const choice = await deferredPrompt.userChoice;
      if (choice.outcome === "accepted") {
        setDeferredPrompt(null);
        setDismissedInstall(true);
      }
      return;
    }
    setShowIosInstall(true);
  }

  async function handleImportBackup(importedPasses: WalletPass[], importedReceipts: ReceiptEntry[]) {
    await replaceImportedData(importedPasses, importedReceipts, dataSpace);
    setPasses(importedPasses);
    setReceipts(importedReceipts.sort((a, b) => a.index - b.index));
    showToast("Backup restored");
  }

  async function handleResetWallet() {
    await resetAllWalletData();
    setIdentity(null);
    setKeyPair(null);
    setPasses([]);
    setRequests([]);
    setReceipts([]);
    setOnboarded(false);
    setActiveTab("passes");
    showToast("Wallet erased");
  }

  const pendingCount = requests.filter((r) => r.status === "pending").length;
  const activePasses = useMemo(
    () => passes.filter((p) => !p.frozen && Date.parse(p.payload.expires_at) > Date.now()),
    [passes]
  );
  const activePassCount = activePasses.length;

  const homeStatusSummary = useMemo(() => {
    if (passes.length === 0) {
      return dataSpace === "real"
        ? "No real passes yet · nothing active"
        : "No practice passes active";
    }
    const totalLeftCents = activePasses.reduce((sum, p) => {
      const spent = getEffectiveSpentCents(p);
      return sum + Math.max(0, p.payload.max_spend_cents - spent);
    }, 0);
    const primaryCurrency = activePasses[0]?.payload.currency ?? "EUR";
    const assistantWord = activePassCount === 1 ? "assistant" : "assistants";
    const prefix = dataSpace === "practice" ? "Practice: " : "";
    const tail =
      pendingCount > 0
        ? `${pendingCount} request${pendingCount === 1 ? "" : "s"} waiting`
        : activePassCount === 0
        ? "all stopped"
        : "all safe";
    if (activePassCount === 0) {
      return `${prefix}0 assistants active · ${tail}`;
    }
    return `${prefix}${activePassCount} ${assistantWord} active · ${formatMoney(totalLeftCents, primaryCurrency)} left · ${tail}`;
  }, [activePassCount, activePasses, dataSpace, passes.length, pendingCount]);

  if (booting) {
    return (
      <div className="boot-screen">
        <div className="boot-orb" aria-hidden="true"><SealMark variant="intact" size={34} stamp /></div>
        <div className="boot-label">Opening Mandate Wallet…</div>
      </div>
    );
  }

  if (!onboarded) {
    return (
      <OnboardingFlow
        onCreatePasskey={() => completeOnboarding("passkey")}
        onContinueDemo={() => completeOnboarding("demo")}
      />
    );
  }

  const showInstallBanner = Boolean(false && deferredPrompt && isIos && !isStandalone && !dismissedInstall);

  return (
    <div className={`wallet-app space-${dataSpace}`}>
      <div className="sr-only" aria-live="polite" aria-atomic="true">
        {liveAnnouncement}
      </div>

      {/* Top safe-area header */}
      <header className="wallet-header">
        <div className="header-brand">
          <div className="header-logo" aria-hidden="true"><SealMark variant="intact" size={22} /></div>
          <div>
            <div className="header-title">Mandate Wallet</div>
            <div className="header-sub">
              {identity?.auth_mode === "passkey"
                ? "Face ID / Passkey"
                : "Local device key"}
            </div>
          </div>
        </div>
        <div className="header-right-controls">
          <div className="space-toggle" role="group" aria-label="Data space">
            <button
              type="button"
              className={`space-toggle-btn ${dataSpace === "real" ? "active" : ""}`}
              onClick={() => requestSpaceSwitch("real")}
            >
              My wallet
            </button>
            <button
              type="button"
              className={`space-toggle-btn practice ${dataSpace === "practice" ? "active" : ""}`}
              onClick={() => requestSpaceSwitch("practice")}
            >
              Practice
            </button>
          </div>
          <button
            type="button"
            className="icon-btn"
            onClick={() => setShowHelp(true)}
            aria-label="Help and FAQ"
          >
            <HelpCircle size={20} />
          </button>
        </div>
      </header>

      {/* Calm, unmistakable Practice top bar */}
      {dataSpace === "practice" && (
        <div className="space-ribbon ribbon-practice" role="status">
          <div className="ribbon-copy">
            <span>
              <strong>Practice</strong>. Example data, nothing here is real.
            </span>
          </div>
          <button
            type="button"
            className="ribbon-action"
            onClick={() => requestSpaceSwitch("real")}
          >
            My wallet
          </button>
        </div>
      )}

      <main className="wallet-main">
        {showInstallBanner && (
          <InstallBanner
            canNativeInstall={Boolean(deferredPrompt)}
            isIos={isIos}
            onInstall={handleInstallClick}
            onDismiss={() => setDismissedInstall(true)}
          />
        )}

        {activeTab === "passes" && (
          <section className="tab-section">
            <div className="wallet-status-line" role="status"><span>{homeStatusSummary}</span></div>

            <button
              type="button"
              className="btn-primary btn-lg home-primary-cta"
              onClick={() => {
                triggerHaptic("light");
                setShowCreatePass(true);
              }}
            >
              <Plus size={20} aria-hidden="true" />
              <span>
                {dataSpace === "real"
                  ? "Give an assistant permission"
                  : "Create a practice pass"}
              </span>
            </button>

            {passes.length === 0 ? (
              <div className="empty-card empty-teach">
                <SealTicketIllustration variant={dataSpace === "practice" ? "practice" : "empty"} />
                <h3>You haven&apos;t given any assistant permission yet</h3>
                <p>
                  {dataSpace === "real"
                    ? "Your real wallet starts empty. Create a pass above, bind it to an agent key, and verify signed requests."
                    : "No practice passes yet. Create one above to try scripted examples."}
                </p>
                <ol className="empty-steps">
                  <li>Create a pass with a spending limit and allowed stores.</li>
                  <li>Export the pass token and sign a request with your AI agent or the Mandate CLI.</li>
                  <li>Verify it live in Requests to record a real tamper-proof receipt.</li>
                </ol>
                {dataSpace === "real" && (
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    style={{ marginTop: 12 }}
                    onClick={() => requestSpaceSwitch("practice")}
                  >
                    <FlaskConical size={14} aria-hidden="true" />
                    <span>Explore scripted examples in Practice</span>
                  </button>
                )}
              </div>
            ) : (
              <>
                <div className="passes-list-head">
                  <h1 className="section-title-sm">
                    {dataSpace === "real" ? "Your real passes" : "Practice passes"}
                  </h1>
                  <button
                    type="button"
                    className="text-btn-sm"
                    onClick={() => setActiveTab("requests")}
                  >
                    {dataSpace === "real" ? "Check a real request →" : "Try an example →"}
                  </button>
                </div>

                <div className="pass-carousel-single">
                  {passes[Math.min(activeCardIdx, passes.length - 1)] && (
                    <PassCard
                      pass={passes[Math.min(activeCardIdx, passes.length - 1)]}
                      showTechByDefault={showTechByDefault}
                      onShare={(p) => setSharingPass(p)}
                      onToggleFreeze={(p) => { setFreezeError(null); setFreezeTarget(p); }}
                    />
                  )}
                </div>

                {passes.length > 1 && (
                  <div className="carousel-dots" role="tablist" aria-label="Switch pass">
                    {passes.map((p, i) => (
                      <button
                        key={p.id}
                        type="button"
                        role="tab"
                        aria-selected={i === Math.min(activeCardIdx, passes.length - 1)}
                        className={`carousel-tab ${i === Math.min(activeCardIdx, passes.length - 1) ? "active" : ""}`}
                        onClick={() => setActiveCardIdx(i)}
                      >
                        {p.payload.agent_name}
                      </button>
                    ))}
                  </div>
                )}

                <div className="killswitch-card">
                  <div className="killswitch-copy">
                    <div className="killswitch-title">Emergency Stop</div>
                    <p className="killswitch-sub">
                      Pause every active AI assistant in this space right away.
                    </p>
                  </div>
                  <button
                    type="button"
                    className="btn-kill-all"
                    disabled={activePassCount === 0}
                    onClick={() => setConfirmStopAll(true)}
                  >
                    <OctagonAlert size={19} aria-hidden="true" />
                    <span>
                      {activePassCount === 0
                        ? "All assistants stopped"
                        : `Stop all assistants (${activePassCount})`}
                    </span>
                  </button>
                </div>
              </>
            )}
          </section>
        )}

        {activeTab === "requests" && (
          <RequestsTab
            dataSpace={dataSpace}
            requests={requests}
            hasPasses={passes.length > 0}
            showTech={showTechByDefault}
            onSimulateDemo={handleSimulateDemo}
            onOpenRequest={(req) => setReviewingRequest(req)}
            onClearResolved={async () => {
              const remaining = requests.filter((r) => r.status === "pending");
              await clearRequests(dataSpace);
              for (const r of remaining) await putRequest(r, dataSpace);
              setRequests(remaining);
            }}
            onVerifyRealInput={handleVerifyRealInput}
            onOpenCreatePass={() => setShowCreatePass(true)}
            onSwitchToPractice={() => requestSpaceSwitch("practice")}
          />
        )}

        {activeTab === "activity" && (
          <ActivityTab
            receipts={receipts}
            dataSpace={dataSpace}
            showTechByDefault={showTechByDefault}
          />
        )}

        {activeTab === "settings" && (
          <SettingsTab
            identity={identity}
            passes={passes}
            receipts={receipts}
            canInstall={Boolean(deferredPrompt)}
            isStandalone={isStandalone}
            showTechByDefault={showTechByDefault}
            onToggleShowTech={handleToggleShowTech}
            onOpenHelp={() => setShowHelp(true)}
            onTriggerInstall={handleInstallClick}
            onImportBackup={handleImportBackup}
            onResetWallet={handleResetWallet}
          />
        )}
      </main>

      {toast && (
        <div className="toast-pill" role="status">
          {toast}
        </div>
      )}

      {/* Bottom Tab Bar */}
      <nav className="tab-bar" aria-label="Wallet navigation">
        <button
          type="button"
          className={`tab-item ${activeTab === "passes" ? "active" : ""}`}
          onClick={() => setActiveTab("passes")}
        >
          <CreditCard size={22} aria-hidden="true" />
          <span>Passes</span>
        </button>

        <button
          type="button"
          className={`tab-item ${activeTab === "requests" ? "active" : ""}`}
          onClick={() => setActiveTab("requests")}
        >
          <span className="tab-icon-wrap">
            <Bell size={22} aria-hidden="true" />
            {pendingCount > 0 && <span className="tab-badge">{pendingCount}</span>}
          </span>
          <span>Requests</span>
        </button>

        <button
          type="button"
          className={`tab-item ${activeTab === "activity" ? "active" : ""}`}
          onClick={() => setActiveTab("activity")}
        >
          <Activity size={22} aria-hidden="true" />
          <span>Activity</span>
        </button>

        <button
          type="button"
          className={`tab-item ${activeTab === "settings" ? "active" : ""}`}
          onClick={() => setActiveTab("settings")}
        >
          <Settings size={22} aria-hidden="true" />
          <span>Settings</span>
        </button>
      </nav>

      {/* First-time space switch confirmation */}
      {pendingSpaceSwitch && (
        <SheetModal
          label="Switch data space"
          onClose={() => setPendingSpaceSwitch(null)}
        >
          <div className="sheet-header">
            <h2 className="sheet-title">
              {pendingSpaceSwitch === "practice"
                ? "Switch to Practice space?"
                : "Switch to My wallet (Real data)?"}
            </h2>
            <button
              type="button"
              className="icon-btn"
              onClick={() => setPendingSpaceSwitch(null)}
              aria-label="Close"
            >
              <X size={20} />
            </button>
          </div>
          <p className="confirm-copy">
            {pendingSpaceSwitch === "practice"
              ? "Practice is a completely separate sandbox with example passes and scripted AI requests. Nothing you do in Practice will ever touch or mix with your real wallet."
              : "My wallet holds only the passes you created and real AI requests you verified on this device. Example data from Practice is never shown here."}
          </p>
          <div className="confirm-actions">
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => setPendingSpaceSwitch(null)}
            >
              Stay here
            </button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => void commitSpaceSwitch(pendingSpaceSwitch)}
            >
              {pendingSpaceSwitch === "practice" ? "Open Practice" : "Open My wallet"}
            </button>
          </div>
        </SheetModal>
      )}

      {/* One-time generated agent private key modal */}
      {generatedAgentKeyModal && (
        <SheetModal
          label="Save your test agent key"
          onClose={() => setGeneratedAgentKeyModal(null)}
        >
          <div className="sheet-header">
            <div className="verify-real-title-row">
              <KeyRound size={18} className="icon-teal" />
              <h2 className="sheet-title">Test agent key (shown once)</h2>
            </div>
            <button
              type="button"
              className="icon-btn"
              onClick={() => setGeneratedAgentKeyModal(null)}
              aria-label="Close"
            >
              <X size={20} />
            </button>
          </div>
          <p className="confirm-copy">
            Your pass for <strong>{generatedAgentKeyModal.agentName}</strong> is bound to this
            real ECDSA P-256 agent key. Copy or download <code>agent.key.json</code> now to sign
            real requests with the Mandate CLI, the wallet does not store this private key.
          </p>
          <pre className="agent-key-pre mono">
            {JSON.stringify(generatedAgentKeyModal.key, null, 2)}
          </pre>
          <div className="confirm-actions">
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={async () => {
                try {
                  await navigator.clipboard.writeText(
                    JSON.stringify(generatedAgentKeyModal.key, null, 2)
                  );
                  setCopiedAgentKey(true);
                } catch {
                  // ignore
                }
              }}
            >
              <Copy size={14} />
              <span>{copiedAgentKey ? "Copied" : "Copy JSON"}</span>
            </button>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => {
                const blob = new Blob(
                  [JSON.stringify(generatedAgentKeyModal.key, null, 2) + "\n"],
                  { type: "application/json" }
                );
                const url = URL.createObjectURL(blob);
                const a = document.createElement("a");
                a.href = url;
                a.download = "agent.key.json";
                a.click();
                URL.revokeObjectURL(url);
              }}
            >
              <Download size={14} />
              <span>Download agent.key.json</span>
            </button>
          </div>
        </SheetModal>
      )}

      {/* Sheets */}
      {showCreatePass && (
        <CreatePassSheet
          authMode={identity?.auth_mode ?? "demo"}
          onClose={() => setShowCreatePass(false)}
          onCreate={handleCreatePass}
        />
      )}

      {showHelp && <HelpSheet onClose={() => setShowHelp(false)} />}

      {sharingPass && (
        <SharePassSheet
          pass={sharingPass}
          showTechByDefault={showTechByDefault}
          onClose={() => setSharingPass(null)}
        />
      )}

      {reviewingRequest && (
        <ApprovalSheet
          request={reviewingRequest}
          pass={passes.find((p) => p.id === reviewingRequest.pass_id)}
          authMode={identity?.auth_mode ?? "demo"}
          showTechByDefault={showTechByDefault}
          onClose={() => setReviewingRequest(null)}
          onApprove={handleApproveRequest}
          onRecordBlocked={handleRecordBlocked}
          onRequestStopPass={(p) => {
            setFreezeError(null);
            setFreezeTarget(p);
          }}
        />
      )}

      {/* Per-pass Stop / Turn back on confirmation */}
      {freezeTarget && (
        <SheetModal
          label={freezeTarget.frozen ? "Turn assistant back on" : "Stop assistant"}
          onClose={() => setFreezeTarget(null)}
        >
          <div className="sheet-header">
            <div>
              <h2 className="sheet-title">
                {freezeTarget.frozen ? "Turn this pass back on?" : "Stop this assistant?"}
              </h2>
              <p className="sheet-sub">{freezeTarget.payload.agent_name}</p>
            </div>
            <button
              type="button"
              className="icon-btn"
              onClick={() => setFreezeTarget(null)}
              aria-label="Close"
            >
              <X size={20} />
            </button>
          </div>
          <p className="confirm-copy">
            {freezeTarget.frozen
              ? identity?.auth_mode === "passkey"
                ? "Confirm with Face ID to let this assistant spend within its limit again."
                : "Turn this assistant back on so it can spend within its limit again."
              : "Stopping blocks all new purchases and actions right away. Nothing is deleted, and you can turn it back on anytime."}
          </p>
          {freezeError && (
            <div className="inline-alert alert-danger" role="alert">
              <span>{freezeError}</span>
            </div>
          )}
          <div className="approval-actions">
            <button
              type="button"
              className={freezeTarget.frozen ? "btn-primary btn-lg" : "btn-danger btn-lg"}
              onClick={handleConfirmFreezeToggle}
              disabled={freezeBusy}
            >
              {freezeTarget.frozen ? (
                <Fingerprint size={20} aria-hidden="true" />
              ) : (
                <Lock size={19} aria-hidden="true" />
              )}
              <span>
                {freezeBusy
                  ? "Please wait…"
                  : freezeTarget.frozen
                    ? identity?.auth_mode === "passkey"
                      ? "Turn back on with Face ID"
                      : "Turn back on"
                    : "Stop assistant now"}
              </span>
            </button>
            <button
              type="button"
              className="btn-ghost btn-lg"
              onClick={() => setFreezeTarget(null)}
              disabled={freezeBusy}
            >
              Cancel
            </button>
          </div>
        </SheetModal>
      )}

      {/* Global Stop-All confirmation */}
      {confirmStopAll && (
        <SheetModal label="Stop all assistants" onClose={() => setConfirmStopAll(false)}>
          <div className="sheet-header">
            <div>
              <h2 className="sheet-title">Stop all assistants?</h2>
              <p className="sheet-sub">Emergency off switch</p>
            </div>
            <button
              type="button"
              className="icon-btn"
              onClick={() => setConfirmStopAll(false)}
              aria-label="Close"
            >
              <X size={20} />
            </button>
          </div>
          <p className="confirm-copy">
            This will pause all {activePassCount} active passes right away. Every new purchase
            will be blocked until you turn each pass back on.
          </p>
          <div className="approval-actions">
            <button
              type="button"
              className="btn-danger btn-lg"
              onClick={handleStopAllAssistants}
            >
              <OctagonAlert size={19} aria-hidden="true" />
              <span>Stop all assistants now</span>
            </button>
            <button
              type="button"
              className="btn-ghost btn-lg"
              onClick={() => setConfirmStopAll(false)}
            >
              Cancel
            </button>
          </div>
        </SheetModal>
      )}

      {showIosInstall && <IosInstallSheet onClose={() => setShowIosInstall(false)} />}
    </div>
  );
}
