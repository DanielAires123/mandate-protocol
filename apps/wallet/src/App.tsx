import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  Bell,
  CheckCircle2,
  CreditCard,
  Fingerprint,
  HelpCircle,
  Lock,
  OctagonAlert,
  Plus,
  Settings,
  ShieldCheck,
  X,
} from "lucide-react";
import { ActivityTab } from "./components/ActivityTab";
import { ApprovalSheet } from "./components/ApprovalSheet";
import { CreatePassSheet, type CreatePassInput } from "./components/CreatePassSheet";
import { HelpSheet } from "./components/HelpSheet";
import { InstallBanner, IosInstallSheet } from "./components/InstallBanner";
import { OnboardingFlow } from "./components/OnboardingFlow";
import { PassCard } from "./components/PassCard";
import { RequestsTab } from "./components/RequestsTab";
import { SettingsTab } from "./components/SettingsTab";
import { SharePassSheet } from "./components/SharePassSheet";
import { SheetModal } from "./components/SheetModal";
import {
  GENESIS_HASH,
  authenticateWithPasskey,
  computeReceiptEntryHash,
  generateAgentIdentity,
  generateNonExtractableIdentity,
  randomId,
  randomNonce,
  registerPasskey,
  signCanonicalPayload,
} from "./lib/crypto";
import {
  formatMoney,
  formatMoneyExact,
  getCurrentBudgetPeriodKey,
  getEffectiveSpentCents,
} from "./lib/describe";
import { triggerHaptic } from "./lib/haptics";
import {
  getAllPasses,
  getAllReceipts,
  getAllRequests,
  getIdentity,
  getOnboardingDone,
  loadIdentityKeyPair,
  putPass,
  putReceipt,
  putRequest,
  replaceImportedData,
  resetAllWalletData,
  saveIdentity,
  saveIdentityKeyPair,
  setOnboardingDone,
} from "./lib/idb";
import type {
  AuthMode,
  MandatePayload,
  PendingRequest,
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

export function App() {
  const [booting, setBooting] = useState(true);
  const [onboarded, setOnboarded] = useState(false);
  const [identity, setIdentity] = useState<WalletIdentity | null>(null);
  const [keyPair, setKeyPair] = useState<CryptoKeyPair | null>(null);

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
  const [toast, setToast] = useState<string | null>(null);
  const [liveAnnouncement, setLiveAnnouncement] = useState("");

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
    window.setTimeout(() => {
      setToast((prev) => (prev === msg ? null : prev));
    }, 3200);
  }, []);

  const handleToggleShowTech = useCallback((next: boolean) => {
    setShowTechByDefault(next);
    try {
      window.localStorage.setItem(SHOW_TECH_KEY, next ? "1" : "0");
    } catch {
      // ignore storage errors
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

  // Load persisted wallet state from IndexedDB
  useEffect(() => {
    let cancelled = false;
    async function boot() {
      try {
        const [done, id, kp, storedPasses, storedRequests, storedReceipts] =
          await Promise.all([
            getOnboardingDone(),
            getIdentity(),
            loadIdentityKeyPair(),
            getAllPasses(),
            getAllRequests(),
            getAllReceipts(),
          ]);

        if (cancelled) return;
        if (done && id && kp) {
          setIdentity(id);
          setKeyPair(kp);
          setPasses(storedPasses);
          setRequests(storedRequests);
          setReceipts(storedReceipts);
          setOnboarded(true);
        }
      } catch (err) {
        console.error("Wallet boot failed:", err);
      } finally {
        if (!cancelled) setBooting(false);
      }
    }
    boot();
    return () => {
      cancelled = true;
    };
  }, []);

  const appendReceipt = useCallback(
    async (
      params: {
        pass_id: string;
        agent_name: string;
        merchant: string;
        scope: PendingRequest["scope"];
        amount_cents: number;
        currency: PendingRequest["currency"];
        decision: "ALLOW" | "DENY";
        reason_code: ReasonCode;
        plain_summary: string;
        detail: string;
        step_up_used: boolean;
        human_signature?: string;
        webauthn_credential_id?: string;
      },
      currentReceipts?: ReceiptEntry[]
    ) => {
      const list = currentReceipts ?? receipts;
      const sorted = [...list].sort((a, b) => a.index - b.index);
      const last = sorted[sorted.length - 1];
      const nextIndex = last ? last.index + 1 : 1;
      const prevHash = last ? last.entry_hash : GENESIS_HASH;

      const base: Omit<ReceiptEntry, "entry_hash"> = {
        index: nextIndex,
        receipt_id: randomId("rcpt"),
        timestamp: new Date().toISOString(),
        ...params,
        prev_hash: prevHash,
      };
      const entry_hash = await computeReceiptEntryHash(base);
      const full: ReceiptEntry = { ...base, entry_hash };
      await putReceipt(full);
      setReceipts((prev) => [...prev, full].sort((a, b) => a.index - b.index));
      return full;
    },
    [receipts]
  );

  const buildSignedPass = useCallback(
    async (
      input: CreatePassInput,
      idObj: WalletIdentity,
      kp: CryptoKeyPair,
      requirePasskeyPrompt: boolean
    ): Promise<WalletPass> => {
      const agent = await generateAgentIdentity();
      const now = new Date();
      const expires = new Date(now.getTime() + input.ttlMinutes * 60_000);

      const payload: MandatePayload = {
        version: "0.6.0",
        mandate_id: randomId("mnd"),
        issuer_auth_method:
          idObj.auth_mode === "passkey" ? "webauthn-passkey" : "ecdsa-p256-local",
        issuer_key_thumbprint: idObj.thumbprint,
        issuer_public_jwk: idObj.public_jwk,
        ...(idObj.passkey_credential_id
          ? { webauthn_credential_id: idObj.passkey_credential_id }
          : {}),
        agent_name: input.agentName,
        agent_key_thumbprint: agent.thumbprint,
        agent_public_jwk: agent.publicJwk,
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
        webauthnAssertion = await authenticateWithPasskey(
          idObj.passkey_credential_id,
          payload
        );
      }

      const human_signature = await signCanonicalPayload(kp.privateKey, payload);

      return {
        id: payload.mandate_id,
        theme: input.theme,
        payload,
        human_signature,
        ...(webauthnAssertion ? { webauthn_assertion: webauthnAssertion } : {}),
        spent_cents: 0,
        budget_period_key: getCurrentBudgetPeriodKey(input.budgetSchedule, now),
        frozen: false,
        frozen_at: null,
        created_at: now.toISOString(),
      };
    },
    []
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
      label: "This Phone",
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

    const travelPass = await buildSignedPass(
      {
        agentName: "Travel assistant",
        theme: "travel",
        scopes: ["travel:book_flight", "purchase", "email:draft"],
        maxSpendCents: 15000,
        stepUpThresholdCents: 8000,
        currency: "EUR",
        budgetSchedule: { kind: "one_time" },
        ttlMinutes: 120,
        allowedStores: ["skyline-air.example", "eurostays.example"],
      },
      newIdentity,
      kp,
      false
    );

    const shoppingPass = await buildSignedPass(
      {
        agentName: "Shopping helper",
        theme: "shopping",
        scopes: ["purchase"],
        maxSpendCents: 20000,
        stepUpThresholdCents: 9000,
        currency: "EUR",
        budgetSchedule: { kind: "recurring_monthly", reset_day: 1 },
        ttlMinutes: 60 * 24 * 30,
        allowedStores: ["freshmarket.example", "nordicgear.example"],
      },
      newIdentity,
      kp,
      false
    );

    await Promise.all([putPass(travelPass), putPass(shoppingPass)]);

    setIdentity(newIdentity);
    setKeyPair(kp);
    setPasses([travelPass, shoppingPass]);
    setOnboarded(true);
    showToast(
      mode === "passkey"
        ? "Face ID ready · 2 sample passes added"
        : "Wallet ready in practice mode"
    );
  }

  async function handleCreatePass(input: CreatePassInput) {
    if (!identity || !keyPair) throw new Error("Wallet lock is not set up yet.");
    const pass = await buildSignedPass(input, identity, keyPair, true);
    await putPass(pass);
    setPasses((prev) => [pass, ...prev]);
    setActiveCardIdx(0);
    setActiveTab("passes");
    showToast(`Permission pass created for ${pass.payload.agent_name}`);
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
      await putPass(updated);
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
      setFreezeError(
        err instanceof Error ? err.message : "Verification was cancelled."
      );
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
    await Promise.all(updatedList.map((p) => putPass(p)));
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
        detail: "Every pass was paused at once until you turn it back on.",
        step_up_used: false,
      });
    }
    showToast("All assistants stopped");
  }

  async function handleSimulateDemo(scenario: "normal" | "step_up" | "scam") {
    const targetPass =
      passes.find((p) => p.theme === "travel") ?? passes[0];
    if (!targetPass) return;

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
            };

    await putRequest(req);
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

    await Promise.all([putPass(updatedPass), putRequest(resolvedReq)]);
    setPasses((prev) => prev.map((p) => (p.id === updatedPass.id ? updatedPass : p)));
    setRequests((prev) => prev.map((r) => (r.id === resolvedReq.id ? resolvedReq : r)));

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
    await putRequest(resolvedReq);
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
    await replaceImportedData(importedPasses, importedReceipts);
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
    () =>
      passes.filter(
        (p) => !p.frozen && Date.parse(p.payload.expires_at) > Date.now()
      ),
    [passes]
  );
  const activePassCount = activePasses.length;

  const homeStatusSummary = useMemo(() => {
    if (passes.length === 0) {
      return "No assistants active · all safe";
    }
    const totalLeftCents = activePasses.reduce((sum, p) => {
      const spent = getEffectiveSpentCents(p);
      return sum + Math.max(0, p.payload.max_spend_cents - spent);
    }, 0);
    const primaryCurrency = activePasses[0]?.payload.currency ?? "EUR";
    const assistantWord = activePassCount === 1 ? "assistant" : "assistants";
    const tail =
      pendingCount > 0
        ? `${pendingCount} request${pendingCount === 1 ? "" : "s"} waiting`
        : activePassCount === 0
          ? "all stopped"
          : "all safe";
    if (activePassCount === 0) {
      return `0 assistants active · ${tail}`;
    }
    return `${activePassCount} ${assistantWord} active · ${formatMoney(totalLeftCents, primaryCurrency)} left · ${tail}`;
  }, [activePassCount, activePasses, passes.length, pendingCount]);

  if (booting) {
    return (
      <div className="boot-screen">
        <div className="boot-orb" aria-hidden="true">
          <ShieldCheck size={32} />
        </div>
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

  const showInstallBanner = !isStandalone && !dismissedInstall && (Boolean(deferredPrompt) || isIos);

  return (
    <div className="wallet-app">
      {/* Screen-reader live region */}
      <div className="sr-only" aria-live="polite" aria-atomic="true">
        {liveAnnouncement}
      </div>

      {/* Top safe-area header */}
      <header className="wallet-header">
        <div className="header-brand">
          <div className="header-logo" aria-hidden="true">
            <ShieldCheck size={20} />
          </div>
          <div>
            <div className="header-title">Mandate Wallet</div>
            <div className="header-sub">
              {identity?.auth_mode === "passkey" ? "Face ID active" : "Practice mode"}
            </div>
          </div>
        </div>
        <button
          type="button"
          className="icon-btn"
          onClick={() => setShowHelp(true)}
          aria-label="Help and FAQ"
        >
          <HelpCircle size={21} />
        </button>
      </header>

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
            {/* Calm home status pill */}
            <div
              className={`home-status-bar ${
                pendingCount > 0 ? "status-bar-warn" : activePassCount > 0 ? "status-bar-ok" : "status-bar-muted"
              }`}
              role="status"
            >
              <CheckCircle2 size={16} aria-hidden="true" />
              <span>{homeStatusSummary}</span>
            </div>

            {/* One obvious primary action */}
            <button
              type="button"
              className="btn-primary btn-lg home-primary-cta"
              onClick={() => {
                triggerHaptic("light");
                setShowCreatePass(true);
              }}
            >
              <Plus size={20} aria-hidden="true" />
              <span>Give an assistant permission</span>
            </button>

            {passes.length === 0 ? (
              <div className="empty-card empty-teach">
                <div className="empty-icon" aria-hidden="true">
                  <CreditCard size={28} />
                </div>
                <h3>Your wallet is ready</h3>
                <p>
                  Create a spending pass for any AI assistant — like a prepaid card with
                  rules you control.
                </p>
                <ol className="empty-steps">
                  <li>Pick what the assistant can do and its spending limit.</li>
                  <li>Share the pass by QR code — your real card stays private.</li>
                  <li>Stop the assistant in one tap whenever you want.</li>
                </ol>
              </div>
            ) : (
              <>
                <div className="passes-list-head">
                  <h1 className="section-title-sm">Your passes</h1>
                  <button
                    type="button"
                    className="text-btn-sm"
                    onClick={() => setActiveTab("requests")}
                  >
                    Try an example →
                  </button>
                </div>

                <div
                  className="pass-carousel"
                  onScroll={(e) => {
                    const el = e.currentTarget;
                    const idx = Math.round(el.scrollLeft / Math.max(1, el.clientWidth - 24));
                    setActiveCardIdx(Math.max(0, Math.min(passes.length - 1, idx)));
                  }}
                >
                  {passes.map((pass) => (
                    <div key={pass.id} className="pass-slide">
                      <PassCard
                        pass={pass}
                        showTechByDefault={showTechByDefault}
                        onShare={(p) => setSharingPass(p)}
                        onToggleFreeze={(p) => {
                          setFreezeError(null);
                          setFreezeTarget(p);
                        }}
                      />
                    </div>
                  ))}
                </div>

                {passes.length > 1 && (
                  <div className="carousel-dots" aria-label="Pass selector">
                    {passes.map((p, i) => (
                      <span
                        key={p.id}
                        className={`dot ${i === activeCardIdx ? "active" : ""}`}
                      />
                    ))}
                  </div>
                )}

                {/* Global Stop-All Switch */}
                <div className="killswitch-card">
                  <div className="killswitch-copy">
                    <div className="killswitch-title">Emergency Stop</div>
                    <p className="killswitch-sub">
                      Pause every active AI assistant on this phone right away.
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
            requests={requests}
            passes={passes}
            onSimulateDemo={handleSimulateDemo}
            onOpenRequest={(req) => setReviewingRequest(req)}
          />
        )}

        {activeTab === "activity" && (
          <ActivityTab receipts={receipts} showTechByDefault={showTechByDefault} />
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
