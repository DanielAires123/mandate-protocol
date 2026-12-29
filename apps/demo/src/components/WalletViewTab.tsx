import { useEffect, useMemo, useRef, useState } from "react";
import {
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Fingerprint,
  Lock,
  RefreshCw,
  ShieldAlert,
  X,
  KeyRound,
  AlertTriangle,
} from "lucide-react";
import {
  buildSignedAgentAction,
  formatEur,
  verifyAgentAction,
  type PasskeyRegistration,
} from "../crypto/mandateCrypto";
import {
  buildWirePacket,
  signStepUpChallenge,
  type KeyBundle,
} from "../crypto/studioCrypto";
import { describeMandateFriendly, describeMandatePlainEnglish } from "../utils/describeMandate";
import { Explain } from "./Explain";
import { useUx } from "../context/UxContext";
import { ProvenanceBadge } from "./ProvenanceBadge";
import { SealMark, SealTicketIllustration } from "./SealMark";
import { StudioVerifyRealPanel } from "./StudioVerifyRealPanel";
import type { StudioLiveVerifyResult, WalletPwaPass } from "../utils/walletIdbBridge";
import {
  convertCurrencyConservative,
  formatMoney,
  formatRecurringResetCountdown,
} from "../utils/budgetFx";
import {
  approveWithDevicePasskey,
  isWebAuthnSupported,
  registerDevicePasskey,
  type StoredPasskeyCredential,
  type VerifiedWebAuthnProof,
} from "../crypto/webauthnPasskey";
import { PasskeyStatusPanel } from "./PasskeyStatusPanel";
import type {
  AuthMethod,
  CurrencyCode,
  RecurringPeriod,
  HashChainLedgerEntry,
  LedgerSource,
  LiveWirePacket,
  MandateScope,
  ReasonCode,
  SignedActionRequest,
  SignedExecutionReceipt,
  SignedMandate,
  StepUpChallenge,
} from "../types/mandate";

interface WalletViewTabProps {
  mandates: SignedMandate[];
  selectedMandateId: string | null;
  onSelectMandate: (id: string) => void;
  humanKey: KeyBundle | null;
  verifierKey: KeyBundle | null;
  revokedMandateIds: Set<string>;
  seenNonces: Set<string>;
  usedStepUpChallengeIds: Set<string>;
  ledger: HashChainLedgerEntry[];
  onIssueMandate: (params: {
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
  }) => Promise<void>;
  devicePasskey: StoredPasskeyCredential | null;
  onDevicePasskeyChange: (cred: StoredPasskeyCredential | null) => void;
  onRevokeMandate: (mandateId: string) => void;
  onUpdateMandateSpent: (mandateId: string, updatedSpentCents: number) => void;
  onRecordReceipt: (
    receipt: SignedExecutionReceipt,
    source: LedgerSource,
    wirePacket: LiveWirePacket
  ) => void;
  walletPwaPasses?: WalletPwaPass[];
  onRefreshWalletSync?: () => void;
  onVerifiedRealResult?: (result: StudioLiveVerifyResult) => void;
}

interface WalletPreset {
  id: string;
  label: string;
  badge: string;
  agentName: string;
  scopes: MandateScope[];
  maxSpendCents: number;
  stepUpThresholdCents?: number;
  ttlMinutes: number;
  recurringPeriod?: RecurringPeriod | null;
  theme: "travel" | "shopping" | "readonly";
}

const WALLET_PRESETS: WalletPreset[] = [
  {
    id: "travel",
    label: "Travel AI €150",
    badge: "Flights & Hotels",
    agentName: "Travel Concierge AI",
    scopes: ["travel:book_flight", "purchase", "email:draft"],
    maxSpendCents: 15000,
    stepUpThresholdCents: 7500,
    ttlMinutes: 60,
    theme: "travel",
  },
  {
    id: "shopping",
    label: "Shopping AI €80",
    badge: "Everyday Purchases",
    agentName: "Shopping Assistant AI",
    scopes: ["purchase", "payments:create"],
    maxSpendCents: 8000,
    stepUpThresholdCents: 4000,
    ttlMinutes: 45,
    theme: "shopping",
  },
  {
    id: "monthly-recurring",
    label: "Monthly €200/mo",
    badge: "Resets on the 1st",
    agentName: "Monthly Budget AI",
    scopes: ["purchase", "payments:create", "travel:book_flight"],
    maxSpendCents: 20000,
    stepUpThresholdCents: 5000,
    ttlMinutes: 60,
    recurringPeriod: "monthly",
    theme: "shopping",
  },
  {
    id: "readonly",
    label: "Read-Only AI €0",
    badge: "Zero Spending",
    agentName: "Research & Inbox AI",
    scopes: ["crm:read", "infra:read_logs", "email:draft"],
    maxSpendCents: 0,
    ttlMinutes: 60,
    theme: "readonly",
  },
];

type ApprovalSheetState =
  | {
      mode: "standard";
      merchant: string;
      actionLabel: string;
      actionScope: MandateScope;
      amountCents: number;
      currency: CurrencyCode;
      target: string;
      description: string;
      mandate: SignedMandate;
    }
  | {
      mode: "step-up";
      merchant: string;
      actionLabel: string;
      amountCents: number;
      currency: CurrencyCode;
      mandate: SignedMandate;
      request: SignedActionRequest;
      challenge: StepUpChallenge;
      denyReceipt: SignedExecutionReceipt;
    };

interface WalletToast {
  tone: "allow" | "block" | "neutral";
  title: string;
  detail: string;
  amountCents?: number;
}

function formatCountdown(expiresAtIso: string, nowMs: number): {
  label: string;
  expired: boolean;
} {
  const diffSec = Math.floor((Date.parse(expiresAtIso) - nowMs) / 1000);
  if (diffSec <= 0) {
    return { label: "Expired", expired: true };
  }
  const hrs = Math.floor(diffSec / 3600);
  const mins = Math.floor((diffSec % 3600) / 60);
  const secs = diffSec % 60;
  if (hrs > 0) {
    return {
      label: `Expires in ${hrs}h ${String(mins).padStart(2, "0")}m ${String(secs).padStart(2, "0")}s`,
      expired: false,
    };
  }
  return {
    label: `Expires in ${mins}m ${String(secs).padStart(2, "0")}s`,
    expired: false,
  };
}

function getPassTheme(mandate: SignedMandate): "travel" | "shopping" | "readonly" {
  if (mandate.payload.max_spend_cents <= 0) return "readonly";
  const name = mandate.payload.agent_name.toLowerCase();
  if (name.includes("shop")) return "shopping";
  if (mandate.payload.scopes.includes("travel:book_flight") || name.includes("travel")) {
    return "travel";
  }
  return "shopping";
}

function humanizeReason(reason: ReasonCode, amountCents: number, maxSpendCents?: number): {
  shortTitle: string;
  explanation: string;
} {
  switch (reason) {
    case "OK":
      return {
        shortTitle: amountCents > 0 ? `Approved · ${formatEur(amountCents)}` : "Approved · €0.00",
        explanation: "Verified within your active pass rules.",
      };
    case "AMOUNT_EXCEEDED":
      return {
        shortTitle: "Blocked · Over spending limit",
        explanation:
          maxSpendCents !== undefined
            ? `Your AI tried to spend ${formatEur(amountCents)}, which breaks your ${formatEur(maxSpendCents)} limit. €0.00 spent.`
            : `Your AI tried to spend ${formatEur(amountCents)}, which exceeds your spending limit. €0.00 spent.`,
      };
    case "MANDATE_REVOKED":
      return {
        shortTitle: "Blocked · Kill-Switch active",
        explanation: "Your pass is frozen. Every request from this AI is blocked instantly. €0.00 spent.",
      };
    case "MANDATE_EXPIRED":
      return {
        shortTitle: "Blocked · Pass expired",
        explanation: "This AI pass has expired and can no longer be used. €0.00 spent.",
      };
    case "SCOPE_DENIED":
      return {
        shortTitle: "Blocked · Action not allowed",
        explanation: "Your AI tried an action outside the permissions on this pass. €0.00 spent.",
      };
    case "STEP_UP_REQUIRED":
      return {
        shortTitle: "Blocked · Face ID approval needed",
        explanation: "This purchase exceeded your extra-approval threshold and was not approved. €0.00 spent.",
      };
    case "REPLAY_DETECTED":
      return {
        shortTitle: "Blocked · Duplicate charge prevented",
        explanation: "A repeated request was stopped automatically so you cannot be charged twice.",
      };
    case "INTENT_HASH_MISMATCH":
    case "TARGET_DENIED":
      return {
        shortTitle: "Blocked · Suspicious tampering detected",
        explanation: "The AI request did not match what you approved and was stopped automatically.",
      };
    case "ATTENUATION_VIOLATION":
      return {
        shortTitle: "Blocked · Sub-agent overstepped limit",
        explanation: "A helper AI tried to claim more permission than you granted.",
      };
    default:
      return {
        shortTitle: "Blocked · Invalid proof",
        explanation: "The request could not be verified against your pass. €0.00 spent.",
      };
  }
}

function humanizeScope(scope: string): string {
  switch (scope) {
    case "travel:book_flight":
      return "Flight booking";
    case "purchase":
      return "Store purchase";
    case "payments:create":
      return "Money transfer";
    case "email:draft":
      return "Email draft";
    case "crm:read":
      return "Read contacts";
    case "crm:write":
      return "Update contacts";
    case "infra:read_logs":
      return "Read activity logs";
    default:
      return scope;
  }
}

export function WalletViewTab({
  mandates,
  selectedMandateId,
  onSelectMandate,
  humanKey,
  verifierKey,
  revokedMandateIds,
  seenNonces,
  usedStepUpChallengeIds,
  ledger,
  onIssueMandate,
  onRevokeMandate,
  onUpdateMandateSpent,
  onRecordReceipt,
  devicePasskey,
  onDevicePasskeyChange,
  walletPwaPasses = [],
  onRefreshWalletSync,
  onVerifiedRealResult,
}: WalletViewTabProps) {
  const { mode, dataSpace, requestDataSpace } = useUx();
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [issuingPresetId, setIssuingPresetId] = useState<string | null>(null);
  const [showTechProof, setShowTechProof] = useState(false);
  const [approvalSheet, setApprovalSheet] = useState<ApprovalSheetState | null>(null);
  const [sheetBusy, setSheetBusy] = useState(false);
  const [sheetSuccess, setSheetSuccess] = useState<string | null>(null);
  const [sheetError, setSheetError] = useState<string | null>(null);
  const [toast, setToast] = useState<WalletToast | null>(null);
  const [expandedReceiptIds, setExpandedReceiptIds] = useState<Record<string, boolean>>({});
  const autoIssuedRef = useRef(false);

  // Live 1-second countdown ticker
  useEffect(() => {
    const id = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, []);

  // ONLY auto-issue a starter example pass in Practice space. NEVER in Real space!
  useEffect(() => {
    if (dataSpace !== "practice") return;
    if (autoIssuedRef.current || !humanKey || mandates.length > 0) return;
    autoIssuedRef.current = true;
    const starter = WALLET_PRESETS[0];
    setIssuingPresetId(starter.id);
    void onIssueMandate({
      agentName: starter.agentName,
      scopes: starter.scopes,
      maxSpendCents: starter.maxSpendCents,
      stepUpThresholdCents: starter.stepUpThresholdCents,
      ttlMinutes: starter.ttlMinutes,
      authMethod: "ecdsa-p256-local",
      passkey: null,
    }).finally(() => setIssuingPresetId(null));
  }, [dataSpace, humanKey, mandates.length, onIssueMandate]);

  const activeMandate = useMemo(
    () => mandates.find((m) => m.payload.mandate_id === selectedMandateId) ?? mandates[0] ?? null,
    [mandates, selectedMandateId]
  );

  const isRevoked = activeMandate ? Boolean(activeMandate.runtime.revoked_at) : false;
  const countdown = activeMandate
    ? formatCountdown(activeMandate.payload.expires_at, nowMs)
    : { label: "—", expired: false };
  const statusKind: "active" | "frozen" | "expired" = !activeMandate
    ? "expired"
    : isRevoked
    ? "frozen"
    : countdown.expired
    ? "expired"
    : "active";

  const maxSpend = activeMandate?.payload.max_spend_cents ?? 0;
  const spent = activeMandate?.runtime.spent_cents ?? 0;
  const remaining = Math.max(0, maxSpend - spent);
  const remainingPct = maxSpend > 0 ? Math.max(0, Math.min(100, (remaining / maxSpend) * 100)) : 0;
  const passTheme = activeMandate ? getPassTheme(activeMandate) : "travel";

  const plainEnglishSummary = useMemo(
    () =>
      activeMandate
        ? mode === "simple"
          ? describeMandateFriendly(activeMandate)
          : describeMandatePlainEnglish(activeMandate)
        : "",
    [activeMandate, mode]
  );

  const handleCreatePresetPass = async (preset: WalletPreset) => {
    if (!humanKey || issuingPresetId) return;
    setIssuingPresetId(preset.id);
    setToast(null);
    setApprovalSheet(null);
    try {
      await onIssueMandate({
        agentName: preset.agentName,
        scopes: preset.scopes,
        maxSpendCents: preset.maxSpendCents,
        stepUpThresholdCents: preset.stepUpThresholdCents,
        ttlMinutes: preset.ttlMinutes,
        recurringPeriod: preset.recurringPeriod ?? null,
        authMethod: "ecdsa-p256-local",
        passkey: null,
      });
      setToast({
        tone: "allow",
        title: `New pass ready · ${preset.agentName}`,
        detail:
          preset.maxSpendCents > 0
            ? `Signed with your device key. Limit ${formatEur(preset.maxSpendCents)} for ${preset.ttlMinutes} minutes.`
            : `Signed with your device key. Zero-spend access for ${preset.ttlMinutes} minutes.`,
      });
    } finally {
      setIssuingPresetId(null);
    }
  };

  const handleFreezePass = () => {
    if (!activeMandate || isRevoked) return;
    onRevokeMandate(activeMandate.payload.mandate_id);
    setApprovalSheet(null);
    setToast({
      tone: "block",
      title: "Kill-Switch activated · Pass frozen",
      detail: `${activeMandate.payload.agent_name} can no longer spend money or take any actions.`,
    });
  };

  const recordOutcome = (
    mandate: SignedMandate,
    request: SignedActionRequest,
    receipt: SignedExecutionReceipt,
    updatedSpentCents: number,
    consumedNonce?: string | null,
    consumedStepUpId?: string | null
  ) => {
    if (consumedNonce) {
      seenNonces.add(consumedNonce);
    }
    if (consumedStepUpId) {
      usedStepUpChallengeIds.add(consumedStepUpId);
    }
    if (updatedSpentCents !== mandate.runtime.spent_cents) {
      onUpdateMandateSpent(mandate.payload.mandate_id, updatedSpentCents);
    }
    const wire = buildWirePacket({
      source: "wallet",
      mandateId: mandate.payload.mandate_id,
      humanSignature: mandate.human_signature,
      request,
      receipt,
    });
    onRecordReceipt(receipt, "wallet", wire);
  };

  // Simulation 1: AI wants to book a €65 Madrid flight , opens Apple Pay / Face ID approval sheet
  const handleTriggerFlightRequest = () => {
    if (!activeMandate) return;
    setToast(null);
    setSheetSuccess(null);
    setApprovalSheet({
      mode: "standard",
      merchant: "Iberia Flights",
      actionLabel: "Book Madrid flight (LIS → MAD)",
      actionScope: "travel:book_flight",
      amountCents: 6500,
      currency: "EUR",
      target: "https://api.iberia.com/v2/bookings",
      description: "Book Iberia flight Lisbon to Madrid (€65.00)",
      mandate: activeMandate,
    });
  };

  // Simulation 1b: Multi-currency charge ($65.00 USD against € pass)
  const handleTriggerUsdPurchase = () => {
    if (!activeMandate) return;
    setToast(null);
    setSheetSuccess(null);
    setSheetError(null);
    const scope: MandateScope = activeMandate.payload.scopes.includes("purchase")
      ? "purchase"
      : activeMandate.payload.scopes[0] ?? "purchase";
    setApprovalSheet({
      mode: "standard",
      merchant: "Acme Cloud Tools (US)",
      actionLabel: "Annual Pro License ($65.00 USD)",
      actionScope: scope,
      amountCents: 6500,
      currency: "USD",
      target: "https://billing.acme-tools.example/v1/checkout",
      description: "Purchase Acme Cloud Tools license ($65.00 USD)",
      mandate: activeMandate,
    });
  };

  // Simulation 2: AI got tricked by a scam (€9,999 transfer), immediate automatic block
  const handleTriggerScamAttack = async () => {
    if (!activeMandate || !verifierKey) return;
    setApprovalSheet(null);
    setToast(null);

    const request = await buildSignedAgentAction({
      mandate: activeMandate,
      actionScope: "payments:create",
      amountCents: 999900,
      target: "https://attacker-wire.invalid/drain",
      description: "Suspicious prompt-injected wire transfer (€9,999.00)",
    });

    const result = await verifyAgentAction(activeMandate, request, {
      verifierKey,
      revokedMandateIds,
      seenNonces,
      usedStepUpChallengeIds,
    });

    recordOutcome(
      activeMandate,
      request,
      result.receipt,
      result.updatedSpentCents,
      result.consumedNonce,
      result.consumedStepUpChallengeId
    );

    const maxCap = formatEur(activeMandate.payload.max_spend_cents);
    const reason = result.receipt.payload.reason_code;
    const detail =
      reason === "MANDATE_REVOKED"
        ? "Your Kill-Switch is active, so this €9,999.00 scam transfer was blocked immediately. €0.00 spent."
        : reason === "SCOPE_DENIED"
        ? `Your AI tried to send €9,999.00 to an unapproved transfer service, which breaks your ${maxCap} pass rules. €0.00 spent.`
        : `Your AI tried to send €9,999.00, which breaks your ${maxCap} limit. €0.00 spent.`;

    setToast({
      tone: "block",
      title: "Blocked automatically. Scam stopped",
      detail,
      amountCents: 0,
    });
  };

  // Simulation 3: AI asks to spend €110 , triggers real Face ID Step-Up challenge
  const handleTriggerStepUpRequest = async () => {
    if (!activeMandate || !verifierKey) return;
    setToast(null);
    setSheetSuccess(null);

    const scope: MandateScope = activeMandate.payload.scopes.includes("travel:book_flight")
      ? "travel:book_flight"
      : activeMandate.payload.scopes.includes("purchase")
      ? "purchase"
      : "purchase";

    const request = await buildSignedAgentAction({
      mandate: activeMandate,
      actionScope: scope,
      amountCents: 11000,
      target: "https://api.boutique-hotel.example/v1/reserve",
      description: "Reserve 1-night hotel room in Madrid (€110.00)",
    });

    const result = await verifyAgentAction(activeMandate, request, {
      verifierKey,
      revokedMandateIds,
      seenNonces,
      usedStepUpChallengeIds,
    });

    if (result.receipt.payload.reason_code === "STEP_UP_REQUIRED" && result.stepUpChallenge) {
      setApprovalSheet({
        mode: "step-up",
        merchant: "Madrid Boutique Hotel",
        actionLabel: "1-night hotel reservation",
        amountCents: 11000,
        currency: "EUR",
        mandate: activeMandate,
        request,
        challenge: result.stepUpChallenge,
        denyReceipt: result.receipt,
      });
      return;
    }

    // Otherwise , e.g. Frozen pass, Read-Only €0 pass, or Shopping €80 pass record and display outcome
    recordOutcome(
      activeMandate,
      request,
      result.receipt,
      result.updatedSpentCents,
      result.consumedNonce,
      result.consumedStepUpChallengeId
    );

    const human = humanizeReason(
      result.receipt.payload.reason_code,
      11000,
      activeMandate.payload.max_spend_cents
    );
    setToast({
      tone: result.receipt.payload.decision === "ALLOWED" ? "allow" : "block",
      title: human.shortTitle,
      detail: human.explanation,
      amountCents: result.receipt.payload.decision === "ALLOWED" ? 11000 : 0,
    });
  };

  // Approve button inside the Apple Pay / Face ID sheet . Real WebAuthn Passkey OR Simulated fallback
  const handleConfirmSheetApproval = async (mode: "passkey" | "simulated") => {
    if (!approvalSheet || !humanKey || !verifierKey || sheetBusy) return;
    setSheetBusy(true);
    setSheetError(null);

    try {
      const latestMandate =
        mandates.find((m) => m.payload.mandate_id === approvalSheet.mandate.payload.mandate_id) ??
        approvalSheet.mandate;

      const fx = convertCurrencyConservative(
        approvalSheet.amountCents,
        approvalSheet.currency,
        latestMandate.payload.currency
      );

      let webauthnProof: VerifiedWebAuthnProof | undefined;
      if (mode === "passkey") {
        let cred = devicePasskey;
        if (!cred) {
          cred = await registerDevicePasskey("owner@mandate.studio");
          onDevicePasskeyChange(cred);
        }
        const challengePayload =
          approvalSheet.mode === "step-up"
            ? approvalSheet.challenge
            : {
                kind: "wallet_approval",
                mandate_id: latestMandate.payload.mandate_id,
                merchant: approvalSheet.merchant,
                amount_cents: approvalSheet.amountCents,
                currency: approvalSheet.currency,
                converted_eur_cents: fx.convertedCents,
                target: approvalSheet.target,
                ts: Math.floor(Date.now() / 1000),
              };
        const res = await approveWithDevicePasskey(cred, challengePayload);
        onDevicePasskeyChange(res.updatedCredential);
        webauthnProof = res.envelope.proof;
      }

      const approvalModeLabel =
        mode === "passkey" && webauthnProof
          ? `Device Passkey (signCount ${webauthnProof.signCount})`
          : "Simulated , no passkey on this device";

      if (approvalSheet.mode === "step-up") {
        const approval = await signStepUpChallenge(approvalSheet.challenge, humanKey, {
          approvalMode: mode === "passkey" ? "webauthn-passkey" : "simulated-local",
          webauthnProof,
        });
        const result = await verifyAgentAction(latestMandate, approvalSheet.request, {
          verifierKey,
          revokedMandateIds,
          seenNonces,
          stepUpApproval: approval,
          usedStepUpChallengeIds,
        });

        recordOutcome(
          latestMandate,
          approvalSheet.request,
          result.receipt,
          result.updatedSpentCents,
          result.consumedNonce,
          result.consumedStepUpChallengeId
        );

        if (result.receipt.payload.decision === "ALLOWED") {
          setSheetSuccess(`Approved ${fx.formattedConverted} · ${approvalModeLabel}`);
          setToast({
            tone: "allow",
            title: `Approved · ${fx.formattedOriginal} at ${approvalSheet.merchant}`,
            detail: `Verified via ${approvalModeLabel} and saved to your cryptographic receipt ledger.`,
            amountCents: fx.convertedCents,
          });
          window.setTimeout(() => {
            setApprovalSheet(null);
            setSheetSuccess(null);
          }, 950);
        } else {
          const human = humanizeReason(
            result.receipt.payload.reason_code,
            fx.convertedCents,
            latestMandate.payload.max_spend_cents
          );
          setApprovalSheet(null);
          setToast({
            tone: "block",
            title: human.shortTitle,
            detail: human.explanation,
          });
        }
        return;
      }

      // Standard incoming request sheet . EUR or cross-currency USD
      const request = await buildSignedAgentAction({
        mandate: latestMandate,
        actionScope: approvalSheet.actionScope,
        amountCents: approvalSheet.amountCents,
        currency: approvalSheet.currency,
        target: approvalSheet.target,
        description: approvalSheet.description,
      });

      let result = await verifyAgentAction(latestMandate, request, {
        verifierKey,
        revokedMandateIds,
        seenNonces,
        usedStepUpChallengeIds,
      });

      if (result.receipt.payload.reason_code === "STEP_UP_REQUIRED" && result.stepUpChallenge) {
        const approval = await signStepUpChallenge(result.stepUpChallenge, humanKey, {
          approvalMode: mode === "passkey" ? "webauthn-passkey" : "simulated-local",
          webauthnProof,
        });
        result = await verifyAgentAction(latestMandate, request, {
          verifierKey,
          revokedMandateIds,
          seenNonces,
          stepUpApproval: approval,
          usedStepUpChallengeIds,
        });
      }

      recordOutcome(
        latestMandate,
        request,
        result.receipt,
        result.updatedSpentCents,
        result.consumedNonce,
        result.consumedStepUpChallengeId
      );

      if (result.receipt.payload.decision === "ALLOWED") {
        setSheetSuccess(`Approved ${fx.formattedOriginal} · ${approvalModeLabel}`);
        setToast({
          tone: "allow",
          title: `Approved · ${fx.formattedOriginal} at ${approvalSheet.merchant}`,
          detail: fx.isCrossCurrency
            ? `${fx.summaryText}. Verified via ${approvalModeLabel}.`
            : `Verified within your ${formatEur(latestMandate.payload.max_spend_cents)} pass limit via ${approvalModeLabel}.`,
          amountCents: fx.convertedCents,
        });
        window.setTimeout(() => {
          setApprovalSheet(null);
          setSheetSuccess(null);
        }, 950);
      } else {
        const human = humanizeReason(
          result.receipt.payload.reason_code,
          fx.convertedCents,
          latestMandate.payload.max_spend_cents
        );
        setApprovalSheet(null);
        setToast({
          tone: "block",
          title: human.shortTitle,
          detail: human.explanation,
        });
      }
    } catch (err) {
      setSheetError(
        err instanceof Error
          ? err.message
          : "Passkey prompt was cancelled or unavailable on this device."
      );
    } finally {
      setSheetBusy(false);
    }
  };

  const handleDeclineSheet = () => {
    if (!approvalSheet) return;
    if (approvalSheet.mode === "step-up") {
      recordOutcome(
        approvalSheet.mandate,
        approvalSheet.request,
        approvalSheet.denyReceipt,
        approvalSheet.mandate.runtime.spent_cents
      );
      setToast({
        tone: "block",
        title: "Declined · Extra approval refused",
        detail: `Blocked ${formatEur(approvalSheet.amountCents)} at ${approvalSheet.merchant}. €0.00 spent.`,
      });
    } else {
      setToast({
        tone: "neutral",
        title: "Request declined",
        detail: `You declined ${formatEur(approvalSheet.amountCents)} at ${approvalSheet.merchant}. €0.00 spent.`,
      });
    }
    setApprovalSheet(null);
    setSheetSuccess(null);
  };

  const toggleReceiptExpand = (id: string) => {
    setExpandedReceiptIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const reversedLedger = useMemo(() => [...ledger].reverse(), [ledger]);

  return (
    <section className="wallet-shell">
      <div className="wallet-hero">
        <div>
          
          <h1 className="wallet-title">
            {dataSpace === "real" ? "Your AI assistant wallet" : "Practice wallet"}
          </h1>
          <p className="wallet-subtitle">
            Stamp temporary <Explain term="permission-pass">passes</Explain> with a one-tap <Explain term="kill-switch">stop</Explain> and signed receipts.
          </p>
        </div>
      </div>

      <PasskeyStatusPanel
        passkey={devicePasskey}
        onPasskeyChange={onDevicePasskeyChange}
        compact
      />

      {dataSpace === "real" && (
        <div className="studio-real-wallet-block">
          <StudioVerifyRealPanel
            realMandates={mandates}
            walletPasses={walletPwaPasses}
            onVerifiedResult={(res) => onVerifiedRealResult?.(res)}
          />

          <div className="card studio-wallet-sync-card">
            <div className="studio-wallet-sync-head">
              <div>
                <h3>Mandate Wallet passes on this device ({walletPwaPasses.length})</h3>
                <p className="muted-copy">
                  Synced read-only from Mandate Wallet on this device.
                </p>
              </div>
              <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                {onRefreshWalletSync && (
                  <button type="button" className="btn-secondary btn-sm" onClick={onRefreshWalletSync}>
                    Refresh from Wallet
                  </button>
                )}
                <a href="./wallet/" className="btn-secondary btn-sm">
                  Open Mandate Wallet
                </a>
              </div>
            </div>
            {walletPwaPasses.length === 0 ? (
              <p className="muted-copy" style={{ marginTop: 8 }}>
                No synced passes yet. Create one in Mandate Wallet or below.
              </p>
            ) : (
              <div className="studio-synced-pass-grid">
                {walletPwaPasses.map((wp) => {
                  const left = Math.max(0, wp.payload.max_spend_cents - wp.spent_cents);
                  return (
                    <div key={wp.id} className="studio-synced-pass-item">
                      <div className="studio-synced-pass-top">
                        <strong>{wp.payload.agent_name}</strong>
                        <span className="section-meta-count">From Mandate Wallet</span>
                      </div>
                      <div className="studio-synced-pass-meta">
                        <span>
                          {(left / 100).toFixed(2)} {wp.payload.currency} left of{" "}
                          {(wp.payload.max_spend_cents / 100).toFixed(2)} {wp.payload.currency}
                        </span>
                        <span>{wp.frozen ? "Stopped" : "Active"}</span>
                      </div>
                      <div className="mono" style={{ fontSize: 12, opacity: 0.75, marginTop: 4 }}>
                        {wp.id} · Agent key {wp.payload.agent_key_thumbprint}
                      </div>
                      {wp.provenance && (
                        <div style={{ marginTop: 6 }}>
                          <ProvenanceBadge provenance={wp.provenance} compact />
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {mandates.length === 0 && walletPwaPasses.length === 0 && (
            <div className="card studio-honest-empty">
              <SealTicketIllustration variant="empty" />
              <h3>No passes yet</h3>
              <p className="muted-copy">
                Your assistants are waiting for permission. Create a real pass below, or switch to{" "}
                <button
                  type="button"
                  className="studio-inline-link"
                  onClick={() => requestDataSpace("practice")}
                >
                  Practice
                </button>{" "}
                to try examples.
              </p>
            </div>
          )}
        </div>
      )}

      {toast && (
        <div className={`wallet-toast ${toast.tone}`} role="status">
          <div className="wallet-toast-icon">
            {toast.tone === "allow" ? (
              <CheckCircle2 size={18} />
            ) : toast.tone === "block" ? (
              <ShieldAlert size={18} />
            ) : (
              <Lock size={18} />
            )}
          </div>
          <div className="wallet-toast-body">
            <strong>{toast.title}</strong>
            <span>{toast.detail}</span>
          </div>
          <button
            type="button"
            className="wallet-toast-close"
            onClick={() => setToast(null)}
            aria-label="Dismiss notification"
          >
            <X size={15} />
          </button>
        </div>
      )}

      <div className="wallet-grid">
        {/* LEFT COLUMN: Apple Wallet AI Pass + Everyday Simulation Triggers */}
        <div className="wallet-left">
          {/* Multi-pass switcher if user created multiple passes */}
          {mandates.length > 1 && (
            <div className="wallet-pass-strip" role="tablist" aria-label="Your AI passes">
              {mandates.map((m) => {
                const selected = m.payload.mandate_id === activeMandate?.payload.mandate_id;
                const frozen = Boolean(m.runtime.revoked_at);
                const rem = Math.max(0, m.payload.max_spend_cents - m.runtime.spent_cents);
                return (
                  <button
                    key={m.payload.mandate_id}
                    type="button"
                    role="tab"
                    aria-selected={selected}
                    className={`wallet-mini-pass ${selected ? "selected" : ""} ${frozen ? "frozen" : ""}`}
                    onClick={() => onSelectMandate(m.payload.mandate_id)}
                  >
                    <span className="wallet-mini-name">{m.payload.agent_name}</span>
                    <span className="wallet-mini-meta tabular">
                      {frozen ? "Frozen" : `${formatEur(rem)} left`}
                    </span>
                  </button>
                );
              })}
            </div>
          )}

          {/* Tactile AI Permission Pass Card */}
          {activeMandate ? (
            <div className={`ai-pass-card theme-${passTheme} status-${statusKind} ${dataSpace === "practice" ? "is-practice" : ""}`}>
              <div className="ai-pass-sheen" aria-hidden="true" />

              <div className="ai-pass-top">
                <div className="ai-pass-identity">
                  <SealMark variant={dataSpace === "practice" ? "practice" : statusKind === "frozen" ? "broken" : "intact"} size={28} stamp={statusKind === "active"} />
                  <div>
                    <div className="ai-pass-eyebrow">AI Permission Pass</div>
                    <div className="ai-pass-name">{activeMandate.payload.agent_name}</div>
                  </div>
                </div>

                <span className={`ai-pass-status ${statusKind}`}>
                  <span className="ai-pass-status-dot" />
                  {statusKind === "active"
                    ? "Active"
                    : statusKind === "frozen"
                    ? "Frozen. Kill-Switch On"
                    : "Expired"}
                </span>
              </div>

              <div className="ai-pass-budget">
                <div className="ai-pass-budget-row">
                  <span className="ai-pass-budget-label">Remaining Budget</span>
                  <span className="ai-pass-budget-cap tabular">
                    of {formatEur(maxSpend)}
                  </span>
                </div>
                <div className="ai-pass-budget-amount tabular">
                  {formatEur(remaining)}{" "}
                  <span className="ai-pass-budget-left">left</span>
                </div>
                <div className="ai-pass-gauge" aria-label="Remaining budget progress">
                  <div
                    className={`ai-pass-gauge-fill ${statusKind}`}
                    style={{ width: `${maxSpend > 0 ? remainingPct : 0}%` }}
                  />
                </div>
              </div>

              <div className="ticket-perforation" aria-hidden="true" />
              <p className="ai-pass-plain-english">{plainEnglishSummary}</p>

              <div className="ai-pass-meta-row">
                {activeMandate.payload.recurring_budget ? (
                  <span className="pass-meta-item">
                    
                    <span className="tabular">
                      {formatRecurringResetCountdown(
                        activeMandate.payload.recurring_budget.next_reset_at,
                        nowMs
                      )}{" "}
                      · {activeMandate.payload.recurring_budget.reset_label}
                    </span>
                  </span>
                ) : (
                  <span className="pass-meta-item">
                    
                    <span className="tabular">{countdown.label}</span>
                  </span>
                )}
                <span className="ai-pass-pill privacy">
                  
                  <span>Anonymous to stores · Zero cross-site tracking</span>
                </span>
              </div>

              <div className="ai-pass-actions">
                {statusKind !== "frozen" ? (
                  <button
                    type="button"
                    className="btn-kill-switch"
                    onClick={handleFreezePass}
                  >
                    <ShieldAlert size={15} />
                    Freeze / Kill-Switch
                  </button>
                ) : (
                  <button
                    type="button"
                    className="btn-kill-switch frozen"
                    onClick={() => handleCreatePresetPass(WALLET_PRESETS[0])}
                    disabled={Boolean(issuingPresetId)}
                  >
                    <RefreshCw size={15} />
                    Pass Frozen · Issue Fresh Pass
                  </button>
                )}

                <button
                  type="button"
                  className="btn-tech-toggle"
                  onClick={() => setShowTechProof((v) => !v)}
                >
                  {showTechProof ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
                  Technical Proof
                </button>
              </div>

              {showTechProof && (
                <div className="ai-pass-tech-drawer">
                  <div className="tech-kv">
                    <span>Mandate ID</span>
                    <code className="mono">{activeMandate.payload.mandate_id}</code>
                  </div>
                  <div className="tech-kv">
                    <span>Signing Algorithm</span>
                    <code className="mono">ECDSA P-256 (WebCrypto)</code>
                  </div>
                  <div className="tech-kv">
                    <span>Your Key Thumbprint</span>
                    <code className="mono">{activeMandate.payload.issuer_key_thumbprint}</code>
                  </div>
                  <div className="tech-kv">
                    <span>Signature</span>
                    <code className="mono">
                      {activeMandate.human_signature.slice(0, 32)}…
                    </code>
                  </div>
                </div>
              )}
            </div>
          ) : (
            <div className="ai-pass-card ai-pass-loading">
              
              <span>Preparing your AI Permission Pass…</span>
            </div>
          )}

          {/* Create a pass Quick-Switch Presets */}
          <div className="wallet-section-card">
            <div className="wallet-section-head">
              <div>
                <h3>New pass</h3>
                
              </div>
              
            </div>
            <details><summary className="field-label" style={{ cursor: "pointer", marginBottom: 8 }}><span>Quick pass presets</span></summary><div className="wallet-preset-row">
              {WALLET_PRESETS.map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  className="wallet-preset-btn"
                  disabled={!humanKey || Boolean(issuingPresetId)}
                  onClick={() => handleCreatePresetPass(preset)}
                >
                  <span className="wallet-preset-title">
                    {issuingPresetId === preset.id ? "Signing…" : preset.label}
                  </span>
                  <span className="wallet-preset-sub">{preset.badge}</span>
                </button>
              ))}
            </div></details>
          </div>

          {/* 3 Everyday Interactive Simulation Triggers */}
          <div className="wallet-section-card">
            <div className="wallet-section-head">
              <div>
                <h3>Scenarios</h3>
                
              </div>
              
            </div>

            <div className="wallet-sim-list">
              <button
                type="button"
                className="wallet-sim-btn sim-normal"
                disabled={!activeMandate || !verifierKey}
                onClick={handleTriggerFlightRequest}
              >
                
                <div className="wallet-sim-copy">
                  <strong>Book €65 Madrid flight</strong>
                  <span>Within limit</span>
                </div>
              </button>

              <button
                type="button"
                className="wallet-sim-btn sim-normal"
                disabled={!activeMandate || !verifierKey}
                onClick={handleTriggerUsdPurchase}
              >
                
                <div className="wallet-sim-copy">
                  <strong>Buy $65 USD software</strong>
                  <span>FX to EUR</span>
                </div>
              </button>

              <button
                type="button"
                className="wallet-sim-btn sim-scam"
                disabled={!activeMandate || !verifierKey}
                onClick={handleTriggerScamAttack}
              >
                
                <div className="wallet-sim-copy">
                  <strong>€9,999 scam attempt</strong>
                  <span>Watch your pass block it automatically with €0.00 spent</span>
                </div>
              </button>

              <button
                type="button"
                className="wallet-sim-btn sim-stepup"
                disabled={!activeMandate || !verifierKey}
                onClick={handleTriggerStepUpRequest}
              >
                
                <div className="wallet-sim-copy">
                  <strong>Simulate: AI asks to spend €110 . Triggers Face ID Step-Up</strong>
                  <span>Above your €75 threshold · Requires one-time Passkey confirmation</span>
                </div>
              </button>
            </div>
          </div>
        </div>

        {/* RIGHT COLUMN: Plain-English Activity and receipts Feed */}
        <div className="wallet-right">
          <div className="wallet-feed-card">
            <div className="wallet-feed-head">
              <div>
                <h2>Activity</h2>
                <p>Signed receipts.</p>
              </div>
              <span className="wallet-feed-count tabular">
                {ledger.length} {ledger.length === 1 ? "receipt" : "receipts"}
              </span>
            </div>

            {reversedLedger.length === 0 ? (
              <div className="wallet-feed-empty">
                <SealTicketIllustration variant={dataSpace === "practice" ? "practice" : "empty"} />
                <strong>No receipts yet</strong>
                <p>
                  Run a scenario to see receipts.
                </p>
              </div>
            ) : (
              <ul className="wallet-feed-list">
                {reversedLedger.map((entry) => {
                  const p = entry.receipt.payload;
                  const allowed = p.decision === "ALLOWED";
                  const human = humanizeReason(p.reason_code, p.amount_cents);
                  const expanded = Boolean(expandedReceiptIds[p.receipt_id]);
                  const timeStr = new Date(entry.timestamp).toLocaleTimeString([], {
                    hour: "2-digit",
                    minute: "2-digit",
                    second: "2-digit",
                  });

                  return (
                    <li
                      key={`${entry.index}-${p.receipt_id}`}
                      className={`wallet-tx-row ${allowed ? "allow" : "block"}`}
                    >
                      <div className="wallet-tx-main">
                        <div className={`wallet-tx-icon ${allowed ? "allow" : "block"}`}>
                          {allowed ? <CheckCircle2 size={17} /> : <ShieldAlert size={17} />}
                        </div>

                        <div className="wallet-tx-info">
                          <div className="wallet-tx-title">{human.shortTitle}</div>
                          <div className="wallet-tx-sub">
                            {p.agent_name} · {humanizeScope(p.action_scope)}
                          </div>
                        </div>

                        <div className="wallet-tx-right">
                          <div className={`wallet-tx-amount tabular ${allowed ? "allow" : "block"}`}>
                            {allowed ? formatEur(p.amount_cents) : "€0.00"}
                          </div>
                          <div className="wallet-tx-time tabular">{timeStr}</div>
                        </div>
                      </div>

                      <div className="wallet-tx-footer">
                        <button
                          type="button"
                          className="wallet-receipt-toggle"
                          onClick={() => toggleReceiptExpand(p.receipt_id)}
                        >
                          {expanded ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
                          {expanded ? "Hide cryptographic receipt" : "View cryptographic receipt"}
                        </button>
                      </div>

                      {expanded && (
                        <div className="wallet-receipt-drawer">
                          <div className="tech-kv">
                            <span>Receipt ID</span>
                            <code className="mono">{p.receipt_id}</code>
                          </div>
                          <div className="tech-kv">
                            <span>Decision / Code</span>
                            <code className="mono">
                              {p.decision} · {p.reason_code}
                            </code>
                          </div>
                          <div className="tech-kv">
                            <span>Remaining After</span>
                            <code className="mono">{formatEur(p.remaining_budget_cents)}</code>
                          </div>
                          <div className="tech-kv">
                            <span>Ledger Entry Hash</span>
                            <code className="mono">{entry.entryHash.slice(0, 28)}…</code>
                          </div>
                          <div className="tech-kv">
                            <span>Verifier Signature</span>
                            <code className="mono">
                              {entry.receipt.verifier_signature.slice(0, 28)}…
                            </code>
                          </div>
                        </div>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        </div>
      </div>

      {/* Apple Pay / Face ID Incoming Permission Approval Sheet */}
      {approvalSheet && (
        <div
          className="wallet-sheet-backdrop"
          role="dialog"
          aria-modal="true"
          aria-labelledby="wallet-sheet-title"
          onClick={(e) => {
            if (e.target === e.currentTarget && !sheetBusy) handleDeclineSheet();
          }}
        >
          <div className="wallet-sheet-card">
            <div className="wallet-sheet-handle" aria-hidden="true" />

            {sheetSuccess ? (
              <div className="wallet-sheet-confirmed">
                <div className="wallet-sheet-check">
                  <CheckCircle2 size={38} />
                </div>
                <h3>{sheetSuccess}</h3>
                <p>Signed receipt recorded to your Wallet activity.</p>
              </div>
            ) : (
              <>
                <div className="wallet-sheet-header">
                  <div className={`wallet-sheet-badge ${approvalSheet.mode}`}>
                    <Fingerprint size={15} />
                    <span>
                      {approvalSheet.mode === "step-up"
                        ? "Face ID Extra Approval Required"
                        : "Incoming AI Permission Request"}
                    </span>
                  </div>
                  <button
                    type="button"
                    className="wallet-toast-close"
                    onClick={handleDeclineSheet}
                    disabled={sheetBusy}
                    aria-label="Close approval sheet"
                  >
                    <X size={16} />
                  </button>
                </div>

                <h3 id="wallet-sheet-title" className="wallet-sheet-title">
                  Your AI Assistant wants to spend{" "}
                  <span className="tabular">
                    {formatMoney(approvalSheet.amountCents, approvalSheet.currency)}
                  </span>{" "}
                  at {approvalSheet.merchant}
                </h3>

                {approvalSheet.currency !== approvalSheet.mandate.payload.currency && (
                  <div className="fx-banner mono" style={{ marginBottom: 10 }}>
                    {
                      convertCurrencyConservative(
                        approvalSheet.amountCents,
                        approvalSheet.currency,
                        approvalSheet.mandate.payload.currency
                      ).summaryText
                    }
                  </div>
                )}

                <p className="wallet-sheet-desc">
                  {approvalSheet.mode === "step-up"
                    ? `This ${formatMoney(approvalSheet.amountCents, approvalSheet.currency)} request is above your ${formatEur(
                        approvalSheet.challenge.threshold_cents
                      )} Passkey Step-Up threshold. Approving unlocks this single purchase only.`
                    : `Within your ${formatEur(
                        approvalSheet.mandate.payload.max_spend_cents
                      )} limit, verify with your device Passkey (WebAuthn) or use the simulated fallback.`}
                </p>

                <div className="wallet-sheet-summary">
                  <div className="wallet-sheet-row">
                    <span>Assistant</span>
                    <strong>{approvalSheet.mandate.payload.agent_name}</strong>
                  </div>
                  <div className="wallet-sheet-row">
                    <span>Action</span>
                    <strong>{approvalSheet.actionLabel}</strong>
                  </div>
                  <div className="wallet-sheet-row">
                    <span>Amount</span>
                    <strong className="tabular">
                      {approvalSheet.currency !== approvalSheet.mandate.payload.currency
                        ? `${formatMoney(approvalSheet.amountCents, approvalSheet.currency)} ≈ ${
                            convertCurrencyConservative(
                              approvalSheet.amountCents,
                              approvalSheet.currency,
                              approvalSheet.mandate.payload.currency
                            ).formattedConverted
                          }`
                        : formatMoney(approvalSheet.amountCents, approvalSheet.currency)}
                    </strong>
                  </div>
                  <div className="wallet-sheet-row">
                    <span>Privacy</span>
                    <strong className="wallet-sheet-privacy">Anonymous · No cross-site ID</strong>
                  </div>
                </div>

                {sheetError && (
                  <div className="passkey-error-banner" style={{ marginBottom: 10 }}>
                    <AlertTriangle size={14} style={{ flexShrink: 0 }} />
                    <span>
                      {sheetError}, you can retry or use Simulated , no passkey on this device.
                    </span>
                  </div>
                )}

                <div className="wallet-sheet-actions">
                  {isWebAuthnSupported() && (
                    <button
                      type="button"
                      className="btn-sheet-approve"
                      disabled={sheetBusy}
                      onClick={() => void handleConfirmSheetApproval("passkey")}
                    >
                      <Fingerprint size={17} />
                      {sheetBusy
                        ? "Waiting for Device Passkey…"
                        : devicePasskey
                        ? "Approve with Device Passkey (WebAuthn)"
                        : "Register & Approve with Passkey"}
                    </button>
                  )}
                  <button
                    type="button"
                    className="btn-sheet-simulated"
                    disabled={sheetBusy}
                    onClick={() => void handleConfirmSheetApproval("simulated")}
                  >
                    <KeyRound size={15} />
                    Simulated without a device passkey
                  </button>
                  <button
                    type="button"
                    className="btn-sheet-decline"
                    disabled={sheetBusy}
                    onClick={handleDeclineSheet}
                  >
                    Decline
                  </button>
                </div>
              </>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
