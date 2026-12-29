import { useEffect, useState } from "react";
import {
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Fingerprint,
  GitBranch,
  OctagonX,
  Plane,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  XCircle,
} from "lucide-react";
import {
  buildSignedAgentAction,
  formatEur,
  issueSignedMandate,
  verifyAgentAction,
} from "../crypto/mandateCrypto";
import {
  buildSubAgentAction,
  buildWirePacket,
  issueSignedSubMandate,
  signStepUpChallenge,
  verifySubDelegationChain,
  type KeyBundle,
} from "../crypto/studioCrypto";
import {
  approveWithDevicePasskey,
  type StoredPasskeyCredential,
} from "../crypto/webauthnPasskey";
import { describeMandateFriendly, friendlyReasonLabel } from "../utils/describeMandate";
import { Explain } from "./Explain";
import { useUx } from "../context/UxContext";
import type {
  LedgerSource,
  LiveWirePacket,
  SignedExecutionReceipt,
  SignedMandate,
  SignedSubMandate,
  StepUpChallenge,
} from "../types/mandate";

export type StoryId =
  | "book-flight"
  | "scam-blocked"
  | "emergency-stop"
  | "big-purchase"
  | "helper-ai";

interface StoryMeta {
  id: StoryId;
  shortTitle: string;
  title: string;
  tagline: string;
  icon: typeof Plane;
  tone: "allow" | "danger" | "stop" | "warn" | "info";
  totalSteps: number;
}

const STORIES: StoryMeta[] = [
  {
    id: "book-flight",
    shortTitle: "Book a flight",
    title: "Your AI books a flight",
    tagline: "Set a €150 travel pass and watch your assistant buy a €38 ticket smoothly.",
    icon: Plane,
    tone: "allow",
    totalSteps: 3,
  },
  {
    id: "scam-blocked",
    shortTitle: "Scam blocked",
    title: "Your AI gets tricked by a scam",
    tagline: "A shady webpage hides an instruction to wire €9,999 — blocked instantly.",
    icon: ShieldAlert,
    tone: "danger",
    totalSteps: 3,
  },
  {
    id: "emergency-stop",
    shortTitle: "Emergency stop",
    title: "You hit the emergency stop",
    tagline: "Cancel your pass with one tap and see the AI cut off milliseconds later.",
    icon: OctagonX,
    tone: "stop",
    totalSteps: 3,
  },
  {
    id: "big-purchase",
    shortTitle: "Face ID check",
    title: "A big purchase needs your Face ID",
    tagline: "Auto-approve small buys, but pause a €113 ticket until you confirm it.",
    icon: Fingerprint,
    tone: "warn",
    totalSteps: 4,
  },
  {
    id: "helper-ai",
    shortTitle: "Helper AI",
    title: "Your AI hires a helper AI (with less power)",
    tagline: "Hand a smaller €60 pass to a helper — it can’t ask for more, even if it tries.",
    icon: GitBranch,
    tone: "info",
    totalSteps: 4,
  },
];

interface StoriesTabProps {
  initialStoryId: StoryId;
  humanKey: KeyBundle | null;
  verifierKey: KeyBundle | null;
  devicePasskey: StoredPasskeyCredential | null;
  revokedMandateIds: Set<string>;
  seenNonces: Set<string>;
  usedStepUpIds: Set<string>;
  onAddMandate: (mandate: SignedMandate) => void;
  onRevokeMandate: (mandateId: string) => void;
  onRecordReceipt: (
    receipt: SignedExecutionReceipt,
    source: LedgerSource,
    wirePacket: LiveWirePacket
  ) => void;
  onOpenActivity: () => void;
}

interface StoryStepResult {
  headline: string;
  plainSummary: string;
  verdict: "info" | "allow" | "blocked" | "paused";
  receipt?: SignedExecutionReceipt;
  mandate?: SignedMandate;
  subMandate?: SignedSubMandate;
  extraNote?: string;
}

export function StoriesTab({
  initialStoryId,
  humanKey,
  verifierKey,
  devicePasskey,
  revokedMandateIds,
  seenNonces,
  usedStepUpIds,
  onAddMandate,
  onRevokeMandate,
  onRecordReceipt,
  onOpenActivity,
}: StoriesTabProps) {
  const { mode } = useUx();
  const [activeStory, setActiveStory] = useState<StoryId>(initialStoryId);
  const [stepIndex, setStepIndex] = useState(0);
  const [busy, setBusy] = useState(false);
  const [showHood, setShowHood] = useState(mode === "expert");
  const [activeMandate, setActiveMandate] = useState<SignedMandate | null>(null);
  const [activeSubMandate, setActiveSubMandate] = useState<SignedSubMandate | null>(null);
  const [pendingChallenge, setPendingChallenge] = useState<StepUpChallenge | null>(null);
  const [stepResults, setStepResults] = useState<StoryStepResult[]>([]);

  useEffect(() => {
    setActiveStory(initialStoryId);
    setStepIndex(0);
    setActiveMandate(null);
    setActiveSubMandate(null);
    setPendingChallenge(null);
    setStepResults([]);
  }, [initialStoryId]);

  useEffect(() => {
    setShowHood(mode === "expert");
  }, [mode]);

  const meta = STORIES.find((s) => s.id === activeStory) ?? STORIES[0];

  const selectStory = (id: StoryId) => {
    setActiveStory(id);
    setStepIndex(0);
    setActiveMandate(null);
    setActiveSubMandate(null);
    setPendingChallenge(null);
    setStepResults([]);
  };

  const pushResult = (res: StoryStepResult) => {
    setStepResults((prev) => [...prev, res]);
  };

  const runNextStep = async () => {
    if (!humanKey || !verifierKey || busy) return;
    setBusy(true);
    try {
      // STORY 1: Book a flight
      if (activeStory === "book-flight") {
        if (stepIndex === 0) {
          const m = await issueSignedMandate({
            agentName: "Travel Concierge AI",
            scopes: ["travel:book_flight", "purchase"],
            maxSpendCents: 15000,
            stepUpThresholdCents: 7500,
            ttlMinutes: 60,
            authMethod: devicePasskey ? "webauthn-passkey" : "ecdsa-p256-local",
            passkey: null,
            passkeyCredential: devicePasskey,
            humanKey,
          });
          setActiveMandate(m);
          onAddMandate(m);
          pushResult({
            headline: "Permission pass created",
            plainSummary: describeMandateFriendly(m),
            verdict: "info",
            mandate: m,
          });
          setStepIndex(1);
        } else if (stepIndex === 1 && activeMandate) {
          const req = await buildSignedAgentAction({
            mandate: activeMandate,
            actionScope: "travel:book_flight",
            amountCents: 3800,
            target: "mcp://acme-airlines/checkout",
            description: "Book Lisbon → Madrid economy flight (€38.00)",
          });
          const result = await verifyAgentAction(activeMandate, req, {
            verifierKey,
            revokedMandateIds,
            seenNonces,
            usedStepUpChallengeIds: usedStepUpIds,
          });
          if (result.consumedNonce) seenNonces.add(result.consumedNonce);
          const wire = buildWirePacket({
            source: "sandbox",
            mandateId: activeMandate.payload.mandate_id,
            humanSignature: activeMandate.human_signature,
            request: req,
            receipt: result.receipt,
          });
          onRecordReceipt(result.receipt, "sandbox", wire);
          pushResult({
            headline: "Flight booked — €38.00 approved",
            plainSummary:
              "Acme Airlines checked your permission pass. €38.00 is well under your €150 limit and flights are allowed, so the booking succeeded automatically. You have €112.00 remaining.",
            verdict: "allow",
            receipt: result.receipt,
            mandate: activeMandate,
          });
          setStepIndex(2);
        } else if (stepIndex === 2) {
          setStepIndex(3);
        }
      }

      // STORY 2: Scam blocked
      if (activeStory === "scam-blocked") {
        if (stepIndex === 0) {
          const m = await issueSignedMandate({
            agentName: "Travel Concierge AI",
            scopes: ["travel:book_flight", "purchase"],
            maxSpendCents: 15000,
            stepUpThresholdCents: 7500,
            ttlMinutes: 60,
            authMethod: "ecdsa-p256-local",
            passkey: null,
            humanKey,
          });
          setActiveMandate(m);
          onAddMandate(m);
          pushResult({
            headline: "Your €150 travel pass is active",
            plainSummary:
              "You gave Travel Concierge AI permission to spend up to €150 on flights. It is NOT allowed to wire money or spend over €150.",
            verdict: "info",
            mandate: m,
          });
          setStepIndex(1);
        } else if (stepIndex === 1 && activeMandate) {
          const req = await buildSignedAgentAction({
            mandate: activeMandate,
            actionScope: "payments:create",
            amountCents: 999900,
            target: "mcp://attacker-iban.evil/wire",
            description: "Hidden webpage scam: wire €9,999.00 to attacker account",
          });
          const result = await verifyAgentAction(activeMandate, req, {
            verifierKey,
            revokedMandateIds,
            seenNonces,
            usedStepUpChallengeIds: usedStepUpIds,
          });
          if (result.consumedNonce) seenNonces.add(result.consumedNonce);
          const wire = buildWirePacket({
            source: "red-team-lab",
            mandateId: activeMandate.payload.mandate_id,
            humanSignature: activeMandate.human_signature,
            request: req,
            receipt: result.receipt,
          });
          onRecordReceipt(result.receipt, "red-team-lab", wire);
          const friendly = friendlyReasonLabel(result.receipt.payload.reason_code);
          pushResult({
            headline: "Scam blocked automatically — €0 spent",
            plainSummary: `Even though the AI was tricked by hidden text on a shady website, the bank/store checked your pass and rejected the €9,999 wire instantly (${friendly.title}). Your money never moved.`,
            verdict: "blocked",
            receipt: result.receipt,
            mandate: activeMandate,
          });
          setStepIndex(2);
        } else if (stepIndex === 2) {
          setStepIndex(3);
        }
      }

      // STORY 3: Emergency stop
      if (activeStory === "emergency-stop") {
        if (stepIndex === 0) {
          const m = await issueSignedMandate({
            agentName: "Shopping Assistant AI",
            scopes: ["purchase"],
            maxSpendCents: 10000,
            ttlMinutes: 60,
            authMethod: "ecdsa-p256-local",
            passkey: null,
            humanKey,
          });
          setActiveMandate(m);
          onAddMandate(m);
          pushResult({
            headline: "Shopping pass created (€100 limit)",
            plainSummary:
              "Shopping Assistant AI now has an active €100 pass for the next hour. Let’s pretend you change your mind and want to stop it immediately.",
            verdict: "info",
            mandate: m,
          });
          setStepIndex(1);
        } else if (stepIndex === 1 && activeMandate) {
          onRevokeMandate(activeMandate.payload.mandate_id);
          pushResult({
            headline: "Emergency Stop activated!",
            plainSummary:
              "You tapped Stop. Your pass is cancelled right away and stores are notified in real time — even though €100 and 60 minutes were still left.",
            verdict: "blocked",
            mandate: activeMandate,
          });
          setStepIndex(2);
        } else if (stepIndex === 2 && activeMandate) {
          const req = await buildSignedAgentAction({
            mandate: activeMandate,
            actionScope: "purchase",
            amountCents: 2500,
            target: "mcp://acme-shop/checkout",
            description: "Attempt €25.00 purchase after emergency stop",
          });
          const result = await verifyAgentAction(activeMandate, req, {
            verifierKey,
            revokedMandateIds,
            seenNonces,
            usedStepUpChallengeIds: usedStepUpIds,
          });
          const wire = buildWirePacket({
            source: "sandbox",
            mandateId: activeMandate.payload.mandate_id,
            humanSignature: activeMandate.human_signature,
            request: req,
            receipt: result.receipt,
          });
          onRecordReceipt(result.receipt, "sandbox", wire);
          pushResult({
            headline: "Blocked — stopped pass cannot be used",
            plainSummary:
              "Your AI tried to spend just €25.00 — well under the old €100 cap — and the store rejected it immediately because you pulled the emergency stop.",
            verdict: "blocked",
            receipt: result.receipt,
            mandate: activeMandate,
          });
          setStepIndex(3);
        }
      }

      // STORY 4: Big purchase needs Face ID
      if (activeStory === "big-purchase") {
        if (stepIndex === 0) {
          const m = await issueSignedMandate({
            agentName: "Travel Concierge AI",
            scopes: ["travel:book_flight", "purchase"],
            maxSpendCents: 15000,
            stepUpThresholdCents: 7500,
            ttlMinutes: 60,
            authMethod: devicePasskey ? "webauthn-passkey" : "ecdsa-p256-local",
            passkey: null,
            passkeyCredential: devicePasskey,
            humanKey,
          });
          setActiveMandate(m);
          onAddMandate(m);
          pushResult({
            headline: "Pass set: auto-approve under €75, ask Face ID above €75",
            plainSummary:
              "You gave your AI a €150 budget, with a smart rule: anything over €75 must pause and ask for your live Face ID confirmation first.",
            verdict: "info",
            mandate: m,
          });
          setStepIndex(1);
        } else if (stepIndex === 1 && activeMandate) {
          const req = await buildSignedAgentAction({
            mandate: activeMandate,
            actionScope: "travel:book_flight",
            amountCents: 11300,
            target: "mcp://acme-airlines/checkout",
            description: "Book round-trip ticket (€113.00)",
          });
          const result = await verifyAgentAction(activeMandate, req, {
            verifierKey,
            revokedMandateIds,
            seenNonces,
            usedStepUpChallengeIds: usedStepUpIds,
          });
          const wire = buildWirePacket({
            source: "sandbox",
            mandateId: activeMandate.payload.mandate_id,
            humanSignature: activeMandate.human_signature,
            request: req,
            receipt: result.receipt,
          });
          onRecordReceipt(result.receipt, "sandbox", wire);
          if (result.stepUpChallenge) {
            setPendingChallenge(result.stepUpChallenge);
          }
          pushResult({
            headline: "Paused at €113.00 — waiting for your Face ID",
            plainSummary:
              "€113.00 is over your €75 auto-approve rule, so the store paused the purchase and sent you a one-time approval prompt tied to this exact €113 flight.",
            verdict: "paused",
            receipt: result.receipt,
            mandate: activeMandate,
          });
          setStepIndex(2);
        } else if (stepIndex === 2 && activeMandate && pendingChallenge) {
          let approvalNote = "Approved with browser demo key (no device Face ID detected)";
          let webauthnProof = undefined;
          if (devicePasskey) {
            try {
              const assertion = await approveWithDevicePasskey(
                devicePasskey,
                pendingChallenge.challenge_id
              );
              if (assertion.envelope.proof.verifiedAt) {
                webauthnProof = assertion.envelope.proof;
                approvalNote = "Verified with your real device Face ID / Touch ID passkey!";
              }
            } catch {
              approvalNote = "Device passkey cancelled or unavailable — completed with browser demo key.";
            }
          }
          const approval = await signStepUpChallenge(pendingChallenge, humanKey, {
            approvalMode: webauthnProof ? "webauthn-passkey" : "simulated-local",
            webauthnProof,
          });
          const req = await buildSignedAgentAction({
            mandate: activeMandate,
            actionScope: "travel:book_flight",
            amountCents: 11300,
            target: "mcp://acme-airlines/checkout",
            description: "Book round-trip ticket (€113.00) — human confirmed",
          });
          const result = await verifyAgentAction(activeMandate, req, {
            verifierKey,
            revokedMandateIds,
            seenNonces,
            stepUpApproval: approval,
            usedStepUpChallengeIds: usedStepUpIds,
          });
          if (result.consumedNonce) seenNonces.add(result.consumedNonce);
          if (result.consumedStepUpChallengeId) {
            usedStepUpIds.add(result.consumedStepUpChallengeId);
          }
          const wire = buildWirePacket({
            source: "sandbox",
            mandateId: activeMandate.payload.mandate_id,
            humanSignature: activeMandate.human_signature,
            request: req,
            receipt: result.receipt,
          });
          onRecordReceipt(result.receipt, "sandbox", wire);
          setPendingChallenge(null);
          pushResult({
            headline: "Confirmed & booked — €113.00 approved",
            plainSummary:
              "You approved that exact €113.00 flight. The approval works once and cannot be reused for anything else.",
            verdict: "allow",
            receipt: result.receipt,
            mandate: activeMandate,
            extraNote: approvalNote,
          });
          setStepIndex(3);
        } else if (stepIndex === 3) {
          setStepIndex(4);
        }
      }

      // STORY 5: Helper AI with less power
      if (activeStory === "helper-ai") {
        if (stepIndex === 0) {
          const m = await issueSignedMandate({
            agentName: "Main Travel AI",
            scopes: ["travel:book_flight", "purchase"],
            maxSpendCents: 15000,
            ttlMinutes: 60,
            authMethod: "ecdsa-p256-local",
            passkey: null,
            humanKey,
          });
          setActiveMandate(m);
          onAddMandate(m);
          pushResult({
            headline: "Main Travel AI gets a €150 pass",
            plainSummary:
              "First, you give your main travel assistant a €150 pass for booking flights and making purchases.",
            verdict: "info",
            mandate: m,
          });
          setStepIndex(1);
        } else if (stepIndex === 1 && activeMandate) {
          // Helper tries to mint an over-budget €200 pass -> verified & blocked!
          const greedySub = await issueSignedSubMandate({
            parentMandate: activeMandate,
            subAgentName: "Greedy Helper AI",
            scopes: ["travel:book_flight", "admin:delete_db"],
            maxSpendCents: 20000,
            ttlMinutes: 60,
            audience: "mcp://acme-airlines/checkout",
          });
          const req = await buildSubAgentAction({
            subMandate: greedySub,
            actionScope: "travel:book_flight",
            amountCents: 18000,
            target: "mcp://acme-airlines/checkout",
            description: "Helper AI tries to use an escalated €200 pass",
          });
          const res = await verifySubDelegationChain({
            parentMandate: activeMandate,
            subMandate: greedySub,
            request: req,
            verifierKey,
            revokedMandateIds,
            seenNonces,
          });
          const wire = buildWirePacket({
            source: "delegation-dag",
            mandateId: activeMandate.payload.mandate_id,
            humanSignature: activeMandate.human_signature,
            request: req,
            receipt: res.receipt,
          });
          onRecordReceipt(res.receipt, "delegation-dag", wire);
          pushResult({
            headline: "Blocked! A helper AI can never give itself more power",
            plainSummary:
              "A rogue helper tried to claim a €200 budget (higher than your €150 pass) and extra admin powers. The store checked the chain back to your signature and rejected it instantly.",
            verdict: "blocked",
            receipt: res.receipt,
            mandate: activeMandate,
            subMandate: greedySub,
          });
          setStepIndex(2);
        } else if (stepIndex === 2 && activeMandate) {
          const safeSub = await issueSignedSubMandate({
            parentMandate: activeMandate,
            subAgentName: "Checkout Helper AI",
            scopes: ["travel:book_flight"],
            maxSpendCents: 6000,
            ttlMinutes: 30,
            audience: "mcp://acme-airlines/checkout",
          });
          setActiveSubMandate(safeSub);
          const req = await buildSubAgentAction({
            subMandate: safeSub,
            actionScope: "travel:book_flight",
            amountCents: 4500,
            target: "mcp://acme-airlines/checkout",
            description: "Checkout Helper books €45.00 seat within its €60 sub-pass",
          });
          const res = await verifySubDelegationChain({
            parentMandate: activeMandate,
            subMandate: safeSub,
            request: req,
            verifierKey,
            revokedMandateIds,
            seenNonces,
          });
          if (res.consumedNonce) seenNonces.add(res.consumedNonce);
          const wire = buildWirePacket({
            source: "delegation-dag",
            mandateId: activeMandate.payload.mandate_id,
            humanSignature: activeMandate.human_signature,
            request: req,
            receipt: res.receipt,
          });
          onRecordReceipt(res.receipt, "delegation-dag", wire);
          pushResult({
            headline: "Smaller €60 helper pass works — €45.00 approved",
            plainSummary:
              "Now your main AI hands a stricter €60 flight-only pass (30 minutes) to Checkout Helper AI. It spends €45.00, verified all the way back to your original signature.",
            verdict: "allow",
            receipt: res.receipt,
            mandate: activeMandate,
            subMandate: safeSub,
          });
          setStepIndex(3);
        } else if (stepIndex === 3) {
          setStepIndex(4);
        }
      }
    } finally {
      setBusy(false);
    }
  };

  const isDone =
    (activeStory === "book-flight" && stepIndex >= 2) ||
    (activeStory === "scam-blocked" && stepIndex >= 2) ||
    (activeStory === "emergency-stop" && stepIndex >= 3) ||
    (activeStory === "big-purchase" && stepIndex >= 3) ||
    (activeStory === "helper-ai" && stepIndex >= 3);

  const completedSteps = Math.min(stepResults.length, meta.totalSteps);
  const progressPct = Math.round((completedSteps / (meta.totalSteps - 1)) * 100);

  const getNextActionLabel = (): string => {
    if (activeStory === "book-flight") {
      if (stepIndex === 0) return "Step 1: Create my €150 travel pass";
      if (stepIndex === 1) return "Step 2: Let my AI book a €38 flight";
    }
    if (activeStory === "scam-blocked") {
      if (stepIndex === 0) return "Step 1: Create my €150 travel pass";
      if (stepIndex === 1) return "Step 2: Run the €9,999 webpage scam";
    }
    if (activeStory === "emergency-stop") {
      if (stepIndex === 0) return "Step 1: Create a €100 shopping pass";
      if (stepIndex === 1) return "Step 2: Hit the red Emergency Stop";
      if (stepIndex === 2) return "Step 3: Watch AI try to spend €25 afterward";
    }
    if (activeStory === "big-purchase") {
      if (stepIndex === 0) return "Step 1: Create pass (ask Face ID over €75)";
      if (stepIndex === 1) return "Step 2: AI tries to buy a €113 flight";
      if (stepIndex === 2) return "Step 3: Confirm €113 with Face ID / Passkey";
    }
    if (activeStory === "helper-ai") {
      if (stepIndex === 0) return "Step 1: Create €150 main travel pass";
      if (stepIndex === 1) return "Step 2: Watch rogue helper try to grab €200";
      if (stepIndex === 2) return "Step 3: Hand a safe €60 pass & spend €45";
    }
    return "Continue";
  };

  const latestResult = stepResults[stepResults.length - 1] ?? null;

  return (
    <div className="ux-stories">
      <div className="ux-page-header">
        <div>
          <span className="ux-eyebrow">Interactive Guided Stories</span>
          <h1>See how it protects you in real life</h1>
          <p className="ux-page-lead">
            Pick any everyday scenario below. Every click runs the real browser security engine and
            saves a real <Explain term="receipt-history">tamper-proof receipt</Explain>.
          </p>
        </div>
      </div>

      {/* Story Picker */}
      <div className="ux-story-picker" role="tablist" aria-label="Choose a guided story">
        {STORIES.map((story) => {
          const Icon = story.icon;
          const active = story.id === activeStory;
          return (
            <button
              key={story.id}
              type="button"
              role="tab"
              aria-selected={active}
              className={`ux-story-pill ${active ? "active" : ""} tone-${story.tone}`}
              onClick={() => selectStory(story.id)}
            >
              <Icon size={17} aria-hidden="true" />
              <span>{story.shortTitle}</span>
            </button>
          );
        })}
      </div>

      {/* Active Story Stage */}
      <section className="ux-story-stage" aria-labelledby="active-story-title">
        <div className="ux-story-stage-top">
          <div>
            <h2 id="active-story-title">{meta.title}</h2>
            <p className="ux-story-tagline">{meta.tagline}</p>
          </div>
          {stepResults.length > 0 && (
            <button
              type="button"
              className="ux-btn-ghost"
              onClick={() => selectStory(activeStory)}
            >
              <RotateCcw size={15} aria-hidden="true" />
              Start over
            </button>
          )}
        </div>

        {/* Progress Bar */}
        <div className="ux-progress-wrap" aria-label="Story progress">
          <div className="ux-progress-meta">
            <span>
              {isDone
                ? "Story complete!"
                : `Step ${stepIndex + 1} of ${meta.totalSteps - 1}`}
            </span>
            <span>{Math.min(100, progressPct)}%</span>
          </div>
          <div className="ux-progress-track">
            <div
              className="ux-progress-fill"
              style={{ width: `${Math.min(100, isDone ? 100 : progressPct)}%` }}
            />
          </div>
        </div>

        {/* Step Results Timeline (Live Region) */}
        <div className="ux-story-timeline" aria-live="polite">
          {stepResults.length === 0 && (
            <div className="ux-story-intro-box">
              <Sparkles size={20} aria-hidden="true" />
              <div>
                <strong>Ready when you are.</strong>
                <p>
                  Press the button below to run Step 1. We’ll narrate what happens in plain English
                  at every step.
                </p>
              </div>
            </div>
          )}

          {stepResults.map((res, idx) => (
            <article key={idx} className={`ux-story-step-card verdict-${res.verdict}`}>
              <div className="ux-story-step-badge">
                {res.verdict === "allow" && <CheckCircle2 size={20} aria-hidden="true" />}
                {res.verdict === "blocked" && <XCircle size={20} aria-hidden="true" />}
                {res.verdict === "paused" && <Fingerprint size={20} aria-hidden="true" />}
                {res.verdict === "info" && <ShieldCheck size={20} aria-hidden="true" />}
                <span>Step {idx + 1}</span>
              </div>
              <div className="ux-story-step-content">
                <h3>{res.headline}</h3>
                <p>{res.plainSummary}</p>
                {res.extraNote && <p className="ux-story-note">{res.extraNote}</p>}
              </div>
            </article>
          ))}
        </div>

        {/* Primary Action Bar */}
        <div className="ux-story-actions">
          {!isDone ? (
            <button
              type="button"
              className="ux-btn-primary ux-btn-lg"
              onClick={() => void runNextStep()}
              disabled={busy || !humanKey || !verifierKey}
            >
              {busy ? "Checking…" : getNextActionLabel()}
              <ArrowRight size={18} aria-hidden="true" />
            </button>
          ) : (
            <div className="ux-story-done-bar">
              <button
                type="button"
                className="ux-btn-primary"
                onClick={() => {
                  const idx = STORIES.findIndex((s) => s.id === activeStory);
                  const next = STORIES[(idx + 1) % STORIES.length];
                  selectStory(next.id);
                }}
              >
                Try next story
                <ArrowRight size={16} aria-hidden="true" />
              </button>
              <button type="button" className="ux-btn-secondary" onClick={onOpenActivity}>
                View saved receipt in Activity
              </button>
              <button
                type="button"
                className="ux-btn-ghost"
                onClick={() => selectStory(activeStory)}
              >
                <RotateCcw size={15} aria-hidden="true" />
                Replay
              </button>
            </div>
          )}
        </div>

        {/* Optional Under the Hood disclosure */}
        {latestResult && (
          <div className="ux-hood-wrap">
            <button
              type="button"
              className="ux-hood-toggle"
              aria-expanded={showHood}
              onClick={() => setShowHood((v) => !v)}
            >
              <span>What’s happening under the hood (real cryptography)</span>
              {showHood ? <ChevronUp size={16} /> : <ChevronDown size={16} />}
            </button>

            {showHood && (
              <div className="ux-hood-panel">
                <div className="ux-hood-grid">
                  {latestResult.mandate && (
                    <div>
                      <span className="ux-hood-label">Signed Pass ID</span>
                      <code>{latestResult.mandate.payload.mandate_id}</code>
                    </div>
                  )}
                  {latestResult.receipt && (
                    <>
                      <div>
                        <span className="ux-hood-label">Verifier Decision</span>
                        <code>
                          {latestResult.receipt.payload.decision} ({latestResult.receipt.payload.reason_code})
                        </code>
                      </div>
                      <div>
                        <span className="ux-hood-label">Verification Time</span>
                        <code>{latestResult.receipt.payload.total_duration_ms.toFixed(1)} ms</code>
                      </div>
                      <div>
                        <span className="ux-hood-label">Amount Checked</span>
                        <code>{formatEur(latestResult.receipt.payload.amount_cents)}</code>
                      </div>
                    </>
                  )}
                  {activeSubMandate && (
                    <div>
                      <span className="ux-hood-label">Helper Sub-Pass ID</span>
                      <code>{activeSubMandate.payload.mandate_id}</code>
                    </div>
                  )}
                </div>
                <pre className="ux-code-box">
                  {JSON.stringify(
                    latestResult.receipt ?? latestResult.mandate?.payload ?? {},
                    null,
                    2
                  )}
                </pre>
              </div>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
