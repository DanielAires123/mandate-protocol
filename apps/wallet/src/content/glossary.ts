export type GlossaryKey =
  | "pass"
  | "passkey"
  | "extraCheck"
  | "stop"
  | "history"
  | "anonymousId"
  | "deviceKey"
  | "stores";

export interface GlossaryEntry {
  term: string;
  short: string;
  detail: string;
}

export const GLOSSARY: Record<GlossaryKey, GlossaryEntry> = {
  pass: {
    term: "Permission pass",
    short: "A spending rule you give to an AI assistant.",
    detail:
      "Think of it like a prepaid allowance card with rules: you choose who can use it, what they can buy, how much they can spend, and when it expires. You never hand over your bank card.",
  },
  passkey: {
    term: "Passkey",
    short: "Face ID or your fingerprint, the same as unlocking your phone — no password.",
    detail:
      "Your phone keeps a secret lock inside its own security chip. When you approve a pass or a large purchase, Face ID or your fingerprint proves it is really you.",
  },
  extraCheck: {
    term: "Extra Face ID check",
    short: "A second confirmation for bigger purchases.",
    detail:
      "For small purchases within your limit, your assistant can proceed smoothly. Above the amount you pick, your phone asks you to confirm with Face ID first.",
  },
  stop: {
    term: "Stop an assistant",
    short: "An instant off switch for any pass.",
    detail:
      "Stopping a pass immediately blocks that assistant from spending or taking any action. Nothing else is deleted, and you can turn it back on with Face ID whenever you want.",
  },
  history: {
    term: "Tamper-proof history",
    short: "A permanent record of every approval and block.",
    detail:
      "Each entry is mathematically sealed to the one before it. If anyone tried to alter or delete a past receipt, the 'Check history' button would spot it right away.",
  },
  anonymousId: {
    term: "Anonymous ID",
    short: "Stores verify your rule without learning who you are.",
    detail:
      "When your assistant shows a pass at checkout, the store can prove the pass is genuine and within your limit — without seeing your name, email, or card number.",
  },
  deviceKey: {
    term: "Private key on this phone",
    short: "The secret seal that signs your passes.",
    detail:
      "Your signing key is created inside this browser and never leaves your device or touches any server. That is why backups only include your passes and history, never your secret key.",
  },
  stores: {
    term: "Which stores",
    short: "Limit a pass to specific shops or airlines.",
    detail:
      "If you list stores like Iberia or Ryanair, any other website is automatically blocked — even if the price is under your budget.",
  },
};

export interface FaqItem {
  id: string;
  question: string;
  answer: string;
}

export const WALLET_FAQ: FaqItem[] = [
  {
    id: "lost-phone",
    question: "What happens if my phone is lost or broken?",
    answer:
      "Your private signing key lives only on this device — there is no cloud server or company holding a copy. Nobody can use it without unlocking your phone (and Face ID). Save a backup file from Settings so you keep your passes and history, and on a new phone you can set up a fresh passkey and new passes.",
  },
  {
    id: "overspend",
    question: "Can an AI assistant spend more than I allowed?",
    answer:
      "No. Every pass carries a strict spending cap, allowed actions, and expiry time sealed by your phone. If an assistant asks for more money, tries an unlisted store, or attempts an action you didn't allow, the request is blocked automatically and no money moves.",
  },
  {
    id: "privacy",
    question: "Do stores see who I am?",
    answer:
      "No. Stores only see an anonymous ID and the rules you approved. They never receive your name, home address, or card number from Mandate Wallet.",
  },
  {
    id: "stop-switch",
    question: "How fast does the Stop switch work?",
    answer:
      "Instantly. Stopping one pass — or using 'Stop all assistants' — blocks every new request immediately. You can turn a stopped pass back on anytime using Face ID.",
  },
  {
    id: "real-money",
    question: "Is this connected to my real bank account?",
    answer:
      "Not right now. Mandate Wallet creates real, cryptographically signed passes on your phone and includes built-in demo requests (a flight, a hotel needing Face ID, and a fake scam) so you can practice safely without risking real money.",
  },
];
