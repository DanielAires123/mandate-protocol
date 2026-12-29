#!/usr/bin/env node
/**
 * Mandate Protocol — Repeatable UI & Copy Slop Checker
 * Zero external npm dependencies (uses Node 24 built-in WebSocket, http, fs + headless Chrome via CDP).
 *
 * Usage:
 *   node tools/slop-check/slop-check.mjs --label before --screenshots-dir /workspace/mandate-v01-screens
 */

import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../..");

// --- CLI args ---
const args = process.argv.slice(2);
function getArg(name, fallback = null) {
  const idx = args.indexOf("--" + name);
  if (idx === -1) return fallback;
  return args[idx + 1] ?? fallback;
}

const LABEL = getArg("label", "latest");
const SCREENSHOTS_DIR = getArg("screenshots-dir", null);
const DEMO_URL_ARG = getArg("demo-url", null);
const WALLET_URL_ARG = getArg("wallet-url", null);
const CHROME_BIN = getArg("chrome", process.env.CHROME_BIN || "/usr/bin/google-chrome");

// --- Thresholds & Weights (documented in README.md) ---
export const THRESHOLDS = {
  // Visual tells (per screen max unless noted)
  gradientCount: { max: 0, weight: 3, label: "Gradient backgrounds" },
  purpleBlueGradientCount: { max: 0, weight: 4, label: "Purple/blue/cyan gradients" },
  gradientTextCount: { max: 0, weight: 5, label: "Gradient text" },
  gradientButtonCount: { max: 0, weight: 4, label: "Gradient buttons" },
  glowCount: { max: 0, weight: 4, label: "Glow box-shadows" },
  glassBlurCount: { max: 0, weight: 3, label: "Glassmorphism backdrop-filter blur" },
  textShadowCount: { max: 0, weight: 3, label: "Text shadows" },
  distinctColors: { max: 16, weight: 1, label: "Distinct colors" },
  distinctFontSizes: { max: 7, weight: 2, label: "Distinct font sizes" },
  distinctFontWeights: { max: 3, weight: 2, label: "Distinct font weights" },
  distinctBorderRadii: { max: 4, weight: 2, label: "Distinct border radii" },
  distinctBoxShadows: { max: 2, weight: 2, label: "Distinct box shadows" },
  pillBadgeCount: { max: 6, weight: 1.5, label: "Pills / badges / chips" },
  iconCount: { max: 16, weight: 0.5, label: "Icons per screen" },
  stackedBannersAboveFold: { max: 1, weight: 4, label: "Stacked banners above fold" },
  emojiCount: { max: 0, weight: 5, label: "Decorative emojis (rendered)" },
  animatedPulsingCount: { max: 0, weight: 4, label: "Animated / pulsing elements" },
  borderAndShadowCardPct: { max: 0, weight: 0.15, label: "Cards with both border & shadow (%)" },
  competingPrimaryButtons: { max: 1, weight: 4, label: "Competing primary buttons" },
  aboveFoldWordCountDesktop: { max: 170, weight: 0.05, label: "Above-fold words (desktop)" },
  aboveFoldWordCountMobile: { max: 115, weight: 0.05, label: "Above-fold words (mobile)" },
  horizontalOverflow: { max: 0, weight: 10, label: "Horizontal overflow screens" },
  consoleErrors: { max: 0, weight: 10, label: "Console / page errors" },

  // Copy tells (source scan across both apps)
  emEnDashCount: { max: 0, weight: 1.5, label: "Em/en dashes in copy" },
  aiVocabCount: { max: 0, weight: 3, label: "AI vocabulary words" },
  notJustButCount: { max: 0, weight: 4, label: '"Not just X, but Y" patterns' },
  sloganHeadlineCount: { max: 0, weight: 5, label: "Slogan / hype headlines" },
  titleCaseHeadingCount: { max: 0, weight: 2, label: "Title Case headings (rendered)" },
  exclamationCount: { max: 0, weight: 1.5, label: "Exclamation marks in copy" },
  dashInHeadingCount: { max: 0, weight: 3, label: "Dashes inside headings" },
  forcedTripletCount: { max: 0, weight: 3, label: "Forced marketing triplets" },
  superlativeCount: { max: 0, weight: 3, label: "Marketing superlatives" },
  vagueClaimCount: { max: 0, weight: 3, label: "Vague claims without numbers" },
  parenAsDashCount: { max: 0, weight: 1, label: "Parentheses used as dashes (4+ words)" },
  decorativeEmojiSourceCount: { max: 0, weight: 5, label: "Decorative emojis (source)" },
};

// --- Copy Scan Rules ---
const AI_VOCAB = [
  "additionally", "crucial", "delve", "enhance", "foster", "landscape",
  "pivotal", "showcase", "testament", "underscore", "vibrant",
  "seamless", "seamlessly", "unlock", "empower", "elevate", "revolutionize",
  "cutting-edge", "robust", "harness", "leverage", "utilize", "effortless",
  "next-level", "game-changer", "supercharge", "unleash", "peace of mind",
  "serves as", "stands as", "boasts", "substrate", "paradigm", "flywheel", "north star",
];

const SLOGAN_PATTERNS = [
  /enforced by math/i,
  /cryptographic power/i,
  /built for the future/i,
  /trustless future/i,
  /zero[- ]trust ai/i,
  /next[- ]gen/i,
  /reimagining/i,
  /the future of/i,
  /guardrails? for ai/i,
  /superpowers? for/i,
];

const SUPERLATIVES = [
  "revolutionary", "unparalleled", "ultimate", "world-class", "best-in-class",
  "unstoppable", "bulletproof", "ironclad", "unbreakable", "magical", "magic",
  "effortlessly", "flawless", "groundbreaking",
];

const VAGUE_CLAIMS = [
  /lightning[- ]fast/i,
  /blazing[- ]fast/i,
  /ultra[- ]fast/i,
  /military[- ]grade/i,
  /bank[- ]grade/i,
  /enterprise[- ]grade/i,
  /in milliseconds/i,
  /instantaneous/i,
];

const FORCED_TRIPLET_RE = /\b[a-z]+(?:-[a-z]+)?,\s+[a-z]+(?:-[a-z]+)?,\s+and\s+(?:seamless|effortless|secure|fast|safe|simple|instant|transparent|verifiable|auditable|cryptographic|tamper-proof|private|calm)\b/gi;
const EMOJI_RE = /[\u{1F300}-\u{1FAFF}\u{1F1E6}-\u{1F1FF}\u2600-\u26FF\u2705\u2728\u274C\u274E\u2753-\u2757\u2764]/gu;

function scanCopyText(text, sourceLabel = "") {
  const hits = {
    emEnDashCount: [],
    aiVocabCount: [],
    notJustButCount: [],
    sloganHeadlineCount: [],
    exclamationCount: [],
    forcedTripletCount: [],
    superlativeCount: [],
    vagueClaimCount: [],
    parenAsDashCount: [],
    decorativeEmojiSourceCount: [],
  };

  // Em/en dashes (exclude standalone "—" used as empty table cell placeholder)
  const dashMatches = text.match(/\S\s*[—–]\s*\S|[—–]/g) || [];
  for (const m of dashMatches) {
    if (m.trim() === "—" || m.trim() === "–") {
      // Only skip if the entire string is literally "—" or "–"
      if (text.trim() === "—" || text.trim() === "–") continue;
    }
    hits.emEnDashCount.push({ match: m, context: text.slice(0, 120), source: sourceLabel });
  }

  for (const word of AI_VOCAB) {
    const re = new RegExp("\\b" + word.replace(/[-/\\^$*+?.()|[\]{}]/g, "\\$&") + "\\b", "gi");
    let m;
    while ((m = re.exec(text)) !== null) {
      hits.aiVocabCount.push({ match: m[0], context: text.slice(Math.max(0, m.index - 30), m.index + 50), source: sourceLabel });
    }
  }

  const notJustRe = /\bnot\s+(?:just|only)\b[^.!?\n]{2,80}\bbut\b/gi;
  let nj;
  while ((nj = notJustRe.exec(text)) !== null) {
    hits.notJustButCount.push({ match: nj[0], source: sourceLabel });
  }

  for (const re of SLOGAN_PATTERNS) {
    const m = text.match(re);
    if (m) hits.sloganHeadlineCount.push({ match: m[0], context: text.slice(0, 120), source: sourceLabel });
  }

  const exclRe = /[A-Za-z0-9][!]+/g;
  let ex;
  while ((ex = exclRe.exec(text)) !== null) {
    hits.exclamationCount.push({ match: ex[0], context: text.slice(Math.max(0, ex.index - 30), ex.index + 30), source: sourceLabel });
  }

  let tr;
  while ((tr = FORCED_TRIPLET_RE.exec(text)) !== null) {
    hits.forcedTripletCount.push({ match: tr[0], source: sourceLabel });
  }

  for (const word of SUPERLATIVES) {
    const re = new RegExp("\\b" + word.replace(/[-/\\^$*+?.()|[\]{}]/g, "\\$&") + "\\b", "gi");
    let m;
    while ((m = re.exec(text)) !== null) {
      hits.superlativeCount.push({ match: m[0], context: text.slice(Math.max(0, m.index - 30), m.index + 50), source: sourceLabel });
    }
  }

  for (const re of VAGUE_CLAIMS) {
    const m = text.match(re);
    if (m) hits.vagueClaimCount.push({ match: m[0], context: text.slice(0, 120), source: sourceLabel });
  }

  const parenRe = /\(([^()]{18,})\)/g;
  let pr;
  while ((pr = parenRe.exec(text)) !== null) {
    const words = pr[1].trim().split(/\s+/);
    if (words.length >= 4 && !/^[A-Z0-9_:\/.\-\s]+$/.test(pr[1])) {
      hits.parenAsDashCount.push({ match: pr[0].slice(0, 80), source: sourceLabel });
    }
  }

  const ems = text.match(EMOJI_RE) || [];
  for (const e of ems) {
    hits.decorativeEmojiSourceCount.push({ match: e, context: text.slice(0, 100), source: sourceLabel });
  }

  return hits;
}

function collectSourceFiles(dir) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name === "node_modules" || entry.name === "dist") continue;
      out.push(...collectSourceFiles(full));
    } else if (/\.(tsx?|html)$/.test(entry.name)) {
      out.push(full);
    }
  }
  return out;
}

function extractUserStringsFromSource(code) {
  const stripped = code
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .replace(/(^|[^:\\])\/\/[^\n]*/g, "$1");

  const strings = [];
  // 1. Quoted string literals with spaces or copy punctuation
  const strRe = /(?:"([^"\\\n]*(?:\\.[^"\\\n]*)*)"|'([^'\\\n]*(?:\\.[^'\\\n]*)*)')/g;
  let m;
  while ((m = strRe.exec(stripped)) !== null) {
    const s = (m[1] ?? m[2] ?? "").replace(/\s+/g, " ").trim();
    if (!s || s.length < 3) continue;
    if (/^(\.\.?\/|https?:|mailto:|#)/.test(s)) continue;
    if (/^[a-z0-9_.:/-]+$/.test(s)) continue;
    if (/^[a-z0-9_-]+(\s+[a-z0-9_-]+)+$/.test(s)) continue; // CSS class lists
    if (!/[A-Za-z]{2,}/.test(s)) continue;
    if (s.includes(" ") || /[—–!]|\u{1F300}/u.test(s)) {
      strings.push(s);
    }
  }
  // 2. Clean JSX text nodes (between > and < on tags, without JS syntax)
  const jsxTextRe = />\s*([A-Z0-9"'][^<>{};=\n]{2,180})\s*</g;
  while ((m = jsxTextRe.exec(stripped)) !== null) {
    const s = m[1].replace(/\s+/g, " ").trim();
    if (!s || s.length < 3) continue;
    if (/(=>|===|!==|&&|\|\||\bconst\b|\breturn\b|\bimport\b|\bexport\b|\bfunction\b|\.[a-z]+\()/.test(s)) continue;
    if (!/[A-Za-z]{2,}/.test(s)) continue;
    strings.push(s);
  }
  return strings;
}

function runStaticSourceScan() {
  const dirs = [
    path.join(REPO_ROOT, "apps/demo/src"),
    path.join(REPO_ROOT, "apps/wallet/src"),
  ];
  const totals = {
    emEnDashCount: [],
    aiVocabCount: [],
    notJustButCount: [],
    sloganHeadlineCount: [],
    exclamationCount: [],
    forcedTripletCount: [],
    superlativeCount: [],
    vagueClaimCount: [],
    parenAsDashCount: [],
    decorativeEmojiSourceCount: [],
  };

  for (const dir of dirs) {
    for (const file of collectSourceFiles(dir)) {
      const rel = path.relative(REPO_ROOT, file);
      const code = fs.readFileSync(file, "utf8");
      const strings = extractUserStringsFromSource(code);
      for (const s of strings) {
        const res = scanCopyText(s, rel);
        for (const k of Object.keys(totals)) {
          totals[k].push(...res[k]);
        }
      }
    }
  }

  const counts = {};
  const samples = {};
  for (const k of Object.keys(totals)) {
    counts[k] = totals[k].length;
    samples[k] = totals[k].slice(0, 12);
  }
  return { counts, samples };
}

// --- Static file server for built apps ---
const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".json": "application/json; charset=utf-8",
  ".webmanifest": "application/manifest+json; charset=utf-8",
  ".ico": "image/x-icon",
  ".woff2": "font/woff2",
};

function detectBasePrefix(rootDir) {
  try {
    const html = fs.readFileSync(path.join(rootDir, "index.html"), "utf8");
    const m = html.match(/src="(\/[^"]+?)assets\//);
    if (m && m[1] && m[1] !== "/") return m[1].replace(/\/$/, "");
  } catch {}
  return "";
}

function startStaticServer(rootDir) {
  const basePrefix = detectBasePrefix(rootDir);
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      let urlPath = (req.url || "/").split("?")[0];
      if (basePrefix && urlPath.startsWith(basePrefix)) {
        urlPath = urlPath.slice(basePrefix.length) || "/";
      }
      let filePath = path.join(rootDir, urlPath === "/" ? "index.html" : urlPath);
      if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
        filePath = path.join(rootDir, "index.html");
      }
      const ext = path.extname(filePath);
      res.writeHead(200, { "Content-Type": MIME[ext] || "application/octet-stream" });
      fs.createReadStream(filePath).pipe(res);
    });
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, url: "http://127.0.0.1:" + addr.port + basePrefix });
    });
  });
}

// --- Minimal CDP client over Node 24 native WebSocket ---
class CDPClient {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.id = 0;
    this.pending = new Map();
    this.events = new Map();
  }

  async connect() {
    this.ws = new WebSocket(this.wsUrl);
    await new Promise((resolve, reject) => {
      this.ws.addEventListener("open", resolve);
      this.ws.addEventListener("error", reject);
    });
    this.ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(msg.error.message || JSON.stringify(msg.error)));
        else resolve(msg.result);
      } else if (msg.method) {
        const listeners = this.events.get(msg.method) || [];
        for (const fn of listeners) fn(msg.params);
      }
    });
  }

  on(method, fn) {
    if (!this.events.has(method)) this.events.set(method, []);
    this.events.get(method).push(fn);
  }

  send(method, params = {}) {
    const id = ++this.id;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async eval(expression) {
    const res = await this.send("Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (res.exceptionDetails) {
      throw new Error(
        res.exceptionDetails.exception?.description ||
          res.exceptionDetails.text ||
          "Eval failed"
      );
    }
    return res.result?.value;
  }

  async close() {
    try { this.ws.close(); } catch {}
  }
}

async function launchChrome() {
  const port = 9300 + Math.floor(Math.random() * 500);
  const userDataDir = fs.mkdtempSync("/tmp/slop-chrome-");
  const proc = spawn(
    CHROME_BIN,
    [
      "--headless=new",
      "--no-sandbox",
      "--disable-gpu",
      "--disable-dev-shm-usage",
      `--remote-debugging-port=${port}`,
      `--user-data-dir=${userDataDir}`,
      "about:blank",
    ],
    { stdio: "ignore" }
  );

  // Wait for debugging endpoint
  let wsUrl = null;
  for (let i = 0; i < 60; i++) {
    try {
      const r = await fetch(`http://127.0.0.1:${port}/json/list`);
      const targets = await r.json();
      const page = targets.find((t) => t.type === "page");
      if (page?.webSocketDebuggerUrl) {
        wsUrl = page.webSocketDebuggerUrl;
        break;
      }
    } catch {}
    await new Promise((r) => setTimeout(r, 150));
  }
  if (!wsUrl) {
    proc.kill();
    throw new Error("Could not connect to headless Chrome CDP");
  }

  const cdp = new CDPClient(wsUrl);
  await cdp.connect();
  await cdp.send("Page.enable");
  await cdp.send("Runtime.enable");
  await cdp.send("DOM.enable");

  return {
    cdp,
    close: async () => {
      await cdp.close();
      proc.kill("SIGKILL");
      try { fs.rmSync(userDataDir, { recursive: true, force: true }); } catch {}
    },
  };
}

// --- In-page DOM & computed style auditor ---
function domAuditInPage() {
  const vw = window.innerWidth;
  const vh = window.innerHeight;
  const all = Array.from(document.querySelectorAll("*"));

  const isVisible = (el) => {
    const closedDetails = el.closest && el.closest("details:not([open])");
    if (closedDetails && !el.closest("summary")) return false;
    const cs = getComputedStyle(el);
    if (cs.display === "none" || cs.visibility === "hidden" || parseFloat(cs.opacity) === 0) return false;
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  };

  const normalizeColor = (c) => {
    if (!c || c === "transparent" || c === "rgba(0, 0, 0, 0)") return null;
    const m = c.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)(?:,\s*([\d.]+))?\)/);
    if (!m) return c;
    const r = Math.round(Number(m[1]) / 8) * 8;
    const g = Math.round(Number(m[2]) / 8) * 8;
    const b = Math.round(Number(m[3]) / 8) * 8;
    const a = m[4] !== undefined ? Number(m[4]) : 1;
    if (a < 0.05) return null;
    return "rgb(" + r + "," + g + "," + b + ")";
  };

  const isPurpleBlueCyan = (str) => {
    const s = str.toLowerCase();
    if (/(indigo|purple|violet|cyan|magenta|fuchsia)/.test(s)) return true;
    const rgbs = [...s.matchAll(/rgba?\((\d+),\s*(\d+),\s*(\d+)/g)];
    for (const m of rgbs) {
      const r = +m[1], g = +m[2], b = +m[3];
      if (b > 140 && (b - r > 35 || b - g > 35)) return true;
      if (g > 160 && b > 180 && r < 110) return true;
    }
    return false;
  };

  const isGlowShadow = (shadow) => {
    if (!shadow || shadow === "none") return false;
    const parts = shadow.split(/,(?![^()]*\))/);
    for (const p of parts) {
      const colorM = p.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)(?:,\s*([\d.]+))?\)/);
      const px = [...p.matchAll(/(-?[\d.]+)px/g)].map((x) => parseFloat(x[1]));
      const blur = px[2] || 0;
      const spread = px[3] || 0;
      if (colorM) {
        const r = +colorM[1], g = +colorM[2], b = +colorM[3];
        const sat = Math.max(r, g, b) - Math.min(r, g, b);
        if (sat > 40 && blur >= 8) return true;
      }
      if (spread >= 4 && blur >= 12) return true;
      if (blur >= 32) return true;
    }
    return false;
  };

  const colors = new Set();
  const fontSizes = new Set();
  const fontWeights = new Set();
  const borderRadii = new Set();
  const boxShadows = new Set();

  let gradientCount = 0;
  let purpleBlueGradientCount = 0;
  let gradientTextCount = 0;
  let gradientButtonCount = 0;
  let glowCount = 0;
  let glassBlurCount = 0;
  let textShadowCount = 0;
  let pillBadgeCount = 0;
  let iconCount = 0;
  let stackedBannersAboveFold = 0;
  let animatedPulsingCount = 0;
  let cardCount = 0;
  let cardBothBorderAndShadow = 0;
  let competingPrimaryButtons = 0;

  const titleCaseHeadings = [];
  const dashHeadings = [];
  const STOP_WORDS = new Set(["a","an","the","and","or","but","for","nor","on","at","to","from","by","of","in","with","your","my","ai","id","qr","mcp","api","cli","dag","fx","pwa","usd","eur","gbp"]);

  for (const el of all) {
    if (!isVisible(el)) continue;
    const cs = getComputedStyle(el);
    const rect = el.getBoundingClientRect();
    const tag = el.tagName.toLowerCase();
    const cls = typeof el.className === "string" ? el.className : "";

    const cText = normalizeColor(cs.color);
    const cBg = normalizeColor(cs.backgroundColor);
    const cBorder = parseFloat(cs.borderTopWidth) > 0 ? normalizeColor(cs.borderTopColor) : null;
    if (cText) colors.add(cText);
    if (cBg) colors.add(cBg);
    if (cBorder) colors.add(cBorder);

    const hasText = Array.from(el.childNodes).some((n) => n.nodeType === 3 && n.textContent.trim().length > 0);
    if (hasText) {
      fontSizes.add(Math.round(parseFloat(cs.fontSize) * 2) / 2);
      fontWeights.add(cs.fontWeight);
    }

    const r = parseFloat(cs.borderTopLeftRadius);
    if (r > 0 && r < 900 && Math.abs(r - rect.height / 2) > 2) {
      borderRadii.add(Math.round(r));
    }

    if (cs.boxShadow && cs.boxShadow !== "none") {
      boxShadows.add(cs.boxShadow);
      if (isGlowShadow(cs.boxShadow)) glowCount++;
    }

    const bgImg = cs.backgroundImage || "";
    if (/gradient\(/i.test(bgImg)) {
      gradientCount++;
      if (isPurpleBlueCyan(bgImg)) purpleBlueGradientCount++;
      const bgClip = cs.backgroundClip || cs.webkitBackgroundClip || "";
      if (bgClip.includes("text")) gradientTextCount++;
      if (tag === "button" || tag === "a" || cls.includes("btn")) gradientButtonCount++;
    }

    const bf = cs.backdropFilter || cs.webkitBackdropFilter || "";
    if (/blur\(/i.test(bf)) glassBlurCount++;

    if (cs.textShadow && cs.textShadow !== "none") textShadowCount++;

    if (tag === "svg" && rect.width <= 64 && rect.height <= 64) {
      iconCount++;
    }

    if (/\b(pill|badge|chip|tag|provenance|version-pill|status-badge|space-badge|mode-badge)\b/i.test(cls) && rect.height <= 42) {
      pillBadgeCount++;
    }

    if (
      /\b(banner|callout|notice|practice-banner|space-banner|alert|install-banner|warning-banner|demo-banner)\b/i.test(cls) &&
      rect.top < vh &&
      rect.height >= 24 &&
      rect.width >= vw * 0.45
    ) {
      stackedBannersAboveFold++;
    }

    if (cs.animationName && cs.animationName !== "none" && cs.animationIterationCount === "infinite") {
      animatedPulsingCount++;
    }

    if (/\b(card|panel|story-card|pass-card|metric-card|kpi-card|summary-card|empty-card|receipt-card|request-card)\b/i.test(cls) && rect.width >= 140 && rect.height >= 60) {
      cardCount++;
      const hasBorder = parseFloat(cs.borderTopWidth) > 0 && cs.borderTopStyle !== "none" && normalizeColor(cs.borderTopColor) !== null;
      const hasShadow = cs.boxShadow && cs.boxShadow !== "none";
      if (hasBorder && hasShadow) cardBothBorderAndShadow++;
    }

    if ((tag === "button" || tag === "a") && /\b(btn-primary|primary-btn|cta-primary|hero-primary|btn-accent)\b/i.test(cls) && rect.top < vh) {
      competingPrimaryButtons++;
    }

    if (/^h[1-4]$/.test(tag)) {
      const txt = (el.textContent || "").replace(/\s+/g, " ").trim();
      if (/[—–]|\s-\s/.test(txt)) dashHeadings.push(txt);
      const words = txt.split(/\s+/).filter((w) => /^[A-Za-z]/.test(w));
      if (words.length >= 3) {
        const nonFirst = words.slice(1).filter((w) => !STOP_WORDS.has(w.toLowerCase().replace(/[^a-z]/g, "")));
        if (nonFirst.length >= 2) {
          const capCount = nonFirst.filter((w) => /^[A-Z][a-z]/.test(w)).length;
          if (capCount / nonFirst.length >= 0.7) {
            titleCaseHeadings.push(txt);
          }
        }
      }
    }
  }

  const bodyText = (document.body.innerText || "").replace(/\s+/g, " ").trim();
  const emojiMatches = bodyText.match(/[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}\u{1F1E6}-\u{1F1FF}]/gu) || [];

  let aboveFoldText = "";
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  let node;
  while ((node = walker.nextNode())) {
    const t = node.textContent.trim();
    if (!t) continue;
    const p = node.parentElement;
    if (!p || !isVisible(p)) continue;
    const r = p.getBoundingClientRect();
    if (r.top < vh && r.bottom > 0) {
      aboveFoldText += " " + t;
    }
  }
  const aboveFoldWords = aboveFoldText.trim().split(/\s+/).filter(Boolean).length;

  return {
    viewport: { width: vw, height: vh },
    horizontalOverflow: document.documentElement.scrollWidth > vw + 1 ? 1 : 0,
    scrollWidth: document.documentElement.scrollWidth,
    gradientCount,
    purpleBlueGradientCount,
    gradientTextCount,
    gradientButtonCount,
    glowCount,
    glassBlurCount,
    textShadowCount,
    distinctColors: colors.size,
    distinctFontSizes: fontSizes.size,
    distinctFontWeights: fontWeights.size,
    distinctBorderRadii: borderRadii.size,
    distinctBoxShadows: boxShadows.size,
    pillBadgeCount,
    iconCount,
    stackedBannersAboveFold,
    emojiCount: emojiMatches.length,
    animatedPulsingCount,
    cardCount,
    borderAndShadowCardPct: cardCount > 0 ? Math.round((cardBothBorderAndShadow / cardCount) * 100) : 0,
    competingPrimaryButtons,
    aboveFoldWordCount: aboveFoldWords,
    titleCaseHeadingCount: titleCaseHeadings.length,
    titleCaseHeadings: titleCaseHeadings.slice(0, 6),
    dashInHeadingCount: dashHeadings.length,
    dashHeadings: dashHeadings.slice(0, 6),
    renderedTextLength: bodyText.length,
  };
}

const DOM_AUDIT_FN = "(" + domAuditInPage.toString() + ")()";

async function setViewport(cdp, width, height, mobile = false) {
  await cdp.send("Emulation.setDeviceMetricsOverride", {
    width,
    height,
    deviceScaleFactor: mobile ? 2 : 1,
    mobile,
  });
}

async function wait(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function captureScreenshot(cdp, filePath) {
  const { data } = await cdp.send("Page.captureScreenshot", { format: "png" });
  fs.writeFileSync(filePath, Buffer.from(data, "base64"));
}

async function clickByText(cdp, selector, textMatch) {
  return cdp.eval(`(() => {
    const els = Array.from(document.querySelectorAll(${JSON.stringify(selector)}));
    const target = els.find((e) => (e.textContent || "").toLowerCase().includes(${JSON.stringify(textMatch.toLowerCase())}));
    if (target) { target.click(); return true; }
    return false;
  })()`);
}

async function navigateAndAudit(cdp, url, viewport, opts = {}) {
  const errors = [];
  const onException = (p) => errors.push(p.exceptionDetails?.text || "Exception");
  const onConsole = (p) => {
    if (p.type === "error") errors.push(p.args?.map((a) => a.value || a.description).join(" ") || "Console error");
  };
  cdp.on("Runtime.exceptionThrown", onException);
  cdp.on("Runtime.consoleAPICalled", onConsole);

  await setViewport(cdp, viewport.width, viewport.height, viewport.width < 600);
  await cdp.send("Page.navigate", { url });
  await wait(opts.waitMs || 700);

  if (opts.beforeAudit) {
    await opts.beforeAudit(cdp);
    await wait(350);
  }

  const metrics = await cdp.eval(DOM_AUDIT_FN);
  metrics.consoleErrors = errors.length;
  metrics.consoleErrorDetails = errors.slice(0, 5);

  if (opts.screenshotPath) {
    await captureScreenshot(cdp, opts.screenshotPath);
  }

  // Remove listeners
  cdp.events.set("Runtime.exceptionThrown", (cdp.events.get("Runtime.exceptionThrown") || []).filter((f) => f !== onException));
  cdp.events.set("Runtime.consoleAPICalled", (cdp.events.get("Runtime.consoleAPICalled") || []).filter((f) => f !== onConsole));

  return metrics;
}

// --- Scoring ---
function computeScore(screens, staticCopy) {
  const summary = {};
  const maxOf = (key) => Math.max(0, ...screens.map((s) => s.metrics[key] || 0));
  const sumOf = (key) => screens.reduce((acc, s) => acc + (s.metrics[key] || 0), 0);
  const avgOf = (key) => screens.length ? Math.round((sumOf(key) / screens.length) * 10) / 10 : 0;

  const desktopScreens = screens.filter((s) => s.viewport.width >= 1000);
  const mobileScreens = screens.filter((s) => s.viewport.width < 600);

  const observed = {
    gradientCount: maxOf("gradientCount"),
    purpleBlueGradientCount: maxOf("purpleBlueGradientCount"),
    gradientTextCount: maxOf("gradientTextCount"),
    gradientButtonCount: maxOf("gradientButtonCount"),
    glowCount: maxOf("glowCount"),
    glassBlurCount: maxOf("glassBlurCount"),
    textShadowCount: maxOf("textShadowCount"),
    distinctColors: maxOf("distinctColors"),
    distinctFontSizes: maxOf("distinctFontSizes"),
    distinctFontWeights: maxOf("distinctFontWeights"),
    distinctBorderRadii: maxOf("distinctBorderRadii"),
    distinctBoxShadows: maxOf("distinctBoxShadows"),
    pillBadgeCount: maxOf("pillBadgeCount"),
    iconCount: maxOf("iconCount"),
    stackedBannersAboveFold: maxOf("stackedBannersAboveFold"),
    emojiCount: sumOf("emojiCount"),
    animatedPulsingCount: sumOf("animatedPulsingCount"),
    borderAndShadowCardPct: avgOf("borderAndShadowCardPct"),
    competingPrimaryButtons: maxOf("competingPrimaryButtons"),
    aboveFoldWordCountDesktop: Math.max(0, ...desktopScreens.map((s) => s.metrics.aboveFoldWordCount || 0)),
    aboveFoldWordCountMobile: Math.max(0, ...mobileScreens.map((s) => s.metrics.aboveFoldWordCount || 0)),
    horizontalOverflow: sumOf("horizontalOverflow"),
    consoleErrors: sumOf("consoleErrors"),
    // Copy
    emEnDashCount: staticCopy.counts.emEnDashCount,
    aiVocabCount: staticCopy.counts.aiVocabCount,
    notJustButCount: staticCopy.counts.notJustButCount,
    sloganHeadlineCount: staticCopy.counts.sloganHeadlineCount,
    titleCaseHeadingCount: sumOf("titleCaseHeadingCount"),
    exclamationCount: staticCopy.counts.exclamationCount,
    dashInHeadingCount: sumOf("dashInHeadingCount"),
    forcedTripletCount: staticCopy.counts.forcedTripletCount,
    superlativeCount: staticCopy.counts.superlativeCount,
    vagueClaimCount: staticCopy.counts.vagueClaimCount,
    parenAsDashCount: staticCopy.counts.parenAsDashCount,
    decorativeEmojiSourceCount: staticCopy.counts.decorativeEmojiSourceCount,
  };

  let slopScore = 0;
  let passed = 0;
  let failed = 0;

  for (const [key, cfg] of Object.entries(THRESHOLDS)) {
    const value = observed[key] ?? 0;
    const excess = Math.max(0, value - cfg.max);
    const penalty = Math.round(excess * cfg.weight * 10) / 10;
    const pass = excess === 0;
    if (pass) passed++;
    else failed++;
    slopScore += penalty;
    summary[key] = {
      label: cfg.label,
      value,
      threshold: cfg.max,
      weight: cfg.weight,
      penalty,
      pass,
    };
  }

  return {
    slopScore: Math.round(slopScore * 10) / 10,
    passed,
    failed,
    totalMetrics: passed + failed,
    summary,
  };
}

function formatMarkdown(report) {
  const lines = [
    `# Slop Check Report (${report.label})`,
    ``,
    `- **Generated:** ${report.timestamp}`,
    `- **Slop Score:** **${report.scoring.slopScore}** (0 = clean, higher = sloppier)`,
    `- **Metrics Passed:** ${report.scoring.passed} / ${report.scoring.totalMetrics}`,
    `- **Screens Audited:** ${report.screens.length}`,
    ``,
    `> Note: These metrics are automated heuristics for common AI-generated UI and copy tells. They complement visual review rather than replace it.`,
    ``,
    `## Overall Metrics`,
    ``,
    `| Metric | Value | Threshold | Penalty | Status |`,
    `| --- | ---: | ---: | ---: | --- |`,
  ];

  for (const [key, m] of Object.entries(report.scoring.summary)) {
    lines.push(`| ${m.label} | ${m.value} | <= ${m.threshold} | ${m.penalty} | ${m.pass ? "PASS" : "FAIL"} |`);
  }

  lines.push(``, `## Per-Screen Summary`, ``);
  lines.push(`| Screen | Viewport | Grads | Glows | Blur | Colors | Sizes | Pills | Icons | Banners | Border+Shadow% | Words | Overflow |`);
  lines.push(`| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |`);
  for (const s of report.screens) {
    const m = s.metrics;
    lines.push(
      `| ${s.id} | ${s.viewport.width}x${s.viewport.height} | ${m.gradientCount} | ${m.glowCount} | ${m.glassBlurCount} | ${m.distinctColors} | ${m.distinctFontSizes} | ${m.pillBadgeCount} | ${m.iconCount} | ${m.stackedBannersAboveFold} | ${m.borderAndShadowCardPct}% | ${m.aboveFoldWordCount} | ${m.horizontalOverflow} |`
    );
  }

  return lines.join("\n") + "\n";
}

async function main() {
  const demoDist = path.join(REPO_ROOT, "apps/demo/dist");
  const walletDist = path.join(REPO_ROOT, "apps/wallet/dist");

  let demoSrv = null;
  let walletSrv = null;
  const demoUrl = DEMO_URL_ARG || (demoSrv = await startStaticServer(demoDist)).url;
  const walletUrl = WALLET_URL_ARG || (walletSrv = await startStaticServer(walletDist)).url;

  if (SCREENSHOTS_DIR) {
    fs.mkdirSync(SCREENSHOTS_DIR, { recursive: true });
  }
  const ss = (name) => (SCREENSHOTS_DIR ? path.join(SCREENSHOTS_DIR, `slop-${LABEL}-${name}.png`) : null);

  const staticCopy = runStaticSourceScan();
  const { cdp, close } = await launchChrome();
  const screens = [];

  try {
    const DESKTOP = { width: 1440, height: 900 };
    const MOBILE = { width: 390, height: 844 };

    // --- 1. Mandate Studio (apps/demo) ---
    // Desktop: Real/Simple (dark & light), Practice/Simple, Real/Expert, Dev tabs
    const studioRuns = [
      { id: "demo-home-real-simple-dark", q: "?space=real&mode=simple&theme=dark&tour=0", vp: DESKTOP, tab: null, shot: "demo-home-dark-desktop" },
      { id: "demo-home-real-simple-light", q: "?space=real&mode=simple&theme=light&tour=0", vp: DESKTOP, tab: null, shot: "demo-home-light-desktop" },
      { id: "demo-home-practice-simple-dark", q: "?space=practice&mode=simple&theme=dark&tour=0", vp: DESKTOP, tab: null, shot: "demo-home-practice-desktop" },
      { id: "demo-stories-practice-simple", q: "?space=practice&mode=simple&theme=dark&tour=0", vp: DESKTOP, tab: "Try It", shot: "demo-stories-desktop" },
      { id: "demo-wallet-real-simple", q: "?space=real&mode=simple&theme=dark&tour=0", vp: DESKTOP, tab: "My Wallet", shot: "demo-wallet-real-desktop" },
      { id: "demo-wallet-practice-simple", q: "?space=practice&mode=simple&theme=dark&tour=0", vp: DESKTOP, tab: "My Wallet", shot: "demo-wallet-practice-desktop" },
      { id: "demo-activity-practice-simple", q: "?space=practice&mode=simple&theme=dark&tour=0", vp: DESKTOP, tab: "Activity", shot: null },
      { id: "demo-wallet-practice-expert", q: "?space=practice&mode=expert&theme=dark&tour=0", vp: DESKTOP, tab: "My Wallet", shot: null },
      { id: "demo-dev-sandbox-expert", q: "?space=practice&mode=expert&theme=dark&tour=0", vp: DESKTOP, devTab: "Studio Builder", shot: "demo-dev-sandbox-desktop" },
      { id: "demo-dev-merchant-expert", q: "?space=practice&mode=expert&theme=dark&tour=0", vp: DESKTOP, devTab: "Merchant Dashboard", shot: null },
      { id: "demo-home-real-simple-mobile", q: "?space=real&mode=simple&theme=dark&tour=0", vp: MOBILE, tab: null, shot: "demo-home-dark-mobile" },
      { id: "demo-wallet-practice-mobile", q: "?space=practice&mode=simple&theme=light&tour=0", vp: MOBILE, tab: "My Wallet", shot: "demo-wallet-light-mobile" },
    ];

    for (const run of studioRuns) {
      const metrics = await navigateAndAudit(cdp, demoUrl + "/" + run.q, run.vp, {
        screenshotPath: run.shot ? ss(run.shot) : null,
        beforeAudit: async (c) => {
          if (run.tab) {
            // Try top nav or mobile menu
            let ok = await clickByText(c, "header button, nav button", run.tab);
            if (!ok) {
              await clickByText(c, "header button[aria-label*='menu'], .mobile-menu-btn", "");
              await wait(150);
              await clickByText(c, "button", run.tab);
            }
          }
          if (run.devTab) {
            await clickByText(c, "header button", "For developers");
            await wait(200);
            await clickByText(c, "button", run.devTab);
          }
        },
      });
      screens.push({ id: run.id, app: "demo", viewport: run.vp, metrics });
    }

    // --- 2. Mandate Wallet (apps/wallet) ---
    // Onboarding screen (fresh)
    const onboardingMetrics = await navigateAndAudit(cdp, walletUrl + "/", MOBILE, {
      screenshotPath: ss("wallet-onboarding-mobile"),
      waitMs: 800,
    });
    screens.push({ id: "wallet-onboarding-mobile", app: "wallet", viewport: MOBILE, metrics: onboardingMetrics });

    // Complete onboarding (skip/fallback mode for headless Chrome)
    await cdp.eval(`(() => {
      const btns = Array.from(document.querySelectorAll("button"));
      // Step through onboarding: click primary or "Continue without passkey" / "Get started" / "Skip"
      const clickMatch = (re) => {
        const b = Array.from(document.querySelectorAll("button")).find((x) => re.test(x.textContent || ""));
        if (b) { b.click(); return true; }
        return false;
      };
      clickMatch(/get started|set up|continue/i);
    })()`);
    await wait(350);
    await cdp.eval(`(() => {
      const clickMatch = (re) => {
        const b = Array.from(document.querySelectorAll("button")).find((x) => re.test(x.textContent || ""));
        if (b) { b.click(); return true; }
        return false;
      };
      if (!clickMatch(/continue without|fallback|device key|demo|skip|try without/i)) {
        clickMatch(/create|enable|continue/i);
      }
    })()`);
    await wait(600);
    await cdp.eval(`(() => {
      const b = Array.from(document.querySelectorAll("button")).find((x) => /open wallet|start|done|continue|go to/i.test(x.textContent || ""));
      if (b) b.click();
    })()`);
    await wait(600);

    // Ensure space switch confirmation is pre-confirmed for smooth automated switching
    await cdp.eval(`(() => {
      localStorage.setItem("mandate-wallet:space-switch-confirmed", "1");
    })()`);

    const walletRuns = [
      { id: "wallet-passes-real-mobile", space: "real", tab: "Passes", vp: MOBILE, shot: "wallet-passes-real-mobile" },
      { id: "wallet-passes-practice-mobile", space: "practice", tab: "Passes", vp: MOBILE, shot: "wallet-passes-practice-mobile" },
      { id: "wallet-requests-practice-mobile", space: "practice", tab: "Requests", vp: MOBILE, shot: "wallet-requests-practice-mobile" },
      { id: "wallet-requests-real-mobile", space: "real", tab: "Requests", vp: MOBILE, shot: "wallet-requests-real-mobile" },
      { id: "wallet-activity-practice-mobile", space: "practice", tab: "Activity", vp: MOBILE, shot: "wallet-activity-practice-mobile" },
      { id: "wallet-settings-real-mobile", space: "real", tab: "Settings", vp: MOBILE, shot: "wallet-settings-mobile" },
      { id: "wallet-passes-practice-desktop", space: "practice", tab: "Passes", vp: DESKTOP, shot: "wallet-passes-practice-desktop" },
    ];

    for (const run of walletRuns) {
      await cdp.eval(`localStorage.setItem("mandate-wallet:data-space", ${JSON.stringify(run.space)})`);
      const metrics = await navigateAndAudit(cdp, walletUrl + "/", run.vp, {
        screenshotPath: run.shot ? ss(run.shot) : null,
        waitMs: 650,
        beforeAudit: async (c) => {
          if (run.tab) {
            await clickByText(c, "nav.tab-bar button, .tab-bar button", run.tab);
            await wait(300);
          }
        },
      });
      screens.push({ id: run.id, app: "wallet", viewport: run.vp, metrics });
    }
  } finally {
    await close();
    if (demoSrv) demoSrv.server.close();
    if (walletSrv) walletSrv.server.close();
  }

  const scoring = computeScore(screens, staticCopy);
  const report = {
    label: LABEL,
    timestamp: new Date().toISOString(),
    scoring,
    staticCopy,
    screens,
  };

  const jsonPath = path.join(__dirname, `report-${LABEL}.json`);
  const mdPath = path.join(__dirname, `report-${LABEL}.md`);
  fs.writeFileSync(jsonPath, JSON.stringify(report, null, 2));
  fs.writeFileSync(mdPath, formatMarkdown(report));

  // Print concise table
  console.log(`\n=== SLOP CHECK (${LABEL}) ===`);
  console.log(`Slop Score: ${scoring.slopScore} | Passed: ${scoring.passed}/${scoring.totalMetrics} | Screens: ${screens.length}`);
  console.log("----------------------------------------------------------------------");
  for (const [k, m] of Object.entries(scoring.summary)) {
    const status = m.pass ? "PASS" : "FAIL";
    console.log(`${status.padEnd(5)} ${m.label.padEnd(40)} val=${String(m.value).padStart(4)}  max=${String(m.threshold).padStart(4)}  pen=${m.penalty}`);
  }
  console.log("----------------------------------------------------------------------");
  console.log(`Saved: ${jsonPath}`);
  console.log(`Saved: ${mdPath}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
