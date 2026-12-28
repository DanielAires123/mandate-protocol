# Mandate Protocol v0.1 — Design System Specification

> **Aesthetic Direction:** Dark developer-grade security console inspired by **Linear**, **Stripe Dashboard**, and **Cloudflare Zero Trust**. High signal-to-noise ratio, crisp 1px hairlines, tabular cryptographic precision, and unmistakable kill-switch ergonomics.

---

## 1. Visual Principles

1. **Cryptographic Transparency:** Never hide verification behind a generic spinner or green checkmark. Always expose the key thumbprint, exact policy check trace, and raw verifiable JSON receipt on demand.
2. **Dark-First, Low-Glare Surfaces:** Security operators and developers inspect logs and keys in dark environments. Use layered slate-charcoal elevations rather than pure `#000000` to preserve depth without harsh contrast halation.
3. **Unambiguous State Semantics:** Every delegation state (`ACTIVE`, `REVOKED`, `EXPIRED`) and every verifier verdict (`ALLOWED`, `BLOCKED`) maps to a single, consistent color + icon + monospace reason code.
4. **Zero-Friction Kill-Switch:** Revocation is the user's ultimate safety lever. It must be immediately discoverable, visually distinct from routine actions, and provide instant, irreversible confirmation.

---

## 2. Color Palette & Surface Hierarchy

All colors are defined as CSS custom properties in `apps/demo/src/styles/tokens.css`.

| Token | Hex | Role |
| :--- | :--- | :--- |
| `--bg-canvas` | `#090A0F` | App shell background |
| `--bg-surface` | `#0F1118` | Primary cards, panels, vault container |
| `--bg-elevated` | `#161925` | Nested inputs, code blocks, active rows |
| `--bg-hover` | `#1D2233` | Interactive hover states |
| `--border-subtle` | `#222738` | Default 1px panel & divider hairlines |
| `--border-strong` | `#323952` | Focused inputs, active tab outlines |
| `--text-primary` | `#F3F4F6` | Headings, primary values, active labels |
| `--text-secondary` | `#9CA3AF` | Descriptions, secondary metadata |
| `--text-muted` | `#6B7280` | Timestamps, placeholders, subtle captions |
| `--accent-indigo` | `#6366F1` | Primary brand action (Sign Mandate, active tab) |
| `--accent-indigo-hover` | `#818CF8` | Hover state for primary actions |
| `--accent-cyan` | `#06B6D4` | Cryptographic keys, thumbprints, WebCrypto indicators |
| `--status-allow` | `#10B981` | `ACTIVE` mandates, `ALLOWED` verdicts, passed checks |
| `--status-allow-bg` | `rgba(16, 185, 129, 0.12)` | Translucent badge/banner fill |
| `--status-warn` | `#F59E0B` | Low budget (<25%), expiring TTL (<2 min), attack toggles |
| `--status-warn-bg` | `rgba(245, 158, 11, 0.12)` | Translucent warning fill |
| `--status-block` | `#EF4444` | `BLOCKED` verdicts, `REVOKED` state, Kill-Switch button |
| `--status-block-bg` | `rgba(239, 68, 68, 0.12)` | Translucent error/revocation fill |

---

## 3. Typography

- **UI Sans:** `'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif`
- **Cryptographic & Code Mono:** `'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace`
- **Tabular Numerals:** Apply `font-variant-numeric: tabular-nums` to all spend limits, remaining budgets, verification timings (`ms`), and live TTL countdown timers so digits never jitter on tick.

| Scale | Size / Line-Height | Weight | Usage |
| :--- | :--- | :--- | :--- |
| `display` | `24px / 32px` | 600 | App header / tab hero title |
| `section` | `16px / 24px` | 600 | Step headers (Step 1, Step 2, Step 3) |
| `body` | `14px / 20px` | 400–500 | Form labels, descriptions, table cells |
| `caption` | `12px / 16px` | 500 | Metadata, badges, helper hints |
| `mono-sm` | `12px / 18px` | 400–500 | JWK thumbprints, nonces, JSON receipts, code |

---

## 4. Status Badges & Decision Pills

Badges always combine **a 6px status dot or crisp 12px icon + uppercase monospace label** so color is never the sole indicator:

- **Mandate Lifecycle:**
  - `ACTIVE` — Emerald text (`#34D399`), `--status-allow-bg`, pulsing 6px dot
  - `REVOKED` — Crimson text (`#F87171`), `--status-block-bg`, solid slash icon
  - `EXPIRED` — Muted slate text (`#9CA3AF`), subtle border, clock icon
- **Verifier Decisions:**
  - `ALLOWED` — Emerald pill with shield-check icon
  - `BLOCKED · AMOUNT_EXCEEDED` — Crimson pill with shield-alert icon
  - `BLOCKED · SCOPE_DENIED` — Crimson pill with shield-x icon
  - `BLOCKED · MANDATE_REVOKED` — Crimson pill with power-off icon
  - `BLOCKED · INVALID_SIGNATURE` — Crimson pill with key-round icon
  - `BLOCKED · REPLAY_DETECTED` — Crimson pill with repeat icon

---

## 5. Mandate Card Anatomy (Kill-Switch Vault)

Each active or historical mandate card in the Human Kill-Switch Vault follows a fixed 4-band layout:

1. **Identity Header:** Agent name (bold) + auth method badge (`Passkey` or `ECDSA P-256`) on the left; lifecycle status pill (`ACTIVE` / `REVOKED` / `EXPIRED`) on the right.
2. **Cryptographic Binding Strip:** Monospace `mandate_id` (truncated with copy), Human key thumbprint, and Agent public key thumbprint (`sha256:…`).
3. **Policy & Live Telemetry:**
   - Scope chips (`purchase`, `crm:read`, etc.)
   - **Budget Progress Bar:** Shows `€remaining / €max` in tabular figures; transitions from Emerald → Amber (<25% remaining) → Crimson (0% or revoked).
   - **Live TTL Countdown:** Ticks every second (`14m 32s remaining`).
4. **Action Footer (Kill-Switch Ergonomics):**
   - Full-width or right-aligned prominent **`Revoke Now (Kill-Switch)`** button in crimson outline/fill with a power icon.
   - Instant execution: no modal friction in the sandbox (one click flips the revocation bit, updates the vault immediately, and logs a revocation event). Once revoked, the button locks into a disabled `Revoked at HH:MM:SS` confirmation state.

---

## 6. Verification Trace & Receipt Viewer

After every simulated AI agent action, the simulator renders:
- **Verdict Banner:** High-contrast Emerald (`ALLOWED`) or Crimson (`BLOCKED`) banner displaying the decision, reason code, and total verification time in milliseconds.
- **7-Step Policy Pipeline:** Compact vertical checklist showing each real check (`Human Signature`, `Agent Signature`, `Nonce Replay`, `Revocation Status`, `TTL Expiry`, `Scope Policy`, `Spend Budget`) with `PASS`, `FAIL`, or `SKIPPED` indicators.
- **Expandable Signed JSON Receipt:** Monospace viewer with copy button, showing the verifier-signed `ExecutionReceipt` including `verifier_signature` and `verifier_key_id`.

---

## 7. Accessibility & Ergonomics

- **Contrast:** Primary text (`#F3F4F6`) on `#0F1118` achieves **17.4:1** (WCAG AAA). Secondary text (`#9CA3AF`) achieves **7.3:1** (WCAG AAA). Status pills use high-luminance foregrounds (`#34D399`, `#F87171`, `#FBBF24`) against dark translucent fills (>7:1).
- **Live Regions:** Verification verdict banners and Kill-Switch revocation confirmations use `aria-live="polite"` so screen readers announce every allow/block decision.
- **Keyboard & Focus:** All tabs, scope chips, attack toggles, and buttons support full keyboard navigation with a crisp `2px solid #6366F1` focus-visible ring (`2px` offset).
- **Reduced Motion:** Pulsing active dots and transitions honor `@media (prefers-reduced-motion: reduce)`.
