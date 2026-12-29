# Mandate Protocol Slop Check

Repeatable, zero-dependency UI and copy quality checker for **Mandate Studio** (`apps/demo`) and **Mandate Wallet** (`apps/wallet`).

## What it does

1. Serves the built `apps/demo/dist` and `apps/wallet/dist` bundles locally (or audits custom URLs via `--demo-url` / `--wallet-url`).
2. Drives headless Chrome over CDP at desktop (`1440x900`) and mobile (`390x844`) across Real and Practice spaces, Simple and Expert modes, and dark and light themes.
3. Measures live DOM and computed-style tells (gradients, glows, glass blur, distinct colors/font sizes/weights/radii/shadows, pill overload, stacked banners, animated/pulsing dots, border+shadow cards, competing primary buttons, above-fold density, horizontal overflow, console errors).
4. Statically scans source copy across `apps/demo/src` and `apps/wallet/src` for AI copy tells (em/en dashes, AI vocabulary, "not just X, but Y", slogan headlines, Title Case headings, exclamation marks, dashes in headings, forced triplets, superlatives, vague claims without numbers, parenthetical asides, decorative emojis).
5. Computes a weighted **Slop Score** (`0` = clean, higher = sloppier) and writes `report-<label>.json` and `report-<label>.md`.

> **Honesty note:** These metrics are automated heuristics for common AI-generated UI and copy tells. Passing every threshold does not guarantee great design on its own; always inspect screenshots alongside the report.

## Running

Build both apps first, then run:

```bash
node tools/slop-check/slop-check.mjs --label check
```

With screenshots:

```bash
node tools/slop-check/slop-check.mjs --label check --screenshots-dir /tmp/slop-screens
```

## CI usage (optional)

```bash
cd apps/demo && npm run build && cd ../wallet && npm run build && cd ../..
node tools/slop-check/slop-check.mjs --label ci
```

## Scorer Changelog

- **v0.7.0 accuracy fix:** `isVisible()` now excludes non-`<summary>` descendants of closed `<details>` elements (`details:not([open])`), which Chromium hides via `content-visibility: hidden` rather than `display: none`. Thresholds and weights are unchanged.
