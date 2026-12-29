# Slop Check Report (before)

- **Generated:** 2026-12-29T11:54:28.516Z
- **Slop Score:** **450.5** (0 = clean, higher = sloppier)
- **Metrics Passed:** 9 / 35
- **Screens Audited:** 20

> Note: These metrics are automated heuristics for common AI-generated UI and copy tells. They complement visual review rather than replace it.

## Overall Metrics

| Metric | Value | Threshold | Penalty | Status |
| --- | ---: | ---: | ---: | --- |
| Gradient backgrounds | 11 | <= 0 | 33 | FAIL |
| Purple/blue/cyan gradients | 7 | <= 0 | 28 | FAIL |
| Gradient text | 0 | <= 0 | 0 | PASS |
| Gradient buttons | 2 | <= 0 | 8 | FAIL |
| Glow box-shadows | 4 | <= 0 | 16 | FAIL |
| Glassmorphism backdrop-filter blur | 2 | <= 0 | 6 | FAIL |
| Text shadows | 0 | <= 0 | 0 | PASS |
| Distinct colors | 31 | <= 16 | 15 | FAIL |
| Distinct font sizes | 15 | <= 7 | 16 | FAIL |
| Distinct font weights | 5 | <= 3 | 4 | FAIL |
| Distinct border radii | 10 | <= 4 | 12 | FAIL |
| Distinct box shadows | 5 | <= 2 | 6 | FAIL |
| Pills / badges / chips | 13 | <= 6 | 10.5 | FAIL |
| Icons per screen | 32 | <= 16 | 8 | FAIL |
| Stacked banners above fold | 5 | <= 1 | 16 | FAIL |
| Decorative emojis (rendered) | 0 | <= 0 | 0 | PASS |
| Animated / pulsing elements | 1 | <= 0 | 4 | FAIL |
| Cards with both border & shadow (%) | 34.6 | <= 0 | 5.2 | FAIL |
| Competing primary buttons | 2 | <= 1 | 4 | FAIL |
| Above-fold words (desktop) | 267 | <= 170 | 4.9 | FAIL |
| Above-fold words (mobile) | 143 | <= 115 | 1.4 | FAIL |
| Horizontal overflow screens | 0 | <= 0 | 0 | PASS |
| Console / page errors | 0 | <= 0 | 0 | PASS |
| Em/en dashes in copy | 82 | <= 0 | 123 | FAIL |
| AI vocabulary words | 1 | <= 0 | 3 | FAIL |
| "Not just X, but Y" patterns | 0 | <= 0 | 0 | PASS |
| Slogan / hype headlines | 1 | <= 0 | 5 | FAIL |
| Title Case headings (rendered) | 17 | <= 0 | 34 | FAIL |
| Exclamation marks in copy | 7 | <= 0 | 10.5 | FAIL |
| Dashes inside headings | 12 | <= 0 | 36 | FAIL |
| Forced marketing triplets | 0 | <= 0 | 0 | PASS |
| Marketing superlatives | 0 | <= 0 | 0 | PASS |
| Vague claims without numbers | 1 | <= 0 | 3 | FAIL |
| Parentheses used as dashes (4+ words) | 38 | <= 0 | 38 | FAIL |
| Decorative emojis (source) | 0 | <= 0 | 0 | PASS |

## Per-Screen Summary

| Screen | Viewport | Grads | Glows | Blur | Colors | Sizes | Pills | Icons | Banners | Border+Shadow% | Words | Overflow |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| demo-home-real-simple-dark | 1440x900 | 4 | 1 | 1 | 22 | 10 | 2 | 32 | 0 | 43% | 193 | 0 |
| demo-home-real-simple-light | 1440x900 | 4 | 1 | 1 | 20 | 10 | 2 | 32 | 0 | 43% | 193 | 0 |
| demo-home-practice-simple-dark | 1440x900 | 5 | 1 | 1 | 21 | 10 | 2 | 32 | 0 | 43% | 194 | 0 |
| demo-stories-practice-simple | 1440x900 | 4 | 1 | 1 | 15 | 8 | 1 | 19 | 0 | 0% | 140 | 0 |
| demo-wallet-real-simple | 1440x900 | 3 | 1 | 1 | 22 | 11 | 2 | 30 | 0 | 63% | 197 | 0 |
| demo-wallet-practice-simple | 1440x900 | 7 | 1 | 1 | 30 | 11 | 4 | 29 | 0 | 100% | 236 | 0 |
| demo-activity-practice-simple | 1440x900 | 4 | 1 | 1 | 17 | 8 | 1 | 16 | 1 | 0% | 111 | 0 |
| demo-wallet-practice-expert | 1440x900 | 7 | 2 | 2 | 31 | 11 | 4 | 31 | 0 | 100% | 230 | 0 |
| demo-dev-sandbox-expert | 1440x900 | 6 | 1 | 2 | 20 | 10 | 13 | 30 | 0 | 56% | 267 | 0 |
| demo-dev-merchant-expert | 1440x900 | 4 | 1 | 2 | 20 | 11 | 9 | 20 | 0 | 0% | 216 | 0 |
| demo-home-real-simple-mobile | 390x844 | 4 | 1 | 2 | 22 | 10 | 0 | 29 | 0 | 43% | 112 | 0 |
| demo-wallet-practice-mobile | 390x844 | 7 | 1 | 2 | 28 | 11 | 3 | 26 | 0 | 71% | 143 | 0 |
| wallet-onboarding-mobile | 390x844 | 2 | 1 | 0 | 6 | 8 | 2 | 2 | 0 | 0% | 48 | 0 |
| wallet-passes-real-mobile | 390x844 | 4 | 1 | 2 | 19 | 9 | 0 | 14 | 5 | 0% | 118 | 0 |
| wallet-passes-practice-mobile | 390x844 | 11 | 4 | 2 | 28 | 15 | 9 | 32 | 5 | 40% | 139 | 0 |
| wallet-requests-practice-mobile | 390x844 | 6 | 2 | 2 | 14 | 10 | 0 | 13 | 5 | 0% | 75 | 0 |
| wallet-requests-real-mobile | 390x844 | 4 | 1 | 2 | 18 | 9 | 0 | 15 | 5 | 50% | 129 | 0 |
| wallet-activity-practice-mobile | 390x844 | 4 | 0 | 2 | 15 | 9 | 0 | 13 | 5 | 0% | 62 | 0 |
| wallet-settings-real-mobile | 390x844 | 3 | 0 | 2 | 21 | 10 | 2 | 24 | 5 | 0% | 110 | 0 |
| wallet-passes-practice-desktop | 1440x900 | 11 | 4 | 2 | 28 | 15 | 11 | 32 | 0 | 40% | 151 | 0 |
