# Slop Check Report (after)

- **Generated:** 2026-12-29T12:04:43.607Z
- **Slop Score:** **48.4** (0 = clean, higher = sloppier)
- **Metrics Passed:** 26 / 35
- **Screens Audited:** 20

> Note: These metrics are automated heuristics for common AI-generated UI and copy tells. They complement visual review rather than replace it.

## Overall Metrics

| Metric | Value | Threshold | Penalty | Status |
| --- | ---: | ---: | ---: | --- |
| Gradient backgrounds | 0 | <= 0 | 0 | PASS |
| Purple/blue/cyan gradients | 0 | <= 0 | 0 | PASS |
| Gradient text | 0 | <= 0 | 0 | PASS |
| Gradient buttons | 0 | <= 0 | 0 | PASS |
| Glow box-shadows | 0 | <= 0 | 0 | PASS |
| Glassmorphism backdrop-filter blur | 0 | <= 0 | 0 | PASS |
| Text shadows | 0 | <= 0 | 0 | PASS |
| Distinct colors | 31 | <= 16 | 15 | FAIL |
| Distinct font sizes | 8 | <= 7 | 2 | FAIL |
| Distinct font weights | 4 | <= 3 | 2 | FAIL |
| Distinct border radii | 4 | <= 4 | 0 | PASS |
| Distinct box shadows | 0 | <= 2 | 0 | PASS |
| Pills / badges / chips | 13 | <= 6 | 10.5 | FAIL |
| Icons per screen | 27 | <= 16 | 5.5 | FAIL |
| Stacked banners above fold | 2 | <= 1 | 4 | FAIL |
| Decorative emojis (rendered) | 0 | <= 0 | 0 | PASS |
| Animated / pulsing elements | 0 | <= 0 | 0 | PASS |
| Cards with both border & shadow (%) | 0 | <= 0 | 0 | PASS |
| Competing primary buttons | 2 | <= 1 | 4 | FAIL |
| Above-fold words (desktop) | 251 | <= 170 | 4.1 | FAIL |
| Above-fold words (mobile) | 141 | <= 115 | 1.3 | FAIL |
| Horizontal overflow screens | 0 | <= 0 | 0 | PASS |
| Console / page errors | 0 | <= 0 | 0 | PASS |
| Em/en dashes in copy | 0 | <= 0 | 0 | PASS |
| AI vocabulary words | 0 | <= 0 | 0 | PASS |
| "Not just X, but Y" patterns | 0 | <= 0 | 0 | PASS |
| Slogan / hype headlines | 0 | <= 0 | 0 | PASS |
| Title Case headings (rendered) | 0 | <= 0 | 0 | PASS |
| Exclamation marks in copy | 0 | <= 0 | 0 | PASS |
| Dashes inside headings | 0 | <= 0 | 0 | PASS |
| Forced marketing triplets | 0 | <= 0 | 0 | PASS |
| Marketing superlatives | 0 | <= 0 | 0 | PASS |
| Vague claims without numbers | 0 | <= 0 | 0 | PASS |
| Parentheses used as dashes (4+ words) | 0 | <= 0 | 0 | PASS |
| Decorative emojis (source) | 0 | <= 0 | 0 | PASS |

## Per-Screen Summary

| Screen | Viewport | Grads | Glows | Blur | Colors | Sizes | Pills | Icons | Banners | Border+Shadow% | Words | Overflow |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| demo-home-real-simple-dark | 1440x900 | 0 | 0 | 0 | 10 | 8 | 0 | 9 | 0 | 0% | 205 | 0 |
| demo-home-real-simple-light | 1440x900 | 0 | 0 | 0 | 9 | 8 | 0 | 9 | 0 | 0% | 205 | 0 |
| demo-home-practice-simple-dark | 1440x900 | 0 | 0 | 0 | 13 | 8 | 1 | 9 | 1 | 0% | 183 | 0 |
| demo-stories-practice-simple | 1440x900 | 0 | 0 | 0 | 14 | 5 | 1 | 12 | 1 | 0% | 128 | 0 |
| demo-wallet-real-simple | 1440x900 | 0 | 0 | 0 | 17 | 6 | 1 | 22 | 0 | 0% | 190 | 0 |
| demo-wallet-practice-simple | 1440x900 | 0 | 0 | 0 | 29 | 6 | 4 | 21 | 1 | 0% | 222 | 0 |
| demo-activity-practice-simple | 1440x900 | 0 | 0 | 0 | 15 | 5 | 1 | 9 | 2 | 0% | 99 | 0 |
| demo-wallet-practice-expert | 1440x900 | 0 | 0 | 0 | 31 | 6 | 4 | 23 | 1 | 0% | 215 | 0 |
| demo-dev-sandbox-expert | 1440x900 | 0 | 0 | 0 | 17 | 7 | 13 | 23 | 1 | 0% | 251 | 0 |
| demo-dev-merchant-expert | 1440x900 | 0 | 0 | 0 | 17 | 6 | 9 | 13 | 1 | 0% | 203 | 0 |
| demo-home-real-simple-mobile | 390x844 | 0 | 0 | 0 | 10 | 8 | 0 | 8 | 0 | 0% | 81 | 0 |
| demo-wallet-practice-mobile | 390x844 | 0 | 0 | 0 | 26 | 5 | 4 | 20 | 1 | 0% | 129 | 0 |
| wallet-onboarding-mobile | 390x844 | 0 | 0 | 0 | 8 | 5 | 2 | 2 | 0 | 0% | 48 | 0 |
| wallet-passes-real-mobile | 390x844 | 0 | 0 | 0 | 11 | 4 | 0 | 9 | 0 | 0% | 91 | 0 |
| wallet-passes-practice-mobile | 390x844 | 0 | 0 | 0 | 27 | 5 | 11 | 27 | 0 | 0% | 141 | 0 |
| wallet-requests-practice-mobile | 390x844 | 0 | 0 | 0 | 14 | 5 | 0 | 7 | 0 | 0% | 55 | 0 |
| wallet-requests-real-mobile | 390x844 | 0 | 0 | 0 | 15 | 5 | 0 | 11 | 0 | 0% | 126 | 0 |
| wallet-activity-practice-mobile | 390x844 | 0 | 0 | 0 | 15 | 5 | 0 | 9 | 0 | 0% | 46 | 0 |
| wallet-settings-real-mobile | 390x844 | 0 | 0 | 0 | 17 | 4 | 2 | 20 | 0 | 0% | 103 | 0 |
| wallet-passes-practice-desktop | 1440x900 | 0 | 0 | 0 | 27 | 5 | 11 | 27 | 0 | 0% | 162 | 0 |
