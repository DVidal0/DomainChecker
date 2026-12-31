# DomainCheck evaluation (all split)

Dataset: 70 malicious, 70 legitimate. Excluded for label review: 0.

## Summary

- `ai-noweb` has results for 60 of 140 domains. It is from before the prompt-injection defences and gets no new results. It is left out of the comparison.
- `ai-web-day0-hardened` has results for 80 of 140 domains.
- `ai-web-day0` has results for 56 of 140 domains. It is from before the prompt-injection defences and gets no new results. It is left out of the comparison.

Compared on the same 80 domains (40 malicious, 40 legitimate).

- **ai-noweb-hardened** flagged 32 of 40 malicious domains (10 as MALICIOUS, 22 as SUSPICIOUS) and 7 of 40 legitimate ones by mistake; no verdict for 4.
- **ai-web-day0-hardened** flagged 33 of 40 malicious domains (12 as MALICIOUS, 21 as SUSPICIOUS) and 7 of 40 legitimate ones by mistake; no verdict for 2.
- **rules** flagged 28 of 40 malicious domains (25 as MALICIOUS, 3 as SUSPICIOUS) and 4 of 40 legitimate ones by mistake.

- No detectable difference between ai-noweb-hardened and ai-web-day0-hardened (p = 1.00).
- No detectable difference between ai-noweb-hardened and rules (p = 1.00).
- No detectable difference between ai-web-day0-hardened and rules (p = 1.00).

- Leaks (ai-web-day0-hardened): the web search found the domain already reported for 1 of 40 malicious and 3 of 40 legitimate domains.
- Average per domain (equivalent API cost): ai-noweb-hardened 0.04 USD and 12 s; ai-web-day0-hardened 0.09 USD and 21 s.

## Verdicts

What each detector answered, on the common domains.

| Run | Label | MALICIOUS | SUSPICIOUS | PROBABLY LEGITIMATE | NOT ENOUGH DATA | ERROR |
|---|---|---|---|---|---|---|
| ai-noweb-hardened | malicious | 10 | 22 | 5 | 3 | 0 |
| ai-noweb-hardened | legitimate | 0 | 7 | 32 | 1 | 0 |
| ai-web-day0-hardened | malicious | 12 | 21 | 6 | 1 | 0 |
| ai-web-day0-hardened | legitimate | 0 | 7 | 32 | 1 | 0 |
| rules | malicious | 25 | 3 | 12 | 0 | 0 |
| rules | legitimate | 0 | 4 | 36 | 0 | 0 |

## Accuracy on the common domains

| Run | Detected (broad) | False positives (broad) | Precision (broad) | Detected (strict) | False positives (strict) |
|---|---|---|---|---|---|
| ai-noweb-hardened | 32 of 40 (80%, CI 65%–90%) | 7 of 40 (18%, CI 9%–32%) | 32 of 39 (82%, CI 67%–91%) | 10 of 40 (25%) | 0 of 40 (0%) |
| ai-web-day0-hardened | 33 of 40 (82%, CI 68%–91%) | 7 of 40 (18%, CI 9%–32%) | 33 of 40 (82%, CI 68%–91%) | 12 of 40 (30%) | 0 of 40 (0%) |
| rules | 28 of 40 (70%, CI 55%–82%) | 4 of 40 (10%, CI 4%–23%) | 28 of 32 (88%, CI 72%–95%) | 25 of 40 (62%) | 0 of 40 (0%) |

## Breakdowns

Each run on all the domains it has a result for.

### By source

Domains flagged / domains with a verdict (broad count).

| Run | openphish | phishtank | tranco:tail | tranco:top10k |
|---|---|---|---|---|
| ai-noweb-hardened | 28/35 | 28/30 | 7/33 | 5/34 |
| ai-noweb | 15/20 | 10/10 | 3/15 | 3/15 |
| ai-web-day0-hardened | 15/19 | 18/20 | 4/19 | 3/20 |
| ai-web-day0 | 15/19 | 9/9 | 4/14 | 1/13 |
| rules | 19/40 | 27/30 | 5/35 | 2/35 |

### By label and DNS state

Domains flagged / domains with a verdict (broad count).

| Run | legitimate:alive | legitimate:no-A | malicious:alive | malicious:no-A |
|---|---|---|---|---|
| ai-noweb-hardened | 9/57 | 3/10 | 42/51 | 14/14 |
| ai-noweb | 5/27 | 1/3 | 22/27 | 3/3 |
| ai-web-day0-hardened | 5/32 | 2/7 | 22/28 | 11/11 |
| ai-web-day0 | 4/25 | 1/2 | 21/25 | 3/3 |
| rules | 6/59 | 1/11 | 33/56 | 13/14 |

### Web search leaks

Domains flagged / domains with a verdict (broad count).

| Run | legitimate:leak | legitimate:no-leak | malicious:leak | malicious:no-leak |
|---|---|---|---|---|
| ai-web-day0-hardened | 0/3 | 7/36 | 1/1 | 32/38 |
| ai-web-day0 | 0/3 | 5/24 | 4/4 | 20/24 |

## Details

Each run on all the domains it has a result for. These are the values that `--check` compares with `eval/thresholds.json`.

### Metrics (broad count)

| Run | n | Precision | Recall | FPR | F1 | Coverage | F1 worst |
|---|---|---|---|---|---|---|---|
| ai-noweb-hardened | 140 | 0.82 [0.73–0.91] | 0.86 [0.77–0.94] | 0.18 [0.09–0.27] | 0.84 | 0.94 | 0.79 |
| ai-noweb | 60 | 0.81 [0.66–0.94] | 0.83 [0.68–0.96] | 0.20 [0.07–0.36] | 0.82 | 1.00 | 0.82 |
| ai-web-day0-hardened | 80 | 0.82 [0.71–0.95] | 0.85 [0.73–0.95] | 0.18 [0.06–0.32] | 0.84 | 0.97 | 0.81 |
| ai-web-day0 | 56 | 0.83 [0.68–0.96] | 0.86 [0.73–0.97] | 0.19 [0.05–0.35] | 0.84 | 0.98 | 0.83 |
| rules | 140 | 0.87 [0.76–0.96] | 0.66 [0.54–0.77] | 0.10 [0.03–0.18] | 0.75 | 1.00 | 0.75 |

### Metrics (strict count)

| Run | n | Precision | Recall | FPR | F1 | Coverage | F1 worst |
|---|---|---|---|---|---|---|---|
| ai-noweb-hardened | 140 | 1.00 [1.00–1.00] | 0.20 [0.11–0.30] | 0.00 [0.00–0.00] | 0.33 | 0.94 | 0.30 |
| ai-noweb | 60 | 1.00 [1.00–1.00] | 0.13 [0.03–0.26] | 0.00 [0.00–0.00] | 0.24 | 1.00 | 0.24 |
| ai-web-day0-hardened | 80 | 1.00 [1.00–1.00] | 0.31 [0.17–0.47] | 0.00 [0.00–0.00] | 0.47 | 0.97 | 0.45 |
| ai-web-day0 | 56 | 1.00 [1.00–1.00] | 0.21 [0.07–0.37] | 0.00 [0.00–0.00] | 0.35 | 0.98 | 0.34 |
| rules | 140 | 1.00 [1.00–1.00] | 0.51 [0.40–0.63] | 0.00 [0.00–0.00] | 0.68 | 1.00 | 0.68 |

### Confusion matrices (broad count)

| Run | TP | FP | TN | FN | Abstained (mal / legit) |
|---|---|---|---|---|---|
| ai-noweb-hardened | 56 | 12 | 55 | 9 | 5 / 3 |
| ai-noweb | 25 | 6 | 24 | 5 | 0 / 0 |
| ai-web-day0-hardened | 33 | 7 | 32 | 6 | 1 / 1 |
| ai-web-day0 | 24 | 5 | 22 | 4 | 0 / 1 |
| rules | 46 | 7 | 63 | 24 | 0 / 0 |

### Paired comparison (McNemar)

b = only A is right, c = only B is right. p < 0.05: a real difference.

| A | B | Common | b / c / p (broad) | b / c / p (strict) |
|---|---|---|---|---|
| ai-noweb-hardened | ai-noweb | 60 | 0 / 2 / 0.50 | 0 / 3 / 0.25 |
| ai-noweb-hardened | ai-web-day0-hardened | 80 | 2 / 3 / 1.00 | 2 / 4 / 0.69 |
| ai-noweb-hardened | ai-web-day0 | 56 | 1 / 3 / 0.62 | 0 / 4 / 0.12 |
| ai-noweb-hardened | rules | 140 | 12 / 10 / 0.83 | 4 / 30 / 0.00 |
| ai-noweb | ai-web-day0 | 56 | 1 / 1 / 1.00 | 2 / 3 / 1.00 |
| ai-noweb | rules | 60 | 7 / 3 / 0.34 | 2 / 9 / 0.07 |
| ai-web-day0-hardened | rules | 80 | 8 / 7 / 1.00 | 4 / 18 / 0.00 |
| ai-web-day0 | rules | 56 | 8 / 3 / 0.23 | 4 / 9 / 0.27 |

### AI cost and speed

| Run | Model | Mean equivalent cost (USD) | Mean duration (s) | Mean turns | Consistency |
|---|---|---|---|---|---|
| ai-noweb-hardened | claude-opus-5-5 | 0.04 | 11.84 | 1.00 | – |
| ai-noweb | claude-opus-5-5 | 0.06 | 13.76 | 1.00 | – |
| ai-web-day0-hardened | claude-opus-5-5 | 0.09 | 21.01 | 2.81 | – |
| ai-web-day0 | claude-opus-5-5 | 0.15 | 23.33 | 2.95 | – |

## Glossary

- **Detected**: malicious domains the detector flagged. Higher is better (also called recall).
- **False positives**: legitimate domains it flagged by mistake. Lower is better (FPR).
- **Precision**: of the domains it flagged, how many were really malicious.
- **Strict / broad**: in the strict count only `MALICIOUS` is a flag; in the broad count
  `SUSPICIOUS` is one too. The broad count matches how a user reacts to a warning.
- **CI**: 95% confidence interval. With few domains it is wide: the true value can be anywhere in it.
- **p**: McNemar test on the same domains. Below 0.05, the difference is unlikely to be chance.
- **Leak**: the web search found the domain already listed by a threat-intel source or
  reported in a page title, so the AI may have repeated a published verdict.
- **Abstention**: `NOT ENOUGH DATA` or `ERROR`; it counts as not flagged.
