# DomainCheck evaluation (all split)

Dataset: 60 malicious, 60 legitimate. Excluded for label review: 0.

## Summary

- `ai-noweb` has results for 60 of 120 domains. It is from before the prompt-injection defences and gets no new results. It is left out of the comparison.
- `ai-web-day0-hardened` has results for 60 of 120 domains.
- `ai-web-day0` has results for 56 of 120 domains. It is from before the prompt-injection defences and gets no new results. It is left out of the comparison.

Compared on the same 60 domains (30 malicious, 30 legitimate).

- **ai-noweb-hardened** flagged 25 of 30 malicious domains (5 as MALICIOUS, 20 as SUSPICIOUS) and 6 of 30 legitimate ones by mistake; no verdict for 4.
- **ai-web-day0-hardened** flagged 27 of 30 malicious domains (8 as MALICIOUS, 19 as SUSPICIOUS) and 5 of 30 legitimate ones by mistake; no verdict for 2.
- **rules** flagged 22 of 30 malicious domains (21 as MALICIOUS, 1 as SUSPICIOUS) and 3 of 30 legitimate ones by mistake.

- No detectable difference between ai-noweb-hardened and ai-web-day0-hardened (p = 0.25).
- No detectable difference between ai-noweb-hardened and rules (p = 1.00).
- No detectable difference between ai-web-day0-hardened and rules (p = 0.75).

- Leaks (ai-web-day0-hardened): the web search found the domain already reported for 1 of 30 malicious and 3 of 30 legitimate domains.
- Average per domain (equivalent API cost): ai-noweb-hardened 0.04 USD and 12 s; ai-web-day0-hardened 0.09 USD and 21 s.

## Verdicts

What each detector answered, on the common domains.

| Run | Label | MALICIOUS | SUSPICIOUS | PROBABLY LEGITIMATE | NOT ENOUGH DATA | ERROR |
|---|---|---|---|---|---|---|
| ai-noweb-hardened | malicious | 5 | 20 | 2 | 3 | 0 |
| ai-noweb-hardened | legitimate | 0 | 6 | 23 | 1 | 0 |
| ai-web-day0-hardened | malicious | 8 | 19 | 2 | 1 | 0 |
| ai-web-day0-hardened | legitimate | 0 | 5 | 24 | 1 | 0 |
| rules | malicious | 21 | 1 | 8 | 0 | 0 |
| rules | legitimate | 0 | 3 | 27 | 0 | 0 |

## Accuracy on the common domains

| Run | Detected (broad) | False positives (broad) | Precision (broad) | Detected (strict) | False positives (strict) |
|---|---|---|---|---|---|
| ai-noweb-hardened | 25 of 30 (83%, CI 66%–93%) | 6 of 30 (20%, CI 10%–37%) | 25 of 31 (81%, CI 64%–91%) | 5 of 30 (17%) | 0 of 30 (0%) |
| ai-web-day0-hardened | 27 of 30 (90%, CI 74%–97%) | 5 of 30 (17%, CI 7%–34%) | 27 of 32 (84%, CI 68%–93%) | 8 of 30 (27%) | 0 of 30 (0%) |
| rules | 22 of 30 (73%, CI 56%–86%) | 3 of 30 (10%, CI 3%–26%) | 22 of 25 (88%, CI 70%–96%) | 21 of 30 (70%) | 0 of 30 (0%) |

## Breakdowns

Each run on all the domains it has a result for.

### By source

Domains flagged / domains with a verdict (broad count).

| Run | openphish | phishtank | tranco:tail | tranco:top10k |
|---|---|---|---|---|
| ai-noweb-hardened | 24/30 | 25/25 | 6/28 | 5/29 |
| ai-noweb | 15/20 | 10/10 | 3/15 | 3/15 |
| ai-web-day0-hardened | 12/14 | 15/15 | 2/14 | 3/15 |
| ai-web-day0 | 15/19 | 9/9 | 4/14 | 1/13 |
| rules | 17/35 | 23/25 | 4/30 | 2/30 |

### By label and DNS state

Domains flagged / domains with a verdict (broad count).

| Run | legitimate:alive | legitimate:no-A | malicious:alive | malicious:no-A |
|---|---|---|---|---|
| ai-noweb-hardened | 8/49 | 3/8 | 38/44 | 11/11 |
| ai-noweb | 5/27 | 1/3 | 22/27 | 3/3 |
| ai-web-day0-hardened | 3/24 | 2/5 | 19/21 | 8/8 |
| ai-web-day0 | 4/25 | 1/2 | 21/25 | 3/3 |
| rules | 5/51 | 1/9 | 30/49 | 10/11 |

### Web search leaks

Domains flagged / domains with a verdict (broad count).

| Run | legitimate:leak | legitimate:no-leak | malicious:leak | malicious:no-leak |
|---|---|---|---|---|
| ai-web-day0-hardened | 0/3 | 5/26 | 1/1 | 26/28 |
| ai-web-day0 | 0/3 | 5/24 | 4/4 | 20/24 |

## Details

Each run on all the domains it has a result for. These are the values that `--check` compares with `eval/thresholds.json`.

### Metrics (broad count)

| Run | n | Precision | Recall | FPR | F1 | Coverage | F1 worst |
|---|---|---|---|---|---|---|---|
| ai-noweb-hardened | 120 | 0.82 [0.72–0.91] | 0.89 [0.81–0.96] | 0.19 [0.10–0.30] | 0.85 | 0.93 | 0.80 |
| ai-noweb | 60 | 0.81 [0.66–0.94] | 0.83 [0.68–0.96] | 0.20 [0.07–0.36] | 0.82 | 1.00 | 0.82 |
| ai-web-day0-hardened | 60 | 0.84 [0.71–0.97] | 0.93 [0.83–1.00] | 0.17 [0.04–0.32] | 0.89 | 0.97 | 0.86 |
| ai-web-day0 | 56 | 0.83 [0.68–0.96] | 0.86 [0.73–0.97] | 0.19 [0.05–0.35] | 0.84 | 0.98 | 0.83 |
| rules | 120 | 0.87 [0.76–0.96] | 0.67 [0.54–0.78] | 0.10 [0.03–0.19] | 0.75 | 1.00 | 0.75 |

### Metrics (strict count)

| Run | n | Precision | Recall | FPR | F1 | Coverage | F1 worst |
|---|---|---|---|---|---|---|---|
| ai-noweb-hardened | 120 | 1.00 [1.00–1.00] | 0.15 [0.05–0.25] | 0.00 [0.00–0.00] | 0.25 | 0.93 | 0.23 |
| ai-noweb | 60 | 1.00 [1.00–1.00] | 0.13 [0.03–0.26] | 0.00 [0.00–0.00] | 0.24 | 1.00 | 0.24 |
| ai-web-day0-hardened | 60 | 1.00 [1.00–1.00] | 0.28 [0.12–0.46] | 0.00 [0.00–0.00] | 0.43 | 0.97 | 0.41 |
| ai-web-day0 | 56 | 1.00 [1.00–1.00] | 0.21 [0.07–0.37] | 0.00 [0.00–0.00] | 0.35 | 0.98 | 0.34 |
| rules | 120 | 1.00 [1.00–1.00] | 0.53 [0.40–0.67] | 0.00 [0.00–0.00] | 0.70 | 1.00 | 0.70 |

### Confusion matrices (broad count)

| Run | TP | FP | TN | FN | Abstained (mal / legit) |
|---|---|---|---|---|---|
| ai-noweb-hardened | 49 | 11 | 46 | 6 | 5 / 3 |
| ai-noweb | 25 | 6 | 24 | 5 | 0 / 0 |
| ai-web-day0-hardened | 27 | 5 | 24 | 2 | 1 / 1 |
| ai-web-day0 | 24 | 5 | 22 | 4 | 0 / 1 |
| rules | 40 | 6 | 54 | 20 | 0 / 0 |

### Paired comparison (McNemar)

b = only A is right, c = only B is right. p < 0.05: a real difference.

| A | B | Common | b / c / p (broad) | b / c / p (strict) |
|---|---|---|---|---|
| ai-noweb-hardened | ai-noweb | 60 | 0 / 2 / 0.50 | 0 / 3 / 0.25 |
| ai-noweb-hardened | ai-web-day0-hardened | 60 | 0 / 3 / 0.25 | 1 / 4 / 0.38 |
| ai-noweb-hardened | ai-web-day0 | 56 | 1 / 3 / 0.62 | 0 / 4 / 0.12 |
| ai-noweb-hardened | rules | 120 | 10 / 9 / 1.00 | 2 / 29 / 0.00 |
| ai-noweb | ai-web-day0 | 56 | 1 / 1 / 1.00 | 2 / 3 / 1.00 |
| ai-noweb | rules | 60 | 7 / 3 / 0.34 | 2 / 9 / 0.07 |
| ai-web-day0-hardened | rules | 60 | 6 / 4 / 0.75 | 2 / 16 / 0.00 |
| ai-web-day0 | rules | 56 | 8 / 3 / 0.23 | 4 / 9 / 0.27 |

### AI cost and speed

| Run | Model | Mean equivalent cost (USD) | Mean duration (s) | Mean turns | Consistency |
|---|---|---|---|---|---|
| ai-noweb-hardened | claude-opus-5-5 | 0.04 | 11.78 | 1.00 | – |
| ai-noweb | claude-opus-5-5 | 0.06 | 13.76 | 1.00 | – |
| ai-web-day0-hardened | claude-opus-5-5 | 0.09 | 21.24 | 2.92 | – |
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
