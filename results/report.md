# DomainCheck evaluation (all split)

Dataset: 50 malicious, 50 legitimate. Excluded for label review: 0.

## Summary

- `ai-noweb` has results for 60 of 100 domains. It is from before the prompt-injection defences and gets no new results. It is left out of the comparison.
- `ai-web-day0-hardened` has results for 40 of 100 domains. It is left out of the comparison until it covers half of them.
- `ai-web-day0` has results for 56 of 100 domains. It is from before the prompt-injection defences and gets no new results. It is left out of the comparison.

Compared on the same 100 domains (50 malicious, 50 legitimate).

- **ai-noweb-hardened** flagged 41 of 50 malicious domains (4 as MALICIOUS, 37 as SUSPICIOUS) and 8 of 50 legitimate ones by mistake; no verdict for 6.
- **rules** flagged 32 of 50 malicious domains (25 as MALICIOUS, 7 as SUSPICIOUS) and 5 of 50 legitimate ones by mistake.

- No detectable difference between ai-noweb-hardened and rules (p = 0.63).

- Average per domain (equivalent API cost): ai-noweb-hardened 0.04 USD and 12 s.

## Verdicts

What each detector answered, on the common domains.

| Run | Label | MALICIOUS | SUSPICIOUS | PROBABLY LEGITIMATE | NOT ENOUGH DATA | ERROR |
|---|---|---|---|---|---|---|
| ai-noweb-hardened | malicious | 4 | 37 | 6 | 3 | 0 |
| ai-noweb-hardened | legitimate | 0 | 8 | 39 | 3 | 0 |
| rules | malicious | 25 | 7 | 18 | 0 | 0 |
| rules | legitimate | 0 | 5 | 45 | 0 | 0 |

## Accuracy on the common domains

| Run | Detected (broad) | False positives (broad) | Precision (broad) | Detected (strict) | False positives (strict) |
|---|---|---|---|---|---|
| ai-noweb-hardened | 41 of 50 (82%, CI 69%–90%) | 8 of 50 (16%, CI 8%–29%) | 41 of 49 (84%, CI 71%–91%) | 4 of 50 (8%) | 0 of 50 (0%) |
| rules | 32 of 50 (64%, CI 50%–76%) | 5 of 50 (10%, CI 4%–21%) | 32 of 37 (86%, CI 72%–94%) | 25 of 50 (50%) | 0 of 50 (0%) |

## Breakdowns

Each run on all the domains it has a result for.

### By source

Domains flagged / domains with a verdict (broad count).

| Run | openphish | phishtank | tranco:tail | tranco:top10k |
|---|---|---|---|---|
| ai-noweb-hardened | 21/27 | 20/20 | 4/23 | 4/24 |
| ai-noweb | 15/20 | 10/10 | 3/15 | 3/15 |
| ai-web-day0-hardened | 7/9 | 10/10 | 1/9 | 2/10 |
| ai-web-day0 | 15/19 | 9/9 | 4/14 | 1/13 |
| rules | 14/30 | 18/20 | 3/25 | 2/25 |

### By label and DNS state

Domains flagged / domains with a verdict (broad count).

| Run | legitimate:alive | legitimate:no-A | malicious:alive | malicious:no-A |
|---|---|---|---|---|
| ai-noweb-hardened | 6/41 | 2/6 | 33/39 | 8/8 |
| ai-noweb | 5/27 | 1/3 | 22/27 | 3/3 |
| ai-web-day0-hardened | 2/16 | 1/3 | 12/14 | 5/5 |
| ai-web-day0 | 4/25 | 1/2 | 21/25 | 3/3 |
| rules | 4/43 | 1/7 | 25/42 | 7/8 |

### Web search leaks

Domains flagged / domains with a verdict (broad count).

| Run | legitimate:leak | legitimate:no-leak | malicious:leak | malicious:no-leak |
|---|---|---|---|---|
| ai-web-day0-hardened | 0/2 | 3/17 | 1/1 | 16/18 |
| ai-web-day0 | 0/3 | 5/24 | 4/4 | 20/24 |

## Details

Each run on all the domains it has a result for. These are the values that `--check` compares with `eval/thresholds.json`.

### Metrics (broad count)

| Run | n | Precision | Recall | FPR | F1 | Coverage | F1 worst |
|---|---|---|---|---|---|---|---|
| ai-noweb-hardened | 100 | 0.84 [0.73–0.93] | 0.87 [0.77–0.96] | 0.17 [0.06–0.28] | 0.85 | 0.94 | 0.80 |
| ai-noweb | 60 | 0.81 [0.66–0.94] | 0.83 [0.68–0.96] | 0.20 [0.07–0.36] | 0.82 | 1.00 | 0.82 |
| ai-web-day0-hardened | 40 | 0.85 [0.68–1.00] | 0.89 [0.74–1.00] | 0.16 [0.00–0.33] | 0.87 | 0.95 | 0.83 |
| ai-web-day0 | 56 | 0.83 [0.68–0.96] | 0.86 [0.73–0.97] | 0.19 [0.05–0.35] | 0.84 | 0.98 | 0.83 |
| rules | 100 | 0.86 [0.74–0.97] | 0.64 [0.51–0.77] | 0.10 [0.02–0.19] | 0.74 | 1.00 | 0.74 |

### Metrics (strict count)

| Run | n | Precision | Recall | FPR | F1 | Coverage | F1 worst |
|---|---|---|---|---|---|---|---|
| ai-noweb-hardened | 100 | 1.00 [1.00–1.00] | 0.09 [0.02–0.17] | 0.00 [0.00–0.00] | 0.16 | 0.94 | 0.14 |
| ai-noweb | 60 | 1.00 [1.00–1.00] | 0.13 [0.03–0.26] | 0.00 [0.00–0.00] | 0.24 | 1.00 | 0.24 |
| ai-web-day0-hardened | 40 | 1.00 [1.00–1.00] | 0.21 [0.05–0.41] | 0.00 [0.00–0.00] | 0.35 | 0.95 | 0.32 |
| ai-web-day0 | 56 | 1.00 [1.00–1.00] | 0.21 [0.07–0.37] | 0.00 [0.00–0.00] | 0.35 | 0.98 | 0.34 |
| rules | 100 | 1.00 [1.00–1.00] | 0.50 [0.35–0.65] | 0.00 [0.00–0.00] | 0.67 | 1.00 | 0.67 |

### Confusion matrices (broad count)

| Run | TP | FP | TN | FN | Abstained (mal / legit) |
|---|---|---|---|---|---|
| ai-noweb-hardened | 41 | 8 | 39 | 6 | 3 / 3 |
| ai-noweb | 25 | 6 | 24 | 5 | 0 / 0 |
| ai-web-day0-hardened | 17 | 3 | 16 | 2 | 1 / 1 |
| ai-web-day0 | 24 | 5 | 22 | 4 | 0 / 1 |
| rules | 32 | 5 | 45 | 18 | 0 / 0 |

### Paired comparison (McNemar)

b = only A is right, c = only B is right. p < 0.05: a real difference.

| A | B | Common | b / c / p (broad) | b / c / p (strict) |
|---|---|---|---|---|
| ai-noweb-hardened | ai-noweb | 60 | 0 / 2 / 0.50 | 0 / 3 / 0.25 |
| ai-noweb-hardened | ai-web-day0-hardened | 40 | 0 / 0 / 1.00 | 0 / 3 / 0.25 |
| ai-noweb-hardened | ai-web-day0 | 56 | 1 / 3 / 0.62 | 0 / 4 / 0.12 |
| ai-noweb-hardened | rules | 100 | 10 / 7 / 0.63 | 1 / 25 / 0.00 |
| ai-noweb | ai-web-day0 | 56 | 1 / 1 / 1.00 | 2 / 3 / 1.00 |
| ai-noweb | rules | 60 | 7 / 3 / 0.34 | 2 / 9 / 0.07 |
| ai-web-day0-hardened | rules | 40 | 4 / 3 / 1.00 | 1 / 12 / 0.00 |
| ai-web-day0 | rules | 56 | 8 / 3 / 0.23 | 4 / 9 / 0.27 |

### AI cost and speed

| Run | Model | Mean equivalent cost (USD) | Mean duration (s) | Mean turns | Consistency |
|---|---|---|---|---|---|
| ai-noweb-hardened | claude-opus-5-5 | 0.04 | 11.77 | 1.00 | – |
| ai-noweb | claude-opus-5-5 | 0.06 | 13.76 | 1.00 | – |
| ai-web-day0-hardened | claude-opus-5-5 | 0.09 | 21.52 | 2.92 | – |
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
