# DomainCheck evaluation (all split)

Dataset: 40 malicious, 40 legitimate. Excluded for label review: 0.

## Summary

- `ai-noweb` has results for 60 of 80 domains. It is from before the prompt-injection defences and gets no new results. It is left out of the comparison.
- `ai-web-day0-hardened` has results for 20 of 80 domains: run `python -m eval.run --detector ai-web --run-id ai-web-day0-hardened`. It is left out of the comparison until then.
- `ai-web-day0` has results for 56 of 80 domains. It is from before the prompt-injection defences and gets no new results. It is left out of the comparison.

Compared on the same 80 domains (40 malicious, 40 legitimate).

- **ai-noweb-hardened** flagged 32 of 40 malicious domains (3 as MALICIOUS, 29 as SUSPICIOUS) and 7 of 40 legitimate ones by mistake; no verdict for 6.
- **rules** flagged 26 of 40 malicious domains (19 as MALICIOUS, 7 as SUSPICIOUS) and 4 of 40 legitimate ones by mistake.

- No detectable difference between ai-noweb-hardened and rules (p = 1.00).

- Average per domain (equivalent API cost): ai-noweb-hardened 0.04 USD and 12 s.

## Verdicts

What each detector answered, on the common domains.

| Run | Label | MALICIOUS | SUSPICIOUS | PROBABLY LEGITIMATE | NOT ENOUGH DATA | ERROR |
|---|---|---|---|---|---|---|
| ai-noweb-hardened | malicious | 3 | 29 | 5 | 3 | 0 |
| ai-noweb-hardened | legitimate | 0 | 7 | 30 | 3 | 0 |
| rules | malicious | 19 | 7 | 14 | 0 | 0 |
| rules | legitimate | 0 | 4 | 36 | 0 | 0 |

## Accuracy on the common domains

| Run | Detected (broad) | False positives (broad) | Precision (broad) | Detected (strict) | False positives (strict) |
|---|---|---|---|---|---|
| ai-noweb-hardened | 32 of 40 (80%, CI 65%–90%) | 7 of 40 (18%, CI 9%–32%) | 32 of 39 (82%, CI 67%–91%) | 3 of 40 (8%) | 0 of 40 (0%) |
| rules | 26 of 40 (65%, CI 50%–78%) | 4 of 40 (10%, CI 4%–23%) | 26 of 30 (87%, CI 70%–95%) | 19 of 40 (48%) | 0 of 40 (0%) |

## Breakdowns

Each run on all the domains it has a result for.

### By source

Domains flagged / domains with a verdict (broad count).

| Run | openphish | phishtank | tranco:tail | tranco:top10k |
|---|---|---|---|---|
| ai-noweb-hardened | 17/22 | 15/15 | 3/18 | 4/19 |
| ai-noweb | 15/20 | 10/10 | 3/15 | 3/15 |
| ai-web-day0-hardened | 3/4 | 5/5 | 0/4 | 2/5 |
| ai-web-day0 | 15/19 | 9/9 | 4/14 | 1/13 |
| rules | 11/25 | 15/15 | 2/20 | 2/20 |

### By label and DNS state

Domains flagged / domains with a verdict (broad count).

| Run | legitimate:alive | legitimate:no-A | malicious:alive | malicious:no-A |
|---|---|---|---|---|
| ai-noweb-hardened | 5/32 | 2/5 | 25/30 | 7/7 |
| ai-noweb | 5/27 | 1/3 | 22/27 | 3/3 |
| ai-web-day0-hardened | 1/7 | 1/2 | 4/5 | 4/4 |
| ai-web-day0 | 4/25 | 1/2 | 21/25 | 3/3 |
| rules | 3/34 | 1/6 | 20/33 | 6/7 |

### Web search leaks

Domains flagged / domains with a verdict (broad count).

| Run | legitimate:leak | legitimate:no-leak | malicious:leak | malicious:no-leak |
|---|---|---|---|---|
| ai-web-day0-hardened | – | 2/9 | – | 8/9 |
| ai-web-day0 | 0/3 | 5/24 | 4/4 | 20/24 |

## Details

Each run on all the domains it has a result for. These are the values that `--check` compares with `eval/thresholds.json`.

### Metrics (broad count)

| Run | n | Precision | Recall | FPR | F1 | Coverage | F1 worst |
|---|---|---|---|---|---|---|---|
| ai-noweb-hardened | 80 | 0.82 [0.69–0.94] | 0.86 [0.75–0.97] | 0.19 [0.07–0.32] | 0.84 | 0.93 | 0.78 |
| ai-noweb | 60 | 0.81 [0.66–0.94] | 0.83 [0.68–0.96] | 0.20 [0.07–0.36] | 0.82 | 1.00 | 0.82 |
| ai-web-day0-hardened | 20 | 0.80 [0.50–1.00] | 0.89 [0.62–1.00] | 0.22 [0.00–0.50] | 0.84 | 0.90 | 0.76 |
| ai-web-day0 | 56 | 0.83 [0.68–0.96] | 0.86 [0.73–0.97] | 0.19 [0.05–0.35] | 0.84 | 0.98 | 0.83 |
| rules | 80 | 0.87 [0.73–0.97] | 0.65 [0.50–0.80] | 0.10 [0.02–0.20] | 0.74 | 1.00 | 0.74 |

### Metrics (strict count)

| Run | n | Precision | Recall | FPR | F1 | Coverage | F1 worst |
|---|---|---|---|---|---|---|---|
| ai-noweb-hardened | 80 | 1.00 [1.00–1.00] | 0.08 [0.00–0.18] | 0.00 [0.00–0.00] | 0.15 | 0.93 | 0.13 |
| ai-noweb | 60 | 1.00 [1.00–1.00] | 0.13 [0.03–0.26] | 0.00 [0.00–0.00] | 0.24 | 1.00 | 0.24 |
| ai-web-day0-hardened | 20 | 1.00 [1.00–1.00] | 0.11 [0.00–0.36] | 0.00 [0.00–0.00] | 0.20 | 0.90 | 0.17 |
| ai-web-day0 | 56 | 1.00 [1.00–1.00] | 0.21 [0.07–0.37] | 0.00 [0.00–0.00] | 0.35 | 0.98 | 0.34 |
| rules | 80 | 1.00 [1.00–1.00] | 0.47 [0.32–0.64] | 0.00 [0.00–0.00] | 0.64 | 1.00 | 0.64 |

### Confusion matrices (broad count)

| Run | TP | FP | TN | FN | Abstained (mal / legit) |
|---|---|---|---|---|---|
| ai-noweb-hardened | 32 | 7 | 30 | 5 | 3 / 3 |
| ai-noweb | 25 | 6 | 24 | 5 | 0 / 0 |
| ai-web-day0-hardened | 8 | 2 | 7 | 1 | 1 / 1 |
| ai-web-day0 | 24 | 5 | 22 | 4 | 0 / 1 |
| rules | 26 | 4 | 36 | 14 | 0 / 0 |

### Paired comparison (McNemar)

b = only A is right, c = only B is right. p < 0.05: a real difference.

| A | B | Common | b / c / p (broad) | b / c / p (strict) |
|---|---|---|---|---|
| ai-noweb-hardened | ai-noweb | 60 | 0 / 2 / 0.50 | 0 / 3 / 0.25 |
| ai-noweb-hardened | ai-web-day0-hardened | 20 | 0 / 0 / 1.00 | 0 / 1 / 1.00 |
| ai-noweb-hardened | ai-web-day0 | 56 | 1 / 3 / 0.62 | 0 / 4 / 0.12 |
| ai-noweb-hardened | rules | 80 | 7 / 7 / 1.00 | 1 / 20 / 0.00 |
| ai-noweb | ai-web-day0 | 56 | 1 / 1 / 1.00 | 2 / 3 / 1.00 |
| ai-noweb | rules | 60 | 7 / 3 / 0.34 | 2 / 9 / 0.07 |
| ai-web-day0-hardened | rules | 20 | 1 / 3 / 0.62 | 0 / 8 / 0.01 |
| ai-web-day0 | rules | 56 | 8 / 3 / 0.23 | 4 / 9 / 0.27 |

### AI cost and speed

| Run | Model | Mean equivalent cost (USD) | Mean duration (s) | Mean turns | Consistency |
|---|---|---|---|---|---|
| ai-noweb-hardened | claude-opus-5-5 | 0.04 | 11.69 | 1.00 | – |
| ai-noweb | claude-opus-5-5 | 0.06 | 13.76 | 1.00 | – |
| ai-web-day0-hardened | claude-opus-5-5 | 0.09 | 21.21 | 3.00 | – |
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
