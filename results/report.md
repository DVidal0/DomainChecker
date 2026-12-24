# DomainCheck evaluation (all split)

Dataset: 10 malicious, 10 legitimate. Excluded for label review: 0.

## Summary

- `ai-web-day0` has results for 16 of 20 domains: run `python -m eval.run --detector ai-web --run-id ai-web-day0`.

Compared on the same 16 domains (8 malicious, 8 legitimate).

> **Too few domains to draw conclusions.** Wait for at least 30 of each class: with this sample, the differences below can be chance.

- **ai-noweb** flagged 8 of 8 malicious domains (3 as MALICIOUS, 5 as SUSPICIOUS) and 1 of 8 legitimate ones by mistake.
- **ai-web-day0** flagged 8 of 8 malicious domains (3 as MALICIOUS, 5 as SUSPICIOUS) and 2 of 8 legitimate ones by mistake.
- **rules** flagged 6 of 8 malicious domains (2 as MALICIOUS, 4 as SUSPICIOUS) and 1 of 8 legitimate ones by mistake.

- No detectable difference between ai-noweb and ai-web-day0 (p = 1.00).
- No detectable difference between ai-noweb and rules (p = 0.50).
- No detectable difference between ai-web-day0 and rules (p = 1.00).

- Leaks (ai-web-day0): the web search found the domain already reported for 2 of 8 malicious and 0 of 8 legitimate domains.
- Average per domain (equivalent API cost): ai-noweb 0.06 USD and 14 s; ai-web-day0 0.14 USD and 24 s.

## Verdicts

What each detector answered, on the common domains.

| Run | Label | MALICIOUS | SUSPICIOUS | PROBABLY LEGITIMATE | NOT ENOUGH DATA | ERROR |
|---|---|---|---|---|---|---|
| ai-noweb | malicious | 3 | 5 | 0 | 0 | 0 |
| ai-noweb | legitimate | 0 | 1 | 7 | 0 | 0 |
| ai-web-day0 | malicious | 3 | 5 | 0 | 0 | 0 |
| ai-web-day0 | legitimate | 0 | 2 | 6 | 0 | 0 |
| rules | malicious | 2 | 4 | 2 | 0 | 0 |
| rules | legitimate | 0 | 1 | 7 | 0 | 0 |

## Accuracy on the common domains

| Run | Detected (broad) | False positives (broad) | Precision (broad) | Detected (strict) | False positives (strict) |
|---|---|---|---|---|---|
| ai-noweb | 8 of 8 (100%, CI 68%–100%) | 1 of 8 (12%, CI 2%–47%) | 8 of 9 (89%, CI 56%–98%) | 3 of 8 (38%) | 0 of 8 (0%) |
| ai-web-day0 | 8 of 8 (100%, CI 68%–100%) | 2 of 8 (25%, CI 7%–59%) | 8 of 10 (80%, CI 49%–94%) | 3 of 8 (38%) | 0 of 8 (0%) |
| rules | 6 of 8 (75%, CI 41%–93%) | 1 of 8 (12%, CI 2%–47%) | 6 of 7 (86%, CI 49%–97%) | 2 of 8 (25%) | 0 of 8 (0%) |

## Breakdowns

Each run on all the domains it has a result for.

### By source

Domains flagged / domains with a verdict (broad count).

| Run | openphish | phishtank | tranco:tail | tranco:top10k |
|---|---|---|---|---|
| ai-noweb | 5/5 | 5/5 | 1/5 | 1/5 |
| ai-web-day0 | 4/4 | 4/4 | 2/4 | 0/4 |
| rules | 3/5 | 5/5 | 1/5 | 0/5 |

### By label and DNS state

Domains flagged / domains with a verdict (broad count).

| Run | legitimate:alive | legitimate:no-A | malicious:alive | malicious:no-A |
|---|---|---|---|---|
| ai-noweb | 1/8 | 1/2 | 8/8 | 2/2 |
| ai-web-day0 | 1/7 | 1/1 | 6/6 | 2/2 |
| rules | 0/8 | 1/2 | 6/8 | 2/2 |

### Web search leaks

Domains flagged / domains with a verdict (broad count).

| Run | legitimate:no-leak | malicious:leak | malicious:no-leak |
|---|---|---|---|
| ai-web-day0 | 2/8 | 2/2 | 6/6 |

## Details

Each run on all the domains it has a result for. These are the values that `--check` compares with `eval/thresholds.json`.

### Metrics (broad count)

| Run | n | Precision | Recall | FPR | F1 | Coverage | F1 worst |
|---|---|---|---|---|---|---|---|
| ai-noweb | 20 | 0.83 [0.60–1.00] | 1.00 [1.00–1.00] | 0.20 [0.00–0.50] | 0.91 | 1.00 | 0.91 |
| ai-web-day0 | 16 | 0.80 [0.55–1.00] | 1.00 [1.00–1.00] | 0.25 [0.00–0.60] | 0.89 | 1.00 | 0.89 |
| rules | 20 | 0.89 [0.67–1.00] | 0.80 [0.50–1.00] | 0.10 [0.00–0.33] | 0.84 | 1.00 | 0.84 |

### Metrics (strict count)

| Run | n | Precision | Recall | FPR | F1 | Coverage | F1 worst |
|---|---|---|---|---|---|---|---|
| ai-noweb | 20 | 1.00 [1.00–1.00] | 0.30 [0.00–0.60] | 0.00 [0.00–0.00] | 0.46 | 1.00 | 0.46 |
| ai-web-day0 | 16 | 1.00 [1.00–1.00] | 0.38 [0.00–0.71] | 0.00 [0.00–0.00] | 0.55 | 1.00 | 0.55 |
| rules | 20 | 1.00 [1.00–1.00] | 0.30 [0.00–0.60] | 0.00 [0.00–0.00] | 0.46 | 1.00 | 0.46 |

### Confusion matrices (broad count)

| Run | TP | FP | TN | FN | Abstained (mal / legit) |
|---|---|---|---|---|---|
| ai-noweb | 10 | 2 | 8 | 0 | 0 / 0 |
| ai-web-day0 | 8 | 2 | 6 | 0 | 0 / 0 |
| rules | 8 | 1 | 9 | 2 | 0 / 0 |

### Paired comparison (McNemar)

b = only A is right, c = only B is right. p < 0.05: a real difference.

| A | B | Common | b / c / p (broad) | b / c / p (strict) |
|---|---|---|---|---|
| ai-noweb | ai-web-day0 | 16 | 1 / 0 / 1.00 | 1 / 1 / 1.00 |
| ai-noweb | rules | 20 | 2 / 1 / 1.00 | 2 / 2 / 1.00 |
| ai-web-day0 | rules | 16 | 2 / 1 / 1.00 | 2 / 1 / 1.00 |

### AI cost and speed

| Run | Model | Mean equivalent cost (USD) | Mean duration (s) | Mean turns | Consistency |
|---|---|---|---|---|---|
| ai-noweb | claude-opus-5-5 | 0.06 | 14.23 | 1.00 | – |
| ai-web-day0 | claude-opus-5-5 | 0.14 | 23.71 | 2.88 | – |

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
