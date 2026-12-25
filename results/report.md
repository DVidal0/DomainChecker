# DomainCheck evaluation (all split)

Dataset: 20 malicious, 20 legitimate. Excluded for label review: 0.

## Summary

- `ai-web-day0` has results for 36 of 40 domains: run `python -m eval.run --detector ai-web --run-id ai-web-day0`.

Compared on the same 36 domains (18 malicious, 18 legitimate).

> **Too few domains to draw conclusions.** Wait for at least 30 of each class: with this sample, the differences below can be chance.

- **ai-noweb** flagged 15 of 18 malicious domains (3 as MALICIOUS, 12 as SUSPICIOUS) and 2 of 18 legitimate ones by mistake.
- **ai-web-day0** flagged 16 of 18 malicious domains (4 as MALICIOUS, 12 as SUSPICIOUS) and 3 of 18 legitimate ones by mistake.
- **rules** flagged 12 of 18 malicious domains (7 as MALICIOUS, 5 as SUSPICIOUS) and 1 of 18 legitimate ones by mistake.

- No detectable difference between ai-noweb and ai-web-day0 (p = 1.00).
- No detectable difference between ai-noweb and rules (p = 0.62).
- No detectable difference between ai-web-day0 and rules (p = 0.69).

- Leaks (ai-web-day0): the web search found the domain already reported for 3 of 18 malicious and 2 of 18 legitimate domains.
- Average per domain (equivalent API cost): ai-noweb 0.06 USD and 14 s; ai-web-day0 0.15 USD and 23 s.

## Verdicts

What each detector answered, on the common domains.

| Run | Label | MALICIOUS | SUSPICIOUS | PROBABLY LEGITIMATE | NOT ENOUGH DATA | ERROR |
|---|---|---|---|---|---|---|
| ai-noweb | malicious | 3 | 12 | 3 | 0 | 0 |
| ai-noweb | legitimate | 0 | 2 | 16 | 0 | 0 |
| ai-web-day0 | malicious | 4 | 12 | 2 | 0 | 0 |
| ai-web-day0 | legitimate | 0 | 3 | 15 | 0 | 0 |
| rules | malicious | 7 | 5 | 6 | 0 | 0 |
| rules | legitimate | 0 | 1 | 17 | 0 | 0 |

## Accuracy on the common domains

| Run | Detected (broad) | False positives (broad) | Precision (broad) | Detected (strict) | False positives (strict) |
|---|---|---|---|---|---|
| ai-noweb | 15 of 18 (83%, CI 61%–94%) | 2 of 18 (11%, CI 3%–33%) | 15 of 17 (88%, CI 66%–97%) | 3 of 18 (17%) | 0 of 18 (0%) |
| ai-web-day0 | 16 of 18 (89%, CI 67%–97%) | 3 of 18 (17%, CI 6%–39%) | 16 of 19 (84%, CI 62%–94%) | 4 of 18 (22%) | 0 of 18 (0%) |
| rules | 12 of 18 (67%, CI 44%–84%) | 1 of 18 (6%, CI 1%–26%) | 12 of 13 (92%, CI 67%–99%) | 7 of 18 (39%) | 0 of 18 (0%) |

## Breakdowns

Each run on all the domains it has a result for.

### By source

Domains flagged / domains with a verdict (broad count).

| Run | openphish | phishtank | tranco:tail | tranco:top10k |
|---|---|---|---|---|
| ai-noweb | 7/10 | 10/10 | 2/10 | 1/10 |
| ai-web-day0 | 7/9 | 9/9 | 3/9 | 0/9 |
| rules | 4/10 | 10/10 | 1/10 | 0/10 |

### By label and DNS state

Domains flagged / domains with a verdict (broad count).

| Run | legitimate:alive | legitimate:no-A | malicious:alive | malicious:no-A |
|---|---|---|---|---|
| ai-noweb | 2/17 | 1/3 | 14/17 | 3/3 |
| ai-web-day0 | 2/16 | 1/2 | 13/15 | 3/3 |
| rules | 0/17 | 1/3 | 11/17 | 3/3 |

### Web search leaks

Domains flagged / domains with a verdict (broad count).

| Run | legitimate:leak | legitimate:no-leak | malicious:leak | malicious:no-leak |
|---|---|---|---|---|
| ai-web-day0 | 0/2 | 3/16 | 3/3 | 13/15 |

## Details

Each run on all the domains it has a result for. These are the values that `--check` compares with `eval/thresholds.json`.

### Metrics (broad count)

| Run | n | Precision | Recall | FPR | F1 | Coverage | F1 worst |
|---|---|---|---|---|---|---|---|
| ai-noweb | 40 | 0.85 [0.67–1.00] | 0.85 [0.67–1.00] | 0.15 [0.00–0.32] | 0.85 | 1.00 | 0.85 |
| ai-web-day0 | 36 | 0.84 [0.67–1.00] | 0.89 [0.73–1.00] | 0.17 [0.00–0.35] | 0.86 | 1.00 | 0.86 |
| rules | 40 | 0.93 [0.79–1.00] | 0.70 [0.50–0.90] | 0.05 [0.00–0.17] | 0.80 | 1.00 | 0.80 |

### Metrics (strict count)

| Run | n | Precision | Recall | FPR | F1 | Coverage | F1 worst |
|---|---|---|---|---|---|---|---|
| ai-noweb | 40 | 1.00 [1.00–1.00] | 0.15 [0.00–0.33] | 0.00 [0.00–0.00] | 0.26 | 1.00 | 0.26 |
| ai-web-day0 | 36 | 1.00 [1.00–1.00] | 0.22 [0.05–0.43] | 0.00 [0.00–0.00] | 0.36 | 1.00 | 0.36 |
| rules | 40 | 1.00 [1.00–1.00] | 0.40 [0.19–0.63] | 0.00 [0.00–0.00] | 0.57 | 1.00 | 0.57 |

### Confusion matrices (broad count)

| Run | TP | FP | TN | FN | Abstained (mal / legit) |
|---|---|---|---|---|---|
| ai-noweb | 17 | 3 | 17 | 3 | 0 / 0 |
| ai-web-day0 | 16 | 3 | 15 | 2 | 0 / 0 |
| rules | 14 | 1 | 19 | 6 | 0 / 0 |

### Paired comparison (McNemar)

b = only A is right, c = only B is right. p < 0.05: a real difference.

| A | B | Common | b / c / p (broad) | b / c / p (strict) |
|---|---|---|---|---|
| ai-noweb | ai-web-day0 | 36 | 1 / 1 / 1.00 | 1 / 2 / 1.00 |
| ai-noweb | rules | 40 | 3 / 2 / 1.00 | 2 / 7 / 0.18 |
| ai-web-day0 | rules | 36 | 4 / 2 / 0.69 | 3 / 6 / 0.51 |

### AI cost and speed

| Run | Model | Mean equivalent cost (USD) | Mean duration (s) | Mean turns | Consistency |
|---|---|---|---|---|---|
| ai-noweb | claude-opus-5-5 | 0.06 | 13.96 | 1.00 | – |
| ai-web-day0 | claude-opus-5-5 | 0.15 | 23.14 | 2.94 | – |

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
