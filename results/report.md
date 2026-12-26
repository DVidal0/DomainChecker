# DomainCheck evaluation (all split)

Dataset: 30 malicious, 30 legitimate. Excluded for label review: 0.

## Summary

- `ai-web-day0` has results for 56 of 60 domains: run `python -m eval.run --detector ai-web --run-id ai-web-day0`.

Compared on the same 56 domains (28 malicious, 28 legitimate).

> **Too few domains to draw conclusions.** Wait for at least 30 of each class: with this sample, the differences below can be chance.

- **ai-noweb** flagged 23 of 28 malicious domains (4 as MALICIOUS, 19 as SUSPICIOUS) and 5 of 28 legitimate ones by mistake.
- **ai-web-day0** flagged 24 of 28 malicious domains (6 as MALICIOUS, 18 as SUSPICIOUS) and 5 of 28 legitimate ones by mistake; no verdict for 1.
- **rules** flagged 16 of 28 malicious domains (10 as MALICIOUS, 6 as SUSPICIOUS) and 3 of 28 legitimate ones by mistake.

- No detectable difference between ai-noweb and ai-web-day0 (p = 1.00).
- No detectable difference between ai-noweb and rules (p = 0.18).
- No detectable difference between ai-web-day0 and rules (p = 0.23).

- Leaks (ai-web-day0): the web search found the domain already reported for 4 of 28 malicious and 3 of 28 legitimate domains.
- Average per domain (equivalent API cost): ai-noweb 0.06 USD and 14 s; ai-web-day0 0.15 USD and 23 s.

## Verdicts

What each detector answered, on the common domains.

| Run | Label | MALICIOUS | SUSPICIOUS | PROBABLY LEGITIMATE | NOT ENOUGH DATA | ERROR |
|---|---|---|---|---|---|---|
| ai-noweb | malicious | 4 | 19 | 5 | 0 | 0 |
| ai-noweb | legitimate | 0 | 5 | 23 | 0 | 0 |
| ai-web-day0 | malicious | 6 | 18 | 4 | 0 | 0 |
| ai-web-day0 | legitimate | 0 | 5 | 22 | 1 | 0 |
| rules | malicious | 10 | 6 | 12 | 0 | 0 |
| rules | legitimate | 0 | 3 | 25 | 0 | 0 |

## Accuracy on the common domains

| Run | Detected (broad) | False positives (broad) | Precision (broad) | Detected (strict) | False positives (strict) |
|---|---|---|---|---|---|
| ai-noweb | 23 of 28 (82%, CI 64%–92%) | 5 of 28 (18%, CI 8%–36%) | 23 of 28 (82%, CI 64%–92%) | 4 of 28 (14%) | 0 of 28 (0%) |
| ai-web-day0 | 24 of 28 (86%, CI 69%–94%) | 5 of 28 (18%, CI 8%–36%) | 24 of 29 (83%, CI 65%–92%) | 6 of 28 (21%) | 0 of 28 (0%) |
| rules | 16 of 28 (57%, CI 39%–73%) | 3 of 28 (11%, CI 4%–27%) | 16 of 19 (84%, CI 62%–94%) | 10 of 28 (36%) | 0 of 28 (0%) |

## Breakdowns

Each run on all the domains it has a result for.

### By source

Domains flagged / domains with a verdict (broad count).

| Run | openphish | phishtank | tranco:tail | tranco:top10k |
|---|---|---|---|---|
| ai-noweb | 15/20 | 10/10 | 3/15 | 3/15 |
| ai-web-day0 | 15/19 | 9/9 | 4/14 | 1/13 |
| rules | 8/20 | 10/10 | 2/15 | 1/15 |

### By label and DNS state

Domains flagged / domains with a verdict (broad count).

| Run | legitimate:alive | legitimate:no-A | malicious:alive | malicious:no-A |
|---|---|---|---|---|
| ai-noweb | 5/27 | 1/3 | 22/27 | 3/3 |
| ai-web-day0 | 4/25 | 1/2 | 21/25 | 3/3 |
| rules | 2/27 | 1/3 | 15/27 | 3/3 |

### Web search leaks

Domains flagged / domains with a verdict (broad count).

| Run | legitimate:leak | legitimate:no-leak | malicious:leak | malicious:no-leak |
|---|---|---|---|---|
| ai-web-day0 | 0/3 | 5/24 | 4/4 | 20/24 |

## Details

Each run on all the domains it has a result for. These are the values that `--check` compares with `eval/thresholds.json`.

### Metrics (broad count)

| Run | n | Precision | Recall | FPR | F1 | Coverage | F1 worst |
|---|---|---|---|---|---|---|---|
| ai-noweb | 60 | 0.81 [0.66–0.94] | 0.83 [0.68–0.96] | 0.20 [0.07–0.36] | 0.82 | 1.00 | 0.82 |
| ai-web-day0 | 56 | 0.83 [0.68–0.96] | 0.86 [0.73–0.97] | 0.19 [0.05–0.35] | 0.84 | 0.98 | 0.83 |
| rules | 60 | 0.86 [0.69–1.00] | 0.60 [0.42–0.78] | 0.10 [0.00–0.22] | 0.71 | 1.00 | 0.71 |

### Metrics (strict count)

| Run | n | Precision | Recall | FPR | F1 | Coverage | F1 worst |
|---|---|---|---|---|---|---|---|
| ai-noweb | 60 | 1.00 [1.00–1.00] | 0.13 [0.03–0.26] | 0.00 [0.00–0.00] | 0.24 | 1.00 | 0.24 |
| ai-web-day0 | 56 | 1.00 [1.00–1.00] | 0.21 [0.07–0.37] | 0.00 [0.00–0.00] | 0.35 | 0.98 | 0.34 |
| rules | 60 | 1.00 [1.00–1.00] | 0.37 [0.19–0.54] | 0.00 [0.00–0.00] | 0.54 | 1.00 | 0.54 |

### Confusion matrices (broad count)

| Run | TP | FP | TN | FN | Abstained (mal / legit) |
|---|---|---|---|---|---|
| ai-noweb | 25 | 6 | 24 | 5 | 0 / 0 |
| ai-web-day0 | 24 | 5 | 22 | 4 | 0 / 1 |
| rules | 18 | 3 | 27 | 12 | 0 / 0 |

### Paired comparison (McNemar)

b = only A is right, c = only B is right. p < 0.05: a real difference.

| A | B | Common | b / c / p (broad) | b / c / p (strict) |
|---|---|---|---|---|
| ai-noweb | ai-web-day0 | 56 | 1 / 1 / 1.00 | 2 / 3 / 1.00 |
| ai-noweb | rules | 60 | 7 / 3 / 0.34 | 2 / 9 / 0.07 |
| ai-web-day0 | rules | 56 | 8 / 3 / 0.23 | 4 / 9 / 0.27 |

### AI cost and speed

| Run | Model | Mean equivalent cost (USD) | Mean duration (s) | Mean turns | Consistency |
|---|---|---|---|---|---|
| ai-noweb | claude-opus-5-5 | 0.06 | 13.76 | 1.00 | – |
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
