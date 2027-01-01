# DomainCheck evaluation (all split)

Dataset: 80 malicious, 80 legitimate. Excluded for label review: 0.

## Summary

- `ai-noweb` has results for 60 of 160 domains. It is from before the prompt-injection defences and gets no new results. It is left out of the comparison.
- `ai-web-day0-hardened` has results for 100 of 160 domains.
- `ai-web-day0` has results for 56 of 160 domains. It is from before the prompt-injection defences and gets no new results. It is left out of the comparison.

Compared on the same 100 domains (50 malicious, 50 legitimate).

- **ai-noweb-hardened** flagged 42 of 50 malicious domains (10 as MALICIOUS, 32 as SUSPICIOUS) and 8 of 50 legitimate ones by mistake; no verdict for 4.
- **ai-web-day0-hardened** flagged 42 of 50 malicious domains (13 as MALICIOUS, 29 as SUSPICIOUS) and 8 of 50 legitimate ones by mistake; no verdict for 2.
- **rules** flagged 36 of 50 malicious domains (31 as MALICIOUS, 5 as SUSPICIOUS) and 4 of 50 legitimate ones by mistake.

- No detectable difference between ai-noweb-hardened and ai-web-day0-hardened (p = 1.00).
- No detectable difference between ai-noweb-hardened and rules (p = 1.00).
- No detectable difference between ai-web-day0-hardened and rules (p = 1.00).

- Leaks (ai-web-day0-hardened): the web search found the domain already reported for 1 of 50 malicious and 4 of 50 legitimate domains.
- Average per domain (equivalent API cost): ai-noweb-hardened 0.04 USD and 12 s; ai-web-day0-hardened 0.09 USD and 21 s.

## Verdicts

What each detector answered, on the common domains.

| Run | Label | MALICIOUS | SUSPICIOUS | PROBABLY LEGITIMATE | NOT ENOUGH DATA | ERROR |
|---|---|---|---|---|---|---|
| ai-noweb-hardened | malicious | 10 | 32 | 5 | 3 | 0 |
| ai-noweb-hardened | legitimate | 1 | 7 | 41 | 1 | 0 |
| ai-web-day0-hardened | malicious | 13 | 29 | 7 | 1 | 0 |
| ai-web-day0-hardened | legitimate | 1 | 7 | 41 | 1 | 0 |
| rules | malicious | 31 | 5 | 14 | 0 | 0 |
| rules | legitimate | 0 | 4 | 46 | 0 | 0 |

## Accuracy on the common domains

| Run | Detected (broad) | False positives (broad) | Precision (broad) | Detected (strict) | False positives (strict) |
|---|---|---|---|---|---|
| ai-noweb-hardened | 42 of 50 (84%, CI 71%–92%) | 8 of 50 (16%, CI 8%–29%) | 42 of 50 (84%, CI 71%–92%) | 10 of 50 (20%) | 1 of 50 (2%) |
| ai-web-day0-hardened | 42 of 50 (84%, CI 71%–92%) | 8 of 50 (16%, CI 8%–29%) | 42 of 50 (84%, CI 71%–92%) | 13 of 50 (26%) | 1 of 50 (2%) |
| rules | 36 of 50 (72%, CI 58%–83%) | 4 of 50 (8%, CI 3%–19%) | 36 of 40 (90%, CI 77%–96%) | 31 of 50 (62%) | 0 of 50 (0%) |

## Breakdowns

Each run on all the domains it has a result for.

### By source

Domains flagged / domains with a verdict (broad count).

| Run | openphish | phishtank | tranco:tail | tranco:top10k |
|---|---|---|---|---|
| ai-noweb-hardened | 33/40 | 33/35 | 8/38 | 5/39 |
| ai-noweb | 15/20 | 10/10 | 3/15 | 3/15 |
| ai-web-day0-hardened | 19/24 | 23/25 | 5/24 | 3/25 |
| ai-web-day0 | 15/19 | 9/9 | 4/14 | 1/13 |
| rules | 23/45 | 31/35 | 5/40 | 2/40 |

### By label and DNS state

Domains flagged / domains with a verdict (broad count).

| Run | legitimate:alive | legitimate:no-A | malicious:alive | malicious:no-A |
|---|---|---|---|---|
| ai-noweb-hardened | 9/65 | 4/12 | 46/55 | 20/20 |
| ai-noweb | 5/27 | 1/3 | 22/27 | 3/3 |
| ai-web-day0-hardened | 5/40 | 3/9 | 26/32 | 16/17 |
| ai-web-day0 | 4/25 | 1/2 | 21/25 | 3/3 |
| rules | 6/67 | 1/13 | 36/60 | 18/20 |

### Web search leaks

Domains flagged / domains with a verdict (broad count).

| Run | legitimate:leak | legitimate:no-leak | malicious:leak | malicious:no-leak |
|---|---|---|---|---|
| ai-web-day0-hardened | 0/4 | 8/45 | 1/1 | 41/48 |
| ai-web-day0 | 0/3 | 5/24 | 4/4 | 20/24 |

## Details

Each run on all the domains it has a result for. These are the values that `--check` compares with `eval/thresholds.json`.

### Metrics (broad count)

| Run | n | Precision | Recall | FPR | F1 | Coverage | F1 worst |
|---|---|---|---|---|---|---|---|
| ai-noweb-hardened | 160 | 0.84 [0.75–0.91] | 0.88 [0.81–0.95] | 0.17 [0.09–0.25] | 0.86 | 0.95 | 0.81 |
| ai-noweb | 60 | 0.81 [0.66–0.94] | 0.83 [0.68–0.96] | 0.20 [0.07–0.36] | 0.82 | 1.00 | 0.82 |
| ai-web-day0-hardened | 100 | 0.84 [0.73–0.94] | 0.86 [0.76–0.96] | 0.16 [0.07–0.27] | 0.85 | 0.98 | 0.83 |
| ai-web-day0 | 56 | 0.83 [0.68–0.96] | 0.86 [0.73–0.97] | 0.19 [0.05–0.35] | 0.84 | 0.98 | 0.83 |
| rules | 160 | 0.89 [0.79–0.96] | 0.68 [0.57–0.78] | 0.09 [0.03–0.16] | 0.77 | 1.00 | 0.77 |

### Metrics (strict count)

| Run | n | Precision | Recall | FPR | F1 | Coverage | F1 worst |
|---|---|---|---|---|---|---|---|
| ai-noweb-hardened | 160 | 0.93 [0.76–1.00] | 0.17 [0.09–0.26] | 0.01 [0.00–0.04] | 0.29 | 0.95 | 0.27 |
| ai-noweb | 60 | 1.00 [1.00–1.00] | 0.13 [0.03–0.26] | 0.00 [0.00–0.00] | 0.24 | 1.00 | 0.24 |
| ai-web-day0-hardened | 100 | 0.93 [0.75–1.00] | 0.27 [0.14–0.40] | 0.02 [0.00–0.07] | 0.41 | 0.98 | 0.40 |
| ai-web-day0 | 56 | 1.00 [1.00–1.00] | 0.21 [0.07–0.37] | 0.00 [0.00–0.00] | 0.35 | 0.98 | 0.34 |
| rules | 160 | 1.00 [1.00–1.00] | 0.53 [0.42–0.64] | 0.00 [0.00–0.00] | 0.69 | 1.00 | 0.69 |

### Confusion matrices (broad count)

| Run | TP | FP | TN | FN | Abstained (mal / legit) |
|---|---|---|---|---|---|
| ai-noweb-hardened | 66 | 13 | 64 | 9 | 5 / 3 |
| ai-noweb | 25 | 6 | 24 | 5 | 0 / 0 |
| ai-web-day0-hardened | 42 | 8 | 41 | 7 | 1 / 1 |
| ai-web-day0 | 24 | 5 | 22 | 4 | 0 / 1 |
| rules | 54 | 7 | 73 | 26 | 0 / 0 |

### Paired comparison (McNemar)

b = only A is right, c = only B is right. p < 0.05: a real difference.

| A | B | Common | b / c / p (broad) | b / c / p (strict) |
|---|---|---|---|---|
| ai-noweb-hardened | ai-noweb | 60 | 0 / 2 / 0.50 | 0 / 3 / 0.25 |
| ai-noweb-hardened | ai-web-day0-hardened | 100 | 3 / 3 / 1.00 | 2 / 5 / 0.45 |
| ai-noweb-hardened | ai-web-day0 | 56 | 1 / 3 / 0.62 | 0 / 4 / 0.12 |
| ai-noweb-hardened | rules | 160 | 14 / 11 / 0.69 | 4 / 37 / 0.00 |
| ai-noweb | ai-web-day0 | 56 | 1 / 1 / 1.00 | 2 / 3 / 1.00 |
| ai-noweb | rules | 60 | 7 / 3 / 0.34 | 2 / 9 / 0.07 |
| ai-web-day0-hardened | rules | 100 | 9 / 8 / 1.00 | 5 / 25 / 0.00 |
| ai-web-day0 | rules | 56 | 8 / 3 / 0.23 | 4 / 9 / 0.27 |

### AI cost and speed

| Run | Model | Mean equivalent cost (USD) | Mean duration (s) | Mean turns | Consistency |
|---|---|---|---|---|---|
| ai-noweb-hardened | claude-opus-5-5 | 0.04 | 11.88 | 1.00 | – |
| ai-noweb | claude-opus-5-5 | 0.06 | 13.76 | 1.00 | – |
| ai-web-day0-hardened | claude-opus-5-5 | 0.09 | 20.97 | 2.82 | – |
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
