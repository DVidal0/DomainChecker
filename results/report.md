# DomainCheck evaluation (test split)

Dataset: 7 malicious, 7 legitimate. Excluded for label review: 0.

## Main metrics (strict count)

| Run | n | Precision | Recall | FPR | F1 | Coverage | F1 worst |
|---|---|---|---|---|---|---|---|
| ai-noweb | 3 | – | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | 0.00 | 1.00 | 0.00 |
| ai-web-day0 | 11 | 1.00 [1.00–1.00] | 0.33 [0.00–0.75] | 0.00 [0.00–0.00] | 0.50 | 1.00 | 0.50 |
| rules | 14 | 1.00 [1.00–1.00] | 0.29 [0.00–0.67] | 0.00 [0.00–0.00] | 0.44 | 1.00 | 0.44 |

## Main metrics (broad count)

| Run | n | Precision | Recall | FPR | F1 | Coverage | F1 worst |
|---|---|---|---|---|---|---|---|
| ai-noweb | 3 | 0.50 [0.00–1.00] | 1.00 [1.00–1.00] | 0.50 [0.00–1.00] | 0.67 | 1.00 | 0.67 |
| ai-web-day0 | 11 | 0.86 [0.50–1.00] | 1.00 [1.00–1.00] | 0.20 [0.00–0.67] | 0.92 | 1.00 | 0.92 |
| rules | 14 | 0.86 [0.50–1.00] | 0.86 [0.57–1.00] | 0.14 [0.00–0.50] | 0.86 | 1.00 | 0.86 |

## Confusion matrices (broad count)

| Run | TP | FP | TN | FN | Abstained (mal / legit) |
|---|---|---|---|---|---|
| ai-noweb | 1 | 1 | 1 | 0 | 0 / 0 |
| ai-web-day0 | 6 | 1 | 4 | 0 | 0 / 0 |
| rules | 6 | 1 | 6 | 1 | 0 / 0 |

## Paired comparison (McNemar, strict count)

b = only the first is right, c = only the second is right. p < 0.05: a real difference.

| A | B | Common | b | c | p |
|---|---|---|---|---|---|
| ai-noweb | ai-web-day0 | 0 | 0 | 0 | 1.000 |
| ai-noweb | rules | 3 | 0 | 0 | 1.000 |
| ai-web-day0 | rules | 11 | 1 | 1 | 1.000 |

## Breakdowns

### By source (share flagged, broad count)

| Run | openphish | phishtank | tranco:tail | tranco:top10k |
|---|---|---|---|---|
| ai-noweb | 1.00 (n=1) | – | 0.00 (n=1) | 1.00 (n=1) |
| ai-web-day0 | 1.00 (n=2) | 1.00 (n=4) | 1.00 (n=1) | 0.00 (n=4) |
| rules | 0.67 (n=3) | 1.00 (n=4) | 0.50 (n=2) | 0.00 (n=5) |

### By label and DNS state (share flagged, broad count)

| Run | legitimate:alive | legitimate:no-A | malicious:alive | malicious:no-A |
|---|---|---|---|---|
| ai-noweb | 1.00 (n=1) | 0.00 (n=1) | 1.00 (n=1) | – |
| ai-web-day0 | 0.00 (n=4) | 1.00 (n=1) | 1.00 (n=4) | 1.00 (n=2) |
| rules | 0.00 (n=5) | 0.50 (n=2) | 0.80 (n=5) | 1.00 (n=2) |

### Web search: was the verdict already published? (leak) (share flagged, broad count)

| Run | legitimate:leak | legitimate:no-leak | malicious:leak | malicious:no-leak |
|---|---|---|---|---|
| ai-web-day0 | 0.25 (n=4) | 0.00 (n=1) | 1.00 (n=3) | 1.00 (n=3) |

| Run | Leak rate (malicious) | Leak rate (legit) |
|---|---|---|
| ai-web-day0 | 0.50 | 0.80 |

## AI cost and speed

| Run | Model | Mean equivalent cost (USD) | Mean duration (s) | Mean turns | Consistency |
|---|---|---|---|---|---|
| ai-noweb | claude-opus-5-5 | 0.06 | 15.07 | 1.00 | – |
| ai-web-day0 | claude-opus-5-5 | 0.14 | 23.40 | 2.73 | – |

