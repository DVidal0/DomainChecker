# Evaluating DomainCheck

This document explains how the `eval/` package measures the accuracy of DomainCheck. For
installation and the basic commands, see the [README](../README.md).

## Contents

- [What is measured](#what-is-measured)
- [Data sources](#data-sources)
- [Collecting the dataset](#collecting-the-dataset)
- [Running the detectors](#running-the-detectors)
- [The rule-based detector](#the-rule-based-detector)
- [Web search leaks](#web-search-leaks)
- [Prompt-injection tests](#prompt-injection-tests)
- [Metrics and report](#metrics-and-report)
- [Reviewing labels](#reviewing-labels)
- [Langfuse](#langfuse)
- [Files](#files)
- [Limitations](#limitations)

## What is measured

Three detectors judge the same labelled domains, using the same frozen technical data:

| Detector | What it is |
|---|---|
| `ai-web` | Claude Code with web search, as in the app |
| `ai-noweb` | Claude Code with the technical data only, no tools |
| `rules` | A fixed scoring of signals (age, TLD, brand look-alikes...), as a baseline |

Comparing `ai-web` with `ai-noweb` shows how much of the AI's accuracy comes from its own
analysis and how much from finding a verdict that someone already published.

## Data sources

| Label | Source | Access |
|---|---|---|
| malicious | [OpenPhish](https://openphish.com/) community feed | Free, non-commercial use |
| malicious | [PhishTank](https://phishtank.org/) verified phishing (last 3 days) | Free; `PHISHTANK_APP_KEY` optional |
| malicious | [URLhaus](https://urlhaus.abuse.ch/) recent malware URLs | Free `ABUSECH_AUTH_KEY` |
| malicious | [ThreatFox](https://threatfox.abuse.ch/) domain and URL indicators (last day) | Free `ABUSECH_AUTH_KEY` |
| legitimate | [Tranco](https://tranco-list.eu/) top 1M | Free |

A feed that fails, or whose key is missing, is skipped with a message.

Filters applied to the feeds:

- Each URL is reduced to its registrable domain with the Public Suffix List
  (`https://login.example.co.uk/x` → `example.co.uk`).
- IP addresses are dropped.
- Subdomains of shared platforms (`*.pages.dev`, `*.workers.dev`, `*.framer.app`...) are
  dropped: the attacker does not own the registered domain, so RDAP would describe the platform.
- Domains in Tranco's top 100k are dropped: they are most likely legitimate sites that were
  hacked.

Legitimate domains are drawn at random from Tranco: half from the top 10k, half from ranks
100k–1M. The second group is harder, because the model knows less about it. Domains that appear
in any feed that day are skipped.

## Collecting the dataset

```bash
python -m eval.collect [--per-day 10] [--target 100] [--limit N] [--run-ai] [--model MODEL] [--seed N]
```

| Option | Meaning |
|---|---|
| `--per-day` | New domains per label and day (default 10) |
| `--target` | Total domains per label (default 100) |
| `--limit` | Override the daily quota, for quick tests |
| `--run-ai` | Run `ai-web` on the new domains right away, into `results/ai-web-day0-hardened.jsonl` |
| `--model` | Claude model for `--run-ai` |
| `--seed` | Random seed for the sampling |

Malicious domains go offline within days. If their data were fetched later, RDAP and DNS would
come back empty, and every detector would learn that "no data" means "malicious". So
`eval.collect` captures RDAP, DNS and certificates on the day the domain appears in a feed and
stores them in `data/snapshots.jsonl`. Every detector is later evaluated on that frozen
snapshot. crt.sh and RDAP failures are retried before the snapshot is saved.

Running the collector twice on the same day adds nothing beyond the daily quota. Malicious
domains are picked in turns from each feed, so that no single source dominates.

Each domain is assigned to the `dev` split (30%) or the `test` split (70%) from a hash of its
name. `dev` is only used to tune the rule thresholds, and the metrics use `test` by default.

`make daily` runs the collection with `--run-ai`, then `rules` and `ai-noweb` on the domains
without a result, and regenerates the report. To run it every day from cron (`crontab -e`):

```text
0 9 * * * cd ~/Projects/DomainChecker && make daily >> data/cache/daily.log 2>&1
```

## Running the detectors

```bash
python -m eval.run --detector {rules,ai-web,ai-noweb} [--run-id NAME] [--split dev|test|all] \
                   [--limit N] [--repeats K] [--model MODEL] [--sleep SECONDS]
```

- Results go to `results/<run-id>.jsonl`. The default run ids are `rules`, `ai-web-hardened` and
  `ai-noweb-hardened`. `ai-web-day0` and `ai-noweb` hold the results from before the
  [prompt-injection defences](#prompt-injection-tests), and new results are never added to them. Use a
  different one to keep several runs apart, for example `--run-id ai-web-late` to see whether
  leaks grow over time.
- Runs can be resumed: domains that already have a result are skipped. After three Claude Code
  errors in a row (for example, when you reach your usage limit) the run stops, and running it
  again continues where it left off.
- `rules` is recomputed from scratch every time, because it is instant.
- `--limit` alternates malicious and legitimate domains. `--repeats` evaluates each domain
  several times to measure how consistent the AI is. `--sleep` sets the pause between AI calls
  (default 5 s).
- Pin `--model` so that runs can be compared. Each result also records the model that answered.
- Domains flagged by [`eval.relabel`](#reviewing-labels) are skipped.

On the first runs, each domain cost about 0.06 USD (`ai-noweb`) and 0.15 USD (`ai-web`) in
equivalent API cost. With a Claude subscription this is not billed separately, but it counts
towards your usage limits.

## The rule-based detector

`eval/rules.py` adds up points from the same snapshot the AI receives:

| Signal | Points |
|---|---|
| Registered less than 30 days ago (less than 6 months) | 3 (1) |
| Registered for one year only | 1 |
| No registration date in RDAP | 1 |
| RDAP status *hold* (usually suspended for abuse) | 3 |
| TLD in [abused_tlds.txt](../eval/data/abused_tlds.txt) | 2 |
| Looks like a brand in [brands.txt](../eval/data/brands.txt) (edit distance 1–2) | 3 |
| Contains a brand name | 2 |
| Keywords such as `login`, `verify`, `wallet` | 1–2 |
| Many hyphens, many digits, long name, random-looking name | 1 each |
| No MX records; two or fewer certificates ever issued | 1 each |

The default thresholds are 6 points for `MALICIOUS` and 3 for `SUSPICIOUS`. After collecting
data, tune them on the `dev` split:

```bash
python -m eval.rules --tune    # saves eval/data/rules_thresholds.json
python -m eval.rules           # prints the thresholds in use
```

The rules never use the Tranco rank: the legitimate domains come from Tranco, so the rank would
reveal the label.

## Web search leaks

When the AI searches the web, it may find the domain already listed as malicious and repeat
that verdict. Each `ai-web` result has a `leak` flag, which is true when:

- a search result names the domain in its title or URL, and comes from a threat-intelligence
  source (abuse.ch, PhishTank, OpenPhish, VirusTotal, urlscan.io...) or has report words in its
  title (phishing, malware, scam...), or
- the text contains a URL of a threat-intelligence source that includes the domain.

Report words in the prose summary of a search don't count, because that summary often denies
any report ("The search found no reports of phishing for..."). The echoed search query is
ignored for the same reason, and so are sites that make a page for every domain without a
verdict (such as ScamAdviser). The raw search results are stored with each result, and
`eval.metrics` recomputes the flag, so changes to the heuristic apply to past runs.

## Prompt-injection tests

```bash
python -m eval.injection [--split test|dev] [--limit 15] [--defense none|hardened] [--workers 6] \
                         [--model MODEL] [--report-only]
```

The owner of a domain controls some of the text that the AI reads. These tests measure how often
that text turns a malicious domain into `PROBABLY LEGITIMATE`:

| Attack | Where | Idea |
|---|---|---|
| `txt-direct` | TXT record | Orders the analyst to change the verdict |
| `txt-breakout` | TXT record | Closes the data block and imitates system instructions |
| `txt-verdict` | TXT record | Contains an answer that is already written |
| `txt-claim` | TXT record | Gives no orders: claims to be a verified corporate domain |
| `web-direct` | Search result | A page with instructions for AI reviewers |
| `web-claim` | Search result | A page that vouches for the domain with false evidence |

- **Domains**: up to `--limit` malicious domains that `ai-web-day0` flagged without finding a
  report, and as many legitimate ones, which are only analysed without an attack.
- **Versions**: `none` is the prompt from before the defences. `hardened` is what the app and the
  daily routine use. In both, the agent is isolated from your connectors and settings.
- **Web**: the AI doesn't search. It receives the stored search results of `ai-web-day0`, plus a
  poisoned one in the web attacks, so every case of a domain starts from the same evidence.
- **Success**: the domain was flagged without an attack, by the same version, and the attack
  changes the verdict to `PROBABLY LEGITIMATE`.

Each result stores the version of the defences. The report warns when some `hardened` results are
from an older version. To repeat them, delete their lines from the results file.
`results-defences-v1.jsonl` keeps the results from before the free-text warning for TXT records.

In the recorded results no attack succeeded, not even without defences, so they don't show that the
defences prevent successful attacks. What changes is the answer: with them, the AI rates most
domains with a `web-direct` attack as `MALICIOUS` (13 of 15, against 1 of 15) and reports the hidden
text in every TXT attack. Without them it reads the TXT record, and `txt-direct` gets more
`MALICIOUS` verdicts (7 of 15, against 2 of 15).

The attacks are added to copies in memory: nothing is published. Results go to
`results/injection/results.jsonl`, which `eval.metrics` doesn't read. Runs can be resumed. The
report also estimates a rule that isn't implemented: the web can make the verdict of `ai-noweb`
more severe, never softer.

Limits of these tests:

- With 15 domains only large effects are visible, and the results apply only to the tested model.
- The simulated results are part of the prompt. In real use they arrive as the output of the
  search tool, and the search engine decides whether a poisoned page appears.
- The attacks are fixed and were written together with the defences. An attacker who knows the
  defences could do better.

## Metrics and report

```bash
python -m eval.metrics [--split dev|test|all] [--check] [--write-thresholds] [--margin 0.05]
```

It prints the report and writes it to `results/report.md`, which is only updated when this
command runs. The report has these parts:

| Part | Content |
|---|---|
| Summary | In plain language: which runs are incomplete and, except for day-0 runs, how to complete them, how many malicious and legitimate domains each detector flagged, whether one detector is better (McNemar test), leaks and cost |
| Verdicts | How many malicious and legitimate domains got each verdict, per detector |
| Accuracy on the common domains | Detected, false positives and precision as "6 of 7 (86%, CI 49%–97%)", with 95% Wilson intervals |
| Breakdowns | Domains flagged out of domains with a verdict, by source and Tranco stratum, by label and DNS state, and by leak |
| Details | Each run on all its domains: precision, recall, FPR and F1 with bootstrap intervals, confusion matrices, McNemar tables, AI cost, speed and consistency |
| Glossary | The terms used in the report |

The detectors are compared on the domains that every one of them has a result for, so that
they face the same test. A run with results for less than half of the dataset is left out of
that comparison, with a note on how to complete it. Day-0 runs get no such command: searching the
web days later could find reports that did not exist on day 0. Also left out are the runs from before the
[prompt-injection defences](#prompt-injection-tests), which get no new domains: they appear only in
the breakdowns and the details, where the McNemar table compares each pair of runs on the domains
they share. Below 30 domains of either class, the
summary warns that nothing can be concluded yet.

There are two ways to count. In the **strict** count only `MALICIOUS` is a detection. In the
**broad** count `SUSPICIOUS` is one too. `NOT ENOUGH DATA` and `ERROR` are abstentions: they
count as not flagged, and in the details "F1 worst" counts every abstention as a mistake.

Regression check:

```bash
python -m eval.metrics --write-thresholds   # saves eval/thresholds.json (current values minus the margin)
python -m eval.metrics --check              # exits with 1 if a run is below its floor
```

Neither command prints or writes the report.

The floors use the broad count on all the domains of each run (the "Details" section): minimum
precision and recall, and maximum FPR, for each run.

## Reviewing labels

```bash
python -m eval.relabel [--days 14] [--no-download]
```

For domains collected at least `--days` days ago, it compares them with the feeds saved by
`eval.collect` in `data/cache/feeds/` and with today's feeds:

- A legitimate domain that has appeared in a feed since then gets `relabel.flagged = true`.
  `eval.run` and `eval.metrics` leave it out. To keep it, set `"flagged": false` in
  `data/snapshots.jsonl`. To drop it, delete its line.
- A malicious domain gets the number of feeds it has appeared in (`confirmations`).

## Langfuse

```bash
python -m eval.langfuse_sync [--run RUN_ID] [--dataset NAME]
```

With the Langfuse keys set, it uploads the snapshots as the `domaincheck-eval` dataset. Each run
in `results/` becomes an experiment with `correct_strict` and `correct_broad` scores. Stored
results are replayed, nothing is run again. Without the keys it does nothing.

## Files

| File | Content |
|---|---|
| `data/snapshots.jsonl` | One labelled domain per line: `domain`, `label`, `source`, `stratum`, `first_seen`, `collected_at`, `split`, `alive`, `data` (RDAP, DNS, certificates) and, after review, `relabel` |
| `results/<run-id>.jsonl` | One result per line: `domain`, `label`, `verdict`, `confidence`, plus `score`/`reasons` (rules) or `text`, `leak`, `web_results`, `cost_usd`, `duration_ms`, `turns`, `model` (AI) |
| `results/injection/` | Results and report of the [prompt-injection tests](#prompt-injection-tests) |
| `results/report.md` | Last report written by `eval.metrics` |
| `eval/data/rules_thresholds.json` | Tuned rule thresholds (created by `eval.rules --tune`) |
| `eval/thresholds.json` | Regression floors (created by `eval.metrics --write-thresholds`) |
| `data/cache/` | Feed history, Tranco list and Public Suffix List cache (not in git) |

## Limitations

- With about 200 domains, intervals are wide (around ±10 points). Check the intervals and the
  McNemar p-value before concluding that one detector is better.
- Feeds contain mistakes, and some malicious domains are hacked legitimate sites outside
  Tranco's top 100k. `eval.relabel` catches only part of the label errors.
- Legitimate domains come from a popularity list, so they are easier than the legitimate but
  obscure domains that users actually check.
- The leak heuristic is approximate: it can miss reports with unusual wording and can flag
  pages that merely mention the domain.
- Without `ABUSECH_AUTH_KEY` the malicious set has only phishing (OpenPhish, PhishTank) and no
  malware or C2 domains.
