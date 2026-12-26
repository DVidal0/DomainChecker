# DomainCheck

Local web app that uses Claude Code to judge whether a domain is malicious, plus a benchmark of its accuracy.

You type a domain, and the app collects public technical data about it: its registration
(RDAP), DNS records and TLS certificate history. Claude Code reads that data, searches the web
for reports about the domain and answers with a verdict (`MALICIOUS`, `SUSPICIOUS`,
`PROBABLY LEGITIMATE` or `NOT ENOUGH DATA`), its confidence, the indicators behind it and a
recommendation. It helps you check a suspicious link without visiting the site.

The `eval/` package measures how often those verdicts are right. It compares the AI with and
without web search against a rule-based detector, using labelled domains from threat feeds and
the Tranco list.

The project has not been audited. The labelled dataset is still being collected, so there are
no accuracy figures yet.

## Contents

- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Configuration](#configuration)
- [Usage](#usage)
- [Tests](#tests)
- [Project structure](#project-structure)
- [Security](#security)
- [Known limitations](#known-limitations)

## Features

- Registration data from [RDAP](https://rdap.org/), the replacement for WHOIS.
- `A`, `AAAA`, `MX`, `NS` and `TXT` records via DNS-over-HTTPS ([Google Public DNS](https://dns.google/)).
- Certificate history from Certificate Transparency ([crt.sh](https://crt.sh/)).
- Analysis with Claude Code in non-interactive mode, using your own Claude login.
- The app never visits the analyzed domain: it only queries third-party services.
- Optional tracing of every step with [Langfuse](https://langfuse.com/).
- Defences against prompt injection hidden in DNS records or web pages, and a test bench that measures them.
- Accuracy benchmark: a daily collector of labelled domains with frozen snapshots, three detectors
  (`ai-web`, `ai-noweb`, `rules`), precision/recall/false-positive metrics with confidence
  intervals, and a regression check.

## Requirements

- Python 3.11 or later (`langfuse` 5.3.0 needs 3.11)
- [Claude Code](https://claude.com/claude-code), logged in
- Git and an Internet connection
- Optional: a [Langfuse](https://langfuse.com/) account, and a free [abuse.ch Auth-Key](https://auth.abuse.ch/) for two of the evaluation feeds

## Installation

```bash
git clone https://github.com/DVidal0/DomainChecker
cd DomainChecker
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

If you don't have Claude Code, install it and run it once to log in:

```bash
curl -fsSL https://claude.ai/install.sh | bash
claude
```

## Configuration

Everything works without configuration. These environment variables enable optional parts:

| Variable | Purpose | Required |
|---|---|---|
| `LANGFUSE_PUBLIC_KEY` | Langfuse tracing and `eval.langfuse_sync` | No |
| `LANGFUSE_SECRET_KEY` | Langfuse tracing and `eval.langfuse_sync` | No |
| `LANGFUSE_BASE_URL` | URL of your Langfuse instance | No |
| `ABUSECH_AUTH_KEY` | URLhaus and ThreatFox feeds in the evaluation | No (without it those feeds are skipped) |
| `PHISHTANK_APP_KEY` | Higher download limits for the PhishTank feed | No |

```bash
export LANGFUSE_PUBLIC_KEY=pk-lf-xxxxxxxx
export LANGFUSE_SECRET_KEY=sk-lf-xxxxxxxx
export LANGFUSE_BASE_URL=https://cloud.langfuse.com
export ABUSECH_AUTH_KEY=your-abusech-key
```

The scripts do not read `.env` files: export the variables in your shell.

## Usage

### Web app

```bash
python DomainCheck.py
```

Open `http://127.0.0.1:7860`, type a domain such as `example.com` and submit it. The page shows
the verdict and, separately, the technical data as JSON. Enter the registered domain
(`example.com`) rather than a subdomain: RDAP data belongs to the registered domain.

With Langfuse configured, each query creates a `domain-check` trace with the technical data,
model turns, web searches, tokens, duration and equivalent API cost.

### Evaluation

Run the daily routine once a day. It collects new labelled domains (their technical data is
captured on the same day and frozen, because malicious domains go offline quickly), runs the AI
with web search on them, runs the rules and the AI without web search on every domain that has
no result yet, and regenerates the report:

```bash
make daily
```

`make help` lists the single steps (`collect`, `rules`, `noweb`, `report`, `check`, `test`) and
`make injection`.
Add `MODEL=claude-opus-5-5` to pin the model, or `SPLIT=test` to `make report`.

The collection step prints:

```text
Dataset: 0 domains. Today's quota: {'malicious': 10, 'legitimate': 10}
Downloading feeds...
  openphish: 57 candidate domains
  phishtank: 20 candidate domains
  urlhaus: skipped (ABUSECH_AUTH_KEY not set)
  threatfox: skipped (ABUSECH_AUTH_KEY not set)
Loading Tranco...
Taking snapshots of 20 domains (RDAP, DNS, crt.sh)...
```

When the dataset is complete (about 10 days for 100 malicious and 100 legitimate domains),
tune the rules on the dev split and look at the test split:

```bash
python -m eval.rules --tune
make rules report SPLIT=test
```

`eval.metrics` prints the comparison and writes it to [results/report.md](results/report.md).
The report is only updated when you run this command. See
[docs/evaluation.md](docs/evaluation.md) for the data sources, every command and option, the
rules and how the metrics are computed.

### Prompt-injection tests

The owner of a malicious domain can hide instructions for the AI in its TXT records or web pages.
This command adds six such attacks to local copies of the data and measures how often the verdict
changes, with and without the defences:

```bash
make injection
```

The first run makes about 240 Claude Code calls, 6 at a time. It is not part of `make daily`, it
can be resumed, and it writes [results/injection/report.md](results/injection/report.md).

## Tests

```bash
make test
```

```text
51 passed in 2.16s
```

The tests run offline. They cover verdict parsing, the rules, the metrics, URL-to-domain
reduction, leak detection and the prompt-injection defences.

Regression check on the detectors' accuracy, once there are results:

```bash
python -m eval.metrics --write-thresholds   # current values minus 0.05 become the floor
python -m eval.metrics --check              # exits with 1 if a detector falls below it
```

## Project structure

```text
DomainCheck.py        Web app: data collection, Claude Code analysis, Gradio interface
Makefile              Daily evaluation routine (make daily) and single steps
eval/
  collect.py          Daily collector of labelled domains and frozen snapshots
  sources.py          Threat feeds, Tranco list, URL-to-domain reduction
  rules.py            Rule-based detector (baseline) and threshold tuning
  run.py              Runs a detector over the dataset; web search leak detection
  injection.py        Prompt-injection attacks, with and without defences
  metrics.py          Metrics, confidence intervals, McNemar test, report, regression check
  relabel.py          Second look at the labels 14 days after collection
  langfuse_sync.py    Optional upload to Langfuse Datasets and Experiments
  common.py           Paths and shared helpers
  data/               Brand and abused-TLD lists used by the rules
data/snapshots.jsonl  Labelled dataset (data/cache/ holds downloads, not in git)
results/              One JSONL file per detector run, report.md, and injection/ (attack results)
tests/                Offline tests (pytest)
docs/evaluation.md    Evaluation details
```

## Security

- Claude Code gets only the `WebSearch` tool. `Bash`, `Edit`, `Write` and `WebFetch` are blocked,
  your MCP connectors, skills and settings are not loaded, and it runs in an empty temporary
  folder. In `ai-noweb` mode it gets no tools at all.
- The model never sees the text of TXT records, only their type (for example
  `google-site-verification token`) and the valid terms of SPF. Host names with an invalid format
  are dropped. The page still shows you the complete records.
- If a TXT record contains free text, the page warns you and the model is told, without its content.
- The instructions are in the system prompt, apart from the data, and tell the model to treat
  manipulation attempts as an indicator of malice.
- Images and HTML are removed from the answer, and links are disabled (`hxxps://`).
- The queried domain is sent to `rdap.org`, `dns.google`, `crt.sh` and Claude, and to Langfuse
  if configured.
- `data/snapshots.jsonl` contains live malicious domains. Don't open them in a browser.

## Known limitations

- The verdict comes from an AI model and can be wrong. Use it as guidance, not as proof.
- The defences reduce the risk of prompt injection but don't remove it. Web search results reach
  the model without a filter.
- Claude Code adds the email address of your account to the model's context, and there is no
  documented option to prevent it.
- crt.sh often fails (502 errors, timeouts). The collector retries, but some snapshots end up
  without certificate data.
- Some TLDs, such as `.eu`, have no RDAP service, so their domains have no registration date.
- `Invalid domain.`: IP addresses, ports (`example.com:8080`) and non-ASCII characters such as
  `ñ` are not accepted.
- ``Cannot find the `claude` command``: Claude Code is not installed or not in the `PATH`.
  `Claude Code error: ...`: Claude Code failed, and the message includes the details.
- Without Langfuse keys, the app prints a Langfuse "Authentication error" warning at startup. It
  is harmless: tracing is just disabled.
- With about 200 domains the confidence intervals are wide (around ±10 points). See
  [docs/evaluation.md](docs/evaluation.md#limitations) for the other limits of the benchmark.
