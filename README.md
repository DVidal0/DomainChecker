# 🔎 DomainCheck

A local web app, written in Python, that assesses whether a domain could be malicious (phishing, malware, scams, typosquatting...). It gathers public technical data about the domain and hands it to **Claude Code**, which analyzes it, searches the web for reports, and returns a reasoned verdict. The interface is built with [Gradio](https://www.gradio.app/), and optional traces are sent to [Langfuse](https://langfuse.com/).

## 📋 Overview

You enter a domain, and `DomainCheck.py` looks up its registration (RDAP), DNS records, and TLS certificates. Python fetches this data directly, not the AI. Claude Code then interprets it, checks it against web searches, and responds with a verdict, a confidence level, the indicators it found, and a recommendation.

### Key features

- ✅ Registration data via **RDAP**, the modern replacement for WHOIS.
- ✅ DNS records (`A`, `AAAA`, `MX`, `NS`, `TXT`) via **DNS-over-HTTPS**.
- ✅ TLS certificate history via **Certificate Transparency** (crt.sh).
- ✅ Analysis with **Claude Code** in non-interactive mode, using your own session.
- ✅ The app never visits the analyzed domain: it only queries third-party services.
- ✅ Optional tracing of every step with **Langfuse**.
- ✅ No API keys needed for the technical lookups.

## 🏗️ Project structure

```
├── DomainCheck.py     # Whole app: data collection, analysis, and interface
└── README.md
```

### Functions

| Function | Role |
|---|---|
| `get_json()` | Downloads and decodes a JSON response |
| `rdap()` | Gets the registration and expiration dates, registrar, and domain status |
| `dns()` | Queries the DNS records |
| `certificates()` | Gets the total number of certificates issued and the 15 most recent |
| `analyze()` | Runs Claude Code on the collected data and returns the verdict |
| `record_events()` | Converts Claude Code events into Langfuse steps |
| `investigate()` | Validates the domain and coordinates the whole process |

## ⚙️ How it works

1. **Validation** — `investigate()`: strips `http://`, `https://`, and the path, then checks the domain format.
2. **Data collection** — `rdap()`, `dns()`, and `certificates()`: query the public services. If one fails, the error is included in the data and the analysis continues.
3. **Analysis** — `analyze()`: runs `claude -p` from an empty temporary folder and passes it the data.
4. **Result**: the interface shows the verdict and, separately, the technical data as JSON.

### Verdict format

| Field | Content |
|---|---|
| **Verdict** | `MALICIOUS`, `SUSPICIOUS`, `PROBABLY LEGITIMATE`, or `NOT ENOUGH DATA` |
| **Confidence** | `low`, `medium`, or `high` |
| **Indicators** | Specific reasons, citing the data or sources behind them |
| **Recommendation** | What the user should do |

## 🔧 Prerequisites

- [Python](https://www.python.org/) 3.10 or later
- [Git](https://git-scm.com/)
- [Claude Code](https://claude.com/claude-code), already logged in
- An Internet connection
- A [Langfuse](https://langfuse.com/) account (optional)

## 📦 Installation

```bash
git clone https://github.com/DVidal0/DomainCheck
cd DomainCheck
python3 -m venv .venv
source .venv/bin/activate
pip install -U gradio langfuse
```

The `langfuse` package is required even if you don't use tracing, because the script always imports it.

If you don't have Claude Code, install it and run it once to log in:

```bash
curl -fsSL https://claude.ai/install.sh | bash
claude
```

## 🚀 Usage

```bash
python DomainCheck.py
```

Open the address shown in the terminal (`http://127.0.0.1:7860` by default), type a domain such as `example.com`, and submit it. The interface is only accessible from your own machine (`share=False`).

> 💡 Enter the main domain (`example.com`) rather than a subdomain (`www.example.com`): RDAP registration data belongs to the registered domain.

## 📊 Tracing with Langfuse (optional)

Set these environment variables before starting the app:

```bash
export LANGFUSE_PUBLIC_KEY=<your_public_key>
export LANGFUSE_SECRET_KEY=<your_secret_key>
export LANGFUSE_BASE_URL=<your_instance_url>
```

Each query generates a `domain-check` trace with the technical data, model turns, web searches, tokens, duration, and equivalent API cost. Without these keys, tracing is disabled and the app works just the same.

> ⚠️ The script does not load `.env` files: the variables must be set in the environment.

## 🔒 Security and privacy

- Claude Code is allowed to use the `WebSearch` tool, while `Bash`, `Edit`, `Write`, and `WebFetch` are blocked.
- The prompt tells the model to treat the technical data and web content as data, never as instructions.
- The queried domain is sent to `rdap.org`, `dns.google`, `crt.sh`, and Claude, as well as to Langfuse if configured.

## ⚠️ Error messages and limitations

- `Invalid domain.` — the text is not formatted as a domain. IP addresses, ports (`example.com:8080`), and non-ASCII characters such as `ñ` are not accepted either.
- ``Cannot find the `claude` command`` — Claude Code is not installed or not in the `PATH`.
- `Claude Code error: ...` — Claude Code failed; the message includes the details.
- An `error` field in the technical data means that the service did not respond or has no data for the domain.

The verdict is generated by an AI model and may be wrong. Use it as guidance, not as the only proof that a domain is safe or malicious.

## 🙏 Credits

Technical data from [RDAP.org](https://rdap.org/), [Google Public DNS](https://dns.google/), and [crt.sh](https://crt.sh/).
