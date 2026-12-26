"""Run a detector over the frozen dataset and save one result per domain.

    python -m eval.run --detector rules
    python -m eval.run --detector ai-noweb --split test --limit 20
    python -m eval.run --detector ai-web --run-id ai-web-day14

It can be resumed: domains that already have a result in results/<run_id>.jsonl are skipped.
AI calls run one at a time with a pause, so as not to hit the subscription limits.
"""
import argparse
import json
import re
import time
from urllib.parse import urlsplit

from eval.common import RESULTS, SNAPSHOTS, append_jsonl, now_iso, read_jsonl

DETECTORS = ("rules", "ai-web", "ai-noweb")
# Sites whose page about a domain means it is already in a threat list or was reported.
THREAT_INTEL = ("abuse.ch", "phishtank", "openphish", "virustotal.com", "urlscan.io", "any.run",
                "hybrid-analysis", "otx.alienvault", "phishstats", "tweetfeed", "spamhaus",
                "phish.report", "checkphish", "netcraft", "phishing.army", "phishing.database")
REPORT_WORDS = re.compile(r"phish|malware|malicious|\bscam\b|fraud|blocklist|blacklist|\bioc\b|"
                          r"reported|threat", re.I)
URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.I)
MAX_STORED = 6000  # characters kept per web search result


def _links(text):
    """Split a WebSearch result into its links [{title, url}] and the remaining text."""
    i = text.find("Links: [")
    if i < 0:
        return [], text
    try:
        links, end = json.JSONDecoder().raw_decode(text, i + len("Links: "))
    except ValueError:
        return [], text
    return [l for l in links if isinstance(l, dict)], text[:i] + text[end:]


def detect_leak(domain, web_results):
    """Did the web search find this domain already reported? Return (bool, evidence).
    A leak is a link that names the domain and comes from a threat-intel source or has
    report words in its title, or a threat-intel URL with the domain in the free text.
    Report words in the prose summary don't count: it often denies any report ("found no
    reports of phishing"). The echoed query line is ignored for the same reason."""
    pattern = re.compile(r"(?<![a-z0-9-])" + re.escape(domain) + r"(?![a-z0-9-])", re.I)
    for text in web_results or []:
        if text.startswith("Web search results for query"):
            text = text.split("\n", 1)[1] if "\n" in text else ""
        links, rest = _links(text)
        for l in links:
            title, url = str(l.get("title", "")), str(l.get("url", ""))
            if not (pattern.search(title) or pattern.search(url)):
                continue
            host = (urlsplit(url).hostname or "").lower()
            if any(t in host for t in THREAT_INTEL) or REPORT_WORDS.search(title):
                return True, f"{title} - {url}"[:500]
        for url in URL_RE.findall(rest):
            host = (urlsplit(url).hostname or "").lower()
            if pattern.search(url) and any(t in host for t in THREAT_INTEL):
                return True, url[:500]
    return False, None


def default_run_id(detector):
    """AI results from before the prompt-injection defences are in ai-web*.jsonl and
    ai-noweb.jsonl. The new ones go to other files, because the prompt is different."""
    return detector if detector == "rules" else f"{detector}-hardened"


def _ai(record, web_search, model):
    import DomainCheck
    from langfuse import observe, propagate_attributes

    @observe(name="eval-item", as_type="agent")
    def call():
        with propagate_attributes(trace_name="domaincheck-eval", tags=["eval", "web" if web_search else "no-web"],
                                  metadata={"domain": record["domain"], "label": record["label"]}):
            return DomainCheck.analyze(record["domain"], record["data"], web_search=web_search, model=model)

    out = call()
    if out["text"].startswith(("Claude Code error", "Cannot find the `claude` command")):
        raise RuntimeError(out["text"][:500])
    leak, evidence = detect_leak(record["domain"], out["web_results"]) if web_search else (False, None)
    return {"verdict": out["verdict"], "confidence": out["confidence"], "text": out["text"],
            "leak": leak, "leak_evidence": evidence, "web_searches": len(out["web_results"]),
            "web_results": [t[:MAX_STORED] for t in out["web_results"]],
            "cost_usd": out["cost_usd"], "duration_ms": out["duration_ms"],
            "turns": out["turns"], "model": out["model"], "hardened": out["hardened"]}


def evaluate(record, detector, model=None):
    if detector == "rules":
        from eval import rules
        r = rules.classify(record["domain"], record["data"], record["collected_at"])
        return {"verdict": r["verdict"], "score": r["score"], "reasons": r["reasons"]}
    return _ai(record, web_search=(detector == "ai-web"), model=model)


def run(records, detector, run_id=None, model=None, repeats=1, sleep=5.0, log=print):
    """Evaluate the records that have no result yet. Return the number of new results."""
    run_id = run_id or default_run_id(detector)
    path = RESULTS / f"{run_id}.jsonl"
    stored = read_jsonl(path)
    if detector != "rules" and any(not r.get("hardened") for r in stored):
        raise SystemExit(f"{path} has results from before the prompt-injection defences: use another --run-id")
    done = {(r["domain"], r.get("repeat", 0)) for r in stored}
    if detector == "rules":
        done = set()  # rules are instant and deterministic: always recompute
        path.unlink(missing_ok=True)
    todo = [(r, k) for r in records for k in range(repeats) if (r["domain"], k) not in done]
    log(f"{run_id}: {len(todo)} pending ({len(done)} already done)")
    new, errors = 0, 0
    for i, (r, k) in enumerate(todo, 1):
        try:
            out = evaluate(r, detector, model)
        except RuntimeError as e:
            errors += 1
            log(f"  [{i}/{len(todo)}] {r['domain']}: ERROR {e}")
            if errors >= 3:
                log("  3 errors in a row (limits reached?): stopping. Run it again later to resume.")
                break
            time.sleep(sleep * 4)
            continue
        errors = 0
        append_jsonl(path, [{"domain": r["domain"], "label": r["label"], "split": r["split"],
                             "detector": detector, "run_id": run_id, "repeat": k,
                             "evaluated_at": now_iso(), **out}])
        new += 1
        if detector != "rules":
            log(f"  [{i}/{len(todo)}] {r['domain']} ({r['label']}): {out['verdict']}"
                + (" [leak]" if out.get("leak") else ""))
            time.sleep(sleep)
    return new


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--detector", choices=DETECTORS, required=True)
    ap.add_argument("--run-id", help="name of the results file (default: rules, ai-web-hardened, ai-noweb-hardened)")
    ap.add_argument("--split", choices=("dev", "test", "all"), default="all")
    ap.add_argument("--limit", type=int, help="evaluate at most N domains")
    ap.add_argument("--repeats", type=int, default=1, help="runs per domain (to measure AI consistency)")
    ap.add_argument("--model", help="Claude model, e.g. claude-opus-5-5 (pin it for reproducible runs)")
    ap.add_argument("--sleep", type=float, default=5.0, help="seconds between AI calls")
    args = ap.parse_args()

    records = [r for r in read_jsonl(SNAPSHOTS)
               if args.split == "all" or r["split"] == args.split]
    records = [r for r in records if not (r.get("relabel") or {}).get("flagged")]
    if args.limit:  # balanced: alternate malicious and legitimate
        mal = [r for r in records if r["label"] == "malicious"]
        leg = [r for r in records if r["label"] != "malicious"]
        mixed = [r for pair in zip(mal, leg) for r in pair] + mal[len(leg):] + leg[len(mal):]
        records = mixed[:args.limit]
    n = run(records, args.detector, args.run_id, args.model, args.repeats, args.sleep)
    print(f"{n} new results in {RESULTS / ((args.run_id or default_run_id(args.detector)) + '.jsonl')}")


if __name__ == "__main__":
    main()
