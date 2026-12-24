"""Second look at the labels, some days after collection.

    python -m eval.relabel              # checks domains collected 14+ days ago
    python -m eval.relabel --days 7

- A legitimate domain that has appeared in a threat feed since it was collected is flagged
  for review (relabel.flagged = true): run.py and metrics.py leave it out until you decide.
  To keep it, set "flagged": false by hand; to drop it, delete its line.
- For a malicious domain it counts in how many feeds it has appeared (confirmations).
It uses the feed history saved by collect.py (data/cache/feeds) plus today's feeds.
"""
import argparse
import json
from datetime import timedelta

from eval import sources
from eval.common import CACHE, SNAPSHOTS, now, now_iso, parse_time, read_jsonl, write_jsonl


def feed_history():
    """{date: {source: set(domains)}} from the files written by collect.py."""
    hist = {}
    for path in sorted((CACHE / "feeds").glob("*.json")):
        hist[path.stem] = {s: set(d) for s, d in json.loads(path.read_text()).items()}
    return hist


def review(record, hist):
    collected = record["collected_at"][:10]
    seen = sorted({(day, s) for day, feeds in hist.items() if day >= collected
                   for s, domains in feeds.items() if record["domain"] in domains})
    if record["label"] == "malicious":
        sources_seen = sorted({s for _, s in seen} | {record["source"]})
        return {"checked_at": now_iso(), "flagged": False, "confirmations": len(sources_seen),
                "notes": "seen in " + ", ".join(sources_seen)}
    if seen:
        day, s = seen[0]
        return {"checked_at": now_iso(), "flagged": True, "notes": f"appeared in {s} on {day}"}
    return {"checked_at": now_iso(), "flagged": False, "notes": "not seen in any feed"}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--days", type=int, default=14)
    ap.add_argument("--no-download", action="store_true", help="use only the saved feed history")
    args = ap.parse_args()

    records = read_jsonl(SNAPSHOTS)
    cutoff = now() - timedelta(days=args.days)
    due = [r for r in records if not r.get("relabel") and parse_time(r["collected_at"]) <= cutoff]
    if not due:
        print(f"No domains collected more than {args.days} days ago are pending review.")
        return
    hist = feed_history()
    if not args.no_download:
        today = {s: {c["domain"] for c in cands} for s, cands in sources.malicious_candidates().items()}
        hist[f"{now():%Y-%m-%d}"] = {s: hist.get(f"{now():%Y-%m-%d}", {}).get(s, set()) | d
                                     for s, d in today.items()}
    flagged = 0
    for r in due:
        r["relabel"] = review(r, hist)
        flagged += r["relabel"]["flagged"]
        if r["relabel"]["flagged"]:
            print(f"  REVIEW {r['domain']}: {r['relabel']['notes']}")
    write_jsonl(SNAPSHOTS, records)
    print(f"{len(due)} domains reviewed, {flagged} flagged.")


if __name__ == "__main__":
    main()
