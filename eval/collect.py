"""Daily collector: new labelled domains + their technical data, frozen on the same day.

    python -m eval.collect                 # today's quota (10 malicious + 10 legitimate)
    python -m eval.collect --limit 2       # quick test: 2 + 2
    python -m eval.collect --run-ai        # also run the AI with web search right away (day 0)

Malicious domains go offline within days, so their RDAP/DNS/certificates must be captured
as soon as they appear in a feed; every detector is later evaluated on that frozen snapshot.
Running it twice on the same day does not add more than the daily quota.
"""
import argparse
import json
import random
import time
from concurrent.futures import ThreadPoolExecutor

from eval.common import CACHE, SNAPSHOTS, append_jsonl, now, now_iso, read_jsonl, split_for
from eval import sources

TOP_EXCLUDE = 100_000  # malicious domains in Tranco's top 100k are likely hacked legit sites
STRATA = {"top10k": (0, 10_000), "tail": (100_000, 1_000_000)}  # Tranco ranks for legit domains


def save_feed_history(by_source):
    """Keep today's feed domains: relabel.py uses them to spot legit domains reported later."""
    path = CACHE / "feeds" / f"{now():%Y-%m-%d}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    old = json.loads(path.read_text()) if path.exists() else {}
    for name, cands in by_source.items():
        old[name] = sorted(set(old.get(name, [])) | {c["domain"] for c in cands})
    path.write_text(json.dumps(old))


def pick_malicious(by_source, quota, exclude, rng):
    """Round-robin across feeds so that no single source dominates the dataset."""
    pools = {s: [c for c in cands if c["domain"] not in exclude] for s, cands in by_source.items()}
    for pool in pools.values():
        rng.shuffle(pool)
    chosen, taken = [], set()
    while len(chosen) < quota and any(pools.values()):
        for pool in pools.values():
            while pool and pool[-1]["domain"] in taken:
                pool.pop()
            if pool and len(chosen) < quota:
                c = pool.pop()
                taken.add(c["domain"])
                chosen.append(c)
    return chosen


def pick_legit(ranking, stratum, quota, exclude, rng):
    from DomainCheck import DOMAIN_RE
    lo, hi = STRATA[stratum]
    chosen = []
    for _ in range(quota * 50):
        if len(chosen) >= quota:
            break
        i = rng.randrange(lo, min(hi, len(ranking)))
        d = ranking[i]
        if d in exclude or not DOMAIN_RE.match(d) or sources.to_domain(d)[0] != d:
            continue
        exclude.add(d)
        chosen.append({"domain": d, "source": "tranco", "stratum": stratum, "rank": i + 1,
                       "first_seen": None})
    return chosen


def snapshot(candidate, label, retries=3, wait=15):
    """Collect the technical data. Transient failures (crt.sh often answers 502) are retried,
    because the snapshot is frozen: a missing section would stay missing forever."""
    import DomainCheck
    domain = candidate["domain"]
    data = DomainCheck.collect(domain)
    for attempt in range(retries):
        failed = [k for k in ("rdap", "certificates") if "error" in data[k]
                  and not (k == "rdap" and "404" in data[k]["error"])]  # RDAP 404 = no data, not transient
        if not failed:
            break
        time.sleep(wait * (attempt + 1))
        for k in failed:
            data[k] = getattr(DomainCheck, k)(domain)
    dns = data.get("dns") or {}
    alive = any(isinstance(dns.get(t), list) and dns[t] for t in ("A", "AAAA"))
    return {"domain": candidate["domain"], "label": label, "source": candidate["source"],
            "stratum": candidate.get("stratum"), "rank": candidate.get("rank"),
            "url": candidate.get("url"), "first_seen": candidate.get("first_seen"),
            "collected_at": now_iso(), "split": split_for(candidate["domain"]),
            "alive": alive, "data": data}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--per-day", type=int, default=10, help="new domains per label and day")
    ap.add_argument("--target", type=int, default=100, help="total domains per label")
    ap.add_argument("--limit", type=int, help="override the daily quota (for tests)")
    ap.add_argument("--run-ai", action="store_true", help="run the AI with web search on the new domains")
    ap.add_argument("--model", help="Claude model for --run-ai")
    ap.add_argument("--seed", type=int)
    args = ap.parse_args()
    rng = random.Random(args.seed)

    existing = read_jsonl(SNAPSHOTS)
    known = {r["domain"] for r in existing}
    today = f"{now():%Y-%m-%d}"
    quota = {}
    for label in ("malicious", "legitimate"):
        total = sum(r["label"] == label for r in existing)
        today_n = sum(r["label"] == label and r["collected_at"].startswith(today) for r in existing)
        per_day = args.limit if args.limit is not None else args.per_day
        quota[label] = max(0, min(per_day - today_n, args.target - total))
    print(f"Dataset: {len(existing)} domains. Today's quota: {quota}")
    if not any(quota.values()):
        print("Nothing to do today.")
        return

    print("Downloading feeds...")
    by_source = sources.malicious_candidates()
    if not by_source:
        raise SystemExit("No malicious feed is available.")
    save_feed_history(by_source)
    feed_domains = {c["domain"] for cands in by_source.values() for c in cands}
    print("Loading Tranco...")
    ranking = sources.tranco()
    top = set(ranking[:TOP_EXCLUDE])

    chosen = [(c, "malicious") for c in
              pick_malicious(by_source, quota["malicious"], known | top, rng)]
    exclude = known | feed_domains
    half = quota["legitimate"] // 2
    for stratum, q in (("top10k", half), ("tail", quota["legitimate"] - half)):
        chosen += [(c, "legitimate") for c in pick_legit(ranking, stratum, q, exclude, rng)]

    print(f"Taking snapshots of {len(chosen)} domains (RDAP, DNS, crt.sh)...")
    with ThreadPoolExecutor(max_workers=4) as pool:
        records = list(pool.map(lambda cl: snapshot(*cl), chosen))
    append_jsonl(SNAPSHOTS, records)
    for r in records:
        print(f"  + {r['label']:10} {r['source']:9} {r['domain']}" + ("" if r["alive"] else "  (no A/AAAA)"))
    print(f"{len(records)} new snapshots in {SNAPSHOTS}")

    if args.run_ai:
        from eval.run import run
        run(records, "ai-web", run_id="ai-web-day0-hardened", model=args.model)


if __name__ == "__main__":
    main()
