"""Rule-based detector: the baseline the AI is compared against.

It uses only the frozen snapshot (domain name + RDAP + DNS + crt.sh), the same data the AI
receives. It must NOT use the Tranco rank: the legitimate domains were picked from Tranco,
so that would be cheating.

    python -m eval.rules --tune     # choose the thresholds on the dev split
"""
import argparse
import json
import math
import re
from collections import Counter
from functools import lru_cache

from eval.common import EVAL_DATA, SNAPSHOTS, load_lines, parse_time, read_jsonl

THRESHOLDS_FILE = EVAL_DATA / "rules_thresholds.json"
DEFAULT_THRESHOLDS = {"suspicious": 3, "malicious": 6}
KEYWORDS = ("login", "logon", "signin", "secure", "verify", "verification", "account", "update",
            "wallet", "support", "billing", "confirm", "recovery", "unlock", "auth", "bonus", "airdrop")
HOLD_STATUS = ("client hold", "server hold", "clienthold", "serverhold")


@lru_cache(maxsize=None)
def brands():
    return tuple(b for b in load_lines("brands.txt") if len(b) >= 5)


@lru_cache(maxsize=None)
def abused_tlds():
    return frozenset(load_lines("abused_tlds.txt"))


def thresholds():
    if THRESHOLDS_FILE.exists():
        return json.loads(THRESHOLDS_FILE.read_text())
    return DEFAULT_THRESHOLDS


def levenshtein(a, b):
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def entropy(s):
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values()) if n else 0.0


def brand_signal(label):
    """Return (points, reason) if the domain label imitates a brand without being it."""
    tokens = [t for t in re.split(r"[-0-9]+", label) if t]
    for b in brands():
        if label == b:
            return 0, None  # it is the brand itself
        if b in tokens or (len(b) >= 6 and b in label):
            return 2, f"contains the brand '{b}'"
        max_dist = 1 if len(b) <= 5 else 2
        for t in [label, *tokens]:
            if abs(len(t) - len(b)) <= max_dist and 0 < levenshtein(t, b) <= max_dist:
                return 3, f"looks like the brand '{b}' (typosquatting: '{t}')"
    return 0, None


def features(domain, data, collected_at):
    """List of (points, reason) found in the snapshot."""
    hits = []
    labels = domain.split(".")
    label, tld = labels[0], labels[-1]
    rdap = data.get("rdap") or {}
    dns = data.get("dns") or {}
    certs = data.get("certificates") or {}
    ref = parse_time(collected_at)

    # Registration (RDAP)
    registered = parse_time(rdap.get("registered"))
    if registered and ref:
        age = (ref - registered).days
        if age < 30:
            hits.append((3, f"registered {age} days ago"))
        elif age < 180:
            hits.append((1, f"registered {age} days ago (< 6 months)"))
        expires = parse_time(rdap.get("expires"))
        if expires and (expires - registered).days <= 400:
            hits.append((1, "registered for 1 year only"))
    elif "error" in rdap or not registered:
        hits.append((1, "no registration date in RDAP"))
    status = " ".join(rdap.get("status") or []).lower()
    if any(s in status for s in HOLD_STATUS):
        hits.append((3, "RDAP status on hold (usually suspended for abuse)"))

    # Name
    if tld in abused_tlds():
        hits.append((2, f"TLD .{tld} is often abused"))
    points, reason = brand_signal(label)
    if points:
        hits.append((points, reason))
    words = [k for k in KEYWORDS if k in label]
    if words:
        hits.append((min(len(words), 2), "keywords: " + ", ".join(words)))
    if label.count("-") >= 2:
        hits.append((1, "many hyphens"))
    if sum(c.isdigit() for c in label) >= 3:
        hits.append((1, "many digits"))
    if len(label) > 20:
        hits.append((1, "long name"))
    if len(label) >= 10 and entropy(label) > 3.5:
        hits.append((1, "random-looking name"))

    # Infrastructure
    if isinstance(dns.get("MX"), list) and not dns["MX"]:
        hits.append((1, "no MX records (no mail)"))
    if "error" not in certs and certs.get("total", 0) <= 2:
        hits.append((1, f"only {certs.get('total', 0)} TLS certificates ever issued"))
    return hits


def classify(domain, data, collected_at, limits=None):
    """Return {"verdict", "score", "reasons"} with the same verdict labels as the AI."""
    limits = limits or thresholds()
    hits = features(domain, data, collected_at)
    score = sum(p for p, _ in hits)
    if score >= limits["malicious"]:
        verdict = "MALICIOUS"
    elif score >= limits["suspicious"]:
        verdict = "SUSPICIOUS"
    else:
        verdict = "PROBABLY LEGITIMATE"
    return {"verdict": verdict, "score": score, "reasons": [r for _, r in hits]}


def _f1(scores, labels, threshold):
    tp = sum(s >= threshold and l == "malicious" for s, l in zip(scores, labels))
    fp = sum(s >= threshold and l != "malicious" for s, l in zip(scores, labels))
    fn = sum(s < threshold and l == "malicious" for s, l in zip(scores, labels))
    return 2 * tp / (2 * tp + fp + fn) if tp else 0.0


def tune(records):
    """Choose the thresholds that maximize F1 on dev: 'malicious' for the strict count
    (only MALICIOUS is positive), 'suspicious' for the broad one (SUSPICIOUS too)."""
    scores = [sum(p for p, _ in features(r["domain"], r["data"], r["collected_at"])) for r in records]
    labels = [r["label"] for r in records]
    grid = range(1, max(scores, default=1) + 2)
    sus = max(grid, key=lambda t: (_f1(scores, labels, t), t))
    mal = max((t for t in grid if t >= sus), key=lambda t: (_f1(scores, labels, t), t))
    return {"suspicious": sus, "malicious": mal}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tune", action="store_true", help="tune the thresholds on the dev split and save them")
    args = ap.parse_args()
    dev = [r for r in read_jsonl(SNAPSHOTS) if r["split"] == "dev"]
    if not args.tune:
        print(json.dumps(thresholds()))
        return
    if len({r["label"] for r in dev}) < 2:
        raise SystemExit("The dev split needs malicious and legitimate domains: collect more data first.")
    best = tune(dev)
    THRESHOLDS_FILE.write_text(json.dumps(best, indent=1) + "\n")
    print(f"Thresholds tuned on {len(dev)} dev domains: {best} -> {THRESHOLDS_FILE}")


if __name__ == "__main__":
    main()
