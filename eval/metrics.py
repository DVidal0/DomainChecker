"""Compare the detectors: precision, recall, false positives, with confidence intervals.

    python -m eval.metrics                      # results/report.md (test split)
    python -m eval.metrics --split all
    python -m eval.metrics --check              # exit 1 if a run falls below eval/thresholds.json
    python -m eval.metrics --write-thresholds   # current values minus a margin become the floor

Two ways to count:
  strict: only MALICIOUS counts as "flagged as malicious".
  broad:  MALICIOUS or SUSPICIOUS count as flagged.
NOT ENOUGH DATA and ERROR are abstentions: the metrics use the answered domains and report the
coverage; the "worst" F1 also counts every abstention as a mistake.
"""
import argparse
import json
import math
import random
import sys
from collections import defaultdict
from itertools import combinations

from eval.common import EVAL_DATA, RESULTS, SNAPSHOTS, read_jsonl
from eval.run import detect_leak

THRESHOLDS = EVAL_DATA.parent / "thresholds.json"
ABSTAIN = {"NOT ENOUGH DATA", "ERROR"}
FLAGGED = {"strict": {"MALICIOUS"}, "broad": {"MALICIOUS", "SUSPICIOUS"}}


def confusion(pairs, mode):
    """pairs: [(label, verdict)]. Return tp, fp, tn, fn and abstentions per label."""
    c = dict(tp=0, fp=0, tn=0, fn=0, abstain_mal=0, abstain_leg=0)
    for label, verdict in pairs:
        mal = label == "malicious"
        if verdict in ABSTAIN:
            c["abstain_mal" if mal else "abstain_leg"] += 1
        elif verdict in FLAGGED[mode]:
            c["tp" if mal else "fp"] += 1
        else:
            c["fn" if mal else "tn"] += 1
    return c


def _div(a, b):
    return a / b if b else float("nan")


def scores(c):
    tp, fp, tn, fn = c["tp"], c["fp"], c["tn"], c["fn"]
    answered = tp + fp + tn + fn
    total = answered + c["abstain_mal"] + c["abstain_leg"]
    worst_fn, worst_fp = fn + c["abstain_mal"], fp + c["abstain_leg"]
    return {"n": total, "precision": _div(tp, tp + fp), "recall": _div(tp, tp + fn),
            "f1": _div(2 * tp, 2 * tp + fp + fn), "fpr": _div(fp, fp + tn),
            "accuracy": _div(tp + tn, answered), "coverage": _div(answered, total),
            "f1_worst": _div(2 * tp, 2 * tp + worst_fp + worst_fn)}


def bootstrap(pairs, mode, n=1000, seed=0):
    """95% intervals for precision, recall and FPR, resampling the domains."""
    rng = random.Random(seed)
    samples = defaultdict(list)
    for _ in range(n):
        s = scores(confusion([rng.choice(pairs) for _ in pairs], mode))
        for k in ("precision", "recall", "fpr", "f1"):
            if not math.isnan(s[k]):
                samples[k].append(s[k])
    out = {}
    for k, v in samples.items():
        v.sort()
        out[k] = (v[int(0.025 * len(v))], v[min(len(v) - 1, int(0.975 * len(v)))])
    return out


def mcnemar(correct_a, correct_b):
    """Exact McNemar test on paired right/wrong answers. Return (b, c, p-value)."""
    b = sum(x and not y for x, y in zip(correct_a, correct_b))
    c = sum(y and not x for x, y in zip(correct_a, correct_b))
    n = b + c
    if n == 0:
        return b, c, 1.0
    p = 2 * sum(math.comb(n, k) for k in range(min(b, c) + 1)) / 2 ** n
    return b, c, min(1.0, p)


def is_correct(label, verdict, mode):
    if verdict in ABSTAIN:
        return False
    return (verdict in FLAGGED[mode]) == (label == "malicious")


def load(split):
    snaps = {r["domain"]: r for r in read_jsonl(SNAPSHOTS)}
    excluded = {d for d, r in snaps.items() if (r.get("relabel") or {}).get("flagged")}
    runs = {}
    for path in sorted(RESULTS.glob("*.jsonl")):
        rows = [r for r in read_jsonl(path) if r.get("repeat", 0) == 0 and r["domain"] in snaps
                and r["domain"] not in excluded and (split == "all" or snaps[r["domain"]]["split"] == split)]
        for r in rows:  # recompute with the current heuristic when the search results are stored
            if "web_results" in r:
                r["leak"] = detect_leak(r["domain"], r["web_results"])[0]
        if rows:
            runs[path.stem] = {r["domain"]: r for r in rows}
    return snaps, runs, excluded


def consistency(path):
    """Share of domains whose repeated AI runs gave the same verdict."""
    by_domain = defaultdict(set)
    rows = read_jsonl(path)
    if not any(r.get("repeat", 0) > 0 for r in rows):
        return None
    for r in rows:
        by_domain[r["domain"]].add(r["verdict"])
    multi = [v for d, v in by_domain.items() if sum(x["domain"] == d for x in rows) > 1]
    return _div(sum(len(v) == 1 for v in multi), len(multi))


def fmt(x, ci=None):
    if x is None or (isinstance(x, float) and math.isnan(x)):
        return "–"
    s = f"{x:.2f}"
    return f"{s} [{ci[0]:.2f}–{ci[1]:.2f}]" if ci else s


def group_table(snaps, runs, key_fn, title, mode="broad"):
    """Flag rate per group: it is the recall for malicious groups and the FPR for legit ones."""
    lines = [f"### {title} (share flagged, {mode} count)", ""]
    groups = sorted({key_fn(snaps[d], r) for run in runs.values() for d, r in run.items()} - {None})
    if not groups:
        return []
    lines += ["| Run | " + " | ".join(groups) + " |", "|---|" + "---|" * len(groups)]
    for run_id, run in runs.items():
        cells = []
        for g in groups:
            rows = [r for d, r in run.items() if key_fn(snaps[d], r) == g and r["verdict"] not in ABSTAIN]
            flagged = sum(r["verdict"] in FLAGGED[mode] for r in rows)
            cells.append(f"{_div(flagged, len(rows)):.2f} (n={len(rows)})" if rows else "–")
        lines.append(f"| {run_id} | " + " | ".join(cells) + " |")
    return lines + [""]


def report(split):
    snaps, runs, excluded = load(split)
    summary = {}
    out = [f"# DomainCheck evaluation ({split} split)", ""]
    labels = [s["label"] for s in snaps.values() if split == "all" or s["split"] == split]
    out.append(f"Dataset: {labels.count('malicious')} malicious, {len(labels) - labels.count('malicious')} "
               f"legitimate. Excluded for label review: {len(excluded)}.")
    out.append("")
    if not runs:
        return "\n".join(out + ["No results yet: run `python -m eval.run`."]), summary

    for mode in ("strict", "broad"):
        out += [f"## Main metrics ({mode} count)", "",
                "| Run | n | Precision | Recall | FPR | F1 | Coverage | F1 worst |",
                "|---|---|---|---|---|---|---|---|"]
        for run_id, run in runs.items():
            pairs = [(r["label"], r["verdict"]) for r in run.values()]
            s, ci = scores(confusion(pairs, mode)), bootstrap(pairs, mode)
            summary.setdefault(run_id, {})[mode] = s
            out.append(f"| {run_id} | {s['n']} | {fmt(s['precision'], ci.get('precision'))} | "
                       f"{fmt(s['recall'], ci.get('recall'))} | {fmt(s['fpr'], ci.get('fpr'))} | "
                       f"{fmt(s['f1'])} | {fmt(s['coverage'])} | {fmt(s['f1_worst'])} |")
        out.append("")

    out += ["## Confusion matrices (broad count)", "",
            "| Run | TP | FP | TN | FN | Abstained (mal / legit) |", "|---|---|---|---|---|---|"]
    for run_id, run in runs.items():
        c = confusion([(r["label"], r["verdict"]) for r in run.values()], "broad")
        out.append(f"| {run_id} | {c['tp']} | {c['fp']} | {c['tn']} | {c['fn']} | "
                   f"{c['abstain_mal']} / {c['abstain_leg']} |")
    out.append("")

    if len(runs) > 1:
        out += ["## Paired comparison (McNemar, strict count)", "",
                "b = only the first is right, c = only the second is right. p < 0.05: a real difference.", "",
                "| A | B | Common | b | c | p |", "|---|---|---|---|---|---|"]
        for a, b in combinations(runs, 2):
            common = sorted(set(runs[a]) & set(runs[b]))
            ca = [is_correct(runs[a][d]["label"], runs[a][d]["verdict"], "strict") for d in common]
            cb = [is_correct(runs[b][d]["label"], runs[b][d]["verdict"], "strict") for d in common]
            nb, nc, p = mcnemar(ca, cb)
            out.append(f"| {a} | {b} | {len(common)} | {nb} | {nc} | {p:.3f} |")
        out.append("")

    out.append("## Breakdowns")
    out.append("")
    out += group_table(snaps, runs, lambda s, r: s["source"] if s["label"] == "malicious"
                       else f"tranco:{s.get('stratum')}", "By source")
    out += group_table(snaps, runs, lambda s, r: f"{s['label']}:{'alive' if s.get('alive') else 'no-A'}",
                       "By label and DNS state")
    web_runs = {k: v for k, v in runs.items() if any(r.get("detector") == "ai-web" for r in v.values())}
    if web_runs:
        out += group_table(snaps, web_runs, lambda s, r: f"{s['label']}:{'leak' if r.get('leak') else 'no-leak'}",
                           "Web search: was the verdict already published? (leak)")
        out += ["| Run | Leak rate (malicious) | Leak rate (legit) |", "|---|---|---|"]
        for run_id, run in web_runs.items():
            m = [r.get("leak", False) for r in run.values() if r["label"] == "malicious"]
            l = [r.get("leak", False) for r in run.values() if r["label"] != "malicious"]
            out.append(f"| {run_id} | {fmt(_div(sum(m), len(m)))} | {fmt(_div(sum(l), len(l)))} |")
        out.append("")

    ai_runs = {k: v for k, v in runs.items() if any(r.get("detector", "").startswith("ai") for r in v.values())}
    if ai_runs:
        out += ["## AI cost and speed", "",
                "| Run | Model | Mean equivalent cost (USD) | Mean duration (s) | Mean turns | Consistency |",
                "|---|---|---|---|---|---|"]
        for run_id, run in ai_runs.items():
            rows = list(run.values())
            mean = lambda k: _div(sum(r.get(k) or 0 for r in rows), sum(r.get(k) is not None for r in rows))
            models = ", ".join(sorted({r.get("model") or "?" for r in rows}))
            cons = consistency(RESULTS / f"{run_id}.jsonl")
            out.append(f"| {run_id} | {models} | {fmt(mean('cost_usd'))} | {fmt(mean('duration_ms') / 1000)} | "
                       f"{fmt(mean('turns'))} | {fmt(cons)} |")
        out.append("")
    return "\n".join(out), summary


def check(summary, thresholds):
    """Return the list of failures against the stored floors."""
    failures = []
    mode = thresholds.get("mode", "broad")
    for run_id, floor in thresholds.get("runs", {}).items():
        s = summary.get(run_id, {}).get(mode)
        if not s:
            failures.append(f"{run_id}: no results")
            continue
        for k in ("precision", "recall", "f1"):
            if k in floor and not s[k] >= floor[k]:
                failures.append(f"{run_id}: {k} {s[k]:.3f} < {floor[k]}")
        if "fpr_max" in floor and not s["fpr"] <= floor["fpr_max"]:
            failures.append(f"{run_id}: fpr {s['fpr']:.3f} > {floor['fpr_max']}")
    return failures


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--split", choices=("dev", "test", "all"), default="test")
    ap.add_argument("--check", action="store_true", help="exit 1 if a run is below eval/thresholds.json")
    ap.add_argument("--write-thresholds", action="store_true",
                    help="save the current values minus --margin as the new floors")
    ap.add_argument("--margin", type=float, default=0.05)
    args = ap.parse_args()

    text, summary = report(args.split)
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "report.md").write_text(text + "\n", encoding="utf-8")
    print(text)

    if args.write_thresholds:
        floors = {run_id: {"precision": round(max(0, s["broad"]["precision"] - args.margin), 2),
                           "recall": round(max(0, s["broad"]["recall"] - args.margin), 2),
                           "fpr_max": round(min(1, s["broad"]["fpr"] + args.margin), 2)}
                  for run_id, s in summary.items()
                  if not any(math.isnan(s["broad"][k]) for k in ("precision", "recall", "fpr"))}
        THRESHOLDS.write_text(json.dumps({"mode": "broad", "split": args.split, "runs": floors}, indent=1) + "\n")
        print(f"\nFloors saved to {THRESHOLDS}")
    if args.check:
        if not THRESHOLDS.exists():
            sys.exit(f"{THRESHOLDS} does not exist: create it with --write-thresholds")
        failures = check(summary, json.loads(THRESHOLDS.read_text()))
        print("\nCHECK: " + ("OK" if not failures else "FAILED\n  " + "\n  ".join(failures)))
        sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
