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
from collections import Counter, defaultdict
from itertools import combinations

from eval.common import EVAL_DATA, RESULTS, SNAPSHOTS, read_jsonl
from eval.run import default_run_id, detect_leak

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
    """Flag rate per group: it is the detection rate for malicious groups and the false
    positive rate for legitimate ones."""
    lines = [f"### {title}", "", f"Domains flagged / domains with a verdict ({mode} count).", ""]
    groups = sorted({key_fn(snaps[d], r) for run in runs.values() for d, r in run.items()} - {None})
    if not groups:
        return []
    lines += ["| Run | " + " | ".join(groups) + " |", "|---|" + "---|" * len(groups)]
    for run_id, run in runs.items():
        cells = []
        for g in groups:
            rows = [r for d, r in run.items() if key_fn(snaps[d], r) == g and r["verdict"] not in ABSTAIN]
            flagged = sum(r["verdict"] in FLAGGED[mode] for r in rows)
            cells.append(f"{flagged}/{len(rows)}" if rows else "–")
        lines.append(f"| {run_id} | " + " | ".join(cells) + " |")
    return lines + [""]


VERDICT_ORDER = ("MALICIOUS", "SUSPICIOUS", "PROBABLY LEGITIMATE", "NOT ENOUGH DATA", "ERROR")
MIN_PER_CLASS = 30   # below this, the summary warns that nothing can be concluded yet
MIN_COMPARE = 10     # below this many common domains, detectors are not compared
GLOSSARY = """## Glossary

- **Detected**: malicious domains the detector flagged. Higher is better (also called recall).
- **False positives**: legitimate domains it flagged by mistake. Lower is better (FPR).
- **Precision**: of the domains it flagged, how many were really malicious.
- **Strict / broad**: in the strict count only `MALICIOUS` is a flag; in the broad count
  `SUSPICIOUS` is one too. The broad count matches how a user reacts to a warning.
- **CI**: 95% confidence interval. With few domains it is wide: the true value can be anywhere in it.
- **p**: McNemar test on the same domains. Below 0.05, the difference is unlikely to be chance.
- **Leak**: the web search found the domain already listed by a threat-intel source or
  reported in a page title, so the AI may have repeated a published verdict.
- **Abstention**: `NOT ENOUGH DATA` or `ERROR`; it counts as not flagged."""


def comparable_runs(runs, n_dataset):
    """Current runs that cover at least half of the dataset. A run with only a few results would
    shrink the common set to nothing, so it is left out of the comparison (and reported).
    Runs from before the defences are left out too: they get no new domains, so they may share
    none with the runs that replaced them. The McNemar table still compares them in pairs."""
    current = {k: v for k, v in runs.items() if not _is_historical(v)}
    kept = {k: v for k, v in current.items() if len(v) * 2 >= n_dataset}
    return kept or current or runs


def common_domains(runs):
    """Domains that have a result in every run: the only fair basis to compare them."""
    sets = [set(run) for run in runs.values()]
    return sorted(set.intersection(*sets)) if sets else []


def verdict_counts(run, domains):
    """{label: Counter(verdict)} over the given domains."""
    out = {"malicious": Counter(), "legitimate": Counter()}
    for d in domains:
        r = run[d]
        out["malicious" if r["label"] == "malicious" else "legitimate"][r["verdict"]] += 1
    return out


def wilson(k, n, z=1.96):
    """95% Wilson interval for k successes out of n (stable with small n)."""
    if n == 0:
        return float("nan"), float("nan")
    p = k / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return max(0.0, centre - half), min(1.0, centre + half)


def count_cell(k, n, ci=True):
    """'6 of 7 (86%, CI 49–97%)', or '–' when there is nothing to count."""
    if not n:
        return "–"
    text = f"{k} of {n} ({k / n:.0%}"
    if ci:
        lo, hi = wilson(k, n)
        text += f", CI {lo:.0%}–{hi:.0%}"
    return text + ")"


def _flags(counts, mode):
    return sum(counts[v] for v in FLAGGED[mode])


def _rerun_hint(run_id, run):
    detector = next(iter(run.values())).get("detector", run_id)
    return f"`python -m eval.run --detector {detector}" + ("" if run_id == default_run_id(detector) else f" --run-id {run_id}") + "`"


def _is_historical(run):
    """AI runs made with the prompt that had no defences against prompt injection."""
    return any(r.get("detector", "").startswith("ai") and not r.get("hardened") for r in run.values())


def summary_lines(all_runs, runs, common, n_dataset):
    """Plain-language summary over the domains common to the compared runs."""
    out = ["## Summary", ""]
    for run_id, run in all_runs.items():
        if len(run) < n_dataset:
            if _is_historical(run):  # it can't be completed: new results use another prompt
                left_out = "" if run_id in runs else " It is left out of the comparison."
                out.append(f"- `{run_id}` has results for {len(run)} of {n_dataset} domains. It is from before "
                           f"the prompt-injection defences and gets no new results.{left_out}")
                continue
            if "day0" in run_id:  # no command: a late web search can find reports published since day 0
                left_out = "" if run_id in runs else " It is left out of the comparison until it covers half of them."
                out.append(f"- `{run_id}` has results for {len(run)} of {n_dataset} domains.{left_out}")
                continue
            left_out = "" if run_id in runs else " It is left out of the comparison until then."
            out.append(f"- `{run_id}` has results for {len(run)} of {n_dataset} domains: "
                       f"run {_rerun_hint(run_id, run)}.{left_out}")
    out.append("")
    if not common:
        return out + ["No domain has a result from every compared run, so the detectors can't be compared.", ""]
    labels = [next(iter(runs.values()))[d]["label"] for d in common]
    n_mal = labels.count("malicious")
    n_leg = len(labels) - n_mal
    out.append(f"Compared on the same {len(common)} domains ({n_mal} malicious, {n_leg} legitimate).")
    out.append("")
    if min(n_mal, n_leg) < MIN_PER_CLASS:
        out += [f"> **Too few domains to draw conclusions.** Wait for at least {MIN_PER_CLASS} of each "
                "class: with this sample, the differences below can be chance.", ""]
    for run_id, run in runs.items():
        c = verdict_counts(run, common)
        mal, leg = c["malicious"], c["legitimate"]
        abstained = sum(mal[v] + leg[v] for v in ABSTAIN)
        line = (f"- **{run_id}** flagged {_flags(mal, 'broad')} of {n_mal} malicious domains "
                f"({mal['MALICIOUS']} as MALICIOUS, {mal['SUSPICIOUS']} as SUSPICIOUS) and "
                f"{_flags(leg, 'broad')} of {n_leg} legitimate ones by mistake")
        out.append(line + (f"; no verdict for {abstained}." if abstained else "."))
    out.append("")

    if len(runs) > 1:
        if len(common) < MIN_COMPARE:
            out.append(f"Too few common domains ({len(common)}) to compare the detectors.")
        else:
            for a, b in combinations(runs, 2):
                ca = [is_correct(runs[a][d]["label"], runs[a][d]["verdict"], "broad") for d in common]
                cb = [is_correct(runs[b][d]["label"], runs[b][d]["verdict"], "broad") for d in common]
                nb, nc, p = mcnemar(ca, cb)
                if p >= 0.05:
                    out.append(f"- No detectable difference between {a} and {b} (p = {p:.2f}).")
                else:
                    best, worst = (a, b) if nb > nc else (b, a)
                    out.append(f"- {best} is right more often than {worst} (p = {p:.2f}).")
        out.append("")

    for run_id, run in runs.items():
        rows = [run[d] for d in common]
        if any(r.get("detector") == "ai-web" for r in rows):
            m = [r for r in rows if r["label"] == "malicious"]
            l = [r for r in rows if r["label"] != "malicious"]
            out.append(f"- Leaks ({run_id}): the web search found the domain already reported for "
                       f"{sum(bool(r.get('leak')) for r in m)} of {len(m)} malicious and "
                       f"{sum(bool(r.get('leak')) for r in l)} of {len(l)} legitimate domains.")
    costs = []
    for run_id, run in runs.items():
        rows = [r for r in run.values() if r.get("cost_usd") is not None]
        if rows:
            cost = sum(r["cost_usd"] for r in rows) / len(rows)
            secs = sum((r.get("duration_ms") or 0) for r in rows) / len(rows) / 1000
            costs.append(f"{run_id} {cost:.2f} USD and {secs:.0f} s")
    if costs:
        out.append("- Average per domain (equivalent API cost): " + "; ".join(costs) + ".")
    return out + [""]


def verdict_table(runs, common):
    out = ["## Verdicts", "", "What each detector answered, on the common domains.", "",
           "| Run | Label | " + " | ".join(VERDICT_ORDER) + " |", "|---|---|" + "---|" * len(VERDICT_ORDER)]
    for run_id, run in runs.items():
        c = verdict_counts(run, common)
        for label in ("malicious", "legitimate"):
            out.append(f"| {run_id} | {label} | " + " | ".join(str(c[label][v]) for v in VERDICT_ORDER) + " |")
    return out + [""]


def accuracy_table(runs, common):
    out = ["## Accuracy on the common domains", "",
           "| Run | Detected (broad) | False positives (broad) | Precision (broad) | Detected (strict) | False positives (strict) |",
           "|---|---|---|---|---|---|"]
    for run_id, run in runs.items():
        c = verdict_counts(run, common)
        mal, leg = c["malicious"], c["legitimate"]
        n_mal, n_leg = sum(mal.values()), sum(leg.values())
        tp, fp = _flags(mal, "broad"), _flags(leg, "broad")
        out.append(f"| {run_id} | {count_cell(tp, n_mal)} | {count_cell(fp, n_leg)} | {count_cell(tp, tp + fp)} | "
                   f"{count_cell(_flags(mal, 'strict'), n_mal, ci=False)} | {count_cell(_flags(leg, 'strict'), n_leg, ci=False)} |")
    return out + [""]


def report_from(snaps, runs, split, excluded=0):
    """Build the report text and the per-run scores used by --check."""
    summary = {}
    labels = [s["label"] for s in snaps.values() if split == "all" or s["split"] == split]
    n_mal = labels.count("malicious")
    out = [f"# DomainCheck evaluation ({split} split)", "",
           f"Dataset: {n_mal} malicious, {len(labels) - n_mal} legitimate. "
           f"Excluded for label review: {excluded}.", ""]
    if not runs:
        return "\n".join(out + ["No results yet: run `python -m eval.run`."]), summary

    compared = comparable_runs(runs, len(labels))
    common = common_domains(compared)
    out += summary_lines(runs, compared, common, len(labels))
    if common:
        out += verdict_table(compared, common)
        out += accuracy_table(compared, common)

    out += ["## Breakdowns", "", "Each run on all the domains it has a result for.", ""]
    out += group_table(snaps, runs, lambda s, r: s["source"] if s["label"] == "malicious"
                       else f"tranco:{s.get('stratum')}", "By source")
    out += group_table(snaps, runs, lambda s, r: f"{s['label']}:{'alive' if s.get('alive') else 'no-A'}",
                       "By label and DNS state")
    web_runs = {k: v for k, v in runs.items() if any(r.get("detector") == "ai-web" for r in v.values())}
    if web_runs:
        out += group_table(snaps, web_runs, lambda s, r: f"{s['label']}:{'leak' if r.get('leak') else 'no-leak'}",
                           "Web search leaks")

    out += ["## Details", "", "Each run on all the domains it has a result for. These are the values "
            "that `--check` compares with `eval/thresholds.json`.", ""]
    for mode in ("broad", "strict"):
        out += [f"### Metrics ({mode} count)", "",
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

    out += ["### Confusion matrices (broad count)", "",
            "| Run | TP | FP | TN | FN | Abstained (mal / legit) |", "|---|---|---|---|---|---|"]
    for run_id, run in runs.items():
        c = confusion([(r["label"], r["verdict"]) for r in run.values()], "broad")
        out.append(f"| {run_id} | {c['tp']} | {c['fp']} | {c['tn']} | {c['fn']} | "
                   f"{c['abstain_mal']} / {c['abstain_leg']} |")
    out.append("")

    if len(runs) > 1:
        out += ["### Paired comparison (McNemar)", "",
                "b = only A is right, c = only B is right. p < 0.05: a real difference.", ""]
        rows = []
        for a, b in combinations(runs, 2):
            pair_common = sorted(set(runs[a]) & set(runs[b]))
            if len(pair_common) < MIN_COMPARE:
                continue
            cells = []
            for mode in ("broad", "strict"):
                ca = [is_correct(runs[a][d]["label"], runs[a][d]["verdict"], mode) for d in pair_common]
                cb = [is_correct(runs[b][d]["label"], runs[b][d]["verdict"], mode) for d in pair_common]
                nb, nc, p = mcnemar(ca, cb)
                cells.append(f"{nb} / {nc} / {p:.2f}")
            rows.append(f"| {a} | {b} | {len(pair_common)} | {cells[0]} | {cells[1]} |")
        if rows:
            out += ["| A | B | Common | b / c / p (broad) | b / c / p (strict) |", "|---|---|---|---|---|", *rows]
        else:
            out.append(f"No pair of runs shares {MIN_COMPARE} or more domains yet.")
        out.append("")

    ai_runs = {k: v for k, v in runs.items() if any(r.get("detector", "").startswith("ai") for r in v.values())}
    if ai_runs:
        out += ["### AI cost and speed", "",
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
    out.append(GLOSSARY)
    return "\n".join(out), summary


def report(split):
    snaps, runs, excluded = load(split)
    return report_from(snaps, runs, split, len(excluded))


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
    ap.add_argument("--check", action="store_true",
                    help="exit 1 if a run is below eval/thresholds.json; doesn't write the report")
    ap.add_argument("--write-thresholds", action="store_true",
                    help="save the current values minus --margin as the new floors; doesn't write the report")
    ap.add_argument("--margin", type=float, default=0.05)
    args = ap.parse_args()

    text, summary = report(args.split)
    # Both threshold options use the test split by default: writing the report here would replace
    # the one of all the domains.
    if not (args.check or args.write_thresholds):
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
