"""Optional: upload the dataset and the results to Langfuse (Datasets + Experiments).

    python -m eval.langfuse_sync                 # dataset + every run in results/
    python -m eval.langfuse_sync --run ai-noweb

It needs LANGFUSE_PUBLIC_KEY, LANGFUSE_SECRET_KEY and LANGFUSE_BASE_URL; without them it does
nothing. The local JSONL files stay the source of truth: the stored results are replayed as
experiment runs (nothing is re-run), each with a `correct` score, so the detectors can be
compared in the Langfuse UI.
"""
import argparse
import hashlib
import os

from eval.common import RESULTS, SNAPSHOTS, now, read_jsonl
from eval.metrics import is_correct

DATASET = "domaincheck-eval"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--run", action="append", help="run id to upload (default: all)")
    ap.add_argument("--dataset", default=DATASET)
    args = ap.parse_args()

    if not (os.environ.get("LANGFUSE_PUBLIC_KEY") and os.environ.get("LANGFUSE_SECRET_KEY")):
        print("Langfuse keys are not set: nothing to do.")
        return
    from langfuse import Evaluation, get_client
    langfuse = get_client()

    snaps = read_jsonl(SNAPSHOTS)
    try:
        langfuse.create_dataset(name=args.dataset, description="DomainCheck: labelled domains with frozen snapshots")
    except Exception:
        pass  # it already exists
    for r in snaps:  # a stable id per domain: uploading again updates the item
        langfuse.create_dataset_item(
            dataset_name=args.dataset, id="dc-" + hashlib.sha1(r["domain"].encode()).hexdigest()[:16],
            input={"domain": r["domain"], "data": r["data"], "collected_at": r["collected_at"]},
            expected_output={"label": r["label"]},
            metadata={k: r.get(k) for k in ("source", "stratum", "split", "alive", "first_seen")})
    print(f"Dataset {args.dataset}: {len(snaps)} items")

    dataset = langfuse.get_dataset(args.dataset)
    for path in sorted(RESULTS.glob("*.jsonl")):
        run_id = path.stem
        if args.run and run_id not in args.run:
            continue
        stored = {r["domain"]: r for r in read_jsonl(path) if r.get("repeat", 0) == 0}

        def task(*, item, **_):
            r = stored[item.input["domain"]]
            return {k: r.get(k) for k in ("verdict", "confidence", "leak", "score", "reasons", "text")}

        def correct(*, output, expected_output, **_):
            return [Evaluation(name="correct_strict", value=is_correct(expected_output["label"], output["verdict"], "strict")),
                    Evaluation(name="correct_broad", value=is_correct(expected_output["label"], output["verdict"], "broad"))]

        items = [i for i in dataset.items if i.input["domain"] in stored]
        dataset.items = items
        dataset.run_experiment(name=f"domaincheck-{run_id}", run_name=f"{run_id}-{now():%Y%m%d-%H%M}",
                               task=task, evaluators=[correct], max_concurrency=10)
        print(f"Run {run_id}: {len(items)} items uploaded")
        dataset = langfuse.get_dataset(args.dataset)
    langfuse.flush()


if __name__ == "__main__":
    main()
