import math

from eval import metrics


PAIRS = ([("malicious", "MALICIOUS")] * 8 + [("malicious", "SUSPICIOUS")] * 1 + [("malicious", "PROBABLY LEGITIMATE")] * 1
         + [("legitimate", "PROBABLY LEGITIMATE")] * 7 + [("legitimate", "SUSPICIOUS")] * 2
         + [("legitimate", "NOT ENOUGH DATA")] * 1)


def test_strict_counts():
    c = metrics.confusion(PAIRS, "strict")
    assert (c["tp"], c["fp"], c["tn"], c["fn"]) == (8, 0, 9, 2)
    s = metrics.scores(c)
    assert s["precision"] == 1.0
    assert s["recall"] == 0.8
    assert s["fpr"] == 0.0
    assert math.isclose(s["coverage"], 19 / 20)


def test_broad_counts():
    s = metrics.scores(metrics.confusion(PAIRS, "broad"))
    assert math.isclose(s["precision"], 9 / 11)
    assert math.isclose(s["recall"], 0.9)
    assert math.isclose(s["fpr"], 2 / 9)
    assert s["f1_worst"] < s["f1"]  # the abstention counts as a false positive


def test_bootstrap_contains_point_estimate():
    ci = metrics.bootstrap(PAIRS, "broad", n=300)
    lo, hi = ci["recall"]
    assert lo <= 0.9 <= hi


def test_mcnemar():
    assert metrics.mcnemar([True] * 10, [True] * 10) == (0, 0, 1.0)
    b, c, p = metrics.mcnemar([True] * 10, [False] * 10)
    assert (b, c) == (10, 0) and p < 0.01


def test_check_thresholds():
    summary = {"rules": {"broad": {"precision": 0.8, "recall": 0.5, "f1": 0.6, "fpr": 0.3}}}
    floors = {"mode": "broad", "runs": {"rules": {"precision": 0.7, "recall": 0.6, "fpr_max": 0.2},
                                         "ai-web": {"precision": 0.5}}}
    failures = metrics.check(summary, floors)
    assert len(failures) == 3  # recall, fpr, missing run
