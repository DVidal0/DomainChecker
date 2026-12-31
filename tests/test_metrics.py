import math

import pytest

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


def _run(detector, verdicts):
    """verdicts: {domain: (label, verdict)} -> a run as metrics.load() builds it."""
    return {d: {"domain": d, "label": l, "verdict": v, "detector": detector} for d, (l, v) in verdicts.items()}


def _snaps(domains):
    return {d: {"label": l, "split": "test", "source": "openphish" if l == "malicious" else "tranco",
                "stratum": None if l == "malicious" else "top10k", "alive": True}
            for d, l in domains.items()}


def test_common_domains_and_comparable_runs():
    runs = {"a": _run("rules", {"x": ("malicious", "MALICIOUS"), "y": ("legitimate", "SUSPICIOUS")}),
            "b": _run("rules", {"y": ("legitimate", "PROBABLY LEGITIMATE")})}
    assert metrics.common_domains(runs) == ["y"]
    assert metrics.common_domains({}) == []
    # b covers 1 of 4 domains: left out so that it does not empty the comparison
    assert list(metrics.comparable_runs(runs, 4)) == ["a"]


def test_runs_from_before_the_defences_do_not_empty_the_comparison():
    # The old run stopped when the hardened one started: each covers half of the dataset
    # and they share no domain.
    labels = {f"m{i}": "malicious" for i in range(4)} | {f"l{i}": "legitimate" for i in range(4)}
    verdicts = {d: (l, "SUSPICIOUS" if l == "malicious" else "PROBABLY LEGITIMATE") for d, l in labels.items()}
    first, second = ({d: v for d, v in verdicts.items() if d[1] in days} for days in ("01", "23"))
    runs = {"rules": _run("rules", verdicts), "ai-noweb": _run("ai-noweb", first),
            "ai-web-day0-hardened": {d: {**r, "hardened": True} for d, r in _run("ai-web", second).items()}}
    assert list(metrics.comparable_runs(runs, 8)) == ["rules", "ai-web-day0-hardened"]
    text, summary = metrics.report_from(_snaps(labels), runs, "test")
    assert "Compared on the same 4 domains" in text
    assert "**ai-noweb** flagged" not in text
    assert "`ai-noweb` has results for 4 of 8 domains. It is from before the prompt-injection defences" in text
    assert set(summary) == set(runs)  # the details and --check still see every run
    # with nothing else to compare, the old results are still shown
    assert list(metrics.comparable_runs({"ai-noweb": runs["ai-noweb"]}, 8)) == ["ai-noweb"]


def test_verdict_counts():
    run = _run("rules", {"x": ("malicious", "SUSPICIOUS"), "y": ("malicious", "SUSPICIOUS"),
                         "z": ("legitimate", "NOT ENOUGH DATA")})
    c = metrics.verdict_counts(run, ["x", "y", "z"])
    assert c["malicious"]["SUSPICIOUS"] == 2
    assert c["legitimate"]["NOT ENOUGH DATA"] == 1


def test_count_cell():
    assert metrics.count_cell(6, 7).startswith("6 of 7 (86%, CI ")
    assert metrics.count_cell(2, 6, ci=False) == "2 of 6 (33%)"
    assert metrics.count_cell(0, 0) == "–"
    lo, hi = metrics.wilson(6, 7)
    assert lo < 6 / 7 < hi


def test_report_summary_warns_on_small_sample_and_coverage():
    labels = {f"m{i}": "malicious" for i in range(4)} | {f"l{i}": "legitimate" for i in range(4)}
    full = _run("rules", {d: (l, "MALICIOUS" if l == "malicious" else "PROBABLY LEGITIMATE")
                          for d, l in labels.items()})
    partial = _run("ai-noweb", {"m0": ("malicious", "SUSPICIOUS")})
    text, summary = metrics.report_from(_snaps(labels), {"rules": full, "ai-noweb": partial}, "test")
    assert "Too few domains to draw conclusions" in text
    assert "`ai-noweb` has results for 1 of 8 domains" in text
    assert "left out of the comparison" in text
    assert "**rules** flagged 4 of 4 malicious domains" in text
    assert set(summary) == {"rules", "ai-noweb"}  # --check still sees every run


def test_report_does_not_suggest_completing_day0_runs_later():
    labels = {f"m{i}": "malicious" for i in range(4)} | {f"l{i}": "legitimate" for i in range(4)}
    full = _run("rules", {d: (l, "SUSPICIOUS") for d, l in labels.items()})
    day0 = {d: {**r, "hardened": True} for d, r in _run("ai-web", {"m0": ("malicious", "SUSPICIOUS")}).items()}
    noweb = {d: {**r, "hardened": True} for d, r in _run("ai-noweb", {"m0": ("malicious", "SUSPICIOUS")}).items()}
    runs = {"rules": full, "ai-web-day0-hardened": day0, "ai-noweb-hardened": noweb}
    text, _ = metrics.report_from(_snaps(labels), runs, "test")
    assert "`ai-web-day0-hardened` has results for 1 of 8 domains. It is left out" in text
    assert "--detector ai-web" not in text
    assert "--detector ai-noweb" in text  # without web search, a later run is still valid


def test_check_does_not_overwrite_the_report(tmp_path, monkeypatch):
    (tmp_path / "report.md").write_text("report of all the domains")
    thresholds = tmp_path / "thresholds.json"
    thresholds.write_text('{"mode": "broad", "runs": {}}')
    monkeypatch.setattr(metrics, "RESULTS", tmp_path)
    monkeypatch.setattr(metrics, "THRESHOLDS", thresholds)
    monkeypatch.setattr(metrics, "report", lambda split: ("report of the test split", {}))
    monkeypatch.setattr("sys.argv", ["metrics", "--check"])
    with pytest.raises(SystemExit) as exit_info:
        metrics.main()
    assert exit_info.value.code == 0
    assert (tmp_path / "report.md").read_text() == "report of all the domains"


def test_write_thresholds_does_not_overwrite_the_report(tmp_path, monkeypatch):
    (tmp_path / "report.md").write_text("report of all the domains")
    thresholds = tmp_path / "thresholds.json"
    monkeypatch.setattr(metrics, "RESULTS", tmp_path)
    monkeypatch.setattr(metrics, "THRESHOLDS", thresholds)
    monkeypatch.setattr(metrics, "report", lambda split: ("report of the test split", {}))
    monkeypatch.setattr("sys.argv", ["metrics", "--write-thresholds"])
    metrics.main()
    assert thresholds.exists()
    assert (tmp_path / "report.md").read_text() == "report of all the domains"
