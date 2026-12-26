import gzip
import json
import time

from eval import sources
from eval.common import split_for
from eval.run import detect_leak
from eval.sources import to_domain


def test_to_domain_reduces_urls():
    assert to_domain("https://login.secure.paypa1.co.uk/x?y=1") == ("paypa1.co.uk", None)
    assert to_domain("evil.top") == ("evil.top", None)


def test_to_domain_drops_platforms_and_ips():
    assert to_domain("https://abc-123.pages.dev/")[1] == "shared platform"
    assert to_domain("http://x.workers.dev")[1] == "shared platform"
    assert to_domain("http://192.168.1.10/login")[1] == "ip"


def test_phishtank_reads_the_gzip_dump(monkeypatch):
    # The CDN has returned 404 for the plain .json while still serving the .json.gz
    now = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
    entries = [{"url": "https://evil.top/login", "submission_time": now, "verified": "yes"},
               {"url": "https://old.top/", "submission_time": "2020-01-01T00:00:00+00:00", "verified": "yes"}]

    def fake_fetch(url, **kwargs):
        if not url.endswith("/online-valid.json.gz"):
            raise RuntimeError(f"404 Client Error: Not Found for url: {url}")
        return gzip.compress(json.dumps(entries).encode())

    monkeypatch.setattr(sources, "fetch", fake_fetch)
    for key in (None, "test-key"):
        if key:
            monkeypatch.setenv("PHISHTANK_APP_KEY", key)
        else:
            monkeypatch.delenv("PHISHTANK_APP_KEY", raising=False)
        assert [c["domain"] for c in sources.phishtank()] == ["evil.top"]


def test_split_is_stable():
    assert split_for("example.com") == split_for("example.com")
    splits = [split_for(f"d{i}.com") for i in range(1000)]
    assert 0.2 < splits.count("dev") / 1000 < 0.4


def _result(query, links, summary=""):
    return f'Web search results for query: "{query}"\n\nLinks: {json.dumps(links)}\n\n{summary}'


def test_detect_leak_threat_intel_link():
    r = _result("evil.top", [{"title": "evil.top", "url": "https://urlhaus.abuse.ch/host/evil.top/"}])
    hit, evidence = detect_leak("evil.top", [r])
    assert hit and "urlhaus" in evidence


def test_detect_leak_report_title_and_threat_intel_url():
    r = _result("evil.top", [{"title": "evil.top - phishing site reported", "url": "https://blog.example/x"}])
    assert detect_leak("evil.top", [r])[0]
    r = _result("evil.top", [], "Listed at https://urlhaus.abuse.ch/host/evil.top/ since Monday.")
    hit, evidence = detect_leak("evil.top", [r])
    assert hit and evidence == "https://urlhaus.abuse.ch/host/evil.top/"


def test_detect_leak_ignores_negated_summary():
    # Real WebSearch results end with a prose summary that often denies any report
    r = _result("sova.cam", [{"title": "Webcam tips", "url": "https://blog.example/webcams"}],
                "The search found no reports about **sova.cam** specifically. None of the results "
                "mention that domain, so I can't say whether it is a phishing site.")
    assert detect_leak("sova.cam", [r]) == (False, None)


def test_detect_leak_ignores_noise():
    # the model's own query says "phishing scam": that is not evidence
    q = _result("evil.top phishing scam", [{"title": "Reports of a phishing scam", "url": "https://forum.example/t/1"}])
    assert detect_leak("evil.top", [q]) == (False, None)
    # sites that make a page for every domain, without a verdict in the title
    auto = _result("evil.top", [{"title": "evil.top Reviews", "url": "https://www.scamadviser.com/check-website/evil.top"},
                                {"title": "Malicious Domains Feed", "url": "https://tweetfeed.live/malicious-domains/"}])
    assert detect_leak("evil.top", [auto]) == (False, None)
    assert detect_leak("evil.top", ["notevil.top phishing"]) == (False, None)  # another domain
    assert detect_leak("evil.top", []) == (False, None)
