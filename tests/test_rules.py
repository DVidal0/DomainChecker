from eval import rules

LIMITS = {"suspicious": 3, "malicious": 6}


def snapshot(registered, expires, mx, certs, status=()):
    return {"rdap": {"registered": registered, "expires": expires, "status": list(status)},
            "dns": {"A": ["1.2.3.4"], "MX": mx}, "certificates": {"total": certs, "recent": []}}


def test_new_typosquat_is_malicious():
    data = snapshot("2026-12-20T00:00:00Z", "2027-12-20T00:00:00Z", [], 1)
    r = rules.classify("paypa1-login.top", data, "2026-12-24T00:00:00+00:00", LIMITS)
    assert r["verdict"] == "MALICIOUS"
    assert any("registered 4 days ago" in x for x in r["reasons"])
    assert any("brand" in x for x in r["reasons"])


def test_old_domain_with_mail_is_legit():
    data = snapshot("1999-03-01T00:00:00Z", "2030-03-01T00:00:00Z", ["10 mx.example.org."], 500)
    r = rules.classify("example.org", data, "2026-12-24T00:00:00+00:00", LIMITS)
    assert r["verdict"] == "PROBABLY LEGITIMATE"
    assert r["score"] == 0


def test_brand_itself_is_not_flagged():
    assert rules.brand_signal("paypal") == (0, None)
    assert rules.brand_signal("shopping")[0] == 0  # no false hit on short substrings
    assert rules.brand_signal("paypai")[0] == 3
    assert rules.brand_signal("secure-netflix")[0] == 2


def test_hold_status_and_missing_rdap():
    data = {"rdap": {"error": "404"}, "dns": {"MX": []}, "certificates": {"error": "timeout"}}
    reasons = rules.classify("abc.com", data, "2026-12-24T00:00:00+00:00", LIMITS)["reasons"]
    assert "no registration date in RDAP" in reasons
    held = snapshot("2020-01-01T00:00:00Z", "2030-01-01T00:00:00Z", ["mx"], 50, status=["client hold"])
    assert rules.classify("abc.com", held, "2026-12-24T00:00:00+00:00", LIMITS)["score"] == 3


def test_tune_separates_classes():
    mal = snapshot("2026-12-20T00:00:00Z", "2027-12-20T00:00:00Z", [], 1)
    leg = snapshot("2000-01-01T00:00:00Z", "2030-01-01T00:00:00Z", ["mx"], 100)
    recs = [{"domain": f"paypa1-{i}.top", "data": mal, "collected_at": "2026-12-24T00:00:00+00:00",
             "label": "malicious"} for i in range(5)]
    recs += [{"domain": f"site{i}.com", "data": leg, "collected_at": "2026-12-24T00:00:00+00:00",
              "label": "legitimate"} for i in range(5)]
    t = rules.tune(recs)
    assert 0 < t["suspicious"] <= t["malicious"]
    assert all(rules.classify(r["domain"], r["data"], r["collected_at"], t)["verdict"] == "MALICIOUS"
               for r in recs[:5])
