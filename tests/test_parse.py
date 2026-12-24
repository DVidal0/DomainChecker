import json

import DomainCheck
from DomainCheck import parse_verdict, record_events


def test_parse_standard_answer():
    text = "**Verdict:** MALICIOUS\n**Confidence:** high\n**Indicators:** ..."
    assert parse_verdict(text) == ("MALICIOUS", "high")


def test_parse_multiword_and_case():
    assert parse_verdict("**Verdict:** Probably Legitimate\n**Confidence:** Medium") == ("PROBABLY LEGITIMATE", "medium")
    assert parse_verdict("**Verdict**: NOT ENOUGH DATA") == ("NOT ENOUGH DATA", None)


def test_parse_malformed():
    assert parse_verdict("I think it is fine.") == ("ERROR", None)
    assert parse_verdict("") == ("ERROR", None)
    assert parse_verdict(None) == ("ERROR", None)


def test_record_events_collects_web_results():
    events = [
        {"type": "system", "subtype": "init", "model": "claude-x", "tools": ["WebSearch"]},
        {"type": "assistant", "message": {"id": "m1", "model": "claude-x", "usage": {},
                                          "content": [{"type": "tool_use", "id": "t1", "name": "WebSearch",
                                                       "input": {"query": "evil.top"}}]}},
        {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "t1",
                                                  "content": [{"type": "text", "text": "evil.top listed on URLhaus"}]}]}},
        {"type": "result", "result": "**Verdict:** MALICIOUS", "num_turns": 2},
    ]
    info = {}
    result = record_events((json.dumps(e) for e in events), info)
    assert result["num_turns"] == 2
    assert info["model"] == "claude-x"
    assert info["web_results"] == ["evil.top listed on URLhaus"]


def test_normalize():
    assert DomainCheck.normalize("https://Example.COM/path") == "example.com"
    assert DomainCheck.normalize("not a domain") is None
