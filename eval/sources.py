"""Labelled data sources: threat feeds (malicious) and the Tranco list (legitimate).

Every malicious feed returns a list of candidates:
    {"domain": registrable domain, "source": feed name, "first_seen": ISO date, "url": original}
URLs on shared platforms (framer.app, workers.dev, ...) and IP addresses are dropped:
there the attacker does not own the registered domain, so RDAP would describe the platform.
"""
import csv
import gzip
import io
import ipaddress
import json
import os
import time
import zipfile
from urllib.parse import urlsplit

import tldextract

from eval.common import CACHE, fetch, parse_time

_extract = tldextract.TLDExtract(include_psl_private_domains=True,
                                 cache_dir=str(CACHE / "tldextract"))


def to_domain(url_or_host):
    """Reduce a URL or host to its registrable domain. Return (domain, None) or (None, reason)."""
    text = url_or_host.strip()
    host = urlsplit(text if "://" in text else "http://" + text).hostname
    if not host:
        return None, "no host"
    try:
        ipaddress.ip_address(host)
        return None, "ip"
    except ValueError:
        pass
    r = _extract(host)
    if not r.suffix or not r.domain:
        return None, "no public suffix"
    if r.is_private:
        return None, "shared platform"  # e.g. x.pages.dev: the attacker only owns a subdomain
    return r.top_domain_under_public_suffix.lower(), None


def _candidates(rows, source):
    out, seen = [], set()
    for url, first_seen in rows:
        domain, _ = to_domain(url)
        if domain and domain not in seen:
            seen.add(domain)
            out.append({"domain": domain, "source": source, "first_seen": first_seen, "url": url})
    return out


# --- Malicious feeds ---

def openphish():
    """OpenPhish Community feed (phishing URLs, no dates: first_seen = today)."""
    text = fetch("https://openphish.com/feed.txt").decode("utf-8", "replace")
    today = time.strftime("%Y-%m-%d")
    return _candidates(((l, today) for l in text.splitlines() if l.strip()), "openphish")


def phishtank(max_age_days=3):
    """PhishTank verified and online phishing. PHISHTANK_APP_KEY is optional (higher limits)."""
    key = os.environ.get("PHISHTANK_APP_KEY")
    # The gzip dump: the CDN has returned 404 for the plain .json while still serving this one
    url = (f"https://data.phishtank.com/data/{key}/online-valid.json.gz" if key
           else "https://data.phishtank.com/data/online-valid.json.gz")
    entries = json.loads(gzip.decompress(fetch(url, timeout=180)))
    limit = time.time() - max_age_days * 86400
    rows = []
    for e in entries:
        t = parse_time(e.get("submission_time"))
        if e.get("verified") == "yes" and t and t.timestamp() >= limit:
            rows.append((e["url"], t.isoformat()))
    return _candidates(rows, "phishtank")


def urlhaus():
    """URLhaus recent malware URLs. Needs ABUSECH_AUTH_KEY (free at https://auth.abuse.ch/)."""
    key = os.environ.get("ABUSECH_AUTH_KEY")
    if not key:
        raise RuntimeError("ABUSECH_AUTH_KEY not set")
    text = fetch(f"https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv").decode("utf-8", "replace")
    rows = []
    for row in csv.reader(l for l in io.StringIO(text) if not l.startswith("#")):
        url = next((c for c in row if c.startswith(("http://", "https://"))), None)
        if url:
            rows.append((url, (row[1] if len(row) > 1 else "").replace(" ", "T")))
    return _candidates(rows, "urlhaus")


def threatfox(days=1):
    """ThreatFox IOCs of type domain/URL. Needs ABUSECH_AUTH_KEY."""
    key = os.environ.get("ABUSECH_AUTH_KEY")
    if not key:
        raise RuntimeError("ABUSECH_AUTH_KEY not set")
    body = json.dumps({"query": "get_iocs", "days": days}).encode()
    d = json.loads(fetch("https://threatfox-api.abuse.ch/api/v1/", data=body,
                         headers={"Auth-Key": key, "Content-Type": "application/json"}))
    rows = [(i["ioc"], (i.get("first_seen") or "").replace(" UTC", ""))
            for i in d.get("data") or [] if i.get("ioc_type") in ("domain", "url")]
    return _candidates(rows, "threatfox")


MALICIOUS_SOURCES = {"openphish": openphish, "phishtank": phishtank,
                     "urlhaus": urlhaus, "threatfox": threatfox}


def malicious_candidates(log=print):
    """Query every feed; a feed that fails (or lacks a key) is skipped with a warning."""
    by_source = {}
    for name, fn in MALICIOUS_SOURCES.items():
        try:
            by_source[name] = fn()
            log(f"  {name}: {len(by_source[name])} candidate domains")
        except Exception as e:
            log(f"  {name}: skipped ({e})")
    return by_source


# --- Legitimate: Tranco ---

def tranco(max_age_days=7):
    """Tranco top 1M as an ordered list (index 0 = rank 1). Cached for a week."""
    path = CACHE / "tranco-top1m.csv"
    if not path.exists() or time.time() - path.stat().st_mtime > max_age_days * 86400:
        raw = fetch("https://tranco-list.eu/top-1m.csv.zip", timeout=300)
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            content = z.read(z.namelist()[0])
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    with path.open(encoding="utf-8") as f:
        return [row[1].strip().lower() for row in csv.reader(f) if len(row) >= 2]
