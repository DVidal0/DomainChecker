"""Shared paths and helpers for the evaluation scripts."""
import hashlib
import json
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))  # so `import DomainCheck` works from `python -m eval.x`
if not os.environ.get("LANGFUSE_PUBLIC_KEY"):  # tracing disabled: hide its warnings
    logging.getLogger("langfuse").addFilter(lambda record: record.levelno >= logging.ERROR)

DATA = ROOT / "data"
CACHE = DATA / "cache"
SNAPSHOTS = DATA / "snapshots.jsonl"
RESULTS = ROOT / "results"
EVAL_DATA = Path(__file__).resolve().parent / "data"

USER_AGENT = "domain-check-eval/1.0"
DEV_SHARE = 0.3  # share of the dataset used to tune the rule thresholds


def now():
    return datetime.now(timezone.utc)


def now_iso():
    return now().isoformat(timespec="seconds")


def parse_time(value):
    """Parse an ISO 8601 date (RDAP, feeds). Return an aware datetime or None."""
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00").replace(" ", "T"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def fetch(url, headers=None, data=None, timeout=60):
    """Download a URL and return the raw bytes."""
    h = {"User-Agent": USER_AGENT, **(headers or {})}
    r = (requests.post(url, data=data, headers=h, timeout=timeout) if data is not None
         else requests.get(url, headers=h, timeout=timeout))
    r.raise_for_status()
    return r.content


def read_jsonl(path):
    path = Path(path)
    if not path.exists():
        return []
    with path.open(encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def append_jsonl(path, records):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")


def write_jsonl(path, records):
    """Rewrite a JSONL file atomically."""
    path = Path(path)
    tmp = path.with_suffix(".tmp")
    with tmp.open("w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    os.replace(tmp, path)


def split_for(domain):
    """Stable dev/test split: the same domain always lands in the same split."""
    h = int(hashlib.sha256(domain.encode()).hexdigest(), 16) % 1000
    return "dev" if h < DEV_SHARE * 1000 else "test"


def load_lines(name):
    """Read a list file from eval/data (one entry per line, # for comments)."""
    text = (EVAL_DATA / name).read_text(encoding="utf-8")
    return [l.strip().lower() for l in text.splitlines() if l.strip() and not l.startswith("#")]
