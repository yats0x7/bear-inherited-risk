"""Small HTTP client with an on-disk cache, per-host rate limit and retries.

Every response is stored under .cache/ keyed by method, URL and body, so a
second run makes no network calls. Delete .cache/ to refetch.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from pathlib import Path
from urllib.parse import urlparse

import requests

CACHE_DIR = Path(".cache")

# seconds between requests to the same host
MIN_INTERVAL = {
    "api.deps.dev": 0.05,
    "api.scorecard.dev": 0.1,
    "api.osv.dev": 0.1,
    "index.rubygems.org": 0.05,
}
DEFAULT_INTERVAL = 0.2

_last_call: dict[str, float] = {}
_lock = threading.Lock()
_session = requests.Session()
_session.headers["User-Agent"] = "bear-risk-prototype"


class NotFound(Exception):
    pass


def _cache_path(method: str, url: str, body: object | None) -> Path:
    key = json.dumps([method, url, body], sort_keys=True)
    digest = hashlib.sha256(key.encode()).hexdigest()
    return CACHE_DIR / digest[:2] / f"{digest}.json"


def _wait_turn(host: str) -> None:
    interval = MIN_INTERVAL.get(host, DEFAULT_INTERVAL)
    while True:
        with _lock:
            now = time.monotonic()
            ready = _last_call.get(host, 0) + interval
            if now >= ready:
                _last_call[host] = now
                return
        time.sleep(ready - now)


def fetch_json(url: str, body: object | None = None, retries: int = 4) -> dict:
    """GET (or POST when body is given) and return parsed JSON.

    404s are cached too and raised as NotFound, so missing data is cheap to
    ask about again.
    """
    method = "POST" if body is not None else "GET"
    path = _cache_path(method, url, body)
    if path.exists():
        cached = json.loads(path.read_text())
        if cached.get("__not_found__"):
            raise NotFound(url)
        return cached
    data = _request(url, body, retries, path).json()
    _store(path, data)
    return data


def fetch_text(url: str, retries: int = 4) -> str:
    """Same cache and retries as fetch_json, for endpoints that return text."""
    path = _cache_path("TEXT", url, None)
    if path.exists():
        cached = json.loads(path.read_text())
        if cached.get("__not_found__"):
            raise NotFound(url)
        return cached["text"]
    text = _request(url, None, retries, path).text
    _store(path, {"text": text})
    return text


def _request(url: str, body: object | None, retries: int, path: Path) -> requests.Response:
    host = urlparse(url).netloc
    for attempt in range(retries + 1):
        _wait_turn(host)
        try:
            if body is None:
                resp = _session.get(url, timeout=60)
            else:
                resp = _session.post(url, json=body, timeout=120)
        except requests.RequestException:
            if attempt == retries:
                raise
            time.sleep(2**attempt)
            continue

        if resp.status_code == 404:
            _store(path, {"__not_found__": True})
            raise NotFound(url)
        if resp.status_code in (429, 500, 502, 503, 504) and attempt < retries:
            time.sleep(float(resp.headers.get("Retry-After", 2**attempt)))
            continue
        resp.raise_for_status()
        return resp
    raise RuntimeError(f"gave up on {url}")


def _store(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data))
    tmp.replace(path)
