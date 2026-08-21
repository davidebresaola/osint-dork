"""Shared helpers: HTTP session, rate limiting, logging, output paths."""
from __future__ import annotations

import json
import logging
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

# Repo root = parent of the "engine" package directory
ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "out"

USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0 Safari/537.36"
)

log = logging.getLogger("osint")


def utcnow() -> str:
    """ISO-8601 UTC timestamp (seconds)."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def slugify(value: str) -> str:
    """Filesystem-safe slug for a target name/domain."""
    keep = "".join(c if c.isalnum() or c in "-._" else "-" for c in value.strip().lower())
    while "--" in keep:
        keep = keep.replace("--", "-")
    return keep.strip("-.") or "target"


def target_dir(target: str) -> Path:
    """Per-target output directory, created on demand."""
    d = OUT_DIR / slugify(target)
    d.mkdir(parents=True, exist_ok=True)
    return d


class Http:
    """Thin requests wrapper with a shared session and polite rate limiting."""

    def __init__(self, min_interval: float = 1.5, timeout: float = 40.0):
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": USER_AGENT})
        self.min_interval = min_interval
        self.timeout = timeout
        self._last = 0.0

    def _throttle(self) -> None:
        wait = self.min_interval - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(wait)
        self._last = time.monotonic()

    def get(self, url: str, *, retries: int = 0, backoff: float = 2.0,
            **kw: Any) -> requests.Response | None:
        """GET with optional retry on transient failures (5xx / network errors)."""
        kw.setdefault("timeout", self.timeout)
        attempt = 0
        while True:
            self._throttle()
            try:
                r = self.session.get(url, **kw)
                log.debug("GET %s -> %s", url, r.status_code)
                if r.status_code >= 500 and attempt < retries:
                    attempt += 1
                    log.info("retry %d/%d after %s on %s", attempt, retries, r.status_code, url)
                    time.sleep(backoff * attempt)
                    continue
                return r
            except requests.RequestException as exc:
                if attempt < retries:
                    attempt += 1
                    log.info("retry %d/%d after error on %s: %s", attempt, retries, url, exc)
                    time.sleep(backoff * attempt)
                    continue
                log.warning("GET failed %s: %s", url, exc)
                return None


class AuditLog:
    """Append-only audit trail of every query/source touched (for red-team reports)."""

    def __init__(self, target: str):
        self.path = target_dir(target) / "audit.log"

    def record(self, source: str, query: str, note: str = "") -> None:
        line = json.dumps(
            {"ts": utcnow(), "source": source, "query": query, "note": note},
            ensure_ascii=False,
        )
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")


def write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
