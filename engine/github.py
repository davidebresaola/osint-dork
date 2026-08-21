"""GitHub reconnaissance via the public REST API (keyless, no CAPTCHA).

Unauthenticated code search is not available, but repository search works and
is rate-limited to ~10 req/min — plenty for OSINT. Returns repos that mention
the target, which is the useful signal (org presence, leaked mirrors, tooling).
"""
from __future__ import annotations

from .common import AuditLog, Http, log

_API = "https://api.github.com/search/repositories"


def search_repos(term: str, http: Http, audit: AuditLog, limit: int = 10) -> list[dict]:
    """Search public repositories mentioning `term`."""
    audit.record("github", term)
    r = http.get(
        _API,
        params={"q": term, "per_page": limit, "sort": "updated"},
        headers={"Accept": "application/vnd.github+json"},
        retries=1,
    )
    if r is None or r.status_code != 200:
        status = getattr(r, "status_code", "no response")
        log.warning("github search failed for %r (%s)", term, status)
        return []
    try:
        data = r.json()
    except ValueError:
        return []
    out = []
    for it in data.get("items", []):
        out.append({
            "repo": it.get("full_name"),
            "url": it.get("html_url"),
            "description": (it.get("description") or "")[:160],
            "updated": it.get("updated_at"),
            "stars": it.get("stargazers_count", 0),
        })
    log.info("github: %d repos for %r (total %s)", len(out), term, data.get("total_count", "?"))
    return out
