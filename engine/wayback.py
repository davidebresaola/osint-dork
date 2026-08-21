"""Historical URL discovery via the Wayback Machine CDX API (free, no key)."""
from __future__ import annotations

from urllib.parse import quote

from .common import AuditLog, Http, log


def historical_urls(domain: str, http: Http, audit: AuditLog, limit: int = 500) -> list[str]:
    """Return unique historical URLs archived for `domain` (and subdomains)."""
    target = quote(f"*.{domain}/*", safe="")
    url = (
        "https://web.archive.org/cdx/search/cdx"
        f"?url={target}&output=json&fl=original&collapse=urlkey&limit={limit}"
    )
    audit.record("wayback", url)
    r = http.get(url)
    if r is None or r.status_code != 200:
        log.warning("wayback returned no data for %s", domain)
        return []
    try:
        rows = r.json()
    except ValueError:
        return []
    # First row is the header ["original"]; skip it.
    urls = sorted({row[0] for row in rows[1:] if row})
    log.info("wayback: %d historical URLs for %s", len(urls), domain)
    return urls
