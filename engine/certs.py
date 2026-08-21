"""Subdomain discovery via certificate transparency logs (free, no key).

Primary source: crt.sh (frequently unstable — 502/404). Falls back to
Cert Spotter's public API when crt.sh yields nothing, so a single flaky
service doesn't leave us blind.
"""
from __future__ import annotations

from .common import AuditLog, Http, log


def _keep(name: str, domain: str) -> str | None:
    name = name.strip().lower().lstrip("*.")
    if name == domain or name.endswith("." + domain):
        return name
    return None


def _from_crtsh(domain: str, http: Http, audit: AuditLog) -> list[str]:
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    audit.record("crt.sh", url)
    r = http.get(url, retries=3, backoff=3.0)
    if r is None or r.status_code != 200:
        status = getattr(r, "status_code", "no response")
        log.warning("crt.sh no data for %s (%s)", domain, status)
        return []
    try:
        rows = r.json()
    except ValueError:
        return []
    found: set[str] = set()
    for row in rows:
        for name in row.get("name_value", "").splitlines():
            kept = _keep(name, domain)
            if kept:
                found.add(kept)
    return sorted(found)


def _from_certspotter(domain: str, http: Http, audit: AuditLog) -> list[str]:
    url = (
        f"https://api.certspotter.com/v1/issuances?domain={domain}"
        "&include_subdomains=true&expand=dns_names"
    )
    audit.record("certspotter", url)
    r = http.get(url, retries=2, backoff=3.0)
    if r is None or r.status_code != 200:
        status = getattr(r, "status_code", "no response")
        log.warning("certspotter no data for %s (%s)", domain, status)
        return []
    try:
        rows = r.json()
    except ValueError:
        return []
    found: set[str] = set()
    for row in rows:
        for name in row.get("dns_names", []):
            kept = _keep(name, domain)
            if kept:
                found.add(kept)
    return sorted(found)


def enum_subdomains(domain: str, http: Http, audit: AuditLog) -> list[str]:
    """Return sorted unique subdomains of `domain` from CT logs (crt.sh → certspotter)."""
    subs = _from_crtsh(domain, http, audit)
    if subs:
        log.info("crt.sh: %d subdomains for %s", len(subs), domain)
        return subs
    log.info("crt.sh empty — falling back to certspotter")
    subs = _from_certspotter(domain, http, audit)
    log.info("certspotter: %d subdomains for %s", len(subs), domain)
    return subs
