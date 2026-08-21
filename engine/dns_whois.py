"""DNS records + WHOIS/RDAP lookups (free). Uses dnspython + the `whois` CLI."""
from __future__ import annotations

import subprocess

from .common import AuditLog, Http, log

try:
    import dns.resolver  # type: ignore
    _HAVE_DNS = True
except ImportError:  # pragma: no cover
    _HAVE_DNS = False

RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA")


def dns_records(domain: str, audit: AuditLog) -> dict[str, list[str]]:
    """Resolve common DNS record types for `domain`."""
    out: dict[str, list[str]] = {}
    if not _HAVE_DNS:
        log.warning("dnspython not installed; skipping DNS records")
        return out
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 10.0
    for rtype in RECORD_TYPES:
        audit.record("dns", f"{domain} {rtype}")
        try:
            answers = resolver.resolve(domain, rtype)
            out[rtype] = sorted(r.to_text() for r in answers)
        except Exception:  # NXDOMAIN, NoAnswer, timeout, etc.
            continue
    log.info("dns: %d record types for %s", len(out), domain)
    return out


def rdap(domain: str, http: Http, audit: AuditLog) -> dict:
    """Query RDAP (structured WHOIS) for registrar/dates. Free, no key."""
    url = f"https://rdap.org/domain/{domain}"
    audit.record("rdap", url)
    r = http.get(url)
    if r is None or r.status_code != 200:
        return {}
    try:
        data = r.json()
    except ValueError:
        return {}
    summary: dict = {"handle": data.get("handle")}
    for ev in data.get("events", []):
        action = ev.get("eventAction")
        if action in ("registration", "expiration", "last changed"):
            summary[action] = ev.get("eventDate")
    for entity in data.get("entities", []):
        roles = entity.get("roles", [])
        if "registrar" in roles:
            vcard = entity.get("vcardArray", [None, []])[1]
            for item in vcard:
                if item and item[0] == "fn":
                    summary["registrar"] = item[3]
    summary["nameservers"] = sorted(
        ns.get("ldhName", "").lower() for ns in data.get("nameservers", []) if ns.get("ldhName")
    )
    return summary


def whois_raw(domain: str, audit: AuditLog) -> str:
    """Fallback raw WHOIS via the system `whois` command."""
    audit.record("whois", domain)
    try:
        proc = subprocess.run(
            ["whois", domain], capture_output=True, text=True, timeout=20
        )
        return proc.stdout.strip()
    except (subprocess.SubprocessError, FileNotFoundError) as exc:
        log.warning("whois failed for %s: %s", domain, exc)
        return ""
