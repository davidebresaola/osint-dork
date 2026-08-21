"""Smart name -> domain resolver (keyless, no CAPTCHA).

Given an informal company/entity name, find its official domain so the technical
collection (subdomains, DNS, dorks, probe) can run.

Chain:
  1. Wikipedia fuzzy search on the name -> best page title
  2. Wikipedia pageprops -> Wikidata QID
  3. Wikidata entity -> P856 "official website" -> registrable domain
  4. Fallback: guess `name.it` / `name.com` and verify it resolves via DNS

Returns candidate domains ranked by confidence, so the caller (or the user in
the UI) can confirm. This is where Claude Code's knowledge can also help: if the
resolver is unsure, the AI layer can suggest the domain.
"""
from __future__ import annotations

from urllib.parse import urlparse

from .common import AuditLog, Http, log

try:
    import dns.resolver  # type: ignore
    _HAVE_DNS = True
except ImportError:  # pragma: no cover
    _HAVE_DNS = False

_WIKI_API = "https://it.wikipedia.org/w/api.php"
_WIKIDATA = "https://www.wikidata.org/wiki/Special:EntityData/{}.json"

# Known aliases: short/informal names that Wikipedia/Wikidata resolve poorly,
# mapped to their official domain. Populate this with the aliases you need, e.g.:
#     KNOWN_ALIASES = {"acme": "acme-corp.com", "my org": "example.org"}
# Names not listed here fall through to Wikipedia/Wikidata and DNS guessing.
KNOWN_ALIASES: dict[str, str] = {}


def _registrable(url_or_host: str) -> str | None:
    host = urlparse(url_or_host).netloc or url_or_host
    host = host.lower().lstrip("www.")
    if "." not in host:
        return None
    return host


# Title keywords that suggest an org/entity (preferred over disambiguation pages).
_ORG_HINTS = ("università", "universita", "azienda", "società", "gruppo", "spa",
              "s.p.a", "fondazione", "aeroporto", "comune", "ente", "banca")


def _wikipedia_titles(name: str, http: Http, audit: AuditLog) -> list[str]:
    """Return candidate page titles, best-first. opensearch matches names far
    better than full-text search (which returns articles merely mentioning it)."""
    audit.record("wikipedia", name)
    r = http.get(_WIKI_API, params={
        "action": "opensearch", "search": name, "limit": 6, "format": "json"})
    titles: list[str] = []
    if r is not None and r.status_code == 200:
        try:
            titles = r.json()[1]
        except (ValueError, IndexError):
            titles = []
    # Prefer titles that look like an organisation/entity.
    titles.sort(key=lambda t: 0 if any(h in t.lower() for h in _ORG_HINTS) else 1)
    return titles


def _wikidata_qid(title: str, http: Http, audit: AuditLog) -> str | None:
    r = http.get(_WIKI_API, params={
        "action": "query", "prop": "pageprops", "titles": title, "format": "json"})
    if r is None or r.status_code != 200:
        return None
    try:
        page = list(r.json()["query"]["pages"].values())[0]
        return page.get("pageprops", {}).get("wikibase_item")
    except (ValueError, KeyError, IndexError):
        return None


def _wikidata_website(qid: str, http: Http, audit: AuditLog) -> str | None:
    audit.record("wikidata", qid)
    r = http.get(_WIKIDATA.format(qid))
    if r is None or r.status_code != 200:
        return None
    try:
        ent = list(r.json()["entities"].values())[0]
        for claim in ent["claims"].get("P856", []):
            return claim["mainsnak"]["datavalue"]["value"]
    except (ValueError, KeyError, IndexError):
        return None
    return None


def _dns_ok(domain: str) -> bool:
    if not _HAVE_DNS:
        return False
    try:
        dns.resolver.resolve(domain, "A", lifetime=6.0)
        return True
    except Exception:
        try:
            dns.resolver.resolve(domain, "NS", lifetime=6.0)
            return True
        except Exception:
            return False


def resolve_domain(name: str, http: Http, audit: AuditLog) -> dict:
    """Return {'best': domain|None, 'candidates': [...], 'source': ...}."""
    candidates: list[dict] = []
    key = name.strip().lower()

    # 0) Already a domain? use it directly.
    if "." in key and " " not in key:
        dom = _registrable(key)
        if dom:
            return {"best": dom, "candidates": [{"domain": dom, "source": "input",
                    "confidence": "high"}], "source": "input"}

    # 0b) Known alias (most reliable for short/informal names).
    if key in KNOWN_ALIASES:
        dom = KNOWN_ALIASES[key]
        candidates.append({"domain": dom, "source": "alias", "confidence": "high"})
        log.info("resolver: %r -> %s (known alias)", name, dom)
        return {"best": dom, "candidates": candidates, "source": "alias"}

    # 1-3) Wikipedia -> Wikidata -> official website.
    # Gather ALL official-site candidates from the top titles, then prefer the
    # cleanest registrable domain (the root, not a sub-site of the same org).
    wd_hits: list[dict] = []
    for title in _wikipedia_titles(name, http, audit)[:5]:
        qid = _wikidata_qid(title, http, audit)
        if not qid:
            continue
        site = _wikidata_website(qid, http, audit)
        dom = _registrable(site) if site else None
        if dom:
            wd_hits.append({"domain": dom, "source": f"wikidata:{qid}",
                            "title": title, "confidence": "high"})

    if wd_hits:
        # Keep only candidates whose title plausibly matches the query name —
        # guards against an ambiguous short name drifting to an unrelated page.
        nlow = key.replace(" ", "")
        def title_matches(h: dict) -> bool:
            t = h["title"].lower().replace(" ", "").replace("'", "")
            d = h["domain"].split(".")[0]
            return nlow in t or t.startswith(nlow[:5]) or nlow[:5] in d
        filtered = [h for h in wd_hits if title_matches(h)] or wd_hits
        def rootiness(h: dict) -> tuple:
            d = h["domain"]
            org = any(x in h["title"].lower() for x in _ORG_HINTS)
            return (0 if org else 1, d.count("."), len(d))
        filtered.sort(key=rootiness)
        best_hit = filtered[0]
        candidates.append(best_hit)
        log.info("resolver: %r -> %s (Wikidata / %s)", name, best_hit["domain"], best_hit["title"])

    # 4) Fallback: guess common TLDs and verify via DNS.
    slug = "".join(c for c in name.lower() if c.isalnum())
    for tld in (".it", ".com", ".org", ".eu"):
        guess = slug + tld
        if any(c["domain"] == guess for c in candidates):
            continue
        if _dns_ok(guess):
            candidates.append({"domain": guess, "source": "dns-guess",
                               "confidence": "medium"})
            log.info("resolver: %r -> %s (dns guess)", name, guess)

    best = candidates[0]["domain"] if candidates else None
    return {"best": best, "candidates": candidates,
            "source": candidates[0]["source"] if candidates else None}
