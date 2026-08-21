"""Keyless web search via DuckDuckGo's HTML endpoint (no API key, rate-limited).

DuckDuckGo is used because it has a scrape-tolerant HTML endpoint and no key.
Keep volume low and be polite: this is for lightweight OSINT lookups, not bulk.
"""
from __future__ import annotations

import html
import re
from urllib.parse import parse_qs, quote_plus, unquote, urlparse

from .common import AuditLog, Http, log

_DDG_HTML = "https://html.duckduckgo.com/html/"
_DDG_LITE = "https://lite.duckduckgo.com/lite/"
# DDG injects sponsored links via a y.js redirector — never real OSINT results.
_AD_MARKERS = ("duckduckgo.com/y.js", "ad_provider=", "ad_domain=")
# Each result: <a class="result__a" href="...">title</a>
_RESULT_RE = re.compile(
    r'<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>(.*?)</a>', re.DOTALL
)
_SNIPPET_RE = re.compile(
    r'<a[^>]+class="result__snippet"[^>]*>(.*?)</a>', re.DOTALL
)
_TAG_RE = re.compile(r"<[^>]+>")


def _clean(text: str) -> str:
    return html.unescape(_TAG_RE.sub("", text)).strip()


def _unwrap(href: str) -> str:
    """DDG wraps external links as /l/?uddg=<encoded>. Unwrap to the real URL."""
    if href.startswith("//duckduckgo.com/l/") or "/l/?" in href:
        qs = parse_qs(urlparse(href).query)
        if "uddg" in qs:
            return unquote(qs["uddg"][0])
    if href.startswith("//"):
        return "https:" + href
    return href


def _is_ad(url: str) -> bool:
    return any(m in url for m in _AD_MARKERS)


def _parse_html(body: str, max_results: int) -> list[dict]:
    titles = _RESULT_RE.findall(body)
    snippets = _SNIPPET_RE.findall(body)
    out: list[dict] = []
    for i, (href, title) in enumerate(titles):
        url = _unwrap(href)
        if _is_ad(url):
            continue
        snippet = _clean(snippets[i]) if i < len(snippets) else ""
        out.append({"title": _clean(title), "url": url, "snippet": snippet})
        if len(out) >= max_results:
            break
    return out


# Lite endpoint: results are plain <a class="result-link"> rows in a table.
_LITE_RE = re.compile(r'<a[^>]+class="result-link"[^>]+href="([^"]+)"[^>]*>(.*?)</a>', re.DOTALL)


def _parse_lite(body: str, max_results: int) -> list[dict]:
    out: list[dict] = []
    for href, title in _LITE_RE.findall(body):
        url = _unwrap(href)
        if _is_ad(url):
            continue
        out.append({"title": _clean(title), "url": url, "snippet": ""})
        if len(out) >= max_results:
            break
    return out


def ddg_search(query: str, http: Http, audit: AuditLog, max_results: int = 15) -> list[dict]:
    """Run one DuckDuckGo query (html endpoint, POST + lite fallback). Ads filtered out."""
    audit.record("duckduckgo", query)
    # POST is less likely to hit the 202 anti-bot challenge than GET.
    r = http.get(_DDG_HTML, params={"q": query})
    results: list[dict] = []
    if r is not None and r.status_code == 200:
        results = _parse_html(r.text, max_results)
    if not results:
        log.info("ddg html empty/blocked for %r — trying lite endpoint", query)
        r2 = http.get(_DDG_LITE, params={"q": query})
        if r2 is not None and r2.status_code == 200:
            results = _parse_lite(r2.text, max_results)
    if not results:
        log.warning("ddg: no organic results for %r (likely anti-bot challenge)", query)
    else:
        log.info("ddg: %d results for %r", len(results), query)
    return results


def search_url(query: str, engine: str = "duckduckgo") -> str:
    """Build a clickable browser search URL for a dork (for manual review)."""
    q = quote_plus(query)
    return {
        "google": f"https://www.google.com/search?q={q}",
        "bing": f"https://www.bing.com/search?q={q}",
        "duckduckgo": f"https://duckduckgo.com/?q={q}",
    }.get(engine, f"https://duckduckgo.com/?q={q}")
