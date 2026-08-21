"""Generic page analyzer: fetch any URL (from a dork hit or probe), download the
full content, and extract technical signals for triage.

Reuses the login/form parsers from login_probe, and adds generic OSINT signals:
emails, sensitive keywords (IT + EN), tech fingerprint, page text excerpt. The
per-page dicts feed both the deterministic report and the Claude-Code AI prompt.
"""
from __future__ import annotations

import io
import re
from pathlib import Path
from urllib.parse import urlparse

from .common import AuditLog, Http, log, slugify
from .login_probe import _analyze  # form/login/IdP/tech analysis

try:
    import pypdf
    _HAVE_PDF = True
except ImportError:  # pragma: no cover
    _HAVE_PDF = False

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_TAG_RE = re.compile(r"<(script|style)\b[^>]*>.*?</\1>", re.I | re.S)
_ANYTAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")

# Strong sensitive markers: high-signal strings that rarely appear as UI chrome.
_SENSITIVE_STRONG = [
    "-----begin", "aws_access", "db_password", "api_key", "apikey=",
    "bearer ", "authorization:", "client_secret", "private key",
    "riservato", "confidenziale", "uso interno", "vietata la diffusione",
    "internal use only", "do not distribute", "strettamente confidenziale",
]
# Weak markers: only flagged when they look like an assignment (secret=..., "password": "..").
_SENSITIVE_WEAK = ["password", "secret", "token", "credenziali", "passwd"]
_WEAK_CTX_RE = None  # built lazily below


def _visible_text(html: str, limit: int = 4000) -> str:
    body = _TAG_RE.sub(" ", html)
    body = _ANYTAG_RE.sub(" ", body)
    body = _WS_RE.sub(" ", body).strip()
    return body[:limit]


def _sensitive_hits(text: str) -> list[str]:
    """Flag sensitive markers. Strong ones match directly; weak ones only when
    they look like an actual secret assignment (e.g. `secret = ...`, `password: "..."`),
    not as navigation/marketing chrome ("secret protection", "reset password")."""
    low = text.lower()
    hits = {kw for kw in _SENSITIVE_STRONG if kw in low}
    for kw in _SENSITIVE_WEAK:
        # weak keyword (optionally quoted) followed by an assignment + value:
        #   secret=abc   "password": "x"   token = 'y'
        if re.search(rf'["\']?{re.escape(kw)}["\']?\s*[:=]\s*["\']?\S', low):
            hits.add(kw + " (assegnazione)")
    return sorted(hits)


def _analyze_pdf(url: str, content: bytes) -> dict:
    """Extract text + metadata from a PDF (OSINT gold: author, software, dates)."""
    entry = {"url": url, "final_url": url, "status": 200, "content_type": "application/pdf",
             "is_document": True, "tech": [], "domain_login": [], "identity_providers": [],
             "forms": [], "has_login_form": False, "blocked": False}
    if not _HAVE_PDF:
        entry["error"] = "pypdf non installato"
        return entry
    try:
        reader = pypdf.PdfReader(io.BytesIO(content))
        meta = reader.metadata or {}
        pages_text = []
        for pg in reader.pages[:15]:  # cap pages for speed
            pages_text.append(pg.extract_text() or "")
        text = _WS_RE.sub(" ", " ".join(pages_text)).strip()
        entry["title"] = (meta.get("/Title") or "").strip()[:120]
        entry["pdf_meta"] = {
            "author": meta.get("/Author"), "creator": meta.get("/Creator"),
            "producer": meta.get("/Producer"), "created": str(meta.get("/CreationDate") or ""),
            "modified": str(meta.get("/ModDate") or ""), "pages": len(reader.pages),
        }
        entry["emails"] = sorted(set(_EMAIL_RE.findall(text)))[:30]
        entry["sensitive_keywords"] = _sensitive_hits(text)
        entry["text_excerpt"] = text[:1500]
        entry["relevance"] = (2 * bool(entry["sensitive_keywords"])
                              + 1 * bool(entry["emails"]) + 1)  # a readable doc is worth noting
    except Exception as exc:
        entry["error"] = f"PDF parse: {exc}"
        entry["relevance"] = 0
    return entry


def analyze_url(url: str, http: Http, audit: AuditLog, save_dir: Path,
                save: bool = True) -> dict | None:
    """Fetch one URL and return a structured analysis (HTML page or PDF/doc)."""
    audit.record("page-analyze", url)
    r = http.get(url, allow_redirects=True, retries=0)
    if r is None:
        return {"url": url, "error": "no response"}
    headers = dict(r.headers)
    ctype = headers.get("Content-Type", "").lower()

    # --- Document branch: PDF (extract text + metadata) ---
    if "application/pdf" in ctype or url.lower().split("?")[0].endswith(".pdf"):
        doc = _analyze_pdf(r.url, r.content)
        if save and r.content:
            host = urlparse(r.url).netloc
            fname = slugify(f"{host}-{urlparse(r.url).path}")[:80] + ".pdf"
            try:
                (save_dir / fname).write_bytes(r.content)
                doc["saved_file"] = fname
            except OSError:
                pass
        log.info("  analyzed PDF %s -> %s (rel=%d)", url, doc.get("title", "")[:40], doc.get("relevance", 0))
        return doc

    html = r.text or ""
    tech = _analyze(html, headers, base_url=r.url)  # title/forms/login/IdP/tech
    text = _visible_text(html)
    # Search emails/sensitive terms in VISIBLE text only — the raw HTML/JS is full
    # of noise (minified jQuery has "password:!0", "tokenize", "i.username" …).
    emails = sorted(set(_EMAIL_RE.findall(text)))[:30]
    sensitive = _sensitive_hits(text)

    # Anti-bot blocks (LinkedIn 999, rate-limit 429) aren't real content:
    # drop the CSP-driven false signals so they don't inflate relevance.
    blocked = r.status_code in (429, 999)
    domain_login = [] if blocked else tech["domain_login"]
    idps = [] if blocked else tech["identity_providers"]

    entry = {
        "url": url,
        "final_url": r.url,
        "status": r.status_code,
        "content_type": headers.get("Content-Type", ""),
        "title": tech["title"],
        "tech": tech["tech"],
        "has_login_form": tech["has_password_field"] and not blocked,
        "domain_login": domain_login,
        "identity_providers": idps,
        "forms": [] if blocked else tech["forms"],
        "idp_redirect": None if blocked else tech["idp_redirect"],
        "emails": emails,
        "sensitive_keywords": sensitive,
        "blocked": blocked,
        "text_excerpt": text[:1200],
    }
    # Relevance score → decides which pages get the AI deep-read.
    entry["relevance"] = 0 if blocked else (
        3 * bool(domain_login) + 2 * bool(idps)
        + 2 * bool(sensitive) + 1 * tech["has_password_field"]
        + 1 * bool(emails)
    )
    if save and html and "html" in headers.get("Content-Type", "").lower():
        host = urlparse(r.url).netloc
        fname = slugify(f"{host}-{urlparse(r.url).path}")[:80] + ".html"
        try:
            (save_dir / fname).write_text(html, encoding="utf-8", errors="replace")
            entry["saved_html"] = fname
        except OSError:
            pass
    log.info("  analyzed %s -> %s (rel=%d)", url, entry["title"][:40], entry["relevance"])
    return entry
