"""Semi-manual browser search via Playwright + system Chromium.

Why this exists: DuckDuckGo (and Google/Bing) block keyless `requests` scraping
with an anti-bot challenge tied to IP/fingerprint, NOT to a reusable cookie — so
there is no token we can grab once and replay from Python. The reliable path is a
REAL browser: you solve the CAPTCHA once in a visible window, and the tool then
drives that same (now-trusted) browser to run the dorks. A persistent profile
means the challenge rarely comes back on later scans.

Usage is opt-in (CLI `--browser`); nothing here runs unless explicitly requested.
"""
from __future__ import annotations

import sys
from pathlib import Path
from urllib.parse import quote_plus

from .common import AuditLog, log

# System Chromium on Kali; override via env if needed.
CHROMIUM = "/usr/bin/chromium"
# Persistent profile: keeps the "I'm human" trust between runs.
PROFILE_DIR = Path.home() / ".osint-dork-profile"

_TRY_IMPORT_ERR = None
try:
    from playwright.sync_api import Error as PWError
    from playwright.sync_api import TimeoutError as PWTimeout
    from playwright.sync_api import sync_playwright
except ImportError as exc:  # pragma: no cover
    _TRY_IMPORT_ERR = exc


def _looks_like_challenge(page) -> bool:
    """Detect DDG's anomaly challenge on the current page."""
    try:
        html = page.content()
    except Exception:
        return False
    markers = ("anomaly-modal", "anomaly.js", "cc=botnet", "challenge-form")
    return any(m in html for m in markers)


def _looks_like_engine_block(page, engine: str) -> bool:
    """Detect Google/Bing anti-bot interstitials (CAPTCHA / unusual traffic)."""
    try:
        html = page.content().lower()
        title = (page.title() or "").lower()
    except Exception:
        return False
    if engine == "google":
        return ("our systems have detected unusual traffic" in html
                or "/sorry/" in page.url or "recaptcha" in html)
    if engine == "bing":
        return "bing.com/turing" in page.url or "verify you are a human" in html or "captcha" in title
    return False


class BrowserSearch:
    """Context manager that owns one persistent, human-trusted browser session."""

    def __init__(self, headless: bool = False, interactive: bool = True,
                 progress=None, captcha_timeout: int = 300):
        if _TRY_IMPORT_ERR is not None:
            raise RuntimeError(
                "playwright not installed. Run: .venv/bin/pip install playwright"
            ) from _TRY_IMPORT_ERR
        self.headless = headless
        self.interactive = interactive
        self.progress = progress            # callback(phase, detail) for the web UI
        self.captcha_timeout = captcha_timeout  # max seconds to wait for a solve
        self._pw = None
        self._ctx = None
        self._page = None

    def __enter__(self) -> "BrowserSearch":
        self._pw = sync_playwright().start()
        PROFILE_DIR.mkdir(parents=True, exist_ok=True)
        # Persistent context = real profile on disk (cookies, storage, trust).
        self._ctx = self._pw.chromium.launch_persistent_context(
            user_data_dir=str(PROFILE_DIR),
            executable_path=CHROMIUM,
            headless=self.headless,
            viewport={"width": 1280, "height": 900},
            locale="it-IT",
            args=[
                "--disable-blink-features=AutomationControlled",
                "--no-default-browser-check",
                "--no-first-run",
            ],
        )
        # Hide the most obvious automation tell (navigator.webdriver).
        self._ctx.add_init_script(
            "Object.defineProperty(navigator, 'webdriver', {get: () => undefined});"
        )
        self._page = self._ctx.pages[0] if self._ctx.pages else self._ctx.new_page()
        return self

    def __exit__(self, *exc) -> None:
        try:
            if self._ctx:
                self._ctx.close()
        finally:
            if self._pw:
                self._pw.stop()

    def warmup(self) -> None:
        """Open DDG once; if challenged, wait for the human to solve it."""
        page = self._page
        try:
            page.goto("https://duckduckgo.com/", timeout=30000)
        except PWError:
            return
        if _looks_like_challenge(page):
            self._prompt_solve("DuckDuckGo chiede la verifica anti-bot (le anatre).",
                               engine="duckduckgo")

    def _prompt_solve(self, why: str, engine: str | None = None) -> None:
        """Wait for the human to solve a CAPTCHA in the visible browser window.

        Instead of blocking on terminal input (which doesn't work when the server
        runs headless in the background), we POLL: re-check the page every few
        seconds and resume automatically once the challenge is gone. Progress is
        reported so the web UI can show a 'solve the CAPTCHA' notice."""
        log.warning("🧩 %s — risolvi la verifica nella finestra del browser.", why)
        if not self.interactive:
            return
        page = self._page
        waited = 0
        while waited < self.captcha_timeout:
            still = _looks_like_challenge(page) or (
                engine and _looks_like_engine_block(page, engine))
            if not still:
                log.info("verifica risolta — riprendo la scansione")
                return
            if self.progress:
                mins = (self.captcha_timeout - waited) // 60
                self.progress("captcha",
                    f"{why} Risolvi nella finestra del browser… (attendo, {mins}m rimasti)")
            try:
                page.wait_for_timeout(4000)  # 4s between checks
            except Exception:
                break
            waited += 4
        log.warning("timeout attesa verifica (%ds) — proseguo", self.captcha_timeout)

    # Per-engine config: URL builder, result container, and link selector.
    ENGINES = {
        "duckduckgo": {
            "url": lambda q: f"https://duckduckgo.com/?q={quote_plus(q)}&ia=web",
            "wait": "article[data-testid='result'], .react-results--main",
            "sel": ("article[data-testid='result'] a[data-testid='result-title-a'], "
                    "a.result__a, h2 a[href]"),
            "skip": ["duckduckgo.com/y.js", "ad_provider="],
        },
        "bing": {
            "url": lambda q: f"https://www.bing.com/search?q={quote_plus(q)}&count=30",
            "wait": "#b_results",
            "sel": "#b_results li.b_algo h2 a[href], #b_results li.b_algo a.tilk[href]",
            "skip": ["bing.com/aclk", "go.microsoft.com"],
        },
        "google": {
            "url": lambda q: f"https://www.google.com/search?q={quote_plus(q)}&num=30",
            "wait": "#search, #rso",
            "sel": "#search a[href] h3, #rso a[href] h3",
            "skip": ["google.com/aclk", "googleadservices"],
        },
    }

    def search(self, query: str, audit: AuditLog, max_results: int = 15,
               engine: str = "duckduckgo") -> list[dict]:
        """Run one dork in the trusted browser and scrape the rendered SERP.

        Any navigation error (timeout, connection reset by an engine under load,
        DNS hiccup) is caught and returns [] so ONE bad query never aborts the
        whole scan."""
        cfg = self.ENGINES.get(engine, self.ENGINES["duckduckgo"])
        audit.record(f"browser-{engine}", query)
        page = self._page
        url = cfg["url"](query)
        try:
            page.goto(url, timeout=30000)
        except PWError as exc:
            log.warning("[%s] navigation failed for %r: %s", engine, query, str(exc)[:80])
            return []

        # Re-challenge mid-scan? wait for the human to solve, then reload.
        if _looks_like_challenge(page) or _looks_like_engine_block(page, engine):
            self._prompt_solve(f"{engine} chiede una verifica anti-bot.", engine=engine)
            try:
                page.goto(url, timeout=30000)
            except PWError:
                return []

        try:
            page.wait_for_selector(cfg["wait"], timeout=8000)
        except PWTimeout:
            log.info("[%s] no result container for %r (maybe zero hits)", engine, query)

        # For Google/Bing the <h3> is inside the anchor; climb to the href.
        results = page.evaluate(
            """(args) => {
                const [sel, skip, max] = args;
                const out = [];
                const seen = new Set();
                document.querySelectorAll(sel).forEach(node => {
                    const a = node.closest('a') || node;
                    const href = a.href;
                    if (!href || seen.has(href)) return;
                    if (skip.some(s => href.includes(s))) return;
                    if (out.length >= max) return;
                    seen.add(href);
                    out.push({title: (node.innerText || a.innerText || '').trim(), url: href, snippet: ''});
                });
                return out;
            }""",
            [cfg["sel"], cfg["skip"], max_results],
        )
        log.info("[%s]: %d results for %r", engine, len(results), query)
        return results

    # Bing is intentionally excluded: DuckDuckGo is already Bing-backed (so it
    # adds little unique coverage) and Bing resets connections under scraping.
    DEFAULT_ENGINES = ("google", "duckduckgo")

    def search_all_engines(self, query: str, audit: AuditLog,
                           max_results: int = 10) -> list[dict]:
        """Run the same dork on Google + DuckDuckGo; merge + de-dup.
        A short pause between engines reduces connection-reset blocks under load."""
        merged: dict[str, dict] = {}
        for j, eng in enumerate(self.DEFAULT_ENGINES):
            if j:
                try:
                    self._page.wait_for_timeout(700)  # be polite between engines
                except Exception:
                    pass
            for hit in self.search(query, audit, max_results, engine=eng):
                u = hit["url"]
                if u not in merged:
                    hit["engines"] = [eng]
                    merged[u] = hit
                else:
                    merged[u]["engines"].append(eng)
        return list(merged.values())
