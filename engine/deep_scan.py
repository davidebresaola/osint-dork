"""Deep scan orchestrator: dork -> browser results -> fetch & analyze pages.

Closes the loop the user asked for: run the dorks, open the result pages,
download and analyze their content (technical), then emit a prompt so Claude
Code can deep-read the most relevant pages and write a reasoned report.

Requires --browser (Playwright) to actually execute the dorks, because keyless
search is CAPTCHA-blocked. Page fetching/analysis itself is unblocked.
"""
from __future__ import annotations

from pathlib import Path

from urllib.parse import urlparse

from .common import AuditLog, Http, log, target_dir, write_json
from .page_analyzer import analyze_url


def _page_key(p: dict) -> str:
    """Identity of a page for dedup: host + normalised form action + title.
    Collapses the same login reached via many paths/dorks (different ReturnUrl,
    ProcCode, etc.) into one entry."""
    host = urlparse(p.get("final_url") or p.get("url") or "").netloc.lower()
    forms = p.get("forms") or []
    if forms:
        action = urlparse((forms[0].get("action") or "").split("?")[0]).path
        return f"{host}|form|{action}"
    return f"{host}|title|{(p.get('title') or '').strip()[:60]}|{p.get('status')}"


def _dedup_pages(pages: list[dict]) -> list[dict]:
    """Merge duplicate pages; keep the first, record how many dorks/paths hit it."""
    seen: dict[str, dict] = {}
    for p in pages:
        k = _page_key(p)
        if k in seen:
            rep = seen[k]
            rep["duplicate_count"] = rep.get("duplicate_count", 1) + 1
            # remember the distinct discovery categories
            cats = rep.setdefault("found_via_all", [rep.get("found_via", {}).get("category")])
            c = p.get("found_via", {}).get("category")
            if c and c not in cats:
                cats.append(c)
        else:
            seen[k] = p
    return list(seen.values())


def deep_scan(target: str, dorks: list, *, max_urls_per_dork: int = 10,
              max_dorks: int = 0, rate: float = 1.5, progress=None,
              probe_findings: list | None = None) -> dict:
    """Execute dorks in a browser, analyze every result page + probe login page.

    `max_dorks` caps how many dorks to execute (0 = all generated dorks).
    `max_urls_per_dork` caps how many top results per dork get fetched/analyzed
    (merged across Google+Bing+DuckDuckGo).
    """
    if max_dorks and max_dorks > 0:
        dorks = dorks[:max_dorks]
    def report(phase, detail=""):
        if progress:
            progress(phase, detail)

    tdir = target_dir(target)
    save_dir = tdir / "pages"
    save_dir.mkdir(exist_ok=True)
    audit = AuditLog(target)
    http = Http(min_interval=rate, timeout=15.0)

    # 1) Run EVERY dork on Google + Bing + DuckDuckGo to collect result URLs.
    collected: list[dict] = []
    from .browser import BrowserSearch
    try:
        with BrowserSearch(headless=False, interactive=True, progress=progress) as bs:
            bs.warmup()
            for i, d in enumerate(dorks, 1):
                q = d["query"] if isinstance(d, dict) else d.query
                cat = d["category"] if isinstance(d, dict) else d.category
                report("deep", f"dork {i}/{len(dorks)}: {q[:50]}")
                try:
                    hits = bs.search_all_engines(q, audit, max_results=max_urls_per_dork)
                except Exception as exc:  # one bad dork must not abort the scan
                    log.warning("dork failed, skipping: %r (%s)", q, str(exc)[:80])
                    hits = []
                for h in hits:
                    collected.append({"query": q, "category": cat, "url": h["url"],
                                      "title": h.get("title", ""),
                                      "engines": h.get("engines", [])})
    except RuntimeError as exc:
        log.warning("browser unavailable: %s", exc)
        return {"error": str(exc), "note": "Serve --browser + Playwright per eseguire i dork."}

    # 2) De-dup URLs (a page can surface from multiple dorks).
    seen: set[str] = set()
    to_fetch: list[dict] = []
    for c in collected:
        if c["url"] not in seen and c["url"].startswith("http"):
            seen.add(c["url"])
            to_fetch.append(c)
    log.info("deep-scan: %d unique result URLs from %d dorks", len(to_fetch), len(dorks))

    # 3) Fetch & technically analyze each result page — in parallel (fast).
    report("deep", f"analizzo {len(to_fetch)} pagine trovate…")
    analyzed: list[dict] = []
    from concurrent.futures import ThreadPoolExecutor

    def _fetch(c):
        # per-thread Http (requests sessions aren't shared-safe)
        one = Http(min_interval=0.0, timeout=12.0)
        a = analyze_url(c["url"], one, audit, save_dir)
        if a:
            a["found_via"] = {"query": c["query"], "category": c["category"]}
        return a

    with ThreadPoolExecutor(max_workers=12) as ex:
        for a in ex.map(_fetch, to_fetch):
            if a:
                analyzed.append(a)

    # 4) Fold in probe login pages (already fetched), skipping catch-all duplicates.
    for f in (probe_findings or []):
        if f.get("login_like") and not f.get("catchall"):
            analyzed.append({
                "url": f["url"], "final_url": f.get("final_url", f["url"]),
                "status": f.get("status"), "title": f.get("title", ""),
                "tech": f.get("tech", []), "domain_login": f.get("domain_login", []),
                "identity_providers": f.get("identity_providers", []),
                "forms": f.get("forms", []), "has_login_form": f.get("has_password_field", False),
                "sensitive_keywords": [], "emails": [], "text_excerpt": "",
                "found_via": {"query": "active-probe", "category": f.get("kind", "login")},
                "relevance": 3 * bool(f.get("domain_login")) + 2 + f.get("has_password_field", 0),
                "saved_html": f.get("saved_html"),
            })

    # 5) Global dedup by (host + normalised form action + title): the same login
    # surfaced by many dorks/paths should appear once.
    analyzed = _dedup_pages(analyzed)
    analyzed.sort(key=lambda x: x.get("relevance", 0), reverse=True)
    result = {
        "target": target,
        "dorks_run": min(len(dorks), max_dorks),
        "urls_collected": len(to_fetch),
        "pages_analyzed": len(analyzed),
        "high_relevance": [a for a in analyzed if a.get("relevance", 0) >= 3],
        "pages": analyzed,
    }
    write_json(tdir / "deep_scan.json", result)
    _write_ai_prompt(target, result, tdir)
    log.info("deep-scan done: %d pages, %d high-relevance. See deep_scan.json + deep_prompt.md",
             len(analyzed), len(result["high_relevance"]))
    return result


_AI_PROMPT = """\
# Deep-scan analysis request

Sei il cervello di analisi di un tool OSINT. Il motore ha ESEGUITO i dork in un
browser reale, ha aperto le pagine risultanti e ne ha scaricato+analizzato il
contenuto (dati sotto). Interazione attiva: solo fetch delle pagine indicizzate
(+ eventuale probe login su host in scope).

## Compito
Per le pagine ad alta rilevanza (relevance alta / domain_login / IdP / keyword sensibili):
1. Spiega **cosa è** ogni pagina e **perché è interessante** in ottica OSINT/red-team.
2. Ricostruisci la **catena di autenticazione**: quali sistemi usano AD/Entra ID/ADFS,
   quali IdP, quali campi username/password (utile per capire il vettore, NON per attaccare).
3. Segnala esposizioni (keyword sensibili, email, documenti riservati) e come **gestirle
   responsabilmente** (responsible-disclosure), senza suggerire accessi non autorizzati.
4. Proponi **pivot** concreti (nuovi host/dork da eseguire).
5. Scrivi un **report.md** in italiano con: Sintesi, Superficie di autenticazione,
   Esposizioni, Pagine notevoli, Prossimi passi.

## Guardrail
Solo informazioni pubbliche/in-scope. Niente istruzioni d'attacco. Flagga ciò che
sembra esposto per errore e raccomanda disclosure.

## Dati analizzati (deep_scan.json, estratto)
```json
{data}
```

Scrivi il report in `{report_path}`.
"""


def _write_ai_prompt(target: str, result: dict, tdir: Path) -> None:
    import json
    # Trim excerpts to keep the prompt lean but informative.
    compact = {
        "target": target,
        "pages_analyzed": result["pages_analyzed"],
        "high_relevance": [
            {k: v for k, v in p.items() if k != "text_excerpt"}
            | {"text_excerpt": (p.get("text_excerpt") or "")[:400]}
            for p in result["high_relevance"][:25]
        ],
    }
    prompt = _AI_PROMPT.format(
        data=json.dumps(compact, ensure_ascii=False, indent=2),
        report_path=str(tdir / "report.md"),
    )
    (tdir / "deep_prompt.md").write_text(prompt, encoding="utf-8")
