"""Orchestrator: run the free/passive collectors and assemble one results.json."""
from __future__ import annotations

from dataclasses import asdict

from . import certs, dns_whois, github, search, wayback
from .common import AuditLog, Http, log, target_dir, utcnow, write_json
from .dorks import (
    airport_dorks,
    company_dorks,
    company_dorks_it,
    domain_dorks,
    italian_dorks,
    login_dorks,
    person_dorks,
)


def collect(
    *,
    company: str | None = None,
    domain: str | None = None,
    person: str | None = None,
    email: str | None = None,
    run_search: bool = False,
    search_top: int = 5,
    rate: float = 1.5,
    lang: str = "both",
    airport: bool = False,
    browser: bool = False,
    probe: bool = False,
    probe_http: bool = False,
    deep: bool = False,
    deep_urls_per_dork: int = 10,
    deep_max_dorks: int = 0,
    progress=None,
) -> dict:
    """Run all applicable free collectors. Returns the structured results dict.

    Passive sources only. `run_search` toggles the live DuckDuckGo lookups
    (off by default to stay light on the network / avoid rate limits).
    `progress` is an optional callback(phase: str, detail: str) for live UI.
    """
    def report(phase: str, detail: str = "") -> None:
        # Progress callback may raise to signal cancellation — let that through.
        if progress:
            progress(phase, detail)
        log.info("[phase] %s %s", phase, detail)

    http = Http(min_interval=rate)

    # Smart resolution: if we have a company name but no domain, try to find it.
    resolved_info = None
    if company and not domain and not person:
        report("resolve", f"cerco il dominio di «{company}»")
        from .resolver import resolve_domain
        tmp_audit = AuditLog(company)
        resolved_info = resolve_domain(company, http, tmp_audit)
        if resolved_info.get("best"):
            domain = resolved_info["best"]
            report("resolve", f"«{company}» → {domain}")
            log.info("Resolved %r -> domain %s (%s)", company, domain, resolved_info["source"])

    primary = domain or company or person or "target"
    audit = AuditLog(primary)

    results: dict = {
        "generated": utcnow(),
        "target": {"company": company, "domain": domain, "person": person, "email": email},
        "resolved": resolved_info,
        "subdomains": [],
        "dns": {},
        "rdap": {},
        "wayback": [],
        "github": [],
        "dorks": [],
        "search_hits": [],
        "login_probe": {},
        "notes": [],
    }

    # --- Technical sources (domain-scoped) ---
    if domain:
        report("subdomains", f"certificate transparency per {domain}")
        results["subdomains"] = certs.enum_subdomains(domain, http, audit)
        report("dns", f"{len(results['subdomains'])} sottodomini · risolvo DNS/WHOIS")
        results["dns"] = dns_whois.dns_records(domain, audit)
        results["rdap"] = dns_whois.rdap(domain, http, audit)
        report("wayback", "cerco URL storici (Wayback Machine)")
        results["wayback"] = wayback.historical_urls(domain, http, audit)

    # --- GitHub repo recon (keyless, real search — no CAPTCHA) ---
    report("github", "cerco repository su GitHub")
    gh_seen: set[str] = set()
    for term in filter(None, [domain, company]):
        for repo in github.search_repos(term, http, audit):
            if repo["url"] not in gh_seen:
                gh_seen.add(repo["url"])
                results["github"].append(repo)

    # --- Dork generation (always, keyless, no network) ---
    want_it = lang in ("it", "both")
    want_en = lang in ("en", "both")
    dorks = []
    if domain:
        if want_en:
            dorks += domain_dorks(domain)
        if want_it:
            dorks += italian_dorks(domain)
        dorks += login_dorks(domain)  # login/admin/VPN/SSO — sempre utili
    if company:
        if want_en:
            dorks += company_dorks(company)
        if want_it:
            dorks += company_dorks_it(company)
    if person:
        dorks += person_dorks(person, email)

    # --- Auto-detect sector and add sector-specific dorks (generic, no flag) ---
    if domain:
        from .sector import detect_sectors, sector_dorks
        wd_desc = (resolved_info or {}).get("candidates", [{}])
        wd_desc = wd_desc[0].get("title", "") if wd_desc else ""
        sectors = detect_sectors(name=company or "", domain=domain, description=wd_desc)
        # Manual --airport still forces the airport sector for back-compat.
        if airport and "airport" not in sectors:
            sectors.append("airport")
        if sectors:
            report("sector", f"settore rilevato: {', '.join(sectors)}")
            results["sectors"] = sectors
            dorks += sector_dorks(sectors, domain, company)

    results["dorks"] = [asdict(d) for d in dorks]
    report("dorks", f"{len(dorks)} dork generati")

    # --- Optional live search via a real, human-trusted browser (Playwright) ---
    if browser and dorks:
        log.info("Browser search on top %d dorks (solve CAPTCHA once if asked)", search_top)
        from .browser import BrowserSearch  # lazy: only import if requested
        try:
            with BrowserSearch(headless=False, interactive=True, progress=report) as bs:
                bs.warmup()
                for d in dorks[:search_top]:
                    hits = bs.search(d.query, audit, max_results=8)
                    results["search_hits"].append(
                        {"query": d.query, "category": d.category, "hits": hits})
        except RuntimeError as exc:
            note = f"Browser search unavailable: {exc}"
            log.warning(note)
            results["notes"].append(note)

    # --- Optional live search (DuckDuckGo via requests, often blocked) ---
    elif run_search and dorks:
        log.info("Running live DuckDuckGo search on top %d dorks", search_top)
        blocked = 0
        for d in dorks[:search_top]:
            hits = search.ddg_search(d.query, http, audit, max_results=8)
            if not hits:
                blocked += 1
            results["search_hits"].append({"query": d.query, "category": d.category, "hits": hits})
        if blocked == min(search_top, len(dorks)):
            note = ("Live search returned nothing on every query — DuckDuckGo is "
                    "serving an anti-bot challenge to this IP. Use --browser to solve "
                    "it once in a real browser, or open the links in dorks.md manually.")
            log.warning(note)
            results["notes"].append(note)

    # --- Optional ACTIVE login probe (opt-in; makes HTTP requests to targets) ---
    if probe and domain:
        from .login_probe import probe_logins  # lazy import
        # Probe the apex + www + every discovered subdomain that resolves.
        hosts = sorted(set(results["subdomains"]) | {domain, f"www.{domain}"})
        report("probe", f"controllo raggiungibilità di {len(hosts)} host…")
        # Probe uses its own low rate (0.15s): it hits ONE host at a time on known
        # paths, so the UI's search rate (meant for engines/APIs) would make it crawl.
        results["login_probe"] = probe_logins(primary, hosts, rate=0.15,
                                              also_http=probe_http, progress=report)

    # --- Optional DEEP scan: run dorks in browser, fetch & analyze result pages ---
    if deep and results["dorks"]:
        from .deep_scan import deep_scan
        probe_findings = (results.get("login_probe") or {}).get("all")
        report("deep", "eseguo i dork su Google/Bing/DuckDuckGo e analizzo le pagine")
        results["deep_scan"] = deep_scan(
            primary, results["dorks"], max_urls_per_dork=deep_urls_per_dork,
            max_dorks=deep_max_dorks, rate=rate,
            probe_findings=probe_findings, progress=report,
        )

    # --- Persist ---
    out = target_dir(primary)
    write_json(out / "results.json", results)
    log.info("Wrote %s", out / "results.json")
    return results
