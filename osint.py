#!/usr/bin/env python3
"""osint-dork — AI-guided OSINT recon CLI (free, keyless, passive sources only).

Workflow:
  1. collect  — run the free engine (crt.sh, Wayback, DNS/RDAP, DuckDuckGo, dorks)
  2. analyze  — build a prompt for Claude Code to plan/analyse/pivot
  3. (iterate) feed proposed pivots back into `collect`

Everything is passive public-source recon. See google-dorking-cheatsheet.md.
"""
from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

# Make sibling packages importable when run as a script.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from ai.prompts import build_analyze_prompt  # noqa: E402
from engine.collect import collect  # noqa: E402
from engine.common import slugify, target_dir  # noqa: E402

PERSON_WARNING = """\
⚠️  PERSON TARGET — legal/ethical notice
You are about to research a natural person. Under GDPR and platform ToS you must:
  • use only legitimate, already-public sources (this tool does exactly that);
  • have a lawful basis (authorised engagement, the person's consent, or your own data);
  • collect the minimum necessary and protect what you gather.
This tool performs PASSIVE public-source recon only. Proceed only if authorised.
"""

PROBE_WARNING = """\
⚠️  ACTIVE LOGIN PROBE — enumerazione attiva
Stai per inviare richieste HTTP ai sistemi del target (path di login/admin/VPN/SSO)
e scaricarne il contenuto. Questo TOCCA i sistemi target (Phase B — active enum).
Procedi SOLO se il dominio è nel tuo scope autorizzato firmato.
Le richieste sono loggate in audit.log. Rate-limit configurabile con --rate.
"""


def _setup_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )


def _write_dorks_md(results: dict, out_dir: Path) -> Path:
    lines = ["# Generated dorks — clickable links\n"]
    by_cat: dict[str, list[dict]] = {}
    for d in results["dorks"]:
        by_cat.setdefault(d["category"], []).append(d)
    for cat, items in sorted(by_cat.items()):
        lines.append(f"## {cat}\n")
        for d in items:
            g = d["links"].get("google", "")
            b = d["links"].get("bing", "")
            dd = d["links"].get("duckduckgo", "")
            lines.append(f"- `{d['query']}`  \n  _{d['why']}_  \n  "
                         f"[Google]({g}) · [Bing]({b}) · [DuckDuckGo]({dd})\n")
    path = out_dir / "dorks.md"
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def cmd_collect(args: argparse.Namespace) -> int:
    if args.person and not args.yes:
        print(PERSON_WARNING)
        if input("Type 'yes' to confirm you are authorised: ").strip().lower() != "yes":
            print("Aborted.")
            return 1

    if args.probe and not args.yes:
        print(PROBE_WARNING)
        if input("Type 'yes' to confirm the target is in scope: ").strip().lower() != "yes":
            print("Aborted.")
            return 1

    if not any([args.company, args.domain, args.person]):
        print("error: provide at least one of --company / --domain / --person", file=sys.stderr)
        return 2

    results = collect(
        company=args.company,
        domain=args.domain,
        person=args.person,
        email=args.email,
        run_search=args.search,
        search_top=args.search_top,
        rate=args.rate,
        lang=args.lang,
        airport=args.airport,
        browser=args.browser,
        probe=args.probe,
        probe_http=args.probe_http,
        deep=args.deep,
        deep_urls_per_dork=args.deep_urls_per_dork,
        deep_max_dorks=args.deep_max_dorks,
    )
    primary = args.domain or args.company or args.person
    out_dir = target_dir(primary)
    dorks_path = _write_dorks_md(results, out_dir)

    print(f"\n✓ Collected. Output dir: {out_dir}")
    print(f"  • results.json  — structured findings")
    print(f"  • dorks.md      — {len(results['dorks'])} clickable dorks ({dorks_path})")
    print(f"  • audit.log     — query trail")
    if args.domain:
        print(f"  • subdomains: {len(results['subdomains'])}  "
              f"wayback URLs: {len(results['wayback'])}  "
              f"DNS types: {len(results['dns'])}")
    print(f"\nNext: python osint.py analyze --target {slugify(primary)}")
    return 0


def cmd_analyze(args: argparse.Namespace) -> int:
    try:
        prompt_path = build_analyze_prompt(args.target)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"✓ Analysis prompt written: {prompt_path}\n")
    print("In Claude Code, run:")
    print(f'  "Leggi {prompt_path} ed eseguilo: analizza i dati, scrivi report.md, proponi i pivot."')
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="osint.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("collect", help="run free passive collectors + generate dorks")
    c.add_argument("--company", help="company / organisation name")
    c.add_argument("--domain", help="primary domain, e.g. acme.com")
    c.add_argument("--person", help="person full name (triggers GDPR notice)")
    c.add_argument("--email", help="known email to pivot on")
    c.add_argument("--search", action="store_true",
                   help="also run live DuckDuckGo lookups on top dorks (rate-limited)")
    c.add_argument("--search-top", type=int, default=5, help="how many dorks to search live")
    c.add_argument("--rate", type=float, default=1.5, help="min seconds between HTTP requests")
    c.add_argument("--lang", choices=["en", "it", "both"], default="both",
                   help="dork language set: en, it, or both (default: both)")
    c.add_argument("--airport", action="store_true",
                   help="add airport-context dorks (voli, parcheggi, API, ops)")
    c.add_argument("--browser", action="store_true",
                   help="live search via a real browser (solve CAPTCHA once); needs Playwright")
    c.add_argument("--probe", action="store_true",
                   help="ACTIVE: probe login/admin/VPN/SSO paths on discovered hosts (needs scope!)")
    c.add_argument("--probe-http", action="store_true",
                   help="also probe over plain http:// (in addition to https)")
    c.add_argument("--deep", action="store_true",
                   help="DEEP: run dorks in browser, fetch & analyze result pages (needs --browser env)")
    c.add_argument("--deep-urls-per-dork", type=int, default=10,
                   help="results per dork to fetch+analyze in deep mode (default 10)")
    c.add_argument("--deep-max-dorks", type=int, default=0,
                   help="max dorks to execute in deep mode (0 = all; default 0)")
    c.add_argument("--yes", action="store_true", help="skip the person confirmation prompt")
    c.set_defaults(func=cmd_collect)

    a = sub.add_parser("analyze", help="build the Claude Code analysis prompt")
    a.add_argument("--target", required=True, help="target slug (see out/ directory)")
    a.set_defaults(func=cmd_analyze)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _setup_logging(args.verbose)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
