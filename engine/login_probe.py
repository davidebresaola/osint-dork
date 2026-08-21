"""Active-light login endpoint probe.

For each discovered host, GET a curated set of well-known login/admin/VPN/SSO
paths, download the FULL page content, and fingerprint the authentication tech —
with special attention to DOMAIN-credential logins (AD / ADFS / Entra ID), the
key password-spray surface in an authorised engagement.

⚠️ ACTIVE enumeration: this makes HTTP requests to the target hosts. Only run it
against systems inside an authorised scope. Passive dork generation lives in
dorks.py; this is opt-in via CLI `--probe`.
"""
from __future__ import annotations

import re
import socket
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urljoin, urlparse

from .common import AuditLog, Http, log, slugify, target_dir, write_json
from .login_paths import DOMAIN_LOGIN_SIGNATURES, LOGIN_PATHS

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_FORM_RE = re.compile(r"<form\b[^>]*>", re.I)
_INPUT_RE = re.compile(r'<input\b[^>]*name=["\']([^"\']+)["\'][^>]*>', re.I)
_PWD_RE = re.compile(r'<input\b[^>]*type=["\']password["\']', re.I)

# Full <form ...> ... </form> blocks (non-greedy) for per-form analysis.
_FORM_BLOCK_RE = re.compile(r"<form\b(?P<attrs>[^>]*)>(?P<body>.*?)</form>", re.I | re.S)
_ATTR_RE = re.compile(r'(\w[\w-]*)\s*=\s*["\']([^"\']*)["\']')
_INPUT_TAG_RE = re.compile(r"<input\b[^>]*>", re.I)
# Meta/JS refresh or well-known SSO redirect hints inside the page.
_META_REFRESH_RE = re.compile(r'http-equiv=["\']refresh["\'][^>]*url=([^"\'>]+)', re.I)
_JS_REDIR_RE = re.compile(r'(?:location\.href|window\.location(?:\.href)?)\s*=\s*["\']([^"\']+)["\']', re.I)

# Hosts that, when a form posts to them (or the page redirects to them),
# identify the real identity provider behind a login.
_IDP_HOSTS = {
    "login.microsoftonline.com": "Entra ID / Azure AD",
    "login.microsoft.com": "Entra ID / Azure AD",
    "sts.": "ADFS / STS",
    "adfs.": "ADFS",
    "accounts.google.com": "Google Workspace",
    "okta.com": "Okta",
    "onelogin.com": "OneLogin",
    "auth0.com": "Auth0",
    "pingidentity.com": "PingIdentity",
    "duosecurity.com": "Duo MFA",
}

# Field-name heuristics for username / password inputs.
_USER_FIELD_HINTS = ("user", "email", "login", "loginfmt", "account", "uid", "utente", "userid")
_PASS_FIELD_HINTS = ("pass", "pwd", "password", "passwd")

# Server/tech banners worth surfacing.
_TECH_HINTS = {
    "Microsoft-IIS": "IIS", "nginx": "nginx", "Apache": "Apache",
    "FortiGate": "FortiGate", "PAN-OS": "Palo Alto", "Pulse": "Pulse Secure",
    "cisco": "Cisco", "Citrix": "Citrix", "BigIP": "F5 BIG-IP",
}


def _title(html: str) -> str:
    m = _TITLE_RE.search(html)
    return re.sub(r"\s+", " ", m.group(1)).strip()[:120] if m else ""


# Headers that legitimately reveal auth tech. NOT csp/cors/etc., which merely
# list allowed third-party hosts (a huge source of false positives, e.g. LinkedIn
# whitelisting login.microsoftonline.com in its CSP).
_AUTH_HEADERS = ("www-authenticate", "location", "x-owa-version", "x-ms-diagnostics")


def _detect_domain_login(html: str, headers: dict) -> list[str]:
    """Return which AD/Entra ID/domain-login signatures matched.

    Signatures are matched against the page BODY plus a small allowlist of
    auth-relevant headers only — never against noisy headers like CSP/CORS,
    which list third-party domains and cause false positives.
    """
    lower_headers = {k.lower(): str(v) for k, v in headers.items()}
    auth_hdr_blob = " ".join(lower_headers.get(h, "") for h in _AUTH_HEADERS)
    hay = (html + " " + auth_hdr_blob).lower()
    hits = []
    for tech, sigs in DOMAIN_LOGIN_SIGNATURES.items():
        if any(s.lower() in hay for s in sigs):
            hits.append(tech)
    return hits


def _tech_banner(headers: dict) -> list[str]:
    server = headers.get("Server", "") + " " + headers.get("X-Powered-By", "")
    found = [label for key, label in _TECH_HINTS.items() if key.lower() in server.lower()]
    # WWW-Authenticate reveals NTLM/Negotiate (domain auth) directly.
    wa = headers.get("WWW-Authenticate", "")
    if wa:
        found.append(f"WWW-Authenticate: {wa[:60]}")
    return found


def _idp_for(url: str) -> str | None:
    """Map a URL's host to a known identity provider, if any."""
    if not url:
        return None
    host = (urlparse(url).netloc or url).lower()
    for needle, name in _IDP_HOSTS.items():
        if needle in host or needle in url.lower():
            return name
    return None


def _classify_field(name: str) -> str | None:
    n = name.lower()
    if any(h in n for h in _PASS_FIELD_HINTS):
        return "password"
    if any(h in n for h in _USER_FIELD_HINTS):
        return "username"
    return None


def _parse_forms(html: str, base_url: str) -> list[dict]:
    """Extract each login form: resolved action URL, method, fields, IdP guess."""
    forms: list[dict] = []
    for m in _FORM_BLOCK_RE.finditer(html):
        attrs = dict(_ATTR_RE.findall(m.group("attrs")))
        body = m.group("body")
        raw_action = attrs.get("action", "").strip()
        action = urljoin(base_url, raw_action) if raw_action else base_url
        fields = []
        user_field = pass_field = None
        has_pwd = False
        for tag in _INPUT_TAG_RE.findall(body):
            tattrs = dict(_ATTR_RE.findall(tag))
            fname = tattrs.get("name", "")
            ftype = tattrs.get("type", "text").lower()
            if not fname and ftype != "password":
                continue
            fields.append({"name": fname, "type": ftype})
            if ftype == "password":
                has_pwd = True
                pass_field = pass_field or fname
            role = _classify_field(fname)
            if role == "username" and not user_field:
                user_field = fname
            if role == "password" and not pass_field:
                pass_field = fname
        # Only keep forms that plausibly authenticate (password field OR user+action).
        if not has_pwd and not user_field:
            continue
        forms.append({
            "action": action,
            "action_idp": _idp_for(action),
            "method": (attrs.get("method", "GET") or "GET").upper(),
            "username_field": user_field,
            "password_field": pass_field,
            "has_password": has_pwd,
            "fields": fields[:25],
        })
    return forms


def _page_redirect_idp(html: str, base_url: str) -> dict | None:
    """Detect a meta/JS redirect to a known IdP (federated login handoff)."""
    for rx in (_META_REFRESH_RE, _JS_REDIR_RE):
        m = rx.search(html)
        if m:
            target = urljoin(base_url, m.group(1).strip().strip("'\""))
            idp = _idp_for(target)
            if idp:
                return {"to": target, "idp": idp}
    return None


def _analyze(html: str, headers: dict, base_url: str = "") -> dict:
    inputs = _INPUT_RE.findall(html)
    forms = _parse_forms(html, base_url) if base_url else []
    # Collect any IdPs referenced by forms or a page-level redirect.
    idps = sorted({f["action_idp"] for f in forms if f["action_idp"]})
    redir = _page_redirect_idp(html, base_url) if base_url else None
    if redir and redir["idp"] not in idps:
        idps.append(redir["idp"])
    return {
        "title": _title(html),
        "has_form": bool(_FORM_RE.search(html)),
        "has_password_field": bool(_PWD_RE.search(html)),
        "input_names": inputs[:20],
        "tech": _tech_banner(headers),
        "domain_login": _detect_domain_login(html, headers),
        "forms": forms,
        "idp_redirect": redir,
        "identity_providers": idps,
    }


# Anti-bot / CDN block statuses — not real login pages.
_BLOCK_STATUSES = {429, 999}


def _is_login_like(analysis: dict, status: int) -> bool:
    """Heuristic: does this response look like a real, reachable login surface?"""
    if status in _BLOCK_STATUSES:  # anti-bot block, not a login page
        return False
    # 404/410: the path doesn't exist here — signatures in a custom error page
    # (e.g. an "Object not found" template that links to ADFS) are not a real login.
    if status in (404, 410):
        return False
    if status >= 500:
        return False
    if analysis["domain_login"]:
        return True
    if analysis["has_password_field"]:
        return True
    if status == 401:  # auth required
        return True
    title = analysis["title"].lower()
    return any(k in title for k in ("login", "sign in", "accedi", "logon", "vpn", "owa", "admin"))


def _probe_one(args) -> dict | None:
    """Probe a single (scheme, path) on a host. Runs in a thread pool."""
    host, scheme, path, kind, label, save_dir = args
    url = f"{scheme}://{host}{path}"
    # Each thread uses its own short-lived session (requests.Session isn't shared-safe).
    one = Http(min_interval=0.0, timeout=6.0)
    r = one.get(url, allow_redirects=True, retries=0)
    if r is None:
        return None
    headers = dict(r.headers)
    html = r.text if r.text else ""
    analysis = _analyze(html, headers, base_url=r.url)
    login_like = _is_login_like(analysis, r.status_code)
    if r.status_code in (404, 410, 429, 999) or r.status_code >= 500:
        analysis["domain_login"] = []
        analysis["identity_providers"] = []
        if not login_like:
            return None
    entry = {
        "url": url, "final_url": r.url, "status": r.status_code,
        "kind": kind, "label": label, "redirected": r.url != url,
        "login_like": login_like, **analysis,
    }
    if login_like and html:
        fname = slugify(f"{host}{path}") + ".html"
        try:
            (save_dir / fname).write_text(html, encoding="utf-8", errors="replace")
            entry["saved_html"] = fname
        except OSError:
            pass
    return entry


def probe_host(host: str, http: Http, audit: AuditLog, save_dir: Path,
               schemes: tuple[str, ...] = ("https",), workers: int = 12) -> list[dict]:
    """Probe all login paths on one host CONCURRENTLY (fast: ~all paths at once)."""
    jobs = [(host, scheme, path, kind, label, save_dir)
            for scheme in schemes for path, kind, label in LOGIN_PATHS]
    for j in jobs:
        audit.record("login-probe", f"{j[1]}://{host}{j[2]}")
    findings: list[dict] = []
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for entry in ex.map(_probe_one, jobs):
            if entry is None:
                continue
            findings.append(entry)
            if entry["login_like"]:
                tag = f" [DOMAIN: {', '.join(entry['domain_login'])}]" if entry.get("domain_login") else ""
                log.info("  ✓ %s %s (%s)%s", entry["status"], entry["url"], entry["kind"], tag)

    return _collapse_catchall(findings, host)


def _login_fingerprint(f: dict) -> str:
    """A signature that is identical across paths when a host has ONE catch-all
    login (same form) or a blanket auth response — used to collapse duplicates."""
    forms = f.get("forms") or []
    if forms:
        # Normalise the form action: drop the ReturnUrl/query so all paths match.
        action = (forms[0].get("action") or "").split("?")[0]
        fields = f"{forms[0].get('username_field')}|{forms[0].get('password_field')}"
        return f"form:{action}#{fields}"
    # No form (e.g. 401/403): key on status + title.
    return f"status:{f['status']}#{(f.get('title') or '').strip()[:60]}"


def _collapse_catchall(findings: list[dict], host: str) -> list[dict]:
    """If ≥60% of login hits share one fingerprint, it's a single catch-all login
    (or blanket auth), not dozens of systems. Keep one representative; demote rest."""
    from collections import Counter
    login_hits = [f for f in findings if f["login_like"]]
    if len(login_hits) < 6:
        return findings
    fp_counts = Counter(_login_fingerprint(f) for f in login_hits)
    top_fp, top_n = fp_counts.most_common(1)[0]
    if top_n / len(login_hits) < 0.6:
        return findings  # genuinely diverse logins — keep them all

    kept = False
    for f in findings:
        if f["login_like"] and _login_fingerprint(f) == top_fp:
            if kept:
                f["login_like"] = False
                f["catchall"] = True
            else:
                f["catchall_representative"] = True
                f["catchall_count"] = top_n
                f["label"] = (f["label"] + f"  ·  catch-all: 1 login copre {top_n} path")
                kept = True
    log.info("  ⚠ %s: %d/%d path collassati su un unico login (catch-all)",
             host, top_n, len(login_hits))
    return findings


def _port_open(host: str, port: int = 443, timeout: float = 2.0) -> bool:
    """Quick TCP check: is the host reachable on this port? Avoids wasting
    ~40 × 15s timeouts on dead hosts (firewalled / not exposed)."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (OSError, socket.timeout):
        return False


def _live_hosts(hosts: list[str], port: int = 443, max_workers: int = 40) -> list[str]:
    """Concurrently filter hosts down to those with the port open."""
    live: list[str] = []
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        for host, ok in zip(hosts, ex.map(lambda h: _port_open(h, port), hosts)):
            if ok:
                live.append(host)
    return live


def probe_logins(target: str, hosts: list[str], rate: float = 0.3,
                 also_http: bool = False, max_hosts: int = 60, progress=None) -> dict:
    """Run the active login probe over reachable hosts only."""
    def report(phase, detail=""):
        # Let cancellation (and only cancellation) propagate to abort the probe.
        if progress:
            progress(phase, detail)

    # Short per-request timeout: login pages respond fast; dead paths shouldn't stall.
    http = Http(min_interval=rate, timeout=6.0)
    audit = AuditLog(target)
    tdir = target_dir(target)
    save_dir = tdir / "login_pages"
    save_dir.mkdir(exist_ok=True)

    # 1) Pre-filter: keep only hosts that actually answer on 443 (fast, parallel).
    total = len(hosts)
    log.info("Pre-check: testing reachability of %d hosts on :443 ...", total)
    live = _live_hosts(hosts)
    if len(live) > max_hosts:
        log.warning("Probe: %d hosts reachable, limiting to first %d (raise max_hosts to cover all)",
                    len(live), max_hosts)
        live = live[:max_hosts]
    log.info("Probe: %d/%d hosts reachable — probing login paths", len(live), total)

    schemes = ("https", "http") if also_http else ("https",)
    all_findings: list[dict] = []
    found_login = 0
    for i, host in enumerate(live, 1):
        report("probe", f"host {i}/{len(live)}: {host} · {found_login} login trovati")
        log.info("Probing %s ...", host)
        hf = probe_host(host, http, audit, save_dir, schemes)
        found_login += sum(1 for f in hf if f.get("login_like"))
        all_findings.extend(hf)

    # Rank: domain-login first, then password forms, then the rest.
    def score(f: dict) -> int:
        return (2 if f.get("domain_login") else 0) + (1 if f.get("has_password_field") else 0)
    all_findings.sort(key=score, reverse=True)

    result = {
        "target": target,
        "hosts_probed": hosts,
        "total_endpoints": len(all_findings),
        "login_endpoints": [f for f in all_findings if f["login_like"]],
        "domain_login_endpoints": [f for f in all_findings if f.get("domain_login")],
        "all": all_findings,
    }
    write_json(tdir / "login_probe.json", result)
    log.info("Login probe: %d endpoints, %d login-like, %d domain-login. Saved pages in %s",
             len(all_findings), len(result["login_endpoints"]),
             len(result["domain_login_endpoints"]), save_dir)
    return result
