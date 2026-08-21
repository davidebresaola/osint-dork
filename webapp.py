#!/usr/bin/env python3
"""osint-dork web UI — Google-style homepage that drives the collection engine.

Run:  .venv/bin/python webapp.py      (then open http://127.0.0.1:8000)

Simple mode = passive only (safe by default). Advanced mode reveals the active
login probe and browser search, each gated behind an explicit scope warning.
Scans run in a background thread; the page polls for progress and results.
"""
from __future__ import annotations

import logging
import sys
import threading
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from engine.collect import collect
from engine.common import slugify

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("osint.web")

ROOT = Path(__file__).resolve().parent
app = FastAPI(title="osint-dork")

# Serve generated files (dorks.md, saved login pages, report.md) read-only.
(ROOT / "out").mkdir(exist_ok=True)
app.mount("/out", StaticFiles(directory=str(ROOT / "out"), html=True), name="out")

# In-memory job registry: job_id -> {status, target, opts, result, error}
JOBS: dict[str, dict] = {}


class ScanCancelled(Exception):
    """Raised at a phase checkpoint when the user requests a stop."""


def _run_scan(job_id: str, params: dict) -> None:
    """Background worker: run the engine and stash the result."""
    job = JOBS[job_id]
    job["status"] = "running"

    def on_progress(phase: str, detail: str) -> None:
        # Checkpoint: abort between phases if the user hit Stop.
        if job.get("cancel"):
            raise ScanCancelled()
        job["phase"] = phase
        job["detail"] = detail

    try:
        result = collect(
            company=params.get("company") or None,
            domain=params.get("domain") or None,
            person=params.get("person") or None,
            email=params.get("email") or None,
            lang=params.get("lang", "both"),
            airport=params.get("airport", False),
            run_search=False,
            browser=params.get("browser", False),
            probe=params.get("probe", False),
            probe_http=params.get("probe_http", False),
            deep=params.get("deep", False),
            deep_urls_per_dork=params.get("deep_urls_per_dork", 10),
            deep_max_dorks=params.get("deep_max_dorks", 0),
            progress=on_progress,
        )
        job["result"] = result
        job["status"] = "done"
        # Use the RESOLVED domain (collect() may have resolved a name -> domain),
        # which is the folder the engine actually wrote to. Falls back to inputs.
        tgt = result.get("target") or {}
        primary = tgt.get("domain") or tgt.get("company") or tgt.get("person") \
            or params.get("company") or params.get("person") or "target"
        job["slug"] = slugify(primary)
    except ScanCancelled:
        job["status"] = "cancelled"
        job["detail"] = "Interrotto dall'utente"
        log.info("scan %s cancelled by user", job_id)
    except Exception as exc:  # surface engine errors to the UI
        log.exception("scan failed")
        job["error"] = f"{type(exc).__name__}: {exc}"
        job["status"] = "error"


@app.get("/", response_class=HTMLResponse)
def home() -> str:
    return (ROOT / "web" / "index.html").read_text(encoding="utf-8")


@app.post("/scan")
async def scan(request: Request) -> JSONResponse:
    data = await request.json()
    target = (data.get("target") or "").strip()
    if not target:
        return JSONResponse({"error": "target vuoto"}, status_code=400)

    # A dotted token with no spaces is treated as a domain; else a company name.
    is_domain = ("." in target) and (" " not in target)
    params = {
        "domain": target if is_domain else data.get("domain", ""),
        "company": "" if is_domain else target,
        "person": data.get("person", ""),
        "email": data.get("email", ""),
        "lang": data.get("lang", "both"),
        "airport": bool(data.get("airport", False)),
        "browser": bool(data.get("browser", False)),
        "probe": bool(data.get("probe", False)),
        "probe_http": bool(data.get("probe_http", False)),
        "deep": bool(data.get("deep", False)),
        "deep_urls_per_dork": max(1, min(50, int(data.get("deep_urls_per_dork", 10)))),
        "deep_max_dorks": max(0, min(200, int(data.get("deep_max_dorks", 0)))),  # 0 = tutte
    }
    # If the user typed a company but also gave a domain field, keep both.
    if data.get("domain"):
        params["domain"] = data["domain"].strip()

    job_id = uuid.uuid4().hex[:12]
    JOBS[job_id] = {"status": "queued", "target": target, "params": params,
                    "result": None, "error": None, "phase": "queued", "detail": ""}
    threading.Thread(target=_run_scan, args=(job_id, params), daemon=True).start()
    return JSONResponse({"job_id": job_id})


@app.get("/status/{job_id}")
def status(job_id: str) -> JSONResponse:
    job = JOBS.get(job_id)
    if not job:
        return JSONResponse({"error": "job sconosciuto"}, status_code=404)
    return JSONResponse({"status": job["status"], "error": job["error"],
                         "target": job["target"],
                         "phase": job.get("phase", ""), "detail": job.get("detail", "")})


@app.post("/stop/{job_id}")
def stop(job_id: str) -> JSONResponse:
    """Request cancellation; the worker aborts at the next phase checkpoint."""
    job = JOBS.get(job_id)
    if not job:
        return JSONResponse({"error": "job sconosciuto"}, status_code=404)
    job["cancel"] = True
    return JSONResponse({"ok": True, "status": job["status"]})


@app.get("/files/{slug}", response_class=HTMLResponse)
def files(slug: str) -> HTMLResponse:
    """Simple clickable index of the files an output folder contains."""
    safe = slugify(slug)
    d = ROOT / "out" / safe
    if not d.is_dir():
        return HTMLResponse(f"<p>Nessun file per <b>{safe}</b>.</p>", status_code=404)
    items = []
    for p in sorted(d.rglob("*")):
        if p.is_file():
            rel = p.relative_to(ROOT / "out")
            size = p.stat().st_size
            unit = f"{size} B" if size < 1024 else f"{size//1024} KB"
            items.append(f'<li><a href="/out/{rel}" target="_blank">{rel}</a>'
                         f' <span style="color:#888">({unit})</span></li>')
    body = (f"<h2>osint-dork · file di {safe}</h2>"
            f"<ul style='line-height:1.9;font-family:monospace'>{''.join(items)}</ul>")
    style = ("<style>body{font-family:system-ui,sans-serif;max-width:800px;"
             "margin:40px auto;padding:0 20px;color:#e8eaed;background:#202124}"
             "a{color:#8ab4f8}</style>")
    return HTMLResponse(style + body)


@app.get("/results/{job_id}")
def results(job_id: str) -> JSONResponse:
    job = JOBS.get(job_id)
    if not job:
        return JSONResponse({"error": "job sconosciuto"}, status_code=404)
    if job["status"] != "done":
        return JSONResponse({"status": job["status"], "error": job["error"]}, status_code=202)
    r = job["result"]
    # Trim heavy fields for the UI payload.
    lp = r.get("login_probe") or {}
    return JSONResponse({
        "target": job["target"],
        "resolved_domain": (r.get("target") or {}).get("domain"),
        "resolved_source": (r.get("resolved") or {}).get("source"),
        "sectors": r.get("sectors", []),
        "subdomains": r.get("subdomains", []),
        "dns": r.get("dns", {}),
        "rdap": r.get("rdap", {}),
        "wayback_count": len(r.get("wayback", [])),
        "wayback_docs": sorted(u for u in r.get("wayback", []) if u.lower().endswith(".pdf"))[:50],
        "github": r.get("github", []),
        "dorks": r.get("dorks", []),
        "login_endpoints": [_slim_ep(e) for e in lp.get("login_endpoints", [])],
        "domain_login_endpoints": [_slim_ep(e) for e in lp.get("domain_login_endpoints", [])],
        "deep_scan": _trim_deep(r.get("deep_scan") or {}),
        "deep_requested": bool((job.get("params") or {}).get("deep")),
        "notes": r.get("notes", []),
        "slug": job.get("slug", ""),
    })


def _slim_ep(e: dict) -> dict:
    """Trim a login endpoint to the fields the UI needs (drop heavy html/forms)."""
    return {
        "url": e.get("url"), "final_url": e.get("final_url", e.get("url")),
        "status": e.get("status"), "kind": e.get("kind"), "label": e.get("label"),
        "title": e.get("title", ""), "has_password_field": e.get("has_password_field", False),
        "domain_login": e.get("domain_login", []),
        "catchall_count": e.get("catchall_count", 1),
    }


def _trim_deep(deep: dict) -> dict:
    """Compact the deep-scan payload for the UI."""
    if not deep or deep.get("error"):
        return deep or {}
    def slim(p: dict) -> dict:
        return {
            "url": p.get("url"), "title": p.get("title"), "status": p.get("status"),
            "relevance": p.get("relevance", 0),
            "duplicate_count": p.get("duplicate_count", 1),
            "found_via_all": p.get("found_via_all", []),
            "domain_login": p.get("domain_login", []),
            "identity_providers": p.get("identity_providers", []),
            "sensitive_keywords": p.get("sensitive_keywords", []),
            "emails": p.get("emails", [])[:5],
            "found_via": p.get("found_via", {}),
            "has_login_form": p.get("has_login_form", False),
            "forms": [{"action": f.get("action"), "action_idp": f.get("action_idp"),
                       "username_field": f.get("username_field"),
                       "password_field": f.get("password_field")} for f in p.get("forms", [])],
        }
    return {
        "pages_analyzed": deep.get("pages_analyzed", 0),
        "high_relevance": [slim(p) for p in deep.get("high_relevance", [])],
        "pages": [slim(p) for p in deep.get("pages", [])],
    }


if __name__ == "__main__":
    import uvicorn
    print("\n  osint-dork web UI  →  http://127.0.0.1:8000\n")
    uvicorn.run(app, host="127.0.0.1", port=8000, log_level="warning")
