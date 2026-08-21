"""Generate the prompt files that Claude Code (the human-in-the-loop AI) reads.

No API calls: the engine writes structured data + a ready prompt; you paste the
prompt (or just point Claude Code at the file) and Claude does planning / analysis
/ pivots. This keeps the whole pipeline free and keyless.
"""
from __future__ import annotations

import json
from pathlib import Path

from engine.common import target_dir

_ANALYZE_TEMPLATE = """\
# OSINT analysis request

You are the analysis brain of an OSINT tool. The Python engine has collected the
data below from **free, passive, public sources only** (crt.sh, Wayback, DNS/RDAP,
DuckDuckGo, plus generated Google dorks). Interaction with target systems: NONE.

## Your job
1. **Deduplicate & structure** the raw findings (subdomains, historical URLs, DNS, dorks).
2. **Assess** each notable finding with a confidence level: confirmed / probable / possible.
3. **Prioritise** the generated dorks: which are most likely to surface something
   worth investigating for THIS target, and why.
4. **Propose pivots**: concrete next targets to feed back into the engine
   (new subdomains to resolve, employee names/emails to search, technologies to
   fingerprint, third-party services referenced). List them as ready CLI commands.
5. Write a concise **report.md** (Markdown) with sections: Summary, Attack surface,
   Documents & exposure, People/emails, Recommended next steps.

## Guardrails
- Public information only. Flag anything that looks unintentionally exposed and
  recommend responsible-disclosure handling — do not suggest accessing it.
- If the target is a natural person, keep to legitimate public sources and note
  GDPR sensitivity.

## Collected data (results.json)
```json
{data}
```

Write the report to `{report_path}` and print the proposed pivot commands.
"""


def build_analyze_prompt(target_slug: str) -> Path:
    """Read results.json for a target, embed it in the analyze prompt, save it."""
    tdir = target_dir(target_slug)
    results_path = tdir / "results.json"
    if not results_path.exists():
        raise FileNotFoundError(f"No results.json in {tdir} — run `collect` first.")
    data = results_path.read_text(encoding="utf-8")
    # Keep the prompt readable even for large payloads.
    parsed = json.loads(data)
    prompt = _ANALYZE_TEMPLATE.format(
        data=json.dumps(parsed, ensure_ascii=False, indent=2),
        report_path=str(tdir / "report.md"),
    )
    prompt_path = tdir / "analyze_prompt.md"
    prompt_path.write_text(prompt, encoding="utf-8")
    return prompt_path
