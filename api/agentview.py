"""GET versions of the free checks for AI agents and plain HTTP clients.

Most agent fetch tools can only GET a URL and read the text, they can't fill a form or run the page's script.
So each free check also answers GET /tools/<check>?repo=... (or ?url=...), as JSON by default or as Markdown with
format=md. Same limits, cache and rate limit as the POST endpoints; the result is never stored.
"""
from urllib.parse import quote

from fastapi.responses import PlainTextResponse

SITE = "https://patchlabs.dev"
TOOLS = {
    "rls-check": ("Free Supabase RLS check", "repo"),
    "vite-check": ("Free Vite dev server check (CVE-2026-140097)", "repo"),
    "headers-check": ("Free security headers check", "url"),
    "ai-view": ("Free AI view check (what ChatGPT, Claude and Perplexity can read)", "url"),
}
PAGES = {"ai-view": "ai-view-check"}
ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def share_url(tool, value):
    key = TOOLS[tool][1]
    return f"{SITE}/tools/{PAGES.get(tool, tool)}?{key}={quote(value or '', safe='/:')}"


def _clean(s, n=400):
    return " ".join(str(s or "").split())[:n]


MAX_AGENT_FINDINGS, MAX_AGENT_TABLES, MAX_AGENT_UNSEEN = 50, 60, 20


def _exposed(t):
    """Sort key: tables open to everyone first, then ones we couldn't judge, then the rest in file order."""
    return 0 if not t.get("rls_enabled") or "all" in (t.get("read") or {}).values() else 1 if t.get("unseen") else 2


def brief(r):
    """An RLS result cut to what fits an agent's context: the most severe findings first, with the full count and a note.
    Long-lived repos can have hundreds. The JSON endpoint and the result page always have everything."""
    items, tables = r.get("findings") or [], r.get("tables") or []
    if len(items) <= MAX_AGENT_FINDINGS and len(tables) <= MAX_AGENT_TABLES:
        return r
    out = {**r, "findings": sorted(items, key=lambda f: ORDER.get(f.get("severity"), 9))[:MAX_AGENT_FINDINGS],
           "tables": sorted(tables, key=_exposed)[:MAX_AGENT_TABLES], "findings_total": len(items), "tables_total": len(tables)}
    cut = (f"Shortened: {len(out['findings'])} of {len(items)} findings (most severe first) and {len(out['tables'])} of {len(tables)} "
           f"tables (most exposed first) are listed here. All of them: {share_url('rls-check', r.get('repo'))}")
    out["note"] = f"{r['note']} {cut}" if r.get("note") else cut
    return out


def markdown(tool, value, r):
    name, key = TOOLS[tool]
    target = r.get("repo") or r.get("final_url") or r.get("url") or value
    lines = [f"# {name}: {target}", ""]
    if r.get("commit"):
        lines.append(f"- Commit read: {r['commit'][:12]} on {r.get('branch')}")
    if r.get("files_scanned") is not None:
        lines.append(f"- Files read: {r['files_scanned']}" + (f" from {r['source']}" if r.get("source") else ""))
    if r.get("grade"):
        lines.append(f"- Grade: {r['grade']} (score {r.get('score')}/100)")
    items = r.get("findings")
    if items is None:
        items = r.get("issues") or []
    items = sorted(items, key=lambda f: ORDER.get(f.get("severity"), 9))
    lines.append(f"- Findings: {len(items)}")
    lines.append(f"- Shareable result page: {share_url(tool, value)}")
    if r.get("note"):
        lines += ["", _clean(r["note"], 600)]
    if r.get("truncated") and r.get("files_scanned"):
        lines += ["", f"Stopped early: only the first {r['files_scanned']} migration files were read, so later files were not checked. "
                      "Later migrations can add or fix problems."]
    unseen = r.get("unseen") or []
    if unseen:
        lines += ["", "## Not judged: functions missing from the SQL we read", "",
                  "Policies call these, but no file we read creates them, so what those policies allow is unknown. This is not a clean "
                  "result for the tables listed. To settle it, run `select pg_get_functiondef('NAME'::regproc);` in the database and read what it checks.", ""]
        for u in unseen[:MAX_AGENT_UNSEEN]:
            names = [_clean(t, 80) for t in u["tables"]]
            lines.append(f"- {_clean(u['function'], 120)}(), used on {', '.join(names[:8])}"
                         + (f" and {len(names) - 8} more" if len(names) > 8 else ""))
        if len(unseen) > MAX_AGENT_UNSEEN:
            lines.append(f"- and {len(unseen) - MAX_AGENT_UNSEEN} more functions")
    if items:
        lines += ["", "## Findings", ""]
        if len(items) > MAX_AGENT_FINDINGS:
            lines += [f"The {MAX_AGENT_FINDINGS} most severe of {len(items)}. The result page and the JSON version have all of them.", ""]
        for f in items[:MAX_AGENT_FINDINGS]:
            head = f"- **{(f.get('severity') or '').upper()}** {f.get('id', '')}: {_clean(f.get('title'), 200)}"
            where = f.get("table") or f.get("object")
            if f.get("file"):
                where = f"{where + ' in ' if where else ''}{f['file']}" + (f":{f['line']}" if f.get("line") else "")
            if where:
                head += f" ({_clean(where, 200)})"
            lines.append(head)
            for label, k in (("Why", "why"), ("Detail", "detail"), ("Evidence", "evidence"), ("Fix", "fix")):
                if f.get(k) and isinstance(f[k], str):
                    lines.append(f"  - {label}: {_clean(f[k], 1200)}")
            fid = str(f.get("id", ""))
            if fid.startswith("PL-"):
                lines.append(f"  - Guide: {SITE}/findings/{fid.lower()}")
    elif not r.get("note") or unseen:
        lines += ["", "No problems found in the files read." if r.get("truncated") else "No problems found by this check."]
    lines += ["", "---", "Static or single-page-load check by PatchLabs; it reads public files only and changes nothing. "
              f"Limits and method: {SITE}/tools/{PAGES.get(tool, tool)}. Full check with a database proof and a fix: {SITE}/early-access"]
    return "\n".join(lines) + "\n"


def respond(tool, value, result, fmt):
    if (fmt or "json").lower() in ("md", "markdown", "text", "txt"):
        return PlainTextResponse(markdown(tool, value, result), media_type="text/markdown; charset=utf-8",
                                 headers={"Cache-Control": "no-store"})
    return {**result, "share_url": share_url(tool, value)}
