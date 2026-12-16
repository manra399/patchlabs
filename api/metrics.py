"""Founder metrics: cookieless page counts from the website, and one admin endpoint with daily numbers.

POST /t        the site sends {"p": "/pricing", "r": "www.google.com"} once per page load (navigator.sendBeacon).
               We keep one counter per day, page and referring site. No IP, no cookie, no user agent, nothing that
               identifies a visitor. Paths and hosts are cleaned and capped so the table can't be stuffed with junk.
GET  /admin/metrics?days=60   daily signups, workspaces, apps, checks, free-tool runs, interest forms and page views.
"""
import json, re

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import Response

from core import ADMIN_TOKEN, bearer, db

router = APIRouter()
PATH_RE = re.compile(r"^/[a-z0-9/_-]{0,120}$")
HOST_RE = re.compile(r"^[a-z0-9.-]{1,80}$")


def clean_path(p):
    p = p.split("?", 1)[0].split("#", 1)[0].lower().rstrip("/") or "/"
    p = re.sub(r"\.html$", "", p)
    return p if PATH_RE.match(p) else "/(other)"


def clean_ref(r):
    r = (r or "").lower().strip()
    if r.startswith("www."):
        r = r[4:]
    if not r or r == "patchlabs.dev":
        return "(direct or internal)"
    return r if HOST_RE.match(r) else "(other)"


@router.post("/t", status_code=204)
async def hit(request: Request, c=Depends(db)):
    # sendBeacon posts text/plain (a JSON content type would need a CORS preflight beacons can't make), so parse by hand
    try:
        body = json.loads((await request.body())[:1000] or b"{}")
        p, r = str(body.get("p") or "/")[:200], str(body.get("r") or "")[:200]
    except (ValueError, AttributeError):
        return Response(status_code=204)
    c.execute("INSERT INTO page_views (day, path, ref, n) VALUES (current_date, %s, %s, 1) "
              "ON CONFLICT (day, path, ref) DO UPDATE SET n = page_views.n + 1", (clean_path(p), clean_ref(r)))
    return Response(status_code=204)


def daily(c, sql, days):
    return [{"day": str(r["day"]), "n": r["n"]} for r in c.execute(sql, (days,)).fetchall()]


@router.get("/admin/metrics", dependencies=[Depends(bearer(ADMIN_TOKEN))])
def metrics(days: int = Query(60, ge=1, le=400), c=Depends(db)):
    since = "created_at > now() - make_interval(days => %s)"
    per_day = lambda table, extra="": daily(
        c, f"SELECT created_at::date AS day, count(*)::int AS n FROM {table} WHERE {since} {extra} GROUP BY 1 ORDER BY 1", days)
    totals = c.execute(
        "SELECT (SELECT count(*) FROM users)::int AS users, (SELECT count(*) FROM workspaces)::int AS workspaces, "
        "(SELECT count(*) FROM workspaces WHERE plan <> 'free')::int AS paid_workspaces, "
        "(SELECT count(*) FROM apps)::int AS apps, (SELECT count(*) FROM apps WHERE verified_at IS NOT NULL)::int AS verified_apps, "
        "(SELECT count(*) FROM checks)::int AS checks, "
        "(SELECT count(*) FROM checks WHERE status IN ('done', 'no_leaks', 'needs_review'))::int AS checks_finished, "
        "(SELECT count(*) FROM tool_runs)::int AS tool_runs, (SELECT count(*) FROM interest)::int AS interest, "
        "(SELECT coalesce(sum(n), 0) FROM page_views)::int AS page_views").fetchone()
    tools = [{"tool": r["tool"], "n": r["n"]} for r in c.execute(
        f"SELECT tool, count(*)::int AS n FROM tool_runs WHERE {since} GROUP BY 1 ORDER BY 2 DESC", (days,)).fetchall()]
    pv_day = [{"day": str(r["day"]), "n": r["n"]} for r in c.execute(
        "SELECT day, sum(n)::int AS n FROM page_views WHERE day > current_date - %s GROUP BY 1 ORDER BY 1", (days,)).fetchall()]
    pages = [{"path": r["path"], "n": r["n"]} for r in c.execute(
        "SELECT path, sum(n)::int AS n FROM page_views WHERE day > current_date - %s GROUP BY 1 ORDER BY 2 DESC LIMIT 25", (days,)).fetchall()]
    refs = [{"ref": r["ref"], "n": r["n"]} for r in c.execute(
        "SELECT ref, sum(n)::int AS n FROM page_views WHERE day > current_date - %s GROUP BY 1 ORDER BY 2 DESC LIMIT 25", (days,)).fetchall()]
    return {"days": days, "totals": totals,
            "signups": per_day("users"), "workspaces": per_day("workspaces"), "apps": per_day("apps"),
            "checks": per_day("checks"), "tool_runs": per_day("tool_runs"), "interest": per_day("interest"),
            "tools": tools, "page_views": pv_day, "top_pages": pages, "top_referrers": refs}
