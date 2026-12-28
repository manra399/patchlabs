"""PatchLabs API: takes leak-check requests, proves the requester controls the repo, hands checks to the
worker and serves the results. Accounts and workspaces live in accounts.py, monitored apps in monitor.py, decisions and
signed receipts in receipts.py, the free RLS tool in rls.py, live posture and the free headers tool in posture.py
and the MCP server in mcp_server.py.

Public:  POST /checks, GET /checks/{id}, POST /checks/{id}/verify, GET /health, GET /.well-known/openai-apps-challenge; early access in interest.py
Worker:  POST /worker/claim, POST /worker/heartbeat, POST /worker/checks/{id}/result   (Bearer WORKER_TOKEN)
Admin:   GET /admin/checks                                                          (Bearer ADMIN_TOKEN)
"""
import os, re, secrets, uuid
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.middleware.cors import CORSMiddleware
from psycopg.types.json import Jsonb
from pydantic import BaseModel, Field

import accounts, aiview, audit, core, interest, mcp_server, metrics, monitor, watch, posture, receipts, rls, support, taxonomy, vitecheck, watchdog
from core import (ADMIN_TOKEN, EMAIL_RE, FOUNDER_EMAIL, ORIGINS, SITE_URL, VERIFY_FILE, WORKER_TOKEN, bearer, clean_report, db, event, ip_hash, mail, notify,
                  parse_repo, pool, repo_has_code, repo_lookup, scrub, send_email, verify_info)  # noqa: F401 (send_email re-exported)

MAX_OPEN_PER_EMAIL = 3
MAX_PER_IP_PER_DAY = 10
DAILY_BUDGET_USD = float(os.environ.get("DAILY_BUDGET_USD", "25"))  # fix-agent spend per UTC day before new checks pause
POSTURE_EVERY = int(os.environ.get("POSTURE_EVERY", "600"))  # seconds between live posture sweeps; 0 turns them off
WATCHDOG_EVERY = int(os.environ.get("WATCHDOG_EVERY", "300"))  # seconds between worker-stall checks (watchdog.py); 0 turns it off
DB_START_TIMEOUT = float(os.environ.get("DB_START_TIMEOUT", "20"))  # seconds to reach the database at startup
SCHEMA = os.environ.get("SCHEMA_PATH", os.path.join(os.path.dirname(os.path.abspath(__file__)), "schema.sql"))


@asynccontextmanager
async def lifespan(_):
    pool.open()
    try:
        with pool.connection(timeout=DB_START_TIMEOUT) as c:
            if core.DB_SCHEMA:  # our own schema, closed to Supabase's API roles (see core.DB_SCHEMA)
                c.execute(f"CREATE SCHEMA IF NOT EXISTS {core.DB_SCHEMA}")
                c.execute(f"SET search_path TO {core.DB_SCHEMA}")
            c.execute(open(SCHEMA).read())
            if core.DB_SCHEMA:
                c.execute(f"""DO $$ DECLARE r text; BEGIN
                  FOREACH r IN ARRAY ARRAY['anon', 'authenticated'] LOOP
                    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
                      EXECUTE format('REVOKE ALL ON SCHEMA {core.DB_SCHEMA} FROM %I', r);
                      EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA {core.DB_SCHEMA} FROM %I', r);
                      EXECUTE format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA {core.DB_SCHEMA} FROM %I', r);
                      EXECUTE format('REVOKE ALL ON ALL FUNCTIONS IN SCHEMA {core.DB_SCHEMA} FROM %I', r);
                    END IF;
                  END LOOP; END $$""")
    except Exception as e:  # noqa: BLE001 (any failure to reach or set up the database)
        if os.environ.get("REQUIRE_DB") == "1":
            raise
        core.DB_DOWN = True
        pool.close()  # stop background reconnect attempts; a restart picks the database up again
        print(f"database unavailable, serving the free checks only: {e!r}"[:500], flush=True)
    if not core.DB_DOWN and POSTURE_EVERY > 0:
        posture.start_loop(POSTURE_EVERY)
    if not core.DB_DOWN and WATCHDOG_EVERY > 0:
        watchdog.start_loop(WATCHDOG_EVERY)
    yield
    posture.stop_loop()
    watchdog.stop_loop()
    pool.close()


app = FastAPI(title="PatchLabs API", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
# The API serves JSON and SVG badges, never pages, so it can lock everything down. Found by running our own Live posture
# check on api.patchlabs.dev (self-check, 11 Nov 2026).
SECURITY_HEADERS = {"Strict-Transport-Security": "max-age=63072000; includeSubDomains", "X-Content-Type-Options": "nosniff",
                    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
                    "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer"}


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    for k, v in SECURITY_HEADERS.items():
        response.headers.setdefault(k, v)
    return response


app.add_middleware(CORSMiddleware, allow_origins=ORIGINS, allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE"],
                   allow_headers=["Content-Type", "Authorization", "X-API-Key", "X-Workspace"], expose_headers=["Content-Disposition"])
app.include_router(accounts.router)
app.include_router(monitor.router)
app.include_router(receipts.router)
app.include_router(rls.router)
app.include_router(mcp_server.router)
app.include_router(support.router)
app.include_router(audit.router)
app.include_router(taxonomy.router)
app.include_router(posture.router)
app.include_router(aiview.router)
app.include_router(interest.router)
app.include_router(metrics.router)
app.include_router(watch.router)
app.include_router(vitecheck.router)


class NewCheck(BaseModel):
    email: str = Field(max_length=254, pattern=EMAIL_RE)
    repo: str = Field(max_length=200)
    ref: str | None = Field(None, max_length=200)  # who sent them: ?ref= on any page, or badge-<app> from a proof page
    watch: bool = True  # re-check weekly once it finishes (the form's "re-check weekly" box); see watch.py


REF_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,39}")


def clean_ref(ref):
    """A referral tag is lower-case letters, digits, - and _, at most 40. Anything else is dropped, never an error:
    a bad tag must not stop someone from starting a check."""
    ref = (ref or "").strip().lower()
    return ref if REF_RE.fullmatch(ref) else None


def public_view(row, events):
    out = {k: row[k] for k in ("id", "repo", "branch", "status", "created_at", "verified_at", "finished_at")}
    if row.get("app_id"):
        out["app_id"] = row["app_id"]
    if row.get("pr"):
        out["pr"] = row["pr"]
    if row["status"] == "awaiting_verification":
        out["verify"] = verify_info(row["repo"], row["branch"], row["verify_code"])
    if row["status"] in ("done", "no_leaks", "needs_review"):
        out.update(summary=scrub(row["summary"]), report_md=clean_report(row["report_md"]), fix_sql=row["fix_sql"])
    if row["status"] == "failed":
        out["error"] = "The check could not finish. We have been alerted and will email you."
    out["events"] = [{"at": e["at"], "kind": e["kind"]} for e in events if not e["kind"].startswith(("email", "webhook"))]
    return out


@app.exception_handler(core.DatabaseUnavailable)
async def database_unavailable(_, e):
    return JSONResponse({"detail": str(e)}, status_code=503)


@app.get("/health")
def health(c=Depends(db)):
    if core.DB_DOWN:  # 503 so uptime checks still alert; the body says what works
        return JSONResponse({"ok": False, "db": "down", "serving": ["rls-check", "vite-check", "headers-check", "ai-view", "mcp/public"]},
                            status_code=503)
    c.execute("SELECT 1")
    hb = c.execute("SELECT updated_at FROM kv WHERE key = 'worker_heartbeat'").fetchone()
    q = c.execute("SELECT count(*) AS n FROM checks WHERE status = 'queued'").fetchone()
    return {"ok": True, "db": "ok", "worker_last_seen": hb["updated_at"] if hb else None, "queued": q["n"]}


@app.get("/.well-known/openai-apps-challenge")
def openai_apps_challenge():
    """OpenAI's app-directory domain check: serves the token set in OPENAI_APPS_CHALLENGE as plain text (404 while unset)."""
    token = os.environ.get("OPENAI_APPS_CHALLENGE", "").strip()
    if not token:
        raise HTTPException(404, "not found")
    return PlainTextResponse(token)


@app.post("/checks", status_code=201)
def create_check(body: NewCheck, request: Request, c=Depends(db)):
    text, pr = core.split_pr(body.repo)
    repo = parse_repo(text)
    email = body.email.strip()
    iph = ip_hash(request)
    # unverified requests count for a day only, so strangers can't lock an address out by requesting checks for it
    if c.execute("SELECT count(*) AS n FROM checks WHERE lower(email) = lower(%s) AND app_id IS NULL AND (status IN ('queued','running') "
                 "OR (status = 'awaiting_verification' AND created_at > now() - interval '1 day'))", (email,)).fetchone()["n"] >= MAX_OPEN_PER_EMAIL:
        raise HTTPException(429, "You already have checks in progress. We'll email you when they finish.")
    if c.execute("SELECT count(*) AS n FROM checks WHERE ip_hash = %s AND created_at > now() - interval '1 day'",
                 (iph,)).fetchone()["n"] >= MAX_PER_IP_PER_DAY:
        raise HTTPException(429, "Too many requests today. Email manraj@patchlabs.dev and we'll help.")
    repo, branch = repo_lookup(repo)
    if pr:
        core.pr_exists(repo, pr)
    cid, code = uuid.uuid4(), "patchlabs-" + secrets.token_hex(8)
    c.execute("INSERT INTO checks (id, email, repo, verify_code, ip_hash, branch, ref, watch, pr) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
              (cid, email, repo, code, iph, branch, clean_ref(body.ref), body.watch and not pr, pr))
    event(c, cid, "requested", f"{repo} pull request {pr}" if pr else repo)
    link = f"{SITE_URL}/check?id={cid}"
    notify(c, cid, email, f"Your PatchLabs leak check for {repo}",
           f"Thanks for asking us to check {repo}.\n\nOne step left: prove the repo is yours by adding a file named {VERIFY_FILE} "
           f"containing\n\n    {code}\n\nto its default branch, then press 'I've added it' here:\n{link}\n\n"
           "We read your code only. We never touch your live app or see your customers' data.\n\nPatchLabs")
    return {"id": str(cid), "status": "awaiting_verification", "repo": repo, "link": link}


def load(c, cid):
    try:
        uuid.UUID(cid)
    except ValueError:
        raise HTTPException(404, "not found")
    row = c.execute("SELECT * FROM checks WHERE id = %s", (cid,)).fetchone()
    if not row:
        raise HTTPException(404, "not found")
    return row


@app.get("/checks/{cid}")
def get_check(cid: str, c=Depends(db)):
    row = load(c, cid)
    events = c.execute("SELECT at, kind FROM check_events WHERE check_id = %s ORDER BY at", (cid,)).fetchall()
    out = public_view(row, events)
    if out.get("summary"):  # CWE/OWASP per finding; first_seen/days_open/fixed_at across the app's checks
        out["summary"] = taxonomy.enrich_summary(c, out["summary"], row)
    return {**out, **monitor.check_extras(c, row), "decisions": receipts.decisions(c, cid), "answers": receipts.answers(c, cid)}


@app.post("/checks/{cid}/verify")
def verify_check(cid: str, c=Depends(db)):
    row = load(c, cid)
    if row["status"] != "awaiting_verification":
        return {"status": row["status"]}
    if not repo_has_code(row["repo"], row["branch"], row["verify_code"]):
        event(c, cid, "verify_failed")
        raise HTTPException(409, f"We couldn't find {VERIFY_FILE} with your code on the default branch yet. "
                                 "GitHub can take a minute to update; try again shortly.")
    c.execute("UPDATE checks SET status = 'queued', verified_at = now() WHERE id = %s", (cid,))
    event(c, cid, "verified")
    return {"status": "queued"}


@app.post("/worker/heartbeat", dependencies=[Depends(bearer(WORKER_TOKEN))])
def heartbeat(c=Depends(db)):
    c.execute("INSERT INTO kv (key, value) VALUES ('worker_heartbeat', 'ok') "
              "ON CONFLICT (key) DO UPDATE SET value = 'ok', updated_at = now()")
    return {"ok": True}


def over_budget(c):
    """Daily cap on fix-agent spend (UTC day). Over the cap, no new check starts until midnight UTC; queued checks wait.
    The founder gets one email per day the cap is hit. DAILY_BUDGET_USD=0 turns the cap off."""
    if DAILY_BUDGET_USD <= 0:
        return False
    spent = float(c.execute("SELECT coalesce(sum(cost_usd), 0) AS s FROM checks WHERE finished_at >= date_trunc('day', now() AT TIME ZONE 'UTC') "
                            "AT TIME ZONE 'UTC'").fetchone()["s"])
    if spent < DAILY_BUDGET_USD:
        return False
    first = c.execute("INSERT INTO kv (key, value, updated_at) VALUES ('budget_alert', 'sent', now()) ON CONFLICT (key) DO UPDATE "
                      "SET updated_at = now() WHERE kv.updated_at < date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' "
                      "RETURNING 1").fetchone()
    if first:
        waiting = c.execute("SELECT count(*) AS n FROM checks WHERE status = 'queued'").fetchone()["n"]
        mail(FOUNDER_EMAIL, "PatchLabs daily spend cap reached: checks paused until midnight UTC",
             f"Fix-agent spend today is ${spent:.2f}, at or over the ${DAILY_BUDGET_USD:.2f} daily cap.\n"
             f"{waiting} check(s) are queued and will start after midnight UTC.\n\n"
             f"To raise the cap, set DAILY_BUDGET_USD on the patchlabs-api container app.\nAdmin: {SITE_URL}/admin\n")
    return True


@app.post("/worker/claim", dependencies=[Depends(bearer(WORKER_TOKEN))])
def claim(c=Depends(db)):
    heartbeat(c)
    # a check left running for 2 hours means the worker died mid-run: put it back in the queue
    c.execute("UPDATE checks SET status = 'queued', claimed_at = NULL WHERE status = 'running' AND claimed_at < now() - interval '2 hours'")
    monitor.schedule_due(c)
    if over_budget(c):
        return {"check": None, "paused": "daily_budget"}
    row = c.execute("UPDATE checks SET status = 'running', claimed_at = now() WHERE id = ("
                    " SELECT id FROM checks WHERE status = 'queued' ORDER BY verified_at FOR UPDATE SKIP LOCKED LIMIT 1"
                    ") RETURNING id, repo, pr").fetchone()
    if not row:
        return {"check": None}
    event(c, row["id"], "started")
    return {"check": {"id": str(row["id"]), "repo": row["repo"], **({"pr": row["pr"]} if row["pr"] else {})}}


FIX_HEADLINE = {"passed": "It applies, closes what we found and keeps the app's calls working.",
                "does_not_apply": "The migration does not apply, so nothing in the failing file takes effect.",
                "leaves_leaks": "It applies, but some data is still open.",
                "breaks_app": "The leaks we found are closed, but part of the app stops working.",
                "no_leak_seen": "It applies and the app's calls keep working, but we saw no leak before it, so we can't say it fixed one.",
                "no_fix": "It has no new migration for us to test."}


class Result(BaseModel):
    status: str = Field(pattern="^(done|no_leaks|needs_review|failed)$")
    summary: dict | None = None
    report_md: str | None = Field(default=None, max_length=200_000)
    fix_sql: str | None = Field(default=None, max_length=200_000)
    cost_usd: float | None = None
    error: str | None = Field(default=None, max_length=5_000)


@app.post("/worker/checks/{cid}/result", dependencies=[Depends(bearer(WORKER_TOKEN))])
def result(cid: str, body: Result, c=Depends(db)):
    row = load(c, cid)
    c.execute("UPDATE checks SET status = %s, summary = %s, report_md = %s, fix_sql = %s, cost_usd = %s, error = %s, finished_at = now() "
              "WHERE id = %s", (body.status, Jsonb(body.summary) if body.summary else None, body.report_md, body.fix_sql,
                                body.cost_usd, body.error, cid))
    event(c, cid, body.status)
    if body.status in ("failed", "needs_review"):  # the customer is told "a person is on it": make that true
        mail(FOUNDER_EMAIL, f"Check {body.status.replace('_', ' ')}: {row['repo']}",
             f"Check {cid} for {row['repo']} finished as {body.status}.\n\n"
             + (f"Error: {(body.error or '')[:1000]}\n\n" if body.error else "")
             + f"Report: {SITE_URL}/check?id={cid}\nAdmin: {SITE_URL}/admin\n")
    if row["app_id"]:
        monitor.notify_app_check(c, cid)
    elif row.get("pr") and body.status != "failed":  # one fix, checked once: nothing to watch
        verdict = ((body.summary or {}).get("fix_check") or {}).get("verdict")
        notify(c, cid, row["email"], f"Your fix check for {row['repo']} is ready",
               f"We ran pull request {row['pr']} of {row['repo']} in our lab. {FIX_HEADLINE.get(verdict, 'The result is ready.')}\n\n"
               f"See what we tried and what happened:\n{SITE_URL}/check?id={cid}\n\nPatchLabs")
    elif body.status != "failed":
        headline = {"done": "we found leaks and a tested fix is ready", "needs_review": "we found leaks; a person is reviewing the fix",
                    "no_leaks": "we found no data leaks"}[body.status]
        a = watch.enroll(c, row) if row.get("watch", True) else None
        extra = "\n\n".join(watch.watch_lines(a)) + "\n\n" if a else ""
        notify(c, cid, row["email"], f"Your PatchLabs leak check for {row['repo']} is ready",
               f"Your check of {row['repo']} has finished: {headline}.\n\nSee the report and the fix here:\n"
               f"{SITE_URL}/check?id={cid}\n\n{extra}PatchLabs")
    return {"ok": True}


@app.get("/admin/checks", dependencies=[Depends(bearer(ADMIN_TOKEN))])
def admin_checks(c=Depends(db)):
    rows = c.execute("SELECT id, created_at, email, repo, status, verified_at, finished_at, cost_usd, summary, app_id, trigger, ref FROM checks "
                     "ORDER BY created_at DESC LIMIT 200").fetchall()
    return {"checks": rows}
