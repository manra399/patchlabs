"""Weekly watch for free checks.

Manraj, 16 Dec 2026: once someone checks an app, keep checking it every week and keep them updated, so people stay with us.
A verified free check (the homepage form) that finishes puts its repo on Watch with a weekly schedule, in the same
passwordless account a magic-link sign-in would create for that email, unless the person unticked "re-check weekly".
Every email about the app carries a one-click stop link: GET /watch/stop?app=<id>&t=<hmac>.
"""
import hashlib, hmac, os, uuid

from fastapi import APIRouter, Depends, Query
from fastapi.responses import HTMLResponse

from core import SITE_URL, WORKER_TOKEN, clean_text, db, limits, usage

router = APIRouter()
API_URL = os.environ.get("API_URL", "https://api.patchlabs.dev").rstrip("/")


def _token(aid):
    key = hashlib.sha256(b"watch-stop:" + WORKER_TOKEN.encode()).digest()
    return hmac.new(key, str(aid).encode(), hashlib.sha256).hexdigest()[:32]


def stop_url(aid):
    return f"{API_URL}/watch/stop?app={aid}&t={_token(aid)}"


def enroll(c, check):
    """Puts a finished, verified free check's repo on weekly re-checks. Returns the app row, or None when it can't
    (not verified, or the account already has as many apps as its plan allows)."""
    if not check.get("verified_at"):
        return None
    email = check["email"].strip().lower()
    u = c.execute("SELECT * FROM users WHERE lower(email) = %s", (email,)).fetchone()
    if not u:  # the same account auth_finish creates on a first sign-in
        u = c.execute("INSERT INTO users (id, email) VALUES (%s, %s) RETURNING *", (uuid.uuid4(), email)).fetchone()
        wid = uuid.uuid4()
        c.execute("INSERT INTO workspaces (id, name) VALUES (%s, %s)", (wid, clean_text(f"{email.split('@')[0]}'s workspace")[:100]))
        c.execute("INSERT INTO workspace_members (workspace_id, user_id, role) VALUES (%s, %s, 'owner')", (wid, u["id"]))
    w = c.execute("SELECT w.* FROM workspaces w JOIN workspace_members m ON m.workspace_id = w.id "
                  "WHERE m.user_id = %s AND m.role = 'owner' ORDER BY w.created_at LIMIT 1", (u["id"],)).fetchone()
    if not w:
        return None
    a = c.execute("SELECT * FROM apps WHERE workspace_id = %s AND lower(repo) = lower(%s)", (w["id"], check["repo"])).fetchone()
    if not a:
        if usage(c, w["id"])["apps"] >= limits(w)["apps"]:
            return None
        a = c.execute("INSERT INTO apps (id, workspace_id, repo, branch, verify_code, verified_at, schedule, next_check_at, created_by) "
                      "VALUES (%s, %s, %s, %s, %s, %s, 'weekly', now() + interval '7 days', %s) RETURNING *",
                      (uuid.uuid4(), w["id"], check["repo"], check.get("branch"), check["verify_code"], check["verified_at"], u["id"])).fetchone()
    # this check becomes the app's first result, so next week's email can say what's new, fixed or still open
    c.execute("UPDATE checks SET app_id = %s, user_id = %s WHERE id = %s", (a["id"], u["id"], check["id"]))
    return a


def watch_lines(a):
    return [f"Weekly watch is on for {a['repo']}: we'll re-check it every week and email you what's new, what's fixed and "
            "what's still open. No sign-up needed. To see all your apps, sign in with this email at " + f"{SITE_URL}/app/login",
            f"Stop the weekly checks for this app: {stop_url(a['id'])}",
            "Weekly Supabase security tips: https://www.linkedin.com/company/patchlabsdev"]


PAGE = ("<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
        "<title>PatchLabs</title><body style=\"font:16px/1.5 system-ui;max-width:560px;margin:12vh auto;padding:0 20px\">"
        "<h1 style=\"font-size:22px\">{title}</h1><p>{body}</p><p><a href=\"{site}\">patchlabs.dev</a></p></body>")


@router.get("/watch/stop", response_class=HTMLResponse)
def stop(app: str = Query(max_length=40), t: str = Query(max_length=64), c=Depends(db)):
    try:
        aid = uuid.UUID(app)
    except ValueError:
        aid = None
    if not aid or not hmac.compare_digest(t, _token(aid)):
        return HTMLResponse(PAGE.format(title="That link didn't work", body="It may be incomplete. Sign in to change your checks.",
                                        site=SITE_URL), status_code=400)
    a = c.execute("UPDATE apps SET schedule = 'off' WHERE id = %s RETURNING repo", (aid,)).fetchone()
    if not a:
        return HTMLResponse(PAGE.format(title="Nothing to stop", body="That app isn't being checked any more.", site=SITE_URL))
    repo = clean_text(a["repo"])[:200].replace("<", "").replace(">", "")
    return HTMLResponse(PAGE.format(title="Weekly checks stopped",
                                    body=f"We won't re-check {repo} or email you about it again. To turn checks back on, sign in at "
                                         f"<a href=\"{SITE_URL}/app/login\">patchlabs.dev</a> with the same email.", site=SITE_URL))
