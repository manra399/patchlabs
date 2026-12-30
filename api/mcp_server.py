"""Remote MCP server at POST /mcp: JSON-RPC 2.0 over Streamable HTTP, stateless, plain JSON responses.
Tools: rls_check, headers_check, vite_check, start_check, get_check (open); list_apps, list_checks, run_check (need an X-API-Key header).
POST /mcp/public serves only the five open tools, for clients that connect without auth.

Dual-era (spec "Versioning and Compatibility", 2026-07-28):
- modern 2026-07-28: no handshake; every request carries _meta io.modelcontextprotocol/protocolVersion + clientCapabilities,
  mirrored in the MCP-Protocol-Version / Mcp-Method / Mcp-Name headers. server/discover, tools/list, tools/call; every result
  has resultType and _meta serverInfo; list results carry ttlMs/cacheScope. Errors use HTTP 400/404 as the transport requires.
- legacy 2025-11-25 .. 2024-11-05: initialize handshake (answered statelessly), ping, tools/list, tools/call, JSON-RPC batches.
Prompts (both eras): fix_as_pull_request, a recipe for the user's own coding agent to take a check's tested fix and open it as a
pull request for the repo owner to approve. PatchLabs itself never gets write access and never merges.
Skills (extension io.modelcontextprotocol/skills, SEP-2640): skills/list, skills/get and resources/read serve the folders in
api/skills/, read once at start-up, with the SHA-256 and size of every file. No directoryRead.
Not implemented (so not advertised): subscriptions/listen, tasks, MRTR input requests, logging, resource templates."""
import base64, binascii, hashlib, json, logging, pathlib, re

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from pydantic import ValidationError

import agentview, core, monitor, posture, rls, vitecheck
from core import ORIGINS, ip_hash

router = APIRouter()
MODERN = ("2026-07-28",)
LEGACY = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")  # newest first: initialize falls back to LEGACY[0]
SUPPORTED = MODERN + LEGACY
PROTOCOLS = LEGACY  # kept for older imports
VERSION = "3.4.0"  # matches server.json and the GitHub release
SERVER_INFO = {"name": "patchlabs", "title": "PatchLabs", "version": VERSION, "websiteUrl": "https://patchlabs.dev",
               "icons": [{"src": "https://patchlabs.dev/assets/patchlabs-logo-400.png", "mimeType": "image/png", "sizes": ["400x400"]}]}
M_VERSION, M_CAPS, M_SERVER = ("io.modelcontextprotocol/protocolVersion", "io.modelcontextprotocol/clientCapabilities",
                               "io.modelcontextprotocol/serverInfo")
CAPS = {"tools": {"listChanged": False}, "prompts": {"listChanged": False}, "resources": {}}
SKILLS_EXT = "io.modelcontextprotocol/skills"  # declared in server/discover only: the handshake versions have no "extensions"
LIST_TTL_MS = 3_600_000  # the tool list only changes on a deploy
MAX_BODY, MAX_BATCH = 256 * 1024, 20
# /mcp/public has no credentials to protect, so hosted AI clients that send their own Origin may call it.
PUBLIC_ORIGINS = ("https://chatgpt.com", "https://chat.openai.com", "https://platform.openai.com", "https://claude.ai")
INSTRUCTIONS = ("PatchLabs finds personal-data leaks in Supabase / Lovable apps. rls_check is a static scan (no sign-up) of a public repo's "
                "migrations. headers_check grades a public site's HTTPS, certificate, security headers and cookies from one page load. "
                "vite_check says whether a public repo's Vite dev server is open to CVE-2026-140097. "
                "start_check asks for the full lab check (the owner proves they own the repo with a one-line file) and get_check reads it. "
                "The skill check-app-for-leaks (skill://check-app-for-leaks/SKILL.md) says which check to use and how to explain the result. list_apps, "
                "list_checks and run_check work on a workspace's monitored apps and need the workspace API key in the X-API-Key header.")


def hints(read_only, idempotent, open_world):
    """MCP tool annotations. No tool deletes or overwrites anything, so destructiveHint is always False."""
    return {"readOnlyHint": read_only, "destructiveHint": False, "idempotentHint": idempotent, "openWorldHint": open_world}


def schema(props, required):
    return {"type": "object", "properties": props, "required": required, "additionalProperties": False}


def out(props, required):
    """outputSchema: the fields every successful result has; results may carry more (additionalProperties stays open)."""
    return {"type": "object", "properties": props, "required": required}


S, N, B, I, OBJ, ARR = ({"type": "string"}, {"type": ["string", "null"]}, {"type": "boolean"}, {"type": "integer"},
                        {"type": "object"}, {"type": "array"})
FINDINGS = {"type": "array", "items": {"type": "object", "properties": {"id": S, "title": S, "severity": S}, "required": ["id", "severity"]},
            "description": "Each finding has an id (PL-...), title and severity"}
STATUS = {"type": "string", "enum": ["awaiting_verification", "queued", "running", "done", "no_leaks", "needs_review", "failed"]}
REPO = {"type": "string", "description": "Public GitHub repo as owner/name or https://github.com/owner/name, e.g. manra399/patchlabs-demo-app"}
CHECK_ID = {"type": "string", "description": "The check id (a UUID) that {src} returned; it is also the id= value in the check link"}
APP_ID = {"type": "string", "description": "Id (a UUID) of a monitored app in this API key's workspace, from list_apps"}
KEY_ERRORS = "missing API key (send it in the X-API-Key header); invalid or revoked API key"

GET_CHECK = (
    "Read one PatchLabs check by its id. Read-only and safe to call repeatedly.\n"
    "Returns status: awaiting_verification (with the patchlabs-verify.txt file name and one-time code the repo owner must commit "
    "to the default branch; nothing runs until they do), queued, running, done (leaks found, tested fix ready), no_leaks, "
    "needs_review (leaks found, a person is reviewing the fix) or failed. A finished check also returns summary (each finding "
    "with severity, CWE/OWASP and days open), report_md (plain-English report) and fix_sql (the tested fix as a SQL migration), "
    "plus the event timeline.\n"
    "Use when: the user has a check id from {src} (or the id= value in their check link) and wants its status, report or fix. "
    "Poll about once a minute while queued or running. Check ids are unguessable; never guess or enumerate ids to read other "
    "people's checks.\n"
    "Errors (isError true, with a sentence): an unknown or malformed id returns \"not found\".")

TOOLS = [
    {"name": "rls_check", "title": "Static RLS check", "annotations": {"title": "Static RLS check", **hints(True, True, True)},
     "inputSchema": schema({"repo": REPO}, ["repo"]),
     "outputSchema": out({"repo": S, "branch": N, "commit": N, "files_scanned": I, "truncated": B, "tables": ARR, "findings": FINDINGS, "unseen": ARR,
                          "limits": S, "note": S, "source": N, "cached": B, "findings_total": I, "tables_total": I},
                         ["repo", "findings", "cached"]),
     "description": (
         "Static scan of a public GitHub repo's Supabase migrations (supabase/migrations/*.sql on the default branch, up to 1,000 "
         "files; with none at the root, the shallowest nested supabase/migrations up to three folders deep, then declarative "
         "supabase/schemas/*.sql; `source` names the folder read) for row-level-security mistakes that let strangers read personal data. No sign-up "
         "or API key. Returns each table with its RLS state, policy count and personal columns, and findings PL-001..PL-008, "
         "PL-012, PL-014, PL-038, PL-041, PL-045, PL-047 and PL-049, each with severity, file, line, the SQL that causes it and why it matters (how to fix each id: "
         "https://patchlabs.dev/findings/pl-001 and so on). Static analysis only: it never connects to the live app or database, so a "
         "finding is a likely leak, not a proven one (start_check proves it in a lab).\n"
         "Use when: the user wants a quick check of a Supabase, Lovable or Bolt repo that is public on GitHub. It cannot read "
         "private repos. `unseen` lists functions policies call that no file creates: don't call their tables safe. Past 50 findings or 60 tables it lists the worst first, with totals. A repo with no supabase/migrations or supabase/schemas SQL files returns no findings and a note saying so.\n"
         "Errors (isError true, with a sentence): repo not found or not public; GitHub not answering or rate limiting; more than 20 scans an hour from one network; migrations too large for the quick check. The "
         "same commit is cached for 10 minutes (cached: true).")},
    {"name": "headers_check", "title": "Security headers check", "annotations": {"title": "Security headers check", **hints(True, True, True)},
     "inputSchema": schema({"url": {"type": "string", "description": "The site's public address, e.g. https://app.example.com or "
                                                                     "patchlabs.dev (bare domains and http:// are checked over https)"}}, ["url"]),
     "outputSchema": out({"url": S, "final_url": S, "grade": {"type": "string", "enum": ["A", "B", "C", "D", "F"]},
                          "score": {"type": "integer", "minimum": 0, "maximum": 100}, "counts": OBJ, "findings": FINDINGS,
                          "passed": ARR, "facts": OBJ, "checked_at": S}, ["url", "grade", "score", "findings", "passed"]),
     "description": (
         "Check of a public website's HTTPS and browser-side security from one load of its home page: HTTPS redirect, TLS "
         "certificate (including a chain through an ECDSA P-256 CA, which Chrome distrusts from 15 March 2027), HSTS, Content-Security-Policy, framing, X-Content-Type-Options, cookie Secure/HttpOnly flags, mixed "
         "content, version-revealing server headers, Referrer-Policy, and third-party scripts no CSP stops from sending data "
         "elsewhere. No sign-up. Returns a grade A-F, a score 0-100, findings PL-027..PL-036 and PL-040 (each with severity and a "
         "fix), the checks that passed and the raw facts seen. It reads only what any browser sees: no login, crawling or "
         "attack traffic.\n"
         "Use when: the user gives a public site address and asks how secure its HTTPS, headers or cookies are. For database "
         "leaks use rls_check instead.\n"
         "Errors (isError true, with a sentence): invalid address; IP addresses, local or private names, or addresses with a "
         "login or port; site unreachable over https; more than 10 checks an hour from one network.")},
    {"name": "vite_check", "title": "Vite dev server check", "annotations": {"title": "Vite dev server check", **hints(True, True, True)},
     "inputSchema": schema({"repo": REPO}, ["repo"]),
     "outputSchema": out({"repo": S, "branch": S, "commit": S, "facts": OBJ, "findings": FINDINGS, "limits": S, "advisory": S,
                          "tool": S, "note": S}, ["repo", "facts", "findings"]),
     "description": (
         "Static check of a public GitHub repo for CVE-2026-140097 (GHSA-p4f5-76q4-ffq7, CVSS 9.1): a Vite dev server that "
         "listens on the network lets anyone who can reach it read files on the machine and run code. Reads only the root "
         "package.json, vite.config.* and lockfile (package-lock.json, bun.lock, pnpm-lock.yaml or yarn.lock) on the default "
         "branch. No sign-up. Returns facts (Vite version and where it came from, whether host/--host opens the dev server) and "
         "finding PL-048 when both hold, with the fix: --host 127.0.0.1 today, Vite 6.4.6 or later this week (4.x and 5.x get "
         "no fix). Lovable's template sets host '::', so most Lovable projects on Vite 5 are flagged. The published site is "
         "not affected; the machine running npm run dev is. It never connects to the app or a dev server.\n"
         "Use when: the user runs a Vite, Lovable or Bolt project and asks about the Vite CVE, or whether npm run dev is safe on "
         "shared Wi-Fi or a cloud dev box. Monorepo sub-folders are not read (patchlabs-cli reads them).\n"
         "Errors (isError true, with a sentence): repo not found or not public; GitHub not answering; more than 20 checks an "
         "hour from one network.")},
    {"name": "start_check", "title": "Request a full leak check", "annotations": {"title": "Request a full leak check", **hints(False, False, True)},
     "inputSchema": schema({"repo": REPO, "email": {"type": "string", "description": "The user's own email address, where the "
                                                                                     "verification code and report go. Ask for it; never invent one"}},
                           ["repo", "email"]),
     "outputSchema": out({"id": S, "status": STATUS, "repo": S, "link": S}, ["id", "status", "repo", "link"]),
     "description": (
         "Request the full PatchLabs lab check of a public GitHub repo: the database is rebuilt from the repo's migrations in a "
         "disposable lab with fake rows, each kind of user (stranger, signed-in user, other user) tries to read personal data, "
         "leaks are proven, and a fix is written and re-tested. It creates a check and emails a one-time code to the address "
         "given. Nothing runs until the repo owner commits a file named patchlabs-verify.txt containing that code to the default "
         "branch, so it cannot be used on someone else's repo. It never touches the live app or database. Returns id, status "
         "(awaiting_verification), repo and link; read progress with get_check.\n"
         "Use when: the user explicitly asks for the full check of a repo they own and gives their email. For a quick static scan "
         "use rls_check.\n"
         "Errors (isError true, with a sentence): invalid email; repo not found or not public; 3 checks already waiting or "
         "running for that email; more than 10 requests a day from one network.")},
    {"name": "get_check", "title": "Get a check", "annotations": {"title": "Get a check", **hints(True, True, False)},
     "inputSchema": schema({"check_id": {**CHECK_ID, "description": CHECK_ID["description"].format(src="start_check or run_check")}}, ["check_id"]),
     "outputSchema": out({"id": S, "repo": S, "branch": N, "status": STATUS, "created_at": N, "verified_at": N, "finished_at": N,
                          "verify": OBJ, "summary": {"type": ["object", "null"]}, "report_md": N, "fix_sql": N, "error": S,
                          "events": ARR}, ["id", "repo", "status", "events"]),
     "description": GET_CHECK.format(src="start_check or run_check")},
    {"name": "list_apps", "title": "List monitored apps", "annotations": {"title": "List monitored apps", **hints(True, True, False)},
     "inputSchema": schema({}, []),
     "outputSchema": out({"apps": {"type": "array", "items": {"type": "object", "properties": {"id": S, "repo": S}, "required": ["id"]}}}, ["apps"]),
     "description": (
         "List the apps PatchLabs monitors in the workspace that owns the API key, oldest first. Read-only. Each app has id (pass "
         "it as app_id to run_check or list_checks), repo, branch, client_label, schedule, next_check_at, verified, last_check "
         "(id, status, finished_at; pass the id to get_check), open_check_id (a check queued or running now), freshness and the "
         "live-site check state.\n"
         "Use when: the user asks what PatchLabs monitors for them, or you need an app_id. Needs the workspace API key "
         "(pl_live_...) in the X-API-Key header of the MCP connection.\n"
         f"Errors (isError true, with a sentence): {KEY_ERRORS}.")},
    {"name": "list_checks", "title": "List past checks", "annotations": {"title": "List past checks", **hints(True, True, False)},
     "inputSchema": schema({"app_id": {**APP_ID, "description": "Optional: only this app's checks. " + APP_ID["description"]},
                            "limit": {"type": "integer", "minimum": 1, "maximum": 100, "description": "How many checks, newest first (1-100, default 20)"}}, []),
     "outputSchema": out({"checks": {"type": "array", "items": {"type": "object", "properties": {"id": S, "app_id": S, "status": STATUS,
                                                                                                "finished": B, "tables_leaking": ARR},
                                                                 "required": ["id", "status"]}}}, ["checks"]),
     "description": (
         "List past and running checks for the API key's workspace, newest first, optionally for one app. Read-only. Each has id "
         "(pass it to get_check for the full report and fix), app_id, client_label, repo, status, trigger (schedule, api, manual), "
         "created/finished times and the tables found leaking.\n"
         "Use when: the user asks about an app's check history or whether a leak came back. Needs the workspace API key in the "
         "X-API-Key header.\n"
         f"Errors (isError true, with a sentence): {KEY_ERRORS}; app_id not found or in another workspace; limit not an integer "
         "from 1 to 100.")},
    {"name": "run_check", "title": "Run a check on an app", "annotations": {"title": "Run a check on an app", **hints(False, False, True)},
     "inputSchema": schema({"app_id": APP_ID}, ["app_id"]),
     "outputSchema": out({"check_id": S, "status": STATUS, "url": S}, ["check_id", "status", "url"]),
     "description": (
         "Queue a new lab check for one monitored app now, outside its schedule. It counts toward the workspace plan's monthly "
         "runs. It changes nothing in the app, repo or live database: the lab works on a rebuilt copy. Returns check_id, status "
         "(queued) and url; poll get_check with the check_id for the result.\n"
         "Use when: the user explicitly asks to re-check an app now, for example after merging a fix. Get app_id from list_apps. "
         "Only one check per app runs at a time, so don't call it again while one is open.\n"
         f"Errors (isError true, with a sentence): {KEY_ERRORS}; app not found; app in another workspace; app not verified yet; a "
         "check already queued or running for this app; the plan's monthly runs used up.")},
]
BY_NAME = {t["name"]: t for t in TOOLS}
# /mcp/public: the five tools that need no key, for clients that only support no-auth servers (the Claude connector directory).
PUBLIC = ("rls_check", "headers_check", "vite_check", "start_check", "get_check")


FIX_PR_TEXT = """You are working in the user's own copy of the GitHub repo {repo}. Goal: turn a PatchLabs leak check into a pull request that
the repo owner reviews and merges. PatchLabs never gets write access to the repo and never merges; you open the pull request in
the user's name, and a person approves it.

1. Call rls_check with repo "{repo}" for a quick static read. Tell the user what it found in two or three plain sentences.
2. {start}
3. Call get_check about once a minute until status is done, no_leaks, needs_review or failed. Stop if it is awaiting_verification
   for more than 30 minutes and tell the user what is missing.
4. If status is no_leaks or failed, report that and stop. Do not write a migration.
5. If status is done: create a new branch named patchlabs/fix-<first 8 characters of the check id>. Save fix_sql exactly as
   returned, unedited, to supabase/migrations/<UTC time as YYYYMMDDHHMMSS>_patchlabs_fix.sql. Do not change any other file.
6. Open a pull request (gh pr create or the user's usual tool) titled "Close personal-data leak found by PatchLabs check
   <check id>". Body: report_md, then the check link, then the line "Tested in a rebuilt copy of the database; please review
   the SQL before merging."
7. Do not merge, approve, enable auto-merge, apply the migration to any database or run it against production. Hand the
   pull request link to the user and ask the repo owner to review it.
If any step fails, stop and tell the user exactly where. Never call start_check for a repo the user does not own."""
PROMPTS = [{"name": "fix_as_pull_request", "title": "Open the tested fix as a pull request",
            "description": "Recipe for your own coding agent: run a PatchLabs check on a repo you own, then open the tested fix as a "
                           "pull request for the repo owner to review. PatchLabs never writes to the repo or merges.",
            "arguments": [{"name": "repo", "description": "Your public GitHub repo as owner/name", "required": True},
                          {"name": "check_id", "description": "Optional: an existing check id; skips starting a new check",
                           "required": False}]}]


REPO_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}")
UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def get_prompt(params):
    """prompts/get. Returns (result, None) or (None, (code, message))."""
    name, args = params.get("name"), params.get("arguments") or {}
    if name != "fix_as_pull_request":
        return None, (-32602, f"Unknown prompt: {name}")
    if not isinstance(args, dict) or not str(args.get("repo") or "").strip():
        return None, (-32602, "Missing required argument: repo")
    repo = re.sub(r"^(https?://)?(www\.)?github\.com/", "", str(args["repo"]).strip()).removesuffix(".git").strip("/")
    if not REPO_RE.fullmatch(repo):
        return None, (-32602, "repo must be a GitHub repo as owner/name")
    check_id = str(args.get("check_id") or "").strip()
    if check_id and not UUID_RE.fullmatch(check_id):
        return None, (-32602, "check_id must be a check id (a UUID)")
    start = (f'Use the existing check id "{check_id}": skip start_check and go to step 3.' if check_id else
             "Ask the user for their own email address (never invent one) and call start_check with the repo and that email. "
             "Show the user the verify file name and one-time code it returns: the repo owner must commit patchlabs-verify.txt "
             "with that code to the default branch before anything runs. Wait for them to say it is committed.")
    return {"description": PROMPTS[0]["description"],
            "messages": [{"role": "user", "content": {"type": "text", "text": FIX_PR_TEXT.format(repo=repo, start=start)}}]}, None


def load_skills(root):
    """Every folder in api/skills/ as (skills/list entries, {uri: file text}). Frontmatter is flat "key: value" lines: hosts compare
    it field by field with their own YAML reading, so a value YAML would read differently is refused at start-up."""
    entries, files = [], {}
    for folder in sorted(p for p in root.iterdir() if (p / "SKILL.md").is_file()):
        manifest = []
        for f in sorted((p for p in folder.rglob("*.md")), key=lambda p: (p.name != "SKILL.md", str(p))):
            raw, uri = f.read_bytes(), f"skill://{f.relative_to(root).as_posix()}"
            files[uri] = raw.decode("utf-8")
            manifest.append({"uri": uri, "digest": "sha256:" + hashlib.sha256(raw).hexdigest(), "size": len(raw)})
        front = {}
        for line in files[manifest[0]["uri"]].split("---\n")[1].splitlines():
            k, v = line.split(": ", 1)
            if not re.fullmatch(r"[A-Za-z][^#]*", v) or ": " in v or v != v.strip() or v.lower() in ("true", "false", "yes", "no", "on", "off", "null"):
                raise ValueError(f"{folder.name}: write {k} as plain text that YAML reads unchanged")
            front[k] = v
        if front["name"] != folder.name:
            raise ValueError(f"{folder.name}: name must match the folder")
        entries.append({"uri": manifest[0]["uri"], "frontmatter": front, "resources": manifest})
    return entries, files


SKILLS, SKILL_FILES = load_skills(pathlib.Path(__file__).parent / "skills")
RESOURCES = [{"uri": u, "name": u.removeprefix("skill://"), "mimeType": "text/markdown", "size": len(t.encode())} for u, t in SKILL_FILES.items()]


def resource_method(method, params):
    """skills/* and resources/*, the same in both eras. Returns (result, None), (None, (code, message)) or None for another method."""
    uri = params.get("uri")
    if method == "skills/list":
        return {"skills": SKILLS}, None
    if method == "skills/get":
        entry = next((s for s in SKILLS if s["uri"] == uri), None)
        return ({"skill": entry}, None) if entry else (None, (-32602, f"Unknown skill: {uri}"))
    if method == "resources/list":
        return {"resources": RESOURCES}, None
    if method == "resources/read":
        if not isinstance(uri, str) or uri not in SKILL_FILES:
            return None, (-32602, f"Resource not found: {uri}")
        return {"contents": [{"uri": uri, "mimeType": "text/markdown", "text": SKILL_FILES[uri]}]}, None
    return None


def _public(t):
    """Public copy of a tool: no mention of the key-only tools (run_check, list_apps), which /mcp/public does not serve."""
    if t["name"] != "get_check":
        return t
    t = json.loads(json.dumps(t))
    t["inputSchema"]["properties"]["check_id"]["description"] = CHECK_ID["description"].format(src="start_check")
    t["description"] = GET_CHECK.format(src="start_check")
    return t


PUBLIC_TOOLS = [_public(t) for t in TOOLS if t["name"] in PUBLIC]
PUBLIC_INSTRUCTIONS = INSTRUCTIONS.split(" list_apps,")[0]


def call_tool(name, args, request, c):
    import app as main  # loaded by now; imported here to avoid a cycle
    if name == "rls_check":
        return agentview.brief(rls.rls_check(c, str(args["repo"]), ip_hash(request)))
    if name == "headers_check":
        return posture.headers_check(posture.HeadersCheck(url=str(args["url"])), request, c)
    if name == "vite_check":
        return vitecheck.vite_check(c, str(args["repo"]), ip_hash(request))
    if name == "start_check":
        return main.create_check(main.NewCheck(repo=str(args["repo"]), email=str(args["email"])), request, c)
    if name == "get_check":
        return main.get_check(str(args["check_id"]), c)
    key = core.api_key(request.headers.get("x-api-key", ""), c)
    if name == "list_apps":
        return {"apps": [monitor.app_view(c, a) for a in c.execute("SELECT * FROM apps WHERE workspace_id = %s ORDER BY created_at",
                                                                   (key["workspace_id"],)).fetchall()]}
    if name == "list_checks":
        return monitor.workspace_checks(c, key["workspace_id"], args.get("app_id") or None, args.get("limit") or 20)
    return monitor.v1_run(str(args["app_id"]), key, c)


def error(mid, code, message, data=None):
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message, **({"data": data} if data is not None else {})}}


def text_result(data, is_error=False):
    if is_error:
        return {"content": [{"type": "text", "text": data}], "isError": True}
    data = jsonable_encoder(data)
    return {"content": [{"type": "text", "text": json.dumps(data)}], "structuredContent": data, "isError": False}


def unsupported(mid, asked):
    return error(mid, -32022, "Unsupported protocol version", {"supported": list(SUPPORTED), "requested": asked})


def header_value(raw):
    """Mcp-Name may be sent as =?base64?...?= (spec 'Value Encoding'). Returns None when the encoding is broken."""
    if raw.startswith("=?base64?") and raw.endswith("?=") and len(raw) >= 11:
        try:
            return base64.b64decode(raw[9:-2], validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            return None
    return raw


def call(mid, params, request, c, public):
    """tools/call, the same in both eras. Returns (response, None) or (None, error response)."""
    name, args = params.get("name"), params.get("arguments") or {}
    if name not in BY_NAME or (public and name not in PUBLIC):
        return None, error(mid, -32602, f"Unknown tool: {name}")
    missing = [k for k in BY_NAME[name]["inputSchema"]["required"] if not isinstance(args, dict) or args.get(k) in (None, "")]
    if missing:
        return None, error(mid, -32602, "Missing arguments: " + ", ".join(missing))
    try:
        return text_result(call_tool(name, args, request, c)), None
    except HTTPException as e:
        return text_result(str(e.detail), True), None
    except core.DatabaseUnavailable as e:
        return text_result(str(e), True), None
    except ValidationError as e:
        return text_result("; ".join(f"{'.'.join(map(str, x['loc']))}: {x['msg']}" for x in e.errors()), True), None


def discover(public):
    return {"supportedVersions": list(SUPPORTED), "capabilities": {**CAPS, "extensions": {SKILLS_EXT: {}}},
            "instructions": PUBLIC_INSTRUCTIONS if public else INSTRUCTIONS, "ttlMs": LIST_TTL_MS, "cacheScope": "public"}


def modern(m, version, request, c, public):
    """One 2026-07-28 request (already known to carry a modern protocolVersion in _meta). Returns (response, http status)."""
    mid, method, params = m.get("id"), m["method"], m["params"]
    h = request.headers
    if h.get("mcp-protocol-version") != version:
        return error(mid, -32020, f"Header mismatch: MCP-Protocol-Version header {h.get('mcp-protocol-version')!r} does not match "
                                  f"_meta {version!r}"), 400
    if h.get("mcp-method") != method:
        return error(mid, -32020, f"Header mismatch: Mcp-Method header {h.get('mcp-method')!r} does not match body value {method!r}"), 400
    if method in ("tools/call", "prompts/get", "resources/read"):
        sent, want = h.get("mcp-name"), params.get("uri" if method == "resources/read" else "name")
        if sent is None or header_value(sent) != want:
            return error(mid, -32020, f"Header mismatch: Mcp-Name header {sent!r} does not match body value {want!r}"), 400
    if not isinstance(params["_meta"].get(M_CAPS), dict):
        return error(mid, -32602, f"Missing _meta {M_CAPS}"), 400
    if method == "server/discover":
        res = discover(public)
    elif method == "tools/list":
        res = {"tools": PUBLIC_TOOLS if public else TOOLS, "ttlMs": LIST_TTL_MS, "cacheScope": "public"}
    elif method == "tools/call":
        res, err = call(mid, params, request, c, public)
        if err:
            return err, 200
    elif method == "prompts/list":
        res = {"prompts": PROMPTS, "ttlMs": LIST_TTL_MS, "cacheScope": "public"}
    elif method == "prompts/get":
        res, err = get_prompt(params)
        if err:
            return error(mid, *err), 200
    elif found := resource_method(method, params):
        res, err = found
        if err:
            return error(mid, *err), 200
        res = {**res, "ttlMs": LIST_TTL_MS, "cacheScope": "public"}
    else:
        return error(mid, -32601, f"Method not found: {method}"), 404
    return {"jsonrpc": "2.0", "id": mid, "result": {"resultType": "complete", **res, "_meta": {M_SERVER: SERVER_INFO}}}, 200


def one(m, request, c, public=False, batched=False):
    """One JSON-RPC message. Returns (response or None for a notification, http status)."""
    if not isinstance(m, dict) or m.get("jsonrpc") != "2.0" or not isinstance(m.get("method"), str):
        return error(m.get("id") if isinstance(m, dict) else None, -32600, "Invalid Request"), 200
    mid, method, params = m.get("id"), m["method"], m.get("params") or {}
    if "id" not in m:  # notifications get no response
        return None, 202
    if not isinstance(params, dict):
        return error(mid, -32602, "params must be an object"), 200
    meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
    version, header = meta.get(M_VERSION), request.headers.get("mcp-protocol-version")
    if method != "initialize" and version not in (None, *LEGACY):  # a modern request (per-request _meta)
        if version not in MODERN:
            return unsupported(mid, version), 400
        if batched:
            return error(mid, -32600, "Protocol 2026-07-28 does not allow batches: send one request per POST"), 200
        return modern({**m, "params": params}, version, request, c, public)
    if method != "initialize" and version is None and header and header not in LEGACY:
        if header in MODERN:  # modern header but the body lacks the required _meta
            return error(mid, -32602, f"Missing _meta {M_VERSION} (required by protocol {header})"), 400
        return unsupported(mid, header), 400
    # legacy: handshake versions, answered statelessly
    if method == "initialize":
        ci = params.get("clientInfo") if isinstance(params.get("clientInfo"), dict) else {}
        log.info("mcp_client name=%s version=%s public=%s", str(ci.get("name", "?"))[:60], str(ci.get("version", "?"))[:30], public)
        asked = params.get("protocolVersion")
        res = {"protocolVersion": asked if asked in LEGACY else LEGACY[0], "capabilities": CAPS,
               "serverInfo": SERVER_INFO, "instructions": PUBLIC_INSTRUCTIONS if public else INSTRUCTIONS}
    elif method == "ping":
        res = {}
    elif method == "server/discover":  # harmless to answer for probes that skip _meta
        res = discover(public)
    elif method == "tools/list":
        res = {"tools": PUBLIC_TOOLS if public else TOOLS}
    elif method == "tools/call":
        res, err = call(mid, params, request, c, public)
        if err:
            return err, 200
    elif method == "prompts/list":
        res = {"prompts": PROMPTS}
    elif method == "prompts/get":
        res, err = get_prompt(params)
        if err:
            return error(mid, *err), 200
    elif found := resource_method(method, params):
        res, err = found
        if err:
            return error(mid, *err), 200
    else:
        return error(mid, -32601, f"Method not found: {method}"), 200
    return {"jsonrpc": "2.0", "id": mid, "result": res}, 200


def handle(raw, request, public=False):
    try:
        msg = json.loads(raw or b"")
    except ValueError:
        return JSONResponse(error(None, -32700, "Parse error"))
    if isinstance(msg, list) and not msg:
        return JSONResponse(error(None, -32600, "Invalid Request"))
    if isinstance(msg, list) and len(msg) > MAX_BATCH:
        return JSONResponse(error(None, -32600, f"Batches are limited to {MAX_BATCH} requests"))
    with core.connect() as c:
        if isinstance(msg, list):
            out_ = [r for r, _ in (one(m, request, c, public, batched=True) for m in msg) if r is not None]
            status = 200
        else:
            out_, status = one(msg, request, c, public)
    return JSONResponse(out_, status_code=status) if out_ else Response(status_code=202)


def refuse(status, message):
    return JSONResponse({**error(None, -32600, message), "detail": message}, status_code=status)


@router.post("/mcp")
async def mcp(request: Request):
    return await serve(request, False)


@router.post("/mcp/public")
async def mcp_public(request: Request):
    return await serve(request, True)


async def serve(request, public):
    origin = request.headers.get("origin")
    if origin and origin not in ORIGINS and not (public and origin in PUBLIC_ORIGINS):  # DNS rebinding / CSRF from other sites
        return refuse(403, "Origin not allowed")
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
        return refuse(415, "Send JSON-RPC with Content-Type: application/json")
    if (request.headers.get("content-length") or "0").isdigit() and int(request.headers.get("content-length") or 0) > MAX_BODY:
        return refuse(413, "Request body too large")
    raw = bytearray()
    async for chunk in request.stream():
        raw += chunk
        if len(raw) > MAX_BODY:
            return refuse(413, "Request body too large")
    return await run_in_threadpool(handle, bytes(raw), request, public)


DESCRIPTION = "Finds personal-data leaks in Supabase/Lovable apps: free RLS and headers checks, proven fixes."  # = server.json
log = logging.getLogger("patchlabs.mcp")


def server_card():
    """MCP Server Card (SEP-2127, final 6 Oct 2026): the same facts as the registry's server.json, at <endpoint>/server-card."""
    protos = list(SUPPORTED)
    return {"$schema": "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
            "name": "dev.patchlabs/patchlabs", "title": "PatchLabs", "description": DESCRIPTION, "version": VERSION,
            "websiteUrl": "https://patchlabs.dev/docs/mcp",
            "repository": {"url": "https://github.com/manra399/patchlabs", "source": "github"},
            "icons": SERVER_INFO["icons"],
            "remotes": [
                {"type": "streamable-http", "url": "https://api.patchlabs.dev/mcp", "supportedProtocolVersions": protos,
                 "headers": [{"name": "X-API-Key", "description": "Optional PatchLabs API key (pl_live_...) for the app tools. "
                              "The free rls_check and headers_check tools work without one.", "isRequired": False, "isSecret": True}]},
                {"type": "streamable-http", "url": "https://api.patchlabs.dev/mcp/public", "supportedProtocolVersions": protos}]}


@router.get("/mcp/server-card")
@router.get("/mcp/public/server-card")
def mcp_server_card():
    return JSONResponse(server_card(), headers={"Access-Control-Allow-Origin": "*", "Cache-Control": "public, max-age=3600"})


@router.get("/mcp")
@router.delete("/mcp")
@router.get("/mcp/public")
@router.delete("/mcp/public")
def mcp_no_stream():
    return JSONResponse({"detail": "This MCP server is stateless: POST JSON-RPC requests to /mcp."}, status_code=405, headers={"Allow": "POST"})
