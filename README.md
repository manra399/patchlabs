# PatchLabs

Leak checks and tested fixes for AI-built apps: https://patchlabs.dev

| Part | Where | Runs on |
|---|---|---|
| `docs/` | Website: landing page, check status and report page, privacy | GitHub Pages (patchlabs.dev) |
| `api/` | FastAPI: checks, accounts, workspaces, monitored apps, receipts, free RLS tool, MCP (see API below) | Azure Container Apps (api.patchlabs.dev) |
| `db/schema.sql` | Postgres schema, idempotent and additive; applied by the API on start | Azure Database for PostgreSQL, database `patchlabs` |
| `worker/` | Takes verified checks, runs the lab pipeline (Docker + Claude Code), posts reports; deletes run folders older than 30 days | Manraj's Mac, kept alive by launchd |

## Install the MCP server
PatchLabs runs a remote MCP server (Streamable HTTP). Public, no account, no API key, no OAuth:

```
https://api.patchlabs.dev/mcp/public
```

It serves the five open tools: `rls_check` (static Supabase RLS check of a public repo's migrations), `vite_check` (Vite dev server
CVE-2026-140097), `headers_check` (HTTPS,
certificate, security headers and cookies of a public site), `start_check` and `get_check` (request and read the full lab check;
nothing runs until the repo owner commits a one-line verification file). `https://api.patchlabs.dev/mcp` serves those plus
`list_apps`, `list_checks` and `run_check`, which need a workspace API key in the `X-API-Key` header. Full guide:
https://patchlabs.dev/docs/mcp

The server also ships a skill, `check-app-for-leaks` (`api/skills/`), for clients that support Skills over MCP.

- **Claude** (web, desktop, mobile): Settings → Connectors → Add custom connector. Name it PatchLabs, paste
  `https://api.patchlabs.dev/mcp/public`, leave the OAuth fields empty.
- **ChatGPT**: chatgpt.com/plugins → + → Add custom MCP server (older accounts: Settings → Apps with developer mode on). Paste
  `https://api.patchlabs.dev/mcp/public`, choose no authentication, and check the five tools appear.
- **Claude Code**: `claude mcp add --transport http patchlabs https://api.patchlabs.dev/mcp/public`
  (with a key: use `https://api.patchlabs.dev/mcp` and add `--header "X-API-Key: pl_live_..."`), or install the
  [PatchLabs plugin](https://patchlabs.dev/docs/claude-plugin).
- **Codex**: `codex mcp add patchlabs --url https://api.patchlabs.dev/mcp/public`, or in `~/.codex/config.toml`:
  ```toml
  [mcp_servers.patchlabs]
  url = "https://api.patchlabs.dev/mcp/public"
  ```
- **Cursor**: `.cursor/mcp.json` (or `~/.cursor/mcp.json`):
  ```json
  { "mcpServers": { "patchlabs": { "url": "https://api.patchlabs.dev/mcp/public" } } }
  ```
- **VS Code**: `.vscode/mcp.json`:
  ```json
  { "servers": { "patchlabs": { "type": "http", "url": "https://api.patchlabs.dev/mcp/public" } } }
  ```
- **Any other client**: give it the URL above as a remote Streamable HTTP server. For the key tools use
  `https://api.patchlabs.dev/mcp` with an `X-API-Key: pl_live_...` header; never commit a file containing the key.

Try: "Run a PatchLabs RLS check on github.com/manra399/patchlabs-demo-app and explain each finding." Listed in the official MCP
registry as `dev.patchlabs/patchlabs` (`server.json`).

## Flow
1. Visitor enters a GitHub repo and email on patchlabs.dev → `POST /checks`.
2. They prove the repo is theirs by committing `patchlabs-verify.txt` with a one-time code → `POST /checks/{id}/verify`.
3. The worker claims the check (`POST /worker/claim`), rebuilds the database from the repo's migrations in a lab, finds personal data the wrong people can read, has the fix agent write a fix (Haiku first, escalating to Sonnet then Opus only if the lab proof fails), and posts the report (`POST /worker/checks/{id}/result`).
4. The check page shows the report, the proof table and the fix, and offers the fix as a download. An email goes out at each step once SMTP is configured.

## API
Contract: `SPEC.md`. JSON everywhere; errors are `{"detail": "..."}`. Signed-in calls send `Authorization: Bearer <session>`,
CI calls send `X-API-Key: pl_live_...`, worker and admin calls send their bearer tokens.

| Module | Endpoints |
|---|---|
| `app.py` | `GET /health`, `POST /checks`, `GET /checks/{id}`, `POST /checks/{id}/verify`, `POST /worker/heartbeat\|claim` (claim also runs the scheduler), `POST /worker/checks/{id}/result`, `GET /admin/checks` |
| `accounts.py` | `POST /workspaces/{wid}/webhook/rotate-secret`, `POST /auth/start\|finish\|logout`, `POST /invites/accept`, `GET\|PATCH\|DELETE /me`, `GET /me/export`, `GET /me/checks`, `GET\|PATCH /workspaces/{wid}`, `POST /workspaces/{wid}/webhook/test`, `POST /workspaces/{wid}/invites`, `DELETE /workspaces/{wid}/invites/{id}`, `PATCH\|DELETE /workspaces/{wid}/members/{uid}`, `GET\|POST /workspaces/{wid}/api-keys`, `DELETE /workspaces/{wid}/api-keys/{kid}`, `POST /workspaces/{wid}/upgrade-request`, `GET /admin/workspaces`, `PATCH /admin/workspaces/{wid}`, `GET /admin/upgrade-requests` |
| `monitor.py` | `GET\|POST /workspaces/{wid}/apps`, `GET\|PATCH\|DELETE /apps/{aid}`, `POST /apps/{aid}/verify`, `POST /apps/{aid}/checks`, `GET /badge/{aid}.svg`, `GET /public/apps/{aid}`, `GET /stats`, `POST /v1/apps/{aid}/checks`, `GET /v1/checks/{cid}` |
| `receipts.py` | `POST /checks/{id}/decision`, `POST /checks/{id}/answers`, `GET /checks/{id}/decisions` (members), `GET /receipts/{id}`, `GET /.well-known/patchlabs-receipt-key` |
| `rls.py` | `POST /tools/rls-check` |
| `mcp_server.py` | `POST /mcp` (tools: `rls_check`, `headers_check`, `vite_check`, `start_check`, `get_check`, `list_apps`, `list_checks`, `run_check`), `POST /mcp/public` (the five open tools); MCP `2026-07-28` plus the `2025-11-25`..`2024-11-05` handshake versions |

Env: `DATABASE_URL`, `WORKER_TOKEN`, `ADMIN_TOKEN`, `SITE_URL`, `CORS_ORIGINS`, `SMTP_*`, `RECEIPT_PRIVATE_KEY` (required: base64
of a 32-byte Ed25519 seed, `python3 -c "import os,base64;print(base64.b64encode(os.urandom(32)).decode())"`; the API refuses to
start without it unless `PATCHLABS_DEV=1`), optional `GITHUB_TOKEN`, `FOUNDER_EMAIL`, `OPENAI_APPS_CHALLENGE` (OpenAI app-directory
domain token, served as plain text at `GET /.well-known/openai-apps-challenge`; unset → 404). Test hooks: `EMAIL_OUTBOX`, `GITHUB_API`,
`RAW_GITHUB`. Security rules (rate limits, verification, masking): see "Security rules" in `SPEC.md`.

Webhooks are signed: `X-PatchLabs-Signature: v1=<hex HMAC-SHA256 of "<timestamp>.<raw body>">` with the workspace's
`whsec_` secret and `X-PatchLabs-Timestamp`; verification snippet at https://patchlabs.dev/docs/webhooks#security.

Verify a receipt (signed bytes are the receipt as JSON with sorted keys and `(",", ":")` separators):
```python
import base64, json, urllib.request
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
API, CHECK = "https://api.patchlabs.dev", "<check id>"
r = json.load(urllib.request.urlopen(f"{API}/receipts/{CHECK}"))
k = json.load(urllib.request.urlopen(f"{API}/.well-known/patchlabs-receipt-key"))
assert r["key_id"] == k["key_id"], "signed with a different key"
msg = json.dumps(r["receipt"], sort_keys=True, separators=(",", ":")).encode()
pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(k["public_key"]))
pub.verify(base64.b64decode(r["signature"]), msg)  # raises InvalidSignature if anything was changed
print("receipt is genuine:", r["receipt"]["status"], r["receipt"]["tables_leaking"])
```

Tests: `tools/test-api.sh` runs the whole suite in Docker (throwaway postgres:17 + python:3.13-slim) and cleans up after
itself; extra arguments go to pytest, e.g. `tools/test-api.sh -k webhook -x`.

Guide SQL: `python3 tools/tests-guides/run_guides.py` (about 10 s) runs the SQL printed in the guides on Supabase's Postgres image and
checks what a visitor, a stranger and the owner can read and write. Run it after editing SQL on a page; `--uncovered` lists blocks no case runs.

## Deploy the API
```bash
TAG=$(date +%Y%m%d%H%M)
az acr build -r sponsorjobsregistry -t patchlabs-api:$TAG -f api/Dockerfile .
az containerapp update -g ics-rg -n patchlabs-api --image sponsorjobsregistry.azurecr.io/patchlabs-api:$TAG
```
Before the first v2 deploy, set `RECEIPT_PRIVATE_KEY` as a secret on the container app: without it the new image won't start.
