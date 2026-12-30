# Installing the PatchLabs MCP server

PatchLabs is a remote MCP server. There is nothing to download, build or run locally, and no account or API key is needed for the open tools.

## Cline

Add this to `cline_mcp_settings.json` (Cline > MCP Servers > Configure):

```json
{
  "mcpServers": {
    "patchlabs": {
      "type": "streamableHttp",
      "url": "https://api.patchlabs.dev/mcp/public",
      "disabled": false,
      "autoApprove": ["rls_check", "headers_check", "get_check"]
    }
  }
}
```

`https://api.patchlabs.dev/mcp/public` serves five tools with no sign-in:

| Tool | Arguments | What it does |
|---|---|---|
| `rls_check` | `repo` (owner/name or GitHub URL of a public repo) | Static check of the repo's `supabase/migrations` (root, else the shallowest one up to 3 folders deep, else declarative schemas in `supabase/schemas`) for row-level-security mistakes, each with the SQL fix. Read-only. |
| `headers_check` | `url` | One load of a public site's home page: HTTPS, TLS certificate, security headers, cookie flags. Read-only. |
| `vite_check` | `repo` | Whether a public repo's Vite dev server is open to CVE-2026-140097. Read-only. |
| `start_check` | `repo`, `email` | Requests the full lab check. It runs only after the repo owner commits a one-line verification file. |
| `get_check` | `check_id` | Status, report and tested fix for a check. Read-only. |

Optional: to use `list_apps`, `list_checks` and `run_check` on a PatchLabs workspace, use `https://api.patchlabs.dev/mcp` instead and add a header `"headers": { "X-API-Key": "pl_live_..." }`. Ask the user for the key; never invent one.

## Test it

Ask: "Run a PatchLabs RLS check on manra399/patchlabs-demo-app". It should return findings for a deliberately leaky demo app.

Docs for every client (Claude, ChatGPT, Claude Code, Codex, Cursor, VS Code, Windsurf): https://patchlabs.dev/docs/mcp
