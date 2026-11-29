# AI-Built App Security Check

Check any website for the security mistakes AI app builders make most often: missing HTTPS and security headers,
weak cookies, and **secret keys shipped in the JavaScript every visitor downloads** (Supabase `service_role`, Stripe,
OpenAI, Anthropic, AWS, GitHub, SendGrid, Resend, Twilio, private keys, and Gemini API keys in code that calls Gemini
from the browser).

Made by [PatchLabs](https://patchlabs.dev) for apps built with **Lovable, Bolt, Replit, Cursor, v0 and Supabase**. It
runs the same checks as the free PatchLabs [headers check](https://patchlabs.dev/tools/headers-check), across as many
sites as you like, with the output as a dataset you can export or call from an API or MCP client.

## What it checks

| Check | What fails | Severity |
|---|---|---|
| Leaked secret keys | A secret key appears in the home page or any same-site script (values are masked in the output) | critical / high |
| Gemini key in the browser | A Google API key sits in a file that calls the Gemini API directly (a Google key alone, as Firebase and Maps pages ship, is not flagged; nor is Firebase AI Logic) | critical |
| HTTPS | `http://` doesn't redirect to `https://` | medium |
| Certificate | Invalid, expired, or expiring within 21 days | high / medium |
| HSTS | No `Strict-Transport-Security`, or max-age under 180 days | low |
| Content-Security-Policy | None set | medium |
| Framing | No `frame-ancestors` or `X-Frame-Options` | low |
| `X-Content-Type-Options` | Missing or not `nosniff` | low |
| Cookies | Missing `Secure`, or a session cookie without `HttpOnly` | medium |
| Mixed content | Scripts or styles over plain HTTP | medium |
| Version leaks | `Server` or `X-Powered-By` reveal software versions | info |
| Referrer-Policy | None set | info |

Each site gets a grade from A to F. Any critical leaked key makes the grade F. The anon (public) Supabase key is
**not** reported as a leak, because it is meant to be public; the output notes when a site talks to Supabase from the
browser, since whether its data leaks then depends on RLS policies a page load can't see.

## Input

```json
{
  "startUrls": [{ "url": "https://myapp.lovable.app" }, { "url": "https://client-site.com" }],
  "maxConcurrency": 5
}
```

Each entry must be an object with a `url` key. A plain list of strings (`["https://myapp.lovable.app"]`), which AI
agents calling through MCP often send, is refused by Apify before the run starts with "do not contain valid URLs".
Only check sites you own or have permission to test.

## Output

One dataset item per site:

```json
{
  "url": "https://myapp.lovable.app",
  "ok": true,
  "summary": "Grade F: 1 leaked secret key found in the page and 6 same-site scripts.",
  "keys_scan_complete": true,
  "grade": "F",
  "headers_grade": "C",
  "headers_score": 65,
  "secrets_found": 1,
  "secrets": [{
    "id": "PL-010",
    "severity": "critical",
    "title": "Supabase service_role key in code every visitor downloads",
    "object": "https://myapp.lovable.app/assets/index-4f2a.js",
    "evidence": { "starts_with": "eyJhbGci…", "length": 219 },
    "fix": "This key skips every RLS policy. Rotate it in Supabase (Settings > API) now and move the code that needs it to a server or edge function."
  }],
  "findings": [{ "id": "PL-030", "severity": "medium", "title": "No Content-Security-Policy", "fix": "..." }],
  "passed": [{ "id": "PL-027", "title": "HTTPS is forced" }],
  "supabase": { "projects": ["abcdefghijklmnopqrst"], "anon_key_in_page": true, "note": "..." },
  "scripts_read": 6,
  "checked_at": "2026-11-19T23:00:00+00:00"
}
```

Secret values are never stored: only the type, the file, the first characters and the length.

**Reading results (for agents and scripts).** Check `ok` before anything else: `ok: false` means the site was not
checked at all (the `error` and `summary` fields say why), so it is not a pass. `keys_scan_complete: false` means one or
more of the site's scripts could not be read, so "no leaked keys" is partial. `summary` is one sentence you can quote
as-is. If no site in a run could be checked, the run ends as FAILED rather than SUCCEEDED, and the status message
counts only sites that really loaded (for example "Done: 3 of 4 sites checked; 1 could not be checked").

## Call it as an API (Server Actor)

Agents and scripts can check one site per HTTP request and get the result straight back, with no run to start or
dataset to read. Send your Apify API token as a Bearer token to this Actor's server URL (shown on its **Server** tab):

```bash
curl -H "Authorization: Bearer $APIFY_TOKEN" "<server URL>/check?url=https://myapp.lovable.app"
curl -H "Authorization: Bearer $APIFY_TOKEN" -X POST -d '{"url": "https://myapp.lovable.app"}' "<server URL>/check"
```

The response is the same JSON as one dataset item above. You pay one `site-checked` event only when the site loaded;
a refused or unreachable address returns HTTP 422 with an `error` and costs nothing.

## What it does not do

It is passive. Per site it makes one plain `http://` request, one `https://` load of the home page and fetches the
same-site scripts that page loads (up to 20). It does not submit forms, sign in, crawl other pages, or try any key it
finds. It refuses private and local addresses.

## Use cases

- **Agencies and freelancers**: check every client site you've shipped in one run, and show the client the report.
- **Before launch**: run it on your Lovable or Bolt app before you share the link.
- **Monitoring**: schedule it daily on your sites and get alerted when a deploy drops a header or ships a key.
- **From AI agents**: call it over Apify's API or MCP server from Claude, Cursor or any MCP client.

## Found something?

The [PatchLabs guides](https://patchlabs.dev/learn) explain each finding and how to fix it on Lovable, Supabase
and Bolt. To check what the page can't show, such as Row Level Security, storage buckets and
functions, run the free [RLS check](https://patchlabs.dev/check) on your app's repository.

Source: [github.com/manra399/patchlabs](https://github.com/manra399/patchlabs/tree/main/actor)
