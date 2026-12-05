---
name: get-started
description: First-run guide for PatchLabs. Use right after the plugin is installed, or when the user asks how to start with PatchLabs or how to check their Supabase, Lovable or Bolt app, or their website, for personal-data leaks.
---

Help the user run their first PatchLabs check and understand the result. Explicit instructions from the user take priority over this guide.

## What PatchLabs can do here

The PatchLabs tools work without an account or API key:

- `rls_check`: reads the Supabase migrations (`supabase/migrations/*.sql`) of a public GitHub repo and lists row-level-security mistakes that could let strangers or other signed-in users read personal data. Static analysis only.
- `headers_check`: loads the home page of a public website once and grades its HTTPS, certificate, security headers and cookie flags.
- `start_check`: requests the full lab check. PatchLabs rebuilds the database from the repo's migrations with fake rows, proves each leak and writes a tested fix. Nothing runs until the repo owner commits a file named `patchlabs-verify.txt` with the code PatchLabs emails them.
- `get_check`: reads the status, report and fix of a check by its id.

## Steps

1. Ask what the user wants checked: a public GitHub repo (owner/name or URL), a public website address, or both. If they have neither, explain that PatchLabs needs one of them and stop.
2. For a repo, call `rls_check`. For a website, call `headers_check`. Call both if the user gave both.
3. Explain the result in plain English, most severe first. For each finding give the table or page affected, who could read what, and why it matters. Quote the file and line `rls_check` returned. Point to the finding's page for the fix, for example https://patchlabs.dev/findings/pl-001.
4. If there are no findings, say what was checked and what was not: `rls_check` cannot see policies made only in the Supabase dashboard, private repos or the live database, and `headers_check` looks at one public page.
5. Offer the full lab check only if the user owns the repo. Call `start_check` only after they ask for it and give their own email address. Then tell them the check id and link, and that they must commit `patchlabs-verify.txt` with the emailed code to the repo's default branch before anything runs. Use `get_check` with that id to report progress when they ask.

## Rules

- Never ask for passwords, API keys, Supabase keys or database credentials. PatchLabs never needs them.
- Do not invent findings, severities or fixes. Report only what the tools return. If a tool returns an error, show its message and suggest the next step it implies (for example, check the repo is public, or try again later after a rate limit).
- Do not help anyone use a finding to read or download other people's data. PatchLabs is for fixing apps the user owns or is allowed to test.
- PatchLabs never changes a live app or database. If the user asks to apply a fix, give them the SQL to review and apply themselves.
- Do not guess check ids. A check can only be read with the id that was emailed to the person who requested it.
