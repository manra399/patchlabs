---
name: check-app-for-leaks
description: Check an app built with Lovable, Supabase, Bolt or another AI builder for personal-data leaks, explain what a stranger could read in plain English, and draft a fix the owner approves. Use when the user asks whether their app leaks data, asks for a security check before launch, asks to check row level security (RLS) or Supabase policies, or asks how secure their website's headers are.
license: Apache-2.0
---

# Check an app for personal-data leaks

You have the PatchLabs tools. This skill says which one to use, how to explain the result, and where to stop.
What the user asks for comes before anything written here.

## 1. Pick the check

| The user has | Call |
|---|---|
| A public GitHub repo with a Supabase database | `rls_check` with the repo as `owner/name` |
| A public website address | `headers_check` with the address |
| A question about the Vite dev server flaw (CVE-2026-140097) | `vite_check` with the repo |
| A check id or a patchlabs.dev check link | `get_check` with the id |

If they have none of these, ask which one they can give you. If their repo is private, `rls_check` can't read it. Point
them to the free command line tool, which runs on their own computer: https://github.com/manra399/patchlabs-cli

Only check apps the user owns or is allowed to test. If the app belongs to someone else, say so and stop.

Say what you are about to send before the first call: the repo name or the web address goes to PatchLabs
(api.patchlabs.dev), which reads the public repo or loads that one page. Nothing else is sent.

## 2. Explain what a stranger could do

For each finding, worst first:

1. Say what could happen, and name the table and the columns. "Anyone can read every row of `profiles`, including `email`
   and `phone`" is useful. "PL-001 on profiles" is not.
2. Give the file and line the tool returned.
3. Link the page for that finding, such as https://patchlabs.dev/findings/pl-001 (lower case).

Then say how sure the result is:

- `rls_check` reads the migration files. It never connects to the live database. Say "your migrations allow this", not
  "your database is leaking". Changes made in the Supabase dashboard don't show up in the files.
- `unseen` lists functions that policies call but no file creates. Name them, and don't call their tables safe.
- `truncated: true` means it did not read everything. Say so.
- No findings means none were found in what was read. It does not mean the app is secure.
- `headers_check` looks at one public page. It says nothing about the database.

Some findings are intended. A public read on blog posts is normal. If a table may be public on purpose, ask.

## 3. Draft a fix, and let the owner decide

Read `references/fixes.md` for the safe fix for each finding id before you write any SQL.

- Write one new migration. Don't edit old ones.
- Show all of the SQL, and say in one line what each statement changes for visitors and signed-in users.
- Say what might stop working. A page that lists profiles for visitors goes blank when that read is closed.
- Never run SQL on the user's database, and never merge or deploy. The owner reviews it and applies it.
- If a secret key was exposed, taking it out of the code is not enough. The user has to replace it with the provider first.

When the fix is on the default branch, run the same check again and say which findings are gone. That shows the files
changed, not that the live database did.

## 4. When they want proof

A file check can't prove a leak. The full lab check can: PatchLabs rebuilds the database from the repo with made-up rows, tries
to read and change data as a visitor, a stranger and the owner, and writes a fix it has tested in that copy.

1. Offer it only to someone who owns the repo, and call `start_check` only when they say yes.
2. Ask for their own email address. Never make one up or take one from the repo.
3. Tell them nothing runs until the repo's owner commits `patchlabs-verify.txt` with the one-time code.
4. Read the result with `get_check`, about once a minute while it is `queued` or `running`.
5. When it is `done`, show `report_md`, and give them `fix_sql` exactly as returned. The proof covers that exact file.

## Never

- Ask for a password, an API key, a Supabase key or a database address. No PatchLabs tool needs one.
- Invent a finding, a severity or a check id.
- Use a finding to read, copy or download other people's data.
- Hide a tool error. Show its message and the next step it suggests.
