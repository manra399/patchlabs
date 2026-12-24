#!/usr/bin/env python3
"""Run the SQL printed in the guides (site/pages/learn, plus the finding pages listed in cases.py) on a real Supabase Postgres and check who can read and write what.

  python3 tools/tests-guides/run_guides.py                 all guides (about 10 s once the image is pulled)
  python3 tools/tests-guides/run_guides.py multi-tenant    only cases whose name contains the text
  python3 tools/tests-guides/run_guides.py --uncovered     SQL blocks that no case runs

SQL is read from the pages, so editing a page changes what is tested. Each case gets its own database,
cloned from one prepared template, inside one throwaway container that is removed at the end.
auth.uid()/jwt() and the storage tables are stand-ins copied from Supabase's definitions: no PostgREST,
Realtime or Storage server runs here, so HTTP status codes in the guides are not checked.
"""
import concurrent.futures as cf, glob, html, os, re, subprocess, sys, time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
IMAGE = "supabase/postgres:17.12.0.013"
NAME = f"guides-sql-{os.getpid()}"
WORKERS = 4
A, B, S = (f"{d * 8}-{d * 4}-{d * 4}-{d * 4}-{d * 12}" for d in "129")   # alice, bob, stranger

TEMPLATE = f"""
create extension if not exists vector with schema extensions;
create or replace function auth.jwt() returns jsonb language sql stable as $$
  select coalesce(nullif(current_setting('request.jwt.claim', true), ''),
                  nullif(current_setting('request.jwt.claims', true), ''))::jsonb $$;
create or replace function auth.uid() returns uuid language sql stable as $$
  select coalesce(nullif(current_setting('request.jwt.claim.sub', true), ''),
                  nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub')::uuid $$;
create or replace function auth.role() returns text language sql stable as $$
  select coalesce(nullif(current_setting('request.jwt.claim.role', true), ''),
                  nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'role') $$;
grant usage on schema auth to anon, authenticated, service_role, postgres;
grant execute on all functions in schema auth to public;
grant all on auth.users to postgres with grant option;
grant supabase_auth_admin to postgres;
create schema if not exists storage;
grant all on schema storage to postgres with grant option;
grant usage on schema storage to anon, authenticated, service_role;
create table storage.buckets (id text primary key, name text not null, public boolean default false,
  file_size_limit bigint, allowed_mime_types text[]);
create table storage.objects (id uuid primary key default gen_random_uuid(), bucket_id text references storage.buckets(id),
  name text, owner uuid, metadata jsonb, created_at timestamptz default now(), unique (bucket_id, name));
create function storage.foldername(name text) returns text[] language sql immutable as $$
  select (string_to_array(name, '/'))[1:array_length(string_to_array(name, '/'), 1) - 1] $$;
alter table storage.buckets enable row level security;
alter table storage.objects enable row level security;
alter table storage.buckets owner to postgres; alter table storage.objects owner to postgres;
grant all on storage.buckets, storage.objects to anon, authenticated, service_role;
insert into auth.users (id, email) values ('{A}','alice@example.com'), ('{B}','bob@example.com'), ('{S}','stranger@example.com');
"""


def blocks(guide):
    t = open(f"{ROOT}/site/pages/{guide if '/' in guide else 'learn/' + guide}.html").read()
    return [html.unescape(re.sub(r"<[^>]+>", "", b)).strip() for b in re.findall(r"<pre[^>]*>(.*?)</pre>", t, re.S)]


SQL_START = re.compile(r"^\s*(--[^\n]*\n\s*)*(create|alter|drop|select|with|grant|revoke|insert|update|begin|delete)\b", re.I)
USED, ANCHOR_ERRORS = set(), []


class Case:
    def __init__(self, guide, label=""):
        self.guide, self.name, self.steps = guide, f"{guide}{' / ' + label if label else ''}", []

    def sql(self, text):                       # fixture; must not fail
        self.steps.append(("sql", text, None)); return self

    def page(self, anchor, sub=(), error=None):    # the block on the page containing `anchor`
        hit = [b for b in blocks(self.guide) if anchor in b and SQL_START.match(b)]
        if len(hit) != 1:
            ANCHOR_ERRORS.append(f"{self.name}: {len(hit)} SQL blocks contain {anchor!r}"); return self
        USED.add((self.guide, hit[0]))
        text = hit[0]
        for old, new in sub:
            if old not in text: raise SystemExit(f"{self.name}: {old!r} not in block")
            text = text.replace(old, new)
        self.steps.append(("page", text, error)); return self

    def want(self, who, query, expected, keep=False):
        """who: anon, alice, bob, stranger, admin, or 'postgres'. expected: rows as text, or an SQLSTATE like !42501."""
        role, claims = "authenticated", None
        if who in ("anon", "service_role"): role, claims = who, f'{{"role":"{who}"}}'
        elif who == "postgres": role = None
        elif who == "auth_admin": role = "supabase_auth_admin"
        elif who == "admin": claims = f'{{"sub":"{S}","role":"authenticated","app_metadata":{{"role":"admin"}}}}'
        else: claims = f'{{"sub":"{dict(alice=A, bob=B, stranger=S)[who]}","role":"authenticated"}}'
        pre = (f"set local role {role}; " if role else "") + (f"set local request.jwt.claims = '{claims}'; " if claims else "")
        self.steps.append(("want", f"begin;\n{pre}\n{query};\n{'commit' if keep else 'rollback'};", (who, query, str(expected)))); return self

    def run(self, i):
        db, out = f"g{i}", []
        psql("template1", f"create database {db} template guides_template owner postgres;", user="supabase_admin")
        script = ["\\set VERBOSITY verbose", "\\set ON_ERROR_STOP off", "\\pset footer off"]
        for n, (_, text, _) in enumerate(self.steps):
            script += [f"\\warn @@{n}", text if text.rstrip().endswith(";") or text.rstrip().split("\n")[-1].startswith("--") or ";" in text.rstrip().split("\n")[-1] else text + ";"]
        raw = psql(db, "\n".join(script) + "\n\\warn @@end\n")
        parts = {int(m[0]): m[1].strip() for m in re.findall(r"@@(\d+)\n(.*?)(?=@@(?:\d+|end)\n)", raw, re.S)}
        for n, (kind, text, exp) in enumerate(self.steps):
            got = parts.get(n)
            if got is None: out.append(f"no output for step {n} (script broke)\n{raw[-600:]}"); break
            err = re.search(r"ERROR:  (\w{5}): (.*)", got)
            code = "!" + err[1] if err else None
            if kind == "want":
                who, q, want = exp
                rows = [l for l in got.splitlines() if l not in ("BEGIN", "SET", "ROLLBACK", "COMMIT") and not re.match(r"(NOTICE|LOCATION|WARNING)", l)]
                shown = code or "\n".join(rows)
                if shown != want: out.append(f"{who}: {q}\n      wanted {want!r}, got {shown!r} {err[2] if err else ''}")
            elif code != (("!" + exp) if exp else None):
                out.append(f"{kind} block: wanted {exp or 'no error'}, got {code} {err[2] if err else ''}\n      {text[:160]!r}")
        psql("template1", f"drop database {db};", user="supabase_admin")
        return out


def psql(db, script, user="postgres"):
    r = subprocess.run(["docker", "exec", "-i", "-e", "PGPASSWORD=postgres", NAME, "sh", "-c",
                        f"exec psql -h 127.0.0.1 -XqAt -U {user} -d {db} 2>&1"],   # one pipe, so errors stay in order
                       input=script, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=90)
    return r.stdout


def start():
    subprocess.run(["docker", "run", "-d", "--rm", "--name", NAME, "--memory", "1g", "-e", "POSTGRES_PASSWORD=postgres", IMAGE],
                   check=True, stdout=subprocess.DEVNULL)
    for _ in range(120):          # -h 127.0.0.1 only answers after the init scripts have finished
        if psql("postgres", "select 'up'", user="supabase_admin").strip() == "up": break
        time.sleep(0.5)
    else: raise SystemExit("Postgres did not start")
    # pg_cron and pg_net keep sessions open on "postgres"; shut them out so it can be cloned
    out = psql("template1", "alter database postgres allow_connections false;\nselect pg_terminate_backend(pid) from pg_stat_activity where datname = 'postgres';\n"
               "select pg_sleep(0.5);\ncreate database guides_template template postgres;", user="supabase_admin")
    out += psql("guides_template", TEMPLATE, user="supabase_admin")
    if "ERROR" in out: raise SystemExit("template: " + out)




def main():
    from cases import CASES
    if ANCHOR_ERRORS: raise SystemExit("\n".join(ANCHOR_ERRORS))
    args = sys.argv[1:]
    if "--uncovered" in args:
        n = 0
        for f in sorted(glob.glob(f"{ROOT}/site/pages/learn/*.html")):
            g = os.path.basename(f)[:-5]
            for b in blocks(g):
                if SQL_START.match(b) and (g, b) not in USED:
                    n += 1; print(f"{g}: {b[:110]!r}")
        print(n, "blocks not run"); return
    todo = [c for c in CASES if not args or any(a in c.name for a in args)]
    t0, bad = time.time(), 0
    try:
        start()
        with cf.ThreadPoolExecutor(WORKERS) as ex:
            for c, res in zip(todo, ex.map(lambda p: p[1].run(p[0]), enumerate(todo))):
                bad += bool(res)
                print(("FAIL " if res else "ok   ") + c.name + "".join(f"\n    - {r}" for r in res))
    finally:
        subprocess.run(["docker", "rm", "-f", NAME], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    checks = sum(s[0] == "want" for c in todo for s in c.steps)
    print(f"{len(todo) - bad}/{len(todo)} cases passed, {checks} access checks, {time.time() - t0:.0f} s")
    sys.exit(bool(bad))


if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    sys.modules["run_guides"] = sys.modules["__main__"]
    main()
