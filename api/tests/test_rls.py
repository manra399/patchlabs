"""Free static RLS check: the analyzer's rules, and the endpoint (GitHub fetch, limits, cache, rate limit)."""
import agentview
import rls
from helpers import STATE, add_repo

LEAKY = """
-- profiles hold personal data
create table public.profiles (
  id uuid primary key references auth.users,
  full_name text,
  email text not null,
  "Phone_Number" text,
  constraint email_unique unique (email)
);
alter table public.profiles enable row level security;
create policy "Public profiles are viewable by everyone." on profiles
  for select using (true);
create policy "Users can update own profile." on profiles for update to authenticated using (auth.uid() = id);

create table orders (id bigint, user_id uuid, total numeric);
alter table orders enable row level security;
create policy "signed in read" on orders for select to authenticated using (true);
create policy "anyone insert" on public.orders for insert to anon with check (true);

create table products (id int, name text);
alter table products enable row level security;
create policy "read products" on products for select to anon using (true);

create table audit_log (id int, ip_address text);

create table locked (id int);
alter table only public.locked enable row level security;

create table own_rows (id int, user_id uuid, email text);
alter table own_rows enable row level security;
create policy "own" on own_rows for all using (auth.uid() = user_id) with check (auth.uid() = user_id);
"""

FUNCS = """
create or replace function public.get_all_emails() returns setof text
language sql security definer as $$ select email from profiles; $$;
create function public.safe() returns int language plpgsql security definer set search_path = '' as $fn$
begin
  -- a ; inside the body must not split the statement; nor should 'security definer' text here
  return 1;
end; $fn$;
grant execute on function public.safe() to anon;
create function public.invoker() returns int language sql as $$ select 1 $$;
insert into storage.buckets (id, name, public) values ('avatars', 'avatars', true), ('private', 'private', false);
update storage.buckets set public = true where id = 'docs';
/* create table ignored_in_comment (email text); */
"""


def ids(findings):
    return sorted((f["id"], f["table"]) for f in findings)


def test_analyzer_rules():
    tables, findings = rls.analyze([("supabase/migrations/001_init.sql", LEAKY)])
    t = {x["name"]: x for x in tables}
    assert set(t) == {"profiles", "orders", "products", "audit_log", "locked", "own_rows"}
    assert t["profiles"]["personal_columns"] == ["email", "phone_number"] and t["profiles"]["rls_enabled"] and t["profiles"]["policies"] == 2
    assert t["audit_log"]["rls_enabled"] is False
    got = ids(findings)
    assert ("PL-001", "profiles") in got  # anon (no TO = public) can read email/phone
    assert ("PL-002", "orders") in got  # any signed-in user reads every order
    assert ("PL-005", "orders") in got  # anon insert with check (true)
    assert ("PL-005", "products") in got  # public catalogue: always-true, low
    assert ("PL-004", "profiles") in got  # update policy without WITH CHECK
    assert ("PL-008", "audit_log") in got
    assert ("PL-003", "locked") in got
    assert not [f for f in findings if f["table"] == "own_rows"]
    sev = {(f["id"], f["table"]): f["severity"] for f in findings}
    assert sev[("PL-001", "profiles")] == "critical" and sev[("PL-005", "products")] == "low" and sev[("PL-005", "orders")] == "high"
    assert sev[("PL-008", "audit_log")] == "critical"  # ip_address looks personal
    f = next(f for f in findings if f["id"] == "PL-001")
    assert f["file"] == "supabase/migrations/001_init.sql" and f["line"] == 11 and f["snippet"].startswith('create policy "Public profiles')
    assert f["title"] == rls.TITLES["PL-001"]
    assert findings[0]["severity"] == "critical"  # most severe first


def test_analyzer_functions_buckets_and_comments():
    tables, findings = rls.analyze([("m.sql", FUNCS)])
    assert tables == []
    six = [f for f in findings if f["id"] == "PL-006"]
    assert len(six) == 2
    by = {f["detail"].split(":")[0]: f for f in six}
    assert by["Function get_all_emails"]["severity"] == "medium" and "search_path" in by["Function get_all_emails"]["detail"]
    # granted to anon but touches no table: medium since 10 Dec (high is kept for functions that change rows or return personal fields)
    assert by["Function safe"]["severity"] == "medium" and "anon" in by["Function safe"]["detail"]
    buckets = [f["detail"] for f in findings if f["id"] == "PL-007"]
    assert len(buckets) == 2 and any("avatars" in b for b in buckets) and any("docs" in b for b in buckets)


def test_analyzer_follows_migration_order():
    files = [("001.sql", "create table notes (id int, email text);"),
             ("002.sql", "alter table notes enable row level security;\ncreate policy p on notes for select using (true);"),
             ("003.sql", "drop policy p on notes;\ncreate policy p2 on notes for select using (auth.uid() = id);"),
             ("004.sql", "create table tmp (id int); drop table tmp;")]
    tables, findings = rls.analyze(files)
    assert [t["name"] for t in tables] == ["notes"] and findings == []


def test_statement_splitter_keeps_lines():
    sql = "select 1;\n\n-- c ; c\ncreate table a (x text default 'a;b');\n/* multi\nline */ select $$;$$;"
    assert list(rls.statements(sql)) == [(1, "select 1"), (4, "create table a (x text default 'a;b')"), (6, "select $$;$$")]


def setup_repo(files, repo="acme/shop"):
    add_repo(repo)
    STATE.migrations[repo.lower()] = files


def test_endpoint(client):
    setup_repo({"20240101_init.sql": LEAKY, "20240102_funcs.sql": FUNCS, "README.md": "x"})
    r = client.post("/tools/rls-check", json={"repo": "https://github.com/acme/shop"})
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["repo"] == "acme/shop" and d["files_scanned"] == 2 and d["commit"] == "a" * 40 and d["cached"] is False
    assert d["limits"] == "static analysis only; the full check proves it in the lab"
    assert {f["id"] for f in d["findings"]} == {f"PL-00{i}" for i in range(1, 9)}
    assert set(d["findings"][0]) >= {"id", "title", "table", "file", "line", "severity", "snippet"}
    assert any(c.startswith("/raw/acme/shop/" + "a" * 40 + "/supabase/migrations/") for c in STATE.calls)  # pinned to the commit


def test_endpoint_cache_per_commit(client):
    setup_repo({"001.sql": LEAKY})
    assert client.post("/tools/rls-check", json={"repo": "acme/shop"}).json()["cached"] is False
    STATE.calls.clear()
    assert client.post("/tools/rls-check", json={"repo": "acme/shop"}).json()["cached"] is True
    assert not [c for c in STATE.calls if c.startswith("/raw/")]
    STATE.shas["acme/shop"] = "b" * 40  # new commit: fresh scan
    d = client.post("/tools/rls-check", json={"repo": "acme/shop"}).json()
    assert d["cached"] is False and d["commit"] == "b" * 40


def test_cached_results_are_deleted_not_just_ignored(client):
    import core
    setup_repo({"001.sql": LEAKY})
    client.post("/tools/rls-check", json={"repo": "acme/shop"})
    with core.pool.connection() as c:
        core.cache_purge(c)
        assert c.execute("SELECT count(*) AS n FROM rls_cache").fetchone()["n"] == 1  # still fresh
        c.execute("UPDATE rls_cache SET created_at = now() - interval '11 minutes'")
        core.cache_purge(c)
        assert c.execute("SELECT count(*) AS n FROM rls_cache").fetchone()["n"] == 0


def test_endpoint_limits(client, monkeypatch):
    monkeypatch.setattr(rls, "MAX_FILES", 60)
    setup_repo({f"{i:03}.sql": f"create table t{i} (id int);" for i in range(70)})
    d = client.post("/tools/rls-check", json={"repo": "acme/shop"}).json()
    assert d["files_scanned"] == 60 and d["truncated"] is True and len(d["tables"]) == 60
    monkeypatch.setattr(rls, "MAX_BYTES", 100)
    setup_repo({"001.sql": "create table a (id int);" * 3, "002.sql": "create table b (id int);" * 3}, "acme/big")
    d = client.post("/tools/rls-check", json={"repo": "acme/big"}).json()
    assert d["files_scanned"] == 1 and d["truncated"] is True
    md = client.get("/tools/rls-check", params={"repo": "acme/big", "format": "md"}).text
    assert "Stopped early: only the first 1 migration files" in md and "No problems found by this check." not in md
    setup_repo({"001.sql": "create table a (id int);" * 30}, "acme/huge")
    d = client.post("/tools/rls-check", json={"repo": "acme/huge"}).json()
    assert d["files_scanned"] == 0 and d["truncated"] is True and "Nothing was checked" in d["note"] and "No supabase" not in d["note"]


def test_markdown_keeps_the_whole_view_fix(client):
    setup_repo({"001.sql": "create table profiles (id uuid primary key, user_id uuid, email text, phone text);\n"
                           "alter table profiles enable row level security;\ncreate view public_profiles as select id, email, phone from profiles;"},
               "acme/views")
    md = client.get("/tools/rls-check", params={"repo": "acme/views", "format": "md"}).text
    assert "revoke insert, update, delete on public.public_profiles from anon, authenticated" in md


def test_endpoint_no_migrations_and_errors(client):
    add_repo("acme/empty")
    d = client.post("/tools/rls-check", json={"repo": "acme/empty"}).json()
    assert d["files_scanned"] == 0 and d["findings"] == [] and "No supabase/migrations" in d["note"]
    assert client.post("/tools/rls-check", json={"repo": "acme/missing"}).status_code == 422
    assert client.post("/tools/rls-check", json={"repo": "not a repo"}).status_code == 422
    assert client.post("/tools/rls-check", json={}).status_code == 422


def test_endpoint_declarative_schemas_fallback(client):
    add_repo("acme/decl")
    STATE.trees["acme/decl"] = {"supabase/schemas/02_profiles.sql": LEAKY, "supabase/schemas/01_types.sql": "create type mood as enum ('a');",
                                "supabase/schemas/README.md": "x", "docs/supabase/old.sql": LEAKY}
    d = client.post("/tools/rls-check", json={"repo": "acme/decl"}).json()
    assert d["source"] == "supabase/schemas" and d["files_scanned"] == 2 and "declarative schema" in d["note"]
    assert d["findings"] and all(f["file"] == "supabase/schemas/02_profiles.sql" for f in d["findings"])


def test_endpoint_monorepo_migrations_beat_schemas(client):
    add_repo("acme/mono")
    STATE.trees["acme/mono"] = {"apps/web/supabase/migrations/001_init.sql": LEAKY, "apps/web/supabase/migrations/old/x.sql": LEAKY,
                                "supabase/schemas/a.sql": "create table z (id int);",
                                "packages/deep/nested/more/supabase/migrations/001.sql": LEAKY}
    d = client.post("/tools/rls-check", json={"repo": "acme/mono"}).json()
    assert d["source"] == "apps/web/supabase/migrations" and d["files_scanned"] == 1 and "note" not in d
    assert d["findings"][0]["file"] == "apps/web/supabase/migrations/001_init.sql"


def test_endpoint_root_migrations_skip_tree(client):
    setup_repo({"001.sql": LEAKY})
    STATE.trees["acme/shop"] = {"supabase/schemas/a.sql": LEAKY}
    d = client.post("/tools/rls-check", json={"repo": "acme/shop"}).json()
    # the one tree read is for PL-047's payment-webhook functions, not for migrations
    assert d["source"] == "supabase/migrations" and len([c for c in STATE.calls if "/git/trees/" in c]) == 1


def test_endpoint_rate_limit_per_ip(client):
    setup_repo({"001.sql": LEAKY})
    h = {"X-Forwarded-For": "5.5.5.5"}
    for _ in range(20):
        assert client.post("/tools/rls-check", json={"repo": "acme/shop"}, headers=h).status_code == 200
    r = client.post("/tools/rls-check", json={"repo": "acme/shop"}, headers=h)
    assert r.status_code == 429
    assert client.post("/tools/rls-check", json={"repo": "acme/shop"}, headers={"X-Forwarded-For": "6.6.6.6"}).status_code == 200
    # failed lookups still count
    for _ in range(20):
        client.post("/tools/rls-check", json={"repo": "acme/missing"}, headers={"X-Forwarded-For": "7.7.7.7"})
    assert client.post("/tools/rls-check", json={"repo": "acme/shop"}, headers={"X-Forwarded-For": "7.7.7.7"}).status_code == 429


VIEWS = """
create table public.profiles (id uuid primary key, email text, user_id uuid);
alter table public.profiles enable row level security;
create policy "owner read" on public.profiles for select to authenticated using (auth.uid() = user_id);
create view public.profile_list as select id, email from public.profiles;
create view public.safe_list with (security_invoker = true) as select id from public.profiles;
create view public.fixed_later as select id from public.profiles;
alter view public.fixed_later set (security_invoker = on);
create view public.hidden as select id from public.profiles;
revoke all on public.hidden from anon, authenticated;
create materialized view public.emails as select email from public.profiles;
revoke select on public.emails from anon;
create view public.gone as select id from public.profiles;
drop view public.gone;
"""


def test_analyzer_views_skip_rls():
    _, findings = rls.analyze([("m.sql", VIEWS)])
    got = {f["table"]: f for f in findings if f["id"] == "PL-014"}
    assert set(got) == {"profile_list", "emails"}
    assert got["profile_list"]["severity"] == "critical" and "skips the policies on profiles" in got["profile_list"]["detail"]
    assert got["emails"]["severity"] == "high" and got["emails"]["detail"].startswith("Materialized view emails")
    assert "anon" not in got["emails"]["detail"]


TEAM = """
create table public.teams (id uuid primary key, name text);
create table public.team_members (team_id uuid, user_id uuid, role text);
create table public.customers (id uuid primary key, team_id uuid, email text);
alter table public.teams enable row level security;
alter table public.team_members enable row level security;
alter table public.customers enable row level security;
create policy "members read" on public.customers for select to authenticated
  using (team_id in (select team_id from public.team_members where user_id = auth.uid()));
create policy "see own memberships" on public.team_members for select to authenticated using (user_id = auth.uid());
create policy "team read" on public.teams for select to authenticated
  using (exists (select 1 from public.team_members m where m.team_id = id and m.user_id = auth.uid()));
"""
TEAM_CASES = {
    "self_insert": (TEAM + """create policy "join" on public.team_members for insert to authenticated with check (user_id = auth.uid());""",
                    [("PL-038", "critical")]),
    "self_update_moves_team": (TEAM + """create policy "edit me" on public.team_members for update to authenticated
  using (user_id = auth.uid()) with check (user_id = auth.uid());""", [("PL-038", "critical")]),
    "insert_needs_admin": (TEAM + """create policy "admins add" on public.team_members for insert to authenticated with check (exists (
  select 1 from public.team_members m where m.team_id = team_members.team_id and m.user_id = auth.uid() and m.role = 'admin'));""", []),
    "insert_through_helper": (TEAM + """create function public.is_team_admin(t uuid) returns boolean language sql security definer
  set search_path = '' as $$ select exists (select 1 from public.team_members where team_id = t and user_id = auth.uid() and role = 'admin') $$;
create policy "admins add" on public.team_members for insert to authenticated with check (public.is_team_admin(team_id));""", []),
    "added_only_by_function": (TEAM, []),
    "helper_trusts_member_table": ("""
create table public.orgs (id uuid primary key);
alter table public.orgs enable row level security;
create table public.org_members (org_id uuid, user_id uuid);
create table public.invoices (id uuid primary key, org_id uuid, total int);
alter table public.org_members enable row level security;
alter table public.invoices enable row level security;
create function public.is_member(o uuid) returns boolean language sql security definer set search_path = '' as $$
  select exists (select 1 from public.org_members where org_id = o and user_id = auth.uid()) $$;
create policy "read" on public.invoices for select to authenticated using (public.is_member(org_id));
create policy "own" on public.org_members for all to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());
""", [("PL-038", "high")]),
}


def test_analyzer_team_self_join():
    for name, (sql, want) in TEAM_CASES.items():
        _, findings = rls.analyze([("m.sql", sql)])
        got = sorted((f["id"], f["severity"]) for f in findings if f["id"] == "PL-038")
        assert got == sorted(want), (name, got)
    _, findings = rls.analyze([("m.sql", TEAM_CASES["self_insert"][0])])
    f = next(f for f in findings if f["id"] == "PL-038")
    assert f["table"] == "team_members" and "customers" in f["detail"] and "email" in f["detail"]


RAG = """
create extension if not exists vector with schema extensions;
create table public.documents (
  id bigserial primary key,
  content text,
  metadata jsonb,
  embedding extensions.vector(1536),
  user_id uuid references auth.users
);
alter table public.documents enable row level security;
create policy "own" on public.documents for select to authenticated using ((select auth.uid()) = user_id);
create or replace function public.match_documents(query_embedding vector(1536), match_count int default null, filter jsonb default '{}')
returns table (id bigint, content text, similarity float)
language plpgsql security definer set search_path = '' as $$
begin
  return query select d.id, d.content, 1 - (d.embedding <=> query_embedding) from public.documents d
  where d.metadata @> filter order by d.embedding <=> query_embedding limit match_count;
end; $$;
"""


def test_analyzer_rag_definer_search():
    _, f = rls.analyze([("m.sql", RAG)])
    hits = [x for x in f if x["id"] == "PL-041"]
    assert len(hits) == 1 and hits[0]["severity"] == "critical" and hits[0]["table"] == "documents"
    assert "anon and authenticated" in hits[0]["detail"] and "never checks auth.uid()" in hits[0]["detail"]
    # revoking anon leaves every signed-in user able to read every chunk
    _, f = rls.analyze([("m.sql", RAG + "revoke execute on function public.match_documents from public, anon;")])
    assert [x["severity"] for x in f if x["id"] == "PL-041"] == ["high"]
    # service-role only: not flagged
    _, f = rls.analyze([("m.sql", RAG + "revoke execute on function match_documents(vector, int, jsonb) from anon, authenticated;")])
    assert not [x for x in f if x["id"] == "PL-041"]
    # the fix: invoker (no security definer) lets the table's policy do the scoping
    _, f = rls.analyze([("m.sql", RAG.replace("security definer ", ""))])
    assert not [x for x in f if x["id"] == "PL-041"]
    # definer that scopes to the caller is fine
    _, f = rls.analyze([("m.sql", RAG.replace("where d.metadata", "where d.user_id = (select auth.uid()) and d.metadata"))])
    assert not [x for x in f if x["id"] == "PL-041"]


def test_analyzer_rag_rls_off_and_added_column():
    sql = """create table chunks (id int, body text);
alter table chunks add column embedding vector(3);"""
    _, f = rls.analyze([("m.sql", sql)])
    p8 = [x for x in f if x["id"] == "PL-008"]
    assert p8 and p8[0]["severity"] == "critical" and "embeddings" in p8[0]["detail"]
    _, f = rls.analyze([("m.sql", "create table notes (id int, body text);")])
    assert [x["severity"] for x in f if x["id"] == "PL-008"] == ["high"]
    # a non-vector table read by a definer function is not PL-041
    _, f = rls.analyze([("m.sql", "create table notes (id int, vectorish text); alter table notes enable row level security;"
                         "create function f() returns setof notes language sql security definer set search_path='' as $$ select * from public.notes $$;")])
    assert not [x for x in f if x["id"] == "PL-041"]


def test_analyzer_rag_shared_knowledge_base_not_flagged():
    sql = """create table public.kb (id uuid, content text, embedding extensions.vector(1536));
alter table public.kb enable row level security;
create policy "shared" on public.kb for select using (true);
create function public.match_kb(q extensions.vector) returns setof public.kb language plpgsql security definer
set search_path = public, extensions as $$ begin return query select * from public.kb order by embedding <=> q; end; $$;"""
    _, f = rls.analyze([("m.sql", sql)])
    assert not [x for x in f if x["id"] == "PL-041"]
    # same table with an owner column is flagged
    _, f = rls.analyze([("m.sql", sql.replace("content text,", "content text, created_by uuid,"))])
    assert [x["id"] for x in f if x["id"] == "PL-041"] == ["PL-041"]


def test_analyzer_rag_uid_only_as_parameter_default():
    sql = RAG.replace("filter jsonb default '{}')", "filter jsonb default '{}', p_user uuid default auth.uid())")
    _, f = rls.analyze([("m.sql", sql)])
    hits = [x for x in f if x["id"] == "PL-041"]
    assert len(hits) == 1 and "parameter default" in hits[0]["detail"]
    _, f = rls.analyze([("m.sql", sql.replace("where d.metadata", "where d.user_id = (select auth.uid()) and d.metadata"))])
    assert not [x for x in f if x["id"] == "PL-041"]


def test_analyzer_create_if_not_exists_keeps_first_definition():
    sql = """create table if not exists notes (id int, user_id uuid, embedding vector(3));
alter table notes enable row level security;
create policy "own" on notes for select using (auth.uid() = user_id);
create table if not exists notes (id int, user_id uuid);"""
    t, f = rls.analyze([("m.sql", sql)])
    assert t[0]["rls_enabled"] and t[0]["policies"] == 1 and not [x for x in f if x["id"] in ("PL-008", "PL-003")]


def test_read_access_per_identity():
    """The Tables table says what the public key (any visitor, script or AI agent) and any signed-in account can read."""
    tables, _ = rls.analyze([("supabase/migrations/001_init.sql", LEAKY + """
create table members_only (id int, note text);
alter table members_only enable row level security;
create policy "signed in" on members_only for select using (auth.uid() is not null);
create table anon_only (id int);
alter table anon_only enable row level security;
create policy "anon" on anon_only for select to anon using (true);
""")])
    r = {x["name"]: x["read"] for x in tables}
    assert r["profiles"] == {"anon": "all", "authenticated": "all"}  # no TO: public, always true
    assert r["orders"] == {"anon": "none", "authenticated": "all"}  # insert policy for anon is not a read
    assert r["audit_log"] == {"anon": "all", "authenticated": "all"}  # RLS never enabled
    assert r["locked"] == {"anon": "none", "authenticated": "none"}
    assert r["own_rows"] == {"anon": "own", "authenticated": "own"}  # anon gets no rows in practice: auth.uid() is null
    assert r["members_only"] == {"anon": "none", "authenticated": "all"}
    assert r["anon_only"] == {"anon": "all", "authenticated": "none"}  # anon policies do not apply to signed-in users


def test_erasure_map_follows_foreign_keys_to_auth_users():
    """Where one person's data lives and what deleting their account does to it (Ketan Keshri's erasure map, 9 Dec)."""
    sql = LEAKY + """
create table accounts (id uuid primary key references auth.users(id) on delete cascade, email text);
create table posts (id bigint, author_id uuid references public.accounts (id) on delete cascade, body text);
create table comments (id bigint, post_id bigint, constraint fk_post foreign key (post_id) references posts(id) on delete cascade);
create table invoices (id bigint, customer uuid references auth.users on delete set null, billing_address text);
create table newsletter (id int, email text);
create table tags (id int, label text);
create table notes (id int, owner uuid);
alter table notes add constraint notes_owner foreign key (owner) references auth.users (id) on delete restrict;
"""
    tables, _ = rls.analyze([("m.sql", sql)])
    e = {t["name"]: t["erasure"] for t in tables}
    assert e["profiles"]["how"] == "blocks"  # references auth.users with no ON DELETE: deleting the user fails
    assert e["accounts"] == {"how": "cascade", "via": "id → auth.users"}
    assert e["posts"]["how"] == "cascade" and e["comments"]["how"] == "cascade"  # chain through accounts and posts
    assert e["invoices"]["how"] == "set_null"  # row and billing_address stay
    assert e["orders"] == {"how": "by_hand", "via": "user_id (no foreign key)"}
    assert e["newsletter"] == {"how": "unlinked", "via": "email"}
    assert e["notes"]["how"] == "blocks"  # ALTER TABLE ... ADD CONSTRAINT ... ON DELETE RESTRICT
    assert e["tags"] is None and e["products"] is None


def test_pl045_realtime_messages_without_channel_check():
    def hits(sql):
        return [(f["severity"], f["table"]) for f in rls.analyze([("m.sql", sql)])[1] if f["id"] == "PL-045"]
    assert hits('create policy "Authenticated users can receive broadcasts" on "realtime"."messages" '
                'for select to authenticated using ( true );') == [("medium", "realtime.messages")]
    assert hits("create policy p on realtime.messages for select to anon using (realtime.messages.extension = 'broadcast');") \
        == [("high", "realtime.messages")]
    assert hits("create policy p on realtime.messages for select to authenticated "
                "using ((select realtime.topic()) = 'room:' || (select auth.uid())::text);") == []
    assert hits("create policy p on realtime.messages for select to authenticated using (extension = 'presence');") == []
    assert hits("create policy p on realtime.messages for insert to anon with check (extension = 'persistence');") \
        == [("medium", "realtime.messages")]
    assert hits("create policy p on realtime.messages for select to authenticated using (true);"
                "drop policy p on realtime.messages;") == []


def test_endpoint_get_for_agents(client):
    setup_repo({"20240101_init.sql": LEAKY, "20240102_funcs.sql": FUNCS})
    r = client.get("/tools/rls-check", params={"repo": "acme/shop"})
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["repo"] == "acme/shop" and d["share_url"] == "https://patchlabs.dev/tools/rls-check?repo=acme/shop"
    assert {f["id"] for f in d["findings"]} == {f"PL-00{i}" for i in range(1, 9)}
    m = client.get("/tools/rls-check", params={"repo": "acme/shop", "format": "md"})
    assert m.status_code == 200 and m.headers["content-type"].startswith("text/markdown")
    t = m.text
    assert t.startswith("# Free Supabase RLS check: acme/shop") and f"- Findings: {len(d['findings'])}" in t
    assert "https://patchlabs.dev/findings/pl-001" in t and "profiles" in t
    assert client.get("/tools/rls-check").status_code == 422  # repo is required


def test_long_history_is_judged_by_its_newest_file(client):
    """Until 26 Dec 2026 only the 60 oldest files were read, so a table fixed in file 61 was still reported."""
    files = {f"{i:03}.sql": f"create table t{i} (id int);\nalter table t{i} enable row level security;" for i in range(2, 90)}
    files["001.sql"] = "create table people (id uuid primary key, user_id uuid, email text);"
    files["090.sql"] = ("alter table people enable row level security;\n"
                        "create policy own on people for select to authenticated using (user_id = auth.uid());")
    files["091.sql"] = "create table late (id uuid primary key, email text);"
    setup_repo(files, "acme/old")
    d = client.post("/tools/rls-check", json={"repo": "acme/old"}).json()
    assert d["files_scanned"] == 91 and d["truncated"] is False
    hit = {f["table"].split(".")[-1] for f in d["findings"] if f["id"] in ("PL-001", "PL-008")}
    assert "people" not in hit and "late" in hit


def test_missing_file_is_an_error_not_a_verdict(client, monkeypatch):
    setup_repo({"001.sql": "create table a (id int);", "002.sql": "create table b (id int);"}, "acme/flaky")
    real = STATE.migrations["acme/flaky"]

    class Lossy(dict):
        def __contains__(self, k):
            return k != "002.sql" and dict.__contains__(self, k)
    STATE.migrations["acme/flaky"] = Lossy(real)
    r = client.post("/tools/rls-check", json={"repo": "acme/flaky"})
    assert r.status_code == 503 and "every migration file" in r.json()["detail"]


def test_agents_get_the_most_severe_findings_first(client):
    setup_repo({"001.sql": "\n".join(f"create table p{i} (id uuid primary key, email text);" for i in range(80))}, "acme/many")
    full = client.post("/tools/rls-check", json={"repo": "acme/many"}).json()
    assert len(full["findings"]) >= 80
    b = agentview.brief(full)
    assert len(b["findings"]) == 50 and b["findings_total"] == len(full["findings"]) and "Shortened: 50 of" in b["note"]
    order = [rls.RANK[f["severity"]] for f in b["findings"]]
    assert order == sorted(order) and order[0] == min(rls.RANK[f["severity"]] for f in full["findings"])
    assert len(full["findings"]) >= 80  # the original is untouched
    md = client.get("/tools/rls-check", params={"repo": "acme/many", "format": "md"}).text
    assert f"The 50 most severe of {len(full['findings'])}" in md


def _one(policy, extra=""):
    sql = ("create table people (id uuid primary key, user_id uuid, email text);\n"
           f"alter table people enable row level security;\n{extra}\n{policy}")
    tables, findings = rls.analyze([("001.sql", sql)])
    return tables[0]["read"], sorted({f["id"] for f in findings if f["table"]})


def test_pg_dump_quotes_read_like_plain_sql():
    own = {"anon": "own", "authenticated": "own"}
    assert _one('CREATE POLICY "own" ON "public"."people" FOR SELECT USING (("user_id" = "auth"."uid"()));') == (own, [])
    assert _one('CREATE POLICY "own" ON "public"."people" FOR SELECT USING (("user_id" = ( SELECT "auth"."uid"() AS "uid")));') == (own, [])
    signed_in = _one('CREATE POLICY "x" ON "public"."people" FOR SELECT USING (("auth"."uid"() IS NOT NULL));')
    assert signed_in == ({"anon": "none", "authenticated": "all"}, ["PL-002"])
    # a helper function whose body uses the quoted form still counts as a check on the caller
    fn = 'create function mine(u uuid) returns boolean language sql as $$ select u = "auth"."uid"() $$;'
    assert _one("create policy own on people for select using (mine(user_id));", fn)[1] == []


def test_service_role_rules_open_nothing():
    none = {"anon": "none", "authenticated": "none"}
    for rule in ("auth.role() = 'service_role'", "(select auth.role()) = 'service_role'", "(auth.role() = 'service_role'::text)",
                 '("auth"."role"() = \'service_role\'::"text")', '(( SELECT "auth"."role"() AS "role") = \'service_role\'::"text")', "false"):
        for verb in ("all", "select", "update"):
            assert _one(f"create policy svc on people for {verb} using ({rule});") == (none, []), (verb, rule)
    assert _one("create policy svc on people for all to service_role using (true) with check (true);") == (none, [])


def test_rules_that_only_mention_the_service_role_are_still_reported():
    for rule in ("auth.role() = 'service_role' or true", "auth.role() <> 'service_role'", "not (auth.role() = 'service_role')",
                 "auth.role() = 'service_role' or email is not null"):
        read, ids = _one(f"create policy x on people for select using ({rule});")
        assert read["anon"] == "all" and "PL-001" in ids, rule
    assert _one("create policy x on people for select to service_role, anon using (true);")[0]["anon"] == "all"


def test_helper_functions_we_cannot_see_are_not_called_open():
    own = {"anon": "own", "authenticated": "own"}
    for rule in ("public.is_staff()", "(select is_staff())", "app.allowed(user_id)"):
        assert _one(f"create policy staff on people for all using ({rule}) with check ({rule});") == (own, []), rule
    # a helper we can see that checks nothing about the caller is still open, and so are built-in functions
    fn = "create function is_live(e text) returns boolean language sql as $$ select e <> '' $$;"
    for rule, extra in (("is_live(email)", fn), ("lower(email) <> ''", ""), ("pg_catalog.length(email) > 0", "")):
        read, ids = _one(f"create policy x on people for select using ({rule});", extra)
        assert read["anon"] == "all" and "PL-001" in ids, rule
    # a helper we can see that does check the caller reads the same in the table and the findings
    fn = "create function mine(u uuid) returns boolean language sql as $$ select u = auth.uid() $$;"
    assert _one("create policy own on people for select using (mine(user_id));", fn) == (own, [])


def test_restrictive_policies_never_grant():
    none = {"anon": "none", "authenticated": "none"}
    assert _one("create policy lim on people as restrictive for all to public using (true) with check (true);") == (none, [])


def _unseen(policy, extra=""):
    sql = ("create table people (id uuid primary key, user_id uuid, email text);\n"
           f"alter table people enable row level security;\n{extra}\n{policy}")
    return rls.analyze([("001.sql", sql)])[0][0]["unseen"]


def test_result_names_the_functions_it_could_not_see():
    both = ["anon", "authenticated"]
    assert _unseen("create policy staff on people for select using (public.is_staff());") == {"functions": ["is_staff"], "read": both}
    assert _unseen("create policy s on people for select to authenticated using (auth.uid() = user_id or app.allowed(user_id));") == \
        {"functions": ["app.allowed"], "read": ["authenticated"]}
    assert _unseen("create policy s on people for update using (auth.uid() = user_id) with check (is_staff());") == {"functions": ["is_staff"], "read": []}
    fn = "create function public.can_see() returns boolean language sql as $$ select app.deep() $$;"
    assert _unseen("create policy s on people for select using (can_see());", fn) == {"functions": ["app.deep"], "read": both}
    # nothing to report: visible helpers, built-ins, tables written to, comments, and rules for the server
    fn = "create function can_see() returns boolean language sql as $$ select true -- see private.notes(x) $$;".replace("(x) $$", "(x)\n $$")
    log = "create function can_see() returns boolean language plpgsql as $$ begin insert into app.log (who) values (1); return true; end $$;"
    for rule, extra in (("can_see()", fn), ("can_see()", log), ("current_setting('a.b') = email", ""), ("has_table_privilege('people', 'select')", ""),
                        ("auth.uid() = user_id", ""), ("storage.foldername(email) is not null", "")):
        assert _unseen(f"create policy s on people for select using ({rule});", extra) is None, rule
    assert _unseen("create policy s on people for all to service_role using (is_staff());") is None


def test_a_comment_in_a_helper_is_not_a_check():
    fn = "create function ok(e text) returns boolean language sql as $$ select e <> '' -- todo: compare auth.uid()\n $$;"
    read, ids = _one("create policy x on people for select using (ok(email));", fn)
    assert read["anon"] == "all" and "PL-001" in ids
    fn = "create function mine(u uuid) returns boolean language sql as $$ select u = auth.uid() -- the owner\n $$;"
    assert _one("create policy own on people for select using (mine(user_id));", fn)[1] == []


def test_agent_answers_say_what_was_not_judged(client):
    setup_repo({"001.sql": "create table orders (id uuid, email text); alter table orders enable row level security;"
                              "create policy s on orders for all using (is_staff()) with check (is_staff());"}, "acme/unseen")
    r = client.get("/tools/rls-check", params={"repo": "acme/unseen"}).json()
    assert r["findings"] == [] and r["unseen"] == [{"function": "is_staff", "tables": ["orders"]}]
    md = client.get("/tools/rls-check", params={"repo": "acme/unseen", "format": "md"}).text
    assert "is_staff(), used on orders" in md and "not a clean result" in " ".join(md.split())
