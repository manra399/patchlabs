#!/bin/bash
# PatchLabs leak bisect: replays a Supabase project's migrations one at a time in a throwaway Postgres (Docker)
# and prints, after each file, what became readable or writable by anyone with your public key, and what was closed.
# Finds the "Try to fix" attempt that opened your data. Local only: never connects to your live project.
# Usage: bash leak-bisect.sh [path/to/supabase/migrations] [postgres image, default postgres:17]
# https://patchlabs.dev/learn/lovable-debugging-decay   MIT licence
set -u
DIR=${1:-supabase/migrations}; IMG=${2:-postgres:17}; C=patchlabs-bisect-$$
[ -d "$DIR" ] || { echo "No folder $DIR"; exit 1; }
command -v docker >/dev/null || { echo "Needs Docker"; exit 1; }
trap 'docker rm -f $C >/dev/null 2>&1' EXIT
docker run -d --name $C -e POSTGRES_PASSWORD=bisect "$IMG" >/dev/null || exit 1
until docker exec $C pg_isready -U postgres >/dev/null 2>&1; do sleep 1; done; sleep 2
q(){ docker exec -i $C psql -U postgres -v ON_ERROR_STOP=0 -qAt "$@"; }
q >/dev/null 2>&1 <<'SHIM'
-- Minimal Supabase look-alike: roles, auth schema, default grants
DO $$ BEGIN
  CREATE ROLE anon NOLOGIN NOINHERIT; CREATE ROLE authenticated NOLOGIN NOINHERIT;
  CREATE ROLE service_role NOLOGIN NOINHERIT BYPASSRLS; CREATE ROLE supabase_admin NOLOGIN;
  CREATE ROLE authenticator NOINHERIT LOGIN; CREATE ROLE supabase_auth_admin NOLOGIN; CREATE ROLE supabase_storage_admin NOLOGIN;
  CREATE ROLE dashboard_user NOLOGIN;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;
CREATE SCHEMA IF NOT EXISTS auth; CREATE SCHEMA IF NOT EXISTS extensions; CREATE SCHEMA IF NOT EXISTS storage;
CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA extensions; CREATE EXTENSION IF NOT EXISTS "uuid-ossp" WITH SCHEMA extensions;
CREATE EXTENSION IF NOT EXISTS pgcrypto; CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE TABLE IF NOT EXISTS auth.users (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), email text, phone text,
  raw_user_meta_data jsonb DEFAULT '{}'::jsonb, raw_app_meta_data jsonb DEFAULT '{}'::jsonb, created_at timestamptz DEFAULT now(),
  email_confirmed_at timestamptz, last_sign_in_at timestamptz, is_anonymous boolean default false);
CREATE OR REPLACE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql STABLE AS $f$ SELECT nullif(current_setting('request.jwt.claim.sub', true),'')::uuid $f$;
CREATE OR REPLACE FUNCTION auth.role() RETURNS text LANGUAGE sql STABLE AS $f$ SELECT coalesce(nullif(current_setting('request.jwt.claim.role', true),''), current_user::text) $f$;
CREATE OR REPLACE FUNCTION auth.jwt() RETURNS jsonb LANGUAGE sql STABLE AS $f$ SELECT jsonb_build_object('sub', auth.uid(), 'role', auth.role(), 'email', current_setting('request.jwt.claim.email', true)) $f$;
CREATE OR REPLACE FUNCTION auth.email() RETURNS text LANGUAGE sql STABLE AS $f$ SELECT current_setting('request.jwt.claim.email', true) $f$;
CREATE TABLE IF NOT EXISTS storage.buckets (id text PRIMARY KEY, name text, public boolean DEFAULT false, owner uuid, created_at timestamptz default now(), file_size_limit bigint, allowed_mime_types text[]);
CREATE TABLE IF NOT EXISTS storage.objects (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), bucket_id text, name text, owner uuid, metadata jsonb, created_at timestamptz default now());
CREATE OR REPLACE FUNCTION storage.foldername(name text) RETURNS text[] LANGUAGE sql AS $f$ SELECT string_to_array(name,'/') $f$;
ALTER TABLE storage.objects ENABLE ROW LEVEL SECURITY;
GRANT USAGE ON SCHEMA public, auth, extensions, storage TO anon, authenticated, service_role;
GRANT anon, authenticated, service_role TO authenticator, postgres;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON SEQUENCES TO anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT EXECUTE ON FUNCTIONS TO anon, authenticated, service_role;
CREATE PUBLICATION supabase_realtime;
SHIM
audit(){ q -F ' | ' <<'AUDIT'
-- PatchLabs due-diligence audit for a Supabase (Lovable) database. Read-only: SELECTs on the catalog, changes nothing.
-- Each row is one thing to ask the seller about. Empty result = none of these patterns found.
with
anon_tables as (
  select c.oid, n.nspname, c.relname, c.relrowsecurity, c.relkind
  from pg_class c join pg_namespace n on n.oid = c.relnamespace
  where n.nspname = 'public' and c.relkind in ('r','p','v','m')
    and has_table_privilege('anon', c.oid, 'select')
)
select 'critical' as severity, 'RLS off, readable by anyone with the public key' as issue, nspname||'.'||relname as object
  from anon_tables where relkind in ('r','p') and not relrowsecurity
union all
select case when p.polcmd in ('r','*') then 'critical' else 'high' end,
       'Policy that is always true for '||coalesce(nullif(array_to_string(array(select rolname from pg_roles where oid = any(p.polroles)),','),''),'everyone')
         ||' ('||case p.polcmd when 'r' then 'read' when 'a' then 'insert' when 'w' then 'update' when 'd' then 'delete' else 'all' end||')',
       n.nspname||'.'||c.relname||' : '||p.polname
  from pg_policy p join pg_class c on c.oid = p.polrelid join pg_namespace n on n.oid = c.relnamespace
  where n.nspname in ('public','storage')
    and (pg_get_expr(p.polqual, p.polrelid) = 'true' or pg_get_expr(p.polwithcheck, p.polrelid) = 'true')
    and (p.polroles = '{0}' or p.polroles && array(select oid from pg_roles where rolname in ('anon','authenticated','public')))
union all
select 'high', 'Policy trusts user_metadata (users can edit it themselves)', n.nspname||'.'||c.relname||' : '||p.polname
  from pg_policy p join pg_class c on c.oid = p.polrelid join pg_namespace n on n.oid = c.relnamespace
  where coalesce(pg_get_expr(p.polqual, p.polrelid),'')||coalesce(pg_get_expr(p.polwithcheck, p.polrelid),'') ~* 'user_metadata'
union all
select 'high', 'View runs with its owner''s rights (no security_invoker), readable by anon', nspname||'.'||relname
  from anon_tables a where relkind in ('v','m')
    and not coalesce((select bool_or(o = 'security_invoker=true' or o = 'security_invoker=on') from pg_class c, unnest(c.reloptions) o where c.oid = a.oid), false)
union all
select 'high', 'SECURITY DEFINER function anyone can call through the API', n.nspname||'.'||p.proname||'('||pg_get_function_identity_arguments(p.oid)||')'
  from pg_proc p join pg_namespace n on n.oid = p.pronamespace
  where n.nspname = 'public' and p.prosecdef and p.prorettype <> 'trigger'::regtype
    and has_function_privilege('anon', p.oid, 'execute')
union all
select 'medium', 'SECURITY DEFINER function without a pinned search_path', n.nspname||'.'||p.proname
  from pg_proc p join pg_namespace n on n.oid = p.pronamespace
  where n.nspname = 'public' and p.prosecdef
    and not coalesce(array_to_string(p.proconfig, ',') ~ 'search_path=', false)
union all
select 'medium', 'Public storage bucket (anyone with a file URL can download)', 'storage.buckets : '||id
  from storage.buckets where public
order by 1, 2, 3;
AUDIT
}
prev=$(mktemp); cur=$(mktemp); audit > "$prev" 2>/dev/null
n=0; opened=0
for f in $(ls "$DIR"/*.sql 2>/dev/null | sort); do
  n=$((n+1))
  errs=$(q < "$f" 2>&1 | grep -c 'ERROR' || true)
  audit > "$cur" 2>/dev/null
  new=$(comm -13 <(sort "$prev") <(sort "$cur")); gone=$(comm -23 <(sort "$prev") <(sort "$cur"))
  if [ -n "$new$gone" ] || [ "$errs" != 0 ]; then
    echo "== $(basename "$f")$([ "$errs" != 0 ] && echo "  ($errs SQL errors in the throwaway database; see the note on the page)")"
    [ -n "$new" ] && { echo "$new" | sed 's/^/  OPENED  /'; opened=$((opened+$(echo "$new" | grep -c .))); }
    [ -n "$gone" ] && echo "$gone" | sed 's/^/  closed  /'
  fi
  cp "$cur" "$prev"
done
echo; echo "== still open after all $n migrations"; [ -s "$cur" ] && sed 's/^/  /' "$cur" || echo "  nothing found"
rm -f "$prev" "$cur"
