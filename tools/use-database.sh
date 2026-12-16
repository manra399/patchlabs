#!/usr/bin/env bash
# Points the live API at the database in ~/.patchlabs/secrets.env (PATCHLABS_DATABASE_URL), e.g. a free Supabase project.
#   bash tools/use-database.sh            # checks the connection, then updates the Container App and redeploys
#   bash tools/use-database.sh --check    # only checks the connection
# Tables go in the `patchlabs` schema (DB_SCHEMA), never `public`: on Supabase, `public` is served by its REST API to anyone
# with the anon key. The URL is never printed. Use Supabase's "Session pooler" string (port 5432, IPv4); the direct
# db.<ref>.supabase.co host is IPv6-only and Azure Container Apps can't reach it.
set -euo pipefail
URL="$(grep -E '^PATCHLABS_DATABASE_URL=' ~/.patchlabs/secrets.env | head -1 | cut -d= -f2- | sed -e 's/^"//' -e 's/"$//')"
[ -n "$URL" ] || { echo "PATCHLABS_DATABASE_URL is not in ~/.patchlabs/secrets.env"; exit 1; }
case "$URL" in *sslmode=*) ;; *\?*) URL="$URL&sslmode=require" ;; *) URL="$URL?sslmode=require" ;; esac
echo "host: $(echo "$URL" | sed -E 's#^[a-z]+://[^@]*@([^/:]+).*#\1#')"
docker run --rm -e U="$URL" postgres:17 sh -c 'psql "$U" -Atc "select '\''connected: '\'' || version()"' | cut -c1-80
[ "${1:-}" = "--check" ] && exit 0
az containerapp secret set -g ics-rg -n patchlabs-api --secrets "database-url=$URL" -o none
az containerapp update -g ics-rg -n patchlabs-api --set-env-vars DATABASE_URL=secretref:database-url DB_SCHEMA=patchlabs -o none
for i in $(seq 1 30); do
  h="$(curl -s https://api.patchlabs.dev/health || true)"
  echo "$h" | grep -q '"db":"ok"' && { echo "live: $h"; exit 0; }
  sleep 10
done
echo "API did not report the database as up; last /health: $h"; exit 1
