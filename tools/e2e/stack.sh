#!/usr/bin/env bash
# Local stack for the signed-in app's end-to-end test (tools/e2e.mjs): postgres:17, a GitHub + webhook stub and the API
# (built from api/Dockerfile) on a private Docker network, the API on localhost:8011 (API_PORT), and the built site on localhost:9137.
#   tools/e2e/stack.sh up      # build the site and the API image, start everything
#   tools/e2e/stack.sh down    # stop and remove everything it started
# Magic links and other emails land in .shots/e2e-outbox/outbox.jsonl. Test tokens only: never real data.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
# STACK=roles starts a second, separate stack (own database, queue, ports and outbox), so both tests can run at once.
STACK="${STACK:-main}"
case "$STACK" in
  main)  NET=pl-e2e;       SITE_PORT="${SITE_PORT:-9137}"; export API_PORT="${API_PORT:-8011}"; STUB_PORT=9298; OUT="$ROOT/.shots/e2e-outbox" ;;
  roles) NET=pl-e2e-roles; SITE_PORT="${SITE_PORT:-9138}"; export API_PORT="${API_PORT:-8012}"; STUB_PORT=9299; OUT="$ROOT/.shots/e2e-outbox-roles" ;;
  *) echo "STACK must be main or roles"; exit 2 ;;
esac

down() {
  docker rm -f "$NET-api" "$NET-stub" "$NET-db" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  pkill -f "tools/e2e/serve.py $SITE_PORT" 2>/dev/null || true
}

up() {
  down
  mkdir -p "$OUT" && chmod 777 "$OUT" && rm -f "$OUT/outbox.jsonl"
  [ -n "${SKIP_BUILD:-}" ] || python3 "$ROOT/tools/build.py" >/dev/null
  DOCKER_CLI_HINTS=false docker build -q -f "$ROOT/api/Dockerfile" -t patchlabs-api:e2e "$ROOT" >/dev/null 2>&1
  docker network create "$NET" >/dev/null
  docker run -d --name "$NET-db" --network "$NET" --network-alias pl-e2e-db -e POSTGRES_PASSWORD=e2e -e POSTGRES_DB=patchlabs postgres:17 >/dev/null
  docker run -d --name "$NET-stub" --network "$NET" --network-alias pl-e2e-stub -p "127.0.0.1:$STUB_PORT:8080" -v "$ROOT/tools/e2e/stub.py:/stub.py:ro" python:3.13-slim python -u /stub.py >/dev/null
  for _ in $(seq 1 60); do docker exec "$NET-db" pg_isready -U postgres -d patchlabs -h 127.0.0.1 >/dev/null 2>&1 && break; sleep 1; done
  docker run -d --name "$NET-api" --network "$NET" --user root -p "127.0.0.1:$API_PORT:8000" \
    -v "$ROOT/tools/e2e/e2e_main.py:/app/e2e_main.py:ro" -v "$OUT:/outbox" \
    -e DATABASE_URL=postgresql://postgres:e2e@pl-e2e-db:5432/patchlabs -e WORKER_TOKEN=e2e-worker-token -e ADMIN_TOKEN=e2e-admin-token \
    -e SITE_URL="http://localhost:$SITE_PORT" -e CORS_ORIGINS="http://localhost:$SITE_PORT,http://127.0.0.1:$SITE_PORT" \
    -e GITHUB_API=http://pl-e2e-stub:8080/gh -e RAW_GITHUB=http://pl-e2e-stub:8080/raw -e EMAIL_OUTBOX=/outbox/outbox.jsonl \
    -e AUTH_PER_IP_PER_HOUR=100000 -e FOUNDER_EMAIL=founder@example.test \
    -e RECEIPT_PRIVATE_KEY="$(python3 -c 'import os,base64;print(base64.b64encode(os.urandom(32)).decode())')" \
    patchlabs-api:e2e uvicorn e2e_main:app --host 0.0.0.0 --port 8000 >/dev/null
  for _ in $(seq 1 30); do curl -sf "localhost:$API_PORT/health" >/dev/null && break; sleep 1; done
  curl -sf "localhost:$API_PORT/health" >/dev/null || { docker logs "$NET-api" | tail -20; exit 1; }
  nohup python3 "$ROOT/tools/e2e/serve.py" "$SITE_PORT" "$ROOT/docs" >/dev/null 2>&1 &
  for _ in $(seq 1 20); do curl -sf "localhost:$SITE_PORT/" >/dev/null && break; sleep 0.25; done
  echo "API http://localhost:$API_PORT · site http://localhost:$SITE_PORT · stub http://localhost:$STUB_PORT · outbox $OUT/outbox.jsonl"
}

case "${1:-up}" in up) up ;; down) down ;; *) echo "usage: $0 up|down"; exit 2 ;; esac
