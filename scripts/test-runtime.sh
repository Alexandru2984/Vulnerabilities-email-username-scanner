#!/usr/bin/env bash
set -euo pipefail

image="${1:-recon-scanner:ci}"
network=""
postgres_id=""
app_id=""

cleanup() {
    local status=$?
    if [ "$status" -ne 0 ]; then
        if [ -n "$app_id" ]; then docker logs "$app_id" >&2 || true; fi
        if [ -n "$postgres_id" ]; then docker logs "$postgres_id" >&2 || true; fi
    fi
    if [ -n "$app_id" ]; then docker rm --force "$app_id" >/dev/null || true; fi
    if [ -n "$postgres_id" ]; then docker rm --force "$postgres_id" >/dev/null || true; fi
    if [ -n "$network" ]; then docker network rm "$network" >/dev/null || true; fi
}
trap 'cleanup' EXIT

# No published ports, production credentials, or persistent database volumes.
network="$(docker network create --internal "recon-runtime-test-$$")"
postgres_id="$(docker run --detach \
    --network "$network" --network-alias postgres \
    --memory 512m --cpus 1 --pids-limit 128 \
    --tmpfs /var/lib/postgresql/data:rw,nosuid,nodev,size=256m \
    --env POSTGRES_USER=recon_test \
    --env POSTGRES_PASSWORD=recon_test_only \
    --env POSTGRES_DB=recon_runtime_test \
    postgres:16-alpine@sha256:721873c34ceb9f8d8fc265984940dc982404c105f19ad51be9fdc5970a6080ea)"

postgres_ready=0
for _attempt in {1..30}; do
    if docker exec "$postgres_id" pg_isready -h 127.0.0.1 -U recon_test -d recon_runtime_test >/dev/null 2>&1; then
        postgres_ready=1
        break
    fi
    sleep 1
done
if [ "$postgres_ready" -ne 1 ]; then
    printf 'Runtime test PostgreSQL did not become ready.\n' >&2
    exit 1
fi

app_id="$(docker run --detach \
    --network "$network" --read-only \
    --memory 512m --cpus 1 --pids-limit 128 \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m \
    --cap-drop ALL --security-opt no-new-privileges:true \
    --env API_KEY=ci_runtime_test_key_not_for_production \
    --env DATABASE_URL=postgres://recon_test:recon_test_only@postgres:5432/recon_runtime_test \
    --env SCAN_SCOPE_MODE=allowlist \
    --env SCAN_ALLOWED_TARGETS=example.com \
    "$image")"

for _attempt in {1..30}; do
    if docker exec "$app_id" /app/recon-agent --healthcheck >/dev/null 2>&1; then
        printf 'Runtime startup, migrations, and readiness passed.\n'
        exit 0
    fi
    if [ "$(docker inspect --format '{{.State.Running}}' "$app_id" 2>/dev/null || true)" != "true" ]; then
        break
    fi
    sleep 1
done

printf 'Runtime image did not become ready.\n' >&2
exit 1
