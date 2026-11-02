#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

# This fixture has no production credentials, mounts, or named data volume.
TEST_IMAGE="postgres:16-alpine@sha256:721873c34ceb9f8d8fc265984940dc982404c105f19ad51be9fdc5970a6080ea"
test_container_id=""
cleanup() {
    if [ -n "$test_container_id" ]; then
        docker stop --time 5 "$test_container_id" >/dev/null
    fi
}
trap cleanup EXIT

test_container_id="$(docker run --detach --rm \
    --name "recon-budget-test-$(date +%s)-$$" \
    --memory 512m --cpus 1 --pids-limit 128 \
    --tmpfs /var/lib/postgresql/data:rw,nosuid,nodev,size=256m \
    --publish 127.0.0.1::5432 \
    --env POSTGRES_USER=recon_test \
    --env POSTGRES_PASSWORD=recon_test_only \
    --env POSTGRES_DB=recon_budget_test \
    "$TEST_IMAGE")"

ready=0
for _attempt in {1..30}; do
    if docker exec "$test_container_id" pg_isready -U recon_test -d recon_budget_test >/dev/null 2>&1; then
        ready=1
        break
    fi
    sleep 1
done
if [ "$ready" -ne 1 ]; then
    printf 'Isolated PostgreSQL did not become ready.\n' >&2
    exit 1
fi

test_port="$(docker inspect --format '{{(index (index .NetworkSettings.Ports "5432/tcp") 0).HostPort}}' "$test_container_id")"
export TEST_DATABASE_URL="postgres://recon_test:recon_test_only@127.0.0.1:$test_port/recon_budget_test"
cargo test --locked postgres_ -- --ignored
