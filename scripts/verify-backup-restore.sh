#!/usr/bin/env bash
set -euo pipefail

BACKUP_DIR="${BACKUP_DIR:-/home/micu/backups/recon}"
AGE_IDENTITY_FILE="${AGE_IDENTITY_FILE:-/home/micu/.config/recon-scanner/backup-age-identity.txt}"
POSTGRES_CONTAINER="${POSTGRES_CONTAINER:-recon_db}"

for command_name in age docker; do
    command -v "$command_name" >/dev/null 2>&1 || {
        printf '[FAIL] Required command is missing: %s\n' "$command_name" >&2
        exit 1
    }
done

[ -r "$AGE_IDENTITY_FILE" ] || { printf '[FAIL] Missing age identity file.\n' >&2; exit 1; }

if [ "$#" -gt 1 ]; then
    printf 'Usage: %s [encrypted-backup.dump.age]\n' "$0" >&2
    exit 1
fi

if [ "$#" -eq 1 ]; then
    backup_path="$1"
else
    backup_path="$(find "$BACKUP_DIR" -maxdepth 1 -type f -name 'recon-*.dump.age' -printf '%T@ %p\n' |
        sort -nr | sed -n '1s/^[^ ]* //p')"
fi

[ -n "${backup_path:-}" ] && [ -r "$backup_path" ] || {
    printf '[FAIL] No readable encrypted backup was found.\n' >&2
    exit 1
}

case "$backup_path" in
    "$BACKUP_DIR"/recon-*.dump.age) ;;
    *) printf '[FAIL] Backup must be inside %s and match the managed pattern.\n' "$BACKUP_DIR" >&2; exit 1 ;;
esac

docker inspect "$POSTGRES_CONTAINER" >/dev/null 2>&1 || {
    printf '[FAIL] PostgreSQL container is unavailable.\n' >&2
    exit 1
}

drill_db="recon_restore_$(date -u +%Y%m%d%H%M%S)_$$"
[[ "$drill_db" =~ ^recon_restore_[0-9]+_[0-9]+$ ]] || exit 1

cleanup_database() {
    docker exec "$POSTGRES_CONTAINER" sh -c \
        'exec dropdb -U "$POSTGRES_USER" --if-exists --force "$1"' sh "$drill_db" >/dev/null 2>&1 || true
}
trap cleanup_database EXIT

docker exec "$POSTGRES_CONTAINER" sh -c \
    'exec createdb -U "$POSTGRES_USER" --owner "$APP_DB_USER" "$1"' sh "$drill_db"

age --decrypt --identity "$AGE_IDENTITY_FILE" "$backup_path" |
    docker exec -i "$POSTGRES_CONTAINER" sh -c \
        'exec pg_restore -U "$POSTGRES_USER" --dbname "$1" --no-owner --role "$APP_DB_USER" --exit-on-error' sh "$drill_db"

result="$(docker exec "$POSTGRES_CONTAINER" sh -c \
    'exec psql -U "$POSTGRES_USER" -d "$1" -Atc "SELECT (SELECT count(*) FROM scans) || '\''|'\'' || (SELECT count(*) FROM findings) || '\''|'\'' || (SELECT count(*) FROM _sqlx_migrations);"' sh "$drill_db")"

IFS='|' read -r scan_count finding_count migration_count <<<"$result"
[[ "$scan_count" =~ ^[0-9]+$ && "$finding_count" =~ ^[0-9]+$ && "$migration_count" =~ ^[0-9]+$ ]] || {
    printf '[FAIL] Restored database validation returned unexpected values.\n' >&2
    exit 1
}

# Ownership is checked separately without interpolating identifiers into SQL.
owner_mismatches="$(docker exec "$POSTGRES_CONTAINER" sh -c \
    'exec psql -U "$POSTGRES_USER" -d "$1" -Atc "SELECT count(*) FROM pg_tables WHERE schemaname = '\''public'\'' AND tableowner <> (SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = current_database());"' sh "$drill_db")"
[ "$owner_mismatches" = 0 ] || { printf '[FAIL] Restored tables have unexpected owners.\n' >&2; exit 1; }

printf '[OK] Restore drill passed: scans=%s findings=%s migrations=%s\n' \
    "$scan_count" "$finding_count" "$migration_count"

# The trap drops the isolated drill database even when validation fails.
