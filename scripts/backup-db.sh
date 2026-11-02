#!/usr/bin/env bash
set -euo pipefail

BACKUP_DIR="${BACKUP_DIR:-/home/micu/backups/recon}"
AGE_RECIPIENT_FILE="${AGE_RECIPIENT_FILE:-/home/micu/.config/recon-scanner/backup-age-recipient.txt}"
AGE_IDENTITY_FILE="${AGE_IDENTITY_FILE:-/home/micu/.config/recon-scanner/backup-age-identity.txt}"
BACKUP_RETENTION_DAYS="${BACKUP_RETENTION_DAYS:-30}"
POSTGRES_CONTAINER="${POSTGRES_CONTAINER:-recon_db}"

for command_name in age docker flock pg_restore sha256sum; do
    command -v "$command_name" >/dev/null 2>&1 || {
        printf '[FAIL] Required command is missing: %s\n' "$command_name" >&2
        exit 1
    }
done

case "$BACKUP_DIR" in
    /*) ;;
    *) printf '[FAIL] BACKUP_DIR must be an absolute path.\n' >&2; exit 1 ;;
esac

case "$BACKUP_DIR" in
    /|/home|/home/micu) printf '[FAIL] Refusing unsafe BACKUP_DIR: %s\n' "$BACKUP_DIR" >&2; exit 1 ;;
esac

if ! [[ "$BACKUP_RETENTION_DAYS" =~ ^[0-9]+$ ]] ||
    (( BACKUP_RETENTION_DAYS < 1 || BACKUP_RETENTION_DAYS > 3650 )); then
    printf '[FAIL] BACKUP_RETENTION_DAYS must be between 1 and 3650.\n' >&2
    exit 1
fi

[ -r "$AGE_RECIPIENT_FILE" ] || { printf '[FAIL] Missing age recipient file.\n' >&2; exit 1; }
[ -r "$AGE_IDENTITY_FILE" ] || { printf '[FAIL] Missing age identity file.\n' >&2; exit 1; }

if find "$AGE_IDENTITY_FILE" -maxdepth 0 -perm /077 -print -quit | grep -q .; then
    printf '[FAIL] The age identity must not be group/world accessible.\n' >&2
    exit 1
fi

recipient="$(sed -n '1p' "$AGE_RECIPIENT_FILE")"
[[ "$recipient" == age1* ]] || { printf '[FAIL] Invalid age recipient.\n' >&2; exit 1; }

umask 077
mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"

exec 9>"$BACKUP_DIR/.backup.lock"
flock -n 9 || { printf '[FAIL] Another backup is already running.\n' >&2; exit 1; }

docker inspect "$POSTGRES_CONTAINER" >/dev/null 2>&1 || {
    printf '[FAIL] PostgreSQL container is unavailable.\n' >&2
    exit 1
}

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
final_path="$BACKUP_DIR/recon-$stamp.dump.age"
partial_path="$BACKUP_DIR/.recon-$stamp.dump.age.partial"
checksum_path="$final_path.sha256"
checksum_partial="$checksum_path.partial"

cleanup_partial() {
    if [ -f "$partial_path" ]; then
        shred -u -- "$partial_path"
    fi
    if [ -f "$checksum_partial" ]; then
        shred -u -- "$checksum_partial"
    fi
}
trap cleanup_partial EXIT

docker exec "$POSTGRES_CONTAINER" sh -c \
    'exec pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" --format=custom --no-password' |
    age --recipient "$recipient" --output "$partial_path"

test -s "$partial_path"
age --decrypt --identity "$AGE_IDENTITY_FILE" "$partial_path" |
    pg_restore --list >/dev/null

chmod 600 "$partial_path"
mv "$partial_path" "$final_path"
sha256sum "$final_path" >"$checksum_partial"
chmod 600 "$checksum_partial"
mv "$checksum_partial" "$checksum_path"

# Retention is restricted to this backup's exact filename pattern and directory.
while IFS= read -r -d '' expired_backup; do
    checksum="$expired_backup.sha256"
    rm -- "$expired_backup"
    if [ -f "$checksum" ]; then
        rm -- "$checksum"
    fi
done < <(find "$BACKUP_DIR" -maxdepth 1 -type f -name 'recon-*.dump.age' \
    -mtime "+$BACKUP_RETENTION_DAYS" -print0)

trap - EXIT
printf '[OK] Encrypted backup created and validated: %s\n' "$final_path"
printf '[OK] SHA-256: %s\n' "$(cut -d ' ' -f 1 "$checksum_path")"
