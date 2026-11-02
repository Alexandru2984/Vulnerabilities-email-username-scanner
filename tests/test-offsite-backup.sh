#!/usr/bin/env bash
set -euo pipefail
umask 077

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
test_dir="$(mktemp -d /tmp/recon-offsite-test.XXXXXX)"
cleanup() {
    find "$test_dir" -depth -delete
}
trap cleanup EXIT
mkdir "$test_dir/local" "$test_dir/remote" "$test_dir/empty"

# Exercise the real rclone copy/check implementation with a local-only alias.
# This fixture has no cloud credentials and makes no network requests.
export BACKUP_DIR="$test_dir/local"
export RCLONE_CONFIG_FILE="$test_dir/rclone.conf"
export RECON_BACKUP_REMOTE='fixture:recon-scanner'
printf '[fixture]\ntype = alias\nremote = %s/remote\n' "$test_dir" >"$RCLONE_CONFIG_FILE"
chmod 600 "$RCLONE_CONFIG_FILE"
archive_name="recon-$(date -u +%Y%m%dT%H%M%SZ).dump.age"
archive="$BACKUP_DIR/$archive_name"
printf 'encrypted-fixture-only\n' >"$archive"
sha256sum "$archive" >"$archive.sha256"
printf 'must-not-upload\n' >"$BACKUP_DIR/.env"
printf 'must-not-upload\n' >"$BACKUP_DIR/backup-age-identity.txt"
printf 'incomplete\n' >"$BACKUP_DIR/.recon-incomplete.dump.age.partial"
uploader="$ROOT_DIR/scripts/sync-backup-offsite.sh"

expect_failure() {
    if "$@" >"$test_dir/last-error.log" 2>&1; then
        printf '[FAIL] Expected rejection: %s\n' "$*" >&2
        exit 1
    fi
}

expect_failure env RECON_BACKUP_REMOTE=fixture: bash "$uploader"
printf '[OK] Remote roots are rejected.\n'
expect_failure env BACKUP_DIR="$test_dir/empty" bash "$uploader"
printf '[OK] Empty backup sets are rejected.\n'

bash "$uploader"
remote_dir="$test_dir/remote/recon-scanner"
cmp "$archive" "$remote_dir/$archive_name"
cmp "$archive.sha256" "$remote_dir/$archive_name.sha256"
[[ "$(find "$remote_dir" -type f | wc -l)" = 2 ]]
[[ -f "$BACKUP_DIR/offsite-status.json" ]]
printf '[OK] Only ciphertext/checksum pairs are uploaded and verified.\n'
status_digest="$(sha256sum "$BACKUP_DIR/offsite-status.json")"

# A same-name object with different bytes must never be overwritten.
printf 'tampered-fixture-only\n' >"$remote_dir/$archive_name"
expect_failure bash "$uploader"
[[ "$(sha256sum "$BACKUP_DIR/offsite-status.json")" = "$status_digest" ]]
[[ "$(head -n 1 "$remote_dir/$archive_name")" = 'tampered-fixture-only' ]]
printf '[OK] Remote corruption fails without overwriting data or success status.\n'

printf 'invalid-checksum\n' >"$archive.sha256"
expect_failure bash "$uploader"
[[ "$(sha256sum "$BACKUP_DIR/offsite-status.json")" = "$status_digest" ]]
sha256sum "$archive" >"$archive.sha256"
printf '[OK] Invalid local checksums fail closed.\n'

old_name='recon-20000101T000000Z.dump.age'
mv "$archive" "$BACKUP_DIR/$old_name"
mv "$archive.sha256" "$BACKUP_DIR/$old_name.sha256"
expect_failure bash "$uploader"
[[ "$(sha256sum "$BACKUP_DIR/offsite-status.json")" = "$status_digest" ]]
printf '[OK] Stale archives cannot masquerade as a fresh backup.\n'
