#!/usr/bin/env bash
set -euo pipefail
umask 077

BACKUP_DIR="${BACKUP_DIR:-/home/micu/backups/recon}"
RCLONE_CONFIG_FILE="${RCLONE_CONFIG_FILE:-/home/micu/.config/rclone/rclone.conf}"
RECON_BACKUP_REMOTE="${RECON_BACKUP_REMOTE:-}"

fail() {
    printf '[FAIL] %s\n' "$*" >&2
    exit 1
}

for command_name in rclone flock sha256sum find mktemp date grep; do
    command -v "$command_name" >/dev/null 2>&1 || fail "Required command is missing: $command_name"
done

[[ "$BACKUP_DIR" = /* && -d "$BACKUP_DIR" && ! -L "$BACKUP_DIR" ]] || fail 'BACKUP_DIR must be an existing absolute directory.'
case "$BACKUP_DIR" in
    /|/home|/home/micu) fail 'Refusing a broad BACKUP_DIR.' ;;
esac
[[ -f "$RCLONE_CONFIG_FILE" && ! -L "$RCLONE_CONFIG_FILE" ]] || fail 'A regular rclone configuration file is required.'
[[ "$(stat -c '%a' "$RCLONE_CONFIG_FILE")" = 600 ]] || fail 'The rclone configuration must have mode 0600.'

# Always use a dedicated scanner prefix. Reject roots, traversal, flags, and
# characters that could make status/manifest serialization ambiguous.
[[ "$RECON_BACKUP_REMOTE" =~ ^[a-zA-Z0-9_-]+:([a-zA-Z0-9_-]+/)*recon-scanner$ ]] || \
    fail 'RECON_BACKUP_REMOTE must be a dedicated remote:.../recon-scanner prefix.'

# Coordinate with the local dump/retention task so files cannot disappear or
# change between checksum verification, upload, and the read-back check.
exec 9>"$BACKUP_DIR/.backup.lock"
flock -w 60 9 || fail 'Local backup is still busy.'

work_dir="$(mktemp -d "${TMPDIR:-/tmp}/recon-offsite.XXXXXX")"
cleanup() {
    find "$work_dir" -mindepth 1 -maxdepth 1 -type f -delete
    rmdir "$work_dir"
}
trap cleanup EXIT
manifest="$work_dir/files.txt"
: >"$manifest"
archive_count=0
recent_archive=0
now="$(date +%s)"

while IFS= read -r -d '' archive; do
    name="${archive##*/}"
    [[ "$name" =~ ^recon-[0-9]{8}T[0-9]{6}Z\.dump\.age$ ]] || continue
    checksum_path="$archive.sha256"
    [[ -f "$checksum_path" && ! -L "$checksum_path" ]] || fail "Missing regular checksum file for $name."
    read -r expected_digest _ <"$checksum_path" || fail "Invalid checksum for $name."
    [[ "$expected_digest" =~ ^[a-fA-F0-9]{64}$ ]] || fail "Invalid checksum for $name."
    actual_digest="$(sha256sum "$archive")"
    [[ "${actual_digest%% *}" = "$expected_digest" ]] || fail "Checksum mismatch for $name."
    stamp="${name#recon-}"
    archive_time="$(date --utc --date="${stamp:0:4}-${stamp:4:2}-${stamp:6:2}T${stamp:9:2}:${stamp:11:2}:${stamp:13:2}Z" +%s)" || fail "Invalid timestamp for $name."
    if (( archive_time <= now + 300 && now - archive_time <= 36 * 60 * 60 )); then
        recent_archive=1
    fi
    printf '%s\n%s.sha256\n' "$name" "$name" >>"$manifest"
    archive_count=$((archive_count + 1))
done < <(find "$BACKUP_DIR" -maxdepth 1 -type f -name 'recon-*.dump.age' -print0)

(( archive_count > 0 )) || fail 'No complete managed encrypted backups were found.'
(( recent_archive == 1 )) || fail 'No backup from the last 36 hours exists; check the local backup timer.'

rclone_options=(
    --config "$RCLONE_CONFIG_FILE"
    --contimeout 10s --timeout 60s
    --retries 2 --low-level-retries 2
    --max-duration 8m --cutoff-mode hard
    --transfers 2 --checkers 2 --tpslimit 2 --tpslimit-burst 1
    --bwlimit 8M
)

run_rclone() {
    local attempt exit_status delay
    local error_file="$work_dir/rclone-error.log"
    for attempt in 1 2 3; do
        if rclone "${rclone_options[@]}" "$@" 2>"$error_file"; then
            cat "$error_file" >&2
            return 0
        else
            exit_status=$?
        fi
        cat "$error_file" >&2

        # Backend construction can fail before rclone's transfer retries start.
        # Retry only recognized throttling errors; integrity/auth failures are
        # terminal and must never turn into a false success marker.
        if (( attempt == 3 )) || ! grep -Eq \
            'rateLimitExceeded|userRateLimitExceeded|RATE_LIMIT_EXCEEDED|Too Many Requests' \
            "$error_file"; then
            return "$exit_status"
        fi
        delay=$((15 * attempt))
        printf '[WARN] Remote API throttled; retrying in %ss (attempt %s/3).\n' \
            "$delay" "$((attempt + 1))" >&2
        sleep "$delay"
    done
}

# copy (never sync/move/delete) plus --immutable preserves remote history.
# The explicit manifest excludes private keys, .env, tokens, and partial dumps.
run_rclone copy "$BACKUP_DIR" "$RECON_BACKUP_REMOTE" \
    --files-from "$manifest" --immutable --checksum
run_rclone check "$BACKUP_DIR" "$RECON_BACKUP_REMOTE" \
    --files-from "$manifest" --one-way --download

# Publish success only after downloading and comparing all selected ciphertext.
status_path="$BACKUP_DIR/offsite-status.json"
status_partial="$BACKUP_DIR/.offsite-status.json.partial"
printf '{"verified_at":"%s","remote":"%s","archive_count":%s,"download_verified":true}\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$RECON_BACKUP_REMOTE" "$archive_count" >"$status_partial"
chmod 600 "$status_partial"
mv "$status_partial" "$status_path"
printf '[OK] Off-host upload and download verification passed: archives=%s\n' "$archive_count"
