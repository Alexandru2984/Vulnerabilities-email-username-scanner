# Verified off-host backups

The uploader is `scripts/sync-backup-offsite.sh`. It copies only completed
`recon-YYYYMMDDTHHMMSSZ.dump.age` archives and their `.sha256` files to a dedicated
`recon-scanner` prefix in an existing rclone remote. The age private key, rclone
credentials, application `.env`, partial dumps, and status files are excluded.

## Guarantees and limits

- Local SHA-256 checks must pass before any upload starts.
- At least one archive must have a filename timestamp within the last 36 hours.
- The uploader shares the local backup lock, preventing retention races.
- `copy --immutable` refuses differing existing objects; it never runs a remote
  sync, purge, move, or delete. This is a client-side guard, not storage Object
  Lock or protection against a stolen cloud credential.
- `check --one-way --download` compares remote ciphertext with the local files.
  Extra remote history is preserved. A success marker is published only after
  every selected pair passes the download check.
- Transfers are limited to two workers and 8 MiB/s, with bounded retries and
  timeouts. Each run rechecks the locally retained archives; budget for that
  read traffic as the database grows.
- Initialization throttling is retried up to three times per command, with
  15-second and 30-second backoff. Only recognized rate-limit errors trigger
  these retries; permission and integrity errors fail immediately. No success
  marker is refreshed when retries run out.
- Remote retention is deliberately not pruned by the VPS. Set any retention or
  write-once policy through a separately administered storage policy.
- Keep the age identity and storage recovery credentials in an independent
  offline/password-manager location. Do not store them alongside the archives.

Rclone documents the behavior of
[`copy`](https://rclone.org/commands/rclone_copy/) and
[`check --download`](https://rclone.org/commands/rclone_check/).

## Configure and verify before enabling the timer

Copy `deploy/recon-backup-offsite.env.example` to
`/home/micu/.config/recon-scanner/offsite.env` with mode `0600`. Set a real,
existing destination, for example `r2:YOUR_BACKUP_BUCKET/recon-scanner` or
`gdrive-vps-crypt:recon-scanner`. Never point at a remote or bucket root.

The rclone configuration must be a regular mode-`0600` file. The service allows
the existing rclone config directory to be updated for OAuth token refresh,
but hides the age private key and application `.env` from the upload process.

Run a fresh local backup and the configured upload:

```bash
bash scripts/backup-db.sh
set -a
. /home/micu/.config/recon-scanner/offsite.env
set +a
bash scripts/sync-backup-offsite.sh
```

After a successful cloud upload and download verification:

```bash
sudo install -m 0644 deploy/systemd/recon-backup-offsite.service /etc/systemd/system/
sudo install -m 0644 deploy/systemd/recon-backup-offsite.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl start recon-backup-offsite.service
sudo systemctl enable --now recon-backup-offsite.timer
```

The local backup runs at 03:20 with up to 20 minutes of jitter. The off-host
copy runs at 04:10 with up to 10 minutes of jitter, Europe/Bucharest, and catches
up after downtime. Check `systemctl status recon-backup-offsite.service` and
`/home/micu/backups/recon/offsite-status.json`. An enabled timer alone is not
evidence of a successful copy; monitor service failures and marker age.

Planning targets: daily backups/copies give a nominal RPO of about 24 hours
plus scheduling/transfer delay. RTO remains unmeasured until a full replacement
VPS recovery drill is timed.

## Recovery drill from remote

Download a selected encrypted archive and checksum into a fresh private
directory under `/home/micu/backups/recon`. Compare the archive SHA-256 with
the digest in its sidecar. Do not overwrite an existing local archive.

Run `scripts/verify-backup-restore.sh` with `BACKUP_DIR` set to that fresh
directory and the archive path as its argument. The drill decrypts into an
isolated PostgreSQL database, checks restored tables/migrations, and drops only
its own temporary database. A production restore requires a separate recovery
decision and the original role/secret configuration.

## Observed configuration, 2026-11-02

The existing remotes are `gdrive`, `gdrive-vps-crypt`, and `r2`.

- Google Drive intermittently allowed listings but returned `403` with
  `RATE_LIMIT_EXCEEDED` and `defaultPerMinutePerProject` on other requests.
  These errors concern API query quotas, not occupied storage. Its
  shared OAuth client is also being retired; rclone now requires an
  [owner-managed client ID](https://rclone.org/drive/#making-your-own-client-id).
- R2 rejected account-level `ListBuckets`. This can be consistent with a
  bucket-scoped credential; it does not prove that access to an intended bucket
  is broken. The bucket name is needed before a scoped probe/upload.
- Off-host activation remains pending until a destination passes a real upload
  and download check. Independent key custody remains unverified.

Local regression coverage is available with `make test-backup`; it uses real
rclone with an isolated local alias and makes no cloud requests.

## Migrate the scanner to an owner-managed Drive client

1. In the owner's Google Cloud account, select or create the intended project
   and enable Google Drive API. Configure the OAuth consent screen and create
   an OAuth client of the Desktop application type using
   [rclone's current instructions](https://rclone.org/drive/#making-your-own-client-id).
2. Download the client JSON into a private mode-`0600` file on the VPS, for
   example `/home/micu/.config/recon-scanner/drive-oauth-client.json`. Do not send
   the JSON, client secret, or tokens through chat or commit them to Git.
3. Configure a scanner-only rclone profile at
   `/home/micu/.config/rclone/recon-scanner.conf`, mode `0600`. Authorize a new
   Drive remote with that client and the owner's actual Google account. Use
   rclone's interactive configuration so credentials do not enter shell history
   or command-line arguments. Keep the existing shared profile untouched for
   the other hosted applications.
4. Preserve the existing crypt settings/passwords and point the scanner's crypt
   remote at the new Drive remote and existing encrypted backup directory.
   Changing the OAuth client needs fresh authorization, not a copied old token.
   Do not regenerate the crypt passwords or age recovery identity.
5. For this headless VPS, complete Google's consent using
   [rclone's remote authorization flow](https://rclone.org/remote_setup/) from a
   device with a browser. Any callback SSH forwarding must stay on loopback;
   do not expose a public authentication listener.
6. Set `RCLONE_CONFIG_FILE` in the private offsite environment file to the new
   profile. Run upload, download verification, and an off-host restore drill
   before enabling the timer. Check again after access-token refresh so that
   unattended authentication is demonstrated.

Do not depend on a seven-day test token for unattended backups. Google documents
that external applications in Testing normally issue refresh tokens that expire
after seven days when requesting Drive scopes. Complete the applicable
[OAuth publishing requirements](https://developers.google.com/identity/protocols/oauth2)
for this account/application before treating the profile as a durable backup
credential. Account consent and the Google Cloud project choice require the
owner; the VPS tunnel credential does not provide those capabilities.
