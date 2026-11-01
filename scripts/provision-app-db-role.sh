#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

[ -f .env ] || { printf '[FAIL] .env is missing.\n' >&2; exit 1; }

set -a
# shellcheck disable=SC1091
source .env
set +a

: "${POSTGRES_USER:?POSTGRES_USER is required}"
: "${POSTGRES_DB:?POSTGRES_DB is required}"
: "${APP_DB_USER:?APP_DB_USER is required}"
: "${APP_DB_PASSWORD:?APP_DB_PASSWORD is required}"

case "$APP_DB_USER" in
    *[!a-zA-Z0-9_]*|'')
        printf '[FAIL] APP_DB_USER may contain only letters, numbers, and underscores.\n' >&2
        exit 1
        ;;
esac

if [ "$APP_DB_USER" = "$POSTGRES_USER" ] || [ "$APP_DB_USER" = "postgres" ]; then
    printf '[FAIL] APP_DB_USER must be a dedicated non-superuser role.\n' >&2
    exit 1
fi

# The database container receives APP_DB_* through Compose. Keep the password
# out of the host command line and let psql read it from the container env.
docker compose exec -T postgres sh -c '
exec psql \
    --username "$POSTGRES_USER" \
    --dbname "$POSTGRES_DB" \
    --set=ON_ERROR_STOP=1 \
    --set=app_db_user="$APP_DB_USER" \
    --set=app_db_password="$APP_DB_PASSWORD"
' <<'SQL'
SELECT format(
    'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD %L',
    :'app_db_user',
    :'app_db_password'
)
WHERE NOT EXISTS (
    SELECT 1 FROM pg_roles WHERE rolname = :'app_db_user'
) \gexec

SELECT format(
    'ALTER ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD %L',
    :'app_db_user',
    :'app_db_password'
) \gexec

SELECT format('ALTER DATABASE %I OWNER TO %I', current_database(), :'app_db_user') \gexec
SELECT format('ALTER SCHEMA public OWNER TO %I', :'app_db_user') \gexec

SELECT format('ALTER TABLE %I.%I OWNER TO %I', schemaname, tablename, :'app_db_user')
FROM pg_tables
WHERE schemaname = 'public'
\gexec

SELECT format('ALTER SEQUENCE %I.%I OWNER TO %I', sequence_schema, sequence_name, :'app_db_user')
FROM information_schema.sequences
WHERE sequence_schema = 'public'
\gexec

SELECT rolname, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls
FROM pg_roles
WHERE rolname = :'app_db_user';
SQL

printf '[OK] Application database role provisioned with non-superuser privileges.\n'
