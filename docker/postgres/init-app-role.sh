#!/usr/bin/env bash
set -euo pipefail

: "${POSTGRES_USER:?POSTGRES_USER is required}"
: "${POSTGRES_DB:?POSTGRES_DB is required}"
: "${APP_DB_USER:?APP_DB_USER is required}"
: "${APP_DB_PASSWORD:?APP_DB_PASSWORD is required}"

case "$APP_DB_USER" in
    *[!a-zA-Z0-9_]*|'')
        printf 'APP_DB_USER may contain only letters, numbers, and underscores.\n' >&2
        exit 1
        ;;
esac

if [ "$APP_DB_USER" = "$POSTGRES_USER" ] || [ "$APP_DB_USER" = "postgres" ]; then
    printf 'APP_DB_USER must be a dedicated non-superuser role.\n' >&2
    exit 1
fi

psql \
    --username "$POSTGRES_USER" \
    --dbname "$POSTGRES_DB" \
    --set=ON_ERROR_STOP=1 \
    --set=app_db_user="$APP_DB_USER" \
    --set=app_db_password="$APP_DB_PASSWORD" <<'SQL'
SELECT format(
    'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD %L',
    :'app_db_user',
    :'app_db_password'
)
WHERE NOT EXISTS (
    SELECT 1 FROM pg_roles WHERE rolname = :'app_db_user'
) \gexec

SELECT format('ALTER DATABASE %I OWNER TO %I', current_database(), :'app_db_user') \gexec
SELECT format('ALTER SCHEMA public OWNER TO %I', :'app_db_user') \gexec
SQL
