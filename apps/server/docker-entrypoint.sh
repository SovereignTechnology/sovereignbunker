#!/bin/sh
set -e
# Secrets arrive as files (<VAR>_FILE, e.g. Compose `secrets:` under /run/secrets), never as
# container environment: Docker persists a container's environment on disk. Load them first, so
# both the migration below and the server see them.
# shellcheck source=apps/server/docker-file-env.sh
. "$(dirname "$0")/docker-file-env.sh"
sb_load_file_env || exit 1
# Apply pending migrations (idempotent — a no-op when the DB is already up to date).
# Replaces the old `prisma db push`, which could not run data-preserving migrations (e.g. adding a
# NOT NULL column to a populated table). Pre-existing databases were baselined for the initial
# schema + hash-refresh-tokens migrations via `prisma migrate resolve --applied`, so only new
# migrations run here.
npx prisma migrate deploy --schema=prisma/schema.prisma
exec node dist/main.js
