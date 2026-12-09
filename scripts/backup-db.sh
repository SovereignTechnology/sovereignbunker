#!/usr/bin/env bash
# Encrypted Postgres backup for SovereignBunker.
#
# What it dumps: the full application database (users, sessions, encrypted nsecs,
# connections, logs) via pg_dump.
# What it does NOT include: .env / secrets / encryption keys — those are deliberately
# out of band (see docs/BACKUP.md). The dump is ciphertext-safe but still sensitive:
# treat the output files like the database itself.
#
# Encryption: the dump is piped through `age` (https://age-encryption.org) to a public
# recipient key. The matching private key never lives on the machine that produces the
# backup — keep it offline (password manager, hardware token, or an offline host).
#
# Usage:
#   BACKUP_AGE_RECIPIENT=age1... ./scripts/backup-db.sh [--out DIR] [--keep N]
#
#   BACKUP_AGE_RECIPIENT       age public key (age1...), or set BACKUP_AGE_RECIPIENT_FILE to a file containing it
#   BACKUP_AGE_RECIPIENT_FILE  path to a file containing the age recipient (default: unset)
#   BACKUP_DIR                 output directory (default: ./backups)
#   BACKUP_KEEP                number of newest backups to keep (default: 14, 0 = keep all)
#   DATABASE_URL               if set, dump via pg_dump from this URL instead of docker compose
#   COMPOSE_FILE               compose file to use for `docker compose exec` (default: docker-compose.yml)
#   COMPOSE_PROJECT_NAME       Compose project of the running stack. Unset: Compose picks it as usual
#                              (a COMPOSE_PROJECT_NAME in .env, else the compose file's directory
#                              name, which is also the TPM unit's default). Set it to the unit env's
#                              COMPOSE_PROJECT_NAME if that sets one; it is normalised as the unit does.
#   DB_CONTAINER               name of a running postgres container to exec into (no local pg_dump needed)
#   DB_SERVICE                 compose service name holding postgres (default: db)
#   DB_USER / DB_NAME          credentials/db for the compose path (default: bunker46 / bunker46)
set -euo pipefail

cd "$(dirname "$0")/.."

BACKUP_DIR="${BACKUP_DIR:-backups}"
KEEP="${BACKUP_KEEP:-14}"
COMPOSE_FILE="${COMPOSE_FILE:-docker-compose.yml}"
DB_SERVICE="${DB_SERVICE:-db}"
# -p only for a project named by the caller, normalised as deploy/run-compose.sh does
# (sb_project_name: lowercase, [a-z0-9_-], no leading -/_); otherwise Compose resolves it itself.
PROJECT_ARGS=()
if [ -n "${COMPOSE_PROJECT_NAME:-}" ]; then
  PROJECT="$(printf '%s' "$COMPOSE_PROJECT_NAME" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9_-')"
  while [[ "$PROJECT" == [-_]* ]]; do PROJECT="${PROJECT:1}"; done
  [ -n "$PROJECT" ] || { echo "error: COMPOSE_PROJECT_NAME has no valid characters" >&2; exit 2; }
  PROJECT_ARGS=(-p "$PROJECT")
fi
DB_USER="${DB_USER:-bunker46}"
DB_NAME="${DB_NAME:-bunker46}"

while [ $# -gt 0 ]; do
  case "$1" in
    --out) BACKUP_DIR="$2"; shift 2;;
    --keep) KEEP="$2"; shift 2;;
    -h|--help) sed -n '2,30p' "$0"; exit 0;;
    *) echo "unknown arg: $1" >&2; exit 2;;
  esac
done

RECIPIENT="${BACKUP_AGE_RECIPIENT:-}"
if [ -z "$RECIPIENT" ] && [ -n "${BACKUP_AGE_RECIPIENT_FILE:-}" ]; then
  RECIPIENT="$(tr -d '[:space:]' < "${BACKUP_AGE_RECIPIENT_FILE}")"
fi
if [ -z "$RECIPIENT" ]; then
  echo "error: set BACKUP_AGE_RECIPIENT (age1... public key) or BACKUP_AGE_RECIPIENT_FILE" >&2
  exit 2
fi

if ! command -v age >/dev/null 2>&1; then
  echo "error: 'age' is not installed (https://age-encryption.org, or: apt/apk install age)" >&2
  exit 2
fi

umask 077
mkdir -p "$BACKUP_DIR"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="$BACKUP_DIR/bunker46-${STAMP}.sql.age"
TMP_OUT="$(mktemp "${TMPDIR:-/tmp}/bunker46-backup.XXXXXX.age")"
trap 'rm -f "$TMP_OUT"' EXIT

echo "dumping database -> $OUT" >&2
DUMP_CMD=()
if [ -n "${DATABASE_URL:-}" ]; then
  # An explicit URL means the operator asked for THIS database — never silently fall back.
  if ! command -v pg_dump >/dev/null 2>&1; then
    echo "error: DATABASE_URL is set but pg_dump is not installed (install postgresql-client)" >&2
    exit 2
  fi
  DUMP_CMD=(pg_dump --no-owner --no-privileges --format=plain "$DATABASE_URL")
elif [ -n "${DB_CONTAINER:-}" ]; then
  # Direct exec into a running container (podman or docker); use when the host has no pg_dump.
  RUNTIME="$(command -v docker || command -v podman || true)"
  if [ -z "$RUNTIME" ]; then
    echo "error: DB_CONTAINER set but neither docker nor podman is on PATH" >&2
    exit 2
  fi
  DUMP_CMD=("$RUNTIME" exec "$DB_CONTAINER" pg_dump -U "$DB_USER" --no-owner --no-privileges --format=plain "$DB_NAME")
elif command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
  DUMP_CMD=(docker compose ${PROJECT_ARGS[@]+"${PROJECT_ARGS[@]}"} -f "$COMPOSE_FILE" exec -T "$DB_SERVICE" pg_dump -U "$DB_USER" --no-owner --no-privileges --format=plain "$DB_NAME")
else
  echo "error: no way to reach Postgres — set DATABASE_URL (host has pg_dump), DB_CONTAINER (container name), or run via docker compose" >&2
  exit 2
fi
if ! "${DUMP_CMD[@]}" | age -r "$RECIPIENT" -o "$TMP_OUT"; then
  echo "error: dump/encrypt failed — no backup written (leftover temp removed)" >&2
  exit 1
fi
if [ ! -s "$TMP_OUT" ]; then
  echo "error: backup file is empty — aborting" >&2
  exit 1
fi
mv -- "$TMP_OUT" "$OUT"
trap - EXIT
echo "wrote $(du -h "$OUT" | cut -f1)  $OUT" >&2

# Retention: keep the newest KEEP files, delete the rest. KEEP must be a non-negative
# base-10 integer; 00/00-padded values are normalized ("00" == 0 == keep forever).
case "$KEEP" in
  ''|*[!0-9]*)
    echo "error: BACKUP_KEEP/--keep must be a non-negative integer (got '$KEEP')" >&2
    exit 2
    ;;
esac
KEEP=$((10#$KEEP))
if [ "$KEEP" != "0" ]; then
  # shellcheck disable=SC2012
  ls -1t "$BACKUP_DIR"/bunker46-*.sql.age 2>/dev/null | tail -n +$((KEEP + 1)) | while read -r old; do
    rm -- "$old"
    echo "pruned $old" >&2
  done || true
fi
