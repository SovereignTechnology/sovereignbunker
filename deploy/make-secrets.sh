#!/usr/bin/env bash
# Create the secret files docker-compose.yml mounts (`secrets:`), or a fresh env file for the TPM
# unit. Never overwrites an existing file. Prints file names only, never a value.
#
# Usage (as root, from the repo checkout):
#   deploy/make-secrets.sh [--dir DIR]                    generate new secrets into DIR
#   deploy/make-secrets.sh [--dir DIR] --from-env FILE    migration: copy the secrets an existing
#                                                         .env holds into DIR (same values)
#   deploy/make-secrets.sh --write-env FILE               generate new secrets into a NEW env file
#                                                         (for deploy/enroll-tpm.sh); add your other
#                                                         settings to it afterwards
# Options:
#   --dir DIR             default: <repo>/secrets (what docker-compose.yml reads unless
#                         SB_SECRETS_DIR says otherwise)
#   --with-purpose-keys   also generate NSEC_ENCRYPTION_KEY and TOTP_ENCRYPTION_KEY (purpose-split
#                         AES keys). Without it their files are created EMPTY (= unset). Once set,
#                         never unset them: see .env.example and docs/KEY-MANAGEMENT.md.
#
# Files (mode 0400): db_password (owner root: the postgres entrypoint reads it as root),
# database_url, jwt_secret, jwt_refresh_secret, encryption_key, nsec_encryption_key,
# totp_encryption_key (owner uid 1001, the server image's `bunker` user). The postgres password is
# hex, so the URL needs no escaping. With --from-env, the postgres password is copied as is: an
# existing pgdata volume keeps the password it was initialised with, so this must be that value.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SB_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
# shellcheck source=deploy/lib-env.sh
. "$SCRIPT_DIR/lib-env.sh"

DIR="$SB_ROOT/secrets"
FROM_ENV=""
WRITE_ENV=""
PURPOSE=0

while [ $# -gt 0 ]; do
  case "$1" in
    --dir) DIR="${2:?--dir needs a path}"; shift 2 ;;
    --from-env) FROM_ENV="${2:?--from-env needs a path}"; shift 2 ;;
    --write-env) WRITE_ENV="${2:?--write-env needs a path}"; shift 2 ;;
    --with-purpose-keys) PURPOSE=1; shift ;;
    -h | --help) sed -n '2,25p' "$0"; exit 0 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

die() { echo "error: $*" >&2; exit 1; }

[ -z "$FROM_ENV" ] || [ -z "$WRITE_ENV" ] || die "--from-env and --write-env do not go together"
[ -z "$FROM_ENV" ] || [ "$PURPOSE" -eq 0 ] || die "--with-purpose-keys only applies to newly generated secrets"
command -v openssl >/dev/null || die "openssl not found"

rand_b64() { openssl rand -base64 48 | tr -d '\n'; }

if [ -n "$FROM_ENV" ]; then
  sb_env_load "$FROM_ENV" || die "$FROM_ENV was refused (see above)"
  sb_env_require POSTGRES_PASSWORD JWT_SECRET JWT_REFRESH_SECRET ENCRYPTION_KEY \
    || die "$FROM_ENV must set POSTGRES_PASSWORD, JWT_SECRET, JWT_REFRESH_SECRET and ENCRYPTION_KEY"
else
  SB_ENV=()
  SB_ENV_ORDER=(POSTGRES_PASSWORD JWT_SECRET JWT_REFRESH_SECRET ENCRYPTION_KEY)
  SB_ENV[POSTGRES_PASSWORD]="$(openssl rand -hex 24)"
  SB_ENV[JWT_SECRET]="$(rand_b64)"
  SB_ENV[JWT_REFRESH_SECRET]="$(rand_b64)"
  SB_ENV[ENCRYPTION_KEY]="$(rand_b64)"
  if [ "$PURPOSE" -eq 1 ]; then
    SB_ENV_ORDER+=(NSEC_ENCRYPTION_KEY TOTP_ENCRYPTION_KEY)
    SB_ENV[NSEC_ENCRYPTION_KEY]="$(rand_b64)"
    SB_ENV[TOTP_ENCRYPTION_KEY]="$(rand_b64)"
  fi
  # A short or empty value means openssl failed: never write a weak secret.
  for k in "${SB_ENV_ORDER[@]}"; do
    [ "${#SB_ENV[$k]}" -ge 48 ] || die "generating $k failed"
  done
fi

if [ -n "$WRITE_ENV" ]; then
  { [ -e "$WRITE_ENV" ] || [ -L "$WRITE_ENV" ]; } && die "$WRITE_ENV exists; refusing to overwrite it"
  TMP="$(umask 077 && mktemp "$(dirname -- "$WRITE_ENV")/.sb-env.XXXXXX")"
  trap 'rm -f "$TMP"' EXIT
  {
    echo "# SovereignBunker secrets, generated $(date -u +%Y-%m-%dT%H:%M:%SZ) by deploy/make-secrets.sh."
    echo "# Add your non-secret settings (CORS_ORIGINS, WEBAUTHN_*, PUBLIC_BASE_URL, ...) below."
    for k in "${SB_ENV_ORDER[@]}"; do sb_env_render_line "$k"; done
  } >"$TMP"
  chmod 0600 "$TMP"
  mv -n "$TMP" "$WRITE_ENV"
  [ ! -e "$TMP" ] || die "$WRITE_ENV appeared while writing; nothing overwritten"
  trap - EXIT
  echo "wrote $WRITE_ENV (mode 0600) with: ${SB_ENV_ORDER[*]}"
  exit 0
fi

[ "$(id -u)" -eq 0 ] || die "run as root (sudo): the files are chowned for the containers' users"
if [ ! -d "$DIR" ]; then
  (umask 077 && mkdir -p "$DIR")
fi
# Root-only directory: the server files are owned by uid 1001 for the container, and on the host
# that uid may be a real account, which must not reach them. Docker (root) mounts them regardless;
# run `docker compose` with sudo (docker-group membership is root-equivalent anyway).
chown 0:0 "$DIR"
chmod 0700 "$DIR"
echo "writing secret files to $DIR:"
sb_write_secret_files "$DIR" noclobber
[ -n "$FROM_ENV" ] && echo "now delete the secret lines from $FROM_ENV (docker-compose.yml no longer reads them)."
echo "done. Back up ENCRYPTION_KEY (and any purpose keys) offline: see docs/KEY-MANAGEMENT.md."
