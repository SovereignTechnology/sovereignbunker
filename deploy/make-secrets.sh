#!/usr/bin/env bash
# Create the secret files docker-compose.yml mounts (`secrets:`), or an env file for the TPM unit.
# Never overwrites an existing file. Prints file and key names only, never a value.
#
# Usage (as root, from the repo checkout):
#   deploy/make-secrets.sh [--dir DIR] [--with-purpose-keys]
#         generate new secrets into DIR
#   deploy/make-secrets.sh [--dir DIR] --from-env FILE [--keep-purpose-keys]
#         migration from the old env-var Compose setup: copy the secrets an existing .env holds
#         into DIR, with the SAME values
#   deploy/make-secrets.sh --write-env FILE [--with-purpose-keys]
#         generate new secrets into a NEW env file (first install of the TPM unit)
#   deploy/make-secrets.sh [--dir DIR] --to-env FILE
#         plain Compose -> TPM unit: copy the secret files in DIR into a NEW env file, with the
#         SAME values (never use --write-env for this: it makes a NEW ENCRYPTION_KEY)
# Options:
#   --dir DIR             default: <repo>/secrets (what docker-compose.yml reads unless
#                         SB_SECRETS_DIR says otherwise). Created 0700 root if missing; an existing
#                         DIR must be a real directory, root-owned, mode 0700 (never changed here).
#   --with-purpose-keys   also generate NSEC_ENCRYPTION_KEY and TOTP_ENCRYPTION_KEY (purpose-split
#                         AES keys). Without it their files are created EMPTY (= unset). Once set,
#                         never unset them: see .env.example and docs/KEY-MANAGEMENT.md.
#   --keep-purpose-keys   with --from-env: copy NSEC_/TOTP_ENCRYPTION_KEY too. REQUIRED for an env
#                         that comes from the TPM unit (which passes every key, so they are in
#                         effect: dropping them makes rows encrypted under them unreadable). The
#                         old env-var docker-compose.yml never passed them, so for its .env they
#                         were NOT in effect; copying them turns them on, and the server then
#                         re-encrypts every nsec under them (a backup holding only ENCRYPTION_KEY
#                         can no longer recover those). Default: their files are written empty and
#                         a warning names them.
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
TO_ENV=""
PURPOSE=0
KEEP_PURPOSE=0

while [ $# -gt 0 ]; do
  case "$1" in
    --dir) DIR="${2:?--dir needs a path}"; shift 2 ;;
    --from-env) FROM_ENV="${2:?--from-env needs a path}"; shift 2 ;;
    --write-env) WRITE_ENV="${2:?--write-env needs a path}"; shift 2 ;;
    --to-env) TO_ENV="${2:?--to-env needs a path}"; shift 2 ;;
    --with-purpose-keys) PURPOSE=1; shift ;;
    --keep-purpose-keys) KEEP_PURPOSE=1; shift ;;
    -h | --help) sed -n '2,36p' "$0"; exit 0 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

die() { echo "error: $*" >&2; exit 1; }

n=0
for m in "$FROM_ENV" "$WRITE_ENV" "$TO_ENV"; do [ -z "$m" ] || n=$((n + 1)); done
[ "$n" -le 1 ] || die "--from-env, --write-env and --to-env do not go together"
[ "$PURPOSE" -eq 0 ] || { [ -z "$FROM_ENV" ] && [ -z "$TO_ENV" ]; } || die "--with-purpose-keys only applies to newly generated secrets"
[ "$KEEP_PURPOSE" -eq 0 ] || [ -n "$FROM_ENV" ] || die "--keep-purpose-keys only applies to --from-env"
command -v openssl >/dev/null || die "openssl not found"

rand_b64() { openssl rand -base64 48 | tr -d '\n'; }

# write_env OUT: SB_ENV_ORDER/SB_ENV -> a NEW env file (0600), never overwriting anything.
write_env() {
  local out="$1" header="$2" tmp k
  { [ -e "$out" ] || [ -L "$out" ]; } && die "$out exists; refusing to overwrite it"
  tmp="$(umask 077 && mktemp "$(dirname -- "$out")/.sb-env.XXXXXX")"
  # The trap reads the path from a variable: a path is never re-parsed as shell code.
  SB_WRITE_ENV_TMP="$tmp"
  trap 'rm -f -- "${SB_WRITE_ENV_TMP-}"' EXIT
  {
    echo "# SovereignBunker secrets, $header $(date -u +%Y-%m-%dT%H:%M:%SZ) by deploy/make-secrets.sh."
    echo "# Add your non-secret settings (CORS_ORIGINS, WEBAUTHN_*, PUBLIC_BASE_URL, ...) below."
    for k in "${SB_ENV_ORDER[@]}"; do sb_env_render_line "$k" || exit 1; done
  } >"$tmp"
  chmod 0600 "$tmp"
  mv -n "$tmp" "$out"
  [ ! -e "$tmp" ] || die "$out appeared while writing; nothing overwritten"
  trap - EXIT
  echo "wrote $out (mode 0600) with: ${SB_ENV_ORDER[*]}"
}

if [ -n "$TO_ENV" ]; then
  # Files -> env, exact values (one trailing newline dropped, as the entrypoint does).
  [ "$(id -u)" -eq 0 ] || die "run as root (sudo): the secret files are root-only"
  sb_path_safe "$DIR" private || die "refusing to read secrets from $DIR"
  [ -d "$DIR" ] || die "$DIR is not a directory"
  SB_ENV=()
  SB_ENV_ORDER=()
  for pair in db_password:POSTGRES_PASSWORD jwt_secret:JWT_SECRET jwt_refresh_secret:JWT_REFRESH_SECRET \
    encryption_key:ENCRYPTION_KEY nsec_encryption_key:NSEC_ENCRYPTION_KEY totp_encryption_key:TOTP_ENCRYPTION_KEY; do
    f="${pair%%:*}" k="${pair#*:}"
    [ -f "$DIR/$f" ] && [ ! -L "$DIR/$f" ] || { case "$f" in nsec_* | totp_*) continue ;; esac; die "$DIR/$f is missing"; }
    v=""
    sb_read_secret_file "$DIR/$f" v || die "cannot read $DIR/$f"
    [ -n "$v" ] || { case "$f" in nsec_* | totp_*) continue ;; esac; die "$DIR/$f is empty"; }
    SB_ENV["$k"]="$v"
    SB_ENV_ORDER+=("$k")
  done
  write_env "$TO_ENV" "copied from $DIR"
  echo "check it with deploy/enroll-tpm.sh (it compares the env with $SB_ROOT/secrets) before you delete $DIR."
  exit 0
fi

if [ -n "$FROM_ENV" ]; then
  sb_env_load "$FROM_ENV" || die "$FROM_ENV was refused (see above)"
  sb_env_require POSTGRES_PASSWORD JWT_SECRET JWT_REFRESH_SECRET ENCRYPTION_KEY \
    || die "$FROM_ENV must set POSTGRES_PASSWORD, JWT_SECRET, JWT_REFRESH_SECRET and ENCRYPTION_KEY"
  for k in NSEC_ENCRYPTION_KEY TOTP_ENCRYPTION_KEY; do
    [ -n "${SB_ENV[$k]-}" ] || continue
    if [ "$KEEP_PURPOSE" -eq 1 ]; then
      echo "warning: copying $k. From the next start the server uses it: right for an env that came from the TPM unit (which passes every key), but the old env-var docker-compose.yml never passed it, so in that case it turns it on and the server re-encrypts every nsec under it. Back it up with ENCRYPTION_KEY before you start." >&2
    else
      echo "warning: NOT copying $k from $FROM_ENV: the old env-var docker-compose.yml never passed it to the server, so it was not in effect there. Its file is written empty (unset). If this env comes from the TPM unit, it WAS in effect: re-run with --keep-purpose-keys, or rows encrypted under it become unreadable." >&2
      unset 'SB_ENV[$k]'
    fi
  done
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
  write_env "$WRITE_ENV" "generated"
  exit 0
fi

[ "$(id -u)" -eq 0 ] || die "run as root (sudo): the files are chowned for the containers' users"
# Root-only directory: the server files are owned by uid 1001 for the container, and on the host
# that uid may be a real account, which must not reach them. Docker (root) mounts them regardless;
# run `docker compose` with sudo (docker-group membership is root-equivalent anyway).
sb_secret_dir_prepare "$DIR" || die "refusing to write secrets into $DIR"
echo "writing secret files to $DIR:"
sb_write_secret_files "$DIR" noclobber
[ -n "$FROM_ENV" ] && echo "now delete the secret lines from $FROM_ENV (docker-compose.yml no longer reads them)."
echo "done. Back up ENCRYPTION_KEY (and any purpose keys) offline: see docs/KEY-MANAGEMENT.md."
