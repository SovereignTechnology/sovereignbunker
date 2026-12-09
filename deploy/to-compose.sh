#!/usr/bin/env bash
# Leave the TPM unit for a plain Compose deployment: convert the sealed credential into the files
# plain Compose reads, all or nothing. Step 1 of "Removing the mechanism" in docs/TPM-DEPLOY.md.
#
#   <repo>/secrets   every secret key of the credential, as docker-compose.yml's secret files,
#                    INCLUDING NSEC_/TOTP_ENCRYPTION_KEY: the unit passed every key to the server,
#                    so a purpose key in the credential is in use, and dropping it would make every
#                    row encrypted under it unreadable
#   <repo>/.env      every non-secret setting, re-serialised as KEY='value' (read literally by both
#                    Compose and the unit's parser), plus COMPOSE_PROJECT_NAME=<the unit's project>
#
# The credential is decrypted into memory and parsed with the unit's own parser (comments are
# comments, whatever they contain); no plaintext copy is written anywhere but those two outputs.
# Nothing is written unless everything can be: it refuses an existing ./secrets or .env, a value
# plain Compose would read differently (holding ' or a newline, or ending in \), before writing;
# it writes to temporary names and renames at the end; on any failure it removes what THIS run
# created, never anything that existed before. It does not touch the unit: it prints step 2.
# Prints file and key names only, never a value.
#
# Usage (as root): deploy/to-compose.sh [--cred PATH]
#   --cred PATH   the sealed credential (default /etc/sovereignbunker/sovereignbunker.env.cred)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SB_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
# shellcheck source=deploy/lib-env.sh
. "$SCRIPT_DIR/lib-env.sh"

CRED="/etc/sovereignbunker/sovereignbunker.env.cred"
while [ $# -gt 0 ]; do
  case "$1" in
    --cred) CRED="${2:?--cred needs a path}"; shift 2 ;;
    -h | --help) sed -n '2,22p' "$0"; exit 0 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

die() { echo "error: $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root (sudo)"
command -v systemd-creds >/dev/null || die "systemd-creds not found"
sb_path_safe "$SB_ROOT" || die "refusing to write secrets into $SB_ROOT"
SECRETS="$SB_ROOT/secrets"
ENVF="$SB_ROOT/.env"

# Leftovers of a run that was killed (SIGKILL, power loss: no cleanup ran) hold plaintext secrets.
for p in "$SB_ROOT"/.secrets.tmp.* "$SB_ROOT"/.env.tmp.*; do
  [ -e "$p" ] || continue
  echo "warning: $p is left from an interrupted run and holds plaintext secrets: shred it (docs/TPM-DEPLOY.md, \"Removing the mechanism\")" >&2
done

# 1. Refuse before writing anything.
for p in "$SECRETS" "$ENVF"; do
  if [ -e "$p" ] || [ -L "$p" ]; then
    die "$p already exists. A ./secrets from before enrollment is not what the unit used, and a .env should have been shredded at the cut-over: move it aside (shred it once the new stack is checked), then re-run."
  fi
done

# 2. The credential, decrypted into a variable and parsed (never to a file).
plain="$(systemd-creds decrypt --name=sovereignbunker.env "$CRED" -)" || die "could not decrypt $CRED"
sb_env_load <(printf '%s\n' "$plain") || { unset plain; die "the decrypted credential was refused (see above)"; }
unset plain
sb_env_require POSTGRES_PASSWORD JWT_SECRET JWT_REFRESH_SECRET ENCRYPTION_KEY \
  || die "the credential lacks required secrets"
PROJECT="$(sb_project_name "$SB_ROOT")"
[ -n "$PROJECT" ] || die "could not derive a Compose project name"

# 3. The settings .env keeps: every non-secret key except the project name (written normalised
#    below) and what the unit never handed to Compose (sb_unit_ignored_key: COMPOSE_*, DOCKER_*,
#    shell and loader variables). Each must read the same in Compose:
#    single-quoted, so no ' and no newline, and no trailing \ (Compose would take \' as an escape).
KEEP=()
bad=0
for k in "${SB_ENV_ORDER[@]}"; do
  sb_is_secret_key "$k" && continue
  [ "$k" != COMPOSE_PROJECT_NAME ] || continue # written normalised below
  if sb_unit_ignored_key "$k"; then
    # COMPOSE_FILE, COMPOSE_PROFILES, DOCKER_HOST, ... in .env would steer every later plain
    # `docker compose` run in this directory (e.g. onto docker-compose.dev.yml).
    echo "warning: not copying $k (the unit never handed it to Compose; in .env it would steer Compose itself)" >&2
    continue
  fi
  v="${SB_ENV[$k]}"
  if [[ "$v" == *"'"* || "$v" == *$'\n'* || "$v" == *\\ ]]; then
    echo "error: $k: its value holds a ' or a newline, or ends in \\, so plain Compose would read it differently" >&2
    bad=1
  fi
  KEEP+=("$k")
done
[ "$bad" -eq 0 ] || die "nothing written; change those values (re-enroll), then re-run"

# 4. Write to temporary names; remove them, and whatever this run renamed into place, on failure.
TMP_SECRETS=""
TMP_ENV=""
MADE_SECRETS=0
MADE_ENV=0
shred_tree() { find "$1" -type f -exec shred -f -u -- {} + 2>/dev/null || true; rm -rf -- "$1"; }
cleanup() {
  local rc=$?
  [ "$rc" -ne 0 ] || return 0
  [ -z "$TMP_SECRETS" ] || [ ! -e "$TMP_SECRETS" ] || shred_tree "$TMP_SECRETS"
  [ -z "$TMP_ENV" ] || [ ! -e "$TMP_ENV" ] || shred -f -u -- "$TMP_ENV" || rm -f -- "$TMP_ENV"
  [ "$MADE_SECRETS" -eq 0 ] || shred_tree "$SECRETS"
  [ "$MADE_ENV" -eq 0 ] || shred -f -u -- "$ENVF" || rm -f -- "$ENVF"
  echo "error: conversion failed; removed everything this run wrote (nothing that existed before)" >&2
  exit "$rc"
}
trap cleanup EXIT

TMP_SECRETS="$(mktemp -d "$SB_ROOT/.secrets.tmp.XXXXXX")"
chown 0:0 -- "$TMP_SECRETS"
chmod 0700 -- "$TMP_SECRETS"
echo "writing secret files:"
sb_write_secret_files "$TMP_SECRETS" noclobber

TMP_ENV="$(umask 077 && mktemp "$SB_ROOT/.env.tmp.XXXXXX")"
{
  echo "# SovereignBunker settings, converted $(date -u +%Y-%m-%dT%H:%M:%SZ) from the TPM credential by"
  echo "# deploy/to-compose.sh. The secrets are in ./secrets."
  echo "COMPOSE_PROJECT_NAME=$PROJECT"
  for k in "${KEEP[@]}"; do printf "%s='%s'\n" "$k" "${SB_ENV[$k]}"; done
} >"$TMP_ENV"

# 5. Rename into place (never over anything: -T so a directory that appeared is not entered).
mv -n -T -- "$TMP_SECRETS" "$SECRETS"
[ ! -e "$TMP_SECRETS" ] || die "$SECRETS appeared while writing"
MADE_SECRETS=1
mv -n -T -- "$TMP_ENV" "$ENVF"
[ ! -e "$TMP_ENV" ] || die "$ENVF appeared while writing"
MADE_ENV=1
trap - EXIT

echo "converted: $SECRETS (every secret key, purpose keys included) and $ENVF (${#KEEP[@]} settings + COMPOSE_PROJECT_NAME=$PROJECT)"
echo "step 2 (stops the unit, starts plain Compose on the same project and volume):"
# cd first: a failed cd must stop it before the unit does. -f: never a COMPOSE_FILE from anywhere else;
# %q: a checkout path with spaces stays one argument.
echo "  cd $(printf %q "$SB_ROOT") && sudo systemctl disable --now sovereignbunker.service && sudo docker compose -p $PROJECT -f docker-compose.yml up --build -d"
