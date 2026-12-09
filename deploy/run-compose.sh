#!/usr/bin/env bash
# Launch the SovereignBunker compose stack from the TPM-unsealed credential.
#
# Runs under deploy/sovereignbunker.service, which sets:
#   LoadCredentialEncrypted=sovereignbunker.env:...  -> $CREDENTIALS_DIRECTORY/sovereignbunker.env
#                                                       (root-only, unsealed by systemd, never on disk)
#   RuntimeDirectory=sovereignbunker                 -> $RUNTIME_DIRECTORY (tmpfs under /run, 0700,
#                                                       removed by systemd when the unit stops)
#
# The env file is PARSED (deploy/lib-env.sh, Compose dotenv rules), never sourced. Secret keys are
# written as files into $RUNTIME_DIRECTORY/secrets and mounted by Compose (docker-compose.yml
# `secrets:`); they are never exported, so they never reach a container's environment, which
# Docker would store on disk. Only the non-secret keys are exported for Compose interpolation.
# A plaintext .env left in the project directory is ignored (--env-file /dev/null).
#
# Usage: run-compose.sh up [-d] | stop | down [-v] | ps
#   up      foreground, --abort-on-container-exit (what the unit runs; systemd restarts the stack)
#   up -d   detached (tests and manual runs; the unit never uses it)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SB_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
# shellcheck source=deploy/lib-env.sh
. "$SCRIPT_DIR/lib-env.sh"

usage() { echo "usage: run-compose.sh up [-d] | stop | down [-v] | ps" >&2; exit 2; }

CMD="${1:-up}"
[ $# -gt 0 ] && shift
case "$CMD" in
  up)
    if [ $# -eq 0 ]; then
      COMPOSE_ARGS=(up --abort-on-container-exit)
    elif [ $# -eq 1 ] && [ "$1" = "-d" ]; then
      COMPOSE_ARGS=(up -d)
    else
      usage
    fi
    ;;
  down)
    if [ $# -eq 0 ]; then COMPOSE_ARGS=(down)
    elif [ $# -eq 1 ] && [ "$1" = "-v" ]; then COMPOSE_ARGS=(down -v)
    else usage
    fi
    ;;
  stop | ps)
    [ $# -eq 0 ] || usage
    COMPOSE_ARGS=("$CMD")
    ;;
  *) usage ;;
esac

: "${CREDENTIALS_DIRECTORY:?not running under systemd with LoadCredentialEncrypted — see docs/TPM-DEPLOY.md}"
: "${RUNTIME_DIRECTORY:?not running under systemd with RuntimeDirectory= — see deploy/sovereignbunker.service}"
case "$RUNTIME_DIRECTORY" in
  *:*) echo "error: RUNTIME_DIRECTORY lists several directories; the unit must set exactly one" >&2; exit 1 ;;
  /*) ;;
  *) echo "error: RUNTIME_DIRECTORY must be an absolute path" >&2; exit 1 ;;
esac
CRED="$CREDENTIALS_DIRECTORY/sovereignbunker.env"
if [ ! -r "$CRED" ]; then
  echo "error: unsealed credential $CRED is missing/unreadable" >&2
  echo "did the unit's LoadCredentialEncrypted line fail? see: journalctl -u sovereignbunker -b" >&2
  exit 1
fi

sb_env_load "$CRED" || { echo "error: sovereignbunker.env was refused (see above); re-enroll a fixed file" >&2; exit 1; }
sb_env_require POSTGRES_PASSWORD JWT_SECRET JWT_REFRESH_SECRET ENCRYPTION_KEY \
  || { echo "error: sovereignbunker.env lacks required secrets" >&2; exit 1; }

# Read from the caller (the unit) before anything from the credential is applied; the credential's
# keys only ever reach Compose's environment through `env` below, never this shell's variables.
STATE_DIR="${SB_STATE_DIR:-/etc/sovereignbunker}"
MARKER="$STATE_DIR/allow-new-database"

# The project name is fixed here (-p), from COMPOSE_PROJECT_NAME in the env or the checkout's
# directory name, and the database volume it implies must already exist: a moved or renamed
# checkout would otherwise start on a NEW, EMPTY database, with first-account registration open.
# Only enroll-tpm.sh's first-install marker, which names the project it was written for, lets `up`
# create it. The marker is dropped only once that volume exists (whoever created it, on any
# command), so a first `up` that fails before Compose creates the volume can simply be retried.
PROJECT="$(sb_project_name "$SB_ROOT")"
[ -n "$PROJECT" ] || { echo "error: could not derive a Compose project name" >&2; exit 1; }
# `docker volume inspect` also fails when dockerd is down: never read that as "no volume".
docker info >/dev/null 2>&1 || { echo "error: docker is not reachable (docker info failed)" >&2; exit 1; }
if docker volume inspect "${PROJECT}_pgdata" >/dev/null 2>&1; then
  rm -f -- "$MARKER"
elif [ "$CMD" = up ]; then
  marker_project=""
  [ ! -f "$MARKER" ] || IFS= read -r marker_project <"$MARKER" || true
  if [ -n "$marker_project" ] && [ "$marker_project" = "$PROJECT" ]; then
    echo "creating a NEW database volume ${PROJECT}_pgdata (first start after enrollment)"
  else
    echo "error: database volume ${PROJECT}_pgdata does not exist, and no first-install marker for project" >&2
    echo "'$PROJECT' ($MARKER)." >&2
    echo "A moved or renamed checkout changes the Compose project name: set COMPOSE_PROJECT_NAME in the" >&2
    echo "env to the old one (docker volume ls | grep _pgdata) and re-enroll. A real new install: re-run" >&2
    echo "deploy/enroll-tpm.sh, which allows one new database." >&2
    exit 1
  fi
fi

sb_path_safe "$RUNTIME_DIRECTORY" private || { echo "error: refusing to use RUNTIME_DIRECTORY" >&2; exit 1; }
SECRETS_DIR="$RUNTIME_DIRECTORY/secrets"
sb_secret_dir_prepare "$SECRETS_DIR" || { echo "error: refusing to write secrets into $SECRETS_DIR" >&2; exit 1; }
echo "writing secret files to $SECRETS_DIR:"
sb_write_secret_files "$SECRETS_DIR"

# Compose's environment: only non-secret keys from the credential, never a secret one (also drop
# any that leaked in from the caller's environment). They are passed through `env`, so a key in the
# credential cannot overwrite one of this script's own variables (SB_ROOT, PROJECT, ...).
for k in "${SB_SECRET_KEYS[@]}"; do unset "$k"; done
STACK_ENV=()
for k in "${SB_ENV_ORDER[@]}"; do
  sb_is_secret_key "$k" && continue
  [ "$k" != COMPOSE_PROJECT_NAME ] || continue # applied as -p above
  if sb_unit_ignored_key "$k"; then
    echo "warning: ignoring $k from sovereignbunker.env (not a stack setting; Compose and Docker are steered by this script only)" >&2
    continue
  fi
  STACK_ENV+=("$k=${SB_ENV[$k]}")
done
STACK_ENV+=("SB_SECRETS_DIR=$SECRETS_DIR")

exec env "${STACK_ENV[@]}" docker compose --env-file /dev/null -p "$PROJECT" \
  -f "$SB_ROOT/docker-compose.yml" -f "$SB_ROOT/deploy/compose.systemd.yml" \
  "${COMPOSE_ARGS[@]}"
