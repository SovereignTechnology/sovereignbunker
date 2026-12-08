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

SECRETS_DIR="$RUNTIME_DIRECTORY/secrets"
(umask 077 && mkdir -p "$SECRETS_DIR")
chmod 0700 "$SECRETS_DIR"
echo "writing secret files to $SECRETS_DIR:"
sb_write_secret_files "$SECRETS_DIR"

# Compose's environment: only non-secret keys from the credential, never a secret one (also drop
# any that leaked in from the caller's environment).
for k in "${SB_SECRET_KEYS[@]}"; do unset "$k"; done
for k in "${SB_ENV_ORDER[@]}"; do
  sb_is_secret_key "$k" && continue
  case "$k" in
    PATH | HOME | IFS | ENV | BASH_ENV | SHELLOPTS | BASHOPTS | LD_* | SB_SECRETS_DIR)
      echo "warning: ignoring $k from sovereignbunker.env (not a stack setting)" >&2
      continue
      ;;
  esac
  export "$k=${SB_ENV[$k]}"
done
export SB_SECRETS_DIR="$SECRETS_DIR"

exec docker compose --env-file /dev/null \
  -f "$SB_ROOT/docker-compose.yml" -f "$SB_ROOT/deploy/compose.systemd.yml" \
  "${COMPOSE_ARGS[@]}"
