#!/usr/bin/env bash
# Launch the SovereignBunker compose stack with the TPM-unsealed environment.
#
# Expects to run under the sovereignbunker.service systemd unit, which sets
# LoadCredentialEncrypted=sovereignbunker.env:... so the decrypted env file exists at
# $CREDENTIALS_DIRECTORY/sovereignbunker.env (root-only tmpfs, gone at reboot).
#
# Usage: run-compose.sh [up|stop|restart|ps]   (default: up)
set -euo pipefail

CMD="${1:-up}"
case "$CMD" in
  up|stop|restart|ps) ;;
  *) echo "usage: run-compose.sh [up|stop|restart|ps]" >&2; exit 2 ;;
esac

: "${CREDENTIALS_DIRECTORY:?not running under systemd with LoadCredentialEncrypted — see docs/TPM-DEPLOY.md}"
CRED="$CREDENTIALS_DIRECTORY/sovereignbunker.env"
if [ ! -r "$CRED" ]; then
  echo "error: unsealed credential $CRED is missing/unreadable" >&2
  echo "did the unit's LoadCredentialEncrypted line fail? see: journalctl -u sovereignbunker -b" >&2
  exit 1
fi

set -a
# shellcheck source=/dev/null
. "$CRED"
set +a

: "${ENCRYPTION_KEY:?sovereignbunker.env is missing ENCRYPTION_KEY}"
: "${JWT_SECRET:?sovereignbunker.env is missing JWT_SECRET}"
: "${POSTGRES_PASSWORD:?sovereignbunker.env is missing POSTGRES_PASSWORD}"

exec docker compose -f "${COMPOSE_FILE:-/opt/sovereignbunker/docker-compose.yml}" "$CMD"
