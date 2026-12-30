#!/bin/sh
# Account recovery inside the server container, e.g.:
#   docker compose exec server ./recover-account.sh --user NAME --reset-password
# `docker compose exec` starts beside the entrypoint, not under it, so the database address still has
# to be read from its file here. No other secret is loaded: this command needs none.
set -e
cd "$(dirname "$0")"
# shellcheck source=apps/server/docker-file-env.sh
. ./docker-file-env.sh
sb_file_env DATABASE_URL || exit 1
exec node dist/cli/recover-account.js "$@"
