#!/usr/bin/env bash
# End-to-end smoke test of the TPM unit's path, without a TPM: the same run-compose.sh the unit runs,
# with CREDENTIALS_DIRECTORY / RUNTIME_DIRECTORY pointed at temp dirs. Builds and starts the real
# stack, then checks that no secret reaches a container's environment or Docker's on-disk container
# state, that the API answers, that the web port is on loopback only, that Docker will not restart
# the containers by itself, and that scripts/backup-db.sh works with no secret in its environment.
# Tears the stack down (down -v) at the end.
#
# Run as root (the secret files are chowned for the containers' users): sudo bash deploy/test/compose-smoke.sh
# Needs docker (compose v2), curl, openssl, age + age-keygen. Every secret is generated for the run
# and thrown away; failures print names and counts, never values.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)" >&2; exit 2; }
for c in docker curl openssl age age-keygen; do command -v "$c" >/dev/null || { echo "missing: $c" >&2; exit 2; }; done

T="$(mktemp -d "${TMPDIR:-/tmp}/sb-smoke.XXXXXX")"
export CREDENTIALS_DIRECTORY="$T/creds" RUNTIME_DIRECTORY="$T/run" SB_STATE_DIR="$T/state"
mkdir -p "$CREDENTIALS_DIRECTORY" "$RUNTIME_DIRECTORY" "$SB_STATE_DIR"
chmod 0700 "$T" "$CREDENTIALS_DIRECTORY" "$RUNTIME_DIRECTORY" "$SB_STATE_DIR"
# What enroll-tpm.sh leaves on a first install (no database volume yet): run-compose.sh may create
# one, for the project named in the marker (the env generated below sets no COMPOSE_PROJECT_NAME).
# shellcheck source=deploy/lib-env.sh
. deploy/lib-env.sh
sb_project_name "$ROOT" >"$SB_STATE_DIR/allow-new-database"
# shellcheck disable=SC2329  # invoked by the EXIT trap
cleanup() {
  bash deploy/run-compose.sh down -v >/dev/null 2>&1 || true
  rm -rf "$T"
}
trap cleanup EXIT

FAIL=0
ok() { echo "ok   - $1"; }
nok() { echo "FAIL - $1"; FAIL=1; }

# The unit's credential: generated secrets plus non-secret settings in Compose dotenv form.
bash deploy/make-secrets.sh --write-env "$CREDENTIALS_DIRECTORY/sovereignbunker.env"
cat >>"$CREDENTIALS_DIRECTORY/sovereignbunker.env" <<'EOF'
# a value with spaces, as Compose allows it unquoted
WEBAUTHN_RP_NAME=Sovereign Bunker Smoke
  export LOG_LEVEL=info
EOF

echo "building and starting the stack (run-compose.sh up -d) ..."
bash deploy/run-compose.sh up -d
if [ ! -e "$SB_STATE_DIR/allow-new-database" ]; then ok "first-install marker used up"; else nok "first-install marker still there"; fi

mapfile -t CONTAINERS < <(docker ps -aq --filter "label=com.docker.compose.project.working_dir=$ROOT")
[ "${#CONTAINERS[@]}" -eq 4 ] || nok "expected 4 containers, found ${#CONTAINERS[@]}"
service_cid() { docker ps -aq --filter "label=com.docker.compose.project.working_dir=$ROOT" --filter "label=com.docker.compose.service=$1"; }
SERVER="$(service_cid server)"
WEB="$(service_cid web)"

echo "waiting for the server to be healthy ..."
status=""
for _ in $(seq 1 90); do
  status="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$SERVER")"
  [ "$status" = healthy ] && break
  [ "$(docker inspect -f '{{.State.Running}}' "$SERVER")" = true ] || break
  sleep 2
done
if [ "$status" = healthy ]; then ok "server healthy (secrets read from files, migrations ran)"; else
  nok "server not healthy (status: ${status:-none})"
  docker logs --tail 40 "$SERVER" 2>&1 | grep -viE 'key|secret|password|postgresql://' || true
fi

# 1. No secret NAME in any container's environment (names compared, values never printed).
SECRET_RE='^(POSTGRES_PASSWORD|DATABASE_URL|JWT_SECRET|JWT_REFRESH_SECRET|ENCRYPTION_KEY|NSEC_ENCRYPTION_KEY|TOTP_ENCRYPTION_KEY)$'
for c in "${CONTAINERS[@]}"; do
  name="$(docker inspect -f '{{.Name}}' "$c")"
  hits="$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$c" | cut -d= -f1 | grep -cE "$SECRET_RE" || true)"
  if [ "$hits" = 0 ]; then ok "$name: no secret variable in Config.Env"; else nok "$name: $hits secret variable(s) in Config.Env"; fi
done

# 2. No secret VALUE anywhere in Docker's container state on disk (config.v2.json, hostconfig,
#    logs) or in the containers' writable layers.
VALS="$T/values"
for f in "$RUNTIME_DIRECTORY"/secrets/*; do [ -s "$f" ] && { cat "$f"; echo; }; done >"$VALS"
DOCKER_ROOT="$(docker info -f '{{.DockerRootDir}}')"
SCAN=("$DOCKER_ROOT/containers")
for c in "${CONTAINERS[@]}"; do
  upper="$(docker inspect -f '{{with .GraphDriver.Data}}{{.UpperDir}}{{end}}' "$c" 2>/dev/null || true)"
  [ -n "$upper" ] && [ -d "$upper" ] && SCAN+=("$upper")
done
leaks="$(grep -rlF -f "$VALS" "${SCAN[@]}" 2>/dev/null | wc -l || true)"
if [ "$leaks" = 0 ]; then ok "no secret value in Docker's on-disk container state (${#SCAN[@]} trees scanned)"; else nok "$leaks file(s) under Docker's state hold a secret value"; fi

# 3. Docker must not restart the containers by itself (the unit owns startup).
for c in "${CONTAINERS[@]}"; do
  pol="$(docker inspect -f '{{.HostConfig.RestartPolicy.Name}}' "$c")"
  case "$pol" in no | '') ok "$(docker inspect -f '{{.Name}}' "$c"): restart policy none" ;; *) nok "$(docker inspect -f '{{.Name}}' "$c"): restart policy $pol" ;; esac
done

# 4. The API answers (401 = route exists behind auth) and the web port is loopback-only.
code="$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3000/api/bunker/status || true)"
if [ "$code" = 401 ]; then ok "API /api/bunker/status -> 401"; else nok "API /api/bunker/status -> $code"; fi
binds="$(docker port "$WEB" 8080/tcp || true)"
if [ -n "$binds" ] && ! grep -qv '^127\.0\.0\.1:' <<<"$binds"; then ok "web 8080 bound to 127.0.0.1 only"; else nok "web 8080 bindings: $binds"; fi
code="$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/ || true)"
if [ "$code" = 200 ]; then ok "web on 127.0.0.1:8080 -> 200"; else nok "web on 127.0.0.1:8080 -> $code"; fi

# 5. Encrypted backup with NO secret in the environment (no SB_SECRETS_DIR either: docker compose
#    exec must not need the secret files).
age-keygen -o "$T/backup.key" 2>/dev/null
RECIPIENT="$(age-keygen -y "$T/backup.key")"
if env -i PATH="$PATH" HOME="${HOME:-/root}" BACKUP_AGE_RECIPIENT="$RECIPIENT" BACKUP_DIR="$T/backups" \
  bash scripts/backup-db.sh >"$T/backup.out" 2>&1; then ok "backup-db.sh ran without secrets in its environment"; else
  nok "backup-db.sh failed"
  cat "$T/backup.out"
fi
dump="$(find "$T/backups" -type f -name 'bunker46-*.sql.age' 2>/dev/null | head -1)"
if [ -n "$dump" ] && [ -s "$dump" ]; then ok "backup .age written ($(wc -c <"$dump") bytes)"; else nok "no backup .age written"; fi
if [ -n "$dump" ]; then
  tables="$(age -d -i "$T/backup.key" "$dump" | grep -c '^CREATE TABLE' || true)"
  if [ "${tables:-0}" -gt 0 ]; then ok "backup decrypts to a dump with $tables tables"; else nok "backup does not decrypt to a schema dump"; fi
fi

# 6. Plain `docker compose` commands other than `up` (ps here; down/exec alike) work without the
#    secret files (an operator's cut-over `docker compose down` runs before ./secrets exists).
if env -i PATH="$PATH" HOME="${HOME:-/root}" docker compose --env-file /dev/null -f docker-compose.yml ps -q >/dev/null 2>"$T/ps.err"; then
  ok "plain 'docker compose ps' works without secret files"
else
  nok "plain 'docker compose ps' fails without secret files: $(head -c 300 "$T/ps.err")"
fi

echo
if [ "$FAIL" -eq 0 ]; then echo "compose smoke: PASS"; else echo "compose smoke: FAIL"; fi
exit "$FAIL"
