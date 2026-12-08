#!/usr/bin/env bash
# Enroll the SovereignBunker secrets as a TPM-sealed systemd credential.
#
# What this does (as root):
#   1. Checks that the checkout the unit runs as root (this repo: deploy/, the compose files, the
#      Dockerfiles, the whole tree but .git/node_modules/secrets/backups) is root-owned and not
#      group/world-writable
#   2. Validates the source env file (default /opt/sovereignbunker/.env) with the same parser the
#      unit uses (deploy/lib-env.sh): it must parse, and set POSTGRES_PASSWORD, JWT_SECRET,
#      JWT_REFRESH_SECRET and ENCRYPTION_KEY
#   3. Refuses to change the keys that existing data depends on (ENCRYPTION_KEY, the purpose keys,
#      POSTGRES_PASSWORD): compared with the credential it replaces (decrypted into memory, never
#      to a file) and with a plain-Compose <repo>/secrets directory, if either exists. Pass
#      --allow-key-change for a deliberate rotation. The server comes up "healthy" even with a
#      wrong key (unreadable nsec rows are only logged), so this compare is the gate, not health.
#   4. Seals it to a temporary file next to the credential with
#      systemd-creds --with-key=host+tpm2 (unsealable only on this machine, only by root; NOT tied
#      to PCR values unless --pcrs is given: --tpm2-pcrs= is passed explicitly, because
#      systemd 250-255 bind PCR 7 when the option is omitted)
#   5. Verifies the sealed blob decrypts back to the exact input (streamed, no plaintext copy)
#   6. Only then replaces /etc/sovereignbunker/sovereignbunker.env.cred, keeping the old one as
#      <cred>.prev (0600); on any failure the old credential stays in place untouched
#   7. Records whether the database volume already exists: if not (first install), the unit may
#      create a new, empty one once (a marker naming the project); otherwise it refuses to start
#      without it. Decided before anything is written: needs a reachable Docker, and refuses to
#      allow a new database while another SovereignBunker database volume exists (a moved or
#      renamed checkout) unless --new-database
#   8. Installs/refreshes the sovereignbunker.service unit and daemon-reloads
#
# What this deliberately does NOT do:
#   - It does not delete your plaintext .env. After verifying a successful boot,
#     move it offline (password manager / encrypted USB) yourself, or re-run with
#     --shred to shred it in place (irrecoverable — you keep no copy).
#   - It does not start the service. Use systemctl start sovereignbunker afterwards.
#
# Usage (as root):
#   deploy/enroll-tpm.sh [--env-file PATH] [--pcrs 0+7] [--shred] [--yes] [--allow-key-change]
#
#   --env-file PATH       source env file (default: /opt/sovereignbunker/.env)
#   --pcrs LIST           additionally bind the seal to PCR values (e.g. 0+7; 0,7 is accepted too).
#                         Stricter, but firmware/bootloader/Secure Boot changes will break
#                         unsealing; only use with a recovery plan (docs/TPM-DEPLOY.md). Default: none.
#   --shred               shred -u the plaintext env file after verification succeeds
#   --yes                 do not ask for confirmation before replacing an existing .cred
#   --allow-key-change    accept a changed/dropped/added ENCRYPTION_KEY, purpose key or
#                         POSTGRES_PASSWORD (a deliberate rotation; see docs/KEY-MANAGEMENT.md)
#   --replace-unreadable  replace an existing .cred that cannot be decrypted any more (TPM reset);
#                         its keys cannot be compared, so the env must come from your kit
#   --new-database        allow a NEW, EMPTY database although other database volumes
#                         (label com.docker.compose.volume=pgdata) exist on this host
#   --cred PATH           credential path (default /etc/sovereignbunker/sovereignbunker.env.cred;
#                         the unit file names this path, change both together)
#   --no-unit             do not install/enable the unit (re-seal only)
set -euo pipefail

ENV_FILE="/opt/sovereignbunker/.env"
OUT="/etc/sovereignbunker/sovereignbunker.env.cred"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SB_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
UNIT_SRC="$SCRIPT_DIR/sovereignbunker.service"
UNIT_DST="/etc/systemd/system/sovereignbunker.service"
# Where run-compose.sh looks for the one-time "a new database may be created" marker.
STATE_DIR="${SB_STATE_DIR:-/etc/sovereignbunker}"
CRED_NAME="sovereignbunker.env"
PCRS=""
SHRED=0
ASSUME_YES=0
INSTALL_UNIT=1
ALLOW_KEY_CHANGE=0
REPLACE_UNREADABLE=0
NEW_DATABASE=0

# shellcheck source=deploy/lib-env.sh
. "$SCRIPT_DIR/lib-env.sh"

while [ $# -gt 0 ]; do
  case "$1" in
    --env-file) ENV_FILE="${2:?--env-file needs a path}"; shift 2;;
    --pcrs)     PCRS="${2:?--pcrs needs a list}"; shift 2;;
    --cred)     OUT="${2:?--cred needs a path}"; shift 2;;
    --no-unit)  INSTALL_UNIT=0; shift;;
    --shred)    SHRED=1; shift;;
    --yes)      ASSUME_YES=1; shift;;
    --allow-key-change)   ALLOW_KEY_CHANGE=1; shift;;
    --replace-unreadable) REPLACE_UNREADABLE=1; shift;;
    --new-database)       NEW_DATABASE=1; shift;;
    -h|--help)  sed -n '2,52p' "$0"; exit 0;;
    *) echo "unknown arg: $1" >&2; exit 2;;
  esac
done

die() { echo "error: $*" >&2; exit 1; }

# PCR list: systemd-creds wants 0+7; accept 0,7 as a convenience.
PCRS="${PCRS//,/+}"
if [ -n "$PCRS" ] && ! [[ "$PCRS" =~ ^[0-9]{1,2}(\+[0-9]{1,2})*$ ]]; then
  die "--pcrs must be PCR indices joined by + (e.g. 0+7)"
fi

[ "$(id -u)" -eq 0 ] || die "must run as root"
command -v systemctl     >/dev/null || die "systemctl not found — is this a systemd host?"
command -v systemd-creds >/dev/null || die "systemd-creds not found (need systemd >= 250)"
command -v docker        >/dev/null || die "docker not found"
SYSTEMD_VERSION="$(systemctl --version | sed -n '1s/^systemd \([0-9][0-9]*\).*/\1/p')"
[ -n "$SYSTEMD_VERSION" ] || die "could not read the systemd version from 'systemctl --version'"
# 250: first release with TPM2-sealed LoadCredentialEncrypted= and the --tpm2-pcrs= semantics used here.
[ "$SYSTEMD_VERSION" -ge 250 ] || die "systemd $SYSTEMD_VERSION is too old: need >= 250"
if [ "${SB_ENROLL_TEST_NO_TPM:-0}" != 1 ] && [ ! -e /dev/tpmrm0 ] && [ ! -e /dev/tpm0 ]; then
  die "no /dev/tpm0 or /dev/tpmrm0 — this host has no usable TPM 2.0"
fi

# 1. The unit runs this tree as root (scripts, compose files, image builds): nobody but root may
#    be able to change any of it, nor any directory above it (sb_path_safe). Skipped: what never
#    reaches a build or the unit (.dockerignore excludes secrets, backups and every node_modules;
#    the images install their own dependencies) and .git.
tree_ok=1
for p in "$SB_ROOT" "$SB_ROOT/deploy" "$SB_ROOT"/deploy/*.sh "$SB_ROOT/deploy/compose.systemd.yml" \
  "$SB_ROOT/docker-compose.yml" "$SB_ROOT/apps/server/Dockerfile" "$SB_ROOT/apps/web/Dockerfile"; do
  sb_path_safe "$p" || tree_ok=0
done
bad_paths="$(find "$SB_ROOT" -xdev \( -path "$SB_ROOT/.git" -o -path "$SB_ROOT/secrets" -o -path "$SB_ROOT/backups" \
  -o -name node_modules \) -prune -o ! -type l \( ! -uid "$SB_OWNER_UID" -o -perm /022 \) -print | head -n 5)"
if [ -n "$bad_paths" ]; then
  echo "error: not root-owned, or writable by group/others, under $SB_ROOT (first 5):" >&2
  while IFS= read -r line; do echo "  $line"; done <<<"$bad_paths" >&2
  tree_ok=0
fi
[ "$tree_ok" -eq 1 ] || die "fix ownership/modes first (e.g. chown -R root:root $SB_ROOT && chmod -R go-w $SB_ROOT)"

# 2. The new env.
[ -f "$ENV_FILE" ] || die "env file not found: $ENV_FILE (pass --env-file)"
sb_env_load "$ENV_FILE" || die "$ENV_FILE was refused (see above); the unit would refuse it too"
sb_env_require POSTGRES_PASSWORD JWT_SECRET JWT_REFRESH_SECRET ENCRYPTION_KEY \
  || die "$ENV_FILE must set POSTGRES_PASSWORD, JWT_SECRET, JWT_REFRESH_SECRET and ENCRYPTION_KEY"
[ "$INSTALL_UNIT" -eq 0 ] || [ -f "$UNIT_SRC" ] || die "unit file not found next to this script: $UNIT_SRC"

key_change() {
  if [ "$ALLOW_KEY_CHANGE" -eq 1 ]; then
    echo "warning: --allow-key-change given: proceeding with the key change(s) above" >&2
  else
    die "$1: refusing to change these keys (existing data depends on them). For a deliberate rotation see docs/KEY-MANAGEMENT.md and pass --allow-key-change"
  fi
}

# 3a. Against the credential this replaces (decrypted into a shell variable, never to a file).
# shellcheck disable=SC2034  # read through namerefs in lib-env.sh
declare -A OLD_ENV=() FILE_ENV=()
if [ -e "$OUT" ]; then
  if old_plain="$(systemd-creds decrypt --name="$CRED_NAME" "$OUT" - 2>/dev/null)" \
    && sb_env_load <(printf '%s\n' "$old_plain") 2>/dev/null; then
    sb_env_save OLD_ENV
    unset old_plain
    sb_env_load "$ENV_FILE"
    sb_guarded_diff OLD_ENV "the current credential $OUT" || key_change "the new env differs from $OUT"
  else
    unset old_plain
    sb_env_load "$ENV_FILE"
    [ "$REPLACE_UNREADABLE" -eq 1 ] \
      || die "the existing $OUT cannot be decrypted or parsed (TPM reset?), so its keys cannot be compared. If the env comes from your recovery kit, pass --replace-unreadable"
    echo "warning: replacing an unreadable $OUT without a key compare (--replace-unreadable)" >&2
  fi
fi

# 3b. Against a plain-Compose secrets directory (the keys a running deployment actually uses).
SECDIR="$SB_ROOT/secrets"
if [ -s "$SECDIR/encryption_key" ]; then
  for pair in db_password:POSTGRES_PASSWORD encryption_key:ENCRYPTION_KEY \
    nsec_encryption_key:NSEC_ENCRYPTION_KEY totp_encryption_key:TOTP_ENCRYPTION_KEY; do
    f="${pair%%:*}" k="${pair#*:}" v=""
    if [ -f "$SECDIR/$f" ]; then sb_read_secret_file "$SECDIR/$f" v || die "cannot read $SECDIR/$f"; fi
    # shellcheck disable=SC2034  # read through a nameref in sb_guarded_diff
    [ -z "$v" ] || FILE_ENV["$k"]="$v"
  done
  unset v
  sb_guarded_diff FILE_ENV "$SECDIR" || key_change "the new env differs from the files in $SECDIR"
  echo "checked: the env holds the same keys as $SECDIR"
fi

# 4. Database volume, decided before anything is written. "docker volume inspect" also fails when
#    dockerd is down, so Docker must answer first; and a missing volume is a NEW database only if no
#    other SovereignBunker database volume exists (a moved or renamed checkout changes the project).
docker info >/dev/null 2>&1 || die "docker is not reachable (docker info failed): cannot tell whether the database volume exists"
PROJECT="$(sb_project_name "$SB_ROOT")"
[ -n "$PROJECT" ] || die "could not derive a Compose project name"
if docker volume inspect "${PROJECT}_pgdata" >/dev/null 2>&1; then
  NEW_DB=0
else
  NEW_DB=1
  others="$(sb_pgdata_volumes)" || die "could not list docker volumes"
  if [ -n "$others" ]; then
    echo "no volume ${PROJECT}_pgdata, but these database volumes exist (name, and the COMPOSE_PROJECT_NAME that selects it):" >&2
    while IFS=$'\t' read -r vname vproj; do echo "  $vname   COMPOSE_PROJECT_NAME=${vproj:-?}" >&2; done <<<"$others"
    [ "$NEW_DATABASE" -eq 1 ] \
      || die "set COMPOSE_PROJECT_NAME in the env to the project holding your data and re-run; pass --new-database only for a NEW, EMPTY database next to them"
    echo "warning: --new-database: the unit may create a new, empty ${PROJECT}_pgdata" >&2
  fi
fi

if [ -f "$OUT" ] && [ "$ASSUME_YES" -ne 1 ]; then
  read -r -p "$OUT exists — replace it (only after the new seal verifies)? Type 'yes': " ANSWER
  [ "$ANSWER" = "yes" ] || die "aborted"
fi

# Directories: create what does not exist (0700); never chmod/chown one that does, only check it.
prepare_dir() {
  if [ -e "$1" ] || [ -L "$1" ]; then
    sb_path_safe "$1" || die "refusing to use $1"
    [ -d "$1" ] || die "$1 is not a directory"
  else
    [ -d "$(dirname -- "$1")" ] || die "parent of $1 does not exist"
    sb_ancestors_safe "$1" || die "refusing to create $1"
    mkdir -m 0700 -- "$1"
  fi
}
OUT_DIR="$(dirname -- "$OUT")"
prepare_dir "$OUT_DIR"
prepare_dir "$STATE_DIR"

# --tpm2-pcrs= (empty) is explicit: on systemd 250-255 omitting it binds PCR 7.
SEAL_ARGS=(--with-key=host+tpm2 --name="$CRED_NAME" --tpm2-pcrs="$PCRS")

echo "sealing $ENV_FILE (PCRs: ${PCRS:-none})"
TMP_OUT="$(umask 077 && mktemp "$OUT_DIR/.sovereignbunker.env.cred.XXXXXX")"
trap 'rm -f "$TMP_OUT"' EXIT
if ! systemd-creds encrypt "${SEAL_ARGS[@]}" "$ENV_FILE" "$TMP_OUT"; then
  die "systemd-creds encrypt failed (TPM busy? check dmesg); $OUT left unchanged"
fi

# Verify the CANDIDATE before it replaces anything: decrypt to stdout and compare in a pipe, so no
# plaintext copy is written anywhere. Any failure (decrypt error, early cmp exit) fails the pipe.
if ! systemd-creds decrypt --name="$CRED_NAME" "$TMP_OUT" - | cmp -s - "$ENV_FILE"; then
  die "seal verification failed: the new credential does not decrypt to the source file; $OUT left unchanged"
fi
chmod 0600 "$TMP_OUT"
if [ -f "$OUT" ]; then
  PREV_TMP="$(umask 077 && mktemp "$OUT_DIR/.sovereignbunker.env.cred.prev.XXXXXX")"
  if ! { cp -- "$OUT" "$PREV_TMP" && chmod 0600 "$PREV_TMP" && mv -f "$PREV_TMP" "$OUT.prev"; }; then
    rm -f "$PREV_TMP"
    die "could not keep the old credential as $OUT.prev; $OUT left unchanged"
  fi
  echo "kept the previous credential as $OUT.prev"
fi
mv -f "$TMP_OUT" "$OUT"
trap - EXIT
echo "verified: credential decrypts back to the exact source file; installed $OUT"

# 7. Database volume: the unit refuses to start on a missing one unless this marker says a new,
#    empty database is expected (first install). A moved checkout changes the project name.
#    The marker names the project it was written for; run-compose.sh honours it for that project only.
MARKER="$STATE_DIR/allow-new-database"
if [ "$NEW_DB" -eq 0 ]; then
  rm -f -- "$MARKER"
  echo "database volume ${PROJECT}_pgdata exists: the unit will use it, and refuses to start without it"
else
  rm -f -- "$MARKER"
  (umask 077 && printf '%s\n' "$PROJECT" >"$MARKER")
  echo "no database volume ${PROJECT}_pgdata yet: the unit may create a NEW, EMPTY one at its next start."
  echo "  If you expected existing data, stop here: set COMPOSE_PROJECT_NAME in the env to the old"
  echo "  project name (docker volume ls | grep _pgdata), remove $MARKER and re-run this script."
fi

if [ "$INSTALL_UNIT" -eq 1 ]; then
  install -m 0644 "$UNIT_SRC" "$UNIT_DST"
  systemctl daemon-reload
  systemctl enable sovereignbunker.service >/dev/null
  echo "unit installed and enabled (not started): $UNIT_DST"
fi

if [ "$SHRED" -eq 1 ]; then
  echo "shredding plaintext $ENV_FILE"
  shred -u -n 3 "$ENV_FILE"
  echo "plaintext removed. YOUR ONLY remaining copy must be in offline storage — keep it that way."
else
  cat <<MSG

NEXT STEPS
  1. Remove the plaintext env from the server once you have an offline copy:
       shred -u "$ENV_FILE"
     Keep one offline copy (password manager / encrypted USB, or deploy/export-recovery-kit.sh
     --full): losing BOTH the TPM and this file means losing ENCRYPTION_KEY and every
     encrypted nsec/TOTP secret.
  2. Cut the service over. 'down' (NOT 'down -v': that deletes the database) removes the old
     containers, whose stored config may hold the old plaintext environment; the build cache may
     hold an old .env too:
       cd $SB_ROOT && docker compose down && docker builder prune -af
       systemctl start sovereignbunker
       systemctl status sovereignbunker
       journalctl -u sovereignbunker -n 50
  3. Confirm you can log in and see your keys (health alone does not prove the key is right), then
     verify no plaintext remains:
       find / -xdev -name '*.env' 2>/dev/null | grep -v node_modules
     A plain-Compose $SECDIR, if any, was compared with this env above; shred it only now.

To rotate the sealed credential later: re-run this script with the new env file.
To rotate ENCRYPTION_KEY itself (different operation): see docs/KEY-MANAGEMENT.md.
MSG
fi
