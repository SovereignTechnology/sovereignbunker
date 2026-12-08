#!/usr/bin/env bash
# Enroll the SovereignBunker secrets as a TPM-sealed systemd credential.
#
# What this does (as root):
#   1. Validates the source env file (default /opt/sovereignbunker/.env) with the same parser the
#      unit uses (deploy/lib-env.sh): it must parse, and set POSTGRES_PASSWORD, JWT_SECRET,
#      JWT_REFRESH_SECRET and ENCRYPTION_KEY
#   2. Seals it to a temporary file next to the credential with
#      systemd-creds --with-key=host+tpm2 (unsealable only on this machine, only by root; NOT tied
#      to PCR values unless --pcrs is given: --tpm2-pcrs= is passed explicitly, because
#      systemd 250-255 bind PCR 7 when the option is omitted)
#   3. Verifies the sealed blob decrypts back to the exact input (streamed, no plaintext copy)
#   4. Only then replaces /etc/sovereignbunker/sovereignbunker.env.cred; on any failure the old
#      credential stays in place untouched
#   5. Installs/refreshes the sovereignbunker.service unit and daemon-reloads
#
# What this deliberately does NOT do:
#   - It does not delete your plaintext .env. After verifying a successful boot,
#     move it offline (password manager / encrypted USB) yourself, or re-run with
#     --shred to shred it in place (irrecoverable — you keep no copy).
#   - It does not start the service. Use systemctl start sovereignbunker afterwards.
#
# Usage (as root):
#   deploy/enroll-tpm.sh [--env-file PATH] [--pcrs 0+7] [--shred] [--yes]
#
#   --env-file PATH   source env file (default: /opt/sovereignbunker/.env)
#   --pcrs LIST       additionally bind the seal to PCR values (e.g. 0+7; 0,7 is accepted too).
#                     Stricter, but firmware/bootloader/Secure Boot changes will break unsealing;
#                     only use if you have a recovery plan (see docs/TPM-DEPLOY.md). Default: none.
#   --shred           shred -u the plaintext env file after verification succeeds
#   --yes             do not ask for confirmation before replacing an existing .cred
#   --cred PATH       credential path (default /etc/sovereignbunker/sovereignbunker.env.cred;
#                     the unit file names this path, change both together)
#   --no-unit         do not install/enable the unit (re-seal only)
set -euo pipefail

ENV_FILE="/opt/sovereignbunker/.env"
OUT="/etc/sovereignbunker/sovereignbunker.env.cred"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UNIT_SRC="$SCRIPT_DIR/sovereignbunker.service"
UNIT_DST="/etc/systemd/system/sovereignbunker.service"
CRED_NAME="sovereignbunker.env"
PCRS=""
SHRED=0
ASSUME_YES=0
INSTALL_UNIT=1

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
    -h|--help)  sed -n '2,36p' "$0"; exit 0;;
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
SYSTEMD_VERSION="$(systemctl --version | sed -n '1s/^systemd \([0-9][0-9]*\).*/\1/p')"
[ -n "$SYSTEMD_VERSION" ] || die "could not read the systemd version from 'systemctl --version'"
# 250: first release with TPM2-sealed LoadCredentialEncrypted= and the --tpm2-pcrs= semantics used here.
[ "$SYSTEMD_VERSION" -ge 250 ] || die "systemd $SYSTEMD_VERSION is too old: need >= 250"
if [ "${SB_ENROLL_TEST_NO_TPM:-0}" != 1 ] && [ ! -e /dev/tpmrm0 ] && [ ! -e /dev/tpm0 ]; then
  die "no /dev/tpm0 or /dev/tpmrm0 — this host has no usable TPM 2.0"
fi
[ -f "$ENV_FILE" ] || die "env file not found: $ENV_FILE (pass --env-file)"
sb_env_load "$ENV_FILE" || die "$ENV_FILE was refused (see above); the unit would refuse it too"
sb_env_require POSTGRES_PASSWORD JWT_SECRET JWT_REFRESH_SECRET ENCRYPTION_KEY \
  || die "$ENV_FILE must set POSTGRES_PASSWORD, JWT_SECRET, JWT_REFRESH_SECRET and ENCRYPTION_KEY"
[ "$INSTALL_UNIT" -eq 0 ] || [ -f "$UNIT_SRC" ] || die "unit file not found next to this script: $UNIT_SRC"

if [ -f "$OUT" ] && [ "$ASSUME_YES" -ne 1 ]; then
  read -r -p "$OUT exists — replace it (only after the new seal verifies)? Type 'yes': " ANSWER
  [ "$ANSWER" = "yes" ] || die "aborted"
fi

OUT_DIR="$(dirname -- "$OUT")"
mkdir -p "$OUT_DIR"
chmod 0700 "$OUT_DIR"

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
mv -f "$TMP_OUT" "$OUT"
trap - EXIT
echo "verified: credential decrypts back to the exact source file; installed $OUT"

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
     containers, whose stored config holds the old plaintext environment:
       cd /opt/sovereignbunker && docker compose down
       systemctl start sovereignbunker
       systemctl status sovereignbunker
       journalctl -u sovereignbunker -n 50
  3. Confirm the app is healthy, then verify no plaintext remains:
       find / -xdev -name '*.env' 2>/dev/null | grep -v node_modules
       ls /opt/sovereignbunker/secrets 2>/dev/null   # files from a plain-Compose setup: shred them

To rotate the sealed credential later: re-run this script with the new env file.
To rotate ENCRYPTION_KEY itself (different operation): see docs/KEY-MANAGEMENT.md.
MSG
fi
