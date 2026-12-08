#!/usr/bin/env bash
# Enroll the SovereignBunker secrets as a TPM-sealed systemd credential.
#
# What this does (as root):
#   1. Validates the source env file (default /opt/sovereignbunker/.env)
#   2. Encrypts it to /etc/sovereignbunker/sovereignbunker.env.cred with
#      systemd-creds --with-key=host+tpm2  (unsealable only on this machine,
#      only by root, only via the unit — survives disk theft, survives most
#      firmware updates; NOT tied to specific PCRs unless --pcrs is given)
#   3. Verifies the sealed blob decrypts back to the exact input
#   4. Installs/refreshes the sovereignbunker.service unit and daemon-reloads
#
# What this deliberately does NOT do:
#   - It does not delete your plaintext .env. After verifying a successful boot,
#     move it offline (password manager / encrypted USB) yourself, or re-run with
#     --shred to shred it in place (irrecoverable — you keep no copy).
#   - It does not start the service. Use systemctl start sovereignbunker afterwards.
#
# Usage (as root):
#   deploy/enroll-tpm.sh [--env-file PATH] [--pcrs 0,7] [--shred] [--yes]
#
#   --env-file PATH   source env file (default: /opt/sovereignbunker/.env)
#   --pcrs LIST       additionally bind the seal to PCR values (e.g. 0,7). Stricter, but
#                     firmware/kernel-bootloader updates will break unsealing; only use if
#                     you have a recovery plan (see docs/TPM-DEPLOY.md). Default: none.
#   --shred           shred -u the plaintext env file after verification succeeds
#   --yes             do not ask for confirmation before overwriting an existing .cred
set -euo pipefail

ENV_FILE="/opt/sovereignbunker/.env"
OUT_DIR="/etc/sovereignbunker"
OUT="$OUT_DIR/sovereignbunker.env.cred"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UNIT_SRC="$SCRIPT_DIR/sovereignbunker.service"
UNIT_DST="/etc/systemd/system/sovereignbunker.service"
PCRS=""
SHRED=0
ASSUME_YES=0

while [ $# -gt 0 ]; do
  case "$1" in
    --env-file) ENV_FILE="$2"; shift 2;;
    --pcrs)     PCRS="$2"; shift 2;;
    --shred)    SHRED=1; shift;;
    --yes)      ASSUME_YES=1; shift;;
    -h|--help)  sed -n '2,30p' "$0"; exit 0;;
    *) echo "unknown arg: $1" >&2; exit 2;;
  esac
done

die() { echo "error: $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "must run as root"
command -v systemd-creds >/dev/null || die "systemd-creds not found (need systemd ≥ 248)"
command -v systemctl     >/dev/null || die "systemctl not found — is this a systemd host?"
if [ ! -e /dev/tpmrm0 ] && [ ! -e /dev/tpm0 ]; then
  die "no /dev/tpm0 or /dev/tpmrm0 — this host has no usable TPM 2.0"
fi
systemd-creds --help >/dev/null 2>&1 || die "systemd-creds not functional"
[ -f "$ENV_FILE" ] || die "env file not found: $ENV_FILE (pass --env-file)"
grep -qE '^[[:space:]]*ENCRYPTION_KEY=.+' "$ENV_FILE" || die "$ENV_FILE does not set ENCRYPTION_KEY"
[ -f "$UNIT_SRC" ] || die "unit file not found next to this script: $UNIT_SRC"

if [ -f "$OUT" ] && [ "$ASSUME_YES" -ne 1 ]; then
  read -r -p "$OUT exists — overwrite it? Type 'yes': " ANSWER
  [ "$ANSWER" = "yes" ] || die "aborted"
fi

mkdir -p "$OUT_DIR"
chmod 0700 "$OUT_DIR"

SEAL_ARGS=(--with-key=host+tpm2 --name=sovereignbunker.env)
if [ -n "$PCRS" ]; then
  SEAL_ARGS+=(--tpm2-pcrs="$PCRS")
fi

echo "sealing $ENV_FILE -> $OUT"
TMP_OUT="$OUT.tmp.$$"
if ! systemd-creds encrypt "${SEAL_ARGS[@]}" "$ENV_FILE" "$TMP_OUT"; then
  rm -f "$TMP_OUT"
  die "systemd-creds encrypt failed (TPM busy? check 'systemd-analyze cat-config tpm2' and dmesg)"
fi
chmod 0600 "$TMP_OUT"
mv -f "$TMP_OUT" "$OUT"

VERIFY_TMP="$(mktemp /tmp/sovereignbunker-verify.XXXXXX)"
trap 'rm -f "$VERIFY_TMP"' EXIT
if ! systemd-creds decrypt --name=sovereignbunker.env "$OUT" "$VERIFY_TMP" >/dev/null 2>&1; then
  die "seal verification failed: could not decrypt the new credential (TPM state changed mid-enrollment?)"
fi
if ! cmp -s "$ENV_FILE" "$VERIFY_TMP"; then
  die "seal verification failed: decrypted bytes differ from the source env file"
fi
rm -f "$VERIFY_TMP"
trap - EXIT
echo "verified: credential decrypts back to the exact source file"

install -m 0644 "$UNIT_SRC" "$UNIT_DST"
systemctl daemon-reload
systemctl enable sovereignbunker.service >/dev/null
echo "unit installed and enabled (not started): $UNIT_DST"

if [ "$SHRED" -eq 1 ]; then
  echo "shredding plaintext $ENV_FILE"
  shred -u -n 3 "$ENV_FILE"
  echo "plaintext removed. YOUR ONLY remaining copy must be in offline storage — keep it that way."
else
  cat <<MSG

NEXT STEPS
  1. Remove the plaintext env from the server once you have an offline copy:
       shred -u "$ENV_FILE"
     Keep one offline copy (password manager / encrypted USB): losing BOTH the TPM
     and this file means losing ENCRYPTION_KEY and every encrypted nsec/TOTP secret.
  2. Cut the service over:
       systemctl stop docker-compose-stack-if-any   # your current runner, if any
       systemctl start sovereignbunker
       systemctl status sovereignbunker
       journalctl -u sovereignbunker -n 50
  3. Confirm the app is healthy, then verify no plaintext remains:
       find / -xdev -name '*.env' 2>/dev/null | grep -v node_modules

To rotate the sealed credential later: re-run this script with the new env file.
To rotate ENCRYPTION_KEY itself (different operation): see docs/KEY-MANAGEMENT.md.
MSG
fi
