#!/usr/bin/env bash
# Export the *unrecoverable* subset of the SovereignBunker env as an age-encrypted
# recovery kit. Run this on the HOST, after filling /opt/sovereignbunker/.env but
# BEFORE sealing/deleting it (or any time later, from the plaintext copy you kept).
#
# What "unrecoverable" means: JWT secrets can be re-rolled (users re-login), and
# POSTGRES_PASSWORD can be reset via local trust-auth on the pgdata volume. The AES keys
# cannot: without them every stored nsec/TOTP ciphertext is garbage forever.
#
# Usage:
#   deploy/export-recovery-kit.sh [--env-file PATH] [--out DIR] --recipient age1... [--recipient age1...]
#
# Give --recipient once (single custodian) or twice (two-of-two-independent copies) or more.
# age allows ANY ONE of the listed private keys to decrypt — pass two recipients to get
# two independent recovery paths (e.g. your password manager AND a second safe location).
# Each recipient's PRIVATE key must live offline; only the PUBLIC recipients are used here.
set -euo pipefail

ENV_FILE="/opt/sovereignbunker/.env"
OUT_DIR="."
RECIPIENTS=()

while [ $# -gt 0 ]; do
  case "$1" in
    --env-file)   ENV_FILE="$2"; shift 2;;
    --out)        OUT_DIR="$2"; shift 2;;
    --recipient)  RECIPIENTS+=("$2"); shift 2;;
    -h|--help)    sed -n '2,20p' "$0"; exit 0;;
    *) echo "unknown arg: $1" >&2; exit 2;;
  esac
done

[ ${#RECIPIENTS[@]} -ge 1 ] || { echo "error: pass at least one --recipient age1... (see --help)" >&2; exit 2; }
command -v age >/dev/null || { echo "error: age not installed (https://age-encryption.org)" >&2; exit 2; }
[ -f "$ENV_FILE" ] || { echo "error: env file not found: $ENV_FILE" >&2; exit 2; }

TMP="$(mktemp -d /tmp/recovery-kit.XXXXXX)"
trap 'shred -u "$TMP"/* 2>/dev/null; rmdir "$TMP" 2>/dev/null || rm -rf "$TMP"' EXIT
RECOVERY="$TMP/recovery.env"

{
  echo "# SovereignBunker recovery kit — $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "# The AES keys below decrypt every stored nsec/TOTP secret. Treat like the keys themselves."
  grep -E '^[[:space:]]*(export[[:space:]]+)?(ENCRYPTION_KEY|NSEC_ENCRYPTION_KEY|TOTP_ENCRYPTION_KEY)[[:space:]]*=[[:space:]]*[^[:space:]]' "$ENV_FILE" \
    | sed 's/^export[[:space:]]*//' || true
} > "$RECOVERY"

grep -q '^ENCRYPTION_KEY=.\+' "$RECOVERY" || { echo "error: ENCRYPTION_KEY not found in $ENV_FILE" >&2; exit 1; }

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="$OUT_DIR/sovereignbunker-recovery-$STAMP.age"
mkdir -p "$OUT_DIR"
AGE_ARGS=()
for r in "${RECIPIENTS[@]}"; do AGE_ARGS+=(-r "$r"); done
age "${AGE_ARGS[@]}" -o "$OUT" "$RECOVERY"
chmod 0600 "$OUT"

echo "wrote $OUT"
echo "keys exported: $(grep -cE '^(ENCRYPTION_KEY|NSEC_ENCRYPTION_KEY|TOTP_ENCRYPTION_KEY)=[^[:space:]]' "$RECOVERY") of 3 (absent keys fall back to ENCRYPTION_KEY)"
echo "verify now: age -d -i <each offline private key> \"$OUT\" | head -1"
echo "then distribute the .age to the offline locations holding each recipient's private key."
