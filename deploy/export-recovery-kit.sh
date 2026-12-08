#!/usr/bin/env bash
# Export the SovereignBunker env as an age-encrypted recovery kit. Run this on the HOST, after
# filling /opt/sovereignbunker/.env but BEFORE sealing/deleting it (or any time later, from the
# plaintext copy you kept).
#
# Default: only the *unrecoverable* keys (ENCRYPTION_KEY and the optional NSEC_/TOTP_ purpose keys).
# JWT secrets can be re-rolled (users re-login) and the postgres role password can be reset on an
# intact pgdata volume (docs/TPM-DEPLOY.md "Recovering from the AES-only kit"); the AES keys cannot:
# without them every stored nsec/TOTP ciphertext is garbage forever.
# --full: the whole env file (every key), so recovery is one restore + enroll, nothing re-rolled.
#
# The env file is parsed with the unit's own parser (deploy/lib-env.sh): an unparseable file, a
# variable reference or a multi-line value is refused and NO kit is written, so a kit that exists
# holds the literal values the unit would use. The plaintext is streamed into age: no temp copy.
#
# Usage:
#   deploy/export-recovery-kit.sh [--env-file PATH] [--out DIR] [--full] --recipient age1... [--recipient age1...]
#
# Give --recipient once (single custodian) or twice or more: age lets ANY ONE of the listed private
# keys decrypt, so two recipients are two independent recovery paths (e.g. your password manager
# AND a second safe location). Each recipient's PRIVATE key must live offline; only the PUBLIC
# recipients are used here.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=deploy/lib-env.sh
. "$SCRIPT_DIR/lib-env.sh"

ENV_FILE="/opt/sovereignbunker/.env"
OUT_DIR="."
FULL=0
RECIPIENTS=()

while [ $# -gt 0 ]; do
  case "$1" in
    --env-file)   ENV_FILE="${2:?--env-file needs a path}"; shift 2;;
    --out)        OUT_DIR="${2:?--out needs a directory}"; shift 2;;
    --recipient)  RECIPIENTS+=("${2:?--recipient needs an age1... key}"); shift 2;;
    --full)       FULL=1; shift;;
    -h|--help)    sed -n '2,23p' "$0"; exit 0;;
    *) echo "unknown arg: $1" >&2; exit 2;;
  esac
done

[ ${#RECIPIENTS[@]} -ge 1 ] || { echo "error: pass at least one --recipient age1... (see --help)" >&2; exit 2; }
command -v age >/dev/null || { echo "error: age not installed (https://age-encryption.org)" >&2; exit 2; }
[ -f "$ENV_FILE" ] || { echo "error: env file not found: $ENV_FILE" >&2; exit 2; }
sb_env_load "$ENV_FILE" || { echo "error: $ENV_FILE was refused (see above); no kit written" >&2; exit 1; }
sb_env_require ENCRYPTION_KEY || { echo "error: ENCRYPTION_KEY not found in $ENV_FILE; no kit written" >&2; exit 1; }

if [ "$FULL" -eq 1 ]; then
  KEYS=("${SB_ENV_ORDER[@]}")
else
  KEYS=()
  for k in "${SB_AES_KEYS[@]}"; do [ -n "${SB_ENV[$k]-}" ] && KEYS+=("$k"); done
fi

render() {
  echo "# SovereignBunker recovery kit ($([ "$FULL" -eq 1 ] && echo full || echo AES keys only)) — $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "# The AES keys below decrypt every stored nsec/TOTP secret. Treat like the keys themselves."
  for k in "${KEYS[@]}"; do sb_env_render_line "$k" || return 1; done
}

# Check that every value can be written before anything is encrypted.
render >/dev/null || { echo "error: no kit written" >&2; exit 1; }

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$OUT_DIR"
OUT="$OUT_DIR/sovereignbunker-recovery-$STAMP.age"
[ ! -e "$OUT" ] || { echo "error: $OUT exists" >&2; exit 1; }
AGE_ARGS=()
for r in "${RECIPIENTS[@]}"; do AGE_ARGS+=(-r "$r"); done
TMP_OUT="$(umask 077 && mktemp "$OUT_DIR/.sovereignbunker-recovery.XXXXXX")"
trap 'rm -f "$TMP_OUT"' EXIT
if ! render | age "${AGE_ARGS[@]}" -o "$TMP_OUT"; then
  echo "error: encryption failed; no kit written" >&2
  exit 1
fi
[ -s "$TMP_OUT" ] || { echo "error: empty kit; no kit written" >&2; exit 1; }
chmod 0600 "$TMP_OUT"
mv -n "$TMP_OUT" "$OUT"
if [ -e "$TMP_OUT" ]; then
  echo "error: $OUT appeared while writing; nothing overwritten, no kit written" >&2
  exit 1
fi
trap - EXIT

echo "wrote $OUT"
echo "keys exported (${#KEYS[@]}): ${KEYS[*]}"
[ "$FULL" -eq 1 ] || echo "(AES keys only; absent purpose keys fall back to ENCRYPTION_KEY. --full exports every key.)"
echo "verify now: age -d -i <each offline private key> \"$OUT\" | grep -c '^[A-Z]'   # counts lines, prints no key"
echo "then distribute the .age to the offline locations holding each recipient's private key."
