#!/usr/bin/env bash
# Literal ${...} and $VAR in single quotes are the test data here, not mistakes.
# shellcheck disable=SC2016
# Unit tests for the deploy scripts: the dotenv parser (deploy/lib-env.sh), the server entrypoint's
# file-env loader (apps/server/docker-file-env.sh, run under dash when present), make-secrets.sh,
# run-compose.sh (with a stub `docker`), enroll-tpm.sh (with stub systemd tools) and
# export-recovery-kit.sh (needs `age`; skipped without it).
#
# Run: bash deploy/test/run-tests.sh            (parser + file-env only)
#      sudo bash deploy/test/run-tests.sh       (everything; the file-writing scripts need root)
#
# Every secret here is a throwaway value made up for the test. Failures print names, never values.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
T="$(mktemp -d "${TMPDIR:-/tmp}/sb-deploy-tests.XXXXXX")"
trap 'rm -rf "$T"' EXIT
PASS=0
FAIL=0
SKIP=0

ok() { PASS=$((PASS + 1)); echo "ok   - $1"; }
nok() { FAIL=$((FAIL + 1)); echo "FAIL - $1"; }
skip() { SKIP=$((SKIP + 1)); echo "skip - $1"; }
check() { local name="$1"; shift; if "$@"; then ok "$name"; else nok "$name"; fi; }

# ---------------------------------------------------------------- lib-env.sh parser
# shellcheck source=deploy/lib-env.sh
. "$ROOT/deploy/lib-env.sh"

# parse_ok NAME FILE-CONTENT KEY EXPECTED
parse_ok() {
  printf '%s' "$2" >"$T/p.env"
  if ! sb_env_load "$T/p.env" 2>"$T/p.err"; then nok "$1 (refused: $(cat "$T/p.err"))"; return; fi
  if [ "${SB_ENV[$3]-<unset>}" = "$4" ]; then ok "$1"; else nok "$1 (got a different value for $3)"; fi
}
# parse_refused NAME FILE-CONTENT [SECRET-MARKER-THAT-MUST-NOT-APPEAR-IN-STDERR]
parse_refused() {
  printf '%s' "$2" >"$T/p.env"
  if sb_env_load "$T/p.env" 2>"$T/p.err"; then nok "$1 (accepted)"; return; fi
  if [ -n "${3:-}" ] && grep -qF -- "$3" "$T/p.err"; then nok "$1 (error text leaks the value)"; return; fi
  ok "$1"
}

parse_ok "plain value" $'A=b\n' A b
parse_ok "no trailing newline" 'A=b' A b
parse_ok "split at first =" $'JWT_SECRET=abc==def=\n' JWT_SECRET 'abc==def='
parse_ok "comments and blank lines" $'# c\n\n   # indented\nA=b\n' A b
parse_ok "leading whitespace" $'   ENCRYPTION_KEY=k1\n' ENCRYPTION_KEY k1
parse_ok "export prefix" $'export A=b\n' A b
parse_ok "indented export" $'  export   A=b\n' A b
parse_ok "unquoted with spaces" $'WEBAUTHN_RP_NAME=Sovereign Bunker\n' WEBAUTHN_RP_NAME 'Sovereign Bunker'
parse_ok "unquoted trailing space trimmed" $'A=b   \n' A b
parse_ok "space around =" $'A = b\n' A b
parse_ok "inline comment" $'A=b # note\n' A b
parse_ok "hash without space is data" $'A=b#c\n' A 'b#c'
parse_ok "empty value" $'A=\n' A ''
parse_ok "double quoted" $'A="x y"\n' A 'x y'
parse_ok "single quoted keeps spaces" "A='  x  '" A '  x  '
parse_ok "single quoted dollar is literal" "A='a\$b'" A 'a$b'
parse_ok "quoted then comment" $'A="x" # c\n' A x
parse_ok "hash inside quotes" $'A="x # y"\n' A 'x # y'
parse_ok "CRLF" $'A=b\r\n' A b
parse_ok "last key wins" $'A=1\nA=2\n' A 2
parse_ok "base64 secret" $'ENCRYPTION_KEY=ab+/cd==\n' ENCRYPTION_KEY 'ab+/cd=='
parse_refused "\${} reference refused" $'ENCRYPTION_KEY=${MASTER_SECRET}\n'
parse_refused "bare \$VAR refused" $'A=$HOME/x\n'
parse_refused "\$() refused" $'JWT_SECRET=$(cat /etc/k)\n'
parse_refused "backtick refused" $'JWT_SECRET=`cat /etc/k`\n'
parse_refused "double-quoted reference refused" $'A="${B}"\n'
parse_refused "single-quoted reference in a secret refused" "ENCRYPTION_KEY='\${MASTER}'"
parse_refused "multi-line double quote refused" $'ENCRYPTION_KEY="abc\ndef"\n'
parse_refused "multi-line single quote refused" "A='abc
def'"
parse_refused "text after closing quote refused" $'A="x"y\n'
parse_refused "backslash in double quotes refused" $'A="x\\ny"\n'
parse_refused "line without = refused" $'JUSTAWORD\n'
parse_refused "invalid name refused" $'1A=b\n'
parse_refused "error text never holds the value" $'ENCRYPTION_KEY="SECRETMARKER-ab\n' SECRETMARKER
check "missing file refused" bash -c ". '$ROOT/deploy/lib-env.sh'; ! sb_env_load '$T/nope.env' 2>/dev/null"

# render -> parse round trip
SB_ENV=() SB_ENV_ORDER=(A B Q)
SB_ENV[A]='plain' SB_ENV[B]='with space' SB_ENV[Q]="it's here"
{ sb_env_render_line A; sb_env_render_line B; sb_env_render_line Q; } >"$T/r.env"
sb_env_load "$T/r.env" 2>/dev/null
check "render/parse round trip" test "${SB_ENV[A]}|${SB_ENV[B]}|${SB_ENV[Q]}" = "plain|with space|it's here"
check "urlencode" test "$(sb_urlencode 'a+b/c=d e@f')" = 'a%2Bb%2Fc%3Dd%20e%40f'

# ---------------------------------------------------------------- docker-file-env.sh (entrypoint)
SH="$(command -v dash || command -v sh)"
FE="$ROOT/apps/server/docker-file-env.sh"
# fe 'shell snippet' -> runs it in $SH after sourcing the helper
fe() { env -i PATH="$PATH" "$SH" -c ". '$FE'; $1"; }
printf 'v a l\n' >"$T/f1"
printf 'line1\nline2\n\n' >"$T/f2"
: >"$T/empty"
printf '\n' >"$T/nl"
printf "q'u\"o\$te" >"$T/f3"
check "file_env: value read, one newline stripped ($SH)" \
  test "$(fe "export JWT_SECRET_FILE='$T/f1'; sb_load_file_env && printf '%s|' \"\$JWT_SECRET\" && printf '%s' \"\${JWT_SECRET_FILE-unset}\"")" = 'v a l|unset'
check "file_env: only ONE trailing newline stripped" \
  test "$(fe "export JWT_SECRET_FILE='$T/f2'; sb_load_file_env && printf '%s' \"\$JWT_SECRET\" | od -An -c | tr -d ' \n'")" = 'line1\nline2\n'
check "file_env: quotes and \$ kept literally" \
  test "$(fe "export ENCRYPTION_KEY_FILE='$T/f3'; sb_load_file_env && printf '%s' \"\$ENCRYPTION_KEY\"")" = "q'u\"o\$te"
check "file_env: empty file leaves var unset" \
  test "$(fe "export NSEC_ENCRYPTION_KEY_FILE='$T/empty'; sb_load_file_env && printf '%s' \"\${NSEC_ENCRYPTION_KEY-unset}\"")" = unset
check "file_env: newline-only file leaves var unset" \
  test "$(fe "export TOTP_ENCRYPTION_KEY_FILE='$T/nl'; sb_load_file_env && printf '%s' \"\${TOTP_ENCRYPTION_KEY-unset}\"")" = unset
check "file_env: exported to children" \
  test "$(fe "export JWT_SECRET_FILE='$T/f1'; sb_load_file_env && sh -c 'printf %s \"\$JWT_SECRET\"'")" = 'v a l'
check "file_env: both VAR and VAR_FILE set is an error" \
  bash -c "! env -i PATH=\"\$PATH\" JWT_SECRET=x JWT_SECRET_FILE='$T/f1' '$SH' -c \". '$FE'; sb_load_file_env\" 2>/dev/null"
check "file_env: both set, even with VAR empty" \
  bash -c "! env -i PATH=\"\$PATH\" JWT_SECRET= JWT_SECRET_FILE='$T/f1' '$SH' -c \". '$FE'; sb_load_file_env\" 2>/dev/null"
check "file_env: missing file is an error" \
  bash -c "! env -i PATH=\"\$PATH\" JWT_SECRET_FILE='$T/none' '$SH' -c \". '$FE'; sb_load_file_env\" 2>/dev/null"
check "file_env: plain VAR without _FILE untouched" \
  test "$(env -i PATH="$PATH" JWT_SECRET=plain "$SH" -c ". '$FE'; sb_load_file_env && printf '%s' \"\$JWT_SECRET\"")" = plain
# The real entrypoint, with stub npx/node: secrets loaded before both run, _FILE gone, bad input stops it.
mkdir -p "$T/ep/bin"
cp "$ROOT/apps/server/docker-entrypoint.sh" "$FE" "$T/ep/"
printf '#!/bin/sh\necho "npx DATABASE_URL=${DATABASE_URL:+set}"\n' >"$T/ep/bin/npx"
printf '#!/bin/sh\necho "node JWT_SECRET=${JWT_SECRET:+set} FILE=${JWT_SECRET_FILE:-gone} NSEC=${NSEC_ENCRYPTION_KEY-unset}"\n' >"$T/ep/bin/node"
chmod +x "$T/ep/bin/npx" "$T/ep/bin/node"
printf 'postgresql://u:p@db:5432/x\n' >"$T/url"
ep_out="$(env -i PATH="$T/ep/bin:$PATH" DATABASE_URL_FILE="$T/url" JWT_SECRET_FILE="$T/f1" NSEC_ENCRYPTION_KEY_FILE="$T/empty" "$SH" "$T/ep/docker-entrypoint.sh" 2>&1)"
check "entrypoint: secrets loaded before migrate and server" \
  test "$ep_out" = "npx DATABASE_URL=set
node JWT_SECRET=set FILE=gone NSEC=unset"
ep_err="$(env -i PATH="$T/ep/bin:$PATH" JWT_SECRET=x JWT_SECRET_FILE="$T/f1" "$SH" "$T/ep/docker-entrypoint.sh" 2>&1)"
check "entrypoint: stops before migrate when VAR and VAR_FILE are both set" \
  test "$ep_err" = "error: both JWT_SECRET and JWT_SECRET_FILE are set; set only one"

# ---------------------------------------------------------------- root-only: file-writing scripts
# These scripts chown the secret files for the containers' users, so they need root. Without root
# (an unprivileged CI guest), stub `id -u` (-> 0) and `chown` (records "uid path" instead) on PATH,
# and read the owners from that record; modes and contents are checked on the real files.
if [ "$(id -u)" -eq 0 ]; then
  mode_owner() { stat -c '%a %u' "$1"; }
else
  echo "note - not root: id/chown stubbed, owners checked from the chown record"
  mkdir -p "$T/fakeroot"
  REAL_ID="$(command -v id)"
  cat >"$T/fakeroot/id" <<STUB
#!/usr/bin/env bash
if [ "\${1-}" = -u ]; then echo 0; else exec "$REAL_ID" "\$@"; fi
STUB
  cat >"$T/fakeroot/chown" <<'STUB'
#!/usr/bin/env bash
# Record the owner under the final name: mktemp names are .<name>.XXXXXX, renamed to <name>.
f="$(basename -- "$2")"
f="${f#.}"
f="${f%.*}"
echo "${1%%:*} $(cd "$(dirname -- "$2")" && pwd)/$f" >>"$CHOWN_LOG"
STUB
  chmod +x "$T/fakeroot/id" "$T/fakeroot/chown"
  export CHOWN_LOG="$T/chown.log" PATH="$T/fakeroot:$PATH"
  mode_owner() {
    local p
    p="$(cd "$(dirname -- "$1")" && pwd)/$(basename -- "$1")"
    echo "$(stat -c %a "$1") $(awk -v f="$p" '$2 == f { o = $1 } END { print o }' "$CHOWN_LOG")"
  }
fi
{

  # make-secrets: generate
  D="$T/secrets"
  if bash "$ROOT/deploy/make-secrets.sh" --dir "$D" >"$T/ms.out" 2>&1; then ok "make-secrets generates"; else nok "make-secrets generates"; cat "$T/ms.out"; fi
  check "make-secrets: dir mode 0700" test "$(stat -c %a "$D")" = 700
  check "make-secrets: db_password 0400 root" test "$(mode_owner "$D/db_password")" = "400 0"
  for f in database_url jwt_secret jwt_refresh_secret encryption_key nsec_encryption_key totp_encryption_key; do
    check "make-secrets: $f 0400 uid 1001" test "$(mode_owner "$D/$f")" = "400 1001"
  done
  check "make-secrets: postgres password is 48 hex" grep -qxE '[0-9a-f]{48}' "$D/db_password"
  check "make-secrets: jwt_secret >= 48 chars" test "$(wc -c <"$D/jwt_secret")" -ge 48
  check "make-secrets: purpose keys empty by default" test ! -s "$D/nsec_encryption_key" -a ! -s "$D/totp_encryption_key"
  check "make-secrets: database_url holds the password" \
    test "$(cat "$D/database_url")" = "postgresql://bunker46:$(cat "$D/db_password")@db:5432/bunker46"
  check "make-secrets: output names files, holds no value" bash -c "! grep -qF -f '$D/db_password' '$T/ms.out' && ! grep -qF -f '$D/encryption_key' '$T/ms.out'"
  sum1="$(cat "$D"/* | sha256sum)"
  check "make-secrets: refuses to overwrite" bash -c "! bash '$ROOT/deploy/make-secrets.sh' --dir '$D' >/dev/null 2>&1"
  check "make-secrets: files unchanged after refusal" test "$(cat "$D"/* | sha256sum)" = "$sum1"
  bash "$ROOT/deploy/make-secrets.sh" --dir "$T/s2" --with-purpose-keys >/dev/null 2>&1
  check "make-secrets: --with-purpose-keys fills them" test -s "$T/s2/nsec_encryption_key" -a -s "$T/s2/totp_encryption_key"

  # make-secrets: --write-env and --from-env
  bash "$ROOT/deploy/make-secrets.sh" --write-env "$T/gen.env" >/dev/null 2>&1
  check "make-secrets --write-env: mode 0600" test "$(stat -c %a "$T/gen.env")" = 600
  check "make-secrets --write-env: parses with required keys" \
    bash -c ". '$ROOT/deploy/lib-env.sh'; sb_env_load '$T/gen.env' && sb_env_require POSTGRES_PASSWORD JWT_SECRET JWT_REFRESH_SECRET ENCRYPTION_KEY"
  check "make-secrets --write-env: refuses to overwrite" bash -c "! bash '$ROOT/deploy/make-secrets.sh' --write-env '$T/gen.env' >/dev/null 2>&1"
  printf '%s\n' 'DATABASE_URL=postgresql://bunker46:bunker46@localhost:5432/bunker46' 'POSTGRES_PASSWORD=old+pw/1=' \
    'JWT_SECRET=jwt-old-value-0123456789abcdef0123456789' 'JWT_REFRESH_SECRET=refresh-old-0123456789abcdef0123456789' \
    '  export ENCRYPTION_KEY="enc old 0123456789abcdef0123456789"' 'WEBAUTHN_RP_NAME=Sovereign Bunker' >"$T/old.env"
  bash "$ROOT/deploy/make-secrets.sh" --dir "$T/s3" --from-env "$T/old.env" >/dev/null 2>&1
  check "make-secrets --from-env: values copied" \
    test "$(cat "$T/s3/db_password")|$(cat "$T/s3/encryption_key")" = "old+pw/1=|enc old 0123456789abcdef0123456789"
  check "make-secrets --from-env: URL built from POSTGRES_PASSWORD, escaped, dev DATABASE_URL ignored" \
    test "$(cat "$T/s3/database_url")" = 'postgresql://bunker46:old%2Bpw%2F1%3D@db:5432/bunker46'
  printf 'ENCRYPTION_KEY=${X}\n' >"$T/bad.env"
  check "make-secrets --from-env: refuses a reference, writes nothing" \
    bash -c "! bash '$ROOT/deploy/make-secrets.sh' --dir '$T/s4' --from-env '$T/bad.env' >/dev/null 2>&1 && ! ls '$T/s4'/* >/dev/null 2>&1"

  # run-compose with a stub docker that records its args and the NAMES in its environment
  mkdir -p "$T/bin" "$T/creds" "$T/run"
  cat >"$T/bin/docker" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$@" >"$STUB_LOG.args"
env | cut -d= -f1 | sort >"$STUB_LOG.envnames"
printf '%s' "${WEBAUTHN_RP_NAME-}" >"$STUB_LOG.rpname"
STUB
  chmod +x "$T/bin/docker"
  cp "$T/old.env" "$T/creds/sovereignbunker.env"
  printf 'LD_PRELOAD=/x.so\n' >>"$T/creds/sovereignbunker.env"
  rc() { env PATH="$T/bin:$PATH" STUB_LOG="$T/stub" CREDENTIALS_DIRECTORY="$T/creds" RUNTIME_DIRECTORY="$T/run" \
    ENCRYPTION_KEY=from-caller bash "$ROOT/deploy/run-compose.sh" "$@"; }
  if rc up -d >"$T/rc.out" 2>&1; then ok "run-compose up -d runs"; else nok "run-compose up -d runs"; cat "$T/rc.out"; fi
  check "run-compose: secrets dir 0700" test "$(stat -c %a "$T/run/secrets")" = 700
  check "run-compose: encryption_key file 0400 uid 1001 with the value" \
    test "$(mode_owner "$T/run/secrets/encryption_key")|$(cat "$T/run/secrets/encryption_key")" = "400 1001|enc old 0123456789abcdef0123456789"
  check "run-compose: db_password 0400 root" test "$(mode_owner "$T/run/secrets/db_password")" = "400 0"
  check "run-compose: no secret key name in compose's environment" \
    bash -c "! grep -qxE 'POSTGRES_PASSWORD|DATABASE_URL|JWT_SECRET|JWT_REFRESH_SECRET|ENCRYPTION_KEY|NSEC_ENCRYPTION_KEY|TOTP_ENCRYPTION_KEY' '$T/stub.envnames'"
  check "run-compose: LD_PRELOAD from the env file not exported" bash -c "! grep -qx LD_PRELOAD '$T/stub.envnames'"
  check "run-compose: non-secret value with a space exported intact" test "$(cat "$T/stub.rpname")" = 'Sovereign Bunker'
  check "run-compose: SB_SECRETS_DIR exported" grep -qx SB_SECRETS_DIR "$T/stub.envnames"
  check "run-compose: compose args" test "$(tr '\n' ' ' <"$T/stub.args")" = \
    "compose --env-file /dev/null -f $ROOT/docker-compose.yml -f $ROOT/deploy/compose.systemd.yml up -d "
  rc up >/dev/null 2>&1
  check "run-compose: unit mode is foreground --abort-on-container-exit" \
    test "$(tail -n 2 "$T/stub.args" | tr '\n' ' ')" = "up --abort-on-container-exit "
  check "run-compose: rejects extra args" bash -c "! env CREDENTIALS_DIRECTORY='$T/creds' RUNTIME_DIRECTORY='$T/run' bash '$ROOT/deploy/run-compose.sh' up --build >/dev/null 2>&1"
  cp "$T/bad.env" "$T/creds/sovereignbunker.env"
  check "run-compose: refuses an env with a reference" bash -c "! env PATH='$T/bin:$PATH' STUB_LOG='$T/stub2' CREDENTIALS_DIRECTORY='$T/creds' RUNTIME_DIRECTORY='$T/run' bash '$ROOT/deploy/run-compose.sh' up -d >/dev/null 2>&1 && test ! -e '$T/stub2.args'"

  # enroll-tpm with stub systemd tools: "encrypt" = base64 with a header, "decrypt" = reverse;
  # STUB_CORRUPT=1 makes decrypt return different bytes.
  mkdir -p "$T/sbin"
  cat >"$T/sbin/systemctl" <<'STUB'
#!/usr/bin/env bash
if [ "${1-}" = --version ]; then echo "systemd ${STUB_SYSTEMD_VERSION:-252} (${STUB_SYSTEMD_VERSION:-252}.1-1)"; exit 0; fi
exit 0
STUB
  cat >"$T/sbin/systemd-creds" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$@" >>"$STUB_LOG"
case "$1" in
  encrypt) in="${@: -2:1}"; out="${@: -1}"; { echo "STUBCRED $(date +%s%N)"; base64 -w0 <"$in"; } >"$out" ;;
  decrypt) in="${@: -2:1}"; tail -n +2 "$in" | base64 -d; [ "${STUB_CORRUPT:-0}" = 1 ] && echo extra; true ;;
esac
STUB
  chmod +x "$T/sbin/systemctl" "$T/sbin/systemd-creds"
  bash "$ROOT/deploy/make-secrets.sh" --write-env "$T/enroll.env" >/dev/null 2>&1
  en() { env PATH="$T/sbin:$PATH" STUB_LOG="$T/creds.log" SB_ENROLL_TEST_NO_TPM=1 \
    bash "$ROOT/deploy/enroll-tpm.sh" --env-file "$T/enroll.env" --cred "$T/etc/sb.cred" --no-unit --yes "$@"; }
  if en >"$T/en.out" 2>&1; then ok "enroll: seals and verifies"; else nok "enroll: seals and verifies"; cat "$T/en.out"; fi
  check "enroll: credential 0600" test "$(stat -c %a "$T/etc/sb.cred")" = 600
  check "enroll: default passes --tpm2-pcrs= (empty) explicitly" grep -qx -- '--tpm2-pcrs=' "$T/creds.log"
  : >"$T/creds.log"
  en --pcrs 0,7 >/dev/null 2>&1
  check "enroll: --pcrs 0,7 becomes --tpm2-pcrs=0+7" grep -qx -- '--tpm2-pcrs=0+7' "$T/creds.log"
  check "enroll: bad --pcrs refused" bash -c "! env PATH='$T/sbin:$PATH' STUB_LOG=/dev/null SB_ENROLL_TEST_NO_TPM=1 bash '$ROOT/deploy/enroll-tpm.sh' --env-file '$T/enroll.env' --cred '$T/etc/x.cred' --no-unit --yes --pcrs '0;7' >/dev/null 2>&1"
  sum_before="$(sha256sum <"$T/etc/sb.cred")"
  check "enroll: verification failure exits non-zero" bash -c "! env PATH='$T/sbin:$PATH' STUB_LOG=/dev/null STUB_CORRUPT=1 SB_ENROLL_TEST_NO_TPM=1 bash '$ROOT/deploy/enroll-tpm.sh' --env-file '$T/enroll.env' --cred '$T/etc/sb.cred' --no-unit --yes --pcrs 7 >/dev/null 2>&1"
  check "enroll: verification failure keeps the old credential" test "$(sha256sum <"$T/etc/sb.cred")" = "$sum_before"
  check "enroll: no candidate left behind" bash -c "! ls -A '$T/etc' | grep -q '^\.sovereignbunker'"
  check "enroll: systemd 249 refused" bash -c "! env PATH='$T/sbin:$PATH' STUB_LOG=/dev/null STUB_SYSTEMD_VERSION=249 SB_ENROLL_TEST_NO_TPM=1 bash '$ROOT/deploy/enroll-tpm.sh' --env-file '$T/enroll.env' --cred '$T/etc/y.cred' --no-unit --yes >/dev/null 2>&1"
  check "enroll: env with a reference refused" bash -c "! env PATH='$T/sbin:$PATH' STUB_LOG=/dev/null SB_ENROLL_TEST_NO_TPM=1 bash '$ROOT/deploy/enroll-tpm.sh' --env-file '$T/bad.env' --cred '$T/etc/z.cred' --no-unit --yes >/dev/null 2>&1 && test ! -e '$T/etc/z.cred'"
}

# ---------------------------------------------------------------- export-recovery-kit.sh
if ! command -v age >/dev/null || ! command -v age-keygen >/dev/null; then
  skip "export-recovery-kit (age not installed)"
else
  age-keygen -o "$T/kit.key" 2>/dev/null
  R="$(age-keygen -y "$T/kit.key")"
  printf '%s\n' '  ENCRYPTION_KEY=enc-kit-0123456789abcdef0123456789abcdef' 'JWT_SECRET=jwt-kit-0123456789abcdef0123456789abcdef' \
    'POSTGRES_PASSWORD=pgkit' 'WEBAUTHN_RP_NAME=Sovereign Bunker' \
    "TOTP_ENCRYPTION_KEY=\"totp it's 0123456789abcdef0123456789\"" >"$T/kit.env"
  mkdir -p "$T/kit" "$T/kitfull"
  if bash "$ROOT/deploy/export-recovery-kit.sh" --env-file "$T/kit.env" --out "$T/kit" --recipient "$R" >"$T/kit.out" 2>&1; then ok "kit: default export"; else nok "kit: default export"; cat "$T/kit.out"; fi
  age -d -i "$T/kit.key" "$T/kit"/*.age >"$T/kit.plain"
  sb_env_load "$T/kit.plain" 2>/dev/null
  check "kit: AES keys only, values exact" test "${SB_ENV[ENCRYPTION_KEY]-}|${SB_ENV[TOTP_ENCRYPTION_KEY]-}|${SB_ENV[JWT_SECRET]-absent}" = \
    "enc-kit-0123456789abcdef0123456789abcdef|totp it's 0123456789abcdef0123456789|absent"
  check "kit: output holds no value" bash -c "! grep -qF enc-kit '$T/kit.out'"
  bash "$ROOT/deploy/export-recovery-kit.sh" --env-file "$T/kit.env" --out "$T/kitfull" --full --recipient "$R" >/dev/null 2>&1
  age -d -i "$T/kit.key" "$T/kitfull"/*.age >"$T/kitfull.plain"
  sb_env_load "$T/kitfull.plain" 2>/dev/null
  check "kit --full: every key, values exact" test "${SB_ENV[JWT_SECRET]-}|${SB_ENV[POSTGRES_PASSWORD]-}|${SB_ENV[WEBAUTHN_RP_NAME]-}" = \
    "jwt-kit-0123456789abcdef0123456789abcdef|pgkit|Sovereign Bunker"
  mkdir -p "$T/kitbad"
  printf '%s\n' 'MASTER=abc' 'ENCRYPTION_KEY="${MASTER}"' >"$T/kitbad.env"
  check "kit: reference refused, no kit written" bash -c "! bash '$ROOT/deploy/export-recovery-kit.sh' --env-file '$T/kitbad.env' --out '$T/kitbad' --recipient '$R' >/dev/null 2>&1 && test -z \"\$(ls -A '$T/kitbad')\""
  printf '%s\n' 'ENCRYPTION_KEY="abc' 'def"' >"$T/kitbad.env"
  check "kit: multi-line value refused, no kit written" bash -c "! bash '$ROOT/deploy/export-recovery-kit.sh' --env-file '$T/kitbad.env' --out '$T/kitbad' --recipient '$R' >/dev/null 2>&1 && test -z \"\$(ls -A '$T/kitbad')\""
fi

echo
echo "passed $PASS, failed $FAIL, skipped $SKIP"
[ "$FAIL" -eq 0 ]
