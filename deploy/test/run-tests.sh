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
# rk [BYTES]: a fresh random hex value for a fixture key (no key literal lives in this file).
rk() { openssl rand -hex "${1:-24}"; }
command -v openssl >/dev/null || { echo "openssl is required" >&2; exit 2; }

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
parse_refused "hash right after a closing quote refused" "K='a'#x"
parse_ok "space-hash comment after a closing quote" "K='a' #x" K a
parse_refused "TAB in an unquoted value refused" $'A=b\tc\n'
parse_refused "TAB before # in an unquoted value refused" $'A=b\t# c\n'
parse_ok "TAB inside quotes kept" $'A="b\tc"\n' A $'b\tc'
parse_ok "only space-hash starts a comment" $'A=b#c # d\n' A 'b#c'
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

# --- apps/server/docker-recover-account.sh: laid out as in the image, with a stand-in for node -------
mkdir -p "$T/app" "$T/bin"
cp "$FE" "$T/app/docker-file-env.sh"
cp "$ROOT/apps/server/docker-recover-account.sh" "$T/app/recover-account.sh"
printf '#!/bin/sh\nprintf "%%s|" "$PWD" "${DATABASE_URL-unset}" "${JWT_SECRET-unset}" "$@"\n' >"$T/bin/node"
chmod +x "$T/bin/node"
printf 'postgresql://db\n' >"$T/dburl"
APP="$(cd "$T/app" && pwd)"
# ra [VAR=value ...] -> what the command is started with, from another directory
ra() { (cd / && env -i PATH="$T/bin:$PATH" "$@" "$SH" "$T/app/recover-account.sh" --user 'a b' --disable-totp 2>/dev/null); }
check "recover-account: database address from its file, no other secret, arguments kept" \
  test "$(ra DATABASE_URL_FILE="$T/dburl" JWT_SECRET_FILE="$T/f1")" = "$APP|postgresql://db|unset|dist/cli/recover-account.js|--user|a b|--disable-totp|"
check "recover-account: plain DATABASE_URL works" \
  test "$(ra DATABASE_URL=plain)" = "$APP|plain|unset|dist/cli/recover-account.js|--user|a b|--disable-totp|"
check "recover-account: an unreadable address file stops it" test -z "$(ra DATABASE_URL_FILE="$T/none")"

# --- apps/web/docker-entrypoint.sh: which peer Caddy trusts for X-Forwarded-For -------------------
WE="$ROOT/apps/web/docker-entrypoint.sh"
printf 'Iface\tDestination\tGateway\tFlags\neth0\t00000000\t010012AC\t0003\neth0\t000012AC\t00000000\t0001\n' >"$T/route"
printf 'Iface\tDestination\tGateway\tFlags\neth0\t000012AC\t00000000\t0001\n' >"$T/route-nogw"
# we [VAR=value ...] -> the TRUSTED_PROXIES the entrypoint hands to its command
we() { env -i PATH="$PATH" SB_ROUTE_FILE="$T/route" "$@" "$SH" "$WE" sh -c 'printf %s "$TRUSTED_PROXIES"' 2>/dev/null; }
check "web entrypoint: default = the container gateway" test "$(we)" = 172.18.0.1/32
check "web entrypoint: IPv4 WEB_BIND keeps the gateway" test "$(we WEB_BIND=0.0.0.0)" = 172.18.0.1/32
check "web entrypoint: IPv6 WEB_BIND trusts no gateway" test "$(we WEB_BIND=::)" = 127.0.0.1/32
check "web entrypoint: IPv6 WEB_BIND, bracketed" test "$(we 'WEB_BIND=[::]')" = 127.0.0.1/32
check "web entrypoint: TRUSTED_PROXIES wins" test "$(we WEB_BIND=:: 'TRUSTED_PROXIES=10.0.0.1/32 10.0.0.2/32')" = '10.0.0.1/32 10.0.0.2/32'
check "web entrypoint: no default route -> loopback only" test "$(we SB_ROUTE_FILE="$T/route-nogw")" = 127.0.0.1/32
check "web entrypoint: runs its command with the arguments intact" \
  test "$(env -i PATH="$PATH" SB_ROUTE_FILE="$T/route" "$SH" "$WE" sh -c 'printf "%s|" "$@"' x 'a b' c 2>/dev/null)" = 'a b|c|'
# The real entrypoint, with stub npx/node: secrets loaded before both run, _FILE gone, bad input stops it.
mkdir -p "$T/ep/bin"
cp "$ROOT/apps/server/docker-entrypoint.sh" "$FE" "$T/ep/"
printf '#!/bin/sh\necho "npx DATABASE_URL=${DATABASE_URL:+set}"\n' >"$T/ep/bin/npx"
printf '#!/bin/sh\necho "node JWT_SECRET=${JWT_SECRET:+set} FILE=${JWT_SECRET_FILE:-gone} NSEC=${NSEC_ENCRYPTION_KEY-unset}"\n' >"$T/ep/bin/node"
chmod +x "$T/ep/bin/npx" "$T/ep/bin/node"
printf 'postgresql://u:%s@db:5432/x\n' "$(rk 8)" >"$T/url"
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
# read the owners from that record, and tell the scripts' ownership checks that this user stands in
# for root (SB_TEST_OWNER_UID); modes and contents are checked on the real files.
if [ "$(id -u)" -eq 0 ]; then
  mode_owner() { stat -c '%a %u' "$1"; }
else
  echo "note - not root: id/chown stubbed, owners checked from the chown record"
  mkdir -p "$T/fakeroot"
  REAL_ID="$(command -v id)"
  SB_TEST_OWNER_UID="$("$REAL_ID" -u)"
  export SB_TEST_OWNER_UID
  cat >"$T/fakeroot/id" <<STUB
#!/usr/bin/env bash
if [ "\${1-}" = -u ]; then echo 0; else exec "$REAL_ID" "\$@"; fi
STUB
  cat >"$T/fakeroot/chown" <<'STUB'
#!/usr/bin/env bash
# Record the owner under the final name: mktemp names are .<name>.XXXXXX, renamed to <name>.
p="${@: -1}"
f="$(basename -- "$p")"
f="${f#.}"
f="${f%.*}"
echo "${1%%:*} $(cd "$(dirname -- "$p")" && pwd)/$f" >>"$CHOWN_LOG"
STUB
  chmod +x "$T/fakeroot/id" "$T/fakeroot/chown"
  export CHOWN_LOG="$T/chown.log" PATH="$T/fakeroot:$PATH"
  mode_owner() {
    local p
    p="$(cd "$(dirname -- "$1")" && pwd)/$(basename -- "$1")"
    echo "$(stat -c %a "$1") $(awk -v f="$p" '$2 == f { o = $1 } END { print o }' "$CHOWN_LOG")"
  }
fi
MS="$ROOT/deploy/make-secrets.sh"
export T ROOT
# same_value FILE ENVFILE KEY: the file holds exactly the env's value (compared, never printed)
same_value() {
  bash -c '. "$1/deploy/lib-env.sh"; sb_env_load "$3" 2>/dev/null || exit 1; v=""; sb_read_secret_file "$2" v; [ "$v" = "${SB_ENV[$4]-}" ]' _ "$ROOT" "$1" "$2" "$3"
}

# ---- make-secrets: generate
D="$T/secrets"
if bash "$MS" --dir "$D" >"$T/ms.out" 2>&1; then ok "make-secrets generates"; else nok "make-secrets generates"; cat "$T/ms.out"; fi
check "make-secrets: new dir mode 0700, root" test "$(mode_owner "$D")" = "700 0"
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
check "make-secrets: refuses to overwrite" bash -c "! bash '$MS' --dir '$D' >/dev/null 2>&1"
check "make-secrets: files unchanged after refusal" test "$(cat "$D"/* | sha256sum)" = "$sum1"
bash "$MS" --dir "$T/s2" --with-purpose-keys >/dev/null 2>&1
check "make-secrets: --with-purpose-keys fills them" test -s "$T/s2/nsec_encryption_key" -a -s "$T/s2/totp_encryption_key"

# ---- make-secrets: directories it did not create are checked, never chmod/chowned
mkdir -m 0755 "$T/pubdir"
check "make-secrets: existing group/world-readable dir refused" bash -c "! bash '$MS' --dir '$T/pubdir' >/dev/null 2>&1"
check "make-secrets: refused dir left as it was (0755, empty)" test "$(stat -c %a "$T/pubdir")|$(ls -A "$T/pubdir")" = "755|"
mkdir -m 0700 "$T/realdir"
ln -s "$T/realdir" "$T/linkdir"
check "make-secrets: symlinked dir refused" bash -c "! bash '$MS' --dir '$T/linkdir' >/dev/null 2>&1 && test -z \"\$(ls -A '$T/realdir')\""
mkdir -m 0700 "$T/privdir"
check "make-secrets: existing private dir accepted" bash -c "bash '$MS' --dir '$T/privdir' >/dev/null 2>&1"
check "make-secrets: missing parent refused" bash -c "! bash '$MS' --dir '$T/no/such/dir' >/dev/null 2>&1"
# World-writable and sticky fixtures sit directly in $T, which stays 0700: nobody else can reach them.
mkdir -m 0777 "$T/ww"
chmod 0777 "$T/ww"
check "make-secrets: new dir under a world-writable ancestor refused, nothing created" \
  bash -c "! bash '$MS' --dir '$T/ww/s' >/dev/null 2>&1 && test ! -e '$T/ww/s'"
mkdir -m 0700 "$T/ww/priv"
check "make-secrets: existing private dir under a world-writable ancestor refused" \
  bash -c "! bash '$MS' --dir '$T/ww/priv' >/dev/null 2>&1 && test -z \"\$(ls -A '$T/ww/priv')\""
mkdir "$T/sticky"
chmod 1777 "$T/sticky"
check "make-secrets: sticky world-writable ancestor (like /tmp) accepted" bash -c "bash '$MS' --dir '$T/sticky/s' >/dev/null 2>&1"
ln -s "$T/ww" "$T/wwlink"
check "make-secrets: world-writable ancestor behind a symlink refused" \
  bash -c "! bash '$MS' --dir '$T/wwlink/s2' >/dev/null 2>&1 && test ! -e '$T/ww/s2'"

# ---- make-secrets: --write-env, --from-env, --to-env
bash "$MS" --write-env "$T/gen.env" >/dev/null 2>&1
check "make-secrets --write-env: mode 0600" test "$(stat -c %a "$T/gen.env")" = 600
check "make-secrets --write-env: parses with required keys" \
  bash -c ". '$ROOT/deploy/lib-env.sh'; sb_env_load '$T/gen.env' && sb_env_require POSTGRES_PASSWORD JWT_SECRET JWT_REFRESH_SECRET ENCRYPTION_KEY"
check "make-secrets --write-env: refuses to overwrite" bash -c "! bash '$MS' --write-env '$T/gen.env' >/dev/null 2>&1"
OLD_PW_HEX="$(rk 8)"
OLD_PW="${OLD_PW_HEX}+/1="     # needs URL escaping
OLD_ENC="enc old $(rk)"        # spaces, as Compose allows them unquoted
OLD_NSEC="$(rk)"
printf '%s\n' "DATABASE_URL=postgresql://bunker46:$(rk 8)@localhost:5432/bunker46" "POSTGRES_PASSWORD=$OLD_PW" \
  "JWT_SECRET=$(rk)" "JWT_REFRESH_SECRET=$(rk)" \
  "  export ENCRYPTION_KEY=\"$OLD_ENC\"" 'WEBAUTHN_RP_NAME=Sovereign Bunker' >"$T/old.env"
bash "$MS" --dir "$T/s3" --from-env "$T/old.env" >/dev/null 2>&1
check "make-secrets --from-env: values copied" \
  test "$(cat "$T/s3/db_password")|$(cat "$T/s3/encryption_key")" = "$OLD_PW|$OLD_ENC"
check "make-secrets --from-env: URL built from POSTGRES_PASSWORD, escaped, dev DATABASE_URL ignored" \
  test "$(cat "$T/s3/database_url")" = "postgresql://bunker46:${OLD_PW_HEX}%2B%2F1%3D@db:5432/bunker46"
cp "$T/old.env" "$T/oldp.env"
printf '%s\n' "NSEC_ENCRYPTION_KEY=$OLD_NSEC" >>"$T/oldp.env"
bash "$MS" --dir "$T/s3p" --from-env "$T/oldp.env" >"$T/s3p.out" 2>&1
check "make-secrets --from-env: inactive purpose key NOT copied by default (file empty)" test ! -s "$T/s3p/nsec_encryption_key"
check "make-secrets --from-env: ... and a warning names it, without its value" \
  bash -c "grep -q 'NOT copying NSEC_ENCRYPTION_KEY' '$T/s3p.out' && ! grep -qF '$OLD_NSEC' '$T/s3p.out'"
bash "$MS" --dir "$T/s3k" --from-env "$T/oldp.env" --keep-purpose-keys >/dev/null 2>&1
check "make-secrets --from-env --keep-purpose-keys: copied" same_value "$T/s3k/nsec_encryption_key" "$T/oldp.env" NSEC_ENCRYPTION_KEY
printf 'ENCRYPTION_KEY=${X}\n' >"$T/bad.env"
check "make-secrets --from-env: refuses a reference, writes nothing" \
  bash -c "! bash '$MS' --dir '$T/s4' --from-env '$T/bad.env' >/dev/null 2>&1 && ! ls '$T/s4'/* >/dev/null 2>&1"
bash "$MS" --dir "$T/s2" --to-env "$T/to.env" >"$T/to.out" 2>&1
check "make-secrets --to-env: mode 0600" test "$(stat -c %a "$T/to.env")" = 600
for pair in db_password:POSTGRES_PASSWORD jwt_secret:JWT_SECRET jwt_refresh_secret:JWT_REFRESH_SECRET \
  encryption_key:ENCRYPTION_KEY nsec_encryption_key:NSEC_ENCRYPTION_KEY totp_encryption_key:TOTP_ENCRYPTION_KEY; do
  check "make-secrets --to-env: ${pair#*:} equals ${pair%%:*}" same_value "$T/s2/${pair%%:*}" "$T/to.env" "${pair#*:}"
done
check "make-secrets --to-env: output holds no value" bash -c "! grep -qF -f '$T/s2/encryption_key' '$T/to.out'"
check "make-secrets --to-env: refuses to overwrite" bash -c "! bash '$MS' --dir '$T/s2' --to-env '$T/to.env' >/dev/null 2>&1"
# a refused value after the temp file exists, in a directory whose name holds an apostrophe: the
# EXIT trap must still remove the temp file (it held secrets)
bash "$MS" --dir "$T/qsrc" >/dev/null 2>&1
chmod u+w "$T/qsrc/encryption_key"
printf '%s' "$(rk 12)'$(rk 12)\"$(rk 12)" >"$T/qsrc/encryption_key"   # both quote kinds
mkdir -m 0700 "$T/q'dir"
check "make-secrets --to-env: value with both quote kinds refused" bash -c "! bash \"\$1\" --dir \"\$2\" --to-env \"\$3\" >/dev/null 2>&1" _ "$MS" "$T/qsrc" "$T/q'dir/out.env"
check "make-secrets --to-env: ... temp file removed although the path holds an apostrophe" test -z "$(ls -A "$T/q'dir")"
check "make-secrets --to-env: refuses an unsafe dir" bash -c "! bash '$MS' --dir '$T/linkdir' --to-env '$T/to2.env' >/dev/null 2>&1 && test ! -e '$T/to2.env'"

# ---- run-compose with a stub docker: records compose args and the NAMES in its environment;
#      `docker info` exits STUB_INFO_RC (0 = dockerd answers), `docker volume inspect` exits
#      STUB_VOLUME_RC (0 = the volume exists), `docker volume ls` prints STUB_VOLUMES
mkdir -p "$T/bin" "$T/creds" "$T/rstate"
mkdir -m 0700 "$T/run"
cat >"$T/bin/docker" <<'STUB'
#!/usr/bin/env bash
case "${1-} ${2-}" in
  "info "*) exit "${STUB_INFO_RC:-0}" ;;
  "volume inspect") exit "${STUB_VOLUME_RC:-0}" ;;
  "volume ls") [ -z "${STUB_VOLUMES-}" ] || printf '%s\n' "$STUB_VOLUMES"; exit 0 ;;
esac
printf '%s\n' "$@" >"$STUB_LOG.args"
pwd >"$STUB_LOG.cwd"
env | cut -d= -f1 | sort >"$STUB_LOG.envnames"
printf '%s' "${WEBAUTHN_RP_NAME-}" >"$STUB_LOG.rpname"
STUB
chmod +x "$T/bin/docker"
cp "$T/old.env" "$T/creds/sovereignbunker.env"
printf '%s\n' 'LD_PRELOAD=/x.so' 'COMPOSE_PROJECT_NAME=-Smoke_Proj' 'COMPOSE_FILE=docker-compose.dev.yml' \
  'COMPOSE_PROFILES=dev' 'COMPOSE_ENV_FILES=/tmp/other.env' 'DOCKER_HOST=tcp://198.51.100.7:2375' >>"$T/creds/sovereignbunker.env"
rc() { env PATH="$T/bin:$PATH" STUB_LOG="$T/stub" CREDENTIALS_DIRECTORY="$T/creds" RUNTIME_DIRECTORY="$T/run" \
  SB_STATE_DIR="$T/rstate" ENCRYPTION_KEY=from-caller bash "$ROOT/deploy/run-compose.sh" "$@"; }
export -f rc
if rc up -d >"$T/rc.out" 2>&1; then ok "run-compose up -d runs"; else nok "run-compose up -d runs"; cat "$T/rc.out"; fi
check "run-compose: secrets dir 0700 root" test "$(mode_owner "$T/run/secrets")" = "700 0"
check "run-compose: encryption_key file 0400 uid 1001 with the value" \
  test "$(mode_owner "$T/run/secrets/encryption_key")|$(cat "$T/run/secrets/encryption_key")" = "400 1001|$OLD_ENC"
check "run-compose: db_password 0400 root" test "$(mode_owner "$T/run/secrets/db_password")" = "400 0"
check "run-compose: no secret key name in compose's environment" \
  bash -c "! grep -qxE 'POSTGRES_PASSWORD|DATABASE_URL|JWT_SECRET|JWT_REFRESH_SECRET|ENCRYPTION_KEY|NSEC_ENCRYPTION_KEY|TOTP_ENCRYPTION_KEY' '$T/stub.envnames'"
check "run-compose: LD_PRELOAD from the env file not exported" bash -c "! grep -qx LD_PRELOAD '$T/stub.envnames'"
check "run-compose: COMPOSE_*/DOCKER_* from the env file never reach Compose" \
  bash -c "! grep -qxE 'COMPOSE_FILE|COMPOSE_PROFILES|COMPOSE_ENV_FILES|COMPOSE_PROJECT_NAME|DOCKER_HOST' '$T/stub.envnames'"
check "run-compose: ... each named in a warning" \
  bash -c "for k in COMPOSE_FILE COMPOSE_PROFILES COMPOSE_ENV_FILES DOCKER_HOST; do grep -q \"ignoring \$k from\" '$T/rc.out' || exit 1; done"
check "run-compose: non-secret value with a space exported intact" test "$(cat "$T/stub.rpname")" = 'Sovereign Bunker'
check "run-compose: SB_SECRETS_DIR exported" grep -qx SB_SECRETS_DIR "$T/stub.envnames"
check "run-compose: compose args (project fixed with -p, normalised)" test "$(tr '\n' ' ' <"$T/stub.args")" = \
  "compose --env-file /dev/null -p smoke_proj -f $ROOT/docker-compose.yml -f $ROOT/deploy/compose.systemd.yml up -d "
rc up >/dev/null 2>&1
check "run-compose: unit mode is foreground --abort-on-container-exit" \
  test "$(tail -n 2 "$T/stub.args" | tr '\n' ' ')" = "up --abort-on-container-exit "
rm -f "$T/stub.args"
check "run-compose: missing database volume, no marker: refused before compose" \
  bash -c "! STUB_VOLUME_RC=1 rc up -d >/dev/null 2>&1 && test ! -e '$T/stub.args'"
echo other_proj >"$T/rstate/allow-new-database"
check "run-compose: missing volume, marker for ANOTHER project: refused" \
  bash -c "! STUB_VOLUME_RC=1 rc up -d >/dev/null 2>&1 && test ! -e '$T/stub.args'"
echo smoke_proj >"$T/rstate/allow-new-database"
check "run-compose: docker unreachable: refused, marker kept" \
  bash -c "! STUB_INFO_RC=1 STUB_VOLUME_RC=1 rc up -d >/dev/null 2>&1 && test ! -e '$T/stub.args' && test -e '$T/rstate/allow-new-database'"
check "run-compose: missing volume with this project's marker: proceeds" bash -c "STUB_VOLUME_RC=1 rc up -d >/dev/null 2>&1 && test -e '$T/stub.args'"
check "run-compose: ... marker kept until the volume exists (a failed first up can retry)" \
  test "$(cat "$T/rstate/allow-new-database" 2>/dev/null)" = smoke_proj
check "run-compose: ... volume now there: marker dropped" bash -c "rc up -d >/dev/null 2>&1 && test ! -e '$T/rstate/allow-new-database'"
echo smoke_proj >"$T/rstate/allow-new-database"
check "run-compose: volume exists (made by someone else): stale marker removed, on any command" \
  bash -c "rc ps >/dev/null 2>&1 && test ! -e '$T/rstate/allow-new-database'"
cp "$T/creds/sovereignbunker.env" "$T/creds.keep"
printf '%s\n' "SB_STATE_DIR=$T/evil" 'SB_ROOT=/nonexistent' 'PROJECT=evil' >>"$T/creds/sovereignbunker.env"
mkdir -m 0700 "$T/evil"
echo evil >"$T/evil/allow-new-database"
rc up -d >"$T/rc3.out" 2>&1
check "run-compose: SB_STATE_DIR in the credential is ignored, with a warning" \
  bash -c "grep -q 'ignoring SB_STATE_DIR' '$T/rc3.out' && test -e '$T/evil/allow-new-database'"
check "run-compose: credential keys cannot overwrite the script's own variables" \
  test "$(tr '\n' ' ' <"$T/stub.args")" = "compose --env-file /dev/null -p smoke_proj -f $ROOT/docker-compose.yml -f $ROOT/deploy/compose.systemd.yml up -d "
mv "$T/creds.keep" "$T/creds/sovereignbunker.env"
check "run-compose: rejects extra args" bash -c "! env CREDENTIALS_DIRECTORY='$T/creds' RUNTIME_DIRECTORY='$T/run' bash '$ROOT/deploy/run-compose.sh' up --build >/dev/null 2>&1"
chmod 0755 "$T/run"
check "run-compose: refuses a RUNTIME_DIRECTORY open to others" bash -c "! rc up -d >/dev/null 2>&1"
chmod 0700 "$T/run"
cp "$T/bad.env" "$T/creds/sovereignbunker.env"
check "run-compose: refuses an env with a reference" bash -c "! env PATH='$T/bin:$PATH' STUB_LOG='$T/stub2' CREDENTIALS_DIRECTORY='$T/creds' RUNTIME_DIRECTORY='$T/run' bash '$ROOT/deploy/run-compose.sh' up -d >/dev/null 2>&1 && test ! -e '$T/stub2.args'"

# ---- enroll-tpm with stub systemd tools: "encrypt" = a unique header + base64, "decrypt" =
#      reverse; STUB_CORRUPT=1 makes decrypt of a CANDIDATE (temp) credential return other bytes.
#      It runs from a copy of the tree with sane ownership/modes (its own tree check needs that).
mkdir -p "$T/sbin" "$T/tree/deploy" "$T/tree/apps/server" "$T/tree/apps/web"
cp "$ROOT"/deploy/*.sh "$ROOT/deploy/compose.systemd.yml" "$ROOT/deploy/sovereignbunker.service" "$T/tree/deploy/"
cp "$ROOT/docker-compose.yml" "$T/tree/"
cp "$ROOT/apps/server/Dockerfile" "$T/tree/apps/server/"
cp "$ROOT/apps/web/Dockerfile" "$T/tree/apps/web/"
chmod -R go-w "$T/tree"
cat >"$T/sbin/systemctl" <<'STUB'
#!/usr/bin/env bash
if [ "${1-}" = --version ]; then echo "systemd ${STUB_SYSTEMD_VERSION:-252} (${STUB_SYSTEMD_VERSION:-252}.1-1)"; exit 0; fi
[ -z "${STUB_LOG-}" ] || printf '%s\n' "$*" >>"$STUB_LOG.systemctl"
exit 0
STUB
cat >"$T/sbin/systemd-creds" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$@" >>"$STUB_LOG"
case "$1" in
  encrypt) in="${@: -2:1}"; out="${@: -1}"; { echo "STUBCRED $(date +%s%N)"; base64 -w0 <"$in"; } >"$out" ;;
  decrypt)
    in="${@: -2:1}"
    out="${@: -1}"
    [ "$(head -c 8 "$in")" = STUBCRED ] || { echo "stub: not a credential" >&2; exit 1; }
    [ "$out" = - ] || exec >"$out"
    tail -n +2 "$in" | base64 -d
    case "$in" in */.sovereignbunker.env.cred.*) [ "${STUB_CORRUPT:-0}" = 1 ] && echo extra ;; esac
    true
    ;;
esac
STUB
cp "$T/bin/docker" "$T/sbin/docker"
chmod +x "$T/sbin/systemctl" "$T/sbin/systemd-creds"
bash "$MS" --write-env "$T/enroll.env" >/dev/null 2>&1
EN="$T/tree/deploy/enroll-tpm.sh"
en() { env PATH="$T/sbin:$PATH" STUB_LOG="$T/creds.log" SB_ENROLL_TEST_NO_TPM=1 SB_STATE_DIR="$T/state" \
  bash "$EN" --env-file "$T/enroll.env" --cred "$T/etc/sb.cred" --no-unit --yes "$@"; }
cred_sum() { sha256sum <"$T/etc/sb.cred"; }
export EN
export -f en
if STUB_VOLUME_RC=1 en >"$T/en.out" 2>&1; then ok "enroll: seals and verifies"; else nok "enroll: seals and verifies"; cat "$T/en.out"; fi
check "enroll: new credential dir 0700, credential 0600" test "$(stat -c %a "$T/etc")|$(stat -c %a "$T/etc/sb.cred")" = "700|600"
check "enroll: default passes --tpm2-pcrs= (empty) explicitly" grep -qx -- '--tpm2-pcrs=' "$T/creds.log"
check "enroll: no database volume -> first-install marker names the project" \
  test "$(cat "$T/state/allow-new-database" 2>/dev/null)" = "$(basename "$T/tree" | tr -cd 'a-z0-9_-')"
: >"$T/creds.log"
en --pcrs 0,7 >"$T/en2.out" 2>&1
check "enroll: --pcrs 0,7 becomes --tpm2-pcrs=0+7" grep -qx -- '--tpm2-pcrs=0+7' "$T/creds.log"
check "enroll: re-enroll keeps the old credential as .prev (0600)" test "$(stat -c %a "$T/etc/sb.cred.prev" 2>/dev/null)" = 600
check "enroll: database volume exists -> marker removed" test ! -e "$T/state/allow-new-database"
# the database-volume decision is taken before anything is written
OLDVOL="$(printf 'oldname_pgdata\toldname')"
export OLDVOL
sum_before="$(cred_sum)"
STUB_INFO_RC=1 STUB_VOLUME_RC=1 en >"$T/di.out" 2>&1 && di_rc=0 || di_rc=$?
check "enroll: docker unreachable: refused" bash -c "test '$di_rc' -ne 0 && grep -q 'docker is not reachable' '$T/di.out'"
check "enroll: ... credential unchanged, no marker" bash -c "test \"\$(sha256sum <'$T/etc/sb.cred')\" = '$sum_before' && test ! -e '$T/state/allow-new-database'"
STUB_VOLUME_RC=1 STUB_VOLUMES="$OLDVOL" en >"$T/nd.out" 2>&1 && nd_rc=0 || nd_rc=$?
check "enroll: no project volume while another database volume exists: refused" test "$nd_rc" -ne 0
check "enroll: ... credential unchanged, no marker" bash -c "test \"\$(sha256sum <'$T/etc/sb.cred')\" = '$sum_before' && test ! -e '$T/state/allow-new-database'"
check "enroll: ... lists the volume and the COMPOSE_PROJECT_NAME that selects it" grep -q 'oldname_pgdata   COMPOSE_PROJECT_NAME=oldname' "$T/nd.out"
check "enroll: --new-database allows it (marker names the project)" \
  bash -c "STUB_VOLUME_RC=1 STUB_VOLUMES=\"\$OLDVOL\" en --new-database >/dev/null 2>&1 && test \"\$(cat '$T/state/allow-new-database')\" = tree"
en >/dev/null 2>&1
check "enroll: volume exists again -> marker removed" test ! -e "$T/state/allow-new-database"
check "enroll: bad --pcrs refused" bash -c "! env PATH='$T/sbin:$PATH' STUB_LOG=/dev/null SB_ENROLL_TEST_NO_TPM=1 SB_STATE_DIR='$T/state' bash '$EN' --env-file '$T/enroll.env' --cred '$T/etc/x.cred' --no-unit --yes --pcrs '0;7' >/dev/null 2>&1"
sum_before="$(cred_sum)"
check "enroll: verification failure exits non-zero" bash -c "! STUB_CORRUPT=1 en --pcrs 7 >/dev/null 2>&1"
check "enroll: verification failure keeps the old credential" test "$(cred_sum)" = "$sum_before"
check "enroll: no candidate left behind" bash -c "! ls -A '$T/etc' | grep -q '^\.sovereignbunker'"
check "enroll: systemd 249 refused" bash -c "! STUB_SYSTEMD_VERSION=249 en --cred '$T/etc/y.cred' >/dev/null 2>&1"
check "enroll: env with a reference refused" bash -c "! en --env-file '$T/bad.env' --cred '$T/etc/z.cred' >/dev/null 2>&1 && test ! -e '$T/etc/z.cred'"

# key changes against the credential being replaced
grep -v '^ENCRYPTION_KEY=' "$T/enroll.env" >"$T/changed.env"
CHANGED="$(rk)"
echo "ENCRYPTION_KEY='$CHANGED'" >>"$T/changed.env"
sum_before="$(cred_sum)"
en --env-file "$T/changed.env" >"$T/kc.out" 2>&1
check "enroll: changed ENCRYPTION_KEY refused" test "$(cred_sum)" = "$sum_before"
check "enroll: ... naming the key, never a value" bash -c "grep -q 'ENCRYPTION_KEY: differs' '$T/kc.out' && ! grep -qF '$CHANGED' '$T/kc.out'"
cp "$T/enroll.env" "$T/added.env"
echo "NSEC_ENCRYPTION_KEY='$(rk)'" >>"$T/added.env"
check "enroll: activating a purpose key refused" bash -c "! en --env-file '$T/added.env' >/dev/null 2>&1"
check "enroll: --allow-key-change accepts the change" bash -c "en --env-file '$T/changed.env' --allow-key-change >/dev/null 2>&1"
check "enroll: ... and the old credential is kept as .prev" bash -c "PATH='$T/sbin:$PATH' STUB_LOG=/dev/null systemd-creds decrypt --name=sovereignbunker.env '$T/etc/sb.cred.prev' - | cmp -s - '$T/enroll.env'"
check "enroll: changing it back needs --allow-key-change too" bash -c "! en >/dev/null 2>&1"
en --allow-key-change >/dev/null 2>&1
printf 'garbage\n' >"$T/etc/sb.cred"
check "enroll: unreadable old credential refused" bash -c "! en >/dev/null 2>&1"
check "enroll: --replace-unreadable replaces it" bash -c "en --replace-unreadable >/dev/null 2>&1"

# key changes against a plain-Compose <repo>/secrets
mkdir -m 0700 "$T/tree/secrets"
printf '%s' "$(rk)" >"$T/tree/secrets/encryption_key"
check "enroll: env differing from <repo>/secrets refused" bash -c "! en >/dev/null 2>&1"
bash -c '. "$1/deploy/lib-env.sh"; sb_env_load "$2"; printf "%s\n" "${SB_ENV[ENCRYPTION_KEY]}" >"$3/encryption_key"; printf "%s" "${SB_ENV[POSTGRES_PASSWORD]}" >"$3/db_password"' \
  _ "$ROOT" "$T/enroll.env" "$T/tree/secrets"
if en >"$T/sd.out" 2>&1 && grep -q "checked: the env holds the same keys as" "$T/sd.out"; then ok "enroll: env equal to <repo>/secrets accepted (trailing newline ignored)"; else nok "enroll: env equal to <repo>/secrets accepted"; cat "$T/sd.out"; fi
printf '%s' "$(rk)" >"$T/tree/secrets/nsec_encryption_key"
check "enroll: purpose key active in <repo>/secrets but missing from the env refused" bash -c "! en >/dev/null 2>&1"
rm -r "${T:?}/tree/secrets"

# the tree root runs: nobody but root may change it
chmod g+w "$T/tree/deploy/run-compose.sh"
check "enroll: group-writable deploy script refused" bash -c "! en >/dev/null 2>&1"
chmod g-w "$T/tree/deploy/run-compose.sh"
mkdir -p "$T/tree/apps/server/src"
: >"$T/tree/apps/server/src/x.ts"
chmod 0666 "$T/tree/apps/server/src/x.ts"
check "enroll: world-writable file anywhere in the tree refused" bash -c "! en >/dev/null 2>&1"
rm "$T/tree/apps/server/src/x.ts"
check "enroll: clean tree accepted again" bash -c "en >/dev/null 2>&1"

# directories it did not create: checked, never chmod'ed
mkdir -m 0775 "$T/gw"
check "enroll: --cred in a group-writable dir refused" bash -c "! en --cred '$T/gw/sb.cred' >/dev/null 2>&1"
check "enroll: ... and that dir's mode left alone" test "$(stat -c %a "$T/gw")" = 775
mkdir -m 0755 "$T/okdir"
check "enroll: --cred in a new dir under a world-writable ancestor refused" \
  bash -c "! en --cred '$T/ww/newdir/sb.cred' >/dev/null 2>&1 && test ! -e '$T/ww/newdir'"
# A checkout below a world-writable directory: its own fixture, inside a private one ($T stays
# 0700; the stubs on PATH live in $T/sbin, outside it).
mkdir -m 0700 "$T/wwfix"
mkdir "$T/wwfix/open"
chmod 0777 "$T/wwfix/open"
cp -a "$T/tree" "$T/wwfix/open/tree"
check "enroll: checkout under a world-writable directory refused" \
  bash -c "! EN='$T/wwfix/open/tree/deploy/enroll-tpm.sh' en >/dev/null 2>&1"
chmod 0755 "$T/wwfix/open"
check "enroll: ... the same checkout accepted once that directory is not world-writable" \
  bash -c "EN='$T/wwfix/open/tree/deploy/enroll-tpm.sh' en >/dev/null 2>&1"
check "test harness: \$T stays private (0700)" test "$(stat -c %a "$T")" = 700
check "enroll: --cred in an existing root-owned 0755 dir accepted" bash -c "en --cred '$T/okdir/sb.cred' >/dev/null 2>&1"
check "enroll: ... and that dir's mode left alone (no chmod 0700)" test "$(stat -c %a "$T/okdir")" = 755

# ---- to-compose.sh: the way back to plain Compose ("Removing the mechanism", step 1)
# tc DIR [ENVFILE]: seal ENVFILE (default $T/back.env) with the stub and convert it in checkout DIR
tc() {
  local dir="$1" envf="${2:-$T/back.env}"
  env PATH="$T/sbin:$PATH" STUB_LOG=/dev/null systemd-creds encrypt --name=sovereignbunker.env "$envf" "$T/back.cred" &&
    env PATH="$T/sbin:${TC_PATH_PREFIX:-}$PATH" STUB_LOG=/dev/null bash "$dir/deploy/to-compose.sh" --cred "$T/back.cred"
}
export -f tc
newco() { rm -rf "${T:?}/$1" && mkdir -m 0700 "$T/$1" && cp -a "$T/tree/deploy" "$T/$1/"; }
BACK_NSEC="$(rk)"
printf '%s\n' '# JWT_SECRET=this comment is not an assignment' "POSTGRES_PASSWORD=$(rk 12)" "  export JWT_SECRET = $(rk)" \
  "JWT_REFRESH_SECRET=$(rk)" "ENCRYPTION_KEY=$(rk)" "NSEC_ENCRYPTION_KEY=$BACK_NSEC" 'COMPOSE_PROJECT_NAME=-Old_Proj' \
  'WEBAUTHN_RP_NAME=Sovereign Bunker' "PUBLIC_BASE_URL='https://bunker.example/a\$b#c'" 'SB_SECRETS_DIR=/elsewhere' \
  'COMPOSE_FILE=docker-compose.dev.yml' 'COMPOSE_PROFILES=dev' 'COMPOSE_PATH_SEPARATOR=;' 'DOCKER_HOST=tcp://198.51.100.7:2375' >"$T/back.env"
newco back
if tc "$T/back" >"$T/back.out" 2>&1 && grep -q '^converted' "$T/back.out"; then ok "to-compose: converts (a comment naming a secret key is ignored)"; else nok "to-compose: converts"; cat "$T/back.out"; fi
check "to-compose: purpose key in use is kept" same_value "$T/back/secrets/nsec_encryption_key" "$T/back.env" NSEC_ENCRYPTION_KEY
check "to-compose: ENCRYPTION_KEY copied" same_value "$T/back/secrets/encryption_key" "$T/back.env" ENCRYPTION_KEY
check "to-compose: secret files 0400, dir 0700" \
  test "$(stat -c %a "$T/back/secrets")|$(stat -c %a "$T/back/secrets/encryption_key")|$(stat -c %a "$T/back/secrets/db_password")" = "700|400|400"
check "to-compose: .env 0600, no secret key, no denylisted key" \
  bash -c "test \"\$(stat -c %a '$T/back/.env')\" = 600 && ! grep -qE '^[^#]*(PASSWORD|SECRET|ENCRYPTION_KEY|SB_SECRETS_DIR)' '$T/back/.env'"
check "to-compose: project name normalised as the unit does" grep -qx 'COMPOSE_PROJECT_NAME=old_proj' "$T/back/.env"
check "to-compose: ... and the step-2 command uses it, with -f docker-compose.yml" \
  grep -qF 'docker compose -p old_proj -f docker-compose.yml up --build -d' "$T/back.out"
check "to-compose: no COMPOSE_* but the project, no DOCKER_* in .env" \
  bash -c "! grep -E '^(COMPOSE|DOCKER)_[A-Z_]*=' '$T/back/.env' | grep -qv '^COMPOSE_PROJECT_NAME='"
check "to-compose: ... each dropped key named in a warning" \
  bash -c "for k in COMPOSE_FILE COMPOSE_PROFILES COMPOSE_PATH_SEPARATOR DOCKER_HOST; do grep -q \"not copying \$k \" '$T/back.out' || exit 1; done"
check "to-compose: settings parse back to the same values" \
  bash -c ". '$ROOT/deploy/lib-env.sh'; sb_env_load '$T/back/.env' && test \"\${SB_ENV[WEBAUTHN_RP_NAME]}|\${SB_ENV[PUBLIC_BASE_URL]}\" = 'Sovereign Bunker|https://bunker.example/a\$b#c'"
check "to-compose: settings are single-quoted (literal in Compose too)" \
  grep -qxF "PUBLIC_BASE_URL='https://bunker.example/a\$b#c'" "$T/back/.env"
check "to-compose: output holds no value" bash -c "! grep -qF '$BACK_NSEC' '$T/back.out'"
check "to-compose: no temporary file left" bash -c "! ls -A '$T/back' | grep -q tmp"

# a checkout path with a space: the printed step-2 command still works (run here with stubs)
newco "back sp"
tc "$T/back sp" >"$T/backsp.out" 2>&1
mkdir -p "$T/sudostub"
printf '#!/usr/bin/env bash\nexec "$@"\n' >"$T/sudostub/sudo"
chmod +x "$T/sudostub/sudo"
step2="$(sed -n 's/^  \(cd .* && sudo systemctl disable .*\)$/\1/p' "$T/backsp.out")"
check "to-compose: step-2 command changes directory before it touches the unit" \
  bash -c 'case "$1" in "cd "*" && sudo systemctl disable --now sovereignbunker.service && sudo docker compose "*) ;; *) exit 1 ;; esac' _ "$step2"
rm -f "$T/stub.args" "$T/stub.cwd" "$T/stub.systemctl"
(cd / && env PATH="$T/sudostub:$T/bin:$T/sbin:$PATH" STUB_LOG="$T/stub" bash -c "$step2") >/dev/null 2>&1
check "to-compose: step-2 command for a path with a space runs Compose in that checkout" \
  test "$(cat "$T/stub.cwd" 2>/dev/null)|$(tr '\n' ' ' <"$T/stub.args" 2>/dev/null)" = \
  "$T/back sp|compose -p old_proj -f docker-compose.yml up --build -d "
# the same command when the checkout is gone: the failed cd must stop it before systemctl and Compose
mv "$T/back sp" "$T/back sp.moved"
rm -f "$T/stub.args" "$T/stub.cwd" "$T/stub.systemctl"
(cd / && env PATH="$T/sudostub:$T/bin:$T/sbin:$PATH" STUB_LOG="$T/stub" bash -c "$step2") >/dev/null 2>&1
check "to-compose: step-2 command with a missing checkout stops before the unit and Compose" \
  test ! -e "$T/stub.systemctl" -a ! -e "$T/stub.args"
mv "$T/back sp.moved" "$T/back sp"

# leftovers of a killed run are reported
newco back7
mkdir -m 0700 "$T/back7/.secrets.tmp.AbC123"
check "to-compose: leftovers of an interrupted run are named in a warning" \
  bash -c "tc '$T/back7' 2>&1 | grep -q 'secrets.tmp.AbC123 is left from an interrupted run'"

newco back2
mkdir -m 0700 "$T/back2/secrets"
: >"$T/back2/secrets/keep-me"
check "to-compose: an existing ./secrets refused, left untouched, nothing written" \
  bash -c "! tc '$T/back2' >'$T/back2.out' 2>&1 && grep -q 'secrets already exists' '$T/back2.out' && test -e '$T/back2/secrets/keep-me' -a ! -e '$T/back2/.env' && ! ls -A '$T/back2' | grep -q tmp"
newco back3
echo 'KEEP=me' >"$T/back3/.env"
check "to-compose: an existing .env refused, left untouched, nothing written" \
  bash -c "! tc '$T/back3' >'$T/back3.out' 2>&1 && grep -q '.env already exists' '$T/back3.out' && test \"\$(cat '$T/back3/.env')\" = KEEP=me -a ! -e '$T/back3/secrets'"

for bad in "WEBAUTHN_RP_NAME=\"Acme's\"" "WEBAUTHN_RP_NAME='Acme\\'"; do
  cp "$T/back.env" "$T/backq.env"
  echo "$bad" >>"$T/backq.env"
  newco back4
  tc "$T/back4" "$T/backq.env" >"$T/back4.out" 2>&1 && q_rc=0 || q_rc=$?
  check "to-compose: value Compose would read differently refused, nothing written ($(printf %q "${bad#*=}"))" \
    bash -c "test '$q_rc' -ne 0 && grep -q '^error: WEBAUTHN_RP_NAME:' '$T/back4.out' && test -z \"\$(ls -A '$T/back4' | grep -vx deploy)\""
done

# a failure after ./secrets is in place: everything this run wrote is removed
newco back5
mkdir -p "$T/failmv"
cat >"$T/failmv/mv" <<STUB
#!/usr/bin/env bash
case "\${@: -1}" in */.env) exit 0 ;; esac   # "succeeds" without moving: the run must notice
exec $(command -v mv) "\$@"
STUB
chmod +x "$T/failmv/mv"
TC_PATH_PREFIX="$T/failmv:" tc "$T/back5" >"$T/back5.out" 2>&1 && f_rc=0 || f_rc=$?
check "to-compose: failure at the last rename exits non-zero" test "$f_rc" -ne 0
check "to-compose: ... and removes everything it wrote (secrets, temp files)" \
  test -z "$(find "$T/back5" -mindepth 1 -maxdepth 1 ! -name deploy)"

# a failure while the secret files are still being written: the temporary directory goes too
newco back6
mkdir -p "$T/failmv2"
cat >"$T/failmv2/mv" <<STUB
#!/usr/bin/env bash
case "\${@: -1}" in */.secrets.tmp.*/encryption_key) exit 0 ;; esac   # leaves the temp file: refused
exec $(command -v mv) "\$@"
STUB
chmod +x "$T/failmv2/mv"
TC_PATH_PREFIX="$T/failmv2:" tc "$T/back6" >"$T/back6.out" 2>&1 && f_rc=0 || f_rc=$?
check "to-compose: failure while writing the secret files exits non-zero" test "$f_rc" -ne 0
check "to-compose: ... and leaves nothing behind (no temporary secrets directory)" \
  test -z "$(find "$T/back6" -mindepth 1 -maxdepth 1 ! -name deploy)"

# ---------------------------------------------------------------- export-recovery-kit.sh, backup-db.sh
if ! command -v age >/dev/null || ! command -v age-keygen >/dev/null; then
  skip "export-recovery-kit (age not installed)"
  skip "backup-db (age not installed)"
else
  age-keygen -o "$T/bk.key" 2>/dev/null
  BR="$(age-keygen -y "$T/bk.key")"
  bk() { env PATH="$T/bin:$PATH" STUB_LOG="$T/bk" BACKUP_AGE_RECIPIENT="$BR" BACKUP_DIR="$T/bk-out" "$@" bash "$ROOT/scripts/backup-db.sh" >/dev/null 2>&1; }
  rm -f "$T/bk.args"
  bk
  check "backup-db: no COMPOSE_PROJECT_NAME -> no -p (Compose picks the project, .env included)" \
    bash -c "grep -qx exec '$T/bk.args' && ! grep -qx -- -p '$T/bk.args'"
  rm -f "$T/bk.args"
  bk COMPOSE_PROJECT_NAME=-My.Proj
  check "backup-db: COMPOSE_PROJECT_NAME -> -p, normalised like the unit" \
    test "$(head -n 3 "$T/bk.args" 2>/dev/null | tr '\n' ' ')" = "compose -p myproj "
  age-keygen -o "$T/kit.key" 2>/dev/null
  R="$(age-keygen -y "$T/kit.key")"
  KIT_ENC="$(rk)" KIT_JWT="$(rk)" KIT_PG="$(rk 12)" KIT_TOTP="totp it's $(rk)"   # apostrophe + spaces
  printf '%s\n' "  ENCRYPTION_KEY=$KIT_ENC" "JWT_SECRET=$KIT_JWT" \
    "POSTGRES_PASSWORD=$KIT_PG" 'WEBAUTHN_RP_NAME=Sovereign Bunker' \
    "TOTP_ENCRYPTION_KEY=\"$KIT_TOTP\"" >"$T/kit.env"
  mkdir -p "$T/kit" "$T/kitfull"
  if bash "$ROOT/deploy/export-recovery-kit.sh" --env-file "$T/kit.env" --out "$T/kit" --recipient "$R" >"$T/kit.out" 2>&1; then ok "kit: default export"; else nok "kit: default export"; cat "$T/kit.out"; fi
  age -d -i "$T/kit.key" "$T/kit"/*.age >"$T/kit.plain"
  sb_env_load "$T/kit.plain" 2>/dev/null
  check "kit: AES keys only, values exact" test "${SB_ENV[ENCRYPTION_KEY]-}|${SB_ENV[TOTP_ENCRYPTION_KEY]-}|${SB_ENV[JWT_SECRET]-absent}" = \
    "$KIT_ENC|$KIT_TOTP|absent"
  check "kit: output holds no value" bash -c "! grep -qF '$KIT_ENC' '$T/kit.out'"
  bash "$ROOT/deploy/export-recovery-kit.sh" --env-file "$T/kit.env" --out "$T/kitfull" --full --recipient "$R" >/dev/null 2>&1
  age -d -i "$T/kit.key" "$T/kitfull"/*.age >"$T/kitfull.plain"
  sb_env_load "$T/kitfull.plain" 2>/dev/null
  check "kit --full: every key, values exact" test "${SB_ENV[JWT_SECRET]-}|${SB_ENV[POSTGRES_PASSWORD]-}|${SB_ENV[WEBAUTHN_RP_NAME]-}" = \
    "$KIT_JWT|$KIT_PG|Sovereign Bunker"
  mkdir -p "$T/kitbad"
  printf '%s\n' 'MASTER=abc' 'ENCRYPTION_KEY="${MASTER}"' >"$T/kitbad.env"
  check "kit: reference refused, no kit written" bash -c "! bash '$ROOT/deploy/export-recovery-kit.sh' --env-file '$T/kitbad.env' --out '$T/kitbad' --recipient '$R' >/dev/null 2>&1 && test -z \"\$(ls -A '$T/kitbad')\""
  printf '%s\n' 'ENCRYPTION_KEY="abc' 'def"' >"$T/kitbad.env"
  check "kit: multi-line value refused, no kit written" bash -c "! bash '$ROOT/deploy/export-recovery-kit.sh' --env-file '$T/kitbad.env' --out '$T/kitbad' --recipient '$R' >/dev/null 2>&1 && test -z \"\$(ls -A '$T/kitbad')\""
fi

echo
echo "passed $PASS, failed $FAIL, skipped $SKIP"
[ "$FAIL" -eq 0 ]
