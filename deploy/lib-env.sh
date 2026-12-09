# shellcheck shell=bash
# Shared helpers for the deploy scripts: a Compose-compatible dotenv parser (the file is never
# sourced as shell) and the writer for the per-secret files the stack reads.
#
# Source it from bash (4+):  . "$(dirname "$0")/lib-env.sh"
#
# Dotenv rules (the subset of the Compose format that both Compose and this parser read the same):
#   - blank lines and lines starting with '#' (after optional leading whitespace) are skipped
#   - an optional leading `export ` is dropped
#   - KEY=VALUE splits at the FIRST '='; KEY is [A-Za-z_][A-Za-z0-9_]*
#   - unquoted values: leading/trailing spaces trimmed, ` #...` (a SPACE then #) is a comment,
#     inner spaces are kept (`WEBAUTHN_RP_NAME=Sovereign Bunker` is "Sovereign Bunker"); a TAB in
#     an unquoted value is refused
#   - one matching pair of surrounding '...' or "..." is stripped; text after the closing quote may
#     only be whitespace or a ` #` comment (`K='a'#x` is refused). Single quotes are literal.
#   - REFUSED with an error (never a guess): `$` or a backtick outside single quotes (Compose would
#     interpolate it, this parser would not); `${`, `$(` or a backtick in a secret value, quoted or
#     not; a backslash inside double quotes (Compose escape sequences); a quote that does not close
#     on the same line (multi-line values); a line without '='.
#   - a repeated key: the last one wins (as in Compose).
# Errors name the file, line and key, never the value.

# Keys whose values are secrets: they never go into a container's environment, only into files.
SB_SECRET_KEYS=(POSTGRES_PASSWORD DATABASE_URL JWT_SECRET JWT_REFRESH_SECRET ENCRYPTION_KEY NSEC_ENCRYPTION_KEY TOTP_ENCRYPTION_KEY)
# shellcheck disable=SC2034  # used by the scripts that source this file
# Keys that cannot be re-created: losing them makes every stored nsec/TOTP ciphertext unreadable.
SB_AES_KEYS=(ENCRYPTION_KEY NSEC_ENCRYPTION_KEY TOTP_ENCRYPTION_KEY)
# uid of the `bunker` user in the server image (apps/server/Dockerfile).
SB_SERVER_UID="${SB_SERVER_UID:-1001}"

declare -gA SB_ENV=()
declare -ga SB_ENV_ORDER=()

sb_is_secret_key() {
  local k
  for k in "${SB_SECRET_KEYS[@]}"; do [ "$k" = "$1" ] && return 0; done
  return 1
}

# sb_env_load FILE: parse FILE into SB_ENV (KEY -> value) and SB_ENV_ORDER (first-seen order).
# Returns 1 (after printing every problem to stderr) if the file is unreadable or any line is refused.
sb_env_load() {
  local file="$1" line raw key val rest q n=0 bad=0
  SB_ENV=()
  SB_ENV_ORDER=()
  if [ ! -r "$file" ] || [ -d "$file" ]; then
    echo "error: cannot read env file: $file" >&2
    return 1
  fi
  while IFS= read -r raw || [ -n "$raw" ]; do
    n=$((n + 1))
    line="${raw%$'\r'}"
    line="${line#"${line%%[![:space:]]*}"}"
    case "$line" in '' | '#'*) continue ;; esac
    if [[ "$line" =~ ^export[[:space:]]+(.*)$ ]]; then line="${BASH_REMATCH[1]}"; fi
    if [[ "$line" != *=* ]]; then
      echo "error: $file:$n: not a KEY=VALUE line" >&2
      bad=1
      continue
    fi
    key="${line%%=*}"
    key="${key%"${key##*[![:space:]]}"}"
    val="${line#*=}"
    if ! [[ "$key" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
      echo "error: $file:$n: invalid variable name" >&2
      bad=1
      continue
    fi
    rest="${val#"${val%%[![:space:]]*}"}"
    q="${rest:0:1}"
    if [ "$q" = "'" ] || [ "$q" = '"' ]; then
      rest="${rest:1}"
      if [[ "$rest" != *"$q"* ]]; then
        echo "error: $file:$n: $key: quote does not close on this line (multi-line values are not supported)" >&2
        bad=1
        continue
      fi
      val="${rest%%"$q"*}"
      rest="${rest#*"$q"}"
      # After the closing quote: nothing, whitespace, or a comment introduced by " #".
      if ! [[ "$rest" =~ ^[[:space:]]*$ || "$rest" =~ ^\ +#.*$ ]]; then
        echo "error: $file:$n: $key: unexpected text after the closing quote" >&2
        bad=1
        continue
      fi
      if [ "$q" = '"' ] && [[ "$val" == *\\* ]]; then
        echo "error: $file:$n: $key: backslash escapes in double quotes are not supported (use single quotes)" >&2
        bad=1
        continue
      fi
    else
      # Unquoted: only " #" (a space, then #) starts a comment, as in compose-go; then trim. A TAB
      # is refused: whether Compose treats it as the start of a comment is not something to guess.
      val="${val%% #*}"
      if [[ "$val" == *$'\t'* ]]; then
        echo "error: $file:$n: $key: TAB in an unquoted value (quote the value, or use spaces)" >&2
        bad=1
        continue
      fi
      val="${val#"${val%%[![:space:]]*}"}"
      val="${val%"${val##*[![:space:]]}"}"
    fi
    if [ "$q" != "'" ] && [[ "$val" == *'$'* || "$val" == *'`'* ]]; then
      echo "error: $file:$n: $key: variable references (\$) and command substitution are not supported; write the literal value (single-quote it if it really contains \$)" >&2
      bad=1
      continue
    fi
    # shellcheck disable=SC2016  # literal ${ and $( on purpose
    if sb_is_secret_key "$key" && [[ "$val" == *'${'* || "$val" == *'$('* || "$val" == *'`'* ]]; then
      echo "error: $file:$n: $key: a secret must be a literal value, not a reference" >&2
      bad=1
      continue
    fi
    [ -n "${SB_ENV[$key]+x}" ] || SB_ENV_ORDER+=("$key")
    SB_ENV["$key"]="$val"
  done <"$file"
  return "$bad"
}

# sb_env_get KEY: print the parsed value (empty if unset). For use in $(...) only.
sb_env_get() { printf '%s' "${SB_ENV[$1]-}"; }

# sb_env_require KEY...: fail (naming the keys) unless every KEY is set and non-empty.
sb_env_require() {
  local k missing=()
  for k in "$@"; do [ -n "${SB_ENV[$k]-}" ] || missing+=("$k"); done
  if [ ${#missing[@]} -gt 0 ]; then
    echo "error: missing or empty: ${missing[*]}" >&2
    return 1
  fi
}

# sb_env_render_line KEY: print KEY=<value quoted so this parser and Compose read it back exactly>.
sb_env_render_line() {
  local k="$1" v="${SB_ENV[$1]-}"
  if [[ "$v" != *"'"* ]]; then
    printf "%s='%s'\n" "$k" "$v"
  elif [[ "$v" != *'"'* && "$v" != *\\* && "$v" != *'$'* && "$v" != *'`'* ]]; then
    printf '%s="%s"\n' "$k" "$v"
  else
    echo "error: $k: value holds both quote kinds and cannot be written safely" >&2
    return 1
  fi
}

# sb_urlencode STRING: percent-encode everything but RFC 3986 unreserved characters.
sb_urlencode() {
  local LC_ALL=C s="$1" out="" c i
  for ((i = 0; i < ${#s}; i++)); do
    c="${s:i:1}"
    case "$c" in
      [A-Za-z0-9._~-]) out+="$c" ;;
      *) out+="$(printf '%%%02X' "'$c")" ;;
    esac
  done
  printf '%s' "$out"
}

# sb_database_url: the URL of the compose `db` service, from POSTGRES_PASSWORD. A DATABASE_URL in
# the env file is ignored, as docker-compose.yml always did (a .env copied from .env.example holds
# the dev URL to localhost, which is wrong inside the stack).
sb_database_url() {
  printf 'postgresql://bunker46:%s@db:5432/bunker46' "$(sb_urlencode "${SB_ENV[POSTGRES_PASSWORD]}")"
}

# The secret files the stack mounts (docker-compose.yml `secrets:`), with their owner uid.
# Compose file secrets are bind mounts (uid/gid/mode are ignored outside swarm), so the HOST
# file's owner must be able to read it: the server runs as uid SB_SERVER_UID; the postgres image's
# entrypoint reads POSTGRES_PASSWORD_FILE as root before it drops privileges.
SB_SECRET_FILES=(db_password database_url jwt_secret jwt_refresh_secret encryption_key nsec_encryption_key totp_encryption_key)

sb_secret_file_owner() {
  case "$1" in
    db_password) echo 0 ;;
    *) echo "$SB_SERVER_UID" ;;
  esac
}

sb_secret_file_value() {
  case "$1" in
    db_password) sb_env_get POSTGRES_PASSWORD ;;
    database_url) sb_database_url ;;
    jwt_secret) sb_env_get JWT_SECRET ;;
    jwt_refresh_secret) sb_env_get JWT_REFRESH_SECRET ;;
    encryption_key) sb_env_get ENCRYPTION_KEY ;;
    nsec_encryption_key) sb_env_get NSEC_ENCRYPTION_KEY ;;
    totp_encryption_key) sb_env_get TOTP_ENCRYPTION_KEY ;;
    *) return 1 ;;
  esac
}

# sb_write_secret_files DIR [noclobber]: write every secret file from SB_ENV into DIR (mode 0400,
# owner per sb_secret_file_owner; an optional key that is unset becomes an EMPTY file, which the
# server treats as unset). Must run as root. With `noclobber`, refuse (writing nothing) when any
# target file already exists. Prints file names only.
sb_write_secret_files() {
  local dir="$1" mode="${2:-}" f tmp owner
  [ "$(id -u)" -eq 0 ] || { echo "error: writing secret files needs root (to chown them for the containers)" >&2; return 1; }
  sb_env_require POSTGRES_PASSWORD JWT_SECRET JWT_REFRESH_SECRET ENCRYPTION_KEY || return 1
  [ -d "$dir" ] || { echo "error: not a directory: $dir" >&2; return 1; }
  if [ "$mode" = noclobber ]; then
    for f in "${SB_SECRET_FILES[@]}"; do
      if [ -e "$dir/$f" ] || [ -L "$dir/$f" ]; then
        echo "error: $dir/$f already exists; refusing to overwrite any secret file" >&2
        return 1
      fi
    done
  fi
  for f in "${SB_SECRET_FILES[@]}"; do
    owner="$(sb_secret_file_owner "$f")"
    tmp="$(umask 077 && mktemp "$dir/.$f.XXXXXX")" || return 1
    if ! { sb_secret_file_value "$f" >"$tmp" && chown "$owner:$owner" "$tmp" && chmod 0400 "$tmp"; }; then
      rm -f "$tmp"
      echo "error: could not write $dir/$f" >&2
      return 1
    fi
    if [ "$mode" = noclobber ]; then
      mv -n "$tmp" "$dir/$f"
      if [ -e "$tmp" ]; then rm -f "$tmp"; echo "error: $dir/$f appeared while writing" >&2; return 1; fi
    else
      mv -f "$tmp" "$dir/$f"
    fi
    echo "  $f"
  done
}

# ---- ownership / path safety (scripts that run as root must not trust a tree others can change)
# uid that must own what root acts on. Tests that run unprivileged set SB_TEST_OWNER_UID to their
# own uid; nothing else should.
SB_OWNER_UID="${SB_TEST_OWNER_UID:-0}"

# sb_ancestors_safe PATH: nobody but root can rename or replace anything above PATH. Every
# directory above it, on the path as written and on the path with symlinks resolved, must be owned
# by root (or SB_OWNER_UID) and not group/world-writable, unless it has the sticky bit (/tmp): there
# only an entry's owner can rename it, and the entry below is checked in turn. A symlink on the
# written path must be owned by root (or SB_OWNER_UID); its own mode means nothing.
sb_ancestors_safe() {
  local start d uid mode
  for start in "$(realpath -m -s -- "$1")" "$(realpath -m -- "$1")"; do
    [ -n "$start" ] || { echo "error: cannot resolve $1" >&2; return 1; }
    d="$start"
    while [ "$d" != / ]; do
      d="$(dirname -- "$d")"
      read -r uid mode < <(stat -c '%u %a' -- "$d" 2>/dev/null) || { echo "error: cannot stat $d" >&2; return 1; }
      if [ "$uid" != 0 ] && [ "$uid" != "$SB_OWNER_UID" ]; then
        echo "error: $d (above $1) is owned by uid $uid, not root" >&2
        return 1
      fi
      [ -L "$d" ] && continue
      if (((8#$mode & 8#022) != 0 && (8#$mode & 8#1000) == 0)); then
        echo "error: $d (above $1) is group- or world-writable (mode $mode)" >&2
        return 1
      fi
    done
  done
}

# sb_path_safe PATH [private]: PATH exists, is not a symlink, is owned by SB_OWNER_UID and is not
# group/world-writable, and so is everything above it (sb_ancestors_safe); with `private`, PATH has
# no group/world permission bits at all. Prints the reason (path, not content) and returns 1 otherwise.
sb_path_safe() {
  local p="$1" strict="${2:-}" uid mode
  if [ -L "$p" ]; then echo "error: $p is a symlink" >&2; return 1; fi
  if [ ! -e "$p" ]; then echo "error: $p does not exist" >&2; return 1; fi
  read -r uid mode < <(stat -c '%u %a' -- "$p")
  if [ "$uid" != "$SB_OWNER_UID" ]; then echo "error: $p is owned by uid $uid, not $SB_OWNER_UID" >&2; return 1; fi
  if (((8#$mode & 8#022) != 0)); then echo "error: $p is group- or world-writable (mode $mode)" >&2; return 1; fi
  if [ "$strict" = private ] && (((8#$mode & 8#077) != 0)); then
    echo "error: $p must not be accessible to group/others (mode $mode; expected 0700)" >&2
    return 1
  fi
  sb_ancestors_safe "$p"
}

# sb_secret_dir_prepare DIR: create DIR (0700, root) if it does not exist (its parent must); an
# existing DIR must be a real, private, root-owned directory. Never chmods/chowns what exists.
sb_secret_dir_prepare() {
  local d="$1"
  if [ -e "$d" ] || [ -L "$d" ]; then
    sb_path_safe "$d" private || return 1
    [ -d "$d" ] || { echo "error: $d is not a directory" >&2; return 1; }
  else
    [ -d "$(dirname -- "$d")" ] || { echo "error: parent of $d does not exist" >&2; return 1; }
    sb_ancestors_safe "$d" || return 1
    mkdir -m 0700 -- "$d" || return 1
    chown 0:0 -- "$d" || return 1
  fi
}

# sb_read_secret_file FILE VARNAME: VARNAME := FILE's content minus ONE trailing newline (the
# entrypoint's rule). The value goes into a variable, never to stdout.
sb_read_secret_file() {
  local -n _sb_out="$2"
  local _v
  _v="$(cat -- "$1" && printf x)" || return 1
  _v="${_v%x}"
  _sb_out="${_v%$'\n'}"
}

# sb_env_save NAME: copy SB_ENV into the associative array NAME (declare -A it first).
sb_env_save() {
  local -n _sb_dst="$1"
  local k
  _sb_dst=()
  for k in "${!SB_ENV[@]}"; do _sb_dst["$k"]="${SB_ENV[$k]}"; done
}

# Keys whose change would make stored data unreadable or lock the app out of its database.
SB_GUARDED_KEYS=(ENCRYPTION_KEY NSEC_ENCRYPTION_KEY TOTP_ENCRYPTION_KEY POSTGRES_PASSWORD)

# sb_guarded_diff OLDNAME LABEL: compare SB_ENV against the associative array OLDNAME for
# SB_GUARDED_KEYS (changed, dropped or added). Prints one line per differing key NAME; returns 1
# if any differs. Values are compared in the shell and never printed.
sb_guarded_diff() {
  local -n _sb_old="$1"
  local label="$2" k o n bad=0
  for k in "${SB_GUARDED_KEYS[@]}"; do
    o="${_sb_old[$k]-}"
    n="${SB_ENV[$k]-}"
    if [ "$o" != "$n" ]; then
      if [ -z "$n" ]; then echo "  $k: set in $label, missing from the new env" >&2
      elif [ -z "$o" ]; then echo "  $k: not set in $label, set in the new env (would activate it)" >&2
      else echo "  $k: differs from $label" >&2
      fi
      bad=1
    fi
  done
  return "$bad"
}

# sb_unit_ignored_key KEY: a non-secret key the unit never hands to Compose (run-compose.sh drops
# it, with a warning; to-compose.sh does not copy it). Shell and loader variables, the unit's own
# knobs, and everything that steers Compose or the Docker CLI themselves: COMPOSE_* (files,
# profiles, env files, path separator, ...) and DOCKER_* (daemon, context, ...), which the unit
# fixes with its own arguments and environment. COMPOSE_PROJECT_NAME is used, but only through
# sb_project_name and `-p`.
sb_unit_ignored_key() {
  case "$1" in
    PATH | HOME | IFS | ENV | BASH_ENV | SHELLOPTS | BASHOPTS | LD_* | SB_SECRETS_DIR | SB_STATE_DIR | SB_TEST_OWNER_UID | COMPOSE_* | DOCKER_*)
      return 0
      ;;
  esac
  return 1
}

# sb_project_name ROOT: the Compose project name the unit uses: COMPOSE_PROJECT_NAME from the env if
# set, else ROOT's directory name normalised as Compose does (lowercase, [a-z0-9_-]).
sb_project_name() {
  local p="${SB_ENV[COMPOSE_PROJECT_NAME]-}"
  [ -n "$p" ] || p="$(basename -- "$1")"
  p="$(printf '%s' "$p" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9_-')"
  while [[ "$p" == [-_]* ]]; do p="${p:1}"; done
  printf '%s' "$p"
}

# sb_pgdata_volumes: every Compose database volume on this host, one "NAME<TAB>PROJECT" line each
# (Compose labels the volumes it creates with the volume key and the project name).
sb_pgdata_volumes() {
  docker volume ls --filter label=com.docker.compose.volume=pgdata \
    --format '{{.Name}}{{"\t"}}{{.Label "com.docker.compose.project"}}'
}
