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
#   - unquoted values: leading/trailing whitespace trimmed, ` #...` (whitespace then #) is a comment,
#     inner spaces are kept (`WEBAUTHN_RP_NAME=Sovereign Bunker` is "Sovereign Bunker")
#   - one matching pair of surrounding '...' or "..." is stripped; text after the closing quote may
#     only be whitespace or a ` #` comment. Single quotes are literal.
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
      rest="${rest#"${rest%%[![:space:]]*}"}"
      case "$rest" in '' | '#'*) ;; *)
        echo "error: $file:$n: $key: unexpected text after the closing quote" >&2
        bad=1
        continue
        ;;
      esac
      if [ "$q" = '"' ] && [[ "$val" == *\\* ]]; then
        echo "error: $file:$n: $key: backslash escapes in double quotes are not supported (use single quotes)" >&2
        bad=1
        continue
      fi
    else
      # Unquoted: the first whitespace-then-# starts a comment (Compose rule); then trim.
      val="${val%%[[:space:]]#*}"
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
