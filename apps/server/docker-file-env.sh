# shellcheck shell=sh
# Sourced by docker-entrypoint.sh (POSIX sh / dash). Reads secrets from files instead of the
# container environment: Docker stores a container's environment in its config on disk
# (config.v2.json), a file mounted from tmpfs it does not.
#
# For each VAR below: if VAR_FILE is set, VAR is exported with the file's content (one trailing
# newline stripped) and VAR_FILE is unset. An empty file (or one holding only a newline) leaves VAR
# unset, so an optional key can always be mounted. Setting both VAR and VAR_FILE is an error.
# Values are never printed.

SB_FILE_ENV_VARS="DATABASE_URL JWT_SECRET JWT_REFRESH_SECRET ENCRYPTION_KEY NSEC_ENCRYPTION_KEY TOTP_ENCRYPTION_KEY"

sb_file_env() {
  _sb_var="$1"
  _sb_path='' _sb_fset='' _sb_vset=''
  eval "_sb_path=\${${_sb_var}_FILE-}"
  eval "_sb_fset=\${${_sb_var}_FILE+set}"
  eval "_sb_vset=\${${_sb_var}+set}"
  if [ "$_sb_fset" != set ]; then
    return 0
  fi
  if [ "$_sb_vset" = set ]; then
    echo "error: both $_sb_var and ${_sb_var}_FILE are set; set only one" >&2
    return 1
  fi
  if [ ! -f "$_sb_path" ] || [ ! -r "$_sb_path" ]; then
    echo "error: ${_sb_var}_FILE does not point to a readable file" >&2
    return 1
  fi
  # The trailing x keeps $(...) from eating trailing newlines; then drop it and ONE newline.
  _sb_val="$(cat -- "$_sb_path" && printf x)" || return 1
  _sb_val="${_sb_val%x}"
  _sb_val="${_sb_val%
}"
  unset "${_sb_var}_FILE"
  if [ -n "$_sb_val" ]; then
    export "$_sb_var=$_sb_val"
  fi
  unset _sb_val _sb_path _sb_fset _sb_vset _sb_var
}

sb_load_file_env() {
  for _sb_name in $SB_FILE_ENV_VARS; do
    sb_file_env "$_sb_name" || return 1
  done
  unset _sb_name
}
