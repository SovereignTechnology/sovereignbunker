#!/bin/sh
# Decide which peer Caddy may take X-Forwarded-For from (TRUSTED_PROXIES, read by the Caddyfile).
# Unset: this container's default gateway only. On a Docker bridge network that is the address a
# reverse proxy on the same host connects from (through the loopback-published port), while a
# client reaching a LAN-published port keeps its own address and cannot choose its rate-limit key.
# Set TRUSTED_PROXIES (space-separated CIDRs) when the TLS proxy runs elsewhere, e.g. another
# container on this network or another machine.
set -eu
if [ -z "${TRUSTED_PROXIES:-}" ]; then
  # /proc/net/route: the default route (destination 00000000) carries the gateway as
  # little-endian hex.
  gw="$(awk '$2 == "00000000" && $3 != "00000000" { print $3; exit }' /proc/net/route 2>/dev/null || true)"
  case "$gw" in
    [0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f])
      # shellcheck disable=SC2046 # word splitting into the four octets is the point
      set -- $(echo "$gw" | sed 's/../& /g') "$@"
      TRUSTED_PROXIES="$(printf '%d.%d.%d.%d/32' "0x$4" "0x$3" "0x$2" "0x$1")"
      shift 4
      ;;
    *) TRUSTED_PROXIES=127.0.0.1/32 ;;
  esac
  echo "web: trusting X-Forwarded-For from $TRUSTED_PROXIES only (default gateway; set TRUSTED_PROXIES to change)" >&2
fi
export TRUSTED_PROXIES
exec "$@"
