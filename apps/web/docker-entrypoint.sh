#!/bin/sh
# Decide which peer Caddy may take X-Forwarded-For from (TRUSTED_PROXIES, read by the Caddyfile).
# Unset: this container's default gateway only. On a Docker bridge network that is the address a
# reverse proxy on the same host connects from (through the loopback-published port), while a
# client reaching a LAN-published IPv4 port (DNAT keeps its source address) keeps its own address
# and cannot choose its rate-limit key.
# Not when WEB_BIND is an IPv6 address: on the default IPv4-only network, Docker relays IPv6
# clients through its userland proxy, so they too arrive from the gateway. Then nothing is trusted
# until TRUSTED_PROXIES names the proxy.
# Set TRUSTED_PROXIES (space-separated CIDRs) when the TLS proxy runs elsewhere, e.g. another
# container on this network or another machine.
set -eu
WEB_BIND="${WEB_BIND:-}"
if [ -z "${TRUSTED_PROXIES:-}" ] && [ "${WEB_BIND#*:}" != "${WEB_BIND:-}" ]; then
  TRUSTED_PROXIES=127.0.0.1/32
  echo "web: WEB_BIND is an IPv6 address, so the gateway is NOT trusted (Docker relays IPv6 clients from it); set TRUSTED_PROXIES to your proxy's address" >&2
elif [ -z "${TRUSTED_PROXIES:-}" ]; then
  # /proc/net/route: the default route (destination 00000000) carries the gateway as
  # little-endian hex.
  gw="$(awk '$2 == "00000000" && $3 != "00000000" { print $3; exit }' "${SB_ROUTE_FILE:-/proc/net/route}" 2>/dev/null || true)"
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
