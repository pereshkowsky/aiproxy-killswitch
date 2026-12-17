#!/bin/sh
# Только из задачи Cowork. Хост предварительно проверяет актуальный фильтр и режим Throne.
set -eu
stop() { printf '%s\n' "$2" >&2; exit "$1"; }
[ "$(uname -s)" = Linux ] || stop 2 "Run in Cowork"
command -v curl >/dev/null || stop 2 "curl missing"
mode="${1:-}"
case "$mode" in
  ProxyOn) [ -n "${2:-}" ] || stop 2 "Expected proxy IPv4 required" ;;
  ProxyOff) ;;
  *) stop 2 "Choose ProxyOn or ProxyOff" ;;
esac
url=https://api.ipify.org
code=0
direct=$(curl -q -fs --noproxy '*' --connect-timeout 5 --max-time 12 "$url") || code=$?
if [ "$code" = 0 ] || [ -n "$direct" ]; then stop 1 'STOP: direct HTTPS response'; fi
case "$code" in 6|7|28) printf 'Direct HTTPS unavailable (curl %s)\n' "$code";; *) stop 2 "Inconclusive direct curl $code";; esac
code=0
reply=$(curl -q -fs --connect-timeout 5 --max-time 12 "$url") || code=$?
if [ "$mode" = ProxyOn ]; then
  [ "$code" = 0 ] || stop 2 "Proxy request failed ($code)"
  [ "$reply" = "$2" ] || stop 1 'STOP: unexpected IP'
else
  if [ "$code" = 0 ] || [ -n "$reply" ]; then stop 1 'STOP: response with proxy off'; fi
  case "$code" in 5|6|7|28|52|56|97) printf 'Proxy request failed (curl %s)\n' "$code";; *) stop 2 "Inconclusive proxy curl $code";; esac
fi
printf 'Cowork HTTPS %s OK. Verify host status separately.\n' "$mode"
