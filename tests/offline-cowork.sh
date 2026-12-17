#!/bin/sh
# Локальная имитация ответов. Запускается только командой sh tests/offline-cowork.sh
set -eu
cd "$(dirname "$0")"
uname() { echo Linux; }
curl() {
    case "$*" in
        *--noproxy*) if [ "$scenario" = direct ]; then echo unexpected; return 0; fi; return 7;;
    esac
    case "$scenario" in
      on) echo fixture;;
      off) return 7;;
      wrong) echo unexpected;;
      tls) return 35;;
      direct) return 7;;
    esac
}
check() {
    scenario=$1; mode=$2; expected=$3
    rc=0
    ( set -- "$mode" fixture; . ./cowork-network.sh ) >/dev/null 2>&1 || rc=$?
    printf '%s %s = %s\n' "$scenario" "$mode" "$rc"
    [ "$rc" = "$expected" ] || exit 1
}
check on ProxyOn 0
check off ProxyOff 0
check wrong ProxyOn 1
check on ProxyOff 1
check direct ProxyOn 1
check tls ProxyOff 2
check off ProxyOn 2
printf 'PASS: 7 offline Cowork cases\n'
