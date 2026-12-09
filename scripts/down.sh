#!/bin/sh
# Yatimata を止める。核は止まる前に機材を元の状態に戻す。
# YATI_PROJECT / YATI_CONFIG を付けて起動したときは、同じ値を付けて呼ぶ。
set -u
cd "$(dirname "$0")/.."
ROOT=$(pwd)
if [ -n "${YATI_PROJECT:-}" ]; then
    YATI_CONFIG="$ROOT/projects/$YATI_PROJECT/config/harness.toml"
    YATI_UNIT="yatimata-$YATI_PROJECT"
fi
CFG="${YATI_CONFIG:-$ROOT/config/harness.toml}"
CFGDIR=$(cd "$(dirname "$CFG")" 2>/dev/null && pwd) || CFGDIR="$ROOT/config"
case "$CFGDIR" in */config) BASE=$(dirname "$CFGDIR") ;; *) BASE=$CFGDIR ;; esac
RUN="$BASE/run"
UNIT="${YATI_UNIT:-yatimata}"
for unit in "$UNIT-watchdog" "$UNIT-gateway" "$UNIT-daemon"; do
    if systemctl is-active --quiet "$unit"; then
        sudo -n systemctl stop "$unit" && echo "$unit: 止めた"
    fi
done
for name in console oracle; do
    if [ -f "$RUN/$name.pid" ]; then
        kill "$(cat "$RUN/$name.pid")" 2>/dev/null && echo "$name: 止めた"
        rm -f "$RUN/$name.pid"
    fi
done
