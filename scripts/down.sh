#!/bin/sh
# Stop Yatimata. Before it stops, the kernel puts the devices back the way they were.
# If you started with YATI_PROJECT / YATI_CONFIG, pass the same values here.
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
for unit in "$UNIT-monitor" "$UNIT-watchdog" "$UNIT-gateway" "$UNIT-daemon"; do
    if systemctl is-active --quiet "$unit"; then
        sudo -n systemctl stop "$unit" && echo "$unit: stopped"
    fi
done
NAMES="console oracle"
for name in $NAMES; do
    if [ -f "$RUN/$name.pid" ]; then
        pid=$(cat "$RUN/$name.pid")
        kill "$pid" 2>/dev/null && echo "$name: stopped"
        # Wait a moment for it to exit (after an immediate restart the listening port may still be taken).
        i=0
        while kill -0 "$pid" 2>/dev/null && [ $i -lt 30 ]; do sleep 0.1; i=$((i + 1)); done
        rm -f "$RUN/$name.pid"
    fi
done
