#!/bin/sh
# Start Yatimata (written for the Pi).
#
#   scripts/up.sh                      console + monitor service (config/ is global settings only)
#   YATI_PROJECT=<id> scripts/up.sh    the kernel, Gateway and watchdog of projects/<id>/
#
# The kernel, Gateway, watchdog and monitor run as root, as transient systemd units: root is needed to set monitor
# mode, to sandbox the workers (systemd-run) and, for the watchdog, to stop external commands the kernel started.
# The oracles belong to the target side, so they run as the normal user.
# Transient units vanish when the Pi reboots. For a permanent install, use the units in deploy/.
set -eu
cd "$(dirname "$0")/.."
ROOT=$(pwd)
# Overrides:
#   YATI_CONFIG     config file
#   YATI_BIN        executable for the kernel, Gateway and oracles
#   YATI_UNIT       prefix of the systemd unit names (default yatimata)
#   YATI_CONSOLE    0 = do not start the console / YATI_CONSOLE_PORT = console port (default 61787)
BIN="${YATI_BIN:-$ROOT/bin/yatimata}"
# Projects run side by side; they all show up in the one console.
if [ -n "${YATI_PROJECT:-}" ]; then
    YATI_CONFIG="$ROOT/projects/$YATI_PROJECT/config/harness.toml"
    YATI_UNIT="yatimata-$YATI_PROJECT"
    YATI_CONSOLE=0
fi
CFG="${YATI_CONFIG:-$ROOT/config/harness.toml}"
UNIT="${YATI_UNIT:-yatimata}"
if [ ! -x "$BIN" ]; then
    echo "executable not found: $BIN" >&2
    echo "  cargo build --release && mkdir -p bin && cp target/release/yatimata target/release/yati-role bin/" >&2
    exit 1
fi
if [ ! -f "$CFG" ]; then
    echo "config not found: $CFG" >&2
    if [ -n "${YATI_PROJECT:-}" ]; then
        echo "  bin/yatimata setup --config projects/$YATI_PROJECT/config/harness.toml   # create the settings in a browser" >&2
    else
        echo "  bin/yatimata setup   # create the settings in a browser (see the README)" >&2
    fi
    exit 1
fi
# If the config file is under config/, its parent is the base directory (data/ run/ secrets/). Same rule as the kernel.
CFGDIR=$(cd "$(dirname "$CFG")" && pwd)
case "$CFGDIR" in */config) BASE=$(dirname "$CFGDIR") ;; *) BASE=$CFGDIR ;; esac
RUN="$BASE/run"
mkdir -p "$RUN/logs" "$RUN/sock"

user_start() {
    name=$1; shift
    if [ -f "$RUN/$name.pid" ] && kill -0 "$(cat "$RUN/$name.pid")" 2>/dev/null; then
        echo "$name: already running"
        return
    fi
    nohup "$@" >"$RUN/logs/$name.log" 2>&1 &
    echo $! >"$RUN/$name.pid"
    echo "$name: started (pid $!)"
}

root_start() {
    unit=$1; shift
    if systemctl is-active --quiet "$unit"; then
        echo "$unit: already running"
        return
    fi
    sudo -n systemctl reset-failed "$unit" 2>/dev/null || true
    sudo -n systemd-run --quiet --unit "$unit" --working-directory="$ROOT" \
        -p StandardOutput=append:"$RUN/logs/$unit.log" -p StandardError=append:"$RUN/logs/$unit.log" "$@"
    echo "$unit: started"
}

# A root config (config/) with no scope holds global settings only (devices and default models): no kernel is
# started, only the console and the monitor service. Testing happens in per-project kernels.
if [ -z "${YATI_PROJECT:-}" ] && [ -z "${YATI_CONFIG:-}" ] && [ ! -f "$CFGDIR/scope.toml" ]; then
    # The monitor is a device-level service (not part of any project). It needs root for monitor mode.
    root_start "$UNIT-monitor" "$BIN" monitord --config "$CFG"
    if [ "${YATI_CONSOLE:-1}" = 1 ]; then
        user_start console "$BIN" console --config "$CFG" --port "${YATI_CONSOLE_PORT:-61787}"
    fi
    echo "console: http://127.0.0.1:${YATI_CONSOLE_PORT:-61787}/ (create a project, then start it with YATI_PROJECT=<id> scripts/up.sh)"
    exit 0
fi

# A root config that has its own scope runs a kernel here; it gets the monitor service too.
if [ -z "${YATI_PROJECT:-}" ] && [ -z "${YATI_CONFIG:-}" ]; then
    root_start "$UNIT-monitor" "$BIN" monitord --config "$CFG"
fi

# The oracles start only when the config lists them.
if grep -qs '^\[\[oracle\]\]' "$CFGDIR/oracles.toml"; then
    user_start oracle "$BIN" oracle --config "$CFG"
fi
root_start "$UNIT-daemon" "$BIN" daemon --config "$CFG"
# Wait for the kernel socket.
i=0
while [ ! -S "$RUN/sock/kernel.sock" ] && [ $i -lt 300 ]; do sleep 0.1; i=$((i + 1)); done
root_start "$UNIT-gateway" "$BIN" gateway --config "$CFG"
root_start "$UNIT-watchdog" "$BIN" watchdog --config "$CFG"
i=0
until "$BIN" status --config "$CFG" >/dev/null 2>&1 || [ $i -ge 300 ]; do sleep 0.1; i=$((i + 1)); done
# The console listens on 127.0.0.1 only (from a tailnet, put tailscale serve in front; see the README).
if [ "${YATI_CONSOLE:-1}" = 1 ]; then
    user_start console "$BIN" console --config "$CFG" --port "${YATI_CONSOLE_PORT:-61787}"
fi
"$BIN" status --config "$CFG" | head -40
