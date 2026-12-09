#!/bin/sh
# Yatimata を起動する(Pi 用)。
#
# 核・Gateway・ウォッチドッグは root で、systemd の一時ユニットとして動かす。
#   - 核: モニターモードの設定と、作業役の隔離(systemd-run)に root 権限が要る
#   - ウォッチドッグ: 核が起動した外部コマンドを止めるため
# 模擬ターゲットと判定器は、対象側の装置なので一般ユーザーで動かす。
# 一時ユニットなので、Pi を再起動すると消える。常設にするなら deploy/ のユニットを使う。
set -eu
cd "$(dirname "$0")/.."
ROOT=$(pwd)
# 計測用に差し替えられるもの(scripts/bench.sh が使う)。
#   YATI_CONFIG     設定ファイル
#   YATI_BIN        核・Gateway・判定器の実行ファイル(模擬ターゲットは常に bin/ のものを使う)
#   YATI_UNIT       systemd のユニット名の頭(既定 yatimata)。お試し(demo/)を本体と並べて動かすために変える
#   YATI_CONSOLE    0 にすると実行画面を起動しない / YATI_CONSOLE_PORT 画面のポート(既定 8787)
BIN="${YATI_BIN:-$ROOT/bin/yatimata}"
# YATI_PROJECT=<名前> で、projects/<名前>/ のプロジェクトを起動する(本体と並べて動く。画面は本体の実行画面に出る)。
if [ -n "${YATI_PROJECT:-}" ]; then
    YATI_CONFIG="$ROOT/projects/$YATI_PROJECT/config/harness.toml"
    YATI_UNIT="yatimata-$YATI_PROJECT"
    YATI_CONSOLE=0
fi
CFG="${YATI_CONFIG:-$ROOT/config/harness.toml}"
UNIT="${YATI_UNIT:-yatimata}"
if [ ! -x "$BIN" ]; then
    echo "実行ファイルがない: $BIN" >&2
    echo "  cargo build --release && mkdir -p bin && cp target/release/yatimata target/release/yati-role bin/" >&2
    exit 1
fi
if [ ! -f "$CFG" ]; then
    echo "設定がない: $CFG" >&2
    if [ -n "${YATI_PROJECT:-}" ]; then
        echo "  bin/yatimata setup --config projects/$YATI_PROJECT/config/harness.toml   # ブラウザで設定を作る" >&2
    else
        echo "  bin/yatimata setup   # ブラウザで設定を作る(README の「はじめに」)" >&2
    fi
    exit 1
fi
# 設定ファイルが config/ の下にあれば、その親が置き場所の根(data/ run/ secrets/)になる。核と同じ決まり。
CFGDIR=$(cd "$(dirname "$CFG")" && pwd)
case "$CFGDIR" in */config) BASE=$(dirname "$CFGDIR") ;; *) BASE=$CFGDIR ;; esac
RUN="$BASE/run"
mkdir -p "$RUN/logs" "$RUN/sock"

user_start() {
    name=$1; shift
    if [ -f "$RUN/$name.pid" ] && kill -0 "$(cat "$RUN/$name.pid")" 2>/dev/null; then
        echo "$name: すでに動いている"
        return
    fi
    nohup "$@" >"$RUN/logs/$name.log" 2>&1 &
    echo $! >"$RUN/$name.pid"
    echo "$name: 起動した (pid $!)"
}

root_start() {
    unit=$1; shift
    if systemctl is-active --quiet "$unit"; then
        echo "$unit: すでに動いている"
        return
    fi
    sudo -n systemctl reset-failed "$unit" 2>/dev/null || true
    sudo -n systemd-run --quiet --unit "$unit" --working-directory="$ROOT" \
        -p StandardOutput=append:"$RUN/logs/$unit.log" -p StandardError=append:"$RUN/logs/$unit.log" "$@"
    echo "$unit: 起動した"
}

# 判定器は、設定に書いてあるときだけ起動する。
if grep -qs '^\[\[oracle\]\]' "$CFGDIR/oracles.toml"; then
    user_start oracle "$BIN" oracle --config "$CFG"
fi
root_start "$UNIT-daemon" "$BIN" daemon --config "$CFG"
# 核のソケットができるのを待つ。
i=0
while [ ! -S "$RUN/sock/kernel.sock" ] && [ $i -lt 300 ]; do sleep 0.1; i=$((i + 1)); done
root_start "$UNIT-gateway" "$BIN" gateway --config "$CFG"
root_start "$UNIT-watchdog" "$BIN" watchdog --config "$CFG"
i=0
until "$BIN" status --config "$CFG" >/dev/null 2>&1 || [ $i -ge 300 ]; do sleep 0.1; i=$((i + 1)); done
# 実行画面。待ち受けは 127.0.0.1 だけ(tailnet からは tailscale serve の中継を通す。README)。YATI_CONSOLE=0 で起動しない。
if [ "${YATI_CONSOLE:-1}" = 1 ]; then
    user_start console "$BIN" console --config "$CFG" --port "${YATI_CONSOLE_PORT:-8787}"
fi
"$BIN" status --config "$CFG" | head -40
