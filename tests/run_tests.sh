#!/bin/sh
# bw-allow 模拟器/设备端测试入口（在宿主机执行）
#
#   ADB=/opt/homebrew/bin/adb SERIAL=emulator-5554 sh tests/run_tests.sh
#
# 要求：adb 已连接、adbd 已 root（脚本会尝试 adb root）；
#       测试期间临时创建/清理 bw_white_box 链，如系统中该链已存在会直接退出。
set -u

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
ADB=${ADB:-adb}
SERIAL=${SERIAL:-}

adbs() {
    if [ -n "$SERIAL" ]; then
        "$ADB" -s "$SERIAL" "$@"
    else
        "$ADB" "$@"
    fi
}

# 需要 root adbd
if [ "$(adbs shell id -u 2>/dev/null | tr -d '\r')" != "0" ]; then
    adbs root >/dev/null 2>&1 || true
    adbs wait-for-device >/dev/null 2>&1 || true
    sleep 1
fi
if [ "$(adbs shell id -u 2>/dev/null | tr -d '\r')" != "0" ]; then
    echo "需要 root adb（adbd 需以 root 运行，例如模拟器执行 adb root）" >&2
    exit 1
fi

ABI=$(adbs shell getprop ro.product.cpu.abi 2>/dev/null | tr -d '\r')
case "$ABI" in
    arm64*) BIN="$ROOT/bin/bw-allow-arm64" ;;
    *)      BIN="$ROOT/bin/bw-allow-arm" ;;
esac
if [ ! -x "$BIN" ]; then
    echo "缺少二进制 $BIN，请先执行 make" >&2
    exit 1
fi

REMOTE=/data/local/tmp/bw_allow_test
adbs shell "rm -rf $REMOTE; mkdir -p $REMOTE" >/dev/null
adbs push "$BIN" "$REMOTE/bw-allow" >/dev/null
adbs push "$ROOT/tests/device_test.sh" "$REMOTE/device_test.sh" >/dev/null

TMPCONF=$(mktemp /tmp/bw_allow_test.XXXXXX)
cat > "$TMPCONF" <<EOF
APN=apn2
IFACE=
STATE_FILE=$REMOTE/state
IPTABLES_BIN=/system/bin/iptables
LOG=$REMOTE/test.log
DRY=0
RECHECK_SEC=0
DEBOUNCE_MS=100
EOF
adbs push "$TMPCONF" "$REMOTE/config.conf" >/dev/null
rm -f "$TMPCONF"

adbs shell "chmod 755 $REMOTE/bw-allow $REMOTE/device_test.sh; REMOTE_DIR=$REMOTE CONF=$REMOTE/config.conf sh $REMOTE/device_test.sh"
rc=$?
adbs shell "rm -rf $REMOTE" >/dev/null 2>&1 || true
exit $rc
