#!/system/bin/sh
# Magisk 开机启动：等 boot_completed 后拉起事件驱动的守护进程；
# 退出/被杀就 3 秒后重拉（监听进程正常不会退出）。

MODDIR=${0%/*}

(
    until [ "$(getprop sys.boot_completed)" = "1" ]; do
        sleep 5
    done

    case "$(getprop ro.product.cpu.abi)" in
        arm64*) BIN="$MODDIR/bin/bw-allow-arm64" ;;
        *)      BIN="$MODDIR/bin/bw-allow-arm" ;;
    esac

    while :; do
        if [ -x "$BIN" ]; then
            CONF="$MODDIR/config.conf" "$BIN"
        else
            echo "bw-allow: $BIN missing, retry in 10s" >&2
            sleep 10
        fi
        sleep 3
    done
) &
