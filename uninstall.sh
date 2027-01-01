#!/system/bin/sh
# 卸载模块时清掉本模块插入的放行规则（按 APN 动态接口 + 状态文件记录双保险）。

MODDIR=${0%/*}
APN=apn2
IFACE=
STATE_FILE=/data/local/tmp/bw-allow.state
IPTABLES_BIN=
GETPROP_BIN=
[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"

[ -n "$IPTABLES_BIN" ] || IPTABLES_BIN=/system/bin/iptables
[ -x "$IPTABLES_BIN" ] || IPTABLES_BIN=iptables
[ -n "$GETPROP_BIN" ] || GETPROP_BIN=$(command -v getprop 2>/dev/null)
[ -n "$GETPROP_BIN" ] || GETPROP_BIN=getprop

targets=""
if [ -n "$IFACE" ]; then
    targets="$IFACE"
else
    prop=$("$GETPROP_BIN" "net.lte.$APN.ifname" 2>/dev/null | tr -d '\r\n')
    [ -n "$prop" ] && targets="$prop"
fi
if [ -f "$STATE_FILE" ]; then
    tracked=$(head -n 1 "$STATE_FILE" 2>/dev/null | tr -d ' \t\r\n')
    [ -n "$tracked" ] && targets="$targets $tracked"
fi

for ifc in $targets; do
    for dir in -i -o; do
        n=0
        while [ "$n" -lt 5 ] &&
              "$IPTABLES_BIN" -w -t filter -D bw_white_box "$dir" "$ifc" -j RETURN 2>/dev/null; do
            n=$((n + 1))
        done
    done
done
rm -f "$STATE_FILE"
