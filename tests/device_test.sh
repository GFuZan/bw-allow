#!/system/bin/sh
# 在 Android 设备/模拟器上执行的测试（需要 root、真实 iptables）
# 由 tests/run_tests.sh 推送并运行：REMOTE_DIR=... CONF=... sh device_test.sh

set -u
REMOTE_DIR=${REMOTE_DIR:-/data/local/tmp/bw_allow_test}
CONF=${CONF:-$REMOTE_DIR/config.conf}
BIN="$REMOTE_DIR/bw-allow"
STATE="$REMOTE_DIR/state"
LOG="$REMOTE_DIR/test.log"
IPT=${IPTABLES_BIN:-/system/bin/iptables}
CHAIN=bw_white_box
IF1=wlan0
IF2=lo

pass=0
fail=0
ok()  { pass=$((pass + 1)); echo "ok   - $*"; }
bad() { fail=$((fail + 1)); echo "FAIL - $*"; }
check_eq() { if [ "$2" = "$3" ]; then ok "$1 ($2)"; else bad "$1: got [$2], want [$3]"; fi; }
has() { echo "$1" | grep -Fq -- "$2"; }

daemon_pid=""
addr_added=0
old_prop=$(getprop net.lte.apn2.ifname 2>/dev/null)

cleanup() {
    [ -n "$daemon_pid" ] && kill -TERM "$daemon_pid" 2>/dev/null
    [ "$addr_added" = 1 ] && ip addr del 10.99.99.1/24 dev "$IF2" 2>/dev/null
    "$IPT" -w -t filter -F "$CHAIN" 2>/dev/null
    "$IPT" -w -t filter -X "$CHAIN" 2>/dev/null
    setprop net.lte.apn2.ifname "$old_prop" 2>/dev/null
    rm -f "$STATE" "$LOG"
}
trap cleanup EXIT

# 避免破坏系统真实的 bw_white_box 链
if "$IPT" -w -t filter -S "$CHAIN" >/dev/null 2>&1; then
    echo "SKIP: $CHAIN 已存在，拒绝在真实链上跑测试" >&2
    exit 2
fi
if [ ! -e "/sys/class/net/$IF1" ] || [ ! -e "/sys/class/net/$IF2" ]; then
    echo "SKIP: 缺少测试接口 $IF1 / $IF2" >&2
    exit 2
fi

run() { CONF="$CONF" "$BIN" "$@"; }

new_chain() {
    "$IPT" -w -t filter -F "$CHAIN" 2>/dev/null
    "$IPT" -w -t filter -A "$CHAIN" -p tcp --dport 1 -j RETURN
    "$IPT" -w -t filter -A "$CHAIN" -p udp --dport 53 -j RETURN
    "$IPT" -w -t filter -A "$CHAIN" -j REJECT --reject-with icmp-port-unreachable
}

echo "== 准备测试链 $CHAIN =="
"$IPT" -w -t filter -N "$CHAIN" || exit 2
new_chain
setprop net.lte.apn2.ifname "$IF1"
rm -f "$STATE" "$LOG"

echo "== 测试 1：status 初始应报规则缺失 =="
out=$(run status)
has "$out" "rule -i $IF1: MISSING" && ok "status 初始 -i MISSING" || bad "status 初始 -i 应 MISSING"
has "$out" "rule -o $IF1: MISSING" && ok "status 初始 -o MISSING" || bad "status 初始 -o 应 MISSING"

echo "== 测试 2：apply 在 REJECT 前插入 -i/-o 规则 =="
out=$(run apply)
check_eq "apply 输出" "$out" "iface=$IF1 rc=1"
spec=$("$IPT" -w -t filter -S "$CHAIN")
has "$spec" "-o $IF1 -j RETURN" && ok "有 -o $IF1 规则" || bad "缺 -o $IF1 规则"
has "$spec" "-i $IF1 -j RETURN" && ok "有 -i $IF1 规则" || bad "缺 -i $IF1 规则"
rej=$(echo "$spec" | grep -n -- '-j REJECT' | head -1 | cut -d: -f1)
o_ln=$(echo "$spec" | grep -n -- "-o $IF1 -j RETURN" | head -1 | cut -d: -f1)
i_ln=$(echo "$spec" | grep -n -- "-i $IF1 -j RETURN" | head -1 | cut -d: -f1)
if [ -n "$rej" ] && [ -n "$o_ln" ] && [ -n "$i_ln" ] && [ "$o_ln" -lt "$rej" ] && [ "$i_ln" -lt "$rej" ]; then
    ok "两条放行都在 REJECT 之前 (o=$o_ln i=$i_ln reject=$rej)"
else
    bad "放行位置不对 (o=$o_ln i=$i_ln reject=$rej)"
fi
check_eq "保留原有 udp53 规则" "$(echo "$spec" | grep -c -- '--dport 53')" "1"

echo "== 测试 3：重复 apply 幂等 =="
check_eq "重复 apply 输出" "$(run apply)" "iface=$IF1 rc=0"
check_eq "规则数量不变" "$(echo "$spec" | grep -c '^-A ')" "5"

echo "== 测试 4：守护启动后立即生效 =="
run apply >/dev/null
CONF="$CONF" "$BIN" daemon >/dev/null 2>&1 &
daemon_pid=$!
sleep 0.6
if kill -0 "$daemon_pid" 2>/dev/null; then ok "daemon 存活"; else bad "daemon 未存活"; fi
spec=$("$IPT" -w -t filter -S "$CHAIN")
has "$spec" "-i $IF1 -j RETURN" && ok "daemon 启动后规则在" || bad "daemon 启动后规则缺失"

echo "== 测试 5：模拟 netd 重建链（inotify 事件）→ 自动补回 =="
new_chain
sleep 0.7
spec=$("$IPT" -w -t filter -S "$CHAIN")
has "$spec" "-i $IF1 -j RETURN" && ok "链重建后自动补回 -i 规则" || bad "链重建后 -i 规则未补回"
has "$spec" "-o $IF1 -j RETURN" && ok "链重建后自动补回 -o 规则" || bad "链重建后 -o 规则未补回"
rej_line=$(echo "$spec" | tail -1)
check_eq "REJECT 仍是最后一条" "$(echo "$rej_line" | grep -c 'REJECT')" "1"

echo "== 测试 6：接口改名 + 纯 netlink 事件（不调 iptables）→ 规则迁移 =="
setprop net.lte.apn2.ifname "$IF2"
ip addr add 10.99.99.1/24 dev "$IF2" 2>/dev/null
addr_added=1
sleep 0.7
spec=$("$IPT" -w -t filter -S "$CHAIN")
has "$spec" "-i $IF2 -j RETURN" && ok "新接口 $IF2 规则已插入" || bad "新接口 $IF2 规则缺失"
has "$spec" "-o $IF2 -j RETURN" && ok "新接口 $IF2 -o 规则已插入" || bad "新接口 $IF2 -o 规则缺失"
[ "$(echo "$spec" | grep -c -- "$IF1")" = 0 ] && ok "旧接口 $IF1 规则已清理" || bad "旧接口 $IF1 规则仍在"
check_eq "状态文件记录新接口" "$(cat "$STATE" 2>/dev/null)" "$IF2"

echo "== 测试 7：属性清空（APN 掉线）+ netlink 事件 → 清理规则 =="
setprop net.lte.apn2.ifname ""
ip addr add 10.99.99.2/24 dev "$IF2" 2>/dev/null
sleep 0.7
spec=$("$IPT" -w -t filter -S "$CHAIN")
[ "$(echo "$spec" | grep -c -- "$IF2")" = 0 ] && ok "掉线后规则已清理" || bad "掉线后规则仍在"
check_eq "掉线后规则数量回到 3" "$(echo "$spec" | grep -c '^-A ')" "3"
[ -f "$STATE" ] && bad "状态文件未删除" || ok "状态文件已删除"
ip addr del 10.99.99.2/24 dev "$IF2" 2>/dev/null

echo "== 测试 8：停止守护 =="
kill -TERM "$daemon_pid" 2>/dev/null
sleep 0.4
if kill -0 "$daemon_pid" 2>/dev/null; then bad "daemon 未退出"; else ok "daemon 已退出"; fi
daemon_pid=""
grep -q "daemon 结束" "$LOG" && ok "日志有 daemon 结束" || bad "日志缺 daemon 结束"

echo "== 测试 9：CLI clean 只删本模块规则 =="
setprop net.lte.apn2.ifname "$IF1"
run apply >/dev/null
check_eq "clean 输出" "$(run clean)" "removed=2"
spec=$("$IPT" -w -t filter -S "$CHAIN")
check_eq "clean 后规则数量" "$(echo "$spec" | grep -c '^-A ')" "3"
check_eq "REJECT 保留" "$(echo "$spec" | grep -c 'REJECT')" "1"

echo
echo "PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]
