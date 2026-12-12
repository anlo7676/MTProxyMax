#!/bin/bash
set -eo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
export INSTALL_DIR
INSTALL_DIR=$(mktemp -d)
MTPROXYMAX_SOURCE_ONLY=true source "$root/mtproxymax.sh"
trap 'rm -rf -- "$INSTALL_DIR"' EXIT
check_root() { :; }
get_public_ip() { echo 127.0.0.1; }
backup_cloud_push() { :; }
audit_log() { :; }
secret_show_limits() { :; }
docker() { return 1; }
generate_secret() { echo 44444444444444444444444444444444; }
_secret_added() { :; }

echo "PROXY_PORT='443'" > "$SETTINGS_FILE"
run_proxy_container() { :; }
apply_firewall_rules() { :; }
ip() { echo 'default via 192.0.2.1 dev mock0'; }
iptables() { echo "$*" >> "$INSTALL_DIR/iptables"; [ "$1" != -I ] || [ "${fail_rule:-}" != yes ]; }
tc() {
    echo "$*" >> "$INSTALL_DIR/tc"
    case "$*" in
        'qdisc show dev mock0') cat "$INSTALL_DIR/queues" ;;
        'qdisc add dev mock0 root '*)
            [ ! -s "$INSTALL_DIR/queues" ] || return 1
            echo 'qdisc htb 4d50: root refcnt 2' > "$INSTALL_DIR/queues" ;;
        'qdisc add dev mock0 handle ffff: ingress')
            echo 'qdisc ingress ffff: parent ffff:fff1' >> "$INSTALL_DIR/queues" ;;
        'qdisc del dev mock0 root handle 4d50:') : > "$INSTALL_DIR/queues" ;;
        'qdisc del dev mock0 ingress') sed -i '/ingress/d' "$INSTALL_DIR/queues" ;;
        'filter add '*) [ "${fail_filter:-}" != yes ] ;;
    esac
}
echo 'qdisc fq 1234: root' > "$INSTALL_DIR/queues"
restart_proxy_container
test ! -e "$INSTALL_DIR/tc"
if speed_limit_set global 9000 1000; then exit 1; fi
test ! -s "$SPEED_LIMITS_FILE"
grep -qx 'qdisc fq 1234: root' "$INSTALL_DIR/queues"
if grep -q 'qdisc del' "$INSTALL_DIR/tc"; then exit 1; fi
echo '  PASS unrelated queues survive restart and a refused HTB install'
: > "$INSTALL_DIR/queues"
if fail_filter=yes speed_limit_set global 9000 1000; then exit 1; fi
test ! -s "$SPEED_LIMITS_FILE"
test ! -s "$INSTALL_DIR/queues"
speed_limit_set global 9000 1000
grep -q 'classid 4d50:1 htb rate 9000kbit' "$INSTALL_DIR/tc"
grep -q 'parent ffff:.*police rate 1000kbit' "$INSTALL_DIR/tc"
speed_limit_set 443 2000 1500
grep -q 'dst_port 443.*police rate 1500kbit' "$INSTALL_DIR/tc"
grep -q 'src_port 443 classid' "$INSTALL_DIR/tc"
test "$(awk '/src_port 443/{print $8}' "$INSTALL_DIR/tc" | sort -u | wc -l)" -eq 2
echo 'qdisc fq 9876: root' > "$INSTALL_DIR/queues"
speed_limit_clear
grep -qx 'qdisc fq 9876: root' "$INSTALL_DIR/queues"
echo '  PASS two-way HTB policy, rollback and stale owner protection'
if fail_rule=yes run_qos set 20; then exit 1; fi
test "$QOS_LIMIT_MBPS" = 0
run_qos set 20
grep -q "QOS_LIMIT_MBPS='20'" "$SETTINGS_FILE"
grep -q -- '--hashlimit-above 2500000b/s' "$INSTALL_DIR/iptables"
run_chaos_test latency
grep -q '4d51: netem delay 100ms 20ms' "$INSTALL_DIR/tc"
echo '  PASS global QoS reports failed rules and latency uses a distinct handle'
(
    printf '%s\n' 'mock0 yes' 'all 1 matchall' > "$INSTALL_DIR/.mtpm-htb"
    printf '%s\n' 'qdisc htb 4d50: root' 'qdisc ingress ffff: parent ffff:fff1' > "$INSTALL_DIR/queues"
    tc() {
        echo "$*" >> "$INSTALL_DIR/shared-tc"
        case "$*" in
            'qdisc show dev mock0') cat "$INSTALL_DIR/queues" ;;
            'filter show dev mock0 parent ffff:') echo 'filter protocol ip pref 42 flower' ;;
            'qdisc del dev mock0 ingress') return 1 ;;
        esac
    }
    speed_limit_clear
    grep -q 'filter del .*pref 1 handle 0x4d50 matchall' "$INSTALL_DIR/shared-tc"
    if grep -q 'qdisc del dev mock0 ingress' "$INSTALL_DIR/shared-tc"; then exit 1; fi
)
echo '  PASS unrelated ingress filters survive HTB cleanup'
