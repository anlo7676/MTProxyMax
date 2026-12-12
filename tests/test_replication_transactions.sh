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
# Delay publication in the first process, then start another writer.
(
    mv() {
        if [ "${!#}" = "$REPLICATION_FILE" ]; then
            touch "$INSTALL_DIR/ready"
            sleep 0.3
        fi
        command mv "$@"
    }
    replication_add first.test 22 first
) & pid=$!
for _ in {1..100}; do [ ! -f "$INSTALL_DIR/ready" ] || break; sleep 0.02; done
test -f "$INSTALL_DIR/ready"
rc=0
replication_add second.test 22 second || rc=$?
wait "$pid"
# A nonblocking busybox lock may reject a busy writer. Retry in that case.
if [ "$rc" != 0 ]; then replication_add second.test 22 second; fi
grep -q '^first.test|' "$REPLICATION_FILE"
grep -q '^second.test|' "$REPLICATION_FILE"
(
    mv() { return 1; }
    if replication_remove first; then exit 1; fi
    if replication_add third.test; then exit 1; fi
    test "${#REPL_HOSTS[@]}" -eq 2
)
echo '  PASS replication locks cover reads and mutations, failed publication is reported'
curl() { return 1; }
mkdir -p "$FLEET_DATA_DIR"
write_node() {
    printf '{"hostname":"%s","active_conns":11,"bytes_out":1000,"timestamp":%s}\n' "$1" "$2" > "$FLEET_DATA_DIR/node-slave-$1.json"
}
REPLICATION_ENABLED=true
REPLICATION_SSH_KEY_PATH="$INSTALL_DIR/no-key"
write_node first 10
write_node second "$(date +%s)"
write_node removed "$(date +%s)"
fleet_status > "$INSTALL_DIR/out"
grep '集群汇总' "$INSTALL_DIR/out" | grep -q ' 11 '
replication_remove second
fleet_status > "$INSTALL_DIR/out"
grep '集群汇总' "$INSTALL_DIR/out" | grep -q ' 0 '
echo '  PASS expired and removed fleet nodes are excluded from current totals'
