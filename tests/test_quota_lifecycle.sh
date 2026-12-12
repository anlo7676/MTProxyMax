#!/bin/bash
set -eo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
export INSTALL_DIR
INSTALL_DIR=$(mktemp -d)
MTPROXYMAX_SOURCE_ONLY=true source "$root/mtproxymax.sh"
trap 'rm -rf -- "$INSTALL_DIR"' EXIT
check_root() { :; }
load_settings() { :; }
audit_log() { :; }
secret_show_limits() { :; }
_secret_added() { :; }
reload_proxy_config() { [ "${fail_reload:-false}" != true ]; }
generate_secret() { echo 44444444444444444444444444444444; }
mkdir -p "$STATS_DIR"
printf '%s\n' 'alice|11111111111111111111111111111111|1|true|0|0|100|0||' \
    'bob|22222222222222222222222222222222|1|true|0|0|0|0||' \
    'all|33333333333333333333333333333333|1|true|0|0|10|0||' > "$SECRETS_FILE"
load_secrets
_fetch_metrics() {
    printf '%s\n' 'telemt_user_octets_from_client_total{user="bob"} 2' \
        'telemt_user_octets_to_client_total{user="bob"} 3'
}
printf '%s\n' 'alice|120|10' 'bob|2|3' 'all|7|3' > "$STATS_DIR/user_traffic"
echo 'all|1' > "$_QUOTA_RESET_FILE"
before=$(cksum "$STATS_DIR/user_traffic")
if fail_reload=true secret_check_quota_resets; then exit 1; fi
test "$before" = "$(cksum "$STATS_DIR/user_traffic")"
test ! -s "$_QUOTA_RESET_LOG"
test ! -s "$STATS_DIR/.traffic_reset_pending"
secret_check_quota_resets
grep -qx "all|$(date +%Y-%m)" "$_QUOTA_RESET_LOG"
grep -qx 'alice|120|10' "$STATS_DIR/user_traffic"
grep -qx 'bob|2|3' "$STATS_DIR/user_traffic"
grep -qx 'user|all|0|0' "$STATS_DIR/.traffic_reset_pending"
echo 'all|9|1' >> "$STATS_DIR/user_traffic"
secret_check_quota_resets
grep -qx 'all|9|1' "$STATS_DIR/user_traffic"
echo '  PASS monthly reset rolls back on reload failure and treats all as a single label'

ipqos_locked _enforce_quotas_locked
grep -q '^alice|.*|false|' "$SECRETS_FILE"
grep -qx 'alice|1' "$STATS_DIR/.quota_disabled"
secret_toggle all disable
secret_set_limits alice 0 0 200 0 true
secret_toggle alice enable
echo 'alice|100' > "$STATS_DIR/.quota_alerts_sent"
printf '%s\n' 'alice|200|20' 'bob|2|3' > "$STATS_DIR/user_traffic"
ipqos_locked _enforce_quotas_locked
grep -q '^alice|.*|false|' "$SECRETS_FILE"
echo 'alice|1' >> "$_QUOTA_RESET_FILE"
: > "$_QUOTA_RESET_LOG"
secret_check_quota_resets
grep -q '^alice|.*|true|' "$SECRETS_FILE"
grep -q '^all|.*|false|' "$SECRETS_FILE"
echo '  PASS re-enforcement ignores stale alerts, monthly reset respects manual suspensions'

echo 'MTP-TEST|1000|5|10|1|test|ACTIVE|old|-|-' > "$VOUCHERS_FILE"
voucher_redeem MTP-TEST alice
echo 'alice|vip' > "$_TAGS_FILE"
echo 'alice|123' > "$_AUTO_ROTATE_LOG"
echo 'alice|77|11' > "$STATS_DIR/user_traffic"
run_pool create team 80
run_pool add team alice
if run_pool create team 200; then exit 1; fi
grep -q '|alice|' "$INSTALL_DIR/pools.conf"
secret_rename alice other
grep -q '|other|' "$VOUCHERS_FILE"
grep -q '|other|' "$INSTALL_DIR/pools.conf"
if voucher_redeem MTP-TEST alice; then exit 1; fi
if fail_reload=true secret_archive other; then exit 1; fi
grep -qx 'other|77|11' "$STATS_DIR/user_traffic"
test ! -s "$INSTALL_DIR/secrets_archive_state.conf"
secret_archive other
secret_add other "" true
test -z "$(secret_get_tags other)"
test -z "$(secret_get_quota_reset_day other)"
if grep -q '^other|' "$STATS_DIR/user_traffic"; then exit 1; fi
secret_remove other true true
secret_unarchive other
test "$(secret_get_tags other)" = vip
grep -qx 'other|123' "$_AUTO_ROTATE_LOG"
test "$(secret_get_quota_reset_day other)" = 1
grep -qx 'other|77|11' "$STATS_DIR/user_traffic"
grep -q '|other|' "$INSTALL_DIR/pools.conf"
ipqos_locked _enforce_quotas_locked
grep -q '^other|.*|false|' "$SECRETS_FILE"
secret_remove other true true
if voucher_redeem MTP-TEST other; then exit 1; fi
echo '  PASS rename, archive, reuse and restore isolate quotas, pool membership and voucher ownership'

secret_remove all true true
before=$(cksum "$STATS_DIR/user_traffic")
if cli_main secret reset-traffic all; then exit 1; fi
test "$before" = "$(cksum "$STATS_DIR/user_traffic")"
echo 'MTP-NEW|1000|5|10|1|test|ACTIVE|old|-|-' >> "$VOUCHERS_FILE"
voucher_redeem MTP-NEW fresh
secret_archive fresh
grep -q '|@archive:fresh|' "$VOUCHERS_FILE"
secret_unarchive fresh
grep -q '|fresh|' "$VOUCHERS_FILE"
echo '  PASS missing label all never triggers a bulk reset and unsampled vouchers survive archive'
