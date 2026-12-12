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
metric() { printf 'telemt_user_octets_from_client_total{user="%s"} %s\ntelemt_user_octets_to_client_total{user="%s"} %s\n' "$1" "$2" "$1" "$3"; }
curl(){ echo "$payload"; }

echo "PROXY_PORT='443'" > "$SETTINGS_FILE"
printf '%s\n' 'alice|11111111111111111111111111111111|1|true|0|0|100|0||' 'bob|22222222222222222222222222222222|2|true|0|0|0|0||' > "$SECRETS_FILE"
load_secrets
init_counters(){
    mkdir -p "$STATS_DIR"
    payload=$(metric alice 100 0;metric bob 1 1)
    flush_traffic_to_disk
    payload=$(metric alice 120 0;metric bob 1 1)
}

# Save before creating any local accounting data.
create_backup >/dev/null
backup=$(find "$BACKUP_DIR" -name '*.tar.gz' -print | head -1)
init_counters
mkdir -p "$CONFIG_DIR"
echo old > "$CONFIG_DIR/config.toml"
_managed_state() { echo running; }
_engine_config_in_sync() { :; }
generate_telemt_config() { echo new > "$1"; }
_engine_reload_one() { [ "${reject:-no}" != yes ]; }
_engine_restore_hot() { :; }
speed_limit_apply() { :; }
fingerprint() { cksum "$STATS_DIR"/{user_traffic,user_traffic_snapshot,cumulative_traffic,global_traffic_snapshot,global_user_snapshot,.traffic_reset_pending}; }
before=$(fingerprint)
echo 'alice|1' > "$_QUOTA_RESET_FILE"
if reject=yes secret_check_quota_resets; then exit 1; fi
test ! -s "$_QUOTA_RESET_LOG"
test "$before" = "$(fingerprint)"
for op in 'secret reset-traffic alice' 'traffic reset-users' 'traffic reset-all --force'; do
    read -ra args <<< "$op"
    if reject=yes cli_main "${args[@]}"; then exit 1; fi
    test "$before" = "$(fingerprint)"
done
if reject=yes secret_rename alice renamed; then exit 1; fi
test "$before" = "$(fingerprint)"
secret_rename alice renamed
grep -qx '121|1' "$STATS_DIR/cumulative_traffic"
grep -qx 'renamed|120|0' "$STATS_DIR/user_traffic"
payload=$(metric renamed 150 0; metric bob 1 1)
flush_traffic_to_disk
grep -qx '271|1' "$STATS_DIR/cumulative_traffic"
grep -qx 'renamed|270|0' "$STATS_DIR/user_traffic"
echo '  PASS live rename and failed reloads preserve server and account ledgers'

echo 'old|1|alice|' > "$INSTALL_DIR/pools.conf"
echo 'alice|vip' > "$_TAGS_FILE"
echo 'old' > "$VOUCHERS_FILE"
echo 'old|account|' > "$INSTALL_DIR/secrets_archive_state.conf"
restore_backup "$backup" <<< y
for f in "$INSTALL_DIR/pools.conf" "$_TAGS_FILE" "$VOUCHERS_FILE" "$INSTALL_DIR/secrets_archive_state.conf" "$STATS_DIR/user_traffic"; do
    test ! -e "$f"
done
test -f "$STATS_DIR/.restore_pending"
echo '  PASS complete backup without counters cannot inherit local account data'
rm "$STATS_DIR/.restore_pending"
reload_proxy_config() { [ "${reject:-no}" != yes ]; }
init_counters
ipqos_locked _enforce_quotas_locked
secret_rotate alice >/dev/null
echo 'alice|1' > "$_QUOTA_RESET_FILE"
payload=$(metric bob 1 1)
secret_check_quota_resets
grep -q '^alice|.*|true|' "$SECRETS_FILE"
echo '  PASS quota suspension survives rotation until monthly recovery'

payload=$(metric alice 200 0; metric bob 1 1)
flush_traffic_to_disk
ipqos_locked _enforce_quotas_locked
echo 'MTP-NEW|100|30|10|1|new|ACTIVE|now|-|-' > "$VOUCHERS_FILE"
if reject=yes voucher_redeem MTP-NEW alice; then exit 1; fi
grep -q '|ACTIVE|' "$VOUCHERS_FILE"
grep -qx 'alice|200|0' "$STATS_DIR/user_traffic"
voucher_redeem MTP-NEW alice
ipqos_locked _enforce_quotas_locked
grep -q '^alice|.*|true|' "$SECRETS_FILE"
grep -q '|REDEEMED|' "$VOUCHERS_FILE"
secret_toggle alice disable
echo 'MTP-HOLD|200|30|10|1|new|ACTIVE|now|-|-' >> "$VOUCHERS_FILE"
if voucher_redeem MTP-HOLD alice; then exit 1; fi
grep -q '^MTP-HOLD|.*|ACTIVE|' "$VOUCHERS_FILE"
secret_set_limits bob 15 5 0 2020-01-01 true >/dev/null
secret_toggle alice enable
secret_disable_expired
grep -q '^bob|.*|false|' "$SECRETS_FILE"
voucher_redeem MTP-HOLD bob
grep -q '^bob|.*|true|' "$SECRETS_FILE"
echo '  PASS vouchers renew automatic suspensions and preserve manual holds'
