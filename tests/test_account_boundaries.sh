#!/bin/bash
set -eo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT

prepare() {
    export INSTALL_DIR="$scratch/$1"
    mkdir -p "$INSTALL_DIR"
}
setup() {
    trap - EXIT
    mkdir -p "$STATS_DIR" "$CONFIG_DIR"
    echo old > "$CONFIG_DIR/config.toml"
    echo "PROXY_PORT='443'" > "$SETTINGS_FILE"
    printf '%s\n' 'alice|11111111111111111111111111111111|1|true|0|0|100|0||' \
        'bob|22222222222222222222222222222222|2|true|0|0|0|0||' > "$SECRETS_FILE"
    check_root() { :; }
    get_public_ip() { echo 127.0.0.1; }
    audit_log() { :; }
    backup_cloud_push() { :; }
    docker() { return 1; }
    _managed_state() { echo running; }
    _engine_config_in_sync() { :; }
    generate_telemt_config() { echo new > "$1"; }
    _engine_reload_one() { [ "${reject:-}" != yes ]; }
    _engine_restore_hot() { :; }
    speed_limit_apply() { :; }
    _quota_notice() { :; }
    _secret_added() { :; }
    generate_secret() { echo 44444444444444444444444444444444; }
    curl() { echo "$payload"; }
    metric() {
        printf 'telemt_user_octets_from_client_total{user="%s"} %s\ntelemt_user_octets_to_client_total{user="%s"} 0\n' "$1" "$2" "$1"
    }
    payload=$(metric alice 40; metric bob 1)
}

(
    prepare settle
    MTPROXYMAX_SOURCE_ONLY=true source "$root/mtproxymax.sh"
    setup
    load_secrets
    flush_traffic_to_disk
    payload=$(metric alice 120; metric bob 1)
    if reject=yes secret_toggle alice disable; then exit 1; fi
    grep -qx 'alice|40|0' "$STATS_DIR/user_traffic"
    ipqos_locked _enforce_quotas_locked
    payload=$(metric bob 1)
    flush_traffic_to_disk
    grep -qx 'alice|120|0' "$STATS_DIR/user_traffic"
    _load_all_cumulative_user_stats
    test "$(_pool_bytes alice,bob)" = 121
    secret_toggle alice enable
    ipqos_locked _enforce_quotas_locked
    grep -q '^alice|.*|false|' "$SECRETS_FILE"
    if secret_remove bob true true; then exit 1; fi
    if secret_archive bob; then exit 1; fi
    if secret_remove_batch true true bob; then exit 1; fi
    grep -q '^bob|.*|true|' "$SECRETS_FILE"
    secret_toggle alice enable
    secret_set_limits alice 0 0 0 2020-01-01 true >/dev/null
    payload=$(metric alice 155; metric bob 1)
    secret_disable_expired
    grep -qx 'alice|155|0' "$STATS_DIR/user_traffic"
    grep -q '^alice|.*|false|' "$SECRETS_FILE"
)
echo '  PASS settlement and rollback precede suspension, last active account survives removal and archive'

(
    prepare deferred
    MTPROXYMAX_SOURCE_ONLY=true source "$root/mtproxymax.sh"
    setup
    load_secrets
    flush_traffic_to_disk
    payload=$(metric alice 120; metric bob 1)
    secret_remove alice true true
    secret_add alice "" true
    payload=$(metric alice 128; metric bob 1)
    _load_all_cumulative_user_stats
    test "${_batch_cum_in[alice]:-0}" = 0
    telegram_generate_service_script
    (
        source <(awk '/^# Main loop/{exit} {print}' "$INSTALL_DIR/mtproxymax-telegram.sh")
        load_traffic
        update_traffic
        grep -qx '129|0' "$TRAFFIC_FILE"
        test "${_cum_user_in[alice]:-0}" = 0
    )
    if reject=yes reload_proxy_config; then exit 1; fi
    grep -qx alice "$STATS_DIR/.deferred_removals"
    reload_proxy_config
    test ! -s "$STATS_DIR/.deferred_removals"
    payload=$(metric alice 132; metric bob 1)
    flush_traffic_to_disk
    grep -qx 'alice|4|0' "$STATS_DIR/user_traffic"
    _fresh_engine_counters
    payload=$(metric alice 200; metric bob 5)
    flush_traffic_to_disk
    grep -qx 'alice|204|0' "$STATS_DIR/user_traffic"
    grep -qx '338|0' "$STATS_DIR/cumulative_traffic"
    secret_remove_batch true true alice
    if ( payload=""; reload_proxy_config ); then exit 1; fi
    grep -qx alice "$STATS_DIR/.deferred_removals"
    reload_proxy_config
    test ! -s "$STATS_DIR/.deferred_removals"
    if grep -q '^alice|' "$STATS_DIR/user_traffic_snapshot" "$STATS_DIR/global_user_snapshot"; then exit 1; fi
)
echo '  PASS deferred reuse isolates the old engine, verified replacement starts a fresh baseline'

(
    prepare pools
    MTPROXYMAX_SOURCE_ONLY=true source "$root/mtproxymax.sh"
    setup
    echo 'admin|33333333333333333333333333333333|3|true|0|0|0|0||' >> "$SECRETS_FILE"
    echo 'team|100|alice,bob|' > "$INSTALL_DIR/pools.conf"
    payload=$(metric alice 120; metric bob 150; metric admin 1)
    flush_traffic_to_disk
    ipqos_locked _enforce_quotas_locked
    echo 'MTP-NEW|1000|30|0|0|test|ACTIVE|now|-|-' > "$VOUCHERS_FILE"
    if voucher_redeem MTP-NEW alice; then exit 1; fi
    grep -q '|ACTIVE|' "$VOUCHERS_FILE"
    grep -q '^alice|.*|false|' "$SECRETS_FILE"
    echo 'team|200|alice,bob|' > "$INSTALL_DIR/pools.conf"
    voucher_redeem MTP-NEW alice
    grep -q '|REDEEMED|' "$VOUCHERS_FILE"
)
echo '  PASS voucher renewal checks the pool after excluding the personal reset'

(
    prepare profile
    MTPROXYMAX_SOURCE_ONLY=true source "$root/mtproxymax.sh"
    setup
    load_secrets
    profile_save original
    secret_remove alice true true
    secret_add alice "" true
    _fresh_engine_counters
    payload=$(metric alice 999; metric bob 50)
    flush_traffic_to_disk
    _managed_state() { echo stopped; }
    _engine_apply_locked() { return 1; }
    if profile_load original; then exit 1; fi
    grep -qx 'alice|999|0' "$STATS_DIR/user_traffic"
    _engine_apply_locked() { :; }
    profile_load original
    grep -q '^alice|11111111' "$SECRETS_FILE"
    if grep -q '^alice|' "$STATS_DIR/user_traffic"; then exit 1; fi
    grep -qx 'bob|51|0' "$STATS_DIR/user_traffic"
    test "$(cat "$STATS_DIR/.traffic_reset_pending")" = flush
)
echo '  PASS profiles retain matching accounts only and restore the ledger on failure'

(
    prepare backup
    MTPROXYMAX_SOURCE_ONLY=true source "$root/mtproxymax.sh"
    setup
    create_backup >/dev/null
    archive=$(find "$BACKUP_DIR" -name '*.tar.gz' | head -1)
    telegram_sync_commands() { :; }
    telegram_clear_commands() { :; }
    admin_add 1234 superadmin
    ( mv() { return 1; }; if admin_remove 1234; then exit 1; fi )
    test "$(_check_tg_role 1234)" = superadmin
    admin_remove 1234
    test "$(_check_tg_role 1234)" = none
    test ! -s "$ADMINS_FILE"
    admin_add 1234 superadmin
    printf '%s\n' enabled=true mode=telegram target=999 > "$CLOUD_BACKUP_FILE"
    echo 'global|global|100|100|true' > "$SPEED_LIMITS_FILE"
    restore_backup "$archive" <<< y
    test "$(_check_tg_role 1234)" = none
    test ! -e "$CLOUD_BACKUP_FILE"
    test ! -e "$SPEED_LIMITS_FILE"
)
echo '  PASS last administrator removal and complete restore of absent optional files'
