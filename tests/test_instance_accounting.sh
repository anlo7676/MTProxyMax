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

mkdir -p "$STATS_DIR"
printf '%s\n' '8443|9091|true|other' '8444|9092|false|off' > "$INSTANCES_FILE"
curl() {
    echo "${!#}" >> "$INSTALL_DIR/requests"
    case "${!#}" in
        *9090/metrics) metric alice "$primary" 7 ;;
        *9091/metrics) [ "$other" != down ] || return 1; metric alice "$other" 3 ;;
        *) return 1 ;;
    esac
}
primary=100 other=300
flush_traffic_to_disk
grep -qx 'alice|400|10' "$STATS_DIR/user_traffic"
primary=102 other=down
flush_traffic_to_disk
grep -qx '402|10' "$STATS_DIR/cumulative_traffic"
if secret_reset_traffic alice no_reload; then exit 1; fi
primary=105 other=8
_load_all_cumulative_user_stats
test "${_batch_cum_in[alice]}" = 413
telegram_generate_service_script
awk '/^# Main loop/{exit} {print}' "$INSTALL_DIR/mtproxymax-telegram.sh" > "$INSTALL_DIR/pre"
(
    source "$INSTALL_DIR/pre"
    set -eo pipefail
    load_traffic
    update_traffic
    grep -qx '413|10' "$STATS_DIR/cumulative_traffic"
    grep -qx 'alice|413|10' "$STATS_DIR/user_traffic"
    primary=110 other=10
    secret_reset_traffic alice no_reload
    primary=111 other=11
    update_traffic
    grep -qx 'alice|2|0' "$STATS_DIR/user_traffic"
    grep -qx '422|10' "$STATS_DIR/cumulative_traffic"
    other=12
    echo '8443|9091|false|other' > "$INSTANCES_FILE"
    update_traffic
    grep -qx '422|10' "$STATS_DIR/cumulative_traffic"
)
if grep -q '9092/metrics' "$INSTALL_DIR/requests"; then exit 1; fi
echo '  PASS manager, daemon and resets track instance restarts, disabled and missing sources'
(
    _managed_state() { echo running; }
    _confirm_stopped() { :; }
    docker() { [ "$1" != container ]; }
    engine_preflight() { :; }
    engine_wait_ready() { :; }
    _launch_instance_container() { :; }
    generate_telemt_config() { echo config > "$1"; }
    mkdir -p "$CONFIG_DIR"
    echo '8443|9091|true|extra' > "$INSTANCES_FILE"
    load_instances
    _remove_one_instance 8443 0
    load_instances
    _install_one_instance 8443 9091 extra
    before=$(awk -F'|' '$1=="alice" {print $2}' "$STATS_DIR/user_traffic")
    other=500
    flush_traffic_to_disk
    grep -q "^alice|$((before + 500))|" "$STATS_DIR/user_traffic"
)
echo '  PASS replacing an instance on the same port starts a new counter generation'
(
    rm "$INSTANCES_FILE" "$STATS_DIR/instance_counters" "$STATS_DIR/global_user_snapshot" "$STATS_DIR/user_traffic_snapshot"
    echo '900|100' > "$STATS_DIR/cumulative_traffic"
    echo '90|3' > "$STATS_DIR/global_traffic_snapshot"
    primary=100
    secret_reset_traffic alice no_reload
    flush_traffic_to_disk
    grep -qx '910|104' "$STATS_DIR/cumulative_traffic"
)
echo '  PASS resetting a user preserves the first server delta after a legacy upgrade'
(
    source "$INSTALL_DIR/pre"
    set -eo pipefail
    printf '%s\n' "TELEGRAM_ENABLED='true'" "TELEGRAM_CHAT_ID='1234'" 'HAPPY_HOURS_WINDOW="01:00-02:00"' > "$SETTINGS_FILE"
    load_tg_settings
    test "$HAPPY_HOURS_WINDOW" = 01:00-02:00
    printf '%s' 'TELEGRAM_ENABLED=false' > "$SETTINGS_FILE"
    load_tg_settings
    test "$TELEGRAM_ENABLED" = false
    test -z "$HAPPY_HOURS_WINDOW$TELEGRAM_CHAT_ID"
    curl() { echo one >> "$INSTALL_DIR/calls"; echo 192.0.2.1; }
    test "$(get_cached_ip)" = 192.0.2.1
    test "$(get_cached_ip)" = 192.0.2.1
    test "$(wc -l < "$INSTALL_DIR/calls")" -eq 1
)
echo '  PASS daemon resets missing settings and reuses the cached IP'
