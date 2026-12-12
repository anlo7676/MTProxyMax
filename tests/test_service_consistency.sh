#!/bin/bash
set -eo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
export INSTALL_DIR
INSTALL_DIR=$(mktemp -d)
MTPROXYMAX_SOURCE_ONLY=true source "$root/mtproxymax.sh"
trap 'rm -rf -- "$INSTALL_DIR"' EXIT
check_root() { :; }
get_public_ip() { echo 127.0.0.1; }
audit_log() { :; }
reload_proxy_config() { :; }
mkdir -p "$STATS_DIR" "$BACKUP_DIR"
printf '%s\n' "TELEGRAM_ENABLED='true'" "TELEGRAM_CHAT_ID='1234'" \
    "TELEGRAM_BOT_TOKEN='placeholder'" > "$SETTINGS_FILE"
printf '%s\n' 'alice|11111111111111111111111111111111|1|true|0|0|0|2031-01-01T12:00:00.123Z||' \
    'bob|22222222222222222222222222222222|1|true|0|0|0|0||' > "$SECRETS_FILE"
_validate_restore_policy "$INSTALL_DIR"
curl() { echo "$*" >> "$INSTALL_DIR/upload"; echo '{"ok":true}'; }
echo test > "$BACKUP_DIR/mtproxymax-demo.tar.gz"
cli_main backup-cloud toggle
cli_main backup-cloud push
grep -q 'chat_id=1234' "$INSTALL_DIR/upload"
test "$(cli_main admin checkrole 1234)" = superadmin
echo '  PASS backup upload and role lookup use the configured admin chat'

(
    echo 'alice|12345|67890' > "$STATS_DIR/user_traffic"
    _fetch_metrics() { return 1; }
    run_export_report csv "$INSTALL_DIR/report.csv"
    grep -q ',80235,' "$INSTALL_DIR/report.csv"
    run_tag alice initial note
    grep -q '|initial note|' "$SECRETS_FILE"
    run_tag alice clear <<< 'unexpected'
    test -z "$(grep '^alice|' "$SECRETS_FILE" | cut -d'|' -f9)"
    rm "$STATS_DIR/user_traffic"
)
echo '  PASS offline reports retain cumulative usage and clearing notes never prompts'

telegram_generate_service_script
awk '/^# Main loop/{exit} {print}' "$INSTALL_DIR/mtproxymax-telegram.sh" > "$INSTALL_DIR/pre"
bash -n "$INSTALL_DIR/mtproxymax-telegram.sh"
bash -ec 'source "$1"
    for fn in _global_sample _iso_to_epoch _qr_png _check_tg_role webhook_send _lock_fd get_active_connections load_cloud_backup_config; do
        declare -F "$fn" >/dev/null
    done' _ "$INSTALL_DIR/pre"
metric() {
    printf 'telemt_user_octets_from_client_total{user="%s"} %s\ntelemt_user_octets_to_client_total{user="%s"} %s\n' "$1" "$2" "$1" "$3"
}
(
    source "$INSTALL_DIR/pre"
    set -eo pipefail
    curl() { echo "$payload"; }
    _fetch_metrics() { echo "$payload"; }
    payload=$(metric alice 100 200; metric bob 50 70)
    update_traffic
    secret_toggle alice disable
    payload=$(metric bob 51 71)
    mv() { return 1; }
    if update_traffic; then exit 1; fi
    unset -f mv
    update_traffic
    grep -qx '151|271' "$STATS_DIR/cumulative_traffic"
    grep -qx 'bob|51|71' "$STATS_DIR/user_traffic"
    HAPPY_HOURS_WINDOW=12:00-13:00
    date() { case "$1" in +%H) echo 12;; +%M) echo 30;; *) command date "$@";; esac; }
    payload=$(metric bob 70 80)
    _load_all_cumulative_user_stats
    test "${_batch_cum_in[bob]}" = 51
    update_traffic
    grep -qx 'bob|51|71' "$STATS_DIR/user_traffic"
    grep -qx '170|280' "$STATS_DIR/cumulative_traffic"
)
echo '  PASS daemon retries, user removal and free hours preserve independent totals'
systemctl() { [ "$1" != start ]; }
REPLICATION_ROLE=master
if replication_sync_now; then exit 1; fi
curl() { return 1; }
ssh() { echo "$*" >> "$INSTALL_DIR/ssh"; echo '{"hostname":"remote"}'; }
touch "$INSTALL_DIR/testkey"
printf '%s\n' "REPLICATION_ENABLED='true'" "REPLICATION_SSH_USER='syncuser'" \
    "REPLICATION_SSH_KEY_PATH='$INSTALL_DIR/testkey'" >> "$SETTINGS_FILE"
printf '%s\n' 'a.test|22|a|true|0|ok' 'b.test|22|b|false|0|ok' > "$REPLICATION_FILE"
cli_main fleet collect
grep -q '"bytes_out":450' "$FLEET_DATA_DIR"/node-*.json
grep -q 'syncuser@a.test' "$INSTALL_DIR/ssh"
test "$(wc -l < "$INSTALL_DIR/ssh")" -eq 1
echo '  PASS failed sync returns an error and fleet collection skips disabled nodes'
