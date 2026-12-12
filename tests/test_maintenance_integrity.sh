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
reload_proxy_config() { :; }
mkdir -p "$STATS_DIR"
echo 'alice|11111111111111111111111111111111|1|true|0|0|0|0||' > "$SECRETS_FILE"
echo 'bob|22222222222222222222222222222222|1|true|0|0|0|0||' >> "$SECRETS_FILE"
load_secrets
telegram_generate_service_script
daemon="$INSTALL_DIR/mtproxymax-telegram.sh"
awk '/^# Main loop/{exit} {print}' "$daemon" > "$INSTALL_DIR/prelude"
metric() {
    printf 'telemt_user_octets_from_client_total{user="%s"} %s\ntelemt_user_octets_to_client_total{user="%s"} %s\n' "$1" "$2" "$1" "$3"
}
curl() { printf '%s\n' "$payload"; }
_fetch_metrics() { printf '%s\n' "$payload"; }
(
    source "$INSTALL_DIR/prelude"
    payload=$(metric alice 100 200)
    update_traffic
    payload=$(metric bob 10 20)
    update_traffic
    grep -qx 'alice|100|200' "$STATS_DIR/user_traffic_snapshot"
    payload=$(metric alice 101 201; metric bob 10 20)
    update_traffic
    grep -qx 'alice|101|201' "$STATS_DIR/user_traffic"
    grep -qx '111|221' "$STATS_DIR/cumulative_traffic"
    payload=$(metric bob 11 21; echo 'telemt_user_octets_from_client_total{user="alice"} 102')
    flush_traffic_to_disk
    grep -qx 'alice|102|201' "$STATS_DIR/user_traffic_snapshot"
    date() { case "$1" in +%H) echo 12;; +%M) echo 30;; *) command date "$@";; esac; }
    HAPPY_HOURS_WINDOW=12:00-13:00
    payload=$(metric alice 120 250; metric bob 11 21)
    update_traffic
    grep -qx 'alice|102|201' "$STATS_DIR/user_traffic"
    grep -qx 'alice|120|250' "$STATS_DIR/user_traffic_snapshot"
    HAPPY_HOURS_WINDOW=""
    payload=$(metric alice 122 253; metric bob 11 21)
    update_traffic
    grep -qx 'alice|104|204' "$STATS_DIR/user_traffic"
)
echo '  PASS missing users and directions retain baselines, free hours advance them without billing'

payload=$(metric alice 122 253; metric bob 11 21)
fingerprint() { cksum "$STATS_DIR"/{cumulative_traffic,global_traffic_snapshot,user_traffic,user_traffic_snapshot}; }
before=$(fingerprint)
(
    mv() { if [ "${!#}" = "$STATS_DIR/$fail" ]; then return 1; fi; command mv "$@"; }
    fail=user_traffic
    if secret_reset_traffic alice no_reload; then exit 1; fi
    fail=global_traffic_snapshot
    if run_traffic_reset_global --force; then exit 1; fi
    fail=user_traffic_snapshot
    if run_traffic_reset_all --force; then exit 1; fi
    echo 'alice|1' > "$_QUOTA_RESET_FILE"
    secret_check_quota_resets || true
    test ! -s "$_QUOTA_RESET_LOG"
)
test "$before" = "$(fingerprint)"
test ! -s "$STATS_DIR/.traffic_reset_pending"
echo '  PASS failed resets preserve counters and do not mark monthly reset complete'

replication_generate_sync_script
bash -n "$INSTALL_DIR/mtproxymax-sync.sh"
(
    source <(awk '/^main$/{exit} {print}' "$INSTALL_DIR/mtproxymax-sync.sh")
    log_sync() { :; }
    rsync() { echo "$changes"; }
    ssh() { echo restart >> "$INSTALL_DIR/restarts"; return "$result"; }
    changes='*deleting   secret_ip_limits.conf'
    result=1
    if do_sync local 22 test; then exit 1; fi
    REPL_STATUS[0]=error
    changes=""
    result=0
    do_sync local 22 test
    REPL_STATUS[0]=ok
    do_sync local 22 test
    test "$(wc -l < "$INSTALL_DIR/restarts")" = 2
)
echo '  PASS deletion triggers restart and a failed restart retries without another change'

mkdir -p "$INSTALL_DIR/portal/www"
touch "$INSTALL_DIR/portal/www/"{index.html,data.json,unrelated}
printf '%s\n' "PORTAL_ENABLED='true'" "PORTAL_PORT='8080'" "TELEGRAM_ENABLED='false'" > "$SETTINGS_FILE"
_retire_legacy_web
test ! -e "$INSTALL_DIR/portal/www/data.json"
test ! -e "$INSTALL_DIR/portal/www/index.html"
test -e "$INSTALL_DIR/portal/www/unrelated"
test "$(cat "$SETTINGS_FILE")" = "TELEGRAM_ENABLED='false'"
if grep -i portal "$daemon"; then exit 1; fi
echo '  PASS upgrade removes retired assets, preserves other files and generates no web jobs'

(
    setup_telegram_service() { echo enabled > "$INSTALL_DIR/worker"; }
    save_settings() { test "$TELEGRAM_ENABLED" = false; }
    telegram_stop_service() { exit 1; }
    telegram_remove_service() { exit 1; }
    for cmd in disable remove; do
        TELEGRAM_ENABLED=true
        cli_main telegram "$cmd"
        grep -qx enabled "$INSTALL_DIR/worker"
        : > "$INSTALL_DIR/worker"
    done
)
echo '  PASS disabling and removing the bot keep the maintenance worker enabled'
