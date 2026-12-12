#!/bin/bash
# Extract the real generated Telegram daemon prelude without starting a service.
set -eo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
export INSTALL_DIR
INSTALL_DIR=$(mktemp -d)
MTPROXYMAX_SOURCE_ONLY=true source "$root/mtproxymax.sh"
trap 'rm -rf -- "$INSTALL_DIR"' EXIT
check_root() { :; }
get_public_ip() { echo 127.0.0.1; }
reload_proxy_config() { [ "${reject:-no}" != yes ]; }
secret_show_limits() { :; }
audit_log() { :; }
cat > "$SECRETS_FILE" <<'DATA'
alice|11111111111111111111111111111111|1|false|0|0|0|2099-02-01||
bob|22222222222222222222222222222222|1|false|0|0|0|2020-01-02||
DATA
echo 'alice|5' > "$IP_RATES_FILE"
load_secrets
before=$(cksum "$SECRETS_FILE" "$IP_RATES_FILE")
if reject=yes secret_set_limits alice 10; then exit 1; fi
if secret_set_limits alice 10 '' '' 2030-01-01Tbad; then exit 1; fi
if secret_edit_note alice $'bad\nrow'; then exit 1; fi
test "$before" = "$(cksum "$SECRETS_FILE" "$IP_RATES_FILE")"
test "${SECRETS_MAX_CONNS[0]}" = 0
_set_quota_suspension bob expiry 1
secret_bulk_extend 3
test "${SECRETS_ENABLED[0]}" = false
test "${SECRETS_ENABLED[1]}" = true
grep -qx 'alice|5' "$IP_RATES_FILE"
echo '  PASS invalid edits and failed reloads preserve the database, rates and manual disables'

printf '%s\r\n' 'carol|33333333333333333333333333333333|true|10|2|100|2099-01-01|a,b|' \
    'dave,44444444444444444444444444444444,false,5,1,50,0,note,' \
    'broken,55555555555555555555555555555555,true,invalid,1,0,0,,' > "$INSTALL_DIR/import"
secret_import "$INSTALL_DIR/import"
test "${#SECRETS_LABELS[@]}" = 4
test "${SECRETS_NOTES[2]}" = 'a,b'
test "${SECRETS_EXPIRES[2]}" = '2099-01-01T23:59:59Z'
test "${SECRETS_ENABLED[3]}" = false
secret_edit_note carol 'a\b"c'
secret_export_json > "$INSTALL_DIR/export.json"
grep -Fq '"notes": "a\\b\"c"' "$INSTALL_DIR/export.json"
secret_edit_note carol -
test -z "${SECRETS_NOTES[2]}"
secret_generate_links --txt "$INSTALL_DIR/nested/links.txt"
test "$(stat -c %a "$INSTALL_DIR/nested/links.txt")" = 600
echo '  PASS CRLF import, validation, escaped JSON, clear-note and private link export'

(
    dir="$STATS_DIR/history"
    mkdir -p "$dir"
    printf '1|old\n%s|recent\n' "$(date +%s)" > "$dir/global.tsv"
    (
        mv() { return 1; }
        if telegram_history_cmd prune > "$dir/out"; then exit 1; fi
        if grep -q '已保留' "$dir/out"; then exit 1; fi
    )
    grep -qx '1|old' "$dir/global.tsv"
    telegram_history_cmd prune
    test "$(wc -l < "$dir/global.tsv")" = 1
    grep -q '|recent$' "$dir/global.tsv"
)
echo '  PASS failed history pruning preserves the source and releases the lock for retry'

(
    mkdir -p "$STATS_DIR"
    echo '11|22' > "$STATS_DIR/cumulative_traffic"
    echo 'global|1|2' > "$STATS_DIR/.traffic_reset_pending"
    curl() { echo 'telemt_user_octets_from_client_total{user="alice"} 12'; }
    mv() {
        if [ "$2" = "$STATS_DIR/.traffic_reset_pending" ]; then return 1; fi
        command mv "$@"
    }
    if flush_traffic_to_disk; then exit 1; fi
    grep -qx '11|22' "$STATS_DIR/cumulative_traffic"
    grep -qx 'global|1|2' "$STATS_DIR/.traffic_reset_pending"
    test ! -e "$STATS_DIR/global_traffic_snapshot"
    rm "$STATS_DIR/.traffic_reset_pending"
)
echo '  PASS a failed flush marker rolls back the counters and keeps pending resets'

telegram_generate_service_script
script="$INSTALL_DIR/mtproxymax-telegram.sh"
bash -n "$script"
awk '/^# Main loop/{exit} {print}' "$script" > "$INSTALL_DIR/prelude"
(
    expected="$INSTALL_DIR"
    source "$INSTALL_DIR/prelude"
    test "$INSTALL_DIR" = "$expected"
    test "$(_check_tg_role '')" = none
    payload='{"result":[{"update_id":7,"message":{"chat":{"id":111},"message_id":55,"text":"/menu","reply_to_message":{"message_id":88,"chat":{"id":222},"text":"/other"}}}]}'
    test "$(_tg_parse_updates_awk "$payload")" = $'7\tmsg\t111\t55\t-\t/menu'
    _tg_post_method() {
        echo "$*" >> "$INSTALL_DIR/args"
        if [[ "$*" == *parse_mode* ]]; then echo '{"ok":false,"error_code":400}'; else echo '{"ok":true}'; fi
    }
    tg_edit 111 55 'text' 'keyboard'
    test "$(wc -l < "$INSTALL_DIR/args")" = 2
    grep -qx 'editMessageText chat_id=111 message_id=55 text=text reply_markup=keyboard' "$INSTALL_DIR/args"
)
echo '  PASS daemon path, nested replies and keyboard-preserving plain-text retries'

(
    source "$INSTALL_DIR/prelude"
    mkdir -p "$STATS_DIR"
    _cum_in=31; _cum_out=32; _prev_total_in=10; _prev_total_out=11
    _cum_user_in=([alice]=31); _cum_user_out=([alice]=32)
    _prev_user_in=([alice]=10); _prev_user_out=([alice]=11)
    _traffic_locked _daemon_traffic_locked _save_traffic_locked
    before=$(cksum "$STATS_DIR"/{cumulative_traffic,user_traffic,user_traffic_snapshot,global_traffic_snapshot})
    _cum_in=999
    (
        mktemp() { return 1; }
        if _traffic_locked _daemon_traffic_locked _save_traffic_locked; then exit 1; fi
    )
    (
        mv() {
            if [ "$2" = "$STATS_DIR/user_traffic_snapshot" ]; then return 1; fi
            command mv "$@"
        }
        if _traffic_locked _daemon_traffic_locked _save_traffic_locked; then exit 1; fi
    )
    test "$before" = "$(cksum "$STATS_DIR"/{cumulative_traffic,user_traffic,user_traffic_snapshot,global_traffic_snapshot})"
    echo flush > "$STATS_DIR/.traffic_reset_pending"
    curl() { echo 'telemt_user_octets_from_client_total{user="alice"} 12'; echo 'telemt_user_octets_to_client_total{user="alice"} 14'; }
    update_traffic
    grep -qx '33|35' "$STATS_DIR/cumulative_traffic"
    test ! -e "$STATS_DIR/.traffic_reset_pending"
)
echo '  PASS traffic write failures roll back and the next sample honors the persisted baseline'
