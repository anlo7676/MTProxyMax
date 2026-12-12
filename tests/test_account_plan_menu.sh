#!/bin/bash
# Exercise both menu entry points with real account files and a stubbed engine.
set -eo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
export INSTALL_DIR TZ=UTC
INSTALL_DIR=$(mktemp -d)
MTPROXYMAX_SOURCE_ONLY=true source "$root/mtproxymax.sh"
trap 'rm -rf -- "$INSTALL_DIR"' EXIT
check_root() { :; }
get_public_ip() { echo 127.0.0.1; }
_fetch_metrics() { return 1; }
reload_proxy_config() { [ "${fail_reload:-}" != yes ]; }
_engine_apply_locked() { [ "$1" = speed ] && ipqos_write; }
echo "PROXY_PORT='443'" > "$SETTINGS_FILE"
printf '%s\n' 'default|11111111111111111111111111111111|1|true|0|0|0|0||' \
    '1234567890|22222222222222222222222222222222|2|true|15|5|100|0||' \
    '2|33333333333333333333333333333333|3|true|0|0|0|0||' > "$SECRETS_FILE"
load_secrets
[ "$(_plan_index 2)" = 1 ]
[ "$(_plan_index '=2')" = 2 ]
before=$(cksum < "$SECRETS_FILE")
show_secret_speed_menu <<< $'1\n20\ny'
show_secret_speed_menu <<< $'1234567890\n5\ny'
show_secret_speed_menu <<< $'2\n0\nn'
if show_secret_speed_menu <<< $'2\n10001\ny'; then exit 1; fi
[ "$(cat "$IP_RATES_FILE")" = $'default|20\n1234567890|5' ]
[ "$before" = "$(cksum < "$SECRETS_FILE")" ]

date() {
    if [ "$1" = '+%Y %m %d %H:%M:%S' ]; then echo "$test_now"; else command date "$@"; fi
}
test_now='2028 01 31 11:00:00'
[ "$(_plan_next_month)" = '2028-02-29T11:00:00Z' ]
test_now='2026 12 09 07:30:00'
[ "$(_plan_next_month)" = '2027-01-09T07:30:00Z' ]
secret_set_quota_reset_day 1234567890 1
mkdir -p "$STATS_DIR"
echo '1234567890|21|32' > "$STATS_DIR/user_traffic"
plan=$'2\nm\n500G\ns\ny'
if fail_reload=yes show_account_plan_menu <<< "$plan"; then exit 1; fi
[ "$before" = "$(cksum < "$SECRETS_FILE")" ]
[ "$(secret_get_quota_reset_day 1234567890)" = 1 ]
[ "${IP_RATES[1234567890]}" = 5 ]
show_account_plan_menu <<< "$plan"
[ "$(cat "$IP_RATES_FILE")" = 'default|20' ]
grep -Fq '|true|15|5|536870912000|2027-01-09T07:30:00Z|' "$SECRETS_FILE"
[ -z "$(secret_get_quota_reset_day 1234567890)" ]
[ "$(cat "$STATS_DIR/user_traffic")" = '1234567890|21|32' ]

show_account_plan_menu <<< $'2\n1\n6\n4\n15\n6\n10\ns\ny'
[ "$(secret_get_quota_reset_day 1234567890)" = 15 ]
grep -Fq '|true|15|10|536870912000|2027-01-09T07:30:00Z|' "$SECRETS_FILE"
[ "${IP_RATES[1234567890]}" = 6 ]
revision=$(_plan_revision 1234567890 15)
secret_set_quota_reset_day 1234567890 8
if ipqos_locked _secret_change_locked _apply_plan_locked 1234567890 "$revision" 7 0 0 off 0 0; then exit 1; fi
[ "$(secret_get_quota_reset_day 1234567890)" = 8 ]

read_choice() { local c; read -r c || c=0; echo "$c"; }
press_any_key() { :; }
clear_screen() { :; }
show_secrets_menu <<< $'v\n2\n8\ny\n0' > "$INSTALL_DIR/menu.out"
grep -Fq '每个 IP 8 Mbps' "$INSTALL_DIR/menu.out"
show_secrets_menu <<< $'5\n2\n2\n100\ns\ny\n0' >> "$INSTALL_DIR/menu.out"
grep -Fq '|true|15|10|107374182400|2027-01-09T07:30:00Z|' "$SECRETS_FILE"
[ "$(cat "$IP_RATES_FILE")" = $'default|20\n1234567890|8' ]
show_secret_speed_menu <<< $'2\n0\ny'
[ "$(cat "$IP_RATES_FILE")" = 'default|20' ]
echo "PASS: account plan menu"
