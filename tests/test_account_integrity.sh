#!/bin/bash
# Exercise the real file transactions with isolated engine/metrics stubs.
set -eo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
export INSTALL_DIR
INSTALL_DIR=$(mktemp -d)
MTPROXYMAX_SOURCE_ONLY=true source "$root/mtproxymax.sh"
trap 'rm -rf -- "$INSTALL_DIR"' EXIT
check_root() { :; }
load_settings() { :; }
_secret_added() { :; }
secret_info() { :; }
audit_log() { :; }
reload_proxy_config() { [ "${bad_reload:-false}" != true ]; }
generate_secret() { echo 22222222222222222222222222222222; }
mkdir -p "$STATS_DIR"
echo 'alice|11111111111111111111111111111111|1|true|0|0|0|0||' > "$SECRETS_FILE"
echo 'alice|5' > "$IP_RATES_FILE"
load_secrets
before=$(cksum "$SECRETS_FILE" "$IP_RATES_FILE")
mkdir "$INSTALL_DIR/src"
echo 'PROXY_PORT=443' > "$INSTALL_DIR/src/settings.conf"
for row in malformed 'alice|11111111111111111111111111111111|1|true|0|0|bad|0||' "$(cat "$SECRETS_FILE")"; do
    { cat "$SECRETS_FILE"; echo "$row"; } > "$INSTALL_DIR/src/secrets.conf"
    if _validate_restore_policy "$INSTALL_DIR/src"; then exit 1; fi
done
echo malformed > "$INSTALL_DIR/src/secrets.conf"
tar czf "$INSTALL_DIR/corrupt.tar.gz" -C "$INSTALL_DIR/src" .
if restore_backup "$INSTALL_DIR/corrupt.tar.gz" <<< y; then exit 1; fi
test "$before" = "$(cksum "$SECRETS_FILE" "$IP_RATES_FILE")"
echo '  PASS invalid and duplicate backup records cannot replace live accounts'

if run_onboard_wizard invalid <<< $'1\nbogus\n30'; then exit 1; fi
if bad_reload=true run_guest guestX 12h; then exit 1; fi
if run_onboard_wizard alice <<< $'1\n10G\n90'; then exit 1; fi
test "$before" = "$(cksum "$SECRETS_FILE" "$IP_RATES_FILE")"
test ! -s "$_QUOTA_RESET_FILE"
test ! -s "$_QUOTA_RESET_LOG"
run_onboard_wizard bob <<< $'1\n10G\n90'
grep -q '^bob|.*|true|9|0|10737418240|' "$SECRETS_FILE"
grep -qx "bob|$((10#$(date +%d)))" "$_QUOTA_RESET_FILE"
grep -qx "bob|$(date +%Y-%m)" "$_QUOTA_RESET_LOG"
echo '  PASS guest and onboarding rollback, limits and first monthly interval'

for quota in 10GiB bogus 0.01B; do
    if voucher_create 1 "$quota"; then exit 1; fi
done
echo 'MTP-CHECK|10000|5|10|1|test|ACTIVE|2026-01-01|-|-' > "$VOUCHERS_FILE"
before=$(cksum "$SECRETS_FILE" "$VOUCHERS_FILE")
(
    mv() { if [ "${!#}" = "$VOUCHERS_FILE" ]; then return 1; fi; command mv "$@"; }
    if voucher_redeem MTP-CHECK alice; then exit 1; fi
)
if bad_reload=true voucher_redeem MTP-CHECK alice; then exit 1; fi
test "$before" = "$(cksum "$SECRETS_FILE" "$VOUCHERS_FILE")"
voucher_redeem MTP-CHECK alice
if voucher_redeem MTP-CHECK bob; then exit 1; fi
grep -q '^alice|.*|10000|' "$SECRETS_FILE"
echo '  PASS voucher write and reload failures do not grant credit'

echo 'alice|700|100' > "$STATS_DIR/user_traffic"
echo 'alice|70|10' > "$STATS_DIR/user_traffic_snapshot"
echo 'alice|vip' > "$_TAGS_FILE"
echo 'alice|5' >> "$_QUOTA_RESET_FILE"
if bad_reload=true secret_rename alice betty; then exit 1; fi
grep -qx 'alice|700|100' "$STATS_DIR/user_traffic"
test ! -s "$STATS_DIR/.traffic_reset_pending"
secret_rename alice betty
secret_rename_prefix bet res
grep -qx 'resty|5' "$IP_RATES_FILE"
grep -qx 'resty|5' "$_QUOTA_RESET_FILE"
grep -qx 'resty|vip' "$_TAGS_FILE"
grep -qx 'resty|700|100' "$STATS_DIR/user_traffic"
grep -qx 'resty|70|10' "$STATS_DIR/user_traffic_snapshot"
grep -qx flush "$STATS_DIR/.traffic_reset_pending"
secret_remove resty true true
test ! -s "$STATS_DIR/user_traffic"
test ! -s "$_TAGS_FILE"
echo '  PASS renames, prefix changes and removal keep associated data together'

printf '%s\n' '01|44444444444444444444444444444444|1|true|0|0|1|0|||5' \
    '1|55555555555555555555555555555555|1|true|0|0|2|0|||9' > "$INSTALL_DIR/secrets_archive.conf"
secret_unarchive 1
grep -qx '1|9' "$IP_RATES_FILE"
grep -q '^1|55555555555555555555555555555555|' "$SECRETS_FILE"
test "$(cut -d'|' -f1 "$INSTALL_DIR/secrets_archive.conf")" = 01
echo '  PASS numeric labels remain distinct in archives'
