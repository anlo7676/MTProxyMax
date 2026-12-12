#!/bin/bash
set -eo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
export INSTALL_DIR
INSTALL_DIR=$(mktemp -d)
MTPROXYMAX_SOURCE_ONLY=true source "$root/mtproxymax.sh"
trap 'rm -rf -- "$INSTALL_DIR"' EXIT
check_root() { :; }
load_settings() { :; }
reload_proxy_config() { [ "${fail:-no}" != yes ]; }
restart_proxy_container() { [ "${fail:-no}" != yes ]; }
secret_show_limits() { :; }
echo 'PROXY_PORT=443' > "$SETTINGS_FILE"
echo 'alice|11111111111111111111111111111111|1|false|0|0|10|0||' > "$SECRETS_FILE"
echo 'alice|5' > "$IP_RATES_FILE"
load_secrets
before=$(cksum "$SECRETS_FILE" "$IP_RATES_FILE")
(
    mkdir -p "$STATS_DIR"
    echo 'alice|7|3' > "$STATS_DIR/user_traffic"
    _fetch_metrics() { echo 'telemt_user_octets_from_client_total{user="alice"} 7'; }
    for QUOTA_ENFORCEMENT_MODE in manager engine; do
        if fail=yes secret_reenable alice <<< y; then exit 1; fi
        test "$before" = "$(cksum "$SECRETS_FILE" "$IP_RATES_FILE")"
        test "${SECRETS_ENABLED[0]}" = false
        grep -qx 'alice|7|3' "$STATS_DIR/user_traffic"
        test ! -s "$STATS_DIR/.traffic_reset_pending"
    done
    secret_reenable alice <<< y
    test ! -s "$STATS_DIR/user_traffic"
    grep -qx 'user|alice|7|0' "$STATS_DIR/.traffic_reset_pending"
)
echo '  PASS failed re-enable rolls back both engine modes including quota counters'

load_secrets
before=$(cksum "$SECRETS_FILE")
for bad in 2026-02-29 2026-04-31 2026-01-01T24:00:00Z 2026-01-01T02:11:11+29:00; do
    if secret_set_limits alice 20 '' '' "$bad" true; then exit 1; fi
    test "$before" = "$(cksum "$SECRETS_FILE")"
done
test "$(_secret_expiry 2028-02-29)" = 2028-02-29T23:59:59Z
test "$(_secret_expiry 2030-01-01T03:00:00+08:00)" = 2029-12-31T19:00:00Z
cat > "$INSTALL_DIR/input" <<'DATA'
typo|22222222222222222222222222222222|fales
bad|33333333333333333333333333333333|true|1|2|0|2026-02-30||
badflag|44444444444444444444444444444444|1234|fales|1|1|0|0||
numericflag|66666666666666666666666666666666|0
good|55555555555555555555555555555555|1234|false|09|00|005|0||
DATA
secret_import "$INSTALL_DIR/input"
test "${#SECRETS_LABELS[@]}" = 2
test "${SECRETS_LABELS[1]}" = good
test "${SECRETS_ENABLED[1]}" = false
echo '  PASS invalid calendar dates and bad import flags rejected, leap day and time zones accepted'

secret_set_limits alice 08 05 '' 0 true
secret_export_json > "$INSTALL_DIR/out"
grep -Fq '"max_conns": 8, "max_ips": 5,' "$INSTALL_DIR/out"
grep -Fq '"max_conns": 9, "max_ips": 0, "quota_bytes": 5,' "$INSTALL_DIR/out"
if command -v python3 >/dev/null; then python3 -m json.tool "$INSTALL_DIR/out" >/dev/null; fi
echo '  PASS JSON uses decimal numbers even when limits contain leading zeroes'

telegram_generate_service_script
file="$INSTALL_DIR/mtproxymax-telegram.sh"
before=$(cksum "$file")
(
    cat() { return 1; }
    if telegram_generate_service_script; then exit 1; fi
)
(
    cat() { echo 'if'; }
    if telegram_generate_service_script; then exit 1; fi
)
test "$before" = "$(cksum "$file")"
bash -n "$file"
echo '  PASS failed or malformed daemon generation preserves the executable'

template_save basic 10 1 10G
before=$(cksum "$_TEMPLATES_FILE")
(
    mv() { return 1; }
    if template_save basic 20 1 10G > "$INSTALL_DIR/log"; then exit 1; fi
    if template_delete basic >> "$INSTALL_DIR/log"; then exit 1; fi
    if grep -Eq '已保存|已删除' "$INSTALL_DIR/log"; then exit 1; fi
)
test "$before" = "$(cksum "$_TEMPLATES_FILE")"
template_delete basic
test ! -s "$_TEMPLATES_FILE"
template_save 01 11 1 1G
template_save 1 22 1 1G
template_delete 1
grep -q '^01|11|' "$_TEMPLATES_FILE"
test "$(wc -l < "$_TEMPLATES_FILE")" = 1
if compgen -G "$INSTALL_DIR/.mtproxymax.*" >/dev/null; then exit 1; fi
echo '  PASS failed template edits preserve content and report failure, last-row delete works'

(
    secret_check_quota_resets() { :; }
    secret_check_auto_rotate() { :; }
    secret_disable_expired() { :; }
    sync_domain_cert_len() { :; }
    load_cloud_backup_config() { CLOUD_BACKUP_ENABLED=true; }
    backup_cloud_push() { echo "$1" >> "$INSTALL_DIR/attempts"; [ "$upload" = yes ]; }
    stamp="$INSTALL_DIR/.last_cloud_backup_epoch"
    BACKUP_RETENTION_DAYS=0
    upload=no
    ( tar() { return 1; }; cli_main sweep >/dev/null )
    test ! -f "$stamp"
    cli_main sweep >/dev/null
    test ! -f "$stamp"
    upload=yes
    cli_main sweep >/dev/null
    test -s "$stamp"
    cli_main sweep >/dev/null
    test "$(wc -l < "$INSTALL_DIR/attempts")" = 2
    test "$(sort -u "$INSTALL_DIR/attempts" | wc -l)" = 1
    test ! -e "$INSTALL_DIR/.pending_cloud_backup"
)
echo '  PASS scheduled backup retries failed creation and upload, skips after success'
