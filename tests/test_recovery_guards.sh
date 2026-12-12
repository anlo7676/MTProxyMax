#!/bin/bash
# Exercise restoration with the actual bot prelude but no network or live engine.
set -eo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
export INSTALL_DIR
INSTALL_DIR=$(mktemp -d)
MTPROXYMAX_SOURCE_ONLY=true source "$root/mtproxymax.sh"
trap 'rm -rf -- "$INSTALL_DIR"' EXIT
check_root() { :; }
backup_cloud_push() { :; }
load_settings() { :; }
get_public_ip() { echo 127.0.0.1; }
echo 'PROXY_PORT=443' > "$SETTINGS_FILE"
echo 'alice|11111111111111111111111111111111|1|true|0|0|0|0||' > "$SECRETS_FILE"
echo 'alice|5' > "$IP_RATES_FILE"
mkdir -p "$STATS_DIR"
load_secrets
telegram_generate_service_script
awk '/^# Main loop/{exit} {print}' "$INSTALL_DIR/mtproxymax-telegram.sh" > "$INSTALL_DIR/prelude"
echo '100|200' > "$STATS_DIR/cumulative_traffic"
echo '90|190' > "$STATS_DIR/global_traffic_snapshot"
echo 'alice|100|200' > "$STATS_DIR/user_traffic"
echo 'alice|90|190' > "$STATS_DIR/user_traffic_snapshot"
fingerprint() { cksum "$STATS_DIR"/{cumulative_traffic,global_traffic_snapshot,user_traffic,user_traffic_snapshot}; }
before=$(fingerprint)
metrics() {
    echo "telemt_user_octets_from_client_total{user=\"alice\"} $1"
    echo "telemt_user_octets_to_client_total{user=\"alice\"} $2"
}
curl() { echo "$payload"; return "${http_rc:-0}"; }
(
    source "$INSTALL_DIR/prelude"
    load_traffic
    for payload in '' 'temporarily unavailable' "$(metrics NaN 1)" "$(metrics -1 10)" \
        'telemt_user_octets_from_client_total{user="alice"} 91'; do
        if flush_traffic_to_disk || update_traffic; then exit 1; fi
        test "$before" = "$(fingerprint)"
    done
    payload=$(metrics 91 191)
    if http_rc=22 flush_traffic_to_disk || http_rc=22 update_traffic; then exit 1; fi
    test "$before" = "$(fingerprint)"
    update_traffic
    grep -qx '101|201' "$STATS_DIR/cumulative_traffic"
    grep -qx 'alice|101|201' "$STATS_DIR/user_traffic"
)
echo '  PASS failed, empty and malformed scrapes preserve both accounting baselines'

out=$(create_backup)
archive=${out##*$'\n'}
echo '999|888' > "$STATS_DIR/cumulative_traffic"
echo 'alice|1' > "$_QUOTA_RESET_FILE"
(
    # Verify the restore still holds the lock after swapping the directory.
    cp() {
        if [[ "$1" == */.backup-check.*/settings.conf ]]; then
            if command -v flock >/dev/null; then
                if (exec 5>"$INSTALL_DIR/.traffic.lock"; flock -n 5); then return 1; fi
            else
                test -d "$INSTALL_DIR/.traffic.lock.d" || return 1
            fi
            touch "$INSTALL_DIR/checked"
        fi
        command cp "$@"
    }
    restore_backup "$archive" <<< y >/dev/null
)
test -e "$INSTALL_DIR/checked"
test ! -e "$_QUOTA_RESET_FILE"
test -e "$STATS_DIR/.restore_pending"
payload=$(metrics 800 900)
flush_traffic_to_disk
(
    source "$INSTALL_DIR/prelude"
    _cum_in=999; _cum_out=888
    update_traffic
    _traffic_locked _daemon_traffic_locked _save_traffic_locked
    grep -qx '101|201' "$TRAFFIC_FILE"
    test -s "$STATS_DIR/.traffic_reset_pending"
    # A successful replacement clears the suspension. Its first counters
    # may exceed the archived snapshot, but every new byte must count.
    rm "$STATS_DIR/.restore_pending"
    payload=$(metrics 120 220)
    update_traffic
    grep -qx '221|421' "$TRAFFIC_FILE"
    grep -qx 'alice|221|421' "$USER_TRAFFIC_FILE"
)
echo '  PASS stable restore lock and suspended writers preserve totals until a fresh engine starts'

mkdir "$INSTALL_DIR/conflict"
cp "$SETTINGS_FILE" "$SECRETS_FILE" "$IP_RATES_FILE" "$INSTALL_DIR/conflict/"
echo '8443|9092|true|extra' > "$INSTALL_DIR/conflict/instances.conf"
tar czf "$INSTALL_DIR/bad.tar.gz" -C "$INSTALL_DIR/conflict" .
(
    create_backup() { touch "$INSTALL_DIR/unexpected"; }
    if restore_backup "$INSTALL_DIR/bad.tar.gz" <<< y >/dev/null; then exit 1; fi
    test ! -f "$INSTALL_DIR/unexpected"
    test ! -f "$INSTANCES_FILE"
)
echo '  PASS incompatible QoS and secondary instance archive fails before the safety backup'

for f in templates.conf tunings.conf secrets_quota_reset.conf; do echo saved > "$INSTALL_DIR/$f"; done
profile_save plan
for f in templates.conf tunings.conf secrets_quota_reset.conf; do rm "$INSTALL_DIR/$f"; done
profile_save plan
for f in templates.conf tunings.conf secrets_quota_reset.conf; do
    test ! -e "$PROFILES_DIR/plan/$f"
    echo stale > "$INSTALL_DIR/$f"
done
restore_files_only=true profile_load plan
for f in templates.conf tunings.conf secrets_quota_reset.conf; do test ! -e "$INSTALL_DIR/$f"; done
echo '  PASS overwritten profiles and complete restores drop deleted optional settings'

ln "$STATS_DIR/global_traffic_snapshot" "$STATS_DIR/hardlink"
mkdir "$INSTALL_DIR/check"
if out=$(create_backup); then
    _extract_archive "${out##*$'\n'}" "$INSTALL_DIR/check"
    cmp "$STATS_DIR/hardlink" "$INSTALL_DIR/check/relay_stats/hardlink"
else
    # A tar implementation that preserves hard links must refuse publication.
    grep -q '备份已创建' <<< "$out" && exit 1
fi
rm "$STATS_DIR/hardlink"
rm "$SETTINGS_FILE" "$SECRETS_FILE"
if migrate_export "$INSTALL_DIR/empty.tar.gz"; then exit 1; fi
test ! -e "$INSTALL_DIR/empty.tar.gz"
echo '  PASS no unsupported hard-link archive or empty migration is published'
