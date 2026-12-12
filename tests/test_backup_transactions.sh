#!/bin/bash
# Exercise manager archives in a private installation with no remote side effects.
set -eo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
export INSTALL_DIR
INSTALL_DIR=$(mktemp -d)
MTPROXYMAX_SOURCE_ONLY=true source "$root/mtproxymax.sh"
trap 'rm -rf -- "$INSTALL_DIR"' EXIT
check_root() { :; }
backup_cloud_push() { echo "$1" >> "$INSTALL_DIR/pushes"; }
date() { if [ "$1" = '+%Y%m%d-%H%M%S' ]; then echo 20261212-123456; else command date "$@"; fi; }
echo "PROXY_PORT='443'" > "$SETTINGS_FILE"
echo 'alice|0123456789abcdef0123456789abcdef|1|true|0|0|0|0||' > "$SECRETS_FILE"
echo 'alice|5' > "$IP_RATES_FILE"
for f in templates.conf tunings.conf secrets_quota_reset.conf; do echo "# $f" > "$INSTALL_DIR/$f"; done
mkdir -p "$STATS_DIR" "$SSL_DIR"
echo '1|2' > "$STATS_DIR/cumulative_traffic"
echo saved > "$SSL_DIR/version"
echo saved > "$CONNECTION_LOG"
restore() { restore_backup "$1" <<< y >/dev/null; }

create_backup >/dev/null
backup="$BACKUP_DIR/mtproxymax-20261212-123456.tar.gz"
test "$(stat -c %a "$backup")" = 600
original=$(cksum "$backup")
tar tzf "$backup" > "$INSTALL_DIR/list"
for f in templates.conf tunings.conf secrets_quota_reset.conf secret_ip_limits.conf SHA256SUMS; do
    grep -Fxq "$f" "$INSTALL_DIR/list"
done
echo 'alice|20' > "$IP_RATES_FILE"
echo current > "$SSL_DIR/version"
echo current > "$CONNECTION_LOG"
restore "$backup"
test "$original" = "$(cksum "$backup")"
grep -qx 'alice|5' "$IP_RATES_FILE"
grep -qx saved "$CONNECTION_LOG"
test "$(tar xzf "$BACKUP_DIR/mtproxymax-20261212-123456-1.tar.gz" -O secret_ip_limits.conf)" = 'alice|20'
echo '  PASS same-second restore keeps the source archive and backs up the current QoS policy'

echo 'alice|15' > "$IP_RATES_FILE"
echo current > "$SSL_DIR/version"
echo '3|4' > "$STATS_DIR/cumulative_traffic"
echo current > "$CONNECTION_LOG"
fingerprint() { cksum "$SETTINGS_FILE" "$SECRETS_FILE" "$IP_RATES_FILE" "$SSL_DIR/version" "$STATS_DIR/cumulative_traffic" "$CONNECTION_LOG"; }
before=$(fingerprint)
(
    tar() { return 2; }
    if create_backup > "$INSTALL_DIR/out"; then exit 1; fi
    if grep -q '备份已创建' "$INSTALL_DIR/out"; then exit 1; fi
)
test "$(wc -l < "$INSTALL_DIR/pushes")" = 2
(
    create_backup() { return 1; }
    if restore "$backup"; then exit 1; fi
)
test "$before" = "$(fingerprint)"
echo '  PASS archive failure never publishes or uploads and a failed safety backup blocks restore'

mkdir "$INSTALL_DIR/bad"
tar xzf "$backup" -C "$INSTALL_DIR/bad"
echo 'alice|10' > "$INSTALL_DIR/bad/secret_ip_limits.conf"
tar czf "$INSTALL_DIR/bad.tar.gz" -C "$INSTALL_DIR/bad" .
if restore "$INSTALL_DIR/bad.tar.gz"; then exit 1; fi
ln -s settings.conf "$INSTALL_DIR/bad/link"
tar czf "$INSTALL_DIR/link.tar.gz" -C "$INSTALL_DIR/bad" settings.conf link
if restore "$INSTALL_DIR/link.tar.gz"; then exit 1; fi
test "$before" = "$(fingerprint)"
echo '  PASS checksum mismatch and unsupported archive entries are rejected before live writes'

(
    cp() {
        if [[ "$1" == */.backup-check.*/connection.log && "$2" = "$CONNECTION_LOG" ]]; then return 1; fi
        command cp "$@"
    }
    if restore "$backup"; then exit 1; fi
)
test "$before" = "$(fingerprint)"
echo '  PASS a late write failure restores the files, rates, SSL and traffic trees'

rm "$SETTINGS_FILE"
restore "$backup"
grep -qx "PROXY_PORT='443'" "$SETTINGS_FILE"
test "$(tar xzf "$BACKUP_DIR"/pre-restore-*.tar.gz -O secret_ip_limits.conf)" = 'alice|15'
echo '  PASS missing local settings do not block recovery or discard surviving configuration'

(
    scp() { echo "$*" >> "$INSTALL_DIR/transfers"; }
    tar() { return 1; }
    if run_evacuate; then exit 1; fi
    if run_evacuate example.invalid; then exit 1; fi
    test ! -e "$INSTALL_DIR/transfers"
)
(
    scp() { echo "$*" > "$INSTALL_DIR/transfers"; }
    run_evacuate example.invalid
    grep -q 'StrictHostKeyChecking=accept-new' "$INSTALL_DIR/transfers"
    test "$(stat -c %a "$INSTALL_DIR"/evacuation/*.tar.gz)" = 600
)
echo '  PASS evacuation failures prevent transfers and archives have private permissions'

if command -v openssl >/dev/null; then
    backup_create_encrypted <<< $'abcdefgh\nabcdefgh' >/dev/null
    enc="$backup.enc"
    test -s "$enc"
    list_backups > "$INSTALL_DIR/list"
    grep -Fq "$(basename "$enc")" "$INSTALL_DIR/list"
    test "$original" = "$(cksum "$backup")"
    migrate_import() { return 1; }
    if backup_restore_encrypted "$enc" <<< abcdefgh; then exit 1; fi
    if compgen -G "$BACKUP_DIR/.mtproxymax.*" >/dev/null; then exit 1; fi
    echo '  PASS encrypted backups cannot overwrite plain backups or mask a failed import'
fi
