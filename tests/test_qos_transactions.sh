#!/bin/bash
# Transaction failures and restores use a simulated daemon and private files.
set -eo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
export INSTALL_DIR
INSTALL_DIR=$(mktemp -d)
MTPROXYMAX_SOURCE_ONLY=true source "$repo/mtproxymax.sh"
trap 'rm -rf "$INSTALL_DIR"' EXIT
check_root() { :; }
get_public_ip() { echo 127.0.0.1; }
sleep() { :; }
flush_traffic_to_disk() { :; }
apply_firewall_rules() { :; }
speed_limit_apply() { :; }
_proxy_started() { :; }
_engine_config_in_sync() { :; }
is_port_available() { return 0; }
engine_wait_ready() {
    echo "ready $*" >> "$calls"
    if [ "${fail_ready:-}" = "${2:-$CONTAINER_NAME}" ] && [ ! -f "$INSTALL_DIR/failed-once" ]; then
        touch "$INSTALL_DIR/failed-once"
        return 1
    fi
    return 0
}
calls="$INSTALL_DIR/calls"
live="$INSTALL_DIR/secondaries"
offline="$INSTALL_DIR/primary-stopped"
: > "$live"
docker() {
    echo "$*" >> "$calls"
    case "$1" in
        info|image|kill|rename) return 0 ;;
        container) return 1 ;;
        rm)
            local target="${!#}"
            [ "${fail_rm:-}" != "$target" ] || return 1
            [ "${ignore_rm:-}" != "$target" ] || return 0
            if [ "$target" = "cid-$CONTAINER_NAME" ]; then
                touch "$offline"
            elif [[ "$target" =~ ^cid-mtproxymax-[0-9]+$ ]]; then
                sed -i "/^${target#cid-}$/d" "$live"
            fi
            return 0 ;;
        ps)
            local prefix=""
            if [[ "$*" == *'.ID'* ]]; then prefix=cid-; fi
            if [ ! -e "$offline" ]; then echo "$prefix$CONTAINER_NAME"; fi
            sed "s/^/$prefix/" "$live" ;;
        inspect)
            case "$3" in
                *Mounts*) if [ "${foreign:-}" = "$4" ]; then echo /unrelated; else echo "$CONFIG_DIR"; fi ;;
                *Running*)
                    [ "${inspect_failure:-}" != "$4" ] || return 1
                    if [ "${4#cid-}" = "$CONTAINER_NAME" ]; then
                        if [ -e "$offline" ]; then echo false; else echo true; fi
                    elif grep -Fxq "${4#cid-}" "$live"; then echo true; else echo false; fi ;;
                *) echo "$DOCKER_IMAGE_BASE:$(engine_target_version)" ;;
            esac ;;
        run)
            if [ "$2" = -d ]; then
                [ "$3" = --name ] && [ "$5" = --cidfile ] && [ "${fail_run:-}" != "$4" ] || return 1
                if [ "$4" = "$CONTAINER_NAME" ]; then
                    [ "${fail_launch:-}" != yes ] || return 1
                    rm -f "$offline"
                else
                    echo "$4" >> "$live"
                fi
                echo "cid-$4" > "$6"
                return 0
            fi
            [ "$2" = --rm ] && [ "${bad_check:-}" != yes ] || return 1
            echo mtpm-ipqos2 ;;
        exec)
            local cfg="$CONFIG_DIR/config.toml"
            if [ "$2" != "$CONTAINER_NAME" ]; then cfg="$CONFIG_DIR/config-${2##*-}.toml"; fi
            if [ "${reject:-}" = removal ] && [ "$2" = "${reject_container:-$CONTAINER_NAME}" ] && ! grep -q '^alice = ' "$cfg"; then
                echo "$old_receipt"
            elif [ "${reject:-}" = yes ] && grep -q 'up_bps = 9000000,' "$CONFIG_DIR/config.toml"; then
                echo "$old_receipt"
            else
                ipqos_expected "$cfg"
            fi ;;
        stop)
            [ "${fail_stop:-}" != "$4" ] || return 1
            [ "${still_running:-}" != "$4" ] || return 0
            if [ "${4#cid-}" = "$CONTAINER_NAME" ]; then touch "$offline"; else sed -i "/^${4#cid-}$/d" "$live"; fi ;;
        start)
            if [ "$2" != "$CONTAINER_NAME" ]; then echo "$2" >> "$live"; else rm -f "$offline"; fi ;;
        *) return 1 ;;
    esac
}

cat > "$SECRETS_FILE" <<'KEYS'
alice|1234567890abcdef1234567890abcdef|1|true|0|0|0|0||
bob|22222222222222222222222222222222|2|true|0|0|0|0||
mtpm_revision|33333333333333333333333333333333|3|true|0|0|0|0||
KEYS
echo 'alice|5' > "$IP_RATES_FILE"
engine_target_version > "$INSTALL_DIR/.telemt_version"
load_secrets
generate_telemt_config

before=$(cksum "$IP_RATES_FILE" "$CONFIG_DIR/config.toml")
: > "$calls"
if inspect_failure=mtproxymax secret_speed alice 9; then exit 1; fi
test "$(grep -c 'State.Running.* mtproxymax$' "$calls")" = 2
if foreign=mtproxymax cli_main restart; then exit 1; fi
if foreign=mtproxymax secret_speed alice 9; then exit 1; fi
if foreign=mtproxymax cli_main stop; then exit 1; fi
if grep -Eq '^(stop|update|rm|rename|kill|run) ' "$calls"; then exit 1; fi
test "$before" = "$(cksum "$IP_RATES_FILE" "$CONFIG_DIR/config.toml")"
echo '  PASS unknown state and foreign primary abort before modifying the proxy'

mv "$CONFIG_DIR/config.toml" "$INSTALL_DIR/saved.toml"
: > "$calls"
if secret_speed alice 9; then exit 1; fi
if reload_proxy_config; then exit 1; fi
test ! -e "$CONFIG_DIR/config.toml"
if grep -Eq '^(stop|rename|kill|run) ' "$calls"; then exit 1; fi
mv "$INSTALL_DIR/saved.toml" "$CONFIG_DIR/config.toml"
test "$before" = "$(cksum "$IP_RATES_FILE" "$CONFIG_DIR/config.toml")"
echo '  PASS missing original config cannot be hot-reloaded or truncated'

profile_save mismatch
echo 'ghost|5' >> "$PROFILES_DIR/mismatch/secret_ip_limits.conf"
if profile_load mismatch; then exit 1; fi
(
    create_backup() { return 1; }
    touch "$PROFILES_DIR/mismatch/settings.conf" "$PROFILES_DIR/mismatch/backup_meta.txt"
    tar czf "$INSTALL_DIR/mismatch.tar.gz" -C "$PROFILES_DIR/mismatch" \
        settings.conf secrets.conf secret_ip_limits.conf backup_meta.txt
    if restore_backup "$INSTALL_DIR/mismatch.tar.gz" <<< y > "$INSTALL_DIR/restore.log" 2>&1; then exit 1; fi
    grep -q '不存在的密钥' "$INSTALL_DIR/restore.log"
    test ! -f "$SETTINGS_FILE"
    create_backup() { :; }
    # BusyBox applies the last -C to every entry. Keep the invalid sidecar
    # from the mismatch fixture out of both valid archives.
    fixture="$INSTALL_DIR/valid-fixture"
    mkdir "$fixture"
    cp "$SECRETS_FILE" "$IP_RATES_FILE" "$PROFILES_DIR/mismatch/settings.conf" \
        "$PROFILES_DIR/mismatch/backup_meta.txt" "$fixture/"
    tar czf "$INSTALL_DIR/valid.tar.gz" -C "$fixture" secrets.conf secret_ip_limits.conf \
        ./settings.conf ./backup_meta.txt
    tar czf "$INSTALL_DIR/legacy.tar.gz" -C "$fixture" ./secrets.conf ./settings.conf
    restore_backup "$INSTALL_DIR/legacy.tar.gz" <<< y >/dev/null
    test ! -e "$IP_RATES_FILE"
    restore_backup "$INSTALL_DIR/valid.tar.gz" <<< y >/dev/null
    grep -qx 'alice|5' "$IP_RATES_FILE"
    rm -f "$SETTINGS_FILE"
)
echo '  PASS full backup validates labels and accepts optional metadata and legacy archives'
test "$before" = "$(cksum "$IP_RATES_FILE" "$CONFIG_DIR/config.toml")"
echo 'ghost|5' >> "$IP_RATES_FILE"
secret_speed ghost 0
test "$(cat "$IP_RATES_FILE")" = 'alice|5'
echo 'ghost|5' >> "$IP_RATES_FILE"
cli_main secret add ghost 44444444444444444444444444444444 >/dev/null
test "$(cat "$IP_RATES_FILE")" = 'alice|5'
if grep -q '^"ghost" = {' "$CONFIG_DIR/config.toml"; then exit 1; fi
cli_main secret remove ghost >/dev/null
echo '  PASS orphan rules rejected on restore, removable locally and never inherited'

old_receipt=$(ipqos_expected)
if reject=yes secret_speed alice 9; then exit 1; fi
test "$(ipqos_expected)" != "$old_receipt"
grep -Fxq 'mtpm_revision = "33333333333333333333333333333333"' "$CONFIG_DIR/config.toml"
secret_speed mtpm_revision 10
grep -qx 'mtpm_revision|10' "$IP_RATES_FILE"
echo '  PASS reserved-looking labels survive reload and rollback'

check_abort() {
    local before
    before=$(cksum "$SECRETS_FILE" "$IP_RATES_FILE" "$CONFIG_DIR/config.toml")
    : > "$calls"
    if bad_check=yes cli_main secret "$@" > "$INSTALL_DIR/output" 2>&1; then exit 1; fi
    grep -q '^run --rm' "$calls"
    test "$before" = "$(cksum "$SECRETS_FILE" "$IP_RATES_FILE" "$CONFIG_DIR/config.toml")"
    test "${SECRETS_LABELS[0]}" = alice
    test "${IP_RATES[alice]}" = 5
    if grep -Eq 'tg://proxy|批量操作完成' "$INSTALL_DIR/output"; then exit 1; fi
}
check_abort remove alice
check_abort remove-batch alice bob
check_abort add another 44444444444444444444444444444444
check_abort add-batch another third
# Also fail after the new config was written and the engine was signalled.
old_receipt=$(ipqos_expected)
if reject=removal cli_main secret remove-batch alice bob; then exit 1; fi
grep -q '^alice|' "$SECRETS_FILE"
grep -qx 'alice|5' "$IP_RATES_FILE"
grep -q '^alice = ' "$CONFIG_DIR/config.toml"
test "$(ipqos_expected)" != "$old_receipt"
test "$(ipqos_expected | tail -n+2)" = "$(tail -n+2 <<< "$old_receipt")"
: > "$calls"
cli_main secret add-batch --no-restart another third >/dev/null
test ! -s "$calls"
cli_main secret remove-batch another third >/dev/null
test "$(grep -c 'kill -s SIGHUP' "$calls")" = 1
echo '  PASS single and batch mutations roll back together and honor --no-restart'

if secret_add alias "${SECRETS_KEYS[0]^^}" true; then exit 1; fi
echo "alias|${SECRETS_KEYS[0]^^}|1|false|0|0|0|0||" > "$INSTALL_DIR/import"
secret_import "$INSTALL_DIR/import"
if grep -q '^alias|' "$SECRETS_FILE"; then exit 1; fi
cat "$INSTALL_DIR/import" >> "$SECRETS_FILE"
echo 'alias|20' >> "$IP_RATES_FILE"
load_secrets
secret_edit_note bob updated
grep -qx 'alice|5' "$IP_RATES_FILE"
grep -qx 'alias|20' "$IP_RATES_FILE"
secret_rename_prefix al my
grep -qx 'myice|5' "$IP_RATES_FILE"
grep -qx 'myias|20' "$IP_RATES_FILE"
secret_rename myice alice
grep -qx 'alice|5' "$IP_RATES_FILE"
echo '  PASS new duplicate keys rejected and legacy labels keep separate rates'

cli_main snapshot create saved
tar -tzf "$INSTALL_DIR/snapshots/saved.tar.gz" | grep -Fx secret_ip_limits.conf >/dev/null
secret_speed alice 20
secret_rename alice renamed
if bad_check=yes cli_main snapshot restore saved; then exit 1; fi
grep -qx 'renamed|20' "$IP_RATES_FILE"
SECRETS_LABELS=(); SECRETS_KEYS=(); SECRETS_ENABLED=(); SECRETS_REV=""
cli_main snapshot restore saved
grep -qx 'alice|5' "$IP_RATES_FILE"
grep -q '^alice = ' "$CONFIG_DIR/config.toml"
grep -Fq '"alice" = { up_bps = 5000000,' "$CONFIG_DIR/config.toml"
tar -czf "$INSTALL_DIR/snapshots/old.tar.gz" -C "$INSTALL_DIR" secrets.conf
cli_main snapshot restore old
test ! -s "$IP_RATES_FILE"
if grep -q user_ip_rate_limits "$CONFIG_DIR/config.toml"; then exit 1; fi
echo '  PASS current and legacy snapshots restore users and rates, failed restore rolls back'

cli_main snapshot restore saved
profile_save single
: > "$IP_RATES_FILE"
generate_telemt_config
printf '%s\n' '8443|9092|true|a' '8444|9094|true|b' > "$INSTANCES_FILE"
printf '%s\n' mtproxymax-8443 mtproxymax-8444 > "$live"
before=$(cksum "$INSTANCES_FILE" "$CONFIG_DIR/config.toml")
: > "$calls"
if bad_check=yes profile_load single; then exit 1; fi
if grep -q '^stop ' "$calls"; then exit 1; fi
if fail_stop=mtproxymax-8444 profile_load single; then exit 1; fi
grep -qx 'ready 8443 mtproxymax-8443' "$calls"
test "$(sort -u "$live" | wc -l)" = 2
if still_running=mtproxymax-8444 profile_load single; then exit 1; fi
test "$(wc -l < "$live")" = 2
if fail_launch=yes profile_load single; then exit 1; fi
test "$before" = "$(cksum "$INSTANCES_FILE" "$CONFIG_DIR/config.toml")"
test ! -s "$IP_RATES_FILE"
test "$(sort -u "$live" | wc -l)" = 2
# A managed container omitted from both lists must also be detected.
echo mtproxymax-8445 >> "$live"
profile_load single
test ! -s "$live"
test ! -s "$INSTANCES_FILE"
test "${#INSTANCE_PORTS[@]}" = 0
grep -qx 'alice|5' "$IP_RATES_FILE"
echo '  PASS running secondary instances reconciled and recovered on switch failure'


# No rules are installed yet. An ordinary restart must still reconcile orphans.
: > "$IP_RATES_FILE"
generate_telemt_config
echo mtproxymax-8443 > "$live"
if secret_speed alice 5; then exit 1; fi
cli_main restart
test ! -s "$live"
secret_speed alice 5
echo '  PASS restart clears an unregistered instance before the first rate is set'

# A full single-instance snapshot may have neither a rate nor an instance file.
secret_speed alice 0
mkdir -p "$SSL_DIR"
echo saved > "$SSL_DIR/version"
rm -f "$IP_RATES_FILE" "$INSTANCES_FILE"
profile_save plan
run_snapshot create no_limits
secret_speed alice 20
profile_save plan
echo current > "$SSL_DIR/version"
(
    cp() {
        if [ "$1" = -a ] && [[ "$2" == */ssl ]]; then return 1; fi
        command cp "$@"
    }
    : > "$calls"
    if run_snapshot restore no_limits; then exit 1; fi
    test ! -s "$calls"
)
test "$(cat "$IP_RATES_FILE")" = 'alice|20'
test "$(cat "$SSL_DIR/version")" = current
if bad_check=yes run_snapshot restore no_limits; then exit 1; fi
test "$(cat "$PROFILES_DIR/plan/secret_ip_limits.conf")" = 'alice|20'
test "$(cat "$SSL_DIR/version")" = current
test "$(cat "$IP_RATES_FILE")" = 'alice|20'
echo '  PASS directory copy and engine preflight failures preserve the entire snapshot state'

secret_speed alice 0
printf '%s\n' '8443|9092|true|a' '8444|9094|true|b' > "$INSTANCES_FILE"
printf '%s\n' mtproxymax-8443 mtproxymax-8444 > "$live"
profile_save multi
run_snapshot restore no_limits
test ! -s "$live"
test ! -s "$INSTANCES_FILE"
test ! -e "$PROFILES_DIR/plan/secret_ip_limits.conf"
test "$(cat "$SSL_DIR/version")" = saved
profile_load plan
test ! -s "$IP_RATES_FILE"
echo '  PASS complete tree replacement drops stale profile rates and missing instances'

# Switch to two secondary instances. If the second fails, retire neither the
# original primary nor its old policy. Discard any first candidate already up.
printf '%s\n' '8443|9092|true|a' '8444|9094|true|b' > "$INSTANCES_FILE"
profile_save multi
rm "$INSTANCES_FILE"
secret_speed alice 5
before=$(cksum "$CONFIG_DIR/config.toml" "$IP_RATES_FILE" "$INSTALL_DIR/.telemt_version")
: > "$calls"
if fail_run=mtproxymax-8444 profile_load multi; then exit 1; fi
test "$before" = "$(cksum "$CONFIG_DIR/config.toml" "$IP_RATES_FILE" "$INSTALL_DIR/.telemt_version")"
grep -qx 'start mtproxymax' "$calls"
test ! -s "$INSTANCES_FILE"
test ! -s "$live"
if fail_ready=mtproxymax-8444 profile_load multi; then exit 1; fi
test "$before" = "$(cksum "$CONFIG_DIR/config.toml" "$IP_RATES_FILE" "$INSTALL_DIR/.telemt_version")"
test ! -s "$live"
for failure in fail_rm ignore_rm; do
    : > "$calls"
    (
        printf -v "$failure" '%s' cid-mtproxymax-8443
        if fail_run=mtproxymax-8444 profile_load multi > "$INSTALL_DIR/out" 2>&1; then exit 1; fi
        grep -q '恢复失败，已保留备份' "$INSTALL_DIR/out"
        grep -qx 'stop --timeout 10 cid-mtproxymax-8443' "$calls"
        test ! -s "$live"
        test ! -s "$INSTANCES_FILE"
        test "$before" = "$(cksum "$CONFIG_DIR/config.toml" "$IP_RATES_FILE" "$INSTALL_DIR/.telemt_version")"
    )
done
test "$(find "$INSTALL_DIR" -path '*/.ipqos.*/mtproxymax-8443.cid' | wc -l)" = 2
# Keep the retained backups separate from later clean-rollback assertions.
mkdir "$INSTALL_DIR/recovery"
mv "$INSTALL_DIR"/.ipqos.* "$INSTALL_DIR/recovery/"
echo '  PASS failed or ineffective candidate removal stops the exact ID and retains recovery files'

profile_load multi
test "$(wc -l < "$live")" = 2
echo '  PASS a failed launch or readiness check rolls back the primary and all new instances'

# Exercise replacement of existing containers, including name and port recovery.
before=$(cksum "$CONFIG_DIR"/config*.toml)
: > "$calls"
if fail_run=mtproxymax-8444 cli_main restart; then exit 1; fi
test "$before" = "$(cksum "$CONFIG_DIR"/config*.toml)"
for p in 8443 8444; do
    grep -Eq "^rename mtproxymax-$p-rollback-[0-9]+ mtproxymax-$p$" "$calls"
    grep -qx "start mtproxymax-$p" "$calls"
done
test "$(sort -u "$live" | wc -l)" = 2
echo '  PASS old secondary names, configs and running state restored after cold failure'

for reject_container in mtproxymax mtproxymax-8444; do
    : > "$calls"
    old_receipt=$(ipqos_expected)
    if reject=removal cli_main secret remove alice; then exit 1; fi
    grep -q '^alice|' "$SECRETS_FILE"
    for cfg in "$CONFIG_DIR"/config*.toml; do grep -q '^alice = ' "$cfg"; done
    for cname in mtproxymax mtproxymax-8443 mtproxymax-8444; do
        grep -qx "kill -s SIGHUP $cname" "$calls"
    done
    test "$(ipqos_expected)" != "$old_receipt"
    if compgen -G "$INSTALL_DIR/.ipqos.*" >/dev/null; then exit 1; fi
done
cli_main secret remove alice
if grep -q '^alice = ' "$CONFIG_DIR"/config*.toml; then exit 1; fi
echo '  PASS primary and secondary reload receipts verified independently on apply and rollback'

before=$(cksum "$INSTANCES_FILE" "$CONFIG_DIR/config.toml")
primary_before=$(cksum "$CONFIG_DIR/config.toml")
rows_before=$(grep -E '^[0-9]' "$INSTANCES_FILE")
if fail_run=mtproxymax-8445 cli_main instance add 8445 third; then exit 1; fi
test "$before" = "$(cksum "$INSTANCES_FILE" "$CONFIG_DIR/config.toml")"
test ! -e "$CONFIG_DIR/config-8445.toml"
rm -f "$INSTALL_DIR/failed-once"
if fail_ready=mtproxymax-8445 cli_main instance add 8445 third; then exit 1; fi
test "$before" = "$(cksum "$INSTANCES_FILE" "$CONFIG_DIR/config.toml")"
test ! -e "$CONFIG_DIR/config-8445.toml"
cli_main instance add 8445 third
grep -qx 'mtproxymax-8445' "$live"
grep -q '^8445|' "$INSTANCES_FILE"
saved=$(cksum "$INSTANCES_FILE" "$CONFIG_DIR/config-8445.toml")
: > "$calls"
(
    save_instances() { return 1; }
    if cli_main instance remove 8445; then exit 1; fi
)
if grep -Eq '^(stop|rm) ' "$calls"; then exit 1; fi
test "$saved" = "$(cksum "$INSTANCES_FILE" "$CONFIG_DIR/config-8445.toml")"
if fail_rm=mtproxymax-8445 cli_main instance remove 8445; then exit 1; fi
grep -qx 'start mtproxymax-8445' "$calls"
grep -qx 'mtproxymax-8445' "$live"
test "$saved" = "$(cksum "$INSTANCES_FILE" "$CONFIG_DIR/config-8445.toml")"
echo '  PASS list write and container removal failures preserve the instance and its config'
cli_main instance remove 8445
test "$primary_before" = "$(cksum "$CONFIG_DIR/config.toml")"
test "$rows_before" = "$(grep -E '^[0-9]' "$INSTANCES_FILE")"
test "$(wc -l < "$live")" = 2
echo '  PASS standalone add commits only after successful startup and readiness'

: > "$calls"
if foreign=mtproxymax-8443 cli_main restart; then exit 1; fi
if foreign=mtproxymax-8443 cli_main instance remove 8443; then exit 1; fi
if grep -Eq '^(stop|rm|rename) .*mtproxymax-8443' "$calls"; then exit 1; fi
grep -qx 'mtproxymax-8443' "$live"
grep -q '^8443|' "$INSTANCES_FILE"
echo '  PASS names alone cannot authorize replacement or removal of foreign containers'

: > "$calls"
if foreign=mtproxymax-8444 _stop_all_instances; then exit 1; fi
if grep -q '^stop ' "$calls"; then exit 1; fi
if fail_stop=mtproxymax-8443 _stop_all_instances; then exit 1; fi
if still_running=mtproxymax-8443 _stop_all_instances; then exit 1; fi
test "$(wc -l < "$live")" = 2
_stop_all_instances
test ! -s "$live"
echo '  PASS stop validates all mounts and confirms each secondary actually stopped'

(
    mkdir -p "$STATS_DIR"
    touch "$STATS_DIR/.restore_pending"
    flush_traffic_to_disk() { touch "$INSTALL_DIR/old-counters"; }
    if fail_launch=yes cli_main restart; then exit 1; fi
    test -e "$STATS_DIR/.restore_pending"
    cli_main restart
    test ! -e "$STATS_DIR/.restore_pending"
    test ! -e "$INSTALL_DIR/old-counters"
)
echo '  PASS failed restart keeps recovery pending until a verified replacement'
