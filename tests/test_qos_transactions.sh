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
is_proxy_running() { return 0; }
_launch_proxy_container() { [ "${fail_launch:-}" != yes ]; }
engine_wait_ready() { echo "ready $*" >> "$calls"; }
calls="$INSTALL_DIR/calls"
live="$INSTALL_DIR/secondaries"
: > "$live"
docker() {
    echo "$*" >> "$calls"
    case "$1" in
        info|image|kill|rename|rm) return 0 ;;
        ps) cat "$live" ;;
        inspect)
            case "$3" in
                *Mounts*) echo "$CONFIG_DIR" ;;
                *Running*) if grep -Fxq "$4" "$live"; then echo true; else echo false; fi ;;
                *) echo "$DOCKER_IMAGE_BASE:$(engine_target_version)" ;;
            esac ;;
        run)
            [ "$2" = --rm ] && [ "${bad_check:-}" != yes ] || return 1
            echo mtpm-ipqos2 ;;
        exec)
            if [ "${reject:-}" = removal ] && ! grep -q '^alice = ' "$CONFIG_DIR/config.toml"; then
                echo "$old_receipt"
            elif [ "${reject:-}" = yes ] && grep -q 'up_bps = 9000000,' "$CONFIG_DIR/config.toml"; then
                echo "$old_receipt"
            else
                ipqos_expected
            fi ;;
        stop)
            [ "$4" != "$CONTAINER_NAME" ] || return 0
            [ "${fail_stop:-}" != "$4" ] || return 1
            if [ "${still_running:-}" != "$4" ]; then sed -i "/^$4$/d" "$live"; fi ;;
        start)
            if [ "$2" != "$CONTAINER_NAME" ]; then echo "$2" >> "$live"; fi ;;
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
