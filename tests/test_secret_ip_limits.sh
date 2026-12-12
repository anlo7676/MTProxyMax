#!/bin/bash
# Exercise the manager and its transaction boundaries without touching a real daemon.
set -eo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
export INSTALL_DIR
INSTALL_DIR=$(mktemp -d)
trap 'rm -rf "$INSTALL_DIR"' EXIT
MTPROXYMAX_SOURCE_ONLY=true source "$repo/mtproxymax.sh"
set -eo pipefail
trap 'rm -rf "$INSTALL_DIR"' EXIT
check_root() { :; }
sleep() { :; }
flush_traffic_to_disk() { :; }
is_proxy_running() { return 0; }
speed_limit_apply() { echo "HTB" >> "$INSTALL_DIR/calls"; }
docker() {
    echo "$*" >> "$INSTALL_DIR/calls"
    case "$1" in
        info|image|stop|rename|start|rm|kill|ps) return 0 ;;
        inspect)
            case "$3" in
                *Mounts*) echo "$CONFIG_DIR" ;;
                *Running*) echo false ;;
                *) echo "$active" ;;
            esac ;;
        run)
            [ "${preflight:-ok}" = ok ] || return 1
            [ "$2" = --rm ] && [ "$3" = --network ] && [ "$4" = none ] || return 1
            if [ -n "${TELEMT_TEST_BINARY:-}" ]; then
                "$TELEMT_TEST_BINARY" --mtpm-check "${6%:/etc/telemt:ro}/config.toml"
            else
                echo mtpm-ipqos2
            fi ;;
        exec)
            if [ "$3" = sh ]; then
                echo 'lrwxrwxrwx 1 root root 0 Dec 1 00:00 7 -> socket:[12345]'
                echo "1: 00000000:01BB 00000000:0000 0A 0:0 0:0 0 0 0 ${inode:-12345}"
            elif [ -n "${reject:-}" ] && grep -Fq "$reject" "$CONFIG_DIR/config.toml"; then
                echo "$old"
            else
                ipqos_expected
            fi ;;
        build)
            grep -Fq 'RUN git apply --check /tmp/ipqos.patch && git apply /tmp/ipqos.patch' "${!#}/Dockerfile" || return 1
            grep -Fxq 'ENV MTPM_IPQOS=1' "${!#}/Dockerfile" || return 1
            cmp "${!#}/ipqos.patch" "$repo/patches/telemt-user-ip-limit.patch" ;;
        tag) return 0 ;;
        *) echo "unexpected docker $*" >> "$INSTALL_DIR/error"; return 1 ;;
    esac
}

cat > "$SECRETS_FILE" <<'EOF'
alice|0123456789abcdef0123456789abcdef|1|true|0|0|0|0||
bob|0123456789abcdef0123456789abcde1|2|true|0|0|0|0||
EOF
load_secrets
generate_telemt_config
if grep -q user_ip_rate_limits "$CONFIG_DIR/config.toml"; then exit 1; fi
active="$DOCKER_IMAGE_BASE:$TELEMT_MIN_VERSION-$TELEMT_COMMIT"
echo "${active#*:}" > "$INSTALL_DIR/.telemt_version"
orig=$(cksum < "$CONFIG_DIR/config.toml")
engine_listening 443
if inode=98765 engine_listening 443 || engine_listening 444; then exit 1; fi
_proxy_started() { :; }
_engine_config_in_sync() { return 0; }
_launch_proxy_container() { return 1; }
if preflight=bad restart_proxy_container; then exit 1; fi
if grep -q '^stop ' "$INSTALL_DIR/calls"; then exit 1; fi
test "$orig" = "$(cksum < "$CONFIG_DIR/config.toml")"
if secret_speed alice 5; then exit 1; fi
test "$orig" = "$(cksum < "$CONFIG_DIR/config.toml")"
test ! -s "$IP_RATES_FILE"
test "$(get_docker_image)" = "$active"
grep -qx 'start mtproxymax' "$INSTALL_DIR/calls"

_launch_proxy_container() { :; }
# A container that starts without owning the socket must be replaced by the old one.
(
    engine_wait_ready() { [ "$1" = 443 ]; }
    PROXY_PORT=9443
    if secret_speed alice 5; then exit 1; fi
    test "$(grep -c '^start mtproxymax$' "$INSTALL_DIR/calls")" = 2
    test "$orig" = "$(cksum < "$CONFIG_DIR/config.toml")"
    test ! -s "$IP_RATES_FILE"
    test "$(get_docker_image)" = "$active"
)
secret_speed alice 5
active="$active-ipqos2"
test "$(get_docker_image)" = "$active"
test "$(stat -c %a "$IP_RATES_FILE")" = 600
secret_speed bob 20
grep -Fxq '"alice" = { up_bps = 5000000, down_bps = 5000000 }' "$CONFIG_DIR/config.toml"
grep -Fxq '"bob" = { up_bps = 20000000, down_bps = 20000000 }' "$CONFIG_DIR/config.toml"
test "$(grep -c '^stop ' "$INSTALL_DIR/calls")" = 3
cli_main secret speed alice | grep -q '5 Mbps'
test "$(grep -c 'kill -s SIGHUP' "$INSTALL_DIR/calls")" = 1
old=$(ipqos_expected)
reject="up_bps = 7000000"
if secret_speed alice 7; then exit 1; fi
unset reject
test "$(ipqos_expected)" != "$old"
target=$(engine_target_version)
engine_current "$target" "$target"
for wrong in "${target%-ipqos2}" "${target%2}1" "${TELEMT_MIN_VERSION}-abcdef0-ipqos2"; do
    if engine_current "$wrong" "$target"; then exit 1; fi
    if active="$DOCKER_IMAGE_BASE:$wrong" engine_current "$target" "$target"; then exit 1; fi
done
# Failed image acquisition must leave both marker and service untouched.
(
    build_telemt_image() { echo "$target" > "$IPQOS_MARKER"; return 1; }
    stops=$(grep -c '^stop ' "$INSTALL_DIR/calls")
    if engine_upgrade true; then exit 1; fi
    test "$stops" = "$(grep -c '^stop ' "$INSTALL_DIR/calls")"
    test "$(get_docker_image)" = "$active"
)
echo '  PASS image version, preflight, listener ownership and rollback'
# Same rate table, new credential. Only a fresh receipt can confirm rollback.
(
    old=$(ipqos_expected)
    reject=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    generate_secret() { echo "$reject"; }
    before=$(cksum < "$SECRETS_FILE")
    if secret_rotate alice; then exit 1; fi
    test "$before" = "$(cksum < "$SECRETS_FILE")"
    test "${SECRETS_KEYS[0]}" != "$reject"
    if grep -Fq "$reject" "$CONFIG_DIR/config.toml"; then exit 1; fi
    test "$(ipqos_expected)" != "$old"
    test "$(ipqos_expected | tail -n+2)" = "$(tail -n+2 <<< "$old")"
)
grep -qx 'alice|5' "$IP_RATES_FILE"
grep -q 'up_bps = 5000000,' "$CONFIG_DIR/config.toml"
echo '  PASS stale receipts rejected after rate change and key rotation'
for rate in -1 01 10001 0.5 5mbps ''; do
    if secret_speed alice "$rate"; then exit 1; fi
done
if secret_speed unknown 1; then exit 1; fi
if instance_add 8443; then exit 1; fi
echo '8443|9092|true|other' > "$INSTANCES_FILE"
if secret_speed alice 1; then exit 1; fi
calls=$(wc -l < "$INSTALL_DIR/calls")
secret_speed bob 0
test "$(wc -l < "$INSTALL_DIR/calls")" = "$calls"
test "$(cat "$IP_RATES_FILE")" = 'alice|5'
secret_speed alice 0
test ! -s "$IP_RATES_FILE"
test "$(wc -l < "$INSTALL_DIR/calls")" = "$calls"
: > "$INSTANCES_FILE"
secret_speed alice 5
echo '  PASS conflicting rules removable without Docker'
secret_speed bob 20
secret_speed bob 0
if grep -q '"bob" = {' "$CONFIG_DIR/config.toml"; then exit 1; fi
reload_proxy_config() { generate_telemt_config; }
secret_rename alice alpha
secret_rename_prefix alp bet
grep -qx 'betha|5' "$IP_RATES_FILE"
SECRETS_KEYS[0]=aaaaaaaabbbbbbbbccccccccdddddddd
save_secrets
grep -qx 'betha|5' "$IP_RATES_FILE"
SECRETS_ENABLED[0]=false
save_secrets
generate_telemt_config
if grep -q user_ip_rate_limits "$CONFIG_DIR/config.toml"; then exit 1; fi
SECRETS_ENABLED[0]=true
save_secrets
( IP_RATES[betha]=8; ipqos_locked ipqos_write )
(
    save_secrets() { return 1; }
    if secret_archive betha; then exit 1; fi
    test ! -s "$INSTALL_DIR/secrets_archive.conf"
    grep -qx 'betha|8' "$IP_RATES_FILE"
)
secret_archive betha
grep -q '|8$' "$INSTALL_DIR/secrets_archive.conf"
test ! -s "$IP_RATES_FILE"
secret_unarchive betha
grep -qx 'betha|8' "$IP_RATES_FILE"
( IP_RATES[betha]=5; ipqos_locked ipqos_write )
get_public_ip() { echo 127.0.0.1; }
generate_secret() { echo 11111111222222223333333344444444; }
audit_log() { :; }
secret_clone betha cloned >/dev/null
grep -qx 'cloned|5' "$IP_RATES_FILE"
secret_remove cloned true true >/dev/null
test "$(cat "$IP_RATES_FILE")" = 'betha|5'
secret_add cloned 11111111222222223333333344444444 true >/dev/null
test "$(cat "$IP_RATES_FILE")" = 'betha|5'
(
    if grep -q '^HTB$' "$INSTALL_DIR/calls"; then exit 1; fi
    profile_save old
    rm "$PROFILES_DIR/old/secret_ip_limits.conf"
    if preflight=bad profile_load old; then exit 1; fi
    test "$(cat "$IP_RATES_FILE")" = 'betha|5'
    profile_load old
    test ! -s "$IP_RATES_FILE"
    if grep -q user_ip_rate_limits "$CONFIG_DIR/config.toml"; then exit 1; fi
    touch "$PROFILES_DIR/old/secret_ip_limits.conf"
    profile_save old
    test ! -e "$PROFILES_DIR/old/secret_ip_limits.conf"
)
echo '  PASS clone, archive, restore and legacy profiles'
echo 'betha|5' > "$IP_RATES_FILE"
secret_speed betha 0
test ! -s "$IP_RATES_FILE"
if grep -q user_ip_rate_limits "$CONFIG_DIR/config.toml"; then exit 1; fi
# Older archives and stopped services exercise the same staged configuration.
(
    secret_speed betha 5
    export BACKUP_DIR="$INSTALL_DIR/backups"
    archive="$INSTALL_DIR/legacy.tar.gz"
    tar czf "$archive" -C "$INSTALL_DIR" secrets.conf
    before=$(cksum < "$IP_RATES_FILE")
    if preflight=bad migrate_import "$archive"; then exit 1; fi
    test "$before" = "$(cksum < "$IP_RATES_FILE")"
    migrate_import "$archive"
    test ! -s "$IP_RATES_FILE"
    if grep -q 'user_ip_rate_limits' "$CONFIG_DIR/config.toml"; then exit 1; fi
    echo '  PASS legacy migration, failure recovery'
)
(
    is_proxy_running() { return 1; }
    : > "$INSTALL_DIR/calls"
    secret_speed betha 50
    grep -qx 'betha|50' "$IP_RATES_FILE"
    if grep -E '^(start|stop|rename|kill) ' "$INSTALL_DIR/calls"; then exit 1; fi
    echo '  PASS offline staging'
)
(
    active="${active%2}1"
    echo "${active#*:}" > "$INSTALL_DIR/.telemt_version"
    : > "$INSTALL_DIR/calls"
    secret_speed betha 15
    grep -qx 'stop --timeout 10 mtproxymax' "$INSTALL_DIR/calls"
    test "$(get_telemt_version)" = "$target"
    grep -qx 'betha|15' "$IP_RATES_FILE"
    echo '  PASS ipqos1 to ipqos2'
)
if compgen -G "$INSTALL_DIR/.ipqos.*" >/dev/null; then exit 1; fi
IPQOS_BUILD=true build_telemt_image source
if [ -s "$INSTALL_DIR/error" ]; then cat "$INSTALL_DIR/error"; exit 1; fi
echo '  PASS per-secret IP limits, rendering, rollback, lifecycle and image build'
