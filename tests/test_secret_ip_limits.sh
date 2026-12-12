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
speed_limit_apply() { echo "unexpected HTB change" >> "$INSTALL_DIR/error"; }
docker() {
    echo "$*" >> "$INSTALL_DIR/calls"
    case "$1" in
        info|image|stop|rename|start|rm|kill) return 0 ;;
        inspect) echo "$active" ;;
        run)
            [ "$2" = --rm ] && [ "$3" = --network ] && [ "$4" = none ] || return 1
            if [ -n "${TELEMT_TEST_BINARY:-}" ]; then
                "$TELEMT_TEST_BINARY" --mtpm-check "${6%:/etc/telemt:ro}/config.toml"
            else
                echo mtpm-ipqos1
            fi ;;
        exec)
            if [ "${reject:-0}" = 1 ]; then echo "$old"; else ipqos_expected; fi ;;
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
run_proxy_container() { return 1; }
if secret_speed alice 5; then exit 1; fi
test "$orig" = "$(cksum < "$CONFIG_DIR/config.toml")"
test ! -s "$IP_RATES_FILE"
test "$(get_docker_image)" = "$active"
grep -qx 'start mtproxymax' "$INSTALL_DIR/calls"

run_proxy_container() { :; }
secret_speed alice 5
active="$active-ipqos1"
test "$(get_docker_image)" = "$active"
test "$(stat -c %a "$IP_RATES_FILE")" = 600
secret_speed bob 20
grep -Fxq '"alice" = { up_bps = 5000000, down_bps = 5000000 }' "$CONFIG_DIR/config.toml"
grep -Fxq '"bob" = { up_bps = 20000000, down_bps = 20000000 }' "$CONFIG_DIR/config.toml"
test "$(grep -c '^stop ' "$INSTALL_DIR/calls")" = 2
cli_main secret speed alice | grep -q '5 Mbps'
test "$(grep -c 'kill -s SIGHUP' "$INSTALL_DIR/calls")" = 1
old=$(ipqos_expected)
reject=1
if secret_speed alice 7; then exit 1; fi
reject=0
grep -qx 'alice|5' "$IP_RATES_FILE"
grep -q 'up_bps = 5000000,' "$CONFIG_DIR/config.toml"
for rate in -1 01 10001 0.5 5mbps ''; do
    if secret_speed alice "$rate"; then exit 1; fi
done
if secret_speed unknown 1; then exit 1; fi
if instance_add 8443; then exit 1; fi
echo '8443|9092|true|other' > "$INSTANCES_FILE"
if secret_speed alice 1; then exit 1; fi
: > "$INSTANCES_FILE"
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
secret_archive betha
test ! -s "$IP_RATES_FILE"
secret_unarchive betha
grep -qx 'betha|5' "$IP_RATES_FILE"
get_public_ip() { echo 127.0.0.1; }
generate_secret() { echo 11111111222222223333333344444444; }
audit_log() { :; }
secret_clone betha cloned >/dev/null
grep -qx 'cloned|5' "$IP_RATES_FILE"
secret_remove cloned true true >/dev/null
test "$(cat "$IP_RATES_FILE")" = 'betha|5'
secret_add cloned 11111111222222223333333344444444 true >/dev/null
test "$(cat "$IP_RATES_FILE")" = 'betha|5'
secret_speed betha 0
test ! -s "$IP_RATES_FILE"
if grep -q user_ip_rate_limits "$CONFIG_DIR/config.toml"; then exit 1; fi
if compgen -G "$INSTALL_DIR/.ipqos.*" >/dev/null; then exit 1; fi
IPQOS_BUILD=true build_telemt_image source
test ! -s "$INSTALL_DIR/error"
echo 'PASS: per-secret IP limits, rendering, rollback, lifecycle and image build'
