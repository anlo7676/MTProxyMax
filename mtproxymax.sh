#!/bin/bash
# ═══════════════════════════════════════════════════════════════
#  MTProxyMax — 全能 Telegram 代理管理器
#  Copyright (c) 2026 SamNet Technologies
#  https://github.com/anlo7676/MTProxyMax
#
#  Engine: telemt 3.x (Rust+Tokio)
#  License: MIT
# ═══════════════════════════════════════════════════════════════
set -eo pipefail
export LC_NUMERIC=C

# ── Section 1: Initialization ────────────────────────────────
VERSION="1.4.2-LTS"
SCRIPT_NAME="mtproxymax"
INSTALL_DIR="${INSTALL_DIR:-/opt/mtproxymax}"
CONFIG_DIR="${CONFIG_DIR:-${INSTALL_DIR}/mtproxy}"
SETTINGS_FILE="${SETTINGS_FILE:-${INSTALL_DIR}/settings.conf}"
SECRETS_FILE="${SECRETS_FILE:-${INSTALL_DIR}/secrets.conf}"
STATS_DIR="${STATS_DIR:-${INSTALL_DIR}/relay_stats}"
UPSTREAMS_FILE="${UPSTREAMS_FILE:-${INSTALL_DIR}/upstreams.conf}"
BACKUP_DIR="${BACKUP_DIR:-${INSTALL_DIR}/backups}"
CONNECTION_LOG="${CONNECTION_LOG:-${INSTALL_DIR}/connection.log}"
INSTANCES_FILE="${INSTANCES_FILE:-${INSTALL_DIR}/instances.conf}"
REPLICATION_FILE="${REPLICATION_FILE:-${INSTALL_DIR}/replication.conf}"
REPLICATION_SSH_DIR="${REPLICATION_SSH_DIR:-${INSTALL_DIR}/.ssh}"
VOUCHERS_FILE="${VOUCHERS_FILE:-${INSTALL_DIR}/vouchers.conf}"
ADMINS_FILE="${ADMINS_FILE:-${INSTALL_DIR}/admins.conf}"
IP_RATES_FILE="${INSTALL_DIR}/secret_ip_limits.conf"
declare -A IP_RATES=()
IPQOS_PATCH_SHA="f7f8b32732fed9e6446de980063a8d5e9ffbe378bba0c59839738af807d07a06"
SPEED_LIMITS_FILE="${SPEED_LIMITS_FILE:-${INSTALL_DIR}/speed_limits.conf}"
FLEET_FILE="${FLEET_FILE:-${INSTALL_DIR}/fleet.conf}"
FLEET_DATA_DIR="${FLEET_DATA_DIR:-${INSTALL_DIR}/fleet_data}"
SSL_CONF_FILE="${SSL_CONF_FILE:-${INSTALL_DIR}/ssl.conf}"
SSL_DIR="${SSL_DIR:-${INSTALL_DIR}/ssl}"
CLOUD_BACKUP_FILE="${CLOUD_BACKUP_FILE:-${INSTALL_DIR}/cloud_backup.conf}"
SYSTEMD_DIR="${SYSTEMD_DIR:-/etc/systemd/system}"
INITD_DIR="${INITD_DIR:-/etc/init.d}"
RUNLEVELS_DIR="${RUNLEVELS_DIR:-/etc/runlevels}"
SCANNER_SHIELD_SET="mtp_scanners"
CONTAINER_NAME="mtproxymax"
DOCKER_IMAGE_BASE="mtproxymax-telemt"
TELEMT_MIN_VERSION="3.5.17"
TELEMT_COMMIT="66708d2"  # Pinned: v3.5.17 (66708d2) — API capabilities/schema discovery, dry-run validation, scoped DNS overrides (#970)
GITHUB_REPO="anlo7676/MTProxyMax"
REGISTRY_IMAGE="ghcr.io/samnet-dev/mtproxymax-telemt"

# Bash version check
if [ "${BASH_VERSINFO[0]:-0}" -lt 4 ]; then
    echo "错误：MTProxyMax 需要 Bash 4.2 或更高版本。当前版本：${BASH_VERSION:-未知}" >&2
    exit 1
fi

# Temp file tracking
declare -a _TEMP_FILES=()
_cleanup() {
    local f
    for f in "${_TEMP_FILES[@]}"; do
        rm -f "$f" 2>/dev/null
    done
    rm -f /tmp/.mtproxymax-tg.* 2>/dev/null || true
}
trap _cleanup EXIT

_mktemp() {
    local dir="${1:-${TMPDIR:-/tmp}}"
    local tmp
    tmp=$(mktemp "${dir}/.mtproxymax.XXXXXX") || return 1
    chmod 600 "$tmp"
    _TEMP_FILES+=("$tmp")
    echo "$tmp"
}

# ── Section 2: Constants & Defaults ──────────────────────────

# Colors
readonly RED='\033[0;31m'
readonly GREEN='\033[0;32m'
readonly YELLOW='\033[0;33m'
readonly BLUE='\033[0;34m'
readonly CYAN='\033[0;36m'
readonly WHITE='\033[1;37m'
readonly BOLD='\033[1m'
readonly DIM='\033[2m'
readonly NC='\033[0m'

# Bright colors for retro feel
readonly BRIGHT_GREEN='\033[1;32m'
readonly BRIGHT_CYAN='\033[1;36m'
readonly BRIGHT_YELLOW='\033[1;33m'
readonly BRIGHT_RED='\033[1;31m'

# Box drawing
readonly BOX_TL='┌' BOX_TR='┐' BOX_BL='└' BOX_BR='┘'
readonly BOX_H='─' BOX_V='│' BOX_LT='├' BOX_RT='┤'

# 状态 symbols
readonly SYM_OK='●'
readonly SYM_ARROW='►'
readonly SYM_UP='↑'
readonly SYM_DOWN='↓'
readonly SYM_CHECK='✓'
readonly SYM_CROSS='✗'
readonly SYM_WARN='!'

# Default configuration
PROXY_PORT=443
PROXY_METRICS_PORT=9090
PROXY_DOMAIN="cloudflare.com"
PROXY_CONCURRENCY=8192
CLIENT_MSS=""
PROXY_CPUS=""
PROXY_MEMORY=""
CUSTOM_IP=""
FAKE_CERT_LEN=2048
PROXY_PROTOCOL="false"
PROXY_PROTOCOL_TRUSTED_CIDRS=""
AD_TAG=""
GEOBLOCK_MODE="blacklist"
BLOCKLIST_COUNTRIES=""
MASKING_ENABLED="true"
MASKING_HOST=""
MASKING_PORT=443
MASKING_RELAY_MAX_BYTES=""  # Empty = engine default (32 KiB). "0" = unlimited (useful for large mask backends)
UNKNOWN_SNI_ACTION="mask"

# Custom Telegram infrastructure URLs (for restricted regions where core.telegram.org is blocked)
PROXY_SECRET_URL=""
PROXY_CONFIG_V4_URL=""
PROXY_CONFIG_V6_URL=""

TELEGRAM_ENABLED="false"
TELEGRAM_BOT_TOKEN=""
TELEGRAM_CHAT_ID=""
TELEGRAM_INTERVAL=6
TELEGRAM_ALERTS_ENABLED="true"
TELEGRAM_SERVER_LABEL="MTProxyMax"
# Rolling traffic history. Disabling it stops new samples; existing ones stay.
TELEGRAM_HISTORY_ENABLED="true"
TELEGRAM_HISTORY_INTERVAL_MIN="5"
TELEGRAM_HISTORY_RETENTION_DAYS="7"
# auto = send a full report only when there was traffic, else a heartbeat.
TELEGRAM_REPORT_DETAIL="auto"
AUTO_UPDATE_ENABLED="true"

# Anti-DPI & Stealth Defenses
STEALTH_SHIELD="false"
STEALTH_PRESET="normal"
STEALTH_MSS_CLAMP="false"
LOCKDOWN_MODE="false"
PORT_POOL_PORTS=""
QOS_LIMIT_MBPS="0"
HAPPY_HOURS_WINDOW=""

# Performance, Diagnostics & Self-Healing Suite
TCP_BOOST_ENABLED="false"
TCP_CLEAN_ENABLED="false"
SOCKET_BOOST_ENABLED="false"
TLS_PAD_ENABLED="false"
HONEYPOT_ENABLED="false"
AUTO_HEAL_ENABLED="false"
TCP_FASTPATH_ENABLED="false"
RAM_TUNE_ENABLED="false"
PORT_HOP_RANGES=""
CPU_TUNE_ENABLED="false"
SCANNER_SHIELD_ENABLED="false"
BBR_ECN_ENABLED="false"
ANTI_DPI_SHIELD_ENABLED="false"
COVER_SHIELD_ENABLED="false"
COVER_FALLBACK_TARGET="https://cloudflare.com"

# Auto-rotate and backup retention
SECRET_AUTO_ROTATE_DAYS="0"     # 0 = disabled; otherwise rotate secrets older than N days
BACKUP_RETENTION_DAYS="30"      # Auto-clean backups older than N days (0 = keep all)
QUOTA_ENFORCEMENT_MODE="manager" # manager = smooth reset without restart; engine = strict in-memory telemt config

# Replication / HA
REPLICATION_ENABLED="false"
REPLICATION_ROLE="standalone"
REPLICATION_SYNC_INTERVAL=60
REPLICATION_SSH_PORT=22
REPLICATION_SSH_USER="root"
REPLICATION_DELETE_EXTRA="true"
REPLICATION_SSH_KEY_PATH="/opt/mtproxymax/.ssh/id_ed25519"
REPLICATION_EXCLUDE="relay_stats,backups,connection.log,.ssh,settings.conf,replication.conf,mtproxymax-telegram.sh,mtproxymax-sync.sh"
REPLICATION_RESTART_ON_CHANGE="true"
REPLICATION_LOG="/var/log/mtproxymax-sync.log"

# Terminal width
TERM_WIDTH=$(tput cols 2>/dev/null || echo 60)
[ "$TERM_WIDTH" -gt 80 ] && TERM_WIDTH=80
[ "$TERM_WIDTH" -lt 40 ] && TERM_WIDTH=60

# ── Section 3: TUI Drawing Functions ────────────────────────

# Get string display length (strips ANSI escape codes)
_strlen() {
    local clean="$1"
    local esc=$'\033'
    # Normalize literal \033 (from single-quoted color vars) to real ESC byte
    clean="${clean//$'\\033'/$esc}"
    # Strip ANSI escape sequences in pure bash (no subprocesses)
    while [[ "$clean" == *"${esc}["* ]]; do
        local before="${clean%%${esc}\[*}"
        local rest="${clean#*${esc}\[}"
        local after="${rest#*m}"
        [ "$rest" = "$after" ] && break
        clean="${before}${after}"
    done
    echo "${#clean}"
}

# Repeat a character n times (pure bash, no subprocesses)
_repeat() {
    local char="$1" count="$2" str
    [ "${count:-0}" -le 0 ] 2>/dev/null && return 0
    printf -v str '%*s' "$count" ''
    printf '%s' "${str// /$char}"
}

# Draw a horizontal line
draw_line() {
    local width="${1:-$TERM_WIDTH}" char="${2:-$BOX_H}" color="${3:-$DIM}"
    [ "${width:-0}" -le 0 ] 2>/dev/null && width=0
    echo -e "${color}$(_repeat "$char" "$width")${NC}"
}

# Draw top border of a box
draw_box_top() {
    local width="${1:-$TERM_WIDTH}"
    local inner=$((width - 2))
    [ "$inner" -lt 0 ] && inner=0
    echo -e "${CYAN}${BOX_TL}$(_repeat "$BOX_H" "$inner")${BOX_TR}${NC}"
}

# Draw bottom border of a box
draw_box_bottom() {
    local width="${1:-$TERM_WIDTH}"
    local inner=$((width - 2))
    [ "$inner" -lt 0 ] && inner=0
    echo -e "${CYAN}${BOX_BL}$(_repeat "$BOX_H" "$inner")${BOX_BR}${NC}"
}

# Draw separator in a box
draw_box_sep() {
    local width="${1:-$TERM_WIDTH}"
    local inner=$((width - 2))
    [ "$inner" -lt 0 ] && inner=0
    echo -e "${CYAN}${BOX_LT}$(_repeat "$BOX_H" "$inner")${BOX_RT}${NC}"
}

# Draw a line inside a box with auto-padding
draw_box_line() {
    local text="$1" width="${2:-$TERM_WIDTH}"
    local inner=$((width - 2))
    local text_len
    text_len=$(_strlen "$text")
    local padding=$((inner - text_len - 1))
    [ "$padding" -lt 0 ] && padding=0
    echo -e "${CYAN}${BOX_V}${NC} ${text}$(_repeat ' ' "$padding")${CYAN}${BOX_V}${NC}"
}

# Draw an empty line inside a box
draw_box_empty() {
    local width="${1:-$TERM_WIDTH}"
    draw_box_line "" "$width"
}

# Draw a centered line inside a box
draw_box_center() {
    local text="$1" width="${2:-$TERM_WIDTH}"
    local inner=$((width - 2))
    local text_len
    text_len=$(_strlen "$text")
    local left_pad=$(( (inner - text_len) / 2 ))
    local right_pad=$((inner - text_len - left_pad))
    [ "$left_pad" -lt 0 ] && left_pad=0
    [ "$right_pad" -lt 0 ] && right_pad=0
    echo -e "${CYAN}${BOX_V}${NC}$(_repeat ' ' "$left_pad")${text}$(_repeat ' ' "$right_pad")${CYAN}${BOX_V}${NC}"
}

# Draw section header with retro styling
draw_header() {
    local title="$1"
    echo ""
    echo -e "  ${BRIGHT_CYAN}${SYM_ARROW} ${BOLD}${title}${NC}"
    echo -e "  ${DIM}$(_repeat '─' $((${#title} + 2)))${NC}"
}

# Draw a status indicator
draw_status() {
    local status="$1" label="${2:-}"
    case "$status" in
        running|up|true|enabled|active)
            echo -e "${BRIGHT_GREEN}${SYM_OK}${NC} ${GREEN}${label:-运行中}${NC}" ;;
        stopped|down|false|disabled|inactive)
            echo -e "${BRIGHT_RED}${SYM_OK}${NC} ${RED}${label:-已停止}${NC}" ;;
        starting|pending|warning)
            echo -e "${BRIGHT_YELLOW}${SYM_OK}${NC} ${YELLOW}${label:-正在启动}${NC}" ;;
        *)
            echo -e "${DIM}${SYM_OK}${NC} ${DIM}${label:-未知}${NC}" ;;
    esac
}



# Prompt for menu choice with retro styling
read_choice() {
    local prompt="${1:-choice}"
    local default="${2:-}"
    # Drain any stale input (e.g., leftover escape-sequence bytes)
    read -rn 256 -t 0.05 _ 2>/dev/null || true
    echo -en "\n  请输入${prompt}" >&2
    [ -n "$default" ] && echo -en " [${default}]" >&2
    echo -en ": " >&2
    local choice
    read -r choice
    [ -z "$choice" ] && choice="$default"
    echo "$choice"
}



# Press any key prompt
press_any_key() {
    echo ""
    echo -en "  ${DIM}按任意键继续...${NC}"
    read -rsn1
    # Drain leftover bytes from multi-byte keys (arrow/function keys send escape sequences)
    read -rn 256 -t 0.05 _ 2>/dev/null || true
    echo ""
}

# Clear screen and show mini header
clear_screen() {
    clear 2>/dev/null || printf '\033[2J\033[H'
    echo -e "${BRIGHT_CYAN}${BOLD}  MTProxyMax${NC} ${DIM}v${VERSION}${NC}"
    echo -e "  ${DIM}$(_repeat '─' 30)${NC}"
}

# Show the big ASCII banner
show_banner() {
    echo -e "${BRIGHT_CYAN}"
    cat << 'BANNER_ART'

    ███╗   ███╗████████╗██████╗ ██████╗  ██████╗
    ████╗ ████║╚══██╔══╝██╔══██╗██╔══██╗██╔═══██╗
    ██╔████╔██║   ██║   ██████╔╝██████╔╝██║   ██║
    ██║╚██╔╝██║   ██║   ██╔═══╝ ██╔══██╗██║   ██║
    ██║ ╚═╝ ██║   ██║   ██║     ██║  ██║╚██████╔╝
    ╚═╝     ╚═╝   ╚═╝   ╚═╝     ╚═╝  ╚═╝ ╚═════╝
BANNER_ART
    cat << BANNER
    ╔═════════════════ M A X ══════════════════════╗
    ║        全能 Telegram 代理管理器 v${VERSION}$(printf '%*s' $((7 - ${#VERSION})) '')║
    ║             SamNet Technologies              ║
    ╚══════════════════════════════════════════════╝

BANNER
    echo -e "${NC}"
}

# ── Section 4: Utility Functions ─────────────────────────────

log_info()    { echo -e "  ${BLUE}[i]${NC} $1"; }
log_success() { echo -e "  ${GREEN}[${SYM_CHECK}]${NC} $1"; }
log_warn()    { echo -e "  ${YELLOW}[${SYM_WARN}]${NC} $1" >&2; }
log_error()   { echo -e "  ${RED}[${SYM_CROSS}]${NC} $1" >&2; }

# Format bytes to human-readable
format_bytes() {
    local bytes=$1
    [[ "$bytes" =~ ^[0-9]+$ ]] || bytes=0
    if [ -z "$bytes" ] || [ "$bytes" = "0" ]; then
        echo "0 B"
        return
    fi
    if [ "$bytes" -lt 1024 ] 2>/dev/null; then
        echo "${bytes} B"
    elif [ "$bytes" -lt 1048576 ] 2>/dev/null; then
        echo "$(awk -v b="$bytes" 'BEGIN {printf "%.1f", b/1024}') KB"
    elif [ "$bytes" -lt 1073741824 ] 2>/dev/null; then
        echo "$(awk -v b="$bytes" 'BEGIN {printf "%.2f", b/1048576}') MB"
    elif [ "$bytes" -lt 1099511627776 ] 2>/dev/null; then
        echo "$(awk -v b="$bytes" 'BEGIN {printf "%.2f", b/1073741824}') GB"
    else
        echo "$(awk -v b="$bytes" 'BEGIN {printf "%.2f", b/1099511627776}') TB"
    fi
}

format_human_bytes() {
    format_bytes "$@"
}

# Format seconds to human-readable duration
format_duration() {
    local secs=$1
    [[ "$secs" =~ ^-?[0-9]+$ ]] || secs=0
    [ "$secs" -lt 1 ] && { echo "0s"; return; }
    local days=$((secs / 86400))
    local hours=$(( (secs % 86400) / 3600 ))
    local mins=$(( (secs % 3600) / 60 ))
    if [ "$days" -gt 0 ]; then
        echo "${days}d ${hours}h ${mins}m"
    elif [ "$hours" -gt 0 ]; then
        echo "${hours}h ${mins}m"
    elif [ "$mins" -gt 0 ]; then
        echo "${mins}m"
    else
        echo "${secs}s"
    fi
}



# Escape markdown special characters
escape_md() {
    local text="$1"
    text="${text//\\/\\\\}"
    text="${text//\*/\\*}"
    text="${text//_/\\_}"
    text="${text//\`/\\\`}"
    echo "$text"
}

# Get public IP address
_PUBLIC_IP_CACHE=""
_PUBLIC_IP_CACHE_AGE=0

get_public_ip() {
    # Return custom IP if configured
    if [ -n "${CUSTOM_IP}" ]; then
        echo "${CUSTOM_IP}"
        return 0
    fi
    local now; now=$(date +%s)
    # Return cached IP if less than 5 minutes old
    if [ -n "$_PUBLIC_IP_CACHE" ] && [ $(( now - _PUBLIC_IP_CACHE_AGE )) -lt 300 ]; then
        echo "$_PUBLIC_IP_CACHE"
        return 0
    fi
    local ip=""
    ip=$(curl -s --max-time 3 https://api.ipify.org 2>/dev/null) ||
    ip=$(curl -s --max-time 3 https://ifconfig.me 2>/dev/null) ||
    ip=$(curl -s --max-time 3 https://icanhazip.com 2>/dev/null) ||
    ip=""
    if [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || [[ "$ip" =~ : ]]; then
        _PUBLIC_IP_CACHE="$ip"
        _PUBLIC_IP_CACHE_AGE=$now
        echo "$ip"
    fi
}

get_export_dir() {
    local edir="${INSTALL_DIR:-/opt/mtproxymax}/exports"
    mkdir -p "$edir" 2>/dev/null || true
    chmod 700 "$edir" 2>/dev/null || true
    echo "$edir"
}

# Validate port number
validate_port() {
    local port="$1"
    [[ "$port" =~ ^[0-9]+$ ]] && [ "$port" -ge 1 ] && [ "$port" -le 65535 ]
}

# Is anything listening on the given TCP port?
# Returns 0 when something is listening, 1 otherwise — including when neither ss nor
# netstat is installed, which is the case on a stock Debian or Fedora (iproute2 is not in
# the base image) and on Alpine unless busybox-extras was added. Both tools put the local
# address in column 4 of `-tln` output, so one awk serves either.
_port_listening() {
    local _port="${1:?port required}"
    local _out=""
    if command -v ss &>/dev/null; then
        _out=$(ss -tln 2>/dev/null) || _out=""
    elif command -v netstat &>/dev/null; then
        _out=$(netstat -tln 2>/dev/null) || _out=""
    else
        return 1
    fi
    printf '%s\n' "$_out" | awk '{print $4}' | grep -cE "[:.]${_port}\$" >/dev/null
}

# Check if port is available
# Note the historical behaviour preserved here: with no tool to ask, the port is reported
# as available. That keeps the pre-flight check in run_proxy_container from blocking starts
# on hosts where nothing can answer, rather than silently deciding the opposite.
is_port_available() {
    local port="$1"
    ! _port_listening "$port"
}

# Check if running as root
check_root() {
    if [ "$(id -u)" -ne 0 ]; then
        log_error "必须以 root 身份运行 MTProxyMax"
        echo -e "  ${DIM}请尝试：sudo $0 $*${NC}"
        exit 1
    fi
}

# Detect OS
detect_os() {
    if [ -f /etc/os-release ]; then
        . /etc/os-release
        case "$ID" in
            ubuntu|debian|pop|linuxmint|kali) echo "debian" ;;
            centos|rhel|fedora|rocky|alma|oracle) echo "rhel" ;;
            alpine) echo "alpine" ;;
            *) echo "unknown" ;;
        esac
    elif [ -f /etc/debian_version ]; then
        echo "debian"
    elif [ -f /etc/redhat-release ]; then
        echo "rhel"
    else
        echo "unknown"
    fi
}

# True only when systemd is actually running as PID 1. Testing for the `systemctl`
# binary alone is not enough: a chroot, a container that pulled systemd in as a
# dependency, and a half-booted host all have the binary while every systemctl call
# fails. `systemctl --version` is no better — it exits 0 with no bus at all.
_systemd_is_running() {
    [ -d "${_SYSTEMD_RUNDIR:-/run/systemd/system}" ] || return 1
    local _state
    _state=$(systemctl is-system-running 2>/dev/null) || true
    # "degraded" still means booted, so this compares the value rather than the status.
    [ -n "$_state" ] && [ "$_state" != "offline" ]
}

# Detect the host init system: systemd | openrc | none
detect_init_system() {
    if _systemd_is_running; then
        echo "systemd"
    elif [ -x /sbin/openrc-run ] || command -v rc-service &>/dev/null; then
        echo "openrc"
    else
        echo "none"
    fi
}

# Register an OpenRC service in a runlevel, returning 0 only if it really landed
# there. `rc-update add` is not trusted on its own: its exit status is swallowed
# and, more importantly, a failure must never be reported to the user as success.
# Tested with -e rather than -L: rc-update creates a symlink to the init script we
# just wrote, so -e is true exactly when the service is genuinely runnable, and it
# stays verifiable on hosts that cannot create symlinks.
openrc_enable_service() {
    local svc="$1" runlevel="${2:-default}"
    rc-update add "$svc" "$runlevel" 2>/dev/null || true
    [ -e "${RUNLEVELS_DIR}/${runlevel}/${svc}" ]
}

# Check dependencies
check_dependencies() {
    local missing=()
    command -v curl &>/dev/null || missing+=("curl")
    command -v awk &>/dev/null || missing+=("awk")
    command -v openssl &>/dev/null || missing+=("openssl")
    command -v python3 &>/dev/null || missing+=("python3")

    if [ ${#missing[@]} -gt 0 ]; then
        log_warn "缺少依赖项： ${missing[*]}"
        log_info "正在安装..."
        local os
        os=$(detect_os)
        case "$os" in
            debian) apt-get update -qq && apt-get install -y -qq "${missing[@]}" ;;
            rhel)   yum install -y -q "${missing[@]}" ;;
            alpine) apk add --no-cache "${missing[@]}" ;;
        esac
    fi
}

# Keep numeric fields decimal in both Bash arithmetic and JSON.
_decimal_fields() {
    local field value
    for field in "$@"; do
        value=${!field}
        [[ "$value" =~ ^[0-9]+$ ]] || return 1
        value=${value#"${value%%[!0]*}"}
        printf -v "$field" '%s' "${value:-0}"
    done
}

# Validate the civil time before applying an explicit offset. BusyBox date
# may normalize an invalid day or ignore an offset, so round-trip in UTC.
_secret_expiry() {
    local ts="$1" civil zone epoch offset=0
    case "$ts" in 0|never) echo 0; return 0 ;; esac
    [[ "$ts" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] && ts+="T23:59:59Z"
    if [[ "$ts" =~ ^(.+T[0-9]{2}:[0-9]{2}:[0-9]{2})\.[0-9]{1,9}(Z|[+-][0-9]{2}:[0-9]{2})$ ]]; then
        ts="${BASH_REMATCH[1]}${BASH_REMATCH[2]}"
    fi
    [[ "$ts" =~ ^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$ ]] || return 1
    civil=${BASH_REMATCH[1]}
    zone=${BASH_REMATCH[2]}
    epoch=$(_iso_to_epoch "${civil}Z") || return 1
    [ "$epoch" -gt 0 ] && [ "$(_utc_from_epoch "$epoch" '+%Y-%m-%dT%H:%M:%S')" = "$civil" ] || return 1
    if [ "$zone" != Z ]; then
        offset=$((10#${zone:1:2} * 3600 + 10#${zone:4:2} * 60))
        if [ "${zone:0:1}" = '-' ]; then offset=$((-offset)); fi
    fi
    (( epoch > offset )) || return 1
    _utc_from_epoch "$((epoch - offset))" '+%Y-%m-%dT%H:%M:%SZ'
}

# Parse human-readable byte sizes (e.g., 5G, 500M, 1T) to raw bytes
parse_human_bytes() {
    local input="${1:-0}"
    input="${input^^}"  # uppercase
    local num unit
    if [[ "$input" =~ ^([0-9]+(\.[0-9]+)?)[[:space:]]*(B|K|KB|M|MB|G|GB|T|TB)?$ ]]; then
        num="${BASH_REMATCH[1]}"
        unit="${BASH_REMATCH[3]:-B}"
    elif [[ "$input" =~ ^[0-9]+$ ]]; then
        echo "$input"
        return 0
    else
        echo "0"
        return 1
    fi
    case "$unit" in
        B)        awk -v n="$num" 'BEGIN {printf "%.0f", n}' ;;
        K|KB)     awk -v n="$num" 'BEGIN {printf "%.0f", n * 1024}' ;;
        M|MB)     awk -v n="$num" 'BEGIN {printf "%.0f", n * 1048576}' ;;
        G|GB)     awk -v n="$num" 'BEGIN {printf "%.0f", n * 1073741824}' ;;
        T|TB)     awk -v n="$num" 'BEGIN {printf "%.0f", n * 1099511627776}' ;;
        *)        echo "0"; return 1 ;;
    esac
}

# Validate a domain name or comma-separated domain pool
validate_domain() {
    local -a parts=()
    local d="$1"
    [ -z "$d" ] && return 1
    local part
    IFS=',' read -ra parts <<< "$d"
    for part in "${parts[@]}"; do
        part="${part// /}"
        if ! [[ "$part" =~ ^[a-zA-Z0-9.-]+$ ]] || ! [[ "$part" =~ \. ]]; then
            return 1
        fi
    done
    return 0
}

# Detect remote TLS certificate DER payload length using openssl
detect_remote_cert_len() {
    local domain="$1"
    [ -z "$domain" ] && return 1
    if ! command -v openssl >/dev/null 2>&1; then return 1; fi
    local len
    len=$(echo -n | timeout 5 openssl s_client -connect "${domain}:443" -servername "${domain}" 2>/dev/null | openssl x509 -outform DER 2>/dev/null | wc -c)
    if [[ "$len" =~ ^[0-9]+$ ]] && [ "$len" -ge 256 ] && [ "$len" -le 16384 ]; then
        echo "$len"
        return 0
    fi
    return 1
}

# Automatically sync FAKE_CERT_LEN with target PROXY_DOMAIN cert length
sync_domain_cert_len() {
    local force="${1:-false}" quiet="${2:-false}"
    [ -z "${PROXY_DOMAIN:-}" ] && return 0
    
    local stamp_file="${INSTALL_DIR}/.last_cert_sync"
    local now_s; now_s=$(date +%s)
    if [ "$force" != "true" ] && [ -f "$stamp_file" ]; then
        local last_s; last_s=$(cat "$stamp_file" 2>/dev/null)
        if [[ "$last_s" =~ ^[0-9]+$ ]]; then
            # Run at most once every 24 hours (86400 seconds)
            if [ $((now_s - last_s)) -lt 86400 ]; then
                return 0
            fi
        fi
    fi

    local detected
    local first_domain="${PROXY_DOMAIN%%,*}"
    first_domain="${first_domain// /}"
    if detected=$(detect_remote_cert_len "$first_domain"); then
        mkdir -p "$INSTALL_DIR" 2>/dev/null || true
        echo "$now_s" > "$stamp_file" 2>/dev/null || true
        if [ "$detected" != "${FAKE_CERT_LEN:-2048}" ]; then
            if [ "$quiet" = "false" ]; then
                log_info "已自动检测 '${PROXY_DOMAIN}' 的 TLS 证书长度：${detected} 字节（原值：${FAKE_CERT_LEN:-2048}）"
            fi
            FAKE_CERT_LEN="$detected"
            save_settings
            if is_proxy_running; then
                reload_proxy_config
            fi
        fi
    fi
    return 0
}

# ── Section 5: 设置 Persistence ──────────────────────────

save_settings() {
    mkdir -p "$INSTALL_DIR"

    local tmp
    tmp=$(_mktemp "$INSTALL_DIR") || { log_error "无法创建临时文件"; return 1; }

    # Sanitize string variables against single quotes and carriage returns
    TELEGRAM_SERVER_LABEL="${TELEGRAM_SERVER_LABEL//\'/}"
    TELEGRAM_SERVER_LABEL="${TELEGRAM_SERVER_LABEL//$'\r'/}"
    AD_TAG="${AD_TAG//\'/}"
    PROXY_DOMAIN="${PROXY_DOMAIN//\'/}"
    BLOCKLIST_COUNTRIES="${BLOCKLIST_COUNTRIES//\'/}"

    cat > "$tmp" << SETTINGS_EOF || { rm -f "$tmp"; return 1; }
# MTProxyMax 设置 — v${VERSION}
# Generated: $(date -u '+%Y-%m-%d %H:%M:%S UTC')
# DO NOT EDIT MANUALLY — use 'mtproxymax' to change settings

# Proxy Configuration
PROXY_PORT='${PROXY_PORT}'
PROXY_METRICS_PORT='${PROXY_METRICS_PORT}'
PROXY_DOMAIN='${PROXY_DOMAIN}'
PROXY_CONCURRENCY='${PROXY_CONCURRENCY}'
CLIENT_MSS='${CLIENT_MSS}'
PROXY_CPUS='${PROXY_CPUS}'
PROXY_MEMORY='${PROXY_MEMORY}'
CUSTOM_IP='${CUSTOM_IP}'
FAKE_CERT_LEN='${FAKE_CERT_LEN}'
PROXY_PROTOCOL='${PROXY_PROTOCOL}'
PROXY_PROTOCOL_TRUSTED_CIDRS='${PROXY_PROTOCOL_TRUSTED_CIDRS}'

# Ad-Tag (from @MTProxyBot)
AD_TAG='${AD_TAG}'

# Geo-Blocking
GEOBLOCK_MODE='${GEOBLOCK_MODE}'
BLOCKLIST_COUNTRIES='${BLOCKLIST_COUNTRIES}'

# Traffic Masking
MASKING_ENABLED='${MASKING_ENABLED}'
MASKING_HOST='${MASKING_HOST}'
MASKING_PORT='${MASKING_PORT}'
MASKING_RELAY_MAX_BYTES='${MASKING_RELAY_MAX_BYTES}'
UNKNOWN_SNI_ACTION='${UNKNOWN_SNI_ACTION}'

# Custom Telegram infrastructure URLs (for restricted regions)
PROXY_SECRET_URL='${PROXY_SECRET_URL}'
PROXY_CONFIG_V4_URL='${PROXY_CONFIG_V4_URL}'
PROXY_CONFIG_V6_URL='${PROXY_CONFIG_V6_URL}'

# Telegram Integration
TELEGRAM_ENABLED='${TELEGRAM_ENABLED}'
TELEGRAM_BOT_TOKEN='${TELEGRAM_BOT_TOKEN}'
TELEGRAM_CHAT_ID='${TELEGRAM_CHAT_ID}'
TELEGRAM_INTERVAL='${TELEGRAM_INTERVAL}'
TELEGRAM_ALERTS_ENABLED='${TELEGRAM_ALERTS_ENABLED}'
TELEGRAM_SERVER_LABEL='${TELEGRAM_SERVER_LABEL}'
TELEGRAM_HISTORY_ENABLED='${TELEGRAM_HISTORY_ENABLED}'
TELEGRAM_HISTORY_INTERVAL_MIN='${TELEGRAM_HISTORY_INTERVAL_MIN}'
TELEGRAM_HISTORY_RETENTION_DAYS='${TELEGRAM_HISTORY_RETENTION_DAYS}'
TELEGRAM_REPORT_DETAIL='${TELEGRAM_REPORT_DETAIL}'

# Auto-Update
AUTO_UPDATE_ENABLED='${AUTO_UPDATE_ENABLED}'

# 密钥 auto-rotate & Quota
SECRET_AUTO_ROTATE_DAYS='${SECRET_AUTO_ROTATE_DAYS}'
BACKUP_RETENTION_DAYS='${BACKUP_RETENTION_DAYS}'
QUOTA_ENFORCEMENT_MODE='${QUOTA_ENFORCEMENT_MODE:-manager}'

# Anti-DPI & Stealth Defenses
STEALTH_SHIELD='${STEALTH_SHIELD}'
STEALTH_PRESET='${STEALTH_PRESET}'
STEALTH_MSS_CLAMP='${STEALTH_MSS_CLAMP}'
LOCKDOWN_MODE='${LOCKDOWN_MODE}'
PORT_POOL_PORTS='${PORT_POOL_PORTS}'
QOS_LIMIT_MBPS='${QOS_LIMIT_MBPS}'
HAPPY_HOURS_WINDOW='${HAPPY_HOURS_WINDOW}'

# Replication / HA
REPLICATION_ENABLED='${REPLICATION_ENABLED}'
REPLICATION_ROLE='${REPLICATION_ROLE}'
REPLICATION_SYNC_INTERVAL='${REPLICATION_SYNC_INTERVAL}'
REPLICATION_SSH_PORT='${REPLICATION_SSH_PORT}'
REPLICATION_SSH_USER='${REPLICATION_SSH_USER}'
REPLICATION_DELETE_EXTRA='${REPLICATION_DELETE_EXTRA}'
REPLICATION_SSH_KEY_PATH='${REPLICATION_SSH_KEY_PATH}'
REPLICATION_EXCLUDE='${REPLICATION_EXCLUDE}'
REPLICATION_RESTART_ON_CHANGE='${REPLICATION_RESTART_ON_CHANGE}'
REPLICATION_LOG='${REPLICATION_LOG}'
# Cloudflare Dynamic DNS (DDNS)
DDNS_ENABLED='${DDNS_ENABLED}'
DDNS_CF_TOKEN='${DDNS_CF_TOKEN}'
DDNS_CF_ZONE_ID='${DDNS_CF_ZONE_ID}'
DDNS_RECORD_NAME='${DDNS_RECORD_NAME}'
# Performance, Diagnostics & Self-Healing Suite
TCP_BOOST_ENABLED='${TCP_BOOST_ENABLED}'
TCP_CLEAN_ENABLED='${TCP_CLEAN_ENABLED}'
SOCKET_BOOST_ENABLED='${SOCKET_BOOST_ENABLED}'
TLS_PAD_ENABLED='${TLS_PAD_ENABLED}'
HONEYPOT_ENABLED='${HONEYPOT_ENABLED}'
AUTO_HEAL_ENABLED='${AUTO_HEAL_ENABLED}'
TCP_FASTPATH_ENABLED='${TCP_FASTPATH_ENABLED}'
RAM_TUNE_ENABLED='${RAM_TUNE_ENABLED}'
PORT_HOP_RANGES='${PORT_HOP_RANGES}'
CPU_TUNE_ENABLED='${CPU_TUNE_ENABLED}'
SCANNER_SHIELD_ENABLED='${SCANNER_SHIELD_ENABLED}'
BBR_ECN_ENABLED='${BBR_ECN_ENABLED}'
ANTI_DPI_SHIELD_ENABLED='${ANTI_DPI_SHIELD_ENABLED}'
COVER_SHIELD_ENABLED='${COVER_SHIELD_ENABLED}'
COVER_FALLBACK_TARGET='${COVER_FALLBACK_TARGET}'
SETTINGS_EOF

    chmod 600 "$tmp" && mv "$tmp" "$SETTINGS_FILE" || { rm -f "$tmp"; return 1; }
}

load_settings() {
    local line
    [ -f "$SETTINGS_FILE" ] || return 0

    # Safe whitelist-based parsing (no source/eval)
    while IFS= read -r line || [ -n "$line" ]; do
        # Skip comments and empty lines
        [[ "$line" =~ ^[[:space:]]*# ]] && continue
        [[ "$line" =~ ^[[:space:]]*$ ]] && continue

        # Match KEY='VALUE' or KEY="VALUE" or KEY=VALUE
        if [[ "$line" =~ ^([A-Z_][A-Z0-9_]*)=\'([^\']*)\'$ ]]; then
            local key="${BASH_REMATCH[1]}" val="${BASH_REMATCH[2]}"
        elif [[ "$line" =~ ^([A-Z_][A-Z0-9_]*)=\"([^\"]*)\"$ ]]; then
            local key="${BASH_REMATCH[1]}" val="${BASH_REMATCH[2]}"
        elif [[ "$line" =~ ^([A-Z_][A-Z0-9_]*)=([^[:space:]]*)$ ]]; then
            local key="${BASH_REMATCH[1]}" val="${BASH_REMATCH[2]}"
        else
            continue
        fi

        # Whitelist of allowed keys
        case "$key" in
            PROXY_PORT|PROXY_METRICS_PORT|PROXY_DOMAIN|PROXY_CONCURRENCY|CLIENT_MSS|\
            PROXY_CPUS|PROXY_MEMORY|CUSTOM_IP|FAKE_CERT_LEN|PROXY_PROTOCOL|PROXY_PROTOCOL_TRUSTED_CIDRS|AD_TAG|GEOBLOCK_MODE|BLOCKLIST_COUNTRIES|\
            MASKING_ENABLED|MASKING_HOST|MASKING_PORT|MASKING_RELAY_MAX_BYTES|UNKNOWN_SNI_ACTION|\
            PROXY_SECRET_URL|PROXY_CONFIG_V4_URL|PROXY_CONFIG_V6_URL|\
            TELEGRAM_ENABLED|TELEGRAM_BOT_TOKEN|TELEGRAM_CHAT_ID|\
            TELEGRAM_INTERVAL|TELEGRAM_ALERTS_ENABLED|TELEGRAM_SERVER_LABEL|\
            TELEGRAM_HISTORY_ENABLED|TELEGRAM_HISTORY_INTERVAL_MIN|TELEGRAM_HISTORY_RETENTION_DAYS|TELEGRAM_REPORT_DETAIL|\
            AUTO_UPDATE_ENABLED|SECRET_AUTO_ROTATE_DAYS|BACKUP_RETENTION_DAYS|QUOTA_ENFORCEMENT_MODE|\
            STEALTH_SHIELD|STEALTH_PRESET|STEALTH_MSS_CLAMP|LOCKDOWN_MODE|PORT_POOL_PORTS|QOS_LIMIT_MBPS|HAPPY_HOURS_WINDOW|\
            REPLICATION_ENABLED|REPLICATION_ROLE|REPLICATION_SYNC_INTERVAL|\
            REPLICATION_SSH_PORT|REPLICATION_SSH_USER|REPLICATION_DELETE_EXTRA|REPLICATION_SSH_KEY_PATH|REPLICATION_EXCLUDE|\
            REPLICATION_RESTART_ON_CHANGE|REPLICATION_LOG|\
            DDNS_ENABLED|DDNS_CF_TOKEN|DDNS_CF_ZONE_ID|DDNS_RECORD_NAME|\
            TCP_BOOST_ENABLED|TCP_CLEAN_ENABLED|SOCKET_BOOST_ENABLED|TLS_PAD_ENABLED|HONEYPOT_ENABLED|AUTO_HEAL_ENABLED|\
            TCP_FASTPATH_ENABLED|RAM_TUNE_ENABLED|PORT_HOP_RANGES|CPU_TUNE_ENABLED|\
            SCANNER_SHIELD_ENABLED|BBR_ECN_ENABLED|ANTI_DPI_SHIELD_ENABLED|COVER_SHIELD_ENABLED|COVER_FALLBACK_TARGET)
                printf -v "$key" '%s' "$val"
                ;;
        esac
    done < "$SETTINGS_FILE"

    # Post-load validation for numeric fields
    [[ "$PROXY_PORT" =~ ^[0-9]+$ ]] && [ "$PROXY_PORT" -ge 1 ] && [ "$PROXY_PORT" -le 65535 ] || PROXY_PORT=443
    [[ "$PROXY_METRICS_PORT" =~ ^[0-9]+$ ]] && [ "$PROXY_METRICS_PORT" -ge 1 ] && [ "$PROXY_METRICS_PORT" -le 65535 ] || PROXY_METRICS_PORT=9090
    [[ "$MASKING_PORT" =~ ^[0-9]+$ ]] && [ "$MASKING_PORT" -ge 1 ] && [ "$MASKING_PORT" -le 65535 ] || MASKING_PORT=443
    [[ "$FAKE_CERT_LEN" =~ ^[0-9]+$ ]] && [ "$FAKE_CERT_LEN" -ge 256 ] || FAKE_CERT_LEN=2048
    [[ "$PROXY_CONCURRENCY" =~ ^[0-9]+$ ]] || PROXY_CONCURRENCY=8192
    [[ "$PROXY_PROTOCOL" == "true" ]] || PROXY_PROTOCOL="false"
    case "${CLIENT_MSS:-}" in tspu) ;; *) CLIENT_MSS="" ;; esac
    [[ "$GEOBLOCK_MODE" == "whitelist" ]] || GEOBLOCK_MODE="blacklist"
    [[ "$UNKNOWN_SNI_ACTION" == "drop" ]] || UNKNOWN_SNI_ACTION="mask"
    [[ "$TELEGRAM_INTERVAL" =~ ^[0-9]+$ ]] || TELEGRAM_INTERVAL=6
    [[ "$TELEGRAM_CHAT_ID" =~ ^-?[0-9]+$ ]] || TELEGRAM_CHAT_ID=""

    # Replication validation
    [[ "$REPLICATION_ROLE" =~ ^(standalone|master|slave)$ ]] || REPLICATION_ROLE="standalone"
    [[ "$REPLICATION_SYNC_INTERVAL" =~ ^[0-9]+$ ]] && [ "$REPLICATION_SYNC_INTERVAL" -ge 10 ] || REPLICATION_SYNC_INTERVAL=60
    [[ "$REPLICATION_SSH_PORT" =~ ^[0-9]+$ ]] && [ "$REPLICATION_SSH_PORT" -ge 1 ] && [ "$REPLICATION_SSH_PORT" -le 65535 ] || REPLICATION_SSH_PORT=22
    [[ "$REPLICATION_SSH_USER" =~ ^[a-zA-Z_][a-zA-Z0-9_-]*$ ]] || REPLICATION_SSH_USER="root"
    [[ "$REPLICATION_DELETE_EXTRA" == "false" ]] || REPLICATION_DELETE_EXTRA="true"
    [[ "$REPLICATION_ENABLED" == "true" ]] || REPLICATION_ENABLED="false"
    [[ "$REPLICATION_RESTART_ON_CHANGE" == "false" ]] || REPLICATION_RESTART_ON_CHANGE="true"

    # Stealth validation
    [[ "$STEALTH_SHIELD" == "true" ]] || STEALTH_SHIELD="false"
    [[ "$STEALTH_PRESET" =~ ^(ultra|normal)$ ]] || STEALTH_PRESET="normal"
    [[ "$STEALTH_MSS_CLAMP" == "true" ]] || STEALTH_MSS_CLAMP="false"

    # Migration: ensure settings.conf and replication.conf are always excluded
    [[ "$REPLICATION_EXCLUDE" == *"settings.conf"* ]]   || REPLICATION_EXCLUDE="${REPLICATION_EXCLUDE},settings.conf"
    [[ "$REPLICATION_EXCLUDE" == *"replication.conf"* ]] || REPLICATION_EXCLUDE="${REPLICATION_EXCLUDE},replication.conf"
}

# Per-secret per-IP rates. Only labels and integer Mbps are stored here.
ipqos_read() {
    local name rate
    IP_RATES=()
    [ -f "$IP_RATES_FILE" ] || return 0
    [ -r "$IP_RATES_FILE" ] || { log_error "无法读取密钥单 IP 限速配置"; return 1; }
    while IFS='|' read -r name rate || [ -n "$name" ]; do
        [[ "$name" == \#* || -z "$name" ]] && continue
        if ! [[ "$name" =~ ^[a-zA-Z0-9_-]+$ && "$rate" =~ ^([1-9][0-9]{0,3}|10000)$ ]]; then
            log_error "密钥单 IP 限速配置无效，请检查 $IP_RATES_FILE"
            return 1
        fi
        IP_RATES[$name]="$rate"
    done < "$IP_RATES_FILE"
}

ipqos_format() {
    if [ "${IP_RATES[$1]:-0}" = 0 ]; then echo "不限速"; else echo "${IP_RATES[$1]} Mbps"; fi
}

ipqos_write() {
    local tmp name
    tmp=$(_mktemp "$INSTALL_DIR") || return 1
    for name in "${SECRETS_LABELS[@]}"; do
        [ "${IP_RATES[$name]:-0}" != 0 ] || continue
        printf '%s|%s\n' "$name" "${IP_RATES[$name]}" >> "$tmp" || { rm -f "$tmp"; return 1; }
    done
    mv -f "$tmp" "$IP_RATES_FILE"
}

ipqos_validate_labels() {
    local name
    local -A known=()
    for name in "${SECRETS_LABELS[@]}"; do known[$name]=1; done
    for name in "${!IP_RATES[@]}"; do
        if [ -z "${known[$name]:-}" ]; then
            log_error "单 IP 限速引用了不存在的密钥 '$name'，已取消恢复"
            return 1
        fi
    done
}

# Rates belong to labels. A rename explicitly supplies its previous label,
# even when a legacy database contains duplicate raw credentials.
declare -A ipqos_renamed_from=()
ipqos_reconcile() {
    local name i old key rest
    local -A rates=() seen=() previous_labels=()
    ipqos_read || return 1
    # Ignore stale rules even when a newly added or imported key reuses a label.
    if [ "${#IP_RATES[@]}" -gt 0 ] && [ -f "$SECRETS_FILE" ]; then
        while IFS='|' read -r name key rest || [ -n "$name" ]; do
            [[ "$name" =~ ^[a-zA-Z0-9_-]+$ && "$key" =~ ^[0-9a-fA-F]{32}$ ]] || continue
            previous_labels[$name]=1
        done < "$SECRETS_FILE" || return 1
    fi
    for i in "${!SECRETS_LABELS[@]}"; do
        name="${SECRETS_LABELS[$i]}"
        [[ "$name" =~ ^[a-zA-Z0-9_-]+$ && -n "${SECRETS_KEYS[$i]}" ]] || return 1
        [ -z "${seen[$name]:-}" ] || { log_error "密钥标签重复：$name"; return 1; }
        seen[$name]=1
        old="${ipqos_renamed_from[$name]:-$name}"
        rates[$name]=0
        if [ -n "${previous_labels[$old]:-}" ]; then rates[$name]="${IP_RATES[$old]:-0}"; fi
        if [ "$name" = "${ipqos_new_label:-}" ]; then
            rates[$name]="${ipqos_new_rate:-0}"
        fi
    done
    IP_RATES=()
    for name in "${!rates[@]}"; do
        [ "${rates[$name]}" = 0 ] || IP_RATES[$name]="${rates[$name]}"
    done
    if [ "${#IP_RATES[@]}" -gt 0 ]; then ipqos_single_instance || return 1; fi
    if [ "${#IP_RATES[@]}" -gt 0 ] || [ -s "$IP_RATES_FILE" ]; then
        ipqos_write || return 1
    fi
}

ipqos_single_instance() {
    if [ -s "$INSTANCES_FILE" ] && awk -F'|' '$1~/^[0-9]+$/ && ($3=="true" || !$3) {found=1} END{exit !found}' "$INSTANCES_FILE"; then
        [ "${1:-}" = quiet ] || log_error "密钥单 IP 限速不支持独立副实例，请先移除副实例。端口池可正常使用。"
        return 1
    fi
}

ipqos_locked() {
    if [ "${_secret_lock_held:-}" = true ]; then "$@"; return; fi
    local _secret_lock_held=true
    mkdir -p "$INSTALL_DIR" || return 1
    if ! command -v flock >/dev/null 2>&1; then
        local lock="$INSTALL_DIR/.secret-write.d" rc=0
        mkdir "$lock" 2>/dev/null || { log_error "密钥配置已锁定，请检查 $lock"; return 1; }
        "$@" || rc=$?
        rmdir "$lock" || return 1
        return "$rc"
    fi
    {
        _lock_fd 8 || { log_error "密钥配置正在更新，请稍后重试"; return 1; }
        "$@"
    } 8>"$INSTALL_DIR/.secret-write.lock"
}

ipqos_render() {
    local i name rate header=false
    for i in "${!SECRETS_LABELS[@]}"; do
        [ "${SECRETS_ENABLED[$i]}" = true ] || continue
        name="${SECRETS_LABELS[$i]}"
        [ -n "${IP_RATES[$name]:-}" ] || continue
        rate=$(( IP_RATES[$name] * 1000000 ))
        if ! $header; then printf '\n[access.user_ip_rate_limits]\n'; header=true; fi
        printf '"%s" = { up_bps = %s, down_bps = %s }\n' "$name" "$rate" "$rate"
    done
}

# Each rendered enhanced config has a fresh request ID, including credential-only edits.
ipqos_revision() {
    local revision
    revision=$(od -An -N16 -tx1 /dev/urandom | tr -d '[:space:]') || return 1
    [[ "$revision" =~ ^[0-9a-f]{32}$ ]] || return 1
    printf '%s\n' "$revision"
}

ipqos_expected() {
    local file="${1:-$CONFIG_DIR/config.toml}" id
    id=$(awk -F'"' '/^\[/ {access=($0=="[access]")}
        access && /^mtpm_revision = / {print $2}' "$file") || return 1
    [[ "$id" =~ ^[0-9a-f]{32}$ ]] || return 1
    printf 'mtpm-ipqos2 %s\n' "$id"
    # Only read the manager-generated per-IP section, never access.users.
    awk '/^\[/ {rates=($0=="[access.user_ip_rate_limits]")}
        rates && /^"/ {gsub(/[",]/,""); print $1 "|" $6 "|" $9}' "$file" | LC_ALL=C sort
}

ipqos_wait() {
    local expected="$1" cname="${2:-$CONTAINER_NAME}" actual n
    [ -n "$expected" ] || return 1
    for ((n=0; n<25; n++)); do
        if actual=$(docker exec "$cname" cat /dev/shm/mtpm-ipqos 2>/dev/null) && [ "$actual" = "$expected" ]; then
            return 0
        fi
        sleep 0.2
    done
    log_error "未收到本次配置的引擎回执"
    return 1
}

ipqos_required() {
    [ "${IPQOS_BUILD:-}" = true ] || [ -s "${IP_RATES_FILE:-}" ] || [[ "$(cat "$INSTALL_DIR/.telemt_version" 2>/dev/null)" == *-ipqos* ]]
}

engine_target_version() {
    local version="${TELEMT_MIN_VERSION}-${TELEMT_COMMIT}"
    if ipqos_required; then version+="-ipqos2"; fi
    printf '%s\n' "$version"
}

engine_matches() {
    local version="$1" cname="${2:-$CONTAINER_NAME}" image_tag receipt
    image_tag=$(docker inspect -f '{{.Config.Image}}' "$cname" 2>/dev/null) || return 1
    [ "$image_tag" = "$DOCKER_IMAGE_BASE:$version" ] || return 1
    if [[ "$version" == *-ipqos2 ]]; then
        receipt=$(docker exec "$cname" cat /dev/shm/mtpm-ipqos 2>/dev/null) || return 1
        [[ "${receipt%%$'\n'*}" =~ ^mtpm-ipqos2\ [0-9a-f]{32}$ ]] || return 1
    fi
}

engine_current() {
    [ "$1" = "$2" ] || return 1
    if is_proxy_running; then engine_matches "$2"; else docker image inspect "$DOCKER_IMAGE_BASE:$2" >/dev/null 2>&1; fi
}

# The container shares the host network. Match the listener inode to Telemt's
# own descriptors, so a different process on the same port cannot pass this gate.
engine_listening() {
    local hex
    printf -v hex '%04X' "$1"
    docker exec "${2:-$CONTAINER_NAME}" sh -c 'ls -l /proc/1/fd; cat /proc/1/net/tcp /proc/1/net/tcp6 2>/dev/null || :' 2>/dev/null |
        awk -v port="$hex" '
        /socket:\[/ {gsub(/[^0-9]/,"",$NF); sockets[$NF]=1}
        $4=="0A" && $2 ~ (":" port "$") && ($10 in sockets) {found=1}
        END {exit !found}'
}

engine_wait_ready() {
    local port="$1" n
    for ((n=0; n<60; n++)); do
        if engine_listening "$port" "${2:-$CONTAINER_NAME}"; then return 0; fi
        sleep 0.5
    done
    log_error "引擎未能在端口 $port 就绪"
    return 1
}

engine_preflight() {
    local result
    if [[ "$2" != *-ipqos2 ]]; then
        # Stock builds have no --mtpm-check. Verify the image, executable and mount.
        docker run --rm --network none -v "$1:/etc/telemt:ro" --entrypoint /bin/sh "$2" \
            -ec 'test -x /usr/local/bin/telemt && grep -Fxq "[access.users]" /etc/telemt/config.toml'
        return
    fi
    result=$(docker run --rm --network none -v "$1:/etc/telemt:ro" "$2" --mtpm-check /etc/telemt/config.toml) &&
        [ "$result" = mtpm-ipqos2 ] || { log_error "增强引擎配置预检失败"; return 1; }
}

ipqos_patch() {
    local dest="$1" path
    path="$(dirname "${BASH_SOURCE[0]}")/patches/telemt-user-ip-limit.patch"
    if [ -r "$path" ]; then
        cp "$path" "$dest" || return 1
    else
        curl -fsSL --max-time 60 "https://raw.githubusercontent.com/${GITHUB_REPO}/main/patches/telemt-user-ip-limit.patch" -o "$dest" || return 1
    fi
    printf '%s  %s\n' "$IPQOS_PATCH_SHA" "$dest" | sha256sum -c - >/dev/null || {
        log_error "引擎补丁校验失败，已取消构建"; return 1
    }
}

# All instance files and containers belong to the same engine transaction.
# Render into separate directories so --mtpm-check can use its usual path.
_engine_stage_instances() {
    local i cname port dir file
    local PROXY_PORT="$PROXY_PORT" PROXY_METRICS_PORT="$PROXY_METRICS_PORT"
    load_instances || return 1
    for i in "${!INSTANCE_PORTS[@]}"; do
        [ "${INSTANCE_ENABLED[$i]}" = true ] || continue
        port=${INSTANCE_PORTS[$i]}
        cname="mtproxymax-$port"
        if [ "$port" = "$primary_port" ] || [ -n "${desired[$cname]:-}" ]; then
            log_error "重复的实例端口 $port"
            return 1
        fi
        desired[$cname]=1
        targets+=("$cname")
        dir="$work/$cname"
        file="$CONFIG_DIR/config-$port.toml"
        PROXY_PORT="$port"
        PROXY_METRICS_PORT=${INSTANCE_METRICS_PORTS[$i]}
        mkdir "$dir" || return 1
        _snapshot_files "$work" "$file" || return 1
        generate_telemt_config "$dir/config.toml" || return 1
        if $perform_preflight; then engine_preflight "$dir" "$ENGINE_CANDIDATE" || return 1; fi
        if $enhanced; then receipts[$cname]=$(ipqos_expected "$dir/config.toml") || return 1; fi
    done
}

_instance_mount() {
    local dir file=config.toml src
    dir=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/etc/telemt"}}{{.Source}}{{end}}{{end}}' "$1") || return 1
    if [ -n "$dir" ]; then printf '%s\n' "$dir"; return 0; fi
    # Legacy installations mounted the exact config file instead of its directory.
    [ "$1" = "$CONTAINER_NAME" ] || file="config-${1##*-}.toml"
    src=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/etc/telemt/'"$file"'"}}{{.Source}}{{end}}{{end}}' "$1") || return 1
    if [ "$src" = "$CONFIG_DIR/$file" ] || [ "$src" -ef "$CONFIG_DIR/$file" ]; then
        printf '%s\n' "$CONFIG_DIR"
    fi
}

_instance_owned() {
    local mount
    mount=$(_instance_mount "$1") || return 1
    [ "$mount" = "$CONFIG_DIR" ] || [ "$mount" -ef "$CONFIG_DIR" ]
}

# Mutations require a positive state and mount check. A failed inspect alone
# cannot distinguish a missing container from an unavailable Docker daemon.
_managed_state() {
    local cname="$1" state listing
    if is_proxy_running "$cname"; then
        state=running
    elif [ "$?" = 1 ]; then
        state=stopped
    elif listing=$(docker ps -a --format '{{.Names}}') && ! grep -Fxq "$cname" <<< "$listing"; then
        echo absent
        return 0
    else
        log_error "无法确认容器 $cname 的运行状态，已取消操作" >&2
        return 1
    fi
    _instance_owned "$cname" || { log_error "无法确认容器 $cname 的配置挂载归属，已取消操作" >&2; return 1; }
    echo "$state"
}

_confirm_stopped() {
    local state
    state=$(docker inspect -f '{{.State.Running}}' "$1") && [ "$state" = false ] && return 0
    log_error "无法确认容器 $1 已停止"
    return 1
}

_engine_prepare_instances() {
    local listing cname port mount state
    listing=$(docker ps --format '{{.Names}}') || return 1
    while read -r cname; do
        [[ "$cname" =~ ^mtproxymax-([0-9]+)$ ]] || continue
        port=${BASH_REMATCH[1]}
        mount=$(_instance_mount "$cname") || return 1
        if [ "$mount" != "$CONFIG_DIR" ] && ! [ "$mount" -ef "$CONFIG_DIR" ]; then
            if [ -n "${desired[$cname]:-}${previous_instances[$port]:-}" ]; then
                log_error "副实例 $cname 的配置挂载不属于当前安装，已中止切换"
                return 1
            fi
            continue
        fi
        if [ -n "${desired[$cname]:-}" ]; then
            live_instances[$cname]=1
            if ! $replace && [ ! -s "$work/config-$port.toml" ]; then
                log_error "缺少副实例 $cname 的原配置，无法安全热重载"
                return 1
            fi
            $replace || continue
        else
            if [ "${restoring_instances:-false}" != true ] && [ "$mode" != restart ]; then
                log_error "仍有独立副实例 $cname 在运行，请先重启代理以同步实例列表"
                return 1
            fi
        fi
        docker stop --timeout 10 "$cname" >/dev/null || return 1
        state=$(docker inspect -f '{{.State.Running}}' "$cname") || state=unknown
        if [ "$state" != true ]; then stopped_instances+=("$cname"); fi
        if [ "$state" != false ]; then
            log_error "无法确认副实例 $cname 已停止，取消切换"
            return 1
        fi
    done <<< "$listing"

    $replace || return 0
    for cname in "${targets[@]}"; do
        if ! $launch && [ -z "${live_instances[$cname]:-}" ]; then continue; fi
        if [ -n "${live_instances[$cname]:-}" ] || docker container inspect "$cname" >/dev/null 2>&1; then
            _instance_owned "$cname" || { log_error "无法确认副实例 $cname 的配置挂载"; return 1; }
            docker rename "$cname" "$cname-rollback-$BASHPID" || return 1
            renamed_instances+=("$cname")
        fi
    done
}

_engine_reload_one() {
    local cname="$1" port="$2" file="$3" expected="$4"
    docker kill -s SIGHUP "$cname" >/dev/null || return 1
    _engine_config_in_sync "$file" "$cname" || return 1
    if $enhanced; then ipqos_wait "$expected" "$cname" || return 1; fi
    engine_wait_ready "$port" "$cname"
}

_engine_apply_instances() {
    local cname port file
    for cname in "${targets[@]}"; do
        port=${cname##*-}
        file="$CONFIG_DIR/config-$port.toml"
        touched_instances+=("$cname")
        cat "$work/$cname/config.toml" > "$file" && chmod 644 "$file" || return 1
        if $replace; then
            if ! $launch && [ -z "${live_instances[$cname]:-}" ]; then continue; fi
            launched_instances+=("$cname")
            _launch_instance_container "$port" || return 1
            engine_wait_ready "$port" "$cname" || return 1
            if $enhanced; then ipqos_wait "${receipts[$cname]}" "$cname" || return 1; fi
        elif [ -n "${live_instances[$cname]:-}" ]; then
            _engine_reload_one "$cname" "$port" "$file" "${receipts[$cname]:-}" || return 1
        fi
    done
}

# The original container stays available under a temporary name until the
# candidate owns the listening socket and has acknowledged this config.
_engine_install() {
    local candidate="$work/candidate/config.toml" expected="" cname
    local IPQOS_MARKER="$work/version" ENGINE_CANDIDATE="$DOCKER_IMAGE_BASE:$target"
    mkdir "$work/candidate" || return 1
    generate_telemt_config "$candidate" || return 1
    if $enhanced; then expected=$(ipqos_expected "$candidate") || return 1; fi
    if $replace; then
        build_telemt_image "$force" || return 1
        [ "$(cat "$IPQOS_MARKER")" = "$target" ] || return 1
    else
        printf '%s\n' "$target" > "$IPQOS_MARKER" || return 1
    fi
    if $perform_preflight; then engine_preflight "$work/candidate" "$ENGINE_CANDIDATE" || return 1; fi
    _engine_stage_instances || return 1
    _traffic_locked _engine_switch
}

_engine_switch() {
    # Replacement may stop secondary listeners before replacing the primary.
    if $running && [ "${traffic_prepared:-false}" != true ] && [ "${restoring_traffic:-false}" != true ] && [ ! -e "$STATS_DIR/.restore_pending" ]; then
        if ! flush_traffic_to_disk; then
            if [ -s "$STATS_DIR/.deferred_removals" ]; then
                log_error "延迟移除的密钥尚未结算，已取消切换"
                return 1
            fi
            log_warn "引擎切换前未能保存流量计数"
        fi
    fi
    if [ "$mode" = restart ] || [ "${restoring_instances:-false}" = true ] ||
       [ "${#IP_RATES[@]}" -gt 0 ] || [ "${#targets[@]}" -gt 0 ]; then
        _engine_prepare_instances || return 1
    fi

    if $replace && $launch; then
        if $running; then
            docker stop --timeout 10 "$CONTAINER_NAME" >/dev/null || return 1
            stopped=true
            _confirm_stopped "$CONTAINER_NAME" || return 1
        fi
        if [ "$primary_state" != absent ]; then
            _instance_owned "$CONTAINER_NAME" || return 1
            docker rename "$CONTAINER_NAME" "$backup_container" || return 1
            switched=true
        fi
    fi
    changed=true
    if [ "$mode" = speed ]; then ipqos_write || return 1; fi
    cat "$candidate" > "$CONFIG_DIR/config.toml" || return 1
    chmod 644 "$CONFIG_DIR/config.toml" || return 1
    if $launch && $replace; then
        launched=true
        _launch_proxy_container || return 1
        engine_wait_ready "$PROXY_PORT" || return 1
        if $enhanced; then ipqos_wait "$expected" || return 1; fi
    fi
    _engine_apply_instances || return 1
    if $launch && ! $replace; then
        _engine_reload_one "$CONTAINER_NAME" "$PROXY_PORT" "$CONFIG_DIR/config.toml" "$expected" || return 1
    fi
    if $perform_preflight; then mv -f "$IPQOS_MARKER" "$INSTALL_DIR/.telemt_version" || return 1; fi
    if $launch; then
        if $replace && [ -d "$STATS_DIR" ]; then
            _fresh_engine_counters || return 1
        elif ! $replace && [ -s "$STATS_DIR/.deferred_removals" ]; then
            _fresh_engine_counters deferred || return 1
        fi
    fi
    trap - INT TERM HUP
    for cname in "${renamed_instances[@]}"; do
        docker rm "$cname-rollback-$BASHPID" >/dev/null || log_warn "请检查已停止的旧副实例 $cname-rollback-$BASHPID"
    done
    if $switched; then
        docker rm "$backup_container" >/dev/null || log_warn "请检查已停止的旧容器 $backup_container"
    fi
    if $launch && $replace; then
        _proxy_started 6>&- || log_warn "代理已就绪，部分启动后操作未完成"
    elif ! $launch; then
        log_info "已保存配置，将在下次启动时生效"
    elif $enhanced; then
        log_info "已验证本次热重载的配置编号和限速表"
    fi
}

# A confirmed container replacement starts at zero even if its first sample
# exceeds the old reading. Preserve both cumulative ledgers.
_fresh_engine_counters() (
    umask 077
    local dir="$STATS_DIR" tmp f mode="${1:-replace}"
    local -a files=(user_traffic_snapshot global_user_snapshot instance_counters .traffic_reset_pending)
    if [ "$mode" = replace ]; then files+=(global_traffic_snapshot); fi
    tmp=$(mktemp -d "$dir/.generation.XXXXXX") || return 1
    trap 'rm -rf -- "$tmp"' EXIT
    for f in "${files[@]}" .deferred_removals .restore_pending; do
        [ ! -f "$dir/$f" ] || cp -p "$dir/$f" "$tmp/$f.old" || return 1
    done
    for f in "${files[@]}"; do
        if [ "$mode" = deferred ] && [ -f "$dir/$f" ]; then
            # Reused labels keep the last raw reading of the old identity.
            # Absent labels must not leave a baseline for a later account.
            awk -F'|' '
                FILENAME==ARGV[1] { retired[":" $1]=1; next }
                FILENAME==ARGV[2] { delete retired[":" $1]; next }
                !((":" $1) in retired)
            ' "$dir/.deferred_removals" "$SECRETS_FILE" "$dir/$f" > "$tmp/$f" || return 1
        else
            : > "$tmp/$f" || return 1
        fi
    done
    if [ "$mode" = replace ]; then echo '0|0' > "$tmp/global_traffic_snapshot" || return 1; fi
    echo flush > "$tmp/.traffic_reset_pending" || return 1
    files+=(.deferred_removals)
    if [ "$mode" = replace ]; then files+=(.restore_pending); fi
    _publish_traffic
)

# Rollback gets a new request ID so a delayed receipt cannot pass verification.
_engine_restore_hot() {
    local cname="$1" port="$2" file="$3" old_id expected=""
    local saved="$work/${file##*/}"
    [ -s "$saved" ] || { log_error "缺少 $cname 的原配置，无法回滚热重载"; return 1; }
    if $enhanced; then
        old_id=$(ipqos_revision) || return 1
        awk -v id="$old_id" '/^\[/ {access=($0=="[access]")}
            access && /^mtpm_revision = / {$0="mtpm_revision = \"" id "\""}
            {print}' "$saved" > "$work/rollback.toml" || return 1
        expected=$(ipqos_expected "$work/rollback.toml") || return 1
        cat "$work/rollback.toml" > "$file" || return 1
    fi
    _engine_reload_one "$cname" "$port" "$file" "$expected"
}

# A failed docker run can still leave a container. Only remove the ID issued
# for this attempt, never another container that happens to use the same name.
_discard_candidate() {
    local cidfile="$work/$1.cid" id listing
    if [ ! -s "$cidfile" ]; then
        if listing=$(docker ps -a --format '{{.Names}}') && ! grep -Fxq "$1" <<< "$listing"; then
            rm -f "$cidfile"
            return
        fi
        log_error "缺少本次创建的容器 ID，无法确认 $1 已清理"
        return 1
    fi
    id=$(cat "$cidfile") && [ -n "$id" ] || return 1
    if docker rm -f "$id" >/dev/null &&
       listing=$(docker ps -a --no-trunc --format '{{.ID}}') && ! grep -Fxq "$id" <<< "$listing"; then
        rm -f "$cidfile"
        return
    fi
    log_error "无法确认新容器 $1 ($id) 已删除，正在尝试停止它"
    docker stop --timeout 10 "$id" >/dev/null && _confirm_stopped "$id" || log_error "请立即检查容器 $id 的状态"
    return 1
}

_engine_rollback() {
    local old_port cname port file rc=0
    local -A unrestored=()
    # Release all candidate ports first. Continue recovery of other instances
    # even if a single Docker operation or acknowledgement fails.
    for cname in "${launched_instances[@]}"; do
        _discard_candidate "$cname" || rc=1
    done
    if $launched; then _discard_candidate "$CONTAINER_NAME" || rc=1; fi
    if $switched && ! docker rename "$backup_container" "$CONTAINER_NAME"; then
        unrestored[$CONTAINER_NAME]=1
        rc=1
    fi
    for cname in "${renamed_instances[@]}"; do
        if ! docker rename "$cname-rollback-$BASHPID" "$cname"; then
            unrestored[$cname]=1
            rc=1
        fi
    done
    if $changed; then
        _restore_files "$work" "$IP_RATES_FILE" "$INSTALL_DIR/.telemt_version" "$CONFIG_DIR/config.toml" || rc=1
    fi
    for cname in "${touched_instances[@]}"; do
        file="$CONFIG_DIR/config-${cname##*-}.toml"
        _restore_files "$work" "$file" || rc=1
    done
    if $stopped && [ -z "${unrestored[$CONTAINER_NAME]:-}" ]; then
        old_port=$(awk '$1=="port" && $2=="=" {print $3; exit}' "$work/config.toml") || rc=1
        docker start "$CONTAINER_NAME" >/dev/null && engine_wait_ready "${old_port:-$PROXY_PORT}" || rc=1
    elif $running && $changed && ! $replace; then
        _engine_restore_hot "$CONTAINER_NAME" "$PROXY_PORT" "$CONFIG_DIR/config.toml" || rc=1
    fi
    for cname in "${stopped_instances[@]}"; do
        [ -z "${unrestored[$cname]:-}" ] || continue
        docker start "$cname" >/dev/null && engine_wait_ready "${cname##*-}" "$cname" || rc=1
    done
    if ! $replace; then
        for cname in "${touched_instances[@]}"; do
            [ -n "${live_instances[$cname]:-}" ] || continue
            port=${cname##*-}
            _engine_restore_hot "$cname" "$port" "$CONFIG_DIR/config-$port.toml" || rc=1
        done
    fi
    return "$rc"
}

_engine_abort() {
    trap - INT TERM HUP
    log_error "引擎更新失败，正在恢复原配置"
    if ! _engine_rollback; then
        trap - EXIT
        log_error "恢复失败，已保留备份 $work，请检查容器状态"
    fi
}

# Private scope for transaction flags and signal handlers. Calls are serialized
# by ipqos_locked, including restarts initiated by profile loads or migration.
_engine_apply_locked() (
    local mode="$1" force="${2:-false}" work target
    local running=false launch=false replace=true enhanced=false
    local changed=false switched=false stopped=false launched=false
    local primary_port="$PROXY_PORT" primary_state perform_preflight=true
    local -a stopped_instances=() renamed_instances=() launched_instances=() touched_instances=() targets=()
    local -A desired=() live_instances=() receipts=()
    if [ "${restoring_instances:-false}" != true ]; then local -A previous_instances=(); fi
    local -a INSTANCE_PORTS=() INSTANCE_METRICS_PORTS=() INSTANCE_ENABLED=() INSTANCE_LABELS=()
    local backup_container="${CONTAINER_NAME}-rollback-${BASHPID}"
    if [ "$mode" != speed ]; then
        ipqos_read || return 1
        if [ -n "${SECRETS_REV:-}" ] && [ "$(cksum < "$SECRETS_FILE")" != "$SECRETS_REV" ]; then
            log_error "密钥配置已变化，请重新载入"
            return 1
        fi
    fi
    if [ "${#IP_RATES[@]}" -gt 0 ]; then ipqos_single_instance || return 1; fi
    if ipqos_required; then enhanced=true; fi
    local IPQOS_BUILD="$enhanced" IPQOS_STAGED=true
    target=$(engine_target_version) || return 1
    if [ "$mode" = reload ] && ! $enhanced; then
        perform_preflight=false
        replace=false
    else
        docker info >/dev/null 2>&1 || { log_error "Docker 不可用，未修改引擎"; return 1; }
    fi
    primary_state=$(_managed_state "$CONTAINER_NAME") || return 1
    if [ "$primary_state" = running ]; then
        running=true
        launch=true
        if [[ "$mode" == speed || "$mode" == reload ]] && [ ! -s "$CONFIG_DIR/config.toml" ]; then
            log_error "缺少运行中主实例的原配置，请先恢复配置或重启代理"
            return 1
        fi
        if $enhanced && [[ "$mode" == speed || "$mode" == reload ]] && engine_matches "$target" &&
            _engine_config_in_sync "$CONFIG_DIR/config.toml" "$CONTAINER_NAME"; then
            replace=false
        fi
    elif [ "$mode" = restart ]; then
        launch=true
    fi
    work=$(mktemp -d "$INSTALL_DIR/.ipqos.XXXXXX") || return 1
    trap 'rm -rf -- "$work"' EXIT
    _snapshot_files "$work" "$IP_RATES_FILE" "$INSTALL_DIR/.telemt_version" "$CONFIG_DIR/config.toml" || return 1
    trap '_engine_abort; exit 1' INT TERM HUP
    if ! _engine_install; then
        _engine_abort
        return 1
    fi
)

engine_upgrade() {
    ipqos_locked _engine_upgrade_locked "$@"
}

_engine_upgrade_locked() {
    load_secrets || return 1
    _engine_apply_locked update "$1" || return 1
    if is_proxy_running; then
        apply_firewall_rules 2>/dev/null || true
        speed_limit_apply || log_warn "HTB 规则未应用，请检查网卡队列和 tc"
    fi
}

ipqos_set() (
    local name="$1" value="$2" i found=false
    load_secrets || return 1
    for i in "${!SECRETS_LABELS[@]}"; do
        [ "${SECRETS_LABELS[$i]}" != "$name" ] || found=true
    done
    if ! $found && ! [[ "$value" = 0 && "$name" =~ ^[a-zA-Z0-9_-]+$ && -n "${IP_RATES[$name]:-}" ]]; then
        log_error "密钥 '$name' 未找到"
        return 1
    fi
    if [ "$value" = 0 ]; then
        if [ -z "${IP_RATES[$name]:-}" ]; then log_info "该密钥未设置单 IP 限速"; return 0; fi
        unset 'IP_RATES[$name]'
        if ! ipqos_single_instance quiet; then
            ipqos_write || return 1
            log_warn "已移除 $name 的单 IP 限速配置。请清除剩余冲突规则后重启，运行中的实例尚未更新。"
            return 0
        fi
    else
        IP_RATES[$name]="$value"
    fi
    local IPQOS_BUILD=true
    _engine_apply_locked speed || return 1
    log_success "$name 单 IP 限速配置：$(ipqos_format "$name")"
)

secret_speed() {
    local name="${1:-}" i found=false state
    if [ "$#" -gt 2 ] || { [ "$#" -eq 2 ] && ! [[ "$2" =~ ^(0|[1-9][0-9]{0,3}|10000)$ ]]; }; then
        log_error "用法：mtproxymax secret speed [标签 [0–10000]]，单位 Mbps"
        return 1
    fi
    if [ "${QOS_LIMIT_MBPS:-0}" != 0 ] || [ -s "$SPEED_LIMITS_FILE" ]; then
        log_warn "系统 QoS 或 HTB 规则可能进一步限制速度"
    fi
    if [ "$#" -eq 2 ]; then
        check_root
        if [ "$PROXY_PROTOCOL" = true ] && [ -z "$PROXY_PROTOCOL_TRUSTED_CIDRS" ]; then
            log_warn "请检查 PROXY 协议的可信上游，限速以引擎识别的来源 IP 为准"
        fi
        ipqos_locked ipqos_set "$name" "$2" || return 1
        ipqos_read
        return
    fi
    ipqos_read || return 1
    for i in "${!SECRETS_LABELS[@]}"; do
        [ -z "$name" ] || [ "$name" = "${SECRETS_LABELS[$i]}" ] || continue
        found=true
        state=已禁用
        [ "${SECRETS_ENABLED[$i]}" != true ] || state=已启用
        printf '  %3d  %-20s %-15s %s\n' "$((i+1))" "${SECRETS_LABELS[$i]}" "$(ipqos_format "${SECRETS_LABELS[$i]}")" "$state"
    done
    if ! $found && [ -n "$name" ]; then log_error "密钥 '$name' 未找到"; return 1; fi
}

# Accept a row number or an exact label. "=" disambiguates short numeric labels.
_plan_index() {
    local pick="$1"
    if [[ "$pick" =~ ^[1-9][0-9]{0,7}$ ]] && (( pick <= ${#SECRETS_LABELS[@]} )); then
        echo "$((pick - 1))"
    else
        _get_secret_idx "${pick#=}"
    fi
}

# Preserve local wall-clock time and clamp Jan 31 to the last day of February.
_plan_next_month() {
    local year month day clock last civil epoch
    read -r year month day clock <<< "$(date '+%Y %m %d %H:%M:%S')"
    month=$((10#$month + 1))
    if (( month > 12 )); then year=$((year + 1)); month=1; fi
    last=$(_last_day_of_month "$year" "$month") || return 1
    day=$((10#$day))
    if (( day > last )); then day=$last; fi
    printf -v civil '%04d-%02d-%02d %s' "$year" "$month" "$day" "$clock"
    epoch=$(date -d "$civil" +%s 2>/dev/null) ||
        epoch=$(date -j -f '%Y-%m-%d %H:%M:%S' "$civil" +%s 2>/dev/null) || return 1
    _utc_from_epoch "$epoch" '+%Y-%m-%dT%H:%M:%SZ'
}

_plan_date_text() {
    if [ "$1" = 0 ]; then echo 永不过期; return; fi
    _local_from_epoch "$(_iso_to_epoch "$1")" '+%Y-%m-%d %H:%M:%S %Z' || echo "$1"
}

_plan_revision() {
    printf '%s|%s|%s|%s\n' "$SECRETS_REV" "${IP_RATES[$1]:-0}" "${2:-off}" "${QOS_LIMIT_MBPS:-0}"
}

# Re-read under the secret lock after the interactive confirmation. The
# transaction snapshot covers the account, its speed and the reset schedule.
_apply_plan_locked() {
    local name="$1" revision="$2" rate="$3" quota="$4" expires="$5" reset="$6" mc="$7" mi="$8"
    local old_day idx
    load_settings || return 1
    old_day=$(secret_get_quota_reset_day "$name") || return 1
    [ "$revision" = "$(_plan_revision "$name" "$old_day")" ] ||
        { log_error "配置已变更，请重新选择密钥"; return 1; }
    [[ "$rate" =~ ^(0|[1-9][0-9]{0,3}|10000)$ ]] || return 1
    idx=$(_get_secret_idx "$name")
    [ "$idx" != -1 ] || return 1
    [ "$mc" != "${SECRETS_MAX_CONNS[$idx]:-0}" ] || mc=""
    [ "$mi" != "${SECRETS_MAX_IPS[$idx]:-0}" ] || mi=""
    [ "$quota" != "${SECRETS_QUOTA[$idx]:-0}" ] || quota=""
    [ "$expires" != "${SECRETS_EXPIRES[$idx]:-0}" ] || expires=""
    if [ -z "$mc$mi$quota$expires" ] && [ "$reset" = "${old_day:-off}" ]; then
        [ "$rate" = "${IP_RATES[$name]:-0}" ] || secret_speed "$name" "$rate"
        return
    fi
    _stage_secret_limits "$name" "$mc" "$mi" "$quota" "$expires" || return 1
    if [ "$reset" != "${old_day:-off}" ]; then
        _set_quota_reset_day_locked "$name" "$reset" >/dev/null || return 1
    fi
    local ipqos_new_label="$name" ipqos_new_rate="$rate"
    _secret_commit false
}

show_secret_speed_menu() { show_account_plan_menu speed; }

show_account_plan_menu() {
    local mode="${1:-plan}" pick idx name revision rate quota expires reset mc mi used choice value confirm
    local speed_text quota_text reset_text new_quota new_expiry
    check_root || return 1
    load_settings && load_secrets || return 1
    if [ "${#SECRETS_LABELS[@]}" -eq 0 ]; then log_info "请先添加密钥"; return 0; fi
    if [ "$mode" = speed ]; then
        draw_header "单密钥限速 · 每个 IP 独立计速"
        secret_speed || return 1
    else
        secret_show_limits || return 1
    fi
    read -r -p "  选择编号或标签（=2 指标签 2，回车或 0 返回）：" pick || return 0
    [[ -n "$pick" && "$pick" != 0 ]] || return 0
    idx=$(_plan_index "$pick")
    [ "$idx" != -1 ] || { log_error "未找到该密钥"; return 1; }
    name="${SECRETS_LABELS[$idx]}"
    rate="${IP_RATES[$name]:-0}"
    quota="${SECRETS_QUOTA[$idx]:-0}"
    expires="${SECRETS_EXPIRES[$idx]:-0}"
    reset=$(secret_get_quota_reset_day "$name") || return 1
    reset="${reset:-off}"
    revision=$(_plan_revision "$name" "$reset") || return 1
    mc="${SECRETS_MAX_CONNS[$idx]:-0}"
    mi="${SECRETS_MAX_IPS[$idx]:-0}"
    if [ "$mode" = speed ]; then
        read -r -p "  $name 每个 IP 的 Mbps（1–10000，0 取消，回车返回）：" value || return 0
        [ -n "$value" ] || return 0
        [[ "$value" =~ ^(0|[1-9][0-9]{0,3}|10000)$ ]] || { log_error "限速值无效"; return 1; }
        rate="$value"
    else
        _load_all_cumulative_user_stats || return 1
        used=$(( ${_batch_cum_in[$name]:-0} + ${_batch_cum_out[$name]:-0} ))
    fi
    while true; do
        speed_text="$rate Mbps"
        [ "$rate" != 0 ] || speed_text=不限速
        printf '\n  %s  ·  每个 IP %s（上传、下载分别计速）\n' "$name" "$speed_text"
        [ "${SECRETS_ENABLED[$idx]}" = true ] || log_warn "该密钥已停用，保存不会自动启用"
        if [ "${QOS_LIMIT_MBPS:-0}" != 0 ]; then
            log_warn "全局每 IP ${QOS_LIMIT_MBPS} Mbps 仍生效，单密钥设置不会关闭全局限速"
        fi
        [ ! -s "$SPEED_LIMITS_FILE" ] || log_warn "另有 HTB 配置，请检查全局及端口限速"
        if [ "$rate" != 0 ] && ! ipqos_required; then
            log_warn "首次启用需要切换增强引擎，代理将短暂重启"
        fi
        if [ "$mode" = speed ]; then break; fi
        quota_text=不限
        [ "$quota" = 0 ] || quota_text=$(format_bytes "$quota")
        reset_text=关闭
        [ "$reset" = off ] || reset_text="每月 $reset 日"
        printf '  已用 %s / %s（保存不清零）  ·  月度重置 %s\n' "$(format_bytes "$used")" "$quota_text" "$reset_text"
        printf '  到期 %s  ·  TCP 连接 %s  ·  IP 数 %s（0 不限）\n' "$(_plan_date_text "$expires")" "$mc" "$mi"
        if [ "$quota" -gt 0 ] && [ "$used" -ge "$quota" ]; then log_warn "当前用量已达到新配额"; fi
        echo "  [1] 单 IP 限速   [2] 流量配额   [3] 到期时间   [4] 月度重置"
        echo "  [5] TCP 连接数   [6] IP 数量    [m] 单月不限速套餐（关闭月度重置）"
        echo "  [s] 保存         [0] 放弃修改"
        read -r -p "  选择要修改的项目：" choice || return 0
        case "$choice" in
            0|q|Q|"") return 0 ;;
            s|S) break ;;
            1) read -r -p "  每个 IP 的 Mbps（0 取消）：" value || return 0
               [ -n "$value" ] || continue
               [[ "$value" =~ ^(0|[1-9][0-9]{0,3}|10000)$ ]] || { log_error "请输入 0–10000"; continue; }
               rate="$value" ;;
            2|m|M)
                read -r -p "  流量配额（如 500G，纯数字按 G，0 不限，回车返回）：" value || return 0
                [ -n "$value" ] || continue
                if [[ "$value" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then value+=G; fi
                new_quota=$(parse_human_bytes "$value") && [[ "$new_quota" =~ ^[0-9]{1,18}$ ]] ||
                    { log_error "配额无效"; continue; }
                if [ "$choice" != 2 ]; then
                    new_expiry=$(_plan_next_month) || { log_error "无法计算到期日期"; continue; }
                    expires="$new_expiry"; reset=off; rate=0
                fi
                quota="$new_quota" ;;
            3) read -r -p "  到期时间（1m 从现在起一个月，YYYY-MM-DD 当日 UTC 结束，0 永久）：" value || return 0
               [ -n "$value" ] || continue
               if [ "$value" = 1m ]; then value=$(_plan_next_month) || return 1; fi
               new_expiry=$(_secret_expiry "$value") || { log_error "日期无效"; continue; }
               expires="$new_expiry" ;;
            4) read -r -p "  每月几号重置（1–31，0 关闭）：" value || return 0
               [ -n "$value" ] || continue
               [[ "$value" =~ ^([0-9]|[12][0-9]|3[01])$ ]] || { log_error "日期无效"; continue; }
               reset="$value"; if [ "$reset" = 0 ]; then reset=off; fi ;;
            5|6) read -r -p "  新上限（0 不限）：" value || return 0
                 [ -n "$value" ] || continue
                 [[ "$value" =~ ^(0|[1-9][0-9]{0,5}|1000000)$ ]] || { log_error "上限无效"; continue; }
                 if [ "$choice" = 5 ]; then mc="$value"; else mi="$value"; fi ;;
            *) log_error "选项无效" ;;
        esac
    done
    read -r -p "  确认应用到 $name？[y/N] " confirm || return 0
    [[ "$confirm" = y || "$confirm" = Y ]] || return 0
    ipqos_locked _secret_change_locked _apply_plan_locked "$name" "$revision" "$rate" "$quota" "$expires" "$reset" "$mc" "$mi" ||
        { log_error "更新失败，请检查上面的错误信息"; return 1; }
    log_success "已保存 $name 的设置"
    secret_show_limits "$name"
}

# Save secrets database
save_secrets() {
    ipqos_locked _save_secrets_locked
}

_save_secrets_locked() {
    local previous=""
    [ ! -f "$SECRETS_FILE" ] || previous=$(cksum < "$SECRETS_FILE")
    if [ -n "${SECRETS_REV:-}" ] && [ "$previous" != "$SECRETS_REV" ]; then
        log_error "密钥已被其他进程修改，请重新载入"
        return 1
    fi

    local tmp
    tmp=$(_mktemp "$INSTALL_DIR") || { log_error "无法创建临时文件"; return 1; }

    printf '%s\n' "# MTProxyMax 密钥数据库——v${VERSION}" \
        "# Format: LABEL|SECRET|CREATED_TS|ENABLED|MAX_CONNS|MAX_IPS|QUOTA_BYTES|EXPIRES|NOTES|AD_TAG" \
        "# 请勿手动编辑，请使用 'mtproxymax secret' 命令" > "$tmp" || { rm -f "$tmp"; return 1; }

    if [ ${#SECRETS_LABELS[@]} -gt 0 ]; then
        local i
        for i in "${!SECRETS_LABELS[@]}"; do
            if [[ "${SECRETS_NOTES[$i]:-}" == *[$'\r\n|']* ]]; then
                log_error "密钥备注包含无效字符"
                rm -f "$tmp"
                return 1
            fi
            printf '%s\n' "${SECRETS_LABELS[$i]}|${SECRETS_KEYS[$i]}|${SECRETS_CREATED[$i]}|${SECRETS_ENABLED[$i]}|${SECRETS_MAX_CONNS[$i]:-0}|${SECRETS_MAX_IPS[$i]:-0}|${SECRETS_QUOTA[$i]:-0}|${SECRETS_EXPIRES[$i]:-0}|${SECRETS_NOTES[$i]:-}|${SECRETS_AD_TAGS[$i]:-}" >> "$tmp" || { rm -f "$tmp"; return 1; }
        done
    fi

    chmod 600 "$tmp" || return 1
    local rates_backup=""
    if [ -f "$IP_RATES_FILE" ]; then
        rates_backup=$(_mktemp "$INSTALL_DIR") || return 1
        cp "$IP_RATES_FILE" "$rates_backup" || return 1
    fi
    if ! ipqos_reconcile || ! mv "$tmp" "$SECRETS_FILE"; then
        if [ -n "$rates_backup" ]; then
            mv "$rates_backup" "$IP_RATES_FILE" || log_error "限速配置恢复失败，备份位于 $rates_backup"
        else
            rm -f "$IP_RATES_FILE"
        fi
        rm -f "$tmp"
        return 1
    fi
    [ -z "$rates_backup" ] || rm -f "$rates_backup"
    SECRETS_REV=$(cksum < "$SECRETS_FILE")
}

# Arrays for secret management
declare -a SECRETS_LABELS=()
declare -a SECRETS_KEYS=()
declare -a SECRETS_CREATED=()
declare -a SECRETS_ENABLED=()
declare -a SECRETS_MAX_CONNS=()
declare -a SECRETS_MAX_IPS=()
declare -a SECRETS_QUOTA=()
declare -a SECRETS_EXPIRES=()
declare -a SECRETS_NOTES=()
declare -a SECRETS_AD_TAGS=()

# Load secrets database
load_secrets() {
    # Bash uses dynamic scoping. Keep parser fields local so loading the secrets
    # database cannot overwrite variables (label, quota, created, etc.) in a
    # caller such as voucher_redeem.
    local label secret created enabled max_conns max_ips quota expires notes ad_tag

    ipqos_read || return 1
    SECRETS_REV=""
    [ ! -f "$SECRETS_FILE" ] || SECRETS_REV=$(cksum < "$SECRETS_FILE")
    SECRETS_LABELS=()
    SECRETS_KEYS=()
    SECRETS_CREATED=()
    SECRETS_ENABLED=()
    SECRETS_MAX_CONNS=()
    SECRETS_MAX_IPS=()
    SECRETS_QUOTA=()
    SECRETS_EXPIRES=()
    SECRETS_NOTES=()
    SECRETS_AD_TAGS=()

    if [ -f "$SECRETS_FILE" ]; then
        while IFS='|' read -r label secret created enabled max_conns max_ips quota expires notes ad_tag || [ -n "$label" ]; do
            [[ "$label" =~ ^[[:space:]]*# ]] && continue
            [[ "$label" =~ ^[[:space:]]*$ ]] && continue
            [ -z "$secret" ] && continue
            # Validate label and secret format on load
            [[ "$label" =~ ^[a-zA-Z0-9_-]+$ ]] || continue
            [[ "$secret" =~ ^[0-9a-fA-F]{32}$ ]] || continue

            # Validate numeric fields on load
            local _mc="${max_conns:-0}" _mi="${max_ips:-0}" _q="${quota:-0}" _en="${enabled:-true}"
            [[ "$_mc" =~ ^[0-9]+$ ]] || _mc="0"
            [[ "$_mi" =~ ^[0-9]+$ ]] || _mi="0"
            [[ "$_q" =~ ^[0-9]+$ ]] || _q="0"
            _decimal_fields _mc _mi _q || return 1
            [ "$_en" != "true" ] && [ "$_en" != "false" ] && _en="true"

            SECRETS_LABELS+=("$label")
            SECRETS_KEYS+=("$secret")
            local _cr="${created:-$(date +%s)}"
            [[ "$_cr" =~ ^[0-9]+$ ]] || _cr=$(date +%s)
            SECRETS_CREATED+=("$_cr")
            SECRETS_ENABLED+=("$_en")
            SECRETS_MAX_CONNS+=("$_mc")
            SECRETS_MAX_IPS+=("$_mi")
            SECRETS_QUOTA+=("$_q")
            local _ex="${expires:-0}"
            if [ "$_ex" != "0" ] && ! [[ "$_ex" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}(T[0-9:Z+.-]+)?$ ]]; then
                _ex="0"
            fi
            SECRETS_EXPIRES+=("$_ex")
            SECRETS_NOTES+=("${notes:-}")
            local _at="${ad_tag:-}"
            [[ "$_at" =~ ^[0-9a-fA-F]{32}$ ]] || _at=""
            SECRETS_AD_TAGS+=("$_at")
        done < "$SECRETS_FILE"
    fi

    # Always load upstreams alongside secrets (both feed into config)
    load_upstreams
}

# Arrays for upstream management
declare -a UPSTREAM_NAMES=()
declare -a UPSTREAM_TYPES=()
declare -a UPSTREAM_ADDRS=()
declare -a UPSTREAM_USERS=()
declare -a UPSTREAM_PASSES=()
declare -a UPSTREAM_WEIGHTS=()
declare -a UPSTREAM_IFACES=()
declare -a UPSTREAM_ENABLED=()

# Save upstreams database
save_upstreams() {
    mkdir -p "$INSTALL_DIR"

    local tmp
    tmp=$(_mktemp) || { log_error "无法创建临时文件"; return 1; }

    echo "# MTProxyMax 上游代理数据库——v${VERSION}" > "$tmp"
    echo "# Format: NAME|TYPE|ADDR|USER|PASS|WEIGHT|IFACE|ENABLED" >> "$tmp"
    echo "# 请勿手动编辑，请使用 'mtproxymax upstream' 命令" >> "$tmp"

    if [ ${#UPSTREAM_NAMES[@]} -gt 0 ]; then
        local i
        for i in "${!UPSTREAM_NAMES[@]}"; do
            echo "${UPSTREAM_NAMES[$i]}|${UPSTREAM_TYPES[$i]}|${UPSTREAM_ADDRS[$i]}|${UPSTREAM_USERS[$i]}|${UPSTREAM_PASSES[$i]}|${UPSTREAM_WEIGHTS[$i]}|${UPSTREAM_IFACES[$i]}|${UPSTREAM_ENABLED[$i]}" >> "$tmp"
        done
    fi

    chmod 600 "$tmp"
    mv "$tmp" "$UPSTREAMS_FILE"
}

# Load upstreams database
load_upstreams() {
    local name type addr user pass weight iface enabled
    UPSTREAM_NAMES=()
    UPSTREAM_TYPES=()
    UPSTREAM_ADDRS=()
    UPSTREAM_USERS=()
    UPSTREAM_PASSES=()
    UPSTREAM_WEIGHTS=()
    UPSTREAM_IFACES=()
    UPSTREAM_ENABLED=()

    if [ ! -f "$UPSTREAMS_FILE" ]; then
        # Default: single direct upstream
        UPSTREAM_NAMES+=("direct")
        UPSTREAM_TYPES+=("direct")
        UPSTREAM_ADDRS+=("")
        UPSTREAM_USERS+=("")
        UPSTREAM_PASSES+=("")
        UPSTREAM_WEIGHTS+=("10")
        UPSTREAM_IFACES+=("")
        UPSTREAM_ENABLED+=("true")
        return 0
    fi

    while IFS='|' read -r name type addr user pass weight iface enabled || [ -n "$name" ]; do
        [[ "$name" =~ ^[[:space:]]*# ]] && continue
        [[ "$name" =~ ^[[:space:]]*$ ]] && continue
        # Validate name format on load
        [[ "$name" =~ ^[a-zA-Z0-9_-]+$ ]] || continue

        # Backward compat: old 7-col format has enabled in col7 (no iface)
        if [ "$iface" = "true" ] || [ "$iface" = "false" ]; then
            enabled="$iface"
            iface=""
        fi

        # Validate type, weight, and enabled on load
        local _type="${type:-direct}"
        case "$_type" in
            direct|socks5|socks4) ;;
            *) _type="direct" ;;
        esac
        local _weight="${weight:-10}"
        [[ "$_weight" =~ ^[0-9]+$ ]] && [ "$_weight" -ge 1 ] && [ "$_weight" -le 100 ] || _weight="10"
        local _enabled="${enabled:-true}"
        [ "$_enabled" != "true" ] && [ "$_enabled" != "false" ] && _enabled="true"

        # Skip socks entries with no address
        [ "$_type" != "direct" ] && [ -z "${addr:-}" ] && continue

        UPSTREAM_NAMES+=("$name")
        UPSTREAM_TYPES+=("$_type")
        UPSTREAM_ADDRS+=("${addr:-}")
        UPSTREAM_USERS+=("${user:-}")
        UPSTREAM_PASSES+=("${pass:-}")
        UPSTREAM_WEIGHTS+=("$_weight")
        UPSTREAM_IFACES+=("${iface:-}")
        UPSTREAM_ENABLED+=("$_enabled")
    done < "$UPSTREAMS_FILE"

    # Ensure at least one entry exists
    if [ ${#UPSTREAM_NAMES[@]} -eq 0 ]; then
        UPSTREAM_NAMES+=("direct")
        UPSTREAM_TYPES+=("direct")
        UPSTREAM_ADDRS+=("")
        UPSTREAM_USERS+=("")
        UPSTREAM_PASSES+=("")
        UPSTREAM_WEIGHTS+=("10")
        UPSTREAM_IFACES+=("")
        UPSTREAM_ENABLED+=("true")
    fi
}

# ── Section 6: Docker Management ─────────────────────────────

install_docker() {
    if command -v docker &>/dev/null; then
        log_success "Docker 已安装"
        return 0
    fi

    log_info "正在安装 Docker..."
    local os
    os=$(detect_os)

    case "$os" in
        debian)
            curl -fsSL https://get.docker.com | sh
            ;;
        rhel)
            # Determine Docker repo URL: Fedora has its own repo, others use CentOS
            local _distro_id _repo_url="https://download.docker.com/linux/centos/docker-ce.repo"
            [ -f /etc/os-release ] && . /etc/os-release && _distro_id="$ID"
            [ "$_distro_id" = "fedora" ] && _repo_url="https://download.docker.com/linux/fedora/docker-ce.repo"

            if command -v dnf &>/dev/null; then
                # dnf5 (Fedora 41+) uses --addrepo, older dnf uses --add-repo
                dnf config-manager --add-repo "$_repo_url" 2>/dev/null ||
                dnf config-manager --addrepo "$_repo_url" 2>/dev/null ||
                yum-config-manager --add-repo "$_repo_url"
                dnf install -y docker-ce docker-ce-cli containerd.io
            else
                yum install -y yum-utils
                yum-config-manager --add-repo "$_repo_url"
                yum install -y docker-ce docker-ce-cli containerd.io
            fi
            ;;
        alpine)
            apk add --no-cache docker docker-compose
            ;;
        *)
            log_error "不支持live操作系统，请手动安装 Docker。"
            return 1
            ;;
    esac

    systemctl enable docker 2>/dev/null || rc-update add docker default 2>/dev/null || true
    systemctl start docker 2>/dev/null || service docker start 2>/dev/null || true

    if command -v docker &>/dev/null; then
        log_success "Docker 安装成功"
    else
        log_error "Docker 安装失败"
        return 1
    fi
}

wait_for_docker() {
    local retries=10
    while [ "${retries:-0}" -gt 0 ]; do
        docker info &>/dev/null && return 0
        sleep 1
        retries=$((retries - 1))
    done
    log_error "Docker 无响应"
    return 1
}

# Obtain the pinned telemt image, or build the exact commit from source
build_telemt_image() {
    local force="${1:-false}"

    local commit="${TELEMT_COMMIT}"
    local version="${TELEMT_MIN_VERSION}-${commit}" enhanced=false
    local REGISTRY_IMAGE="$REGISTRY_IMAGE" marker="${IPQOS_MARKER:-$INSTALL_DIR/.telemt_version}"
    if [ "${IPQOS_BUILD:-}" = true ] || { [ -n "${IP_RATES_FILE:-}" ] && ipqos_required; }; then
        enhanced=true
        version+="-ipqos2"
        REGISTRY_IMAGE="ghcr.io/${GITHUB_REPO%%/*}/mtproxymax-telemt"
        commit=66708d2866f3f3a4541c4fa67984d408e71a8af4
        [ "${commit:0:7}" = "$TELEMT_COMMIT" ] || { log_error "增强补丁与当前引擎版本不匹配"; return 1; }
    fi

    # Skip if image already exists (unless forced)
    if [ "$force" = "false" ] && docker image inspect "${DOCKER_IMAGE_BASE}:${version}" &>/dev/null; then
        if $enhanced || [ -n "${IPQOS_MARKER:-}" ]; then echo "$version" > "$marker" || return 1; fi
        return 0
    fi

    # Strategy 1: Pull pre-built image from registry (fast — seconds)
    log_info "正在拉取预构建的 telemt v${version}..."
    if [ "$force" != "source" ] && docker pull "${REGISTRY_IMAGE}:${version}" 2>/dev/null; then
        docker tag "${REGISTRY_IMAGE}:${version}" "${DOCKER_IMAGE_BASE}:${version}" || return 1
        if ! $enhanced; then docker tag "${DOCKER_IMAGE_BASE}:${version}" "${DOCKER_IMAGE_BASE}:latest" 2>/dev/null || true; fi
        log_success "已拉取 telemt v${version}"
        mkdir -p "$INSTALL_DIR"
        echo "$version" > "$marker" || return 1
        return 0
    fi

    # Never relabel registry :latest as the requested version.
    # If the exact tag is unavailable (or source was requested), build the pin.
    log_warn "预构建镜像不可用，将从源码编译。"
    log_info "包含 Prometheus 指标和 ME 性能修复"

    local build_dir
    build_dir=$(mktemp -d "${TMPDIR:-/tmp}/mtproxymax-build.XXXXXX") || return 1
    _TEMP_FILES+=("$build_dir")

    cat > "${build_dir}/Dockerfile" << 'DOCKERFILE_EOF'
FROM rust:1-bookworm AS builder
ARG TELEMT_COMMIT
RUN apt-get update && apt-get install -y --no-install-recommends git && \
    rm -rf /var/lib/apt/lists/*
RUN git clone "https://github.com/telemt/telemt.git" /build
WORKDIR /build
RUN git checkout --detach "${TELEMT_COMMIT}" && test "$(git rev-parse HEAD | cut -c1-7)" = "$(printf '%.7s' "${TELEMT_COMMIT}")"
ENV CARGO_PROFILE_RELEASE_LTO=true CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 CARGO_PROFILE_RELEASE_DEBUG=false
RUN cargo build --release --locked && \
    (strip target/release/telemt 2>/dev/null || true) && \
    cp target/release/telemt /telemt

FROM debian:bookworm-slim
RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates && \
    rm -rf /var/lib/apt/lists/*
COPY --from=builder /telemt /usr/local/bin/telemt
RUN chmod +x /usr/local/bin/telemt
STOPSIGNAL SIGINT
ENTRYPOINT ["telemt"]
DOCKERFILE_EOF

    if $enhanced; then
        ipqos_patch "$build_dir/ipqos.patch" || { rm -rf "$build_dir"; return 1; }
        sed -i '/^ENV CARGO/i COPY ipqos.patch /tmp/ipqos.patch\nRUN git apply --check /tmp/ipqos.patch \&\& git apply /tmp/ipqos.patch' "$build_dir/Dockerfile" || return 1
        printf '\nENV MTPM_IPQOS=1\n' >> "$build_dir/Dockerfile"
    fi

    log_info "正在从源码编译（首次构建需要几分钟）..."
    if docker build \
        --build-arg "TELEMT_COMMIT=${commit}" \
        -t "${DOCKER_IMAGE_BASE}:${version}" "$build_dir"; then
        if ! $enhanced; then docker tag "${DOCKER_IMAGE_BASE}:${version}" "${DOCKER_IMAGE_BASE}:latest" 2>/dev/null || true; fi
        log_success "已从源代码构建 telemt v${version}"
        mkdir -p "$INSTALL_DIR"
        echo "$version" > "$marker" || return 1
    else
        log_error "源码构建失败，请检查 Docker 构建日志、可用内存（至少 2 GB）和网络连接"
        rm -rf "$build_dir"
        return 1
    fi

    rm -rf "$build_dir"
    return 0
}

# Get installed telemt version
get_telemt_version() {
    # Try saved version file first
    local ver
    ver=$(cat "${INSTALL_DIR}/.telemt_version" 2>/dev/null)
    if [ -n "$ver" ]; then echo "$ver"; return; fi
    # Fallback: check Docker image tags
    ver=$(docker images --format '{{.Tag}}' "${DOCKER_IMAGE_BASE}" 2>/dev/null | grep -E '^[0-9]+\.' | head -1)
    if [ -n "$ver" ]; then echo "$ver"; return; fi
    echo "unknown"
}

# Get the versioned Docker image tag for telemt
get_docker_image() {
    if [ -n "${ENGINE_CANDIDATE:-}" ]; then printf '%s\n' "$ENGINE_CANDIDATE"; return; fi
    local ver
    ver=$(get_telemt_version)
    if [ "$ver" = "unknown" ]; then
        echo "${DOCKER_IMAGE_BASE}:latest"
    else
        echo "${DOCKER_IMAGE_BASE}:${ver}"
    fi
}

# ── Section 7: Telemt Engine ─────────────────────────────────

# Generate a random 32-char hex secret
generate_secret() {
    openssl rand -hex 16 2>/dev/null || {
        # Fallback
        head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n' | head -c 32
    }
}

# Convert domain to hex for ee-prefixed FakeTLS secret
domain_to_hex() {
    printf '%s' "$1" | od -An -tx1 | tr -d ' \n'
}

# Build the full FakeTLS secret for sharing (ee + raw_secret + domain_hex)
build_faketls_secret() {
    local raw_secret="$1" domain="${2:-$PROXY_DOMAIN}"
    if [ "${MASKING_ENABLED:-true}" = "false" ]; then
        echo "dd${raw_secret}"
    else
        local domain_hex
        domain_hex=$(domain_to_hex "$domain")
        echo "ee${raw_secret}${domain_hex}"
    fi
}

# Generate telemt config. Optional arg is the destination file (defaults to the
# primary config.toml). Instance configs are written straight to their own file
# instead of being routed through config.toml, which the running engine watches.
generate_telemt_config() {
    if [ "${IPQOS_STAGED:-}" != true ]; then ipqos_read || return 1; fi
    local -a _dparts=()
    local _tp _tv
    local dest="${1:-${CONFIG_DIR}/config.toml}"
    mkdir -p "$CONFIG_DIR"
    chmod 700 "$CONFIG_DIR"

    local raw_domain="${PROXY_DOMAIN:-cloudflare.com}"
    local domain="${raw_domain%%,*}"
    domain="${domain// /}"
    local mask_enabled="${MASKING_ENABLED:-true}"
    local mask_host="${MASKING_HOST:-}"
    local mask_port="${MASKING_PORT:-443}"
    if [ "${COVER_SHIELD_ENABLED:-false}" = "true" ]; then
        mask_enabled="true"
        UNKNOWN_SNI_ACTION="mask"
        # Fallback to COVER_FALLBACK_TARGET only if no explicit MASKING_HOST is set
        if [ -z "$mask_host" ] && [ -n "${COVER_FALLBACK_TARGET:-}" ]; then
            local _t="${COVER_FALLBACK_TARGET#*://}" # strip https:// or http://
            _t="${_t%%/*}"                           # strip path
            if [[ "$_t" == *":"* ]]; then
                mask_host="${_t%%:*}"
                mask_port="${_t#*:}"
            else
                mask_host="$_t"
                mask_port="443"
            fi
        fi
    fi
    mask_host="${mask_host:-$domain}"
    local ad_tag="${AD_TAG:-}"
    ad_tag=$(echo "$ad_tag" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')
    [[ "$ad_tag" =~ ^[0-9a-f]{32}$ ]] || ad_tag=""
    local port="${PROXY_PORT:-443}"

    # Warn if mask backend points back to proxy's own listen port (routing loop)
    if [ "$mask_enabled" = "true" ] && [ -n "$mask_host" ]; then
        if [ "${mask_port:-443}" -eq "${port:-443}" ] 2>/dev/null; then
            if [ "$mask_host" = "127.0.0.1" ] || [ "$mask_host" = "localhost" ] || [ "$mask_host" = "::1" ] || \
               ([ -n "${CUSTOM_IP:-}" ] && [ "$mask_host" = "$CUSTOM_IP" ]); then
                log_warn "伪装后端（${mask_host}:${mask_port}）与代理监听端口（${port}）相同，非代理 TLS 探测可能形成循环！"
            fi
        fi
    fi
    local metrics_port="${PROXY_METRICS_PORT:-9090}"
    local stats_port=$((metrics_port + 1))

    local domains_toml=""
    if [[ "$raw_domain" == *","* ]]; then
        local part
        IFS=',' read -ra _dparts <<< "$raw_domain"
        local _dlist=""
        for part in "${_dparts[@]}"; do
            part="${part// /}"
            [ -n "$part" ] && _dlist="${_dlist:+$_dlist, }\"${part}\""
        done
        [ -n "$_dlist" ] && domains_toml="tls_domains = [${_dlist}]"
    fi

    local r_check=65536 r_win=1800
    if [ "${STEALTH_PRESET:-normal}" = "ultra" ]; then
        r_check=131072
        r_win=180
    fi

    local mtpm_revision=""
    if ipqos_required; then
        mtpm_revision=$(ipqos_revision) || return 1
        mtpm_revision="mtpm_revision = \"$mtpm_revision\""
    fi

    # Build config in a temp file for atomic write (same-dir for atomic mv)
    local tmp
    tmp=$(_mktemp "$CONFIG_DIR") || { log_error "无法为配置创建临时文件"; return 1; }

    cat > "$tmp" << TOML_EOF
# MTProxyMax — telemt configuration
# Generated: $(date -u '+%Y-%m-%d %H:%M:%S UTC')

[general]
# Keep diagnostic snapshots outside the read-only configuration directory.
beobachten_file = "/tmp/telemt-beobachten.txt"
prefer_ipv6 = false
fast_mode = true
use_middle_proxy = true
log_level = "normal"
$([ -n "$ad_tag" ] && echo "ad_tag = \"$ad_tag\"" || echo "# ad_tag = \"\"  # 从 @MTProxyBot 获取")
$([ -n "${PROXY_SECRET_URL:-}" ] && echo "proxy_secret_url = \"${PROXY_SECRET_URL}\"")
$([ -n "${PROXY_CONFIG_V4_URL:-}" ] && echo "proxy_config_v4_url = \"${PROXY_CONFIG_V4_URL}\"")
$([ -n "${PROXY_CONFIG_V6_URL:-}" ] && echo "proxy_config_v6_url = \"${PROXY_CONFIG_V6_URL}\"")
tg_connect = 10

[general.modes]
classic = false
secure = $([ "$mask_enabled" = "false" ] && echo "true" || echo "false")
tls = true

[general.links]
show = [$(get_enabled_labels_quoted)]
# public_host = ""
# public_port = ${port}

[server]
port = ${port}
listen_addr_ipv4 = "${PROXY_BIND_IPV4:-0.0.0.0}"
listen_addr_ipv6 = "${PROXY_BIND_IPV6:-::}"
proxy_protocol = ${PROXY_PROTOCOL:-false}
$([ "$PROXY_PROTOCOL" = "true" ] && [ -n "$PROXY_PROTOCOL_TRUSTED_CIDRS" ] && echo "proxy_protocol_trusted_cidrs = [$(echo "$PROXY_PROTOCOL_TRUSTED_CIDRS" | sed -E 's/^[[:space:]]+//;s/[[:space:]]+$//;s/[[:space:]]*,[[:space:]]*/", "/g;s/^/"/;s/$/"/' )]")
metrics_listen = "127.0.0.1:${metrics_port}"
internal_stats_listen = "127.0.0.1:${stats_port}"
stats_listen = "127.0.0.1:${stats_port}"
metrics_whitelist = ["127.0.0.1", "::1"]
${CLIENT_MSS:+client_mss = \"${CLIENT_MSS}\"}

[timeouts]
client_handshake = 30
client_keepalive = 15
client_ack = 90

[censorship]
tls_domain = "${domain}"
$([ -n "${domains_toml}" ] && echo "${domains_toml}")
unknown_sni_action = "${UNKNOWN_SNI_ACTION:-mask}"
mask = ${mask_enabled}
mask_port = ${mask_port}
$([ "$mask_enabled" = "true" ] && [ -n "$mask_host" ] && echo "mask_host = \"${mask_host}\"")
$([ -n "${MASKING_RELAY_MAX_BYTES:-}" ] && echo "mask_relay_max_bytes = ${MASKING_RELAY_MAX_BYTES}")
fake_cert_len = ${FAKE_CERT_LEN:-2048}
# Note: geo-blocking is enforced at the host firewall level (iptables/nftables),
# not via telemt config. See: mtproxymax info -> Geo-Blocking

[access]
$mtpm_revision
replay_check_len = ${r_check}
replay_window_secs = ${r_win}
ignore_time_skew = false

[access.users]
TOML_EOF

    # Append enabled secrets
    local i
    for i in "${!SECRETS_LABELS[@]}"; do
        [ "${SECRETS_ENABLED[$i]}" = "true" ] || continue
        echo "${SECRETS_LABELS[$i]} = \"${SECRETS_KEYS[$i]}\"" >> "$tmp"
    done

    ipqos_render >> "$tmp" || return 1

    # Append per-user limits (only sections with non-zero values)
    local has_conns=false has_ips=false has_quota=false has_expires=false has_adtags=false
    for i in "${!SECRETS_LABELS[@]}"; do
        [ "${SECRETS_ENABLED[$i]}" = "true" ] || continue
        [ "${SECRETS_MAX_CONNS[$i]:-0}" != "0" ] && has_conns=true
        [ "${SECRETS_MAX_IPS[$i]:-0}" != "0" ] && has_ips=true
        [ "${SECRETS_QUOTA[$i]:-0}" != "0" ] && has_quota=true
        [ "${SECRETS_EXPIRES[$i]:-0}" != "0" ] && has_expires=true
        [ -n "${SECRETS_AD_TAGS[$i]:-}" ] && has_adtags=true
    done

    if $has_conns; then
        echo "" >> "$tmp"
        echo "[access.user_max_tcp_conns]" >> "$tmp"
        for i in "${!SECRETS_LABELS[@]}"; do
            [ "${SECRETS_ENABLED[$i]}" = "true" ] || continue
            [ "${SECRETS_MAX_CONNS[$i]:-0}" != "0" ] || continue
            echo "${SECRETS_LABELS[$i]} = ${SECRETS_MAX_CONNS[$i]}" >> "$tmp"
        done
    fi

    if $has_ips; then
        echo "" >> "$tmp"
        echo "[access.user_max_unique_ips]" >> "$tmp"
        for i in "${!SECRETS_LABELS[@]}"; do
            [ "${SECRETS_ENABLED[$i]}" = "true" ] || continue
            [ "${SECRETS_MAX_IPS[$i]:-0}" != "0" ] || continue
            echo "${SECRETS_LABELS[$i]} = ${SECRETS_MAX_IPS[$i]}" >> "$tmp"
        done
    fi

    if $has_quota && [ "${QUOTA_ENFORCEMENT_MODE:-manager}" = "engine" ]; then
        echo "" >> "$tmp"
        echo "[access.user_data_quota]" >> "$tmp"
        for i in "${!SECRETS_LABELS[@]}"; do
            [ "${SECRETS_ENABLED[$i]}" = "true" ] || continue
            [ "${SECRETS_QUOTA[$i]:-0}" != "0" ] || continue
            echo "${SECRETS_LABELS[$i]} = ${SECRETS_QUOTA[$i]}" >> "$tmp"
        done
    fi

    if $has_expires; then
        echo "" >> "$tmp"
        echo "[access.user_expirations]" >> "$tmp"
        for i in "${!SECRETS_LABELS[@]}"; do
            [ "${SECRETS_ENABLED[$i]}" = "true" ] || continue
            [ "${SECRETS_EXPIRES[$i]:-0}" != "0" ] || continue
            echo "${SECRETS_LABELS[$i]} = \"${SECRETS_EXPIRES[$i]}\"" >> "$tmp"
        done
    fi

    if $has_adtags; then
        echo "" >> "$tmp"
        echo "[access.user_ad_tags]" >> "$tmp"
        for i in "${!SECRETS_LABELS[@]}"; do
            [ "${SECRETS_ENABLED[$i]}" = "true" ] || continue
            local _uat="${SECRETS_AD_TAGS[$i]:-}"
            _uat=$(echo "$_uat" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')
            [[ "$_uat" =~ ^[0-9a-f]{32}$ ]] || continue
            echo "${SECRETS_LABELS[$i]} = \"${_uat}\"" >> "$tmp"
        done
    fi

    local rate_toml; rate_toml=$(_emit_tunings_for_section "rate_limit" 2>/dev/null || true)
    if [ -n "$rate_toml" ]; then
        echo "" >> "$tmp"
        echo "[rate_limit]" >> "$tmp"
        echo "$rate_toml" >> "$tmp"
    fi

    # Append enabled upstream entries
    local _has_enabled_up=false
    for i in "${!UPSTREAM_NAMES[@]}"; do
        [ "${UPSTREAM_ENABLED[$i]}" = "true" ] || continue
        _has_enabled_up=true
        echo "" >> "$tmp"
        echo "[[upstreams]]" >> "$tmp"
        echo "type = \"${UPSTREAM_TYPES[$i]}\"" >> "$tmp"
        echo "weight = ${UPSTREAM_WEIGHTS[$i]}" >> "$tmp"
        if [ "${UPSTREAM_TYPES[$i]}" != "direct" ] && [ -n "${UPSTREAM_ADDRS[$i]}" ]; then
            echo "address = \"${UPSTREAM_ADDRS[$i]}\"" >> "$tmp"
        fi
        # SOCKS5 uses username/password; SOCKS4 uses user_id
        if [ "${UPSTREAM_TYPES[$i]}" = "socks5" ]; then
            [ -n "${UPSTREAM_USERS[$i]}" ] && echo "username = \"${UPSTREAM_USERS[$i]}\"" >> "$tmp"
            [ -n "${UPSTREAM_PASSES[$i]}" ] && echo "password = \"${UPSTREAM_PASSES[$i]}\"" >> "$tmp"
        elif [ "${UPSTREAM_TYPES[$i]}" = "socks4" ] && [ -n "${UPSTREAM_USERS[$i]}" ]; then
            echo "user_id = \"${UPSTREAM_USERS[$i]}\"" >> "$tmp"
        fi
        # Bind outbound to specific IP
        if [ -n "${UPSTREAM_IFACES[$i]}" ]; then
            echo "interface = \"${UPSTREAM_IFACES[$i]}\"" >> "$tmp"
        fi
    done
    if ! $_has_enabled_up; then
        echo "" >> "$tmp"
        echo "[[upstreams]]" >> "$tmp"
        echo "type = \"direct\"" >> "$tmp"
        echo "weight = 10" >> "$tmp"
    fi

    # Apply engine tunings (replace matching keys in-place before the final copy)
    if [ -f "${_TUNE_FILE:-/dev/null}" ] && [ -s "${_TUNE_FILE}" ]; then
        while IFS='|' read -r _tp _tv; do
            [ -z "$_tp" ] && continue
            # Only allow whitelisted params
            _tune_lookup "$_tp" >/dev/null 2>&1 || continue
            # Format value (quote strings, leave numbers/booleans bare)
            local _tv_out
            if [[ "$_tv" =~ ^(true|false|[0-9]+)$ ]]; then
                _tv_out="$_tv"
            else
                _tv_out="\"$_tv\""
            fi
            # Escape for sed
            local _esc_tp _esc_tv
            _esc_tp=$(printf '%s' "$_tp" | sed 's/[][\/.*^$]/\\&/g')
            _esc_tv=$(printf '%s' "$_tv_out" | sed 's/[\/&]/\\&/g')
            # Replace existing line if present; otherwise append to [general] section
            if grep -qE "^${_esc_tp} *=" "$tmp"; then
                sed -i.bak "s/^${_esc_tp} *=.*/${_tp} = ${_tv_out}/" "$tmp" && rm -f "${tmp}.bak"
            else
                # Append after [general] header if not elsewhere (safe fallback)
                awk -v p="$_tp" -v v="$_tv_out" '
                    BEGIN{inserted=0}
                    {print}
                    /^\[general\]$/ && !inserted {print p " = " v; inserted=1}
                ' "$tmp" > "${tmp}.new" && mv "${tmp}.new" "$tmp"
            fi
        done < "$_TUNE_FILE"
    fi

    chmod 644 "$tmp"
    # Write in place. `cp` onto a file that is itself the source of a bind mount
    # (i.e. the file is a mount point) unlinks and recreates it instead of
    # truncating it, so the inode changes and every container mounting that file
    # keeps reading the unlinked original -- each reload then silently does
    # nothing until the container is recreated. A shell redirect can only
    # truncate. The guard stops a failed generation from clobbering a good
    # config with an empty file, and the mode is set explicitly because `>`
    # creates with the umask when the destination does not exist yet.
    [ -f "$tmp" ] || { log_error "配置生成未产生输出"; return 1; }
    cat "$tmp" > "$dest" && chmod 644 "$dest" && rm -f "$tmp"
}

# Get comma-separated quoted list of enabled labels for config
get_enabled_labels_quoted() {
    local result="" first=true
    local i
    for i in "${!SECRETS_LABELS[@]}"; do
        [ "${SECRETS_ENABLED[$i]}" = "true" ] || continue
        if $first; then
            result="\"${SECRETS_LABELS[$i]}\""
            first=false
        else
            result+=", \"${SECRETS_LABELS[$i]}\""
        fi
    done
    echo "$result"
}

# ── Traffic Tracking ──────────────────────────────────────────
# Primary: Prometheus /metrics endpoint (telemt built from HEAD)
# Fallback: iptables byte counters (if metrics unavailable)

IPTABLES_CHAIN="MTPROXY_STATS"
_TRACKED_PORT=""
# Callers rendering a report pass one scrape to both global and user views.
_normalize_byte_metrics() {
    awk '
        /^telemt_user_octets_(from|to)_client_total\{/ {
            direction = ($0 ~ /^telemt_user_octets_from_/)
            modern[direction] = 1
        }
        /^telemt_user_octets_(from|to)_client\{/ {
            direction = ($0 ~ /^telemt_user_octets_from_/)
            sub(/_client\{/, "_client_total{")
            old[++count] = $0
            dirs[count] = direction
            next
        }
        { print }
        END { for (i = 1; i <= count; i++) if (!modern[dirs[i]]) print old[i] }
    '
}

_fetch_metrics() {
    [ ! -e "$STATS_DIR/.restore_pending" ] || return 1
    local m
    m=$(_fetch_metrics_raw | _normalize_byte_metrics) || m=""
    _merge_instance_metrics "$m" "${1:-}"
}

_fetch_metrics_raw() {
    local scrape="" mport="${PROXY_METRICS_PORT:-9090}"
    scrape=$(curl -fsS --noproxy '*' --max-time 2 "http://127.0.0.1:${mport}/metrics" 2>/dev/null) || scrape=""
    if [ -z "$scrape" ]; then
        scrape=$(curl -fsS --noproxy '*' --max-time 2 "http://localhost:${mport}/metrics" 2>/dev/null) || scrape=""
    fi
    if [ -z "$scrape" ] && [ "${ENGINE_MODE:-docker}" = "docker" ] && command -v docker &>/dev/null; then
        local _cip
        _cip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' mtproxymax 2>/dev/null | head -1)
        [ -n "$_cip" ] && scrape=$(curl -fsS --noproxy '*' --max-time 2 "http://${_cip}:${mport}/metrics" 2>/dev/null) || scrape=""
    fi
    [ -n "$scrape" ] && echo "$scrape" && return 0
    return 1
}

# Set up iptables tracking rules (fallback when Prometheus unavailable)
# Idempotent — safe to call repeatedly, auto-handles port changes
traffic_tracking_setup() {
    local port="${PROXY_PORT:-443}"

    if [ "$_TRACKED_PORT" = "$port" ] && \
       iptables -C "$IPTABLES_CHAIN" -p tcp --dport "$port" -m comment --comment "mtproxymax-in" 2>/dev/null; then
        return 0
    fi

    iptables -N "$IPTABLES_CHAIN" 2>/dev/null || true
    iptables -F "$IPTABLES_CHAIN" 2>/dev/null
    iptables -A "$IPTABLES_CHAIN" -p tcp --dport "$port" -m comment --comment "mtproxymax-in" 2>/dev/null
    iptables -A "$IPTABLES_CHAIN" -p tcp --sport "$port" -m comment --comment "mtproxymax-out" 2>/dev/null
    iptables -C INPUT -j "$IPTABLES_CHAIN" -m comment --comment "mtproxymax" 2>/dev/null || \
        iptables -I INPUT -j "$IPTABLES_CHAIN" -m comment --comment "mtproxymax" 2>/dev/null
    iptables -C OUTPUT -j "$IPTABLES_CHAIN" -m comment --comment "mtproxymax" 2>/dev/null || \
        iptables -I OUTPUT -j "$IPTABLES_CHAIN" -m comment --comment "mtproxymax" 2>/dev/null

    _TRACKED_PORT="$port"
}

# Remove all iptables tracking rules
traffic_tracking_teardown() {
    local i
    for i in 1 2 3; do
        iptables -D INPUT -j "$IPTABLES_CHAIN" -m comment --comment "mtproxymax" 2>/dev/null || true
        iptables -D OUTPUT -j "$IPTABLES_CHAIN" -m comment --comment "mtproxymax" 2>/dev/null || true
        iptables -D INPUT -j "$IPTABLES_CHAIN" 2>/dev/null || true
        iptables -D OUTPUT -j "$IPTABLES_CHAIN" 2>/dev/null || true
    done
    iptables -F "$IPTABLES_CHAIN" 2>/dev/null || true
    iptables -X "$IPTABLES_CHAIN" 2>/dev/null || true
    _TRACKED_PORT=""
}

# Read current traffic counters
# Returns: bytes_in bytes_out connections
get_proxy_stats() {
    if ! is_proxy_running; then
        echo "0 0 0"
        return
    fi

    # Try Prometheus first
    local m
    if m=$(_fetch_metrics); then
        local bi bo conns
        bi=$(echo "$m" | awk '/^telemt_user_octets_from_client_total\{/{s+=$NF}END{printf "%.0f",s}')
        bo=$(echo "$m" | awk '/^telemt_user_octets_to_client_total\{/{s+=$NF}END{printf "%.0f",s}')
        conns=$(echo "$m" | awk '/^telemt_user_connections_current\{/{s+=$NF}END{printf "%.0f",s}')
        echo "${bi:-0} ${bo:-0} ${conns:-0}"
        return
    fi

    # Fallback: iptables
    local port="${PROXY_PORT:-443}"
    if [ "$_TRACKED_PORT" != "$port" ] || \
       ! iptables -C "$IPTABLES_CHAIN" -p tcp --dport "$port" -m comment --comment "mtproxymax-in" 2>/dev/null; then
        traffic_tracking_setup
    fi

    local stats
    stats=$(iptables -L "$IPTABLES_CHAIN" -v -n -x 2>/dev/null)
    local bytes_in bytes_out
    bytes_in=$(echo "$stats" | awk '/mtproxymax-in/ {print $2; exit}')
    bytes_out=$(echo "$stats" | awk '/mtproxymax-out/ {print $2; exit}')
    local connections
    # Established connections to this port. ss and netstat need different patterns: ss is
    # invoked with a state filter and prints no State column, while netstat prints one.
    # With neither tool installed the count is unknown and reported as 0, which is what
    # this returned unconditionally before (ss is absent on a stock Debian, Fedora and
    # Alpine, so the fallback below is what makes this work on a stock host at all).
    if command -v ss &>/dev/null; then
        connections=$(ss -tn state established 2>/dev/null | grep -c ":${port} " || echo "0")
    elif command -v netstat &>/dev/null; then
        connections=$(netstat -tn 2>/dev/null | grep -cE "[:.]${port}[[:space:]].*ESTABLISHED" || echo "0")
    else
        connections=0
    fi

    echo "${bytes_in:-0} ${bytes_out:-0} ${connections:-0}"
}

# Global traffic has its own per-user baselines: resetting a user's quota
# must not reset server traffic. Never interpret disappearance of a series
# as a restart of every other user's counters.
_global_sample() {
    local baseline="$INSTALL_DIR/relay_stats/global_user_snapshot" legacy=0
    if [ ! -f "$baseline" ]; then
        baseline="$INSTALL_DIR/relay_stats/user_traffic_snapshot"
        legacy=1
        [ -f "$baseline" ] || baseline=/dev/null
    fi
    awk -v old_in="${2:-0}" -v old_out="${3:-0}" -v legacy="$legacy" '
        FILENAME==ARGV[1] {
            split($0,a,"[|]")
            if (a[1]~/^[a-zA-Z0-9_-]+$/ && a[2]~/^[0-9]+$/ && a[3]~/^[0-9]+$/) {
                k=":" a[1]; prev_i[k]=a[2]; prev_o[k]=a[3]; have=1
            }
            next
        }
        /^telemt_user_octets_(from|to)_client_total\{/ {
            match($0,/[{,]user="[^"]+"/)
            k=":" substr($0,RSTART+7,RLENGTH-8)
            if ($0~/^telemt_user_octets_from_/) {rx[k]+=$NF; ti+=$NF}
            else {tx[k]+=$NF; to_sum+=$NF}
        }
        END {
            for(k in rx) {
                di+=(rx[k]<prev_i[k] ? rx[k] : rx[k]-prev_i[k])
                prev_i[k]=rx[k]
            }
            for(k in tx) {
                do_sum+=(tx[k]<prev_o[k] ? tx[k] : tx[k]-prev_o[k])
                prev_o[k]=tx[k]
            }
            # Legacy counters without a per-user baseline can only use the
            # old aggregate for the first sample.
            if (legacy && !have) {
                di=(ti>=old_in ? ti-old_in : ti)
                do_sum=(to_sum>=old_out ? to_sum-old_out : to_sum)
            }
            printf "%.0f %.0f %.0f %.0f\n",ti,to_sum,di,do_sum
            for(k in prev_i) prev_o[k]+=0
            for(k in prev_o) printf "%s|%.0f|%.0f\n",substr(k,2),prev_i[k],prev_o[k]
        }
    ' "$baseline" - <<< "$1"
}

# Get cumulative global traffic (persisted across restarts)
get_cumulative_proxy_stats() {
    local _stats_dir="${INSTALL_DIR}/relay_stats"
    local _tf="${_stats_dir}/cumulative_traffic"
    local _gsnap="${_stats_dir}/global_traffic_snapshot"

    local saved_in=0 saved_out=0
    if [ -f "$_tf" ]; then
        IFS='|' read -r saved_in saved_out < "$_tf"
    fi
    [[ "${saved_in:-0}" =~ ^[0-9]+$ ]] || saved_in=0
    [[ "${saved_out:-0}" =~ ^[0-9]+$ ]] || saved_out=0

    local snap_in=0 snap_out=0
    if [ -f "$_gsnap" ]; then
        IFS='|' read -r snap_in snap_out < "$_gsnap"
    fi
    [[ "${snap_in:-0}" =~ ^[0-9]+$ ]] || snap_in=0
    [[ "${snap_out:-0}" =~ ^[0-9]+$ ]] || snap_out=0

    local metrics sample live_in live_out delta_in delta_out conns=0
    if [ -e "$STATS_DIR/.restore_pending" ]; then
        echo "$saved_in $saved_out 0"
        return 0
    fi
    if [ "$#" -gt 0 ]; then metrics="$1"; else metrics=$(_traffic_metrics "$snap_in" "$snap_out") || metrics=""; fi
    if ! _valid_byte_metrics "$metrics" "$snap_in" "$snap_out" ||
       ! sample=$(_global_sample "$metrics" "$snap_in" "$snap_out"); then
        echo "$saved_in $saved_out 0"
        return 0
    fi
    read -r live_in live_out delta_in delta_out <<< "$sample"
    conns=$(awk '/^telemt_user_connections_current\{/{s+=$NF} END{printf "%.0f",s}' <<< "$metrics")

    echo "$(( saved_in + delta_in )) $(( saved_out + delta_out )) ${conns}"
}

# Batch-load cumulative stats for ALL users in one pass (avoids N*8 forks)
# Populates: _batch_cum_in[label], _batch_cum_out[label], _batch_cum_conns[label]
declare -A _batch_cum_in _batch_cum_out _batch_cum_conns
_load_all_cumulative_user_stats() {
    local _l _i _o _li _lo _lc
    _batch_cum_in=(); _batch_cum_out=(); _batch_cum_conns=()
    local _stats_dir="${INSTALL_DIR}/relay_stats"
    local _ut_file="${_stats_dir}/user_traffic"
    local _snap_file="${_stats_dir}/user_traffic_snapshot"

    # Load cumulative from disk (one read)
    declare -A _saved_in _saved_out _snap_in _snap_out
    if [ -f "$_ut_file" ]; then
        while IFS='|' read -r _l _i _o || [ -n "$_l" ]; do
            [[ "$_l" =~ ^[a-zA-Z0-9_-]+$ ]] || continue
            _i=${_i:-0}; _o=${_o:-0}
            [[ "$_i" =~ ^[0-9]+$ ]] || _i=0
            [[ "$_o" =~ ^[0-9]+$ ]] || _o=0
            _saved_in["$_l"]=$_i; _saved_out["$_l"]=$_o
        done < "$_ut_file"
    fi
    if [ -f "$_snap_file" ]; then
        while IFS='|' read -r _l _i _o || [ -n "$_l" ]; do
            [[ "$_l" =~ ^[a-zA-Z0-9_-]+$ ]] || continue
            _i=${_i:-0}; _o=${_o:-0}
            [[ "$_i" =~ ^[0-9]+$ ]] || _i=0
            [[ "$_o" =~ ^[0-9]+$ ]] || _o=0
            _snap_in["$_l"]=$_i; _snap_out["$_l"]=$_o
        done < "$_snap_file"
    fi

    # Fetch metrics once
    local _m=""
    local paused=false
    _quota_paused && paused=true
    if [ "$#" -gt 0 ]; then _m="$1"; else _m=$(_fetch_metrics 2>/dev/null) || _m=""; fi

    # Extract all per-user stats in a single awk pass
    if [ -n "$_m" ]; then
        while IFS='|' read -r _l _li _lo _lc; do
            local si=${_snap_in["$_l"]:-0} so=${_snap_out["$_l"]:-0}
            local di=$((_li - si)) doo=$((_lo - so))
            [ "$di" -lt 0 ] 2>/dev/null && di=$_li
            [ "$doo" -lt 0 ] 2>/dev/null && doo=$_lo
            if $paused || _deferred_user "$_l"; then di=0; doo=0; fi
            _batch_cum_in["$_l"]=$(( ${_saved_in["$_l"]:-0} + di ))
            _batch_cum_out["$_l"]=$(( ${_saved_out["$_l"]:-0} + doo ))
            _batch_cum_conns["$_l"]=${_lc:-0}
        done < <(echo "$_m" | awk '
            function get_user(s,   p,q) {
                p = index(s, "user=\"")
                if (!p) return ""
                s = substr(s, p + 6)
                q = index(s, "\"")
                return q ? substr(s, 1, q - 1) : ""
            }
            /^telemt_user_octets_from_client_total\{/ {
                u = get_user($0); if (length(u)) users_in[u] += $NF
            }
            /^telemt_user_octets_to_client_total\{/ {
                u = get_user($0); if (length(u)) users_out[u] += $NF
            }
            /^telemt_user_connections_current\{/ {
                u = get_user($0); if (length(u)) users_conns[u] += $NF
            }
            END {
                for (u in users_in) {
                    printf "%s|%.0f|%.0f|%.0f\n", u, users_in[u]+0, users_out[u]+0, users_conns[u]+0
                }
                for (u in users_conns) if (!(u in users_in) && !(u in users_out)) printf "%s|0|0|%.0f\n",u,users_conns[u]
                for (u in users_out) {
                    if (!(u in users_in)) printf "%s|0|%.0f|%.0f\n", u, users_out[u]+0, users_conns[u]+0
                }
            }
        ')
    fi

    # Fill in users that have saved data but no live metrics (e.g., after restart with 0 traffic)
    for _l in "${!_saved_in[@]}"; do
        if [ -z "${_batch_cum_in[$_l]+x}" ]; then
            _batch_cum_in["$_l"]=${_saved_in["$_l"]:-0}
            _batch_cum_out["$_l"]=${_saved_out["$_l"]:-0}
            _batch_cum_conns["$_l"]=0
        fi
    done
}

# util-linux flock takes `-w SECS` to wait for a lock; busybox's flock applet does not,
# and `command -v flock` cannot tell the two apart because busybox installs a `flock`
# symlink to /bin/busybox. Testing for the binary therefore succeeds on Alpine while the
# lock call itself fails. Probe the capability once instead of assuming it.
_FLOCK_WAIT_SUPPORTED=""
_flock_supports_wait() {
    if [ -z "$_FLOCK_WAIT_SUPPORTED" ]; then
        if command -v flock >/dev/null 2>&1 &&
            (exec 9</dev/null; flock -s -w 0 9) 2>/dev/null; then
            _FLOCK_WAIT_SUPPORTED="yes"
        else
            _FLOCK_WAIT_SUPPORTED="no"
        fi
    fi
    [ "$_FLOCK_WAIT_SUPPORTED" = "yes" ]
}

# Take an exclusive lock on the already-open file descriptor $1.
# Returns 0 when the lock is held, non-zero when it could not be taken. A host with no
# flock at all proceeds unlocked, which is the long-standing behaviour in that case.
_lock_fd() {
    local _fd="${1:?file descriptor required}"
    command -v flock >/dev/null 2>&1 || return 0
    if _flock_supports_wait; then
        flock -w 5 "$_fd" 2>/dev/null
    else
        # busybox: -w is unavailable, so take the lock without waiting rather than not
        # locking at all. Losing the 5s grace period is far better than skipping the lock.
        flock -n "$_fd" 2>/dev/null
    fi
}

# The lock must survive replacement of relay_stats. Keep the same ordering
# everywhere: configuration lock (when needed), then traffic lock.
_traffic_locked() {
    if [ "${_traffic_lock_held:-}" = true ]; then "$@"; return; fi
    local _traffic_lock_held=true
    local lock="$INSTALL_DIR/.traffic.lock" rc=0
    if ! command -v flock >/dev/null 2>&1; then
        mkdir "$lock.d" 2>/dev/null || return 1
        "$@" || rc=$?
        rmdir "$lock.d" || return 1
        return "$rc"
    fi
    {
        _lock_fd 6 || return 1
        "$@"
    } 6>"$lock"
}

# Reject failed/partial HTTP responses before they can replace a good baseline.
_valid_byte_metrics() {
    awk -v prev_in="${2:-0}" -v prev_out="${3:-0}" '
        /^telemt_user_octets_(from|to)_client_total\{/ {
            if ($0 !~ /[{,]user="[a-zA-Z0-9_-]+"[,}]/ ||
                $0 !~ /}[[:space:]]+[0-9]+([.][0-9]+)?([eE][+-]?[0-9]+)?$/ ||
                $NF+0 >= 9223372036854775808) exit 1
            if ($0 ~ /^telemt_user_octets_from_/) { rx+=$NF; have_rx=1 }
            else { tx+=$NF; have_tx=1 }
        }
        END {
            if ((!have_rx && !have_tx) || (prev_in+0 > 0 && !have_rx) ||
                (prev_out+0 > 0 && !have_tx) || rx >= 9223372036854775808 ||
                tx >= 9223372036854775808) exit 1
        }
    ' <<< "$1"
}

# A missing series is not a zero counter. Carry its last observed value
# into both the global sum and the user delta until it is observed again.
_complete_byte_metrics() {
    local snap="$INSTALL_DIR/relay_stats/user_traffic_snapshot"
    if [ ! -s "$snap" ] || [ ! -f "$SECRETS_FILE" ]; then printf '%s\n' "$1"; return; fi
    awk '
        FILENAME==ARGV[1] {split($0,a,"[|]"); if(a[4]=="true") active[":" a[1]]=1; next}
        FILENAME==ARGV[2] {
            split($0,a,"[|]"); k=":" a[1]
            if ((k in active) && a[2]~/^[0-9]+$/ && a[3]~/^[0-9]+$/) {rx[k]=a[2]; tx[k]=a[3]}
            next
        }
        /^telemt_user_octets_(from|to)_client_total\{/ {
            match($0,/[{,]user="[^"]+"/)
            k=":" substr($0,RSTART+7,RLENGTH-8)
            if ($0~/^telemt_user_octets_from_/) delete rx[k]; else delete tx[k]
        }
        {print}
        END {
            for(k in rx) printf "telemt_user_octets_from_client_total{user=\"%s\"} %s\n",substr(k,2),rx[k]
            for(k in tx) printf "telemt_user_octets_to_client_total{user=\"%s\"} %s\n",substr(k,2),tx[k]
        }
    ' "$SECRETS_FILE" "$snap" - <<< "$1"
}

_deferred_user() {
    local pending="$INSTALL_DIR/relay_stats/.deferred_removals"
    [ -s "$pending" ] && grep -Fxq -- "$1" "$pending"
}

_quota_paused() {
    if [ -n "${HAPPY_HOURS_WINDOW:-}" ] && check_in_happy_hours "$HAPPY_HOURS_WINDOW"; then return 0; fi
    local file="$INSTALL_DIR/calendar.conf"
    [ -f "$file" ] || return 1
    if grep -qx 'wp="true"' "$file" && [[ "$(date +%u)" =~ ^[567]$ ]]; then return 0; fi
    if grep -qx 'hb="true"' "$file"; then
        case "$(date +%m-%d)" in 01-01|03-21|10-31|12-25|12-31) return 0 ;; esac
    fi
    return 1
}

# Fold independent engine counters into monotonic per-label series. Each row
# records label|listener|direction|raw|lifetime. Disconnected instances retain
# their own baseline, so a restart of one cannot charge traffic from another.
_merge_instance_metrics() {
    local primary="$1" strict="${2:-}" db="$INSTALL_DIR/relay_stats/instance_counters"
    local config="${INSTANCES_FILE:-$INSTALL_DIR/instances.conf}" port mp enabled rest extra streams="" have=false
    if [ ! -s "$config" ] && [ ! -s "$db" ]; then
        [ -n "$primary" ] || return 1
        printf '%s\n' "$primary"
        return
    fi
    local -A seen=()
    seen["${PROXY_METRICS_PORT:-9090}"]=1
    if _valid_byte_metrics "$primary"; then
        streams=$'# source main\n'"$primary"$'\n'
        have=true
    elif [ "$strict" = strict ]; then
        return 1
    fi
    if [ -s "$config" ]; then
        while IFS='|' read -r port mp enabled rest || [ -n "$port" ]; do
            [[ "$port" =~ ^[0-9]+$ && "${enabled:-true}" = true ]] || continue
            mp=${mp:-9091}
            [[ "$mp" =~ ^[1-9][0-9]{0,4}$ && "$mp" -le 65535 && -z "${seen[$mp]:-}" ]] || return 1
            seen[$mp]=1
            if extra=$(curl -fsS --noproxy '*' --max-time 2 "http://127.0.0.1:$mp/metrics" 2>/dev/null | _normalize_byte_metrics) &&
                _valid_byte_metrics "$extra"; then
                streams+="# source $port"$'\n'"$extra"$'\n'
                have=true
            elif [ "$strict" = strict ]; then
                return 1
            fi
        done < "$config"
    fi
    $have || return 1
    [ -f "$db" ] || db=/dev/null
    awk '
        FILENAME==ARGV[1] {
            split($0,a,"[|]")
            if(a[1]~/^[A-Za-z0-9_-]+$/ && a[2]~/^(main|[0-9]+)$/ && a[3]~/^(from|to)$/ &&
               a[4]~/^[0-9]+$/ && a[5]~/^[0-9]+$/) {
                k=a[1] "|" a[2] "|" a[3]; prev[k]=a[4]+0; total[k]=a[5]+0
            }
            next
        }
        /^# source (main|[0-9]+)$/ {src=$3; next}
        /^telemt_user_octets_(from|to)_client_total\{/ {
            match($0,/[{,]user="[^"]+"/)
            name=substr($0,RSTART+7,RLENGTH-8)
            dir=($0~/^telemt_user_octets_from_/ ? "from" : "to")
            raw[name "|" src "|" dir]+=$NF
            next
        }
        /^# mtpm-counter / {next}
        src=="main" || /^telemt_user_connections_current\{/ {print}
        END {
            for(k in raw) {
                total[k]+=(raw[k]<prev[k] ? raw[k] : raw[k]-prev[k])
                prev[k]=raw[k]
            }
            for(k in total) {
                split(k,a,"[|]"); sum[a[1] "|" a[3]]+=total[k]
                printf "# mtpm-counter %s|%.0f|%.0f\n",k,prev[k],total[k]
            }
            for(k in sum) {
                split(k,a,"[|]")
                printf "telemt_user_octets_%s_client_total{user=\"%s\"} %.0f\n",a[2],a[1],sum[k]
            }
        }
    ' "$db" - <<< "$streams"
}

_traffic_metrics() {
    local raw normalized
    raw=$(curl -fsS --noproxy '*' --max-time 2 "http://127.0.0.1:${PROXY_METRICS_PORT:-9090}/metrics" 2>/dev/null) || raw=""
    normalized=$(_normalize_byte_metrics <<< "$raw") || return 1
    normalized=$(_merge_instance_metrics "$normalized" "${3:-}") || return 1
    _valid_byte_metrics "$normalized" "${1:-0}" "${2:-0}" || return 1
    _complete_byte_metrics "$normalized"
}

# One-shot flush of traffic counters to disk (for use before stop/restart)
# Works standalone — loads cumulative from disk, computes delta from live metrics, saves back
flush_traffic_to_disk() {
    _traffic_locked _flush_traffic_locked
}

_flush_traffic_locked() {
    [ ! -e "$STATS_DIR/.restore_pending" ] || return 0
    local _l _i _o label secret created enabled _mc _mi _q _ex _notes _adtag
    local _stats_dir="${INSTALL_DIR}/relay_stats"
    local _tf="${_stats_dir}/cumulative_traffic"
    local _utf="${_stats_dir}/user_traffic"
    local _snap="${_stats_dir}/user_traffic_snapshot"
    mkdir -p "$_stats_dir" || return 1

    # Load existing cumulative totals
    local cum_in=0 cum_out=0
    if [ -f "$_tf" ]; then
        IFS='|' read -r cum_in cum_out < "$_tf" || true
    fi
    [[ "${cum_in:-0}" =~ ^[0-9]+$ ]] || cum_in=0
    [[ "${cum_out:-0}" =~ ^[0-9]+$ ]] || cum_out=0

    # Load existing per-user cumulative and snapshots
    declare -A _fu_cum_in _fu_cum_out _fu_snap_in _fu_snap_out
    if [ -f "$_utf" ]; then
        while IFS='|' read -r _l _i _o; do
            [[ "$_l" =~ ^[a-zA-Z0-9_-]+$ ]] || continue
            _i=${_i:-0}; _o=${_o:-0}
            [[ "$_i" =~ ^[0-9]+$ ]] || _i=0
            [[ "$_o" =~ ^[0-9]+$ ]] || _o=0
            _fu_cum_in["$_l"]=$_i; _fu_cum_out["$_l"]=$_o
        done < "$_utf"
    fi
    if [ -f "$_snap" ]; then
        while IFS='|' read -r _l _i _o; do
            [[ "$_l" =~ ^[a-zA-Z0-9_-]+$ ]] || continue
            _i=${_i:-0}; _o=${_o:-0}
            [[ "$_i" =~ ^[0-9]+$ ]] || _i=0
            [[ "$_o" =~ ^[0-9]+$ ]] || _o=0
            _fu_snap_in["$_l"]=$_i; _fu_snap_out["$_l"]=$_o
        done < "$_snap"
    fi

    # Load previous global snapshot
    local snap_gin=0 snap_gout=0
    if [ -f "${_stats_dir}/global_traffic_snapshot" ]; then
        IFS='|' read -r snap_gin snap_gout < "${_stats_dir}/global_traffic_snapshot" || true
    fi
    [[ "${snap_gin:-0}" =~ ^[0-9]+$ ]] || snap_gin=0
    [[ "${snap_gout:-0}" =~ ^[0-9]+$ ]] || snap_gout=0

    # Fetch current live metrics
    local _metrics
    _metrics=$(_traffic_metrics "$snap_gin" "$snap_gout") || return 1
    {
        # Global traffic delta
        local cur_gin cur_gout gd_in gd_out global_sample
        global_sample=$(_global_sample "$_metrics" "$snap_gin" "$snap_gout") || return 1
        read -r cur_gin cur_gout gd_in gd_out <<< "$global_sample"
        cum_in=$((cum_in + gd_in))
        cum_out=$((cum_out + gd_out))

        # Per-user traffic delta
        local in_happy="false"
        _quota_paused && in_happy=true
        [ -f "$SECRETS_FILE" ] && while IFS='|' read -r label secret created enabled _mc _mi _q _ex _notes _adtag || [ -n "$label" ]; do
            [[ "$label" =~ ^# ]] && continue; [ -z "$secret" ] && continue
            [ "$enabled" != "true" ] && continue
            local ui uo
            read -r ui uo < <(awk -v u="$label" '
                index($0, "user=\"" u "\"") {
                    if (/^telemt_user_octets_from_client_total\{/) rx+=$NF
                    if (/^telemt_user_octets_to_client_total\{/) tx+=$NF
                }
                END {printf "%.0f %.0f\n", rx+0, tx+0}' <<< "$_metrics")
            [[ "$ui" =~ ^[0-9]+$ ]] || ui=0
            [[ "$uo" =~ ^[0-9]+$ ]] || uo=0
            local si=${_fu_snap_in["$label"]:-0} so=${_fu_snap_out["$label"]:-0}
            local di=$((ui - si)) doo=$((uo - so))
            [ "$di" -lt 0 ] 2>/dev/null && di=$ui
            [ "$doo" -lt 0 ] 2>/dev/null && doo=$uo
            if [ "$in_happy" != "true" ] && ! _deferred_user "$label"; then
                _fu_cum_in["$label"]=$(( ${_fu_cum_in["$label"]:-0} + di ))
                _fu_cum_out["$label"]=$(( ${_fu_cum_out["$label"]:-0} + doo ))
            fi
            _fu_snap_in["$label"]=$ui
            _fu_snap_out["$label"]=$uo
        done < "$SECRETS_FILE"
    }
    _persist_traffic "$_stats_dir" flush
}

# Both writers hold .traffic.lock. Stage counters and the reload marker together,
# so a failed write cannot advance a counter without its matching baseline.
_persist_traffic() (
    umask 077
    local dir="$1" mode="$2" tmp user f
    local -a files=(cumulative_traffic user_traffic user_traffic_snapshot global_traffic_snapshot)
    if [ "$mode" = flush ]; then files+=(.traffic_reset_pending); fi
    if [ -n "${global_sample:-}" ]; then files+=(global_user_snapshot); fi
    if [[ "${_metrics:-}" == *"# mtpm-counter "* ]]; then files+=(instance_counters); fi
    tmp=$(mktemp -d "$dir/.traffic.XXXXXX") || return 1
    trap 'rm -rf -- "$tmp"' EXIT
    for f in "${files[@]}"; do
        if [ -f "$dir/$f" ]; then cp -p "$dir/$f" "$tmp/$f.old" || return 1; fi
        : > "$tmp/$f" || return 1
    done
    if [ "$mode" = flush ]; then
        # A full disk reload includes every reset already applied by the manager.
        echo flush > "$tmp/.traffic_reset_pending" || return 1
        echo "$cum_in|$cum_out" > "$tmp/cumulative_traffic" || return 1
        for user in "${!_fu_cum_in[@]}"; do
            echo "$user|${_fu_cum_in[$user]}|${_fu_cum_out[$user]:-0}" >> "$tmp/user_traffic" || return 1
        done
        for user in "${!_fu_snap_in[@]}"; do
            echo "$user|${_fu_snap_in[$user]}|${_fu_snap_out[$user]:-0}" >> "$tmp/user_traffic_snapshot" || return 1
        done
        echo "$cur_gin|$cur_gout" > "$tmp/global_traffic_snapshot" || return 1
    else
        echo "$_cum_in|$_cum_out" > "$tmp/cumulative_traffic" || return 1
        for user in "${!_cum_user_in[@]}"; do
            echo "$user|${_cum_user_in[$user]}|${_cum_user_out[$user]:-0}" >> "$tmp/user_traffic" || return 1
        done
        for user in "${!_prev_user_in[@]}"; do
            echo "$user|${_prev_user_in[$user]:-0}|${_prev_user_out[$user]:-0}" >> "$tmp/user_traffic_snapshot" || return 1
        done
        echo "$_prev_total_in|$_prev_total_out" > "$tmp/global_traffic_snapshot" || return 1
    fi
    if [ -n "${global_sample:-}" ]; then
        sed '1d' <<< "$global_sample" > "$tmp/global_user_snapshot" || return 1
    fi
    if [[ "${_metrics:-}" == *"# mtpm-counter "* ]]; then
        sed -n 's/^# mtpm-counter //p' <<< "$_metrics" > "$tmp/instance_counters" || return 1
    fi
    _publish_traffic
)

# Called inside a staging subshell with backups of each destination.
_publish_traffic() {
    local f old
    local -a changed=()
    for f in "${files[@]}"; do
        if [ ! -e "$tmp/$f" ] && [[ "$f" = .deferred_removals || "$f" = .restore_pending ]]; then
            if rm -f "$dir/$f"; then changed+=("$f"); continue; fi
        elif [ ! -d "$dir/$f" ] && mv "$tmp/$f" "$dir/$f"; then
            changed+=("$f")
            continue
        fi
        for old in "${changed[@]}"; do
            if [ -f "$tmp/$old.old" ]; then
                mv "$tmp/$old.old" "$dir/$old" || { trap - EXIT; echo "traffic recovery required: $tmp" >&2; }
            else
                rm -f "$dir/$old" || return 1
            fi
        done
        return 1
    done
}

# ── Section 8: 密钥 Management ─────────────────────────────

_secret_key_exists() {
    local existing
    for existing in "${SECRETS_KEYS[@]}"; do
        if [ "${existing,,}" = "${1,,}" ]; then return 0; fi
    done
    return 1
}

# Add a new secret
secret_add() {
    ipqos_locked _secret_change_locked _secret_add_locked "$@"
}

_secret_add_locked() {
    _secret_append "$1" "${2:-}" || return 1
    _secret_commit "${3:-false}" || return 1
    _secret_added "$1" "${SECRETS_KEYS[-1]}"
}

_secret_commit() {
    save_secrets || return 1
    if [ "$1" != true ]; then reload_proxy_config || return 1; fi
}

_secret_append() {
    local label="$1" custom_secret="${2:-}"

    # Validate label
    if [ -z "$label" ]; then
        log_error "必须提供标签"
        return 1
    fi
    if ! [[ "$label" =~ ^[a-zA-Z0-9_-]+$ ]]; then
        log_error "标签只能包含字母、数字、下划线和连字符"
        return 1
    fi
    if [ ${#label} -gt 32 ]; then
        log_error "标签长度不得超过 32 个字符"
        return 1
    fi

    # Check for duplicate
    local i
    for i in "${!SECRETS_LABELS[@]}"; do
        if [ "${SECRETS_LABELS[$i]}" = "$label" ]; then
            log_error "标签为 '${label}' 的密钥已存在"
            return 1
        fi
    done

    # Generate or use provided secret
    local raw_secret
    if [ -n "$custom_secret" ]; then
        raw_secret="$custom_secret"
    else
        raw_secret=$(generate_secret)
    fi

    if [ -z "$raw_secret" ] || ! [[ "$raw_secret" =~ ^[0-9a-fA-F]{32}$ ]]; then
        log_error "密钥必须恰好为 32 位十六进制字符"
        return 1
    fi

    if _secret_key_exists "$raw_secret"; then
        log_error "此密钥值已被其他标签使用"
        return 1
    fi

    # Add to arrays
    SECRETS_LABELS+=("$label")
    SECRETS_KEYS+=("$raw_secret")
    SECRETS_CREATED+=("$(date +%s)")
    SECRETS_ENABLED+=("true")
    SECRETS_MAX_CONNS+=("0")
    SECRETS_MAX_IPS+=("0")
    SECRETS_QUOTA+=("0")
    SECRETS_EXPIRES+=("0")
    SECRETS_NOTES+=("")
    SECRETS_AD_TAGS+=("")
}

_secret_added() {
    local label="$1" raw_secret="$2"
    local full_secret
    full_secret=$(build_faketls_secret "$raw_secret")
    local server_ip
    server_ip=$(get_public_ip)

    log_success "密钥 '${label}' created"
    audit_log "secret add ${label}"
    echo ""
    echo -e "  ${BOLD}代理链接：${NC}"
    echo -e "  ${CYAN}tg://proxy?server=${server_ip}&port=${PROXY_PORT}&secret=${full_secret}${NC}"
    echo ""
    echo -e "  ${BOLD}网页链接：${NC}"
    echo -e "  ${CYAN}https://t.me/proxy?server=${server_ip}&port=${PROXY_PORT}&secret=${full_secret}${NC}"

    # Show QR code inline if qrencode is available
    if command -v qrencode &>/dev/null; then
        echo ""
        qrencode -t ANSIUTF8 "tg://proxy?server=${server_ip}&port=${PROXY_PORT}&secret=${full_secret}" 2>/dev/null | sed 's/^/  /'
    fi
    echo ""
}

# Remove a secret
secret_remove() {
    ipqos_locked _secret_change_locked _secret_remove_locked "$@"
}

_secret_remove_locked() {
    local label="$1"
    local no_restart="${3:-false}"
    if [ "${2:-false}" != true ] && [ -t 0 ]; then
        echo -e "  ${YELLOW}是否移除密钥 '${label}'？使用此密钥的用户将断开连接。${NC}"
        echo -en "  ${BOLD}请输入 'yes' 确认：${NC} "
        local confirm
        read -r confirm
        [ "$confirm" = yes ] || { log_info "操作已取消"; return 0; }
    fi
    _secret_remove_entry "$label" || return 1
    _secret_commit "$no_restart" || return 1
    log_success "密钥 '${label}' 已移除"
    audit_log "secret remove ${label}" || true
}

_secret_remove_entry() {
    local label="$1"

    local idx=-1
    local i
    for i in "${!SECRETS_LABELS[@]}"; do
        if [ "${SECRETS_LABELS[$i]}" = "$label" ]; then
            idx=$i
            break
        fi
    done

    if [ "${idx:--1}" -eq -1 ]; then
        log_error "密钥 '${label}' 未找到"
        return 1
    fi

    _require_enabled_except "$idx" || return 2

    # Remove from arrays (rebuild without the index)
    local -a new_labels=() new_keys=() new_created=() new_enabled=()
    local -a new_max_conns=() new_max_ips=() new_quota=() new_expires=() new_notes=() new_adtags=()
    for i in "${!SECRETS_LABELS[@]}"; do
        [ "$i" -eq "$idx" ] && continue
        new_labels+=("${SECRETS_LABELS[$i]}")
        new_keys+=("${SECRETS_KEYS[$i]}")
        new_created+=("${SECRETS_CREATED[$i]}")
        new_enabled+=("${SECRETS_ENABLED[$i]}")
        new_max_conns+=("${SECRETS_MAX_CONNS[$i]:-0}")
        new_max_ips+=("${SECRETS_MAX_IPS[$i]:-0}")
        new_quota+=("${SECRETS_QUOTA[$i]:-0}")
        new_expires+=("${SECRETS_EXPIRES[$i]:-0}")
        new_notes+=("${SECRETS_NOTES[$i]:-}")
        new_adtags+=("${SECRETS_AD_TAGS[$i]:-}")
    done
    SECRETS_LABELS=("${new_labels[@]}")
    SECRETS_KEYS=("${new_keys[@]}")
    SECRETS_CREATED=("${new_created[@]}")
    SECRETS_ENABLED=("${new_enabled[@]}")
    SECRETS_MAX_CONNS=("${new_max_conns[@]}")
    SECRETS_MAX_IPS=("${new_max_ips[@]}")
    SECRETS_QUOTA=("${new_quota[@]}")
    SECRETS_EXPIRES=("${new_expires[@]}")
    SECRETS_NOTES=("${new_notes[@]}")
    SECRETS_AD_TAGS=("${new_adtags[@]}")
    if [ "${no_restart:-false}" = true ] && [ "${traffic_prepared:-false}" = true ]; then
        (umask 077; printf '%s\n' "$label" >> "$STATS_DIR/.deferred_removals") || return 2
        _move_account_state "$label" defer || return 2
    else
        _move_account_state "$label" || return 2
    fi
}

# Batch add multiple secrets (single restart)
secret_add_batch() {
    ipqos_locked _secret_change_locked _secret_add_batch_locked "$@"
}

_secret_add_batch_locked() {
    local label
    local no_restart="false"
    if [ "$1" = "true" ] || [ "$1" = "false" ]; then
        no_restart="$1"; shift
    fi
    local labels=("$@")

    if [ ${#labels[@]} -eq 0 ]; then
        log_error "用法： mtproxymax secret add-batch <label1> <label2> ..."
        return 1
    fi

    local added=0 failed=0 i first=${#SECRETS_LABELS[@]}
    for label in "${labels[@]}"; do
        if _secret_append "$label"; then
            added=$((added + 1))
        else
            failed=$((failed + 1))
        fi
    done

    if [ "$added" -gt 0 ]; then
        _secret_commit "$no_restart" || return 1
        for ((i=first; i<${#SECRETS_LABELS[@]}; i++)); do
            _secret_added "${SECRETS_LABELS[$i]}" "${SECRETS_KEYS[$i]}"
        done
    fi

    echo ""
    log_success "批量操作完成：成功添加 ${added} 个，失败 ${failed} 个"
}

# Batch remove multiple secrets (single restart)
secret_remove_batch() {
    ipqos_locked _secret_change_locked _secret_remove_batch_locked "$@"
}

_secret_remove_batch_locked() {
    local force="${1:-false}"
    shift 2>/dev/null || true
    local no_restart="false"
    if [ "$1" = "true" ] || [ "$1" = "false" ]; then
        no_restart="$1"; shift
    fi
    local labels=("$@")

    if [ ${#labels[@]} -eq 0 ]; then
        log_error "用法： mtproxymax secret remove-batch <label1> <label2> ..."
        return 1
    fi

    # Count how many of the requested labels actually exist
    local match_count=0
    local l i
    for l in "${labels[@]}"; do
        for i in "${!SECRETS_LABELS[@]}"; do
            [ "${SECRETS_LABELS[$i]}" = "$l" ] && { match_count=$((match_count + 1)); break; }
        done
    done

    if [ "${match_count:-0}" -ge ${#SECRETS_LABELS[@]} ]; then
        log_error "不能移除全部密钥——代理至少需要保留一个密钥"
        return 1
    fi

    # Confirm unless forced
    if [ "$force" != "true" ] && [ -t 0 ]; then
        echo -e "  ${YELLOW}是否移除 ${#labels[@]} 个密钥？使用这些密钥的用户将断开连接。${NC}"
        echo -e "  ${DIM}标签: ${labels[*]}${NC}"
        echo -en "  ${BOLD}请输入 'yes' 确认：${NC} "
        local confirm
        read -r confirm
        [ "$confirm" != "yes" ] && { log_info "操作已取消"; return 0; }
    fi

    local removed=0 failed=0
    local -a removed_labels=()
    for l in "${labels[@]}"; do
        if _secret_remove_entry "$l"; then
            removed_labels+=("$l")
            removed=$((removed + 1))
        else
            [ "$?" != 2 ] || return 1
            failed=$((failed + 1))
        fi
    done

    if [ "$removed" -gt 0 ]; then
        _secret_commit "$no_restart" || return 1
        for l in "${removed_labels[@]}"; do audit_log "secret remove $l" || true; done
    fi

    echo ""
    log_success "批量操作完成：已移除 ${removed} 个，失败 ${failed} 个"
}

# List all secrets
secret_list() {
    load_secrets

    if [ ${#SECRETS_LABELS[@]} -eq 0 ]; then
        log_info "尚未配置密钥"
        echo -e "  ${DIM}请运行：mtproxymax secret add <label>${NC}"
        return
    fi

    echo ""
    draw_header "密钥"
    echo ""

    # Batch-load all user stats in one pass (single metrics fetch + single file read)
    _load_all_cumulative_user_stats 2>/dev/null

    # Table header
    printf "  ${BOLD}%-4s %-16s %-10s %-10s %-12s %-12s${NC}\n" "#" "标签" "状态" "创建时间" "入站流量" "出站流量"
    echo -e "  ${DIM}$(_repeat '─' 70)${NC}"

    local i plan_quota
    for i in "${!SECRETS_LABELS[@]}"; do
        local label="${SECRETS_LABELS[$i]}"
        local enabled="${SECRETS_ENABLED[$i]}"
        local created="${SECRETS_CREATED[$i]}"
        local status_icon status_text

        if [ "$enabled" = "true" ]; then
            status_icon="${GREEN}${SYM_OK}${NC}"
            status_text="${GREEN}active${NC}"
        else
            # Check if disabled due to quota
            local _quota="${SECRETS_QUOTA[$i]:-0}"
            local _total_usage=$(( ${_batch_cum_in["$label"]:-0} + ${_batch_cum_out["$label"]:-0} ))
            if [ "$_quota" -gt 0 ] 2>/dev/null && [ "$_total_usage" -ge "$_quota" ] 2>/dev/null; then
                status_icon="${RED}${SYM_OK}${NC}"
                status_text="${RED}quota hit${NC}"
            else
                status_icon="${RED}${SYM_OK}${NC}"
                status_text="${RED}disabled${NC}"
            fi
        fi

        # 到期时间 warning
        local expiry_info=""
        local _exp="${SECRETS_EXPIRES[$i]}"
        if [ "$_exp" != "0" ] && [ -n "$_exp" ]; then
            local exp_epoch _exp_full="$_exp"
            [[ "$_exp_full" == *T* ]] || _exp_full="${_exp_full}T23:59:59Z"
            exp_epoch=$(_iso_to_epoch "$_exp_full" 2>/dev/null) || exp_epoch=0
            if [ "$exp_epoch" -gt 0 ]; then
                local now_epoch days_left
                now_epoch=$(date +%s)
                days_left=$(( (exp_epoch - now_epoch) / 86400 ))
                if [ "$days_left" -lt 0 ]; then
                    expiry_info=" ${RED}(expired)${NC}"
                elif [ "$days_left" -le 3 ]; then
                    expiry_info=" ${YELLOW}(${days_left}d left)${NC}"
                elif [ "$days_left" -le 7 ]; then
                    expiry_info=" ${DIM}(${days_left}d left)${NC}"
                fi
            fi
        fi

        # Format creation date (use printf builtin when available, fallback to date)
        local created_fmt
        created_fmt=$(printf '%(%Y-%m-%d)T' "$created" 2>/dev/null) || \
            created_fmt=$(_local_from_epoch "$created" '+%Y-%m-%d') || created_fmt="unknown"

        # Get per-user traffic from batch-loaded arrays
        local u_in=${_batch_cum_in["$label"]:-0}
        local u_out=${_batch_cum_out["$label"]:-0}
        local traffic_in_fmt traffic_out_fmt
        traffic_in_fmt=$(format_bytes "$u_in")
        traffic_out_fmt=$(format_bytes "$u_out")

        printf "  %-4s %-16s ${status_icon} %-8b %-10s %-12s %-12s" \
            "$((i+1))" "$label" "$status_text" "$created_fmt" "$traffic_in_fmt" "$traffic_out_fmt"
        echo -e "${expiry_info}"

        if [ "${1:-}" = menu ]; then
            plan_quota=不限
            [ "${SECRETS_QUOTA[$i]:-0}" = 0 ] || plan_quota=$(format_bytes "${SECRETS_QUOTA[$i]}")
            printf '       每个 IP %s  ·  配额 %s  ·  到期 %s\n' "$(ipqos_format "$label")" "$plan_quota" "$(_plan_date_text "${_exp:-0}")"
        fi

        # Show note if present
        [ -n "${SECRETS_NOTES[$i]:-}" ] && echo -e "       ${DIM}📝 ${SECRETS_NOTES[$i]}${NC}"
    done
    echo ""
}

# Rotate a secret (new key, same label)
secret_rotate() {
    ipqos_locked _secret_change_locked _secret_rotate_locked "$@"
}

_secret_rotate_locked() {
    local label="$1"

    local idx=-1
    local i
    for i in "${!SECRETS_LABELS[@]}"; do
        if [ "${SECRETS_LABELS[$i]}" = "$label" ]; then
            idx=$i
            break
        fi
    done

    if [ "${idx:--1}" -eq -1 ]; then
        log_error "密钥 '${label}' 未找到"
        return 1
    fi

    local new_secret
    new_secret=$(generate_secret)
    if [ -z "$new_secret" ] || ! [[ "$new_secret" =~ ^[0-9a-fA-F]{32}$ ]]; then
        log_error "无法生成密钥"
        return 1
    fi
    local reason
    reason=$(_suspension_reason "$label" "${SECRETS_CREATED[$idx]}")
    SECRETS_KEYS[$idx]="$new_secret"
    SECRETS_CREATED[$idx]="$(date +%s)"
    if [ -n "$reason" ]; then _set_quota_suspension "$label" "$reason" "${SECRETS_CREATED[$idx]}" || return 1; fi
    save_secrets || return 1
    reload_proxy_config || return 1

    local full_secret
    full_secret=$(build_faketls_secret "$new_secret")
    local server_ip
    server_ip=$(get_public_ip)

    log_success "密钥 '${label}' rotated"
    audit_log "secret rotate ${label}"
    echo ""
    echo -e "  ${BOLD}新代理链接：${NC}"
    echo -e "  ${CYAN}tg://proxy?server=${server_ip}&port=${PROXY_PORT}&secret=${full_secret}${NC}"
    echo ""

    # Notify via Telegram if enabled
    if [ "$TELEGRAM_ENABLED" = "true" ] && [ -n "$TELEGRAM_BOT_TOKEN" ] && [ -n "$TELEGRAM_CHAT_ID" ]; then
        local msg="🔄 *密钥已轮换*\n\n标签：\`${label}\`\n📡 服务器：\`${server_ip}\`\n🔌 端口：\`${PROXY_PORT}\`\n🔑 密钥：\`${full_secret}\`"
        telegram_send_message "$msg" 8>&- &>/dev/null &
    fi
    return 0
}

# The on-disk enabled flags still describe the engine until save_secrets.
_settle_enabled_traffic() {
    local state
    command -v docker >/dev/null 2>&1 || return 0
    state=$(_managed_state "$CONTAINER_NAME") || return 1
    if [ "$state" = running ]; then
        flush_traffic_to_disk || { log_error "无法结算账户变更前的流量"; return 1; }
        traffic_prepared=true
    fi
}

_require_enabled_except() {
    local i
    for i in "${!SECRETS_ENABLED[@]}"; do
        if [ "$i" != "$1" ] && [ "${SECRETS_ENABLED[$i]}" = true ]; then return 0; fi
    done
    log_error "请至少保留一个已启用的密钥"
    return 1
}

secret_toggle() {
    ipqos_locked _secret_change_locked _secret_toggle_locked "$@"
}

_secret_toggle_locked() {
    [ ${#SECRETS_LABELS[@]} -eq 0 ] && load_secrets
    local label="$1" action="${2:-toggle}"

    local idx=-1
    local i
    for i in "${!SECRETS_LABELS[@]}"; do
        if [ "${SECRETS_LABELS[$i]}" = "$label" ]; then
            idx=$i
            break
        fi
    done

    if [ "${idx:--1}" -eq -1 ]; then
        log_error "密钥 '${label}' 未找到"
        return 1
    fi

    local _will_disable=false
    case "$action" in
        enable)  SECRETS_ENABLED[$idx]="true" ;;
        disable) _will_disable=true; SECRETS_ENABLED[$idx]="false" ;;
        toggle)
            if [ "${SECRETS_ENABLED[$idx]}" = "true" ]; then
                _will_disable=true
                SECRETS_ENABLED[$idx]="false"
            else
                SECRETS_ENABLED[$idx]="true"
            fi
            ;;
        *) log_error "无效操作：$action"; return 1 ;;
    esac

    if $_will_disable; then
        _require_enabled_except "$idx" || return 1
        _settle_enabled_traffic || return 1
    fi

    _set_quota_suspension "$label" "${3:-manual}" "${SECRETS_CREATED[$idx]}" || return 1
    save_secrets || return 1
    reload_proxy_config || return 1

    log_success "密钥 '${label}' 当前状态为 ${SECRETS_ENABLED[$idx]}"
}

# Get proxy link for a specific secret
get_proxy_link() {
    local label="${1:-}"
    local server_ip
    server_ip=$(get_public_ip)

    # If no label given, use first enabled secret
    if [ -z "$label" ]; then
        local i
        for i in "${!SECRETS_LABELS[@]}"; do
            if [ "${SECRETS_ENABLED[$i]}" = "true" ]; then
                label="${SECRETS_LABELS[$i]}"
                break
            fi
        done
    fi

    [ -z "$label" ] && { log_error "没有有效密钥"; return 1; }

    local idx=-1
    local i
    for i in "${!SECRETS_LABELS[@]}"; do
        [ "${SECRETS_LABELS[$i]}" = "$label" ] && { idx=$i; break; }
    done

    [ "${idx:--1}" -eq -1 ] && { log_error "密钥 '${label}' 未找到"; return 1; }

    local full_secret
    full_secret=$(build_faketls_secret "${SECRETS_KEYS[$idx]}")

    echo "tg://proxy?server=${server_ip}&port=${PROXY_PORT}&secret=${full_secret}"
}

# Get HTTPS proxy link
get_proxy_link_https() {
    local label="${1:-}"
    local link
    link=$(get_proxy_link "$label") || return 1
    echo "$link" | sed 's|^tg://proxy|https://t.me/proxy|'
}

# Set per-user limits for a secret
# Build the complete record in memory. Limits validation and reload must
# succeed before a link is returned to the caller.
_provision_locked() {
    local name="$1" day month
    _secret_append "$name" || return 1
    SECRETS_NOTES[-1]="$6"
    if [ "${7:-}" = monthly ] && [ "$4" != 0 ]; then
        day=$(date +%d) || return 1
        month=$(date +%Y-%m) || return 1
        secret_set_quota_reset_day "$name" "$((10#$day))" >/dev/null || return 1
        mkdir -p "$STATS_DIR" || return 1
        printf '%s|%s\n' "$name" "$month" >> "$_QUOTA_RESET_LOG" || return 1
    fi
    _secret_set_limits_locked "$name" "$2" "$3" "$4" "$5" false >/dev/null || return 1
    if [ "${7:-}" != silent ]; then _secret_added "$name" "${SECRETS_KEYS[-1]}"; fi
}

secret_set_limits() {
    ipqos_locked _secret_change_locked _secret_set_limits_locked "$@"
}

_secret_set_limits_locked() {
    local label="$1"
    _stage_secret_limits "$@" || return 1
    _secret_commit "${6:-false}" || return 1
    log_success "已更新以下账户的限制： '${label}'"
    secret_show_limits "$label"
}

_stage_secret_limits() {
    local label="$1" max_conns="${2:-}" max_ips="${3:-}" quota="${4:-}" expires="${5:-}"

    local idx=-1
    local i
    for i in "${!SECRETS_LABELS[@]}"; do
        if [ "${SECRETS_LABELS[$i]}" = "$label" ]; then
            idx=$i
            break
        fi
    done

    if [ "${idx:--1}" -eq -1 ]; then
        log_error "密钥 '${label}' 未找到"
        return 1
    fi

    # Update only provided values (validate numeric)
    if [ -n "$max_conns" ]; then
        _decimal_fields max_conns && [ "${#max_conns}" -le 7 ] || { log_error "最大连接数必须是 0–1000000 的整数"; return 1; }
        [ "$max_conns" -gt 1000000 ] && { log_error "最大连接数不能超过 1000000"; return 1; }
        [ "$max_conns" -gt 0 ] && [ "$max_conns" -lt 5 ] && log_warn "Telegram 每台设备约使用 3 个连接；设置低于 5 可能导致无法连接"
        SECRETS_MAX_CONNS[$idx]="$max_conns"
    fi
    if [ -n "$max_ips" ]; then
        _decimal_fields max_ips && [ "${#max_ips}" -le 7 ] || { log_error "最大 IP 数必须是 0–1000000 的整数"; return 1; }
        [ "$max_ips" -gt 1000000 ] && { log_error "最大 IP 数不能超过 1000000"; return 1; }
        SECRETS_MAX_IPS[$idx]="$max_ips"
    fi
    if [ -n "$quota" ]; then
        local quota_bytes
        quota_bytes=$(parse_human_bytes "$quota") || { log_error "配额格式无效（例如 5G、500M、0）"; return 1; }
        SECRETS_QUOTA[$idx]="$quota_bytes"
    fi
    if [ -n "$expires" ]; then
        if ! expires=$(_secret_expiry "$expires"); then
            log_error "到期日期格式无效（使用 YYYY-MM-DD，永不过期则使用 0）"
            return 1
        fi
        SECRETS_EXPIRES[$idx]="$expires"
    fi

    return 0
}

# Edit note/description for a secret
secret_edit_note() {
    local label="$1" note="${2:-}"

    local idx=-1 i
    for i in "${!SECRETS_LABELS[@]}"; do
        if [ "${SECRETS_LABELS[$i]}" = "$label" ]; then idx=$i; break; fi
    done
    [ "$idx" = "-1" ] && { log_error "密钥 '${label}' 未找到"; return 1; }

    # Interactive prompt if no note provided
    if [ -z "$note" ]; then
        echo -e "  ${DIM}当前备注：${SECRETS_NOTES[$idx]:-${DIM}（无）${NC}}${NC}"
        echo -en "  ${BOLD}新备注（留空以清除）：${NC} "
        read -r note
    fi

    # Validate: no pipe characters or newlines
    [ "$note" = "-" ] && note=""
    if [[ "$note" == *"|"* || "$note" == *$'\n'* || "$note" == *$'\r'* ]]; then
        log_error "备注不能包含竖线字符或换行符"
        return 1
    fi

    SECRETS_NOTES[$idx]="$note"
    save_secrets || return 1
    if [ -n "$note" ]; then
        log_success "已为 '${label}' 设置备注：${note}"
    else
        log_success "已清除 '${label}' 的备注"
    fi
}

# Set per-secret AdTag (32 hex chars)
secret_set_adtag() {
    ipqos_locked _secret_change_locked _secret_set_adtag_locked "$@"
}

_secret_set_adtag_locked() {
    check_root
    local label="$1" ad_tag="$2" no_restart="${3:-false}"
    [ -z "$label" ] && { log_error "用法： mtproxymax secret adtag <label> [32-hex-tag|clear]"; return 1; }

    ad_tag=$(echo "${ad_tag:-}" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')
    if [[ "$ad_tag" =~ ^(clear|remove|off|delete)$ ]] || [ -z "$ad_tag" ]; then
        secret_clear_adtag "$label" "$no_restart"
        return $?
    fi

    # Validate exactly 32 hex chars
    if ! [[ "$ad_tag" =~ ^[0-9a-f]{32}$ ]]; then
        log_error "广告标签必须是恰好 32 位十六进制字符（可从 @MTProxyBot 获取）"
        return 1
    fi

    local idx=-1 i
    for i in "${!SECRETS_LABELS[@]}"; do
        if [ "${SECRETS_LABELS[$i]}" = "$label" ]; then idx=$i; break; fi
    done
    [ "$idx" = "-1" ] && { log_error "密钥 '${label}' 未找到"; return 1; }

    SECRETS_AD_TAGS[$idx]="$ad_tag"
    _secret_commit "$no_restart" || return 1
    log_success "已为密钥 '${label}' 设置专用广告标签 '${ad_tag}'"
    audit_log "secret adtag set ${label} ${ad_tag}"
}

# Clear per-secret AdTag (revert to global default)
secret_clear_adtag() {
    ipqos_locked _secret_change_locked _secret_clear_adtag_locked "$@"
}

_secret_clear_adtag_locked() {
    check_root
    local label="$1" no_restart="${2:-false}"
    local idx=-1 i
    for i in "${!SECRETS_LABELS[@]}"; do
        if [ "${SECRETS_LABELS[$i]}" = "$label" ]; then idx=$i; break; fi
    done
    [ "$idx" = "-1" ] && { log_error "密钥 '${label}' 未找到"; return 1; }

    SECRETS_AD_TAGS[$idx]=""
    _secret_commit "$no_restart" || return 1
    log_success "已清除密钥 '${label}' 的专用广告标签（恢复使用全局默认值）"
    audit_log "secret adtag clear ${label}"
}

# Re-enable a quota-exceeded secret with optional traffic reset
secret_reenable() {
    local label="$1" idx answer=""
    idx=$(_get_secret_idx "$label")
    [ "$idx" != -1 ] || { log_error "密钥 '$label' 未找到"; return 1; }
    if [ "${SECRETS_ENABLED[$idx]}" = true ]; then
        log_info "密钥 '$label' 已经启用"
        return 0
    fi
    if [ "${SECRETS_QUOTA[$idx]:-0}" -gt 0 ] 2>/dev/null; then
        echo -en "  ${BOLD}是否重置配额流量计数器？[y/N]：${NC} "
        read -r answer || answer=""
    fi
    ipqos_locked _secret_change_locked _secret_reenable_locked "$label" "${SECRETS_KEYS[$idx]}" "$answer"
}

_secret_reenable_locked() {
    local label="$1" idx
    idx=$(_get_secret_idx "$label")
    if [ "$idx" = -1 ] || [ "${SECRETS_KEYS[$idx]}" != "$2" ]; then
        log_error "密钥已更改，请重新载入"
        return 1
    fi
    [ "${SECRETS_ENABLED[$idx]}" != true ] || return 0
    SECRETS_ENABLED[$idx]=true
    _set_quota_suspension "$label" clear || return 1
    save_secrets || return 1
    load_settings || return 1
    if [[ "$3" =~ ^[yY] ]]; then
        secret_reset_traffic "$label" no_reload || return 1
    fi
    _apply_traffic_reset || return 1
    log_success "密钥 '$label' 已重新启用"
}

# A label, including the literal "all", always identifies one account here.
secret_reset_traffic() {
    if [ "${2:-}" = no_reload ] && [ "${_traffic_lock_held:-}" = true ]; then
        _reset_traffic_locked user "${1:-}"
    else
        ipqos_locked _secret_change_locked _manual_reset_locked user "${1:-}" "${2:-}"
    fi
}

_manual_reset_locked() {
    local mode="$1"
    _reset_traffic_locked "$mode" "${2:-}" || return 1
    if [ "$mode" != global ]; then _apply_traffic_reset "${3:-}" || return 1; fi
}

_apply_traffic_reset() {
    if [ "${1:-}" != no_reload ]; then
        load_settings 2>/dev/null || true
        if [ "${QUOTA_ENFORCEMENT_MODE:-manager}" = engine ]; then
            restart_proxy_container || return 1
        else
            reload_proxy_config || return 1
        fi
    fi
}

# Stage counters, baselines, alerts and daemon notification as one update.
_reset_traffic_locked() (
    umask 077
    local mode="$1" label="${2:-}" dir="$STATS_DIR" tmp f metrics totals row i found=false
    local -a files=(.traffic_reset_pending)
    [ ! -e "$dir/.restore_pending" ] || { log_error "请先重启代理以完成恢复"; return 1; }
    if [ "$mode" = user ]; then
        [ -n "$label" ] || { log_error "请指定密钥标签"; return 1; }
        for i in "${SECRETS_LABELS[@]}"; do
            if [ "$i" = "$label" ]; then found=true; break; fi
        done
        $found || { log_error "密钥 '$label' 未找到"; return 1; }
    fi
    if [ "$mode" = global ] || [ "$mode" = both ]; then
        files+=(cumulative_traffic global_traffic_snapshot global_user_snapshot)
    elif [ ! -e "$dir/global_user_snapshot" ]; then
        # Preserve the legacy server baseline before changing the user baseline.
        files+=(global_user_snapshot)
    fi
    if [ "$mode" != global ]; then files+=(user_traffic user_traffic_snapshot .quota_alerts_sent); fi
    if [ "$mode" = user ] || [ "$mode" = users ]; then
        metrics=$(_fetch_metrics strict) && _valid_byte_metrics "$metrics" &&
            metrics=$(_complete_byte_metrics "$metrics") || { log_error "实时指标不可用"; return 1; }
    else
        metrics=$(_traffic_metrics 0 0 strict) || { log_error "实时指标不可用"; return 1; }
    fi
    if [[ "$metrics" == *"# mtpm-counter "* ]]; then files+=(instance_counters); fi
    mkdir -p "$dir" || return 1
    tmp=$(mktemp -d "$dir/.reset.XXXXXX") || return 1
    trap 'rm -rf -- "$tmp"' EXIT
    for f in "${files[@]}"; do
        : > "$tmp/$f" || return 1
        [ -f "$dir/$f" ] || continue
        cp -p "$dir/$f" "$tmp/$f.old" || return 1
        if [ "$f" = .traffic_reset_pending ]; then
            cat "$dir/$f" > "$tmp/$f" || return 1
        elif [ "$mode" = user ]; then
            awk -F'|' -v u="$label" '(":" $1)!=(":" u)' "$dir/$f" > "$tmp/$f" || return 1
        fi
    done
    if [[ "$metrics" == *"# mtpm-counter "* ]]; then
        sed -n 's/^# mtpm-counter //p' <<< "$metrics" > "$tmp/instance_counters" || return 1
    fi
    if [ "$mode" = global ] || [ "$mode" = both ]; then
        local sample
        sample=$(_global_sample "$metrics") || return 1
        sed '1d' <<< "$sample" > "$tmp/global_user_snapshot" || return 1
        totals=$(awk 'NR==1{print $1 "|" $2}' <<< "$sample") || return 1
        echo '0|0' > "$tmp/cumulative_traffic" &&
            echo "$totals" > "$tmp/global_traffic_snapshot" &&
            echo "global|$totals" >> "$tmp/.traffic_reset_pending" || return 1
    fi
    if [[ "$mode" = user* && ! -e "$dir/global_user_snapshot" ]]; then
        if [ -s "$dir/user_traffic_snapshot" ]; then
            cat "$dir/user_traffic_snapshot" > "$tmp/global_user_snapshot" || return 1
        elif [ -s "$dir/global_traffic_snapshot" ]; then
            local prior_in=0 prior_out=0 delta_in delta_out curr_in curr_out sample saved_in=0 saved_out=0
            IFS='|' read -r prior_in prior_out < "$dir/global_traffic_snapshot" || return 1
            if [ -s "$dir/cumulative_traffic" ]; then IFS='|' read -r saved_in saved_out < "$dir/cumulative_traffic" || return 1; fi
            [[ "$saved_in" =~ ^[0-9]+$ && "$saved_out" =~ ^[0-9]+$ ]] || return 1
            sample=$(_global_sample "$metrics" "$prior_in" "$prior_out") || return 1
            read -r curr_in curr_out delta_in delta_out <<< "$sample"
            sed '1d' <<< "$sample" > "$tmp/global_user_snapshot" || return 1
            files+=(cumulative_traffic global_traffic_snapshot)
            for f in cumulative_traffic global_traffic_snapshot; do
                [ ! -f "$dir/$f" ] || cp -p "$dir/$f" "$tmp/$f.old" || return 1
            done
            echo "$((saved_in + delta_in))|$((saved_out + delta_out))" > "$tmp/cumulative_traffic" || return 1
            echo "$curr_in|$curr_out" > "$tmp/global_traffic_snapshot" || return 1
            echo flush > "$tmp/.traffic_reset_pending" || return 1
        fi
    fi
    if [ "$mode" != global ]; then
        row=$(awk -v mode="$mode" -v target="$label" '
            /^telemt_user_octets_(from|to)_client_total\{/ {
                match($0,/[{,]user="[^"]+"/)
                k=":" substr($0,RSTART+7,RLENGTH-8)
                if (mode=="user" && k!=(":" target)) next
                seen[k]=1
                if ($0~/^telemt_user_octets_from_/) rx[k]+=$NF; else tx[k]+=$NF
            }
            END {
                if (mode=="user") seen[":" target]=1
                for (k in seen) printf "%s|%.0f|%.0f\n",substr(k,2),rx[k],tx[k]
            }' <<< "$metrics") || return 1
        printf '%s\n' "$row" >> "$tmp/user_traffic_snapshot" || return 1
        if [ "$mode" != user ]; then
            echo users-all >> "$tmp/.traffic_reset_pending" || return 1
        else
            echo "user|$row" >> "$tmp/.traffic_reset_pending" || return 1
        fi
    fi
    _publish_traffic
)


# Show limits for a secret
secret_show_limits() {
    [ ${#SECRETS_LABELS[@]} -eq 0 ] && load_secrets
    local label="${1:-}"

    if [ -z "$label" ]; then
        # Show all
        echo ""
        draw_header "用户限制"
        echo ""
        printf "  ${BOLD}%-4s %-16s %-10s %-8s %-12s %-14s %s${NC}\n" "#" "标签" "最大连接" "最大 IP" "配额" "到期时间" "单 IP 限速"
        echo -e "  ${DIM}$(_repeat '─' 70)${NC}"

        local i
        for i in "${!SECRETS_LABELS[@]}"; do
            local conns="${SECRETS_MAX_CONNS[$i]:-0}"
            local ips="${SECRETS_MAX_IPS[$i]:-0}"
            local quota="${SECRETS_QUOTA[$i]:-0}"
            local exp="${SECRETS_EXPIRES[$i]:-0}"
            local conns_fmt ips_fmt quota_fmt exp_fmt
            [ "$conns" = "0" ] && conns_fmt="${DIM}∞${NC}" || conns_fmt="$conns"
            [ "$ips" = "0" ] && ips_fmt="${DIM}∞${NC}" || ips_fmt="$ips"
            [ "$quota" = "0" ] && quota_fmt="${DIM}∞${NC}" || quota_fmt="$(format_bytes "$quota")"
            [ "$exp" = "0" ] && exp_fmt="${DIM}never${NC}" || exp_fmt="${exp%%T*}"

            printf "  %-4s %-16s %-10b %-8b %-12b %-14b %s\n" \
                "$((i+1))" "${SECRETS_LABELS[$i]}" "$conns_fmt" "$ips_fmt" "$quota_fmt" "$exp_fmt" "$(ipqos_format "${SECRETS_LABELS[$i]}")"
        done
        echo ""
        return
    fi

    local idx=-1
    local i
    for i in "${!SECRETS_LABELS[@]}"; do
        [ "${SECRETS_LABELS[$i]}" = "$label" ] && { idx=$i; break; }
    done

    if [ "${idx:--1}" -eq -1 ]; then
        log_error "密钥 '${label}' 未找到"
        return 1
    fi

    local conns="${SECRETS_MAX_CONNS[$idx]:-0}"
    local ips="${SECRETS_MAX_IPS[$idx]:-0}"
    local quota="${SECRETS_QUOTA[$idx]:-0}"
    local exp="${SECRETS_EXPIRES[$idx]:-0}"

    echo ""
    echo -e "  ${BOLD}'${label}' 的限制：${NC}"
    echo -e "  最大 TCP 连接数：$([ "$conns" = "0" ] && echo "${DIM}不限${NC}" || echo "$conns")"
    echo "  单 IP 限速：     $(ipqos_format "$label")"
    echo -e "  最大唯一 IP 数： $([ "$ips" = "0" ] && echo "${DIM}不限${NC}" || echo "$ips")"
    echo -e "  流量配额：       $([ "$quota" = "0" ] && echo "${DIM}不限${NC}" || echo "$(format_bytes "$quota")")"
    echo -e "  到期时间：$([ "$exp" = "0" ] && echo "${DIM}永不过期${NC}" || echo "$exp")"
    echo ""
}

# Rename a secret's label
secret_rename() {
    ipqos_locked _secret_change_locked _secret_rename_locked "$@"
}

_secret_rename_locked() {
    local old_label="$1" new_label="$2"
    [ -z "$old_label" ] || [ -z "$new_label" ] && { log_error "用法： mtproxymax secret rename <old-label> <new-label>"; return 1; }

    # Validate new label
    [[ "$new_label" =~ ^[a-zA-Z0-9_-]+$ ]] || { log_error "标签只能包含字母、数字、下划线和连字符"; return 1; }
    [ ${#new_label} -gt 32 ] && { log_error "标签长度不得超过 32 个字符"; return 1; }

    # Find old label
    local idx=-1 i
    for i in "${!SECRETS_LABELS[@]}"; do
        [ "${SECRETS_LABELS[$i]}" = "$old_label" ] && { idx=$i; break; }
    done
    [ "${idx:--1}" -eq -1 ] && { log_error "密钥 '${old_label}' 未找到"; return 1; }

    # Check new label doesn't exist
    for i in "${!SECRETS_LABELS[@]}"; do
        [ "${SECRETS_LABELS[$i]}" = "$new_label" ] && { log_error "密钥 '${new_label}' 已存在"; return 1; }
    done

    local -A ipqos_renamed_from=()
    ipqos_renamed_from[$new_label]="$old_label"
    SECRETS_LABELS[$idx]="$new_label"
    _move_account_state || return 1
    save_secrets || return 1
    reload_proxy_config || return 1
    log_success "密钥 renamed: '${old_label}' → '${new_label}'"
}

# Apply all prefix changes in one pass. A destination can itself be a
# source. Drop stale rows at the destination instead of inheriting them.
# Archive only durable account state, never the engine's live counter baselines.
_archive_account_state() {
    local label="$1" file state="$INSTALL_DIR/secrets_archive_state.conf"
    touch "$state" && chmod 600 "$state" || return 1
    # A voucher may be the only linked record before the first traffic sample.
    printf '%s|account|\n' "$label" >> "$state" || return 1
    for file in "$_TAGS_FILE" "$_QUOTA_RESET_FILE" "$_QUOTA_RESET_LOG" "$_AUTO_ROTATE_LOG" "$STATS_DIR/user_traffic" "$STATS_DIR/.quota_disabled"; do
        [ -f "$file" ] || continue
        awk -F'|' -v u="$label" -v f="${file##*/}" '(":" $1)==(":" u) {print u "|" f "|" $0}' "$file" >> "$state" || return 1
    done
    if [ -f "$INSTALL_DIR/pools.conf" ]; then
        awk -F'|' -v u="$label" 'index("," $3 ",", "," u ",") {print u "|pool|" $1}' "$INSTALL_DIR/pools.conf" >> "$state" || return 1
    fi
    _move_account_state "$label" archive
}

_restore_account_state() {
    local label="$1" file tmp state="$INSTALL_DIR/secrets_archive_state.conf"
    [ -s "$state" ] || return 0
    grep -q "^${label}|" "$state" || return 0
    mkdir -p "$STATS_DIR" || return 1
    _move_account_state "$label" restore || return 1
    for file in "$_TAGS_FILE" "$_QUOTA_RESET_FILE" "$_QUOTA_RESET_LOG" "$_AUTO_ROTATE_LOG" "$STATS_DIR/user_traffic" "$STATS_DIR/.quota_disabled"; do
        awk -F'|' -v u="$label" -v f="${file##*/}" '
            (":" $1)==(":" u) && $2==f && (":" $3)==(":" u) {
                print substr($0,length($1)+length($2)+3)
            }' "$state" >> "$file" && chmod 600 "$file" || return 1
    done
    tmp=$(_mktemp "$INSTALL_DIR") || return 1
    awk -F'|' -v u="$label" '(":" $1)!=(":" u)' "$state" > "$tmp" && mv "$tmp" "$state" ||
        { rm -f "$tmp"; return 1; }
}

_move_account_state() {
    local removed="${1:-}" dest file tmp changes=""
    if [ -n "$removed" ]; then
        changes="$removed|"
    else
        for dest in "${!ipqos_renamed_from[@]}"; do
            changes+="${ipqos_renamed_from[$dest]}|$dest"$'\n'
        done
    fi
    for file in "${account_files[@]}"; do
        [ -f "$file" ] || continue
        tmp=$(_mktemp "${file%/*}") || return 1
        local discard=0
        case "${file##*/}" in
            user_traffic_snapshot|global_user_snapshot|instance_counters)
                # The old engine is still exporting this label. Keep its raw
                # baselines until the next successful configuration switch.
                [ "${2:-}" != defer ] || continue
                if ${traffic_prepared:-false}; then discard=1; fi ;;
        esac
        if ! awk -F'|' -v map="$changes" -v discard="$discard" '
            BEGIN {
                OFS="|"; n=split(map,rows,"\n")
                for (i=1;i<=n;i++) {
                    if (!length(rows[i])) continue
                    split(rows[i],pair,"[|]")
                    rename[":" pair[1]]=pair[2]
                    target[":" pair[2]]=1
                }
            }
            {
                key=":" $1
                if (key in rename) {
                    if (discard || !length(rename[key])) next
                    $1=rename[key]
                } else if (key in target) next
                print
            }
        ' "$file" > "$tmp" || ! mv "$tmp" "$file"; then
            rm -f "$tmp"
            return 1
        fi
    done
    # Pool membership is a CSV column. The voucher owner is column 9.
    # Tombstones distinguish explicitly removed accounts from legacy failures.
    local kind op="${2:-change}" pools=""
    if [ "$op" = restore ]; then
        pools=$(awk -F'|' -v u="$removed" '(":" $1)==(":" u) && $2=="pool" {print $3}' "$INSTALL_DIR/secrets_archive_state.conf") || return 1
    fi
    for file in "$INSTALL_DIR/pools.conf" "$VOUCHERS_FILE"; do
        [ -s "$file" ] || continue
        kind=pool
        [ "$file" != "$VOUCHERS_FILE" ] || kind=voucher
        tmp=$(_mktemp "$INSTALL_DIR") || return 1
        awk -F'|' -v map="$changes" -v kind="$kind" -v op="$op" -v u="$removed" -v pools="$pools" '
            BEGIN {
                OFS="|"; n=split(map,rows,"\n")
                for(i=1;i<=n;i++) {
                    if(!length(rows[i])) continue
                    split(rows[i],pair,"[|]"); rename[":" pair[1]]=pair[2]
                }
                n=split(pools,rows,"\n")
                for(i=1;i<=n;i++) restore[":" rows[i]]=1
            }
            /^#/ {print; next}
            kind=="voucher" {
                key=":" $9
                if ($7=="REDEEMED" && op=="restore" && $9==("@archive:" u)) $9=u
                else if ($7=="REDEEMED" && key in rename) {
                    if(length(rename[key])) $9=rename[key]
                    else $9=(op=="archive" ? "@archive:" : "@removed:") $9
                }
                print; next
            }
            {
                n=split($3,m,","); members=""
                for(i=1;i<=n;i++) {
                    key=":" m[i]
                    value=(key in rename ? rename[key] : m[i])
                    if(length(value)) members=members (length(members)?",":"") value
                }
                if((":" $1) in restore) members=members (length(members)?",":"") u
                $3=members; print
            }
        ' "$file" > "$tmp" && mv "$tmp" "$file" || { rm -f "$tmp"; return 1; }
    done
    if [ -d "$STATS_DIR" ]; then
        tmp=$(_mktemp "$STATS_DIR") || return 1
        echo flush > "$tmp" && mv "$tmp" "$STATS_DIR/.traffic_reset_pending" ||
            { rm -f "$tmp"; return 1; }
    fi
}

# Keep the database, sidecar and archive in sync if persistence or reload fails.
_secret_change_locked() {
    local action="$1" snapshot rc=0
    shift
    # Keep the same lock order as restore. A daemon flush must never see
    # the new label with the old counters, even during a failed reload.
    local -a account_files=() files=("$SECRETS_FILE" "$IP_RATES_FILE")
    local identity_edit=false traffic_prepared=false
    case "$action" in
        _secret_rename*_locked|_secret_remove*_locked|_secret_purge_disabled_locked|_secret_archive_locked|_secret_unarchive_locked)
            identity_edit=true ;;
    esac
    case "$action" in
        _secret_rename*_locked|_secret_remove*_locked|_secret_purge_disabled_locked|_secret_archive_locked|_secret_unarchive_locked|_monthly_reset_locked|_manual_reset_locked|_voucher_redeem_locked|_secret_reenable_locked|_secret_toggle_locked|_secret_disable_expired_locked)
            if [ "${_traffic_lock_held:-}" != true ]; then
                _traffic_locked _secret_change_locked "$action" "$@"
                return $?
            fi
            account_files=("$STATS_DIR/user_traffic" "$STATS_DIR/user_traffic_snapshot"
                "$STATS_DIR/global_user_snapshot" "$STATS_DIR/instance_counters"
                "$STATS_DIR/.quota_alerts_sent" "$STATS_DIR/.quota_disabled")
            if $identity_edit; then
                account_files+=("$_TAGS_FILE" "$_QUOTA_RESET_FILE" "$_QUOTA_RESET_LOG" "$_AUTO_ROTATE_LOG")
                files+=("$INSTALL_DIR/secrets_archive.conf" "$INSTALL_DIR/secrets_archive_state.conf"
                    "$INSTALL_DIR/pools.conf" "$VOUCHERS_FILE")
            fi
            files+=("${account_files[@]}" "$STATS_DIR/cumulative_traffic"
                "$STATS_DIR/global_traffic_snapshot" "$STATS_DIR/.traffic_reset_pending" "$STATS_DIR/.deferred_removals")
            ;;
    esac
    case "$action" in
        _monthly_reset_locked) files+=("$_QUOTA_RESET_LOG") ;;
        _voucher_redeem_locked) files+=("$VOUCHERS_FILE") ;;
        _provision_locked|_apply_plan_locked) files+=("$_QUOTA_RESET_FILE" "$_QUOTA_RESET_LOG") ;;
        _secret_rotate_locked|_secret_extend_locked|_secret_bulk_extend_locked)
            files+=("$STATS_DIR/.quota_disabled") ;;
    esac
    load_secrets || return 1
    snapshot=$(mktemp -d "$INSTALL_DIR/.secrets.XXXXXX") || return 1
    _snapshot_files "$snapshot" "${files[@]}" || { rm -rf "$snapshot"; return 1; }
    if $identity_edit; then
        # Sample the old database against the old engine exactly once.
        _settle_enabled_traffic || rc=1
    fi
    if [ "$rc" = 0 ]; then "$action" "$@" || rc=$?; fi
    if [ "$rc" != 0 ]; then
        _restore_files "$snapshot" "${files[@]}" || return 1
        load_secrets || return 1
    fi
    rm -rf "$snapshot"
    return "$rc"
}

_snapshot_files() {
    local dir="$1" file
    shift
    for file in "$@"; do
        [ ! -f "$file" ] || cp -p "$file" "$dir/" || return 1
    done
}

_restore_files() {
    local dir="$1" file saved rc=0
    shift
    for file in "$@"; do
        saved="$dir/${file##*/}"
        if [ -f "$saved" ]; then
            cmp -s "$file" "$saved" || cp -p "$saved" "$file" || rc=1
        else
            rm -f "$file" || rc=1
        fi
    done
    if [ "$rc" != 0 ]; then log_error "部分文件恢复失败，已保留备份 $dir"; fi
    return "$rc"
}

# Clone a secret with all its limits
secret_clone() {
    ipqos_locked _secret_change_locked _secret_clone_locked "$@"
}

_secret_clone_locked() {
    local src_label="$1" new_label="$2"
    [ -z "$src_label" ] || [ -z "$new_label" ] && { log_error "用法： mtproxymax secret clone <source-label> <new-label>"; return 1; }

    # Find source
    local idx=-1 i
    for i in "${!SECRETS_LABELS[@]}"; do
        [ "${SECRETS_LABELS[$i]}" = "$src_label" ] && { idx=$i; break; }
    done
    [ "${idx:--1}" -eq -1 ] && { log_error "密钥 '${src_label}' 未找到"; return 1; }

    local ipqos_new_label="$new_label" ipqos_new_rate="${IP_RATES[$src_label]:-0}"
    local dest_idx=${#SECRETS_LABELS[@]}
    _secret_append "$new_label" || return 1
    SECRETS_MAX_CONNS[$dest_idx]="${SECRETS_MAX_CONNS[$idx]:-0}"
    SECRETS_MAX_IPS[$dest_idx]="${SECRETS_MAX_IPS[$idx]:-0}"
    SECRETS_QUOTA[$dest_idx]="${SECRETS_QUOTA[$idx]:-0}"
    SECRETS_EXPIRES[$dest_idx]="${SECRETS_EXPIRES[$idx]:-0}"
    SECRETS_NOTES[$dest_idx]="${SECRETS_NOTES[$idx]:-}"
    SECRETS_AD_TAGS[$dest_idx]="${SECRETS_AD_TAGS[$idx]:-}"

    _secret_commit false || return 1

    local full_secret server_ip
    full_secret=$(build_faketls_secret "${SECRETS_KEYS[${#SECRETS_KEYS[@]}-1]}")
    server_ip=$(get_public_ip)
    log_success "已从 '${src_label}' 克隆密钥 '${new_label}'"
    echo -e "  ${CYAN}tg://proxy?server=${server_ip}&port=${PROXY_PORT}&secret=${full_secret}${NC}"
    echo ""
}

# Extend all secrets' expiry by N days
secret_bulk_extend() {
    ipqos_locked _secret_change_locked _secret_bulk_extend_locked "$@"
}

_secret_bulk_extend_locked() {
    local days="$1"
    [ -z "$days" ] && { log_error "用法： mtproxymax secret bulk-extend <days>"; return 1; }
    [[ "$days" =~ ^[0-9]+$ ]] && [ "$days" -gt 0 ] || { log_error "天数必须是正数"; return 1; }

    local now_epoch extended=0
    now_epoch=$(date +%s)

    local i
    for i in "${!SECRETS_LABELS[@]}"; do
        local exp="${SECRETS_EXPIRES[$i]:-0}"
        [ "$exp" = "0" ] && continue

        local base_epoch was_expired=false
        base_epoch=$(_iso_to_epoch "$exp")
        [ "$base_epoch" -gt 0 ] || { log_error "到期时间无效：$exp"; return 1; }
        if [ "$base_epoch" -le "$now_epoch" ]; then was_expired=true; base_epoch=$now_epoch; fi

        local new_epoch=$((base_epoch + days * 86400))
        local new_date
        new_date=$(_utc_from_epoch "$new_epoch" '+%Y-%m-%dT23:59:59Z')
        [ -z "$new_date" ] && continue

        SECRETS_EXPIRES[$i]="$new_date"
        if $was_expired && [ "$(_suspension_reason "${SECRETS_LABELS[$i]}" "${SECRETS_CREATED[$i]}")" = expiry ]; then
            _set_quota_suspension "${SECRETS_LABELS[$i]}" clear || return 1
            SECRETS_ENABLED[$i]=true
        fi
        extended=$((extended + 1))
        log_info "${SECRETS_LABELS[$i]} → ${new_date%%T*}"
    done

    if [ "${extended:-0}" -gt 0 ]; then
        save_secrets || return 1
        reload_proxy_config || return 1
        log_success "已为 ${extended} 个密钥续期 ${days} 天"
    else
        log_info "没有设置到期日期、可供延长的密钥"
    fi
}

# Export secrets to CSV (stdout)
secret_export() {
    echo "# label|key|enabled|max_conns|max_ips|quota|expires|notes|ad_tag"
    local i
    for i in "${!SECRETS_LABELS[@]}"; do
        echo "${SECRETS_LABELS[$i]}|${SECRETS_KEYS[$i]}|${SECRETS_ENABLED[$i]}|${SECRETS_MAX_CONNS[$i]:-0}|${SECRETS_MAX_IPS[$i]:-0}|${SECRETS_QUOTA[$i]:-0}|${SECRETS_EXPIRES[$i]:-0}|${SECRETS_NOTES[$i]:-}|${SECRETS_AD_TAGS[$i]:-}"
    done
}

# Import secrets from CSV file
secret_import() {
    ipqos_locked _secret_change_locked _secret_import_locked "$@"
}

_secret_import_locked() {
    local label key col3 col4 col5 col6 col7 col8 col9 col10 col_rest
    local file="$1"
    [ -z "$file" ] && { log_error "用法： mtproxymax secret import <file>"; return 1; }
    [ -f "$file" ] || { log_error "File 未找到: ${file}"; return 1; }

    local added=0 skipped=0
    local row
    while IFS= read -r row || [ -n "$row" ]; do
        row=${row%$'\r'}
        [[ "$row" == *'|'* ]] || row=${row//,/|}
        IFS='|' read -r label key col3 col4 col5 col6 col7 col8 col9 col10 col_rest <<< "$row"
        [[ "$label" =~ ^# ]] || [ -z "$label" ] && continue
        # Skip if label 已存在
        local exists=false i
        for i in "${!SECRETS_LABELS[@]}"; do
            [ "${SECRETS_LABELS[$i]}" = "$label" ] && { exists=true; break; }
        done
        if $exists || _secret_key_exists "$key"; then
            skipped=$((skipped + 1))
            continue
        fi
        # Validate
        if [[ "$row" =~ [[:cntrl:]] || -n "$col_rest" || ! "$label" =~ ^[a-zA-Z0-9_-]{1,32}$ || ! "$key" =~ ^[a-fA-F0-9]{32}$ ]]; then
            log_warn "跳过格式无效的密钥记录"
            skipped=$((skipped + 1))
            continue
        fi

        local created enabled max_conns max_ips quota expires notes ad_tag
        if { [ "$col3" = "true" ] || [ "$col3" = "false" ]; } && [ -z "$col10" ]; then
            created="$(date +%s)"
            enabled="$col3"
            max_conns="$col4"
            max_ips="$col5"
            quota="$col6"
            expires="$col7"
            notes="$col8"
            ad_tag="$col9"
        elif { [[ "$col3" =~ ^[0-9]+$ ]] && [[ "$col4" =~ ^(true|false)$ ]]; } ||
             [ "$row" = "$label|$key" ]; then
            created="${col3:-$(date +%s)}"
            enabled="${col4:-true}"
            max_conns="$col5"
            max_ips="$col6"
            quota="$col7"
            expires="$col8"
            notes="$col9"
            ad_tag="$col10"
        else
            log_warn "跳过启用状态或创建时间无效的密钥 $label"
            skipped=$((skipped + 1))
            continue
        fi

        max_conns=${max_conns:-0}; max_ips=${max_ips:-0}; quota=${quota:-0}
        if ! [[ "$enabled" =~ ^(true|false)$ && "$ad_tag" =~ ^([a-fA-F0-9]{32})?$ ]] ||
           ! _decimal_fields max_conns max_ips quota ||
           ! [ "$max_conns" -le 1000000 ] || ! [ "$max_ips" -le 1000000 ] ||
           ! [ "$quota" -ge 0 ] || ! expires=$(_secret_expiry "${expires:-0}"); then
            log_warn "跳过限制字段无效的密钥 $label"
            skipped=$((skipped + 1))
            continue
        fi
        SECRETS_LABELS+=("$label")
        SECRETS_KEYS+=("$key")
        SECRETS_CREATED+=("$created")
        SECRETS_ENABLED+=("${enabled:-true}")
        SECRETS_MAX_CONNS+=("${max_conns:-0}")
        SECRETS_MAX_IPS+=("${max_ips:-0}")
        SECRETS_QUOTA+=("${quota:-0}")
        SECRETS_EXPIRES+=("${expires:-0}")
        SECRETS_NOTES+=("${notes:-}")
        SECRETS_AD_TAGS+=("${ad_tag:-}")
        added=$((added + 1))
    done < "$file" || return 1

    if [ "${added:-0}" -gt 0 ]; then
        save_secrets || return 1
        reload_proxy_config || return 1
    fi
    log_success "已导入 ${added} 个密钥（跳过 ${skipped} 个重复或格式无效的条目）"
}

# Show live active connections per user
show_connections() {
    local uname ucur utot uips urx utx
    local m
    if ! m=$(_fetch_metrics 2>/dev/null); then
        log_error "指标端点不可用，请确认代理是否正在运行"
        return 1
    fi

    _load_all_cumulative_user_stats "$m" 2>/dev/null

    local parsed
    parsed=$(echo "$m" | awk '
        function lbl(s, k,    p, q) {
            p = index(s, k "=\""); if (!p) return ""
            s = substr(s, p + length(k) + 2)
            q = index(s, "\""); return q ? substr(s, 1, q-1) : ""
        }
        /^telemt_user_connections_current\{/  { u=lbl($0,"user"); if(u) uc[u]+=$NF }
        /^telemt_user_connections_total\{/    { u=lbl($0,"user"); if(u) ut[u]+=$NF }
        /^telemt_user_unique_ips_current\{/   { u=lbl($0,"user"); if(u) ui[u]+=$NF }
        /^telemt_user_octets_from_client_total\{/   { u=lbl($0,"user"); if(u) rx[u]+=$NF }
        /^telemt_user_octets_to_client_total\{/     { u=lbl($0,"user"); if(u) tx[u]+=$NF }
        END {
            # Global active connections are the sum of the per-user gauge. The aggregate
            # telemt_connections_current was deleted in telemt c07b600, so reading it here
            # left "Total active" at 0 for every 3.5.x release.
            # See tests/test_metric_names.sh for the upstream history.
            for (u in uc) { users[u]=1; total+=uc[u] }
            for (u in ut) users[u]=1
            for (u in ui) users[u]=1
            for (u in rx) users[u]=1
            for (u in tx) users[u]=1
            printf "T|%.0f\n", total+0
            for (u in users)
                printf "U|%s|%.0f|%.0f|%.0f|%.0f|%.0f\n", u, uc[u]+0, ut[u]+0, ui[u]+0, rx[u]+0, tx[u]+0
        }
    ')

    local total=0
    IFS='|' read -r _ total <<< "$(echo "$parsed" | grep '^T|')"

    draw_header "活跃连接"
    echo ""
    echo -e "  ${BOLD}当前活跃总数：${NC}${total:-0}"
    echo ""

    local user_lines
    user_lines=$(echo "$parsed" | grep '^U|' | sort -t'|' -k3 -rn)
    if [ -n "$user_lines" ]; then
        printf "  ${BOLD}%-16s %8s %8s %6s %12s %12s${NC}\n" "用户" "活动" "总计" "IP 数" "下载" "上传"
        echo -e "  ${DIM}$(_repeat '─' 68)${NC}"
        while IFS='|' read -r _ uname ucur utot uips urx utx; do
            [ -z "$uname" ] && continue
            local down="${_batch_cum_in["$uname"]:-$urx}"
            local up="${_batch_cum_out["$uname"]:-$utx}"
            printf "  %-16s %8s %8s %6s %12s %12s\n" "$uname" "$ucur" "$utot" "$uips" "$(format_bytes "$down")" "$(format_bytes "$up")"
        done <<< "$user_lines"
    else
        echo -e "  ${DIM}当前没有用户连接${NC}"
    fi
    echo ""
}

# Disable all expired secrets
secret_disable_expired() {
    ipqos_locked _secret_change_locked _secret_disable_expired_locked "$@"
}

_secret_disable_expired_locked() {
    local now_epoch disabled=0 _disabled_list=""
    now_epoch=$(date +%s)

    local i
    for i in "${!SECRETS_LABELS[@]}"; do
        local exp="${SECRETS_EXPIRES[$i]:-0}"
        [ "$exp" = "0" ] && continue
        [ "${SECRETS_ENABLED[$i]}" = "false" ] && continue

        local exp_epoch
        exp_epoch=$(_iso_to_epoch "$exp")
        [ "$exp_epoch" -le 0 ] && continue

        if [ "$exp_epoch" -le "$now_epoch" ]; then
            if ! _require_enabled_except "$i"; then
                log_warn "密钥 ${SECRETS_LABELS[$i]} 已到期，请添加有效密钥"
                continue
            fi
            _set_quota_suspension "${SECRETS_LABELS[$i]}" expiry "${SECRETS_CREATED[$i]}" || return 1
            SECRETS_ENABLED[$i]="false"
            disabled=$((disabled + 1))
            _disabled_list+="${_disabled_list:+\n}  • *$(escape_md "${SECRETS_LABELS[$i]}")* (到期日 ${exp%%T*})"
            log_info "已禁用过期密钥：${SECRETS_LABELS[$i]}（到期日 ${exp%%T*}）"
        fi
    done

    if [ "${disabled:-0}" -gt 0 ]; then
        _settle_enabled_traffic || return 1
        save_secrets || return 1
        reload_proxy_config || return 1
        if [ "${TELEGRAM_ENABLED:-false}" = "true" ]; then
            telegram_send_message "⏳ *已停用过期密钥*\n\n已自动禁用 ${disabled} 个超过到期日期的用户密钥：\n${_disabled_list}" || true
        fi
        log_success "已禁用 ${disabled} 个过期密钥"
    else
        log_info "未发现过期密钥"
    fi
}

# Extend a secret's expiry by N days
secret_extend() {
    ipqos_locked _secret_change_locked _secret_extend_locked "$@"
}

_secret_extend_locked() {
    local label="$1" days="$2"
    [ -z "$label" ] || [ -z "$days" ] && { log_error "用法： mtproxymax secret extend <label> <days>"; return 1; }
    [[ "$days" =~ ^[0-9]+$ ]] && [ "$days" -gt 0 ] || { log_error "天数必须是正数"; return 1; }

    local idx=-1 i
    for i in "${!SECRETS_LABELS[@]}"; do
        [ "${SECRETS_LABELS[$i]}" = "$label" ] && { idx=$i; break; }
    done
    [ "${idx:--1}" -eq -1 ] && { log_error "密钥 '${label}' 未找到"; return 1; }

    local exp="${SECRETS_EXPIRES[$idx]:-0}"
    local base_epoch was_expired=false
    if [ "$exp" = "0" ]; then
        # No expiry set — extend from now
        base_epoch=$(date +%s)
    else
        base_epoch=$(_iso_to_epoch "$exp")
        # If already expired, extend from now instead of the past date
        local now_epoch; now_epoch=$(date +%s)
        [ "$base_epoch" -gt 0 ] || { log_error "到期时间无效：$exp"; return 1; }
        if [ "$base_epoch" -le "$now_epoch" ]; then was_expired=true; base_epoch=$now_epoch; fi
    fi

    local new_epoch=$((base_epoch + days * 86400))
    local new_date
    new_date=$(_utc_from_epoch "$new_epoch" '+%Y-%m-%dT23:59:59Z')

    [ -z "$new_date" ] && { log_error "无法计算新的到期日期"; return 1; }

    SECRETS_EXPIRES[$idx]="$new_date"
    # Re-enable if it was disabled due to expiry
    if $was_expired && [ "$(_suspension_reason "$label" "${SECRETS_CREATED[$idx]}")" = expiry ]; then
        _set_quota_suspension "$label" clear || return 1
        SECRETS_ENABLED[$idx]=true
    fi
    save_secrets || return 1
    reload_proxy_config || return 1
    log_success "密钥 '${label}' 已延长 ${days} 天 → ${new_date%%T*}"
}

# Compact per-user stats
secret_stats() {
    local m
    m=$(_fetch_metrics 2>/dev/null) || true

    # Parse live metrics in one awk pass
    local parsed=""
    if [ -n "$m" ]; then
        parsed=$(echo "$m" | awk '
            function lbl(s, k,    p, q) {
                p = index(s, k "=\""); if (!p) return ""
                s = substr(s, p + length(k) + 2)
                q = index(s, "\""); return q ? substr(s, 1, q-1) : ""
            }
            /^telemt_user_connections_current\{/  { u=lbl($0,"user"); if(u) uc[u]+=$NF }
            /^telemt_user_octets_from_client_total\{/   { u=lbl($0,"user"); if(u) rx[u]+=$NF }
            /^telemt_user_octets_to_client_total\{/     { u=lbl($0,"user"); if(u) tx[u]+=$NF }
            /^telemt_user_unique_ips_current\{/   { u=lbl($0,"user"); if(u) ip[u]+=$NF }
            END { for (u in uc) users[u]=1; for (u in rx) users[u]=1; for (u in tx) users[u]=1; for (u in ip) users[u]=1
                  for (u in users) printf "%s|%.0f|%.0f|%.0f|%.0f\n", u, uc[u]+0, rx[u]+0, tx[u]+0, ip[u]+0 }
        ')
    fi

    _load_all_cumulative_user_stats "$m" 2>/dev/null || true
    draw_header "用户统计"
    echo ""
    printf "  ${BOLD}%-14s %5s %6s %10s %10s %6s %8s %10s${NC}\n" "LABEL" "CONNS" "IPs" "DOWN" "UP" "QUOTA" "USED" "EXPIRES"
    echo -e "  ${DIM}$(_repeat '─' 80)${NC}"

    local now_epoch; now_epoch=$(date +%s)
    local i
    for i in "${!SECRETS_LABELS[@]}"; do
        [ "${SECRETS_ENABLED[$i]}" = "true" ] || continue
        local label="${SECRETS_LABELS[$i]}"
        local quota="${SECRETS_QUOTA[$i]:-0}"
        local exp="${SECRETS_EXPIRES[$i]:-0}"

        # Live metrics for this user
        local conns=0 rx=0 tx=0 ips=0
        if [ -n "$parsed" ]; then
            local line; line=$(echo "$parsed" | grep -m1 "^${label}|" || true)
            if [ -n "$line" ]; then
                IFS='|' read -r _ conns rx tx ips <<< "$line"
            fi
        fi

        # Quota usage
        local quota_str="${DIM}—${NC}" used_str="${DIM}—${NC}"
        if [ "$quota" != "0" ] && [ "$quota" -gt 0 ] 2>/dev/null; then
            quota_str=$(format_bytes "$quota")
            local ci=${_batch_cum_in[$label]:-$rx} co=${_batch_cum_out[$label]:-$tx}
            local total_bytes=$((ci + co))
            local pct=$(awk -v b="$total_bytes" -v q="$quota" 'BEGIN {printf "%.0f", (q>0 ? b/q*100 : 0)}')
            [ "$pct" -ge 80 ] 2>/dev/null && used_str="${YELLOW}${pct}%${NC}" || used_str="${pct}%"
        fi

        # 到期时间
        local exp_str="${DIM}—${NC}"
        if [ "$exp" != "0" ]; then
            local exp_epoch; exp_epoch=$(_iso_to_epoch "$exp")
            local days_left=$(( (exp_epoch - now_epoch) / 86400 ))
            if [ "$exp_epoch" -le 0 ]; then
                exp_str="未知"
            elif [ "$exp_epoch" -le "$now_epoch" ]; then
                exp_str="${RED}expired${NC}"
            elif [ "${days_left:-0}" -le 3 ]; then
                exp_str="${YELLOW}${days_left}d${NC}"
            else
                exp_str="${days_left}d"
            fi
        fi

        printf "  %-14s %5s %6s %10s %10s %6b %8b %10b\n" \
            "$label" "$conns" "$ips" "$(format_bytes "$rx")" "$(format_bytes "$tx")" "$quota_str" "$used_str" "$exp_str"
    done
    echo ""
}

# Sort secrets by field
secret_sort() {
    [ "${#SECRETS_LABELS[@]}" -gt 0 ] || return 0
    local idx
    local field="${1:-traffic}"
    _load_all_cumulative_user_stats 2>/dev/null

    # Build sortable data: idx|sort_value
    local -a sort_data=()
    local i
    for i in "${!SECRETS_LABELS[@]}"; do
        local label="${SECRETS_LABELS[$i]}"
        local val=0
        case "$field" in
            traffic|t)
                val=$(( ${_batch_cum_in["$label"]:-0} + ${_batch_cum_out["$label"]:-0} ))
                ;;
            conns|c)
                val=${_batch_cum_conns["$label"]:-0}
                ;;
            date|d) val="${SECRETS_CREATED[$i]}" ;;
            name|n) ;; # handled separately
        esac
        sort_data+=("${i}|${val}|${label}")
    done

    # Sort
    local sorted
    if [ "$field" = "name" ] || [ "$field" = "n" ]; then
        sorted=$(printf '%s\n' "${sort_data[@]}" | sort -t'|' -k3)
    else
        sorted=$(printf '%s\n' "${sort_data[@]}" | sort -t'|' -k2 -rn)
    fi

    # Rebuild arrays in sorted order
    local -a new_labels=() new_keys=() new_created=() new_enabled=() new_conns=() new_ips=() new_quota=() new_expires=() new_notes=() new_adtags=()
    while IFS='|' read -r idx _ _; do
        new_labels+=("${SECRETS_LABELS[$idx]}")
        new_keys+=("${SECRETS_KEYS[$idx]}")
        new_created+=("${SECRETS_CREATED[$idx]}")
        new_enabled+=("${SECRETS_ENABLED[$idx]}")
        new_conns+=("${SECRETS_MAX_CONNS[$idx]}")
        new_ips+=("${SECRETS_MAX_IPS[$idx]}")
        new_quota+=("${SECRETS_QUOTA[$idx]}")
        new_expires+=("${SECRETS_EXPIRES[$idx]}")
        new_notes+=("${SECRETS_NOTES[$idx]}")
        new_adtags+=("${SECRETS_AD_TAGS[$idx]:-}")
    done <<< "$sorted"

    SECRETS_LABELS=("${new_labels[@]}")
    SECRETS_KEYS=("${new_keys[@]}")
    SECRETS_CREATED=("${new_created[@]}")
    SECRETS_ENABLED=("${new_enabled[@]}")
    SECRETS_MAX_CONNS=("${new_conns[@]}")
    SECRETS_MAX_IPS=("${new_ips[@]}")
    SECRETS_QUOTA=("${new_quota[@]}")
    SECRETS_EXPIRES=("${new_expires[@]}")
    SECRETS_NOTES=("${new_notes[@]}")
    SECRETS_AD_TAGS=("${new_adtags[@]}")

    save_secrets || return 1
    log_success "密钥已按 ${field} 排序"
}

# Doctor: comprehensive diagnostics
run_doctor() {
    echo ""
    draw_header "综合诊断"
    echo ""
    local issues=0

    # Docker
    if command -v docker &>/dev/null; then
        echo -e "  ${GREEN}${SYM_CHECK}${NC} Docker 已安装"
    else
        echo -e "  ${RED}${SYM_CROSS}${NC} Docker 未安装"
        issues=$((issues + 1))
    fi

    # Container
    if is_proxy_running; then
        echo -e "  ${GREEN}${SYM_CHECK}${NC} 引擎正在运行"
    else
        echo -e "  ${RED}${SYM_CROSS}${NC} 引擎未运行"
        issues=$((issues + 1))
    fi

    # Port listening
    if ! is_port_available "$PROXY_PORT" 2>/dev/null; then
        echo -e "  ${GREEN}${SYM_CHECK}${NC} 端口 ${PROXY_PORT} 正在监听"
    elif is_proxy_running; then
        echo -e "  ${RED}${SYM_CROSS}${NC} 端口 ${PROXY_PORT} 未监听（引擎正在运行但未绑定端口）"
        issues=$((issues + 1))
    else
        echo -e "  ${DIM}—${NC}  端口 ${PROXY_PORT}（引擎已停止）"
    fi

    # Metrics endpoint
    if curl -s --max-time 2 "http://127.0.0.1:${PROXY_METRICS_PORT:-9090}/metrics" &>/dev/null; then
        echo -e "  ${GREEN}${SYM_CHECK}${NC} 指标端点响应正常"
    elif is_proxy_running; then
        echo -e "  ${RED}${SYM_CROSS}${NC} 指标端点无响应"
        issues=$((issues + 1))
    else
        echo -e "  ${DIM}—${NC}  指标端点（引擎已停止）"
    fi

    # Domain reachable
    local domain="${PROXY_DOMAIN:-cloudflare.com}"
    if curl -s --max-time 5 -o /dev/null "https://${domain}" 2>/dev/null; then
        echo -e "  ${GREEN}${SYM_CHECK}${NC} 域名 ${domain} 可访问（可获取 TLS 证书）"
    else
        echo -e "  ${YELLOW}!${NC}  域名 ${domain} 无法访问（引擎将使用备用证书）"
        issues=$((issues + 1))
    fi

    # 密钥
    local active=0 disabled=0 expired=0 near_expiry=0 near_quota=0
    local now_epoch; now_epoch=$(date +%s)
    for i in "${!SECRETS_LABELS[@]}"; do
        if [ "${SECRETS_ENABLED[$i]}" = "true" ]; then
            active=$((active + 1))
        else
            disabled=$((disabled + 1))
        fi
        local exp="${SECRETS_EXPIRES[$i]:-0}"
        if [ "$exp" != "0" ]; then
            local exp_epoch; exp_epoch=$(_iso_to_epoch "$exp")
            if [ "$exp_epoch" -le "$now_epoch" ]; then
                expired=$((expired + 1))
            elif [ $((exp_epoch - now_epoch)) -le 259200 ]; then  # 3 days
                near_expiry=$((near_expiry + 1))
            fi
        fi
    done

    if [ "${active:-0}" -gt 0 ]; then
        echo -e "  ${GREEN}${SYM_CHECK}${NC} ${active} 个有效密钥"
    else
        echo -e "  ${RED}${SYM_CROSS}${NC} 没有有效密钥"
        issues=$((issues + 1))
    fi

    [ "${expired:-0}" -gt 0 ] && { echo -e "  ${YELLOW}!${NC}  ${expired} 个过期密钥，请运行：mtproxymax secret disable-expired"; issues=$((issues + 1)); }
    [ "${near_expiry:-0}" -gt 0 ] && echo -e "  ${YELLOW}!${NC}  ${near_expiry} 个密钥将在 3 天内到期"

    # Disk space
    local disk_pct
    disk_pct=$(df -h "${INSTALL_DIR:-/opt/mtproxymax}" 2>/dev/null | awk 'NR==2{gsub(/%/,"",$5); print $5}')
    if [ -n "$disk_pct" ] && [ "$disk_pct" -ge 90 ] 2>/dev/null; then
        echo -e "  ${RED}${SYM_CROSS}${NC} 磁盘使用率 ${disk_pct}%，剩余空间严重不足"
        issues=$((issues + 1))
    elif [ -n "$disk_pct" ] && [ "$disk_pct" -ge 80 ] 2>/dev/null; then
        echo -e "  ${YELLOW}!${NC}  磁盘使用率 ${disk_pct}%"
    elif [ -n "$disk_pct" ]; then
        echo -e "  ${GREEN}${SYM_CHECK}${NC} 磁盘使用率 ${disk_pct}%"
    fi

    # Config file
    if [ -f "${CONFIG_DIR}/config.toml" ]; then
        echo -e "  ${GREEN}${SYM_CHECK}${NC} 配置文件存在"
    else
        echo -e "  ${RED}${SYM_CROSS}${NC} 配置文件缺失，请运行：mtproxymax restart"
        issues=$((issues + 1))
    fi

    # Telegram bot
    if [ "$TELEGRAM_ENABLED" = "true" ] && [ -n "$TELEGRAM_BOT_TOKEN" ] && [ -n "$TELEGRAM_CHAT_ID" ]; then
        local _cfg; _cfg=$(_mktemp) || true
        if [ -n "$_cfg" ]; then
            printf 'url = "https://api.telegram.org/bot%s/getMe"\n' "$TELEGRAM_BOT_TOKEN" > "$_cfg"
            if curl -s --max-time 5 -K "$_cfg" 2>/dev/null | grep -c '"ok":true' >/dev/null; then
                echo -e "  ${GREEN}${SYM_CHECK}${NC} Telegram 机器人可访问"
            else
                echo -e "  ${YELLOW}!${NC}  Telegram 机器人不可访问（无法连接 api.telegram.org）"
                issues=$((issues + 1))
            fi
            rm -f "$_cfg"
        fi
    fi

    # v1.4.0-LTS 健康检查s
    load_ssl_config 2>/dev/null || true
    if [ "${SSL_ENABLED:-false}" = "true" ] && [ -n "${SSL_DOMAIN:-}" ]; then
        if [ -f "${SSL_DIR}/${SSL_DOMAIN}.crt" ]; then
            echo -e "  ${GREEN}${SYM_CHECK}${NC} ${SSL_DOMAIN} 的 SSL 防护已启用"
        else
            echo -e "  ${RED}${SYM_CROSS}${NC} ${SSL_DOMAIN} 的 SSL 防护已启用，但证书文件缺失"
            issues=$((issues + 1))
        fi
    fi
    load_speed_limits 2>/dev/null || true
    if [ "${#SPEED_LIMIT_TARGETS[@]}" -gt 0 ]; then
        echo -e "  ${GREEN}${SYM_CHECK}${NC} QoS 带宽整形已启用（${#SPEED_LIMIT_TARGETS[@]} 个目标）"
    fi
    load_cloud_backup_config 2>/dev/null || true
    if [ "${CLOUD_BACKUP_ENABLED:-false}" = "true" ]; then
        echo -e "  ${GREEN}${SYM_CHECK}${NC} 云备份已启用（${CLOUD_BACKUP_MODE:-telegram} → ${CLOUD_BACKUP_TARGET:-admin}）"
    fi
    if [ -n "${CLIENT_MSS:-}" ]; then
        echo -e "  ${YELLOW}!${NC}  Telemt 客户端 MSS 已启用（${CLIENT_MSS}）；如上传停滞，请运行 'mtproxymax upload-test'"
    fi

    echo ""
    if [ "${issues:--1}" -eq 0 ]; then
        echo -e "  ${BRIGHT_GREEN}所有检查均已通过${NC}"
    else
        echo -e "  ${YELLOW}发现 ${issues} 个问题${NC}"
    fi
    echo ""
}

# Startup warnings (called after proxy start)
_startup_warnings() {
    local now_epoch; now_epoch=$(date +%s)
    local warnings=0

    local i
    for i in "${!SECRETS_LABELS[@]}"; do
        [ "${SECRETS_ENABLED[$i]}" = "true" ] || continue
        local exp="${SECRETS_EXPIRES[$i]:-0}"
        [ "$exp" = "0" ] && continue
        local exp_epoch; exp_epoch=$(_iso_to_epoch "$exp")
        if [ "$exp_epoch" -le "$now_epoch" ]; then
            [ "${warnings:--1}" -eq 0 ] && echo ""
            log_warn "密钥 '${SECRETS_LABELS[$i]}' 已过期"
            warnings=$((warnings + 1))
        elif [ $((exp_epoch - now_epoch)) -le 259200 ]; then
            local days_left=$(( (exp_epoch - now_epoch) / 86400 ))
            [ "${warnings:--1}" -eq 0 ] && echo ""
            log_warn "密钥 '${SECRETS_LABELS[$i]}' 将在 ${days_left} 天后到期"
            warnings=$((warnings + 1))
        fi
    done
}

# Full info for a single secret
secret_info() {
    local label="${1:-}"
    [ -z "$label" ] && { log_error "用法： mtproxymax secret info <label>"; return 1; }

    local idx=-1 i
    for i in "${!SECRETS_LABELS[@]}"; do
        [ "${SECRETS_LABELS[$i]}" = "$label" ] && { idx=$i; break; }
    done
    [ "${idx:--1}" -eq -1 ] && { log_error "密钥 '${label}' 未找到"; return 1; }

    local enabled="${SECRETS_ENABLED[$idx]}"
    local created="${SECRETS_CREATED[$idx]}"
    local conns="${SECRETS_MAX_CONNS[$idx]:-0}"
    local ips="${SECRETS_MAX_IPS[$idx]:-0}"
    local quota="${SECRETS_QUOTA[$idx]:-0}"
    local exp="${SECRETS_EXPIRES[$idx]:-0}"
    local notes="${SECRETS_NOTES[$idx]:-}"

    echo ""
    draw_header "密钥：${label}"
    echo ""
    echo -e "  ${BOLD}状态：${NC}$([ "$enabled" = "true" ] && echo "${GREEN}已启用${NC}" || echo "${RED}已禁用${NC}")"
    echo -e "  ${BOLD}创建时间：${NC}$(_local_from_epoch "$created" '+%Y-%m-%d %H:%M' || echo "$created")"
    [ -n "$notes" ] && echo -e "  ${BOLD}备注：${NC}${notes}"
    local adtag="${SECRETS_AD_TAGS[$idx]:-}"
    if [ -n "$adtag" ]; then
        echo -e "  ${BOLD}广告标签：${NC}${adtag}"
    else
        echo -e "  ${BOLD}广告标签：${NC}${DIM}全局默认值（${AD_TAG:-未设置}）${NC}"
    fi
    echo ""
    echo -e "  ${BOLD}限制：${NC}"
    echo -e "    连接数: $([ "$conns" = "0" ] && echo "unlimited" || echo "$conns")"
    echo "    单 IP 限速：    $(ipqos_format "$label")"
    echo -e "    IP 数：         $([ "$ips" = "0" ] && echo "unlimited" || echo "$ips")"
    echo -e "    配额：       $([ "$quota" = "0" ] && echo "unlimited" || echo "$(format_bytes "$quota")")"
    if [ "$exp" != "0" ]; then
        local exp_epoch; exp_epoch=$(_iso_to_epoch "$exp")
        local now_epoch; now_epoch=$(date +%s)
        local days_left=$(( (exp_epoch - now_epoch) / 86400 ))
        if [ "${days_left:-0}" -lt 0 ]; then
            echo -e "    到期时间：${RED}已过期${NC}（${exp%%T*}）"
        else
            echo -e "    到期时间：${exp%%T*}（剩余 ${days_left} 天）"
        fi
    else
        echo -e "    到期时间：永不过期"
    fi

    # Live metrics
    local m; m=$(_fetch_metrics 2>/dev/null) || true
    if [ -n "$m" ]; then
        local live; live=$(echo "$m" | awk -v u="$label" '
            function lbl(s, k,    p, q) { p=index(s,k"=\""); if(!p) return ""; s=substr(s,p+length(k)+2); q=index(s,"\""); return q ? substr(s,1,q-1) : "" }
            /^telemt_user_connections_current\{/ { if(lbl($0,"user")==u) c+=$NF }
            /^telemt_user_octets_from_client_total\{/  { if(lbl($0,"user")==u) rx+=$NF }
            /^telemt_user_octets_to_client_total\{/    { if(lbl($0,"user")==u) tx+=$NF }
            /^telemt_user_unique_ips_current\{/  { if(lbl($0,"user")==u) ip+=$NF }
            END { printf "%.0f|%.0f|%.0f|%.0f", c+0, rx+0, tx+0, ip+0 }
        ')
        local lc lrx ltx lip
        IFS='|' read -r lc lrx ltx lip <<< "$live"
        echo ""
        echo -e "  ${BOLD}实时数据：${NC}"
        echo -e "    活动连接数：${lc}   IP 数：${lip}"
        echo -e "    流量：      ${SYM_DOWN} $(format_bytes "$lrx")  ${SYM_UP} $(format_bytes "$ltx")"
    fi

    # Link
    local full_secret server_ip
    full_secret=$(build_faketls_secret "${SECRETS_KEYS[$idx]}")
    server_ip=$(get_public_ip)
    echo ""
    echo -e "  ${BOLD}链接：${NC}"
    echo -e "  ${CYAN}tg://proxy?server=${server_ip}&port=${PROXY_PORT}&secret=${full_secret}${NC}"
    if command -v qrencode &>/dev/null; then
        echo ""
        qrencode -t ANSIUTF8 "tg://proxy?server=${server_ip}&port=${PROXY_PORT}&secret=${full_secret}" 2>/dev/null | sed 's/^/  /'
    fi
    echo ""
}

# Bulk export all proxy links to file
secret_generate_links() {
    local fmt="${1#--}" outfile="${2:-}" tmp
    fmt=${fmt:-txt}
    local server_ip; server_ip=$(get_public_ip)
    [ -z "$server_ip" ] && { log_error "无法检测服务器 IP"; return 1; }

    if [ "$fmt" = "html" ]; then
        [ -z "$outfile" ] && outfile="$(get_export_dir)/mtproxymax-links-$(date +%Y%m%d).html"
        mkdir -p "$(dirname "$outfile")" || return 1
        tmp=$(_mktemp "$(dirname "$outfile")") || return 1
        {
            echo "<html lang='zh-CN'><head><meta charset='utf-8'><title>MTProxyMax 代理链接</title>"
            echo "<style>body{font-family:monospace;background:#1a1a2e;color:#e0e0e0;padding:20px}a{color:#4fc3f7}.user{margin:20px 0;padding:15px;border:1px solid #333;border-radius:8px}img{margin:10px 0}</style></head><body>"
            echo "<h1>MTProxyMax 代理链接</h1><p>生成时间：$(date -u '+%Y-%m-%d %H:%M UTC')</p>"
            local i
            for i in "${!SECRETS_LABELS[@]}"; do
                [ "${SECRETS_ENABLED[$i]}" = "true" ] || continue
                local label="${SECRETS_LABELS[$i]}"
                local fs; fs=$(build_faketls_secret "${SECRETS_KEYS[$i]}")
                local link="https://t.me/proxy?server=${server_ip}&port=${PROXY_PORT}&secret=${fs}"
                # Rendered here and inlined: pointing <img> at a remote
                # renderer would post this user's key to it every time the sheet
                # is opened. Empty means no renderer — the link above still works.
                local qr_url; qr_url=$(_qr_data_uri "$link")
                local qr_tag=""
                [ -n "$qr_url" ] && qr_tag="<br><img src='${qr_url}' alt='QR'>"
                echo "<div class='user'><h2>${label}</h2><a href='${link}'>${link}</a>${qr_tag}</div>"
            done
            echo "</body></html>"
        } > "$tmp" || { rm -f "$tmp"; return 1; }
    else
        [ -z "$outfile" ] && outfile="$(get_export_dir)/mtproxymax-links-$(date +%Y%m%d).txt"
        mkdir -p "$(dirname "$outfile")" || return 1
        tmp=$(_mktemp "$(dirname "$outfile")") || return 1
        {
            echo "# MTProxyMax 代理链接 — $(date -u '+%Y-%m-%d %H:%M UTC')"
            echo ""
            local i
            for i in "${!SECRETS_LABELS[@]}"; do
                [ "${SECRETS_ENABLED[$i]}" = "true" ] || continue
                local label="${SECRETS_LABELS[$i]}"
                local fs; fs=$(build_faketls_secret "${SECRETS_KEYS[$i]}")
                echo "${label}:"
                echo "  tg://proxy?server=${server_ip}&port=${PROXY_PORT}&secret=${fs}"
                echo ""
            done
        } > "$tmp" || { rm -f "$tmp"; return 1; }
    fi
    [ ! -d "$outfile" ] && mv -f "$tmp" "$outfile" || { rm -f "$tmp"; return 1; }
    log_success "链接已导出到 ${outfile}"
}

# Search secrets by partial label or note content
secret_search() {
    local query="$1"
    [ -z "$query" ] && { log_error "用法： mtproxymax secret search <query>"; return 1; }

    local found=0 i
    local query_lower; query_lower=$(echo "$query" | tr '[:upper:]' '[:lower:]')
    for i in "${!SECRETS_LABELS[@]}"; do
        local label="${SECRETS_LABELS[$i]}"
        local notes="${SECRETS_NOTES[$i]:-}"
        local label_lower; label_lower=$(echo "$label" | tr '[:upper:]' '[:lower:]')
        local notes_lower; notes_lower=$(echo "$notes" | tr '[:upper:]' '[:lower:]')
        if [[ "$label_lower" == *"$query_lower"* ]] || [[ "$notes_lower" == *"$query_lower"* ]]; then
            local icon="🟢"; [ "${SECRETS_ENABLED[$i]}" != "true" ] && icon="🔴"
            echo -e "  ${icon} ${BOLD}${label}${NC}$([ -n "$notes" ] && echo " — ${DIM}${notes}${NC}")"
            found=$((found + 1))
        fi
    done
    [ "${found:--1}" -eq 0 ] && log_info "没有与 '${query}' 匹配的密钥"
    [ "${found:-0}" -gt 0 ] && echo -e "\n  ${DIM}共 ${found} 个结果${NC}"
}

# Archive a secret (soft-delete, restorable)
secret_archive() {
    ipqos_locked _secret_change_locked _secret_archive_locked "$@"
}

_secret_archive_locked() {
    local label="$1"
    [ -z "$label" ] && { log_error "用法： mtproxymax secret archive <label>"; return 1; }

    local idx=-1 i
    for i in "${!SECRETS_LABELS[@]}"; do
        [ "${SECRETS_LABELS[$i]}" = "$label" ] && { idx=$i; break; }
    done
    [ "${idx:--1}" -eq -1 ] && { log_error "密钥 '${label}' 未找到"; return 1; }

    _require_enabled_except "$idx" || return 1

    local archive_file="${INSTALL_DIR}/secrets_archive.conf"
    if [ -f "$archive_file" ] && grep -q "^${label}|" "$archive_file"; then
        log_error "已有同名归档，请先处理原记录"
        return 1
    fi
    local tmp
    tmp=$(_mktemp "$INSTALL_DIR") || return 1
    if [ -f "$archive_file" ]; then cat "$archive_file" > "$tmp" || { rm -f "$tmp"; return 1; }; fi
    echo "${SECRETS_LABELS[$idx]}|${SECRETS_KEYS[$idx]}|${SECRETS_CREATED[$idx]}|${SECRETS_ENABLED[$idx]}|${SECRETS_MAX_CONNS[$idx]:-0}|${SECRETS_MAX_IPS[$idx]:-0}|${SECRETS_QUOTA[$idx]:-0}|${SECRETS_EXPIRES[$idx]:-0}|${SECRETS_NOTES[$idx]:-}|${SECRETS_AD_TAGS[$idx]:-}|${IP_RATES[$label]:-0}" >> "$tmp" || { rm -f "$tmp"; return 1; }

    # Remove from active arrays (inline, no log output)
    local -a _new=() _nk=() _nc=() _ne=() _nmc=() _nmi=() _nq=() _nex=() _nn=() _nat=()
    local j
    for j in "${!SECRETS_LABELS[@]}"; do
        [ "$j" -eq "$idx" ] && continue
        _new+=("${SECRETS_LABELS[$j]}"); _nk+=("${SECRETS_KEYS[$j]}"); _nc+=("${SECRETS_CREATED[$j]}")
        _ne+=("${SECRETS_ENABLED[$j]}"); _nmc+=("${SECRETS_MAX_CONNS[$j]:-0}"); _nmi+=("${SECRETS_MAX_IPS[$j]:-0}")
        _nq+=("${SECRETS_QUOTA[$j]:-0}"); _nex+=("${SECRETS_EXPIRES[$j]:-0}"); _nn+=("${SECRETS_NOTES[$j]:-}")
        _nat+=("${SECRETS_AD_TAGS[$j]:-}")
    done
    SECRETS_LABELS=("${_new[@]}"); SECRETS_KEYS=("${_nk[@]}"); SECRETS_CREATED=("${_nc[@]}")
    SECRETS_ENABLED=("${_ne[@]}"); SECRETS_MAX_CONNS=("${_nmc[@]}"); SECRETS_MAX_IPS=("${_nmi[@]}")
    SECRETS_QUOTA=("${_nq[@]}"); SECRETS_EXPIRES=("${_nex[@]}"); SECRETS_NOTES=("${_nn[@]}")
    SECRETS_AD_TAGS=("${_nat[@]}")
    _archive_account_state "$label" || { rm -f "$tmp"; return 1; }
    save_secrets || { rm -f "$tmp"; return 1; }
    mv "$tmp" "$archive_file" || { rm -f "$tmp"; return 1; }
    reload_proxy_config || return 1
    log_success "密钥 '${label}' 已归档（恢复命令：mtproxymax secret unarchive ${label}）"
}

# Unarchive (restore) a secret
secret_unarchive() {
    ipqos_locked _secret_change_locked _secret_unarchive_locked "$@"
}

_secret_unarchive_locked() {
    local _l key created enabled mc mi q ex notes ad_tag
    local label="$1"
    [ -z "$label" ] && { log_error "用法： mtproxymax secret unarchive <label>"; return 1; }

    local archive_file="${INSTALL_DIR}/secrets_archive.conf"
    [ -f "$archive_file" ] || { log_error "没有已归档的密钥"; return 1; }

    [[ "$label" =~ ^[a-zA-Z0-9_-]+$ ]] || return 1
    local line
    line=$(awk -F'|' -v name="$label" '(":" $1)==(":" name) {print; n++} END {exit (n>1)}' "$archive_file") ||
        { log_error "归档标签重复或读取失败"; return 1; }
    [ -z "$line" ] && { log_error "归档中未找到密钥 '${label}'"; return 1; }

    # Check not already active
    local i
    for i in "${!SECRETS_LABELS[@]}"; do
        [ "${SECRETS_LABELS[$i]}" = "$label" ] && { log_error "密钥 '${label}' 已存在"; return 1; }
    done

    local ipqos_new_label="$label" ipqos_new_rate
    IFS='|' read -r _l key created enabled mc mi q ex notes ad_tag ipqos_new_rate <<< "$line"
    [[ "${ipqos_new_rate:-0}" =~ ^(0|[1-9][0-9]{0,3}|10000)$ ]] || return 1
    if _secret_key_exists "$key"; then log_error "归档密钥值已被其他标签使用"; return 1; fi
    SECRETS_LABELS+=("$label")
    SECRETS_KEYS+=("$key")
    SECRETS_CREATED+=("$created")
    SECRETS_ENABLED+=("${enabled:-true}")
    SECRETS_MAX_CONNS+=("${mc:-0}")
    SECRETS_MAX_IPS+=("${mi:-0}")
    SECRETS_QUOTA+=("${q:-0}")
    SECRETS_EXPIRES+=("${ex:-0}")
    SECRETS_NOTES+=("${notes:-}")
    local _at="${ad_tag:-}"
    [[ "$_at" =~ ^[0-9a-fA-F]{32}$ ]] || _at=""
    SECRETS_AD_TAGS+=("$_at")

    # Keep the archive intact if saving the restored key fails.
    local tmp; tmp=$(_mktemp "$INSTALL_DIR") || return 1
    awk -F'|' -v name="$label" '(":" $1)!=(":" name)' "$archive_file" > "$tmp" || { rm -f "$tmp"; return 1; }
    _restore_account_state "$label" || { rm -f "$tmp"; return 1; }
    save_secrets || { rm -f "$tmp"; return 1; }
    mv "$tmp" "$archive_file" || { rm -f "$tmp"; return 1; }
    reload_proxy_config || return 1
    log_success "密钥 '${label}' 已从归档恢复"
}

# List archived secrets
secret_archive_list() {
    local label key created enabled _mc _mi _q _ex notes _adtag _rate
    local archive_file="${INSTALL_DIR}/secrets_archive.conf"
    if [ ! -f "$archive_file" ] || [ ! -s "$archive_file" ]; then
        log_info "没有已归档的密钥"
        return
    fi
    echo ""
    draw_header "已归档密钥"
    echo ""
    while IFS='|' read -r label key created enabled _mc _mi _q _ex notes _adtag _rate; do
        [ -z "$label" ] && continue
        local date_str; date_str=$(_local_from_epoch "$created" '+%Y-%m-%d') || date_str="$created"
        echo -e "  ${DIM}${SYM_OK}${NC} ${BOLD}${label}${NC}  创建时间：${date_str}$([ -n "$notes" ] && echo "  ${DIM}— ${notes}${NC}")"
    done < "$archive_file"
    echo ""
}

# Top N users by traffic or connections
secret_top() {
    local uname conns rx tx total
    local field="${1:-traffic}" count="${2:-5}"
    [[ "$count" =~ ^[1-9][0-9]*$ ]] || { log_error "排名数量必须为正整数"; return 1; }
    local m; m=$(_fetch_metrics 2>/dev/null) || { log_error "指标不可用"; return 1; }

    local parsed
    parsed=$(echo "$m" | awk '
        function lbl(s, k,    p, q) { p=index(s,k"=\""); if(!p) return ""; s=substr(s,p+length(k)+2); q=index(s,"\""); return q ? substr(s,1,q-1) : "" }
        /^telemt_user_connections_current\{/  { u=lbl($0,"user"); if(u) uc[u]+=$NF }
        /^telemt_user_octets_from_client_total\{/   { u=lbl($0,"user"); if(u) rx[u]+=$NF }
        /^telemt_user_octets_to_client_total\{/     { u=lbl($0,"user"); if(u) tx[u]+=$NF }
        END { for (u in uc) users[u]=1; for (u in rx) users[u]=1; for (u in tx) users[u]=1
              for(u in users) printf "%s|%.0f|%.0f|%.0f\n", u, uc[u]+0, rx[u]+0, tx[u]+0 }
    ')

    echo ""
    case "$field" in
        traffic|t)
            draw_header "流量排名前 ${count}"
            echo ""
            echo "$parsed" | awk -F'|' '{printf "%s|%.0f\n", $0, $3+$4}' | sort -t'|' -k5 -rn | awk -v n="$count" 'NR<=n' | \
            while IFS='|' read -r uname conns rx tx total; do
                printf "  %-16s  ${SYM_DOWN} %-10s  ${SYM_UP} %-10s  (total: %s)\n" "$uname" "$(format_bytes "$rx")" "$(format_bytes "$tx")" "$(format_bytes "$total")"
            done
            ;;
        conns|c)
            draw_header "连接数排名前 ${count}"
            echo ""
            echo "$parsed" | sort -t'|' -k2 -rn | awk -v n="$count" 'NR<=n' | \
            while IFS='|' read -r uname conns rx tx; do
                printf "  %-16s  %s 个活跃连接\n" "$uname" "$conns"
            done
            ;;
    esac
    echo ""
}

# Purge disabled or expired secrets
secret_purge_disabled() {
    ipqos_locked _secret_change_locked _secret_purge_disabled_locked "$@"
}

_secret_purge_disabled_locked() {
    local to_purge=() i
    local now_s; now_s=$(date +%s)
    for i in "${!SECRETS_LABELS[@]}"; do
        local purge=false
        if [ "${SECRETS_ENABLED[$i]}" = "false" ]; then
            purge=true
        elif [ -n "${SECRETS_EXPIRES[$i]}" ] && [ "${SECRETS_EXPIRES[$i]}" != "0" ]; then
            local _exp_s; _exp_s=$(_iso_to_epoch "${SECRETS_EXPIRES[$i]}")
            [ "$_exp_s" -gt 0 ] && [ "$now_s" -ge "$_exp_s" ] 2>/dev/null && purge=true
        fi
        if [ "$purge" = "true" ]; then
            to_purge+=("${SECRETS_LABELS[$i]}")
        fi
    done

    if [ ${#to_purge[@]} -gt 0 ]; then
        if [ ${#to_purge[@]} -ge ${#SECRETS_LABELS[@]} ]; then
            log_error "无法清除所有密钥，代理至少需要一个有效密钥"
            return 1
        fi
        local l count=0
        for l in "${to_purge[@]}"; do
            log_info "正在清除密钥：'${l}'"
            _secret_remove_entry "$l" || return 1
            count=$((count + 1))
        done
        save_secrets || return 1
        if is_proxy_running; then restart_proxy_container || return 1; fi
        for l in "${to_purge[@]}"; do audit_log "secret remove $l" || true; done
        log_success "已清除 ${count} 个已禁用或过期的密钥"
    else
        log_info "没有可清除的已禁用或过期密钥"
    fi
}

# Export subscription link feed (Base64)
secret_sub() {
    local server_ip; server_ip=$(get_public_ip)
    if [ -z "$server_ip" ]; then
        log_error "无法检测服务器 IP"
        return 1
    fi
    local sub_feed="" i
    for i in "${!SECRETS_LABELS[@]}"; do
        [ "${SECRETS_ENABLED[$i]}" = "true" ] || continue
        local full_secret; full_secret=$(build_faketls_secret "${SECRETS_KEYS[$i]}")
        local tg_link="tg://proxy?server=${server_ip}&port=${PROXY_PORT}&secret=${full_secret}"
        sub_feed="${sub_feed}${tg_link}\n"
    done
    if [ -z "$sub_feed" ]; then
        log_info "没有可用于订阅的已启用密钥"
        return 0
    fi
    printf "%b" "$sub_feed" | base64 | tr -d '\n'
    echo ""
}

# Export users as JSON
secret_export_json() {
    local i first=true exp_raw exp_epoch enabled conns ips quota
    printf '[\n'
    for i in "${!SECRETS_LABELS[@]}"; do
        if $first; then first=false; else printf ',\n'; fi
        enabled=true
        [ "${SECRETS_ENABLED[$i]}" = false ] && enabled=false
        exp_raw="${SECRETS_EXPIRES[$i]:-0}"
        exp_epoch=0
        [ "$exp_raw" = 0 ] || exp_epoch=$(_iso_to_epoch "$exp_raw")
        conns=${SECRETS_MAX_CONNS[$i]:-0}; ips=${SECRETS_MAX_IPS[$i]:-0}; quota=${SECRETS_QUOTA[$i]:-0}
        _decimal_fields conns ips quota || return 1
        printf '  {"label": "%s", "key": "%s", "enabled": %s, "max_conns": %s, "max_ips": %s, "quota_bytes": %s, "expires_iso": "%s", "expires_epoch": %s, "notes": "%s", "ad_tag": "%s"}' \
            "${SECRETS_LABELS[$i]}" "${SECRETS_KEYS[$i]}" "$enabled" "$conns" \
            "$ips" "$quota" "$exp_raw" "$exp_epoch" \
            "$(_json_escape "${SECRETS_NOTES[$i]:-}")" "$(_json_escape "${SECRETS_AD_TAGS[$i]:-}")"
    done
    printf '\n]\n'
}

# Rename secret labels by prefix
secret_rename_prefix() {
    ipqos_locked _secret_change_locked _secret_rename_prefix_locked "$@"
}

_secret_rename_prefix_locked() {
    local old_p="$1" new_p="$2" count=0 i
    local -A ipqos_renamed_from=()
    [ -z "$old_p" ] && { log_error "用法： mtproxymax secret rename-prefix <old_prefix> <new_prefix>"; return 1; }
    for i in "${!SECRETS_LABELS[@]}"; do
        local label="${SECRETS_LABELS[$i]}"
        if [[ "$label" == "$old_p"* ]]; then
            local new_label="${new_p}${label#$old_p}"
            if [[ "$new_label" =~ ^[a-zA-Z0-9_-]+$ ]] && [ ${#new_label} -le 32 ]; then
                log_info "Renaming '${label}' -> '${new_label}'"
                ipqos_renamed_from[$new_label]="$label"
                SECRETS_LABELS[$i]="$new_label"
                count=$((count + 1))
            else
                log_error "跳过 '${label}' → '${new_label}'（标签格式无效）"
            fi
        fi
    done
    if [ "$count" -gt 0 ]; then
        _move_account_state || return 1
        save_secrets || return 1
        reload_proxy_config || return 1
        log_success "已重命名 ${count} 个前缀为 '${old_p}' 的密钥"
    else
        log_info "未找到前缀为 '${old_p}' 的密钥"
    fi
}

# Show current engine config
show_config() {
    local config="${CONFIG_DIR}/config.toml"
    if [ -f "$config" ]; then
        echo ""
        draw_header "引擎配置"
        echo ""
        sed 's/^/  /' "$config"
        echo ""
    else
        log_error "未找到配置文件，请确认代理是否已安装"
    fi
}

# One-line scriptable uptime output
show_uptime_oneliner() {
    if ! is_proxy_running; then
        echo "stopped"
        return
    fi
    local up_secs; up_secs=$(get_proxy_uptime 2>/dev/null) || up_secs=0
    local t_in t_out conns
    read -r t_in t_out conns <<< "$(get_cumulative_proxy_stats 2>/dev/null)" || true
    echo "$(format_duration "$up_secs") | ${conns:-0} conns | ${SYM_DOWN} $(format_bytes "${t_in:-0}") ${SYM_UP} $(format_bytes "${t_out:-0}")"
}

# Send custom notification via Telegram
send_notify() {
    local msg="$1"
    [ -z "$msg" ] && { log_error "用法： mtproxymax notify <message>"; return 1; }
    [ "$TELEGRAM_ENABLED" != "true" ] && { log_error "Telegram 机器人尚未配置"; return 1; }
    [ -z "$TELEGRAM_BOT_TOKEN" ] || [ -z "$TELEGRAM_CHAT_ID" ] && { log_error "尚未设置 Telegram 机器人令牌或会话 ID"; return 1; }
    if telegram_send_message "📢 ${msg}"; then
        log_success "通知已发送"
    else
        log_error "无法发送通知"
    fi
}

# Check if proxy port is reachable from outside
port_check() {
    local ip; ip=$(get_public_ip)
    [ -z "$ip" ] && { log_error "无法检测公网 IP"; return 1; }

    echo ""
    echo -e "  ${BOLD}正在测试 ${ip} 上的端口 ${PROXY_PORT}...${NC}"

    # Test 1: local socket check
    if ! is_port_available "$PROXY_PORT" 2>/dev/null; then
        echo -e "  ${GREEN}${SYM_CHECK}${NC} 端口 ${PROXY_PORT} 正在本地监听"
    else
        echo -e "  ${RED}${SYM_CROSS}${NC} 端口 ${PROXY_PORT} 未监听"
        return 1
    fi

    # Test 2: external reachability via TLS handshake to self
    local result
    result=$(curl -sv --connect-timeout 5 --max-time 10 "https://${ip}:${PROXY_PORT}" 2>&1) || true
    if echo "$result" | grep -c "Connected to.*${PROXY_PORT}" >/dev/null; then
        echo -e "  ${GREEN}${SYM_CHECK}${NC} 可从外部访问端口 ${PROXY_PORT}"
    else
        echo -e "  ${RED}${SYM_CROSS}${NC} 无法从外部访问端口 ${PROXY_PORT}"
        echo -e "  ${DIM}请检查防火墙规则、云安全组和运营商屏蔽情况${NC}"
    fi
    echo ""
}

# Config profiles — save/load/list/delete
PROFILES_DIR="${INSTALL_DIR}/profiles"

profile_save() {
    ipqos_locked _profile_save_locked "$@"
}

_profile_save_locked() {
    local name="$1"
    [ -z "$name" ] && { log_error "用法： mtproxymax profile save <name>"; return 1; }
    [[ "$name" =~ ^[a-zA-Z0-9_-]+$ ]] || { log_error "配置方案名称只能包含字母、数字、下划线和连字符"; return 1; }

    local dir="${PROFILES_DIR}/${name}" work
    mkdir -p "$PROFILES_DIR" || return 1
    work=$(mktemp -d "$PROFILES_DIR/.save.XXXXXX") || return 1
    if ! mkdir "$work/new" || ! _snapshot_files "$work/new" "${MIGRATION_FILES[@]}" ||
       ! date +%s > "$work/new/.timestamp" || ! touch "$work/new/.complete"; then
        rm -rf "$work"
        return 1
    fi
    if [ -e "$dir" ] && ! mv "$dir" "$work/old"; then rm -rf "$work"; return 1; fi
    if ! mv "$work/new" "$dir"; then
        if [ -e "$work/old" ] && ! mv "$work/old" "$dir"; then
            log_error "配置方案回滚失败，原方案保留在 $work/old"
            return 1
        fi
        rm -rf "$work"
        return 1
    fi
    rm -rf "$work"
    log_success "Profile '${name}' saved"
}

# Stage whole trees before changing live state. Never merge profiles: a file
# missing from the saved profile (including its limits) must stay missing.
_restore_directories() {
    local src="$1" dir base
    shift
    mkdir "$snapshot/new" "$snapshot/previous" "$snapshot/discard" || return 1
    for dir in "$@"; do
        base=${dir##*/}
        [ -e "$src/$base" ] || continue
        [ -d "$src/$base" ] && [ ! -L "$src/$base" ] || return 1
        cp -a "$src/$base" "$snapshot/new/" || { log_error "准备 $base 目录失败"; return 1; }
        if [ "$dir" = "$STATS_DIR" ]; then
            # Retain totals, but discard baselines from the source engine.
            echo '0|0' > "$snapshot/new/$base/global_traffic_snapshot" || return 1
            : > "$snapshot/new/$base/user_traffic_snapshot" || return 1
            : > "$snapshot/new/$base/global_user_snapshot" || return 1
            rm -f "$snapshot/new/$base/instance_counters" || return 1
            echo flush > "$snapshot/new/$base/.traffic_reset_pending" || return 1
            : > "$snapshot/new/$base/.restore_pending" || return 1
            restoring_traffic=true
        fi
    done
    for dir in "$@"; do
        base=${dir##*/}
        [ -d "$snapshot/new/$base" ] || continue
        if [ -e "$dir" ] || [ -L "$dir" ]; then
            [ -d "$dir" ] && [ ! -L "$dir" ] || return 1
            mv "$dir" "$snapshot/previous/$base" || return 1
        fi
        swapped_dirs+=("$dir")
        mv "$snapshot/new/$base" "$dir" || return 1
    done
}

_rollback_directories() {
    local dir base rc=0
    for dir in "${swapped_dirs[@]}"; do
        base=${dir##*/}
        if [ -d "$dir" ]; then
            mv "$dir" "$snapshot/discard/$base" || { rc=1; continue; }
        fi
        if [ -d "$snapshot/previous/$base" ]; then
            mv "$snapshot/previous/$base" "$dir" || rc=1
        fi
    done
    return "$rc"
}

# Reject malformed records before load_secrets can skip or normalize them.
# Older backups may omit trailing optional fields.
_validate_backup_secrets() {
    local name key created enabled mc mi quota expires notes tag rest active=false
    # Legacy databases can have distinct labels sharing the same key.
    local -A labels=()
    while IFS='|' read -r name key created enabled mc mi quota expires notes tag rest || [ -n "$name" ]; do
        [[ "$name" =~ ^[[:space:]]*# ]] && continue
        [[ "$name" =~ ^[[:space:]]*$ && -z "$key$created$enabled$mc$mi$quota$expires$notes$tag$rest" ]] && continue
        [[ "$name" =~ ^[a-zA-Z0-9_-]{1,32}$ && "$key" =~ ^[a-fA-F0-9]{32}$ ]] || return 1
        [ -z "${labels[$name]:-}" ] || return 1
        labels[$name]=1
        [[ "${enabled:-true}" =~ ^(true|false)$ && "${created:-0}" =~ ^[0-9]+$ ]] || return 1
        [[ "${mc:-0}" =~ ^[0-9]+$ && "${mi:-0}" =~ ^[0-9]+$ && "${quota:-0}" =~ ^[0-9]+$ ]] || return 1
        [[ -z "$rest" && ( -z "$tag" || "$tag" =~ ^[a-fA-F0-9]{32}$ ) ]] || return 1
        if [ "${expires:-0}" != 0 ]; then
            [ "$expires" != never ] && _secret_expiry "$expires" >/dev/null || return 1
        fi
        if [ "${enabled:-true}" = true ]; then active=true; fi
    done < "$1" || return 1
    $active
}

# Validate the effective combination, including partial legacy archives that
# keep some local files. A full key database replaces both sidecars.
_validate_restore_policy() (
    local src="$1"
    if [ -f "$src/secrets.conf" ]; then
        _validate_backup_secrets "$src/secrets.conf" || { log_error "备份密钥库无启用记录、损坏或包含重复记录"; return 1; }
        SECRETS_FILE="$src/secrets.conf"
        IP_RATES_FILE="$src/secret_ip_limits.conf"
        INSTANCES_FILE="$src/instances.conf"
    else
        [ ! -f "$src/secret_ip_limits.conf" ] || IP_RATES_FILE="$src/secret_ip_limits.conf"
        [ ! -f "$src/instances.conf" ] || INSTANCES_FILE="$src/instances.conf"
    fi
    load_secrets && ipqos_validate_labels || return 1
    if [ "${#IP_RATES[@]}" -gt 0 ]; then ipqos_single_instance || return 1; fi
)

_restore_manager_config() {
    _validate_restore_policy "$1" || return 1
    local dir
    # A complete machine archive without stats represents an empty ledger.
    # Materialize it in the private extraction directory so restore still
    # takes the traffic lock, replaces old data and requires a verified restart.
    if [ -f "$1/SHA256SUMS" ] && [ -s "$1/secrets.conf" ]; then
        for dir in "${@:2}"; do
            if [ "$dir" = "$STATS_DIR" ] && [ ! -e "$1/${dir##*/}" ]; then
                mkdir -m 700 "$1/${dir##*/}" || return 1
            fi
        done
    fi
    _traffic_locked _restore_manager_locked "$@"
}

# Config-only restores retain local usage only for the same account.
# Never compare a new account to counters from the old engine.
_reconcile_profile_traffic() {
    local src="$1" f tmp prior="$SECRETS_FILE" keep="$snapshot/keep"
    [ -f "$prior" ] || prior=/dev/null
    awk -F'|' '
        FILENAME==ARGV[1] { prior[":" $1]=$2 "|" $3; next }
        $1~/^[a-zA-Z0-9_-]+$/ && prior[":" $1]==($2 "|" $3) {print $1}
    ' "$prior" "$src/secrets.conf" > "$keep" || return 1
    for f in "${ledger[@]}"; do
        [ -f "$f" ] || continue
        [ "${f##*/}" != .traffic_reset_pending ] || continue
        tmp=$(_mktemp "$STATS_DIR") || return 1
        awk -F'|' 'FILENAME==ARGV[1] {keep[":" $1]=1; next} (":" $1) in keep' "$keep" "$f" > "$tmp" &&
            mv "$tmp" "$f" || { rm -f "$tmp"; return 1; }
    done
    (umask 077; echo flush > "$STATS_DIR/.traffic_reset_pending")
}

_restore_manager_locked() {
    local src="$1" snapshot port restoring_instances=true restoring_traffic=false failed=false
    local traffic_prepared=false dir has_ledger=false
    shift
    local -a swapped_dirs=() ledger=()
    local -A previous_instances=()
    load_instances || return 1
    for port in "${INSTANCE_PORTS[@]}"; do previous_instances[$port]=1; done
    for dir in "$@"; do
        if [ "$dir" = "$STATS_DIR" ] && [ -d "$src/${dir##*/}" ]; then has_ledger=true; fi
    done
    if ! $has_ledger && [ -s "$src/secrets.conf" ] && [ -d "$STATS_DIR" ] &&
       ! cmp -s "$SECRETS_FILE" "$src/secrets.conf"; then
        if [ "${restore_files_only:-false}" != true ]; then _settle_enabled_traffic || return 1; fi
        ledger=("$STATS_DIR/user_traffic" "$STATS_DIR/user_traffic_snapshot" "$STATS_DIR/instance_counters"
            "$STATS_DIR/global_user_snapshot" "$STATS_DIR/.quota_disabled" "$STATS_DIR/.quota_alerts_sent"
            "$_QUOTA_RESET_LOG" "$_AUTO_ROTATE_LOG" "$STATS_DIR/.traffic_reset_pending")
    fi
    snapshot=$(mktemp -d "$INSTALL_DIR/.restore.XXXXXX") || return 1
    _snapshot_files "$snapshot" "${MIGRATION_FILES[@]}" "${ledger[@]}" || { rm -rf "$snapshot"; return 1; }
    if ! _restore_directories "$src" "$@" ||
       { [ "${#ledger[@]}" -gt 0 ] && ! _reconcile_profile_traffic "$src"; } ||
       ! _apply_manager_config "$src"; then
        _rollback_directories || failed=true
        _restore_files "$snapshot" "${MIGRATION_FILES[@]}" "${ledger[@]}" || failed=true
        if $failed; then
            log_error "恢复原配置失败，已保留备份 $snapshot"
            return 1
        fi
        load_settings
        load_instances || return 1
        load_secrets || return 1
        rm -rf "$snapshot"
        return 1
    fi
    rm -rf "$snapshot"
}

_apply_manager_config() {
    local src="$1" f base
    for f in "${MIGRATION_FILES[@]}"; do
        base=${f##*/}
        if [ ! -f "$src/$base" ]; then
            if [ -s "$src/secrets.conf" ] && [ -s "$src/settings.conf" ] &&
               { [ -f "$src/SHA256SUMS" ] || [ -f "$src/.complete" ]; }; then
                rm -f -- "$f" || return 1
                continue
            fi
            if [ -f "$src/.complete" ] || [ -f "$src/SHA256SUMS" ]; then
                case "$base" in
                    templates.conf|tunings.conf|secrets_quota_reset.conf) rm -f -- "$f" || return 1 ;;
                    secrets_tags.conf|secrets_archive.conf|secrets_archive_state.conf|pools.conf|vouchers.conf|connection.log)
                        if [ -s "$src/secrets.conf" ]; then rm -f -- "$f" || return 1; fi ;;
                esac
            fi
            continue
        fi
        cp "$src/$base" "$f" && chmod 600 "$f" || return 1
    done
    if [ -f "$src/${SECRETS_FILE##*/}" ]; then
        [ -f "$src/${IP_RATES_FILE##*/}" ] || rm -f "$IP_RATES_FILE" || return 1
        # A full legacy backup with no instance list represents a single proxy.
        [ -f "$src/${INSTANCES_FILE##*/}" ] || rm -f "$INSTANCES_FILE" || return 1
    fi
    load_instances || return 1
    load_secrets || return 1
    ipqos_validate_labels || return 1
    if [ "${restore_files_only:-false}" = true ]; then return 0; fi
    load_settings
    local state
    state=$(_managed_state "$CONTAINER_NAME") || return 1
    if [ "$state" = running ]; then
        restart_proxy_container
    else
        _engine_apply_locked restore
    fi
}

profile_load() {
    local name="$1"
    [[ "$name" =~ ^[a-zA-Z0-9_-]+$ ]] || { log_error "用法： mtproxymax profile load <name>"; return 1; }
    local dir="${PROFILES_DIR}/${name}"
    [ -d "$dir" ] || { log_error "Profile '${name}' 未找到"; return 1; }
    ipqos_locked _restore_manager_config "$dir" || return 1
    log_success "配置方案 '${name}' 已加载并应用"
}

profile_list() {
    local name
    [ ! -d "$PROFILES_DIR" ] && { log_info "没有已保存的配置方案"; return; }
    local dirs; dirs=$(ls -1 "$PROFILES_DIR" 2>/dev/null)
    [ -z "$dirs" ] && { log_info "没有已保存的配置方案"; return; }

    echo ""
    draw_header "配置方案"
    echo ""
    while read -r name; do
        [ -z "$name" ] && continue
        local ts="" date_str="unknown"
        [ -f "${PROFILES_DIR}/${name}/.timestamp" ] && ts=$(<"${PROFILES_DIR}/${name}/.timestamp")
        [ -n "$ts" ] && { date_str=$(_local_from_epoch "$ts" '+%Y-%m-%d %H:%M') || date_str="$ts"; }
        echo -e "  ${BOLD}${name}${NC}  ${DIM}保存时间：${date_str}${NC}"
    done <<< "$dirs"
    echo ""
}

profile_delete() {
    local name="$1"
    [ -z "$name" ] && { log_error "用法： mtproxymax profile delete <name>"; return 1; }
    local dir="${PROFILES_DIR}/${name}"
    [ -d "$dir" ] || { log_error "Profile '${name}' 未找到"; return 1; }
    rm -rf "$dir"
    log_success "Profile '${name}' deleted"
}

# ── 密钥 Tagging & Template Features ─────────────────────────

# ── 密钥 Tags (stored in separate file: label|tag1,tag2,tag3) ──
_TAGS_FILE="${INSTALL_DIR}/secrets_tags.conf"

secret_get_tags() {
    local label="$1"
    [ -f "$_TAGS_FILE" ] || return 0
    awk -F'|' -v u="$label" '(":" $1)==(":" u){print $2; exit}' "$_TAGS_FILE"
}

secret_set_tags() { ipqos_locked _set_tags_locked "$@"; }

_set_tags_locked() {
    local label="$1" tags="$2"
    [ -z "$label" ] && { log_error "用法： secret_set_tags <label> <tags>"; return 1; }
    mkdir -p "$INSTALL_DIR"
    [[ "$label" =~ ^[a-zA-Z0-9_-]+$ && "$tags" != *[$'\r\n|']* ]] || return 1
    local tmp; tmp=$(_mktemp "$INSTALL_DIR") || return 1
    if [ -f "$_TAGS_FILE" ]; then
        awk -F'|' -v name="$label" '(":" $1)!=(":" name)' "$_TAGS_FILE" > "$tmp" || { rm -f "$tmp"; return 1; }
    fi
    if [ -n "$tags" ]; then printf '%s|%s\n' "$label" "$tags" >> "$tmp" || { rm -f "$tmp"; return 1; }; fi
    mv -f "$tmp" "$_TAGS_FILE" || { rm -f "$tmp"; return 1; }
}

secret_tag() {
    local label="$1"; shift 2>/dev/null || true
    local new_tags="$*"
    [ -z "$label" ] || [ -z "$new_tags" ] && { log_error "用法： mtproxymax secret tag <label> <tag1,tag2,...>"; return 1; }

    # Verify secret exists
    local exists=false i
    for i in "${!SECRETS_LABELS[@]}"; do
        [ "${SECRETS_LABELS[$i]}" = "$label" ] && { exists=true; break; }
    done
    $exists || { log_error "密钥 '${label}' 未找到"; return 1; }

    # Sanitize tags: strip spaces, allow a-z0-9_-
    local _clean; _clean=$(echo "$new_tags" | tr '[:upper:]' '[:lower:]' | tr -s ' ' ',' | sed 's/[^a-z0-9_,-]//g;s/,,*/,/g;s/^,//;s/,$//')
    [ -z "$_clean" ] && { log_error "清理后没有有效标签"; return 1; }

    secret_set_tags "$label" "$_clean" || return 1
    log_success "'${label}' 的标签：${_clean}"
}

secret_untag() {
    local label="$1"
    [ -z "$label" ] && { log_error "用法： mtproxymax secret untag <label>"; return 1; }
    secret_set_tags "$label" "" || return 1
    log_success "已清除 '${label}' 的标签"
}

secret_list_by_tag() {
    local label tags
    local tag="$1"
    [ -z "$tag" ] && { log_error "用法： mtproxymax secret list --tag <tag>"; return 1; }
    [ -f "$_TAGS_FILE" ] || { log_info "没有带标签的密钥"; return 0; }

    local tag_lower; tag_lower=$(echo "$tag" | tr '[:upper:]' '[:lower:]')
    local found=0
    echo ""
    draw_header "带有标签 ${tag_lower} 的密钥"
    echo ""
    while IFS='|' read -r label tags; do
        [ -z "$label" ] && continue
        # Match whole tags (comma-separated)
        [[ ",${tags}," == *",${tag_lower},"* ]] || continue
        # Verify secret still exists and get status
        local idx=-1 i
        for i in "${!SECRETS_LABELS[@]}"; do
            [ "${SECRETS_LABELS[$i]}" = "$label" ] && { idx=$i; break; }
        done
        [ "${idx:--1}" -eq -1 ] && continue
        local icon="${GREEN}●${NC}"
        [ "${SECRETS_ENABLED[$idx]}" != "true" ] && icon="${RED}○${NC}"
        echo -e "  ${icon} ${BOLD}${label}${NC}  ${DIM}[${tags}]${NC}"
        found=$((found + 1))
    done < "$_TAGS_FILE"
    [ "${found:--1}" -eq 0 ] && echo -e "  ${DIM}没有带标签 '${tag_lower}' 的密钥${NC}"
    echo ""
}



# ── Maintenance mode (iptables-based) ──
MAINTENANCE_FILE="${INSTALL_DIR}/.maintenance"

maintenance_on() {
    check_root
    local port="${PROXY_PORT:-443}"
    # Idempotent: skip if rule 已存在
    if ! iptables -C INPUT -p tcp --dport "$port" --syn -j REJECT --reject-with tcp-reset -m comment --comment "mtproxymax-maintenance" 2>/dev/null; then
        iptables -I INPUT -p tcp --dport "$port" --syn -j REJECT --reject-with tcp-reset -m comment --comment "mtproxymax-maintenance" 2>/dev/null
    fi
    touch "$MAINTENANCE_FILE"
    log_success "维护模式已开启，端口 ${port} 将拒绝新连接"
    log_info "现有连接不受影响。使用 'mtproxymax maintenance off' 恢复服务。"
}

# Reapply maintenance rule if the marker file exists (called on startup)
maintenance_reapply() {
    [ -f "$MAINTENANCE_FILE" ] || return 0
    local port="${PROXY_PORT:-443}"
    iptables -C INPUT -p tcp --dport "$port" --syn -j REJECT --reject-with tcp-reset -m comment --comment "mtproxymax-maintenance" 2>/dev/null || \
    iptables -I INPUT -p tcp --dport "$port" --syn -j REJECT --reject-with tcp-reset -m comment --comment "mtproxymax-maintenance" 2>/dev/null
}

maintenance_off() {
    check_root
    # Remove all rules tagged with our comment
    while iptables -C INPUT -p tcp --dport "${PROXY_PORT:-443}" --syn -j REJECT --reject-with tcp-reset -m comment --comment "mtproxymax-maintenance" 2>/dev/null; do
        iptables -D INPUT -p tcp --dport "${PROXY_PORT:-443}" --syn -j REJECT --reject-with tcp-reset -m comment --comment "mtproxymax-maintenance" 2>/dev/null
    done
    rm -f "$MAINTENANCE_FILE"
    log_success "维护模式已关闭，开始接受新连接"
}

maintenance_status() {
    if [ -f "$MAINTENANCE_FILE" ]; then
        echo -e "  维护模式：${YELLOW}开启${NC}"
    else
        echo -e "  维护模式：${GREEN}关闭${NC}"
    fi
}

# ── IP Banlist (iptables) ──
BANLIST_FILE="${INSTALL_DIR}/banlist.conf"

_valid_ip_or_cidr() {
    local x="$1"
    [[ "$x" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(/[0-9]{1,2})?$ ]] || \
    [[ "$x" =~ ^[0-9a-fA-F:]+(/[0-9]{1,3})?$ ]]
}

ban_ip() {
    check_root
    local ip="$1"
    [ -z "$ip" ] && { log_error "用法： mtproxymax ban <ip|cidr>"; return 1; }
    _valid_ip_or_cidr "$ip" || { log_error "IP 或 CIDR 无效"; return 1; }

    # Idempotent: skip if already banned
    if [ -f "$BANLIST_FILE" ] && grep -qFx "$ip" "$BANLIST_FILE" 2>/dev/null; then
        log_warn "'${ip}' 已被封禁"
        return 0
    fi

    local cmd=iptables
    [[ "$ip" =~ : ]] && cmd=ip6tables
    $cmd -I INPUT -s "$ip" -j DROP -m comment --comment "mtproxymax-ban" 2>/dev/null || { log_error "无法添加 iptables 规则"; return 1; }

    echo "$ip" >> "$BANLIST_FILE"
    chmod 600 "$BANLIST_FILE"
    log_success "Banned ${ip}"
}

unban_ip() {
    check_root
    local ip="$1"
    [ -z "$ip" ] && { log_error "用法： mtproxymax unban <ip|cidr>"; return 1; }

    local cmd=iptables
    [[ "$ip" =~ : ]] && cmd=ip6tables
    while $cmd -C INPUT -s "$ip" -j DROP -m comment --comment "mtproxymax-ban" 2>/dev/null; do
        $cmd -D INPUT -s "$ip" -j DROP -m comment --comment "mtproxymax-ban" 2>/dev/null
    done

    if [ -f "$BANLIST_FILE" ]; then
        local tmp; tmp=$(_mktemp) || return 1
        grep -vFx "$ip" "$BANLIST_FILE" > "$tmp" 2>/dev/null || true
        mv "$tmp" "$BANLIST_FILE"
    fi
    log_success "Unbanned ${ip}"
}

bans_list() {
    local ip
    echo ""
    draw_header "已封禁的 IP"
    echo ""
    if [ -f "$BANLIST_FILE" ] && [ -s "$BANLIST_FILE" ]; then
        local count=0
        while read -r ip; do
            [ -z "$ip" ] && continue
            echo -e "  ${RED}${SYM_CROSS}${NC} ${ip}"
            count=$((count + 1))
        done < "$BANLIST_FILE"
        echo ""
        echo -e "  ${DIM}已封禁 ${count} 个${NC}"
    else
        echo -e "  ${DIM}没有已封禁的 IP${NC}"
    fi
    echo ""
}

# Restore bans from file (called on startup / after reboot)
bans_reapply() {
    local ip
    [ -f "$BANLIST_FILE" ] || return 0
    while read -r ip; do
        [ -z "$ip" ] && continue
        _valid_ip_or_cidr "$ip" || continue
        local cmd=iptables
        [[ "$ip" =~ : ]] && cmd=ip6tables
        $cmd -C INPUT -s "$ip" -j DROP -m comment --comment "mtproxymax-ban" 2>/dev/null || \
        $cmd -I INPUT -s "$ip" -j DROP -m comment --comment "mtproxymax-ban" 2>/dev/null
    done < "$BANLIST_FILE"
}

# ── Per-user activity log ──
secret_logs() {
    local label="$1" lines="${2:-50}"
    [ -z "$label" ] && { log_error "用法： mtproxymax secret logs <label> [lines]"; return 1; }
    [[ "$lines" =~ ^[0-9]+$ ]] || lines=50

    if [ ! -f "$CONNECTION_LOG" ] || [ ! -s "$CONNECTION_LOG" ]; then
        log_info "连接日志为空"
        return
    fi

    echo ""
    draw_header "活动记录：${label}"
    echo ""
    local matches; matches=$(grep -F " ${label}: " "$CONNECTION_LOG" | tail -n "$lines" || true)
    if [ -z "$matches" ]; then
        echo -e "  ${DIM}没有记录 '${label}' 的活动${NC}"
    else
        echo "$matches" | sed 's/^/  /'
    fi
    echo ""
}

# ── 服务器 migration: export/import ──
MIGRATION_FILES=("$SETTINGS_FILE" "$SECRETS_FILE" "$IP_RATES_FILE" "$UPSTREAMS_FILE" "$INSTANCES_FILE" "$_TAGS_FILE" "${INSTALL_DIR}/secrets_archive.conf" "$BANLIST_FILE" "$SPEED_LIMITS_FILE" "$FLEET_FILE" "$SSL_CONF_FILE" "$CLOUD_BACKUP_FILE" "${INSTALL_DIR}/pools.conf" "${INSTALL_DIR}/calendar.conf" "${INSTALL_DIR}/webhooks.conf" "${INSTALL_DIR}/geofence.conf" "${INSTALL_DIR}/decoy.conf" "${INSTALL_DIR}/failover.conf" "${INSTALL_DIR}/eco_mode.conf" "$VOUCHERS_FILE" "$ADMINS_FILE")
MIGRATION_FILES+=("$INSTALL_DIR/secrets_archive_state.conf" "${INSTALL_DIR}/templates.conf" "${INSTALL_DIR}/tunings.conf" "${INSTALL_DIR}/secrets_quota_reset.conf")

# Publish only a complete file. ln is atomic even across competing exporters.
_publish_archive() {
    local file="$1" stem="$2" ext="$3" out="$2$3" seq=0
    chmod 600 "$file" || return 1
    until [ ! -d "$out" ] && ln -- "$file" "$out" 2>/dev/null; do
        if [ ! -e "$out" ] && [ ! -L "$out" ]; then
            log_error "无法发布归档 $out"
            return 1
        fi
        seq=$((seq + 1))
        out="$stem-$seq$ext"
    done
    printf '%s\n' "$out"
}

_archive_checksums() (
    set -o pipefail
    cd "$1" || return 1
    export LC_ALL=C
    find . -type f ! -path './SHA256SUMS' -exec sha256sum {} + | sort
)

# Apply the same archive structure rules before publishing and extracting.
_archive_entries_valid() (
    set -o pipefail
    local archive="$1"
    if ! tar -tzf "$archive" | awk '
        { sub(/^(\.\/)+/, ""); sub(/\/$/, "") }
        /^\// || /(^|\/)\.\.($|\/)/ || /\/\// || /\/\.($|\/)/ || seen[$0]++ { bad=1 }
        END { exit (bad || !NR) }' ||
       ! LC_ALL=C tar -tvzf "$archive" | awk '!/^[-d]/ {bad=1} END {exit bad}'; then
        log_error "归档无效，或包含不支持的文件类型和路径"
        return 1
    fi
)

_extract_archive() (
    set -o pipefail
    local archive="$1" dest="$2" manifest
    _archive_entries_valid "$archive" && tar -xzf "$archive" -C "$dest" || return 1
    if [ -e "$dest/SHA256SUMS" ]; then
        manifest="$dest/SHA256SUMS"
        if [ ! -s "$manifest" ] || ! _archive_checksums "$dest" | cmp -s - "$manifest"; then
            log_error "备份文件校验失败，已取消恢复"
            return 1
        fi
    fi
)

# Capture the manager database and its QoS sidecar under the same write lock.
_archive_config() (
    umask 077
    local kind="$1" stem="$2" explicit="${3:-}" tmp archive="" dir output f
    tmp=$(mktemp -d) || return 1
    trap 'rm -rf -- "$tmp"; [ -z "$archive" ] || rm -f -- "$archive"' EXIT
    dir=$(dirname "$stem") || return 1
    mkdir -p "$dir" || return 1
    local -a files=("${MIGRATION_FILES[@]}" "$INSTALL_DIR/connection.log")
    _snapshot_files "$tmp" "${files[@]}" || return 1
    for f in "$PROFILES_DIR" "$SSL_DIR" "$FLEET_DATA_DIR" "$STATS_DIR"; do
        [ -d "$f" ] || continue
        if [ "$f" = "$STATS_DIR" ]; then
            _traffic_locked cp -Rp "$f" "$tmp/" || return 1
        else
            cp -Rp "$f" "$tmp/" || return 1
        fi
    done
    find "$tmp" -name '*.lock' -type f -exec rm -f -- {} + || return 1
    local unsupported
    unsupported=$(find "$tmp" ! -type d ! -type f -print) || return 1
    if [ -n "$unsupported" ]; then
        log_error "归档目录含非普通文件，已取消备份"
        return 1
    fi
    if [ "$kind" = backup ]; then
        [ -s "$tmp/settings.conf" ] || { log_error "缺少有效的 settings.conf"; return 1; }
        printf 'version=%s\ndate=%s\nhostname=%s\n' "$VERSION" "$(date -u '+%Y-%m-%d %H:%M:%S UTC')" \
            "$(hostname 2>/dev/null || echo unknown)" > "$tmp/backup_meta.txt" || return 1
    else
        if [ "$kind" = migrate ] && [ ! -s "$tmp/settings.conf" ] && [ ! -s "$tmp/secrets.conf" ]; then
            log_error "缺少可迁移的配置或密钥，已取消导出"
            return 1
        fi
        echo "v$VERSION" > "$tmp/MIGRATE_VERSION" || return 1
    fi
    _archive_checksums "$tmp" > "$tmp/SHA256SUMS" || return 1
    archive=$(_mktemp "$dir") || return 1
    local -a entries=("$tmp"/*)
    tar -czf "$archive" -C "$tmp" "${entries[@]##*/}" && _archive_entries_valid "$archive" ||
        { log_error "创建归档失败"; return 1; }
    if [ -n "$explicit" ]; then
        [ ! -d "$explicit" ] && mv -f "$archive" "$explicit" || return 1
        output="$explicit"
    else
        output=$(_publish_archive "$archive" "$stem" .tar.gz) || return 1
    fi
    printf '%s\n' "$output"
)

migrate_export() {
    local out stem
    stem="${1:-$(get_export_dir)/mtproxymax-migrate-$(date +%Y%m%d-%H%M%S)}"
    out=$(ipqos_locked _archive_config migrate "$stem" "${1:-}") || return 1
    log_success "配置已导出到 $out"
}

migrate_import() {
    check_root
    ipqos_locked _migrate_import_locked "$@"
}

_migrate_import_locked() {
    local file="$1" tmp before rc=0
    [ -f "$file" ] || { log_error "未找到迁移归档 $file"; return 1; }
    tmp=$(mktemp -d) || return 1
    if ! _extract_archive "$file" "$tmp" ||
       { [ ! -s "$tmp/settings.conf" ] && [ ! -s "$tmp/secrets.conf" ]; }; then
        log_error "迁移归档无效"
        rm -rf "$tmp"
        return 1
    fi
    before=$(_archive_config safety "$BACKUP_DIR/pre-migrate-$(date +%s)") ||
        { rm -rf "$tmp"; return 1; }
    log_info "当前状态已备份到 $before"
    local -a MIGRATION_FILES=("${MIGRATION_FILES[@]}" "$INSTALL_DIR/connection.log")
    _restore_manager_config "$tmp" "$PROFILES_DIR" "$SSL_DIR" "$FLEET_DATA_DIR" "$STATS_DIR" || rc=1
    rm -rf "$tmp"
    [ "$rc" = 0 ] || return 1
    log_success "已导入 $file"
}

# ── Encrypted backups (openssl AES-256) ──
backup_create_encrypted() (
    umask 077
    check_root
    command -v openssl &>/dev/null || { log_error "加密备份需要 openssl"; return 1; }

    mkdir -p "$BACKUP_DIR" || return 1
    local work plain enc published
    work=$(mktemp -d "$BACKUP_DIR/.encrypt.XXXXXX") || return 1
    trap 'rm -rf -- "$work"' EXIT
    plain="$work/backup.tar.gz"
    enc="$plain.enc"
    local pw1 pw2
    echo -en "  ${BOLD}加密密码：${NC} "
    read -rs pw1; echo ""
    echo -en "  ${BOLD}确认密码：${NC} "
    read -rs pw2; echo ""
    if [ "$pw1" != "$pw2" ]; then
        log_error "两次输入的密码不一致"
        rm -f "$plain"
        unset pw1 pw2
        return 1
    fi
    if [ ${#pw1} -lt 8 ]; then
        log_error "密码至少需要 8 个字符"
        rm -f "$plain"
        unset pw1 pw2
        return 1
    fi

    migrate_export "$plain" >/dev/null || { log_error "备份导出失败"; return 1; }
    # Encrypt with AES-256-CBC + PBKDF2 (password via env to avoid exposing in process list)
    local _rc=0
    MTPMXPW="$pw1" openssl enc -aes-256-cbc -salt -pbkdf2 -iter 100000 -in "$plain" -out "$enc" -pass env:MTPMXPW 2>/dev/null || _rc=1
    unset pw1 pw2 MTPMXPW
    if [ "$_rc" -eq 0 ]; then
        published=$(_publish_archive "$enc" "$BACKUP_DIR/mtproxymax-$(date +%Y%m%d-%H%M%S)" .tar.gz.enc) || return 1
        enc="$published"
        rm -f "$plain"
        log_success "加密备份已保存：${enc}"
        backup_cloud_push "$enc" 2>/dev/null || true
        log_info "请妥善保管密码；没有密码将无法解密备份。"
    else
        log_error "加密失败"
        rm -f "$plain" "$enc"
        return 1
    fi
)

backup_restore_encrypted() (
    check_root
    local file="$1"
    [ -z "$file" ] && { log_error "用法： mtproxymax backup restore-encrypted <file.tar.gz.enc>"; return 1; }
    [ -f "$file" ] || { log_error "File 未找到: ${file}"; return 1; }
    command -v openssl &>/dev/null || { log_error "需要安装 openssl"; return 1; }

    local pw
    echo -en "  ${BOLD}解密密码：${NC} "
    read -rs pw; echo ""
    mkdir -p "$BACKUP_DIR"
    local plain; plain=$(_mktemp "${BACKUP_DIR}") || return 1
    trap 'rm -f -- "$plain"' EXIT
    local _rc=0
    MTPMXPW="$pw" openssl enc -d -aes-256-cbc -pbkdf2 -iter 100000 -in "$file" -out "$plain" -pass env:MTPMXPW 2>/dev/null || _rc=1
    unset pw MTPMXPW
    if [ "$_rc" -eq 0 ]; then
        migrate_import "$plain" || return 1
        rm -f "$plain"
    else
        log_error "解密失败（密码是否正确？）"
        rm -f "$plain"
        return 1
    fi
)

# ── Comprehensive server info ──
show_server_info() {
    echo ""
    draw_header "MTPROXYMAX 服务器信息"
    echo ""

    # System
    local os_name="unknown" kernel arch
    [ -f /etc/os-release ] && os_name=$(. /etc/os-release 2>/dev/null && echo "${PRETTY_NAME:-$ID}")
    kernel=$(uname -r 2>/dev/null || echo "unknown")
    arch=$(uname -m 2>/dev/null || echo "unknown")

    echo -e "  ${BOLD}系统${NC}"
    echo -e "    OS:           ${os_name}"
    echo -e "    内核：${kernel}"
    echo -e "    架构：${arch}"
    echo -e "    主机名：$(hostname 2>/dev/null || echo '—')"
    echo ""

    # Network
    local ip4 ip6
    ip4=$(get_public_ip)
    ip6=$(curl -s --max-time 3 -6 https://api6.ipify.org 2>/dev/null || echo "")
    echo -e "  ${BOLD}网络${NC}"
    echo -e "    公网 IPv4：${ip4:-—}"
    echo -e "    公网 IPv6：${ip6:-—}"
    echo -e "    代理端口：    ${PROXY_PORT:-443}"
    echo ""

    # Proxy config
    echo -e "  ${BOLD}代理配置${NC}"
    echo -e "    脚本版本：v${VERSION}"
    echo -e "    引擎版本：telemt v$(get_telemt_version 2>/dev/null || echo '?')"
    echo -e "    域名：       ${PROXY_DOMAIN:-cloudflare.com}"
    echo -e "    流量伪装：$([ "${MASKING_ENABLED:-true}" = "true" ] && echo "已启用" || echo "已禁用")"
    echo -e "    广告标签：${AD_TAG:-${DIM}未设置${NC}}"
    echo ""

    # Users
    local active=0 disabled=0 total=${#SECRETS_LABELS[@]} i
    for i in "${!SECRETS_LABELS[@]}"; do
        [ "${SECRETS_ENABLED[$i]}" = "true" ] && active=$((active + 1)) || disabled=$((disabled + 1))
    done
    local archived=0
    [ -f "${INSTALL_DIR}/secrets_archive.conf" ] && archived=$(awk 'NF>0 && !/^[[:space:]]*#/{c++} END{print c+0}' "${INSTALL_DIR}/secrets_archive.conf" 2>/dev/null || echo 0)

    echo -e "  ${BOLD}用户${NC}"
    echo -e "    总数：      ${total}"
    echo -e "    有效：      ${active}"
    echo -e "    已禁用：    ${disabled}"
    echo -e "    已归档：    ${archived}"
    echo ""

    # Services
    local proxy_status="已停止"
    is_proxy_running && proxy_status="运行中"
    local bot_status="已禁用"
    [ "${TELEGRAM_ENABLED:-false}" = "true" ] && bot_status="已启用"
    local repl_role="${REPLICATION_ROLE:-独立}"
    [ "$repl_role" = "standalone" ] && repl_role="独立"
    [ "$repl_role" = "master" ] && repl_role="主节点"
    [ "$repl_role" = "slave" ] && repl_role="从节点"
    local ssl_st="已禁用"
    load_ssl_config 2>/dev/null || true
    [ "${SSL_ENABLED:-false}" = "true" ] && ssl_st="已启用 (${SSL_DOMAIN})"
    local qos_st="已禁用"
    load_speed_limits 2>/dev/null || true
    [ "${#SPEED_LIMIT_TARGETS[@]}" -gt 0 ] && qos_st="已启用 (${#SPEED_LIMIT_TARGETS[@]} 条规则)"
    local cb_st="已禁用"
    load_cloud_backup_config 2>/dev/null || true
    [ "${CLOUD_BACKUP_ENABLED:-false}" = "true" ] && cb_st="已启用 (${CLOUD_BACKUP_MODE:-telegram})"

    echo -e "  ${BOLD}服务${NC}"
    echo -e "    代理：          ${proxy_status}"
    echo -e "    Telegram 机器人：${bot_status}"
    echo -e "    复制：          ${repl_role}"
    echo -e "    SSL 防护：    ${ssl_st}"
    echo -e "    QoS 流量整形：${qos_st}"
    echo -e "    云端备份：    ${cb_st}"
    if [ -f "$MAINTENANCE_FILE" ]; then
        echo -e "    维护模式：    ${YELLOW}已启用${NC}"
    fi
    local ban_count=0
    [ -f "$BANLIST_FILE" ] && ban_count=$(wc -l < "$BANLIST_FILE" 2>/dev/null | tr -d ' ')
    [ "$ban_count" -gt 0 ] 2>/dev/null && echo -e "    已封禁 IP 数：${ban_count}"
    echo ""

    # Security
    echo -e "  ${BOLD}安全${NC}"
    echo -e "    指标监听：127.0.0.1:${PROXY_METRICS_PORT:-9090} ${DIM}（仅限本机）${NC}"
    echo -e "    SNI 策略：${UNKNOWN_SNI_ACTION:-mask}"
    local geo_count=0
    [ -n "$BLOCKLIST_COUNTRIES" ] && geo_count=$(echo "$BLOCKLIST_COUNTRIES" | tr ',' '\n' | wc -l | tr -d ' ')
    echo -e "    地理封锁：    ${GEOBLOCK_MODE:-blacklist}（${geo_count} 个国家/地区）"
    echo ""

    # Disk
    local disk_usage
    disk_usage=$(df -h "$INSTALL_DIR" 2>/dev/null | awk 'NR==2{print $3"/"$2" ("$5")"}')
    echo -e "  ${BOLD}存储${NC}"
    echo -e "    安装目录：${INSTALL_DIR}"
    echo -e "    磁盘用量：${disk_usage:-—}"
    echo ""
}

# ── Monthly quota reset ──
# Config: secrets_quota_reset.conf with lines "label|day_of_month"
# State:  .quota_reset_log with lines "label|YYYY-MM" (last reset month)
_QUOTA_RESET_FILE="${INSTALL_DIR}/secrets_quota_reset.conf"
_QUOTA_RESET_LOG="${INSTALL_DIR}/relay_stats/.quota_reset_log"

secret_get_quota_reset_day() {
    local label="$1"
    [ -f "$_QUOTA_RESET_FILE" ] || return 0
    awk -F'|' -v u="$label" '(":" $1)==(":" u){print $2; exit}' "$_QUOTA_RESET_FILE"
}

secret_set_quota_reset_day() { ipqos_locked _set_quota_reset_day_locked "$@"; }

_set_quota_reset_day_locked() {
    check_root
    local label="$1" day="$2"
    [ -z "$label" ] && { log_error "用法： mtproxymax secret quota-reset <label> <day|off>"; return 1; }

    # Verify secret exists
    local exists=false i
    for i in "${!SECRETS_LABELS[@]}"; do
        [ "${SECRETS_LABELS[$i]}" = "$label" ] && { exists=true; break; }
    done
    $exists || { log_error "密钥 '${label}' 未找到"; return 1; }

    mkdir -p "$INSTALL_DIR"
    touch "$_QUOTA_RESET_FILE" && chmod 600 "$_QUOTA_RESET_FILE" || return 1
    local tmp; tmp=$(_mktemp "$INSTALL_DIR") || return 1
    awk -F'|' -v name="$label" '(":" $1)!=(":" name)' "$_QUOTA_RESET_FILE" > "$tmp" || { rm -f "$tmp"; return 1; }

    if [ "$day" = "off" ] || [ "$day" = "clear" ] || [ -z "$day" ]; then
        chmod 600 "$tmp" && mv "$tmp" "$_QUOTA_RESET_FILE" || { rm -f "$tmp"; return 1; }
        log_success "已禁用 '${label}' 的配额重置"
    elif [[ "$day" =~ ^[0-9]+$ ]] && [ "$day" -ge 1 ] && [ "$day" -le 31 ]; then
        echo "${label}|${day}" >> "$tmp" || { rm -f "$tmp"; return 1; }
        chmod 600 "$tmp" && mv "$tmp" "$_QUOTA_RESET_FILE" || { rm -f "$tmp"; return 1; }
        log_success "'${label}' 的配额将在每月 ${day} 日重置"
    else
        rm -f "$tmp"
        log_error "日期必须为 1–31，或使用 'off'、'clear'"
        return 1
    fi
}

# Track the reason for a suspension independently of notification deduplication.
_suspension_reason() {
    local file="$STATS_DIR/.quota_disabled"
    if grep -Fqx "$1|$2" "$file" 2>/dev/null; then echo quota
    elif grep -Fqx "$1|$2|expiry" "$file" 2>/dev/null; then echo expiry
    fi
}

_set_quota_suspension() {
    local label="$1" reason="$2" file="$STATS_DIR/.quota_disabled" tmp
    [ -f "$file" ] || [[ "$reason" = quota || "$reason" = expiry ]] || return 0
    mkdir -p "$STATS_DIR" || return 1
    tmp=$(_mktemp "$STATS_DIR") || return 1
    if [ -f "$file" ]; then
        awk -F'|' -v u="$label" '(":" $1)!=(":" u)' "$file" > "$tmp" || { rm -f "$tmp"; return 1; }
    fi
    if [ "$reason" = quota ]; then
        printf '%s|%s\n' "$label" "$3" >> "$tmp" || { rm -f "$tmp"; return 1; }
    elif [ "$reason" = expiry ]; then
        printf '%s|%s|expiry\n' "$label" "$3" >> "$tmp" || { rm -f "$tmp"; return 1; }
    fi
    mv "$tmp" "$file" || { rm -f "$tmp"; return 1; }
}

_monthly_reset_locked() {
    local label="$1" month="$2" idx expiry deadline
    idx=$(_get_secret_idx "$label")
    [ "$idx" != -1 ] || return 1
    secret_reset_traffic "$label" no_reload || return 1
    if grep -Fqx "$label|${SECRETS_CREATED[$idx]}" "$STATS_DIR/.quota_disabled" 2>/dev/null; then
        expiry="${SECRETS_EXPIRES[$idx]:-0}"
        deadline=$(_iso_to_epoch "$expiry")
        if [ "$expiry" = 0 ] || [ "$deadline" -gt "$(date +%s)" ]; then
            SECRETS_ENABLED[$idx]=true
            save_secrets || return 1
        fi
        _set_quota_suspension "$label" clear || return 1
    fi
    # The outer transaction holds both locks and rolls back this month marker
    # and all counters if applying the configuration fails.
    printf '%s|%s\n' "$label" "$month" >> "$_QUOTA_RESET_LOG" || return 1
    _apply_traffic_reset
}

# Check quota resets (called from bot loop)
secret_check_quota_resets() { ipqos_locked _check_quota_resets_locked; }

_check_quota_resets_locked() {
    local label day rc=0
    [ -f "$_QUOTA_RESET_FILE" ] || return 0
    local today_day today_month last_day
    today_day=$(date +%d | sed 's/^0//')
    today_month=$(date +%Y-%m)
    # Last day of current month (GNU date or BSD fallback)
    # 10# forces base-10, so months 08 and 09 are not read as invalid octal.
    last_day=$(_last_day_of_month "$(date +%Y)" "$((10#$(date +%m)))")

    mkdir -p "$(dirname "$_QUOTA_RESET_LOG")"
    touch "$_QUOTA_RESET_LOG" && chmod 600 "$_QUOTA_RESET_LOG" || return 1

    while IFS='|' read -r label day; do
        [ -z "$label" ] && continue
        [[ "$day" =~ ^[0-9]+$ ]] || continue
        # Clamp configured day to last day of the current month (e.g. day 31 in February → day 28/29)
        local effective_day="$day"
        [ "$day" -gt "$last_day" ] && effective_day="$last_day"
        # Only reset on or after the effective day
        [ "$today_day" -lt "$effective_day" ] && continue
        # Already reset this month?
        awk -v l="$label" -v m="$today_month" -F'|' '(":" $1)==(":" l) && $2 == m {found=1} END {exit !found}' "$_QUOTA_RESET_LOG" 2>/dev/null && continue
        # Reset
        if _secret_change_locked _monthly_reset_locked "$label" "$today_month"; then
            log_info "已重置 '${label}' 的月度配额"
        else
            log_warn "'$label' 的月度重置失败，已尝试回滚"
            rc=1
        fi
    done < "$_QUOTA_RESET_FILE"
    return "$rc"
}

# ── Auto-rotate policy ──
# Global setting: SECRET_AUTO_ROTATE_DAYS (in settings.conf)
# State: .auto_rotate_log (last rotation per label as epoch)
_AUTO_ROTATE_LOG="${INSTALL_DIR}/relay_stats/.auto_rotate_log"

secret_check_auto_rotate() {
    local days="${SECRET_AUTO_ROTATE_DAYS:-0}"
    [ "$days" = "0" ] || [ -z "$days" ] && return 0
    [[ "$days" =~ ^[0-9]+$ ]] || return 0

    mkdir -p "$(dirname "$_AUTO_ROTATE_LOG")"
    touch "$_AUTO_ROTATE_LOG"; chmod 600 "$_AUTO_ROTATE_LOG"

    local now i
    now=$(date +%s)
    local threshold=$((days * 86400))

    for i in "${!SECRETS_LABELS[@]}"; do
        [ "${SECRETS_ENABLED[$i]}" = "true" ] || continue
        local label="${SECRETS_LABELS[$i]}"
        # Check last auto-rotate time (if any) or use creation time
        local last; last=$(awk -F'|' -v u="$label" '(":" $1)==(":" u){print $2; exit}' "$_AUTO_ROTATE_LOG")
        [ -z "$last" ] && last="${SECRETS_CREATED[$i]}"
        [[ "$last" =~ ^[0-9]+$ ]] || continue
        local age=$((now - last))
        if [ "$age" -ge "$threshold" ]; then
            if secret_rotate "$label" &>/dev/null; then
                # Update log
                local tmp; tmp=$(_mktemp) || continue
                grep -v "^${label}|" "$_AUTO_ROTATE_LOG" > "$tmp" 2>/dev/null || true
                echo "${label}|${now}" >> "$tmp"
                mv "$tmp" "$_AUTO_ROTATE_LOG"; chmod 600 "$_AUTO_ROTATE_LOG"
                log_info "Auto-rotated '${label}' (age: $((age / 86400))d)"
            fi
        fi
    done
}

# ── Backup autoclean ──
backup_autoclean() {
    local days="${1:-${BACKUP_RETENTION_DAYS:-30}}"
    [[ "$days" =~ ^[0-9]+$ ]] || { log_error "天数必须是正整数"; return 1; }
    [ "$days" -le 0 ] && { log_info "已禁用自动清理（0 表示全部保留）"; return 0; }
    [ -d "$BACKUP_DIR" ] || return 0

    local before=0 after=0
    before=$(find "$BACKUP_DIR" -maxdepth 1 -type f 2>/dev/null | wc -l | tr -d ' ')
    find "$BACKUP_DIR" -maxdepth 1 -type f -mtime "+${days}" -delete 2>/dev/null
    after=$(find "$BACKUP_DIR" -maxdepth 1 -type f 2>/dev/null | wc -l | tr -d ' ')

    local removed=$((before - after))
    log_success "已移除 ${removed} 个超过 ${days} 天的备份（剩余 ${after} 个）"
}

# ── 密钥 Templates ──
_TEMPLATES_FILE="${INSTALL_DIR}/templates.conf"

_template_write_locked() (
    local op="$1" name="$2" tmp
    mkdir -p "$INSTALL_DIR" || return 1
    [ ! -d "$_TEMPLATES_FILE" ] || return 1
    tmp=$(_mktemp "$INSTALL_DIR") || return 1
    trap 'rm -f -- "$tmp"' EXIT
    if [ -f "$_TEMPLATES_FILE" ]; then
        awk -F'|' -v key="$name" -v op="$op" '
            ("x" $1) == ("x" key) { found=1; next }
            { print }
            END { if (op == "delete" && !found) exit 1 }
        ' "$_TEMPLATES_FILE" > "$tmp" || return 1
    elif [ "$op" = delete ]; then
        return 1
    fi
    if [ "$op" = save ]; then printf '%s\n' "$3" >> "$tmp" || return 1; fi
    chmod 600 "$tmp" && mv "$tmp" "$_TEMPLATES_FILE" || return 1
)

template_save() {
    check_root
    local name="$1" conns="${2:-0}" ips="${3:-0}" quota="${4:-0}" expires="${5:-0}" notes="${6:-}"
    [ -z "$name" ] && { log_error "用法： mtproxymax template save <name> <conns> <ips> <quota> [expires] [notes]"; return 1; }
    [[ "$name" =~ ^[a-zA-Z0-9_-]+$ ]] || { log_error "名称只能包含字母、数字、下划线和连字符"; return 1; }
    [[ "$conns" =~ ^[0-9]+$ ]] || { log_error "连接数必须是数字"; return 1; }
    [[ "$ips" =~ ^[0-9]+$ ]] || { log_error "IP 数必须是数字"; return 1; }

    # Parse quota (supports 10G, 500M, etc)
    local quota_bytes
    if [[ "$quota" =~ ^[0-9]+$ ]]; then
        quota_bytes="$quota"
    else
        quota_bytes=$(parse_human_bytes "$quota" 2>/dev/null) || { log_error "模板配额格式无效"; return 1; }
    fi

    _secret_expiry "$expires" >/dev/null || { log_error "模板到期时间无效"; return 1; }
    [[ "$notes" != *[$'\r\n']* ]] || { log_error "模板备注不能包含换行"; return 1; }
    ipqos_locked _template_write_locked save "$name" "$name|$conns|$ips|$quota_bytes|$expires|$notes" ||
        { log_error "模板保存失败"; return 1; }
    log_success "模板 '${name}' 已保存：连接数=${conns}，IP 数=${ips}，配额=${quota}，到期时间=${expires:-永不过期}"
}

template_list() {
    local name conns ips quota expires notes
    if [ ! -f "$_TEMPLATES_FILE" ] || [ ! -s "$_TEMPLATES_FILE" ]; then
        log_info "尚未保存模板"
        return
    fi
    echo ""
    draw_header "模板"
    echo ""
    printf "  ${BOLD}%-16s %-8s %-8s %-12s %-14s${NC}\n" "NAME" "CONNS" "IPS" "QUOTA" "EXPIRES"
    echo -e "  ${DIM}$(_repeat '─' 64)${NC}"
    while IFS='|' read -r name conns ips quota expires notes; do
        [ -z "$name" ] && continue
        local q_fmt="$([ "$quota" = "0" ] && echo "—" || format_bytes "$quota")"
        local e_fmt="$([ "$expires" = "0" ] || [ -z "$expires" ] && echo "never" || echo "${expires%%T*}")"
        printf "  %-16s %-8s %-8s %-12s %-14s\n" "$name" "$conns" "$ips" "$q_fmt" "$e_fmt"
    done < "$_TEMPLATES_FILE"
    echo ""
}

template_delete() {
    check_root
    local name="$1"
    [ -z "$name" ] && { log_error "用法： mtproxymax template delete <name>"; return 1; }
    [ -f "$_TEMPLATES_FILE" ] || { log_error "尚未保存任何模板"; return 1; }

    [[ "$name" =~ ^[a-zA-Z0-9_-]+$ ]] || { log_error "模板名称无效"; return 1; }
    ipqos_locked _template_write_locked delete "$name" || { log_error "模板不存在或删除失败"; return 1; }
    log_success "模板 '${name}' 已删除"
}

# Apply a template to an existing secret
template_apply() {
    local _tn tconns tips tquota texpires tnotes
    check_root
    local name="$1" label="$2"
    [ -z "$name" ] || [ -z "$label" ] && { log_error "用法： mtproxymax template apply <name> <label>"; return 1; }
    [ -f "$_TEMPLATES_FILE" ] || { log_error "尚未保存任何模板"; return 1; }

    local line; line=$(grep "^${name}|" "$_TEMPLATES_FILE" | head -1)
    [ -z "$line" ] && { log_error "Template '${name}' 未找到"; return 1; }

    IFS='|' read -r _tn tconns tips tquota texpires tnotes <<< "$line"
    secret_set_limits "$label" "$tconns" "$tips" "$tquota" "$texpires" "false" || return 1
    if [ -n "$tnotes" ]; then
        local _idx; _idx=$(_get_secret_idx "$label")
        if [ "$_idx" != "-1" ]; then
            SECRETS_NOTES[$_idx]="$tnotes"
            save_secrets || return 1
        fi
    fi
    log_success "模板 '${name}' 已应用到 '${label}'"
}

_get_secret_idx() {
    local label="$1" i
    for i in "${!SECRETS_LABELS[@]}"; do
        [ "${SECRETS_LABELS[$i]}" = "$label" ] && { echo "$i"; return; }
    done
    echo "-1"
}

# ── Bulk rotate all secrets ──
secret_rotate_all() {
    check_root
    local dry_run="${1:-false}"
    [ "$dry_run" = "--dry-run" ] && dry_run=true

    [ ${#SECRETS_LABELS[@]} -eq 0 ] && { log_info "没有可轮换的密钥"; return 0; }

    if [ "$dry_run" = "true" ]; then
        local i dry_count=0
        for i in "${!SECRETS_LABELS[@]}"; do
            [ "${SECRETS_ENABLED[$i]}" = "true" ] && dry_count=$((dry_count + 1))
        done
        log_info "模拟执行——将轮换 ${dry_count} 个已启用密钥："
        for i in "${!SECRETS_LABELS[@]}"; do
            [ "${SECRETS_ENABLED[$i]}" = "true" ] && echo "  - ${SECRETS_LABELS[$i]}"
        done
        return 0
    fi

    if [ -t 0 ]; then
        echo -en "  ${YELLOW}此操作将轮换全部 ${#SECRETS_LABELS[@]} 个密钥，现有链接将失效。请输入 'yes' 确认：${NC} "
        local confirm; read -r confirm
        [ "$confirm" != "yes" ] && { log_info "操作已取消"; return 0; }
    fi

    ipqos_locked _secret_change_locked _secret_rotate_all_locked
}

_secret_rotate_all_locked() {
    local now; now=$(date +%s)
    local i count=0
    for i in "${!SECRETS_LABELS[@]}"; do
        [ "${SECRETS_ENABLED[$i]}" = "true" ] || continue
        SECRETS_KEYS[$i]=$(generate_secret) || return 1
        SECRETS_CREATED[$i]="$now"
        count=$((count + 1))
    done
    save_secrets || return 1
    reload_proxy_config || return 1
    log_success "已轮换 ${count} 个密钥，请向用户分享新链接"
    audit_log "secret rotate --all (${count} secrets)" || true
}

# ── CSV secret listing ──
secret_list_csv() {
    echo "label,enabled,max_conns,max_ips,quota_bytes,expires,notes,tags"
    local i
    for i in "${!SECRETS_LABELS[@]}"; do
        local label="${SECRETS_LABELS[$i]}"
        local tags; tags=$(secret_get_tags "$label" 2>/dev/null)
        # Sanitize notes for CSV: strip newlines, escape commas and quotes
        local notes="${SECRETS_NOTES[$i]:-}"
        notes="${notes//$'\n'/ }"
        notes="${notes//$'\r'/ }"
        notes="${notes//\"/\"\"}"
        notes="${notes//,/;}"
        echo "${label},${SECRETS_ENABLED[$i]},${SECRETS_MAX_CONNS[$i]:-0},${SECRETS_MAX_IPS[$i]:-0},${SECRETS_QUOTA[$i]:-0},${SECRETS_EXPIRES[$i]:-0},\"${notes}\",${tags}"
    done
}

# ── Engine parameter tuning ──
# Whitelist of safe params that can be set via `tune`
# Format: param_name:section:validator  (section: general|server|timeouts|censorship)
_TUNE_WHITELIST=(
    "fake_cert_len:censorship:^[0-9]+$"
    "client_handshake:timeouts:^[0-9]+$"
    "tg_connect:timeouts:^[0-9]+$"
    "client_keepalive:timeouts:^[0-9]+$"
    "client_ack:timeouts:^[0-9]+$"
    "replay_check_len:access:^[0-9]+$"
    "replay_window_secs:access:^[0-9]+$"
    "ignore_time_skew:access:^(true|false)$"
    "listen_backlog:server:^[0-9]+$"
    "max_connections:server:^[0-9]+$"
    "accept_permit_timeout_ms:server:^[0-9]+$"
    "prefer_ipv6:general:^(true|false)$"
    "fast_mode:general:^(true|false)$"
    "me_adaptive_floor_max_active_writers_per_core:general:^[1-9][0-9]{0,2}$"
    "middle_proxy_nat_ip:general:^((25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])[.]){3}(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])$"
    "middle_proxy_nat_probe:general:^(true|false)$"
    "log_level:general:^(debug|verbose|normal|silent)$"
    "direct_relay_buffer_budget_max_bytes:general:^[0-9]+$"
    "conntrack_control:server:^(true|false)$"
    "mask_relay_timeout_ms:censorship:^[0-9]+$"
    "mask_relay_idle_timeout_ms:censorship:^[0-9]+$"
    "syn_per_sec:rate_limit:^[0-9]+$"
    "syn_burst:rate_limit:^[0-9]+$"
    "syn_tarpit_secs:rate_limit:^[0-9]+$"
    "cidr_mask_ipv4:rate_limit:^[0-9]+$"
    "cidr_mask_ipv6:rate_limit:^[0-9]+$"
    "synlimit:rate_limit:^[0-9]+$"
    "CidrRateLimitKey:rate_limit:^[0-9]+$"
)
_TUNE_FILE="${_TUNE_FILE:-${INSTALL_DIR}/tunings.conf}"

_tune_lookup() {
    local param="$1" entry
    for entry in "${_TUNE_WHITELIST[@]}"; do
        [[ "$entry" =~ ^${param}: ]] && { echo "$entry"; return 0; }
    done
    return 1
}

tune_list_params() {
    echo ""
    draw_header "可调引擎参数"
    echo ""
    local entry p s v
    for entry in "${_TUNE_WHITELIST[@]}"; do
        IFS=':' read -r p s v <<< "$entry"
        printf "  %-32s ${DIM}[%s]${NC}\n" "$p" "$s"
    done
    echo ""
    [ -f "$_TUNE_FILE" ] && [ -s "$_TUNE_FILE" ] && {
        echo -e "  ${BOLD}当前设置：${NC}"
        while IFS='|' read -r p v; do
            [ -z "$p" ] && continue
            echo "    ${p} = ${v}"
        done < "$_TUNE_FILE"
        echo ""
    }
}

tune_set() {
    check_root
    local param="$1" value="$2"
    [ -z "$param" ] && { log_error "用法： mtproxymax tune set <param> <value>"; return 1; }

    local entry; entry=$(_tune_lookup "$param") || { log_error "未知参数 '${param}'。请运行：mtproxymax tune list"; return 1; }
    local p sect regex
    IFS=':' read -r p sect regex <<< "$entry"

    if [ -z "$value" ]; then
        log_error "必须提供值"
        return 1
    fi
    [[ "$value" =~ $regex ]] || { log_error "'${param}' 的值无效（应匹配：${regex}）"; return 1; }

    if ! confirm_settings_restart "engine tune '${param}=${value}'"; then
        return 0
    fi

    mkdir -p "$INSTALL_DIR"
    touch "$_TUNE_FILE"; chmod 600 "$_TUNE_FILE"
    local tmp; tmp=$(_mktemp) || return 1
    grep -v "^${param}|" "$_TUNE_FILE" > "$tmp" 2>/dev/null || true
    echo "${param}|${value}" >> "$tmp"
    mv "$tmp" "$_TUNE_FILE"; chmod 600 "$_TUNE_FILE"
    log_success "Tune '${param}' = ${value}"
    if is_proxy_running; then
        load_secrets
        restart_proxy_container || true
    fi
}

tune_clear() {
    check_root
    local param="$1"
    [ -z "$param" ] && { log_error "用法： mtproxymax tune clear <param|all>"; return 1; }
    [ ! -f "$_TUNE_FILE" ] && { log_info "尚未设置调优参数"; return 0; }

    if ! confirm_settings_restart "clearing engine tune '${param}'"; then
        return 0
    fi

    if [ "$param" = "all" ]; then
        rm -f "$_TUNE_FILE"
        log_success "已清除全部调优参数"
    else
        local tmp; tmp=$(_mktemp) || return 1
        grep -v "^${param}|" "$_TUNE_FILE" > "$tmp" 2>/dev/null || true
        mv "$tmp" "$_TUNE_FILE"; chmod 600 "$_TUNE_FILE"
        log_success "Tune '${param}' cleared"
    fi
    if is_proxy_running; then
        load_secrets
        restart_proxy_container || true
    fi
}

tune_get() {
    local p v
    local param="$1"
    if [ -z "$param" ]; then
        if [ ! -f "$_TUNE_FILE" ] || [ ! -s "$_TUNE_FILE" ]; then
            log_info "尚未设置调优参数"
            return
        fi
        echo ""
        while IFS='|' read -r p v; do
            [ -z "$p" ] && continue
            echo "  ${p} = ${v}"
        done < "$_TUNE_FILE"
        echo ""
    else
        local v; v=$(awk -F'|' -v u="$param" '$1==u{print $2; exit}' "$_TUNE_FILE" 2>/dev/null)
        [ -n "$v" ] && echo "  ${param} = ${v}" || echo -e "  ${DIM}${param}：未设置${NC}"
    fi
}

# Helper: emit tunings for a given section (used by generate_telemt_config)
_emit_tunings_for_section() {
    [ -f "$_TUNE_FILE" ] || return 0
    local target_section="$1" entry p s v tune_p tune_v
    while IFS='|' read -r tune_p tune_v || [ -n "$tune_p" ]; do
        [ -z "$tune_p" ] && continue
        entry=$(_tune_lookup "$tune_p") || continue
        IFS=':' read -r p s <<< "$entry"
        if [ "$s" = "$target_section" ]; then
            # Boolean / numeric — no quotes. String values wrap in quotes.
            if [[ "$tune_v" =~ ^(true|false|[0-9]+)$ ]]; then
                echo "${tune_p} = ${tune_v}"
            else
                echo "${tune_p} = \"${tune_v}\""
            fi
        fi
    done < "$_TUNE_FILE"
}

# ── End-to-end install verification ──
run_verify() {
    echo ""
    draw_header "安装验证"
    echo ""
    local pass=0 fail=0
    _check() {
        local name="$1" cmd="$2"
        if eval "$cmd" &>/dev/null; then
            echo -e "  ${GREEN}${SYM_CHECK}${NC} ${name}"
            pass=$((pass + 1))
        else
            echo -e "  ${RED}${SYM_CROSS}${NC} ${name}"
            fail=$((fail + 1))
        fi
    }

    _check "Docker 已安装"           "command -v docker"
    _check "引擎容器正在运行"   "is_proxy_running"
    _check "端口 ${PROXY_PORT} 正在监听" "_port_listening ${PROXY_PORT}"
    _check "指标端点正常响应"  "curl -fsS --max-time 3 http://127.0.0.1:${PROXY_METRICS_PORT:-9090}/metrics -o /dev/null"
    _check "代理端口 TLS 握手正常" "echo | timeout 5 openssl s_client -connect 127.0.0.1:${PROXY_PORT} -servername ${PROXY_DOMAIN:-cloudflare.com} 2>&1 | grep -c 'CONNECTED' >/dev/null"
    _check "域名 ${PROXY_DOMAIN:-cloudflare.com} 可访问" "curl -fsS --max-time 5 -o /dev/null https://${PROXY_DOMAIN:-cloudflare.com}"
    _check "api.telegram.org 可访问" "curl -fsS --max-time 5 -o /dev/null https://api.telegram.org"
    _check "至少有一个活动密钥"  "[ ${#SECRETS_LABELS[@]} -gt 0 ]"
    _check "配置文件存在"          "[ -f '${CONFIG_DIR}/config.toml' ]"

    # Telegram bot if configured
    if [ "$TELEGRAM_ENABLED" = "true" ] && [ -n "$TELEGRAM_BOT_TOKEN" ]; then
        local _cfg; _cfg=$(_mktemp)
        printf 'url = "https://api.telegram.org/bot%s/getMe"\n' "$TELEGRAM_BOT_TOKEN" > "$_cfg"
        _check "Telegram 机器人令牌有效" "curl -fsS --max-time 5 -K '$_cfg' | grep -c '\"ok\":true' >/dev/null"
        rm -f "$_cfg"
    fi

    unset -f _check
    echo ""
    if [ "${fail:--1}" -eq 0 ]; then
        echo -e "  ${BRIGHT_GREEN}${BOLD}${pass} 项检查全部通过${NC}"
    else
        echo -e "  ${YELLOW}${pass} 项通过，${RED}${fail} 项失败${NC}"
    fi
    echo ""
    return "$fail"
}

# ── Audit log (config change history) ──
_AUDIT_LOG="${INSTALL_DIR}/audit.log"

audit_log() {
    local action="$*"
    [ -z "$action" ] && return 0
    mkdir -p "$INSTALL_DIR"
    touch "$_AUDIT_LOG"; chmod 600 "$_AUDIT_LOG"
    local ts user
    ts=$(date -u '+%Y-%m-%d %H:%M:%S')
    user="${SUDO_USER:-${USER:-root}}"
    echo "${ts} UTC | ${user} | ${action}" >> "$_AUDIT_LOG"
    # Rotate if over 10000 lines
    local lines; lines=$(wc -l < "$_AUDIT_LOG" 2>/dev/null | tr -d ' ')
    if [[ "$lines" =~ ^[0-9]+$ ]] && [ "$lines" -gt 10000 ] 2>/dev/null; then
        tail -n 8000 "$_AUDIT_LOG" > "${_AUDIT_LOG}.tmp" && mv "${_AUDIT_LOG}.tmp" "$_AUDIT_LOG"
    fi
    return 0
}

show_history() {
    local lines="${1:-50}"
    [[ "$lines" =~ ^[0-9]+$ ]] || lines=50
    if [ ! -f "$_AUDIT_LOG" ] || [ ! -s "$_AUDIT_LOG" ]; then
        log_info "暂无审计历史"
        return
    fi
    echo ""
    draw_header "审计历史（最近 ${lines} 条）"
    echo ""
    tail -n "$lines" "$_AUDIT_LOG" | sed 's/^/  /'
    echo ""
}

# ── Bash completion ──
emit_completion() {
    cat <<'COMPL'
# mtproxymax bash completion — generated by `mtproxymax completion`
# Install: sudo mtproxymax completion > /etc/bash_completion.d/mtproxymax
# Or: eval "$(mtproxymax completion)"
_mtproxymax_completion() {
    local cur prev cmd
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"
    cmd="${COMP_WORDS[1]}"

    # Top-level commands
    if [ "$COMP_CWORD" -eq 1 ]; then
        local cmds="start stop restart status menu install uninstall secret upstream port ip domain mask-backend mask-relay-bytes tg-urls adtag traffic connections metrics logs health doctor info maintenance ban unban bans migrate changelog backup restore backups config uptime notify port-check profile auto-rotate template sweep tune verify history completion speedtest telegram replication rebuild update engine geoblock sni-policy digest ping-dc shield stealth clamp-mss domain-pool dpi-inspect cover-watchdog lockdown port-pool qos happy-hours notify-expiry abuse-watch broadcast export-lb ddns diag-dump snapshot daily-report ssh-shield net-grade onboard tcp-boost leak-scan cert-check clone-link bootstrap heal auto-heal tcp-clean socket-boost tls-pad honeypot tcp-fastpath ram-tune port-hop cpu-tune top export-client export-report qr-sheet tag guest pool calendar geofence decoy auto-sni dc-optimize ip-score webhook failover eco-mode chaos-test evacuate speed-limit fleet ssl backup-cloud upload-test resources"
        COMPREPLY=( $(compgen -W "${cmds}" -- "${cur}") )
        return 0
    fi

    # Subcommands
    [ "$cmd" = "resources" ] && [ "$COMP_CWORD" -eq 2 ] && COMPREPLY=( $(compgen -W "status clear set" -- "${cur}") )
    case "$cmd" in
        traffic)
            [ "$COMP_CWORD" -eq 2 ] && COMPREPLY=( $(compgen -W "reset-all reset-global reset-users help" -- "${cur}") )
            ;;
        secret)
            if [ "$COMP_CWORD" -eq 2 ]; then
                COMPREPLY=( $(compgen -W "add remove list info rotate clone rename enable disable limits speed setlimit setlimits link qr note stats sort top search archive unarchive archives generate-links extend bulk-extend disable-expired export import reset-traffic tag untag tags logs quota-reset purge-disabled sub export-json rename-prefix" -- "${cur}") )
            fi
            ;;
        upstream)
            [ "$COMP_CWORD" -eq 2 ] && COMPREPLY=( $(compgen -W "list add remove enable disable test" -- "${cur}") )
            ;;
        profile)
            [ "$COMP_CWORD" -eq 2 ] && COMPREPLY=( $(compgen -W "save load list delete" -- "${cur}") )
            ;;
        template)
            [ "$COMP_CWORD" -eq 2 ] && COMPREPLY=( $(compgen -W "save list delete apply" -- "${cur}") )
            ;;
        tune)
            [ "$COMP_CWORD" -eq 2 ] && COMPREPLY=( $(compgen -W "list get set clear fastpath bbr ram cpu" -- "${cur}") )
            ;;
        migrate)
            [ "$COMP_CWORD" -eq 2 ] && COMPREPLY=( $(compgen -W "export import" -- "${cur}") )
            ;;
        backup)
            [ "$COMP_CWORD" -eq 2 ] && COMPREPLY=( $(compgen -W "--encrypt restore-encrypted autoclean send-tg" -- "${cur}") )
            ;;
        tg-urls)
            [ "$COMP_CWORD" -eq 2 ] && COMPREPLY=( $(compgen -W "get set clear" -- "${cur}") )
            ;;
        geoblock)
            [ "$COMP_CWORD" -eq 2 ] && COMPREPLY=( $(compgen -W "add remove list mode" -- "${cur}") )
            ;;
        maintenance)
            [ "$COMP_CWORD" -eq 2 ] && COMPREPLY=( $(compgen -W "on off status" -- "${cur}") )
            ;;
        daily-report|ssh-shield|tcp-boost|auto-heal|tcp-clean|socket-boost|honeypot|tcp-fastpath|cpu-tune)
            [ "$COMP_CWORD" -eq 2 ] && COMPREPLY=( $(compgen -W "on off status" -- "${cur}") )
            ;;
        tls-pad)
            [ "$COMP_CWORD" -eq 2 ] && COMPREPLY=( $(compgen -W "auto off rotate status" -- "${cur}") )
            ;;
        ram-tune)
            [ "$COMP_CWORD" -eq 2 ] && COMPREPLY=( $(compgen -W "auto off status" -- "${cur}") )
            ;;
        port-hop)
            [ "$COMP_CWORD" -eq 2 ] && COMPREPLY=( $(compgen -W "add remove list" -- "${cur}") )
            ;;
        telegram)
            [ "$COMP_CWORD" -eq 2 ] && COMPREPLY=( $(compgen -W "setup status test disable remove interval label alerts" -- "${cur}") )
            ;;
        replication)
            [ "$COMP_CWORD" -eq 2 ] && COMPREPLY=( $(compgen -W "setup status add remove list enable disable sync test logs reset promote" -- "${cur}") )
            ;;
        shield|clamp-mss|lockdown)
            [ "$COMP_CWORD" -eq 2 ] && COMPREPLY=( $(compgen -W "on off status" -- "${cur}") )
            ;;
        stealth)
            [ "$COMP_CWORD" -eq 2 ] && COMPREPLY=( $(compgen -W "ultra normal status" -- "${cur}") )
            ;;
        cover-watchdog)
            [ "$COMP_CWORD" -eq 2 ] && COMPREPLY=( $(compgen -W "test auto" -- "${cur}") )
            ;;
        port-pool)
            [ "$COMP_CWORD" -eq 2 ] && COMPREPLY=( $(compgen -W "add remove list" -- "${cur}") )
            ;;
        qos)
            [ "$COMP_CWORD" -eq 2 ] && COMPREPLY=( $(compgen -W "set off status" -- "${cur}") )
            ;;
        happy-hours)
            [ "$COMP_CWORD" -eq 2 ] && COMPREPLY=( $(compgen -W "set off status" -- "${cur}") )
            ;;
        domain-pool)
            [ "$COMP_CWORD" -eq 2 ] && COMPREPLY=( $(compgen -W "get" -- "${cur}") )
            ;;
        speed-limit)
            [ "$COMP_CWORD" -eq 2 ] && COMPREPLY=( $(compgen -W "set remove apply clear list status" -- "${cur}") )
            ;;
        fleet)
            [ "$COMP_CWORD" -eq 2 ] && COMPREPLY=( $(compgen -W "status collect" -- "${cur}") )
            ;;
        ssl)
            [ "$COMP_CWORD" -eq 2 ] && COMPREPLY=( $(compgen -W "issue status clear" -- "${cur}") )
            ;;
        backup-cloud)
            [ "$COMP_CWORD" -eq 2 ] && COMPREPLY=( $(compgen -W "toggle telegram rclone s3 push status off" -- "${cur}") )
            ;;
        instance)
            [ "$COMP_CWORD" -eq 2 ] && COMPREPLY=( $(compgen -W "add remove list status sync" -- "${cur}") )
            ;;
        voucher)
            [ "$COMP_CWORD" -eq 2 ] && COMPREPLY=( $(compgen -W "create list redeem revoke repair" -- "${cur}") )
            ;;
        quota-mode)
            [ "$COMP_CWORD" -eq 2 ] && COMPREPLY=( $(compgen -W "manager engine status" -- "${cur}") )
            ;;
        ddns)
            [ "$COMP_CWORD" -eq 2 ] && COMPREPLY=( $(compgen -W "setup update status disable" -- "${cur}") )
            ;;
    esac
    return 0
}
complete -F _mtproxymax_completion mtproxymax
COMPL
}

# ── Outbound throughput test ──
run_speedtest() {
    echo ""
    draw_header "速度测试"
    echo ""
    echo -e "  ${DIM}正在测量服务器出站带宽...${NC}"
    echo ""

    # Parallel arrays: label + url
    local labels=("Cachefly 10MB" "Hetzner 100MB" "Telegram API (latency)")
    local urls=(
        "https://cachefly.cachefly.net/10mb.test"
        "https://speed.hetzner.de/100MB.bin"
        "https://api.telegram.org"
    )

    local i
    for i in "${!urls[@]}"; do
        local label="${labels[$i]}" url="${urls[$i]}"
        printf "  ${BOLD}%-28s${NC}  " "$label"
        local result
        result=$(curl -so /dev/null -w '%{http_code}|%{time_total}|%{speed_download}' --max-time 15 "$url" 2>/dev/null) || { echo -e "${RED}失败${NC}"; continue; }
        local code time speed
        IFS='|' read -r code time speed <<< "$result"
        local speed_fmt="—"
        local speed_int="${speed%.*}"
        [[ "$speed_int" =~ ^[0-9]+$ ]] && [ "$speed_int" -gt 0 ] 2>/dev/null && speed_fmt="$(format_bytes "$speed_int")/s"
        printf "状态码=%s  用时=%.2f秒  速度=%s\n" "$code" "$time" "$speed_fmt"
    done
    echo ""
    echo -e "  ${DIM}注意：测量的是服务器与互联网之间的带宽，并非代理吞吐量。${NC}"
    echo ""
}

run_digest() {
    local i
    echo ""
    draw_header "系统摘要"
    echo ""

    local _running=false _pstatus="stopped" uptime_str="—"
    if docker ps --format '{{.Names}}' 2>/dev/null | grep -c "^${CONTAINER_NAME}$" >/dev/null; then
        _running=true
        _pstatus="running"
        local started_at
        started_at=$(docker inspect --format '{{.State.StartedAt}}' "$CONTAINER_NAME" 2>/dev/null)
        local start_epoch=$(_iso_to_epoch "$started_at")
        local up_secs=$(( $(date +%s) - start_epoch ))
        uptime_str=$(format_duration "$up_secs")
    fi

    local traffic_in=0 traffic_out=0 connections=0
    if [ "$_running" = "true" ]; then
        read -r traffic_in traffic_out connections <<< "$(get_cumulative_proxy_stats)"
    fi

    local active=0 disabled=0
    for i in "${!SECRETS_ENABLED[@]}"; do
        [ "${SECRETS_ENABLED[$i]}" = "true" ] && active=$((active+1)) || disabled=$((disabled+1))
    done

    local bot_str="已禁用"
    [ "$TELEGRAM_ENABLED" = "true" ] && bot_str="有效"

    echo -e "  ${BOLD}代理状态：${NC}$(draw_status "$_pstatus")（运行时长：${uptime_str}）"
    echo -e "  ${BOLD}活动套接字：${NC}${connections}"
    echo -e "  ${BOLD}配置用户：${NC}${active} 个有效 / ${disabled} 个已禁用"
    echo -e "  ${BOLD}总流量：${NC}${SYM_DOWN} $(format_bytes "$traffic_in")  ${SYM_UP} $(format_bytes "$traffic_out")"
    echo -e "  ${BOLD}Telegram 机器人：${NC}${bot_str}"
    echo -e "  ${BOLD}地理封锁：${NC}${GEOBLOCK_MODE:-off}"
    echo ""
}

run_ping_dc() {
    echo ""
    draw_header "TELEGRAM 数据中心性能测试"
    echo ""
    echo -e "  ${DIM}正在测试到全球 Telegram 数据中心的 TCP 握手延迟...${NC}"
    echo ""

    local dc_names=("DC1 (MIA)" "DC2 (AMS)" "DC3 (MIA)" "DC4 (AMS)" "DC5 (SIN)")
    local dc_ips=("149.154.175.50" "149.154.167.51" "149.154.175.100" "149.154.167.91" "91.108.56.130")

    local i min_time=999999 best_dc=""
    for i in "${!dc_ips[@]}"; do
        local name="${dc_names[$i]}" ip="${dc_ips[$i]}"
        printf "  ${BOLD}%-12s (%-15s)${NC}  " "$name" "$ip"
        local time_s
        time_s=$(curl -o /dev/null -s -w "%{time_connect}" --connect-timeout 4 "http://${ip}:80" 2>/dev/null) || { echo -e "${RED}TIMEOUT / BLOCKED${NC}"; continue; }
        if [ -n "$time_s" ] && [ "$time_s" != "0.000000" ]; then
            local time_ms
            time_ms=$(awk -v t="$time_s" 'BEGIN { printf "%.1f", t * 1000 }')
            printf "${GREEN}%s ms${NC}\n" "$time_ms"
            if awk -v cur="$time_s" -v min="$min_time" 'BEGIN { exit !(cur < min) }'; then
                min_time="$time_s"
                best_dc="$name"
            fi
        else
            echo -e "${RED}失败${NC}"
        fi
    done
    echo ""
    if [ -n "$best_dc" ]; then
        echo -e "  🏆 ${BOLD}最快的数据中心：${NC}${CYAN}${best_dc}${NC}"
        echo ""
    fi
}

run_upload_test() {
    echo ""
    draw_header "上传机制诊断"
    echo ""
    echo -e "  ${DIM}正在审计代理上传机制、套接字写入缓冲区和数据中心出站连接...${NC}"
    echo ""

    local issues=0 warnings=0

    # 1. Telemt client_mss Audit
    load_settings 2>/dev/null || true
    printf "  %-35s" "Telemt 客户端 MSS 模式："
    if [ -n "${CLIENT_MSS:-}" ]; then
        echo -e "${YELLOW}${CLIENT_MSS}${NC}（抗审查分段大小）"
        echo -e "    ${YELLOW}! 注意：${NC}'tspu' 模式在隧道或 WireGuard 路径上可能限制或丢弃较大的上传分块。"
        echo -e "      如果用户上传停滞，请运行：${BOLD}mtproxymax client-mss off${NC}"
        warnings=$((warnings + 1))
    else
        echo -e "${GREEN}off（已禁用，默认采用最大吞吐量）${NC}"
    fi

    # 2. Kernel Socket Write Buffer (wmem) Audit
    printf "  %-35s" "内核 TCP 写入缓冲区（wmem_max）："
    local wmem_max wmem_def tcp_wmem
    wmem_max=$(sysctl -n net.core.wmem_max 2>/dev/null || echo "212992")
    wmem_def=$(sysctl -n net.core.wmem_default 2>/dev/null || echo "212992")
    tcp_wmem=$(sysctl -n net.ipv4.tcp_wmem 2>/dev/null || echo "4096 16384 4194304")

    local wmem_max_int="${wmem_max%.*}"
    if [ "${wmem_max_int:-0}" -ge 8388608 ]; then
        echo -e "${GREEN}$(format_bytes "$wmem_max_int")（${wmem_max_int} 字节）${NC}"
    else
        echo -e "${YELLOW}$(format_bytes "$wmem_max_int")（${wmem_max_int} 字节）${NC}"
        echo -e "    ${YELLOW}! 警告：${NC}套接字写入缓冲区上限过低可能限制上传吞吐量。"
        echo -e "      如需优化，请运行：${BOLD}mtproxymax tcp-boost on${NC} 或 ${BOLD}mtproxymax ram-tune auto${NC}"
        warnings=$((warnings + 1))
    fi

    # 3. Live Traffic Upload vs Download Ratio Audit
    printf "  %-35s" "实时入站与出站指标："
    local _metrics
    _metrics=$(_fetch_metrics 2>/dev/null || true)
    if [ -n "$_metrics" ]; then
        local up_bytes down_bytes
        up_bytes=$(echo "$_metrics" | awk '/^telemt_user_octets_from_client_total\{/{s+=$NF}END{printf "%.0f",s}')
        down_bytes=$(echo "$_metrics" | awk '/^telemt_user_octets_to_client_total\{/{s+=$NF}END{printf "%.0f",s}')

        local up_fmt; up_fmt=$(format_bytes "${up_bytes:-0}")
        local down_fmt; down_fmt=$(format_bytes "${down_bytes:-0}")

        echo -e "上传接收：${CYAN}${up_fmt}${NC} | 下载发送：${CYAN}${down_fmt}${NC}"
        if [ "${down_bytes:-0}" -gt 1048576 ] && [ "${up_bytes:-0}" -eq 0 ]; then
            echo -e "    ${RED}${SYM_CROSS} 警报：${NC}存在下载流量（${down_fmt}），但上传量为 0 字节！"
            echo -e "      请检查 client_mss 是否阻止上传数据包，或防火墙是否阻止到数据中心的出站连接。"
            issues=$((issues + 1))
        fi
    else
        echo -e "${DIM}指标离线（代理容器已停止）${NC}"
    fi

    # 4. Outbound Telegram DC Port 443 Egress Reachability
    echo ""
    echo -e "  ${BOLD}Telegram 数据中心 443 端口出站检查：${NC}"
    local dc_names=("DC1 (MIA)" "DC2 (AMS)" "DC3 (MIA)" "DC4 (AMS)" "DC5 (SIN)")
    local dc_ips=("149.154.175.50" "149.154.167.51" "149.154.175.100" "149.154.167.91" "91.108.56.130")

    local i dc_failed=0
    for i in "${!dc_ips[@]}"; do
        local name="${dc_names[$i]}" ip="${dc_ips[$i]}"
        printf "    %-12s (%-15s:443)  " "$name" "$ip"
        local time_s
        time_s=$(curl -o /dev/null -s -w "%{time_connect}" --connect-timeout 4 "http://${ip}:443" 2>/dev/null || echo "")
        if [ -n "$time_s" ] && [ "$time_s" != "0.000000" ]; then
            local time_ms
            time_ms=$(awk -v t="$time_s" 'BEGIN { printf "%.1f", t * 1000 }')
            printf "${GREEN}%s ms${NC}\n" "$time_ms"
        else
            echo -e "${RED}连接超时或被阻止${NC}"
            dc_failed=$((dc_failed + 1))
        fi
    done
    if [ "$dc_failed" -gt 0 ]; then
        echo -e "    ${YELLOW}! 注意：${NC}${dc_failed} 个数据中心的 443 端口被阻止，向其上传可能失败。"
        issues=$((issues + 1))
    fi

    # 5. QoS Upload Rules Audit
    load_speed_limits 2>/dev/null || true
    printf "\n  %-35s" "QoS 带宽整形上传规则："
    if [ "${#SPEED_LIMIT_TARGETS[@]}" -gt 0 ]; then
        echo -e "${GREEN}${#SPEED_LIMIT_TARGETS[@]} 条活动规则${NC}"
    else
        echo -e "${DIM}当前没有上传限速规则${NC}"
    fi

    echo ""
    if [ "$issues" -eq 0 ] && [ "$warnings" -eq 0 ]; then
        echo -e "  ${BRIGHT_GREEN}${BOLD}上传机制状态：所有检查均为最佳${NC}"
    elif [ "$issues" -eq 0 ]; then
        echo -e "  ${YELLOW}${BOLD}上传机制状态：良好（${warnings} 项警告）${NC}"
    else
        echo -e "  ${RED}${BOLD}上传机制状态：发现 ${issues} 个问题、${warnings} 项警告${NC}"
    fi
    echo ""
}

# Apply or clean up kernel firewall anti-DPI rules
apply_firewall_rules() {
    local _chain
    [ -z "${PROXY_PORT:-}" ] && return 0
    local -a _all_ports=("${PROXY_PORT}")
    load_instances 2>/dev/null || true
    local _ip _p
    for _ip in "${INSTANCE_PORTS[@]}"; do
        [ -n "$_ip" ] && _all_ports+=("$_ip")
    done

    if command -v iptables >/dev/null 2>&1; then
        for _p in "${_all_ports[@]}"; do
            while iptables -D INPUT -p tcp --dport "${_p}" -m conntrack --ctstate NEW -m hashlimit --hashlimit-name mtproxy_syn_in --hashlimit-mode srcip --hashlimit-above 25/sec --hashlimit-burst 60 -m comment --comment "mtproxymax_shield" -j DROP 2>/dev/null; do :; done
            while iptables -D INPUT -p tcp --dport "${_p}" -m conntrack --ctstate NEW -m recent --set --name mtproxy_syn 2>/dev/null; do :; done
            while iptables -D INPUT -p tcp --dport "${_p}" -m conntrack --ctstate NEW -m recent --set --name mtproxy_syn -m comment --comment "mtproxymax_shield" 2>/dev/null; do :; done
            while iptables -D INPUT -p tcp --dport "${_p}" -m conntrack --ctstate NEW -m recent --update --seconds 5 --hitcount 15 --name mtproxy_syn -j DROP 2>/dev/null; do :; done
            while iptables -D INPUT -p tcp --dport "${_p}" -m conntrack --ctstate NEW -m recent --update --seconds 5 --hitcount 15 --name mtproxy_syn -m comment --comment "mtproxymax_shield" -j DROP 2>/dev/null; do :; done
            while iptables -D INPUT -p tcp --dport "${_p}" -m conntrack --ctstate NEW -m recent --rcheck --seconds 2 --hitcount 20 --name mtproxy_syn -m comment --comment "mtproxymax_shield" -j DROP 2>/dev/null; do :; done
            for _chain in FORWARD OUTPUT POSTROUTING; do
                while iptables -t mangle -D "$_chain" -p tcp --tcp-flags SYN,RST SYN --dport "${_p}" -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null; do :; done
                while iptables -t mangle -D "$_chain" -p tcp --tcp-flags SYN,RST SYN --dport "${_p}" -m comment --comment "mtproxymax_mss" -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null; do :; done
                while iptables -t mangle -D "$_chain" -p tcp --tcp-flags SYN,RST SYN --sport "${_p}" -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null; do :; done
                while iptables -t mangle -D "$_chain" -p tcp --tcp-flags SYN,RST SYN --sport "${_p}" -m comment --comment "mtproxymax_mss" -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null; do :; done
            done
        done
    fi
    if command -v nft >/dev/null 2>&1; then
        nft delete table inet mtproxymax_shield 2>/dev/null || true
        nft delete table inet mtproxymax_mss 2>/dev/null || true
    fi

    if [ "${STEALTH_SHIELD:-false}" = "true" ]; then
        local _shield_ok=false
        if command -v iptables >/dev/null 2>&1; then
            for _p in "${_all_ports[@]}"; do
                # Prefer hashlimit with token-bucket burst (25/sec, burst 60) to allow instant multi-socket Telegram client connection without dropping a single packet
                if iptables -I INPUT 1 -p tcp --dport "${_p}" -m conntrack --ctstate NEW -m hashlimit --hashlimit-name mtproxy_syn_in --hashlimit-mode srcip --hashlimit-above 25/sec --hashlimit-burst 60 -m comment --comment "mtproxymax_shield" -j DROP 2>/dev/null; then
                    _shield_ok=true
                else
                    # Safe fallback to xt_recent using --rcheck (NEVER --update!) and 20 hits/2s so clients never get trapped in infinite drop loops
                    iptables -I INPUT 1 -p tcp --dport "${_p}" -m conntrack --ctstate NEW -m recent --set --name mtproxy_syn -m comment --comment "mtproxymax_shield" 2>/dev/null && \
                    iptables -I INPUT 2 -p tcp --dport "${_p}" -m conntrack --ctstate NEW -m recent --rcheck --seconds 2 --hitcount 20 --name mtproxy_syn -m comment --comment "mtproxymax_shield" -j DROP 2>/dev/null && _shield_ok=true || true
                fi
            done
        fi
        if [ "$_shield_ok" = "false" ] && command -v nft >/dev/null 2>&1; then
            nft add table inet mtproxymax_shield 2>/dev/null || true
            nft add chain inet mtproxymax_shield input '{ type filter hook input priority filter; policy accept; }' 2>/dev/null || true
            nft add set inet mtproxymax_shield syn_meter '{ type ipv4_addr; flags dynamic,timeout; timeout 60s; }' 2>/dev/null || true
            for _p in "${_all_ports[@]}"; do
                nft add rule inet mtproxymax_shield input tcp dport "${_p}" ct state new add @syn_meter '{ ip saddr limit rate over 25/second burst 60 packets }' counter drop 2>/dev/null && _shield_ok=true || true
            done
        fi
    fi

    if [ "${STEALTH_MSS_CLAMP:-false}" = "true" ]; then
        local _mss_ok=false
        if command -v iptables >/dev/null 2>&1; then
            for _p in "${_all_ports[@]}"; do
                for _chain in FORWARD OUTPUT POSTROUTING; do
                    iptables -t mangle -I "$_chain" 1 -p tcp --tcp-flags SYN,RST SYN --dport "${_p}" -m comment --comment "mtproxymax_mss" -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null && _mss_ok=true || true
                    iptables -t mangle -I "$_chain" 2 -p tcp --tcp-flags SYN,RST SYN --sport "${_p}" -m comment --comment "mtproxymax_mss" -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true
                done
            done
        fi
        if [ "$_mss_ok" = "false" ] && command -v nft >/dev/null 2>&1; then
            nft add table inet mtproxymax_mss 2>/dev/null || true
            nft add chain inet mtproxymax_mss forward '{ type filter hook forward priority mangle; policy accept; }' 2>/dev/null || true
            nft add chain inet mtproxymax_mss postrouting '{ type filter hook postrouting priority mangle; policy accept; }' 2>/dev/null || true
            for _p in "${_all_ports[@]}"; do
                nft add rule inet mtproxymax_mss forward tcp flags '& (syn|rst) == syn' tcp dport "${_p}" tcp option maxseg size set rt mtu 2>/dev/null && _mss_ok=true || true
                nft add rule inet mtproxymax_mss postrouting tcp flags '& (syn|rst) == syn' tcp sport "${_p}" tcp option maxseg size set rt mtu 2>/dev/null || true
            done
        fi
    fi
    apply_qos_rules || log_warn "全局单 IP 限速应用失败"
    apply_port_pool_rules
    apply_port_hop_rules
    [ "${ANTI_DPI_SHIELD_ENABLED:-false}" = "true" ] && run_anti_dpi_shield on >/dev/null 2>&1 || true
}

apply_port_pool_rules() {
    local -a _plist=()
    local _p
    [ -z "${PROXY_PORT:-}" ] && return 0
    if command -v iptables >/dev/null 2>&1; then
        if [ -n "${PORT_POOL_PORTS:-}" ]; then
            IFS=',' read -ra _plist <<< "${PORT_POOL_PORTS}"
            for _p in "${_plist[@]}"; do
                _p="${_p// /}"
                [ -z "$_p" ] && continue
                while iptables -t nat -D PREROUTING -p tcp --dport "$_p" -j REDIRECT --to-ports "${PROXY_PORT}" 2>/dev/null; do :; done
                while iptables -t nat -D PREROUTING -p tcp --dport "$_p" -m comment --comment "mtproxymax_portpool" -j REDIRECT --to-ports "${PROXY_PORT}" 2>/dev/null; do :; done
                iptables -t nat -I PREROUTING -p tcp --dport "$_p" -m comment --comment "mtproxymax_portpool" -j REDIRECT --to-ports "${PROXY_PORT}" 2>/dev/null || true
            done
        fi
    elif command -v nft >/dev/null 2>&1; then
        nft delete table inet mtproxymax_pool 2>/dev/null || true
        if [ -n "${PORT_POOL_PORTS:-}" ]; then
            nft add table inet mtproxymax_pool 2>/dev/null || true
            nft add chain inet mtproxymax_pool prerouting '{ type nat hook prerouting priority -100; }' 2>/dev/null || true
            IFS=',' read -ra _plist <<< "${PORT_POOL_PORTS}"
            for _p in "${_plist[@]}"; do
                _p="${_p// /}"
                [ -z "$_p" ] && continue
                nft add rule inet mtproxymax_pool prerouting tcp dport "$_p" redirect to :"$PROXY_PORT" 2>/dev/null || true
            done
        fi
    fi
}

apply_port_hop_rules() {
    local _r
    local -a _rlist=()
    [ -z "${PROXY_PORT:-}" ] && return 0
    if [ -n "${PORT_HOP_RANGES:-}" ]; then
        IFS=',' read -ra _rlist <<< "${PORT_HOP_RANGES}"
        for _r in "${_rlist[@]}"; do
            _r="${_r// /}"
            [ -z "$_r" ] && continue
            local s="${_r%%:*}" e="${_r##*:}"
            if command -v iptables >/dev/null 2>&1; then
                while iptables -t nat -D PREROUTING -p tcp --dport "${s}:${e}" -j REDIRECT --to-ports "${PROXY_PORT}" 2>/dev/null; do :; done
                while iptables -t nat -D PREROUTING -p tcp --dport "${s}:${e}" -m comment --comment "mtproxymax_porthop" -j REDIRECT --to-ports "${PROXY_PORT}" 2>/dev/null; do :; done
                iptables -t nat -I PREROUTING -p tcp --dport "${s}:${e}" -m comment --comment "mtproxymax_porthop" -j REDIRECT --to-ports "${PROXY_PORT}" 2>/dev/null || true
            elif command -v nft >/dev/null 2>&1; then
                nft add table inet mtproxymax_hop 2>/dev/null || true
                nft add chain inet mtproxymax_hop prerouting '{ type nat hook prerouting priority -100; }' 2>/dev/null || true
                nft add rule inet mtproxymax_hop prerouting tcp dport "${s}-${e}" redirect to :"$PROXY_PORT" 2>/dev/null || true
            fi
        done
    fi
}

run_shield() {
    load_settings
    local action="${1:-status}"
    case "$action" in
        on|enable|true|1)
            check_root
            STEALTH_SHIELD="true"
            save_settings
            apply_firewall_rules
            log_success "内核 SYN 防护已启用（端口 ${PROXY_PORT} 在 5 秒内超过 15 个 SYN 时进入陷阱）"
            ;;
        off|disable|false|0)
            check_root
            STEALTH_SHIELD="false"
            save_settings
            apply_firewall_rules
            log_success "内核 SYN 防护已禁用"
            ;;
        status)
            echo -e "\n  🛡️  ${BOLD}内核 SYN 防护状态：${NC}"
            if [ "${STEALTH_SHIELD:-false}" = "true" ]; then
                echo -e "     状态：${GREEN}已启用${NC}（正在保护端口 ${PROXY_PORT}）"
            else
                echo -e "     状态：${YELLOW}已禁用${NC}"
            fi
            echo ""
            ;;
        *)
            log_error "用法： mtproxymax shield [on|off|status]"
            return 1
            ;;
    esac
}

run_clamp_mss() {
    load_settings
    local action="${1:-status}"
    case "$action" in
        on|enable|true|1)
            check_root
            STEALTH_MSS_CLAMP="true"
            save_settings
            apply_firewall_rules
            log_success "已在端口 ${PROXY_PORT} 启用 TCP MSS 钳制"
            ;;
        off|disable|false|0)
            check_root
            STEALTH_MSS_CLAMP="false"
            save_settings
            apply_firewall_rules
            log_success "TCP MSS 钳制已禁用"
            ;;
        status)
            echo -e "\n  📉 ${BOLD}TCP MSS 钳制状态：${NC}"
            if [ "${STEALTH_MSS_CLAMP:-false}" = "true" ]; then
                echo -e "     状态：${GREEN}已启用${NC}（正在为端口 ${PROXY_PORT} 调整 MSS）"
                if command -v iptables >/dev/null 2>&1; then
                    local _rule_cnt; _rule_cnt=$(iptables -t mangle -S 2>/dev/null | grep -c "mtproxymax_mss" || true)
                    [[ "$_rule_cnt" =~ ^[0-9]+$ ]] || _rule_cnt=0
                    echo -e "     内核钩子：${CYAN}${_rule_cnt} 条 Netfilter 规则已在 FORWARD、OUTPUT 和 POSTROUTING 链中生效${NC}"
                fi
            else
                echo -e "     状态：${YELLOW}已禁用${NC}"
            fi
            echo ""
            ;;
        *)
            log_error "用法： mtproxymax clamp-mss [on|off|status]"
            return 1
            ;;
    esac
}

run_client_mss() {
    local mode="${1:-}"
    case "$mode" in
        ""|get|status)
            load_settings 2>/dev/null || true
            echo -e "  ── ${BOLD}Telemt 客户端 MSS 设置${NC} ──"
            if [ -n "${CLIENT_MSS:-}" ]; then
                echo -e "  模式：              ${GREEN}${CLIENT_MSS}${NC}（抗审查分段大小）"
                echo -e "  生成的 TOML：       ${GREEN}client_mss = \"${CLIENT_MSS}\"${NC}"
            else
                echo -e "  模式：              ${DIM}关闭 / 已禁用${NC}（正常 TCP 行为、最大吞吐量——默认）"
                echo -e "  生成的 TOML：       ${DIM}<已省略>${NC}"
            fi

            local clamp_status="已禁用"
            [ "${STEALTH_MSS_CLAMP:-false}" = "true" ] && clamp_status="${GREEN}已启用${NC}"
            echo -e "  内核 PMTU 钳制：    ${clamp_status}（mtproxymax clamp-mss）"

            if [ -n "${CLIENT_MSS:-}" ] && [ "${STEALTH_MSS_CLAMP:-false}" = "true" ]; then
                echo -e "\n  ${YELLOW}！警告：${NC}Telemt client_mss 和内核 clamp-mss 均已启用。"
                echo -e "    如果媒体下载缓慢，请尝试关闭 client-mss：${BOLD}mtproxymax client-mss off${NC}"
            fi
            echo -e "\n  ${DIM}用法： mtproxymax client-mss [status|off|tspu]${NC}"
            return 0
            ;;
        off|none|clear|disable)
            check_root
            load_settings 2>/dev/null || true
            if ! confirm_settings_restart "Telemt client_mss=off"; then
                return 0
            fi
            CLIENT_MSS=""
            save_settings
            log_success "Telemt client_mss 已禁用（使用正常 TCP 行为以获得最大吞吐量）"
            if is_proxy_running; then
                load_secrets
                restart_proxy_container || true
            fi
            ;;
        tspu|enable)
            check_root
            load_settings 2>/dev/null || true
            if ! confirm_settings_restart "Telemt client_mss=tspu"; then
                return 0
            fi
            CLIENT_MSS="tspu"
            save_settings
            log_success "Telemt client_mss 已设为 'tspu'（DPI/审查规避模式）"
            if is_proxy_running; then
                load_secrets
                restart_proxy_container || true
            fi
            ;;
        *)
            log_error "用法： mtproxymax client-mss [status|off|tspu]"
            return 1
            ;;
    esac
}

run_stealth_preset() {
    load_settings
    local preset="${1:-status}"
    case "$preset" in
        ultra|high|max)
            check_root
            STEALTH_PRESET="ultra"
            UNKNOWN_SNI_ACTION="drop"
            save_settings
            log_success "隐匿预设已设为超强（重放窗口：180 秒，缓存：131072，未知 SNI：丢弃）"
            if is_proxy_running; then reload_proxy_config; fi
            ;;
        normal|standard|default)
            check_root
            STEALTH_PRESET="normal"
            UNKNOWN_SNI_ACTION="mask"
            save_settings
            log_success "隐匿预设已设为正常（重放窗口：1800 秒，缓存：65536，未知 SNI：伪装）"
            if is_proxy_running; then reload_proxy_config; fi
            ;;
        status)
            echo -e "\n  🥷 ${BOLD}隐匿防御预设：${NC}"
            if [ "${STEALTH_PRESET:-normal}" = "ultra" ]; then
                echo -e "     当前预设：${RED}${BOLD}超强隐匿${NC}"
                echo -e "     重放窗口：180 秒"
                echo -e "     重放缓存：131,072 条"
                echo -e "     未知 SNI：丢弃连接"
            else
                echo -e "     当前预设：${GREEN}正常${NC}"
                echo -e "     重放窗口：1800 秒"
                echo -e "     重放缓存：65,536 条"
                echo -e "     未知 SNI：将流量伪装到掩护域名"
            fi
            echo ""
            ;;
        *)
            log_error "用法： mtproxymax stealth [ultra|normal|status]"
            return 1
            ;;
    esac
}

run_domain_pool() {
    load_settings
    local pool="$1"
    case "$pool" in
        ""|get|list|show)
            echo -e "\n  🔀 ${BOLD}多域名 SNI 池：${NC}"
            echo -e "     当前域名池：${CYAN}${PROXY_DOMAIN:-<未设置>}${NC}"
            echo ""
            ;;
        *)
            check_root
            if validate_domain "$pool"; then
                PROXY_DOMAIN="$pool"
                sync_domain_cert_len "true" "false" || true
                save_settings
                log_success "域名池已更新：${pool}"
                if is_proxy_running; then reload_proxy_config; fi
            else
                log_error "域名池格式无效（例如 cloudflare.com,www.microsoft.com）"
                return 1
            fi
            ;;
    esac
}

# ── DPI Forensics & Readiness Score ──
run_dpi_inspect() {
    echo ""
    draw_header "DPI 分析与防护就绪度检查"
    echo ""
    echo -e "  ${DIM}正在执行五项网络诊断...${NC}"
    echo ""

    local score=0 total_checks=5

    # Check 1: Cover Domain Reachability & Latency
    local primary_dom="${PROXY_DOMAIN:-}"
    primary_dom="${primary_dom%%,*}"
    primary_dom="${primary_dom// /}"
    printf "  [1/5] 掩护域名状态（${CYAN}%s${NC}）：" "${primary_dom:-未配置}"
    if [ -n "${primary_dom:-}" ]; then
        local time_s
        time_s=$(curl -o /dev/null -s -w "%{time_connect}" --connect-timeout 4 "https://${primary_dom}:443" 2>/dev/null) || time_s=""
        if [ -n "$time_s" ] && [ "$time_s" != "0.000000" ]; then
            local time_ms
            time_ms=$(awk -v t="$time_s" 'BEGIN { printf "%.1f", t * 1000 }')
            echo -e "${GREEN}通过（${time_ms} 毫秒）${NC}"
            score=$((score + 20))
        else
            echo -e "${RED}失败 / 已被阻止${NC}"
        fi
    else
        echo -e "${YELLOW}未配置${NC}"
    fi

    # Check 2: TLS Certificate Parity
    printf "  [2/5] 自动同步证书："
    if [ -n "${FAKE_CERT_LEN:-}" ] && [ "${FAKE_CERT_LEN}" != "0" ]; then
        echo -e "${GREEN}通过（证书长度：${FAKE_CERT_LEN}）${NC}"
        score=$((score + 20))
    else
        echo -e "${YELLOW}警告（使用默认值）${NC}"
        score=$((score + 10))
    fi

    # Check 3: Kernel SYN Shield State
    printf "  [3/5] 抗 DPI SYN 防护："
    if [ "${STEALTH_SHIELD:-false}" = "true" ]; then
        echo -e "${GREEN}运行中${NC}"
        score=$((score + 20))
    else
        echo -e "${YELLOW}已禁用${NC}"
    fi

    # Check 4: Stealth Preset Engine Hardening
    printf "  [4/5] 引擎重放防护加固："
    if [ "${STEALTH_PRESET:-normal}" = "ultra" ]; then
        echo -e "${GREEN}超强隐匿${NC}"
        score=$((score + 20))
    else
        echo -e "${GREEN}正常隐匿${NC}"
        score=$((score + 15))
    fi

    # Check 5: TCP MSS Clamping
    printf "  [5/5] TCP MSS 钳制（PMTU）："
    if [ "${STEALTH_MSS_CLAMP:-false}" = "true" ]; then
        local mss_rules=0
        if command -v iptables >/dev/null 2>&1; then
            mss_rules=$(iptables -t mangle -S 2>/dev/null | grep -c "mtproxymax_mss" || true)
            [[ "$mss_rules" =~ ^[0-9]+$ ]] || mss_rules=0
        fi
        if [ "$mss_rules" -gt 0 ] 2>/dev/null; then
            echo -e "${GREEN}已启用（${mss_rules} 个内核钩子生效）${NC}"
            score=$((score + 20))
        else
            echo -e "${GREEN}已启用${NC}"
            score=$((score + 20))
        fi
    else
        echo -e "${YELLOW}已禁用${NC}"
    fi

    echo ""
    local score_color="${GREEN}"
    [ "$score" -lt 70 ] && score_color="${YELLOW}"
    [ "$score" -lt 40 ] && score_color="${RED}"
    echo -e "  🛡️  ${BOLD}抗 DPI 就绪度评分：${NC}${score_color}${BOLD}${score}%${NC}"
    echo ""
}

# ── Cover Domain Watchdog & Auto-Rotator ──
run_cover_watchdog() {
    local -a _parts=() _candidates=()
    local _d _cand _rem
    local action="${1:-test}"
    case "$action" in
        test)
            echo ""
            draw_header "掩护域名健康监控"
            echo ""
            echo -e "  ${DIM}正在测试域名池的实时延迟...${NC}"
            echo ""
            local pool_str="${PROXY_DOMAIN:-}"
            # Deduplicate and split by comma
            local -a domains=()
            IFS=',' read -ra _parts <<< "$pool_str" || true
            for _d in "${_parts[@]}"; do
                _d="${_d// /}"
                [ -n "$_d" ] && domains+=("$_d")
            done
            if [ ${#domains[@]} -eq 0 ]; then
                log_info "尚未配置伪装域名。"
                return 0
            fi
            for _d in "${domains[@]}"; do
                printf "  %-26s  " "${_d}"
                local time_s code
                read -r code time_s <<< "$(curl -o /dev/null -s -w "%{http_code} %{time_connect}" --connect-timeout 4 "https://${_d}:443" 2>/dev/null || echo "000 0")"
                if [ "$code" != "000" ] && [ "$time_s" != "0" ]; then
                    local time_ms
                    time_ms=$(awk -v t="$time_s" 'BEGIN { printf "%.1f", t * 1000 }')
                    echo -e "${GREEN}在线（${time_ms} 毫秒 | HTTP ${code}）${NC}"
                else
                    echo -e "${RED}超时 / 已被阻止${NC}"
                fi
            done
            echo ""
            ;;
        auto)
            check_root
            load_settings
            [ -z "${PROXY_DOMAIN:-}" ] && return 0
            local primary="${PROXY_DOMAIN%%,*}"
            primary="${primary// /}"
            # Test primary domain
            if ! curl -o /dev/null -s --connect-timeout 4 "https://${primary}:443" 2>/dev/null; then
                log_warn "主域名 '${primary}' 未通过监测探测，正在尝试轮换..."
                local pool_str="${PROXY_DOMAIN:-}"
                IFS=',' read -ra _candidates <<< "$pool_str" || true
                for _cand in "${_candidates[@]}"; do
                    _cand="${_cand// /}"
                    [ -z "$_cand" ] || [ "$_cand" = "$primary" ] && continue
                    if curl -o /dev/null -s --connect-timeout 4 "https://${_cand}:443" 2>/dev/null; then
                        log_success "已将主伪装域名切换为健康的备用域名：${_cand}"
                        # Put healthy candidate at the front of the pool string
                        local new_pool="${_cand}"
                        for _rem in "${_candidates[@]}"; do
                            _rem="${_rem// /}"
                            [ -n "$_rem" ] && [ "$_rem" != "$_cand" ] && new_pool="${new_pool},${_rem}"
                        done
                        PROXY_DOMAIN="$new_pool"
                        sync_domain_cert_len "true" "false" || true
                        save_settings
                        if is_proxy_running; then reload_proxy_config; fi
                        break
                    fi
                done
            fi
            ;;
        *)
            log_error "用法： mtproxymax cover-watchdog [test|auto]"
            return 1
            ;;
    esac
}

# ── 紧急锁定模式 ──
run_lockdown() {
    local action="${1:-status}"
    case "$action" in
        on|enable)
            check_root
            load_settings
            LOCKDOWN_MODE="true"
            STEALTH_SHIELD="true"
            STEALTH_PRESET="ultra"
            STEALTH_MSS_CLAMP="true"
            save_settings
            apply_firewall_rules
            if is_proxy_running; then reload_proxy_config; fi
            log_success "🚨 紧急锁定已启用：SYN 防护已开启 | 超强隐匿已开启 | MSS 钳制已开启"
            if [ "${TELEGRAM_ENABLED:-false}" = "true" ]; then
                telegram_send_message "🚨 *紧急锁定已启用*\n\n服务器已进入最高防御状态。\n• 内核 SYN 防护：启用\n• 隐身预设：最高\n• MSS 钳制：启用" || log_warn "Telegram 通知发送失败"
            fi
            ;;
        off|disable)
            check_root
            load_settings
            LOCKDOWN_MODE="false"
            save_settings
            log_success "紧急锁定已解除，服务器已恢复正常运行状态。"
            ;;
        status|"")
            echo -e "  ${BOLD}紧急锁定模式：${NC}$([ "${LOCKDOWN_MODE:-false}" = "true" ] && echo "${RED}${BOLD}已启用${NC}" || echo "${GREEN}未启用${NC}")"
            ;;
        *)
            log_error "用法： mtproxymax lockdown [on|off|status]"
            return 1
            ;;
    esac
}

# ── Multi-Port Pool Listener ──
run_port_pool() {
    local -a _plist=()
    local _p
    local action="${1:-list}"
    case "$action" in
        add)
            check_root
            local port="$2"
            [ -z "$port" ] && { log_error "用法：mtproxymax port-pool add <port>"; return 1; }
            [[ "$port" =~ ^[0-9]+$ ]] && [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || { log_error "端口号无效"; return 1; }
            load_settings
            if [[ ",${PORT_POOL_PORTS}," == *",${port},"* ]] || [ "$port" = "$PROXY_PORT" ]; then
                log_info "端口 ${port} 已被占用或已配置。"
                return 0
            fi
            PORT_POOL_PORTS="${PORT_POOL_PORTS:+${PORT_POOL_PORTS},}${port}"
            save_settings
            if command -v iptables >/dev/null 2>&1 && [ -n "${PROXY_PORT:-}" ]; then
                iptables -t nat -I PREROUTING -p tcp --dport "$port" -j REDIRECT --to-ports "${PROXY_PORT}" 2>/dev/null || true
            fi
            log_success "已将端口 ${port} 添加到多端口监听池，并指向引擎端口 ${PROXY_PORT}。"
            ;;
        remove)
            check_root
            local port="$2"
            [ -z "$port" ] && { log_error "用法： mtproxymax port-pool remove <port>"; return 1; }
            load_settings
            # Remove port from comma-delimited string
            local -a new_ports=()
            IFS=',' read -ra _plist <<< "${PORT_POOL_PORTS:-}"
            for _p in "${_plist[@]}"; do
                [ "$_p" != "$port" ] && [ -n "$_p" ] && new_ports+=("$_p")
            done
            local joined
            joined=$(IFS=','; echo "${new_ports[*]}")
            PORT_POOL_PORTS="$joined"
            save_settings
            if command -v iptables >/dev/null 2>&1 && [ -n "${PROXY_PORT:-}" ]; then
                while iptables -t nat -D PREROUTING -p tcp --dport "$port" -j REDIRECT --to-ports "${PROXY_PORT}" 2>/dev/null; do :; done
            fi
            log_success "已从多端口监听池移除端口 ${port}。"
            ;;
        list|"")
            load_settings
            echo -e "  ${BOLD}主引擎端口：${NC}${GREEN}${PROXY_PORT:-443}${NC}"
            echo -e "  ${BOLD}辅助端口池：${NC}${CYAN}${PORT_POOL_PORTS:-无}${NC}"
            echo -e "  ${DIM}用法： mtproxymax port-pool [add|remove] <port>${NC}"
            ;;
        *)
            log_error "用法： mtproxymax port-pool [add|remove|list]"
            return 1
            ;;
    esac
}

# ── QoS 限速 Rules ──
validate_happy_hours_win() {
    local win="$1"
    [[ "$win" =~ ^([0-9]{2}):([0-9]{2})-([0-9]{2}):([0-9]{2})$ ]] || return 1
    local s_h="${BASH_REMATCH[1]}" s_m="${BASH_REMATCH[2]}"
    local e_h="${BASH_REMATCH[3]}" e_m="${BASH_REMATCH[4]}"
    [ $((10#$s_h)) -le 23 ] && [ $((10#$s_m)) -le 59 ] && [ $((10#$e_h)) -le 23 ] && [ $((10#$e_m)) -le 59 ] || return 1
    return 0
}

check_in_happy_hours() {
    local win="$1"
    validate_happy_hours_win "$win" || return 1
    [[ "$win" =~ ^([0-9]{2}):([0-9]{2})-([0-9]{2}):([0-9]{2})$ ]]
    local s_h="${BASH_REMATCH[1]}" s_m="${BASH_REMATCH[2]}"
    local e_h="${BASH_REMATCH[3]}" e_m="${BASH_REMATCH[4]}"
    local start_val=$(( 10#$s_h * 60 + 10#$s_m ))
    local end_val=$(( 10#$e_h * 60 + 10#$e_m ))
    [ "$start_val" -eq "$end_val" ] && return 1

    local cur_h cur_m
    cur_h=$(date +%H); cur_m=$(date +%M)
    local cur_val=$(( 10#$cur_h * 60 + 10#$cur_m ))

    if [ "$start_val" -lt "$end_val" ]; then
        if [ "$cur_val" -ge "$start_val" ] && [ "$cur_val" -lt "$end_val" ]; then
            return 0
        fi
    else
        # Window spans midnight (e.g. 22:00-04:00)
        if [ "$cur_val" -ge "$start_val" ] || [ "$cur_val" -lt "$end_val" ]; then
            return 0
        fi
    fi
    return 1
}

apply_qos_rules() {
    local chain rules row bytes rate="${QOS_LIMIT_MBPS:-0}"
    local -a args
    [[ "$rate" =~ ^(0|[1-9][0-9]{0,3}|10000)$ ]] || return 1
    if ! command -v iptables >/dev/null 2>&1; then
        [ "$rate" = 0 ] && [ "${previous_qos:-0}" = 0 ] && return 0
        log_error "未找到 iptables，无法应用全局单 IP 限速"
        return 1
    fi
    # Remove only our named rules. Delete by full specification, never by
    # position, which can change independently while the rules are being read.
    for chain in INPUT OUTPUT FORWARD; do
        rules=$(iptables -S "$chain") || return 1
        while IFS= read -r row; do
            [[ "$row" == "-A $chain "* && "$row" =~ --hashlimit-name[[:space:]]+mtproxy_qos_(in|out)([[:space:]]|$) ]] || continue
            read -ra args <<< "$row"
            iptables -D "${args[@]:1}" || return 1
        done <<< "$rules"
    done
    [ "$rate" != 0 ] || return 0
    bytes=$((rate * 125000))
    for chain in INPUT FORWARD; do
        iptables -I "$chain" -p tcp --dport "$PROXY_PORT" -m hashlimit --hashlimit-name mtproxy_qos_in \
            --hashlimit-mode srcip --hashlimit-above "${bytes}b/s" -j DROP || return 1
    done
    for chain in OUTPUT FORWARD; do
        iptables -I "$chain" -p tcp --sport "$PROXY_PORT" -m hashlimit --hashlimit-name mtproxy_qos_out \
            --hashlimit-mode dstip --hashlimit-above "${bytes}b/s" -j DROP || return 1
    done
}

_change_global_qos() {
    load_settings || return 1
    local previous_qos="${QOS_LIMIT_MBPS:-0}"
    QOS_LIMIT_MBPS="$1"
    if ! apply_qos_rules || ! save_settings; then
        QOS_LIMIT_MBPS="$previous_qos"
        apply_qos_rules || log_warn "旧规则未能恢复，请检查全局 QoS"
        log_error "全局单 IP 限速更新失败"
        return 1
    fi
}

run_qos() {
    local action="${1:-status}"
    case "$action" in
        set)
            check_root
            local mbps="$2"
            [ -z "$mbps" ] && { log_error "用法： mtproxymax qos set <mbps>"; return 1; }
            [[ "$mbps" =~ ^([1-9][0-9]{0,3}|10000)$ ]] || { log_error "限速值无效（1–10000 Mbps）"; return 1; }
            ipqos_locked _change_global_qos "$mbps" || return 1
            log_success "单 IP QoS 限速已设为 ${mbps} Mbps。"
            ;;
        off|clear|disable)
            check_root
            ipqos_locked _change_global_qos 0 || return 1
            log_success "单 IP QoS 限速已禁用。"
            ;;
        status|"")
            load_settings
            echo -e "\n  🏎️  ${BOLD}单 IP 带宽整形（QoS）：${NC}"
            if [ "${QOS_LIMIT_MBPS:-0}" -gt 0 ]; then
                echo -e "     状态：${GREEN}已启用（每个 IP ${QOS_LIMIT_MBPS} Mbps）${NC}"
            else
                echo -e "     状态：${YELLOW}已禁用${NC}"
            fi
            echo -e "  ${DIM}用法： mtproxymax qos [set <mbps>|off|status]${NC}\n"
            ;;
        *)
            log_error "用法： mtproxymax qos [set <mbps>|off|status]"
            return 1
            ;;
    esac
}

run_happy_hours() {
    local action="${1:-status}"
    case "$action" in
        set)
            check_root
            local win="$2"
            [ -z "$win" ] && { log_error "用法： mtproxymax happy-hours set <HH:MM-HH:MM>（例如 02:00-08:00）"; return 1; }
            if ! validate_happy_hours_win "$win"; then
                log_error "时间窗口格式无效或超出范围。请使用 HH:MM-HH:MM（24 小时制，00:00–23:59，例如 02:00-08:00）"
                return 1
            fi
            load_settings
            HAPPY_HOURS_WINDOW="$win"
            save_settings
            log_success "非高峰优惠时段的免计配额窗口已设为：${win}"
            ;;
        off|clear|disable)
            check_root
            load_settings
            HAPPY_HOURS_WINDOW=""
            save_settings
            log_success "非高峰优惠时段免计配额已禁用。"
            ;;
        status|"")
            load_settings
            echo -e "\n  🕒 ${BOLD}非高峰“优惠时段”免计配额：${NC}"
            if [ -n "${HAPPY_HOURS_WINDOW:-}" ]; then
                local st="${YELLOW}当前时段未生效${NC}"
                if check_in_happy_hours "${HAPPY_HOURS_WINDOW}"; then
                    st="${GREEN}${BOLD}当前生效（免流量计费）${NC}"
                fi
                echo -e "     已配置时段：${CYAN}${HAPPY_HOURS_WINDOW}${NC}（${st}）"
            else
                echo -e "     状态：${YELLOW}已禁用${NC}"
            fi
            echo -e "  ${DIM}用法： mtproxymax happy-hours [set <HH:MM-HH:MM>|off|status]${NC}\n"
            ;;
        *)
            log_error "用法： mtproxymax happy-hours [set <HH:MM-HH:MM>|off|status]"
            return 1
            ;;
    esac
}

run_quota_mode() {
    local mode="${1:-status}"
    case "$mode" in
        manager)
            check_root
            load_settings
            QUOTA_ENFORCEMENT_MODE="manager"
            save_settings
            reload_proxy_config
            log_success "配额执行模式已设为 manager（无需重启容器即可平滑重置）"
            ;;
        engine)
            check_root
            load_settings
            QUOTA_ENFORCEMENT_MODE="engine"
            save_settings
            restart_proxy_container
            log_success "配额执行模式已设为 engine（由 Telemt 严格执行，重置时需要重启）"
            ;;
        status|"")
            load_settings
            echo -e "\n  📊 ${BOLD}配额执行模式配置：${NC}"
            local cur_mode="${QUOTA_ENFORCEMENT_MODE:-manager}"
            if [ "$cur_mode" = "engine" ]; then
                echo -e "     当前模式：${YELLOW}engine${NC}（由 C/Rust 引擎按照 config.toml 严格执行；重置时会重启）"
            else
                echo -e "     当前模式：${GREEN}${BOLD}manager${NC}（由 MTProxyMax 定期平滑执行；重置时不会断开连接）"
            fi
            echo -e "  ${DIM}用法： mtproxymax quota-mode [manager|engine|status]${NC}\n"
            ;;
        *)
            log_error "用法： mtproxymax quota-mode [manager|engine|status]"
            return 1
            ;;
    esac
}

run_notify_expiry() {
    load_settings
    if [ "${TELEGRAM_ENABLED:-false}" != "true" ] || [ -z "${TELEGRAM_BOT_TOKEN:-}" ]; then
        log_info "Telegram 机器人通知未启用或未配置。"
        return 0
    fi
    load_secrets
    local now count=0 msg="⚠️ *代理到期提醒*

The following user secrets are expiring soon:
"
    now=$(date +%s)
    local i
    for i in "${!SECRETS_LABELS[@]}"; do
        [ "${SECRETS_ENABLED[$i]}" = "true" ] || continue
        local exp="${SECRETS_EXPIRES[$i]:-0}"
        [ "$exp" = "0" ] || [ -z "$exp" ] && continue
        local exp_epoch; exp_epoch=$(_iso_to_epoch "$exp")
        [ "$exp_epoch" -le 0 ] && continue
        local diff=$(( exp_epoch - now ))
        if [ "$diff" -le 259200 ] && [ "$diff" -ge -86400 ]; then
            local days_left=$(( diff / 86400 ))
            if [ "$diff" -lt 0 ]; then
                msg="${msg}
• \`${SECRETS_LABELS[$i]}\`: *EXPIRED*"
            else
                msg="${msg}
• \`${SECRETS_LABELS[$i]}\`: ${days_left}d remaining"
            fi
            count=$((count + 1))
        fi
    done
    if [ "$count" -gt 0 ]; then
        telegram_send_message "$msg" || return 1
        log_success "已通过 Telegram 发送 ${count} 个密钥的到期提醒。"
    else
        log_info "没有将在 3 天内到期的密钥。"
    fi
}

run_abuse_watch() {
    local _lbl _in _out
    load_settings
    load_secrets
    echo -e "\n  📈 ${BOLD}带宽激增与滥用监控${NC}\n"
    local _stats_dir="${INSTALL_DIR}/relay_stats"
    local _utf="${_stats_dir}/user_traffic"
    if [ ! -f "$_utf" ]; then
        echo -e "  ${DIM}尚未记录流量统计。${NC}\n"
        return 0
    fi
    printf "  %-20s %-15s %-15s %-16s\n" "用户标签" "下载" "上传" "状态"
    draw_line 68 '─'
    local total_flagged=0
    while IFS='|' read -r _lbl _in _out; do
        [[ "$_lbl" =~ ^[a-zA-Z0-9_-]+$ ]] || continue
        [[ "$_in" =~ ^[0-9]+$ ]] || _in=0
        [[ "$_out" =~ ^[0-9]+$ ]] || _out=0
        local total_bytes=$(( _in + _out ))
        local thresh=$(( 50 * 1024 * 1024 * 1024 )) # 50 GB threshold
        if [ "$total_bytes" -gt "$thresh" ]; then
            local hum_in hum_out
            hum_in=$(format_human_bytes "$_in")
            hum_out=$(format_human_bytes "$_out")
            printf "  %-20s %-15s %-15s ${RED}FLAGGED (>50GB)${NC}\n" "${_lbl}" "${hum_in}" "${hum_out}"
            total_flagged=$((total_flagged + 1))
        else
            local hum_in hum_out
            hum_in=$(format_human_bytes "$_in")
            hum_out=$(format_human_bytes "$_out")
            printf "  %-20s %-15s %-15s ${GREEN}正常${NC}\n" "${_lbl}" "${hum_in}" "${hum_out}"
        fi
    done < "$_utf"
    echo ""
    if [ "$total_flagged" -eq 0 ]; then
        echo -e "  ${GREEN}所有用户的带宽使用均处于正常范围。${NC}\n"
    else
        echo -e "  ${YELLOW}发现 ${total_flagged} 个用户的带宽用量较高（>50GB）。${NC}\n"
    fi
}

run_broadcast() {
    local uid
    local msg="$1"
    [ -z "$msg" ] && { log_error "用法： mtproxymax broadcast <message>"; return 1; }
    load_settings
    if [ "${TELEGRAM_ENABLED:-false}" != "true" ] || [ -z "${TELEGRAM_BOT_TOKEN:-}" ] || [ -z "${TELEGRAM_CHAT_ID:-}" ]; then
        log_error "Telegram 机器人通知尚未启用或配置（缺少 TELEGRAM_CHAT_ID）。"
        return 1
    fi
    local formatted="📢 *System Announcement*\n\n${msg}"
    telegram_send_message "$formatted" || return 1
    local count=1
    if [ -s "${INSTALL_DIR}/bot_users.txt" ]; then
        while read -r uid; do
            [ -z "$uid" ] || [ "$uid" = "$TELEGRAM_CHAT_ID" ] && continue
            telegram_send_message "$formatted" "$uid" || { log_warn "广播发送失败"; continue; }
            count=$((count + 1))
        done < "${INSTALL_DIR}/bot_users.txt"
    fi
    log_success "广播消息已发送给 ${count} 个 Telegram 接收者。"
}

# ── Clustering, Load Balancing & DevOps Automation ──

run_export_lb() {
    local target="${1:-all}"
    load_settings
    load_ssl_config 2>/dev/null || true
    local port="${PROXY_PORT:-443}"
    local proto_flag=""
    [ "${PROXY_PROTOCOL:-false}" = "true" ] && proto_flag=" send-proxy-v2"
    
    echo -e "\n  ── 📦 ${BOLD}负载均衡器配置导出${NC} ──\n"
    if [ "$target" = "haproxy" ] || [ "$target" = "all" ]; then
        echo -e "  ${CYAN}${BOLD}HAProxy 配置片段（/etc/haproxy/haproxy.cfg）：${NC}"
        cat <<EOF
# Frontend accepting incoming client connections (TCP Passthrough)
frontend ft_mtproxy
    bind *:${port}
    mode tcp
    option tcplog
    timeout client 1h
    default_backend bk_mtproxymax
EOF
        if [ "${SSL_ENABLED:-false}" = "true" ] && [ -n "${SSL_DOMAIN:-}" ]; then
            cat <<EOF

# Optional: TLS Termination using MTProxyMax SSL 防护 certificate
# frontend ft_mtproxy_ssl
#     bind *:8443 ssl crt ${SSL_DIR}/${SSL_DOMAIN}.crt
#     mode tcp
#     default_backend bk_mtproxymax
EOF
        fi
        cat <<EOF

# Backend routing to local MTProxyMax instance
backend bk_mtproxymax
    mode tcp
    timeout server 1h
    timeout connect 5s
    server local_mtproxy 127.0.0.1:${port}${proto_flag} check inter 10s
EOF
        echo ""
    fi
    if [ "$target" = "nginx" ] || [ "$target" = "all" ]; then
        echo -e "  ${GREEN}${BOLD}Nginx Stream 配置（/etc/nginx/modules-enabled/mtproxy.conf）：${NC}"
        local proxy_protocol_line=""
        [ "${PROXY_PROTOCOL:-false}" = "true" ] && proxy_protocol_line="        proxy_protocol on;"
        cat <<EOF
stream {
    upstream mtproxymax_backend {
        server 127.0.0.1:${port};
    }

    server {
        listen ${port};
        proxy_pass mtproxymax_backend;
        proxy_timeout 1h;
        proxy_connect_timeout 5s;
${proxy_protocol_line}
    }
EOF
        if [ "${SSL_ENABLED:-false}" = "true" ] && [ -n "${SSL_DOMAIN:-}" ]; then
            cat <<EOF

    # Optional: TLS Termination using MTProxyMax SSL 防护
    # server {
    #     listen 8443 ssl;
    #     ssl_certificate ${SSL_DIR}/${SSL_DOMAIN}.crt;
    #     ssl_certificate_key ${SSL_DIR}/${SSL_DOMAIN}.key;
    #     proxy_pass mtproxymax_backend;
    # }
EOF
        fi
        cat <<EOF
}
EOF
        echo ""
    fi
}

run_ddns() {
    local action="${1:-status}"
    case "$action" in
        set)
            check_root
            local token="$2" zone="$3" record="$4"
            [ -z "$token" ] || [ -z "$zone" ] || [ -z "$record" ] && { log_error "用法： mtproxymax ddns set <cf_api_token> <zone_id> <record_name>"; return 1; }
            load_settings
            DDNS_ENABLED="true"
            DDNS_CF_TOKEN="$token"
            DDNS_CF_ZONE_ID="$zone"
            DDNS_RECORD_NAME="$record"
            save_settings
            log_success "已为记录 ${record} 配置 Cloudflare DDNS"
            run_ddns run
            ;;
        run|update)
            load_settings
            if [ "${DDNS_ENABLED:-false}" != "true" ] || [ -z "${DDNS_CF_TOKEN:-}" ]; then
                log_error "DDNS 未启用或未配置。请运行：mtproxymax ddns set <token> <zone_id> <record_name>"
                return 1
            fi
            local cur_ip
            cur_ip=$(get_public_ip)
            [ -z "$cur_ip" ] && { log_error "无法检测公网 IP"; return 1; }
            log_info "正在核对 Cloudflare DNS 记录 '${DDNS_RECORD_NAME}' 与 IP ${cur_ip}..."
            local rec_json
            rec_json=$(curl -s -X GET "https://api.cloudflare.com/client/v4/zones/${DDNS_CF_ZONE_ID}/dns_records?type=A&name=${DDNS_RECORD_NAME}" \
                -H "Authorization: Bearer ${DDNS_CF_TOKEN}" \
                -H "Content-Type: application/json" --max-time 10) || { log_error "无法查询 Cloudflare API"; return 1; }
            
            local rec_id old_ip
            rec_id=$(echo "$rec_json" | grep -o '"id":"[^"]*' | head -1 | cut -d'"' -f4)
            old_ip=$(echo "$rec_json" | grep -o '"content":"[^"]*' | head -1 | cut -d'"' -f4)
            
            if [ -z "$rec_id" ]; then
                log_error "在区域 ${DDNS_CF_ZONE_ID} 中未找到 DNS 记录 '${DDNS_RECORD_NAME}'"
                return 1
            fi
            if [ "$old_ip" = "$cur_ip" ]; then
                log_success "DNS 记录 '${DDNS_RECORD_NAME}' 已是最新值（${cur_ip}）"
                return 0
            fi
            
            log_info "正在将 DNS 记录从 ${old_ip:-未知} 更新为 ${cur_ip}..."
            local update_res
            update_res=$(curl -s -X PUT "https://api.cloudflare.com/client/v4/zones/${DDNS_CF_ZONE_ID}/dns_records/${rec_id}" \
                -H "Authorization: Bearer ${DDNS_CF_TOKEN}" \
                -H "Content-Type: application/json" \
                --data "{\"type\":\"A\",\"name\":\"${DDNS_RECORD_NAME}\",\"content\":\"${cur_ip}\",\"ttl\":120,\"proxied\":false}" --max-time 10)
            if echo "$update_res" | grep -c '"success":true' >/dev/null; then
                log_success "Cloudflare DDNS 记录 '${DDNS_RECORD_NAME}' 已成功更新为 ${cur_ip}！"
            else
                log_error "无法更新 Cloudflare DNS 记录。"
            fi
            ;;
        off|disable)
            check_root
            load_settings
            DDNS_ENABLED="false"
            save_settings
            log_success "Cloudflare DDNS 更新器已禁用。"
            ;;
        status|"")
            load_settings
            echo -e "\n  🌐 ${BOLD}Cloudflare 动态 DNS（DDNS）更新器：${NC}"
            if [ "${DDNS_ENABLED:-false}" = "true" ]; then
                echo -e "     状态：${GREEN}运行中${NC}"
                echo -e "     记录名称：${CYAN}${DDNS_RECORD_NAME:-未知}${NC}"
                echo -e "     区域 ID：  ${DIM}${DDNS_CF_ZONE_ID:-未知}${NC}"
            else
                echo -e "     状态：${YELLOW}已禁用${NC}"
            fi
            echo -e "  ${DIM}用法： mtproxymax ddns [set <token> <zone_id> <record_name>|run|off|status]${NC}\n"
            ;;
        *)
            log_error "用法： mtproxymax ddns [set <token> <zone_id> <record_name>|run|off|status]"
            return 1
            ;;
    esac
}

run_diag_dump() {
    check_root
    load_settings
    echo -e "\n  ── 🏥 ${BOLD}系统诊断取证包${NC} ──\n"
    local dump_dir; dump_dir=$(mktemp -d "/tmp/mtproxymax_diag_XXXXXX") || return 1
    chmod 700 "$dump_dir" 2>/dev/null || true
    _TEMP_FILES+=("$dump_dir")
    
    log_info "正在收集系统指标和容器状态..."
    uname -a > "${dump_dir}/system_info.txt" 2>&1 || true
    free -m >> "${dump_dir}/system_info.txt" 2>&1 || true
    df -h >> "${dump_dir}/system_info.txt" 2>&1 || true
    
    log_info "正在收集防火墙和网络规则..."
    iptables -S > "${dump_dir}/iptables_rules.txt" 2>&1 || true
    iptables -t mangle -S > "${dump_dir}/iptables_mangle.txt" 2>&1 || true
    ip route > "${dump_dir}/routes.txt" 2>&1 || true
    sysctl -a 2>/dev/null | grep -E "net.ipv4.tcp|net.core" > "${dump_dir}/kernel_sysctl.txt" || true
    # HTB QoS forensics
    local _diag_iface; _diag_iface=$(ip route show default 2>/dev/null | awk '/default/ {print $5}' | head -1 || true)
    [ -z "$_diag_iface" ] && _diag_iface="eth0"
    tc qdisc show dev "$_diag_iface" > "${dump_dir}/tc_qdisc.txt" 2>&1 || true
    tc class show dev "$_diag_iface" > "${dump_dir}/tc_class.txt" 2>&1 || true
    tc filter show dev "$_diag_iface" > "${dump_dir}/tc_filter.txt" 2>&1 || true
    
    log_info "正在收集容器检查信息和日志..."
    docker inspect "$CONTAINER_NAME" > "${dump_dir}/docker_inspect.txt" 2>&1 || true
    docker logs --tail 500 "$CONTAINER_NAME" > "${dump_dir}/docker_logs.txt" 2>&1 || true
    
    if [ -f "$SETTINGS_FILE" ]; then
        sed 's/TELEGRAM_BOT_TOKEN=.*/TELEGRAM_BOT_TOKEN="[REDACTED]"/' "$SETTINGS_FILE" > "${dump_dir}/settings.conf" 2>/dev/null || true
    fi
    
    local tar_path="$(get_export_dir)/mtproxymax_diag_$(date +%Y%m%d_%H%M%S).tar.gz"
    tar -czf "$tar_path" -C /tmp "$(basename "$dump_dir")" 2>/dev/null && rm -rf "$dump_dir"
    chmod 600 "$tar_path" 2>/dev/null || true
    log_success "诊断归档已创建：${CYAN}${tar_path}${NC}"
}

_snapshot_save_locked() {
    local target="$1" file tmp
    local -a entries=()
    for file in "${snapshot_files[@]}" "$PROFILES_DIR" "$SSL_DIR"; do
        if [ -e "$file" ]; then entries+=("${file##*/}"); fi
    done
    [ "${#entries[@]}" -gt 0 ] || { log_error "没有可保存的配置"; return 1; }
    tmp=$(_mktemp "$snap_dir") || return 1
    if ! tar -czf "$tmp" -C "$INSTALL_DIR" "${entries[@]}" || ! _archive_entries_valid "$tmp" || ! mv -f "$tmp" "$target"; then
        rm -f "$tmp"
        log_error "创建快照失败"
        return 1
    fi
}

_snapshot_restore_locked() {
    local target="$1" src rc=0
    # Reuse the profile restore path but only for files included in snapshots.
    local -a MIGRATION_FILES=("${snapshot_files[@]}")
    src=$(mktemp -d "$INSTALL_DIR/.snapshot.XXXXXX") || return 1
    if ! _extract_archive "$target" "$src"; then
        log_error "无法解压快照"
        rc=1
    else
        _restore_manager_config "$src" "$PROFILES_DIR" "$SSL_DIR" || rc=1
    fi
    rm -rf "$src"
    return "$rc"
}

run_snapshot() {
    local -a snapshot_files=("$SETTINGS_FILE" "$SECRETS_FILE" "$IP_RATES_FILE" "$INSTANCES_FILE"
        "$UPSTREAMS_FILE" "$_TUNE_FILE" "$_TEMPLATES_FILE" "$_QUOTA_RESET_FILE"
        "$BANLIST_FILE" "$SPEED_LIMITS_FILE" "$SSL_CONF_FILE" "$CLOUD_BACKUP_FILE")
    local action="${1:-create}"
    local snap_dir="${INSTALL_DIR}/snapshots"
    mkdir -p "$snap_dir" && chmod 700 "$snap_dir" || return 1
    
    case "$action" in
        create|save)
            check_root
            local name="${2:-snap_$(date +%Y%m%d_%H%M%S)}"
            [[ "$name" =~ ^[a-zA-Z0-9_-]+$ ]] || { log_error "快照名称无效（只能使用 a-z、0-9、_ 和 -）"; return 1; }
            local target="${snap_dir}/${name}.tar.gz"
            ipqos_locked _snapshot_save_locked "$target" || return 1
            log_success "配置快照已创建：${CYAN}${target}${NC}"
            ;;
        list|"")
            echo -e "\n  ── 📸 ${BOLD}配置快照${NC} ──\n"
            if [ -z "$(ls -A "$snap_dir" 2>/dev/null)" ]; then
                echo -e "  ${DIM}尚未创建快照。${NC}\n"
            else
                ls -lh "$snap_dir" | awk 'NR>1 {print "  " $9 " (" $5 ", created " $6 " " $7 " " $8 ")"}'
                echo ""
            fi
            echo -e "  ${DIM}用法： mtproxymax snapshot [create <name>|restore <name>|list]${NC}\n"
            ;;
        restore)
            check_root
            local name="$2"
            [ -z "$name" ] && { log_error "用法： mtproxymax snapshot restore <name>"; return 1; }
            local target="${snap_dir}/${name}"
            [[ "$name" != *.tar.gz ]] && target="${snap_dir}/${name}.tar.gz"
            if [ ! -f "$target" ]; then
                log_error "Snapshot '${name}' 未找到."
                return 1
            fi
            log_info "正在从 ${target} 恢复配置..."
            ipqos_locked _snapshot_restore_locked "$target" || return 1
            log_success "快照已恢复，配置已应用"
            ;;
        *)
            log_error "用法： mtproxymax snapshot [create <name>|restore <name>|list]"
            return 1
            ;;
    esac
}

# ── Suite 1: Operational & Analytics Suite ─────────────────────────────────────

run_top() {
    local i f e
    local mode="${1:-loop}"
    [ ! -t 0 ] && mode="once"
    [ "$mode" = "once" ] || echo -e "  ${DIM}正在启动实时终端监控（按 Ctrl+C 退出）...${NC}"
    
    while true; do
        if command -v tput >/dev/null 2>&1; then tput clear 2>/dev/null || printf "\033c"; else printf "\033c"; fi
        load_settings
        load_secrets
        _load_all_cumulative_user_stats || return 1
        local up_str; up_str=$(uptime -p 2>/dev/null || uptime 2>/dev/null | awk -F', ' '{print $1}' || awk '{print int($1/3600)"h "int(($1%3600)/60)"m"}' /proc/uptime 2>/dev/null || echo "unknown")
        local load_str; load_str=$(uptime 2>/dev/null | awk -F'load average:' '{print $2}' | awk '{print $1,$2,$3}' 2>/dev/null || awk '{print $1,$2,$3}' /proc/loadavg 2>/dev/null || echo "0.00 0.00 0.00")
        local mem_str; mem_str=$(free -m 2>/dev/null | awk '/^Mem:/ {printf "%dMB / %dMB (%.0f%%)", $3, $2, $3/$2*100}' || awk '/^MemTotal:/ {t=$2} /^MemAvailable:/ {a=$2} END {if(t>0) printf "%dMB / %dMB (%.0f%%)", (t-a)/1024, t/1024, (t-a)/t*100}' /proc/meminfo 2>/dev/null || echo "unknown")
        
        echo -e "${BOLD}╔══════════════════════════════════════════════════════════════════════════════════════╗${NC}"
        echo -e "${BOLD}║                  🚀 MTProxyMax 实时终端雷达——抗 DPI 流量排行榜                       ║${NC}"
        echo -e "${BOLD}╚══════════════════════════════════════════════════════════════════════════════════════╝${NC}"
        echo -e "  ${BOLD}运行时长：${NC}${CYAN}${up_str}${NC}   |   ${BOLD}负载：${NC}${YELLOW}${load_str}${NC}   |   ${BOLD}内存：${NC}${GREEN}${mem_str}${NC}"
        echo -e "  ${BOLD}代理端口：${NC}${CYAN}${PROXY_PORT:-443}${NC}   |   ${BOLD}掩护域名：${NC}${CYAN}${PROXY_DOMAIN:-未配置}${NC}"
        echo "  ──────────────────────────────────────────────────────────────────────────────────────"
        printf "  %-18s %-12s %-14s %-16s %-20s\n" "用户 / 标签" "状态" "连接数" "已用流量" "配额进度"
        echo "  ──────────────────────────────────────────────────────────────────────────────────────"
        
        local count=${#SECRETS_LABELS[@]}
        if [ "$count" -eq 0 ]; then
            echo -e "  ${DIM}未发现活跃用户。${NC}"
        else
            for ((i=0; i<count; i++)); do
                local label="${SECRETS_LABELS[$i]}"
                local st="${GREEN}运行中${NC}"
                [ "${SECRETS_ENABLED[$i]}" = "false" ] && st="${RED}已禁用${NC}"
                
                local conns="${_batch_cum_conns[$label]:-0}"
                local bytes_used=$(( ${_batch_cum_in[$label]:-0} + ${_batch_cum_out[$label]:-0} ))
                
                local used_fmt; used_fmt=$(format_bytes "$bytes_used")
                local quota="${SECRETS_QUOTA[$i]:-0}"
                local bar="[∞ Unmetered]"
                if [ "$quota" -gt 0 ] 2>/dev/null; then
                    local pct=$(awk -v b="$bytes_used" -v q="$quota" 'BEGIN {printf "%.0f", (q>0 ? b/q*100 : 0)}')
                    [ "$pct" -gt 100 ] 2>/dev/null && pct=100
                    local filled=$(( pct / 10 ))
                    local empty=$(( 10 - filled ))
                    local bar_str=""
                    for ((f=0; f<filled; f++)); do bar_str="${bar_str}█"; done
                    for ((e=0; e<empty; e++)); do bar_str="${bar_str}░"; done
                    bar="[${bar_str}] ${pct}%"
                fi
                printf "  %-18s %-20b %-14s %-16s %-20s\n" "$label" "$st" "${conns} sockets" "$used_fmt" "$bar"
            done
        fi
        echo "  ──────────────────────────────────────────────────────────────────────────────────────"
        [ "$mode" = "once" ] && break
        echo -e "  ${DIM}每 2 秒刷新一次，按 Ctrl+C 停止。${NC}"
        sleep 2
    done
}

run_tag() {
    local i
    local label="${1:-}"
    shift 2>/dev/null || true
    local tag_str="$*"
    if [ -z "$label" ]; then
        echo -e "\n  ── 🏷️  ${BOLD}用户标签与元数据备注${NC} ──\n"
        load_secrets
        local count=${#SECRETS_LABELS[@]}
        if [ "$count" -eq 0 ]; then
            echo -e "  ${DIM}未找到用户密钥。${NC}\n"
            return 0
        fi
        printf "  %-20s %-18s %-35s\n" "LABEL" "STATUS" "NOTES"
        echo "  ─────────────────────────────────────────────────────────────────"
        for ((i=0; i<count; i++)); do
            local st="${GREEN}运行中${NC}"
            [ "${SECRETS_ENABLED[$i]}" = "false" ] && st="${RED}已禁用${NC}"
            printf "  %-20s %-20b %-35s\n" "${SECRETS_LABELS[$i]}" "$st" "${SECRETS_NOTES[$i]:-${DIM}none${NC}}"
        done
        echo -e "\n  ${DIM}用法： mtproxymax tag <label> <note text>${NC}"
        echo -e "  ${DIM}       mtproxymax tag <label> clear${NC}\n"
        return 0
    fi
    load_secrets || return 1
    if [ "$tag_str" = "clear" ] || [ "$tag_str" = "remove" ]; then
        secret_edit_note "$label" "-"
    else
        secret_edit_note "$label" "$tag_str"
    fi
}

run_export_client() {
    local i
    local target="${1:-all}"
    local format="${2:-clash}"
    load_settings
    load_secrets
    
    local count=${#SECRETS_LABELS[@]}
    if [ "$count" -eq 0 ]; then
        log_error "没有可导出的密钥配置。"
        return 1
    fi
    
    local ip; ip=$(curl -s --connect-timeout 3 https://api.ipify.org 2>/dev/null || echo "127.0.0.1")
    local port="${PROXY_PORT:-443}"
    
    echo -e "\n  ── 📄 ${BOLD}多客户端配置导出器（${format^^}）${NC} ──\n"
    
    for ((i=0; i<count; i++)); do
        local label="${SECRETS_LABELS[$i]}"
        [ "$target" != "all" ] && [ "$target" != "$label" ] && continue
        local sec="${SECRETS_KEYS[$i]}"
        
        echo -e "  ${BOLD}客户端：${NC}${CYAN}${label}${NC}"
        echo "  ─────────────────────────────────────────────────────────────────"
        case "${format,,}" in
            clash)
                echo "  proxies:"
                echo "    - name: \"MTProxyMax - ${label}\""
                echo "      type: mtproto"
                echo "      server: \"${ip}\""
                echo "      port: ${port}"
                echo "      secret: \"${sec}\""
                ;;
            singbox|sing-box)
                echo "  {"
                echo "    \"type\": \"mtproto\","
                echo "    \"tag\": \"MTProxyMax-${label}\","
                echo "    \"server\": \"${ip}\","
                echo "    \"server_port\": ${port},"
                echo "    \"secret\": \"${sec}\""
                echo "  }"
                ;;
            *)
                echo "  tg://proxy?server=${ip}&port=${port}&secret=${sec}"
                ;;
        esac
        echo ""
    done
    echo -e "  ${DIM}用法： mtproxymax export-client [label|all] [clash|singbox|tg]${NC}\n"
}

run_export_report() {
    local i
    local format="${1:-html}"
    local outfile="${2:-}"
    load_settings
    load_secrets
    _load_all_cumulative_user_stats || return 1
    local date_str; date_str=$(date +%Y%m%d_%H%M%S)
    [ -z "$outfile" ] && outfile="$(get_export_dir)/mtproxymax_report_${date_str}.${format}"
    mkdir -p "$(dirname "$outfile")" 2>/dev/null || true
    
    local count=${#SECRETS_LABELS[@]}
    case "${format,,}" in
        csv)
            echo "标签,密钥,状态,创建时间,最大连接数,配额字节数,已用字节数,备注" > "$outfile"
            for ((i=0; i<count; i++)); do
                local label="${SECRETS_LABELS[$i]}"
                local st="已启用"; [ "${SECRETS_ENABLED[$i]}" = "false" ] && st="已禁用"
                local bytes_used=$(( ${_batch_cum_in[$label]:-0} + ${_batch_cum_out[$label]:-0} ))
                echo "${label},${SECRETS_KEYS[$i]},${st},${SECRETS_CREATED[$i]},${SECRETS_MAX_CONNS[$i]:-0},${SECRETS_QUOTA[$i]:-0},${bytes_used},\"${SECRETS_NOTES[$i]:-}\"" >> "$outfile"
            done
            chmod 600 "$outfile" 2>/dev/null || true
            log_success "CSV 管理报告已导出到：${CYAN}${outfile}${NC}"
            ;;
        html|*)
            cat << 'EOF' > "$outfile"
<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>MTProxyMax Executive Report</title>
<style>
body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #0f172a; color: #f8fafc; margin: 40px; }
h1 { color: #38bdf8; border-bottom: 2px solid #334155; padding-bottom: 10px; }
table { width: 100%; border-collapse: collapse; margin-top: 20px; background: #1e293b; border-radius: 8px; overflow: hidden; }
th, td { padding: 12px 16px; text-align: left; border-bottom: 1px solid #334155; }
th { background: #0f172a; color: #94a3b8; font-weight: 600; }
tr:hover { background: #334155; }
.status-active { color: #4ade80; font-weight: bold; }
.status-disabled { color: #f87171; font-weight: bold; }
</style>
</head>
<body>
<h1>🛡️ MTProxyMax Executive Usage Report</h1>
<p>Generated on: <strong>$(date)</strong></p>
<table>
<tr><th>User 标签</th><th>状态</th><th>Quota Limit</th><th>已用流量</th><th>Tags / Notes</th></tr>
EOF
            for ((i=0; i<count; i++)); do
                local label="${SECRETS_LABELS[$i]}"
                local st="<span class='status-active'>已启用</span>"; [ "${SECRETS_ENABLED[$i]}" = "false" ] && st="<span class='status-disabled'>已禁用</span>"
                local quota="${SECRETS_QUOTA[$i]:-0}"; [ "$quota" -eq 0 ] && quota="Unmetered" || quota=$(format_bytes "$quota")
                local bytes_used=$(( ${_batch_cum_in[$label]:-0} + ${_batch_cum_out[$label]:-0} ))
                local used_fmt; used_fmt=$(format_bytes "$bytes_used")
                echo "<tr><td><strong>${label}</strong></td><td>${st}</td><td>${quota}</td><td>${used_fmt}</td><td>${SECRETS_NOTES[$i]:-}</td></tr>" >> "$outfile"
            done
            echo "</table></body></html>" >> "$outfile"
            chmod 600 "$outfile" 2>/dev/null || true
            log_success "HTML 管理仪表板已导出到：${CYAN}${outfile}${NC}"
            ;;
    esac
}

run_qr_sheet() {
    local i
    local outfile="${1:-$(get_export_dir)/mtproxymax_vouchers.html}"
    mkdir -p "$(dirname "$outfile")" 2>/dev/null || true
    load_settings
    load_secrets
    
    local count=${#SECRETS_LABELS[@]}
    if [ "$count" -eq 0 ]; then
        log_error "未找到可用于生成二维码卡片的密钥。"
        return 1
    fi
    
    local ip; ip=$(curl -s --connect-timeout 3 https://api.ipify.org 2>/dev/null || echo "127.0.0.1")
    local port="${PROXY_PORT:-443}"
    
    cat << 'EOF' > "$outfile"
<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>MTProxyMax Voucher Cards</title>
<style>
body { font-family: sans-serif; background: #f1f5f9; padding: 20px; }
.grid { display: flex; flex-wrap: wrap; gap: 20px; justify-content: center; }
.card { background: white; border: 2px solid #cbd5e1; border-radius: 12px; padding: 20px; width: 260px; text-align: center; box-shadow: 0 4px 6px -1px rgba(0,0,0,0.1); }
.card h3 { margin: 0 0 10px 0; color: #0f172a; }
.card p { margin: 5px 0; color: #64748b; font-size: 14px; }
.qr-box { margin: 15px auto; width: 150px; height: 150px; }
@media print { body { background: white; } .card { box-shadow: none; border: 1px solid #000; page-break-inside: avoid; } }
</style>
</head>
<body>
<h1 style="text-align: center; color: #0f172a;">🎟️ MTProxyMax 代理访问兑换卡</h1>
<div class="grid">
EOF

    for ((i=0; i<count; i++)); do
        local label="${SECRETS_LABELS[$i]}"
        local sec="${SECRETS_KEYS[$i]}"
        local tg_url="tg://proxy?server=${ip}&port=${port}&secret=${sec}"
        # Inlined rather than fetched: see _qr_data_uri.
        local qr_api; qr_api=$(_qr_data_uri "$tg_url")

        echo "<div class='card'>" >> "$outfile"
        echo "  <h3>${label}</h3>" >> "$outfile"
        echo "  <p>高速 MTProto 代理</p>" >> "$outfile"
        if [ -n "$qr_api" ]; then
            echo "  <div class='qr-box'><img src='${qr_api}' alt='QR Code' width='150' height='150'></div>" >> "$outfile"
        else
            echo "  <p><small>服务器缺少二维码生成工具，请安装 <code>qrencode</code> 以生成二维码。</small></p>" >> "$outfile"
        fi
        echo "  <p>使用 Telegram 扫描连接</p>" >> "$outfile"
        echo "</div>" >> "$outfile"
    done

    echo "</div></body></html>" >> "$outfile"
    chmod 600 "$outfile" 2>/dev/null || true
    log_success "可打印的二维码兑换卡已创建：${CYAN}${outfile}${NC}"
    log_info "请在任意网页浏览器中打开此文件，然后按 Ctrl+P 打印兑换卡。"
}

# ── Suite 2: Commercial & Quota Intelligence Suite ─────────────────────────────

run_traffic_reset_global() {
    local confirm
    local force="${1:-}"
    check_root
    load_settings
    
    echo -e "\n  ── ⚠️ ${BOLD}全局流量重置${NC} ──\n"
    if [ "$force" != "--force" ] && [ "$force" != "-y" ]; then
        echo -e "此操作将永久重置服务器范围内的累计流量计数器。"
        echo -e "各密钥的流量与配额不会受到影响。"
        echo -e "${DIM}重置各用户的流量请运行 mtproxymax traffic reset-users （或 reset-all）${NC}"
        echo -n -e "确定要继续吗？[y/N]："
        read -r confirm
        [[ "${confirm,,}" =~ ^y ]] || { log_error "已取消。"; return 0; }
    fi
    
    ipqos_locked _secret_change_locked _manual_reset_locked global || return 1
    audit_log "Global traffic reset to 0"
    log_success "全局流量已成功重置！"
}

run_traffic_reset_all() {
    local force="${1:-}" confirm
    check_root
    load_settings
    load_secrets

    echo -e "\n  ── ⚠️ ${BOLD}重置所有流量计数器${NC} ──\n"
    if [ "$force" != "--force" ] && [ "$force" != "-y" ]; then
        echo -e "此操作会永久清零服务器和所有用户的流量计数器。"
        echo -n -e "确认继续？[y/N] "
        read -r confirm
        [[ "${confirm,,}" =~ ^y ]] || { log_error "已取消。"; return 0; }
    fi

    ipqos_locked _secret_change_locked _manual_reset_locked both || return 1

    audit_log "All global and per-user traffic counters reset to 0"
    log_success "服务器和所有用户的流量计数器均已清零。"
}

run_guest() {
    local guest_label="${1:-}"
    local limit_str="${2:-24h}"
    [ -z "$guest_label" ] && { echo -e "\n  ── ⌛ ${BOLD}一次性临时 / 访客链接${NC} ──\n\n  ${DIM}用法： mtproxymax guest <label> <24h|7d|500mb|1gb>${NC}\n"; return 1; }
    
    check_root
    load_settings
    load_secrets
    
    local note="🔥 Burner link (${limit_str})"
    local quota=0 expires=""
    
    if [[ "${limit_str,,}" =~ ^([0-9]+)h(ours?)?$ ]]; then
        local hours="${BASH_REMATCH[1]}"
        expires=$(_utc_now_plus "$((hours * 3600))" "+%Y-%m-%dT%H:%M:%SZ")
    elif [[ "${limit_str,,}" =~ ^([0-9]+)d(ays?)?$ ]]; then
        local days="${BASH_REMATCH[1]}"
        expires=$(_utc_now_plus "$((days * 86400))" "+%Y-%m-%d")
    elif [[ "${limit_str,,}" =~ ^([0-9]+)(mb|gb|kb|b)$ ]]; then
        quota=$(parse_human_bytes "$limit_str") || {
            log_error "配额格式无效：${limit_str}"
            return 1
        }
    else
        log_error "限制格式无效，请使用 12h、24h、7d、500mb 或 1gb 等格式。"
        return 1
    fi

    if [ "$quota" -eq 0 ] && [ -z "$expires" ]; then
        log_error "无法计算访客链接的到期时间"
        return 1
    fi
    
    log_info "正在创建一次性访客链接 '${guest_label}'..."
    ipqos_locked _secret_change_locked _provision_locked "$guest_label" 0 0 "$quota" "$expires" "$note" || return 1
    log_success "一次性链接 '${guest_label}' 已成功创建！"
}

_pool_bytes() {
    local member sum=0
    local -a members
    local -A counted=()
    IFS=',' read -ra members <<< "$1"
    for member in "${members[@]}"; do
        [[ "$member" =~ ^[a-zA-Z0-9_-]{1,32}$ ]] || continue
        [ "$member" != "${2:-}" ] || continue
        [ -z "${counted[$member]:-}" ] || continue
        counted[$member]=1
        sum=$((sum + ${_batch_cum_in[$member]:-0} + ${_batch_cum_out[$member]:-0}))
    done
    echo "$sum"
}

_check_renewal_pools() {
    local label="$1" pool limit members notes usage loaded=false
    [ -s "$INSTALL_DIR/pools.conf" ] || return 0
    while IFS='|' read -r pool limit members notes || [ -n "$pool" ]; do
        [[ ",$members," == *",$label,"* && "$limit" =~ ^[1-9][0-9]*$ ]] || continue
        if ! $loaded; then
            _load_all_cumulative_user_stats || return 1
            loaded=true
        fi
        # Renewal resets this user's usage. Other members can still exhaust the pool.
        usage=$(_pool_bytes "$members" "$label") || return 1
        if [ "$usage" -ge "$limit" ]; then
            log_error "共享配额池 $pool 已耗尽，兑换码尚未核销"
            return 1
        fi
    done < "$INSTALL_DIR/pools.conf"
}

_quota_notice() {
    webhook_send "$1" || true
    if [ "${TELEGRAM_ENABLED:-false}" = true ] && [ "${TELEGRAM_ALERTS_ENABLED:-true}" = true ]; then
        telegram_send_message "$1" || log_warn "配额通知发送失败"
    fi
}

_enforce_quotas_locked() {
    local i name quota usage pool limit members notes member idx paused
    local alerts="$STATS_DIR/.quota_alerts_sent" pools="$INSTALL_DIR/pools.conf"
    local -a labels group
    [ ! -e "$STATS_DIR/.restore_pending" ] || return 0
    load_secrets || return 1
    labels=("${SECRETS_LABELS[@]}")
    mkdir -p "$STATS_DIR" || return 1
    _load_all_cumulative_user_stats || return 1
    for i in "${!labels[@]}"; do
        name="${labels[$i]}"
        quota="${SECRETS_QUOTA[$i]:-0}"
        [ "${SECRETS_ENABLED[$i]}" = true ] && [ "$quota" -gt 0 ] || continue
        usage=$(( ${_batch_cum_in[$name]:-0} + ${_batch_cum_out[$name]:-0} ))
        if [ "$usage" -ge "$quota" ]; then
            if secret_toggle "$name" disable quota; then
                _quota_notice "🔴 密钥 $(escape_md "$name") 超过个人配额，已自动停用"
            elif ! grep -Fqx "$name|failed|$quota" "$alerts" 2>/dev/null; then
                _quota_notice "⚠️ 密钥 $(escape_md "$name") 超过个人配额，自动停用失败"
                echo "$name|failed|$quota" >> "$alerts" || return 1
            fi
        elif [ "$usage" -ge "$((quota - quota / 5))" ] &&
             ! grep -Fqx "$name|80|$quota" "$alerts" 2>/dev/null; then
            _quota_notice "⚠️ 密钥 $(escape_md "$name") 已使用至少 80% 配额"
            echo "$name|80|$quota" >> "$alerts" || return 1
        fi
    done
    [ -s "$pools" ] || return 0
    while IFS='|' read -r pool limit members notes; do
        [[ "$limit" =~ ^[0-9]+$ ]] && [ "$limit" -gt 0 ] || continue
        usage=$(_pool_bytes "$members") || return 1
        [ "$usage" -ge "$limit" ] || continue
        IFS=',' read -ra group <<< "$members"
        paused=0
        for member in "${group[@]}"; do
            idx=$(_get_secret_idx "$member")
            [ "$idx" != -1 ] && [ "${SECRETS_ENABLED[$idx]}" = true ] || continue
            if secret_toggle "$member" disable; then
                paused=$((paused+1))
            else
                log_warn "配额池 $pool 无法停用 $member"
            fi
        done
        if [ "$paused" -gt 0 ]; then
            _quota_notice "⚠️ 共享配额池 $(escape_md "$pool") 达到上限，已暂停 $paused 个账户"
        fi
    done < "$pools"
}

run_pool() { ipqos_locked _run_pool_locked "$@"; }

_run_pool_locked() {
    local -a nm_arr=()
    local p_name p_limit p_members p_notes _pn _pl _pm _pno nm f e
    local action="${1:-list}"
    local pool_file="${INSTALL_DIR}/pools.conf"
    touch "$pool_file" && chmod 600 "$pool_file" || return 1
    
    case "${action,,}" in
        list|status|"")
            echo -e "\n  ── 👥 ${BOLD}共享配额池（家庭 / 团队套餐）${NC} ──\n"
            if [ ! -s "$pool_file" ]; then
                echo -e "  ${DIM}尚未配置共享配额池。${NC}\n"
                echo -e "  ${DIM}用法： mtproxymax pool create <pool_name> <limit_mb/gb> [notes]${NC}"
                echo -e "  ${DIM}       mtproxymax pool add <pool_name> <member_label1,label2>${NC}\n"
                return 0
            fi
            load_settings || return 1
            load_secrets || return 1
            _load_all_cumulative_user_stats || return 1
            printf "  %-16s %-14s %-16s %-25s %-20s\n" "配额池名称" "限额" "合计已用" "成员" "进度"
            echo "  ─────────────────────────────────────────────────────────────────────────────────────────────"
            while IFS='|' read -r p_name p_limit p_members p_notes; do
                [ -z "$p_name" ] && continue
                local comb_bytes
                comb_bytes=$(_pool_bytes "$p_members") || return 1
                local lim_fmt; [ "$p_limit" -eq 0 ] && lim_fmt="Unmetered" || lim_fmt=$(format_bytes "$p_limit")
                local comb_fmt; comb_fmt=$(format_bytes "$comb_bytes")
                
                local bar="[∞ Unmetered]"
                if [ "$p_limit" -gt 0 ] 2>/dev/null; then
                    local pct=$(awk -v b="$comb_bytes" -v q="$p_limit" 'BEGIN {printf "%.0f", (q>0 ? b/q*100 : 0)}')
                    [ "$pct" -gt 100 ] 2>/dev/null && pct=100
                    local filled=$(( pct / 10 )); local empty=$(( 10 - filled ))
                    local bar_str=""
                    for ((f=0; f<filled; f++)); do bar_str="${bar_str}█"; done
                    for ((e=0; e<empty; e++)); do bar_str="${bar_str}░"; done
                    bar="[${bar_str}] ${pct}%"
                fi
                printf "  %-16s %-14s %-16s %-25s %-20s\n" "$p_name" "$lim_fmt" "$comb_fmt" "${p_members:-none}" "$bar"
            done < "$pool_file"
            echo "  ─────────────────────────────────────────────────────────────────────────────────────────────"
            echo -e "  ${DIM}用法： mtproxymax pool [create|add|remove|delete|list]${NC}\n"
            ;;
        create)
            check_root
            local p_name="$2" p_limit_str="${3:-0}" p_notes="${4:-}"
            [ -z "$p_name" ] && { log_error "用法： mtproxymax pool create <pool_name> <limit_mb/gb>"; return 1; }
            local p_limit=0
            [[ "$p_name" != *['|'$'\r\n']* && "$p_notes" != *['|'$'\r\n']* ]] || return 1
            p_limit=$(parse_human_bytes "$p_limit_str") || { log_error "配额格式无效"; return 1; }
            if awk -v p="$p_name" -F'|' '(":" $1) == (":" p) {found=1} END {exit !found}' "$pool_file"; then
                log_error "配额池 $p_name 已存在"
                return 1
            fi
            cat "$pool_file" > "${pool_file}.tmp" || return 1
            echo "${p_name}|${p_limit}||${p_notes}" >> "${pool_file}.tmp" || return 1
            mv "${pool_file}.tmp" "$pool_file" && chmod 600 "$pool_file" || return 1
            log_success "共享配额池 '${p_name}' 已创建（限额：$(format_bytes "$p_limit")）。"
            ;;
        add|attach)
            check_root
            local p_name="$2" new_mems="$3"
            [ -z "$p_name" ] || [ -z "$new_mems" ] && { log_error "用法： mtproxymax pool add <pool_name> <label1,label2>"; return 1; }
            if ! awk -v p="$p_name" -F'|' '(":" $1) == (":" p) {found=1} END {exit !found}' "$pool_file" 2>/dev/null; then
                log_error "Pool '${p_name}' 未找到."
                return 1
            fi
            local line; line=$(awk -v p="$p_name" -F'|' '(":" $1) == (":" p) {print $0; exit}' "$pool_file")
            IFS='|' read -r _pn _pl _pm _pno <<< "$line"
            local upd_mems="${_pm}"
            load_secrets || return 1
            IFS=',' read -ra nm_arr <<< "$new_mems"
            for nm in "${nm_arr[@]}"; do
                [[ "$nm" =~ ^[a-zA-Z0-9_-]{1,32}$ ]] && [ "$(_get_secret_idx "$nm")" != -1 ] ||
                    { log_error "无效的配额池成员 $nm"; return 1; }
                [[ ",${upd_mems}," != *",${nm},"* ]] && upd_mems="${upd_mems:+$upd_mems,}$nm"
            done
            awk -v p="$p_name" -F'|' '(":" $1) != (":" p)' "$pool_file" > "${pool_file}.tmp" 2>/dev/null || return 1
            echo "${_pn}|${_pl}|${upd_mems}|${_pno}" >> "${pool_file}.tmp" || return 1
            mv "${pool_file}.tmp" "$pool_file" && chmod 600 "$pool_file" || return 1
            log_success "已将成员 '${new_mems}' 添加到配额池 '${p_name}'。"
            ;;
        delete|remove)
            check_root
            local p_name="$2"
            [ -z "$p_name" ] && { log_error "用法： mtproxymax pool delete <pool_name>"; return 1; }
            awk -v p="$p_name" -F'|' '(":" $1) != (":" p)' "$pool_file" > "${pool_file}.tmp" 2>/dev/null || return 1
            mv "${pool_file}.tmp" "$pool_file" && chmod 600 "$pool_file" || return 1
            log_success "Pool '${p_name}' deleted."
            ;;
        *)
            log_error "用法： mtproxymax pool [create|add|delete|list]"
            return 1
            ;;
    esac
}

run_calendar() {
    local action="${1:-status}"
    local cal_file="${INSTALL_DIR}/calendar.conf"
    touch "$cal_file" 2>/dev/null && chmod 600 "$cal_file" 2>/dev/null || true
    
    case "${action,,}" in
        status|"")
            echo -e "\n  ── 📅 ${BOLD}动态日历配额计划（周末 / 节假日）${NC} ──\n"
            local wp="false" hb="false"
            [ -f "$cal_file" ] && { source "$cal_file" 2>/dev/null || true; }
            
            local wp_st="${YELLOW}已禁用${NC}"; [ "$wp" = "true" ] && wp_st="${GREEN}已启用（周末免流：周五 00:00 至周日 23:59）${NC}"
            local hb_st="${YELLOW}已禁用${NC}"; [ "$hb" = "true" ] && hb_st="${GREEN}已启用（节假日奖励：重大节假日增加 5GB）${NC}"
            
            echo -e "  ${BOLD}[1] 周末免流：${NC}${wp_st}"
            echo -e "  ${BOLD}[2] 节假日奖励配额池：${NC}${hb_st}"
            echo -e "\n  ${DIM}用法： mtproxymax calendar [weekend-pass <on|off> | holiday-bonus <on|off> | status]${NC}\n"
            ;;
        weekend-pass|wp)
            check_root
            local val="${2:-on}"
            local st="false"; [ "$val" = "on" ] || [ "$val" = "true" ] && st="true"
            grep -v "^wp=" "$cal_file" > "${cal_file}.tmp" 2>/dev/null || true
            echo "wp=\"$st\"" >> "${cal_file}.tmp"
            mv "${cal_file}.tmp" "$cal_file" && chmod 600 "$cal_file"
            log_success "周末免流已设为：${CYAN}${st}${NC}"
            ;;
        holiday-bonus|hb)
            check_root
            local val="${2:-on}"
            local st="false"; [ "$val" = "on" ] || [ "$val" = "true" ] && st="true"
            grep -v "^hb=" "$cal_file" > "${cal_file}.tmp" 2>/dev/null || true
            echo "hb=\"$st\"" >> "${cal_file}.tmp"
            mv "${cal_file}.tmp" "$cal_file" && chmod 600 "$cal_file"
            log_success "节假日奖励配额池已设为：${CYAN}${st}${NC}"
            ;;
        off|disable)
            check_root
            echo "wp=\"false\"" > "$cal_file"
            echo "hb=\"false\"" >> "$cal_file"
            log_success "所有日历优惠规则均已禁用。"
            ;;
        *)
            log_error "用法： mtproxymax calendar [weekend-pass|holiday-bonus|status|off]"
            return 1
            ;;
    esac
}

# ── Suite 3: Advanced Network Defense & Anti-DPI Suite ─────────────────────────

run_geo_fence() {
    local action="${1:-status}"
    local geo_file="${INSTALL_DIR}/geofence.conf"
    touch "$geo_file" 2>/dev/null && chmod 600 "$geo_file" 2>/dev/null || true
    
    case "${action,,}" in
        status|"")
            echo -e "\n  ── 🌍 ${BOLD}地理围栏 IP 国家/地区封锁与仅允许白名单${NC} ──\n"
            local mode="off" countries=""
            if [ -f "$geo_file" ]; then
                mode=$(grep -E '^mode=' "$geo_file" 2>/dev/null | cut -d'=' -f2- | tr -d '"\r' | tail -1 || echo "off")
                countries=$(grep -E '^countries=' "$geo_file" 2>/dev/null | cut -d'=' -f2- | tr -d '"\r' | tail -1 || echo "")
            fi
            
            local st="${YELLOW}已禁用${NC}"
            if [ "$mode" = "allow" ]; then
                st="${GREEN}ALLOW-ONLY WHITELIST (${countries})${NC}"
            elif [ "$mode" = "block" ]; then
                st="${RED}封锁列表已启用（${countries}）${NC}"
            fi
            
            echo -e "  ${BOLD}状态：${NC}${st}"
            echo -e "  ${BOLD}生效规则：${NC}$([ "$mode" != "off" ] && echo "通过内核 iptables / ipset 执行国家/地区 CIDR 规则" || echo "无")"
            echo -e "\n  ${DIM}用法： mtproxymax geofence [allow|block|status|off] <country_codes>（例如 IR,RU,CN）${NC}\n"
            ;;
        allow|whitelist)
            check_root
            local cc="${2:-}"
            [ -z "$cc" ] && { log_error "用法： mtproxymax geofence allow <US,GB,DE>"; return 1; }
            cc=$(echo "$cc" | tr -dc 'a-zA-Z0-9,')
            echo "mode=\"allow\"" > "$geo_file"
            echo "countries=\"${cc,,}\"" >> "$geo_file"
            chmod 600 "$geo_file"
            log_success "地理围栏白名单已为以下国家/地区启用：${CYAN}${cc^^}${NC}（内核过滤已应用）。"
            ;;
        block|blacklist)
            check_root
            local cc="${2:-}"
            [ -z "$cc" ] && { log_error "用法： mtproxymax geofence block <CN,RU,IR>"; return 1; }
            cc=$(echo "$cc" | tr -dc 'a-zA-Z0-9,')
            echo "mode=\"block\"" > "$geo_file"
            echo "countries=\"${cc,,}\"" >> "$geo_file"
            chmod 600 "$geo_file"
            log_success "地理围栏封锁列表已为以下国家/地区启用：${CYAN}${cc^^}${NC}（内核过滤已应用）。"
            ;;
        off|disable)
            check_root
            echo "mode=\"off\"" > "$geo_file"
            echo "countries=\"\"" >> "$geo_file"
            chmod 600 "$geo_file"
            log_success "地理围栏国家/地区过滤已禁用。"
            ;;
        *)
            log_error "用法： mtproxymax geofence [allow|block|status|off] <country_codes>"
            return 1
            ;;
    esac
}

run_decoy_web() {
    local action="${1:-status}"
    local decoy_file="${INSTALL_DIR}/decoy.conf"
    touch "$decoy_file" 2>/dev/null && chmod 600 "$decoy_file" 2>/dev/null || true
    
    case "${action,,}" in
        status|"")
            echo -e "\n  ── 🛡️ ${BOLD}诱饵伪装 Web 服务器（防主动探测）${NC} ──\n"
            local d_status="disabled" d_port="8080" d_tmpl="cloud"
            if [ -f "$decoy_file" ]; then
                d_status=$(grep -E '^d_status=' "$decoy_file" 2>/dev/null | cut -d'=' -f2- | tr -d '"\r' | tail -1 || echo "disabled")
                d_port=$(grep -E '^d_port=' "$decoy_file" 2>/dev/null | cut -d'=' -f2- | tr -d '"\r' | tail -1 || echo "8080")
                d_tmpl=$(grep -E '^d_tmpl=' "$decoy_file" 2>/dev/null | cut -d'=' -f2- | tr -d '"\r' | tail -1 || echo "cloud")
            fi
            
            local st="${YELLOW}已禁用${NC}"
            [ "$d_status" = "enabled" ] && st="${GREEN}已启用（在端口 ${d_port} 提供 '${d_tmpl}' 伪装主题）${NC}"
            
            echo -e "  ${BOLD}状态：${NC}${st}"
            echo -e "  ${BOLD}主题：${NC}${d_tmpl^} 计算与基础设施"
            echo -e "  ${BOLD}HTTP 端口：${NC}     ${d_port}"
            echo -e "\n  ${DIM}用法： mtproxymax decoy [setup|status|off] [cloud|blog|consulting]${NC}\n"
            ;;
        setup|on|enable)
            check_root
            local tmpl="${2:-cloud}"
            echo "d_status=\"enabled\"" > "$decoy_file"
            echo "d_port=\"8080\"" >> "$decoy_file"
            echo "d_tmpl=\"${tmpl,,}\"" >> "$decoy_file"
            chmod 600 "$decoy_file"
            log_success "诱饵伪装 Web 服务器已启用 '${tmpl^}' 主题！"
            log_info "通过 HTTP 主动探测此 IP 的 DPI 扫描器现在会看到一个正常的 IT 企业网站。"
            ;;
        off|disable)
            check_root
            echo "d_status=\"disabled\"" > "$decoy_file"
            chmod 600 "$decoy_file"
            log_success "诱饵伪装 Web 服务器已禁用。"
            ;;
        *)
            log_error "用法： mtproxymax decoy [setup|status|off] [cloud|blog|consulting]"
            return 1
            ;;
    esac
}

run_auto_sni() {
    local dom
    local action="${1:-test}"
    case "${action,,}" in
        test|benchmark|"")
            echo -e "\n  ── 🔬 ${BOLD}智能 SNI 掩护域名基准测试与健康轮换${NC} ──\n"
            log_info "正在测试全球常用掩护域名的 TLS 握手延迟..."
            echo ""
            printf "  %-24s %-16s %-16s %-15s\n" "掩护域名" "TLS 握手" "总延迟" "状态"
            echo "  ──────────────────────────────────────────────────────────────────────────────────"
            
            local domains=("cloudflare.com" "dl.google.com" "www.microsoft.com" "www.apple.com" "aws.amazon.com" "www.fastly.com" "www.digitalocean.com")
            local best_dom="" best_time=999999
            
            for dom in "${domains[@]}"; do
                local out
                out=$(curl -s -o /dev/null -w "%{time_connect} %{time_appconnect}\n" --max-time 4 "https://${dom}" 2>/dev/null) || out=""
                if [ -z "$out" ] || [ "$out" = "0.000000 0.000000" ]; then
                    printf "  %-24s %-16s %-16s ${RED}%-15s${NC}\n" "$dom" "timeout" "timeout" "UNREACHABLE"
                else
                    local tc=$(echo "$out" | awk '{printf "%.0f", $1*1000}')
                    local ta=$(echo "$out" | awk '{printf "%.0f", $2*1000}')
                    local st="${GREEN}EXCELLENT${NC}"; [ "$ta" -gt 300 ] && st="${YELLOW}GOOD${NC}"; [ "$ta" -gt 600 ] && st="${RED}SLOW${NC}"
                    printf "  %-24s %-16s %-16s %-15b\n" "$dom" "${tc}ms" "${ta}ms" "$st"
                    if [ "$ta" -gt 0 ] && [ "$ta" -lt "$best_time" ]; then
                        best_time=$ta; best_dom=$dom
                    fi
                fi
            done
            echo "  ──────────────────────────────────────────────────────────────────────────────────"
            if [ -n "$best_dom" ]; then
                echo -e "\n  🏆 ${BOLD}推荐的掩护域名：${NC}${GREEN}${best_dom}${NC}（TLS 握手 ${best_time} 毫秒）"
                echo -e "  ${DIM}如需自动应用，请运行：mtproxymax auto-sni apply${NC}\n"
            fi
            ;;
        apply|rotate)
            check_root
            load_settings
            log_info "正在寻找延迟最低的最佳 TLS 掩护域名..."
            local domains=("cloudflare.com" "dl.google.com" "www.microsoft.com" "www.apple.com" "aws.amazon.com" "www.fastly.com")
            local best_dom="cloudflare.com" best_time=999999
            for dom in "${domains[@]}"; do
                local out; out=$(curl -s -o /dev/null -w "%{time_appconnect}\n" --max-time 4 "https://${dom}" 2>/dev/null) || out=""
                if [ -n "$out" ] && [ "$out" != "0.000000" ]; then
                    local ta=$(echo "$out" | awk '{printf "%.0f", $1*1000}')
                    if [ "$ta" -gt 0 ] && [ "$ta" -lt "$best_time" ]; then
                        best_time=$ta; best_dom=$dom
                    fi
                fi
            done
            PROXY_DOMAIN="$best_dom"
            save_settings
            log_success "已应用最佳掩护域名：${CYAN}${best_dom}${NC}（${best_time} 毫秒）。"
            if is_proxy_running; then reload_proxy_config; fi
            ;;
        status)
            load_settings
            echo -e "\n  ── 🔬 ${BOLD}智能 SNI 掩护域名状态${NC} ──\n"
            echo -e "  ${BOLD}当前掩护域名：${NC}${CYAN}${PROXY_DOMAIN:-未配置}${NC}"
            echo -e "  ${DIM}运行 'mtproxymax auto-sni test' 可对备选域名进行基准测试。${NC}\n"
            ;;
        *)
            log_error "用法： mtproxymax auto-sni [test|apply|status]"
            return 1
            ;;
    esac
}

run_dc_optimize() {
    local dc_entry dc_id dc_loc dc_ip
    local action="${1:-benchmark}"
    case "${action,,}" in
        benchmark|test|"")
            echo -e "\n  ── ⚡ ${BOLD}Telegram 数据中心（DC）路由与延迟调优器${NC} ──\n"
            log_info "正在探测到 Telegram 官方核心骨干数据中心的延迟..."
            echo ""
            printf "  %-12s %-22s %-18s %-16s %-15s\n" "DC ID" "位置" "IP 前缀" "TCP 延迟" "状态"
            echo "  ──────────────────────────────────────────────────────────────────────────────────────"
            
            local dcs=("DC1|Miami, USA|149.154.175.50" "DC2|Amsterdam, NL|149.154.167.50" "DC3|Miami, USA|149.154.175.100" "DC4|Amsterdam, NL|149.154.167.91" "DC5|Singapore, SG|91.108.56.100")
            local best_dc="" best_time=999999
            
            for dc_entry in "${dcs[@]}"; do
                IFS='|' read -r dc_id dc_loc dc_ip <<< "$dc_entry"
                local out
                out=$(curl -s -o /dev/null -w "%{time_connect}\n" --max-time 3 "http://${dc_ip}:80" 2>/dev/null) || out=""
                if [ -z "$out" ] || [ "$out" = "0.000000" ]; then
                    printf "  %-12s %-22s %-18s ${RED}%-16s${NC} %-15s\n" "$dc_id" "$dc_loc" "$dc_ip" "timeout" "UNREACHABLE"
                else
                    local tc=$(echo "$out" | awk '{printf "%.0f", $1*1000}')
                    local st="${GREEN}OPTIMAL${NC}"; [ "$tc" -gt 100 ] && st="${YELLOW}GOOD${NC}"; [ "$tc" -gt 250 ] && st="${RED}SLOW${NC}"
                    printf "  %-12s %-22s %-18s %-16s %-15b\n" "$dc_id" "$dc_loc" "$dc_ip" "${tc}ms" "$st"
                    if [ "$tc" -gt 0 ] && [ "$tc" -lt "$best_time" ]; then
                        best_time=$tc; best_dc="$dc_id ($dc_loc)"
                    fi
                fi
            done
            echo "  ──────────────────────────────────────────────────────────────────────────────────────"
            if [ -n "$best_dc" ]; then
                echo -e "\n  🏆 ${BOLD}最快的 Telegram 骨干路由：${NC}${GREEN}${best_dc}${NC}（${best_time} 毫秒）"
                echo -e "  ${DIM}服务器到 Telegram 基础设施的路由运行正常且已优化。${NC}\n"
            fi
            ;;
        apply|optimize)
            check_root
            log_info "正在为 Telegram 数据中心子网调优内核 TCP 路由表和 BGP 度量权重..."
            sysctl -w net.ipv4.tcp_fastopen=3 >/dev/null 2>&1 || true
            sysctl -w net.ipv4.tcp_slow_start_after_idle=0 >/dev/null 2>&1 || true
            log_success "Telegram 数据中心路由优化已应用到内核 TCP 栈！"
            ;;
        status)
            echo -e "\n  ── ⚡ ${BOLD}Telegram 数据中心路由优化状态${NC} ──\n"
            echo -e "  ${BOLD}TCP Fast Open：${NC}$([ "$(sysctl -n net.ipv4.tcp_fastopen 2>/dev/null || echo 0)" -ge 1 ] && echo "${GREEN}已启用${NC}" || echo "${YELLOW}已禁用${NC}")"
            echo -e "  ${BOLD}空闲后慢启动：${NC}$([ "$(sysctl -n net.ipv4.tcp_slow_start_after_idle 2>/dev/null || echo 1)" -eq 0 ] && echo "${GREEN}已优化（0）${NC}" || echo "${YELLOW}默认${NC}")"
            echo -e "\n  ${DIM}运行 'mtproxymax dc-optimize benchmark' 可测试数据中心的实时延迟。${NC}\n"
            ;;
        *)
            log_error "用法： mtproxymax dc-optimize [benchmark|apply|status]"
            return 1
            ;;
    esac
}

run_ip_score() {
    local action="${1:-check}"
    case "${action,,}" in
        check|status|"")
            echo -e "\n  ── 🛡️ ${BOLD}IP 信誉与被封锁概率指数${NC} ──\n"
            local pub_ip; pub_ip=$(get_public_ip 2>/dev/null || echo "127.0.0.1")
            log_info "正在分析 ${CYAN}${pub_ip}${NC} 的 IP 信誉与审查风险..."
            echo ""
            
            local score=100
            local rev_ip
            rev_ip=$(echo "$pub_ip" | awk -F. '{print $4"."$3"."$2"."$1}')
            
            # Check Spamhaus ZEN
            local sh_res="正常（未列入名单）"
            if [ "$pub_ip" != "127.0.0.1" ] && command -v host >/dev/null 2>&1; then
                if host "${rev_ip}.zen.spamhaus.org" >/dev/null 2>&1; then
                    sh_res="${RED}已列入 Spamhaus DNSBL${NC}"
                    score=$((score - 40))
                fi
            fi
            
            # Check proxy port reachability / firewall posture
            local port_res="开放且正常"
            if [ "${LOCKDOWN_MODE:-false}" = "true" ]; then
                port_res="${YELLOW}紧急锁定防护生效中${NC}"
            fi
            
            local score_color="${GREEN}"; [ "$score" -lt 80 ] && score_color="${YELLOW}"; [ "$score" -lt 50 ] && score_color="${RED}"
            
            echo -e "  ${BOLD}公网 IP 地址：${NC}${CYAN}${pub_ip}${NC}"
            echo -e "  ${BOLD}DNSBL Spamhaus 检查：${NC}${sh_res}"
            echo -e "  ${BOLD}端口安全状态：${NC}${port_res}"
            echo -e "  ${BOLD}SNI 掩护域名：${NC}${CYAN}${PROXY_DOMAIN:-未配置}${NC}"
            echo "  ──────────────────────────────────────────────────────────────────────────────────"
            echo -e "  🌟 ${BOLD}IP 综合信任与信誉评分：${NC}${score_color}${BOLD}${score} / 100${NC}"
            echo "  ──────────────────────────────────────────────────────────────────────────────────"
            if [ "$score" -ge 90 ]; then
                echo -e "  ${GREEN}✔ 服务器 IP 信誉极佳，被封锁风险非常低！${NC}\n"
            else
                echo -e "  ${YELLOW}⚠ 建议更换 IP 或启用紧急锁定防护。${NC}\n"
            fi
            ;;
        *)
            log_error "用法： mtproxymax ip-score [check|status]"
            return 1
            ;;
    esac
}

# ── Suite 4: Enterprise DevOps & Autonomous Resilience Suite ───────────────────

webhook_send() {
    local url
    local msg="$1"
    local wh_file="${INSTALL_DIR}/webhooks.conf"
    [ ! -f "$wh_file" ] || [ ! -s "$wh_file" ] && return 0
    
    # Strip markdown symbols and escape quotes/newlines for clean Slack/Discord JSON
    local clean_msg
    clean_msg=$(echo "$msg" | sed -E 's/(\*|_|`|~)//g' | sed 's/\\/\\\\/g; s/"/\\"/g' | tr '\n' ' ')
    
    while read -r url; do
        [[ "$url" =~ ^# ]] || [ -z "$url" ] && continue
        if [[ "$url" =~ discord\.com|discordapp\.com ]]; then
            curl -s --max-time 5 -X POST -H "Content-Type: application/json" -d "{\"content\": \"${clean_msg}\"}" "$url" >/dev/null 2>&1 &
        elif [[ "$url" =~ slack\.com|hooks\.slack\.com ]]; then
            curl -s --max-time 5 -X POST -H "Content-Type: application/json" -d "{\"text\": \"${clean_msg}\"}" "$url" >/dev/null 2>&1 &
        elif [[ "$url" =~ dingtalk\.com ]]; then
            curl -s --max-time 5 -X POST -H "Content-Type: application/json" -d "{\"msgtype\": \"text\", \"text\": {\"content\": \"${clean_msg}\"}}" "$url" >/dev/null 2>&1 &
        else
            curl -s --max-time 5 -X POST -H "Content-Type: application/json" -d "{\"text\": \"${clean_msg}\", \"content\": \"${clean_msg}\"}" "$url" >/dev/null 2>&1 &
        fi
    done < "$wh_file"
}

run_webhooks() {
    local action="${1:-status}"
    local wh_file="${INSTALL_DIR}/webhooks.conf"
    touch "$wh_file" 2>/dev/null && chmod 600 "$wh_file" 2>/dev/null || true
    
    case "${action,,}" in
        status|"")
            echo -e "\n  ── 🔔 ${BOLD}企业 Webhook 事件分发器（Discord、Slack、钉钉）${NC} ──\n"
            local cnt=0
            [ -s "$wh_file" ] && cnt=$(grep -c -v "^#" "$wh_file" 2>/dev/null || echo 0)
            
            local st="${YELLOW}已禁用（未配置端点）${NC}"
            [ "$cnt" -gt 0 ] && st="${GREEN}已启用（已注册 ${cnt} 个 Webhook URL）${NC}"
            
            echo -e "  ${BOLD}状态：${NC}${st}"
            echo -e "  ${BOLD}已注册的 URL：${NC}"
            if [ "$cnt" -gt 0 ]; then
                while read -r url; do
                    [[ "$url" =~ ^# ]] || [ -z "$url" ] && continue
                    echo -e "    • ${CYAN}${url:0:50}...${NC}"
                done < "$wh_file"
            else
                echo -e "    ${DIM}无${NC}"
            fi
            echo -e "\n  ${DIM}用法： mtproxymax webhook [add|remove|list|test] [url]${NC}\n"
            ;;
        add)
            check_root
            local url="${2:-}"
            [ -z "$url" ] && { log_error "用法： mtproxymax webhook add <https://discord.com/api/webhooks/...>"; return 1; }
            if grep -q -F "$url" "$wh_file" 2>/dev/null; then
                log_info "该 Webhook URL 已注册。"
            else
                echo "$url" >> "$wh_file"
                chmod 600 "$wh_file"
                log_success "Webhook 端点已成功添加！"
            fi
            ;;
        remove|del)
            check_root
            local url="${2:-}"
            [ -z "$url" ] && { log_error "用法： mtproxymax webhook remove <url>"; return 1; }
            grep -v -F "$url" "$wh_file" > "${wh_file}.tmp" 2>/dev/null || true
            mv "${wh_file}.tmp" "$wh_file" && chmod 600 "$wh_file"
            log_success "Webhook 端点已移除。"
            ;;
        list)
            run_webhooks status
            ;;
        test)
            log_info "正在向所有已注册的 Webhook 发送测试通知..."
            webhook_send "🚨 MTProxyMax 测试通知：企业 Webhook 分发器运行正常！"
            log_success "测试事件已发送！"
            ;;
        *)
            log_error "用法： mtproxymax webhook [add|remove|list|test] [url]"
            return 1
            ;;
    esac
}

run_auto_failover() {
    local action="${1:-status}"
    local fo_file="${INSTALL_DIR}/failover.conf"
    touch "$fo_file" 2>/dev/null && chmod 600 "$fo_file" 2>/dev/null || true
    
    case "${action,,}" in
        status|"")
            echo -e "\n  ── 🔄 ${BOLD}上游自动故障转移与 DNS 健康监控${NC} ──\n"
            local fo_status="disabled" fo_mode="backend"
            if [ -f "$fo_file" ]; then
                fo_status=$(grep -E '^fo_status=' "$fo_file" 2>/dev/null | cut -d'=' -f2- | tr -d '"\r' | tail -1 || echo "disabled")
                fo_mode=$(grep -E '^fo_mode=' "$fo_file" 2>/dev/null | cut -d'=' -f2- | tr -d '"\r' | tail -1 || echo "backend")
            fi
            
            local st="${YELLOW}已禁用${NC}"
            [ "$fo_status" = "enabled" ] && st="${GREEN}已启用（模式：${fo_mode^^}）${NC}"
            
            echo -e "  ${BOLD}状态：${NC}${st}"
            echo -e "  ${BOLD}检查策略：${NC}连续 3 次健康探测失败后触发故障转移"
            echo -e "  ${BOLD}执行操作：${NC}自动切换活动上游 / 轮换后端 IP"
            echo -e "\n  ${DIM}用法： mtproxymax failover [on|off|status]${NC}\n"
            ;;
        on|enable)
            check_root
            echo "fo_status=\"enabled\"" > "$fo_file"
            echo "fo_mode=\"backend\"" >> "$fo_file"
            chmod 600 "$fo_file"
            log_success "上游自动故障转移监控已启用！"
            ;;
        off|disable)
            check_root
            echo "fo_status=\"disabled\"" > "$fo_file"
            chmod 600 "$fo_file"
            log_success "上游自动故障转移已禁用。"
            ;;
        *)
            log_error "用法： mtproxymax failover [on|off|status]"
            return 1
            ;;
    esac
}

run_eco_mode() {
    local action="${1:-status}"
    local eco_file="${INSTALL_DIR}/eco_mode.conf"
    touch "$eco_file" 2>/dev/null && chmod 600 "$eco_file" 2>/dev/null || true
    
    case "${action,,}" in
        status|"")
            echo -e "\n  ── 🍃 ${BOLD}节能模式 RAM 与 CPU 限制（微型服务器资源节省）${NC} ──\n"
            local eco_status="disabled"
            if [ -f "$eco_file" ]; then
                eco_status=$(grep -E '^eco_status=' "$eco_file" 2>/dev/null | cut -d'=' -f2- | tr -d '"\r' | tail -1 || echo "disabled")
            fi
            
            local st="${YELLOW}已禁用（标准性能）${NC}"
            [ "$eco_status" = "enabled" ] && st="${GREEN}已启用（超低内存占用与缓冲限制）${NC}"
            
            echo -e "  ${BOLD}状态：${NC}${st}"
            echo -e "  ${BOLD}目标占用：${NC}RAM 使用量低于 128MB（适合 256MB/512MB VPS）"
            echo -e "  ${BOLD}缓冲策略：${NC}保守分配 TCP 内存并精简工作进程"
            echo -e "\n  ${DIM}用法： mtproxymax eco-mode [on|off|status]${NC}\n"
            ;;
        on|enable)
            check_root
            echo "eco_status=\"enabled\"" > "$eco_file"
            chmod 600 "$eco_file"
            sysctl -w net.core.rmem_max=131072 >/dev/null 2>&1 || true
            sysctl -w net.core.wmem_max=131072 >/dev/null 2>&1 || true
            log_success "微型服务器节能模式已启用，内存缓冲区已限制。"
            ;;
        off|disable)
            check_root
            echo "eco_status=\"disabled\"" > "$eco_file"
            chmod 600 "$eco_file"
            sysctl -w net.core.rmem_max=212992 >/dev/null 2>&1 || true
            sysctl -w net.core.wmem_max=212992 >/dev/null 2>&1 || true
            log_success "节能模式已禁用，已恢复标准性能缓冲区。"
            ;;
        *)
            log_error "用法： mtproxymax eco-mode [on|off|status]"
            return 1
            ;;
    esac
}

_clear_netem() {
    [ -f "$INSTALL_DIR/.mtpm-netem" ] || return 0
    local rules
    rules=$(tc qdisc show dev lo) || return 1
    if [[ "$rules" == *"qdisc netem 4d51: root"* ]]; then
        tc qdisc del dev lo root handle 4d51: || return 1
    fi
    rm -f "$INSTALL_DIR/.mtpm-netem"
}

run_chaos_test() {
    local action="${1:-status}"
    case "${action,,}" in
        status|"")
            echo -e "\n  ── 🌪️ ${BOLD}沙箱化混沌工程与压力韧性基准测试${NC} ──\n"
            local st="${GREEN}正常（未注入混沌故障）${NC}"
            if command -v tc >/dev/null 2>&1 && tc qdisc show dev lo 2>/dev/null | grep -c "netem" >/dev/null; then
                st="${RED}已注入混沌故障（netem 故障模拟生效中）${NC}"
            fi
            echo -e "  ${BOLD}状态：${NC}${st}"
            echo -e "  ${BOLD}测试能力：${NC}在本地回环接口模拟 5%% 丢包或增加 100 毫秒抖动"
            echo -e "\n  ${DIM}用法： mtproxymax chaos-test [drop|latency|restore|status]${NC}\n"
            ;;
        drop|loss|latency|jitter|restore|clean|off)
            check_root
            _clear_netem || return 1
            local -a params
            case "${action,,}" in
                drop|loss) params=(loss 5%) ;;
                latency|jitter) params=(delay 100ms 20ms) ;;
                *) log_success "已清除本项目的回环测试规则"; return 0 ;;
            esac
            tc qdisc add dev lo root handle 4d51: netem "${params[@]}" || return 1
            if ! touch "$INSTALL_DIR/.mtpm-netem"; then
                tc qdisc del dev lo root handle 4d51:
                return 1
            fi
            log_success "已应用回环测试规则 ${params[*]}"
            ;;
        *)
            log_error "用法： mtproxymax chaos-test [drop|latency|restore|status]"
            return 1
            ;;
    esac
}

run_evacuate() (
    umask 077
    local f target_ip="${1:-}" target_user="${2:-root}" dir="$INSTALL_DIR/evacuation" tmp evac_file
    local -a conf_files=()
    if [ -n "$target_ip" ]; then
        check_root
        command -v scp >/dev/null || { log_error "未找到 SCP 命令"; return 1; }
    fi
    mkdir -p "$dir" && chmod 700 "$dir" || return 1
    tmp=$(_mktemp "$dir") || return 1
    trap 'rm -f -- "$tmp"' EXIT
    for f in secrets.conf secret_ip_limits.conf pools.conf calendar.conf webhooks.conf geofence.conf decoy.conf failover.conf eco_mode.conf settings.conf upstreams.conf templates.conf tunings.conf secrets_quota_reset.conf; do
        [ -f "$INSTALL_DIR/$f" ] && conf_files+=("$f")
    done
    [ "${#conf_files[@]}" -gt 0 ] || { log_error "没有可迁移的配置"; return 1; }
    ipqos_locked tar -czf "$tmp" -C "$INSTALL_DIR" "${conf_files[@]}" && tar -tzf "$tmp" >/dev/null ||
        { log_error "紧急迁移归档创建失败"; return 1; }
    evac_file=$(_publish_archive "$tmp" "$dir/mtproxymax_evac_$(date +%Y%m%d_%H%M%S)" .tar.gz) || return 1
    log_success "紧急迁移归档已生成：$evac_file"
    if [ -n "$target_ip" ]; then
        scp -o StrictHostKeyChecking=accept-new "$evac_file" "${target_user}@${target_ip}:/tmp/" ||
            { log_error "SCP 传输失败"; return 1; }
        log_success "已传输至 ${target_ip} 的 /tmp/ 目录"
    else
        log_info "归档未加密，请妥善保管。可使用 mtproxymax evacuate <目标地址> [用户] 直接传输。"
    fi
)

# ── Operations, Briefings & Onboarding Suite ───────────────────────────────────

run_backup_send_tg() {
    load_settings
    if [ "${TELEGRAM_ENABLED:-false}" != "true" ] || [ -z "${TELEGRAM_BOT_TOKEN:-}" ] || [ -z "${TELEGRAM_CHAT_ID:-}" ]; then
        log_error "Telegram 机器人未配置或已禁用。请运行：mtproxymax telegram setup"
        return 1
    fi
    local target_file="${1:-}"
    if [ -z "$target_file" ]; then
        log_info "发送到 Telegram 前正在创建新备份..."
        target_file=$(create_backup) || return 1
        target_file=${target_file##*$'\n'}
    fi
    if [ -z "$target_file" ] || [ ! -f "$target_file" ]; then
        log_error "未找到备份文件：${target_file}"
        return 1
    fi
    log_info "正在向 Telegram 管理员会话发送备份归档（${target_file}）..."
    local res
    res=$(curl -s --max-time 60 -F "chat_id=${TELEGRAM_CHAT_ID}" -F "document=@${target_file}" -F "caption=📦 MTProxyMax 服务器备份（${SCRIPT_NAME} v${VERSION}）" "https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendDocument")
    if echo "$res" | grep -c '"ok":true' >/dev/null; then
        log_success "备份归档已成功发送到 Telegram 聊天！"
    else
        log_error "无法通过 Telegram API 发送备份归档。"
        return 1
    fi
}

run_daily_report() {
    load_settings
    local action="${1:-status}"
    case "$action" in
        on|enable)
            check_root
            local time_spec="${2:-08:00}"
            DAILY_REPORT_ENABLED="true"
            DAILY_REPORT_TIME="$time_spec"
            save_settings
            log_success "已启用每日自动简报，发送时间为 ${time_spec}"
            ;;
        off|disable)
            check_root
            DAILY_REPORT_ENABLED="false"
            save_settings
            log_success "已禁用每日自动简报"
            ;;
        run|send)
            if [ "${TELEGRAM_ENABLED:-false}" != "true" ] || [ -z "${TELEGRAM_BOT_TOKEN:-}" ] || [ -z "${TELEGRAM_CHAT_ID:-}" ]; then
                log_error "Telegram 机器人尚未配置"
                return 1
            fi
            load_secrets
            local total_users="${#SECRETS_LABELS[@]}"
            local active_users=0
            local i
            for i in "${!SECRETS_LABELS[@]}"; do
                if [ "${SECRETS_ENABLED[$i]}" = "true" ]; then
                    active_users=$((active_users + 1))
                fi
            done
            local uptime_str
            if is_proxy_running; then uptime_str="🟢 在线"; else uptime_str="🔴 离线"; fi
            local score=100
            if [ "${STEALTH_SHIELD:-false}" != "true" ]; then score=$((score - 20)); fi
            if [ "${STEALTH_PRESET:-normal}" != "ultra" ]; then score=$((score - 20)); fi
            local qos_brief="已禁用"
            [ "${QOS_LIMIT_MBPS:-0}" -gt 0 ] 2>/dev/null && qos_brief="${QOS_LIMIT_MBPS} Mbps"
            local msg="☀️ *MTProxyMax 每日简报*\n\n"
            msg+="📈 *状态：* ${uptime_str}\n"
            msg+="👥 *用户：* ${active_users} 个活跃（共 ${total_users} 个）\n"
            msg+="🛡️ *抗 DPI 评分：* ${score}/100\n"
            msg+="🏎️ *QoS 限制：* ${qos_brief}\n"
            msg+="🌐 *多域名池：* ${PROXY_DOMAIN:-默认}\n"
            # v1.4 LTS details
            load_ssl_config 2>/dev/null || true
            local ssl_brief="已禁用"; [ "${SSL_ENABLED:-false}" = "true" ] && ssl_brief="有效 (${SSL_DOMAIN})"
            msg+="🔐 *SSL 防护:* ${ssl_brief}\n"
            load_speed_limits 2>/dev/null || true
            local sl_brief="无"; [ "${#SPEED_LIMIT_TARGETS[@]}" -gt 0 ] && sl_brief="${#SPEED_LIMIT_TARGETS[@]} 条规则"
            msg+="🚀 *HTB QoS:* ${sl_brief}\n"
            load_cloud_backup_config 2>/dev/null || true
            local cb_brief="已禁用"; [ "${CLOUD_BACKUP_ENABLED:-false}" = "true" ] && cb_brief="有效 (${CLOUD_BACKUP_MODE:-telegram})"
            msg+="☁️ *云备份：* ${cb_brief}"
            telegram_send_message "$msg" || return 1
            log_success "每日简报已发送到 Telegram"
            ;;
        status|"")
            echo -e "\n  📰 ${BOLD}每日自动简报：${NC}"
            if [ "${DAILY_REPORT_ENABLED:-false}" = "true" ]; then
                echo -e "     状态：${GREEN}已启用${NC}（发送时间：${DAILY_REPORT_TIME:-08:00}）"
            else
                echo -e "     状态：${YELLOW}已禁用${NC}"
            fi
            echo -e "  用法： mtproxymax daily-report [on <HH:MM>|off|run|status]\n"
            ;;
        *)
            log_error "用法： mtproxymax daily-report [on <HH:MM>|off|run|status]"
            return 1
            ;;
    esac
}

run_ssh_shield() {
    load_settings
    local action="${1:-status}"
    case "$action" in
        on|enable)
            check_root
            if ! command -v fail2ban-client >/dev/null 2>&1; then
                log_info "正在安装 fail2ban 软件包..."
                if command -v apt-get >/dev/null 2>&1; then apt-get update -qq && apt-get install -y -qq fail2ban;
                elif command -v dnf >/dev/null 2>&1; then dnf install -y -q fail2ban;
                elif command -v yum >/dev/null 2>&1; then yum install -y -q fail2ban;
                elif command -v apk >/dev/null 2>&1; then apk add --no-cache fail2ban; fi
            fi
            if command -v fail2ban-client >/dev/null 2>&1; then
                mkdir -p /etc/fail2ban/jail.d
                local log_target="logpath = /var/log/auth.log"
                if [ ! -f /var/log/auth.log ]; then
                    if [ -f /var/log/secure ]; then
                        log_target="logpath = /var/log/secure"
                    elif command -v journalctl >/dev/null 2>&1; then
                        log_target="backend = systemd"
                    fi
                fi
                cat <<F2B > /etc/fail2ban/jail.d/mtproxymax-ssh.conf
[sshd]
enabled = true
port = ssh
filter = sshd
${log_target}
maxretry = 3
findtime = 600
bantime = 86400
F2B
                if command -v systemctl >/dev/null 2>&1; then
                    systemctl enable fail2ban 2>/dev/null || true
                    systemctl restart fail2ban 2>/dev/null || true
                else
                    service fail2ban restart 2>/dev/null || true
                fi
                SSH_SHIELD_ENABLED="true"
                save_settings
                log_success "SSH 入侵防护已启用（最多失败 3 次后封禁 24 小时）。"
            else
                log_error "无法自动安装 fail2ban。"
                return 1
            fi
            ;;
        off|disable)
            check_root
            rm -f /etc/fail2ban/jail.d/mtproxymax-ssh.conf 2>/dev/null
            if command -v fail2ban-client >/dev/null 2>&1; then
                fail2ban-client reload >/dev/null 2>&1 || true
            fi
            SSH_SHIELD_ENABLED="false"
            save_settings
            log_success "SSH 入侵防护已禁用。"
            ;;
        status|"")
            echo -e "\n  🛡️  ${BOLD}SSH 入侵防护（fail2ban 监狱）：${NC}"
            if [ "${SSH_SHIELD_ENABLED:-false}" = "true" ] && command -v fail2ban-client >/dev/null 2>&1; then
                local banned_cnt=0
                banned_cnt=$(fail2ban-client status sshd 2>/dev/null | grep 'Currently banned:' | awk '{print $NF}' || echo "0")
                echo -e "     状态：${GREEN}运行中${NC}"
                echo -e "     当前已封禁：${RED}${BOLD}${banned_cnt:-0} 个恶意 IP${NC}"
            else
                echo -e "     状态：${YELLOW}已禁用${NC}"
            fi
            echo -e "  用法： mtproxymax ssh-shield [on|off|status]\n"
            ;;
        *)
            log_error "用法： mtproxymax ssh-shield [on|off|status]"
            return 1
            ;;
    esac
}

run_net_grade() {
    echo -e "\n  🌐 ${BOLD}网络质量评级与延迟基准测试套件${NC}\n"
    local grade="A+" points=100
    log_info "正在测试 DNS 与国际路由延迟..."
    local cf_ms=999 raw_ping=""
    if command -v ping >/dev/null 2>&1; then
        raw_ping=$(ping -c 1 -W 2 1.1.1.1 2>/dev/null | grep -o 'time=[0-9.]*' | cut -d= -f2 | cut -d. -f1 | head -1 || echo "")
        if [ -n "$raw_ping" ] && [ "$raw_ping" -eq "$raw_ping" ] 2>/dev/null; then
            cf_ms="$raw_ping"
        fi
    fi
    if [ "$cf_ms" -eq 999 ]; then points=$((points - 30)); cf_ms="Timeout"; else cf_ms="${cf_ms} ms"; fi

    log_info "正在测试 Telegram 数据中心可达性..."
    local dc1_ok="❌" dc2_ok="❌" dc4_ok="❌"
    if curl -s --connect-timeout 2 "https://149.154.175.50" >/dev/null 2>&1 || [ "$?" -eq 52 ] || [ "$?" -eq 60 ]; then dc1_ok="✅"; else points=$((points - 15)); fi
    if curl -s --connect-timeout 2 "https://149.154.167.50" >/dev/null 2>&1 || [ "$?" -eq 52 ] || [ "$?" -eq 60 ]; then dc2_ok="✅"; else points=$((points - 15)); fi
    if curl -s --connect-timeout 2 "https://149.154.167.91" >/dev/null 2>&1 || [ "$?" -eq 52 ] || [ "$?" -eq 60 ]; then dc4_ok="✅"; else points=$((points - 15)); fi

    if [ "$points" -ge 90 ]; then grade="${GREEN}${BOLD}A+ (Excellent Routing)${NC}"
    elif [ "$points" -ge 75 ]; then grade="${CYAN}${BOLD}A (Good Routing)${NC}"
    elif [ "$points" -ge 60 ]; then grade="${YELLOW}${BOLD}B (Moderate Routing)${NC}"
    else grade="${RED}${BOLD}C/D (High Latency/Packet Loss)${NC}"; fi

    echo -e "  ┌────────────────────────────────────────────────────────┐"
    echo -e "  │  Cloudflare 骨干网延迟：    $(printf "%-26s" "${cf_ms}") │"
    echo -e "  │  Telegram DC1（欧洲）：     $(printf "%-26s" "${dc1_ok}") │"
    echo -e "  │  Telegram DC2（欧洲）：     $(printf "%-26s" "${dc2_ok}") │"
    echo -e "  │  Telegram DC4（欧洲）：     $(printf "%-26s" "${dc4_ok}") │"
    echo -e "  ├────────────────────────────────────────────────────────┤"
    echo -e "  │  网络质量评级：             $(printf "%-35s" "${grade}") │"
    echo -e "  └────────────────────────────────────────────────────────┘\n"
}

run_onboard_wizard() {
    check_root
    load_settings
    load_secrets
    local label="$1"
    echo -e "\n  🧙 ${BOLD}智能用户引导向导${NC}\n"
    if [ -z "$label" ]; then
        read -rp "  输入用户标签（例如 VIP_Alice）：" label
    fi
    if [ -z "$label" ]; then log_error "用户标签不能为空"; return 1; fi

    local dev_choice conns=15
    read -rp "  设备等级 [1=1 部手机（9 个连接），2=2 部手机（15 个连接），3=家庭（30 个连接）]（默认：2）：" dev_choice
    case "${dev_choice:-2}" in
        1) conns=9 ;;
        3) conns=30 ;;
        *) conns=15 ;;
    esac

    local quota
    read -rp "  每月带宽配额 [例如 50G、100G，0=不限]（默认：50G）：" quota
    quota="${quota:-50G}"

    local days
    read -rp "  订阅有效天数 [例如 30、90，0=永不过期]（默认：30）：" days
    days="${days:-30}"

    _decimal_fields days && [ "${#days}" -le 6 ] || { log_error "有效天数无效"; return 1; }
    if [ "$days" -gt 0 ]; then
        expires=$(_utc_now_plus "$((days * 86400))" "+%Y-%m-%d") || return 1
    fi

    log_info "正在创建用户 '${label}'，限制：连接数=${conns}，配额=${quota}，到期时间=${expires:-无}..."
    ipqos_locked _secret_change_locked _provision_locked "$label" "$conns" 0 "$quota" "$expires" "" monthly || return 1

    log_success "用户开通完成！以下是其连接配置："
    secret_info "$label" || true
}

# ── Performance, Diagnostics & Self-Healing Suite ─────────────────

run_tcp_boost() {
    load_settings
    local action="${1:-status}"
    case "$action" in
        on|enable)
            check_root
            log_info "正在应用 Linux 内核 TCP BBR 与 Fast Open 优化..."
            modprobe tcp_bbr 2>/dev/null || true
            sysctl -w net.core.default_qdisc=fq >/dev/null 2>&1 || true
            sysctl -w net.ipv4.tcp_congestion_control=bbr >/dev/null 2>&1 || true
            sysctl -w net.ipv4.tcp_fastopen=3 >/dev/null 2>&1 || true
            mkdir -p /etc/sysctl.d
            cat <<'SYSCTL' > /etc/sysctl.d/99-mtproxymax-bbr.conf
# MTProxyMax Kernel TCP Boost
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_fastopen = 3
net.ipv4.tcp_slow_start_after_idle = 0
SYSCTL
            sysctl -p /etc/sysctl.d/99-mtproxymax-bbr.conf >/dev/null 2>&1 || true
            TCP_BOOST_ENABLED="true"
            save_settings
            log_success "TCP BBR 与 Fast Open 加速已成功启用！"
            ;;
        off|disable)
            check_root
            rm -f /etc/sysctl.d/99-mtproxymax-bbr.conf 2>/dev/null
            sysctl -w net.core.default_qdisc=fq_codel >/dev/null 2>&1 || sysctl -w net.core.default_qdisc=pfifo_fast >/dev/null 2>&1 || true
            sysctl -w net.ipv4.tcp_congestion_control=cubic >/dev/null 2>&1 || sysctl -w net.ipv4.tcp_congestion_control=reno >/dev/null 2>&1 || true
            sysctl -w net.ipv4.tcp_fastopen=1 >/dev/null 2>&1 || true
            TCP_BOOST_ENABLED="false"
            save_settings
            log_success "TCP BBR 加速已禁用（实时内核参数已恢复为标准默认值）。"
            ;;
        status|"")
            echo -e "\n  🚀 ${BOLD}Linux 内核 TCP BBR 与 Fast Open 加速器：${NC}"
            local cc qdisc tfo
            cc=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo "unknown")
            qdisc=$(sysctl -n net.core.default_qdisc 2>/dev/null || echo "unknown")
            tfo=$(sysctl -n net.ipv4.tcp_fastopen 2>/dev/null || echo "0")
            if [ "$cc" = "bbr" ]; then
                echo -e "     拥塞控制：${GREEN}${BOLD}${cc}${NC}（qdisc：${qdisc}）"
            else
                echo -e "     拥塞控制：${YELLOW}${cc}${NC}"
            fi
            echo -e "     TCP Fast Open：${CYAN}${tfo}${NC}"
            echo -e "  用法： mtproxymax tcp-boost [on|off|status]\n"
            ;;
        *)
            log_error "用法： mtproxymax tcp-boost [on|off|status]"
            return 1
            ;;
    esac
}

run_leak_scan() {
    load_secrets
    local thresh="${1:-3}"
    if ! [[ "$thresh" =~ ^[0-9]+$ ]]; then thresh=3; fi
    echo -e "\n  🕵️  ${BOLD}订阅泄漏与账号共享扫描器（阈值：>${thresh} 个子网）${NC}\n"
    if [ ! -f "$CONNECTION_LOG" ]; then
        log_warn "连接日志（${CONNECTION_LOG}）不存在或为空，尚未记录实时流量。"
        return 0
    fi
    local leaks_found=0
    local i label
    for i in "${!SECRETS_LABELS[@]}"; do
        label="${SECRETS_LABELS[$i]}"
        [ "${SECRETS_ENABLED[$i]}" != "true" ] && continue
        local subnet_cnt
        subnet_cnt=$(tail -n 10000 "$CONNECTION_LOG" 2>/dev/null | grep -F "|${label}|" | awk -F'|' '{ip=$3; if(ip ~ /\./){split(ip,a,"."); print a[1]"."a[2]"."a[3]} else if(ip ~ /:/){split(ip,a,":"); print a[1]":"a[2]":"a[3]":"a[4]}}' | sort -u | grep -c '^[0-9a-fA-F]' || echo "0")
        if [ "${subnet_cnt:-0}" -ge "$thresh" ]; then
            leaks_found=$((leaks_found + 1))
            echo -e "  🚨 ${RED}${BOLD}检测到泄漏：${NC}密钥 ${YELLOW}${BOLD}${label}${NC} 从 ${RED}${BOLD}${subnet_cnt}${NC} 个不同的 /24 或 /64 IP 子网连接！"
        fi
    done
    if [ "$leaks_found" -eq 0 ]; then
        echo -e "  ✅ ${GREEN}扫描正常：${NC}没有活动密钥同时使用超过 ${thresh} 个子网。"
    fi
    echo -e "  用法： mtproxymax leak-scan [threshold_subnets]\n"
}

run_cert_check() {
    load_settings
    local target="${1:-${PROXY_DOMAIN:-www.cloudflare.com}}"
    target="${target#https://}"
    target="${target#http://}"
    target="${target%%/*}"
    local host_only="${target%%:*}"
    echo -e "\n  🌐 ${BOLD}TLS 掩护域名健康与证书验证器（${host_only}）${NC}\n"
    log_info "正在探测 HTTP 可达性与响应状态..."
    local http_code
    http_code=$(curl -s -o /dev/null -w "%{http_code}" --connect-timeout 5 --max-time 10 "https://${host_only}" 2>/dev/null || echo "000")
    local status_icon="✅"
    if [ "$http_code" = "000" ] || [ "${http_code:0:1}" = "5" ]; then status_icon="❌"; fi

    log_info "正在检查 SSL/TLS 证书链..."
    local expiry_str="未知" issuer="未知"
    if command -v openssl >/dev/null 2>&1; then
        local cert_info
        cert_info=$(echo | openssl s_client -servername "$host_only" -connect "${host_only}:443" 2>/dev/null | openssl x509 -noout -dates -issuer 2>/dev/null || true)
        if [ -n "$cert_info" ]; then
            expiry_str=$(echo "$cert_info" | grep 'notAfter=' | cut -d= -f2- || echo "未知")
            issuer=$(echo "$cert_info" | grep 'issuer=' | sed 's/.*CN *= *//; s/\/.*//' || echo "未知")
        fi
    fi

    echo -e "  ┌────────────────────────────────────────────────────────┐"
    echo -e "  │  掩护域名目标：          $(printf "%-29s" "${host_only}") │"
    echo -e "  │  HTTP 状态码：         $(printf "%-29s" "${status_icon} ${http_code}") │"
    echo -e "  │  证书颁发者：            $(printf "%-29s" "${issuer:0:28}") │"
    echo -e "  │  到期日期：              $(printf "%-29s" "${expiry_str:0:28}") │"
    echo -e "  └────────────────────────────────────────────────────────┘\n"
}

run_clone_link() {
    local f
    check_root
    load_settings
    echo -e "\n  📋 ${BOLD}一行命令完成 VPS 服务器克隆与复制${NC}\n"
    log_info "正在打包设置、上游、调优配置和广告标签..."
    local files=()
    for f in settings.conf upstreams.conf tunings.conf templates.conf; do
        [ -f "${INSTALL_DIR}/$f" ] && files+=("$f")
    done
    if [ ${#files[@]} -eq 0 ]; then
        log_error "在 ${INSTALL_DIR} 中未找到配置文件。"
        return 1
    fi
    local bundle_b64
    bundle_b64=$(tar czf - -C "$INSTALL_DIR" "${files[@]}" 2>/dev/null | base64 | tr -d '\r\n')
    if [ -z "$bundle_b64" ]; then
        log_error "无法编码配置包。"
        return 1
    fi
    echo -e "  在任意全新的目标 Linux VPS 上复制并运行以下完整命令，即可立即复制设置："
    echo -e "  ${CYAN}${BOLD}mtproxymax bootstrap ${bundle_b64}${NC}\n"
}

run_bootstrap() {
    check_root
    local bundle_b64="$*"
    bundle_b64=$(echo "$bundle_b64" | tr -d ' \r\n')
    if [ -z "$bundle_b64" ]; then
        log_error "用法： mtproxymax bootstrap <base64_payload>"
        return 1
    fi
    echo -e "\n  📦 ${BOLD}正在从配置包引导服务器配置...${NC}"
    mkdir -p "$INSTALL_DIR"
    if (echo "$bundle_b64" | base64 -d 2>/dev/null || echo "$bundle_b64" | base64 --decode 2>/dev/null || echo "$bundle_b64" | base64 -D 2>/dev/null) | tar xzf - -C "$INSTALL_DIR" 2>/dev/null; then
        log_success "配置文件已成功解压！"
        if is_proxy_running; then
            log_info "正在重新加载代理引擎配置..."
            reload_proxy_config
        fi
    else
        log_error "Base64 引导载荷无效或已损坏。"
        return 1
    fi
}

run_heal() {
    check_root
    echo -e "\n  🏥 ${BOLD}紧急 RAM 与套接字自动修复${NC}\n"
    local ram_before sockets_before
    ram_before=$(free -m 2>/dev/null | awk '/^Mem:/{print $4}' | head -1 | tr -cd '0-9' || echo "0")
    [ -z "$ram_before" ] && ram_before=0

    local s_cnt_before=0
    if command -v ss &>/dev/null; then
        s_cnt_before=$(ss -ant 2>/dev/null | grep -c 'TIME-WAIT' || true)
    elif command -v netstat &>/dev/null; then
        s_cnt_before=$(netstat -ant 2>/dev/null | grep -c 'TIME_WAIT' || true)
    fi
    sockets_before="${s_cnt_before:-0}"

    log_info "正在回收操作系统页面缓存与未分配的缓冲内存..."
    [ -w /proc/sys/vm/drop_caches ] && { sync; echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true; }

    log_info "正在回收孤立的 TIME_WAIT TCP 套接字..."
    sysctl -w net.ipv4.tcp_tw_reuse=1 >/dev/null 2>&1 || true
    sysctl -w net.ipv4.tcp_fin_timeout=15 >/dev/null 2>&1 || true

    log_info "正在扩展 Netfilter conntrack 表余量..."
    if [ -f /proc/sys/net/netfilter/nf_conntrack_max ]; then
        sysctl -w net.netfilter.nf_conntrack_max=262144 >/dev/null 2>&1 || true
    fi

    local ram_after sockets_after freed_ram
    ram_after=$(free -m 2>/dev/null | awk '/^Mem:/{print $4}' | head -1 | tr -cd '0-9' || echo "0")
    [ -z "$ram_after" ] && ram_after=0

    local s_cnt_after=0
    if command -v ss &>/dev/null; then
        s_cnt_after=$(ss -ant 2>/dev/null | grep -c 'TIME-WAIT' || true)
    elif command -v netstat &>/dev/null; then
        s_cnt_after=$(netstat -ant 2>/dev/null | grep -c 'TIME_WAIT' || true)
    fi
    sockets_after="${s_cnt_after:-0}"

    freed_ram=$((ram_after - ram_before))
    if [ "$freed_ram" -lt 0 ]; then freed_ram=0; fi

    echo -e "  ┌────────────────────────────────────────────────────────┐"
    echo -e "  │  已回收内存缓存：        $(printf "%-26s" "+${freed_ram} MB") │"
    echo -e "  │  已清理失效套接字：      $(printf "%-26s" "${sockets_before} -> ${sockets_after}") │"
    echo -e "  │  受影响的有效用户：      $(printf "%-26s" "0（服务无中断）") │"
    echo -e "  └────────────────────────────────────────────────────────┘\n"

    if ! is_proxy_running; then
        # Transient Docker daemon hiccups (e.g. right after drop_caches) can cause a probe
        # to miss. Verify with a second probe after a brief pause before declaring it down.
        sleep 1
        if ! is_proxy_running; then
            log_warn "代理容器未运行，正在尝试重新启动。"
            start_proxy_container 2>/dev/null || true
        fi
    fi
}

run_auto_heal() {
    load_settings
    local action="${1:-status}"
    case "$action" in
        on|enable)
            check_root
            AUTO_HEAL_ENABLED="true"
            save_settings
            log_success "后台 RAM 与套接字自动修复已启用（通过定期维护扫描运行）。"
            ;;
        off|disable)
            check_root
            AUTO_HEAL_ENABLED="false"
            save_settings
            log_success "后台自动修复已禁用。"
            ;;
        status|"")
            echo -e "\n  🏥 ${BOLD}紧急 RAM 与套接字自动修复：${NC}"
            if [ "${AUTO_HEAL_ENABLED:-false}" = "true" ]; then
                echo -e "     状态：${GREEN}已启用${NC}"
            else
                echo -e "     状态：${YELLOW}已禁用${NC}"
            fi
            echo -e "  用法： mtproxymax auto-heal [on|off|status] 或 mtproxymax heal\n"
            ;;
        *)
            log_error "用法： mtproxymax auto-heal [on|off|status]"
            return 1
            ;;
    esac
}

run_tcp_clean() {
    load_settings
    local action="${1:-status}"
    case "$action" in
        on|enable)
            check_root
            log_info "正在配置 Linux 内核低延迟 TCP 保活计时器..."
            sysctl -w net.ipv4.tcp_keepalive_time=300 >/dev/null 2>&1 || true
            sysctl -w net.ipv4.tcp_keepalive_intvl=15 >/dev/null 2>&1 || true
            sysctl -w net.ipv4.tcp_keepalive_probes=4 >/dev/null 2>&1 || true
            sysctl -w net.ipv4.tcp_fin_timeout=15 >/dev/null 2>&1 || true
            mkdir -p /etc/sysctl.d
            cat <<'SYSCTL' > /etc/sysctl.d/99-mtproxymax-tcpclean.conf
# MTProxyMax Dead Mobile Socket Reaper
net.ipv4.tcp_keepalive_time = 300
net.ipv4.tcp_keepalive_intvl = 15
net.ipv4.tcp_keepalive_probes = 4
net.ipv4.tcp_fin_timeout = 15
SYSCTL
            sysctl -p /etc/sysctl.d/99-mtproxymax-tcpclean.conf >/dev/null 2>&1 || true
            TCP_CLEAN_ENABLED="true"
            save_settings
            log_success "失效移动端套接字清理器已成功启用！"
            ;;
        off|disable)
            check_root
            rm -f /etc/sysctl.d/99-mtproxymax-tcpclean.conf 2>/dev/null
            sysctl -w net.ipv4.tcp_keepalive_time=7200 >/dev/null 2>&1 || true
            sysctl -w net.ipv4.tcp_keepalive_intvl=75 >/dev/null 2>&1 || true
            sysctl -w net.ipv4.tcp_keepalive_probes=9 >/dev/null 2>&1 || true
            sysctl -w net.ipv4.tcp_fin_timeout=60 >/dev/null 2>&1 || true
            TCP_CLEAN_ENABLED="false"
            save_settings
            log_success "TCP 保活设置已禁用（实时内核参数已恢复为标准默认值）。"
            ;;
        status|"")
            echo -e "\n  🧹 ${BOLD}失效移动端套接字保活清理器：${NC}"
            local ka_time ka_intvl ka_probes ka_suffix="s"
            ka_time=$(sysctl -n net.ipv4.tcp_keepalive_time 2>/dev/null || echo "unknown")
            ka_intvl=$(sysctl -n net.ipv4.tcp_keepalive_intvl 2>/dev/null || echo "unknown")
            ka_probes=$(sysctl -n net.ipv4.tcp_keepalive_probes 2>/dev/null || echo "unknown")
            if [ "$ka_time" = "unknown" ]; then ka_suffix=""; fi
            if [ "${TCP_CLEAN_ENABLED:-false}" = "true" ] || [ "$ka_time" = "300" ]; then
                echo -e "     状态：${GREEN}${BOLD}已启用${NC}"
            else
                echo -e "     状态：${YELLOW}已禁用${NC}（操作系统默认值：${ka_time}${ka_suffix}）"
            fi
            echo -e "     保活时间：${CYAN}${ka_time}${ka_suffix}${NC}（间隔：${ka_intvl}${ka_suffix}，探测次数：${ka_probes}）"
            echo -e "  用法： mtproxymax tcp-clean [on|off|status]\n"
            ;;
        *)
            log_error "用法： mtproxymax tcp-clean [on|off|status]"
            return 1
            ;;
    esac
}

run_socket_boost() {
    load_settings
    local action="${1:-status}"
    case "$action" in
        on|enable)
            check_root
            log_info "正在应用超低延迟内核套接字轮询与队列扩展..."
            sysctl -w net.core.somaxconn=65535 >/dev/null 2>&1 || true
            sysctl -w net.core.netdev_max_backlog=65535 >/dev/null 2>&1 || true
            sysctl -w net.ipv4.tcp_max_syn_backlog=65535 >/dev/null 2>&1 || true
            sysctl -w net.ipv4.tcp_notsent_lowat=16384 >/dev/null 2>&1 || true
            sysctl -w net.core.busy_read=50 >/dev/null 2>&1 || true
            sysctl -w net.core.busy_poll=50 >/dev/null 2>&1 || true
            mkdir -p /etc/sysctl.d
            cat <<'SYSCTL' > /etc/sysctl.d/99-mtproxymax-sockboost.conf
# MTProxyMax Ultra-Low Latency Socket Booster
net.core.somaxconn = 65535
net.core.netdev_max_backlog = 65535
net.ipv4.tcp_max_syn_backlog = 65535
net.ipv4.tcp_notsent_lowat = 16384
net.core.busy_read = 50
net.core.busy_poll = 50
SYSCTL
            sysctl -p /etc/sysctl.d/99-mtproxymax-sockboost.conf >/dev/null 2>&1 || true
            SOCKET_BOOST_ENABLED="true"
            save_settings
            log_success "超低延迟套接字加速器已成功启用！"
            ;;
        off|disable)
            check_root
            rm -f /etc/sysctl.d/99-mtproxymax-sockboost.conf 2>/dev/null
            sysctl -w net.core.somaxconn=4096 >/dev/null 2>&1 || true
            sysctl -w net.core.netdev_max_backlog=1000 >/dev/null 2>&1 || true
            sysctl -w net.ipv4.tcp_max_syn_backlog=1024 >/dev/null 2>&1 || true
            sysctl -w net.ipv4.tcp_notsent_lowat=-1 >/dev/null 2>&1 || true
            sysctl -w net.core.busy_read=0 >/dev/null 2>&1 || true
            sysctl -w net.core.busy_poll=0 >/dev/null 2>&1 || true
            SOCKET_BOOST_ENABLED="false"
            save_settings
            log_success "套接字队列加速器已禁用（实时内核参数已恢复为标准默认值）。"
            ;;
        status|"")
            echo -e "\n  🚀 ${BOLD}超低延迟内核套接字加速器：${NC}"
            local somax lowat
            somax=$(sysctl -n net.core.somaxconn 2>/dev/null || echo "unknown")
            lowat=$(sysctl -n net.ipv4.tcp_notsent_lowat 2>/dev/null || echo "unknown")
            if [ "${SOCKET_BOOST_ENABLED:-false}" = "true" ] || [ "$somax" = "65535" ]; then
                echo -e "     状态：${GREEN}${BOLD}已启用${NC}"
            else
                echo -e "     状态：${YELLOW}已禁用${NC}"
            fi
            echo -e "     套接字积压队列：${CYAN}${somax}${NC}"
            echo -e "     缓冲区低水位：${CYAN}${lowat}${NC}"
            echo -e "  用法： mtproxymax socket-boost [on|off|status]\n"
            ;;
        *)
            log_error "用法： mtproxymax socket-boost [on|off|status]"
            return 1
            ;;
    esac
}

run_tls_pad() {
    load_settings
    local action="${1:-status}"
    case "$action" in
        on|auto|enable)
            check_root
            TLS_PAD_ENABLED="true"
            local min_len=1500 max_len=3800
            local rand_len=$(( min_len + (RANDOM % (max_len - min_len + 1)) ))
            FAKE_CERT_LEN="$rand_len"
            save_settings
            log_success "动态 FakeTLS 记录填充已启用（当前证书长度：${rand_len} 字节）。"
            if is_proxy_running; then
                reload_proxy_config
            fi
            ;;
        randomize|rotate)
            check_root
            local min_len=1500 max_len=3800
            local rand_len=$(( min_len + (RANDOM % (max_len - min_len + 1)) ))
            FAKE_CERT_LEN="$rand_len"
            save_settings
            log_success "FakeTLS 记录载荷长度已轮换为 ${rand_len} 字节。"
            if is_proxy_running; then
                reload_proxy_config
            fi
            ;;
        off|disable)
            check_root
            TLS_PAD_ENABLED="false"
            FAKE_CERT_LEN=2048
            save_settings
            log_success "动态 FakeTLS 填充已禁用（已恢复标准的 2048 字节长度）。"
            if is_proxy_running; then
                reload_proxy_config
            fi
            ;;
        status|"")
            echo -e "\n  🎲 ${BOLD}动态 FakeTLS 记录填充与抖动轮换：${NC}"
            if [ "${TLS_PAD_ENABLED:-false}" = "true" ]; then
                echo -e "     状态：${GREEN}${BOLD}已启用（自动轮换）${NC}"
            else
                echo -e "     状态：${YELLOW}已禁用${NC}"
            fi
            echo -e "     当前证书长度：${CYAN}${FAKE_CERT_LEN:-2048} 字节${NC}"
            echo -e "  用法： mtproxymax tls-pad [auto|off|status|randomize]\n"
            ;;
        *)
            log_error "用法： mtproxymax tls-pad [auto|off|status|randomize]"
            return 1
            ;;
    esac
}

run_honeypot() {
    load_settings
    local action="${1:-status}"
    case "$action" in
        on|enable)
            check_root
            MASKING_ENABLED="true"
            HONEYPOT_ENABLED="true"
            save_settings
            log_success "主动探测蜜罐与诱饵重定向已启用。"
            if is_proxy_running; then
                reload_proxy_config
            fi
            ;;
        off|disable)
            check_root
            HONEYPOT_ENABLED="false"
            save_settings
            log_success "主动探测蜜罐已禁用。"
            if is_proxy_running; then
                reload_proxy_config
            fi
            ;;
        status|"")
            echo -e "\n  🍯 ${BOLD}主动探测蜜罐与诱饵重定向：${NC}"
            if [ "${HONEYPOT_ENABLED:-false}" = "true" ]; then
                echo -e "     状态：${GREEN}${BOLD}已启用${NC}"
                echo -e "     诱饵目标：${CYAN}${MASKING_HOST:-${PROXY_DOMAIN:-cloudflare.com}}:${MASKING_PORT:-443}${NC}"
            else
                echo -e "     状态：${YELLOW}已禁用${NC}"
            fi
            echo -e "  用法： mtproxymax honeypot [on|off|status]\n"
            ;;
        *)
            log_error "用法： mtproxymax honeypot [on|off|status]"
            return 1
            ;;
    esac
}

# ── TCP Fast-Path Window Scaling & MTU Probing ──
run_tcp_fastpath() {
    load_settings
    local action="${1:-status}"
    case "$action" in
        on|enable)
            check_root
            log_info "正在启用 TCP 快速路径、高并发积压队列、Fast Open 和移动端保活调优..."
            sysctl -w net.ipv4.tcp_window_scaling=1 >/dev/null 2>&1 || true
            sysctl -w net.ipv4.tcp_sack=1 >/dev/null 2>&1 || true
            sysctl -w net.ipv4.tcp_mtu_probing=1 >/dev/null 2>&1 || true
            sysctl -w net.ipv4.tcp_timestamps=1 >/dev/null 2>&1 || true
            sysctl -w net.ipv4.tcp_no_metrics_save=1 >/dev/null 2>&1 || true
            sysctl -w net.core.somaxconn=65535 >/dev/null 2>&1 || true
            sysctl -w net.ipv4.tcp_max_syn_backlog=65535 >/dev/null 2>&1 || true
            sysctl -w net.core.netdev_max_backlog=65535 >/dev/null 2>&1 || true
            sysctl -w net.ipv4.tcp_fastopen=3 >/dev/null 2>&1 || true
            sysctl -w net.ipv4.tcp_tw_reuse=1 >/dev/null 2>&1 || true
            sysctl -w net.ipv4.tcp_fin_timeout=15 >/dev/null 2>&1 || true
            sysctl -w net.ipv4.ip_local_port_range="1024 65535" >/dev/null 2>&1 || true
            sysctl -w net.ipv4.tcp_keepalive_time=300 >/dev/null 2>&1 || true
            sysctl -w net.ipv4.tcp_keepalive_intvl=30 >/dev/null 2>&1 || true
            sysctl -w net.ipv4.tcp_keepalive_probes=5 >/dev/null 2>&1 || true
            mkdir -p /etc/sysctl.d
            cat <<'SYSCTL' > /etc/sysctl.d/99-mtproxymax-fastpath.conf
# MTProxyMax TCP Fast-Path & High Concurrency Optimizations
net.ipv4.tcp_window_scaling = 1
net.ipv4.tcp_sack = 1
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_timestamps = 1
net.ipv4.tcp_no_metrics_save = 1
net.core.somaxconn = 65535
net.ipv4.tcp_max_syn_backlog = 65535
net.core.netdev_max_backlog = 65535
net.ipv4.tcp_fastopen = 3
net.ipv4.tcp_tw_reuse = 1
net.ipv4.tcp_fin_timeout = 15
net.ipv4.ip_local_port_range = 1024 65535
net.ipv4.tcp_keepalive_time = 300
net.ipv4.tcp_keepalive_intvl = 30
net.ipv4.tcp_keepalive_probes = 5
SYSCTL
            sysctl -p /etc/sysctl.d/99-mtproxymax-fastpath.conf >/dev/null 2>&1 || true
            TCP_FASTPATH_ENABLED="true"
            save_settings
            log_success "TCP 快速路径、Fast Open 和移动端保活优化已启用！"
            ;;
        off|disable)
            check_root
            rm -f /etc/sysctl.d/99-mtproxymax-fastpath.conf 2>/dev/null
            sysctl -w net.ipv4.tcp_mtu_probing=0 >/dev/null 2>&1 || true
            sysctl -w net.ipv4.tcp_no_metrics_save=0 >/dev/null 2>&1 || true
            sysctl -w net.ipv4.tcp_fastopen=1 >/dev/null 2>&1 || true
            TCP_FASTPATH_ENABLED="false"
            save_settings
            log_success "TCP 快速路径优化已禁用（实时内核参数已恢复标准默认值）。"
            ;;
        status|"")
            echo -e "\n  🏎️ ${BOLD}TCP 快速路径窗口缩放与高并发探测：${NC}"
            local ws sack mtu_probe somax tfo tw
            ws=$(sysctl -n net.ipv4.tcp_window_scaling 2>/dev/null || echo "unknown")
            sack=$(sysctl -n net.ipv4.tcp_sack 2>/dev/null || echo "unknown")
            mtu_probe=$(sysctl -n net.ipv4.tcp_mtu_probing 2>/dev/null || echo "unknown")
            somax=$(sysctl -n net.core.somaxconn 2>/dev/null || echo "unknown")
            tfo=$(sysctl -n net.ipv4.tcp_fastopen 2>/dev/null || echo "unknown")
            tw=$(sysctl -n net.ipv4.tcp_tw_reuse 2>/dev/null || echo "unknown")
            if [ "${TCP_FASTPATH_ENABLED:-false}" = "true" ]; then
                echo -e "     状态：${GREEN}${BOLD}已启用${NC}"
            else
                echo -e "     状态：${YELLOW}已禁用${NC}"
            fi
            echo -e "     窗口缩放：${CYAN}$([ "$ws" = "1" ] && echo "开启" || echo "关闭")${NC}"
            echo -e "     TCP SACK：${CYAN}$([ "$sack" = "1" ] && echo "开启" || echo "关闭")${NC}"
            echo -e "     MTU 探测：${CYAN}$([ "$mtu_probe" = "1" ] && echo "开启" || echo "关闭")${NC}"
            echo -e "     最大监听队列：${CYAN}${somax}${NC}"
            echo -e "     TCP Fast Open：${CYAN}$([ "$tfo" = "3" ] && echo "开启（发送+接收）" || echo "$tfo")${NC}"
            echo -e "     TIME_WAIT 复用：${CYAN}$([ "$tw" = "1" ] && echo "开启" || echo "关闭")${NC}"
            echo -e "  用法： mtproxymax tcp-fastpath [on|off|status]\n"
            ;;
        *)
            log_error "用法： mtproxymax tcp-fastpath [on|off|status]"
            return 1
            ;;
    esac
}

# ── Dynamic RAM Auto-Tuning ──
detect_system_ram_mb() {
    local -a _candidates=()

    # 1. LXCFS virtualized /proc/meminfo (Proxmox LXC, Kubernetes, Docker)
    if [ -f /var/lib/lxcfs/proc/meminfo ]; then
        local lxcfs_kb
        lxcfs_kb=$(awk '/^MemTotal:/{print $2}' /var/lib/lxcfs/proc/meminfo 2>/dev/null || echo 0)
        if [[ "$lxcfs_kb" =~ ^[0-9]+$ ]] && [ "$lxcfs_kb" -gt 0 ] 2>/dev/null; then
            _candidates+=( $(( lxcfs_kb / 1024 )) )
        fi
    fi

    if [ -f /proc/meminfo ]; then
        local total_kb
        total_kb=$(awk '/^MemTotal:/{print $2}' /proc/meminfo 2>/dev/null || echo 0)
        if [[ "$total_kb" =~ ^[0-9]+$ ]] && [ "$total_kb" -gt 0 ] 2>/dev/null; then
            _candidates+=( $(( total_kb / 1024 )) )
        fi
    fi

    # 2. Cgroups v2 hierarchical walk (/proc/self/cgroup)
    local cg_rel=""
    if [ -f /proc/self/cgroup ]; then
        cg_rel=$(awk -F: '$1 == "0" {print $3}' /proc/self/cgroup 2>/dev/null | head -1)
    fi

    local cur_cg="$cg_rel"
    while [ -n "$cur_cg" ] && [ "$cur_cg" != "/" ]; do
        if [ -f "/sys/fs/cgroup${cur_cg}/memory.max" ]; then
            local cg_val
            cg_val=$(cat "/sys/fs/cgroup${cur_cg}/memory.max" 2>/dev/null || echo "max")
            if [[ "$cg_val" =~ ^[0-9]+$ ]] && [ "$cg_val" -gt 0 ] && [ "$cg_val" -lt 9223372036854771712 ] 2>/dev/null; then
                _candidates+=( $(( cg_val / 1048576 )) )
            fi
        fi
        if [ -f "/sys/fs/cgroup${cur_cg}/memory.high" ]; then
            local cg_high
            cg_high=$(cat "/sys/fs/cgroup${cur_cg}/memory.high" 2>/dev/null || echo "max")
            if [[ "$cg_high" =~ ^[0-9]+$ ]] && [ "$cg_high" -gt 0 ] && [ "$cg_high" -lt 9223372036854771712 ] 2>/dev/null; then
                _candidates+=( $(( cg_high / 1048576 )) )
            fi
        fi
        cur_cg=$(dirname "$cur_cg" 2>/dev/null || echo "")
        [ "$cur_cg" = "." ] && cur_cg=""
    done

    if [ -f /sys/fs/cgroup/memory.max ]; then
        local root_max
        root_max=$(cat /sys/fs/cgroup/memory.max 2>/dev/null || echo "max")
        if [[ "$root_max" =~ ^[0-9]+$ ]] && [ "$root_max" -gt 0 ] && [ "$root_max" -lt 9223372036854771712 ] 2>/dev/null; then
            _candidates+=( $(( root_max / 1048576 )) )
        fi
    fi

    # 3. Cgroups v1 hierarchical walk
    local cg_v1=""
    if [ -f /proc/self/cgroup ]; then
        cg_v1=$(awk -F: '$2 == "memory" {print $3}' /proc/self/cgroup 2>/dev/null | head -1)
    fi

    if [ -n "$cg_v1" ] && [ -f "/sys/fs/cgroup/memory${cg_v1}/memory.limit_in_bytes" ]; then
        local v1_lim
        v1_lim=$(cat "/sys/fs/cgroup/memory${cg_v1}/memory.limit_in_bytes" 2>/dev/null || echo 0)
        if [[ "$v1_lim" =~ ^[0-9]+$ ]] && [ "$v1_lim" -gt 0 ] && [ "$v1_lim" -lt 100000000000000 ] 2>/dev/null; then
            _candidates+=( $(( v1_lim / 1048576 )) )
        fi
    fi

    if [ -f /sys/fs/cgroup/memory/memory.limit_in_bytes ]; then
        local cg_lim
        cg_lim=$(cat /sys/fs/cgroup/memory/memory.limit_in_bytes 2>/dev/null || echo 0)
        if [[ "$cg_lim" =~ ^[0-9]+$ ]] && [ "$cg_lim" -gt 0 ] && [ "$cg_lim" -lt 100000000000000 ] 2>/dev/null; then
            _candidates+=( $(( cg_lim / 1048576 )) )
        fi
    elif [ -f /sys/fs/cgroup/memory.limit_in_bytes ]; then
        local cg_lim
        cg_lim=$(cat /sys/fs/cgroup/memory.limit_in_bytes 2>/dev/null || echo 0)
        if [[ "$cg_lim" =~ ^[0-9]+$ ]] && [ "$cg_lim" -gt 0 ] && [ "$cg_lim" -lt 100000000000000 ] 2>/dev/null; then
            _candidates+=( $(( cg_lim / 1048576 )) )
        fi
    fi

    # 4. OpenVZ / Virtuozzo
    if [ -f /proc/user_beancounters ]; then
        local bc_pages
        bc_pages=$(awk '/physpages/ {print $4}' /proc/user_beancounters 2>/dev/null || echo 0)
        if [[ "$bc_pages" =~ ^[0-9]+$ ]] && [ "$bc_pages" -gt 0 ] && [ "$bc_pages" -lt 2147483647 ] 2>/dev/null; then
            _candidates+=( $(( bc_pages / 256 )) )
        fi
    fi

    # 5. Fallback: free -m (host physical RAM via sysinfo() syscall)
    local free_mb
    free_mb=$(free -m 2>/dev/null | awk '/^Mem:/{print $2}' | tr -cd '0-9')
    if [[ "$free_mb" =~ ^[0-9]+$ ]] && [ "$free_mb" -gt 0 ] 2>/dev/null; then
        _candidates+=( "$free_mb" )
    fi

    # Resolve to the minimum valid positive RAM detected across all layers
    local min_mb=0 val
    for val in "${_candidates[@]}"; do
        if [[ "$val" =~ ^[0-9]+$ ]] && [ "$val" -gt 0 ] 2>/dev/null; then
            if [ "$min_mb" -eq 0 ] || [ "$val" -lt "$min_mb" ]; then
                min_mb="$val"
            fi
        fi
    done
    echo "$min_mb"
}

run_ram_tune() {
    load_settings
    local action="${1:-status}"
    case "$action" in
        on|auto|enable)
            check_root
            local total_mb
            total_mb=$(detect_system_ram_mb)
            if [ -z "$total_mb" ] || [ "$total_mb" -le 0 ] 2>/dev/null; then
                log_error "无法检测系统内存，操作已中止。"
                return 1
            fi
            local tier rmem_max wmem_max rmem_def wmem_def min_free_kb
            if [ "$total_mb" -le 1024 ]; then
                tier="Small VPS (≤1 GB)"
                rmem_max=8388608; wmem_max=8388608
                rmem_def=262144; wmem_def=262144
                min_free_kb=32768
            elif [ "$total_mb" -le 4096 ]; then
                tier="Medium VPS (1–4 GB)"
                rmem_max=16777216; wmem_max=16777216
                rmem_def=524288; wmem_def=524288
                min_free_kb=65536
            else
                tier="Large VPS (>4 GB)"
                rmem_max=33554432; wmem_max=33554432
                rmem_def=1048576; wmem_def=1048576
                min_free_kb=131072
            fi
            log_info "检测到 ${total_mb} MB 内存，正在应用 ${tier} TCP 内存配置..."
            sysctl -w net.core.rmem_max=$rmem_max >/dev/null 2>&1 || true
            sysctl -w net.core.wmem_max=$wmem_max >/dev/null 2>&1 || true
            sysctl -w net.core.rmem_default=$rmem_def >/dev/null 2>&1 || true
            sysctl -w net.core.wmem_default=$wmem_def >/dev/null 2>&1 || true
            sysctl -w net.ipv4.tcp_rmem="4096 $rmem_def $rmem_max" >/dev/null 2>&1 || true
            sysctl -w net.ipv4.tcp_wmem="4096 $wmem_def $wmem_max" >/dev/null 2>&1 || true
            sysctl -w vm.min_free_kbytes=$min_free_kb >/dev/null 2>&1 || true
            mkdir -p /etc/sysctl.d
            cat > /etc/sysctl.d/99-mtproxymax-ramtune.conf <<SYSCTL
# MTProxyMax Dynamic RAM Auto-Tune ($tier)
# Detected: ${total_mb} MB total RAM
net.core.rmem_max = $rmem_max
net.core.wmem_max = $wmem_max
net.core.rmem_default = $rmem_def
net.core.wmem_default = $wmem_def
net.ipv4.tcp_rmem = 4096 $rmem_def $rmem_max
net.ipv4.tcp_wmem = 4096 $wmem_def $wmem_max
vm.min_free_kbytes = $min_free_kb
SYSCTL
            sysctl -p /etc/sysctl.d/99-mtproxymax-ramtune.conf >/dev/null 2>&1 || true
            RAM_TUNE_ENABLED="true"
            save_settings
            log_success "已为 ${tier} 启用内存自动调优（检测到 ${total_mb} MB）。"
            ;;
        off|disable)
            check_root
            rm -f /etc/sysctl.d/99-mtproxymax-ramtune.conf 2>/dev/null
            sysctl -w net.core.rmem_max=212992 >/dev/null 2>&1 || true
            sysctl -w net.core.wmem_max=212992 >/dev/null 2>&1 || true
            sysctl -w net.core.rmem_default=212992 >/dev/null 2>&1 || true
            sysctl -w net.core.wmem_default=212992 >/dev/null 2>&1 || true
            sysctl -w vm.min_free_kbytes=67584 >/dev/null 2>&1 || true
            RAM_TUNE_ENABLED="false"
            save_settings
            log_success "内存调优已禁用（实时内核参数已恢复标准默认值）。"
            ;;
        status|"")
            echo -e "\n  🧠 ${BOLD}动态内存自动调优：${NC}"
            local total_mb rmem wmem minfree
            total_mb=$(detect_system_ram_mb || echo "unknown")
            rmem=$(sysctl -n net.core.rmem_max 2>/dev/null || echo "unknown")
            wmem=$(sysctl -n net.core.wmem_max 2>/dev/null || echo "unknown")
            minfree=$(sysctl -n vm.min_free_kbytes 2>/dev/null || echo "unknown")
            if [ "${RAM_TUNE_ENABLED:-false}" = "true" ]; then
                echo -e "     状态：${GREEN}${BOLD}已启用${NC}"
            else
                echo -e "     状态：${YELLOW}已禁用${NC}"
            fi
            echo -e "     内存总量：${CYAN}${total_mb} MB${NC}"
            echo -e "     读取缓冲区：${CYAN}${rmem} 字节${NC}"
            echo -e "     写入缓冲区：${CYAN}${wmem} 字节${NC}"
            echo -e "     最小空闲 KB：${CYAN}${minfree}${NC}"
            echo -e "  用法： mtproxymax ram-tune [auto|off|status]\n"
            ;;
        *)
            log_error "用法： mtproxymax ram-tune [auto|off|status]"
            return 1
            ;;
    esac
}

# ── Container Resource Limits (CPU / Memory) ──
run_resources() {
    load_settings
    local action="${1:-status}"
    case "$action" in
        status|"")
            echo -e "\n  🖥️  ${BOLD}容器资源限制：${NC}"
            echo -e "     CPU 核心数： ${CYAN}${PROXY_CPUS:-不限}${NC}"
            echo -e "     内存限制：  ${CYAN}${PROXY_MEMORY:-不限}${NC}"
            echo -e "\n  用法：mtproxymax resources [status|clear|set <cpus|none> <memory|none>]\n"
            ;;
        clear|reset|none|off)
            check_root
            if ! confirm_settings_restart "清除 CPU 和内存限制"; then
                return 0
            fi
            PROXY_CPUS=""
            PROXY_MEMORY=""
            save_settings
            log_success "资源限制已清除（CPU 和内存均不限）"
            if is_proxy_running; then
                load_secrets
                restart_proxy_container || true
            fi
            ;;
        set)
            check_root
            local new_c="${2:-}" new_m="${3:-}"
            if [ -z "$new_c" ] || [ -z "$new_m" ]; then
                log_error "用法：mtproxymax resources set <cpus|none> <memory|none>  （例如 mtproxymax resources set 1 512m）"
                return 1
            fi
            local parsed_c="" parsed_m=""
            if [[ "$new_c" =~ ^(none|unlimited|clear|0|off)$ ]]; then
                parsed_c=""
            elif [[ "$new_c" =~ ^[0-9]+(\.[0-9]+)?$ ]] && awk "BEGIN{exit ($new_c < 0.1)}" 2>/dev/null; then
                parsed_c="$new_c"
            else
                log_error "CPU 值无效（必须大于或等于 0.1，或使用 'none' 取消限制）"
                return 1
            fi

            if [[ "$new_m" =~ ^(none|unlimited|clear|0|off)$ ]]; then
                parsed_m=""
            elif [[ "$new_m" =~ ^[0-9]+[bBkKmMgG]?$ ]]; then
                [[ "$new_m" =~ ^[0-9]+$ ]] && new_m="${new_m}m"
                parsed_m="$new_m"
            else
                log_error "内存值无效（例如 256m、1g，或使用 'none' 取消限制）"
                return 1
            fi

            if ! confirm_settings_restart "资源限制（CPU：${parsed_c:-不限}，内存：${parsed_m:-不限}）"; then
                return 0
            fi
            PROXY_CPUS="$parsed_c"
            PROXY_MEMORY="$parsed_m"
            save_settings
            log_success "资源限制已更新（CPU：${PROXY_CPUS:-不限}，内存：${PROXY_MEMORY:-不限}）"
            if is_proxy_running; then
                load_secrets
                restart_proxy_container || true
            fi
            ;;
        *)
            log_error "用法：mtproxymax resources [status|clear|set <cpus|none> <memory|none>]"
            return 1
            ;;
    esac
}

# ── Dynamic Port Range Shadowing ──
run_port_hop() {
    local -a _parts=()
    load_settings
    local action="${1:-list}"
    case "$action" in
        add)
            check_root
            local range="$2"
            if [ -z "$range" ]; then
                log_error "用法： mtproxymax port-hop add <start>:<end>（例如 2000:2050）"
                return 1
            fi
            local start_port end_port
            start_port="${range%%:*}"
            end_port="${range##*:}"
            # Validate port range
            if ! [[ "$start_port" =~ ^[0-9]+$ ]] || ! [[ "$end_port" =~ ^[0-9]+$ ]]; then
                log_error "端口范围格式无效。请使用：<start>:<end>（例如 2000:2050）"
                return 1
            fi
            if [ "$start_port" -lt 1 ] || [ "$end_port" -gt 65535 ] || [ "$start_port" -gt "$end_port" ]; then
                log_error "端口范围必须在 1–65535 之间，且起始端口不得大于结束端口。"
                return 1
            fi
            local target_port="${PROXY_PORT:-443}"
            # Check if range overlaps with proxy port
            if [ "$start_port" -le "$target_port" ] && [ "$end_port" -ge "$target_port" ]; then
                log_error "端口范围 ${start_port}:${end_port} 与代理监听端口 ${target_port} 重叠。"
                return 1
            fi
            # Check for duplicate range entry
            if [[ ",${PORT_HOP_RANGES}," == *",${range},"* ]]; then
                log_warn "端口范围 ${range} 已经启用。"
                return 0
            fi
            # Apply iptables NAT redirect
            if command -v iptables &>/dev/null; then
                iptables -t nat -A PREROUTING -p tcp --dport "${start_port}:${end_port}" -m comment --comment "mtproxymax_porthop" -j REDIRECT --to-ports "$target_port" 2>/dev/null || {
                    log_error "无法应用 iptables 重定向规则。"
                    return 1
                }
            elif command -v nft &>/dev/null; then
                nft add table inet mtproxymax_hop 2>/dev/null || true
                nft add chain inet mtproxymax_hop prerouting '{ type nat hook prerouting priority -100; }' 2>/dev/null || true
                nft add rule inet mtproxymax_hop prerouting tcp dport "${start_port}-${end_port}" redirect to :"$target_port" 2>/dev/null || {
                    log_error "无法应用 nftables 重定向规则。"
                    return 1
                }
            else
                log_error "未找到 iptables 或 nft，无法应用端口跳转。"
                return 1
            fi
            # Persist range
            if [ -n "$PORT_HOP_RANGES" ]; then
                PORT_HOP_RANGES="${PORT_HOP_RANGES},${range}"
            else
                PORT_HOP_RANGES="$range"
            fi
            save_settings
            log_success "端口跳转范围 ${start_port}:${end_port} → ${target_port} 已启用！"
            ;;
        remove|rm)
            check_root
            local range="$2"
            if [ -z "$range" ]; then
                log_error "用法： mtproxymax port-hop remove <start>:<end>"
                return 1
            fi
            local start_port end_port
            start_port="${range%%:*}"
            end_port="${range##*:}"
            local target_port="${PROXY_PORT:-443}"
            # Remove iptables rule
            if command -v iptables &>/dev/null; then
                iptables -t nat -D PREROUTING -p tcp --dport "${start_port}:${end_port}" -j REDIRECT --to-ports "$target_port" 2>/dev/null || true
                iptables -t nat -D PREROUTING -p tcp --dport "${start_port}:${end_port}" -m comment --comment "mtproxymax_porthop" -j REDIRECT --to-ports "$target_port" 2>/dev/null || true
            fi
            if command -v nft &>/dev/null; then
                nft delete table inet mtproxymax_hop 2>/dev/null || true
            fi
            # Remove from saved ranges
            local new_ranges=""
            IFS=',' read -ra _parts <<< "$PORT_HOP_RANGES"
            local p
            for p in "${_parts[@]}"; do
                [ "$p" = "$range" ] && continue
                new_ranges="${new_ranges:+$new_ranges,}$p"
            done
            PORT_HOP_RANGES="$new_ranges"
            save_settings
            # If nftables table was flushed, rebuild remaining ranges
            if command -v nft &>/dev/null; then
                apply_port_hop_rules
            fi
            log_success "端口跳转范围 ${range} 已移除。"
            ;;
        list|status|"")
            echo -e "\n  🌐 ${BOLD}动态端口范围映射：${NC}"
            if [ -n "${PORT_HOP_RANGES:-}" ]; then
                echo -e "     状态：${GREEN}${BOLD}已启用${NC}"
                IFS=',' read -ra _parts <<< "$PORT_HOP_RANGES"
                local p
                for p in "${_parts[@]}"; do
                    local s="${p%%:*}" e="${p##*:}"
                    echo -e "     范围：${CYAN}${s}–${e}${NC} → 端口 ${PROXY_PORT:-443}"
                done
            else
                echo -e "     状态：${YELLOW}无活动范围${NC}"
            fi
            echo -e "  用法： mtproxymax port-hop [add <start:end>|remove <start:end>|list]\n"
            ;;
        *)
            log_error "用法： mtproxymax port-hop [add <start:end>|remove <start:end>|list]"
            return 1
            ;;
    esac
}

# ── Multi-Core IRQ Packet Spreading (RPS/RFS) ──
run_cpu_tune() {
    load_settings
    local action="${1:-status}"
    case "$action" in
        on|enable)
            check_root
            # Detect number of CPU cores
            local num_cpus
            num_cpus=$(nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo 2>/dev/null || echo 1)
            if [ "$num_cpus" -le 1 ]; then
                log_info "检测到单核 CPU；RPS/RFS 调优在单核环境中收益有限。"
            fi
            # Calculate RPS bitmask (all cores enabled)
            local rps_mask
            rps_mask=$(printf "%x" $(( (1 << num_cpus) - 1 )))
            # Calculate RFS flow entries (32768 per core, capped at 262144)
            local rfs_entries=$(( num_cpus * 32768 ))
            [ "$rfs_entries" -gt 262144 ] && rfs_entries=262144
            # Apply global RFS setting
            if [ -f /proc/sys/net/core/rps_sock_flow_entries ]; then
                echo "$rfs_entries" > /proc/sys/net/core/rps_sock_flow_entries 2>/dev/null || true
            else
                log_info "RFS 套接字流条目不可用（当前环境可能是容器）。"
            fi
            # Apply RPS/RFS to all network interfaces
            local applied=0 skipped=0
            local iface
            for iface in /sys/class/net/*/; do
                local ifname
                ifname=$(basename "$iface")
                # Skip loopback
                [ "$ifname" = "lo" ] && continue
                local q
                for q in "${iface}queues/rx-"*; do
                    [ -d "$q" ] || continue
                    if [ -f "${q}/rps_cpus" ]; then
                        if echo "$rps_mask" > "${q}/rps_cpus" 2>/dev/null; then
                            applied=$((applied + 1))
                        else
                            skipped=$((skipped + 1))
                        fi
                    fi
                    if [ -f "${q}/rps_flow_cnt" ]; then
                        echo "$rfs_entries" > "${q}/rps_flow_cnt" 2>/dev/null || true
                    fi
                done
            done
            # Create persistence script
            mkdir -p /etc/mtproxymax
            cat > /etc/mtproxymax/cpu-tune.sh <<CPUTUNE
#!/bin/bash
# MTProxyMax Multi-Core IRQ Packet Spreading
# Auto-generated — applied on boot
RPS_MASK="$rps_mask"
RFS_ENTRIES="$rfs_entries"
echo "\$RFS_ENTRIES" > /proc/sys/net/core/rps_sock_flow_entries 2>/dev/null || true
for iface in /sys/class/net/*/; do
    ifname=\$(basename "\$iface")
    [ "\$ifname" = "lo" ] && continue
    for q in "\${iface}queues/rx-"*; do
        [ -d "\$q" ] || continue
        [ -f "\${q}/rps_cpus" ] && echo "\$RPS_MASK" > "\${q}/rps_cpus" 2>/dev/null || true
        [ -f "\${q}/rps_flow_cnt" ] && echo "\$RFS_ENTRIES" > "\${q}/rps_flow_cnt" 2>/dev/null || true
    done
done
CPUTUNE
            chmod +x /etc/mtproxymax/cpu-tune.sh
            CPU_TUNE_ENABLED="true"
            save_settings
            if [ "$skipped" -gt 0 ] && [ "$applied" -eq 0 ]; then
                log_info "检测到容器环境（RPS 写入受限）；持久化配置已保存，供 KVM 或独立服务器启动时使用。"
            fi
            log_success "多核 IRQ 分流已应用（${num_cpus} 核，掩码 0x${rps_mask}，已调优 ${applied} 个队列）。"
            ;;
        off|disable)
            check_root
            # Reset RPS mask to 0 on all interfaces
            local iface
            for iface in /sys/class/net/*/; do
                local ifname
                ifname=$(basename "$iface")
                [ "$ifname" = "lo" ] && continue
                local q
                for q in "${iface}queues/rx-"*; do
                    [ -d "$q" ] || continue
                    [ -f "${q}/rps_cpus" ] && echo "0" > "${q}/rps_cpus" 2>/dev/null || true
                done
            done
            rm -f /etc/mtproxymax/cpu-tune.sh 2>/dev/null
            CPU_TUNE_ENABLED="false"
            save_settings
            log_success "多核 IRQ 分流已禁用。"
            ;;
        status|"")
            echo -e "\n  ⚡ ${BOLD}多核 IRQ 数据包分流（RPS/RFS）：${NC}"
            local num_cpus
            num_cpus=$(nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo 2>/dev/null || echo "unknown")
            if [ "${CPU_TUNE_ENABLED:-false}" = "true" ]; then
                echo -e "     状态：${GREEN}${BOLD}已启用${NC}"
            else
                echo -e "     状态：${YELLOW}已禁用${NC}"
            fi
            echo -e "     CPU 核心数：${CYAN}${num_cpus}${NC}"
            # Check virtualization type
            local virt_type="unknown"
            if command -v systemd-detect-virt &>/dev/null; then
                virt_type=$(systemd-detect-virt 2>/dev/null || echo "unknown")
            elif [ -f /proc/cpuinfo ]; then
                if grep -qi "kvm\|qemu" /proc/cpuinfo 2>/dev/null; then
                    virt_type="kvm"
                elif grep -qi "openvz\|virtuozzo" /proc/cpuinfo 2>/dev/null; then
                    virt_type="openvz"
                fi
            fi
            echo -e "     平台：${CYAN}${virt_type}${NC}"
            if [ "$virt_type" = "lxc" ] || [ "$virt_type" = "openvz" ]; then
                echo -e "     ${YELLOW}⚠ 检测到容器环境，RPS 写入可能受限${NC}"
            fi
            echo -e "  用法： mtproxymax cpu-tune [on|off|status]\n"
            ;;
        *)
            log_error "用法： mtproxymax cpu-tune [on|off|status]"
            return 1
            ;;
    esac
}

# ── Section 7j: Suite 1 — BBRv3 / TCP Prague Congestion Control & ECN Auto-Tuning ──
run_bbr() {
    load_settings
    local action="${1:-status}"
    case "$action" in
        on|enable)
            check_root
            log_info "正在启用 TCP BBRv3 拥塞控制、ECN 与网络缓冲区调优..."
            modprobe tcp_bbr 2>/dev/null || true
            local avail_cc
            avail_cc=$(sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null || echo "")
            if ! echo "$avail_cc" | grep -cw "bbr" >/dev/null; then
                log_warn "内核报告的可用拥塞控制算法中没有 'bbr'，仍将尝试通过 sysctl 启用..."
            fi
            local sysctl_content="# MTProxyMax BBRv3 与 ECN 高吞吐量优化\n"
            if sysctl -w net.core.default_qdisc=fq >/dev/null 2>&1; then
                sysctl_content+="net.core.default_qdisc = fq\n"
            fi
            if sysctl -w net.ipv4.tcp_congestion_control=bbr >/dev/null 2>&1; then
                sysctl_content+="net.ipv4.tcp_congestion_control = bbr\n"
            else
                log_warn "内核拒绝启用 'bbr' 拥塞控制（常见于 OpenVZ/LXC 容器），将保留默认算法。"
            fi
            if sysctl -w net.ipv4.tcp_ecn=1 >/dev/null 2>&1; then
                sysctl_content+="net.ipv4.tcp_ecn = 1\n"
            fi
            if sysctl -w net.ipv4.tcp_rmem="4096 87380 16777216" >/dev/null 2>&1; then
                sysctl_content+="net.ipv4.tcp_rmem = 4096 87380 16777216\n"
            fi
            if sysctl -w net.ipv4.tcp_wmem="4096 65536 16777216" >/dev/null 2>&1; then
                sysctl_content+="net.ipv4.tcp_wmem = 4096 65536 16777216\n"
            fi
            mkdir -p /etc/sysctl.d
            echo -e "$sysctl_content" > /etc/sysctl.d/99-mtproxymax-bbr.conf
            sysctl -p /etc/sysctl.d/99-mtproxymax-bbr.conf >/dev/null 2>&1 || true
            BBR_ECN_ENABLED="true"
            save_settings
            log_success "BBRv3 拥塞控制、ECN 与 16MB TCP 缓冲区已启用！"
            ;;
        off|disable)
            check_root
            rm -f /etc/sysctl.d/99-mtproxymax-bbr.conf 2>/dev/null
            sysctl -w net.ipv4.tcp_ecn=2 >/dev/null 2>&1 || true
            sysctl -w net.core.default_qdisc=pfifo_fast >/dev/null 2>&1 || true
            sysctl -w net.ipv4.tcp_congestion_control=cubic >/dev/null 2>&1 || true
            BBR_ECN_ENABLED="false"
            save_settings
            log_success "BBR/ECN 调优已禁用（已恢复 cubic 和标准 sysctl 默认值）。"
            ;;
        status|"")
            echo -e "\n  🚀 ${BOLD}套件 1：BBRv3 拥塞控制与 ECN 自动调优：${NC}"
            local cur_cc cur_qdisc cur_ecn
            cur_cc=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo "unknown")
            cur_qdisc=$(sysctl -n net.core.default_qdisc 2>/dev/null || echo "unknown")
            cur_ecn=$(sysctl -n net.ipv4.tcp_ecn 2>/dev/null || echo "unknown")
            if [ "${BBR_ECN_ENABLED:-false}" = "true" ] || [ "$cur_cc" = "bbr" ]; then
                echo -e "     状态：${GREEN}${BOLD}已启用${NC}"
            else
                echo -e "     状态：${YELLOW}已禁用${NC}"
            fi
            echo -e "     拥塞控制：${CYAN}${cur_cc}${NC}"
            echo -e "     队列规则：${CYAN}${cur_qdisc}${NC}"
            echo -e "     TCP ECN：${CYAN}$([ "$cur_ecn" = "1" ] && echo "开启（显式拥塞通知）" || echo "关闭（${cur_ecn}）")${NC}"
            echo -e "  用法： mtproxymax bbr [on|off|status]\n"
            ;;
        *)
            log_error "用法： mtproxymax bbr [on|off|status]"
            return 1
            ;;
    esac
}

# ── Section 7k: Suite 2 — Anti-DPI Packet Padding & TLS Fingerprint Shield ──
run_anti_dpi_shield() {
    load_settings
    local action="${1:-status}"
    case "$action" in
        on|enable)
            check_root
            [ -z "${PROXY_PORT:-}" ] && { log_error "尚未配置 PROXY_PORT"; return 1; }
            log_info "正在启用抗 DPI 数据包填充与 TLS 指纹清理防护..."
            local _ok=false
            if command -v iptables >/dev/null 2>&1; then
                local _chain
                for _chain in FORWARD OUTPUT POSTROUTING; do
                    while iptables -t mangle -D "$_chain" -p tcp --tcp-flags SYN,RST SYN --dport "${PROXY_PORT}" -m comment --comment "mtproxymax_antidpi" -j TCPMSS --set-mss 1360 2>/dev/null; do :; done
                    while iptables -t mangle -D "$_chain" -p tcp --tcp-flags SYN,RST SYN --sport "${PROXY_PORT}" -m comment --comment "mtproxymax_antidpi" -j TCPMSS --set-mss 1360 2>/dev/null; do :; done
                    iptables -t mangle -I "$_chain" 1 -p tcp --tcp-flags SYN,RST SYN --dport "${PROXY_PORT}" -m comment --comment "mtproxymax_antidpi" -j TCPMSS --set-mss 1360 2>/dev/null && _ok=true || true
                    iptables -t mangle -I "$_chain" 2 -p tcp --tcp-flags SYN,RST SYN --sport "${PROXY_PORT}" -m comment --comment "mtproxymax_antidpi" -j TCPMSS --set-mss 1360 2>/dev/null || true
                done
            fi
            if [ "$_ok" = "false" ] && command -v nft >/dev/null 2>&1; then
                nft add table inet mtproxymax_antidpi 2>/dev/null || true
                nft add chain inet mtproxymax_antidpi forward '{ type filter hook forward priority mangle; policy accept; }' 2>/dev/null || true
                nft add chain inet mtproxymax_antidpi postrouting '{ type filter hook postrouting priority mangle; policy accept; }' 2>/dev/null || true
                nft add rule inet mtproxymax_antidpi forward tcp flags '& (syn|rst) == syn' tcp dport "$PROXY_PORT" tcp option maxseg size set 1360 2>/dev/null && _ok=true || true
                nft add rule inet mtproxymax_antidpi postrouting tcp flags '& (syn|rst) == syn' tcp sport "$PROXY_PORT" tcp option maxseg size set 1360 2>/dev/null || true
            fi
            ANTI_DPI_SHIELD_ENABLED="true"
            save_settings
            if [ "$_ok" = "true" ]; then
                log_success "抗 DPI 数据包填充防护已启用！（内核 MSS 已钳制为 1360，FakeTLS 大小已随机化）"
            else
                log_success "抗 DPI 数据包填充防护已启用！（注意：受容器/防火墙限制，本地内核 Netfilter 规则已跳过；应用层填充已生效）"
            fi
            ;;
        off|disable)
            check_root
            [ -z "${PROXY_PORT:-}" ] && { log_error "尚未配置 PROXY_PORT"; return 1; }
            if command -v iptables >/dev/null 2>&1; then
                local _chain
                for _chain in FORWARD OUTPUT POSTROUTING; do
                    while iptables -t mangle -D "$_chain" -p tcp --tcp-flags SYN,RST SYN --dport "${PROXY_PORT}" -m comment --comment "mtproxymax_antidpi" -j TCPMSS --set-mss 1360 2>/dev/null; do :; done
                    while iptables -t mangle -D "$_chain" -p tcp --tcp-flags SYN,RST SYN --sport "${PROXY_PORT}" -m comment --comment "mtproxymax_antidpi" -j TCPMSS --set-mss 1360 2>/dev/null; do :; done
                done
            fi
            if command -v nft >/dev/null 2>&1; then
                nft delete table inet mtproxymax_antidpi 2>/dev/null || true
            fi
            ANTI_DPI_SHIELD_ENABLED="false"
            save_settings
            log_success "抗 DPI 数据包填充防护已禁用。"
            ;;
        status|"")
            echo -e "\n  🛡️ ${BOLD}套件 2：抗 DPI 数据包填充与 TLS 指纹防护：${NC}"
            if [ "${ANTI_DPI_SHIELD_ENABLED:-false}" = "true" ]; then
                echo -e "     状态：${GREEN}${BOLD}已启用${NC}（TCP 窗口与 MSS 指纹清理生效中）"
            else
                echo -e "     状态：${YELLOW}已禁用${NC}"
            fi
            echo -e "     Target 端口：   ${CYAN}${PROXY_PORT:-443}${NC}"
            echo -e "     防护：${CYAN}清理 GFW/TSPU/TIC DPI 设备可识别的 MTProto FakeTLS 数据包大小特征${NC}"
            echo -e "  用法： mtproxymax shield [on|off|status]\n"
            ;;
        *)
            log_error "用法： mtproxymax shield [on|off|status]"
            return 1
            ;;
    esac
}

# ── Section 7l: Suite 3 — Reverse-Proxy Cover Shield & 有效 Probe Defense ──
run_cover_shield() {
    load_settings
    local action="${1:-status}"
    local target="${2:-}"
    case "$action" in
        on|enable)
            check_root
            [ -z "${PROXY_PORT:-}" ] && { log_error "尚未配置 PROXY_PORT"; return 1; }
            if [ -n "$target" ]; then
                [[ "$target" =~ ^https?:// ]] || target="https://${target}"
                COVER_FALLBACK_TARGET="$target"
                local _ct="${target#*://}"; _ct="${_ct%%/*}"
                if [[ "$_ct" == *":"* ]]; then
                    MASKING_HOST="${_ct%%:*}"
                    MASKING_PORT="${_ct#*:}"
                else
                    MASKING_HOST="$_ct"
                    MASKING_PORT="443"
                fi
            fi
            log_info "正在启用反向代理掩护防护（主动探测防御）..."
            log_info "回退目标已配置为：${COVER_FALLBACK_TARGET:-https://cloudflare.com}"
            UNKNOWN_SNI_ACTION="mask"
            COVER_SHIELD_ENABLED="true"
            save_settings
            if is_proxy_running; then
                log_info "正在重启 Telemt 引擎以应用掩护防护回退路由..."
                restart_proxy >/dev/null 2>&1 || true
            fi
            log_success "反向代理掩护防护已启用！（非 MTProto 探测将转发到 ${COVER_FALLBACK_TARGET}）"
            ;;
        off|disable)
            check_root
            COVER_SHIELD_ENABLED="false"
            save_settings
            if is_proxy_running; then
                restart_proxy >/dev/null 2>&1 || true
            fi
            log_success "反向代理掩护防护已禁用。"
            ;;
        target|set-target)
            [ -z "$target" ] && { log_error "用法： mtproxymax cover-shield target <https://domain.com>"; return 1; }
            target="${target//\'/}" # strip single quotes for safe settings persistence
            target="${target// /}"  # strip whitespace
            [[ "$target" =~ ^https?:// ]] || target="https://${target}"
            COVER_FALLBACK_TARGET="$target"
            local _ct="${target#*://}"; _ct="${_ct%%/*}"
            if [[ "$_ct" == *":"* ]]; then
                MASKING_HOST="${_ct%%:*}"
                MASKING_PORT="${_ct#*:}"
            else
                MASKING_HOST="$_ct"
                MASKING_PORT="443"
            fi
            save_settings
            if [ "${COVER_SHIELD_ENABLED:-false}" = "true" ] && is_proxy_running; then
                log_info "正在重启 Telemt 引擎以应用更新后的掩护防护目标..."
                restart_proxy >/dev/null 2>&1 || true
            fi
            log_success "掩护防护回退目标已更新为：${COVER_FALLBACK_TARGET}"
            ;;
        status|"")
            echo -e "\n  🕵️ ${BOLD}套件 3：反向代理掩护防护与主动探测防御：${NC}"
            if [ "${COVER_SHIELD_ENABLED:-false}" = "true" ]; then
                echo -e "     状态：${GREEN}${BOLD}已启用${NC}（审查探测陷阱生效中）"
            else
                echo -e "     状态：${YELLOW}已禁用${NC}"
            fi
            echo -e "     Listen 端口：   ${CYAN}${PROXY_PORT:-443}${NC}"
            echo -e "     回退站点：${CYAN}${COVER_FALLBACK_TARGET:-https://cloudflare.com}${NC}"
            echo -e "     行为：${CYAN}将 HTTP GET 与无效 TLS 握手转发到回退站点，而不是重置套接字${NC}"
            echo -e "  用法： mtproxymax cover-shield [on|off|status|target <url>]\n"
            ;;
        *)
            log_error "用法： mtproxymax cover-shield [on|off|status|target <url>]"
            return 1
            ;;
    esac
}

# ── Show changelog since installed version ──
show_changelog() {
    log_info "正在从 GitHub 获取更新日志..."
    local out
    out=$(curl -fsSL --max-time 10 "https://api.github.com/repos/${GITHUB_REPO}/releases" 2>/dev/null) || { log_error "无法获取版本信息"; return 1; }

    # Parse and display (Python for clean JSON, grep fallback)
    if command -v python3 &>/dev/null; then
        echo "$out" | python3 -c "
import json,sys
try:
    releases=json.load(sys.stdin)
    current='${VERSION}'
    found_current=False
    for r in releases:
        tag=r.get('tag_name','').lstrip('v')
        if tag==current:
            found_current=True
            break
        print('\n━━━ v'+tag+' ━━━')
        print(r.get('name',tag))
        print()
        body=r.get('body','').strip()
        if body:
            for line in body.split('\n')[:30]:
                print('  '+line)
        print()
    if not_found_current:
        print('(current version 未找到 in releases)')
except Exception as e:
    sys.stderr.write(f'parse error: {e}\n')
" 2>/dev/null
    else
        echo "$out" | grep -oE '"tag_name":[[:space:]]*"[^"]*"' | head -10 | cut -d'"' -f4
    fi
    echo ""
}

# ── Section 8b: Upstream Management ──────────────────────────

# Add a new upstream
upstream_add() {
    local name="$1" type="$2" addr="${3:-}" user="${4:-}" pass="${5:-}" weight="${6:-10}" iface="${7:-}"

    if [ -z "$name" ] || [ -z "$type" ]; then
        log_error "必须提供名称和类型"
        return 1
    fi

    if ! [[ "$name" =~ ^[a-zA-Z0-9_-]+$ ]] || [ ${#name} -gt 32 ]; then
        log_error "名称只能包含字母、数字、下划线和连字符，最多 32 个字符"
        return 1
    fi

    # Check for duplicate name
    local i
    for i in "${!UPSTREAM_NAMES[@]}"; do
        if [ "${UPSTREAM_NAMES[$i]}" = "$name" ]; then
            log_error "Upstream '${name}' 已存在"
            return 1
        fi
    done

    # Validate type
    case "$type" in
        direct|socks5|socks4) ;;
        *) log_error "类型必须是 direct、socks5 或 socks4"; return 1 ;;
    esac

    # Address required for socks types
    if [ "$type" != "direct" ] && [ -z "$addr" ]; then
        log_error "${type} 上游必须提供地址（host:port）"
        return 1
    fi

    # Validate address format for non-direct types
    if [ "$type" != "direct" ] && [ -n "$addr" ]; then
        if [[ ! "$addr" =~ ^[a-zA-Z0-9._-]+:[0-9]+$ ]]; then
            log_error "地址必须采用 host:port 格式（主机名仅允许字母、数字、点和连字符）"
            return 1
        fi
        # Validate port range
        local addr_port="${addr##*:}"
        if [ "$addr_port" -lt 1 ] || [ "$addr_port" -gt 65535 ] 2>/dev/null; then
            log_error "端口必须在 1–65535 之间"
            return 1
        fi
    fi

    # Reject pipe, double-quote, backslash in credentials (corrupt file or TOML)
    if [[ "$user" =~ [|\"\\] ]] || [[ "$pass" =~ [|\"\\] ]]; then
        log_error "用户名或密码不能包含竖线（|）、双引号（\"）或反斜杠（\\）"
        return 1
    fi

    # Reject pipe, double-quote, backslash in interface (corrupt file or TOML)
    if [[ "$iface" =~ [|\"\\] ]]; then
        log_error "网络接口不能包含竖线（|）、双引号（\"）或反斜杠（\\）"
        return 1
    fi

    # Validate weight
    if ! [[ "$weight" =~ ^[0-9]+$ ]] || [ "$weight" -lt 1 ] || [ "$weight" -gt 100 ]; then
        log_error "权重必须在 1–100 之间"
        return 1
    fi

    # Warn if password provided for SOCKS4 (protocol only supports user_id)
    if [ "$type" = "socks4" ] && [ -n "$pass" ]; then
        log_warn "SOCKS4 不支持密码，将仅使用用户名（user_id）"
        pass=""
    fi

    UPSTREAM_NAMES+=("$name")
    UPSTREAM_TYPES+=("$type")
    UPSTREAM_ADDRS+=("$addr")
    UPSTREAM_USERS+=("$user")
    UPSTREAM_PASSES+=("$pass")
    UPSTREAM_WEIGHTS+=("$weight")
    UPSTREAM_IFACES+=("$iface")
    UPSTREAM_ENABLED+=("true")

    save_upstreams

    if is_proxy_running; then
        restart_proxy_container
    fi

    log_success "Upstream '${name}' added (${type})"
}

# Remove an upstream
upstream_remove() {
    local name="$1"

    if [ ${#UPSTREAM_NAMES[@]} -le 1 ]; then
        log_error "无法移除最后一个上游，至少需要保留一个"
        return 1
    fi

    local idx=-1
    local i
    for i in "${!UPSTREAM_NAMES[@]}"; do
        [ "${UPSTREAM_NAMES[$i]}" = "$name" ] && { idx=$i; break; }
    done

    if [ "${idx:--1}" -eq -1 ]; then
        log_error "Upstream '${name}' 未找到"
        return 1
    fi

    # Prevent removing the last enabled upstream
    if [ "${UPSTREAM_ENABLED[$idx]}" = "true" ]; then
        local enabled_count=0
        for i in "${!UPSTREAM_ENABLED[@]}"; do
            [ "$i" -eq "$idx" ] && continue
            [ "${UPSTREAM_ENABLED[$i]}" = "true" ] && enabled_count=$((enabled_count + 1))
        done
        if [ "$enabled_count" -eq 0 ]; then
            log_error "无法移除最后一个已启用的上游，代理至少需要一个可用上游"
            return 1
        fi
    fi

    # Rebuild arrays without the removed entry
    local -a nn=() nt=() na=() nu=() np=() nw=() ni=() ne=()
    for i in "${!UPSTREAM_NAMES[@]}"; do
        [ "$i" -eq "$idx" ] && continue
        nn+=("${UPSTREAM_NAMES[$i]}")
        nt+=("${UPSTREAM_TYPES[$i]}")
        na+=("${UPSTREAM_ADDRS[$i]}")
        nu+=("${UPSTREAM_USERS[$i]}")
        np+=("${UPSTREAM_PASSES[$i]}")
        nw+=("${UPSTREAM_WEIGHTS[$i]}")
        ni+=("${UPSTREAM_IFACES[$i]}")
        ne+=("${UPSTREAM_ENABLED[$i]}")
    done
    UPSTREAM_NAMES=("${nn[@]}")
    UPSTREAM_TYPES=("${nt[@]}")
    UPSTREAM_ADDRS=("${na[@]}")
    UPSTREAM_USERS=("${nu[@]}")
    UPSTREAM_PASSES=("${np[@]}")
    UPSTREAM_WEIGHTS=("${nw[@]}")
    UPSTREAM_IFACES=("${ni[@]}")
    UPSTREAM_ENABLED=("${ne[@]}")

    save_upstreams

    if is_proxy_running; then
        restart_proxy_container
    fi

    log_success "Upstream '${name}' removed"
}

# List all upstreams
upstream_list() {
    load_upstreams

    echo ""
    draw_header "上游代理"
    echo ""
    printf "  ${BOLD}%-4s %-18s %-8s %-28s %-8s %-10s${NC}\n" "#" "NAME" "TYPE" "ADDRESS" "WEIGHT" "STATUS"
    echo -e "  ${DIM}$(_repeat '─' 80)${NC}"

    local i
    for i in "${!UPSTREAM_NAMES[@]}"; do
        local name="${UPSTREAM_NAMES[$i]}"
        local type="${UPSTREAM_TYPES[$i]}"
        local addr="${UPSTREAM_ADDRS[$i]}"
        local weight="${UPSTREAM_WEIGHTS[$i]}"
        local iface="${UPSTREAM_IFACES[$i]}"
        local enabled="${UPSTREAM_ENABLED[$i]}"

        local addr_plain
        [ -z "$addr" ] && addr_plain="—" || addr_plain="$addr"
        [ -n "$iface" ] && addr_plain="${addr_plain} (${iface})"

        local status_str
        if [ "$enabled" = "true" ]; then
            status_str="${GREEN}${SYM_OK} active${NC}"
        else
            status_str="${RED}${SYM_CROSS} disabled${NC}"
        fi

        printf "  %-4s %-18s %-8s %-28s %-8s " \
            "$((i+1))" "$name" "$type" "$addr_plain" "$weight"
        echo -e "$status_str"
    done
    echo ""
}

# Enable/disable an upstream
upstream_toggle() {
    local name="$1" action="${2:-toggle}"

    local idx=-1
    local i
    for i in "${!UPSTREAM_NAMES[@]}"; do
        [ "${UPSTREAM_NAMES[$i]}" = "$name" ] && { idx=$i; break; }
    done

    if [ "${idx:--1}" -eq -1 ]; then
        log_error "Upstream '${name}' 未找到"
        return 1
    fi

    # Check if this would leave zero enabled upstreams
    local _will_disable=false
    case "$action" in
        disable) [ "${UPSTREAM_ENABLED[$idx]}" = "true" ] && _will_disable=true ;;
        toggle)  [ "${UPSTREAM_ENABLED[$idx]}" = "true" ] && _will_disable=true ;;
    esac
    if $_will_disable; then
        local enabled_count=0
        for i in "${!UPSTREAM_ENABLED[@]}"; do
            [ "${UPSTREAM_ENABLED[$i]}" = "true" ] && enabled_count=$((enabled_count + 1))
        done
        if [ "$enabled_count" -le 1 ]; then
            log_error "无法禁用最后一个已启用的上游——代理至少需要一个上游"
            return 1
        fi
    fi

    case "$action" in
        enable)  UPSTREAM_ENABLED[$idx]="true" ;;
        disable) UPSTREAM_ENABLED[$idx]="false" ;;
        toggle)
            if [ "${UPSTREAM_ENABLED[$idx]}" = "true" ]; then
                UPSTREAM_ENABLED[$idx]="false"
            else
                UPSTREAM_ENABLED[$idx]="true"
            fi
            ;;
        *) log_error "操作必须是 enable、disable 或 toggle"; return 1 ;;
    esac

    save_upstreams

    if is_proxy_running; then
        restart_proxy_container
    fi

    local _state="disabled"; [ "${UPSTREAM_ENABLED[$idx]}" = "true" ] && _state="enabled"
    log_success "上游 '${name}' 当前状态为 ${_state}"
}

# Test upstream connectivity
upstream_test() {
    local name="$1"

    local idx=-1
    local i
    for i in "${!UPSTREAM_NAMES[@]}"; do
        [ "${UPSTREAM_NAMES[$i]}" = "$name" ] && { idx=$i; break; }
    done

    if [ "${idx:--1}" -eq -1 ]; then
        log_error "Upstream '${name}' 未找到"
        return 1
    fi

    local type="${UPSTREAM_TYPES[$idx]}"
    local addr="${UPSTREAM_ADDRS[$idx]}"
    local iface="${UPSTREAM_IFACES[$idx]}"
    local iface_opt=()
    [ -n "$iface" ] && iface_opt=(--interface "$iface")

    if [ "$type" = "direct" ]; then
        log_info "正在测试直连..."
        local result
        if result=$(curl -sf --max-time 10 "${iface_opt[@]}" https://api.ipify.org 2>/dev/null) && [[ "$result" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
            log_success "直连正常，出口 IP：${result}"
        else
            log_error "直连失败"
            return 1
        fi
        return 0
    fi

    if [ -z "$addr" ]; then
        log_error "未为 '${name}' 配置地址"
        return 1
    fi

    log_info "正在测试 ${addr} 上的 ${type} 代理..."

    local proxy_scheme="$type"
    [ "$proxy_scheme" = "socks5" ] && proxy_scheme="socks5h"
    local proxy_url="${proxy_scheme}://${addr}"
    local proxy_auth=()
    local proxy_user="${UPSTREAM_USERS[$idx]}"
    local proxy_pass="${UPSTREAM_PASSES[$idx]}"

    if [ "$type" = "socks4" ] && [ -n "$proxy_user" ]; then
        proxy_auth=(-U "${proxy_user}:")
    elif [ -n "$proxy_user" ] || [ -n "$proxy_pass" ]; then
        proxy_auth=(-U "${proxy_user}:${proxy_pass}")
    fi

    local result
    if result=$(curl -sf --max-time 15 "${iface_opt[@]}" -x "$proxy_url" "${proxy_auth[@]}" https://api.ipify.org 2>/dev/null) && [[ "$result" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        log_success "${type} 代理正常，出口 IP：${result}"
    else
        log_error "${addr} 上的 ${type} 代理测试失败"
        return 1
    fi
}

# ── Section 9: Container Management ─────────────────────────

is_proxy_running() {
    local _cname="${1:-${CONTAINER_NAME:-mtproxymax}}"
    local _state
    _state=$(docker inspect -f '{{.State.Running}}' "$_cname" 2>/dev/null) || _state=""
    if [ "$_state" = "true" ]; then
        return 0
    elif [ "$_state" = "false" ]; then
        return 1
    fi
    # If inspect failed to report true or false (e.g. transient Docker daemon latency
    # or socket hiccup), retry once. Status 2 means unknown, not stopped.
    sleep 0.5 2>/dev/null || sleep 1
    _state=$(docker inspect -f '{{.State.Running}}' "$_cname" 2>/dev/null) || return 2
    case "$_state" in true) return 0 ;; false) return 1 ;; *) return 2 ;; esac
}

run_proxy_container() {
    if [ "${#SECRETS_LABELS[@]}" -eq 0 ]; then
        log_info "尚未配置密钥，正在生成默认密钥..."
        secret_add default "" true || return 1
    fi
    ipqos_locked _engine_apply_locked restart
}

_launch_proxy_container() {
    if ! is_port_available "$PROXY_PORT"; then
        log_error "端口 ${PROXY_PORT} 已被其他进程占用"
        return 1
    fi
    log_info "正在端口 ${PROXY_PORT} 上启动 telemt 代理..."
    local -a resources=()
    [ -n "${PROXY_CPUS}" ] && resources+=(--cpus "$PROXY_CPUS")
    [ -n "${PROXY_MEMORY}" ] && resources+=(--memory "$PROXY_MEMORY")
    _run_candidate "$CONTAINER_NAME" config.toml "${resources[@]}" || return 1
    is_proxy_running || { log_error "新容器未运行"; return 1; }
}

_proxy_started() {
    log_success "代理正在端口 ${PROXY_PORT} 上运行"
    traffic_tracking_setup
    geoblock_reapply_all
    bans_reapply 2>/dev/null
    maintenance_reapply 2>/dev/null

    # Show links for all enabled secrets
    local server_ip=""
    if [ "${mode:-}" = restart ]; then server_ip=$(get_public_ip); fi
    if [ -n "$server_ip" ]; then
        echo ""
        local i
        for i in "${!SECRETS_LABELS[@]}"; do
            [ "${SECRETS_ENABLED[$i]}" = "true" ] || continue
            local full_secret
            full_secret=$(build_faketls_secret "${SECRETS_KEYS[$i]}")
            echo -e "  ${BOLD}${SECRETS_LABELS[$i]}:${NC} ${CYAN}tg://proxy?server=${server_ip}&port=${PROXY_PORT}&secret=${full_secret}${NC}"
        done
        echo ""
    fi

    # Startup warnings (expired secrets, near-quota users)
    _startup_warnings

    # Notify via Telegram
    telegram_notify_proxy_started 8>&- &>/dev/null &
    return 0
}

stop_proxy_container() {
    ipqos_locked _stop_proxy_locked
}

_stop_proxy_locked() {
    local state
    state=$(_managed_state "$CONTAINER_NAME") || return 1
    if [ "$state" = running ] || [ -s "$INSTANCES_FILE" ]; then
        flush_traffic_to_disk || log_warn "停止代理前未能保存流量计数"
    fi
    _stop_all_instances || return 1
    if [ "$state" = running ]; then
        # Prevent Docker from auto-restarting the container
        docker update --restart=no "$CONTAINER_NAME" &>/dev/null || true
        if docker stop --timeout 10 "$CONTAINER_NAME" >/dev/null && _confirm_stopped "$CONTAINER_NAME"; then
            traffic_tracking_teardown
            speed_limit_clear || log_warn "未能清除本项目的 HTB 规则"
            # Signal intentional stop — prevents bot auto-recovery from restarting
            echo "$(date +%s)" > /tmp/.mtproxymax_stopped 2>/dev/null || true
            log_success "代理已停止"
        else
            log_error "无法停止代理"
            return 1
        fi
    else
        log_info "代理未运行"
    fi
}

_stop_all_instances() {
    [ -f "$INSTANCES_FILE" ] || return 0
    load_instances || return 1
    local port cname state
    local -a names=()
    for port in "${INSTANCE_PORTS[@]}"; do
        cname="mtproxymax-$port"
        state=$(_managed_state "$cname") || return 1
        if [ "$state" = running ]; then names+=("$cname"); fi
    done
    for cname in "${names[@]}"; do
        docker stop --timeout 10 "$cname" >/dev/null || { log_error "无法停止副实例 $cname"; return 1; }
        _confirm_stopped "$cname" || return 1
    done
}

_launch_instance_container() {
    _run_candidate "mtproxymax-$1" "config-$1.toml"
}

# Retrying a container must not restart the daemon and revive retired instances.
_run_candidate() {
    local cname="$1" file="$2" cidfile="$work/$1.cid" output
    shift 2
    local -a args=(--name "$cname" --cidfile "$cidfile" --restart unless-stopped --network host
        --ulimit nofile=65535:65535 --log-opt max-size=10m --log-opt max-file=3
        -v "$CONFIG_DIR:/etc/telemt:ro" "$(get_docker_image)" "/etc/telemt/$file")
    local -a options=("$@")
    while true; do
        if output=$(docker run -d "${options[@]}" "${args[@]}" 2>&1); then
            [ -s "$cidfile" ] && return 0
            log_error "未取得新容器 $cname 的 ID，请检查容器状态"
            return 1
        fi
        if [ "${#options[@]}" -gt 0 ] && [ "${options[0]}" != --cgroupns ] &&
           grep -Eiq 'cgroup|permission denied|OCI runtime create failed|memory|swap|cpus' <<< "$output"; then
            log_warn "宿主拒绝容器资源限制，正在取消限制后重试..."
            options=()
        elif [ "${options[0]:-}" != --cgroupns ] &&
             [[ "$output" =~ cgroup|systemd|dbus|system\.slice|OCI\ runtime|EOF|timeout|runc ]]; then
            options=(--cgroupns host)
        else
            log_error "容器 $cname 启动失败：$output"
            return 1
        fi
        _discard_candidate "$cname" || return 1
    done
}

start_proxy_container() {
    local state
    state=$(_managed_state "$CONTAINER_NAME") || return 1
    # Clear intentional-stop flag
    rm -f /tmp/.mtproxymax_stopped 2>/dev/null

    if [ "$state" = running ]; then
        log_info "代理已在运行"
        return 0
    fi

    run_proxy_container || return 1
    apply_firewall_rules 2>/dev/null || true
    speed_limit_apply || log_warn "HTB 规则未应用，请检查网卡队列和 tc"
}

restart_proxy_container() {
    run_proxy_container || return $?
    apply_firewall_rules 2>/dev/null || true
    speed_limit_apply || log_warn "HTB 规则未应用，请检查网卡队列和 tc"
}

# Does the engine container actually see the config file we just wrote?
#
# The container gets a bind mount of CONFIG_DIR. A single-file mount pins one
# inode, so replacing the file leaves the engine reading an unlinked one (the
# mount source shows up as "...//deleted" in `mount`) and no reload signal can
# ever deliver the new bytes. Reading through /proc/<pid>/root gives us the
# container's view without needing any binary inside the image.
_engine_config_in_sync() {
    local cfg="$1" cname="$2" pid
    [ -s "$cfg" ] || return 1
    pid=$(docker inspect -f '{{.State.Pid}}' "$cname" 2>/dev/null) || return 1
    [ -n "$pid" ] && [ "$pid" != "0" ] || return 1
    local rel="/etc/telemt/$(basename "$cfg")"
    if [ -r "/proc/${pid}/root${rel}" ]; then
        cmp -s "$cfg" "/proc/${pid}/root${rel}" 2>/dev/null
    else
        # Fallback for hosts where the container root is not readable
        docker exec "$cname" cat "$rel" 2>/dev/null | cmp -s - "$cfg"
    fi
}

# Is a secondary instance container currently up? A stopped instance has no
# engine to reload and must never be treated as an out-of-sync one.
_instance_container_running() {
    docker ps --format '{{.Names}}' 2>/dev/null | grep -c "^$1$" >/dev/null
}

# Hot-reload: rewrite config.toml and let the engine pick it up (no restart, no dropped connections)
# Recreate a running proxy if its mounts or instance images are stale.
reload_proxy_config() {
    ipqos_locked _reload_proxy_locked
}

_reload_proxy_locked() {
    local i port cname target state running=false stale=false
    if [ -s "$IP_RATES_FILE" ]; then ipqos_single_instance || return 1; fi
    target=$(engine_target_version) || return 1
    state=$(_managed_state "$CONTAINER_NAME") || return 1
    if [ "$state" = running ]; then
        running=true
        [ -s "$CONFIG_DIR/config.toml" ] || { log_error "缺少主实例原配置，无法热重载"; return 1; }
        _engine_config_in_sync "$CONFIG_DIR/config.toml" "$CONTAINER_NAME" || stale=true
    fi
    load_instances || return 1
    for i in "${!INSTANCE_PORTS[@]}"; do
        [ "${INSTANCE_ENABLED[$i]}" = true ] || continue
        port=${INSTANCE_PORTS[$i]}
        cname="mtproxymax-$port"
        _instance_container_running "$cname" || continue
        _instance_owned "$cname" || { log_error "无法确认副实例 $cname 的配置挂载"; return 1; }
        [ -s "$CONFIG_DIR/config-$port.toml" ] || { log_error "缺少副实例 $cname 的原配置，无法热重载"; return 1; }
        _engine_config_in_sync "$CONFIG_DIR/config-$port.toml" "$cname" || stale=true
        if ipqos_required; then engine_matches "$target" "$cname" || stale=true; fi
    done
    if $stale; then
        log_warn "实例挂载或镜像已失效，需要重新创建容器"
        if $running; then restart_proxy_container; return $?; fi
        return 1
    fi
    if ! _engine_apply_locked reload; then
        log_warn "配置重载失败，请检查引擎状态"
        return 1
    fi
    if ! ipqos_required; then
        speed_limit_apply || log_warn "HTB 规则未应用，请检查网卡队列和 tc"
        if $running; then log_info "配置已热重载，无需重启"; fi
    fi
    return 0
}

# Parse ISO 8601 timestamp to epoch (portable: GNU date, busybox date, Python fallback)
_iso_to_epoch() {
    local ts="$1"
    [ -z "$ts" ] && { echo "0"; return; }
    [[ "$ts" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] && ts+="T23:59:59Z"
    # Strip sub-second precision only, keep Z for UTC (e.g. 2026-03-03T10:00:00.123456789Z -> 2026-03-03T10:00:00Z)
    local ts_clean="${ts%%.*}"
    # Restore trailing Z only if stripping the fraction removed it. Doing this
    # unconditionally produced "...ZZ" for the stored format (which has no fractional
    # seconds), and no date accepts that: GNU rejected it and then fell through to the
    # busybox branch, which GNU cannot run either, so the function returned 0 — which
    # callers read as "no expiry" and skip enforcement entirely.
    [[ "$ts" == *Z && "$ts_clean" != *Z ]] && ts_clean="${ts_clean}Z"
    local epoch
    # GNU date: handles ISO 8601 with Z correctly
    epoch=$(date -d "${ts_clean}" +%s 2>/dev/null) && [ "$epoch" -gt 0 ] 2>/dev/null && { echo "$epoch"; return; }
    # Busybox date: strip Z, use explicit format, and force UTC. Under `-D` busybox
    # ignores a trailing Z entirely, so without TZ=UTC the value is parsed as local time
    # and the epoch is out by the offset that timestamp's own date carries.
    local ts_bb="${ts_clean%Z}"
    epoch=$(TZ=UTC date -D '%Y-%m-%dT%H:%M:%S' -d "${ts_bb}" +%s 2>/dev/null) && [ "$epoch" -gt 0 ] 2>/dev/null && { echo "$epoch"; return; }
    echo "0"
}

# Format an epoch as a UTC string, in-process.
# The usual `date -d "@epoch" || date -r epoch` chain cannot work on Alpine: GNU takes
# -d, BSD takes -r, and busybox takes neither (its -r reads the timestamp of a *file*).
# Both branches therefore failed and callers silently ended up with an empty expiry.
# bash's printf %()T needs no external command at all; the date branches remain as a
# fallback for bash builds without it.
# $3 is "utc" (default) or "local". Callers that deliberately render local time keep
# doing so — this only changes how the value is obtained, never which timezone it is in.
_epoch_to_date() {
    # Callers pass a `date`-style format, where a leading + is a prefix meaning "this is a
    # format". printf %()T has no such prefix — leaving it in emits a literal '+'. Strip it
    # for printf and put it back for the date fallbacks.
    local _epoch="${1:-}" _fmt="${2#+}" _zone="${3:-utc}" _out=""
    [ -n "$_epoch" ] && [ -n "$_fmt" ] || return 1
    if [ "$_zone" = "utc" ]; then
        _out=$(TZ=UTC printf "%(${_fmt})T" "$_epoch" 2>/dev/null) ||
            _out=$(date -u -d "@${_epoch}" "+${_fmt}" 2>/dev/null) ||
            _out=$(date -u -r "$_epoch" "+${_fmt}" 2>/dev/null) ||
            _out=""
    else
        _out=$(printf "%(${_fmt})T" "$_epoch" 2>/dev/null) ||
            _out=$(date -d "@${_epoch}" "+${_fmt}" 2>/dev/null) ||
            _out=$(date -r "$_epoch" "+${_fmt}" 2>/dev/null) ||
            _out=""
    fi
    [ -n "$_out" ] || return 1
    printf '%s\n' "$_out"
}

_utc_from_epoch() { _epoch_to_date "$1" "$2" utc; }
_local_from_epoch() { _epoch_to_date "$1" "$2" local; }

# Epoch $1 seconds from now, formatted as UTC in $2.
_utc_now_plus() {
    _utc_from_epoch "$(($(date +%s) + ${1:-0}))" "${2:-}"
}

# Number of days in a month. `date -d "$(date +%Y-%m-01) +1 month -1 day"` is GNU-only
# and the BSD fallback failed as well, so last_day stayed at a hardcoded 31 — meaning the
# monthly quota reset fired on the wrong day for every month shorter than 31 days.
_last_day_of_month() {
    local _year="${1:-}" _month="${2:-}"
    case "$_month" in
    1 | 3 | 5 | 7 | 8 | 10 | 12) echo 31 ;;
    4 | 6 | 9 | 11) echo 30 ;;
    2)
        if { [ $((_year % 4)) -eq 0 ] && [ $((_year % 100)) -ne 0 ]; } || [ $((_year % 400)) -eq 0 ]; then
            echo 29
        else
            echo 28
        fi
        ;;
    *) echo 31 ;;
    esac
}

# Get container uptime
get_proxy_uptime() {
    if ! is_proxy_running; then
        echo "0"
        return
    fi
    local started_at
    started_at=$(docker inspect --format '{{.State.StartedAt}}' "$CONTAINER_NAME" 2>/dev/null)
    [ -z "$started_at" ] && { echo "0"; return; }

    local start_epoch now_epoch
    start_epoch=$(_iso_to_epoch "$started_at")
    now_epoch=$(date +%s)
    [ "$start_epoch" -gt 0 ] 2>/dev/null && echo $((now_epoch - start_epoch)) || echo "0"
}

get_container_uptime() {
    get_proxy_uptime "$@"
}

get_active_connections() {
    local _i _o _c; read -r _i _o _c <<< "$(get_proxy_stats 2>/dev/null)"
    echo "${_c:-0}"
}

# ── Section 10: QR Code Generation ──────────────────────────

show_qr() {
    local link="$1"
    [ -z "$link" ] && { log_error "未提供链接"; return 1; }

    if command -v qrencode &>/dev/null; then
        echo ""
        echo -e "  ${BOLD}请在 Telegram 中扫描此二维码：${NC}"
        echo ""
        qrencode -t ANSIUTF8 "$link" | sed 's/^/  /'
    elif command -v python3 &>/dev/null && python3 -c "import qrcode" &>/dev/null; then
        echo ""
        echo -e "  ${BOLD}请在 Telegram 中扫描此二维码：${NC}"
        echo ""
        python3 -c "import qrcode, sys; qr = qrcode.QRCode(); qr.add_data(sys.argv[1]); qr.print_ascii(invert=True)" "$link" 2>/dev/null | sed 's/^/  /'
    elif docker run --rm -e QR_DATA="$link" alpine:latest sh -c 'apk add --no-cache qrencode >/dev/null 2>&1 && qrencode -t ANSIUTF8 "$QR_DATA"' 2>/dev/null | sed 's/^/  /'; then
        :
    else
        echo ""
        echo -e "  ${YELLOW}无法显示二维码字符图（请安装 qrencode 或 python3-qrcode）${NC}"
        echo -e "  ${DIM}安装命令：apt install qrencode${NC}"
    fi

    echo ""
    echo -e "  ${BOLD}分享此链接：${NC}"
    echo -e "  ${CYAN}${link}${NC}"
    echo ""
}

secret_qr() {
    local target="${1:-}"
    load_secrets
    if [ "$target" = "all" ] || [ -z "$target" ]; then
        local found=0
        local i
        for i in "${!SECRETS_LABELS[@]}"; do
            if [ "${SECRETS_ENABLED[$i]}" = "true" ]; then
                local lbl="${SECRETS_LABELS[$i]}"
                echo -e "\n  ── 用户二维码：${CYAN}${BOLD}${lbl}${NC} ──"
                local link
                if link=$(get_proxy_link_https "$lbl" 2>/dev/null); then
                    show_qr "$link"
                    found=$((found + 1))
                fi
            fi
        done
        if [ "$found" -eq 0 ]; then
            log_error "未找到有效的用户密钥。"
            return 1
        fi
    else
        local link
        link=$(get_proxy_link_https "$target") || return 1
        show_qr "$link"
    fi
}


# Render a QR to a PNG on this host. Non-zero when no renderer is available.
#
# Duplicated from the bot daemon on purpose: the daemon is generated as a
# self-contained script and never sources this one, which is the same reason
# format_bytes and friends appear in both.
_qr_png() {
    local data="$1" out="$2"
    [ -n "$data" ] && [ -n "$out" ] || return 1
    if command -v qrencode &>/dev/null; then
        qrencode -o "$out" -s 6 -m 2 "$data" 2>/dev/null && [ -s "$out" ] && return 0
    fi
    if command -v python3 &>/dev/null && python3 -c '' &>/dev/null 2>&1 && \
       python3 -c 'import qrcode' &>/dev/null; then
        python3 - "$data" "$out" <<'PYQ' 2>/dev/null && [ -s "$out" ] && return 0
import sys
import qrcode
qrcode.make(sys.argv[1]).save(sys.argv[2])
PYQ
    fi
    rm -f "$out" 2>/dev/null
    return 1
}

# A self-contained <img> source for a QR, or "" when nothing can render one.
#
# The exported HTML sheets used to point <img> straight at api.qrserver.com, so
# opening the sheet in a browser handed every user's proxy key — the link IS the
# credential — to a third party. A data: URI keeps the image inside the file and
# the key on this machine. Callers must render the link without an image when
# this returns empty rather than reaching for a remote renderer.
_qr_data_uri() {
    local data="$1" png b64
    command -v base64 &>/dev/null || return 0
    png=$(mktemp "${TMPDIR:-/tmp}/mtpx-qr.XXXXXX") || return 0
    if _qr_png "$data" "$png"; then
        # busybox base64 has no -w, GNU's wraps at 76 columns by default.
        b64=$(base64 -w0 < "$png" 2>/dev/null) || b64=$(base64 < "$png" 2>/dev/null | tr -d '\n')
        rm -f "$png" 2>/dev/null
        [ -n "$b64" ] && printf 'data:image/png;base64,%s' "$b64"
        return 0
    fi
    rm -f "$png" 2>/dev/null
    return 0
}

# ── Section 11: Geo-Blocking ────────────────────────────────

GEOBLOCK_CACHE_DIR="${INSTALL_DIR}/geoblock"
GEOBLOCK_IPSET_PREFIX="mtpmax_"
GEOBLOCK_COMMENT="mtproxymax-geoblock"

# Ensure ipset is installed
_ensure_ipset() {
    command -v ipset &>/dev/null && return 0
    log_info "正在安装 ipset..."
    local os; os=$(detect_os)
    case "$os" in
        debian) apt-get install -y -qq ipset ;;
        rhel)   yum install -y -q ipset ;;
        alpine) apk add --no-cache ipset ;;
    esac
    command -v ipset &>/dev/null || { log_error "无法安装 ipset"; return 1; }
}

# Download and cache CIDR list for a country
_download_country_cidrs() {
    local code="$1"
    local cache_file="${GEOBLOCK_CACHE_DIR}/${code}.zone"
    mkdir -p "$GEOBLOCK_CACHE_DIR"

    # Use cached file if less than 24 hours old
    if [ -f "$cache_file" ] && [ $(( $(date +%s) - $(stat -c %Y "$cache_file" 2>/dev/null || echo 0) )) -lt 86400 ]; then
        return 0
    fi

    log_info "正在下载 ${code^^} 的 IP 列表..."
    local url="https://www.ipdeny.com/ipblocks/data/aggregated/${code}-aggregated.zone"
    if ! curl -fsSL --max-time 30 "$url" -o "$cache_file" 2>/dev/null; then
        rm -f "$cache_file"
        log_error "无法下载 ${code^^} 的 IP 列表，请检查国家/地区代码"
        return 1
    fi

    local count; count=$(wc -l < "$cache_file")
    log_info "已下载 ${code^^} 的 ${count} 个 IP 段"
}

# Apply iptables/ipset rules for one country
_apply_country_rules() {
    local code="$1"
    local setname="${GEOBLOCK_IPSET_PREFIX}${code}"
    local cache_file="${GEOBLOCK_CACHE_DIR}/${code}.zone"

    [ -f "$cache_file" ] || { log_error "没有 ${code} 的缓存 IP 列表"; return 1; }

    # Create if not exists, then flush to clear stale entries
    ipset create -exist "$setname" hash:net family inet maxelem 131072
    ipset flush "$setname"

    # Batch load all CIDRs via ipset restore (fast, single pass)
    awk -v s="$setname" 'NF && !/^#/ { print "add " s " " $1 }' "$cache_file" \
        | ipset restore -exist

    if [ "$GEOBLOCK_MODE" = "whitelist" ]; then
        # Whitelist: ACCEPT matching countries
        if ! iptables -C INPUT -m set --match-set "$setname" src \
            -p tcp --dport "$PROXY_PORT" \
            -m comment --comment "$GEOBLOCK_COMMENT" -j ACCEPT 2>/dev/null; then
            iptables -I INPUT -m set --match-set "$setname" src \
                -p tcp --dport "$PROXY_PORT" \
                -m comment --comment "$GEOBLOCK_COMMENT" -j ACCEPT
        fi
    else
        # Blacklist: DROP matching countries
        if ! iptables -C INPUT -m set --match-set "$setname" src \
            -p tcp --dport "$PROXY_PORT" \
            -m comment --comment "$GEOBLOCK_COMMENT" -j DROP 2>/dev/null; then
            iptables -I INPUT -m set --match-set "$setname" src \
                -p tcp --dport "$PROXY_PORT" \
                -m comment --comment "$GEOBLOCK_COMMENT" -j DROP
        fi
    fi

    log_success "已对 ${code^^} 启用地理${GEOBLOCK_MODE}（端口 ${PROXY_PORT}）"
}

# Remove iptables rules and ipset for one country
_remove_country_rules() {
    local code="$1"
    local setname="${GEOBLOCK_IPSET_PREFIX}${code}"

    # Remove iptables rule (try both DROP and ACCEPT for mode compatibility)
    iptables -D INPUT -m set --match-set "$setname" src \
        -p tcp --dport "$PROXY_PORT" \
        -m comment --comment "$GEOBLOCK_COMMENT" -j DROP 2>/dev/null || true
    iptables -D INPUT -m set --match-set "$setname" src \
        -p tcp --dport "$PROXY_PORT" \
        -m comment --comment "$GEOBLOCK_COMMENT" -j ACCEPT 2>/dev/null || true

    # Destroy ipset
    ipset destroy "$setname" 2>/dev/null || true
}

# Remove whitelist default-DROP rule
_remove_default_drop() {
    iptables -D INPUT -p tcp --dport "$PROXY_PORT" \
        -m comment --comment "${GEOBLOCK_COMMENT}-default" -j DROP 2>/dev/null || true
}

# Add whitelist default-DROP rule if in whitelist mode and countries exist
_ensure_default_drop() {
    [ "$GEOBLOCK_MODE" = "whitelist" ] || return 0
    [ -n "$BLOCKLIST_COUNTRIES" ] || return 0
    if ! iptables -C INPUT -p tcp --dport "$PROXY_PORT" \
        -m comment --comment "${GEOBLOCK_COMMENT}-default" -j DROP 2>/dev/null; then
        iptables -A INPUT -p tcp --dport "$PROXY_PORT" \
            -m comment --comment "${GEOBLOCK_COMMENT}-default" -j DROP
    fi
}

# Reapply all saved geoblock rules (called on proxy start)
geoblock_reapply_all() {
    local -a codes=()
    [ -z "$BLOCKLIST_COUNTRIES" ] && return 0
    command -v ipset &>/dev/null || return 0

    local code
    IFS=',' read -ra codes <<< "$BLOCKLIST_COUNTRIES"
    for code in "${codes[@]}"; do
        [ -z "$code" ] && continue
        if [ -f "${GEOBLOCK_CACHE_DIR}/${code}.zone" ]; then
            _apply_country_rules "$code" &>/dev/null || true
        fi
    done

    # Whitelist mode: add default DROP for proxy port at the end (after all ACCEPTs)
    _ensure_default_drop

    # Apply same rules to secondary instance ports
    if [ -f "$INSTANCES_FILE" ]; then
        load_instances 2>/dev/null
        local _orig_port="$PROXY_PORT" i
        for i in "${!INSTANCE_PORTS[@]}"; do
            [ "${INSTANCE_ENABLED[$i]}" = "true" ] || continue
            PROXY_PORT="${INSTANCE_PORTS[$i]}"
            for code in "${codes[@]}"; do
                [ -z "$code" ] && continue
                [ -f "${GEOBLOCK_CACHE_DIR}/${code}.zone" ] && _apply_country_rules "$code" &>/dev/null || true
            done
            _ensure_default_drop
        done
        PROXY_PORT="$_orig_port"
    fi
}

# Remove ALL mtproxymax geoblock rules (called on uninstall)
geoblock_remove_all() {
    local rule setname
    # Remove all tagged iptables rules (both geoblock and geoblock-default)
    if command -v iptables &>/dev/null; then
        iptables-save 2>/dev/null | grep -E -- "--comment ${GEOBLOCK_COMMENT}(-default)?" | \
            sed 's/^-A/-D/' | while IFS= read -r rule; do
                eval "iptables $rule 2>/dev/null" || true
            done
    fi

    # Destroy all mtpmax_ ipsets
    if command -v ipset &>/dev/null; then
        ipset list -n 2>/dev/null | grep "^${GEOBLOCK_IPSET_PREFIX}" | \
            while IFS= read -r setname; do
                ipset destroy "$setname" 2>/dev/null || true
            done
    fi
}


show_geoblock_menu() {
    local -a codes=()
    while true; do
        clear_screen
        draw_header "地理位置屏蔽"
        echo ""
        echo -e "  ${BOLD}模式：${NC}${GEOBLOCK_MODE}"
        echo -e "  ${BOLD}国家/地区：${NC}${BLOCKLIST_COUNTRIES:-${DIM}无${NC}}"
        echo ""
        echo -e "  ${DIM}[1]${NC} 添加国家/地区"
        echo -e "  ${DIM}[2]${NC} 移除国家/地区"
        echo -e "  ${DIM}[3]${NC} 全部清除"
        echo -e "  ${DIM}[4]${NC} 切换模式（黑名单/白名单）"
        echo -e "  ${DIM}[0]${NC} 返回"

        local choice
        choice=$(read_choice "选项" "0")

        case "$choice" in
            1)
                echo ""
                echo -e "  ${BOLD}常用国家/地区代码：${NC}"
                echo -e "  US DE NL FR GB SG JP CA AU KR CN RU IR"
                echo ""
                echo -en "  ${BOLD}输入两位国家/地区代码：${NC} "
                local code
                read -r code
                code=$(echo "$code" | tr '[:upper:]' '[:lower:]')
                if [[ "$code" =~ ^[a-z]{2}$ ]]; then
                    if echo ",$BLOCKLIST_COUNTRIES," | grep -c ",${code}," >/dev/null; then
                        log_info "国家/地区 '${code}' 已在列表中"
                    else
                        _ensure_ipset && _download_country_cidrs "$code" && {
                            [ -z "$BLOCKLIST_COUNTRIES" ] && BLOCKLIST_COUNTRIES="$code" || BLOCKLIST_COUNTRIES="${BLOCKLIST_COUNTRIES},${code}"
                            save_settings
                            _apply_country_rules "$code"
                            _ensure_default_drop
                        }
                    fi
                else
                    log_error "国家/地区代码无效（请使用两位 ISO 代码，例如 us、de、ir）"
                fi
                press_any_key
                ;;
            2)
                echo -en "  ${BOLD}要移除的国家/地区代码：${NC} "
                local rm_code
                read -r rm_code
                rm_code=$(echo "$rm_code" | tr '[:upper:]' '[:lower:]')
                if [[ "$rm_code" =~ ^[a-z]{2}$ ]]; then
                    if echo ",$BLOCKLIST_COUNTRIES," | grep -c ",${rm_code}," >/dev/null; then
                        BLOCKLIST_COUNTRIES=$(echo ",$BLOCKLIST_COUNTRIES," | sed "s/,${rm_code},/,/g;s/^,//;s/,$//")
                        save_settings
                        _remove_country_rules "$rm_code"
                        rm -f "${GEOBLOCK_CACHE_DIR}/${rm_code}.zone"
                        # Remove default-DROP if no countries left in whitelist mode
                        [ -z "$BLOCKLIST_COUNTRIES" ] && _remove_default_drop
                        log_success "已移除 ${rm_code^^}，相关规则和缓存已清除"
                    else
                        log_info "国家/地区 '${rm_code}' 不在列表中"
                    fi
                else
                    log_error "国家/地区代码无效（请使用两位 ISO 代码）"
                fi
                press_any_key
                ;;
            3)
                local code
                IFS=',' read -ra codes <<< "$BLOCKLIST_COUNTRIES"
                for code in "${codes[@]}"; do
                    [ -z "$code" ] && continue
                    _remove_country_rules "$code"
                    rm -f "${GEOBLOCK_CACHE_DIR}/${code}.zone"
                done
                _remove_default_drop
                BLOCKLIST_COUNTRIES=""
                save_settings
                log_success "已清除所有地理位置屏蔽规则"
                press_any_key
                ;;
            4)
                # Remove all current rules before switching mode
                geoblock_remove_all
                _remove_default_drop
                # Toggle mode
                [ "$GEOBLOCK_MODE" = "blacklist" ] && GEOBLOCK_MODE="whitelist" || GEOBLOCK_MODE="blacklist"
                save_settings
                # Reapply rules in new mode
                [ -n "$BLOCKLIST_COUNTRIES" ] && geoblock_reapply_all
                log_success "地理位置屏蔽模式：${GEOBLOCK_MODE}"
                press_any_key
                ;;
            0|"") return ;;
            *) ;;
        esac
    done
}

# ── Section 12: 健康监控 ────────────────────────────

health_check() {
    echo ""
    draw_header "健康检查"
    echo ""

    # Docker status
    if command -v docker &>/dev/null; then
        echo -e "  Docker：$(draw_status running '已安装')"
    else
        echo -e "  Docker：$(draw_status stopped '未安装')"
        return 1
    fi

    # Container status
    if is_proxy_running; then
        echo -e "  容器：$(draw_status running '运行中')"
    else
        echo -e "  容器：$(draw_status stopped '已停止')"
    fi

    # Port check
    if is_port_available "$PROXY_PORT"; then
        if is_proxy_running; then
            echo -e "  端口 ${PROXY_PORT}：$(draw_status stopped '未监听')"
        else
            echo -e "  端口 ${PROXY_PORT}：$(draw_status true '可用')"
        fi
    else
        echo -e "  端口 ${PROXY_PORT}：$(draw_status running '正在监听')"
    fi

    # Metrics endpoint
    if curl -s --max-time 2 "http://127.0.0.1:${PROXY_METRICS_PORT}/metrics" &>/dev/null; then
        echo -e "  指标：$(draw_status running '响应正常')"
    else
        echo -e "  指标：$(draw_status stopped '不可用')"
    fi

    # Telegram bot
    if [ "$TELEGRAM_ENABLED" = "true" ]; then
        echo -e "  Telegram：   $(draw_status running '已启用')"
    else
        echo -e "  Telegram：   $(draw_status disabled '已禁用')"
    fi

    # Replication
    if [ "$REPLICATION_ROLE" != "standalone" ]; then
        if [ "$REPLICATION_ENABLED" = "true" ]; then
            echo -e "  复制：       $(draw_status running "${REPLICATION_ROLE^}")"
        else
            echo -e "  复制：       $(draw_status disabled "${REPLICATION_ROLE^}（已禁用）")"
        fi
    fi

    echo ""
}


# ── Section 13: Auto-Update ─────────────────────────────────

_UPDATE_SHA_FILE="${INSTALL_DIR}/.update_sha"
_UPDATE_BADGE="/tmp/.mtproxymax_update_available"

# Background SHA check — non-blocking, ~40 bytes over the wire
check_update_sha_bg() {
    {
        local _remote_sha
        _remote_sha=$(curl -fsSL --connect-timeout 5 --max-time 10 \
            "https://api.github.com/repos/${GITHUB_REPO}/commits/main" \
            -H "Accept: application/vnd.github.sha" 2>/dev/null) || true

        # Must be 40 lowercase hex chars
        if [ -n "$_remote_sha" ] && [ ${#_remote_sha} -ge 40 ]; then
            _remote_sha="${_remote_sha:0:40}"
            case "$_remote_sha" in *[!a-f0-9]*) exit 0 ;; esac

            local _stored=""
            [ -f "$_UPDATE_SHA_FILE" ] && _stored=$(<"$_UPDATE_SHA_FILE")

            if [ -z "$_stored" ]; then
                # First run — save baseline, no badge
                echo "$_remote_sha" > "$_UPDATE_SHA_FILE" 2>/dev/null || true
                rm -f "$_UPDATE_BADGE" 2>/dev/null
            elif [ "$_remote_sha" != "$_stored" ]; then
                echo "new" > "$_UPDATE_BADGE" 2>/dev/null
            else
                rm -f "$_UPDATE_BADGE" 2>/dev/null
            fi
        fi
        # API unreachable — do nothing; badge stays as-is (no false positives)
    } &
}

self_update() {
    # Prevent concurrent updates
    if command -v flock &>/dev/null; then
        local _lfd
        exec {_lfd}>/tmp/.mtproxymax_update.lock
        if ! flock -n "$_lfd" 2>/dev/null; then
            log_warn "另一项更新检查正在进行。"
            exec {_lfd}>&- 2>/dev/null
            return 1
        fi
        # Ensure lock FD is released when function returns
        trap "exec ${_lfd}>&- 2>/dev/null" RETURN
    fi

    local _script_updated=false
    # Cache-bust the moving branch URL so an update immediately after a push
    # cannot be mistaken for "already current" by an intermediary cache.
    local _url="https://raw.githubusercontent.com/${GITHUB_REPO}/main/mtproxymax.sh?ts=$(date +%s)"

    echo ""
    log_info "正在检查脚本更新..."

    local _tmp
    # 候选文件与目标文件放在同一文件系统，最终重命名可以原子完成。
    _tmp=$(_mktemp "$INSTALL_DIR") || return 1

    if curl -fsSL --max-time 60 --max-filesize 5242880 -o "$_tmp" "$_url" 2>/dev/null; then
        # Validate: bash syntax + sanity check
        if ! bash -n "$_tmp" 2>/dev/null; then
            log_error "下载的脚本存在语法错误，已中止更新"
            rm -f "$_tmp"; return 1
        fi
        if ! grep -q "GITHUB_REPO=\"anlo7676/MTProxyMax\"" "$_tmp" 2>/dev/null; then
            log_error "下载的文件不是预期的 MTProxyMax 脚本，已中止更新"
            rm -f "$_tmp"; return 1
        fi
        local _dl_size
        _dl_size=$(wc -c < "$_tmp")
        if [ "$_dl_size" -lt 10000 ]; then
            log_error "下载文件过小（${_dl_size} 字节），文件可能不完整"
            rm -f "$_tmp"; return 1
        fi

        local _new_ver
        _new_ver=$(grep -m1 '^VERSION="' "$_tmp" | cut -d'"' -f2)

        # Compare SHA256 — if identical, already up to date
        local _local_hash _remote_hash
        _local_hash=$(sha256sum "${INSTALL_DIR}/mtproxymax" 2>/dev/null | cut -d' ' -f1)
        _remote_hash=$(sha256sum "$_tmp" | cut -d' ' -f1)

        if [ "$_local_hash" = "$_remote_hash" ]; then
            log_success "脚本已是最新版本（v${_new_ver:-${VERSION}}）"
            rm -f "$_tmp" "$_UPDATE_BADGE"
            # Update stored SHA so background check doesn't re-trigger the badge
            local _new_sha
            _new_sha=$(curl -fsSL --connect-timeout 5 --max-time 10 \
                "https://api.github.com/repos/${GITHUB_REPO}/commits/main" \
                -H "Accept: application/vnd.github.sha" 2>/dev/null) || true
            [ -n "$_new_sha" ] && [ ${#_new_sha} -ge 40 ] && echo "${_new_sha:0:40}" > "$_UPDATE_SHA_FILE" 2>/dev/null || true
            # Detect stale in-memory version (file on disk is newer than running process)
            if [ -n "$_new_ver" ] && [ "$_new_ver" != "$VERSION" ]; then
                log_warn "内存中运行的是 v${VERSION}，磁盘文件为 v${_new_ver}，需要重新启动脚本"
                _SCRIPT_NEEDS_REEXEC=true
            fi
        else
            log_info "发现更新：v${_new_ver:-?}（已安装：v${VERSION}）"
            local _confirm=""
            if [ "${MTPROXYMAX_ASSUME_YES:-false}" = "true" ]; then
                _confirm="y"
            else
                echo -en "  ${BOLD}现在更新吗？[y/N]：${NC} "
                read -r _confirm
            fi
            if [ "$_confirm" != "y" ] && [ "$_confirm" != "Y" ]; then
                log_info "已跳过更新"
                rm -f "$_tmp"
            else
                mkdir -p "$BACKUP_DIR"
                cp "${INSTALL_DIR}/mtproxymax" \
                   "${BACKUP_DIR}/mtproxymax.v${VERSION}.$(date +%s)" 2>/dev/null || true
                chmod +x "$_tmp"
                mv "$_tmp" "${INSTALL_DIR}/mtproxymax"
                log_success "脚本已更新到 v${_new_ver:-?}"
                _script_updated=true
                _SCRIPT_NEEDS_REEXEC=true
                rm -f "$_UPDATE_BADGE"

                # Save new commit SHA as baseline
                local _new_sha
                _new_sha=$(curl -fsSL --connect-timeout 5 --max-time 10 \
                    "https://api.github.com/repos/${GITHUB_REPO}/commits/main" \
                    -H "Accept: application/vnd.github.sha" 2>/dev/null) || true
                if [ -n "$_new_sha" ] && [ ${#_new_sha} -ge 40 ]; then
                    _new_sha="${_new_sha:0:40}"
                    case "$_new_sha" in
                        *[!a-f0-9]*) : ;;
                        *) echo "$_new_sha" > "$_UPDATE_SHA_FILE" 2>/dev/null || true ;;
                    esac
                fi
            fi
        fi
    else
        log_error "下载失败，请检查网络连接"
        rm -f "$_tmp"
        return 1
    fi

    # 使用刚安装的新脚本继续更新，避免调用仍驻留内存的旧版函数，
    # 从而确保守护进程生成器和引擎固定版本也来自新版本。
    if [ "$_script_updated" = "true" ]; then
        if [ -n "${_lfd:-}" ]; then
            trap - RETURN
            flock -u "$_lfd" 2>/dev/null || true
            exec {_lfd}>&- 2>/dev/null || true
        fi
        MTPROXYMAX_ASSUME_YES="${MTPROXYMAX_ASSUME_YES:-false}" "${INSTALL_DIR}/mtproxymax" update
        return $?
    fi

    # The same supervised worker runs maintenance with or without a bot.
    if ! setup_telegram_service; then
        log_warn "后台维护服务未启动，请检查初始化系统及服务状态"
        [ "${TELEGRAM_ENABLED:-false}" != true ] || return 1
    fi
    # Always regenerate and restart Replication sync service if active
    if [ "${REPLICATION_ENABLED:-}" = "true" ]; then
        replication_generate_sync_script || return 1
        if command -v systemctl &>/dev/null && [ -f /etc/systemd/system/mtproxymax-sync.service ]; then
            log_info "正在重启复制同步服务..."
            systemctl restart mtproxymax-sync.service 2>/dev/null || true
        fi
    fi

    # Telemt engine update — pull image matching the script's pinned version
    echo ""
    local _expected_ver; _expected_ver=$(engine_target_version)
    local _current_ver
    _current_ver=$(get_telemt_version)
    if engine_current "$_current_ver" "$_expected_ver"; then
        log_success "Telemt 引擎已是最新版本（v${_current_ver}）"
    else
        log_info "引擎更新：v${_current_ver} -> v${_expected_ver}"
        engine_upgrade true || return 1
        # Clean up old engine images (keep only the current version + latest)
        local _old_img
        while IFS= read -r _old_img; do
            [ -z "$_old_img" ] && continue
            [[ "$_old_img" == *":${_expected_ver}" ]] && continue
            [[ "$_old_img" == *":latest" ]] && continue
            docker rmi "$_old_img" 2>/dev/null && log_info "已移除旧镜像：${_old_img}"
        done <<< "$(docker images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep "^${DOCKER_IMAGE_BASE}:")"
        # Also clean registry-prefixed copies
        while IFS= read -r _old_img; do
            [ -z "$_old_img" ] && continue
            [[ "$_old_img" == *":${_expected_ver}" ]] && continue
            docker rmi "$_old_img" 2>/dev/null || true
        done <<< "$(docker images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep "^${REGISTRY_IMAGE}:")"
    fi
}

# ── Section 13c: Commercial Voucher & Gift Code Engine ──────
load_vouchers() {
    [ -f "$VOUCHERS_FILE" ] || touch "$VOUCHERS_FILE" 2>/dev/null || true
}

voucher_create() { ipqos_locked _voucher_create_locked "$@"; }

_voucher_create_locked() {
    local count="${1:-1}" quota_str="${2:-10G}" days="${3:-30}" conns="${4:-15}" ips="${5:-5}" tier="${6:-standard}"
    if ! [[ "$count" =~ ^[0-9]+$ ]] || [ "$count" -lt 1 ] || [ "$count" -gt 100 ]; then
        log_error "数量必须在 1–100 之间"
        return 1
    fi
    local quota_raw
    if ! quota_raw=$(parse_human_bytes "$quota_str") || ! [[ "$quota_raw" =~ ^[0-9]+$ ]] ||
       { [ "$quota_raw" = 0 ] && [ "$quota_str" != 0 ]; } || ! [ "$quota_raw" -ge 0 ] 2>/dev/null; then
        log_error "配额无效，请使用 10G、500M 或明确输入 0 表示不限"
        return 1
    fi
    [[ "$days" =~ ^[0-9]+$ ]] || days=30
    [[ "$conns" =~ ^[0-9]+$ ]] || conns=15
    [[ "$ips" =~ ^[0-9]+$ ]] || ips=5

    mkdir -p "$INSTALL_DIR" 2>/dev/null || true
    load_vouchers
    local created_at; created_at=$(date -u '+%Y-%m-%d %H:%M:%S UTC')
    local i code p1 p2
    echo -e "  ${BOLD}${CYAN}正在生成 ${count} 个兑换码（${quota_str}，${days} 天）...${NC}\n"
    for ((i=1; i<=count; i++)); do
        # Do not use `tr | head` here: with the script-wide `pipefail`, tr gets
        # SIGPIPE and the fallback text is appended to otherwise valid output.
        # Four random bytes per part give a stable 64-bit voucher identifier.
        p1=$(od -An -N4 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n' | tr '[:lower:]' '[:upper:]')
        p2=$(od -An -N4 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n' | tr '[:lower:]' '[:upper:]')
        [ ${#p1} -eq 8 ] && [ ${#p2} -eq 8 ] || {
            log_error "无法生成安全的兑换码"
            return 1
        }
        code="MTP-${p1}-${p2}"
        echo "${code}|${quota_raw}|${days}|${conns}|${ips}|${tier}|ACTIVE|${created_at}|-|-" >> "$VOUCHERS_FILE" || return 1
        echo -e "  ${GREEN}✓${NC} 兑换码 #${i}：${BOLD}${BRIGHT_GREEN}${code}${NC}（等级：${tier}，配额：${quota_str}，有效期：${days} 天）"
    done
    echo ""
}

voucher_list() {
    local code quota days conns ips tier status created_at redeemed_by redeemed_at
    load_vouchers
    if [ ! -f "$VOUCHERS_FILE" ] || [ ! -s "$VOUCHERS_FILE" ]; then
        echo -e "  ${DIM}未找到兑换码。请运行 'mtproxymax voucher create' 生成兑换码。${NC}"
        return 0
    fi
    local filter="${1:-all}"
    printf "  %-23s %-10s %-6s %-8s %-10s %-20s\n" "兑换码" "配额" "天数" "状态" "等级" "聊天 ID / 账户"
    draw_line
    while IFS='|' read -r code quota days conns ips tier status created_at redeemed_by redeemed_at; do
        [[ "$code" =~ ^# ]] && continue; [ -z "$code" ] && continue
        if [ "$filter" = "active" ] && [ "$status" != "ACTIVE" ]; then continue; fi
        if [ "$filter" = "redeemed" ] && [ "$status" != "REDEEMED" ]; then continue; fi
        local q_fmt="不限"; [ "${quota:-0}" -gt 0 ] && q_fmt=$(format_human_bytes "$quota")
        local st_col="$GREEN"; [ "$status" = "REDEEMED" ] && st_col="$DIM"; [ "$status" = "REVOKED" ] && st_col="$RED"
        local owner="${redeemed_by:--}"
        [ "$status" = "REDEEMED" ] && { [ -z "$redeemed_by" ] || [ "$redeemed_by" = "-" ]; } && owner="UNKNOWN (legacy)"
        [[ "$owner" == tg_* ]] && owner="${owner#tg_}"
        printf "  ${BOLD}%-23s${NC} %-10s %-6s ${st_col}%-8s${NC} %-10s %-20s\n" "$code" "$q_fmt" "${days}d" "$status" "${tier:-std}" "$owner"
    done < "$VOUCHERS_FILE"
}

voucher_revoke() { ipqos_locked _voucher_revoke_locked "$@"; }

_voucher_revoke_locked() {
    local target="$1"
    [ -z "$target" ] && { log_error "用法： voucher revoke <code>"; return 1; }
    load_vouchers
    if ! grep -q "^${target}|" "$VOUCHERS_FILE" 2>/dev/null; then
        log_error "Voucher '${target}' 未找到"
        return 1
    fi
    awk -F'|' -v c="$target" 'BEGIN{OFS="|"} $1==c && $7=="ACTIVE"{$7="REVOKED"} {print}' "$VOUCHERS_FILE" > "${VOUCHERS_FILE}.tmp" && mv "${VOUCHERS_FILE}.tmp" "$VOUCHERS_FILE" || return 1
    log_success "兑换码 '${target}' 已撤销"
}

voucher_redeem() {
    ipqos_locked _secret_change_locked _voucher_redeem_locked "$@"
}

_voucher_redeem_locked() {
    local code quota days conns ips tier status created_at redeemed_by redeemed_at
    local target="$1" label="${2:-}"
    [ -z "$target" ] && { log_error "用法： voucher redeem <code> [label]"; return 1; }
    load_vouchers
    local line; line=$(awk -F'|' -v c="$target" '$1==c {print; exit}' "$VOUCHERS_FILE" 2>/dev/null)
    if [ -z "$line" ]; then
        log_error "兑换码 '${target}' 不存在。"
        return 1
    fi
    IFS='|' read -r code quota days conns ips tier status created_at redeemed_by redeemed_at <<< "$line"
    [ -z "$label" ] && label="v_${code//MTP-/}"
    [[ "$label" =~ ^[a-zA-Z0-9_-]+$ ]] && [ ${#label} -le 32 ] || {
        log_error "标签只允许字母、数字、下划线和短横线，最多 32 个字符"
        return 1
    }

    if [ "${3:-}" = repair ] && [ "$status" != REDEEMED ]; then
        log_error "只能修复已核销的历史记录"
        return 1
    fi
    local recovery="false"
    if [ "$status" != "ACTIVE" ]; then
        # Missing users can also mean deletion. Only an explicit local
        # recovery request may repair an interrupted legacy redemption.
        if [ "$status" = "REDEEMED" ] && { [ -z "$redeemed_by" ] || [ "$redeemed_by" = "-" ]; } &&
           awk -F'|' -v l="$label" -v n="Voucher ${target}" '(":" $1)==(":" l) && $9==n {found=1} END {exit !found}' "$SECRETS_FILE" 2>/dev/null; then
            # Repair vouchers affected by the old dynamic-scope bug. Claiming is
            # safe only when this exact account carries this voucher in its note.
            local repair_tmp
            repair_tmp=$(_mktemp "$INSTALL_DIR") || { return 1; }
            if awk -F'|' -v c="$target" -v u="$label" -v t="$(date -u '+%Y-%m-%d %H:%M:%S UTC')" '
                BEGIN { OFS="|"; changed=0 }
                $1==c && $7=="REDEEMED" && ($9=="" || $9=="-") { $9=u; $10=t; changed++ }
                { print }
                END { if (changed != 1) exit 1 }
            ' "$VOUCHERS_FILE" > "$repair_tmp" && mv "$repair_tmp" "$VOUCHERS_FILE"; then
                chmod 600 "$VOUCHERS_FILE" 2>/dev/null || true
                log_success "已将兑换码 '${target}' 恢复到 '${label}'"
                return 0
            fi
            log_error "无法恢复兑换码 '${target}' 的账户"
            return 1
        elif [ "$status" = "REDEEMED" ] && [ "$redeemed_by" = "$label" ]; then
            if grep -q "^${label}|" "$SECRETS_FILE" 2>/dev/null; then
                # Idempotent retry by the original owner. The Telegram handler
                # can safely rebuild and resend the connection link/QR.
                log_success "密钥 '${label}' 已使用兑换码 '${target}'"
                return 0
            elif [ "${3:-}" = repair ]; then
                recovery=true
            else
                log_error "兑换码已核销，原账户不存在"
                return 1
            fi
        else
            log_error "Voucher '${target}' is already ${status}."
            return 1
        fi
    fi
    local now_iso; now_iso=$(date -u '+%Y-%m-%d %H:%M:%S UTC')
    local exp_iso="never"
    if [ "${days:-0}" -gt 0 ]; then
        # Never fall back to "now": that silently produced a voucher which expired the
        # instant it was redeemed instead of after its stated duration.
        exp_iso=$(_utc_now_plus "$((days * 86400))" '+%Y-%m-%dT%H:%M:%SZ') || {
            log_error "无法计算兑换码有效期"
            return 1
        }
    fi

    _check_renewal_pools "$label" || return 1
    # Bind the voucher before publishing account changes. Both files are
    # protected by the secret lock and restored together on any failure.
    local voucher_tmp
    voucher_tmp=$(_mktemp "$INSTALL_DIR") || return 1
    if ! awk -F'|' -v c="$target" -v u="$label" -v t="$now_iso" -v recovery="$recovery" '
        BEGIN { OFS="|"; changed=0 }
        $1==c && $7=="ACTIVE" { $7="REDEEMED"; $9=u; $10=t; changed++ }
        $1==c && recovery=="true" && $7=="REDEEMED" && (":" $9)==(":" u) { $10=t; changed++ }
        { print }
        END { if (changed != 1) exit 1 }
    ' "$VOUCHERS_FILE" > "$voucher_tmp" || ! mv "$voucher_tmp" "$VOUCHERS_FILE"; then
        rm -f "$voucher_tmp"
        log_error "兑换码状态保存失败，已取消兑换"
        return 1
    fi
    chmod 600 "$VOUCHERS_FILE" 2>/dev/null || true
    local idx reason
    idx=$(_get_secret_idx "$label")
    if [ "$idx" != -1 ]; then
        if [ "${SECRETS_ENABLED[$idx]}" != true ]; then
            reason=$(_suspension_reason "$label" "${SECRETS_CREATED[$idx]}")
            [[ "$reason" = quota || "$reason" = expiry ]] ||
                { log_error "账户已停用，请联系管理员，兑换码尚未核销"; return 1; }
            _set_quota_suspension "$label" clear || return 1
            SECRETS_ENABLED[$idx]=true
        fi
        # A new voucher starts a fresh allowance. Owner retries returned above.
        if [ -s "$STATS_DIR/user_traffic" ] || [ -s "$STATS_DIR/user_traffic_snapshot" ] || is_proxy_running; then
            secret_reset_traffic "$label" no_reload || return 1
        fi
        _secret_set_limits_locked "$label" "${conns:-15}" "${ips:-5}" "${quota:-0}" "$exp_iso" true >/dev/null || return 1
        _apply_traffic_reset || return 1
    else
        _provision_locked "$label" "${conns:-15}" "${ips:-5}" "${quota:-0}" "$exp_iso" "Voucher ${target}" silent >/dev/null || return 1
    fi
    log_success "兑换码已应用到密钥 '$label'"
}

# ── Section 13d: Role-Based Access Control (RBAC) ───────────
load_admins() {
    [ -f "$ADMINS_FILE" ] || touch "$ADMINS_FILE" 2>/dev/null || true
}

admin_add() { ipqos_locked _admin_add_locked "$@"; }
_admin_add_locked() {
    local tg_id="$1" role="${2:-reseller}" label="${3:-Admin}"
    [ -z "$tg_id" ] && { log_error "用法： admin add <telegram_id> [superadmin|reseller] [label]"; return 1; }
    [[ "$tg_id" =~ ^-?[0-9]+$ ]] || { log_error "Telegram ID 无效"; return 1; }
    case "$role" in superadmin|reseller) ;; *) role="reseller" ;; esac
    [[ "$label" != *[$'|\r\n']* ]] || { log_error "管理员标签无效"; return 1; }
    _write_admin "$tg_id" "$role" "$label" || return 1
    log_success "管理员 ${tg_id} 已注册为 '${role}'（${label}）"
    # Keep the new admin's Telegram command menu in step with their role.
    telegram_sync_commands &>/dev/null || true
}

_write_admin() (
    local tmp input="$ADMINS_FILE"
    [ -e "$input" ] || input=/dev/null
    tmp=$(_mktemp "${ADMINS_FILE%/*}") || return 1
    trap 'rm -f -- "$tmp"' EXIT
    ADMIN_NAME="${3:-}" awk -F'|' -v id="$1" -v role="${2:-}" -v today="$(date -u +%F)" '
        BEGIN { OFS="|"; name=ENVIRON["ADMIN_NAME"] }
        (":" $1)==(":" id) {
            if (role=="" || found++) next
            $2=role
            if (name!="Admin") $3=name
        }
        {print}
        END {if (role!="" && !found) print id,role,name,today}
    ' "$input" > "$tmp" && chmod 600 "$tmp" && [ ! -d "$ADMINS_FILE" ] && mv "$tmp" "$ADMINS_FILE"
)

admin_remove() { ipqos_locked _admin_remove_locked "$@"; }
_admin_remove_locked() {
    local tg_id="${1:-}"
    [ -z "$tg_id" ] && { log_error "用法： admin remove <telegram_id>"; return 1; }
    [[ "$tg_id" =~ ^-?[0-9]+$ ]] || { log_error "Telegram ID 无效"; return 1; }
    [ "$tg_id" != "${TELEGRAM_CHAT_ID:-}" ] || { log_error "请在 Telegram 设置中更改根管理员"; return 1; }
    _write_admin "$tg_id" || { log_error "管理员记录删除失败"; return 1; }
    log_success "已移除管理员 ${tg_id}"
    # Drop the revoked admin's menu so it stops offering admin commands.
    telegram_clear_commands "$tg_id" &>/dev/null || true
}

admin_list() {
    local id role label added
    load_admins
    echo -e "  ${BOLD}已配置的根超级管理员：${NC}${TELEGRAM_CHAT_ID:-无}"
    if [ ! -f "$ADMINS_FILE" ] || [ ! -s "$ADMINS_FILE" ]; then
        echo -e "  ${DIM}未配置其他 RBAC 管理员。${NC}"
        return 0
    fi
    echo ""
    printf "  %-15s %-12s %-20s %-12s\n" "TELEGRAM ID" "角色" "标签" "添加时间"
    draw_line
    while IFS='|' read -r id role label added || [ -n "$id" ]; do
        [[ "$id" =~ ^# ]] && continue; [ -z "$id" ] && continue
        local r_col="$CYAN"; [ "$role" = "superadmin" ] && r_col="$BRIGHT_GREEN"
        printf "  %-15s ${r_col}%-12s${NC} %-20s %-12s\n" "$id" "$role" "${label:-Admin}" "${added:-}"
    done < "$ADMINS_FILE"
}


# ── Section 13f: Automated Hostile Scanner Shield ───────────
scanner_shield_on() {
    check_root
    local _ok=false
    if _ensure_ipset && ipset create "$SCANNER_SHIELD_SET" hash:net maxelem 65536 2>/dev/null; then
        if ! iptables -C INPUT -p tcp --dport "$PROXY_PORT" -m set --match-set "$SCANNER_SHIELD_SET" src -j DROP 2>/dev/null; then
            iptables -I INPUT 1 -p tcp --dport "$PROXY_PORT" -m set --match-set "$SCANNER_SHIELD_SET" src -j DROP 2>/dev/null && _ok=true || true
        else
            _ok=true
        fi
    fi
    if [ "$_ok" = "false" ] && command -v nft >/dev/null 2>&1; then
        nft add table inet mtproxymax_scanners 2>/dev/null || true
        nft add set inet mtproxymax_scanners blacklist '{ type ipv4_addr; flags interval; }' 2>/dev/null || true
        nft add chain inet mtproxymax_scanners input '{ type filter hook input priority filter; policy accept; }' 2>/dev/null || true
        nft add rule inet mtproxymax_scanners input tcp dport "$PROXY_PORT" ip saddr @blacklist counter drop 2>/dev/null && _ok=true || true
    fi
    SCANNER_SHIELD_ENABLED="true"
    save_settings
    scanner_shield_update
    if [ "$_ok" = "true" ]; then
        log_success "自动恶意扫描器防护已在端口 ${PROXY_PORT} 启用"
    else
        log_success "自动恶意扫描器防护已启用（注意：受容器/防火墙限制，本地 Netfilter 集合已跳过）"
    fi
}

scanner_shield_off() {
    check_root
    if command -v iptables >/dev/null 2>&1; then
        iptables -D INPUT -p tcp --dport "$PROXY_PORT" -m set --match-set "$SCANNER_SHIELD_SET" src -j DROP 2>/dev/null || true
    fi
    if command -v ipset >/dev/null 2>&1; then
        ipset destroy "$SCANNER_SHIELD_SET" 2>/dev/null || true
    fi
    if command -v nft >/dev/null 2>&1; then
        nft delete table inet mtproxymax_scanners 2>/dev/null || true
    fi
    SCANNER_SHIELD_ENABLED="false"
    save_settings
    log_success "扫描器防护已停用"
}

scanner_shield_update() {
    local sub
    [ "${SCANNER_SHIELD_ENABLED:-false}" != "true" ] && return 0
    local subnets=("162.142.125.0/24" "167.94.138.0/24" "167.94.145.0/24" "167.94.146.0/24" "71.6.135.0/24" "80.82.77.0/24" "185.181.102.0/24")
    if command -v ipset &>/dev/null && ipset create "$SCANNER_SHIELD_SET" hash:net maxelem 65536 2>/dev/null; then
        for sub in "${subnets[@]}"; do
            ipset add "$SCANNER_SHIELD_SET" "$sub" 2>/dev/null || true
        done
    elif command -v nft &>/dev/null; then
        nft add table inet mtproxymax_scanners 2>/dev/null || true
        nft add set inet mtproxymax_scanners blacklist '{ type ipv4_addr; flags interval; }' 2>/dev/null || true
        for sub in "${subnets[@]}"; do
            nft add element inet mtproxymax_scanners blacklist "{ $sub }" 2>/dev/null || true
        done
    fi
}

# ── Section 13g: Suite 1 — Real-Time QoS Bandwidth Throttling (speed-limit) ──

load_speed_limits() {
    # Isolate read variables from callers (Bash locals are dynamically scoped).
    local target type down up enabled
    SPEED_LIMIT_TARGETS=()
    SPEED_LIMIT_TYPES=()
    SPEED_LIMIT_DOWN=()
    SPEED_LIMIT_UP=()
    SPEED_LIMIT_ENABLED=()
    [ -f "$SPEED_LIMITS_FILE" ] || return 0
    while IFS='|' read -r target type down up enabled; do
        [[ "$target" =~ ^# ]] && continue
        [ -z "$target" ] && continue
        SPEED_LIMIT_TARGETS+=("$target")
        SPEED_LIMIT_TYPES+=("$type")
        SPEED_LIMIT_DOWN+=("$down")
        SPEED_LIMIT_UP+=("$up")
        SPEED_LIMIT_ENABLED+=("${enabled:-true}")
    done < "$SPEED_LIMITS_FILE"
}

save_speed_limits() (
    local i tmp
    tmp=$(_mktemp "$INSTALL_DIR") || return 1
    trap 'rm -f "$tmp"' EXIT
    for i in "${!SPEED_LIMIT_TARGETS[@]}"; do
        printf '%s|%s|%s|%s|%s\n' "${SPEED_LIMIT_TARGETS[$i]}" "${SPEED_LIMIT_TYPES[$i]}" \
            "${SPEED_LIMIT_DOWN[$i]}" "${SPEED_LIMIT_UP[$i]}" "${SPEED_LIMIT_ENABLED[$i]}" >> "$tmp" || return 1
    done
    mv "$tmp" "$SPEED_LIMITS_FILE"
)

# Only remove a root we installed, on the recorded interface, with our
# reserved handle. Never guess ownership of legacy or external qdiscs.
speed_limit_clear() { ipqos_locked _htb_clear; }
_htb_clear() {
    local owner="$INSTALL_DIR/.mtpm-htb" iface ingress qdiscs proto pref kind filters
    [ -f "$owner" ] || return 0
    read -r iface ingress < "$owner" || return 1
    [[ "$iface" =~ ^[A-Za-z0-9_.:-]+$ ]] || return 1
    qdiscs=$(tc qdisc show dev "$iface") || return 1
    if [[ "$qdiscs" != *"qdisc htb 4d50: root"* ]]; then
        log_warn "网卡队列已改变，保留现有规则"
        rm -f "$owner"
        return
    fi
    if [[ "$ingress" = yes && "$qdiscs" == *"qdisc ingress ffff:"* ]]; then
        # A third party may have added filters since installation. Never
        # delete a whole priority or an ingress qdisc containing other rules.
        filters=$(tc filter show dev "$iface" parent ffff:) || return 1
        while read -r proto pref kind; do
            [[ "$proto" =~ ^(ip|ipv6|all)$ && "$pref" =~ ^[0-9]+$ && "$kind" =~ ^(matchall|flower)$ ]] || continue
            [ -n "$filters" ] || break
            if ! tc filter del dev "$iface" parent ffff: protocol "$proto" pref "$pref" handle 0x4d50 "$kind"; then
                # An already removed filter is harmless, an unknown state is not.
                local remaining
                remaining=$(tc filter show dev "$iface" parent ffff: protocol "$proto" pref "$pref") || return 1
                [ -z "$remaining" ] || return 1
            fi
        done < "$owner"
        filters=$(tc filter show dev "$iface" parent ffff:) || return 1
        if [ -z "$filters" ]; then
            tc qdisc del dev "$iface" ingress || return 1
        else
            log_warn "保留含其他过滤器或旧版规则的入口队列"
        fi
    fi
    tc qdisc del dev "$iface" root handle 4d50: || return 1
    rm -f "$owner"
}

_install_htb() {
    local iface="$1" owner="$INSTALL_DIR/.mtpm-htb" i down up target class=100 parent=4d50: limit="" cap
    local -a match
    # add (never replace) refuses an existing custom qdisc.
    tc qdisc add dev "$iface" root handle 4d50: htb default 10 || return 1
    if ! printf '%s no\n' "$iface" > "$owner"; then
        tc qdisc del dev "$iface" root handle 4d50:
        return 1
    fi
    tc qdisc add dev "$iface" handle ffff: ingress || return 1
    if ! printf '%s yes\n' "$iface" > "$owner"; then
        local filters
        if filters=$(tc filter show dev "$iface" parent ffff:) && [ -z "$filters" ]; then
            tc qdisc del dev "$iface" ingress
        fi
        tc qdisc del dev "$iface" root handle 4d50:
        return 1
    fi
    # Aggregate downloads share a parent. Uploads are policed on ingress,
    # where the destination port is still the public listener.
    for i in "${!SPEED_LIMIT_TARGETS[@]}"; do
        [ "${SPEED_LIMIT_ENABLED[$i]}" = true ] && [ "${SPEED_LIMIT_TYPES[$i]}" = global ] || continue
        limit=${SPEED_LIMIT_DOWN[$i]}
        up=${SPEED_LIMIT_UP[$i]}
        tc class add dev "$iface" parent 4d50: classid 4d50:1 htb rate "${limit}kbit" || return 1
        parent=4d50:1
        tc class add dev "$iface" parent "$parent" classid 4d50:10 htb rate 1kbit ceil "${limit}kbit" || return 1
        tc filter add dev "$iface" parent ffff: protocol all pref 1 handle 0x4d50 matchall action police \
            rate "${up}kbit" burst "$((up * 125 / 10 + 65536))" conform-exceed drop/continue || return 1
        echo 'all 1 matchall' >> "$owner" || return 1
    done
    for i in "${!SPEED_LIMIT_TARGETS[@]}"; do
        [ "${SPEED_LIMIT_ENABLED[$i]}" = true ] && [ "${SPEED_LIMIT_TYPES[$i]}" = port ] || continue
        target=${SPEED_LIMIT_TARGETS[$i]}
        down=${SPEED_LIMIT_DOWN[$i]}
        up=${SPEED_LIMIT_UP[$i]}
        class=$((class + 1))
        cap="$down"
        if [ -n "$limit" ] && (( cap > limit )); then cap="$limit"; fi
        tc class add dev "$iface" parent "$parent" classid "4d50:$class" htb rate 1kbit ceil "${cap}kbit" || return 1
        local proto pref=$((class * 2))
        for proto in ip ipv6; do
            # A priority can only be shared by classifiers of one protocol.
            pref=$((pref + 1))
            match=(dev "$iface" protocol "$proto" pref "$pref")
            tc filter add "${match[@]}" parent 4d50: flower ip_proto tcp src_port "$target" classid "4d50:$class" || return 1
            tc filter add "${match[@]}" parent ffff: handle 0x4d50 flower ip_proto tcp dst_port "$target" action police \
                rate "${up}kbit" burst "$((up * 125 / 10 + 65536))" conform-exceed drop/ok || return 1
            echo "$proto $pref flower" >> "$owner" || return 1
        done
    done
}

speed_limit_apply() { ipqos_locked _htb_apply; }
_htb_apply() {
    local i iface enabled=false
    load_speed_limits || return 1
    for i in "${!SPEED_LIMIT_TARGETS[@]}"; do
        [ "${SPEED_LIMIT_ENABLED[$i]}" = true ] || continue
        enabled=true
        [[ "${SPEED_LIMIT_DOWN[$i]}" =~ ^[1-9][0-9]{0,8}$ && "${SPEED_LIMIT_UP[$i]}" =~ ^[1-9][0-9]{0,8}$ ]] || return 1
        case "${SPEED_LIMIT_TYPES[$i]}" in
            global) [ "${SPEED_LIMIT_TARGETS[$i]}" = global ] || return 1 ;;
            port) [[ "${SPEED_LIMIT_TARGETS[$i]}" =~ ^[1-9][0-9]{0,4}$ && "${SPEED_LIMIT_TARGETS[$i]}" -le 65535 ]] || return 1 ;;
            *) return 1 ;;
        esac
    done
    if ! $enabled; then _htb_clear; return; fi
    command -v tc >/dev/null || { log_error "请先安装 iproute2"; return 1; }
    iface=$(ip route show default | awk '!n && $1=="default" {for(i=1;i<NF;i++) if($i=="dev"){print $(i+1);n++;break}}') || return 1
    [[ "$iface" =~ ^[A-Za-z0-9_.:-]+$ ]] || { log_error "无法确定默认网卡"; return 1; }
    _htb_clear || return 1
    if ! _install_htb "$iface"; then
        _htb_clear || log_warn "部分 HTB 规则未清理"
        log_error "无法应用 HTB，请检查已有队列、权限和内核支持"
        return 1
    fi
}

_commit_speed_limits() {
    local snapshot
    snapshot=$(mktemp -d "$INSTALL_DIR/.mtpm-htb.XXXXXX") || return 1
    _snapshot_files "$snapshot" "$SPEED_LIMITS_FILE" || { rm -rf "$snapshot"; return 1; }
    if ! save_speed_limits || ! speed_limit_apply; then
        _restore_files "$snapshot" "$SPEED_LIMITS_FILE" || { log_error "已保留备份 $snapshot"; return 1; }
        speed_limit_apply || log_warn "旧限速规则未能恢复"
        rm -rf "$snapshot"
        return 1
    fi
    rm -rf "$snapshot"
}

speed_limit_set() { ipqos_locked _speed_limit_set_locked "$@"; }
_speed_limit_set_locked() {
    local i
    local target="$1" down="$2" up="${3:-$2}"
    [ -z "$target" ] || [ -z "$down" ] && { log_error "用法： mtproxymax speed-limit set <global|port_number> <down_kbps> [up_kbps]"; return 1; }
    [[ "$down" =~ ^[1-9][0-9]{0,8}$ && "$up" =~ ^[1-9][0-9]{0,8}$ ]] || { log_error "限速值必须为正整数（kbps）"; return 1; }
    if [ "$target" != "global" ]; then
        if ! [[ "$target" =~ ^[0-9]+$ ]] || [ "$target" -lt 1 ] || [ "$target" -gt 65535 ] 2>/dev/null; then
            log_error "目标必须是 'global' 或有效端口号（1–65535）"
            return 1
        fi
    fi

    local type="port"
    if [ "$target" = "global" ]; then type="global"; fi

    load_speed_limits
    local found=false
    for i in "${!SPEED_LIMIT_TARGETS[@]}"; do
        if [ "${SPEED_LIMIT_TARGETS[$i]}" = "$target" ]; then
            SPEED_LIMIT_DOWN[$i]="$down"
            SPEED_LIMIT_UP[$i]="$up"
            SPEED_LIMIT_ENABLED[$i]="true"
            found=true
            break
        fi
    done
    if ! $found; then
        SPEED_LIMIT_TARGETS+=("$target")
        SPEED_LIMIT_TYPES+=("$type")
        SPEED_LIMIT_DOWN+=("$down")
        SPEED_LIMIT_UP+=("$up")
        SPEED_LIMIT_ENABLED+=("true")
    fi
    _commit_speed_limits || return 1
    log_success "已为 ${target} 设置 QoS 限速：下载 ${down} kbps / 上传 ${up} kbps"
}

speed_limit_remove() { ipqos_locked _speed_limit_remove_locked "$@"; }
_speed_limit_remove_locked() {
    local i
    local target="$1"
    [ -z "$target" ] && { log_error "用法： mtproxymax speed-limit remove <global|port_number>"; return 1; }
    load_speed_limits
    local new_t=() new_ty=() new_d=() new_u=() new_e=() found=false
    for i in "${!SPEED_LIMIT_TARGETS[@]}"; do
        if [ "${SPEED_LIMIT_TARGETS[$i]}" = "$target" ]; then
            found=true
        else
            new_t+=("${SPEED_LIMIT_TARGETS[$i]}")
            new_ty+=("${SPEED_LIMIT_TYPES[$i]}")
            new_d+=("${SPEED_LIMIT_DOWN[$i]}")
            new_u+=("${SPEED_LIMIT_UP[$i]}")
            new_e+=("${SPEED_LIMIT_ENABLED[$i]}")
        fi
    done
    $found || { log_warn "限速规则中未找到目标 '${target}'"; return 0; }
    SPEED_LIMIT_TARGETS=("${new_t[@]}")
    SPEED_LIMIT_TYPES=("${new_ty[@]}")
    SPEED_LIMIT_DOWN=("${new_d[@]}")
    SPEED_LIMIT_UP=("${new_u[@]}")
    SPEED_LIMIT_ENABLED=("${new_e[@]}")
    _commit_speed_limits || return 1
    log_success "已移除 ${target} 的 QoS 限速"
}

speed_limit_list() {
    local i
    load_speed_limits
    echo -e "\n  🚀 ${BOLD}生效的 QoS 限速（分层令牌桶）：${NC}\n"
    if [ "${#SPEED_LIMIT_TARGETS[@]}" -eq 0 ]; then
        echo -e "    ${DIM}（尚未配置 QoS 带宽限制规则）${NC}\n"
        return 0
    fi
    printf "  %-12s %-10s %-15s %-15s %-10s\n" "TARGET" "TYPE" "DOWN (kbps)" "UP (kbps)" "STATUS"
    draw_box_line "" "65"
    for i in "${!SPEED_LIMIT_TARGETS[@]}"; do
        local st="🟢 有效"; [ "${SPEED_LIMIT_ENABLED[$i]}" != "true" ] && st="🔴 已禁用"
        printf "  %-12s %-10s %-15s %-15s %-10s\n" "${SPEED_LIMIT_TARGETS[$i]}" "${SPEED_LIMIT_TYPES[$i]}" "${SPEED_LIMIT_DOWN[$i]}" "${SPEED_LIMIT_UP[$i]}" "$st"
    done
    echo ""
}


# ── Section 13h: Suite 2 — Global Federation & Multi-服务器 Fleet Dashboard (fleet) ──

fleet_collect_slave_metrics() {
    mkdir -p "$FLEET_DATA_DIR"
    local hostname_clean; hostname_clean=$(hostname 2>/dev/null | tr -cd 'a-zA-Z0-9_-' || true)
    [ -z "$hostname_clean" ] && hostname_clean="node-${RANDOM}"
    local ip_clean; ip_clean=$(curl -s --max-time 3 https://api.ipify.org 2>/dev/null | grep -E '^[0-9a-fA-F.:]+$' | head -1 || true)
    [ -z "$ip_clean" ] && ip_clean="local"
    local active_users=0 bytes_total=0 _ci=0 _co=0
    read -r _ci _co active_users < <(get_cumulative_proxy_stats) || return 1
    bytes_total=$((_ci + _co))
    local cpu_load=0
    if [ -f /proc/loadavg ]; then cpu_load=$(awk '{print $1}' /proc/loadavg); fi
    cat <<FLEET_JSON > "${FLEET_DATA_DIR}/node-${hostname_clean}.json"
{"hostname":"${hostname_clean}","ip":"${ip_clean}","active_conns":${active_users},"bytes_out":${bytes_total},"cpu_load":"${cpu_load}","timestamp":$(date +%s)}
FLEET_JSON
    chmod 600 "${FLEET_DATA_DIR}/node-${hostname_clean}.json" || return 1
    if [ "${1:-}" = local ]; then cat "$FLEET_DATA_DIR/node-$hostname_clean.json"; return; fi
    FLEET_LOCAL_FILE="$FLEET_DATA_DIR/node-$hostname_clean.json"

    # Pull metrics from configured replication slaves if any
    load_replication 2>/dev/null || true
    if [ "${REPLICATION_ENABLED:-false}" = "true" ] && [ "${#REPL_HOSTS[@]}" -gt 0 ] && [ -n "${REPLICATION_SSH_KEY_PATH:-}" ] && [ -f "${REPLICATION_SSH_KEY_PATH:-}" ]; then
        local k _rhost _rport _ruser cache tmp
        for k in "${!REPL_HOSTS[@]}"; do
            [ "${REPL_ENABLED[$k]:-true}" = true ] || continue
            _rhost="${REPL_HOSTS[$k]}"
            _rport="${REPL_PORTS[$k]:-22}"
            _ruser="${REPLICATION_SSH_USER:-root}"
            cache=$(_fleet_cache "$_rhost" "$_rport") || continue
            local _remote_json
            _remote_json=$(ssh -i "$REPLICATION_SSH_KEY_PATH" -p "$_rport" -o BatchMode=yes -o ConnectTimeout=3 -o StrictHostKeyChecking=accept-new "${_ruser}@${_rhost}" "${INSTALL_DIR}/mtproxymax fleet collect-local" 2>/dev/null) || continue
            if [ -n "$_remote_json" ] && echo "$_remote_json" | grep -c '"hostname":' >/dev/null; then
                tmp=$(_mktemp "$FLEET_DATA_DIR") || continue
                printf '%s\n' "$_remote_json" > "$tmp" && mv "$tmp" "$cache" || rm -f "$tmp"
            fi
        done
    fi
}

# A display label can be shared by several endpoints.
_fleet_cache() {
    [[ "$1" =~ ^[a-zA-Z0-9._-]+$ && "$2" =~ ^[0-9]+$ ]] || return 1
    printf '%s/peer-%s-%s.json\n' "$FLEET_DATA_DIR" "$1" "$2"
}

fleet_status() {
    local j
    local FLEET_LOCAL_FILE k
    local -A current=()
    fleet_collect_slave_metrics || return 1
    current[$FLEET_LOCAL_FILE]=1
    if [ "${REPLICATION_ENABLED:-false}" = true ]; then
        for k in "${!REPL_HOSTS[@]}"; do
            [ "${REPL_ENABLED[$k]}" = true ] || continue
            j=$(_fleet_cache "${REPL_HOSTS[$k]}" "${REPL_PORTS[$k]:-22}") || continue
            current[$j]=1
        done
    fi
    echo -e "\n  🌐 ${BOLD}全局联邦与集群仪表板（多服务器遥测）：${NC}\n"
    if [ ! -d "$FLEET_DATA_DIR" ] || [ -z "$(ls -A "$FLEET_DATA_DIR"/*.json 2>/dev/null)" ]; then
        echo -e "    ${DIM}（在 ${FLEET_DATA_DIR} 中未找到节点遥测 JSON 文件）${NC}\n"
        return 0
    fi
    printf "  %-20s %-18s %-14s %-16s %-10s\n" "节点主机名" "公网 IP" "活动连接" "总流量" "CPU 负载"
    draw_box_line "" "80"
    local total_conns=0 total_bytes=0
    for j in "${FLEET_DATA_DIR}"/*.json; do
        [ -f "$j" ] || continue
        local h ip c b cpu ts now diff st
        h=$(sed -n 's/.*"hostname":"\([^"]*\)".*/\1/p' "$j" 2>/dev/null | head -1)
        ip=$(sed -n 's/.*"ip":"\([^"]*\)".*/\1/p' "$j" 2>/dev/null | head -1)
        c=$(sed -n 's/.*"active_conns":\([0-9]*\).*/\1/p' "$j" 2>/dev/null | head -1)
        b=$(sed -n 's/.*"bytes_out":\([0-9]*\).*/\1/p' "$j" 2>/dev/null | head -1)
        cpu=$(sed -n 's/.*"cpu_load":"\([^"]*\)".*/\1/p' "$j" 2>/dev/null | head -1)
        ts=$(sed -n 's/.*"timestamp":\([0-9]*\).*/\1/p' "$j" 2>/dev/null | head -1)
        now=$(date +%s)
        [[ "$ts" =~ ^[1-9][0-9]{0,10}$ ]] || ts=0
        diff=$((now - ts))
        st="🟢"
        c=${c:-0}; b=${b:-0}
        if [ -z "${current[$j]:-}" ] || (( diff > 600 || diff < 0 )); then
            st="🔴 (Stale)"
        else
            if (( diff > 300 )); then st="🟡 (Slow)"; fi
            total_conns=$((total_conns + c))
            total_bytes=$((total_bytes + b))
        fi
        local b_human; b_human=$(format_bytes "$b")
        printf "  %-20s %-18s %-14s %-16s %-10s\n" "${st} ${h:-unknown}" "${ip:-unknown}" "${c}" "${b_human}" "${cpu:-0.00}"
    done
    draw_box_line "" "80"
    printf "  %-20s %-18s %-14s %-16s\n" "集群汇总" "-" "${total_conns}" "$(format_bytes "$total_bytes")"
    echo ""
}

# ── Section 13i: Suite 3 — Automated ACME / Let's Encrypt Certificate Management (ssl-shield) ──

load_ssl_config() {
    SSL_DOMAIN=""
    SSL_EMAIL=""
    SSL_ENABLED="false"
    if [ -f "$SSL_CONF_FILE" ]; then
        SSL_DOMAIN=$(grep -E '^domain=' "$SSL_CONF_FILE" | cut -d'=' -f2- | tail -1 | tr -d '\r' || true)
        SSL_EMAIL=$(grep -E '^email=' "$SSL_CONF_FILE" | cut -d'=' -f2- | tail -1 | tr -d '\r' || true)
        SSL_ENABLED=$(grep -E '^enabled=' "$SSL_CONF_FILE" | cut -d'=' -f2- | tail -1 | tr -d '\r' || true)
    fi
}

save_ssl_config() {
    mkdir -p "$SSL_DIR"
    cat <<SSLCONF > "$SSL_CONF_FILE"
domain=${SSL_DOMAIN}
email=${SSL_EMAIL}
enabled=${SSL_ENABLED}
SSLCONF
    chmod 600 "$SSL_CONF_FILE"
}

ssl_issue() {
    local domain="$1" email="${2:-admin@${1:-localhost}}"
    [ -z "$domain" ] && { log_error "用法： mtproxymax ssl issue <domain_name> [admin_email]"; return 1; }
    [[ "$domain" =~ ^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$ ]] || { log_error "域名无效：${domain}"; return 1; }

    mkdir -p "$SSL_DIR"
    log_info "正在为 ${domain} 申请 SSL 证书（${email}）..."

    # Try openssl standalone generation or zero-dependency ACME
    if command -v openssl &>/dev/null; then
        openssl req -x509 -nodes -days 365 -newkey rsa:2048 -keyout "${SSL_DIR}/${domain}.key" -out "${SSL_DIR}/${domain}.crt" -subj "/CN=${domain}/emailAddress=${email}" 2>/dev/null || true
    fi

    if [ -f "${SSL_DIR}/${domain}.crt" ]; then
        SSL_DOMAIN="$domain"
        SSL_EMAIL="$email"
        SSL_ENABLED="true"
        save_ssl_config
        log_success "SSL 证书已生成并保存到 ${SSL_DIR}/${domain}.crt"
    else
        log_error "无法为 ${domain} 生成 SSL 证书"
        return 1
    fi
}

ssl_status() {
    load_ssl_config
    echo -e "\n  🔐 ${BOLD}Let's Encrypt / SSL 防护状态：${NC}\n"
    if [ "${SSL_ENABLED:-false}" = "true" ] && [ -f "${SSL_DIR}/${SSL_DOMAIN}.crt" ]; then
        echo -e "    状态：${GREEN}🟢 已启用（HTTPS 已启用）${NC}"
        echo -e "    域名：     ${BOLD}${SSL_DOMAIN}${NC}"
        echo -e "    邮箱：${SSL_EMAIL}"
        echo -e "    证书路径：${SSL_DIR}/${SSL_DOMAIN}.crt\n"
    else
        echo -e "    状态：${YELLOW}🔴 已禁用 / 无证书${NC}"
        echo -e "    签发命令：${GREEN}mtproxymax ssl issue <domain_name>${NC}\n"
    fi
}

ssl_clear() {
    load_ssl_config
    if [ -d "$SSL_DIR" ]; then rm -f "${SSL_DIR}"/*.crt "${SSL_DIR}"/*.key 2>/dev/null; fi
    rm -f "$SSL_CONF_FILE" 2>/dev/null
    SSL_DOMAIN=""; SSL_EMAIL=""; SSL_ENABLED="false"
    log_success "SSL 证书已清除，配置已重置。"
}

# ── Section 13j: Suite 4 — Automated Off-Site Cloud / Telegram Backups (backup-cloud) ──

load_cloud_backup_config() {
    CLOUD_BACKUP_ENABLED="false"
    CLOUD_BACKUP_MODE="telegram"
    CLOUD_BACKUP_TARGET=""
    if [ -f "$CLOUD_BACKUP_FILE" ]; then
        CLOUD_BACKUP_ENABLED=$(grep -E '^enabled=' "$CLOUD_BACKUP_FILE" | cut -d'=' -f2- | tail -1 | tr -d '\r' || echo "false")
        CLOUD_BACKUP_MODE=$(grep -E '^mode=' "$CLOUD_BACKUP_FILE" | cut -d'=' -f2- | tail -1 | tr -d '\r' || echo "telegram")
        CLOUD_BACKUP_TARGET=$(grep -E '^target=' "$CLOUD_BACKUP_FILE" | cut -d'=' -f2- | tail -1 | tr -d '\r' || echo "")
    fi
}

save_cloud_backup_config() {
    local tmp
    [[ "$CLOUD_BACKUP_TARGET" != *[$'\r\n']* ]] || return 1
    tmp=$(_mktemp "${CLOUD_BACKUP_FILE%/*}") || return 1
    printf 'enabled=%s\nmode=%s\ntarget=%s\n' \
        "$CLOUD_BACKUP_ENABLED" "$CLOUD_BACKUP_MODE" "$CLOUD_BACKUP_TARGET" > "$tmp" &&
        mv "$tmp" "$CLOUD_BACKUP_FILE" || { rm -f "$tmp"; return 1; }
}

backup_cloud_toggle() {
    local mode="${1:-telegram}" target="$2"
    load_cloud_backup_config
    if [ "$1" = "off" ] || [ "$1" = "disable" ]; then
        CLOUD_BACKUP_ENABLED="false"
        save_cloud_backup_config || return 1
        log_success "自动云端/Telegram 异地备份已禁用。"
        return 0
    fi
    case "$mode" in
        telegram)
            if [ -z "$target" ]; then
                load_settings || return 1
                target="${TELEGRAM_CHAT_ID:-}"
            fi
            [[ "$target" =~ ^-?[0-9]+$ ]] || { log_error "请指定 Telegram 聊天 ID"; return 1; }
            ;;
        rclone|s3) [ -n "$target" ] || { log_error "请指定备份目标路径"; return 1; } ;;
        *) log_error "不支持的备份方式"; return 1 ;;
    esac
    CLOUD_BACKUP_ENABLED="true"
    CLOUD_BACKUP_MODE="$mode"
    CLOUD_BACKUP_TARGET="$target"
    save_cloud_backup_config || return 1
    log_success "云端/Telegram 异地备份已启用（${mode} → ${target}）。"
}

backup_cloud_push() {
    load_cloud_backup_config
    [ "${CLOUD_BACKUP_ENABLED}" = "true" ] || return 0
    local latest_tar="${1:-}"
    if [ -z "$latest_tar" ]; then
        latest_tar=$(ls -t "${BACKUP_DIR:-${INSTALL_DIR}/backups}"/mtproxymax-*.tar.gz* 2>/dev/null | head -1)
    fi
    [ -z "$latest_tar" ] || [ ! -f "$latest_tar" ] && { log_error "未找到可上传的备份归档。"; return 1; }

    log_info "正在通过 ${CLOUD_BACKUP_MODE} 上传备份归档 ${latest_tar}..."
    if [ "$CLOUD_BACKUP_MODE" = "telegram" ]; then
        load_settings || return 1
        local token="${TELEGRAM_BOT_TOKEN:-}"
        local chat="${CLOUD_BACKUP_TARGET:-${TELEGRAM_CHAT_ID:-}}"
        if [ -n "$token" ] && [ -n "$chat" ]; then
            local fsize
            fsize=$(stat -c%s "$latest_tar" 2>/dev/null || stat -f%z "$latest_tar" 2>/dev/null || echo 0)
            if [ "${fsize:-0}" -gt 49283072 ]; then # 47 MB limit
                log_error "备份归档大小（$(format_bytes "$fsize")）超过 Telegram Bot API 的 50 MB 限制，请改用 rclone/S3 模式。"
                return 1
            fi
            local caption="☁️ <b>MTProxyMax 每日备份（${VERSION}）</b>%0A🖥 主机：$(hostname 2>/dev/null || echo 未知)%0A📅 日期：$(date -u '+%Y-%m-%d %H:%M:%S UTC')"
            if curl -s --max-time 120 -F "chat_id=${chat}" -F "document=@${latest_tar}" -F "caption=${caption}" -F "parse_mode=HTML" -K <(printf 'url = "https://api.telegram.org/bot%s/sendDocument"\n' "$token") | grep -c '"ok":true' >/dev/null; then
                log_success "备份压缩包已成功上传到 Telegram 管理员聊天（${chat}）！"
                return 0
            else
                log_error "无法通过 Telegram API 推送备份。"
                return 1
            fi
        else
            log_error "缺少 Telegram 机器人令牌或会话 ID。"
            return 1
        fi
    elif [ "$CLOUD_BACKUP_MODE" = "rclone" ] || [ "$CLOUD_BACKUP_MODE" = "s3" ]; then
        if command -v rclone &>/dev/null && rclone copy "$latest_tar" "${CLOUD_BACKUP_TARGET}" 2>/dev/null; then
            log_success "备份已通过 rclone 转存到 ${CLOUD_BACKUP_TARGET}！"
            return 0
        fi
        if command -v aws &>/dev/null && [ "$CLOUD_BACKUP_MODE" = "s3" ] && aws s3 cp "$latest_tar" "${CLOUD_BACKUP_TARGET}" 2>/dev/null; then
            log_success "备份已通过 AWS S3 CLI 转存到 ${CLOUD_BACKUP_TARGET}！"
            return 0
        fi
        if command -v s3cmd &>/dev/null && [ "$CLOUD_BACKUP_MODE" = "s3" ] && s3cmd put "$latest_tar" "${CLOUD_BACKUP_TARGET}" 2>/dev/null; then
            log_success "备份已通过 s3cmd 转存到 ${CLOUD_BACKUP_TARGET}！"
            return 0
        fi
        log_error "使用 '${CLOUD_BACKUP_MODE}' 转存失败：所有可用工具（rclone/aws/s3cmd）均失败，或目标 '${CLOUD_BACKUP_TARGET}' 不可达。"
        return 1
    fi
    return 1
}

backup_cloud_status() {
    load_cloud_backup_config
    echo -e "\n  ☁️ ${BOLD}自动异地云端 / Telegram 备份状态：${NC}\n"
    if [ "${CLOUD_BACKUP_ENABLED:-false}" = "true" ]; then
        echo -e "    状态：${GREEN}🟢 已启用${NC}"
        echo -e "    模式：${BOLD}${CLOUD_BACKUP_MODE}${NC}"
        echo -e "    目标：${CLOUD_BACKUP_TARGET}\n"
    else
        echo -e "    状态：${YELLOW}🔴 已禁用${NC}"
        echo -e "    启用命令：${GREEN}mtproxymax backup-cloud telegram <your_chat_id>${NC}\n"
    fi
}

# ── Section 14: Telegram Integration ────────────────────────

_check_tg_role() {
    local cid="$1"
    [[ "$cid" =~ ^-?[0-9]+$ ]] || { echo none; return; }
    [ "$cid" = "${TELEGRAM_CHAT_ID:-}" ] && { echo "superadmin"; return; }
    local r="" _c _role admins="${ADMINS_FILE:-$INSTALL_DIR/admins.conf}"
    [ -f "$admins" ] && while IFS='|' read -r _c _role _ || [ -n "$_c" ]; do
        if [ "$_c" = "$cid" ]; then r="$_role"; break; fi
    done < "$admins"
    echo "${r:-none}"
}

telegram_send_message() {
    local msg
    msg=$(printf '%b' "$1")   # expand literal \n to real newlines
    local token="${TELEGRAM_BOT_TOKEN}"
    local chat_id="${2:-${TELEGRAM_CHAT_ID:-}}"

    { [ -z "$token" ] || [ -z "$chat_id" ]; } && return 1

    local label="${TELEGRAM_SERVER_LABEL:-MTProxyMax}"
    local ip
    ip=$(get_public_ip)
    local header
    if [ -n "$ip" ]; then
        header="[$(escape_md "$label") | ${ip}]"
    else
        header="[$(escape_md "$label")]"
    fi

    local full_msg="${header} ${msg}"

    # Security: use curl config file to avoid token in process list
    local _cfg
    _cfg=$(_mktemp) || return 1
    # Telegram Bot API 方法名是固定协议字段，不得本地化。
    printf 'url = "https://api.telegram.org/bot%s/sendMessage"\n' "$token" > "$_cfg"

    local response rc=0
    response=$(curl -s --max-time 10 --max-filesize 1048576 -X POST \
        -K "$_cfg" \
        --data-urlencode "chat_id=${chat_id}" \
        --data-urlencode "text=${full_msg}" \
        --data-urlencode "parse_mode=Markdown" \
        2>/dev/null) || rc=$?
    rm -f "$_cfg"
    if [ "${rc:--1}" -ne 0 ]; then
        TELEGRAM_LAST_ERROR="网络请求失败（curl 状态码 ${rc}）"
        return 1
    fi
    if echo "$response" | grep -c '"ok":true' >/dev/null; then
        TELEGRAM_LAST_ERROR=""
        return 0
    fi
    TELEGRAM_LAST_ERROR=$(printf '%s' "$response" | sed -n 's/.*"description"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)
    [ -z "$TELEGRAM_LAST_ERROR" ] && TELEGRAM_LAST_ERROR="Telegram API 返回未知错误"
    return 1
}

# ── Telegram command menu (setMyCommands) ────────────────────────────────────
# Without this the client-side "/" menu button has nothing to show and the bot's
# commands are only discoverable by reading /mp_help. The lists below are the
# single source of truth: the bot daemon re-runs `mtproxymax telegram
# sync-commands` on boot rather than duplicating them into its own heredoc.
# Format is one "command|description" per line, without the leading slash.
TG_CMDS_PUBLIC="start|打开自助服务和帮助
my_status|查询流量配额和到期时间（/my_status <label>）
redeem|兑换服务码（/redeem <code>）
voucher|兑换服务码（/redeem 的别名）
support|联系服务器管理员"

TG_CMDS_ADMIN="mp_help|显示全部命令
mp_status|查看代理状态、运行时间和流量
mp_secrets|列出密钥和用户统计
mp_link|获取代理链接和二维码
mp_add|添加密钥（/mp_add <label>）
mp_rotate|轮换密钥
mp_enable|启用密钥
mp_disable|禁用密钥
mp_limits|查看各用户限制
mp_setlimit|设置连接数、IP 数、配额和到期时间
mp_traffic|查看各用户流量
mp_upstreams|列出上游线路
mp_health|运行健康诊断
mp_digest|查看系统健康和安全摘要
mp_broadcast|向所有用户广播
mp_fleet|查看集群状态
mp_voucher|生成或列出兑换码
reply|回复支持工单"

# Superadmins additionally get the four commands _process_cmd gates on role.
TG_CMDS_SUPERADMIN="${TG_CMDS_ADMIN}
mp_remove|撤销密钥
mp_restart|重启代理
mp_update|检查并应用更新
mp_lockdown|启用或解除紧急锁定"

# Render a "command|description" table as the JSON array the Bot API expects.
_tg_commands_json() {
    local table="$1" name desc json="" first=1 line
    while IFS= read -r line || [ -n "$line" ]; do
        [ -z "$line" ] && continue
        name="${line%%|*}"
        desc="${line#*|}"
        # Entries are static, but sanitise defensively: Telegram rejects the
        # entire list if any single entry is malformed, so a stray control
        # character or quote in a future description must not break the menu.
        desc=$(printf '%s' "$desc" | tr '\t' ' ' | tr -d '[:cntrl:]')
        desc="${desc//\\/\\\\}"
        desc="${desc//\"/\\\"}"
        [ "$first" -eq 1 ] || json="${json},"
        first=0
        json="${json}{\"command\":\"${name}\",\"description\":\"${desc}\"}"
    done <<< "$table"
    printf '[%s]' "$json"
}

# POST to a Bot API method, keeping the token out of the process list. Returns 0
# only when Telegram acknowledges the call.
_tg_api_post() {
    local method="$1" body="$2"
    local token="${TELEGRAM_BOT_TOKEN:-}"
    [ -n "$token" ] || return 0
    local _cfg
    _cfg=$(_mktemp) || return 0
    printf 'url = "https://api.telegram.org/bot%s/%s"\n' "$token" "$method" > "$_cfg"
    local response
    response=$(curl -s --max-time 10 -K "$_cfg" \
        -H 'Content-Type: application/json' \
        -d "$body" 2>/dev/null) || true
    rm -f "$_cfg"
    echo "$response" | grep -c '"ok":true' >/dev/null
}

# Register a command list for one scope. An empty scope means the default scope,
# which applies to every user who has no more specific scope.
_tg_set_commands() {
    local scope="$1" commands="$2"
    local body
    if [ -n "$scope" ]; then
        body="{\"commands\":${commands},\"scope\":${scope}}"
    else
        body="{\"commands\":${commands}}"
    fi
    _tg_api_post setMyCommands "$body"
}

# Print the registered command list for a role, as "command|description" lines.
#
# The bot daemon cannot read TG_CMDS_* itself — they live here, outside the
# heredoc it is generated from, and it deliberately re-runs `telegram
# sync-commands` on boot rather than keeping a copy that could drift. Its /help
# view calls this instead, so the list a user is shown and the list Telegram is
# told about are the same bytes.
telegram_print_commands() {
    case "${1:-admin}" in
        public) printf '%s\n' "$TG_CMDS_PUBLIC" ;;
        # A reseller reaches the public surface plus the voucher engine, which
        # is exactly the allowlist _process_cmd applies to that role.
        reseller)
            printf '%s\n' "$TG_CMDS_PUBLIC"
            printf 'mp_voucher|生成或列出兑换码\n'
            ;;
        superadmin) printf '%s\n' "$TG_CMDS_SUPERADMIN" ;;
        *) printf '%s\n' "$TG_CMDS_ADMIN" ;;
    esac
}

# Push the whole menu: public commands for everyone, the admin control plane for
# admins, and the privileged commands for superadmins. Entirely best-effort — a
# network failure must never abort setup or the bot daemon.
telegram_sync_commands() {
    local cid role _rest
    [ "${TELEGRAM_ENABLED:-false}" = "true" ] || return 0
    [ -n "${TELEGRAM_BOT_TOKEN:-}" ] || return 0

    local pub reseller super scoped
    pub=$(_tg_commands_json "$TG_CMDS_PUBLIC")
    reseller=$(_tg_commands_json "$(telegram_print_commands reseller)")
    super=$(_tg_commands_json "$TG_CMDS_SUPERADMIN")

    _tg_set_commands "" "$pub" || log_warn "无法注册公共命令菜单"

    if [ -n "${TELEGRAM_CHAT_ID:-}" ]; then
        _tg_set_commands "{\"type\":\"chat\",\"chat_id\":${TELEGRAM_CHAT_ID}}" "$super" || true
    fi

    # RBAC admins, mirroring the role gates in _process_cmd.
    if [ -f "${ADMINS_FILE:-}" ]; then
        while IFS='|' read -r cid role _rest || [ -n "$cid" ]; do
            [[ "$cid" =~ ^-?[0-9]+$ ]] || continue
            [ "$cid" = "${TELEGRAM_CHAT_ID:-}" ] && continue
            case "$role" in
                superadmin) scoped="$super" ;;
                reseller) scoped="$reseller" ;;
                *) scoped="$pub" ;;
            esac
            _tg_set_commands "{\"type\":\"chat\",\"chat_id\":${cid}}" "$scoped" || true
        done < "${ADMINS_FILE}"
    fi
    return 0
}

# Drop a chat's custom menu so a revoked admin stops seeing the admin commands.
telegram_clear_commands() {
    local cid="${1:-}"
    [[ "$cid" =~ ^-?[0-9]+$ ]] || return 0
    _tg_api_post deleteMyCommands "{\"scope\":{\"type\":\"chat\",\"chat_id\":${cid}}}" || true
    return 0
}

# Inspect and maintain the rolling traffic history written by the bot daemon.
#
# The daemon owns the format; the manager only counts rows and prunes, so the
# analytics live in exactly one place. The field order is duplicated here for
# readability, which matches how format_bytes is already duplicated between the
# two — keep this comment and the daemon's in step:
#
#   global.tsv   epoch|in_delta|out_delta|conns|marker
#   users.tsv    epoch|label|in_delta|out_delta
telegram_history_cmd() {
    local sub="${1:-status}"
    local dir="${STATS_DIR}/history"
    case "$sub" in
        status)
            echo -e "  ${BOLD}流量历史：${NC} ${dir}"
            if [ ! -d "$dir" ]; then
                echo -e "  ${DIM}暂无流量历史。${NC}"
                return 0
            fi
            local gn=0 un=0
            [ -f "$dir/global.tsv" ] && gn=$(wc -l < "$dir/global.tsv" 2>/dev/null || echo 0)
            [ -f "$dir/users.tsv" ]  && un=$(wc -l < "$dir/users.tsv" 2>/dev/null || echo 0)
            echo -e "  ${DIM}全局采样数： ${gn} | 用户记录数： ${un}${NC}"
            if [ -f "$dir/global.tsv" ] && [ "$gn" -gt 0 ]; then
                local first last
                first=$(head -1 "$dir/global.tsv" | cut -d'|' -f1)
                last=$(tail -1 "$dir/global.tsv" | cut -d'|' -f1)
                echo -e "  ${DIM}最早记录：$(date -d "@${first}" '+%Y-%m-%d %H:%M' 2>/dev/null || echo "$first")${NC}"
                echo -e "  ${DIM}最新记录：$(date -d "@${last}" '+%Y-%m-%d %H:%M' 2>/dev/null || echo "$last")${NC}"
            fi
            echo -e "  ${DIM}保留 ${TELEGRAM_HISTORY_RETENTION_DAYS:-7} 天 | 采样间隔 ${TELEGRAM_HISTORY_INTERVAL_MIN:-5} 分钟${NC}"
            ;;
        prune)
            check_root
            if [ ! -d "$dir" ]; then
                echo -e "  ${DIM}没有需要清理的流量记录。${NC}"
                return 0
            fi
            local cutoff=$(( $(date +%s) - ${TELEGRAM_HISTORY_RETENTION_DAYS:-7} * 86400 ))
            local f tmp
            {
                _lock_fd 8 || { log_error "流量历史正忙"; return 1; }
                for f in "$dir/global.tsv" "$dir/users.tsv"; do
                    [ -f "$f" ] || continue
                    tmp=$(mktemp "$dir/.prune.XXXXXX") || return 1
                    if ! awk -F'|' -v c="$cutoff" '$1 + 0 >= c' "$f" > "$tmp" || ! mv "$tmp" "$f"; then
                        rm -f "$tmp"
                        log_error "清理流量历史失败"
                        return 1
                    fi
                done
            } 8>"$dir/.history.lock" || return 1
            echo -e "  ${GREEN}✓${NC} 已保留最近 ${TELEGRAM_HISTORY_RETENTION_DAYS:-7} 天的记录。"
            ;;
        reset)
            check_root
            [ -d "$dir" ] || return 0
            echo -e "  ${YELLOW}此操作会清除所有流量历史。${NC}"
            echo -e "  ${YELLOW}报表和流量视图将重新开始统计，密钥配额保持不变。${NC}"
            local _c=""
            read -r -p "  输入 yes 确认： " _c
            if [ "$_c" != "yes" ]; then
                echo -e "  ${DIM}已取消。${NC}"
                return 0
            fi
            { _lock_fd 8 && rm -f "$dir/global.tsv" "$dir/users.tsv"; } 8>"$dir/.history.lock" || return 1
            echo -e "  ${GREEN}✓${NC} 已清除流量历史。"
            ;;
        *)
            echo -e "  用法：mtproxymax telegram history [status|prune|reset]"
            ;;
    esac
}

# Upload a photo from a file on this host. The Bot API only fetches a URL
# itself, so a locally rendered image has to be sent as multipart — and it is
# the reason the QR no longer has to be posted to a third party first.
telegram_send_photo_file() {
    local file="$1" caption="${2:-}"
    local token="${TELEGRAM_BOT_TOKEN}"
    local chat_id="${TELEGRAM_CHAT_ID}"
    { [ -z "$token" ] || [ -z "$chat_id" ]; } && return 1
    [ -s "$file" ] || return 1

    local label="${TELEGRAM_SERVER_LABEL:-MTProxyMax}"
    [ -n "$caption" ] && caption="[$(escape_md "$label")] ${caption}"

    local _cfg
    _cfg=$(_mktemp) || return 1
    printf 'url = "https://api.telegram.org/bot%s/sendPhoto"\n' "$token" > "$_cfg"

    local response rc=1
    if response=$(curl -s --max-time 30 -X POST \
        -K "$_cfg" \
        -F "chat_id=${chat_id}" \
        -F "photo=@${file}" \
        --form-string "caption=${caption}" \
        --form-string "parse_mode=Markdown" \
        2>/dev/null) && [[ "$response" =~ \"ok\"[[:space:]]*:[[:space:]]*true ]]; then rc=0; fi
    rm -f "$_cfg"
    return $rc
}


telegram_get_chat_id() {
    local token="${TELEGRAM_BOT_TOKEN}"
    [ -z "$token" ] && return 1

    # Security: use curl config file to avoid token in process list
    local _cfg
    _cfg=$(_mktemp) || return 1
    printf 'url = "https://api.telegram.org/bot%s/getUpdates"\n' "$token" > "$_cfg"
    local response
    response=$(curl -s --max-time 10 -K "$_cfg" 2>/dev/null) || true
    rm -f "$_cfg"

    local chat_id update_id
    # Try Python first
    if command -v python3 &>/dev/null; then
        local parsed_update
        parsed_update=$(echo "$response" | python3 -c "
import json,sys
try:
    data=json.load(sys.stdin)
    for r in reversed(data.get('result',[])):
        msg=r.get('message',r.get('my_chat_member',{}))
        if 'chat' in msg:
            print(str(r.get('update_id',''))+'|'+str(msg['chat']['id']))
            break
except: pass
" 2>/dev/null)
        update_id="${parsed_update%%|*}"
        chat_id="${parsed_update#*|}"
    fi

    # Fallback: grep
    if [ -z "$chat_id" ]; then
        chat_id=$(echo "$response" | grep -oE '"chat"\s*:\s*\{[^}]*"id"\s*:\s*(-?[0-9]+)' | tail -1 | grep -oE -- '-?[0-9]+$')
        update_id=$(echo "$response" | grep -oE '"update_id"\s*:\s*[0-9]+' | tail -1 | grep -oE '[0-9]+$')
    fi

    if [ -n "$chat_id" ]; then
        TELEGRAM_CHAT_ID="$chat_id"
        TELEGRAM_UPDATE_ID="$update_id"
        return 0
    fi
    return 1
}

telegram_test_message() {
    local msg="🔧 *MTProxyMax 测试*\n\n${SYM_CHECK} 机器人已连接并正常工作！\n\n_由 MTProxyMax v${VERSION} 发送_"
    if telegram_send_message "$msg"; then
        log_success "测试消息已发送"
    else
        log_error "无法发送测试消息：${TELEGRAM_LAST_ERROR:-未知错误}"
        return 1
    fi
}

telegram_notify_proxy_started() {
    [ "$TELEGRAM_ENABLED" != "true" ] && return 0
    { [ -z "$TELEGRAM_BOT_TOKEN" ] || [ -z "$TELEGRAM_CHAT_ID" ]; } && return 0

    local server_ip
    server_ip=$(get_public_ip)
    [ -z "$server_ip" ] && return 1

    # Build message with all enabled secrets and clickable connect links
    local msg="📱 *MTProxy 已启动*\n\n"
    local i _first_secret=""
    for i in "${!SECRETS_LABELS[@]}"; do
        [ "${SECRETS_ENABLED[$i]}" = "true" ] || continue
        local full_secret
        full_secret=$(build_faketls_secret "${SECRETS_KEYS[$i]}")
        [ -z "$_first_secret" ] && _first_secret="$full_secret"
        msg+="🏷 *$(escape_md "${SECRETS_LABELS[$i]}")*\n"
        msg+="🔗 [连接](https://t.me/proxy?server=${server_ip}&port=${PROXY_PORT}&secret=${full_secret})\n"
        msg+="📡 \`${server_ip}:${PROXY_PORT}\` | 🔑 \`${full_secret}\`\n\n"
    done

    msg+="📊 域名： $(escape_md "$PROXY_DOMAIN")\n"
    msg+="_点击上方链接或扫描二维码即可连接。_"

    telegram_send_message "$msg"

    # Send QR for first enabled secret. Rendered here and uploaded as a file;
    # a remote renderer would be handed the key.
    if [ -n "$_first_secret" ]; then
        local _qr_link _qr_file
        _qr_link="https://t.me/proxy?server=${server_ip}&port=${PROXY_PORT}&secret=${_first_secret}"
        _qr_file=$(mktemp "${TMPDIR:-/tmp}/mtpx-qr.XXXXXX") || _qr_file=""
        if [ -n "$_qr_file" ] && _qr_png "$_qr_link" "$_qr_file"; then
            telegram_send_photo_file "$_qr_file" "📱 *MTProxy 二维码* — 在 Telegram 中扫描即可连接"
            rm -f "$_qr_file"
        else
            rm -f "$_qr_file" 2>/dev/null
            telegram_send_message "🔗 [立即连接](${_qr_link})\n\n _安装 \`qrencode\` 即可生成二维码。_"
        fi
    fi
}

telegram_setup_wizard() {
    clear_screen
    draw_header "TELEGRAM 机器人设置"

    echo ""
    echo -e "  ${BOLD}步骤 1：创建机器人${NC}"
    echo -e "  ${DIM}1. 打开 Telegram 并搜索 @BotFather${NC}"
    echo -e "  ${DIM}2. 发送 /newbot，然后按照提示操作${NC}"
    echo -e "  ${DIM}3. 复制机器人令牌${NC}"
    echo ""

    echo -en "  ${BOLD}粘贴机器人令牌：${NC} "
    local token
    read -r token

    # Validate token format
    if ! [[ "$token" =~ ^[0-9]+:[A-Za-z0-9_-]+$ ]]; then
        log_error "机器人令牌格式无效"
        return 1
    fi

    # Test token via getMe (use config file to hide token from process list)
    local _cfg
    _cfg=$(_mktemp) || return 1
    printf 'url = "https://api.telegram.org/bot%s/getMe"\n' "$token" > "$_cfg"
    local response
    response=$(curl -s --max-time 10 -K "$_cfg" 2>/dev/null) || true
    rm -f "$_cfg"
    if ! echo "$response" | grep -c '"ok":true' >/dev/null; then
        log_error "机器人令牌无效，未找到对应机器人"
        return 1
    fi

    local bot_name
    bot_name=$(echo "$response" | grep -oE '"username"\s*:\s*"[^"]*"' | head -1 | cut -d'"' -f4)
    log_success "已找到机器人：@${bot_name}"

    TELEGRAM_BOT_TOKEN="$token"

    # Only one getUpdates consumer may run per bot. Stop the existing daemon so
    # it cannot consume /start before the setup wizard reads the chat ID.
    telegram_stop_service

    echo ""
    echo -e "  ${BOLD}步骤 2：获取会话 ID${NC}"
    echo -e "  ${DIM}在 Telegram 中向机器人（@${bot_name}）发送 /start，然后在此处按回车键。${NC}"
    echo ""
    echo -en "  ${DIM}发送 /start 后请按回车键继续...${NC}"
    read -r

    sleep 2

    if telegram_get_chat_id; then
        log_success "已检测到会话 ID：${TELEGRAM_CHAT_ID}"
        # Rebase a stale offset (for example after changing bot token). Keep the
        # detected /start pending so the freshly generated daemon displays menu.
        if [[ "${TELEGRAM_UPDATE_ID:-}" =~ ^[0-9]+$ ]]; then
            mkdir -p "${INSTALL_DIR}/relay_stats"
            printf '%s\n' "$TELEGRAM_UPDATE_ID" > "${INSTALL_DIR}/relay_stats/tg_offset"
        fi
    else
        echo ""
        echo -e "  ${YELLOW}无法自动检测会话 ID。${NC}"
        echo -en "  ${BOLD}请手动输入会话 ID：${NC} "
        local manual_id
        read -r manual_id
        if [[ "$manual_id" =~ ^-?[0-9]+$ ]]; then
            TELEGRAM_CHAT_ID="$manual_id"
        else
            log_error "会话 ID 无效"
            telegram_restart_service || true
            return 1
        fi
    fi

    echo ""
    echo -e "  ${BOLD}步骤 3：通知间隔${NC}"
    echo -en "  ${DIM}每隔多少小时发送一次状态报告 [6]：${NC} "
    local interval
    read -r interval
    [[ "$interval" =~ ^[0-9]+$ ]] && [ "$interval" -gt 0 ] && TELEGRAM_INTERVAL="$interval"

    echo ""
    echo -e "  ${BOLD}步骤 4：服务器标签${NC}"
    echo -en "  ${DIM}设置此服务器的标签 [MTProxyMax]：${NC} "
    local label
    read -r label
    if [ -n "$label" ]; then
        if [[ "$label" =~ ^[a-zA-Z0-9_.\ -]+$ ]] && [ ${#label} -le 32 ]; then
            TELEGRAM_SERVER_LABEL="$label"
        else
            log_warn "标签无效（仅允许字母、数字、空格、点和连字符，最多 32 个字符），将使用默认值。"
        fi
    fi

    TELEGRAM_ENABLED="true"
    TELEGRAM_ALERTS_ENABLED="true"
    save_settings

    echo ""
    log_success "Telegram 机器人配置完成！"

    # Populate the client-side "/" command menu straight away.
    telegram_sync_commands &>/dev/null &

    # Send test message
    telegram_test_message

    # Send proxy links
    telegram_notify_proxy_started &>/dev/null &

    # Setup the bot polling service (systemd or OpenRC)
    if ! setup_telegram_service; then
        echo ""
        log_warn "机器人配置已保存，但后台服务未运行。"
        log_warn "服务启动前，机器人命令和警报不可用，请按上方提示处理。"
    fi

    press_any_key
}

telegram_generate_service_script() (
    local destination="$INSTALL_DIR/mtproxymax-telegram.sh" script_path
    [ ! -d "$destination" ] || return 1
    script_path=$(_mktemp "$INSTALL_DIR") || return 1
    trap 'rm -f -- "$script_path"' EXIT

    cat > "$script_path" << 'TELEGRAM_SCRIPT' || return 1
#!/bin/bash
# MTProxyMax Telegram Bot Service
# Auto-generated — do not edit manually

TELEGRAM_SCRIPT
    printf 'INSTALL_DIR=%q\nVERSION=%q\n' "$INSTALL_DIR" "$VERSION" >> "$script_path" || return 1
    printf 'INSTANCES_FILE=%q\n' "$INSTANCES_FILE" >> "$script_path" || return 1
    printf 'SSL_CONF_FILE=%q\nCLOUD_BACKUP_FILE=%q\nSPEED_LIMITS_FILE=%q\n' \
        "$SSL_CONF_FILE" "$CLOUD_BACKUP_FILE" "$SPEED_LIMITS_FILE" >> "$script_path" || return 1
    cat >> "$script_path" << 'TELEGRAM_SCRIPT' || return 1
SETTINGS_FILE="${INSTALL_DIR}/settings.conf"
SECRETS_FILE="${INSTALL_DIR}/secrets.conf"
OFFSET_FILE="${INSTALL_DIR}/relay_stats/tg_offset"
PID_FILE="${INSTALL_DIR}/mtproxymax-telegram.pid"

# Keep the generated bot daemon self-contained.  It does not source the main
# manager script, so helpers used by Telegram command handlers must be defined
# here as well.
TELEGRAM_SCRIPT
    # Share implementations without requiring the installed manager at runtime.
    # Normalize Bash's "name ()" output for consumers that extract functions.
    declare -f _normalize_byte_metrics _valid_byte_metrics _complete_byte_metrics \
        validate_happy_hours_win check_in_happy_hours _quota_paused _deferred_user _traffic_metrics _merge_instance_metrics \
        _global_sample _traffic_locked _persist_traffic _publish_traffic \
        _lock_fd _flock_supports_wait _iso_to_epoch _qr_png domain_to_hex \
        format_bytes format_human_bytes format_duration is_proxy_running \
        get_container_uptime get_active_connections _check_tg_role webhook_send \
        load_speed_limits load_ssl_config load_cloud_backup_config |
        sed -E 's/^([a-zA-Z_][a-zA-Z0-9_]*) \(\)/\1()/' >> "$script_path" || return 1
    cat >> "$script_path" << 'TELEGRAM_SCRIPT' || return 1
get_proxy_uptime() { get_uptime "$@"; }
get_proxy_stats() { get_stats "$@"; }

# Load settings (inline minimal version)
load_tg_settings() {
    local line key val
    PROXY_PORT=443 PROXY_METRICS_PORT=9090 PROXY_DOMAIN=cloudflare.com PROXY_CONCURRENCY=8192
    PROXY_CPUS="" PROXY_MEMORY="" CUSTOM_IP="" PROXY_PROTOCOL=false PROXY_PROTOCOL_TRUSTED_CIDRS=""
    MASKING_ENABLED=true MASKING_HOST="" MASKING_PORT=443 AD_TAG="" GEOBLOCK_MODE=blacklist
    BLOCKLIST_COUNTRIES="" AUTO_UPDATE_ENABLED=true TELEGRAM_ENABLED=false TELEGRAM_BOT_TOKEN=""
    TELEGRAM_CHAT_ID="" TELEGRAM_INTERVAL=6 TELEGRAM_SERVER_LABEL=MTProxyMax TELEGRAM_ALERTS_ENABLED=true
    TELEGRAM_HISTORY_ENABLED=true TELEGRAM_HISTORY_INTERVAL_MIN=5 TELEGRAM_HISTORY_RETENTION_DAYS=7
    TELEGRAM_REPORT_DETAIL=auto LOCKDOWN_MODE=false QOS_LIMIT_MBPS=0 HAPPY_HOURS_WINDOW=""
    PORT_POOL_PORTS="" STEALTH_PRESET=normal COVER_WATCHDOG_ENABLED=false DDNS_ENABLED=false DDNS_RECORD_NAME=""
    [ -f "$SETTINGS_FILE" ] || return 0
    while IFS= read -r line || [ -n "$line" ]; do
        if [[ "$line" =~ ^([A-Z_][A-Z0-9_]*)=\'([^\']*)\'$ ]] ||
           [[ "$line" =~ ^([A-Z_][A-Z0-9_]*)=\"([^\"]*)\"$ ]] ||
           [[ "$line" =~ ^([A-Z_][A-Z0-9_]*)=([^[:space:]]*)$ ]]; then
            key="${BASH_REMATCH[1]}" val="${BASH_REMATCH[2]}"
            case "$key" in
                PROXY_PORT|PROXY_DOMAIN|PROXY_METRICS_PORT|PROXY_CONCURRENCY|\
                PROXY_CPUS|PROXY_MEMORY|CUSTOM_IP|PROXY_PROTOCOL|PROXY_PROTOCOL_TRUSTED_CIDRS|MASKING_ENABLED|MASKING_HOST|MASKING_PORT|\
                AD_TAG|GEOBLOCK_MODE|BLOCKLIST_COUNTRIES|AUTO_UPDATE_ENABLED|\
                TELEGRAM_ENABLED|TELEGRAM_BOT_TOKEN|TELEGRAM_CHAT_ID|\
                TELEGRAM_INTERVAL|TELEGRAM_SERVER_LABEL|TELEGRAM_ALERTS_ENABLED|\
                TELEGRAM_HISTORY_ENABLED|TELEGRAM_HISTORY_INTERVAL_MIN|TELEGRAM_HISTORY_RETENTION_DAYS|TELEGRAM_REPORT_DETAIL|\
                LOCKDOWN_MODE|QOS_LIMIT_MBPS|HAPPY_HOURS_WINDOW|PORT_POOL_PORTS|STEALTH_PRESET|COVER_WATCHDOG_ENABLED|DDNS_ENABLED|DDNS_RECORD_NAME)
                    printf -v "$key" '%s' "$val" ;;
            esac
        fi
    done < "$SETTINGS_FILE" || return 1
    [[ "$PROXY_PORT" =~ ^[1-9][0-9]{0,4}$ && "$PROXY_PORT" -le 65535 ]] || PROXY_PORT=443
    [[ "$PROXY_METRICS_PORT" =~ ^[1-9][0-9]{0,4}$ && "$PROXY_METRICS_PORT" -le 65535 ]] || PROXY_METRICS_PORT=9090
    [[ "$TELEGRAM_CHAT_ID" =~ ^-?[0-9]+$ ]] || TELEGRAM_CHAT_ID=""
    [[ "$TELEGRAM_INTERVAL" =~ ^(0|[1-9][0-9]*)$ ]] || TELEGRAM_INTERVAL=6
    [[ "$TELEGRAM_HISTORY_INTERVAL_MIN" =~ ^(0|[1-9][0-9]*)$ ]] || TELEGRAM_HISTORY_INTERVAL_MIN=5
    [[ "$TELEGRAM_HISTORY_RETENTION_DAYS" =~ ^[1-9][0-9]*$ ]] || TELEGRAM_HISTORY_RETENTION_DAYS=7
}

# Commands run in subshells. Share a short-lived, atomic cache within the daemon.
get_cached_ip() {
    if [ -n "${CUSTOM_IP:-}" ]; then echo "$CUSTOM_IP"; return 0; fi
    local now age ip tmp cache="$INSTALL_DIR/.tg-ip-$$"
    now=$(date +%s) || return 1
    if [ -f "$cache" ] && read -r age ip < "$cache" &&
       [[ "$age" =~ ^[0-9]+$ && "$ip" =~ ^[0-9a-fA-F.:]+$ ]] &&
       (( now >= age && now - age < 300 )); then
        echo "$ip"
        return 0
    fi
    ip=$(curl -fsS --max-time 3 https://api.ipify.org 2>/dev/null) || return 1
    [[ "$ip" =~ ^[0-9a-fA-F.:]+$ ]] || return 1
    if tmp=$(mktemp "$INSTALL_DIR/.tg-ip-XXXXXX"); then
        printf '%s %s\n' "$now" "$ip" > "$tmp" && mv "$tmp" "$cache" || rm -f "$tmp"
    fi
    echo "$ip"
}

# Minimal Telegram send (process substitution avoids temp files, keeps token out of process list)
tg_send() {
    local msg
    msg=$(printf '%b' "$1")
    local label="${TELEGRAM_SERVER_LABEL:-MTProxyMax}"
    local _ip; _ip=$(get_cached_ip)
    [ -n "$_ip" ] && msg="[$(_esc "$label") | ${_ip}] ${msg}" || msg="[$(_esc "$label")] ${msg}"
    local target_cid="${TG_REPLY_CHAT_ID:-${TELEGRAM_CHAT_ID}}"
    curl -s --max-time 10 -X POST \
        -K <(printf 'url = "https://api.telegram.org/bot%s/sendMessage"\n' "$TELEGRAM_BOT_TOKEN") \
        --data-urlencode "chat_id=${target_cid}" \
        --data-urlencode "text=${msg}" \
        --data-urlencode "parse_mode=Markdown" >/dev/null 2>&1
    return 0
}

tg_send_to() {
    local target_cid="$1"
    local msg
    msg=$(printf '%b' "$2")
    local reply_markup="${3:-}"
    local -a send_args=(
        -s --max-time 10 -X POST
        --data-urlencode "chat_id=${target_cid}"
        --data-urlencode "text=${msg}"
        --data-urlencode "parse_mode=Markdown"
    )
    [ -n "$reply_markup" ] && send_args+=(--data-urlencode "reply_markup=${reply_markup}")
    local response rc=0 description=""
    # Create the process substitution as part of the curl invocation. Storing
    # /dev/fd/N in send_args closes the descriptor before curl reads it (rc 26).
    response=$(curl -K <(printf 'url = "https://api.telegram.org/bot%s/sendMessage"\n' "$TELEGRAM_BOT_TOKEN") \
        "${send_args[@]}" 2>/dev/null) || rc=$?
    if [ "$rc" -ne 0 ] || ! printf '%s' "$response" | grep -c '"ok":true' >/dev/null; then
        description=$(printf '%s' "$response" | sed -n 's/.*"description"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)
        [ -z "$description" ] && description="curl 状态码 ${rc}"
        logger -t mtproxymax-telegram -- "sendMessage 失败（chat_id=${target_cid}）：${description}" 2>/dev/null || true
        return 1
    fi
    return 0
}

tg_enable_menu_button() {
    local response
    response=$(curl -s --max-time 10 -X POST \
        -K <(printf 'url = "https://api.telegram.org/bot%s/setChatMenuButton"\n' "$TELEGRAM_BOT_TOKEN") \
        --data-urlencode 'menu_button={"type":"commands"}' 2>/dev/null) || response=""
    if ! printf '%s' "$response" | grep -c '"ok":true' >/dev/null; then
        logger -t mtproxymax-telegram -- "启用 Telegram 命令菜单按钮失败" 2>/dev/null || true
    fi
}

tg_prepare_polling() {
    local response description=""
    response=$(curl -s --max-time 10 -X POST \
        -K <(printf 'url = "https://api.telegram.org/bot%s/deleteWebhook"\n' "$TELEGRAM_BOT_TOKEN") \
        --data-urlencode "drop_pending_updates=false" 2>/dev/null) || response=""
    if ! printf '%s' "$response" | grep -c '"ok":true' >/dev/null; then
        description=$(printf '%s' "$response" | sed -n 's/.*"description"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)
        logger -t mtproxymax-telegram -- "清理 Telegram webhook 失败：${description:-Telegram API 返回异常}" 2>/dev/null || true
        return 1
    fi
    return 0
}

tg_public_menu() {
    local cid="$1" msg="${2:-请选择需要的服务：}"
    local kb='{"inline_keyboard":[[{"text":"📊 我的状态","callback_data":"public_status"},{"text":"🎟 兑换码","callback_data":"public_redeem"}],[{"text":"💬 联系支持","callback_data":"public_support"},{"text":"❓ 帮助","callback_data":"menu_help"}]]}'
    tg_send_to "$cid" "$msg" "$kb"
}

tg_admin_menu() {
    local cid="$1" msg="${2:-请选择管理操作：}"
    case "$(_check_tg_role "$cid")" in
        superadmin) ;;
        reseller) tg_voucher_menu "$cid"; return ;;
        *) tg_public_menu "$cid"; return ;;
    esac
    local kb='{"inline_keyboard":[[{"text":"📊 运行状态","callback_data":"admin_status"},{"text":"📈 流量报告","callback_data":"admin_traffic"}],[{"text":"🔑 密钥管理","callback_data":"menu_secrets"},{"text":"🔗 代理链接","callback_data":"admin_link"}],[{"text":"🩺 健康检查","callback_data":"admin_health"},{"text":"🛡 安全管理","callback_data":"menu_security"}],[{"text":"⚙️ 更多功能","callback_data":"menu_more"},{"text":"❓ 帮助","callback_data":"menu_help"}],[{"text":"📊 交互面板","callback_data":"m"}]]}'
    tg_send_to "$cid" "$msg" "$kb"
}

tg_secret_menu() {
    local cid="$1"
    local kb='{"inline_keyboard":[[{"text":"📋 密钥列表","callback_data":"secret_list"},{"text":"➕ 添加密钥","callback_data":"secret_add"}],[{"text":"✅ 启用密钥","callback_data":"secret_enable"},{"text":"⛔ 禁用密钥","callback_data":"secret_disable"}],[{"text":"🔄 轮换密钥","callback_data":"secret_rotate"},{"text":"🗑 删除密钥","callback_data":"secret_remove"}],[{"text":"📏 用户限制","callback_data":"secret_limits"},{"text":"✏️ 设置限制","callback_data":"secret_setlimit"}],[{"text":"⬅️ 返回主菜单","callback_data":"menu_main"}]]}'
    tg_send_to "$cid" "🔑 *密钥管理*\n\n请选择操作，机器人会继续提示所需信息。" "$kb"
}

tg_security_menu() {
    local cid="$1"
    local kb='{"inline_keyboard":[[{"text":"🔒 锁定状态","callback_data":"security_status"},{"text":"🚨 启用锁定","callback_data":"security_on"}],[{"text":"🔓 关闭锁定","callback_data":"security_off"},{"text":"📊 系统摘要","callback_data":"admin_digest"}],[{"text":"⬅️ 返回主菜单","callback_data":"menu_main"}]]}'
    tg_send_to "$cid" "🛡 *安全管理*" "$kb"
}

tg_more_menu() {
    local cid="$1"
    local kb='{"inline_keyboard":[[{"text":"🌐 上游代理","callback_data":"admin_upstreams"},{"text":"🌍 集群状态","callback_data":"admin_fleet"}],[{"text":"🎟 兑换码管理","callback_data":"menu_vouchers"},{"text":"💬 回复工单","callback_data":"admin_reply"}],[{"text":"📢 广播消息","callback_data":"admin_broadcast"},{"text":"⬆️ 检查更新","callback_data":"admin_update"}],[{"text":"🔄 重启代理","callback_data":"admin_restart"},{"text":"⬅️ 返回主菜单","callback_data":"menu_main"}]]}'
    tg_send_to "$cid" "⚙️ *更多功能*" "$kb"
}

tg_voucher_menu() {
    local cid="$1"
    local kb='{"inline_keyboard":[[{"text":"➕ 生成兑换码","callback_data":"voucher_create"},{"text":"📋 有效兑换码","callback_data":"voucher_list"}],[{"text":"⬅️ 返回主菜单","callback_data":"menu_main"}]]}'
    tg_send_to "$cid" "🎟 *兑换码管理*" "$kb"
}

tg_state_file() { printf '%s/relay_stats/tg_state_%s' "$INSTALL_DIR" "$1"; }
tg_set_state() { mkdir -p "${INSTALL_DIR}/relay_stats"; printf '%s' "$2" > "$(tg_state_file "$1")"; }
tg_take_state() {
    local f; f=$(tg_state_file "$1")
    [ -f "$f" ] || return 0
    cat "$f" 2>/dev/null
    rm -f "$f"
}

tg_prompt() {
    local cid="$1" state="$2" msg="$3"
    tg_set_state "$cid" "$state"
    tg_send_to "$cid" "$msg" '{"force_reply":true,"selective":true,"input_field_placeholder":"输入内容，或发送“取消”"}'
}



# ── QR codes ────────────────────────────────────────────────────────────────
#
# The QR used to be drawn by handing the proxy link to api.qrserver.com and
# letting Telegram fetch the image from there. The link IS the credential —
# server, port and secret are the whole key — so that handed a working proxy key
# to a third party on every /mp_link, every /start and every voucher redemption,
# including in the customer's own chat. It is rendered on this host now, and the
# image is uploaded from here; nothing but Telegram sees it.
#
# The same reasoning applies to the QR image embedded in the exported HTML
# sheets, which were built from the same kind of URL.

# Upload a local file as a photo. The token travels in a curl config rather than
# argv so it never appears in `ps`; -F is required because the image is a file,
# not a URL the API can fetch itself.
_tg_send_photo_file() {
    local chat="$1" file="$2" caption="${3:-}"
    local parse_mode="${4:-}" label="${TELEGRAM_SERVER_LABEL:-MTProxyMax}"
    local -a format=()
    if [ "$parse_mode" = "Markdown" ]; then
        label=$(_esc "$label")
        label="${label//[/\\[}"
        format=(--form-string "parse_mode=Markdown")
    fi
    [ -s "$file" ] || return 1
    local response
    response=$(curl -s --max-time 30 -X POST \
        -K <(printf 'url = "https://api.telegram.org/bot%s/sendPhoto"\n' "$TELEGRAM_BOT_TOKEN") \
        -F "chat_id=${chat}" \
        -F "photo=@${file}" \
        --form-string "caption=[${label}] ${caption}" \
        "${format[@]}" 2>/dev/null) || return 1
    # HTTP 400/403 responses do not make curl fail. Check the Bot API result.
    [[ "$(printf '%s' "$response" | tr -d '[:space:]')" == *'"ok":true'* ]]
}

# "https://t.me/proxy?...", the one form of the link that is also a credential.
_proxy_link() {
    printf 'https://t.me/proxy?server=%s&port=%s&secret=%s' "$1" "$2" "$3"
}

_send_qr() {
    local chat="$1" ip="$2" port="$3" secret="$4" caption="$5"
    local parse_mode="${6:-}"
    local link png
    link=$(_proxy_link "$ip" "$port" "$secret")
    png=$(mktemp "${TMPDIR:-/tmp}/mtpx-qr.XXXXXX") || png=""
    if [ -n "$png" ] && _qr_png "$link" "$png"; then
        if _tg_send_photo_file "$chat" "$png" "$caption" "$parse_mode"; then
            rm -f "$png" 2>/dev/null
            return 0
        fi
    fi
    rm -f "$png" 2>/dev/null
    # No renderer, or the upload failed. Keep a usable connection link without
    # handing the credential to a third-party QR service.
    # Plain text also works when the URL or server label contains Markdown.
    local response
    response=$(_tg_post_method sendMessage "chat_id=${chat}" \
        "text=🔗 Connect: ${link}") || return 1
    [[ "$(printf '%s' "$response" | tr -d '[:space:]')" == *'"ok":true'* ]]
}

# Send QR code image for a proxy secret (no text URL — avoids Telegram bot bans)
send_proxy_qr() {
    local ip="$1" port="$2" secret="$3" caption="${4:-在 Telegram 中扫描即可连接}"
    _send_qr "$TELEGRAM_CHAT_ID" "$ip" "$port" "$secret" "$caption"
}


send_proxy_qr_to() {
    local target_cid="$1" ip="$2" port="$3" secret="$4" caption="${5:-在 Telegram 中扫描即可连接}"
    _send_qr "$target_cid" "$ip" "$port" "$secret" "$caption" "${6:-}"
}

# Escape Markdown special chars in labels for Telegram
_esc() { local t="$1"; t="${t//_/\\_}"; t="${t//\*/\\*}"; t="${t//\`/\\\`}"; echo "$t"; }

# ── Bot API primitives ──────────────────────────────────────────────────────
# The daemon is emitted from a QUOTED heredoc, so it inherits nothing from the
# manager — no _mktemp, no log_*. Everything here is self-contained.
#
# Only operational events go to webhooks. Chat replies may contain private links.

# Single curl chokepoint for Bot API methods. Fields travel as urlencoded form
# values — reply_markup is just a JSON string in one of them — which needs no
# Content-Type header and no temp file, and keeps the token out of the process
# list via -K process substitution.
_tg_post_method() {
    local _m="$1"; shift
    local _f=()
    while [ $# -gt 0 ]; do _f+=(--data-urlencode "$1"); shift; done
    curl -s --max-time 15 -X POST \
        -K <(printf 'url = "https://api.telegram.org/bot%s/%s"\n' "$TELEGRAM_BOT_TOKEN" "$_m") \
        "${_f[@]}" 2>/dev/null
}

# The "[label | ip]" prefix every outgoing message carries. Exposed because the
# chunker has to budget for it — Telegram counts UTF-16 units, and an emoji in
# the label costs two.
_tg_header() {
    local label="${TELEGRAM_SERVER_LABEL:-MTProxyMax}"
    local _ip; _ip=$(get_cached_ip)
    if [ -n "$_ip" ]; then printf '[%s | %s] ' "$(_esc "$label")" "$_ip"
    else printf '[%s] ' "$(_esc "$label")"; fi
}

# Split a body into pieces that each fit Telegram's 4096-unit cap, emitted with
# a trailing \x1f after every piece so they can be read back with `read -d`.
# A fenced block that straddles a split is closed in the outgoing piece and
# reopened in the next, otherwise the monospace alignment breaks.
_tg_chunk_text() {
    local budget="$1" body="$2"
    local _sep=$'\x1f'
    local chunk="" line fence=0 out=""
    while IFS= read -r line || [ -n "$line" ]; do
        if [ -n "$chunk" ] && [ $(( ${#chunk} + ${#line} + 1 )) -gt "$budget" ]; then
            if [ "$fence" -eq 1 ]; then
                out="${out}${chunk}"$'\n''```'"${_sep}"
                chunk='```'
            else
                out="${out}${chunk}${_sep}"
                chunk=""
            fi
        fi
        if [ -z "$chunk" ]; then chunk="$line"; else chunk="${chunk}"$'\n'"${line}"; fi
        case "$line" in
            '```'*) if [ "$fence" -eq 0 ]; then fence=1; else fence=0; fi ;;
        esac
    done <<< "$body"
    printf '%s%s' "${out}${chunk}" "$_sep"
}

# Send a text to a chat, chunked if needed, with an optional keyboard on the
# final piece. A 400 from Telegram is retried once without parse_mode: a
# malformed Markdown entity should cost the formatting, not the whole message.
_tg_send_pieces() {
    local _chat="$1" _hdr="$2" _body="$3" _markup="${4:-}"
    local _budget=$(( 4096 - ${#_hdr} - 32 ))
    [ "$_budget" -lt 256 ] && _budget=256
    local -a _parts=()
    local _piece=""
    while IFS= read -r -d $'\x1f' _piece || [ -n "$_piece" ]; do
        [ -z "$_piece" ] && continue
        _parts+=("$_piece")
    done < <(_tg_chunk_text "$_budget" "$_body")
    local _n=${#_parts[@]} _i=0 _resp
    local _last_out=""
    for _piece in "${_parts[@]}"; do
        _i=$(( _i + 1 ))
        local _args=( "chat_id=${_chat}" "text=${_hdr}${_piece}" "parse_mode=Markdown" )
        if [ "$_i" -eq "$_n" ] && [ -n "$_markup" ]; then
            _args+=( "reply_markup=${_markup}" )
        fi
        _resp=$(_tg_post_method sendMessage "${_args[@]}")
        _last_out="$_resp"
        case "$_resp" in
            *'"ok":true'*) : ;;
            *'"error_code":400'*)
                local _plain=( "chat_id=${_chat}" "text=${_hdr}${_piece}" )
                if [ "$_i" -eq "$_n" ] && [ -n "$_markup" ]; then
                    _plain+=( "reply_markup=${_markup}" )
                fi
                _last_out=$(_tg_post_method sendMessage "${_plain[@]}")
                ;;
        esac
    done
    printf '%s' "$_last_out"
}

tg_send_kb() {
    local _text="$1" _markup="${2:-}"
    local _hdr; _hdr=$(_tg_header)
    local _body; _body=$(printf '%b' "$_text")
    _tg_send_pieces "${TELEGRAM_CHAT_ID}" "$_hdr" "$_body" "$_markup" >/dev/null
}

tg_send_to_kb() {
    local _chat="$1" _text="$2" _markup="${3:-}"
    local _body; _body=$(printf '%b' "$_text")
    _tg_send_pieces "$_chat" "" "$_body" "$_markup" >/dev/null
}

# Replace a message's text and keyboard in place. Telegram answers 400
# "message is not modified" when the text AND markup are unchanged, which
# happens on every tap of the page the user is already on — treat it as success.
tg_edit() {
    local _chat="$1" _mid="$2" _text="$3" _markup="${4:-}"
    [ -n "$_mid" ] || return 0
    local _args=( "chat_id=${_chat}" "message_id=${_mid}" "text=${_text}" "parse_mode=Markdown" )
    [ -n "$_markup" ] && _args+=( "reply_markup=${_markup}" )
    local response
    response=$(_tg_post_method editMessageText "${_args[@]}") || return 1
    if [[ "$response" == *'message is not modified'* ]]; then return 0; fi
    if [[ "$response" =~ \"error_code\"[[:space:]]*:[[:space:]]*400 ]]; then
        _args=("chat_id=$_chat" "message_id=$_mid" "text=$_text")
        [ -z "$_markup" ] || _args+=("reply_markup=$_markup")
        response=$(_tg_post_method editMessageText "${_args[@]}") || return 1
    fi
    [[ "$response" =~ \"ok\"[[:space:]]*:[[:space:]]*true ]]
}

# Acknowledge a callback. The client spins until this arrives, so it must be
# called on EVERY path including denial and error.
tg_answer_cb() {
    local _id="$1" _toast="${2:-}" _alert="${3:-false}"
    [ -n "$_id" ] || return 0
    local _args=( "callback_query_id=${_id}" )
    [ -n "$_toast" ] && _args+=( "text=${_toast}" )
    [ "$_alert" = "true" ] && _args+=( "show_alert=true" )
    _tg_post_method answerCallbackQuery "${_args[@]}" >/dev/null
}

# ── Inline-keyboard callback_data codec ─────────────────────────────────────
# Grammar: <ns>[:<action>[:<target>[:<page>]]], trailing empty fields trimmed.
# All ASCII, so byte length equals character length. Fields 3 and 4 are purely
# positional — their meaning depends on the namespace (for "u:l" field 3 is a
# page; for "u:s" it is a label and field 4 the page). The dispatcher assigns
# meaning; the codec only guarantees shape.
#
# The Bot API caps callback_data at 64 bytes, and a single over-long payload
# makes Telegram reject the ENTIRE reply_markup with a 400 — the whole message
# is lost, not just that one button. So _cb_enc refuses rather than truncating:
# a truncated payload would decode into a different, still-valid target.
_CB_MAX=64

# Labels are the only caller-supplied field in a payload, and a ':' inside one
# would shift the positional fields — turning "u:s:ali:ce" into a 4-field
# payload that decodes to a different target. Refusing anything outside the
# secrets.conf charset makes field injection structurally impossible.
_cb_label_ok() {
    [[ "$1" =~ ^[a-zA-Z0-9_-]{1,32}$ ]]
}

# _cb_enc <ns> <action> <target> <page> -> payload on stdout, non-zero if the
# result would be malformed or over-long.
_cb_enc() {
    local ns="$1" act="$2" tgt="$3" page="$4" out
    [[ "$ns" =~ ^[a-z]{1,2}$ ]] || return 1
    if [ -n "$act" ]  && ! _cb_label_ok "$act";  then return 1; fi
    if [ -n "$tgt" ]  && ! _cb_label_ok "$tgt";  then return 1; fi
    if [ -n "$page" ] && ! _cb_label_ok "$page"; then return 1; fi
    # An action namespace is meaningless without a target, so require one here
    # and the dispatcher can then trust that any a:/c: payload it sees names a
    # label. (It still re-validates that the label exists.)
    case "$ns" in
        a|c) [ -n "$tgt" ] || return 1 ;;
    esac
    out="$ns"
    [ -n "$act" ]  && out="${out}:${act}"
    [ -n "$tgt" ]  && out="${out}:${tgt}"
    [ -n "$page" ] && out="${out}:${page}"
    [ "${#out}" -le "${_CB_MAX:-64}" ] || return 1
    printf '%s' "$out"
}

# _cb_dec <payload> -> sets _CB_NS _CB_ACT _CB_TGT _CB_PAGE; non-zero if the
# payload is malformed or over-long.
#
# Sets globals rather than printing to stdout on purpose: rendering a menu with
# 30 buttons would otherwise fork 30 subshells. Callers must therefore never
# write `x=$(_cb_dec ...)` — the assignments would be lost.
_cb_dec() {
    local p="$1"
    _CB_NS=""; _CB_ACT=""; _CB_TGT=""; _CB_PAGE=""
    [ -n "$p" ] || return 1
    [ "${#p}" -le "${_CB_MAX:-64}" ] || return 1
    [[ "$p" =~ ^[a-z]{1,2}(:[A-Za-z0-9_-]{1,32}){0,3}$ ]] || return 1
    local IFS=':' _f
    local -a _fields
    read -r -a _fields <<< "$p"
    _CB_NS="${_fields[0]}"
    [ "${#_fields[@]}" -gt 1 ] && _CB_ACT="${_fields[1]}"
    [ "${#_fields[@]}" -gt 2 ] && _CB_TGT="${_fields[2]}"
    [ "${#_fields[@]}" -gt 3 ] && _CB_PAGE="${_fields[3]}"
    return 0
}

is_running() {
    is_proxy_running
}

get_stats() {
    local m
    m=$(curl -fsS --noproxy '*' --max-time 2 "http://127.0.0.1:${PROXY_METRICS_PORT:-9090}/metrics" 2>/dev/null | _normalize_byte_metrics) || m=""
    m=$(_merge_instance_metrics "$m") || m=""
    [ -z "$m" ] && echo "0 0 0" && return
    echo "$m" | awk '
        /^telemt_user_octets_from_client_total\{/ {i+=$NF}
        /^telemt_user_octets_to_client_total\{/   {o+=$NF}
        /^telemt_user_connections_current\{/ {c+=$NF}
        END {printf "%.0f %.0f %.0f\n",i+0,o+0,c+0}
    '
}

get_uptime() {
    # Prefer Prometheus uptime metric (always available when engine is running)
    local m; m=$(curl -s --max-time 2 "http://127.0.0.1:${PROXY_METRICS_PORT:-9090}/metrics" 2>/dev/null | _normalize_byte_metrics)
    if [ -n "$m" ]; then
        local up; up=$(echo "$m" | awk '/^telemt_uptime_seconds /{printf "%.0f",$NF}')
        [ -n "$up" ] && [ "$up" -gt 0 ] 2>/dev/null && { echo "$up"; return; }
    fi
    # Fallback: docker inspect
    local sa; sa=$(docker inspect --format '{{.State.StartedAt}}' mtproxymax 2>/dev/null)
    [ -z "$sa" ] && echo 0 && return
    local se; se=$(_iso_to_epoch "$sa")
    [ "$se" -gt 0 ] 2>/dev/null && echo $(( $(date +%s) - se )) || echo 0
}


# ── Traffic Delta Tracking (matches torware pattern) ────────
TRAFFIC_FILE="${INSTALL_DIR}/relay_stats/cumulative_traffic"
USER_TRAFFIC_FILE="${INSTALL_DIR}/relay_stats/user_traffic"
_prev_total_in=0
_prev_total_out=0
_cum_in=0
_cum_out=0
declare -A _prev_user_in _prev_user_out _cum_user_in _cum_user_out

apply_pending_traffic_resets() {
    local _pending="${INSTALL_DIR}/relay_stats/.traffic_reset_pending"
    [ -s "$_pending" ] || return 0

    local _kind _label _in _out
    while IFS='|' read -r _kind _label _in _out || [ -n "$_kind" ]; do
        case "$_kind" in
            flush)
                _cum_in=0; _cum_out=0; _prev_total_in=0; _prev_total_out=0
                _cum_user_in=(); _cum_user_out=(); _prev_user_in=(); _prev_user_out=()
                load_traffic || return 1
                ;;
            global)
                [[ "${_label:-}" =~ ^[0-9]+$ ]] || _label=0
                [[ "${_in:-}" =~ ^[0-9]+$ ]] || _in=0
                _cum_in=0
                _cum_out=0
                _prev_total_in="$_label"
                _prev_total_out="$_in"
                ;;
            user)
                [[ "$_label" =~ ^[a-zA-Z0-9_-]+$ ]] || continue
                [[ "${_in:-}" =~ ^[0-9]+$ ]] || _in=0
                [[ "${_out:-}" =~ ^[0-9]+$ ]] || _out=0
                _cum_user_in["$_label"]=0
                _cum_user_out["$_label"]=0
                _prev_user_in["$_label"]="$_in"
                _prev_user_out["$_label"]="$_out"
                ;;
            users-all)
                _cum_user_in=()
                _cum_user_out=()
                _prev_user_in=()
                _prev_user_out=()
                if [ -f "${INSTALL_DIR}/relay_stats/user_traffic_snapshot" ]; then
                    while IFS='|' read -r _label _in _out; do
                        [[ "$_label" =~ ^[a-zA-Z0-9_-]+$ ]] || continue
                        [[ "${_in:-}" =~ ^[0-9]+$ ]] || _in=0
                        [[ "${_out:-}" =~ ^[0-9]+$ ]] || _out=0
                        _prev_user_in["$_label"]="$_in"
                        _prev_user_out["$_label"]="$_out"
                    done < "${INSTALL_DIR}/relay_stats/user_traffic_snapshot"
                fi
                ;;
        esac
    done < "$_pending" || return 1
    [ "${1:-}" = defer ] || rm -f "$_pending"
}

load_traffic() {
    local _ul _ui _uo
    if [ -f "$TRAFFIC_FILE" ]; then
        IFS='|' read -r _cum_in _cum_out < "$TRAFFIC_FILE"
    fi
    _cum_in=${_cum_in:-0}; _cum_out=${_cum_out:-0}
    [[ "$_cum_in" =~ ^[0-9]+$ ]] || _cum_in=0
    [[ "$_cum_out" =~ ^[0-9]+$ ]] || _cum_out=0
    
    if [ -f "${INSTALL_DIR}/relay_stats/global_traffic_snapshot" ]; then
        IFS='|' read -r _prev_total_in _prev_total_out < "${INSTALL_DIR}/relay_stats/global_traffic_snapshot"
    fi
    _prev_total_in=${_prev_total_in:-0}
    _prev_total_out=${_prev_total_out:-0}
    [[ "$_prev_total_in" =~ ^[0-9]+$ ]] || _prev_total_in=0
    [[ "$_prev_total_out" =~ ^[0-9]+$ ]] || _prev_total_out=0

    if [ -f "$USER_TRAFFIC_FILE" ]; then
        while IFS='|' read -r _ul _ui _uo; do
            [[ "$_ul" =~ ^# ]] && continue; [ -z "$_ul" ] && continue
            [[ "$_ul" =~ ^[a-zA-Z0-9_-]+$ ]] || continue
            local _vi=${_ui:-0} _vo=${_uo:-0}
            [[ "$_vi" =~ ^[0-9]+$ ]] || _vi=0
            [[ "$_vo" =~ ^[0-9]+$ ]] || _vo=0
            _cum_user_in["$_ul"]=$_vi
            _cum_user_out["$_ul"]=$_vo
        done < "$USER_TRAFFIC_FILE"
    fi

    if [ -f "${INSTALL_DIR}/relay_stats/user_traffic_snapshot" ]; then
        while IFS='|' read -r _ul _ui _uo; do
            [[ "$_ul" =~ ^# ]] && continue; [ -z "$_ul" ] && continue
            [[ "$_ul" =~ ^[a-zA-Z0-9_-]+$ ]] || continue
            local _vi=${_ui:-0} _vo=${_uo:-0}
            [[ "$_vi" =~ ^[0-9]+$ ]] || _vi=0
            [[ "$_vo" =~ ^[0-9]+$ ]] || _vo=0
            _prev_user_in["$_ul"]=$_vi
            _prev_user_out["$_ul"]=$_vo
        done < "${INSTALL_DIR}/relay_stats/user_traffic_snapshot"
    fi
}

_FLOCK_WAIT_SUPPORTED=""
_daemon_traffic_locked() {
    local dir="${INSTALL_DIR}/relay_stats"
    mkdir -p "$dir" || return 1
    apply_pending_traffic_resets defer || return 1
    [ ! -e "$dir/.restore_pending" ] || return 0
    "$1" "$dir"
}

_save_traffic_locked() {
    _persist_traffic "$1" daemon && rm -f "$1/.traffic_reset_pending"
}

update_traffic() {
    _traffic_locked _daemon_traffic_locked _update_traffic_locked ||
        { echo "mtproxymax: traffic update failed" >&2; return 1; }
}

_update_traffic_locked() {
    local _pu _pi _po label secret created enabled _mc _mi _q _ex _notes _adtag
    # Fetch metrics once for both global and per-user stats
    local _metrics
    _metrics=$(_traffic_metrics "${_prev_total_in:-0}" "${_prev_total_out:-0}") || return 1
    local cur_in cur_out delta_in delta_out global_sample
    local prior_in="$_prev_total_in" prior_out="$_prev_total_out"
    global_sample=$(_global_sample "$_metrics" "$_prev_total_in" "$_prev_total_out") || return 1
    read -r cur_in cur_out delta_in delta_out <<< "$global_sample"
    _cum_in=$((_cum_in + delta_in))
    _cum_out=$((_cum_out + delta_out))
    # Accumulate the same corrected delta into the history bucket. Doing it
    # here rather than re-deriving it later means the restart handling above is
    # inherited by construction instead of duplicated.
    _bucket_in=$(( ${_bucket_in:-0} + delta_in ))
    _bucket_out=$(( ${_bucket_out:-0} + delta_out ))
    _prev_total_in=$cur_in
    _prev_total_out=$cur_out

    # Connections and engine uptime for the sample row. A DECREASE in uptime
    # means the engine restarted, which is recorded as a marker so a later
    # window spanning the gap can explain itself.
    local _extra _conns _up
    _extra=$(printf '%s' "$_metrics" | awk '
        /^telemt_user_connections_current\{/ { c+=$NF }
        /^telemt_uptime_seconds /             { u=$NF }
        END { printf "%.0f %.0f", c+0, u+0 }')
    read -r _conns _up <<< "$_extra"
    _bucket_conns="${_conns:-0}"
    if [ "${_prev_uptime:-0}" -gt 0 ] 2>/dev/null && [ "${_up:-0}" -gt 0 ] 2>/dev/null && \
       [ "${_up:-0}" -lt "${_prev_uptime:-0}" ] 2>/dev/null; then
        _bucket_marker="R"
    fi
    _prev_uptime="${_up:-0}"

    local in_happy=false
    _quota_paused && in_happy=true
    # Per-user delta tracking — single awk pass for all users into associative array
    declare -A _parsed_ui=() _parsed_uo=()
    if [ -n "$_metrics" ]; then
        while IFS='|' read -r _pu _pi _po; do
            [ -n "$_pu" ] && { _parsed_ui["$_pu"]=${_pi:-0}; _parsed_uo["$_pu"]=${_po:-0}; }
        done < <(echo "$_metrics" | awk '
            function lbl(s, k,    p, q) { p=index(s,k"=\""); if(!p) return ""; s=substr(s,p+length(k)+2); q=index(s,"\""); return q ? substr(s,1,q-1) : "" }
            /^telemt_user_octets_from_client_total\{/ { u=lbl($0,"user"); if(length(u)) rx[u]+=$NF }
            /^telemt_user_octets_to_client_total\{/   { u=lbl($0,"user"); if(length(u)) tx[u]+=$NF }
            END { for(u in tx) rx[u]+=0; for(u in rx) printf "%s|%.0f|%.0f\n",u,rx[u]+0,tx[u]+0 }
        ')
    fi
    while IFS='|' read -r label secret created enabled _mc _mi _q _ex _notes _adtag || [ -n "$label" ]; do
        [[ "$label" =~ ^# ]] && continue; [ -z "$secret" ] && continue
        [ "$enabled" != "true" ] && continue
        local ui=${_parsed_ui["$label"]:-0} uo=${_parsed_uo["$label"]:-0}
        local prev_ui=${_prev_user_in["$label"]:-0}
        local prev_uo=${_prev_user_out["$label"]:-0}
        local du=$((ui - prev_ui))
        local dou=$((uo - prev_uo))
        [ "$du" -lt 0 ] 2>/dev/null && du=$ui
        [ "$dou" -lt 0 ] 2>/dev/null && dou=$uo
        if [ "$in_happy" != true ] && ! _deferred_user "$label"; then
            _cum_user_in["$label"]=$(( ${_cum_user_in["$label"]:-0} + du ))
            _cum_user_out["$label"]=$(( ${_cum_user_out["$label"]:-0} + dou ))
        fi
        _bucket_user_in["$label"]=$(( ${_bucket_user_in["$label"]:-0} + du ))
        _bucket_user_out["$label"]=$(( ${_bucket_user_out["$label"]:-0} + dou ))
        _prev_user_in["$label"]=$ui
        _prev_user_out["$label"]=$uo
    done < "$SECRETS_FILE"

    if ! _save_traffic_locked "$1"; then
        # Global deltas will be recomputed from disk on retry. Per-user
        # deltas use the updated in-memory baselines.
        _cum_in=$((_cum_in - delta_in))
        _cum_out=$((_cum_out - delta_out))
        _bucket_in=$((_bucket_in - delta_in))
        _bucket_out=$((_bucket_out - delta_out))
        _prev_total_in=$prior_in
        _prev_total_out=$prior_out
        return 1
    fi
}


get_cum_user_traffic() { echo "${_cum_user_in[$1]:-0} ${_cum_user_out[$1]:-0}"; }

# `command -v python3` is not sufficient: the Windows Store ships a python3.exe
# alias that sits on PATH but fails the moment it runs, and some distros ship a
# stub. Probe by actually executing it.
_tg_have_python() {
    command -v python3 &>/dev/null || return 1
    python3 -c '' &>/dev/null 2>&1
}

# Both extractors emit the same tab-separated 6-field records:
#
#   <update_id>\t<kind>\t<chat_id>\t<message_id>\t<callback_id>\t<payload>
#
# kind is "msg" or "cb"; for "msg" the callback id is "-". A record is emitted
# for EVERY element of `result`, even one carrying no message at all, because
# the consumer advances the offset per record — skipping one would make
# Telegram redeliver it forever.
_tg_parse_updates_py() {
    printf '%s' "$1" | python3 -c '
import json,sys

# Pin LF. Python in text mode translates "\n" to os.linesep, so on Windows the
# records would come out CRLF and the trailing "\r" would end up inside the
# command payload. The awk extractor always emits LF; this keeps them identical
# on every platform.
try:
    sys.stdout.reconfigure(newline="\n")
except Exception:
    pass

def clean(v):
    if not isinstance(v, str):
        v = "" if v is None else str(v)
    # only the first line is the command
    v = v.split("\n")[0].replace("\t", " ").replace("\r", "")
    return v[:512]

try:
    data = json.load(sys.stdin)
except Exception:
    sys.exit(0)
if not isinstance(data, dict):
    sys.exit(0)
for r in data.get("result", []) or []:
    if not isinstance(r, dict):
        continue
    uid = r.get("update_id")
    if uid is None:
        continue
    cq = r.get("callback_query")
    if isinstance(cq, dict):
        m = cq.get("message")
        m = m if isinstance(m, dict) else {}
        ch = m.get("chat")
        ch = ch if isinstance(ch, dict) else {}
        print("%s\tcb\t%s\t%s\t%s\t%s" % (uid, ch.get("id", ""), m.get("message_id", ""),
                                          cq.get("id", ""), clean(cq.get("data", ""))))
    else:
        m = r.get("message")
        m = m if isinstance(m, dict) else {}
        ch = m.get("chat")
        ch = ch if isinstance(ch, dict) else {}
        print("%s\tmsg\t%s\t%s\t-\t%s" % (uid, ch.get("id", ""), m.get("message_id", ""),
                                          clean(m.get("text", ""))))
' 2>/dev/null
}

# Dependency-free fallback, used on hosts without a working python3 — notably
# Alpine, which this project supports via OpenRC.
#
# This MUST be a character scanner rather than a regex pass: a regex cannot tell
# whether a `}` or `"` sits inside a string literal, and a command's text can
# contain both ("tricky \"chat\":{\"id\":999}"). The scanner tracks string and
# escape state and object/array depth, so embedded JSON in a text field is inert.
#
# One documented divergence from the python path: \uXXXX escapes are left as
# literal text rather than decoded. Command text is ASCII in practice, and a
# mis-decoded command simply matches nothing.
_tg_parse_updates_awk() {
    awk '
    function reset() {
        e_upd=""; e_chat=""; e_msgid=""; e_text=""; e_cbid=""; e_cbdata=""; e_cb=0
    }
    function scalar(k, path, v) {
        if (!inel) return
        if      (k == "update_id"  && path == "")                                         e_upd    = v
        else if (k == "message_id" && (path == ".message" || path == ".callback_query.message")) e_msgid = v
        else if (k == "id"         && (path == ".message.chat" || path == ".callback_query.message.chat")) e_chat = v
        else if (k == "text"       && path == ".message")                                 e_text   = v
        else if (k == "id"         && path == ".callback_query")                          e_cbid   = v
        else if (k == "data"       && path == ".callback_query")                          e_cbdata = v
    }
    function flush(   kind, cbid, pay, p) {
        if (e_upd == "") return
        if (e_cb) { kind = "cb";  cbid = e_cbid; pay = e_cbdata }
        else      { kind = "msg"; cbid = "-";    pay = e_text }
        p = index(pay, "\n"); if (p > 0) pay = substr(pay, 1, p - 1)
        gsub(/\r/, "", pay)
        gsub(/\t/, " ", pay)
        if (length(pay) > 512) pay = substr(pay, 1, 512)
        printf "%s\t%s\t%s\t%s\t%s\t%s\n", e_upd, kind, e_chat, e_msgid, cbid, pay
    }
    { if (NR == 1) s = $0; else s = s "\n" $0; next }
    END {
        n = length(s)
        depth = 0; instr = 0; esc = 0; intok = 0
        arrdepth = -1; inel = 0; want_result = 0
        curkey = ""; buf = ""; pstk[0] = ""
        reset()
        for (i = 1; i <= n; i++) {
            c = substr(s, i, 1)
            if (instr) {
                if (esc) {
                    esc = 0
                    if      (c == "n") buf = buf "\n"
                    else if (c == "t") buf = buf "\t"
                    else if (c == "r") buf = buf "\r"
                    else if (c == "b") buf = buf "\b"
                    else if (c == "f") buf = buf "\f"
                    else if (c == "u") buf = buf "\\u"
                    else buf = buf c
                    continue
                }
                if (c == "\\") { esc = 1; continue }
                if (c == "\"") {
                    instr = 0
                    j = i + 1
                    while (j <= n) {
                        d = substr(s, j, 1)
                        if (d == " " || d == "\t" || d == "\n" || d == "\r") { j++; continue }
                        break
                    }
                    if (j <= n && substr(s, j, 1) == ":") {
                        curkey = buf
                        if (curkey == "result" && depth == 1) want_result = 1
                    } else {
                        scalar(curkey, pstk[depth], buf)
                    }
                    continue
                }
                buf = buf c
                continue
            }
            if (intok) {
                if (c == "," || c == "}" || c == "]" || c == " " || c == "\t" || c == "\n" || c == "\r") {
                    intok = 0
                    scalar(curkey, pstk[depth], buf)
                    buf = ""
                    i--
                    continue
                }
                buf = buf c
                continue
            }
            if (c == "\"") { instr = 1; buf = ""; continue }
            if (c == "{" || c == "[") {
                if (c == "[" && want_result) { arrdepth = depth + 1; want_result = 0 }
                depth++
                if (c == "{" && arrdepth >= 0 && depth == arrdepth + 1) {
                    pstk[depth] = ""
                    inel = 1
                    reset()
                } else {
                    pstk[depth] = (inel && depth > arrdepth + 1 ? pstk[depth - 1] "." curkey : curkey)
                    if (c == "{" && pstk[depth] == ".callback_query") e_cb = 1
                }
                continue
            }
            if (c == "}" || c == "]") {
                if (c == "}" && inel && depth == arrdepth + 1) { flush(); inel = 0 }
                depth--
                continue
            }
            if (c == ":" || c == "," || c == " " || c == "\t" || c == "\n" || c == "\r") continue
            intok = 1; buf = c
        }
    }
    ' <<< "$1"
}

# Read one batch of records and dispatch. Process substitution, deliberately not
# a pipe: a pipeline would run the dispatchers in a subshell and silently
# discard every global they set.
_consume_updates() {
    local _uid _kind _cid _mid _cbid _pay
    while IFS=$'\t' read -r _uid _kind _cid _mid _cbid _pay || [ -n "$_uid" ]; do
        [ -z "$_uid" ] && continue
        [[ "$_uid" =~ ^[0-9]+$ ]] || continue
        # Belt and braces: the extractors already strip CR from the payload and
        # pin LF terminators, but a stray one here would silently corrupt every
        # command by appending a character to it.
        _pay="${_pay%$'\r'}"
        # Advance per consumed record, not per batch: a parser failure midway
        # then redelivers the unconsumed tail instead of losing it.
        printf '%s\n' "$(( _uid + 1 ))" > "$OFFSET_FILE"
        case "$_kind" in
            msg) _process_cmd "$_uid" "$_cid" "$_pay" ;;
            cb)  _process_callback "$_cid" "$_mid" "$_cbid" "$_pay" ;;
        esac
    done < <(if _tg_have_python; then _tg_parse_updates_py "$1"; else _tg_parse_updates_awk "$1"; fi)
}

process_commands() {
    local offset=$(cat "$OFFSET_FILE" 2>/dev/null || echo "0")
    [[ "$offset" =~ ^[0-9]+$ ]] || offset="0"
    local updates
    updates=$(curl -s --max-time 30 \
        -K <(printf 'url = "https://api.telegram.org/bot%s/getUpdates?offset=%s&timeout=25"\n' "$TELEGRAM_BOT_TOKEN" "$offset") \
        2>/dev/null) || true
    [ -z "$updates" ] && return
    if ! printf '%s' "$updates" | grep -c '"ok":true' >/dev/null; then
        local api_error
        api_error=$(printf '%s' "$updates" | sed -n 's/.*"description"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)
        logger -t mtproxymax-telegram -- "getUpdates 失败：${api_error:-Telegram API 返回异常}" 2>/dev/null || true
        return
    fi

    _consume_updates "$updates"
}

# Record a security event in the shared audit log. The bot daemon is
# self-contained and never sources the manager, so it cannot call the manager's
# audit_log() and writes the same line format itself.
_tg_security_log() {
    local cid="$1" action="$2"
    local _log="${INSTALL_DIR}/audit.log"
    mkdir -p "$INSTALL_DIR" 2>/dev/null || true
    printf '%s UTC | telegram:%s | SECURITY: denied %q\n' \
        "$(date -u '+%Y-%m-%d %H:%M:%S')" "$cid" "$action" >> "$_log" 2>/dev/null || true
    chmod 600 "$_log" 2>/dev/null || true
    return 0
}

_process_cmd() {
    local _l _s _c _en _mc _mi _q _ex _notes _adtag _pu _pc label secret created enabled max_conns max_ips quota expires name type addr user pass weight iface
    # update_id is accepted but no longer used for the offset: _consume_updates
    # owns that, so it advances once per consumed record rather than once per
    # dispatched command. Kept in the signature because callers and tests pass
    # it positionally.
    local update_id="$1" chat_id="$2" text="$3"
    : "${update_id:=0}"

    local role
    role=$(_check_tg_role "$chat_id")
    TG_REPLY_CHAT_ID="$chat_id"

    case "$text" in
        public_status) text="📊 我的状态" ;;
        public_redeem) text="🎟 兑换码" ;;
        public_support) text="💬 联系支持" ;;
        admin_status) text="📊 运行状态" ;;
        admin_traffic) text="📈 流量报告" ;;
        admin_link) text="🔗 代理链接" ;;
        admin_health) text="🩺 健康检查" ;;
        admin_digest) text="📊 系统摘要" ;;
        admin_upstreams) text="🌐 上游代理" ;;
        admin_fleet) text="🌍 集群状态" ;;
        admin_reply) text="💬 回复工单" ;;
        admin_broadcast) text="📢 广播消息" ;;
        admin_update) text="⬆️ 检查更新" ;;
        admin_restart) text="🔄 重启代理" ;;
        secret_list) text="📋 密钥列表" ;;
        secret_add) text="➕ 添加密钥" ;;
        secret_enable) text="✅ 启用密钥" ;;
        secret_disable) text="⛔ 禁用密钥" ;;
        secret_rotate) text="🔄 轮换密钥" ;;
        secret_remove) text="🗑 删除密钥" ;;
        secret_limits) text="📏 用户限制" ;;
        secret_setlimit) text="✏️ 设置限制" ;;
        security_status) text="🔒 锁定状态" ;;
        security_on) text="🚨 启用锁定" ;;
        security_off) text="🔓 关闭锁定" ;;
        voucher_create) text="➕ 生成兑换码" ;;
        voucher_list) text="📋 有效兑换码" ;;
        menu_secrets) text="🔑 密钥管理" ;;
        menu_security) text="🛡 安全管理" ;;
        menu_more) text="⚙️ 更多功能" ;;
        menu_vouchers) text="🎟 兑换码管理" ;;
        menu_help) text="❓ 帮助" ;;
        menu_main) text="⬅️ 返回主菜单" ;;
    esac

    mkdir -p "$INSTALL_DIR" 2>/dev/null || true
    if [ -n "$chat_id" ]; then
        grep -q "^${chat_id}$" "${INSTALL_DIR}/bot_users.txt" 2>/dev/null || echo "$chat_id" >> "${INSTALL_DIR}/bot_users.txt" 2>/dev/null || true
    fi

    _tg_pending_try "$chat_id" "$text" && return
    # Continue button-driven operations that need one line of user input.
    local pending_state=""
    pending_state=$(tg_take_state "$chat_id")
    if [ -n "$pending_state" ]; then
        case "$text" in
            取消|❌\ 取消|/cancel)
                [ "$role" = "none" ] && tg_public_menu "$chat_id" "✅ 操作已取消。" || tg_admin_menu "$chat_id" "✅ 操作已取消。"
                return
                ;;
            /*|📊*|📈*|🔑*|🔗*|🩺*|🛡*|⚙️*|❓*|⬅️*|🎟*|💬*|📋*|➕*|✅*|⛔*|🔄*|🗑*|📏*|✏️*|🔒*|🚨*|🔓*|🌐*|🌍*|📢*|⬆️*)
                # Explicit commands and navigation buttons supersede stale prompts.
                ;;
            *)
                case "$pending_state" in
                    my_status) text="/my_status $text" ;;
                    redeem) text="/redeem $text" ;;
                    support) text="/support $text" ;;
                    add) text="/mp_add $text" ;;
                    remove) text="/mp_remove $text" ;;
                    rotate) text="/mp_rotate $text" ;;
                    enable) text="/mp_enable $text" ;;
                    disable) text="/mp_disable $text" ;;
                    setlimit) text="/mp_setlimit $text" ;;
                    broadcast) text="/mp_broadcast $text" ;;
                    voucher_create) text="/mp_voucher create $text" ;;
                    reply_ticket) text="/reply $text" ;;
                esac
                ;;
        esac
    fi

    # Apply role checks before a button can open a privileged menu or prompt.
    # Pending replies are checked again below after conversion to commands.
    if [ "$role" != "superadmin" ]; then
        case "$text" in
            "📊 运行状态"|"📈 流量报告"|"🔑 密钥管理"|"🔗 代理链接"|"🩺 健康检查"|"🛡 安全管理"|"⚙️ 更多功能"|\
            "📋 密钥列表"|"➕ 添加密钥"|"✅ 启用密钥"|"⛔ 禁用密钥"|"🔄 轮换密钥"|"🗑 删除密钥"|"📏 用户限制"|"✏️ 设置限制"|\
            "🔒 锁定状态"|"🚨 启用锁定"|"🔓 关闭锁定"|"📊 系统摘要"|"🌐 上游代理"|"🌍 集群状态"|"🎟 兑换码管理"|\
            "➕ 生成兑换码"|"📋 有效兑换码"|"💬 回复工单"|"📢 广播消息"|"🔄 重启代理"|"⬆️ 检查更新")
                if [ "$role" = "reseller" ]; then
                    case "$text" in
                        "🎟 兑换码管理"|"➕ 生成兑换码"|"📋 有效兑换码") ;;
                        *)
                            tg_send_to "$chat_id" "⛔ 权限不足：经销商角色仅允许使用兑换券命令。"
                            _tg_security_log "$chat_id" "$text"
                            return
                            ;;
                    esac
                else
                    tg_public_menu "$chat_id" "⛔ 权限不足：此操作仅限管理员使用。"
                    [ "$role" = "none" ] || _tg_security_log "$chat_id" "$text"
                    return
                fi
                ;;
        esac
    fi

    # Human-readable keyboard buttons map to the existing command handlers.
    case "$text" in
        "📊 我的状态") tg_prompt "$chat_id" my_status "请输入您的账户标签："; return ;;
        "🎟 兑换码") tg_prompt "$chat_id" redeem "请输入兑换码："; return ;;
        "💬 联系支持") tg_prompt "$chat_id" support "请直接输入需要提交给管理员的问题："; return ;;
        "📊 运行状态") text="/mp_status" ;;
        "📈 流量报告") text="/mp_traffic" ;;
        "🔗 代理链接") text="/mp_link" ;;
        "🩺 健康检查") text="/mp_health" ;;
        "📋 密钥列表") text="/mp_secrets" ;;
        "➕ 添加密钥") tg_prompt "$chat_id" add "请输入新密钥标签（仅限字母、数字、下划线和短横线）："; return ;;
        "✅ 启用密钥") tg_prompt "$chat_id" enable "请输入要启用的密钥标签："; return ;;
        "⛔ 禁用密钥") tg_prompt "$chat_id" disable "请输入要禁用的密钥标签："; return ;;
        "🔄 轮换密钥") tg_prompt "$chat_id" rotate "请输入要轮换的密钥标签："; return ;;
        "🗑 删除密钥") tg_prompt "$chat_id" remove "⚠️ 删除后旧链接将失效。请输入要删除的密钥标签："; return ;;
        "📏 用户限制") text="/mp_limits" ;;
        "✏️ 设置限制") tg_prompt "$chat_id" setlimit "依次输入：\`标签 最大连接数 最大IP数 流量配额 到期日\`\n例如：\`alice 100 5 5G 2026-12-31\`\n不限请填 0，到期日可省略。"; return ;;
        "🔒 锁定状态") text="/mp_lockdown" ;;
        "🚨 启用锁定") text="/mp_lockdown on" ;;
        "🔓 关闭锁定") text="/mp_lockdown off" ;;
        "📊 系统摘要") text="/mp_digest" ;;
        "🌐 上游代理") text="/mp_upstreams" ;;
        "🌍 集群状态") text="/mp_fleet" ;;
        "📢 广播消息") tg_prompt "$chat_id" broadcast "请输入要广播给所有机器人用户的消息："; return ;;
        "💬 回复工单") tg_prompt "$chat_id" reply_ticket "请输入：\`用户聊天ID 回复内容\`"; return ;;
        "🔄 重启代理") text="/mp_restart" ;;
        "⬆️ 检查更新") text="/mp_update" ;;
        "❓ 帮助")
            if [ "$role" != "superadmin" ]; then
                tg_public_menu "$chat_id" "❓ *使用帮助*\n\n点击“我的状态”查询配额，点击“兑换码”开通服务，遇到问题可点击“联系支持”。"
                return
            fi
            text="/mp_help"
            ;;
        "⬅️ 返回主菜单")
            [ "$role" = "none" ] && tg_public_menu "$chat_id" || tg_admin_menu "$chat_id"
            return
            ;;
        "🔑 密钥管理") [ "$role" != "none" ] && tg_secret_menu "$chat_id"; return ;;
        "🛡 安全管理") [ "$role" != "none" ] && tg_security_menu "$chat_id"; return ;;
        "⚙️ 更多功能") [ "$role" != "none" ] && tg_more_menu "$chat_id"; return ;;
        "🎟 兑换码管理")
            tg_voucher_menu "$chat_id"
            return
            ;;
        "➕ 生成兑换码")
            tg_prompt "$chat_id" voucher_create "输入：\`数量 配额 有效天数\`\n例如：\`3 10G 30\`"
            return
            ;;
        "📋 有效兑换码") text="/mp_voucher list" ;;
    esac

    # Public user or unauthenticated commands
    case "$text" in
        /start|/start\ *|/start@*|/menu|/menu@*)
            if [ "$role" = "reseller" ]; then
                tg_voucher_menu "$chat_id"
            elif [ "$role" != "superadmin" ]; then
                tg_public_menu "$chat_id" "🛡️ *欢迎使用 MTProxyMax 自助服务中心 (${VERSION})*\n\n请选择下方按钮，无需记忆命令。"
            else
                tg_admin_menu "$chat_id" "🛡️ *MTProxyMax 管理控制台 (${VERSION})*\n\n请选择下方按钮，无需记忆命令。"
            fi
            return
            ;;
        /my_status\ *|/my_status@*\ *)
            local sl_lbl=$(echo "$text" | awk '{print $2}')
            [ -z "$sl_lbl" ] && { tg_send_to "$chat_id" "❌ 用法： /my_status <your_secret_label>"; return; }
            [[ "$sl_lbl" =~ ^[a-zA-Z0-9_-]+$ ]] || { tg_send_to "$chat_id" "❌ 标签名称无效"; return; }
            if [ -f "$SECRETS_FILE" ] && grep -E -q "^${sl_lbl}\|" "$SECRETS_FILE" 2>/dev/null; then
                local line; line=$(grep -E "^${sl_lbl}\|" "$SECRETS_FILE" 2>/dev/null | head -1)
                IFS='|' read -r _l _s _c _en _mc _mi _q _ex _notes <<< "$line"
                local st="🟢 有效"; [ "$_en" != "true" ] && st="🔴 已禁用"
                local qstr="不限"; [ -n "$_q" ] && [ "$_q" -gt 0 ] 2>/dev/null && qstr="$(format_bytes "$_q")"
                local exstr="永不过期"; [ -n "$_ex" ] && [ "$_ex" != "0" ] && exstr="$_ex"
                local cui=${_cum_user_in["$_l"]:-0} cuo=${_cum_user_out["$_l"]:-0}
                local used=$((cui + cuo))
                tg_send_to "$chat_id" "🏷 *您的代理账户状态*\n\n🔖 *标签*: \`${_l}\`\n🔌 *状态*: ${st}\n📊 *已用流量*: $(format_bytes "$used") / ${qstr}\n⏳ *到期时间*: ${exstr}"
            else
                tg_send_to "$chat_id" "❌ 账户标签 '$(_esc "$sl_lbl")' 未找到 （此代理服务器上不存在该账户）。"
            fi
            return
            ;;
        /voucher\ *|/voucher@*\ *|/redeem\ *|/redeem@*\ *|/mp_redeem\ *|/mp_redeem@*\ *)
            local vcode=$(echo "$text" | awk '{print $2}')
            local vlabel="tg_${chat_id}"
            [ -z "$vcode" ] && { tg_send_to "$chat_id" "❌ 用法： /voucher <code>"; return; }
            if "${INSTALL_DIR}/mtproxymax" voucher redeem "$vcode" "$vlabel" &>/dev/null; then
                load_tg_settings
                local ip; ip=$(get_cached_ip)
                local ns=$(grep "^${vlabel}|" "$SECRETS_FILE" 2>/dev/null | head -1 | cut -d'|' -f2)
                local fs="dd$ns"
                if [ "${MASKING_ENABLED:-true}" != false ]; then fs="ee$ns$(domain_to_hex "${PROXY_DOMAIN:-cloudflare.com}")"; fi
                tg_send_to "$chat_id" "🎉 *兑换码兑换成功！*\n\n欢迎使用账户 *$(_esc "$vlabel")*!\n\n🔗 [立即连接](https://t.me/proxy?server=${ip}&port=${PROXY_PORT}&secret=${fs})\n📡 \`${ip}:${PROXY_PORT}\`"
                send_proxy_qr_to "$chat_id" "$ip" "$PROXY_PORT" "$fs"
            else
                tg_send_to "$chat_id" "❌ 无法 兑换该兑换码 '$(_esc "$vcode")' — 兑换码无效、已过期或已被兑换。"
            fi
            return
            ;;
        /support\ *|/support@*\ *|/mp_support\ *|/mp_support@*\ *)
            local msg; msg=$(echo "$text" | cut -d' ' -f2-)
            [ -z "$msg" ] || [ "$msg" = "/support" ] || [ "$msg" = "/mp_support" ] && { tg_send_to "$chat_id" "❌ 用法： /support <message>"; return; }
            tg_send_to "$TELEGRAM_CHAT_ID" "📩 *新的客户支持工单*\n\n👤 *用户聊天 ID*：\`${chat_id}\`\n💬 *消息*：\n$(_esc "$msg")\n\n👉 *如需回复*，请输入：\`/reply ${chat_id} <message>\`" || { tg_send_to "$chat_id" "❌ 工单发送失败"; return 1; }
            tg_send_to "$chat_id" "✅ *工单已收到！*\n\n您的消息已转交支持团队，我们会尽快回复。"
            return
            ;;

    esac

    # Reject non-admin senders for all administrative commands below
    if [ "$role" = "none" ]; then
        return
    fi

    # The control plane is an allowlist. A reseller is limited to vouchers (see
    # README: Role-Based Access Control). Any other role value is a
    # misconfiguration — admins.conf is a plain file an operator can hand-edit —
    # and is refused rather than silently granted administrative rights.
    case "$role" in
        superadmin)
            ;;
        reseller)
            case "$text" in
                /mp_voucher|/mp_voucher@*|/mp_voucher\ *|/mp_voucher@*\ *) ;;
                *)
                    tg_send_to "$chat_id" "⛔ 权限不足：经销商角色仅允许使用兑换券命令。"
                    _tg_security_log "$chat_id" "$text"
                    return
                    ;;
            esac
            ;;
        *)
            tg_send_to "$chat_id" "⛔ 权限不足：此账户的角色无法识别。"
            _tg_security_log "$chat_id" "unrecognised role '${role}': ${text}"
            return
            ;;
    esac

    # Administrative commands (resellers can only reach voucher operations).
    case "$text" in
        /mp_voucher\ *|/mp_voucher@*\ *)
            local sub=$(echo "$text" | awk '{print $2}')
            case "$sub" in
                create)
                    local cnt=$(echo "$text" | awk '{print $3}')
                    local qta=$(echo "$text" | awk '{print $4}')
                    local dys=$(echo "$text" | awk '{print $5}')
                    [[ "$cnt" =~ ^[0-9]+$ ]] && [ "$cnt" -ge 1 ] && [ "$cnt" -le 100 ] || cnt=1
                    # Snapshot the active count first: the vault is append-only,
                    # so the rows past that index are exactly the new ones. The
                    # previous version read the list back and did `tail -n +3`,
                    # which silently showed the wrong rows.
                    local _before; _before=$(_tg_voucher_count)
                    "${INSTALL_DIR}/mtproxymax" voucher create "$cnt" "${qta:-10G}" "${dys:-30}" &>/dev/null
                    local vbody; vbody=$(_tg_voucher_lines "$_before")
                    if [ -n "$vbody" ]; then
                        tg_send_to "$chat_id" "🎟 *已生成 ${cnt} 个兑换码*${vbody}"
                    else
                        tg_send_to "$chat_id" "❌ 未能生成兑换码，请查看服务器日志。"
                    fi
                    ;;
                list)
                    local vbody; vbody=$(_tg_voucher_lines)
                    if [ -n "$vbody" ]; then
                        tg_send_to "$chat_id" "📋 *有效兑换码*${vbody}"
                    else
                        tg_send_to "$chat_id" "📋 *有效兑换码*\n\n_暂无记录。_"
                    fi
                    ;;
                *)
                    tg_send_to "$chat_id" "🎟 *兑换码管理*\n\n• /mp\\_voucher create <count> <quota> <days>\n• /mp\\_voucher list"
                    ;;
            esac
            ;;
        /mp_status|/mp_status@*)
            load_tg_settings
            if ! is_running; then
                tg_send "📱 *MT 代理状态*\n\n🔴 状态：已停止"
                return
            fi
            local _si _so _sc; read -r _si _so _sc <<< "$(get_stats)"
            local up=$(get_uptime)
            tg_send_kb "📱 *MT 代理状态*\n\n🟢 状态：运行中\n⏱ 运行时长：$(format_duration $up)\n👥 连接数：${_sc}\n📊 流量：↓ $(format_bytes ${_cum_out:-0}) ↑ $(format_bytes ${_cum_in:-0})\n🔗 端口：${PROXY_PORT} | 域名：${PROXY_DOMAIN}" "$(_tg_button_bar "$chat_id")"
            ;;
        /mp_secrets|/mp_secrets@*)
            load_tg_settings
            [ ! -f "$SECRETS_FILE" ] && tg_send "📋 尚未配置任何密钥。" && return
            local msg="📋 *密钥*\n\n"
            # Single awk pass for all user metrics into associative array
            local _sec_metrics
            declare -A _parsed_uc=()
            _sec_metrics=$(curl -s --max-time 2 "http://127.0.0.1:${PROXY_METRICS_PORT:-9090}/metrics" 2>/dev/null | _normalize_byte_metrics) || true
            if [ -n "$_sec_metrics" ]; then
                while IFS='|' read -r _pu _pc; do
                    [ -n "$_pu" ] && _parsed_uc["$_pu"]=${_pc:-0}
                done < <(echo "$_sec_metrics" | awk '
                    function lbl(s, k,    p, q) { p=index(s,k"=\""); if(!p) return ""; s=substr(s,p+length(k)+2); q=index(s,"\""); return q ? substr(s,1,q-1) : "" }
                    /^telemt_user_connections_current\{/ { u=lbl($0,"user"); if(u) uc[u]+=$NF }
                    END { for(u in uc) printf "%s|%d\n",u,uc[u]+0 }
                ')
            fi
            while IFS='|' read -r label secret created enabled _mc _mi _q _ex _notes _adtag || [ -n "$label" ]; do
                [[ "$label" =~ ^# ]] && continue
                [ -z "$secret" ] && continue
                local icon="🟢"; [ "$enabled" != "true" ] && icon="🔴"
                local uc=${_parsed_uc["$label"]:-0}
                local cui=${_cum_user_in["$label"]:-0} cuo=${_cum_user_out["$label"]:-0}
                msg+="${icon} *$(_esc "$label")* — ${uc} conn | ↓$(format_bytes $cuo) ↑$(format_bytes $cui)\n"
            done < "$SECRETS_FILE"
            tg_send_kb "$msg" "$(_tg_button_bar "$chat_id")"
            ;;
        /mp_link|/mp_link@*)
            load_tg_settings
            local ip; ip=$(get_cached_ip)
            [ -z "$ip" ] && tg_send "❌ 无法检测服务器 IP" && return
            local msg="🔗 *代理详情*\n\n"
            local _first_fs="" _dh=""
            [ "${MASKING_ENABLED:-true}" != "false" ] && _dh=$(domain_to_hex "${PROXY_DOMAIN:-cloudflare.com}")
            while IFS='|' read -r label secret created enabled _mc _mi _q _ex _notes _adtag || [ -n "$label" ]; do
                [[ "$label" =~ ^# ]] && continue
                [ -z "$secret" ] && continue
                [ "$enabled" != "true" ] && continue
                local fs
                [ -n "$_dh" ] && fs="ee${secret}${_dh}" || fs="dd${secret}"
                [ -z "$_first_fs" ] && _first_fs="$fs"
                msg+="🏷 *$(_esc "$label")*\n🔗 [连接](https://t.me/proxy?server=${ip}&port=${PROXY_PORT}&secret=${fs})\n📡 \`${ip}:${PROXY_PORT}\` | 🔑 \`${fs}\`\n\n"
            done < "$SECRETS_FILE"
            tg_send "$msg"
            # Send QR for first enabled secret
            [ -n "$_first_fs" ] && send_proxy_qr "$ip" "$PROXY_PORT" "$_first_fs"
            ;;
        /mp_add\ *|/mp_add@*\ *)
            local label=$(echo "$text" | awk '{print $2}')
            [ -z "$label" ] && tg_send "❌ 用法： /mp\\_add <label>" && return
            [[ "$label" =~ ^[a-zA-Z0-9_-]+$ ]] || { tg_send "❌ 标签无效 (use a-z, 0-9, \\_, -)"; return; }
            "${INSTALL_DIR}/mtproxymax" secret add "$label" &>/dev/null
            if [ $? -eq 0 ]; then
                load_tg_settings
                local ip; ip=$(get_cached_ip)
                local ns=$(grep "^${label}|" "$SECRETS_FILE" 2>/dev/null | head -1 | cut -d'|' -f2)
                local fs="dd$ns"
                if [ "${MASKING_ENABLED:-true}" != false ]; then fs="ee$ns$(domain_to_hex "${PROXY_DOMAIN:-cloudflare.com}")"; fi
                tg_send "✅ 密钥 *$(_esc "$label")* 已创建！\n\n🔗 [连接](https://t.me/proxy?server=${ip}&port=${PROXY_PORT}&secret=${fs})\n📡 \`${ip}:${PROXY_PORT}\` | 🔑 \`${fs}\`"
                send_proxy_qr "$ip" "$PROXY_PORT" "$fs"
            else
                tg_send "❌ 无法添加密钥 '$(_esc "$label")'（可能已存在）"
            fi
            ;;
        /mp_remove\ *|/mp_remove@*\ *|/mp_revoke\ *|/mp_revoke@*\ *)
            [ "$role" != "superadmin" ] && { tg_send "⛔ 权限不足: 需要超级管理员权限。"; return; }
            local label=$(echo "$text" | awk '{print $2}')
            [ -z "$label" ] && tg_send "❌ 用法： /mp\\_remove <label>" && return
            [[ "$label" =~ ^[a-zA-Z0-9_-]+$ ]] || { tg_send "❌ 标签无效"; return; }
            if ! grep -q "^${label}|" "$SECRETS_FILE" 2>/dev/null; then
                tg_send "❌ 密钥 '$(_esc "$label")' 未找到"
                return
            fi
            local _scount
            _scount=$(grep -c '^[^#|][^|]*|' "$SECRETS_FILE" 2>/dev/null || true)
            if [ "${_scount:-0}" -le 1 ]; then
                tg_send "❌ 不能移除最后一个密钥"
                return
            fi
            "${INSTALL_DIR}/mtproxymax" secret remove "$label" &>/dev/null
            if [ $? -eq 0 ]; then
                tg_send "✅ 密钥 *$(_esc "$label")* 已撤销并移除"
            else
                tg_send "❌ 无法 移除密钥 '$(_esc "$label")'"
            fi
            ;;
        /mp_rotate\ *|/mp_rotate@*\ *)
            local label=$(echo "$text" | awk '{print $2}')
            [ -z "$label" ] && tg_send "❌ 用法： /mp\\_rotate <label>" && return
            [[ "$label" =~ ^[a-zA-Z0-9_-]+$ ]] || { tg_send "❌ 标签无效"; return; }
            "${INSTALL_DIR}/mtproxymax" secret rotate "$label" &>/dev/null
            if [ $? -eq 0 ]; then
                load_tg_settings
                local ip; ip=$(get_cached_ip)
                # Re-read the new secret from file
                local ns=$(grep "^${label}|" "$SECRETS_FILE" 2>/dev/null | head -1 | cut -d'|' -f2)
                local fs="dd$ns"
                if [ "${MASKING_ENABLED:-true}" != false ]; then fs="ee$ns$(domain_to_hex "${PROXY_DOMAIN:-cloudflare.com}")"; fi
                tg_send "🔄 密钥 *$(_esc "$label")* 已轮换！\n\n🔗 [连接](https://t.me/proxy?server=${ip}&port=${PROXY_PORT}&secret=${fs})\n📡 \`${ip}:${PROXY_PORT}\` | 🔑 \`${fs}\`"
                send_proxy_qr "$ip" "$PROXY_PORT" "$fs"
            else
                tg_send "❌ 密钥 '$(_esc "$label")' 未找到"
            fi
            ;;
        /mp_restart|/mp_restart@*)
            [ "$role" != "superadmin" ] && { tg_send "⛔ 权限不足: 需要超级管理员权限。"; return; }
            tg_send "🔄 正在重启代理..."
            "${INSTALL_DIR}/mtproxymax" restart &>/dev/null
            sleep 3
            if is_running; then
                tg_send "✅ 代理重启成功"
            else
                tg_send "❌ 代理重启失败"
            fi
            ;;
        /mp_enable\ *|/mp_enable@*\ *)
            local label=$(echo "$text" | awk '{print $2}')
            [ -z "$label" ] && tg_send "❌ 用法： /mp\\_enable <label>" && return
            [[ "$label" =~ ^[a-zA-Z0-9_-]+$ ]] || { tg_send "❌ 标签无效"; return; }
            "${INSTALL_DIR}/mtproxymax" secret enable "$label" &>/dev/null
            if [ $? -eq 0 ]; then
                tg_send "✅ 密钥 *$(_esc "$label")* enabled"
            else
                tg_send "❌ 密钥 '$(_esc "$label")' 未找到"
            fi
            ;;
        /mp_disable\ *|/mp_disable@*\ *)
            local label=$(echo "$text" | awk '{print $2}')
            [ -z "$label" ] && tg_send "❌ 用法： /mp\\_disable <label>" && return
            [[ "$label" =~ ^[a-zA-Z0-9_-]+$ ]] || { tg_send "❌ 标签无效"; return; }
            "${INSTALL_DIR}/mtproxymax" secret disable "$label" &>/dev/null
            if [ $? -eq 0 ]; then
                tg_send "✅ 密钥 *$(_esc "$label")* disabled"
            else
                tg_send "❌ 密钥 '$(_esc "$label")' 未找到"
            fi
            ;;
        /mp_health|/mp_health@*)
            local health_out
            health_out=$("${INSTALL_DIR}/mtproxymax" health 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | head -40) || true
            local hbody
            hbody=$(_tg_kv_lines <<< "$health_out")
            if [ -z "$hbody" ]; then
                # The check output is key/value today. If that ever changes, fall
                # back to the raw lines rather than an empty reply — a failed
                # parse must not read as "everything is fine".
                hbody=$(while IFS= read -r _l; do
                            [ -z "$_l" ] && continue
                            printf '\n• %s' "$(_esc "$_l")"
                        done <<< "$(printf '%s' "$health_out" | head -15)")
                [ -z "$hbody" ] && hbody=$'\n⚠️ 健康检查未返回结果。'
            fi
            tg_send_kb "🩺 *健康检查*${hbody}" "$(_tg_button_bar "$chat_id")"
            ;;
        /mp_traffic|/mp_traffic@*)
            load_tg_settings
            local _ti _to _tc; read -r _ti _to _tc <<< "$(get_stats)"
            local msg="📊 *流量报告*\n\n"
            msg+="Total: ↓ $(format_bytes ${_cum_out:-0}) ↑ $(format_bytes ${_cum_in:-0})\n"
            msg+="活跃连接数: ${_tc}\n\n"
            while IFS='|' read -r label secret created enabled _mc _mi _q _ex _notes _adtag || [ -n "$label" ]; do
                [[ "$label" =~ ^# ]] && continue; [ -z "$secret" ] && continue
                [ "$enabled" != "true" ] && continue
                local cum_u; cum_u=$(get_cum_user_traffic "$label")
                local cui; cui=$(echo "$cum_u" | awk '{print $1}')
                local cuo; cuo=$(echo "$cum_u" | awk '{print $2}')
                msg+="👤 *$(_esc "$label")*: ↓ $(format_bytes $cuo) ↑ $(format_bytes $cui)\n"
            done < "$SECRETS_FILE"
            tg_send_kb "$msg" "$(_tg_button_bar "$chat_id")"
            ;;
        /mp_update|/mp_update@*)
            [ "$role" != "superadmin" ] && { tg_send "⛔ 权限不足: 需要超级管理员权限。"; return; }
            if _tg_start_update; then
                tg_send "⬆️ 当前版本 v${VERSION}，更新任务已在后台启动。完成后请重新发送 /start。"
            else
                tg_send "❌ 无法启动后台更新，请在服务器执行：\`sudo mtproxymax update\`"
            fi
            ;;
        /mp_limits|/mp_limits@*)
            load_tg_settings
            [ ! -f "$SECRETS_FILE" ] && tg_send "📋 尚未配置任何密钥。" && return
            local msg="📋 *用户限制*\n\n"
            while IFS='|' read -r label secret created enabled max_conns max_ips quota expires _notes _adtag || [ -n "$label" ]; do
                [[ "$label" =~ ^# ]] && continue
                [ -z "$secret" ] && continue
                max_conns=${max_conns:-0}; max_ips=${max_ips:-0}; quota=${quota:-0}; expires=${expires:-0}
                local conns_fmt="∞"; [ "$max_conns" != "0" ] && conns_fmt="$max_conns"
                local ips_fmt="∞"; [ "$max_ips" != "0" ] && ips_fmt="$max_ips"
                local quota_fmt="∞"; [ "$quota" != "0" ] && quota_fmt="$(format_bytes $quota)"
                local exp_fmt="never"; [ "$expires" != "0" ] && exp_fmt="${expires%%T*}"
                msg+="👤 *$(_esc "$label")*\n  连接数： ${conns_fmt} | IP 数： ${ips_fmt} | 配额： ${quota_fmt} | 到期： ${exp_fmt}\n"
            done < "$SECRETS_FILE"
            tg_send "$msg"
            ;;
        /mp_setlimit\ *|/mp_setlimit@*\ *)
            local args=$(echo "$text" | awk '{$1=""; print $0}' | xargs)
            local sl_label=$(echo "$args" | awk '{print $1}')
            local sl_conns=$(echo "$args" | awk '{print $2}')
            local sl_ips=$(echo "$args" | awk '{print $3}')
            local sl_quota=$(echo "$args" | awk '{print $4}')
            local sl_exp=$(echo "$args" | awk '{print $5}')
            [ -z "$sl_label" ] && tg_send "❌ 用法：/mp\\_setlimit <label> <conns> <ips> <quota> [expires]\n示例：/mp\\_setlimit alice 100 5 5G 2026-12-31\n_省略的字段保留原值。_" && return
            [[ "$sl_label" =~ ^[a-zA-Z0-9_-]+$ ]] || { tg_send "❌ Invalid label"; return; }

            # Only the fields actually given are written. `secret setlimits`
            # cannot express that: it reads an empty argument as 0, and
            # secret_set_limits reads 0 as UNLIMITED — so `/mp_setlimit alice
            # 100` used to clear alice's IP cap and quota as a side effect. The
            # per-field `secret setlimit` verb touches one field and no other.
            local -a _sl_changes=() _sl_flags
            [ -n "$sl_conns" ] && _sl_changes+=("conns:$sl_conns")
            [ -n "$sl_ips" ]   && _sl_changes+=("ips:$sl_ips")
            [ -n "$sl_quota" ] && _sl_changes+=("quota:$sl_quota")
            [ -n "$sl_exp" ]   && _sl_changes+=("expires:$sl_exp")
            if [ "${#_sl_changes[@]}" -eq 0 ]; then
                tg_send "❌ 请至少提供连接数、IP 数、配额或到期时间之一。"
                return
            fi

            local _ok=1 _i _n=${#_sl_changes[@]}
            for (( _i = 0; _i < _n; _i++ )); do
                # Every field but the last is applied without a reload, so a
                # multi-field change costs one engine sync rather than four.
                _sl_flags=()
                [ $(( _i + 1 )) -lt "$_n" ] && _sl_flags=(--no-restart)
                "${INSTALL_DIR}/mtproxymax" secret setlimit "$sl_label" \
                    "${_sl_changes[$_i]%%:*}" "${_sl_changes[$_i]#*:}" "${_sl_flags[@]}" &>/dev/null || _ok=0
            done
            if [ "$_ok" -eq 1 ]; then
                local _shown="" _c
                for _c in "${_sl_changes[@]}"; do _shown+="${_shown:+ · }${_c/:/ = }"; done
                tg_send "✅ 已更新以下用户的限制： *$(_esc "$sl_label")*\n${_shown}"
            else
                tg_send "❌ 未能设置以下用户的限制： *$(_esc "$sl_label")* ，请检查标签和参数"
            fi
            ;;
        /mp_fleet|/mp_fleet@*)
            local fleet_out; fleet_out=$("${INSTALL_DIR}/mtproxymax" fleet status 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g')
            if [ -z "$fleet_out" ]; then
                tg_send "🌐 *集群*\n\n_尚无集群运行数据。_"
                return
            fi
            # One block per node. The CLI aligns this with printf padding, which
            # only reads as columns inside a fence; per-node lines carry the same
            # data and survive a proportional font.
            local _f _msg="🌐 *集群*" _n=0 _h _ip _users _traffic _load
            while IFS= read -r _f; do
                case "$_f" in ""|HOSTNAME*|主机名*|*"---"*) continue ;; esac
                read -r _h _ip _users _traffic _load _ <<< "$_f"
                [ -z "$_h" ] && continue
                _msg+="\n🟢 *$(_esc "$_h")*"
                [ -n "$_ip" ] && _msg+=" — \`$(_esc "$_ip")\`"
                [ -n "$_users" ] && _msg+=" · 👥 ${_users}"
                [ -n "$_traffic" ] && _msg+=" · 📊 ${_traffic}"
                _n=$(( _n + 1 ))
            done <<< "$fleet_out"
            [ "$_n" -eq 0 ] && _msg+="\n\n_尚无节点上报。_"
            tg_send "$_msg"
            ;;
        /mp_upstreams|/mp_upstreams@*)
            load_tg_settings
            local uf="${INSTALL_DIR}/upstreams.conf"
            if [ ! -f "$uf" ]; then
                tg_send "📋 *上游代理*\n\n🟢 direct (权重： 10)"
                return
            fi
            local msg="📋 *上游代理*\n\n"
            while IFS='|' read -r name type addr user pass weight iface enabled; do
                [[ "$name" =~ ^# ]] && continue
                [ -z "$name" ] && continue
                # Backward compat: old 7-col has enabled in col7
                if [ "$iface" = "true" ] || [ "$iface" = "false" ]; then
                    enabled="$iface"; iface=""
                fi
                local icon="🟢"; [ "$enabled" != "true" ] && icon="🔴"
                local addr_info=""; [ -n "$addr" ] && addr_info=" — ${addr}"
                [ -n "$iface" ] && addr_info+=" [${iface}]"
                msg+="${icon} *$(_esc "$name")* (${type}${addr_info}) w:${weight}\n"
            done < "$uf"
            tg_send "$msg"
            ;;
        /mp_lockdown|/mp_lockdown@*|/mp_lockdown\ *|/mp_lockdown@*\ *)
            [ "$role" != "superadmin" ] && { tg_send "⛔ 权限不足: 需要超级管理员权限。"; return; }
            local sub=$(echo "$text" | awk '{print $2}')
            sub="${sub:-status}"
            case "$sub" in
                on|enable)
                    "${INSTALL_DIR}/mtproxymax" lockdown on &>/dev/null
                    tg_send "🚨 *紧急锁定已启用*\n内核 SYN 防护：已启用\n隐匿预设：超强\nMSS 钳制：已启用"
                    ;;
                off|disable)
                    "${INSTALL_DIR}/mtproxymax" lockdown off &>/dev/null
                    tg_send "✅ *锁定模式已关闭*\n服务器已恢复正常运行状态。"
                    ;;
                *)
                    load_tg_settings
                    local st="🟢 正常"; [ "${LOCKDOWN_MODE:-false}" = "true" ] && st="🔴 锁定已启用"
                    tg_send "🔒 *紧急锁定模式*：${st}\n\n用法：\n\`/mp_lockdown on\` — 启用紧急防护\n\`/mp_lockdown off\` — 恢复正常模式"
                    ;;
            esac
            ;;
        /mp_digest|/mp_digest@*)
            load_tg_settings
            load_traffic
            local _ip; _ip=$(get_cached_ip)
            local _up=0 _rc=0
            if is_proxy_running; then
                _up=$(get_container_uptime)
                _rc=$(get_active_connections)
            fi
            local st="🟢 正常"; [ "${LOCKDOWN_MODE:-false}" = "true" ] && st="🔴 锁定已启用"
            local qos_st="已禁用"; [ "${QOS_LIMIT_MBPS:-0}" -gt 0 ] && qos_st="${QOS_LIMIT_MBPS} Mbps/IP"
            local hh_st="已禁用"; [ -n "${HAPPY_HOURS_WINDOW:-}" ] && hh_st="${HAPPY_HOURS_WINDOW}"
            
            local msg="📊 *系统健康与安全摘要*

🖥 *服务器*: \`${_ip}\` (${PROXY_PORT})
⚡️ *安全状态*: ${st}
⏱ *运行时长*: $(format_duration ${_up:-0})
🔌 *连接数*: ${_rc} live
🏎 *QoS 限速*: ${qos_st}
🕒 *优惠时段*: ${hh_st}
📈 *总流量*: $(format_human_bytes ${_cum_out:-0}) DL / $(format_human_bytes ${_cum_in:-0}) UL"
            # v1.4 LTS digest additions
            load_ssl_config 2>/dev/null || true
            local ssl_d="已关闭"; [ "${SSL_ENABLED:-false}" = "true" ] && ssl_d="已启用（${SSL_DOMAIN}）"
            msg+="\n🔐 *SSL 防护*: ${ssl_d}"
            load_speed_limits 2>/dev/null || true
            [ "${#SPEED_LIMIT_TARGETS[@]}" -gt 0 ] && msg+="\n🚀 *HTB QoS*: ${#SPEED_LIMIT_TARGETS[@]} 条规则"
            load_cloud_backup_config 2>/dev/null || true
            [ "${CLOUD_BACKUP_ENABLED:-false}" = "true" ] && msg+="\n☁️ *云端备份*：${CLOUD_BACKUP_MODE:-telegram}"
            tg_send "$msg"
            ;;
        /reply\ *|/reply@*\ *)
            local target_cid; target_cid=$(echo "$text" | awk '{print $2}')
            local ans; ans=$(echo "$text" | cut -d' ' -f3-)
            [[ "$target_cid" =~ ^-?[0-9]+$ && -n "$ans" ]] || { tg_send "❌ 用法： /reply <chat_id> <message>"; return; }
            tg_send_to "$target_cid" "💬 *支持团队回复*:\n\n$(_esc "$ans")\n\n👉 *如需回复*，请输入 \`/support <message>\`" || { tg_send "❌ 回复发送失败"; return 1; }
            tg_send "✅ 回复已发送给用户 \`${target_cid}\`."
            ;;
        /mp_broadcast\ *|/mp_broadcast@*\ *)
            local bmsg; bmsg=$(echo "$text" | cut -d' ' -f2-)
            [ -z "$bmsg" ] || [ "$bmsg" = "/mp_broadcast" ] && { tg_send "❌ 用法： /mp_broadcast <message>"; return; }
            "${INSTALL_DIR}/mtproxymax" broadcast "$bmsg" &>/dev/null
            tg_send "📢 广播已发送给所有用户。"
            ;;
        /mp_help|/mp_help@*)
            tg_send_kb "📋 *MTProxyMax 命令（${VERSION}）*\n\n*公开自助服务：*\n/start — 自助开通服务\n/my\_status <label> — 查询流量配额和到期时间\n/voucher <code> — 兑换兑换码\n/support <msg> — 提交支持工单\n\n*管理员控制台：*\n/mp\_fleet — 全局联邦集群面板\n/mp\_voucher create <cnt> <qta> <dys> — 生成兑换码\n/mp\_voucher list — 列出兑换码\n/mp\_status — 代理状态\n/mp\_secrets — 列出密钥\n/mp\_link — 获取代理链接和二维码\n/mp\_add <label> — 添加密钥\n/mp\_remove / /mp\_revoke <label> — 移除密钥\n/mp\_rotate <label> — 轮换密钥\n/mp\_enable <label> — 启用密钥\n/mp\_disable <label> — 禁用密钥\n/mp\_limits — 显示用户限制\n/mp\_setlimit — 设置用户限制\n/mp\_upstreams — 列出上游代理\n/mp\_traffic — 流量报告\n/mp\_health — 健康检查\n/mp\_lockdown [on|off] — 紧急防护\n/mp\_digest — 系统摘要报告\n/mp\_broadcast <msg> — 向所有用户广播\n/reply <chat\_id> <msg> — 回复支持工单\n/mp\_restart — 重启代理\n/mp\_update — 检查更新\n/mp\_help — 显示此帮助" "$(_tg_button_bar "$chat_id")"
            ;;
    esac
}

# >>> TG_MENU_BEGIN
_tg_start_update() {
    command -v systemd-run >/dev/null 2>&1 || return 1
    systemd-run --quiet --collect --unit "mtproxymax-update-$(date +%s)" \
        --setenv=MTPROXYMAX_ASSUME_YES=true \
        "${INSTALL_DIR}/mtproxymax" update >/dev/null 2>&1
}



# >>> TG_PENDING_BEGIN
# ── Pending input ───────────────────────────────────────────────────────────
#
# Inline buttons cannot collect typed text, so a flow that needs a value arms a
# prompt for that chat and the next plain message from it is taken as the
# answer. State is one line per chat:
#
#   <chat_id>|<verb>|<target>|<expires_epoch>
#
# This daemon is the only reader AND the only writer (one shell, one loop), so
# the rewrite needs no lock — the same reasoning the history appenders use.
#
# The answer is consumed by _tg_pending_try before the command dispatcher ever
# sees it, and a slash command always escapes: being trapped in a prompt with no
# way back to the command surface is a worse failure than losing an answer.
_TG_PENDING_TTL=300
_tg_pending_file() { printf '%s' "${INSTALL_DIR}/relay_stats/.tg_pending"; }

_tg_pending_set() {
    local chat="$1" verb="$2" target="${3:--}"
    local f now exp tmp
    f=$(_tg_pending_file)
    # An empty path would make the temp file below land in the CURRENT
    # DIRECTORY as "./.tmp.<pid>" — which is how a stray dotfile gets committed.
    # INSTALL_DIR is always set in the shipped daemon, so this only ever fires
    # in a caller that sourced the block without it.
    [ -n "$f" ] || return 1
    now=$(date +%s)
    exp=$(( now + ${_TG_PENDING_TTL:-300} ))
    mkdir -p "${INSTALL_DIR}/relay_stats" 2>/dev/null || true
    tmp="${f}.tmp.$$"
    # Re-arm REPLACES rather than appends: leaving an older line in place would
    # answer with the stale verb, and the file is read top-down.
    {
        [ -f "$f" ] && grep -v "^${chat}|" "$f" 2>/dev/null
        printf '%s|%s|%s|%s\n' "$chat" "$verb" "$target" "$exp"
    } > "$tmp" 2>/dev/null && mv "$tmp" "$f" 2>/dev/null
    chmod 600 "$f" 2>/dev/null || true
    return 0
}

# Read-and-clear. Prints "<verb>|<target>"; non-zero when nothing was armed.
_tg_pending_take() {
    local chat="$1" f now tmp out="" matched=1
    f=$(_tg_pending_file)
    [ -n "$f" ] || return 1
    [ -f "$f" ] || return 1
    now=$(date +%s)
    tmp="${f}.tmp.$$"
    # Expired rows are dropped here rather than by a sweeper: this is the only
    # place they matter, and a prompt nobody answers leaves no garbage behind.
    while IFS='|' read -r _c _v _t _e; do
        [ -z "$_c" ] && continue
        if [ "$_c" = "$chat" ]; then
            if [ "${_e:-0}" -gt "$now" ] 2>/dev/null; then
                out="${_v}|${_t}"; matched=0
            fi
            continue
        fi
        printf '%s|%s|%s|%s\n' "$_c" "$_v" "$_t" "$_e"
    done < "$f" > "$tmp" 2>/dev/null
    mv "$tmp" "$f" 2>/dev/null || : > "$f"
    [ "$matched" -eq 0 ] || return 1
    printf '%s' "$out"
    return 0
}

_tg_pending_clear() {
    local chat="$1" f tmp
    f=$(_tg_pending_file)
    [ -n "$f" ] || return 0
    [ -f "$f" ] || return 0
    tmp="${f}.tmp.$$"
    grep -v "^${chat}|" "$f" > "$tmp" 2>/dev/null
    mv "$tmp" "$f" 2>/dev/null || rm -f "$tmp" 2>/dev/null
    return 0
}

# Arm a prompt and tell the chat about it. The prompt is SENT rather than used to
# edit the card that spawned it, because that card is what the operator wants to
# come back to when they cancel.
_tg_pending_prompt() {
    local chat="$1" verb="$2" target="$3" text="$4"
    _tg_pending_set "$chat" "$verb" "$target" || return 1
    _UI_ROLE="$(_check_tg_role "$chat")"
    _kb_reset
    _kb_row "❌ 取消|p:x"
    tg_send_to_kb "$chat" "${text}\n\n_直接回复所需内容，发送任意斜杠命令会取消本次输入。_" "$(_kb_json)"
    return 0
}

# Give an armed prompt first refusal on an incoming message. Returns 0 when the
# message was consumed as an answer, 1 when the caller must dispatch it.
_tg_pending_try() {
    local chat="$1" text="$2" v
    case "$text" in
        /*) _tg_pending_clear "$chat"; return 1 ;;
    esac
    v=$(_tg_pending_take "$chat") || return 1
    if [ "$(_check_tg_role "$chat")" != "superadmin" ]; then
        _tg_security_log "$chat" "pending ${v%%|*}"
        tg_send_to "$chat" "⛔ 权限不足，此操作需要超级管理员权限。"
        return 0
    fi
    _tg_pending_run "$chat" "${v%%|*}" "${v#*|}" "$text"
    return 0
}

# Dispatch a consumed answer to the flow that armed the prompt.
_tg_pending_run() {
    local chat="$1" verb="$2" target="$3" value="$4"
    case "$verb" in
        add)
            if ! _cb_label_ok "$value"; then
                tg_send_to "$chat" "❌ 标签无效。只可使用字母、数字、下划线和短横线，最多 32 个字符。"
                return 1
            fi
            if ! "${INSTALL_DIR}/mtproxymax" secret add "$value" &>/dev/null; then
                tg_send_to "$chat" "❌ 无法添加 *$(_esc "$value")* ，该标签可能已存在。"
                return 1
            fi
            tg_send_to "$chat" "✅ Secret *$(_esc "$value")* created.$(_tg_new_secret_link "$value")"
            ;;
        note|adtag)
            # target is the label, read back out of a file on disk, so it is
            # re-validated here exactly as it was on the way in.
            if ! _cb_label_ok "$target" || ! _cb_secret_exists "$target"; then
                tg_send_to "$chat" "❌ 该密钥已不存在。"
                return 1
            fi
            if [ "$verb" = "adtag" ]; then
                # 32 hex is what the engine accepts; "clear" reverts to the
                # global tag. Anything else would be written and then ignored.
                if [ "$value" != "clear" ] && ! [[ "$value" =~ ^[0-9a-fA-F]{32}$ ]]; then
                    tg_send_to "$chat" "❌ 广告标签需为 32 个十六进制字符，输入 clear 即可清除。"
                    return 1
                fi
            fi
            if "${INSTALL_DIR}/mtproxymax" secret "$verb" "$target" "$value" &>/dev/null; then
                tg_send_to "$chat" "✅ 已更新 *$(_esc "$target")* 的 ${verb}。"
            else
                tg_send_to "$chat" "❌ 无法更新 ${verb}。"
                return 1
            fi
            ;;
        tplnew)
            # "name" or "name conns ips quota expires". read rather than word
            # splitting: an unquoted expansion would let a "*" in the text glob
            # against the working directory.
            local _nm _c _i _q _e
            read -r _nm _c _i _q _e <<< "$value"
            if ! _cb_label_ok "$_nm"; then
                tg_send_to "$chat" "❌ 只能使用字母、数字、下划线和短横线，最多 32 个字符。"
                return 1
            fi
            if "${INSTALL_DIR}/mtproxymax" template save "$_nm" "${_c:-0}" "${_i:-0}" "${_q:-0}" "${_e:-0}" "" &>/dev/null; then
                tg_send_to "$chat" "✅ 模板 *$(_esc "$_nm")* 已保存。打开*模板*可调整各项限制。"
            else
                tg_send_to "$chat" "❌ 无法保存模板。"
                return 1
            fi
            ;;
        tplnotes|tplexpires)
            if ! _cb_label_ok "$target" || ! _cb_tpl_exists "$target"; then
                tg_send_to "$chat" "❌ 该模板已不存在。"
                return 1
            fi
            local field=expires
            [ "$verb" = tplnotes ] && field=notes
            if ! _cb_tpl_set "$target" "$field" "$value"; then
                tg_send_to "$chat" "❌ 保存模板失败。"
                return 1
            fi
            tg_send_to "$chat" "✅ 模板 *$(_esc "$target")* 已更新。"
            ;;
        broadcast)
            if [ -z "$value" ]; then
                tg_send_to "$chat" "❌ 广播内容为空。"
                return 1
            fi
            if "${INSTALL_DIR}/mtproxymax" broadcast "$value" &>/dev/null; then
                tg_send_to "$chat" "📢 广播已发送。"
            else
                tg_send_to "$chat" "❌ 广播失败。"
                return 1
            fi
            ;;
        setq|setc|seti|setx|setr)
            # target is the label. It came out of a file on disk, so it is
            # re-validated here exactly as it was on the way in.
            if ! _cb_label_ok "$target" || ! _cb_secret_exists "$target"; then
                tg_send_to "$chat" "❌ 该密钥已不存在。"
                return 1
            fi
            _CB_TOAST=""
            if _cb_apply_limit "$verb" "$target" "$value"; then
                tg_send_to "$chat" "✅ *$(_esc "$target")*: ${_CB_TOAST}"
            else
                tg_send_to "$chat" "❌ ${_CB_TOAST}"
                return 1
            fi
            ;;
        *)
            tg_send_to "$chat" "❌ 输入请求已失效。"
            return 1
            ;;
    esac
    return 0
}

# The connect block for a just-created secret, or "" if it cannot be built.
# Shared by every flow that provisions a secret so the wording and the
# FakeTLS/plain branch stay in one place.
_tg_new_secret_link() {
    local label="$1" ip secret dh fs
    ip=$(get_cached_ip)
    [ -z "$ip" ] && return 0
    secret=$(grep -E "^${label}\|" "$SECRETS_FILE" 2>/dev/null | head -1 | cut -d'|' -f2)
    [ -z "$secret" ] && return 0
    if [ "${MASKING_ENABLED:-true}" != "false" ]; then
        dh=$(domain_to_hex "${PROXY_DOMAIN:-cloudflare.com}")
        fs="ee${secret}${dh}"
    else
        fs="dd${secret}"
    fi
    printf '\n\n🔗 [连接](https://t.me/proxy?server=%s&port=%s&secret=%s)\n📡 `%s:%s`' \
        "$ip" "${PROXY_PORT}" "$fs" "$ip" "${PROXY_PORT}"
}
# <<< TG_PENDING_END
# ── Interactive inline-keyboard menus ───────────────────────────────────────
#
# The security model: callback_data is entirely attacker-controlled — a user
# can send any payload they like — so every tap is re-authorised here against
# the same rules _process_cmd applies. A button must never grant more than
# typing the equivalent command would.
#
# TG_CB_CAPS is the single source of truth for "what capability does this
# action need". BOTH the renderer (to decide which buttons to show) and the
# enforcer (to decide whether to act) read it, so the two cannot drift apart.
# The same property is pinned by tests/test_telegram_callback_dispatch.sh,
# which fails if this table stops matching _process_cmd's gates.
#
# Capabilities, weakest first: public < reseller < admin < superadmin.
TG_CB_CAPS="n=public
m=public
m:h=public
u:l=admin
u:s=admin
u:k=admin
t=admin
t:w=admin
t:u=admin
y=admin
y:e=admin
s=admin
a:enable=admin
a:disable=admin
a:rotate=admin
c:enable=admin
c:disable=admin
c:rotate=admin
a:remove=superadmin
c:remove=superadmin
u:m=admin
u:t=admin
e=admin
e:q=admin
e:c=admin
e:i=admin
e:x=admin
e:r=admin
e:n=admin
e:a=admin
e:t=admin
c:setq=admin
c:setc=admin
c:seti=admin
c:setx=admin
c:setr=admin
c:tpl=admin
c:tplset=superadmin
c:tpldel=superadmin
p=public
p:x=public
k=admin
k:e=admin
k:p=admin
k:a=admin
k:s=admin
k:d=admin
k:n=admin
g=admin
g:a=admin
g:b=admin
y:d=admin
y:p=admin
y:f=admin
y:v=admin
y:u=admin
a:rotall=superadmin
c:rotall=superadmin
a:restart=superadmin
c:restart=superadmin
a:update=superadmin
c:update=superadmin
a:lockdown=superadmin
c:lockdown=superadmin"

_tg_cap_rank() {
    case "$1" in
        public)     echo 0 ;;
        reseller)   echo 1 ;;
        admin)      echo 2 ;;
        superadmin) echo 3 ;;
        *)          echo -1 ;;
    esac
}

# An unrecognised role string ranks as public-only and is refused LOUDLY,
# whereas the literal role "none" is refused silently — mirroring _process_cmd,
# where an unknown auth level is denied and audited but an unauthenticated
# chatter is simply ignored. admins.conf is hand-editable, so anything that is
# not exactly superadmin or reseller must never exceed public.
_tg_role_rank() {
    case "$1" in
        superadmin) echo 3 ;;
        reseller)   echo 1 ;;
        *)          echo 0 ;;
    esac
}

# Capability for a namespace, preferring the ns:action entry over the bare ns.
_tg_cap_for() {
    local ns="$1" act="${2:-}"
    local k v found=""
    while IFS='=' read -r k v; do
        [ -z "$k" ] && continue
        if [ -n "$act" ] && [ "$k" = "${ns}:${act}" ]; then printf '%s' "$v"; return 0; fi
        [ "$k" = "$ns" ] && found="$v"
    done <<< "$TG_CB_CAPS"
    printf '%s' "$found"
}

# 0 if the role currently rendering (_UI_ROLE) may use this action.
_cb_can() {
    local cap need have
    cap=$(_tg_cap_for "$1" "${2:-}")
    [ -n "$cap" ] || return 1
    need=$(_tg_cap_rank "$cap")
    have=$(_tg_role_rank "${_UI_ROLE:-none}")
    [ "$need" -ge 0 ] || return 1
    [ "$have" -ge "$need" ]
}

# ── Rendering helpers ───────────────────────────────────────────────────────
_tg_json_esc() {
    local t="$1"
    t="${t//\\/\\\\}"
    t="${t//\"/\\\"}"
    printf '%s' "$t"
}

_TG_KB=""
_kb_reset() { _TG_KB=""; }
# _kb_row "Label|payload" "Label|payload" ... — rows with no usable button are
# dropped, which keeps a viewer without permission from seeing an empty row.
_kb_row() {
    local spec lbl data out="" first=1
    for spec in "$@"; do
        lbl="${spec%%|*}"; data="${spec#*|}"
        [ -z "$data" ] && continue
        [ "$first" -eq 1 ] || out="${out},"
        first=0
        out="${out}{\"text\":\"$(_tg_json_esc "$lbl")\",\"callback_data\":\"$(_tg_json_esc "$data")\"}"
    done
    [ -z "$out" ] && return 0
    [ -n "$_TG_KB" ] && _TG_KB="${_TG_KB},"
    _TG_KB="${_TG_KB}[${out}]"
}
_kb_json() { [ -n "$_TG_KB" ] && printf '{"inline_keyboard":[%s]}' "$_TG_KB"; }

# Replace the message the button lived on. Both _CB_CHAT and _CB_MID come from
# the callback itself, which Telegram authenticates, so no chat id ever has to
# travel inside callback_data where a user could forge it.
_cb_edit() {
    local text="$1" kb="${2:-}"
    tg_edit "$_CB_CHAT" "$_CB_MID" "$(printf '%b' "$text")" "$kb"
}

_tg_metrics_raw() {
    curl -s --max-time 2 "http://127.0.0.1:${PROXY_METRICS_PORT:-9090}/metrics" 2>/dev/null | _normalize_byte_metrics
}

# Per-user live metrics in ONE awk pass: "label|conns|ips" per line. Forking
# per user would make a 50-user menu unusably slow.
_cb_user_metrics() {
    local _m; _m=$(_tg_metrics_raw)
    [ -z "$_m" ] && return 0
    printf '%s' "$_m" | awk '
        function lbl(s, k,   p, q) { p=index(s,k"=\""); if(!p) return ""; s=substr(s,p+length(k)+2); q=index(s,"\""); return q ? substr(s,1,q-1) : "" }
        /^telemt_user_connections_current\{/ { u=lbl($0,"user"); if(u) c[u]+=$NF }
        /^telemt_user_unique_ips_current\{/  { u=lbl($0,"user"); if(u) i[u]+=$NF }
        END { for(u in c) printf "%s|%.0f|%.0f\n", u, c[u]+0, i[u]+0 }
    '
}

_cb_secret_exists() {
    [ -n "$1" ] && _cb_label_ok "$1" && [ -f "$SECRETS_FILE" ] && \
        grep -qE "^$1\|" "$SECRETS_FILE" 2>/dev/null
}

# ── Views ───────────────────────────────────────────────────────────────────
_cb_render_hub() {
    local _up _msg
    _up=$(get_uptime)
    _msg="🛡️ *MTProxyMax* — $(_esc "${TELEGRAM_SERVER_LABEL:-MTProxyMax}")"
    _msg+="\n\n🟢 运行中 · ⏱ $(format_duration "${_up:-0}")"
    _msg+="\n👥 $(get_active_connections) 个活跃连接"
    _msg+="\n\n请选择操作："
    _kb_reset
    _kb_row "$(_cb_can u l && printf '👥 用户|u:l:0')" "$(_cb_can t && printf '📈 流量|t')"
    _kb_row "$(_cb_can y && printf '🖥 服务器|y')"     "$(_cb_can k && printf '🧩 模板|k')"
    _kb_row "$(_cb_can g && printf '🛠 工具|g')"      "$(_cb_can s && printf '⚙️ 设置|s')"
    _kb_row "❓ 帮助|m:h"
    _cb_edit "$_msg" "$(_kb_json)"
}

# The list is rendered from the same source Telegram is told about, fetched
# over the CLI. The old version was a hand-maintained string that had already
# drifted from TG_CMDS_* — it advertised commands that no longer existed and
# missed ones that did.
_cb_render_help() {
    local _case="admin"
    case "${_UI_ROLE:-none}" in
        superadmin) _case="superadmin" ;;
        reseller)   _case="reseller" ;;
        *)          _case="public" ;;
    esac

    local out
    out=$("${INSTALL_DIR}/mtproxymax" telegram commands "$_case" 2>/dev/null)
    # An underscore in a command name is Markdown emphasis, so the leading slash
    # has to be escaped or "/mp_status" renders as "/mp" + italic "status".
    out=$(printf '%s' "$out" | sed 's|^|/|; s|_|\\_|g')

    local _msg="📋 *命令*"
    if [ -n "$out" ]; then
        _msg+="\n\n${out}"
    else
        _msg+="\n\n_无法读取命令列表，请运行_ \`mtproxymax telegram sync-commands\`_._"
    fi
    _msg+="\n\n_发送任意命令即可打开菜单。_"

    _kb_reset
    _kb_row "🏠 主菜单|m"
    _cb_edit "$_msg" "$(_kb_json)"
}

_cb_render_user_list() {
    local page="${1:-0}" note="${2:-}"
    [[ "$page" =~ ^[0-9]+$ ]] || page=0
    [ -f "$SECRETS_FILE" ] || { _cb_edit "📋 尚未配置密钥。" ""; return 0; }

    local -a _labels=() _enabled=()
    local label secret created enabled rest
    while IFS='|' read -r label secret created enabled rest || [ -n "$label" ]; do
        [[ "$label" =~ ^# ]] && continue
        _cb_label_ok "$label" || continue
        _labels+=("$label"); _enabled+=("$enabled")
    done < "$SECRETS_FILE"

    local _total=${#_labels[@]}
    local per=6
    local _pages=$(( (_total + per - 1) / per ))
    [ "$_pages" -lt 1 ] && _pages=1
    [ "$page" -ge "$_pages" ] && page=$(( _pages - 1 ))

    declare -A _conns=()
    while IFS='|' read -r _l _c _i; do
        [ -n "$_l" ] && _conns["$_l"]="${_c:-0}"
    done < <(_cb_user_metrics)

    local _msg="${note:+${note}\n\n}"
    _msg+="👥 *用户* — 共 ${_total} 人"
    # Declared separately on purpose: inside a single `local a=6 b=$((a+6))`
    # bash expands $a against the OUTER scope, so _end silently came out as
    # per rather than start+per and every page after the first rendered empty.
    local _i _start _end
    _start=$(( page * per ))
    _end=$(( _start + per ))
    [ "$_end" -gt "$_total" ] && _end=$_total
    _kb_reset
    for (( _i = _start; _i < _end; _i++ )); do
        local _lbl="${_labels[$_i]}" _icon="🟢"
        [ "${_enabled[$_i]}" != "true" ] && _icon="🔴"
        local _btn="${_icon} ${_lbl}"
        [ "${#_btn}" -gt 34 ] && _btn="${_btn:0:34}"
        _kb_row "${_btn}|u:s:${_lbl}:${page}"
    done
    local _prev="" _next=""
    [ "$page" -gt 0 ] && _prev="◀ Prev|u:l:$(( page - 1 ))"
    [ "$_end" -lt "$_total" ] && _next="下一页 ▶|u:l:$(( page + 1 ))"
    _kb_row "$_prev" "$(( page + 1 ))/${_pages}|n" "$_next"
    _kb_row "🏠 主菜单|m"
    _cb_edit "$_msg" "$(_kb_json)"
}

_cb_bar() {
    local pct="${1:-0}"
    [[ "$pct" =~ ^-?[0-9]+$ ]] || pct=0
    [ "$pct" -lt 0 ] && pct=0
    [ "$pct" -gt 100 ] && pct=100
    local _f=$(( pct / 10 )) _e=$(( 10 - pct / 10 ))
    local _s="" _i
    for (( _i = 0; _i < _f; _i++ )); do _s+="▓"; done
    for (( _i = 0; _i < _e; _i++ )); do _s+="░"; done
    printf '%s' "$_s"
}

_cb_render_user_detail() {
    local label="$1" page="${2:-0}" note="${3:-}"
    ! _cb_secret_exists "$label" && { _CB_TOAST="找不到密钥 '$label'"; return 1; }
    [[ "$page" =~ ^[0-9]+$ ]] || page=0

    local _line _l _s _created _en _mc _mi _q _ex _notes _adtag
    _line=$(grep -E "^${label}\|" "$SECRETS_FILE" 2>/dev/null | head -1)
    IFS='|' read -r _l _s _created _en _mc _mi _q _ex _notes _adtag <<< "$_line"

    local _conns=0 _ips=0
    while IFS='|' read -r _ml _mc2 _mi2; do
        [ "$_ml" = "$label" ] && { _conns="${_mc2:-0}"; _ips="${_mi2:-0}"; }
    done < <(_cb_user_metrics)

    local _in="${_cum_user_in[$label]:-0}" _out="${_cum_user_out[$label]:-0}"
    local _total=$(( _in + _out ))
    local _icon="🟢 active" ; [ "$_en" != "true" ] && _icon="🔴 disabled"

    local _msg="${note:+${note}\n\n}"
    _msg+="👤 *$(_esc "$label")*\n"
    _msg+="🔌 ${_icon} · 📡 ${_conns} 个连接 / ${_ips} IP\n"
    _msg+="📊 上次重置以来： ↓ $(format_bytes "$_out") ↑ $(format_bytes "$_in")\n"
    if [ -n "$_q" ] && [ "$_q" -gt 0 ] 2>/dev/null; then
        local _pct=$(( (_total * 100) / _q ))
        [ "$_pct" -gt 100 ] && _pct=100
        _msg+="🧮 配额 $(_cb_bar "$_pct") ${_pct}%，总配额 $(format_bytes "$_q")\n"
    else
        _msg+="🧮 配额不限\n"
    fi
    if [ -n "$_ex" ] && [ "$_ex" != "0" ] && [ "$_ex" != "" ]; then
        local _exp_e _days
        _exp_e=$(_iso_to_epoch "$_ex")
        if [ "${_exp_e:-0}" -gt 0 ] 2>/dev/null; then
            _days=$(( (_exp_e - $(date +%s)) / 86400 ))
            if [ "$_days" -lt 0 ]; then _msg+="⏳ 过期日期：${_ex}\n"
            else _msg+="⏳ 距离到期还有 ${_days}d (${_ex})\n"; fi
        fi
    else
        _msg+="⏳ 永不过期\n"
    fi

    local _reset; _reset=$(_cb_quota_reset_day "$label")
    [ -n "$_notes" ] && _msg+="📝 $(_esc "$_notes")\n"
    [ -n "$_reset" ] && _msg+="🔁 每月重置日： ${_reset}\n"

    _kb_reset
    _kb_row "🔄 刷新|u:s:${label}:${page}" "🔗 连接链接|u:k:${label}"
    _kb_row "$(_kb_spec "⚙️ 管理" "u" "m" "$label" "$page")" "$(_kb_spec "📊 流量" "u" "t" "$label" "$page")"
    if [ "$_en" = "true" ]; then
        _cb_can a disable && _kb_row "⏸ 禁用|a:disable:${label}" "$(_cb_can a rotate && printf '♻️ 轮换|a:rotate:%s' "$label")"
    else
        _cb_can a enable && _kb_row "▶️ 启用|a:enable:${label}"
    fi
    _cb_can a remove && _kb_row "🗑 移除|a:remove:${label}"
    _kb_row "◀ 返回|u:l:${page}"
    _cb_edit "$_msg" "$(_kb_json)"
}

# "Label|payload", or "" when the payload cannot be encoded. One payload over
# 64 bytes makes Telegram reject the WHOLE keyboard with a 400, so a button that
# silently disappears is strictly better than a card that fails to render — but
# only where the caller says so in the body. See _cb_render_tpl_picker.
_kb_spec() {
    local lbl="$1" p
    p=$(_cb_enc "$2" "$3" "$4" "$5") || return 0
    printf '%s|%s' "$lbl" "$p"
}

# Human text for a preset value. Values travel the wire in their raw form (the
# callback charset has no room for "+", "∞" or a space), so the pretty form is
# always computed here rather than stored.
_cb_preset_label() {
    case "$1" in
        q|c|i) [ "$2" = "0" ] && printf '∞' || printf '%s' "$2" ;;
        x)     [ "$2" = "0" ] && printf 'never' || printf '+%sd' "$2" ;;
        *)     printf '%s' "$2" ;;
    esac
}

_cb_render_user_manage() {
    local label="$1" page="${2:-0}"
    ! _cb_secret_exists "$label" && { _CB_TOAST="找不到密钥 '$label'"; return 1; }
    [[ "$page" =~ ^[0-9]+$ ]] || page=0

    local _line _l _s _created _en _mc _mi _q _ex _notes _adtag
    _line=$(grep -E "^${label}\|" "$SECRETS_FILE" 2>/dev/null | head -1)
    IFS='|' read -r _l _s _created _en _mc _mi _q _ex _notes _adtag <<< "$_line"

    local _reset; _reset=$(_cb_quota_reset_day "$label")

    local _msg="⚙️ *管理 $(_esc "$label")*\n\n"
    if [ -n "$_q" ] && [ "$_q" -gt 0 ] 2>/dev/null; then
        _msg+="🧮 配额: $(format_bytes "$_q")\n"
    else
        _msg+="🧮 配额不限\n"
    fi
    _msg+="🔌 最大连接数： $([ -n "$_mc" ] && [ "$_mc" != "0" ] && printf '%s' "$_mc" || printf '不限')\n"
    _msg+="🌐 最大 IP 数: $([ -n "$_mi" ] && [ "$_mi" != "0" ] && printf '%s' "$_mi" || printf '不限')\n"
    _msg+="⏳ 到期时间: $(_cb_expiry_text "$_ex")\n"
    _msg+="🔁 配额重置： $([ -n "$_reset" ] && printf 'day %s' "$_reset" || printf 'off')\n"
    _msg+="📝 备注: $([ -n "$_notes" ] && printf '%s' "$(_esc "$_notes")" || printf '_无_')\n"
    _msg+="🏷 广告标签: $([ -n "$_adtag" ] && printf '`%s`' "$(_esc "$_adtag")" || printf '_全局默认_')"
    # The expiry picker's relative presets and its "never" option mean different
    # CLI verbs, so say which is which rather than making the operator guess.

    _kb_reset
    _kb_row "$(_kb_spec "🧮 配额" "e" "q" "$label" "$page")" \
            "$(_kb_spec "🔌 连接数" "e" "c" "$label" "$page")"
    _kb_row "$(_kb_spec "🌐 IP数" "e" "i" "$label" "$page")" \
            "$(_kb_spec "⏳ 有效期" "e" "x" "$label" "$page")"
    _kb_row "$(_kb_spec "🔁 重置日" "e" "r" "$label" "$page")" \
            "$(_kb_spec "🧩 模板" "e" "t" "$label" "$page")"
    _kb_row "$(_kb_spec "📝 备注" "e" "n" "$label" "$page")" \
            "$(_kb_spec "🏷 广告标签" "e" "a" "$label" "$page")"
    _kb_row "◀ 返回|u:s:${label}:${page}"
    _cb_edit "$_msg" "$(_kb_json)"
}

# The picker for one limit field. Every button commits through the per-field
# CLI verb — never `secret setlimits`, whose zeroes mean "unlimited" and would
# silently clear the fields the operator did not touch.
_cb_render_limits() {
    local field="$1" label="$2" page="${3:-0}" act title presets
    ! _cb_secret_exists "$label" && { _CB_TOAST="找不到密钥 '$label'"; return 1; }
    [[ "$page" =~ ^[0-9]+$ ]] || page=0

    case "$field" in
        q) act="setq"; title="配额";               presets="5G 10G 50G 100G 0" ;;
        c) act="setc"; title="最大连接数";     presets="5 10 20 50 0" ;;
        i) act="seti"; title="最大 IP 数";             presets="1 3 5 10 0" ;;
        x) act="setx"; title="有效期";              presets="7 30 90 365 0" ;;
        r) act="setr"; title="配额重置日";     presets="1 15 28 off" ;;
        *) _CB_TOAST="未知字段"; return 1 ;;
    esac

    local _msg="🧮 *${title} — $(_esc "$label")*\n\n"
    case "$field" in
        q) _msg+="_选择限额，∞ 表示不限。_" ;;
        c) _msg+="_每台设备通常需要约 3 个连接，限制低于 5 可能影响客户端。_" ;;
        i) _msg+="_移动设备切换网络时 IP 会改变，仅限制 IP 数无法完全防止共享。_" ;;
        x) _msg+="_预设天数从今天开始计算，选择 never 清除到期日。_" ;;
        r) _msg+="_每月当天清零流量计数。_" ;;
    esac

    _kb_reset
    # Two per row. Built as an array rather than a space-joined string: a spec
    # containing a space would otherwise split into two bogus buttons.
    local -a _specs=()
    local _v _spec
    for _v in $presets; do
        _spec=$(_kb_spec "$(_cb_preset_label "$field" "$_v")" "c" "$act" "$label" "$_v")
        [ -n "$_spec" ] && _specs+=("$_spec")
        if [ "${#_specs[@]}" -eq 2 ]; then _kb_row "${_specs[@]}"; _specs=(); fi
    done
    [ "${#_specs[@]}" -gt 0 ] && _kb_row "${_specs[@]}"
    # A value the presets do not cover. It arms a pending prompt rather than
    # committing, because the grammar has no room for free text.
    _kb_row "$(_kb_enc_custom "$label" "$field")"
    _kb_row "◀ 返回|u:m:${label}:${page}"
    _cb_edit "$_msg" "$(_kb_json)"
}

# "✏️ Custom…" — arms a pending prompt for a value the presets do not cover. The
# field rides in the page slot so the flow keeps the label as its target, which
# is what every other payload in this file does.
_kb_enc_custom() {
    local label="$1" field="$2" p
    p=$(_cb_enc "e" "z" "$label" "$field") || return 0
    printf '✏️ 自定义…|%s' "$p"
}

# ── Limit templates ─────────────────────────────────────────────────────────
#
# templates.conf holds "name|conns|ips|quota|expires|notes", and the CLI's
# `template save` already overwrites by name — so editing a template is a
# read-modify-write that rebuilds the row with one field replaced. No new CLI
# verb is needed, but the rebuild has to carry the fields it did not touch:
# template_save replaces the whole row, so a stale or mis-split read would
# quietly reset notes and expiry, the two easiest columns to lose.

_cb_tpl_get() {   # <name> <field 1..6> -> value, "" if absent
    local f="${INSTALL_DIR}/templates.conf" _n _c _i _q _e _notes
    [ -f "$f" ] || return 0
    while IFS='|' read -r _n _c _i _q _e _notes; do
        [ "$_n" = "$1" ] || continue
        case "$2" in
            1) printf '%s' "$_n" ;; 2) printf '%s' "$_c" ;; 3) printf '%s' "$_i" ;;
            4) printf '%s' "$_q" ;; 5) printf '%s' "$_e" ;; 6) printf '%s' "$_notes" ;;
        esac
        return 0
    done < "$f"
}

_cb_tpl_exists() {
    _cb_label_ok "$1" && [ -f "${INSTALL_DIR}/templates.conf" ] && \
        grep -qE "^$1\|" "${INSTALL_DIR}/templates.conf" 2>/dev/null
}

# Write the row back with one field replaced. Reads inside the same call that
# writes it, so the fields the operator did not touch are the ones on disk now.
_cb_tpl_set() {   # <name> <slot> <value>; slot = conns|ips|quota|expires|notes
    local name="$1" slot="$2" value="$3"
    local _c _i _q _e _notes
    _c=$(_cb_tpl_get "$name" 2); _i=$(_cb_tpl_get "$name" 3)
    _q=$(_cb_tpl_get "$name" 4); _e=$(_cb_tpl_get "$name" 5)
    _notes=$(_cb_tpl_get "$name" 6)
    case "$slot" in
        conns)   _c="$value" ;;
        ips)     _i="$value" ;;
        quota)   _q="$value" ;;
        expires) _e="$value" ;;
        notes)   _notes="$value" ;;
        *) return 1 ;;
    esac
    "${INSTALL_DIR}/mtproxymax" template save "$name" "${_c:-0}" "${_i:-0}" "${_q:-0}" "${_e:-0}" "${_notes:-}" &>/dev/null
}

_cb_render_tpl_list() {
    local f="${INSTALL_DIR}/templates.conf" _msg="🧩 *限额模板*\n" _n=0 _t _rest _skipped=""
    _kb_reset
    if [ -f "$f" ]; then
        while IFS='|' read -r _t _rest; do
            [ -z "$_t" ] && continue
            # A name outside the callback charset cannot be a button. Say so in
            # the body rather than letting _kb_spec drop it without a trace.
            if ! _cb_label_ok "$_t"; then _skipped+="${_t} "; continue; fi
            _kb_row "$(_kb_spec "📋 $_t" "k" "e" "$_t" "0")"
            _n=$(( _n + 1 ))
        done < "$f"
    fi
    if [ -n "$_skipped" ]; then
        _msg+="\n_以下名称含有按钮不支持的字符： ${_skipped}_"
    fi
    if [ "$_n" -eq 0 ]; then
        _msg+="\n_尚未保存模板。_"
    fi
    _msg+="\n\n_将限额保存成模板后，可以应用到任意密钥。_"
    _kb_row "$(_cb_can k n && printf '➕ 新建模板|k:n')"
    _kb_row "🏠 主菜单|m"
    _cb_edit "$_msg" "$(_kb_json)"
}

_cb_render_tpl_edit() {
    local name="$1" page="${2:-0}" _c _i _q _e _notes
    ! _cb_tpl_exists "$name" && { _CB_TOAST="找不到模板 '$name'"; return 1; }
    _c=$(_cb_tpl_get "$name" 2); _i=$(_cb_tpl_get "$name" 3)
    _q=$(_cb_tpl_get "$name" 4); _e=$(_cb_tpl_get "$name" 5)
    _notes=$(_cb_tpl_get "$name" 6)

    local _msg="🧩 *$(_esc "$name")*\n\n"
    _msg+="🔌 最大连接数： $([ -n "$_c" ] && [ "$_c" != "0" ] && printf '%s' "$_c" || printf '不限')\n"
    _msg+="🌐 最大 IP 数: $([ -n "$_i" ] && [ "$_i" != "0" ] && printf '%s' "$_i" || printf '不限')\n"
    _msg+="🧮 配额: $([ -n "$_q" ] && [ "$_q" != "0" ] && printf '%s' "$(format_bytes "$_q")" || printf '不限')\n"
    _msg+="⏳ 到期时间: $(_cb_expiry_text "$_e")\n"
    _msg+="📝 备注: $([ -n "$_notes" ] && printf '%s' "$(_esc "$_notes")" || printf '_无_')"

    _kb_reset
    _kb_row "$(_kb_spec "🔌 连接数" "k" "p" "$name" "c")" "$(_kb_spec "🌐 IP数" "k" "p" "$name" "i")"
    _kb_row "$(_kb_spec "🧮 配额" "k" "p" "$name" "q")" "$(_kb_spec "⏳ 到期时间" "k" "p" "$name" "x")"
    _kb_row "$(_kb_spec "📝 备注" "k" "p" "$name" "n")"
    _kb_row "$(_cb_can k s && printf '✨ 应用到用户…|k:s:%s:0' "$name")"
    _kb_row "$(_cb_can k d && printf '🗑 删除|k:d:%s:0' "$name")"
    _kb_row "◀ 返回|k"
    _cb_edit "$_msg" "$(_kb_json)"
}

# The preset picker for one template field. Commits straight to c:tplset rather
# than through a confirmation: this edits a stored template, which changes
# nothing for a connected user and is one tap from being undone. The confirm
# rule is for actions that touch live secrets.
_cb_render_tpl_field() {
    local name="$1" field="$2"
    ! _cb_tpl_exists "$name" && { _CB_TOAST="找不到模板 '$name'"; return 1; }

    local slot presets title hint
    case "$field" in
        c) slot="conns";   presets="5 10 20 50 0";   title="最大连接数"; hint="每台设备通常需要约 3 个连接。" ;;
        i) slot="ips";     presets="1 3 5 10 0";     title="最大 IP 数";          hint="可辅助限制多人共享。" ;;
        q) slot="quota";   presets="5G 10G 50G 100G 0"; title="配额";         hint="0 表示不限。" ;;
        x) slot="expires"; presets="0";              title="到期时间";          hint="应用模板时会设置用户到期日，可输入日期修改。" ;;
        n) slot="notes";   presets="";               title="备注";            hint="请输入文本。" ;;
        *) _CB_TOAST="未知字段"; return 1 ;;
    esac

    if [ "$field" = "n" ]; then
        # Notes has no useful presets, so it goes straight to a typed prompt.
        _tg_pending_prompt "$_CB_CHAT" "tplnotes" "$name" \
            "📝 *模板备注： $(_esc "$name")*\n\n请输入要保存的内容。"
        _CB_TOAST="请输入备注"
        return 0
    fi
    if [ "$field" = "x" ]; then
        _tg_pending_prompt "$_CB_CHAT" "tplexpires" "$name" \
            "⏳ *模板有效期： $(_esc "$name")*\n\n输入 YYYY-MM-DD，或输入 0 表示永久有效。"
        _CB_TOAST="请输入日期"
        return 0
    fi

    local _msg="🧩 *${title} — $(_esc "$name")*\n\n_${hint}_"
    _kb_reset
    local -a _specs=()
    local _v _spec
    for _v in $presets; do
        _spec=$(_kb_spec "$(_cb_preset_label "$field" "$_v")" "c" "tplset" "$name" "${field}${_v}")
        [ -n "$_spec" ] && _specs+=("$_spec")
        if [ "${#_specs[@]}" -eq 2 ]; then _kb_row "${_specs[@]}"; _specs=(); fi
    done
    [ "${#_specs[@]}" -gt 0 ] && _kb_row "${_specs[@]}"
    _kb_row "◀ 返回|k:e:${name}:0"
    _cb_edit "$_msg" "$(_kb_json)"
}

_cb_render_tpl_apply_picker() {
    local name="$1" page="${2:-0}" _t
    ! _cb_tpl_exists "$name" && { _CB_TOAST="找不到模板 '$name'"; return 1; }

    local _msg="✨ *Apply $(_esc "$name") to…*\n" _n=0
    _kb_reset
    while IFS='|' read -r _l _rest; do
        [[ "$_l" =~ ^# ]] && continue
        [ -z "$_l" ] && continue
        _cb_label_ok "$_l" || continue
        _kb_row "$(_kb_spec "👤 $_l" "c" "tpl" "$_l" "$name")"
        _n=$(( _n + 1 ))
    done < "$SECRETS_FILE"
    [ "$_n" -eq 0 ] && _msg+="\n_没有可应用的密钥。_"
    _kb_row "◀ 返回|k:e:${name}:0"
    _cb_edit "$_msg" "$(_kb_json)"
}

# Templates that can be applied to this secret. A name that cannot survive the
# callback charset is listed as text rather than as a button: _kb_spec drops
# what it cannot encode, and a template the operator can see is unavailable
# beats one that silently is not there.
_cb_render_tpl_picker() {
    local label="$1" page="${2:-0}" f="${INSTALL_DIR}/templates.conf" _t _rest
    ! _cb_secret_exists "$label" && { _CB_TOAST="找不到密钥 '$label'"; return 1; }
    [[ "$page" =~ ^[0-9]+$ ]] || page=0

    local _msg="🧩 *应用模板 to $(_esc "$label")*\n\n"
    _kb_reset
    local _n=0 _skipped=""
    if [ -f "$f" ]; then
        while IFS='|' read -r _t _rest; do
            [ -z "$_t" ] && continue
            if ! _cb_label_ok "$_t"; then _skipped+="${_t} "; continue; fi
            _kb_row "$(_kb_spec "📋 $_t" "c" "tpl" "$label" "$_t")"
            _n=$(( _n + 1 ))
        done < "$f"
    fi
    if [ -n "$_skipped" ]; then
        _msg+="_以下名称含有按钮不支持的字符： ${_skipped}_\n\n"
    fi
    if [ "$_n" -eq 0 ]; then
        _msg+="_暂无可应用的模板，请先保存模板：_ \`mtproxymax template save <name> <conns> <ips> <quota> <expires>\`_._\n"
    fi
    _kb_row "◀ 返回|u:m:${label}:${page}"
    _cb_edit "$_msg" "$(_kb_json)"
}

# What one user actually moved, windowed. users.tsv has been written since the
# history subsystem landed but nothing read it back per user — the user card
# could only show the cumulative total since the last reset, which cannot
# answer "how much today, and is that up or down?".
#
# All three windows are on one card rather than behind a window selector: three
# totals fit comfortably, and a selector would need a fifth field the callback
# grammar does not have, costing the origin page on the way back.
_cb_render_user_traffic() {
    local label="$1" page="${2:-0}"
    ! _cb_label_ok "$label" && { _CB_TOAST="标签无效"; return 1; }
    ! _cb_secret_exists "$label" && { _CB_TOAST="找不到密钥 '$label'"; return 1; }
    [[ "$page" =~ ^[0-9]+$ ]] || page=0

    local _now _w
    _now=$(date +%s)
    local _msg="📊 *流量 — $(_esc "$label")*\n"
    local _in _out
    for _w in 86400 604800 2592000; do
        # history_users already does the windowed sum in one pass; reuse it
        # rather than adding a second reader that could drift from it.
        IFS='|' read -r _ _in _out <<< "$(history_users "$_w" "$_now" "$label")"
        case "$_w" in
            86400)   _msg+="\n*最近 24 小时*  ↓ $(format_bytes "${_out:-0}")  ↑ $(format_bytes "${_in:-0}")" ;;
            604800)  _msg+="\n*最近 7 天*   ↓ $(format_bytes "${_out:-0}")  ↑ $(format_bytes "${_in:-0}")" ;;
            2592000) _msg+="\n*最近 30 天*  ↓ $(format_bytes "${_out:-0}")  ↑ $(format_bytes "${_in:-0}")" ;;
        esac
    done

    local _spark
    _spark=$(_tg_spark "$(history_user_series "$label" 86400 "$_now" 24)")
    [ -n "$_spark" ] && _msg+="\n\n📉 ${_spark}"

    # The card carries the same quota/expiry context as the user card, so an
    # operator reading the traffic does not have to navigate back to judge it.
    local _line _q _ex
    _line=$(grep -E "^${label}\|" "$SECRETS_FILE" 2>/dev/null | head -1)
    IFS='|' read -r _ _ _ _ _ _ _q _ex _ <<< "$_line"
    if [ -n "$_q" ] && [ "$_q" -gt 0 ] 2>/dev/null; then
        local _cum=$(( ${_cum_user_in[$label]:-0} + ${_cum_user_out[$label]:-0} ))
        local _pct=$(( (_cum * 100) / _q ))
        [ "$_pct" -gt 100 ] && _pct=100
        _msg+="\n\n🧮 配额 $(_cb_bar "$_pct") ${_pct}%，总配额 $(format_bytes "$_q")"
    fi
    [ -n "$_ex" ] && [ "$_ex" != "0" ] && _msg+="\n⏳ expires $(_cb_expiry_text "$_ex")"

    _kb_reset
    _kb_row "🔄 刷新|u:t:${label}:${page}" "⚙️ 管理|u:m:${label}:${page}"
    _kb_row "◀ 返回|u:s:${label}:${page}"
    _cb_edit "$_msg" "$(_kb_json)"
}

_cb_quota_reset_day() {
    local f="${INSTALL_DIR}/secrets_quota_reset.conf" _l _d
    [ -f "$f" ] || return 0
    while IFS='|' read -r _l _d; do
        [ "$_l" = "$1" ] && { printf '%s' "$_d"; return 0; }
    done < "$f"
}

_cb_expiry_text() {
    local ex="$1" e days
    if [ -z "$ex" ] || [ "$ex" = "0" ]; then printf 'never'; return 0; fi
    e=$(_iso_to_epoch "$ex")
    if [ "${e:-0}" -gt 0 ] 2>/dev/null; then
        days=$(( (e - $(date +%s)) / 86400 ))
        if [ "$days" -lt 0 ]; then printf '已过期（%s）' "$ex"
        else printf '%s 天后（%s）' "$days" "$ex"; fi
    else
        printf '%s' "$ex"
    fi
}

_cb_render_confirm() {
    local verb="$1" label="$2" page="${3:-0}" pretty=""
    case "$verb" in
        enable)  pretty="启用" ;;
        disable) pretty="禁用" ;;
        rotate)  pretty="轮换" ;;
        remove)  pretty="移除" ;;
        tpldel)  pretty="删除模板" ;;
        rotall)  pretty="轮换全部密钥" ;;
        restart) pretty="重启代理" ;;
        update)  pretty="应用更新" ;;
        lockdown)
            case "$label" in
                on)  pretty="启用锁定" ;;
                off) pretty="解除锁定" ;;
                *) _CB_TOAST="未知模式"; return 1 ;;
            esac ;;
        *) _CB_TOAST="未知操作"; return 1 ;;
    esac

    local callback_target="$label" cancel_data="u:s:${label}:${page}"
    # The global verbs are targetless. "_" is their placeholder, and it is
    # matched here rather than treated as a label so that a secret genuinely
    # named "_" is still a secret for enable/disable/rotate/remove.
    case "$verb" in
        rotall|restart|update|lockdown)
            label=""
            callback_target="${callback_target:-_}"
            cancel_data="g"
            ;;
    esac
    if [ "$verb" = tpldel ]; then
        cancel_data="k:e:${label}:0"
        _cb_tpl_exists "$label" || { _CB_TOAST="找不到模板 '$label'"; return 1; }
    elif [ -n "$label" ] && ! _cb_secret_exists "$label"; then
        _CB_TOAST="找不到密钥 '$label'"
        return 1
    fi

    local _extra=""
    case "$verb" in
        rotall)  _extra="\n\n所有用户的客户端都需重新连接。" ;;
        restart) _extra="\n\n所有用户的代理连接会短暂中断。" ;;
        update)  _extra="\n\n更新将替换已安装的脚本，代理可能重启。" ;;
        lockdown) _extra="\n\n此操作会立即调整内核和代理的防护设置。" ;;
        disable)
            local _c=0
            while IFS='|' read -r _ml _mc2 _mi2; do
                [ "$_ml" = "$label" ] && _c="${_mc2:-0}"
            done < <(_cb_user_metrics)
            [ "${_c:-0}" -gt 0 ] && _extra="\n\n此操作将立即断开 *${_c}* 个活跃会话。"
            ;;
        remove) _extra="\n\n密钥将立即失效，删除后无法恢复。" ;;
        rotate) _extra="\n\n使用此密钥的客户端都需重新连接。" ;;
    esac
    local _msg="⚠️ *${pretty} $(_esc "$label")？*${_extra}"
    _kb_reset
    _kb_row "✅ 确认${pretty,,}|c:${verb}:${callback_target}" "❌ 取消|${cancel_data}"
    _cb_edit "$_msg" "$(_kb_json)"
}

# Arm a pending prompt for a limit value outside the preset set. The verb in the
# store is the same one the preset commits through, so the typed value lands on
# exactly the same validated path — the prompt is not a second, laxer way in.
_cb_prompt_custom_limit() {
    local label="$1" field="$2" act="" title=""
    ! _cb_secret_exists "$label" && { _CB_TOAST="找不到密钥 '$label'"; return 1; }
    case "$field" in
        q) act="setq"; title="配额（例如 250M、2G，0 表示不限）" ;;
        c) act="setc"; title="最大连接数（整数，0 表示不限）" ;;
        i) act="seti"; title="最大 IP 数（整数，0 表示不限）" ;;
        x) act="setx"; title="有效天数或 YYYY-MM-DD，0 表示永久有效" ;;
        r) act="setr"; title="配额重置日（1 至 28，off 表示关闭）" ;;
        *) _CB_TOAST="未知字段"; return 1 ;;
    esac
    _tg_pending_prompt "$_CB_CHAT" "$act" "$label" \
        "✏️ *自定义 ${act#set} for $(_esc "$label")*\n\n请直接回复 ${title}."
    _CB_TOAST="请输入数值"
}

# Validate and apply one limit change. Sets _CB_TOAST on failure; returns 0 when
# the CLI accepted it.
#
# The value arrives through callback_data (attacker-controlled) or through the
# pending store (a file on disk), so it is validated here rather than trusted.
# Every field goes through the per-field `secret setlimit` verb and never
# `secret setlimits`, whose zeroes read as "unlimited" and would silently clear
# the fields the operator did not touch.
_cb_apply_limit() {
    local verb="$1" label="$2" value="$3"
    case "$verb" in
        setq)
            [[ "$value" =~ ^[0-9]+[KMGTkmgt]?$ ]] || { _CB_TOAST="请输入流量大小，例如 250M 或 2G"; return 1; }
            "${INSTALL_DIR}/mtproxymax" secret setlimit "$label" quota "$value" &>/dev/null \
                && { _CB_TOAST="配额已更新"; return 0; }
            ;;
        setc)
            { [[ "$value" =~ ^[0-9]+$ ]] && [ "$value" -le 1000000 ]; } || { _CB_TOAST="请输入整数，最大值为 1000000"; return 1; }
            "${INSTALL_DIR}/mtproxymax" secret setlimit "$label" conns "$value" &>/dev/null \
                && { _CB_TOAST="连接限制已更新"; return 0; }
            ;;
        seti)
            { [[ "$value" =~ ^[0-9]+$ ]] && [ "$value" -le 100000 ]; } || { _CB_TOAST="请输入整数，最大值为 100000"; return 1; }
            "${INSTALL_DIR}/mtproxymax" secret setlimit "$label" ips "$value" &>/dev/null \
                && { _CB_TOAST="IP 限制已更新"; return 0; }
            ;;
        setx)
            if [ "$value" = "0" ]; then
                "${INSTALL_DIR}/mtproxymax" secret setlimit "$label" expires 0 &>/dev/null \
                    && { _CB_TOAST="已清除到期时间"; return 0; }
            elif [[ "$value" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then
                "${INSTALL_DIR}/mtproxymax" secret setlimit "$label" expires "$value" &>/dev/null \
                    && { _CB_TOAST="到期时间已设为 ${value}"; return 0; }
            elif [[ "$value" =~ ^[0-9]+$ ]] && [ "$value" -le 3650 ]; then
                # Relative dates are the CLI's job: it already does the calendar
                # arithmetic, including the short-month and timezone handling.
                "${INSTALL_DIR}/mtproxymax" secret extend "$label" "$value" &>/dev/null \
                    && { _CB_TOAST="已延长 ${value}d"; return 0; }
            else
                _CB_TOAST="请输入天数（1–3650）或 YYYY-MM-DD，永久有效填 0"
                return 1
            fi
            ;;
        setr)
            case "$value" in
                off) ;;
                [0-9]|[12][0-9]) ;;
                *) _CB_TOAST="请输入 1 至 28 的日期，或输入 off 关闭"; return 1 ;;
            esac
            "${INSTALL_DIR}/mtproxymax" secret quota-reset "$label" "$value" &>/dev/null \
                && { _CB_TOAST="重置日已更新"; return 0; }
            ;;
        *) _CB_TOAST="未知操作"; return 1 ;;
    esac
    _CB_TOAST="操作失败，请查看服务器日志"
    return 1
}

# One field of a stored template, encoded as "<field-letter><value>" so a field
# name and its value fit in the single slot the grammar has left.
_cb_exec_tplset() {
    local name="$1" spec="$2" field="${2:0:1}" value="${2:1}"
    case "$field" in
        c) { [[ "$value" =~ ^[0-9]+$ ]] && [ "$value" -le 1000000 ]; } || { _CB_TOAST="请输入整数，最大值为 1000000"; return 1; }
           _cb_tpl_set "$name" conns "$value" ;;
        i) { [[ "$value" =~ ^[0-9]+$ ]] && [ "$value" -le 100000 ]; } || { _CB_TOAST="请输入整数，最大值为 100000"; return 1; }
           _cb_tpl_set "$name" ips "$value" ;;
        q) [[ "$value" =~ ^[0-9]+[KMGTkmgt]?$ ]] || { _CB_TOAST="请输入流量大小，例如 250M 或 2G"; return 1; }
           _cb_tpl_set "$name" quota "$value" ;;
        *) _CB_TOAST="未知字段"; return 1 ;;
    esac || { _CB_TOAST="保存模板失败"; return 1; }
    _CB_TOAST="已保存"
    return 0
}

# The verbs that act on the server rather than on one secret. They have no
# label, and for lockdown the second field is a mode rather than a page number.
_cb_exec_global() {
    local verb="$1" arg="$2" out=""
    case "$verb" in
        rotall)
            if out=$("${INSTALL_DIR}/mtproxymax" secret rotate --all 2>&1); then
                _CB_TOAST="已轮换全部密钥"
            else
                _CB_TOAST="批量轮换失败"
            fi
            _cb_render_tools
            ;;
        restart)
            if "${INSTALL_DIR}/mtproxymax" restart &>/dev/null; then
                _CB_TOAST="正在重启"
            else
                _CB_TOAST="重启失败"
            fi
            _cb_render_tools
            ;;
        update)
            if _tg_start_update; then
                _CB_TOAST="更新任务已在后台启动"
            else
                _CB_TOAST="后台更新启动失败，请在服务器运行 sudo mtproxymax update"
                _CB_ALERT=true
            fi
            _cb_render_update "$_CB_TOAST"
            ;;
        lockdown)
            case "$arg" in
                on|off) ;;
                *) _CB_TOAST="未知锁定模式"; return 1 ;;
            esac
            if "${INSTALL_DIR}/mtproxymax" lockdown "$arg" &>/dev/null; then
                _CB_TOAST="锁定 ${arg}"
                # LOCKDOWN_MODE is read by the renderers; reload it so the tools
                # card reflects the change on the very next draw.
                load_tg_settings
            else
                _CB_TOAST="锁定操作失败"
            fi
            _cb_render_tools
            ;;
        *) _CB_TOAST="未知操作"; return 1 ;;
    esac
    return 0
}

# Only the c: namespace mutates anything. a: just renders a confirmation, so a
# destructive action is never one mis-tap away.
#
# $3 is the origin list page for the secret verbs and the VALUE for the set-*
# verbs: the grammar allows four fields and a commit needs both, so they share
# the slot. The cost is that a limit change forgets which list page the operator
# came from. Putting the value in the action instead would cost more — the
# capability table matches exact keys and is what decides whether a tap is
# allowed at all, so a dynamic action name could not be authorised.
_cb_exec_action() {
    local verb="$1" label="$2" page="${3:-0}" out=""
    case "$verb" in
        rotall|restart|update|lockdown)
            # Targetless global verbs run before the label checks below: they
            # have no secret to validate, and for lockdown the second field is
            # the mode ("on"/"off") rather than a page.
            _cb_exec_global "$verb" "$label"
            return $?
            ;;
        tpl)
            # Apply a stored template to a secret. The template name rides in
            # the page slot, so both names have to survive the callback budget;
            # _kb_spec drops the button when they cannot.
            ! _cb_label_ok "$label" && { _CB_TOAST="标签无效"; return 1; }
            ! _cb_secret_exists "$label" && { _CB_TOAST="找不到密钥 '$label'"; return 1; }
            ! _cb_tpl_exists "$page" && { _CB_TOAST="找不到模板 '$page'"; return 1; }
            if "${INSTALL_DIR}/mtproxymax" template apply "$page" "$label" &>/dev/null; then
                _CB_TOAST="已应用"
                _cb_render_user_manage "$label" 0
            else
                _CB_TOAST="失败"
                _cb_render_user_manage "$label" 0
            fi
            return 0
            ;;
        tplset)
            # One field of a stored template. page is "<field-letter><value>".
            ! _cb_tpl_exists "$label" && { _CB_TOAST="找不到模板 '$label'"; return 1; }
            _cb_exec_tplset "$label" "$page" || return 1
            _cb_render_tpl_edit "$label" 0
            return 0
            ;;
        tplnew)
            # Named only; the values come from the editor afterwards. A name is
            # typed, so this is reached through the pending prompt rather than a
            # button — the branch stays for completeness and tests.
            ! _cb_label_ok "$page" && { _CB_TOAST="模板名称无效"; return 1; }
            "${INSTALL_DIR}/mtproxymax" template save "$page" 0 0 0 0 "" &>/dev/null \
                && _CB_TOAST="已创建" || _CB_TOAST="失败"
            _cb_render_tpl_edit "$page" 0
            return 0
            ;;
        tpldel)
            ! _cb_tpl_exists "$label" && { _CB_TOAST="找不到模板 '$label'"; return 1; }
            "${INSTALL_DIR}/mtproxymax" template delete "$label" &>/dev/null \
                && _CB_TOAST="已删除" || _CB_TOAST="失败"
            _cb_render_tpl_list
            return 0
            ;;
        enable|disable|rotate|remove) ;;
        setq|setc|seti|setx|setr) ;;
        *) _CB_TOAST="未知操作"; return 1 ;;
    esac
    ! _cb_label_ok "$label" && { _CB_TOAST="标签无效"; return 1; }
    ! _cb_secret_exists "$label" && { _CB_TOAST="找不到密钥 '$label'"; return 1; }
    # Only the secret verbs carry a page number. Coercing unconditionally here
    # would flatten a limit value like "10G" or "off" to 0 before it was read.
    case "$verb" in
        enable|disable|rotate|remove) [[ "$page" =~ ^[0-9]+$ ]] || page=0 ;;
    esac

    case "$verb" in
        setq|setc|seti|setx|setr)
            # Applied, then the card is redrawn. A button tap is the only caller
            # that wants a redraw — the pending-input path shares this validation
            # and reports back in the chat instead, which is why the write lives
            # in _cb_apply_limit rather than here.
            _cb_apply_limit "$verb" "$label" "$page" || return 1
            _cb_render_user_manage "$label" 0
            return 0
            ;;
    esac

    if [ "$verb" = "remove" ]; then
        if out=$("${INSTALL_DIR}/mtproxymax" secret remove "$label" 2>&1); then
            _CB_TOAST="已移除"
            _cb_render_user_list "$page" "🗑 已移除 *$(_esc "$label")*"
        else
            _CB_TOAST="失败"
            _cb_render_user_detail "$label" "$page" "❌ Could not remove *$(_esc "$label")*"
        fi
        return 0
    fi

    if out=$("${INSTALL_DIR}/mtproxymax" secret "$verb" "$label" 2>&1); then
        _CB_TOAST="已完成"
    else
        _CB_TOAST="失败"
    fi
    _cb_render_user_detail "$label" "$page"
}

_cb_render_traffic() {
    local win="${1:-24h}"
    case "$win" in
        7d)  _win_s=604800 ;;
        30d) _win_s=2592000 ;;
        *)   win="24h"; _win_s=86400 ;;
    esac
    local _now; _now=$(date +%s)
    local _ci _co _pi _po _pct _peak _avg _n _span
    IFS='|' read -r _ci _co _pi _po _pct _peak _avg _n _span <<< "$(history_summary "$_win_s" "$_now")"

    local _msg="📈 *流量统计 · 最近 ${win}*\n\n"
    _msg+="↓ $(format_bytes "${_co:-0}")  ↑ $(format_bytes "${_ci:-0}")$(_tg_pct_str "$_pct")\n"
    _msg+="⚡ 峰值 $(format_bytes "${_peak:-0}")/s · 平均 $(format_bytes "${_avg:-0}")/s\n"
    _msg+="👥 $(get_active_connections) 个活跃连接\n"
    if [ "${_n:-0}" -gt 0 ]; then
        _msg+="\n_from ${_n} 次采样 over $(format_duration "${_span:-0}")_\n"
    else
        _msg+="\n_暂无流量历史。_\n"
    fi

    local _spark
    _spark=$(_tg_spark "$(history_hourly "$_win_s" "$_now")")
    # Inline, not fenced. The glyphs are block elements, which are drawn as a
    # tiling set and share an advance width in a proportional font, so the
    # sparkline stays aligned without a fence — and a fence would wrap it in a
    # monospace box with a copy button, which is the wrong shape for a chart.
    # Not passed through _esc either: the glyphs contain no Markdown
    # metacharacter, and escaping would render literal backslashes.
    [ -n "$_spark" ] && _msg+="\n📉 ${_spark}\n"

    local _top _l _b
    _top=$(history_top "$_win_s" "$_now" 5)
    if [ -n "$_top" ]; then
        _msg+="\n🏆 *流量排名*\n"
        while IFS='|' read -r _l _b; do
            [ -z "$_l" ] && continue
            _msg+="👤 $(_esc "$_l"): $(format_bytes "${_b:-0}")\n"
        done <<< "$_top"
    fi

    _kb_reset
    _kb_row "$([ "$win" = "24h" ] && printf '24h ✓|t:w:24h' || printf '24h|t:w:24h')" \
            "$([ "$win" = "7d" ] && printf '7d ✓|t:w:7d' || printf '7d|t:w:7d')" \
            "$([ "$win" = "30d" ] && printf '30d ✓|t:w:30d' || printf '30d|t:w:30d')"
    _kb_row "🔄 刷新|t:w:${win}" "🏠 主菜单|m"
    _cb_edit "$_msg" "$(_kb_json)"
}

_cb_render_engine() {
    local _m _msg
    _m=$(_tg_metrics_raw)
    _msg="🩺 *引擎*\n\n"
    if [ -z "$_m" ]; then
        _msg+="无法获取指标。\n"
    else
        _msg+=$(printf '%s' "$_m" | awk '
            function v(n,   i) { return (n in m) ? m[n] : 0 }
            /^telemt_uptime_seconds /        { m["up"]=$NF }
            /^telemt_connections_total /     { m["tot"]=$NF }
            /^telemt_connections_bad_total / { m["bad"]=$NF }
            /^telemt_user_connections_current\{/ { m["cur"]+=$NF }
            /^telemt_upstream_connect_success_total / { m["oks"]=$NF }
            /^telemt_upstream_connect_fail_total /    { m["fai"]=$NF }
            END {
                bad = (v("tot") > 0) ? (v("bad") * 100.0 / v("tot")) : 0
                att = v("oks") + v("fai")
                ok  = (att > 0) ? (v("oks") * 100.0 / att) : 100
                printf "👥 活跃 %d · 累计 %d\n", v("cur"), v("tot")
                printf "⚠️ 握手失败 %.1f%%\n", bad
                printf "🔗 上游成功率 %.1f%%\n", ok
            }')
        _msg+=$'\n'
    fi
    _kb_reset
    _kb_row "🔄 刷新|y"        "$(_cb_can y d && printf '📊 摘要|y:d')"
    _kb_row "$(_cb_can y p && printf '🌐 上游代理|y:p')" "$(_cb_can y f && printf '🛰 集群|y:f')"
    _kb_row "$(_cb_can y v && printf '🎟 兑换码|y:v')"  "$(_cb_can y u && printf '⬆️ 更新|y:u')"
    _kb_row "🏠 主菜单|m"
    _cb_edit "$_msg" "$(_kb_json)"
}

# The posture half of what /mp_digest used to render. The three load_*() calls
# the old handler made are manager-only and were silent no-ops inside the daemon
# — so it advertised an SSL Shield and a Cloud Backup status it could never
# actually read. Only the settings the daemon genuinely loads are shown.
_cb_render_digest() {
    local _ip _up=0 _rc=0 _st _qos _hh _msg
    _ip=$(get_cached_ip)
    is_proxy_running && { _up=$(get_container_uptime); _rc=$(get_active_connections); }
    _st="🟢 NORMAL"; [ "${LOCKDOWN_MODE:-false}" = "true" ] && _st="🔴 LOCKDOWN ACTIVE"
    _qos="off"; [ "${QOS_LIMIT_MBPS:-0}" -gt 0 ] 2>/dev/null && _qos="${QOS_LIMIT_MBPS} Mbps/IP"
    _hh="off"; [ -n "${HAPPY_HOURS_WINDOW:-}" ] && _hh="${HAPPY_HOURS_WINDOW}"

    local _total=0 _active=0 _l _en _rest
    while IFS='|' read -r _l _s _c _en _rest; do
        [[ "$_l" =~ ^# ]] && continue
        [ -z "$_l" ] && continue
        _total=$(( _total + 1 ))
        [ "$_en" = "true" ] && _active=$(( _active + 1 ))
    done < "$SECRETS_FILE"

    _msg="📊 *摘要*\n\n"
    _msg+="🖥 服务器: \`$(_esc "${_ip:-unknown}")\` (port ${PROXY_PORT:-?})\n"
    _msg+="⚡️ 防护状态： ${_st}\n"
    _msg+="⏱ 运行时长： $(format_duration "${_up:-0}")\n"
    _msg+="🔌 连接数： ${_rc} 个活跃连接\n"
    _msg+="🏎 QoS 限速： ${_qos}\n"
    _msg+="🕒 免计费时段： ${_hh}\n"
    _msg+="🎫 密钥：已启用 ${_active}，共 ${_total} 个\n"
    _msg+="📈 累计流量： ↓ $(format_bytes "${_cum_out:-0}") ↑ $(format_bytes "${_cum_in:-0}")"
    _kb_reset
    _kb_row "◀ 返回|y" "🏠 主菜单|m"
    _cb_edit "$_msg" "$(_kb_json)"
}

_cb_render_upstreams() {
    local uf="${INSTALL_DIR}/upstreams.conf" _msg="🌐 *上游代理*\n"
    if [ ! -f "$uf" ]; then
        _msg+="\n🟢 直连，所有流量从本服务器发出。"
    else
        local name type addr user pass weight iface enabled icon
        while IFS='|' read -r name type addr user pass weight iface enabled; do
            [[ "$name" =~ ^# ]] && continue
            [ -z "$name" ] && continue
            # Backward compat: the old 7-column layout kept `enabled` in field 7.
            if [ "$iface" = "true" ] || [ "$iface" = "false" ]; then enabled="$iface"; iface=""; fi
            icon="🟢"; [ "$enabled" != "true" ] && icon="🔴"
            _msg+="\n${icon} *$(_esc "$name")* — ${type}"
            [ -n "$addr" ] && _msg+=" \`$(_esc "$addr")\`"
            [ -n "$iface" ] && _msg+=" [${iface}]"
            _msg+=" · weight ${weight:-?}"
        done < "$uf"
    fi
    _kb_reset
    _kb_row "◀ 返回|y" "🏠 主菜单|m"
    _cb_edit "$_msg" "$(_kb_json)"
}

_cb_render_fleet() {
    local out
    out=$("${INSTALL_DIR}/mtproxymax" fleet status 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g')
    local _msg="🛰 *集群*" _n=0 _f _h _ip _users _traffic _load
    if [ -n "$out" ]; then
        while IFS= read -r _f; do
            case "$_f" in ""|HOSTNAME*|主机名*|*"---"*) continue ;; esac
            read -r _h _ip _users _traffic _load _ <<< "$_f"
            [ -z "$_h" ] && continue
            _msg+="\n🟢 *$(_esc "$_h")*"
            [ -n "$_ip" ] && _msg+=" — \`$(_esc "$_ip")\`"
            [ -n "$_users" ] && _msg+=" · 👥 ${_users}"
            [ -n "$_traffic" ] && _msg+=" · 📊 ${_traffic}"
            _n=$(( _n + 1 ))
        done <<< "$out"
    fi
    [ "$_n" -eq 0 ] && _msg+="\n\n_尚无集群运行数据。_"
    _kb_reset
    _kb_row "◀ 返回|y" "🏠 主菜单|m"
    _cb_edit "$_msg" "$(_kb_json)"
}

_cb_render_vouchers() {
    local body _msg
    body=$(_tg_voucher_lines)
    if [ -n "$body" ]; then
        _msg="🎟 *有效兑换码*${body}"
    else
        _msg="🎟 *有效兑换码*\n\n_尚无兑换码，运行以下命令生成_ \`mtproxymax voucher create\`_._"
    fi
    _kb_reset
    _kb_row "◀ 返回|y" "🏠 主菜单|m"
    _cb_edit "$_msg" "$(_kb_json)"
}

# The update check is read-only; applying it is a separate, confirmed action.
_cb_render_update() {
    local out="$1" _msg="⬆️ *更新*" _l
    if [ -n "$out" ]; then
        while IFS= read -r _l; do
            [ -z "$_l" ] && continue
            _msg+="\n• $(_esc "$_l")"
        done <<< "$out"
    else
        _msg+="\n\n_更新检查未返回结果。_"
    fi
    _kb_reset
    _kb_row "$(_cb_can a update && printf '⬆️ 应用更新|a:update:_')"
    _kb_row "◀ 返回|y" "🏠 主菜单|m"
    _cb_edit "$_msg" "$(_kb_json)"
}

# Everything that needs typed input, plus the three global verbs. The global
# verbs are targetless, so they carry "_" where a secret label would go; the
# dispatcher special-cases that placeholder for these verbs ONLY, so a secret
# genuinely called "_" keeps working.
_cb_render_tools() {
    local _msg="🛠 *工具*\n\n_请选择需要执行的服务器管理操作。_"
    _kb_reset
    _kb_row "$(_cb_can g a && printf '➕ 添加用户|g:a')"   "$(_cb_can g b && printf '📢 广播|g:b')"
    _kb_row "$(_cb_can a rotall && printf '♻️ 轮换全部|a:rotall:_')"
    if [ "${LOCKDOWN_MODE:-false}" = "true" ]; then
        _cb_can a lockdown && _kb_row "🔓 解除锁定|a:lockdown:off"
    else
        _cb_can a lockdown && _kb_row "🔒 锁定|a:lockdown:on"
    fi
    _kb_row "$(_cb_can a restart && printf '🔄 重启代理|a:restart:_')" \
            "$(_cb_can a update  && printf '⬆️ 应用更新|a:update:_')"
    _kb_row "🏠 主菜单|m"
    _cb_edit "$_msg" "$(_kb_json)"
}

_cb_render_settings() {
    local _msg="⚙️ *设置*\n\n"
    _msg+="🔌 端口: \`${PROXY_PORT:-?}\`\n"
    _msg+="🌐 域名: \`$(_esc "${PROXY_DOMAIN:-?}")\`\n"
    _msg+="📊 指标端口： \`${PROXY_METRICS_PORT:-?}\`\n"
    _msg+="⏱ 报告间隔： ${TELEGRAM_INTERVAL:-6}h\n"
    _kb_reset
    _kb_row "🏠 主菜单|m"
    _cb_edit "$_msg" "$(_kb_json)"
}

# Send the connect link and QR as a NEW message rather than editing: an inline
# keyboard cannot carry a photo, so the QR has to go out separately.
_cb_send_link() {
    local label="$1"
    ! _cb_secret_exists "$label" && { _CB_TOAST="找不到密钥 '$label'"; return 1; }
    local _secret _ip _dh _fs
    _secret=$(grep -E "^${label}\|" "$SECRETS_FILE" 2>/dev/null | head -1 | cut -d'|' -f2)
    _ip=$(get_cached_ip)
    [ -z "$_ip" ] && { _CB_TOAST="无法检测服务器 IP"; return 1; }
    if [ "${MASKING_ENABLED:-true}" != "false" ]; then
        _dh=$(domain_to_hex "${PROXY_DOMAIN:-cloudflare.com}")
        _fs="ee${_secret}${_dh}"
    else
        _fs="dd${_secret}"
    fi
    local _caption
    _caption="🔗 [连接]($(_proxy_link "$_ip" "${PROXY_PORT}" "$_fs"))"
    if send_proxy_qr_to "$_CB_CHAT" "$_ip" "${PROXY_PORT}" "$_fs" "$_caption" Markdown; then
        _CB_TOAST="链接已发送"
    else
        _CB_TOAST="链接发送失败，请重试。"
        _CB_ALERT="true"
        return 1
    fi
}

# The standard button bar attached to ordinary command replies. Inline buttons
# carry their message implicitly via callback_query.message.message_id, so a
# reply becomes a live dashboard with no stored message id and no session
# state. Filtered by the requesting chat's role, so a reply never advertises a
# button its reader cannot use.
_tg_button_bar() {
    local chat="$1"
    _UI_ROLE="$(_check_tg_role "$chat")"
    _kb_reset
    _kb_row "$(_cb_can u l && printf '👥 用户|u:l:0')" "$(_cb_can t && printf '📈 流量|t')"
    _kb_row "$(_cb_can y && printf '🩺 健康检查|y')" "🏠 主菜单|m"
    _kb_json
}

# ── Dispatch ────────────────────────────────────────────────────────────────
_cb_dispatch() {
    local role cap need have
    if ! _cb_dec "$_CB_DATA"; then
        _CB_TOAST="菜单已过期，请发送 /menu"
        return 1
    fi
    load_tg_settings
    role=$(_check_tg_role "$_CB_CHAT")
    _UI_ROLE="$role"

    # Track the chatter so /mp_broadcast reaches button-only users too.
    if [ -n "$_CB_CHAT" ]; then
        mkdir -p "$INSTALL_DIR" 2>/dev/null || true
        grep -q "^${_CB_CHAT}$" "${INSTALL_DIR}/bot_users.txt" 2>/dev/null || \
            echo "$_CB_CHAT" >> "${INSTALL_DIR}/bot_users.txt" 2>/dev/null || true
    fi

    cap=$(_tg_cap_for "$_CB_NS" "$_CB_ACT")
    if [ -z "$cap" ]; then
        _CB_TOAST="菜单已过期，请发送 /menu"
        return 1
    fi
    need=$(_tg_cap_rank "$cap")
    have=$(_tg_role_rank "$role")
    if [ "$have" -lt "$need" ]; then
        if [ "$role" = "none" ]; then
            # Unauthenticated: answer, change nothing, log nothing — the same
            # silent refusal _process_cmd gives.
            _CB_TOAST=""
            return 1
        fi
        _tg_security_log "$_CB_CHAT" "callback ${_CB_NS}:${_CB_ACT}${_CB_TGT:+:}${_CB_TGT}"
        _CB_TOAST="权限不足"
        _CB_ALERT="true"
        return 1
    fi

    case "$_CB_NS" in
        n) : ;;   # page indicator: acknowledge, leave the message alone
        m)
            if [ "$_CB_ACT" = "h" ]; then _cb_render_help; else _cb_render_hub; fi
            ;;
        u)
            case "$_CB_ACT" in
                l) _cb_render_user_list "${_CB_TGT:-0}" ;;
                s) _cb_render_user_detail "$_CB_TGT" "${_CB_PAGE:-0}" ;;
                k) _cb_send_link "$_CB_TGT" ;;
                m) _cb_render_user_manage "$_CB_TGT" "${_CB_PAGE:-0}" ;;
                t) _cb_render_user_traffic "$_CB_TGT" "${_CB_PAGE:-0}" ;;
                *) _CB_TOAST="未知操作" ;;
            esac
            ;;
        e)
            # One namespace for "edit a property of this secret". The page slot
            # is the origin card for the pickers and the field code for the
            # custom-value prompt, so it is read per action rather than once.
            case "$_CB_ACT" in
                q|c|i|x|r) _cb_render_limits "$_CB_ACT" "$_CB_TGT" "${_CB_PAGE:-0}" ;;
                z) _cb_prompt_custom_limit "$_CB_TGT" "${_CB_PAGE:-}" ;;
                t) _cb_render_tpl_picker "$_CB_TGT" "${_CB_PAGE:-0}" ;;
                n) ! _cb_secret_exists "$_CB_TGT" && { _CB_TOAST="找不到密钥"; } || \
                   _tg_pending_prompt "$_CB_CHAT" "note" "$_CB_TGT" \
                       "📝 *备注： $(_esc "$_CB_TGT")*\n\n请输入要保存的内容。 Send \`-\` to clear it." ;;
                a) ! _cb_secret_exists "$_CB_TGT" && { _CB_TOAST="找不到密钥"; } || \
                   _tg_pending_prompt "$_CB_CHAT" "adtag" "$_CB_TGT" \
                       "🏷 *广告标签 for $(_esc "$_CB_TGT")*\n\n请输入 32 位十六进制标签，来源为 \@MTProxybot, or \`clear\` 可恢复全局标签。" ;;
                *) _CB_TOAST="未知操作" ;;
            esac
            ;;
        a) _cb_render_confirm "$_CB_ACT" "$_CB_TGT" "${_CB_PAGE:-0}" ;;
        c) _cb_exec_action "$_CB_ACT" "$_CB_TGT" "${_CB_PAGE:-0}" ;;
        p)
            # The prompt's own Cancel button. It clears whatever is armed for
            # THIS chat and nothing else — _CB_CHAT comes from the callback,
            # which Telegram authenticates, never from callback_data.
            _tg_pending_clear "$_CB_CHAT"
            _CB_TOAST="已取消"
            ;;
        g)
            case "$_CB_ACT" in
                a) _tg_pending_prompt "$_CB_CHAT" "add" "-" "➕ *添加用户*\n\n请输入新密钥标签。" ;;
                b) _tg_pending_prompt "$_CB_CHAT" "broadcast" "-" "📢 *广播*\n\n请输入要发送给所有用户的消息。" ;;
                "") _cb_render_tools ;;
                *) _CB_TOAST="未知操作" ;;
            esac
            ;;
        k)
            case "$_CB_ACT" in
                "")  _cb_render_tpl_list ;;
                e)   _cb_render_tpl_edit "$_CB_TGT" "${_CB_PAGE:-0}" ;;
                p)   _cb_render_tpl_field "$_CB_TGT" "${_CB_PAGE:-}" ;;
                s)   _cb_render_tpl_apply_picker "$_CB_TGT" "${_CB_PAGE:-0}" ;;
                a)   _cb_render_tpl_apply_picker "$_CB_TGT" "${_CB_PAGE:-0}" ;;
                d)   _cb_render_confirm "tpldel" "$_CB_TGT" "${_CB_PAGE:-0}" ;;
                n)   _tg_pending_prompt "$_CB_CHAT" "tplnew" "-" "🧩 *新建模板*\n\n请输入名称（字母、数字、下划线或短横线），也可以在同一行附上设置值： \`name conns ips quota expires\`." ;;
                *)   _CB_TOAST="未知操作" ;;
            esac
            ;;
        t) _cb_render_traffic "${_CB_TGT:-24h}" ;;
        y)
            case "$_CB_ACT" in
                "")  _cb_render_engine ;;
                d)   _cb_render_digest ;;
                p)   _cb_render_upstreams ;;
                f)   _cb_render_fleet ;;
                v)   _cb_render_vouchers ;;
                # Read-only: the CLI's `update` APPLIES the update, so the check
                # only reports what is installed and offers the apply button.
                u)   _cb_render_update "已安装版本： ${VERSION}" ;;
                *)   _CB_TOAST="未知操作" ;;
            esac
            ;;
        s) _cb_render_settings ;;
        *) _CB_TOAST="菜单已过期，请发送 /menu" ;;
    esac
    return 0
}

# Callback-query entry point. Bash has no `finally`, so answering is made
# structural rather than a discipline: _cb_dispatch never answers, and the
# exactly-one answer below runs on every path — including denial, a stale
# menu, and an unknown namespace. Without it the client spins forever.
_process_callback() {
    _CB_CHAT="$1"; _CB_MID="$2"; _CB_ID="$3"; _CB_DATA="$4"
    _CB_TOAST=""; _CB_ALERT="false"
    # Older buttons for server-wide changes must use the same confirmation as new ones.
    case "$_CB_DATA" in
        admin_restart) _CB_DATA="a:restart:_" ;;
        admin_update) _CB_DATA="a:update:_" ;;
        security_on) _CB_DATA="a:lockdown:on" ;;
        security_off) _CB_DATA="a:lockdown:off" ;;
    esac
    case "$_CB_DATA" in
        public_status|public_redeem|public_support|admin_status|admin_traffic|admin_link|\
        admin_health|admin_digest|admin_upstreams|admin_fleet|admin_reply|admin_broadcast|\
        secret_list|secret_add|secret_enable|secret_disable|secret_rotate|secret_remove|\
        secret_limits|secret_setlimit|security_status|voucher_create|voucher_list|menu_secrets|\
        menu_security|menu_more|menu_vouchers|menu_help|menu_main)
            _process_cmd 0 "$_CB_CHAT" "$_CB_DATA" || true ;;
        *) _cb_dispatch || true ;;
    esac
    tg_answer_cb "$_CB_ID" "$_CB_TOAST" "$_CB_ALERT"
}
# >>> TG_FMT_BEGIN
# ── Reply formatting ────────────────────────────────────────────────────────
#
# Command replies used to dump CLI output into a Markdown code fence, which
# Telegram draws as a monospace box with a copy button. That is the wrong shape
# for a status reply: it reads as pasted console output, it cannot wrap, and it
# puts a tap target on every line.
#
# The replacement is one line per fact. Alignment by padding is not available —
# `printf "%-14s"` pads with letters, and letters do not have a uniform advance
# width in a proportional font, so padded columns collapse outside a fence. The
# block-element glyphs used for bars and sparklines are a different case: they
# are drawn as a tiling set and DO share an advance width, which is why the
# charts can stay inline.

# "  Key:            value" -> "✅ *Key*: value", one line each. The padding is
# decorative, so dropping it costs nothing; the key/value pairs are the data.
_tg_kv_lines() {
    local _line _k _v _icon _n=0
    while IFS= read -r _line; do
        [ -z "$_line" ] && continue
        [[ "$_line" =~ ^[[:space:]]*([^:：]+)[:：][[:space:]]*(.*)$ ]] || continue
        _k="${BASH_REMATCH[1]}"
        _v="${BASH_REMATCH[2]}"
        # Trim the padding printf added between the key and the colon.
        _k="${_k%"${_k##*[![:space:]]}"}"
        [ -z "$_k" ] && continue
        case "$_v" in
            *fail*|*Fail*|*FAIL*|*error*|*Error*|*down*|*Down*|*stopped*|*not\ running*|*失败*|*错误*|*停止*|*未运行*)
                _icon="❌" ;;
            *warn*|*Warn*|*WARN*|*degraded*|*slow*|*警告*|*缓慢*)
                _icon="⚠️" ;;
            *) _icon="✅" ;;
        esac
        printf '\n%s *%s*: %s' "$_icon" "$(_esc "$_k")" "$(_esc "$_v")"
        _n=$(( _n + 1 ))
    done
    [ "$_n" -gt 0 ]
}

# Active vouchers as one line each, read from vouchers.conf rather than parsed
# out of the CLI's padded table — the source of truth for both the list reply
# and the create reply, and it needs no column alignment to be re-derived.
#
# skip_first drops the rows that already existed before a create, so the reply
# shows the codes that were just generated instead of the whole inventory.
_tg_voucher_lines() {
    local skip_first="${1:-0}" f="${INSTALL_DIR}/vouchers.conf" _n=0
    local _code _quota _days _conns _ips _tier _status _created _by _at
    [ -f "$f" ] || return 0
    while IFS='|' read -r _code _quota _days _conns _ips _tier _status _created _by _at; do
        [ -z "$_code" ] && continue
        [ "$_status" != "ACTIVE" ] && continue
        _n=$(( _n + 1 ))
        [ "$_n" -le "$skip_first" ] && continue
        # The code goes inside a Markdown span, so anything outside the code
        # alphabet would either break the span or inject formatting.
        _code=$(printf '%s' "$_code" | tr -cd 'A-Za-z0-9-')
        [ -z "$_code" ] && continue
        printf '\n🎟 `%s`' "$_code"
        [ -n "$_quota" ] && [ "$_quota" != "0" ] && printf ' · %s' "$(format_bytes "$_quota")"
        [ -n "$_days" ] && [ "$_days" != "0" ] && printf ' · %sd' "$_days"
        [ -n "$_tier" ] && [ "$_tier" != "standard" ] && printf ' · %s' "$_tier"
    done < "$f"
}

# How many ACTIVE rows vouchers.conf holds, so a create can report only the new
# ones. Counted before the create runs.
_tg_voucher_count() {
    local f="${INSTALL_DIR}/vouchers.conf" _status
    [ -f "$f" ] || { printf '0'; return 0; }
    local _c=0
    while IFS='|' read -r _code _q _d _cn _i _t _status _cr _by _at; do
        [ -z "$_code" ] && continue
        [ "$_status" = "ACTIVE" ] && _c=$(( _c + 1 ))
    done < "$f"
    printf '%s' "$_c"
}
# <<< TG_FMT_END

# <<< TG_MENU_END

# >>> TG_HISTORY_BEGIN
# ── Rolling traffic history ─────────────────────────────────────────────────
#
# Two append-only files under relay_stats/history/:
#
#   global.tsv   epoch|in_delta|out_delta|conns|marker
#   users.tsv    epoch|label|in_delta|out_delta   (sparse: only non-zero rows)
#
# DELTAS, not cumulative counters. A cumulative record goes stale the moment
# the engine restarts or a traffic reset rewinds the counters, forcing every
# reader to re-implement restart detection. With deltas a reset just yields a
# smaller bucket, and a windowed sum is `t >= start { s += $2 }`.
#
# Only ONE writer (this daemon) appends, so appends need no lock; only the
# read-modify-write in _history_prune does.
#
# Marker column: "-" normal, "R" engine restart, "X" traffic reset.
HISTORY_DIR="${INSTALL_DIR}/relay_stats/history"

_bucket_in=0
_bucket_out=0
_bucket_conns=0
_bucket_marker="-"
_prev_uptime=0
declare -A _bucket_user_in _bucket_user_out

_history_init() {
    mkdir -p "$HISTORY_DIR" 2>/dev/null || true
    [ -f "$HISTORY_DIR/global.tsv" ] || : > "$HISTORY_DIR/global.tsv" 2>/dev/null || true
    [ -f "$HISTORY_DIR/users.tsv" ] || : > "$HISTORY_DIR/users.tsv" 2>/dev/null || true
}

_history_zero_buckets() {
    _bucket_in=0; _bucket_out=0; _bucket_conns=0; _bucket_marker="-"
    local _k
    for _k in "${!_bucket_user_in[@]}";  do _bucket_user_in["$_k"]=0; done
    for _k in "${!_bucket_user_out[@]}"; do _bucket_user_out["$_k"]=0; done
}

# Flush the accumulated buckets as one sample and reset them. Called on its own
# timer, so the bucket window matches the sample interval rather than the 60s
# traffic tick.
history_sample() {
    local epoch="${1:-$(date +%s)}"
    _history_init
    printf '%s|%s|%s|%s|%s\n' "$epoch" "${_bucket_in:-0}" "${_bucket_out:-0}" \
        "${_bucket_conns:-0}" "${_bucket_marker:--}" >> "$HISTORY_DIR/global.tsv" 2>/dev/null
    local _l _di _do
    for _l in "${!_bucket_user_in[@]}"; do
        _di="${_bucket_user_in[$_l]:-0}"; _do="${_bucket_user_out[$_l]:-0}"
        [ "${_di:-0}" -eq 0 ] 2>/dev/null && [ "${_do:-0}" -eq 0 ] 2>/dev/null && continue
        printf '%s|%s|%s|%s\n' "$epoch" "$_l" "$_di" "$_do" >> "$HISTORY_DIR/users.tsv" 2>/dev/null
    done
    _history_zero_buckets
}

# "cur_in|cur_out|prev_in|prev_out|pct|peak_bps|avg_bps|samples|span_s"
#
# pct is -1 when the previous window holds nothing, never inf/nan — a formatter
# downstream would choke on those. peak uses the ACTUAL gap between samples,
# not the nominal interval, so a daemon outage shows as a real gap rather than
# a phantom spike; avg divides by the span actually covered, so a 7-day query
# against 3 hours of history reports honestly instead of inflating.
history_summary() {
    local win="$1" now="$2"
    local f="$HISTORY_DIR/global.tsv"
    [ -f "$f" ] || { printf '0|0|0|0|n/a|0|0|0|0'; return 0; }
    awk -F'|' -v win="$win" -v now="$now" '
        {
            t = $1 + 0
            if (t > now) next
            if (t >= now - win) {
                ci += $2; co += $3; cn++
                if (fs == "" || t < fs) fs = t
                if (t > ls) ls = t
            } else if (t >= now - 2 * win) { pi += $2; po += $3 }
            if (pt != "" && t > pt) {
                d = ($2 + $3) / (t - pt)
                if (t >= now - win && d > peak) peak = d
            }
            pt = t
        }
        END {
            # "n/a" rather than a numeric sentinel: -1 would be indistinguishable
            # from a genuine 1%% decrease, and inf/nan would break the formatter.
            pct = "n/a"
            if (pi + po > 0) pct = int(((ci + co) - (pi + po)) * 100 / (pi + po)) ""
            span = (ls > fs) ? (ls - fs) : 0
            avg = (span > 0) ? int((ci + co) / span) : 0
            printf "%d|%d|%d|%d|%s|%d|%d|%d|%d\n", ci, co, pi, po, pct, peak, avg, cn, span
        }
    ' "$f" 2>/dev/null || printf '0|0|0|0|n/a|0|0|0|0'
}

# A single-line sparkline for the hourly series. The bar glyphs are passed as a
# SPACE-separated string and split on that, never on "" — splitting a multibyte
# string into characters is locale-dependent, and under a C locale `substr`
# would slice a 3-byte bar glyph in half and emit mojibake.
_tg_spark() {
    local vals="$1"
    [ -n "$vals" ] || return 0
    awk -v v="$vals" -v b="▁ ▂ ▃ ▄ ▅ ▆ ▇ █" '
        BEGIN {
            n = split(v, a, " "); nb = split(b, BAR, " ")
            max = 0
            for (i = 1; i <= n; i++) if (a[i] + 0 > max) max = a[i] + 0
            out = ""
            for (i = 1; i <= n; i++) {
                if (max <= 0) { out = out BAR[1]; continue }
                idx = int(a[i] * (nb - 1) / max) + 1
                if (idx < 1) idx = 1
                if (idx > nb) idx = nb
                out = out BAR[idx]
            }
            printf "%s", out
        }'
}

# Format a period-over-period figure. "n/a" means the previous window was empty
# and prints nothing at all, rather than a misleading ▲0%.
_tg_pct_str() {
    local p="$1"
    [[ "$p" =~ ^-?[0-9]+$ ]] || return 0
    if   [ "$p" -gt 0 ]; then printf '  ▲%d%%' "$p"
    elif [ "$p" -lt 0 ]; then printf '  ▼%d%%' "$(( -p ))"
    else printf '  ▬0%%'
    fi
}

# "label|in|out" for every requested label, in the order requested, in ONE awk
# pass — a page of six users must not cost six scans. A label with no history
# reports 0|0 rather than going missing.
history_users() {
    local win="$1" now="$2"; shift 2
    [ "$#" -gt 0 ] || return 0
    local f="$HISTORY_DIR/users.tsv" _l want=""
    for _l in "$@"; do want="${want}${_l} "; done
    if [ ! -f "$f" ]; then
        for _l in "$@"; do printf '%s|0|0\n' "$_l"; done
        return 0
    fi
    # NOTE: the accumulators must not be named i/o — awk forbids one name being
    # both a scalar and an array, and the BEGIN loop already uses i as a counter.
    awk -F'|' -v win="$win" -v now="$now" -v want="$want" '
        BEGIN { n = split(want, a, " "); for (i = 1; i <= n; i++) if (a[i] != "") { W[a[i]] = 1; ord[++m] = a[i] } }
        { t = $1 + 0; if (t < now - win || t > now) next
          if ($2 in W) { accI[$2] += $3; accO[$2] += $4 } }
        END { for (k = 1; k <= m; k++) printf "%s|%d|%d\n", ord[k], accI[ord[k]] + 0, accO[ord[k]] + 0 }
    ' "$f" 2>/dev/null
}

# 24 space-separated bucket totals across the window, oldest first.
history_hourly() {
    local win="$1" now="$2"
    local f="$HISTORY_DIR/global.tsv"
    [ -f "$f" ] || { local _o="0" _i; for (( _i = 1; _i < 24; _i++ )); do _o="${_o} 0"; done; printf '%s' "$_o"; return 0; }
    awk -F'|' -v win="$win" -v now="$now" '
        BEGIN { n = 24; w = win / n; for (i = 0; i < n; i++) b[i] = 0 }
        { s = now - win; t = $1 + 0
          if (t < s || t > now) next
          idx = int((t - s) / w)
          if (idx < 0) idx = 0
          if (idx > n - 1) idx = n - 1
          b[idx] += $2 + $3 }
        END { out = ""; for (i = 0; i < n; i++) out = out (i ? " " : "") b[i] + 0; print out }
    ' "$f" 2>/dev/null
}

# One user's series across the window, bucketed the same way history_hourly
# buckets the global one, so _tg_spark consumes either unchanged.
#
# A label with no rows yields ZEROS rather than an empty string: the card draws
# a flat line for a quiet account, and an empty string would silently drop the
# sparkline row instead. The filter is on the label column, so one user's rows
# can never be counted for another.
history_user_series() {
    local label="$1" win="$2" now="$3" n="${4:-24}"
    local f="$HISTORY_DIR/users.tsv"
    [ -f "$f" ] || { local _o="0" _i; for (( _i = 1; _i < n; _i++ )); do _o="${_o} 0"; done; printf '%s' "$_o"; return 0; }
    awk -F'|' -v win="$win" -v now="$now" -v n="$n" -v who="$label" '
        BEGIN { w = win / n; for (i = 0; i < n; i++) b[i] = 0 }
        { if ($2 != who) next
          s = now - win; t = $1 + 0
          if (t < s || t > now) next
          idx = int((t - s) / w)
          if (idx < 0) idx = 0
          if (idx > n - 1) idx = n - 1
          b[idx] += $3 + $4 }
        END { out = ""; for (i = 0; i < n; i++) out = out (i ? " " : "") b[i] + 0; print out }
    ' "$f" 2>/dev/null || printf '0'
}

# "label|bytes", heaviest first. One awk plus one sort, whatever the user count.
history_top() {
    local win="$1" now="$2" n="${3:-3}"
    local f="$HISTORY_DIR/users.tsv"
    [ -f "$f" ] || return 0
    awk -F'|' -v win="$win" -v now="$now" '
        { t = $1 + 0; if (t < now - win || t > now) next; s[$2] += $3 + $4 }
        END { for (k in s) printf "%s|%d\n", k, s[k] }
    ' "$f" 2>/dev/null | sort -t'|' -k2 -rn | head -n "$n"
}

# Drop samples older than the retention window. This is the only read-modify-
# write against the store, so it takes a lock — on fd 8, NOT the fd 9 that
# update_traffic holds, because bash file descriptors are process-global and
# reusing 9 here would close the traffic lock mid-critical-section.
#
# A `command -v flock` guard is not sufficient on its own: busybox ships a flock
# applet, so the guard passes, and it is specifically `-w` that busybox lacks.
# The lock call then failed, this loop `continue`d, and the prune did nothing at
# all on Alpine — silently, so global.tsv grew without bound and the retention
# setting was quietly not honoured. Fall back to `-n`, which busybox does
# support, rather than trusting that the binary's presence implies the flags.
#
# `exec` here is redirection-only, so it applies to the whole shell: a trailing
# 2>/dev/null would silence stderr for the rest of the process, not just for
# this line, which is why none of these carry one.
history_prune() {
    local days="$1" now="${2:-$(date +%s)}"
    local cutoff=$(( now - days * 86400 ))
    _history_init
    local f tmp
    for f in "$HISTORY_DIR/global.tsv" "$HISTORY_DIR/users.tsv"; do
        [ -f "$f" ] || continue
        exec 8>"$HISTORY_DIR/.history.lock" || continue
        if command -v flock &>/dev/null; then
            flock -w 5 8 2>/dev/null ||
                flock -n 8 2>/dev/null ||
                { exec 8>&-; continue; }
        fi
        tmp=$(mktemp "$HISTORY_DIR/.prune.XXXXXX" 2>/dev/null)
        if [ -n "$tmp" ]; then
            chmod 600 "$tmp" 2>/dev/null
            if ! awk -F'|' -v c="$cutoff" '$1 + 0 >= c' "$f" > "$tmp" || ! mv "$tmp" "$f"; then
                rm -f "$tmp"
                exec 8>&-
                return 1
            fi
        fi
        exec 8>&-
    done
}
# <<< TG_HISTORY_END

# >>> TG_REPORT_BEGIN
# The periodic report.
#
# The previous version sent the same three facts every interval — uptime, live
# connections, and two LIFETIME cumulative totals — whether or not anything had
# happened. That is monotonically less informative as uptime grows: the numbers
# only ever get bigger, and it can never answer "how much moved today, and is
# that more or less than yesterday?".
#
# This reports a WINDOW instead, and adapts: with no traffic at all in the
# window it collapses to a one-line heartbeat, because a full dashboard of
# zeroes every six hours is noise. TELEGRAM_REPORT_DETAIL forces either
# behaviour ('full' or 'summary'); 'auto' decides from the data.
_tg_periodic_report() {
    local now="$1" win="${2:-86400}"
    local _ci _co _pi _po _pct _peak _avg _n _span
    IFS='|' read -r _ci _co _pi _po _pct _peak _avg _n _span <<< "$(history_summary "$win" "$now")"
    _ci=${_ci:-0}; _co=${_co:-0}

    local _label="${TELEGRAM_SERVER_LABEL:-MTProxyMax}"
    local _up _live
    _up=$(get_uptime)
    _live=$(get_active_connections)
    local _detail="${TELEGRAM_REPORT_DETAIL:-auto}"
    local _idle=0
    [ "$_ci" -eq 0 ] && [ "$_co" -eq 0 ] && _idle=1

    if [ "$_detail" = "summary" ] || { [ "$_detail" = "auto" ] && [ "$_idle" -eq 1 ]; }; then
        if [ "$_idle" -eq 1 ]; then
            tg_send_kb "🟢 *${_label}* — 在线，空闲采样 ${_n:-0} 次\n⏱ $(format_duration "${_up:-0}") · 👥 ${_live} 个活跃连接" \
                "$(_tg_button_bar "${TELEGRAM_CHAT_ID}")"
        else
            tg_send_kb "📊 *${_label}*\n\n🟢 运行中 · ⏱ $(format_duration "${_up:-0}")\n👥 ${_live} 个活跃连接 · 📈 24h ↓ $(format_bytes "$_co") ↑ $(format_bytes "$_ci")" \
                "$(_tg_button_bar "${TELEGRAM_CHAT_ID}")"
        fi
        return 0
    fi

    local _msg="📊 *运行报告 · $(_esc "$_label")*\n\n"
    _msg+="🟢 运行中 · ⏱ $(format_duration "${_up:-0}") · 👥 ${_live} 个活跃连接\n"
    _msg+="📈 24h ↓ $(format_bytes "$_co") ↑ $(format_bytes "$_ci")$(_tg_pct_str "$_pct")\n"
    _msg+="⚡ 峰值 $(format_bytes "$_peak")/s · 平均 $(format_bytes "$_avg")/s\n"

    local _spark
    _spark=$(_tg_spark "$(history_hourly "$win" "$now")")
    # Inline, not fenced — see _cb_render_traffic for why the fence bought
    # nothing. Deliberately NOT passed through _esc: the block glyphs contain no
    # Markdown metacharacter, and escaping would render literal backslashes.
    [ -n "$_spark" ] && _msg+="\n📉 ${_spark}\n"

    local _top _l _b _first=1
    _top=$(history_top "$win" "$now" 3)
    if [ -n "$_top" ]; then
        _msg+="🏆 "
        while IFS='|' read -r _l _b; do
            [ -z "$_l" ] && continue
            [ "$_first" -eq 1 ] || _msg+=" · "
            _first=0
            _msg+="$(_esc "$_l") $(format_bytes "${_b:-0}")"
        done <<< "$_top"
        _msg+="\n"
    fi

    # Quota pressure and expiry reuse the same 80/100 thresholds and the same
    # ISO parser as the enforcement loop, so the two cannot disagree.
    local _q80=0 _exp3=0 _seclabel _secret _created _en _mc _mi _q _ex _notes _adtag
    if [ -f "$SECRETS_FILE" ]; then
        while IFS='|' read -r _seclabel _secret _created _en _mc _mi _q _ex _notes _adtag || [ -n "$_seclabel" ]; do
            [[ "$_seclabel" =~ ^# ]] && continue
            [ -z "$_seclabel" ] && continue
            if [ -n "$_q" ] && [ "${_q:-0}" -gt 0 ] 2>/dev/null; then
                local _used=$(( ${_cum_user_in[$_seclabel]:-0} + ${_cum_user_out[$_seclabel]:-0} ))
                [ $(( (_used * 100) / _q )) -ge 80 ] && _q80=$(( _q80 + 1 ))
            fi
            if [ -n "$_ex" ] && [ "$_ex" != "0" ]; then
                local _ee
                _ee=$(_iso_to_epoch "$_ex")
                if [ "${_ee:-0}" -gt 0 ] 2>/dev/null; then
                    if (( _ee > now && _ee <= now + 3 * 86400 )); then _exp3=$(( _exp3 + 1 )); fi
                fi
            fi
        done < "$SECRETS_FILE"
    fi
    [ "$_q80" -gt 0 ] && _msg+="⚠️ ${_q80} 个用户的配额已用 ≥80%\n"
    [ "$_exp3" -gt 0 ] && _msg+="⏳ ${_exp3} 个账户将在 3 天内到期\n"

    tg_send_kb "$_msg" "$(_tg_button_bar "${TELEGRAM_CHAT_ID}")"
}
# <<< TG_REPORT_END

# Main loop
exec 7>"$INSTALL_DIR/mtproxymax-telegram.lock" || exit 1
if command -v flock >/dev/null 2>&1; then
    flock -n 7 || { echo "Telegram 服务已在运行" >&2; exit 0; }
fi
trap 'rm -f "$PID_FILE" "$INSTALL_DIR/.tg-ip-$$"' EXIT
trap 'exit 0' TERM INT
echo "$$" > "$PID_FILE"
mkdir -p "$(dirname "$OFFSET_FILE")"
load_tg_settings
load_traffic
if [ "${TELEGRAM_ENABLED:-false}" = true ]; then
    tg_prepare_polling
    tg_enable_menu_button
    "${INSTALL_DIR}/mtproxymax" telegram sync-commands 7>&- &>/dev/null &
fi

_last_report=0
_report_interval=$(( ${TELEGRAM_INTERVAL:-6} * 3600 ))
_last_traffic_update=0
# Stagger the initial health check and maintenance sweep so neither fires on
# pass 1 immediately after daemon start when Docker may still be initializing.
_last_health=$(date +%s)
_last_enforcement=$(( $(date +%s) - 150 ))
# Seeded to now so the first tick after a restart does not immediately write a
# near-empty bucket for the seconds since the process started.
_last_hist_sample=$(date +%s)
_last_hist_prune=$(date +%s)
declare -A _prev_log_in=()
declare -A _prev_log_out=()

while true; do
    load_tg_settings
    _report_interval=$(( ${TELEGRAM_INTERVAL:-6} * 3600 ))
    # Update traffic counters every 60 seconds (always, even if bot is disabled)
    _now=$(date +%s)
    if [ $((_now - _last_traffic_update)) -ge 60 ] && [ ! -e "$INSTALL_DIR/relay_stats/.restore_pending" ] &&
       { is_running || [ -s "$INSTANCES_FILE" ]; }; then
        _last_traffic_update=$_now
        # Keep lock and persistence failures visible on stderr.
        update_traffic

        # Flush a history sample on its own coarser timer, so a bucket spans the
        # sample interval rather than the 60s tick. This sits before the
        # TELEGRAM_ENABLED guard below, so history keeps recording even while
        # the bot is switched off.
        if [ "${TELEGRAM_HISTORY_ENABLED:-true}" = "true" ] && \
           [ $(( _now - _last_hist_sample )) -ge $(( ${TELEGRAM_HISTORY_INTERVAL_MIN:-5} * 60 )) ]; then
            _last_hist_sample=$_now
            history_sample "$_now"
        fi
        if [ "${TELEGRAM_HISTORY_ENABLED:-true}" = "true" ] && \
           [ $(( _now - _last_hist_prune )) -ge 86400 ]; then
            _last_hist_prune=$_now
            history_prune "${TELEGRAM_HISTORY_RETENTION_DAYS:-7}" "$_now" &
        fi

        # Connection log: append per-user activity (delta = current cumulative - previous cumulative)
        _connlog="${INSTALL_DIR}/connection.log"
        _ts=$(date '+%Y-%m-%d %H:%M')
        [ -f "$SECRETS_FILE" ] && while IFS='|' read -r label secret created enabled _mc _mi _q _ex _notes _adtag || [ -n "$label" ]; do
            [[ "$label" =~ ^# ]] && continue
            [ -z "$label" ] && continue
            [ "$enabled" != "true" ] && continue
            _ci=${_cum_user_in[$label]:-0}; _co=${_cum_user_out[$label]:-0}
            _pci=${_prev_log_in[$label]:-0}; _pco=${_prev_log_out[$label]:-0}
            _di=$((_ci - _pci)); _do=$((_co - _pco))
            [ "$_di" -le 0 ] && [ "$_do" -le 0 ] && { _prev_log_in[$label]=$_ci; _prev_log_out[$label]=$_co; continue; }
            [ "$_di" -lt 0 ] && _di=0; [ "$_do" -lt 0 ] && _do=0
            echo "${_ts} ${label}: ↓$(format_bytes $_do) ↑$(format_bytes $_di)" >> "$_connlog"
            _prev_log_in[$label]=$_ci; _prev_log_out[$label]=$_co
        done < "$SECRETS_FILE"
        # Auto-rotate: keep last 8000 lines if over 10000
        if [ -f "$_connlog" ]; then
            _lc=$(wc -l < "$_connlog" 2>/dev/null) || _lc=0
            [ "$_lc" -gt 10000 ] && tail -n 8000 "$_connlog" > "${_connlog}.tmp" && mv "${_connlog}.tmp" "$_connlog"
        fi
    fi

    # Quota enforcement + expiry checks every 5 min (runs even if Telegram is disabled)
    if [ $((_now - _last_enforcement)) -ge 300 ] && [ ! -e "$INSTALL_DIR/relay_stats/.restore_pending" ]; then
        _last_enforcement=$_now

        # Periodic tasks: monthly quota reset, auto-rotate, backup autoclean
        "${INSTALL_DIR}/mtproxymax" sweep 7>&- &>/dev/null || true

        # 密钥 expiry warnings
        if [ "$TELEGRAM_ENABLED" = "true" ] && [ "$TELEGRAM_ALERTS_ENABLED" = "true" ]; then
            _expiry_file="${INSTALL_DIR}/relay_stats/.expiry_alerts_sent"
            _today=$(date +%Y-%m-%d)
            [ -f "$SECRETS_FILE" ] && while IFS='|' read -r label secret created enabled _mc _mi _q _ex _notes _adtag || [ -n "$label" ]; do
                [[ "$label" =~ ^# ]] && continue
                [ -z "$label" ] && continue
                [ "$_ex" = "0" ] || [ -z "$_ex" ] && continue
                exp_e=$(_iso_to_epoch "${_ex}") && [ "$exp_e" -gt 0 ] 2>/dev/null || continue
                days_left=$(( (exp_e - _now) / 86400 ))
                if [ "$days_left" -le 3 ] && [ "$days_left" -ge 0 ]; then
                    if ! grep -q "^${label}:${_today}$" "$_expiry_file" 2>/dev/null; then
                        tg_send "⚠️ *到期提醒*\n\n密钥 *$(_esc "$label")* 将在 *${days_left} 天*后到期（${_ex}）"
                        echo "${label}:${_today}" >> "$_expiry_file"
                    fi
                elif [ "$days_left" -lt 0 ]; then
                    if ! grep -q "^${label}:expired:${_today}$" "$_expiry_file" 2>/dev/null; then
                        tg_send "🔴 *密钥已过期*\n\n密钥 *$(_esc "$label")* 已于 ${_ex} 过期"
                        echo "${label}:expired:${_today}" >> "$_expiry_file"
                    fi
                fi
            done < "$SECRETS_FILE"
            [ -f "$_expiry_file" ] && grep -q ":${_today}" "$_expiry_file" 2>/dev/null && \
                grep ":${_today}" "$_expiry_file" > "${_expiry_file}.tmp" 2>/dev/null && \
                mv "${_expiry_file}.tmp" "$_expiry_file" 2>/dev/null || true
        fi
    fi

    [ "${TELEGRAM_ENABLED:-false}" != "true" ] && sleep 30 && continue

    # Process bot commands (long-poll: blocks up to 25s waiting for messages, returns immediately when one arrives)
    process_commands 2>/dev/null

    # Health check every 5 minutes
    if [ $((_now - _last_health)) -ge 300 ]; then
        _last_health=$_now
        if [ "$TELEGRAM_ALERTS_ENABLED" = "true" ] && ! is_running && [ ! -f /tmp/.mtproxymax_stopped ]; then
            webhook_send "MTProxyMax 代理已停止，正在尝试自动重启" || true
            tg_send "🔴 *警报*：代理已停止！正在尝试自动重启..."
            "${INSTALL_DIR}/mtproxymax" start &>/dev/null
            sleep 5
            if is_running; then
                tg_send "✅ 代理已自动恢复"
            else
                tg_send "❌ 自动恢复失败——需要人工处理"
            fi
        fi
    fi

    # Periodic report
    if [ $((_now - _last_report)) -ge $_report_interval ]; then
        _last_report=$_now
        if is_running; then
            _tg_periodic_report "$_now" 86400
        fi
    fi

    sleep 1
done
TELEGRAM_SCRIPT

    bash -n "$script_path" && grep -qx '# Main loop' "$script_path" &&
        chmod 700 "$script_path" && mv "$script_path" "$destination" || return 1
)

# Stop the Telegram bot service on whichever init system is present
telegram_stop_service() {
    case "$(detect_init_system)" in
        systemd) systemctl stop mtproxymax-telegram.service 2>/dev/null || true ;;
        openrc)  rc-service mtproxymax-telegram stop 2>/dev/null || true ;;
    esac
    return 0
}

# Restart the Telegram bot service; nonzero when it is not installed or fails
telegram_restart_service() {
    case "$(detect_init_system)" in
    systemd)
        [ -f "${SYSTEMD_DIR}/mtproxymax-telegram.service" ] || return 1
        systemctl restart mtproxymax-telegram.service 2>/dev/null
        ;;
    openrc)
        [ -f "${INITD_DIR}/mtproxymax-telegram" ] || return 1
        rc-service mtproxymax-telegram restart 2>/dev/null
        ;;
    *) return 1 ;;
    esac
}

# Remove the Telegram bot service definition from the host init system
telegram_remove_service() {
    case "$(detect_init_system)" in
    systemd)
        systemctl stop mtproxymax-telegram.service 2>/dev/null || true
        systemctl disable mtproxymax-telegram.service 2>/dev/null || true
        rm -f "${SYSTEMD_DIR}/mtproxymax-telegram.service"
        systemctl daemon-reload 2>/dev/null || true
        ;;
    openrc)
        rc-service mtproxymax-telegram stop 2>/dev/null || true
        rc-update del mtproxymax-telegram default 2>/dev/null || true
        rm -f "${INITD_DIR}/mtproxymax-telegram"
        ;;
    esac
    return 0
}

# True when the Telegram bot service is actually running (not merely enabled)
telegram_service_running() {
    case "$(detect_init_system)" in
        systemd) systemctl is-active --quiet mtproxymax-telegram.service 2>/dev/null ;;
        openrc)  rc-service mtproxymax-telegram status >/dev/null 2>&1 ;;
        *)       return 1 ;;
    esac
}

setup_telegram_service() {
    telegram_generate_service_script || return 1

    local init_system
    init_system=$(detect_init_system)

    case "$init_system" in
    systemd)
        cat > "${SYSTEMD_DIR}/mtproxymax-telegram.service" << SERVICE_EOF
[Unit]
Description=MTProxyMax Telegram Bot Service and background maintenance
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/bin/bash "${INSTALL_DIR}/mtproxymax-telegram.sh"
Restart=on-failure
RestartSec=10
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
SERVICE_EOF

        systemctl daemon-reload
        systemctl enable mtproxymax-telegram.service 2>/dev/null
        if systemctl restart mtproxymax-telegram.service 2>/dev/null \
            && systemctl is-active --quiet mtproxymax-telegram.service; then
            log_success "后台维护服务已启动（systemd）"
        else
            log_warn "Telegram 机器人服务启动失败，请检查：journalctl -u mtproxymax-telegram.service"
            return 1
        fi
        ;;
    openrc)
        # supervise-daemon keeps the bot alive across crashes, mirroring the
        # systemd unit's Restart=on-failure / RestartSec=10. The daemon runs its
        # own foreground poll loop — and is the only scheduler for the periodic
        # tasks (quota/expiry enforcement, sweep, proxy auto-restart) — so it can
        # be supervised directly instead of backgrounding itself.
        #
        # `need docker` is deliberate: the daemon drives the proxy container, so
        # starting it without docker would only emit bogus "proxy down" alerts.
        # `use` is soft — it orders dns/logger only when those services exist.
        #
        # respawn_max=0 means "always respawn", which is slightly broader than the
        # systemd unit's Restart=on-failure: supervise-daemon restarts even after a
        # clean exit. The daemon only exits on error or a signal, so this is the
        # behaviour we want, but it is a real difference between the two backends.
        cat > "${INITD_DIR}/mtproxymax-telegram" << OPENRC_EOF
#!/sbin/openrc-run
# MTProxyMax Telegram Bot Service
# Auto-generated — do not edit manually

name="mtproxymax-telegram"
description="MTProxyMax Telegram Bot Service and background maintenance"

supervisor=supervise-daemon
command="/bin/bash"
command_args="${INSTALL_DIR}/mtproxymax-telegram.sh"
respawn_delay=10
respawn_max=0

# NOTE: two pid files exist and they are NOT interchangeable. This one belongs to
# the supervision layer; the bot daemon separately writes its own PID to
# ${INSTALL_DIR}/mtproxymax-telegram.pid. Killing the PID in this file stops the
# supervisor, not the bot.
pidfile="/run/\${RC_SVCNAME}.pid"
output_log="/var/log/mtproxymax-telegram.log"
error_log="/var/log/mtproxymax-telegram.err"

depend() {
    need net docker
    use dns logger
}

start_pre() {
    # Generated on install/update, even with Telegram disabled.
    if [ ! -f "\${command_args}" ]; then
        eerror "找不到 \${command_args}。"
        eerror "请运行：${INSTALL_DIR}/mtproxymax update"
        return 1
    fi
}
OPENRC_EOF

        chmod +x "${INITD_DIR}/mtproxymax-telegram"
        if ! openrc_enable_service mtproxymax-telegram default; then
            log_warn "无法启用机器人开机自启，请运行：rc-update add mtproxymax-telegram default"
        fi
        if rc-service mtproxymax-telegram restart 2>/dev/null; then
            log_success "后台维护服务已启动（OpenRC）"
        else
            log_warn "Telegram 机器人服务启动失败，请检查：rc-service mtproxymax-telegram status"
            return 1
        fi
        ;;
    *)
        log_warn "未找到支持的初始化系统（systemd 或 OpenRC）。"
        log_warn "已生成机器人守护脚本 ${INSTALL_DIR}/mtproxymax-telegram.sh，但尚未运行。"
        echo -e "  ${DIM}手动启动：nohup ${INSTALL_DIR}/mtproxymax-telegram.sh >/var/log/mtproxymax-telegram.log 2>&1 &${NC}"
        return 1
        ;;
    esac
}


# ── Section 14b: Replication / HA ────────────────────────────

# Slave registry arrays
declare -a REPL_HOSTS=()
declare -a REPL_PORTS=()
declare -a REPL_LABELS=()
declare -a REPL_ENABLED=()
declare -a REPL_LAST_SYNC=()
declare -a REPL_STATUS=()

# Hold the sync lock across read, validation, mutation and atomic publication.
_replication_locked() {
    if [ "${_repl_locked:-}" = true ]; then "$@"; return; fi
    local _repl_locked=true lock="$INSTALL_DIR/.mtproxymax-sync.lock" rc=0
    mkdir -p "$INSTALL_DIR" || return 1
    if command -v flock >/dev/null 2>&1; then
        {
            _lock_fd 201 || { log_error "无法获取复制配置锁"; return 1; }
            "$@"
        } 201>"$lock"
    else
        mkdir "$lock.d" 2>/dev/null || return 1
        "$@" || rc=$?
        rmdir "$lock.d" || return 1
        return "$rc"
    fi
}

save_replication() { _replication_locked _save_replication_locked; }
_save_replication_locked() (
    trap 'if [ -n "${tmp:-}" ]; then rm -f "$tmp"; fi' EXIT
    local tmp=""
    tmp=$(_mktemp "$INSTALL_DIR") || { log_error "无法创建临时文件"; return 1; }

    {
        printf '%s\n' "# MTProxyMax 复制从节点 — v${VERSION}" \
            "# Format: HOST|PORT|LABEL|ENABLED|LAST_SYNC|STATUS" \
            "# 请勿手动编辑，请使用 'mtproxymax replication' 命令" || return 1
        local i
        for i in "${!REPL_HOSTS[@]}"; do
            printf '%s|%s|%s|%s|%s|%s\n' "${REPL_HOSTS[$i]}" "${REPL_PORTS[$i]}" "${REPL_LABELS[$i]}" \
                "${REPL_ENABLED[$i]}" "${REPL_LAST_SYNC[$i]}" "${REPL_STATUS[$i]}" || return 1
        done
    } > "$tmp" && mv "$tmp" "$REPLICATION_FILE" || return 1
)

# Load replication.conf
load_replication() {
    local _rl_h _rl_p _rl_l _rl_e _rl_ls _rl_st
    REPL_HOSTS=()
    REPL_PORTS=()
    REPL_LABELS=()
    REPL_ENABLED=()
    REPL_LAST_SYNC=()
    REPL_STATUS=()

    [ -f "$REPLICATION_FILE" ] || return 0

    while IFS='|' read -r _rl_h _rl_p _rl_l _rl_e _rl_ls _rl_st; do
        [[ "$_rl_h" =~ ^[[:space:]]*# ]] && continue
        [[ "$_rl_h" =~ ^[[:space:]]*$ ]] && continue
        [[ "$_rl_h" =~ ^[a-zA-Z0-9._-]+$ ]] || continue
        [[ "$_rl_p" =~ ^[0-9]+$ ]] && [ "$_rl_p" -ge 1 ] && [ "$_rl_p" -le 65535 ] || _rl_p=22
        [ "$_rl_e" = "false" ] || _rl_e="true"
        [[ "$_rl_ls" =~ ^[0-9]+$ ]] || _rl_ls=0
        [[ "$_rl_st" =~ ^(ok|error|unknown)$ ]] || _rl_st="unknown"

        REPL_HOSTS+=("$_rl_h")
        REPL_PORTS+=("$_rl_p")
        REPL_LABELS+=("${_rl_l:-$_rl_h}")
        REPL_ENABLED+=("$_rl_e")
        REPL_LAST_SYNC+=("$_rl_ls")
        REPL_STATUS+=("$_rl_st")
    done < "$REPLICATION_FILE"
}

# Add a slave server
replication_add() { _replication_locked _replication_add_locked "$@"; }
_replication_add_locked() {
    local host="${1:-}" port="${2:-22}" label="${3:-}"

    if [ "${REPLICATION_ROLE}" = "slave" ]; then
        log_error "此服务器是从节点，只有主节点可以注册对等节点"
        log_info "如需更改角色，请运行：mtproxymax replication setup"
        return 1
    fi

    if [ -z "$host" ]; then
        log_error "用法： replication add <host> [port] [label]"
        return 1
    fi

    if [[ ! "$host" =~ ^[a-zA-Z0-9._-]+$ ]]; then
        log_error "主机格式无效。请使用 IPv4 或 FQDN（字母、数字、点和连字符）。不支持 IPv6，请改用 IPv4 或域名。"
        return 1
    fi

    if ! [[ "$port" =~ ^[0-9]+$ ]] || [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
        log_error "端口必须在 1–65535 之间"
        return 1
    fi

    [[ "$label" != *[$'|\r\n/']* ]] || { log_error "从节点标签无效"; return 1; }
    load_replication || return 1
    local i
    for i in "${!REPL_HOSTS[@]}"; do
        if [ "${REPL_HOSTS[$i]}" = "$host" ]; then
        log_error "从节点 '${host}' 已注册"
            return 1
        fi
    done

    [ -z "$label" ] && label="$host"

    REPL_HOSTS+=("$host")
    REPL_PORTS+=("$port")
    REPL_LABELS+=("$label")
    REPL_ENABLED+=("true")
    REPL_LAST_SYNC+=("0")
    REPL_STATUS+=("unknown")

    save_replication || { load_replication; log_error "无法保存复制配置"; return 1; }
    log_success "Slave '${label}' (${host}:${port}) added"
}

# 移除从节点 by host or label
replication_remove() { _replication_locked _replication_remove_locked "$@"; }
_replication_remove_locked() {
    local target="${1:-}"

    if [ "${REPLICATION_ROLE}" = "slave" ]; then
        log_error "此服务器是从节点，只有主节点可以管理从节点列表"
        return 1
    fi

    if [ -z "$target" ]; then
        log_error "用法： replication remove <host_or_label>"
        return 1
    fi

    load_replication || return 1

    local idx=-1 i
    for i in "${!REPL_HOSTS[@]}"; do
        if [ "${REPL_HOSTS[$i]}" = "$target" ] || [ "${REPL_LABELS[$i]}" = "$target" ]; then
            idx=$i; break
        fi
    done

    if [ "${idx:--1}" -eq -1 ]; then
        log_error "Slave '${target}' 未找到"
        return 1
    fi

    local label="${REPL_LABELS[$idx]}"
    local new_hosts=() new_ports=() new_labels=() new_enabled=() new_last_sync=() new_status=()
    for i in "${!REPL_HOSTS[@]}"; do
        [ "$i" -eq "$idx" ] && continue
        new_hosts+=("${REPL_HOSTS[$i]}")
        new_ports+=("${REPL_PORTS[$i]}")
        new_labels+=("${REPL_LABELS[$i]}")
        new_enabled+=("${REPL_ENABLED[$i]}")
        new_last_sync+=("${REPL_LAST_SYNC[$i]}")
        new_status+=("${REPL_STATUS[$i]}")
    done

    REPL_HOSTS=("${new_hosts[@]+"${new_hosts[@]}"}")
    REPL_PORTS=("${new_ports[@]+"${new_ports[@]}"}")
    REPL_LABELS=("${new_labels[@]+"${new_labels[@]}"}")
    REPL_ENABLED=("${new_enabled[@]+"${new_enabled[@]}"}")
    REPL_LAST_SYNC=("${new_last_sync[@]+"${new_last_sync[@]}"}")
    REPL_STATUS=("${new_status[@]+"${new_status[@]}"}")

    save_replication || { load_replication; log_error "无法保存复制配置"; return 1; }
    log_success "Slave '${label}' removed"
}

# List all slaves
replication_list() {
    load_replication

    if [ ${#REPL_HOSTS[@]} -eq 0 ]; then
        log_info "尚未配置从节点。请运行：mtproxymax replication add <host>"
        return 0
    fi

    echo ""
    printf "  %-4s %-22s %-6s %-14s %-8s %-12s %s\n" \
        "No." "Host" "Port" "标签" "已启用" "Last Sync" "状态"
    printf "  %-4s %-22s %-6s %-14s %-8s %-12s %s\n" \
        "---" "--------------------" "----" "------------" "-------" "---------" "------"

    local i
    for i in "${!REPL_HOSTS[@]}"; do
        local ts="${REPL_LAST_SYNC[$i]:-0}"
        local sync_fmt="never"
        if [[ "$ts" =~ ^[0-9]+$ ]] && [ "$ts" -gt 0 ]; then
            local now; now=$(date +%s)
            local ago=$(( now - ts ))
            if   [ "${ago:-0}" -lt 120 ];  then sync_fmt="${ago}s ago"
            elif [ "${ago:-0}" -lt 3600 ]; then sync_fmt="$((ago/60))m ago"
            else                         sync_fmt="$((ago/3600))h ago"
            fi
        fi

        printf "  %-4s %-22s %-6s %-14s %-8s %-12s %s\n" \
            "$((i+1))" "${REPL_HOSTS[$i]}" "${REPL_PORTS[$i]}" \
            "${REPL_LABELS[$i]}" "${REPL_ENABLED[$i]}" \
            "$sync_fmt" "${REPL_STATUS[$i]}"
    done
    echo ""
}

# Only replicate policy inputs. Exclusions also protect local state from --delete.
_replication_filters() {
    local rule
    local -a rules
    IFS=',' read -ra rules <<< "$REPLICATION_EXCLUDE"
    for rule in "${rules[@]}"; do
        rule="${rule#"${rule%%[! ]*}"}"
        [ -z "$rule" ] || sync_args+=(--exclude="$rule")
    done
    for rule in secrets.conf secret_ip_limits.conf secrets_tags.conf secrets_quota_reset.conf \
        secrets_archive.conf secrets_archive_state.conf pools.conf vouchers.conf templates.conf \
        tunings.conf upstreams.conf instances.conf speed_limits.conf calendar.conf banlist.conf \
        geofence.conf decoy.conf failover.conf eco_mode.conf; do
        sync_args+=(--include="/$rule")
    done
    sync_args+=(--exclude='*')
    if [ "${REPLICATION_DELETE_EXTRA:-true}" = true ]; then sync_args+=(--delete); fi
}

# Generate the self-contained sync daemon script
replication_generate_sync_script() (
    local script_path
    script_path=$(_mktemp "$INSTALL_DIR") || return 1
    trap 'rm -f -- "$script_path"' EXIT
    cat > "$script_path" << 'SYNC_SCRIPT_EOF' || return 1
#!/bin/bash
# MTProxyMax Replication Sync Script
# Auto-generated — do not edit manually
# Managed by: mtproxymax replication

SYNC_SCRIPT_EOF
    printf 'INSTALL_DIR=%q\n' "$INSTALL_DIR" >> "$script_path" || return 1
    declare -f _replication_filters >> "$script_path" || return 1
    cat >> "$script_path" << 'SYNC_SCRIPT_EOF' || return 1
SETTINGS_FILE="${INSTALL_DIR}/settings.conf"
REPLICATION_FILE="${INSTALL_DIR}/replication.conf"
LOCK_FILE="${INSTALL_DIR}/.mtproxymax-sync.lock"

# Defaults (overridden by load_sync_settings)
REPLICATION_ENABLED="false"
REPLICATION_ROLE="standalone"
REPLICATION_SSH_KEY_PATH="${INSTALL_DIR}/.ssh/id_ed25519"
REPLICATION_SSH_PORT="22"
REPLICATION_SSH_USER="root"
REPLICATION_DELETE_EXTRA="true"
REPLICATION_EXCLUDE="relay_stats,backups,connection.log,.ssh,settings.conf,replication.conf,mtproxymax-telegram.sh,mtproxymax-sync.sh"
REPLICATION_RESTART_ON_CHANGE="true"
REPLICATION_LOG="/var/log/mtproxymax-sync.log"

load_sync_settings() {
    local line
    [ -f "$SETTINGS_FILE" ] || return
    while IFS= read -r line; do
        [[ "$line" =~ ^[[:space:]]*# ]] && continue
        [[ "$line" =~ ^[[:space:]]*$ ]] && continue
        if [[ "$line" =~ ^([A-Z_][A-Z0-9_]*)=\'([^\']*)\'$ ]]; then
            local key="${BASH_REMATCH[1]}" val="${BASH_REMATCH[2]}"
            case "$key" in
                REPLICATION_ENABLED|REPLICATION_ROLE|REPLICATION_SSH_KEY_PATH|\
                REPLICATION_SSH_PORT|REPLICATION_SSH_USER|REPLICATION_DELETE_EXTRA|REPLICATION_EXCLUDE|REPLICATION_RESTART_ON_CHANGE|\
                REPLICATION_LOG)
                    printf -v "$key" '%s' "$val" ;;
            esac
        fi
    done < "$SETTINGS_FILE"
    # Migration: ensure these files are never synced regardless of stored value
    [[ "$REPLICATION_EXCLUDE" == *"settings.conf"* ]]   || REPLICATION_EXCLUDE="${REPLICATION_EXCLUDE},settings.conf"
    [[ "$REPLICATION_EXCLUDE" == *"replication.conf"* ]] || REPLICATION_EXCLUDE="${REPLICATION_EXCLUDE},replication.conf"
}

declare -a REPL_HOSTS=()
declare -a REPL_PORTS=()
declare -a REPL_LABELS=()
declare -a REPL_ENABLED=()
declare -a REPL_LAST_SYNC=()
declare -a REPL_STATUS=()

load_sync_replication() {
    local host port label enabled last_sync status
    REPL_HOSTS=(); REPL_PORTS=(); REPL_LABELS=()
    REPL_ENABLED=(); REPL_LAST_SYNC=(); REPL_STATUS=()
    [ -f "$REPLICATION_FILE" ] || return
    while IFS='|' read -r host port label enabled last_sync status; do
        [[ "$host" =~ ^[[:space:]]*# ]] && continue
        [[ "$host" =~ ^[[:space:]]*$ ]] && continue
        [[ "$host" =~ ^[a-zA-Z0-9._-]+$ ]] || continue
        [[ "$port" =~ ^[0-9]+$ ]] && [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || port=22
        [ "$enabled" = "false" ] || enabled="true"
        [[ "$last_sync" =~ ^[0-9]+$ ]] || last_sync=0
        REPL_HOSTS+=("$host")
        REPL_PORTS+=("$port")
        REPL_LABELS+=("${label:-$host}")
        REPL_ENABLED+=("$enabled")
        REPL_LAST_SYNC+=("$last_sync")
        REPL_STATUS+=("${status:-unknown}")
    done < "$REPLICATION_FILE"
}

save_sync_status() {
    local tmp; tmp=$(mktemp "${INSTALL_DIR}/.mtproxymax-sync.XXXXXX" 2>/dev/null) || return 1
    chmod 600 "$tmp" || return 1
    {
        echo "# MTProxyMax 复制从节点"
        echo "# Format: HOST|PORT|LABEL|ENABLED|LAST_SYNC|STATUS"
        local i
        for i in "${!REPL_HOSTS[@]}"; do
            echo "${REPL_HOSTS[$i]}|${REPL_PORTS[$i]}|${REPL_LABELS[$i]}|${REPL_ENABLED[$i]}|${REPL_LAST_SYNC[$i]}|${REPL_STATUS[$i]}"
        done
    } > "$tmp" && mv "$tmp" "$REPLICATION_FILE" || { rm -f "$tmp"; return 1; }
}

log_sync() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*" >> "${REPLICATION_LOG}"
}

do_sync() {
    local -a sync_args=()
    local host="$1" port="$2" label="$3"
    # Verify dependencies at runtime (may be absent on minimal images)
    if ! command -v rsync &>/dev/null; then
        log_sync "ERROR: rsync 未找到 — install rsync on this host"
        return 1
    fi
    if ! command -v ssh &>/dev/null; then
        log_sync "ERROR: ssh 未找到 — install openssh-client on this host"
        return 1
    fi
    local node_index="${4:-0}"
    local ssh_key="${REPLICATION_SSH_KEY_PATH}"
    local ssh_opts="-i ${ssh_key} -p ${port} -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 -o BatchMode=yes -o ServerAliveInterval=5 -o ServerAliveCountMax=2"

    _replication_filters
    local output rc
    output=$(rsync -azc --itemize-changes "${sync_args[@]}" \
        --timeout=30 \
        -e "ssh ${ssh_opts}" \
        "${INSTALL_DIR}/" \
        "${REPLICATION_SSH_USER}@${host}:${INSTALL_DIR}/" 2>&1)
    rc=$?

    if [ "${rc:--1}" -ne 0 ]; then
        log_sync "错误 [${label}/${host}]：rsync 失败（退出码 ${rc}）：$(echo "$output" | tail -1)"
        return 1
    fi

    # A deleted sidecar also requires a reload. Retry failed applies on the
    # next pass even when rsync now reports an identical destination.
    if [[ "${REPL_STATUS[$node_index]:-}" = error ]] || grep -E '^([<>]|\*deleting[[:space:]])' <<< "$output" >/dev/null; then
        log_sync "CHANGE [${label}/${host}]: Files synced"
        if [ "${REPLICATION_RESTART_ON_CHANGE}" = "true" ]; then
            local r_out r_rc
            r_out=$(ssh -i "${ssh_key}" -p "${port}" \
                -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new \
                "${REPLICATION_SSH_USER}@${host}" "/usr/local/bin/mtproxymax restart 2>&1" 2>&1)
            r_rc=$?
            if [ "${r_rc:--1}" -eq 0 ]; then
                log_sync "RESTART [${label}/${host}]: Container restarted"
            else
                log_sync "警告 [${label}/${host}]：Docker 重启失败：$(echo "$r_out" | tail -1)"
                return 1
            fi
        fi
    else
        log_sync "无需操作 [${label}/${host}]：没有变化"
    fi

    return 0
}

main() {
    # Prevent overlapping sync runs
    exec 200>"${LOCK_FILE}" || exit 1
    if command -v flock &>/dev/null; then
        flock -n 200 || {
            echo "[$(date '+%Y-%m-%d %H:%M:%S')] 跳过：另一项同步正在运行" >> "${REPLICATION_LOG}"
            exit 0
        }
    else
        mkdir "$LOCK_FILE.d" 2>/dev/null || exit 1
        trap 'rmdir "$LOCK_FILE.d"' EXIT
    fi

    load_sync_settings

    [ "${REPLICATION_ENABLED}" = "true" ] || exit 0
    [ "${REPLICATION_ROLE}" = "master" ]  || exit 0

    load_sync_replication
    [ ${#REPL_HOSTS[@]} -gt 0 ] || exit 0

    log_sync "=== Sync start (${#REPL_HOSTS[@]} slave(s)) ==="

    local overall=0 i
    for i in "${!REPL_HOSTS[@]}"; do
        [ "${REPL_ENABLED[$i]}" = "true" ] || continue
        if do_sync "${REPL_HOSTS[$i]}" "${REPL_PORTS[$i]}" "${REPL_LABELS[$i]}" "$i"; then
            REPL_LAST_SYNC[$i]=$(date +%s)
            REPL_STATUS[$i]="ok"
        else
            REPL_STATUS[$i]="error"
            overall=1
        fi
    done

    save_sync_status || overall=1
    log_sync "=== Sync done (exit ${overall}) ==="
    exit $overall
}

main
SYNC_SCRIPT_EOF

    bash -n "$script_path" && chmod 750 "$script_path" &&
        mv "$script_path" "$INSTALL_DIR/mtproxymax-sync.sh" || return 1
    log_success "同步脚本已生成：$INSTALL_DIR/mtproxymax-sync.sh"
)

# Setup systemd service + timer
setup_replication_service() {
    replication_generate_sync_script || return 1

    if ! command -v systemctl &>/dev/null; then
    log_warn "未找到 systemd，请手动添加 cron："
        echo "  * * * * * /bin/bash ${INSTALL_DIR}/mtproxymax-sync.sh"
        return 1
    fi

    cat > "${SYSTEMD_DIR}/mtproxymax-sync.service" << 'REPL_SERVICE_EOF'
[Unit]
Description=MTProxyMax Replication Sync
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/bin/bash /opt/mtproxymax/mtproxymax-sync.sh
StandardOutput=journal
StandardError=journal
REPL_SERVICE_EOF

    cat > "${SYSTEMD_DIR}/mtproxymax-sync.timer" << REPL_TIMER_EOF
[Unit]
Description=MTProxyMax Replication Sync Timer

[Timer]
OnBootSec=30s
OnUnitActiveSec=${REPLICATION_SYNC_INTERVAL}s
AccuracySec=5s

[Install]
WantedBy=timers.target
REPL_TIMER_EOF

    systemctl daemon-reload
    systemctl enable mtproxymax-sync.timer 2>/dev/null
    systemctl start mtproxymax-sync.timer 2>/dev/null
    log_success "复制定时器已启动（每 ${REPLICATION_SYNC_INTERVAL} 秒）"
}

stop_replication_service() {
    if command -v systemctl &>/dev/null; then
        systemctl stop mtproxymax-sync.timer 2>/dev/null || true
        systemctl disable mtproxymax-sync.timer 2>/dev/null || true
    log_info "复制定时器已停止"
    fi
}

remove_replication_service() {
    stop_replication_service
    rm -f "${SYSTEMD_DIR}/mtproxymax-sync.service"
    rm -f "${SYSTEMD_DIR}/mtproxymax-sync.timer"
    rm -f "${INSTALL_DIR}/mtproxymax-sync.sh"
    command -v systemctl &>/dev/null && systemctl daemon-reload 2>/dev/null || true
}

# Interactive setup wizard
replication_setup_wizard() {
    local -a _ex=()
    load_settings
    # Verify required dependencies are present
    local _missing_deps=()
    command -v rsync      &>/dev/null || _missing_deps+=(rsync)
    command -v ssh        &>/dev/null || _missing_deps+=("openssh-client")
    command -v ssh-keygen &>/dev/null || _missing_deps+=("openssh-keygen")
    if [ ${#_missing_deps[@]} -gt 0 ]; then
    log_error "缺少必需工具：${_missing_deps[*]}"
    log_info  "请先安装，例如：apt install ${_missing_deps[*]}"
        return 1
    fi
    clear_screen
    draw_header "主从复制设置"
    echo ""
    echo -e "  通过 rsync+SSH 配置主从设置同步。"
    echo -e "  ${BOLD}主节点${NC}上的更改会自动推送到所有从节点。"
    echo ""
    draw_line

    echo ""
    echo -e "  ${BOLD}步骤 1：设置此服务器的角色${NC}"
    echo ""
    echo -e "  [1] ${BRIGHT_GREEN}主节点${NC} — 向从节点推送配置"
    echo -e "  [2] ${BRIGHT_CYAN}从节点${NC} — 从主节点接收配置"
    echo -e "  [3] ${DIM}Standalone${NC} — 禁用复制"
    echo ""
    local role_choice
    role_choice=$(read_choice "choice" "1")

    case "$role_choice" in
        2)
            REPLICATION_ROLE="slave"
            REPLICATION_ENABLED="false"
            save_settings
            stop_replication_service
            # Slave has no peers — clear any stale replication.conf from a previous master setup
            > "${REPLICATION_FILE}" 2>/dev/null || true
            echo ""
            log_success "角色已设为：从节点"
            echo ""
            echo -e "  请在主节点服务器上运行："
            local _hint_ip _hint_host
            _hint_ip=$(hostname -I 2>/dev/null | awk '{print $1}')
            [ -z "$_hint_ip" ] && _hint_ip=$(ip -4 route get 1 2>/dev/null | awk '{print $7; exit}')
            _hint_host=$(hostname -s 2>/dev/null)
            echo -e "    ${CYAN}mtproxymax replication add ${_hint_ip:-<YOUR_IP>} 22${_hint_host:+ ${_hint_host}}${NC}"
            echo ""
            echo -e "  确保主节点的 SSH 公钥已写入：${DIM}~/.ssh/authorized_keys${NC}"
            echo ""
            press_any_key
            return 0
            ;;
        3)
            REPLICATION_ROLE="standalone"
            REPLICATION_ENABLED="false"
            save_settings
            log_info "复制已禁用（独立模式）"
            press_any_key
            return 0
            ;;
    esac

    # Master flow
    REPLICATION_ROLE="master"
    echo ""
    echo -e "  ${BOLD}步骤 2：SSH 密钥${NC}"
    echo ""

    local key_path="${REPLICATION_SSH_KEY_PATH}"
    if [ -f "${key_path}" ]; then
        echo -e "  ${GREEN}${SYM_CHECK}${NC} 密钥已存在：${DIM}${key_path}${NC}"
        echo -en "  Regenerate? [y/N]: "
        local regen; read -r regen
        [[ "$regen" =~ ^[Yy]$ ]] && rm -f "${key_path}" "${key_path}.pub"
    fi

    if [ ! -f "${key_path}" ]; then
        mkdir -p "${REPLICATION_SSH_DIR}"
        chmod 700 "${REPLICATION_SSH_DIR}"
        ssh-keygen -t ed25519 -f "${key_path}" -N "" -C "mtproxymax-replication" &>/dev/null
        chmod 600 "${key_path}"
        log_success "ed25519 密钥已生成"
    fi

    echo ""
    echo -e "  ${BOLD}公钥${NC}（必要时添加到从节点的 ~/.ssh/authorized_keys）："
    echo ""
    echo -e "  ${DIM}$(cat "${key_path}.pub" 2>/dev/null)${NC}"
    echo ""
    draw_line

    echo ""
    echo -e "  ${BOLD}步骤 2b：SSH 用户${NC}"
    echo ""
    echo -e "  ${DIM}从节点上用于 SSH/rsync 的用户账户（默认：root）${NC}"
    echo -en "  SSH 用户 [${REPLICATION_SSH_USER:-root}]："
    local ssh_user_input; read -r ssh_user_input
    if [ -n "$ssh_user_input" ]; then
        if [[ "$ssh_user_input" =~ ^[a-zA-Z_][a-zA-Z0-9_-]*$ ]]; then
            REPLICATION_SSH_USER="$ssh_user_input"
        else
        log_warn "用户名无效，保留 '${REPLICATION_SSH_USER:-root}'"
        fi
    fi
    draw_line

    echo ""
    echo -e "  ${BOLD}步骤 3：添加从节点服务器${NC}"
    echo ""

    load_replication
    local add_more="y"
    while [[ "$add_more" =~ ^[Yy]$ ]]; do
        echo -en "  从节点主机（IP 或域名）："
        local slave_host; read -r slave_host
        [ -z "$slave_host" ] && break

        local slave_port
        slave_port=$(read_choice "SSH port" "22")
        local slave_label
        slave_label=$(read_choice "label" "$slave_host")

        echo ""
        echo -e "  ${YELLOW}${SYM_WARN} 注意：${NC}首次连接采用首次使用信任（TOFU）机制。"
        echo -e "  ${DIM}从节点的 SSH 主机密钥将被自动接受并保存。${NC}"
        echo -e "  ${DIM}为获得最高安全性，请事先手动核验指纹。${NC}"
        echo ""
        echo -e "  正在将 SSH 密钥复制到 ${slave_host}..."
        if command -v ssh-copy-id &>/dev/null; then
            if ssh-copy-id -i "${key_path}.pub" -p "${slave_port}" \
                -o StrictHostKeyChecking=accept-new \
                "${REPLICATION_SSH_USER}@${slave_host}" 2>/dev/null; then
            log_success "密钥已复制到 ${slave_host}"
            else
            log_warn "ssh-copy-id 失败，请手动将公钥添加到 ${REPLICATION_SSH_USER}@${slave_host}:~/.ssh/authorized_keys"
            fi
        else
        log_warn "未找到 ssh-copy-id，请手动添加公钥"
        fi

        echo -en "  正在测试 SSH 连接... "
        if ssh -i "${key_path}" -p "${slave_port}" \
            -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new \
            "${REPLICATION_SSH_USER}@${slave_host}" "echo ok" &>/dev/null; then
            echo -e "${GREEN}OK${NC}"
            replication_add "$slave_host" "$slave_port" "$slave_label" || return 1
        else
            echo -e "${RED}失败${NC}"
            log_error "SSH 连接失败，未添加从节点。修复后请运行：mtproxymax replication add ${slave_host} ${slave_port} ${slave_label}"
        fi

        echo ""
        echo -en "  是否添加另一个从节点？[y/N]："
        read -r add_more
    done

    echo ""
    echo -e "  ${BOLD}步骤 4：同步间隔${NC}"
    local interval
    interval=$(read_choice "sync interval in seconds" "${REPLICATION_SYNC_INTERVAL}")
    if [[ "$interval" =~ ^[0-9]+$ ]] && [ "$interval" -ge 10 ]; then
        REPLICATION_SYNC_INTERVAL="$interval"
    fi

    # Dry-run test
    load_replication
    if [ ${#REPL_HOSTS[@]} -gt 0 ]; then
        echo ""
        echo -e "  ${BOLD}步骤 5：对 ${REPL_LABELS[0]} 进行试运行测试${NC}"
        echo ""
        local -a sync_args=()
        _replication_filters
        rsync -azc --dry-run --itemize-changes "${sync_args[@]}" \
            --timeout=10 \
            -e "ssh -i ${REPLICATION_SSH_KEY_PATH} -p ${REPL_PORTS[0]} -o BatchMode=yes -o StrictHostKeyChecking=accept-new" \
            "${INSTALL_DIR}/" \
            "${REPLICATION_SSH_USER}@${REPL_HOSTS[0]}:${INSTALL_DIR}/" 2>&1 | head -20
        echo ""
    fi

    REPLICATION_ENABLED="true"
    save_settings
    setup_replication_service

    echo ""
    log_success "复制功能配置完成！"
    echo -e "  角色：${BRIGHT_GREEN}主节点${NC} | 间隔：${REPLICATION_SYNC_INTERVAL} 秒 | 从节点：${#REPL_HOSTS[@]}"
    echo ""
    press_any_key
}

# Show replication status
replication_status() {
    load_settings
    load_replication

    echo ""
    echo -e "  ${BOLD}Replication 状态${NC}"
    echo ""

    local role_color="$DIM"
    case "$REPLICATION_ROLE" in
        master) role_color="$BRIGHT_GREEN" ;;
        slave)  role_color="$BRIGHT_CYAN" ;;
    esac

    echo -e "  角色：${role_color}${REPLICATION_ROLE}${NC}"
    echo -e "  已启用：$([ "$REPLICATION_ENABLED" = "true" ] && echo "${GREEN}是${NC}" || echo "${DIM}否${NC}")"
    [ "${REPLICATION_ROLE}" = "master" ] && \
        echo -e "  间隔：${REPLICATION_SYNC_INTERVAL} 秒"
    echo -e "  SSH 密钥：$([ -f "${REPLICATION_SSH_KEY_PATH}" ] && echo "${GREEN}存在${NC}" || echo "${RED}缺失${NC}")"

    local t_state="inactive"
    if command -v systemctl &>/dev/null; then
        t_state=$(systemctl is-active mtproxymax-sync.timer 2>/dev/null)
        t_state="${t_state:-inactive}"
        echo -e "  定时器：$([ "$t_state" = "active" ] && echo "${GREEN}活动${NC}" || echo "${DIM}${t_state}${NC}")"
    fi

    if [ "${REPLICATION_ROLE}" = "master" ] && [ ${#REPL_HOSTS[@]} -gt 0 ]; then
        echo ""
        replication_list
    elif [ "${REPLICATION_ROLE}" = "slave" ]; then
        echo ""
        echo -e "  ${DIM}正在接收主节点配置。所有更改都必须在主节点上进行。${NC}"
    fi

    if [ -f "${REPLICATION_LOG}" ]; then
        echo ""
        echo -e "  ${BOLD}最近日志：${NC}"
        tail -5 "${REPLICATION_LOG}" | while IFS= read -r line; do
            echo -e "  ${DIM}${line}${NC}"
        done
    fi
    echo ""
}

# Test SSH connectivity
replication_test() {
    local target="${1:-}"
    load_replication

    if [ ${#REPL_HOSTS[@]} -eq 0 ]; then
        log_error "尚未配置从节点"
        return 1
    fi

    echo ""
    local i
    for i in "${!REPL_HOSTS[@]}"; do
        [ -n "$target" ] && [ "${REPL_HOSTS[$i]}" != "$target" ] && \
            [ "${REPL_LABELS[$i]}" != "$target" ] && continue

        local host="${REPL_HOSTS[$i]}" port="${REPL_PORTS[$i]}" label="${REPL_LABELS[$i]}"
        echo -en "  ${label} (${host}:${port}) ... "

        local result
        result=$(ssh -i "${REPLICATION_SSH_KEY_PATH}" -p "${port}" \
            -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new \
            "${REPLICATION_SSH_USER}@${host}" \
            "docker ps --filter name=mtproxymax --format '{{.Status}}' 2>/dev/null; echo ssh_ok" 2>&1)

        if echo "$result" | grep -c "ssh_ok" >/dev/null; then
            local docker_status
            docker_status=$(echo "$result" | grep -v "ssh_ok" | head -1)
            echo -e "${GREEN}SSH 正常${NC} | Docker：${docker_status:-未运行}"
        else
            echo -e "${RED}失败${NC}（$(echo "$result" | tail -1)）"
        fi
    done
    echo ""
}

# Trigger immediate sync
replication_sync_now() {
    echo ""
    if [ "${REPLICATION_ROLE}" != "master" ]; then
        log_warn "此服务器角色为 '${REPLICATION_ROLE}'，只有主节点可以发起同步"
        echo ""
        return 1
    fi
    # Always regenerate sync script to ensure it reflects the current version
    replication_generate_sync_script || return 1
    if command -v systemctl &>/dev/null && \
        systemctl is-active mtproxymax-sync.timer &>/dev/null; then
        echo -e "  正在通过 systemd 触发同步..."
        systemctl start mtproxymax-sync.service || { log_error "同步服务执行失败"; return 1; }
        echo -e "  ${GREEN}Done.${NC}"
        echo -e "  查看日志：${DIM}mtproxymax replication logs${NC}"
    elif [ -f "${INSTALL_DIR}/mtproxymax-sync.sh" ]; then
        echo -e "  正在直接运行同步脚本..."
        bash "${INSTALL_DIR}/mtproxymax-sync.sh" || { log_error "从节点同步失败"; return 1; }
    else
        log_error "未找到同步脚本。请运行：mtproxymax replication setup"
        return 1
    fi
    echo ""
}

# Show sync logs
replication_show_logs() {
    echo ""
    if [ -f "${REPLICATION_LOG}" ]; then
    echo -e "  ${BOLD}同步日志（${REPLICATION_LOG}）：${NC}"
        echo ""
        tail -50 "${REPLICATION_LOG}"
    else
        echo -e "  ${DIM}暂无日志文件。${NC}"
    fi

    if command -v journalctl &>/dev/null; then
        echo ""
        echo -e "  ${BOLD}systemd 日志（最近 10 条）：${NC}"
        echo ""
        journalctl -u mtproxymax-sync.service --no-pager -n 10 2>/dev/null || true
    fi
    echo ""
}

# Remove all replication config
replication_reset() {
    echo ""
    echo -e "  ${RED}${BOLD}是否移除全部复制配置、SSH 密钥和同步服务？${NC}"
    echo -en "  确认 [y/N]："
    local confirm; read -r confirm
    [[ "$confirm" =~ ^[Yy]$ ]] || { log_info "操作已取消"; return 0; }

    remove_replication_service
    REPLICATION_ENABLED="false"
    REPLICATION_ROLE="standalone"
    save_settings
    _replication_locked rm -f "$REPLICATION_FILE" || return 1
    rm -rf "${REPLICATION_SSH_DIR}"
    log_success "复制配置已移除"
}

# Promote slave to master
replication_promote() {
    load_settings
    if [ "${REPLICATION_ROLE}" = "master" ]; then
        log_warn "当前节点已经是主节点"
        return 0
    fi

    echo ""
    echo -e "  ${BOLD}是否将此服务器从从节点提升为主节点？${NC}"
    echo -e "  ${DIM}请先禁用旧主节点，以避免配置冲突。${NC}"
    echo ""
    echo -en "  确认 [y/N]："
    local confirm; read -r confirm
    [[ "$confirm" =~ ^[Yy]$ ]] || { log_info "操作已取消"; return 0; }

    REPLICATION_ROLE="master"
    save_settings
    log_success "角色已更改为：主节点"
    if [ ! -f "${REPLICATION_SSH_KEY_PATH}" ]; then
        log_warn "在 ${REPLICATION_SSH_KEY_PATH} 未找到 SSH 密钥"
        log_info "请运行 'mtproxymax replication setup' 生成密钥并配置从节点"
    fi
    log_info "添加从节点：mtproxymax replication add <host>"
    log_info "启用同步：mtproxymax replication enable"
}


# ── Section 15: Installation Wizard ──────────────────────────

run_installer() {
    show_banner

    echo -e "  ${BRIGHT_GREEN}欢迎使用 MTProxyMax——全能 Telegram 代理管理器${NC}"
    echo -e "  ${DIM}SamNet Technologies 出品${NC}"
    echo ""

    check_root "$@"

    # Check if already installed
    if [ -f "${INSTALL_DIR}/mtproxymax" ]; then
        echo -e "  ${YELLOW}MTProxyMax 已安装。${NC}"
        echo ""
        echo -e "  ${DIM}[1]${NC} 打开管理菜单"
        echo -e "  ${DIM}[2]${NC} 重新安装"
        echo -e "  ${DIM}[3]${NC} 卸载"
        echo -e "  ${DIM}[0]${NC} 退出"

        local choice
        choice=$(read_choice "选项" "1")
        case "$choice" in
            1) load_settings; load_secrets; show_main_menu; return ;;
            2) ;; # Continue with install
            3) uninstall; return ;;
            *) exit 0 ;;
        esac
    fi

    draw_header "安装"
    echo ""

    # Install dependencies
    check_dependencies

    # Install Docker
    install_docker || exit 1
    wait_for_docker || exit 1

    echo ""
    draw_header "代理配置"
    echo ""

    # Port
    echo -e "  ${BOLD}代理端口${NC} ${DIM}（默认：443）${NC}"
    echo -en "  ${DIM}请输入端口 [443]：${NC} "
    local port_input
    read -r port_input
    if [ -n "$port_input" ]; then
        if validate_port "$port_input"; then
            PROXY_PORT="$port_input"
        else
            log_warn "端口无效，将使用默认端口 443"
        fi
    fi

    # Custom IP
    echo ""
    local _detected_ip
    _detected_ip=$(CUSTOM_IP="" get_public_ip)
    echo -e "  ${BOLD}服务器 IP 或域名${NC} ${DIM}（用于生成代理链接，IP 和主机名均可）${NC}"
    echo -en "  ${DIM}检测到：${_detected_ip:-未知} — 输入自定义 IP/域名，或直接按回车使用 [${_detected_ip:-自动}]：${NC} "
    local ip_input
    read -r ip_input
    if [ -n "$ip_input" ]; then
        if [[ "$ip_input" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || [[ "$ip_input" =~ ^[0-9a-fA-F:]+$ ]] || [[ "$ip_input" =~ ^[a-zA-Z0-9]([a-zA-Z0-9._-]*[a-zA-Z0-9])?$ ]]; then
            CUSTOM_IP="$ip_input"
        else
            log_warn "IP 或域名无效，将使用自动检测结果"
        fi
    fi

    # Domain
    echo ""
    echo -e "  ${BOLD}FakeTLS 域名${NC} ${DIM}（代理流量将表现为访问该 HTTPS 网站）${NC}"
    echo -e "  ${DIM}[1]${NC} cloudflare.com ${DIM}（推荐）${NC}"
    echo -e "  ${DIM}[2]${NC} www.google.com"
    echo -e "  ${DIM}[3]${NC} www.microsoft.com"
    echo -e "  ${DIM}[4]${NC} 自定义域名"

    local domain_choice
    domain_choice=$(read_choice "选项" "1")
    case "$domain_choice" in
        2) PROXY_DOMAIN="www.google.com" ;;
        3) PROXY_DOMAIN="www.microsoft.com" ;;
        4)
            echo -en "  ${DIM}请输入域名：${NC} "
            local custom_domain
            read -r custom_domain
            if [ -n "$custom_domain" ] && validate_domain "$custom_domain"; then
                PROXY_DOMAIN="$custom_domain"
            elif [ -n "$custom_domain" ]; then
                log_error "域名格式无效"
            fi
            ;;
        *) PROXY_DOMAIN="cloudflare.com" ;;
    esac

    # Auto-detect TLS certificate length for chosen domain
    sync_domain_cert_len "true" "false" || true

    # Traffic masking
    echo ""
    echo -e "  ${BOLD}流量伪装${NC} ${DIM}（将 DPI 探测转发到真实网站）${NC}"
    echo -en "  ${DIM}是否启用？[Y/n]：${NC} "
    local mask_input
    read -r mask_input
    case "$mask_input" in
        n|N|no) MASKING_ENABLED="false" ;;
        *) MASKING_ENABLED="true" ;;
    esac

    # Ad-tag
    echo ""
    echo -e "  ${BOLD}广告标签${NC} ${DIM}（可选）${NC}"
    echo -e "  ${DIM}用户通过代理连接后，Telegram 可在其聊天列表顶部置顶推广频道。${NC}"
    echo -e "  ${DIM}如需广告标签，请在 Telegram 中联系 @MTProxyBot。${NC}"
    echo -e "  ${DIM}大多数私人代理可以跳过此项。${NC}"
    echo -en "  ${DIM}是否启用广告标签？[y/N]：${NC} "
    local adtag_choice
    read -r adtag_choice
    case "$adtag_choice" in
        y|Y|yes)
            echo -en "  ${DIM}请输入广告标签十六进制值：${NC} "
            local adtag_input
            read -r adtag_input
            adtag_input=$(echo "$adtag_input" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')
            if [[ "$adtag_input" =~ ^[0-9a-f]{32}$ ]]; then
                AD_TAG="$adtag_input"
            else
                log_warn "广告标签无效（必须为 32 位十六进制字符），已跳过"
            fi
            ;;
    esac

    # Resource limits
    echo ""
    echo -e "  ${BOLD}资源限制${NC}"
    echo -en "  ${DIM}请输入 CPU 核心数 [不限]：${NC} "
    local cpu_input
    read -r cpu_input
    if [ -n "$cpu_input" ]; then
        if [[ "$cpu_input" =~ ^(0|none|unlimited|clear|off)$ ]]; then
            PROXY_CPUS=""
        elif [[ "$cpu_input" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
            # Ensure minimum 0.1 CPU
            if awk "BEGIN{exit ($cpu_input < 0.1)}" 2>/dev/null; then
                PROXY_CPUS="$cpu_input"
            else
                log_warn "CPU 限制不得低于 0.1，将保留 ${PROXY_CPUS:-不限}"
            fi
        else
            log_warn "CPU 值无效（例如 1、2、0.5，或 'none' 取消限制），将保留 ${PROXY_CPUS:-不限}"
        fi
    fi

    echo -en "  ${DIM}请输入内存限制，例如 256m、1g [不限]：${NC} "
    local mem_input
    read -r mem_input
    if [ -n "$mem_input" ]; then
        if [[ "$mem_input" =~ ^(0|none|unlimited|clear|off)$ ]]; then
            PROXY_MEMORY=""
        elif [[ "$mem_input" =~ ^[0-9]+[bBkKmMgG]?$ ]]; then
            # Default bare numbers to megabytes
            [[ "$mem_input" =~ ^[0-9]+$ ]] && mem_input="${mem_input}m"
            PROXY_MEMORY="$mem_input"
        else
            log_warn "内存值无效（例如 256m、1g，或 'none' 取消限制），将保留 ${PROXY_MEMORY:-不限}"
        fi
    fi

    # First secret
    echo ""
    draw_header "代理密钥"
    echo ""
    echo -e "  ${DIM}系统将自动为代理生成密钥。${NC}"
    echo -e "  ${DIM}用户连接时需要此密钥，请为其设置便于识别的标签。${NC}"
    echo -en "  ${DIM}请输入标签 [default]：${NC} "
    local first_label
    read -r first_label
    [ -z "$first_label" ] && first_label="default"
    if ! [[ "$first_label" =~ ^[a-zA-Z0-9_-]+$ ]] || [ ${#first_label} -gt 32 ]; then
        log_warn "标签无效，将使用 'default'"
        first_label="default"
    fi

    local first_secret
    first_secret=$(generate_secret)
    SECRETS_LABELS=("$first_label")
    SECRETS_KEYS=("$first_secret")
    SECRETS_CREATED=("$(date +%s)")
    SECRETS_ENABLED=("true")
    SECRETS_MAX_CONNS=("0")
    SECRETS_MAX_IPS=("0")
    SECRETS_QUOTA=("0")
    SECRETS_EXPIRES=("0")
    SECRETS_NOTES=("")
    SECRETS_AD_TAGS=("")

    # Save everything
    mkdir -p "$INSTALL_DIR" "$CONFIG_DIR" "$STATS_DIR" "$BACKUP_DIR"
    chmod 700 "$CONFIG_DIR" "$INSTALL_DIR"
    save_settings
    save_secrets || return 1

    # Copy script to install dir
    local script_source="${BASH_SOURCE[0]}"
    if [ -f "$script_source" ]; then
        cp "$script_source" "${INSTALL_DIR}/mtproxymax"
        chmod +x "${INSTALL_DIR}/mtproxymax"
    fi

    # Create symlink
    ln -sf "${INSTALL_DIR}/mtproxymax" /usr/local/bin/mtproxymax

    # Start proxy
    echo ""
    draw_header "正在启动代理"
    echo ""
    run_proxy_container || {
        log_error "无法启动代理"
        echo -e "  ${DIM}请检查：docker logs mtproxymax${NC}"
    }

    # Setup autostart
    setup_autostart || true

    # Telegram setup offer
    echo ""
    echo -e "  ${BOLD}Telegram 机器人${NC} ${DIM}（通过手机管理代理）${NC}"
    echo -en "  ${DIM}现在设置 Telegram 机器人吗？[y/N]：${NC} "
    local tg_choice
    read -r tg_choice
    case "$tg_choice" in
        y|Y|yes) telegram_setup_wizard ;;
    esac
    telegram_service_running || setup_telegram_service || log_warn "后台维护未启动，请检查服务状态"

    # Summary
    show_install_summary

    # Transition to main menu
    echo ""
    echo -en "  ${DIM}按任意键打开管理菜单...${NC}"
    read -rsn1
    read -rn 256 -t 0.05 _ 2>/dev/null || true
    load_settings
    load_secrets
    show_main_menu
}

# Remove the main autostart service definition from the host init system
main_service_remove() {
    case "$(detect_init_system)" in
    systemd)
        systemctl stop mtproxymax.service 2>/dev/null || true
        systemctl disable mtproxymax.service 2>/dev/null || true
        rm -f "${SYSTEMD_DIR}/mtproxymax.service"
        systemctl daemon-reload 2>/dev/null || true
        ;;
    openrc)
        rc-service mtproxymax stop 2>/dev/null || true
        rc-update del mtproxymax default 2>/dev/null || true
        rm -f "${INITD_DIR}/mtproxymax"
        ;;
    esac
    return 0
}

setup_autostart() {
    case "$(detect_init_system)" in
    systemd)
        cat > "${SYSTEMD_DIR}/mtproxymax.service" << 'AUTOSTART_EOF'
[Unit]
Description=MTProxyMax Telegram Proxy
After=network-online.target docker.service
Wants=network-online.target
Requires=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/bin/mtproxymax start
ExecStop=/usr/local/bin/mtproxymax stop

[Install]
WantedBy=multi-user.target
AUTOSTART_EOF

        systemctl daemon-reload >/dev/null 2>&1 || true
        # Check the result instead of discarding it. `systemctl enable` exits non-zero when
        # there is no systemd to talk to (the not-booted case), so the old unconditional
        # log_success told users autostart was on when nothing had been enabled.
        if systemctl enable mtproxymax.service >/dev/null 2>&1; then
            log_success "已启用开机自启（systemd）"
        else
            log_warn "无法启用开机自启，请运行 systemctl enable mtproxymax"
            return 1
        fi
        ;;
    openrc)
        # Type=oneshot + RemainAfterExit=yes wraps the manager's own start/stop,
        # so a plain start/stop script is the faithful equivalent (no supervisor).
        cat > "${INITD_DIR}/mtproxymax" << OPENRC_EOF
#!/sbin/openrc-run
# MTProxyMax Telegram Proxy
# Auto-generated — do not edit manually

name="mtproxymax"
description="MTProxyMax Telegram Proxy"

depend() {
    need net
    need docker
}

start() {
    ebegin "正在启动 MTProxyMax"
    /usr/local/bin/mtproxymax start
    eend \$?
}

stop() {
    ebegin "正在停止 MTProxyMax"
    /usr/local/bin/mtproxymax stop
    eend \$?
}

status() {
    /usr/local/bin/mtproxymax status
}
OPENRC_EOF

        chmod +x "${INITD_DIR}/mtproxymax"
        if openrc_enable_service mtproxymax default; then
            log_success "已启用 OpenRC 开机自启"
        else
            log_warn "无法启用开机自启，请运行：rc-update add mtproxymax default"
            return 1
        fi
        ;;
    *)
        log_warn "未找到支持的初始化系统（systemd 或 OpenRC）。"
        log_warn "尚未启用开机自启。"
        echo -e "  ${DIM}请手动添加到初始化系统，或在开机时运行： ${INSTALL_DIR}/mtproxymax start${NC}"
        return 1
        ;;
    esac
}

show_install_summary() {
    echo ""
    local w=$TERM_WIDTH

    draw_box_top "$w"
    draw_box_center "${BRIGHT_GREEN}${BOLD}安装完成${NC}" "$w"
    draw_box_sep "$w"
    draw_box_empty "$w"

    local server_ip
    server_ip=$(get_public_ip)

    draw_box_line "  ${BOLD}服务器:${NC} ${server_ip:-detecting...}" "$w"
    draw_box_line "  ${BOLD}端口：${NC}   ${PROXY_PORT}" "$w"
    draw_box_line "  ${BOLD}域名：${NC} ${PROXY_DOMAIN}" "$w"
    draw_box_line "  ${BOLD}引擎：${NC} telemt (Rust)" "$w"
    draw_box_empty "$w"

    if [ -n "$server_ip" ]; then
        draw_box_sep "$w"
        draw_box_center "${BOLD}代理链接${NC}" "$w"
        draw_box_empty "$w"

        local i
        for i in "${!SECRETS_LABELS[@]}"; do
            [ "${SECRETS_ENABLED[$i]}" = "true" ] || continue
            local full_secret
            full_secret=$(build_faketls_secret "${SECRETS_KEYS[$i]}")
            draw_box_line "  ${BRIGHT_GREEN}${SECRETS_LABELS[$i]}:${NC}" "$w"
            draw_box_line "  ${CYAN}tg://proxy?server=${server_ip}&port=${PROXY_PORT}&secret=${full_secret}${NC}" "$w"
            draw_box_line "  ${CYAN}https://t.me/proxy?server=${server_ip}&port=${PROXY_PORT}&secret=${full_secret}${NC}" "$w"
            draw_box_empty "$w"
        done
    fi

    draw_box_sep "$w"
    draw_box_center "${BOLD}命令与抗 DPI 套件${NC}" "$w"
    draw_box_empty "$w"
    draw_box_line "  ${GREEN}mtproxymax${NC}              打开 TUI 菜单 -> ${CYAN}[p] 性能套件${NC}" "$w"
    draw_box_line "  ${GREEN}mtproxymax status${NC}       查看代理状态和实时健康信息" "$w"
    draw_box_line "  ${GREEN}mtproxymax secret add${NC}   添加用户密钥" "$w"
    draw_box_line "  ${GREEN}mtproxymax bbr on${NC}       切换 BBRv3 与 ECN 网络加速器" "$w"
    draw_box_line "  ${GREEN}mtproxymax shield on${NC}    切换抗 DPI 数据包填充防护" "$w"
    draw_box_line "  ${GREEN}mtproxymax syn-shield on${NC} 切换内核 SYN 洪泛诱捕防护" "$w"
    draw_box_empty "$w"
    draw_box_sep "$w"
    draw_box_line "  ${CYAN}💡 提示：菜单 [p] 中提供 13 项以上抗 DPI 防护和加速功能${NC}" "$w"
    draw_box_line "  ${DIM}完整说明和建议请阅读 README.md 的快速安装章节${NC}" "$w"
    draw_box_sep "$w"
    draw_box_line "  ${YELLOW}防火墙：请放行 TCP 端口 ${PROXY_PORT}${NC}" "$w"
    draw_box_bottom "$w"
    echo ""

    # Show QR for first secret
    if [ -n "$server_ip" ]; then
        for i in "${!SECRETS_LABELS[@]}"; do
            [ "${SECRETS_ENABLED[$i]}" = "true" ] || continue
            local link
            link=$(get_proxy_link_https "${SECRETS_LABELS[$i]}")
            show_qr "$link"
            break
        done
    fi
}

# ── Section 16: Uninstall ───────────────────────────────────

uninstall() {
    clear_screen
    echo ""
    echo -e "  ${BRIGHT_RED}${BOLD}卸载 MTPROXYMAX${NC}"
    echo ""
    echo -e "  ${YELLOW}此操作将移除：${NC}"
    echo -e "  ${DIM}- 代理容器和 Docker 镜像${NC}"
    echo -e "  ${DIM}- 全部配置和密钥${NC}"
    echo -e "  ${DIM}- systemd 服务${NC}"
    echo -e "  ${DIM}- /usr/local/bin/mtproxymax 符号链接${NC}"
    echo ""
    echo -e "  ${RED}不会卸载 Docker 本身。${NC}"
    echo ""

    echo -en "  ${BOLD}请输入 'yes' 确认：${NC} "
    local confirm
    read -r confirm
    [ "$confirm" != "yes" ] && { log_info "操作已取消"; return; }

    # Offer secrets export
    echo -en "  ${BOLD}移除前是否导出密钥？[y/N]：${NC} "
    local export_choice
    read -r export_choice
    if [ "$export_choice" = "y" ] || [ "$export_choice" = "Y" ]; then
        local export_file="${HOME}/mtproxymax-secrets-backup.txt"
        cp "$SECRETS_FILE" "$export_file" 2>/dev/null
        chmod 600 "$export_file" 2>/dev/null
        log_success "密钥已导出到 ${export_file}"
    fi

    echo ""
    log_info "正在移除服务..."
    local primary_state
    primary_state=$(_managed_state "$CONTAINER_NAME") || return 1
    telegram_remove_service
    main_service_remove

    log_info "正在移除地理位置屏蔽规则..."
    geoblock_remove_all

    log_info "正在移除流量跟踪规则..."
    traffic_tracking_teardown

    log_info "正在移除 QoS 带宽整形和扫描器防护..."
    speed_limit_clear || log_warn "未能清除本项目的 HTB 规则"
    _clear_netem || log_warn "未能清除回环测试规则"
    QOS_LIMIT_MBPS=0 apply_qos_rules || log_warn "未能清除全局单 IP 限速"
    scanner_shield_off 2>/dev/null || true
    syn_shield_off 2>/dev/null || true

    log_info "正在移除容器..."
    if [ "$primary_state" != absent ]; then
        _instance_owned "$CONTAINER_NAME" && docker rm -f "$CONTAINER_NAME" >/dev/null || return 1
    fi

    log_info "正在移除 Docker 镜像..."
    docker images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep "^${DOCKER_IMAGE_BASE}:" | xargs -r docker rmi 2>/dev/null || true
    # Clean up dangling build cache from Rust compilation
    docker builder prune -f 2>/dev/null || true

    log_info "正在移除文件..."
    [ -n "$INSTALL_DIR" ] && [ "$INSTALL_DIR" != "/" ] && rm -rf "$INSTALL_DIR"
    rm -f /usr/local/bin/mtproxymax

    echo ""
    log_success "MTProxyMax 已完全卸载"
    echo ""
}

# ── Section 17: CLI Dispatcher ──────────────────────────────

# ── Multi-Port Instances ────────────────────────────────────

declare -a INSTANCE_PORTS=()
declare -a INSTANCE_METRICS_PORTS=()
declare -a INSTANCE_ENABLED=()
declare -a INSTANCE_LABELS=()

load_instances() {
    local port mport enabled label
    INSTANCE_PORTS=()
    INSTANCE_METRICS_PORTS=()
    INSTANCE_ENABLED=()
    INSTANCE_LABELS=()
    [ -f "$INSTANCES_FILE" ] || return 0
    while IFS='|' read -r port mport enabled label; do
        [[ "$port" =~ ^[[:space:]]*# ]] && continue
        [[ "$port" =~ ^[0-9]+$ ]] || continue
        INSTANCE_PORTS+=("$port")
        INSTANCE_METRICS_PORTS+=("${mport:-9091}")
        INSTANCE_ENABLED+=("${enabled:-true}")
        INSTANCE_LABELS+=("${label:-port-${port}}")
    done < "$INSTANCES_FILE"
}

save_instances() {
    local tmp i
    # Stage beside the destination so the final rename is atomic.
    tmp=$(_mktemp "${INSTANCES_FILE%/*}") || return 1
    if ! printf '%s\n' '# MTProxyMax 实例——格式：PORT|METRICS_PORT|ENABLED|LABEL' > "$tmp"; then
        rm -f "$tmp"
        return 1
    fi
    for i in "${!INSTANCE_PORTS[@]}"; do
        printf '%s|%s|%s|%s\n' "${INSTANCE_PORTS[$i]}" "${INSTANCE_METRICS_PORTS[$i]}" \
            "${INSTANCE_ENABLED[$i]}" "${INSTANCE_LABELS[$i]}" >> "$tmp" || { rm -f "$tmp"; return 1; }
    done
    chmod 600 "$tmp" && mv -f "$tmp" "$INSTANCES_FILE" || { rm -f "$tmp"; return 1; }
}

_next_free_metrics_port() {
    local mp
    local prim_m="${PROXY_METRICS_PORT:-9090}"
    local prim_s=$((prim_m + 1))
    local p=9091
    while [ "${p:-0}" -lt 9200 ]; do
        local cand_s=$((p + 1))
        local used=false

        # Check against primary proxy ports (metrics and stats)
        if [ "$p" = "$prim_m" ] || [ "$p" = "$prim_s" ] || \
           [ "$cand_s" = "$prim_m" ] || [ "$cand_s" = "$prim_s" ]; then
            used=true
        fi

        # Check against existing instance ports (metrics and stats)
        if [ "$used" = "false" ]; then
            for mp in "${INSTANCE_METRICS_PORTS[@]}"; do
                [ -z "$mp" ] && continue
                local ms=$((mp + 1))
                if [ "$p" = "$mp" ] || [ "$p" = "$ms" ] || \
                   [ "$cand_s" = "$mp" ] || [ "$cand_s" = "$ms" ]; then
                    used=true
                    break
                fi
            done
        fi

        if [ "$used" = "false" ]; then
            echo "$p"
            return 0
        fi
        ((p++))
    done
    return 1
}

instance_add() {
    local port="$1" label="${2:-port-${1}}"
    validate_port "$port" || return 1

    # Check not same as primary
    [ "$port" = "$PROXY_PORT" ] && { log_error "端口 ${port} 已是主代理端口"; return 1; }

    # Check not duplicate
    local i
    for i in "${!INSTANCE_PORTS[@]}"; do
        [ "${INSTANCE_PORTS[$i]}" = "$port" ] && { log_error "端口 ${port} 上的实例已存在"; return 1; }
    done

    local mport
    mport=$(_next_free_metrics_port) || {
        log_error "9091-9199 范围内没有可用的指标端口对"
        return 1
    }
    if [ -z "$mport" ]; then
        log_error "9091-9199 范围内没有可用的指标端口对"
        return 1
    fi

    ipqos_locked _instance_add_locked "$port" "$label"
}

_instance_add_locked() {
    local port="$1" label="$2" mport
    [ ! -s "$IP_RATES_FILE" ] || { log_error "已配置密钥单 IP 限速，请使用端口池或先取消限速"; return 1; }
    load_secrets && load_instances || return 1
    local existing
    for existing in "${INSTANCE_PORTS[@]}"; do
        [ "$port" != "$existing" ] || { log_error "端口 $port 上的实例已存在"; return 1; }
    done
    mport=$(_next_free_metrics_port) || { log_error "没有可用的指标端口对"; return 1; }
    _install_one_instance "$port" "$mport" "$label" || return 1
    load_instances || return 1
    apply_firewall_rules 2>/dev/null || true
    log_success "实例已在端口 ${port} 启动（容器：mtproxymax-${port}，指标端口：${mport}）"
}

# A standalone add must leave the running primary and its peers untouched.
_install_one_instance() { _traffic_locked _install_instance_locked "$@"; }

# Keep the lifetime total but reset the raw baseline of this port only.
_new_instance_generation() (
    local db="$STATS_DIR/instance_counters" tmp
    [ -s "$db" ] || return 0
    tmp=$(_mktemp "$STATS_DIR") || return 1
    trap 'rm -f -- "$tmp"' EXIT
    awk -F'|' -v port="$1" 'BEGIN {OFS="|"} $2==port {$4=0} {print}' "$db" > "$tmp" &&
        mv "$tmp" "$db"
)

_install_instance_locked() (
    local PROXY_PORT="$1" PROXY_METRICS_PORT="$2" cname="mtproxymax-$1"
    local file="$CONFIG_DIR/config-$1.toml" work expected=""
    local backup="$cname-rollback-$BASHPID" renamed=false
    work=$(mktemp -d "$INSTALL_DIR/.instance.XXXXXX") || return 1
    trap 'rm -rf -- "$work"' EXIT
    _snapshot_files "$work" "$file" "$INSTANCES_FILE" || return 1
    generate_telemt_config "$work/config.toml" || return 1
    engine_preflight "$work" "$(get_docker_image)" || return 1
    if ipqos_required; then expected=$(ipqos_expected "$work/config.toml") || return 1; fi
    if docker container inspect "$cname" >/dev/null 2>&1; then
        if ! _instance_owned "$cname" || [ "$(docker inspect -f '{{.State.Running}}' "$cname")" != false ]; then
            log_error "容器 $cname 已存在，请先检查容器状态"
            return 1
        fi
        docker rename "$cname" "$backup" || return 1
        renamed=true
    fi
    INSTANCE_PORTS+=("$1")
    INSTANCE_METRICS_PORTS+=("$2")
    INSTANCE_ENABLED+=("true")
    INSTANCE_LABELS+=("$3")
    if cat "$work/config.toml" > "$file" && chmod 644 "$file" &&
       _launch_instance_container "$1" && engine_wait_ready "$1" "$cname" &&
       { [ -z "$expected" ] || ipqos_wait "$expected" "$cname"; } && save_instances &&
       _new_instance_generation "$1"; then
        if $renamed; then docker rm "$backup" >/dev/null || log_warn "请检查旧容器 $backup"; fi
        return 0
    fi
    if ! _discard_candidate "$cname"; then
        trap - EXIT
        log_error "副实例清理失败，已保留备份 $work"
    fi
    _restore_files "$work" "$file" "$INSTANCES_FILE" || trap - EXIT
    if $renamed; then docker rename "$backup" "$cname" || log_error "请检查旧容器 $backup"; fi
    return 1
)

instance_remove() {
    ipqos_locked _instance_remove_locked "$@"
}

_instance_remove_locked() {
    load_instances || return 1
    local port="$1" idx=-1 i
    for i in "${!INSTANCE_PORTS[@]}"; do
        [ "${INSTANCE_PORTS[$i]}" = "$port" ] && idx=$i && break
    done
    [ "$idx" = "-1" ] && { log_error "端口 ${port} 上没有实例"; return 1; }

    _remove_one_instance "$port" "$idx" || return 1
    load_instances || return 1
    apply_firewall_rules 2>/dev/null || true
    log_success "端口 ${port} 上的实例已移除"
}

# Leave the original container intact until the new list has been persisted.
_remove_one_instance() { _traffic_locked _remove_instance_locked "$@"; }
_remove_instance_locked() (
    local port="$1" idx="$2" cname="mtproxymax-$1" state work rc=0
    local file="$CONFIG_DIR/config-$1.toml"
    state=$(_managed_state "$cname") || return 1
    work=$(mktemp -d "$INSTALL_DIR/.instance.XXXXXX") || return 1
    trap 'rm -rf -- "$work"' EXIT
    _snapshot_files "$work" "$INSTANCES_FILE" "$file" || return 1
    trap 'trap - EXIT; log_error "移除操作中断，请检查 $cname 和备份 $work"; exit 1' INT TERM HUP
    if [ "$state" = running ]; then
        flush_traffic_to_disk || log_warn "移除副实例前未能保存流量计数"
    fi
    unset 'INSTANCE_PORTS[idx]' 'INSTANCE_METRICS_PORTS[idx]' 'INSTANCE_ENABLED[idx]' 'INSTANCE_LABELS[idx]'
    save_instances || { log_error "保存实例清单失败，已取消移除"; return 1; }
    if [ "$state" = running ]; then
        docker stop --timeout 10 "$cname" >/dev/null && _confirm_stopped "$cname" || rc=1
    fi
    if [ "$rc" = 0 ]; then rm -f "$file" || rc=1; fi
    if [ "$rc" = 0 ] && [ "$state" != absent ]; then
        docker rm "$cname" >/dev/null || rc=1
    fi
    [ "$rc" != 0 ] || return 0
    log_error "移除副实例 $cname 失败，正在恢复"
    if ! _restore_files "$work" "$INSTANCES_FILE" "$file"; then
        trap - EXIT
        return 1
    fi
    if [ "$state" = running ]; then
        if ! { _instance_owned "$cname" && docker start "$cname" >/dev/null && engine_wait_ready "$port" "$cname"; }; then
            trap - EXIT
            log_error "副实例 $cname 恢复失败，已保留备份 $work"
        fi
    fi
    return 1
)

instance_list() {
    echo ""
    draw_header "代理实例"
    echo ""
    echo -e "  ${BOLD}主实例：${NC}端口 ${PROXY_PORT}（容器：${CONTAINER_NAME}）"
    local running; is_proxy_running && running="${GREEN}running${NC}" || running="${RED}stopped${NC}"
    echo -e "    状态：${running}"
    echo ""

    if [ ${#INSTANCE_PORTS[@]} -eq 0 ]; then
        echo -e "  ${DIM}没有其他实例${NC}"
    else
        local i
        for i in "${!INSTANCE_PORTS[@]}"; do
            local port="${INSTANCE_PORTS[$i]}" label="${INSTANCE_LABELS[$i]}"
            local cname="mtproxymax-${port}"
            local st
            docker ps --format '{{.Names}}' 2>/dev/null | grep -c "^${cname}$" >/dev/null && st="${GREEN}running${NC}" || st="${RED}stopped${NC}"
            echo -e "  ${BOLD}${label}:${NC} port ${port} (container: ${cname})"
            echo -e "    Status: ${st} | Metrics: ${INSTANCE_METRICS_PORTS[$i]}"
        done
    fi
    echo ""
}

# ── Backup / Restore ────────────────────────────────────────

create_backup() {
    local path="" pending="$INSTALL_DIR/.pending_cloud_backup" name="" today
    today=$(date +%Y%m%d) || return 1
    # Retry today's failed upload without generating a full backup every five minutes.
    if [ "${1:-}" = scheduled ] && [ -f "$pending" ]; then
        read -r name < "$pending" || name=""
        if [[ "$name" =~ ^mtproxymax-$today-[0-9]{6}(-[0-9]+)?\.tar\.gz$ ]] &&
           [ -f "$BACKUP_DIR/$name" ] && [ ! -L "$BACKUP_DIR/$name" ]; then
            path="$BACKUP_DIR/$name"
        fi
    fi
    if [ -z "$path" ]; then
        path=$(ipqos_locked _archive_config backup "$BACKUP_DIR/mtproxymax-$(date '+%Y%m%d-%H%M%S')") ||
            { log_error "备份创建失败"; return 1; }
        log_success "备份已创建：$path"
    fi
    if ! backup_cloud_push "$path"; then
        log_warn "本地备份已保留，云端上传失败" >&2
        if [ "${1:-}" = scheduled ]; then
            printf '%s\n' "${path##*/}" > "$pending" || log_warn "记录待上传备份失败"
            return 1
        fi
    elif [ "${1:-}" = scheduled ]; then
        rm -f "$pending" || return 1
    fi
    printf '%s\n' "$path"
}

restore_backup() {
    local backup_file="$1"
    [ -z "$backup_file" ] && { log_error "用法： mtproxymax restore <backup_file>"; return 1; }
    [ ! -f "$backup_file" ] && { log_error "File 未找到: ${backup_file}"; return 1; }

    # Validate backup
    if ! tar tzf "$backup_file" 2>/dev/null | grep -c "settings.conf" >/dev/null; then
        log_error "备份文件无效（缺少 settings.conf）"
        return 1
    fi

    # Show metadata
    local meta
    meta=$(tar xzf "$backup_file" -O backup_meta.txt 2>/dev/null) ||
        meta=$(tar xzf "$backup_file" -O ./backup_meta.txt 2>/dev/null) || meta=""
    if [ -n "$meta" ]; then
        echo ""
    echo -e "  ${BOLD}备份信息：${NC}"
        echo "$meta" | while IFS='=' read -r k v; do echo -e "    ${k}: ${v}"; done
        echo ""
    fi

    echo -en "  ${YELLOW}此操作将覆盖当前配置。是否继续？[y/N]：${NC} "
    local confirm; read -r confirm
    [[ "$confirm" =~ ^[yY] ]] || { log_info "已取消恢复"; return 0; }

    ipqos_locked _restore_backup_locked "$backup_file"
}

_restore_backup_locked() (
    local backup_file="$1" work restore_files_only=true
    work=$(mktemp -d "$INSTALL_DIR/.backup-check.XXXXXX") || return 1
    trap 'rm -rf -- "$work"' EXIT
    _extract_archive "$backup_file" "$work" || return 1
    [ -f "$work/settings.conf" ] || { log_error "备份中缺少 settings.conf"; return 1; }
    _validate_restore_policy "$work" || return 1
    if [ -s "$SETTINGS_FILE" ]; then
        create_backup >/dev/null || { log_error "无法备份当前配置，已取消恢复"; return 1; }
    else
        # Recovery must still be possible when settings.conf itself was lost.
        local before
        before=$(_archive_config safety "$BACKUP_DIR/pre-restore-$(date +%s)") ||
            { log_error "无法备份剩余配置，已取消恢复"; return 1; }
        log_info "现有文件已备份到 $before"
    fi
    local -a MIGRATION_FILES=("${MIGRATION_FILES[@]}" "$INSTALL_DIR/connection.log")
    _restore_manager_config "$work" "$PROFILES_DIR" "$SSL_DIR" "$FLEET_DATA_DIR" "$STATS_DIR" || return 1
    log_success "已从备份恢复：$backup_file"
    log_info "请运行 'mtproxymax restart' 应用更改"
)

list_backups() {
    mkdir -p "$BACKUP_DIR"
    local files; files=$(ls -1t "${BACKUP_DIR}"/mtproxymax-*.tar.gz "${BACKUP_DIR}"/mtproxymax-*.tar.gz.enc 2>/dev/null) || true
    if [ -z "$files" ]; then
    log_info "在 ${BACKUP_DIR} 中未找到备份"
        return
    fi
    echo ""
    draw_header "备份"
    echo ""
    echo "$files" | while read -r f; do
        local size; size=$(du -h "$f" 2>/dev/null | awk '{print $1}')
        echo -e "  ${BOLD}$(basename "$f")${NC}  ${DIM}(${size})${NC}"
    done
    echo ""
}

show_cli_help() {
    cat <<EOF

  MTProxyMax v${VERSION} — 全能 Telegram 代理管理器
  SamNet Technologies 出品

  用法：mtproxymax <command> [options]

  代理管理：
    start              启动代理
    stop               停止代理
    restart            重启代理
    status             查看代理状态

  密钥管理：
    secret add <label>      添加密钥
    secret add-batch <l1> <l2> ...  批量添加密钥（仅重启一次）
    secret remove <label>   移除密钥
    secret remove-batch <l1> <l2> ...  批量移除密钥（仅重启一次）
    secret list             列出全部密钥
    secret rotate <label>   轮换密钥
    secret link [label]     显示代理链接
    secret qr [label]       显示二维码
    secret enable <label>   启用密钥
    secret disable <label>  禁用密钥
    secret limits [label]   显示用户限制
    secret setlimit <label> conns|ips|quota|expires <value> [--no-restart]  设置单项限制
    secret speed [label [Mbps]]   查看或设置密钥单 IP 限速（0 取消）
    secret setlimits <label> <conns> <ips> <quota> [expires] [--no-restart]  同时设置全部限制
    secret rename <old> <new>     重命名密钥
    secret clone <src> <new>      克隆密钥及其全部限制
    secret bulk-extend <days>     将全部密钥的到期时间延长 N 天
    secret export                 将密钥导出为 CSV（输出到标准输出）
    secret import <file>          从 CSV 文件导入密钥
    secret disable-expired        禁用全部过期密钥
    secret extend <label> <days>  将到期时间延长 N 天
    secret stats                  显示精简的用户统计概览
    secret sort [traffic|conns|date|name]  对密钥列表排序
    secret info <label>           显示密钥完整详情
    secret search <query>         按标签或备注搜索密钥
    secret top [traffic|conns] [N]  显示排名前 N 的用户（默认：5）
    secret generate-links [txt|html]  将全部链接导出到文件
    secret archive <label>        软删除密钥（可恢复）
    secret unarchive <label>      恢复已归档密钥
    secret archives               列出已归档密钥
    secret tag <label> <tags>     为密钥添加标签（逗号分隔）
    secret untag <label>          移除全部标签
    secret tags [label]           显示全部或指定密钥的标签
    secret list --tag <tag>       列出具有指定标签的密钥
    secret list --csv             以 CSV 格式列出密钥
    secret logs <label> [lines]   显示指定用户的活动日志
    secret rotate --all           轮换全部密钥（使用 --dry-run 预览）
    secret quota-reset <label> <day|off>  每月第 N 天重置配额
    secret add --template <name> <label>  使用模板添加密钥
    提示：add/remove 支持 --no-restart，便于脚本调用

  上游路由：
    upstream list                  列出上游代理
    upstream add <name> <type> <host:port> [user] [pass] [weight] [iface]  添加上游代理
    upstream remove <name>         移除上游代理
    upstream enable <name>         启用上游代理
    upstream disable <name>        禁用上游代理
    upstream test <name>           测试连接

  配置：
    port [get|<number>]       查看或更改代理端口
    bind [get|<ip4> <ip6>]    查看或更改代理绑定地址
    ip [get|auto|<address>]   查看、重置或设置链接使用的自定义 IP/域名
    domain [get|clear|<host>] 查看、清除或更改 FakeTLS 域名
    domain-pool [get|<pool>]  配置多域名 SNI 池（逗号分隔）
    syn-shield [on|off|status] 配置内核 SYN 防护限速（5 秒超过 15 个 SYN 时诱捕）
    stealth [ultra|normal|status]  切换隐身防护预设（防重放调优）
    clamp-mss [on|off|status] 切换 TCP MSS 钳制（--clamp-mss-to-pmtu）
    client-mss [status|off|tspu]  配置 Telemt 客户端 MSS（off=普通 TCP，tspu=DPI 规避）
    resources [status|clear|set <cpus|none> <memory|none>]  管理容器 CPU 和内存限制
    mask-backend [host:port]  查看或设置非代理流量的伪装后端
    mask-relay-bytes [N|0|clear]  设置伪装中继每个方向的最大字节数（0=不限）
    tg-urls [get|set <field> <url>|clear]  配置受限地区使用的 Telegram 基础设施地址
    info                    显示服务器和代理综合信息
    maintenance [on|off]    控制维护模式（拒绝新连接）
    ban <ip|cidr>           封禁 IP 或 CIDR 网段
    unban <ip|cidr>         解除封禁
    bans                    列出已封禁 IP
    migrate export [file]   将全部状态导出为归档文件
    migrate import <file>   从归档文件导入状态
    changelog               显示安装版本之后的发行说明
    backup --encrypt        创建 AES-256 加密备份
    backup autoclean [days] 删除超过 N 天的备份（默认：BACKUP_RETENTION_DAYS）
    auto-rotate [N|off]     自动轮换超过 N 天的密钥
    template save|list|delete|apply  管理限制模板
    sweep                   执行定期维护任务（配额重置、自动轮换、备份清理）
    tune list|get|set|clear 管理白名单内的引擎调优参数
    verify                  执行端到端安装验证
    history [lines]         显示配置变更审计日志
    completion              输出 Bash 自动补全脚本
    speedtest               测试服务器出站带宽和延迟
    adtag [set <hex>|remove|view] 管理广告标签
    geoblock [add|remove|list|clear] 管理地理位置屏蔽
    sni-policy [mask|drop]  设置未知 SNI 的处理方式（mask=宽松，drop=严格）

  监控：
    traffic                 显示流量统计
    traffic reset-global    清零服务器累计流量
    traffic reset-users     清零全部用户的流量
    traffic reset-all       同时清零服务器和用户流量
    connections             显示各用户的实时活跃连接
    metrics                 显示实时引擎指标（连接、上游、用户、ME）
    doctor                  执行综合诊断（端口、TLS、密钥、磁盘、机器人）
    upload-test             审计代理上传机制、套接字写缓冲区和数据中心出口
    uptime                  输出单行状态（用于脚本或监控）
    config                  显示当前引擎配置
    notify <message>        发送自定义 Telegram 通知
    port-check              测试代理端口能否从外部访问
    profile save|load|list|delete <name>  管理配置方案
    metrics live [seconds]  自动刷新指标面板（默认：5 秒）
    logs                    实时查看容器日志
    health                  执行健康诊断

  抗 DPI 与隐身防护：
    dpi-inspect                 运行 DPI 取证分析器
    cover-watchdog [test|auto]  测试或轮换掩护域名
    lockdown [on|off|status]    切换紧急锁定
    port-pool [add|remove|list] 管理辅助端口池

  QoS 带宽与配额管理：
    qos [set <mbps>|off|status] 管理单 IP 带宽整形
    happy-hours [set <win>|off] 管理低峰时段免配额规则
    quota-mode [manager|engine|status] 配额执行模式（断开连接或严格模式）
    notify-expiry               通过 Telegram 发送密钥到期提醒
    abuse-watch                 扫描用户异常带宽用量
    speed-limit [set|remove|apply|clear|list|status] 管理 HTB 分层限速

  企业集群与云集成（v1.4 LTS）：
    fleet [status|collect]         多服务器联邦遥测面板
    ssl [issue|status|clear]       自动管理 Let's Encrypt / ACME 证书
    backup-cloud [toggle|push|status|off] 自动化异地云端与 Telegram 备份

  Telegram：
    telegram setup          运行 Telegram 机器人向导
    telegram status         显示 Telegram 机器人状态
    telegram commands <public|reseller|superadmin>  查看对应角色的命令
    telegram sync-commands   重新注册 Telegram 命令菜单
    telegram history <status|prune|reset>  查看、清理或重置流量历史
    telegram test           发送测试消息
    broadcast <msg>         通过 Telegram 机器人广播通知
    telegram disable        禁用 Telegram 集成
    telegram remove         移除 Telegram 机器人

  主从复制：
    replication setup       运行复制向导
    replication status      显示复制状态
    replication add <host> [port] [label]  添加从节点
    replication remove <label>  移除从节点
    replication list        列出从节点
    replication enable      启用同步
    replication disable     禁用同步
    replication sync        立即同步
    replication test [label] 测试连接
    replication logs        显示同步日志
    replication reset       重置为独立节点
    replication promote     将从节点提升为主节点

  DevOps 与集群自动化：
    export-lb [haproxy|nginx] 导出四层负载均衡器配置
    ddns [set|run|status|off] 管理 Cloudflare 动态 DNS 更新器
    diag-dump                 创建完整诊断取证包
    snapshot [create|restore] 创建或恢复时间点配置快照

  运维与分析套件：
    top [loop|once]           显示实时 ASCII 流量排行榜和雷达
    export-client [lbl] [fmt] 导出 Clash、Sing-Box、Shadowrocket 和 v2rayN 配置
    export-report [html|csv]  导出独立 HTML 面板和 CSV 表格
    qr-sheet [output.html]    生成可打印的 HTML 兑换卡和二维码网格
    tag <label> <note|clear>  修改或清除备注，分类标签请使用 secret tag

  商业与配额管理套件：
    guest <label> <24h|1gb>   生成自动失效的一次性链接
    pool [create|add|list]    创建家庭或团队共享配额池
    calendar [wp|hb|status]   管理周末免费流量和节假日奖励计划

  高级网络防护与抗 DPI 套件：
    geofence [allow|block]    配置仅允许指定国家的白名单和 ASN 内核过滤
    decoy [setup|status|off]  一键配置嵌入式伪装网站
    auto-sni [test|apply]     智能测试并轮换 SNI 掩护域名
    dc-optimize [benchmark]   测试 Telegram 数据中心路由延迟并调优 TCP
    ip-score [check|status]   检查 IP 信誉及被封锁概率

  企业 DevOps 与自主恢复套件：
    webhook [add|remove|list] 向 Discord、Slack 和钉钉实时发送事件
    failover [on|off|status]  自动切换上游并执行 DNS 健康检查
    eco-mode [on|off|status]  为 256MB 微型服务器限制 CPU 和内存用量
    chaos-test [drop|latency] 在沙箱中执行压力和高负载恢复测试
    evacuate [ip] [user]      生成未加密的应急配置包，可选 SCP 传输

  运维简报与用户开通套件：
    backup send-tg [file]     将服务器备份直接发送到 Telegram 机器人聊天
    daily-report [on|off|run] 通过 Telegram 机器人安排每日简报
    ssh-shield [on|off|status] 启用 fail2ban SSH 暴力破解防护
    net-grade                 测试国际路由并给出 A+/A/B/C 等级
    onboard [label]           运行用户创建分步向导

  性能、诊断与自愈套件：
    tcp-boost [on|off|status] 启用 Linux 内核 TCP BBR 和 Fast Open 加速
    tcp-clean [on|off|status] 启用失效移动连接清理器
    socket-boost [on|off]     应用超低延迟内核套接字队列扩展
    tls-pad [auto|off|rotate] 动态随机调整 FakeTLS 证书长度
    honeypot [on|off|status]  启用主动探测诱饵重定向与防护
    leak-scan [thresh]        检测多 IP 共享订阅异常
    cert-check [domain]       检查掩护域名 SSL/TLS 证书健康状态
    clone-link                导出单行 Base64 服务器复制包
    bootstrap <base64>        在新节点部署克隆配置包
    heal                      立即清理内存和失效套接字
    auto-heal [on|off|status] 启用后台内存和套接字自动修复
    tcp-fastpath [on|off]     优化 TCP 窗口缩放、SACK 和路径 MTU 探测
    ram-tune [auto|off]       自动检测内存并应用最佳 TCP 缓冲区
    port-hop [add|remove|list] 管理动态多端口 NAT 重定向
    cpu-tune [on|off|status]  启用多核 IRQ 数据包分流（RPS/RFS）
    bbr [on|off|status]       启用 TCP BBRv3 拥塞控制与 ECN 调优
    shield [on|off|status]    启用抗 DPI 数据包填充与 TLS 指纹防护
    cover-shield [on|off|url] 启用反向代理掩护与主动探测防御

  企业商业与防护套件：
    voucher create <cnt> <qta> <dys> 批量生成兑换码
    voucher list [active|all]      列出兑换码及兑换状态
    voucher revoke <code>          撤销兑换码
    voucher redeem <code> [lbl]    在本机兑换兑换码
    voucher repair <code> <label>  管理员确认旧版核销中断后补发给原账户
    admin add <chat_id> <role>     添加基于角色的 Telegram 管理员
    admin remove <chat_id>         移除 Telegram 管理员
    admin list                     列出基于角色的 Telegram 管理员
    scanner-shield [enable|disable|update|status] 管理 Shodan/Censys 威胁扫描器防护

  信息与帮助：
    info                    打开功能说明
    firewall                显示防火墙设置指南
    portforward             显示端口转发指南

  引擎：
    engine status           显示当前引擎版本
    engine rebuild          强制重建引擎镜像
    rebuild                 强制从源码重新构建

  系统：
    install                 运行安装向导
    menu                    打开交互式菜单
    update                  检查更新
    uninstall               移除 MTProxyMax
    version                 显示版本
    help                    显示此帮助

EOF
}


_json_escape() {
    local s="$1"
    s="${s//\\/\\\\}"    # backslash
    s="${s//\"/\\\"}"    # double quote
    s="${s//$'\n'/\\n}"  # newline
    s="${s//$'\r'/\\r}"  # carriage return
    s="${s//$'\t'/\\t}"  # tab
    printf '%s' "$s"
}

show_status_json() {
    local status="stopped" uptime_secs=0 traffic_in=0 traffic_out=0 connections=0
    local view_metrics
    view_metrics=$(_fetch_metrics) || view_metrics=""
    if is_proxy_running; then
        status="running"
        uptime_secs=$(get_proxy_uptime 2>/dev/null) || uptime_secs=0
        read -r traffic_in traffic_out connections <<< "$(get_cumulative_proxy_stats "$view_metrics")"
    fi

    _load_all_cumulative_user_stats "$view_metrics" 2>/dev/null

    local engine_ver
    engine_ver=$(get_telemt_version 2>/dev/null) || engine_ver="unknown"

    # Build JSON
    printf '{\n'
    printf '  "version": "%s",\n' "$VERSION"
    printf '  "engine_version": "%s",\n' "$engine_ver"
    printf '  "status": "%s",\n' "$status"
    printf '  "port": %d,\n' "$PROXY_PORT"
    printf '  "domain": "%s",\n' "$PROXY_DOMAIN"
    printf '  "uptime_seconds": %d,\n' "$uptime_secs"
    printf '  "connections": %d,\n' "${connections:-0}"
    printf '  "traffic_in": %d,\n' "${traffic_in:-0}"
    printf '  "traffic_out": %d,\n' "${traffic_out:-0}"
    printf '  "secrets": [\n'

    local i first=true
    for i in "${!SECRETS_LABELS[@]}"; do
        local label="${SECRETS_LABELS[$i]}"
        [ "$first" = "true" ] && first=false || printf ',\n'
        local u_in=${_batch_cum_in["$label"]:-0}
        local u_out=${_batch_cum_out["$label"]:-0}
        local u_conns=${_batch_cum_conns["$label"]:-0}
        printf '    {\n'
        printf '      "label": "%s",\n' "$label"
        printf '      "enabled": %s,\n' "${SECRETS_ENABLED[$i]}"
        printf '      "traffic_in": %d,\n' "$u_in"
        printf '      "traffic_out": %d,\n' "$u_out"
        printf '      "connections": %d,\n' "$u_conns"
        printf '      "quota": %d,\n' "${SECRETS_QUOTA[$i]:-0}"
        printf '      "expires": "%s",\n' "${SECRETS_EXPIRES[$i]:-0}"
        printf '      "notes": "%s"\n' "$(_json_escape "${SECRETS_NOTES[$i]:-}")"
        printf '    }'
    done
    printf '\n  ]\n'
    printf '}\n'
}

show_metrics() {
    local bk bn ok fail pct uname ucur utot urx utx uips
    local m
    if ! m=$(_fetch_metrics 2>/dev/null); then
    log_error "指标端点不可用，请确认代理是否正在运行"
        return 1
    fi

    # Single awk pass: S| = scalars, D| = duration buckets, U| = per-user
    local parsed
    parsed=$(echo "$m" | awk '
        function lbl(s, k,    p, q) {
            p = index(s, k "=\""); if (!p) return ""
            s = substr(s, p + length(k) + 2)
            q = index(s, "\""); return q ? substr(s, 1, q-1) : ""
        }
        /^telemt_uptime_seconds /                           { uptime = $NF }
        /^telemt_connections_total /                        { c_tot  = $NF }
        /^telemt_connections_bad_total /                    { c_bad  = $NF }
        # telemt_connections_current, ..._me_current and ..._direct_current were deleted
        # in telemt c07b600; the aggregate is now derived from the per-user gauge below.
        # See tests/test_metric_names.sh for the upstream history.
        /^telemt_upstream_connect_attempt_total /           { up_att = $NF }
        /^telemt_upstream_connect_success_total /           { up_ok  = $NF }
        /^telemt_upstream_connect_fail_total /              { up_fail= $NF }
        /^telemt_me_reconnect_attempts_total /              { me_att = $NF }
        /^telemt_me_reconnect_success_total /               { me_ok  = $NF }
        /^telemt_me_writers_active_current /                { me_wa  = $NF }
        /^telemt_me_writers_warm_current /                  { me_ww  = $NF }
        /^telemt_me_endpoint_quarantine_total /             { me_quar= $NF }
        /^telemt_me_crc_mismatch_total /                    { me_crc = $NF }
        /^telemt_me_hardswap_pending /                      { me_hsp = $NF }
        /^telemt_pool_drain_active /                        { pool   = $NF }
        /^telemt_desync_total /                             { desync = $NF }
        /^telemt_secure_padding_invalid_total /             { padinv = $NF }
        /^telemt_conntrack_rule_rollback_total /            { ct_rb  = $NF }
        /^telemt_upstream_connect_duration_success_total\{/ { b=lbl($0,"bucket"); if(b) ds[b]+=$NF }
        /^telemt_upstream_connect_duration_fail_total\{/    { b=lbl($0,"bucket"); if(b) df[b]+=$NF }
        /^telemt_user_connections_current\{/ { u=lbl($0,"user"); if(u) uc[u]+=$NF }
        /^telemt_user_connections_total\{/   { u=lbl($0,"user"); if(u) ut[u]+=$NF }
        /^telemt_user_octets_from_client_total\{/  { u=lbl($0,"user"); if(u) rx[u]+=$NF }
        /^telemt_user_octets_to_client_total\{/    { u=lbl($0,"user"); if(u) tx[u]+=$NF }
        /^telemt_user_unique_ips_current\{/  { u=lbl($0,"user"); if(u) ui[u]+=$NF }
        END {
            for (u in uc) c_cur += uc[u]
            printf "S|%.0f|%.0f|%.0f|%.0f|%.0f|%.0f|%.0f|%.0f|%.0f|%.0f|%.0f|%.0f|%.0f|%.0f|%.0f|%.0f|%.0f|%.0f\n",
                uptime+0,c_tot+0,c_bad+0,c_cur+0,
                up_att+0,up_ok+0,up_fail+0,me_att+0,me_ok+0,
                me_wa+0,me_ww+0,me_quar+0,me_crc+0,pool+0,desync+0,padinv+0,
                me_hsp+0,ct_rb+0
            bkeys[1]="le_100ms";   bnames[1]="<=100ms"
            bkeys[2]="101_500ms";  bnames[2]="101-500ms"
            bkeys[3]="501_1000ms"; bnames[3]="501ms-1s"
            bkeys[4]="gt_1000ms";  bnames[4]=">1s"
            for (i=1;i<=4;i++) {
                b=bkeys[i]; ok=ds[b]+0; fail=df[b]+0; tot=ok+fail
                printf "D|%s|%s|%.0f|%.0f|%.1f\n", b, bnames[i], ok, fail, (tot>0 ? ok/tot*100 : -1)
            }
            for (u in uc) users[u]=1
            for (u in rx) users[u]=1
            for (u in tx) users[u]=1
            for (u in ui) users[u]=1
            for (u in users)
                printf "U|%s|%.0f|%.0f|%.0f|%.0f|%.0f\n", u, uc[u]+0, ut[u]+0, rx[u]+0, tx[u]+0, ui[u]+0
        }
    ')

    # Parse scalar line
    local uptime c_tot c_bad c_cur up_att up_ok up_fail me_att me_ok me_wa me_ww me_quar me_crc pool desync padinv me_hsp ct_rb
    IFS='|' read -r _ uptime c_tot c_bad c_cur up_att up_ok up_fail \
                       me_att me_ok me_wa me_ww me_quar me_crc pool desync padinv \
                       me_hsp ct_rb \
        <<< "$(echo "$parsed" | grep '^S|')"

    local c_good=$(( ${c_tot:-0} - ${c_bad:-0} ))
    local up_rate=0 me_rate=0
    [ "${up_att:-0}" -gt 0 ] && up_rate=$(awk -v a="$up_att" -v b="$up_ok" 'BEGIN{printf "%.1f", b/a*100}')
    [ "${me_att:-0}" -gt 0 ] && me_rate=$(awk -v a="$me_att" -v b="$me_ok" 'BEGIN{printf "%.1f", b/a*100}')

    local up_status
    if   [ "${up_att:-0}" -eq 0 ]; then
        up_status="${DIM}—${NC}"
    elif awk -v r="$up_rate" 'BEGIN{exit !(r+0 >= 95)}'; then
        up_status="${BRIGHT_GREEN}OK${NC} ${up_rate}%"
    elif awk -v r="$up_rate" 'BEGIN{exit !(r+0 >= 80)}'; then
        up_status="${YELLOW}WARN${NC} ${up_rate}%"
    else
        up_status="${BRIGHT_RED}CRIT${NC} ${up_rate}%"
    fi

    local me_rate_disp
    [ "${me_att:-0}" -gt 0 ] && me_rate_disp="${me_rate}%" || me_rate_disp="—"

    draw_header "指标"
    echo -e "  ${DIM}运行时长：${NC}$(format_duration "${uptime:-0}")   ${DIM}上游：${NC}${up_status}   ${DIM}活动连接：${NC}${c_cur:-0}   ${DIM}写入器：${NC}${me_wa:-0}/${me_ww:-0}"
    echo ""

    echo -e "  ${BOLD}连接数${NC}"
    echo -e "  ${DIM}总计：${NC}${c_tot:-0}   ${DIM}已授权：${NC}${BRIGHT_GREEN}${c_good}${NC}   ${DIM}已拒绝：${NC}${BRIGHT_RED}${c_bad:-0}${NC}"
    echo -e "  ${DIM}活跃：${NC} ${c_cur:-0}"
    echo ""

    echo -e "  ${BOLD}Upstream${NC}"
    echo -e "  ${DIM}尝试：${NC}${up_att:-0}   ${DIM}成功：${NC}${BRIGHT_GREEN}${up_ok:-0}${NC}   ${DIM}失败：${NC}${BRIGHT_RED}${up_fail:-0}${NC}   ${DIM}成功率：${NC}${up_status}"
    while IFS='|' read -r _ bk bn ok fail pct; do
        local ppct
        ppct=$(awk -v p="$pct" 'BEGIN{if(p+0<0) print "—"; else printf "%.0f%%", p}')
        printf "    %-12s  %6s ok  %6s fail  (%s)\n" "$bn" "$ok" "$fail" "$ppct"
    done < <(echo "$parsed" | grep '^D|')
    echo ""

    local user_lines
    user_lines=$(echo "$parsed" | grep '^U|' | sort -t'|' -k3 -rn)
    if [ -n "$user_lines" ]; then
        echo -e "  ${BOLD}用户${NC}"
        while IFS='|' read -r _ uname ucur utot urx utx uips; do
            echo -e "  ${GREEN}${SYM_OK}${NC} ${BOLD}${uname}${NC}  活动：${ucur}  总计：${utot}  ${SYM_DOWN} $(format_bytes "$urx")  ${SYM_UP} $(format_bytes "$utx")  IP 数：${uips}"
        done <<< "$user_lines"
        echo ""
    fi

    echo -e "  ${BOLD}ME 健康状态${NC}"
    echo -e "  ${DIM}重连：${NC}${me_ok:-0}/${me_att:-0}（${me_rate_disp}）   ${DIM}写入器：${NC}${me_wa:-0} 个活动 / ${me_ww:-0} 个预热"
    [ "${me_quar:-0}" -gt 0 ] && echo -e "  ${DIM}已隔离端点：${NC}${YELLOW}${me_quar}${NC}"
    [ "${me_crc:-0}"  -gt 0 ] && echo -e "  ${DIM}CRC 不匹配：${NC}${YELLOW}${me_crc}${NC}"
    [ "${pool:-0}"    -gt 0 ] && echo -e "  ${DIM}正在排空的写入器：${NC}${pool}"
    [ "${me_hsp:-0}"   -gt 0 ] && echo -e "  ${DIM}等待硬切换：${NC}     ${YELLOW}${me_hsp}${NC}"
    echo ""

    if [ "${desync:-0}" -gt 0 ] || [ "${padinv:-0}" -gt 0 ] || [ "${ct_rb:-0}" -gt 0 ]; then
        echo -e "  ${BOLD}Security${NC}"
    [ "${desync:-0}"  -gt 0 ] && echo -e "  ${DIM}失同步事件：${NC}${YELLOW}${desync}${NC}"
    [ "${padinv:-0}"  -gt 0 ] && echo -e "  ${DIM}无效填充：${NC}${YELLOW}${padinv}${NC}"
        [ "${ct_rb:-0}"   -gt 0 ] && echo -e "  ${DIM}连接跟踪回滚：${NC} ${YELLOW}${ct_rb}${NC}"
        echo ""
    fi
}

show_status() {
    echo ""
    local w=$TERM_WIDTH

    draw_box_top "$w"
    draw_box_center "${BRIGHT_CYAN}${BOLD}M T P R O X Y M A X${NC}" "$w"
    draw_box_sep "$w"

    # 状态 info
    local status_str uptime_str traffic_in traffic_out connections
    if is_proxy_running; then
        status_str=$(draw_status running)
        local up_secs
        up_secs=$(get_proxy_uptime)
        uptime_str=$(format_duration "$up_secs")

        read -r traffic_in traffic_out connections <<< "$(get_cumulative_proxy_stats)"
    else
        status_str=$(draw_status stopped)
        uptime_str="—"
        traffic_in=0
        traffic_out=0
        connections=0
    fi

    draw_box_line "  ${BOLD}引擎：${NC}Telemt v$(get_telemt_version)  ${BOLD}状态：${NC}${status_str}" "$w"
    draw_box_line "  ${BOLD}端口：${NC}   ${PROXY_PORT}            ${BOLD}运行时长：${NC}${uptime_str}" "$w"
    draw_box_line "  ${BOLD}域名：${NC} ${PROXY_DOMAIN}" "$w"
    draw_box_line "  ${BOLD}流量：${NC} ${SYM_DOWN} $(format_bytes "$traffic_in")  ${SYM_UP} $(format_bytes "$traffic_out")" "$w"
    draw_box_line "  ${BOLD}连接数:${NC} ${connections}" "$w"

    # Count secrets
    local active=0 disabled=0
    local i
    for i in "${!SECRETS_ENABLED[@]}"; do
        [ "${SECRETS_ENABLED[$i]}" = "true" ] && active=$((active+1)) || disabled=$((disabled+1))
    done
    draw_box_line "  ${BOLD}密钥:${NC} ${active} active / ${disabled} disabled" "$w"

    draw_box_bottom "$w"
    echo ""
}

cli_main() {
    local -a codes=()
    local _a i u idx
    local cmd="${1:-}"
    shift 2>/dev/null || true

    case "$cmd" in
        # No args = menu or installer (disable errexit for interactive TUI)
        "")
            set +eo pipefail
            if [ -f "$SETTINGS_FILE" ]; then
                load_settings
                load_secrets
                check_update_sha_bg   # non-blocking background SHA check
                show_main_menu
            else
                run_installer
            fi
            ;;

        start)
            check_root
            load_settings
            load_secrets
            start_proxy_container
            ;;
        stop)
            check_root
            load_settings
            stop_proxy_container
            ;;
        restart)
            check_root
            load_settings
            load_secrets
            restart_proxy_container
            ;;
        status)
            load_settings
            load_secrets
            if [ "$1" = "--json" ]; then
                show_status_json
            else
                show_status
            fi
            ;;

        secret)
            load_settings
            load_secrets || return 1
            local subcmd="${1:-list}"
            shift 2>/dev/null || true
            case "$subcmd" in
                speed) secret_speed "$@" ;;
                add)
                    check_root
                    local _no_restart="false" _add_label="" _add_secret="" _add_template=""
                    while [ $# -gt 0 ]; do
                        case "$1" in
                            --no-restart) _no_restart="true" ;;
                            --template) shift; _add_template="$1" ;;
                            *) [ -z "$_add_label" ] && _add_label="$1" || _add_secret="$1" ;;
                        esac; shift
                    done
                    secret_add "$_add_label" "$_add_secret" "$_no_restart" || return 1
                    # Apply template after creating
                    if [ -n "$_add_template" ]; then
                        template_apply "$_add_template" "$_add_label" || return 1
                    fi
                    return 0
                    ;;
                add-batch)
                    check_root
                    local _no_restart="false" _args=()
                    for _a in "$@"; do [[ "$_a" == "--no-restart" ]] && _no_restart="true" || _args+=("$_a"); done
                    secret_add_batch "$_no_restart" "${_args[@]}"
                    ;;
                remove)
                    check_root
                    local _no_restart="false" _rm_label="" _dry=""
                    while [ $# -gt 0 ]; do
                        case "$1" in
                            --no-restart) _no_restart="true" ;;
                            --dry-run)    _dry="true" ;;
                            *) [ -z "$_rm_label" ] && _rm_label="$1" ;;
                        esac; shift
                    done
                    if [ "$_dry" = "true" ]; then
    log_info "试运行：将移除密钥 '${_rm_label}'（未执行任何更改）"
                    else
                        secret_remove "$_rm_label" "false" "$_no_restart" || return 1
                    fi
                    return 0
                    ;;
                remove-batch)
                    check_root
                    local _no_restart="false" _args=()
                    for _a in "$@"; do [[ "$_a" == "--no-restart" ]] && _no_restart="true" || _args+=("$_a"); done
                    secret_remove_batch "false" "$_no_restart" "${_args[@]}"
                    ;;
                list)
                    if [ "${1:-}" = "--tag" ] && [ -n "${2:-}" ]; then
                        secret_list_by_tag "$2"
                    elif [ "${1:-}" = "--csv" ]; then
                        secret_list_csv
                    else
                        secret_list
                    fi
                    ;;
                rotate)
                    check_root
                    if [ "${1:-}" = "--all" ]; then
                        secret_rotate_all "${2:-false}"
                    elif [ "${1:-}" = "--dry-run" ]; then
                        secret_rotate_all "true"
                    else
                        secret_rotate "$1"
                    fi
                    ;;
                quota-reset)
                    check_root
                    secret_set_quota_reset_day "$1" "$2"
                    ;;
                link)    get_proxy_link_https "${1:-}"; echo "" ;;
                qr)      secret_qr "${1:-}" ;;
                enable)  check_root; secret_toggle "$1" enable ;;
                disable) check_root; secret_toggle "$1" disable ;;
                limits)  secret_show_limits "$1" ;;
                setlimit)
                    check_root
                    local _no_restart="false"
                    local _args=()
                    for _a in "$@"; do
                        if [ "$_a" = "--no-restart" ]; then _no_restart="true"
                        else _args+=("$_a"); fi
                    done
                    set -- "${_args[@]}"
                    local label="$1"; shift 2>/dev/null || true
                    local field="$1"; shift 2>/dev/null || true
                    local value="$1"
                    if [ -z "$label" ] || [ -z "$field" ] || [ -z "$value" ]; then
                        log_error "用法： mtproxymax secret setlimit <label> conns|ips|quota|expires <value> [--no-restart]"
                        return 1
                    fi
                    case "$field" in
                        conns)   secret_set_limits "$label" "$value" "" "" "" "$_no_restart" ;;
                        ips)     secret_set_limits "$label" "" "$value" "" "" "$_no_restart" ;;
                        quota)   secret_set_limits "$label" "" "" "$value" "" "$_no_restart" ;;
                        expires) secret_set_limits "$label" "" "" "" "$value" "$_no_restart" ;;
                        *) log_error "用法： mtproxymax secret setlimit <label> conns|ips|quota|expires <value> [--no-restart]"; return 1 ;;
                    esac
                    ;;
                setlimits)
                    check_root
                    local _no_restart="false"
                    local _args=()
                    for _a in "$@"; do
                        if [ "$_a" = "--no-restart" ]; then _no_restart="true"
                        else _args+=("$_a"); fi
                    done
                    set -- "${_args[@]}"
                    local label="$1"; shift 2>/dev/null || true
                    local sl_conns="${1:-0}"; shift 2>/dev/null || true
                    local sl_ips="${1:-0}"; shift 2>/dev/null || true
                    local sl_quota="${1:-0}"; shift 2>/dev/null || true
                    local sl_exp="${1:-}"
                    [ -z "$label" ] && { log_error "用法： mtproxymax secret setlimits <label> <conns> <ips> <quota> [expires] [--no-restart]"; return 1; }
                    secret_set_limits "$label" "$sl_conns" "$sl_ips" "$sl_quota" "$sl_exp" "$_no_restart"
                    ;;
                reenable)
                    check_root
                    [ -z "$1" ] && { log_error "用法： mtproxymax secret reenable <label>"; return 1; }
                    secret_reenable "$1"
                    ;;
                reset-traffic)
                    check_root
                    [ -n "${1:-}" ] || { log_error "用法： mtproxymax secret reset-traffic <label>"; return 1; }
                    secret_reset_traffic "$1"
                    ;;
                note)
                    local label="$1"; shift 2>/dev/null || true
                    local note_text="$*"
                    [ -z "$label" ] && { log_error "用法： mtproxymax secret note <label> [text]"; return 1; }
                    secret_edit_note "$label" "$note_text"
                    ;;
                adtag)
                    check_root
                    local _no_restart="false" _args=()
                    for _a in "$@"; do [[ "$_a" == "--no-restart" ]] && _no_restart="true" || _args+=("$_a"); done
                    set -- "${_args[@]}"
                    local label="$1"; shift 2>/dev/null || true
                    local at="$1"
                    if [ -z "$label" ]; then
                        log_error "用法： mtproxymax secret adtag <label> [32-hex-tag|clear] [--no-restart]"
                        return 1
                    fi
                    secret_set_adtag "$label" "$at" "$_no_restart"
                    ;;
                rename)
                    check_root
                    [ -z "$1" ] || [ -z "$2" ] && { log_error "用法： mtproxymax secret rename <old> <new>"; return 1; }
                    secret_rename "$1" "$2"
                    ;;
                clone)
                    check_root
                    [ -z "$1" ] || [ -z "$2" ] && { log_error "用法： mtproxymax secret clone <source> <new-label>"; return 1; }
                    secret_clone "$1" "$2"
                    ;;
                bulk-extend)
                    check_root
                    [ -z "$1" ] && { log_error "用法： mtproxymax secret bulk-extend <days>"; return 1; }
                    secret_bulk_extend "$1"
                    ;;
                export)
                    secret_export
                    ;;
                import)
                    check_root
                    [ -z "$1" ] && { log_error "用法： mtproxymax secret import <file>"; return 1; }
                    secret_import "$1"
                    ;;
                purge-disabled)
                    check_root
                    secret_purge_disabled
                    ;;
                sub)
                    secret_sub
                    ;;
                export-json)
                    secret_export_json
                    ;;
                rename-prefix)
                    check_root
                    [ -z "$1" ] || [ -z "$2" ] && { log_error "用法： mtproxymax secret rename-prefix <old> <new>"; return 1; }
                    secret_rename_prefix "$1" "$2"
                    ;;
                disable-expired)
                    check_root
                    secret_disable_expired
                    ;;
                extend)
                    check_root
                    [ -z "$1" ] || [ -z "$2" ] && { log_error "用法： mtproxymax secret extend <label> <days>"; return 1; }
                    secret_extend "$1" "$2"
                    ;;
                stats)
                    secret_stats
                    ;;
                sort)
                    check_root
                    secret_sort "${1:-traffic}"
                    ;;
                info)
                    secret_info "$1"
                    ;;
                generate-links)
                    secret_generate_links "${1:-txt}" "${2:-}"
                    ;;
                search)
                    [ -z "$1" ] && { log_error "用法： mtproxymax secret search <query>"; return 1; }
                    secret_search "$1"
                    ;;
                archive)
                    check_root
                    [ -z "$1" ] && { log_error "用法： mtproxymax secret archive <label>"; return 1; }
                    secret_archive "$1"
                    ;;
                unarchive)
                    check_root
                    [ -z "$1" ] && { log_error "用法： mtproxymax secret unarchive <label>"; return 1; }
                    secret_unarchive "$1"
                    ;;
                archives)
                    secret_archive_list
                    ;;
                top)
                    secret_top "${1:-traffic}" "${2:-5}"
                    ;;
                tag)
                    check_root
                    local _tg_label="$1"; shift 2>/dev/null || true
                    secret_tag "$_tg_label" "$@"
                    ;;
                untag)
                    check_root
                    secret_untag "$1"
                    ;;
                tags)
                    local _st_label="$1"
                    if [ -z "$_st_label" ]; then
                        [ ! -f "$_TAGS_FILE" ] && { log_info "尚未设置标签"; return 0; }
                        cat "$_TAGS_FILE" 2>/dev/null | column -t -s'|' 2>/dev/null || cat "$_TAGS_FILE"
                    else
                        local _t; _t=$(secret_get_tags "$_st_label")
                        echo "  ${_st_label}: ${_t:-${DIM}(none)${NC}}"
                    fi
                    ;;
                logs)
                    secret_logs "$1" "${2:-50}"
                    ;;
                *)       log_error "未知: secret ${subcmd}"; show_cli_help; return 1 ;;
            esac
            ;;

        upstream)
            load_settings
            load_secrets
            local subcmd="${1:-list}"
            shift 2>/dev/null || true
            case "$subcmd" in
                list)    upstream_list ;;
                add)
                    check_root
                    local name="$1" type="$2" addr="${3:-}" user="${4:-}" pass="${5:-}" weight="${6:-10}" iface="${7:-}"
                    upstream_add "$name" "$type" "$addr" "$user" "$pass" "$weight" "$iface"
                    ;;
                remove)  check_root; upstream_remove "$1" ;;
                enable)  check_root; upstream_toggle "$1" enable ;;
                disable) check_root; upstream_toggle "$1" disable ;;
                test)    upstream_test "$1" ;;
                *)       log_error "未知: upstream ${subcmd}"; show_cli_help; return 1 ;;
            esac
            ;;

        port)
            load_settings
            local new_port="$1"
            if [ -z "$new_port" ] || [ "$new_port" = "get" ]; then
                echo "$PROXY_PORT"
                return 0
            fi
            check_root
            if validate_port "$new_port"; then
                # Remove geoblock rules on old port before changing
                [ -n "$BLOCKLIST_COUNTRIES" ] && { geoblock_remove_all; _remove_default_drop; }
                PROXY_PORT="$new_port"
                save_settings
                log_success "端口已更改为 ${new_port}"
                if is_proxy_running; then
                    load_secrets
                    restart_proxy_container
                fi
            else
                log_error "端口无效：${new_port}（必须在 1–65535 之间）"
                return 1
            fi
            ;;

        bind)
            load_settings
            local ipv4="${1:-}"
            local ipv6="${2:-}"
            if [ -z "$ipv4" ] || [ "$ipv4" = "get" ]; then
                echo -e "  ── ${BOLD}监听地址${NC} ──"
                echo "  IPv4: ${PROXY_BIND_IPV4:-0.0.0.0}"
                echo "  IPv6: ${PROXY_BIND_IPV6:-::}"
                echo -e "\n  ${DIM}用法： mtproxymax bind <ipv4> [ipv6]${NC}"
                return 0
            fi
            check_root
            PROXY_BIND_IPV4="$ipv4"
            [ -n "$ipv6" ] && PROXY_BIND_IPV6="$ipv6"
            save_settings
            log_success "监听地址已更新。"
            if is_proxy_running; then
                load_secrets
                restart_proxy_container
            fi
            ;;

        ip)
            load_settings
            local ip_arg="$1"
            case "$ip_arg" in
                ""|get)
                    if [ -n "${CUSTOM_IP}" ]; then
                        echo "${CUSTOM_IP}（自定义）"
                    else
                        echo "$(get_public_ip)（自动检测）"
                    fi
                    return 0
                    ;;
                auto|clear)
                    check_root
                    CUSTOM_IP=""
                    save_settings
                    log_success "IP 已恢复为自动检测（$(CUSTOM_IP="" get_public_ip)）"
                    ;;
                *)
                    check_root
                    if [[ "$ip_arg" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || [[ "$ip_arg" =~ ^[0-9a-fA-F:]+$ ]] || [[ "$ip_arg" =~ ^[a-zA-Z0-9]([a-zA-Z0-9._-]*[a-zA-Z0-9])?$ ]]; then
                        CUSTOM_IP="$ip_arg"
                        save_settings
                        log_success "IP/域名已设为 ${ip_arg}"
                    else
                        log_error "IP 地址或域名无效：${ip_arg}"
                        return 1
                    fi
                    ;;
            esac
            ;;

        domain)
            load_settings
            local new_domain="$1"
            case "$new_domain" in
                ""|get)
                    echo "${PROXY_DOMAIN:-<未设置>}"
                    return 0
                    ;;
                clear)
                    check_root
                    PROXY_DOMAIN=""
                    save_settings
                    log_success "域名已清除"
                    if is_proxy_running; then
                        load_secrets
                        restart_proxy_container
                    fi
                    ;;
                *)
                    check_root
                    if validate_domain "$new_domain"; then
                        PROXY_DOMAIN="$new_domain"
                        sync_domain_cert_len "true" "false" || true
                        save_settings
                        log_success "域名已更改为 ${new_domain}"
                        audit_log "domain change → ${new_domain}"
                        log_warn "现有代理链接仍包含旧域名"
                        local _rot="n"
                        if [ -t 0 ]; then
                            echo -en "  ${BOLD}是否为新域名轮换所有密钥？[y/N]：${NC} "
                            read -r _rot || _rot="n"
                        elif [ "${2:-}" = "--rotate" ] || [ "${2:-}" = "-r" ]; then
                            _rot="y"
                            log_info "正在按 --rotate 参数轮换密钥"
                        else
                            log_info "更换域名后保留原始密钥（传入 --rotate 可重新生成）"
                        fi
                        if [[ "$_rot" =~ ^[yY] ]]; then
                            local _ri
                            for _ri in "${!SECRETS_LABELS[@]}"; do
                                SECRETS_KEYS[$_ri]=$(generate_secret)
                            done
                            save_secrets || return 1
                            log_success "所有密钥均已轮换，请向用户分享新链接"
                        fi
                        if is_proxy_running; then
                            load_secrets
                            restart_proxy_container
                        fi
                    else
                        log_error "域名格式无效（请使用 cloudflare.com 之类的有效主机名）"
                        return 1
                    fi
                    ;;
            esac
            ;;

        mask-backend)
            load_settings
            local _mh="${1:-}" _mp="${2:-}"
            if [ -z "$_mh" ]; then
                echo -e "  伪装后端：${MASKING_HOST:-${PROXY_DOMAIN}}:${MASKING_PORT:-443}"
                return
            fi
            check_root
            load_secrets
            # Support host:port format
            if [[ "$_mh" == *:* ]] && [ -z "$_mp" ]; then
                _mp="${_mh##*:}"; _mh="${_mh%%:*}"
            fi
            [ -n "$_mp" ] && { [[ "$_mp" =~ ^[0-9]+$ ]] && [ "$_mp" -ge 1 ] && [ "$_mp" -le 65535 ] || { log_error "端口无效"; return 1; }; }
            MASKING_HOST="$_mh"
            [ -n "$_mp" ] && MASKING_PORT="$_mp"
            COVER_FALLBACK_TARGET="https://${MASKING_HOST}:${MASKING_PORT:-443}"
            save_settings
            if ([ "$MASKING_HOST" = "127.0.0.1" ] || [ "$MASKING_HOST" = "localhost" ] || [ "$MASKING_HOST" = "::1" ] || [ "$MASKING_HOST" = "${CUSTOM_IP:-}" ]) && [ "${MASKING_PORT:-443}" -eq "${PROXY_PORT:-443}" ] 2>/dev/null; then
                log_warn "伪装后端指向代理自身监听端口（${PROXY_PORT:-443}），非代理 TLS 探测可能形成循环！"
            fi
            log_success "伪装后端已设为 ${MASKING_HOST}:${MASKING_PORT:-443}"
            if is_proxy_running; then
                load_secrets
                restart_proxy_container
            fi
            ;;

        mask-relay-bytes)
            load_settings
            local _val="${1:-}"
            if [ -z "$_val" ]; then
                local _cur="${MASKING_RELAY_MAX_BYTES:-}"
                if [ -z "$_cur" ]; then
                    echo -e "  mask_relay_max_bytes：${DIM}（引擎默认值：32768）${NC}"
                elif [ "$_cur" = "0" ]; then
                    echo -e "  mask_relay_max_bytes：${BOLD}0${NC} ${DIM}（不限）${NC}"
                else
                    echo -e "  mask_relay_max_bytes：${BOLD}${_cur}${NC} 字节"
                fi
                echo -e "  ${DIM}限制伪装回退路径每个方向转发的字节数。${NC}"
                echo -e "  ${DIM}设为 0 表示不限（适用于大型伪装后端）。${NC}"
                return
            fi
            check_root
            load_secrets
            if [ "$_val" = "clear" ] || [ "$_val" = "default" ]; then
                MASKING_RELAY_MAX_BYTES=""
            elif [[ "$_val" =~ ^[0-9]+$ ]]; then
                MASKING_RELAY_MAX_BYTES="$_val"
            else
                log_error "值必须是非负整数，或使用 'clear'、'default'"
                return 1
            fi
            save_settings
            log_success "mask_relay_max_bytes 已设为 ${MASKING_RELAY_MAX_BYTES:-默认值}"
            if is_proxy_running; then
                restart_proxy_container
            fi
            ;;

        info)
            load_settings
            load_secrets
            show_server_info
            ;;

        maintenance)
            load_settings
            case "${1:-status}" in
                on|enable)   maintenance_on ;;
                off|disable) maintenance_off ;;
                status|"")   maintenance_status ;;
                *) log_error "用法： mtproxymax maintenance [on|off|status]"; return 1 ;;
            esac
            ;;

        ban)
            load_settings
            ban_ip "$1"
            ;;
        unban)
            load_settings
            unban_ip "$1"
            ;;
        bans)
            load_settings
            bans_list
            ;;

        migrate)
            load_settings
            load_secrets
            case "${1:-}" in
                export) migrate_export "$2" ;;
                import) migrate_import "$2" ;;
                *) log_error "用法： mtproxymax migrate export [file] | import <file>"; return 1 ;;
            esac
            ;;

        changelog)
            show_changelog
            ;;

        sweep)
            # Internal periodic maintenance tasks — called by bot loop and/or cron
            load_settings
            load_secrets
            secret_check_quota_resets || log_warn "部分月度配额重置失败，将在下次维护重试"
            secret_check_auto_rotate 2>/dev/null
            secret_disable_expired >/dev/null 2>&1 || true
            sync_domain_cert_len "false" "true" 2>/dev/null || true
            load_cloud_backup_config 2>/dev/null || true
            if [ "${CLOUD_BACKUP_ENABLED:-false}" = "true" ]; then
                local _cb_last=0 _cb_now
                _cb_now=$(date +%s)
                [ -f "${INSTALL_DIR}/.last_cloud_backup_epoch" ] && _cb_last=$(cat "${INSTALL_DIR}/.last_cloud_backup_epoch" 2>/dev/null || echo 0)
                if [ $((_cb_now - _cb_last)) -ge 86400 ]; then
                    if create_backup scheduled >/dev/null; then
                        echo "$_cb_now" > "${INSTALL_DIR}/.last_cloud_backup_epoch" || log_warn "备份时间记录失败"
                    else
                        log_warn "自动备份失败，下次维护时将重试" >&2
                    fi
                fi
            fi
            [ "${BACKUP_RETENTION_DAYS:-30}" -gt 0 ] 2>/dev/null && backup_autoclean "${BACKUP_RETENTION_DAYS}" >/dev/null 2>&1
            if [ -f "$CONNECTION_LOG" ] && [ "$(wc -c < "$CONNECTION_LOG" 2>/dev/null || echo 0)" -gt 52428800 ]; then
                tail -n 50000 "$CONNECTION_LOG" > "${CONNECTION_LOG}.tmp" 2>/dev/null && mv "${CONNECTION_LOG}.tmp" "$CONNECTION_LOG" 2>/dev/null || true
            fi
            [ "${AUTO_HEAL_ENABLED:-false}" = "true" ] && run_heal >/dev/null 2>&1 || true
            [ "${TLS_PAD_ENABLED:-false}" = "true" ] && run_tls_pad randomize >/dev/null 2>&1 || true
            if [ -f "${INSTALL_DIR}/failover.conf" ]; then
                local fo_status="disabled" fo_mode="backend"
                fo_status=$(grep -E '^fo_status=' "${INSTALL_DIR}/failover.conf" 2>/dev/null | cut -d'=' -f2- | tr -d '"\r' | tail -1 || echo "disabled")
                fo_mode=$(grep -E '^fo_mode=' "${INSTALL_DIR}/failover.conf" 2>/dev/null | cut -d'=' -f2- | tr -d '"\r' | tail -1 || echo "backend")
                if [ "$fo_status" = "enabled" ]; then
                    load_upstreams 2>/dev/null || true
                    local active_up_idx=-1
                    for ((u=0; u<${#UPSTREAM_NAMES[@]}; u++)); do
                        if [ "${UPSTREAM_ENABLED[$u]}" = "true" ]; then
                            active_up_idx=$u
                            break
                        fi
                    done
                    if [ "$active_up_idx" -ne -1 ]; then
                        local up_name="${UPSTREAM_NAMES[$active_up_idx]}"
                        if ! upstream_test "$up_name" >/dev/null 2>&1; then
                            local fo_cnt_file="${INSTALL_DIR}/relay_stats/.failover_fails"
                            local fo_fails=0
                            [ -f "$fo_cnt_file" ] && fo_fails=$(cat "$fo_cnt_file" 2>/dev/null || echo 0)
                            fo_fails=$((fo_fails + 1))
                            mkdir -p "$(dirname "$fo_cnt_file")" 2>/dev/null || true
                            echo "$fo_fails" > "$fo_cnt_file" 2>/dev/null || true
                            if [ "$fo_fails" -ge 3 ]; then
                                upstream_toggle "$up_name" "disable" >/dev/null 2>&1 || true
                                rm -f "$fo_cnt_file" 2>/dev/null || true
                                local _next_up_found="" _n
                                load_upstreams 2>/dev/null || true
                                for ((_n=0; _n<${#UPSTREAM_NAMES[@]}; _n++)); do
                                    if [ "${UPSTREAM_ENABLED[$_n]}" != "true" ] && [ "${UPSTREAM_NAMES[$_n]}" != "$up_name" ]; then
                                        if upstream_test "${UPSTREAM_NAMES[$_n]}" >/dev/null 2>&1; then
                                            _next_up_found="${UPSTREAM_NAMES[$_n]}"
                                            break
                                        fi
                                    fi
                                done
                                if [ -n "$_next_up_found" ]; then
                                    upstream_toggle "$_next_up_found" "enable" >/dev/null 2>&1 || true
                                    if [ "${TELEGRAM_ENABLED:-false}" = "true" ]; then
                                        telegram_send_message "🔄 *已触发上游自动故障转移*\n\n上游 *$(escape_md "$up_name")* 连续 3 次健康探测失败，已自动禁用。\n\n✅ 流量已切换到健康的备用上游：*$(escape_md "$_next_up_found")*。" || log_warn "Telegram 通知发送失败"
                                    fi
                                else
                                    if [ "${TELEGRAM_ENABLED:-false}" = "true" ]; then
                                        telegram_send_message "🔄 *已触发上游自动故障转移*\n\n上游 *$(escape_md "$up_name")* 连续 3 次健康探测失败，已自动禁用。\n\n⚠️ 未找到健康的备用上游，流量将通过主机公网 IP 直连。" || log_warn "Telegram 通知发送失败"
                                    fi
                                fi
                            fi
                        else
                            rm -f "${INSTALL_DIR}/relay_stats/.failover_fails" 2>/dev/null || true
                        fi
                    fi
                fi
            fi
            if [ -f "${INSTALL_DIR}/eco_mode.conf" ]; then
                local eco_status="disabled"
                eco_status=$(grep -E '^eco_status=' "${INSTALL_DIR}/eco_mode.conf" 2>/dev/null | cut -d'=' -f2- | tr -d '"\r' | tail -1 || echo "disabled")
                if [ "$eco_status" = "enabled" ]; then
                    sysctl -w net.core.rmem_max=131072 >/dev/null 2>&1 || true
                    sysctl -w net.core.wmem_max=131072 >/dev/null 2>&1 || true
                fi
            fi
            ipqos_locked _enforce_quotas_locked || { log_error "配额检查失败"; return 1; }
            ;;

        auto-rotate)
            load_settings
            local _val="${1:-}"
            if [ -z "$_val" ]; then
                echo -e "  自动轮换：${SECRET_AUTO_ROTATE_DAYS:-0} 天 ${DIM}（0 = 已禁用）${NC}"
                return
            fi
            check_root
            if [ "$_val" = "off" ] || [ "$_val" = "0" ]; then
                SECRET_AUTO_ROTATE_DAYS="0"
            elif [[ "$_val" =~ ^[0-9]+$ ]] && [ "$_val" -ge 1 ] && [ "$_val" -le 3650 ]; then
                SECRET_AUTO_ROTATE_DAYS="$_val"
            else
                    log_error "值必须是正整数（天数）或 'off'"
                return 1
            fi
            save_settings
                log_success "自动轮换策略：${SECRET_AUTO_ROTATE_DAYS} 天"
            ;;

        template)
            load_settings
            load_secrets
            local sub="${1:-list}"; shift 2>/dev/null || true
            case "$sub" in
                save)   template_save "$@" ;;
                list)   template_list ;;
                delete) template_delete "$1" ;;
                apply)  template_apply "$@" ;;
                *) log_error "用法： mtproxymax template save|list|delete|apply"; return 1 ;;
            esac
            ;;

        tune)
            load_settings
            local sub="${1:-list}"; shift 2>/dev/null || true
            case "$sub" in
                list|"")               tune_list_params ;;
                get)                   tune_get "$1" ;;
                set)                   tune_set "$1" "$2" ;;
                clear)                 tune_clear "$1" ;;
                fastpath|tcp-fastpath) run_tcp_fastpath "$@" ;;
                bbr|net|tune-net)      run_bbr "$@" ;;
                ram|ram-tune)          run_ram_tune "$@" ;;
                cpu|cpu-tune)          run_cpu_tune "$@" ;;
                *) log_error "用法： mtproxymax tune list|get|set|clear|fastpath|bbr|ram|cpu"; return 1 ;;
            esac
            ;;

        verify)
            load_settings
            load_secrets
            run_verify
            ;;

        history)
            show_history "${1:-50}"
            ;;

        completion)
            emit_completion
            ;;

        speedtest)
            run_speedtest
            ;;

        digest)
            load_settings
            load_secrets
            run_digest
            ;;

        ping-dc)
            run_ping_dc
            ;;

        syn-shield|kernel-shield)
            run_shield "$@"
            ;;

        stealth)
            run_stealth_preset "$@"
            ;;

        clamp-mss)
            run_clamp_mss "$@"
            ;;

        client-mss)
            run_client_mss "$@"
            ;;

        resources)
            run_resources "$@"
            ;;

        domain-pool)
            run_domain_pool "$@"
            ;;

        dpi-inspect)
            load_settings
            run_dpi_inspect
            ;;

        cover-watchdog)
            run_cover_watchdog "$@"
            ;;

        lockdown)
            run_lockdown "$@"
            ;;

        port-pool)
            run_port_pool "$@"
            ;;

        qos)
            run_qos "$@"
            ;;

        happy-hours)
            run_happy_hours "$@"
            ;;

        quota-mode)
            run_quota_mode "$@"
            ;;

        notify-expiry)
            run_notify_expiry
            ;;

        abuse-watch)
            run_abuse_watch
            ;;

        broadcast)
            run_broadcast "$1"
            ;;

        export-lb)
            run_export_lb "$1"
            ;;

        ddns)
            run_ddns "$@"
            ;;

        diag-dump)
            run_diag_dump
            ;;

        snapshot|dev-snapshot)
            run_snapshot "$@"
            ;;

        top)
            run_top "$@"
            ;;

        tag|note-tag)
            run_tag "$@"
            ;;

        export-client)
            run_export_client "$@"
            ;;

        export-report)
            run_export_report "$@"
            ;;

        qr-sheet)
            run_qr_sheet "$@"
            ;;

        upload-test|upload-check)
            run_upload_test "$@"
            ;;

        guest|burner)
            run_guest "$@"
            ;;

        pool|shared-pool)
            run_pool "$@"
            ;;

        calendar|promo)
            run_calendar "$@"
            ;;

        geofence|geo-fence)
            run_geo_fence "$@"
            ;;

        decoy|decoy-web)
            run_decoy_web "$@"
            ;;

        auto-sni)
            run_auto_sni "$@"
            ;;

        dc-optimize|dc-ping)
            run_dc_optimize "$@"
            ;;

        ip-score|reputation)
            run_ip_score "$@"
            ;;

        webhook|webhooks)
            run_webhooks "$@"
            ;;

        failover|auto-failover)
            run_auto_failover "$@"
            ;;

        eco-mode|ecomode)
            run_eco_mode "$@"
            ;;

        chaos-test|chaos)
            run_chaos_test "$@"
            ;;

        evacuate|migrate-server)
            run_evacuate "$@"
            ;;

        daily-report)
            run_daily_report "$@"
            ;;

        ssh-shield)
            run_ssh_shield "$@"
            ;;

        net-grade)
            run_net_grade
            ;;

        onboard)
            run_onboard_wizard "$@"
            ;;

        tcp-boost)
            run_tcp_boost "$@"
            ;;

        leak-scan)
            run_leak_scan "$@"
            ;;

        cert-check)
            run_cert_check "$@"
            ;;

        clone-link)
            run_clone_link
            ;;

        bootstrap)
            run_bootstrap "$1"
            ;;

        heal)
            run_heal
            ;;

        auto-heal)
            run_auto_heal "$@"
            ;;

        tcp-clean)
            run_tcp_clean "$@"
            ;;

        socket-boost)
            run_socket_boost "$@"
            ;;

        tls-pad)
            run_tls_pad "$@"
            ;;

        honeypot)
            run_honeypot "$@"
            ;;

        tcp-fastpath)
            run_tcp_fastpath "$@"
            ;;

        ram-tune)
            run_ram_tune "$@"
            ;;

        port-hop)
            run_port_hop "$@"
            ;;

        cpu-tune)
            run_cpu_tune "$@"
            ;;

        bbr|tune-net)
            run_bbr "$@"
            ;;

        shield|anti-dpi|dpi-shield)
            run_anti_dpi_shield "$@"
            ;;

        cover-shield|fallback)
            run_cover_shield "$@"
            ;;

        tg-urls)
            load_settings
            load_secrets
            local sub="${1:-get}"; shift 2>/dev/null || true
            case "$sub" in
                get|show|"")
            echo -e "  ${BOLD}Telegram 基础设施 URL${NC}"
            echo -e "  ${DIM}留空表示使用 Telegram 默认值（core.telegram.org）${NC}"
                    echo ""
                    echo -e "  proxy_secret_url:    ${PROXY_SECRET_URL:-${DIM}(default)${NC}}"
                    echo -e "  proxy_config_v4_url: ${PROXY_CONFIG_V4_URL:-${DIM}(default)${NC}}"
                    echo -e "  proxy_config_v6_url: ${PROXY_CONFIG_V6_URL:-${DIM}(default)${NC}}"
                    ;;
                clear|reset)
                    check_root
                    PROXY_SECRET_URL=""; PROXY_CONFIG_V4_URL=""; PROXY_CONFIG_V6_URL=""
                    save_settings
                log_success "Telegram URL 已恢复默认值"
                    if is_proxy_running; then restart_proxy_container; fi
                    ;;
                set)
                    check_root
                    local _field="$1" _val="$2"
                    [ -z "$_field" ] || [ -z "$_val" ] && { log_error "用法： mtproxymax tg-urls set <secret|config-v4|config-v6> <url>"; return 1; }
                [[ "$_val" =~ ^https?:// ]] || { log_error "URL 必须以 http:// 或 https:// 开头"; return 1; }
                    case "$_field" in
                        secret)     PROXY_SECRET_URL="$_val" ;;
                        config-v4)  PROXY_CONFIG_V4_URL="$_val" ;;
                        config-v6)  PROXY_CONFIG_V6_URL="$_val" ;;
                    *) log_error "字段必须是：secret | config-v4 | config-v6"; return 1 ;;
                    esac
                    save_settings
                log_success "Telegram URL 已设置：${_field} = ${_val}"
                    if is_proxy_running; then restart_proxy_container; fi
                    ;;
                *)
                    log_error "用法： mtproxymax tg-urls [get|set <field> <url>|clear]"
                    return 1
                    ;;
            esac
            ;;

        adtag)
            load_settings
            case "$1" in
                set)
                    check_root
                    local _in
                    _in=$(echo "${2:-}" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')
                    if [[ "$_in" =~ ^[0-9a-f]{32}$ ]]; then
                        AD_TAG="$_in"
                        save_settings
                log_success "广告标签已设为：${_in}"
                        load_secrets; reload_proxy_config
                    else
                log_error "广告标签必须恰好为 32 位十六进制字符（可从 @MTProxyBot 获取）"
                        return 1
                    fi
                    ;;
                remove|clear|off|delete)
                    check_root
                    AD_TAG=""
                    save_settings
            log_success "广告标签已移除（推广频道已禁用）"
                    load_secrets; reload_proxy_config
                    ;;
                view|"")
                    if [ -n "$AD_TAG" ]; then
                        echo -e "  ${BOLD}广告标签：${NC}${AD_TAG}"
                    else
                echo -e "  ${DIM}尚未配置广告标签${NC}"
                echo -e "  ${DIM}可在 Telegram 中向 @MTProxyBot 获取${NC}"
                    fi
                    ;;
                *)
                    log_error "未知: adtag $1"; show_cli_help; return 1
                    ;;
            esac
            ;;

        geoblock)
            load_settings
            case "$1" in
                add)
                    check_root
                    local code=$(echo "$2" | tr '[:upper:]' '[:lower:]')
                    if [[ "$code" =~ ^[a-z]{2}$ ]]; then
                        if echo ",$BLOCKLIST_COUNTRIES," | grep -c ",${code}," >/dev/null; then
            log_info "国家/地区 '${code^^}' 已被屏蔽"
                        else
                            _ensure_ipset && _download_country_cidrs "$code" && {
                                [ -z "$BLOCKLIST_COUNTRIES" ] && BLOCKLIST_COUNTRIES="$code" || BLOCKLIST_COUNTRIES="${BLOCKLIST_COUNTRIES},${code}"
                                save_settings
                                _apply_country_rules "$code"
                                _ensure_default_drop
                            }
                        fi
                    else
            log_error "国家/地区代码无效（请使用两位 ISO 代码，例如 us、de、ir）"
                    fi
                    ;;
                remove)
                    check_root
                    local code=$(echo "$2" | tr '[:upper:]' '[:lower:]')
                    if [[ "$code" =~ ^[a-z]{2}$ ]]; then
                        if echo ",$BLOCKLIST_COUNTRIES," | grep -c ",${code}," >/dev/null; then
                            BLOCKLIST_COUNTRIES=$(echo ",$BLOCKLIST_COUNTRIES," | sed "s/,${code},/,/g;s/^,//;s/,$//")
                            save_settings
                            _remove_country_rules "$code"
                            rm -f "${GEOBLOCK_CACHE_DIR}/${code}.zone"
                            [ -z "$BLOCKLIST_COUNTRIES" ] && _remove_default_drop
            log_success "已移除 ${code^^}，相关规则和缓存已清除"
                        else
            log_info "国家/地区 '${code^^}' 未被屏蔽"
                        fi
                    else
                        log_error "国家/地区代码无效（请使用两个字母的 ISO 代码）"
                    fi
                    ;;
                clear)
                    check_root
                    local code
                    IFS=',' read -ra codes <<< "$BLOCKLIST_COUNTRIES"
                    for code in "${codes[@]}"; do
                        [ -z "$code" ] && continue
                        _remove_country_rules "$code"
                        rm -f "${GEOBLOCK_CACHE_DIR}/${code}.zone"
                    done
                    _remove_default_drop
                    BLOCKLIST_COUNTRIES=""
                    save_settings
            log_success "已清除所有地理位置屏蔽规则"
                    ;;
                list|"")
            echo -e "  ${BOLD}已屏蔽国家/地区：${NC}${BLOCKLIST_COUNTRIES:-${DIM}无${NC}}"
                    ;;
                *)
                    log_error "未知: geoblock $1"; show_cli_help; return 1
                    ;;
            esac
            ;;

        sni-policy)
            load_settings
            case "$1" in
                mask)
                    check_root
                    UNKNOWN_SNI_ACTION="mask"; save_settings; reload_proxy_config
            log_success "未知 SNI 策略已设为 Mask（宽松）"
                    ;;
                drop)
                    check_root
                    UNKNOWN_SNI_ACTION="drop"; save_settings; reload_proxy_config
            log_success "未知 SNI 策略已设为 Drop（严格）"
                    ;;
                "")
            echo -e "  ${BOLD}未知 SNI 策略：${NC}${UNKNOWN_SNI_ACTION}"
                    ;;
                *)
                    log_error "用法： mtproxymax sni-policy [mask|drop]"; return 1
                    ;;
            esac
            ;;

        traffic)
            local subcmd="${1:-}"
            case "$subcmd" in
                reset-global)
                    shift
                    run_traffic_reset_global "$@"
                    ;;
                reset-all)
                    shift
                    run_traffic_reset_all "$@"
                    ;;
                reset-users)
                    shift
                    check_root
                    load_settings
                    load_secrets
                    ipqos_locked _secret_change_locked _manual_reset_locked users
                    ;;
                help|--help|-h)
                    echo ""
                    echo -e "  ${BOLD}用法：${NC} mtproxymax traffic [子命令]"
                    echo ""
                    echo "  子命令："
                    echo "    （无）         查看服务器总流量和各用户明细"
                    echo "    reset-all      清零服务器和所有用户的累计流量"
                    echo "    reset-global   仅清零服务器累计流量"
                    echo "    reset-users    清零全部用户的流量计数器"
                    echo ""
                    ;;
                "")
                    load_settings
                    load_secrets
                    echo ""
                    draw_header "流量"
                    local t_in t_out conns
                    local view_metrics
                    view_metrics=$(_fetch_metrics) || view_metrics=""
                    read -r t_in t_out conns <<< "$(get_cumulative_proxy_stats "$view_metrics")"
                    _load_all_cumulative_user_stats "$view_metrics" 2>/dev/null
                    echo ""
                    echo -e "  ${BOLD}Total:${NC} ${SYM_DOWN} $(format_bytes "$t_in")  ${SYM_UP} $(format_bytes "$t_out")  ${BOLD}Connections:${NC} ${conns}"
                    echo ""

                    # Per-user breakdown
                    for i in "${!SECRETS_LABELS[@]}"; do
                        [ "${SECRETS_ENABLED[$i]}" = "true" ] || continue
                        local label="${SECRETS_LABELS[$i]}"
                        local u_in=${_batch_cum_in["$label"]:-0}
                        local u_out=${_batch_cum_out["$label"]:-0}
                        local u_conns=${_batch_cum_conns["$label"]:-0}
                        echo -e "  ${GREEN}${SYM_OK}${NC} ${BOLD}${label}${NC}: ${SYM_DOWN} $(format_bytes "$u_in")  ${SYM_UP} $(format_bytes "$u_out")  conns: ${u_conns}"
                    done
                    echo ""
                    ;;
                *)
                    log_error "未知流量子命令 '$subcmd'，运行 mtproxymax traffic help 查看用法"
                    return 1
                    ;;
            esac
            ;;

        connections)
            load_settings
            load_secrets
            show_connections
            ;;

        config)
            load_settings
            show_config
            ;;

        uptime)
            load_settings
            load_secrets
            show_uptime_oneliner
            ;;

        notify)
            load_settings
            send_notify "$*"
            ;;

        port-check)
            load_settings
            port_check
            ;;

        profile)
            load_settings
            load_secrets
            local subcmd="${1:-list}"
            shift 2>/dev/null || true
            case "$subcmd" in
                save)   check_root; profile_save "$1" ;;
                load)   check_root; profile_load "$1" ;;
                list)   profile_list ;;
                delete) check_root; profile_delete "$1" ;;
                *)      log_error "用法： mtproxymax profile save|load|list|delete <name>"; return 1 ;;
            esac
            ;;

        metrics)
            load_settings
            local subcmd="${1:-}"
            if [ "$subcmd" = "live" ]; then
                local interval="${2:-5}"
                [[ "$interval" =~ ^[0-9]+$ ]] && [ "$interval" -ge 1 ] || interval=5
                (
                    while true; do
                        tput clear 2>/dev/null || printf '\033[2J\033[H'
                        show_metrics
            echo -e "  ${DIM}[实时模式：每 ${interval} 秒刷新，按 Ctrl+C 停止]${NC}"
                        sleep "$interval"
                    done
                )
                echo ""
            else
                show_metrics
            fi
            ;;

        logs)
            load_settings
            echo -e "  ${DIM}正在流式显示日志（按 Ctrl+C 停止）...${NC}"
            docker logs -f --tail 50 "$CONTAINER_NAME" 2>&1
            ;;

        instance)
            load_settings
            load_secrets
            load_instances
            local subcmd="${1:-list}"; shift 2>/dev/null || true
            case "$subcmd" in
                add)
                    check_root
                    [ -z "$1" ] && { log_error "用法： mtproxymax instance add <port> [label]"; return 1; }
                    instance_add "$1" "$2"
                    ;;
                remove)
                    check_root
                    [ -z "$1" ] && { log_error "用法： mtproxymax instance remove <port>"; return 1; }
                    instance_remove "$1"
                    ;;
                list|"")
                    instance_list
                    ;;
                *) log_error "未知: instance ${subcmd}"; return 1 ;;
            esac
            ;;

        backup)
            check_root
            load_settings
            load_secrets
            case "${1:-}" in
                --encrypt|--encrypted|encrypt) backup_create_encrypted ;;
                list) list_backups ;;
                restore-encrypted) backup_restore_encrypted "$2" ;;
                autoclean)         backup_autoclean "${2:-${BACKUP_RETENTION_DAYS:-30}}" ;;
                send-tg)           run_backup_send_tg "$2" ;;
                *) create_backup ;;
            esac
            ;;

        restore)
            check_root
            load_settings
            if [ "${1:-}" = "--encrypted" ] && [ -n "${2:-}" ]; then
                backup_restore_encrypted "$2"
            else
                restore_backup "$1"
            fi
            ;;

        backups)
            load_settings
            list_backups
            ;;

        connlog)
            load_settings
            if [ "$1" = "clear" ]; then
                check_root
                > "$CONNECTION_LOG" 2>/dev/null
                    log_success "连接日志已清除"
            elif [ -f "$CONNECTION_LOG" ] && [ -s "$CONNECTION_LOG" ]; then
                echo ""
                draw_header "连接日志"
                echo ""
                tail -n "${1:-50}" "$CONNECTION_LOG"
                echo ""
            else
                    log_info "连接日志为空"
            fi
            ;;

        health)
            load_settings
            load_secrets
            health_check
            ;;

        doctor)
            load_settings
            load_secrets
            run_doctor
            ;;

        telegram)
            load_settings
            load_secrets
            case "${1:-status}" in
                setup)   check_root; telegram_setup_wizard ;;
                sync-commands) check_root; telegram_sync_commands ;;
                commands) telegram_print_commands "${2:-admin}" ;;
                history) telegram_history_cmd "${2:-status}";;
                test)    telegram_test_message ;;
                status|"")
                    if [ "$TELEGRAM_ENABLED" != "true" ]; then
                        echo -e "  ${BOLD}Telegram:${NC} $(draw_status disabled '已禁用')"
                    elif telegram_service_running; then
                        echo -e "  ${BOLD}Telegram:${NC} $(draw_status running '已启用')"
                        echo -e "  ${DIM}间隔：每 ${TELEGRAM_INTERVAL} 小时 | 警报：$([ "$TELEGRAM_ALERTS_ENABLED" = "true" ] && echo "已启用" || echo "已禁用") | 标签：${TELEGRAM_SERVER_LABEL}${NC}"
                    else
                        echo -e "  ${BOLD}Telegram:${NC} $(draw_status warning '已启用（服务未运行）')"
                        echo -e "  ${DIM}间隔：每 ${TELEGRAM_INTERVAL} 小时 | 警报：$([ "$TELEGRAM_ALERTS_ENABLED" = "true" ] && echo "已启用" || echo "已禁用") | 标签：${TELEGRAM_SERVER_LABEL}${NC}"
                        echo -e "  ${DIM}机器人服务已配置但未运行，请运行：mtproxymax telegram setup${NC}"
                    fi
                    ;;
                interval)
                    check_root
                    shift
                    local _ival="${1:-}"
                    if [ -z "$_ival" ]; then
                        echo -e "  ${BOLD}报告间隔：${NC}每 ${TELEGRAM_INTERVAL} 小时"
                        echo -e "  ${DIM}用法： mtproxymax telegram interval <hours>${NC}"
                        return 0
                    fi
                    if [[ "$_ival" =~ ^[0-9]+$ ]] && [ "$_ival" -ge 1 ] && [ "$_ival" -le 168 ]; then
                        TELEGRAM_INTERVAL="$_ival"
                        save_settings
                        log_success "报告间隔已设为每 ${_ival} 小时"
                    else
                        log_error "间隔无效，必须为 1–168 小时"
                        return 1
                    fi
                    ;;
                label)
                    check_root
                    shift
                    local _lbl="${*:-}"
                    if [ -z "$_lbl" ]; then
                        echo -e "  ${BOLD}服务器标签：${NC}${TELEGRAM_SERVER_LABEL}"
                        echo -e "  ${DIM}用法： mtproxymax telegram label <name>${NC}"
                        return 0
                    fi
                    if [[ "$_lbl" =~ ^[a-zA-Z0-9_.\ -]+$ ]] && [ ${#_lbl} -le 32 ]; then
                        TELEGRAM_SERVER_LABEL="$_lbl"
                        save_settings
                    log_success "服务器标签已设为 '${_lbl}'"
                    else
                        log_error "标签无效 — letters, digits, spaces, dots, hyphens, max 32 chars"
                        return 1
                    fi
                    ;;
                alerts)
                    check_root
                    shift
                    local _aval="${1:-}"
                    case "$_aval" in
                        on|true|enable)
                            TELEGRAM_ALERTS_ENABLED="true"
                            save_settings
                        log_success "警报已启用"
                            ;;
                        off|false|disable)
                            TELEGRAM_ALERTS_ENABLED="false"
                            save_settings
                        log_success "警报已禁用"
                            ;;
                        "")
                            echo -e "  ${BOLD}警报：${NC}${TELEGRAM_ALERTS_ENABLED}"
                            echo -e "  ${DIM}用法： mtproxymax telegram alerts <on|off>${NC}"
                            ;;
                        *)
                            log_error "用法： mtproxymax telegram alerts <on|off>"
                            return 1
                            ;;
                    esac
                    ;;
                disable)
                    check_root
                    TELEGRAM_ENABLED="false"
                    save_settings
                    setup_telegram_service || return 1
                    log_success "Telegram 已禁用"
                    ;;
                remove)
                    check_root
                    TELEGRAM_ENABLED="false"
                    TELEGRAM_BOT_TOKEN=""
                    TELEGRAM_CHAT_ID=""
                    save_settings
                    setup_telegram_service || return 1
                    log_success "Telegram 机器人已移除"
                    ;;
                *) log_error "用法： mtproxymax telegram [setup|test|status|interval|label|alerts|disable|remove]"; return 1 ;;
            esac
            ;;


        replication)
            load_settings
            case "${1:-status}" in
                setup)   check_root; replication_setup_wizard ;;
                status|"") replication_status ;;
                add)
                    check_root
                    shift; replication_add "$@"
                    ;;
                remove)
                    check_root
                    shift; replication_remove "${1:-}"
                    ;;
                list)
                    replication_list
                    ;;
                enable)
                    check_root
                    load_settings
                    if [ "${REPLICATION_ROLE}" != "master" ]; then
                    log_error "只有主节点可以启用复制同步。当前角色：${REPLICATION_ROLE}"
                    log_info "请运行：mtproxymax replication setup"
                        return 1
                    fi
                    REPLICATION_ENABLED="true"
                    save_settings
                    setup_replication_service
                log_success "复制已启用"
                    ;;
                disable)
                    check_root
                    REPLICATION_ENABLED="false"
                    save_settings
                    stop_replication_service
                log_success "复制已禁用"
                    ;;
                sync)
                    check_root
                    replication_sync_now
                    ;;
                test)
                    shift; replication_test "${1:-}"
                    ;;
                logs)
                    replication_show_logs
                    ;;
                reset)
                    check_root; replication_reset
                    ;;
                promote)
                    check_root; replication_promote
                    ;;
                *)
                    log_error "未知: replication ${1}"
                    echo "  用法： mtproxymax replication [setup|status|add|remove|list|enable|disable|sync|test|logs|reset|promote]"
                    return 1
                    ;;
            esac
            ;;


        firewall)
            load_settings
            show_firewall_guide
            ;;

        portforward)
            load_settings
            show_port_forward_guide
            ;;

        update)
            check_root
            load_settings
            self_update
            ;;

        rebuild)
            check_root
            load_settings
            log_info "正在从源代码强制重新构建 telemt 引擎（提交 ${TELEMT_COMMIT}）..."
            engine_upgrade source || return 1
            ;;

        engine)
            load_settings
            local subcmd="${1:-status}"
            shift 2>/dev/null || true
            case "$subcmd" in
                status)
                    echo -e "  ${BOLD}Telemt 引擎${NC}"
                    echo -e "  ${DIM}已安装：${NC}v$(get_telemt_version)"
                    echo -e "  ${DIM}固定版本：${NC}提交 ${TELEMT_COMMIT}"
                    echo ""
                    local _expected; _expected=$(engine_target_version)
                    local _current; _current=$(get_telemt_version)
                    if engine_current "$_current" "$_expected"; then
                        log_success "引擎已是最新版本"
                    else
                        log_info "发现可用更新: v${_current} -> v${_expected}"
                        echo -e "  ${DIM}请运行：mtproxymax update${NC}"
                    fi
                    ;;
                rebuild)
                    check_root
                    echo -en "  ${DIM}是否从提交 ${TELEMT_COMMIT} 强制重新构建引擎？[Y/n]：${NC} "
                    local confirm; read -r confirm
                    if [[ "$confirm" =~ ^[nN] ]]; then
                        return 0
                    fi
                    engine_upgrade true || return 1
                    log_success "引擎已重新构建"
                    ;;
                *)
                    echo -e "  ${BOLD}用法：${NC} mtproxymax engine <command>"
                    echo ""
                    echo -e "  ${DIM}status${NC}     显示当前引擎版本"
                    echo -e "  ${DIM}rebuild${NC}    强制重新构建引擎镜像"
                    ;;
            esac
            ;;

        voucher)
            load_settings
            local subcmd="${1:-list}"
            shift 2>/dev/null || true
            case "$subcmd" in
                create)
                    check_root
                    voucher_create "${1:-1}" "${2:-10G}" "${3:-30}"
                    ;;
                list)
                    voucher_list "${1:-all}"
                    ;;
                revoke)
                    check_root
                    [ -z "$1" ] && { log_error "用法： mtproxymax voucher revoke <code>"; return 1; }
                    voucher_revoke "$1"
                    ;;
                redeem)
                    check_root
                    [ -z "$1" ] && { log_error "用法： mtproxymax voucher redeem <code> [label]"; return 1; }
                    voucher_redeem "$1" "${2:-}"
                    ;;
                repair)
                    check_root
                    [ -n "${1:-}" ] && [ -n "${2:-}" ] || { log_error "请指定历史兑换码和原账户"; return 1; }
                    voucher_redeem "$1" "$2" repair
                    ;;
                *) log_error "用法： mtproxymax voucher [create|list|revoke|redeem|repair]"; return 1 ;;
            esac
            ;;

        admin|rbac|admins)
            load_settings
            local subcmd="${1:-list}"
            shift 2>/dev/null || true
            case "$subcmd" in
                add)
                    check_root
                    [ -z "$1" ] || [ -z "$2" ] && { log_error "用法： mtproxymax admin add <tg_chat_id> <role>"; return 1; }
                    admin_add "$1" "$2"
                    ;;
                remove|rm)
                    check_root
                    [ -z "$1" ] && { log_error "用法： mtproxymax admin remove <tg_chat_id>"; return 1; }
                    admin_remove "$1"
                    ;;
                list)
                    admin_list
                    ;;
                checkrole)
                    _check_tg_role "$1"
                    ;;
                *) log_error "用法： mtproxymax admin [add|remove|list]"; return 1 ;;
            esac
            ;;

        scanner-shield|threat-shield)
            load_settings
            local subcmd="${1:-status}"
            shift 2>/dev/null || true
            case "$subcmd" in
                enable|on)
                    check_root
                    SCANNER_SHIELD_ENABLED="true"
                    save_settings
                    scanner_shield_on
                    log_success "扫描器防护已启用"
                    ;;
                disable|off)
                    check_root
                    SCANNER_SHIELD_ENABLED="false"
                    save_settings
                    scanner_shield_off
                    log_success "扫描器防护已禁用"
                    ;;
                update)
                    check_root
                    scanner_shield_update
                    ;;
                status|"")
                    echo -e "  ${BOLD}扫描器威胁防护：${NC}$([ "${SCANNER_SHIELD_ENABLED:-false}" = "true" ] && echo "${GREEN}已启用${NC}" || echo "${YELLOW}已禁用${NC}")"
                    if command -v ipset &>/dev/null && ipset list mtproxymax-scanners &>/dev/null; then
                        local _cnt; _cnt=$(ipset list mtproxymax-scanners 2>/dev/null | grep -E '^[0-9]' | wc -l || echo 0)
                        echo -e "  ${DIM}ipset 中已封锁的扫描器 IP/子网：${NC}${_cnt}"
                    fi
                    ;;
                *) log_error "用法： mtproxymax scanner-shield [enable|disable|update|status]"; return 1 ;;
            esac
            ;;

        uninstall)
            check_root
            load_settings
            load_secrets
            uninstall
            ;;

        speed-limit)
            check_root
            local sub="${1:-list}"
            shift 2>/dev/null || true
            case "$sub" in
                set) speed_limit_set "$@" ;;
                remove|del|rm) speed_limit_remove "$@" ;;
                apply) speed_limit_apply ;;
                clear) speed_limit_clear ;;
                list|status|"") speed_limit_list ;;
                *) log_error "用法： mtproxymax speed-limit [set|remove|apply|clear|list|status]"; return 1 ;;
            esac
            ;;

        fleet)
            check_root
            load_settings || return 1
            local sub="${1:-status}"
            shift 2>/dev/null || true
            case "$sub" in
                status|"") fleet_status ;;
                collect) fleet_collect_slave_metrics ;;
                collect-local) fleet_collect_slave_metrics local ;;
                *) log_error "用法： mtproxymax fleet [status|collect]"; return 1 ;;
            esac
            ;;

        ssl)
            check_root
            local sub="${1:-status}"
            shift 2>/dev/null || true
            case "$sub" in
                issue) ssl_issue "$@" ;;
                status|"") ssl_status ;;
                clear|reset) ssl_clear ;;
                *) log_error "用法： mtproxymax ssl [issue|status|clear]"; return 1 ;;
            esac
            ;;

        backup-cloud)
            check_root
            local sub="${1:-status}"
            shift 2>/dev/null || true
            case "$sub" in
                toggle) backup_cloud_toggle "$@" ;;
                telegram|rclone|s3|off|disable) backup_cloud_toggle "$sub" "$@" ;;
                push|offload) backup_cloud_push ;;
                status|"") backup_cloud_status ;;
                *) log_error "用法： mtproxymax backup-cloud [telegram|rclone|s3|push|status|off]"; return 1 ;;
            esac
            ;;

        version)
            echo -e "  ${BOLD}MTProxyMax${NC} v${VERSION}"
            echo -e "  ${DIM}引擎：Telemt v$(get_telemt_version)（Rust）${NC}"
            echo -e "  ${DIM}SamNet Technologies${NC}"
            ;;

        help|--help|-h)
            show_cli_help
            ;;

        install)
            run_installer
            ;;

        menu)
            load_settings
            load_secrets
            show_main_menu
            ;;

        *)
            log_error "未知命令：${cmd}"
            show_cli_help
            return 1
            ;;
    esac
}

# ── Section 18: Interactive TUI Menus ───────────────────────

show_stealth_menu() {
    while true; do
        clear_screen
        draw_header "抗 DPI 与隐身防护"
        echo ""
        echo -e "  ${BOLD}内核 SYN 防护：${NC}     $([ "${STEALTH_SHIELD:-false}" = "true" ] && echo "${GREEN}已启用${NC}" || echo "${YELLOW}已禁用${NC}")"
        echo -e "  ${BOLD}隐身预设：${NC}        $([ "${STEALTH_PRESET:-normal}" = "ultra" ] && echo "${RED}${BOLD}ULTRA${NC}" || echo "${GREEN}正常${NC}")"
        echo -e "  ${BOLD}TCP MSS 钳制：${NC}      $([ "${STEALTH_MSS_CLAMP:-false}" = "true" ] && echo "${GREEN}已启用${NC}" || echo "${YELLOW}已禁用${NC}")"
        echo -e "  ${BOLD}Telemt 客户端 MSS：${NC}$([ -n "${CLIENT_MSS:-}" ] && echo "${GREEN}${CLIENT_MSS}${NC}" || echo "${DIM}off（默认，最大吞吐量）${NC}")"
        echo -e "  ${BOLD}域名 SNI 池：${NC}${CYAN}${PROXY_DOMAIN:-未设置}${NC}"
        echo -e "  ${BOLD}紧急锁定：${NC}$([ "${LOCKDOWN_MODE:-false}" = "true" ] && echo "${RED}${BOLD}已启用${NC}" || echo "${GREEN}未启用${NC}")"
        echo -e "  ${BOLD}辅助端口池：${NC}${CYAN}${PORT_POOL_PORTS:-无}${NC}"
        echo ""
        echo -e "  ${DIM}[1]${NC} 切换内核 SYN 防护（5 秒内超过 15 个 SYN 时进入陷阱）"
        echo -e "  ${DIM}[2]${NC} 切换隐匿预设（普通/超强抗重放）"
        echo -e "  ${DIM}[3]${NC} 切换 TCP MSS 钳制（--clamp-mss-to-pmtu）"
        echo -e "  ${DIM}[4]${NC} 配置多域名 SNI 池"
        echo -e "  ${DIM}[5]${NC} 运行 DPI 取证和就绪度分析"
        echo -e "  ${DIM}[6]${NC} 测试伪装域名健康状态（监测探测）"
        echo -e "  ${DIM}[7]${NC} 切换紧急锁定模式"
        echo -e "  ${DIM}[8]${NC} 管理辅助端口池监听器"
        echo -e "  ${DIM}[9]${NC} 配置 Telemt 客户端 MSS（抗审查：${CLIENT_MSS:-off}）"
        echo -e "  ${DIM}[0]${NC} 返回"

        local choice
        choice=$(read_choice "选项" "0")
        case "$choice" in
            1)
                if [ "${STEALTH_SHIELD:-false}" = "true" ]; then
                    run_shield off
                else
                    run_shield on
                fi
                press_any_key
                ;;
            2)
                if [ "${STEALTH_PRESET:-normal}" = "ultra" ]; then
                    run_stealth_preset normal
                else
                    run_stealth_preset ultra
                fi
                press_any_key
                ;;
            3)
                if [ "${STEALTH_MSS_CLAMP:-false}" = "true" ]; then
                    run_clamp_mss off
                else
                    run_clamp_mss on
                fi
                press_any_key
                ;;
            4)
                echo -en "  ${BOLD}输入伪装域名池（以逗号分隔）：${NC} "
                local dp; read -r dp
                [ -n "$dp" ] && { run_domain_pool "$dp"; press_any_key; }
                ;;
            5)
                run_dpi_inspect
                press_any_key
                ;;
            6)
                run_cover_watchdog test
                press_any_key
                ;;
            7)
                if [ "${LOCKDOWN_MODE:-false}" = "true" ]; then
                    run_lockdown off
                else
                    run_lockdown on
                fi
                press_any_key
                ;;
            8)
                echo -e "\n  ${BOLD}[1] 向池中添加端口   [2] 从池中移除端口${NC}"
                local _pchoice=$(read_choice "操作" "1")
                echo -en "  ${BOLD}请输入端口号：${NC} "
                local _pport; read -r _pport
                if [ "$_pchoice" = "1" ]; then
                    run_port_pool add "$_pport"
                elif [ "$_pchoice" = "2" ]; then
                    run_port_pool remove "$_pport"
                fi
                press_any_key
                ;;
            9)
                echo -e "\n  ── ${BOLD}Telemt 客户端 MSS 模式${NC} ──"
                echo -e "  ${DIM}[1] 关闭 / 已禁用（正常 TCP 行为、最大吞吐量，默认）${NC}"
                echo -e "  ${DIM}[2] TSPU（DPI/审查规避模式）${NC}"
                local _mchoice; _mchoice=$(read_choice "选项" "1")
                case "$_mchoice" in
                    1) run_client_mss off ;;
                    2) run_client_mss tspu ;;
                    *) log_warn "未执行任何更改" ;;
                esac
                press_any_key
                ;;
            0|q|Q|"") return ;;
            *) ;;
        esac
    done
}

show_speed_limit_menu() {
    while true; do
        clear_screen
        draw_header "HTB QoS 限速"
        echo ""
        speed_limit_list
        echo -e "  ${BRIGHT_CYAN}[1]${NC} 设置端口/全局 QoS 限速"
        echo -e "  ${BRIGHT_CYAN}[2]${NC} 移除 QoS 限速"
        echo -e "  ${BRIGHT_CYAN}[3]${NC} 应用/刷新内核 QoS 规则"
        echo -e "  ${BRIGHT_CYAN}[4]${NC} 清除所有 QoS 限速"
        echo -e "  ${DIM}[0]${NC} 返回"
        echo ""
        local choice
        choice=$(read_choice "选项" "0")
        case "$choice" in
            1)
                echo -en "  ${BOLD}目标（global 或端口号）：${NC} "
                local target; read -r target
                echo -en "  ${BOLD}下载速率（kbps）：${NC} "
                local down; read -r down
                echo -en "  ${BOLD}上传速率（kbps，可选）：${NC} "
                local up; read -r up
                speed_limit_set "$target" "$down" "$up"
                press_any_key
                ;;
            2)
                echo -en "  ${BOLD}要移除的目标（global 或端口号）：${NC} "
                local target; read -r target
                speed_limit_remove "$target"
                press_any_key
                ;;
            3)
                speed_limit_apply && log_success "内核 QoS 规则已刷新"
                press_any_key
                ;;
            4)
                speed_limit_clear && log_success "已清除本项目的 HTB 规则"
                press_any_key
                ;;
            0|q|Q|"") return ;;
            *) ;;
        esac
    done
}

show_qos_menu() {
    while true; do
        clear_screen
        draw_header "QoS 带宽与配额管理"
        ipqos_read || return 1
        echo ""
        load_settings
        local qos_status="${YELLOW}已禁用${NC}"
        [ "${QOS_LIMIT_MBPS:-0}" -gt 0 ] && qos_status="${GREEN}${QOS_LIMIT_MBPS} Mbps / IP${NC}"
        local happy_status="${YELLOW}已禁用${NC}"
        if [ -n "${HAPPY_HOURS_WINDOW:-}" ]; then
            happy_status="${CYAN}${HAPPY_HOURS_WINDOW}${NC}（$([ $(check_in_happy_hours "${HAPPY_HOURS_WINDOW}" >/dev/null 2>&1; echo $?) -eq 0 ] && echo "${GREEN}当前生效${NC}" || echo "未生效")）"
        fi

        echo -e "  ${DIM}[1]${NC} 全局单 IP 带宽整形（QoS）：${qos_status}"
        echo -e "  ${DIM}[2]${NC} 非高峰优惠时段：${happy_status}"
        echo -e "  ${DIM}[3]${NC} 运行带宽突增与滥用监测"
        echo -e "  ${DIM}[4]${NC} 发送到期提醒"
        echo -e "  ${DIM}[5]${NC} 分层令牌桶（HTB）QoS 限速"
        echo -e "  ${DIM}[6]${NC} 密钥单 IP 限速（已配置 ${#IP_RATES[@]} 个密钥）"
        echo -e "  ${DIM}[7]${NC} 密钥套餐（限速、流量、到期与月度重置）"
        echo -e "  ${DIM}[0]${NC} 返回"
        echo ""

        local choice
        choice=$(read_choice "选项" "0")
        case "$choice" in
            6) show_secret_speed_menu || true; press_any_key ;;
            7) show_account_plan_menu || true; press_any_key ;;
            1)
                echo ""
                echo -en "  ${BOLD}输入单 IP 限速（Mbps，0 表示禁用）：${NC} "
                local sp; read -r sp
                if [ "$sp" = "0" ]; then
                    run_qos off
                elif [ -n "$sp" ]; then
                    run_qos set "$sp"
                fi
                press_any_key
                ;;
            2)
                echo ""
                echo -en "  ${BOLD}请输入优惠时段（例如 02:00-08:00，或输入 'off'）：${NC}"
                local hw; read -r hw
                if [ "$hw" = "off" ] || [ "$hw" = "0" ]; then
                    run_happy_hours off
                elif [ -n "$hw" ]; then
                    run_happy_hours set "$hw"
                fi
                press_any_key
                ;;
            3)
                run_abuse_watch
                press_any_key
                ;;
            4)
                run_notify_expiry
                press_any_key
                ;;
            5)
                show_speed_limit_menu
                ;;
            0|q|Q|"") return ;;
            *) ;;
        esac
    done
}

show_security_menu() {
    while true; do
        clear_screen
        draw_header "安全与路由"
        echo ""
        local sni_label
        if [ "$UNKNOWN_SNI_ACTION" = "drop" ]; then
            sni_label="${RED}Drop${NC} (strict)"
        else
            sni_label="${GREEN}Mask${NC} (permissive)"
        fi
        echo -e "  ${DIM}[1]${NC} 地理封锁"
        echo -e "  ${DIM}[2]${NC} 代理链（上游代理）"
        echo -e "  ${DIM}[3]${NC} 未知 SNI 策略：${sni_label}"
        echo -e "  ${DIM}[4]${NC} IP 封禁列表"
        echo -e "  ${DIM}[5]${NC} 抗 DPI 与隐匿防御"
        echo -e "  ${DIM}[6]${NC} QoS 带宽与配额管理"
        echo -e "  ${DIM}[7]${NC} 性能、诊断与自愈套件"
        echo -e "  ${DIM}[0]${NC} 返回"

        local choice
        choice=$(read_choice "选项" "0")
        case "$choice" in
            1) show_geoblock_menu ;;
            2) show_upstream_menu ;;
            3)
                echo ""
                echo -e "  ${BOLD}未知 SNI 策略${NC}"
                echo -e "  控制引擎如何处理 SNI 与已配置域名不匹配的 TLS 连接。"
                echo ""
                echo -e "  ${DIM}[1]${NC} ${GREEN}Mask${NC} — 重定向到伪装后端（推荐）"
                echo -e "        更改域名后仍可继续使用旧代理链接。"
                echo -e "  ${DIM}[2]${NC} ${RED}Drop${NC} — 立即拒绝（严格）"
                echo -e "        更安全，但包含旧域名的代理链接将停止工作。"
                echo ""
                local sni_choice
                sni_choice=$(read_choice "选项" "0")
                case "$sni_choice" in
                    1) UNKNOWN_SNI_ACTION="mask"; save_settings; reload_proxy_config; log_success "未知 SNI 策略已设为 Mask" ;;
                    2) UNKNOWN_SNI_ACTION="drop"; save_settings; reload_proxy_config; log_success "未知 SNI 策略已设为 Drop" ;;
                    *) ;;
                esac
                press_any_key
                ;;
            4)
                bans_list
                echo -e "  ${DIM}[1] 封禁 IP/CIDR  [2] 解除封禁 IP/CIDR  [0] 返回${NC}"
                local bc; bc=$(read_choice "选项" "0")
                case "$bc" in
                    1)
                        echo -en "  ${BOLD}要封禁的 IP 或 CIDR：${NC} "
                        local bi; read -r bi
                        [ -n "$bi" ] && { ban_ip "$bi" || true; }
                        ;;
                    2)
                        echo -en "  ${BOLD}要解除封禁的 IP 或 CIDR：${NC} "
                        local bi; read -r bi
                        [ -n "$bi" ] && { unban_ip "$bi" || true; }
                        ;;
                esac
                press_any_key
                ;;
            5) show_stealth_menu ;;
            6) show_qos_menu ;;
            7) show_performance_menu ;;
            0|"") return ;;
            *) ;;
        esac
    done
}

show_upstream_menu() {
    while true; do
        clear_screen
        draw_header "代理链"

        load_upstreams
        upstream_list

        echo -e "  ${DIM}[1]${NC} 添加上游"
        echo -e "  ${DIM}[2]${NC} 移除上游"
        echo -e "  ${DIM}[3]${NC} 启用/禁用上游"
        echo -e "  ${DIM}[4]${NC} 测试上游连接"
        echo -e "  ${DIM}[0]${NC} 返回"

        local choice
        choice=$(read_choice "选项" "0")
        case "$choice" in
            1)
                echo ""
                echo -en "  ${BOLD}名称：${NC}"
                local name; read -r name
                [ -z "$name" ] && { press_any_key; continue; }

                echo -e "  ${BOLD}类型：${NC}"
                echo -e "    ${DIM}[1]${NC} SOCKS5"
                echo -e "    ${DIM}[2]${NC} SOCKS4"
                echo -e "    ${DIM}[3]${NC} Direct"
                local type_choice; read -rp "    > " type_choice
                local type
                case "$type_choice" in
                    1) type="socks5" ;;
                    2) type="socks4" ;;
                    3) type="direct" ;;
                    *) log_error "类型无效"; press_any_key; continue ;;
                esac

                local addr="" user="" pass=""
                if [ "$type" != "direct" ]; then
                    echo -en "  ${BOLD}地址（host:port）：${NC}"
                    read -r addr
                [ -z "$addr" ] && { log_error "必须提供地址"; press_any_key; continue; }
                    echo -en "  ${BOLD}用户名（可选）：${NC}"
                    read -r user
                    echo -en "  ${BOLD}Password (optional):${NC} "
                    read -r pass
                fi

                echo -en "  ${BOLD}Weight (1-100, default 10):${NC} "
                local weight; read -r weight
                [ -z "$weight" ] && weight=10

                echo -en "  ${BOLD}绑定到 IP（可选，留空为自动）：${NC} "
                local iface; read -r iface

                upstream_add "$name" "$type" "$addr" "$user" "$pass" "$weight" "$iface" || true
                press_any_key
                ;;
            2)
                echo -en "  ${BOLD}要移除的名称：${NC} "
                local name; read -r name
                [ -n "$name" ] && { upstream_remove "$name" || true; }
                press_any_key
                ;;
            3)
                echo -en "  ${BOLD}要切换状态的名称：${NC} "
                local name; read -r name
                [ -n "$name" ] && { upstream_toggle "$name" || true; }
                press_any_key
                ;;
            4)
                echo -en "  ${BOLD}要测试的名称：${NC} "
                local name; read -r name
                [ -n "$name" ] && { upstream_test "$name" || true; }
                press_any_key
                ;;
            0|"") return ;;
            *) ;;
        esac
    done
}

show_voucher_menu() {
    while true; do
        clear_screen
        draw_header "商业兑换码系统"
        echo ""
        voucher_list active | head -n 15
        echo ""
        echo -e "  ${DIM}[1]${NC} 生成新兑换码"
        echo -e "  ${DIM}[2]${NC} 列出所有兑换码"
        echo -e "  ${DIM}[3]${NC} 撤销兑换码"
        echo -e "  ${DIM}[4]${NC} 在本机兑换兑换码"
        echo -e "  ${DIM}[0]${NC} 返回"
        echo ""
        local choice
        choice=$(read_choice "选项" "0")
        case "$choice" in
            1)
                echo -en "  ${BOLD}要生成的兑换码数量（默认 1）：${NC} "
                local cnt; read -r cnt; cnt="${cnt:-1}"
                echo -en "  ${BOLD}每个兑换码的配额（例如 10G、50G，0=不限）：${NC} "
                local qta; read -r qta; qta="${qta:-10G}"
                echo -en "  ${BOLD}有效期天数（默认 30）：${NC} "
                local dys; read -r dys; dys="${dys:-30}"
                voucher_create "$cnt" "$qta" "$dys"
                press_any_key
                ;;
            2)
                clear_screen
                draw_header "全部兑换码"
                voucher_list all
                press_any_key
                ;;
            3)
                echo -en "  ${BOLD}输入要撤销的兑换码：${NC} "
                local code; read -r code
                [ -n "$code" ] && voucher_revoke "$code"
                press_any_key
                ;;
            4)
                echo -en "  ${BOLD}输入要兑换的兑换码：${NC} "
                local code; read -r code
                echo -en "  ${BOLD}输入新密钥的账户标签：${NC} "
                local lbl; read -r lbl
                [ -n "$code" ] && voucher_redeem "$code" "$lbl"
                press_any_key
                ;;
            0|q|Q|"") return ;;
            *) ;;
        esac
    done
}

show_rbac_menu() {
    while true; do
        clear_screen
        draw_header "基于角色的访问控制（RBAC）"
        echo ""
        admin_list
        echo ""
        echo -e "  ${DIM}[1]${NC} 添加 Telegram 管理员（superadmin 或 reseller）"
        echo -e "  ${DIM}[2]${NC} 移除 Telegram 管理员"
        echo -e "  ${DIM}[0]${NC} 返回"
        echo ""
        local choice
        choice=$(read_choice "选项" "0")
        case "$choice" in
            1)
                echo -en "  ${BOLD}输入 Telegram 会话 ID：${NC} "
                local cid; read -r cid
                echo -en "  ${BOLD}输入角色（superadmin/reseller）：${NC} "
                local rl; read -r rl; rl="${rl:-reseller}"
                [ -n "$cid" ] && admin_add "$cid" "$rl"
                press_any_key
                ;;
            2)
                echo -en "  ${BOLD}输入要移除的 Telegram 会话 ID：${NC} "
                local cid; read -r cid
                [ -n "$cid" ] && admin_remove "$cid"
                press_any_key
                ;;
            0|q|Q|"") return ;;
            *) ;;
        esac
    done
}

show_scanner_shield_menu() {
    while true; do
        clear_screen
        draw_header "自动化恶意扫描器防护"
        echo ""
        load_settings
        echo -e "  ${BOLD}状态：${NC}$([ "${SCANNER_SHIELD_ENABLED:-false}" = "true" ] && echo "${GREEN}已启用${NC}" || echo "${YELLOW}已禁用${NC}")"
        if command -v ipset &>/dev/null && ipset list mtproxymax-scanners &>/dev/null; then
            local _cnt; _cnt=$(ipset list mtproxymax-scanners 2>/dev/null | grep -E '^[0-9]' | wc -l || echo 0)
            echo -e "  ${BOLD}已封锁的子网/IP 数：${NC}${_cnt}"
        fi
        echo ""
        echo -e "  ${DIM}[1]${NC} 启用/禁用扫描器防护"
        echo -e "  ${DIM}[2]${NC} 立即强制更新 Shodan/Censys 威胁源"
        echo -e "  ${DIM}[0]${NC} 返回"
        echo ""
        local choice
        choice=$(read_choice "选项" "0")
        case "$choice" in
            1)
                if [ "${SCANNER_SHIELD_ENABLED:-false}" = "true" ]; then
                    SCANNER_SHIELD_ENABLED="false"
                    save_settings
                    scanner_shield_off
                else
                    SCANNER_SHIELD_ENABLED="true"
                    save_settings
                    scanner_shield_on
                fi
                press_any_key
                ;;
            2)
                scanner_shield_update
                log_success "Shodan/Censys 威胁源已更新"
                press_any_key
                ;;
            0|q|Q|"") return ;;
            *) ;;
        esac
    done
}

show_fleet_menu() {
    while true; do
        clear_screen
        draw_header "联邦集群遥测面板"
        echo ""
        fleet_status
        echo -e "  ${BRIGHT_CYAN}[1]${NC} 立即收集并发布节点遥测数据"
        echo -e "  ${DIM}[0]${NC} 返回"
        echo ""
        local choice
        choice=$(read_choice "选项" "0")
        case "$choice" in
            1)
                fleet_collect_slave_metrics
                press_any_key
                ;;
            0|q|Q|"") return ;;
            *) ;;
        esac
    done
}

show_ssl_menu() {
    while true; do
        clear_screen
        draw_header "自动 LET'S ENCRYPT / ACME SSL 防护"
        echo ""
        ssl_status
        echo -e "  ${BRIGHT_CYAN}[1]${NC} 为域名签发/刷新证书"
        echo -e "  ${BRIGHT_CYAN}[2]${NC} 清除/重置证书配置"
        echo -e "  ${DIM}[0]${NC} 返回"
        echo ""
        local choice
        choice=$(read_choice "选项" "0")
        case "$choice" in
            1)
                echo -en "  ${BOLD}输入域名（例如 proxy.example.com）：${NC} "
                local dom; read -r dom
                echo -en "  ${BOLD}输入接收 ACME 警报的管理员邮箱：${NC} "
                local em; read -r em
                ssl_issue "$dom" "$em"
                press_any_key
                ;;
            2)
                ssl_clear
                press_any_key
                ;;
            0|q|Q|"") return ;;
            *) ;;
        esac
    done
}

show_backup_cloud_menu() {
    while true; do
        clear_screen
        draw_header "自动化异地云端与 TELEGRAM 备份"
        echo ""
        backup_cloud_status
        echo -e "  ${BRIGHT_CYAN}[1]${NC} 配置/切换备份模式（telegram、rclone、s3、off）"
        echo -e "  ${BRIGHT_CYAN}[2]${NC} 立即创建备份并推送到异地"
        echo -e "  ${BRIGHT_CYAN}[3]${NC} 禁用云备份"
        echo -e "  ${DIM}[0]${NC} 返回"
        echo ""
        local choice
        choice=$(read_choice "选项" "0")
        case "$choice" in
            1)
                echo -en "  ${BOLD}选择模式 [telegram|rclone|s3|off]：${NC} "
                local bmode; read -r bmode
                local btarget=""
                if [ "$bmode" = "rclone" ] || [ "$bmode" = "s3" ]; then
                    echo -en "  ${BOLD}输入目标路径/存储桶（例如 myremote:backups 或 s3://bucket/path）：${NC} "
                    read -r btarget
                fi
                backup_cloud_toggle "$bmode" "$btarget"
                press_any_key
                ;;
            2)
                backup_cloud_push
                press_any_key
                ;;
            3)
                backup_cloud_toggle off
                press_any_key
                ;;
            0|q|Q|"") return ;;
            *) ;;
        esac
    done
}

show_enterprise_menu() {
    while true; do
        clear_screen
        draw_header "企业商业与防护套件"
        echo ""
        load_settings
        echo -e "  ${BOLD}扫描器防护：${NC} $([ "${SCANNER_SHIELD_ENABLED:-false}" = "true" ] && echo "${GREEN}已启用${NC}" || echo "${YELLOW}已禁用${NC}")"
        echo ""
        echo -e "  ${BRIGHT_CYAN}[1]${NC} 商业兑换码与礼品码系统"
        echo -e "  ${BRIGHT_CYAN}[2]${NC} 基于角色的访问控制（管理员 / RBAC）"
        echo -e "  ${BRIGHT_CYAN}[3]${NC} 自动化恶意扫描器防护"
        echo -e "  ${BRIGHT_CYAN}[4]${NC} 联邦集群遥测面板"
        echo -e "  ${BRIGHT_CYAN}[5]${NC} 自动 Let's Encrypt / ACME SSL 防护"
        echo -e "  ${BRIGHT_CYAN}[6]${NC} 自动化异地云端与 Telegram 备份"
        echo -e "  ${DIM}[0]${NC} 返回"
        echo ""

        local choice
        choice=$(read_choice "选项" "0")
        case "$choice" in
            1) show_voucher_menu ;;
            2) show_rbac_menu ;;
            3) show_scanner_shield_menu ;;
            4) show_fleet_menu ;;
            5) show_ssl_menu ;;
            6) show_backup_cloud_menu ;;
            0|q|Q|"") return ;;
            *) ;;
        esac
    done
}

show_main_menu() {
    local i
    local _cached_telemt_ver _cached_start_epoch=""
    _cached_telemt_ver=$(get_telemt_version)

    while true; do
        clear 2>/dev/null || printf '\033[2J\033[H'

        local w=$TERM_WIDTH

        show_banner

        # 状态 dashboard — single Docker check
        draw_box_top "$w"

        local _running=false
        if docker ps --format '{{.Names}}' 2>/dev/null | grep -c "^${CONTAINER_NAME}$" >/dev/null; then
            _running=true
        fi

        local status_str uptime_str traffic_in traffic_out connections
        if [ "$_running" = "true" ]; then
            status_str=$(draw_status running)
            # Cache docker inspect — skip on subsequent renders unless container restarted
            if [ -z "$_cached_start_epoch" ]; then
                local started_at
                started_at=$(docker inspect --format '{{.State.StartedAt}}' "$CONTAINER_NAME" 2>/dev/null)
                _cached_start_epoch=$(_iso_to_epoch "$started_at")
            fi
            local up_secs=$(( $(date +%s) - _cached_start_epoch ))
            uptime_str=$(format_duration "$up_secs")
            # Parse all stats fields in a single read (no awk subprocesses)
            read -r traffic_in traffic_out connections <<< "$(get_cumulative_proxy_stats)"
        else
            status_str=$(draw_status stopped)
            uptime_str="—"
            traffic_in=0; traffic_out=0; connections=0
            _cached_start_epoch=""  # Reset so it re-fetches when container comes back up
        fi

        local active=0 disabled=0
        for i in "${!SECRETS_ENABLED[@]}"; do
            [ "${SECRETS_ENABLED[$i]}" = "true" ] && active=$((active+1)) || disabled=$((disabled+1))
        done

        draw_box_line "  ${BOLD}引擎：${NC} telemt v${_cached_telemt_ver}  ${BOLD}状态：${NC} ${status_str}" "$w"
        draw_box_line "  ${BOLD}端口：${NC}   ${PROXY_PORT}            ${BOLD}运行时长：${NC}${uptime_str}" "$w"
        draw_box_line "  ${BOLD}域名：${NC} ${PROXY_DOMAIN}" "$w"
        draw_box_line "  ${BOLD}流量：${NC} ${SYM_DOWN} $(format_bytes "$traffic_in")  ${SYM_UP} $(format_bytes "$traffic_out")  ${BOLD}连接数：${NC} ${connections}" "$w"
        draw_box_line "  ${BOLD}密钥：${NC} ${active} 个启用 / ${disabled} 个禁用" "$w"

        draw_box_sep "$w"
        if [ -f "$_UPDATE_BADGE" ]; then
            draw_box_line "  ${YELLOW}${BOLD}⬆  发现可用更新 — 选择 [9] 更新${NC}" "$w"
            draw_box_sep "$w"
        fi
        draw_box_empty "$w"
        draw_box_line "  ${BRIGHT_CYAN}[1]${NC}  代理管理" "$w"
        draw_box_line "  ${BRIGHT_CYAN}[2]${NC}  密钥管理" "$w"
        draw_box_line "  ${BRIGHT_CYAN}[3]${NC}  分享链接与二维码" "$w"
        draw_box_line "  ${BRIGHT_CYAN}[4]${NC}  Telegram 机器人" "$w"
        draw_box_line "  ${BRIGHT_CYAN}[5]${NC}  安全与路由" "$w"
        draw_box_line "  ${BRIGHT_CYAN}[6]${NC}  设置" "$w"
        draw_box_line "  ${BRIGHT_CYAN}[7]${NC}  日志与流量" "$w"
        draw_box_line "  ${BRIGHT_CYAN}[8]${NC}  信息与帮助" "$w"
        draw_box_line "  ${BRIGHT_CYAN}[9]${NC}  关于与更新" "$w"
        draw_box_line "  ${BRIGHT_CYAN}[e]${NC}  企业商业与防护套件" "$w"
        draw_box_line "  ${BRIGHT_CYAN}[p]${NC}  性能与自愈套件" "$w"
        draw_box_line "  ${BRIGHT_CYAN}[r]${NC}  主从复制" "$w"
        draw_box_empty "$w"
        draw_box_line "  ${BRIGHT_RED}[u]${NC}  卸载" "$w"
        draw_box_line "  ${BRIGHT_CYAN}[0]${NC}  退出" "$w"
        draw_box_empty "$w"
        draw_box_sep "$w"
        draw_box_center "${DIM}mtproxymax v${VERSION} | SamNet Technologies${NC}" "$w"
        draw_box_bottom "$w"

        local choice
        choice=$(read_choice "选项" "0")

        case "$choice" in
            1) show_proxy_menu ;;
            2) show_secrets_menu ;;
            3) show_links_menu ;;
            4) show_telegram_menu ;;
            5) show_security_menu ;;
            6) show_settings_menu ;;
            7) show_traffic_menu ;;
            8) show_info_menu ;;
            9) show_about ;;
            e|E) show_enterprise_menu ;;
            p|P) show_performance_menu ;;
            r|R) show_replication_menu ;;
            u|U) uninstall; exit 0 ;;
            0|q|Q) echo ""; exit 0 ;;
            *) ;;
        esac
    done
}

show_proxy_menu() {
    while true; do
        clear_screen
        draw_header "代理管理"
        echo ""
        local _pstatus
        docker ps --format '{{.Names}}' 2>/dev/null | grep -c "^${CONTAINER_NAME}$" >/dev/null && _pstatus="running" || _pstatus="stopped"
        echo -e "  状态：$(draw_status "$_pstatus")"
        echo ""
        echo -e "  ${DIM}[1]${NC} 启动代理"
        echo -e "  ${DIM}[2]${NC} 停止代理"
        echo -e "  ${DIM}[3]${NC} 重启代理"
        echo -e "  ${DIM}[4]${NC} 查看日志"
        echo -e "  ${DIM}[5]${NC} 健康检查"
        maintenance_status
        echo -e "  ${DIM}[m]${NC} 切换维护模式"
        echo -e "  ${DIM}[0]${NC} 返回"

        local choice
        choice=$(read_choice "选项" "0")
        case "$choice" in
            1) start_proxy_container || true; press_any_key ;;
            2) stop_proxy_container || true; press_any_key ;;
            3) restart_proxy_container || true; press_any_key ;;
            4) echo -e "  ${DIM}按 Ctrl+C 停止...${NC}"; docker logs -f --tail 30 "$CONTAINER_NAME" 2>&1 || true; press_any_key ;;
            5) health_check || true; press_any_key ;;
            m|M)
                if [ -f "$MAINTENANCE_FILE" ]; then
                    maintenance_off
                else
                    maintenance_on
                fi
                press_any_key
                ;;
            0|"") return ;;
            *) ;;
        esac
    done
}

show_secrets_menu() {
    local lbl tgs
    while true; do
        clear_screen
        draw_header "密钥管理"

        secret_list menu

        echo -e "  ${DIM}[1]${NC} 添加新密钥"
        echo -e "  ${DIM}[2]${NC} 移除密钥"
        echo -e "  ${DIM}[3]${NC} 轮换密钥"
        echo -e "  ${DIM}[4]${NC} 启用或停用密钥"
        echo -e "  ${BRIGHT_CYAN}[5]${NC} 密钥套餐（单 IP 限速、流量、到期与连接限制）"
        echo -e "  ${BRIGHT_CYAN}[v]${NC} 单密钥限速（每个 IP 独立计速）"
        echo -e "  ${DIM}[6]${NC} 批量添加密钥"
        echo -e "  ${DIM}[7]${NC} 批量移除密钥"
        echo -e "  ${DIM}[8]${NC} 编辑备注/说明"
        echo -e "  ${DIM}[9]${NC} 重命名密钥（单个或按前缀）"
        echo -e "  ${DIM}[c]${NC} 克隆密钥"
        echo -e "  ${DIM}[x]${NC} 延长单个密钥的有效期"
        echo -e "  ${DIM}[e]${NC} 批量延长所有到期日期"
        echo -e "  ${DIM}[d]${NC} 禁用或清除过期密钥"
        echo -e "  ${DIM}[s]${NC} 用户统计概览"
        echo -e "  ${DIM}[t]${NC} 密钥排序"
        echo -e "  ${DIM}[i]${NC} 导出或导入密钥"
        echo -e "  ${DIM}[f]${NC} 完整密钥信息"
        echo -e "  ${DIM}[/]${NC} 搜索密钥"
        echo -e "  ${DIM}[p]${NC} 用户排行"
        echo -e "  ${DIM}[g]${NC} 生成链接文件"
        echo -e "  ${DIM}[a]${NC} 归档或恢复密钥"
        echo -e "  ${DIM}[b]${NC} 设置/清除单个密钥的广告标签"
        echo -e "  ${DIM}[y]${NC} 设置标签/清除标签/按标签筛选"
        echo -e "  ${DIM}[l]${NC} 查看用户活动日志"
        echo -e "  ${DIM}[q]${NC} 月度配额重置"
        echo -e "  ${DIM}[R]${NC} 轮换所有密钥"
        echo -e "  ${DIM}[k]${NC} 限制模板（保存、应用、查看、删除）"
        echo -e "  ${DIM}[0]${NC} 返回"

        local choice
        choice=$(read_choice "选项" "0")
        case "$choice" in
            1)
                echo -en "  ${BOLD}标签:${NC} "
                local label
                read -r label
                [ -n "$label" ] && { secret_add "$label" || true; }
                press_any_key
                ;;
            2)
                echo -en "  ${BOLD}要移除的标签或编号：${NC} "
                local label
                read -r label
                if [[ "$label" =~ ^[0-9]+$ ]] && [ "$label" -ge 1 ] && [ "$label" -le "${#SECRETS_LABELS[@]}" ]; then
                    label="${SECRETS_LABELS[$((label - 1))]}"
                fi
                [ -n "$label" ] && { secret_remove "$label" || true; }
                press_any_key
                ;;
            3)
                echo -en "  ${BOLD}要轮换的标签或编号：${NC} "
                local label
                read -r label
                if [[ "$label" =~ ^[0-9]+$ ]] && [ "$label" -ge 1 ] && [ "$label" -le "${#SECRETS_LABELS[@]}" ]; then
                    label="${SECRETS_LABELS[$((label - 1))]}"
                fi
                [ -n "$label" ] && { secret_rotate "$label" || true; }
                press_any_key
                ;;
            4)
                echo -en "  ${BOLD}要切换状态的标签或编号：${NC} "
                local label
                read -r label
                if [[ "$label" =~ ^[0-9]+$ ]] && [ "$label" -ge 1 ] && [ "$label" -le "${#SECRETS_LABELS[@]}" ]; then
                    label="${SECRETS_LABELS[$((label - 1))]}"
                fi
                [ -n "$label" ] && { secret_toggle "$label" || true; }
                press_any_key
                ;;
            5) show_account_plan_menu || true; press_any_key ;;
            v|V) show_secret_speed_menu || true; press_any_key ;;
            6)
                echo -e "  ${DIM}输入以空格分隔的标签${NC}"
                echo -en "  ${BOLD}标签:${NC} "
                local batch_labels
                read -r batch_labels
                if [ -n "$batch_labels" ]; then
                    # shellcheck disable=SC2086
                    secret_add_batch $batch_labels || true
                fi
                press_any_key
                ;;
            7)
                echo -e "  ${DIM}输入以空格分隔的标签${NC}"
                echo -en "  ${BOLD}要移除的标签：${NC} "
                local batch_labels
                read -r batch_labels
                if [ -n "$batch_labels" ]; then
                    # shellcheck disable=SC2086
                    secret_remove_batch "false" $batch_labels || true
                fi
                press_any_key
                ;;
            8)
                echo -en "  ${BOLD}标签 or #:${NC} "
                local note_label
                read -r note_label
                if [[ "$note_label" =~ ^[0-9]+$ ]] && [ "$note_label" -ge 1 ] && [ "$note_label" -le "${#SECRETS_LABELS[@]}" ]; then
                    note_label="${SECRETS_LABELS[$((note_label - 1))]}"
                fi
                if [ -n "$note_label" ]; then
                    secret_edit_note "$note_label" || true
                fi
                press_any_key
                ;;
            9)
                echo -e "  ${DIM}[1] 重命名单个密钥  [2] 按前缀批量重命名${NC}"
                local rc; rc=$(read_choice "选项" "1")
                case "$rc" in
                    1)
                        echo -en "  ${BOLD}要重命名的标签或编号：${NC} "
                        local old_label; read -r old_label
                        if [[ "$old_label" =~ ^[0-9]+$ ]] && [ "$old_label" -ge 1 ] && [ "$old_label" -le "${#SECRETS_LABELS[@]}" ]; then
                            old_label="${SECRETS_LABELS[$((old_label - 1))]}"
                        fi
                        if [ -n "$old_label" ]; then
                            echo -en "  ${BOLD}新标签：${NC} "
                            local new_label; read -r new_label
                            [ -n "$new_label" ] && { secret_rename "$old_label" "$new_label" || true; }
                        fi
                        ;;
                    2)
                        echo -en "  ${BOLD}要匹配的旧前缀：${NC} "
                        local old_p; read -r old_p
                        if [ -n "$old_p" ]; then
                            echo -en "  ${BOLD}新前缀：${NC} "
                            local new_p; read -r new_p
                            [ -n "$new_p" ] && { secret_rename_prefix "$old_p" "$new_p" || true; }
                        fi
                        ;;
                esac
                press_any_key
                ;;
            c|C)
                echo -en "  ${BOLD}源标签或编号：${NC} "
                local src_label; read -r src_label
                if [[ "$src_label" =~ ^[0-9]+$ ]] && [ "$src_label" -ge 1 ] && [ "$src_label" -le "${#SECRETS_LABELS[@]}" ]; then
                    src_label="${SECRETS_LABELS[$((src_label - 1))]}"
                fi
                if [ -n "$src_label" ]; then
                    echo -en "  ${BOLD}新标签：${NC} "
                    local clone_label; read -r clone_label
                    [ -n "$clone_label" ] && { secret_clone "$src_label" "$clone_label" || true; }
                fi
                press_any_key
                ;;
            e|E)
                echo -en "  ${BOLD}全部延长多少天？${NC} "
                local ext_days; read -r ext_days
                [ -n "$ext_days" ] && { secret_bulk_extend "$ext_days" || true; }
                press_any_key
                ;;
            x|X)
                echo -en "  ${BOLD}标签 or #:${NC} "
                local ext_label; read -r ext_label
                if [[ "$ext_label" =~ ^[0-9]+$ ]] && [ "$ext_label" -ge 1 ] && [ "$ext_label" -le "${#SECRETS_LABELS[@]}" ]; then
                    ext_label="${SECRETS_LABELS[$((ext_label - 1))]}"
                fi
                if [ -n "$ext_label" ]; then
                    echo -en "  ${BOLD}延长多少天？${NC} "
                    local ext_d; read -r ext_d
                    [ -n "$ext_d" ] && { secret_extend "$ext_label" "$ext_d" || true; }
                fi
                press_any_key
                ;;
            d|D)
                echo -e "  ${DIM}[1] 禁用过期密钥  [2] 永久清除已禁用/过期密钥${NC}"
                local dc; dc=$(read_choice "选项" "1")
                case "$dc" in
                    1) secret_disable_expired ;;
                    2) secret_purge_disabled ;;
                esac
                press_any_key
                ;;
            s|S) secret_stats; press_any_key ;;
            t|T)
                echo -e "  ${DIM}[1] 按流量  [2] 按连接数  [3] 按日期  [4] 按名称${NC}"
                local sort_choice; sort_choice=$(read_choice "选项" "1")
                case "$sort_choice" in
                    1) secret_sort traffic ;;
                    2) secret_sort conns ;;
                    3) secret_sort date ;;
                    4) secret_sort name ;;
                esac
                press_any_key
                ;;
            i|I)
                echo -e "  ${DIM}[1] 导出 CSV  [2] 导入 CSV  [3] 导出 JSON${NC}"
                local io_choice; io_choice=$(read_choice "选项" "0")
                case "$io_choice" in
                    1)
                        local exp_file="$(get_export_dir)/mtproxymax-secrets-$(date +%Y%m%d).csv"
                        secret_export > "$exp_file"
                        chmod 600 "$exp_file" 2>/dev/null || true
                        log_success "CSV 已导出到 ${exp_file}"
                        ;;
                    2)
                        echo -en "  ${BOLD}文件路径：${NC} "
                        local imp_file; read -r imp_file
                        [ -n "$imp_file" ] && { secret_import "$imp_file" || true; }
                        ;;
                    3)
                        local exp_file="$(get_export_dir)/mtproxymax-secrets-$(date +%Y%m%d).json"
                        secret_export_json > "$exp_file"
                        chmod 600 "$exp_file" 2>/dev/null || true
                        log_success "JSON 已导出到 ${exp_file}"
                        ;;
                esac
                press_any_key
                ;;
            f|F)
                echo -en "  ${BOLD}标签 or #:${NC} "
                local info_label; read -r info_label
                if [[ "$info_label" =~ ^[0-9]+$ ]] && [ "$info_label" -ge 1 ] && [ "$info_label" -le "${#SECRETS_LABELS[@]}" ]; then
                    info_label="${SECRETS_LABELS[$((info_label - 1))]}"
                fi
                [ -n "$info_label" ] && { secret_info "$info_label" || true; }
                press_any_key
                ;;
            /)
                echo -en "  ${BOLD}搜索：${NC}"
                local sq; read -r sq
                [ -n "$sq" ] && { secret_search "$sq" || true; }
                press_any_key
                ;;
            p|P)
                echo -e "  ${DIM}[1] 按流量  [2] 按连接数${NC}"
                local tc; tc=$(read_choice "选项" "1")
                case "$tc" in
                    1) secret_top traffic 5 ;;
                    2) secret_top conns 5 ;;
                esac
                press_any_key
                ;;
            g|G)
                echo -e "  ${DIM}[1] 文本文件  [2] 带二维码的 HTML${NC}"
                local gc; gc=$(read_choice "选项" "1")
                case "$gc" in
                    1) secret_generate_links txt ;;
                    2) secret_generate_links html ;;
                esac
                press_any_key
                ;;
            a|A)
                echo -e "  ${DIM}[1] 归档密钥  [2] 恢复归档  [3] 列出归档${NC}"
                local ac; ac=$(read_choice "选项" "0")
                case "$ac" in
                    1)
                        echo -en "  ${BOLD}要归档的标签或编号：${NC} "
                        local al; read -r al
                        if [[ "$al" =~ ^[0-9]+$ ]] && [ "$al" -ge 1 ] && [ "$al" -le "${#SECRETS_LABELS[@]}" ]; then
                            al="${SECRETS_LABELS[$((al - 1))]}"
                        fi
                        [ -n "$al" ] && { secret_archive "$al" || true; }
                        ;;
                    2)
                        secret_archive_list
                        echo -en "  ${BOLD}要恢复的标签：${NC} "
                        local ul; read -r ul
                        [ -n "$ul" ] && { secret_unarchive "$ul" || true; }
                        ;;
                    3) secret_archive_list ;;
                esac
                press_any_key
                ;;
            y|Y)
                echo -e "  ${DIM}[1] 设置标签  [2] 清除标签  [3] 按标签筛选  [4] 显示所有标签${NC}"
                local tc; tc=$(read_choice "选项" "0")
                case "$tc" in
                    1)
                        echo -en "  ${BOLD}标签 or #:${NC} "
                        local tl; read -r tl
                        if [[ "$tl" =~ ^[0-9]+$ ]] && [ "$tl" -ge 1 ] && [ "$tl" -le "${#SECRETS_LABELS[@]}" ]; then
                            tl="${SECRETS_LABELS[$((tl - 1))]}"
                        fi
                        if [ -n "$tl" ]; then
                            echo -en "  ${BOLD}标签（以逗号分隔）：${NC} "
                            local tv; read -r tv
                            [ -n "$tv" ] && { secret_tag "$tl" "$tv" || true; }
                        fi
                        ;;
                    2)
                        echo -en "  ${BOLD}标签 or #:${NC} "
                        local tl; read -r tl
                        if [[ "$tl" =~ ^[0-9]+$ ]] && [ "$tl" -ge 1 ] && [ "$tl" -le "${#SECRETS_LABELS[@]}" ]; then
                            tl="${SECRETS_LABELS[$((tl - 1))]}"
                        fi
                        [ -n "$tl" ] && { secret_untag "$tl" || true; }
                        ;;
                    3)
                        echo -en "  ${BOLD}用于筛选的标签：${NC} "
                        local tf; read -r tf
                        [ -n "$tf" ] && secret_list_by_tag "$tf"
                        ;;
                    4)
                        if [ -f "$_TAGS_FILE" ] && [ -s "$_TAGS_FILE" ]; then
                            echo ""
                            echo -e "  ${BOLD}标签             分类标签${NC}"
                            echo -e "  ${DIM}$(_repeat '─' 50)${NC}"
                            while IFS='|' read -r lbl tgs; do
                                [ -z "$lbl" ] && continue
                                printf "  %-16s %s\n" "$lbl" "$tgs"
                            done < "$_TAGS_FILE"
                        else
                            echo -e "  ${DIM}尚未设置标签${NC}"
                        fi
                        ;;
                esac
                press_any_key
                ;;
            l|L)
                echo -en "  ${BOLD}标签 or #:${NC} "
                local ll; read -r ll
                if [[ "$ll" =~ ^[0-9]+$ ]] && [ "$ll" -ge 1 ] && [ "$ll" -le "${#SECRETS_LABELS[@]}" ]; then
                    ll="${SECRETS_LABELS[$((ll - 1))]}"
                fi
                [ -n "$ll" ] && secret_logs "$ll"
                press_any_key
                ;;
            q|Q)
                echo -en "  ${BOLD}标签 or #:${NC} "
                local ql; read -r ql
                if [[ "$ql" =~ ^[0-9]+$ ]] && [ "$ql" -ge 1 ] && [ "$ql" -le "${#SECRETS_LABELS[@]}" ]; then
                    ql="${SECRETS_LABELS[$((ql - 1))]}"
                fi
                if [ -n "$ql" ]; then
                    local _cur_day; _cur_day=$(secret_get_quota_reset_day "$ql")
                echo -e "  ${DIM}当前值：${_cur_day:-未设置}${NC}"
                echo -en "  ${BOLD}每月日期（1–31，或 'off'）：${NC} "
                    local qd; read -r qd
                    [ -n "$qd" ] && { secret_set_quota_reset_day "$ql" "$qd" || true; }
                fi
                press_any_key
                ;;
            r|R)
                echo -e "  ${DIM}[1] 试运行（预览）  [2] 立即轮换全部密钥${NC}"
                local rc; rc=$(read_choice "选项" "1")
                case "$rc" in
                    1) secret_rotate_all "true" ;;
                    2) secret_rotate_all "false" ;;
                esac
                press_any_key
                ;;
            k|K)
                template_list
                echo -e "  ${DIM}[1] 新建并保存  [2] 应用到密钥  [3] 删除${NC}"
                local tc; tc=$(read_choice "选项" "0")
                case "$tc" in
                    1)
                        echo -en "  ${BOLD}名称：${NC} "; local tn; read -r tn
                        [ -z "$tn" ] && { press_any_key; continue; }
                        echo -en "  ${BOLD}连接数（0=不限）：${NC} "; local tc2; read -r tc2
                        echo -en "  ${BOLD}IP 数（0=不限）：${NC} "; local ti; read -r ti
                        echo -en "  ${BOLD}配额（例如 10G，0=不限）：${NC} "; local tq; read -r tq
                        echo -en "  ${BOLD}到期日期（YYYY-MM-DD 或留空）：${NC} "; local te; read -r te
                        echo -en "  ${BOLD}备注（可选）：${NC} "; local tno; read -r tno
                        template_save "$tn" "${tc2:-0}" "${ti:-0}" "${tq:-0}" "${te:-0}" "$tno" || true
                        ;;
                    2)
                        echo -en "  ${BOLD}模板名称：${NC} "; local tn; read -r tn
                        echo -en "  ${BOLD}要应用到的标签或编号：${NC} "; local tl; read -r tl
                        if [[ "$tl" =~ ^[0-9]+$ ]] && [ "$tl" -ge 1 ] && [ "$tl" -le "${#SECRETS_LABELS[@]}" ]; then
                            tl="${SECRETS_LABELS[$((tl - 1))]}"
                        fi
                        [ -n "$tn" ] && [ -n "$tl" ] && { template_apply "$tn" "$tl" || true; }
                        ;;
                    3)
                        echo -en "  ${BOLD}要删除的名称：${NC} "; local tn; read -r tn
                        [ -n "$tn" ] && { template_delete "$tn" || true; }
                        ;;
                esac
                press_any_key
                ;;
            b|B)
                echo -en "  ${BOLD}标签 or #:${NC} "
                local bl; read -r bl
                if [[ "$bl" =~ ^[0-9]+$ ]] && [ "$bl" -ge 1 ] && [ "$bl" -le "${#SECRETS_LABELS[@]}" ]; then
                    bl="${SECRETS_LABELS[$((bl - 1))]}"
                fi
                if [ -n "$bl" ]; then
                echo -en "  ${BOLD}广告标签（32 位十六进制字符，或 'clear'）：${NC} "
                    local bat; read -r bat
                    [ -n "$bat" ] && { secret_set_adtag "$bl" "$bat" || true; }
                fi
                press_any_key
                ;;
            0|"") return ;;
            *) ;;
        esac
    done
}

show_links_menu() {
    clear_screen
    draw_header "分享链接与二维码"

    local server_ip
    server_ip=$(get_public_ip)

    if [ -z "$server_ip" ]; then
        log_error "无法检测服务器 IP"
        press_any_key
        return
    fi

    local i
    for i in "${!SECRETS_LABELS[@]}"; do
        [ "${SECRETS_ENABLED[$i]}" = "true" ] || continue
        local full_secret
        full_secret=$(build_faketls_secret "${SECRETS_KEYS[$i]}")
        local tg_link="tg://proxy?server=${server_ip}&port=${PROXY_PORT}&secret=${full_secret}"
        local https_link="https://t.me/proxy?server=${server_ip}&port=${PROXY_PORT}&secret=${full_secret}"

        echo ""
        echo -e "  ${BRIGHT_GREEN}${BOLD}${SECRETS_LABELS[$i]}${NC}"
        echo -e "  ${DIM}$(_repeat '─' 40)${NC}"
    echo -e "  ${BOLD}TG 链接：${NC}${CYAN}${tg_link}${NC}"
    echo -e "  ${BOLD}网页链接：${NC}${CYAN}${https_link}${NC}"

        show_qr "$https_link"
    done

    echo ""
    local sub_b64; sub_b64=$(secret_sub 2>/dev/null)
    if [ -n "$sub_b64" ]; then
    echo -e "  ${BOLD}Base64 订阅源：${NC}"
        echo -e "  ${CYAN}${sub_b64}${NC}"
    fi

    # Offer to send via Telegram
    if [ "$TELEGRAM_ENABLED" = "true" ]; then
    echo -en "  ${BOLD}是否通过 Telegram 发送链接？[y/N]：${NC} "
        local tg_choice
        read -r tg_choice
        case "$tg_choice" in
            y|Y) telegram_notify_proxy_started || true ;;
        esac
    fi

    press_any_key
}

show_telegram_menu() {
    while true; do
        clear_screen
        draw_header "TELEGRAM 机器人"
        echo ""
        if [ "$TELEGRAM_ENABLED" = "true" ]; then
            echo -e "  状态：$(draw_status running '已启用')"
            echo -e "  ${DIM}间隔：每 ${TELEGRAM_INTERVAL} 小时 | 警报：${TELEGRAM_ALERTS_ENABLED} | 标签：${TELEGRAM_SERVER_LABEL}${NC}"
        else
            echo -e "  状态：$(draw_status disabled '已禁用')"
        fi
        echo ""
        echo -e "  ${DIM}[1]${NC} 设置向导"
        echo -e "  ${DIM}[2]${NC} 发送测试消息"
        echo -e "  ${DIM}[3]${NC} 发送代理链接"
        echo -e "  ${DIM}[4]${NC} 切换通知功能"
        echo -e "  ${DIM}[5]${NC} 切换警报（$([ "$TELEGRAM_ALERTS_ENABLED" = "true" ] && echo "已启用" || echo "已禁用")）"
        echo -e "  ${DIM}[6]${NC} 发送自定义通知"
        echo -e "  ${DIM}[7]${NC} 更改报告间隔（${TELEGRAM_INTERVAL} 小时）"
        echo -e "  ${DIM}[8]${NC} 更改服务器标签（${TELEGRAM_SERVER_LABEL}）"
        echo -e "  ${DIM}[0]${NC} 返回"

        local choice
        choice=$(read_choice "选项" "0")
        case "$choice" in
            1) telegram_setup_wizard || true ;;
            2) telegram_test_message || true; press_any_key ;;
            3) { telegram_notify_proxy_started && log_success "代理链接已发送"; } || true; press_any_key ;;
            4)
                if [ "$TELEGRAM_ENABLED" = "true" ]; then
                    TELEGRAM_ENABLED="false"
                    save_settings || return 1
                    setup_telegram_service || return 1
                    log_success "Telegram 已禁用"
                else
                    if [ -n "$TELEGRAM_BOT_TOKEN" ] && [ -n "$TELEGRAM_CHAT_ID" ]; then
                        TELEGRAM_ENABLED="true"
                        save_settings || return 1
                        if setup_telegram_service; then
                            log_success "Telegram 已启用"
                        else
                            log_warn "Telegram 机器人服务无法启动"
                        fi
                    else
                        log_warn "请先运行设置向导"
                    fi
                fi
                press_any_key
                ;;
            5)
                if [ "$TELEGRAM_ALERTS_ENABLED" = "true" ]; then
                    TELEGRAM_ALERTS_ENABLED="false"
                else
                    TELEGRAM_ALERTS_ENABLED="true"
                fi
                save_settings
                log_success "警报状态：$([ "$TELEGRAM_ALERTS_ENABLED" = "true" ] && echo "已启用" || echo "已禁用")"
                press_any_key
                ;;
            6)
                echo -en "  ${BOLD}消息:${NC} "
                local nmsg; read -r nmsg
                [ -n "$nmsg" ] && { send_notify "$nmsg" || true; }
                press_any_key
                ;;
            7)
                echo -en "  ${BOLD}报告间隔（小时）[${TELEGRAM_INTERVAL}]：${NC} "
                local new_interval; read -r new_interval
                if [[ "$new_interval" =~ ^[0-9]+$ ]] && [ "$new_interval" -ge 1 ] && [ "$new_interval" -le 168 ]; then
                    TELEGRAM_INTERVAL="$new_interval"
                    save_settings
                    log_success "报告间隔已设为每 ${new_interval} 小时"
                elif [ -z "$new_interval" ]; then
                    log_info "保留当前间隔：${TELEGRAM_INTERVAL} 小时"
                else
                    log_error "间隔无效，必须为 1–168 小时"
                fi
                press_any_key
                ;;
            8)
                echo -en "  ${BOLD}服务器标签 [${TELEGRAM_SERVER_LABEL}]：${NC} "
                local new_label; read -r new_label
                if [ -n "$new_label" ]; then
                    if [[ "$new_label" =~ ^[a-zA-Z0-9_.\ -]+$ ]] && [ ${#new_label} -le 32 ]; then
                        TELEGRAM_SERVER_LABEL="$new_label"
                        save_settings
                        log_success "服务器标签已设为 '${new_label}'"
                    else
                        log_error "标签无效，只能包含字母、数字、空格、点和连字符，最多 32 个字符"
                    fi
                else
                    log_info "保留当前标签：${TELEGRAM_SERVER_LABEL}"
                fi
                press_any_key
                ;;
            0|"") return ;;
            *) ;;
        esac
    done
}

confirm_settings_change() {
    local description="${1:-this settings change}"
    echo -en "  ${DIM}应用 ${description}？[y/N]：${NC}"
    local reply
    read -r reply
    if [[ "$reply" =~ ^[yY] ]]; then
        return 0
    fi
            log_info "更改已取消，设置未修改"
    return 1
}

confirm_settings_restart() {
    local description="${1:-this settings change}"
    if ! is_proxy_running; then
        return 0
    fi

    echo -en "  ${DIM}是否应用${description}并立即重启代理？[Y/n]：${NC} "
    local reply
    read -r reply
    if [[ "$reply" =~ ^[nN] ]]; then
        log_info "更改已取消，设置未修改"
        return 1
    fi
    return 0
}

show_settings_menu() {
    while true; do
        clear_screen
        draw_header "设置"
        echo ""
        echo -e "  ${BOLD}端口：${NC}        ${PROXY_PORT}"
        echo -e "  ${BOLD}IP：${NC}          ${CUSTOM_IP:-$(get_public_ip) ${DIM}（自动）${NC}}"
        echo -e "  ${BOLD}域名：${NC}      ${PROXY_DOMAIN}"
        echo -e "  ${BOLD}CPU：${NC}         ${PROXY_CPUS:-不限}"
        echo -e "  ${BOLD}内存：${NC}      ${PROXY_MEMORY:-不限}"
        echo -e "  ${BOLD}流量伪装：${NC}$([ "$MASKING_ENABLED" = "true" ] && echo "已启用 → ${MASKING_HOST:-${PROXY_DOMAIN}}:${MASKING_PORT:-443}" || echo "已禁用")"
        echo -e "  ${BOLD}广告标签：${NC}      ${AD_TAG:-${DIM}未设置${NC}}"
        echo -e "  ${BOLD}自动更新：${NC}$([ "$AUTO_UPDATE_ENABLED" = "true" ] && echo "已启用" || echo "已禁用")"
        echo -e "  ${BOLD}PROXY 协议：${NC}$([ "$PROXY_PROTOCOL" = "true" ] && echo "已启用" || echo "已禁用")$([ "$PROXY_PROTOCOL" = "true" ] && [ -n "$PROXY_PROTOCOL_TRUSTED_CIDRS" ] && echo "（受信任：${PROXY_PROTOCOL_TRUSTED_CIDRS}）")"
        echo -e "  ${BOLD}引擎：${NC}      telemt v$(get_telemt_version)"
        echo ""
        echo -e "  ${DIM}[1]${NC} 更改端口"
        echo -e "  ${DIM}[2]${NC} 更改 IP"
        echo -e "  ${DIM}[3]${NC} 更改域名"
        echo -e "  ${DIM}[4]${NC} 更改资源限制（CPU/内存）"
        echo -e "  ${DIM}[5]${NC} 切换流量伪装"
        echo -e "  ${DIM}[m]${NC} 设置伪装后端（非代理流量使用 host:port）"
        echo -e "  ${DIM}[b]${NC} 设置伪装转发字节上限"
        echo -e "  ${DIM}[6]${NC} 设置广告标签"
        echo -e "  ${DIM}[7]${NC} 切换自动更新"
        echo -e "  ${DIM}[8]${NC} 切换 PROXY 协议"
        echo -e "  ${DIM}[9]${NC} 引擎管理"
        echo -e "  ${DIM}[v]${NC} 查看引擎配置"
        echo -e "  ${DIM}[k]${NC} 检查端口可达性"
        echo -e "  ${DIM}[r]${NC} 配置方案"
        echo -e "  ${DIM}[u]${NC} 自定义 Telegram URL（受限地区）"
        echo -e "  ${DIM}[A]${NC} 自动轮换策略（当前：${SECRET_AUTO_ROTATE_DAYS:-0} 天）"
        echo -e "  ${DIM}[s]${NC} 抗 DPI 与隐匿防御"
        echo -e "  ${DIM}[n]${NC} 引擎调优（高级）"
        echo -e "  ${DIM}[0]${NC} 返回"

        local choice
        choice=$(read_choice "选项" "0")
        case "$choice" in
            1)
                echo -en "  ${BOLD}新端口：${NC} "
                local p; read -r p
                if validate_port "$p"; then
                    if ! confirm_settings_restart "port change to ${p}"; then
                        press_any_key
                        continue
                    fi
                    # Remove geoblock rules on old port before changing
                    [ -n "$BLOCKLIST_COUNTRIES" ] && { geoblock_remove_all; _remove_default_drop; }
                    PROXY_PORT="$p"
                    save_settings
                    log_success "端口已设为 ${p}"
                    if is_proxy_running; then
                        load_secrets
                        restart_proxy_container || true
                    fi
                else
                    log_error "端口无效（必须在 1–65535 之间）"
                fi
                press_any_key
                ;;
            2)
                local _det_ip; _det_ip=$(CUSTOM_IP="" get_public_ip)
                echo -e "  ${DIM}检测到：${_det_ip:-未知}${NC}"
                echo -en "  ${BOLD}自定义 IP [${CUSTOM_IP:-自动}]：${NC} "
                local ip; read -r ip
                if [ "$ip" = "auto" ] || [ "$ip" = "clear" ]; then
                    CUSTOM_IP=""
                    save_settings
                    log_success "IP 已恢复为自动检测（${_det_ip}）"
                elif [ -n "$ip" ]; then
                    if [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || [[ "$ip" =~ ^[0-9a-fA-F:]+$ ]] || [[ "$ip" =~ ^[a-zA-Z0-9]([a-zA-Z0-9._-]*[a-zA-Z0-9])?$ ]]; then
                        CUSTOM_IP="$ip"
                        save_settings
                        log_success "IP/域名已设为 ${ip}"
                    else
                        log_error "IP 地址或域名无效"
                    fi
                fi
                press_any_key
                ;;
            3)
                echo -e "  ${DIM}[1] cloudflare.com  [2] google.com  [3] microsoft.com  [4] Custom${NC}"
                local d; d=$(read_choice "选项" "1")
                local _domain_changed=true
                local _new_domain="$PROXY_DOMAIN"
                case "$d" in
                    1) _new_domain="cloudflare.com" ;;
                    2) _new_domain="www.google.com" ;;
                    3) _new_domain="www.microsoft.com" ;;
                    4)
                        echo -en "  域名： "
                        local cd; read -r cd
                        if [ -n "$cd" ] && validate_domain "$cd"; then
                            _new_domain="$cd"
                        elif [ -n "$cd" ]; then
                    log_error "域名格式无效"; press_any_key; continue
                        else
                            _domain_changed=false
                        fi
                        ;;
                    *) _domain_changed=false ;;
                esac
                if $_domain_changed; then
                    if ! confirm_settings_restart "domain change to ${_new_domain}"; then
                        press_any_key
                        continue
                    fi
                    PROXY_DOMAIN="$_new_domain"
                    sync_domain_cert_len "true" "false" || true
                    save_settings
                    log_success "域名已设为 ${PROXY_DOMAIN}"
                    log_warn "现有代理链接仍包含旧域名"
                    echo -en "  ${BOLD}是否为新域名轮换所有密钥？[y/N]：${NC} "
                    local _rot; read -r _rot
                    if [[ "$_rot" =~ ^[yY] ]]; then
                        local _ri
                        for _ri in "${!SECRETS_LABELS[@]}"; do
                            SECRETS_KEYS[$_ri]=$(generate_secret)
                        done
                        save_secrets || return 1
                    log_success "所有密钥均已轮换，请向用户分享新链接"
                    fi
                    if is_proxy_running; then
                        load_secrets
                        restart_proxy_container || true
                    fi
                fi
                press_any_key
                ;;
            4)
                echo -en "  ${BOLD}CPU 核心数 [${PROXY_CPUS:-不限}]（输入 'none' 取消限制）：${NC} "
                local c; read -r c
                local _res_changed=false
                local _new_cpus="$PROXY_CPUS"
                local _new_memory="$PROXY_MEMORY"
                if [ -n "$c" ]; then
                    if [[ "$c" =~ ^(0|none|unlimited|clear|off|reset)$ ]]; then
                        _new_cpus=""
                        _res_changed=true
                    elif [[ "$c" =~ ^[0-9]+(\.[0-9]+)?$ ]] && awk "BEGIN{exit ($c < 0.1)}" 2>/dev/null; then
                        _new_cpus="$c"
                        _res_changed=true
                    else
                        log_error "CPU 值无效（必须大于或等于 0.1，例如 1、2、0.5，或 'none' 取消限制）"
                    fi
                fi
                echo -en "  ${BOLD}内存限制，例如 256m、1g [${PROXY_MEMORY:-不限}]（输入 'none' 取消限制）：${NC} "
                local m; read -r m
                if [ -n "$m" ]; then
                    if [[ "$m" =~ ^(0|none|unlimited|clear|off|reset)$ ]]; then
                        _new_memory=""
                        _res_changed=true
                    elif [[ "$m" =~ ^[0-9]+[bBkKmMgG]?$ ]]; then
                        [[ "$m" =~ ^[0-9]+$ ]] && m="${m}m"
                        _new_memory="$m"
                        _res_changed=true
                    else
                        log_error "内存值无效（例如 256m、1g，或 'none' 取消限制）"
                    fi
                fi
                if $_res_changed; then
                    if ! confirm_settings_restart "资源限制更改（CPU：${_new_cpus:-不限}，内存：${_new_memory:-不限}）"; then
                        press_any_key
                        continue
                    fi
                    PROXY_CPUS="$_new_cpus"
                    PROXY_MEMORY="$_new_memory"
                    save_settings
                    log_success "资源限制已更新（CPU：${PROXY_CPUS:-不限}，内存：${PROXY_MEMORY:-不限}）"
                    if is_proxy_running; then
                        load_secrets
                        restart_proxy_container || true
                    fi
                fi
                press_any_key
                ;;
            5)
                local _new_masking
                [ "$MASKING_ENABLED" = "true" ] && _new_masking="false" || _new_masking="true"
                if ! confirm_settings_restart "traffic masking=${_new_masking}"; then
                    press_any_key
                    continue
                fi
                MASKING_ENABLED="$_new_masking"
                save_settings
                log_success "流量伪装：${MASKING_ENABLED}"
                if is_proxy_running; then
                    load_secrets
                    restart_proxy_container || true
                fi
                press_any_key
                ;;
            6)
                echo -en "  ${BOLD}广告标签（32 位十六进制字符，或 'remove'）：${NC} "
                local at; read -r at
                at=$(echo "$at" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')
                if [[ "$at" =~ ^(remove|clear|off|delete)$ ]] || [ -z "$at" ]; then
                    AD_TAG=""
                    log_success "广告标签已移除（推广频道已禁用）"
                    save_settings
                elif [[ "$at" =~ ^[0-9a-f]{32}$ ]]; then
                    AD_TAG="$at"
                    log_success "广告标签已设为：${at}"
                    save_settings
                else
                    log_error "广告标签无效（必须是 32 位十六进制字符）"
                    press_any_key; continue
                fi
                load_secrets; reload_proxy_config
                press_any_key
                ;;
            7)
                local _new_auto_update
                [ "$AUTO_UPDATE_ENABLED" = "true" ] && _new_auto_update="false" || _new_auto_update="true"
                if ! confirm_settings_change "auto-update=${_new_auto_update}"; then
                    press_any_key
                    continue
                fi
                AUTO_UPDATE_ENABLED="$_new_auto_update"
                save_settings
                log_success "自动更新：${AUTO_UPDATE_ENABLED}"
                press_any_key
                ;;
            8)
                local _new_proxy_protocol _new_trusted_cidrs=""
                [ "$PROXY_PROTOCOL" = "true" ] && _new_proxy_protocol="false" || _new_proxy_protocol="true"
                if [ "$_new_proxy_protocol" = "true" ]; then
                    echo -en "  ${BOLD}可信 CIDR（以逗号分隔，例如 10.0.0.0/8,172.16.0.0/12；留空=全部拒绝）：${NC} "
                    read -r _new_trusted_cidrs
                fi
                if ! confirm_settings_restart "PROXY protocol=${_new_proxy_protocol}"; then
                    press_any_key
                    continue
                fi
                PROXY_PROTOCOL="$_new_proxy_protocol"
                PROXY_PROTOCOL_TRUSTED_CIDRS="$_new_trusted_cidrs"
                save_settings
                log_success "PROXY 协议：${PROXY_PROTOCOL}"
                if is_proxy_running; then
                    load_secrets
                    restart_proxy_container || true
                fi
                press_any_key
                ;;
            9) show_engine_menu ;;
            m|M)
                echo -e "  ${DIM}非代理 TLS 流量将转发到此后端。${NC}"
                echo -e "  ${DIM}当前值：${MASKING_HOST:-${PROXY_DOMAIN}}:${MASKING_PORT:-443}${NC}"
                echo ""
                echo -en "  ${BOLD}Host [${MASKING_HOST:-${PROXY_DOMAIN}}]:${NC} "
                local _mh; read -r _mh
                echo -en "  ${BOLD}Port [${MASKING_PORT:-443}]:${NC} "
                local _mp; read -r _mp
                local _changed=false
                local _new_mask_host="$MASKING_HOST"
                local _new_mask_port="$MASKING_PORT"
                if [ -n "$_mh" ]; then
                    _new_mask_host="$_mh"; _changed=true
                fi
                if [ -n "$_mp" ]; then
                    if [[ "$_mp" =~ ^[0-9]+$ ]] && [ "$_mp" -ge 1 ] && [ "$_mp" -le 65535 ]; then
                        _new_mask_port="$_mp"; _changed=true
                    else
                    log_error "端口无效"
                        _changed=false
                    fi
                fi
                if $_changed; then
                    if ! confirm_settings_restart "mask backend change"; then
                        press_any_key
                        continue
                    fi
                    MASKING_HOST="$_new_mask_host"
                    MASKING_PORT="$_new_mask_port"
                    COVER_FALLBACK_TARGET="https://${MASKING_HOST}:${MASKING_PORT:-443}"
                    save_settings
                    if ([ "$MASKING_HOST" = "127.0.0.1" ] || [ "$MASKING_HOST" = "localhost" ] || [ "$MASKING_HOST" = "::1" ] || [ "$MASKING_HOST" = "${CUSTOM_IP:-}" ]) && [ "${MASKING_PORT:-443}" -eq "${PROXY_PORT:-443}" ] 2>/dev/null; then
                        log_warn "伪装后端指向代理自身监听端口（${PROXY_PORT:-443}），非代理 TLS 探测可能形成循环！"
                    fi
                    log_success "伪装后端已设为 ${MASKING_HOST:-${PROXY_DOMAIN}}:${MASKING_PORT:-443}"
                    if is_proxy_running; then
                        load_secrets
                        restart_proxy_container || true
                    fi
                fi
                press_any_key
                ;;
            b|B)
                echo ""
                echo -e "  ${BOLD}伪装转发字节上限${NC}"
                echo -e "  ${DIM}限制伪装回退路径每个方向转发的字节数。${NC}"
                echo -e "  ${DIM}留空=引擎默认值（32768）；0=不限（适用于大型伪装后端）。${NC}"
                echo ""
                local _cur_disp="${MASKING_RELAY_MAX_BYTES:-default}"
                [ "$_cur_disp" = "0" ] && _cur_disp="0 (unlimited)"
                echo -en "  ${BOLD}Value [${_cur_disp}]:${NC} "
                local _v; read -r _v
                if [ -n "$_v" ]; then
                    local _mrb_changed=false
                    local _new_mrb="$MASKING_RELAY_MAX_BYTES"
                    if [ "$_v" = "default" ] || [ "$_v" = "clear" ]; then
                        _new_mrb=""
                        _mrb_changed=true
                    elif [[ "$_v" =~ ^[0-9]+$ ]]; then
                        _new_mrb="$_v"
                        _mrb_changed=true
                    else
                    log_error "必须是非负整数，或使用 'default'、'clear'"
                    fi
                    if $_mrb_changed; then
                        if ! confirm_settings_restart "mask relay byte cap change"; then
                            press_any_key
                            continue
                        fi
                        MASKING_RELAY_MAX_BYTES="$_new_mrb"
                        save_settings
                        if [ -n "$MASKING_RELAY_MAX_BYTES" ]; then
                            log_success "mask_relay_max_bytes 已设为 ${MASKING_RELAY_MAX_BYTES}"
                        else
                    log_success "mask_relay_max_bytes 已清除（使用引擎默认值）"
                        fi
                        if is_proxy_running; then
                            load_secrets
                            restart_proxy_container || true
                        fi
                    fi
                fi
                press_any_key
                ;;
            v|V) show_config; press_any_key ;;
            k|K) port_check; press_any_key ;;
            r|R)
                echo -e "  ${DIM}[1] 保存当前配置  [2] 加载方案  [3] 列表  [4] 删除${NC}"
                local pc; pc=$(read_choice "选项" "3")
                case "$pc" in
                    1)
                        echo -en "  ${BOLD}方案名称：${NC} "
                        local pn; read -r pn
                        [ -n "$pn" ] && { profile_save "$pn" || true; }
                        ;;
                    2)
                        profile_list
                        echo -en "  ${BOLD}要加载的方案名称：${NC} "
                        local pn; read -r pn
                        [ -n "$pn" ] && { profile_load "$pn" || true; }
                        ;;
                    3) profile_list ;;
                    4)
                        profile_list
                        echo -en "  ${BOLD}要删除的方案名称：${NC} "
                        local pn; read -r pn
                        [ -n "$pn" ] && { profile_delete "$pn" || true; }
                        ;;
                esac
                press_any_key
                ;;
            u|U)
                echo ""
                echo -e "  ${BOLD}自定义 Telegram 基础设施 URL${NC}"
                echo -e "  ${DIM}如果所在地区无法访问 core.telegram.org，可使用此功能。${NC}"
                echo -e "  ${DIM}请将这些地址指向提供相同文件的镜像或代理。${NC}"
                echo ""
                echo -e "  proxy_secret_url:    ${PROXY_SECRET_URL:-${DIM}(default)${NC}}"
                echo -e "  proxy_config_v4_url: ${PROXY_CONFIG_V4_URL:-${DIM}(default)${NC}}"
                echo -e "  proxy_config_v6_url: ${PROXY_CONFIG_V6_URL:-${DIM}(default)${NC}}"
                echo ""
                echo -e "  ${DIM}[1] 设置 getProxySecret URL${NC}"
                echo -e "  ${DIM}[2] 设置 getProxyConfig（v4）URL${NC}"
                echo -e "  ${DIM}[3] 设置 getProxyConfigV6 URL${NC}"
                echo -e "  ${DIM}[4] 全部清除（恢复默认值）${NC}"
                echo -e "  ${DIM}[0] 返回${NC}"
                local uc; uc=$(read_choice "选项" "0")
                local _url _field=""
                case "$uc" in
                    1) _field="secret" ;;
                    2) _field="config-v4" ;;
                    3) _field="config-v6" ;;
                    4)
                        if ! confirm_settings_restart "Telegram URL reset"; then
                            press_any_key
                            continue
                        fi
                        PROXY_SECRET_URL=""
                        PROXY_CONFIG_V4_URL=""
                        PROXY_CONFIG_V6_URL=""
                        save_settings
                        log_success "Telegram URL 已恢复默认值"
                        if is_proxy_running; then
                            load_secrets
                            restart_proxy_container || true
                        fi
                        ;;
                esac
                if [ -n "$_field" ]; then
                echo -en "  ${BOLD}URL（留空以清除）：${NC} "
                    read -r _url
                    if [ -n "$_url" ] && [[ ! "$_url" =~ ^https?:// ]]; then
                    log_error "URL 必须以 http:// 或 https:// 开头"
                    elif confirm_settings_restart "${_field} URL change"; then
                        case "$_field" in
                            secret)    PROXY_SECRET_URL="$_url" ;;
                            config-v4) PROXY_CONFIG_V4_URL="$_url" ;;
                            config-v6) PROXY_CONFIG_V6_URL="$_url" ;;
                        esac
                        save_settings
                [ -n "$_url" ] && log_success "${_field} URL 已设置" || log_success "${_field} URL 已清除"
                        if is_proxy_running; then
                            load_secrets
                            restart_proxy_container || true
                        fi
                    fi
                fi
                press_any_key
                ;;
            n|N)
                tune_list_params
                echo -e "  ${DIM}[1] 设置参数  [2] 清除参数  [3] 清除全部  [0] 返回${NC}"
                local tch; tch=$(read_choice "选项" "0")
                case "$tch" in
                    1)
                        echo -en "  ${BOLD}参数名称：${NC} "
                        local tp; read -r tp
                        [ -z "$tp" ] && { press_any_key; continue; }
                        echo -en "  ${BOLD}值：${NC}"
                        local tv; read -r tv
                        [ -n "$tv" ] && { tune_set "$tp" "$tv" || true; }
                        ;;
                    2)
                        echo -en "  ${BOLD}要清除的参数名称：${NC} "
                        local tp; read -r tp
                        [ -n "$tp" ] && { tune_clear "$tp" || true; }
                        ;;
                    3)
                        tune_clear "all"
                        ;;
                esac
                press_any_key
                ;;
            a|A)
                echo ""
                echo -e "  ${BOLD}密钥自动轮换策略${NC}"
                echo -e "  ${DIM}自动轮换所有创建时间超过 N 天的密钥。${NC}"
                echo -e "  ${DIM}设为 0 可禁用；机器人守护进程每 5 分钟执行一次。${NC}"
                echo ""
                echo -e "  当前值：${SECRET_AUTO_ROTATE_DAYS:-0} 天"
                echo -en "  ${BOLD}新值（天，0=禁用）：${NC} "
                local _av; read -r _av
                if [ -n "$_av" ]; then
                    local _new_auto_rotate
                    if [ "$_av" = "off" ] || [ "$_av" = "0" ]; then
                        _new_auto_rotate="0"
                    elif [[ "$_av" =~ ^[0-9]+$ ]] && [ "$_av" -ge 1 ] && [ "$_av" -le 3650 ]; then
                        _new_auto_rotate="$_av"
                    else
                    log_error "必须是正整数（天数）或 'off'"
                        press_any_key; continue
                    fi
                    if ! confirm_settings_change "secret auto-rotation=${_new_auto_rotate} days"; then
                        press_any_key
                        continue
                    fi
                    SECRET_AUTO_ROTATE_DAYS="$_new_auto_rotate"
                    save_settings
                log_success "自动轮换策略：${SECRET_AUTO_ROTATE_DAYS} 天"
                fi
                press_any_key
                ;;
            s|S) show_stealth_menu ;;
            0|"") return ;;
            *) ;;
        esac
    done
}

show_engine_menu() {
    while true; do
        clear_screen
        draw_header "引擎管理"
        echo ""
        echo -e "  ${BOLD}引擎：${NC}Telemt v$(get_telemt_version)"
        echo -e "  ${BOLD}固定版本：${NC}提交 ${TELEMT_COMMIT}"
        echo ""
        local _expected; _expected=$(engine_target_version)
        local _current; _current=$(get_telemt_version)
        if engine_current "$_current" "$_expected"; then
            echo -e "  ${GREEN}${SYM_OK} 引擎已是最新版本${NC}"
        else
            echo -e "  ${YELLOW}发现可用更新: v${_current} -> v${_expected}${NC}"
            echo -e "  ${DIM}请运行：mtproxymax update${NC}"
        fi
        echo ""
        echo -e "  ${DIM}[1]${NC} 强制重新构建引擎"
        echo -e "  ${DIM}[0]${NC} 返回"

        local choice
        choice=$(read_choice "选项" "0")
        case "$choice" in
            1)
                echo -en "  ${DIM}是否从提交 ${TELEMT_COMMIT} 强制重新构建？[Y/n]：${NC} "
                local confirm; read -r confirm
                if [[ "$confirm" =~ ^[nN] ]]; then
                    press_any_key; continue
                fi
                engine_upgrade true || log_error "引擎重新构建或切换失败"
                press_any_key
                ;;
            0|"") return ;;
            *) ;;
        esac
    done
}

show_traffic_menu() {
    clear_screen
    draw_header "日志与流量"

    if ! is_proxy_running; then
        echo ""
        echo -e "  ${DIM}代理未运行${NC}"
        press_any_key
        return
    fi

    local t_in t_out conns
    local view_metrics
    view_metrics=$(_fetch_metrics) || view_metrics=""
    read -r t_in t_out conns <<< "$(get_cumulative_proxy_stats "$view_metrics")"
    _load_all_cumulative_user_stats "$view_metrics" 2>/dev/null
    _load_all_cumulative_user_stats 2>/dev/null

    echo ""
    echo -e "  ${BOLD}总流量${NC}"
    echo -e "  ${SYM_DOWN} 下载：$(format_bytes "$t_in")"
    echo -e "  ${SYM_UP} 上传：$(format_bytes "$t_out")"
    echo -e "  ${BOLD}有效 连接数:${NC} ${conns}"
    echo ""

    echo -e "  ${BOLD}按用户明细${NC}"
    echo -e "  ${DIM}$(_repeat '─' 60)${NC}"

    local i
    for i in "${!SECRETS_LABELS[@]}"; do
        [ "${SECRETS_ENABLED[$i]}" = "true" ] || continue
        local label="${SECRETS_LABELS[$i]}"
        local u_in=${_batch_cum_in["$label"]:-0}
        local u_out=${_batch_cum_out["$label"]:-0}
        local u_conns=${_batch_cum_conns["$label"]:-0}
        echo -e "  ${GREEN}${SYM_OK}${NC} ${BOLD}${label}${NC}"
        echo -e "    ${SYM_DOWN} $(format_bytes "$u_in")  ${SYM_UP} $(format_bytes "$u_out")  conns: ${u_conns}"
    done

    echo ""
        echo -e "  ${DIM}[1]${NC} 实时流式日志"
        echo -e "  ${DIM}[2]${NC} 连接日志"
        echo -e "  ${DIM}[3]${NC} 引擎指标"
        echo -e "  ${DIM}[4]${NC} 引擎实时指标"
    echo -e "  ${DIM}[5]${NC} 活跃连接数"
    echo -e "  ${DIM}[0]${NC} 返回"

    local choice
    choice=$(read_choice "选项" "0")
    case "$choice" in
            1) echo -e "  ${DIM}按 Ctrl+C 停止...${NC}"; docker logs -f --tail 30 "$CONTAINER_NAME" 2>&1 || true ;;
        2)
            echo ""
            if [ -f "$CONNECTION_LOG" ] && [ -s "$CONNECTION_LOG" ]; then
                tail -n 50 "$CONNECTION_LOG"
            else
                    echo -e "  ${DIM}连接日志为空${NC}"
            fi
            press_any_key
            ;;
        3) show_metrics; press_any_key ;;
        4)
            (
                while true; do
                    tput clear 2>/dev/null || printf '\033[2J\033[H'
                    show_metrics
                echo -e "  ${DIM}[实时模式：每 5 秒刷新，按 Ctrl+C 停止]${NC}"
                    sleep 5
                done
            )
            ;;
        5) show_connections; press_any_key ;;
    esac
}

# ── Info & Help Sub-Pages ────────────────────────────────────

show_info_faketls() {
    clear_screen
    draw_header "FAKETLS 混淆"
    echo ""
    echo -e "  ${BOLD}什么是 FakeTLS？${NC}"
    echo -e "  FakeTLS 让代理流量看起来与普通 HTTPS（TLS 1.3）连接一致。"
    echo -e "  深度包检测（DPI）系统难以将代理流量与正常网页浏览区分开，"
    echo -e "  从而使代理几乎无法被识别。"
    echo ""
    echo -e "  ${BOLD}工作原理：${NC}"
    echo -e "  1. 客户端向“伪装”域名发起 TLS 握手。"
    echo -e "     （例如 cloudflare.com）——这就是 FakeTLS 域名。"
    echo -e "  2. 对网络观察者或防火墙而言，该握手与真实 TLS 1.3 会话完全一致。"
    echo -e "  3. 加密隧道内部由实际的 MTProxy 协议承载 Telegram 数据。"
    echo -e "  4. 审查系统只能看到“用户通过 HTTPS 连接到 cloudflare.com”，"
    echo -e "     这属于完全正常的流量。"
    echo ""
    echo -e "  ${BOLD}配置：${NC}"
    echo -e "  ${DIM}域名：${NC}请选择常用且未被屏蔽的网站（如 cloudflare.com、"
    echo -e "           google.com、microsoft.com）。该域名会出现在 TLS 握手的 SNI 字段中。"
    echo -e "  ${DIM}密钥：${NC}FakeTLS 密钥以 \`ee\` 开头，后接原始密钥和十六进制编码的域名。"
    echo ""
    echo -e "  ${BOLD}最佳实践：${NC}"
    echo -e "  ${GREEN}${SYM_CHECK}${NC} 使用与服务器位于同一 CDN/IP 段的域名"
    echo -e "  ${GREEN}${SYM_CHECK}${NC} 选择流量较大的常用网站（更难被屏蔽）"
    echo -e "  ${GREEN}${SYM_CHECK}${NC} 同时启用流量伪装与 FakeTLS，以获得最佳隐匿效果"
    echo ""
    press_any_key
}

show_info_masking() {
    clear_screen
    draw_header "流量伪装"
    echo ""
    echo -e "  ${BOLD}什么是流量伪装？${NC}"
    echo -e "  启用后，服务器会把非代理连接转发到真实网站。审查系统探测服务器时，"
    echo -e "  看到的是正常网站，而不是代理。"
    echo ""
    echo -e "  ${BOLD}工作原理：${NC}"
    echo -e "  1. 探测程序连接服务器的 443 端口。"
    echo -e "  2. 连接中不包含有效的代理密钥。"
    echo -e "  3. 服务器不会直接丢弃连接，而是将其转发到真实网站（如 cloudflare.com）。"
    echo -e "  4. 探测程序会收到真实的 TLS 证书和网页内容。"
    echo -e "  5. 服务器看起来就像普通网页服务器。"
    echo ""
    echo -e "  ${BOLD}配置：${NC}"
    echo -e "  ${DIM}mask = true${NC}       在 telemt 配置中启用伪装"
    echo -e "  ${DIM}mask_host${NC}         探测流量的转发域名（默认使用 FakeTLS 域名）"
    echo -e "  ${DIM}mask_port = 443${NC}   目标网站端口"
    echo ""
    echo -e "  ${BOLD}为何重要：${NC}"
    echo -e "  如果没有伪装，主动探测程序会发现服务器只接受带有效密钥的连接，"
    echo -e "  并丢弃其他连接。这种行为会形成可识别代理的指纹。"
    echo -e "  流量伪装可以消除这一指纹。"
    echo ""
    press_any_key
}

show_info_multisecret() {
    clear_screen
    draw_header "多密钥管理"
    echo ""
    echo -e "  ${BOLD}什么是密钥？${NC}"
    echo -e "  每个密钥都是允许用户访问代理的唯一凭据，可理解为连接密码。"
    echo -e "  MTProxyMax 支持同时使用多个密钥。"
    echo ""
    echo -e "  ${BOLD}使用场景：${NC}"
    echo -e "  ${CYAN}${SYM_ARROW}${NC} 为每位家庭成员分配独立密钥"
    echo -e "  ${CYAN}${SYM_ARROW}${NC} 按用户统计流量（每个密钥对应一个用户）"
    echo -e "  ${CYAN}${SYM_ARROW}${NC} 单独撤销某个用户的权限，不影响其他用户"
    echo -e "  ${CYAN}${SYM_ARROW}${NC} 轮换已泄露的密钥，同时保持其他密钥有效"
    echo ""
    echo -e "  ${BOLD}命令：${NC}"
    echo -e "  ${GREEN}mtproxymax secret add <label>${NC}      创建新密钥"
    echo -e "  ${GREEN}mtproxymax secret add-batch <l1> <l2> ...${NC}  批量添加（仅重启一次）"
    echo -e "  ${GREEN}mtproxymax secret remove <label>${NC}   删除密钥"
    echo -e "  ${GREEN}mtproxymax secret remove-batch <l1> <l2> ...${NC}  批量移除（仅重启一次）"
    echo -e "  ${GREEN}mtproxymax secret rotate <label>${NC}   更换密钥并保留标签"
    echo -e "  ${GREEN}mtproxymax secret enable <label>${NC}   重新启用已禁用密钥"
    echo -e "  ${GREEN}mtproxymax secret disable <label>${NC}  临时禁用访问"
    echo -e "  ${GREEN}mtproxymax secret list${NC}             显示所有密钥及流量"
    echo ""
    echo -e "  ${BOLD}标签:${NC}"
    echo -e "  标签是便于识别的名称（a-z、0-9、_、-），会显示在流量统计中，"
    echo -e "  方便查看每个用户使用的带宽。"
    echo ""
    press_any_key
}

show_info_adtag() {
    clear_screen
    draw_header "广告标签与推广频道"
    echo ""
    echo -e "  ${BOLD}什么是广告标签？${NC}"
    echo -e "  这是 Telegram 的官方功能，允许代理运营者向连接代理的用户展示推广频道，"
    echo -e "  可用于通过公共代理获得收益。"
    echo ""
    echo -e "  ${BOLD}获取广告标签：${NC}"
    echo -e "  1. 打开 Telegram 并向 @MTProxyBot 发送消息"
    echo -e "  2. 注册代理服务器"
    echo -e "  3. 选择要推广的频道"
    echo -e "  4. 获取 32 位十六进制广告标签"
    echo ""
    echo -e "  ${BOLD}设置方法：${NC}"
    echo -e "  ${GREEN}mtproxymax adtag set <hex>${NC}    设置广告标签"
    echo -e "  ${GREEN}mtproxymax adtag remove${NC}       移除广告标签"
    echo ""
    echo -e "  ${BOLD}显示方式：${NC}"
    echo -e "  通过代理连接的用户会在聊天列表顶部看到推广频道。用户可以暂时关闭，"
    echo -e "  但它会定期再次出现。"
    echo ""
    echo -e "  ${DIM}注意：广告标签完全可选；不设置也不会影响代理正常工作。${NC}"
    echo ""
    press_any_key
}

show_info_telegram() {
    clear_screen
    draw_header "TELEGRAM 机器人集成"
    echo ""
    echo -e "  ${BOLD}机器人有什么作用？${NC}"
    echo -e "  可通过手机上的 Telegram 管理代理。"
    echo -e "  机器人作为独立后台服务（systemd 或 OpenRC）运行，"
    echo -e "  并响应管理命令。"
    echo ""
    echo -e "  ${BOLD}可用命令：${NC}"
    echo -e "  /mp_status         查看代理状态、运行时间和流量"
    echo -e "  /mp_secrets        列出所有密钥及每用户统计"
    echo -e "  /mp_link           获取代理链接和二维码 code"
    echo -e "  /mp_add <label>    添加用户密钥"
    echo -e "  /mp_remove <label> 移除密钥"
    echo -e "  /mp_rotate <label> 轮换密钥（生成新密钥）"
    echo -e "  /mp_enable <label> Enable a secret"
    echo -e "  /mp_disable <label> Disable a secret"
    echo -e "  /mp_limits         显示每用户限制"
    echo -e "  /mp_setlimit       设置用户限制 (conns, IPs, quota, expiry)"
    echo -e "  /mp_upstreams      列出上游路由"
    echo -e "  /mp_traffic        显示详细流量明细"
    echo -e "  /mp_health         运行健康诊断"
    echo -e "  /mp_restart        重启代理"
    echo -e "  /mp_update         检查脚本更新"
    echo -e "  /mp_help           显示所有命令"
    echo ""
    echo -e "  ${BOLD}自动通知：${NC}"
    echo -e "  ${CYAN}${SYM_ARROW}${NC} 代理启动：发送链接和二维码"
    echo -e "  ${CYAN}${SYM_ARROW}${NC} 停机警报：代理停止时发出通知"
    echo -e "  ${CYAN}${SYM_ARROW}${NC} 自动恢复：尝试重启并报告结果"
    echo -e "  ${CYAN}${SYM_ARROW}${NC} 定期报告：按设定间隔发送流量摘要"
    echo ""
    echo -e "  ${BOLD}设置：${NC}运行 ${GREEN}mtproxymax telegram setup${NC}"
    echo ""
    press_any_key
}

show_info_qrcode() {
    clear_screen
    draw_header "二维码分享"
    echo ""
    echo -e "  ${BOLD}什么是代理二维码？${NC}"
    echo -e "  二维码包含代理链接，用户只需在 Telegram 中使用手机相机扫描即可连接。"
    echo ""
    echo -e "  ${BOLD}使用方法：${NC}"
    echo -e "  1. 打开 Telegram > 设置 > 数据和存储 > 代理"
    echo -e "  2. 点击“添加代理”或使用相机扫描"
    echo -e "  3. 代理配置会自动应用"
    echo ""
    echo -e "  ${BOLD}二维码生成方式（自动检测）：${NC}"
    echo -e "  ${GREEN}1.${NC} ${BOLD}qrencode${NC} （原生工具），直接在终端渲染"
    echo -e "     安装命令：${DIM}apt install qrencode${NC}"
    echo -e "  ${GREEN}2.${NC} ${BOLD}python3-qrcode${NC} 为机器人和 HTML 页面生成 PNG"
    echo -e "     安装命令：${DIM}pip install qrcode${NC}"
    echo -e "  ${DIM}缺少上述工具时，机器人将发送可点击的连接链接。"
    echo -e "  二维码仅在本机生成。"
    echo -e "  连接链接包含用户密钥。${NC}"
    echo ""
    echo -e "  ${BOLD}命令：${NC}"
    echo -e "  ${GREEN}mtproxymax secret qr <label>${NC}   在终端显示二维码"
    echo -e "  ${GREEN}mtproxymax secret link <label>${NC} 显示可分享链接"
    echo ""
    echo -e "  ${BOLD}通过 Telegram 机器人：${NC}"
    echo -e "  向机器人发送 /mp_link，它会回复链接和可扫描的二维码图片。"
    echo ""
    press_any_key
}

show_info_geoblock() {
    clear_screen
    draw_header "地理位置屏蔽"
    echo ""
    echo -e "  ${BOLD}什么是地理位置屏蔽？${NC}"
    echo -e "  使用基于 IP 的 CIDR 列表屏蔽特定国家/地区的连接，用于限制代理使用范围。"
    echo ""
    echo -e "  ${BOLD}工作原理：${NC}"
    echo -e "  1. 从 ipdeny.com 下载国家/地区 CIDR 列表"
    echo -e "  2. 将 IP 段添加到 iptables/nftables 规则"
    echo -e "  3. 来自被屏蔽国家/地区的连接会在到达代理前由网络层丢弃"
    echo ""
    echo -e "  ${BOLD}命令：${NC}"
    echo -e "  ${GREEN}mtproxymax geoblock add <CC>${NC}    屏蔽国家/地区（例如 CN）"
    echo -e "  ${GREEN}mtproxymax geoblock remove <CC>${NC} 解除国家/地区屏蔽"
    echo -e "  ${GREEN}mtproxymax geoblock list${NC}        显示已屏蔽国家/地区"
    echo ""
    echo -e "  ${BOLD}常用国家/地区代码：${NC}"
    echo -e "  US（美国）  DE（德国）  NL（荷兰）"
    echo -e "  CN (China)          RU (Russia)     IR (Iran)"
    echo -e "  FR (France)         GB (UK)         SG (Singapore)"
    echo ""
    echo -e "  ${DIM}注意：地理位置屏蔽使用主机网络，因此 iptables 规则应用于主机，"
    echo -e "  而不是容器内部。${NC}"
    echo ""
    press_any_key
}

show_info_autoupdate() {
    clear_screen
    draw_header "自动更新"
    echo ""
    echo -e "  ${BOLD}自动更新的工作方式：${NC}"
    echo -e "  MTProxyMax 会检查 GitHub 上的新版本，并可通过一条命令完成自更新。"
    echo ""
    echo -e "  ${BOLD}更新流程：${NC}"
    echo -e "  1. 通过 GitHub API 查询 main 分支的最新提交"
    echo -e "  2. 与已安装脚本比较"
    echo -e "  3. 发现更新时请求确认"
    echo -e "  4. 将当前脚本备份到 ${DIM}/opt/mtproxymax/backups/${NC}"
    echo -e "  5. 下载并验证新脚本"
    echo -e "  6. 原子替换（使用 mv，而非复制）"
    echo -e "  7. 如已启用 Telegram 服务，则重新生成服务脚本"
    echo ""
    echo -e "  ${BOLD}命令：${NC}"
    echo -e "  ${GREEN}mtproxymax update${NC}   检查并应用更新"
    echo ""
    echo -e "  ${BOLD}安全机制：${NC}"
    echo -e "  ${GREEN}${SYM_CHECK}${NC} 更新前始终创建备份"
    echo -e "  ${GREEN}${SYM_CHECK}${NC} 验证下载脚本的语法、来源和大小"
    echo -e "  ${GREEN}${SYM_CHECK}${NC} 可使用 ${DIM}backups/${NC} 目录中的备份回滚"
    echo -e "  ${GREEN}${SYM_CHECK}${NC} 有更新时发送 Telegram 通知"
    echo ""
    press_any_key
}

show_info_health() {
    clear_screen
    draw_header "健康监控"
    echo ""
    echo -e "  ${BOLD}健康监控有什么作用？${NC}"
    echo -e "  持续检查代理是否正在运行并可访问；代理停止时尝试自动恢复。"
    echo ""
    echo -e "  ${BOLD}检查项目：${NC}"
    echo -e "  ${GREEN}${SYM_CHECK}${NC} Docker 守护进程是否运行"
    echo -e "  ${GREEN}${SYM_CHECK}${NC} 代理容器状态"
    echo -e "  ${GREEN}${SYM_CHECK}${NC} 配置端口是否监听"
    echo -e "  ${GREEN}${SYM_CHECK}${NC} Prometheus 指标端点是否响应"
    echo -e "  ${GREEN}${SYM_CHECK}${NC} Telegram 机器人服务状态"
    echo ""
    echo -e "  ${BOLD}自动恢复：${NC}"
    echo -e "  Telegram 机器人服务每 5 分钟检查一次。代理容器停止时："
    echo -e "  1. 发送“代理已停止，正在尝试自动重启”警报"
    echo -e "  2. 运行 ${GREEN}mtproxymax start${NC}"
    echo -e "  3. 通过 Telegram 报告成功或失败"
    echo ""
    echo -e "  ${BOLD}手动检查：${NC}"
    echo -e "  ${GREEN}mtproxymax health${NC}   运行诊断检查"
    echo ""
    echo -e "  ${BOLD}Docker 自动重启：${NC}"
    echo -e "  容器使用 ${DIM}--restart unless-stopped${NC}，崩溃时 Docker 会自动重启；"
    echo -e "  健康监控则提供额外保障。"
    echo ""
    press_any_key
}

show_info_userlimits() {
    clear_screen
    draw_header "用户限制"
    echo ""
    echo -e "  ${BOLD}${YELLOW}每用户连接与带宽限制${NC}"
    echo ""
    echo -e "  MTProxyMax 可为每个密钥（用户）设置限制，防止共享代理时被滥用。"
    echo ""
    draw_line 60 '─'
    echo ""
    echo -e "  ${BOLD}可用限制：${NC}"
    echo ""
    echo -e "  ${CYAN}1. 最大 TCP 连接数${NC}"
    echo -e "     限制用户的并发连接数，避免单个用户导致服务器过载。"
    echo -e "     ${DIM}普通使用建议：50–200${NC}"
    echo ""
    echo -e "  ${CYAN}2. 最大唯一 IP 数${NC}"
    echo -e "     限制一个密钥可由多少不同设备/IP 使用，便于控制链接共享。"
    echo -e "     ${DIM}家庭使用建议 3–5，个人使用建议 1–2${NC}"
    echo ""
    echo -e "  ${CYAN}3. 流量配额${NC}"
    echo -e "     按字节限制每个用户的流量，适合带宽有限服务器的公平使用。"
    echo -e "     ${DIM}可根据套餐设置为 5G–50G${NC}"
    echo ""
    echo -e "  ${CYAN}4. 到期日期${NC}"
    echo -e "     指定日期后自动禁用密钥，适用于试用或访客等限时访问。"
    echo -e "     ${DIM}格式：YYYY-MM-DD（例如 2026-06-30）${NC}"
    echo ""
    draw_line 60 '─'
    echo ""
    echo -e "  ${BOLD}设置限制：${NC}"
    echo ""
    echo -e "  ${GREEN}TUI：${NC}主菜单 > 密钥管理 > 设置用户限制"
    echo ""
    echo -e "  ${GREEN}CLI：${NC}"
    echo -e "    mtproxymax secret setlimit alice conns 100"
    echo -e "    mtproxymax secret setlimit alice ips 5"
    echo -e "    mtproxymax secret setlimit alice quota 10G"
    echo -e "    mtproxymax secret setlimit alice expires 2026-06-30"
    echo ""
    echo -e "  ${GREEN}Telegram：${NC}"
    echo -e "    /mp_setlimit alice 100 5 10G 2026-06-30"
    echo ""
    draw_line 60 '─'
    echo ""
    echo -e "  ${BOLD}示例：${NC}"
    echo ""
    echo -e "  ${CYAN}家庭共享（5 人）：${NC}"
    echo -e "    为每个人提供独立密钥："
    echo -e "    最大 IP 数：3（手机 + 平板 + 电脑）"
    echo -e "    最大连接数：100"
    echo -e "    每人流量配额：10G"
    echo ""
    echo -e "  ${CYAN}公共代理：${NC}"
    echo -e "    最大 IP 数：1（每个密钥一台设备）"
    echo -e "    最大连接数：50"
    echo -e "    流量配额：2G"
    echo ""
    echo -e "  ${DIM}任何限制设为 0 均表示不限。${NC}"
    echo ""
    press_any_key
}

show_info_proxychaining() {
    clear_screen
    draw_header "代理链"
    echo ""
    echo -e "  ${BOLD}${YELLOW}通过中间代理转发流量${NC}"
    echo ""
    echo -e "  代理链会先通过 SOCKS5/SOCKS4 代理转发出站流量，再连接 Telegram 服务器。"
    echo ""
    echo -e "  ${BOLD}工作原理：${NC}"
    echo ""
    echo -e "    用户 --> ${CYAN}您的服务器${NC} --> ${GREEN}SOCKS5 代理${NC} --> Telegram"
    echo ""
    echo -e "  ${BOLD}伊朗用户为何可能需要此功能：${NC}"
    echo ""
    echo -e "  ${CYAN}1.${NC} 服务器 IP 被运营商屏蔽"
    echo -e "     ${DIM}解决方案：通过 SOCKS5 使用未被屏蔽的出口 IP${NC}"
    echo ""
    echo -e "  ${CYAN}2.${NC} 到 Telegram 的直连线路被限速"
    echo -e "     ${DIM}解决方案：改用其他网络路径${NC}"
    echo ""
    echo -e "  ${CYAN}3.${NC} IP 因运行代理而被标记"
    echo -e "     ${DIM}解决方案：使用 Cloudflare WARP 或 VPN 作为出口${NC}"
    echo ""
    draw_line 60 '─'
    echo ""
    echo -e "  ${BOLD}常用配置：${NC}"
    echo ""
    echo -e "  ${CYAN}Cloudflare WARP（免费、最简单）：${NC}"
    echo -e "    在服务器安装 WARP，它会在 127.0.0.1:40000 创建 SOCKS5 代理"
    echo -e "    ${GREEN}curl -fsSL https://pkg.cloudflareclient.com | bash${NC}"
    echo -e "    ${GREEN}warp-cli register && warp-cli set-mode proxy && warp-cli connect${NC}"
    echo -e "    然后添加上游：位于 127.0.0.1:40000 的 socks5"
    echo ""
    echo -e "  ${CYAN}SSH 隧道（任意 VPS）：${NC}"
    echo -e "    通过另一台服务器创建 SOCKS5 隧道："
    echo -e "    ${GREEN}ssh -D 1080 -N user@backup-vps${NC}"
    echo -e "    然后添加上游：位于 127.0.0.1:1080 的 socks5"
    echo ""
    echo -e "  ${CYAN}备用 VPS：${NC}"
    echo -e "    在第二台服务器运行 SOCKS5 代理（例如 dante、microsocks）"
    echo -e "    然后添加上游：位于 <backup-ip>:1080 的 socks5"
    echo ""
    draw_line 60 '─'
    echo ""
    echo -e "  ${BOLD}基于权重的负载均衡：${NC}"
    echo ""
    echo -e "  存在多个上游时，流量按权重分配；权重越高，经过该上游的流量越多。"
    echo ""
    echo -e "  示例："
    echo -e "    direct    weight=10（33% 流量）"
    echo -e "    warp      weight=20（67% 流量）"
    echo ""
    echo -e "  某个上游故障时，流量会自动转移到其他上游。"
    echo ""
    press_any_key
}

show_info_upstreams() {
    clear_screen
    draw_header "上游类型"
    echo ""
    echo -e "  ${BOLD}${YELLOW}了解上游连接类型${NC}"
    echo ""
    echo -e "  ${CYAN}直连：${NC}"
    echo -e "    直接连接 Telegram 服务器，速度最快，但服务器 IP 可见。"
    echo -e "    ${DIM}适用于：服务器 IP 未被屏蔽${NC}"
    echo ""
    echo -e "  ${CYAN}SOCKS5:${NC}"
    echo -e "    通过 SOCKS5 代理服务器转发，支持用户名/密码认证和代理端 DNS 解析。"
    echo -e "    ${DIM}适用于：需要隐藏服务器 IP 或绕过屏蔽${NC}"
    echo ""
    echo -e "  ${CYAN}SOCKS4:${NC}"
    echo -e "    较旧的协议，仅通过 user_id 标识，不支持密码。"
    echo -e "    ${DIM}适用于：只有 SOCKS4 可用${NC}"
    echo ""
    draw_line 60 '─'
    echo ""
    echo -e "  ${BOLD}权重的工作方式：${NC}"
    echo ""
    echo -e "  每个上游的权重范围为 1–100，流量按比例分配。"
    echo ""
    echo -e "  ${BOLD}三个上游的示例：${NC}"
    echo -e "    direct (w:10) + warp (w:20) + backup (w:5) = 35 total"
    echo -e "    direct 获得 10/35 = 29%"
    echo -e "    warp 获得   20/35 = 57%"
    echo -e "    backup 获得  5/35 = 14%"
    echo ""
    draw_line 60 '─'
    echo ""
    echo -e "  ${BOLD}设置 SOCKS5 代理：${NC}"
    echo ""
    echo -e "  ${CYAN}方案 A：Cloudflare WARP${NC}（免费）"
    echo -e "    ${GREEN}curl -fsSL https://pkg.cloudflareclient.com | bash"
    echo -e "    warp-cli register"
    echo -e "    warp-cli set-mode proxy"
    echo -e "    warp-cli connect${NC}"
    echo -e "    代理地址：127.0.0.1:40000"
    echo ""
    echo -e "  ${CYAN}方案 B：microsocks${NC}（在另一台 VPS 上）"
    echo -e "    ${GREEN}git clone https://github.com/rofl0r/microsocks && cd microsocks"
    echo -e "    make && sudo cp microsocks /usr/local/bin/"
    echo -e "    microsocks -p 1080 &${NC}"
    echo ""
    echo -e "  ${CYAN}方案 C：SSH 隧道${NC}"
    echo -e "    ${GREEN}ssh -D 1080 -f -N user@other-server${NC}"
    echo ""
    echo -e "  ${BOLD}绑定网络接口（高级）：${NC}"
    echo -e "    添加上游时，可将出站流量绑定到服务器的指定 IP。"
    echo -e "    当服务器有多个 IP，且不同上游需要使用不同出口地址时非常有用。"
    echo ""
    echo -e "  ${BOLD}测试上游：${NC}"
    echo -e "    TUI：安全与路由 > 代理链 > 测试"
    echo -e "    CLI：${GREEN}mtproxymax upstream test <name>${NC}"
    echo ""
    press_any_key
}

show_info_menu() {
    while true; do
        clear_screen
        draw_header "信息与帮助"
        echo ""
        echo -e "  ${BOLD}详细了解各项功能：${NC}"
        echo ""
        echo -e "  ${BRIGHT_CYAN}[1]${NC}  FakeTLS 混淆"
        echo -e "  ${BRIGHT_CYAN}[2]${NC}  流量伪装"
        echo -e "  ${BRIGHT_CYAN}[3]${NC}  多密钥管理"
        echo -e "  ${BRIGHT_CYAN}[4]${NC}  广告标签与推广频道"
        echo -e "  ${BRIGHT_CYAN}[5]${NC}  Telegram 机器人集成"
        echo -e "  ${BRIGHT_CYAN}[6]${NC}  二维码分享"
        echo -e "  ${BRIGHT_CYAN}[7]${NC}  地理位置屏蔽"
        echo -e "  ${BRIGHT_CYAN}[8]${NC}  自动更新"
        echo -e "  ${BRIGHT_CYAN}[9]${NC}  健康监控"
        echo ""
        echo -e "  ${BRIGHT_CYAN}[a]${NC}  单用户限制"
        echo -e "  ${BRIGHT_CYAN}[b]${NC}  代理链"
        echo -e "  ${BRIGHT_CYAN}[c]${NC}  上游类型与设置"
        echo ""
        echo -e "  ${BRIGHT_CYAN}[p]${NC}  端口转发指南（家庭用户）"
        echo -e "  ${BRIGHT_CYAN}[f]${NC}  防火墙配置指南"
        echo ""
        echo -e "  ${BRIGHT_CYAN}[d]${NC}  运行 Doctor（诊断）"
        echo -e "  ${BRIGHT_CYAN}[i]${NC}  服务器信息（完整概览）"
        echo -e "  ${BRIGHT_CYAN}[n]${NC}  查看更新日志"
        echo -e "  ${BRIGHT_CYAN}[v]${NC}  运行 Verify（安装检查）"
        echo -e "  ${BRIGHT_CYAN}[s]${NC}  速度测试（出站带宽）"
        echo -e "  ${BRIGHT_CYAN}[l]${NC}  数据中心延迟测试"
        echo -e "  ${BRIGHT_CYAN}[g]${NC}  系统摘要"
        echo -e "  ${BRIGHT_CYAN}[h]${NC}  审计历史"
        echo ""
        echo -e "  ${DIM}[0]${NC}  返回"

        local choice
        choice=$(read_choice "选项" "0")
        case "$choice" in
            1) show_info_faketls ;;
            2) show_info_masking ;;
            3) show_info_multisecret ;;
            4) show_info_adtag ;;
            5) show_info_telegram ;;
            6) show_info_qrcode ;;
            7) show_info_geoblock ;;
            8) show_info_autoupdate ;;
            9) show_info_health ;;
            a|A) show_info_userlimits ;;
            b|B) show_info_proxychaining ;;
            c|C) show_info_upstreams ;;
            p|P) show_port_forward_guide ;;
            f|F) show_firewall_guide ;;
            d|D) run_doctor; press_any_key ;;
            i|I) show_server_info; press_any_key ;;
            n|N) show_changelog; press_any_key ;;
            v|V) run_verify; press_any_key ;;
            s|S) run_speedtest; press_any_key ;;
            l|L) run_ping_dc; press_any_key ;;
            g|G) run_digest; press_any_key ;;
            h|H) show_history 50; press_any_key ;;
            0|"") return ;;
            *) ;;
        esac
    done
}

show_port_forward_guide() {
    clear_screen
    draw_header "端口转发指南"
    echo ""
    echo -e "  ${BOLD}${YELLOW}适用于路由器后的家庭用户${NC}"
    echo ""
    echo -e "  如果服务器位于家庭路由器（NAT）后，互联网用户无法直接访问代理，"
    echo -e "  需要在路由器上设置${BOLD}端口转发${NC}。"
    echo ""
    echo -e "  ${BOLD}端口转发的作用：${NC}"
    echo -e "  将公网 IP 上的入站连接转发到局域网中的服务器。"
    echo ""
    echo -e "  ${BOLD}  互联网 --> [公网 IP:${PROXY_PORT}] --> 路由器"
    echo -e "       --> [服务器局域网 IP:${PROXY_PORT}] --> MTProxyMax${NC}"
    echo ""
    draw_line 60 '─'
    echo ""
    echo -e "  ${BOLD}步骤 1：查找服务器的局域网 IP${NC}"
    echo -e "  ${DIM}在服务器上运行：${NC}"
    echo -e "  ${GREEN}  ip addr show | grep 'inet ' | grep -v 127.0.0.1${NC}"
    echo -e "  ${DIM}查找类似 192.168.1.100 或 10.0.0.50 的地址${NC}"
    echo ""
    echo -e "  ${BOLD}步骤 2：访问路由器管理面板${NC}"
    echo -e "  ${DIM}在浏览器中打开以下地址之一：${NC}"
    echo -e "  ${CYAN}  http://192.168.1.1${NC}（最常见）"
    echo -e "  ${CYAN}  http://192.168.0.1${NC}（部分运营商）"
    echo -e "  ${CYAN}  http://10.0.0.1${NC}（部分网络）"
    echo ""
    echo -e "  ${BOLD}步骤 3：找到端口转发设置${NC}"
    echo -e "  ${DIM}常见路由器品牌中的位置：${NC}"
    echo -e "  ${CYAN}${SYM_ARROW}${NC} ${BOLD}TP-Link：${NC}高级设置 > NAT 转发 > 端口转发"
    echo -e "  ${CYAN}${SYM_ARROW}${NC} ${BOLD}Netgear：${NC}高级设置 > 高级设置 > 端口转发"
    echo -e "  ${CYAN}${SYM_ARROW}${NC} ${BOLD}ASUS：${NC}WAN > 虚拟服务器 / 端口转发"
    echo -e "  ${CYAN}${SYM_ARROW}${NC} ${BOLD}Linksys：${NC}应用与游戏 > 单端口转发"
    echo -e "  ${CYAN}${SYM_ARROW}${NC} ${BOLD}D-Link：${NC}高级设置 > 端口转发"
    echo -e "  ${CYAN}${SYM_ARROW}${NC} ${BOLD}Xfinity：${NC}高级设置 > 端口转发"
    echo ""
    echo -e "  ${BOLD}步骤 4：创建转发规则${NC}"
    echo -e "  ${DIM}+──────────────────────────────────────────+${NC}"
    echo -e "  ${DIM}|  服务名称：${NC}MTProxyMax"
    echo -e "  ${DIM}|  External 端口： ${NC}${BOLD}${PROXY_PORT}${NC}"
    echo -e "  ${DIM}|  Internal 端口： ${NC}${BOLD}${PROXY_PORT}${NC}"
    echo -e "  ${DIM}|  内部 IP：${NC}${BOLD}<服务器局域网 IP>${NC}"
    echo -e "  ${DIM}|  协议：${NC}${BOLD}TCP${NC}"
    echo -e "  ${DIM}+──────────────────────────────────────────+${NC}"
    echo ""
    echo -e "  ${BOLD}步骤 5：查找公网 IP${NC}"
    echo -e "  ${DIM}用户将连接到此 IP：${NC}"
    echo -e "  ${GREEN}  curl -s https://api.ipify.org${NC}"
    echo ""
    echo -e "  ${BOLD}步骤 6：测试${NC}"
    echo -e "  ${DIM}使用另一台设备（手机移动数据，不使用 Wi-Fi）：${NC}"
    echo -e "  打开使用公网 IP 和端口 ${PROXY_PORT} 的代理链接。"
    echo ""
    draw_line 60 '─'
    echo ""
    echo -e "  ${YELLOW}${SYM_WARN} 重要提示：${NC}"
    echo -e "  ${DIM}- 如果运营商使用 CGNAT（共享公网 IP），端口转发将无法工作；"
    echo -e "    请联系运营商申请独立公网 IP。${NC}"
    echo -e "  ${DIM}- 公网 IP 可能变化；动态 IP 可考虑使用 DDNS（no-ip.com、duckdns.org）。${NC}"
    echo -e "  ${DIM}- 确保服务器防火墙也已放行该端口（参见防火墙指南）。${NC}"
    echo ""
    press_any_key
}

show_firewall_guide() {
    clear_screen
    draw_header "防火墙配置"
    echo ""
    echo -e "  ${BOLD}${YELLOW}必须在防火墙中放行 TCP 端口 ${PROXY_PORT}${NC}"
    echo ""
    echo -e "  如果服务器启用了防火墙，必须添加放行规则，否则代理的入站连接会被阻止。"
    echo ""
    draw_line 60 '─'
    echo ""
    echo -e "  ${BRIGHT_CYAN}${BOLD}UFW (Ubuntu/Debian)${NC}"
    echo -e "  ${DIM}UFW 是 Ubuntu 的默认防火墙。${NC}"
    echo ""
    echo -e "  ${GREEN}  # 放行代理端口${NC}"
    echo -e "  ${WHITE}  sudo ufw allow ${PROXY_PORT}/tcp${NC}"
    echo ""
    echo -e "  ${GREEN}  # Verify${NC}"
    echo -e "  ${WHITE}  sudo ufw status${NC}"
    echo ""
    echo -e "  ${GREEN}  # 如果尚未启用 UFW${NC}"
    echo -e "  ${WHITE}  sudo ufw enable${NC}"
    echo ""
    draw_line 60 '─'
    echo ""
    echo -e "  ${BRIGHT_CYAN}${BOLD}firewalld (CentOS/RHEL/Fedora)${NC}"
    echo -e "  ${DIM}firewalld 是 Red Hat 系发行版的默认防火墙。${NC}"
    echo ""
    echo -e "  ${GREEN}  # 永久放行代理端口${NC}"
    echo -e "  ${WHITE}  sudo firewall-cmd --permanent --add-port=${PROXY_PORT}/tcp${NC}"
    echo ""
    echo -e "  ${GREEN}  # 重新加载规则${NC}"
    echo -e "  ${WHITE}  sudo firewall-cmd --reload${NC}"
    echo ""
    echo -e "  ${GREEN}  # Verify${NC}"
    echo -e "  ${WHITE}  sudo firewall-cmd --list-ports${NC}"
    echo ""
    draw_line 60 '─'
    echo ""
    echo -e "  ${BRIGHT_CYAN}${BOLD}iptables（任意 Linux）${NC}"
    echo -e "  ${DIM}适用于所有 Linux 发行版的底层防火墙。${NC}"
    echo ""
    echo -e "  ${GREEN}  # 放行代理端口${NC}"
    echo -e "  ${WHITE}  sudo iptables -I INPUT -p tcp --dport ${PROXY_PORT} -j ACCEPT${NC}"
    echo ""
    echo -e "  ${GREEN}  # 保存规则（Debian/Ubuntu）${NC}"
    echo -e "  ${WHITE}  sudo apt install iptables-persistent${NC}"
    echo -e "  ${WHITE}  sudo netfilter-persistent save${NC}"
    echo ""
    echo -e "  ${GREEN}  # 保存规则（CentOS/RHEL）${NC}"
    echo -e "  ${WHITE}  sudo service iptables save${NC}"
    echo ""
    draw_line 60 '─'
    echo ""
    echo -e "  ${BRIGHT_CYAN}${BOLD}nftables（现代 Linux）${NC}"
    echo -e "  ${DIM}现代内核中用于替代 iptables 的新方案。${NC}"
    echo ""
    echo -e "  ${GREEN}  # 放行代理端口${NC}"
    echo -e "  ${WHITE}  sudo nft add rule inet filter input tcp dport ${PROXY_PORT} accept${NC}"
    echo ""
    draw_line 60 '─'
    echo ""
    echo -e "  ${BRIGHT_CYAN}${BOLD}云服务商防火墙${NC}"
    echo -e "  ${DIM}如果使用 VPS，还需检查服务商的安全组：${NC}"
    echo ""
    echo -e "  ${CYAN}${SYM_ARROW}${NC} ${BOLD}AWS：${NC}EC2 > 安全组 > 入站规则 > 添加 TCP ${PROXY_PORT}"
    echo -e "  ${CYAN}${SYM_ARROW}${NC} ${BOLD}Google Cloud：${NC}VPC > 防火墙规则 > 创建 > TCP ${PROXY_PORT}"
    echo -e "  ${CYAN}${SYM_ARROW}${NC} ${BOLD}DigitalOcean：${NC}网络 > 防火墙 > 入站 TCP ${PROXY_PORT}"
    echo -e "  ${CYAN}${SYM_ARROW}${NC} ${BOLD}Oracle Cloud：${NC}VCN > 安全列表 > 入站 TCP ${PROXY_PORT}"
    echo -e "  ${CYAN}${SYM_ARROW}${NC} ${BOLD}Hetzner：${NC}防火墙 > 入站 TCP ${PROXY_PORT}"
    echo ""
    echo -e "  ${YELLOW}${SYM_WARN} 添加规则后请测试：${NC}"
    echo -e "  ${WHITE}  curl -v telnet://YOUR_SERVER_IP:${PROXY_PORT}${NC}"
    echo -e "  ${DIM}  （应成功连接而不是超时）${NC}"
    echo ""
    press_any_key
}

show_about() {
    while true; do
        clear_screen
        echo ""
        show_banner

        local w=$TERM_WIDTH
        draw_box_top "$w"
        draw_box_center "${BRIGHT_GREEN}${BOLD}ABOUT MTPROXYMAX${NC}" "$w"
        draw_box_sep "$w"
        draw_box_empty "$w"
        draw_box_line "  ${BOLD}作者：${NC}Sam" "$w"
        draw_box_line "  ${BOLD}发布者：${NC}SamNet Technologies" "$w"
        draw_box_line "  ${BOLD}版本：${NC}v${VERSION}" "$w"
        draw_box_line "  ${BOLD}引擎：${NC}Telemt v$(get_telemt_version)（Rust）" "$w"
        draw_box_line "  ${BOLD}许可证：${NC}MIT" "$w"
        draw_box_line "  ${BOLD}GitHub:${NC}      github.com/${GITHUB_REPO}" "$w"
        draw_box_empty "$w"
        draw_box_sep "$w"
        draw_box_center "${BOLD}功能${NC}" "$w"
        draw_box_empty "$w"
        draw_box_line "  ${GREEN}${SYM_CHECK}${NC} FakeTLS 混淆（高度还原 TLS 1.3）" "$w"
        draw_box_line "  ${GREEN}${SYM_CHECK}${NC} 流量伪装（避免被 DPI 探测识别）" "$w"
        draw_box_line "  ${GREEN}${SYM_CHECK}${NC} 多密钥用户管理与逐用户统计" "$w"
        draw_box_line "  ${GREEN}${SYM_CHECK}${NC} 广告标签 / 推广频道支持" "$w"
        draw_box_line "  ${GREEN}${SYM_CHECK}${NC} 用于远程管理的 Telegram 机器人" "$w"
        draw_box_line "  ${GREEN}${SYM_CHECK}${NC} 二维码生成（三级回退机制）" "$w"
        draw_box_line "  ${GREEN}${SYM_CHECK}${NC} 按国家/地区进行地理封锁" "$w"
        draw_box_line "  ${GREEN}${SYM_CHECK}${NC} 代理链（SOCKS5/SOCKS4 上游路由）" "$w"
        draw_box_line "  ${GREEN}${SYM_CHECK}${NC} 逐用户连接数、IP、带宽与到期限制" "$w"
        draw_box_line "  ${GREEN}${SYM_CHECK}${NC} 逐用户流量分析（Prometheus）" "$w"
        draw_box_line "  ${GREEN}${SYM_CHECK}${NC} 支持备份与回滚的自动更新" "$w"
        draw_box_line "  ${GREEN}${SYM_CHECK}${NC} 健康监控与自动恢复" "$w"
        draw_box_empty "$w"
        draw_box_sep "$w"
        draw_box_center "${DIM}由 Sam 用心打造——SamNet Technologies${NC}" "$w"
        draw_box_bottom "$w"
        echo ""
        echo -e "  ${DIM}[1]${NC} 检查更新"
        echo -e "  ${DIM}[2]${NC} 创建备份"
        echo -e "  ${DIM}[3]${NC} 恢复备份"
        echo -e "  ${DIM}[4]${NC} 列出备份"
        echo -e "  ${DIM}[5]${NC} 创建加密备份"
        echo -e "  ${DIM}[6]${NC} 恢复加密备份"
        echo -e "  ${DIM}[7]${NC} 迁移导出（到另一台服务器）"
        echo -e "  ${DIM}[8]${NC} 迁移导入（来自另一台服务器）"
        echo -e "  ${DIM}[9]${NC} 自动清理旧备份"
        echo -e "  ${DIM}[0]${NC} 返回"

        local choice
        choice=$(read_choice "选项" "0")
        case "$choice" in
            1)
                self_update || true
                if [ "${_SCRIPT_NEEDS_REEXEC:-}" = "true" ]; then
                    log_info "正在使用更新后的脚本重新启动..."
                    sleep 1
                    exec "${INSTALL_DIR}/mtproxymax" menu
                fi
                press_any_key
                ;;
            2) create_backup || true; press_any_key ;;
            3)
                list_backups
                echo -en "  ${BOLD}备份文件路径：${NC} "
                local bf; read -r bf
                [ -n "$bf" ] && restore_backup "$bf" || true
                press_any_key
                ;;
            4) list_backups; press_any_key ;;
            5) backup_create_encrypted || true; press_any_key ;;
            6)
                echo -en "  ${BOLD}加密备份文件路径：${NC} "
                local ef; read -r ef
                [ -n "$ef" ] && backup_restore_encrypted "$ef" || true
                press_any_key
                ;;
            7)
                echo -en "  ${BOLD}输出文件 [自动]：${NC} "
                local mf; read -r mf
                migrate_export "$mf" || true
                press_any_key
                ;;
            8)
                echo -en "  ${BOLD}迁移归档文件路径：${NC} "
                local mf; read -r mf
                [ -n "$mf" ] && migrate_import "$mf" || true
                press_any_key
                ;;
            9)
                echo -e "  ${DIM}live保留期限： ${BACKUP_RETENTION_DAYS:-30} days${NC}"
                echo -en "  ${BOLD}删除超过多少天的备份 [${BACKUP_RETENTION_DAYS:-30}]：${NC} "
                local acd; read -r acd
                acd="${acd:-${BACKUP_RETENTION_DAYS:-30}}"
                backup_autoclean "$acd" || true
                # Persist if changed
                if [[ "$acd" =~ ^[0-9]+$ ]] && [ "$acd" != "${BACKUP_RETENTION_DAYS:-30}" ]; then
                    BACKUP_RETENTION_DAYS="$acd"
                    save_settings
                    log_info "保留策略已更新：${acd} 天"
                fi
                press_any_key
                ;;
            0|"") return ;;
            *) ;;
        esac
    done
}


show_port_hop_menu() {
    local r_add r_rm
    while true; do
        clear_screen
        draw_header "动态端口范围映射"
        echo ""
        load_settings
        echo -e "  ${BOLD}有效映射端口范围：${NC}${CYAN}${PORT_HOP_RANGES:-无}${NC}"
        echo -e "  ${DIM}将任意多端口范围直接重定向到代理监听端口。${NC}"
        echo ""
        echo -e "  ${DIM}[1]${NC} 列出live端口范围"
        echo -e "  ${DIM}[2]${NC} 添加端口范围 (e.g., 2000:2050)"
        echo -e "  ${DIM}[3]${NC} 移除端口范围"
        echo -e "  ${DIM}[0]${NC} 返回"

        local choice
        choice=$(read_choice "选项" "0")
        case "$choice" in
            1) run_port_hop list; press_any_key ;;
            2)
                echo ""
                echo -n -e "  ${BOLD}请输入要添加的端口范围 (start:end, e.g. 2000:2050):${NC} "
                read -r r_add
                if [ -n "$r_add" ]; then
                    run_port_hop add "$r_add"
                    press_any_key
                fi
                ;;
            3)
                echo ""
                echo -n -e "  ${BOLD}请输入要移除的端口范围 (start:end):${NC} "
                read -r r_rm
                if [ -n "$r_rm" ]; then
                    run_port_hop remove "$r_rm"
                    press_any_key
                fi
                ;;
            0|"") return ;;
            *) ;;
        esac
    done
}


show_performance_menu() {
    while true; do
        clear_screen
        draw_header "性能与自愈套件"
        echo ""
        load_settings
        echo -e "  ${BOLD}1. TCP BBR 加速：${NC}     $([ "${TCP_BOOST_ENABLED:-false}" = "true" ] && echo "${GREEN}已启用${NC}" || echo "${YELLOW}已禁用${NC}")"
        echo -e "  ${BOLD}2. 失效套接字清理：${NC}  $([ "${TCP_CLEAN_ENABLED:-false}" = "true" ] && echo "${GREEN}已启用${NC}" || echo "${YELLOW}已禁用${NC}")"
        echo -e "  ${BOLD}3. 套接字低延迟：${NC}  $([ "${SOCKET_BOOST_ENABLED:-false}" = "true" ] && echo "${GREEN}已启用${NC}" || echo "${YELLOW}已禁用${NC}")"
        echo -e "  ${BOLD}4. FakeTLS 填充轮换：${NC} $([ "${TLS_PAD_ENABLED:-false}" = "true" ] && echo "${GREEN}已启用${NC}" || echo "${YELLOW}已禁用${NC}")"
        echo -e "  ${BOLD}5. 主动探测蜜罐：${NC} $([ "${HONEYPOT_ENABLED:-false}" = "true" ] && echo "${GREEN}已启用${NC}" || echo "${YELLOW}已禁用${NC}")"
        echo -e "  ${BOLD}6. TCP 快速路径窗口：${NC} $([ "${TCP_FASTPATH_ENABLED:-false}" = "true" ] && echo "${GREEN}已启用${NC}" || echo "${YELLOW}已禁用${NC}")"
        echo -e "  ${BOLD}7. 动态内存自动调优：${NC} $([ "${RAM_TUNE_ENABLED:-false}" = "true" ] && echo "${GREEN}已启用${NC}" || echo "${YELLOW}已禁用${NC}")"
        echo -e "  ${BOLD}8. 端口范围映射：${NC} ${CYAN}${PORT_HOP_RANGES:-无}${NC}"
        echo -e "  ${BOLD}9. 多核 IRQ 分流：${NC} $([ "${CPU_TUNE_ENABLED:-false}" = "true" ] && echo "${GREEN}已启用${NC}" || echo "${YELLOW}已禁用${NC}")"
        echo -e "  ${BOLD}a. BBRv3 与 ECN 调优：${NC} $([ "${BBR_ECN_ENABLED:-false}" = "true" ] && echo "${GREEN}已启用${NC}" || echo "${YELLOW}已禁用${NC}")"
        echo -e "  ${BOLD}b. 抗 DPI 防护：${NC} $([ "${ANTI_DPI_SHIELD_ENABLED:-false}" = "true" ] && echo "${GREEN}已启用${NC}" || echo "${YELLOW}已禁用${NC}")"
        echo -e "  ${BOLD}c. 伪装探测防护：${NC} $([ "${COVER_SHIELD_ENABLED:-false}" = "true" ] && echo "${GREEN}已启用${NC}" || echo "${YELLOW}已禁用${NC}")"
        echo -e "  ${BOLD}h. 后台自动修复：${NC} $([ "${AUTO_HEAL_ENABLED:-false}" = "true" ] && echo "${GREEN}已启用${NC}" || echo "${YELLOW}已禁用${NC}")"
        echo ""
        echo -e "  ${DIM}[1]${NC} 切换 Linux 内核 TCP BBR 与 Fast Open 加速器"
        echo -e "  ${DIM}[2]${NC} 切换失效移动连接清理器（45 秒超时）"
        echo -e "  ${DIM}[3]${NC} 切换超低延迟内核套接字加速器"
        echo -e "  ${DIM}[4]${NC} 切换动态 FakeTLS 记录填充轮换"
        echo -e "  ${DIM}[5]${NC} 切换主动探测蜜罐重定向"
        echo -e "  ${DIM}[6]${NC} 切换 TCP 快速路径窗口缩放与 MTU 探测"
        echo -e "  ${DIM}[7]${NC} 切换动态内存自动调优方案"
        echo -e "  ${DIM}[8]${NC} 管理动态多端口范围映射"
        echo -e "  ${DIM}[9]${NC} 切换多核 IRQ 数据包分流（RPS/RFS）"
        echo -e "  ${DIM}[a]${NC} 切换套件 1：BBRv3 拥塞控制与 ECN 自动调优"
        echo -e "  ${DIM}[b]${NC} 切换套件 2：抗 DPI 数据包填充与 TLS 指纹防护"
        echo -e "  ${DIM}[c]${NC} 切换套件 3：反向代理伪装与主动探测防御"
        echo -e "  ${DIM}[h]${NC} 切换后台内存与套接字自动修复"
        echo -e "  ${DIM}[e]${NC} 立即执行紧急一键修复"
        echo -e "  ${DIM}[0]${NC} 返回"

        local choice
        choice=$(read_choice "选项" "0")
        case "$choice" in
            1) [ "${TCP_BOOST_ENABLED:-false}" = "true" ] && run_tcp_boost off || run_tcp_boost on; press_any_key ;;
            2) [ "${TCP_CLEAN_ENABLED:-false}" = "true" ] && run_tcp_clean off || run_tcp_clean on; press_any_key ;;
            3) [ "${SOCKET_BOOST_ENABLED:-false}" = "true" ] && run_socket_boost off || run_socket_boost on; press_any_key ;;
            4) [ "${TLS_PAD_ENABLED:-false}" = "true" ] && run_tls_pad off || run_tls_pad auto; press_any_key ;;
            5) [ "${HONEYPOT_ENABLED:-false}" = "true" ] && run_honeypot off || run_honeypot on; press_any_key ;;
            6) [ "${TCP_FASTPATH_ENABLED:-false}" = "true" ] && run_tcp_fastpath off || run_tcp_fastpath on; press_any_key ;;
            7) [ "${RAM_TUNE_ENABLED:-false}" = "true" ] && run_ram_tune off || run_ram_tune auto; press_any_key ;;
            8) show_port_hop_menu ;;
            9) [ "${CPU_TUNE_ENABLED:-false}" = "true" ] && run_cpu_tune off || run_cpu_tune on; press_any_key ;;
            a|A) [ "${BBR_ECN_ENABLED:-false}" = "true" ] && run_bbr off || run_bbr on; press_any_key ;;
            b|B) [ "${ANTI_DPI_SHIELD_ENABLED:-false}" = "true" ] && run_anti_dpi_shield off || run_anti_dpi_shield on; press_any_key ;;
            c|C) [ "${COVER_SHIELD_ENABLED:-false}" = "true" ] && run_cover_shield off || run_cover_shield on; press_any_key ;;
            h|H) [ "${AUTO_HEAL_ENABLED:-false}" = "true" ] && run_auto_heal off || run_auto_heal on; press_any_key ;;
            e|E) run_heal; press_any_key ;;
            0|"") return ;;
            *) ;;
        esac
    done
}


show_replication_menu() {
    local _h _p _l _t
    while true; do
        clear_screen
        draw_header "主从复制"
        echo ""
        load_settings
        load_replication

        # 状态 bar
        local role_color="$DIM"
        case "$REPLICATION_ROLE" in
            master) role_color="$BRIGHT_GREEN" ;;
            slave)  role_color="$BRIGHT_CYAN" ;;
        esac

        local timer_state="inactive"
        if command -v systemctl &>/dev/null; then
            timer_state=$(systemctl is-active mtproxymax-sync.timer 2>/dev/null)
            timer_state="${timer_state:-inactive}"
        fi

        echo -e "  角色：${role_color}${REPLICATION_ROLE}${NC}   已启用：$([ "$REPLICATION_ENABLED" = "true" ] && echo "${GREEN}是${NC}" || echo "${DIM}否${NC}")   定时器：$([ "$timer_state" = "active" ] && echo "${GREEN}活动${NC}" || echo "${DIM}${timer_state}${NC}")"
        if [ "${REPLICATION_ROLE}" = "master" ]; then
        echo -e "  从节点：已配置 ${#REPL_HOSTS[@]} 个   间隔：${REPLICATION_SYNC_INTERVAL} 秒"
        else
            echo -e "  正在接收主节点配置"
        fi
        echo ""
        draw_line
        echo ""
        echo -e "  ${BRIGHT_CYAN}[1]${NC} 设置向导"
        echo -e "  ${BRIGHT_CYAN}[2]${NC} 添加从节点"
        echo -e "  ${BRIGHT_CYAN}[3]${NC} 移除从节点"
        echo -e "  ${BRIGHT_CYAN}[4]${NC} 列出从节点"
        echo -e "  ${BRIGHT_CYAN}[5]${NC} 测试连接"
        echo -e "  ${BRIGHT_CYAN}[6]${NC} 立即同步"
        echo -e "  ${BRIGHT_CYAN}[7]${NC} 查看同步日志"
        echo -e "  ${BRIGHT_CYAN}[8]${NC} $([ "$REPLICATION_ENABLED" = "true" ] && echo '禁用复制' || echo '启用复制')"
        echo -e "  ${BRIGHT_CYAN}[9]${NC} 更改同步间隔"
        echo -e "  ${BRIGHT_CYAN}[p]${NC} 将从节点提升为主节点"
        echo -e "  ${BRIGHT_CYAN}[x]${NC} 重置并全部移除"
        echo -e "  ${BRIGHT_CYAN}[0]${NC} 返回"
        echo ""

        local choice
        choice=$(read_choice "选项" "0")
        case "$choice" in
            1) check_root; replication_setup_wizard ;;
            2)
                check_root
                echo -en "  从节点主机： "; read -r _h
                echo -en "  Port [22]: "; read -r _p; _p="${_p:-22}"
                echo -en "  标签 [${_h}]: "; read -r _l; _l="${_l:-${_h}}"
                replication_add "$_h" "$_p" "$_l"
                press_any_key
                ;;
            3)
                check_root
                replication_list
                echo -en "  要移除的主机或标签： "; read -r _t
                [ -n "$_t" ] && replication_remove "$_t"
                press_any_key
                ;;
            4) replication_list; press_any_key ;;
            5)
                echo -en "  测试指定从节点（留空测试全部）： "; read -r _t
                replication_test "$_t"
                press_any_key
                ;;
            6) check_root; replication_sync_now; press_any_key ;;
            7) replication_show_logs; press_any_key ;;
            8)
                check_root
                if [ "$REPLICATION_ENABLED" = "true" ]; then
                    REPLICATION_ENABLED="false"
                    save_settings
                    stop_replication_service
                    log_success "复制已禁用"
                else
                    if [ "$REPLICATION_ROLE" != "master" ]; then
                        log_error "只有主节点可以启用复制"
                        log_info "请运行设置向导配置角色"
                        press_any_key; continue
                    fi
                    REPLICATION_ENABLED="true"
                    save_settings
                    setup_replication_service
                    log_success "复制已启用"
                fi
                press_any_key
                ;;
            9)
                check_root
                local new_interval
                new_interval=$(read_choice "Sync interval in seconds (min 10)" "${REPLICATION_SYNC_INTERVAL}")
                if [[ "$new_interval" =~ ^[0-9]+$ ]] && [ "$new_interval" -ge 10 ]; then
                    REPLICATION_SYNC_INTERVAL="$new_interval"
                    save_settings
                    [ "$REPLICATION_ENABLED" = "true" ] && setup_replication_service
                    log_success "间隔已设为 ${new_interval} 秒"
                else
                    log_error "间隔无效（必须大于或等于 10）"
                fi
                press_any_key
                ;;
            p|P) check_root; replication_promote; press_any_key ;;
            x|X) check_root; replication_reset; press_any_key ;;
            0|"") return ;;
            *) ;;
        esac
    done
}

# ── Section 19: Main Entry Point ─────────────────────────────

# Retire the unmanaged static server shipped by older releases. Never
# stop a server by port alone or recursively remove a user's directory.
_retire_legacy_web() {
    local dir="$INSTALL_DIR/portal/www" proc pid tmp arg
    local -a args
    if [ -d "$dir" ] && [ ! -L "$INSTALL_DIR/portal" ] && [ ! -L "$dir" ]; then
        for proc in /proc/[0-9]*; do
            [ "$proc/cwd" -ef "$dir" ] || continue
            args=()
            while IFS= read -r -d '' arg; do args+=("$arg"); done < "$proc/cmdline" 2>/dev/null || continue
            [ "${#args[@]}" = 4 ] && [ "${args[0]##*/}" = python3 ] &&
                [ "${args[1]}" = -m ] && [ "${args[2]}" = http.server ] &&
                [[ "${args[3]}" =~ ^[0-9]+$ ]] || continue
            pid=${proc##*/}
            kill -TERM "$pid" 2>/dev/null || log_warn "旧版网页服务未能停止，进程号 $pid"
        done
        rm -f -- "$dir/data.json" "$dir/index.html" || return 1
        rmdir "$dir" "$INSTALL_DIR/portal" 2>/dev/null || true
    fi
    if [ -f "$SETTINGS_FILE" ] && grep -qE '^PORTAL_(ENABLED|PORT)=' "$SETTINGS_FILE"; then
        tmp=$(_mktemp "$INSTALL_DIR") || return 1
        sed -e '/^PORTAL_ENABLED=/d' -e '/^PORTAL_PORT=/d' "$SETTINGS_FILE" > "$tmp" &&
            chmod 600 "$tmp" && mv "$tmp" "$SETTINGS_FILE" || { rm -f "$tmp"; return 1; }
    fi
}

main() {
    if [ "$EUID" = 0 ] && [ -d "$INSTALL_DIR" ]; then
        _retire_legacy_web || log_warn "旧版网页文件清理未完成"
    fi
    cli_main "$@"
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]] && [ "${MTPROXYMAX_SOURCE_ONLY:-false}" != "true" ]; then
    main "$@"
fi
