#!/bin/sh
# CrabDNS automatic deployment script for Linux (systemd) and OpenWrt (procd).
set -eu

REPO="${CRABDNS_REPO:-zkz098/crabdns}"
VERSION="${CRABDNS_VERSION:-latest}"
MIRROR="${CRABDNS_MIRROR:-}"
LOCAL_BIN=""
INSTALL_BIN="/usr/bin/crabdns"
CONFIG_DIR="/etc/crabdns"
CONFIG_FILE="${CONFIG_DIR}/config.toml"
DATA_DIR=""
DNS_LISTEN=""
WEB_LISTEN="0.0.0.0:3000"
OPENWRT_DNSMASQ="none"
SYSTEMD_RESOLVED="none"
PROFILE="default"
TAKEOVER=0
DNS_LISTEN_EXPLICIT=0
UNINSTALL=0
PURGE=0
SELF_UPDATE=0

usage() {
    cat <<'EOF'
Usage: install.sh [OPTIONS]

Deploy or upgrade CrabDNS on Linux (systemd) or OpenWrt (procd).

Options:
  --version <tag>            Release tag to install (default: latest)
  --repo <owner/repo>        GitHub repository (default: zkz098/crabdns)
  --mirror <prefix>          Download mirror prefix (e.g. https://v6.gh-proxy.org/)
  --bin <path>               Install from a local binary instead of downloading
  --install-path <path>      Target binary path (default: /usr/bin/crabdns)
  --config <path>            Config file path (default: /etc/crabdns/config.toml)
  --data-dir <path>          Data directory (default: /etc/crabdns/data on OpenWrt, /var/lib/crabdns on Linux)
  --dns-listen <addr>        DNS listen address (default: 0.0.0.0:5354, or [::]:53 / 0.0.0.0:53 with takeover)
  --web-listen <addr>        Web UI listen address (default: 0.0.0.0:3000)
  --profile <mode>           Initial config preset: default | home | smb (default: default)
  --takeover                 Take over port 53 automatically (OpenWrt dnsmasq or Linux systemd-resolved)
  --systemd-resolved <mode>  Linux systemd-resolved integration: none | takeover (default: none)
  --openwrt-dnsmasq <mode>   OpenWrt dnsmasq integration: none | upstream | takeover (default: none)
  --uninstall                Stop, disable, and remove CrabDNS binary and service
  --purge                    Also remove config and data directory when uninstalling
  --self-update              Update this install.sh script itself from the repository
  -h, --help                 Show this help message
EOF
}

log() {
    printf '[crabdns-install] %s\n' "$*"
}

err() {
    printf '[crabdns-install] ERROR: %s\n' "$*" >&2
    exit 1
}

require_cmd() {
    command -v "$1" >/dev/null 2>&1 || err "Required command not found: $1"
}

is_openwrt() {
    [ -f /etc/openwrt_release ] || [ -x /sbin/procd ]
}

detect_platform() {
    os="$(uname -s)"
    arch="$(uname -m)"
    [ "$os" = "Linux" ] || err "Unsupported OS: $os (this script supports Linux/OpenWrt only)"

    case "$arch" in
        x86_64|amd64)
            printf 'linux-x86_64'
            ;;
        aarch64|arm64)
            printf 'linux-aarch64'
            ;;
        *)
            err "Unsupported architecture: $arch"
            ;;
    esac
}

http_get() {
    url="$1"
    out="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL -o "$out" "$url"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$out" "$url"
    else
        err "Neither curl nor wget is available"
    fi
}

resolve_latest_tag() {
    api_url="https://api.github.com/repos/${REPO}/releases/latest"
    tmp_json="$1"
    http_get "$api_url" "$tmp_json"
    tag="$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$tmp_json" | head -n 1)"
    [ -n "$tag" ] || err "Failed to resolve latest release tag from $api_url"
    printf '%s' "$tag"
}

while [ $# -gt 0 ]; do
    case "$1" in
        --version)
            [ $# -ge 2 ] || err "--version requires an argument"
            VERSION="$2"
            shift 2
            ;;
        --repo)
            [ $# -ge 2 ] || err "--repo requires an argument"
            REPO="$2"
            shift 2
            ;;
        --mirror)
            [ $# -ge 2 ] || err "--mirror requires an argument"
            MIRROR="$2"
            shift 2
            ;;
        --bin)
            [ $# -ge 2 ] || err "--bin requires an argument"
            LOCAL_BIN="$2"
            shift 2
            ;;
        --install-path)
            [ $# -ge 2 ] || err "--install-path requires an argument"
            INSTALL_BIN="$2"
            shift 2
            ;;
        --config)
            [ $# -ge 2 ] || err "--config requires an argument"
            CONFIG_FILE="$2"
            CONFIG_DIR="$(dirname "$CONFIG_FILE")"
            shift 2
            ;;
        --data-dir)
            [ $# -ge 2 ] || err "--data-dir requires an argument"
            DATA_DIR="$2"
            shift 2
            ;;
        --dns-listen)
            [ $# -ge 2 ] || err "--dns-listen requires an argument"
            DNS_LISTEN="$2"
            DNS_LISTEN_EXPLICIT=1
            shift 2
            ;;
        --web-listen)
            [ $# -ge 2 ] || err "--web-listen requires an argument"
            WEB_LISTEN="$2"
            shift 2
            ;;
        --openwrt-dnsmasq)
            [ $# -ge 2 ] || err "--openwrt-dnsmasq requires an argument"
            OPENWRT_DNSMASQ="$2"
            shift 2
            ;;
        --systemd-resolved)
            [ $# -ge 2 ] || err "--systemd-resolved requires an argument"
            SYSTEMD_RESOLVED="$2"
            shift 2
            ;;
        --profile)
            [ $# -ge 2 ] || err "--profile requires an argument"
            PROFILE="$2"
            shift 2
            ;;
        --takeover)
            TAKEOVER=1
            shift
            ;;
        --uninstall)
            UNINSTALL=1
            shift
            ;;
        --purge)
            PURGE=1
            shift
            ;;
        --self-update)
            SELF_UPDATE=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            err "Unknown option: $1"
            ;;
    esac
done

[ "$(id -u)" -eq 0 ] || err "Please run as root (or via sudo)"

if [ -z "$DATA_DIR" ]; then
    if is_openwrt; then
        DATA_DIR="/etc/crabdns/data"
    else
        DATA_DIR="/var/lib/crabdns"
    fi
fi

default_takeover_dns_listen() {
    if [ -f /proc/net/if_inet6 ] && [ "$(cat /proc/sys/net/ipv6/bindv6only 2>/dev/null || printf '0')" = "0" ]; then
        printf '[::]:53\n'
    else
        printf '0.0.0.0:53\n'
    fi
}

if [ "$TAKEOVER" -eq 1 ]; then
    if is_openwrt; then
        [ "$OPENWRT_DNSMASQ" = "none" ] && OPENWRT_DNSMASQ="takeover"
    else
        [ "$SYSTEMD_RESOLVED" = "none" ] && SYSTEMD_RESOLVED="takeover"
    fi
    [ -z "$DNS_LISTEN" ] && DNS_LISTEN="$(default_takeover_dns_listen)"
fi

if [ -z "$DNS_LISTEN" ]; then
    if [ "$OPENWRT_DNSMASQ" = "takeover" ] || [ "$SYSTEMD_RESOLVED" = "takeover" ]; then
        DNS_LISTEN="$(default_takeover_dns_listen)"
    else
        DNS_LISTEN="0.0.0.0:5354"
    fi
fi

restore_systemd_resolved() {
    if [ -f /etc/systemd/resolved.conf.d/99-crabdns.conf ]; then
        rm -f /etc/systemd/resolved.conf.d/99-crabdns.conf
        if [ -f "${CONFIG_DIR}/resolv.conf.bak" ]; then
            cp -a "${CONFIG_DIR}/resolv.conf.bak" /etc/resolv.conf || true
        fi
        if command -v systemctl >/dev/null 2>&1; then
            systemctl restart systemd-resolved >/dev/null 2>&1 || true
        fi
        log "Restored systemd-resolved configuration."
    fi
}

uninstall_crabdns() {
    if is_openwrt; then
        if [ -x /etc/init.d/crabdns ]; then
            /etc/init.d/crabdns stop >/dev/null 2>&1 || true
            /etc/init.d/crabdns disable >/dev/null 2>&1 || true
            rm -f /etc/init.d/crabdns
        fi
        restore_openwrt_dnsmasq
    elif command -v systemctl >/dev/null 2>&1; then
        systemctl stop crabdns >/dev/null 2>&1 || true
        systemctl disable crabdns >/dev/null 2>&1 || true
        rm -f /etc/systemd/system/crabdns.service
        systemctl daemon-reload >/dev/null 2>&1 || true
        restore_systemd_resolved
    fi

    rm -f "$INSTALL_BIN"
    if [ "$PURGE" -eq 1 ]; then
        rm -rf "$CONFIG_DIR" "$DATA_DIR"
        log "Uninstalled CrabDNS and purged config/data."
    else
        log "Uninstalled CrabDNS binary and service (preserved $CONFIG_DIR and $DATA_DIR)."
    fi
}

self_update_script() {
    case "$0" in
        sh|ash|bash|dash|-*|"")
            err "--self-update requires running install.sh from a local file (e.g. ./install.sh --self-update)"
            ;;
    esac
    [ -f "$0" ] || err "Cannot locate local script file ($0) for --self-update"
    target_script="$0"
    if command -v readlink >/dev/null 2>&1; then
        resolved="$(readlink -f "$0" 2>/dev/null || true)"
        [ -n "$resolved" ] && [ -f "$resolved" ] && target_script="$resolved"
    fi

    ref="$VERSION"
    if [ "$ref" = "latest" ]; then
        ref="main"
    else
        case "$ref" in
            v*) ;;
            *) ref="v${ref}" ;;
        esac
    fi
    script_url="${MIRROR}https://raw.githubusercontent.com/${REPO}/${ref}/scripts/install.sh"
    tmp_dir="$(mktemp -d)"
    tmp_script="${tmp_dir}/install.sh"
    trap 'rm -rf "$tmp_dir"' EXIT INT TERM

    log "Downloading install.sh from ${script_url}..."
    http_get "$script_url" "$tmp_script"
    [ -s "$tmp_script" ] || err "Downloaded install.sh is empty"
    first_line="$(head -n 1 "$tmp_script" || true)"
    case "$first_line" in
        '#!'*) ;;
        *) err "Downloaded file does not look like a shell script" ;;
    esac
    sh -n "$tmp_script" || err "Downloaded install.sh failed syntax check"

    if command -v cmp >/dev/null 2>&1 && cmp -s "$tmp_script" "$target_script"; then
        log "install.sh is already up to date ($target_script)."
        return 0
    fi

    chmod 0755 "$tmp_script"
    mv "$tmp_script" "$target_script"
    log "Updated install.sh at $target_script"
}

if [ "$SELF_UPDATE" -eq 1 ]; then
    self_update_script
    exit 0
fi

if [ "$UNINSTALL" -eq 1 ]; then
    uninstall_crabdns
    exit 0
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

if [ -n "$LOCAL_BIN" ]; then
    [ -f "$LOCAL_BIN" ] || err "Local binary not found: $LOCAL_BIN"
    SRC_BIN="$LOCAL_BIN"
    log "Using local binary: $SRC_BIN"
else
    require_cmd tar
    require_cmd sha256sum
    PLATFORM="$(detect_platform)"

    if [ "$VERSION" = "latest" ]; then
        log "Resolving latest release from $REPO..."
        VERSION="$(resolve_latest_tag "${TMP_DIR}/release.json")"
    fi
    case "$VERSION" in
        v*) ;;
        *) VERSION="v${VERSION}" ;;
    esac

    ARCHIVE="crabdns-${VERSION}-${PLATFORM}.tar.gz"
    BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
    ARCHIVE_URL="${MIRROR}${BASE_URL}/${ARCHIVE}"
    SHA_URL="${MIRROR}${BASE_URL}/${ARCHIVE}.sha256"

    log "Downloading ${ARCHIVE}..."
    http_get "$ARCHIVE_URL" "${TMP_DIR}/${ARCHIVE}"
    http_get "$SHA_URL" "${TMP_DIR}/${ARCHIVE}.sha256"

    (
        cd "$TMP_DIR"
        sha256sum -c "${ARCHIVE}.sha256"
    )

    tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR"
    SRC_BIN="${TMP_DIR}/crabdns"
    [ -f "$SRC_BIN" ] || err "Extracted archive does not contain crabdns binary"
fi

# Stop existing service before replacing binary
if is_openwrt && [ -x /etc/init.d/crabdns ]; then
    /etc/init.d/crabdns stop >/dev/null 2>&1 || true
elif command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet crabdns 2>/dev/null; then
    systemctl stop crabdns || true
fi

mkdir -p "$(dirname "$INSTALL_BIN")" "$CONFIG_DIR" "$DATA_DIR"
cp "$SRC_BIN" "${INSTALL_BIN}.new"
chmod 0755 "${INSTALL_BIN}.new"
mv "${INSTALL_BIN}.new" "$INSTALL_BIN"
log "Installed binary to $INSTALL_BIN"

if [ ! -f "$CONFIG_FILE" ]; then
    cat >"$CONFIG_FILE" <<EOF
listen_dns = "${DNS_LISTEN}"
listen_web = "${WEB_LISTEN}"
data_dir = "${DATA_DIR}"
EOF
    case "$PROFILE" in
        home)
            cat >>"$CONFIG_FILE" <<'EOF'
hosts_enabled = true
dhcp_leases_enabled = true
dhcp_leases_forward_enabled = true
dhcp_leases_domain = "lan"
mdns_enabled = true
private_ptr_enabled = true
dns_rebinding_protection = true
EOF
            ;;
        smb)
            cat >>"$CONFIG_FILE" <<'EOF'
hosts_enabled = true
dhcp_leases_enabled = true
dhcp_leases_forward_enabled = true
dhcp_leases_domain = "corp.lan"
private_ptr_enabled = true
dns_rebinding_protection = true
block_any_queries = true
rrl_enabled = true
EOF
            ;;
        default) ;;
        *)
            err "Invalid --profile: $PROFILE (expected: default, home, smb)"
            ;;
    esac
    log "Created config at $CONFIG_FILE (profile: $PROFILE)"
else
    log "Preserving existing config at $CONFIG_FILE"
    if [ "$DNS_LISTEN_EXPLICIT" -eq 1 ] || [ "$TAKEOVER" -eq 1 ] || [ "$OPENWRT_DNSMASQ" = "takeover" ] || [ "$OPENWRT_DNSMASQ" = "upstream" ] || [ "$SYSTEMD_RESOLVED" = "takeover" ]; then
        if grep -qE '^[[:space:]]*listen_dns[[:space:]]*=' "$CONFIG_FILE"; then
            sed -i "s|^[[:space:]]*listen_dns[[:space:]]*=.*|listen_dns = \"${DNS_LISTEN}\"|" "$CONFIG_FILE"
        else
            printf 'listen_dns = "%s"\n%s\n' "$DNS_LISTEN" "$(cat "$CONFIG_FILE")" >"${CONFIG_FILE}.tmp"
            mv "${CONFIG_FILE}.tmp" "$CONFIG_FILE"
        fi
        log "Updated listen_dns = \"${DNS_LISTEN}\" in $CONFIG_FILE"
    fi
fi

configure_systemd_resolved() {
    mode="$1"
    case "$mode" in
        none)
            return 0
            ;;
        takeover)
            if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet systemd-resolved 2>/dev/null; then
                mkdir -p /etc/systemd/resolved.conf.d
                cat >/etc/systemd/resolved.conf.d/99-crabdns.conf <<'EOF'
[Resolve]
DNSStubListener=no
DNS=127.0.0.1
EOF
                if [ -e /etc/resolv.conf ] && [ ! -f "${CONFIG_DIR}/resolv.conf.bak" ]; then
                    cp -a /etc/resolv.conf "${CONFIG_DIR}/resolv.conf.bak" || true
                fi
                rm -f /etc/resolv.conf
                printf 'nameserver 127.0.0.1\n' >/etc/resolv.conf
                systemctl restart systemd-resolved
                log "Disabled systemd-resolved stub listener and pointed /etc/resolv.conf to 127.0.0.1"
            else
                log "systemd-resolved is not active; skipping stub listener takeover."
            fi
            ;;
        *)
            err "Invalid --systemd-resolved mode: $mode (expected: none, takeover)"
            ;;
    esac
}

check_port_53_conflict() {
    rollback_fn="${1:-}"
    case "$DNS_LISTEN" in
        *:53) ;;
        *) return 0 ;;
    esac
    conflict=""
    if command -v ss >/dev/null 2>&1; then
        conflict="$(ss -tulnp 2>/dev/null | grep -E '[:.]53[[:space:]]' | grep -v 'crabdns' || true)"
    elif command -v netstat >/dev/null 2>&1; then
        conflict="$(netstat -tulnp 2>/dev/null | grep -E '[:.]53[[:space:]]' | grep -v 'crabdns' || true)"
    fi
    if [ -n "$conflict" ]; then
        log "WARNING: Port 53 appears to be in use:"
        printf '%s\n' "$conflict" >&2
        if [ -n "$rollback_fn" ]; then
            "$rollback_fn"
        fi
        err "Port 53 conflict detected. Re-run with --takeover (or --systemd-resolved takeover / --openwrt-dnsmasq takeover) or choose --dns-listen 0.0.0.0:5354."
    fi
}

backup_openwrt_dnsmasq() {
    bak="${CONFIG_DIR}/openwrt_dnsmasq.bak"
    [ -f "$bak" ] && return 0
    mkdir -p "$CONFIG_DIR"
    orig_port="$(uci -q get dhcp.@dnsmasq[0].port 2>/dev/null || true)"
    orig_noresolv="$(uci -q get dhcp.@dnsmasq[0].noresolv 2>/dev/null || true)"
    orig_server="$(uci -q get dhcp.@dnsmasq[0].server 2>/dev/null || true)"
    orig_dhcp_opt="$(uci -q get dhcp.lan.dhcp_option 2>/dev/null || true)"
    {
        printf 'port=%s\n' "$orig_port"
        printf 'noresolv=%s\n' "$orig_noresolv"
        printf 'server=%s\n' "$orig_server"
        printf 'dhcp_option=%s\n' "$orig_dhcp_opt"
    } >"$bak"
}

restore_openwrt_dnsmasq() {
    command -v uci >/dev/null 2>&1 || return 0
    bak="${CONFIG_DIR}/openwrt_dnsmasq.bak"
    changed=0
    if [ -f "$bak" ]; then
        orig_port="$(sed -n 's/^port=//p' "$bak" | head -n 1)"
        orig_noresolv="$(sed -n 's/^noresolv=//p' "$bak" | head -n 1)"
        orig_server="$(sed -n 's/^server=//p' "$bak" | head -n 1)"
        orig_dhcp_opt="$(sed -n 's/^dhcp_option=//p' "$bak" | head -n 1)"

        if [ -n "$orig_port" ]; then
            uci set "dhcp.@dnsmasq[0].port=${orig_port}"
        else
            uci delete dhcp.@dnsmasq[0].port >/dev/null 2>&1 || true
        fi
        if [ -n "$orig_noresolv" ]; then
            uci set "dhcp.@dnsmasq[0].noresolv=${orig_noresolv}"
        else
            uci delete dhcp.@dnsmasq[0].noresolv >/dev/null 2>&1 || true
        fi
        uci delete dhcp.@dnsmasq[0].server >/dev/null 2>&1 || true
        for srv in $orig_server; do
            uci add_list "dhcp.@dnsmasq[0].server=${srv}"
        done
        uci delete dhcp.lan.dhcp_option >/dev/null 2>&1 || true
        for opt in $orig_dhcp_opt; do
            uci add_list "dhcp.lan.dhcp_option=${opt}"
        done
        rm -f "$bak"
        changed=1
    else
        cur_port="$(uci -q get dhcp.@dnsmasq[0].port 2>/dev/null || true)"
        if [ "$cur_port" = "0" ]; then
            uci delete dhcp.@dnsmasq[0].port >/dev/null 2>&1 || true
            changed=1
        fi
        cur_server="$(uci -q get dhcp.@dnsmasq[0].server 2>/dev/null || true)"
        case "$cur_server" in
            127.0.0.1#*)
                uci delete dhcp.@dnsmasq[0].server >/dev/null 2>&1 || true
                uci delete dhcp.@dnsmasq[0].noresolv >/dev/null 2>&1 || true
                changed=1
                ;;
        esac
    fi
    if [ "$changed" -eq 1 ]; then
        uci commit dhcp
        /etc/init.d/dnsmasq restart >/dev/null 2>&1 || true
        log "Restored OpenWrt dnsmasq configuration."
    fi
}

warn_openwrt_firewall_53_redirect() {
    fw_hits="$(uci show firewall 2>/dev/null | grep -E "dest_port='?53'?" || true)"
    nat_hits=""
    if command -v nft >/dev/null 2>&1; then
        nat_hits="$(nft list ruleset 2>/dev/null | grep -E 'dport 53 .*(redirect|dnat)' || true)"
    elif command -v iptables >/dev/null 2>&1; then
        nat_hits="$(iptables -t nat -S 2>/dev/null | grep -E 'dport 53 .*(REDIRECT|DNAT)' || true)"
    fi
    if [ -n "$fw_hits" ] || [ -n "$nat_hits" ]; then
        log "WARNING: Detected port 53 firewall redirect/DNAT rules; verify they do not conflict with CrabDNS:"
        [ -n "$fw_hits" ] && printf '%s\n' "$fw_hits" >&2
        [ -n "$nat_hits" ] && printf '%s\n' "$nat_hits" >&2
    fi
}

verify_crabdns_ready() {
    dns_port="${DNS_LISTEN##*:}"
    i=0
    while [ "$i" -lt 6 ]; do
        proc_ok=0
        if command -v pidof >/dev/null 2>&1 && pidof crabdns >/dev/null 2>&1; then
            proc_ok=1
        elif command -v pgrep >/dev/null 2>&1 && pgrep -x crabdns >/dev/null 2>&1; then
            proc_ok=1
        fi
        if [ "$proc_ok" -eq 1 ]; then
            if command -v ss >/dev/null 2>&1; then
                if ss -tulnp 2>/dev/null | grep -E "[:.]${dns_port}[[:space:]]" | grep -q 'crabdns'; then
                    return 0
                fi
            elif command -v netstat >/dev/null 2>&1; then
                if netstat -tulnp 2>/dev/null | grep -E "[:.]${dns_port}[[:space:]]" | grep -q 'crabdns'; then
                    return 0
                fi
            else
                return 0
            fi
        fi
        i=$((i + 1))
        sleep 1
    done
    return 1
}

configure_openwrt_dnsmasq() {
    mode="$1"
    [ "$mode" = "none" ] && return 0
    require_cmd uci
    backup_openwrt_dnsmasq

    case "$mode" in
        upstream)
            dns_port="${DNS_LISTEN##*:}"
            uci delete dhcp.@dnsmasq[0].port >/dev/null 2>&1 || true
            uci set dhcp.@dnsmasq[0].noresolv='1'
            uci delete dhcp.@dnsmasq[0].server >/dev/null 2>&1 || true
            uci add_list "dhcp.@dnsmasq[0].server=127.0.0.1#${dns_port}"
            uci commit dhcp
            /etc/init.d/dnsmasq restart
            log "Configured dnsmasq to forward DNS queries to 127.0.0.1#${dns_port}"
            ;;
        takeover)
            uci delete dhcp.@dnsmasq[0].noresolv >/dev/null 2>&1 || true
            uci delete dhcp.@dnsmasq[0].server >/dev/null 2>&1 || true
            uci set dhcp.@dnsmasq[0].port='0'
            lan_ip="$(uci -q get network.lan.ipaddr 2>/dev/null | awk '{print $1}' | cut -d/ -f1 || true)"
            existing_opts="$(uci -q get dhcp.lan.dhcp_option 2>/dev/null || true)"
            if [ -n "$lan_ip" ] && ! printf '%s\n' "$existing_opts" | grep -qE '(^|[[:space:]])6,'; then
                uci add_list "dhcp.lan.dhcp_option=6,${lan_ip}"
                log "Added DHCP Option 6 (${lan_ip}) on lan interface for takeover mode"
            fi
            uci commit dhcp
            /etc/init.d/dnsmasq restart
            log "Disabled dnsmasq DNS (port=0); CrabDNS will handle port 53 directly"
            ;;
        *)
            err "Invalid --openwrt-dnsmasq mode: $mode (expected: none, upstream, takeover)"
            ;;
    esac
}

if is_openwrt; then
    cat >/etc/init.d/crabdns <<EOF
#!/bin/sh /etc/rc.common

START=25
STOP=10
USE_PROCD=1

PROG="${INSTALL_BIN}"
CONF="${CONFIG_FILE}"

start_service() {
    procd_open_instance
    procd_set_param command "\$PROG" --config "\$CONF"
    procd_set_param respawn
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_set_param limits nofile="65536 65536"
    procd_close_instance
}
EOF
    chmod 0755 /etc/init.d/crabdns
    configure_openwrt_dnsmasq "$OPENWRT_DNSMASQ"
    if [ "$OPENWRT_DNSMASQ" = "takeover" ]; then
        check_port_53_conflict restore_openwrt_dnsmasq
        warn_openwrt_firewall_53_redirect
    else
        check_port_53_conflict
        [ "$OPENWRT_DNSMASQ" = "upstream" ] && warn_openwrt_firewall_53_redirect
    fi
    /etc/init.d/crabdns enable
    /etc/init.d/crabdns restart
    if ! verify_crabdns_ready; then
        log "ERROR: CrabDNS failed to become ready on ${DNS_LISTEN}; rolling back..."
        /etc/init.d/crabdns stop >/dev/null 2>&1 || true
        if [ "$OPENWRT_DNSMASQ" != "none" ]; then
            restore_openwrt_dnsmasq
        fi
        err "CrabDNS startup verification failed. Check logread / syslog for details."
    fi
    log "OpenWrt procd service enabled and started."
    if [ "$OPENWRT_DNSMASQ" = "none" ]; then
        log "Note: dnsmasq was not modified. Configure dnsmasq forwarding or re-run with --openwrt-dnsmasq upstream|takeover."
    fi
elif command -v systemctl >/dev/null 2>&1; then
    configure_systemd_resolved "$SYSTEMD_RESOLVED"
    if [ "$SYSTEMD_RESOLVED" = "takeover" ]; then
        check_port_53_conflict restore_systemd_resolved
    else
        check_port_53_conflict
    fi
    cat >/etc/systemd/system/crabdns.service <<EOF
[Unit]
Description=CrabDNS Ad-blocking DNS Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${INSTALL_BIN} --config ${CONFIG_FILE}
Restart=on-failure
RestartSec=3
LimitNOFILE=65536
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable crabdns
    systemctl restart crabdns
    log "systemd service enabled and started."
else
    log "No procd or systemd detected. Start manually with: $INSTALL_BIN --config $CONFIG_FILE"
fi

log "Deployment complete. Web UI listening on http://${WEB_LISTEN} (DNS: ${DNS_LISTEN})."
