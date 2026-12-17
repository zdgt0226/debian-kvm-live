#!/bin/bash
# Event-driven DHCP self-healing watcher for managed DHCP bridges (e.g. br-lan).
# Zero idle CPU: blocks on `ip -o monitor link` netlink events only (no polling).
#
# Problem solved (RouterOS CHR / upstream switch re-plug): when a physical member
# port of br-lan loses carrier and regains it (or a VM TAP such as vnet* is newly
# attached and UP), the bridge itself never loses carrier as long as any other
# member stays LOWER_UP. systemd-networkd therefore keeps the stale DHCP lease
# (T1 up to 4h) and never sends a fresh Discover, while directly attached PCs get
# an IP immediately.
#
# Scenario A (physical member carrier change):
#   - settle ~1.5s, then per-bridge debounce cooldown (>=8s)
#   - bridge has NO global non-link-local IPv4  -> networkctl reconfigure
#   - bridge holds a lease/gateway: probe the old DHCP server / gateway through
#     the bridge; reconfigure ONLY when it is unreachable (zero-disruption
#     guarantee: a still-reachable lease is never dropped)
# Scenario B (VM TAP vnet*/tap* newly UP on a DHCP bridge):
#   - bridge has NO global non-link-local IPv4  -> networkctl reconfigure
#     (breaks systemd-networkd's up-to-64s exponential backoff so the host gets
#     an IP seconds after RouterOS CHR becomes ready)
#
# /etc/appliance/network.json is re-read on every event, so a blank-USB first
# network save takes effect without restarting this service.
#
# Usage: appliance-bridge-dhcp-watch.sh [--once | --check-bridge <br>]
set -euo pipefail

# Test-environment overrides (unit tests point these at fake sysfs/leases dirs)
NET_JSON="${APPLIANCE_BRIDGE_DHCP_NET_JSON:-/etc/appliance/network.json}"
SYS_CLASS_NET="${APPLIANCE_BRIDGE_DHCP_SYS_NET:-/sys/class/net}"
LEASE_DIR="${APPLIANCE_BRIDGE_DHCP_LEASE_DIR:-/run/systemd/netif/leases}"
STATE_DIR="${APPLIANCE_BRIDGE_DHCP_STATE_DIR:-/run/appliance-bridge-dhcp-watch}"
STABILIZE_SEC="${APPLIANCE_BRIDGE_DHCP_STABILIZE_SEC:-1.5}"
COOLDOWN_SEC="${APPLIANCE_BRIDGE_DHCP_COOLDOWN_SEC:-8}"

log() { printf '[bridge-dhcp-watch] %s\n' "$*" >&2; }

list_all_bridges() {
    [ -f "$NET_JSON" ] || return 0
    python3 -B - "$NET_JSON" <<'PY' 2>/dev/null || true
import json
import sys

try:
    with open(sys.argv[1], encoding="utf-8") as f:
        data = json.load(f)
except Exception:
    sys.exit(0)
if isinstance(data, dict):
    for b in data.get("bridges") or []:
        if isinstance(b, dict):
            name = str(b.get("name", "")).strip()
            if name:
                print(name)
PY
}

list_dhcp_bridges() {
    [ -f "$NET_JSON" ] || return 0
    python3 -B - "$NET_JSON" <<'PY' 2>/dev/null || true
import json
import sys

try:
    with open(sys.argv[1], encoding="utf-8") as f:
        data = json.load(f)
except Exception:
    sys.exit(0)
if isinstance(data, dict):
    for b in data.get("bridges") or []:
        if isinstance(b, dict):
            name = str(b.get("name", "")).strip()
            mode = str(b.get("mode", "")).strip()
            if name and mode == "dhcp":
                print(name)
PY
}

member_dhcp_bridges() {
    # Echo every DHCP-managed bridge that currently has `dev` as a member port
    local dev="$1" br
    while IFS= read -r br; do
        [ -n "$br" ] || continue
        if [ -e "$SYS_CLASS_NET/$br/brif/$dev" ]; then
            printf '%s\n' "$br"
        fi
    done < <(list_dhcp_bridges)
}

have_global_ipv4() {
    # Global (non-link-local) IPv4 present on the interface?
    local dev="$1"
    ip -4 -o addr show dev "$dev" scope global 2>/dev/null | grep -q .
}

dhcp_server_of() {
    # Old DHCP server / gateway for the bridge lease: lease file first
    # (SERVER_ADDRESS, then ROUTER), default route gateway as fallback.
    local dev="$1" ifx srv
    ifx="$(cat "$SYS_CLASS_NET/$dev/ifindex" 2>/dev/null || true)"
    [ -n "$ifx" ] || return 0
    if [ -f "$LEASE_DIR/$ifx" ]; then
        srv="$(sed -n 's/^SERVER_ADDRESS=//p' "$LEASE_DIR/$ifx" 2>/dev/null | tail -n1 || true)"
        if [ -z "$srv" ]; then
            srv="$(sed -n 's/^ROUTER=//p' "$LEASE_DIR/$ifx" 2>/dev/null | tail -n1 || true)"
        fi
        if [ -n "$srv" ]; then
            printf '%s\n' "$srv"
            return 0
        fi
    fi
    ip -4 route show default dev "$dev" 2>/dev/null \
        | awk '$1 == "default" { for (i = 1; i <= NF; i++) if ($i == "via") { print $(i + 1); exit } }' || true
}

gw_reachable() {
    # Actively probe the old DHCP server / gateway THROUGH the bridge interface.
    # Always evict any cached STALE/REACHABLE ARP entry first so an unplugged
    # upstream router cannot masquerade as reachable from stale neighbor cache.
    local dev="$1" gw="$2"
    [ -n "$gw" ] || return 1
    ip neigh del "$gw" dev "$dev" 2>/dev/null || true
    if ping -c 2 -W 1 -I "$dev" "$gw" >/dev/null 2>&1; then
        return 0
    fi
    # Even if the gateway drops ICMP echo, fresh ARP resolution marks it REACHABLE/DELAY/STALE.
    if ip neigh show dev "$dev" to "$gw" 2>/dev/null | grep -qE 'REACHABLE|STALE|DELAY'; then
        return 0
    fi
    return 1
}

maybe_reconfigure() {
    # Per-bridge debounce: at most one reconfigure per COOLDOWN_SEC window.
    local br="$1" reason="$2" now last
    now="$(date +%s)"
    last=0
    if [ -f "$STATE_DIR/$br.last" ]; then
        last="$(cat "$STATE_DIR/$br.last" 2>/dev/null || true)"
    fi
    case "$last" in
        ''|*[!0-9]*) last=0 ;;
    esac
    if [ $((now - last)) -lt "$COOLDOWN_SEC" ]; then
        log "skip reconfigure of $br ($reason): per-bridge cooldown active"
        return 0
    fi
    mkdir -p "$STATE_DIR" 2>/dev/null || true
    printf '%s\n' "$now" > "$STATE_DIR/$br.last" 2>/dev/null || true
    log "reconfigure $br: $reason"
    networkctl reconfigure "$br" 2>/dev/null || networkctl renew "$br" 2>/dev/null || true
}

check_bridge() {
    # Scenario A core: called on a physical member carrier change (after the
    # settle delay) and by the startup reconciliation pass.
    local br="$1" gw
    [ -n "$br" ] || return 0
    if [ ! -d "$SYS_CLASS_NET/$br" ]; then
        log "bridge $br not present; skip"
        return 0
    fi
    if ! have_global_ipv4 "$br"; then
        maybe_reconfigure "$br" "no global IPv4 on DHCP bridge"
        return 0
    fi
    gw="$(dhcp_server_of "$br")"
    if [ -z "$gw" ]; then
        log "$br has IPv4 but no lease/gateway info; keeping current lease"
        return 0
    fi
    if gw_reachable "$br" "$gw"; then
        log "$br: DHCP server/gateway $gw reachable; keeping current lease"
        return 0
    fi
    maybe_reconfigure "$br" "old DHCP server/gateway $gw unreachable"
}

handle_carrier_event() {
    # Scenario A: physical member port regained carrier (cable re-plug / upstream swap)
    local port="$1" br
    sleep "$STABILIZE_SEC"
    while IFS= read -r br; do
        [ -n "$br" ] || continue
        check_bridge "$br"
    done < <(member_dhcp_bridges "$port")
}

handle_vnet_event() {
    # Scenario B: VM TAP newly attached and UP on a DHCP bridge
    local dev="$1" br
    while IFS= read -r br; do
        [ -n "$br" ] || continue
        [ -d "$SYS_CLASS_NET/$br" ] || continue
        if ! have_global_ipv4 "$br"; then
            maybe_reconfigure "$br" "member $dev attached/UP; no global IPv4 on DHCP bridge"
        fi
    done < <(member_dhcp_bridges "$dev")
}

handle_event() {
    # Parse one `ip -o monitor link` line: "12: vnet0: <BROADCAST,...,LOWER_UP> mtu ..."
    local line="$1" dev
    dev="${line#*: }"
    dev="${dev%%:*}"
    [ -n "$dev" ] || return 0
    if [ "$dev" = "lo" ]; then
        return 0
    fi
    [ -d "$SYS_CLASS_NET/$dev" ] || return 0

    case "$dev" in
        vnet*|tap*)
            case "$line" in
                *LOWER_UP*) handle_vnet_event "$dev" ;;
            esac
            return 0
            ;;
    esac

    # Scenario A candidate: physical member port carrier transitions
    if [ -e "$SYS_CLASS_NET/$dev/device" ]; then
        local cfile="$STATE_DIR/port-$dev.carrier" prev="unknown"
        [ -f "$cfile" ] && prev="$(cat "$cfile" 2>/dev/null || echo unknown)"
        case "$line" in
            *NO-CARRIER*)
                mkdir -p "$STATE_DIR" 2>/dev/null || true
                printf '0\n' > "$cfile" 2>/dev/null || true
                ;;
            *LOWER_UP*)
                mkdir -p "$STATE_DIR" 2>/dev/null || true
                printf '1\n' > "$cfile" 2>/dev/null || true
                if [ "$prev" != "1" ]; then
                    handle_carrier_event "$dev"
                fi
                ;;
        esac
    fi
}

run_monitor_loop() {
    local line
    while IFS= read -r line; do
        handle_event "$line"
    done < <(ip -o monitor link)
    # Reached only if `ip monitor` exited unexpectedly (signal/netlink error):
    # report failure so systemd's Restart=on-failure brings the watcher back.
    return 1
}

startup_pass() {
    # Cold-boot guarantee alongside the udev rule: TX checksum offload off on
    # every managed bridge, then one DHCP reconciliation pass.
    local br
    while IFS= read -r br; do
        [ -n "$br" ] || continue
        [ -d "$SYS_CLASS_NET/$br" ] || continue
        ethtool -K "$br" tx off >/dev/null 2>&1 || true
    done < <(list_all_bridges)
    while IFS= read -r br; do
        [ -n "$br" ] || continue
        check_bridge "$br"
    done < <(list_dhcp_bridges)
}

main() {
    local mode="${1:-daemon}"
    mkdir -p "$STATE_DIR" 2>/dev/null || true

    if [ "$mode" = "--check-bridge" ]; then
        check_bridge "${2:-}"
        exit 0
    fi

    startup_pass

    if [ "$mode" = "--once" ]; then
        exit 0
    fi
    if [ "$mode" != "daemon" ]; then
        log "unknown mode: $mode"
        exit 2
    fi

    log "watching netlink link events for DHCP bridges (zero polling)"
    run_monitor_loop
    exit 1
}

main "$@"