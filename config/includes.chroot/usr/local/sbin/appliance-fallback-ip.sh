#!/bin/bash
# Hardware-agnostic, event-driven single-port blank-USB recovery IP daemon (zero L2 bridging).
# Runs ONLY while /etc/appliance/network.json does NOT exist:
#   - Every physical wired NIC independently runs DHCPv4 + mDNS + LLMNR via 99-appliance-default-dhcp.network
#     (strict L2 isolation: never bridges WAN modem and LAN switch together before configuration).
#   - Uses kernel netlink (`ip monitor link address`, 0% idle CPU) to react instantly to cable plug/unplug:
#       1. Prefer the first UP wired NIC that has NO non-fallback IPv4 address (direct PC link).
#       2. Otherwise attach 10.254.1.2/24 as a secondary IP to the first UP wired NIC.
#       3. If all wired NICs are currently unplugged (NO-CARRIER), wait quietly until one comes UP.
#   - Exits cleanly the instant /etc/appliance/network.json appears.
set -euo pipefail

FALLBACK_CIDR="10.254.1.2/24"
FALLBACK_IP="10.254.1.2"
ONCE_MODE="${1:-}"

# Clean up any legacy transient bootstrap bridge units if present
rm -f /run/systemd/network/9*-appliance-bootstrap-* 2>/dev/null || true

list_wired_nics() {
    local np cand
    for np in /sys/class/net/*; do
        [ -e "${np}/device" ] || continue
        cand="$(basename "${np}")"
        [ "${cand}" = "lo" ] && continue
        [ -d "${np}/wireless" ] && continue
        printf '%s\n' "${cand}"
    done
}

nic_has_carrier() {
    local dev="$1"
    [ "$(cat "/sys/class/net/${dev}/carrier" 2>/dev/null || echo 0)" = "1" ]
}

nic_has_non_fallback_ipv4() {
    local dev="$1"
    ip -4 -o addr show dev "${dev}" scope global 2>/dev/null \
        | awk '{print $4}' \
        | grep -qvE '^(10\.254\.1\.2|10\.254\.0\.2)/'
}

nic_has_fallback_ip() {
    local dev="$1"
    ip -4 -o addr show dev "${dev}" 2>/dev/null | grep -q " ${FALLBACK_IP}/"
}

cleanup_all_fallback_ips() {
    local dev
    while IFS= read -r dev; do
        [ -n "${dev}" ] || continue
        if nic_has_fallback_ip "${dev}"; then
            ip addr del "${FALLBACK_CIDR}" dev "${dev}" 2>/dev/null || true
        fi
    done < <(list_wired_nics)
}

reconcile_fallback_ip() {
    if [ -f /etc/appliance/network.json ]; then
        cleanup_all_fallback_ips
        return 1
    fi

    local target="" first_up="" dev
    while IFS= read -r dev; do
        [ -n "${dev}" ] || continue
        if nic_has_carrier "${dev}"; then
            [ -z "${first_up}" ] && first_up="${dev}"
            if ! nic_has_non_fallback_ipv4 "${dev}"; then
                target="${dev}"
                break
            fi
        fi
    done < <(list_wired_nics)

    if [ -z "${target}" ]; then
        target="${first_up}"
    fi

    # Remove 10.254.1.2/24 from any NIC other than target
    local changed=0
    while IFS= read -r dev; do
        [ -n "${dev}" ] || continue
        if [ "${dev}" != "${target}" ] && nic_has_fallback_ip "${dev}"; then
            ip addr del "${FALLBACK_CIDR}" dev "${dev}" 2>/dev/null || true
            changed=1
        fi
    done < <(list_wired_nics)

    if [ -n "${target}" ]; then
        if ! nic_has_fallback_ip "${target}"; then
            ip link set "${target}" up 2>/dev/null || true
            ip addr replace "${FALLBACK_CIDR}" dev "${target}" 2>/dev/null || true
            changed=1
            echo "[appliance-fallback-ip] Attached recovery IP ${FALLBACK_CIDR} to UP NIC ${target}"
        fi
    elif [ "${changed}" = "1" ]; then
        echo "[appliance-fallback-ip] All wired NICs down; waiting for link carrier event..."
    fi
    return 0
}

# Initial pass at startup
if ! reconcile_fallback_ip; then
    exit 0
fi

if [ "${ONCE_MODE}" = "--once" ]; then
    exit 0
fi

# Event-driven kernel netlink loop (zero polling overhead; exits once network.json is saved)
ip monitor link address 2>/dev/null | while IFS= read -r _line; do
    if [ -f /etc/appliance/network.json ]; then
        cleanup_all_fallback_ips
        break
    fi
    reconcile_fallback_ip || break
done
