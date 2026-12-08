#!/bin/bash
set -euo pipefail

CPUS="$(nproc 2>/dev/null || echo 1)"
# On 2C/2T hosts (such as Celeron N3340), skip cross-core RPS/XPS spraying to avoid
# contending with KVM vCPU threads sharing the same two cores.
if [ "${CPUS}" -le 2 ]; then
    echo "[nic-rps] Skipping RPS/XPS tuning on ${CPUS}-thread host"
    exit 0
fi

# Pure shell hex mask calculation (clamped to 31 bits for standard x86_64 small appliances)
BITS=$(( CPUS > 31 ? 31 : CPUS ))
CPU_MASK="$(printf '%x' $(( (1 << BITS) - 1 )))"

if [ -w /proc/sys/net/core/rps_sock_flow_entries ]; then
    echo 32768 > /proc/sys/net/core/rps_sock_flow_entries || true
fi

for netpath in /sys/class/net/*; do
    [ -e "${netpath}/device" ] || continue
    iface="$(basename "${netpath}")"
    [ "${iface}" = "lo" ] && continue

    rx_count=0
    for q in "${netpath}"/queues/rx-*; do
        [ -d "${q}" ] && rx_count=$((rx_count + 1))
    done
    [ "${rx_count}" -eq 0 ] && rx_count=1
    flow_cnt=$(( 32768 / rx_count ))

    for q in "${netpath}"/queues/rx-*; do
        [ -d "${q}" ] || continue
        [ -w "${q}/rps_cpus" ] && echo "${CPU_MASK}" > "${q}/rps_cpus" 2>/dev/null || true
        [ -w "${q}/rps_flow_cnt" ] && echo "${flow_cnt}" > "${q}/rps_flow_cnt" 2>/dev/null || true
    done

    for q in "${netpath}"/queues/tx-*; do
        [ -d "${q}" ] || continue
        [ -w "${q}/xps_cpus" ] && echo "${CPU_MASK}" > "${q}/xps_cpus" 2>/dev/null || true
    done

    echo "[nic-rps] Enabled RPS/XPS on ${iface} (cpus=${CPUS}, mask=${CPU_MASK}, rx_queues=${rx_count}, flow_cnt=${flow_cnt})"
done
