#!/bin/bash
# Idempotent first-boot auto-expander for the GPT `LABEL=persistence` ext4 partition.
# Supports USB (/dev/sdX3), SATA/SCSI, NVMe (/dev/nvme0n1p3), eMMC (/dev/mmcblk0p3), and VirtIO (/dev/vda3).
# Runs after initramfs has unmounted persistence and before vm-ram-preload.service mounts it.
set -euo pipefail

log() {
    echo "[appliance-grow-persistence] $*"
}

DEV="$(blkid -L persistence 2>/dev/null || true)"
if [ -z "${DEV}" ] && [ -e /dev/disk/by-label/persistence ]; then
    DEV="$(readlink -f /dev/disk/by-label/persistence 2>/dev/null || true)"
fi
if [ -z "${DEV}" ] || [ ! -b "${DEV}" ]; then
    log "No LABEL=persistence partition found; skipping."
    exit 0
fi

# Never resize if currently mounted
if findmnt -n "${DEV}" >/dev/null 2>&1; then
    log "${DEV} is currently mounted; skipping offline auto-grow."
    exit 0
fi

PART_BASE="$(basename "${DEV}")"
PART_SYS="/sys/class/block/${PART_BASE}"
if [ ! -f "${PART_SYS}/partition" ]; then
    log "${DEV} is not a partitioned block device; skipping."
    exit 0
fi

PARTNUM="$(cat "${PART_SYS}/partition")"
PKNAME="$(lsblk -no PKNAME "${DEV}" 2>/dev/null | head -n1 | tr -d '[:space:]')"
if [ -z "${PKNAME}" ]; then
    log "Cannot resolve parent disk for ${DEV}; skipping."
    exit 0
fi
DISK="/dev/${PKNAME}"
DISK_SYS="/sys/class/block/${PKNAME}"

# Only expand on GPT disks (unified disk image layout)
PTTYPE="$(blkid -o value -s PTTYPE "${DISK}" 2>/dev/null || true)"
if [ "${PTTYPE}" != "gpt" ]; then
    log "${DISK} partition table is '${PTTYPE:-unknown}' (not GPT); skipping."
    exit 0
fi

DISK_SECTORS="$(cat "${DISK_SYS}/size" 2>/dev/null || echo 0)"
PART_START="$(cat "${PART_SYS}/start" 2>/dev/null || echo 0)"
PART_SIZE="$(cat "${PART_SYS}/size" 2>/dev/null || echo 0)"
PART_END=$((PART_START + PART_SIZE))

# Verify this partition is strictly the last partition on DISK
for peer in "${DISK_SYS}"/*/partition; do
    [ -f "${peer}" ] || continue
    pdir="$(dirname "${peer}")"
    pstart="$(cat "${pdir}/start" 2>/dev/null || echo 0)"
    if [ "${pstart}" -gt "${PART_START}" ]; then
        log "${DEV} is not the last partition on ${DISK}; refusing to expand."
        exit 0
    fi
done

# Require at least 64 MiB (131072 512-byte sectors) of unallocated trailing space
TRAILING_SECTORS=$((DISK_SECTORS - PART_END))
if [ "${TRAILING_SECTORS}" -le 131072 ]; then
    log "${DEV} already occupies available space on ${DISK} (trailing=${TRAILING_SECTORS} sectors); nothing to do."
    exit 0
fi

log "Expanding ${DEV} (part ${PARTNUM} on ${DISK}, trailing $((TRAILING_SECTORS / 2048)) MiB)..."

if ! command -v sfdisk >/dev/null 2>&1; then
  echo "appliance-grow-persistence: sfdisk not found; skipping partition growth" >&2
  exit 0
fi

# 1. Relocate backup GPT header to real end of disk (handles small image flashed to larger USB/SSD/eMMC)
sfdisk --relocate gpt-bak-std "${DISK}" >/dev/null 2>&1 || true

# 2. Expand last partition to fill remaining usable GPT space
echo ', +' | sfdisk --no-reread -N "${PARTNUM}" --force "${DISK}" >/dev/null

# 3. Refresh kernel partition table view
if command -v partx >/dev/null 2>&1; then
    partx -u "${DISK}" >/dev/null 2>&1 || true
fi
if command -v udevadm >/dev/null 2>&1; then
    udevadm settle --timeout=10 >/dev/null 2>&1 || true
fi

# 4. Run non-interactive ext4 check before resize2fs (exit 0=clean, 1=fixed)
set +e
e2fsck -f -p "${DEV}"
FSCK_RC=$?
set -e
if [ "${FSCK_RC}" -gt 1 ]; then
    log "ERROR: e2fsck returned ${FSCK_RC} on ${DEV}; aborting resize2fs." >&2
    exit 1
fi

# 5. Expand ext4 filesystem to fill expanded partition
resize2fs "${DEV}"
NEW_MB=$(( $(blockdev --getsize64 "${DEV}" 2>/dev/null || echo 0) / 1048576 ))
log "Successfully expanded ${DEV} to ${NEW_MB} MiB."
