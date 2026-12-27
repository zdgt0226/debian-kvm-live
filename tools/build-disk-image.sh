#!/bin/bash
# Unified Single-Artifact GPT A/B Firmware Image Builder (v4.7+)
# Produces ONE compressed disk image (`debian-kvm-<ver>-amd64.img.gz` + `.sha256`) that works BOTH for:
#   1. Bare-metal flashing onto USB / SATA / NVMe / eMMC (UEFI + Legacy BIOS dual-boot via GRUB2)
#   2. Online A/B OTA upgrades via Web UI (stream-extracting `/slots/a/*` with < 8 MiB RAM)
#
# GPT Partition Layout:
#   P1:    1 MiB  EF02  BIOS Boot Partition (Legacy BIOS GRUB core.img)
#   P2: 2048 MiB  EF00  FAT32 (LABEL=APPLIANCE) — UEFI+BIOS GRUB2 + /slots/a + /slots/b + grubenv
#   P3:   64 MiB  8300  ext4  (LABEL=persistence) — auto-expanded to 100% disk on first boot
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIVE_DIR="${LIVE_DIR:-${REPO_ROOT}/binary/live}"
CHROOT_DIR="${CHROOT_DIR:-${REPO_ROOT}/chroot}"
OUT_DIR="${OUT_DIR:-${REPO_ROOT}}"
P2_SIZE_MIB="${P2_SIZE_MIB:-2048}"
P3_SIZE_MIB="${P3_SIZE_MIB:-64}"
# Audit B-10/B-11: single canonical source of the bootloader/layout contract
# (AGENTS.md: any GPT-layout / P2-convention / grubenv-field breaking change
# MUST bump this together with ota_mgr.CURRENT_LAYOUT_VERSION — the release
# gate tools/verify-release.sh cross-checks both values).
LAYOUT_VERSION="${LAYOUT_VERSION:-1}"
KARGS="${KARGS:-boot=live components toram rootdelay=5 intel_iommu=on amd_iommu=on iommu=pt live-config.nocomponents=hostname,openssh-server quiet}"

if [ "${EUID}" -ne 0 ]; then
    echo "[build-disk-image][ERROR] Must run as root (for losetup/mount/grub-bios-setup)." >&2
    exit 1
fi

for req in sgdisk mkfs.vfat mkfs.ext4 grub-mkimage grub-editenv losetup gzip sha256sum python3; do
    if ! command -v "${req}" >/dev/null 2>&1; then
        echo "[build-disk-image][ERROR] Missing required host tool: ${req}" >&2
        exit 1
    fi
done
GRUB_BIOS_SETUP="$(command -v grub-bios-setup 2>/dev/null || echo /usr/lib/grub/i386-pc/grub-bios-setup)"
if [ ! -x "${GRUB_BIOS_SETUP}" ]; then
    echo "[build-disk-image][ERROR] Missing grub-bios-setup (install grub-pc-bin)" >&2
    exit 1
fi

# P1-1: OTA firmware signing policy gate (checked BEFORE any image creation /
# loop mounting). Default is fail-closed: every shipped image must carry an
# Ed25519 manifest signature the runtime can verify against the embedded
# public key. ALLOW_UNSIGNED_BUILD=1 is an explicit local-testing escape hatch.
OTA_SIGNING_KEY="${OTA_SIGNING_KEY:-}"
ALLOW_UNSIGNED_BUILD="${ALLOW_UNSIGNED_BUILD:-0}"
OTA_SIGNED=0
if [ -n "${OTA_SIGNING_KEY}" ] && [ -f "${OTA_SIGNING_KEY}" ]; then
    OTA_SIGNED=1
    if ! command -v openssl >/dev/null 2>&1; then
        echo "[build-disk-image][ERROR] openssl is required to sign the firmware manifest." >&2
        exit 1
    fi
elif [ "${ALLOW_UNSIGNED_BUILD}" = "1" ]; then
    echo "[build-disk-image][WARN] ALLOW_UNSIGNED_BUILD=1: building UNSIGNED firmware. Fail-closed OTA appliances will reject it by default." >&2
else
    echo "[build-disk-image][ERROR] OTA signing key required. Run 'tools/ota-keygen.sh' or pass OTA_SIGNING_KEY=/path/to/key (temporary local testing only: ALLOW_UNSIGNED_BUILD=1)." >&2
    exit 1
fi

VMLINUZ="${LIVE_DIR}/vmlinuz"
INITRD="${LIVE_DIR}/initrd.img"
SQUASHFS="${LIVE_DIR}/filesystem.squashfs"
for f in "${VMLINUZ}" "${INITRD}" "${SQUASHFS}"; do
    if [ ! -f "${f}" ]; then
        echo "[build-disk-image][ERROR] Missing live-build artifact: ${f} (run 'lb build' first)" >&2
        exit 1
    fi
done

VER_FILE_C="${CHROOT_DIR}/etc/appliance/version"
VER_FILE_SRC="${REPO_ROOT}/config/includes.chroot/etc/appliance/version"
[ -f "${VER_FILE_C}" ] || VER_FILE_C="${VER_FILE_SRC}"
[ -f "${VER_FILE_SRC}" ] || VER_FILE_SRC="${VER_FILE_C}"
VERSION="$(tr -d '[:space:]' < "${VER_FILE_C}" 2>/dev/null || echo 'v4.7')"
# Audit E-04 (was P2-8): refuse to stamp a mismatched version into the firmware.
VER_SRC_VAL="$(tr -d '[:space:]' < "${VER_FILE_SRC}" 2>/dev/null || echo "")"
VER_CHROOT_VAL="$(tr -d '[:space:]' < "${VER_FILE_C}" 2>/dev/null || echo "")"
if [ -n "${VER_SRC_VAL}" ] && [ -n "${VER_CHROOT_VAL}" ] && [ "${VER_SRC_VAL}" != "${VER_CHROOT_VAL}" ]; then
    echo "[build-disk-image][ERROR] version mismatch: chroot='${VER_CHROOT_VAL}' vs config source='${VER_SRC_VAL}' (re-run 'lb build')" >&2
    exit 1
fi

P2_START_SEC=4096
P2_SECTORS=$((P2_SIZE_MIB * 2048))
P3_START_SEC=$((P2_START_SEC + P2_SECTORS))
P3_SECTORS=$((P3_SIZE_MIB * 2048))
TOTAL_MIB=$((1 + 1 + P2_SIZE_MIB + P3_SIZE_MIB + 1))

WORK_DIR="$(mktemp -d /tmp/appliance-diskimg.XXXXXX)"
RAW_IMG="${WORK_DIR}/debian-kvm-${VERSION}-amd64.img"
MNT_P2="${WORK_DIR}/mnt-p2"
MNT_P3="${WORK_DIR}/mnt-p3"
LOOP_WHOLE=""
LOOP_P2=""
LOOP_P3=""

cleanup() {
    set +e
    sync
    mountpoint -q "${MNT_P2}" 2>/dev/null && umount "${MNT_P2}"
    mountpoint -q "${MNT_P3}" 2>/dev/null && umount "${MNT_P3}"
    [ -n "${LOOP_P2}" ] && losetup -d "${LOOP_P2}" 2>/dev/null || true
    [ -n "${LOOP_P3}" ] && losetup -d "${LOOP_P3}" 2>/dev/null || true
    [ -n "${LOOP_WHOLE}" ] && losetup -d "${LOOP_WHOLE}" 2>/dev/null || true
    rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

echo "[build-disk-image] Building unified GPT A/B firmware image ${VERSION} (${TOTAL_MIB} MiB raw; P2=${P2_SIZE_MIB} MiB FAT32, P3=${P3_SIZE_MIB} MiB ext4)..."

# 1. Create sparse zero-filled raw disk image & GPT partition table
truncate -s "${TOTAL_MIB}M" "${RAW_IMG}"
sgdisk -Z "${RAW_IMG}" >/dev/null
sgdisk \
    -n 1:2048:+1M -t 1:ef02 -c 1:"BIOSBOOT" \
    -n 2:${P2_START_SEC}:+${P2_SIZE_MIB}M -t 2:ef00 -c 2:"APPLIANCE" \
    -n 3:${P3_START_SEC}:+${P3_SIZE_MIB}M -t 3:8300 -c 3:"persistence" \
    "${RAW_IMG}" >/dev/null
sgdisk -p "${RAW_IMG}"

# 2. Attach explicit offset loop devices for P2 & P3 (works even when kernel loop.max_part=0)
LOOP_P2="$(losetup --find --show --offset $((P2_START_SEC * 512)) --sizelimit $((P2_SECTORS * 512)) "${RAW_IMG}")"
LOOP_P3="$(losetup --find --show --offset $((P3_START_SEC * 512)) --sizelimit $((P3_SECTORS * 512)) "${RAW_IMG}")"

# 3. Format P2 (FAT32, 4 KiB clusters -> 2 MiB FAT1) and P3 (ext4 LABEL=persistence)
mkfs.vfat -F 32 -s 8 -S 512 -n APPLIANCE "${LOOP_P2}" >/dev/null
mkfs.ext4 -q -F -L persistence -m 1 "${LOOP_P3}"

mkdir -p "${MNT_P2}" "${MNT_P3}"
mount -t vfat -o umask=0022 "${LOOP_P2}" "${MNT_P2}"
mount -t ext4 "${LOOP_P3}" "${MNT_P3}"

# 4. Pre-create top-level directories FIRST so directory clusters strictly precede slot payload clusters
mkdir -p "${MNT_P2}/EFI/BOOT" "${MNT_P2}/boot/grub" "${MNT_P2}/slots/a" "${MNT_P2}/slots/b"
mkdir -p "${MNT_P3}/v2"

# 5. Embedded early GRUB config shared by both UEFI BOOTX64.EFI and Legacy BIOS core.img
EARLY_CFG="${WORK_DIR}/early-grub.cfg"
cat > "${EARLY_CFG}" <<'EOF'
search --no-floppy --label --set=root APPLIANCE
set prefix=($root)/boot/grub
configfile ($root)/boot/grub/grub.cfg
EOF

# 6. Install UEFI GRUB2 bootloader (/EFI/BOOT/BOOTX64.EFI)
grub-mkimage \
    -O x86_64-efi \
    -o "${MNT_P2}/EFI/BOOT/BOOTX64.EFI" \
    -p /boot/grub \
    -c "${EARLY_CFG}" \
    part_gpt part_msdos fat ext2 search search_label search_fs_uuid normal configfile linux loadenv echo test true all_video gfxterm font ls cat boot

# 7. Write unified UEFI+BIOS A/B Try-Once grub.cfg (3-second timeout) and 1024-byte grubenv
cat > "${MNT_P2}/boot/grub/grub.cfg" <<'EOF'
set timeout=3
set timeout_style=menu

set active_slot=a
set try_slot=""
set boot_ok=1

if [ -f ($root)/boot/grub/grubenv ]; then
    load_env -f ($root)/boot/grub/grubenv
fi

set boot_slot="${active_slot}"
set boot_mode="confirmed"

if [ -n "${try_slot}" -a "${boot_ok}" = "0" ]; then
    if [ -f ($root)/slots/${try_slot}/vmlinuz -a -f ($root)/slots/${try_slot}/filesystem.squashfs ]; then
        set boot_slot="${try_slot}"
        set boot_mode="try-once"
        set try_slot=""
        save_env -f ($root)/boot/grub/grubenv try_slot
    fi
fi

if [ ! -f ($root)/slots/${boot_slot}/vmlinuz ]; then
    if [ "${boot_slot}" = "b" ]; then
        set boot_slot="a"
    else
        set boot_slot="b"
    fi
fi

set default=0

menuentry "Debian KVM Appliance (Slot ${boot_slot} - ${boot_mode})" {
    set slot_kargs="boot=live components toram rootdelay=5 intel_iommu=on amd_iommu=on iommu=pt live-config.nocomponents=hostname,openssh-server quiet"
    if [ -f ($root)/slots/${boot_slot}/slot.cfg ]; then
        source ($root)/slots/${boot_slot}/slot.cfg
    fi
    linux /slots/${boot_slot}/vmlinuz ${slot_kargs} live-media-path=/slots/${boot_slot} appliance.slot=${boot_slot}
    initrd /slots/${boot_slot}/initrd.img
}

menuentry "Manual Boot: Slot A" {
    set slot_kargs="boot=live components toram rootdelay=5 intel_iommu=on amd_iommu=on iommu=pt live-config.nocomponents=hostname,openssh-server quiet"
    if [ -f ($root)/slots/a/slot.cfg ]; then
        source ($root)/slots/a/slot.cfg
    fi
    linux /slots/a/vmlinuz ${slot_kargs} live-media-path=/slots/a appliance.slot=a
    initrd /slots/a/initrd.img
}

menuentry "Manual Boot: Slot B" {
    set slot_kargs="boot=live components toram rootdelay=5 intel_iommu=on amd_iommu=on iommu=pt live-config.nocomponents=hostname,openssh-server quiet"
    if [ -f ($root)/slots/b/slot.cfg ]; then
        source ($root)/slots/b/slot.cfg
    fi
    linux /slots/b/vmlinuz ${slot_kargs} live-media-path=/slots/b appliance.slot=b
    initrd /slots/b/initrd.img
}
EOF

grub-editenv "${MNT_P2}/boot/grub/grubenv" create
grub-editenv "${MNT_P2}/boot/grub/grubenv" set active_slot=a try_slot= boot_ok=1

# 8. Populate Slot A (/slots/a/) with payload, per-slot bootargs, build-info.json & manifest.sha256
SLOT_A="${MNT_P2}/slots/a"
cp -L "${VMLINUZ}" "${SLOT_A}/vmlinuz"
cp -L "${INITRD}" "${SLOT_A}/initrd.img"
cp -L "${SQUASHFS}" "${SLOT_A}/filesystem.squashfs"

cat > "${SLOT_A}/slot.cfg" <<EOF
set slot_version="${VERSION}"
set slot_kargs="${KARGS}"
EOF

if [ -f "${CHROOT_DIR}/etc/appliance/build-info.json" ]; then
    cp "${CHROOT_DIR}/etc/appliance/build-info.json" "${SLOT_A}/build-info.json"
    if ! grep -q '"layout_version"' "${SLOT_A}/build-info.json"; then
        sed -i "0,/{/s/{/{\\n  \"layout_version\": ${LAYOUT_VERSION},/" "${SLOT_A}/build-info.json"
    fi
else
    KVER="$(ls -1 "${CHROOT_DIR}/lib/modules" 2>/dev/null | head -n1 || echo 'unknown')"
    if [ "${OTA_SIGNED}" = "1" ]; then SIGNED_JSON0="true"; else SIGNED_JSON0="false"; fi
    cat > "${SLOT_A}/build-info.json" <<EOF
{
  "version": "${VERSION}",
  "layout_version": ${LAYOUT_VERSION},
  "signed": ${SIGNED_JSON0},
  "built_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "kernel": "${KVER}"
}
EOF
fi
# Audit E-04: always RE-STAMP version/built_at and add live-artifact checksums,
# even when a stale chroot build-info.json existed — otherwise a re-run of this
# script (or 'lb binary' only) would ship an outdated built_at/kernel as "signed"
# OTA metadata. built_at reflects THIS image build; hashes cover the exact
# binary/live/ artifacts embedded into the slot.
KVER_FINAL="$(ls -1 "${CHROOT_DIR}/lib/modules" 2>/dev/null | head -n1 || echo 'unknown')"
BUILT_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
SQ_SHA="$(sha256sum "${SQUASHFS}" | awk '{print $1}')"
VLI_SHA="$(sha256sum "${VMLINUZ}" | awk '{print $1}')"
IRD_SHA="$(sha256sum "${INITRD}" | awk '{print $1}')"
if [ "${OTA_SIGNED}" = "1" ]; then SIGNED_JSON="true"; else SIGNED_JSON="false"; fi
if command -v python3 >/dev/null 2>&1; then
    # Audit B-11: no `|| true` — python3 is a hard build dependency now, so a
    # metadata backfill failure must fail the build instead of shipping a slot
    # whose build-info.json lacks the live-artifact checksums.
    python3 - "${SLOT_A}/build-info.json" <<PYEOF
import json, sys
p = sys.argv[1]
try:
    with open(p) as f:
        d = json.load(f)
except Exception:
    d = {}
d["version"] = "${VERSION}"
d["built_at"] = "${BUILT_AT}"
d.setdefault("kernel", "${KVER_FINAL}")
d["squashfs_sha256"] = "${SQ_SHA}"
d["vmlinuz_sha256"] = "${VLI_SHA}"
d["initrd_sha256"] = "${IRD_SHA}"
d["signed"] = json.loads("${SIGNED_JSON}")
with open(p, "w") as f:
    json.dump(d, f, indent=2)
    f.write("\n")
PYEOF
fi

(
    cd "${SLOT_A}"
    sha256sum vmlinuz initrd.img filesystem.squashfs slot.cfg build-info.json > manifest.sha256
    if [ "${OTA_SIGNED}" = "1" ]; then
        openssl pkeyutl -sign -inkey "${OTA_SIGNING_KEY}" -rawin -in manifest.sha256 -out manifest.sha256.sig
        echo "[build-disk-image] Signed manifest.sha256 (Ed25519)"
    fi
)

# P1-1 anti-lockout cross-check: the signature we just produced MUST verify
# against a public key that will be baked into THIS image — otherwise the
# firmware can never be OTA-verified again (wrong signing key => bricked OTA).
if [ "${OTA_SIGNED}" = "1" ]; then
    OTA_PUBKEY_CANDIDATES=(
        "${CHROOT_DIR}/usr/share/appliance/ota-pubkey.pem"
        "${CHROOT_DIR}/etc/appliance/ota-pubkey.pem"
        "${REPO_ROOT}/config/includes.chroot/usr/share/appliance/ota-pubkey.pem"
    )
    OTA_PUBKEY_FILES=()
    for _cand in "${OTA_PUBKEY_CANDIDATES[@]}"; do
        [ -f "${_cand}" ] && OTA_PUBKEY_FILES+=("${_cand}")
    done
    if [ "${#OTA_PUBKEY_FILES[@]}" -gt 0 ]; then
        _pubdir="$(mktemp -d "${WORK_DIR}/ota-pubkeys.XXXXXX")"
        _i=0
        for _pf in "${OTA_PUBKEY_FILES[@]}"; do
            _i=$((_i + 1))
            awk -v base="${_pubdir}/key${_i}" '
                /-----BEGIN PUBLIC KEY-----/ { f = 1; n++; out = (base "_" n ".pem") }
                f { print > out }
                /-----END PUBLIC KEY-----/ { f = 0 }
            ' "${_pf}"
        done
        _sig_ok=0
        for _k in "${_pubdir}"/*.pem; do
            [ -f "${_k}" ] || continue
            if openssl pkeyutl -verify -pubin -inkey "${_k}" -rawin \
                -in "${SLOT_A}/manifest.sha256" -sigfile "${SLOT_A}/manifest.sha256.sig" >/dev/null 2>&1; then
                _sig_ok=1
                break
            fi
        done
        rm -rf "${_pubdir}"
        if [ "${_sig_ok}" != "1" ]; then
            echo "[build-disk-image][ERROR] manifest.sha256.sig does NOT verify against any embedded OTA public key — aborting build (a mismatched signing key would permanently brick OTA on every appliance)." >&2
            exit 1
        fi
        echo "[build-disk-image] Cross-checked manifest.sha256.sig against embedded OTA public key(s): OK"
    else
        echo "[build-disk-image][WARN] No embedded OTA public key found (checked ${OTA_PUBKEY_CANDIDATES[*]}); firmware will ship fail-closed with no trust anchor. Run tools/ota-keygen.sh first." >&2
    fi
fi

# 9. Install Legacy BIOS GRUB into MBR + P1 (BIOSBOOT), then cleanly unmount P2/P3.
#    Stage boot.img/core.img briefly on loop-mounted P2 (/dev/loopN) instead of /tmp so
#    grub-bios-setup never fails with "failed to get canonical path of `overlay'" inside
#    Docker/CI containers whose rootfs/tmp is overlayfs or tmpfs.
BIOS_DIR="${MNT_P2}/boot/grub/.bios-stage"
mkdir -p "${BIOS_DIR}"
cp /usr/lib/grub/i386-pc/boot.img "${BIOS_DIR}/boot.img"
grub-mkimage \
    -O i386-pc \
    -o "${BIOS_DIR}/core.img" \
    -p /boot/grub \
    -c "${EARLY_CFG}" \
    biosdisk part_gpt part_msdos fat ext2 search search_label search_fs_uuid normal configfile linux loadenv echo test true ls cat boot
sync

LOOP_WHOLE="$(losetup --find --show "${RAW_IMG}")"
"${GRUB_BIOS_SETUP}" --directory="${BIOS_DIR}" --device-map=/dev/null "${LOOP_WHOLE}"
sync
losetup -d "${LOOP_WHOLE}"
LOOP_WHOLE=""

rm -rf "${BIOS_DIR}"
sync
umount "${MNT_P2}"
umount "${MNT_P3}"
losetup -d "${LOOP_P2}"
losetup -d "${LOOP_P3}"
LOOP_P2=""
LOOP_P3=""

# 10. Compress into single unified firmware file (.img.gz) + .sha256
OUT_GZ="${OUT_DIR}/debian-kvm-${VERSION}-amd64.img.gz"
OUT_SHA="${OUT_GZ}.sha256"
echo "[build-disk-image] Compressing unified firmware to ${OUT_GZ}..."
if command -v pigz >/dev/null 2>&1; then
    pigz -6 -c "${RAW_IMG}" > "${OUT_GZ}"
else
    gzip -6 -c "${RAW_IMG}" > "${OUT_GZ}"
fi

(
    cd "${OUT_DIR}"
    sha256sum "$(basename "${OUT_GZ}")" > "$(basename "${OUT_SHA}")"
)
echo "[build-disk-image] Done:"
ls -lh "${OUT_GZ}" "${OUT_SHA}"
cat "${OUT_SHA}"
