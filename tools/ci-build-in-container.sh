#!/usr/bin/env bash
# Runs inside a privileged debian:trixie container on GitHub Actions to execute
# the full reproducible live-build -> unified GPT A/B firmware -> release gate
# pipeline (AGENTS.md §4).
set -euo pipefail

WORK_DIR="${WORK_DIR:-/work}"
cd "${WORK_DIR}"

CI_DEBIAN_MIRROR="${CI_DEBIAN_MIRROR:-deb.debian.org}"
CI_KEY_PATH="${CI_KEY_PATH:-}"
CI_ALLOW_UNSIGNED="${CI_ALLOW_UNSIGNED:-0}"
OUT_DIR="${WORK_DIR}/dist"
BUILD_LOG="${WORK_DIR}/ci-build.log"

cleanup() {
    local rc=$?
    set +e
    mkdir -p "${OUT_DIR}"
    if [ -f "${BUILD_LOG}" ]; then
        cp -f "${BUILD_LOG}" "${OUT_DIR}/ci-build.log" 2>/dev/null || true
    fi
    # Unmount any leftover chroot/binary mounts so host runner cleanup never hangs.
    awk -v prefix="${WORK_DIR}/" 'index($2, prefix) == 1 { print $2 }' /proc/mounts \
        | sort -r \
        | while IFS= read -r mp; do
            umount -lf "${mp}" 2>/dev/null || true
        done
    chmod -R a+rX "${OUT_DIR}" 2>/dev/null || true
    exit "${rc}"
}
trap cleanup EXIT

echo "[ci-build] Installing Debian Trixie live-build and verification toolchain..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends \
    bash ca-certificates coreutils cpio debootstrap dosfstools e2fsprogs \
    ethtool gdisk git grub-common grub-efi-amd64-bin grub-pc-bin iproute2 \
    live-build nftables nodejs openssl pigz python3 python3-pyflakes \
    squashfs-tools systemd util-linux xorriso

echo "[ci-build] Cleaning previous live-build state..."
git config --global --add safe.directory '*'
rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}"
lb clean --purge

echo "[ci-build] Configuring live-build (mirror: ${CI_DEBIAN_MIRROR})..."
if [ "${CI_DEBIAN_MIRROR}" = "deb.debian.org" ]; then
    DEBIAN_MIRROR_HOST="deb.debian.org" \
    DEBIAN_MIRROR_CHROOT_SECURITY="http://security.debian.org/debian-security/" \
    DEBIAN_MIRROR_BINARY_SECURITY="https://security.debian.org/debian-security/" \
    lb config
else
    DEBIAN_MIRROR_HOST="${CI_DEBIAN_MIRROR}" lb config
fi

echo "[ci-build] Starting lb build (logging to ${BUILD_LOG})..."
set +e
lb build 2>&1 | tee "${BUILD_LOG}"
LB_RC="${PIPESTATUS[0]}"
set -e
if [ "${LB_RC}" -ne 0 ]; then
    echo "[ci-build][ERROR] lb build failed (exit ${LB_RC}). Last 80 lines:" >&2
    tail -n 80 "${BUILD_LOG}" >&2 || true
    exit "${LB_RC}"
fi

# Spot-check SquashFS version consistency against config/includes.chroot/
SRC_VER="$(tr -d '[:space:]' < config/includes.chroot/etc/appliance/version)"
SQ_VER="$(unsquashfs -cat binary/live/filesystem.squashfs etc/appliance/version | tr -d '[:space:]')"
if [ "${SRC_VER}" != "${SQ_VER}" ]; then
    echo "[ci-build][ERROR] SquashFS version mismatch: src='${SRC_VER}' vs squashfs='${SQ_VER}'" >&2
    exit 1
fi
echo "[ci-build] Spot-checked SquashFS version: ${SQ_VER}"

echo "[ci-build] Building unified GPT A/B firmware image..."
if [ -n "${CI_KEY_PATH}" ] && [ -f "${CI_KEY_PATH}" ]; then
    OTA_SIGNING_KEY="${CI_KEY_PATH}" bash tools/build-disk-image.sh
    SIGNED_FLAG="true"
elif [ "${CI_ALLOW_UNSIGNED}" = "1" ]; then
    ALLOW_UNSIGNED_BUILD=1 bash tools/build-disk-image.sh
    SIGNED_FLAG="false"
else
    echo "[ci-build][ERROR] Refusing unsigned build: CI_KEY_PATH missing and CI_ALLOW_UNSIGNED!=1." >&2
    exit 1
fi

echo "[ci-build] Running full release verification gate (tools/verify-release.sh)..."
bash tools/verify-release.sh

IMG_NAME="debian-kvm-${SRC_VER}-amd64.img.gz"
IMG_PATH="${WORK_DIR}/${IMG_NAME}"
SHA_PATH="${IMG_PATH}.sha256"

cp -f "${IMG_PATH}" "${OUT_DIR}/${IMG_NAME}"
cp -f "${SHA_PATH}" "${OUT_DIR}/${IMG_NAME}.sha256"
cp -f "${BUILD_LOG}" "${OUT_DIR}/ci-build.log"

SQ_BYTES="$(stat -c '%s' binary/live/filesystem.squashfs)"
INITRD_FILE="$(find binary/live -maxdepth 1 -name 'initrd.img*' -type f | head -n 1)"
INITRD_BYTES="$(stat -c '%s' "${INITRD_FILE}")"
IMG_BYTES="$(stat -c '%s' "${IMG_PATH}")"
IMG_SHA="$(awk '{print $1}' "${SHA_PATH}")"

cat > "${OUT_DIR}/ci-summary.env" <<EOF
APPLIANCE_VERSION=${SRC_VER}
IMG_NAME=${IMG_NAME}
IMG_SHA256=${IMG_SHA}
IMG_MIB=$(( (IMG_BYTES + 1048575) / 1048576 ))
SQUASHFS_MIB=$(( (SQ_BYTES + 1048575) / 1048576 ))
INITRD_MIB=$(( (INITRD_BYTES + 1048575) / 1048576 ))
OTA_SIGNED=${SIGNED_FLAG}
EOF

echo "[ci-build] Completed successfully:"
cat "${OUT_DIR}/ci-summary.env"
