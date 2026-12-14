#!/usr/bin/env bash
# Ed25519 OTA signing key generator (P1-1 firmware-signing supply chain).
#
# Generates an Ed25519 key pair for signing `manifest.sha256` inside unified
# firmware images (see tools/build-disk-image.sh) and exports the PUBLIC key
# into the read-only SquashFS layer so every appliance ships with the matching
# trust anchor at /usr/share/appliance/ota-pubkey.pem.
#
# Usage:
#   sudo bash tools/ota-keygen.sh [--force] [--append]
#
# Environment overrides:
#   OTA_SIGNING_KEY  private key output path   (default: /root/.config/debian-kvm-live/ota-signing.key)
#   OTA_PUBKEY_OUT   public key output path    (default: <repo>/config/includes.chroot/usr/share/appliance/ota-pubkey.pem)
#
# Safety rails:
#   - Refuses to write the PRIVATE key anywhere inside this repository.
#   - Refuses to overwrite an existing private key without --force.
#   - Private key file is created with mode 600 under umask 077.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KEY_OUT="${OTA_SIGNING_KEY:-/root/.config/debian-kvm-live/ota-signing.key}"
PUB_OUT="${OTA_PUBKEY_OUT:-${REPO_ROOT}/config/includes.chroot/usr/share/appliance/ota-pubkey.pem}"
FORCE=0
APPEND=0

usage() {
    cat <<'EOF'
Usage: sudo bash tools/ota-keygen.sh [--force] [--append]

  --force    overwrite an existing private signing key (DANGEROUS: old
             firmware signed with the previous key can no longer be OTA'd)
  --append   append the new public key to OTA_PUBKEY_OUT instead of
             overwriting it (smooth key rotation: keep the old trust anchor
             so previously signed firmware still verifies)

Environment:
  OTA_SIGNING_KEY  private key output path (default /root/.config/debian-kvm-live/ota-signing.key)
  OTA_PUBKEY_OUT   public key output path  (default config/includes.chroot/usr/share/appliance/ota-pubkey.pem)
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --force) FORCE=1 ;;
        --append) APPEND=1 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "[ota-keygen][ERROR] Unknown argument: $1" >&2; usage >&2; exit 1 ;;
    esac
    shift
done

if ! command -v openssl >/dev/null 2>&1; then
    echo "[ota-keygen][ERROR] openssl is required (apt install openssl)" >&2
    exit 1
fi

# --- Private key path guards -------------------------------------------------
umask 077
mkdir -p "$(dirname "${KEY_OUT}")"
KEY_DIR_ABS="$(cd "$(dirname "${KEY_OUT}")" && pwd -P)"
KEY_ABS="${KEY_DIR_ABS}/$(basename "${KEY_OUT}")"
REPO_ABS="$(cd "${REPO_ROOT}" && pwd -P)"
case "${KEY_ABS}" in
    "${REPO_ABS}"/*)
        echo "[ota-keygen][ERROR] Refusing to write the signing PRIVATE key inside the repository (${KEY_ABS})." >&2
        echo "[ota-keygen][ERROR] Use an out-of-tree path, e.g. OTA_SIGNING_KEY=/root/.config/debian-kvm-live/ota-signing.key" >&2
        exit 1
        ;;
esac
if [ -e "${KEY_ABS}" ] && [ "${FORCE}" -ne 1 ]; then
    echo "[ota-keygen][ERROR] Signing key already exists: ${KEY_ABS} (pass --force to overwrite)." >&2
    exit 1
fi

# --- Generate key pair -------------------------------------------------------
openssl genpkey -algorithm ED25519 -out "${KEY_ABS}"
chmod 600 "${KEY_ABS}"

mkdir -p "$(dirname "${PUB_OUT}")"
PUB_TMP="$(mktemp "$(dirname "${PUB_OUT}")/.ota-pubkey.XXXXXX")"
trap 'rm -f "${PUB_TMP}"' EXIT
openssl pkey -in "${KEY_ABS}" -pubout -out "${PUB_TMP}"

FP="$(openssl pkey -pubin -in "${PUB_TMP}" -outform DER 2>/dev/null | openssl dgst -sha256 | awk '{print $NF}')"

if [ "${APPEND}" = "1" ] && [ -s "${PUB_OUT}" ]; then
    # Ensure a trailing newline separates the previous block from the new one.
    if [ "$(tail -c1 "${PUB_OUT}" | wc -l)" -eq 0 ]; then
        printf '\n' >> "${PUB_OUT}"
    fi
    cat "${PUB_TMP}" >> "${PUB_OUT}"
    echo "[ota-keygen] Appended new public key to ${PUB_OUT} (key rotation)."
else
    mv "${PUB_TMP}" "${PUB_OUT}"
    trap - EXIT
    echo "[ota-keygen] Wrote public key to ${PUB_OUT}"
fi
chmod 644 "${PUB_OUT}"

echo "[ota-keygen] Ed25519 OTA signing key ready."
echo "  Private key : ${KEY_ABS} (mode 600 — back it up offline; losing it blocks future signed firmware)"
echo "  Public key  : ${PUB_OUT} (mode 644, baked into the image as /usr/share/appliance/ota-pubkey.pem)"
echo "  Public key SHA-256 (DER): ${FP}"
echo
echo "Next step — rebuild the firmware image signed with this key:"
echo "  sudo OTA_SIGNING_KEY=${KEY_ABS} bash tools/build-disk-image.sh"