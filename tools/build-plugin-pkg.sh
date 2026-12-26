#!/bin/bash
# v5 plugin packager CLI — builds ONE signed `.apkg` plugin package from a
# plugin source directory (docs/designs/v5-plugin-framework.md §2):
#
#   bash tools/build-plugin-pkg.sh <plugin-src-dir> [output-dir]
#
# Pipeline:
#   1. Validate <plugin-src-dir>/plugin.json through the runtime's own strict
#      validator (plugin_mgr.validate_plugin_manifest — single source of truth)
#      and extract id / version / arch.
#   2. Copy a clean payload into a temp staging dir (excluding .git,
#      __pycache__, *.pyc and generated manifest.sha256* artifacts) and emit a
#      deterministic sorted manifest.sha256 over ALL relative files (plugin.json
#      included).
#   3. FAIL-CLOSED signing (same convention as tools/build-disk-image.sh):
#        OTA_SIGNING_KEY=/path/to/ed25519.key  -> sign manifest.sha256 (Ed25519)
#        ALLOW_UNSIGNED_PLUGIN=1               -> explicit local-testing hatch
#      Anything else exits non-zero.
#   4. Pack <output-dir>/<id>-<version>-<arch>.apkg (gzip tar, relative paths
#      without a leading '/', bin/* executable) + <...>.apkg.sha256 sidecar.
set -euo pipefail

usage() {
    echo "Usage: bash tools/build-plugin-pkg.sh <plugin-src-dir> [output-dir]" >&2
    echo "" >&2
    echo "Builds <output-dir>/<id>-<version>-<arch>.apkg (+ .apkg.sha256 sidecar)." >&2
    echo "Signing is FAIL-CLOSED (same convention as tools/build-disk-image.sh):" >&2
    echo "  OTA_SIGNING_KEY=/path/to/ed25519.key  sign manifest.sha256 with Ed25519" >&2
    echo "  ALLOW_UNSIGNED_PLUGIN=1               local-testing escape hatch (no .sig;" >&2
    echo "                                        fail-closed appliances reject it by default)" >&2
}

if [ $# -lt 1 ] || [ "${1}" = "-h" ] || [ "${1}" = "--help" ]; then
    usage
    exit 2
fi

SRC_DIR="${1}"
OUT_DIR="${2:-.}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIB_DIR="${REPO_ROOT}/config/includes.chroot/usr/local/lib/appliance-web"

for req in python3 sha256sum tar; do
    if ! command -v "${req}" >/dev/null 2>&1; then
        echo "[build-plugin-pkg][ERROR] Missing required host tool: ${req}" >&2
        exit 1
    fi
done

MANIFEST_SRC="${SRC_DIR}/plugin.json"
if [ ! -f "${MANIFEST_SRC}" ]; then
    echo "[build-plugin-pkg][ERROR] Missing ${MANIFEST_SRC}" >&2
    exit 1
fi

# ---- 1. manifest validation (runtime validator, strict v1 schema) ----------
META_LINE="$(python3 -B - "${LIB_DIR}" "${MANIFEST_SRC}" <<'PYEOF'
import json, sys
sys.path.insert(0, sys.argv[1])
import plugin_mgr
try:
    with open(sys.argv[2], encoding="utf-8") as f:
        meta = json.load(f)
    norm = plugin_mgr.validate_plugin_manifest(meta)
except Exception as exc:
    print(f"plugin.json validation failed: {exc}", file=sys.stderr)
    sys.exit(1)
print(norm["id"], norm["version"], norm["arch"])
PYEOF
)" || exit 1
read -r PLUGIN_ID PLUGIN_VERSION PLUGIN_ARCH <<< "${META_LINE}"

# ---- 2. FAIL-CLOSED signing policy gate (before any packaging) -------------
OTA_SIGNING_KEY="${OTA_SIGNING_KEY:-}"
ALLOW_UNSIGNED_PLUGIN="${ALLOW_UNSIGNED_PLUGIN:-0}"
PLUGIN_SIGNED=0
if [ -n "${OTA_SIGNING_KEY}" ] && [ -f "${OTA_SIGNING_KEY}" ] && [ -r "${OTA_SIGNING_KEY}" ]; then
    PLUGIN_SIGNED=1
    if ! command -v openssl >/dev/null 2>&1; then
        echo "[build-plugin-pkg][ERROR] openssl is required to sign the plugin manifest." >&2
        exit 1
    fi
elif [ "${ALLOW_UNSIGNED_PLUGIN}" = "1" ]; then
    echo "[build-plugin-pkg][WARN] ALLOW_UNSIGNED_PLUGIN=1: building an UNSIGNED plugin package. Fail-closed appliances will reject it by default (installation needs allow_unsigned=1)." >&2
else
    echo "[build-plugin-pkg][ERROR] OTA signing key required. Pass OTA_SIGNING_KEY=/path/to/ed25519.key (see tools/ota-keygen.sh), or ALLOW_UNSIGNED_PLUGIN=1 for temporary local testing only." >&2
    exit 1
fi

# ---- 3. clean payload staging + deterministic manifest ---------------------
STAGE="$(mktemp -d "${TMPDIR:-/tmp}/appliance-apkg-stage.XXXXXX")"
trap 'rm -rf "${STAGE}"' EXIT

while IFS= read -r -d '' rel; do
    mkdir -p "${STAGE}/$(dirname "${rel}")"
    cp -p "${SRC_DIR}/${rel}" "${STAGE}/${rel}"
done < <(cd "${SRC_DIR}" && find . \( -name .git -o -name __pycache__ -o -name '*.pyc' -o -name manifest.sha256 -o -name manifest.sha256.sig \) -prune -o -type f -print0)

# bin/* entry binaries stay executable (extraction re-applies 0755 anyway).
if [ -d "${STAGE}/bin" ]; then
    find "${STAGE}/bin" -type f -exec chmod 0755 {} +
fi

MANIFEST="${STAGE}/manifest.sha256"
: > "${MANIFEST}"
while IFS= read -r rel; do
    h="$(sha256sum "${STAGE}/${rel}" | cut -d' ' -f1)"
    printf '%s  %s\n' "${h}" "${rel}" >> "${MANIFEST}"
done < <(cd "${STAGE}" && find . -type f ! -name manifest.sha256 ! -name manifest.sha256.sig | sed 's|^\./||' | LC_ALL=C sort)

# ---- 4. detached Ed25519 signature over manifest.sha256 --------------------
if [ "${PLUGIN_SIGNED}" = "1" ]; then
    openssl pkeyutl -sign -inkey "${OTA_SIGNING_KEY}" -rawin \
        -in "${MANIFEST}" -out "${STAGE}/manifest.sha256.sig"
fi

# ---- 5. pack .apkg + .sha256 sidecar ---------------------------------------
mkdir -p "${OUT_DIR}"
APKG_NAME="${PLUGIN_ID}-${PLUGIN_VERSION}-${PLUGIN_ARCH}.apkg"
APKG_PATH="${OUT_DIR}/${APKG_NAME}"
FILES=()
while IFS= read -r rel; do
    FILES+=("${rel}")
done < <(cd "${STAGE}" && find . -type f | sed 's|^\./||' | LC_ALL=C sort)
tar --owner=0 --group=0 --numeric-owner -czf "${APKG_PATH}" -C "${STAGE}" "${FILES[@]}"

APKG_SHA="$(sha256sum "${APKG_PATH}" | cut -d' ' -f1)"
printf '%s  %s\n' "${APKG_SHA}" "${APKG_NAME}" > "${APKG_PATH}.sha256"

if [ "${PLUGIN_SIGNED}" = "1" ]; then
    echo "[build-plugin-pkg] Signed manifest.sha256 (Ed25519, key: ${OTA_SIGNING_KEY})"
fi
echo "[build-plugin-pkg] OK: ${APKG_PATH} (+ ${APKG_PATH}.sha256), ${#FILES[@]} files, sha256=${APKG_SHA}"
