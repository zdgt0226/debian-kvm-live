#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

PRE_BUILD=0
for arg in "$@"; do
    case "${arg}" in
        --pre-build) PRE_BUILD=1 ;;
        -h|--help)
            echo "Usage: $0 [--pre-build]"
            exit 0
            ;;
        *)
            echo "Unknown option: ${arg}" >&2
            exit 2
            ;;
    esac
done

fail() {
    echo "[FAIL] $*" >&2
    exit 1
}

ok() {
    echo "[ OK ] $*"
}

# 1. Required host tools
command -v openssl >/dev/null 2>&1 || fail "openssl not found in PATH"
command -v python3 >/dev/null 2>&1 || fail "python3 not found in PATH"
ok "openssl and python3 available"

# 2. Zero .pyc / __pycache__ in config/includes.chroot/
PYC_FOUND="$(find config/includes.chroot \( -name '*.pyc' -o -name '__pycache__' \) -print)"
if [ -n "${PYC_FOUND}" ]; then
    fail "Found forbidden Python cache files in config/includes.chroot:\n${PYC_FOUND}"
fi
ok "Zero .pyc / __pycache__ in config/includes.chroot/"

# 3. Pure Unix LF endings on ALL non-binary text files (audit B-10: extended
#    from executable-only to every file under auto / config/hooks /
#    config/includes.chroot / tools / tests / docs — a stray CRLF in a config
#    include, hook, doc or test breaks shell hooks and diff hygiene just the
#    same). Known binary payloads are skipped by extension.
CR_FILES=()
while IFS= read -r -d '' f; do
    case "${f}" in
        *.o|*.a|*.png|*.ico|*.woff|*.woff2|*.ttf|*.gz|*.tgz|*.xz|*.bz2|*.zst|*.jpg|*.jpeg|*.gif|*.webp|*.svg|*.pdf|*.zip|*.img|*.iso|*.bin|*.so|*.so.*|*.efi|*.pyc)
            continue
            ;;
    esac
    if LC_ALL=C grep -q $'\r' "$f"; then
        CR_FILES+=("$f")
    fi
done < <(find auto config/hooks config/includes.chroot tools tests docs -type f -print0 2>/dev/null)
if [ "${#CR_FILES[@]}" -gt 0 ]; then
    fail "CRLF detected in text file(s): ${CR_FILES[*]}"
fi
ok "Pure LF line endings on all non-binary text files"

# 3b. Every executable script carries a shebang (audit F-01/F-16/R-10: a lost
# shebang silently breaks service startup AND excludes the file from every
# downstream gate that keys off the interpreter line).
NO_SHEBANG=()
while IFS= read -r -d '' f; do
    if ! head -c 2 "$f" 2>/dev/null | grep -q '^#!'; then
        NO_SHEBANG+=("$f")
    fi
done < <(find auto config/hooks config/includes.chroot/usr/local/sbin config/includes.chroot/etc/initramfs-tools tools -type f -perm /111 -print0 2>/dev/null)
if [ "${#NO_SHEBANG[@]}" -gt 0 ]; then
    fail "Executable script(s) without shebang:\n${NO_SHEBANG[*]}"
fi
# Audit R-10: every regular file under usr/local/sbin must ALSO keep its +x bit,
# otherwise it escapes gate 3/3b/4/5c entirely (chmod regression = broken service).
NO_EXEC=()
while IFS= read -r -d '' f; do
    if [ ! -x "$f" ]; then
        NO_EXEC+=("$f")
    fi
done < <(find config/includes.chroot/usr/local/sbin -type f -print0 2>/dev/null)
if [ "${#NO_EXEC[@]}" -gt 0 ]; then
    fail "File(s) under usr/local/sbin lost the executable bit:\n${NO_EXEC[*]}"
fi
ok "All executable scripts carry a shebang and sbin keeps +x"

# 4. POSIX sh -n / bash -n syntax checks
while IFS= read -r -d '' f; do
    first_line="$(head -n 1 "$f" 2>/dev/null || true)"
    case "${first_line}" in
        "#!/bin/sh"*|"#!/usr/bin/env sh"*)
            sh -n "$f" || fail "sh -n failed on $f"
            ;;
        "#!/bin/bash"*|"#!/usr/bin/env bash"*)
            bash -n "$f" || fail "bash -n failed on $f"
            ;;
    esac
done < <(find auto config/hooks config/includes.chroot/usr/local/sbin config/includes.chroot/etc/initramfs-tools tools -type f -print0 2>/dev/null)
ok "Shell syntax checks (sh -n / bash -n) passed"

# 5. JS syntax check (when node is installed)
if command -v node >/dev/null 2>&1; then
    node --check config/includes.chroot/usr/local/share/appliance-web/i18n.js || fail "node --check failed on i18n.js"
    # M5b: the frontend is split into js/*.js classic-script modules (the
    # monolithic app.js is gone). `node --check` only validates its first
    # file argument, so every module is checked individually; an empty js/
    # directory means the split was lost and must fail the gate.
    shopt -s nullglob
    JS_MODULES=(config/includes.chroot/usr/local/share/appliance-web/js/*.js)
    shopt -u nullglob
    [ "${#JS_MODULES[@]}" -gt 0 ] || fail "no js/*.js modules found under appliance-web (M5b split missing?)"
    for f in "${JS_MODULES[@]}"; do
        node --check "$f" || fail "node --check failed on $f"
    done
    ok "JavaScript syntax checks (node --check) passed"
else
    echo "[SKIP] node not installed; skipping node --check"
fi

# 5b. No hardcoded appliance version in web assets (single source: /etc/appliance/version)
WEB_VER="$(tr -d '[:space:]' < config/includes.chroot/etc/appliance/version 2>/dev/null || true)"
if [ -n "${WEB_VER}" ]; then
    VER_HITS="$(grep -l "${WEB_VER}" config/includes.chroot/usr/local/share/appliance-web/index.html config/includes.chroot/usr/local/share/appliance-web/i18n.js config/includes.chroot/usr/local/share/appliance-web/js/*.js 2>/dev/null || true)"
    if [ -n "${VER_HITS}" ]; then
        fail "Hardcoded version ${WEB_VER} found in web assets (must be injected at runtime from /api):\n${VER_HITS}"
    fi
fi
ok "No hardcoded appliance version in web assets"

# 5c. Python static analysis (pyflakes): undefined names, unused imports, redefinitions
if python3 -m pyflakes --version >/dev/null 2>&1; then
    PY_TARGETS=(config/includes.chroot/usr/local/lib/appliance-web/*.py tests/test_v4_appliance.py tools/*.py)
    while IFS= read -r f; do
        if head -n 1 "$f" 2>/dev/null | grep -q "python3"; then
            PY_TARGETS+=("$f")
        fi
    done < <(find config/includes.chroot/usr/local/sbin -type f -print)
    # shellcheck disable=SC2086
    PY_OUT="$(python3 -m pyflakes ${PY_TARGETS[@]} 2>&1)" && PY_RC=0 || PY_RC=$?
    if [ "${PY_RC}" -ne 0 ] || [ -n "${PY_OUT}" ]; then
        [ -n "${PY_OUT}" ] && echo "${PY_OUT}" >&2
        fail "pyflakes reported issues (run: python3 -m pyflakes <files>)"
    fi
    ok "pyflakes static analysis clean (${#PY_TARGETS[@]} files)"
else
    echo "[SKIP] python3-pyflakes not installed (apt: python3-pyflakes); skipping pyflakes gate"
fi

# 5d. Audit A-05 (P3): OTA embedded public key must be present, non-empty, and a
# cryptographically valid public key. Without it every OTA manifest signature
# fails closed and the appliance cannot update — so gate it in BOTH modes.
OTA_PUBKEY="config/includes.chroot/usr/share/appliance/ota-pubkey.pem"
[ -f "${OTA_PUBKEY}" ] || fail "Missing OTA embedded public key: ${OTA_PUBKEY}"
[ -s "${OTA_PUBKEY}" ] || fail "OTA embedded public key is empty: ${OTA_PUBKEY}"
openssl pkey -pubin -in "${OTA_PUBKEY}" -noout >/dev/null 2>&1 || fail "Invalid OTA embedded public key (openssl pkey -pubin rejected it): ${OTA_PUBKEY}"
ok "OTA embedded public key present and valid"

# 5e. Audit B-10 (layout_version contract): tools/build-disk-image.sh and the
# runtime OTA guard must agree on layout_version — a layout-breaking change
# that bumps only one side could brick machines running the older bootloader
# layout. Both values are gated in pre-build AND full mode.
BDI_LAYOUT_LINE="$(grep -E '^LAYOUT_VERSION=' tools/build-disk-image.sh | head -n1)"
BDI_LAYOUT="$(printf '%s' "${BDI_LAYOUT_LINE}" | grep -oE '[0-9]+' | head -n1)"
OTA_LAYOUT="$(sed -n 's/^CURRENT_LAYOUT_VERSION = \([0-9][0-9]*\).*/\1/p' config/includes.chroot/usr/local/lib/appliance-web/ota_mgr.py | head -n1)"
if [ -z "${BDI_LAYOUT}" ] || [ -z "${OTA_LAYOUT}" ]; then
    fail "Cannot parse layout_version (build-disk-image.sh='${BDI_LAYOUT}' ota_mgr.py='${OTA_LAYOUT}')"
fi
if [ "${BDI_LAYOUT}" != "${OTA_LAYOUT}" ]; then
    fail "layout_version mismatch: build-disk-image.sh LAYOUT_VERSION=${BDI_LAYOUT} vs ota_mgr.py CURRENT_LAYOUT_VERSION=${OTA_LAYOUT} — bump both together (AGENTS.md bootloader-freeze contract)"
fi
ok "layout_version contract aligned (v${OTA_LAYOUT}: build-disk-image.sh <-> ota_mgr.py)"

# Full-mode extra: if a release build-info.json exists, require signed=true
if [ "${PRE_BUILD}" -eq 0 ] && [ -f "build-info.json" ]; then
    SIGNED_VAL="$(python3 -B -c 'import json,sys; print(bool(json.load(open(sys.argv[1], encoding="utf-8")).get("signed")))' build-info.json 2>/dev/null || echo "False")"
    [ "${SIGNED_VAL}" = "True" ] || fail "build-info.json exists but is not marked signed=true"
    ok "Release build-info.json reports signed=true"
fi

# 6. Python unit tests (with PYTHONDONTWRITEBYTECODE=1)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests/test_v4_appliance.py || fail "unittest failed"
ok "Python unit tests passed"

# 7. Full-mode artifact freshness & size gates
if [ "${PRE_BUILD}" -eq 0 ]; then
    SQUASHFS="binary/live/filesystem.squashfs"
    [ -f "${SQUASHFS}" ] || fail "Missing ${SQUASHFS} (run with --pre-build before lb build)"

    # Audit E-03 self-review: `lb config` REWRITES these five fragment files on
    # every build (derived deterministically from auto/config), and live-build
    # normalizes artifact mtimes to the build-start second — so they would
    # always compare "newer" than filesystem.squashfs. Exclude them; edits to
    # them must go through auto/config anyway.
    STALE="$(find config -type f \
        ! -path config/binary ! -path config/bootstrap ! -path config/chroot \
        ! -path config/common ! -path config/source \
        -newer "${SQUASHFS}" -print)"
    if [ -n "${STALE}" ]; then
        fail "Stale build: config files newer than ${SQUASHFS}:\n${STALE}"
    fi
    ok "Build artifact is up-to-date with config/"

    SQ_BYTES="$(stat -c '%s' "${SQUASHFS}")"
    MAX_SQ_BYTES=$((320 * 1024 * 1024))
    if [ "${SQ_BYTES}" -gt "${MAX_SQ_BYTES}" ]; then
        fail "${SQUASHFS} exceeds 320 MiB (${SQ_BYTES} bytes)"
    fi
    ok "filesystem.squashfs size OK ($((SQ_BYTES / 1024 / 1024)) MiB <= 320 MiB)"

    INITRD="$(find binary/live -maxdepth 1 -name 'initrd.img*' -type f | head -n 1 || true)"
    [ -n "${INITRD}" ] || fail "Missing binary/live/initrd.img*"
    INITRD_BYTES="$(stat -c '%s' "${INITRD}")"
    MAX_INITRD_BYTES=$((50 * 1024 * 1024))
    if [ "${INITRD_BYTES}" -gt "${MAX_INITRD_BYTES}" ]; then
        fail "${INITRD} exceeds 50 MiB (${INITRD_BYTES} bytes)"
    fi
    ok "$(basename "${INITRD}") size OK ($((INITRD_BYTES / 1024 / 1024)) MiB <= 50 MiB)"

    # 7b. Audit E-03 (was P1-1): the published firmware archive MUST be newer
    # than the squashfs it is built from — otherwise a rebuilt squashfs could be
    # shipped inside a stale .img.gz while this gate stays green.
    IMG_VER="$(tr -d '[:space:]' < config/includes.chroot/etc/appliance/version 2>/dev/null || true)"
    [ -n "${IMG_VER}" ] || fail "Cannot read appliance version for .img.gz freshness gate"
    IMG_GZ="debian-kvm-${IMG_VER}-amd64.img.gz"
    if [ ! -f "${IMG_GZ}" ]; then
        fail "Missing release artifact ${IMG_GZ} (run tools/build-disk-image.sh after lb build)"
    fi
    if [ "${IMG_GZ}" -ot "${SQUASHFS}" ]; then
        fail "Stale release archive: ${IMG_GZ} is OLDER than ${SQUASHFS} — re-run tools/build-disk-image.sh"
    fi
    ok "${IMG_GZ} is newer than filesystem.squashfs"

    # 7c. Audit E-03 (was P3-4/P1-1): every package listed in package-lists must
    # actually be installed in the built chroot (catches the 'rsync listed in the
    # manifest but missing from the image' class of regressions). Deliberately
    # purged build-tool packages (DKMS/headers) are exempted.
    if [ -f chroot/var/lib/dpkg/status ]; then
        INSTALLED="$(dpkg-query --admindir=chroot/var/lib/dpkg -W -f='${Package}\n' 2>/dev/null || true)"
        if [ -n "${INSTALLED}" ]; then
            PURGE_WHITELIST="build-essential dkms r8168-dkms r8125-dkms linux-headers-amd64 ifupdown dhcpcd-base"
            MISSING=()
            while IFS= read -r pkg; do
                case " ${PURGE_WHITELIST} " in *" ${pkg} "*) continue ;; esac
                case "${pkg}" in linux-headers-*|linux-kbuild-*) continue ;; esac
                if ! printf '%s\n' "${INSTALLED}" | grep -qxF "${pkg}"; then
                    MISSING+=("${pkg}")
                fi
            done < <(cat config/package-lists/*.list.chroot 2>/dev/null | sed -e 's/#.*//' -e 's/[^a-z0-9.+-]//g' | grep -E '^[a-z0-9][a-z0-9.+-]+$' | sort -u)
            if [ "${#MISSING[@]}" -gt 0 ]; then
                fail "Packages listed in config/package-lists but NOT installed in chroot/:\n${MISSING[*]}"
            fi
            ok "package-lists <-> chroot dpkg cross-check passed"
        else
            echo "[SKIP] dpkg-query unavailable; skipped package-list cross-check"
        fi
    else
        echo "[SKIP] chroot/var/lib/dpkg/status not found; skipped package-list cross-check (run full build first)"
    fi
else
    echo "[NOTE] --pre-build mode skips artifact freshness, size and .img.gz gates."
    echo "       Run 'tools/verify-release.sh' (no flags) before publishing a release."
fi

echo "ALL RELEASE GATES PASSED."
