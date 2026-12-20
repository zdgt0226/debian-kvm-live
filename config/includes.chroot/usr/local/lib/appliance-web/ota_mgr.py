"""
Unified Single-Image A/B Slot OTA Upgrade Manager (v4.7).
- Uses ONE unified firmware image (`debian-kvm-vX.Y-amd64.img.gz`, also accepting `.img`, `.img.xz`, `.img.zst`)
  for both bare-metal flashing (USB/SATA/NVMe/eMMC) and online A/B OTA upgrades.
- Pure-Python streaming GPT + FAT32 extractor (< 8 MiB peak RAM, zero temp disk copies):
  streams `/slots/a/{vmlinuz, initrd.img, filesystem.squashfs, slot.cfg, build-info.json, manifest.sha256}`
  directly out of the uploaded/downloaded unified image into the inactive boot slot on `LABEL=APPLIANCE`.
- Pure-Python 1024-byte GRUB2 `grubenv` reader/writer implementing Try-Once (`try_slot` + `boot_ok`)
  with automatic hardware-watchdog rollback on boot failure.
- Boot partition stays unmounted during normal operation (mounted briefly under appliance_lock only for OTA ops).
"""

import contextlib
import hashlib
import json
import lzma
import os
import re
import shutil
import struct
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zlib
from pathlib import Path

import appinfo
import applog
import persistence_mgr

log = applog.get_logger(__name__)

BOOT_LABEL = "APPLIANCE"
BOOT_MOUNT_DIR = Path("/run/appliance-boot-mnt")
OTA_STATUS_FILE = Path("/run/appliance-ota-status.json")
PROC_CMDLINE = Path("/proc/cmdline")
GRUBENV_HEADER = b"# GRUB Environment Block\n"
GRUBENV_SIZE = 1024

GPT_EFI_TYPE_GUID = bytes.fromhex("28732ac11ff8d211ba4b00a0c93ec93b")
REQUIRED_SLOT_FILES = ("vmlinuz", "initrd.img", "filesystem.squashfs", "slot.cfg", "manifest.sha256")
ALL_SLOT_FILES = ("vmlinuz", "initrd.img", "filesystem.squashfs", "slot.cfg", "build-info.json", "manifest.sha256", "manifest.sha256.sig")
CURRENT_LAYOUT_VERSION = 1
# Dual trust anchors: read-only built-in key (baked into SquashFS at build time)
# plus an operator-overridable /etc key (Tier 1 persistent). A single file may
# contain multiple concatenated PEM blocks to support key rotation.
OTA_BUILTIN_PUBKEY_PATH = Path("/usr/share/appliance/ota-pubkey.pem")
OTA_PUBKEY_PATH = Path("/etc/appliance/ota-pubkey.pem")
_PUBKEY_PEM_RE = re.compile(r"-----BEGIN PUBLIC KEY-----.*?-----END PUBLIC KEY-----", re.DOTALL)
MAX_OTA_STREAM_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB compressed upload cap


class DowngradeRequiredError(ValueError):
    """M3: OTA target firmware is older than the running version.

    Raised fail-closed before any slot replacement or grubenv write unless the
    caller explicitly opts into `allow_downgrade` (Web UI asks for confirmation).
    """

    def __init__(self, message: str, current_version: str = "", target_version: str = ""):
        super().__init__(message)
        self.current_version = str(current_version or "")
        self.target_version = str(target_version or "")


_VER_DIGITS_RE = re.compile(r"\d+")


def compare_versions(target_ver: str, current_ver: str):
    """Compare semantic versions numerically: -1 (downgrade), 0 (same), 1 (upgrade), None (unparseable, e.g. 'unknown')."""
    def _nums(raw):
        return [int(x) for x in _VER_DIGITS_RE.findall(str(raw or ""))]

    t, c = _nums(target_ver), _nums(current_ver)
    if not t or not c:
        return None
    width = max(len(t), len(c))
    t += [0] * (width - len(t))
    c += [0] * (width - len(c))
    if t < c:
        return -1
    if t > c:
        return 1
    return 0

_OTA_LOCK = threading.Lock()
_OTA_STATE = {
    "running": False,
    "state": "idle",
    "phase": "",
    "progress_pct": 0,
    "bytes_read": 0,
    "total_bytes": 0,
    "target_slot": "",
    "version": "",
    "message": "",
    "updated_ts": 0,
}
_LAST_SLOTS_CACHE = {}

# Audit E-10: TTL snapshot for the idle /api/ota/status path (10s).
_OTA_STATUS_TTL_SEC = 10.0
_OTA_STATUS_CACHE = {"ts": 0.0, "data": {}}


def invalidate_ota_status_cache():
    """Drop the idle OTA status snapshot (call after any slot/grubenv mutation)."""
    _OTA_STATUS_CACHE.clear()
    _OTA_STATUS_CACHE.update({"ts": 0.0, "data": {}})


def _run(cmd, timeout=60):
    return subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)


def _fsync_dir(dir_path: Path):
    try:
        fd = os.open(str(dir_path), os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(256 * 1024), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def _set_ota_state(**kwargs):
    _OTA_STATE.update(kwargs)
    _OTA_STATE["updated_ts"] = int(time.time())
    # Audit E-10: ANY state transition (start/staged/error) must drop the TTL
    # status snapshot so the 1.5 s UI poller sees it immediately.
    invalidate_ota_status_cache()
    try:
        OTA_STATUS_FILE.parent.mkdir(parents=True, exist_ok=True)
        tmp = OTA_STATUS_FILE.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(_OTA_STATE, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(tmp, OTA_STATUS_FILE)
    except OSError:
        pass


def get_ota_progress() -> dict:
    st = dict(_OTA_STATE)
    try:
        if OTA_STATUS_FILE.is_file():
            raw = json.loads(OTA_STATUS_FILE.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                st.update(raw)
    except Exception:
        pass
    return st


# ==============================================================================
# GRUB2 1024-byte `grubenv` Pure-Python Codec
# ==============================================================================

def parse_grubenv(raw: bytes) -> dict:
    if not raw or not raw.startswith(GRUBENV_HEADER):
        return {}
    out = {}
    body = raw[len(GRUBENV_HEADER):].decode("utf-8", errors="ignore")
    for line in body.splitlines():
        if not line or line.startswith("#"):
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            k = k.strip()
            if k:
                out[k] = v.strip()
    return out


def render_grubenv(kv: dict) -> bytes:
    lines = [GRUBENV_HEADER]
    for k, v in kv.items():
        ks = re.sub(r"[^a-zA-Z0-9_]", "", str(k or ""))
        if not ks:
            continue
        vs = str(v if v is not None else "").replace("\r", "").replace("\n", "")
        lines.append(f"{ks}={vs}\n".encode("utf-8"))
    payload = b"".join(lines)
    if len(payload) > GRUBENV_SIZE:
        raise ValueError(f"grubenv payload exceeds {GRUBENV_SIZE} bytes")
    return payload + (b"#" * (GRUBENV_SIZE - len(payload)))


def write_grubenv_atomic(grubenv_path: Path, kv: dict):
    data = render_grubenv(kv)
    grubenv_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = grubenv_path.parent / ".grubenv.tmp"
    with tmp.open("wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, grubenv_path)
    _fsync_dir(grubenv_path.parent)


# ==============================================================================
# Boot Device Discovery & Mounting (USB / SATA / NVMe / eMMC)
# ==============================================================================

def find_boot_device() -> str:
    by_label = Path(f"/dev/disk/by-label/{BOOT_LABEL}")
    if by_label.exists():
        try:
            return str(by_label.resolve())
        except OSError:
            return str(by_label)
    r = _run(["blkid", "-L", BOOT_LABEL], timeout=10)
    if r.returncode == 0 and r.stdout.strip():
        return r.stdout.strip()
    return ""


def get_running_slot() -> str:
    try:
        cmdline = PROC_CMDLINE.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        cmdline = ""
    m = re.search(r"\bappliance\.slot=([ab])\b", cmdline)
    if m:
        return m.group(1)
    m2 = re.search(r"\blive-media-path=/slots/([ab])\b", cmdline)
    if m2:
        return m2.group(1)
    return ""


@contextlib.contextmanager
def mount_boot_partition(mode: str = "ro", device: str = ""):
    dev = device or find_boot_device()
    if not dev:
        raise RuntimeError(
            f"Boot partition LABEL={BOOT_LABEL} not found. Flash the unified v4.7+ disk image to enable A/B OTA."
        )
    BOOT_MOUNT_DIR.mkdir(parents=True, exist_ok=True)
    if mode == "rw" and shutil.which("fsck.vfat"):
        # Non-interactive FAT32 repair before read-write OTA updates
        _run(["fsck.vfat", "-a", dev], timeout=30)

    opts = "ro,umask=0022" if mode == "ro" else "rw,umask=0022,flush"
    r = _run(["mount", "-t", "vfat", "-o", opts, dev, str(BOOT_MOUNT_DIR)], timeout=20)
    if r.returncode != 0:
        raise RuntimeError(f"Failed to mount {dev} ({mode}): {r.stderr.strip() or r.stdout.strip()}")
    try:
        yield BOOT_MOUNT_DIR, dev
    finally:
        if mode == "rw":
            os.sync()
        unmounted = False
        for _ in range(5):
            um = _run(["umount", str(BOOT_MOUNT_DIR)], timeout=15)
            if um.returncode == 0:
                unmounted = True
                break
            time.sleep(0.3)
        # Audit A-09: same lazy-unmount fallback as persistence_mgr.mount_persistence
        # — a stuck kernel thread must not leave the boot partition mounted
        # forever (blocks the next OTA / slot inspection).
        if not unmounted:
            log.warning(
                "boot mount still busy after 5 umount attempts; falling back to lazy unmount of %s",
                BOOT_MOUNT_DIR,
            )
            lu = _run(["umount", "-l", str(BOOT_MOUNT_DIR)], timeout=15)
            if lu.returncode != 0:
                log.error("lazy unmount of %s failed: %s", BOOT_MOUNT_DIR, (lu.stderr or "").strip())


# ==============================================================================
# Slot Inspection & Manifest Verification
# ==============================================================================

def load_ota_pubkeys(pubkey_path: Path = None) -> list:
    """Load trusted Ed25519 OTA public keys (one or more PEM blocks per file).

    - Explicit `pubkey_path`: read only that file (missing file -> []).
    - Otherwise: read BOTH trust anchors (read-only built-in + /etc override) in
      order and concatenate all PEM blocks, de-duplicating by SHA-256 fingerprint.
    Returns [{"pem": str, "fingerprint": str, "source": str}, ...].
    """
    if pubkey_path is not None:
        paths = [Path(pubkey_path)]
    else:
        paths = [OTA_BUILTIN_PUBKEY_PATH, OTA_PUBKEY_PATH]
    keys = []
    seen = set()
    for p in paths:
        try:
            if not p.is_file():
                continue
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for block in _PUBKEY_PEM_RE.findall(text):
            block = block.strip()
            if not block:
                continue
            fp = hashlib.sha256(block.encode("utf-8")).hexdigest()
            if fp in seen:
                continue
            seen.add(fp)
            keys.append({"pem": block, "fingerprint": fp[:16], "source": str(p)})
    return keys


def verify_manifest_signature(manifest_path: Path, sig_path: Path, pubkey_path: Path = None, allow_unsigned: bool = False) -> dict:
    """Verify Ed25519 detached signature of manifest.sha256 via host openssl.

    P1-1 hardening: FAIL-CLOSED by default. With no trusted public key installed
    (or a missing signature file) the verification is refused unless the caller
    explicitly opts into `allow_unsigned=True` (expert escape hatch, surfaced in
    the Web UI behind a danger confirmation). A corrupted/forged signature is
    NEVER accepted, even when `allow_unsigned=True`. Every installed key (multi
    PEM rotation) is tried; any single match verifies the manifest.
    """
    pubkeys = load_ota_pubkeys(pubkey_path)
    if not pubkeys:
        if allow_unsigned:
            return {"enforced": False, "verified": False, "reason": "unsigned_override_no_pubkey"}
        raise ValueError(
            "OTA signature required, but no trusted OTA public key is installed (/usr/share/appliance/ota-pubkey.pem)."
        )
    if not sig_path.is_file():
        if allow_unsigned:
            return {"enforced": False, "verified": False, "reason": "unsigned_override_missing_sig"}
        raise ValueError("OTA signature required: manifest.sha256.sig missing.")
    for key in pubkeys:
        tmp_path = None
        try:
            fd, tmp_name = tempfile.mkstemp(prefix="ota-pubkey-", suffix=".pem")
            tmp_path = Path(tmp_name)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(key["pem"] + "\n")
            try:
                r = subprocess.run(
                    ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(tmp_path),
                     "-rawin", "-in", str(manifest_path), "-sigfile", str(sig_path)],
                    capture_output=True, timeout=30,
                )
            except (OSError, subprocess.SubprocessError):
                continue
            if r.returncode == 0:
                return {"enforced": True, "verified": True, "reason": "ok", "key_fingerprint": key["fingerprint"]}
        finally:
            if tmp_path is not None:
                try:
                    tmp_path.unlink()
                except OSError:
                    pass
    raise ValueError("OTA Ed25519 signature verification failed.")


def parse_manifest_sha256(text: str) -> dict:
    out = {}
    for line in (text or "").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split()
        if len(parts) >= 2 and re.match(r"^[0-9a-fA-F]{64}$", parts[0]):
            fname = os.path.basename(parts[-1].lstrip("*./"))
            out[fname] = parts[0].lower()
    return out


def verify_slot_dir(slot_dir: Path, check_hashes: bool = True, allow_unsigned: bool = False) -> dict:
    info = {
        "valid": False,
        "version": "",
        "kernel": "",
        "built_at": "",
        "squashfs_size": 0,
        "error": "",
    }
    if not slot_dir.is_dir():
        info["error"] = "Empty slot"
        return info
    bi = slot_dir / "build-info.json"
    if bi.is_file():
        try:
            bdata = json.loads(bi.read_text(encoding="utf-8"))
            if isinstance(bdata, dict):
                info["version"] = str(bdata.get("version") or "")
                info["kernel"] = str(bdata.get("kernel") or "")
                info["built_at"] = str(bdata.get("built_at") or "")
        except Exception:
            pass
    sq = slot_dir / "filesystem.squashfs"
    if sq.is_file():
        info["squashfs_size"] = sq.stat().st_size

    missing = [f for f in REQUIRED_SLOT_FILES if not (slot_dir / f).is_file()]
    if missing:
        info["error"] = f"Missing files: {', '.join(missing)}"
        return info

    manifest_path = slot_dir / "manifest.sha256"
    expected = parse_manifest_sha256(manifest_path.read_text(encoding="utf-8", errors="ignore"))
    for req in ("vmlinuz", "initrd.img", "filesystem.squashfs", "slot.cfg"):
        if req not in expected:
            info["error"] = f"manifest.sha256 missing checksum for {req}"
            return info

    if check_hashes:
        try:
            verify_manifest_signature(manifest_path, slot_dir / "manifest.sha256.sig", allow_unsigned=allow_unsigned)
        except ValueError as exc:
            info["error"] = str(exc)
            return info
        for fname, exp_sha in expected.items():
            fp = slot_dir / fname
            if not fp.is_file():
                info["error"] = f"Missing file listed in manifest: {fname}"
                return info
            act_sha = _sha256_file(fp)
            if act_sha != exp_sha:
                info["error"] = f"SHA-256 mismatch for {fname}"
                return info

    info["valid"] = True
    return info


def get_ota_status(verify_standby_hashes: bool = False) -> dict:
    progress = get_ota_progress()
    pubkeys = load_ota_pubkeys()
    sig_fields = {
        "signature_enforced": bool(pubkeys),
        "pubkey_installed": bool(pubkeys),
        "pubkey_count": len(pubkeys),
        "pubkey_fingerprints": [k["fingerprint"] for k in pubkeys],
        "signature_policy": "fail-closed",
    }
    # Audit E-10 (was P2-3): the OTA-write fast path must not fork blkid
    # (find_boot_device) at all — serve straight from the cached snapshot.
    if _OTA_LOCK.locked() or progress.get("running"):
        cached = dict(_LAST_SLOTS_CACHE)
        return {
            "ok": True,
            "ota_supported": cached.get("ota_supported", True),
            "boot_device": cached.get("boot_device", ""),
            "running_slot": get_running_slot() or "a",
            "target_slot": cached.get("target_slot", ""),
            "active_slot": cached.get("active_slot", "a"),
            "try_slot": cached.get("try_slot", ""),
            "boot_ok": cached.get("boot_ok", True),
            "pending_confirm": cached.get("pending_confirm", False),
            "pending_reboot": cached.get("pending_reboot", False),
            "slots": cached.get("slots", {"a": {"valid": False, "error": "Updating..."}, "b": {"valid": False, "error": "Updating..."}}),
            "progress": progress,
            "layout_version": CURRENT_LAYOUT_VERSION,
            **sig_fields,
            "message": progress.get("message") or "OTA upgrade in progress...",
        }
    # Audit E-10: 10s TTL snapshot for the idle path — the OTA tab polls at
    # 1.5s, and without a cache every poll forked blkid + mounted FAT32 under
    # the global appliance lock (churning a possibly U3-suspended USB stick).
    now = time.monotonic()
    if not verify_standby_hashes and _OTA_STATUS_CACHE.get("ts") and (now - _OTA_STATUS_CACHE["ts"]) < _OTA_STATUS_TTL_SEC:
        cached = dict(_OTA_STATUS_CACHE["data"])
        cached["progress"] = progress
        return cached
    boot_dev = find_boot_device()
    running_slot = get_running_slot()

    if not boot_dev:
        return {
            "ok": True,
            "ota_supported": False,
            "boot_device": "",
            "running_slot": running_slot or "live-iso",
            "target_slot": "",
            "active_slot": "",
            "try_slot": "",
            "boot_ok": True,
            "pending_confirm": False,
            "slots": {"a": {"valid": False, "error": "N/A"}, "b": {"valid": False, "error": "N/A"}},
            "progress": progress,
            "layout_version": CURRENT_LAYOUT_VERSION,
            **sig_fields,
            "message": "Booted from legacy ISO9660 or unpartitioned media. Flash unified v4.7+ disk image to enable A/B OTA.",
        }

    running = running_slot or "a"
    target = "b" if running == "a" else "a"

    grubenv = {}
    slots = {}
    with persistence_mgr.appliance_lock():
        with mount_boot_partition("ro", device=boot_dev) as (mnt, _dev):
            ge_path = mnt / "boot" / "grub" / "grubenv"
            if ge_path.is_file():
                grubenv = parse_grubenv(ge_path.read_bytes())
            slots["a"] = verify_slot_dir(mnt / "slots" / "a", check_hashes=(verify_standby_hashes and target == "a"))
            slots["b"] = verify_slot_dir(mnt / "slots" / "b", check_hashes=(verify_standby_hashes and target == "b"))

    active_cfg = grubenv.get("active_slot", "a")
    try_slot = grubenv.get("try_slot", "")
    boot_ok = grubenv.get("boot_ok", "1") != "0"
    pending_reboot = bool(try_slot and try_slot != running and not boot_ok)
    pending_confirm = bool((try_slot == running and not boot_ok) or (active_cfg != running))
    _LAST_SLOTS_CACHE.update({
        "ota_supported": True,
        "boot_device": boot_dev,
        "target_slot": target,
        "active_slot": active_cfg,
        "try_slot": try_slot,
        "boot_ok": boot_ok,
        "pending_confirm": pending_confirm,
        "pending_reboot": pending_reboot,
        "slots": slots,
    })

    result = {
        "ok": True,
        "ota_supported": True,
        "boot_device": boot_dev,
        "running_slot": running,
        "target_slot": target,
        "active_slot": active_cfg,
        "try_slot": try_slot,
        "boot_ok": boot_ok,
        "pending_confirm": pending_confirm,
        "pending_reboot": pending_reboot,
        "slots": slots,
        "progress": progress,
        "layout_version": CURRENT_LAYOUT_VERSION,
        **sig_fields,
    }
    if not verify_standby_hashes:
        _OTA_STATUS_CACHE.update({"ts": time.monotonic(), "data": result})
    return result


# ==============================================================================
# Pure-Python Streaming GPT + FAT32 Extractor (< 8 MiB RAM)
# ==============================================================================

MAX_DECOMP_CHUNK = 1024 * 1024
MAX_OTA_UNCOMPRESSED_BYTES = 4 * 1024 * 1024 * 1024


class _DecompressingStream:
    """Streaming auto-detecting decompressor (.img, .img.gz, .img.xz, .img.zst) with bounded byte counter."""

    def __init__(self, raw_stream, total_bytes: int = 0, on_progress=None):
        self._raw = raw_stream
        self._total_bytes = int(total_bytes or 0)
        self._bytes_read = 0
        self._on_progress = on_progress
        self._last_cb = 0.0
        self._buf = bytearray()
        self._buf_off = 0
        self.pos = 0
        self._eof = False
        self._mode = "raw"
        self._decomp = None
        self._zstd_proc = None
        self._zstd_thread = None
        self._zstd_err = None
        self._uncompressed_bytes = 0

        # Peek initial bytes to detect compression format by magic bytes
        first = self._read_raw(65536)
        if not first:
            raise ValueError("Empty firmware image stream.")
        if first[:2] == b"\x1f\x8b":
            self._mode = "gzip"
            self._decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
            self._add_out(self._decomp.decompress(first, MAX_DECOMP_CHUNK))
        elif first[:6] == b"\xfd7zXZ\x00":
            self._mode = "xz"
            self._decomp = lzma.LZMADecompressor()
            self._add_out(self._decomp.decompress(first, MAX_DECOMP_CHUNK))
        elif first[:4] == b"\x28\xb5\x2f\xfd":
            if not shutil.which("zstd"):
                raise RuntimeError("zstd binary is required to decompress .img.zst images.")
            self._mode = "zstd"
            self._zstd_proc = subprocess.Popen(
                ["zstd", "-dc", "--no-check"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )

            def _feeder():
                try:
                    self._zstd_proc.stdin.write(first)
                    while True:
                        ck = self._read_raw(65536)
                        if not ck:
                            break
                        self._zstd_proc.stdin.write(ck)
                except BrokenPipeError:
                    pass
                except Exception as exc:
                    self._zstd_err = exc
                finally:
                    try:
                        self._zstd_proc.stdin.close()
                    except Exception:
                        pass

            self._zstd_thread = threading.Thread(target=_feeder, daemon=True)
            self._zstd_thread.start()
        else:
            self._mode = "raw"
            self._buf.extend(first)

    def _add_out(self, data: bytes):
        if not data:
            return
        self._uncompressed_bytes += len(data)
        if self._uncompressed_bytes > MAX_OTA_UNCOMPRESSED_BYTES:
            raise ValueError("Decompressed firmware stream exceeds 4 GiB safety cap.")
        self._buf.extend(data)

    def _read_raw(self, n: int) -> bytes:
        if self._total_bytes > 0:
            rem = self._total_bytes - self._bytes_read
            if rem <= 0:
                return b""
            n = min(n, rem)
        chunk = self._raw.read(n)
        if not chunk:
            return b""
        self._bytes_read += len(chunk)
        if self._bytes_read > MAX_OTA_STREAM_BYTES:
            raise ValueError("Firmware stream exceeds 2 GiB safety cap.")
        if self._on_progress:
            now = time.monotonic()
            if (now - self._last_cb) >= 0.4:
                self._last_cb = now
                self._on_progress(self._bytes_read, self._total_bytes)
        return chunk

    def _fill(self, need: int):
        if self._buf_off > 0:
            del self._buf[:self._buf_off]
            self._buf_off = 0
        while len(self._buf) < need and not self._eof:
            if self._mode == "zstd":
                out = self._zstd_proc.stdout.read(65536)
                if not out:
                    self._eof = True
                    if self._zstd_err:
                        raise RuntimeError(f"zstd input error: {self._zstd_err}")
                    break
                self._add_out(out)
            else:
                if self._mode == "gzip" and self._decomp.unconsumed_tail:
                    self._add_out(self._decomp.decompress(self._decomp.unconsumed_tail, MAX_DECOMP_CHUNK))
                    continue
                if self._mode == "xz" and not self._decomp.needs_input and not self._decomp.eof:
                    self._add_out(self._decomp.decompress(b"", MAX_DECOMP_CHUNK))
                    continue
                raw_ck = self._read_raw(65536)
                if not raw_ck:
                    if self._decomp is not None and self._mode == "gzip":
                        self._add_out(self._decomp.flush())
                    self._eof = True
                    break
                if self._mode == "gzip":
                    self._add_out(self._decomp.decompress(raw_ck, MAX_DECOMP_CHUNK))
                elif self._mode == "xz":
                    if not self._decomp.eof:
                        self._add_out(self._decomp.decompress(raw_ck, MAX_DECOMP_CHUNK))
                else:
                    self._buf.extend(raw_ck)

    def read_exact(self, n: int) -> bytes:
        if n <= 0:
            return b""
        avail = len(self._buf) - self._buf_off
        if avail < n:
            self._fill(n)
            avail = len(self._buf) - self._buf_off
        if avail < n:
            raise ValueError(f"Unexpected EOF in firmware image at offset {self.pos} (needed {n}, got {avail}).")
        out = bytes(self._buf[self._buf_off:self._buf_off + n])
        self._buf_off += n
        self.pos += n
        if self._buf_off >= 65536:
            del self._buf[:self._buf_off]
            self._buf_off = 0
        return out

    def skip_to(self, target_pos: int):
        if target_pos < self.pos:
            raise ValueError(f"Cannot seek backwards in streaming firmware image ({target_pos} < {self.pos}).")
        rem = target_pos - self.pos
        while rem > 0:
            step = min(rem, 65536)
            self.read_exact(step)
            rem -= step

    def close(self):
        if self._zstd_proc is not None:
            try:
                self._zstd_proc.stdout.close()
            except Exception:
                pass
            try:
                self._zstd_proc.terminate()
                self._zstd_proc.wait(timeout=3)
            except Exception:
                pass


def _decode_fat32_dir_entries(data: bytes) -> list:
    """Parse FAT32 directory entries (supporting VFAT LFN and 8.3 short names)."""
    entries = []
    lfn_parts = {}
    for off in range(0, len(data) - 31, 32):
        ent = data[off:off + 32]
        first = ent[0]
        if first == 0x00:
            break
        if first == 0xE5:
            lfn_parts.clear()
            continue
        attr = ent[11]
        if attr == 0x0F:
            seq = first & 0x1F
            chars = ent[1:11] + ent[14:26] + ent[28:32]
            decoded = chars.decode("utf-16-le", errors="ignore").split("\x00", 1)[0].rstrip("\uffff")
            lfn_parts[seq] = decoded
            continue
        if attr & 0x08:  # volume label
            lfn_parts.clear()
            continue

        if lfn_parts:
            name = "".join(lfn_parts[k] for k in sorted(lfn_parts))
            lfn_parts.clear()
        else:
            base = ent[0:8].decode("ascii", errors="ignore").rstrip(" ")
            ext = ent[8:11].decode("ascii", errors="ignore").rstrip(" ")
            name = f"{base}.{ext}" if ext else base

        if name in (".", "..") or not name:
            continue
        hi = struct.unpack_from("<H", ent, 20)[0]
        lo = struct.unpack_from("<H", ent, 26)[0]
        first_cluster = ((hi << 16) | lo) & 0x0FFFFFFF
        file_size = struct.unpack_from("<I", ent, 28)[0]
        is_dir = bool(attr & 0x10)
        entries.append({
            "name": name,
            "lower": name.lower(),
            "is_dir": is_dir,
            "first_cluster": first_cluster,
            "size": file_size,
        })
    return entries


def extract_slot_a_from_unified_stream(raw_stream, dest_dir: Path, total_bytes: int = 0, on_progress=None, on_stage=None, allow_unsigned: bool = False, allow_downgrade: bool = False) -> dict:
    """
    Stream-extract `/slots/a/{vmlinuz, initrd.img, filesystem.squashfs, slot.cfg, build-info.json, manifest.sha256}`
    directly from a unified GPT+FAT32 disk image stream (.img / .img.gz / .img.xz / .img.zst) into `dest_dir`
    using < 8 MiB RAM and verifying every extracted file against `manifest.sha256`
    (Ed25519 detached signature enforced fail-closed unless `allow_unsigned=True`).
    """
    dest_dir.mkdir(parents=True, exist_ok=True)
    stream = _DecompressingStream(raw_stream, total_bytes=total_bytes, on_progress=on_progress)
    open_files = {}
    try:
        # 1. Read MBR + GPT Header (LBA 0..1) + GPT Partition Entries (LBA 2..33)
        head = stream.read_exact(34 * 512)
        if head[512:520] != b"EFI PART":
            raise ValueError("Invalid firmware image: GPT signature ('EFI PART') not found. Upload a unified v4.7+ .img/.img.gz image.")

        part_entry_lba, num_entries, entry_size = struct.unpack_from("<QII", head, 512 + 72)
        if entry_size < 128 or num_entries == 0:
            raise ValueError("Invalid GPT partition table header.")

        entries_off = part_entry_lba * 512
        entries_total = min(num_entries, 128) * entry_size
        if entries_off + entries_total > len(head):
            extra = stream.read_exact((entries_off + entries_total) - len(head))
            head = head + extra

        p2_first_lba = 0
        p2_last_lba = 0
        for i in range(min(num_entries, 128)):
            eoff = entries_off + i * entry_size
            tguid = head[eoff:eoff + 16]
            if tguid == b"\x00" * 16:
                continue
            f_lba, l_lba = struct.unpack_from("<QQ", head, eoff + 32)
            pname = head[eoff + 56:eoff + 128].decode("utf-16-le", errors="ignore").split("\x00", 1)[0].strip()
            if tguid == GPT_EFI_TYPE_GUID or pname.upper() == BOOT_LABEL:
                p2_first_lba, p2_last_lba = f_lba, l_lba
                break
        if not p2_first_lba:
            raise ValueError(f"GPT partition table does not contain an EFI / {BOOT_LABEL} FAT32 boot partition.")

        p2_offset = p2_first_lba * 512
        p2_size = (p2_last_lba - p2_first_lba + 1) * 512

        # 2. Read FAT32 BPB at P2 start
        stream.skip_to(p2_offset)
        bpb = stream.read_exact(512)
        if bpb[510:512] != b"\x55\xaa":
            raise ValueError("Boot partition missing FAT32 boot sector signature (0x55AA).")
        bps = struct.unpack_from("<H", bpb, 11)[0]
        spc = bpb[13]
        reserved_sectors = struct.unpack_from("<H", bpb, 14)[0]
        num_fats = bpb[16]
        fat_sectors = struct.unpack_from("<I", bpb, 36)[0]
        root_cluster = struct.unpack_from("<I", bpb, 44)[0]
        if bps != 512 or spc == 0 or fat_sectors == 0 or root_cluster < 2:
            raise ValueError("Boot partition is not a valid FAT32 filesystem.")

        cluster_size = bps * spc
        fat_bytes_len = fat_sectors * bps
        if fat_bytes_len > 32 * 1024 * 1024:
            raise ValueError("FAT32 allocation table exceeds 32 MiB safety limit.")

        # 3. Read FAT1 into RAM (~2 MiB for 2048 MiB FAT32 with 4 KiB clusters)
        fat1_offset = p2_offset + reserved_sectors * bps
        stream.skip_to(fat1_offset)
        fat1 = stream.read_exact(fat_bytes_len)
        max_clusters = fat_bytes_len // 4

        def follow_chain(start_c: int) -> list:
            chain = []
            seen = set()
            c = start_c & 0x0FFFFFFF
            while 2 <= c < max_clusters and c < 0x0FFFFFF8:
                if c in seen:
                    raise ValueError("Corrupt FAT32 cluster loop detected.")
                seen.add(c)
                chain.append(c)
                nxt = struct.unpack_from("<I", fat1, c * 4)[0] & 0x0FFFFFFF
                if nxt >= 0x0FFFFFF8 or nxt == 0:
                    break
                c = nxt
            return chain

        # 4. Stream through FAT32 data clusters starting at Cluster #2
        data_offset = p2_offset + (reserved_sectors + num_fats * fat_sectors) * bps
        stream.skip_to(data_offset)
        total_data_clusters = max(0, (p2_offset + p2_size - data_offset) // cluster_size)

        dir_buffers = {}
        dir_watchers = {}  # cluster -> (dir_key, total_clusters_in_dir)
        file_watchers = {}  # cluster -> (filename, seq_idx)
        file_meta = {}
        slots_a_parsed = False

        def register_dir(dir_key: str, start_c: int, cur_c: int):
            ch = follow_chain(start_c)
            if not ch:
                raise ValueError(f"Empty FAT32 directory chain for {dir_key}")
            if min(ch) < cur_c:
                raise ValueError(f"Directory {dir_key} clusters appear out of stream order; rebuild image cleanly.")
            dir_buffers[dir_key] = bytearray()
            for idx, c in enumerate(ch):
                dir_watchers[c] = (dir_key, idx == len(ch) - 1)

        register_dir("root", root_cluster, 2)

        def handle_completed_dir(dir_key: str, raw_dir: bytes, cur_c: int):
            nonlocal slots_a_parsed
            ents = _decode_fat32_dir_entries(raw_dir)
            if dir_key == "root":
                slots_ent = next((e for e in ents if e["is_dir"] and e["lower"] == "slots"), None)
                if not slots_ent:
                    raise ValueError("Firmware image FAT32 partition does not contain /slots/ directory.")
                register_dir("slots", slots_ent["first_cluster"], cur_c + 1)
            elif dir_key == "slots":
                a_ent = next((e for e in ents if e["is_dir"] and e["lower"] == "a"), None)
                if not a_ent:
                    raise ValueError("Firmware image FAT32 partition does not contain /slots/a/ directory.")
                register_dir("slots/a", a_ent["first_cluster"], cur_c + 1)
            elif dir_key == "slots/a":
                found_map = {e["lower"]: e for e in ents if not e["is_dir"] and e["lower"] in ALL_SLOT_FILES}
                missing = [f for f in REQUIRED_SLOT_FILES if f not in found_map]
                if missing:
                    raise ValueError(f"Firmware image /slots/a/ missing required files: {', '.join(missing)}")
                for fname, ent in found_map.items():
                    ch = follow_chain(ent["first_cluster"]) if ent["size"] > 0 else []
                    if ch and min(ch) <= cur_c:
                        raise ValueError(f"File /slots/a/{fname} clusters precede directory cluster; cannot stream.")
                    fp = dest_dir / fname
                    fh = fp.open("wb")
                    open_files[fname] = fh
                    file_meta[fname] = {
                        "path": fp,
                        "size": ent["size"],
                        "expected_chunks": len(ch),
                        "received_chunks": 0,
                        "monotonic": all(ch[i] < ch[i + 1] for i in range(len(ch) - 1)),
                        "sha": hashlib.sha256(),
                    }
                    for seq_i, cl in enumerate(ch):
                        file_watchers[cl] = (fname, seq_i)
                slots_a_parsed = True

        for cur_cluster in range(2, total_data_clusters + 2):
            if slots_a_parsed and all(m["received_chunks"] >= m["expected_chunks"] for m in file_meta.values()):
                break
            if not dir_watchers and not file_watchers:
                break

            target_c_offset = data_offset + (cur_cluster - 2) * cluster_size
            if cur_cluster in dir_watchers:
                stream.skip_to(target_c_offset)
                cdata = stream.read_exact(cluster_size)
                dkey, is_last = dir_watchers.pop(cur_cluster)
                dir_buffers[dkey].extend(cdata)
                if is_last:
                    raw_d = bytes(dir_buffers.pop(dkey))
                    handle_completed_dir(dkey, raw_d, cur_cluster)
            elif cur_cluster in file_watchers:
                stream.skip_to(target_c_offset)
                cdata = stream.read_exact(cluster_size)
                fname, seq_i = file_watchers.pop(cur_cluster)
                meta = file_meta[fname]
                fh = open_files[fname]
                offset_in_file = seq_i * cluster_size
                remain = max(0, meta["size"] - offset_in_file)
                slice_bytes = cdata[:min(len(cdata), remain)]
                if meta["monotonic"]:
                    fh.write(slice_bytes)
                    meta["sha"].update(slice_bytes)
                else:
                    fh.seek(offset_in_file)
                    fh.write(slice_bytes)
                meta["received_chunks"] += 1

        if not slots_a_parsed:
            raise ValueError("Failed to locate /slots/a/ inside uploaded firmware image.")

        # Flush & fsync every extracted file (report granular progress for slower USB/eMMC drives)
        flush_items = list(open_files.items())
        for idx_f, (fname, fh) in enumerate(flush_items, start=1):
            if on_stage:
                pct = 66 + int((idx_f - 1) * 18 / max(1, len(flush_items)))
                sz_mb = (file_meta.get(fname, {}).get("size", 0)) / (1024 * 1024)
                sz_lbl = f" ({sz_mb:.1f} MiB)" if sz_mb >= 1.0 else ""
                on_stage("flushing", pct, f"Flushing {fname}{sz_lbl} to boot storage ({idx_f}/{len(flush_items)})...")
            fh.flush()
            os.fsync(fh.fileno())
            fh.close()
            del open_files[fname]
        if on_stage:
            on_stage("flushing", 84, "Syncing staging directory metadata...")
        _fsync_dir(dest_dir)

        # Verify all files against extracted manifest.sha256
        if on_stage:
            on_stage("verifying", 86, "Verifying SHA-256 checksums of extracted slot files...")
        manifest_path = dest_dir / "manifest.sha256"
        expected = parse_manifest_sha256(manifest_path.read_text(encoding="utf-8", errors="ignore"))
        for req in ("vmlinuz", "initrd.img", "filesystem.squashfs", "slot.cfg"):
            if req not in expected:
                raise ValueError(f"Firmware manifest.sha256 missing required entry '{req}'.")

        verified_files = {}
        exp_items = list(expected.items())
        for idx_v, (fname, exp_sha) in enumerate(exp_items, start=1):
            fp = dest_dir / fname
            if not fp.is_file():
                raise ValueError(f"Extracted firmware missing '{fname}' listed in manifest.sha256.")
            meta = file_meta.get(fname)
            act_sha = meta["sha"].hexdigest().lower() if (meta and meta["monotonic"]) else _sha256_file(fp)
            if act_sha != exp_sha:
                raise ValueError(
                    f"SHA-256 verification failed for '{fname}' (expected {exp_sha[:16]}..., got {act_sha[:16]}...)."
                )
            verified_files[fname] = {"size": fp.stat().st_size, "sha256": act_sha}
            if on_stage:
                on_stage("verifying", 86 + int(idx_v * 5 / max(1, len(exp_items))), f"Verified SHA-256 ({idx_v}/{len(exp_items)}): {fname}")

        sig_res = verify_manifest_signature(
            dest_dir / "manifest.sha256", dest_dir / "manifest.sha256.sig", allow_unsigned=allow_unsigned
        )

        build_info = {}
        bi_path = dest_dir / "build-info.json"
        if bi_path.is_file():
            try:
                build_info = json.loads(bi_path.read_text(encoding="utf-8"))
            except Exception:
                pass
        try:
            img_layout = int(build_info.get("layout_version", 1))
        except (TypeError, ValueError):
            img_layout = 1
        if img_layout > CURRENT_LAYOUT_VERSION:
            raise ValueError(
                f"Firmware requires disk layout v{img_layout} (host supports v{CURRENT_LAYOUT_VERSION}); full disk re-flash is required."
            )

        # M3: fail-closed version downgrade gate — raised before the caller
        # replaces the standby slot or writes grubenv Try-Once.
        target_ver = str(build_info.get("version") or "unknown")
        current_ver = appinfo.get_raw_version()
        is_downgrade = compare_versions(target_ver, current_ver) == -1
        if is_downgrade and not allow_downgrade:
            raise DowngradeRequiredError(
                f"Target firmware {target_ver} is older than running {current_ver}; explicit downgrade confirmation is required.",
                current_version=current_ver,
                target_version=target_ver,
            )

        return {
            "ok": True,
            "version": str(build_info.get("version") or "unknown"),
            "is_downgrade": is_downgrade,
            "kernel": str(build_info.get("kernel") or ""),
            "built_at": str(build_info.get("built_at") or ""),
            "layout_version": img_layout,
            "signature": sig_res,
            "files": verified_files,
            "bytes_read": stream._bytes_read,
        }
    finally:
        for fh in open_files.values():
            try:
                fh.close()
            except Exception:
                pass
        stream.close()


# ==============================================================================
# High-Level OTA Actions (Stream Upload, URL Pull, Confirm, Switch Slot)
# ==============================================================================

def install_ota_from_stream(raw_stream, total_bytes: int = 0, source_label: str = "upload", allow_unsigned: bool = False, allow_downgrade: bool = False) -> dict:
    boot_dev = find_boot_device()
    if not boot_dev:
        raise RuntimeError(
            f"Boot partition LABEL={BOOT_LABEL} not found. Flash the unified v4.7+ disk image to enable A/B OTA."
        )
    running = get_running_slot() or "a"
    target = "b" if running == "a" else "a"

    if not _OTA_LOCK.acquire(blocking=False):
        raise RuntimeError("An OTA upgrade is already in progress.")

    try:
        _set_ota_state(
            running=True,
            state="installing",
            phase="extracting",
            progress_pct=2,
            bytes_read=0,
            total_bytes=int(total_bytes or 0),
            target_slot=target,
            version="",
            message=f"Streaming unified firmware ({source_label}) into Slot {target.upper()}...",
        )

        def _prog(read_b, tot_b):
            pct = min(65, int((read_b * 60) / tot_b) + 5) if tot_b > 0 else 35
            mb_r = read_b / (1024 * 1024)
            mb_t = tot_b / (1024 * 1024) if tot_b > 0 else 0
            msg_p = (
                f"Extracting firmware into Slot {target.upper()} ({mb_r:.1f} / {mb_t:.1f} MiB)..."
                if mb_t > 0
                else f"Extracting firmware into Slot {target.upper()} ({mb_r:.1f} MiB)..."
            )
            _set_ota_state(phase="extracting", bytes_read=read_b, total_bytes=tot_b, progress_pct=pct, message=msg_p)

        def _stage(phase_name, pct, msg_s):
            _set_ota_state(phase=phase_name, progress_pct=pct, message=msg_s)

        with persistence_mgr.appliance_lock():
            with mount_boot_partition("rw", device=boot_dev) as (mnt, dev):
                st = os.statvfs(str(mnt))
                free_mb = (st.f_bavail * st.f_frsize) // (1024 * 1024)
                slots_root = mnt / "slots"
                slots_root.mkdir(parents=True, exist_ok=True)
                target_dir = slots_root / target
                staging_dir = slots_root / f".{target}.staging"
                if staging_dir.exists():
                    shutil.rmtree(staging_dir, ignore_errors=True)
                # Staging is extracted before the old target slot is deleted.
                # Audit A-24: 380 -> 420 MiB headroom (vmlinuz+initrd+squashfs
                # staging plus FAT32 cluster slack on larger firmware builds).
                if free_mb < 420:
                    raise RuntimeError(
                        f"Insufficient free space on {dev} ({BOOT_LABEL}): {free_mb} MiB free, need >= 420 MiB for atomic staging."
                    )

                try:
                    info = extract_slot_a_from_unified_stream(
                        raw_stream, staging_dir, total_bytes=total_bytes, on_progress=_prog, on_stage=_stage,
                        allow_unsigned=allow_unsigned, allow_downgrade=allow_downgrade,
                    )
                except Exception:
                    shutil.rmtree(staging_dir, ignore_errors=True)
                    raise

                _set_ota_state(
                    phase="switching",
                    progress_pct=93,
                    bytes_read=info["bytes_read"],
                    version=info["version"],
                    message=f"Replacing Slot {target.upper()} ({info['version']}) & arming GRUB Try-Once...",
                )

                # Replace inactive target slot atomically and update grubenv Try-Once
                if target_dir.exists():
                    shutil.rmtree(target_dir)
                os.replace(staging_dir, target_dir)
                _fsync_dir(slots_root)

                ge_path = mnt / "boot" / "grub" / "grubenv"
                ge = parse_grubenv(ge_path.read_bytes()) if ge_path.is_file() else {}
                ge["active_slot"] = ge.get("active_slot") or running
                ge["try_slot"] = target
                ge["boot_ok"] = "0"
                write_grubenv_atomic(ge_path, ge)

                _set_ota_state(
                    phase="unmounting",
                    progress_pct=97,
                    version=info["version"],
                    message=f"Syncing boot partition {dev} and safely unmounting...",
                )

        msg = (
            f"Staged {info['version']} into Slot {target.upper()} (SHA-256 verified) and armed Try-Once boot. "
            f"Reboot to test; auto-rolls back to Slot {running.upper()} on failure."
        )
        _set_ota_state(running=False, state="staged", phase="done", progress_pct=100, version=info["version"], message=msg)
        return {
            "ok": True,
            "target_slot": target,
            "running_slot": running,
            "version": info["version"],
            "kernel": info["kernel"],
            "built_at": info["built_at"],
            "files": info["files"],
            "is_downgrade": bool(info.get("is_downgrade")),
            "message": msg,
        }
    except Exception as exc:
        _set_ota_state(running=False, state="error", phase="error", message=str(exc))
        raise
    finally:
        _OTA_LOCK.release()


def _check_ota_url_host(url: str, allow_insecure: bool = False):
    """P1-1 hardening: OTA firmware URLs are https-only and must not resolve to
    loopback/link-local/multicast/unspecified/reserved or (by default) private
    RFC1918/ULA/CGNAT addresses. `allow_insecure=True` (expert escape hatch) may
    relax the scheme and private-address rules, but the hard blocks always apply.
    """
    import ipaddress
    import socket
    import urllib.parse

    parts = urllib.parse.urlsplit(url)
    if allow_insecure:
        allowed_schemes = ("http", "https")
    else:
        allowed_schemes = ("https",)
    if parts.scheme not in allowed_schemes:
        if parts.scheme == "http" and not allow_insecure:
            raise ValueError(
                f"OTA URL must use https:// (got http://{parts.hostname or ''}/); "
                "for a trusted LAN source tick 'Allow LAN HTTP / private sources' in the Web UI."
            )
        raise ValueError("URL must use https://" + (" or http://" if allow_insecure else ""))
    host = parts.hostname
    if not host:
        raise ValueError("URL has no hostname.")
    try:
        infos = socket.getaddrinfo(host, parts.port or (443 if parts.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise ValueError(f"Cannot resolve OTA host {host}: {exc}")
    for info in infos:
        addr = info[4][0].split("%", 1)[0]
        ip = ipaddress.ip_address(addr)
        if getattr(ip, "ipv4_mapped", None) is not None:
            ip = ip.ipv4_mapped
        if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip.is_reserved:
            raise ValueError(f"OTA URL host {host} resolves to a blocked address ({ip}).")
        if ip.is_private and not allow_insecure:
            raise ValueError(
                f"OTA URL host {host} resolves to a private address ({ip}); "
                "for a trusted LAN OTA server tick 'Allow LAN HTTP / private sources' in the Web UI."
            )


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, allow_insecure: bool = False):
        super().__init__()
        self.allow_insecure = bool(allow_insecure)

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _check_ota_url_host(newurl, allow_insecure=self.allow_insecure)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def install_ota_from_url_async(url: str, allow_insecure_url: bool = False, allow_unsigned: bool = False, allow_downgrade: bool = False) -> dict:
    clean_url = str(url or "").strip()
    if not re.match(r"^https?://\S+$", clean_url):
        raise ValueError("URL must start with http:// or https://")
    _check_ota_url_host(clean_url, allow_insecure=allow_insecure_url)
    if get_ota_progress().get("running"):
        raise RuntimeError("An OTA upgrade is already in progress.")
    if not find_boot_device():
        raise RuntimeError(
            f"Boot partition LABEL={BOOT_LABEL} not found. Flash the unified v4.7+ disk image to enable A/B OTA."
        )

    def _worker():
        try:
            req = urllib.request.Request(clean_url, headers={"User-Agent": appinfo.user_agent()})
            opener = urllib.request.build_opener(_SafeRedirectHandler(allow_insecure=allow_insecure_url))
            with opener.open(req, timeout=300) as resp:
                cl = int(resp.headers.get("Content-Length") or 0)
                install_ota_from_stream(resp, total_bytes=cl, source_label="url", allow_unsigned=allow_unsigned, allow_downgrade=allow_downgrade)
        except DowngradeRequiredError as exc:
            # M3: surface the downgrade confirmation requirement to the UI poller.
            _set_ota_state(
                running=False,
                state="error",
                phase="error",
                message=f"URL OTA failed: {exc}",
                error_code="DOWNGRADE_CONFIRM_REQUIRED",
                current_version=exc.current_version,
                target_version=exc.target_version,
            )
        except Exception as exc:
            _set_ota_state(running=False, state="error", phase="error", message=f"URL OTA failed: {exc}")

    threading.Thread(target=_worker, daemon=True).start()
    return {"ok": True, "message": f"Started streaming OTA download from {clean_url}."}


def confirm_current_slot() -> dict:
    boot_dev = find_boot_device()
    if not boot_dev:
        return {"ok": True, "changed": False, "rolled_back": False, "message": "No APPLIANCE boot partition (legacy ISO); skipped."}
    running = get_running_slot() or "a"
    with persistence_mgr.appliance_lock():
        # Audit E-01 (was P2-2): read grubenv READ-ONLY first. The steady-state
        # "nothing to confirm" path must never touch fsck.vfat / rw-mount the
        # boot partition — that contradicts the read-only wear-protection design
        # and slowed every single boot.
        with mount_boot_partition("ro", device=boot_dev) as (mnt, _dev):
            ge_path = mnt / "boot" / "grub" / "grubenv"
            ge = parse_grubenv(ge_path.read_bytes()) if ge_path.is_file() else {}
            if ge.get("active_slot") == running and ge.get("boot_ok") == "1" and not ge.get("try_slot"):
                return {"ok": True, "changed": False, "active_slot": running, "rolled_back": False, "message": f"Slot {running.upper()} already confirmed."}
        # Only an actual promotion needs the read-write mount (+ fsck.vfat).
        with mount_boot_partition("rw", device=boot_dev) as (mnt, dev):
            ge_path = mnt / "boot" / "grub" / "grubenv"
            ge = parse_grubenv(ge_path.read_bytes()) if ge_path.is_file() else {}
            # M2: GRUB clears try_slot when arming a Try-Once boot, so a failed
            # new-slot boot lands back on active_slot with boot_ok still "0" —
            # that combination means GRUB already rolled back to the golden slot.
            rolled_back = bool(
                ge.get("boot_ok") == "0"
                and running == ge.get("active_slot")
                and not ge.get("try_slot")
            )
            ge["active_slot"] = running
            ge["try_slot"] = ""
            ge["boot_ok"] = "1"
            write_grubenv_atomic(ge_path, ge)
    invalidate_ota_status_cache()
    return {
        "ok": True,
        "changed": True,
        "active_slot": running,
        "rolled_back": rolled_back,
        "message": f"Confirmed Slot {running.upper()} as permanent active boot slot on {dev}.",
    }


def switch_to_standby_slot(target_slot: str = "", allow_unsigned: bool = False) -> dict:
    boot_dev = find_boot_device()
    if not boot_dev:
        raise RuntimeError(f"Boot partition LABEL={BOOT_LABEL} not found.")
    running = get_running_slot() or "a"
    target = str(target_slot or "").strip().lower() or ("b" if running == "a" else "a")
    if target not in ("a", "b"):
        raise ValueError("Target slot must be 'a' or 'b'.")
    if target == running:
        raise ValueError(f"Slot {target.upper()} is already the currently running slot.")

    with persistence_mgr.appliance_lock():
        with mount_boot_partition("rw", device=boot_dev) as (mnt, _dev):
            check = verify_slot_dir(mnt / "slots" / target, check_hashes=True, allow_unsigned=allow_unsigned)
            if not check["valid"]:
                raise ValueError(f"Slot {target.upper()} is not bootable: {check['error']}")
            ge_path = mnt / "boot" / "grub" / "grubenv"
            ge = parse_grubenv(ge_path.read_bytes()) if ge_path.is_file() else {}
            ge["active_slot"] = running
            ge["try_slot"] = target
            ge["boot_ok"] = "0"
            write_grubenv_atomic(ge_path, ge)

    invalidate_ota_status_cache()
    return {
        "ok": True,
        "target_slot": target,
        "version": check["version"],
        "message": f"Armed Try-Once switch to Slot {target.upper()} ({check['version'] or 'verified'}). Reboot to activate.",
    }
