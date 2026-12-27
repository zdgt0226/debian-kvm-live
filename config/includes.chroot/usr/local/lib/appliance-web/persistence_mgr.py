"""
Focused three-tier manifest persistence & streaming USB backup manager (v4 / schema v2).

USB layout on LABEL=persistence (ext4, unmounted during normal operation):
  /v2/state.tar.gz (+ .prev, .sha256)  -- Tier 1 manual golden config (same as Web export/import)
  /v2/cache.tar.gz (+ .prev, .sha256)  -- Tier 2 weekly validated dynamic rules/subscriptions
  /v2/images/*.{img,qcow2,raw,vmdk} (+ .prev, .sha256) -- Tier 3 VM disk templates
  /v2/bin/* (+ .sha256)                -- Tier 3 runtime binaries (e.g. GitHub Release mirage-rs)

All USB mutations are serialized via /run/appliance.lock (fcntl.flock) and use
write .tmp -> fsync -> rotate .prev -> atomic rename -> sync -> umount.
"""

import contextlib
import fcntl
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import socket
import subprocess
import tarfile
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
import applog

import pm_boot
applog


log = applog.get_logger(__name__)

ROOT_DIR = Path("/")

APP_CONF_DIR = Path("/etc/appliance")

MANIFEST_FILE = APP_CONF_DIR / "persist.manifest"

CRED_SHADOW = APP_CONF_DIR / "credentials.shadow"

AUTOSTART_JSON = APP_CONF_DIR / "autostart.json"

USB_PM_JSON = APP_CONF_DIR / "usb-pm.json"

USB_PM_ERR_PATTERNS = (
    "reset superspeed",
    "reset high-speed",
    "usb disconnect",
    "device not accepting address",
    "device descriptor read",
    "rejecting i/o",
    "offline device",
    "i/o error",
    "blk_update_request",
    "timed out",
    "xhci_hcd",
)

LOCK_FILE = Path("/run/appliance.lock")

CONFIG_LOCK_FILE = Path("/run/appliance-config.lock")

LAST_SAVED_FILE = Path("/run/appliance-last-saved.json")

# M3: volatile /run cache of P3 (LABEL=persistence) usage, refreshed only while
# mount_persistence() legitimately has the stick mounted (save/restore windows).
# read_storage_stats() merges it without ever mounting the USB stick itself.
P3_USAGE_CACHE_FILE = Path("/run/appliance-p3-usage.json")

BOOT_STATUS_FILE = Path("/run/appliance-boot-status.json")

RAM_VM_DIR = Path("/run/vm")

PRELOAD_STATUS_FILE = Path("/run/appliance-preload-status.json")

USER_BIN_DIR = Path("/usr/local/bin")

USB_MNT_DIR = Path("/run/appliance-persist-mnt")

MAX_STATE_UPLOAD_BYTES = 16 * 1024 * 1024

MAX_BACKUP_BUNDLE_UPLOAD_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB cap when backup bundle includes VM images

MAX_TAR_MEMBERS = 2000

MAX_TAR_UNCOMPRESSED_BYTES = 64 * 1024 * 1024

USB_HISTORY_KEEP = 8

ALLOWED_IMAGE_EXTS = {".img", ".qcow2", ".raw", ".vmdk"}

_CONFIG_THREAD_LOCK = threading.Lock()

_CONFIG_LOCK_LOCAL = threading.local()

DEFAULT_MANIFEST = {
    "schema_version": 2,
    "tier1_paths": [
        "etc/appliance/initialized",
        "etc/appliance/credentials.shadow",
        "etc/appliance/network.json",
        "etc/appliance/autostart.json",
        "etc/appliance/firewall.json",
        "etc/appliance/wireguard.json",
        "etc/appliance/ethtool.json",
        "etc/appliance/bird-routes.json",
        "etc/appliance/remote-backup.json",
        "etc/appliance/usb-pm.json",
        "etc/appliance/devices.json",
        "etc/appliance/log-policy.json",
        "etc/appliance/alerts.json",
        "etc/appliance/plugins.json",
        "etc/appliance/plugins",
        "etc/appliance/apt-mirror.json",
        "etc/apt/sources.list",
        "etc/appliance/tls",
        "etc/appliance/ota-pubkey.pem",
        "etc/sysctl.d/99-appliance-forwarding.conf",
        "etc/sysctl.d/99-appliance-net.conf",
        "etc/appliance/proxy/profile.json",
        "etc/appliance/proxy/ss-share.json",
        "etc/appliance/proxy/sing-box",
        "etc/appliance/proxy/mirage-rs",
        "etc/hostname",
        "etc/hosts",
        "etc/machine-id",
        "etc/ssh/ssh_host_ed25519_key",
        "etc/ssh/ssh_host_ed25519_key.pub",
        "etc/ssh/ssh_host_rsa_key",
        "etc/ssh/ssh_host_rsa_key.pub",
        "etc/ssh/ssh_host_ecdsa_key",
        "etc/ssh/ssh_host_ecdsa_key.pub",
        "etc/ssh/sshd_config.d/10-appliance-init.conf",
        "root/.ssh/authorized_keys",
        "root/.ssh/known_hosts",
        "etc/appliance/rsync-ssh",
        "etc/live/config.conf.d/99-appliance-noautologin.conf",
        "etc/systemd/network",
        "etc/wireguard",
        "etc/nftables.conf",
        "etc/bird/bird.conf",
        "etc/libvirt/qemu",
    ],
    "tier1_excludes": [
        "etc/appliance/.boot-status.json",
        "etc/appliance/proxy/dynamic",
        "etc/systemd/network/99-appliance-default-dhcp.network",
        "etc/libvirt/qemu/autostart",
        "etc/libvirt/qemu/networks",
    ],
    "tier2_paths": [
        "etc/bird/nchnroutes.conf",
        "etc/appliance/proxy/dynamic",
    ],
}

def _run(cmd, timeout=60):
    return subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)

def load_manifest():
    if MANIFEST_FILE.is_file():
        try:
            data = json.loads(MANIFEST_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("tier1_paths"), list):
                return data
        except Exception as exc:
            log.warning("Corrupt persist.manifest, using built-in defaults: %s", exc)
    return dict(DEFAULT_MANIFEST)

def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def _is_excluded(rel_path: str, excludes: list) -> bool:
    rel = rel_path.strip("/")
    for ex in excludes:
        ex_clean = ex.strip("/")
        if rel == ex_clean or rel.startswith(ex_clean + "/"):
            return True
    return False

def _is_allowed_path(rel_path: str, allowed_roots: list, excludes: list) -> bool:
    rel = rel_path.strip("/")
    if not rel or rel.startswith("/") or ".." in Path(rel).parts:
        return False
    if _is_excluded(rel, excludes):
        return False
    for root in allowed_roots:
        r_clean = root.strip("/")
        if rel == r_clean or rel.startswith(r_clean + "/"):
            return True
    return False

def _collect_manifest_files(paths: list, excludes: list, root_dir: Path = ROOT_DIR) -> list:
    collected = []
    seen = set()
    for rel in paths:
        rel_clean = rel.strip("/")
        if _is_excluded(rel_clean, excludes):
            continue
        full = root_dir / rel_clean
        if not full.exists() or full.is_symlink():
            continue
        if full.is_file():
            if rel_clean not in seen:
                seen.add(rel_clean)
                collected.append((rel_clean, full))
        elif full.is_dir():
            for dirpath, dirnames, filenames in os.walk(full, followlinks=False):
                dp = Path(dirpath)
                rel_dir = dp.relative_to(root_dir).as_posix()
                if _is_excluded(rel_dir, excludes):
                    dirnames[:] = []
                    continue
                dirnames[:] = [
                    d for d in sorted(dirnames)
                    if not (dp / d).is_symlink() and not _is_excluded(f"{rel_dir}/{d}", excludes)
                ]
                for fn in sorted(filenames):
                    fp = dp / fn
                    if fp.is_symlink() or not fp.is_file():
                        continue
                    rel_f = fp.relative_to(root_dir).as_posix()
                    if _is_excluded(rel_f, excludes) or rel_f in seen:
                        continue
                    seen.add(rel_f)
                    collected.append((rel_f, fp))
    collected.sort(key=lambda x: x[0])
    return collected

def sync_credentials_shadow(shadow_path: Path = Path("/etc/shadow"), cred_path: Path = CRED_SHADOW):
    """Extract live root password hash from /etc/shadow into /etc/appliance/credentials.shadow (0600)."""
    if not shadow_path.is_file():
        return False
    for line in shadow_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        if line.startswith("root:"):
            parts = line.split(":")
            pw_hash = parts[1] if len(parts) > 1 else ""
            if pw_hash and pw_hash not in ("*", "!", "!*", "!!"):
                cred_path.parent.mkdir(parents=True, exist_ok=True)
                tmp = cred_path.with_suffix(".shadow.tmp")
                tmp.write_text(f"root:{pw_hash}\n", encoding="utf-8")
                os.chmod(tmp, 0o600)
                os.replace(tmp, cred_path)
                os.chmod(cred_path, 0o600)
                return True
    return False

def compute_tier_digests(tier: str = "tier1", root_dir: Path = ROOT_DIR) -> dict:
    manifest = load_manifest()
    paths = manifest.get("tier1_paths" if tier == "tier1" else "tier2_paths", [])
    excludes = manifest.get("tier1_excludes", []) if tier == "tier1" else []
    digests = {}
    for rel, fp in _collect_manifest_files(paths, excludes, root_dir=root_dir):
        try:
            digests[rel] = _sha256_file(fp)
        except OSError:
            continue
    return digests

def write_last_saved_snapshot(root_dir: Path = ROOT_DIR, snapshot_file: Path = LAST_SAVED_FILE):
    with config_lock():
        digests = compute_tier_digests("tier1", root_dir=root_dir)
        snapshot_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = snapshot_file.parent / f".{snapshot_file.name}.tmp"
        tmp.write_text(
            json.dumps(
                {"updated_at": datetime.now(timezone.utc).isoformat(), "files": digests},
                indent=2,
                sort_keys=True,
            ) + "\n",
            encoding="utf-8",
        )
        os.replace(tmp, snapshot_file)
    return digests

def unsaved_diff(root_dir: Path = ROOT_DIR, snapshot_file: Path = LAST_SAVED_FILE) -> dict:
    current = compute_tier_digests("tier1", root_dir=root_dir)
    saved = {}
    if snapshot_file.is_file():
        try:
            raw = json.loads(snapshot_file.read_text(encoding="utf-8"))
            saved = raw.get("files", {}) if isinstance(raw, dict) else {}
        except Exception:
            saved = {}
    added = sorted(k for k in current if k not in saved)
    removed = sorted(k for k in saved if k not in current)
    modified = sorted(k for k in current if k in saved and current[k] != saved[k])
    return {
        "has_unsaved": bool(added or removed or modified),
        "added": added,
        "removed": removed,
        "modified": modified,
        "count": len(added) + len(removed) + len(modified),
    }

def load_autostart() -> dict:
    base = {"vms": [], "wg_clients": [], "proxy_engine": ""}
    if AUTOSTART_JSON.is_file():
        try:
            data = json.loads(AUTOSTART_JSON.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                base["vms"] = sorted({str(x).strip() for x in (data.get("vms") or []) if str(x).strip()})
                base["wg_clients"] = sorted({str(x).strip() for x in (data.get("wg_clients") or []) if str(x).strip()})
                base["proxy_engine"] = str(data.get("proxy_engine") or "").strip()
        except Exception as exc:
            log.warning("Corrupt autostart.json, autostart disabled: %s", exc)
    return base

def save_autostart(data: dict):
    clean = {
        "vms": sorted({str(x).strip() for x in (data.get("vms") or []) if str(x).strip()}),
        "wg_clients": sorted({str(x).strip() for x in (data.get("wg_clients") or []) if str(x).strip()}),
        "proxy_engine": str(data.get("proxy_engine") or "").strip(),
    }
    with config_lock():
        APP_CONF_DIR.mkdir(parents=True, exist_ok=True)
        tmp = AUTOSTART_JSON.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(clean, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, AUTOSTART_JSON)
    return clean

@contextlib.contextmanager
def config_lock(timeout: float = 30.0):
    """Cross-thread + cross-process re-entrant flock for /etc/appliance config mutations."""
    depth = getattr(_CONFIG_LOCK_LOCAL, "depth", 0)
    if depth > 0:
        _CONFIG_LOCK_LOCAL.depth = depth + 1
        try:
            yield
        finally:
            _CONFIG_LOCK_LOCAL.depth = depth
        return

    deadline = time.monotonic() + timeout
    if not _CONFIG_THREAD_LOCK.acquire(timeout=timeout):
        raise TimeoutError("Timed out waiting for config thread lock")

    lock_path = CONFIG_LOCK_FILE
    try:
        try:
            lock_path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        except OSError:
            lock_path = Path(tempfile.gettempdir()) / "appliance-config.lock"
            fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    except Exception:
        _CONFIG_THREAD_LOCK.release()
        raise

    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"Timed out waiting for {lock_path}")
                time.sleep(0.05)
        _CONFIG_LOCK_LOCAL.depth = 1
        try:
            yield
        finally:
            _CONFIG_LOCK_LOCAL.depth = 0
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
            _CONFIG_THREAD_LOCK.release()

@contextlib.contextmanager
def appliance_lock(timeout: float = 30.0):
    LOCK_FILE.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(LOCK_FILE), os.O_CREAT | os.O_RDWR, 0o600)
    deadline = time.monotonic() + timeout
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TimeoutError("Timed out waiting for /run/appliance.lock")
                time.sleep(0.1)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

class ConfigRevisionConflict(Exception):
    """Raised when a write carries an ``expected_revision`` that no longer
    matches the on-disk config (another session wrote it first). Same
    If-Match semantics as :class:`gw_profile.ProfileRevisionConflict`:
    carries the current revision so the API layer can answer 409 and the
    UI can reload, let the user review, and retry."""

    def __init__(self, current_revision: str, resource: str = ""):
        super().__init__(
            f"config revision conflict ({resource or 'config'}; current revision: {current_revision})"
        )
        self.revision = current_revision
        self.resource = resource


def config_file_revision(path) -> str:
    """16-hex revision token of a config file (first 16 chars of the sha256
    over the raw bytes). Missing file -> fixed ``"absent"`` token."""
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()[:16]
    except OSError:
        return "absent"


def check_expected_revision(path, expected: str, resource: str = "") -> None:
    """If-Match guard for config writes. ``expected`` empty/None -> no-op
    (legacy callers stay compatible); otherwise the on-disk revision must
    match or :class:`ConfigRevisionConflict` is raised. Call inside
    ``config_lock()`` before writing so check-then-write stays atomic."""
    expected = str(expected or "").strip()
    if not expected:
        return
    current = config_file_revision(path)
    if expected != current:
        raise ConfigRevisionConflict(current, resource)


def find_persistence_device() -> str:
    r = _run(["blkid", "-L", "persistence"], timeout=10)
    if r.returncode == 0 and r.stdout.strip():
        return r.stdout.strip()
    by_label = Path("/dev/disk/by-label/persistence")
    if by_label.exists():
        return str(by_label.resolve())
    return ""

def _write_p3_usage_cache(device: str, used: int, avail: int, total: int) -> None:
    """M3: best-effort atomic write of P3 usage to the volatile /run cache."""
    payload = {
        "device": str(device or ""),
        "used_mb": round(used / (1024 * 1024), 1),
        "avail_mb": round(avail / (1024 * 1024), 1),
        "total_mb": round(total / (1024 * 1024), 1),
        "used_pct": round((used / total) * 100.0, 1) if total else 0.0,
        "updated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    try:
        P3_USAGE_CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
        tmp = P3_USAGE_CACHE_FILE.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(tmp, P3_USAGE_CACHE_FILE)
    except OSError:
        pass

@contextlib.contextmanager
def mount_persistence(mode: str = "ro"):
    dev = find_persistence_device()
    if not dev:
        raise RuntimeError("USB partition LABEL=persistence not found.")
    USB_MNT_DIR.mkdir(parents=True, exist_ok=True)
    r = _run(["mount", "-t", "ext4", "-o", mode, dev, str(USB_MNT_DIR)], timeout=20)
    if r.returncode != 0:
        raise RuntimeError(f"Failed to mount {dev} ({mode}): {r.stderr.strip()}")
    try:
        # M3: piggyback the already-mounted P3 filesystem to refresh the volatile
        # /run usage cache (statvfs on the existing mount; never adds a mount).
        try:
            st = os.statvfs(str(USB_MNT_DIR))
            total = st.f_blocks * st.f_frsize
            avail = st.f_bavail * st.f_frsize
            used = max(0, total - st.f_bfree * st.f_frsize)
            _write_p3_usage_cache(dev, used, avail, total)
        except OSError:
            pass
        yield USB_MNT_DIR, dev
    finally:
        if mode == "rw":
            os.sync()
        unmounted = False
        for _ in range(5):
            u = _run(["umount", str(USB_MNT_DIR)], timeout=15)
            if u.returncode == 0:
                unmounted = True
                break
            time.sleep(0.3)
        if not unmounted:
            log.warning("persistence mount still busy after 5 umount attempts; falling back to lazy unmount of %s", USB_MNT_DIR)
            lu = _run(["umount", "-l", str(USB_MNT_DIR)], timeout=15)
            if lu.returncode != 0:
                log.error("lazy unmount of %s failed: %s", USB_MNT_DIR, (lu.stderr or "").strip())

def build_tar_bytes(tier: str = "tier1", root_dir: Path = ROOT_DIR) -> tuple:
    """Build gzip tarball in memory (Tier 2 is strictly deterministic so unchanged cache writes 0 bytes)."""
    manifest = load_manifest()
    paths = manifest.get("tier1_paths" if tier == "tier1" else "tier2_paths", [])
    excludes = manifest.get("tier1_excludes", []) if tier == "tier1" else []
    files = _collect_manifest_files(paths, excludes, root_dir=root_dir)
    deterministic = tier == "tier2"

    meta = {
        "schema_version": 2,
        "tier": tier,
        "hostname": socket.gethostname(),
        "file_count": len(files),
    }
    if not deterministic:
        meta["created_at"] = datetime.now(timezone.utc).isoformat()

    buf = io.BytesIO()
    gz_mtime = 0 if deterministic else None
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=gz_mtime) as gz:
        with tarfile.open(fileobj=gz, mode="w") as tf:
            meta_bytes = (json.dumps(meta, indent=2, sort_keys=deterministic) + "\n").encode("utf-8")
            mi = tarfile.TarInfo("manifest.json")
            mi.size = len(meta_bytes)
            mi.mode = 0o644
            mi.mtime = 0 if deterministic else int(time.time())
            tf.addfile(mi, io.BytesIO(meta_bytes))

            for rel, fp in files:
                ti = tf.gettarinfo(str(fp), arcname=rel)
                ti.uid = 0
                ti.gid = 0
                ti.uname = "root"
                ti.gname = "root"
                if deterministic:
                    ti.mtime = 0
                with fp.open("rb") as f:
                    tf.addfile(ti, f)

    raw = buf.getvalue()
    return raw, _sha256_bytes(raw), meta

def validate_tar_bytes(raw: bytes, tier: str = "tier1") -> dict:
    """Validate uploaded or persisted Tier 1/2 tar.gz via streaming iteration (bounds members & uncompressed bytes)."""
    if not raw:
        raise ValueError("Empty archive payload")
    if tier == "tier1" and len(raw) > MAX_STATE_UPLOAD_BYTES:
        raise ValueError(f"State archive exceeds {MAX_STATE_UPLOAD_BYTES // (1024 * 1024)} MiB limit")

    manifest = load_manifest()
    allowed_roots = manifest.get("tier1_paths" if tier == "tier1" else "tier2_paths", [])
    excludes = manifest.get("tier1_excludes", []) if tier == "tier1" else []

    file_count = 0
    total_members = 0
    total_uncompressed = 0
    meta = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
            for member in tf:
                total_members += 1
                if total_members > MAX_TAR_MEMBERS:
                    raise ValueError(f"Archive exceeds maximum member limit ({MAX_TAR_MEMBERS})")
                if member.size < 0:
                    raise ValueError(f"Invalid negative member size in archive: {member.name}")
                total_uncompressed += member.size
                if total_uncompressed > MAX_TAR_UNCOMPRESSED_BYTES:
                    raise ValueError(
                        f"Archive uncompressed size exceeds {MAX_TAR_UNCOMPRESSED_BYTES // (1024 * 1024)} MiB limit"
                    )
                name = member.name.lstrip("./") if member.name.startswith("./") else member.name
                if not name or name == ".":
                    continue
                if member.name.startswith("/") or ".." in Path(name).parts:
                    raise ValueError(f"Unsafe path traversal entry in archive: {member.name}")
                if member.issym() or member.islnk() or member.ischr() or member.isblk() or member.isfifo():
                    raise ValueError(f"Disallowed special/link entry in archive: {member.name}")
                if name == "manifest.json":
                    if member.size > 256 * 1024:
                        raise ValueError("manifest.json exceeds 256 KiB limit")
                    fobj = tf.extractfile(member)
                    if fobj:
                        meta = json.loads(fobj.read(256 * 1024).decode("utf-8"))
                    continue
                if member.isdir():
                    continue
                if not _is_allowed_path(name, allowed_roots, excludes):
                    raise ValueError(f"Path outside {tier} persistence allowlist: {name}")
                file_count += 1
    except tarfile.TarError as exc:
        raise ValueError(f"Invalid gzip tar archive: {exc}") from exc

    if meta and meta.get("schema_version") != 2:
        raise ValueError(f"Unsupported manifest schema_version: {meta.get('schema_version')}")
    if file_count == 0 and tier == "tier1":
        raise ValueError("Archive contains zero allowlisted configuration files")

    return {"ok": True, "file_count": file_count, "sha256": _sha256_bytes(raw), "meta": meta}

def _fsync_dir(dirpath: Path) -> None:
    try:
        fd = os.open(str(dirpath), os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass

def _read_sha256_sidecar(sha_path: Path) -> str:
    if not sha_path.is_file():
        return ""
    try:
        parts = sha_path.read_text(encoding="utf-8", errors="ignore").split()
    except OSError:
        return ""
    return parts[0].strip().lower() if parts else ""

def _write_sha256_sidecar_atomic(sha_dst: Path, sha_hex: str, target_name: str):
    sha_tmp = sha_dst.parent / f".{sha_dst.name}.tmp"
    with sha_tmp.open("w", encoding="utf-8") as f:
        f.write(f"{sha_hex}  {target_name}\n")
        f.flush()
        os.fsync(f.fileno())
    os.chmod(sha_tmp, 0o644)
    os.replace(sha_tmp, sha_dst)
    _fsync_dir(sha_dst.parent)

def _rotate_tmp_into_place(tmp: Path, dst: Path, sha_hex: str, write_sha: bool = True) -> None:
    """Crash-safe rotation: hardlink dst -> .prev (dst never vanishes), stage .sha256 before rename, fsync dir."""
    sha_dst = dst.parent / f"{dst.name}.sha256"
    prev = dst.parent / f"{dst.name}.prev"
    prev_tmp = dst.parent / f".{dst.name}.prev.tmp"
    prev_sha = dst.parent / f"{dst.name}.prev.sha256"

    if dst.is_file():
        prev_tmp.unlink(missing_ok=True)
        try:
            os.link(dst, prev_tmp)
        except OSError:
            shutil.copy2(dst, prev_tmp)
            with prev_tmp.open("rb") as pf:
                os.fsync(pf.fileno())
        os.replace(prev_tmp, prev)
        old_hash = _read_sha256_sidecar(sha_dst)
        if old_hash:
            _write_sha256_sidecar_atomic(prev_sha, old_hash, prev.name)
        else:
            prev_sha.unlink(missing_ok=True)
        _fsync_dir(dst.parent)

    sha_tmp = None
    if write_sha:
        sha_tmp = dst.parent / f".{sha_dst.name}.tmp"
        with sha_tmp.open("w", encoding="utf-8") as sf:
            sf.write(f"{sha_hex}  {dst.name}\n")
            sf.flush()
            os.fsync(sf.fileno())
        os.chmod(sha_tmp, 0o644)

    os.replace(tmp, dst)
    if sha_tmp is not None:
        os.replace(sha_tmp, sha_dst)
    _fsync_dir(dst.parent)

def _atomic_write_with_prev(dst: Path, data: bytes, sha_hex: str):
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.parent / f".{dst.name}.tmp"
    with tmp.open("wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o600)
    _rotate_tmp_into_place(tmp, dst, sha_hex, write_sha=True)

def _archive_state_to_history(v2_dir: Path, keep: int = USB_HISTORY_KEEP) -> str:
    """Copy existing /v2/state.tar.gz into /v2/history/state-<ts>.tar.gz (+ .sha256) and prune old snapshots."""
    cur = v2_dir / "state.tar.gz"
    if not cur.is_file():
        return ""
    hist_dir = v2_dir / "history"
    hist_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    hname = f"state-{stamp}.tar.gz"
    seq = 2
    while (hist_dir / hname).exists():
        hname = f"state-{stamp}-{seq}.tar.gz"
        seq += 1
    hdst = hist_dir / hname
    htmp = hist_dir / f".{hname}.tmp"
    shutil.copy2(cur, htmp)
    with htmp.open("rb") as f:
        os.fsync(f.fileno())
    os.chmod(htmp, 0o600)
    cur_sha = _read_sha256_sidecar(v2_dir / "state.tar.gz.sha256") or _sha256_file(cur)
    os.replace(htmp, hdst)
    _write_sha256_sidecar_atomic(hist_dir / f"{hname}.sha256", cur_sha, hname)

    if keep > 0:
        snaps = sorted(
            [p for p in hist_dir.iterdir() if p.is_file() and p.name.startswith("state-") and p.name.endswith(".tar.gz")],
            key=lambda p: p.name,
            reverse=True,
        )
        for old in snaps[keep:]:
            old.unlink(missing_ok=True)
            (hist_dir / f"{old.name}.sha256").unlink(missing_ok=True)
        _fsync_dir(hist_dir)
    return hname

def _read_boot_status_state() -> dict:
    if not BOOT_STATUS_FILE.is_file():
        return {}
    try:
        raw = json.loads(BOOT_STATUS_FILE.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except Exception:
        return {}

def atomic_copy_to_usb(src_path: Path, rel_dest: str, update_sha256: bool = True) -> dict:
    """Atomically copy an existing file (e.g. /run/vm/chr.img) to /v2/<rel_dest> on USB with .prev & .sha256."""
    if not src_path.is_file():
        raise FileNotFoundError(f"Source file not found: {src_path}")
    src_size = src_path.stat().st_size

    with appliance_lock():
        with mount_persistence("rw") as (mnt, dev):
            st = os.statvfs(str(mnt))
            free_bytes = st.f_bavail * st.f_frsize
            if free_bytes < src_size + (32 * 1024 * 1024):
                raise RuntimeError(
                    f"Insufficient USB space on {dev}: need {(src_size // (1024*1024)) + 32} MiB, "
                    f"have {free_bytes // (1024*1024)} MiB"
                )

            dst = mnt / "v2" / rel_dest.lstrip("/")
            dst.parent.mkdir(parents=True, exist_ok=True)
            tmp = dst.parent / f".{dst.name}.tmp"

            h = hashlib.sha256()
            with src_path.open("rb") as fin, tmp.open("wb") as fout:
                for chunk in iter(lambda: fin.read(1024 * 1024), b""):
                    h.update(chunk)
                    fout.write(chunk)
                fout.flush()
                os.fsync(fout.fileno())
            sha_hex = h.hexdigest()

            _rotate_tmp_into_place(tmp, dst, sha_hex, write_sha=update_sha256)
            return {"ok": True, "device": dev, "dest": f"/v2/{rel_dest.lstrip('/')}", "size": src_size, "sha256": sha_hex}

def save_state(force: bool = False) -> dict:
    """Sync live root shadow hash and atomically write Tier 1 /v2/state.tar.gz (+ .prev, history, .sha256) to USB."""
    boot_st = _read_boot_status_state()
    degraded_status = str(boot_st.get("status") or "").strip().lower()

    with config_lock():
        sync_credentials_shadow()
        raw, sha_hex, meta = build_tar_bytes("tier1")
    validate_tar_bytes(raw, "tier1")

    archived_snap = ""
    with appliance_lock():
        with mount_persistence("rw") as (mnt, dev):
            v2 = mnt / "v2"
            existing_state = v2 / "state.tar.gz"
            # Audit E-02: "degraded" = the boot-time factory reset FAILED on
            # read-only media and left state.tar.gz in place — refuse the
            # silent overwrite (force=true still available).
            if degraded_status in ("blank", "error", "degraded") and existing_state.is_file() and not force:
                raise ValueError(
                    f"Refusing to overwrite existing /v2/state.tar.gz on {dev} after degraded boot "
                    f"(boot status: '{degraded_status}'). Confirm with force=true to archive the previous "
                    "golden config into /v2/history/ before saving."
                )
            if existing_state.is_file():
                old_sha = _read_sha256_sidecar(v2 / "state.tar.gz.sha256")
                if old_sha != sha_hex:
                    archived_snap = _archive_state_to_history(v2)
            _atomic_write_with_prev(existing_state, raw, sha_hex)
    write_last_saved_snapshot()
    return {
        "ok": True,
        "device": dev,
        "sha256": sha_hex,
        "size": len(raw),
        "file_count": meta["file_count"],
        "archived_history": archived_snap,
        "message": (
            f"Saved {meta['file_count']} files ({len(raw) // 1024} KiB) to {dev} /v2/state.tar.gz"
            + (f" (previous archived as {archived_snap})" if archived_snap else "")
            + " and unmounted USB."
        ),
    }

def list_usb_history() -> dict:
    """List local Tier 1 state snapshots stored on USB /v2/history/ (read-only mount)."""
    if not find_persistence_device():
        return {"ok": True, "items": []}
    items = []
    with appliance_lock():
        with mount_persistence("ro") as (mnt, dev):
            hist_dir = mnt / "v2" / "history"
            if hist_dir.is_dir():
                for fp in sorted(hist_dir.iterdir(), key=lambda p: p.name, reverse=True):
                    if not fp.is_file() or not fp.name.startswith("state-") or not fp.name.endswith(".tar.gz"):
                        continue
                    st = fp.stat()
                    items.append({
                        "name": fp.name,
                        "size": st.st_size,
                        "mtime": datetime.fromtimestamp(st.st_mtime, timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
                        "sha256": _read_sha256_sidecar(hist_dir / f"{fp.name}.sha256"),
                    })
    return {"ok": True, "device": dev, "items": items}

def rollback_usb_history(filename: str) -> dict:
    """Validate a snapshot from USB /v2/history/<filename> and stage it as /v2/state.tar.gz."""
    clean = Path(str(filename or "").strip()).name
    if not clean or clean != filename or not re.match(r"^state-[0-9-]+\.tar\.gz$", clean):
        raise ValueError("Invalid history snapshot filename.")
    with appliance_lock():
        with mount_persistence("rw") as (mnt, dev):
            v2 = mnt / "v2"
            src = v2 / "history" / clean
            if not src.is_file():
                raise FileNotFoundError(f"Snapshot '{clean}' not found in /v2/history/.")
            if not pm_boot._verify_file_sha256(src):
                raise ValueError(f"SHA-256 verification failed for snapshot '{clean}'.")
            raw = src.read_bytes()
            info = validate_tar_bytes(raw, "tier1")
            _archive_state_to_history(v2)
            _atomic_write_with_prev(v2 / "state.tar.gz", raw, info["sha256"])
    return {
        "ok": True,
        "device": dev,
        "snapshot": clean,
        "file_count": info["file_count"],
        "sha256": info["sha256"],
        "message": f"Rolled back /v2/state.tar.gz to {clean} ({info['file_count']} files) on {dev}. Reboot to activate.",
    }
