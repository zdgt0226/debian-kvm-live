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
import grp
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
        except Exception:
            pass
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
        except Exception:
            pass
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


def find_persistence_device() -> str:
    r = _run(["blkid", "-L", "persistence"], timeout=10)
    if r.returncode == 0 and r.stdout.strip():
        return r.stdout.strip()
    by_label = Path("/dev/disk/by-label/persistence")
    if by_label.exists():
        return str(by_label.resolve())
    return ""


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
        yield USB_MNT_DIR, dev
    finally:
        if mode == "rw":
            os.sync()
        for _ in range(5):
            u = _run(["umount", str(USB_MNT_DIR)], timeout=15)
            if u.returncode == 0:
                break
            time.sleep(0.3)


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
            if degraded_status in ("blank", "error") and existing_state.is_file() and not force:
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
            if not _verify_file_sha256(src):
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


class _BoundedReader:
    """File-like wrapper capping reads to exact Content-Length bytes (non-seeking streaming)."""

    def __init__(self, rfile, limit: int):
        self._rfile = rfile
        self.remaining = max(0, int(limit))
        self.bytes_read = 0

    def read(self, size: int = -1) -> bytes:
        if self.remaining <= 0:
            return b""
        if size is None or size < 0 or size > self.remaining:
            size = self.remaining
        data = self._rfile.read(size)
        if not data:
            return b""
        self.remaining -= len(data)
        self.bytes_read += len(data)
        return data


def _sync_image_to_ram_best_effort(src_path: Path, clean_name: str) -> str:
    """Copy a persisted VM image into /run/vm/<clean_name> atomically if RAM & tmpfs headroom allow."""
    RAM_VM_DIR.mkdir(parents=True, exist_ok=True)
    ram_dst = RAM_VM_DIR / clean_name
    ram_tmp = RAM_VM_DIR / f".{clean_name}.tmp"
    try:
        st_src = src_path.stat()
        alloc_bytes = st_src.st_blocks * 512 if st_src.st_blocks else st_src.st_size
        avail_ram = _mem_available_bytes()
        vfs = os.statvfs(str(RAM_VM_DIR))
        avail_tmpfs = vfs.f_bavail * vfs.f_frsize
        if avail_ram and avail_ram < alloc_bytes + (256 * 1024 * 1024):
            return f"low RAM ({avail_ram // (1024 * 1024)} MiB); reboot to load"
        if avail_tmpfs < alloc_bytes + (16 * 1024 * 1024):
            return f"low /run/vm tmpfs ({avail_tmpfs // (1024 * 1024)} MiB); reboot to load"
        cp_r = _run(["cp", "--sparse=always", "-p", str(src_path), str(ram_tmp)], timeout=120)
        if cp_r.returncode == 0 and ram_tmp.is_file():
            os.replace(ram_tmp, ram_dst)
            return ""
        ram_tmp.unlink(missing_ok=True)
        return (cp_r.stderr or cp_r.stdout or f"exit {cp_r.returncode}").strip()
    except Exception as exc:
        ram_tmp.unlink(missing_ok=True)
        return str(exc)


def list_exportable_vm_images(include_usb: bool = True) -> dict:
    """List VM disk images available for optional bundling into backup export."""
    by_name = {}
    if RAM_VM_DIR.is_dir():
        for fp in sorted(RAM_VM_DIR.iterdir(), key=lambda p: p.name):
            if not fp.is_file() or fp.name.startswith("."):
                continue
            try:
                clean = _validate_image_name(fp.name)
            except ValueError:
                continue
            by_name[clean] = {"name": clean, "size": fp.stat().st_size, "source": "ram"}

    if include_usb and find_persistence_device():
        try:
            with appliance_lock():
                with mount_persistence("ro") as (mnt, _dev):
                    img_dir = mnt / "v2" / "images"
                    if img_dir.is_dir():
                        for fp in sorted(img_dir.iterdir(), key=lambda p: p.name):
                            if not fp.is_file() or fp.name.startswith("."):
                                continue
                            try:
                                clean = _validate_image_name(fp.name)
                            except ValueError:
                                continue
                            # Prefer committed USB copy as canonical export source
                            by_name[clean] = {"name": clean, "size": fp.stat().st_size, "source": "usb"}
        except Exception:
            pass

    items = [by_name[k] for k in sorted(by_name)]
    return {
        "ok": True,
        "images": items,
        "count": len(items),
        "total_size": sum(int(i["size"]) for i in items),
    }


def stream_backup_export(out_stream, include_images: bool = False, root_dir: Path = ROOT_DIR) -> dict:
    """Stream Tier 1 config backup (and optionally Tier 3 VM disk images under v2/images/) to out_stream."""
    if not include_images:
        raw, sha_hex, meta = build_tar_bytes("tier1", root_dir=root_dir)
        out_stream.write(raw)
        return {**meta, "sha256": sha_hex, "includes_images": False, "image_count": 0, "images": []}

    manifest = load_manifest()
    paths = manifest.get("tier1_paths", [])
    excludes = manifest.get("tier1_excludes", [])
    files = _collect_manifest_files(paths, excludes, root_dir=root_dir)

    with contextlib.ExitStack() as stack:
        img_sources = {}
        if RAM_VM_DIR.is_dir():
            for fp in sorted(RAM_VM_DIR.iterdir(), key=lambda p: p.name):
                if not fp.is_file() or fp.name.startswith("."):
                    continue
                try:
                    clean = _validate_image_name(fp.name)
                except ValueError:
                    continue
                img_sources[clean] = fp

        if find_persistence_device():
            # Brief metadata inspection of USB images; hold the lock for the whole
            # stream only when a USB-only (or size-mismatched) image must be read from USB.
            usb_needed = False
            with appliance_lock():
                with mount_persistence("ro") as (mnt, _dev):
                    img_dir = mnt / "v2" / "images"
                    if img_dir.is_dir():
                        for fp in sorted(img_dir.iterdir(), key=lambda p: p.name):
                            if not fp.is_file() or fp.name.startswith("."):
                                continue
                            try:
                                clean = _validate_image_name(fp.name)
                            except ValueError:
                                continue
                            ram_fp = img_sources.get(clean)
                            if ram_fp is None or ram_fp.stat().st_size != fp.stat().st_size:
                                usb_needed = True
                                break
            if usb_needed:
                stack.enter_context(appliance_lock())
                mnt, _dev = stack.enter_context(mount_persistence("ro"))
                img_dir = mnt / "v2" / "images"
                if img_dir.is_dir():
                    for fp in sorted(img_dir.iterdir(), key=lambda p: p.name):
                        if not fp.is_file() or fp.name.startswith("."):
                            continue
                        try:
                            clean = _validate_image_name(fp.name)
                        except ValueError:
                            continue
                        img_sources[clean] = fp

        img_list = [(name, img_sources[name], img_sources[name].stat().st_size) for name in sorted(img_sources)]
        meta = {
            "schema_version": 2,
            "tier": "tier1",
            "hostname": socket.gethostname(),
            "file_count": len(files),
            "includes_images": bool(img_list),
            "image_count": len(img_list),
            "images": [{"name": n, "size": sz} for n, _fp, sz in img_list],
            "created_at": datetime.now(timezone.utc).isoformat(),
        }

        with gzip.GzipFile(filename="", mode="wb", fileobj=out_stream, compresslevel=1) as gz:
            with tarfile.open(fileobj=gz, mode="w|") as tf:
                meta_bytes = (json.dumps(meta, indent=2) + "\n").encode("utf-8")
                mi = tarfile.TarInfo("manifest.json")
                mi.size = len(meta_bytes)
                mi.mode = 0o644
                mi.mtime = int(time.time())
                tf.addfile(mi, io.BytesIO(meta_bytes))

                for rel, fp in files:
                    ti = tf.gettarinfo(str(fp), arcname=rel)
                    ti.uid = 0
                    ti.gid = 0
                    ti.uname = "root"
                    ti.gname = "root"
                    with fp.open("rb") as f:
                        tf.addfile(ti, f)

                for name, fp, sz in img_list:
                    ti = tarfile.TarInfo(f"v2/images/{name}")
                    ti.size = sz
                    ti.mode = 0o644
                    ti.mtime = int(fp.stat().st_mtime)
                    ti.uid = 0
                    ti.gid = 0
                    ti.uname = "root"
                    ti.gname = "root"
                    with fp.open("rb") as f:
                        tf.addfile(ti, f)

        return meta


def _parse_bundle_image_member(rel_name: str):
    """If rel_name is under v2/images/<file> or run/vm/<file>, return ('image', clean) or ('sidecar', fname)."""
    for prefix in ("v2/images/", "run/vm/"):
        if rel_name.startswith(prefix):
            rest = rel_name[len(prefix):]
            if not rest or "/" in rest:
                raise ValueError(f"Unsafe nested image entry in archive: {rel_name}")
            if rest.endswith(".sha256") or rest.endswith(".prev"):
                return "sidecar", rest
            return "image", _validate_image_name(rest)
    return None, None


def _build_clean_state(tier1_entries, orig_meta) -> bytes:
    """Rebuild a clean pure-Tier-1 state.tar.gz so /v2/state.tar.gz stays slim for initramfs hydration."""
    clean_meta = {
        "schema_version": 2,
        "tier": "tier1",
        "hostname": str(orig_meta.get("hostname") or socket.gethostname()),
        "file_count": len(tier1_entries),
        "created_at": str(orig_meta.get("created_at") or datetime.now(timezone.utc).isoformat()),
    }
    state_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=state_buf) as gz:
        with tarfile.open(fileobj=gz, mode="w") as out_tf:
            mb = (json.dumps(clean_meta, indent=2) + "\n").encode("utf-8")
            mi = tarfile.TarInfo("manifest.json")
            mi.size = len(mb)
            mi.mode = 0o644
            mi.mtime = int(time.time())
            out_tf.addfile(mi, io.BytesIO(mb))
            for rel, mode, mtime, data in tier1_entries:
                ti = tarfile.TarInfo(rel)
                ti.size = len(data)
                ti.mode = mode
                ti.mtime = mtime
                ti.uid = 0
                ti.gid = 0
                ti.uname = "root"
                ti.gname = "root"
                out_tf.addfile(ti, io.BytesIO(data))
    return state_buf.getvalue()


def _import_backup_buffered(raw_buf: bytes, allowed_roots, excludes) -> dict:
    """Small bundle path: parse/validate entirely in RAM, lock only for the atomic USB commit."""
    tier1_entries = []
    ram_images = []  # (clean_name, data, sha_hex)
    tier1_uncompressed = 0
    total_members = 0
    orig_meta = {}
    with tarfile.open(fileobj=io.BytesIO(raw_buf), mode="r|gz") as tf:
        for member in tf:
            total_members += 1
            if total_members > MAX_TAR_MEMBERS:
                raise ValueError(f"Archive exceeds maximum member limit ({MAX_TAR_MEMBERS})")
            if member.size < 0:
                raise ValueError(f"Invalid negative member size in archive: {member.name}")
            name = member.name.lstrip("./") if member.name.startswith("./") else member.name
            if not name or name == ".":
                continue
            if member.name.startswith("/") or ".." in Path(name).parts:
                raise ValueError(f"Unsafe path traversal entry in archive: {member.name}")
            if member.issym() or member.islnk() or member.ischr() or member.isblk() or member.isfifo():
                raise ValueError(f"Disallowed special/link entry in archive: {member.name}")
            if member.isdir():
                continue
            if name == "manifest.json":
                if member.size > 256 * 1024:
                    raise ValueError("manifest.json exceeds 256 KiB limit")
                fobj = tf.extractfile(member)
                if fobj:
                    orig_meta = json.loads(fobj.read(256 * 1024).decode("utf-8"))
                continue
            img_kind, img_name = _parse_bundle_image_member(name)
            if img_kind == "sidecar":
                continue
            if img_kind == "image":
                fobj = tf.extractfile(member)
                if fobj is None:
                    raise ValueError(f"Unable to read image member: {name}")
                data = fobj.read()
                ram_images.append((img_name, data, hashlib.sha256(data).hexdigest()))
                continue
            if not _is_allowed_path(name, allowed_roots, excludes):
                raise ValueError(f"Disallowed path in Tier 1 archive: {name}")
            tier1_uncompressed += member.size
            if tier1_uncompressed > MAX_TAR_UNCOMPRESSED_BYTES:
                raise ValueError(
                    f"Tier 1 config uncompressed size exceeds "
                    f"{MAX_TAR_UNCOMPRESSED_BYTES // (1024 * 1024)} MiB limit"
                )
            fobj = tf.extractfile(member)
            data = fobj.read() if fobj else b""
            tier1_entries.append((name, (member.mode & 0o777) or 0o644, member.mtime or int(time.time()), data))

    if not tier1_entries:
        raise ValueError("Archive contains no valid Tier 1 configuration files.")
    state_raw = _build_clean_state(tier1_entries, orig_meta)
    info = validate_tar_bytes(state_raw, "tier1")

    restored_images = []
    ram_warnings = []
    staged = []
    with appliance_lock():
        with mount_persistence("rw") as (mnt, dev):
            v2_dir = mnt / "v2"
            img_dir = v2_dir / "images"
            try:
                for img_name, data, sha_hex in ram_images:
                    st_fs = os.statvfs(str(mnt))
                    if st_fs.f_bavail * st_fs.f_frsize < len(data) + (32 * 1024 * 1024):
                        raise RuntimeError(
                            f"Insufficient free space on {dev} for VM image '{img_name}' "
                            f"({len(data) // (1024 * 1024)} MiB)."
                        )
                    img_dir.mkdir(parents=True, exist_ok=True)
                    tmp = img_dir / f".{img_name}.restore.tmp"
                    with tmp.open("wb") as fout:
                        fout.write(data)
                        fout.flush()
                        os.fsync(fout.fileno())
                    staged.append((tmp, img_dir / img_name, sha_hex, len(data), img_name))
                if (v2_dir / "state.tar.gz").is_file():
                    _archive_state_to_history(v2_dir)
                _atomic_write_with_prev(v2_dir / "state.tar.gz", state_raw, info["sha256"])
                for tmp, dst, sha_hex, sz, img_name in staged:
                    _rotate_tmp_into_place(tmp, dst, sha_hex, write_sha=True)
                    warn = _sync_image_to_ram_best_effort(dst, img_name)
                    if warn:
                        ram_warnings.append(f"{img_name}: {warn}")
                    restored_images.append({"name": img_name, "size": sz, "sha256": sha_hex})
            except Exception:
                for tmp, _d, _s, _z, _n in staged:
                    tmp.unlink(missing_ok=True)
                raise

    img_names = [x["name"] for x in restored_images]
    img_note = f" + {len(restored_images)} VM image(s) ({', '.join(img_names)})" if restored_images else ""
    return {
        "ok": True,
        "device": dev,
        "file_count": info["file_count"],
        "image_count": len(restored_images),
        "images": restored_images,
        "ram_warnings": ram_warnings,
        "sha256": info["sha256"],
        "message": f"Validated & staged /v2/state.tar.gz ({info['file_count']} files){img_note} on {dev}. Reboot to activate.",
    }


def import_backup_stream(rfile, content_length: int) -> dict:
    """Stream-validate & atomically restore Tier 1 state.tar.gz AND any bundled VM images (v2/images/*)."""
    if content_length <= 0 or content_length > MAX_BACKUP_BUNDLE_UPLOAD_BYTES:
        raise ValueError(
            f"Backup archive must be between 1 B and {MAX_BACKUP_BUNDLE_UPLOAD_BYTES // (1024 * 1024)} MiB."
        )

    manifest = load_manifest()
    allowed_roots = manifest.get("tier1_paths", [])
    excludes = manifest.get("tier1_excludes", [])

    bounded = _BoundedReader(rfile, content_length)

    # Standard Tier 1 backups (<= 16 MiB): slurp slow network stream into RAM first,
    # validate outside appliance_lock(), and lock only for the fast atomic commit.
    if content_length <= 16 * 1024 * 1024:
        raw_buf = bounded.read()
        return _import_backup_buffered(raw_buf, allowed_roots, excludes)

    staged_images = []  # list of (tmp_path, dst_path, sha_hex, size, clean_name)
    tier1_entries = []  # list of (rel_name, mode, mtime, raw_bytes)
    tier1_uncompressed = 0
    total_members = 0
    orig_meta = {}

    with appliance_lock():
        with mount_persistence("rw") as (mnt, dev):
            v2_dir = mnt / "v2"
            img_dir = v2_dir / "images"
            try:
                with tarfile.open(fileobj=bounded, mode="r|gz") as tf:
                    for member in tf:
                        total_members += 1
                        if total_members > MAX_TAR_MEMBERS:
                            raise ValueError(f"Archive exceeds maximum member limit ({MAX_TAR_MEMBERS})")
                        if member.size < 0:
                            raise ValueError(f"Invalid negative member size in archive: {member.name}")
                        name = member.name.lstrip("./") if member.name.startswith("./") else member.name
                        if not name or name == ".":
                            continue
                        if member.name.startswith("/") or ".." in Path(name).parts:
                            raise ValueError(f"Unsafe path traversal entry in archive: {member.name}")
                        if member.issym() or member.islnk() or member.ischr() or member.isblk() or member.isfifo():
                            raise ValueError(f"Disallowed special/link entry in archive: {member.name}")
                        if member.isdir():
                            continue

                        if name == "manifest.json":
                            if member.size > 256 * 1024:
                                raise ValueError("manifest.json exceeds 256 KiB limit")
                            fobj = tf.extractfile(member)
                            if fobj:
                                orig_meta = json.loads(fobj.read(256 * 1024).decode("utf-8"))
                            continue

                        img_kind, img_name = _parse_bundle_image_member(name)
                        if img_kind == "sidecar":
                            # Drain sidecar safely; we compute authoritative SHA-256 on stream
                            fobj = tf.extractfile(member)
                            if fobj:
                                while fobj.read(65536):
                                    pass
                            continue
                        if img_kind == "image":
                            st_fs = os.statvfs(str(mnt))
                            free_bytes = st_fs.f_bavail * st_fs.f_frsize
                            if free_bytes < member.size + (32 * 1024 * 1024):
                                raise RuntimeError(
                                    f"Insufficient free space on {dev} for VM image '{img_name}' "
                                    f"({member.size // (1024 * 1024)} MiB)."
                                )
                            img_dir.mkdir(parents=True, exist_ok=True)
                            dst = img_dir / img_name
                            tmp = img_dir / f".{img_name}.restore.tmp"
                            h = hashlib.sha256()
                            written = 0
                            fobj = tf.extractfile(member)
                            if fobj is None:
                                raise ValueError(f"Unable to read image member: {name}")
                            with tmp.open("wb") as fout:
                                while True:
                                    ck = fobj.read(65536)
                                    if not ck:
                                        break
                                    h.update(ck)
                                    fout.write(ck)
                                    written += len(ck)
                                fout.flush()
                                os.fsync(fout.fileno())
                            staged_images.append((tmp, dst, h.hexdigest(), written, img_name))
                            continue

                        if not _is_allowed_path(name, allowed_roots, excludes):
                            raise ValueError(f"Disallowed path in Tier 1 archive: {name}")
                        tier1_uncompressed += member.size
                        if tier1_uncompressed > MAX_TAR_UNCOMPRESSED_BYTES:
                            raise ValueError(
                                f"Tier 1 config uncompressed size exceeds "
                                f"{MAX_TAR_UNCOMPRESSED_BYTES // (1024 * 1024)} MiB limit"
                            )
                        fobj = tf.extractfile(member)
                        data = fobj.read() if fobj else b""
                        tier1_entries.append((name, (member.mode & 0o777) or 0o644, member.mtime or int(time.time()), data))

                if not tier1_entries:
                    raise ValueError("Archive contains no valid Tier 1 configuration files.")

                # Rebuild a clean pure-Tier-1 state.tar.gz so /v2/state.tar.gz stays slim for initramfs hydration
                clean_meta = {
                    "schema_version": 2,
                    "tier": "tier1",
                    "hostname": str(orig_meta.get("hostname") or socket.gethostname()),
                    "file_count": len(tier1_entries),
                    "created_at": str(orig_meta.get("created_at") or datetime.now(timezone.utc).isoformat()),
                }
                state_buf = io.BytesIO()
                with gzip.GzipFile(filename="", mode="wb", fileobj=state_buf) as gz:
                    with tarfile.open(fileobj=gz, mode="w") as out_tf:
                        mb = (json.dumps(clean_meta, indent=2) + "\n").encode("utf-8")
                        mi = tarfile.TarInfo("manifest.json")
                        mi.size = len(mb)
                        mi.mode = 0o644
                        mi.mtime = int(time.time())
                        out_tf.addfile(mi, io.BytesIO(mb))
                        for rel, mode, mtime, data in tier1_entries:
                            ti = tarfile.TarInfo(rel)
                            ti.size = len(data)
                            ti.mode = mode
                            ti.mtime = mtime
                            ti.uid = 0
                            ti.gid = 0
                            ti.uname = "root"
                            ti.gname = "root"
                            out_tf.addfile(ti, io.BytesIO(data))

                state_raw = state_buf.getvalue()
                info = validate_tar_bytes(state_raw, "tier1")

                # Atomic commit of Tier 1 state + all staged Tier 3 VM disk images
                if (v2_dir / "state.tar.gz").is_file():
                    _archive_state_to_history(v2_dir)
                _atomic_write_with_prev(v2_dir / "state.tar.gz", state_raw, info["sha256"])

                restored_images = []
                ram_warnings = []
                for tmp, dst, sha_hex, sz, img_name in staged_images:
                    _rotate_tmp_into_place(tmp, dst, sha_hex, write_sha=True)
                    warn = _sync_image_to_ram_best_effort(dst, img_name)
                    if warn:
                        ram_warnings.append(f"{img_name}: {warn}")
                    restored_images.append({"name": img_name, "size": sz, "sha256": sha_hex})
            except Exception:
                for tmp, _dst, _sha, _sz, _nm in staged_images:
                    tmp.unlink(missing_ok=True)
                raise

    # Drain any trailing padding bytes so browser XHR receives response cleanly
    while bounded.remaining > 0:
        if not bounded.read(min(65536, bounded.remaining)):
            break

    img_names = [x["name"] for x in restored_images]
    img_note = f" + {len(restored_images)} VM image(s) ({', '.join(img_names)})" if restored_images else ""
    return {
        "ok": True,
        "device": dev,
        "file_count": info["file_count"],
        "image_count": len(restored_images),
        "images": restored_images,
        "ram_warnings": ram_warnings,
        "sha256": info["sha256"],
        "message": f"Validated & staged /v2/state.tar.gz ({info['file_count']} files){img_note} on {dev}. Reboot to activate.",
    }


def import_state_bytes(raw: bytes) -> dict:
    """Validate uploaded Tier 1 state.tar.gz (or unified backup bundle) and stage to USB."""
    return import_backup_stream(io.BytesIO(raw), len(raw))


def _validate_image_name(name: str) -> str:
    clean = Path(name).name
    if not clean or clean != name or not re.match(r"^[a-zA-Z0-9._-]{1,96}$", clean):
        raise ValueError("Invalid image filename")
    if Path(clean).suffix.lower() not in ALLOWED_IMAGE_EXTS:
        raise ValueError(f"Unsupported image extension (allowed: {', '.join(sorted(ALLOWED_IMAGE_EXTS))})")
    return clean


def stream_image_upload(name: str, rfile, content_length: int) -> dict:
    """Stream large Tier 3 VM disk directly from HTTP socket to USB /v2/images/<name> (zero /run tmpfs buffer)."""
    clean = _validate_image_name(name)
    if content_length <= 0:
        raise ValueError("Content-Length header must be > 0 for image upload")

    with appliance_lock():
        with mount_persistence("rw") as (mnt, dev):
            st = os.statvfs(str(mnt))
            free_bytes = st.f_bavail * st.f_frsize
            if free_bytes < content_length + (32 * 1024 * 1024):
                raise RuntimeError("Insufficient free space on LABEL=persistence for VM image upload")

            img_dir = mnt / "v2" / "images"
            img_dir.mkdir(parents=True, exist_ok=True)
            dst = img_dir / clean
            tmp = img_dir / f".{clean}.tmp"
            h = hashlib.sha256()
            remaining = content_length
            try:
                with tmp.open("wb") as fout:
                    while remaining > 0:
                        chunk = rfile.read(min(65536, remaining))
                        if not chunk:
                            raise RuntimeError("Client disconnected during image upload")
                        h.update(chunk)
                        fout.write(chunk)
                        remaining -= len(chunk)
                    fout.flush()
                    os.fsync(fout.fileno())
            except Exception:
                tmp.unlink(missing_ok=True)
                raise

            sha_hex = h.hexdigest()
            _rotate_tmp_into_place(tmp, dst, sha_hex, write_sha=True)

            # Refresh /run/vm/<clean> atomically only when RAM & /run/vm tmpfs headroom are sufficient
            RAM_VM_DIR.mkdir(parents=True, exist_ok=True)
            ram_dst = RAM_VM_DIR / clean
            ram_tmp = RAM_VM_DIR / f".{clean}.tmp"
            ram_warn = ""
            try:
                st_src = dst.stat()
                alloc_bytes = st_src.st_blocks * 512 if st_src.st_blocks else st_src.st_size
                avail_ram = _mem_available_bytes()
                vfs = os.statvfs(str(RAM_VM_DIR))
                avail_tmpfs = vfs.f_bavail * vfs.f_frsize
                if avail_ram and avail_ram < alloc_bytes + (256 * 1024 * 1024):
                    ram_warn = f" (Note: /run/vm/ sync skipped: low RAM {avail_ram // (1024*1024)} MiB; reboot to load)"
                elif avail_tmpfs < alloc_bytes + (16 * 1024 * 1024):
                    ram_warn = f" (Note: /run/vm/ sync skipped: low tmpfs {avail_tmpfs // (1024*1024)} MiB; reboot to load)"
                else:
                    cp_r = _run(["cp", "--sparse=always", "-p", str(dst), str(ram_tmp)], timeout=120)
                    if cp_r.returncode == 0 and ram_tmp.is_file():
                        os.replace(ram_tmp, ram_dst)
                    else:
                        ram_tmp.unlink(missing_ok=True)
                        err_s = (cp_r.stderr or cp_r.stdout or f"exit {cp_r.returncode}").strip()
                        ram_warn = f" (Note: /run/vm/ sync skipped: {err_s})"
            except Exception as exc:
                ram_tmp.unlink(missing_ok=True)
                ram_warn = f" (Note: /run/vm/ sync skipped: {exc})"

            return {
                "ok": True,
                "name": clean,
                "size": content_length,
                "sha256": sha_hex,
                "device": dev,
                "message": (
                    f"Uploaded {clean} ({content_length // (1024 * 1024)} MiB) to {dev} /v2/images/"
                    + (ram_warn if ram_warn else " and synced to /run/vm/.")
                ),
            }


def _validate_tier2_before_sync() -> None:
    """Validate proxy config and BIRD nchnroutes syntax/prefix bounds before writing /v2/cache.tar.gz."""
    nch = Path("/etc/bird/nchnroutes.conf")
    if nch.is_file():
        lines = [ln.strip() for ln in nch.read_text(encoding="utf-8", errors="ignore").splitlines()]
        route_lines = [ln for ln in lines if ln.startswith("route ")]
        if route_lines:
            if len(route_lines) < 100 or len(route_lines) > 50000:
                raise ValueError(f"nchnroutes prefix count {len(route_lines)} outside safe bounds (100..50000)")
        if shutil.which("bird") and Path("/etc/bird/bird.conf").is_file():
            r = _run(["bird", "-p", "-c", "/etc/bird/bird.conf"], timeout=15)
            if r.returncode != 0:
                raise ValueError(f"bird -p validation failed: {r.stderr.strip()}")

    sb_cfg = Path("/etc/appliance/proxy/sing-box/config.json")
    if sb_cfg.is_file() and shutil.which("sing-box"):
        r = _run(["sing-box", "check", "-c", str(sb_cfg)], timeout=15)
        if r.returncode != 0:
            raise ValueError(f"sing-box check failed: {r.stderr.strip()}")

    mr_cfg = Path("/etc/appliance/proxy/mirage-rs/config.json")
    if mr_cfg.is_file() and Path("/usr/local/bin/mirage-rs").is_file():
        r = _run(["/usr/local/bin/mirage-rs", "check", "-c", str(mr_cfg)], timeout=15)
        if r.returncode != 0:
            raise ValueError(f"mirage-rs check failed: {r.stderr.strip()}")


def sync_cache(force: bool = False) -> dict:
    """Weekly validated atomic Tier 2 /v2/cache.tar.gz sync (no-op if unchanged or USB absent)."""
    if not find_persistence_device():
        return {"ok": True, "changed": False, "message": "LABEL=persistence not attached; skipped cache sync."}

    _validate_tier2_before_sync()
    raw, sha_hex, meta = build_tar_bytes("tier2")
    if meta["file_count"] == 0:
        return {"ok": True, "changed": False, "message": "No Tier 2 dynamic cache files present; skipped."}

    with appliance_lock():
        with mount_persistence("rw") as (mnt, dev):
            sha_file = mnt / "v2" / "cache.tar.gz.sha256"
            if not force and sha_file.is_file():
                old_sha = _read_sha256_sidecar(sha_file)
                if old_sha and old_sha == sha_hex:
                    return {"ok": True, "changed": False, "message": "Tier 2 cache unchanged; 0 bytes written to USB."}
            _atomic_write_with_prev(mnt / "v2" / "cache.tar.gz", raw, sha_hex)

    return {
        "ok": True,
        "changed": True,
        "sha256": sha_hex,
        "file_count": meta["file_count"],
        "message": f"Updated /v2/cache.tar.gz ({meta['file_count']} files) on USB and unmounted.",
    }


def mark_factory_reset() -> dict:
    with appliance_lock():
        with mount_persistence("rw") as (mnt, dev):
            v2 = mnt / "v2"
            v2.mkdir(parents=True, exist_ok=True)
            marker = v2 / ".factory-reset"
            marker.write_text(f"reset_requested_at={datetime.now(timezone.utc).isoformat()}\n", encoding="utf-8")
            os.sync()
    return {"ok": True, "device": dev, "message": f"Factory reset marker written to {dev} /v2/.factory-reset."}


def _mem_available_bytes() -> int:
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemAvailable:"):
                return int(line.split()[1]) * 1024
    except Exception:
        pass
    return 0


def _verify_file_sha256(fpath: Path, strict: bool = True) -> bool:
    sha_file = fpath.parent / f"{fpath.name}.sha256"
    if not sha_file.is_file():
        return not strict
    expected = _read_sha256_sidecar(sha_file)
    if not re.match(r"^[0-9a-f]{64}$", expected):
        return False
    return _sha256_file(fpath).lower() == expected


def _normalize_hydrated_tier2_perms(root_dir: Path) -> None:
    """Restore root:proxy / root:bird group permissions after Tier 2 extraction (tar members are uid/gid 0)."""
    try:
        proxy_gid = grp.getgrnam("proxy").gr_gid
    except KeyError:
        proxy_gid = None
    dyn_dir = root_dir / "etc" / "appliance" / "proxy" / "dynamic"
    if dyn_dir.is_dir():
        try:
            if proxy_gid is not None:
                os.chown(dyn_dir, 0, proxy_gid)
            os.chmod(dyn_dir, 0o770)
        except OSError:
            pass
        for dp, dnames, fnames in os.walk(dyn_dir, followlinks=False):
            for dn in dnames:
                p = Path(dp) / dn
                try:
                    if proxy_gid is not None:
                        os.chown(p, 0, proxy_gid)
                    os.chmod(p, 0o770)
                except OSError:
                    pass
            for fn in fnames:
                p = Path(dp) / fn
                try:
                    if proxy_gid is not None:
                        os.chown(p, 0, proxy_gid)
                    os.chmod(p, 0o660)
                except OSError:
                    pass

    try:
        bird_gid = grp.getgrnam("bird").gr_gid
    except KeyError:
        bird_gid = None
    nch = root_dir / "etc" / "bird" / "nchnroutes.conf"
    if nch.is_file():
        try:
            if bird_gid is not None:
                os.chown(nch.parent, 0, bird_gid)
                os.chmod(nch.parent, 0o750)
                os.chown(nch, 0, bird_gid)
                os.chmod(nch, 0o640)
            else:
                os.chmod(nch, 0o644)
        except OSError:
            pass


def _write_preload_status(result: dict) -> None:
    """Best-effort atomic write of boot preload result to /run (never raises)."""
    try:
        payload = dict(result)
        payload["updated_at"] = datetime.now(timezone.utc).isoformat()
        tmp = PRELOAD_STATUS_FILE.with_name(PRELOAD_STATUS_FILE.name + ".tmp")
        tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, PRELOAD_STATUS_FILE)
    except Exception:
        pass


def get_preload_status() -> dict:
    """Return last boot Tier 2/3 preload result, or an 'unknown' placeholder."""
    default = {"tier2": "unknown", "bins": [], "images": [], "warnings": []}
    try:
        if PRELOAD_STATUS_FILE.is_file():
            data = json.loads(PRELOAD_STATUS_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                for k, v in default.items():
                    data.setdefault(k, v)
                return data
    except Exception:
        pass
    return default


def hydrate_boot_tier2_tier3() -> dict:
    """Wrapper: run hydration and record result in PRELOAD_STATUS_FILE."""
    try:
        result = _hydrate_boot_tier2_tier3_impl()
    except Exception as exc:
        result = {"tier2": "none", "bins": [], "images": [], "warnings": [f"Preload failed: {exc}"]}
        _write_preload_status(result)
        raise
    _write_preload_status(result)
    return result


def _hydrate_boot_tier2_tier3_impl() -> dict:
    """Single post-switch_root RO USB mount: hydrates Tier 2 cache.tar.gz, /v2/bin/*, and /v2/images/* -> /run/vm/."""
    result = {"tier2": "none", "bins": [], "images": [], "warnings": []}
    if not find_persistence_device():
        return result

    with appliance_lock():
        with mount_persistence("ro") as (mnt, _dev):
            v2 = mnt / "v2"

            # 1. Tier 2 dynamic cache (validated via Python tarfile)
            for cand in ("cache.tar.gz", "cache.tar.gz.prev"):
                cp = v2 / cand
                if not cp.is_file():
                    continue
                try:
                    if not _verify_file_sha256(cp):
                        raise ValueError(f"SHA-256 mismatch on {cand}")
                    raw = cp.read_bytes()
                    validate_tar_bytes(raw, "tier2")
                    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
                        for member in tf:
                            if member.name == "manifest.json" or member.isdir():
                                continue
                            dest = ROOT_DIR / member.name.lstrip("./")
                            dest.parent.mkdir(parents=True, exist_ok=True)
                            src_f = tf.extractfile(member)
                            if src_f is not None:
                                tmp_dest = dest.parent / f".{dest.name}.tmp"
                                tmp_dest.write_bytes(src_f.read())
                                os.chmod(tmp_dest, member.mode & 0o777)
                                os.replace(tmp_dest, dest)
                    _normalize_hydrated_tier2_perms(ROOT_DIR)
                    result["tier2"] = cand
                    break
                except Exception as exc:
                    result["warnings"].append(f"Tier 2 {cand} skipped: {exc}")

            # 2. User binaries (/v2/bin/* -> /usr/local/bin/)
            bin_dir = v2 / "bin"
            if bin_dir.is_dir():
                USER_BIN_DIR.mkdir(parents=True, exist_ok=True)
                for fp in sorted(bin_dir.iterdir()):
                    if not fp.is_file() or fp.name.endswith((".sha256", ".prev", ".tmp")):
                        continue
                    if not _verify_file_sha256(fp):
                        result["warnings"].append(f"Binary {fp.name} failed SHA-256")
                        continue
                    dst = USER_BIN_DIR / fp.name
                    tmp_bin = USER_BIN_DIR / f".{fp.name}.tmp"
                    shutil.copy2(fp, tmp_bin)
                    os.chmod(tmp_bin, 0o755)
                    os.replace(tmp_bin, dst)
                    result["bins"].append(fp.name)

            # 3. Tier 3 VM disk images (/v2/images/* -> /run/vm/ with automatic .prev fallback + RAM/tmpfs guard)
            img_dir = v2 / "images"
            if img_dir.is_dir():
                RAM_VM_DIR.mkdir(parents=True, exist_ok=True)
                logical_images = set()
                for entry in img_dir.iterdir():
                    if not entry.is_file():
                        continue
                    en = entry.name
                    if en.endswith(".prev"):
                        base = en[:-5]
                        if Path(base).suffix.lower() in ALLOWED_IMAGE_EXTS:
                            logical_images.add(base)
                    elif entry.suffix.lower() in ALLOWED_IMAGE_EXTS:
                        logical_images.add(en)

                for base_name in sorted(logical_images):
                    chosen = None
                    used_prev = False
                    for cand_name in (base_name, f"{base_name}.prev"):
                        cand_p = img_dir / cand_name
                        if not cand_p.is_file():
                            continue
                        if _verify_file_sha256(cand_p):
                            chosen = cand_p
                            used_prev = cand_name.endswith(".prev")
                            break
                        result["warnings"].append(f"VM image {cand_name} failed SHA-256; checking fallback")
                    if chosen is None:
                        result["warnings"].append(f"VM image {base_name} has no valid primary or .prev copy; skipped")
                        continue
                    if used_prev:
                        result["warnings"].append(f"VM image {base_name} fell back to {chosen.name}")

                    st_src = chosen.stat()
                    alloc_bytes = st_src.st_blocks * 512 if st_src.st_blocks else st_src.st_size
                    avail_ram = _mem_available_bytes()
                    if avail_ram and avail_ram < alloc_bytes + (256 * 1024 * 1024):
                        result["warnings"].append(f"Insufficient RAM ({avail_ram // (1024*1024)} MiB) to preload {base_name}")
                        continue
                    try:
                        vfs = os.statvfs(str(RAM_VM_DIR))
                        avail_tmpfs = vfs.f_bavail * vfs.f_frsize
                        if avail_tmpfs < alloc_bytes + (16 * 1024 * 1024):
                            result["warnings"].append(
                                f"Insufficient /run/vm tmpfs ({avail_tmpfs // (1024*1024)} MiB) to preload {base_name}"
                            )
                            continue
                    except OSError:
                        pass
                    dst = RAM_VM_DIR / base_name
                    if not dst.exists():
                        tmp_dst = RAM_VM_DIR / f".{base_name}.tmp"
                        tmp_dst.unlink(missing_ok=True)
                        try:
                            cp_res = _run(["cp", "--sparse=always", "-p", str(chosen), str(tmp_dst)], timeout=180)
                        except (subprocess.TimeoutExpired, OSError) as exc:
                            tmp_dst.unlink(missing_ok=True)
                            result["warnings"].append(f"Failed to preload VM image {base_name}: {exc}")
                            continue
                        if cp_res.returncode == 0 and tmp_dst.is_file():
                            os.replace(tmp_dst, dst)
                            result["images"].append(base_name)
                        else:
                            tmp_dst.unlink(missing_ok=True)
                            err_s = (cp_res.stderr or cp_res.stdout or f"exit {cp_res.returncode}").strip()
                            result["warnings"].append(f"Failed to preload VM image {base_name}: {err_s}")

    return result


# ==============================================================================
# USB Boot Drive Idle Autosuspend (Three-Layer Runtime PM) & Self-Test Verification
# ==============================================================================

def _read_sysfs(path: Path, default: str = "") -> str:
    try:
        if path and path.is_file():
            return path.read_text(encoding="utf-8", errors="ignore").strip()
    except OSError:
        pass
    return default


def _write_sysfs(path: Path, value: str) -> bool:
    try:
        if path and path.is_file():
            path.write_text(str(value) + "\n", encoding="utf-8")
            return True
    except OSError:
        pass
    return False


def _resolve_parent_disk_name(part_dev: str) -> str:
    """Resolve partition device (e.g. /dev/sda3, /dev/nvme0n1p3) to parent block disk name (sda, nvme0n1)."""
    if not part_dev:
        return ""
    r = _run(["lsblk", "-no", "PKNAME", part_dev], timeout=10)
    if r.returncode == 0:
        for ln in r.stdout.splitlines():
            s = ln.strip()
            if s:
                return s
    base = Path(part_dev).name
    sys_p = Path("/sys/class/block") / base
    if sys_p.exists():
        real = sys_p.resolve()
        parent_name = real.parent.name
        if (Path("/sys/block") / parent_name).exists():
            return parent_name
    return base


def discover_usb_boot_pm() -> dict:
    """Locate the three-layer sysfs PM tree (block -> scsi_device -> usb_device) for the USB boot drive."""
    part_dev = find_persistence_device()
    if not part_dev:
        return {
            "is_usb": False,
            "part_dev": "",
            "disk": "",
            "reason": "Persistence partition (LABEL=persistence) not found.",
        }
    disk = _resolve_parent_disk_name(part_dev)
    blk_dir = Path("/sys/block") / disk
    if not disk or not blk_dir.exists():
        return {
            "is_usb": False,
            "part_dev": part_dev,
            "disk": disk,
            "reason": f"Block device /sys/block/{disk} not found.",
        }

    dev_real = (blk_dir / "device").resolve() if (blk_dir / "device").exists() else blk_dir.resolve()
    usb_dir = None
    scsi_dev_dir = None
    scsi_target_dir = None
    scsi_host_dir = None

    cur = dev_real
    while cur != cur.parent and str(cur) != "/sys":
        name = cur.name
        if scsi_dev_dir is None and re.match(r"^[0-9]+:[0-9]+:[0-9]+:[0-9]+$", name):
            scsi_dev_dir = cur
        elif scsi_target_dir is None and name.startswith("target"):
            scsi_target_dir = cur
        elif scsi_host_dir is None and re.match(r"^host[0-9]+$", name):
            scsi_host_dir = cur
        if usb_dir is None and (cur / "idVendor").is_file() and (cur / "idProduct").is_file() and (cur / "power" / "control").is_file():
            usb_dir = cur
            break
        cur = cur.parent

    if usb_dir is None:
        return {
            "is_usb": False,
            "part_dev": part_dev,
            "disk": disk,
            "reason": f"Boot storage /dev/{disk} is not a USB drive (SATA/NVMe/eMMC); USB autosuspend is not applicable.",
        }

    vid = _read_sysfs(usb_dir / "idVendor")
    pid = _read_sysfs(usb_dir / "idProduct")
    mfr = _read_sysfs(usb_dir / "manufacturer")
    prod = _read_sysfs(usb_dir / "product")
    serial = _read_sysfs(usb_dir / "serial")
    speed = _read_sysfs(usb_dir / "speed")
    usb_ver = _read_sysfs(usb_dir / "version")
    model = " ".join(x for x in (mfr, prod) if x).strip() or _read_sysfs(blk_dir / "device" / "model") or f"USB {vid}:{pid}"
    dev_fp = f"{vid}:{pid}:{serial}" if serial else f"{vid}:{pid}"

    return {
        "is_usb": True,
        "part_dev": part_dev,
        "disk": disk,
        "vid_pid": f"{vid}:{pid}",
        "serial": serial,
        "device_fp": dev_fp,
        "model": model,
        "speed_mbps": speed,
        "usb_version": usb_ver,
        "usb_port": usb_dir.name,
        "usb_dir": usb_dir,
        "scsi_dev_dir": scsi_dev_dir,
        "scsi_target_dir": scsi_target_dir,
        "scsi_host_dir": scsi_host_dir,
        "events_poll_path": blk_dir / "events_poll_msecs",
    }


def load_usb_pm_config() -> dict:
    base = {
        "enabled": False,
        "delay_ms": 5000,
        "verified": False,
        "unsupported": False,
        "verified_device_fp": "",
        "last_test_ok": None,
        "last_test_at": "",
        "last_test_message": "",
    }
    if USB_PM_JSON.is_file():
        try:
            raw = json.loads(USB_PM_JSON.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                base["enabled"] = bool(raw.get("enabled", False))
                dly = int(raw.get("delay_ms", 5000) or 5000)
                base["delay_ms"] = max(2000, min(300000, dly))
                base["verified"] = bool(raw.get("verified", False))
                base["unsupported"] = bool(raw.get("unsupported", False))
                base["verified_device_fp"] = str(raw.get("verified_device_fp") or "").strip()
                base["last_test_ok"] = raw.get("last_test_ok", None)
                base["last_test_at"] = str(raw.get("last_test_at") or "").strip()
                base["last_test_message"] = str(raw.get("last_test_message") or "").strip()
        except Exception:
            pass
    return base


def save_usb_pm_config(cfg: dict) -> dict:
    clean = {
        "enabled": bool(cfg.get("enabled", False)),
        "delay_ms": max(2000, min(300000, int(cfg.get("delay_ms", 5000) or 5000))),
        "verified": bool(cfg.get("verified", False)),
        "unsupported": bool(cfg.get("unsupported", False)),
        "verified_device_fp": str(cfg.get("verified_device_fp") or "").strip(),
        "last_test_ok": cfg.get("last_test_ok", None),
        "last_test_at": str(cfg.get("last_test_at") or "").strip(),
        "last_test_message": str(cfg.get("last_test_message") or "").strip(),
    }
    with config_lock():
        APP_CONF_DIR.mkdir(parents=True, exist_ok=True)
        tmp = USB_PM_JSON.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(clean, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, USB_PM_JSON)
    return clean


def apply_usb_pm_runtime(hw: dict, enabled: bool, delay_ms: int = 5000) -> dict:
    """Apply or revert three-layer USB runtime PM (block events_poll_msecs + SCSI + USB)."""
    if not hw or not hw.get("is_usb"):
        raise ValueError("Boot storage is not a USB drive.")
    dly = max(2000, min(300000, int(delay_ms or 5000)))
    usb_dir = Path(hw["usb_dir"])
    scsi_dev = Path(hw["scsi_dev_dir"]) if hw.get("scsi_dev_dir") else None
    scsi_tgt = Path(hw["scsi_target_dir"]) if hw.get("scsi_target_dir") else None
    scsi_host = Path(hw["scsi_host_dir"]) if hw.get("scsi_host_dir") else None
    poll_p = Path(hw["events_poll_path"]) if hw.get("events_poll_path") else None

    if enabled:
        if poll_p:
            _write_sysfs(poll_p, "0")
        for node in (scsi_dev, scsi_tgt, scsi_host, usb_dir):
            if node is None:
                continue
            _write_sysfs(node / "power" / "autosuspend_delay_ms", str(dly))
            _write_sysfs(node / "power" / "control", "auto")
    else:
        _write_sysfs(usb_dir / "power" / "control", "on")
        if scsi_dev is not None:
            _write_sysfs(scsi_dev / "power" / "control", "on")
        if poll_p:
            _write_sysfs(poll_p, "-1")
    return {
        "control": _read_sysfs(usb_dir / "power" / "control", "unknown"),
        "runtime_status": _read_sysfs(usb_dir / "power" / "runtime_status", "unknown"),
        "events_poll_msecs": _read_sysfs(poll_p, "-1") if poll_p else "-1",
    }


def get_usb_pm_status() -> dict:
    hw = discover_usb_boot_pm()
    cfg = load_usb_pm_config()
    if not hw.get("is_usb"):
        return {
            "ok": True,
            "is_usb": False,
            "disk": hw.get("disk", ""),
            "reason": hw.get("reason", "Not a USB boot device."),
            "enabled": False,
            "delay_ms": cfg["delay_ms"],
            "verified": False,
            "unsupported": False,
            "last_test_ok": cfg["last_test_ok"],
            "last_test_at": cfg["last_test_at"],
            "last_test_message": cfg["last_test_message"],
        }

    usb_dir = Path(hw["usb_dir"])
    scsi_dev = Path(hw["scsi_dev_dir"]) if hw.get("scsi_dev_dir") else None
    same_dev = bool(cfg["verified_device_fp"] and cfg["verified_device_fp"] == hw["device_fp"])
    verified = bool(cfg["verified"] and same_dev)
    unsupported = bool(cfg["unsupported"] and same_dev)
    enabled = bool(cfg["enabled"] and verified and not unsupported)

    try:
        susp_ms = int(_read_sysfs(usb_dir / "power" / "runtime_suspended_time", "0") or 0)
    except ValueError:
        susp_ms = 0

    return {
        "ok": True,
        "is_usb": True,
        "disk": hw["disk"],
        "part_dev": hw["part_dev"],
        "vid_pid": hw["vid_pid"],
        "model": hw["model"],
        "speed_mbps": hw["speed_mbps"],
        "usb_version": hw["usb_version"],
        "usb_port": hw["usb_port"],
        "device_fp": hw["device_fp"],
        "control": _read_sysfs(usb_dir / "power" / "control", "on"),
        "runtime_status": _read_sysfs(usb_dir / "power" / "runtime_status", "active"),
        "scsi_status": _read_sysfs(scsi_dev / "power" / "runtime_status", "unknown") if scsi_dev else "unknown",
        "suspended_sec": round(susp_ms / 1000.0, 1),
        "events_poll_msecs": _read_sysfs(Path(hw["events_poll_path"]), "-1"),
        "enabled": enabled,
        "delay_ms": cfg["delay_ms"],
        "verified": verified,
        "unsupported": unsupported,
        "device_changed": bool(cfg["verified_device_fp"] and not same_dev),
        "last_test_ok": cfg["last_test_ok"] if same_dev else None,
        "last_test_at": cfg["last_test_at"] if same_dev else "",
        "last_test_message": cfg["last_test_message"] if same_dev else "",
    }


def _dmesg_lines() -> list:
    r = _run(["dmesg"], timeout=10)
    if r.returncode != 0:
        return []
    return r.stdout.splitlines()


def _find_usb_dmesg_errors(lines: list) -> list:
    hits = []
    for ln in lines:
        low = ln.lower()
        if any(pat in low for pat in USB_PM_ERR_PATTERNS):
            hits.append(ln.strip())
    return hits


def test_usb_pm_suspend_wake(delay_ms: int = 5000) -> dict:
    """
    Live zero-write hardware compatibility verification (~10s):
      1. Enable 3-layer autosuspend with 2000ms test delay and wait for USB U3 'suspended'.
      2. Wake device cleanly via blkid + read-only mount + state.tar.gz checksum check + umount.
      3. Verify zero USB/SCSI reset or I/O errors in dmesg and clean re-suspend afterwards.
      4. If ANY step fails: immediately revert to 'on', mark this USB drive as unsupported,
         and advise a host reboot to guarantee clean USB controller state.
    """
    hw = discover_usb_boot_pm()
    if not hw.get("is_usb"):
        raise ValueError(hw.get("reason") or "Boot storage is not a USB drive.")

    cfg = load_usb_pm_config()
    dly = max(2000, min(300000, int(delay_ms or cfg.get("delay_ms") or 5000)))
    usb_dir = Path(hw["usb_dir"])
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    fail_reason = ""
    reboot_recommended = False

    with appliance_lock():
        before_dmesg = _dmesg_lines()
        try:
            sm0 = int(_read_sysfs(usb_dir / "power" / "runtime_suspended_time", "0") or 0)
        except ValueError:
            sm0 = 0

        try:
            # Phase 1: Enable 3-layer autosuspend (2000ms test delay) and wait up to 7s for U3 suspended
            apply_usb_pm_runtime(hw, True, delay_ms=2000)
            entered_suspend = False
            for _ in range(14):
                time.sleep(0.5)
                st_now = _read_sysfs(usb_dir / "power" / "runtime_status")
                try:
                    sm_now = int(_read_sysfs(usb_dir / "power" / "runtime_suspended_time", "0") or 0)
                except ValueError:
                    sm_now = sm0
                if st_now == "suspended" and sm_now > sm0:
                    entered_suspend = True
                    break
            if not entered_suspend:
                fail_reason = (
                    f"USB device {hw['model']} ({hw['vid_pid']}) failed to enter U3 suspended state within 7s "
                    f"(status={_read_sysfs(usb_dir / 'power' / 'runtime_status', 'unknown')})."
                )
                reboot_recommended = True
            else:
                # Phase 2: Wake + read-only persistence verify (zero writes)
                dev_after = find_persistence_device()
                if not dev_after:
                    fail_reason = "USB persistence partition disappeared after suspend (wake failure)."
                    reboot_recommended = True
                else:
                    with mount_persistence("ro") as (mnt, _dev):
                        v2 = mnt / "v2"
                        st_arc = v2 / "state.tar.gz"
                        if st_arc.is_file():
                            if not _verify_file_sha256(st_arc):
                                fail_reason = "SHA-256 verification of /v2/state.tar.gz failed after USB wake."
                                reboot_recommended = True
                        else:
                            list(mnt.iterdir())

                # Phase 3: Check dmesg for USB resets / disconnects / I/O errors
                if not fail_reason:
                    after_dmesg = _dmesg_lines()
                    delta = after_dmesg[len(before_dmesg):] if len(after_dmesg) >= len(before_dmesg) else after_dmesg[-30:]
                    errs = _find_usb_dmesg_errors(delta)
                    if errs:
                        fail_reason = f"Kernel reported USB/SCSI errors during suspend/wake: {errs[0]}"
                        reboot_recommended = True

                # Phase 4: Verify clean re-suspend after unmount (up to 6s)
                if not fail_reason:
                    resuspended = False
                    for _ in range(12):
                        time.sleep(0.5)
                        if _read_sysfs(usb_dir / "power" / "runtime_status") == "suspended":
                            resuspended = True
                            break
                    if not resuspended:
                        fail_reason = "USB drive woke up successfully but failed to re-enter suspended state after unmount."
                        reboot_recommended = True
        except Exception as exc:
            fail_reason = f"USB suspend/wake test error: {exc}"
            reboot_recommended = True

        if fail_reason:
            try:
                apply_usb_pm_runtime(hw, False)
            except Exception:
                pass
            cfg.update({
                "enabled": False,
                "delay_ms": dly,
                "verified": False,
                "unsupported": True,
                "verified_device_fp": hw["device_fp"],
                "last_test_ok": False,
                "last_test_at": now_utc,
                "last_test_message": fail_reason,
            })
            save_usb_pm_config(cfg)
            return {
                "ok": True,
                "passed": False,
                "reboot_recommended": reboot_recommended,
                "message": fail_reason,
                "status": get_usb_pm_status(),
            }

        keep_enabled = bool(cfg.get("enabled") and cfg.get("verified_device_fp") == hw["device_fp"])
        apply_usb_pm_runtime(hw, keep_enabled, delay_ms=dly)
        ok_msg = f"Verified U3 suspend -> wake RO read -> re-suspend on {hw['model']} ({hw['vid_pid']}) with 0 kernel errors."
        cfg.update({
            "enabled": keep_enabled,
            "delay_ms": dly,
            "verified": True,
            "unsupported": False,
            "verified_device_fp": hw["device_fp"],
            "last_test_ok": True,
            "last_test_at": now_utc,
            "last_test_message": ok_msg,
        })
        save_usb_pm_config(cfg)
        return {
            "ok": True,
            "passed": True,
            "reboot_recommended": False,
            "message": ok_msg,
            "status": get_usb_pm_status(),
        }


def set_usb_pm_config(enabled: bool, delay_ms: int = 5000) -> dict:
    hw = discover_usb_boot_pm()
    if not hw.get("is_usb"):
        raise ValueError(hw.get("reason") or "Boot storage is not a USB drive.")
    cfg = load_usb_pm_config()
    dly = max(2000, min(300000, int(delay_ms or cfg.get("delay_ms") or 5000)))
    same_dev = bool(cfg["verified_device_fp"] and cfg["verified_device_fp"] == hw["device_fp"])

    if enabled:
        if same_dev and cfg.get("unsupported"):
            raise ValueError(
                "USB autosuspend is marked unavailable for this drive after a failed compatibility test."
            )
        if not (same_dev and cfg.get("verified")):
            raise ValueError(
                "Run the USB autosuspend compatibility test first before enabling idle suspend on this drive."
            )

    with appliance_lock():
        apply_usb_pm_runtime(hw, bool(enabled), delay_ms=dly)
        cfg["enabled"] = bool(enabled)
        cfg["delay_ms"] = dly
        save_usb_pm_config(cfg)

    return {
        "ok": True,
        "message": (
            f"USB idle autosuspend enabled ({dly // 1000}s delay) for {hw['model']}. Click Save to USB to persist."
            if enabled
            else f"USB idle autosuspend disabled for {hw['model']} (always active). Click Save to USB to persist."
        ),
        "status": get_usb_pm_status(),
    }


def apply_saved_usb_pm_on_boot() -> dict:
    """Called at boot by appliance-usb-pm.service; strictly applies only if enabled + verified for THIS exact USB drive."""
    cfg = load_usb_pm_config()
    if not cfg.get("enabled") or not cfg.get("verified") or cfg.get("unsupported"):
        return {"ok": True, "applied": False, "reason": "disabled or unverified"}
    hw = discover_usb_boot_pm()
    if not hw.get("is_usb"):
        return {"ok": True, "applied": False, "reason": "not a USB boot drive"}
    if cfg.get("verified_device_fp") != hw.get("device_fp"):
        return {"ok": True, "applied": False, "reason": "USB device changed; re-verification required"}
    apply_usb_pm_runtime(hw, True, delay_ms=cfg["delay_ms"])
    return {"ok": True, "applied": True, "disk": hw["disk"], "delay_ms": cfg["delay_ms"]}
