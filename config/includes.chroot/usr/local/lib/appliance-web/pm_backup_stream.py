"""
Backup bundle export/import and VM image streaming: bounded readers, clean-state reconstruction, buffered import validation and image upload to /v2/images + /run/vm.
"""

import contextlib
import gzip
import hashlib
import hmac
import io
import json
import os
import re
import shutil
import socket
import subprocess
import tarfile
import time
import zlib
from datetime import datetime, timezone
from pathlib import Path

import persistence_mgr
import pm_boot
import backup_crypto


# P3-1: bundles at or below this size are slurped into RAM and validated in one
# shot; larger bundles stream through tarfile/openssl. Unit tests patch this
# constant to exercise the streaming branch without allocating 17 MiB.
STREAM_RESTORE_THRESHOLD = 16 * 1024 * 1024

# Audit A-02 / DF-02: hard caps for the RAM-buffered restore path (a <=16 MiB
# compressed bundle can still decrypt/expand into a decompression bomb) and for
# .sha256/.prev sidecar members in both buffered and streaming restores.
# Unit tests may lower these to exercise the rejection branches cheaply.
MAX_BUFFERED_IMAGE_BYTES = 16 * 1024 * 1024  # 16 MiB per image member (and cumulative)
MAX_SIDECAR_MEMBER_BYTES = 64 * 1024         # 64 KiB per .sha256/.prev sidecar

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

class _PrefixedReader:
    """File-like wrapper returning `prefix` bytes first, then reading `reader`.

    P3 fix: import_backup_stream() consumes the first len(MAGIC) bytes to detect
    the encryption envelope; the unencrypted large-stream branch must re-attach
    those bytes instead of silently dropping them.
    """

    def __init__(self, prefix: bytes, reader):
        self._prefix = prefix
        self._reader = reader

    def read(self, size: int = -1) -> bytes:
        if self._prefix:
            if size is None or size < 0 or size >= len(self._prefix):
                chunk = self._prefix
                self._prefix = b""
            else:
                chunk = self._prefix[:size]
                self._prefix = self._prefix[size:]
            return chunk
        return self._reader.read(size)

def _copy_image_to_ram_tmp(src_path: Path, ram_tmp: Path, unit_prefix: str = "appliance-vm-sync", timeout: int = 120) -> subprocess.CompletedProcess:
    """Copy a VM image into the /run/vm staging path (shared by restore + upload).

    cgroup v2 charges tmpfs (shmem) writes to the writing process's cgroup, so
    inside appliance-web.service (MemoryMax=192M) a hundreds-of-MiB copy must
    not be charged to the panel: A-01 re-spawns it in a transient systemd unit
    whenever _should_isolate_vm_sync() is true; elsewhere it is a plain `cp`.
    """
    cp_cmd = ["cp", "--sparse=always", "-p", str(src_path), str(ram_tmp)]
    if _should_isolate_vm_sync():
        cp_cmd = ["systemd-run", "--quiet", "--wait", "--collect",
                  f"--unit={unit_prefix}-{int(time.time() * 1000)}", *cp_cmd]
    return persistence_mgr._run(cp_cmd, timeout=timeout)

def _sync_image_to_ram_best_effort(src_path: Path, clean_name: str) -> str:
    """Copy a persisted VM image into /run/vm/<clean_name> atomically if RAM & tmpfs headroom allow."""
    persistence_mgr.RAM_VM_DIR.mkdir(parents=True, exist_ok=True)
    ram_dst = persistence_mgr.RAM_VM_DIR / clean_name
    ram_tmp = persistence_mgr.RAM_VM_DIR / f".{clean_name}.tmp"
    try:
        st_src = src_path.stat()
        alloc_bytes = st_src.st_blocks * 512 if st_src.st_blocks else st_src.st_size
        avail_ram = pm_boot._mem_available_bytes()
        vfs = os.statvfs(str(persistence_mgr.RAM_VM_DIR))
        avail_tmpfs = vfs.f_bavail * vfs.f_frsize
        if avail_ram and avail_ram < alloc_bytes + (256 * 1024 * 1024):
            return f"low RAM ({avail_ram // (1024 * 1024)} MiB); reboot to load"
        if avail_tmpfs < alloc_bytes + (16 * 1024 * 1024):
            return f"low /run/vm tmpfs ({avail_tmpfs // (1024 * 1024)} MiB); reboot to load"
        cp_r = _copy_image_to_ram_tmp(src_path, ram_tmp)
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
    if persistence_mgr.RAM_VM_DIR.is_dir():
        for fp in sorted(persistence_mgr.RAM_VM_DIR.iterdir(), key=lambda p: p.name):
            if not fp.is_file() or fp.name.startswith("."):
                continue
            try:
                clean = _validate_image_name(fp.name)
            except ValueError:
                continue
            by_name[clean] = {"name": clean, "size": fp.stat().st_size, "source": "ram"}

    if include_usb and persistence_mgr.find_persistence_device():
        try:
            with persistence_mgr.appliance_lock():
                with persistence_mgr.mount_persistence("ro") as (mnt, _dev):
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

def stream_backup_export(out_stream, include_images: bool = False, root_dir: Path = persistence_mgr.ROOT_DIR,
                         passphrase: str = "") -> dict:
    """Stream Tier 1 config backup (and optionally Tier 3 VM disk images under v2/images/) to out_stream.

    Audit E-08 (was P2-5): when `passphrase` is non-empty the whole bundle is
    wrapped in an openssl AES-256-CBC/PBKDF2 envelope (magic APPLNC1) — import
    auto-detects the magic and prompts for the passphrase. Streaming is used
    so large VM-image bundles are never buffered whole in RAM.
    """
    if passphrase:
        if not include_images:
            raw, sha_hex, meta = persistence_mgr.build_tar_bytes("tier1", root_dir=root_dir)
            backup_crypto.encrypt_stream_headed(io.BytesIO(raw), out_stream, passphrase)
            return {**meta, "sha256": sha_hex, "includes_images": False, "image_count": 0, "images": [], "encrypted": True}

        # Encrypted streaming for the image bundle: _write_bundle_to() feeds an
        # os.pipe; openssl consumes it and we pump ciphertext to out_stream.
        import threading
        r_fd, w_fd = os.pipe()
        holder = {}

        def _writer():
            try:
                with os.fdopen(w_fd, "wb") as wbin:
                    holder["meta"] = _write_bundle_to(wbin, root_dir=root_dir)
            except Exception as exc:  # surface writer errors to the pump join below
                holder["error"] = exc

        th = threading.Thread(target=_writer, daemon=True)
        th.start()
        pipe_r = os.fdopen(r_fd, "rb")
        try:
            backup_crypto.encrypt_stream_headed(pipe_r, out_stream, passphrase)
        finally:
            pipe_r.close()
        th.join(timeout=600)
        if "error" in holder:
            raise holder["error"]
        if th.is_alive():
            raise RuntimeError("backup bundle writer stalled")
        meta = holder.get("meta") or {}
        meta["encrypted"] = True
        return meta
    if not include_images:
        raw, sha_hex, meta = persistence_mgr.build_tar_bytes("tier1", root_dir=root_dir)
        out_stream.write(raw)
        return {**meta, "sha256": sha_hex, "includes_images": False, "image_count": 0, "images": []}
    return _write_bundle_to(out_stream, root_dir=root_dir)

def _write_bundle_to(out_stream, root_dir: Path = persistence_mgr.ROOT_DIR) -> dict:
    """Write the full (config + VM images) backup bundle to out_stream; return meta."""
    manifest = persistence_mgr.load_manifest()
    paths = manifest.get("tier1_paths", [])
    excludes = manifest.get("tier1_excludes", [])
    files = persistence_mgr._collect_manifest_files(paths, excludes, root_dir=root_dir)

    with contextlib.ExitStack() as stack:
        img_sources = {}
        if persistence_mgr.RAM_VM_DIR.is_dir():
            for fp in sorted(persistence_mgr.RAM_VM_DIR.iterdir(), key=lambda p: p.name):
                if not fp.is_file() or fp.name.startswith("."):
                    continue
                try:
                    clean = _validate_image_name(fp.name)
                except ValueError:
                    continue
                img_sources[clean] = fp

        if persistence_mgr.find_persistence_device():
            # Brief metadata inspection of USB images; hold the lock for the whole
            # stream only when a USB-only (or size-mismatched) image must be read from USB.
            usb_needed = False
            with persistence_mgr.appliance_lock():
                with persistence_mgr.mount_persistence("ro") as (mnt, _dev):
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
                stack.enter_context(persistence_mgr.appliance_lock())
                mnt, _dev = stack.enter_context(persistence_mgr.mount_persistence("ro"))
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
    images_uncompressed = 0
    total_members = 0
    orig_meta = {}
    with tarfile.open(fileobj=io.BytesIO(raw_buf), mode="r|gz") as tf:
        for member in tf:
            total_members += 1
            if total_members > persistence_mgr.MAX_TAR_MEMBERS:
                raise ValueError(f"Archive exceeds maximum member limit ({persistence_mgr.MAX_TAR_MEMBERS})")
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
                # DF-02: reject oversized sidecars up front instead of letting
                # tarfile skip them unbounded.
                if member.size > MAX_SIDECAR_MEMBER_BYTES:
                    raise ValueError(
                        f"Sidecar member '{name}' exceeds the "
                        f"{MAX_SIDECAR_MEMBER_BYTES // 1024} KiB limit for .sha256/.prev entries."
                    )
                continue
            if img_kind == "image":
                # A-02: the buffered path is for small bundles only — cap every
                # image member and their cumulative size so a decrypted
                # decompression bomb can never exhaust appliance-web's RAM.
                if member.size > MAX_BUFFERED_IMAGE_BYTES:
                    raise ValueError(
                        f"VM image '{img_name}' exceeds the "
                        f"{MAX_BUFFERED_IMAGE_BYTES // (1024 * 1024)} MiB buffered-restore limit; "
                        "use streaming upload for large image backups."
                    )
                images_uncompressed += member.size
                if images_uncompressed > MAX_BUFFERED_IMAGE_BYTES:
                    raise ValueError(
                        f"Buffered VM images exceed the cumulative "
                        f"{MAX_BUFFERED_IMAGE_BYTES // (1024 * 1024)} MiB limit; "
                        "use streaming upload for large image backups."
                    )
                fobj = tf.extractfile(member)
                if fobj is None:
                    raise ValueError(f"Unable to read image member: {name}")
                # Read one byte beyond the declared size: a forged tar header
                # would otherwise slip extra data past the cap check.
                data = fobj.read(member.size + 1)
                if len(data) > member.size:
                    raise ValueError(
                        f"Image member '{name}' carries more data than its declared tar size (forged header?)."
                    )
                ram_images.append((img_name, data, hashlib.sha256(data).hexdigest()))
                continue
            if not persistence_mgr._is_allowed_path(name, allowed_roots, excludes):
                raise ValueError(f"Disallowed path in Tier 1 archive: {name}")
            tier1_uncompressed += member.size
            if tier1_uncompressed > persistence_mgr.MAX_TAR_UNCOMPRESSED_BYTES:
                raise ValueError(
                    f"Tier 1 config uncompressed size exceeds "
                    f"{persistence_mgr.MAX_TAR_UNCOMPRESSED_BYTES // (1024 * 1024)} MiB limit"
                )
            fobj = tf.extractfile(member)
            data = fobj.read() if fobj else b""
            tier1_entries.append((name, (member.mode & 0o777) or 0o644, member.mtime or int(time.time()), data))

    if not tier1_entries:
        raise ValueError("Archive contains no valid Tier 1 configuration files.")
    state_raw = _build_clean_state(tier1_entries, orig_meta)
    info = persistence_mgr.validate_tar_bytes(state_raw, "tier1")

    restored_images = []
    ram_warnings = []
    staged = []
    with persistence_mgr.appliance_lock():
        with persistence_mgr.mount_persistence("rw") as (mnt, dev):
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
                    persistence_mgr._archive_state_to_history(v2_dir)
                persistence_mgr._atomic_write_with_prev(v2_dir / "state.tar.gz", state_raw, info["sha256"])
                for tmp, dst, sha_hex, sz, img_name in staged:
                    persistence_mgr._rotate_tmp_into_place(tmp, dst, sha_hex, write_sha=True)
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

def _stream_decrypt_bounded(bounded, remaining: int, passphrase: str, envelope_version: int = 1):
    """Feed `remaining` bytes from a BoundedReader through openssl -d; return the Popen.

    Caller reads decrypted plaintext from proc.stdout and MUST proc.wait()
    afterwards: rc != 0 means wrong passphrase / corrupt ciphertext.

    M1 (envelope_version == 2, APPLNC2): `remaining` covers the ciphertext plus
    the trailing 32-byte HMAC tag. The pump feeds ONLY the ciphertext bytes to
    openssl while O(1) memory captures the first 16 bytes (validates
    'Salted__', extracts the salt) and incrementally recomputes the HMAC over
    (MAGIC_V2 || ciphertext); it then reads the trailing tag and compares it
    with hmac.compare_digest, recording the outcome in proc._mac_verified /
    proc._mac_error and the pump thread in proc._pump_thread (callers MUST join
    it before trusting the flag and MUST refuse to commit unless
    proc._mac_verified is True).
    """
    import threading
    if envelope_version == 2 and remaining < 16 + backup_crypto.MAC_LEN:
        raise ValueError("Decryption failed — truncated APPLNC2 envelope.")
    r_fd, w_fd = os.pipe()
    env = {**os.environ, backup_crypto._PASS_ENV: passphrase}
    try:
        proc = backup_crypto.subprocess.Popen(
            backup_crypto._OSSL_BASE + ["-d", "-in", "-", "-out", "-"],
            stdin=r_fd,
            stdout=backup_crypto.subprocess.PIPE,
            stderr=backup_crypto.subprocess.DEVNULL,
            env=env,
        )
    except Exception:
        os.close(r_fd)
        os.close(w_fd)
        raise
    os.close(r_fd)
    proc._mac_verified = False
    proc._mac_error = ""

    def _pump():
        try:
            left = remaining - backup_crypto.MAC_LEN if envelope_version == 2 else remaining
            mac = None
            header = b""
            with os.fdopen(w_fd, "wb") as wbin:
                try:
                    if envelope_version == 2:
                        while len(header) < 16:
                            ck = bounded.read(min(65536, 16 - len(header), left))
                            if not ck:
                                break
                            left -= len(ck)
                            header += ck
                        if len(header) < 16 or header[:8] != b"Salted__":
                            proc._mac_error = "APPLNC2 ciphertext too short or malformed"
                            return
                        mac = hmac.new(
                            backup_crypto.derive_mac_key(passphrase, header[8:16]),
                            backup_crypto.MAGIC_V2, hashlib.sha256,
                        )
                        mac.update(header)
                        wbin.write(header)
                    while left > 0:
                        chunk = bounded.read(min(65536, left))
                        if not chunk:
                            break
                        left -= len(chunk)
                        if mac is not None:
                            mac.update(chunk)
                        wbin.write(chunk)
                except Exception as exc:
                    proc._mac_error = str(exc)
                    return
            if envelope_version == 2:
                if mac is None:
                    return
                tag = b""
                while len(tag) < backup_crypto.MAC_LEN:
                    ck = bounded.read(backup_crypto.MAC_LEN - len(tag))
                    if not ck:
                        break
                    tag += ck
                if len(tag) < backup_crypto.MAC_LEN:
                    proc._mac_error = "APPLNC2 envelope truncated before MAC tag"
                    return
                proc._mac_verified = hmac.compare_digest(mac.digest(), tag)
        except Exception as exc:
            proc._mac_error = str(exc)

    th = threading.Thread(target=_pump, daemon=True)
    proc._pump_thread = th
    th.start()
    return proc

def _finish_decrypt_proc(proc, abort: bool = False) -> int:
    """Reap the openssl decryptor Popen and return its exit code.

    abort=False (graceful, used before committing): drain and close stdout
    first — leftover tail bytes would otherwise SIGPIPE-kill a healthy openssl
    and fake a non-zero rc — then wait for natural exit.
    abort=True (error path): close stdout so an openssl stuck writing a full
    pipe unblocks, then terminate()/kill() with bounded waits.
    """
    def _close_stdout():
        try:
            if proc.stdout is not None:
                proc.stdout.close()
        except (OSError, ValueError):
            pass

    if abort:
        _close_stdout()
        if proc.poll() is None:
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                pass
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        if proc.poll() is None:
            proc.kill()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                pass
        return proc.returncode

    try:
        if proc.stdout is not None:
            while proc.stdout.read(65536):
                pass
    except (OSError, ValueError):
        pass
    _close_stdout()
    try:
        return proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        rc = proc.poll()
        if rc is None:
            proc.kill()
            rc = proc.wait(timeout=5)
        return rc

def import_backup_stream(rfile, content_length: int, passphrase: str = "") -> dict:
    """Stream-validate & atomically restore Tier 1 state.tar.gz AND any bundled VM images (v2/images/*).

    Audit E-08 (was P2-5): backups wrapped in the APPLNC1 openssl envelope are
    decrypted on the fly (streamed for >16 MiB bundles, buffered for state-only
    ones); the passphrase arrives via the X-Backup-Passphrase request header.
    """
    if content_length <= 0 or content_length > persistence_mgr.MAX_BACKUP_BUNDLE_UPLOAD_BYTES:
        raise ValueError(
            f"Backup archive must be between 1 B and {persistence_mgr.MAX_BACKUP_BUNDLE_UPLOAD_BYTES // (1024 * 1024)} MiB."
        )

    manifest = persistence_mgr.load_manifest()
    allowed_roots = manifest.get("tier1_paths", [])
    excludes = manifest.get("tier1_excludes", [])

    bounded = _BoundedReader(rfile, content_length)

    # Audit E-08 / M1: detect the encryption envelope from the first bytes —
    # APPLNC1 (legacy) or APPLNC2 (Encrypt-then-MAC); both magics are 8 bytes.
    head = bounded.read(len(backup_crypto.MAGIC_V2))
    envelope_version = backup_crypto.inspect_envelope(head)["version"]
    encrypted = backup_crypto.is_encrypted(head)
    if encrypted:
        if not passphrase:
            raise ValueError("This backup is encrypted (openssl AES-256). Provide the passphrase to restore it.")

    # Standard Tier 1 backups (<= STREAM_RESTORE_THRESHOLD): slurp slow network stream into RAM first,
    # validate outside appliance_lock(), and lock only for the fast atomic commit.
    if content_length <= STREAM_RESTORE_THRESHOLD:
        raw_buf = head + bounded.read()
        if encrypted:
            raw_buf = backup_crypto.decrypt_bytes(raw_buf, passphrase)
        return _import_backup_buffered(raw_buf, allowed_roots, excludes)

    staged_images = []  # list of (tmp_path, dst_path, sha_hex, size, clean_name)
    tier1_entries = []  # list of (rel_name, mode, mtime, raw_bytes)
    tier1_uncompressed = 0
    total_members = 0
    orig_meta = {}

    decrypt_proc = None
    tar_source = bounded
    if encrypted:
        remaining = content_length - len(head)
        decrypt_proc = _stream_decrypt_bounded(bounded, remaining, passphrase, envelope_version=envelope_version)
        tar_source = decrypt_proc.stdout
    else:
        # P3 fix: `head` was already consumed for envelope detection — re-prefix it
        # so the unencrypted streaming branch does not silently drop the first
        # MAGIC bytes and corrupt the gzip/tar header.
        tar_source = _PrefixedReader(head, bounded)

    try:
        with persistence_mgr.appliance_lock():
            with persistence_mgr.mount_persistence("rw") as (mnt, dev):
                v2_dir = mnt / "v2"
                img_dir = v2_dir / "images"
                try:
                    try:
                        with tarfile.open(fileobj=tar_source, mode="r|gz") as tf:
                            for member in tf:
                                total_members += 1
                                if total_members > persistence_mgr.MAX_TAR_MEMBERS:
                                    raise ValueError(f"Archive exceeds maximum member limit ({persistence_mgr.MAX_TAR_MEMBERS})")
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
                                    # DF-02: cap sidecars in the streaming path too —
                                    # both the declared size and the actual drain.
                                    if member.size > MAX_SIDECAR_MEMBER_BYTES:
                                        raise ValueError(
                                            f"Sidecar member '{name}' exceeds the "
                                            f"{MAX_SIDECAR_MEMBER_BYTES // 1024} KiB limit for .sha256/.prev entries."
                                        )
                                    # Drain sidecar safely; we compute authoritative SHA-256 on stream
                                    fobj = tf.extractfile(member)
                                    if fobj:
                                        sidecar_seen = 0
                                        while True:
                                            ck = fobj.read(65536)
                                            if not ck:
                                                break
                                            sidecar_seen += len(ck)
                                            if sidecar_seen > MAX_SIDECAR_MEMBER_BYTES:
                                                raise ValueError(
                                                    f"Sidecar member '{name}' exceeded the "
                                                    f"{MAX_SIDECAR_MEMBER_BYTES // 1024} KiB limit while streaming."
                                                )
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

                                if not persistence_mgr._is_allowed_path(name, allowed_roots, excludes):
                                    raise ValueError(f"Disallowed path in Tier 1 archive: {name}")
                                tier1_uncompressed += member.size
                                if tier1_uncompressed > persistence_mgr.MAX_TAR_UNCOMPRESSED_BYTES:
                                    raise ValueError(
                                        f"Tier 1 config uncompressed size exceeds "
                                        f"{persistence_mgr.MAX_TAR_UNCOMPRESSED_BYTES // (1024 * 1024)} MiB limit"
                                    )
                                fobj = tf.extractfile(member)
                                data = fobj.read() if fobj else b""
                                tier1_entries.append((name, (member.mode & 0o777) or 0o644, member.mtime or int(time.time()), data))
                    except (tarfile.TarError, EOFError, OSError, zlib.error, json.JSONDecodeError, UnicodeDecodeError):
                        # P3-1 / M1: a wrong passphrase or corrupted ciphertext yields garbage
                        # plaintext; gzip/tar/manifest parsing fails (often mid-stream).
                        # Reap openssl first so a misleading parse error is never reported,
                        # and nothing tampered is staged before verification.
                        rc = 0
                        if decrypt_proc is not None:
                            rc = _finish_decrypt_proc(decrypt_proc, abort=True)
                            decrypt_proc = None
                        if encrypted or total_members == 0 or rc != 0:
                            raise ValueError("Decryption failed — wrong passphrase or corrupted backup.") from None
                        raise

                    if not tier1_entries:
                        if decrypt_proc is not None:
                            rc = _finish_decrypt_proc(decrypt_proc, abort=False)
                            decrypt_proc = None
                            if rc != 0:
                                raise ValueError("Decryption failed — wrong passphrase or corrupted backup.")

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
                    info = persistence_mgr.validate_tar_bytes(state_raw, "tier1")

                    # P3-1: commit-before-verify — the decryptor must have exited
                    # cleanly BEFORE _archive_state_to_history /
                    # _atomic_write_with_prev / staged-image rotation touch the USB,
                    # so a wrong passphrase or corrupted ciphertext can never leave
                    # a tampered/truncated plaintext behind.
                    if decrypt_proc is not None:
                        rc = _finish_decrypt_proc(decrypt_proc, abort=False)
                        _dp = decrypt_proc
                        decrypt_proc = None
                        if rc != 0:
                            raise ValueError("Decryption failed — wrong passphrase or corrupted backup.")
                        if envelope_version == 2:
                            # M1 fail-closed gate: openssl may already have exited
                            # while the pump is still reading the trailing tag —
                            # join the pump before trusting _mac_verified. Nothing
                            # staged is committed unless the EtM tag matched.
                            _pth = getattr(_dp, "_pump_thread", None)
                            if _pth is not None:
                                _pth.join(timeout=30)
                            if not getattr(_dp, "_mac_verified", False):
                                _mac_err = getattr(_dp, "_mac_error", "")
                                raise ValueError(
                                    "Decryption failed — authentication tag mismatch "
                                    "(wrong passphrase or corrupted/tampered backup)."
                                    + (f" [{_mac_err}]" if _mac_err else "")
                                )

                    # Atomic commit of Tier 1 state + all staged Tier 3 VM disk images
                    if (v2_dir / "state.tar.gz").is_file():
                        persistence_mgr._archive_state_to_history(v2_dir)
                    persistence_mgr._atomic_write_with_prev(v2_dir / "state.tar.gz", state_raw, info["sha256"])

                    restored_images = []
                    ram_warnings = []
                    for tmp, dst, sha_hex, sz, img_name in staged_images:
                        persistence_mgr._rotate_tmp_into_place(tmp, dst, sha_hex, write_sha=True)
                        warn = _sync_image_to_ram_best_effort(dst, img_name)
                        if warn:
                            ram_warnings.append(f"{img_name}: {warn}")
                        restored_images.append({"name": img_name, "size": sz, "sha256": sha_hex})
                except Exception:
                    for tmp, _dst, _sha, _sz, _nm in staged_images:
                        tmp.unlink(missing_ok=True)
                    raise
    finally:
        # P3-1: never leave an unreaped openssl decryptor behind (zombie process
        # or deadlocked pipe) on any exit path.
        if decrypt_proc is not None:
            _finish_decrypt_proc(decrypt_proc, abort=True)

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

def import_state_bytes(raw: bytes, passphrase: str = "") -> dict:
    """Validate uploaded Tier 1 state.tar.gz (or unified backup bundle) and stage to USB."""
    return import_backup_stream(io.BytesIO(raw), len(raw), passphrase=passphrase)

def _validate_image_name(name: str) -> str:
    clean = Path(name).name
    if not clean or clean != name or not re.match(r"^[a-zA-Z0-9._-]{1,96}$", clean):
        raise ValueError("Invalid image filename")
    if Path(clean).suffix.lower() not in persistence_mgr.ALLOWED_IMAGE_EXTS:
        raise ValueError(f"Unsupported image extension (allowed: {', '.join(sorted(persistence_mgr.ALLOWED_IMAGE_EXTS))})")
    return clean

# cgroup v2 charges tmpfs (shmem) pages written by a process to that process's
# cgroup. Syncing a multi-hundred-MiB VM image into /run/vm inside
# appliance-web.service (MemoryMax=192M) would blow its memory limit, so the
# copy is re-spawned in a transient systemd unit when running under the panel.
# Module-level paths keep unit tests able to point them at fakes.
_SELF_CGROUP_PATH = Path("/proc/self/cgroup")
_SYSTEMD_SYSTEM_DIR = Path("/run/systemd/system")

def _should_isolate_vm_sync() -> bool:
    """True only when running inside appliance-web.service with systemd-run available.

    False in unit tests / other cgroups, keeping the direct `cp` path untouched.
    """
    if not _SYSTEMD_SYSTEM_DIR.is_dir():
        return False
    if shutil.which("systemd-run") is None:
        return False
    try:
        cg = _SELF_CGROUP_PATH.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return "appliance-web.service" in cg

def stream_image_upload(name: str, rfile, content_length: int, overwrite: bool = False) -> dict:
    """Stream large Tier 3 VM disk directly from HTTP socket to USB /v2/images/<name> (zero /run tmpfs buffer).

    Duplicate-safety (UI overwrite confirmation): by default an existing image
    name is rejected with FileExistsError (HTTP 409 IMAGE_EXISTS) before a single
    payload byte is read. Callers passing overwrite=True may replace it —
    _rotate_tmp_into_place() atomically rotates the previous file to .prev.
    """
    clean = _validate_image_name(name)
    if content_length <= 0:
        raise ValueError("Content-Length header must be > 0 for image upload")

    with persistence_mgr.appliance_lock():
        with persistence_mgr.mount_persistence("rw") as (mnt, dev):
            st = os.statvfs(str(mnt))
            free_bytes = st.f_bavail * st.f_frsize
            if free_bytes < content_length + (32 * 1024 * 1024):
                raise RuntimeError("Insufficient free space on LABEL=persistence for VM image upload")

            img_dir = mnt / "v2" / "images"
            img_dir.mkdir(parents=True, exist_ok=True)
            dst = img_dir / clean
            # Fail-closed duplicate guard: reject before reading rfile or creating
            # tmp, so a plain re-upload can never silently clobber an existing image.
            if dst.exists() and not overwrite:
                raise FileExistsError(f"VM image '{clean}' already exists; pass overwrite=1 to replace it.")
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
            persistence_mgr._rotate_tmp_into_place(tmp, dst, sha_hex, write_sha=True)

            # Refresh /run/vm/<clean> atomically only when RAM & /run/vm tmpfs headroom are sufficient
            persistence_mgr.RAM_VM_DIR.mkdir(parents=True, exist_ok=True)
            ram_dst = persistence_mgr.RAM_VM_DIR / clean
            ram_tmp = persistence_mgr.RAM_VM_DIR / f".{clean}.tmp"
            ram_warn = ""
            try:
                st_src = dst.stat()
                alloc_bytes = st_src.st_blocks * 512 if st_src.st_blocks else st_src.st_size
                avail_ram = pm_boot._mem_available_bytes()
                vfs = os.statvfs(str(persistence_mgr.RAM_VM_DIR))
                avail_tmpfs = vfs.f_bavail * vfs.f_frsize
                if avail_ram and avail_ram < alloc_bytes + (256 * 1024 * 1024):
                    ram_warn = f" (Note: /run/vm/ sync skipped: low RAM {avail_ram // (1024*1024)} MiB; reboot to load)"
                elif avail_tmpfs < alloc_bytes + (16 * 1024 * 1024):
                    ram_warn = f" (Note: /run/vm/ sync skipped: low tmpfs {avail_tmpfs // (1024*1024)} MiB; reboot to load)"
                else:
                    # A-01: shared helper keeps the /run/vm tmpfs shmem out of
                    # appliance-web.service's cgroup via a transient unit.
                    cp_r = _copy_image_to_ram_tmp(dst, ram_tmp)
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
