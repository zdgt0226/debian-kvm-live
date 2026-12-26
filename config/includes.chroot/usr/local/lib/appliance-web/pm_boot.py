"""
Boot-time Tier 2/3 hydration, preload status reporting, Tier 2 cache sync and factory-reset marking (RAM budget aware).
"""

import grp
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import persistence_mgr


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
            r = persistence_mgr._run(["bird", "-p", "-c", "/etc/bird/bird.conf"], timeout=15)
            if r.returncode != 0:
                raise ValueError(f"bird -p validation failed: {r.stderr.strip()}")

    sb_cfg = Path("/etc/appliance/proxy/sing-box/config.json")
    if sb_cfg.is_file() and shutil.which("sing-box"):
        r = persistence_mgr._run(["sing-box", "check", "-c", str(sb_cfg)], timeout=15)
        if r.returncode != 0:
            raise ValueError(f"sing-box check failed: {r.stderr.strip()}")

    mr_cfg = Path("/etc/appliance/proxy/mirage-rs/config.json")
    if mr_cfg.is_file() and Path("/usr/local/bin/mirage-rs").is_file():
        r = persistence_mgr._run(["/usr/local/bin/mirage-rs", "check", "-c", str(mr_cfg)], timeout=15)
        if r.returncode != 0:
            raise ValueError(f"mirage-rs check failed: {r.stderr.strip()}")

def sync_cache(force: bool = False) -> dict:
    """Weekly validated atomic Tier 2 /v2/cache.tar.gz sync (no-op if unchanged or USB absent)."""
    if not persistence_mgr.find_persistence_device():
        return {"ok": True, "changed": False, "message": "LABEL=persistence not attached; skipped cache sync."}

    _validate_tier2_before_sync()
    raw, sha_hex, meta = persistence_mgr.build_tar_bytes("tier2")
    if meta["file_count"] == 0:
        return {"ok": True, "changed": False, "message": "No Tier 2 dynamic cache files present; skipped."}

    with persistence_mgr.appliance_lock():
        with persistence_mgr.mount_persistence("rw") as (mnt, dev):
            sha_file = mnt / "v2" / "cache.tar.gz.sha256"
            if not force and sha_file.is_file():
                old_sha = persistence_mgr._read_sha256_sidecar(sha_file)
                if old_sha and old_sha == sha_hex:
                    return {"ok": True, "changed": False, "message": "Tier 2 cache unchanged; 0 bytes written to USB."}
            persistence_mgr._atomic_write_with_prev(mnt / "v2" / "cache.tar.gz", raw, sha_hex)

    return {
        "ok": True,
        "changed": True,
        "sha256": sha_hex,
        "file_count": meta["file_count"],
        "message": f"Updated /v2/cache.tar.gz ({meta['file_count']} files) on USB and unmounted.",
    }

def mark_factory_reset() -> dict:
    with persistence_mgr.appliance_lock():
        with persistence_mgr.mount_persistence("rw") as (mnt, dev):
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
    expected = persistence_mgr._read_sha256_sidecar(sha_file)
    if not re.match(r"^[0-9a-f]{64}$", expected):
        return False
    return persistence_mgr._sha256_file(fpath).lower() == expected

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
        tmp = persistence_mgr.PRELOAD_STATUS_FILE.with_name(persistence_mgr.PRELOAD_STATUS_FILE.name + ".tmp")
        tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, persistence_mgr.PRELOAD_STATUS_FILE)
    except Exception:
        pass

def get_preload_status() -> dict:
    """Return last boot Tier 2/3 preload result, or an 'unknown' placeholder."""
    default = {"tier2": "unknown", "bins": [], "images": [], "plugins": [], "plugins_paused": [], "warnings": []}
    try:
        if persistence_mgr.PRELOAD_STATUS_FILE.is_file():
            data = json.loads(persistence_mgr.PRELOAD_STATUS_FILE.read_text(encoding="utf-8"))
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
    """Single post-switch_root RO USB mount: hydrates Tier 2 cache.tar.gz, /v2/bin/*,
    /v2/images/* -> /run/vm/, and (v5 P1) /v2/plugins/*.apkg -> /run/appliance-plugins/."""
    result = {"tier2": "none", "bins": [], "images": [], "plugins": [], "plugins_paused": [], "warnings": []}
    if not persistence_mgr.find_persistence_device():
        return result

    with persistence_mgr.appliance_lock():
        with persistence_mgr.mount_persistence("ro") as (mnt, _dev):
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
                    persistence_mgr.validate_tar_bytes(raw, "tier2")
                    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
                        for member in tf:
                            if member.name == "manifest.json" or member.isdir():
                                continue
                            dest = persistence_mgr.ROOT_DIR / member.name.lstrip("./")
                            dest.parent.mkdir(parents=True, exist_ok=True)
                            src_f = tf.extractfile(member)
                            if src_f is not None:
                                tmp_dest = dest.parent / f".{dest.name}.tmp"
                                tmp_dest.write_bytes(src_f.read())
                                os.chmod(tmp_dest, member.mode & 0o777)
                                os.replace(tmp_dest, dest)
                    _normalize_hydrated_tier2_perms(persistence_mgr.ROOT_DIR)
                    result["tier2"] = cand
                    break
                except Exception as exc:
                    result["warnings"].append(f"Tier 2 {cand} skipped: {exc}")

            # 2. User binaries (/v2/bin/* -> /usr/local/bin/)
            bin_dir = v2 / "bin"
            if bin_dir.is_dir():
                persistence_mgr.USER_BIN_DIR.mkdir(parents=True, exist_ok=True)
                for fp in sorted(bin_dir.iterdir()):
                    if not fp.is_file() or fp.name.endswith((".sha256", ".prev", ".tmp")):
                        continue
                    if not _verify_file_sha256(fp):
                        result["warnings"].append(f"Binary {fp.name} failed SHA-256")
                        continue
                    dst = persistence_mgr.USER_BIN_DIR / fp.name
                    tmp_bin = persistence_mgr.USER_BIN_DIR / f".{fp.name}.tmp"
                    shutil.copy2(fp, tmp_bin)
                    os.chmod(tmp_bin, 0o755)
                    os.replace(tmp_bin, dst)
                    result["bins"].append(fp.name)

            # 3. Tier 3 VM disk images (/v2/images/* -> /run/vm/ with automatic .prev fallback + RAM/tmpfs guard)
            img_dir = v2 / "images"
            if img_dir.is_dir():
                persistence_mgr.RAM_VM_DIR.mkdir(parents=True, exist_ok=True)
                logical_images = set()
                for entry in img_dir.iterdir():
                    if not entry.is_file():
                        continue
                    en = entry.name
                    if en.endswith(".prev"):
                        base = en[:-5]
                        if Path(base).suffix.lower() in persistence_mgr.ALLOWED_IMAGE_EXTS:
                            logical_images.add(base)
                    elif entry.suffix.lower() in persistence_mgr.ALLOWED_IMAGE_EXTS:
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
                        vfs = os.statvfs(str(persistence_mgr.RAM_VM_DIR))
                        avail_tmpfs = vfs.f_bavail * vfs.f_frsize
                        if avail_tmpfs < alloc_bytes + (16 * 1024 * 1024):
                            result["warnings"].append(
                                f"Insufficient /run/vm tmpfs ({avail_tmpfs // (1024*1024)} MiB) to preload {base_name}"
                            )
                            continue
                    except OSError:
                        pass
                    dst = persistence_mgr.RAM_VM_DIR / base_name
                    if not dst.exists():
                        tmp_dst = persistence_mgr.RAM_VM_DIR / f".{base_name}.tmp"
                        tmp_dst.unlink(missing_ok=True)
                        try:
                            cp_res = persistence_mgr._run(["cp", "--sparse=always", "-p", str(chosen), str(tmp_dst)], timeout=180)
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

            # 4. v5 plugins (/v2/plugins/*.apkg -> /run/appliance-plugins/<id>/).
            #    Zero new mounts: runs inside the read-only USB window above.
            #    Incompatible packages are recorded as paused_incompatible without
            #    blocking boot (fail-closed signature/hash checks still apply).
            try:
                import plugin_mgr
                plug_dir = v2 / "plugins"
                if plug_dir.is_dir():
                    plug_state = plugin_mgr.load_plugins_state()
                    for fp in sorted(plug_dir.iterdir()):
                        if not fp.is_file() or not fp.name.endswith(".apkg"):
                            continue
                        pid = fp.name[: -len(".apkg")]
                        if not plugin_mgr.PLUGIN_ID_RE.match(pid):
                            result["warnings"].append(f"Plugin {fp.name} ignored: invalid plugin id")
                            continue
                        entry = plug_state["plugins"].get(pid)
                        if not isinstance(entry, dict) or not entry.get("enabled"):
                            continue
                        if not _verify_file_sha256(fp):
                            result["warnings"].append(f"Plugin {fp.name} failed SHA-256; skipped")
                            continue
                        try:
                            raw = fp.read_bytes()
                        except OSError as exc:
                            result["warnings"].append(f"Plugin {fp.name} unreadable; skipped: {exc}")
                            continue
                        avail = _mem_available_bytes()
                        if avail and avail < (32 * 1024 * 1024):
                            result["warnings"].append(f"Insufficient RAM to hydrate plugin {pid}; skipped")
                            continue
                        staging = Path(tempfile.mkdtemp(prefix="appliance-apkg-boot-"))
                        try:
                            extracted = plugin_mgr.extract_and_verify_apkg(
                                raw, staging, allow_unsigned=bool(entry.get("allow_unsigned", False))
                            )
                            meta = extracted["meta"]
                            if meta["id"] != pid:
                                raise ValueError("package plugin id does not match its filename")
                            run_dir = plugin_mgr.PLUGINS_RUN_DIR / pid
                            shutil.rmtree(run_dir, ignore_errors=True)
                            run_dir.parent.mkdir(parents=True, exist_ok=True)
                            shutil.copytree(staging, run_dir)
                            result["plugins"].append(pid)
                        except plugin_mgr.PluginVersionIncompatible as exc:
                            result["plugins_paused"].append(pid)
                            result["warnings"].append(f"Plugin {pid} paused (incompatible): {exc}")
                        except Exception as exc:
                            result["warnings"].append(f"Plugin {fp.name} skipped: {exc}")
                        finally:
                            shutil.rmtree(staging, ignore_errors=True)
            except Exception as exc:
                result["warnings"].append(f"Plugin hydration skipped: {exc}")

    return result
