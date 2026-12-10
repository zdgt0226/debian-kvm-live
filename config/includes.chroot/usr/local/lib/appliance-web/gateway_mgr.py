"""
Side-Router Data Plane Manager (Phase 2+) for Debian KVM Live Appliance v4.
Manages:
  - Unified 5-Layer Gateway Profile (/etc/appliance/proxy/profile.json) compiled into sing-box or Mirage-rs JSON
  - On-demand proxy binary lifecycle for BOTH sing-box & Mirage-rs (GitHub Releases, mirror, offline upload, USB /v2/bin/)
  - On-demand live node telemetry (status, HTTP/TCPing delay, per-node & nftables global traffic, zero-downtime selector hot-switch)
  - BIRD 2 eBGP status & validated /etc/bird/nchnroutes.conf updates
"""

import base64
import concurrent.futures
import contextlib
import datetime
import grp
import gzip
import hashlib
import io
import ipaddress
import json
import os
import platform
import re
import secrets
import shutil
import socket
import subprocess
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import metrics_logs_mgr
import appinfo
import persistence_mgr
import singbox_codec


@contextlib.contextmanager
def _config_lock():
    fn = getattr(persistence_mgr, "config_lock", None)
    if callable(fn):
        with fn():
            yield
    else:
        yield

BIRD_CONF = Path("/etc/bird/bird.conf")
NCHNROUTES_CONF = Path("/etc/bird/nchnroutes.conf")
BIRD_ROUTES_CONF = Path("/etc/appliance/bird-routes.json")
BIRD_ROUTES_LAST_FILE = Path("/run/appliance-bird-routes-last.json")
BIRD_TIMER_DROPIN = Path("/run/systemd/system/appliance-bird-routes.timer.d/override.conf")
BIRD_TIMER_UNIT = "appliance-bird-routes.timer"
SUB_SYNC_TIMER_DROPIN = Path("/run/systemd/system/appliance-sub-sync.timer.d/override.conf")
SUB_SYNC_TIMER_UNIT = "appliance-sub-sync.timer"
SUB_UPDATE_SCHEDULES = {
    "manual": 0,
    "daily": 23 * 3600,
    "weekly": 6 * 86400 + 23 * 3600,
    "monthly": 29 * 86400 + 23 * 3600,
}
PROFILE_CONF = Path("/etc/appliance/proxy/profile.json")
MIRAGE_PROFILE_CONF = Path("/etc/appliance/proxy/mirage-rs/profile.json")
SS_SHARE_CONF = Path("/etc/appliance/proxy/ss-share.json")
SINGBOX_CONF = Path("/etc/appliance/proxy/sing-box/config.json")
MIRAGE_CONF = Path("/etc/appliance/proxy/mirage-rs/config.json")
SINGBOX_LOCAL_BIN = Path("/usr/local/bin/sing-box")
SINGBOX_LEGACY_BIN = Path("/usr/bin/sing-box")
MIRAGE_BIN = Path("/usr/local/bin/mirage-rs")
TPROXY_HELPER = Path("/usr/local/sbin/appliance-proxy-tproxy")
SB_EBPF_HELPER = Path("/usr/local/sbin/appliance-sb-ebpf")
SB_EBPF_STATE = Path("/run/appliance-sb-ebpf.json")
EBPF_FW_HELPER = Path("/usr/local/sbin/appliance-ebpf-fw")
EBPF_FW_STATE = Path("/run/appliance-ebpf-fw.json")

MAX_BINARY_UPLOAD_BYTES = 120 * 1024 * 1024  # 120 MiB cap for tar.gz / ELF upload
MAX_RELEASES_JSON_BYTES = 16 * 1024 * 1024   # 16 MiB cap (sing-box releases have ~80 assets/release)
GITHUB_RELEASES_API = {
    "sing-box": "https://api.github.com/repos/SagerNet/sing-box/releases?per_page=15",
    "mirage-rs": "https://api.github.com/repos/zdgt0226/Mirage-rs/releases?per_page=15",
}

# In-RAM session traffic accumulator for sing-box Clash API /connections (zero USB wear, zero background threads)
_TRAFFIC_LOCK = threading.Lock()
_CONN_SEEN = {}     # conn_id -> (up, down, tags)
_NODE_TOTALS = {}   # tag -> {"upload": int, "download": int}
_LAST_DELAYS = {}   # tag -> {"delay_ms": int|None, "status": "ok"|"timeout"|"err", "tested_at": float, "mode": str}
_GROUP_BEST = {}    # group_tag -> {"node": str, "delay_ms": int|None, "status": "ok"|"timeout", "tested_at": float}
_RULESET_REPO_CACHE = {}  # (owner, repo, branch, subpath) -> {"ts": float, "branch": str, "items": list}
RULESET_CACHE_TTL = 1800  # 30 minutes in RAM

ROUTE_LINE_RE = re.compile(
    r'^route\s+\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}\s+'
    r'(?:unreachable|blackhole|prohibit|via\s+\d{1,3}(?:\.\d{1,3}){3}|via\s+"[a-zA-Z0-9_.:-]{1,32}");$'
)


def _run(cmd, timeout=30):
    return subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)


def _host_go_arch() -> str:
    m = platform.machine().lower()
    if m in ("x86_64", "amd64"):
        return "amd64"
    if m in ("aarch64", "arm64"):
        return "arm64"
    return m


def _apply_mirror_prefix(url: str, mirror_prefix: str) -> str:
    mp = str(mirror_prefix or "").strip()
    if not mp:
        return url
    parsed = urllib.parse.urlsplit(mp)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Mirror prefix must start with http:// or https://")
    if not mp.endswith("/"):
        mp += "/"
    return mp + url


def resolve_engine_bin(engine: str) -> Path:
    if engine == "sing-box":
        if SINGBOX_LOCAL_BIN.is_file():
            return SINGBOX_LOCAL_BIN
        if SINGBOX_LEGACY_BIN.is_file():
            return SINGBOX_LEGACY_BIN
        return SINGBOX_LOCAL_BIN
    if engine == "mirage-rs":
        return MIRAGE_BIN
    raise ValueError(f"Unsupported proxy engine: {engine}")


def get_binary_info(engine: str) -> dict:
    bin_path = resolve_engine_bin(engine)
    installed = bin_path.is_file() and os.access(bin_path, os.X_OK)
    version = ""
    size = 0
    if installed:
        try:
            size = bin_path.stat().st_size
            cmd = [str(bin_path), "version"] if engine == "sing-box" else [str(bin_path), "--version"]
            r = _run(cmd, timeout=5)
            if r.returncode == 0 and r.stdout.strip():
                version = r.stdout.strip().splitlines()[0].strip()
        except Exception:
            version = "installed"
    return {
        "engine": engine,
        "installed": installed,
        "path": str(bin_path) if installed else str(SINGBOX_LOCAL_BIN if engine == "sing-box" else MIRAGE_BIN),
        "version": version,
        "size": size,
        "arch": _host_go_arch(),
        "is_local_bin": bin_path in (SINGBOX_LOCAL_BIN, MIRAGE_BIN),
    }


def list_engine_releases(engine: str = "sing-box", mirror_prefix: str = "", include_prerelease: bool = False) -> dict:
    if engine not in GITHUB_RELEASES_API:
        raise ValueError(f"Unsupported engine: {engine}")
    arch = _host_go_arch()
    url = _apply_mirror_prefix(GITHUB_RELEASES_API[engine], mirror_prefix)
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "Accept-Encoding": "gzip",
            "User-Agent": "Debian-KVM-Appliance-v4",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            blob = resp.read(MAX_RELEASES_JSON_BYTES + 1)
            if len(blob) > MAX_RELEASES_JSON_BYTES:
                raise RuntimeError("GitHub Releases API response exceeded 16 MiB limit.")
            if (resp.headers.get("Content-Encoding") or "").lower() == "gzip" or blob[:2] == b"\x1f\x8b":
                if blob[:2] == b"\x1f\x8b":
                    try:
                        blob = gzip.decompress(blob)
                    except (gzip.BadGzipFile, EOFError, OSError) as exc:
                        raise RuntimeError(f"Corrupt gzip payload from GitHub Releases API: {exc}") from exc
            raw = json.loads(blob.decode("utf-8", errors="replace"))
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Failed to query GitHub Releases (set a mirror prefix or upload offline binary): {exc}") from exc
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Invalid JSON returned by GitHub Releases API (check mirror URL): {exc}") from exc

    releases = []
    for rel in raw if isinstance(raw, list) else []:
        if rel.get("draft"):
            continue
        is_pre = bool(rel.get("prerelease"))
        if is_pre and not include_prerelease:
            continue
        tag = str(rel.get("tag_name") or "").strip()
        ver = tag.lstrip("v")
        asset_url = ""
        asset_name = ""
        asset_size = 0
        assets = rel.get("assets") or []
        if engine == "sing-box":
            suffix = f"-linux-{arch}.tar.gz"
            for a in assets:
                an = str(a.get("name") or "")
                if an.endswith(suffix) and "musl" not in an:
                    asset_name, asset_url, asset_size = an, str(a.get("browser_download_url") or ""), int(a.get("size") or 0)
                    break
        else:
            # Mirage-rs release assets are named `mirage-rs-amd64-musl`, `mirage-rs-amd64`, `mirage-rs-arm64-musl`, etc.
            # Prefer musl static build with embedded eBPF for maximum portability.
            pref_names = (f"mirage-rs-{arch}-musl", f"mirage-rs-{arch}")
            scored = []
            for a in assets:
                an = str(a.get("name") or "")
                low = an.lower()
                if low.endswith((".sha256", ".sig", ".bundle", ".txt", ".asc", ".deb", ".rpm")):
                    continue
                if low == pref_names[0]:
                    score = 100
                elif low == pref_names[1]:
                    score = 90
                elif arch in low and "mirage" in low:
                    score = (20 if "musl" in low else 10) + (5 if "ebpf" in low else 0)
                else:
                    continue
                scored.append((score, an, str(a.get("browser_download_url") or ""), int(a.get("size") or 0)))
            if scored:
                scored.sort(reverse=True)
                _, asset_name, asset_url, asset_size = scored[0]

        if not asset_url:
            continue
        checksum_url = ""
        for a in assets:
            an = str(a.get("name") or "")
            alow = an.lower()
            if alow == f"{asset_name.lower()}.sha256" or alow in ("checksums.txt", "sha256sums", "sha256sums.txt"):
                checksum_url = str(a.get("browser_download_url") or "")
                if alow == f"{asset_name.lower()}.sha256":
                    break
        releases.append({
            "tag": tag,
            "version": ver,
            "prerelease": is_pre,
            "published_at": str(rel.get("published_at") or "")[:10],
            "asset_name": asset_name,
            "asset_size": asset_size,
            "download_url": asset_url,
            "checksum_url": checksum_url,
        })
    return {"ok": True, "engine": engine, "arch": arch, "releases": releases}


def list_singbox_releases(mirror_prefix: str = "", include_prerelease: bool = False) -> dict:
    return list_engine_releases("sing-box", mirror_prefix=mirror_prefix, include_prerelease=include_prerelease)


def _extract_engine_binary_from_bytes(engine: str, filename: str, raw_bytes: bytes) -> bytes:
    if not raw_bytes or len(raw_bytes) < 64:
        raise ValueError("Uploaded file is empty or too small.")
    if len(raw_bytes) > MAX_BINARY_UPLOAD_BYTES:
        raise ValueError(f"File exceeds {MAX_BINARY_UPLOAD_BYTES // (1024 * 1024)} MiB limit.")
    if raw_bytes[:4] == b"\x7fELF":
        return raw_bytes

    if raw_bytes[:2] == b"\x1f\x8b" or str(filename or "").lower().endswith((".tar.gz", ".tgz")):
        try:
            with tarfile.open(fileobj=io.BytesIO(raw_bytes), mode="r:gz") as tf:
                candidates = []
                seen = 0
                for member in tf:
                    seen += 1
                    if seen > 1000:
                        raise ValueError("Archive exceeds maximum entry limit (1000).")
                    if not member.isfile() or member.size <= 64 or member.size > MAX_BINARY_UPLOAD_BYTES:
                        continue
                    base = os.path.basename(member.name)
                    if base == engine or base.startswith(engine):
                        candidates.insert(0, member)
                    elif not base.endswith((".txt", ".md", ".json", ".toml", ".service")):
                        candidates.append(member)
                for member in candidates:
                    extracted = tf.extractfile(member)
                    if extracted is None:
                        continue
                    blob = extracted.read()
                    if blob[:4] == b"\x7fELF":
                        return blob
        except tarfile.TarError as exc:
            raise ValueError(f"Failed to unpack .tar.gz archive: {exc}") from exc
        raise ValueError(f"Archive does not contain a valid Linux ELF '{engine}' binary.")

    raise ValueError(f"Unsupported binary format. Upload a Linux ELF '{engine}' executable or official .tar.gz archive.")


def _extract_engine_binary_to_file(engine: str, filename: str, src_path: Path, dst_path: Path) -> int:
    """Stream-extract ELF binary from a file (raw ELF or .tar.gz) to dst_path without holding full archive in RAM."""
    if not src_path.is_file():
        raise ValueError("Downloaded binary file missing.")
    fsize = src_path.stat().st_size
    if fsize < 64:
        raise ValueError("Uploaded file is empty or too small.")
    if fsize > MAX_BINARY_UPLOAD_BYTES:
        raise ValueError(f"File exceeds {MAX_BINARY_UPLOAD_BYTES // (1024 * 1024)} MiB limit.")

    with open(src_path, "rb") as f:
        magic = f.read(4)

    if magic == b"\x7fELF":
        shutil.copyfile(src_path, dst_path)
        return dst_path.stat().st_size

    if magic[:2] == b"\x1f\x8b" or str(filename or "").lower().endswith((".tar.gz", ".tgz")):
        try:
            with tarfile.open(name=str(src_path), mode="r:gz") as tf:
                candidates = []
                seen = 0
                for member in tf:
                    seen += 1
                    if seen > 1000:
                        raise ValueError("Archive exceeds maximum entry limit (1000).")
                    if not member.isfile() or member.size <= 64 or member.size > MAX_BINARY_UPLOAD_BYTES:
                        continue
                    base = os.path.basename(member.name)
                    if base == engine or base.startswith(engine):
                        candidates.insert(0, member)
                    elif not base.endswith((".txt", ".md", ".json", ".toml", ".service")):
                        candidates.append(member)
                for member in candidates:
                    extracted = tf.extractfile(member)
                    if extracted is None:
                        continue
                    head = extracted.read(4)
                    if head != b"\x7fELF":
                        continue
                    with open(dst_path, "wb") as out_f:
                        out_f.write(head)
                        shutil.copyfileobj(extracted, out_f, length=256 * 1024)
                    return dst_path.stat().st_size
        except tarfile.TarError as exc:
            raise ValueError(f"Failed to unpack .tar.gz archive: {exc}") from exc
        raise ValueError(f"Archive does not contain a valid Linux ELF '{engine}' binary.")

    raise ValueError(f"Unsupported binary format. Upload a Linux ELF '{engine}' executable or official .tar.gz archive.")


def _install_validated_binary_file(engine: str, tmp_p: Path, persist_usb: bool = True) -> dict:
    if engine not in ("sing-box", "mirage-rs"):
        raise ValueError(f"Unsupported proxy engine: {engine}")
    target = SINGBOX_LOCAL_BIN if engine == "sing-box" else MIRAGE_BIN
    target.parent.mkdir(parents=True, exist_ok=True)

    os.chmod(tmp_p, 0o755)
    ver_cmd = [str(tmp_p), "version"] if engine == "sing-box" else [str(tmp_p), "--version"]
    chk = _run(ver_cmd, timeout=10)
    if chk.returncode != 0:
        raise ValueError(f"Binary verification failed ({' '.join(ver_cmd)}): {(chk.stderr or chk.stdout).strip()}")
    ver_line = (chk.stdout.strip().splitlines() or ["ok"])[0].strip()
    elf_size = tmp_p.stat().st_size

    was_active = _run(["systemctl", "is-active", f"{engine}.service"], timeout=5).stdout.strip() == "active"
    if was_active:
        _run(["systemctl", "stop", f"{engine}.service"], timeout=20)

    staging = target.with_suffix(".new")
    shutil.copy2(tmp_p, staging)
    os.chmod(staging, 0o755)
    os.replace(staging, target)

    usb_note = ""
    if persist_usb:
        try:
            persistence_mgr.atomic_copy_to_usb(target, f"bin/{engine}", update_sha256=True)
            usb_note = f" Persisted to USB /v2/bin/{engine}."
        except Exception as exc:
            usb_note = f" Installed in RAM (USB persist warning: {exc})."

    if was_active:
        _run(["systemctl", "start", f"{engine}.service"], timeout=20)

    return {
        "ok": True,
        "engine": engine,
        "path": str(target),
        "version": ver_line,
        "size": elf_size,
        "message": f"Installed {ver_line} to {target}.{usb_note}",
        "binary": get_binary_info(engine),
    }


def _install_validated_binary(engine: str, elf_bytes: bytes, persist_usb: bool = True) -> dict:
    if engine not in ("sing-box", "mirage-rs"):
        raise ValueError(f"Unsupported proxy engine: {engine}")
    fd, tmp_path = tempfile.mkstemp(prefix=f"{engine}-install-", dir="/tmp")
    tmp_p = Path(tmp_path)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(elf_bytes)
        return _install_validated_binary_file(engine, tmp_p, persist_usb=persist_usb)
    finally:
        tmp_p.unlink(missing_ok=True)


def _verify_upstream_sha256(file_path: Path, asset_name: str, checksum_url: str, mirror_prefix: str = "") -> str:
    """Verify downloaded archive against upstream SHA-256 sidecar/checksums.txt when published."""
    if not checksum_url:
        return ""
    url = _apply_mirror_prefix(checksum_url, mirror_prefix)
    req = urllib.request.Request(url, headers={"User-Agent": "Debian-KVM-Appliance-v4"})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            txt = resp.read(256 * 1024).decode("utf-8", errors="replace")
    except Exception:
        return ""
    expected = ""
    for ln in txt.splitlines():
        parts = ln.strip().split()
        if not parts:
            continue
        if len(parts) == 1 and re.match(r"^[0-9a-fA-F]{64}$", parts[0]):
            expected = parts[0].lower()
            break
        if len(parts) >= 2 and re.match(r"^[0-9a-fA-F]{64}$", parts[0]):
            fname_tok = parts[-1].lstrip("*./")
            if fname_tok == asset_name or os.path.basename(fname_tok) == asset_name:
                expected = parts[0].lower()
                break
    if not expected:
        return ""
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(256 * 1024), b""):
            h.update(chunk)
    actual = h.hexdigest().lower()
    if actual != expected:
        raise ValueError(
            f"SHA-256 checksum mismatch for {asset_name}: expected {expected[:16]}..., got {actual[:16]}..."
        )
    return actual


def install_engine_from_github(engine: str = "sing-box", version: str = "latest", mirror_prefix: str = "", persist_usb: bool = True) -> dict:
    if engine not in ("sing-box", "mirage-rs"):
        raise ValueError(f"Unsupported engine: {engine}")
    arch = _host_go_arch()
    ver = str(version or "latest").strip().lstrip("v")
    dl_url = ""
    checksum_url = ""
    fname = engine

    if engine == "sing-box" and ver and ver.lower() != "latest":
        if not re.match(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9._-]+)?$", ver):
            raise ValueError(f"Invalid sing-box version format: {ver!r}")
        fname = f"sing-box-{ver}-linux-{arch}.tar.gz"
        dl_url = _apply_mirror_prefix(f"https://github.com/SagerNet/sing-box/releases/download/v{ver}/{fname}", mirror_prefix)
    else:
        rels = list_engine_releases(engine, mirror_prefix=mirror_prefix, include_prerelease=(ver != "" and ver != "latest")).get("releases") or []
        chosen = None
        if not ver or ver.lower() == "latest":
            chosen = rels[0] if rels else None
        else:
            for r in rels:
                if r["version"] == ver or r["tag"].lstrip("v") == ver:
                    chosen = r
                    break
        if not chosen:
            raise RuntimeError(f"No matching {engine} GitHub Release found for version '{version}' ({arch}).")
        dl_url = _apply_mirror_prefix(chosen["download_url"], mirror_prefix)
        checksum_url = str(chosen.get("checksum_url") or "")
        fname = chosen["asset_name"]

    req = urllib.request.Request(dl_url, headers={"User-Agent": "Debian-KVM-Appliance-v4"})
    dl_fd, dl_tmp = tempfile.mkstemp(prefix=f"{engine}-dl-", dir="/tmp")
    elf_fd, elf_tmp = tempfile.mkstemp(prefix=f"{engine}-elf-", dir="/tmp")
    os.close(elf_fd)
    dl_p, elf_p = Path(dl_tmp), Path(elf_tmp)
    try:
        try:
            total = 0
            with urllib.request.urlopen(req, timeout=90) as resp, os.fdopen(dl_fd, "wb") as out_f:
                while True:
                    chunk = resp.read(256 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_BINARY_UPLOAD_BYTES:
                        raise ValueError("Downloaded archive exceeds 120 MiB safety cap.")
                    out_f.write(chunk)
        except urllib.error.URLError as exc:
            raise RuntimeError(f"Failed to download {dl_url}: {exc}") from exc

        verified_sha = _verify_upstream_sha256(dl_p, fname, checksum_url, mirror_prefix=mirror_prefix)
        _extract_engine_binary_to_file(engine, fname, dl_p, elf_p)
        # Free downloaded archive immediately before staging/copying to /usr/local/bin and USB
        dl_p.unlink(missing_ok=True)
        res = _install_validated_binary_file(engine, elf_p, persist_usb=persist_usb)
        if verified_sha:
            res["sha256_verified"] = verified_sha
        return res
    finally:
        dl_p.unlink(missing_ok=True)
        elf_p.unlink(missing_ok=True)


def install_singbox_from_github(version: str = "latest", mirror_prefix: str = "", persist_usb: bool = True) -> dict:
    return install_engine_from_github("sing-box", version=version, mirror_prefix=mirror_prefix, persist_usb=persist_usb)


def install_engine_binary_bytes(engine: str, filename: str, raw_bytes: bytes, persist_usb: bool = True) -> dict:
    if engine not in ("sing-box", "mirage-rs"):
        raise ValueError(f"Unsupported proxy engine: {engine}")
    elf_bytes = _extract_engine_binary_from_bytes(engine, filename, raw_bytes)
    return _install_validated_binary(engine, elf_bytes, persist_usb=persist_usb)


def install_engine_binary_file(engine: str, filename: str, src_path: Path, persist_usb: bool = True) -> dict:
    """Stream-extract and install an uploaded engine binary/archive directly from disk (no 120 MiB RAM buffer)."""
    if engine not in ("sing-box", "mirage-rs"):
        raise ValueError(f"Unsupported proxy engine: {engine}")
    elf_fd, elf_tmp = tempfile.mkstemp(prefix=f"{engine}-elf-", dir="/tmp")
    os.close(elf_fd)
    elf_p = Path(elf_tmp)
    try:
        _extract_engine_binary_to_file(engine, filename, Path(src_path), elf_p)
        return _install_validated_binary_file(engine, elf_p, persist_usb=persist_usb)
    finally:
        elf_p.unlink(missing_ok=True)


def uninstall_engine_binary(engine: str, remove_usb: bool = True) -> dict:
    if engine not in ("sing-box", "mirage-rs"):
        raise ValueError(f"Unsupported proxy engine: {engine}")
    _run(["systemctl", "stop", f"{engine}.service"], timeout=20)
    target = SINGBOX_LOCAL_BIN if engine == "sing-box" else MIRAGE_BIN
    removed_ram = False
    if target.is_file():
        target.unlink()
        removed_ram = True

    with _config_lock():
        autostart = persistence_mgr.load_autostart()
        if autostart.get("proxy_engine") == engine:
            autostart["proxy_engine"] = ""
            persistence_mgr.save_autostart(autostart)

    usb_note = ""
    if remove_usb:
        try:
            with persistence_mgr.appliance_lock():
                with persistence_mgr.mount_persistence("rw") as (mnt, _dev):
                    for suffix in ("", ".sha256", ".prev"):
                        p = mnt / "v2" / "bin" / f"{engine}{suffix}"
                        if p.is_file():
                            p.unlink()
            usb_note = f" Removed /v2/bin/{engine} from USB."
        except Exception as exc:
            usb_note = f" (USB cleanup note: {exc})"

    return {
        "ok": True,
        "engine": engine,
        "removed_ram": removed_ram,
        "message": f"Uninstalled {engine} from {target}.{usb_note}",
        "binary": get_binary_info(engine),
    }


# ==================== UNIFIED PROFILE PERSISTENCE & COMPILATION ====================

def _profile_path_for(engine: str = "") -> Path:
    return MIRAGE_PROFILE_CONF if str(engine or "").strip() == "mirage-rs" else PROFILE_CONF


def load_gateway_profile(engine: str = "") -> dict:
    eng = str(engine or "").strip()
    path = _profile_path_for(eng)
    if path.is_file():
        try:
            norm = singbox_codec.normalize_gateway_profile(json.loads(path.read_text(encoding="utf-8")))
            if eng == "mirage-rs":
                norm["engine"] = "mirage-rs"
            elif norm.get("engine") == "mirage-rs":
                norm["engine"] = "sing-box"
            return norm
        except Exception:
            pass
    if eng == "mirage-rs":
        return singbox_codec.default_mirage_profile()
    return singbox_codec.default_gateway_profile("sing-box")


def save_gateway_profile(profile: dict, engine: str = "") -> dict:
    norm = singbox_codec.normalize_gateway_profile(profile)
    eng = str(engine or norm.get("engine") or "sing-box").strip()
    if eng == "mirage-rs":
        norm["engine"] = "mirage-rs"
    elif norm.get("engine") == "mirage-rs":
        norm["engine"] = "sing-box"
    path = _profile_path_for(eng)
    with _config_lock():
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(norm, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    return norm


def compile_gateway_profile(profile: dict, engine: str = "") -> dict:
    norm = singbox_codec.normalize_gateway_profile(profile)
    eng = engine if engine in singbox_codec.SUPPORTED_ENGINES else norm["engine"]
    norm["engine"] = eng
    ss_share = load_ss_share_config()
    if eng in ("sing-box", "sing-box-ebpf"):
        ver = get_binary_info("sing-box").get("version", "")
        compiled, warnings = singbox_codec.compile_to_singbox(norm, version_str=ver, ss_share=ss_share)
    else:
        compiled, warnings = singbox_codec.compile_to_mirage(norm, ss_share=ss_share)
    return {
        "ok": True,
        "engine": eng,
        "compiled": compiled,
        "content": json.dumps(compiled, indent=2, ensure_ascii=False) + "\n",
        "warnings": warnings,
    }


def _read_proxy_firewall_state() -> dict:
    """Return live TPROXY nftables, sing-box eBPF datapath, & eBPF redundant-firewall trim status."""
    tproxy_active = _run(["nft", "list", "table", "inet", "appliance_proxy"], timeout=5).returncode == 0
    ebpf_st = {"active": False, "removed_tables": [], "removed_chains": [], "removed_rules": []}
    if EBPF_FW_STATE.is_file():
        try:
            raw = json.loads(EBPF_FW_STATE.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                ebpf_st.update(raw)
        except Exception:
            pass
    sb_ebpf_active = Path("/sys/fs/bpf/appliance_sb_ebpf/tc_tproxy_ingress").exists()
    sb_ebpf_st = {"ifaces": [], "fakeip_range": "", "fakeip_enabled": False}
    if SB_EBPF_STATE.is_file():
        try:
            raw2 = json.loads(SB_EBPF_STATE.read_text(encoding="utf-8"))
            if isinstance(raw2, dict):
                sb_ebpf_st.update(raw2)
        except Exception:
            pass
    return {
        "tproxy_table_active": tproxy_active,
        "sb_ebpf_active": sb_ebpf_active,
        "sb_ebpf_ifaces": list(sb_ebpf_st.get("ifaces") or []),
        "sb_ebpf_fakeip_range": str(sb_ebpf_st.get("fakeip_range") or "") if sb_ebpf_st.get("fakeip_enabled") else "",
        "ebpf_fw_trimmed": bool(ebpf_st.get("active")),
        "ebpf_removed_tables": list(ebpf_st.get("removed_tables") or []),
        "ebpf_removed_chains": list(ebpf_st.get("removed_chains") or []),
        "ebpf_removed_rules": list(ebpf_st.get("removed_rules") or []),
    }


def _reconcile_live_proxy_firewall(engine: str) -> str:
    """Live-sync TPROXY nftables, sing-box eBPF LPM maps (custom FakeIP CIDR), or eBPF FW trim."""
    st = metrics_logs_mgr.read_proxy_status()
    if not st.get("running"):
        return ""
    active = str(st.get("active_engine") or "")
    if engine == "sing-box" and active == "sing-box":
        if EBPF_FW_HELPER.is_file():
            _run([str(EBPF_FW_HELPER), "restore"], timeout=10)
        if TPROXY_HELPER.is_file():
            _run([str(TPROXY_HELPER), "up"], timeout=10)
        fw = _read_proxy_firewall_state()
        return "TPROXY nftables active" if fw["tproxy_table_active"] else "TPROXY nftables disabled (manual mode)"
    if engine == "sing-box-ebpf" and active == "sing-box-ebpf":
        if EBPF_FW_HELPER.is_file():
            _run([str(EBPF_FW_HELPER), "apply", "--engine", "sing-box-ebpf"], timeout=10)
        if SB_EBPF_HELPER.is_file():
            _run([str(SB_EBPF_HELPER), "reload-maps"], timeout=10)
        fw = _read_proxy_firewall_state()
        fk = f" (FakeIP {fw['sb_ebpf_fakeip_range']})" if fw["sb_ebpf_fakeip_range"] else ""
        return f"sing-box eBPF maps synced{fk}"
    if engine == "mirage-rs" and active == "mirage-rs":
        if EBPF_FW_HELPER.is_file():
            _run([str(EBPF_FW_HELPER), "apply", "--engine", "mirage-rs"], timeout=10)
        fw = _read_proxy_firewall_state()
        n_trimmed = len(fw["ebpf_removed_tables"]) + len(fw["ebpf_removed_chains"]) + len(fw["ebpf_removed_rules"])
        return f"eBPF trimmed {n_trimmed} redundant FW items" if n_trimmed else "eBPF zero-TPROXY FW synced"
    return ""


def get_gateway_profile_overview(engine: str = "") -> dict:
    st = metrics_logs_mgr.read_proxy_status()
    autostart_eng = persistence_mgr.load_autostart().get("proxy_engine", "")
    req = str(engine or "").strip()
    if req in singbox_codec.SUPPORTED_ENGINES:
        eng = req
    elif st.get("running") and st.get("active_engine") in singbox_codec.SUPPORTED_ENGINES:
        eng = st["active_engine"]
    elif autostart_eng in singbox_codec.SUPPORTED_ENGINES:
        eng = autostart_eng
    else:
        eng = load_gateway_profile("sing-box")["engine"]
    prof = load_gateway_profile(eng)
    prof["engine"] = eng
    comp = compile_gateway_profile(prof, engine=eng)
    bins = {
        "sing-box": get_binary_info("sing-box"),
        "mirage-rs": get_binary_info("mirage-rs"),
    }
    return {
        "profile": prof,
        "engine": eng,
        "status": st,
        "fw_state": _read_proxy_firewall_state(),
        "binary": bins["sing-box"] if eng in ("sing-box", "sing-box-ebpf") else bins["mirage-rs"],
        "binaries": bins,
        "compiled_content": comp["content"],
        "compiled_warnings": comp["warnings"],
        "configured_autostart": autostart_eng,
    }


def apply_gateway_profile(profile: dict, engine: str = "", activate: bool = False) -> dict:
    norm = singbox_codec.normalize_gateway_profile(profile)
    eng = engine if engine in singbox_codec.SUPPORTED_ENGINES else norm["engine"]
    norm["engine"] = eng
    save_gateway_profile(norm, engine=eng)

    comp = compile_gateway_profile(norm, engine=eng)
    check_msgs = []
    bin_eng = "sing-box" if eng in ("sing-box", "sing-box-ebpf") else "mirage-rs"
    save_proxy_config(bin_eng, comp["content"])
    bin_info = get_binary_info(bin_eng)
    if bin_info["installed"]:
        check_msgs.append(check_proxy_config(bin_eng).get("message", "ok"))
    elif activate:
        raise ValueError(f"{bin_eng} binary is not installed. Click Manage Binary to download or upload it first.")

    if activate:
        sw = switch_proxy_engine(eng)
        return {
            "ok": True,
            "engine": eng,
            "profile": norm,
            "fw_state": _read_proxy_firewall_state(),
            "compiled_content": comp["content"],
            "warnings": comp["warnings"],
            "message": sw.get("message", f"Compiled and activated {eng}."),
        }

    fw_note = _reconcile_live_proxy_firewall(eng)
    if fw_note:
        check_msgs.append(fw_note)
    chk_str = " | ".join(m for m in check_msgs if m)
    return {
        "ok": True,
        "engine": eng,
        "profile": norm,
        "fw_state": _read_proxy_firewall_state(),
        "compiled_content": comp["content"],
        "warnings": comp["warnings"],
        "message": f"Saved profile & compiled {eng} config" + (f" ({chk_str})" if chk_str else "."),
    }


def _normalize_sub_schedule(raw: str) -> str:
    val = str(raw or "").strip().lower()
    if val in SUB_UPDATE_SCHEDULES:
        return val
    return "manual"


def reconcile_sub_sync_timer() -> dict:
    """Enable/stop RAM-only appliance-sub-sync.timer based on whether any subscription uses auto-update."""
    auto_count = 0
    for eng in ("sing-box", "mirage-rs"):
        try:
            prof = load_gateway_profile(eng)
            for s in (prof.get("subscriptions") or []):
                if s.get("enabled", True) and _normalize_sub_schedule(s.get("update_schedule")) != "manual":
                    auto_count += 1
        except Exception:
            pass

    has_systemd = Path("/run/systemd/system").is_dir()
    if auto_count > 0:
        dropin = (
            "# Managed in RAM by appliance-web from proxy profile subscriptions\n"
            "[Timer]\n"
            "OnCalendar=\n"
            "OnCalendar=*-*-* 04:30:00\n"
            "RandomizedDelaySec=20m\n"
            "Persistent=false\n"
        )
        prev_dropin = SUB_SYNC_TIMER_DROPIN.read_text(encoding="utf-8") if SUB_SYNC_TIMER_DROPIN.is_file() else ""
        dropin_changed = prev_dropin != dropin
        if dropin_changed:
            SUB_SYNC_TIMER_DROPIN.parent.mkdir(parents=True, exist_ok=True)
            tmp = SUB_SYNC_TIMER_DROPIN.with_suffix(".conf.tmp")
            tmp.write_text(dropin, encoding="utf-8")
            os.chmod(tmp, 0o644)
            os.replace(tmp, SUB_SYNC_TIMER_DROPIN)
        if has_systemd:
            is_act = _run(["systemctl", "is-active", "--quiet", SUB_SYNC_TIMER_UNIT], timeout=5).returncode == 0
            if dropin_changed:
                _run(["systemctl", "daemon-reload"], timeout=15)
            if dropin_changed or not is_act:
                _run(["systemctl", "restart", SUB_SYNC_TIMER_UNIT], timeout=15)
    else:
        if has_systemd and _run(["systemctl", "is-active", "--quiet", SUB_SYNC_TIMER_UNIT], timeout=5).returncode == 0:
            _run(["systemctl", "stop", SUB_SYNC_TIMER_UNIT], timeout=15)
        removed = False
        try:
            if SUB_SYNC_TIMER_DROPIN.is_file():
                SUB_SYNC_TIMER_DROPIN.unlink()
                removed = True
            if SUB_SYNC_TIMER_DROPIN.parent.is_dir() and not any(SUB_SYNC_TIMER_DROPIN.parent.iterdir()):
                SUB_SYNC_TIMER_DROPIN.parent.rmdir()
        except OSError:
            pass
        if has_systemd and removed:
            _run(["systemctl", "daemon-reload"], timeout=15)

    return {"active": auto_count > 0, "scheduled_subscriptions": auto_count}


def run_scheduled_subscription_sync(force: bool = False) -> dict:
    """Refresh all due subscriptions across sing-box and mirage-rs; reload active engine if its nodes updated."""
    now_ts = int(time.time())
    st = metrics_logs_mgr.read_proxy_status()
    active_eng = st.get("active_engine") or "none"
    active_bucket = "mirage-rs" if active_eng == "mirage-rs" else ("sing-box" if active_eng in ("sing-box", "sing-box-ebpf") else "")
    updated = []
    errors = []
    touched_buckets = set()

    for bucket in ("sing-box", "mirage-rs"):
        prof = load_gateway_profile(bucket)
        for s in list(prof.get("subscriptions") or []):
            sched = _normalize_sub_schedule(s.get("update_schedule"))
            min_age = SUB_UPDATE_SCHEDULES.get(sched, 0)
            if not s.get("enabled", True) or min_age <= 0:
                continue
            last_ts = int(s.get("updated_ts") or 0)
            if not force and last_ts > 0 and (now_ts - last_ts) < min_age:
                continue
            try:
                res = sync_subscription(sub_id=str(s.get("id") or ""), engine=bucket, reconcile_timer=False)
                updated.append({"engine": bucket, "id": s.get("id"), "name": s.get("name"), "nodes": res.get("added_count", 0)})
                touched_buckets.add(bucket)
            except Exception as exc:
                errors.append({"engine": bucket, "id": s.get("id"), "name": s.get("name"), "error": str(exc)})

    reloaded_engine = ""
    if st.get("running") and active_bucket and active_bucket in touched_buckets:
        try:
            prof = load_gateway_profile(active_bucket)
            apply_gateway_profile(prof, engine=active_eng, activate=True)
            reloaded_engine = active_eng
        except Exception as exc:
            errors.append({"engine": active_eng, "error": f"reload failed: {exc}"})

    return {"ok": len(errors) == 0, "updated": updated, "errors": errors, "reloaded_engine": reloaded_engine}


def sync_subscription(
    sub_id: str = "",
    name: str = "",
    url: str = "",
    engine: str = "",
    update_schedule: str = "",
    reconcile_timer: bool = True,
) -> dict:
    """Create or update a persisted subscription and refresh only its owned nodes in the engine's isolated profile."""
    eng = "mirage-rs" if str(engine or "").strip() == "mirage-rs" else "sing-box"
    with _config_lock():
        prof = load_gateway_profile(eng)
        subs = list(prof.get("subscriptions") or [])
        sid = str(sub_id or "").strip()
        existing_sub = next((s for s in subs if s["id"] == sid), None) if sid else None

        target_url = str(url or (existing_sub["url"] if existing_sub else "")).strip()
        if not target_url:
            raise ValueError("Subscription URL is required.")
        parsed_u = urllib.parse.urlsplit(target_url)
        default_name = parsed_u.hostname or "Subscription"
        sub_name = str(name or (existing_sub["name"] if existing_sub else "") or default_name).strip()[:64]
        if str(update_schedule or "").strip():
            sched_raw = str(update_schedule).strip().lower()
            if sched_raw not in SUB_UPDATE_SCHEDULES:
                raise ValueError(f"Unsupported subscription update_schedule '{sched_raw}'.")
            sub_sched = sched_raw
        else:
            sub_sched = _normalize_sub_schedule(existing_sub.get("update_schedule") if existing_sub else "manual")
        if not sid:
            sid = "sub-" + hashlib.sha256(f"{target_url}:{time.time()}".encode("utf-8")).hexdigest()[:8]

    fetched = singbox_codec.fetch_and_parse_subscription(target_url)
    raw_nodes = fetched.get("outbounds") or []
    warns = list(fetched.get("warnings") or [])
    if eng == "mirage-rs":
        compat = [ob for ob in raw_nodes if str(ob.get("type") or "").lower() in singbox_codec.MIRAGE_SUPPORTED_NODE_TYPES]
        skipped = len(raw_nodes) - len(compat)
        if skipped > 0:
            warns.append(f"Skipped {skipped} non-Mirage node(s); Mirage-rs supports mirage/pyreality/shadowsocks/wireguard.")
        raw_nodes = compat

    with _config_lock():
        # Re-read profile after network I/O so concurrent edits to other subs/nodes/rules are never clobbered
        prof = load_gateway_profile(eng)
        subs = list(prof.get("subscriptions") or [])
        existing_sub = next((s for s in subs if s["id"] == sid), None)

        # Remember previous selector/urltest/enabled flags for nodes in this subscription
        prev_prefs = {
            n["tag"]: (bool(n.get("in_selector", True)), bool(n.get("in_urltest", False)), bool(n.get("enabled", True)))
            for n in (prof.get("nodes") or [])
            if n.get("sub_id") == sid and n.get("tag")
        }
        kept_nodes = [n for n in (prof.get("nodes") or []) if n.get("sub_id") != sid]
        used_tags = {n.get("tag") for n in kept_nodes} | {
            "direct", "block",
            (prof.get("groups") or {}).get("selector_tag", "proxy"),
            (prof.get("groups") or {}).get("urltest_tag", "auto"),
        }

        rename_map = {}
        new_nodes = []
        for ob in raw_nodes:
            item = dict(ob)
            orig_tag = str(item.get("tag") or item.get("type") or "node").strip()
            tag = orig_tag
            seq = 2
            while tag in used_tags:
                tag = f"{orig_tag}-{seq}"
                seq += 1
            if tag != orig_tag:
                rename_map[orig_tag] = tag
            item["tag"] = tag
            item["sub_id"] = sid
            is_underlay = str(item.get("type") or "").lower() == "shadowtls"
            if tag in prev_prefs:
                item["in_selector"], item["in_urltest"], item["enabled"] = prev_prefs[tag]
            else:
                item.setdefault("in_selector", not is_underlay)
                item.setdefault("in_urltest", False)
                item.setdefault("enabled", True)
            used_tags.add(tag)
            new_nodes.append(item)

        for item in new_nodes:
            if item.get("detour") and item["detour"] in rename_map:
                item["detour"] = rename_map[item["detour"]]

        now_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        sub_rec = {
            "id": sid,
            "name": sub_name,
            "url": target_url,
            "update_schedule": sub_sched,
            "updated_at": now_str,
            "updated_ts": int(time.time()),
            "node_count": len(new_nodes),
            "enabled": True,
        }
        if existing_sub:
            subs = [sub_rec if s["id"] == sid else s for s in subs]
        else:
            subs.append(sub_rec)

        prof["subscriptions"] = subs
        prof["nodes"] = kept_nodes + new_nodes
        saved = save_gateway_profile(prof, engine=eng)
    if reconcile_timer:
        reconcile_sub_sync_timer()
    return {
        "ok": True,
        "subscription": sub_rec,
        "format": fetched.get("format", ""),
        "added_count": len(new_nodes),
        "warnings": warns,
        "profile": saved,
        "message": f"Updated '{sub_name}': {len(new_nodes)} node(s) ({fetched.get('format', 'auto')}).",
    }


def delete_subscription(sub_id: str, engine: str = "") -> dict:
    sid = str(sub_id or "").strip()
    if not sid:
        raise ValueError("Subscription ID is required.")
    eng = "mirage-rs" if str(engine or "").strip() == "mirage-rs" else "sing-box"
    with _config_lock():
        prof = load_gateway_profile(eng)
        before_subs = len(prof.get("subscriptions") or [])
        before_nodes = len(prof.get("nodes") or [])
        prof["subscriptions"] = [s for s in (prof.get("subscriptions") or []) if s.get("id") != sid]
        if len(prof["subscriptions"]) == before_subs:
            raise ValueError(f"Subscription '{sid}' not found.")
        prof["nodes"] = [n for n in (prof.get("nodes") or []) if n.get("sub_id") != sid]
        removed_nodes = before_nodes - len(prof["nodes"])
        saved = save_gateway_profile(prof, engine=eng)
    reconcile_sub_sync_timer()
    return {
        "ok": True,
        "removed_nodes": removed_nodes,
        "profile": saved,
        "message": f"Removed subscription and {removed_nodes} node(s).",
    }


# ==================== ON-DEMAND LIVE TELEMETRY, DELAY TEST & HOT SWITCH ====================

def _api_base_url(profile: dict) -> str:
    listen = str((profile.get("misc") or {}).get("api_listen") or "127.0.0.1:9090").strip()
    if listen.startswith(":"):
        listen = "127.0.0.1" + listen
    elif listen.startswith("0.0.0.0:"):
        listen = "127.0.0.1:" + listen.split(":", 1)[1]
    return f"http://{listen}"


def _http_json(url: str, method: str = "GET", body=None, timeout: float = 4.0):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(2 * 1024 * 1024).decode("utf-8", errors="replace")
        return json.loads(raw) if raw.strip() else {}


def _accumulate_singbox_connections(conns: list):
    """Incrementally aggregate per-outbound upload/download bytes in RAM from Clash API /connections."""
    with _TRAFFIC_LOCK:
        active_ids = set()
        for c in conns or []:
            cid = str(c.get("id") or "")
            if not cid:
                continue
            active_ids.add(cid)
            up = int(c.get("upload") or 0)
            down = int(c.get("download") or 0)
            chains = [str(x) for x in (c.get("chains") or []) if x]
            prev_up, prev_down, _ = _CONN_SEEN.get(cid, (0, 0, chains))
            du = max(0, up - prev_up)
            dd = max(0, down - prev_down)
            _CONN_SEEN[cid] = (up, down, chains)
            for tag in chains:
                rec = _NODE_TOTALS.setdefault(tag, {"upload": 0, "download": 0})
                rec["upload"] += du
                rec["download"] += dd
        # Prune closed connection IDs so RAM stays bounded
        for stale in list(_CONN_SEEN.keys()):
            if stale not in active_ids:
                _CONN_SEEN.pop(stale, None)
        return {k: dict(v) for k, v in _NODE_TOTALS.items()}


def get_proxy_telemetry(engine: str = "") -> dict:
    st = metrics_logs_mgr.read_proxy_status()
    active_eng = st.get("active_engine") or "none"
    prof_eng = "mirage-rs" if (engine == "mirage-rs" or (not engine and active_eng == "mirage-rs")) else "sing-box"
    prof = load_gateway_profile(prof_eng)
    base = _api_base_url(prof)
    nft_cnts = metrics_logs_mgr.read_nft_counters()
    tproxy_cnt = nft_cnts.get("appliance_proxy.tproxy_redirected") or {"packets": 0, "bytes": 0}
    if active_eng == "sing-box-ebpf" and SB_EBPF_HELPER.is_file():
        rs = _run([str(SB_EBPF_HELPER), "stats"], timeout=4)
        if rs.returncode == 0 and rs.stdout.strip():
            try:
                es = json.loads(rs.stdout)
                tproxy_cnt = {"packets": int(es.get("packets") or 0), "bytes": int(es.get("bytes") or 0)}
            except Exception:
                pass

    sel_tag = (prof.get("groups") or {}).get("selector_tag") or "proxy"
    ut_tags = [g["tag"] for g in (prof.get("urltest_groups") or []) if g.get("tag")]
    url_tag = ut_tags[0] if ut_tags else ((prof.get("groups") or {}).get("urltest_tag") or "auto")
    nodes_info = {}
    group_now = {}
    selected_now = ""
    urltest_now = ""
    active_conns = 0
    total_up = 0
    total_down = 0

    if st.get("running") and active_eng in ("sing-box", "sing-box-ebpf"):
        try:
            px = _http_json(f"{base}/proxies", timeout=2.5).get("proxies") or {}
            if sel_tag in px:
                selected_now = str(px[sel_tag].get("now") or "")
            if url_tag in px:
                urltest_now = str(px[url_tag].get("now") or "")
            for ut in ut_tags:
                if ut in px and px[ut].get("now"):
                    group_now[ut] = str(px[ut]["now"])
            for tag, pinfo in px.items():
                hist = pinfo.get("history") or []
                last_d = hist[-1].get("delay") if hist else None
                nodes_info[tag] = {
                    "alive": bool(pinfo.get("alive", last_d is not None and last_d > 0)),
                    "delay_ms": int(last_d) if (isinstance(last_d, (int, float)) and last_d > 0) else None,
                    "now": str(pinfo.get("now") or ""),
                    "upload": 0,
                    "download": 0,
                }
        except Exception:
            pass
        try:
            cd = _http_json(f"{base}/connections", timeout=2.5)
            conns = cd.get("connections") or []
            active_conns = len(conns)
            total_up = int(cd.get("uploadTotal") or 0)
            total_down = int(cd.get("downloadTotal") or 0)
            totals = _accumulate_singbox_connections(conns)
            for tag, tr in totals.items():
                rec = nodes_info.setdefault(tag, {"alive": True, "delay_ms": None, "now": "", "upload": 0, "download": 0})
                rec["upload"] = tr["upload"]
                rec["download"] = tr["download"]
        except Exception:
            pass
    elif st.get("running") and active_eng == "mirage-rs":
        try:
            mp = _http_json(f"{base}/api/proxies", timeout=2.5)
            for grp_item in (mp.get("groups") or []):
                gtag = grp_item.get("tag") or ""
                gnow = str(grp_item.get("now") or grp_item.get("selected") or "")
                if gtag == sel_tag:
                    selected_now = gnow
                if gtag == url_tag:
                    urltest_now = gnow
                if gtag and gnow:
                    group_now[gtag] = gnow
                for mem in (grp_item.get("members") or grp_item.get("nodes") or []):
                    if isinstance(mem, dict) and mem.get("tag"):
                        nodes_info[mem["tag"]] = {
                            "alive": bool(mem.get("healthy", True)),
                            "delay_ms": mem.get("rtt_ms") or mem.get("delay_ms"),
                            "now": "",
                            "upload": int(mem.get("tx_bytes") or 0),
                            "download": int(mem.get("rx_bytes") or 0),
                        }
        except Exception:
            pass
        try:
            ov = _http_json(f"{base}/api/overview", timeout=2.5)
            active_conns = int(ov.get("active_connections") or 0)
            total_up = int(ov.get("tx_bytes") or ov.get("upload_bytes") or 0)
            total_down = int(ov.get("rx_bytes") or ov.get("download_bytes") or 0)
        except Exception:
            pass

    # Merge any recent manual TCPing/HTTP test results & group fastest results from RAM cache
    group_best = {}
    with _TRAFFIC_LOCK:
        for tag, cached in _LAST_DELAYS.items():
            rec = nodes_info.setdefault(tag, {"alive": False, "delay_ms": None, "now": "", "upload": 0, "download": 0})
            if rec["delay_ms"] is None and cached.get("delay_ms") is not None:
                rec["delay_ms"] = cached["delay_ms"]
            if cached.get("mode"):
                rec["delay_mode"] = cached["mode"]
            if cached.get("status"):
                rec["test_status"] = cached["status"]
                if not st.get("running"):
                    rec["alive"] = cached["status"] == "ok"
        for gtag, gb in _GROUP_BEST.items():
            group_best[gtag] = dict(gb)
            if gtag not in group_now and gb.get("node"):
                group_now[gtag] = gb["node"]
            if gtag == url_tag and not urltest_now and gb.get("node"):
                urltest_now = gb["node"]

    return {
        "running": bool(st.get("running")),
        "active_engine": active_eng,
        "rss_mb": st.get("rss_mb", 0.0),
        "selected_now": selected_now,
        "urltest_now": urltest_now,
        "group_now": group_now,
        "group_best": group_best,
        "active_conns": active_conns,
        "total_upload": total_up,
        "total_download": total_down,
        "nft_tproxy": tproxy_cnt,
        "nodes": nodes_info,
    }


def _tcping_ms(host: str, port: int, timeout_s: float = 3.0):
    if not host or not port:
        return None
    t0 = time.monotonic()
    try:
        with socket.create_connection((host, int(port)), timeout=timeout_s):
            return max(1, int((time.monotonic() - t0) * 1000))
    except OSError:
        return None


def _alloc_free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _build_ephemeral_probe_config(probe_nodes: list, all_nodes: list, port: int, version_str: str = "") -> dict:
    """Build a minimal loopback-only sing-box config (inbounds: []) for real end-to-end Clash API delay tests."""
    ver = singbox_codec._parse_version_tuple(version_str)
    is_112 = (ver >= (1, 12, 0)) if ver != (0, 0, 0) else True

    all_by_tag = {
        str(n.get("tag") or "").strip(): n
        for n in (all_nodes or [])
        if isinstance(n, dict) and n.get("tag")
    }
    outbounds = []
    endpoints = []
    added_tags = set()

    def _add_node_with_detours(node: dict, depth: int = 0):
        if depth > 4 or not isinstance(node, dict):
            return
        tag = str(node.get("tag") or "").strip()
        nt = str(node.get("type") or "").lower()
        if not tag or tag in added_tags or nt not in singbox_codec.SINGBOX_SUPPORTED_NODE_TYPES:
            return
        det = str(node.get("detour") or "").strip()
        if det and det not in added_tags and det in all_by_tag:
            _add_node_with_detours(all_by_tag[det], depth + 1)
        added_tags.add(tag)
        clean = singbox_codec._clean_outbound_node(node)
        if nt == "wireguard" and is_112:
            endpoints.append(singbox_codec._wireguard_node_to_endpoint(clean))
        else:
            outbounds.append(clean)

    for n in probe_nodes or []:
        _add_node_with_detours(n)
    outbounds.append({"type": "direct", "tag": "direct"})

    if is_112:
        dns_obj = {
            "servers": [{"type": "udp", "tag": "dns-local", "server": "223.5.5.5", "server_port": 53}],
            "final": "dns-local",
        }
        route_obj = {"default_domain_resolver": "dns-local", "final": "direct"}
    else:
        dns_obj = {
            "servers": [{"tag": "dns-local", "address": "223.5.5.5", "detour": "direct"}],
            "final": "dns-local",
        }
        route_obj = {"final": "direct"}

    cfg = {
        "log": {"level": "error"},
        "dns": dns_obj,
        "inbounds": [],
        "outbounds": outbounds,
        "route": route_obj,
        "experimental": {
            "clash_api": {
                "external_controller": f"127.0.0.1:{port}",
            }
        },
    }
    if endpoints:
        cfg["endpoints"] = endpoints
    return cfg


def _probe_clash_delay(base_url: str, tag: str, test_url: str, timeout_ms: int):
    timeout_s = timeout_ms / 1000.0
    q = urllib.parse.urlencode({"timeout": str(timeout_ms), "url": test_url})
    try:
        res = _http_json(f"{base_url}/proxies/{urllib.parse.quote(tag, safe='')}/delay?{q}", timeout=timeout_s + 1.5)
        if isinstance(res.get("delay"), (int, float)) and res["delay"] > 0:
            return int(res["delay"])
    except Exception:
        pass
    return None


def _probe_via_ephemeral_singbox(probe_nodes: list, all_nodes: list, test_url: str, timeout_ms: int) -> tuple:
    """Spawn a temporary loopback-only sing-box process to execute REAL HTTP/TLS/Reality/AnyTLS delay tests."""
    sb_bin = resolve_engine_bin("sing-box")
    if not sb_bin.is_file():
        return {}, "sing-box binary not installed"
    bin_info = get_binary_info("sing-box")
    port = _alloc_free_loopback_port()
    cfg = _build_ephemeral_probe_config(probe_nodes, all_nodes, port, bin_info.get("version") or "")
    tmp_path = None
    proc = None
    delays = {}
    err_msg = ""
    try:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", prefix="sb-probe-", delete=False, encoding="utf-8") as tf:
            json.dump(cfg, tf, ensure_ascii=False)
            tmp_path = tf.name
        proc = subprocess.Popen(
            [str(sb_bin), "run", "-c", tmp_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        # Wait up to 3s for Clash API loopback listener to come up
        ready = False
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                err_msg = (proc.stderr.read() if proc.stderr else "").strip()[:240]
                break
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.12):
                    ready = True
                    break
            except OSError:
                time.sleep(0.06)
        if ready:
            ephem_base = f"http://127.0.0.1:{port}"
            tags = [str(n.get("tag") or "").strip() for n in probe_nodes if n.get("tag")]

            def _do_tag(tg: str):
                return tg, _probe_clash_delay(ephem_base, tg, test_url, timeout_ms)

            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
                for tg, ms in ex.map(_do_tag, tags):
                    delays[tg] = ms
        elif not err_msg:
            err_msg = "ephemeral sing-box probe listener timed out"
    except Exception as exc:
        err_msg = str(exc)[:240]
    finally:
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=1)
                except Exception:
                    pass
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
    return delays, err_msg


def _probe_via_ephemeral_mirage(nodes: list, test_url: str, timeout_ms: int) -> dict:
    """Run real Mirage-rs handshake + auth + HTTP probe using `mirage-rs test -c <tmp>`."""
    if not MIRAGE_BIN.is_file() or not nodes:
        return {}
    clean_nodes = []
    for n in nodes:
        if str(n.get("type") or "").lower() != "mirage":
            continue
        c = singbox_codec._clean_outbound_node(n)
        c.setdefault("pool_size", 4)
        clean_nodes.append(c)
    if not clean_nodes:
        return {}
    cfg = {
        "schema_version": 1,
        "inbounds": [{"type": "mixed", "tag": "dummy-in", "listen": "127.0.0.1", "port": 19999}],
        "outbounds": clean_nodes + [{"type": "direct", "tag": "direct"}],
        "routing": {"default_outbound": clean_nodes[0]["tag"], "rules": []},
    }
    probe_url = test_url.replace("https://", "http://", 1) if test_url.startswith("https://") else test_url
    if not probe_url.startswith("http://"):
        probe_url = "http://www.gstatic.com/generate_204"
    timeout_s = max(2, min(15, int(round(timeout_ms / 1000.0))))
    out = {}
    fd, tmp_path = tempfile.mkstemp(prefix="mirage-probe-", suffix=".json", dir="/tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(cfg, f)
        for c in clean_nodes:
            tg = c["tag"]
            r = _run(
                [str(MIRAGE_BIN), "test", "-c", tmp_path, "--tag", tg, "--timeout", str(timeout_s), "--probe-url", probe_url],
                timeout=timeout_s + 8,
            )
            txt = (r.stdout or "") + "\n" + (r.stderr or "")
            m = re.search(r"(\d+(?:\.\d+)?)\s*ms", txt, re.I)
            if r.returncode == 0 and m:
                out[tg] = max(1, int(round(float(m.group(1)))))
            else:
                out[tg] = None
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
    return out


def test_nodes_delay(nodes: list, mode: str = "http", test_url: str = "https://www.gstatic.com/generate_204", timeout_ms: int = 4000, group_tag: str = "", engine: str = "") -> dict:
    prof_eng = "mirage-rs" if str(engine or "").strip() == "mirage-rs" else "sing-box"
    prof = load_gateway_profile(prof_eng)
    st = metrics_logs_mgr.read_proxy_status()
    active_eng = st.get("active_engine") or "none"
    base = _api_base_url(prof)
    timeout_ms = max(1000, min(10000, int(timeout_ms or 4000)))
    timeout_s = timeout_ms / 1000.0
    req_nodes = [n for n in (nodes or []) if isinstance(n, dict)]
    sb_installed = resolve_engine_bin("sing-box").is_file()
    mr_installed = MIRAGE_BIN.is_file()

    # Check which tags are currently loaded in the running Clash API AND match the live compiled config
    live_tags = set()
    live_cfg_by_tag = {}
    if mode == "http" and st.get("running") and active_eng in ("sing-box", "sing-box-ebpf") and prof_eng != "mirage-rs":
        try:
            px = _http_json(f"{base}/proxies", timeout=1.5)
            if isinstance(px.get("proxies"), dict):
                live_tags = set(px["proxies"].keys())
        except Exception:
            live_tags = set()
        if live_tags and SINGBOX_CONF.is_file():
            try:
                live_doc = json.loads(SINGBOX_CONF.read_text(encoding="utf-8"))
                for ob in live_doc.get("outbounds") or []:
                    if isinstance(ob, dict) and ob.get("tag"):
                        live_cfg_by_tag[str(ob["tag"])] = ob
            except Exception:
                live_cfg_by_tag = {}

    live_http_nodes = []
    ephem_http_nodes = []
    mirage_probe_nodes = []
    tcping_nodes = []
    for n in req_nodes:
        tag = str(n.get("tag") or "").strip()
        nt = str(n.get("type") or "").lower()
        clean_n = singbox_codec._clean_outbound_node(n)
        matches_live = bool(tag and tag in live_tags and (not live_cfg_by_tag or live_cfg_by_tag.get(tag) == clean_n))
        if mode == "http" and nt == "mirage" and tag and mr_installed:
            mirage_probe_nodes.append(n)
        elif mode == "http" and matches_live:
            live_http_nodes.append(n)
        elif mode == "http" and tag and sb_installed and nt in singbox_codec.SINGBOX_SUPPORTED_NODE_TYPES and nt != "shadowtls":
            ephem_http_nodes.append(n)
        else:
            tcping_nodes.append(n)

    result_by_tag = {}
    probe_error = ""

    # 0. Native Mirage-rs handshake + HTTP probe
    if mirage_probe_nodes:
        mr_delays = _probe_via_ephemeral_mirage(mirage_probe_nodes, test_url, timeout_ms)
        for n in mirage_probe_nodes:
            tg = str(n.get("tag") or "").strip()
            result_by_tag[tg] = (mr_delays.get(tg), "mirage")

    # 1. Live Clash API HTTP probe (already loaded in running sing-box)
    if live_http_nodes:
        def _probe_live(node: dict):
            tg = str(node.get("tag") or "").strip()
            ms = _probe_clash_delay(base, tg, test_url, timeout_ms)
            return tg, ms

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
            for tg, ms in ex.map(_probe_live, live_http_nodes):
                result_by_tag[tg] = (ms, "http")

    # 2. Ephemeral loopback-only sing-box HTTP probe (engine stopped or newly imported/edited nodes)
    if ephem_http_nodes:
        all_nodes = list(prof.get("nodes") or []) + req_nodes
        ephem_delays, probe_error = _probe_via_ephemeral_singbox(ephem_http_nodes, all_nodes, test_url, timeout_ms)
        for n in ephem_http_nodes:
            tg = str(n.get("tag") or "").strip()
            result_by_tag[tg] = (ephem_delays.get(tg), "http")

    # 3. Raw TCPing (only when mode == "tcping", mirage-only, shadowtls underlay, or sing-box not installed)
    if tcping_nodes:
        def _probe_tcp(node: dict):
            tg = str(node.get("tag") or "").strip()
            srv = str(node.get("server") or "").strip()
            port = int(node.get("server_port") or 0)
            if not srv and node.get("endpoint") and ":" in str(node["endpoint"]):
                ep_h, ep_p = str(node["endpoint"]).rsplit(":", 1)
                srv = ep_h.strip("[]")
                port = int(ep_p) if ep_p.isdigit() else 0
            return tg, _tcping_ms(srv, port, timeout_s=timeout_s)

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
            for tg, ms in ex.map(_probe_tcp, tcping_nodes):
                result_by_tag[tg] = (ms, "tcping")

    results = []
    now_ts = time.time()
    for n in req_nodes:
        tag = str(n.get("tag") or "").strip()
        delay, used_mode = result_by_tag.get(tag, (None, "tcping"))
        status = "ok" if delay is not None else "timeout"
        entry = {"tag": tag, "delay_ms": delay, "status": status, "mode": used_mode, "tested_at": now_ts}
        if tag:
            with _TRAFFIC_LOCK:
                _LAST_DELAYS[tag] = entry
        results.append(entry)

    best_entry = None
    for e in results:
        if e["status"] == "ok" and isinstance(e["delay_ms"], int) and e["delay_ms"] > 0:
            if best_entry is None or e["delay_ms"] < best_entry["delay_ms"]:
                best_entry = e

    gtag_clean = str(group_tag or "").strip()
    if gtag_clean:
        with _TRAFFIC_LOCK:
            _GROUP_BEST[gtag_clean] = {
                "node": best_entry["tag"] if best_entry else "",
                "delay_ms": best_entry["delay_ms"] if best_entry else None,
                "status": "ok" if best_entry else "timeout",
                "tested_at": now_ts,
            }

    overall_mode = "mirage" if (mirage_probe_nodes and not live_http_nodes and not ephem_http_nodes) else ("http" if (live_http_nodes or ephem_http_nodes) else "tcping")
    if ephem_http_nodes and not live_http_nodes:
        overall_mode = "http (ephemeral)"
    resp = {
        "ok": True,
        "mode": overall_mode,
        "results": results,
        "best_node": best_entry["tag"] if best_entry else "",
        "best_delay_ms": best_entry["delay_ms"] if best_entry else None,
    }
    if probe_error:
        resp["warning"] = probe_error
    return resp


def select_proxy_node(group_tag: str, node_tag: str, engine: str = "") -> dict:
    st = metrics_logs_mgr.read_proxy_status()
    active_eng = st.get("active_engine") or "none"
    prof_eng = "mirage-rs" if (engine == "mirage-rs" or (not engine and active_eng == "mirage-rs")) else "sing-box"
    prof = load_gateway_profile(prof_eng)
    base = _api_base_url(prof)
    gtag = str(group_tag or (prof.get("groups") or {}).get("selector_tag") or "proxy").strip()
    ntag = str(node_tag or "").strip()
    if not ntag:
        raise ValueError("Node tag is required.")

    live_switched = False
    if st.get("running") and active_eng in ("sing-box", "sing-box-ebpf") and prof_eng != "mirage-rs":
        try:
            _http_json(f"{base}/proxies/{urllib.parse.quote(gtag, safe='')}", method="PUT", body={"name": ntag}, timeout=3.0)
            live_switched = True
        except Exception as exc:
            raise RuntimeError(f"Clash API switch failed: {exc}") from exc
    elif st.get("running") and active_eng == "mirage-rs" and prof_eng == "mirage-rs":
        try:
            _http_json(f"{base}/api/proxies/select", method="POST", body={"group": gtag, "selected": ntag}, timeout=3.0)
            live_switched = True
        except Exception as exc:
            raise RuntimeError(f"Mirage-rs API switch failed: {exc}") from exc

    prof["groups"]["selector_default"] = ntag
    save_gateway_profile(prof, engine=prof_eng)
    return {
        "ok": True,
        "group": gtag,
        "selected": ntag,
        "live_switched": live_switched,
        "message": f"Switched '{gtag}' -> '{ntag}'" + (" (live hot-switch)." if live_switched else " (saved default for next start)."),
    }


# ==================== BIRD 2 & ENGINE CORE CONTROL ====================

def count_nchnroutes_prefixes(text: str) -> tuple:
    count = 0
    invalid = []
    for idx, raw in enumerate(text.splitlines(), start=1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if ROUTE_LINE_RE.match(s):
            count += 1
        else:
            invalid.append(f"line {idx}: {s[:80]}")
            if len(invalid) >= 5:
                break
    return count, invalid


ROUTE_VIA_IP_RE = re.compile(r"^route\s+\S+\s+via\s+(\d{1,3}(?:\.\d{1,3}){3});$")


def _detect_bird_next_hop() -> str:
    """Return the gateway IPv4 currently used in nchnroutes.conf, falling back to primary LAN IP."""
    if NCHNROUTES_CONF.is_file():
        checked = 0
        for raw in NCHNROUTES_CONF.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            m = ROUTE_VIA_IP_RE.match(s)
            if m:
                try:
                    return str(ipaddress.IPv4Address(m.group(1)))
                except ValueError:
                    pass
            checked += 1
            if checked >= 32:
                break
    return _detect_primary_lan_ip()


def _ensure_bird_readable(path: Path) -> None:
    """Ensure /etc/bird directory and route config are readable by the unprivileged bird user."""
    try:
        import grp
        bird_gid = grp.getgrnam("bird").gr_gid
    except Exception:
        bird_gid = None
    try:
        if bird_gid is not None and path.parent.exists():
            os.chown(path.parent, -1, bird_gid)
            os.chmod(path.parent, 0o750)
        if path.is_file():
            if bird_gid is not None:
                os.chown(path, -1, bird_gid)
                os.chmod(path, 0o640)
            else:
                os.chmod(path, 0o644)
    except OSError:
        pass


def generate_routeros_bgp_script(
    mode: str = "lan-direct",
    lan_ip: str = "",
    transit_ros_cidr: str = "10.254.0.1/30",
    transit_host_ip: str = "10.254.0.2",
    ros_as: int = 65001,
    host_as: int = 65002,
    transit_iface: str = "ether3",
    wan_iface: str = "ether1",
    wan_gw: str = "",
) -> dict:
    """
    Generate a parameterized RouterOS v7 `.rsc` companion configuration for eBGP peering with BIRD 2.
    - mode="lan-direct" (default): BGP control plane over br-transit (10.254.0.1/30 <-> 10.254.0.2/30),
      foreign prefixes routed via Debian host LAN IP (br-lan), with anti-loop `direct-wan` table and
      FastTrack exemption so transparent proxy return traffic is never bypassed.
    - mode="transit-symmetric": BGP control + data plane both over br-transit (next-hop 10.254.0.2).
    """
    m = str(mode or "lan-direct").strip().lower()
    if m not in ("lan-direct", "transit-symmetric"):
        raise ValueError("mode must be 'lan-direct' or 'transit-symmetric'")

    gw_ip = str(lan_ip or "").strip() or _detect_bird_next_hop() or _detect_primary_lan_ip() or "172.16.0.2"
    try:
        gw_ip = str(ipaddress.IPv4Address(gw_ip))
    except ValueError as exc:
        raise ValueError(f"Invalid appliance LAN IP: {gw_ip}") from exc

    try:
        tr_ros_if = ipaddress.IPv4Interface(str(transit_ros_cidr or "10.254.0.1/30").strip())
    except ValueError as exc:
        raise ValueError(f"Invalid RouterOS transit CIDR: {transit_ros_cidr}") from exc
    tr_ros_ip = str(tr_ros_if.ip)
    tr_net = str(tr_ros_if.network)

    try:
        tr_host_ip = str(ipaddress.IPv4Address(str(transit_host_ip or "10.254.0.2").strip()))
    except ValueError as exc:
        raise ValueError(f"Invalid appliance transit IP: {transit_host_ip}") from exc

    r_as = int(ros_as or 65001)
    h_as = int(host_as or 65002)
    if not (1 <= r_as <= 4294967295 and 1 <= h_as <= 4294967295):
        raise ValueError("BGP AS numbers must be 1..4294967295")

    tr_if = re.sub(r"[^a-zA-Z0-9._-]", "", str(transit_iface or "ether3").strip()) or "ether3"
    w_if = re.sub(r"[^a-zA-Z0-9._-]", "", str(wan_iface or "ether1").strip()) or "ether1"
    w_gw = str(wan_gw or "").strip()
    if w_gw:
        try:
            w_gw = str(ipaddress.IPv4Address(w_gw))
        except ValueError as exc:
            raise ValueError(f"Invalid WAN gateway IP: {w_gw}") from exc

    bypass_src = f"{gw_ip}/32" if m == "lan-direct" else f"{tr_host_ip}/32"
    next_hop_desc = f"{gw_ip} (br-lan transparent gateway)" if m == "lan-direct" else f"{tr_host_ip} (br-transit symmetric)"
    direct_gw = w_gw or w_if

    lines = [
        "# ============================================================================",
        f"# Debian KVM Live Appliance {appinfo.get_raw_version()} — RouterOS v7 eBGP Companion Script ({m})",
        f"# Control Plane : br-transit ({tr_ros_if} <-> {tr_host_ip}, AS {r_as} <-> AS {h_as})",
        f"# Data Next-Hop : {next_hop_desc}",
        "# Fail-Open     : When sing-box/mirage-rs stops, BIRD withdraws routes and",
        "#                 RouterOS falls back directly to your default WAN route.",
        "# ============================================================================",
        "",
        "# 1. Assign transit IP on RouterOS interface connected to Linux br-transit",
        f'/ip address add address={tr_ros_if} interface="{tr_if}" comment="debian-kvm-br-transit"',
        "",
        "# 2. Dedicated anti-loop WAN routing table for the Appliance's own outbound traffic",
        '/routing table add name=direct-wan fib comment="appliance-egress-bypass-bgp"',
        f'/ip route add dst-address=0.0.0.0/0 gateway="{direct_gw}" routing-table=direct-wan comment="direct-wan-default"',
        f'/routing rule add src-address={bypass_src} action=lookup-only-in-table table=direct-wan comment="appliance-anti-loop"',
    ]
    if m == "transit-symmetric":
        lines.append(f'/routing rule add dst-address={tr_net} action=lookup-only-in-table table=main comment="keep-transit-local"')
    lines.extend([
        "",
        "# 3. RouterOS v7 BGP input filter (accept foreign prefixes from BIRD, never overwrite default)",
        "/routing filter rule add chain=bird-in rule=\"if (dst == 0.0.0.0/0) { reject; }\"",
    ])
    if m == "lan-direct":
        lines.append(
            f"/routing filter rule add chain=bird-in rule=\"set gw {gw_ip}; set scope 30; set target-scope 10; accept;\""
        )
    else:
        lines.append(
            f"/routing filter rule add chain=bird-in rule=\"set gw {tr_host_ip}; accept;\""
        )

    lines.extend([
        "",
        "# 4. RouterOS v7 eBGP connection to Debian BIRD 2",
        "/routing bgp connection add \\",
        "    name=debian-appliance \\",
        f"    as={r_as} \\",
        f"    router-id={tr_ros_ip} \\",
        f"    local.address={tr_ros_ip} \\",
        "    local.role=ebgp \\",
        f"    remote.address={tr_host_ip} \\",
        f"    remote.as={h_as} \\",
        "    hold-time=15s \\",
        "    keepalive-time=5s \\",
        "    input.filter=bird-in \\",
        "    output.filter-chain=none \\",
        '    comment="debian-kvm-bird2-ebgp"',
        "",
        "# 5. IMPORTANT: FastTrack exemption (prevents RouterOS FastTrack from bypassing proxy traffic)",
        "# Inspect your existing fasttrack-connection rule and exclude appliance traffic, e.g.:",
        f'#   /ip firewall filter set [find action=fasttrack-connection] src-address=!{gw_ip} dst-address=!{gw_ip}',
        "# Or disable FastTrack on forwarded LAN traffic routed via BGP:",
        '#   /ip firewall filter disable [find action=fasttrack-connection]',
        "",
        "# 6. Verification commands on RouterOS v7:",
        "#   /routing bgp session print",
        "#   /ip route print count-only where bgp",
    ])
    script = "\n".join(lines) + "\n"
    return {
        "ok": True,
        "mode": m,
        "filename": f"routeros-v7-bird-{m}.rsc",
        "params": {
            "mode": m,
            "lan_ip": gw_ip,
            "transit_ros_cidr": str(tr_ros_if),
            "transit_host_ip": tr_host_ip,
            "ros_as": r_as,
            "host_as": h_as,
            "transit_iface": tr_if,
            "wan_iface": w_if,
            "wan_gw": w_gw,
        },
        "script": script,
    }


def get_bird_overview() -> dict:
    st = metrics_logs_mgr.read_bird_status()
    prefix_count = 0
    if NCHNROUTES_CONF.is_file():
        prefix_count, _ = count_nchnroutes_prefixes(NCHNROUTES_CONF.read_text(encoding="utf-8", errors="ignore"))
    bird_conf_text = BIRD_CONF.read_text(encoding="utf-8", errors="ignore") if BIRD_CONF.is_file() else ""
    default_gw = _detect_primary_lan_ip()
    current_gw = _detect_bird_next_hop()
    route_cfg = load_bird_route_config()
    sched_st = get_bird_schedule_status()
    return {
        "status": st,
        "nchnroutes_prefixes": prefix_count,
        "bird_conf": bird_conf_text,
        "default_next_hop": default_gw,
        "current_next_hop": current_gw or default_gw,
        "route_config": route_cfg,
        "schedule_status": sched_st,
    }


def update_nchnroutes(content: str, min_prefixes: int = 100, max_prefixes: int = 50000) -> dict:
    prefix_count, invalid = count_nchnroutes_prefixes(content)
    if invalid:
        raise ValueError("Invalid nchnroutes.conf syntax: " + "; ".join(invalid))
    if prefix_count != 0 and not (min_prefixes <= prefix_count <= max_prefixes):
        raise ValueError(
            f"Prefix count {prefix_count} outside safe bounds ({min_prefixes}..{max_prefixes}, or 0 to clear)."
        )

    NCHNROUTES_CONF.parent.mkdir(parents=True, exist_ok=True)
    old_content = NCHNROUTES_CONF.read_text(encoding="utf-8", errors="ignore") if NCHNROUTES_CONF.is_file() else None
    tmp = NCHNROUTES_CONF.with_suffix(".conf.tmp")
    tmp.write_text(content if content.endswith("\n") else content + "\n", encoding="utf-8")
    os.chmod(tmp, 0o644)
    os.replace(tmp, NCHNROUTES_CONF)
    _ensure_bird_readable(NCHNROUTES_CONF)
    if BIRD_CONF.is_file():
        _ensure_bird_readable(BIRD_CONF)

    bird_bin = shutil.which("bird") or ("/usr/sbin/bird" if Path("/usr/sbin/bird").is_file() else "")
    if bird_bin and BIRD_CONF.is_file():
        chk = _run([bird_bin, "-p", "-c", str(BIRD_CONF)], timeout=15)
        if chk.returncode != 0:
            if old_content is not None:
                NCHNROUTES_CONF.write_text(old_content, encoding="utf-8")
            else:
                NCHNROUTES_CONF.unlink(missing_ok=True)
            raise ValueError(f"bird -p validation failed: {(chk.stderr or chk.stdout).strip()}")

    reloaded = False
    birdc_bin = shutil.which("birdc") or ("/usr/sbin/birdc" if Path("/usr/sbin/birdc").is_file() else "")
    if birdc_bin:
        rl = _run([birdc_bin, "configure"], timeout=15)
        reloaded = rl.returncode == 0
        # bird.conf marks ros_chr disabled by default for fail-open safety; re-enable it if proxy is active
        if reloaded and (
            _run(["systemctl", "is-active", "--quiet", "sing-box.service"], timeout=5).returncode == 0
            or _run(["systemctl", "is-active", "--quiet", "mirage-rs.service"], timeout=5).returncode == 0
        ):
            _run([birdc_bin, "enable", "ros_chr"], timeout=10)

    return {
        "ok": True,
        "prefix_count": prefix_count,
        "reloaded": reloaded,
        "message": f"Updated nchnroutes.conf ({prefix_count} prefixes){' and reloaded BIRD 2' if reloaded else ''}.",
    }


BIRD_CN_SOURCES = {
    "china-operator-ip": {
        "label": "gaoyifan/china-operator-ip (BGP RIB)",
        "url": "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china.txt",
    },
    "chnroutes2": {
        "label": "misakaio/chnroutes2",
        "url": "https://raw.githubusercontent.com/misakaio/chnroutes2/master/chnroutes.txt",
    },
    "loyalsoldier-cn": {
        "label": "Loyalsoldier/geoip (cn.txt)",
        "url": "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/cn.txt",
    },
}

BIRD_RESERVED_V4_CIDRS = (
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
)


def compute_non_china_cidrs(cn_cidrs: list, include_fakeip_cidr: str = "", extra_exclude_cidrs: list = None) -> list:
    """Compute minimal collapsed non-China IPv4 CIDRs via O(N log N) integer interval subtraction."""
    intervals = []

    def _add_cidr(raw_c: str):
        txt = str(raw_c or "").strip()
        if not txt:
            return
        try:
            net = ipaddress.IPv4Network(txt, strict=False)
            intervals.append((int(net.network_address), int(net.broadcast_address)))
        except ValueError:
            pass

    for c in BIRD_RESERVED_V4_CIDRS:
        _add_cidr(c)
    for c in (cn_cidrs or []):
        _add_cidr(c)
    for c in (extra_exclude_cidrs or []):
        _add_cidr(c)

    # Sort and merge overlapping/adjacent excluded intervals
    intervals.sort()
    merged = []
    for s, e in intervals:
        if not merged or s > merged[-1][1] + 1:
            merged.append([s, e])
        elif e > merged[-1][1]:
            merged[-1][1] = e

    # Collect complement gaps across [0, 0xFFFFFFFF]
    out_nets = []
    cursor = 0
    max_ip = 0xFFFFFFFF
    for s, e in merged:
        if s > cursor:
            out_nets.extend(ipaddress.summarize_address_range(ipaddress.IPv4Address(cursor), ipaddress.IPv4Address(s - 1)))
        cursor = e + 1
        if cursor > max_ip:
            break
    if cursor <= max_ip:
        out_nets.extend(ipaddress.summarize_address_range(ipaddress.IPv4Address(cursor), ipaddress.IPv4Address(max_ip)))

    # Optionally include active FakeIP pool (e.g. 198.18.0.0/15) so RouterOS routes FakeIP straight to side-router
    fk_txt = str(include_fakeip_cidr or "").strip()
    if fk_txt:
        try:
            out_nets.append(ipaddress.IPv4Network(fk_txt, strict=False))
        except ValueError:
            pass

    collapsed = list(ipaddress.collapse_addresses(out_nets))
    return [f"{n.network_address}/{n.prefixlen}" for n in collapsed]


BIRD_SCHEDULE_PRESETS = {
    "daily": "*-*-* 04:00:00",
    "every3d": "*-*-01,04,07,10,13,16,19,22,25,28 04:00:00",
    "weekly": "Mon *-*-* 04:00:00",
    "monthly": "*-*-01 04:00:00",
}

BIRD_SCHEDULE_DOWS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")

ON_CALENDAR_RE = re.compile(r"^[A-Za-z0-9\s*:.,/~+-]{3,120}$")


def _compose_bird_on_calendar(preset: str, dow: str = "Mon", dom: int = 1, hour: int = 4, minute: int = 0) -> str:
    d = dow if dow in BIRD_SCHEDULE_DOWS else "Mon"
    dm = max(1, min(28, int(dom)))
    hh = max(0, min(23, int(hour)))
    mm = max(0, min(59, int(minute)))
    if preset == "daily":
        return f"*-*-* {hh:02d}:{mm:02d}:00"
    if preset == "every3d":
        return f"*-*-01,04,07,10,13,16,19,22,25,28 {hh:02d}:{mm:02d}:00"
    if preset == "monthly":
        return f"*-*-{dm:02d} {hh:02d}:{mm:02d}:00"
    return f"{d} *-*-* {hh:02d}:{mm:02d}:00"


def _parse_bird_on_calendar(cal: str) -> dict:
    out = {"schedule_dow": "Mon", "schedule_dom": 1, "schedule_hour": 4, "schedule_minute": 0}
    s = str(cal or "").strip()
    m_dow = re.match(r"^(Mon|Tue|Wed|Thu|Fri|Sat|Sun)\b", s)
    if m_dow:
        out["schedule_dow"] = m_dow.group(1)
    m_dom = re.search(r"\*-\*-(\d{1,2})\b", s)
    if m_dom:
        val = int(m_dom.group(1))
        if 1 <= val <= 28:
            out["schedule_dom"] = val
    m_hm = re.search(r"\b(\d{1,2}):(\d{1,2})(?::\d{1,2})?\b", s)
    if m_hm:
        h, m = int(m_hm.group(1)), int(m_hm.group(2))
        if 0 <= h <= 23:
            out["schedule_hour"] = h
        if 0 <= m <= 59:
            out["schedule_minute"] = m
    return out


def _default_bird_route_config() -> dict:
    return {
        "source": "china-operator-ip",
        "custom_url": "",
        "next_hop": "",
        "mirror": "",
        "include_fakeip": True,
        "extra_exclude": "",
        "schedule_enabled": False,
        "schedule_preset": "weekly",
        "schedule_dow": "Mon",
        "schedule_dom": 1,
        "schedule_hour": 4,
        "schedule_minute": 0,
        "on_calendar": BIRD_SCHEDULE_PRESETS["weekly"],
        "sync_tier2_after": False,
    }


def load_bird_route_config() -> dict:
    cfg = _default_bird_route_config()
    raw = {}
    if BIRD_ROUTES_CONF.is_file():
        try:
            loaded = json.loads(BIRD_ROUTES_CONF.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                raw = loaded
                cfg.update(loaded)
        except Exception:
            pass
    preset = str(cfg.get("schedule_preset") or "weekly").strip()
    if preset not in (*BIRD_SCHEDULE_PRESETS.keys(), "custom"):
        preset = "weekly"
    cfg["schedule_preset"] = preset

    parsed = _parse_bird_on_calendar(str(cfg.get("on_calendar") or ""))
    dow = str(raw.get("schedule_dow") if "schedule_dow" in raw else parsed["schedule_dow"]).strip()
    cfg["schedule_dow"] = dow if dow in BIRD_SCHEDULE_DOWS else "Mon"
    try:
        dom = int(raw.get("schedule_dom") if "schedule_dom" in raw else parsed["schedule_dom"])
    except (TypeError, ValueError):
        dom = 1
    cfg["schedule_dom"] = max(1, min(28, dom))
    try:
        hh = int(raw.get("schedule_hour") if "schedule_hour" in raw else parsed["schedule_hour"])
    except (TypeError, ValueError):
        hh = 4
    cfg["schedule_hour"] = max(0, min(23, hh))
    try:
        mm = int(raw.get("schedule_minute") if "schedule_minute" in raw else parsed["schedule_minute"])
    except (TypeError, ValueError):
        mm = 0
    cfg["schedule_minute"] = max(0, min(59, mm))

    if preset != "custom":
        cfg["on_calendar"] = _compose_bird_on_calendar(
            preset, cfg["schedule_dow"], cfg["schedule_dom"], cfg["schedule_hour"], cfg["schedule_minute"]
        )
    cfg["schedule_enabled"] = bool(cfg.get("schedule_enabled", False))
    cfg["include_fakeip"] = bool(cfg.get("include_fakeip", True))
    cfg["sync_tier2_after"] = bool(cfg.get("sync_tier2_after", False))
    for k in ("source", "custom_url", "next_hop", "mirror", "extra_exclude", "on_calendar"):
        cfg[k] = str(cfg.get(k) or "").strip()
    if cfg["source"] not in (*BIRD_CN_SOURCES.keys(), "custom"):
        cfg["source"] = "china-operator-ip"
    return cfg


def _validate_on_calendar(expr: str) -> str:
    cal = " ".join(str(expr or "").strip().split())
    if not cal or not ON_CALENDAR_RE.match(cal):
        raise ValueError("Invalid systemd OnCalendar expression (e.g. 'Mon *-*-* 04:00:00' or '*-*-* 04:00:00').")
    if Path("/usr/bin/systemd-analyze").is_file():
        r = _run(["systemd-analyze", "calendar", cal], timeout=5)
        if r.returncode != 0:
            err = (r.stderr or r.stdout or "syntax error").strip().splitlines()[0]
            raise ValueError(f"Invalid OnCalendar schedule '{cal}': {err}")
    return cal


def save_bird_route_config(patch: dict) -> dict:
    with _config_lock():
        cfg = load_bird_route_config()
        if isinstance(patch, dict):
            for k in (
                "source",
                "custom_url",
                "next_hop",
                "mirror",
                "include_fakeip",
                "extra_exclude",
                "schedule_enabled",
                "schedule_preset",
                "schedule_dow",
                "schedule_dom",
                "schedule_hour",
                "schedule_minute",
                "on_calendar",
                "sync_tier2_after",
            ):
                if k in patch:
                    cfg[k] = patch[k]

        src = str(cfg.get("source") or "china-operator-ip").strip()
        if src not in (*BIRD_CN_SOURCES.keys(), "custom"):
            raise ValueError(f"Unsupported route source '{src}'.")
        cfg["source"] = src
        cfg["custom_url"] = str(cfg.get("custom_url") or "").strip()
        if src == "custom" and cfg["custom_url"] and not cfg["custom_url"].startswith(("http://", "https://")):
            raise ValueError("Custom source URL must start with http:// or https://.")

        nh = str(cfg.get("next_hop") or "").strip()
        if nh:
            try:
                addr = ipaddress.IPv4Address(nh)
                if addr.is_unspecified or addr.is_loopback or addr.is_multicast:
                    raise ValueError("reserved")
                nh = str(addr)
            except ValueError as exc:
                raise ValueError(f"Invalid transparent gateway next-hop IPv4 '{nh}'.") from exc
        cfg["next_hop"] = nh
        cfg["mirror"] = str(cfg.get("mirror") or "").strip()
        cfg["extra_exclude"] = str(cfg.get("extra_exclude") or "").strip()
        cfg["include_fakeip"] = bool(cfg.get("include_fakeip", True))
        cfg["schedule_enabled"] = bool(cfg.get("schedule_enabled", False))
        cfg["sync_tier2_after"] = bool(cfg.get("sync_tier2_after", False))

        preset = str(cfg.get("schedule_preset") or "weekly").strip()
        if preset not in (*BIRD_SCHEDULE_PRESETS.keys(), "custom"):
            raise ValueError(f"Unsupported schedule preset '{preset}'.")
        cfg["schedule_preset"] = preset

        dow = str(cfg.get("schedule_dow") or "Mon").strip()
        if dow not in BIRD_SCHEDULE_DOWS:
            raise ValueError(f"Unsupported weekday '{dow}'.")
        cfg["schedule_dow"] = dow
        try:
            dom = int(cfg.get("schedule_dom", 1))
            hh = int(cfg.get("schedule_hour", 4))
            mm = int(cfg.get("schedule_minute", 0))
        except (TypeError, ValueError) as exc:
            raise ValueError("Invalid schedule day/hour/minute selector value.") from exc
        if not (1 <= dom <= 28) or not (0 <= hh <= 23) or not (0 <= mm <= 59):
            raise ValueError("Schedule day (1-28), hour (0-23), or minute (0-59) out of range.")
        cfg["schedule_dom"] = dom
        cfg["schedule_hour"] = hh
        cfg["schedule_minute"] = mm

        cal = (
            _compose_bird_on_calendar(preset, dow, dom, hh, mm)
            if preset != "custom"
            else str(cfg.get("on_calendar") or "").strip()
        )
        cfg["on_calendar"] = _validate_on_calendar(cal) if (cfg["schedule_enabled"] or preset == "custom") else (cal or BIRD_SCHEDULE_PRESETS["weekly"])

        BIRD_ROUTES_CONF.parent.mkdir(parents=True, exist_ok=True)
        tmp = BIRD_ROUTES_CONF.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.chmod(tmp, 0o644)
        os.replace(tmp, BIRD_ROUTES_CONF)
        return cfg


def _write_bird_routes_last(payload: dict) -> None:
    try:
        BIRD_ROUTES_LAST_FILE.parent.mkdir(parents=True, exist_ok=True)
        tmp = BIRD_ROUTES_LAST_FILE.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.chmod(tmp, 0o644)
        os.replace(tmp, BIRD_ROUTES_LAST_FILE)
    except OSError:
        pass


def get_bird_schedule_status() -> dict:
    active = False
    state = "inactive"
    next_trigger = ""
    last_trigger = ""
    if Path("/run/systemd/system").is_dir():
        r = _run(
            [
                "systemctl",
                "show",
                BIRD_TIMER_UNIT,
                "--property=ActiveState,NextElapseUSecRealtime,LastTriggerUSec",
            ],
            timeout=5,
        )
        if r.returncode == 0:
            kv = {}
            for ln in r.stdout.splitlines():
                if "=" in ln:
                    k, v = ln.split("=", 1)
                    kv[k.strip()] = v.strip()
            state = kv.get("ActiveState") or "inactive"
            active = state == "active"
            nt = kv.get("NextElapseUSecRealtime") or ""
            lt = kv.get("LastTriggerUSec") or ""
            next_trigger = "" if nt in ("", "n/a", "0") else nt
            last_trigger = "" if lt in ("", "n/a", "0") else lt

    last_run = None
    if BIRD_ROUTES_LAST_FILE.is_file():
        try:
            raw = json.loads(BIRD_ROUTES_LAST_FILE.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                last_run = raw
        except Exception:
            last_run = None

    return {
        "active": active,
        "state": state,
        "next_trigger": next_trigger,
        "last_trigger": last_trigger,
        "last_run": last_run,
    }


def apply_bird_route_schedule(cfg: dict) -> dict:
    """Apply declarative BIRD route schedule to RAM-only /run/systemd/system drop-in (zero disk writes)."""
    enabled = bool(cfg.get("schedule_enabled", False))
    has_systemd = Path("/run/systemd/system").is_dir()

    if enabled:
        cal = _validate_on_calendar(str(cfg.get("on_calendar") or BIRD_SCHEDULE_PRESETS["weekly"]))
        dropin_text = (
            "# Managed in RAM by appliance-web from /etc/appliance/bird-routes.json\n"
            "[Timer]\n"
            "OnCalendar=\n"
            f"OnCalendar={cal}\n"
            "RandomizedDelaySec=15m\n"
            "Persistent=false\n"
        )
        prev_dropin = BIRD_TIMER_DROPIN.read_text(encoding="utf-8") if BIRD_TIMER_DROPIN.is_file() else ""
        dropin_changed = prev_dropin != dropin_text
        if dropin_changed:
            BIRD_TIMER_DROPIN.parent.mkdir(parents=True, exist_ok=True)
            tmp = BIRD_TIMER_DROPIN.with_suffix(".conf.tmp")
            tmp.write_text(dropin_text, encoding="utf-8")
            os.chmod(tmp, 0o644)
            os.replace(tmp, BIRD_TIMER_DROPIN)
        if has_systemd:
            is_act = _run(["systemctl", "is-active", "--quiet", BIRD_TIMER_UNIT], timeout=5).returncode == 0
            if dropin_changed:
                _run(["systemctl", "daemon-reload"], timeout=15)
            if dropin_changed or not is_act:
                rs = _run(["systemctl", "restart", BIRD_TIMER_UNIT], timeout=15)
                if rs.returncode != 0:
                    raise RuntimeError(f"Failed to start {BIRD_TIMER_UNIT}: {(rs.stderr or rs.stdout).strip()}")
    else:
        if has_systemd and _run(["systemctl", "is-active", "--quiet", BIRD_TIMER_UNIT], timeout=5).returncode == 0:
            _run(["systemctl", "stop", BIRD_TIMER_UNIT], timeout=15)
        removed = False
        try:
            if BIRD_TIMER_DROPIN.is_file():
                BIRD_TIMER_DROPIN.unlink()
                removed = True
            if BIRD_TIMER_DROPIN.parent.is_dir() and not any(BIRD_TIMER_DROPIN.parent.iterdir()):
                BIRD_TIMER_DROPIN.parent.rmdir()
        except OSError:
            pass
        if has_systemd and removed:
            _run(["systemctl", "daemon-reload"], timeout=15)

    return get_bird_schedule_status()


def save_and_apply_bird_schedule(data: dict) -> dict:
    cfg = save_bird_route_config(data or {})
    st = apply_bird_route_schedule(cfg)
    if cfg["schedule_enabled"]:
        nxt = f" (next: {st['next_trigger']})" if st.get("next_trigger") else ""
        msg = f"Saved BIRD route timer ({cfg['on_calendar']}){nxt}."
    else:
        msg = "Disabled BIRD route auto-update timer."
    return {
        "ok": True,
        "route_config": cfg,
        "schedule_status": st,
        "message": msg,
    }


def run_scheduled_bird_route_sync() -> dict:
    """Execute one scheduled BIRD route sync using /etc/appliance/bird-routes.json (never dirties Tier 1)."""
    cfg = load_bird_route_config()
    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    try:
        res = generate_and_apply_bird_routes(
            source=cfg.get("source", "china-operator-ip"),
            custom_url=cfg.get("custom_url", ""),
            mirror_prefix=cfg.get("mirror", ""),
            include_fakeip=bool(cfg.get("include_fakeip", True)),
            extra_exclude=cfg.get("extra_exclude", ""),
            next_hop=cfg.get("next_hop", ""),
            persist_params=False,
        )
        synced_tier2 = False
        if cfg.get("sync_tier2_after"):
            sync_res = persistence_mgr.sync_cache(force=False)
            synced_tier2 = bool(sync_res.get("ok"))
        res["synced_tier2"] = synced_tier2
        _write_bird_routes_last(
            {
                "ok": True,
                "ran_at": now_iso,
                "trigger": "timer",
                "prefix_count": res.get("prefix_count", 0),
                "next_hop": res.get("next_hop", ""),
                "source": res.get("source", ""),
                "reloaded": bool(res.get("reloaded")),
                "synced_tier2": synced_tier2,
                "message": res.get("message", ""),
            }
        )
        return res
    except Exception as exc:
        _write_bird_routes_last(
            {
                "ok": False,
                "ran_at": now_iso,
                "trigger": "timer",
                "error": str(exc),
            }
        )
        raise


def generate_and_apply_bird_routes(
    source: str = "china-operator-ip",
    custom_url: str = "",
    mirror_prefix: str = "",
    include_fakeip: bool = True,
    extra_exclude: str = "",
    next_hop: str = "",
    persist_params: bool = True,
) -> dict:
    """Fetch a live BGP China IP list, compute collapsed non-China routes via transparent gateway, validate & reload BIRD 2."""
    gw_raw = str(next_hop or "").strip() or _detect_primary_lan_ip()
    try:
        gw_addr = ipaddress.IPv4Address(gw_raw)
        if gw_addr.is_unspecified or gw_addr.is_loopback or gw_addr.is_multicast:
            raise ValueError("reserved")
        gw_ip = str(gw_addr)
    except ValueError as exc:
        raise ValueError(
            f"Invalid transparent gateway next-hop IPv4 '{gw_raw}'. Please enter a valid LAN gateway IP (e.g. 172.16.0.148)."
        ) from exc

    src_key = str(source or "china-operator-ip").strip()
    if src_key == "custom":
        raw_url = str(custom_url or "").strip()
        if not raw_url.startswith(("http://", "https://")):
            raise ValueError("Custom source URL must start with http:// or https://.")
        src_label = raw_url
    else:
        meta = BIRD_CN_SOURCES.get(src_key)
        if not meta:
            raise ValueError(f"Unsupported route source '{src_key}'.")
        raw_url = meta["url"]
        src_label = meta["label"]

    dl_url = _apply_mirror_prefix(raw_url, mirror_prefix) if mirror_prefix else raw_url
    req = urllib.request.Request(dl_url, headers={"User-Agent": "Debian-KVM-Appliance-v4"})
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            body = resp.read(8 * 1024 * 1024).decode("utf-8", errors="ignore")
    except Exception as exc:
        raise RuntimeError(f"Failed to download China IP list from {dl_url}: {exc}") from exc

    cn_cidrs = []
    for ln in body.splitlines():
        s = ln.strip()
        if not s or s.startswith(("#", ";", "//")):
            continue
        tok = s.split()[0].rstrip(",;")
        try:
            net = ipaddress.IPv4Network(tok, strict=False)
            cn_cidrs.append(f"{net.network_address}/{net.prefixlen}")
        except ValueError:
            continue

    if len(cn_cidrs) < 500:
        raise ValueError(f"Downloaded list has only {len(cn_cidrs)} valid IPv4 CIDRs (expected >= 500); aborted to protect BIRD routes.")

    fk_cidr = ""
    if include_fakeip:
        st = metrics_logs_mgr.read_proxy_status()
        prof_eng = "mirage-rs" if st.get("active_engine") == "mirage-rs" else "sing-box"
        prof = load_gateway_profile(prof_eng)
        fk_cidr = str((prof.get("dns") or {}).get("fakeip_range") or "198.18.0.0/15").strip()

    extra_list = [x.strip() for x in re.split(r"[\r\n,;\s]+", str(extra_exclude or "")) if x.strip()]
    non_cn = compute_non_china_cidrs(cn_cidrs, include_fakeip_cidr=fk_cidr, extra_exclude_cidrs=extra_list)

    now_s = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    header = [
        f"# Auto-generated non-China routes by appliance-web ({now_s})",
        f"# Source: {src_label} ({len(cn_cidrs)} CN CIDRs -> {len(non_cn)} aggregated overseas prefixes)",
        f"# Transparent Gateway Next-Hop: {gw_ip}",
    ]
    if fk_cidr:
        header.append(f"# Includes FakeIP CIDR: {fk_cidr}")
    content = "\n".join(header + [f"route {c} via {gw_ip};" for c in non_cn]) + "\n"

    res = update_nchnroutes(content)
    res["source"] = src_label
    res["cn_count"] = len(cn_cidrs)
    res["include_fakeip"] = fk_cidr
    res["next_hop"] = gw_ip
    res["message"] = (
        f"Generated {res['prefix_count']} overseas prefixes via {gw_ip} from {src_label} ({len(cn_cidrs)} CN CIDRs)"
        + (f" + FakeIP {fk_cidr}" if fk_cidr else "")
        + (" and reloaded BIRD 2." if res.get("reloaded") else ".")
    )
    if persist_params:
        try:
            save_bird_route_config(
                {
                    "source": src_key,
                    "custom_url": custom_url if src_key == "custom" else "",
                    "next_hop": gw_ip,
                    "mirror": mirror_prefix,
                    "include_fakeip": bool(include_fakeip),
                    "extra_exclude": extra_exclude,
                }
            )
        except Exception:
            pass
    _write_bird_routes_last(
        {
            "ok": True,
            "ran_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "trigger": "manual" if persist_params else "timer",
            "prefix_count": res.get("prefix_count", 0),
            "next_hop": gw_ip,
            "source": src_label,
            "reloaded": bool(res.get("reloaded")),
            "message": res["message"],
        }
    )
    return res


def _engine_paths(engine: str) -> tuple:
    if engine == "sing-box":
        return resolve_engine_bin("sing-box"), SINGBOX_CONF
    if engine == "mirage-rs":
        return MIRAGE_BIN, MIRAGE_CONF
    raise ValueError(f"Unsupported proxy engine: {engine}")


def get_proxy_overview(engine: str = "sing-box") -> dict:
    if engine not in ("sing-box", "mirage-rs"):
        engine = "sing-box"
    _, conf_path = _engine_paths(engine)
    content = conf_path.read_text(encoding="utf-8", errors="ignore") if conf_path.is_file() else ""
    status = metrics_logs_mgr.read_proxy_status()
    autostart = persistence_mgr.load_autostart()
    bin_info = get_binary_info(engine)
    return {
        "engine": engine,
        "config_path": str(conf_path),
        "content": content,
        "status": status,
        "binary": bin_info,
        "configured_autostart": autostart.get("proxy_engine", ""),
    }


def save_proxy_config(engine: str, content: str) -> dict:
    _, conf_path = _engine_paths(engine)
    try:
        json.loads(content)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid {engine} JSON: {exc}") from exc
    conf_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = conf_path.with_suffix(conf_path.suffix + ".tmp")
    tmp.write_text(content if content.endswith("\n") else content + "\n", encoding="utf-8")
    if engine == "sing-box":
        os.chmod(tmp, 0o640)
        try:
            proxy_gid = grp.getgrnam("proxy").gr_gid
            os.chown(tmp, 0, proxy_gid)
        except (KeyError, OSError):
            pass
    else:
        os.chmod(tmp, 0o600)
    os.replace(tmp, conf_path)
    return {"ok": True, "engine": engine, "path": str(conf_path), "message": f"Saved {conf_path}."}


def check_proxy_config(engine: str) -> dict:
    bin_path, conf_path = _engine_paths(engine)
    if not bin_path.is_file():
        raise ValueError(f"Binary not installed ({bin_path}). Download or upload {engine} first.")
    if not conf_path.is_file():
        raise ValueError(f"Config file missing: {conf_path}")
    r = _run([str(bin_path), "check", "-c", str(conf_path)], timeout=20)
    out = (r.stdout + "\n" + r.stderr).strip()
    if r.returncode != 0:
        raise ValueError(out or f"{engine} check failed (exit {r.returncode})")
    return {"ok": True, "engine": engine, "message": out or f"{engine} configuration is valid."}


def switch_proxy_engine(engine: str) -> dict:
    if engine == "mirage-singbox":
        engine = "sing-box-ebpf"
    if engine not in ("sing-box", "sing-box-ebpf", "mirage-rs", "none"):
        raise ValueError("Engine must be 'sing-box', 'sing-box-ebpf', 'mirage-rs', or 'none'.")

    with _config_lock():
        autostart = persistence_mgr.load_autostart()
        if engine == "none":
            _run(["systemctl", "stop", "mirage-rs.service", "sing-box.service"], timeout=30)
            if SB_EBPF_HELPER.is_file():
                _run([str(SB_EBPF_HELPER), "down"], timeout=10)
            if TPROXY_HELPER.is_file():
                _run([str(TPROXY_HELPER), "clean"], timeout=10)
            if EBPF_FW_HELPER.is_file():
                _run([str(EBPF_FW_HELPER), "restore"], timeout=10)
            autostart["proxy_engine"] = ""
            persistence_mgr.save_autostart(autostart)
            return {"ok": True, "active_engine": "none", "message": "Stopped proxy engine (BGP routes withdrawn fail-open; firewall rules restored)."}

        svc_eng = "sing-box" if engine in ("sing-box", "sing-box-ebpf") else "mirage-rs"
        other = "mirage-rs" if svc_eng == "sing-box" else "sing-box"

        # Keep sing-box profile.json and config.json tproxy-in listen address synced between sing-box and sing-box-ebpf
        if svc_eng == "sing-box":
            prof = load_gateway_profile("sing-box")
            engine_changed = prof.get("engine") != engine
            if engine_changed:
                prof["engine"] = engine
                save_gateway_profile(prof, engine="sing-box")
            if PROFILE_CONF.is_file() and (engine_changed or not SINGBOX_CONF.is_file()):
                comp = compile_gateway_profile(prof, engine=engine)
                save_proxy_config("sing-box", comp["content"])
            elif SINGBOX_CONF.is_file():
                try:
                    sb_doc = json.loads(SINGBOX_CONF.read_text(encoding="utf-8"))
                    desired_listen = "0.0.0.0" if engine == "sing-box-ebpf" else "::"
                    patched = False
                    for ib in sb_doc.get("inbounds") or []:
                        if isinstance(ib, dict) and str(ib.get("type") or "").lower() == "tproxy" and ib.get("listen") != desired_listen:
                            ib["listen"] = desired_listen
                            patched = True
                    if patched:
                        save_proxy_config("sing-box", json.dumps(sb_doc, indent=2, ensure_ascii=False) + "\n")
                except Exception:
                    pass

        check_proxy_config(svc_eng)
        _run(["systemctl", "stop", f"{other}.service"], timeout=20)
        if engine == "sing-box":
            if SB_EBPF_HELPER.is_file():
                _run([str(SB_EBPF_HELPER), "down"], timeout=10)
            if EBPF_FW_HELPER.is_file():
                _run([str(EBPF_FW_HELPER), "restore"], timeout=10)
        st = _run(["systemctl", "restart", f"{svc_eng}.service"], timeout=30)
        if st.returncode != 0:
            raise RuntimeError(f"Failed to start {svc_eng}.service: {(st.stderr or st.stdout).strip()}")

        sync_ss_blacklist_nft(load_ss_share_config())
        autostart["proxy_engine"] = engine
        persistence_mgr.save_autostart(autostart)
    fw = _read_proxy_firewall_state()
    if engine == "sing-box":
        fw_txt = " Auto-created TPROXY nftables rules." if fw["tproxy_table_active"] else " TPROXY nftables auto-creation disabled (manual mode)."
    elif engine == "sing-box-ebpf":
        ifaces = ",".join(fw["sb_ebpf_ifaces"]) or "LAN"
        fk = f", FakeIP {fw['sb_ebpf_fakeip_range']}" if fw["sb_ebpf_fakeip_range"] else ""
        n_trim = len(fw["ebpf_removed_tables"]) + len(fw["ebpf_removed_chains"]) + len(fw["ebpf_removed_rules"])
        trim_s = f"; auto-disabled {n_trim} redundant FW items" if n_trim else ""
        fw_txt = f" Kernel eBPF active on {ifaces}{fk}{trim_s}."
    else:
        n_trim = len(fw["ebpf_removed_tables"]) + len(fw["ebpf_removed_chains"]) + len(fw["ebpf_removed_rules"])
        fw_txt = f" Auto-disabled {n_trim} redundant firewall items." if n_trim else " TPROXY firewall cleaned."
    return {
        "ok": True,
        "active_engine": engine,
        "message": f"Switched active proxy engine to {engine}.{fw_txt} Click Save to USB to persist.",
    }


def get_singbox_template(version_override: str = "") -> dict:
    ver = str(version_override or "").strip()
    if not ver:
        ver = get_binary_info("sing-box").get("version", "")
    tpl = singbox_codec.build_default_singbox_template(ver)
    return {
        "ok": True,
        "version": ver,
        "config": tpl,
        "content": json.dumps(tpl, indent=2, ensure_ascii=False) + "\n",
    }


def parse_proxy_nodes(text: str = "", url: str = "") -> dict:
    if str(url or "").strip():
        return singbox_codec.fetch_and_parse_subscription(url)
    return singbox_codec.parse_nodes_payload(text)


# ==================== GITHUB RULE-SET REPOSITORY INDEXER ====================

def parse_github_repo_spec(raw: str) -> dict:
    """
    Parse a GitHub project URL or shorthand into {owner, repo, branch, subpath}:
      - https://github.com/SagerNet/sing-geosite
      - https://github.com/SagerNet/sing-geosite/tree/rule-set
      - https://github.com/MetaCubeX/meta-rules-dat/tree/sing/geo/geosite
      - SagerNet/sing-geosite[@branch[/subpath]]
    """
    s = str(raw or "").strip().rstrip("/")
    if not s:
        raise ValueError("Repository URL or owner/repo is required.")
    if s.endswith(".git"):
        s = s[:-4]

    owner = repo = branch = subpath = ""
    if s.startswith(("http://", "https://")):
        u = urllib.parse.urlsplit(s)
        host = (u.hostname or "").lower()
        parts = [p for p in u.path.strip("/").split("/") if p]
        if host in ("github.com", "www.github.com"):
            if len(parts) < 2:
                raise ValueError("GitHub URL must include owner and repository name.")
            owner, repo = parts[0], parts[1]
            if len(parts) >= 4 and parts[2] in ("tree", "blob"):
                branch = parts[3]
                if len(parts) > 4:
                    subpath = "/".join(parts[4:])
        elif host == "raw.githubusercontent.com":
            if len(parts) < 3:
                raise ValueError("Invalid raw.githubusercontent.com URL.")
            owner, repo, branch = parts[0], parts[1], parts[2]
            if len(parts) > 3:
                subpath = "/".join(parts[3:])
        else:
            raise ValueError("Only GitHub repository URLs (github.com/owner/repo) or owner/repo shorthand are supported.")
    else:
        if "@" in s:
            left, right = s.split("@", 1)
            r_parts = [p for p in right.strip("/").split("/") if p]
            if r_parts:
                branch = r_parts[0]
                subpath = "/".join(r_parts[1:])
        else:
            left = s
        l_parts = [p for p in left.strip("/").split("/") if p]
        if len(l_parts) < 2:
            raise ValueError("Use 'owner/repo' or 'https://github.com/owner/repo'.")
        owner, repo = l_parts[0], l_parts[1]
        if len(l_parts) > 2 and not subpath:
            subpath = "/".join(l_parts[2:])

    ident_re = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
    if not ident_re.match(owner) or not ident_re.match(repo):
        raise ValueError("Invalid GitHub owner or repository name.")
    if branch and not re.match(r"^[A-Za-z0-9._/-]{1,120}$", branch):
        raise ValueError("Invalid branch name.")
    return {"owner": owner, "repo": repo, "branch": branch, "subpath": subpath.strip("/")}


def _github_api_get_json(api_url: str, mirror_prefix: str = "", timeout: int = 20):
    def _fetch(url: str):
        req = urllib.request.Request(
            url,
            headers={
                "Accept": "application/vnd.github+json",
                "Accept-Encoding": "gzip",
                "User-Agent": "Debian-KVM-Appliance-v4",
            },
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            blob = resp.read(MAX_RELEASES_JSON_BYTES + 1)
            if len(blob) > MAX_RELEASES_JSON_BYTES:
                raise RuntimeError("GitHub API response exceeded 16 MiB limit.")
            if blob[:2] == b"\x1f\x8b":
                try:
                    blob = gzip.decompress(blob)
                except (gzip.BadGzipFile, EOFError, OSError) as exc:
                    raise RuntimeError(f"Corrupt gzip payload from GitHub API: {exc}") from exc
            try:
                return json.loads(blob.decode("utf-8", errors="replace"))
            except json.JSONDecodeError as exc:
                raise RuntimeError(f"Invalid JSON returned by GitHub API: {exc}") from exc

    try:
        return _fetch(api_url)
    except urllib.error.URLError as exc:
        if mirror_prefix:
            try:
                return _fetch(_apply_mirror_prefix(api_url, mirror_prefix))
            except Exception:
                pass
        raise RuntimeError(f"GitHub API request failed ({api_url}): {exc}") from exc


def _detect_ruleset_branch(owner: str, repo: str, mirror_prefix: str = "") -> str:
    preferred = ("rule-set", "sing", "ruleset-geosite", "ruleset-geoip", "rule-set-geosite", "main", "master")
    try:
        branches = _github_api_get_json(
            f"https://api.github.com/repos/{owner}/{repo}/branches?per_page=30",
            mirror_prefix=mirror_prefix,
            timeout=15,
        )
        names = [str(b.get("name") or "") for b in (branches if isinstance(branches, list) else []) if b.get("name")]
        for cand in preferred:
            if cand in names:
                return cand
        if names:
            return names[0]
    except Exception:
        pass
    meta = _github_api_get_json(f"https://api.github.com/repos/{owner}/{repo}", mirror_prefix=mirror_prefix, timeout=15)
    return str((meta or {}).get("default_branch") or "main")


def _derive_ruleset_tag(rel_path: str) -> str:
    p = rel_path.strip("/")
    base = os.path.basename(p)
    stem = re.sub(r"\.(srs|json)$", "", base, flags=re.I)
    parent = os.path.basename(os.path.dirname(p)).lower()
    low_stem = stem.lower()
    if parent in ("geosite", "geoip") and not low_stem.startswith(f"{parent}-"):
        return f"{parent}-{stem}"
    return stem


def fetch_ruleset_repo_index(repo_url: str, mirror_prefix: str = "", force_refresh: bool = False) -> dict:
    """Fetch and index all .srs / .json sing-box rule-set files from a GitHub repository in one API call."""
    spec = parse_github_repo_spec(repo_url)
    owner, repo, branch, subpath = spec["owner"], spec["repo"], spec["branch"], spec["subpath"]
    if not branch:
        branch = _detect_ruleset_branch(owner, repo, mirror_prefix=mirror_prefix)

    cache_key = (owner.lower(), repo.lower(), branch, subpath)
    now = time.time()
    cached = None
    if not force_refresh:
        with _TRAFFIC_LOCK:
            ent = _RULESET_REPO_CACHE.get(cache_key)
            if ent and (now - ent["ts"]) < RULESET_CACHE_TTL:
                cached = ent

    if cached:
        items = cached["items"]
    else:
        effective_subpath = subpath
        if not effective_subpath:
            # Peek shallow root tree (tiny 1KB response): if repo has `geo/` + `asn/` (e.g. MetaCubeX/meta-rules-dat
            # where `asn/` alone holds 90,000+ blobs that cause GitHub 100k tree truncation), scope automatically to `geo`.
            try:
                shallow = _github_api_get_json(
                    f"https://api.github.com/repos/{owner}/{repo}/git/trees/{urllib.parse.quote(branch, safe='')}",
                    mirror_prefix=mirror_prefix,
                    timeout=15,
                )
                top_dirs = {str(e.get("path") or "") for e in (shallow.get("tree") or []) if isinstance(e, dict) and e.get("type") == "tree"}
                if "geo" in top_dirs and "asn" in top_dirs:
                    effective_subpath = "geo"
            except Exception:
                pass

        tree_ref = f"{branch}:{effective_subpath}" if effective_subpath else branch
        tree_url = f"https://api.github.com/repos/{owner}/{repo}/git/trees/{urllib.parse.quote(tree_ref, safe='/:')}?recursive=1"
        data = _github_api_get_json(tree_url, mirror_prefix=mirror_prefix, timeout=25)
        tree = data.get("tree") if isinstance(data, dict) else []
        if not isinstance(tree, list):
            raise RuntimeError("Unexpected GitHub Git Tree API response.")

        skip_names = {"package.json", "package-lock.json", "tsconfig.json", "composer.json", "manifest.json"}
        items = []
        for entry in tree:
            if not isinstance(entry, dict) or entry.get("type") != "blob":
                continue
            epath = str(entry.get("path") or "")
            if not epath or epath.startswith(".") or "/." in epath:
                continue
            rpath = f"{effective_subpath}/{epath}" if effective_subpath else epath
            low = rpath.lower()
            if not low.endswith((".srs", ".json")):
                continue
            if os.path.basename(low) in skip_names:
                continue
            fmt = "binary" if low.endswith(".srs") else "source"
            items.append({
                "tag": _derive_ruleset_tag(rpath),
                "path": rpath,
                "format": fmt,
                "size": int(entry.get("size") or 0),
                "raw_url": f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{rpath}",
            })
        # Prefer .srs binary over .json source, then alphabetical by tag
        items.sort(key=lambda x: (0 if x["format"] == "binary" else 1, x["tag"].lower(), x["path"].lower()))
        with _TRAFFIC_LOCK:
            if len(_RULESET_REPO_CACHE) >= 16:
                oldest = min(_RULESET_REPO_CACHE.items(), key=lambda kv: kv[1]["ts"])[0]
                _RULESET_REPO_CACHE.pop(oldest, None)
            _RULESET_REPO_CACHE[cache_key] = {"ts": now, "branch": branch, "items": items}

    # Apply optional mirror prefix dynamically at response time so cached index stays mirror-agnostic
    out_items = []
    for it in items:
        rec = dict(it)
        rec["url"] = _apply_mirror_prefix(it["raw_url"], mirror_prefix) if mirror_prefix else it["raw_url"]
        out_items.append(rec)

    return {
        "ok": True,
        "owner": owner,
        "repo": repo,
        "branch": branch,
        "subpath": subpath,
        "count": len(out_items),
        "items": out_items,
    }


# ==================== CROSS-ENGINE SHARED SHADOWSOCKS ACCESS & CLIENT BLACKLIST ====================

SS_SHARE_UNIVERSAL_METHODS = ("aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305")
SS_SHARE_SIP022_KEY_LEN = {
    "2022-blake3-aes-128-gcm": 16,
    "2022-blake3-aes-256-gcm": 32,
    "2022-blake3-chacha20-poly1305": 32,
}
SS_SHARE_ALL_METHODS = SS_SHARE_UNIVERSAL_METHODS + tuple(SS_SHARE_SIP022_KEY_LEN.keys())
SS_SHARE_RESERVED_PORTS = {22, 53, 179, 7893, 8080, 9090, 12345}
DIRECT_PUBLIC_IP_ENDPOINTS = (
    ("myip.ipip.net", "https://myip.ipip.net/s"),
    ("ddns.oray.com", "https://ddns.oray.com/checkip"),
    ("ip.3322.net", "http://ip.3322.net"),
    ("members.3322.org", "http://members.3322.org/dyndns/getip"),
)
_PUBLIC_IP_CACHE = {"ip": "", "source": "", "ts": 0.0}
_PUBLIC_IP_TTL = 300.0
_SO_MARK_BYPASS = 0xCA6C
_SO_MARK_OPT = 36  # Linux SO_MARK


def default_ss_share_config() -> dict:
    return {
        "enabled": False,
        "listen": "0.0.0.0",
        "port": 8388,
        "method": "aes-128-gcm",
        "password": secrets.token_urlsafe(18),
        "tag": "ss-share-in",
        "remark": "Appliance-SS",
        "public_host": "",
        "blacklist": [],
    }


def _normalize_ban_target(raw: str) -> tuple:
    """Validate and normalize an IPv4/IPv6 address or CIDR. Returns (normalized_str, version 4|6)."""
    txt = str(raw or "").strip()
    if not txt:
        raise ValueError("IP address or CIDR is required.")
    if txt.startswith("[") and txt.endswith("]"):
        txt = txt[1:-1]
    if "/" in txt:
        net = ipaddress.ip_network(txt, strict=False)
        return (f"{net.network_address}/{net.prefixlen}", net.version)
    addr = ipaddress.ip_address(txt)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return (str(addr), addr.version)


def normalize_ss_share_config(raw: dict) -> dict:
    base = default_ss_share_config()
    if not isinstance(raw, dict):
        return base
    out = dict(base)
    out["enabled"] = bool(raw.get("enabled", False))
    listen = str(raw.get("listen") or "0.0.0.0").strip()
    out["listen"] = listen if listen in ("0.0.0.0", "::", "127.0.0.1") else "0.0.0.0"
    try:
        port = int(raw.get("port") or 8388)
    except (TypeError, ValueError):
        port = 8388
    out["port"] = port if 1 <= port <= 65535 else 8388
    method = str(raw.get("method") or "aes-128-gcm").strip()
    out["method"] = method if method in SS_SHARE_ALL_METHODS else "aes-128-gcm"
    pwd = str(raw.get("password") or "").strip()
    out["password"] = pwd or base["password"]
    out["tag"] = "ss-share-in"
    out["remark"] = str(raw.get("remark") or "Appliance-SS").strip()[:48] or "Appliance-SS"
    out["public_host"] = str(raw.get("public_host") or "").strip()[:128]

    bl_out = []
    seen = set()
    for entry in (raw.get("blacklist") or []):
        if isinstance(entry, str):
            ip_raw, reason, added_at = entry, "", ""
        elif isinstance(entry, dict):
            ip_raw = entry.get("ip") or ""
            reason = str(entry.get("reason") or "").strip()[:120]
            added_at = str(entry.get("added_at") or "").strip()
        else:
            continue
        try:
            norm_ip, ver = _normalize_ban_target(ip_raw)
        except ValueError:
            continue
        if norm_ip in seen:
            continue
        seen.add(norm_ip)
        bl_out.append({"ip": norm_ip, "family": ver, "reason": reason, "added_at": added_at})
    out["blacklist"] = bl_out
    return out


def load_ss_share_config() -> dict:
    if SS_SHARE_CONF.is_file():
        try:
            return normalize_ss_share_config(json.loads(SS_SHARE_CONF.read_text(encoding="utf-8")))
        except Exception:
            pass
    return default_ss_share_config()


def _save_ss_share_file(cfg: dict) -> dict:
    norm = normalize_ss_share_config(cfg)
    with _config_lock():
        SS_SHARE_CONF.parent.mkdir(parents=True, exist_ok=True)
        tmp = SS_SHARE_CONF.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(norm, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, SS_SHARE_CONF)
    return norm


def render_ss_guard_nft(cfg: dict) -> str:
    """Render isolated `table inet appliance_ss_guard` (priority -10 input) dropping blacklisted clients on SS port."""
    norm = normalize_ss_share_config(cfg)
    bl = norm.get("blacklist") or []
    if not norm.get("enabled") or not bl:
        return ""
    port = int(norm["port"])
    v4 = [b["ip"] for b in bl if b.get("family") == 4]
    v6 = [b["ip"] for b in bl if b.get("family") == 6]
    if not v4 and not v6:
        return ""

    lines = [
        "table inet appliance_ss_guard",
        "delete table inet appliance_ss_guard",
        "",
        "table inet appliance_ss_guard {",
        "    counter blocked_pkts {}",
    ]
    if v4:
        lines.extend([
            "    set blacklist_v4 {",
            "        type ipv4_addr",
            "        flags interval",
            "        auto-merge",
            "        elements = { " + ", ".join(v4) + " }",
            "    }",
        ])
    if v6:
        lines.extend([
            "    set blacklist_v6 {",
            "        type ipv6_addr",
            "        flags interval",
            "        auto-merge",
            "        elements = { " + ", ".join(v6) + " }",
            "    }",
        ])
    lines.append("    chain input {")
    lines.append("        type filter hook input priority -10; policy accept;")
    if v4:
        lines.append(f"        ip saddr @blacklist_v4 meta l4proto {{ tcp, udp }} th dport {port} counter name blocked_pkts drop")
    if v6:
        lines.append(f"        ip6 saddr @blacklist_v6 meta l4proto {{ tcp, udp }} th dport {port} counter name blocked_pkts drop")
    lines.append("    }")
    lines.append("}")
    return "\n".join(lines) + "\n"


def sync_ss_blacklist_nft(cfg: dict) -> dict:
    """Apply or tear down `table inet appliance_ss_guard` cleanly."""
    script = render_ss_guard_nft(cfg)
    if not script:
        _run(["nft", "delete", "table", "inet", "appliance_ss_guard"], timeout=6)
        return {"ok": True, "guard_active": False}
    r = subprocess.run(["nft", "-f", "-"], input=script, capture_output=True, text=True, timeout=8, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"Failed to load appliance_ss_guard nftables: {(r.stderr or r.stdout).strip()}")
    return {"ok": True, "guard_active": True}


def _read_ss_guard_blocked() -> dict:
    cnts = metrics_logs_mgr.read_nft_counters()
    return cnts.get("appliance_ss_guard.blocked_pkts") or {"packets": 0, "bytes": 0}


def _clean_peer_ip(raw_addr: str) -> str:
    txt = str(raw_addr or "").strip()
    if not txt:
        return ""
    if txt.startswith("["):
        ip_part = txt[1:].split("]", 1)[0]
    elif txt.count(":") == 1:
        ip_part = txt.rsplit(":", 1)[0]
    else:
        ip_part = txt
    ip_part = ip_part.split("%", 1)[0]
    if ip_part.startswith("::ffff:"):
        ip_part = ip_part[7:]
    try:
        return str(ipaddress.ip_address(ip_part))
    except ValueError:
        return ip_part


def _parse_ss_tin_output(txt: str) -> dict:
    """Parse `ss -tin state established sport = :<port>` into per-client-IP TCP stack fingerprint metrics."""
    clients = {}
    cur_ip = ""
    for line in str(txt or "").splitlines():
        if not line.strip() or line.lstrip().startswith("Recv-Q"):
            continue
        if not line[0].isspace():
            parts = line.split()
            if len(parts) >= 4:
                cur_ip = _clean_peer_ip(parts[3])
                if cur_ip:
                    rec = clients.setdefault(cur_ip, {
                        "tcp_sockets": 0, "mss": 0, "pmtu": 0, "wscale": "", "cc": "",
                        "rtt_ms": None, "minrtt_ms": None, "bytes_sent": 0, "bytes_received": 0,
                    })
                    rec["tcp_sockets"] += 1
        elif cur_ip and cur_ip in clients:
            rec = clients[cur_ip]
            s = line.strip()
            toks = s.split()
            if toks and toks[0].isalpha() and not rec["cc"]:
                rec["cc"] = toks[0]
            m_ws = re.search(r"\bwscale:(\d+,\d+)", s)
            if m_ws and not rec["wscale"]:
                rec["wscale"] = m_ws.group(1)
            m_mss = re.search(r"\bmss:(\d+)", s)
            if m_mss and not rec["mss"]:
                rec["mss"] = int(m_mss.group(1))
            m_pmtu = re.search(r"\bpmtu:(\d+)", s)
            if m_pmtu and not rec["pmtu"]:
                rec["pmtu"] = int(m_pmtu.group(1))
            m_rtt = re.search(r"\brtt:(\d+(?:\.\d+)?)/", s)
            if m_rtt:
                rv = round(float(m_rtt.group(1)), 1)
                if rec["rtt_ms"] is None or rv < rec["rtt_ms"]:
                    rec["rtt_ms"] = rv
            m_min = re.search(r"\bminrtt:(\d+(?:\.\d+)?)", s)
            if m_min:
                mv = round(float(m_min.group(1)), 1)
                if rec["minrtt_ms"] is None or mv < rec["minrtt_ms"]:
                    rec["minrtt_ms"] = mv
            m_bs = re.search(r"\bbytes_sent:(\d+)", s)
            if m_bs:
                rec["bytes_sent"] += int(m_bs.group(1))
            m_br = re.search(r"\bbytes_received:(\d+)", s)
            if m_br:
                rec["bytes_received"] += int(m_br.group(1))
    return clients


def _infer_passive_client_clue(tcp_fp: dict, hosts: list) -> str:
    """Infer a transparent passive OS/client clue from SNI hosts + peer TCP wscale (never fabricated)."""
    h_join = " ".join(str(h).lower() for h in (hosts or []))
    clues = []
    if any(k in h_join for k in ("icloud.com", "apple.com", "mzstatic.com", "push.apple.com")):
        clues.append("Apple (iOS/macOS)")
    if any(k in h_join for k in ("googleapis.com", "gstatic.com", "android.clients.google.com")):
        clues.append("Android / Chrome")
    if any(k in h_join for k in ("microsoft.com", "windowsupdate.com", "msftconnecttest")):
        clues.append("Windows")
    ws = str((tcp_fp or {}).get("wscale") or "")
    peer_ws = int(ws.split(",")[1]) if "," in ws and ws.split(",")[1].isdigit() else -1
    if not clues and peer_ws >= 0:
        if peer_ws == 6:
            clues.append("BSD / macOS / iOS-like TCP")
        elif peer_ws == 8:
            clues.append("Windows-like TCP")
        elif peer_ws == 7:
            clues.append("Linux / Android-like TCP")
    return " · ".join(clues) if clues else ""


def _detect_primary_lan_ip() -> str:
    r = _run(["ip", "-4", "-j", "addr", "show"], timeout=5)
    if r.returncode != 0 or not r.stdout.strip():
        return ""
    try:
        items = json.loads(r.stdout)
    except json.JSONDecodeError:
        return ""
    preferred = []
    fallback = []
    for iface in items:
        name = str(iface.get("ifname") or "")
        if name in ("lo", "br-transit") or name.startswith(("vnet", "virbr", "wg")):
            continue
        for ai in (iface.get("addr_info") or []):
            ip_s = str(ai.get("local") or "").strip()
            if not ip_s or ip_s.startswith(("127.", "169.254.")):
                continue
            if name == "br-lan":
                preferred.append(ip_s)
            else:
                fallback.append(ip_s)
    return preferred[0] if preferred else (fallback[0] if fallback else "")


def _fetch_url_direct_ipv4(url: str, timeout_s: float = 3.0) -> str:
    """Fetch a small plain-text response over direct IPv4, setting SO_MARK=0xca6c to bypass local TPROXY output."""
    import http.client
    import ssl

    u = urllib.parse.urlsplit(url)
    host = u.hostname or ""
    port = u.port or (443 if u.scheme == "https" else 80)
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")

    infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    if not infos:
        raise OSError(f"No IPv4 address for {host}")
    af, stype, proto, _, sa = infos[0]
    raw_sock = socket.socket(af, stype, proto)
    raw_sock.settimeout(timeout_s)
    try:
        try:
            raw_sock.setsockopt(socket.SOL_SOCKET, _SO_MARK_OPT, _SO_MARK_BYPASS)
        except OSError:
            pass
        raw_sock.connect(sa)
        sock = raw_sock
        if u.scheme == "https":
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        conn = http.client.HTTPConnection(host, port, timeout=timeout_s)
        conn.sock = sock
        try:
            conn.request("GET", path, headers={"User-Agent": "curl/8.0", "Connection": "close"})
            resp = conn.getresponse()
            if resp.status != 200:
                raise OSError(f"HTTP {resp.status}")
            return resp.read(512).decode("utf-8", errors="ignore").strip()
        finally:
            conn.close()
    except Exception:
        try:
            raw_sock.close()
        except OSError:
            pass
        raise


def _extract_public_ipv4(text: str) -> str:
    """Extract the first valid globally routable IPv4 address (rejecting RFC1918/CGNAT/FakeIP)."""
    fakeip_net = ipaddress.IPv4Network("198.18.0.0/15")
    for m in re.finditer(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", str(text or "")):
        try:
            addr = ipaddress.IPv4Address(m.group(1))
            if addr.is_global and addr not in fakeip_net:
                return str(addr)
        except ValueError:
            continue
    return ""


def detect_direct_public_ip(force_refresh: bool = False) -> dict:
    """Probe the appliance's direct broadband public IPv4 via domestic direct echo endpoints (cached 5m)."""
    now = time.time()
    with _TRAFFIC_LOCK:
        if not force_refresh and _PUBLIC_IP_CACHE["ip"] and (now - _PUBLIC_IP_CACHE["ts"]) < _PUBLIC_IP_TTL:
            return dict(_PUBLIC_IP_CACHE)

    found_ip = ""
    found_src = ""
    for src_name, url in DIRECT_PUBLIC_IP_ENDPOINTS:
        try:
            txt = _fetch_url_direct_ipv4(url, timeout_s=3.0)
            ip_s = _extract_public_ipv4(txt)
            if ip_s:
                found_ip = ip_s
                found_src = src_name
                break
        except Exception:
            continue

    with _TRAFFIC_LOCK:
        if found_ip:
            _PUBLIC_IP_CACHE["ip"] = found_ip
            _PUBLIC_IP_CACHE["source"] = found_src
            _PUBLIC_IP_CACHE["ts"] = now
            return dict(_PUBLIC_IP_CACHE)
        return dict(_PUBLIC_IP_CACHE)


def _build_ss_share_uri(cfg: dict, host_override: str = "", public_ip: str = "") -> str:
    host = str(host_override or cfg.get("public_host") or public_ip or _detect_primary_lan_ip() or "<HOST_IP>").strip()
    method = str(cfg.get("method") or "aes-128-gcm")
    pwd = str(cfg.get("password") or "")
    port = int(cfg.get("port") or 8388)
    remark = urllib.parse.quote(str(cfg.get("remark") or "Appliance-SS"), safe="")
    if method in SS_SHARE_SIP022_KEY_LEN:
        userinfo = f"{urllib.parse.quote(method, safe='')}:{urllib.parse.quote(pwd, safe='')}"
    else:
        userinfo = base64.urlsafe_b64encode(f"{method}:{pwd}".encode("utf-8")).decode("ascii").rstrip("=")
    host_fmt = f"[{host}]" if (":" in host and not host.startswith("[")) else host
    return f"ss://{userinfo}@{host_fmt}:{port}#{remark}"


def _kick_client_connections(ip_or_cidr: str, active_eng: str) -> int:
    """Immediately disconnect live connections from a newly blacklisted client IP/CIDR via Clash API."""
    if active_eng not in ("sing-box", "sing-box-ebpf"):
        return 0
    try:
        target_net = ipaddress.ip_network(ip_or_cidr, strict=False)
    except ValueError:
        return 0
    prof = load_gateway_profile("sing-box")
    base = _api_base_url(prof)
    kicked = 0
    try:
        cd = _http_json(f"{base}/connections", timeout=2.5)
        for c in (cd.get("connections") or []):
            meta = c.get("metadata") or {}
            src = _clean_peer_ip(meta.get("sourceIP") or "")
            cid = str(c.get("id") or "").strip()
            if not src or not cid:
                continue
            try:
                if ipaddress.ip_address(src) in target_net:
                    req = urllib.request.Request(f"{base}/connections/{urllib.parse.quote(cid, safe='')}", method="DELETE")
                    with urllib.request.urlopen(req, timeout=2.0):
                        pass
                    kicked += 1
            except Exception:
                pass
    except Exception:
        pass
    return kicked


def get_ss_share_overview(refresh_ip: bool = False) -> dict:
    cfg = load_ss_share_config()
    st = metrics_logs_mgr.read_proxy_status()
    active_eng = st.get("active_engine") or "none"
    port = int(cfg["port"])
    pub_info = detect_direct_public_ip(force_refresh=refresh_ip)
    pub_ip = str(pub_info.get("ip") or "")

    # 1. Kernel TCP stack fingerprint via `ss -tin`
    tcp_fps = {}
    if cfg["enabled"] and st.get("running"):
        r_ss = _run(["ss", "-tin", "state", "established", "sport", "=", f":{port}"], timeout=5)
        if r_ss.returncode == 0:
            tcp_fps = _parse_ss_tin_output(r_ss.stdout)

    # 2. Application-layer live connections (Clash API for sing-box/sing-box-ebpf, Mirage GUI API for mirage-rs)
    clients_map = {}
    for ip_s, fp in tcp_fps.items():
        clients_map[ip_s] = {
            "ip": ip_s,
            "active_conns": fp["tcp_sockets"],
            "tcp_sockets": fp["tcp_sockets"],
            "protocols": {"tcp"},
            "sniffed_protocols": set(),
            "hosts": [],
            "chains": set(),
            "users": set(),
            "upload": fp["bytes_received"],
            "download": fp["bytes_sent"],
            "tcp_fp": fp,
            "first_seen": "",
            "_ss_seed_only": True,
        }

    if cfg["enabled"] and st.get("running") and active_eng in ("sing-box", "sing-box-ebpf"):
        try:
            prof = load_gateway_profile("sing-box")
            base = _api_base_url(prof)
            cd = _http_json(f"{base}/connections", timeout=2.5)
            for c in (cd.get("connections") or []):
                meta = c.get("metadata") or {}
                inb_name = str(meta.get("inboundName") or meta.get("inbound") or "").lower()
                inb_type = str(meta.get("type") or "").lower()
                inb_port = str(meta.get("inboundPort") or "")
                if "ss-share" not in inb_name and inb_type != "shadowsocks" and inb_port != str(port):
                    continue
                src_ip = _clean_peer_ip(meta.get("sourceIP") or "")
                if not src_ip:
                    continue
                rec = clients_map.setdefault(src_ip, {
                    "ip": src_ip, "active_conns": 0, "tcp_sockets": 0,
                    "protocols": set(), "sniffed_protocols": set(), "hosts": [],
                    "chains": set(), "users": set(), "upload": 0, "download": 0,
                    "tcp_fp": tcp_fps.get(src_ip) or {}, "first_seen": "",
                    "_ss_seed_only": False,
                })
                # Prefer live Clash API counts & byte totals over raw ss socket byte counters
                if rec.pop("_ss_seed_only", False):
                    rec["active_conns"] = 0
                    rec["upload"] = 0
                    rec["download"] = 0
                rec["active_conns"] += 1
                rec["upload"] += int(c.get("upload") or 0)
                rec["download"] += int(c.get("download") or 0)
                net_p = str(meta.get("network") or "").lower()
                if net_p:
                    rec["protocols"].add(net_p)
                sp = str(meta.get("sniffedProtocol") or meta.get("protocol") or "").lower()
                if sp:
                    rec["sniffed_protocols"].add(sp)
                host = str(meta.get("host") or meta.get("destinationIP") or "").strip()
                if host and host not in rec["hosts"] and len(rec["hosts"]) < 8:
                    rec["hosts"].append(host)
                for ch in (c.get("chains") or []):
                    if ch:
                        rec["chains"].add(str(ch))
                usr = str(meta.get("authUser") or meta.get("user") or "").strip()
                if usr:
                    rec["users"].add(usr)
                st_t = str(c.get("start") or "")
                if st_t and (not rec["first_seen"] or st_t < rec["first_seen"]):
                    rec["first_seen"] = st_t
        except Exception:
            pass
    elif cfg["enabled"] and st.get("running") and active_eng == "mirage-rs":
        try:
            prof = load_gateway_profile("mirage-rs")
            base = _api_base_url(prof)
            cd = _http_json(f"{base}/api/connections", timeout=2.5)
            for c in (cd.get("connections") or []):
                inb = str(c.get("inbound") or c.get("inbound_tag") or "").lower()
                if inb and "ss-share" not in inb and "shadowsocks" not in inb:
                    continue
                src_ip = _clean_peer_ip(c.get("source") or c.get("client_ip") or c.get("src_ip") or "")
                if not src_ip:
                    continue
                rec = clients_map.setdefault(src_ip, {
                    "ip": src_ip, "active_conns": 0, "tcp_sockets": 0,
                    "protocols": set(), "sniffed_protocols": set(), "hosts": [],
                    "chains": set(), "users": set(), "upload": 0, "download": 0,
                    "tcp_fp": tcp_fps.get(src_ip) or {}, "first_seen": "",
                    "_ss_seed_only": False,
                })
                if rec.pop("_ss_seed_only", False):
                    rec["active_conns"] = 0
                    rec["upload"] = 0
                    rec["download"] = 0
                rec["active_conns"] += 1
                rec["upload"] += int(c.get("upload") or c.get("tx_bytes") or 0)
                rec["download"] += int(c.get("download") or c.get("rx_bytes") or 0)
                host = str(c.get("host") or c.get("dst") or c.get("target") or "").strip()
                if host and host not in rec["hosts"] and len(rec["hosts"]) < 8:
                    rec["hosts"].append(host)
        except Exception:
            pass

    clients_out = []
    for ip_s, rec in sorted(clients_map.items(), key=lambda kv: (kv[1]["active_conns"], kv[1]["download"]), reverse=True):
        fp = rec.get("tcp_fp") or {}
        fp_parts = []
        if fp.get("mss"):
            fp_parts.append(f"MSS:{fp['mss']}")
        if fp.get("wscale"):
            fp_parts.append(f"WS:{fp['wscale']}")
        if fp.get("rtt_ms") is not None:
            fp_parts.append(f"RTT:{fp['rtt_ms']}ms")
        if fp.get("cc"):
            fp_parts.append(fp["cc"])
        clients_out.append({
            "ip": ip_s,
            "active_conns": rec["active_conns"],
            "protocols": sorted(rec["protocols"] | rec["sniffed_protocols"]),
            "hosts": rec["hosts"],
            "chains": sorted(rec["chains"]),
            "users": sorted(rec["users"]),
            "upload": rec["upload"],
            "download": rec["download"],
            "tcp_fp_text": " · ".join(fp_parts),
            "client_clue": _infer_passive_client_clue(fp, rec["hosts"]),
            "first_seen": rec["first_seen"],
        })

    compat_warning = ""
    if cfg["enabled"] and active_eng == "mirage-rs" and cfg["method"] not in SS_SHARE_UNIVERSAL_METHODS:
        compat_warning = (
            f"Current active engine is mirage-rs, whose shadowsocks inbound supports only "
            f"{', '.join(SS_SHARE_UNIVERSAL_METHODS)} (not SIP022 '{cfg['method']}')."
        )

    return {
        "ok": True,
        "config": cfg,
        "share_uri": _build_ss_share_uri(cfg, public_ip=pub_ip),
        "public_ip": pub_ip,
        "public_ip_source": str(pub_info.get("source") or ""),
        "detected_ip": _detect_primary_lan_ip(),
        "active_engine": active_eng,
        "engine_running": bool(st.get("running")),
        "compat_warning": compat_warning,
        "clients": clients_out,
        "guard_blocked": _read_ss_guard_blocked(),
    }


def update_ss_share_config(payload: dict, apply_live: bool = True) -> dict:
    with _config_lock():
        cur = load_ss_share_config()
        merged = dict(cur)
        for k in ("enabled", "listen", "port", "method", "password", "remark", "public_host"):
            if k in payload:
                merged[k] = payload[k]

        try:
            port = int(merged.get("port") or 8388)
        except (TypeError, ValueError) as exc:
            raise ValueError("Invalid Shadowsocks share port.") from exc
        if port < 1 or port > 65535:
            raise ValueError("Port must be between 1 and 65535.")
        if port in SS_SHARE_RESERVED_PORTS:
            raise ValueError(f"Port {port} is reserved by appliance services (22/53/179/7893/8080/9090/12345).")
        merged["port"] = port

        method = str(merged.get("method") or "aes-128-gcm").strip()
        if method not in SS_SHARE_ALL_METHODS:
            raise ValueError(f"Unsupported encryption method '{method}'.")
        merged["method"] = method

        pwd = str(merged.get("password") or "").strip()
        if merged.get("enabled") and not pwd:
            raise ValueError("Password is required when Shadowsocks sharing is enabled.")
        if merged.get("enabled") and method in SS_SHARE_SIP022_KEY_LEN:
            req_len = SS_SHARE_SIP022_KEY_LEN[method]
            try:
                raw_k = base64.b64decode(pwd, validate=True)
            except Exception as exc:
                raise ValueError(f"SIP022 method '{method}' requires a standard Base64-encoded {req_len}-byte key.") from exc
            if len(raw_k) != req_len:
                raise ValueError(f"SIP022 method '{method}' requires exactly {req_len} bytes after Base64 decode (got {len(raw_k)} bytes).")
        merged["password"] = pwd

        st = metrics_logs_mgr.read_proxy_status()
        active_eng = st.get("active_engine") or "none"
        if merged.get("enabled") and active_eng == "mirage-rs" and method not in SS_SHARE_UNIVERSAL_METHODS:
            raise ValueError(
                f"Active engine mirage-rs only supports SIP004 inbound ciphers ({', '.join(SS_SHARE_UNIVERSAL_METHODS)}). "
                "Switch cipher or use sing-box for SIP022."
            )

        saved = _save_ss_share_file(merged)
    sync_ss_blacklist_nft(saved)

    fw_msg = ""
    if apply_live and shutil.which("nft"):
        try:
            import wg_fw_mgr
            fw_res = wg_fw_mgr.sync_ss_share_firewall()
            if fw_res.get("applied"):
                fw_msg = " Updated appliance_fw."
        except Exception as exc:
            fw_msg = f" (Warning: appliance_fw sync failed: {exc})"

    reloaded_msg = ""
    if apply_live and st.get("running") and active_eng in ("sing-box", "sing-box-ebpf", "mirage-rs"):
        prof = load_gateway_profile(active_eng)
        apply_gateway_profile(prof, engine=active_eng, activate=True)
        reloaded_msg = f" Recompiled and restarted {active_eng}."

    ov = get_ss_share_overview()
    ov["message"] = (
        f"Shadowsocks sharing {'enabled on :' + str(saved['port']) if saved['enabled'] else 'disabled'}.{fw_msg}{reloaded_msg}"
    )
    return ov


def ban_ss_share_client(ip: str, reason: str = "") -> dict:
    norm_ip, ver = _normalize_ban_target(ip)
    with _config_lock():
        cfg = load_ss_share_config()
        bl = list(cfg.get("blacklist") or [])
        now_s = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        clean_reason = str(reason or "").strip()[:120]
        if not any(b.get("ip") == norm_ip for b in bl):
            bl.append({"ip": norm_ip, "family": ver, "reason": clean_reason, "added_at": now_s})
        cfg["blacklist"] = bl
        saved = _save_ss_share_file(cfg)
    sync_ss_blacklist_nft(saved)

    st = metrics_logs_mgr.read_proxy_status()
    kicked = _kick_client_connections(norm_ip, st.get("active_engine") or "none")
    ov = get_ss_share_overview()
    ov["kicked"] = kicked
    ov["message"] = f"Blacklisted {norm_ip}" + (f" and disconnected {kicked} active connection(s)." if kicked else ".")
    return ov


def unban_ss_share_client(ip: str) -> dict:
    norm_ip, _ = _normalize_ban_target(ip)
    with _config_lock():
        cfg = load_ss_share_config()
        before = len(cfg.get("blacklist") or [])
        cfg["blacklist"] = [b for b in (cfg.get("blacklist") or []) if b.get("ip") != norm_ip]
        if len(cfg["blacklist"]) == before:
            raise ValueError(f"'{norm_ip}' is not in the blacklist.")
        saved = _save_ss_share_file(cfg)
    sync_ss_blacklist_nft(saved)
    ov = get_ss_share_overview()
    ov["message"] = f"Removed {norm_ip} from Shadowsocks blacklist."
    return ov
