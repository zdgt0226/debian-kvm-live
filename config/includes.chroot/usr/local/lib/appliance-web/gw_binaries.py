"""
Proxy engine binary lifecycle: GitHub/mirror release listing, validated extraction & installation (sing-box / mirage-rs), USB /v2/bin/ persistence.
"""

import gzip
import hashlib
import io
import json
import os
import re
import shutil
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import gw_common
import persistence_mgr


SINGBOX_LOCAL_BIN = Path("/usr/local/bin/sing-box")

SINGBOX_LEGACY_BIN = Path("/usr/bin/sing-box")

MIRAGE_BIN = Path("/usr/local/bin/mirage-rs")

MAX_BINARY_UPLOAD_BYTES = 120 * 1024 * 1024  # 120 MiB cap for tar.gz / ELF upload

MAX_RELEASES_JSON_BYTES = 16 * 1024 * 1024   # 16 MiB cap (sing-box releases have ~80 assets/release)

GITHUB_RELEASES_API = {
    "sing-box": "https://api.github.com/repos/SagerNet/sing-box/releases?per_page=15",
    "mirage-rs": "https://api.github.com/repos/zdgt0226/Mirage-rs/releases?per_page=15",
}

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
            r = gw_common._run(cmd, timeout=5)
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
        "arch": gw_common._host_go_arch(),
        "is_local_bin": bin_path in (SINGBOX_LOCAL_BIN, MIRAGE_BIN),
    }

def list_engine_releases(engine: str = "sing-box", mirror_prefix: str = "", include_prerelease: bool = False) -> dict:
    if engine not in GITHUB_RELEASES_API:
        raise ValueError(f"Unsupported engine: {engine}")
    arch = gw_common._host_go_arch()
    url = gw_common._apply_mirror_prefix(GITHUB_RELEASES_API[engine], mirror_prefix)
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
    chk = gw_common._run(ver_cmd, timeout=10)
    if chk.returncode != 0:
        raise ValueError(f"Binary verification failed ({' '.join(ver_cmd)}): {(chk.stderr or chk.stdout).strip()}")
    ver_line = (chk.stdout.strip().splitlines() or ["ok"])[0].strip()
    elf_size = tmp_p.stat().st_size

    was_active = gw_common._run(["systemctl", "is-active", f"{engine}.service"], timeout=5).stdout.strip() == "active"
    if was_active:
        gw_common._run(["systemctl", "stop", f"{engine}.service"], timeout=20)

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
        gw_common._run(["systemctl", "start", f"{engine}.service"], timeout=20)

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
    url = gw_common._apply_mirror_prefix(checksum_url, mirror_prefix)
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
    arch = gw_common._host_go_arch()
    ver = str(version or "latest").strip().lstrip("v")
    dl_url = ""
    checksum_url = ""
    fname = engine

    if engine == "sing-box" and ver and ver.lower() != "latest":
        if not re.match(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9._-]+)?$", ver):
            raise ValueError(f"Invalid sing-box version format: {ver!r}")
        fname = f"sing-box-{ver}-linux-{arch}.tar.gz"
        dl_url = gw_common._apply_mirror_prefix(f"https://github.com/SagerNet/sing-box/releases/download/v{ver}/{fname}", mirror_prefix)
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
        dl_url = gw_common._apply_mirror_prefix(chosen["download_url"], mirror_prefix)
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
    gw_common._run(["systemctl", "stop", f"{engine}.service"], timeout=20)
    target = SINGBOX_LOCAL_BIN if engine == "sing-box" else MIRAGE_BIN
    removed_ram = False
    if target.is_file():
        target.unlink()
        removed_ram = True

    with gw_common._config_lock():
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
