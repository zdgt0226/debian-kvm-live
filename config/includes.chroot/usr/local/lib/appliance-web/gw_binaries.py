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
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import applog
import gw_common
import persistence_mgr

log = applog.get_logger(__name__)

SINGBOX_LOCAL_BIN = Path("/usr/local/bin/sing-box")

SINGBOX_LEGACY_BIN = Path("/usr/bin/sing-box")

MIRAGE_BIN = Path("/usr/local/bin/mirage-rs")

MAX_BINARY_UPLOAD_BYTES = 120 * 1024 * 1024  # 120 MiB cap for tar.gz / ELF upload

MAX_RELEASES_JSON_BYTES = 16 * 1024 * 1024   # 16 MiB cap (sing-box releases have ~80 assets/release)

GITHUB_RELEASES_API = {
    "sing-box": "https://api.github.com/repos/SagerNet/sing-box/releases?per_page=15",
    "mirage-rs": "https://api.github.com/repos/zdgt0226/Mirage-rs/releases?per_page=15",
}

# cgroup v2 charges tmpfs (shmem) pages written by a process to that process's
# cgroup. Inside appliance-web.service (MemoryMax=192M, PrivateTmp=yes) a ~70 MiB
# engine binary would blow the memory limit, so heavy extraction/install work is
# re-spawned in a transient systemd unit whose shmem is accounted elsewhere.
# These module-level paths exist so unit tests can point them at fakes.
_SELF_CGROUP_PATH = Path("/proc/self/cgroup")
_SYSTEMD_SYSTEM_DIR = Path("/run/systemd/system")

def _should_isolate_cgroup() -> bool:
    """True only when this process runs inside appliance-web.service AND systemd-run
    can spawn a transient cgroup for heavy binary work.

    Returns False for the `APPLIANCE_BIN_ISOLATED=1` child, CLI/unit-test contexts
    and any non-appliance-web cgroup, so in-process behaviour stays unchanged.
    """
    if os.environ.get("APPLIANCE_BIN_ISOLATED") == "1":
        return False
    if not _SYSTEMD_SYSTEM_DIR.is_dir():
        return False
    if shutil.which("systemd-run") is None:
        return False
    try:
        cg = _SELF_CGROUP_PATH.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return "appliance-web.service" in cg

def _run_isolated_cli(mode: str, payload: dict, stdin_file=None, timeout: int = 180) -> dict:
    """Re-run this module inside a transient systemd unit (own cgroup) so large
    tmpfs shmem writes are accounted to the unit instead of appliance-web.service.

    The child prints exactly one JSON object to stdout; a non-zero exit or an
    {"ok": false} payload is re-raised here, restoring ValueError when the child
    reported error_type == "ValueError" (RuntimeError otherwise).
    """
    here = Path(__file__).resolve()
    unit = f"appliance-bin-{mode}-{int(time.time() * 1000)}"
    cmd = [
        "systemd-run", "--quiet", "--wait", "--collect", "--pipe",
        f"--unit={unit}",
        "--setenv=APPLIANCE_BIN_ISOLATED=1",
        f"--setenv=PYTHONPATH={here.parent}",
        "/usr/bin/python3", "-B", str(here),
        "--isolated-op", mode,
        "--payload-json", json.dumps(payload, ensure_ascii=False),
    ]
    try:
        proc = subprocess.run(
            cmd,
            stdin=stdin_file if stdin_file is not None else subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        # A-17: systemd-run --wait was killed by our timeout, but the transient
        # unit may still be running the download/extract — stop it explicitly so
        # no orphan appliance-bin-* unit lingers (holding staging files / RAM).
        try:
            subprocess.run(["systemctl", "stop", unit], capture_output=True, text=True, timeout=10)
        except Exception:
            pass
        raise RuntimeError(f"Engine installation timed out after {timeout}s.")
    out = (proc.stdout or b"").decode("utf-8", errors="replace").strip()
    err_out = (proc.stderr or b"").decode("utf-8", errors="replace").strip()
    result = {}
    if out:
        try:
            parsed = json.loads(out)
            if isinstance(parsed, dict):
                result = parsed
        except ValueError:
            result = {}
    if proc.returncode == 0 and result.get("ok") is True:
        return result
    err_type = str(result.get("error_type") or "RuntimeError")
    err_msg = str(result.get("error") or out or err_out or f"isolated '{mode}' install failed (exit {proc.returncode})")
    if err_type == "ValueError":
        raise ValueError(err_msg)
    raise RuntimeError(err_msg)

def _stage_dir_for(engine: str) -> Path:
    """Directory for the extracted-ELF staging file: prefer the final target
    directory (/usr/local/bin) so installation can be a zero-copy os.replace
    (no second ~70 MiB tmpfs copy); fall back to /tmp when not writable."""
    target = SINGBOX_LOCAL_BIN if engine == "sing-box" else MIRAGE_BIN
    d = target.parent
    if d.is_dir() and os.access(str(d), os.W_OK):
        return d
    return Path("/tmp")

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
            # A-18: probe through the dropped-privilege runner — never execute a
            # (possibly user-uploaded) engine binary as root just to read $version.
            r = _run_dropped(cmd, timeout=5)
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
        checksum_url = _find_checksum_url(assets, asset_name)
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

def _find_checksum_url(assets: list, asset_name: str) -> str:
    """Pick the upstream SHA-256 sidecar / checksums.txt URL for a release asset.

    Matches the asset-specific `<name>.sha256` sidecar first (and stops there),
    otherwise falls back to `checksums.txt` / `sha256sums` / `sha256sums.txt`.
    """
    target_low = str(asset_name or "").lower()
    checksum_url = ""
    for a in assets or []:
        an = str(a.get("name") or "")
        alow = an.lower()
        if alow == f"{target_low}.sha256" or alow in ("checksums.txt", "sha256sums", "sha256sums.txt"):
            checksum_url = str(a.get("browser_download_url") or "")
            if alow == f"{target_low}.sha256":
                break
    return checksum_url

def _find_singbox_checksum_url(version: str, arch: str, mirror_prefix: str) -> str:
    """Resolve the upstream checksum sidecar URL for a specific sing-box version
    via the GitHub Release API (`releases/tags/v{ver}`), mirroring the asset/checksum
    selection logic of list_engine_releases. Returns "" when unavailable."""
    base = GITHUB_RELEASES_API["sing-box"].split("?")[0]
    url = gw_common._apply_mirror_prefix(f"{base}/tags/v{version}", mirror_prefix)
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
            rel = json.loads(blob.decode("utf-8", errors="replace"))
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Failed to query GitHub Release tag v{version}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Invalid JSON returned by GitHub Release tag v{version}: {exc}") from exc
    if not isinstance(rel, dict):
        return ""
    return _find_checksum_url(rel.get("assets") or [], f"sing-box-{version}-linux-{arch}.tar.gz")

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

def _run_dropped(cmd, timeout=10):
    """Probe a downloaded binary as a non-root service account when running as root.

    sing-box/mirage-rs run as `User=proxy` at service time, so their
    `version`/`--version` probe must not execute untrusted code as root either.
    Falls back to `nobody`/`nogroup` when the `proxy` user is absent; in non-root
    environments (unit tests, mocked gw_common._run) it degrades to the normal runner.
    """
    if os.geteuid() != 0:
        return gw_common._run(cmd, timeout=timeout)
    for user, group in (("proxy", "proxy"), ("nobody", "nogroup")):
        try:
            return subprocess.run(
                cmd, text=True, capture_output=True, timeout=timeout,
                user=user, group=group, extra_groups=[],
            )
        except (KeyError, PermissionError, OSError):
            continue
    return gw_common._run(cmd, timeout=timeout)

def _install_validated_binary_file(engine: str, tmp_p: Path, persist_usb: bool = True) -> dict:
    if engine not in ("sing-box", "mirage-rs"):
        raise ValueError(f"Unsupported proxy engine: {engine}")
    target = SINGBOX_LOCAL_BIN if engine == "sing-box" else MIRAGE_BIN
    target.parent.mkdir(parents=True, exist_ok=True)

    os.chmod(tmp_p, 0o755)
    ver_cmd = [str(tmp_p), "version"] if engine == "sing-box" else [str(tmp_p), "--version"]
    chk = _run_dropped(ver_cmd, timeout=10)
    if chk.returncode != 0:
        raise ValueError(f"Binary verification failed ({' '.join(ver_cmd)}): {(chk.stderr or chk.stdout).strip()}")
    ver_line = (chk.stdout.strip().splitlines() or ["ok"])[0].strip()
    elf_size = tmp_p.stat().st_size

    was_active = gw_common._run(["systemctl", "is-active", f"{engine}.service"], timeout=5).stdout.strip() == "active"
    if was_active:
        gw_common._run(["systemctl", "stop", f"{engine}.service"], timeout=20)

    if tmp_p.parent == target.parent:
        # Same directory/filesystem: atomic zero-copy replace — never stage a
        # second ~70 MiB copy (shmem double-charge) of the engine ELF.
        os.chmod(tmp_p, 0o755)
        os.replace(tmp_p, target)
    else:
        staging = target.with_suffix(".new")
        try:
            shutil.copy2(tmp_p, staging)
            os.chmod(staging, 0o755)
            os.replace(staging, target)
        except Exception:
            # Never leave a stale .new copy behind: it would permanently occupy
            # ~70 MiB of tmpfs shmem.
            staging.unlink(missing_ok=True)
            raise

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

def _verify_upstream_sha256(file_path: Path, asset_name: str, checksum_url: str, mirror_prefix: str = "", allow_unverified: bool = False) -> str:
    """Verify a downloaded archive against the upstream SHA-256 sidecar/checksums.txt.

    Fail-closed by default: a missing checksum URL, a failed checksum fetch, or a
    checksum file that does not contain the target asset all raise ValueError
    (unless `allow_unverified=True`, which only downgrades those "cannot verify"
    cases to a warning and returns ""). A genuine SHA-256 MISMATCH is always
    hard-rejected, even when `allow_unverified=True`.
    """
    if not checksum_url:
        if allow_unverified:
            log.warning("No upstream SHA-256 checksum URL for %s; installing unverified (allow_unverified).", asset_name)
            return ""
        raise ValueError(
            f"No upstream SHA-256 checksum available for {asset_name}. "
            "Refusing to install an unverified binary; enable 'Allow unverified download' to proceed."
        )
    url = gw_common._apply_mirror_prefix(checksum_url, mirror_prefix)
    req = urllib.request.Request(url, headers={"User-Agent": "Debian-KVM-Appliance-v4"})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            txt = resp.read(256 * 1024).decode("utf-8", errors="replace")
    except Exception as exc:
        if allow_unverified:
            log.warning("Failed to fetch upstream checksum for %s (%s); installing unverified (allow_unverified).", asset_name, exc)
            return ""
        raise ValueError(
            f"Failed to fetch upstream SHA-256 checksum for {asset_name}: {exc}. "
            "Refusing to install an unverified binary; enable 'Allow unverified download' to proceed."
        ) from exc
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
        if allow_unverified:
            log.warning("Upstream checksum file did not contain %s; installing unverified (allow_unverified).", asset_name)
            return ""
        raise ValueError(
            f"Upstream SHA-256 checksum file did not contain an entry for {asset_name}. "
            "Refusing to install an unverified binary; enable 'Allow unverified download' to proceed."
        )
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

def install_engine_from_github(engine: str = "sing-box", version: str = "latest", mirror_prefix: str = "", persist_usb: bool = True, allow_unverified: bool = False) -> dict:
    if engine not in ("sing-box", "mirage-rs"):
        raise ValueError(f"Unsupported engine: {engine}")
    if _should_isolate_cgroup():
        return _run_isolated_cli("github", {
            "engine": engine,
            "version": version,
            "mirror_prefix": mirror_prefix,
            "persist_usb": persist_usb,
            "allow_unverified": allow_unverified,
        })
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
        # Audit C-01: a pinned sing-box version does not go through
        # list_engine_releases, so resolve its checksum sidecar explicitly.
        try:
            checksum_url = _find_singbox_checksum_url(ver, arch, mirror_prefix)
        except Exception as exc:
            if not allow_unverified:
                raise RuntimeError(f"Failed to resolve upstream checksum for sing-box v{ver}: {exc}") from exc
            log.warning("Could not resolve upstream checksum for sing-box v%s (%s); installing unverified (allow_unverified).", ver, exc)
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
    # Stage the extracted ELF next to the final target so _install_validated_binary_file
    # can zero-copy os.replace it into place; /tmp fallback when the target dir is unwritable.
    elf_fd, elf_tmp = tempfile.mkstemp(prefix=f".{engine}-elf-", dir=str(_stage_dir_for(engine)))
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

        verified_sha = _verify_upstream_sha256(
            dl_p, fname, checksum_url, mirror_prefix=mirror_prefix, allow_unverified=allow_unverified
        )
        _extract_engine_binary_to_file(engine, fname, dl_p, elf_p)
        # Free downloaded archive immediately before staging/copying to /usr/local/bin and USB
        dl_p.unlink(missing_ok=True)
        res = _install_validated_binary_file(engine, elf_p, persist_usb=persist_usb)
        if verified_sha:
            res["sha256_verified"] = verified_sha
        else:
            res["sha256_unverified"] = True
        return res
    finally:
        dl_p.unlink(missing_ok=True)
        elf_p.unlink(missing_ok=True)

def install_singbox_from_github(version: str = "latest", mirror_prefix: str = "", persist_usb: bool = True) -> dict:
    return install_engine_from_github("sing-box", version=version, mirror_prefix=mirror_prefix, persist_usb=persist_usb)

def install_engine_binary_file(engine: str, filename: str, src_path: Path, persist_usb: bool = True) -> dict:
    """Stream-extract and install an uploaded engine binary/archive directly from disk (no 120 MiB RAM buffer)."""
    if engine not in ("sing-box", "mirage-rs"):
        raise ValueError(f"Unsupported proxy engine: {engine}")
    if _should_isolate_cgroup():
        # Pipe the uploaded file through stdin into a transient unit: its /tmp is the
        # host /tmp (crossing appliance-web's PrivateTmp mount namespace) and the final
        # /usr/local/bin/{engine} tmpfs pages are never charged to appliance-web.service.
        with open(src_path, "rb") as stdin_file:
            return _run_isolated_cli("stream-file", {
                "engine": engine,
                "filename": filename,
                "persist_usb": persist_usb,
            }, stdin_file=stdin_file)
    elf_fd, elf_tmp = tempfile.mkstemp(prefix=f".{engine}-elf-", dir=str(_stage_dir_for(engine)))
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

def _isolated_op_github(payload: dict) -> dict:
    return install_engine_from_github(
        engine=str(payload.get("engine") or "sing-box"),
        version=str(payload.get("version") or "latest"),
        mirror_prefix=str(payload.get("mirror_prefix") or ""),
        persist_usb=bool(payload.get("persist_usb", True)),
        allow_unverified=bool(payload.get("allow_unverified", False)),
    )

def _isolated_op_stream_file(payload: dict) -> dict:
    engine = str(payload.get("engine") or "sing-box")
    if engine not in ("sing-box", "mirage-rs"):
        raise ValueError(f"Unsupported proxy engine: {engine}")
    filename = str(payload.get("filename") or engine)
    persist_usb = bool(payload.get("persist_usb", True))
    # The parent (appliance-web.service, PrivateTmp=yes) pipes the uploaded file
    # through stdin; stage it on the host /tmp visible to this transient unit,
    # then reuse the regular extract + validated-install pipeline.
    elf_fd, elf_tmp = tempfile.mkstemp(prefix=f".{engine}-elf-", dir="/tmp")
    os.close(elf_fd)
    elf_p = Path(elf_tmp)
    try:
        total = 0
        with elf_p.open("wb") as out_f:
            while True:
                chunk = sys.stdin.buffer.read(256 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_BINARY_UPLOAD_BYTES:
                    raise ValueError(f"Streamed binary exceeds {MAX_BINARY_UPLOAD_BYTES // (1024 * 1024)} MiB cap.")
                out_f.write(chunk)
        return install_engine_binary_file(engine, filename, elf_p, persist_usb=persist_usb)
    finally:
        elf_p.unlink(missing_ok=True)

def main_isolated(argv: list) -> int:
    """Entrypoint for the `--isolated-op` child spawned by _run_isolated_cli.

    Prints exactly one JSON object to stdout; exits 0 on success, 1 with an
    {"ok": false, "error_type": ..., "error": ...} payload on failure.
    """
    if len(argv) < 4 or argv[0] != "--isolated-op" or argv[2] != "--payload-json":
        got = argv[1] if len(argv) > 1 else "?"
        print(json.dumps({"ok": False, "error_type": "ValueError",
                          "error": f"usage: --isolated-op <github|stream-file> --payload-json <json> (got {got!r})"}))
        return 1
    mode = argv[1]
    try:
        payload = json.loads(argv[3])
        if not isinstance(payload, dict):
            raise ValueError("payload must be a JSON object")
    except ValueError as exc:
        print(json.dumps({"ok": False, "error_type": type(exc).__name__, "error": str(exc)}))
        return 1
    try:
        if mode == "github":
            res = _isolated_op_github(payload)
        elif mode == "stream-file":
            res = _isolated_op_stream_file(payload)
        else:
            raise ValueError(f"Unsupported isolated op: {mode!r}")
    except Exception as exc:
        print(json.dumps({"ok": False, "error_type": type(exc).__name__, "error": str(exc)}, ensure_ascii=False))
        return 1
    print(json.dumps(res, ensure_ascii=False))
    return 0

if __name__ == "__main__":
    raise SystemExit(main_isolated(sys.argv[1:]))
