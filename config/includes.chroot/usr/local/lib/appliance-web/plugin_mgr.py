"""
v5 unified plugin development framework (P1): language-agnostic .apkg plugin host.

Core control-plane stays a pure Python 3 stdlib application; plugins are opaque
single-binary packages (Rust/Go/any language) or declarative config-only entries
that the appliance hosts under a strict security contract:

  - `.apkg` = gzip tar with `plugin.json` + `manifest.sha256` (+ detached
    `manifest.sha256.sig` Ed25519 over manifest.sha256, verified through
    `ota_mgr.verify_manifest_signature` FAIL-CLOSED: forged/corrupt signatures
    are rejected even with `allow_unsigned=True`).
  - Extraction is bounded (members / uncompressed bytes / no absolute paths /
    no `..` / no symlinks / no device files, SUID/SGID/Sticky stripped).
  - Systemd units are NEVER taken from the package; `render_plugin_systemd_unit()`
    emits a whitelisted hardening template (NoNewPrivileges, PrivateTmp,
    ProtectSystem=strict, MemoryMax, LogNamespace, DynamicUser, capability
    whitelist) and refuses injection via strict argument validation.
  - Tier 1 persistence: `etc/appliance/plugins.json` + `etc/appliance/plugins/`
    (config). Tier 3 persistence: `/v2/plugins/<id>.apkg` (+ .sha256), hydrated
    into `/run/appliance-plugins/<id>/` at boot inside the existing read-only
    USB mount window (zero extra mounts, zero resident USB attachment).
  - Heavy installs inside appliance-web.service are re-spawned through
    `systemd-run` transient cgroups (same pattern as gw_binaries) so large
    tmpfs pages are not charged to the panel's MemoryMax=192M.
  - `socket-service` plugins receive proxied HTTP requests over a Unix domain
    socket (`/run/appliance-plugins/<id>/api.sock`), which lets any language
    run as an independent process without owning a TCP port.
"""

import hashlib
import http.client
import io
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path

import appinfo
import applog
import gw_common
import ota_mgr
import persistence_mgr

log = applog.get_logger(__name__)

# --- module-level paths (all mock/patch-friendly for unit tests) -------------
PLUGINS_CONF = Path("/etc/appliance/plugins.json")
PLUGINS_CONF_DIR = Path("/etc/appliance/plugins")
PLUGINS_RUN_DIR = Path("/run/appliance-plugins")
PLUGINS_UNIT_DIR = Path("/run/systemd/system")

PLUGIN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$")
PLUGIN_API_VERSION = 1

MAX_APKG_BYTES = 64 * 1024 * 1024                # 64 MiB compressed package cap
MAX_APKG_UNCOMPRESSED = 192 * 1024 * 1024        # 192 MiB extracted-bytes cap
MAX_APKG_MEMBERS = 512
MAX_PROXY_REQ_BYTES = 8 * 1024 * 1024            # 8 MiB request body cap
MAX_PROXY_RESP_BYTES = 4 * 1024 * 1024           # 4 MiB plugin response cap
MAX_PLUGIN_CONFIG_BYTES = 256 * 1024             # 256 KiB per-plugin config cap

ALLOWED_CAPS = frozenset({"CAP_NET_BIND_SERVICE", "CAP_NET_ADMIN", "CAP_NET_RAW"})
ALLOWED_RUN_USERS = frozenset({"dynamic", "proxy", "nobody"})

RUN_MODES = ("config-only", "service", "socket-service")
UI_FIELD_TYPES = frozenset({"string", "text", "textarea", "number", "boolean", "password", "select"})
FW_SCOPES = ("lan", "any")

# Strict ExecStart token whitelist: printable-safe, no whitespace/quotes/semicolons
# so a malicious manifest can never inject extra systemd directives or shell metachars.
_UNIT_ARG_RE = re.compile(r"^[A-Za-z0-9._/=@:%+,-]{1,256}$")
_VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+\-~]{0,31}$")
_UI_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,31}$")
_CATEGORY_RE = re.compile(r"^[a-z0-9-]{1,32}$")

_HOP_BY_HOP_HEADERS = frozenset({
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade",
})

_SELF_CGROUP_PATH = Path("/proc/self/cgroup")
_ISOLATED_ENV = "APPLIANCE_PLUGIN_ISOLATED"


class PluginVersionIncompatible(ValueError):
    """Raised when a package requires a newer appliance than the running one.

    Distinct from generic ValueError so boot-time hydration can record the
    plugin as `paused_incompatible` without blocking startup.
    """


def _now_iso() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _mem_available_bytes() -> int:
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemAvailable:"):
                return int(line.split()[1]) * 1024
    except Exception:
        pass
    return 0


# ==================== state (plugins.json) ====================

def default_plugins_state() -> dict:
    return {
        "schema_version": PLUGIN_API_VERSION,
        "catalog_url": "",
        "mirror_prefix": "",
        "plugins": {},
    }


def _sanitize_state(raw) -> dict:
    state = default_plugins_state()
    if not isinstance(raw, dict):
        return state
    cu = raw.get("catalog_url")
    mp = raw.get("mirror_prefix")
    state["catalog_url"] = str(cu).strip()[:512] if isinstance(cu, str) else ""
    state["mirror_prefix"] = str(mp).strip()[:512] if isinstance(mp, str) else ""
    plugins = raw.get("plugins")
    if isinstance(plugins, dict):
        for pid, entry in plugins.items():
            pid = str(pid or "")
            if not PLUGIN_ID_RE.match(pid) or not isinstance(entry, dict):
                continue
            state["plugins"][pid] = entry
    return state


def load_plugins_state() -> dict:
    try:
        raw = json.loads(PLUGINS_CONF.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default_plugins_state()
    return _sanitize_state(raw)


def save_plugins_state(state: dict) -> dict:
    clean = _sanitize_state(state)
    with persistence_mgr.config_lock():
        PLUGINS_CONF.parent.mkdir(parents=True, exist_ok=True)
        tmp = PLUGINS_CONF.parent / f".{PLUGINS_CONF.name}.tmp"
        with tmp.open("w", encoding="utf-8") as f:
            f.write(json.dumps(clean, indent=2, ensure_ascii=False, sort_keys=True) + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, PLUGINS_CONF)
    return clean


# ==================== plugin.json validation ====================

def _clean_inline_str(val, field: str, maxlen: int = 256) -> str:
    s = str(val or "").strip()
    if any(ch in s for ch in "\r\n\x00"):
        raise ValueError(f"plugin.json '{field}' must not contain newlines or NUL bytes")
    if not s:
        raise ValueError(f"plugin.json '{field}' must be a non-empty string")
    if len(s) > maxlen:
        raise ValueError(f"plugin.json '{field}' exceeds {maxlen} characters")
    return s


def _validate_text_field(val, field: str, maxlen: int = 256):
    """Accept a plain string or an {en, zh} localized object; return as-is (validated)."""
    if isinstance(val, str):
        return _clean_inline_str(val, field, maxlen=maxlen)
    if isinstance(val, dict):
        out = {}
        for lang in ("en", "zh"):
            if val.get(lang) is None:
                continue
            out[lang] = _clean_inline_str(val[lang], f"{field}.{lang}", maxlen=maxlen)
        if not out:
            raise ValueError(f"plugin.json '{field}' object requires at least one of en/zh")
        return out
    raise ValueError(f"plugin.json '{field}' must be a string or an en/zh object")


def _safe_rel_posix(val, field: str) -> str:
    s = str(val or "").strip()
    if not s or s.startswith("/") or "\\" in s or "\x00" in s:
        raise ValueError(f"plugin.json '{field}' must be a relative path")
    parts = s.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise ValueError(f"plugin.json '{field}' must not contain '..' or empty path segments")
    return s


def _validate_firewall_ports(val) -> list:
    if val is None:
        return []
    if not isinstance(val, list) or len(val) > 32:
        raise ValueError("plugin.json 'firewall_ports' must be a list of at most 32 entries")
    out = []
    for item in val:
        if not isinstance(item, dict):
            raise ValueError("plugin.json 'firewall_ports' entries must be objects")
        proto = str(item.get("proto", "")).strip().lower()
        if proto not in ("tcp", "udp"):
            raise ValueError(f"plugin.json 'firewall_ports': proto must be tcp/udp (got {item.get('proto')!r})")
        port = item.get("port")
        if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
            raise ValueError(f"plugin.json 'firewall_ports': port must be an integer 1..65535 (got {port!r})")
        scope = str(item.get("scope", "lan") or "lan").strip().lower() or "lan"
        if scope not in FW_SCOPES:
            raise ValueError(f"plugin.json 'firewall_ports': scope must be lan/any (got {item.get('scope')!r})")
        comment = ""
        if item.get("comment") is not None:
            comment = re.sub(r'["\\\n\r]', "", str(item["comment"]).strip())[:48]
        out.append({"proto": proto, "port": port, "scope": scope, "comment": comment})
    return out


def _validate_ui_schema(val):
    if val is None:
        return None
    if not isinstance(val, list) or len(val) > 64:
        raise ValueError("plugin.json 'ui_schema' must be a list of at most 64 field objects")
    out = []
    seen = set()
    for field in val:
        if not isinstance(field, dict):
            raise ValueError("plugin.json 'ui_schema' entries must be objects")
        key = str(field.get("key", "")).strip()
        if not _UI_KEY_RE.match(key):
            raise ValueError(f"plugin.json 'ui_schema': invalid field key {field.get('key')!r}")
        if key in seen:
            raise ValueError(f"plugin.json 'ui_schema': duplicate field key '{key}'")
        seen.add(key)
        ftype = str(field.get("type", "string") or "string").strip().lower() or "string"
        if ftype not in UI_FIELD_TYPES:
            raise ValueError(f"plugin.json 'ui_schema': unsupported field type '{ftype}' for key '{key}'")
        norm = {"key": key, "type": ftype}
        if field.get("label") is not None:
            norm["label"] = _clean_inline_str(field["label"], f"ui_schema.{key}.label", maxlen=128)
        if field.get("placeholder") is not None:
            norm["placeholder"] = _clean_inline_str(field["placeholder"], f"ui_schema.{key}.placeholder", maxlen=128)
        if field.get("default") is not None and isinstance(field.get("default"), (str, int, float, bool)):
            norm["default"] = field["default"]
        if field.get("options") is not None:
            opts = field["options"]
            if not isinstance(opts, list) or len(opts) > 64 or any(not isinstance(o, (str, int, float)) for o in opts):
                raise ValueError(f"plugin.json 'ui_schema.{key}.options' must be a list of at most 64 scalars")
            norm["options"] = opts
        out.append(norm)
    return out


def _validate_healthcheck(val):
    if val is None:
        return None
    if not isinstance(val, dict):
        raise ValueError("plugin.json 'healthcheck' must be an object")
    htype = str(val.get("type", "")).strip().lower()
    if htype not in ("tcp", "http", "unix"):
        raise ValueError(f"plugin.json 'healthcheck.type' must be tcp/http/unix (got {val.get('type')!r})")
    out = {"type": htype}
    if val.get("target") is not None:
        out["target"] = _clean_inline_str(val["target"], "healthcheck.target", maxlen=256)
    if val.get("path") is not None:
        p = _clean_inline_str(val["path"], "healthcheck.path", maxlen=256)
        if not p.startswith("/"):
            raise ValueError("plugin.json 'healthcheck.path' must be an absolute path")
        out["path"] = p
    if htype == "unix" and "target" not in out:
        raise ValueError("plugin.json 'healthcheck' type unix requires 'target' (socket path)")
    return out


def validate_plugin_manifest(meta: dict) -> dict:
    """Strict v1 schema validation; returns a normalized copy with defaults filled in."""
    if not isinstance(meta, dict):
        raise ValueError("plugin.json must be a JSON object")

    pid = str(meta.get("id", "")).strip()
    if not PLUGIN_ID_RE.match(pid):
        raise ValueError(f"plugin.json 'id' must match {PLUGIN_ID_RE.pattern} (got {meta.get('id')!r})")

    api_version = meta.get("api_version")
    if isinstance(api_version, bool) or not isinstance(api_version, int) or api_version != PLUGIN_API_VERSION:
        raise ValueError(f"plugin.json 'api_version' must be exactly {PLUGIN_API_VERSION}")

    version = _clean_inline_str(meta.get("version"), "version", maxlen=32)
    if not _VERSION_RE.match(version):
        raise ValueError(f"plugin.json 'version' has an invalid format: {version!r}")

    name = _validate_text_field(meta.get("name"), "name", maxlen=128)

    run_mode = str(meta.get("run_mode", "config-only") or "config-only").strip().lower()
    if run_mode not in RUN_MODES:
        raise ValueError(f"plugin.json 'run_mode' must be one of {RUN_MODES} (got {meta.get('run_mode')!r})")

    memory_max_mb = meta.get("memory_max_mb", 64)
    if isinstance(memory_max_mb, bool) or not isinstance(memory_max_mb, int) or not (16 <= memory_max_mb <= 512):
        raise ValueError("plugin.json 'memory_max_mb' must be an integer 16..512")

    run_user = str(meta.get("run_user", "dynamic") or "dynamic").strip().lower() or "dynamic"
    if run_user not in ALLOWED_RUN_USERS:
        raise ValueError(f"plugin.json 'run_user' must be one of {sorted(ALLOWED_RUN_USERS)} (got {meta.get('run_user')!r})")

    caps_raw = meta.get("capabilities") or []
    if not isinstance(caps_raw, list) or len(caps_raw) > 8:
        raise ValueError("plugin.json 'capabilities' must be a list of at most 8 entries")
    caps = []
    for c in caps_raw:
        c = str(c or "").strip().upper()
        if c not in ALLOWED_CAPS:
            raise ValueError(f"plugin.json 'capabilities': '{c}' is not in the whitelist {sorted(ALLOWED_CAPS)}")
        if c not in caps:
            caps.append(c)

    entrypoint = None
    if meta.get("entrypoint") is not None:
        entrypoint = _safe_rel_posix(meta["entrypoint"], "entrypoint")
        if not entrypoint.startswith("bin/"):
            raise ValueError("plugin.json 'entrypoint' must live under bin/")
    if run_mode != "config-only" and not entrypoint:
        raise ValueError(f"plugin.json 'entrypoint' is required for run_mode '{run_mode}'")

    args_raw = meta.get("args") or []
    if not isinstance(args_raw, list) or len(args_raw) > 64:
        raise ValueError("plugin.json 'args' must be a list of at most 64 strings")
    args = []
    for a in args_raw:
        if not isinstance(a, str):
            raise ValueError("plugin.json 'args' entries must be strings")
        if not _UNIT_ARG_RE.match(a):
            raise ValueError(f"plugin.json 'args': {a!r} contains characters outside [A-Za-z0-9._/=@:%+,-]")
        args.append(a)

    arch = str(meta.get("arch", "amd64") or "amd64").strip().lower() or "amd64"
    if not re.match(r"^[a-z0-9_-]{1,16}$", arch):
        raise ValueError(f"plugin.json 'arch' has an invalid format: {arch!r}")

    min_ver = ""
    if meta.get("min_appliance_version") is not None and str(meta.get("min_appliance_version")).strip():
        min_ver = _clean_inline_str(meta["min_appliance_version"], "min_appliance_version", maxlen=32)
        if not _VERSION_RE.match(min_ver):
            raise ValueError(f"plugin.json 'min_appliance_version' has an invalid format: {min_ver!r}")

    category = ""
    if meta.get("category") is not None:
        category = str(meta["category"]).strip().lower()
        if category and not _CATEGORY_RE.match(category):
            raise ValueError(f"plugin.json 'category' has an invalid format: {category!r}")

    ui_script = None
    if meta.get("ui_script") is not None:
        ui_script = _safe_rel_posix(meta["ui_script"], "ui_script")
        if not ui_script.lower().endswith(".js"):
            raise ValueError("plugin.json 'ui_script' must reference a .js file under ui/")

    i18n = meta.get("i18n")
    if i18n is not None:
        if not isinstance(i18n, dict):
            raise ValueError("plugin.json 'i18n' must be an object")
        for lang, val in list(i18n.items())[:8]:
            i18n[lang] = _clean_inline_str(val, f"i18n.{lang}", maxlen=512)

    normalized = {
        "id": pid,
        "name": name,
        "version": version,
        "api_version": PLUGIN_API_VERSION,
        "run_mode": run_mode,
        "memory_max_mb": memory_max_mb,
        "run_user": run_user,
        "capabilities": caps,
        "entrypoint": entrypoint,
        "args": args,
        "arch": arch,
        "min_appliance_version": min_ver,
        "category": category,
        "firewall_ports": _validate_firewall_ports(meta.get("firewall_ports")),
        "ui_schema": _validate_ui_schema(meta.get("ui_schema")),
        "ui_script": ui_script,
        "i18n": i18n if isinstance(i18n, dict) else None,
        "healthcheck": _validate_healthcheck(meta.get("healthcheck")),
    }
    if meta.get("description") is not None and meta.get("description") != "":
        normalized["description"] = _validate_text_field(meta["description"], "description", maxlen=512)
    return normalized


def _check_version_compatibility(meta: dict) -> None:
    min_ver = str(meta.get("min_appliance_version") or "").strip()
    if not min_ver:
        return
    current = appinfo.get_raw_version()
    cmp = ota_mgr.compare_versions(current, min_ver)
    if cmp is not None and cmp < 0:
        raise PluginVersionIncompatible(
            f"plugin '{meta.get('id')}' requires appliance >= {min_ver}, but this host runs {current}"
        )


# ==================== .apkg safe extraction + Ed25519 fail-closed verification ====

def _parse_apkg_manifest(text: str) -> dict:
    """Parse `manifest.sha256` (`<sha256>  <relative/path>` lines), preserving nested paths."""
    out = {}
    for line in (text or "").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split()
        if len(parts) < 2 or not re.match(r"^[0-9a-fA-F]{64}$", parts[0]):
            raise ValueError(f"Malformed manifest.sha256 line: {line!r}")
        rel = parts[-1].lstrip("*")
        if rel.startswith("./"):
            rel = rel[2:]
        if rel.startswith("/") or ".." in Path(rel).parts:
            raise ValueError(f"Unsafe path in manifest.sha256: {rel!r}")
        out[rel] = parts[0].lower()
    return out


def extract_and_verify_apkg(apkg_bytes: bytes, dest_dir: Path, allow_unsigned: bool = False) -> dict:
    """Safely extract a `.apkg` and verify it FAIL-CLOSED (hashes + Ed25519 + version).

    Returns {"ok": True, "meta": <normalized plugin.json>, "file_count": int,
    "signature": <ota_mgr.verify_manifest_signature result>, "sha256": <package sha>}.
    Raises ValueError / PluginVersionIncompatible on any policy violation.
    """
    if not isinstance(apkg_bytes, (bytes, bytearray, memoryview)):
        raise ValueError(".apkg payload must be bytes")
    raw = bytes(apkg_bytes)
    if not raw:
        raise ValueError("Empty .apkg payload")
    if len(raw) > MAX_APKG_BYTES:
        raise ValueError(f".apkg exceeds the {MAX_APKG_BYTES // (1024 * 1024)} MiB limit")

    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)

    total_members = 0
    total_uncompressed = 0
    names = set()
    file_count = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
            for member in tf:
                total_members += 1
                if total_members > MAX_APKG_MEMBERS:
                    raise ValueError(f".apkg exceeds the maximum member limit ({MAX_APKG_MEMBERS})")
                name = member.name
                clean = name[2:] if name.startswith("./") else name
                if not clean or clean.startswith("/") or ".." in Path(clean).parts:
                    raise ValueError(f"Unsafe path in .apkg member: {member.name!r}")
                if member.issym() or member.islnk() or member.ischr() or member.isblk() or member.isfifo():
                    raise ValueError(f"Disallowed link/special member in .apkg: {member.name!r}")
                if member.isdir():
                    (dest_dir / clean).mkdir(parents=True, exist_ok=True)
                    continue
                if not member.isfile():
                    continue
                if clean in names:
                    raise ValueError(f"Duplicate member in .apkg: {clean!r}")
                names.add(clean)
                if member.size < 0:
                    raise ValueError(f"Invalid negative member size in .apkg: {member.name!r}")
                total_uncompressed += member.size
                if total_uncompressed > MAX_APKG_UNCOMPRESSED:
                    raise ValueError(
                        f".apkg uncompressed size exceeds the {MAX_APKG_UNCOMPRESSED // (1024 * 1024)} MiB limit"
                    )
                src_f = tf.extractfile(member)
                if src_f is None:
                    raise ValueError(f"Cannot read .apkg member: {member.name!r}")
                data = src_f.read()
                # bin/* keeps the executable bit; everything else is plain data.
                # Setuid/setgid/sticky are stripped by construction (explicit mode).
                mode = 0o755 if clean.startswith("bin/") else 0o644
                target = dest_dir / clean
                target.parent.mkdir(parents=True, exist_ok=True)
                tmp = target.parent / f".{target.name}.tmp"
                tmp.write_bytes(data)
                os.chmod(tmp, mode)
                os.replace(tmp, target)
                file_count += 1
    except tarfile.TarError as exc:
        raise ValueError(f"Invalid .apkg gzip tar archive: {exc}") from exc

    if "plugin.json" not in names:
        raise ValueError(".apkg is missing plugin.json")
    if "manifest.sha256" not in names:
        raise ValueError(".apkg is missing manifest.sha256")

    try:
        listed = _parse_apkg_manifest((dest_dir / "manifest.sha256").read_text(encoding="utf-8", errors="ignore"))
    except OSError as exc:
        raise ValueError(f"Cannot read manifest.sha256: {exc}") from exc
    if not listed:
        raise ValueError("manifest.sha256 lists no verifiable files")
    if "plugin.json" not in listed:
        raise ValueError("manifest.sha256 must list plugin.json itself")
    for rel, want in listed.items():
        fp = dest_dir / rel
        if not fp.is_file():
            raise ValueError(f"manifest.sha256 entry '{rel}' is missing from the package")
        got = hashlib.sha256(fp.read_bytes()).hexdigest()
        if got != want:
            raise ValueError(f"SHA-256 mismatch for '{rel}' in .apkg")

    # Ed25519 detached signature over manifest.sha256 — FAIL-CLOSED: a forged or
    # corrupted signature is rejected even when allow_unsigned=True.
    sig_info = ota_mgr.verify_manifest_signature(
        dest_dir / "manifest.sha256",
        dest_dir / "manifest.sha256.sig",
        allow_unsigned=allow_unsigned,
    )

    try:
        meta_raw = json.loads((dest_dir / "plugin.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"plugin.json is not valid JSON: {exc}") from exc
    meta = validate_plugin_manifest(meta_raw)
    _check_version_compatibility(meta)

    return {
        "ok": True,
        "meta": meta,
        "file_count": file_count,
        "signature": sig_info,
        "sha256": hashlib.sha256(raw).hexdigest(),
    }


# ==================== whitelisted systemd unit rendering ====================

def _safe_unit_arg(val, field: str) -> str:
    s = str(val or "")
    if not _UNIT_ARG_RE.match(s):
        raise ValueError(f"Invalid plugin {field}: {val!r} (only [A-Za-z0-9._/=@:%+,-] are allowed)")
    return s


def _unit_description_text(meta: dict) -> str:
    name = meta.get("name", "")
    if isinstance(name, dict):
        name = name.get("en") or name.get("zh") or ""
    return re.sub(r'[\r\n\x00"\\]', "", str(name))[:64].strip()


def render_plugin_systemd_unit(meta: dict, run_dir: Path) -> str:
    """Render the whitelisted hardening unit for a plugin (package .service files are NEVER used)."""
    meta = validate_plugin_manifest(meta)
    pid = meta["id"]
    run_dir = Path(run_dir)

    exec_path = _safe_unit_arg(str(run_dir / pid / meta["entrypoint"]), "ExecStart path")
    exec_parts = [exec_path] + [_safe_unit_arg(a, "args entry") for a in meta["args"]]

    conf_path = _safe_unit_arg(str(PLUGINS_CONF_DIR / pid), "ReadWritePaths config dir")
    run_plugin_path = _safe_unit_arg(str(run_dir / pid), "ReadWritePaths run dir")

    lines = [
        "[Unit]",
        f"Description=Appliance plugin: {pid}" + (f" ({_unit_description_text(meta)})" if _unit_description_text(meta) else ""),
        "After=network.target",
        "",
        "[Service]",
        "Type=simple",
        "ExecStart=" + " ".join(exec_parts),
        "Restart=on-failure",
        "RestartSec=3",
        "TimeoutStopSec=30",
        "NoNewPrivileges=yes",
        "PrivateTmp=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        f"ReadWritePaths={conf_path} {run_plugin_path}",
        f"MemoryMax={meta['memory_max_mb']}M",
        f"LogNamespace=app-plugin-{pid}",
    ]
    if meta["run_user"] == "dynamic":
        lines.append("DynamicUser=yes")
    else:
        lines.append(f"User={meta['run_user']}")
    if meta["capabilities"]:
        lines.append("CapabilityBoundingSet=" + " ".join(meta["capabilities"]))
        lines.append("AmbientCapabilities=" + " ".join(meta["capabilities"]))
    lines.append("")
    return "\n".join(lines)


def _unit_path(pid: str) -> Path:
    return PLUGINS_UNIT_DIR / f"appliance-plugin-{pid}.service"


def _write_unit_file(pid: str, text: str) -> Path:
    unit_path = _unit_path(pid)
    unit_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = unit_path.parent / f".{unit_path.name}.tmp"
    with tmp.open("w", encoding="utf-8") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o644)
    os.replace(tmp, unit_path)
    return unit_path


def _remove_unit_file(pid: str) -> bool:
    unit_path = _unit_path(pid)
    if unit_path.is_file():
        unit_path.unlink()
        return True
    return False


# ==================== systemctl helpers (test-friendly) ====================

def _systemctl(args, timeout: int = 20):
    """Run systemctl; returns CompletedProcess or None when systemctl is unavailable."""
    if shutil.which("systemctl") is None:
        return None
    try:
        return subprocess.run(["systemctl", *args], text=True, capture_output=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None


def _unit_is_active(pid: str) -> bool:
    r = _systemctl(["is-active", "--quiet", _unit_path(pid).name], timeout=5)
    return bool(r is not None and r.returncode == 0)


def _unit_memory_current(pid: str) -> int:
    r = _systemctl(["show", _unit_path(pid).name, "-p", "MemoryCurrent", "--value"], timeout=5)
    if r is None or r.returncode != 0:
        return 0
    try:
        return max(0, int((r.stdout or "").strip()))
    except ValueError:
        return 0


def _sync_firewall() -> dict:
    """Best-effort re-render + apply of appliance_fw so plugin-linked port rules stay
    in sync. Lazy-imports fw_nft (fw_rules imports plugin_mgr at module load) and
    NEVER raises: a plugin/firewall hiccup must not break plugin lifecycle ops."""
    try:
        import fw_nft
        import fw_rules
        cfg = fw_rules.load_fw_config()
        res = fw_nft.apply_firewall_config(cfg, safe_mode=False, preserve_rollback=True)
        return {"ok": bool(res.get("ok"))}
    except Exception as exc:  # noqa: BLE001 - firewall sync is strictly best-effort
        log.warning("Plugin firewall sync skipped: %s", exc)
        return {"ok": False, "error": str(exc)}


# ==================== transient cgroup isolation (gw_binaries pattern) ==========

def _should_isolate_plugin_install() -> bool:
    """True only inside appliance-web.service (MemoryMax=192M) when systemd-run can
    spawn a transient cgroup, so 64 MiB packages + 192 MiB extraction never charge
    the panel. False for the isolated child, CLI and unit-test contexts."""
    if os.environ.get(_ISOLATED_ENV) == "1":
        return False
    if not PLUGINS_UNIT_DIR.is_dir():
        return False
    if shutil.which("systemd-run") is None:
        return False
    try:
        cg = _SELF_CGROUP_PATH.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return "appliance-web.service" in cg


def _run_isolated_plugin_install(payload: dict, stdin_bytes: bytes = None, stdin_file=None, timeout: int = 300) -> dict:
    """Re-run this module in a transient systemd unit; the child prints exactly one
    JSON object to stdout. Mirrors gw_binaries._run_isolated_cli (A-17 timeout cleanup)."""
    here = Path(__file__).resolve()
    unit = f"appliance-plugin-install-{int(time.time() * 1000)}"
    cmd = [
        "systemd-run", "--quiet", "--wait", "--collect", "--pipe",
        f"--unit={unit}",
        f"--setenv={_ISOLATED_ENV}=1",
        f"--setenv=PYTHONPATH={here.parent}",
        "/usr/bin/python3", "-B", str(here),
        "--isolated-op", "install",
        "--payload-json", json.dumps(payload, ensure_ascii=False),
    ]
    run_kwargs = {
        "capture_output": True,
        "timeout": timeout,
    }
    if stdin_bytes is not None:
        run_kwargs["input"] = bytes(stdin_bytes)
    elif stdin_file is not None:
        run_kwargs["stdin"] = stdin_file
    else:
        run_kwargs["stdin"] = subprocess.DEVNULL
    try:
        proc = subprocess.run(cmd, **run_kwargs)
    except subprocess.TimeoutExpired:
        try:
            subprocess.run(["systemctl", "stop", unit], capture_output=True, text=True, timeout=10)
        except Exception:
            pass
        raise RuntimeError(f"Plugin installation timed out after {timeout}s.")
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
    err_msg = str(result.get("error") or out or err_out or f"isolated plugin install failed (exit {proc.returncode})")
    if err_type == "ValueError":
        raise ValueError(err_msg)
    if err_type == "PluginVersionIncompatible":
        raise PluginVersionIncompatible(err_msg)
    raise RuntimeError(err_msg)


def _isolated_op_install(payload: dict) -> dict:
    raw = b""
    while True:
        chunk = sys.stdin.buffer.read(256 * 1024)
        if not chunk:
            break
        raw += chunk
        if len(raw) > MAX_APKG_BYTES:
            raise ValueError(f"Streamed .apkg exceeds the {MAX_APKG_BYTES // (1024 * 1024)} MiB cap.")
    return install_plugin_bytes(
        raw,
        allow_unsigned=bool(payload.get("allow_unsigned", False)),
        persist_usb=bool(payload.get("persist_usb", True)),
        enable=bool(payload.get("enable", False)),
    )


def main_isolated(argv: list) -> int:
    """Entrypoint for the `--isolated-op` child spawned by _run_isolated_plugin_install.

    Prints exactly one JSON object to stdout; exits 0 on success, 1 with an
    {"ok": false, "error_type": ..., "error": ...} payload on failure.
    """
    if len(argv) < 4 or argv[0] != "--isolated-op" or argv[2] != "--payload-json":
        got = argv[1] if len(argv) > 1 else "?"
        print(json.dumps({"ok": False, "error_type": "ValueError",
                          "error": f"usage: --isolated-op install --payload-json <json> (got {got!r})"}))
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
        if mode != "install":
            raise ValueError(f"Unsupported isolated op: {mode!r}")
        res = _isolated_op_install(payload)
    except Exception as exc:
        print(json.dumps({"ok": False, "error_type": type(exc).__name__, "error": str(exc)}, ensure_ascii=False))
        return 1
    print(json.dumps(res, ensure_ascii=False))
    return 0


# ==================== install / uninstall / lifecycle ====================

def _require_plugin_id(plugin_id) -> str:
    pid = str(plugin_id or "").strip()
    if not PLUGIN_ID_RE.match(pid):
        raise ValueError(f"Invalid plugin id: {plugin_id!r}")
    return pid


def _persist_apkg_to_usb(pid: str, raw: bytes) -> dict:
    """Atomically store <id>.apkg (+ .sha256) under LABEL=persistence /v2/plugins/.

    Returns {"ok": True, "device": ...} or {"ok": False, "error": ...} — a missing
    USB stick (no-Ubuntu test environments included) degrades to a warning note,
    never an installation failure.
    """
    try:
        with persistence_mgr.appliance_lock():
            with persistence_mgr.mount_persistence("rw") as (mnt, dev):
                pdir = mnt / "v2" / "plugins"
                pdir.mkdir(parents=True, exist_ok=True)
                st = os.statvfs(str(mnt))
                free_bytes = st.f_bavail * st.f_frsize
                if free_bytes < len(raw) + (8 * 1024 * 1024):
                    raise RuntimeError(f"Insufficient USB space on {dev} for {pid}.apkg")
                dst = pdir / f"{pid}.apkg"
                tmp = pdir / f".{pid}.apkg.tmp"
                with tmp.open("wb") as f:
                    f.write(raw)
                    f.flush()
                    os.fsync(f.fileno())
                os.chmod(tmp, 0o644)
                os.replace(tmp, dst)
                persistence_mgr._write_sha256_sidecar_atomic(
                    pdir / f"{pid}.apkg.sha256", hashlib.sha256(raw).hexdigest(), f"{pid}.apkg"
                )
        return {"ok": True, "device": str(dev)}
    except Exception as exc:
        log.warning("USB plugin persistence skipped for %s: %s", pid, exc)
        return {"ok": False, "error": str(exc)}


def _write_plugin_config_default(pid: str) -> None:
    conf_dir = PLUGINS_CONF_DIR / pid
    conf_dir.mkdir(parents=True, exist_ok=True)
    cfg_path = conf_dir / "config.json"
    if cfg_path.exists():
        return
    tmp = conf_dir / ".config.json.tmp"
    with tmp.open("w", encoding="utf-8") as f:
        f.write("{}\n")
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, cfg_path)


def _install_verified_plugin(pid: str, meta: dict, staging: Path, raw: bytes,
                             persist_usb: bool, enable: bool, allow_unsigned: bool = False) -> dict:
    with persistence_mgr.config_lock():
        state = load_plugins_state()
    old_entry = state["plugins"].get(pid) or {}

    # Runtime payload -> /run/appliance-plugins/<id>/ (volatile, replaced wholesale)
    run_dir = PLUGINS_RUN_DIR / pid
    shutil.rmtree(run_dir, ignore_errors=True)
    run_dir.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(staging, run_dir)

    _write_plugin_config_default(pid)

    entry = {
        "id": pid,
        "meta": meta,
        "version": meta["version"],
        "run_mode": meta["run_mode"],
        "enabled": bool(enable) if not old_entry else (bool(old_entry.get("enabled", False)) or bool(enable)),
        "allow_unsigned": bool(allow_unsigned),
        "installed_at": str(old_entry.get("installed_at") or _now_iso()),
        "updated_at": _now_iso(),
    }
    with persistence_mgr.config_lock():
        state = load_plugins_state()
        state["plugins"][pid] = entry
        save_plugins_state(state)

    usb_result = _persist_apkg_to_usb(pid, raw) if persist_usb else {"ok": False, "skipped": "persist_usb=False"}

    started = False
    want_active = bool(entry.get("enabled")) and meta["run_mode"] != "config-only"
    if want_active:
        started = _activate_plugin(pid, meta, force_restart=bool(old_entry))
    elif not want_active and _unit_is_active(pid):
        _systemctl(["stop", _unit_path(pid).name])

    if entry.get("enabled"):
        _sync_firewall()

    result = {
        "ok": True,
        "id": pid,
        "version": meta["version"],
        "run_mode": meta["run_mode"],
        "enabled": bool(entry.get("enabled")),
        "started": started,
        "usb_persist": usb_result,
    }
    if persist_usb and not usb_result.get("ok"):
        result["warning"] = f"Plugin installed, but USB persistence was skipped: {usb_result.get('error', 'unknown')}"
    return result


def _activate_plugin(pid: str, meta: dict, force_restart: bool = False) -> bool:
    """Render + (re)start the controlled unit for a service/socket-service plugin."""
    unit_text = render_plugin_systemd_unit(meta, PLUGINS_RUN_DIR)
    _write_unit_file(pid, unit_text)
    _systemctl(["daemon-reload"])
    if _unit_is_active(pid):
        if not force_restart:
            return True
        r = _systemctl(["restart", _unit_path(pid).name])
    else:
        r = _systemctl(["start", _unit_path(pid).name])
    if r is None:
        raise RuntimeError("systemctl is unavailable; cannot start the plugin service")
    if r.returncode != 0:
        raise RuntimeError(f"Failed to start {_unit_path(pid).name}: {(r.stderr or r.stdout).strip()}")
    return True


def install_plugin_bytes(raw_bytes, allow_unsigned: bool = False, persist_usb: bool = True,
                         enable: bool = False) -> dict:
    """Install a `.apkg` from in-memory bytes (upload path), with cgroup isolation
    when executed inside appliance-web.service."""
    raw = bytes(raw_bytes)
    if _should_isolate_plugin_install():
        return _run_isolated_plugin_install(
            {
                "allow_unsigned": bool(allow_unsigned),
                "persist_usb": bool(persist_usb),
                "enable": bool(enable),
            },
            stdin_bytes=raw,
        )

    staging = Path(tempfile.mkdtemp(prefix="appliance-apkg-"))
    try:
        extracted = extract_and_verify_apkg(raw, staging, allow_unsigned=allow_unsigned)
        meta = extracted["meta"]
        pid = meta["id"]
        sig_verified = bool((extracted.get("signature") or {}).get("verified"))
        result = _install_verified_plugin(
            pid, meta, staging, raw,
            persist_usb=bool(persist_usb),
            enable=bool(enable),
            allow_unsigned=(bool(allow_unsigned) and not sig_verified),
        )
        result["signature"] = extracted["signature"]
        result["sha256"] = extracted["sha256"]
        result["file_count"] = extracted["file_count"]
        return result
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def _validate_fetch_url(url: str) -> str:
    s = str(url or "").strip()
    if any(ch in s for ch in "\r\n\x00"):
        raise ValueError("Invalid characters in plugin URL")
    parsed = urllib.parse.urlsplit(s)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Plugin URL must use http:// or https:// with a hostname (got {url!r})")
    return s


def _http_fetch_bytes(url: str, cap_bytes: int, timeout: int = 60) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": appinfo.user_agent()})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read(cap_bytes + 1)
    if len(data) > cap_bytes:
        raise ValueError(f"Remote payload exceeds the {cap_bytes // (1024 * 1024)} MiB limit")
    return data


def install_plugin_from_url(url, mirror_prefix: str = "", allow_unsigned: bool = False,
                            persist_usb: bool = True, enable: bool = False) -> dict:
    target = _validate_fetch_url(url)
    mp = str(mirror_prefix or "").strip()
    if mp and not target.startswith(mp.rstrip("/") + "/"):
        target = gw_common._apply_mirror_prefix(target, mp)
    raw = _http_fetch_bytes(target, MAX_APKG_BYTES)
    return install_plugin_bytes(raw, allow_unsigned=allow_unsigned, persist_usb=persist_usb, enable=enable)


def uninstall_plugin(plugin_id, purge_config: bool = False) -> dict:
    pid = _require_plugin_id(plugin_id)
    state = load_plugins_state()
    entry = state["plugins"].get(pid)
    if entry is None:
        raise ValueError(f"Plugin '{pid}' is not installed.")

    # 1. Stop + remove the controlled unit (never touch package-provided units).
    unit_name = _unit_path(pid).name
    _systemctl(["stop", unit_name])
    removed_unit = _remove_unit_file(pid)
    if removed_unit:
        _systemctl(["daemon-reload"])

    # 2. Runtime payload + config.
    shutil.rmtree(PLUGINS_RUN_DIR / pid, ignore_errors=True)
    conf_dir = PLUGINS_CONF_DIR / pid
    if purge_config:
        shutil.rmtree(conf_dir, ignore_errors=True)

    # 3. State.
    del state["plugins"][pid]
    with persistence_mgr.config_lock():
        state = load_plugins_state()
        state["plugins"].pop(pid, None)
        save_plugins_state(state)

    # 4. Tier 3 USB copies.
    usb_note = ""
    try:
        with persistence_mgr.appliance_lock():
            with persistence_mgr.mount_persistence("rw") as (mnt, _dev):
                for suffix in (".apkg", ".apkg.sha256"):
                    p = mnt / "v2" / "plugins" / f"{pid}{suffix}"
                    if p.exists():
                        p.unlink()
    except Exception as exc:
        usb_note = f" (USB cleanup note: {exc})"

    # 5. Firewall linkage.
    _sync_firewall()

    return {
        "ok": True,
        "id": pid,
        "removed_unit": removed_unit,
        "purged_config": bool(purge_config),
        "message": f"Uninstalled plugin '{pid}' from /run/appliance-plugins.{usb_note}",
    }


def plugin_action(plugin_id, action) -> dict:
    pid = _require_plugin_id(plugin_id)
    action = str(action or "").strip().lower()
    if action not in ("enable", "disable", "start", "stop", "restart"):
        raise ValueError(f"Unsupported plugin action: {action!r}")

    state = load_plugins_state()
    entry = state["plugins"].get(pid)
    if entry is None:
        raise ValueError(f"Plugin '{pid}' is not installed.")
    meta = entry.get("meta") if isinstance(entry.get("meta"), dict) else {}

    if action == "enable":
        entry["enabled"] = True
        entry["updated_at"] = _now_iso()
        with persistence_mgr.config_lock():
            state = load_plugins_state()
            state["plugins"][pid] = entry
            save_plugins_state(state)
        started = False
        if str(meta.get("run_mode") or "config-only") != "config-only":
            started = _activate_plugin(pid, meta)
        _sync_firewall()
        return {"ok": True, "id": pid, "action": action, "enabled": True, "started": started}

    if action == "disable":
        entry["enabled"] = False
        entry["updated_at"] = _now_iso()
        with persistence_mgr.config_lock():
            state = load_plugins_state()
            state["plugins"][pid] = entry
            save_plugins_state(state)
        _systemctl(["stop", _unit_path(pid).name])
        removed_unit = _remove_unit_file(pid)
        if removed_unit:
            _systemctl(["daemon-reload"])
        _sync_firewall()
        return {"ok": True, "id": pid, "action": action, "enabled": False, "removed_unit": removed_unit}

    run_mode = str(meta.get("run_mode") or "config-only")
    if run_mode == "config-only":
        raise ValueError(f"Plugin '{pid}' is config-only and has no service to {action}.")

    if action == "start" and not _unit_path(pid).is_file():
        # Render the controlled unit on demand so a stale /run never blocks start.
        _write_unit_file(pid, render_plugin_systemd_unit(meta, PLUGINS_RUN_DIR))
        _systemctl(["daemon-reload"])

    r = _systemctl([action, _unit_path(pid).name])
    if r is None:
        raise RuntimeError("systemctl is unavailable; cannot perform plugin service action")
    if r.returncode != 0:
        raise RuntimeError(f"systemctl {action} {pid} failed: {(r.stderr or r.stdout).strip()}")
    return {"ok": True, "id": pid, "action": action, "active": _unit_is_active(pid)}


def reconcile_enabled_plugins() -> dict:
    """Boot-time reconciler (appliance-reconcile-autostart.sh): render controlled
    units for enabled service plugins and start them. Best-effort, never raises."""
    result = {"ok": True, "started": [], "skipped": [], "errors": []}
    try:
        state = load_plugins_state()
    except Exception as exc:
        result["ok"] = False
        result["errors"].append(str(exc))
        return result
    reload_needed = False
    to_start = []
    for pid in sorted(state["plugins"]):
        entry = state["plugins"][pid]
        try:
            if not isinstance(entry, dict) or not entry.get("enabled"):
                continue
            meta = entry.get("meta") if isinstance(entry.get("meta"), dict) else {}
            meta = validate_plugin_manifest(meta)
            if meta["run_mode"] == "config-only":
                continue
            run_payload = PLUGINS_RUN_DIR / pid / meta["entrypoint"]
            if not run_payload.is_file():
                result["skipped"].append({"id": pid, "reason": "runtime payload missing (re-hydrate from /v2/plugins or reinstall)"})
                continue
            if not _unit_path(pid).is_file():
                _write_unit_file(pid, render_plugin_systemd_unit(meta, PLUGINS_RUN_DIR))
                reload_needed = True
            to_start.append(pid)
        except Exception as exc:
            result["errors"].append(f"{pid}: {exc}")
    if reload_needed:
        _systemctl(["daemon-reload"])
    for pid in to_start:
        try:
            if not _unit_is_active(pid):
                r = _systemctl(["start", _unit_path(pid).name], timeout=30)
                if r is not None and r.returncode == 0:
                    result["started"].append(pid)
                else:
                    result["errors"].append(f"{pid}: {(r.stderr or r.stdout).strip() if r is not None else 'systemctl unavailable'}")
        except Exception as exc:
            result["errors"].append(f"{pid}: {exc}")
    _sync_firewall()
    return result


# ==================== per-plugin configuration (Tier 1, optimistic locking) ======

def _plugin_config_path(pid: str) -> Path:
    return PLUGINS_CONF_DIR / pid / "config.json"


def _require_installed_plugin(pid: str) -> dict:
    state = load_plugins_state()
    entry = state["plugins"].get(pid)
    if entry is None:
        raise ValueError(f"Plugin '{pid}' is not installed.")
    return entry


def get_plugin_config(plugin_id) -> dict:
    pid = _require_plugin_id(plugin_id)
    _require_installed_plugin(pid)
    path = _plugin_config_path(pid)
    config = {}
    if path.is_file():
        try:
            parsed = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(parsed, dict):
                config = parsed
        except (OSError, ValueError) as exc:
            log.warning("Plugin %s config.json unreadable/corrupt: %s", pid, exc)
    return {
        "ok": True,
        "id": pid,
        "config": config,
        "revision": persistence_mgr.config_file_revision(path),
    }


def save_plugin_config(plugin_id, payload) -> dict:
    pid = _require_plugin_id(plugin_id)
    _require_installed_plugin(pid)
    if not isinstance(payload, dict):
        raise ValueError("Plugin config payload must be a JSON object")
    expected = str(payload.get("expected_revision") or payload.get("revision") or "").strip()
    if isinstance(payload.get("config"), dict):
        clean = dict(payload["config"])
    else:
        clean = {k: v for k, v in payload.items() if k not in ("id", "revision", "expected_revision")}
    try:
        text = json.dumps(clean, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Plugin config payload is not JSON-serializable: {exc}") from exc
    if len(text.encode("utf-8")) > MAX_PLUGIN_CONFIG_BYTES:
        raise ValueError(f"Plugin config exceeds the {MAX_PLUGIN_CONFIG_BYTES // 1024} KiB limit")

    path = _plugin_config_path(pid)
    with persistence_mgr.config_lock():
        persistence_mgr.check_expected_revision(path, expected, f"plugin:{pid}")
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.parent / f".{path.name}.tmp"
        with tmp.open("w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
        revision = persistence_mgr.config_file_revision(path)
    return {"ok": True, "id": pid, "revision": revision}


# ==================== settings / catalog / overview ====================

def save_plugin_settings(catalog_url: str = "", mirror_prefix: str = "") -> dict:
    cu = str(catalog_url or "").strip()
    mp = str(mirror_prefix or "").strip()
    if cu:
        _validate_fetch_url(cu)
    if mp:
        parsed = urllib.parse.urlsplit(mp)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"Mirror prefix must use http:// or https:// (got {mirror_prefix!r})")
    state = load_plugins_state()
    state["catalog_url"] = cu[:512]
    state["mirror_prefix"] = mp[:512]
    save_plugins_state(state)
    return {"ok": True, "catalog_url": state["catalog_url"], "mirror_prefix": state["mirror_prefix"]}


def fetch_plugin_catalog(catalog_url: str = "", mirror_prefix: str = "", allow_unsigned: bool = False) -> dict:
    """Fetch the remote plugin catalog (catalog.json + catalog.json.sig).

    Without a configured catalog_url the call is a harmless no-op returning the
    local structure. Remote signatures use the same FAIL-CLOSED Ed25519 chain as
    OTA/plugin packages (a forged signature is rejected even with allow_unsigned).
    """
    state = load_plugins_state()
    url = str(catalog_url or state.get("catalog_url") or "").strip()
    if not url:
        return {
            "ok": True,
            "source": "local",
            "items": [],
            "message": "No catalog URL configured; showing installed plugins only.",
        }
    url = _validate_fetch_url(url)
    mp = str(mirror_prefix or state.get("mirror_prefix") or "").strip()
    if mp:
        url = gw_common._apply_mirror_prefix(url, mp)

    tmp_dir = Path(tempfile.mkdtemp(prefix="appliance-catalog-"))
    try:
        cat_path = tmp_dir / "catalog.json"
        sig_path = tmp_dir / "catalog.json.sig"
        cat_path.write_bytes(_http_fetch_bytes(url, 4 * 1024 * 1024))
        try:
            sig_path.write_bytes(_http_fetch_bytes(url + ".sig", 4096))
        except Exception:
            sig_path.unlink(missing_ok=True)
        sig_info = ota_mgr.verify_manifest_signature(cat_path, sig_path, allow_unsigned=allow_unsigned)
        try:
            catalog = json.loads(cat_path.read_text(encoding="utf-8"))
        except ValueError as exc:
            raise ValueError(f"catalog.json is not valid JSON: {exc}") from exc
        items_raw = catalog.get("items") if isinstance(catalog, dict) else catalog
        if not isinstance(items_raw, list) or len(items_raw) > 256:
            raise ValueError("catalog.json must contain an 'items' list of at most 256 entries")
        items = []
        for item in items_raw:
            if not isinstance(item, dict):
                continue
            iid = str(item.get("id", "")).strip()
            if not PLUGIN_ID_RE.match(iid):
                continue
            iurl = str(item.get("url", "")).strip()
            if iurl:
                iurl = _validate_fetch_url(iurl)
                if mp:
                    iurl = gw_common._apply_mirror_prefix(iurl, mp)
            desc = item.get("description", "")
            if not isinstance(desc, dict):
                desc = str(desc)[:256]
            items.append({
                "id": iid,
                "name": item.get("name", iid),
                "version": str(item.get("version", "")).strip()[:32],
                "description": desc,
                "category": str(item.get("category", ""))[:32],
                "run_mode": str(item.get("run_mode", "")).strip()[:24],
                "memory_max_mb": item.get("memory_max_mb") if isinstance(item.get("memory_max_mb"), int) else None,
                "min_appliance_version": str(item.get("min_appliance_version", "")).strip()[:32],
                "url": iurl,
            })
        return {"ok": True, "source": url, "items": items, "signature": sig_info}
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _check_plugin_health(meta: dict) -> dict:
    hc = meta.get("healthcheck")
    if not isinstance(hc, dict):
        return {"checked": False, "ok": None}
    htype = hc.get("type")
    target = str(hc.get("target") or "").strip()
    try:
        if htype == "unix":
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(3.0)
            try:
                s.connect(target)
            finally:
                s.close()
            return {"checked": True, "ok": True}
        host, _, port_s = target.rpartition(":")
        port = int(port_s)
        if htype == "tcp":
            s = socket.create_connection((host or "127.0.0.1", port), timeout=3.0)
            s.close()
            return {"checked": True, "ok": True}
        path = str(hc.get("path") or "/").strip() or "/"
        req = urllib.request.Request(f"http://{host or '127.0.0.1'}:{port}{path}",
                                     headers={"User-Agent": appinfo.user_agent()})
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            ok = 200 <= int(getattr(resp, "status", None) or resp.getcode()) < 500
        return {"checked": True, "ok": ok}
    except Exception as exc:
        return {"checked": True, "ok": False, "detail": str(exc)[:160]}


def list_plugins_overview() -> dict:
    state = load_plugins_state()
    current_ver = appinfo.get_raw_version()
    items = []
    for pid in sorted(state["plugins"]):
        entry = state["plugins"][pid]
        if not isinstance(entry, dict):
            continue
        meta_raw = entry.get("meta")
        try:
            meta = validate_plugin_manifest(meta_raw) if isinstance(meta_raw, dict) else {}
        except ValueError:
            meta = {}
        run_mode = str(meta.get("run_mode") or entry.get("run_mode") or "config-only")
        enabled = bool(entry.get("enabled"))
        active = _unit_is_active(pid) if (enabled and run_mode != "config-only") else False
        min_ver = str(meta.get("min_appliance_version") or "")
        cmp = ota_mgr.compare_versions(current_ver, min_ver) if min_ver else 0
        items.append({
            "id": pid,
            "name": meta.get("name", entry.get("name", pid)),
            "version": str(meta.get("version") or entry.get("version") or ""),
            "category": meta.get("category", ""),
            "description": meta.get("description", ""),
            "run_mode": run_mode,
            "memory_max_mb": meta.get("memory_max_mb", 64),
            "min_appliance_version": min_ver,
            "enabled": enabled,
            "active": active,
            "memory_current_bytes": _unit_memory_current(pid) if active else 0,
            "health": _check_plugin_health(meta) if active else {"checked": False, "ok": None},
            "compatible": cmp is None or cmp >= 0,
            "allow_unsigned": bool(entry.get("allow_unsigned", False)),
            "installed_at": str(entry.get("installed_at") or ""),
            "updated_at": str(entry.get("updated_at") or ""),
            "ui_schema": meta.get("ui_schema"),
            "ui_script": meta.get("ui_script"),
            "firewall_ports": meta.get("firewall_ports", []),
        })
    return {
        "ok": True,
        "host_version": current_ver,
        "plugins": items,
        "catalog_url": state.get("catalog_url", ""),
        "mirror_prefix": state.get("mirror_prefix", ""),
        "memory_budget": {"available_bytes": _mem_available_bytes()},
    }


# ==================== firewall linkage source ====================

def get_enabled_firewall_ports() -> list:
    """Declared firewall ports of ENABLED plugins (consumed by fw_rules.build_plugin_linked_rules).
    Never raises: a corrupt plugin entry must never break firewall rendering."""
    try:
        state = load_plugins_state()
    except Exception:
        return []
    out = []
    for pid in sorted(state["plugins"]):
        entry = state["plugins"][pid]
        if not isinstance(entry, dict) or not entry.get("enabled"):
            continue
        meta = entry.get("meta")
        if not isinstance(meta, dict):
            continue
        try:
            meta = validate_plugin_manifest(meta)
        except ValueError:
            log.warning("Plugin %s has an invalid manifest; skipping its firewall ports", pid)
            continue
        for fp in meta.get("firewall_ports") or []:
            out.append({"plugin_id": pid, **fp})
    return out


# ==================== Unix Socket reverse proxy ====================

class _UnixHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection variant that dials a Unix domain socket instead of TCP."""

    def __init__(self, sock_path: str, timeout: float = 15.0):
        super().__init__("localhost", timeout=timeout)
        self._unix_path = sock_path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self._unix_path)


def proxy_plugin_unix_request(plugin_id, method, subpath, query: str = "", headers=None,
                              body=b"", timeout: int = 15) -> tuple:
    """Forward one HTTP request to a socket-service plugin's Unix socket.

    Returns (status, resp_headers, resp_body). Raises FileNotFoundError/OSError
    when the plugin/socket is unavailable (-> 502 upstream), TimeoutError on
    plugin stall (-> 504), ValueError on policy violations (-> 4xx).
    """
    pid = _require_plugin_id(plugin_id)
    state = load_plugins_state()
    entry = state["plugins"].get(pid)
    if entry is None:
        raise FileNotFoundError(f"Plugin '{pid}' is not installed.")
    meta = entry.get("meta") if isinstance(entry.get("meta"), dict) else {}
    run_mode = str(meta.get("run_mode") or "").strip()
    if run_mode != "socket-service":
        raise ValueError(f"Plugin '{pid}' does not expose a Unix socket service (run_mode='{run_mode}').")

    sock_path = PLUGINS_RUN_DIR / pid / "api.sock"
    try:
        st = os.stat(sock_path)
    except OSError as exc:
        raise FileNotFoundError(f"Plugin '{pid}' socket {sock_path} is not available.") from exc
    if not stat.S_ISSOCK(st.st_mode):
        raise ValueError(f"Plugin '{pid}' socket path {sock_path} is not a Unix socket.")

    method = str(method or "GET").strip().upper()
    if method not in ("GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"):
        raise ValueError(f"Unsupported proxy method: {method}")
    sub = str(subpath or "").strip().lstrip("/")
    if any(p == ".." for p in sub.split("/")):
        raise ValueError("Invalid plugin subpath")
    q = str(query or "")
    if any(ch in q for ch in "\r\n\x00"):
        raise ValueError("Invalid plugin query string")
    body_bytes = bytes(body or b"")
    if len(body_bytes) > MAX_PROXY_REQ_BYTES:
        raise ValueError(f"Plugin request body exceeds the {MAX_PROXY_REQ_BYTES // (1024 * 1024)} MiB limit")

    fwd_headers = {"Host": "localhost", "X-Appliance-Plugin-Id": pid}
    for k, v in dict(headers or {}).items():
        lk = str(k).strip().lower()
        if lk in _HOP_BY_HOP_HEADERS or lk == "host":
            continue
        sv = str(v)
        if any(ch in sv for ch in "\r\n\x00"):
            continue
        fwd_headers[str(k)] = sv

    conn = _UnixHTTPConnection(str(sock_path), timeout=float(timeout))
    try:
        req_path = "/" + sub + (f"?{q}" if q else "")
        conn.request(method, req_path, body=body_bytes if body_bytes else None, headers=fwd_headers)
        resp = conn.getresponse()
        chunks = []
        total = 0
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > MAX_PROXY_RESP_BYTES:
                raise ValueError(f"Plugin response exceeds the {MAX_PROXY_RESP_BYTES // (1024 * 1024)} MiB limit")
        return (resp.status, dict(resp.getheaders()), b"".join(chunks))
    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(main_isolated(sys.argv[1:]))
