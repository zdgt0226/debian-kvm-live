"""
Remote Tier 1 Configuration Backup Manager (v4.7 — Zero External Dependencies).

Supports pushing, listing, pruning, and restoring unified `state.tar.gz` backups to:
  1. WebDAV (Nextcloud, OpenList/Alist, Jianguoyun, Synology, Nginx/Caddy WebDAV)
  2. Cloudflare R2 & S3-compatible Object Storage (AWS SigV4, path-style: R2 / MinIO / RustFS / S3)
  3. Custom HTTP Storage (PUT or POST raw/multipart with None / Bearer / Basic / Custom Header auth)
  4. rsync — SSH remote-shell (`user@host::module/path`, `user@host:/path/`) or rsync daemon
     (`rsync://host[:port]/module/path`). Remote side needs the rsync binary (SSH transport)
     or an rsync daemon module. SSH host keys use TOFU (StrictHostKeyChecking=accept-new)
     with BatchMode=yes so unattended timer runs never block on prompts. No rsync password
     is accepted on the command line (would leak via ps); protect rsyncd modules with
     hosts allow / their own secrets.

Diskless v4 compliance:
  - Config persisted in Tier 1 `/etc/appliance/remote-backup.json` (mode 0600, zero secrets in SquashFS).
  - Schedule applied to RAM-only `/run/systemd/system/appliance-remote-backup.timer.d/override.conf`
    with `Persistent=false`.
  - Last run status stored in volatile `/run/appliance-remote-backup-last.json` so automated runs
    never dirty Tier 1 config state or trigger unintended USB writes.
"""

import base64
import datetime
import hashlib
import hmac
import http.client
import io
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import tarfile
import tempfile
import urllib.parse
import xml.etree.ElementTree as ET
from email.utils import parsedate_to_datetime
from pathlib import Path

import appinfo
import applog
import persistence_mgr
import pm_backup_stream
import backup_crypto

log = applog.get_logger(__name__)


REMOTE_BACKUP_CONF = Path("/etc/appliance/remote-backup.json")
REMOTE_BACKUP_LAST_FILE = Path("/run/appliance-remote-backup-last.json")
REMOTE_TIMER_DROPIN = Path("/run/systemd/system/appliance-remote-backup.timer.d/override.conf")
REMOTE_TIMER_UNIT = "appliance-remote-backup.timer"

VALID_PROVIDERS = ("webdav", "s3", "http", "rsync")
VALID_SCHEDULES = {
    "disabled": "",
    "daily": "*-*-* 03:30:00",
    "weekly": "Sun *-*-* 03:30:00",
    "monthly": "*-*-01 03:30:00",
}
VALID_HTTP_METHODS = ("PUT", "POST")
VALID_HTTP_AUTH = ("none", "bearer", "basic", "header")
VALID_HTTP_BODY_MODES = ("raw", "multipart")
VALID_NAME_MODES = ("timestamped", "fixed")

SAFE_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
SAFE_BUCKET_RE = re.compile(r"^[a-zA-Z0-9._-]{1,128}$")
SAFE_REGION_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
SAFE_FIELD_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,159}$")  # Audit V-07: first char must be alnum/"_" — rejects ".", "..", "-rf"
# rsync transport validation (argv-list subprocess: no shell involved locally, but the
# ssh -e string is word-split and the remote path traverses a remote shell, so the
# accepted character set is deliberately narrow).
SAFE_RSYNC_KEYPATH_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,255}$")
SAFE_RSYNC_DAEMON_RE = re.compile(r"^rsync://[A-Za-z0-9._-]{1,253}(:\d{1,5})?/[A-Za-z0-9_][A-Za-z0-9._/-]{0,399}$")
SAFE_RSYNC_SSH_MODULE_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}@[A-Za-z0-9._-]{1,253}::[A-Za-z0-9_][A-Za-z0-9._/-]{0,399}$")
SAFE_RSYNC_SSH_PATH_RE = re.compile(r"^(?:[A-Za-z0-9._-]{1,64}@)?[A-Za-z0-9._-]{1,253}:/[A-Za-z0-9._/-]{0,400}$")
RSYNC_WORK_DIR = Path("/run/appliance-remote-backup")  # tmpfs — nothing hits persistent storage
# Audit V-07: module-level constant so tests can patch it instead of touching the
# real /etc/appliance on the host.
RSYNC_SSH_DIR = Path("/etc/appliance/rsync-ssh")


def _run(cmd: list, timeout: int = 15) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, text=True, capture_output=True, timeout=timeout, check=False)


def _no_ctrl(val: str, label: str) -> str:
    s = str(val or "")
    if any(ch in s for ch in ("\r", "\n", "\x00")):
        raise ValueError(f"{label} must not contain control characters or newlines.")
    return s


def _validate_http_url(raw: str, label: str = "Endpoint URL") -> str:
    u = _no_ctrl(raw, label).strip()
    if not u:
        raise ValueError(f"{label} is required.")
    parsed = urllib.parse.urlsplit(u)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"{label} must be a valid http:// or https:// URL.")
    return u


def _validate_rsync_target(raw: str) -> str:
    """Validate an rsync target string. Returns the trimmed target or raises ValueError.

    Accepted forms:
      rsync://host[:port]/module/path   (rsync daemon)
      user@host::module/path            (rsync over SSH, daemon module)
      [user@]host:/path/                (rsync over SSH, remote path)
    """
    t = _no_ctrl(raw, "rsync target").strip()
    if not t:
        raise ValueError("rsync target is required.")
    if len(t) > 512 or any(ch.isspace() for ch in t):
        raise ValueError("Invalid rsync target: no whitespace allowed (max 512 chars).")
    if t.startswith("-"):
        raise ValueError("Invalid rsync target: must not start with '-'.")
    # Audit R-02: reject parent-dir traversal segments in any transport form.
    if "/../" in t or "/.." in t or "::.." in t or t.endswith("/..") or t.startswith("../"):
        raise ValueError("Invalid rsync target: '..' path segments are not allowed.")
    if t.startswith("rsync://"):
        if not SAFE_RSYNC_DAEMON_RE.match(t):
            raise ValueError("Invalid rsync daemon target (expected rsync://host[:port]/module/path).")
        return t
    if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", t):
        raise ValueError("Invalid rsync target (only rsync:// URLs or SSH targets are supported).")
    if "::" in t:
        if not SAFE_RSYNC_SSH_MODULE_RE.match(t):
            raise ValueError("Invalid rsync SSH target (expected user@host::module/path).")
        return t
    if ":" in t:
        if not SAFE_RSYNC_SSH_PATH_RE.match(t):
            raise ValueError("Invalid rsync SSH target (expected [user@]host:/path/).")
        return t
    raise ValueError("Invalid rsync target (expected rsync://..., user@host::module/path or [user@]host:/path/).")


def _rsync_ssh_e_args(cfg: dict) -> list:
    """Build the `-e <ssh command>` argv fragment for SSH transports (TOFU + BatchMode)."""
    port = int(cfg.get("rsync_ssh_port") or 22)
    parts = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=accept-new"]
    if port and port != 22:
        parts += ["-p", str(port)]
    key = str(cfg.get("rsync_ssh_key") or "").strip()
    if key:
        if not SAFE_RSYNC_KEYPATH_RE.match(key):
            raise ValueError("Invalid rsync SSH key path (absolute path, no whitespace or special characters).")
        parts += ["-i", key]
    return ["-e", " ".join(parts)]


def _rsync_cmd(cfg: dict, args, target_override: str = "") -> list:
    """Assemble a full rsync argv (no shell). Daemon targets get no ssh/compression flags.

    Audit R-02: ``target_override`` decides the transport for THIS invocation
    (e.g. restoring from an explicit rsync:// URL while the saved config uses
    an SSH target) — flags must never be derived from the wrong transport.
    """
    cmd = ["rsync"] + list(args)
    target = str(target_override or cfg.get("rsync_target") or "")
    if not target.startswith("rsync://"):
        if cfg.get("rsync_compress", True):
            cmd.append("-z")
        cmd += _rsync_ssh_e_args(cfg)
    return cmd


def _run_rsync(cmd: list, timeout: int) -> subprocess.CompletedProcess:
    if not shutil.which("rsync"):
        raise RuntimeError("rsync binary is not installed on the appliance.")
    try:
        return _run(cmd, timeout=timeout)
    except FileNotFoundError as exc:
        raise RuntimeError("rsync binary is not installed on the appliance.") from exc


def _rsync_remote_dir(target: str) -> str:
    return target if target.endswith("/") else target + "/"


# Audit R-03: the perms column carries an optional '.'/ '+'/' ' extension char;
# a single space between perms and size must be enough (do NOT require two).
RSYNC_LIST_RE = re.compile(
    r"^(?P<perms>[-dlwsuxtSTgcos][rwxsStT-]{9}[.+]?)\s+"
    r"(?P<size>[\d,]+)\s+(?P<date>\d{4}[/\-]\d{2}[/\-]\d{2})\s+(?P<time>\d{2}:\d{2}(?::\d{2})?)\s+(?P<name>\S.*)$"
)
# Legacy 7-column variant: perms owner group size date time name
RSYNC_LIST_RE7 = re.compile(
    r"^(?P<perms>[-dlwsuxtSTgcos][rwxsStT-]{9}[.+]?)\s+(?P<owner>\S+)\s+(?P<group>\S+)\s+"
    r"(?P<size>[\d,]+)\s+(?P<date>\d{4}[/\-]\d{2}[/\-]\d{2})\s+(?P<time>\d{2}:\d{2}(?::\d{2})?)\s+(?P<name>\S.*)$"
)


def _parse_rsync_list(stdout: str) -> list:
    """Parse `rsync --list-only` output.

    Real rsync 3.x emits 5 columns (``perms size date time name``) with
    thousand separators in sizes (``100,884``); some legacy rsync builds emit
    7 columns (``perms owner group size date time name``). Both are accepted.
    Directories, dotfiles and anything outside SAFE_FILENAME_RE are skipped.
    """
    items = []
    for line in (stdout or "").splitlines():
        line = line.strip()
        if not line or line[0] == "d":
            continue
        m = RSYNC_LIST_RE.match(line) or RSYNC_LIST_RE7.match(line)
        if not m:
            continue
        name = m.group("name").strip().rstrip("/")
        if "/" in name:
            name = name.rsplit("/", 1)[-1]
        if not name or name.startswith(".") or name in (".", ".."):
            continue
        try:
            size = int(m.group("size").replace(",", ""))
        except ValueError:
            size = 0
        if name.endswith(".tar.gz") and SAFE_FILENAME_RE.match(name):
            # Audit R-03: normalize rsync's native '2026/12/11' dates to ISO-8601
            # so mixed-format listings still sort newest-first ('/' > '-' otherwise).
            norm_date = m.group("date").replace("/", "-")
            items.append({"name": name, "size": size, "last_modified": f"{norm_date} {m.group('time')}"})
    items.sort(key=lambda x: (x.get("last_modified") or "", x["name"]), reverse=True)
    return items


def _default_config() -> dict:
    return {
        "enabled": False,
        "provider": "webdav",
        "tls_verify": True,
        "filename_mode": "timestamped",
        "keep_count": 7,
        "schedule": "disabled",
        # WebDAV
        "webdav_url": "",
        "webdav_username": "",
        "webdav_password": "",
        # Cloudflare R2 / S3-compatible
        "s3_endpoint": "",
        "s3_bucket": "",
        "s3_region": "auto",
        "s3_prefix": "debian-kvm/",
        "s3_access_key": "",
        "s3_secret_key": "",
        # Custom HTTP storage
        "http_url": "",
        "http_method": "PUT",
        "http_body_mode": "raw",
        "http_field_name": "file",
        "http_auth_type": "none",
        "http_username": "",
        "http_password": "",
        "http_token": "",
        "http_header_name": "X-API-Key",
        "http_header_value": "",
        # rsync (SSH remote-shell or rsync daemon)
        "rsync_target": "",
        "rsync_ssh_port": 22,
        "rsync_ssh_key": "",
        "rsync_compress": True,
        # Audit E-08 (was P2-5): optional openssl envelope encryption for pushes.
        "encrypt": False,
        "encryption_passphrase": "",
    }


SECRET_FIELDS = ("webdav_password", "s3_secret_key", "http_password", "http_token", "http_header_value", "encryption_passphrase")


def load_remote_backup_config() -> dict:
    cfg = _default_config()
    if REMOTE_BACKUP_CONF.is_file():
        try:
            raw = json.loads(REMOTE_BACKUP_CONF.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                cfg.update(raw)
        except Exception:
            pass
    if cfg.get("provider") not in VALID_PROVIDERS:
        cfg["provider"] = "webdav"
    if cfg.get("schedule") not in VALID_SCHEDULES:
        cfg["schedule"] = "disabled"
    if cfg.get("filename_mode") not in VALID_NAME_MODES:
        cfg["filename_mode"] = "timestamped"
    if str(cfg.get("http_method") or "PUT").upper() not in VALID_HTTP_METHODS:
        cfg["http_method"] = "PUT"
    else:
        cfg["http_method"] = str(cfg.get("http_method") or "PUT").upper()
    if cfg.get("http_body_mode") not in VALID_HTTP_BODY_MODES:
        cfg["http_body_mode"] = "raw"
    if cfg.get("http_auth_type") not in VALID_HTTP_AUTH:
        cfg["http_auth_type"] = "none"
    try:
        cfg["keep_count"] = max(0, min(100, int(cfg.get("keep_count", 7))))
    except (TypeError, ValueError):
        cfg["keep_count"] = 7
    cfg["enabled"] = bool(cfg.get("enabled", False))
    cfg["tls_verify"] = bool(cfg.get("tls_verify", True))
    return cfg


def _mask_config_for_ui(cfg: dict) -> dict:
    out = dict(cfg)
    has_secrets = {}
    for k in SECRET_FIELDS:
        has_secrets[k] = bool(out.get(k))
        out[k] = ""
    out["has_secrets"] = has_secrets
    return out


def _normalize_and_merge_config(patch: dict, base_cfg: dict = None) -> dict:
    cfg = dict(base_cfg if base_cfg is not None else load_remote_backup_config())
    if isinstance(patch, dict):
        for k in _default_config().keys():
            if k not in patch:
                continue
            val = patch[k]
            # Preserve saved secret when UI submits blank password/token
            if k in SECRET_FIELDS:
                if val is None or str(val) == "":
                    continue
                cfg[k] = _no_ctrl(str(val), k)
            else:
                cfg[k] = val

    prov = str(cfg.get("provider") or "webdav").strip().lower()
    if prov not in VALID_PROVIDERS:
        raise ValueError(f"Unsupported remote backup provider '{prov}'.")
    cfg["provider"] = prov
    cfg["enabled"] = bool(cfg.get("enabled", False))
    cfg["tls_verify"] = bool(cfg.get("tls_verify", True))

    name_mode = str(cfg.get("filename_mode") or "timestamped").strip().lower()
    if name_mode not in VALID_NAME_MODES:
        raise ValueError(f"Unsupported filename_mode '{name_mode}'.")
    cfg["filename_mode"] = name_mode

    sched = str(cfg.get("schedule") or "disabled").strip().lower()
    if sched not in VALID_SCHEDULES:
        raise ValueError(f"Unsupported schedule '{sched}'.")
    cfg["schedule"] = sched

    try:
        keep_n = int(cfg.get("keep_count", 7))
    except (TypeError, ValueError) as exc:
        raise ValueError("keep_count must be an integer (0..100).") from exc
    if not (0 <= keep_n <= 100):
        raise ValueError("keep_count must be between 0 and 100.")
    cfg["keep_count"] = keep_n

    # Clean string fields
    for sk in (
        "webdav_url", "webdav_username",
        "s3_endpoint", "s3_bucket", "s3_region", "s3_prefix", "s3_access_key",
        "http_url", "http_username", "http_header_name", "http_field_name",
        "rsync_target", "rsync_ssh_key",
    ):
        cfg[sk] = _no_ctrl(str(cfg.get(sk) or ""), sk).strip()

    hm = str(cfg.get("http_method") or "PUT").strip().upper()
    if hm not in VALID_HTTP_METHODS:
        raise ValueError("http_method must be PUT or POST.")
    cfg["http_method"] = hm

    bm = str(cfg.get("http_body_mode") or "raw").strip().lower()
    if bm not in VALID_HTTP_BODY_MODES:
        raise ValueError("http_body_mode must be raw or multipart.")
    cfg["http_body_mode"] = bm

    ha = str(cfg.get("http_auth_type") or "none").strip().lower()
    if ha not in VALID_HTTP_AUTH:
        raise ValueError("http_auth_type must be none, bearer, basic, or header.")
    cfg["http_auth_type"] = ha

    try:
        rp = int(cfg.get("rsync_ssh_port") or 22)
    except (TypeError, ValueError):
        rp = 22
    if not 1 <= rp <= 65535:
        raise ValueError("rsync SSH port must be between 1 and 65535.")
    cfg["rsync_ssh_port"] = rp
    cfg["rsync_compress"] = bool(cfg.get("rsync_compress", True))
    if cfg["rsync_ssh_key"] and not SAFE_RSYNC_KEYPATH_RE.match(cfg["rsync_ssh_key"]):
        raise ValueError("Invalid rsync SSH key path (absolute path, no whitespace or special characters).")
    if cfg["rsync_target"]:
        cfg["rsync_target"] = _validate_rsync_target(cfg["rsync_target"])

    if cfg["http_field_name"] and not SAFE_FIELD_RE.match(cfg["http_field_name"]):
        raise ValueError("Invalid multipart field name.")
    if not cfg["http_field_name"]:
        cfg["http_field_name"] = "file"
    if cfg["http_header_name"] and not SAFE_HEADER_NAME_RE.match(cfg["http_header_name"]):
        raise ValueError("Invalid custom HTTP header name.")
    if cfg["s3_region"] and not SAFE_REGION_RE.match(cfg["s3_region"]):
        raise ValueError("Invalid S3 region.")
    if not cfg["s3_region"]:
        cfg["s3_region"] = "auto"

    # Normalize prefix (strip leading slashes; ensure trailing slash if non-empty)
    pfx = cfg["s3_prefix"].lstrip("/")
    if pfx and not pfx.endswith("/"):
        pfx += "/"
    cfg["s3_prefix"] = pfx

    # Validate provider-specific required fields when enabled
    if cfg["enabled"]:
        _validate_provider_fields(cfg)

    return cfg


def _validate_provider_fields(cfg: dict) -> None:
    # Audit E-08 (was P2-5): encryption requires a usable passphrase.
    if cfg.get("encrypt") and len(str(cfg.get("encryption_passphrase") or "")) < 8:
        raise ValueError("Backup encryption is enabled — a passphrase of at least 8 characters is required.")
    prov = cfg["provider"]
    if prov == "webdav":
        _validate_http_url(cfg.get("webdav_url", ""), "WebDAV URL")
    elif prov == "s3":
        _validate_http_url(cfg.get("s3_endpoint", ""), "S3 / R2 Endpoint URL")
        bucket = cfg.get("s3_bucket", "")
        if not bucket or not SAFE_BUCKET_RE.match(bucket):
            raise ValueError("Valid S3 / R2 Bucket name is required.")
        if not cfg.get("s3_access_key") or not cfg.get("s3_secret_key"):
            raise ValueError("S3 / R2 Access Key ID and Secret Access Key are required.")
    elif prov == "http":
        _validate_http_url(cfg.get("http_url", ""), "HTTP Storage URL")
        ha = cfg.get("http_auth_type", "none")
        if ha == "bearer" and not cfg.get("http_token"):
            raise ValueError("Bearer token is required for Bearer auth.")
        if ha == "basic" and (not cfg.get("http_username") or not cfg.get("http_password")):
            raise ValueError("Username and password are required for Basic auth.")
        if ha == "header" and (not cfg.get("http_header_name") or not cfg.get("http_header_value")):
            raise ValueError("Header name and value are required for Custom Header auth.")
    elif prov == "rsync":
        if not cfg.get("rsync_target"):
            raise ValueError("rsync target is required.")
        cfg["rsync_target"] = _validate_rsync_target(cfg["rsync_target"])


def _write_last_run(payload: dict) -> None:
    try:
        REMOTE_BACKUP_LAST_FILE.parent.mkdir(parents=True, exist_ok=True)
        tmp = REMOTE_BACKUP_LAST_FILE.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.chmod(tmp, 0o644)
        os.replace(tmp, REMOTE_BACKUP_LAST_FILE)
    except OSError:
        pass


def get_remote_schedule_status() -> dict:
    active = False
    state = "inactive"
    next_trigger = ""
    if Path("/run/systemd/system").is_dir():
        r = _run(
            ["systemctl", "show", REMOTE_TIMER_UNIT, "--property=ActiveState,NextElapseUSecRealtime"],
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
            next_trigger = "" if nt in ("", "n/a", "0") else nt

    last_run = None
    if REMOTE_BACKUP_LAST_FILE.is_file():
        try:
            raw = json.loads(REMOTE_BACKUP_LAST_FILE.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                last_run = raw
        except Exception:
            last_run = None

    return {
        "active": active,
        "state": state,
        "next_trigger": next_trigger,
        "last_run": last_run,
    }


def reconcile_remote_backup_timer(cfg: dict = None) -> dict:
    """Apply or stop RAM-only appliance-remote-backup.timer without dirtying SquashFS or USB."""
    c = cfg if cfg is not None else load_remote_backup_config()
    sched = str(c.get("schedule") or "disabled")
    on_cal = VALID_SCHEDULES.get(sched, "")
    want_on = bool(c.get("enabled") and on_cal)
    has_systemd = Path("/run/systemd/system").is_dir()

    if want_on:
        dropin_text = (
            "# Managed in RAM by appliance-web from /etc/appliance/remote-backup.json\n"
            "[Timer]\n"
            "OnCalendar=\n"
            f"OnCalendar={on_cal}\n"
            "RandomizedDelaySec=15m\n"
            "Persistent=false\n"
        )
        prev_text = REMOTE_TIMER_DROPIN.read_text(encoding="utf-8") if REMOTE_TIMER_DROPIN.is_file() else ""
        changed = prev_text != dropin_text
        if changed:
            REMOTE_TIMER_DROPIN.parent.mkdir(parents=True, exist_ok=True)
            tmp = REMOTE_TIMER_DROPIN.with_suffix(".conf.tmp")
            tmp.write_text(dropin_text, encoding="utf-8")
            os.chmod(tmp, 0o644)
            os.replace(tmp, REMOTE_TIMER_DROPIN)
        if has_systemd:
            st = get_remote_schedule_status()
            if changed or not st.get("active"):
                _run(["systemctl", "daemon-reload"], timeout=15)
                _run(["systemctl", "restart", REMOTE_TIMER_UNIT], timeout=15)
    else:
        existed = REMOTE_TIMER_DROPIN.is_file()
        try:
            if existed:
                REMOTE_TIMER_DROPIN.unlink()
            if REMOTE_TIMER_DROPIN.parent.is_dir() and not any(REMOTE_TIMER_DROPIN.parent.iterdir()):
                REMOTE_TIMER_DROPIN.parent.rmdir()
        except OSError:
            pass
        if has_systemd:
            st = get_remote_schedule_status()
            if existed or st.get("active"):
                _run(["systemctl", "stop", REMOTE_TIMER_UNIT], timeout=15)
                _run(["systemctl", "daemon-reload"], timeout=15)

    return get_remote_schedule_status()


def save_remote_backup_config(patch: dict) -> dict:
    with persistence_mgr.config_lock():
        cfg = _normalize_and_merge_config(patch)
        # Audit R-11/V-07: pre-create the persisted SSH key directory (Tier 1 via
        # persist.manifest 'etc/appliance/rsync-ssh') so users have an obvious
        # place for keys that survive RAM-only reboots. Best-effort only.
        if cfg.get("provider") == "rsync" or str(cfg.get("rsync_target") or "").strip():
            try:
                RSYNC_SSH_DIR.mkdir(parents=True, exist_ok=True)
                os.chmod(RSYNC_SSH_DIR, 0o700)
            except OSError as exc:
                log.warning("could not pre-create %s: %s", RSYNC_SSH_DIR, exc)
        REMOTE_BACKUP_CONF.parent.mkdir(parents=True, exist_ok=True)
        tmp = REMOTE_BACKUP_CONF.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, REMOTE_BACKUP_CONF)
    st = reconcile_remote_backup_timer(cfg)
    return {
        "ok": True,
        "config": _mask_config_for_ui(cfg),
        "schedule_status": st,
        "message": f"Saved remote backup settings ({cfg['provider']}, schedule: {cfg['schedule']}).",
    }


def get_remote_backup_overview() -> dict:
    cfg = load_remote_backup_config()
    return {
        "config": _mask_config_for_ui(cfg),
        "schedule_status": get_remote_schedule_status(),
    }


# ==================== LOW-LEVEL HTTP / S3 SigV4 / WebDAV TRANSPORT ====================

def _http_request(
    method: str,
    url: str,
    headers: dict = None,
    body: bytes = b"",
    tls_verify: bool = True,
    timeout: int = 30,
    max_resp_bytes: int = 20 * 1024 * 1024,
) -> tuple:
    """Execute a bounded HTTP/HTTPS request using stdlib http.client. Returns (status, resp_headers, body_bytes)."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Invalid URL: {url}")

    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path_q = parsed.path or "/"
    if parsed.query:
        path_q += "?" + parsed.query

    req_headers = {"User-Agent": appinfo.user_agent()}
    if headers:
        req_headers.update(headers)
    if body and "Content-Length" not in req_headers:
        req_headers["Content-Length"] = str(len(body))

    if parsed.scheme == "https":
        ctx = ssl.create_default_context() if tls_verify else ssl._create_unverified_context()
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)

    try:
        conn.request(method.upper(), path_q, body=body if body else None, headers=req_headers)
        resp = conn.getresponse()
        data = resp.read(max_resp_bytes + 1)
        if len(data) > max_resp_bytes:
            raise ValueError(f"Remote response exceeded maximum allowed size ({max_resp_bytes // (1024 * 1024)} MiB).")
        resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_hdrs, data
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        raise RuntimeError(f"HTTP {method} {parsed.scheme}://{parsed.netloc} failed: {exc}") from exc
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _sign_s3_v4(
    method: str,
    endpoint_url: str,
    bucket: str,
    key: str,
    access_key: str,
    secret_key: str,
    region: str = "auto",
    query_params: dict = None,
    body: bytes = b"",
    extra_headers: dict = None,
    now_utc: datetime.datetime = None,
) -> tuple:
    """Build URL and AWS Signature V4 headers for path-style S3 / Cloudflare R2 requests."""
    parsed = urllib.parse.urlsplit(endpoint_url.rstrip("/"))
    base_path = parsed.path.rstrip("/")
    raw_key = key.lstrip("/")
    raw_path = f"{base_path}/{bucket}/{raw_key}" if raw_key else f"{base_path}/{bucket}"
    canonical_uri = urllib.parse.quote(raw_path, safe="/-_.~")

    q_items = sorted((str(k), str(v)) for k, v in (query_params or {}).items())
    canonical_qs = "&".join(
        f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}"
        for k, v in q_items
    )

    dt = now_utc or datetime.datetime.now(datetime.timezone.utc)
    amz_date = dt.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = dt.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(body or b"").hexdigest()

    host_hdr = parsed.netloc
    hdrs = {
        "host": host_hdr,
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": amz_date,
    }
    if extra_headers:
        for k, v in extra_headers.items():
            hdrs[k.lower().strip()] = str(v).strip()

    signed_keys = sorted(hdrs.keys())
    canonical_headers = "".join(f"{k}:{hdrs[k]}\n" for k in signed_keys)
    signed_headers = ";".join(signed_keys)

    canonical_req = "\n".join([
        method.upper(),
        canonical_uri,
        canonical_qs,
        canonical_headers,
        signed_headers,
        payload_hash,
    ])
    scope = f"{date_stamp}/{region}/s3/aws4_request"
    string_to_sign = "\n".join([
        "AWS4-HMAC-SHA256",
        amz_date,
        scope,
        hashlib.sha256(canonical_req.encode("utf-8")).hexdigest(),
    ])

    k_date = _hmac_sha256(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, "s3")
    k_signing = _hmac_sha256(k_service, "aws4_request")
    sig = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    out_headers = dict(extra_headers or {})
    out_headers["Host"] = host_hdr
    out_headers["X-Amz-Date"] = amz_date
    out_headers["X-Amz-Content-Sha256"] = payload_hash
    out_headers["Authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, "
        f"SignedHeaders={signed_headers}, Signature={sig}"
    )

    full_url = f"{parsed.scheme}://{parsed.netloc}{canonical_uri}"
    if canonical_qs:
        full_url += "?" + canonical_qs
    return full_url, out_headers


def _webdav_headers(cfg: dict) -> dict:
    hdrs = {}
    user = cfg.get("webdav_username") or ""
    pwd = cfg.get("webdav_password") or ""
    if user or pwd:
        tok = base64.b64encode(f"{user}:{pwd}".encode("utf-8")).decode("ascii")
        hdrs["Authorization"] = f"Basic {tok}"
    return hdrs


def _custom_http_headers(cfg: dict) -> dict:
    hdrs = {}
    auth = cfg.get("http_auth_type", "none")
    if auth == "bearer" and cfg.get("http_token"):
        hdrs["Authorization"] = f"Bearer {cfg['http_token']}"
    elif auth == "basic":
        tok = base64.b64encode(f"{cfg.get('http_username', '')}:{cfg.get('http_password', '')}".encode("utf-8")).decode("ascii")
        hdrs["Authorization"] = f"Basic {tok}"
    elif auth == "header" and cfg.get("http_header_name") and cfg.get("http_header_value"):
        hdrs[cfg["http_header_name"]] = cfg["http_header_value"]
    return hdrs


def _build_multipart_body(field_name: str, filename: str, data: bytes) -> tuple:
    boundary = "----ApplianceBackupBoundary" + hashlib.sha256(f"{filename}:{len(data)}".encode("utf-8")).hexdigest()[:16]
    parts = [
        f"--{boundary}\r\n".encode("utf-8"),
        f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'.encode("utf-8"),
        b"Content-Type: application/gzip\r\n\r\n",
        data,
        f"\r\n--{boundary}--\r\n".encode("utf-8"),
    ]
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def _safe_hostname() -> str:
    raw_host = socket.gethostname() or "debian-kvm"
    return re.sub(r"[^A-Za-z0-9._-]+", "-", raw_host).strip("-") or "debian-kvm"


def _backup_filename(cfg: dict) -> str:
    host = _safe_hostname()
    if cfg.get("filename_mode") == "fixed":
        return f"state-{host}.tar.gz"
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S")
    return f"state-{host}-{ts}.tar.gz"


def _join_url_file(base_url: str, filename: str) -> str:
    return base_url.rstrip("/") + "/" + urllib.parse.quote(filename, safe="-_.~")


_FILENAME_TS_RE = re.compile(r"(\d{8}-\d{6})")


def _filename_timestamp(name: str):
    """Unix timestamp embedded in a `state-*-YYYYMMDD-HHMMSS.tar.gz` filename (UTC),
    as generated by _backup_filename; None when absent or unparseable."""
    m = _FILENAME_TS_RE.search(str(name or ""))
    if not m:
        return None
    try:
        return datetime.datetime.strptime(m.group(1), "%Y%m%d-%H%M%S").replace(
            tzinfo=datetime.timezone.utc
        ).timestamp()
    except ValueError:
        return None


def _parse_http_timestamp(value):
    """Parse an RFC1123 HTTP date or ISO-8601 timestamp into a Unix timestamp (None on failure)."""
    s = str(value or "").strip()
    if not s:
        return None
    try:
        dt = parsedate_to_datetime(s)
        if dt is not None:
            return dt.timestamp()
    except (TypeError, ValueError, IndexError, OverflowError):
        pass
    try:
        dt = datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.timestamp()
    except (TypeError, ValueError, OverflowError):
        return None


def _backup_sort_key(item: dict):
    """Order remote backups by true time (newest first).

    Uses the filename-embedded `YYYYMMDD-HHMMSS` timestamp first (UTC, as
    generated by _backup_filename), falls back to the parsed `last_modified`
    header, then the filename. Never compares raw RFC1123 strings, which sort by
    weekday/day-of-month and could delete the newest snapshot across month/year
    boundaries.
    """
    name = str(item.get("name") or "")
    ts = _filename_timestamp(name)
    if ts is None:
        ts = _parse_http_timestamp(item.get("last_modified"))
    return (ts if ts is not None else 0.0, name)


def _parse_webdav_propfind(xml_bytes: bytes) -> list:
    items = []
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return items
    for resp in root.iter():
        if not resp.tag.endswith("}response") and resp.tag != "response":
            continue
        href = ""
        size = 0
        lastmod = ""
        for el in resp.iter():
            tag = el.tag.rsplit("}", 1)[-1]
            if tag == "href" and el.text and not href:
                href = urllib.parse.unquote(el.text.strip())
            elif tag == "getcontentlength" and el.text:
                try:
                    size = int(el.text.strip())
                except ValueError:
                    pass
            elif tag == "getlastmodified" and el.text:
                lastmod = el.text.strip()
        name = href.rstrip("/").rsplit("/", 1)[-1] if href else ""
        if name.endswith((".tar.gz", ".tgz")) and SAFE_FILENAME_RE.match(name):
            items.append({"name": name, "size": size, "last_modified": lastmod})
    items.sort(key=_backup_sort_key, reverse=True)
    return items


def _parse_s3_list_v2(xml_bytes: bytes, prefix: str = "") -> list:
    items = []
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return items
    for node in root.iter():
        if not node.tag.endswith("}Contents") and node.tag != "Contents":
            continue
        key = ""
        size = 0
        lastmod = ""
        for el in node:
            tag = el.tag.rsplit("}", 1)[-1]
            if tag == "Key" and el.text:
                key = el.text.strip()
            elif tag == "Size" and el.text:
                try:
                    size = int(el.text.strip())
                except ValueError:
                    pass
            elif tag == "LastModified" and el.text:
                lastmod = el.text.strip()
        name = key[len(prefix):] if (prefix and key.startswith(prefix)) else key.rsplit("/", 1)[-1]
        if "/" in name:
            continue
        if name.endswith((".tar.gz", ".tgz")) and SAFE_FILENAME_RE.match(name):
            items.append({"name": name, "key": key, "size": size, "last_modified": lastmod})
    items.sort(key=_backup_sort_key, reverse=True)
    return items


# ==================== HIGH-LEVEL OPERATIONS ====================

def test_remote_backup(override_patch: dict = None) -> dict:
    """Test connectivity & credentials against the configured (or unsaved form) remote storage."""
    cfg = _normalize_and_merge_config(override_patch or {}, base_cfg=load_remote_backup_config())
    _validate_provider_fields(cfg)
    prov = cfg["provider"]
    verify = cfg["tls_verify"]

    if prov == "webdav":
        hdrs = _webdav_headers(cfg)
        hdrs["Depth"] = "0"
        st, _, _ = _http_request("PROPFIND", cfg["webdav_url"], headers=hdrs, tls_verify=verify, timeout=20)
        if st in (405, 501):
            st, _, _ = _http_request("OPTIONS", cfg["webdav_url"], headers=_webdav_headers(cfg), tls_verify=verify, timeout=20)
        if st in (200, 204, 207):
            return {"ok": True, "status": st, "message": f"WebDAV connection OK (HTTP {st})."}
        if st == 404:
            return {"ok": True, "status": st, "message": "WebDAV reachable (directory does not exist yet; will auto-create on backup)."}
        raise RuntimeError(f"WebDAV connection failed (HTTP {st}). Check URL and credentials.")

    if prov == "s3":
        url, hdrs = _sign_s3_v4(
            "GET",
            cfg["s3_endpoint"],
            cfg["s3_bucket"],
            "",
            cfg["s3_access_key"],
            cfg["s3_secret_key"],
            region=cfg["s3_region"],
            query_params={"list-type": "2", "max-keys": "1", "prefix": cfg["s3_prefix"]},
        )
        st, _, body = _http_request("GET", url, headers=hdrs, tls_verify=verify, timeout=20)
        if 200 <= st < 300:
            return {"ok": True, "status": st, "message": f"Cloudflare R2 / S3 bucket '{cfg['s3_bucket']}' accessible (HTTP {st})."}
        snippet = body.decode("utf-8", errors="ignore")[:180].strip()
        raise RuntimeError(f"S3 / R2 check failed (HTTP {st}): {snippet}")

    if prov == "rsync":
        remote_dir = _rsync_remote_dir(cfg["rsync_target"])
        r = _run_rsync(_rsync_cmd(cfg, ["--list-only", "--timeout=20"]) + [remote_dir], timeout=25)
        if r.returncode == 0:
            return {"ok": True, "status": 0, "message": f"rsync target reachable ({cfg['rsync_target']})."}
        err = (r.stderr or r.stdout or "").strip()
        low = err.lower()
        if "no such file" in low or "change_dir" in low or "chdir" in low:
            return {"ok": True, "status": 404, "message": f"rsync target reachable — remote directory not present yet (will be created on first backup): {cfg['rsync_target']}"}
        raise RuntimeError(f"rsync check failed: {err[:200] or 'unknown error'}")

    # Custom HTTP storage
    hdrs = _custom_http_headers(cfg)
    st, _, _ = _http_request("HEAD", cfg["http_url"], headers=hdrs, tls_verify=verify, timeout=20)
    if st in (405, 501):
        st, _, _ = _http_request("OPTIONS", cfg["http_url"], headers=hdrs, tls_verify=verify, timeout=20)
    if st in (401, 403):
        raise RuntimeError(f"HTTP storage authentication rejected (HTTP {st}).")
    if 200 <= st < 400 or st == 404:
        return {"ok": True, "status": st, "message": f"HTTP storage reachable (HTTP {st})."}
    raise RuntimeError(f"HTTP storage check failed (HTTP {st}).")


def list_remote_backups() -> dict:
    """List remote `.tar.gz` backups for WebDAV, S3/R2, or rsync."""
    cfg = load_remote_backup_config()
    _validate_provider_fields(cfg)
    prov = cfg["provider"]
    verify = cfg["tls_verify"]

    if prov == "webdav":
        hdrs = _webdav_headers(cfg)
        hdrs["Depth"] = "1"
        st, _, body = _http_request("PROPFIND", cfg["webdav_url"], headers=hdrs, tls_verify=verify, timeout=25)
        if st == 404:
            return {"ok": True, "provider": prov, "items": []}
        if st not in (200, 207):
            raise RuntimeError(f"WebDAV PROPFIND failed (HTTP {st}).")
        return {"ok": True, "provider": prov, "items": _parse_webdav_propfind(body)}

    if prov == "s3":
        url, hdrs = _sign_s3_v4(
            "GET",
            cfg["s3_endpoint"],
            cfg["s3_bucket"],
            "",
            cfg["s3_access_key"],
            cfg["s3_secret_key"],
            region=cfg["s3_region"],
            query_params={"list-type": "2", "prefix": cfg["s3_prefix"]},
        )
        st, _, body = _http_request("GET", url, headers=hdrs, tls_verify=verify, timeout=25)
        if not (200 <= st < 300):
            raise RuntimeError(f"S3 / R2 list failed (HTTP {st}).")
        return {"ok": True, "provider": prov, "items": _parse_s3_list_v2(body, cfg["s3_prefix"])}

    if prov == "rsync":
        remote_dir = _rsync_remote_dir(cfg["rsync_target"])
        r = _run_rsync(_rsync_cmd(cfg, ["--list-only", "--timeout=25"]) + [remote_dir], timeout=30)
        if r.returncode != 0:
            err = (r.stderr or r.stdout or "").strip()
            low = err.lower()
            if "no such file" in low or "change_dir" in low or "chdir" in low:
                return {
                    "ok": True,
                    "provider": prov,
                    "items": [],
                    "message_key": "rb_list_dir_missing",
                    "params": {"target": cfg["rsync_target"]},
                    "message": f"Remote directory not present yet ({cfg['rsync_target']}).",
                }
            raise RuntimeError(f"rsync list failed: {err[:200] or 'unknown error'}")
        return {"ok": True, "provider": prov, "items": _parse_rsync_list(r.stdout)}

    return {
        "ok": True,
        "provider": prov,
        "items": [],
        "message_key": "rb_list_http_unsupported",
        "params": {},
        "message": "Custom HTTP storage does not support directory listing; enter a backup filename or full URL to restore.",
    }


def _prune_old_backups(cfg: dict) -> int:
    keep = int(cfg.get("keep_count", 0))
    if keep <= 0 or cfg.get("filename_mode") != "timestamped" or cfg["provider"] in ("http", "rsync"):
        return 0
    try:
        items = list_remote_backups().get("items") or []
    except Exception:
        return 0
    # Audit A-04/OP-01: only ever delete THIS host's timestamped snapshots
    # (`state-<safe_host>-YYYYMMDD-HHMMSS.tar.gz`). Other hosts' backups, `fixed`
    # mode files and manually dropped-in archives share the directory and must
    # be preserved unconditionally.
    local_ts_re = re.compile(
        r"^" + re.escape(f"state-{_safe_hostname()}-") + r"\d{8}-\d{6}\.tar\.gz$"
    )
    items = [it for it in items if local_ts_re.match(str(it.get("name") or ""))]
    to_del = items[keep:]
    pruned = 0
    verify = cfg["tls_verify"]
    for it in to_del:
        fname = it["name"]
        try:
            if cfg["provider"] == "webdav":
                hdrs = _webdav_headers(cfg)
                st, _, _ = _http_request("DELETE", _join_url_file(cfg["webdav_url"], fname), headers=hdrs, tls_verify=verify, timeout=15)
                _http_request("DELETE", _join_url_file(cfg["webdav_url"], fname + ".sha256"), headers=hdrs, tls_verify=verify, timeout=10)
                if 200 <= st < 300 or st == 204:
                    pruned += 1
            elif cfg["provider"] == "s3":
                for suffix in ("", ".sha256"):
                    k = cfg["s3_prefix"] + fname + suffix
                    u, h = _sign_s3_v4("DELETE", cfg["s3_endpoint"], cfg["s3_bucket"], k, cfg["s3_access_key"], cfg["s3_secret_key"], region=cfg["s3_region"])
                    st, _, _ = _http_request("DELETE", u, headers=h, tls_verify=verify, timeout=15)
                    if suffix == "" and (200 <= st < 300 or st == 204):
                        pruned += 1
        except Exception:
            continue
    return pruned


def generate_rsync_ssh_key() -> dict:
    """Audit E-14 (was P3-8): one-click dedicated ed25519 keypair for rsync SSH.

    Writes to the Tier-1-persisted /etc/appliance/rsync-ssh/ (0700/0600) so the
    key survives reboots; the .pub content is returned for the user to append
    to the remote host's authorized_keys. Refuses to clobber an existing key.
    """
    RSYNC_SSH_DIR.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(RSYNC_SSH_DIR, 0o700)
    except OSError:
        pass
    priv = RSYNC_SSH_DIR / "id_ed25519"
    if priv.exists():
        raise ValueError(
            f"SSH key already exists at {priv} — keep it, or remove it manually before generating a new one."
        )
    r = _run(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-C", f"appliance-rsync@{socket.gethostname() or 'appliance'}", "-f", str(priv)],
        timeout=15,
    )
    if r.returncode != 0:
        raise RuntimeError(f"ssh-keygen failed: {(r.stderr or r.stdout or '').strip()[:200] or 'unknown error'}")
    try:
        os.chmod(priv, 0o600)
    except OSError:
        pass
    pub_path = RSYNC_SSH_DIR / "id_ed25519.pub"
    pub = pub_path.read_text(encoding="utf-8").strip() if pub_path.is_file() else ""
    return {"ok": True, "private_key_path": str(priv), "public_key": pub}


def push_remote_backup(trigger: str = "manual") -> dict:
    """Build current Tier 1 state.tar.gz in RAM and upload it to the configured remote storage."""
    cfg = load_remote_backup_config()
    if not cfg.get("enabled"):
        raise ValueError("Remote backup is disabled. Enable and save settings first.")
    _validate_provider_fields(cfg)

    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    try:
        try:
            persistence_mgr.sync_credentials_shadow()
        except Exception:
            pass
        with persistence_mgr.config_lock():
            raw, sha_hex, files = persistence_mgr.build_tar_bytes("tier1")

        # Audit E-08 (was P2-5): optional openssl envelope encryption before push.
        # The .sha256 sidecar always hashes the FINAL (possibly encrypted) payload.
        if cfg.get("encrypt"):
            pw = str(cfg.get("encryption_passphrase") or "")
            if not pw:
                raise ValueError("Remote backup encryption is enabled but no passphrase is set.")
            raw = backup_crypto.encrypt_bytes(raw, pw)
            sha_hex = hashlib.sha256(raw).hexdigest()

        filename = _backup_filename(cfg)
        sha_body = f"{sha_hex}  {filename}\n".encode("utf-8")
        prov = cfg["provider"]
        verify = cfg["tls_verify"]

        if prov == "webdav":
            hdrs = _webdav_headers(cfg)
            target = _join_url_file(cfg["webdav_url"], filename)
            put_hdrs = dict(hdrs)
            put_hdrs["Content-Type"] = "application/gzip"
            st, _, body = _http_request("PUT", target, headers=put_hdrs, body=raw, tls_verify=verify, timeout=60)
            if st in (404, 409):
                # Auto-create target WebDAV collection and retry once
                _http_request("MKCOL", cfg["webdav_url"].rstrip("/") + "/", headers=hdrs, tls_verify=verify, timeout=15)
                st, _, body = _http_request("PUT", target, headers=put_hdrs, body=raw, tls_verify=verify, timeout=60)
            if not (200 <= st < 300):
                raise RuntimeError(f"WebDAV PUT failed (HTTP {st}): {body.decode('utf-8', errors='ignore')[:160]}")
            # Best-effort .sha256 sidecar
            try:
                sh_hdrs = dict(hdrs)
                sh_hdrs["Content-Type"] = "text/plain; charset=utf-8"
                _http_request("PUT", _join_url_file(cfg["webdav_url"], filename + ".sha256"), headers=sh_hdrs, body=sha_body, tls_verify=verify, timeout=20)
            except Exception:
                pass
            remote_ref = target

        elif prov == "s3":
            obj_key = cfg["s3_prefix"] + filename
            url, hdrs = _sign_s3_v4(
                "PUT",
                cfg["s3_endpoint"],
                cfg["s3_bucket"],
                obj_key,
                cfg["s3_access_key"],
                cfg["s3_secret_key"],
                region=cfg["s3_region"],
                body=raw,
                extra_headers={"Content-Type": "application/gzip"},
            )
            st, _, body = _http_request("PUT", url, headers=hdrs, body=raw, tls_verify=verify, timeout=60)
            if not (200 <= st < 300):
                raise RuntimeError(f"S3 / R2 PUT failed (HTTP {st}): {body.decode('utf-8', errors='ignore')[:180]}")
            try:
                su, sh = _sign_s3_v4(
                    "PUT",
                    cfg["s3_endpoint"],
                    cfg["s3_bucket"],
                    obj_key + ".sha256",
                    cfg["s3_access_key"],
                    cfg["s3_secret_key"],
                    region=cfg["s3_region"],
                    body=sha_body,
                    extra_headers={"Content-Type": "text/plain; charset=utf-8"},
                )
                _http_request("PUT", su, headers=sh, body=sha_body, tls_verify=verify, timeout=20)
            except Exception:
                pass
            remote_ref = f"s3://{cfg['s3_bucket']}/{obj_key}"

        elif prov == "rsync":
            remote_dir = _rsync_remote_dir(cfg["rsync_target"])
            work = RSYNC_WORK_DIR
            work.mkdir(parents=True, exist_ok=True)
            # Stage under the REAL filename inside a per-push temp dir so the remote
            # object lands at remote_dir/filename (not .push-filename) and concurrent
            # pushes never collide on shared temp names.
            stage = Path(tempfile.mkdtemp(prefix="push-", dir=str(work)))
            tmp_tar = stage / filename
            tmp_sha = stage / (filename + ".sha256")
            try:
                tmp_tar.write_bytes(raw)
                os.chmod(tmp_tar, 0o600)
                tmp_sha.write_bytes(sha_body)
                os.chmod(tmp_sha, 0o600)
                # --mkpath needs rsync >= 3.2.3 on the remote; retry once without it on failure.
                r = _run_rsync(_rsync_cmd(cfg, ["--times", "--timeout=120", "--mkpath"]) + [str(tmp_tar), remote_dir], timeout=120)
                if r.returncode != 0 and "mkpath" in (r.stderr or "").lower():
                    r = _run_rsync(_rsync_cmd(cfg, ["--times", "--timeout=120"]) + [str(tmp_tar), remote_dir], timeout=120)
                if r.returncode != 0:
                    raise RuntimeError(f"rsync push failed: {(r.stderr or r.stdout).strip()[:200] or 'unknown error'}")
                try:
                    _run_rsync(_rsync_cmd(cfg, ["--times", "--timeout=60"]) + [str(tmp_sha), remote_dir], timeout=60)
                except Exception:
                    pass  # sidecar is best-effort
                remote_ref = remote_dir + filename
            finally:
                for _p in (tmp_tar, tmp_sha):
                    try:
                        _p.unlink()
                    except OSError:
                        pass
                try:
                    stage.rmdir()
                except OSError:
                    pass

        else:
            # Custom HTTP storage
            base = cfg["http_url"]
            target = _join_url_file(base, filename) if base.endswith("/") else base
            hdrs = _custom_http_headers(cfg)
            hdrs["X-Backup-SHA256"] = sha_hex
            hdrs["X-Backup-Filename"] = filename
            hdrs["X-Backup-Hostname"] = socket.gethostname() or "debian-kvm"
            if cfg["http_method"] == "POST" and cfg["http_body_mode"] == "multipart":
                payload, ctype = _build_multipart_body(cfg.get("http_field_name") or "file", filename, raw)
                hdrs["Content-Type"] = ctype
            else:
                payload = raw
                hdrs["Content-Type"] = "application/gzip"
            st, _, body = _http_request(cfg["http_method"], target, headers=hdrs, body=payload, tls_verify=verify, timeout=60)
            if not (200 <= st < 300):
                raise RuntimeError(f"HTTP {cfg['http_method']} failed (HTTP {st}): {body.decode('utf-8', errors='ignore')[:180]}")
            remote_ref = target

        pruned = _prune_old_backups(cfg)
        msg = (
            f"Uploaded {filename} ({len(raw) // 1024} KiB, {len(files)} files) to {prov.upper()}"
            + (f"; pruned {pruned} old backup(s)." if pruned else ".")
        )
        res = {
            "ok": True,
            "provider": prov,
            "filename": filename,
            "remote_ref": remote_ref,
            "size": len(raw),
            "file_count": len(files),
            "sha256": sha_hex,
            "pruned": pruned,
            "ran_at": now_iso,
            "trigger": trigger,
            "message": msg,
        }
        _write_last_run(res)
        return res
    except Exception as exc:
        _write_last_run({"ok": False, "provider": cfg.get("provider"), "ran_at": now_iso, "trigger": trigger, "error": str(exc)})
        # M2: best-effort proactive alert push (cooldown-guarded); wrapped so
        # alert failures can never affect the original exception propagation.
        try:
            import alerts_mgr
            alerts_mgr.emit_alert_best_effort(
                "backup_failed",
                f"Remote backup push failed ({cfg.get('provider', '?')})",
                str(exc)[:300],
                severity="error",
            )
        except Exception:
            pass
        raise


def _download_remote_backup_bytes(cfg: dict, filename: str) -> tuple:
    """Download the remote backup object's bytes WITHOUT touching local state.

    Shared by restore_remote_backup() (which stages the result to USB) and
    dry_run_remote_backup() (RAM-only verification) — single implementation.
    Returns (raw_bytes, source) where `source` is the backup filename or the
    resolved URL/target actually used. Raises ValueError for bad input and
    RuntimeError for transport failures.
    """
    prov = cfg["provider"]
    verify = cfg["tls_verify"]
    target_name = str(filename or "").strip()
    url = ""

    if prov == "webdav":
        if not target_name or not SAFE_FILENAME_RE.match(target_name):
            raise ValueError("Valid backup filename is required for WebDAV restore.")
        url = _join_url_file(cfg["webdav_url"], target_name)
        st, _, raw = _http_request("GET", url, headers=_webdav_headers(cfg), tls_verify=verify, timeout=60, max_resp_bytes=persistence_mgr.MAX_STATE_UPLOAD_BYTES)
        if not (200 <= st < 300):
            raise RuntimeError(f"WebDAV GET failed (HTTP {st}).")
    elif prov == "s3":
        if not target_name or not SAFE_FILENAME_RE.match(target_name):
            raise ValueError("Valid backup filename is required for S3 / R2 restore.")
        key = cfg["s3_prefix"] + target_name
        url, hdrs = _sign_s3_v4("GET", cfg["s3_endpoint"], cfg["s3_bucket"], key, cfg["s3_access_key"], cfg["s3_secret_key"], region=cfg["s3_region"])
        st, _, raw = _http_request("GET", url, headers=hdrs, tls_verify=verify, timeout=60, max_resp_bytes=persistence_mgr.MAX_STATE_UPLOAD_BYTES)
        if not (200 <= st < 300):
            raise RuntimeError(f"S3 / R2 GET failed (HTTP {st}).")
    elif prov == "rsync":
        # Validate/construct the remote URL FIRST (never derive local names from raw
        # input), then stage into a NamedTemporaryFile with --max-size so an
        # oversized remote object can never fill the /run tmpfs before we reject it.
        if not isinstance(target_name, str) or not target_name.strip():
            raise ValueError("Valid backup filename (or full rsync:// URL) is required for rsync restore.")
        target_name = target_name.strip()
        if target_name.startswith("rsync://"):
            url = _validate_rsync_target(target_name)
        else:
            if not SAFE_FILENAME_RE.match(target_name):
                raise ValueError("Valid backup filename (or full rsync:// URL) is required for rsync restore.")
            url = _rsync_remote_dir(cfg["rsync_target"]) + target_name
        work = RSYNC_WORK_DIR
        work.mkdir(parents=True, exist_ok=True)
        # Audit R-02: do NOT pre-create the destination with mkstemp() — a
        # 0-byte target + --max-size makes rsync skip the transfer SILENTLY
        # (exit 0, no output) and we would feed b"" to the tar validator.
        stage = Path(tempfile.mkdtemp(prefix="restore-", dir=str(work)))
        tmp = stage / "state.tar.gz"
        try:
            cmd = _rsync_cmd(cfg, ["--times", "--timeout=120", f"--max-size={persistence_mgr.MAX_STATE_UPLOAD_BYTES}"], target_override=url) + [url, str(tmp)]
            r = _run_rsync(cmd, timeout=150)
            if r.returncode != 0:
                raise RuntimeError(f"rsync restore failed: {(r.stderr or r.stdout).strip()[:200] or 'unknown error'}")
            if not tmp.is_file() or tmp.stat().st_size == 0:
                raise ValueError(
                    f"Remote backup is empty or exceeds the {persistence_mgr.MAX_STATE_UPLOAD_BYTES} byte limit (rsync skipped it).")
            size = tmp.stat().st_size
            # Audit V-07: defence-in-depth re-check (rsync --max-size already
            # caps the transfer; never trust a single guard).
            if size > persistence_mgr.MAX_STATE_UPLOAD_BYTES:
                raise ValueError(f"Remote backup too large ({size} bytes > {persistence_mgr.MAX_STATE_UPLOAD_BYTES} bytes).")
            raw = tmp.read_bytes()
        finally:
            shutil.rmtree(stage, ignore_errors=True)
    else:
        if target_name.startswith(("http://", "https://")):
            url = _validate_http_url(target_name, "Restore URL")
        elif target_name and cfg["http_url"].endswith("/"):
            if not SAFE_FILENAME_RE.match(target_name):
                raise ValueError("Invalid backup filename.")
            url = _join_url_file(cfg["http_url"], target_name)
        else:
            url = cfg["http_url"]
        st, _, raw = _http_request("GET", url, headers=_custom_http_headers(cfg), tls_verify=verify, timeout=60, max_resp_bytes=persistence_mgr.MAX_STATE_UPLOAD_BYTES)
        if not (200 <= st < 300):
            raise RuntimeError(f"HTTP GET failed (HTTP {st}).")

    return raw, (target_name or url)


def restore_remote_backup(filename: str = "") -> dict:
    """Download a remote `state.tar.gz` backup, validate it in RAM, and atomically stage to USB."""
    cfg = load_remote_backup_config()
    _validate_provider_fields(cfg)
    raw, source = _download_remote_backup_bytes(cfg, filename)

    # Audit E-08 / M1: auto-detect the openssl envelope (APPLNC1 legacy or
    # APPLNC2 Encrypt-then-MAC) and decrypt before validating/staging.
    if backup_crypto.is_encrypted(raw):
        pw = str(cfg.get("encryption_passphrase") or "")
        if not pw:
            raise ValueError("Remote backup is encrypted (openssl AES-256) but no encryption_passphrase is configured.")
        raw = backup_crypto.decrypt_bytes(raw, pw)

    imp = pm_backup_stream.import_state_bytes(raw)
    imp["source"] = source
    imp["message"] = f"Downloaded & staged remote backup ({imp['file_count']} files) to {imp['device']}. Reboot to activate."
    return imp


def dry_run_remote_backup(filename: str = "", passphrase: str = "") -> dict:
    """M1: lossless 'verify (dry-run)' of a remote backup — download, decrypt
    (with EtM verification for APPLNC2) and validate the archive entirely in RAM.

    Never mounts USB, never takes appliance_lock(), never calls
    import_state_bytes() and never modifies local state. The explicit
    `passphrase` wins over the configured one; APPLNC1 legacy envelopes carry
    no MAC and are flagged in `warnings`. Decryption/archive-validation
    failures raise ValueError (route maps them to HTTP 400); transport
    failures raise RuntimeError (HTTP 500).
    """
    cfg = load_remote_backup_config()
    _validate_provider_fields(cfg)
    prov = cfg["provider"]

    raw, source = _download_remote_backup_bytes(cfg, filename)
    download_bytes = len(raw)
    sha_hex = hashlib.sha256(raw).hexdigest()

    env = backup_crypto.inspect_envelope(raw)
    encrypted = bool(env["encrypted"])
    envelope_version = int(env["version"])
    mac_verified = False
    warnings = []
    if encrypted:
        pw = str(passphrase or "").strip() or str(cfg.get("encryption_passphrase") or "")
        if not pw:
            raise ValueError(
                "Remote backup is encrypted (openssl AES-256) but no passphrase was provided "
                "(enter one, or configure encryption_passphrase in the backup settings)."
            )
        try:
            raw = backup_crypto.decrypt_bytes(raw, pw)
        except ValueError:
            raise
        except Exception as exc:
            raise ValueError(f"Decryption failed: {exc}") from exc
        if envelope_version == 2:
            # decrypt_bytes verified the EtM tag before decrypting.
            mac_verified = True
        else:
            warnings.append(
                "Legacy APPLNC1 envelope carries no MAC — ciphertext integrity is not authenticated."
            )

    info = persistence_mgr.validate_tar_bytes(raw)

    # Enumerate archive members (already bounds-validated above) for the report.
    entries = []
    total_uncompressed = 0
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
        for member in tf:
            if member.size < 0:
                raise ValueError(f"Invalid negative member size in archive: {member.name}")
            total_uncompressed += member.size
            if member.isfile():
                entries.append({"name": member.name, "size": member.size})

    return {
        "ok": True,
        "provider": prov,
        "source": source,
        "download_bytes": download_bytes,
        "sha256": sha_hex,
        "encrypted": encrypted,
        "envelope_version": envelope_version,
        "mac_verified": mac_verified,
        "file_count": info["file_count"],
        "uncompressed_bytes": total_uncompressed,
        "sample_files": entries[:20],
        "warnings": warnings,
        "message": (
            f"Dry-run verified '{source}': {info['file_count']} allowlisted file(s), "
            f"{total_uncompressed} bytes uncompressed"
            + (", APPLNC2 Encrypt-then-MAC verified" if mac_verified else "")
            + " — no local changes were made."
        ),
    }
