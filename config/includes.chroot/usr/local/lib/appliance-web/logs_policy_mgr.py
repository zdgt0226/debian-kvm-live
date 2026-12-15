"""
Global volatile journald budget & per-service isolated LogNamespace manager (v4.7).

Design goals (zero USB wear, RAM-only logs):
  - systemd-journald ALWAYS runs with ``Storage=volatile`` (journals live in
    /run/log/journal and are wiped on reboot; nothing is ever persisted to USB).
  - A single global RAM budget caps the default journal (RuntimeMaxUse /
    RuntimeMaxFileSize / RuntimeMaxFiles / MaxFileSec / MaxRetentionSec).
  - Each managed service can be moved into its own isolated journal namespace
    via ``LogNamespace=app-<key>`` drop-ins plus a generated
    ``/etc/systemd/journald@<ns>.conf`` instance config, so one chatty unit
    can never evict another unit's logs from the shared RAM budget.
  - The per-service rule set is persisted to /etc/appliance/log-policy.json
    (Tier 1 manifest) and reconciled into systemd unit drop-ins atomically;
    appliance-apply-credentials.sh re-applies it on every boot before
    journald starts.

Pure stdlib; every systemd/journalctl probe degrades gracefully when systemd
is unavailable (tests, chroot builds).
"""

import json
import os
import subprocess
from pathlib import Path

import persistence_mgr


# ---------------------------------------------------------------- constants
LOG_POLICY_FILE = Path("/etc/appliance/log-policy.json")

JOURNALD_VOLATILE_CONF = Path("/etc/systemd/journald.conf.d/volatile.conf")

ETC_SYSTEMD_DIR = Path("/etc/systemd")

SYSTEMD_UNIT_DIR = Path("/etc/systemd/system")

RUN_JOURNAL_DIR = Path("/run/log/journal")

MACHINE_ID_FILE = Path("/etc/machine-id")

# Hard ceiling for global + all enabled per-service RuntimeMaxUse budgets.
MAX_TOTAL_LOG_BUDGET_MB = 256

# Ordered registry of services eligible for isolated LogNamespace budgets.
# defaults = (max_size_mb, shard_size_mb, max_shards)
MANAGED_LOG_SERVICES = {
    "sing-box": {"unit": "sing-box.service", "namespace": "app-sing-box", "defaults": (16, 2, 8)},
    "mirage-rs": {"unit": "mirage-rs.service", "namespace": "app-mirage-rs", "defaults": (16, 2, 8)},
    "appliance-web": {"unit": "appliance-web.service", "namespace": "app-web", "defaults": (8, 2, 6)},
    "appliance-smart-select": {"unit": "appliance-smart-select.service", "namespace": "app-smart-select", "defaults": (8, 2, 6)},
    "bird": {"unit": "bird.service", "namespace": "app-bird", "defaults": (8, 2, 6)},
    "libvirtd": {"unit": "libvirtd.service", "namespace": "app-libvirtd", "defaults": (8, 2, 6)},
    "nftables": {"unit": "nftables.service", "namespace": "app-nftables", "defaults": (4, 1, 4)},
    "networkd": {"unit": "systemd-networkd.service", "namespace": "app-networkd", "defaults": (4, 1, 4)},
    "ssh": {"unit": "ssh.service", "namespace": "app-ssh", "defaults": (4, 1, 4)},
}

ALLOWED_ROTATE_INTERVALS = ("", "1h", "6h", "12h", "1day", "7day")

ALLOWED_RETENTIONS = ("", "6h", "12h", "1day", "3day", "7day", "14day")

ALLOWED_LOG_LEVELS = ("debug", "info", "notice", "warning", "err")

_MANAGED_NAMESPACES = frozenset(v["namespace"] for v in MANAGED_LOG_SERVICES.values())

_EMPTY_USAGE = {
    "archived_shards": 0,
    "active_shards": 0,
    "total_shards": 0,
    "used_bytes": 0,
    "logical_bytes": 0,
    "oldest_ts": 0,
    "newest_ts": 0,
}

_HEX_CHARS = frozenset("0123456789abcdefABCDEF")


# ---------------------------------------------------------------- policy model
def default_log_policy() -> dict:
    return {
        "schema_version": 1,
        "global": {
            "max_size_mb": 24,
            "shard_size_mb": 4,
            "max_shards": 16,
            "rotate_interval": "",
            "retention": "",
            "max_level": "info",
            "compress": True,
        },
        "services": {},
    }


def _require_int(val, field, lo, hi):
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"{field} must be an integer.")
    if val < lo or val > hi:
        raise ValueError(f"{field} must be between {lo} and {hi}.")
    return val


def _require_bool(val, field, default):
    if val is None:
        return default
    if not isinstance(val, bool):
        raise ValueError(f"{field} must be a boolean.")
    return val


def _require_choice(val, field, allowed, default):
    if val is None:
        return default
    if val not in allowed:
        raise ValueError(f"{field} must be one of: {', '.join(repr(a) for a in allowed if a) or '(empty)'}")
    return val


def _validate_global(g_raw: dict) -> dict:
    if not isinstance(g_raw, dict):
        raise ValueError("'global' must be an object.")
    d = default_log_policy()["global"]
    g = {}
    g["max_size_mb"] = _require_int(g_raw.get("max_size_mb", d["max_size_mb"]), "global.max_size_mb", 4, 128)
    g["shard_size_mb"] = _require_int(g_raw.get("shard_size_mb", d["shard_size_mb"]), "global.shard_size_mb", 1, 32)
    if g["shard_size_mb"] > g["max_size_mb"]:
        raise ValueError("global.shard_size_mb must be <= global.max_size_mb.")
    g["max_shards"] = _require_int(g_raw.get("max_shards", d["max_shards"]), "global.max_shards", 2, 100)
    g["rotate_interval"] = _require_choice(g_raw.get("rotate_interval"), "global.rotate_interval",
                                           ALLOWED_ROTATE_INTERVALS, d["rotate_interval"])
    g["retention"] = _require_choice(g_raw.get("retention"), "global.retention",
                                     ALLOWED_RETENTIONS, d["retention"])
    g["max_level"] = _require_choice(g_raw.get("max_level"), "global.max_level",
                                     ALLOWED_LOG_LEVELS, d["max_level"])
    g["compress"] = _require_bool(g_raw.get("compress"), "global.compress", d["compress"])
    return g


def _validate_service_rule(key: str, spec: dict, raw_rule) -> dict:
    if not isinstance(raw_rule, dict):
        raise ValueError(f"services.{key} must be an object.")
    d_max, d_shard, d_shards = spec["defaults"]
    rule = {"enabled": _require_bool(raw_rule.get("enabled"), f"services.{key}.enabled", False)}
    rule["max_size_mb"] = _require_int(raw_rule.get("max_size_mb", d_max),
                                       f"services.{key}.max_size_mb", 2, 64)
    rule["shard_size_mb"] = _require_int(raw_rule.get("shard_size_mb", d_shard),
                                         f"services.{key}.shard_size_mb", 1, 16)
    if rule["shard_size_mb"] > rule["max_size_mb"]:
        raise ValueError(f"services.{key}.shard_size_mb must be <= services.{key}.max_size_mb.")
    rule["max_shards"] = _require_int(raw_rule.get("max_shards", d_shards),
                                      f"services.{key}.max_shards", 2, 50)
    rule["rotate_interval"] = _require_choice(raw_rule.get("rotate_interval"),
                                              f"services.{key}.rotate_interval",
                                              ALLOWED_ROTATE_INTERVALS, "")
    rule["retention"] = _require_choice(raw_rule.get("retention"),
                                        f"services.{key}.retention",
                                        ALLOWED_RETENTIONS, "")
    rule["max_level"] = _require_choice(raw_rule.get("max_level"),
                                        f"services.{key}.max_level",
                                        ALLOWED_LOG_LEVELS, "info")
    rule["compress"] = _require_bool(raw_rule.get("compress"), f"services.{key}.compress", True)
    return rule


def validate_log_policy(raw: dict) -> dict:
    """Normalize + strictly validate a raw policy payload. Raises ValueError."""
    if not isinstance(raw, dict):
        raise ValueError("Log policy must be a JSON object.")
    g = _validate_global(raw.get("global") if raw.get("global") is not None else {})
    s_raw = raw.get("services")
    if s_raw is None:
        s_raw = {}
    if not isinstance(s_raw, dict):
        raise ValueError("'services' must be an object.")
    for key in s_raw:
        if key not in MANAGED_LOG_SERVICES:
            raise ValueError(f"Unknown managed log service: {key}")
    services = {}
    for key, spec in MANAGED_LOG_SERVICES.items():
        if key in s_raw:
            services[key] = _validate_service_rule(key, spec, s_raw[key])
    total = g["max_size_mb"] + sum(r["max_size_mb"] for r in services.values() if r["enabled"])
    if total > MAX_TOTAL_LOG_BUDGET_MB:
        raise ValueError(
            f"Total RAM log budget {total} MB exceeds the {MAX_TOTAL_LOG_BUDGET_MB} MB cap."
        )
    return {"schema_version": 1, "global": g, "services": services}


def load_log_policy() -> dict:
    """Read the persisted policy; fall back to defaults on missing/corrupt/tampered files."""
    try:
        raw = json.loads(LOG_POLICY_FILE.read_text(encoding="utf-8"))
    except Exception:
        return default_log_policy()
    try:
        return validate_log_policy(raw)
    except Exception:
        return default_log_policy()


# ---------------------------------------------------------------- file rendering
def render_journald_conf(rule: dict, comment: str = "") -> str:
    """Render a [Journal] drop-in. Storage=volatile is unconditional (RAM-only)."""
    lines = []
    if comment:
        lines.append(f"# {comment}")
    lines.append("[Journal]")
    lines.append("Storage=volatile")
    lines.append(f"RuntimeMaxUse={int(rule.get('max_size_mb') or 1)}M")
    lines.append(f"RuntimeMaxFileSize={int(rule.get('shard_size_mb') or 1)}M")
    lines.append(f"RuntimeMaxFiles={int(rule.get('max_shards') or 2)}")
    lines.append(f"MaxFileSec={rule.get('rotate_interval') or '0'}")
    lines.append(f"MaxRetentionSec={rule.get('retention') or '0'}")
    lines.append(f"MaxLevelStore={rule.get('max_level') or 'info'}")
    lines.append(f"Compress={'yes' if rule.get('compress', True) else 'no'}")
    return "\n".join(lines) + "\n"


def _write_text_atomic(path: Path, text: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def apply_log_policy_files_only(policy: dict = None) -> dict:
    """Materialize the volatile journald global conf + per-service LogNamespace
    instance confs and unit drop-ins. Enabled services get files; disabled or
    absent services have their files removed (and empty .d dirs pruned)."""
    if policy is None:
        policy = load_log_policy()
    if not isinstance(policy, dict):
        raise ValueError("Log policy must be an object.")
    g = policy.get("global")
    if not isinstance(g, dict):
        g = default_log_policy()["global"]
    written = []
    removed = []

    _write_text_atomic(
        JOURNALD_VOLATILE_CONF,
        render_journald_conf(g, "Appliance global volatile journald budget (RAM-only, zero USB wear)"),
    )
    written.append(str(JOURNALD_VOLATILE_CONF))

    services = policy.get("services") if isinstance(policy.get("services"), dict) else {}
    for key, spec in MANAGED_LOG_SERVICES.items():
        rule = services.get(key) if isinstance(services.get(key), dict) else {}
        ns_conf = ETC_SYSTEMD_DIR / f"journald@{spec['namespace']}.conf"
        unit_d = SYSTEMD_UNIT_DIR / f"{spec['unit']}.d"
        dropin = unit_d / "90-appliance-log-policy.conf"
        if rule.get("enabled"):
            _write_text_atomic(
                ns_conf,
                render_journald_conf(rule, f"Appliance isolated journald namespace for {key}"),
            )
            written.append(str(ns_conf))
            _write_text_atomic(dropin, f"[Service]\nLogNamespace={spec['namespace']}\n")
            written.append(str(dropin))
        else:
            for stale in (ns_conf, dropin):
                try:
                    stale.unlink()
                    removed.append(str(stale))
                except FileNotFoundError:
                    pass
                except OSError:
                    pass
            try:
                unit_d.rmdir()  # only succeeds when the directory is empty
                removed.append(str(unit_d))
            except OSError:
                pass
    return {"written": written, "removed": removed}


# ---------------------------------------------------------------- RAM usage scan
def _is_machine_id_like(name: str) -> bool:
    return len(name) == 32 and all(c in _HEX_CHARS for c in name)


def scan_journal_ram_usage() -> dict:
    """Sum .journal shard usage under /run/log/journal, bucketed by namespace.
    Directory layout: <machine-id> -> default, <machine-id>.<ns> -> <ns>."""
    try:
        machine_id = MACHINE_ID_FILE.read_text(encoding="utf-8").strip()
    except Exception:
        machine_id = ""
    by_namespace = {}
    total_used = 0
    total_shards = 0
    per_dir = []  # (namespace, per-directory stats); merged below (several
    # <32hex> dirs can map to "default" when /etc/machine-id is unavailable)
    try:
        entries = sorted(RUN_JOURNAL_DIR.iterdir())
    except OSError:
        entries = []
    for d in entries:
        try:
            if not d.is_dir():
                continue
        except OSError:
            continue
        name = d.name
        ns = None
        if machine_id:
            if name == machine_id:
                ns = "default"
            elif name.startswith(machine_id + "."):
                ns = name[len(machine_id) + 1:]
        elif _is_machine_id_like(name):
            ns = "default"
        elif "." in name:
            head = name.split(".", 1)[0]
            if _is_machine_id_like(head):
                ns = name.split(".", 1)[1]
        if ns is None:
            continue
        entry = dict(_EMPTY_USAGE)
        oldest = None
        newest = None
        try:
            files = sorted(d.iterdir())
        except OSError:
            files = []
        for f in files:
            if not f.name.endswith(".journal"):
                continue
            try:
                st = f.stat()
            except OSError:
                continue
            entry["used_bytes"] += st.st_blocks * 512 if st.st_blocks > 0 else st.st_size
            entry["logical_bytes"] += st.st_size
            if "@" in f.name:
                entry["archived_shards"] += 1
            else:
                entry["active_shards"] += 1
            entry["total_shards"] += 1
            mtime = int(st.st_mtime)
            oldest = mtime if oldest is None or mtime < oldest else oldest
            newest = mtime if newest is None or mtime > newest else newest
        entry["oldest_ts"] = oldest or 0
        entry["newest_ts"] = newest or 0
        per_dir.append((ns, entry))
        total_used += entry["used_bytes"]
        total_shards += entry["total_shards"]
    for ns, entry in per_dir:
        agg = by_namespace.setdefault(ns, dict(_EMPTY_USAGE))
        agg["archived_shards"] += entry["archived_shards"]
        agg["active_shards"] += entry["active_shards"]
        agg["total_shards"] += entry["total_shards"]
        agg["used_bytes"] += entry["used_bytes"]
        agg["logical_bytes"] += entry["logical_bytes"]
        if entry["oldest_ts"]:
            agg["oldest_ts"] = entry["oldest_ts"] if not agg["oldest_ts"] else min(agg["oldest_ts"], entry["oldest_ts"])
        if entry["newest_ts"]:
            agg["newest_ts"] = max(agg["newest_ts"], entry["newest_ts"])
    return {"by_namespace": by_namespace, "total_used_bytes": total_used, "total_shards": total_shards}


def get_service_live_namespace(unit: str) -> dict:
    """Query the running unit's ActiveState + LogNamespace (graceful on error)."""
    out = {"active": False, "active_state": "", "live_namespace": ""}
    try:
        r = subprocess.run(
            ["systemctl", "show", unit, "-p", "ActiveState", "-p", "LogNamespace"],
            text=True, capture_output=True, timeout=3,
        )
    except Exception:
        return out
    if r.returncode != 0:
        return out
    for ln in (r.stdout or "").splitlines():
        if ln.startswith("ActiveState="):
            state = ln.split("=", 1)[1].strip()
            out["active_state"] = state
            out["active"] = state == "active"
        elif ln.startswith("LogNamespace="):
            out["live_namespace"] = ln.split("=", 1)[1].strip()
    return out


# ---------------------------------------------------------------- overview
def get_log_storage_overview() -> dict:
    """Policy + live RAM usage + per-unit namespace state in one payload."""
    policy = load_log_policy()
    usage = scan_journal_ram_usage()
    by_ns = usage.get("by_namespace") or {}
    services = []
    services_budget = 0
    isolated_count = 0
    for key, spec in MANAGED_LOG_SERVICES.items():
        rule = (policy.get("services") or {}).get(key) or {}
        enabled = bool(rule.get("enabled"))
        if enabled:
            services_budget += int(rule.get("max_size_mb") or 0)
        expected_ns = spec["namespace"] if enabled else ""
        live = get_service_live_namespace(spec["unit"])
        live_ns = live.get("live_namespace") or ""
        restart_pending = bool(live.get("active")) and live_ns != expected_ns
        if enabled and live_ns == spec["namespace"]:
            isolated_count += 1
        services.append({
            "key": key,
            "unit": spec["unit"],
            "namespace": spec["namespace"],
            "defaults": {
                "max_size_mb": spec["defaults"][0],
                "shard_size_mb": spec["defaults"][1],
                "max_shards": spec["defaults"][2],
            },
            "rule": rule,
            "usage": dict(by_ns.get(spec["namespace"]) or _EMPTY_USAGE),
            "live": {
                "active": bool(live.get("active")),
                "active_state": live.get("active_state") or "",
                "live_namespace": live_ns,
                "expected_namespace": expected_ns,
                "restart_pending": restart_pending,
            },
        })
    g = policy.get("global") or default_log_policy()["global"]
    g_budget = int(g.get("max_size_mb") or 0)
    summary = {
        "global_budget_mb": g_budget,
        "services_budget_mb": services_budget,
        "total_budget_mb": g_budget + services_budget,
        "max_budget_cap_mb": MAX_TOTAL_LOG_BUDGET_MB,
        "total_used_bytes": usage.get("total_used_bytes", 0),
        "total_shards": usage.get("total_shards", 0),
        "isolated_count": isolated_count,
        "storage_mode": "volatile",
    }
    return {
        "policy": policy,
        "global_usage": dict(by_ns.get("default") or _EMPTY_USAGE),
        "services": services,
        "summary": summary,
        "enums": {
            "rotate_intervals": list(ALLOWED_ROTATE_INTERVALS),
            "retentions": list(ALLOWED_RETENTIONS),
            "log_levels": list(ALLOWED_LOG_LEVELS),
        },
    }


# ---------------------------------------------------------------- save & apply
def _systemctl(args, timeout=10):
    try:
        return subprocess.run(["systemctl"] + list(args), text=True, capture_output=True, timeout=timeout)
    except Exception:
        return None


def _is_unit_active(unit: str) -> bool:
    r = _systemctl(["is-active", "--quiet", unit], timeout=5)
    return bool(r is not None and r.returncode == 0)


def save_and_apply_log_policy(raw: dict) -> dict:
    """Validate, persist atomically under the config lock, materialize systemd
    files, reload systemd and bounce the affected journald instances."""
    policy = validate_log_policy(raw)
    LOG_POLICY_FILE.parent.mkdir(parents=True, exist_ok=True)
    with persistence_mgr.config_lock():
        tmp = LOG_POLICY_FILE.with_name(f".{LOG_POLICY_FILE.name}.tmp")
        tmp.write_text(json.dumps(policy, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, LOG_POLICY_FILE)
    apply_log_policy_files_only(policy)
    _systemctl(["daemon-reload"])
    _systemctl(["restart", "systemd-journald.service"])
    for key, spec in MANAGED_LOG_SERVICES.items():
        rule = policy["services"].get(key) or {}
        ns_unit = f"systemd-journald@{spec['namespace']}.service"
        if not _is_unit_active(ns_unit):
            continue
        if rule.get("enabled"):
            _systemctl(["restart", ns_unit])
        else:
            _systemctl(["stop", ns_unit])
    overview = get_log_storage_overview()
    overview["saved"] = True
    overview["restart_pending_services"] = [
        s["key"] for s in overview["services"] if s["live"]["restart_pending"]
    ]
    return overview


# ---------------------------------------------------------------- maintenance
def _run_journalctl(args, timeout=15):
    try:
        r = subprocess.run(["journalctl"] + list(args), text=True, capture_output=True, timeout=timeout)
        return r.returncode, ((r.stdout or "") + (r.stderr or "")).strip()
    except Exception as exc:
        return 1, f"journalctl failed: {exc}"


def run_log_maintenance(target: str, action: str, value=None) -> dict:
    """Rotate / vacuum / clear journals for the default namespace, one managed
    namespace, or all namespaces currently present in RAM."""
    target = str(target or "").strip()
    action = str(action or "").strip()
    allowed_targets = {"default", "all"} | _MANAGED_NAMESPACES
    if target not in allowed_targets:
        raise ValueError(f"Unsupported log maintenance target: {target}")
    if action not in ("rotate", "vacuum_size", "vacuum_files", "clear"):
        raise ValueError(f"Unsupported log maintenance action: {action}")

    size_arg = ""
    files_arg = ""
    if action == "vacuum_size":
        try:
            mb = int(value)
        except (TypeError, ValueError):
            raise ValueError("vacuum_size requires an integer MB value.") from None
        if mb < 1 or mb > 256:
            raise ValueError("vacuum_size value must be between 1 and 256 MB.")
        size_arg = f"{mb}M"
    elif action == "vacuum_files":
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise ValueError("vacuum_files requires an integer file count.") from None
        if n < 1 or n > 100:
            raise ValueError("vacuum_files value must be between 1 and 100.")
        files_arg = str(n)

    if target == "all":
        by_ns = (scan_journal_ram_usage().get("by_namespace") or {})
        namespaces = ["default"] + [ns for ns in by_ns if ns != "default"]
    else:
        namespaces = ["default"] if target == "default" else [target]

    output_parts = []
    for ns in namespaces:
        base = [] if ns == "default" else [f"--namespace={ns}"]
        if action == "rotate":
            rc, out = _run_journalctl(base + ["--rotate"])
            output_parts.append(out)
        elif action == "vacuum_size":
            rc, out = _run_journalctl(base + [f"--vacuum-size={size_arg}"])
            output_parts.append(out)
        elif action == "vacuum_files":
            rc, out = _run_journalctl(base + [f"--vacuum-files={files_arg}"])
            output_parts.append(out)
        else:  # clear: rotate first, then aggressively vacuum to a single shard
            rc, out = _run_journalctl(base + ["--rotate"])
            output_parts.append(out)
            rc2, out2 = _run_journalctl(base + ["--vacuum-files=1"])
            if rc2 != 0:
                rc3, out3 = _run_journalctl(base + ["--vacuum-size=1M"])
                output_parts.append((out2 + "\n" + out3).strip())
            else:
                output_parts.append(out2)

    return {
        "ok": True,
        "target": target,
        "action": action,
        "output": "\n".join(p for p in output_parts if p),
        "overview": get_log_storage_overview(),
    }


# ---------------------------------------------------------------- unit restart
def restart_managed_service(service_key: str) -> dict:
    """Restart one managed service so its LogNamespace drop-in takes effect.
    appliance-web is restarted via a detached timer so the serving process can
    survive its own unit restart."""
    service_key = str(service_key or "").strip()
    if service_key not in MANAGED_LOG_SERVICES:
        raise ValueError(f"Unknown managed log service: {service_key}")
    spec = MANAGED_LOG_SERVICES[service_key]
    unit = spec["unit"]

    if service_key == "appliance-web":
        try:
            r = subprocess.run(
                ["systemd-run", "--on-active=1s", "--unit=appliance-web-logns-restart",
                 "systemctl", "restart", unit],
                text=True, capture_output=True, timeout=5,
            )
            if r.returncode == 0:
                return {"ok": True, "service": service_key, "unit": unit, "deferred": True}
        except Exception:
            pass
        try:
            subprocess.Popen(
                ["systemctl", "restart", "--no-block", unit],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
        except Exception:
            pass
        return {"ok": True, "service": service_key, "unit": unit, "deferred": True}

    try:
        r = subprocess.run(["systemctl", "restart", unit], text=True, capture_output=True, timeout=20)
    except Exception as exc:
        raise RuntimeError(f"Failed to restart {unit}: {exc}") from exc
    if r.returncode != 0:
        raise RuntimeError(f"systemctl restart {unit} failed: {(r.stderr or r.stdout or '').strip()}")
    return {"ok": True, "service": service_key, "unit": unit, "deferred": False,
            "overview": get_log_storage_overview()}