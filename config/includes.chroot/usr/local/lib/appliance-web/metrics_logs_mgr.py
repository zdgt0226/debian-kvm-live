"""
On-demand system telemetry, side-router pipeline diagnostics & systemd-journald log reader (v4).
- Zero continuous background subprocess polling (reads /proc/* and os.statvfs on demand)
- Surfaces boot hydration status, unsaved-changes digest, BIRD eBGP state, active proxy status/RSS,
  nftables counters, WireGuard handshake age, and clock sync status.
"""

import glob
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

import logs_policy_mgr
import persistence_mgr

LOG_UNITS = {
    "all": [],
    "kernel": ["-k"],
    "appliance-web": ["-u", "appliance-web.service"],
    "appliance-vfio": ["-u", "appliance-vfio.service"],
    "appliance-smart-select": ["-u", "appliance-smart-select.service"],
    "appliance-cache-sync": ["-u", "appliance-cache-sync.service"],
    "appliance-bird-routes": ["-u", "appliance-bird-routes.service"],
    "appliance-sub-sync": ["-u", "appliance-sub-sync.service"],
    "appliance-remote-backup": ["-u", "appliance-remote-backup.service"],
    "appliance-ota": ["-u", "appliance-ota-confirm.service"],
    "appliance-grow": ["-u", "appliance-grow-persistence.service"],
    "libvirtd": ["-u", "libvirtd.service"],
    "networkd": ["-u", "systemd-networkd.service"],
    "nftables": ["-u", "nftables.service"],
    "bird": ["-u", "bird.service"],
    "sing-box": ["-u", "sing-box.service"],
    "mirage-rs": ["-u", "mirage-rs.service"],
    "wireguard": ["-u", "wg-quick@*.service"],
    "ssh": ["-u", "ssh.service"],
    "nic-rps": ["-u", "nic-rps-tuning.service"],
    "vm-preload": ["-u", "vm-ram-preload.service"],
}

LOG_PRIORITIES = {
    "all": None,
    "err": "0..3",
    "warning": "0..4",
    "info": "0..6",
}

LOG_SINCE_OPTIONS = {
    "all": None,
    "15m": "15 minutes ago",
    "1h": "1 hour ago",
    "6h": "6 hours ago",
    "24h": "24 hours ago",
    "today": "today",
}


def _run(cmd, timeout=8):
    try:
        return subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)
    except Exception:
        return subprocess.CompletedProcess(cmd, 1, "", "")


def read_cpu_temp_c():
    best = None
    for tz in sorted(glob.glob("/sys/class/thermal/thermal_zone*")):
        try:
            ttype = Path(tz, "type").read_text().strip().lower()
            raw = int(Path(tz, "temp").read_text().strip())
            if raw <= 0 or raw > 130000:
                continue
            val = round(raw / 1000.0, 1)
            if any(k in ttype for k in ("x86_pkg", "coretemp", "k10temp", "cpu", "soc")):
                return val
            if best is None:
                best = val
        except Exception:
            continue
    hw_fallback = None
    for hw_dir in sorted(glob.glob("/sys/class/hwmon/hwmon*")):
        try:
            hname = Path(hw_dir, "name").read_text().strip().lower() if Path(hw_dir, "name").is_file() else ""
            is_cpu_hw = any(k in hname for k in ("k10temp", "zenpower", "coretemp", "cpu", "soc", "acpi"))
            for inp in sorted(glob.glob(os.path.join(hw_dir, "temp*_input"))):
                raw = int(Path(inp).read_text().strip())
                if 0 < raw <= 130000:
                    val = round(raw / 1000.0, 1)
                    if is_cpu_hw:
                        return val
                    if hw_fallback is None:
                        hw_fallback = val
                    break
        except Exception:
            continue
    return hw_fallback if hw_fallback is not None else best


def read_uptime_sec():
    try:
        return int(float(Path("/proc/uptime").read_text().split()[0]))
    except Exception:
        return 0


def _used_pct_warn_level(used_pct) -> str:
    """M3 water-level grading: >= 90% crit, >= 80% warn, else ok."""
    try:
        pct = float(used_pct)
    except (TypeError, ValueError):
        return "ok"
    if pct >= 90:
        return "crit"
    if pct >= 80:
        return "warn"
    return "ok"


SMART_CACHE_TTL_SEC = 600
_SMART_CACHE = {"ts": 0.0, "data": None}
# Overridable so unit tests can point the SMART probe at a temp by-label symlink.
PERSIST_BY_LABEL = Path("/dev/disk/by-label/persistence")


def _parent_block_device(resolved_dev: str) -> str:
    """Map a partition device path to its parent block device (/dev/sda3 -> /dev/sda, /dev/nvme0n1p3 -> /dev/nvme0n1)."""
    base = os.path.basename(str(resolved_dev or ""))
    parent = re.sub(r"p?\d+$", "", base)
    return f"/dev/{parent}" if parent and parent != base else str(resolved_dev or "")


def _read_sysfs_first_line(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="ignore").strip().splitlines()[0].strip() if path.is_file() else ""
    except OSError:
        return ""


def read_disk_smart_health(force: bool = False) -> dict:
    """M3: S.M.A.R.T. health of the persistence disk's parent device.

    600 s in-memory cache; degrades gracefully when smartctl is absent or the
    device (e.g. a plain USB stick) does not support SMART. Never mounts anything.
    """
    now = time.monotonic()
    if not force and _SMART_CACHE["data"] is not None and (now - _SMART_CACHE["ts"]) < SMART_CACHE_TTL_SEC:
        return dict(_SMART_CACHE["data"])

    by_label = PERSIST_BY_LABEL
    resolved = ""
    if by_label.exists():
        try:
            resolved = str(by_label.resolve())
        except OSError:
            resolved = str(by_label)
    if not resolved:
        out = {"available": False, "status": "unavailable", "device": "", "model": "", "vendor": "", "reason": "persistence device not found"}
        _SMART_CACHE.update({"ts": now, "data": out})
        return dict(out)

    dev = _parent_block_device(resolved)
    bdir = Path("/sys/block") / os.path.basename(dev) / "device"
    model = _read_sysfs_first_line(bdir / "model")
    vendor = _read_sysfs_first_line(bdir / "vendor")

    smartctl = shutil.which("smartctl")
    if not smartctl:
        out = {"available": False, "status": "unavailable", "device": dev, "model": model, "vendor": vendor, "reason": "smartctl not installed"}
        _SMART_CACHE.update({"ts": now, "data": out})
        return dict(out)

    try:
        r = subprocess.run([smartctl, "-H", "-A", "-j", dev], text=True, capture_output=True, timeout=4)
    except Exception as exc:
        out = {"available": False, "status": "unavailable", "device": dev, "model": model, "vendor": vendor, "reason": f"smartctl error: {exc}"}
        _SMART_CACHE.update({"ts": now, "data": out})
        return dict(out)

    data = {}
    try:
        parsed = json.loads(r.stdout)
        if isinstance(parsed, dict):
            data = parsed
    except Exception:
        data = {}
    if not data:
        out = {
            "available": False,
            "status": "unavailable",
            "device": dev,
            "model": model,
            "vendor": vendor,
            "reason": (r.stderr or r.stdout or f"smartctl exit {r.returncode}").strip()[:200] or "SMART unsupported",
        }
        _SMART_CACHE.update({"ts": now, "data": out})
        return dict(out)

    passed = bool((data.get("smart_status") or {}).get("passed"))
    temperature_c = None
    temp = data.get("temperature")
    if isinstance(temp, dict) and temp.get("current") is not None:
        try:
            temperature_c = float(temp["current"])
        except (TypeError, ValueError):
            temperature_c = None
    power_on_hours = None
    for src in (data, data.get("nvme_smart_health_information_log")):
        if isinstance(src, dict) and src.get("power_on_hours") is not None:
            try:
                power_on_hours = int(src["power_on_hours"])
                break
            except (TypeError, ValueError):
                power_on_hours = None
    wear_pct = None
    nvme_log = data.get("nvme_smart_health_information_log")
    if isinstance(nvme_log, dict) and nvme_log.get("percentage_used") is not None:
        try:
            wear_pct = int(nvme_log["percentage_used"])
        except (TypeError, ValueError):
            wear_pct = None

    out = {
        "available": True,
        "status": "passed" if passed else "failed",
        "device": dev,
        "model": model or str(data.get("model_name") or ""),
        "vendor": vendor,
        "temperature_c": temperature_c,
        "power_on_hours": power_on_hours,
        "wear_pct": wear_pct,
        "reason": "" if passed else str((data.get("smart_status") or {}).get("failed_status") or ""),
    }
    _SMART_CACHE.update({"ts": now, "data": out})
    return dict(out)


def read_storage_stats(force_smart: bool = False):
    """Read RAM overlay (/) and /run/vm tmpfs stats directly via os.statvfs (zero blkid/findmnt polling).

    M3: P3 usage is merged from the volatile /run cache written by
    persistence_mgr.mount_persistence() — the USB stick is NEVER mounted here.
    """
    out = {
        "overlay": {"mounted": False, "used_mb": 0, "avail_mb": 0, "total_mb": 0, "used_pct": 0.0, "warn_level": "ok", "cached": False},
        "ram_vm": {"mounted": False, "used_mb": 0, "avail_mb": 0, "total_mb": 0, "used_pct": 0.0, "warn_level": "ok", "cached": False},
        "persistence": {"mounted": False, "device": "", "mountpoint": "", "used_mb": 0, "avail_mb": 0, "total_mb": 0, "used_pct": 0.0, "warn_level": "ok", "cached": False},
    }
    for key, path in (("overlay", "/"), ("ram_vm", "/run/vm")):
        if os.path.isdir(path):
            try:
                st = os.statvfs(path)
                total = st.f_blocks * st.f_frsize
                avail = st.f_bavail * st.f_frsize
                used = max(0, total - st.f_bfree * st.f_frsize)
                pct = round((used / total) * 100.0, 1) if total else 0.0
                out[key] = {
                    "mounted": True,
                    "used_mb": round(used / (1024 * 1024), 1),
                    "avail_mb": round(avail / (1024 * 1024), 1),
                    "total_mb": round(total / (1024 * 1024), 1),
                    "used_pct": pct,
                    "warn_level": _used_pct_warn_level(pct),
                    "cached": False,
                }
            except OSError:
                pass

    # USB persistence is intentionally unmounted during normal operation!
    # Check /proc/mounts purely to report whether it is currently detached (healthy) or mounted.
    dev_path = ""
    by_label = Path("/dev/disk/by-label/persistence")
    if by_label.exists():
        try:
            dev_path = str(by_label.resolve())
        except Exception:
            dev_path = str(by_label)
    mounted_at = ""
    try:
        for ln in Path("/proc/mounts").read_text(encoding="utf-8", errors="ignore").splitlines():
            cols = ln.split()
            if len(cols) >= 2 and dev_path and cols[0] == dev_path:
                mounted_at = cols[1]
                break
    except Exception:
        pass
    out["persistence"]["device"] = dev_path
    out["persistence"]["mountpoint"] = mounted_at
    out["persistence"]["mounted"] = bool(mounted_at)

    # M3: merge the volatile P3 usage cache (written only while mount_persistence()
    # legitimately has the stick mounted) — never trigger a mount from here.
    try:
        if persistence_mgr.P3_USAGE_CACHE_FILE.is_file():
            raw = json.loads(persistence_mgr.P3_USAGE_CACHE_FILE.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for k in ("used_mb", "avail_mb", "total_mb", "used_pct"):
                    if k in raw:
                        out["persistence"][k] = raw[k]
                out["persistence"]["cached"] = True
                out["persistence"]["cache_updated_at"] = str(raw.get("updated_at") or "")
    except Exception:
        pass
    out["persistence"]["warn_level"] = _used_pct_warn_level(out["persistence"].get("used_pct"))

    out["smart"] = read_disk_smart_health(force=force_smart)
    return out


def read_boot_status() -> dict:
    if persistence_mgr.BOOT_STATUS_FILE.is_file():
        try:
            return json.loads(persistence_mgr.BOOT_STATUS_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {"status": "unknown", "tier1_source": "none", "device": "", "message": ""}


def read_bird_status() -> dict:
    r = _run(["birdc", "show", "protocols", "all", "ros_chr"], timeout=5)
    if r.returncode != 0:
        return {"available": False, "state": "stopped", "prefixes_exported": 0, "raw": r.stderr.strip()}
    txt = r.stdout
    state = "unknown"
    for ln in txt.splitlines():
        if ln.startswith("ros_chr "):
            cols = ln.split()
            if len(cols) >= 6:
                state = cols[5]
            elif len(cols) >= 4:
                state = cols[3]
            break
    exported = 0
    for ln in txt.splitlines():
        if "Routes:" in ln and "exported" in ln:
            parts = ln.replace(",", " ").split()
            for idx, tok in enumerate(parts):
                if tok == "exported" and idx > 0 and parts[idx - 1].isdigit():
                    exported = int(parts[idx - 1])
                    break
    return {"available": True, "state": state, "prefixes_exported": exported, "raw": txt[-2000:]}


def read_proxy_status() -> dict:
    active_units = []
    rss_mb = 0.0
    for unit in ("sing-box", "mirage-rs"):
        r = _run(["systemctl", "is-active", f"{unit}.service"])
        if r.returncode == 0 and r.stdout.strip() == "active":
            active_units.append(unit)
            p = _run(["systemctl", "show", f"{unit}.service", "-p", "MemoryCurrent", "--value"])
            if p.returncode == 0 and p.stdout.strip().isdigit():
                rss_mb += int(p.stdout.strip()) / (1024 * 1024)
    if "sing-box" in active_units:
        sb_ebpf_pin = Path("/sys/fs/bpf/appliance_sb_ebpf/tc_tproxy_ingress").exists()
        active_engine = "sing-box-ebpf" if sb_ebpf_pin else "sing-box"
    elif "mirage-rs" in active_units:
        active_engine = "mirage-rs"
    else:
        active_engine = ""
    return {
        "active_engine": active_engine or "none",
        "running": bool(active_engine),
        "rss_mb": round(rss_mb, 1),
        "sing_box_installed": Path("/usr/bin/sing-box").is_file() or Path("/usr/local/bin/sing-box").is_file(),
        "mirage_rs_installed": Path("/usr/local/bin/mirage-rs").is_file(),
        "bpffs_mounted": os.path.isdir("/sys/fs/bpf"),
        "sb_ebpf_ready": Path("/usr/local/lib/appliance-ebpf/sb_tproxy.bpf.o").is_file(),
    }


def read_clock_sync() -> dict:
    r = _run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"])
    synced = r.returncode == 0 and r.stdout.strip().lower() == "yes"
    return {"ntp_synchronized": synced, "utc_time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}


def read_nft_counters() -> dict:
    r = _run(["nft", "-j", "list", "counters"])
    out = {}
    if r.returncode == 0 and r.stdout.strip():
        try:
            data = json.loads(r.stdout)
            for item in data.get("nftables", []):
                c = item.get("counter")
                if isinstance(c, dict) and c.get("name"):
                    key = f"{c.get('table', '')}.{c['name']}"
                    out[key] = {"packets": c.get("packets", 0), "bytes": c.get("bytes", 0)}
        except Exception:
            pass
    return out


def get_pipeline_status() -> dict:
    """On-demand side-router status summary (zero continuous background polling)."""
    return {
        "boot_status": read_boot_status(),
        "unsaved": persistence_mgr.unsaved_diff(),
        "bird": read_bird_status(),
        "proxy": read_proxy_status(),
        "clock": read_clock_sync(),
        "nft_counters": read_nft_counters(),
        "storage": read_storage_stats(),
        "cpu_temp_c": read_cpu_temp_c(),
        "uptime_sec": read_uptime_sec(),
    }


def query_logs(unit="all", priority="all", lines=200, query="", since="all", namespace="all"):
    if unit not in LOG_UNITS:
        raise ValueError(f"Unsupported log unit filter: {unit}")
    if priority not in LOG_PRIORITIES:
        raise ValueError(f"Unsupported priority filter: {priority}")
    since = (since or "all").strip()
    if since not in LOG_SINCE_OPTIONS:
        raise ValueError(f"Unsupported since filter: {since}")
    namespace = (namespace or "all").strip()
    managed_namespaces = {v["namespace"] for v in logs_policy_mgr.MANAGED_LOG_SERVICES.values()}
    if namespace == "all":
        ns_args = ["--namespace=*"]
    elif namespace == "default":
        ns_args = []
    elif namespace in managed_namespaces:
        ns_args = ["--namespace", namespace]
    else:
        raise ValueError(f"Unsupported log namespace filter: {namespace}")
    lines = max(10, min(int(lines or 200), 2000))

    cmd = ["journalctl", "--no-pager", "-n", str(lines), "-o", "short-iso"]
    cmd.extend(LOG_UNITS[unit])
    if LOG_PRIORITIES[priority]:
        cmd.extend(["-p", LOG_PRIORITIES[priority]])
    cmd.extend(ns_args)
    if LOG_SINCE_OPTIONS[since]:
        cmd.extend(["--since", LOG_SINCE_OPTIONS[since]])

    r = _run(cmd, timeout=15)
    text = r.stdout if r.returncode == 0 else (r.stderr or "Failed to query journalctl")

    q = (query or "").strip().lower()
    if q:
        filtered = [ln for ln in text.splitlines() if q in ln.lower()]
        text = "\n".join(filtered)
    return {"unit": unit, "priority": priority, "since": since, "namespace": namespace,
            "lines": lines, "line_count": len(text.splitlines()) if text else 0,
            "content": text or "(no matching log entries)"}
