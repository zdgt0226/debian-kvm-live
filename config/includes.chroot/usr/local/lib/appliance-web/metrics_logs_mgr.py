"""
On-demand system telemetry, side-router pipeline diagnostics & systemd-journald log reader (v4).
- Zero continuous background subprocess polling (reads /proc/* and os.statvfs on demand)
- Surfaces boot hydration status, unsaved-changes digest, BIRD eBGP state, active proxy status/RSS,
  nftables counters, WireGuard handshake age, and clock sync status.
"""

import glob
import json
import os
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


def read_storage_stats():
    """Read RAM overlay (/) and /run/vm tmpfs stats directly via os.statvfs (zero blkid/findmnt polling)."""
    out = {
        "overlay": {"mounted": False, "used_mb": 0, "avail_mb": 0, "total_mb": 0, "used_pct": 0.0},
        "ram_vm": {"mounted": False, "used_mb": 0, "avail_mb": 0, "total_mb": 0, "used_pct": 0.0},
        "persistence": {"mounted": False, "device": "", "mountpoint": "", "used_mb": 0, "avail_mb": 0, "total_mb": 0, "used_pct": 0.0},
    }
    for key, path in (("overlay", "/"), ("ram_vm", "/run/vm")):
        if os.path.isdir(path):
            try:
                st = os.statvfs(path)
                total = st.f_blocks * st.f_frsize
                avail = st.f_bavail * st.f_frsize
                used = max(0, total - st.f_bfree * st.f_frsize)
                out[key] = {
                    "mounted": True,
                    "used_mb": round(used / (1024 * 1024), 1),
                    "avail_mb": round(avail / (1024 * 1024), 1),
                    "total_mb": round(total / (1024 * 1024), 1),
                    "used_pct": round((used / total) * 100.0, 1) if total else 0.0,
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
