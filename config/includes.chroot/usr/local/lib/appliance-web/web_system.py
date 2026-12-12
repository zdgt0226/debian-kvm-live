"""
System status & host management: cached /proc status, hostname application, sshd policy writes, console issue banner refresher.
"""

import copy
import os
import re
import socket
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
import metrics_logs_mgr
import network_mgr
import persistence_mgr
import pm_boot
import vm_mgr
import wg_core
import fw_rollback

import web_common
import web_sshkeys


NOAUTOLOGIN_CONF = Path("/etc/live/config.conf.d/99-appliance-noautologin.conf")

def _read_loadavg():
    try:
        parts = Path("/proc/loadavg").read_text(encoding="utf-8").split()
        return f"{parts[0]} / {parts[1]} / {parts[2]}"
    except Exception:
        return "-"

_STATUS_CACHE = {}

_STATUS_CACHE_LOCK = threading.Lock()

STATUS_CACHE_TTL_SEC = 3.0

# Audit E-07 (was P2-4): set by appliance-web main() from --tls-port so that
# status JSON, /run/issue.d and UDP discovery can all expose the HTTPS entry
# point (self-signed cert -> users must be told the URL exists).
TLS_PORT = 0

def invalidate_status_cache():
    with _STATUS_CACHE_LOCK:
        _STATUS_CACHE.clear()

def get_system_status(web_port=8080, force_refresh: bool = False):
    """Return system status; cached for STATUS_CACHE_TTL_SEC to avoid redundant virsh/blkid/nft forks."""
    now = time.monotonic()
    if not force_refresh:
        with _STATUS_CACHE_LOCK:
            ent = _STATUS_CACHE.get(web_port)
            if ent is not None and (now - ent[0]) < STATUS_CACHE_TTL_SEC:
                return copy.deepcopy(ent[1])
    fresh = _compute_system_status(web_port=web_port)
    with _STATUS_CACHE_LOCK:
        _STATUS_CACHE[web_port] = (time.monotonic(), fresh)
    return copy.deepcopy(fresh)

def _compute_system_status(web_port=8080):
    hostname = socket.gethostname()
    kernel = os.uname().release
    cpu_count = os.cpu_count() or 1
    cpu_model = ""
    try:
        for ln in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
            if ln.lower().startswith("model name"):
                cpu_model = ln.split(":", 1)[1].strip()
                break
    except Exception:
        pass
    mem_total_mb = 0
    mem_avail_mb = 0
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemTotal:"):
                mem_total_mb = int(line.split()[1]) // 1024
            elif line.startswith("MemAvailable:"):
                mem_avail_mb = int(line.split()[1]) // 1024
    except Exception:
        pass

    nics = network_mgr.list_interfaces()
    ips = web_common.get_host_ips()
    initialized = web_common.INIT_MARKER.exists()
    vm_data = vm_mgr.list_vms()
    vms_list = vm_data.get("vms", [])
    wg_data = wg_core.get_wg_overview()
    wg_list = wg_data.get("interfaces", [])
    pipeline = metrics_logs_mgr.get_pipeline_status()
    persist_dev = persistence_mgr.find_persistence_device()

    return {
        "magic": "DEBIAN-KVM-APPLIANCE",
        "version": web_common.get_appliance_version(),
        "hostname": hostname,
        "mdns_host": f"{hostname}.local",
        "kernel": kernel,
        "cpu_model": cpu_model or "x86_64 CPU",
        "cpu_count": cpu_count,
        "load_avg": _read_loadavg(),
        "cpu_temp_c": pipeline["cpu_temp_c"],
        "uptime_sec": pipeline["uptime_sec"],
        "mem_total_mb": mem_total_mb,
        "mem_avail_mb": mem_avail_mb,
        "mem_used_mb": max(0, mem_total_mb - mem_avail_mb),
        "mem_used_pct": round((max(0, mem_total_mb - mem_avail_mb) / mem_total_mb) * 100.0, 1) if mem_total_mb > 0 else 0.0,
        "storage": pipeline["storage"],
        "pipeline": pipeline,
        "nics": nics,
        "vms": [
            {
                "name": v["name"],
                "state": v["state"],
                "nics": v.get("nics", []),
                "pci_devices": v.get("pci_devices", []),
            }
            for v in vms_list
        ],
        "vms_running": sum(1 for v in vms_list if v.get("state") == "running"),
        "vms_total": len(vms_list),
        "wg_up": sum(1 for w in wg_list if w.get("up")),
        "wg_total": len(wg_list),
        "ips": ips,
        "macs": [n["mac"] for n in nics if n["kind"] == "physical" and n["mac"]],
        "persistence_dev": persist_dev,
        "initialized": initialized,
        "ssh": web_sshkeys.get_ssh_status(),
        "network_config": network_mgr.load_network_config(),
        "network_rollback": network_mgr.get_rollback_status(),
        "firewall_rollback": fw_rollback.get_firewall_rollback_status(),
        "preload_status": pm_boot.get_preload_status(),
        "ssh_port": 22,
        "web_port": web_port,
        "web_url": f"http://{ips[0]}:{web_port}" if ips else f"http://10.254.1.2:{web_port}",
        "tls_port": TLS_PORT,
        "https_url": (f"https://{ips[0]}:{TLS_PORT}" if ips else f"https://10.254.1.2:{TLS_PORT}") if TLS_PORT > 0 else "",
    }

def apply_hostname(new_hostname: str):
    old_hostname = socket.gethostname()
    if not new_hostname or new_hostname == old_hostname:
        return
    web_common.run_cmd(["hostnamectl", "set-hostname", new_hostname])
    Path("/etc/hostname").write_text(new_hostname + "\n", encoding="utf-8")
    hosts_path = Path("/etc/hosts")
    if hosts_path.exists():
        lines = hosts_path.read_text(encoding="utf-8").splitlines()
        updated = False
        new_lines = []
        for ln in lines:
            if re.match(r"^\s*127\.0\.1\.1\s+", ln):
                new_lines.append(f"127.0.1.1\t{new_hostname}")
                updated = True
            else:
                new_lines.append(ln)
        if not updated:
            new_lines.append(f"127.0.1.1\t{new_hostname}")
        hosts_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")

def write_sshd_policy(permit_root: str, pw_auth: str, reason: str):
    old_sshd = web_common.SSHD_CONF.read_text(encoding="utf-8") if web_common.SSHD_CONF.exists() else None
    web_common.SSHD_CONF.parent.mkdir(parents=True, exist_ok=True)
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    web_common.SSHD_CONF.write_text(
        f"# Managed by appliance-web ({reason} at {now_utc})\n"
        f"PermitRootLogin {permit_root}\n"
        f"PasswordAuthentication {pw_auth}\n"
        "PubkeyAuthentication yes\n"
        "AllowUsers root\n",
        encoding="utf-8",
    )
    chk = web_common.run_cmd(["sshd", "-t"])
    if chk.returncode != 0:
        if old_sshd is not None:
            web_common.SSHD_CONF.write_text(old_sshd, encoding="utf-8")
        raise RuntimeError(f"sshd -t failed: {chk.stderr.strip()}")
    if web_common.run_cmd(["systemctl", "reload", "ssh"]).returncode != 0:
        web_common.run_cmd(["systemctl", "restart", "ssh"])

def update_console_issue(web_port=8080):
    try:
        issue_dir = Path("/run/issue.d")
        issue_dir.mkdir(parents=True, exist_ok=True)
        ips = web_common.get_host_ips()
        hostname = socket.gethostname()
        ver = web_common.get_appliance_version()
        lines = [
            "",
            "==============================================================",
            f"  Debian KVM Live Appliance v{ver} ({hostname})",
        ]
        initialized = web_common.INIT_MARKER.exists()
        if ips:
            for ip in ips:
                tag = " (Fallback)" if ip == "10.254.1.2" else ""
                lines.append(f"  Web Management : http://{ip}:{web_port}{tag}")
                # Audit E-07 (was P2-4): surface the HTTPS entry point on the
                # physical console too — a self-signed cert is invisible to
                # operators otherwise.
                if TLS_PORT > 0:
                    lines.append(f"  Web Management : https://{ip}:{TLS_PORT}  (self-signed cert)")
                if initialized:
                    lines.append(f"  SSH Login      : ssh root@{ip}")
            if not initialized:
                lines.append("  SSH Login      : disabled until Web/TTY1 setup completes")
        else:
            lines.append(f"  Fallback URL   : http://10.254.1.2:{web_port}")
            if TLS_PORT > 0:
                lines.append(f"  Fallback URL   : https://10.254.1.2:{TLS_PORT}  (self-signed cert)")
            if not initialized:
                lines.append("  SSH Login      : disabled until Web/TTY1 setup completes")
        lines.append(f"  mDNS URL       : http://{hostname}.local:{web_port}")
        lines.append("==============================================================")
        lines.append("")
        issue_file = issue_dir / "50-appliance.issue"
        content = "\n".join(lines)
        prev = issue_file.read_text(encoding="utf-8") if issue_file.is_file() else ""
        if content != prev:
            issue_file.write_text(content, encoding="utf-8")
            web_common.run_cmd(["agetty", "--reload"], timeout=5)
    except Exception:
        pass

def _start_boot_issue_refresher(web_port, stop_event):
    """Refresh /run/issue.d/50-appliance.issue during the first 45s after boot as DHCP leases arrive."""
    def _watch():
        last_ips = None
        for _ in range(15):
            if stop_event.is_set():
                return
            ips = tuple(web_common.get_host_ips())
            if ips != last_ips:
                update_console_issue(web_port=web_port)
                last_ips = ips
            stop_event.wait(3.0)
    threading.Thread(target=_watch, daemon=True).start()
