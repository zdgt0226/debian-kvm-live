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

# Health/diagnostics constants (module-level so tests can override them).
CGROUP_SLICE_DIR = Path("/sys/fs/cgroup/system.slice")

PROC_MEMINFO_FILE = Path("/proc/meminfo")

BIRD_CONF_FILE = Path("/etc/bird/bird.conf")

HEALTH_CACHE_TTL_SEC = 3.0

def _read_loadavg():
    try:
        parts = Path("/proc/loadavg").read_text(encoding="utf-8").split()
        return f"{parts[0]} / {parts[1]} / {parts[2]}"
    except Exception:
        return "-"

_STATUS_CACHE = {}

_STATUS_CACHE_LOCK = threading.Lock()

STATUS_CACHE_TTL_SEC = 3.0

_HEALTH_CACHE = None  # {"mono": float, "data": dict}; cleared by invalidate_status_cache()

_HEALTH_CACHE_LOCK = threading.Lock()

# Audit E-07 (was P2-4): set by appliance-web main() from --tls-port so that
# status JSON, /run/issue.d and UDP discovery can all expose the HTTPS entry
# point (self-signed cert -> users must be told the URL exists).
TLS_PORT = 0

def invalidate_status_cache():
    global _HEALTH_CACHE
    with _STATUS_CACHE_LOCK:
        _STATUS_CACHE.clear()
    with _HEALTH_CACHE_LOCK:
        _HEALTH_CACHE = None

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

def _read_meminfo_kb(name: str) -> int:
    try:
        for line in PROC_MEMINFO_FILE.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith(name + ":"):
                return int(line.split()[1])
    except Exception:
        pass
    return 0


def get_cgroup_memory_budget() -> dict:
    """Host RAM + tmpfs (/run/vm, /) usage and per-unit cgroup v2 memory budget
    (current/max/pct + oom counters). Every probe degrades safely to zeros."""
    total_bytes = _read_meminfo_kb("MemTotal") * 1024
    available_bytes = _read_meminfo_kb("MemAvailable") * 1024
    used_bytes = max(0, total_bytes - available_bytes)
    host = {
        "total_bytes": total_bytes,
        "available_bytes": available_bytes,
        "used_bytes": used_bytes,
        "used_pct": round((used_bytes / total_bytes) * 100.0, 1) if total_bytes > 0 else 0.0,
    }

    tmpfs = []
    for path in ("/run/vm", "/"):
        try:
            sv = os.statvfs(path)
        except OSError:
            continue
        fr = sv.f_frsize or sv.f_bsize or 1
        tot = int(sv.f_blocks) * fr
        free = int(sv.f_bavail) * fr
        tmpfs.append({
            "path": path,
            "total_bytes": tot,
            "used_bytes": max(0, tot - free),
            "free_bytes": free,
            "used_pct": round(((tot - free) / tot) * 100.0, 1) if tot > 0 else 0.0,
        })

    services = []
    for unit in ("appliance-web.service", "sing-box.service", "mirage-rs.service",
                 "appliance-smart-select.service", "bird.service", "libvirtd.service"):
        entry = {"unit": unit, "active": False, "current_bytes": 0,
                 "max_bytes": None, "pct": None, "oom": 0, "oom_kill": 0}
        try:
            d = CGROUP_SLICE_DIR / unit
            cur_raw = (d / "memory.current").read_text(encoding="utf-8", errors="ignore").strip()
            entry["current_bytes"] = int(cur_raw)
            entry["active"] = True
            try:
                max_raw = (d / "memory.max").read_text(encoding="utf-8", errors="ignore").strip()
                entry["max_bytes"] = None if max_raw == "max" else int(max_raw)
            except Exception:
                entry["max_bytes"] = None
            try:
                for ln in (d / "memory.events").read_text(encoding="utf-8", errors="ignore").splitlines():
                    parts = ln.split()
                    if len(parts) < 2 or parts[0] not in ("high", "oom", "oom_kill"):
                        continue
                    try:
                        val = int(parts[1])
                    except ValueError:
                        continue
                    if parts[0] == "oom":
                        entry["oom"] = val
                    elif parts[0] == "oom_kill":
                        entry["oom_kill"] = val
            except Exception:
                pass
            if entry["max_bytes"]:
                entry["pct"] = round((entry["current_bytes"] / entry["max_bytes"]) * 100.0, 1)
        except Exception:
            pass
        services.append(entry)

    return {"host": host, "tmpfs": tmpfs, "services": services}


def get_runtime_degradations() -> list:
    """Structured runtime-degradation advisories for the Web UI health card.
    Each collector block is independently wrapped: one failing probe can never
    block the others or the health endpoint itself."""
    out = []

    def _add(did, severity, category, title, detail, tab, subtab,
             title_key="", detail_key="", params=None):
        # Legacy English title/detail stay for backward compatibility; the
        # *_key/params triplet lets the Web UI re-render every advisory via
        # i18n keys without touching backend payloads again.
        out.append({"id": did, "severity": severity, "category": category,
                    "title": title, "detail": str(detail or ""),
                    "tab": tab, "subtab": subtab,
                    "title_key": title_key, "detail_key": detail_key,
                    "params": dict(params or {})})

    # 1. Tier 2/3 boot preload warnings.
    try:
        pl = pm_boot.get_preload_status() or {}
        for idx, w in enumerate(pl.get("warnings") or []):
            _add(f"preload-warn-{idx + 1}", "warn", "persistence", "Tier 2/3 preload warning",
                 w, "system", "sys-backup",
                 title_key="ov_deg_preload_title", detail_key="ov_deg_preload_detail",
                 params={"message": str(w)})
    except Exception:
        pass

    # 2. Tier 1 boot degradation.
    try:
        bs = metrics_logs_mgr.read_boot_status() or {}
        if bs.get("degraded"):
            msg = str(bs.get("message") or bs.get("status") or "").strip()
            _add("boot-degraded", "err", "persistence", "Boot Tier 1 degraded",
                 msg or "boot hydration reported degraded state",
                 "system", "sys-backup",
                 title_key="ov_deg_boot_title",
                 detail_key="ov_deg_boot_detail" if msg else "ov_deg_boot_detail_generic",
                 params={"message": msg} if msg else {})
    except Exception:
        pass

    # 3. BIRD configured but session not established.
    try:
        bst = metrics_logs_mgr.read_bird_status() or {}
        bird_configured = BIRD_CONF_FILE.is_file()
        established = bool(bst.get("available")) and str(bst.get("state") or "").strip().lower() == "established"
        if bird_configured and not established:
            _add("bird-not-established", "warn", "gateway", "BIRD session not established",
                 f"birdc state: {bst.get('state') or 'unknown'}; exported prefixes: {bst.get('prefixes_exported', 0)}",
                 "gateway", "gw-bird",
                 title_key="ov_deg_bird_title", detail_key="ov_deg_bird_detail",
                 params={"state": str(bst.get("state") or "unknown"),
                         "prefixes": int(bst.get("prefixes_exported") or 0)})
    except Exception:
        pass

    # 4. Proxy engine configured but not running / eBPF datapath degraded.
    try:
        psts = metrics_logs_mgr.read_proxy_status() or {}
        active_eng = str(psts.get("active_engine") or "none")
        running = bool(psts.get("running"))
        auto_eng = str((persistence_mgr.load_autostart() or {}).get("proxy_engine") or "").strip()
        if active_eng != "none" and not running:
            _add("proxy-not-running", "err", "gateway", "Proxy engine not running",
                 f"engine '{active_eng}' is reported active but its service is stopped", "gateway", "gw-proxy",
                 title_key="ov_deg_proxy_down_title", detail_key="ov_deg_proxy_down_active_detail",
                 params={"engine": active_eng})
        elif auto_eng in ("sing-box", "sing-box-ebpf", "mirage-rs") and not running:
            _add("proxy-not-running", "err", "gateway", "Proxy engine not running",
                 f"autostart engine '{auto_eng}' configured but no proxy service is active", "gateway", "gw-proxy",
                 title_key="ov_deg_proxy_down_title", detail_key="ov_deg_proxy_down_autostart_detail",
                 params={"engine": auto_eng})
        elif active_eng == "sing-box-ebpf" and running and (not psts.get("bpffs_mounted") or not psts.get("sb_ebpf_ready")):
            _add("proxy-ebpf-degraded", "err", "gateway", "sing-box eBPF datapath degraded",
                 f"bpffs_mounted={bool(psts.get('bpffs_mounted'))}, sb_ebpf_ready={bool(psts.get('sb_ebpf_ready'))}",
                 "gateway", "gw-proxy",
                 title_key="ov_deg_ebpf_title", detail_key="ov_deg_ebpf_detail",
                 params={"bpffs": str(bool(psts.get("bpffs_mounted"))).lower(),
                         "ready": str(bool(psts.get("sb_ebpf_ready"))).lower()})
    except Exception:
        pass

    # 5. urltest groups matching zero compatible nodes.
    try:
        import gw_profile  # deferred: avoid circular import at module load time
        import sb_profile
        prof = gw_profile.load_gateway_profile("sing-box")
        nodes = prof.get("nodes") or []
        groups = [g for g in (prof.get("urltest_groups") or []) if isinstance(g, dict)]
        allowed_tags = {str(g.get("tag") or "").strip() for g in groups}
        for idx, g in enumerate(groups):
            gtag = str(g.get("tag") or "").strip()
            if not gtag:
                continue
            # Compile semantics: the first group falls back to the first
            # compatible node, and an explicit `final` target rescues empty
            # groups — only mid/late groups with neither are dead weight.
            if idx == 0 or str(g.get("final") or "").strip():
                continue
            try:
                members = sb_profile.match_urltest_group_nodes(g, nodes, allowed_tags - {gtag})
            except Exception:
                members = []
            if not members:
                _add(f"urltest-empty-{gtag}", "warn", "gateway", "URLTest group has no matching nodes",
                     f"group '{gtag}' (mode '{g.get('match_mode') or 'all'}') matches zero compatible nodes",
                     "gateway", "gw-simple",
                     title_key="ov_deg_urltest_empty_title", detail_key="ov_deg_urltest_empty_detail",
                     params={"group": gtag, "mode": str(g.get("match_mode") or "all")})
    except Exception:
        pass

    # 6. OTA signature enforcement off.
    try:
        import ota_mgr  # deferred: avoid circular import at module load time
        ota_st = ota_mgr.get_ota_status() or {}
        if not ota_st.get("signature_enforced"):
            _add("ota-sig-not-enforced", "info", "system", "OTA signature enforcement disabled",
                 "no OTA signing public key installed; firmware verification is advisory only",
                 "system", "sys-ota",
                 title_key="ov_deg_ota_unsigned_title", detail_key="ov_deg_ota_unsigned_detail",
                 params={})
    except Exception:
        pass

    # 7. cgroup memory pressure / OOM kills / low host RAM.
    try:
        mb = get_cgroup_memory_budget()
        for svc in mb.get("services") or []:
            unit = str(svc.get("unit") or "?")
            if int(svc.get("oom_kill") or 0) > 0:
                _add(f"oom-kill-{unit}", "err", "memory", f"OOM kill in {unit}",
                     f"cgroup memory.events oom_kill={svc.get('oom_kill')}, oom={svc.get('oom', 0)}",
                     "overview", "overview",
                     title_key="ov_deg_oom_title", detail_key="ov_deg_oom_detail",
                     params={"unit": unit, "oom_kill": int(svc.get("oom_kill") or 0),
                             "oom": int(svc.get("oom") or 0)})
            pct = svc.get("pct")
            if pct is not None and float(pct) >= 85.0:
                _add(f"mem-high-{unit}", "warn", "memory", f"{unit} memory pressure",
                     f"cgroup memory usage at {pct}% of memory.max", "overview", "overview",
                     title_key="ov_deg_mem_high_title", detail_key="ov_deg_mem_high_detail",
                     params={"unit": unit, "pct": pct})
        host = mb.get("host") or {}
        if int(host.get("total_bytes") or 0) > 0 and int(host.get("available_bytes") or 0) < 512 * 1024 * 1024:
            _add("mem-low", "warn", "memory", "Host low on available memory",
                 f"MemAvailable={host.get('available_bytes', 0)} bytes (< 512 MiB)", "overview", "overview",
                 title_key="ov_deg_mem_low_title", detail_key="ov_deg_mem_low_detail",
                 params={"avail_mb": round(int(host.get("available_bytes") or 0) / 1048576, 1)})
    except Exception:
        pass

    return out


def get_system_health(force_refresh: bool = False) -> dict:
    """Aggregated health payload (degradations + memory budget), cached for
    HEALTH_CACHE_TTL_SEC so frequent UI polling never re-forks probes."""
    global _HEALTH_CACHE
    now_mono = time.monotonic()
    if not force_refresh:
        with _HEALTH_CACHE_LOCK:
            ent = _HEALTH_CACHE
            if ent is not None and (now_mono - ent["mono"]) < HEALTH_CACHE_TTL_SEC:
                return copy.deepcopy(ent["data"])
    data = {
        "degradations": get_runtime_degradations(),
        "memory_budget": get_cgroup_memory_budget(),
        "ts": int(time.time()),
    }
    with _HEALTH_CACHE_LOCK:
        _HEALTH_CACHE = {"mono": time.monotonic(), "data": data}
    return copy.deepcopy(data)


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
