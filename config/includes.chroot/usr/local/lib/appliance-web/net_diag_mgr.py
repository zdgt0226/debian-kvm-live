#!/usr/bin/env python3
"""
Network Diagnostics, System Kernel Sysctl Tuning & Physical NIC Hardware (ethtool/RPS) Manager (v4).
All runtime diagnostics (conntrack, tcpdump, ss, ip neigh, ethtool) execute strictly on-demand
with zero background daemons and bounded execution windows to protect 4 GB RAM appliances.
"""

import ipaddress
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import threading
from pathlib import Path

import persistence_mgr

SYSCTL_CONF = Path("/etc/sysctl.d/99-appliance-net.conf")
ETHTOOL_CONF = Path("/etc/appliance/ethtool.json")
PCAP_PATH = Path("/run/appliance-capture.pcap")
PROC_CONNTRACK = Path("/proc/net/nf_conntrack")

# Audit A-06: /proc/net/nf_conntrack is scanned line-by-line with a hard scan
# cap so a huge conntrack table can never blow the panel's 192M memory budget
# (the old read_text() slurped the whole file into RAM).
CONNTRACK_SCAN_MAX_LINES = 50000
CONNTRACK_SCAN_MAX_BYTES = 16 * 1024 * 1024

_TCPDUMP_LOCK = threading.Lock()
_IFACE_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$")
_BPF_ALLOWED_RE = re.compile(r"^[a-zA-Z0-9_.:/\-!() ]*$")

# Comprehensive curated Linux sysctl parameters grouped by functional goal
SYSCTL_SPECS = [
    # 1. Network Transport & TCP Throughput
    {
        "key": "net.ipv4.tcp_congestion_control",
        "group": "net_transport",
        "kind": "cc",
        "options": ["bbr", "cubic", "reno"],
        "recommended": "bbr",
        "optional": False,
    },
    {
        "key": "net.core.default_qdisc",
        "group": "net_transport",
        "kind": "enum",
        "options": ["fq", "fq_codel", "cake", "pfifo_fast"],
        "recommended": "fq",
        "optional": False,
    },
    {
        "key": "net.core.rmem_max",
        "group": "net_transport",
        "kind": "int",
        "min": 262144,
        "max": 67108864,
        "recommended": "8388608",
        "optional": False,
    },
    {
        "key": "net.core.wmem_max",
        "group": "net_transport",
        "kind": "int",
        "min": 262144,
        "max": 67108864,
        "recommended": "8388608",
        "optional": False,
    },
    {
        "key": "net.core.netdev_max_backlog",
        "group": "net_transport",
        "kind": "int",
        "min": 1000,
        "max": 65536,
        "recommended": "4096",
        "optional": False,
    },
    {
        "key": "net.ipv4.tcp_fastopen",
        "group": "net_transport",
        "kind": "enum",
        "options": ["0", "1", "3"],
        "recommended": "3",
        "optional": False,
    },
    {
        "key": "net.ipv4.tcp_mtu_probing",
        "group": "net_transport",
        "kind": "enum",
        "options": ["0", "1", "2"],
        "recommended": "1",
        "optional": False,
    },
    {
        "key": "net.ipv4.tcp_slow_start_after_idle",
        "group": "net_transport",
        "kind": "bool01",
        "options": ["0", "1"],
        "recommended": "0",
        "optional": False,
    },
    # 2. High Concurrency & Load Capacity
    {
        "key": "net.netfilter.nf_conntrack_max",
        "group": "concurrency",
        "kind": "int",
        "min": 8192,
        "max": 1048576,
        "recommended": "131072",
        "optional": True,
    },
    {
        "key": "net.core.somaxconn",
        "group": "concurrency",
        "kind": "int",
        "min": 128,
        "max": 65535,
        "recommended": "4096",
        "optional": False,
    },
    {
        "key": "net.ipv4.tcp_max_syn_backlog",
        "group": "concurrency",
        "kind": "int",
        "min": 128,
        "max": 65535,
        "recommended": "4096",
        "optional": False,
    },
    {
        "key": "net.ipv4.tcp_tw_reuse",
        "group": "concurrency",
        "kind": "enum",
        "options": ["0", "1", "2"],
        "recommended": "1",
        "optional": False,
    },
    {
        "key": "net.ipv4.tcp_fin_timeout",
        "group": "concurrency",
        "kind": "int",
        "min": 10,
        "max": 120,
        "recommended": "30",
        "optional": False,
    },
    {
        "key": "net.ipv4.ip_local_port_range",
        "group": "concurrency",
        "kind": "port_range",
        "recommended": "1024 65535",
        "optional": False,
    },
    {
        "key": "fs.file-max",
        "group": "concurrency",
        "kind": "int",
        "min": 16384,
        "max": 4194304,
        "recommended": "262144",
        "optional": False,
    },
    # 3. Routing & Side-Router Forwarding
    {
        "key": "net.ipv4.ip_forward",
        "group": "routing",
        "kind": "bool01",
        "options": ["0", "1"],
        "recommended": "1",
        "optional": False,
    },
    {
        "key": "net.ipv6.conf.all.forwarding",
        "group": "routing",
        "kind": "bool01",
        "options": ["0", "1"],
        "recommended": "1",
        "optional": False,
    },
    {
        "key": "net.ipv4.conf.all.rp_filter",
        "group": "routing",
        "kind": "enum",
        "options": ["0", "1", "2"],
        "recommended": "2",
        "optional": False,
    },
    {
        "key": "net.ipv4.conf.default.rp_filter",
        "group": "routing",
        "kind": "enum",
        "options": ["0", "1", "2"],
        "recommended": "2",
        "optional": False,
    },
    {
        "key": "net.ipv4.conf.all.route_localnet",
        "group": "routing",
        "kind": "bool01",
        "options": ["0", "1"],
        "recommended": "1",
        "optional": False,
    },
    {
        "key": "net.ipv4.conf.all.accept_redirects",
        "group": "routing",
        "kind": "bool01",
        "options": ["0", "1"],
        "recommended": "0",
        "optional": False,
    },
    {
        "key": "net.ipv4.conf.all.send_redirects",
        "group": "routing",
        "kind": "bool01",
        "options": ["0", "1"],
        "recommended": "0",
        "optional": False,
    },
    # 4. Memory, VM & Host Stability
    {
        "key": "vm.swappiness",
        "group": "memory_host",
        "kind": "int",
        "min": 0,
        "max": 100,
        "recommended": "1",
        "optional": False,
    },
    {
        "key": "vm.vfs_cache_pressure",
        "group": "memory_host",
        "kind": "int",
        "min": 10,
        "max": 200,
        "recommended": "50",
        "optional": False,
    },
    {
        "key": "vm.dirty_ratio",
        "group": "memory_host",
        "kind": "int",
        "min": 5,
        "max": 80,
        "recommended": "15",
        "optional": False,
    },
    {
        "key": "vm.dirty_background_ratio",
        "group": "memory_host",
        "kind": "int",
        "min": 1,
        "max": 50,
        "recommended": "5",
        "optional": False,
    },
    {
        "key": "vm.overcommit_memory",
        "group": "memory_host",
        "kind": "enum",
        "options": ["0", "1", "2"],
        "recommended": "0",
        "optional": False,
    },
    {
        "key": "kernel.panic",
        "group": "memory_host",
        "kind": "int",
        "min": 0,
        "max": 300,
        "recommended": "10",
        "optional": False,
    },
    # 5. Kernel Hardening
    {
        "key": "net.ipv4.tcp_syncookies",
        "group": "hardening",
        "kind": "bool01",
        "options": ["0", "1"],
        "recommended": "1",
        "optional": False,
    },
    {
        "key": "net.ipv4.icmp_echo_ignore_broadcasts",
        "group": "hardening",
        "kind": "bool01",
        "options": ["0", "1"],
        "recommended": "1",
        "optional": False,
    },
    {
        "key": "kernel.kptr_restrict",
        "group": "hardening",
        "kind": "enum",
        "options": ["0", "1", "2"],
        "recommended": "1",
        "optional": False,
    },
    {
        "key": "kernel.dmesg_restrict",
        "group": "hardening",
        "kind": "bool01",
        "options": ["0", "1"],
        "recommended": "1",
        "optional": False,
    },
    # Optional: only surfaced if br_netfilter kernel module is explicitly loaded
    {
        "key": "net.bridge.bridge-nf-call-iptables",
        "group": "routing",
        "kind": "bool01",
        "options": ["0", "1"],
        "recommended": "0",
        "optional": True,
        "hide_if_unavailable": True,
    },
    {
        "key": "net.bridge.bridge-nf-call-ip6tables",
        "group": "routing",
        "kind": "bool01",
        "options": ["0", "1"],
        "recommended": "0",
        "optional": True,
        "hide_if_unavailable": True,
    },
]
SYSCTL_SPEC_MAP = {s["key"]: s for s in SYSCTL_SPECS}

# Functional optimization presets (only touch targeted keys cleanly)
SYSCTL_PRESETS = {
    "balanced": {s["key"]: s["recommended"] for s in SYSCTL_SPECS if not s.get("hide_if_unavailable")},
    "net_transport": {
        "net.ipv4.tcp_congestion_control": "bbr",
        "net.core.default_qdisc": "fq",
        "net.core.rmem_max": "16777216",
        "net.core.wmem_max": "16777216",
        "net.core.netdev_max_backlog": "8192",
        "net.ipv4.tcp_fastopen": "3",
        "net.ipv4.tcp_mtu_probing": "1",
        "net.ipv4.tcp_slow_start_after_idle": "0",
    },
    "high_load": {
        "net.netfilter.nf_conntrack_max": "262144",
        "net.core.somaxconn": "8192",
        "net.ipv4.tcp_max_syn_backlog": "8192",
        "net.ipv4.tcp_tw_reuse": "1",
        "net.ipv4.tcp_fin_timeout": "20",
        "net.ipv4.ip_local_port_range": "1024 65535",
        "fs.file-max": "524288",
        "vm.swappiness": "1",
        "vm.vfs_cache_pressure": "50",
        "kernel.panic": "10",
    },
    "hardening": {
        "net.ipv4.conf.all.accept_redirects": "0",
        "net.ipv4.conf.all.send_redirects": "0",
        "net.ipv4.tcp_syncookies": "1",
        "net.ipv4.icmp_echo_ignore_broadcasts": "1",
        "kernel.kptr_restrict": "2",
        "kernel.dmesg_restrict": "1",
    },
}

# Map UI feature name -> (ethtool -k line key, ethtool -K flag)
ETHTOOL_FEATURE_MAP = {
    "gro": ("generic-receive-offload", "gro"),
    "gso": ("generic-segmentation-offload", "gso"),
    "tso": ("tcp-segmentation-offload", "tso"),
    "rx": ("rx-checksumming", "rx"),
    "tx": ("tx-checksumming", "tx"),
}


def _run(cmd, timeout=15):
    return subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)


def _safe_iface(name: str) -> str:
    n = str(name or "").strip()
    if not _IFACE_RE.match(n):
        raise ValueError(f"Invalid interface name: {n!r}")
    return n


# ==================== #2 KERNEL TUNING (sysctl) ====================

def _sysctl_proc_path(key: str) -> Path:
    return Path("/proc/sys") / key.replace(".", "/")


def read_sysctl_value(key: str):
    p = _sysctl_proc_path(key)
    try:
        if p.is_file():
            raw = p.read_text(encoding="utf-8", errors="ignore").strip()
            # Normalize tab-separated ranges like ip_local_port_range ("32768\t60999")
            return " ".join(raw.split())
    except OSError:
        pass
    return None


def parse_sysctl_conf(text: str) -> dict:
    out = {}
    for raw in str(text or "").splitlines():
        ln = raw.strip()
        if not ln or ln.startswith("#") or ln.startswith(";"):
            continue
        if "=" not in ln:
            continue
        k, v = ln.split("=", 1)
        k = k.strip()
        v = " ".join(v.strip().split())
        if k in SYSCTL_SPEC_MAP:
            out[k] = v
    return out


def get_available_cc() -> list:
    raw = read_sysctl_value("net.ipv4.tcp_available_congestion_control") or ""
    found = [tok for tok in raw.split() if tok]
    if "bbr" not in found:
        try:
            rel = os.uname().release
            mod_dir = Path(f"/lib/modules/{rel}/kernel/net/ipv4")
            if any(mod_dir.glob("tcp_bbr.ko*")):
                found.append("bbr")
        except Exception:
            pass
    return found or ["cubic", "reno"]


def get_sysctl_state() -> dict:
    saved = {}
    conf_exists = SYSCTL_CONF.is_file()
    if conf_exists:
        try:
            saved = parse_sysctl_conf(SYSCTL_CONF.read_text(encoding="utf-8", errors="ignore"))
        except OSError:
            saved = {}
    avail_cc = get_available_cc()
    items = []
    for spec in SYSCTL_SPECS:
        key = spec["key"]
        live = read_sysctl_value(key)
        if live is None and spec.get("hide_if_unavailable"):
            continue
        opts = list(spec.get("options") or [])
        if spec["kind"] == "cc":
            opts = list(dict.fromkeys(avail_cc + ([live] if live else [])))
        items.append(
            {
                "key": key,
                "group": spec["group"],
                "kind": spec["kind"],
                "options": opts,
                "min": spec.get("min"),
                "max": spec.get("max"),
                "recommended": spec["recommended"],
                "optional": spec["optional"],
                "live": live,
                "saved": saved.get(key),
                "available": live is not None,
            }
        )
    return {
        "items": items,
        "presets": SYSCTL_PRESETS,
        "available_cc": avail_cc,
        "conf_path": str(SYSCTL_CONF),
        "conf_exists": conf_exists,
    }


def validate_sysctl_values(values: dict, available_cc=None) -> dict:
    if not isinstance(values, dict):
        raise ValueError("sysctl values must be a JSON object.")
    cleaned = {}
    cc_allowed = set(available_cc or get_available_cc() + ["bbr", "cubic", "reno"])
    for key, raw_val in values.items():
        if key not in SYSCTL_SPEC_MAP:
            raise ValueError(f"Unsupported sysctl key: {key}")
        if raw_val is None or str(raw_val).strip() == "":
            continue
        spec = SYSCTL_SPEC_MAP[key]
        val = " ".join(str(raw_val).strip().split())
        if spec["kind"] == "bool01":
            if val.lower() in ("true", "on", "yes", "1"):
                val = "1"
            elif val.lower() in ("false", "off", "no", "0"):
                val = "0"
            else:
                raise ValueError(f"{key} must be 0 or 1.")
        elif spec["kind"] == "enum":
            if val not in spec["options"]:
                raise ValueError(f"{key} must be one of: {', '.join(spec['options'])}")
        elif spec["kind"] == "int":
            try:
                iv = int(val)
            except ValueError as exc:
                raise ValueError(f"{key} must be an integer.") from exc
            if iv < spec["min"] or iv > spec["max"]:
                raise ValueError(f"{key} must be between {spec['min']} and {spec['max']}.")
            val = str(iv)
        elif spec["kind"] == "port_range":
            parts = val.split()
            if len(parts) != 2 or not (parts[0].isdigit() and parts[1].isdigit()):
                raise ValueError(f"{key} must be two space-separated ports (e.g. '1024 65535').")
            lo, hi = int(parts[0]), int(parts[1])
            if lo < 1024 or hi > 65535 or lo >= hi:
                raise ValueError(f"{key} range must satisfy 1024 <= low < high <= 65535.")
            val = f"{lo} {hi}"
        elif spec["kind"] == "cc":
            if not re.match(r"^[a-zA-Z0-9_-]{2,24}$", val) or (cc_allowed and val not in cc_allowed):
                raise ValueError(f"Unsupported TCP congestion control algorithm: {val}")
        cleaned[key] = val
    return cleaned


def render_sysctl_conf(values: dict) -> str:
    lines = [
        "# Managed by Debian KVM Appliance v4 Web UI",
        "# Persisted in Tier 1 state.tar.gz (/etc/sysctl.d/99-appliance-net.conf)",
    ]
    for spec in SYSCTL_SPECS:
        key = spec["key"]
        if key in values:
            lines.append(f"{key} = {values[key]}")
    return "\n".join(lines) + "\n"


def apply_sysctl_config(values: dict) -> dict:
    cleaned = validate_sysctl_values(values)
    if not cleaned:
        raise ValueError("No sysctl parameters provided.")

    applied = []
    warnings = []

    if cleaned.get("net.ipv4.tcp_congestion_control") == "bbr":
        cur_avail = (read_sysctl_value("net.ipv4.tcp_available_congestion_control") or "").split()
        if "bbr" not in cur_avail:
            _run(["modprobe", "tcp_bbr"], timeout=8)

    persisted = {}
    for spec in SYSCTL_SPECS:
        key = spec["key"]
        if key not in cleaned:
            continue
        val = cleaned[key]
        if read_sysctl_value(key) is None:
            if spec["optional"]:
                warnings.append(f"Skipped {key} (kernel module not loaded)")
                continue
        res = _run(["sysctl", "-w", f"{key}={val}"], timeout=10)
        if res.returncode != 0:
            err = (res.stderr or res.stdout or "").strip()
            if spec["optional"]:
                warnings.append(f"Skipped {key}: {err}")
                continue
            raise RuntimeError(f"sysctl -w {key}={val} failed: {err}")
        applied.append(f"{key}={val}")
        persisted[key] = val

    # Audit A-07: merge into the EXISTING persisted tuning under the config
    # lock — a single-key UI update must never wipe other persisted sysctl
    # keys — then write atomically (tmp + fsync + os.replace).
    with persistence_mgr.config_lock():
        saved = {}
        try:
            if SYSCTL_CONF.is_file():
                saved = parse_sysctl_conf(SYSCTL_CONF.read_text(encoding="utf-8", errors="ignore"))
        except OSError:
            saved = {}
        saved.update(persisted)
        SYSCTL_CONF.parent.mkdir(parents=True, exist_ok=True)
        tmp = SYSCTL_CONF.with_suffix(".conf.tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(render_sysctl_conf(saved))
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, SYSCTL_CONF)

    return {
        "ok": True,
        "applied": applied,
        "warnings": warnings,
        "state": get_sysctl_state(),
    }


# ==================== #3 CONNTRACK VIEWER & KICK/FLUSH ====================

def parse_conntrack_line(line: str):
    """Parse one line from /proc/net/nf_conntrack or `conntrack -L`."""
    parts = str(line or "").strip().split()
    if len(parts) < 5:
        return None
    idx = 0
    family = "ipv4"
    if parts[0] in ("ipv4", "ipv6"):
        family = parts[0]
        idx = 2
    if idx + 2 >= len(parts):
        return None
    proto = parts[idx]
    idx += 2
    timeout = ""
    if idx < len(parts) and parts[idx].isdigit():
        timeout = parts[idx]
        idx += 1
    state = ""
    if idx < len(parts) and "=" not in parts[idx] and not parts[idx].startswith("["):
        state = parts[idx]
        idx += 1

    orig = {"src": "", "dst": "", "sport": "", "dport": "", "packets": 0, "bytes": 0}
    reply = {"src": "", "dst": "", "sport": "", "dport": "", "packets": 0, "bytes": 0}
    mark = "0"
    flags = []
    cur = orig
    seen_orig_src = False

    for tok in parts[idx:]:
        if tok.startswith("[") and tok.endswith("]"):
            flags.append(tok[1:-1])
            continue
        if "=" not in tok:
            continue
        k, v = tok.split("=", 1)
        if k == "src":
            if seen_orig_src:
                cur = reply
            else:
                seen_orig_src = True
            cur["src"] = v
            if ":" in v:
                family = "ipv6"
        elif k in ("dst", "sport", "dport"):
            cur[k] = v
        elif k in ("packets", "bytes"):
            try:
                cur[k] = int(v)
            except ValueError:
                pass
        elif k == "mark":
            mark = v

    if not orig["src"] and not orig["dst"]:
        return None

    return {
        "family": family,
        "proto": proto,
        "timeout": int(timeout) if timeout.isdigit() else 0,
        "state": state or ("ASSURED" if "ASSURED" in flags else ""),
        "src": orig["src"],
        "dst": orig["dst"],
        "sport": orig["sport"],
        "dport": orig["dport"],
        "reply_src": reply["src"],
        "reply_dst": reply["dst"],
        "packets": orig["packets"] + reply["packets"],
        "bytes": orig["bytes"] + reply["bytes"],
        "mark": mark,
        "flags": flags,
    }


def _parse_mark_int(val: str):
    s = str(val or "").strip().lower()
    if not s:
        return None
    return int(s, 16) if s.startswith("0x") else int(s, 10)


def get_conntrack_state(proto="", ip_filter="", port="", mark="", state="", limit=200) -> dict:
    try:
        lim = max(1, min(500, int(limit or 200)))
    except ValueError:
        lim = 200

    cnt_raw = read_sysctl_value("net.netfilter.nf_conntrack_count")
    max_raw = read_sysctl_value("net.netfilter.nf_conntrack_max") or read_sysctl_value("net.nf_conntrack_max")
    count = int(cnt_raw) if (cnt_raw and cnt_raw.isdigit()) else 0
    max_val = int(max_raw) if (max_raw and max_raw.isdigit()) else 0

    has_cli = bool(shutil.which("conntrack"))
    raw_lines = []
    source = "none"

    scan_truncated = False
    if PROC_CONNTRACK.is_file():
        try:
            # Audit A-06: bounded streaming scan — stop at the line/byte cap
            # and flag the result as truncated instead of reading it all.
            raw_lines = []
            scan_bytes = 0
            with open(PROC_CONNTRACK, "r", encoding="utf-8", errors="ignore") as fh:
                for ln in fh:
                    if len(raw_lines) >= CONNTRACK_SCAN_MAX_LINES or scan_bytes >= CONNTRACK_SCAN_MAX_BYTES:
                        scan_truncated = True
                        break
                    raw_lines.append(ln)
                    scan_bytes += len(ln)
            source = "/proc/net/nf_conntrack"
        except OSError:
            raw_lines = []
    if not raw_lines and has_cli:
        res = _run(["conntrack", "-L"], timeout=10)
        if res.returncode == 0:
            raw_lines = res.stdout.splitlines()
            source = "conntrack -L"

    p_filt = str(proto or "").strip().lower()
    ip_filt = str(ip_filter or "").strip().lower()
    port_filt = str(port or "").strip()
    st_filt = str(state or "").strip().upper()
    mark_filt_int = None
    if str(mark or "").strip():
        try:
            mark_filt_int = _parse_mark_int(mark)
        except ValueError:
            mark_filt_int = -1

    entries = []
    total_parsed = 0
    total_matched = 0

    for ln in raw_lines:
        item = parse_conntrack_line(ln)
        if not item:
            continue
        total_parsed += 1
        if p_filt and p_filt != "all" and item["proto"].lower() != p_filt:
            continue
        if ip_filt and (ip_filt not in item["src"].lower() and ip_filt not in item["dst"].lower()
                        and ip_filt not in item["reply_src"].lower() and ip_filt not in item["reply_dst"].lower()):
            continue
        if port_filt and (item["sport"] != port_filt and item["dport"] != port_filt):
            continue
        if st_filt and st_filt != "ALL" and st_filt not in item["state"].upper():
            continue
        if mark_filt_int is not None:
            try:
                im = _parse_mark_int(item["mark"])
            except ValueError:
                im = None
            if im != mark_filt_int:
                continue
        total_matched += 1
        if len(entries) < lim:
            entries.append(item)

    if count == 0 and total_parsed > 0:
        count = total_parsed

    pct = round((count / max_val) * 100.0, 1) if max_val > 0 else 0.0
    return {
        "count": count,
        "max": max_val,
        "pct": pct,
        "source": source,
        "has_conntrack_cli": has_cli,
        "total_matched": total_matched,
        # Audit A-06: True also when the bounded proc scan hit its cap.
        "truncated": bool(scan_truncated or total_matched > len(entries)),
        "entries": entries,
    }


def delete_conntrack_flows(proto="", src="", dst="", sport="", dport="", mark="", flush_all=False) -> dict:
    if not shutil.which("conntrack"):
        raise RuntimeError(
            "conntrack CLI is not installed in the current live image. "
            "Install 'conntrack' or rebuild ISO (included by default in v4.3+)."
        )

    if flush_all:
        res = _run(["conntrack", "-F"], timeout=15)
        if res.returncode != 0:
            raise RuntimeError((res.stderr or res.stdout or "conntrack -F failed").strip())
        return {"ok": True, "message": (res.stderr or res.stdout or "Flushed conntrack table.").strip()}

    cmd = ["conntrack", "-D"]
    has_filter = False
    p = str(proto or "").strip().lower()
    if p and p != "all":
        if p not in ("tcp", "udp", "icmp", "icmpv6", "gre"):
            raise ValueError(f"Unsupported protocol: {p}")
        cmd.extend(["-p", p])
        has_filter = True

    s_ip = str(src or "").strip()
    if s_ip:
        ipaddress.ip_address(s_ip)
        cmd.extend(["-s", s_ip])
        has_filter = True

    d_ip = str(dst or "").strip()
    if d_ip:
        ipaddress.ip_address(d_ip)
        cmd.extend(["-d", d_ip])
        has_filter = True

    sp = str(sport or "").strip()
    dp = str(dport or "").strip()
    if (sp or dp) and p not in ("tcp", "udp"):
        raise ValueError("Protocol (tcp or udp) is required when filtering by port.")
    if sp:
        spi = int(sp)
        if spi < 1 or spi > 65535:
            raise ValueError("Source port must be 1-65535.")
        cmd.extend(["--orig-port-src", str(spi)])
        has_filter = True
    if dp:
        dpi = int(dp)
        if dpi < 1 or dpi > 65535:
            raise ValueError("Destination port must be 1-65535.")
        cmd.extend(["--orig-port-dst", str(dpi)])
        has_filter = True

    mk = str(mark or "").strip()
    if mk:
        mki = _parse_mark_int(mk)
        if mki is None or mki < 0 or mki > 0xFFFFFFFF:
            raise ValueError("Invalid ct mark value.")
        cmd.extend(["-m", str(mki)])
        has_filter = True

    if not has_filter:
        raise ValueError("Provide at least one filter (src, dst, proto, port, mark) or choose Flush All.")

    res = _run(cmd, timeout=15)
    out = (res.stderr or res.stdout or "").strip()
    if res.returncode != 0 and "0 flow entries have been deleted" not in out:
        raise RuntimeError(out or "conntrack -D failed")
    return {"ok": True, "cmd": " ".join(cmd), "message": out or "Matching flows deleted."}


# ==================== #6 NETWORK DIAGNOSTICS TOOLBOX ====================

def parse_ss_line(line: str):
    """Parse one line from `ss -tulnpH`."""
    parts = str(line or "").strip().split()
    if len(parts) < 5:
        return None
    proto = parts[0]
    state = parts[1]
    local = parts[4]
    peer = parts[5] if len(parts) > 5 else ""
    proc_raw = " ".join(parts[6:]) if len(parts) > 6 else ""

    addr, port = local, ""
    if "]:" in local:
        a, p = local.rsplit(":", 1)
        addr = a.strip("[]")
        port = p
    elif ":" in local:
        addr, port = local.rsplit(":", 1)

    proc_name = ""
    pid = ""
    m_name = re.search(r'\("([^"]+)"', proc_raw)
    if m_name:
        proc_name = m_name.group(1)
    m_pid = re.search(r"pid=(\d+)", proc_raw)
    if m_pid:
        pid = m_pid.group(1)

    return {
        "proto": proto,
        "state": state,
        "local": local,
        "addr": addr,
        "port": port,
        "peer": peer,
        "process": proc_name,
        "pid": pid,
    }


def get_listening_sockets() -> dict:
    res = _run(["ss", "-tulnpH"], timeout=10)
    if res.returncode != 0:
        raise RuntimeError((res.stderr or res.stdout or "ss failed").strip())
    sockets = []
    for ln in res.stdout.splitlines():
        row = parse_ss_line(ln)
        if row:
            sockets.append(row)
    sockets.sort(key=lambda x: (int(x["port"]) if x["port"].isdigit() else 999999, x["proto"], x["addr"]))
    return {"count": len(sockets), "sockets": sockets}


def get_neighbors() -> dict:
    res = _run(["ip", "-j", "neigh", "show"], timeout=10)
    if res.returncode != 0:
        raise RuntimeError((res.stderr or res.stdout or "ip neigh show failed").strip())
    raw = json.loads(res.stdout or "[]")
    neighbors = []
    for item in raw:
        ip_str = str(item.get("dst", "")).strip()
        if not ip_str:
            continue
        states = item.get("state") or []
        state_str = ",".join(states) if isinstance(states, list) else str(states)
        neighbors.append(
            {
                "ip": ip_str,
                "family": "ipv6" if ":" in ip_str else "ipv4",
                "dev": str(item.get("dev", "")),
                "lladdr": str(item.get("lladdr", "")),
                "state": state_str,
            }
        )
    neighbors.sort(key=lambda x: (x["family"], x["dev"], x["ip"]))
    return {"count": len(neighbors), "neighbors": neighbors}


def delete_neighbor(ip_addr="", dev="", flush_dev="") -> dict:
    fdev = str(flush_dev or "").strip()
    if fdev:
        safe_d = _safe_iface(fdev)
        res = _run(["ip", "neigh", "flush", "dev", safe_d], timeout=10)
        if res.returncode != 0:
            raise RuntimeError((res.stderr or res.stdout or "ip neigh flush failed").strip())
        return {"ok": True, "message": f"Flushed neighbor cache on {safe_d}."}

    ip_s = str(ip_addr or "").strip()
    dev_s = _safe_iface(dev)
    if not ip_s:
        raise ValueError("IP address is required.")
    ipaddress.ip_address(ip_s)
    res = _run(["ip", "neigh", "del", ip_s, "dev", dev_s], timeout=10)
    if res.returncode != 0:
        raise RuntimeError((res.stderr or res.stdout or "ip neigh del failed").strip())
    return {"ok": True, "message": f"Deleted neighbor {ip_s} on {dev_s}."}


def validate_bpf_filter(bpf_filter: str) -> list:
    s = str(bpf_filter or "").strip()
    if not s:
        return []
    if len(s) > 180:
        raise ValueError("BPF filter exceeds 180 characters.")
    if not _BPF_ALLOWED_RE.match(s):
        raise ValueError("BPF filter contains disallowed characters.")
    tokens = shlex.split(s)
    if len(tokens) > 32:
        raise ValueError("BPF filter has too many tokens.")
    for tok in tokens:
        if tok.startswith("-"):
            raise ValueError(f"BPF filter token cannot start with '-': {tok}")
    return tokens


def run_bounded_tcpdump(iface="any", bpf_filter="", duration=6, max_packets=120) -> dict:
    if not shutil.which("tcpdump"):
        raise RuntimeError("tcpdump is not installed on this host.")
    ifc = str(iface or "any").strip()
    if ifc != "any":
        ifc = _safe_iface(ifc)
    try:
        dur = max(2, min(15, int(duration or 6)))
    except ValueError:
        dur = 6
    try:
        maxp = max(1, min(200, int(max_packets or 120)))
    except ValueError:
        maxp = 120
    bpf_tokens = validate_bpf_filter(bpf_filter)

    if not _TCPDUMP_LOCK.acquire(blocking=False):
        raise RuntimeError("Another tcpdump capture is currently in progress. Please wait.")

    try:
        try:
            PCAP_PATH.unlink(missing_ok=True)
        except OSError:
            pass
        cmd = ["tcpdump", "-U", "-i", ifc, "-c", str(maxp), "-nn", "-s", "256", "-w", str(PCAP_PATH)]
        if bpf_tokens:
            cmd.append("--")
            cmd.extend(bpf_tokens)
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        stderr_out = ""
        try:
            _, stderr_out = proc.communicate(timeout=dur)
        except subprocess.TimeoutExpired:
            proc.send_signal(signal.SIGINT)
            try:
                _, stderr_out = proc.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                _, stderr_out = proc.communicate(timeout=2)

        if proc.returncode not in (0, -2, 130) and not PCAP_PATH.is_file():
            raise RuntimeError((stderr_out or "tcpdump capture failed").strip())

        packets = []
        pcap_size = PCAP_PATH.stat().st_size if PCAP_PATH.is_file() else 0
        if pcap_size > 24:
            rd = _run(["tcpdump", "-nn", "-tt", "-r", str(PCAP_PATH)], timeout=10)
            if rd.returncode == 0:
                for ln in rd.stdout.splitlines()[:maxp]:
                    s = ln.strip()
                    if not s:
                        continue
                    sp = s.split(None, 1)
                    ts_str = sp[0]
                    detail = sp[1] if len(sp) > 1 else ""
                    packets.append({"ts": ts_str, "detail": detail})

        return {
            "ok": True,
            "iface": ifc,
            "bpf": " ".join(bpf_tokens),
            "duration": dur,
            "max_packets": maxp,
            "count": len(packets),
            "pcap_size": pcap_size,
            "pcap_ready": PCAP_PATH.is_file() and pcap_size > 0,
            "packets": packets,
            "cmd": " ".join(cmd),
        }
    finally:
        _TCPDUMP_LOCK.release()


# ==================== #8 PHYSICAL NIC HARDWARE, QUEUES & RPS (ethtool) ====================

def parse_ethtool_info(text: str) -> dict:
    out = {"speed": "", "duplex": "", "auto_neg": "", "link_detected": ""}
    for raw in str(text or "").splitlines():
        ln = raw.strip()
        if ":" not in ln:
            continue
        k, v = [p.strip() for p in ln.split(":", 1)]
        kl = k.lower()
        if kl == "speed":
            out["speed"] = v
        elif kl == "duplex":
            out["duplex"] = v
        elif kl == "auto-negotiation":
            out["auto_neg"] = v
        elif kl == "link detected":
            out["link_detected"] = v
    return out


def parse_ethtool_driver(text: str) -> dict:
    out = {"driver": "", "version": "", "firmware": "", "bus_info": ""}
    for raw in str(text or "").splitlines():
        ln = raw.strip()
        if ":" not in ln:
            continue
        k, v = [p.strip() for p in ln.split(":", 1)]
        kl = k.lower()
        if kl == "driver":
            out["driver"] = v
        elif kl == "version":
            out["version"] = v
        elif kl == "firmware-version":
            out["firmware"] = v
        elif kl == "bus-info":
            out["bus_info"] = v
    return out


def parse_ethtool_features(text: str) -> dict:
    raw_map = {}
    for raw in str(text or "").splitlines():
        ln = raw.strip()
        if ":" not in ln:
            continue
        k, v = [p.strip() for p in ln.split(":", 1)]
        vl = v.lower()
        enabled = True if vl.startswith("on") else (False if vl.startswith("off") else None)
        fixed = "[fixed]" in vl
        raw_map[k.lower()] = {"enabled": enabled, "fixed": fixed}

    out = {}
    for ui_key, (et_key, _flag) in ETHTOOL_FEATURE_MAP.items():
        if et_key in raw_map:
            out[ui_key] = raw_map[et_key]
        else:
            out[ui_key] = {"enabled": None, "fixed": True}
    return out


def parse_ethtool_eee(text: str) -> dict:
    s = str(text or "")
    sl = s.lower()
    if not s.strip() or "not supported" in sl or "operation not supported" in sl:
        return {"supported": False, "enabled": None, "status_text": "Not supported"}
    enabled = None
    status_text = ""
    for raw in s.splitlines():
        ln = raw.strip()
        if ln.lower().startswith("eee status:"):
            status_text = ln.split(":", 1)[1].strip()
            low = status_text.lower()
            if "enabled" in low:
                enabled = True
            elif "disabled" in low:
                enabled = False
            break
    return {"supported": enabled is not None, "enabled": enabled, "status_text": status_text or "Unknown"}


def _parse_ethtool_section_ints(text: str, keys: tuple) -> dict:
    """Parse 'Pre-set maximums:' and 'Current hardware settings:' blocks from ethtool -l / -g."""
    res = {"max": {k: None for k in keys}, "current": {k: None for k in keys}}
    section = None
    for raw in str(text or "").splitlines():
        ln = raw.strip()
        low = ln.lower()
        if low.startswith("pre-set maximums"):
            section = "max"
            continue
        if low.startswith("current hardware settings"):
            section = "current"
            continue
        if not section or ":" not in ln:
            continue
        k, v = [p.strip() for p in ln.split(":", 1)]
        kl = k.lower()
        if kl in keys and v.isdigit():
            res[section][kl] = int(v)
    return res


def parse_ethtool_channels(text: str) -> dict:
    s = str(text or "")
    if not s.strip() or "operation not supported" in s.lower() or "not supported" in s.lower():
        return {"supported": False, "adjustable": False, "max": {}, "current": {}}
    parsed = _parse_ethtool_section_ints(s, ("rx", "tx", "other", "combined"))
    mx = parsed["max"]
    cur = parsed["current"]
    has_any = any(v is not None for v in mx.values())
    adjustable = any((mx.get(k) or 0) > 1 for k in ("rx", "tx", "combined"))
    return {"supported": has_any, "adjustable": adjustable, "max": mx, "current": cur}


def parse_ethtool_ring(text: str) -> dict:
    s = str(text or "")
    if not s.strip() or "operation not supported" in s.lower() or "not supported" in s.lower():
        return {"supported": False, "adjustable": False, "max": {}, "current": {}}
    parsed = _parse_ethtool_section_ints(s, ("rx", "tx"))
    mx = parsed["max"]
    cur = parsed["current"]
    has_any = any(v is not None for v in mx.values())
    adjustable = any((mx.get(k) or 0) > 0 for k in ("rx", "tx"))
    return {"supported": has_any, "adjustable": adjustable, "max": mx, "current": cur}


def parse_ethtool_stats_errors(text: str) -> list:
    err_re = re.compile(r"(err|drop|crc|miss|fifo|over|fail|coll|runt|jabber|align|abort)", re.I)
    rows = []
    for raw in str(text or "").splitlines():
        ln = raw.strip()
        if ":" not in ln:
            continue
        k, v = [p.strip() for p in ln.split(":", 1)]
        if not err_re.search(k):
            continue
        try:
            iv = int(v)
        except ValueError:
            continue
        rows.append({"name": k, "value": iv})
    rows.sort(key=lambda x: (0 if x["value"] > 0 else 1, -x["value"], x["name"]))
    return rows[:24]


def get_nic_rps_state(iface: str) -> dict:
    """Read software multi-queue RPS (Receive Packet Steering) state from /sys/class/net/<iface>/queues."""
    qdir = Path(f"/sys/class/net/{iface}/queues")
    cpu_count = os.cpu_count() or 1
    all_mask = f"{(1 << min(cpu_count, 64)) - 1:x}"
    rx_queues = sorted(qdir.glob("rx-*")) if qdir.is_dir() else []
    masks = []
    flow_cnts = []
    for q in rx_queues:
        p_cpu = q / "rps_cpus"
        p_flw = q / "rps_flow_cnt"
        try:
            if p_cpu.is_file():
                masks.append(p_cpu.read_text(encoding="utf-8", errors="ignore").strip())
        except OSError:
            pass
        try:
            if p_flw.is_file():
                flow_cnts.append(p_flw.read_text(encoding="utf-8", errors="ignore").strip())
        except OSError:
            pass
    enabled = any(any(ch not in ("0", ",") for ch in m) for m in masks)
    return {
        "supported": len(rx_queues) > 0 and cpu_count > 1,
        "cpu_count": cpu_count,
        "rx_queue_count": len(rx_queues),
        "enabled": enabled,
        "current_mask": masks[0] if masks else "0",
        "all_cpu_mask": all_mask,
        "flow_cnt": flow_cnts[0] if flow_cnts else "0",
    }


def apply_nic_rps(iface: str, enabled: bool) -> str:
    qdir = Path(f"/sys/class/net/{iface}/queues")
    cpu_count = os.cpu_count() or 1
    rx_queues = sorted(qdir.glob("rx-*")) if qdir.is_dir() else []
    if not rx_queues:
        raise RuntimeError(f"No RX queues exposed under {qdir}")
    mask = f"{(1 << min(cpu_count, 64)) - 1:x}" if enabled else "0"
    flow_cnt = str(4096 // max(1, len(rx_queues))) if enabled else "0"
    if enabled:
        cur_global = read_sysctl_value("net.core.rps_sock_flow_entries")
        if cur_global is not None and (not cur_global.isdigit() or int(cur_global) < 4096):
            _run(["sysctl", "-w", "net.core.rps_sock_flow_entries=4096"], timeout=5)
    for q in rx_queues:
        p_cpu = q / "rps_cpus"
        if p_cpu.is_file():
            p_cpu.write_text(mask + "\n", encoding="utf-8")
        p_flw = q / "rps_flow_cnt"
        if p_flw.is_file():
            try:
                p_flw.write_text(flow_cnt + "\n", encoding="utf-8")
            except OSError:
                pass
    return f"rps={'on(0x' + mask + ')' if enabled else 'off'}"


def load_ethtool_config() -> dict:
    if not ETHTOOL_CONF.is_file():
        return {}
    try:
        data = json.loads(ETHTOOL_CONF.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_ethtool_config(cfg: dict):
    ETHTOOL_CONF.parent.mkdir(parents=True, exist_ok=True)
    tmp = ETHTOOL_CONF.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, ETHTOOL_CONF)


def _assert_physical_nic(iface: str) -> str:
    safe = _safe_iface(iface)
    dev_path = Path(f"/sys/class/net/{safe}/device")
    if not dev_path.exists():
        raise ValueError(f"Interface '{safe}' is not a physical NIC.")
    return safe


def get_nic_ethtool(iface: str) -> dict:
    safe = _assert_physical_nic(iface)
    if not shutil.which("ethtool"):
        raise RuntimeError("ethtool is not installed on this host.")

    r_info = _run(["ethtool", safe], timeout=8)
    r_drv = _run(["ethtool", "-i", safe], timeout=8)
    r_feat = _run(["ethtool", "-k", safe], timeout=8)
    r_eee = _run(["ethtool", "--show-eee", safe], timeout=8)
    r_chan = _run(["ethtool", "-l", safe], timeout=8)
    r_ring = _run(["ethtool", "-g", safe], timeout=8)
    r_stat = _run(["ethtool", "-S", safe], timeout=8)

    saved_all = load_ethtool_config()
    return {
        "iface": safe,
        "info": parse_ethtool_info(r_info.stdout),
        "driver": parse_ethtool_driver(r_drv.stdout),
        "features": parse_ethtool_features(r_feat.stdout),
        "eee": parse_ethtool_eee((r_eee.stdout or "") + "\n" + (r_eee.stderr or "")),
        "channels": parse_ethtool_channels((r_chan.stdout or "") + "\n" + (r_chan.stderr or "")),
        "ring": parse_ethtool_ring((r_ring.stdout or "") + "\n" + (r_ring.stderr or "")),
        "rps": get_nic_rps_state(safe),
        "error_stats": parse_ethtool_stats_errors(r_stat.stdout if r_stat.returncode == 0 else ""),
        "saved": saved_all.get(safe) or {},
    }


def apply_nic_ethtool(iface: str, opts: dict, persist=True) -> dict:
    safe = _assert_physical_nic(iface)
    if not shutil.which("ethtool"):
        raise RuntimeError("ethtool is not installed on this host.")
    if not isinstance(opts, dict):
        raise ValueError("ethtool options must be a JSON object.")

    applied = []
    warnings = []
    to_save = {}

    for ui_key, (_et_key, flag) in ETHTOOL_FEATURE_MAP.items():
        if ui_key not in opts or opts[ui_key] is None:
            continue
        val_bool = bool(opts[ui_key])
        mode = "on" if val_bool else "off"
        res = _run(["ethtool", "-K", safe, flag, mode], timeout=8)
        if res.returncode == 0:
            applied.append(f"{flag}={mode}")
            to_save[ui_key] = val_bool
        else:
            err = (res.stderr or res.stdout or "").strip()
            warnings.append(f"{flag}={mode}: {err}")

    if "eee" in opts and opts["eee"] is not None:
        eee_bool = bool(opts["eee"])
        mode = "on" if eee_bool else "off"
        res = _run(["ethtool", "--set-eee", safe, "eee", mode], timeout=8)
        if res.returncode == 0:
            applied.append(f"eee={mode}")
            to_save["eee"] = eee_bool
        else:
            err = (res.stderr or res.stdout or "").strip()
            warnings.append(f"eee={mode}: {err}")

    # Hardware multi-queue channels (ethtool -L)
    chan_opts = opts.get("channels")
    if isinstance(chan_opts, dict):
        cmd = ["ethtool", "-L", safe]
        saved_ch = {}
        for ck in ("combined", "rx", "tx"):
            if ck in chan_opts and chan_opts[ck] is not None and str(chan_opts[ck]).strip() != "":
                iv = int(chan_opts[ck])
                if iv < 1 or iv > 128:
                    raise ValueError(f"Channel {ck} must be between 1 and 128.")
                cmd.extend([ck, str(iv)])
                saved_ch[ck] = iv
        if saved_ch:
            res = _run(cmd, timeout=8)
            if res.returncode == 0:
                applied.append("channels:" + ",".join(f"{k}={v}" for k, v in saved_ch.items()))
                to_save["channels"] = saved_ch
            else:
                warnings.append(f"channels: {(res.stderr or res.stdout or '').strip()}")

    # Hardware ring buffer (ethtool -G)
    ring_opts = opts.get("ring")
    if isinstance(ring_opts, dict):
        cmd = ["ethtool", "-G", safe]
        saved_rg = {}
        for rk in ("rx", "tx"):
            if rk in ring_opts and ring_opts[rk] is not None and str(ring_opts[rk]).strip() != "":
                iv = int(ring_opts[rk])
                if iv < 32 or iv > 16384:
                    raise ValueError(f"Ring {rk} must be between 32 and 16384.")
                cmd.extend([rk, str(iv)])
                saved_rg[rk] = iv
        if saved_rg:
            res = _run(cmd, timeout=8)
            if res.returncode == 0:
                applied.append("ring:" + ",".join(f"{k}={v}" for k, v in saved_rg.items()))
                to_save["ring"] = saved_rg
            else:
                err = (res.stderr or res.stdout or "").strip()
                if "no change" not in err.lower():
                    warnings.append(f"ring: {err}")

    # Software multi-queue RPS
    if "rps" in opts and opts["rps"] is not None:
        rps_bool = bool(opts["rps"])
        try:
            applied.append(apply_nic_rps(safe, rps_bool))
            to_save["rps"] = rps_bool
        except Exception as exc:
            warnings.append(f"rps: {exc}")

    if persist and to_save:
        cfg = load_ethtool_config()
        cur = cfg.get(safe) if isinstance(cfg.get(safe), dict) else {}
        cur.update(to_save)
        cfg[safe] = cur
        save_ethtool_config(cfg)

    return {
        "ok": True,
        "iface": safe,
        "applied": applied,
        "warnings": warnings,
        "state": get_nic_ethtool(safe),
    }


def restore_ethtool_from_config() -> dict:
    cfg = load_ethtool_config()
    restored = []
    warnings = []
    for iface, opts in cfg.items():
        if not isinstance(opts, dict):
            continue
        try:
            res = apply_nic_ethtool(iface, opts, persist=False)
            restored.extend([f"{iface}:{a}" for a in res.get("applied", [])])
            warnings.extend([f"{iface}:{w}" for w in res.get("warnings", [])])
        except Exception as exc:
            warnings.append(f"{iface}: {exc}")
    return {"restored": restored, "warnings": warnings}
