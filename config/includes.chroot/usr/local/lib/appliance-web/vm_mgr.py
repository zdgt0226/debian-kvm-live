"""
Libvirt KVM Virtual Machine & PCIe IOMMU Passthrough Manager (v4).
- Runs VM disks from dedicated /run/vm tmpfs with cache='writeback' (fixes tmpfs O_DIRECT EINVAL)
- Supports macvtap (<interface type='direct' mode='passthrough'>) + bridge + VFIO PCI hostdev
- Preserves SMBIOS <uuid> and fixed MAC addresses across VM edits (protects RouterOS CHR licenses)
- Single source of truth for VFIO BDFs: /etc/appliance/network.json (no legacy vfio.json)
- Session-aware active-NIC protection (locks only active management NIC & its IOMMU group peers)
- Detached ACPI shutdown-commit-restart workflow (commit_vm_to_usb) updating USB /v2/images/*.sha256
"""

import contextlib
import fcntl
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path

import network_mgr
import persistence_mgr

RAM_VM_DIR = Path("/run/vm")
VALID_EXTS = (".img", ".qcow2", ".raw", ".vmdk")
VFIO_APPLY_BIN = "/usr/local/sbin/apply-vfio-bindings.sh"
COMMIT_VM_BIN = Path("/usr/local/sbin/commit-vm")
COMMIT_STATUS_FILE = Path("/run/appliance-commit-status.json")
COMMIT_LOCK_FILE = Path("/run/appliance-commit.lock")

_COMMIT_LOCK = threading.Lock()
_COMMIT_STATUS = {"running": False, "vm": "", "state": "idle", "message": "", "unit": "", "updated_ts": 0}


def _set_commit_status(**kwargs):
    _COMMIT_STATUS.update(kwargs)
    _COMMIT_STATUS["updated_ts"] = int(time.time())
    try:
        COMMIT_STATUS_FILE.parent.mkdir(parents=True, exist_ok=True)
        tmp = COMMIT_STATUS_FILE.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(_COMMIT_STATUS, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(tmp, COMMIT_STATUS_FILE)
    except OSError:
        pass


def _commit_lock_busy() -> bool:
    try:
        fd = os.open(str(COMMIT_LOCK_FILE), os.O_CREAT | os.O_RDWR, 0o600)
    except OSError:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    except BlockingIOError:
        return True
    finally:
        os.close(fd)


@contextlib.contextmanager
def _cross_process_commit_lock():
    fd = None
    try:
        COMMIT_LOCK_FILE.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(COMMIT_LOCK_FILE), os.O_CREAT | os.O_RDWR, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        if fd is not None:
            os.close(fd)
        raise RuntimeError(f"Commit already in progress for {get_commit_status().get('vm') or 'another VM'}")
    except OSError:
        if fd is not None:
            os.close(fd)
            fd = None
    try:
        yield
    finally:
        if fd is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)


def get_commit_status() -> dict:
    status = dict(_COMMIT_STATUS)
    try:
        if COMMIT_STATUS_FILE.is_file():
            raw = json.loads(COMMIT_STATUS_FILE.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                status.update(raw)
    except Exception:
        pass

    # If a systemd-run commit unit died unexpectedly (e.g., OOM), reconcile stale running=True
    if status.get("running") and status.get("unit") and Path("/run/systemd/system").is_dir():
        age = time.time() - float(status.get("updated_ts") or 0)
        if age > 5 and not _commit_lock_busy():
            r = _run(["systemctl", "is-active", str(status["unit"])], timeout=5)
            if r.returncode != 0 and r.stdout.strip() not in ("active", "activating"):
                status["running"] = False
                if status.get("state") not in ("ok", "error"):
                    status["state"] = "error"
                    status["message"] = status.get("message") or "Detached commit unit exited unexpectedly."
                _set_commit_status(**status)
    return status


@contextlib.contextmanager
def _config_lock():
    fn = getattr(persistence_mgr, "config_lock", None)
    if callable(fn):
        with fn():
            yield
    else:
        yield


def _run(cmd, timeout=60):
    return subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)


def _detect_disk_format(path_str: str) -> str:
    low = path_str.lower()
    if low.endswith(".qcow2"):
        return "qcow2"
    if low.endswith(".vmdk"):
        return "vmdk"
    return "raw"


def get_host_cpu_info():
    logical = os.cpu_count() or 1
    physical_cores = set()
    try:
        cur_phys = "0"
        for ln in Path("/proc/cpuinfo").read_text().splitlines():
            if ln.startswith("physical id"):
                cur_phys = ln.split(":", 1)[1].strip()
            elif ln.startswith("core id"):
                physical_cores.add((cur_phys, ln.split(":", 1)[1].strip()))
    except Exception:
        pass
    phys_count = len(physical_cores) or logical
    threads_per_core = max(1, logical // max(1, phys_count))
    return {
        "logical_cpus": logical,
        "physical_cores": phys_count,
        "threads_per_core": threads_per_core,
        "smt_supported": threads_per_core > 1,
    }


def list_templates():
    """Discover VM disk images directly from /run/vm (preloaded 1x from USB /v2/images/)."""
    RAM_VM_DIR.mkdir(parents=True, exist_ok=True)
    items = []
    for p in sorted(RAM_VM_DIR.iterdir(), key=lambda x: x.name.lower()):
        if not p.is_file() or not p.name.lower().endswith(VALID_EXTS):
            continue
        st = p.stat()
        items.append(
            {
                "name": p.name,
                "path": str(p),
                "size": st.st_size,
                "format": _detect_disk_format(p.name),
                "in_ram": True,
                "ram_path": str(p),
            }
        )
    return items


def _parse_domain_xml(xml_text: str):
    info = {
        "uuid": "",
        "vcpu": 1,
        "sockets": 1,
        "cores": 1,
        "threads": 1,
        "cpu_mode": "host-passthrough",
        "cpu_pin": "",
        "memory_mb": 256,
        "firmware": "bios",
        "disks": [],
        "nics": [],
        "pci_devices": [],
    }
    try:
        root = ET.fromstring(xml_text)
        uuid_el = root.find("uuid")
        if uuid_el is not None and uuid_el.text:
            info["uuid"] = uuid_el.text.strip()
        vcpu_el = root.find("vcpu")
        if vcpu_el is not None and vcpu_el.text:
            info["vcpu"] = int(vcpu_el.text.strip())
        cpu_el = root.find("cpu")
        if cpu_el is not None:
            info["cpu_mode"] = cpu_el.attrib.get("mode", "host-passthrough")
            topo = cpu_el.find("topology")
            if topo is not None:
                info["sockets"] = int(topo.attrib.get("sockets", 1))
                info["cores"] = int(topo.attrib.get("cores", info["vcpu"]))
                info["threads"] = int(topo.attrib.get("threads", 1))
            else:
                info["cores"] = info["vcpu"]
        else:
            info["cores"] = info["vcpu"]

        pins = [p.attrib.get("cpuset", "") for p in root.findall("./cputune/vcpupin") if p.attrib.get("cpuset")]
        if pins:
            info["cpu_pin"] = ",".join(pins)

        mem_el = root.find("memory")
        if mem_el is not None and mem_el.text:
            val = int(mem_el.text.strip())
            unit = (mem_el.attrib.get("unit") or "KiB").lower()
            if unit in ("kib", "k", "kb"):
                info["memory_mb"] = max(1, val // 1024)
            elif unit in ("mib", "m", "mb"):
                info["memory_mb"] = val
            elif unit in ("gib", "g", "gb"):
                info["memory_mb"] = val * 1024

        for disk in root.findall("./devices/disk"):
            if disk.attrib.get("device") != "disk":
                continue
            src = disk.find("source")
            tgt = disk.find("target")
            drv = disk.find("driver")
            fpath = src.attrib.get("file", "") if src is not None else ""
            info["disks"].append(
                {
                    "file": fpath,
                    "bus": tgt.attrib.get("bus", "virtio") if tgt is not None else "virtio",
                    "format": drv.attrib.get("type", "raw") if drv is not None else "raw",
                    "cache": drv.attrib.get("cache", "") if drv is not None else "",
                    "in_ram": fpath.startswith("/run/vm/"),
                }
            )

        for iface in root.findall("./devices/interface"):
            itype = iface.attrib.get("type", "")
            src = iface.find("source")
            mdl = iface.find("model")
            mac = iface.find("mac")
            target = ""
            mode = ""
            if src is not None:
                target = src.attrib.get("bridge") or src.attrib.get("dev") or src.attrib.get("network") or ""
                mode = src.attrib.get("mode", "")
            info["nics"].append(
                {
                    "type": itype,
                    "target": target,
                    "mode": mode,
                    "model": mdl.attrib.get("type", "virtio") if mdl is not None else "virtio",
                    "mac": mac.attrib.get("address", "") if mac is not None else "",
                }
            )

        for hdev in root.findall("./devices/hostdev"):
            if hdev.attrib.get("type") != "pci":
                continue
            addr = hdev.find("./source/address")
            if addr is not None:
                dom = addr.attrib.get("domain", "0x0000").replace("0x", "").zfill(4)
                bus = addr.attrib.get("bus", "0x00").replace("0x", "").zfill(2)
                slot = addr.attrib.get("slot", "0x00").replace("0x", "").zfill(2)
                func = addr.attrib.get("function", "0x0").replace("0x", "")
                info["pci_devices"].append(f"{dom}:{bus}:{slot}.{func}")
    except Exception:
        pass
    return info


def parse_virsh_domstats(text: str) -> dict:
    """Parse `virsh domstats --list-running --cpu-total --balloon --vcpu --interface` output."""
    stats = {}
    cur_name = ""
    for raw in str(text or "").splitlines():
        ln = raw.strip()
        if not ln:
            continue
        m = re.match(r"^Domain:\s*'([^']+)'$", ln)
        if m:
            cur_name = m.group(1)
            stats[cur_name] = {
                "cpu_time_ns": 0,
                "vcpu_count": 1,
                "mem_rss_kb": 0,
                "mem_cur_kb": 0,
                "mem_max_kb": 0,
                "mem_usable_kb": 0,
                "net_rx_bytes": 0,
                "net_tx_bytes": 0,
            }
            continue
        if not cur_name or "=" not in ln:
            continue
        k, v = ln.split("=", 1)
        k = k.strip()
        v = v.strip()
        if not v.isdigit():
            continue
        iv = int(v)
        rec = stats[cur_name]
        if k == "cpu.time":
            rec["cpu_time_ns"] = iv
        elif k == "vcpu.current":
            rec["vcpu_count"] = max(1, iv)
        elif k == "balloon.rss":
            rec["mem_rss_kb"] = iv
        elif k == "balloon.current":
            rec["mem_cur_kb"] = iv
        elif k == "balloon.maximum":
            rec["mem_max_kb"] = iv
        elif k == "balloon.usable":
            rec["mem_usable_kb"] = iv
        elif re.match(r"^net\.\d+\.rx\.bytes$", k):
            rec["net_rx_bytes"] += iv
        elif re.match(r"^net\.\d+\.tx\.bytes$", k):
            rec["net_tx_bytes"] += iv

    out = {}
    for name, rec in stats.items():
        rss_kb = rec["mem_rss_kb"] or rec["mem_cur_kb"]
        cur_kb = rec["mem_cur_kb"] or rec["mem_max_kb"]
        out[name] = {
            "cpu_time_ns": rec["cpu_time_ns"],
            "vcpu_count": rec["vcpu_count"],
            "mem_rss_mb": round(rss_kb / 1024.0, 1) if rss_kb else 0.0,
            "mem_cur_mb": round(cur_kb / 1024.0, 1) if cur_kb else 0.0,
            "mem_max_mb": round(rec["mem_max_kb"] / 1024.0, 1) if rec["mem_max_kb"] else 0.0,
            "mem_mode": "guest" if rec["mem_usable_kb"] > 0 else "rss",
            "net_rx_bytes": rec["net_rx_bytes"],
            "net_tx_bytes": rec["net_tx_bytes"],
        }
    return out


def get_vm_stats() -> dict:
    """On-demand lightweight CPU, Host RSS RAM & vNIC telemetry for running domains (zero background threads)."""
    ts = time.monotonic()
    res = _run(["virsh", "domstats", "--list-running", "--cpu-total", "--balloon", "--vcpu", "--interface"], timeout=10)
    if res.returncode != 0:
        return {"ts": ts, "stats": {}}
    return {"ts": ts, "stats": parse_virsh_domstats(res.stdout)}


def list_vms():
    res = _run(["virsh", "list", "--all", "--name"])
    if res.returncode != 0:
        return {
            "available": False,
            "error": res.stderr.strip() or "libvirtd unavailable",
            "host_cpu": get_host_cpu_info(),
            "commit_status": get_commit_status(),
            "vms": [],
        }

    autostart_set = set(persistence_mgr.load_autostart().get("vms", []))
    as_res = _run(["virsh", "list", "--all", "--autostart", "--name"])
    if as_res.returncode == 0:
        autostart_set |= {ln.strip() for ln in as_res.stdout.splitlines() if ln.strip()}

    live_stats = get_vm_stats().get("stats", {})

    vms = []
    for name in [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]:
        st_res = _run(["virsh", "domstate", name])
        state = st_res.stdout.strip() if st_res.returncode == 0 else "unknown"
        xml_res = _run(["virsh", "dumpxml", name])
        parsed = _parse_domain_xml(xml_res.stdout) if xml_res.returncode == 0 else {}
        vms.append({
            "name": name,
            "state": state,
            "autostart": name in autostart_set,
            "stats": live_stats.get(name) if state == "running" else None,
            **parsed,
        })

    return {
        "available": True,
        "error": "",
        "host_cpu": get_host_cpu_info(),
        "commit_status": get_commit_status(),
        "vms": vms,
    }


def _parse_cpu_pin_list(pin_str: str, logical_cpus: int):
    pin_str = (pin_str or "").strip()
    if not pin_str:
        return []
    cpus = []
    for part in pin_str.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            lo, hi = int(a), int(b)
            if lo < 0 or hi >= logical_cpus or lo > hi:
                raise ValueError(f"CPU pin range '{part}' out of host bounds (0..{logical_cpus - 1})")
            cpus.extend(range(lo, hi + 1))
        else:
            c = int(part)
            if c < 0 or c >= logical_cpus:
                raise ValueError(f"CPU pin index {c} out of host bounds (0..{logical_cpus - 1})")
            cpus.append(c)
    return cpus


def _format_pci_hostdev(addr: str) -> str:
    m = re.match(r"^([0-9a-fA-F]{4}):([0-9a-fA-F]{2}):([0-9a-fA-F]{2})\.([0-7])$", addr.strip())
    if not m:
        raise ValueError(f"Invalid PCI BDF address '{addr}' (expected e.g. 0000:01:00.0)")
    dom, bus, slot, func = m.groups()
    return (
        "    <hostdev mode='subsystem' type='pci' managed='yes'>\n"
        "      <source>\n"
        f"        <address domain='0x{dom.lower()}' bus='0x{bus.lower()}' slot='0x{slot.lower()}' function='0x{func}'/>\n"
        "      </source>\n"
        "    </hostdev>"
    )


def _sync_vm_autostart(name: str, enabled: bool):
    with _config_lock():
        auto = persistence_mgr.load_autostart()
        vms = set(auto.get("vms", []))
        if enabled:
            vms.add(name)
            _run(["virsh", "autostart", name])
        else:
            vms.discard(name)
            _run(["virsh", "autostart", "--disable", name])
        auto["vms"] = sorted(vms)
        persistence_mgr.save_autostart(auto)


def create_or_update_vm(payload: dict):
    name = str(payload.get("name", "")).strip()
    if not re.match(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$", name):
        raise ValueError("VM name must start with alphanumeric and contain only letters, digits, '-' or '_'")

    sockets = int(payload.get("sockets") or 1)
    cores = int(payload.get("cores") or payload.get("vcpu") or 2)
    threads = int(payload.get("threads") or 1)
    if sockets < 1 or sockets > 8 or cores < 1 or cores > 64 or threads < 1 or threads > 2:
        raise ValueError("Invalid CPU topology (sockets 1..8, cores 1..64, threads 1..2)")
    vcpu = sockets * cores * threads
    if vcpu > 64:
        raise ValueError("Total vCPU count exceeds 64")

    cpu_mode = str(payload.get("cpu_mode", "host-passthrough")).strip()
    if cpu_mode not in ("host-passthrough", "host-model"):
        raise ValueError("CPU mode must be host-passthrough or host-model")

    host_cpus = os.cpu_count() or 1
    pin_list = _parse_cpu_pin_list(str(payload.get("cpu_pin", "")), host_cpus)

    memory_mb = int(payload.get("memory_mb", 512))
    if memory_mb < 64 or memory_mb > 65536:
        raise ValueError("Memory out of range (64..65536 MiB)")

    image_name = str(payload.get("template") or payload.get("image") or "").strip()
    if not image_name or "/" in image_name or "\\" in image_name:
        raise ValueError("Please select a valid disk image in /run/vm (upload via Backup & Images first)")
    disk_path = RAM_VM_DIR / image_name
    if not disk_path.is_file():
        raise ValueError(f"VM disk image not found in /run/vm: {disk_path}")

    disk_bus = str(payload.get("disk_bus", "virtio")).strip()
    if disk_bus not in ("virtio", "sata", "ide"):
        raise ValueError("Disk bus must be virtio, sata, or ide")

    autostart = bool(payload.get("autostart", True))
    start_now = bool(payload.get("start_now", False))

    # Preserve existing domain UUID and NIC MACs when updating an existing VM (protects RouterOS CHR license!)
    # Match existing NICs by (normalized_type, target, mode) first so deleting/reordering NICs does not scramble MACs.
    existing_uuid = ""
    existing_nics = []
    ex_res = _run(["virsh", "dumpxml", name])
    if ex_res.returncode == 0 and ex_res.stdout:
        ex_parsed = _parse_domain_xml(ex_res.stdout)
        existing_uuid = ex_parsed.get("uuid", "")
        existing_nics = ex_parsed.get("nics", [])

    nics = payload.get("nics") or []
    pci_devices = payload.get("pci_devices") or []
    if not nics and not pci_devices:
        raise ValueError("Attach at least one virtual NIC (bridge/macvtap) or PCIe passthrough device.")

    used_ex_indices = set()
    nic_xml_parts = []
    for idx, n in enumerate(nics):
        ntype = str(n.get("type", "bridge")).strip().lower()
        norm_type = "direct" if ntype in ("macvtap", "direct") else "bridge"
        target = str(n.get("target") or n.get("bridge") or n.get("dev") or "").strip()
        mt_mode = str(n.get("mode", "passthrough")).strip().lower() if norm_type == "direct" else ""
        if norm_type == "direct" and mt_mode not in ("passthrough", "bridge", "vepa", "private"):
            mt_mode = "passthrough"
        model = str(n.get("model", "virtio")).strip()
        mac = str(n.get("mac", "")).strip()
        if not mac and existing_nics:
            # 1) Exact match on (type, target, mode)
            for ex_i, ex_n in enumerate(existing_nics):
                if ex_i in used_ex_indices or not ex_n.get("mac"):
                    continue
                ex_type = "direct" if str(ex_n.get("type", "")).lower() in ("macvtap", "direct") else "bridge"
                ex_mode = str(ex_n.get("mode", "")).lower() if ex_type == "direct" else ""
                if ex_type == norm_type and ex_n.get("target") == target and ex_mode == mt_mode:
                    mac = ex_n["mac"]
                    used_ex_indices.add(ex_i)
                    break
            # 2) Fallback: match by (type, target)
            if not mac:
                for ex_i, ex_n in enumerate(existing_nics):
                    if ex_i in used_ex_indices or not ex_n.get("mac"):
                        continue
                    ex_type = "direct" if str(ex_n.get("type", "")).lower() in ("macvtap", "direct") else "bridge"
                    if ex_type == norm_type and ex_n.get("target") == target:
                        mac = ex_n["mac"]
                        used_ex_indices.add(ex_i)
                        break
            # 3) Last resort: same index if unused
            if not mac and idx < len(existing_nics) and idx not in used_ex_indices and existing_nics[idx].get("mac"):
                mac = existing_nics[idx]["mac"]
                used_ex_indices.add(idx)
        if not target:
            continue
        if not re.match(r"^[a-zA-Z][a-zA-Z0-9_.-]{0,14}$", target):
            raise ValueError(f"Invalid interface target: {target}")
        if model not in ("virtio", "e1000", "e1000e"):
            raise ValueError(f"Unsupported NIC model: {model}")
        mac_xml = ""
        if mac:
            if not re.match(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$", mac):
                raise ValueError(f"Invalid MAC address: {mac}")
            mac_xml = f"      <mac address='{mac}'/>\n"

        drv_xml = "      <driver name='vhost'/>\n" if model == "virtio" else ""
        if norm_type == "direct":
            if not Path(f"/sys/class/net/{target}").is_dir():
                raise ValueError(
                    f"Physical interface '{target}' for macvtap does not exist. Check Network Interfaces first."
                )
            nic_xml_parts.append(
                "    <interface type='direct'>\n"
                f"{mac_xml}"
                f"      <source dev='{target}' mode='{mt_mode}'/>\n"
                f"      <model type='{model}'/>\n"
                f"{drv_xml}"
                "    </interface>"
            )
        else:
            if not Path(f"/sys/class/net/{target}/bridge").is_dir():
                raise ValueError(
                    f"Linux bridge '{target}' does not exist yet. "
                    f"Go to Network & Security -> Interfaces & Bridges and apply a bridge preset first."
                )
            nic_xml_parts.append(
                "    <interface type='bridge'>\n"
                f"{mac_xml}"
                f"      <source bridge='{target}'/>\n"
                f"      <model type='{model}'/>\n"
                f"{drv_xml}"
                "    </interface>"
            )

    pci_xml_parts = [_format_pci_hostdev(str(addr)) for addr in pci_devices if str(addr).strip()]
    disk_fmt = _detect_disk_format(str(disk_path))
    target_dev = "vda" if disk_bus == "virtio" else ("sda" if disk_bus == "sata" else "hda")
    uuid_line = f"  <uuid>{existing_uuid}</uuid>\n" if existing_uuid else ""

    cputune_block = ""
    if pin_list:
        pin_lines = [
            f"    <vcpupin vcpu='{idx}' cpuset='{pin_list[idx % len(pin_list)]}'/>"
            for idx in range(vcpu)
        ]
        cputune_block = "  <cputune>\n" + "\n".join(pin_lines) + "\n  </cputune>\n"

    # Use cache='writeback' on /run/vm tmpfs (Linux tmpfs rejects O_DIRECT / cache='none' with EINVAL)
    xml_content = f"""<domain type='kvm'>
  <name>{name}</name>
{uuid_line}  <memory unit='MiB'>{memory_mb}</memory>
  <vcpu placement='static'>{vcpu}</vcpu>
{cputune_block}  <os>
    <type arch='x86_64' machine='q35'>hvm</type>
    <boot dev='hd'/>
  </os>
  <features>
    <acpi/>
    <apic/>
  </features>
  <cpu mode='{cpu_mode}' check='none'>
    <topology sockets='{sockets}' dies='1' cores='{cores}' threads='{threads}'/>
  </cpu>
  <clock offset='utc'/>
  <on_poweroff>destroy</on_poweroff>
  <on_reboot>restart</on_reboot>
  <on_crash>restart</on_crash>
  <devices>
    <emulator>/usr/bin/qemu-system-x86_64</emulator>
    <disk type='file' device='disk'>
      <driver name='qemu' type='{disk_fmt}' cache='writeback' io='threads'/>
      <source file='{disk_path}'/>
      <target dev='{target_dev}' bus='{disk_bus}'/>
    </disk>
{chr(10).join(nic_xml_parts)}
{chr(10).join(pci_xml_parts)}
    <serial type='pty'>
      <target port='0'/>
    </serial>
    <console type='pty'>
      <target type='serial' port='0'/>
    </console>
  </devices>
</domain>
"""

    define_vm_xml(xml_content)
    _sync_vm_autostart(name, autostart)

    start_msg = ""
    if start_now:
        sr = _run(["virsh", "start", name])
        if sr.returncode != 0:
            start_msg = f" (defined, but start failed: {sr.stderr.strip()})"
        else:
            start_msg = " and started"

    return {
        "ok": True,
        "name": name,
        "disk_path": str(disk_path),
        "message": f"VM '{name}' ({sockets}S/{cores}C/{threads}T, {memory_mb}MiB) defined{start_msg}. Click Save to USB to persist.",
    }


def define_vm_xml(xml_text: str):
    if not xml_text or "<domain" not in xml_text:
        raise ValueError("XML must contain a valid <domain> root element.")
    tmp_dir = "/run" if os.access("/run", os.W_OK) else None
    fd, tmp_xml = tempfile.mkstemp(prefix="vm-def-", suffix=".xml", dir=tmp_dir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(xml_text)
        if os.path.exists("/usr/bin/virt-xml-validate"):
            val = _run(["virt-xml-validate", tmp_xml, "domain"])
            if val.returncode != 0:
                raise ValueError(f"XML validation failed:\n{(val.stderr or val.stdout).strip()}")
        r = _run(["virsh", "define", tmp_xml])
        if r.returncode != 0:
            raise RuntimeError(r.stderr.strip() or r.stdout.strip() or "virsh define failed")
        return {"ok": True, "message": r.stdout.strip() or "VM XML validated and defined."}
    finally:
        try:
            os.unlink(tmp_xml)
        except OSError:
            pass


def _validate_commit_target(name: str):
    if not re.match(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$", str(name or "")):
        raise ValueError("Invalid VM name")

    xml_res = _run(["virsh", "dumpxml", name])
    if xml_res.returncode != 0:
        raise RuntimeError(f"Failed to read XML for VM '{name}': {xml_res.stderr.strip()}")
    parsed = _parse_domain_xml(xml_res.stdout)
    ram_disks = [Path(d["file"]) for d in parsed.get("disks", []) if d.get("file", "").startswith("/run/vm/")]
    if not ram_disks:
        raise ValueError(f"VM '{name}' has no /run/vm/ RAM disk to commit.")

    dom_state = _run(["virsh", "domstate", name]).stdout.strip().lower()
    return ram_disks, dom_state


def _execute_commit_vm(name: str, ram_disks: list, prev_state, acpi_timeout: int = 30) -> dict:
    active_states = {"running", "paused", "pmsuspended", "in shutdown", "blocked"}
    if isinstance(prev_state, bool):
        was_active = prev_state
        state_str = "running" if prev_state else "shut off"
    else:
        state_str = str(prev_state or "").strip().lower()
        was_active = state_str in active_states

    try:
        if was_active:
            if state_str in ("paused", "pmsuspended"):
                _set_commit_status(state="shutting_down", message=f"Resuming paused VM {name} before ACPI shutdown...")
                _run(["virsh", "resume", name])
            if state_str != "in shutdown":
                _set_commit_status(state="shutting_down", message=f"Shutting down {name} via ACPI...")
                _run(["virsh", "shutdown", name])
            else:
                _set_commit_status(state="shutting_down", message=f"Waiting for {name} to complete shutdown...")
            deadline = time.monotonic() + max(5, int(acpi_timeout))
            while time.monotonic() < deadline:
                if _run(["virsh", "domstate", name]).stdout.strip().lower() == "shut off":
                    break
                time.sleep(1.0)
            if _run(["virsh", "domstate", name]).stdout.strip().lower() != "shut off":
                raise RuntimeError(
                    f"VM '{name}' did not shut down cleanly within {acpi_timeout}s; aborted commit to prevent disk corruption."
                )

        _set_commit_status(state="writing_usb", message=f"Writing {ram_disks[0].name} atomically to USB...")
        committed = []
        for disk_p in ram_disks:
            res = persistence_mgr.atomic_copy_to_usb(disk_p, f"images/{disk_p.name}", update_sha256=True)
            committed.append(res)

        msg = f"Committed {', '.join(d.name for d in ram_disks)} to USB /v2/images/ with updated .prev and .sha256."
        _set_commit_status(state="ok", message=msg)
        return {"ok": True, "vm": name, "committed": committed, "message": msg}
    except Exception as exc:
        _set_commit_status(state="error", message=str(exc))
        raise
    finally:
        if was_active and _run(["virsh", "domstate", name]).stdout.strip().lower() != "running":
            _run(["virsh", "start", name])
        _set_commit_status(running=False)


def commit_vm_to_usb(name: str, acpi_timeout: int = 30, unit: str = "") -> dict:
    """
    Crash-consistent RouterOS/VM RAM disk commit to USB /v2/images/<disk> (+ .prev, .sha256).
    Handles running, paused, pmsuspended, and in-shutdown guests cleanly (never force-destroys dirty disks),
    copies atomically to USB with .prev rollback + .sha256, and restarts active VMs in finally.
    """
    ram_disks, dom_state = _validate_commit_target(name)
    with _COMMIT_LOCK, _cross_process_commit_lock():
        if _COMMIT_STATUS.get("running"):
            raise RuntimeError(f"Commit already in progress for {_COMMIT_STATUS.get('vm')}")
        _set_commit_status(
            running=True,
            vm=name,
            state="shutting_down",
            message=f"Shutting down {name} via ACPI...",
            unit=unit,
        )
        return _execute_commit_vm(name, ram_disks, dom_state, acpi_timeout=acpi_timeout)


def commit_vm_async(name: str, acpi_timeout: int = 30) -> dict:
    """
    Launch commit_vm_to_usb detached from appliance-web:
    - Under systemd: uses transient `systemd-run --collect --no-block --property=KillMode=process /usr/local/sbin/commit-vm`
      so commit survives appliance-web restarts and persists progress in /run/appliance-commit-status.json.
    - Non-systemd fallback (unit tests): runs in a locked daemon thread.
    """
    ram_disks, dom_state = _validate_commit_target(name)
    cur = get_commit_status()
    if cur.get("running"):
        raise RuntimeError(f"Commit already in progress for {cur.get('vm') or name}")

    if Path("/run/systemd/system").is_dir() and shutil.which("systemd-run") and COMMIT_VM_BIN.is_file():
        safe = re.sub(r"[^a-zA-Z0-9_-]", "", name)[:24] or "vm"
        unit = f"appliance-commit-{safe}-{int(time.time())}"
        _set_commit_status(
            running=True,
            vm=name,
            state="shutting_down",
            message=f"Starting detached commit unit {unit} for '{name}'...",
            unit=unit,
        )
        cmd = [
            "systemd-run",
            f"--unit={unit}",
            "--collect",
            "--no-block",
            "--property=KillMode=process",
            str(COMMIT_VM_BIN),
            name,
            "--timeout",
            str(int(acpi_timeout)),
            "--unit",
            unit,
        ]
        r = _run(cmd, timeout=15)
        if r.returncode != 0:
            _set_commit_status(running=False, state="error", message=r.stderr.strip() or "systemd-run failed", unit="")
            raise RuntimeError(r.stderr.strip() or r.stdout.strip() or "Failed to launch systemd-run commit unit")
        return {
            "ok": True,
            "vm": name,
            "unit": unit,
            "message": f"Detached systemd commit '{unit}' started for '{name}' (ACPI shutdown -> atomic USB write -> auto-restart).",
        }

    if not _COMMIT_LOCK.acquire(blocking=False):
        raise RuntimeError(f"Commit already in progress for {_COMMIT_STATUS.get('vm') or name}")

    if _COMMIT_STATUS.get("running"):
        _COMMIT_LOCK.release()
        raise RuntimeError(f"Commit already in progress for {_COMMIT_STATUS.get('vm')}")
    _set_commit_status(running=True, vm=name, state="shutting_down", message=f"Shutting down {name} via ACPI...", unit="")

    def _worker():
        try:
            _execute_commit_vm(name, ram_disks, dom_state, acpi_timeout=acpi_timeout)
        except Exception:
            pass
        finally:
            _COMMIT_LOCK.release()

    try:
        threading.Thread(target=_worker, daemon=True).start()
    except Exception:
        _set_commit_status(running=False)
        _COMMIT_LOCK.release()
        raise
    return {
        "ok": True,
        "vm": name,
        "message": f"Detached commit started for '{name}' (ACPI shutdown -> atomic USB write -> auto-restart).",
    }


def vm_action(name: str, action: str):
    if not re.match(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$", name):
        raise ValueError("Invalid VM name")

    if action == "start":
        r = _run(["virsh", "start", name])
    elif action == "shutdown":
        r = _run(["virsh", "shutdown", name])
    elif action == "destroy":
        r = _run(["virsh", "destroy", name])
    elif action == "reboot":
        r = _run(["virsh", "reboot", name])
    elif action == "autostart_on":
        _sync_vm_autostart(name, True)
        return {"ok": True, "message": f"Autostart enabled for {name} (recorded in autostart.json)."}
    elif action == "autostart_off":
        _sync_vm_autostart(name, False)
        return {"ok": True, "message": f"Autostart disabled for {name}."}
    elif action == "commit_to_usb":
        return commit_vm_async(name)
    elif action == "delete":
        st = _run(["virsh", "domstate", name]).stdout.strip()
        if st == "running":
            _run(["virsh", "destroy", name])
        _sync_vm_autostart(name, False)
        r = _run(["virsh", "undefine", "--nvram", name])
        if r.returncode != 0:
            r = _run(["virsh", "undefine", name])
    else:
        raise ValueError(f"Unknown action: {action}")

    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip() or r.stdout.strip() or f"virsh {action} failed")
    return {"ok": True, "message": r.stdout.strip() or f"Action '{action}' succeeded for {name}."}


def get_vm_xml(name: str) -> str:
    if not re.match(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$", name):
        raise ValueError("Invalid VM name")
    r = _run(["virsh", "dumpxml", name])
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip() or "Failed to dump XML")
    return r.stdout


# ==============================================================================
# PCIe IOMMU / VFIO Passthrough (Single Source of Truth: /etc/appliance/network.json)
# ==============================================================================

def _active_session_netdevs(active_host_ip: str = "") -> set:
    """
    Identify ONLY the physical NIC(s) carrying the active management session (resolving br-lan member ports).
    Never locks secondary NICs merely because they received an incidental DHCP or 169.254.x.x link-local IP.
    """
    live = network_mgr.list_interfaces()
    if active_host_ip:
        _, phys = network_mgr._resolve_active_mgmt_nic(live, active_host_ip)
        if phys:
            return phys

    # Fallback when called from CLI without an HTTP session IP: protect default-route interface only
    r = _run(["ip", "-j", "-4", "route", "show", "default"])
    if r.returncode == 0 and r.stdout.strip():
        try:
            routes = json.loads(r.stdout)
            if routes:
                dev = routes[0].get("dev", "")
                if dev:
                    brif = Path(f"/sys/class/net/{dev}/brif")
                    if brif.is_dir():
                        all_p = {p.name.split(".")[0] for p in brif.iterdir()}
                        up_p = set()
                        for p in all_p:
                            cfile = Path(f"/sys/class/net/{p}/carrier")
                            try:
                                if cfile.is_file() and cfile.read_text(encoding="utf-8").strip() == "1":
                                    up_p.add(p)
                            except OSError:
                                pass
                        return up_p if up_p else all_p
                    return {dev.split(".")[0]}
        except Exception:
            pass
    return set()


def _passthrough_macvtap_owners(target: str) -> list:
    """VM names whose live or persistent XML already holds a direct/passthrough vNIC on `target`.

    A passthrough macvtap can exist only once per physical NIC: the kernel
    rejects a second one with -EINVAL, and macvlan_port_create() refuses
    -EBUSY while the lowerdev is a bridge member. Checking BOTH live and
    persistent XML (for running domains) catches zombie entries left behind
    by earlier --config-only writes that never appeared in the live XML.
    """
    owners = []
    res = _run(["virsh", "list", "--all", "--name"])
    if res.returncode != 0:
        return owners
    for name in [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]:
        xml_texts = []
        r = _run(["virsh", "dumpxml", name])
        if r.returncode == 0 and r.stdout:
            xml_texts.append(r.stdout)
        st = _run(["virsh", "domstate", name])
        if st.returncode == 0 and st.stdout.strip().lower() == "running":
            r2 = _run(["virsh", "dumpxml", "--inactive", name])
            if r2.returncode == 0 and r2.stdout:
                xml_texts.append(r2.stdout)
        for xml_text in xml_texts:
            found = False
            for nic in _parse_domain_xml(xml_text).get("nics", []):
                if nic.get("type") == "direct" and nic.get("target") == target and nic.get("mode") == "passthrough":
                    found = True
                    break
            if found:
                if name not in owners:
                    owners.append(name)
                break
    return owners


def attach_vm_nic(name: str, nic_type: str, target: str, model: str = "virtio", mac: str = "", mode: str = "passthrough") -> dict:
    """Cockpit-Machines-style hot/persistent vNIC attachment (mirrors virsh attach-interface --config)."""
    if not re.match(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$", name):
        raise ValueError("Invalid VM name")
    ntype = str(nic_type or "bridge").strip().lower()
    target = str(target or "").strip()
    model = str(model or "virtio").strip().lower()
    mac = str(mac or "").strip()
    mode = str(mode or "passthrough").strip().lower()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9_.-]{0,14}$", target):
        raise ValueError(f"Invalid target interface: {target}")
    if model not in ("virtio", "e1000", "e1000e"):
        raise ValueError(f"Unsupported NIC model: {model}")
    if mac and not re.match(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$", mac):
        raise ValueError(f"Invalid MAC address: {mac}")

    mac_xml = f"  <mac address='{mac}'/>\n" if mac else ""
    drv_xml = "  <driver name='vhost'/>\n" if model == "virtio" else ""
    if ntype in ("macvtap", "direct"):
        if mode not in ("passthrough", "bridge", "vepa", "private"):
            mode = "passthrough"
        if not Path(f"/sys/class/net/{target}").is_dir():
            raise ValueError(f"Physical NIC '{target}' does not exist.")
        # macvlan_port_create() returns -EBUSY for ANY macvtap mode while lowerdev is a bridge member.
        mpath = Path(f"/sys/class/net/{target}/master")
        if mpath.exists() or mpath.is_symlink():
            try:
                master_name = os.path.basename(os.path.realpath(mpath))
            except OSError:
                master_name = ""
            if master_name and Path(f"/sys/class/net/{master_name}/bridge").is_dir():
                raise ValueError(
                    f"Interface '{target}' is currently a member of bridge '{master_name}'. "
                    f"Direct (macvtap) cannot share a bridge-enslaved NIC; remove it from the bridge first."
                )
        if mode == "passthrough":
            # Reject before virsh ever runs: a second passthrough on the same NIC
            # would fail with -EINVAL, and silently writing it to --config only
            # used to pile up zombie entries in the persistent XML.
            owners = _passthrough_macvtap_owners(target)
            if owners:
                raise ValueError(
                    f"Interface '{target}' already carries a Direct (passthrough macvtap) vNIC of VM(s): "
                    f"{', '.join(owners)}. A passthrough macvtap cannot be attached twice to the same physical NIC."
                )
        dev_xml = (
            "<interface type='direct'>\n"
            f"{mac_xml}"
            f"  <source dev='{target}' mode='{mode}'/>\n"
            f"  <model type='{model}'/>\n"
            f"{drv_xml}"
            "</interface>\n"
        )
    else:
        if not Path(f"/sys/class/net/{target}/bridge").is_dir():
            raise ValueError(f"Linux bridge '{target}' does not exist yet. Create it under Network & Security first.")
        dev_xml = (
            "<interface type='bridge'>\n"
            f"{mac_xml}"
            f"  <source bridge='{target}'/>\n"
            f"  <model type='{model}'/>\n"
            f"{drv_xml}"
            "</interface>\n"
        )

    tmp_dir = "/run" if os.access("/run", os.W_OK) else None
    fd, tmp_xml = tempfile.mkstemp(prefix="vm-nic-", suffix=".xml", dir=tmp_dir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(dev_xml)
        st = _run(["virsh", "domstate", name])
        is_running = st.returncode == 0 and st.stdout.strip().lower() == "running"
        cmd = ["virsh", "attach-device", name, tmp_xml, "--config"]
        if is_running:
            cmd.append("--live")
        r = _run(cmd, timeout=30)
        if r.returncode != 0:
            # Never silently fall back to a --config-only write for a running VM:
            # that used to return HTTP 200 while the live XML stayed unchanged and
            # duplicate zombie entries piled up in the persistent XML.
            raise RuntimeError(
                r.stderr.strip() or r.stdout.strip()
                or f"virsh attach-device failed for '{name}' ({ntype}:{target})"
            )
        return {"ok": True, "message": f"Attached {ntype}:{target} ({model}) to '{name}'."}
    finally:
        try:
            os.unlink(tmp_xml)
        except OSError:
            pass


def detach_vm_nic(name: str, nic_type: str, mac: str) -> dict:
    """Cockpit-Machines-style vNIC detach by MAC address."""
    if not re.match(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$", name):
        raise ValueError("Invalid VM name")
    if not re.match(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$", mac or ""):
        raise ValueError("Valid MAC address is required to detach vNIC.")
    ltype = "direct" if str(nic_type).strip().lower() in ("macvtap", "direct") else "bridge"
    st = _run(["virsh", "domstate", name])
    is_running = st.returncode == 0 and st.stdout.strip().lower() == "running"
    cmd = ["virsh", "detach-interface", name, ltype, "--mac", mac, "--config"]
    if is_running:
        cmd.append("--live")
    r = _run(cmd, timeout=30)
    if r.returncode != 0 and is_running:
        r = _run(["virsh", "detach-interface", name, ltype, "--mac", mac, "--config"], timeout=30)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip() or r.stdout.strip() or "detach-interface failed")
    return {"ok": True, "message": f"Detached vNIC {mac} from '{name}'."}


def get_configured_vfio_bdfs():
    cfg = network_mgr.load_network_config()
    bdfs = set()
    for nic in cfg.get("nics") or []:
        if nic.get("role") == "vfio-passthrough" and nic.get("bdf"):
            bdfs.add(str(nic["bdf"]).strip().lower())
    for bdf in cfg.get("extra_vfio_bdfs") or []:
        if str(bdf).strip():
            bdfs.add(str(bdf).strip().lower())
    return sorted(bdfs)


def list_iommu_groups(active_host_ip: str = ""):
    iommu_root = Path("/sys/kernel/iommu_groups")
    groups = []
    configured_bdfs = set(get_configured_vfio_bdfs())
    if not iommu_root.is_dir():
        return {"iommu_enabled": False, "configured_vfio_bdfs": sorted(configured_bdfs), "groups": []}

    active_nics = _active_session_netdevs(active_host_ip=active_host_ip)

    for gdir in sorted(iommu_root.iterdir(), key=lambda p: int(p.name) if p.name.isdigit() else 9999):
        dev_dir = gdir / "devices"
        if not dev_dir.is_dir():
            continue
        devs = []
        group_has_active_nic = False
        group_has_protected_ctrl = False
        non_bridge_count = 0
        non_bridge_vfio_count = 0
        for dev_link in sorted(dev_dir.iterdir(), key=lambda p: p.name):
            bdf = dev_link.name.lower()
            sys_dev = dev_link.resolve()
            vendor = device = cls = driver = ""
            try:
                vendor = Path(sys_dev, "vendor").read_text().strip().replace("0x", "").lower()
                device = Path(sys_dev, "device").read_text().strip().replace("0x", "").lower()
                cls = Path(sys_dev, "class").read_text().strip().lower()
            except Exception:
                pass
            try:
                drv = os.path.realpath(os.path.join(sys_dev, "driver"))
                if os.path.isdir(drv):
                    driver = os.path.basename(drv)
            except Exception:
                pass

            lsp = _run(["lspci", "-s", bdf, "-nn"])
            desc = lsp.stdout.strip() if lsp.returncode == 0 else bdf

            net_dir = sys_dev / "net"
            net_names = [p.name for p in net_dir.iterdir()] if net_dir.is_dir() else []
            pci_id = f"{vendor}:{device}" if vendor and device else ""
            is_bridge = cls.startswith("0x06")
            if not is_bridge:
                non_bridge_count += 1
                if driver == "vfio-pci":
                    non_bridge_vfio_count += 1

            risk = "safe"
            risk_note = ""
            if is_bridge:
                risk = "bridge"
                risk_note = "PCIe bridge/root port (ignored by VFIO)"
            elif any(n in active_nics for n in net_names):
                risk = "critical"
                group_has_active_nic = True
                risk_note = f"Active management session NIC ({', '.join(net_names)})"
            elif cls.startswith("0x01"):
                risk = "critical"
                group_has_protected_ctrl = True
                risk_note = "Storage controller (hard-blocked from VFIO to protect host/boot disk)"
            elif cls.startswith("0x0c03"):
                risk = "critical"
                group_has_protected_ctrl = True
                risk_note = "USB controller (hard-blocked from VFIO to protect boot USB)"

            devs.append(
                {
                    "bdf": bdf,
                    "pci_id": pci_id,
                    "class": cls,
                    "driver": driver or "none",
                    "description": desc,
                    "net_ifaces": net_names,
                    "vfio_configured": bdf in configured_bdfs,
                    "vfio_bound": driver == "vfio-pci",
                    "risk": risk,
                    "risk_note": risk_note,
                }
            )
        viable = non_bridge_count > 0 and non_bridge_vfio_count == non_bridge_count
        groups.append(
            {
                "group": gdir.name,
                "viable": viable,
                "group_has_active_nic": group_has_active_nic,
                "group_has_protected_ctrl": group_has_protected_ctrl,
                "non_bridge_count": non_bridge_count,
                "devices": devs,
            }
        )

    return {
        "iommu_enabled": len(groups) > 0,
        "configured_vfio_bdfs": sorted(configured_bdfs),
        "groups": groups,
    }


def configure_vfio_binding(bdfs, active_host_ip: str = ""):
    """
    Update VFIO PCI BDF roles inside /etc/appliance/network.json (single source of truth)
    and apply live vfio-pci bindings for non-management IOMMU groups.
    """
    clean_bdfs = []
    for raw in bdfs or []:
        s = str(raw).strip().lower()
        if not s:
            continue
        if not re.match(r"^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$", s):
            raise ValueError(f"Invalid PCI BDF '{s}' (expected e.g. 0000:01:00.0)")
        if s not in clean_bdfs:
            clean_bdfs.append(s)

    iommu = list_iommu_groups(active_host_ip=active_host_ip)
    for g in iommu.get("groups", []):
        g_bdfs = {d["bdf"] for d in g["devices"]}
        hit = g_bdfs & set(clean_bdfs)
        if hit and g.get("group_has_active_nic"):
            raise ValueError(
                f"Blocked: PCI device(s) {', '.join(sorted(hit))} share IOMMU Group {g['group']} with your active management NIC."
            )
        if hit and g.get("group_has_protected_ctrl"):
            raise ValueError(
                f"Blocked: PCI device(s) {', '.join(sorted(hit))} share IOMMU Group {g['group']} with a USB or storage controller."
            )

    prev_bdfs = set(get_configured_vfio_bdfs())
    removed_bdfs = sorted(prev_bdfs - set(clean_bdfs))

    # Persist into /etc/appliance/network.json & regenerate systemd-networkd units
    with network_mgr._NET_LOCK, _config_lock():
        cfg = network_mgr.load_network_config()
        known_nic_bdfs = set()
        for nic in cfg.get("nics") or []:
            nbdf = str(nic.get("bdf") or "").strip().lower()
            if not nbdf:
                continue
            known_nic_bdfs.add(nbdf)
            if nbdf in clean_bdfs:
                nic["role"] = "vfio-passthrough"
                nic["bridge"] = ""
                nic["mode"] = "none"
                nic["address"] = nic["gateway"] = nic["dns"] = ""
                if nic.get("iface"):
                    _run(["ip", "link", "set", nic["iface"], "nomaster"])
                    _run(["ip", "addr", "flush", "dev", nic["iface"]])
            elif nic.get("role") == "vfio-passthrough":
                nic["role"] = "unassigned"
        cfg["extra_vfio_bdfs"] = sorted(b for b in clean_bdfs if b not in known_nic_bdfs)
        network_mgr.APP_CONF_DIR.mkdir(parents=True, exist_ok=True)
        try:
            norm = network_mgr.validate_and_normalize(cfg, active_host_ip=active_host_ip)
            network_mgr._write_networkd_files(norm)
        except Exception:
            network_mgr.NET_JSON.write_text(json.dumps(cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # Release unchecked devices back to host driver
    for bdf in removed_bdfs:
        pdir = Path(f"/sys/bus/pci/devices/{bdf}")
        grp_dir = pdir / "iommu_group" / "devices"
        peers = [p.name for p in sorted(grp_dir.iterdir())] if grp_dir.is_dir() else [bdf]
        for dev in peers:
            dpath = Path(f"/sys/bus/pci/devices/{dev}")
            try:
                if (dpath / "class").read_text().strip().lower().startswith("0x06"):
                    continue
                drv_link = dpath / "driver"
                if drv_link.is_symlink() and drv_link.resolve().name == "vfio-pci":
                    (dpath / "driver_override").write_text("\n")
                    (drv_link / "unbind").write_text(f"{dev}\n")
                    Path("/sys/bus/pci/drivers_probe").write_text(f"{dev}\n")
            except OSError:
                pass

    apply_out = ""
    if clean_bdfs and os.path.exists(VFIO_APPLY_BIN):
        r = _run([VFIO_APPLY_BIN], timeout=30)
        apply_out = (r.stdout + "\n" + r.stderr).strip()
        if r.returncode != 0:
            raise RuntimeError(apply_out or "apply-vfio-bindings.sh failed")

    return {
        "ok": True,
        "configured_vfio_bdfs": clean_bdfs,
        "output": apply_out,
        "message": (
            f"VFIO binding updated in network.json for [{', '.join(clean_bdfs)}]. Click Save to USB (reboot recommended on RTL8168E)."
            if clean_bdfs
            else "VFIO bindings cleared in network.json and host drivers re-probed."
        ),
    }
