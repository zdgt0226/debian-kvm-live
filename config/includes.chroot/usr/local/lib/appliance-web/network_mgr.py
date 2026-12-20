"""
Declarative systemd-networkd manager for Debian KVM Live Appliance (v4 / schema_version: 2).
Key guarantees:
  - Single mutually-exclusive per-NIC role model keyed by stable PCI BDF (0000:xx:yy.z):
      role in {macvtap-wan, vfio-passthrough, bridge-member, host-direct, unassigned}
  - Eliminates 'already bridged' dual-list collisions structurally
  - Single source of truth for VFIO BDFs (replaces legacy /etc/appliance/vfio.json)
  - Supports internal br-transit (10.254.0.2/30) and IP-less macvtap-wan / unassigned .network units
  - Session-aware anti-lockout covering BOTH physical NICs and br-lan member ports
  - 90s safe-mode auto-rollback with full stderr logging to journald
"""

import contextlib
import glob
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import persistence_mgr

APP_CONF_DIR = Path("/etc/appliance")
NET_JSON = APP_CONF_DIR / "network.json"
NET_DIR = Path("/etc/systemd/network")
RUN_NET_DIR = Path("/run/systemd/network")
ROLLBACK_DIR = Path("/run/appliance-net-rollback")

NET_ROLLBACK_STATE_FILE = Path("/run/appliance-web/rollback-net.json")
NET_ROLLBACK_UNIT = "appliance-net-rollback"
SAFE_ROLLBACK_BIN = "/usr/local/sbin/appliance-safe-rollback"

VALID_NIC_ROLES = ("macvtap-wan", "vfio-passthrough", "bridge-member", "host-direct", "unassigned")

_NET_LOCK = threading.RLock()
_NET_GEN = 0
_ROLLBACK_LOCK = threading.Lock()
_ROLLBACK_STATE = {
    "pending": False,
    "deadline": 0.0,
    "timer": None,
    "has_state_file": False,
}


@contextlib.contextmanager
def _config_lock():
    fn = getattr(persistence_mgr, "config_lock", None)
    if callable(fn):
        with fn():
            yield
    else:
        yield


def _log(msg: str):
    print(f"[network_mgr] {msg}", file=sys.stderr, flush=True)


def _atomic_write_text(path: Path, text: str, mode: int = 0o644) -> None:
    """Audit A-20: crash-safe write — stage in the same directory, fsync,
    chmod, then os.replace. Never leaves a torn .netdev/.network/network.json
    behind on power loss."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _run(cmd, timeout=30, log_err=False):
    r = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)
    if log_err and r.returncode != 0:
        _log(f"cmd={' '.join(cmd)} rc={r.returncode} stderr={r.stderr.strip()}")
    return r


def _pci_bdf_for_netpath(netpath: str) -> str:
    try:
        dev_real = os.path.realpath(os.path.join(netpath, "device"))
        base = os.path.basename(dev_real).lower()
        if re.match(r"^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$", base):
            return base
    except Exception:
        pass
    return ""


def _read_proc_vlans() -> dict:
    """Parse /proc/net/vlan/config -> {iface: {'id': int, 'parent': str}} for custom-named VLANs."""
    out = {}
    p = Path("/proc/net/vlan/config")
    if not p.is_file():
        return out
    try:
        for ln in p.read_text(errors="ignore").splitlines():
            if "|" not in ln:
                continue
            parts = [x.strip() for x in ln.split("|")]
            if len(parts) >= 3 and parts[1].isdigit():
                out[parts[0]] = {"id": int(parts[1]), "parent": parts[2]}
    except Exception:
        pass
    return out


def list_interfaces():
    """Return all physical, bridge, vlan, and wireguard interfaces with PCI BDF, MTU, STP, and live state."""
    ip_map = {}
    try:
        res = _run(["ip", "-j", "-4", "addr", "show"])
        if res.returncode == 0 and res.stdout.strip():
            for entry in json.loads(res.stdout):
                ifname = entry.get("ifname", "")
                ip_map[ifname] = [
                    f"{a.get('local')}/{a.get('prefixlen')}"
                    for a in entry.get("addr_info", [])
                    if a.get("family") == "inet"
                ]
    except Exception:
        pass

    proc_vlans = _read_proc_vlans()
    result = []
    for netpath in sorted(glob.glob("/sys/class/net/*")):
        iface = os.path.basename(netpath)
        if iface == "lo":
            continue
        is_phys = os.path.exists(os.path.join(netpath, "device"))
        is_bridge = os.path.isdir(os.path.join(netpath, "bridge"))
        uevent = ""
        try:
            uevent = Path(netpath, "uevent").read_text(errors="ignore")
        except Exception:
            pass
        is_vlan = (
            iface in proc_vlans
            or "DEVTYPE=vlan" in uevent
            or ("." in iface and not is_phys and not is_bridge)
        )
        is_wg = "DEVTYPE=wireguard" in uevent or iface.startswith("wg")
        if not (is_phys or is_bridge or is_vlan or is_wg):
            continue

        kind = "physical" if is_phys else ("bridge" if is_bridge else ("vlan" if is_vlan else "wireguard"))
        operstate = "unknown"
        mac = ""
        driver = kind
        speed = ""
        master = ""
        ports = []
        mtu = 1500
        stp = False
        bdf = _pci_bdf_for_netpath(netpath) if is_phys else ""

        try:
            operstate = Path(netpath, "operstate").read_text().strip()
        except Exception:
            pass
        try:
            mac = Path(netpath, "address").read_text().strip()
        except Exception:
            pass
        try:
            mtu = int(Path(netpath, "mtu").read_text().strip())
        except Exception:
            pass
        if is_phys:
            try:
                drv = os.path.realpath(os.path.join(netpath, "device", "driver"))
                if drv:
                    driver = os.path.basename(drv)
            except Exception:
                pass
            try:
                spd = Path(netpath, "speed").read_text().strip()
                if spd and not spd.startswith("-"):
                    speed = f"{spd} Mbps"
            except Exception:
                pass
        if is_bridge:
            brif = Path(netpath, "brif")
            if brif.is_dir():
                ports = sorted(p.name for p in brif.iterdir())
            try:
                stp = Path(netpath, "bridge", "stp_state").read_text().strip() not in ("", "0")
            except Exception:
                pass
        try:
            m = os.path.realpath(os.path.join(netpath, "master"))
            if os.path.isdir(m):
                master = os.path.basename(m)
        except Exception:
            pass

        rx_bytes = 0
        tx_bytes = 0
        try:
            rx_bytes = int(Path(netpath, "statistics", "rx_bytes").read_text().strip())
        except Exception:
            pass
        try:
            tx_bytes = int(Path(netpath, "statistics", "tx_bytes").read_text().strip())
        except Exception:
            pass

        vmeta = proc_vlans.get(iface) or {}
        result.append(
            {
                "name": iface,
                "bdf": bdf,
                "kind": kind,
                "state": operstate,
                "mac": mac,
                "driver": driver,
                "speed": speed,
                "mtu": mtu,
                "stp": stp,
                "vlan_id": vmeta.get("id", 0),
                "vlan_parent": vmeta.get("parent", ""),
                "master": master,
                "ports": ports,
                "ipv4": ip_map.get(iface, []),
                "rx_bytes": rx_bytes,
                "tx_bytes": tx_bytes,
            }
        )
    return result


def get_interface_stats() -> dict:
    """Zero-subprocess lightweight kernel sysfs reader for on-demand 3s live traffic & cumulative bytes."""
    stats = {}
    for netpath in sorted(glob.glob("/sys/class/net/*")):
        iface = os.path.basename(netpath)
        if iface == "lo":
            continue
        rx_b = 0
        tx_b = 0
        state = "unknown"
        speed = ""
        try:
            rx_b = int(Path(netpath, "statistics", "rx_bytes").read_text().strip())
        except Exception:
            pass
        try:
            tx_b = int(Path(netpath, "statistics", "tx_bytes").read_text().strip())
        except Exception:
            pass
        try:
            state = Path(netpath, "operstate").read_text().strip()
        except Exception:
            pass
        if os.path.exists(os.path.join(netpath, "device")):
            try:
                spd = Path(netpath, "speed").read_text().strip()
                if spd and not spd.startswith("-"):
                    speed = f"{spd} Mbps"
            except Exception:
                pass
        stats[iface] = {"rx_bytes": rx_b, "tx_bytes": tx_b, "state": state, "speed": speed}
    return {"ts": time.monotonic(), "stats": stats}


def default_network_config():
    """Mirror live physical NICs cleanly using schema_version 2 exclusive roles."""
    ifaces = list_interfaces()
    nics = []
    for i in ifaces:
        if i["kind"] != "physical":
            continue
        master = i.get("master", "")
        if master:
            nics.append(
                {
                    "bdf": i.get("bdf", ""),
                    "iface": i["name"],
                    "mac": i.get("mac", ""),
                    "role": "bridge-member",
                    "bridge": master,
                    "mode": "none",
                    "address": "",
                    "gateway": "",
                    "dns": "",
                }
            )
        else:
            nics.append(
                {
                    "bdf": i.get("bdf", ""),
                    "iface": i["name"],
                    "mac": i.get("mac", ""),
                    "role": "host-direct",
                    "bridge": "",
                    "mode": "dhcp",
                    "address": "",
                    "gateway": "",
                    "dns": "",
                }
            )
    return {
        "schema_version": 2,
        "nics": nics,
        "bridges": [
            {
                "name": "br-transit",
                "internal": True,
                "vlan_filtering": False,
                "mode": "static",
                "address": "10.254.0.2/30",
                "gateway": "",
                "dns": "",
            }
        ],
        "vlans": [],
        "extra_vfio_bdfs": [],
    }


def _migrate_v1_to_v2(raw: dict) -> dict:
    """Convert legacy v3 network.json (bridges[] + direct[]) into schema_version 2 exclusive nics[]."""
    live = list_interfaces()
    by_name = {i["name"]: i for i in live if i["kind"] == "physical"}
    port_to_bridge = {}
    bridges_out = []
    for b in raw.get("bridges") or []:
        bname = str(b.get("name", "")).strip()
        if not bname:
            continue
        for p in b.get("ports") or []:
            port_to_bridge[str(p).strip()] = bname
        bridges_out.append(
            {
                "name": bname,
                "internal": bool(b.get("internal", False)) or (len(b.get("ports") or []) == 0 and bname == "br-transit"),
                "vlan_filtering": bool(b.get("vlan_filtering", False)),
                "mode": str(b.get("mode", "none")).strip(),
                "address": str(b.get("address", "")).strip(),
                "gateway": str(b.get("gateway", "")).strip(),
                "dns": str(b.get("dns", "")).strip(),
            }
        )
    direct_map = {str(d.get("iface", "")).strip(): d for d in (raw.get("direct") or []) if d.get("iface")}

    nics = []
    for pname, info in sorted(by_name.items()):
        if pname in port_to_bridge:
            nics.append(
                {
                    "bdf": info.get("bdf", ""),
                    "iface": pname,
                    "mac": info.get("mac", ""),
                    "role": "bridge-member",
                    "bridge": port_to_bridge[pname],
                    "mode": "none",
                    "address": "",
                    "gateway": "",
                    "dns": "",
                }
            )
        elif pname in direct_map:
            d = direct_map[pname]
            nics.append(
                {
                    "bdf": info.get("bdf", ""),
                    "iface": pname,
                    "mac": info.get("mac", ""),
                    "role": "host-direct",
                    "bridge": "",
                    "mode": str(d.get("mode", "dhcp")).strip(),
                    "address": str(d.get("address", "")).strip(),
                    "gateway": str(d.get("gateway", "")).strip(),
                    "dns": str(d.get("dns", "")).strip(),
                }
            )
        else:
            nics.append(
                {
                    "bdf": info.get("bdf", ""),
                    "iface": pname,
                    "mac": info.get("mac", ""),
                    "role": "unassigned",
                    "bridge": "",
                    "mode": "none",
                    "address": "",
                    "gateway": "",
                    "dns": "",
                }
            )
    vlans_out = []
    for v in raw.get("vlans") or []:
        parent = str(v.get("parent", "")).strip()
        vid = int(v.get("id", 0))
        vname = f"{parent}.{vid}"
        vlans_out.append(
            {
                "parent": parent,
                "parent_bdf": (by_name.get(parent) or {}).get("bdf", ""),
                "id": vid,
                "bridge": port_to_bridge.get(vname, ""),
                "mode": str(v.get("mode", "none")).strip(),
                "address": str(v.get("address", "")).strip(),
                "gateway": str(v.get("gateway", "")).strip(),
                "dns": str(v.get("dns", "")).strip(),
            }
        )
    return {
        "schema_version": 2,
        "nics": nics,
        "bridges": bridges_out,
        "vlans": vlans_out,
        "extra_vfio_bdfs": [],
    }


def load_network_config():
    if NET_JSON.exists():
        try:
            data = json.loads(NET_JSON.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                if data.get("schema_version") == 2 and isinstance(data.get("nics"), list):
                    data.setdefault("bridges", [])
                    data.setdefault("vlans", [])
                    data.setdefault("extra_vfio_bdfs", [])
                    return data
                return _migrate_v1_to_v2(data)
        except Exception:
            pass
    return default_network_config()


def _read_rollback_state_file():
    try:
        data = json.loads(NET_ROLLBACK_STATE_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) and data.get("pending") else None
    except (OSError, ValueError):
        return None


def _write_rollback_state_file(data):
    NET_ROLLBACK_STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = NET_ROLLBACK_STATE_FILE.with_name(NET_ROLLBACK_STATE_FILE.name + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, NET_ROLLBACK_STATE_FILE)


def _stop_rollback_unit():
    if not shutil.which("systemctl"):
        return
    for suffix in (".timer", ".service"):
        try:
            subprocess.run(
                ["systemctl", "stop", NET_ROLLBACK_UNIT + suffix],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10, check=False,
            )
        except (OSError, subprocess.SubprocessError):
            pass


def _arm_systemd_rollback(rollback_sec):
    """Arm external transient timer; True on success."""
    if not shutil.which("systemd-run") or not os.path.isdir("/run/systemd/system"):
        return False
    try:
        r = subprocess.run(
            [
                "systemd-run", f"--unit={NET_ROLLBACK_UNIT}", f"--on-active={int(rollback_sec)}s",
                "--timer-property=AccuracySec=1s",
                "--description=Appliance network safe-mode rollback",
                SAFE_ROLLBACK_BIN, "net",
            ],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15, check=False,
        )
        return r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def get_rollback_status():
    with _ROLLBACK_LOCK:
        if _ROLLBACK_STATE["pending"]:
            if _ROLLBACK_STATE.get("has_state_file") and not NET_ROLLBACK_STATE_FILE.is_file():
                _ROLLBACK_STATE["pending"] = False
                _ROLLBACK_STATE["deadline"] = 0.0
                _ROLLBACK_STATE["timer"] = None
                _ROLLBACK_STATE["has_state_file"] = False
                return {"pending": False, "remaining_sec": 0}
            rem = max(0, int(_ROLLBACK_STATE["deadline"] - time.monotonic()))
            return {"pending": rem > 0, "remaining_sec": rem}
    st = _read_rollback_state_file()
    if st:
        rem = max(0, int(float(st.get("deadline_epoch", 0)) - time.time()))
        return {"pending": rem > 0, "remaining_sec": rem}
    return {"pending": False, "remaining_sec": 0}


def _validate_ipv4_cfg(mode, address, gateway, dns_raw, label):
    if mode not in ("none", "dhcp", "static"):
        raise ValueError(f"{label}: mode must be none, dhcp, or static")
    if mode == "static":
        if not address or "/" not in address:
            raise ValueError(f"{label}: static IP must include CIDR prefix (e.g. 192.168.88.2/24)")
        try:
            ipaddress.IPv4Interface(address)
        except ValueError:
            raise ValueError(f"{label}: invalid IPv4 CIDR '{address}'")
        if gateway:
            try:
                ipaddress.IPv4Address(gateway)
            except ValueError:
                raise ValueError(f"{label}: invalid gateway '{gateway}'")
        if dns_raw:
            for item in str(dns_raw).replace(",", " ").split():
                try:
                    ipaddress.IPv4Address(item)
                except ValueError:
                    raise ValueError(f"{label}: invalid DNS '{item}'")


def _resolve_active_mgmt_nic(live_ifaces: list, active_host_ip: str):
    """Return (active_iface_name, active_phys_ports_set) for the current HTTP session IP.

    For bridges (including the multi-NIC blank-USB bootstrap br-lan), only member ports
    with an active link carrier (state == 'up') are treated as carrying the live session,
    so unplugged sibling ports are never falsely locked from WAN/VFIO assignment.
    """
    if not active_host_ip:
        return "", set()
    by_name = {i["name"]: i for i in live_ifaces}
    for i in live_ifaces:
        for cidr in i.get("ipv4", []):
            if cidr.split("/")[0] == active_host_ip:
                name = i["name"]
                if i["kind"] == "physical":
                    return name, {name}
                if i["kind"] == "bridge":
                    all_ports = {p.split(".")[0] for p in (i.get("ports") or [])}
                    up_ports = {
                        p for p in all_ports
                        if (by_name.get(p) or {}).get("state") == "up"
                    }
                    return name, (up_ports if up_ports else all_ports)
                if i["kind"] == "vlan" and "." in name:
                    parent = name.split(".", 1)[0]
                    return name, {parent} if parent in by_name else set()
                return name, set()
    return "", set()


def validate_and_normalize(cfg, active_host_ip="", allow_active_drop=False):
    if not isinstance(cfg, dict):
        raise ValueError("Invalid network configuration payload")
    if cfg.get("schema_version") != 2 and "nics" not in cfg:
        cfg = _migrate_v1_to_v2(cfg)

    live_ifaces = list_interfaces()
    phys_by_name = {i["name"]: i for i in live_ifaces if i["kind"] == "physical"}
    phys_by_bdf = {i["bdf"]: i for i in live_ifaces if i["kind"] == "physical" and i.get("bdf")}

    # 1. Validate bridges
    bridges_out = []
    bridge_map = {}
    for b in cfg.get("bridges") or []:
        bname = str(b.get("name", "")).strip()
        if not re.match(r"^[a-zA-Z][a-zA-Z0-9_-]{0,14}$", bname):
            raise ValueError(f"Invalid bridge name '{bname}'")
        if bname in bridge_map:
            raise ValueError(f"Duplicate bridge name: {bname}")
        mode = str(b.get("mode", "none")).strip()
        address = str(b.get("address", "")).strip()
        gateway = str(b.get("gateway", "")).strip()
        dns = str(b.get("dns", "")).strip()
        _validate_ipv4_cfg(mode, address, gateway, dns, bname)
        mtu_raw = str(b.get("mtu", "") if b.get("mtu") is not None else "").strip()
        mtu_val = None
        if mtu_raw:
            try:
                mtu_int = int(mtu_raw)
            except ValueError:
                raise ValueError(f"Bridge '{bname}': invalid MTU '{mtu_raw}'")
            if mtu_int < 576 or mtu_int > 9216:
                raise ValueError(f"Bridge '{bname}': MTU must be between 576 and 9216")
            mtu_val = mtu_int
        stp_val = bool(b.get("stp", False))
        entry = {
            "name": bname,
            "internal": bool(b.get("internal", False)),
            "vlan_filtering": bool(b.get("vlan_filtering", False)),
            "stp": stp_val,
            "mtu": mtu_val,
            "mode": mode,
            "address": address,
            "gateway": gateway,
            "dns": dns,
        }
        bridge_map[bname] = entry
        bridges_out.append(entry)

    # 2. Validate mutually-exclusive physical NIC roles
    nics_out = []
    seen_keys = set()
    bridge_ports = {bname: [] for bname in bridge_map}
    nic_role_by_name = {}
    vfio_bdfs = []

    for raw_n in cfg.get("nics") or []:
        bdf = str(raw_n.get("bdf", "")).strip().lower()
        iface = str(raw_n.get("iface", "")).strip()
        if bdf and bdf in phys_by_bdf:
            iface = phys_by_bdf[bdf]["name"]
        elif iface and iface in phys_by_name:
            bdf = phys_by_name[iface].get("bdf", bdf)
        role = str(raw_n.get("role", "unassigned")).strip()
        if role not in VALID_NIC_ROLES:
            raise ValueError(f"NIC '{iface or bdf}': invalid role '{role}'")
        if role != "vfio-passthrough" and iface not in phys_by_name:
            raise ValueError(f"NIC '{iface or bdf}' is not present as an active physical NIC")
        if role == "vfio-passthrough" and not re.match(r"^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$", bdf):
            raise ValueError(f"VFIO passthrough requires a valid PCI BDF (got '{bdf}')")

        dedup_key = bdf or iface
        if dedup_key in seen_keys:
            raise ValueError(f"Duplicate NIC assignment for '{iface or bdf}'")
        seen_keys.add(dedup_key)

        bridge = str(raw_n.get("bridge", "")).strip()
        mode = str(raw_n.get("mode", "none")).strip()
        address = str(raw_n.get("address", "")).strip()
        gateway = str(raw_n.get("gateway", "")).strip()
        dns = str(raw_n.get("dns", "")).strip()

        if role == "bridge-member":
            if bridge not in bridge_map:
                raise ValueError(f"NIC '{iface}': assigned bridge '{bridge}' does not exist")
            if bridge_map[bridge].get("internal"):
                raise ValueError(f"NIC '{iface}': cannot attach physical port to internal bridge '{bridge}'")
            mode, address, gateway, dns = "none", "", "", ""
            bridge_ports[bridge].append(iface)
        elif role == "host-direct":
            bridge = ""
            if mode == "none":
                mode = "dhcp"
            _validate_ipv4_cfg(mode, address, gateway, dns, iface)
        else:
            bridge, mode, address, gateway, dns = "", "none", "", "", ""
            if role == "vfio-passthrough":
                vfio_bdfs.append(bdf)

        mac = str(raw_n.get("mac", "")).strip() or (phys_by_name.get(iface) or {}).get("mac", "")
        entry = {
            "bdf": bdf,
            "iface": iface,
            "mac": mac,
            "role": role,
            "bridge": bridge,
            "mode": mode,
            "address": address,
            "gateway": gateway,
            "dns": dns,
        }
        nics_out.append(entry)
        if iface:
            nic_role_by_name[iface] = entry

    # Any present physical NIC omitted from payload becomes explicitly unassigned (never falls through to DHCP!)
    for pname, info in sorted(phys_by_name.items()):
        key = info.get("bdf") or pname
        if key not in seen_keys:
            entry = {
                "bdf": info.get("bdf", ""),
                "iface": pname,
                "mac": info.get("mac", ""),
                "role": "unassigned",
                "bridge": "",
                "mode": "none",
                "address": "",
                "gateway": "",
                "dns": "",
            }
            nics_out.append(entry)
            nic_role_by_name[pname] = entry

    # 3. Validate VLAN sub-interfaces
    vlans_out = []
    vlan_names = set()
    vlan_by_parent = {}
    for v in cfg.get("vlans") or []:
        parent = str(v.get("parent", "")).strip()
        pbdf = str(v.get("parent_bdf", "")).strip().lower()
        if pbdf and pbdf in phys_by_bdf:
            parent = phys_by_bdf[pbdf]["name"]
        if parent not in phys_by_name:
            raise ValueError(f"VLAN parent '{parent}' is not an active physical NIC")
        p_entry = nic_role_by_name.get(parent)
        if p_entry and p_entry["role"] in ("vfio-passthrough", "macvtap-wan"):
            raise ValueError(f"Cannot attach VLAN to '{parent}' with role '{p_entry['role']}'")
        vid = int(v.get("id", 0))
        if vid < 1 or vid > 4094:
            raise ValueError(f"VLAN ID {vid} out of range (1..4094)")
        vname = str(v.get("name", "")).strip() or f"{parent}.{vid}"
        if not re.match(r"^[a-zA-Z][a-zA-Z0-9._-]{0,14}$", vname):
            raise ValueError(f"Invalid VLAN interface name '{vname}' (1-15 chars, letters/digits/._-)")
        if vname in phys_by_name or vname in bridge_map:
            raise ValueError(f"VLAN name '{vname}' conflicts with an existing physical NIC or bridge")
        if vname in vlan_names:
            raise ValueError(f"Duplicate VLAN interface: {vname}")
        vbridge = str(v.get("bridge", "")).strip()
        mode = str(v.get("mode", "none")).strip()
        address = str(v.get("address", "")).strip()
        gateway = str(v.get("gateway", "")).strip()
        dns = str(v.get("dns", "")).strip()
        if vbridge:
            if vbridge not in bridge_map:
                raise ValueError(f"VLAN {vname}: bridge '{vbridge}' does not exist")
            bridge_ports[vbridge].append(vname)
            mode, address, gateway, dns = "none", "", "", ""
        else:
            _validate_ipv4_cfg(mode, address, gateway, dns, vname)
        vlan_names.add(vname)
        vlan_by_parent.setdefault(parent, []).append(vname)
        vlans_out.append(
            {
                "name": vname,
                "parent": parent,
                "parent_bdf": phys_by_name[parent].get("bdf", ""),
                "id": vid,
                "bridge": vbridge,
                "mode": mode,
                "address": address,
                "gateway": gateway,
                "dns": dns,
            }
        )

    # 4. Session-aware anti-lockout guard covering BOTH physical NICs and active br-lan member ports.
    # For a multi-port bridge with >=2 UP members (e.g. blank-USB bootstrap br-lan), allow detaching
    # sibling ports to WAN/VFIO/unassigned as long as at least one UP member retains host management IP.
    if active_host_ip and not allow_active_drop:
        active_iface, active_phys = _resolve_active_mgmt_nic(live_ifaces, active_host_ip)
        by_live_name = {i["name"]: i for i in live_ifaces}
        is_multi_up_bridge = (
            (by_live_name.get(active_iface) or {}).get("kind") == "bridge"
            and len(active_phys) >= 2
        )

        def _port_keeps_mgmt(pname: str) -> bool:
            p_cfg = nic_role_by_name.get(pname)
            if not p_cfg:
                return True
            r = p_cfg["role"]
            if r == "host-direct":
                return p_cfg.get("mode", "dhcp") != "none"
            if r == "bridge-member":
                b_obj = bridge_map.get(p_cfg["bridge"])
                return bool(b_obj and b_obj.get("mode", "none") != "none")
            return False

        if is_multi_up_bridge:
            if not any(_port_keeps_mgmt(p) for p in active_phys):
                raise ValueError(
                    f"Anti-Lockout Guard: Current Web session ({active_host_ip} on '{active_iface}') depends on active bridge ports "
                    f"{', '.join(sorted(active_phys))}. Keep at least one active port assigned to a managed bridge or host-direct IP."
                )
        else:
            for p in sorted(active_phys):
                p_cfg = nic_role_by_name.get(p)
                if not p_cfg:
                    continue
                r = p_cfg["role"]
                if r in ("macvtap-wan", "vfio-passthrough", "unassigned"):
                    raise ValueError(
                        f"Anti-Lockout Guard: Current Web session ({active_host_ip} on '{active_iface}') depends on physical NIC '{p}'. "
                        f"Cannot set '{p}' to '{r}' while connected over it."
                    )
                if r == "bridge-member":
                    b_obj = bridge_map.get(p_cfg["bridge"])
                    if b_obj and b_obj["mode"] == "none":
                        raise ValueError(
                            f"Anti-Lockout Guard: Current Web session ({active_host_ip} on '{active_iface}') depends on '{p}' -> '{b_obj['name']}', "
                            f"which has Host IP Mode = None. Assign DHCP or Static IP to '{b_obj['name']}'."
                        )

    extra_vfio = sorted(
        {
            str(x).strip().lower()
            for x in (cfg.get("extra_vfio_bdfs") or [])
            if re.match(r"^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$", str(x).strip().lower())
        }
    )

    return {
        "schema_version": 2,
        "nics": nics_out,
        "bridges": bridges_out,
        "vlans": vlans_out,
        "extra_vfio_bdfs": extra_vfio,
        "_bridge_ports": bridge_ports,
        "_vlan_by_parent": vlan_by_parent,
        "_phys_by_name": phys_by_name,
        "_vfio_bdfs": sorted(set(vfio_bdfs) | set(extra_vfio)),
    }


def _write_networkd_files(norm):
    NET_DIR.mkdir(parents=True, exist_ok=True)
    APP_CONF_DIR.mkdir(parents=True, exist_ok=True)

    # Remove transient blank-USB fallback once declarative network.json is written
    (RUN_NET_DIR / "98-appliance-fallback.network").unlink(missing_ok=True)

    for pattern in (
        "10-appliance-*.netdev",
        "12-appliance-*.netdev",
        "14-appliance-*.network",
        "15-appliance-*.network",
        "16-appliance-*.network",
        "20-appliance-*.network",
    ):
        for f in NET_DIR.glob(pattern):
            f.unlink(missing_ok=True)

    bridge_ports = norm["_bridge_ports"]
    vlan_by_parent = norm["_vlan_by_parent"]
    phys_by_name = norm["_phys_by_name"]

    # 1. Bridges (.netdev + .network)
    bridge_mtu_map = {}
    for idx, b in enumerate(norm["bridges"]):
        bname = b["name"]
        vf = "yes" if b["vlan_filtering"] else "no"
        stp = "yes" if b.get("stp") else "no"
        fwd_delay = 4 if b.get("stp") else 0
        mtu = b.get("mtu")
        if mtu:
            bridge_mtu_map[bname] = int(mtu)
        ports = bridge_ports.get(bname, [])
        mac_line = ""
        if b["mode"] in ("dhcp", "static") and ports:
            first_phys = ports[0].split(".")[0]
            mac = (phys_by_name.get(first_phys) or {}).get("mac", "")
            if mac:
                mac_line = f"MACAddress={mac}\n"
        mtu_line = f"MTUBytes={int(mtu)}\n" if mtu else ""
        _atomic_write_text(
            NET_DIR / f"10-appliance-br-{idx:02d}-{bname}.netdev",
            f"# Managed by appliance-web\n"
            f"[NetDev]\nName={bname}\nKind=bridge\n{mac_line}{mtu_line}\n"
            f"[Bridge]\nSTP={stp}\nForwardDelaySec={fwd_delay}\nVLANFiltering={vf}\n",
            mode=0o644,
        )
        lines = ["# Managed by appliance-web", "[Match]", f"Name={bname}"]
        if mtu:
            lines.extend(["", "[Link]", f"MTUBytes={int(mtu)}"])
        lines.extend(["", "[Network]", "ConfigureWithoutCarrier=yes"])
        if b["mode"] == "static":
            lines.append(f"Address={b['address']}")
            if b["gateway"]:
                lines.append(f"Gateway={b['gateway']}")
            for dns_ip in b["dns"].replace(",", " ").split():
                lines.append(f"DNS={dns_ip}")
            if not b.get("internal"):
                lines.append("LinkLocalAddressing=yes")
                lines.append("MulticastDNS=yes")
                lines.append("LLMNR=yes")
        elif b["mode"] == "dhcp":
            lines.append("DHCP=ipv4")
            lines.append("LinkLocalAddressing=yes")
            lines.append("MulticastDNS=yes")
            lines.append("LLMNR=yes")
            lines.extend(["", "[DHCPv4]", "UseDNS=yes", "UseMTU=yes", "ClientIdentifier=mac"])
        else:
            lines.append("DHCP=no")
            lines.append("LinkLocalAddressing=no")
            lines.append("IPv6AcceptRA=no")
        _atomic_write_text(NET_DIR / f"20-appliance-br-{idx:02d}-{bname}.network", "\n".join(lines) + "\n", mode=0o644)

    # 2. VLAN sub-interfaces
    for idx, v in enumerate(norm["vlans"]):
        vname = v["name"]
        safe = vname.replace(".", "-")
        _atomic_write_text(
            NET_DIR / f"12-appliance-vlan-{idx:02d}-{safe}.netdev",
            f"# Managed by appliance-web\n[NetDev]\nName={vname}\nKind=vlan\n\n[VLAN]\nId={v['id']}\n",
            mode=0o644,
        )
        lines = ["# Managed by appliance-web", "[Match]", f"Name={vname}", "", "[Network]", "ConfigureWithoutCarrier=yes"]
        if v["bridge"]:
            lines.append(f"Bridge={v['bridge']}")
            lines.append("LinkLocalAddressing=no")
        elif v["mode"] == "static":
            lines.append(f"Address={v['address']}")
            if v["gateway"]:
                lines.append(f"Gateway={v['gateway']}")
            for dns_ip in v["dns"].replace(",", " ").split():
                lines.append(f"DNS={dns_ip}")
        elif v["mode"] == "dhcp":
            lines.append("DHCP=ipv4")
            lines.append("LinkLocalAddressing=ipv4")
            lines.extend(["", "[DHCPv4]", "UseDNS=yes", "ClientIdentifier=mac"])
        else:
            lines.append("DHCP=no")
            lines.append("LinkLocalAddressing=no")
        _atomic_write_text(NET_DIR / f"16-appliance-vlan-{idx:02d}-{safe}.network", "\n".join(lines) + "\n", mode=0o644)

    # 3. Physical NICs (explicit unit for EVERY role so macvtap-wan & unassigned never fall back to DHCP)
    for idx, n in enumerate(norm["nics"]):
        if n["role"] == "vfio-passthrough" or not n["iface"]:
            continue
        p = n["iface"]
        lines = ["# Managed by appliance-web", "[Match]", f"Name={p}"]
        if n["role"] == "bridge-member" and bridge_mtu_map.get(n["bridge"]):
            lines.extend(["", "[Link]", f"MTUBytes={bridge_mtu_map[n['bridge']]}"])
        lines.extend(["", "[Network]", "ConfigureWithoutCarrier=yes"])
        for vname in vlan_by_parent.get(p, []):
            lines.append(f"VLAN={vname}")
        if n["role"] == "bridge-member":
            lines.append(f"Bridge={n['bridge']}")
            lines.append("DHCP=no")
            lines.append("LinkLocalAddressing=no")
            lines.append("IPv6AcceptRA=no")
        elif n["role"] == "host-direct":
            lines.append("MulticastDNS=yes")
            lines.append("LLMNR=yes")
            if n["mode"] == "static":
                lines.append("LinkLocalAddressing=yes")
                lines.append(f"Address={n['address']}")
                if n["gateway"]:
                    lines.append(f"Gateway={n['gateway']}")
                for dns_ip in n["dns"].replace(",", " ").split():
                    lines.append(f"DNS={dns_ip}")
            else:
                lines.append("DHCP=ipv4")
                lines.append("LinkLocalAddressing=yes")
                lines.extend(["", "[DHCPv4]", "UseDNS=yes", "UseMTU=yes", "ClientIdentifier=mac"])
        else:
            # macvtap-wan or unassigned: link UP, zero host IPv4/IPv6 addresses
            lines.append("DHCP=no")
            lines.append("LinkLocalAddressing=no")
            lines.append("IPv6AcceptRA=no")
        _atomic_write_text(NET_DIR / f"14-appliance-phys-{idx:02d}-{p}.network", "\n".join(lines) + "\n", mode=0o644)

    clean_cfg = {
        "schema_version": 2,
        "nics": norm["nics"],
        "bridges": norm["bridges"],
        "vlans": norm["vlans"],
        "extra_vfio_bdfs": norm["extra_vfio_bdfs"],
    }
    _atomic_write_text(NET_JSON, json.dumps(clean_cfg, ensure_ascii=False, indent=2) + "\n", mode=0o644)
    return clean_cfg


def _bridge_tx_offload_off(br: str):
    """Best-effort: disable TX checksum offload on a managed bridge.

    Host-local stack <-> KVM virtio guest traffic on a bridge never passes the
    physical NIC's offload engine; with tx-checksumming on, CHECKSUM_PARTIAL
    frames can corrupt DHCP/UDP checksums between the host and routed guests
    (RouterOS/OpenWrt/OPNsense). Purely host-egress affecting: zero loss for
    vnet<->physical L2 forwarding. Failures are non-fatal (ethtool may be
    absent in minimal test environments).
    """
    if not br or not Path(f"/sys/class/net/{br}").is_dir():
        return
    if not shutil.which("ethtool"):
        return
    try:
        _run(["ethtool", "-K", br, "tx", "off"], log_err=False)
    except (OSError, subprocess.SubprocessError):
        pass


def _capture_iface_ipv4_and_gw(iface: str):
    """Capture current global IPv4 CIDRs and default gateway on iface for Cockpit-style zero-downtime bridge migration."""
    addrs = []
    gw = ""
    r = _run(["ip", "-j", "-4", "addr", "show", "dev", iface])
    if r.returncode == 0 and r.stdout.strip():
        try:
            for entry in json.loads(r.stdout):
                for a in entry.get("addr_info", []):
                    if a.get("family") == "inet" and a.get("scope") == "global":
                        cidr = f"{a['local']}/{a['prefixlen']}"
                        if not a["local"].startswith("169.254."):
                            addrs.append(cidr)
        except Exception:
            pass
    rr = _run(["ip", "-j", "-4", "route", "show", "default", "dev", iface])
    if rr.returncode == 0 and rr.stdout.strip():
        try:
            routes = json.loads(rr.stdout)
            for rt in routes:
                if rt.get("gateway"):
                    gw = rt["gateway"]
                    break
        except Exception:
            pass
    return addrs, gw


def _migrate_port_to_bridge_live(br: str, ports: list, bridge_cfg: dict, phys_by_name: dict):
    """Cockpit-style zero-downtime bridge creation & IP/route migration so Web/SSH sessions never drop."""
    stp_state = "1" if bridge_cfg.get("stp") else "0"
    fwd_delay = "400" if bridge_cfg.get("stp") else "0"
    mtu = bridge_cfg.get("mtu")
    if not Path(f"/sys/class/net/{br}").is_dir():
        _run(["ip", "link", "add", br, "type", "bridge", "stp_state", stp_state, "forward_delay", fwd_delay], log_err=True)
        if ports:
            first_phys = ports[0].split(".")[0]
            mac = (phys_by_name.get(first_phys) or {}).get("mac", "")
            if mac:
                _run(["ip", "link", "set", br, "address", mac], log_err=True)
    else:
        _run(["ip", "link", "set", br, "type", "bridge", "stp_state", stp_state, "forward_delay", fwd_delay], log_err=True)
    if mtu:
        for port in ports:
            if Path(f"/sys/class/net/{port}").is_dir():
                _run(["ip", "link", "set", port, "mtu", str(int(mtu))], log_err=True)
        _run(["ip", "link", "set", br, "mtu", str(int(mtu))], log_err=True)
    _run(["ip", "link", "set", br, "up"], log_err=True)
    _bridge_tx_offload_off(br)

    migrated_addrs = []
    migrated_gw = ""
    for port in ports:
        if not Path(f"/sys/class/net/{port}").is_dir():
            continue
        p_addrs, p_gw = _capture_iface_ipv4_and_gw(port)
        _run(["ip", "link", "set", port, "master", br], log_err=True)
        _run(["ip", "link", "set", port, "up"], log_err=True)
        if bridge_cfg.get("mode") == "dhcp" and p_addrs:
            for cidr in p_addrs:
                # Never carry transient blank-USB fallback IP (10.254.1.2/24 or legacy 10.254.0.2/24) onto br-lan
                is_fallback = cidr in ("10.254.1.2/24", "10.254.0.2/24")
                if is_fallback and any(x not in ("10.254.1.2/24", "10.254.0.2/24") for x in p_addrs):
                    continue
                migrated_addrs.append(cidr)
            if p_gw and not migrated_gw:
                migrated_gw = p_gw
        _run(["ip", "addr", "flush", "dev", port], log_err=False)

    if bridge_cfg.get("mode") == "dhcp":
        for cidr in migrated_addrs:
            _run(["ip", "addr", "replace", cidr, "dev", br], log_err=False)
        if migrated_gw:
            _run(["ip", "route", "replace", "default", "via", migrated_gw, "dev", br], log_err=False)
    elif bridge_cfg.get("mode") == "static" and bridge_cfg.get("address"):
        _run(["ip", "addr", "replace", bridge_cfg["address"], "dev", br], log_err=False)
        if bridge_cfg.get("gateway"):
            _run(["ip", "route", "replace", "default", "via", bridge_cfg["gateway"], "dev", br], log_err=False)


def _apply_networkd_now(removed_netdevs=None, flush_ports=None, bridge_ports=None, bridges_meta=None, phys_by_name=None):
    # Stop event-driven blank-USB fallback IP watcher & clean up any legacy bootstrap files once network.json exists
    if NET_JSON.is_file():
        _run(["systemctl", "stop", "appliance-fallback-ip.service"], log_err=False)
        for bf in Path("/run/systemd/network").glob("9*-appliance-bootstrap-*"):
            try:
                bf.unlink(missing_ok=True)
            except OSError:
                pass

    for dev in removed_netdevs or []:
        brif = Path(f"/sys/class/net/{dev}/brif")
        if brif.is_dir():
            for p in brif.iterdir():
                _run(["ip", "link", "set", p.name, "nomaster"], log_err=True)
        _run(["ip", "link", "del", dev], log_err=True)

    # Cockpit-style live bridge migration FIRST so active DHCP/Static sessions stay connected
    migrated_ports = set()
    br_map = {b["name"]: b for b in (bridges_meta or [])}
    for br, ports in (bridge_ports or {}).items():
        _migrate_port_to_bridge_live(br, ports, br_map.get(br, {}), phys_by_name or {})
        migrated_ports.update(ports)

    for port in flush_ports or []:
        if port in migrated_ports:
            continue
        _run(["ip", "link", "set", port, "nomaster"], log_err=False)
        _run(["ip", "addr", "flush", "dev", port], log_err=True)

    # Detach any non-bridge-member physical NIC still enslaved to the transient bootstrap bridge
    for pnic in (phys_by_name or {}):
        if pnic in migrated_ports:
            continue
        if Path(f"/sys/class/net/{pnic}/master").exists():
            _run(["ip", "link", "set", pnic, "nomaster"], log_err=False)

    # Remove transient blank-USB fallback IPs (10.254.1.2/24 and legacy 10.254.0.2/24) from physical NICs & bridges
    for pnic in (phys_by_name or {}):
        if Path(f"/sys/class/net/{pnic}").is_dir():
            _run(["ip", "addr", "del", "10.254.1.2/24", "dev", pnic], log_err=False)
            _run(["ip", "addr", "del", "10.254.0.2/24", "dev", pnic], log_err=False)
    for b in (bridges_meta or []):
        bname = b.get("name", "")
        if bname and Path(f"/sys/class/net/{bname}").is_dir():
            explicit_addr = str(b.get("address") or "").strip() if b.get("mode") == "static" else ""
            if explicit_addr != "10.254.1.2/24":
                _run(["ip", "addr", "del", "10.254.1.2/24", "dev", bname], log_err=False)
            if explicit_addr != "10.254.0.2/24":
                _run(["ip", "addr", "del", "10.254.0.2/24", "dev", bname], log_err=False)

    # Non-disruptive networkctl reload so systemd-networkd adopts migrated bridges cleanly
    rl = _run(["networkctl", "reload"], log_err=True)
    if rl.returncode != 0:
        _run(["systemctl", "restart", "systemd-networkd"], log_err=True)
    time.sleep(0.8)

    # Re-verify bridge membership and bring internal bridges up
    for br, ports in (bridge_ports or {}).items():
        if Path(f"/sys/class/net/{br}").is_dir():
            _run(["ip", "link", "set", br, "up"], log_err=True)
            for port in ports:
                if Path(f"/sys/class/net/{port}").is_dir():
                    if not Path(f"/sys/class/net/{br}/brif/{port}").exists():
                        _run(["ip", "link", "set", port, "master", br], log_err=True)
                    _run(["ip", "link", "set", port, "up"], log_err=True)

    # Keep managed bridge TX checksum offload disabled (host stack <-> KVM virtio)
    for b in (bridges_meta or []):
        _bridge_tx_offload_off(str(b.get("name", "")).strip())

    # Realign sing-box eBPF TC ingress onto the current primary LAN interface (role-based auto-detection)
    if Path("/sys/fs/bpf/appliance_sb_ebpf/tc_tproxy_ingress").exists() and Path("/usr/local/sbin/appliance-sb-ebpf").exists():
        _run(["/usr/local/sbin/appliance-sb-ebpf", "reconcile"], log_err=False)


def _backup_for_rollback():
    shutil.rmtree(ROLLBACK_DIR, ignore_errors=True)
    ROLLBACK_DIR.mkdir(parents=True, exist_ok=True)
    if NET_JSON.exists():
        shutil.copy2(NET_JSON, ROLLBACK_DIR / "network.json")
    for f in NET_DIR.glob("*-appliance-*"):
        shutil.copy2(f, ROLLBACK_DIR / f.name)


def _perform_rollback(created_netdevs):
    with _ROLLBACK_LOCK:
        if not _ROLLBACK_STATE["pending"]:
            return
    # Audit A-16 (rollback lock-order fix): acquire the CONFIG lock FIRST and
    # only clear the pending flag / unlink the state file while holding it —
    # the old order cleared both up front, so a config-lock timeout silently
    # lost the rollback state (systemd timer retry found nothing to restore).
    with _NET_LOCK, _config_lock():
        with _ROLLBACK_LOCK:
            if not _ROLLBACK_STATE["pending"]:
                return
            _ROLLBACK_STATE["pending"] = False
            _ROLLBACK_STATE["deadline"] = 0.0
            _ROLLBACK_STATE["timer"] = None
            _ROLLBACK_STATE["has_state_file"] = False
        try:
            NET_ROLLBACK_STATE_FILE.unlink()
        except OSError:
            pass
        _log(f"Safe-mode 90s rollback triggered; removing {created_netdevs}")
        for f in NET_DIR.glob("*-appliance-*"):
            f.unlink(missing_ok=True)
        if ROLLBACK_DIR.exists():
            for f in ROLLBACK_DIR.glob("*-appliance-*"):
                shutil.copy2(f, NET_DIR / f.name)
            old_json = ROLLBACK_DIR / "network.json"
            if old_json.exists():
                shutil.copy2(old_json, NET_JSON)
            else:
                NET_JSON.unlink(missing_ok=True)
            shutil.rmtree(ROLLBACK_DIR, ignore_errors=True)

        phys_names = [i["name"] for i in list_interfaces() if i["kind"] == "physical"]
        bridge_ports = None
        bridges_meta = None
        phys_by_name = None
        if NET_JSON.is_file():
            try:
                restored_norm = validate_and_normalize(load_network_config(), allow_active_drop=True)
                bridge_ports = restored_norm["_bridge_ports"]
                bridges_meta = restored_norm["bridges"]
                phys_by_name = restored_norm["_phys_by_name"]
                flush_ports = [
                    n["iface"]
                    for n in restored_norm["nics"]
                    if n["iface"] and n["role"] in ("bridge-member", "macvtap-wan", "unassigned")
                ]
            except Exception:
                flush_ports = phys_names
        else:
            flush_ports = phys_names
        _apply_networkd_now(
            removed_netdevs=created_netdevs,
            flush_ports=flush_ports,
            bridge_ports=bridge_ports,
            bridges_meta=bridges_meta,
            phys_by_name=phys_by_name,
        )

        # Audit B-02: after rolling back to the blank-USB (no network.json)
        # state we flushed every physical IP; without DHCP the appliance would
        # go dark. Restart the event-driven fallback-IP watcher so 10.254.1.2/24
        # becomes reachable again.
        if not NET_JSON.is_file():
            _log("Rollback left no network.json; restarting appliance-fallback-ip.service")
            _run(["systemctl", "restart", "appliance-fallback-ip.service"], log_err=False)


def run_persisted_rollback():
    """Entry point for the external systemd timer (fresh process)."""
    st = _read_rollback_state_file()
    if not st:
        return
    if not ROLLBACK_DIR.exists():
        try:
            ROLLBACK_DIR.mkdir(parents=True, exist_ok=True)
            if st.get("prev_cfg") is not None:
                (ROLLBACK_DIR / "network.json").write_text(st["prev_cfg"], encoding="utf-8")
            for name, content in (st.get("prev_networkd_files") or {}).items():
                if "/" not in name and "-appliance-" in name:
                    (ROLLBACK_DIR / name).write_text(content, encoding="utf-8")
        except OSError:
            pass
    with _ROLLBACK_LOCK:
        _ROLLBACK_STATE["pending"] = True
    _perform_rollback(list(st.get("created_devs") or []))


def confirm_network_changes():
    _stop_rollback_unit()
    try:
        NET_ROLLBACK_STATE_FILE.unlink()
    except OSError:
        pass
    with _ROLLBACK_LOCK:
        t = _ROLLBACK_STATE.get("timer")
        if t:
            t.cancel()
        _ROLLBACK_STATE["pending"] = False
        _ROLLBACK_STATE["deadline"] = 0.0
        _ROLLBACK_STATE["timer"] = None
        _ROLLBACK_STATE["has_state_file"] = False
    with _NET_LOCK:
        shutil.rmtree(ROLLBACK_DIR, ignore_errors=True)
    return {"ok": True, "message": "Network configuration confirmed."}


def apply_network_config_async(cfg, safe_mode=True, rollback_sec=90, active_host_ip="", skip_rollback=False):
    global _NET_GEN
    if skip_rollback:
        safe_mode = False

    with _NET_LOCK, _config_lock():
        # M4 (If-Match): reject stale full-snapshot applies before any write;
        # "revision" is transport-only and never lands in network.json
        # (validate_and_normalize/_write_networkd_files rebuild it explicitly).
        persistence_mgr.check_expected_revision(NET_JSON, cfg.get("revision"), "network")
        norm = validate_and_normalize(cfg, active_host_ip=active_host_ip, allow_active_drop=skip_rollback)

        live_before = list_interfaces()
        old_virtual = {i["name"] for i in live_before if i["kind"] in ("bridge", "vlan")}
        new_virtual = {b["name"] for b in norm["bridges"]} | {v["name"] for v in norm["vlans"]}
        removed_devs = sorted(old_virtual - new_virtual)
        created_devs = sorted(new_virtual - old_virtual)

        # Flush incidental IPs on any NIC switching to bridge-member, macvtap-wan, or unassigned
        flush_ports = [
            n["iface"]
            for n in norm["nics"]
            if n["iface"] and n["role"] in ("bridge-member", "macvtap-wan", "unassigned")
        ]

        with _ROLLBACK_LOCK:
            prev_t = _ROLLBACK_STATE.get("timer")
            if prev_t:
                prev_t.cancel()
            _ROLLBACK_STATE["pending"] = False
            _ROLLBACK_STATE["timer"] = None

        _stop_rollback_unit()
        try:
            NET_ROLLBACK_STATE_FILE.unlink()
        except OSError:
            pass

        if safe_mode:
            _backup_for_rollback()
            try:
                prev_cfg_text = NET_JSON.read_text(encoding="utf-8") if NET_JSON.exists() else None
            except OSError:
                prev_cfg_text = None
            prev_files = {}
            for _f in NET_DIR.glob("*-appliance-*"):
                try:
                    prev_files[_f.name] = _f.read_text(encoding="utf-8")
                except OSError:
                    pass

        clean_cfg = _write_networkd_files(norm)
        # B-05: hand the freshly written revision token back so fine-grained
        # UI writers can chain optimistic-lock tokens without a re-read.
        new_revision = persistence_mgr.config_file_revision(NET_JSON)
        _NET_GEN += 1
        my_gen = _NET_GEN

    def _bg_apply():
        time.sleep(0.5)
        with _NET_LOCK:
            if my_gen != _NET_GEN:
                return
            _apply_networkd_now(
                removed_netdevs=removed_devs,
                flush_ports=flush_ports,
                bridge_ports=norm["_bridge_ports"],
                bridges_meta=norm["bridges"],
                phys_by_name=norm["_phys_by_name"],
            )
            if safe_mode:
                state_ok = True
                try:
                    _write_rollback_state_file({
                        "pending": True,
                        "deadline_epoch": time.time() + rollback_sec,
                        "created_devs": list(created_devs),
                        "prev_cfg": prev_cfg_text,
                        "prev_networkd_files": prev_files,
                    })
                except OSError:
                    state_ok = False
                external = state_ok and _arm_systemd_rollback(rollback_sec)
                with _ROLLBACK_LOCK:
                    _ROLLBACK_STATE["pending"] = True
                    _ROLLBACK_STATE["deadline"] = time.monotonic() + rollback_sec
                    _ROLLBACK_STATE["has_state_file"] = bool(state_ok)
                    if external:
                        _ROLLBACK_STATE["timer"] = None
                    else:
                        timer = threading.Timer(rollback_sec, _perform_rollback, args=(created_devs,))
                        timer.daemon = True
                        _ROLLBACK_STATE["timer"] = timer
                        timer.start()

    threading.Thread(target=_bg_apply, daemon=True).start()

    predicted_ips = []
    for b in clean_cfg["bridges"]:
        if b["mode"] == "static" and b["address"] and not b.get("internal"):
            predicted_ips.append(b["address"].split("/")[0])
    for n in clean_cfg["nics"]:
        if n["role"] == "host-direct" and n["mode"] == "static" and n["address"]:
            predicted_ips.append(n["address"].split("/")[0])

    vfio_notice = (
        " VFIO passthrough role changes require a reboot after Save to USB to take effect cleanly."
        if norm["_vfio_bdfs"]
        else ""
    )

    return {
        "ok": True,
        "config": clean_cfg,
        "revision": new_revision,
        "safe_mode": bool(safe_mode),
        "rollback_sec": rollback_sec if safe_mode else 0,
        "predicted_ips": predicted_ips,
        "message": (
            f"Applying network configuration asynchronously (90s auto-rollback active).{vfio_notice}"
            if safe_mode
            else f"Applying network configuration asynchronously (safe-mode disabled).{vfio_notice}"
        ),
    }


def _bridge_signature(b: dict, member_ifaces) -> tuple:
    """Comparable identity of a bridge definition + its physical member port set.

    Used by add_bridge_simple()'s idempotent no-op short-circuit: identical
    signatures mean the upsert would produce zero config drift.
    """
    return (
        str(b.get("name", "")).strip(),
        bool(b.get("internal", False)),
        bool(b.get("vlan_filtering", False)),
        bool(b.get("stp", False)),
        str(b.get("mtu", "") or "").strip(),
        str(b.get("mode", "")).strip(),
        str(b.get("address", "")).strip(),
        str(b.get("gateway", "")).strip(),
        str(b.get("dns", "")).strip(),
        tuple(sorted({str(x).strip() for x in (member_ifaces or []) if str(x).strip()})),
    )


def _bridge_live_has_addr(bname: str, address: str) -> bool:
    """True when the live bridge already carries the target static CIDR (no re-apply needed)."""
    if not address:
        return True
    r = _run(["ip", "-j", "-4", "addr", "show", "dev", bname])
    if r.returncode != 0:
        return False
    try:
        for entry in json.loads(r.stdout):
            for a in entry.get("addr_info", []):
                if a.get("family") == "inet" and f"{a.get('local')}/{a.get('prefixlen')}" == address:
                    return True
    except Exception:
        pass
    return False


def add_bridge_simple(payload: dict, active_host_ip: str = "", expected_revision: str = "") -> dict:
    """Cockpit-style 1-click Add Bridge: creates/updates a bridge and assigns selected NICs cleanly."""
    bname = str(payload.get("name", "")).strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9_-]{0,14}$", bname):
        raise ValueError("Bridge name must be 1-15 alphanumeric/hyphen/underscore chars (e.g. br-lan).")
    ports = [str(p).strip() for p in (payload.get("ports") or []) if str(p).strip()]
    mode = str(payload.get("mode", "dhcp")).strip().lower()
    internal = bool(payload.get("internal", False)) or (len(ports) == 0 and mode != "none")
    with _NET_LOCK, _config_lock():
        cfg = load_network_config()

        new_bridge = {
            "name": bname,
            "internal": internal,
            "vlan_filtering": bool(payload.get("vlan_filtering", False)),
            "stp": bool(payload.get("stp", False)),
            "mtu": payload.get("mtu", ""),
            "mode": mode,
            "address": str(payload.get("address", "")).strip(),
            "gateway": str(payload.get("gateway", "")).strip(),
            "dns": str(payload.get("dns", "")).strip(),
        }

        bridges = list(cfg.get("bridges", []))
        existing_idx = -1
        for i, b in enumerate(bridges):
            if isinstance(b, dict) and str(b.get("name", "")).strip() == bname:
                existing_idx = i
                break

        if existing_idx >= 0:
            # Idempotent no-op short-circuit: identical bridge definition + identical
            # physical member set, bridge already live online (and carrying the target
            # CIDR in static mode) -> return without touching networkd files, without
            # a networkctl reload and without any interface churn (e.g. br-lan never
            # re-DHCPs because a sibling bridge was re-saved).
            old_bridge = bridges[existing_idx]
            ports_set = {str(p).strip() for p in ports}
            members_now = {
                str(n.get("iface", "")).strip()
                for n in cfg.get("nics") or []
                if str(n.get("role", "")).strip() == "bridge-member"
                and str(n.get("bridge", "")).strip() == bname
            }
            known_ifaces = {str(n.get("iface", "")).strip() for n in cfg.get("nics") or []}
            live_phys_names = {i["name"] for i in list_interfaces() if i["kind"] == "physical"}
            if (
                members_now == ports_set
                and live_phys_names <= known_ifaces
                and _bridge_signature(old_bridge, members_now) == _bridge_signature(new_bridge, ports_set)
                and Path(f"/sys/class/net/{bname}").is_dir()
                and (new_bridge["mode"] != "static" or _bridge_live_has_addr(bname, new_bridge["address"]))
            ):
                return {
                    "ok": True,
                    "unchanged": True,
                    "safe_mode": False,
                    "rollback_sec": 0,
                    "config": {
                        "schema_version": 2,
                        "nics": cfg.get("nics") or [],
                        "bridges": cfg.get("bridges") or [],
                        "vlans": cfg.get("vlans") or [],
                        "extra_vfio_bdfs": cfg.get("extra_vfio_bdfs") or [],
                    },
                    "revision": persistence_mgr.config_file_revision(NET_JSON),
                    "message": f"Bridge '{bname}' already exists with identical configuration (no changes applied).",
                }
            # Preserve the original array position. Never delete + re-append: the
            # re-index would renumber every *-appliance-* netdev/network file and
            # force a full networkctl reload of all interfaces.
            bridges[existing_idx] = new_bridge
        else:
            bridges.append(new_bridge)
        cfg["bridges"] = bridges

        # Update selected physical NICs to bridge-member (and release any old members of this bridge not selected)
        live_phys = {i["name"]: i for i in list_interfaces() if i["kind"] == "physical"}
        nics = list(cfg.get("nics", []))
        seen_ifaces = {n.get("iface") for n in nics if n.get("iface")}
        for pname, info in sorted(live_phys.items()):
            if pname not in seen_ifaces:
                nics.append(
                    {
                        "bdf": info.get("bdf", ""),
                        "iface": pname,
                        "mac": info.get("mac", ""),
                        "role": "host-direct",
                        "bridge": "",
                        "mode": "dhcp",
                        "address": "",
                        "gateway": "",
                        "dns": "",
                    }
                )
        for n in nics:
            if n.get("iface") in ports:
                n["role"] = "bridge-member"
                n["bridge"] = bname
                n["mode"] = "none"
                n["address"] = n["gateway"] = n["dns"] = ""
            elif n.get("role") == "bridge-member" and n.get("bridge") == bname:
                n["role"] = "host-direct"
                n["bridge"] = ""
                n["mode"] = "dhcp"
        cfg["nics"] = nics
        # B-05: fine-grained If-Match token — transport-only, validated inside
        # apply_network_config_async() under the config lock.
        cfg["revision"] = str(expected_revision or "").strip()

        return apply_network_config_async(
            cfg,
            safe_mode=bool(payload.get("safe_mode", True)),
            rollback_sec=90,
            active_host_ip=active_host_ip,
            skip_rollback=bool(payload.get("skip_rollback", False)),
        )


def inspect_bridge_usage(bname: str, vms: list | None = None, fw_cfg: dict | None = None, proxy_profile: dict | None = None) -> dict:
    """Collect everything referencing a bridge: VM bridge vNICs, VLAN bindings, member NICs,
    live virtual ports, and firewall / transparent-gateway references.

    Pure read-only inspection (no config mutation). `vms` / `fw_cfg` / `proxy_profile`
    are optional caller-supplied snapshots; libvirtd and profile reads stay the caller's
    responsibility so this module never imports vm_mgr (circular-import guard).
    """
    bname = str(bname or "").strip()
    if not bname:
        raise ValueError("Bridge name is required.")
    cfg = load_network_config()
    live = list_interfaces()

    vm_nics = []
    for v in vms or []:
        for nic in v.get("nics") or []:
            if nic.get("type") == "bridge" and str(nic.get("target") or "").strip() == bname:
                vm_nics.append(
                    {
                        "vm": str(v.get("name") or "").strip(),
                        "state": str(v.get("state") or "").strip(),
                        "mac": str(nic.get("mac") or "").strip(),
                        "model": str(nic.get("model") or "").strip(),
                    }
                )

    vlans = []
    for v in cfg.get("vlans") or []:
        if str(v.get("bridge") or "").strip() != bname:
            continue
        vname = str(v.get("name") or "").strip() or f"{v.get('parent')}.{v.get('id')}"
        vlans.append(vname)

    member_nics = []
    for n in cfg.get("nics") or []:
        if n.get("role") == "bridge-member" and str(n.get("bridge") or "").strip() == bname:
            iface = str(n.get("iface") or "").strip()
            if iface:
                member_nics.append(iface)

    live_virtual_ports = [
        str(i.get("name") or "").strip()
        for i in live
        if i.get("master") == bname and i.get("kind") != "physical"
    ]

    service_refs = []
    if isinstance(fw_cfg, dict):
        for field in ("lan_iface", "wan_iface", "transit_iface"):
            if str(fw_cfg.get(field) or "").strip() == bname:
                service_refs.append(f"firewall:{field}")
    if isinstance(proxy_profile, dict):
        transparent = proxy_profile.get("transparent") or {}
        if str(transparent.get("lan_iface") or "").strip() == bname:
            service_refs.append("proxy:transparent.lan_iface")

    in_use = bool(vm_nics or vlans or live_virtual_ports or service_refs)
    has_blocking_virtual = bool(vm_nics or vlans)
    return {
        "ok": True,
        "bridge": bname,
        "in_use": in_use,
        "has_blocking_virtual": has_blocking_virtual,
        "vm_nics": vm_nics,
        "vlans": vlans,
        "member_nics": member_nics,
        "live_virtual_ports": live_virtual_ports,
        "service_refs": service_refs,
    }


def delete_bridge_simple(bname: str, active_host_ip: str = "", safe_mode: bool = True,
                         detach_vlans: bool = False, expected_revision: str = "") -> dict:
    """Cockpit-style Delete Bridge: removes bridge, optionally detaches enslaved VLANs,
    and restores its member NICs to host-direct DHCP."""
    bname = str(bname or "").strip()
    if not bname:
        raise ValueError("Bridge name is required.")
    with _NET_LOCK, _config_lock():
        cfg = load_network_config()
        before_len = len(cfg.get("bridges", []))
        cfg["bridges"] = [b for b in cfg.get("bridges", []) if b.get("name") != bname]
        if len(cfg["bridges"]) == before_len:
            raise ValueError(f"Bridge '{bname}' not found in configuration.")
        blocking = []
        detached_vlans = []
        for v in cfg.get("vlans") or []:
            if str(v.get("bridge") or "").strip() != bname:
                continue
            vname = str(v.get("name") or "").strip() or f"{v.get('parent')}.{v.get('id')}"
            blocking.append(vname)
            if not detach_vlans:
                continue
            v["bridge"] = ""
            v["mode"] = "none"
            v["address"] = ""
            v["gateway"] = ""
            v["dns"] = ""
            detached_vlans.append(vname)
        if blocking and not detach_vlans:
            raise ValueError(f"Bridge '{bname}' is referenced by VLAN(s): {', '.join(blocking)}")
        for n in cfg.get("nics", []):
            if n.get("role") == "bridge-member" and n.get("bridge") == bname:
                n["role"] = "host-direct"
                n["bridge"] = ""
                n["mode"] = "dhcp"
        cfg["revision"] = str(expected_revision or "").strip()  # B-05 If-Match passthrough
        result = apply_network_config_async(cfg, safe_mode=safe_mode, rollback_sec=90, active_host_ip=active_host_ip)
        if isinstance(result, dict):
            result["detached_vlans"] = detached_vlans
        return result


def update_physical_nic_simple(payload: dict, active_host_ip: str = "", expected_revision: str = "") -> dict:
    """Cockpit-style single physical NIC role/IP editor."""
    iface = str(payload.get("iface", "")).strip()
    if not iface:
        raise ValueError("Interface name is required.")
    role = str(payload.get("role", "host-direct")).strip()
    if role not in VALID_NIC_ROLES:
        raise ValueError(f"Invalid role: {role}")
    with _NET_LOCK, _config_lock():
        cfg = load_network_config()
        live_phys = {i["name"]: i for i in list_interfaces() if i["kind"] == "physical"}
        nics = list(cfg.get("nics", []))
        found = None
        for n in nics:
            if n.get("iface") == iface:
                found = n
                break
        if found is None:
            info = live_phys.get(iface, {})
            found = {"bdf": info.get("bdf", ""), "iface": iface, "mac": info.get("mac", "")}
            nics.append(found)
        found["role"] = role
        found["bridge"] = str(payload.get("bridge", "")).strip() if role == "bridge-member" else ""
        found["mode"] = str(payload.get("mode", "dhcp")).strip() if role == "host-direct" else "none"
        found["address"] = str(payload.get("address", "")).strip() if role == "host-direct" and found["mode"] == "static" else ""
        found["gateway"] = str(payload.get("gateway", "")).strip() if role == "host-direct" and found["mode"] == "static" else ""
        found["dns"] = str(payload.get("dns", "")).strip() if role == "host-direct" and found["mode"] == "static" else ""
        cfg["nics"] = nics
        cfg["revision"] = str(expected_revision or "").strip()  # B-05 If-Match passthrough
        return apply_network_config_async(
            cfg,
            safe_mode=bool(payload.get("safe_mode", True)),
            rollback_sec=90,
            active_host_ip=active_host_ip,
            skip_rollback=bool(payload.get("skip_rollback", False)),
        )


def upsert_vlan_simple(payload: dict, active_host_ip: str = "", expected_revision: str = "") -> dict:
    """Cockpit-style Add/Edit 802.1Q VLAN sub-interface (supports custom interface name)."""
    parent = str(payload.get("parent", "")).strip()
    vid = int(payload.get("id", 0))
    if not parent or not (1 <= vid <= 4094):
        raise ValueError("Valid parent NIC and VLAN ID (1-4094) are required.")
    vname = str(payload.get("name", "")).strip() or f"{parent}.{vid}"
    orig_name = str(payload.get("orig_name", "")).strip()
    with _NET_LOCK, _config_lock():
        live_phys = {i["name"]: i for i in list_interfaces() if i["kind"] == "physical"}
        cfg = load_network_config()
        vlans = []
        for v in cfg.get("vlans", []):
            cur_name = str(v.get("name", "")).strip() or f"{v.get('parent')}.{v.get('id')}"
            if orig_name and cur_name == orig_name:
                continue
            if cur_name == vname:
                continue
            if not orig_name and v.get("parent") == parent and int(v.get("id", 0)) == vid:
                continue
            vlans.append(v)
        bridge = str(payload.get("bridge", "")).strip()
        mode = "none" if bridge else str(payload.get("mode", "dhcp")).strip()
        vlans.append(
            {
                "name": vname,
                "parent": parent,
                "parent_bdf": (live_phys.get(parent) or {}).get("bdf", ""),
                "id": vid,
                "bridge": bridge,
                "mode": mode,
                "address": str(payload.get("address", "")).strip() if mode == "static" else "",
                "gateway": str(payload.get("gateway", "")).strip() if mode == "static" else "",
                "dns": str(payload.get("dns", "")).strip() if mode == "static" else "",
            }
        )
        cfg["vlans"] = vlans
        cfg["revision"] = str(expected_revision or "").strip()  # B-05 If-Match passthrough
        return apply_network_config_async(
            cfg,
            safe_mode=bool(payload.get("safe_mode", True)),
            rollback_sec=90,
            active_host_ip=active_host_ip,
            skip_rollback=bool(payload.get("skip_rollback", False)),
        )


def delete_vlan_simple(vname: str, active_host_ip: str = "", safe_mode: bool = True,
                       expected_revision: str = "") -> dict:
    """Cockpit-style Delete VLAN sub-interface by interface name (supports custom names & parent.id)."""
    vname = str(vname or "").strip()
    if not vname:
        raise ValueError("VLAN interface name is required.")
    with _NET_LOCK, _config_lock():
        cfg = load_network_config()
        before = len(cfg.get("vlans", []))
        kept = []
        for v in cfg.get("vlans", []):
            cur_name = str(v.get("name", "")).strip() or f"{v.get('parent')}.{v.get('id')}"
            if cur_name == vname:
                continue
            kept.append(v)
        cfg["vlans"] = kept
        if len(cfg["vlans"]) == before:
            raise ValueError(f"VLAN '{vname}' not found in configuration.")
        cfg["revision"] = str(expected_revision or "").strip()  # B-05 If-Match passthrough
        return apply_network_config_async(cfg, safe_mode=safe_mode, rollback_sec=90, active_host_ip=active_host_ip)


def get_nic_bridge_membership(iface: str, active_host_ip: str = "") -> dict:
    """Read-only bridge-occupancy probe for a physical NIC.

    Combines the live kernel master (/sys/class/net/<iface>/master) with the
    network.json bridge-member role. `active_host_ip` optionally resolves
    whether removing this NIC would cut the active management session.
    Never mutates configuration or live links.
    """
    iface = str(iface or "").strip()
    if not iface:
        raise ValueError("Interface name is required.")

    live_master = ""
    mpath = Path(f"/sys/class/net/{iface}/master")
    try:
        if mpath.exists() or mpath.is_symlink():
            live_master = os.path.basename(os.path.realpath(mpath))
    except OSError:
        live_master = ""

    cfg_role = ""
    cfg_bridge = ""
    try:
        cfg = load_network_config()
        for n in cfg.get("nics") or []:
            if str(n.get("iface", "")).strip() == iface:
                cfg_role = str(n.get("role", "")).strip()
                cfg_bridge = str(n.get("bridge", "")).strip()
                break
    except Exception:
        pass

    in_bridge = bool(live_master) or (cfg_role == "bridge-member" and bool(cfg_bridge))
    bridge = live_master or (cfg_bridge if cfg_role == "bridge-member" else "")
    role = cfg_role or ("bridge-member" if in_bridge else "unassigned")

    is_active_mgmt = False
    if active_host_ip:
        try:
            active_iface, active_phys = _resolve_active_mgmt_nic(list_interfaces(), active_host_ip)
            if active_iface and (active_iface == iface or (active_iface == bridge and iface in active_phys)):
                is_active_mgmt = True
        except Exception:
            is_active_mgmt = False

    return {
        "iface": iface,
        "in_bridge": in_bridge,
        "bridge": bridge,
        "role": role,
        "is_active_mgmt": is_active_mgmt,
    }


def release_nic_for_macvtap(iface: str, active_host_ip: str = "") -> dict:
    """Detach a physical NIC from its bridge and switch it to role macvtap-wan.

    Synchronous by design: the caller (POST /api/vms/nic-attach with
    force_detach_bridge) immediately follows with `virsh attach-device --live`,
    so /sys/class/net/<iface>/master must already be gone when this returns.
    No 90s rollback timer and no background delay are armed. Anti-lockout:
    validated with active_host_ip so the active management session is never
    cut off (ValueError on violation).
    """
    iface = str(iface or "").strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9_.-]{0,14}$", iface):
        raise ValueError(f"Invalid interface name: {iface}")
    with _NET_LOCK, _config_lock():
        cfg = load_network_config()
        live_phys = {i["name"]: i for i in list_interfaces() if i["kind"] == "physical"}
        if iface not in live_phys:
            raise ValueError(f"Interface '{iface}' is not an active physical NIC.")

        nic = None
        for n in cfg.get("nics") or []:
            if str(n.get("iface", "")).strip() == iface:
                nic = n
                break
        if nic is None:
            info = live_phys[iface]
            nic = {
                "bdf": info.get("bdf", ""),
                "iface": iface,
                "mac": info.get("mac", ""),
                "role": "unassigned",
                "bridge": "",
                "mode": "none",
                "address": "",
                "gateway": "",
                "dns": "",
            }
            cfg.setdefault("nics", []).append(nic)

        # Remember the old bridge (config first, live master as fallback) before reassigning
        old_bridge = str(nic.get("bridge", "")).strip()
        if not old_bridge:
            mpath = Path(f"/sys/class/net/{iface}/master")
            try:
                if mpath.exists() or mpath.is_symlink():
                    old_bridge = os.path.basename(os.path.realpath(mpath))
            except OSError:
                old_bridge = ""

        nic["role"] = "macvtap-wan"
        nic["bridge"] = ""
        nic["mode"] = "none"
        nic["address"] = nic["gateway"] = nic["dns"] = ""

        # A bridge whose last physical member has left must stay valid:
        # a non-internal bridge with mode != "none" and zero physical ports becomes internal.
        if old_bridge:
            for b in cfg.get("bridges") or []:
                if str(b.get("name", "")).strip() != old_bridge:
                    continue
                remaining = [
                    n for n in cfg.get("nics") or []
                    if n is not nic
                    and n.get("role") == "bridge-member"
                    and str(n.get("bridge", "")).strip() == old_bridge
                ]
                if not remaining and str(b.get("mode", "")).strip() != "none":
                    b["internal"] = True
                break

        norm = validate_and_normalize(cfg, active_host_ip=active_host_ip)
        _write_networkd_files(norm)

        # Synchronous live detach: the follow-up virsh attach-device --live
        # must never observe a busy lowerdev.
        _run(["ip", "link", "set", iface, "nomaster"], log_err=True)
        _run(["ip", "addr", "flush", "dev", iface], log_err=True)
        _run(["ip", "link", "set", iface, "up"], log_err=True)
        _apply_networkd_now(bridges_meta=norm["bridges"])
        return {
            "ok": True,
            "iface": iface,
            "detached_from": old_bridge,
            "message": (
                f"Interface '{iface}' released from bridge '{old_bridge}' and switched to macvtap-wan (applied live)."
                if old_bridge
                else f"Interface '{iface}' switched to macvtap-wan (applied live)."
            ),
        }


def _renew_dhcp_bg(iface: str, is_bridge: bool):
    """Background body of renew_dhcp: 0.3s delay, then networkctl reconfigure (renew fallback)."""
    time.sleep(0.3)
    r = _run(["networkctl", "reconfigure", iface], log_err=True)
    if r.returncode != 0:
        _run(["networkctl", "renew", iface], log_err=True)
    if is_bridge:
        _bridge_tx_offload_off(iface)


def renew_dhcp(iface: str) -> dict:
    """Manually trigger a DHCP renewal for a managed DHCP interface.

    Validates that `iface` exists live and is DHCP-managed (bridge, VLAN or
    host-direct physical NIC). The reconfigure runs in a background thread
    with a 0.3s delay so a changing IP can never truncate the HTTP response
    itself; falls back to `networkctl renew` when reconfigure fails.
    """
    iface = str(iface or "").strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9_.-]{0,14}$", iface):
        raise ValueError(f"Invalid interface name: {iface}")
    if not Path(f"/sys/class/net/{iface}").is_dir():
        raise ValueError(f"Interface '{iface}' does not exist on this host.")

    cfg = load_network_config()
    managed = False
    for b in cfg.get("bridges") or []:
        if str(b.get("name", "")).strip() == iface and str(b.get("mode", "")).strip() == "dhcp":
            managed = True
            break
    if not managed:
        for v in cfg.get("vlans") or []:
            vname = str(v.get("name", "")).strip() or f"{v.get('parent')}.{v.get('id')}"
            if vname == iface and str(v.get("mode", "")).strip() == "dhcp":
                managed = True
                break
    if not managed:
        for n in cfg.get("nics") or []:
            if (str(n.get("iface", "")).strip() == iface
                    and n.get("role") == "host-direct"
                    and str(n.get("mode", "")).strip() == "dhcp"):
                managed = True
                break
    if not managed:
        raise ValueError(f"Interface '{iface}' is not a managed DHCP interface (bridge / VLAN / host-direct NIC).")

    is_bridge = Path(f"/sys/class/net/{iface}/bridge").is_dir()
    threading.Thread(target=_renew_dhcp_bg, args=(iface, is_bridge), daemon=True).start()
    return {
        "ok": True,
        "iface": iface,
        "message": f"DHCP renewal triggered for '{iface}' (networkctl reconfigure).",
    }
