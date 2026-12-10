"""
WireGuard (Management Client) & nftables Firewall Manager (v4).
- WireGuard defaults to client-only (auto_fw_* = False, FwMark = 0xca6c so outer encrypted UDP
  bypasses sing-box TPROXY capture, AllowedIPs restricted to management subnets).
- nftables writes /etc/nftables.conf (table inet appliance_fw ONLY; never touches table inet appliance_proxy).
- Blank-USB unconfigured mode restricts ports 22/8080 strictly to RFC1918 private source CIDRs.
- Static gateway sysctls live in /etc/sysctl.d/98-appliance-gateway.conf so 99-appliance-forwarding.conf
  writes here never clobber send_redirects/rp_filter/bpf_jit_enable.
"""

import contextlib
import difflib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path

import persistence_mgr

APP_CONF_DIR = Path("/etc/appliance")
WG_JSON = APP_CONF_DIR / "wireguard.json"
FW_JSON = APP_CONF_DIR / "firewall.json"
SS_SHARE_CONF = APP_CONF_DIR / "proxy" / "ss-share.json"
WG_DIR = Path("/etc/wireguard")
NFT_CONF = Path("/etc/nftables.conf")
SYSCTL_FWD = Path("/etc/sysctl.d/99-appliance-forwarding.conf")
EBPF_FW_HELPER = Path("/usr/local/sbin/appliance-ebpf-fw")
SB_EBPF_PIN = Path("/sys/fs/bpf/appliance_sb_ebpf/tc_tproxy_ingress")
DEFAULT_WG_FWMARK = "0xca6c"
_WG_KEY_RE = re.compile(r"^[A-Za-z0-9+/_]{4,62}={0,2}$")


@contextlib.contextmanager
def _config_lock():
    fn = getattr(persistence_mgr, "config_lock", None)
    if callable(fn):
        with fn():
            yield
    else:
        yield


def _no_ctrl(val: str, label: str = "value") -> str:
    s = str(val or "").strip()
    if any(ch in s for ch in ("\r", "\n", "\x00")):
        raise ValueError(f"Invalid {label}: control characters/newlines are not allowed.")
    return s


def _run(cmd, *, input_text=None, timeout=30):
    return subprocess.run(cmd, input=input_text, text=True, capture_output=True, timeout=timeout)


def load_wg_config():
    if WG_JSON.exists():
        try:
            data = json.loads(WG_JSON.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("interfaces"), list):
                return data
        except Exception:
            pass
    return {"interfaces": []}


def save_wg_json(data):
    APP_CONF_DIR.mkdir(parents=True, exist_ok=True)
    WG_JSON.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(WG_JSON, 0o600)


def _sync_wg_autostart(data: dict):
    auto = persistence_mgr.load_autostart()
    auto["wg_clients"] = sorted(
        x["name"] for x in data.get("interfaces", []) if x.get("autostart", True)
    )
    persistence_mgr.save_autostart(auto)


def generate_wg_keypair():
    r1 = _run(["wg", "genkey"])
    if r1.returncode != 0:
        raise RuntimeError(r1.stderr.strip() or "wg genkey failed")
    priv = r1.stdout.strip()
    r2 = _run(["wg", "pubkey"], input_text=priv + "\n")
    if r2.returncode != 0:
        raise RuntimeError(r2.stderr.strip() or "wg pubkey failed")
    return {"private_key": priv, "public_key": r2.stdout.strip()}


def derive_wg_pubkey(private_key: str) -> str:
    r = _run(["wg", "pubkey"], input_text=private_key.strip() + "\n")
    if r.returncode != 0:
        raise ValueError("Invalid WireGuard private key")
    return r.stdout.strip()


def get_wg_runtime_status():
    res = _run(["wg", "show", "all", "dump"])
    if res.returncode != 0:
        return {}
    by_iface = {}
    for line in res.stdout.splitlines():
        cols = line.split("\t")
        if len(cols) == 5:
            by_iface[cols[0]] = {
                "up": True,
                "public_key": cols[2],
                "listen_port": int(cols[3]) if cols[3].isdigit() else 0,
                "peers": {},
            }
        elif len(cols) >= 8:
            iface = cols[0]
            by_iface.setdefault(iface, {"up": True, "public_key": "", "listen_port": 0, "peers": {}})
            by_iface[iface]["peers"][cols[1]] = {
                "endpoint": "" if cols[3] == "(none)" else cols[3],
                "allowed_ips": cols[4],
                "latest_handshake": int(cols[5]) if cols[5].isdigit() else 0,
                "rx_bytes": int(cols[6]) if cols[6].isdigit() else 0,
                "tx_bytes": int(cols[7]) if cols[7].isdigit() else 0,
            }
    return by_iface


def _write_wg_conf_file(iface_cfg: dict):
    WG_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(WG_DIR, 0o700)
    name = iface_cfg["name"]
    fwmark = str(iface_cfg.get("fwmark") or DEFAULT_WG_FWMARK).strip()
    lines = [
        "# Managed by appliance-web (remote-management WireGuard client; FwMark bypasses proxy TPROXY)",
        "[Interface]",
        f"Address = {iface_cfg['address']}",
        f"PrivateKey = {iface_cfg['private_key']}",
        f"FwMark = {fwmark}",
    ]
    if iface_cfg.get("listen_port"):
        lines.append(f"ListenPort = {iface_cfg['listen_port']}")
    if iface_cfg.get("mtu"):
        lines.append(f"MTU = {iface_cfg['mtu']}")
    if iface_cfg.get("dns"):
        lines.append(f"DNS = {iface_cfg['dns']}")

    for peer in iface_cfg.get("peers") or []:
        if not peer.get("enabled", True):
            continue
        lines.append("")
        if peer.get("name"):
            lines.append(f"# {peer['name']}")
        lines.append("[Peer]")
        lines.append(f"PublicKey = {peer['public_key']}")
        if peer.get("preshared_key"):
            lines.append(f"PresharedKey = {peer['preshared_key']}")
        lines.append(f"AllowedIPs = {peer['allowed_ips']}")
        if peer.get("endpoint"):
            lines.append(f"Endpoint = {peer['endpoint']}")
        if peer.get("keepalive"):
            lines.append(f"PersistentKeepalive = {peer['keepalive']}")

    conf_path = WG_DIR / f"{name}.conf"
    tmp_path = conf_path.with_suffix(".conf.tmp")
    tmp_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(tmp_path, 0o600)
    os.replace(tmp_path, conf_path)


def upsert_wg_interface(payload: dict):
    name = _no_ctrl(payload.get("name", ""), "interface name")
    if not re.match(r"^wg[0-9]{1,2}$", name):
        raise ValueError("WireGuard interface name must be wg0..wg99")

    address = _no_ctrl(payload.get("address", ""), "Address")
    if not address:
        raise ValueError("Interface Address CIDR is required (e.g. 10.10.0.2/24)")
    for part in [p.strip() for p in address.split(",") if p.strip()]:
        try:
            ipaddress.ip_interface(part)
        except ValueError:
            raise ValueError(f"Invalid interface CIDR: {part}")

    priv_key = _no_ctrl(payload.get("private_key", ""), "PrivateKey")
    if not priv_key:
        raise ValueError("PrivateKey is required (click Generate Keypair or paste one)")
    pub_key = derive_wg_pubkey(priv_key)

    lp_raw = _no_ctrl(payload.get("listen_port", ""), "ListenPort")
    listen_port = int(lp_raw) if lp_raw else 0
    if listen_port and (listen_port < 1 or listen_port > 65535):
        raise ValueError("ListenPort must be 1..65535 (or blank for client ephemeral port)")

    mtu_raw = _no_ctrl(payload.get("mtu", ""), "MTU")
    mtu = int(mtu_raw) if mtu_raw else 0
    if mtu and (mtu < 576 or mtu > 9000):
        raise ValueError("MTU out of range (576..9000)")

    fwmark_raw = _no_ctrl(payload.get("fwmark") or DEFAULT_WG_FWMARK, "FwMark")
    fwmark = _safe_mark(fwmark_raw) or DEFAULT_WG_FWMARK

    dns_raw = _no_ctrl(payload.get("dns", ""), "DNS")
    dns_clean = ""
    if dns_raw:
        dns_items = [x.strip() for x in dns_raw.split(",") if x.strip()]
        for d in dns_items:
            try:
                ipaddress.ip_address(d)
            except ValueError as exc:
                raise ValueError(f"Invalid WireGuard DNS IP: {d}") from exc
        dns_clean = ", ".join(dns_items)

    peers_clean = []
    for p in payload.get("peers") or []:
        ppub = _no_ctrl(p.get("public_key", ""), "peer PublicKey")
        allowed = _no_ctrl(p.get("allowed_ips", ""), "peer AllowedIPs")
        if not ppub or not allowed:
            continue
        if not _WG_KEY_RE.match(ppub):
            raise ValueError("Peer PublicKey must be a valid 44-character base64 WireGuard key")
        psk = _no_ctrl(p.get("preshared_key", ""), "peer PresharedKey")
        if psk and not _WG_KEY_RE.match(psk):
            raise ValueError("Peer PresharedKey must be a valid 44-character base64 WireGuard key")
        ep = _no_ctrl(p.get("endpoint", ""), "peer Endpoint")
        if ep:
            if any(ch.isspace() for ch in ep):
                raise ValueError(f"Invalid peer Endpoint '{ep}': whitespace is not allowed")
            if ":" not in ep:
                raise ValueError(f"Invalid peer Endpoint '{ep}': expected host:port")
            ep_port = ep.rsplit(":", 1)[1]
            if not ep_port.isdigit() or not (1 <= int(ep_port) <= 65535):
                raise ValueError(f"Invalid peer Endpoint port in '{ep}'")
        for cidr in [c.strip() for c in allowed.split(",") if c.strip()]:
            try:
                ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                raise ValueError(f"Peer AllowedIPs invalid CIDR: {cidr}")
        ka_raw = _no_ctrl(p.get("keepalive", ""), "peer PersistentKeepalive")
        ka = int(ka_raw) if ka_raw else 25
        if ka < 0 or ka > 65535:
            raise ValueError("Peer PersistentKeepalive must be 0..65535")
        pname = re.sub(r"[\r\n\x00#]+", " ", str(p.get("name", "")).strip())[:48].strip()
        peers_clean.append(
            {
                "name": pname,
                "public_key": ppub,
                "preshared_key": psk,
                "allowed_ips": allowed,
                "endpoint": ep,
                "keepalive": ka,
                "enabled": bool(p.get("enabled", True)),
            }
        )

    # Management-client defaults: no automatic WG firewall port/forward/NAT rules required
    entry = {
        "name": name,
        "address": address,
        "private_key": priv_key,
        "public_key": pub_key,
        "listen_port": listen_port,
        "fwmark": fwmark,
        "mtu": mtu,
        "dns": dns_clean,
        "autostart": bool(payload.get("autostart", True)),
        "auto_fw_port": bool(payload.get("auto_fw_port", False)),
        "auto_fw_forward": bool(payload.get("auto_fw_forward", False)),
        "auto_fw_nat": bool(payload.get("auto_fw_nat", False)),
        "nat_egress_iface": _safe_iface(payload.get("nat_egress_iface", ""), allow_wildcard=False) if str(payload.get("nat_egress_iface", "")).strip() else "",
        "peers": peers_clean,
    }

    with _config_lock():
        data = load_wg_config()
        ifaces = [x for x in data["interfaces"] if x.get("name") != name]
        ifaces.append(entry)
        ifaces.sort(key=lambda x: x["name"])
        data["interfaces"] = ifaces
        save_wg_json(data)
        _write_wg_conf_file(entry)
        _sync_wg_autostart(data)

    if bool(payload.get("bring_up", True)):
        _run(["systemctl", "restart", f"wg-quick@{name}.service"])

    return {"ok": True, "interface": entry, "firewall_synced": False}


def wg_action(name: str, action: str):
    if not re.match(r"^wg[0-9]{1,2}$", name):
        raise ValueError("Invalid WireGuard interface name")

    if action == "up":
        r = _run(["systemctl", "restart", f"wg-quick@{name}.service"])
        if r.returncode != 0:
            raise RuntimeError(r.stderr.strip() or f"Failed to start {name}")
        return {"ok": True, "message": f"{name} started."}
    elif action == "down":
        _run(["systemctl", "stop", f"wg-quick@{name}.service"])
        return {"ok": True, "message": f"{name} stopped."}
    elif action == "delete":
        _run(["systemctl", "stop", f"wg-quick@{name}.service"])
        (WG_DIR / f"{name}.conf").unlink(missing_ok=True)
        with _config_lock():
            data = load_wg_config()
            data["interfaces"] = [x for x in data["interfaces"] if x.get("name") != name]
            save_wg_json(data)
            _sync_wg_autostart(data)
        return {"ok": True, "message": f"{name} deleted."}
    raise ValueError(f"Unknown WireGuard action: {action}")


def get_wg_overview():
    data = load_wg_config()
    rt = get_wg_runtime_status()
    out = []
    for iface in data["interfaces"]:
        name = iface["name"]
        live = rt.get(name, {})
        enriched_peers = [
            {**p, "runtime": live.get("peers", {}).get(p["public_key"], {})}
            for p in iface.get("peers", [])
        ]
        out.append({**iface, "up": bool(live.get("up", False)), "peers": enriched_peers})
    return {"interfaces": out}


def build_peer_client_conf(iface_name: str, peer_index: int, endpoint_host: str, dns_ip: str = ""):
    data = load_wg_config()
    iface = next((x for x in data["interfaces"] if x.get("name") == iface_name), None)
    if not iface:
        raise ValueError(f"WireGuard interface '{iface_name}' not found.")
    peers = iface.get("peers") or []
    if peer_index < 0 or peer_index >= len(peers):
        raise ValueError("Invalid peer index.")
    peer = peers[peer_index]
    endpoint_host = (endpoint_host or "").strip() or "<ENDPOINT_HOST>"
    port = iface.get("listen_port") or 51820

    # Restrict remote management client AllowedIPs to management WG subnet (not 0.0.0.0/0 full-tunnel!)
    mgmt_cidr = str(ipaddress.ip_interface(iface["address"].split(",")[0].strip()).network)
    lines = [
        f"# WireGuard Remote-Management Peer Config for {peer.get('name') or 'peer'} -> {iface_name}",
        "[Interface]",
        "PrivateKey = <PASTE_PEER_PRIVATE_KEY_HERE>",
        f"Address = {peer['allowed_ips']}",
    ]
    if dns_ip.strip():
        lines.append(f"DNS = {dns_ip.strip()}")
    if iface.get("mtu"):
        lines.append(f"MTU = {iface['mtu']}")
    lines.extend(
        [
            "",
            "[Peer]",
            f"PublicKey = {iface['public_key']}",
        ]
    )
    if peer.get("preshared_key"):
        lines.append(f"PresharedKey = {peer['preshared_key']}")
    lines.extend(
        [
            f"AllowedIPs = {mgmt_cidr}",
            f"Endpoint = {endpoint_host}:{port}",
            f"PersistentKeepalive = {peer.get('keepalive') or 25}",
        ]
    )
    return {
        "filename": f"{iface_name}-{re.sub(r'[^a-zA-Z0-9_-]', '', peer.get('name') or 'peer') or 'peer'}.conf",
        "content": "\n".join(lines) + "\n",
    }


# ==============================================================================
# nftables Host Policy (table inet appliance_fw ONLY; table inet appliance_proxy untouched)
# Includes enforza-cockpit-style 60s confirm-or-revert rollback + per-rule hit counters
# ==============================================================================

_FW_ROLLBACK_LOCK = threading.Lock()
_FW_ROLLBACK_STATE = {
    "pending": False,
    "deadline": 0.0,
    "timer": None,
    "prev_nft": None,
    "prev_json": None,
    "has_state_file": False,
}


FW_ROLLBACK_STATE_FILE = Path("/run/appliance-web/rollback-fw.json")
FW_ROLLBACK_UNIT = "appliance-fw-rollback"
SAFE_ROLLBACK_BIN = "/usr/local/sbin/appliance-safe-rollback"


def _read_fw_rollback_state_file():
    try:
        data = json.loads(FW_ROLLBACK_STATE_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) and data.get("pending") else None
    except (OSError, ValueError):
        return None


def _write_fw_rollback_state_file(data):
    FW_ROLLBACK_STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = FW_ROLLBACK_STATE_FILE.with_name(FW_ROLLBACK_STATE_FILE.name + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, FW_ROLLBACK_STATE_FILE)


def _unlink_fw_rollback_state_file():
    try:
        FW_ROLLBACK_STATE_FILE.unlink()
    except OSError:
        pass


def _stop_fw_rollback_unit():
    if not shutil.which("systemctl"):
        return
    for suffix in (".timer", ".service"):
        try:
            subprocess.run(
                ["systemctl", "stop", FW_ROLLBACK_UNIT + suffix],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10, check=False,
            )
        except (OSError, subprocess.SubprocessError):
            pass


def _arm_fw_systemd_rollback(rollback_sec) -> bool:
    if not shutil.which("systemd-run") or not os.path.isdir("/run/systemd/system"):
        return False
    try:
        r = subprocess.run(
            [
                "systemd-run", f"--unit={FW_ROLLBACK_UNIT}", f"--on-active={int(rollback_sec)}s",
                "--timer-property=AccuracySec=1s",
                "--description=Appliance firewall safe-mode rollback",
                SAFE_ROLLBACK_BIN, "fw",
            ],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15, check=False,
        )
        return r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def get_firewall_rollback_status() -> dict:
    with _FW_ROLLBACK_LOCK:
        if _FW_ROLLBACK_STATE["pending"]:
            if _FW_ROLLBACK_STATE.get("has_state_file") and not FW_ROLLBACK_STATE_FILE.is_file():
                _FW_ROLLBACK_STATE["pending"] = False
                _FW_ROLLBACK_STATE["deadline"] = 0.0
                _FW_ROLLBACK_STATE["timer"] = None
                _FW_ROLLBACK_STATE["prev_nft"] = None
                _FW_ROLLBACK_STATE["prev_json"] = None
                _FW_ROLLBACK_STATE["has_state_file"] = False
                return {"pending": False, "remaining_sec": 0}
            rem = max(0, int(_FW_ROLLBACK_STATE["deadline"] - time.monotonic()))
            return {"pending": rem > 0, "remaining_sec": rem}
    st = _read_fw_rollback_state_file()
    if st:
        rem = max(0, int(float(st.get("deadline_epoch", 0)) - time.time()))
        return {"pending": rem > 0, "remaining_sec": rem}
    return {"pending": False, "remaining_sec": 0}


def confirm_firewall_changes() -> dict:
    _stop_fw_rollback_unit()
    _unlink_fw_rollback_state_file()
    with _FW_ROLLBACK_LOCK:
        t = _FW_ROLLBACK_STATE.get("timer")
        if t:
            t.cancel()
        _FW_ROLLBACK_STATE["pending"] = False
        _FW_ROLLBACK_STATE["deadline"] = 0.0
        _FW_ROLLBACK_STATE["timer"] = None
        _FW_ROLLBACK_STATE["prev_nft"] = None
        _FW_ROLLBACK_STATE["prev_json"] = None
        _FW_ROLLBACK_STATE["has_state_file"] = False
    return {"ok": True, "message": "Firewall rules confirmed; 60s auto-rollback canceled."}


def _reapply_ebpf_fw_if_active():
    """Keep eBPF redundant-chain trim intact after reloading /etc/nftables.conf."""
    if not EBPF_FW_HELPER.is_file() or not Path("/run/systemd/system").is_dir():
        return
    if _run(["systemctl", "is-active", "--quiet", "mirage-rs.service"], timeout=5).returncode == 0:
        _run([str(EBPF_FW_HELPER), "apply", "--engine", "mirage-rs"], timeout=10)
    elif (
        _run(["systemctl", "is-active", "--quiet", "sing-box.service"], timeout=5).returncode == 0
        and SB_EBPF_PIN.exists()
    ):
        _run([str(EBPF_FW_HELPER), "apply", "--engine", "sing-box-ebpf"], timeout=10)


def run_persisted_fw_rollback():
    """Entry point for the external systemd timer (fresh process)."""
    st = _read_fw_rollback_state_file()
    if not st:
        return
    with _FW_ROLLBACK_LOCK:
        _FW_ROLLBACK_STATE["pending"] = True
        _FW_ROLLBACK_STATE["prev_nft"] = st.get("prev_nft")
        _FW_ROLLBACK_STATE["prev_json"] = st.get("prev_json")
    _perform_fw_rollback()


def _apply_ip_forward(enabled: bool):
    fwd_val = "1" if enabled else "0"
    SYSCTL_FWD.parent.mkdir(parents=True, exist_ok=True)
    SYSCTL_FWD.write_text(f"net.ipv4.ip_forward = {fwd_val}\n", encoding="utf-8")
    _run(["sysctl", "-w", f"net.ipv4.ip_forward={fwd_val}"])


def _perform_fw_rollback():
    with _FW_ROLLBACK_LOCK:
        if not _FW_ROLLBACK_STATE["pending"]:
            return
        prev_nft = _FW_ROLLBACK_STATE.get("prev_nft")
        prev_json = _FW_ROLLBACK_STATE.get("prev_json")
        _FW_ROLLBACK_STATE["pending"] = False
        _FW_ROLLBACK_STATE["deadline"] = 0.0
        _FW_ROLLBACK_STATE["timer"] = None
        _FW_ROLLBACK_STATE["prev_nft"] = None
        _FW_ROLLBACK_STATE["prev_json"] = None
        _FW_ROLLBACK_STATE["has_state_file"] = False

    _unlink_fw_rollback_state_file()

    with _config_lock():
        if prev_json is not None:
            FW_JSON.write_text(prev_json, encoding="utf-8")
        else:
            FW_JSON.unlink(missing_ok=True)
        restored_cfg = load_fw_config()
        _apply_ip_forward(bool(restored_cfg.get("ip_forward", True)))
        if prev_nft is not None:
            NFT_CONF.write_text(prev_nft, encoding="utf-8")
            os.chmod(NFT_CONF, 0o755)
            _run(["nft", "-f", str(NFT_CONF)])
            _reapply_ebpf_fw_if_active()
        else:
            NFT_CONF.unlink(missing_ok=True)
            _run(["nft", "delete", "table", "inet", "appliance_fw"])


def default_fw_config():
    return {
        "enabled": True,
        "ip_forward": True,
        "input_policy": "drop",
        "forward_policy": "accept",
        "wan_iface": "",
        "lan_iface": "br-lan",
        "transit_iface": "br-transit",
        "nat_lan_to_wan": False,
        "protect_wan_mgmt": True,
        "rfc1918_mgmt_only": True,
        "sets": [],
        "subchains": [],
        "vmaps": [],
        "flowtable": {"enabled": False, "name": "fastpath", "devices": []},
        "custom_tables": [],
        "custom_rules": [],
        "policy_routing": {"rules": [], "routes": []},
    }


def load_fw_config():
    if FW_JSON.exists():
        try:
            data = json.loads(FW_JSON.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                base = default_fw_config()
                base.update(data)
                base.setdefault("custom_rules", [])
                base.setdefault("sets", [])
                base.setdefault("subchains", [])
                base.setdefault("vmaps", [])
                base.setdefault("custom_tables", [])
                if not isinstance(base.get("flowtable"), dict):
                    base["flowtable"] = {"enabled": False, "name": "fastpath", "devices": []}
                return base
        except Exception:
            pass
    return default_fw_config()


def build_wg_linked_rules(fw_cfg: dict):
    wg_cfg = load_wg_config()
    linked = []
    wan_default = fw_cfg.get("wan_iface", "").strip()
    for iface in wg_cfg.get("interfaces", []):
        wname = iface["name"]
        port = iface.get("listen_port", 0)
        egress = iface.get("nat_egress_iface", "").strip() or wan_default
        if iface.get("auto_fw_port", False) and port:
            linked.append(
                {
                    "wg_iface": wname,
                    "kind": "input_port",
                    "chain": "input",
                    "nft": f'udp dport {port} accept comment "wg:{wname}:port"',
                    "desc": f"Allow WireGuard {wname} UDP/{port} inbound",
                }
            )
        if iface.get("auto_fw_forward", False):
            linked.append(
                {
                    "wg_iface": wname,
                    "kind": "forward",
                    "chain": "forward",
                    "nft": f'iifname "{wname}" accept comment "wg:{wname}:fwd-in"',
                    "desc": f"Allow forwarding from {wname}",
                }
            )
        if iface.get("auto_fw_nat", False) and egress:
            linked.append(
                {
                    "wg_iface": wname,
                    "kind": "nat",
                    "chain": "postrouting",
                    "nft": f'iifname "{wname}" oifname "{egress}" masquerade comment "wg:{wname}:nat"',
                    "desc": f"Masquerade {wname} via {egress}",
                }
            )
    return linked


def _safe_iface(val: str, allow_wildcard: bool = True) -> str:
    val = str(val or "").strip()
    if not val:
        return ""
    pattern = r"^[a-zA-Z0-9._*-]{1,15}$" if allow_wildcard else r"^[a-zA-Z0-9._-]{1,15}$"
    if not re.match(pattern, val):
        hint = " (wildcards '*' require iifname/oifname)" if (not allow_wildcard and "*" in val) else ""
        raise ValueError(f"Invalid interface name in firewall rule: {val}{hint}")
    return val


def _safe_ident(val: str, label: str = "identifier") -> str:
    val = str(val or "").strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9_]{0,31}$", val):
        raise ValueError(f"Invalid {label} '{val}' (letters, digits, '_' only, max 32 chars)")
    return val


def _safe_timeout(val: str) -> str:
    val = str(val or "").strip().lower()
    if not val:
        return ""
    if not re.match(r"^[0-9]+[smhd]$", val):
        raise ValueError(f"Invalid timeout '{val}' (expected e.g. 30s, 10m, 1h, 1d)")
    return val


def _safe_rate(val: str) -> str:
    val = str(val or "").strip().lower()
    if not val:
        return ""
    if not re.match(r"^[0-9]+/(second|minute|hour|day)$", val):
        raise ValueError(f"Invalid rate limit '{val}' (expected e.g. 5/minute or 100/second)")
    return val


def _safe_mark(val: str) -> str:
    val = str(val or "").strip().lower()
    if not val:
        return ""
    if not re.match(r"^(0x[0-9a-f]+|[0-9]+)$", val):
        raise ValueError(f"Invalid mark '{val}' (expected hex like 0xca6c or integer)")
    return val


def _validate_set_element(elem: str, set_type: str) -> str:
    elem = str(elem or "").strip()
    if not elem:
        raise ValueError("Empty set element")
    if set_type == "ipv4_addr":
        ipaddress.IPv4Network(elem, strict=False)
        return elem
    if set_type == "ipv6_addr":
        ipaddress.IPv6Network(elem, strict=False)
        return elem
    if set_type == "inet_service":
        if not re.match(r"^[0-9]+(-[0-9]+)?$", elem):
            raise ValueError(f"Invalid port/range '{elem}' for inet_service set")
        return elem
    if set_type == "ifname":
        return f'"{_safe_iface(elem.strip(chr(34)), allow_wildcard=True)}"'
    if set_type == "iface_index":
        return f'"{_safe_iface(elem.strip(chr(34)), allow_wildcard=False)}"'
    raise ValueError(f"Unsupported set type: {set_type}")


def _format_iface_match(val: str, field: str, neg: bool = False, allow_wildcard: bool = True) -> str:
    val = str(val or "").strip()
    if not val:
        return ""
    op = "!= " if neg else ""
    if val.startswith("@"):
        sname = _safe_ident(val[1:], "interface set reference")
        return f"{field} {op}@{sname}"
    if (val.startswith("{") and val.endswith("}")) or ("," in val):
        inner = val[1:-1] if (val.startswith("{") and val.endswith("}")) else val
        items = []
        for raw_item in inner.split(","):
            tok = raw_item.strip().strip('"')
            if tok:
                items.append(f'"{_safe_iface(tok, allow_wildcard=allow_wildcard)}"')
        if not items:
            raise ValueError(f"Empty interface list for {field}")
        joined = ", ".join(items)
        return f"{field} {op}{{ {joined} }}"
    single = _safe_iface(val.strip('"'), allow_wildcard=allow_wildcard)
    if not single:
        return ""
    return f'{field} {op}"{single}"'


def _format_l4proto_match(val: str, neg: bool = False) -> str:
    raw = str(val or "").strip().lower()
    if not raw:
        raise ValueError("meta l4proto requires a protocol name, number (0..255), set, or { tcp, udp }")
    neq = "!= " if neg else ""
    if raw.startswith("@"):
        return f"meta l4proto {neq}@{_safe_ident(raw[1:], 'l4proto set')}"
    if (raw.startswith("{") and raw.endswith("}")) or ("," in raw):
        inner = raw[1:-1] if (raw.startswith("{") and raw.endswith("}")) else raw
        items = []
        for tok in inner.split(","):
            t = tok.strip()
            if not t:
                continue
            if t.isdigit():
                if not (0 <= int(t) <= 255):
                    raise ValueError(f"l4proto number out of range (0..255): {t}")
            elif not re.match(r"^[a-z][a-z0-9_-]{0,15}$", t):
                raise ValueError(f"Invalid l4proto item: {t}")
            items.append(t)
        if not items:
            raise ValueError("Empty l4proto set")
        joined = ", ".join(items)
        return f"meta l4proto {neq}{{ {joined} }}"
    if raw.isdigit():
        if not (0 <= int(raw) <= 255):
            raise ValueError(f"l4proto number out of range (0..255): {raw}")
    elif not re.match(r"^[a-z][a-z0-9_-]{0,15}$", raw):
        raise ValueError(f"Invalid l4proto value: {raw}")
    return f"meta l4proto {neq}{raw}"


def _format_addr_match(val: str, field: str, neg: bool = False) -> str:
    val = str(val or "").strip()
    if not val:
        return ""
    op = "!= " if neg else ""
    if val.startswith("@"):
        sname = _safe_ident(val[1:], "set reference")
        return f"ip {field} {op}@{sname}"
    ipaddress.IPv4Network(val, strict=False)
    return f"ip {field} {op}{val}"


def _compile_statement_list(
    stmts: list,
    counter_name: str = "",
    valid_subchains=None,
    comment: str = "",
    use_anon_counter: bool = False,
    named_counters_out: list = None,
) -> str:
    """Compile an ordered list of Scratch statement blocks into a validated nftables rule expression."""
    valid_subs = set(valid_subchains or [])
    pre_parts = []
    cap_parts = []
    cap_ops = {"accept", "drop", "reject", "return", "jump", "goto", "dnat", "snat", "masquerade", "flow_offload", "vmap"}
    has_explicit_counter = False
    stmt_comment = ""

    for st in stmts or []:
        if not isinstance(st, dict):
            continue
        op = str(st.get("op", "")).strip().lower()
        neg = bool(st.get("neg", False))
        neq = "!= " if neg else ""

        if op == "iif":
            c = _format_iface_match(st.get("val", ""), "iif", neg=neg, allow_wildcard=False)
            if c:
                pre_parts.append(c)
        elif op == "oif":
            c = _format_iface_match(st.get("val", ""), "oif", neg=neg, allow_wildcard=False)
            if c:
                pre_parts.append(c)
        elif op == "iifname":
            c = _format_iface_match(st.get("val", ""), "iifname", neg=neg, allow_wildcard=True)
            if c:
                pre_parts.append(c)
        elif op == "oifname":
            c = _format_iface_match(st.get("val", ""), "oifname", neg=neg, allow_wildcard=True)
            if c:
                pre_parts.append(c)
        elif op == "src":
            c = _format_addr_match(st.get("val", ""), "saddr", neg=neg)
            if c:
                pre_parts.append(c)
        elif op == "dst":
            c = _format_addr_match(st.get("val", ""), "daddr", neg=neg)
            if c:
                pre_parts.append(c)
        elif op == "proto_port":
            proto = str(st.get("proto", "tcp")).strip().lower()
            dir_f = str(st.get("dir", "dport")).strip().lower()
            if dir_f not in ("dport", "sport"):
                dir_f = "dport"
            port = str(st.get("port", "")).strip()
            if proto in ("tcp", "udp"):
                if port:
                    if port.startswith("@"):
                        port_fmt = "@" + _safe_ident(port[1:], "port set")
                    elif re.match(r"^[0-9]+(-[0-9]+)?$", port):
                        port_fmt = port
                    elif re.match(r"^\{[\s0-9,-]+\}$", port):
                        port_fmt = port
                    else:
                        raise ValueError(f"Invalid port/set: {port}")
                    pre_parts.append(f"{proto} {dir_f} {neq}{port_fmt}")
                else:
                    pre_parts.append(f"meta l4proto {neq}{proto}")
            elif proto == "tcp_udp":
                pre_parts.append(f"meta l4proto {neq}{{ tcp, udp }}")
            elif proto == "icmp":
                pre_parts.append(f"ip protocol {neq}icmp")
            elif proto == "l4proto":
                l4v = str(st.get("port") if st.get("port") is not None else st.get("val", "")).strip()
                pre_parts.append(_format_l4proto_match(l4v, neg=neg))
        elif op == "meta_l4proto":
            l4v = str(st.get("val") if st.get("val") is not None else st.get("port", "")).strip()
            if l4v:
                pre_parts.append(_format_l4proto_match(l4v, neg=neg))
        elif op == "meta_nfproto":
            nfv = str(st.get("val", "ipv4")).strip().lower()
            if nfv not in ("ipv4", "ipv6"):
                raise ValueError(f"Invalid meta nfproto value: {nfv} (expected ipv4 or ipv6)")
            pre_parts.append(f"meta nfproto {neq}{nfv}")
        elif op == "meta_pkttype":
            ptv = str(st.get("val", "unicast")).strip().lower()
            if ptv not in ("unicast", "broadcast", "multicast", "host", "other"):
                raise ValueError(f"Invalid meta pkttype value: {ptv}")
            pre_parts.append(f"meta pkttype {neq}{ptv}")
        elif op == "tcp_flags":
            v = str(st.get("val", "syn / syn,rst")).strip().lower()
            if not re.match(r"^[a-z,\s/]+$", v):
                raise ValueError(f"Invalid tcp flags: {v}")
            pre_parts.append(f"tcp flags {v}")
        elif op == "ct_state":
            raw_s = str(st.get("val", "")).strip().lower()
            items = [x.strip() for x in raw_s.split(",") if x.strip()]
            if not items or any(x not in {"new", "established", "related", "invalid"} for x in items):
                raise ValueError(f"Invalid ct state: {raw_s}")
            pre_parts.append(f"ct state {neq}{','.join(items)}")
        elif op == "ct_status":
            v = str(st.get("val", "dnat")).strip().lower()
            if v not in ("dnat", "snat", "expected", "seen-reply", "assured"):
                raise ValueError(f"Invalid ct status: {v}")
            pre_parts.append(f"ct status {neq}{v}")
        elif op == "ct_mark":
            v = _safe_mark(st.get("val", ""))
            if v:
                pre_parts.append(f"ct mark {neq}{v}")
        elif op == "ct_count":
            n = int(st.get("val", 30))
            if n < 1 or n > 100000:
                raise ValueError("ct count must be between 1 and 100000")
            pre_parts.append(f"ct count over {n}")
        elif op == "meta_mark":
            v = _safe_mark(st.get("val", ""))
            if v:
                pre_parts.append(f"meta mark {neq}{v}")
        elif op == "fib_local":
            v = str(st.get("val", "local")).strip().lower()
            if v not in ("local", "unicast", "broadcast", "multicast"):
                raise ValueError(f"Invalid fib type: {v}")
            pre_parts.append(f"fib daddr type {neq}{v}")
        elif op == "skuid":
            u = re.sub(r'[^a-zA-Z0-9_.-]', "", str(st.get("val", "")).strip())
            if not u:
                raise ValueError("skuid requires a username or numeric UID")
            pre_parts.append(f'meta skuid {neq}"{u}"' if not u.isdigit() else f"meta skuid {neq}{u}")
        elif op == "socket_transparent":
            pre_parts.append("socket transparent 1")
        elif op == "raw":
            rx = str(st.get("val", "")).strip()
            if rx:
                if re.search(r"[;\n\r]", rx):
                    raise ValueError("Raw expression cannot contain ';' or newlines")
                pre_parts.append(rx)
        elif op == "limit":
            rt = _safe_rate(st.get("rate", ""))
            mode = str(st.get("mode", "under")).strip().lower()
            if rt:
                pre_parts.append(f"limit rate {'over ' if mode == 'over' else ''}{rt}")
        elif op == "meter_add":
            sname = _safe_ident(st.get("set", "ssh_meter"), "meter set")
            to = _safe_timeout(st.get("timeout", "1m"))
            rt = _safe_rate(st.get("rate", "5/minute"))
            burst = int(st.get("burst") or 0)
            mode = str(st.get("mode", "over")).strip().lower()
            if not rt:
                raise ValueError("Per-IP meter requires a valid rate (e.g. 5/minute)")
            burst_s = f" burst {burst} packets" if burst > 0 else ""
            to_s = f" timeout {to}" if to else ""
            pre_parts.append(f"add @{sname} {{ ip saddr{to_s} limit rate {'over ' if mode == 'over' else ''}{rt}{burst_s} }}")
        elif op == "set_add":
            sname = _safe_ident(st.get("set", "banned_ips"), "target set")
            key = str(st.get("key", "ip saddr")).strip().lower()
            if key not in ("ip saddr", "ip daddr", "ip6 saddr", "ip6 daddr"):
                raise ValueError(f"Invalid set_add key '{key}' (must be ip/ip6 saddr/daddr)")
            to = _safe_timeout(st.get("timeout", ""))
            to_s = f" timeout {to}" if to else ""
            pre_parts.append(f"add @{sname} {{ {key}{to_s} }}")
        elif op == "tproxy":
            port = int(st.get("port", 12345))
            if not (1 <= port <= 65535):
                raise ValueError("Invalid TPROXY port")
            fam = str(st.get("family", "")).strip().lower()
            if fam not in ("", "ip", "ip6"):
                raise ValueError(f"Invalid TPROXY family '{fam}'")
            addr = str(st.get("addr", "")).strip()
            if addr:
                try:
                    ipaddress.IPv4Address(addr)
                    if not fam:
                        fam = "ip"
                    target_s = f"{addr}:{port}"
                except ValueError:
                    try:
                        ipaddress.IPv6Address(addr.strip("[]"))
                        if not fam:
                            fam = "ip6"
                        target_s = f"[{addr.strip('[]')}]:{port}"
                    except ValueError:
                        raise ValueError(f"Invalid TPROXY bind address '{addr}'")
            else:
                target_s = f":{port}"
            fam_s = f" {fam}" if fam else ""
            pre_parts.append(f"tproxy{fam_s} to {target_s}")
            legacy_mark = _safe_mark(st.get("mark", ""))
            if legacy_mark:
                pre_parts.append(f"meta mark set {legacy_mark}")
        elif op == "meta_mark_set":
            raw_v = str(st.get("val", "")).strip().lower()
            if raw_v == "ct mark":
                pre_parts.append("meta mark set ct mark")
            else:
                v = _safe_mark(raw_v)
                if not v:
                    raise ValueError("meta mark set requires hex/int or 'ct mark'")
                pre_parts.append(f"meta mark set {v}")
        elif op == "ct_mark_set":
            raw_v = str(st.get("val", "")).strip().lower()
            if raw_v == "meta mark":
                pre_parts.append("ct mark set meta mark")
            else:
                v = _safe_mark(raw_v)
                if not v:
                    raise ValueError("ct mark set requires hex/int or 'meta mark'")
                pre_parts.append(f"ct mark set {v}")
        elif op == "mss_clamp":
            pre_parts.append("tcp option maxseg size set rt mtu")
        elif op == "dscp_set":
            v = str(st.get("val", "ef")).strip().lower()
            if not re.match(r"^(ef|cs[0-7]|af[1-4][1-3]|0x[0-9a-f]+|[0-9]+)$", v):
                raise ValueError(f"Invalid DSCP class: {v}")
            pre_parts.append(f"ip dscp set {v}")
        elif op == "log":
            lp = re.sub(r'["\\\n\r;]', "", str(st.get("prefix", "FW")).strip())[:32]
            if lp:
                pre_parts.append(f'limit rate 5/second log prefix "{lp} "')
        elif op == "counter":
            has_explicit_counter = True
            cname = str(st.get("val", "") or st.get("name", "")).strip()
            if cname:
                safe_cn = _safe_ident(cname, "counter name")
                pre_parts.append(f"counter name {safe_cn}")
                if named_counters_out is not None and safe_cn not in named_counters_out:
                    named_counters_out.append(safe_cn)
                counter_name = ""
            elif counter_name:
                pre_parts.append(f"counter name {counter_name}")
                if named_counters_out is not None and counter_name not in named_counters_out:
                    named_counters_out.append(counter_name)
                counter_name = ""
            else:
                pre_parts.append("counter")
        elif op == "comment":
            raw_cm = str(st.get("val", "")).strip()
            if raw_cm:
                stmt_comment = raw_cm
        elif op in cap_ops:
            if op in ("accept", "drop", "reject", "return", "masquerade"):
                cap_parts.append(op)
            elif op in ("jump", "goto"):
                tgt = _safe_ident(st.get("target", ""), f"{op} target chain")
                if valid_subs and tgt not in valid_subs:
                    raise ValueError(f"{op} target chain '{tgt}' does not exist in this table")
                cap_parts.append(f"{op} {tgt}")
            elif op == "dnat":
                tgt = str(st.get("target", "")).strip()
                if tgt.startswith("@"):
                    mname = _safe_ident(tgt[1:], "dnat map")
                    cap_parts.append(f"dnat ip addr . port to tcp dport map @{mname}")
                else:
                    if not re.match(r"^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(:[0-9]+)?$", tgt):
                        raise ValueError(f"Invalid DNAT target '{tgt}'")
                    cap_parts.append(f"dnat ip to {tgt}")
            elif op == "snat":
                tgt = str(st.get("target", "")).strip()
                ipaddress.IPv4Address(tgt)
                cap_parts.append(f"snat ip to {tgt}")
            elif op == "flow_offload":
                ftn = _safe_ident(st.get("target", "fastpath"), "flowtable")
                cap_parts.append(f"flow offload @{ftn}")
            elif op == "vmap":
                mname = _safe_ident(st.get("target", ""), "vmap")
                lhs = str(st.get("lhs", "iifname")).strip()
                if lhs not in ("iifname", "oifname", "ip saddr", "tcp dport"):
                    lhs = "iifname"
                cap_parts.append(f"{lhs} vmap @{mname}")

    parts = list(pre_parts)
    if counter_name:
        parts.append(f"counter name {counter_name}")
        if named_counters_out is not None and counter_name not in named_counters_out:
            named_counters_out.append(counter_name)
    elif use_anon_counter and not has_explicit_counter:
        parts.append("counter")
    parts.extend(cap_parts)
    effective_c = stmt_comment if stmt_comment else str(comment or "").strip()
    clean_c = re.sub(r'["\\\n\r]', "", effective_c)[:48]
    if clean_c:
        parts.append(f'comment "{clean_c}"')
    return " ".join(parts)


def _format_custom_rule(rule: dict, counter_name: str = "", valid_subchains=None, named_counters_out: list = None):
    if not rule.get("enabled", True):
        return None, None
    chain = str(rule.get("chain", "input")).strip()
    valid_subs = set(valid_subchains or [])
    if chain.startswith("sub:"):
        sub_name = _safe_ident(chain[4:], "sub-chain")
        if valid_subs and sub_name not in valid_subs:
            raise ValueError(f"Rule references unknown sub-chain '{sub_name}'")
    elif chain not in ("input", "forward", "output", "dnat", "prerouting", "postrouting"):
        raise ValueError(f"Invalid rule chain: {chain}")

    target_chain = "prerouting" if chain == "dnat" else chain

    # Expert Raw Single-Line mode
    if rule.get("raw_line"):
        rl = str(rule["raw_line"]).strip()
        if re.search(r"[;\n\r]", rl):
            raise ValueError("Raw nft rule cannot contain ';' or newlines")
        if counter_name and "counter" not in rl:
            rl = f"counter name {counter_name} {rl}"
            if named_counters_out is not None and counter_name not in named_counters_out:
                named_counters_out.append(counter_name)
        return target_chain, rl

    # v2 True Statement-Pipeline AST mode
    if isinstance(rule.get("statements"), list) and len(rule["statements"]) > 0:
        eff_counter = counter_name
        if bool(rule.get("explicit_counter", False)) and not any(
            isinstance(s, dict) and str(s.get("op", "")).strip().lower() == "counter"
            for s in rule["statements"]
        ):
            eff_counter = ""
        expr = _compile_statement_list(
            rule["statements"],
            counter_name=eff_counter,
            valid_subchains=valid_subs,
            comment=rule.get("comment", ""),
            named_counters_out=named_counters_out,
        )
        return target_chain, expr

    proto = str(rule.get("proto", "tcp")).strip().lower()
    if proto not in ("tcp", "udp", "icmp", "any"):
        raise ValueError(f"Invalid protocol: {proto}")

    in_if = _safe_iface(rule.get("in_iface", ""))
    out_if = _safe_iface(rule.get("out_iface", ""))
    src_clause = _format_addr_match(rule.get("src", ""), "saddr")
    dst_clause = _format_addr_match(rule.get("dst", ""), "daddr")
    dport = str(rule.get("dport", "")).strip()
    if dport:
        if dport.startswith("@"):
            dport = "@" + _safe_ident(dport[1:], "port set reference")
        elif not re.match(r"^[0-9]+(-[0-9]+)?$", dport):
            raise ValueError(f"Invalid port/range: {dport}")

    ct_state = str(rule.get("ct_state", "")).strip().lower()
    if ct_state:
        st_items = [x.strip() for x in ct_state.split(",") if x.strip()]
        allowed_ct = {"new", "established", "related", "invalid"}
        if not st_items or any(x not in allowed_ct for x in st_items):
            raise ValueError(f"Invalid ct state: {ct_state}")
        ct_state = ",".join(st_items)

    meta_mark = _safe_mark(rule.get("meta_mark", ""))
    rate_limit = _safe_rate(rule.get("rate_limit", ""))
    rate_mode = str(rule.get("rate_mode", "under")).strip().lower()
    if rate_mode not in ("under", "over"):
        rate_mode = "under"
    log_prefix = re.sub(r'["\\\n\r;]', "", str(rule.get("log_prefix", "")).strip())[:32]
    raw_expr = str(rule.get("raw_expr", "")).strip()
    if raw_expr and re.search(r"[;\n\r]", raw_expr):
        raise ValueError("Raw match expression cannot contain ';' or newlines")

    comment = re.sub(r'["\\\n\r]', "", str(rule.get("comment", "")).strip())[:48]
    cnt_clause = f"counter name {counter_name}" if counter_name else ""
    if counter_name and named_counters_out is not None and counter_name not in named_counters_out:
        named_counters_out.append(counter_name)

    parts = []
    if in_if and chain != "output":
        parts.append(f'iifname "{in_if}"')
    if out_if and chain not in ("input", "dnat"):
        parts.append(f'oifname "{out_if}"')
    if ct_state:
        parts.append(f"ct state {ct_state}")
    if meta_mark:
        parts.append(f"meta mark {meta_mark}")
    if src_clause:
        parts.append(src_clause)
    if dst_clause:
        parts.append(dst_clause)
    if raw_expr:
        parts.append(raw_expr)

    if chain == "dnat":
        if proto not in ("tcp", "udp") or not dport:
            raise ValueError("DNAT rule requires tcp/udp and destination port")
        target = str(rule.get("dnat_target", "")).strip()
        if not re.match(r"^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(:[0-9]+)?$", target):
            raise ValueError(f"Invalid DNAT target '{target}'")
        parts.append(f"{proto} dport {dport}")
        if cnt_clause:
            parts.append(cnt_clause)
        if log_prefix:
            parts.append(f'limit rate 5/second log prefix "{log_prefix} "')
        parts.append(f"dnat ip to {target}")
        if comment:
            parts.append(f'comment "{comment}"')
        return "prerouting", " ".join(parts)

    if proto in ("tcp", "udp"):
        parts.append(f"{proto} dport {dport}" if dport else f"meta l4proto {proto}")
    elif proto == "icmp":
        parts.append("ip protocol icmp")

    if rate_limit:
        parts.append(f"limit rate {'over ' if rate_mode == 'over' else ''}{rate_limit}")

    action = str(rule.get("action", "accept")).strip().lower()
    if action not in ("accept", "drop", "reject", "return", "jump", "mark", "add_to_set"):
        raise ValueError(f"Invalid action: {action}")

    if cnt_clause:
        parts.append(cnt_clause)
    if log_prefix:
        parts.append(f'limit rate 5/second log prefix "{log_prefix} "')
    set_mark_opt = _safe_mark(rule.get("set_mark", ""))
    if set_mark_opt and action != "mark":
        parts.append(f"meta mark set {set_mark_opt}")

    if action == "jump":
        jt = _safe_ident(rule.get("jump_target", ""), "jump target sub-chain")
        if valid_subs and jt not in valid_subs:
            raise ValueError(f"Jump target sub-chain '{jt}' does not exist")
        parts.append(f"jump {jt}")
    elif action == "mark":
        if not set_mark_opt:
            raise ValueError("Action 'mark' requires a valid mark value (e.g. 0x10)")
        parts.append(f"meta mark set {set_mark_opt}")
    elif action == "add_to_set":
        tset = _safe_ident(rule.get("target_set", ""), "target dynamic set")
        to = _safe_timeout(rule.get("set_timeout", "10m"))
        post_v = str(rule.get("post_verdict", "drop")).strip().lower()
        if post_v not in ("drop", "reject", "accept", "continue"):
            post_v = "drop"
        elem_expr = f"ip saddr timeout {to}" if to else "ip saddr"
        parts.append(f"add @{tset} {{ {elem_expr} }}")
        if post_v != "continue":
            parts.append(post_v)
    else:
        parts.append(action)

    if comment:
        parts.append(f'comment "{comment}"')
    return chain, " ".join(parts)


def build_ss_share_linked_rules() -> list:
    """Return auto-linked input allow rules for cross-engine Shadowsocks Shared Access when enabled."""
    if not SS_SHARE_CONF.is_file():
        return []
    try:
        cfg = json.loads(SS_SHARE_CONF.read_text(encoding="utf-8"))
    except Exception:
        return []
    if not isinstance(cfg, dict) or not cfg.get("enabled"):
        return []
    try:
        port = int(cfg.get("port") or 0)
    except (TypeError, ValueError):
        return []
    if not (1 <= port <= 65535):
        return []

    listen = str(cfg.get("listen") or "0.0.0.0").strip()
    daddr_prefix = ""
    if listen and listen not in ("0.0.0.0", "::"):
        try:
            addr = ipaddress.ip_address(listen)
            daddr_prefix = f"ip daddr {addr} " if addr.version == 4 else f"ip6 daddr {addr} "
        except ValueError:
            pass

    udp_on = bool(cfg.get("udp", True))
    rows = [
        {
            "chain": "input",
            "proto": "tcp",
            "port": port,
            "listen": listen or "0.0.0.0",
            "nft": f'{daddr_prefix}tcp dport {port} counter name ss_share_in accept comment "ss-share-tcp"',
        }
    ]
    if udp_on:
        rows.append(
            {
                "chain": "input",
                "proto": "udp",
                "port": port,
                "listen": listen or "0.0.0.0",
                "nft": f'{daddr_prefix}udp dport {port} counter name ss_share_in accept comment "ss-share-udp"',
            }
        )
    return rows


def sync_ss_share_firewall() -> dict:
    """Re-render and apply table inet appliance_fw so Shadowsocks shared port rules stay in sync."""
    cfg = load_fw_config()
    if not cfg.get("enabled", True):
        return {"ok": True, "applied": False}
    res = apply_firewall_config(cfg, safe_mode=False, preserve_rollback=True)
    return {"ok": bool(res.get("ok")), "applied": True}


def get_system_builtin_rules(fw_cfg: dict) -> list:
    """Return read-only summary of built-in anti-lockout & appliance protection rules for UI display."""
    wan_if = str(fw_cfg.get("wan_iface", "")).strip()
    lan_if = str(fw_cfg.get("lan_iface", "")).strip()
    transit_if = str(fw_cfg.get("transit_iface", "br-transit")).strip()
    rfc1918_only = bool(fw_cfg.get("rfc1918_mgmt_only", True))
    protect_wan = bool(fw_cfg.get("protect_wan_mgmt", True))
    input_pol = fw_cfg.get("input_policy", "drop")

    rows = [
        {"chain": "input", "in_iface": "lo", "src": "any", "proto": "any", "dport": "-", "action": "accept", "counter": "", "desc": "Loopback traffic"},
        {"chain": "input", "in_iface": "any", "src": "any", "proto": "conntrack", "dport": "-", "action": "accept", "counter": "", "desc": "Established & Related connections"},
        {"chain": "input", "in_iface": "any", "src": "any", "proto": "icmp", "dport": "-", "action": "accept", "counter": "", "desc": "ICMP ping / diagnostics"},
        {"chain": "input", "in_iface": "any", "src": "any", "proto": "udp", "dport": "68", "action": "accept", "counter": "", "desc": "DHCP client lease replies"},
    ]
    if transit_if:
        rows.append({"chain": "input", "in_iface": transit_if, "src": "any", "proto": "tcp", "dport": "179", "action": "accept", "counter": "bgp_in", "desc": "BIRD 2 eBGP peer (RouterOS CHR)"})
    if rfc1918_only:
        rows.append({"chain": "input", "in_iface": "any", "src": "RFC1918", "proto": "tcp", "dport": "22, 8080, 8443", "action": "accept", "counter": "mgmt_in", "desc": "SSH & Web UI (private LAN/VPN only)"})
        rows.append({"chain": "input", "in_iface": "any", "src": "RFC1918 / Link-Local", "proto": "udp", "dport": "5353, 5355, 18899", "action": "accept", "counter": "", "desc": "mDNS, LLMNR & LAN Discovery (private LAN only)"})
        rows.append({"chain": "input", "in_iface": "any", "src": "!RFC1918", "proto": "tcp", "dport": "22, 8080, 8443", "action": "drop", "counter": "", "desc": "Block public WAN access to SSH/Web"})
    elif input_pol == "drop":
        if lan_if:
            rows.append({"chain": "input", "in_iface": lan_if, "src": "any", "proto": "tcp", "dport": "22, 8080, 8443", "action": "accept", "counter": "mgmt_in", "desc": "Anti-lockout LAN management"})
            rows.append({"chain": "input", "in_iface": lan_if, "src": "any", "proto": "udp", "dport": "5353, 5355, 18899", "action": "accept", "counter": "", "desc": "LAN mDNS, LLMNR & Discovery"})
        rows.append({"chain": "input", "in_iface": "wg*", "src": "any", "proto": "tcp", "dport": "22, 8080, 8443", "action": "accept", "counter": "mgmt_in", "desc": "Anti-lockout WireGuard management"})
    if protect_wan and wan_if:
        rows.append({"chain": "input", "in_iface": wan_if, "src": "any", "proto": "tcp", "dport": "22, 8080, 8443", "action": "drop", "counter": "", "desc": "Drop WAN management ports"})

    ss_linked = build_ss_share_linked_rules()
    if ss_linked:
        protos = "+".join(r["proto"] for r in ss_linked)
        listen = ss_linked[0].get("listen") or "0.0.0.0"
        rows.append({
            "chain": "input",
            "in_iface": "any",
            "src": "any",
            "proto": protos,
            "dport": str(ss_linked[0]["port"]),
            "action": "accept",
            "counter": "ss_share_in",
            "desc": f"Shadowsocks Shared Access ({listen})",
        })

    rows.append({"chain": "forward", "in_iface": "any", "src": "any", "proto": "conntrack", "dport": "-", "action": "accept", "counter": "", "desc": "Established & Related forwarded flows"})
    if lan_if and wan_if:
        rows.append({"chain": "forward", "in_iface": lan_if, "src": "any", "proto": "any", "dport": f"-> {wan_if}", "action": "accept", "counter": "", "desc": "Allow LAN to WAN forwarding"})
    return rows


def render_nftables_conf(fw_cfg: dict) -> str:
    input_pol = fw_cfg.get("input_policy", "drop")
    fwd_pol = fw_cfg.get("forward_policy", "accept")
    if input_pol not in ("accept", "drop") or fwd_pol not in ("accept", "drop"):
        raise ValueError("input_policy and forward_policy must be accept or drop")

    wan_if = _safe_iface(fw_cfg.get("wan_iface", ""))
    lan_if = _safe_iface(fw_cfg.get("lan_iface", ""))
    transit_if = _safe_iface(fw_cfg.get("transit_iface", "br-transit"))
    nat_lan_to_wan = bool(fw_cfg.get("nat_lan_to_wan", False))
    protect_wan_mgmt = bool(fw_cfg.get("protect_wan_mgmt", True))
    rfc1918_only = bool(fw_cfg.get("rfc1918_mgmt_only", True))

    wg_linked = build_wg_linked_rules(fw_cfg)
    ss_linked = build_ss_share_linked_rules()

    # 1. Named Sets
    set_blocks = []
    seen_sets = set()
    for s in fw_cfg.get("sets") or []:
        sname = _safe_ident(s.get("name", ""), "set name")
        if sname in seen_sets:
            raise ValueError(f"Duplicate set name: {sname}")
        seen_sets.add(sname)
        stype = str(s.get("type", "ipv4_addr")).strip()
        if stype not in ("ipv4_addr", "ipv6_addr", "inet_service", "ifname", "iface_index"):
            raise ValueError(f"Set '{sname}': unsupported type '{stype}'")
        flags = [f.strip() for f in (s.get("flags") or []) if f.strip() in ("interval", "dynamic", "timeout")]
        timeout = _safe_timeout(s.get("timeout", ""))
        if timeout and "timeout" not in flags:
            flags.append("timeout")
        elems = []
        for raw_el in s.get("elements") or []:
            e_str = str(raw_el).strip()
            if e_str:
                elems.append(_validate_set_element(e_str, stype))
        s_lines = [f"    set {sname} {{", f"        type {stype}"]
        if flags:
            s_lines.append(f"        flags {', '.join(flags)}")
        if timeout:
            s_lines.append(f"        timeout {timeout}")
        if elems:
            s_lines.append(f"        elements = {{ {', '.join(elems)} }}")
        s_lines.append("    }")
        set_blocks.append("\n".join(s_lines))

    # 2. Custom Sub-Chains (regular chains referenced by jump / vmap)
    subchain_rules = {}
    subchain_order = []
    for sc in fw_cfg.get("subchains") or []:
        sc_name = _safe_ident(sc.get("name", ""), "sub-chain name")
        if sc_name in ("input", "forward", "output", "prerouting", "postrouting"):
            raise ValueError(f"Sub-chain name '{sc_name}' conflicts with a base chain")
        if sc_name not in subchain_rules:
            subchain_rules[sc_name] = []
            subchain_order.append(sc_name)

    # 3. Verdict Maps (vmaps)
    vmap_blocks = []
    vmap_hooks = {"input": [], "forward": []}
    for vm in fw_cfg.get("vmaps") or []:
        vname = _safe_ident(vm.get("name", ""), "vmap name")
        ktype = str(vm.get("key_type", "ifname")).strip()
        if ktype not in ("ifname", "ipv4_addr", "inet_service"):
            raise ValueError(f"vmap '{vname}': unsupported key_type '{ktype}'")
        attach = str(vm.get("attach_chain", "input")).strip()
        if attach not in ("input", "forward", "none"):
            attach = "input"
        m_elems = []
        for ent in vm.get("entries") or []:
            raw_k = str(ent.get("key", "")).strip()
            raw_v = str(ent.get("verdict", "")).strip()
            if not raw_k or not raw_v:
                continue
            k_fmt = _validate_set_element(raw_k, ktype)
            if raw_v in ("accept", "drop", "return", "continue"):
                v_fmt = raw_v
            elif raw_v.startswith(("jump ", "goto ")):
                op, tgt = raw_v.split(" ", 1)
                tgt_id = _safe_ident(tgt.strip(), "vmap target chain")
                if tgt_id not in subchain_rules:
                    raise ValueError(f"vmap '{vname}': target sub-chain '{tgt_id}' does not exist")
                v_fmt = f"{op} {tgt_id}"
            else:
                raise ValueError(f"vmap '{vname}': invalid verdict '{raw_v}'")
            m_elems.append(f"{k_fmt} : {v_fmt}")
        m_lines = [f"    map {vname} {{", f"        type {ktype} : verdict"]
        if ktype in ("ipv4_addr", "inet_service"):
            m_lines.append("        flags interval")
        if m_elems:
            m_lines.append(f"        elements = {{ {', '.join(m_elems)} }}")
        m_lines.append("    }")
        vmap_blocks.append("\n".join(m_lines))
        if attach in vmap_hooks and m_elems:
            lhs = "iifname" if ktype == "ifname" else ("ip saddr" if ktype == "ipv4_addr" else "tcp dport")
            vmap_hooks[attach].append(f'{lhs} vmap @{vname} comment "vmap:{vname}"')

    # 4. Flowtable (Fastpath Offload)
    ft_cfg = fw_cfg.get("flowtable") or {}
    ft_block = ""
    ft_forward_rule = ""
    counter_decls = ["counter mgmt_in {}", "counter bgp_in {}"]
    if ss_linked:
        counter_decls.append("counter ss_share_in {}")
    if ft_cfg.get("enabled"):
        ft_name = _safe_ident(ft_cfg.get("name", "fastpath") or "fastpath", "flowtable name")
        ft_devs = [_safe_iface(d) for d in (ft_cfg.get("devices") or []) if str(d).strip()]
        if not ft_devs:
            raise ValueError("Flowtable enabled, but no interfaces selected.")
        devs_str = ", ".join(f'"{d}"' for d in ft_devs)
        ft_block = (
            f"    flowtable {ft_name} {{\n"
            f"        hook ingress priority 0\n"
            f"        devices = {{ {devs_str} }}\n"
            f"    }}"
        )
        counter_decls.append("counter flow_offload {}")
        ft_forward_rule = f'ip protocol {{ tcp, udp }} ct state established flow offload @{ft_name} counter name flow_offload comment "fastpath-offload"'

    input_rules = [
        'iifname "lo" accept',
        "ct state established,related accept",
        "ct state invalid drop",
        "ip protocol icmp accept",
        "ip6 nexthdr ipv6-icmp accept",
        'udp sport 67 udp dport 68 accept comment "dhcp-client"',
    ]
    if transit_if:
        input_rules.append(f'iifname "{transit_if}" tcp dport 179 counter name bgp_in accept comment "bird-ebgp"')

    # Always restrict management ports (22/8080/8443) & LAN discovery (18899/5353/5355) to RFC1918 / link-local sources
    if rfc1918_only:
        input_rules.append('ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } tcp dport { 22, 8080, 8443 } counter name mgmt_in accept comment "rfc1918-mgmt"')
        input_rules.append('ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } udp dport { 5353, 5355, 18899 } accept comment "rfc1918-discovery"')
        input_rules.append('ip6 saddr fe80::/10 udp dport { 5353, 5355 } accept comment "linklocal-mdns"')
        input_rules.append('ip6 saddr fe80::/10 tcp dport { 22, 8080, 8443 } counter name mgmt_in accept comment "linklocal-mgmt"')
        input_rules.append('tcp dport { 22, 8080, 8443 } drop comment "drop-non-rfc1918-mgmt"')
        input_rules.append('udp dport 18899 drop comment "drop-non-rfc1918-discovery"')
    elif input_pol == "drop":
        if lan_if:
            input_rules.append(f'iifname "{lan_if}" tcp dport {{ 22, 8080, 8443 }} counter name mgmt_in accept comment "anti-lockout-lan"')
            input_rules.append(f'iifname "{lan_if}" udp dport {{ 5353, 5355, 18899 }} accept comment "lan-discovery"')
        input_rules.append('iifname "wg*" tcp dport { 22, 8080, 8443 } counter name mgmt_in accept comment "anti-lockout-wg"')

    if protect_wan_mgmt and wan_if:
        input_rules.append(f'iifname "{wan_if}" tcp dport {{ 22, 8080, 8443 }} drop comment "protect-wan-mgmt"')
        input_rules.append(f'iifname "{wan_if}" udp dport 18899 drop comment "protect-wan-discovery"')

    for r in wg_linked:
        if r["chain"] == "input":
            input_rules.append(r["nft"])
    for r in ss_linked:
        if r["chain"] == "input":
            input_rules.append(r["nft"])
    input_rules.extend(vmap_hooks["input"])

    forward_rules = []
    if ft_forward_rule:
        forward_rules.append(ft_forward_rule)
    forward_rules.append("ct state established,related accept")
    if lan_if and wan_if:
        forward_rules.append(f'iifname "{lan_if}" oifname "{wan_if}" accept comment "lan-to-wan"')
    for r in wg_linked:
        if r["chain"] == "forward":
            forward_rules.append(r["nft"])
    forward_rules.extend(vmap_hooks["forward"])

    output_rules = []
    prerouting_rules = []
    postrouting_rules = []
    if nat_lan_to_wan and wan_if:
        postrouting_rules.append(
            f'iifname "{lan_if}" oifname "{wan_if}" masquerade comment "lan-to-wan-nat"'
            if lan_if else f'oifname "{wan_if}" masquerade comment "wan-nat"'
        )
    for r in wg_linked:
        if r["chain"] == "postrouting":
            postrouting_rules.append(r["nft"])

    declared_core_counters = {"mgmt_in", "bgp_in"}
    if ss_linked:
        declared_core_counters.add("ss_share_in")
    if ft_cfg.get("enabled"):
        declared_core_counters.add("flow_offload")
    for idx, raw_rule in enumerate(fw_cfg.get("custom_rules") or []):
        cname = f"rule_{idx}"
        used_cnames = []
        c, expr = _format_custom_rule(raw_rule, counter_name=cname, valid_subchains=subchain_order, named_counters_out=used_cnames)
        if not expr:
            continue
        for ucn in used_cnames:
            if ucn not in declared_core_counters:
                declared_core_counters.add(ucn)
                counter_decls.append(f"counter {ucn} {{}}")
        if c == "input":
            input_rules.append(expr)
        elif c == "forward":
            forward_rules.append(expr)
        elif c == "output":
            output_rules.append(expr)
        elif c == "prerouting":
            prerouting_rules.append(expr)
        elif c == "postrouting":
            postrouting_rules.append(expr)
        elif c and c.startswith("sub:"):
            subchain_rules[c[4:]].append(expr)

    def _indent(items, spaces=8):
        pad = " " * spaces
        return "\n".join(f"{pad}{x}" for x in items) if items else f"{pad}# (none)"

    sections = [_indent(counter_decls, 4)]
    sections.extend(set_blocks)
    sections.extend(vmap_blocks)
    if ft_block:
        sections.append(ft_block)

    for sc_name in subchain_order:
        sections.append(
            f"    chain {sc_name} {{\n"
            f"{_indent(subchain_rules[sc_name])}\n"
            f"    }}"
        )

    sections.append(
        "    chain input {\n"
        f"        type filter hook input priority 0; policy {input_pol};\n"
        f"{_indent(input_rules)}\n"
        "    }"
    )
    sections.append(
        "    chain forward {\n"
        f"        type filter hook forward priority 0; policy {fwd_pol};\n"
        f"{_indent(forward_rules)}\n"
        "    }"
    )
    if output_rules:
        sections.append(
            "    chain output {\n"
            "        type filter hook output priority 0; policy accept;\n"
            f"{_indent(output_rules)}\n"
            "    }"
        )
    sections.append(
        "    chain prerouting {\n"
        "        type nat hook prerouting priority dstnat; policy accept;\n"
        f"{_indent(prerouting_rules)}\n"
        "    }"
    )
    sections.append(
        "    chain postrouting {\n"
        "        type nat hook postrouting priority srcnat; policy accept;\n"
        f"{_indent(postrouting_rules)}\n"
        "    }"
    )

    body = "\n\n".join(sections)
    if fw_cfg.get("enabled", True):
        out_blocks = [
            "#!/usr/sbin/nft -f\n"
            "# Managed by appliance-web (table inet appliance_fw + user custom_tables; table inet appliance_proxy is isolated)\n"
            "table inet appliance_fw\n"
            "delete table inet appliance_fw\n\n"
            "table inet appliance_fw {\n"
            f"{body}\n"
            "}"
        ]
    else:
        out_blocks = [
            "#!/usr/sbin/nft -f\n"
            "# Managed by appliance-web (built-in table inet appliance_fw removed by user; custom_tables remain active)\n"
            "table inet appliance_fw\n"
            "delete table inet appliance_fw"
        ]

    # 5. User-Defined Custom Tables (inet / ip / ip6 / bridge / netdev)
    reserved_tables = {("inet", "appliance_fw"), ("inet", "appliance_proxy"), ("inet", "appliance_ss_guard"), ("inet", "appliance_trace_tmp")}
    seen_custom_tables = set()
    valid_families = ("inet", "ip", "ip6", "bridge", "netdev")
    for tbl in fw_cfg.get("custom_tables") or []:
        fam = str(tbl.get("family", "inet")).strip().lower()
        if fam not in valid_families:
            raise ValueError(f"Unsupported table family '{fam}'")
        tname = _safe_ident(tbl.get("name", ""), "table name")
        tkey = (fam, tname)
        if tkey in reserved_tables:
            raise ValueError(f"Table '{fam} {tname}' is reserved by the appliance")
        if tkey in seen_custom_tables:
            raise ValueError(f"Duplicate custom table '{fam} {tname}'")
        seen_custom_tables.add(tkey)

        tbl_chains = tbl.get("chains") or []
        sub_names_in_tbl = {
            _safe_ident(c.get("name", ""), "chain name")
            for c in tbl_chains
            if not c.get("is_base", True)
        }
        tbl_blocks = []

        # Per-table Sets (full parity with appliance_fw!)
        seen_tsets = set()
        for s in tbl.get("sets") or []:
            sname = _safe_ident(s.get("name", ""), "set name")
            if sname in seen_tsets:
                raise ValueError(f"Duplicate set '{sname}' in {fam} {tname}")
            seen_tsets.add(sname)
            stype = str(s.get("type", "ipv4_addr")).strip()
            if stype not in ("ipv4_addr", "ipv6_addr", "inet_service", "ifname", "iface_index"):
                raise ValueError(f"Set '{sname}': unsupported type '{stype}'")
            flags = [f.strip() for f in (s.get("flags") or []) if f.strip() in ("interval", "dynamic", "timeout")]
            timeout = _safe_timeout(s.get("timeout", ""))
            if timeout and "timeout" not in flags:
                flags.append("timeout")
            elems = [_validate_set_element(str(e).strip(), stype) for e in (s.get("elements") or []) if str(e).strip()]
            s_lines = [f"    set {sname} {{", f"        type {stype}"]
            if flags:
                s_lines.append(f"        flags {', '.join(flags)}")
            if timeout:
                s_lines.append(f"        timeout {timeout}")
            if elems:
                s_lines.append(f"        elements = {{ {', '.join(elems)} }}")
            s_lines.append("    }")
            tbl_blocks.append("\n".join(s_lines))

        # Per-table Maps / vmaps
        for vm in tbl.get("vmaps") or []:
            vname = _safe_ident(vm.get("name", ""), "map name")
            ktype = str(vm.get("key_type", "ifname")).strip()
            if ktype not in ("ifname", "ipv4_addr", "inet_service"):
                raise ValueError(f"map '{vname}': unsupported key_type '{ktype}'")
            m_elems = []
            for ent in vm.get("entries") or []:
                raw_k = str(ent.get("key", "")).strip()
                raw_v = str(ent.get("verdict", "")).strip()
                if not raw_k or not raw_v:
                    continue
                k_fmt = _validate_set_element(raw_k, ktype)
                if raw_v in ("accept", "drop", "return", "continue"):
                    v_fmt = raw_v
                elif raw_v.startswith(("jump ", "goto ")):
                    op_j, tgt_j = raw_v.split(" ", 1)
                    tgt_id = _safe_ident(tgt_j.strip(), "map target chain")
                    if tgt_id not in sub_names_in_tbl:
                        raise ValueError(f"map '{vname}': target sub-chain '{tgt_id}' does not exist in {fam} {tname}")
                    v_fmt = f"{op_j} {tgt_id}"
                else:
                    raise ValueError(f"map '{vname}': invalid verdict '{raw_v}'")
                m_elems.append(f"{k_fmt} : {v_fmt}")
            m_lines = [f"    map {vname} {{", f"        type {ktype} : verdict"]
            if ktype in ("ipv4_addr", "inet_service"):
                m_lines.append("        flags interval")
            if m_elems:
                m_lines.append(f"        elements = {{ {', '.join(m_elems)} }}")
            m_lines.append("    }")
            tbl_blocks.append("\n".join(m_lines))

        # Per-table Flowtables
        for ft in tbl.get("flowtables") or []:
            if not ft.get("enabled", True):
                continue
            ftn = _safe_ident(ft.get("name", "fastpath"), "flowtable name")
            fdevs = [_safe_iface(d) for d in (ft.get("devices") or []) if str(d).strip()]
            if fdevs:
                devs_s = ", ".join(f'"{d}"' for d in fdevs)
                tbl_blocks.append(
                    f"    flowtable {ftn} {{\n"
                    f"        hook ingress priority 0\n"
                    f"        devices = {{ {devs_s} }}\n"
                    f"    }}"
                )

        seen_cnames = set()
        tbl_named_counters = []
        # Emit regular sub-chains first, then base chains
        ordered_chains = [c for c in tbl_chains if not c.get("is_base", True)] + [c for c in tbl_chains if c.get("is_base", True)]
        for ch in ordered_chains:
            cname = _safe_ident(ch.get("name", ""), "chain name")
            if cname in seen_cnames:
                raise ValueError(f"Duplicate chain '{cname}' in table '{fam} {tname}'")
            seen_cnames.add(cname)
            c_lines = [f"    chain {cname} {{"]
            if ch.get("is_base", True):
                ctype = str(ch.get("type", "filter")).strip().lower()
                if ctype not in ("filter", "nat", "route"):
                    raise ValueError(f"Invalid chain type '{ctype}' in {fam} {tname}::{cname}")
                chook = str(ch.get("hook", "input")).strip().lower()
                allowed_hooks = ("ingress", "egress") if fam == "netdev" else ("prerouting", "input", "forward", "output", "postrouting")
                if chook not in allowed_hooks:
                    raise ValueError(f"Hook '{chook}' is not valid for family '{fam}'")
                prio = int(ch.get("prio", 0))
                if prio < -400 or prio > 400:
                    raise ValueError(f"Priority {prio} out of range (-400..400)")
                cpol = str(ch.get("policy", "accept")).strip().lower()
                if cpol not in ("accept", "drop"):
                    raise ValueError(f"Policy must be accept or drop in {fam} {tname}::{cname}")
                dev_clause = ""
                if fam == "netdev":
                    dev = _safe_iface(ch.get("device", ""))
                    if not dev:
                        raise ValueError(f"netdev base chain '{cname}' requires a network device (e.g. enp1s0)")
                    dev_clause = f' device "{dev}"'
                c_lines.append(f"        type {ctype} hook {chook}{dev_clause} priority {prio}; policy {cpol};")

            rule_lines = []
            for r in ch.get("rules") or []:
                if not r.get("enabled", True):
                    continue
                if r.get("raw_line"):
                    rl = str(r["raw_line"]).strip()
                    if re.search(r"[;\n\r]", rl):
                        raise ValueError("Custom rule cannot contain ';' or newlines")
                    rule_lines.append(rl)
                elif isinstance(r.get("statements"), list) and len(r["statements"]) > 0:
                    expr = _compile_statement_list(
                        r["statements"],
                        counter_name="",
                        valid_subchains=sub_names_in_tbl,
                        comment=r.get("comment", ""),
                        use_anon_counter=not bool(r.get("explicit_counter", False)),
                        named_counters_out=tbl_named_counters,
                    )
                    if expr:
                        rule_lines.append(expr)
                else:
                    r_copy = dict(r)
                    r_copy["chain"] = "dnat" if (ch.get("is_base") and ch.get("type") == "nat" and ch.get("hook") == "prerouting") else "input"
                    _, expr = _format_custom_rule(r_copy, counter_name="", valid_subchains=sub_names_in_tbl)
                    if expr:
                        rule_lines.append(f"counter {expr}" if "counter" not in expr else expr)
            if rule_lines:
                c_lines.extend(f"        {x}" for x in rule_lines)
            else:
                c_lines.append("        # (none)")
            c_lines.append("    }")
            tbl_blocks.append("\n".join(c_lines))

        if tbl_named_counters:
            tbl_blocks.insert(0, "\n".join(f"    counter {cn} {{}}" for cn in tbl_named_counters))

        t_body = "\n\n".join(tbl_blocks) if tbl_blocks else "    # (empty table)"
        out_blocks.append(
            f"table {fam} {tname}\n"
            f"delete table {fam} {tname}\n\n"
            f"table {fam} {tname} {{\n"
            f"{t_body}\n"
            "}"
        )

    return "\n\n".join(out_blocks) + "\n"


def _read_table_counters(table_name: str) -> dict:
    r = _run(["nft", "-j", "list", "table", "inet", table_name], timeout=8)
    out = {}
    if r.returncode == 0 and r.stdout.strip():
        try:
            data = json.loads(r.stdout)
            for item in data.get("nftables", []):
                c = item.get("counter")
                if isinstance(c, dict) and c.get("name"):
                    out[c["name"]] = {"packets": int(c.get("packets", 0)), "bytes": int(c.get("bytes", 0))}
        except Exception:
            pass
    return out


def apply_firewall_config(fw_cfg: dict, safe_mode: bool = True, rollback_sec: int = 60, preserve_rollback: bool = False):
    with _config_lock():
        existing = load_fw_config()
        cfg = default_fw_config()
        if isinstance(existing.get("policy_routing"), dict):
            cfg["policy_routing"] = existing["policy_routing"]
        clean_in = dict(fw_cfg or {})
        clean_in.pop("safe_mode", None)
        cfg.update(clean_in)

        rendered = render_nftables_conf(cfg)
        tmp_dir = "/run" if os.access("/run", os.W_OK) else None
        fd, tmp_nft = tempfile.mkstemp(prefix="nft-check-", suffix=".conf", dir=tmp_dir)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(rendered)
            chk = _run(["nft", "-c", "-f", tmp_nft])
            if chk.returncode != 0:
                raise ValueError(f"nftables syntax check failed:\n{chk.stderr.strip()}")
        finally:
            try:
                os.unlink(tmp_nft)
            except OSError:
                pass

        _apply_ip_forward(bool(cfg.get("ip_forward", True)))

        APP_CONF_DIR.mkdir(parents=True, exist_ok=True)
        prev_nft = NFT_CONF.read_text(encoding="utf-8") if NFT_CONF.is_file() else None
        prev_json = FW_JSON.read_text(encoding="utf-8") if FW_JSON.is_file() else None

        NFT_CONF.write_text(rendered, encoding="utf-8")
        os.chmod(NFT_CONF, 0o755)
        FW_JSON.write_text(json.dumps(cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

        app = _run(["nft", "-f", str(NFT_CONF)])
        if app.returncode != 0:
            if prev_nft is not None:
                NFT_CONF.write_text(prev_nft, encoding="utf-8")
            else:
                NFT_CONF.unlink(missing_ok=True)
            if prev_json is not None:
                FW_JSON.write_text(prev_json, encoding="utf-8")
            else:
                FW_JSON.unlink(missing_ok=True)
            raise RuntimeError(f"Failed to apply nftables ruleset:\n{app.stderr.strip()}")

        _reapply_ebpf_fw_if_active()

        # Clean up any user-defined custom tables that were removed from firewall.json
        try:
            prev_parsed = json.loads(prev_json) if prev_json else {}
            prev_ct = {(t.get("family", "inet"), t.get("name", "")) for t in (prev_parsed.get("custom_tables") or []) if t.get("name")}
            new_ct = {(t.get("family", "inet"), t.get("name", "")) for t in (cfg.get("custom_tables") or []) if t.get("name")}
            for fam, tname in sorted(prev_ct - new_ct):
                if (fam, tname) not in {("inet", "appliance_fw"), ("inet", "appliance_proxy"), ("inet", "appliance_ss_guard")}:
                    _run(["nft", "delete", "table", fam, tname], timeout=8)
        except Exception:
            pass

    if not preserve_rollback:
        _stop_fw_rollback_unit()
        _unlink_fw_rollback_state_file()
        external = False
        state_ok = False
        if safe_mode:
            try:
                _write_fw_rollback_state_file({
                    "pending": True,
                    "deadline_epoch": time.time() + rollback_sec,
                    "prev_nft": prev_nft,
                    "prev_json": prev_json,
                })
                state_ok = True
                external = _arm_fw_systemd_rollback(rollback_sec)
            except OSError:
                external = False
        with _FW_ROLLBACK_LOCK:
            old_t = _FW_ROLLBACK_STATE.get("timer")
            if old_t:
                old_t.cancel()
            if safe_mode:
                if external:
                    _FW_ROLLBACK_STATE["timer"] = None
                else:
                    timer = threading.Timer(rollback_sec, _perform_fw_rollback)
                    timer.daemon = True
                    _FW_ROLLBACK_STATE["timer"] = timer
                _FW_ROLLBACK_STATE["pending"] = True
                _FW_ROLLBACK_STATE["deadline"] = time.monotonic() + rollback_sec
                _FW_ROLLBACK_STATE["prev_nft"] = prev_nft
                _FW_ROLLBACK_STATE["prev_json"] = prev_json
                _FW_ROLLBACK_STATE["has_state_file"] = bool(state_ok)
                if not external:
                    timer.start()
            else:
                _FW_ROLLBACK_STATE["pending"] = False
                _FW_ROLLBACK_STATE["deadline"] = 0.0
                _FW_ROLLBACK_STATE["timer"] = None
                _FW_ROLLBACK_STATE["prev_nft"] = None
                _FW_ROLLBACK_STATE["prev_json"] = None
                _FW_ROLLBACK_STATE["has_state_file"] = False

    return {
        "ok": True,
        "safe_mode": bool(safe_mode),
        "rollback_sec": rollback_sec if safe_mode else 0,
        "message": (
            f"nftables host policy applied ({rollback_sec}s auto-rollback active — click Confirm to keep)."
            if safe_mode
            else "nftables host policy validated and applied."
        ),
        "ruleset": rendered,
    }


def _fmt_nft_expr_val(val) -> str:
    if isinstance(val, dict):
        if "prefix" in val:
            return f"{val['prefix'].get('addr', '')}/{val['prefix'].get('len', '')}"
        if "range" in val and isinstance(val["range"], list):
            return f"{val['range'][0]}-{val['range'][1]}"
        if "set" in val and isinstance(val["set"], list):
            return "{ " + ", ".join(_fmt_nft_expr_val(x) for x in val["set"]) + " }"
        if "payload" in val:
            return f"{val['payload'].get('protocol', '')} {val['payload'].get('field', '')}"
        if "meta" in val:
            return f"meta {val['meta'].get('key', '')}"
        if "ct" in val:
            return f"ct {val['ct'].get('key', '')}"
        if "elem" in val:
            el = val["elem"]
            s = _fmt_nft_expr_val(el.get("val"))
            if "expires" in el:
                s += f" (expires {el['expires']}s)"
            elif "timeout" in el:
                s += f" (timeout {el['timeout']}s)"
            return s
        return json.dumps(val, ensure_ascii=False)
    if isinstance(val, list):
        return ", ".join(_fmt_nft_expr_val(x) for x in val)
    return str(val)


def _summarize_nft_rule_expr(expr_list: list, named_counters: dict) -> dict:
    parts = []
    verdict = ""
    jump_target = ""
    packets = None
    nbytes = None
    counter_ref = ""
    for e in expr_list or []:
        if not isinstance(e, dict):
            continue
        if "match" in e:
            m = e["match"]
            op = m.get("op", "==")
            op_s = "" if op == "==" else f" {op}"
            parts.append(f"{_fmt_nft_expr_val(m.get('left'))}{op_s} {_fmt_nft_expr_val(m.get('right'))}")
        elif "counter" in e:
            c = e["counter"]
            if isinstance(c, str):
                counter_ref = c
                if c in named_counters:
                    packets = named_counters[c]["packets"]
                    nbytes = named_counters[c]["bytes"]
            elif isinstance(c, dict):
                packets = int(c.get("packets", 0))
                nbytes = int(c.get("bytes", 0))
        elif "accept" in e:
            verdict = "accept"
        elif "drop" in e:
            verdict = "drop"
        elif "return" in e:
            verdict = "return"
        elif "reject" in e:
            verdict = "reject"
        elif "jump" in e:
            jump_target = e["jump"].get("target", "")
            verdict = f"jump {jump_target}"
        elif "goto" in e:
            jump_target = e["goto"].get("target", "")
            verdict = f"goto {jump_target}"
        elif "dnat" in e:
            d = e["dnat"]
            verdict = f"dnat -> {d.get('addr', '')}" + (f":{d['port']}" if d.get("port") else "")
        elif "masquerade" in e:
            verdict = "masquerade"
        elif "tproxy" in e:
            verdict = f"tproxy :{e['tproxy'].get('port', '')}"
        elif "vmap" in e:
            vm = e["vmap"]
            parts.append(f"{_fmt_nft_expr_val(vm.get('key'))} vmap {_fmt_nft_expr_val(vm.get('data'))}")
            verdict = "vmap"
        elif "flow" in e:
            verdict = f"flow offload {e['flow'].get('flowtable', '')}"
        elif "mangle" in e:
            mg = e["mangle"]
            parts.append(f"{_fmt_nft_expr_val(mg.get('key'))} set {_fmt_nft_expr_val(mg.get('value'))}")
        elif "limit" in e:
            lm = e["limit"]
            parts.append(f"limit {lm.get('rate', '')}/{lm.get('per', '')}")
        elif "log" in e:
            parts.append(f"log \"{e['log'].get('prefix', '').strip()}\"")
        elif "set" in e:
            st = e["set"]
            parts.append(f"{st.get('op', 'add')} {st.get('set', '')}")
    return {
        "match": " · ".join(parts) if parts else "(all packets)",
        "verdict": verdict or "continue",
        "jump_target": jump_target,
        "counter_ref": counter_ref,
        "packets": packets,
        "bytes": nbytes,
    }


def parse_nft_json_ruleset(raw_json: str, custom_table_keys=None) -> dict:
    """Parse `nft -j list ruleset` into a structured Pipeline + Tables/Chains/Sets/Maps/Flowtables view."""
    hooks = {h: [] for h in ("ingress", "prerouting", "input", "forward", "output", "postrouting")}
    tables = {}
    custom_keys = set(custom_table_keys or [])
    if not raw_json or not raw_json.strip():
        return {"hooks": hooks, "tables": []}
    try:
        data = json.loads(raw_json)
    except Exception:
        return {"hooks": hooks, "tables": []}

    items = data.get("nftables") or []
    named_counters = {}  # (family, table) -> {name: {packets, bytes}}

    # Pass 1: tables & named counters
    for it in items:
        if "table" in it:
            t = it["table"]
            key = (t.get("family", "inet"), t.get("name", ""))
            if key == ("inet", "appliance_fw"):
                owner = "managed"
            elif key == ("inet", "appliance_proxy"):
                owner = "system-ro"
            elif key in custom_keys:
                owner = "custom"
            else:
                owner = "external"
            tables[key] = {
                "family": key[0],
                "name": key[1],
                "owner": owner,
                "chains": [],
                "sets": [],
                "maps": [],
                "flowtables": [],
                "_chain_map": {},
            }
        elif "counter" in it:
            c = it["counter"]
            tkey = (c.get("family", "inet"), c.get("table", ""))
            named_counters.setdefault(tkey, {})[c.get("name", "")] = {
                "packets": int(c.get("packets", 0)),
                "bytes": int(c.get("bytes", 0)),
            }

    # Pass 2: chains, sets, maps, flowtables
    for it in items:
        if "chain" in it:
            ch = it["chain"]
            tkey = (ch.get("family", "inet"), ch.get("table", ""))
            if tkey not in tables:
                continue
            is_base = "hook" in ch
            cobj = {
                "name": ch.get("name", ""),
                "table": tkey[1],
                "family": tkey[0],
                "owner": tables[tkey]["owner"],
                "is_base": is_base,
                "hook": ch.get("hook", ""),
                "type": ch.get("type", ""),
                "prio": ch.get("prio", 0) if is_base else None,
                "policy": ch.get("policy", ""),
                "rules": [],
                "total_packets": 0,
                "total_bytes": 0,
            }
            tables[tkey]["chains"].append(cobj)
            tables[tkey]["_chain_map"][cobj["name"]] = cobj
            if is_base and cobj["hook"] in hooks:
                hooks[cobj["hook"]].append(cobj)
        elif "set" in it:
            s = it["set"]
            tkey = (s.get("family", "inet"), s.get("table", ""))
            if tkey not in tables:
                continue
            elems = []
            for raw_el in s.get("elem") or []:
                if isinstance(raw_el, dict) and "elem" in raw_el:
                    el = raw_el["elem"]
                    elems.append({
                        "value": _fmt_nft_expr_val(el.get("val")),
                        "expires": el.get("expires"),
                        "timeout": el.get("timeout"),
                    })
                else:
                    elems.append({"value": _fmt_nft_expr_val(raw_el), "expires": None, "timeout": None})
            tables[tkey]["sets"].append({
                "name": s.get("name", ""),
                "type": s.get("type", ""),
                "flags": s.get("flags") or [],
                "timeout": s.get("timeout"),
                "elements": elems,
            })
        elif "map" in it:
            m = it["map"]
            tkey = (m.get("family", "inet"), m.get("table", ""))
            if tkey not in tables:
                continue
            entries = []
            for pair in m.get("elem") or []:
                if isinstance(pair, list) and len(pair) == 2:
                    k, v = pair
                    v_s = _fmt_nft_expr_val(v)
                    if isinstance(v, dict):
                        if "accept" in v:
                            v_s = "accept"
                        elif "drop" in v:
                            v_s = "drop"
                        elif "return" in v:
                            v_s = "return"
                        elif "jump" in v:
                            v_s = f"jump {v['jump'].get('target', '')}"
                        elif "goto" in v:
                            v_s = f"goto {v['goto'].get('target', '')}"
                    entries.append({"key": _fmt_nft_expr_val(k), "value": v_s})
            tables[tkey]["maps"].append({
                "name": m.get("name", ""),
                "type": m.get("type", ""),
                "map": m.get("map", ""),
                "entries": entries,
            })
        elif "flowtable" in it:
            ft = it["flowtable"]
            tkey = (ft.get("family", "inet"), ft.get("table", ""))
            if tkey not in tables:
                continue
            tables[tkey]["flowtables"].append({
                "name": ft.get("name", ""),
                "hook": ft.get("hook", ""),
                "prio": ft.get("prio", 0),
                "devices": ft.get("dev") or [],
            })

    # Pass 3: rules with live counters
    for it in items:
        if "rule" not in it:
            continue
        rl = it["rule"]
        tkey = (rl.get("family", "inet"), rl.get("table", ""))
        if tkey not in tables:
            continue
        cobj = tables[tkey]["_chain_map"].get(rl.get("chain", ""))
        if not cobj:
            continue
        summ = _summarize_nft_rule_expr(rl.get("expr") or [], named_counters.get(tkey, {}))
        if summ["packets"] is not None:
            cobj["total_packets"] += summ["packets"]
            cobj["total_bytes"] += summ["bytes"] or 0
        cobj["rules"].append({
            "handle": rl.get("handle"),
            "comment": rl.get("comment", ""),
            **summ,
        })

    # Sort each hook's base chains by numeric priority ascending
    for h in hooks:
        hooks[h].sort(key=lambda c: (int(c["prio"] or 0), c["table"], c["name"]))

    out_tables = []
    for t in tables.values():
        t.pop("_chain_map", None)
        out_tables.append(t)
    out_tables.sort(key=lambda t: (0 if t["owner"] == "managed" else (1 if t["owner"] == "custom" else (2 if t["owner"] == "system-ro" else 3)), t["family"], t["name"]))

    # Lightweight hook summaries (avoid duplicating full rule arrays inside hooks)
    hook_summaries = {}
    for h, clist in hooks.items():
        hook_summaries[h] = [
            {
                "family": c["family"],
                "table": c["table"],
                "name": c["name"],
                "owner": c["owner"],
                "type": c["type"],
                "prio": c["prio"],
                "policy": c["policy"],
                "rule_count": len(c["rules"]),
                "total_packets": c["total_packets"],
                "total_bytes": c["total_bytes"],
            }
            for c in clist
        ]
    return {"hooks": hook_summaries, "tables": out_tables}


def get_nft_pipeline() -> dict:
    r = _run(["nft", "-j", "list", "ruleset"], timeout=10)
    if r.returncode != 0:
        return {"hooks": {h: [] for h in ("ingress", "prerouting", "input", "forward", "output", "postrouting")}, "tables": [], "error": r.stderr.strip()}
    cfg = load_fw_config()
    custom_keys = {(t.get("family", "inet"), t.get("name", "")) for t in (cfg.get("custom_tables") or []) if t.get("name")}
    return parse_nft_json_ruleset(r.stdout, custom_table_keys=custom_keys)


def preview_firewall_diff(fw_cfg: dict) -> dict:
    """Validate candidate nftables config with `nft -c -f` and return unified diff against active /etc/nftables.conf."""
    cfg = default_fw_config()
    clean_in = dict(fw_cfg or {})
    clean_in.pop("safe_mode", None)
    cfg.update(clean_in)

    rendered = render_nftables_conf(cfg)
    old_text = NFT_CONF.read_text(encoding="utf-8") if NFT_CONF.is_file() else ""
    diff_lines = list(
        difflib.unified_diff(
            old_text.splitlines(),
            rendered.splitlines(),
            fromfile="active (/etc/nftables.conf)",
            tofile="proposed (table inet appliance_fw)",
            lineterm="",
        )
    )

    valid = True
    err_msg = ""
    tmp_dir = "/run" if os.access("/run", os.W_OK) else None
    fd, tmp_nft = tempfile.mkstemp(prefix="nft-prev-", suffix=".conf", dir=tmp_dir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(rendered)
        chk = _run(["nft", "-c", "-f", tmp_nft])
        if chk.returncode != 0:
            valid = False
            err_msg = chk.stderr.strip() or chk.stdout.strip()
    finally:
        try:
            os.unlink(tmp_nft)
        except OSError:
            pass

    return {
        "ok": True,
        "valid": valid,
        "error": err_msg,
        "diff": "\n".join(diff_lines) if diff_lines else "(No changes compared to active /etc/nftables.conf)",
        "rendered": rendered,
    }


def mutate_live_set_element(set_name: str, element: str, action: str = "add", timeout: str = "", family: str = "inet", table: str = "appliance_fw") -> dict:
    """Hot add/delete a single element in any managed or custom table's Set without reloading the ruleset."""
    fam = str(family or "inet").strip().lower()
    if fam not in ("inet", "ip", "ip6", "bridge", "netdev"):
        raise ValueError(f"Unsupported family: {fam}")
    tname = _safe_ident(table or "appliance_fw", "table name")
    if (fam, tname) == ("inet", "appliance_proxy"):
        raise ValueError("table inet appliance_proxy is read-only (managed by sing-box).")
    sname = _safe_ident(set_name, "set name")
    if action not in ("add", "delete"):
        raise ValueError("action must be 'add' or 'delete'")
    with _config_lock():
        cfg = load_fw_config()
        if (fam, tname) == ("inet", "appliance_fw"):
            set_list = cfg.get("sets") or []
        else:
            ct = next((t for t in (cfg.get("custom_tables") or []) if t.get("family") == fam and t.get("name") == tname), None)
            set_list = (ct.get("sets") or []) if ct else []
        target_set = next((s for s in set_list if s.get("name") == sname), None)
        stype = target_set.get("type", "ipv4_addr") if target_set else "ipv4_addr"
        el_fmt = _validate_set_element(element, stype)
        to_fmt = _safe_timeout(timeout) if action == "add" else ""
        el_expr = f"{el_fmt} timeout {to_fmt}" if to_fmt else el_fmt

        r = _run(["nft", action, "element", fam, tname, sname, "{", el_expr, "}"], timeout=10)
        if r.returncode != 0:
            raise RuntimeError(r.stderr.strip() or f"nft {action} element failed")

        # Sync back to firewall.json + /etc/nftables.conf for non-dynamic static sets
        if target_set is not None and "dynamic" not in (target_set.get("flags") or []):
            raw_val = element.strip().strip('"')
            elems = [str(x).strip() for x in (target_set.get("elements") or []) if str(x).strip()]
            if action == "add" and raw_val not in elems:
                elems.append(raw_val)
            elif action == "delete":
                elems = [x for x in elems if x != raw_val]
            target_set["elements"] = elems
            FW_JSON.write_text(json.dumps(cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            try:
                rendered = render_nftables_conf(cfg)
                NFT_CONF.write_text(rendered, encoding="utf-8")
                os.chmod(NFT_CONF, 0o755)
            except Exception:
                pass

    return {"ok": True, "message": f"Hot-{action}ed '{element}' on {fam} {tname} @{sname} (zero reload)."}


def delete_live_nft_table(family: str, name: str) -> dict:
    """Explicitly delete a live nftables table (including built-in appliance_fw / appliance_proxy) after user warning."""
    fam = str(family or "inet").strip().lower()
    if fam not in ("inet", "ip", "ip6", "bridge", "netdev"):
        raise ValueError(f"Unsupported table family: {fam}")
    tname = _safe_ident(name, "table name")
    r = _run(["nft", "delete", "table", fam, tname], timeout=8)
    if r.returncode != 0 and "No such file or directory" not in (r.stderr or ""):
        raise RuntimeError(f"Failed to delete table {fam} {tname}: {r.stderr.strip()}")
    if (fam, tname) == ("inet", "appliance_fw"):
        cfg = load_fw_config()
        cfg["enabled"] = False
        APP_CONF_DIR.mkdir(parents=True, exist_ok=True)
        FW_JSON.write_text(json.dumps(cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        rendered = render_nftables_conf(cfg)
        NFT_CONF.write_text(rendered, encoding="utf-8")
        os.chmod(NFT_CONF, 0o755)
    return {"ok": True, "message": f"Table '{fam} {tname}' deleted from kernel."}


def _safe_fwmark_spec(val: str) -> str:
    val = str(val or "").strip().lower()
    if not val:
        return ""
    if not re.match(r"^(0x[0-9a-f]+|[0-9]+)(/(0x[0-9a-f]+|[0-9]+))?$", val):
        raise ValueError(f"Invalid fwmark '{val}' (expected e.g. 0x64 or 0x1/0x1)")
    return val


def _validate_pr_rule(rule: dict) -> dict:
    fam = str(rule.get("family", "4")).strip()
    if fam not in ("4", "6"):
        raise ValueError(f"Invalid rule family '{fam}' (must be 4 or 6)")
    prio = int(rule.get("priority", 100))
    if prio < 1 or prio > 32765:
        raise ValueError(f"Rule priority {prio} must be between 1 and 32765 (0/32766/32767 reserved by kernel)")
    tbl = int(rule.get("table", 100))
    if tbl < 1 or tbl > 252:
        raise ValueError(f"Policy routing table {tbl} must be between 1 and 252 (253..255 reserved by kernel)")
    if tbl == 200:
        raise ValueError("Policy routing table 200 is reserved for appliance TPROXY.")
    fwmark = _safe_fwmark_spec(rule.get("fwmark", ""))
    src = str(rule.get("from", "")).strip()
    if src.lower() == "all":
        src = ""
    if src:
        src = str(ipaddress.IPv4Network(src, strict=False) if fam == "4" else ipaddress.IPv6Network(src, strict=False))
    dst = str(rule.get("to", "")).strip()
    if dst.lower() == "all":
        dst = ""
    if dst:
        dst = str(ipaddress.IPv4Network(dst, strict=False) if fam == "4" else ipaddress.IPv6Network(dst, strict=False))
    iif = _safe_iface(rule.get("iif", ""), allow_wildcard=False)
    if not any([fwmark, src, dst, iif]):
        raise ValueError("Policy rule must specify at least one selector (fwmark, from, to, or iif)")
    comment = re.sub(r'["\\\n\r;]', "", str(rule.get("comment", "")).strip())[:64]
    return {
        "family": fam,
        "priority": prio,
        "fwmark": fwmark,
        "from": src,
        "to": dst,
        "iif": iif,
        "table": tbl,
        "enabled": bool(rule.get("enabled", True)),
        "comment": comment,
    }


def _validate_pr_route(route: dict) -> dict:
    fam = str(route.get("family", "4")).strip()
    if fam not in ("4", "6"):
        raise ValueError(f"Invalid route family '{fam}' (must be 4 or 6)")
    tbl = int(route.get("table", 100))
    if tbl < 1 or tbl > 252:
        raise ValueError(f"Policy routing table {tbl} must be between 1 and 252 (253..255 reserved by kernel)")
    if tbl == 200:
        raise ValueError("Policy routing table 200 is reserved for appliance TPROXY.")
    rtype = str(route.get("route_type", "unicast")).strip().lower()
    if rtype not in ("local", "unicast", "blackhole", "unreachable"):
        raise ValueError(f"Invalid route_type '{rtype}'")
    dst = str(route.get("dst", "default")).strip()
    if not dst:
        dst = "0.0.0.0/0" if fam == "4" else "::/0"
    if dst.lower() != "default":
        dst = str(ipaddress.IPv4Network(dst, strict=False) if fam == "4" else ipaddress.IPv6Network(dst, strict=False))
    via = str(route.get("via", "")).strip()
    if via:
        via = str(ipaddress.IPv4Address(via) if fam == "4" else ipaddress.IPv6Address(via))
    dev = _safe_iface(route.get("dev", ""), allow_wildcard=False)
    if rtype == "local":
        if not dev:
            dev = "lo"
        via = ""
    elif rtype == "unicast":
        if not via and not dev:
            raise ValueError("Unicast route requires gateway (via) and/or device (dev)")
    else:
        via = ""
        dev = ""
    comment = re.sub(r'["\\\n\r;]', "", str(route.get("comment", "")).strip())[:64]
    return {
        "family": fam,
        "table": tbl,
        "route_type": rtype,
        "dst": dst,
        "via": via,
        "dev": dev,
        "enabled": bool(route.get("enabled", True)),
        "comment": comment,
    }


def _build_ip_rule_cmd(r: dict, action: str) -> list:
    cmd = ["ip", f"-{r['family']}", "rule", action]
    if r.get("fwmark"):
        cmd.extend(["fwmark", r["fwmark"]])
    if r.get("from"):
        cmd.extend(["from", r["from"]])
    if r.get("to"):
        cmd.extend(["to", r["to"]])
    if r.get("iif"):
        cmd.extend(["iif", r["iif"]])
    cmd.extend(["lookup", str(r["table"]), "pref", str(r["priority"])])
    return cmd


def _build_ip_route_cmd(r: dict, action: str) -> list:
    cmd = ["ip", f"-{r['family']}", "route", action]
    if r["route_type"] != "unicast":
        cmd.append(r["route_type"])
    cmd.append(r["dst"])
    if r.get("via"):
        cmd.extend(["via", r["via"]])
    if r.get("dev"):
        cmd.extend(["dev", r["dev"]])
    cmd.extend(["table", str(r["table"])])
    return cmd


def apply_policy_routing_config(pr_cfg: dict) -> dict:
    """Validate, reconcile into Linux kernel, and persist custom ip rule & policy route tables in firewall.json."""
    raw = pr_cfg if isinstance(pr_cfg, dict) else {}
    new_rules = [_validate_pr_rule(r) for r in (raw.get("rules") or []) if isinstance(r, dict)]
    new_routes = [_validate_pr_route(r) for r in (raw.get("routes") or []) if isinstance(r, dict)]

    with _config_lock():
        cfg = load_fw_config()
        prev_pr = cfg.get("policy_routing") if isinstance(cfg.get("policy_routing"), dict) else {"rules": [], "routes": []}

        # 1. Remove previously managed rules & routes first (clean reconcile without touching unmanaged kernel entries)
        for old_r in prev_pr.get("rules") or []:
            try:
                vr = _validate_pr_rule(old_r)
                if vr.get("enabled", True):
                    _run(_build_ip_rule_cmd(vr, "del"), timeout=6)
            except Exception:
                pass
        for old_rt in prev_pr.get("routes") or []:
            try:
                vrt = _validate_pr_route(old_rt)
                if vrt.get("enabled", True):
                    _run(_build_ip_route_cmd(vrt, "del"), timeout=6)
            except Exception:
                pass

        applied_new_routes = []
        applied_new_rules = []
        try:
            # 2. Apply enabled routes first (so tables exist before rules direct traffic into them)
            for rt in new_routes:
                if not rt.get("enabled", True):
                    continue
                res = _run(_build_ip_route_cmd(rt, "replace"), timeout=8)
                if res.returncode != 0:
                    raise RuntimeError(f"Failed to apply route ({' '.join(_build_ip_route_cmd(rt, 'replace'))}): {res.stderr.strip()}")
                applied_new_routes.append(rt)

            # 3. Apply enabled ip rules (idempotent del + add)
            for rl in new_rules:
                if not rl.get("enabled", True):
                    continue
                _run(_build_ip_rule_cmd(rl, "del"), timeout=6)
                res = _run(_build_ip_rule_cmd(rl, "add"), timeout=8)
                if res.returncode != 0:
                    raise RuntimeError(f"Failed to apply rule ({' '.join(_build_ip_rule_cmd(rl, 'add'))}): {res.stderr.strip()}")
                applied_new_rules.append(rl)
        except Exception:
            for rl in applied_new_rules:
                _run(_build_ip_rule_cmd(rl, "del"), timeout=6)
            for rt in applied_new_routes:
                _run(_build_ip_route_cmd(rt, "del"), timeout=6)
            for old_rt in prev_pr.get("routes") or []:
                try:
                    vrt = _validate_pr_route(old_rt)
                    if vrt.get("enabled", True):
                        _run(_build_ip_route_cmd(vrt, "replace"), timeout=6)
                except Exception:
                    pass
            for old_r in prev_pr.get("rules") or []:
                try:
                    vr = _validate_pr_rule(old_r)
                    if vr.get("enabled", True):
                        _run(_build_ip_rule_cmd(vr, "add"), timeout=6)
                except Exception:
                    pass
            raise

        cfg["policy_routing"] = {"rules": new_rules, "routes": new_routes}
        APP_CONF_DIR.mkdir(parents=True, exist_ok=True)
        FW_JSON.write_text(json.dumps(cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    return {
        "ok": True,
        "applied_rules": len(applied_new_rules),
        "applied_routes": len(applied_new_routes),
        "message": f"Policy routing applied ({len(applied_new_rules)} rules, {len(applied_new_routes)} routes) and saved to firewall.json.",
        "state": get_policy_routing_state(),
    }


def restore_policy_routing_from_config():
    """Re-apply persisted custom policy routing on appliance boot."""
    cfg = load_fw_config()
    pr = cfg.get("policy_routing")
    if isinstance(pr, dict) and ((pr.get("rules") or []) or (pr.get("routes") or [])):
        apply_policy_routing_config(pr)


def get_policy_routing_state() -> dict:
    """Return editable policy_routing config + live Linux IPv4/IPv6 `ip rule` and policy routing tables."""
    rules = []
    non_main_tables = {"4": set(), "6": set()}
    for fam in ("4", "6"):
        r = _run(["ip", "-j", f"-{fam}", "rule", "show"], timeout=8)
        if r.returncode == 0 and r.stdout.strip():
            try:
                for item in json.loads(r.stdout):
                    tbl = str(item.get("table", ""))
                    rules.append({
                        "family": fam,
                        "priority": item.get("priority", 0),
                        "src": item.get("src", "all"),
                        "dst": item.get("dst", ""),
                        "fwmark": item.get("fwmark", ""),
                        "iif": item.get("iif", ""),
                        "table": tbl,
                    })
                    if tbl and tbl not in ("local", "main", "default"):
                        non_main_tables[fam].add(tbl)
            except Exception:
                pass

    tables_out = {}
    for fam in ("4", "6"):
        for tbl in sorted(non_main_tables[fam], key=lambda x: (0, int(x)) if x.isdigit() else (1, x)):
            rt = _run(["ip", f"-{fam}", "route", "show", "table", tbl], timeout=8)
            lines = [ln.strip() for ln in (rt.stdout or "").splitlines() if ln.strip()]
            key = f"IPv{fam} table {tbl}"
            tables_out[key] = lines

    main_rt = _run(["ip", "-4", "route", "show", "table", "main"], timeout=8)
    cfg = load_fw_config()
    pr_cfg = cfg.get("policy_routing") if isinstance(cfg.get("policy_routing"), dict) else {"rules": [], "routes": []}
    return {
        "ok": True,
        "config": {"rules": pr_cfg.get("rules") or [], "routes": pr_cfg.get("routes") or []},
        "rules": rules,
        "policy_tables": tables_out,
        "main_routes": [ln.strip() for ln in (main_rt.stdout or "").splitlines() if ln.strip()][:30],
    }


_TRACE_LOCK = threading.Lock()


def run_bounded_nftrace(src_ip: str = "", dst_ip: str = "", proto: str = "any", dport: str = "", duration: int = 5) -> dict:
    """
    Bounded live packet tracer using an isolated temporary table `inet appliance_trace_tmp`.
    Guaranteed cleanup in finally; never modifies `appliance_fw` or `appliance_proxy`.
    """
    if not _TRACE_LOCK.acquire(blocking=False):
        raise RuntimeError("Another nftrace capture is already running; wait a few seconds.")
    try:
        dur = max(2, min(15, int(duration or 5)))
        match_parts = []
        src_ip = str(src_ip or "").strip()
        dst_ip = str(dst_ip or "").strip()
        proto = str(proto or "any").strip().lower()
        dport = str(dport or "").strip()

        if src_ip:
            ipaddress.IPv4Network(src_ip, strict=False)
            match_parts.append(f"ip saddr {src_ip}")
        if dst_ip:
            ipaddress.IPv4Network(dst_ip, strict=False)
            match_parts.append(f"ip daddr {dst_ip}")
        if proto in ("tcp", "udp"):
            if dport:
                if not re.match(r"^[0-9]+(-[0-9]+)?$", dport):
                    raise ValueError(f"Invalid trace port: {dport}")
                match_parts.append(f"{proto} dport {dport}")
            else:
                match_parts.append(f"meta l4proto {proto}")
        elif proto == "icmp":
            match_parts.append("ip protocol icmp")
        if not match_parts:
            raise ValueError("Specify at least one trace filter (Source IP, Dest IP, or Protocol/Port) to prevent trace flooding.")

        rule_expr = " ".join(match_parts) + " meta nftrace set 1"
        tmp_nft_body = (
            "table inet appliance_trace_tmp\n"
            "delete table inet appliance_trace_tmp\n"
            "table inet appliance_trace_tmp {\n"
            "    chain prerouting {\n"
            "        type filter hook prerouting priority raw; policy accept;\n"
            f"        {rule_expr}\n"
            "    }\n"
            "    chain output {\n"
            "        type filter hook output priority raw; policy accept;\n"
            f"        {rule_expr}\n"
            "    }\n"
            "}\n"
        )
        load_r = _run(["nft", "-f", "-"], input_text=tmp_nft_body, timeout=10)
        if load_r.returncode != 0:
            raise RuntimeError(f"Failed to arm trace hook: {load_r.stderr.strip()}")

        lines = []
        proc = subprocess.Popen(
            ["nft", "monitor", "trace"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            out, _err = proc.communicate(timeout=dur)
            lines = (out or "").splitlines()
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                out, _err = proc.communicate(timeout=2)
                lines = (out or "").splitlines()
            except Exception:
                proc.kill()
        lines = lines[:80]

        hops = []
        touched_chains = set()
        hop_re = re.compile(r"^trace id ([0-9a-f]+) (\S+) (\S+) (\S+) (.+)$")
        for ln in lines:
            m = hop_re.match(ln.strip())
            if m:
                tid, fam, tbl, ch, detail = m.groups()
                if tbl == "appliance_trace_tmp":
                    continue
                touched_chains.add(f"{fam}:{tbl}:{ch}")
                verdict = ""
                if "verdict accept" in detail:
                    verdict = "accept"
                elif "verdict drop" in detail:
                    verdict = "drop"
                elif "verdict jump" in detail:
                    verdict = "jump"
                elif "verdict continue" in detail:
                    verdict = "continue"
                elif "policy accept" in detail:
                    verdict = "policy accept"
                elif "policy drop" in detail:
                    verdict = "policy drop"
                hops.append({
                    "trace_id": tid,
                    "family": fam,
                    "table": tbl,
                    "chain": ch,
                    "detail": detail,
                    "verdict": verdict,
                })

        return {
            "ok": True,
            "duration": dur,
            "filter": " ".join(match_parts),
            "hops": hops,
            "touched_chains": sorted(touched_chains),
            "raw_count": len(lines),
        }
    finally:
        _run(["nft", "delete", "table", "inet", "appliance_trace_tmp"], timeout=5)
        _TRACE_LOCK.release()


def get_firewall_overview():
    cfg = load_fw_config()
    live = _run(["nft", "list", "table", "inet", "appliance_fw"])
    proxy_live = _run(["nft", "list", "table", "inet", "appliance_proxy"])
    return {
        "config": cfg,
        "builtin_rules": get_system_builtin_rules(cfg),
        "wg_linked_rules": build_wg_linked_rules(cfg),
        "counters": _read_table_counters("appliance_fw"),
        "proxy_table": {
            "active": proxy_live.returncode == 0,
            "ruleset": proxy_live.stdout if proxy_live.returncode == 0 else "(table inet appliance_proxy inactive — start sing-box to load TPROXY rules)",
            "counters": _read_table_counters("appliance_proxy") if proxy_live.returncode == 0 else {},
        },
        "pipeline": get_nft_pipeline(),
        "rollback": get_firewall_rollback_status(),
        "rendered": render_nftables_conf(cfg),
        "live_ruleset": live.stdout if live.returncode == 0 else "(table inet appliance_fw not loaded)",
    }
