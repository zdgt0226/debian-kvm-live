"""
WireGuard interface management: config JSON, keypair generation/derivation, runtime status, wg-quick conf rendering, upsert/action/overview and peer client-conf generation.
"""

import ipaddress
import json
import os
import re
from pathlib import Path
import persistence_mgr

import wg_common
import fw_rules
persistence_mgr


WG_JSON = wg_common.APP_CONF_DIR / "wireguard.json"

WG_DIR = Path("/etc/wireguard")

DEFAULT_WG_FWMARK = "0xca6c"

_WG_KEY_RE = re.compile(r"^[A-Za-z0-9+/_]{4,62}={0,2}$")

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
    # Audit A-19: crash-safe atomic write — tmp + fsync + chmod 0600 + replace
    # (WireGuard configs hold private keys, so they must never land partially
    # or world-readable).
    wg_common.APP_CONF_DIR.mkdir(parents=True, exist_ok=True)
    tmp = WG_JSON.with_suffix(WG_JSON.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(json.dumps(data, ensure_ascii=False, indent=2) + "\n")
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, WG_JSON)

def _sync_wg_autostart(data: dict):
    auto = persistence_mgr.load_autostart()
    auto["wg_clients"] = sorted(
        x["name"] for x in data.get("interfaces", []) if x.get("autostart", True)
    )
    persistence_mgr.save_autostart(auto)

def generate_wg_keypair():
    r1 = wg_common._run(["wg", "genkey"])
    if r1.returncode != 0:
        raise RuntimeError(r1.stderr.strip() or "wg genkey failed")
    priv = r1.stdout.strip()
    r2 = wg_common._run(["wg", "pubkey"], input_text=priv + "\n")
    if r2.returncode != 0:
        raise RuntimeError(r2.stderr.strip() or "wg pubkey failed")
    return {"private_key": priv, "public_key": r2.stdout.strip()}

def derive_wg_pubkey(private_key: str) -> str:
    r = wg_common._run(["wg", "pubkey"], input_text=private_key.strip() + "\n")
    if r.returncode != 0:
        raise ValueError("Invalid WireGuard private key")
    return r.stdout.strip()

def get_wg_runtime_status():
    res = wg_common._run(["wg", "show", "all", "dump"])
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
    name = wg_common._no_ctrl(payload.get("name", ""), "interface name")
    if not re.match(r"^wg[0-9]{1,2}$", name):
        raise ValueError("WireGuard interface name must be wg0..wg99")

    address = wg_common._no_ctrl(payload.get("address", ""), "Address")
    if not address:
        raise ValueError("Interface Address CIDR is required (e.g. 10.10.0.2/24)")
    for part in [p.strip() for p in address.split(",") if p.strip()]:
        try:
            ipaddress.ip_interface(part)
        except ValueError:
            raise ValueError(f"Invalid interface CIDR: {part}")

    priv_key = wg_common._no_ctrl(payload.get("private_key", ""), "PrivateKey")
    if not priv_key:
        raise ValueError("PrivateKey is required (click Generate Keypair or paste one)")
    pub_key = derive_wg_pubkey(priv_key)

    lp_raw = wg_common._no_ctrl(payload.get("listen_port", ""), "ListenPort")
    listen_port = int(lp_raw) if lp_raw else 0
    if listen_port and (listen_port < 1 or listen_port > 65535):
        raise ValueError("ListenPort must be 1..65535 (or blank for client ephemeral port)")

    mtu_raw = wg_common._no_ctrl(payload.get("mtu", ""), "MTU")
    mtu = int(mtu_raw) if mtu_raw else 0
    if mtu and (mtu < 576 or mtu > 9000):
        raise ValueError("MTU out of range (576..9000)")

    fwmark_raw = wg_common._no_ctrl(payload.get("fwmark") or DEFAULT_WG_FWMARK, "FwMark")
    fwmark = fw_rules._safe_mark(fwmark_raw) or DEFAULT_WG_FWMARK

    dns_raw = wg_common._no_ctrl(payload.get("dns", ""), "DNS")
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
        ppub = wg_common._no_ctrl(p.get("public_key", ""), "peer PublicKey")
        allowed = wg_common._no_ctrl(p.get("allowed_ips", ""), "peer AllowedIPs")
        if not ppub or not allowed:
            continue
        if not _WG_KEY_RE.match(ppub):
            raise ValueError("Peer PublicKey must be a valid 44-character base64 WireGuard key")
        psk = wg_common._no_ctrl(p.get("preshared_key", ""), "peer PresharedKey")
        if psk and not _WG_KEY_RE.match(psk):
            raise ValueError("Peer PresharedKey must be a valid 44-character base64 WireGuard key")
        ep = wg_common._no_ctrl(p.get("endpoint", ""), "peer Endpoint")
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
        ka_raw = wg_common._no_ctrl(p.get("keepalive", ""), "peer PersistentKeepalive")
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
        "nat_egress_iface": fw_rules._safe_iface(payload.get("nat_egress_iface", ""), allow_wildcard=False) if str(payload.get("nat_egress_iface", "")).strip() else "",
        "peers": peers_clean,
    }

    with wg_common._config_lock():
        # M4 (If-Match): reject stale interface snapshots before writing;
        # "revision" is transport-only and never lands in wireguard.json
        # (entry below is rebuilt from explicit fields).
        persistence_mgr.check_expected_revision(WG_JSON, payload.get("revision"), "wireguard")
        data = load_wg_config()
        ifaces = [x for x in data["interfaces"] if x.get("name") != name]
        ifaces.append(entry)
        ifaces.sort(key=lambda x: x["name"])
        data["interfaces"] = ifaces
        save_wg_json(data)
        _write_wg_conf_file(entry)
        _sync_wg_autostart(data)

    if bool(payload.get("bring_up", True)):
        r = wg_common._run(["systemctl", "restart", f"wg-quick@{name}.service"])
        if r.returncode != 0:
            raise RuntimeError((r.stderr or r.stdout).strip() or f"Failed to start {name}")

    return {"ok": True, "interface": entry, "firewall_synced": False}

def wg_action(name: str, action: str):
    if not re.match(r"^wg[0-9]{1,2}$", name):
        raise ValueError("Invalid WireGuard interface name")

    if action == "up":
        r = wg_common._run(["systemctl", "restart", f"wg-quick@{name}.service"])
        if r.returncode != 0:
            raise RuntimeError(r.stderr.strip() or f"Failed to start {name}")
        return {"ok": True, "message": f"{name} started."}
    elif action == "down":
        wg_common._run(["systemctl", "stop", f"wg-quick@{name}.service"])
        return {"ok": True, "message": f"{name} stopped."}
    elif action == "delete":
        wg_common._run(["systemctl", "stop", f"wg-quick@{name}.service"])
        (WG_DIR / f"{name}.conf").unlink(missing_ok=True)
        with wg_common._config_lock():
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
    return {"interfaces": out, "revision": persistence_mgr.config_file_revision(WG_JSON)}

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
