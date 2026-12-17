"""
Shadowsocks shared entry: config normalization, nftables appliance_ss_guard rendering, client tracking, banning and public-IP detection.
"""

import base64
import datetime
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import applog
import gw_common
import gw_profile
import gw_telemetry
import metrics_logs_mgr



log = applog.get_logger(__name__)

SS_SHARE_CONF = Path("/etc/appliance/proxy/ss-share.json")

SS_SHARE_UNIVERSAL_METHODS = ("aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305")

SS_SHARE_SIP022_KEY_LEN = {
    "2022-blake3-aes-128-gcm": 16,
    "2022-blake3-aes-256-gcm": 32,
    "2022-blake3-chacha20-poly1305": 32,
}

SS_SHARE_ALL_METHODS = SS_SHARE_UNIVERSAL_METHODS + tuple(SS_SHARE_SIP022_KEY_LEN.keys())

SS_SHARE_RESERVED_PORTS = {22, 53, 179, 7893, 8080, 9090, 12345}

DIRECT_PUBLIC_IP_ENDPOINTS = (
    ("myip.ipip.net", "https://myip.ipip.net/s"),
    ("ddns.oray.com", "https://ddns.oray.com/checkip"),
    ("ip.3322.net", "http://ip.3322.net"),
    ("members.3322.org", "http://members.3322.org/dyndns/getip"),
)

_PUBLIC_IP_CACHE = {"ip": "", "source": "", "ts": 0.0}

_PUBLIC_IP_TTL = 300.0

_SO_MARK_BYPASS = 0xCA6C

_SO_MARK_OPT = 36  # Linux SO_MARK

def default_ss_share_config() -> dict:
    return {
        "enabled": False,
        "listen": "0.0.0.0",
        "port": 8388,
        "method": "aes-128-gcm",
        "password": secrets.token_urlsafe(18),
        "tag": "ss-share-in",
        "remark": "Appliance-SS",
        "public_host": "",
        "blacklist": [],
    }

def _normalize_ban_target(raw: str) -> tuple:
    """Validate and normalize an IPv4/IPv6 address or CIDR. Returns (normalized_str, version 4|6)."""
    txt = str(raw or "").strip()
    if not txt:
        raise ValueError("IP address or CIDR is required.")
    if txt.startswith("[") and txt.endswith("]"):
        txt = txt[1:-1]
    if "/" in txt:
        net = ipaddress.ip_network(txt, strict=False)
        return (f"{net.network_address}/{net.prefixlen}", net.version)
    addr = ipaddress.ip_address(txt)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return (str(addr), addr.version)

def normalize_ss_share_config(raw: dict) -> dict:
    base = default_ss_share_config()
    if not isinstance(raw, dict):
        return base
    out = dict(base)
    out["enabled"] = bool(raw.get("enabled", False))
    listen = str(raw.get("listen") or "0.0.0.0").strip()
    out["listen"] = listen if listen in ("0.0.0.0", "::", "127.0.0.1") else "0.0.0.0"
    try:
        port = int(raw.get("port") or 8388)
    except (TypeError, ValueError):
        port = 8388
    out["port"] = port if 1 <= port <= 65535 else 8388
    method = str(raw.get("method") or "aes-128-gcm").strip()
    out["method"] = method if method in SS_SHARE_ALL_METHODS else "aes-128-gcm"
    pwd = str(raw.get("password") or "").strip()
    out["password"] = pwd or base["password"]
    out["tag"] = "ss-share-in"
    out["remark"] = str(raw.get("remark") or "Appliance-SS").strip()[:48] or "Appliance-SS"
    out["public_host"] = str(raw.get("public_host") or "").strip()[:128]

    bl_out = []
    seen = set()
    for entry in (raw.get("blacklist") or []):
        if isinstance(entry, str):
            ip_raw, reason, added_at = entry, "", ""
        elif isinstance(entry, dict):
            ip_raw = entry.get("ip") or ""
            reason = str(entry.get("reason") or "").strip()[:120]
            added_at = str(entry.get("added_at") or "").strip()
        else:
            continue
        try:
            norm_ip, ver = _normalize_ban_target(ip_raw)
        except ValueError:
            continue
        if norm_ip in seen:
            continue
        seen.add(norm_ip)
        bl_out.append({"ip": norm_ip, "family": ver, "reason": reason, "added_at": added_at})
    out["blacklist"] = bl_out
    return out

def load_ss_share_config() -> dict:
    if SS_SHARE_CONF.is_file():
        try:
            return normalize_ss_share_config(json.loads(SS_SHARE_CONF.read_text(encoding="utf-8")))
        except Exception as exc:
            log.warning("Corrupt %s, falling back to defaults: %s", SS_SHARE_CONF, exc)
    return default_ss_share_config()

def _save_ss_share_file(cfg: dict) -> dict:
    norm = normalize_ss_share_config(cfg)
    with gw_common._config_lock():
        SS_SHARE_CONF.parent.mkdir(parents=True, exist_ok=True)
        tmp = SS_SHARE_CONF.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(norm, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, SS_SHARE_CONF)
    return norm

def render_ss_guard_nft(cfg: dict) -> str:
    """Render isolated `table inet appliance_ss_guard` (priority -10 input) dropping blacklisted clients on SS port."""
    norm = normalize_ss_share_config(cfg)
    bl = norm.get("blacklist") or []
    if not norm.get("enabled") or not bl:
        return ""
    port = int(norm["port"])
    v4 = [b["ip"] for b in bl if b.get("family") == 4]
    v6 = [b["ip"] for b in bl if b.get("family") == 6]
    if not v4 and not v6:
        return ""

    lines = [
        "table inet appliance_ss_guard",
        "delete table inet appliance_ss_guard",
        "",
        "table inet appliance_ss_guard {",
        "    counter blocked_pkts {}",
    ]
    if v4:
        lines.extend([
            "    set blacklist_v4 {",
            "        type ipv4_addr",
            "        flags interval",
            "        auto-merge",
            "        elements = { " + ", ".join(v4) + " }",
            "    }",
        ])
    if v6:
        lines.extend([
            "    set blacklist_v6 {",
            "        type ipv6_addr",
            "        flags interval",
            "        auto-merge",
            "        elements = { " + ", ".join(v6) + " }",
            "    }",
        ])
    lines.append("    chain input {")
    lines.append("        type filter hook input priority -10; policy accept;")
    if v4:
        lines.append(f"        ip saddr @blacklist_v4 meta l4proto {{ tcp, udp }} th dport {port} counter name blocked_pkts drop")
    if v6:
        lines.append(f"        ip6 saddr @blacklist_v6 meta l4proto {{ tcp, udp }} th dport {port} counter name blocked_pkts drop")
    lines.append("    }")
    lines.append("}")
    return "\n".join(lines) + "\n"

def sync_ss_blacklist_nft(cfg: dict) -> dict:
    """Apply or tear down `table inet appliance_ss_guard` cleanly."""
    script = render_ss_guard_nft(cfg)
    if not script:
        gw_common._run(["nft", "delete", "table", "inet", "appliance_ss_guard"], timeout=6)
        return {"ok": True, "guard_active": False}
    r = subprocess.run(["nft", "-f", "-"], input=script, capture_output=True, text=True, timeout=8, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"Failed to load appliance_ss_guard nftables: {(r.stderr or r.stdout).strip()}")
    return {"ok": True, "guard_active": True}

def _read_ss_guard_blocked() -> dict:
    cnts = metrics_logs_mgr.read_nft_counters()
    return cnts.get("appliance_ss_guard.blocked_pkts") or {"packets": 0, "bytes": 0}

def _clean_peer_ip(raw_addr: str) -> str:
    txt = str(raw_addr or "").strip()
    if not txt:
        return ""
    if txt.startswith("["):
        ip_part = txt[1:].split("]", 1)[0]
    elif txt.count(":") == 1:
        ip_part = txt.rsplit(":", 1)[0]
    else:
        ip_part = txt
    ip_part = ip_part.split("%", 1)[0]
    if ip_part.startswith("::ffff:"):
        ip_part = ip_part[7:]
    try:
        return str(ipaddress.ip_address(ip_part))
    except ValueError:
        return ip_part

def _parse_ss_tin_output(txt: str) -> dict:
    """Parse `ss -tin state established sport = :<port>` into per-client-IP TCP stack fingerprint metrics."""
    clients = {}
    cur_ip = ""
    for line in str(txt or "").splitlines():
        if not line.strip() or line.lstrip().startswith("Recv-Q"):
            continue
        if not line[0].isspace():
            parts = line.split()
            if len(parts) >= 4:
                cur_ip = _clean_peer_ip(parts[3])
                if cur_ip:
                    rec = clients.setdefault(cur_ip, {
                        "tcp_sockets": 0, "mss": 0, "pmtu": 0, "wscale": "", "cc": "",
                        "rtt_ms": None, "minrtt_ms": None, "bytes_sent": 0, "bytes_received": 0,
                    })
                    rec["tcp_sockets"] += 1
        elif cur_ip and cur_ip in clients:
            rec = clients[cur_ip]
            s = line.strip()
            toks = s.split()
            if toks and toks[0].isalpha() and not rec["cc"]:
                rec["cc"] = toks[0]
            m_ws = re.search(r"\bwscale:(\d+,\d+)", s)
            if m_ws and not rec["wscale"]:
                rec["wscale"] = m_ws.group(1)
            m_mss = re.search(r"\bmss:(\d+)", s)
            if m_mss and not rec["mss"]:
                rec["mss"] = int(m_mss.group(1))
            m_pmtu = re.search(r"\bpmtu:(\d+)", s)
            if m_pmtu and not rec["pmtu"]:
                rec["pmtu"] = int(m_pmtu.group(1))
            m_rtt = re.search(r"\brtt:(\d+(?:\.\d+)?)/", s)
            if m_rtt:
                rv = round(float(m_rtt.group(1)), 1)
                if rec["rtt_ms"] is None or rv < rec["rtt_ms"]:
                    rec["rtt_ms"] = rv
            m_min = re.search(r"\bminrtt:(\d+(?:\.\d+)?)", s)
            if m_min:
                mv = round(float(m_min.group(1)), 1)
                if rec["minrtt_ms"] is None or mv < rec["minrtt_ms"]:
                    rec["minrtt_ms"] = mv
            m_bs = re.search(r"\bbytes_sent:(\d+)", s)
            if m_bs:
                rec["bytes_sent"] += int(m_bs.group(1))
            m_br = re.search(r"\bbytes_received:(\d+)", s)
            if m_br:
                rec["bytes_received"] += int(m_br.group(1))
    return clients

def _infer_passive_client_clue(tcp_fp: dict, hosts: list) -> str:
    """Infer a transparent passive OS/client clue from SNI hosts + peer TCP wscale (never fabricated)."""
    h_join = " ".join(str(h).lower() for h in (hosts or []))
    clues = []
    if any(k in h_join for k in ("icloud.com", "apple.com", "mzstatic.com", "push.apple.com")):
        clues.append("Apple (iOS/macOS)")
    if any(k in h_join for k in ("googleapis.com", "gstatic.com", "android.clients.google.com")):
        clues.append("Android / Chrome")
    if any(k in h_join for k in ("microsoft.com", "windowsupdate.com", "msftconnecttest")):
        clues.append("Windows")
    ws = str((tcp_fp or {}).get("wscale") or "")
    peer_ws = int(ws.split(",")[1]) if "," in ws and ws.split(",")[1].isdigit() else -1
    if not clues and peer_ws >= 0:
        if peer_ws == 6:
            clues.append("BSD / macOS / iOS-like TCP")
        elif peer_ws == 8:
            clues.append("Windows-like TCP")
        elif peer_ws == 7:
            clues.append("Linux / Android-like TCP")
    return " · ".join(clues) if clues else ""

def _detect_primary_lan_ip() -> str:
    """Primary LAN IPv4: prefer the default-route egress interface, else bridge-first non-internal global IPv4."""
    preferred_dev = ""
    rr = gw_common._run(["ip", "-4", "-j", "route", "show", "default"], timeout=5)
    if rr.returncode == 0 and (rr.stdout or "").strip():
        try:
            routes = json.loads(rr.stdout)
        except json.JSONDecodeError:
            routes = []
        if isinstance(routes, list) and routes:
            def _metric(rt):
                try:
                    return int(rt.get("metric") or 0)
                except (TypeError, ValueError):
                    return 0
            for rt in sorted((x for x in routes if isinstance(x, dict)), key=_metric):
                dev = str(rt.get("dev") or "").strip()
                if dev and dev != "lo" and not dev.startswith(("wg", "tun", "tap", "vnet", "virbr", "docker", "tailscale")):
                    preferred_dev = dev
                    break
    r = gw_common._run(["ip", "-4", "-j", "addr", "show"], timeout=5)
    if r.returncode != 0 or not r.stdout.strip():
        return ""
    try:
        items = json.loads(r.stdout)
    except json.JSONDecodeError:
        return ""
    preferred = []
    bridge_fallback = []
    fallback = []
    for iface in items:
        name = str(iface.get("ifname") or "")
        if name in ("lo", "br-transit") or name.startswith(("vnet", "virbr", "wg")):
            continue
        for ai in (iface.get("addr_info") or []):
            ip_s = str(ai.get("local") or "").strip()
            if not ip_s or ip_s.startswith(("127.", "169.254.")):
                continue
            if preferred_dev and name == preferred_dev:
                preferred.append(ip_s)
            elif Path(f"/sys/class/net/{name}/bridge").exists():
                bridge_fallback.append(ip_s)
            else:
                fallback.append(ip_s)
    if preferred:
        return preferred[0]
    if bridge_fallback:
        return bridge_fallback[0]
    return fallback[0] if fallback else ""

def _fetch_url_direct_ipv4(url: str, timeout_s: float = 3.0) -> str:
    """Fetch a small plain-text response over direct IPv4, setting SO_MARK=0xca6c to bypass local TPROXY output."""
    import http.client
    import ssl

    u = urllib.parse.urlsplit(url)
    host = u.hostname or ""
    port = u.port or (443 if u.scheme == "https" else 80)
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")

    infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    if not infos:
        raise OSError(f"No IPv4 address for {host}")
    af, stype, proto, _, sa = infos[0]
    raw_sock = socket.socket(af, stype, proto)
    raw_sock.settimeout(timeout_s)
    try:
        try:
            raw_sock.setsockopt(socket.SOL_SOCKET, _SO_MARK_OPT, _SO_MARK_BYPASS)
        except OSError:
            pass
        raw_sock.connect(sa)
        sock = raw_sock
        if u.scheme == "https":
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        conn = http.client.HTTPConnection(host, port, timeout=timeout_s)
        conn.sock = sock
        try:
            conn.request("GET", path, headers={"User-Agent": "curl/8.0", "Connection": "close"})
            resp = conn.getresponse()
            if resp.status != 200:
                raise OSError(f"HTTP {resp.status}")
            return resp.read(512).decode("utf-8", errors="ignore").strip()
        finally:
            conn.close()
    except Exception:
        try:
            raw_sock.close()
        except OSError:
            pass
        raise

def _extract_public_ipv4(text: str) -> str:
    """Extract the first valid globally routable IPv4 address (rejecting RFC1918/CGNAT/FakeIP)."""
    fakeip_net = ipaddress.IPv4Network("198.18.0.0/15")
    for m in re.finditer(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", str(text or "")):
        try:
            addr = ipaddress.IPv4Address(m.group(1))
            if addr.is_global and addr not in fakeip_net:
                return str(addr)
        except ValueError:
            continue
    return ""

def detect_direct_public_ip(force_refresh: bool = False) -> dict:
    """Probe the appliance's direct broadband public IPv4 via domestic direct echo endpoints (cached 5m)."""
    now = time.time()
    with gw_telemetry._TRAFFIC_LOCK:
        if not force_refresh and _PUBLIC_IP_CACHE["ip"] and (now - _PUBLIC_IP_CACHE["ts"]) < _PUBLIC_IP_TTL:
            return dict(_PUBLIC_IP_CACHE)

    found_ip = ""
    found_src = ""
    for src_name, url in DIRECT_PUBLIC_IP_ENDPOINTS:
        try:
            txt = _fetch_url_direct_ipv4(url, timeout_s=3.0)
            ip_s = _extract_public_ipv4(txt)
            if ip_s:
                found_ip = ip_s
                found_src = src_name
                break
        except Exception:
            continue

    with gw_telemetry._TRAFFIC_LOCK:
        if found_ip:
            _PUBLIC_IP_CACHE["ip"] = found_ip
            _PUBLIC_IP_CACHE["source"] = found_src
            _PUBLIC_IP_CACHE["ts"] = now
            return dict(_PUBLIC_IP_CACHE)
        return dict(_PUBLIC_IP_CACHE)

def _build_ss_share_uri(cfg: dict, host_override: str = "", public_ip: str = "") -> str:
    host = str(host_override or cfg.get("public_host") or public_ip or _detect_primary_lan_ip() or "<HOST_IP>").strip()
    method = str(cfg.get("method") or "aes-128-gcm")
    pwd = str(cfg.get("password") or "")
    port = int(cfg.get("port") or 8388)
    remark = urllib.parse.quote(str(cfg.get("remark") or "Appliance-SS"), safe="")
    if method in SS_SHARE_SIP022_KEY_LEN:
        userinfo = f"{urllib.parse.quote(method, safe='')}:{urllib.parse.quote(pwd, safe='')}"
    else:
        userinfo = base64.urlsafe_b64encode(f"{method}:{pwd}".encode("utf-8")).decode("ascii").rstrip("=")
    host_fmt = f"[{host}]" if (":" in host and not host.startswith("[")) else host
    return f"ss://{userinfo}@{host_fmt}:{port}#{remark}"

def _kick_client_connections(ip_or_cidr: str, active_eng: str) -> int:
    """Immediately disconnect live connections from a newly blacklisted client IP/CIDR via Clash API."""
    if active_eng not in ("sing-box", "sing-box-ebpf"):
        return 0
    try:
        target_net = ipaddress.ip_network(ip_or_cidr, strict=False)
    except ValueError:
        return 0
    prof = gw_profile.load_gateway_profile("sing-box")
    base = gw_telemetry._api_base_url(prof)
    kicked = 0
    try:
        cd = gw_telemetry._http_json(f"{base}/connections", timeout=2.5)
        for c in (cd.get("connections") or []):
            meta = c.get("metadata") or {}
            src = _clean_peer_ip(meta.get("sourceIP") or "")
            cid = str(c.get("id") or "").strip()
            if not src or not cid:
                continue
            try:
                if ipaddress.ip_address(src) in target_net:
                    req = urllib.request.Request(f"{base}/connections/{urllib.parse.quote(cid, safe='')}", method="DELETE")
                    with urllib.request.urlopen(req, timeout=2.0):
                        pass
                    kicked += 1
            except Exception:
                pass
    except Exception:
        pass
    return kicked

def get_ss_share_overview(refresh_ip: bool = False) -> dict:
    cfg = load_ss_share_config()
    st = metrics_logs_mgr.read_proxy_status()
    active_eng = st.get("active_engine") or "none"
    port = int(cfg["port"])
    pub_info = detect_direct_public_ip(force_refresh=refresh_ip)
    pub_ip = str(pub_info.get("ip") or "")

    # 1. Kernel TCP stack fingerprint via `ss -tin`
    tcp_fps = {}
    if cfg["enabled"] and st.get("running"):
        r_ss = gw_common._run(["ss", "-tin", "state", "established", "sport", "=", f":{port}"], timeout=5)
        if r_ss.returncode == 0:
            tcp_fps = _parse_ss_tin_output(r_ss.stdout)

    # 2. Application-layer live connections (Clash API for sing-box/sing-box-ebpf, Mirage GUI API for mirage-rs)
    clients_map = {}
    for ip_s, fp in tcp_fps.items():
        clients_map[ip_s] = {
            "ip": ip_s,
            "active_conns": fp["tcp_sockets"],
            "tcp_sockets": fp["tcp_sockets"],
            "protocols": {"tcp"},
            "sniffed_protocols": set(),
            "hosts": [],
            "chains": set(),
            "users": set(),
            "upload": fp["bytes_received"],
            "download": fp["bytes_sent"],
            "tcp_fp": fp,
            "first_seen": "",
            "_ss_seed_only": True,
        }

    if cfg["enabled"] and st.get("running") and active_eng in ("sing-box", "sing-box-ebpf"):
        try:
            prof = gw_profile.load_gateway_profile("sing-box")
            base = gw_telemetry._api_base_url(prof)
            cd = gw_telemetry._http_json(f"{base}/connections", timeout=2.5)
            for c in (cd.get("connections") or []):
                meta = c.get("metadata") or {}
                inb_name = str(meta.get("inboundName") or meta.get("inbound") or "").lower()
                inb_type = str(meta.get("type") or "").lower()
                inb_port = str(meta.get("inboundPort") or "")
                if "ss-share" not in inb_name and inb_type != "shadowsocks" and inb_port != str(port):
                    continue
                src_ip = _clean_peer_ip(meta.get("sourceIP") or "")
                if not src_ip:
                    continue
                rec = clients_map.setdefault(src_ip, {
                    "ip": src_ip, "active_conns": 0, "tcp_sockets": 0,
                    "protocols": set(), "sniffed_protocols": set(), "hosts": [],
                    "chains": set(), "users": set(), "upload": 0, "download": 0,
                    "tcp_fp": tcp_fps.get(src_ip) or {}, "first_seen": "",
                    "_ss_seed_only": False,
                })
                # Prefer live Clash API counts & byte totals over raw ss socket byte counters
                if rec.pop("_ss_seed_only", False):
                    rec["active_conns"] = 0
                    rec["upload"] = 0
                    rec["download"] = 0
                rec["active_conns"] += 1
                rec["upload"] += int(c.get("upload") or 0)
                rec["download"] += int(c.get("download") or 0)
                net_p = str(meta.get("network") or "").lower()
                if net_p:
                    rec["protocols"].add(net_p)
                sp = str(meta.get("sniffedProtocol") or meta.get("protocol") or "").lower()
                if sp:
                    rec["sniffed_protocols"].add(sp)
                host = str(meta.get("host") or meta.get("destinationIP") or "").strip()
                if host and host not in rec["hosts"] and len(rec["hosts"]) < 8:
                    rec["hosts"].append(host)
                for ch in (c.get("chains") or []):
                    if ch:
                        rec["chains"].add(str(ch))
                usr = str(meta.get("authUser") or meta.get("user") or "").strip()
                if usr:
                    rec["users"].add(usr)
                st_t = str(c.get("start") or "")
                if st_t and (not rec["first_seen"] or st_t < rec["first_seen"]):
                    rec["first_seen"] = st_t
        except Exception:
            pass
    elif cfg["enabled"] and st.get("running") and active_eng == "mirage-rs":
        try:
            prof = gw_profile.load_gateway_profile("mirage-rs")
            base = gw_telemetry._api_base_url(prof)
            cd = gw_telemetry._http_json(f"{base}/api/connections", timeout=2.5)
            for c in (cd.get("connections") or []):
                inb = str(c.get("inbound") or c.get("inbound_tag") or "").lower()
                if inb and "ss-share" not in inb and "shadowsocks" not in inb:
                    continue
                src_ip = _clean_peer_ip(c.get("source") or c.get("client_ip") or c.get("src_ip") or "")
                if not src_ip:
                    continue
                rec = clients_map.setdefault(src_ip, {
                    "ip": src_ip, "active_conns": 0, "tcp_sockets": 0,
                    "protocols": set(), "sniffed_protocols": set(), "hosts": [],
                    "chains": set(), "users": set(), "upload": 0, "download": 0,
                    "tcp_fp": tcp_fps.get(src_ip) or {}, "first_seen": "",
                    "_ss_seed_only": False,
                })
                if rec.pop("_ss_seed_only", False):
                    rec["active_conns"] = 0
                    rec["upload"] = 0
                    rec["download"] = 0
                rec["active_conns"] += 1
                rec["upload"] += int(c.get("upload") or c.get("tx_bytes") or 0)
                rec["download"] += int(c.get("download") or c.get("rx_bytes") or 0)
                host = str(c.get("host") or c.get("dst") or c.get("target") or "").strip()
                if host and host not in rec["hosts"] and len(rec["hosts"]) < 8:
                    rec["hosts"].append(host)
        except Exception:
            pass

    clients_out = []
    for ip_s, rec in sorted(clients_map.items(), key=lambda kv: (kv[1]["active_conns"], kv[1]["download"]), reverse=True):
        fp = rec.get("tcp_fp") or {}
        fp_parts = []
        if fp.get("mss"):
            fp_parts.append(f"MSS:{fp['mss']}")
        if fp.get("wscale"):
            fp_parts.append(f"WS:{fp['wscale']}")
        if fp.get("rtt_ms") is not None:
            fp_parts.append(f"RTT:{fp['rtt_ms']}ms")
        if fp.get("cc"):
            fp_parts.append(fp["cc"])
        clients_out.append({
            "ip": ip_s,
            "active_conns": rec["active_conns"],
            "protocols": sorted(rec["protocols"] | rec["sniffed_protocols"]),
            "hosts": rec["hosts"],
            "chains": sorted(rec["chains"]),
            "users": sorted(rec["users"]),
            "upload": rec["upload"],
            "download": rec["download"],
            "tcp_fp_text": " · ".join(fp_parts),
            "client_clue": _infer_passive_client_clue(fp, rec["hosts"]),
            "first_seen": rec["first_seen"],
        })

    compat_warning = ""
    if cfg["enabled"] and active_eng == "mirage-rs" and cfg["method"] not in SS_SHARE_UNIVERSAL_METHODS:
        compat_warning = (
            f"Current active engine is mirage-rs, whose shadowsocks inbound supports only "
            f"{', '.join(SS_SHARE_UNIVERSAL_METHODS)} (not SIP022 '{cfg['method']}')."
        )

    return {
        "ok": True,
        "config": cfg,
        "share_uri": _build_ss_share_uri(cfg, public_ip=pub_ip),
        "public_ip": pub_ip,
        "public_ip_source": str(pub_info.get("source") or ""),
        "detected_ip": _detect_primary_lan_ip(),
        "active_engine": active_eng,
        "engine_running": bool(st.get("running")),
        "compat_warning": compat_warning,
        "clients": clients_out,
        "guard_blocked": _read_ss_guard_blocked(),
    }

def update_ss_share_config(payload: dict, apply_live: bool = True) -> dict:
    with gw_common._config_lock():
        cur = load_ss_share_config()
        merged = dict(cur)
        for k in ("enabled", "listen", "port", "method", "password", "remark", "public_host"):
            if k in payload:
                merged[k] = payload[k]

        try:
            port = int(merged.get("port") or 8388)
        except (TypeError, ValueError) as exc:
            raise ValueError("Invalid Shadowsocks share port.") from exc
        if port < 1 or port > 65535:
            raise ValueError("Port must be between 1 and 65535.")
        if port in SS_SHARE_RESERVED_PORTS:
            raise ValueError(f"Port {port} is reserved by appliance services (22/53/179/7893/8080/9090/12345).")
        merged["port"] = port

        method = str(merged.get("method") or "aes-128-gcm").strip()
        if method not in SS_SHARE_ALL_METHODS:
            raise ValueError(f"Unsupported encryption method '{method}'.")
        merged["method"] = method

        pwd = str(merged.get("password") or "").strip()
        if merged.get("enabled") and not pwd:
            raise ValueError("Password is required when Shadowsocks sharing is enabled.")
        if merged.get("enabled") and method in SS_SHARE_SIP022_KEY_LEN:
            req_len = SS_SHARE_SIP022_KEY_LEN[method]
            try:
                raw_k = base64.b64decode(pwd, validate=True)
            except Exception as exc:
                raise ValueError(f"SIP022 method '{method}' requires a standard Base64-encoded {req_len}-byte key.") from exc
            if len(raw_k) != req_len:
                raise ValueError(f"SIP022 method '{method}' requires exactly {req_len} bytes after Base64 decode (got {len(raw_k)} bytes).")
        merged["password"] = pwd

        st = metrics_logs_mgr.read_proxy_status()
        active_eng = st.get("active_engine") or "none"
        if merged.get("enabled") and active_eng == "mirage-rs" and method not in SS_SHARE_UNIVERSAL_METHODS:
            raise ValueError(
                f"Active engine mirage-rs only supports SIP004 inbound ciphers ({', '.join(SS_SHARE_UNIVERSAL_METHODS)}). "
                "Switch cipher or use sing-box for SIP022."
            )

        saved = _save_ss_share_file(merged)
    sync_ss_blacklist_nft(saved)

    fw_msg = ""
    if apply_live and shutil.which("nft"):
        try:
            import fw_rules
            fw_res = fw_rules.sync_ss_share_firewall()
            if fw_res.get("applied"):
                fw_msg = " Updated appliance_fw."
        except Exception as exc:
            fw_msg = f" (Warning: appliance_fw sync failed: {exc})"

    reloaded_msg = ""
    if apply_live and st.get("running") and active_eng in ("sing-box", "sing-box-ebpf", "mirage-rs"):
        prof = gw_profile.load_gateway_profile(active_eng)
        gw_profile.apply_gateway_profile(prof, engine=active_eng, activate=True)
        reloaded_msg = f" Recompiled and restarted {active_eng}."

    ov = get_ss_share_overview()
    ov["message"] = (
        f"Shadowsocks sharing {'enabled on :' + str(saved['port']) if saved['enabled'] else 'disabled'}.{fw_msg}{reloaded_msg}"
    )
    return ov

def ban_ss_share_client(ip: str, reason: str = "") -> dict:
    norm_ip, ver = _normalize_ban_target(ip)
    with gw_common._config_lock():
        cfg = load_ss_share_config()
        bl = list(cfg.get("blacklist") or [])
        now_s = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        clean_reason = str(reason or "").strip()[:120]
        if not any(b.get("ip") == norm_ip for b in bl):
            bl.append({"ip": norm_ip, "family": ver, "reason": clean_reason, "added_at": now_s})
        cfg["blacklist"] = bl
        saved = _save_ss_share_file(cfg)
    sync_ss_blacklist_nft(saved)

    st = metrics_logs_mgr.read_proxy_status()
    kicked = _kick_client_connections(norm_ip, st.get("active_engine") or "none")
    ov = get_ss_share_overview()
    ov["kicked"] = kicked
    ov["message"] = f"Blacklisted {norm_ip}" + (f" and disconnected {kicked} active connection(s)." if kicked else ".")
    return ov

def unban_ss_share_client(ip: str) -> dict:
    norm_ip, _ = _normalize_ban_target(ip)
    with gw_common._config_lock():
        cfg = load_ss_share_config()
        before = len(cfg.get("blacklist") or [])
        cfg["blacklist"] = [b for b in (cfg.get("blacklist") or []) if b.get("ip") != norm_ip]
        if len(cfg["blacklist"]) == before:
            raise ValueError(f"'{norm_ip}' is not in the blacklist.")
        saved = _save_ss_share_file(cfg)
    sync_ss_blacklist_nft(saved)
    ov = get_ss_share_overview()
    ov["message"] = f"Removed {norm_ip} from Shadowsocks blacklist."
    return ov
