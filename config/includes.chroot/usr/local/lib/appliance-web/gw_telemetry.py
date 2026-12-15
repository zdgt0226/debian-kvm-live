"""
Live proxy telemetry: connection/node aggregation, HTTP & TCPing delay probing (ephemeral sing-box / mirage-rs), node selection hot-switch.
"""

import concurrent.futures
import ipaddress
import json
import os
import re
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import gw_common
import gw_binaries
import gw_profile
import gw_proxy
import metrics_logs_mgr
import sb_common
import sb_compile


_TRAFFIC_LOCK = threading.Lock()

_CONN_SEEN = {}     # conn_id -> (up, down, tags)

_NODE_TOTALS = {}   # tag -> {"upload": int, "download": int}

_LAST_DELAYS = {}   # tag -> {"delay_ms": int|None, "status": "ok"|"timeout"|"err", "tested_at": float, "mode": str}

_GROUP_BEST = {}    # group_tag -> {"node": str, "delay_ms": int|None, "status": "ok"|"timeout", "tested_at": float}

DEVICES_FILE = Path("/etc/appliance/devices.json")

def _api_base_url(profile: dict) -> str:
    listen = str((profile.get("misc") or {}).get("api_listen") or "127.0.0.1:9090").strip()
    if listen.startswith(":"):
        listen = "127.0.0.1" + listen
    elif listen.startswith("0.0.0.0:"):
        listen = "127.0.0.1:" + listen.split(":", 1)[1]
    return f"http://{listen}"

def _conn_int(val) -> int:
    """Coerce a counter field to a non-negative int (0 on anything else)."""
    try:
        v = int(val)
    except (TypeError, ValueError):
        return 0
    return v if v > 0 else 0

def _normalize_device_key(key: str) -> str:
    """Normalize a device key to a lowercase MAC (aa:bb:cc:dd:ee:ff) or a canonical
    IPv4/IPv6 address string; '' when the key is neither."""
    s = str(key or "").strip().lower()
    if not s:
        return ""
    if re.match(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$", s):
        return s
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return ""

def load_device_aliases() -> dict:
    """Load the /etc/appliance/devices.json alias map; safe empty defaults on any error."""
    doc = {"schema_version": 1, "aliases": {}}
    try:
        raw = json.loads(DEVICES_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return doc
    if not isinstance(raw, dict) or not isinstance(raw.get("aliases"), dict):
        return doc
    for k, v in raw["aliases"].items():
        nk = _normalize_device_key(k)
        if not nk or not isinstance(v, dict):
            continue
        doc["aliases"][nk] = {
            "alias": str(v.get("alias") or "")[:64],
            "note": str(v.get("note") or "")[:128],
        }
    return doc

def save_device_alias(key: str, alias: str = "", note: str = "") -> dict:
    """Persist one LAN device alias (atomic tmp write + os.replace); a blank
    alias AND note deletes the key. Raises ValueError for keys that are neither
    a MAC address nor an IPv4/IPv6 address. Returns the full saved document."""
    nk = _normalize_device_key(key)
    if not nk:
        raise ValueError("Invalid device key: expected a MAC address (aa:bb:cc:dd:ee:ff) or an IPv4/IPv6 address")
    doc = load_device_aliases()
    a = str(alias or "").strip()[:64]
    n = str(note or "").strip()[:128]
    if not a and not n:
        doc["aliases"].pop(nk, None)
    else:
        doc["aliases"][nk] = {"alias": a, "note": n}
    DEVICES_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = DEVICES_FILE.with_name(DEVICES_FILE.name + ".tmp")
    with gw_common._config_lock():
        tmp.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.chmod(tmp, 0o644)
        os.replace(tmp, DEVICES_FILE)
    return doc

def _read_kernel_neighbors() -> list:
    """Parse `ip -j neigh show` into [{ip, mac, iface, state}]; [] on any failure
    (non-Linux, missing iproute2, timeout or unparseable output)."""
    try:
        r = gw_common._run(["ip", "-j", "neigh", "show"], timeout=3)
    except Exception:
        return []
    if getattr(r, "returncode", 1) != 0:
        return []
    try:
        items = json.loads(r.stdout or "[]")
    except ValueError:
        return []
    out = []
    if not isinstance(items, list):
        return []
    for it in items:
        if not isinstance(it, dict):
            continue
        ip = str(it.get("ip") or it.get("dst") or "").strip()
        mac = str(it.get("lladdr") or "").strip().lower()
        if not ip or not mac:
            continue
        raw_state = it.get("state")
        state_str = (
            ",".join(str(x).strip() for x in raw_state if str(x).strip())
            if isinstance(raw_state, list) else str(raw_state or "").strip()
        )
        out.append({
            "ip": ip,
            "mac": mac,
            "iface": str(it.get("dev") or it.get("ifname") or "").strip(),
            "state": state_str,
        })
    return out

def _fetch_engine_connections(active_eng: str, base: str) -> list:
    """Best-effort live connection list from the running engine's local API
    (Clash /connections for sing-box, /api/connections for mirage-rs which
    does not implement it -> safe empty fallback). Never raises."""
    if active_eng in ("sing-box", "sing-box-ebpf"):
        path = "/connections"
    elif active_eng == "mirage-rs":
        path = "/api/connections"
    else:
        return []
    try:
        data = _http_json(f"{base}{path}", timeout=2.5)
    except Exception:
        return []
    conns = data.get("connections") if isinstance(data, dict) else None
    return conns if isinstance(conns, list) else []

def get_live_connections(engine: str = "", q: str = "", outbound: str = "", source_ip: str = "", limit: int = 200) -> dict:
    """Live per-connection view enriched with kernel-neighbor MAC -> device aliases.

    Filters: ``q`` (case-insensitive substring over host/dst_ip/source_ip/
    device_alias/rule/chains), ``outbound`` (membership in chains), ``source_ip``
    (exact match). Results sort by upload+download descending and are capped at
    ``limit`` (clamped to 1..500)."""
    st = metrics_logs_mgr.read_proxy_status()
    active_eng = str(st.get("active_engine") or "none")
    prof_eng = "mirage-rs" if (str(engine or "").strip() == "mirage-rs"
                               or (not str(engine or "").strip() and active_eng == "mirage-rs")) else "sing-box"
    prof = gw_profile.load_gateway_profile(prof_eng)
    base = _api_base_url(prof)
    raw_conns = _fetch_engine_connections(active_eng, base) if st.get("running") else []

    mac_of_ip = {}
    for n in _read_kernel_neighbors():
        mac_of_ip.setdefault(str(n.get("ip") or ""), str(n.get("mac") or ""))
    aliases = load_device_aliases()["aliases"]

    def _alias_for(src_ip: str) -> str:
        # First the source IP itself, then its neighbor-table MAC.
        for k in (str(src_ip or "").strip(), mac_of_ip.get(str(src_ip or "").strip(), "")):
            if not k:
                continue
            rec = aliases.get(k)
            if isinstance(rec, dict) and str(rec.get("alias") or "").strip():
                return str(rec["alias"]).strip()
        return ""

    q_l = str(q or "").strip().lower()
    ob_f = str(outbound or "").strip()
    sip_f = str(source_ip or "").strip()
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        limit = 200
    limit = max(1, min(500, limit))

    all_conns = []
    outbounds_seen = set()
    sources_seen = set()
    for c in raw_conns:
        if not isinstance(c, dict):
            continue
        meta = c.get("metadata") if isinstance(c.get("metadata"), dict) else {}
        chains = [str(x) for x in (c.get("chains") or []) if str(x).strip()]
        src_ip = str(meta.get("source_ip") or meta.get("sourceIP") or "").strip()
        rec = {
            "id": str(c.get("id") or ""),
            "source_ip": src_ip,
            "source_port": _conn_int(meta.get("source_port") or meta.get("sourcePort")),
            "host": str(meta.get("host") or "").strip(),
            "dst_ip": str(meta.get("destination_ip") or meta.get("destinationIP") or "").strip(),
            "dst_port": _conn_int(meta.get("destination_port") or meta.get("destinationPort")),
            "network": str(meta.get("network") or "").strip().lower(),
            "rule": str(meta.get("rule") or "").strip(),
            "rule_payload": str(meta.get("rulePayload") or meta.get("rule_payload") or "").strip(),
            "chains": chains,
            "outbound": chains[-1] if chains else "",
            "node": chains[0] if chains else "",
            "upload": _conn_int(c.get("upload")),
            "download": _conn_int(c.get("download")),
            "start": str(c.get("start") or ""),
            "device_alias": _alias_for(src_ip),
        }
        all_conns.append(rec)
        outbounds_seen.update(chains)
        if src_ip:
            sources_seen.add(src_ip)

    filtered = []
    for rec in all_conns:
        if sip_f and rec["source_ip"] != sip_f:
            continue
        if ob_f and ob_f not in rec["chains"]:
            continue
        if q_l:
            hay = " ".join(
                [rec["host"], rec["dst_ip"], rec["source_ip"], rec["device_alias"], rec["rule"]] + rec["chains"]
            ).lower()
            if q_l not in hay:
                continue
        filtered.append(rec)

    filtered.sort(key=lambda r: (r["upload"] + r["download"]), reverse=True)
    return {
        "running": bool(st.get("running")),
        "engine": active_eng,
        "total_count": len(all_conns),
        "filtered_count": len(filtered),
        "upload_total": sum(r["upload"] for r in filtered),
        "download_total": sum(r["download"] for r in filtered),
        "outbounds": sorted(outbounds_seen),
        "sources": sorted(sources_seen),
        "connections": filtered[:limit],
    }

def close_connections(conn_id: str = "", group_tag: str = "", source_ip: str = "",
                      close_all: bool = False, engine: str = "") -> dict:
    """Close live connections via the engine's local API (sing-box/sing-box-ebpf).

    ``close_all`` -> DELETE /connections; ``conn_id`` -> DELETE /connections/<id>;
    ``group_tag``/``source_ip`` -> match current connections (both conditions must
    hold when both are given) and DELETE each id. Stopped or unsupported engines
    (mirage-rs) are safe no-ops returning closed=0."""
    result = {"ok": True, "closed": 0, "errors": []}
    st = metrics_logs_mgr.read_proxy_status()
    active_eng = str(st.get("active_engine") or "none")
    if not st.get("running") or active_eng not in ("sing-box", "sing-box-ebpf"):
        return result
    prof_eng = "mirage-rs" if (str(engine or "").strip() == "mirage-rs"
                               or (not str(engine or "").strip() and active_eng == "mirage-rs")) else "sing-box"
    prof = gw_profile.load_gateway_profile(prof_eng)
    base = _api_base_url(prof)
    cid = str(conn_id or "").strip()
    gtag = str(group_tag or "").strip()
    sip = str(source_ip or "").strip()
    try:
        if close_all:
            result["closed"] = len([c for c in _fetch_engine_connections(active_eng, base)
                                    if isinstance(c, dict) and str(c.get("id") or "").strip()])
            _http_json(f"{base}/connections", method="DELETE", timeout=5.0)
            return result
        if cid:
            _http_json(f"{base}/connections/{urllib.parse.quote(cid, safe='')}", method="DELETE", timeout=4.0)
            result["closed"] = 1
            return result
        if not gtag and not sip:
            return result
        targets = []
        for c in _fetch_engine_connections(active_eng, base):
            if not isinstance(c, dict):
                continue
            tcid = str(c.get("id") or "").strip()
            if not tcid:
                continue
            if gtag and gtag not in [str(x) for x in (c.get("chains") or []) if str(x).strip()]:
                continue
            if sip:
                meta = c.get("metadata") if isinstance(c.get("metadata"), dict) else {}
                if str(meta.get("source_ip") or meta.get("sourceIP") or "").strip() != sip:
                    continue
            targets.append(tcid)
        for tcid in targets:
            try:
                _http_json(f"{base}/connections/{urllib.parse.quote(tcid, safe='')}", method="DELETE", timeout=4.0)
                result["closed"] += 1
            except Exception as exc:
                result["errors"].append(f"{tcid}: {str(exc)[:120]}")
    except Exception as exc:
        result["errors"].append(str(exc)[:200])
    return result

def list_lan_devices(engine: str = "") -> dict:
    """LAN device roster: kernel neighbors + live per-source-IP connection aggregates
    (active_conns/upload/download/top_domains) + saved device aliases (including
    alias keys not yet seen in the neighbor table)."""
    st = metrics_logs_mgr.read_proxy_status()
    active_eng = str(st.get("active_engine") or "none")
    prof_eng = "mirage-rs" if (str(engine or "").strip() == "mirage-rs"
                               or (not str(engine or "").strip() and active_eng == "mirage-rs")) else "sing-box"
    per_src = {}
    if st.get("running") and active_eng in ("sing-box", "sing-box-ebpf"):
        prof = gw_profile.load_gateway_profile(prof_eng)
        base = _api_base_url(prof)
        for c in _fetch_engine_connections(active_eng, base):
            if not isinstance(c, dict):
                continue
            meta = c.get("metadata") if isinstance(c.get("metadata"), dict) else {}
            src = str(meta.get("source_ip") or meta.get("sourceIP") or "").strip()
            if not src:
                continue
            rec = per_src.setdefault(src, {"active_conns": 0, "upload": 0, "download": 0, "domain_counts": {}})
            rec["active_conns"] += 1
            rec["upload"] += _conn_int(c.get("upload"))
            rec["download"] += _conn_int(c.get("download"))
            host = str(meta.get("host") or "").strip()
            if host:
                rec["domain_counts"][host] = rec["domain_counts"].get(host, 0) + 1

    neigh = _read_kernel_neighbors()
    mac_of_ip = {}
    for n in neigh:
        mac_of_ip.setdefault(str(n.get("ip") or ""), str(n.get("mac") or ""))
    aliases = load_device_aliases()["aliases"]

    def _top_domains(counts: dict) -> list:
        return sorted(counts, key=lambda d: (-counts[d], d))[:3]

    devices = []
    seen = set()
    for n in neigh:
        ip = str(n.get("ip") or "").strip()
        if not ip or ip in seen:
            continue
        seen.add(ip)
        rec = per_src.get(ip) or {"active_conns": 0, "upload": 0, "download": 0, "domain_counts": {}}
        arec = aliases.get(ip) or {}
        devices.append({
            "ip": ip,
            "mac": str(n.get("mac") or ""),
            "iface": str(n.get("iface") or ""),
            "state": str(n.get("state") or ""),
            "alias": str(arec.get("alias") or ""),
            "note": str(arec.get("note") or ""),
            "active_conns": rec["active_conns"],
            "upload": rec["upload"],
            "download": rec["download"],
            "top_domains": _top_domains(rec["domain_counts"]),
        })
    for src, rec in per_src.items():
        if src in seen:
            continue
        seen.add(src)
        arec = aliases.get(src) or {}
        devices.append({
            "ip": src,
            "mac": mac_of_ip.get(src, ""),
            "iface": "",
            "state": "",
            "alias": str(arec.get("alias") or ""),
            "note": str(arec.get("note") or ""),
            "active_conns": rec["active_conns"],
            "upload": rec["upload"],
            "download": rec["download"],
            "top_domains": _top_domains(rec["domain_counts"]),
        })
    for key, arec in aliases.items():
        if key in seen:
            continue
        seen.add(key)
        arec = arec if isinstance(arec, dict) else {}
        is_mac = bool(re.match(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$", key))
        devices.append({
            "ip": "" if is_mac else key,
            "mac": key if is_mac else "",
            "iface": "",
            "state": "",
            "alias": str(arec.get("alias") or ""),
            "note": str(arec.get("note") or ""),
            "active_conns": 0,
            "upload": 0,
            "download": 0,
            "top_domains": [],
        })

    devices.sort(key=lambda d: (0 if d["active_conns"] > 0 else 1,
                                -(d["upload"] + d["download"]), d["ip"]))
    return {"devices": devices, "aliases": aliases}

def _http_json(url: str, method: str = "GET", body=None, timeout: float = 4.0):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(2 * 1024 * 1024).decode("utf-8", errors="replace")
        return json.loads(raw) if raw.strip() else {}

def _accumulate_singbox_connections(conns: list):
    """Incrementally aggregate per-outbound upload/download bytes in RAM from Clash API /connections."""
    with _TRAFFIC_LOCK:
        active_ids = set()
        for c in conns or []:
            cid = str(c.get("id") or "")
            if not cid:
                continue
            active_ids.add(cid)
            up = int(c.get("upload") or 0)
            down = int(c.get("download") or 0)
            chains = [str(x) for x in (c.get("chains") or []) if x]
            prev_up, prev_down, _ = _CONN_SEEN.get(cid, (0, 0, chains))
            du = max(0, up - prev_up)
            dd = max(0, down - prev_down)
            _CONN_SEEN[cid] = (up, down, chains)
            for tag in chains:
                rec = _NODE_TOTALS.setdefault(tag, {"upload": 0, "download": 0})
                rec["upload"] += du
                rec["download"] += dd
        # Prune closed connection IDs so RAM stays bounded
        for stale in list(_CONN_SEEN.keys()):
            if stale not in active_ids:
                _CONN_SEEN.pop(stale, None)
        return {k: dict(v) for k, v in _NODE_TOTALS.items()}

def get_proxy_telemetry(engine: str = "") -> dict:
    st = metrics_logs_mgr.read_proxy_status()
    active_eng = st.get("active_engine") or "none"
    prof_eng = "mirage-rs" if (engine == "mirage-rs" or (not engine and active_eng == "mirage-rs")) else "sing-box"
    prof = gw_profile.load_gateway_profile(prof_eng)
    base = _api_base_url(prof)
    nft_cnts = metrics_logs_mgr.read_nft_counters()
    tproxy_cnt = nft_cnts.get("appliance_proxy.tproxy_redirected") or {"packets": 0, "bytes": 0}
    if active_eng == "sing-box-ebpf" and gw_common.SB_EBPF_HELPER.is_file():
        rs = gw_common._run([str(gw_common.SB_EBPF_HELPER), "stats"], timeout=4)
        if rs.returncode == 0 and rs.stdout.strip():
            try:
                es = json.loads(rs.stdout)
                tproxy_cnt = {"packets": int(es.get("packets") or 0), "bytes": int(es.get("bytes") or 0)}
            except Exception:
                pass

    sel_tag = (prof.get("groups") or {}).get("selector_tag") or "proxy"
    ut_tags = [g["tag"] for g in (prof.get("urltest_groups") or []) if g.get("tag")]
    url_tag = ut_tags[0] if ut_tags else ((prof.get("groups") or {}).get("urltest_tag") or "auto")
    nodes_info = {}
    group_now = {}
    selected_now = ""
    urltest_now = ""
    active_conns = 0
    total_up = 0
    total_down = 0

    if st.get("running") and active_eng in ("sing-box", "sing-box-ebpf"):
        try:
            px = _http_json(f"{base}/proxies", timeout=2.5).get("proxies") or {}
            if sel_tag in px:
                selected_now = str(px[sel_tag].get("now") or "")
            if url_tag in px:
                urltest_now = str(px[url_tag].get("now") or "")
            for ut in ut_tags:
                if ut in px and px[ut].get("now"):
                    group_now[ut] = str(px[ut]["now"])
            for tag, pinfo in px.items():
                hist = pinfo.get("history") or []
                last_d = hist[-1].get("delay") if hist else None
                nodes_info[tag] = {
                    "alive": bool(pinfo.get("alive", last_d is not None and last_d > 0)),
                    "delay_ms": int(last_d) if (isinstance(last_d, (int, float)) and last_d > 0) else None,
                    "now": str(pinfo.get("now") or ""),
                    "upload": 0,
                    "download": 0,
                }
        except Exception:
            pass
        try:
            cd = _http_json(f"{base}/connections", timeout=2.5)
            conns = cd.get("connections") or []
            active_conns = len(conns)
            total_up = int(cd.get("uploadTotal") or 0)
            total_down = int(cd.get("downloadTotal") or 0)
            totals = _accumulate_singbox_connections(conns)
            for tag, tr in totals.items():
                rec = nodes_info.setdefault(tag, {"alive": True, "delay_ms": None, "now": "", "upload": 0, "download": 0})
                rec["upload"] = tr["upload"]
                rec["download"] = tr["download"]
        except Exception:
            pass
    elif st.get("running") and active_eng == "mirage-rs":
        try:
            mp = _http_json(f"{base}/api/proxies", timeout=2.5)
            for grp_item in (mp.get("groups") or []):
                gtag = grp_item.get("tag") or ""
                gnow = str(grp_item.get("now") or grp_item.get("selected") or "")
                if gtag == sel_tag:
                    selected_now = gnow
                if gtag == url_tag:
                    urltest_now = gnow
                if gtag and gnow:
                    group_now[gtag] = gnow
                for mem in (grp_item.get("members") or grp_item.get("nodes") or []):
                    if isinstance(mem, dict) and mem.get("tag"):
                        nodes_info[mem["tag"]] = {
                            "alive": bool(mem.get("healthy", True)),
                            "delay_ms": mem.get("rtt_ms") or mem.get("delay_ms"),
                            "now": "",
                            "upload": int(mem.get("tx_bytes") or 0),
                            "download": int(mem.get("rx_bytes") or 0),
                        }
        except Exception:
            pass
        try:
            ov = _http_json(f"{base}/api/overview", timeout=2.5)
            active_conns = int(ov.get("active_connections") or 0)
            total_up = int(ov.get("tx_bytes") or ov.get("upload_bytes") or 0)
            total_down = int(ov.get("rx_bytes") or ov.get("download_bytes") or 0)
        except Exception:
            pass

    # Merge any recent manual TCPing/HTTP test results & group fastest results from RAM cache
    group_best = {}
    with _TRAFFIC_LOCK:
        for tag, cached in _LAST_DELAYS.items():
            rec = nodes_info.setdefault(tag, {"alive": False, "delay_ms": None, "now": "", "upload": 0, "download": 0})
            if rec["delay_ms"] is None and cached.get("delay_ms") is not None:
                rec["delay_ms"] = cached["delay_ms"]
            if cached.get("mode"):
                rec["delay_mode"] = cached["mode"]
            if cached.get("status"):
                rec["test_status"] = cached["status"]
                if not st.get("running"):
                    rec["alive"] = cached["status"] == "ok"
        for gtag, gb in _GROUP_BEST.items():
            group_best[gtag] = dict(gb)
            if gtag not in group_now and gb.get("node"):
                group_now[gtag] = gb["node"]
            if gtag == url_tag and not urltest_now and gb.get("node"):
                urltest_now = gb["node"]

    return {
        "running": bool(st.get("running")),
        "active_engine": active_eng,
        "rss_mb": st.get("rss_mb", 0.0),
        "selected_now": selected_now,
        "urltest_now": urltest_now,
        "group_now": group_now,
        "group_best": group_best,
        "active_conns": active_conns,
        "total_upload": total_up,
        "total_download": total_down,
        "nft_tproxy": tproxy_cnt,
        "nodes": nodes_info,
    }

def _tcping_ms(host: str, port: int, timeout_s: float = 3.0):
    if not host or not port:
        return None
    t0 = time.monotonic()
    try:
        with socket.create_connection((host, int(port)), timeout=timeout_s):
            return max(1, int((time.monotonic() - t0) * 1000))
    except OSError:
        return None

def _alloc_free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])

def _build_ephemeral_probe_config(probe_nodes: list, all_nodes: list, port: int, version_str: str = "") -> dict:
    """Build a minimal loopback-only sing-box config (inbounds: []) for real end-to-end Clash API delay tests."""
    ver = sb_common._parse_version_tuple(version_str)
    is_112 = (ver >= (1, 12, 0)) if ver != (0, 0, 0) else True

    all_by_tag = {
        str(n.get("tag") or "").strip(): n
        for n in (all_nodes or [])
        if isinstance(n, dict) and n.get("tag")
    }
    outbounds = []
    endpoints = []
    added_tags = set()

    def _add_node_with_detours(node: dict, depth: int = 0):
        if depth > 4 or not isinstance(node, dict):
            return
        tag = str(node.get("tag") or "").strip()
        nt = str(node.get("type") or "").lower()
        if not tag or tag in added_tags or nt not in sb_compile.SINGBOX_SUPPORTED_NODE_TYPES:
            return
        det = str(node.get("detour") or "").strip()
        if det and det not in added_tags and det in all_by_tag:
            _add_node_with_detours(all_by_tag[det], depth + 1)
        added_tags.add(tag)
        clean = sb_compile._clean_outbound_node(node)
        if nt == "wireguard" and is_112:
            endpoints.append(sb_compile._wireguard_node_to_endpoint(clean))
        else:
            outbounds.append(clean)

    for n in probe_nodes or []:
        _add_node_with_detours(n)
    outbounds.append({"type": "direct", "tag": "direct"})

    if is_112:
        dns_obj = {
            "servers": [{"type": "udp", "tag": "dns-local", "server": "223.5.5.5", "server_port": 53}],
            "final": "dns-local",
        }
        route_obj = {"default_domain_resolver": "dns-local", "final": "direct"}
    else:
        dns_obj = {
            "servers": [{"tag": "dns-local", "address": "223.5.5.5", "detour": "direct"}],
            "final": "dns-local",
        }
        route_obj = {"final": "direct"}

    cfg = {
        "log": {"level": "error"},
        "dns": dns_obj,
        "inbounds": [],
        "outbounds": outbounds,
        "route": route_obj,
        "experimental": {
            "clash_api": {
                "external_controller": f"127.0.0.1:{port}",
            }
        },
    }
    if endpoints:
        cfg["endpoints"] = endpoints
    return cfg

def _probe_clash_delay_detail(base_url: str, tag: str, test_url: str, timeout_ms: int) -> tuple:
    """Clash API delay test returning (delay_ms, reason).

    reason is "" on a valid positive delay; otherwise one of:
      "http_404"      -> HTTPError 404 (tag/group unknown)
      "http_<code>"   -> any other HTTPError (e.g. "http_502", "http_504")
      "conn_refused"  -> URLError wrapping ConnectionRefusedError (ECONNREFUSED)
      "timeout"       -> TimeoutError / socket.timeout / timed out
      "bad_delay"     -> HTTP 200 JSON without a positive numeric delay
      "error"         -> any other exception
    """
    timeout_s = timeout_ms / 1000.0
    q = urllib.parse.urlencode({"timeout": str(timeout_ms), "url": test_url})
    try:
        res = _http_json(f"{base_url}/proxies/{urllib.parse.quote(tag, safe='')}/delay?{q}", timeout=timeout_s + 1.5)
        delay = res.get("delay") if isinstance(res, dict) else None
        if isinstance(delay, (int, float)) and not isinstance(delay, bool) and delay > 0:
            return int(delay), ""
        return None, "bad_delay"
    except urllib.error.HTTPError as exc:
        code = _safe_code(getattr(exc, "code", 0))
        if code == 404:
            return None, "http_404"
        return None, f"http_{code}"
    except urllib.error.URLError as exc:
        reason = exc.reason
        if isinstance(reason, ConnectionRefusedError) or "refused" in str(reason).lower():
            return None, "conn_refused"
        if isinstance(reason, (TimeoutError, socket.timeout)) or "timed out" in str(reason).lower():
            return None, "timeout"
        return None, "error"
    except (TimeoutError, socket.timeout):
        return None, "timeout"
    except Exception:
        return None, "error"

def _safe_code(val) -> int:
    try:
        return int(val)
    except (TypeError, ValueError):
        return 0

def _probe_clash_delay(base_url: str, tag: str, test_url: str, timeout_ms: int):
    return _probe_clash_delay_detail(base_url, tag, test_url, timeout_ms)[0]

def _probe_via_ephemeral_singbox(probe_nodes: list, all_nodes: list, test_url: str, timeout_ms: int,
                                 on_progress=None) -> tuple:
    """Spawn a temporary loopback-only sing-box process to execute REAL HTTP/TLS/Reality/AnyTLS delay tests.

    ``on_progress(done, total, tag, delay_ms, method)`` is invoked (best effort,
    exceptions swallowed) as each tag's probe completes, with method="http_ephemeral".
    """
    sb_bin = gw_binaries.resolve_engine_bin("sing-box")
    if not sb_bin.is_file():
        return {}, "sing-box binary not installed"
    bin_info = gw_binaries.get_binary_info("sing-box")
    port = _alloc_free_loopback_port()
    cfg = _build_ephemeral_probe_config(probe_nodes, all_nodes, port, bin_info.get("version") or "")
    tmp_path = None
    proc = None
    delays = {}
    err_msg = ""
    try:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", prefix="sb-probe-", delete=False, encoding="utf-8") as tf:
            json.dump(cfg, tf, ensure_ascii=False)
            tmp_path = tf.name
        proc = subprocess.Popen(
            [str(sb_bin), "run", "-c", tmp_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        # Wait up to 3s for Clash API loopback listener to come up
        ready = False
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                err_msg = (proc.stderr.read() if proc.stderr else "").strip()[:240]
                break
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.12):
                    ready = True
                    break
            except OSError:
                time.sleep(0.06)
        if ready:
            ephem_base = f"http://127.0.0.1:{port}"
            tags = [str(n.get("tag") or "").strip() for n in probe_nodes if n.get("tag")]

            def _do_tag(tg: str):
                return tg, _probe_clash_delay(ephem_base, tg, test_url, timeout_ms)

            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
                futs = {ex.submit(_do_tag, tg): tg for tg in tags}
                total = len(futs)
                done = 0
                for fut in concurrent.futures.as_completed(futs):
                    tg = futs[fut]
                    try:
                        _tg, ms = fut.result()
                    except Exception:
                        ms = None
                    delays[tg] = ms
                    done += 1
                    if callable(on_progress):
                        try:
                            on_progress(done, total, tg, ms, "http_ephemeral")
                        except Exception:
                            pass
        elif not err_msg:
            err_msg = "ephemeral sing-box probe listener timed out"
    except Exception as exc:
        err_msg = str(exc)[:240]
    finally:
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=1)
                except Exception:
                    pass
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
    return delays, err_msg

def _probe_via_ephemeral_mirage(nodes: list, test_url: str, timeout_ms: int) -> dict:
    """Run real Mirage-rs handshake + auth + HTTP probe using `mirage-rs test -c <tmp>`."""
    if not gw_binaries.MIRAGE_BIN.is_file() or not nodes:
        return {}
    clean_nodes = []
    for n in nodes:
        if str(n.get("type") or "").lower() != "mirage":
            continue
        c = sb_compile._clean_outbound_node(n)
        c.setdefault("pool_size", 4)
        clean_nodes.append(c)
    if not clean_nodes:
        return {}
    cfg = {
        "schema_version": 1,
        "inbounds": [{"type": "mixed", "tag": "dummy-in", "listen": "127.0.0.1", "port": 19999}],
        "outbounds": clean_nodes + [{"type": "direct", "tag": "direct"}],
        "routing": {"default_outbound": clean_nodes[0]["tag"], "rules": []},
    }
    probe_url = test_url.replace("https://", "http://", 1) if test_url.startswith("https://") else test_url
    if not probe_url.startswith("http://"):
        probe_url = "http://www.gstatic.com/generate_204"
    timeout_s = max(2, min(15, int(round(timeout_ms / 1000.0))))
    out = {}
    fd, tmp_path = tempfile.mkstemp(prefix="mirage-probe-", suffix=".json", dir="/tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(cfg, f)
        for c in clean_nodes:
            tg = c["tag"]
            r = gw_common._run(
                [str(gw_binaries.MIRAGE_BIN), "test", "-c", tmp_path, "--tag", tg, "--timeout", str(timeout_s), "--probe-url", probe_url],
                timeout=timeout_s + 8,
            )
            txt = (r.stdout or "") + "\n" + (r.stderr or "")
            m = re.search(r"(\d+(?:\.\d+)?)\s*ms", txt, re.I)
            if r.returncode == 0 and m:
                out[tg] = max(1, int(round(float(m.group(1)))))
            else:
                out[tg] = None
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
    return out

def test_nodes_delay(nodes: list, mode: str = "http", test_url: str = "https://www.gstatic.com/generate_204", timeout_ms: int = 4000, group_tag: str = "", engine: str = "") -> dict:
    prof_eng = "mirage-rs" if str(engine or "").strip() == "mirage-rs" else "sing-box"
    prof = gw_profile.load_gateway_profile(prof_eng)
    st = metrics_logs_mgr.read_proxy_status()
    active_eng = st.get("active_engine") or "none"
    base = _api_base_url(prof)
    timeout_ms = max(1000, min(10000, int(timeout_ms or 4000)))
    timeout_s = timeout_ms / 1000.0
    req_nodes = [n for n in (nodes or []) if isinstance(n, dict)]
    sb_installed = gw_binaries.resolve_engine_bin("sing-box").is_file()
    mr_installed = gw_binaries.MIRAGE_BIN.is_file()

    # Check which tags are currently loaded in the running Clash API AND match the live compiled config
    live_tags = set()
    live_cfg_by_tag = {}
    if mode == "http" and st.get("running") and active_eng in ("sing-box", "sing-box-ebpf") and prof_eng != "mirage-rs":
        try:
            px = _http_json(f"{base}/proxies", timeout=1.5)
            if isinstance(px.get("proxies"), dict):
                live_tags = set(px["proxies"].keys())
        except Exception:
            live_tags = set()
        if live_tags and gw_proxy.SINGBOX_CONF.is_file():
            try:
                live_doc = json.loads(gw_proxy.SINGBOX_CONF.read_text(encoding="utf-8"))
                for ob in live_doc.get("outbounds") or []:
                    if isinstance(ob, dict) and ob.get("tag"):
                        live_cfg_by_tag[str(ob["tag"])] = ob
            except Exception:
                live_cfg_by_tag = {}

    live_http_nodes = []
    ephem_http_nodes = []
    mirage_probe_nodes = []
    tcping_nodes = []
    for n in req_nodes:
        tag = str(n.get("tag") or "").strip()
        nt = str(n.get("type") or "").lower()
        clean_n = sb_compile._clean_outbound_node(n)
        matches_live = bool(tag and tag in live_tags and (not live_cfg_by_tag or live_cfg_by_tag.get(tag) == clean_n))
        if mode == "http" and nt == "mirage" and tag and mr_installed:
            mirage_probe_nodes.append(n)
        elif mode == "http" and matches_live:
            live_http_nodes.append(n)
        elif mode == "http" and tag and sb_installed and nt in sb_compile.SINGBOX_SUPPORTED_NODE_TYPES and nt != "shadowtls":
            ephem_http_nodes.append(n)
        else:
            tcping_nodes.append(n)

    result_by_tag = {}
    probe_error = ""

    # 0. Native Mirage-rs handshake + HTTP probe
    if mirage_probe_nodes:
        mr_delays = _probe_via_ephemeral_mirage(mirage_probe_nodes, test_url, timeout_ms)
        for n in mirage_probe_nodes:
            tg = str(n.get("tag") or "").strip()
            result_by_tag[tg] = (mr_delays.get(tg), "mirage")

    # 1. Live Clash API HTTP probe (already loaded in running sing-box)
    if live_http_nodes:
        def _probe_live(node: dict):
            tg = str(node.get("tag") or "").strip()
            ms = _probe_clash_delay(base, tg, test_url, timeout_ms)
            return tg, ms

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
            for tg, ms in ex.map(_probe_live, live_http_nodes):
                result_by_tag[tg] = (ms, "http")

    # 2. Ephemeral loopback-only sing-box HTTP probe (engine stopped or newly imported/edited nodes)
    if ephem_http_nodes:
        all_nodes = list(prof.get("nodes") or []) + req_nodes
        ephem_delays, probe_error = _probe_via_ephemeral_singbox(ephem_http_nodes, all_nodes, test_url, timeout_ms)
        for n in ephem_http_nodes:
            tg = str(n.get("tag") or "").strip()
            result_by_tag[tg] = (ephem_delays.get(tg), "http")

    # 3. Raw TCPing (only when mode == "tcping", mirage-only, shadowtls underlay, or sing-box not installed)
    if tcping_nodes:
        def _probe_tcp(node: dict):
            tg = str(node.get("tag") or "").strip()
            srv = str(node.get("server") or "").strip()
            port = int(node.get("server_port") or 0)
            if not srv and node.get("endpoint") and ":" in str(node["endpoint"]):
                ep_h, ep_p = str(node["endpoint"]).rsplit(":", 1)
                srv = ep_h.strip("[]")
                port = int(ep_p) if ep_p.isdigit() else 0
            return tg, _tcping_ms(srv, port, timeout_s=timeout_s)

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
            for tg, ms in ex.map(_probe_tcp, tcping_nodes):
                result_by_tag[tg] = (ms, "tcping")

    results = []
    now_ts = time.time()
    for n in req_nodes:
        tag = str(n.get("tag") or "").strip()
        delay, used_mode = result_by_tag.get(tag, (None, "tcping"))
        status = "ok" if delay is not None else "timeout"
        entry = {"tag": tag, "delay_ms": delay, "status": status, "mode": used_mode, "tested_at": now_ts}
        if tag:
            with _TRAFFIC_LOCK:
                _LAST_DELAYS[tag] = entry
        results.append(entry)

    best_entry = None
    for e in results:
        if e["status"] == "ok" and isinstance(e["delay_ms"], int) and e["delay_ms"] > 0:
            if best_entry is None or e["delay_ms"] < best_entry["delay_ms"]:
                best_entry = e

    gtag_clean = str(group_tag or "").strip()
    if gtag_clean:
        with _TRAFFIC_LOCK:
            _GROUP_BEST[gtag_clean] = {
                "node": best_entry["tag"] if best_entry else "",
                "delay_ms": best_entry["delay_ms"] if best_entry else None,
                "status": "ok" if best_entry else "timeout",
                "tested_at": now_ts,
            }

    overall_mode = "mirage" if (mirage_probe_nodes and not live_http_nodes and not ephem_http_nodes) else ("http" if (live_http_nodes or ephem_http_nodes) else "tcping")
    if ephem_http_nodes and not live_http_nodes:
        overall_mode = "http (ephemeral)"
    resp = {
        "ok": True,
        "mode": overall_mode,
        "results": results,
        "best_node": best_entry["tag"] if best_entry else "",
        "best_delay_ms": best_entry["delay_ms"] if best_entry else None,
    }
    if probe_error:
        resp["warning"] = probe_error
    return resp

def select_proxy_node(group_tag: str, node_tag: str, engine: str = "", close_conns: bool = False) -> dict:
    st = metrics_logs_mgr.read_proxy_status()
    active_eng = st.get("active_engine") or "none"
    prof_eng = "mirage-rs" if (engine == "mirage-rs" or (not engine and active_eng == "mirage-rs")) else "sing-box"
    prof = gw_profile.load_gateway_profile(prof_eng)
    base = _api_base_url(prof)
    gtag = str(group_tag or (prof.get("groups") or {}).get("selector_tag") or "proxy").strip()
    ntag = str(node_tag or "").strip()
    if not ntag:
        raise ValueError("Node tag is required.")

    live_switched = False
    if st.get("running") and active_eng in ("sing-box", "sing-box-ebpf") and prof_eng != "mirage-rs":
        try:
            _http_json(f"{base}/proxies/{urllib.parse.quote(gtag, safe='')}", method="PUT", body={"name": ntag}, timeout=3.0)
            live_switched = True
        except Exception as exc:
            raise RuntimeError(f"Clash API switch failed: {exc}") from exc
    elif st.get("running") and active_eng == "mirage-rs" and prof_eng == "mirage-rs":
        try:
            _http_json(f"{base}/api/proxies/select", method="POST", body={"group": gtag, "selected": ntag}, timeout=3.0)
            live_switched = True
        except Exception as exc:
            raise RuntimeError(f"Mirage-rs API switch failed: {exc}") from exc

    prof["groups"]["selector_default"] = ntag
    gw_profile.save_gateway_profile(prof, engine=prof_eng)
    result = {
        "ok": True,
        "group": gtag,
        "selected": ntag,
        "live_switched": live_switched,
        "message": f"Switched '{gtag}' -> '{ntag}'" + (" (live hot-switch)." if live_switched else " (saved default for next start)."),
    }
    if close_conns:
        # Best effort: drop connections stuck on the old node so the switch takes
        # effect immediately. Failures here must never break the node switch.
        try:
            result["closed_connections"] = _conn_int(close_connections(group_tag=gtag, engine=engine).get("closed"))
        except Exception:
            result["closed_connections"] = 0
    return result
