#!/usr/bin/env python3
"""
Unified Dual-Engine Proxy Profile (IR), Share-Link / Subscription Parser & JSON Compiler.
Compiles a single 5-layer top-to-bottom Gateway Profile (/etc/appliance/proxy/profile.json) into:
  - sing-box config.json (auto-adapting 1.10 / 1.11 / 1.12+ / 1.14+ schemas)
  - Mirage-rs config.json (schema_version: 1, matching /opt/Mirage-rs/install.sh)
Zero external dependencies (Python stdlib only).
"""

import base64
import copy
import ipaddress
import json
import re
import urllib.error
import urllib.parse
import urllib.request

MAX_SUB_BYTES = 4 * 1024 * 1024  # 4 MiB safety cap for subscription fetch
SUPPORTED_ENGINES = ("sing-box", "sing-box-ebpf", "mirage-rs")
MIRAGE_SUPPORTED_NODE_TYPES = {"mirage", "pyreality", "shadowsocks", "wireguard"}
SINGBOX_SUPPORTED_NODE_TYPES = {
    "vless", "vmess", "trojan", "shadowsocks", "hysteria2", "hysteria",
    "tuic", "anytls", "shadowtls", "naive", "wireguard", "ssh", "socks", "http",
}

REGION_PRESETS = {
    "hk": r"HK|Hong\s*Kong|香港|🇭🇰",
    "tw": r"TW|Taiwan|台湾|臺灣|台北|新北|🇹🇼",
    "jp": r"JP|Japan|日本|东京|東京|大阪|埼玉|🇯🇵",
    "sg": r"SG|Singapore|新加坡|狮城|獅城|🇸🇬",
    "us": r"US|USA|United\s*States|美国|美國|洛杉矶|硅谷|圣何塞|西雅图|纽约|🇺🇸",
    "kr": r"KR|Korea|韩国|韓國|首尔|首爾|🇰🇷",
    "uk": r"UK|GB|Britain|United\s*Kingdom|英国|英國|伦敦|倫敦|🇬🇧",
    "de": r"DE|Germany|德国|德國|法兰克福|法蘭克福|🇩🇪",
}


def _b64_decode_text(s: str) -> str:
    raw = str(s or "").strip().replace("-", "+").replace("_", "/")
    pad = (-len(raw)) % 4
    if pad:
        raw += "=" * pad
    return base64.b64decode(raw).decode("utf-8", errors="replace")


def _parse_version_tuple(ver: str) -> tuple:
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", str(ver or ""))
    if not m:
        return (1, 12, 0)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


# ==================== TRANSPARENT GATEWAY PROFILE (LOCKED INBOUNDS/MISC) ====================

def default_gateway_profile(engine: str = "sing-box") -> dict:
    return {
        "schema_version": 2,
        "engine": engine if engine in SUPPORTED_ENGINES else "sing-box",
        "transparent": {
            "lan_dns_enabled": False,
            "lan_iface": "br-lan",
            "proxy_local": False,
            "auto_tproxy_nft": True,
            "ebpf_clean_fw": True,
        },
        "inbounds": [
            {
                "kind": "tproxy",
                "tag": "tproxy-in",
                "listen": "::",
                "port": 7893,
                "interface": "br-lan",
                "proxy_local": False,
                "dns_hijack": True,
                "tcp_fast_open": True,
                "enabled": True,
            },
            {
                "kind": "dns",
                "tag": "dns-in",
                "listen": "0.0.0.0",
                "port": 53,
                "enabled": False,
            },
        ],
        "dns": {
            "direct_servers": ["223.5.5.5", "114.114.114.114"],
            "remote_server": "1.1.1.1",
            "remote_type": "https",
            "strategy": "prefer_ipv4",
            "fakeip_enabled": False,
            "fakeip_range": "198.18.0.0/15",
            "mirror_route_rules": True,
            "auto_classify": True,
            "cache_enabled": True,
            "rules": [],
        },
        "subscriptions": [],
        "groups": {
            "selector_tag": "proxy",
            "selector_default": "auto",
            "urltest_tag": "auto",
            "urltest_mode": "http",
            "urltest_url": "https://www.gstatic.com/generate_204",
            "urltest_interval": "5m",
            "urltest_tolerance": 50,
        },
        "urltest_groups": [
            {
                "tag": "auto",
                "match_mode": "manual",
                "pattern": "",
                "exclude": "",
                "manual_nodes": [],
                "mode": "http",
                "url": "https://www.gstatic.com/generate_204",
                "interval": "5m",
                "tolerance": 50,
            }
        ],
        "nodes": [],
        "route": {
            "final": "proxy",
            "default_mark": "",
            "auto_detect_interface": True,
            "rules": [
                {"kind": "route", "ip_is_private": True, "outbound": "direct", "enabled": True},
            ],
            "rule_sets": [],
        },
        "misc": {
            "log_level": "info",
            "api_enabled": True,
            "api_listen": "127.0.0.1:9090",
            "cache_path": "/etc/appliance/proxy/dynamic/cache.db",
            "ebpf_mode": "auto",
            "udp_mux": True,
            "tcp_fast_open": True,
            "geodata_dir": "/etc/appliance/proxy/dynamic/geosite",
        },
    }


def _normalize_urltest_groups(raw_groups, legacy_grp: dict, selector_tag: str) -> list:
    out = []
    seen = {"direct", "block", selector_tag}
    src = raw_groups if isinstance(raw_groups, list) and len(raw_groups) > 0 else [
        {
            "tag": str((legacy_grp or {}).get("urltest_tag") or "auto").strip() or "auto",
            "match_mode": "manual",
            "pattern": "",
            "exclude": "",
            "manual_nodes": [],
            "mode": str((legacy_grp or {}).get("urltest_mode") or "http"),
            "url": str((legacy_grp or {}).get("urltest_url") or "https://www.gstatic.com/generate_204"),
            "interval": str((legacy_grp or {}).get("urltest_interval") or "5m"),
            "tolerance": int((legacy_grp or {}).get("urltest_tolerance") or 50),
        }
    ]
    for idx, g in enumerate(src):
        if not isinstance(g, dict):
            continue
        base_tag = str(g.get("tag") or f"auto-{idx + 1}").strip()[:48] or f"auto-{idx + 1}"
        tag = base_tag
        seq = 2
        while tag in seen:
            tag = f"{base_tag}-{seq}"
            seq += 1
        seen.add(tag)
        mm = str(g.get("match_mode") or "all").strip().lower()
        if mm not in ("all", "region", "keyword", "regex", "manual"):
            mm = "all"
        mode = str(g.get("mode") or "http").strip().lower()
        if mode not in ("http", "tcping"):
            mode = "http"
        manual_raw = g.get("manual_nodes") if isinstance(g.get("manual_nodes"), list) else []
        manual_nodes = []
        seen_m = set()
        for mn in manual_raw:
            ms = str(mn or "").strip()
            if ms and ms not in seen_m:
                seen_m.add(ms)
                manual_nodes.append(ms)
        out.append({
            "tag": tag,
            "match_mode": mm,
            "pattern": str(g.get("pattern") or "").strip(),
            "exclude": str(g.get("exclude") or "").strip(),
            "manual_nodes": manual_nodes,
            "mode": mode,
            "url": str(g.get("url") or "https://www.gstatic.com/generate_204").strip() or "https://www.gstatic.com/generate_204",
            "interval": str(g.get("interval") or "5m").strip() or "5m",
            "tolerance": max(0, int(g.get("tolerance") if g.get("tolerance") is not None else 50)),
        })
    if not out:
        out.append({
            "tag": "auto", "match_mode": "manual", "pattern": "", "exclude": "", "manual_nodes": [],
            "mode": "http", "url": "https://www.gstatic.com/generate_204", "interval": "5m", "tolerance": 50,
        })
    return out


def default_mirage_profile() -> dict:
    """Dedicated Mirage-rs eBPF profile stored separately in /etc/appliance/proxy/mirage-rs/profile.json."""
    p = default_gateway_profile("mirage-rs")
    p["dns"]["remote_server"] = "8.8.8.8"
    p["dns"]["remote_type"] = "udp"
    p["dns"]["fakeip_enabled"] = True
    p["dns"]["auto_classify"] = True
    p["inbounds"][0]["port"] = 12345
    p["route"]["rules"] = [
        {"kind": "route", "ip_is_private": True, "outbound": "direct", "enabled": True},
        {"kind": "route", "geosite": ["cn"], "geoip": ["cn"], "outbound": "direct", "enabled": True},
    ]
    return p


def match_urltest_group_nodes(group: dict, nodes: list, allowed_group_tags=None) -> list:
    """Resolve matching node/group tags for a custom urltest group (all / region / keyword / regex / manual + exclude)."""
    mm = str(group.get("match_mode") or "all").lower()
    self_tag = str(group.get("tag") or "").strip()
    if mm == "manual":
        avail = {
            str(n.get("tag") or "")
            for n in (nodes or [])
            if n.get("tag") and n.get("enabled") is not False and str(n.get("type") or "").lower() != "shadowtls"
        }
        if allowed_group_tags:
            for gt in allowed_group_tags:
                gts = str(gt or "").strip()
                if gts and gts != self_tag:
                    avail.add(gts)
        chosen = []
        seen_c = set()
        for t in (group.get("manual_nodes") or []):
            ts = str(t or "").strip()
            if ts and ts in avail and ts not in seen_c:
                seen_c.add(ts)
                chosen.append(ts)
        return chosen

    pat = str(group.get("pattern") or "").strip()
    excl = str(group.get("exclude") or "").strip()

    excl_re = None
    excl_kws = []
    if excl:
        try:
            excl_re = re.compile(excl, re.I)
        except re.error:
            excl_kws = [k.strip().lower() for k in excl.split(",") if k.strip()]

    inc_re = None
    inc_kws = []
    if mm == "region" and pat:
        # Allow preset code (e.g. "hk") or direct regex string
        rx = REGION_PRESETS.get(pat.lower(), pat)
        try:
            inc_re = re.compile(rx, re.I)
        except re.error:
            inc_kws = [pat.lower()]
    elif mm == "regex" and pat:
        try:
            inc_re = re.compile(pat, re.I)
        except re.error:
            return []
    elif mm == "keyword" and pat:
        inc_kws = [k.strip().lower() for k in re.split(r"[,，|]+", pat) if k.strip()]

    matched = []
    for n in nodes or []:
        tag = str(n.get("tag") or "")
        if not tag or n.get("enabled") is False:
            continue
        if str(n.get("type") or "").lower() == "shadowtls":
            continue
        if mm == "all" and n.get("in_urltest") is not True:
            continue
        if excl_re and excl_re.search(tag):
            continue
        if excl_kws and any(k in tag.lower() for k in excl_kws):
            continue
        if mm == "all":
            matched.append(tag)
        elif inc_re is not None:
            if inc_re.search(tag):
                matched.append(tag)
        elif inc_kws:
            tl = tag.lower()
            if any(k in tl for k in inc_kws):
                matched.append(tag)
    return matched


def _normalize_fakeip_cidr(raw: str, default: str = "198.18.0.0/15") -> str:
    txt = str(raw or "").strip()
    if not txt:
        return default
    try:
        net = ipaddress.IPv4Network(txt, strict=False)
        return f"{net.network_address}/{net.prefixlen}"
    except ValueError:
        return default


def normalize_gateway_profile(raw: dict) -> dict:
    base = default_gateway_profile()
    if not isinstance(raw, dict):
        return base
    out = copy.deepcopy(base)
    raw_eng = str(raw.get("engine") or "").strip()
    if raw_eng == "mirage-singbox":
        raw_eng = "sing-box-ebpf"
    if raw_eng in SUPPORTED_ENGINES:
        out["engine"] = raw_eng

    # Transparent mode settings (migrate legacy inbounds[] if transparent block absent)
    if isinstance(raw.get("transparent"), dict):
        out["transparent"].update(raw["transparent"])
    elif isinstance(raw.get("inbounds"), list):
        for ib in raw["inbounds"]:
            if not isinstance(ib, dict):
                continue
            k = str(ib.get("kind") or ib.get("type") or "").lower()
            if k == "dns" and ib.get("enabled") is True:
                out["transparent"]["lan_dns_enabled"] = True
            elif k in ("tproxy", "transparent"):
                if ib.get("interface"):
                    out["transparent"]["lan_iface"] = str(ib["interface"]).strip()
                if "proxy_local" in ib:
                    out["transparent"]["proxy_local"] = bool(ib["proxy_local"])

    lan_iface = str(out["transparent"].get("lan_iface") or "br-lan").strip() or "br-lan"
    lan_dns_on = bool(out["transparent"].get("lan_dns_enabled", False))
    proxy_local = bool(out["transparent"].get("proxy_local", False))
    auto_tproxy_nft = bool(out["transparent"].get("auto_tproxy_nft", True))
    ebpf_clean_fw = bool(out["transparent"].get("ebpf_clean_fw", True))
    out["transparent"] = {
        "lan_dns_enabled": lan_dns_on,
        "lan_iface": lan_iface,
        "proxy_local": proxy_local,
        "auto_tproxy_nft": auto_tproxy_nft,
        "ebpf_clean_fw": ebpf_clean_fw,
    }
    # Lock fixed transparent gateway inbounds so TPROXY 7893 & LAN DNS 53 never drift from nftables
    out["inbounds"] = [
        {
            "kind": "tproxy",
            "tag": "tproxy-in",
            "listen": "::",
            "port": 7893,
            "interface": lan_iface,
            "proxy_local": proxy_local,
            "dns_hijack": True,
            "tcp_fast_open": True,
            "enabled": True,
        },
        {
            "kind": "dns",
            "tag": "dns-in",
            "listen": "0.0.0.0",
            "port": 53,
            "enabled": lan_dns_on,
        },
    ]

    if isinstance(raw.get("dns"), dict):
        out["dns"].update(raw["dns"])
        if not isinstance(out["dns"].get("direct_servers"), list):
            out["dns"]["direct_servers"] = ["223.5.5.5"]
        if not isinstance(out["dns"].get("rules"), list):
            out["dns"]["rules"] = []
        out["dns"]["mirror_route_rules"] = bool(out["dns"].get("mirror_route_rules", True))
        out["dns"]["fakeip_range"] = _normalize_fakeip_cidr(out["dns"].get("fakeip_range"))

    if isinstance(raw.get("subscriptions"), list):
        subs = []
        seen_sub = set()
        for s in raw["subscriptions"]:
            if not isinstance(s, dict):
                continue
            sid = str(s.get("id") or "").strip()
            url = str(s.get("url") or "").strip()
            if not sid or not url or sid in seen_sub:
                continue
            seen_sub.add(sid)
            sched = str(s.get("update_schedule") or "manual").strip().lower()
            if sched not in ("manual", "daily", "weekly", "monthly"):
                sched = "manual"
            try:
                upd_ts = max(0, int(s.get("updated_ts") or 0))
            except (TypeError, ValueError):
                upd_ts = 0
            subs.append({
                "id": sid,
                "name": str(s.get("name") or sid).strip()[:64],
                "url": url,
                "update_schedule": sched,
                "updated_at": str(s.get("updated_at") or ""),
                "updated_ts": upd_ts,
                "node_count": int(s.get("node_count") or 0),
                "enabled": bool(s.get("enabled", True)),
            })
        out["subscriptions"] = subs

    if isinstance(raw.get("groups"), dict):
        out["groups"].update(raw["groups"])
    sel_tag = str(out["groups"].get("selector_tag") or "proxy").strip() or "proxy"
    out["urltest_groups"] = _normalize_urltest_groups(raw.get("urltest_groups"), out["groups"], sel_tag)
    # Keep legacy groups.urltest_* synced with first urltest group for backward compatibility
    first_ut = out["urltest_groups"][0]
    out["groups"]["urltest_tag"] = first_ut["tag"]
    out["groups"]["urltest_mode"] = first_ut["mode"]
    out["groups"]["urltest_url"] = first_ut["url"]
    out["groups"]["urltest_interval"] = first_ut["interval"]
    out["groups"]["urltest_tolerance"] = first_ut["tolerance"]

    reserved_tags = {"direct", "block", sel_tag} | {g["tag"] for g in out["urltest_groups"]}
    if isinstance(raw.get("nodes"), list):
        nodes = []
        seen = set()
        rename_map = {}
        for n in raw["nodes"]:
            if not isinstance(n, dict) or not n.get("type"):
                continue
            item = copy.deepcopy(n)
            base_tag = str(item.get("tag") or item.get("type") or "node").strip()
            tag = base_tag
            seq = 2
            while tag in seen or tag in reserved_tags:
                tag = f"{base_tag}-{seq}"
                seq += 1
            if tag != base_tag and base_tag not in rename_map:
                rename_map[base_tag] = tag
            item["tag"] = tag
            seen.add(tag)
            is_underlay = str(item.get("type") or "").lower() == "shadowtls"
            item["enabled"] = bool(item.get("enabled", True))
            item.setdefault("in_selector", not is_underlay)
            item.setdefault("in_urltest", False)
            nodes.append(item)
        if rename_map:
            for item in nodes:
                det = item.get("detour")
                if det and det in rename_map:
                    item["detour"] = rename_map[det]
        out["nodes"] = nodes
    if isinstance(raw.get("route"), dict):
        out["route"].update(raw["route"])
        if not isinstance(out["route"].get("rules"), list):
            out["route"]["rules"] = []
        if not isinstance(out["route"].get("rule_sets"), list):
            out["route"]["rule_sets"] = []
    # Lock appliance infrastructure misc settings (monitor API, Tier 2 cache, TFO)
    out["misc"] = copy.deepcopy(base["misc"])
    return out


def _clean_outbound_node(node: dict) -> dict:
    """Strip UI-only bookkeeping keys before writing to engine config.json."""
    skip = {"in_selector", "in_urltest", "enabled", "last_delay_ms", "last_status", "sub_id"}
    return {k: v for k, v in node.items() if k not in skip}


def _interval_to_seconds(val, default_sec: int = 300) -> int:
    s = str(val or "").strip().lower()
    if s.isdigit():
        return max(10, int(s))
    m = re.match(r"^(\d+)\s*([smh])$", s)
    if not m:
        return default_sec
    n = int(m.group(1))
    unit = m.group(2)
    return max(10, n * (1 if unit == "s" else (60 if unit == "m" else 3600)))


def _resolve_all_urltest_groups(urltest_groups: list, compat_nodes: list, fallback_first: list) -> tuple:
    """
    Resolve all urltest groups supporting nested/composite groups (e.g. `auto` containing `auto-hk` + `auto-jp` + nodes).
    Resolves leaf groups first, then composite groups referencing active child groups (cycle-safe).
    Returns: (resolved_pairs [(ug, members), ...], active_tags [str, ...], warnings [str, ...])
    """
    groups = list(urltest_groups or [])
    group_by_tag = {g["tag"]: g for g in groups if g.get("tag")}
    resolved_map = {}  # tag -> members list

    # Multi-pass fixed-point resolution so composite groups can reference any active child group regardless of order
    for _ in range(max(1, len(groups)) + 1):
        changed = False
        active_now = {t for t, mems in resolved_map.items() if mems}
        for g in groups:
            gtag = g["tag"]
            # Filter out any child tag that would create a cycle back to gtag
            safe_children = set()
            for cand in active_now:
                if cand == gtag:
                    continue
                # Walk cand's resolved members to verify gtag isn't reachable
                stack = [cand]
                visited = set()
                has_cycle = False
                while stack:
                    cur = stack.pop()
                    if cur == gtag:
                        has_cycle = True
                        break
                    if cur in visited:
                        continue
                    visited.add(cur)
                    for sub in resolved_map.get(cur, []):
                        if sub in group_by_tag:
                            stack.append(sub)
                if not has_cycle:
                    safe_children.add(cand)
            mems = match_urltest_group_nodes(g, compat_nodes, allowed_group_tags=safe_children)
            if resolved_map.get(gtag) != mems:
                resolved_map[gtag] = mems
                changed = True
        if not changed:
            break

    pairs = []
    active_tags = []
    warns = []
    for idx, g in enumerate(groups):
        gtag = g["tag"]
        mems = resolved_map.get(gtag) or []
        if not mems:
            if idx == 0:
                mems = list(fallback_first)
            else:
                warns.append(f"URLTest group '{gtag}' matched 0 enabled compatible nodes; skipped in compiled config.")
                continue
        pairs.append((g, mems))
        active_tags.append(gtag)
    return pairs, active_tags, warns


def _wireguard_node_to_endpoint(clean: dict) -> dict:
    """Convert unified wireguard node into sing-box 1.11+/1.14+ top-level endpoint schema."""
    if isinstance(clean.get("peers"), list) and clean.get("address"):
        return clean
    addr = clean.get("address") or clean.get("local_address") or ["10.0.0.2/32"]
    if isinstance(addr, str):
        addr = [a.strip() for a in addr.split(",") if a.strip()]
    ep = {
        "type": "wireguard",
        "tag": clean["tag"],
        "address": addr,
        "private_key": str(clean.get("private_key") or ""),
    }
    if clean.get("mtu"):
        ep["mtu"] = int(clean["mtu"])
    if clean.get("listen_port"):
        ep["listen_port"] = int(clean["listen_port"])
    if clean.get("system"):
        ep["system"] = bool(clean["system"])
    peer = {
        "address": str(clean.get("server") or ""),
        "port": int(clean.get("server_port") or 51820),
        "public_key": str(clean.get("peer_public_key") or ""),
        "allowed_ips": clean.get("allowed_ips") or ["0.0.0.0/0", "::/0"],
    }
    if clean.get("pre_shared_key"):
        peer["pre_shared_key"] = str(clean["pre_shared_key"])
    if clean.get("reserved"):
        peer["reserved"] = clean["reserved"]
    if peer["address"] and peer["public_key"]:
        ep["peers"] = [peer]
    return ep


def _parse_dns_server_spec(raw: str, default_type: str = "https") -> dict:
    """Parse IP, host:port, or scheme://host:port/path into {type, host, port, path, raw}."""
    s = str(raw or "").strip()
    dtype = str(default_type or "https").strip().lower()
    if "://" in s:
        u = urllib.parse.urlsplit(s)
        stype = u.scheme.lower() or dtype
        if stype in ("doh", "h3"):
            stype = "https"
        elif stype == "dot":
            stype = "tls"
        elif stype == "doq":
            stype = "quic"
        host = u.hostname or s
        port = u.port
        path = u.path if (u.path and u.path != "/") else ""
        if u.query and path:
            path = f"{path}?{u.query}"
        return {"type": stype, "host": host, "port": port, "path": path, "raw": s}

    # Handle bare host:port or [ipv6]:port (without matching bare IPv6 like 2001:4860:4860::8888)
    host = s
    port = None
    path = ""
    if "/" in s:
        hp, rest = s.split("/", 1)
        path = "/" + rest
    else:
        hp = s
    if hp.startswith("[") and "]:" in hp:
        h_part, p_part = hp[1:].split("]:", 1)
        if p_part.isdigit():
            host, port = h_part, int(p_part)
    elif hp.count(":") == 1:
        h_part, p_part = hp.split(":", 1)
        if p_part.isdigit():
            host, port = h_part, int(p_part)
    return {"type": dtype, "host": host, "port": port, "path": path, "raw": s}


# ==================== COMPILER 1: UNIFIED PROFILE -> SING-BOX JSON ====================

def compile_to_singbox(profile: dict, version_str: str = "", ss_share: dict = None) -> tuple:
    """Compile unified Gateway Profile into a validated sing-box JSON dict + warnings list."""
    p = normalize_gateway_profile(profile)
    ver = _parse_version_tuple(version_str)
    is_112 = ver >= (1, 12, 0)
    is_111 = ver >= (1, 11, 0)
    warnings = []

    grp = p["groups"]
    sel_tag = str(grp.get("selector_tag") or "proxy").strip()
    misc = p["misc"]
    dns_cfg = p["dns"]
    route_cfg = p["route"]

    # 1. Inbounds (locked TPROXY 7893 + optional LAN DNS 53; bind IPv4 0.0.0.0 in native eBPF mode for AF_INET bpf_sk_lookup)
    inbounds = []
    dns_in_tags = []
    is_ebpf = p["engine"] == "sing-box-ebpf"
    for ib in p["inbounds"]:
        if ib.get("enabled") is False:
            continue
        kind = str(ib.get("kind") or ib.get("type") or "tproxy").lower()
        tag = str(ib.get("tag") or f"{kind}-in").strip()
        listen = "0.0.0.0" if (kind in ("tproxy", "transparent") and is_ebpf) else str(ib.get("listen") or ("::" if kind == "tproxy" else "0.0.0.0")).strip()
        port = int(ib.get("port") or ib.get("listen_port") or (7893 if kind == "tproxy" else 53))
        if kind in ("tproxy", "transparent"):
            item = {"type": "tproxy", "tag": tag, "listen": listen, "listen_port": port}
            if ib.get("tcp_fast_open") or misc.get("tcp_fast_open"):
                item["tcp_fast_open"] = True
            if not is_111:
                item["sniff"] = True
                item["sniff_override_destination"] = True
            inbounds.append(item)
        elif kind == "dns":
            inbounds.append({"type": "direct", "tag": tag, "listen": listen, "listen_port": port})
            dns_in_tags.append(tag)
        elif kind in ("mixed", "socks", "http"):
            item = {"type": kind, "tag": tag, "listen": listen, "listen_port": port}
            if ib.get("username") and ib.get("password"):
                item["users"] = [{"username": str(ib["username"]), "password": str(ib["password"])}]
            inbounds.append(item)

    if isinstance(ss_share, dict) and ss_share.get("enabled"):
        ss_method = str(ss_share.get("method") or "aes-128-gcm").strip()
        ss_pwd = str(ss_share.get("password") or "").strip()
        ss_port = int(ss_share.get("port") or 8388)
        ss_listen = str(ss_share.get("listen") or "0.0.0.0").strip() or "0.0.0.0"
        if ss_pwd and 1 <= ss_port <= 65535:
            inbounds.append({
                "type": "shadowsocks",
                "tag": str(ss_share.get("tag") or "ss-share-in").strip() or "ss-share-in",
                "listen": ss_listen,
                "listen_port": ss_port,
                "method": ss_method,
                "password": ss_pwd,
            })

    # 2. Outbounds & Endpoints (Enabled nodes + custom/composite urltest groups + selector + direct)
    raw_compat_nodes = []
    compiled_nodes = []
    compiled_endpoints = []
    sel_members = []
    for n in p["nodes"]:
        if n.get("enabled") is False:
            continue
        nt = str(n.get("type") or "").lower()
        if nt not in SINGBOX_SUPPORTED_NODE_TYPES:
            warnings.append(f"Skipped node '{n.get('tag')}' (protocol '{nt}' is not supported by sing-box).")
            continue
        raw_compat_nodes.append(n)
        clean = _clean_outbound_node(n)
        if nt == "wireguard" and is_111:
            compiled_endpoints.append(_wireguard_node_to_endpoint(clean))
        else:
            compiled_nodes.append(clean)
        if n.get("in_selector", True) and nt != "shadowtls":
            sel_members.append(clean["tag"])

    ut_pairs, active_ut_tags, ut_warns = _resolve_all_urltest_groups(
        p.get("urltest_groups") or [], raw_compat_nodes, fallback_first=["direct"]
    )
    warnings.extend(ut_warns)
    urltest_objs = [
        {
            "type": "urltest",
            "tag": ug["tag"],
            "outbounds": members,
            "url": ug["url"],
            "interval": ug["interval"],
            "tolerance": int(ug.get("tolerance") or 50),
        }
        for ug, members in ut_pairs
    ]

    selector_outbounds = list(active_ut_tags) + [t for t in sel_members if t not in active_ut_tags]
    if "direct" not in selector_outbounds:
        selector_outbounds.append("direct")

    sel_default = str(grp.get("selector_default") or (active_ut_tags[0] if active_ut_tags else "direct")).strip()
    if sel_default not in selector_outbounds:
        sel_default = selector_outbounds[0]

    outbounds = [
        {
            "type": "selector",
            "tag": sel_tag,
            "outbounds": selector_outbounds,
            "default": sel_default,
        },
        *urltest_objs,
        *compiled_nodes,
        {"type": "direct", "tag": "direct"},
    ]
    if not is_111:
        outbounds.append({"type": "block", "tag": "block"})
        outbounds.append({"type": "dns", "tag": "dns-out"})

    valid_outbound_tags = {o["tag"] for o in outbounds} | {e["tag"] for e in compiled_endpoints}

    # 3. DNS (version-aware 1.12+/1.14+ vs <1.12; default server is NEVER fakeip, and optionally mirrors route rules)
    direct_srvs = [str(s).strip() for s in (dns_cfg.get("direct_servers") or ["223.5.5.5"]) if str(s).strip()]
    if not direct_srvs:
        direct_srvs = ["223.5.5.5"]
    remote_srv = str(dns_cfg.get("remote_server") or "1.1.1.1").strip()
    remote_type = str(dns_cfg.get("remote_type") or "https").strip().lower()
    if remote_type not in ("https", "tls", "udp", "tcp", "quic"):
        remote_type = "https"

    raw_final = str(route_cfg.get("final") or sel_tag).strip()
    final_is_block = raw_final in ("block", "__reject__", "__drop__")
    final_ob = sel_tag if (final_is_block and is_111) else (raw_final if raw_final in valid_outbound_tags else sel_tag)

    defined_rs_tags = {
        str(rs.get("tag") or "").strip()
        for rs in (route_cfg.get("rule_sets") or [])
        if isinstance(rs, dict) and str(rs.get("tag") or "").strip()
    }

    dns_servers = []
    dns_rules = []
    use_fakeip = bool(dns_cfg.get("fakeip_enabled"))
    mirror_route_dns = bool(dns_cfg.get("mirror_route_rules", True))
    if is_112:
        for idx, ds in enumerate(direct_srvs):
            dtag = "dns-local" if idx == 0 else f"dns-local-{idx + 1}"
            d_spec = _parse_dns_server_spec(ds, default_type="udp")
            d_obj = {"type": d_spec["type"] if d_spec["type"] in ("udp", "tcp", "https", "tls", "quic") else "udp", "tag": dtag, "server": d_spec["host"]}
            if d_spec["port"]:
                d_obj["server_port"] = d_spec["port"]
            if d_spec["path"] and d_obj["type"] == "https":
                d_obj["path"] = d_spec["path"]
            dns_servers.append(d_obj)
        r_spec = _parse_dns_server_spec(remote_srv, default_type=remote_type)
        r_eff_type = r_spec["type"] if r_spec["type"] in ("https", "tls", "udp", "tcp", "quic") else remote_type
        r_obj = {"type": r_eff_type, "tag": "dns-remote", "server": r_spec["host"], "detour": sel_tag}
        if r_spec["port"]:
            r_obj["server_port"] = r_spec["port"]
        if r_spec["path"] and r_eff_type == "https":
            r_obj["path"] = r_spec["path"]
        dns_servers.append(r_obj)
        if use_fakeip:
            dns_servers.append({
                "type": "fakeip",
                "tag": "dns-fakeip",
                "inet4_range": str(dns_cfg.get("fakeip_range") or "198.18.0.0/15"),
            })
    else:
        for idx, ds in enumerate(direct_srvs):
            dtag = "dns-local" if idx == 0 else f"dns-local-{idx + 1}"
            dns_servers.append({"tag": dtag, "address": ds, "detour": "direct"})
        r_addr = remote_srv if "://" in remote_srv else (f"https://{remote_srv}/dns-query" if remote_type == "https" else (f"{remote_type}://{remote_srv}" if remote_type != "udp" else remote_srv))
        dns_servers.append({"tag": "dns-remote", "address": r_addr, "detour": sel_tag})
        dns_rules.append({"outbound": "any", "server": "dns-local"})

    for dr in (dns_cfg.get("rules") or []):
        if isinstance(dr, dict):
            dns_rules.append(copy.deepcopy(dr))

    # Auto-mirror domain-capable routing rules into DNS rules (direct -> dns-local, reject -> reject, proxy -> fakeip/dns-remote)
    if mirror_route_dns:
        def _is_ip_only_rs(tag: str) -> bool:
            tl = tag.lower()
            return tl.startswith("geoip") or tl.endswith("-ip") or tl.endswith("_ip")

        for r in route_cfg.get("rules") or []:
            if not isinstance(r, dict) or r.get("enabled") is False:
                continue
            kind = str(r.get("kind") or r.get("action") or "route").lower()
            if kind in ("sniff", "hijack-dns"):
                continue
            d_item = {}
            for dmk in ("domain", "domain_suffix", "domain_keyword", "domain_regex"):
                v = r.get(dmk)
                if v is not None and v != "" and v != []:
                    d_item[dmk] = v if (not isinstance(v, list) or len(v) > 1) else v[0]
            rs_val = r.get("rule_set")
            if rs_val:
                rs_arr = rs_val if isinstance(rs_val, list) else [rs_val]
                dom_rs = [
                    str(t).strip()
                    for t in rs_arr
                    if str(t).strip() and str(t).strip() in defined_rs_tags and not _is_ip_only_rs(str(t).strip())
                ]
                if dom_rs:
                    d_item["rule_set"] = dom_rs if len(dom_rs) > 1 else dom_rs[0]
            if not d_item:
                continue
            is_rej = kind == "reject" or (kind == "route" and str(r.get("outbound") or "") in ("block", "__reject__", "__drop__"))
            if is_rej:
                if is_111:
                    d_item["action"] = "reject"
                    rm = str(r.get("reject_method") or ("drop" if str(r.get("outbound") or "") == "__drop__" else "")).strip().lower()
                    if rm == "drop":
                        d_item["method"] = "drop"
                    dns_rules.append(d_item)
                continue
            tgt = str(r.get("outbound") or sel_tag)
            if tgt == "direct":
                d_item["server"] = "dns-local"
                dns_rules.append(d_item)
            else:
                if is_112 and use_fakeip:
                    d_item["query_type"] = ["A", "AAAA"]
                    d_item["server"] = "dns-fakeip"
                    d_item["rewrite_ttl"] = 1
                else:
                    d_item["server"] = "dns-remote"
                dns_rules.append(d_item)

    # In sing-box 1.12+/1.14+, default DNS server (`final`) CANNOT be a fakeip server;
    # route A/AAAA queries via dns.rules -> dns-fakeip instead while keeping `final` on a real resolver.
    if is_112 and use_fakeip and final_ob != "direct":
        dns_rules.append({"query_type": ["A", "AAAA"], "server": "dns-fakeip", "rewrite_ttl": 1})

    dns_block = {
        "servers": dns_servers,
        "rules": dns_rules,
        "final": "dns-local" if final_ob == "direct" else "dns-remote",
    }
    if dns_cfg.get("strategy"):
        dns_block["strategy"] = str(dns_cfg["strategy"])

    # 4. Route & Rule Sets
    route_rules = []
    if is_111:
        route_rules.append({"action": "sniff"})
        route_rules.append({"protocol": "dns", "action": "hijack-dns"})
    else:
        route_rules.append({"protocol": "dns", "outbound": "dns-out"})
    for dtag in dns_in_tags:
        if is_111:
            route_rules.append({"inbound": dtag, "action": "hijack-dns"})
        else:
            route_rules.append({"inbound": dtag, "outbound": "dns-out"})

    for r in route_cfg.get("rules") or []:
        if not isinstance(r, dict) or r.get("enabled") is False:
            continue
        kind = str(r.get("kind") or r.get("action") or "route").lower()
        if kind == "sniff":
            continue
        if kind == "hijack-dns" and r.get("protocol") in ("dns", ["dns"]):
            continue
        item = {}
        for mk in ("protocol", "inbound", "domain", "domain_suffix", "domain_keyword", "domain_regex", "ip_cidr", "port", "rule_set"):
            v = r.get(mk)
            if v is not None and v != "" and v != []:
                item[mk] = v if (not isinstance(v, list) or len(v) > 1) else v[0]
        if r.get("ip_is_private"):
            item["ip_is_private"] = True
        if kind == "hijack-dns":
            if is_111:
                item["action"] = "hijack-dns"
            else:
                item["outbound"] = "dns-out"
            route_rules.append(item)
            continue
        if kind == "reject" or (kind == "route" and str(r.get("outbound") or "") in ("block", "__reject__", "__drop__")):
            if is_111:
                item["action"] = "reject"
                rm = str(r.get("reject_method") or ("drop" if str(r.get("outbound") or "") == "__drop__" else "")).strip().lower()
                if rm == "drop":
                    item["method"] = "drop"
            else:
                item["outbound"] = "block"
            route_rules.append(item)
            continue
        target_ob = str(r.get("outbound") or sel_tag)
        if target_ob not in valid_outbound_tags:
            warnings.append(f"Route rule target '{target_ob}' has no active nodes; routed to '{sel_tag}'.")
            target_ob = sel_tag
        item["outbound"] = target_ob
        route_rules.append(item)

    if final_is_block and is_111:
        rej_final = {"action": "reject"}
        if raw_final == "__drop__":
            rej_final["method"] = "drop"
        route_rules.append(rej_final)

    rule_sets = []
    for rs in route_cfg.get("rule_sets") or []:
        if isinstance(rs, dict) and rs.get("tag"):
            rule_sets.append(copy.deepcopy(rs))

    route_block = {
        "rules": route_rules,
        "rule_set": rule_sets,
        "final": final_ob,
        "auto_detect_interface": bool(route_cfg.get("auto_detect_interface", True)),
    }
    dm_raw = str(route_cfg.get("default_mark") or "").strip()
    if re.match(r"^(?:0x[0-9a-fA-F]+|[0-9]+)$", dm_raw):
        route_block["default_mark"] = int(dm_raw, 0)
    if is_112:
        route_block["default_domain_resolver"] = "dns-local"

    # 5. Misc / Experimental (Clash API loopback + Tier 2 cache)
    experimental = {}
    if misc.get("cache_path"):
        cf = {"enabled": True, "path": str(misc["cache_path"])}
        if is_112 and use_fakeip:
            cf["store_fakeip"] = True
        experimental["cache_file"] = cf
    if misc.get("api_enabled", True):
        experimental["clash_api"] = {
            "external_controller": str(misc.get("api_listen") or "127.0.0.1:9090"),
        }

    cfg = {}
    if ver >= (1, 14, 0):
        cfg["$schema"] = "https://sing-box.sagernet.org/schema.json"
    cfg["log"] = {"level": str(misc.get("log_level") or "info"), "timestamp": True}
    cfg["dns"] = dns_block
    cfg["inbounds"] = inbounds
    cfg["outbounds"] = outbounds
    cfg["route"] = route_block
    if compiled_endpoints:
        cfg["endpoints"] = compiled_endpoints
    if experimental:
        cfg["experimental"] = experimental
    return cfg, warnings


# ==================== COMPILER 2: UNIFIED PROFILE -> MIRAGE-RS JSON ====================

def compile_to_mirage(profile: dict, ss_share: dict = None) -> tuple:
    """Compile unified Gateway Profile into Mirage-rs schema_version=1 JSON + warnings list."""
    p = normalize_gateway_profile(profile)
    warnings = []
    grp = p["groups"]
    sel_tag = str(grp.get("selector_tag") or "proxy").strip()
    misc = p["misc"]
    dns_cfg = p["dns"]
    route_cfg = p["route"]

    # 1. Inbounds
    inbounds = []
    for ib in p["inbounds"]:
        if ib.get("enabled") is False:
            continue
        kind = str(ib.get("kind") or ib.get("type") or "mixed").lower()
        tag = str(ib.get("tag") or f"{kind}-in").strip()
        listen = str(ib.get("listen") or "0.0.0.0").strip()
        if listen == "::":
            listen = "0.0.0.0"
        port = int(ib.get("port") or ib.get("listen_port") or (12345 if kind in ("tproxy", "transparent") else 1080))
        if kind in ("tproxy", "transparent"):
            inbounds.append({
                "type": "transparent",
                "tag": tag,
                "listen": listen,
                "port": port,
                "interface": str(ib.get("interface") or "br-lan"),
                "proxy_local": bool(ib.get("proxy_local", False)),
                "dns_hijack": bool(ib.get("dns_hijack", True)),
            })
        elif kind == "dns":
            inbounds.append({"type": "dns", "tag": tag, "listen": listen, "port": port})
        elif kind in ("mixed", "socks", "http"):
            item = {"type": "mixed", "tag": tag, "listen": listen, "port": port}
            if ib.get("username") and ib.get("password"):
                item["auth"] = {"username": str(ib["username"]), "password": str(ib["password"])}
            inbounds.append(item)

    if isinstance(ss_share, dict) and ss_share.get("enabled"):
        ss_method = str(ss_share.get("method") or "aes-128-gcm").strip()
        ss_pwd = str(ss_share.get("password") or "").strip()
        ss_port = int(ss_share.get("port") or 8388)
        ss_listen = str(ss_share.get("listen") or "0.0.0.0").strip() or "0.0.0.0"
        if ss_listen == "::":
            ss_listen = "0.0.0.0"
        mirage_ss_in_methods = {"aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"}
        if ss_method not in mirage_ss_in_methods:
            warnings.append(
                f"Shared Shadowsocks method '{ss_method}' (SIP022) is not supported by Mirage-rs inbound; "
                "switch to aes-128-gcm / aes-256-gcm / chacha20-ietf-poly1305 to share under Mirage-rs."
            )
        elif ss_pwd and 1 <= ss_port <= 65535:
            inbounds.append({
                "type": "shadowsocks",
                "tag": str(ss_share.get("tag") or "ss-share-in").strip() or "ss-share-in",
                "listen": ss_listen,
                "port": ss_port,
                "method": ss_method,
                "password": ss_pwd,
            })

    # 2. Outbounds (enabled mirage / shadowsocks / wireguard + custom/composite urltest groups + selector + direct + block)
    raw_compat_nodes = []
    compiled_nodes = []
    sel_members = []
    for n in p["nodes"]:
        if n.get("enabled") is False:
            continue
        nt = str(n.get("type") or "").lower()
        if nt not in MIRAGE_SUPPORTED_NODE_TYPES:
            warnings.append(f"Skipped node '{n.get('tag')}' (protocol '{nt}' is not supported by Mirage-rs).")
            continue
        raw_compat_nodes.append(n)
        clean = _clean_outbound_node(n)
        if nt == "mirage":
            clean.setdefault("pool_size", 50)
        compiled_nodes.append(clean)
        if n.get("in_selector", True):
            sel_members.append(clean["tag"])

    outbounds = []
    active_ut_tags = []
    if compiled_nodes:
        ut_pairs, active_ut_tags, ut_warns = _resolve_all_urltest_groups(
            p.get("urltest_groups") or [], raw_compat_nodes, fallback_first=[compiled_nodes[0]["tag"]]
        )
        warnings.extend(ut_warns)
        urltest_objs = [
            {
                "type": "urltest",
                "tag": ug["tag"],
                "outbounds": members,
                "url": ug["url"],
                "interval": _interval_to_seconds(ug.get("interval"), 300),
                "tolerance": int(ug.get("tolerance") or 50),
            }
            for ug, members in ut_pairs
        ]

        sel_list = list(active_ut_tags) + [t for t in sel_members if t not in active_ut_tags]
        if "direct" not in sel_list:
            sel_list.append("direct")
        outbounds.append({
            "type": "selector",
            "tag": sel_tag,
            "outbounds": sel_list,
        })
        outbounds.extend(urltest_objs)
        outbounds.extend(compiled_nodes)
    else:
        warnings.append("No Mirage-rs compatible proxy nodes found yet (add mirage/shadowsocks/wireguard nodes, or switch to 'sing-box (eBPF)' mode).")

    outbounds.append({"type": "direct", "tag": "direct"})
    outbounds.append({"type": "block", "tag": "block"})
    valid_ob_tags = {o["tag"] for o in outbounds}
    fallback_ob = sel_tag if compiled_nodes else "direct"

    # 3. Advanced DNS
    direct_srvs = [str(s).strip() for s in (dns_cfg.get("direct_servers") or ["223.5.5.5"]) if str(s).strip()]
    resolvers = [
        {"tag": "direct" if idx == 0 else f"direct-{idx + 1}", "address": ds}
        for idx, ds in enumerate(direct_srvs)
    ]
    remote_srv = str(dns_cfg.get("remote_server") or "8.8.8.8").strip()
    remote_clean = re.sub(r"^https?://", "", remote_srv).split("/")[0]
    resolvers.append({"tag": "remote", "address": remote_clean or "8.8.8.8", "via": fallback_ob})

    advanced_dns = {
        "resolvers": resolvers,
        "fakeip": {
            "enabled": bool(dns_cfg.get("fakeip_enabled", True)),
            "inet4_range": str(dns_cfg.get("fakeip_range") or "198.18.0.0/15"),
            "persist_path": "/etc/appliance/proxy/dynamic/mirage-fakeip.cache",
        },
        "auto_classify": {"enabled": bool(dns_cfg.get("auto_classify", True))},
        "cache": {"enabled": bool(dns_cfg.get("cache_enabled", True)), "max_entries": 10000},
    }

    # 4. Routing
    m_rules = []
    for r in route_cfg.get("rules") or []:
        if not isinstance(r, dict) or r.get("enabled") is False:
            continue
        kind = str(r.get("kind") or r.get("action") or "route").lower()
        if kind in ("sniff", "hijack-dns"):
            continue
        item = {}
        if r.get("ip_is_private"):
            item["ip_cidr"] = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"]
        for mk in ("inbound", "domain", "domain_suffix", "domain_keyword", "domain_regex", "geosite", "geoip", "ip_cidr", "port"):
            v = r.get(mk)
            if v:
                arr = v if isinstance(v, list) else [v]
                if mk == "ip_cidr" and "ip_cidr" in item:
                    item["ip_cidr"] = list(dict.fromkeys(item["ip_cidr"] + arr))
                else:
                    item[mk] = arr
        raw_out = str(r.get("outbound") or "").strip()
        if kind == "reject" or raw_out in ("block", "__reject__", "__drop__"):
            tgt = "block"
        else:
            tgt = raw_out or fallback_ob
        if tgt not in valid_ob_tags:
            tgt = fallback_ob
        item["outbound"] = tgt
        if len(item) > 1:
            m_rules.append(item)

    raw_def = str(route_cfg.get("final") or "").strip()
    def_ob = "block" if raw_def in ("block", "__reject__", "__drop__") else (raw_def or fallback_ob)
    if def_ob not in valid_ob_tags:
        def_ob = fallback_ob

    # 5. Top-level Mirage-rs JSON
    geodata_dir = str(misc.get("geodata_dir") or "/etc/appliance/proxy/dynamic/geosite")
    cfg = {
        "schema_version": 1,
        "log_level": str(misc.get("log_level") or "info"),
        "inbounds": inbounds,
        "outbounds": outbounds,
        "gui": {
            "enabled": bool(misc.get("api_enabled", True)),
            "listen": str(misc.get("api_listen") or "127.0.0.1:9090"),
            "stats_persist_path": "/etc/appliance/proxy/dynamic/mirage-stats.json",
        },
        "routing": {
            "default_outbound": def_ob,
            "rules": m_rules,
        },
        "advanced_dns": advanced_dns,
        "tuning": {
            "ebpf_mode": str(misc.get("ebpf_mode") or "auto"),
            "udp_mux": bool(misc.get("udp_mux", True)),
            "geodata_dir": geodata_dir,
            "geo_sources": [
                {
                    "name": "geosite",
                    "kind": "geosite",
                    "url": "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat",
                    "via": "direct",
                },
                {
                    "name": "geoip",
                    "kind": "geoip",
                    "url": "https://github.com/v2fly/geoip/releases/latest/download/geoip.dat",
                    "via": "direct",
                },
            ],
        },
    }
    return cfg, warnings


def build_default_singbox_template(version_str: str = "") -> dict:
    """Backward-compatible helper returning default sing-box transparent gateway config."""
    cfg, _ = compile_to_singbox(default_gateway_profile("sing-box"), version_str=version_str)
    return cfg


# ==================== SHARE-LINK URI & SUBSCRIPTION PARSERS ====================

def _clean_tag(raw_tag: str, fallback: str) -> str:
    t = urllib.parse.unquote(str(raw_tag or "")).strip()
    t = re.sub(r"[\r\n\t]+", " ", t)
    return t[:64] if t else fallback


def _build_transport(net: str, params: dict):
    net = (net or "tcp").lower()
    if net == "ws":
        tr = {"type": "ws"}
        if params.get("path"):
            tr["path"] = params["path"]
        if params.get("host"):
            tr["headers"] = {"Host": params["host"]}
        return tr
    if net == "grpc":
        tr = {"type": "grpc"}
        sn = params.get("serviceName") or params.get("path") or ""
        if sn:
            tr["service_name"] = sn
        return tr
    if net in ("h2", "http"):
        tr = {"type": "http"}
        if params.get("path"):
            tr["path"] = params["path"]
        if params.get("host"):
            tr["host"] = [h.strip() for h in params["host"].split(",") if h.strip()]
        return tr
    if net == "httpupgrade":
        tr = {"type": "httpupgrade"}
        if params.get("path"):
            tr["path"] = params["path"]
        if params.get("host"):
            tr["host"] = params["host"]
        return tr
    return None


def _parse_mirage_uri(uri: str) -> dict:
    """Parse Mirage-rs URI: mirage://<url-encoded-pwd>@<host>:<port>?sni=<sni>#<optional-tag>"""
    norm = "https://" + uri.split("://", 1)[1]
    u = urllib.parse.urlsplit(norm)
    if not u.hostname or not u.port or not u.username:
        raise ValueError("Invalid mirage:// URI (expected mirage://password@host:port?sni=...)")
    qs = {k: v[-1] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}
    sni = qs.get("sni") or qs.get("camouflage_host") or "www.apple.com"
    tag = _clean_tag(u.fragment, f"mirage-{u.hostname}:{u.port}")
    out = {
        "type": "mirage",
        "tag": tag,
        "server": u.hostname,
        "server_port": int(u.port),
        "password": urllib.parse.unquote(u.username),
        "camouflage_host": sni,
        "pool_size": 50,
    }
    if qs.get("pfs") in ("1", "true"):
        out["pfs"] = True
    return out


def _apply_uri_tls(tls: dict, qs: dict) -> dict:
    """Populate SNI, insecure, ALPN, uTLS fingerprint, and Reality (pbk/sid) from URI query params (case-insensitive)."""
    qsl = {str(k).lower(): str(v) for k, v in (qs or {}).items()}
    sni = qsl.get("sni") or qsl.get("servername") or qsl.get("peer") or qsl.get("host") or ""
    if sni:
        tls["server_name"] = sni
    if any(qsl.get(k, "").lower() in ("1", "true", "yes") for k in ("insecure", "allowinsecure", "allow_insecure", "skip-cert-verify")):
        tls["insecure"] = True
    alpn = qsl.get("alpn") or ""
    if alpn:
        alpn_list = [a.strip() for a in alpn.split(",") if a.strip()]
        if alpn_list:
            tls["alpn"] = alpn_list
    fp = qsl.get("fp") or qsl.get("fingerprint") or qsl.get("client-fingerprint") or qsl.get("client_fingerprint") or ""
    if fp:
        tls["utls"] = {"enabled": True, "fingerprint": fp}
    sec = (qsl.get("security") or "").lower()
    pbk = qsl.get("pbk") or qsl.get("publickey") or qsl.get("public_key") or qsl.get("public-key") or ""
    sid = qsl.get("sid") or qsl.get("shortid") or qsl.get("short_id") or qsl.get("short-id") or ""
    if sec == "reality" or pbk:
        r_obj = {"enabled": True}
        if pbk:
            r_obj["public_key"] = pbk
        if sid:
            r_obj["short_id"] = sid
        tls["reality"] = r_obj
        if "utls" not in tls:
            tls["utls"] = {"enabled": True, "fingerprint": "chrome"}
    return tls


def _parse_vless_uri(uri: str) -> dict:
    u = urllib.parse.urlsplit(uri)
    if not u.hostname or not u.port or not u.username:
        raise ValueError("Invalid vless URI")
    qs = {k: v[-1] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}
    qsl = {k.lower(): v for k, v in qs.items()}
    tag = _clean_tag(u.fragment, f"vless-{u.hostname}:{u.port}")
    out = {
        "type": "vless",
        "tag": tag,
        "server": u.hostname,
        "server_port": int(u.port),
        "uuid": urllib.parse.unquote(u.username),
    }
    if qs.get("flow"):
        out["flow"] = qs["flow"]
    if qs.get("packetEncoding"):
        out["packet_encoding"] = qs["packetEncoding"]

    sec = (qsl.get("security") or "").lower()
    has_pbk = bool(qsl.get("pbk") or qsl.get("publickey") or qsl.get("public_key") or qsl.get("public-key"))
    if sec in ("tls", "reality") or has_pbk:
        out["tls"] = _apply_uri_tls({"enabled": True}, qs)

    tr = _build_transport(qs.get("type") or "tcp", qs)
    if tr:
        out["transport"] = tr
    return out


def _parse_vmess_uri(uri: str) -> dict:
    body = uri[len("vmess://"):].strip()
    data = json.loads(_b64_decode_text(body))
    host = str(data.get("add") or "").strip()
    port = int(data.get("port") or 0)
    uid = str(data.get("id") or "").strip()
    if not host or not port or not uid:
        raise ValueError("Invalid vmess JSON payload")
    tag = _clean_tag(data.get("ps"), f"vmess-{host}:{port}")
    out = {
        "type": "vmess",
        "tag": tag,
        "server": host,
        "server_port": port,
        "uuid": uid,
        "security": str(data.get("scy") or "auto"),
        "alter_id": int(data.get("aid") or 0),
    }
    if str(data.get("tls") or "").lower() in ("tls", "1", "true"):
        tls = {"enabled": True}
        sni = str(data.get("sni") or data.get("host") or "").strip()
        if sni:
            tls["server_name"] = sni
        if str(data.get("skip-cert-verify") or "").lower() in ("1", "true"):
            tls["insecure"] = True
        if data.get("fp"):
            tls["utls"] = {"enabled": True, "fingerprint": str(data["fp"])}
        out["tls"] = tls
    tr = _build_transport(str(data.get("net") or "tcp"), {"path": str(data.get("path") or ""), "host": str(data.get("host") or "")})
    if tr:
        out["transport"] = tr
    return out


def _parse_trojan_uri(uri: str) -> dict:
    u = urllib.parse.urlsplit(uri)
    if not u.hostname or not u.port or not u.username:
        raise ValueError("Invalid trojan URI")
    qs = {k: v[-1] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}
    tag = _clean_tag(u.fragment, f"trojan-{u.hostname}:{u.port}")
    tls = _apply_uri_tls({"enabled": True}, qs)
    out = {
        "type": "trojan",
        "tag": tag,
        "server": u.hostname,
        "server_port": int(u.port),
        "password": urllib.parse.unquote(u.username),
        "tls": tls,
    }
    tr = _build_transport(qs.get("type") or "tcp", qs)
    if tr:
        out["transport"] = tr
    return out


def _parse_ss_uri(uri: str):
    raw = uri[len("ss://"):].strip()
    frag = ""
    if "#" in raw:
        raw, frag = raw.split("#", 1)
    query_str = ""
    if "?" in raw:
        raw, query_str = raw.split("?", 1)
    if "@" in raw:
        userinfo, hostport = raw.rsplit("@", 1)
        if ":" not in userinfo:
            userinfo = _b64_decode_text(userinfo)
        else:
            userinfo = urllib.parse.unquote(userinfo)
        method, password = userinfo.split(":", 1)
    else:
        decoded = _b64_decode_text(raw)
        userinfo, hostport = decoded.rsplit("@", 1)
        method, password = userinfo.split(":", 1)
    u = urllib.parse.urlsplit(f"ss://{hostport}")
    if not u.hostname or not u.port:
        raise ValueError("Invalid ss host:port")
    tag = _clean_tag(frag, f"ss-{u.hostname}:{u.port}")
    ss_out = {
        "type": "shadowsocks",
        "tag": tag,
        "server": u.hostname,
        "server_port": int(u.port),
        "method": method.strip(),
        "password": password,
    }
    if query_str:
        qs = {k: v[-1] for k, v in urllib.parse.parse_qs(query_str, keep_blank_values=True).items()}
        plugin_raw = urllib.parse.unquote(qs.get("plugin") or "")
        if plugin_raw.startswith("shadow-tls"):
            parts = plugin_raw.split(";")
            popts = {}
            for p in parts[1:]:
                if "=" in p:
                    pk, pv = p.split("=", 1)
                    popts[pk.strip()] = pv.strip()
            stls_tag = f"{tag}-stls"
            stls_ver = int(popts.get("version") or 3)
            stls_tls = {
                "enabled": True,
                "server_name": popts.get("host") or popts.get("sni") or u.hostname,
            }
            if popts.get("insecure", "").lower() in ("1", "true", "yes") or popts.get("skip-cert-verify", "").lower() in ("1", "true", "yes"):
                stls_tls["insecure"] = True
            stls_fp = popts.get("fp") or popts.get("fingerprint") or ("chrome" if stls_ver >= 3 else "")
            if stls_fp:
                stls_tls["utls"] = {"enabled": True, "fingerprint": stls_fp}
            stls_out = {
                "type": "shadowtls",
                "tag": stls_tag,
                "server": u.hostname,
                "server_port": int(u.port),
                "version": stls_ver,
                "tls": stls_tls,
                "in_selector": False,
                "in_urltest": False,
            }
            if stls_ver >= 2 and popts.get("password"):
                stls_out["password"] = popts["password"]
            ss_out["detour"] = stls_tag
            return [ss_out, stls_out]
    return ss_out


def _parse_anytls_uri(uri: str) -> dict:
    """Parse anytls://password@host:port?sni=...&security=reality&pbk=...&sid=...&fp=chrome&insecure=1&alpn=...#tag"""
    norm = "https://" + uri.split("://", 1)[1]
    u = urllib.parse.urlsplit(norm)
    if not u.hostname or not u.port or not u.username:
        raise ValueError("Invalid anytls URI")
    qs = {k: v[-1] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}
    tag = _clean_tag(u.fragment, f"anytls-{u.hostname}:{u.port}")
    pw = urllib.parse.unquote(u.username)
    if u.password:
        pw = f"{pw}:{urllib.parse.unquote(u.password)}"
    tls = _apply_uri_tls({"enabled": True}, qs)
    out = {
        "type": "anytls",
        "tag": tag,
        "server": u.hostname,
        "server_port": int(u.port),
        "password": pw,
        "tls": tls,
    }
    if qs.get("idle_session_check_interval"):
        out["idle_session_check_interval"] = qs["idle_session_check_interval"]
    if qs.get("idle_session_timeout"):
        out["idle_session_timeout"] = qs["idle_session_timeout"]
    if qs.get("min_idle_session") and qs["min_idle_session"].isdigit():
        out["min_idle_session"] = int(qs["min_idle_session"])
    return out


def _parse_shadowtls_uri(uri: str) -> dict:
    """Parse shadowtls://password@host:port?version=3&sni=...#tag or base64-json userinfo variant."""
    norm = "https://" + uri.split("://", 1)[1]
    u = urllib.parse.urlsplit(norm)
    if not u.hostname or not u.port:
        raise ValueError("Invalid shadowtls URI")
    qs = {k: v[-1] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}
    tag = _clean_tag(u.fragment, f"shadowtls-{u.hostname}:{u.port}")
    pw = urllib.parse.unquote(u.username or "")
    version = int(qs.get("version") or 3)
    sni = qs.get("sni") or qs.get("host") or ""
    if pw and not qs.get("version"):
        try:
            b64_obj = json.loads(_b64_decode_text(pw))
            if isinstance(b64_obj, dict):
                version = int(b64_obj.get("version") or version)
                pw = str(b64_obj.get("password") or "")
                sni = str(b64_obj.get("host") or b64_obj.get("sni") or sni)
        except Exception:
            pass
    tls = {"enabled": True}
    if sni:
        tls["server_name"] = sni
    stls_fp = qs.get("fp") or qs.get("fingerprint") or ("chrome" if version >= 3 else "")
    if stls_fp:
        tls["utls"] = {"enabled": True, "fingerprint": stls_fp}
    if qs.get("insecure") in ("1", "true") or qs.get("allowInsecure") in ("1", "true"):
        tls["insecure"] = True
    out = {
        "type": "shadowtls",
        "tag": tag,
        "server": u.hostname,
        "server_port": int(u.port),
        "version": version,
        "tls": tls,
        "in_selector": False,
        "in_urltest": False,
    }
    if version >= 2 and pw:
        out["password"] = pw
    return out


def _parse_naive_uri(uri: str) -> dict:
    """Parse naive+https://user:pass@host:port?sni=...#tag or naive://..."""
    scheme = uri.split("://", 1)[0].lower()
    norm = "https://" + uri.split("://", 1)[1]
    u = urllib.parse.urlsplit(norm)
    if not u.hostname or not u.port:
        raise ValueError("Invalid naive URI")
    qs = {k: v[-1] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}
    tag = _clean_tag(u.fragment, f"naive-{u.hostname}:{u.port}")
    tls = {"enabled": True}
    if qs.get("sni"):
        tls["server_name"] = qs["sni"]
    if qs.get("insecure") in ("1", "true") or qs.get("allowInsecure") in ("1", "true"):
        tls["insecure"] = True
    if qs.get("certificate_path"):
        tls["certificate_path"] = qs["certificate_path"]
    out = {
        "type": "naive",
        "tag": tag,
        "server": u.hostname,
        "server_port": int(u.port),
        "username": urllib.parse.unquote(u.username or ""),
        "password": urllib.parse.unquote(u.password or ""),
        "tls": tls,
    }
    if "quic" in scheme:
        out["quic"] = True
    return out


def _parse_wireguard_uri(uri: str) -> dict:
    """Parse wireguard://private_key@host:port?publickey=...&address=10.0.0.2/32&mtu=1280#tag"""
    norm = "https://" + uri.split("://", 1)[1]
    u = urllib.parse.urlsplit(norm)
    if not u.hostname or not u.port or not u.username:
        raise ValueError("Invalid wireguard URI")
    qs = {k: v[-1] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}
    tag = _clean_tag(u.fragment, f"wg-{u.hostname}:{u.port}")
    addrs = [a.strip() for a in (qs.get("address") or "10.0.0.2/32").split(",") if a.strip()]
    out = {
        "type": "wireguard",
        "tag": tag,
        "server": u.hostname,
        "server_port": int(u.port),
        "local_address": addrs,
        "private_key": urllib.parse.unquote(u.username),
        "peer_public_key": qs.get("publickey") or qs.get("public_key") or "",
    }
    if qs.get("mtu") and qs["mtu"].isdigit():
        out["mtu"] = int(qs["mtu"])
    if qs.get("reserved"):
        res = [int(x) for x in qs["reserved"].split(",") if x.strip().isdigit()]
        if res:
            out["reserved"] = res
    return out


def _parse_hy2_uri(uri: str) -> dict:
    norm = "https://" + uri.split("://", 1)[1]
    u = urllib.parse.urlsplit(norm)
    if not u.hostname or not u.port:
        raise ValueError("Invalid hysteria2 URI")
    qs = {k: v[-1] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}
    pw = urllib.parse.unquote(u.username or "")
    if u.password:
        pw = f"{pw}:{urllib.parse.unquote(u.password)}"
    tag = _clean_tag(u.fragment, f"hy2-{u.hostname}:{u.port}")
    tls = {"enabled": True}
    if qs.get("sni"):
        tls["server_name"] = qs["sni"]
    if qs.get("insecure") in ("1", "true") or qs.get("allowInsecure") in ("1", "true"):
        tls["insecure"] = True
    out = {
        "type": "hysteria2",
        "tag": tag,
        "server": u.hostname,
        "server_port": int(u.port),
        "password": pw,
        "tls": tls,
    }
    if qs.get("obfs"):
        ob = {"type": qs["obfs"]}
        if qs.get("obfs-password"):
            ob["password"] = qs["obfs-password"]
        out["obfs"] = ob
    return out


def _parse_tuic_uri(uri: str) -> dict:
    norm = "https://" + uri.split("://", 1)[1]
    u = urllib.parse.urlsplit(norm)
    if not u.hostname or not u.port or not u.username:
        raise ValueError("Invalid tuic URI")
    qs = {k: v[-1] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}
    tag = _clean_tag(u.fragment, f"tuic-{u.hostname}:{u.port}")
    tls = {"enabled": True}
    if qs.get("sni"):
        tls["server_name"] = qs["sni"]
    if qs.get("alpn"):
        tls["alpn"] = [a.strip() for a in qs["alpn"].split(",") if a.strip()]
    if qs.get("allow_insecure") in ("1", "true") or qs.get("insecure") in ("1", "true") or qs.get("allowInsecure") in ("1", "true"):
        tls["insecure"] = True
    return {
        "type": "tuic",
        "tag": tag,
        "server": u.hostname,
        "server_port": int(u.port),
        "uuid": urllib.parse.unquote(u.username),
        "password": urllib.parse.unquote(u.password or ""),
        "congestion_control": qs.get("congestion_control") or "bbr",
        "tls": tls,
    }


def _dedup_tags(outbounds: list) -> list:
    seen = {}
    rename_map = {}
    for idx, ob in enumerate(outbounds):
        base = str(ob.get("tag") or ob.get("type") or "node").strip()
        if base not in seen:
            seen[base] = 1
            ob["tag"] = base
        else:
            seen[base] += 1
            new_tag = f"{base}-{seen[base]}"
            ob["tag"] = new_tag
            rename_map[base] = new_tag
            # Update adjacent preceding outbound if it points its detour to this underlay (e.g. ss + shadow-tls pair)
            if idx > 0 and outbounds[idx - 1].get("detour") == base:
                outbounds[idx - 1]["detour"] = new_tag
    if rename_map:
        for idx, ob in enumerate(outbounds):
            det = ob.get("detour")
            if det and det in rename_map:
                # Preserve exact adjacent pair already updated above
                if idx + 1 < len(outbounds) and outbounds[idx + 1].get("tag") == det:
                    continue
                ob["detour"] = rename_map[det]
    return outbounds


def _apply_clash_tls(tls: dict, d: dict) -> dict:
    """Populate SNI, insecure, ALPN, uTLS fingerprint, and Reality (reality-opts / flat keys) from Clash proxy dict."""
    sni = d.get("servername") or d.get("sni")
    if sni:
        tls["server_name"] = str(sni)
    if d.get("skip-cert-verify"):
        tls["insecure"] = True
    alpn = d.get("alpn")
    if isinstance(alpn, list):
        al = [str(a).strip() for a in alpn if str(a).strip()]
        if al:
            tls["alpn"] = al
    elif isinstance(alpn, str) and alpn.strip():
        al = [a.strip() for a in alpn.split(",") if a.strip()]
        if al:
            tls["alpn"] = al
    fp = d.get("client-fingerprint") or d.get("fingerprint")
    if fp:
        tls["utls"] = {"enabled": True, "fingerprint": str(fp)}
    ro = d.get("reality-opts") if isinstance(d.get("reality-opts"), dict) else {}
    pbk = ro.get("public-key") or ro.get("public_key") or ro.get("pbk") or d.get("public-key") or d.get("pbk") or ""
    sid = ro.get("short-id") if ro.get("short-id") is not None else (
        ro.get("short_id") if ro.get("short_id") is not None else (
            ro.get("sid") if ro.get("sid") is not None else (d.get("short-id") or d.get("sid") or "")
        )
    )
    if pbk:
        tls["reality"] = {
            "enabled": True,
            "public_key": str(pbk),
            "short_id": str(sid),
        }
        if "utls" not in tls:
            tls["utls"] = {"enabled": True, "fingerprint": "chrome"}
    return tls


def _parse_clash_proxy_dict(d: dict):
    ptype = str(d.get("type") or "").strip().lower()
    name = _clean_tag(d.get("name"), f"{ptype}-{d.get('server')}:{d.get('port')}")
    server = str(d.get("server") or "").strip()
    port = int(d.get("port") or 0)
    if not server or not port:
        return None
    if ptype == "ss":
        ss_out = {
            "type": "shadowsocks",
            "tag": name,
            "server": server,
            "server_port": port,
            "method": str(d.get("cipher") or "aes-128-gcm"),
            "password": str(d.get("password") or ""),
        }
        if str(d.get("plugin") or "").lower() == "shadow-tls":
            popts = d.get("plugin-opts") if isinstance(d.get("plugin-opts"), dict) else {}
            stls_tag = f"{name}-stls"
            stls_ver = int(popts.get("version") or 3)
            stls_tls = {"enabled": True, "server_name": str(popts.get("host") or server)}
            if popts.get("skip-cert-verify") or d.get("skip-cert-verify"):
                stls_tls["insecure"] = True
            stls_fp = popts.get("client-fingerprint") or d.get("client-fingerprint") or ("chrome" if stls_ver >= 3 else "")
            if stls_fp:
                stls_tls["utls"] = {"enabled": True, "fingerprint": str(stls_fp)}
            stls_out = {
                "type": "shadowtls",
                "tag": stls_tag,
                "server": server,
                "server_port": port,
                "version": stls_ver,
                "tls": stls_tls,
                "in_selector": False,
                "in_urltest": False,
            }
            if stls_ver >= 2 and popts.get("password"):
                stls_out["password"] = str(popts["password"])
            ss_out["detour"] = stls_tag
            return [ss_out, stls_out]
        return ss_out
    if ptype == "anytls":
        tls = _apply_clash_tls({"enabled": True}, d)
        out = {
            "type": "anytls",
            "tag": name,
            "server": server,
            "server_port": port,
            "password": str(d.get("password") or ""),
            "tls": tls,
        }
        if d.get("idle-session-check-interval"):
            v = d["idle-session-check-interval"]
            out["idle_session_check_interval"] = f"{v}s" if isinstance(v, int) else str(v)
        if d.get("idle-session-timeout"):
            v = d["idle-session-timeout"]
            out["idle_session_timeout"] = f"{v}s" if isinstance(v, int) else str(v)
        if d.get("min-idle-session") is not None:
            out["min_idle_session"] = int(d["min-idle-session"])
        return out
    if ptype == "shadowtls":
        stls_ver = int(d.get("version") or 3)
        tls = {"enabled": True}
        if d.get("sni") or d.get("host"):
            tls["server_name"] = str(d.get("sni") or d.get("host"))
        if d.get("client-fingerprint"):
            tls["utls"] = {"enabled": True, "fingerprint": str(d["client-fingerprint"])}
        out = {
            "type": "shadowtls",
            "tag": name,
            "server": server,
            "server_port": port,
            "version": stls_ver,
            "tls": tls,
            "in_selector": False,
            "in_urltest": False,
        }
        if stls_ver >= 2 and d.get("password"):
            out["password"] = str(d["password"])
        return out
    if ptype in ("vmess", "vless"):
        out = {
            "type": ptype,
            "tag": name,
            "server": server,
            "server_port": port,
            "uuid": str(d.get("uuid") or ""),
        }
        if ptype == "vmess":
            out["security"] = str(d.get("cipher") or "auto")
            out["alter_id"] = int(d.get("alterId") or 0)
        elif d.get("flow"):
            out["flow"] = str(d["flow"])
        has_reality = isinstance(d.get("reality-opts"), dict) and bool(d["reality-opts"].get("public-key") or d["reality-opts"].get("pbk"))
        if d.get("tls") or has_reality:
            out["tls"] = _apply_clash_tls({"enabled": True}, d)
        net = str(d.get("network") or "tcp").lower()
        ws = d.get("ws-opts") if isinstance(d.get("ws-opts"), dict) else {}
        grpc = d.get("grpc-opts") if isinstance(d.get("grpc-opts"), dict) else {}
        tr = _build_transport(
            net,
            {
                "path": str(ws.get("path") or ""),
                "host": str((ws.get("headers") or {}).get("Host", "")) if isinstance(ws.get("headers"), dict) else "",
                "serviceName": str(grpc.get("grpc-service-name") or ""),
            },
        )
        if tr:
            out["transport"] = tr
        return out
    if ptype == "trojan":
        tls = _apply_clash_tls({"enabled": True}, d)
        return {
            "type": "trojan",
            "tag": name,
            "server": server,
            "server_port": port,
            "password": str(d.get("password") or ""),
            "tls": tls,
        }
    if ptype == "hysteria2":
        tls = {"enabled": True}
        if d.get("sni"):
            tls["server_name"] = str(d["sni"])
        if d.get("skip-cert-verify"):
            tls["insecure"] = True
        out = {
            "type": "hysteria2",
            "tag": name,
            "server": server,
            "server_port": port,
            "password": str(d.get("password") or ""),
            "tls": tls,
        }
        if d.get("obfs"):
            out["obfs"] = {"type": str(d["obfs"]), "password": str(d.get("obfs-password") or "")}
        return out
    if ptype == "tuic":
        tls = {"enabled": True}
        if d.get("sni"):
            tls["server_name"] = str(d["sni"])
        if d.get("skip-cert-verify"):
            tls["insecure"] = True
        return {
            "type": "tuic",
            "tag": name,
            "server": server,
            "server_port": port,
            "uuid": str(d.get("uuid") or ""),
            "password": str(d.get("password") or ""),
            "congestion_control": str(d.get("congestion-controller") or "bbr"),
            "tls": tls,
        }
    return None


def _parse_yaml_scalar(val: str, key: str = ""):
    s = val.strip()
    if not s:
        return ""
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        return s[1:-1]
    low = s.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    # Preserve hex/ID strings (e.g. short-id: 01234567, password: 123456) as strings
    str_keys = {"short-id", "short_id", "sid", "public-key", "public_key", "pbk", "password", "uuid", "name", "server", "sni", "servername"}
    if key.lower() not in str_keys and s.isdigit() and (s == "0" or not s.startswith("0")):
        return int(s)
    return s


def _parse_yaml_flow_map(text: str) -> dict:
    """Parse a YAML flow mapping like {name: a, reality-opts: {public-key: x, short-id: 01ab}} without PyYAML."""
    s = text.strip()
    if s.startswith("{") and s.endswith("}"):
        s = s[1:-1]
    res = {}
    i = 0
    n = len(s)
    while i < n:
        while i < n and s[i] in " ,\t":
            i += 1
        if i >= n:
            break
        # Read key up to ':'
        k_start = i
        while i < n and s[i] != ":":
            i += 1
        if i >= n:
            break
        key = s[k_start:i].strip().strip('"').strip("'")
        i += 1
        while i < n and s[i] in " \t":
            i += 1
        if i >= n:
            break
        if s[i] == "{":
            depth = 0
            v_start = i
            while i < n:
                if s[i] == "{":
                    depth += 1
                elif s[i] == "}":
                    depth -= 1
                    if depth == 0:
                        i += 1
                        break
                i += 1
            res[key] = _parse_yaml_flow_map(s[v_start:i])
        elif s[i] == "[":
            depth = 0
            v_start = i
            while i < n:
                if s[i] == "[":
                    depth += 1
                elif s[i] == "]":
                    depth -= 1
                    if depth == 0:
                        i += 1
                        break
                i += 1
            inner_arr = s[v_start + 1:i - 1]
            res[key] = [_parse_yaml_scalar(x) for x in inner_arr.split(",") if x.strip()]
        elif s[i] in ('"', "'"):
            q = s[i]
            i += 1
            v_start = i
            while i < n and s[i] != q:
                if s[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                i += 1
            res[key] = s[v_start:i]
            if i < n:
                i += 1
        else:
            v_start = i
            while i < n and s[i] != ",":
                i += 1
            res[key] = _parse_yaml_scalar(s[v_start:i], key)
    return res


def _parse_clash_yaml_proxies(text: str) -> list:
    out = []
    in_proxies = False
    cur = None
    stack = []  # [(indent_level, target_dict)]

    def _append_ob(ob):
        if isinstance(ob, list):
            out.extend(ob)
        elif ob:
            out.append(ob)

    for raw in text.splitlines():
        if re.match(r"^proxies\s*:", raw):
            in_proxies = True
            continue
        if in_proxies and raw and not raw[0].isspace() and not raw.startswith("-"):
            break
        if not in_proxies:
            continue
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" \t"))

        if s.startswith("- {") and s.endswith("}"):
            if cur:
                _append_ob(_parse_clash_proxy_dict(cur))
                cur = None
                stack = []
            inner = s[2:].strip()
            try:
                d = json.loads(inner)
                _append_ob(_parse_clash_proxy_dict(d))
                continue
            except Exception:
                pass
            _append_ob(_parse_clash_proxy_dict(_parse_yaml_flow_map(inner)))
            continue

        if s.startswith("- ") and (cur is None or indent <= stack[0][0]):
            if cur:
                _append_ob(_parse_clash_proxy_dict(cur))
            cur = {}
            stack = [(indent, cur)]
            rest = s[2:].strip()
            if ":" in rest:
                k, v = rest.split(":", 1)
                k = k.strip()
                v_str = v.strip()
                if v_str.startswith("{") and v_str.endswith("}"):
                    cur[k] = _parse_yaml_flow_map(v_str)
                elif v_str == "":
                    sub = {}
                    cur[k] = sub
                    stack.append((indent + 2, sub))
                else:
                    cur[k] = _parse_yaml_scalar(v_str, k)
            continue

        if cur is not None and s.startswith("- "):
            # YAML list item under a key (e.g. alpn:\n  - h2)
            while len(stack) > 1 and indent < stack[-1][0]:
                stack.pop()
            parent = stack[-1][1]
            if isinstance(parent, list):
                parent.append(_parse_yaml_scalar(s[2:].strip()))
            continue

        if cur is not None and ":" in s:
            while len(stack) > 1 and indent <= stack[-1][0]:
                stack.pop()
            target = stack[-1][1]
            if not isinstance(target, dict):
                if len(stack) > 1:
                    stack.pop()
                    target = stack[-1][1]
                else:
                    continue
            k, v = s.split(":", 1)
            k = k.strip()
            v_str = v.strip()
            if v_str == "":
                # Could be a nested dict (reality-opts:, ws-opts:, headers:) or list (alpn:)
                sub = [] if k.lower() == "alpn" else {}
                target[k] = sub
                stack.append((indent, sub))
            elif v_str.startswith("{") and v_str.endswith("}"):
                target[k] = _parse_yaml_flow_map(v_str)
            elif v_str.startswith("[") and v_str.endswith("]"):
                target[k] = [_parse_yaml_scalar(x) for x in v_str[1:-1].split(",") if x.strip()]
            else:
                target[k] = _parse_yaml_scalar(v_str, k)
    if cur:
        _append_ob(_parse_clash_proxy_dict(cur))
    return out


def parse_nodes_payload(text: str) -> dict:
    """
    Auto-detect and parse:
      1. sing-box / Mirage-rs JSON (config or outbounds array)
      2. Plain or Base64-encoded share-link URIs (mirage/vless/vmess/trojan/ss/hy2/tuic)
      3. Clash / Mihomo YAML `proxies:` section
    """
    raw = str(text or "").strip()
    if not raw:
        raise ValueError("Empty node/subscription input.")

    warnings = []
    if raw.startswith("{") or raw.startswith("["):
        try:
            obj = json.loads(raw)
            cand = obj.get("outbounds", []) if isinstance(obj, dict) else obj
            if isinstance(cand, list):
                skip_types = {"direct", "block", "dns", "selector", "urltest", "fallback", "load_balance"}
                nodes = [x for x in cand if isinstance(x, dict) and str(x.get("type", "")).lower() not in skip_types and (x.get("server") or x.get("endpoint"))]
                if nodes:
                    return {"ok": True, "format": "json", "count": len(nodes), "outbounds": _dedup_tags(nodes), "warnings": warnings}
        except json.JSONDecodeError:
            pass

    if re.search(r"^proxies\s*:", raw, re.M):
        nodes = _parse_clash_yaml_proxies(raw)
        if nodes:
            return {"ok": True, "format": "clash-yaml", "count": len(nodes), "outbounds": _dedup_tags(nodes), "warnings": warnings}

    uri_re = re.compile(r"^(mirage|vless|vmess|trojan|ss|hysteria2|hy2|tuic|anytls|shadowtls|naive(?:\+https|\+quic)?|wireguard|wg)://", re.I)
    lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
    if not any(uri_re.match(ln) for ln in lines):
        try:
            decoded = _b64_decode_text("".join(lines))
            d_lines = [ln.strip() for ln in decoded.splitlines() if ln.strip()]
            if any(uri_re.match(ln) for ln in d_lines):
                lines = d_lines
        except Exception:
            pass

    outbounds = []
    for ln in lines:
        low = ln.lower()
        try:
            parsed_item = None
            if low.startswith("mirage://"):
                parsed_item = _parse_mirage_uri(ln)
            elif low.startswith("vless://"):
                parsed_item = _parse_vless_uri(ln)
            elif low.startswith("vmess://"):
                parsed_item = _parse_vmess_uri(ln)
            elif low.startswith("trojan://"):
                parsed_item = _parse_trojan_uri(ln)
            elif low.startswith("ss://"):
                parsed_item = _parse_ss_uri(ln)
            elif low.startswith("hysteria2://") or low.startswith("hy2://"):
                parsed_item = _parse_hy2_uri(ln)
            elif low.startswith("tuic://"):
                parsed_item = _parse_tuic_uri(ln)
            elif low.startswith("anytls://"):
                parsed_item = _parse_anytls_uri(ln)
            elif low.startswith("shadowtls://"):
                parsed_item = _parse_shadowtls_uri(ln)
            elif low.startswith(("naive://", "naive+https://", "naive+quic://")):
                parsed_item = _parse_naive_uri(ln)
            elif low.startswith(("wireguard://", "wg://")):
                parsed_item = _parse_wireguard_uri(ln)
            if isinstance(parsed_item, list):
                outbounds.extend(parsed_item)
            elif parsed_item:
                outbounds.append(parsed_item)
        except Exception as exc:
            warnings.append(f"Skipped line ({ln[:36]}...): {exc}")

    if not outbounds:
        raise ValueError("No supported nodes found (supports mirage/vless/vmess/trojan/ss/hy2/tuic/anytls/shadowtls/naive/wireguard URIs, Base64, Clash YAML, or JSON).")

    return {
        "ok": True,
        "format": "share-uri",
        "count": len(outbounds),
        "outbounds": _dedup_tags(outbounds),
        "warnings": warnings[:10],
    }


def fetch_and_parse_subscription(url: str, timeout: int = 20) -> dict:
    target = str(url or "").strip()
    parsed = urllib.parse.urlsplit(target)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Subscription URL must start with http:// or https://")
    req = urllib.request.Request(
        target,
        headers={"User-Agent": "sing-box/1.12.0 (Debian-KVM-Appliance)"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = resp.read(MAX_SUB_BYTES + 1)
            if len(data) > MAX_SUB_BYTES:
                raise ValueError("Subscription response exceeds 4 MiB limit.")
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Failed to fetch subscription: {exc}") from exc

    res = parse_nodes_payload(data.decode("utf-8", errors="replace"))
    res["source_url"] = target
    return res
