"""
Gateway profile defaults, normalization and urltest-group node matching (pure functions, no side effects).
"""

import copy
import ipaddress
import re


SUPPORTED_ENGINES = ("sing-box", "sing-box-ebpf", "mirage-rs")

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
            "final": "",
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
            # Phase 2 P5 (honk 'final'): empty-group fallback target, passed
            # through as-is; apply_gateway_profile validates it.
            "final": str(g.get("final") or "").strip(),
        })
    if not out:
        out.append({
            "tag": "auto", "match_mode": "manual", "pattern": "", "exclude": "", "manual_nodes": [],
            "mode": "http", "url": "https://www.gstatic.com/generate_204", "interval": "5m", "tolerance": 50, "final": "",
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
