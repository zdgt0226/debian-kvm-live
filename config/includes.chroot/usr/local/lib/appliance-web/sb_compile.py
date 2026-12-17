"""
Compiles the unified gateway profile into sing-box 1.11+/1.14 JSON or mirage-rs JSON (pure functions).
"""

import copy
import re
import urllib.error
import urllib.parse
import urllib.request

import sb_common
import sb_profile


MIRAGE_SUPPORTED_NODE_TYPES = {"mirage", "pyreality", "shadowsocks", "wireguard"}

SINGBOX_SUPPORTED_NODE_TYPES = {
    "vless", "vmess", "trojan", "shadowsocks", "hysteria2", "hysteria",
    "tuic", "anytls", "shadowtls", "naive", "wireguard", "ssh", "socks", "http",
}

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
            mems = sb_profile.match_urltest_group_nodes(g, compat_nodes, allowed_group_tags=safe_children)
            if resolved_map.get(gtag) != mems:
                resolved_map[gtag] = mems
                changed = True
        if not changed:
            break

    pairs = []
    active_tags = []
    warns = []
    # Phase 2 P5 (honk 'final'): an explicit final target takes precedence over
    # the implicit first-group fallback for zero-member groups. Valid finals:
    # 'direct', 'block', or a compatible-node tag (save-time validation in
    # gw_profile._validate_group_finals rejects unknown targets first).
    final_ok = {"direct", "block"} | {str(c.get("tag") or "").strip() for c in (compat_nodes or []) if c.get("tag")}
    for idx, g in enumerate(groups):
        gtag = g["tag"]
        mems = resolved_map.get(gtag) or []
        if not mems:
            fin = str(g.get("final") or "").strip()
            if fin in final_ok:
                mems = [fin]
            elif idx == 0:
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

def _parse_simple_domain_entries(entries: list) -> dict:
    """Parse Simple Routing domain lines into sing-box/mirage-rs matcher buckets."""
    out = {"domain": [], "domain_suffix": [], "domain_keyword": [], "domain_regex": []}
    for raw in entries or []:
        s = str(raw or "").strip()
        if not s:
            continue
        low = s.lower()
        if low.startswith("full:"):
            v = s[5:].strip().lstrip(".")
            if v:
                out["domain"].append(v)
        elif low.startswith("keyword:"):
            v = s[8:].strip()
            if v:
                out["domain_keyword"].append(v)
        elif low.startswith("regexp:"):
            v = s[7:].strip()
            if v:
                out["domain_regex"].append(v)
        else:
            v = s.lstrip(".")
            if v:
                out["domain_suffix"].append(v)
    return {k: list(dict.fromkeys(v)) for k, v in out.items() if v}


def _apply_ruleset_mirror(url: str, mirror: str) -> str:
    m = str(mirror or "").strip().rstrip("/")
    if not m or not re.match(r"^https?://\S+$", m):
        return url
    if url.startswith(("https://raw.githubusercontent.com/", "https://github.com/")):
        return f"{m}/{url}"
    return url


def _is_ip_only_ruleset_tag_or_url(tag_or_url: str) -> bool:
    tl = str(tag_or_url or "").lower()
    base = tl.rsplit("/", 1)[-1].split("?", 1)[0]
    return (
        tl.startswith("geoip")
        or "-ip." in base
        or "_ip." in base
        or tl.endswith("-ip")
        or tl.endswith("_ip")
    )


def _expand_simple_routing_for_singbox(
    p: dict,
    valid_outbound_tags: set,
    compiled_nodes: list,
    outbounds: list,
    sel_tag: str,
    is_111: bool,
    is_112: bool,
    use_fakeip: bool,
    warnings: list,
    smart_takeover_tag: str = "",
) -> tuple:
    """Compile profile['simple_routing'] into outbounds/route_rules/dns_rules/rule_sets for sing-box."""
    sr = p.get("simple_routing") or {}
    raw_def = str(sr.get("default_outbound") or sel_tag).strip() or sel_tag
    def_is_block = raw_def in ("block", "__reject__", "__drop__")
    if def_is_block:
        effective_default_ob = sel_tag if is_111 else "block"
    elif raw_def in valid_outbound_tags:
        effective_default_ob = raw_def
    else:
        warnings.append(f"Simple routing default outbound '{raw_def}' not found; falling back to '{sel_tag}'.")
        effective_default_ob = sel_tag

    # Smart Select (智能优选) takeover: route every rule with target "default"
    # through the hot-switchable smart-select pool instead of the plain proxy
    # selector. Per-rule explicit targets, direct, block, detour & fallback stay untouched.
    if smart_takeover_tag and not def_is_block and smart_takeover_tag in valid_outbound_tags:
        effective_default_ob = smart_takeover_tag

    # 1. Default Outbound Failover chain -> sr-default-auto urltest
    # (skipped under Smart Select takeover: the pool selector already provides failover)
    if not def_is_block and not smart_takeover_tag and effective_default_ob not in ("direct", "block"):
        valid_fbs = [
            fb for fb in (sr.get("fallback_outbounds") or [])
            if fb in valid_outbound_tags and fb != effective_default_ob and fb not in ("block", "__reject__", "__drop__")
        ]
        if valid_fbs:
            auto_tag = "sr-default-auto"
            seq = 2
            while auto_tag in valid_outbound_tags:
                auto_tag = f"sr-default-auto-{seq}"
                seq += 1
            outbounds.append({
                "type": "urltest",
                "tag": auto_tag,
                "outbounds": [effective_default_ob, *valid_fbs],
                "url": str(sr.get("health_url") or "https://www.gstatic.com/generate_204"),
                "interval": str(sr.get("health_interval") or "5m"),
                "tolerance": int(sr.get("health_tolerance") if sr.get("health_tolerance") is not None else 50),
            })
            valid_outbound_tags.add(auto_tag)
            effective_default_ob = auto_tag

    nodes_by_tag = {str(n.get("tag") or ""): n for n in (compiled_nodes or []) if isinstance(n, dict) and n.get("tag")}
    mirror = str(sr.get("ruleset_mirror") or "").strip()
    dl_detour = "direct" if mirror else (
        effective_default_ob if effective_default_ob not in ("direct", "block") else sel_tag
    )
    if dl_detour not in valid_outbound_tags and dl_detour != "direct":
        dl_detour = sel_tag if sel_tag in valid_outbound_tags else "direct"

    sr_route_rules = []
    sr_dns_rules = []
    rs_by_url = {}
    used_rs_tags = set()

    # Device-level source-CIDR overrides (#4): force-mode rules lead the route
    # table (behind a private-direct loopback guard), default-mode rules trail
    # the regular simple-routing rules.
    force_devs = []
    default_devs = []
    for d in sr.get("device_overrides") or []:
        if not isinstance(d, dict) or d.get("enabled") is False:
            continue
        dev_cidrs = [str(c).strip() for c in (d.get("source_ip_cidr") or []) if str(c).strip()]
        if not dev_cidrs:
            continue
        dev_name = str(d.get("name") or d.get("id") or "device").strip() or "device"
        dev_mode = str(d.get("mode") or "force").strip().lower()
        dev_entry = (dev_name, dev_cidrs, str(d.get("target") or "default").strip() or "default")
        (default_devs if dev_mode == "default" else force_devs).append(dev_entry)

    def _resolve_dev_target(raw_tgt: str, dev_name: str) -> tuple:
        """Resolve a device-override target into (rule_ob, is_block)."""
        if raw_tgt == "default":
            if def_is_block:
                return "block", True
            return effective_default_ob, False
        if raw_tgt in ("block", "__reject__", "__drop__"):
            return "block", True
        if raw_tgt in valid_outbound_tags:
            return raw_tgt, False
        warnings.append(
            f"Device override '{dev_name}' target '{raw_tgt}' not found; routed to '{effective_default_ob}'."
        )
        if def_is_block:
            return "block", True
        return effective_default_ob, False

    def _emit_dev_rules(devs: list) -> None:
        for dev_name, dev_cidrs, raw_tgt in devs:
            rule_ob, is_blk = _resolve_dev_target(raw_tgt, dev_name)
            if is_blk and is_111:
                sr_route_rules.append({"source_ip_cidr": dev_cidrs, "action": "reject"})
            elif is_blk:
                sr_route_rules.append({"source_ip_cidr": dev_cidrs, "outbound": "block"})
            else:
                sr_route_rules.append({"source_ip_cidr": dev_cidrs, "outbound": rule_ob})

    if force_devs:
        # LAN loopback guard: private destinations must never enter the proxy path
        # while a device-level force override exists.
        sr_route_rules.append({"ip_is_private": True, "outbound": "direct"})
        _emit_dev_rules(force_devs)

    def _register_remote_rs(tag_hint: str, raw_url: str) -> str:
        eff_url = _apply_ruleset_mirror(raw_url, mirror)
        if eff_url in rs_by_url:
            return rs_by_url[eff_url]["tag"]
        clean_hint = re.sub(r"[^a-zA-Z0-9_-]+", "-", str(tag_hint or "srs")).strip("-")[:48] or "srs"
        rs_tag = clean_hint
        idx = 2
        while rs_tag in used_rs_tags:
            rs_tag = f"{clean_hint[:42]}-{idx}"
            idx += 1
        used_rs_tags.add(rs_tag)
        fmt = "source" if eff_url.lower().split("?", 1)[0].endswith(".json") else "binary"
        rs_by_url[eff_url] = {
            "tag": rs_tag,
            "type": "remote",
            "format": fmt,
            "url": eff_url,
            "download_detour": dl_detour,
            "update_interval": "1d",
        }
        return rs_tag

    for r in sr.get("rules") or []:
        if not isinstance(r, dict) or r.get("enabled") is False:
            continue
        rid = str(r.get("id") or "sr").strip()
        rname = str(r.get("name") or rid).strip()
        raw_tgt = str(r.get("target") or "default").strip() or "default"
        is_block = raw_tgt in ("block", "__reject__", "__drop__")
        if raw_tgt == "default":
            if def_is_block:
                is_block = True
                rule_ob = "block"
            else:
                rule_ob = effective_default_ob
        elif is_block:
            rule_ob = "block"
        elif raw_tgt in valid_outbound_tags:
            rule_ob = raw_tgt
        else:
            warnings.append(f"Simple rule '{rname}' target '{raw_tgt}' not found; routed to '{effective_default_ob}'.")
            if def_is_block:
                is_block = True
                rule_ob = "block"
            else:
                rule_ob = effective_default_ob

        # Optional per-rule pre-proxy detour (only valid for concrete proxy nodes)
        detour_tag = str(r.get("detour") or "").strip()
        if not is_block and detour_tag:
            if rule_ob in nodes_by_tag and detour_tag in valid_outbound_tags and detour_tag != rule_ob:
                cloned = copy.deepcopy(nodes_by_tag[rule_ob])
                det_name = f"sr-detour-{rid}"
                seq = 2
                while det_name in valid_outbound_tags:
                    det_name = f"sr-detour-{rid}-{seq}"
                    seq += 1
                cloned["tag"] = det_name
                cloned["detour"] = detour_tag
                outbounds.append(cloned)
                valid_outbound_tags.add(det_name)
                rule_ob = det_name
            else:
                warnings.append(
                    f"Simple rule '{rname}' pre-proxy detour '{detour_tag}' requires a concrete proxy node target; skipped detour."
                )

        # Optional per-rule failover
        fb_tag = str(r.get("fallback") or "").strip()
        if not is_block and rule_ob not in ("direct", "block") and fb_tag:
            if fb_tag in valid_outbound_tags and fb_tag not in ("block", "__reject__", "__drop__") and fb_tag != rule_ob:
                fb_grp = f"sr-fb-{rid}"
                seq = 2
                while fb_grp in valid_outbound_tags:
                    fb_grp = f"sr-fb-{rid}-{seq}"
                    seq += 1
                outbounds.append({
                    "type": "urltest",
                    "tag": fb_grp,
                    "outbounds": [rule_ob, fb_tag],
                    "url": str(sr.get("health_url") or "https://www.gstatic.com/generate_204"),
                    "interval": str(sr.get("health_interval") or "5m"),
                    "tolerance": int(sr.get("health_tolerance") if sr.get("health_tolerance") is not None else 50),
                })
                valid_outbound_tags.add(fb_grp)
                rule_ob = fb_grp

        # Collect matchers from builtin_sets + custom_ruleset_urls + domains + ips
        ip_is_private = False
        dom_vals = {"domain": [], "domain_suffix": [], "domain_keyword": [], "domain_regex": []}
        ip_cidrs = []
        route_rs_tags = []
        dns_rs_tags = []

        for bkey in r.get("builtin_sets") or []:
            meta = sb_profile.SIMPLE_BUILTIN_SETS.get(bkey)
            if not meta:
                continue
            if meta.get("ip_is_private"):
                ip_is_private = True
            if meta.get("domain_suffix"):
                dom_vals["domain_suffix"].extend(meta["domain_suffix"])
            if meta.get("ip_cidr"):
                ip_cidrs.extend(meta["ip_cidr"])
            if meta.get("srs_url"):
                rtag = _register_remote_rs(meta.get("srs_tag") or bkey, meta["srs_url"])
                route_rs_tags.append(rtag)
                if not meta.get("ip_only"):
                    dns_rs_tags.append(rtag)

        for idx_u, u in enumerate(r.get("custom_ruleset_urls") or []):
            base_u = u.rsplit("/", 1)[-1].split("?", 1)[0]
            base_stem = re.sub(r"\.(srs|json)$", "", base_u, flags=re.I) or f"{rid}-url-{idx_u + 1}"
            rtag = _register_remote_rs(f"sr-{base_stem}", u)
            route_rs_tags.append(rtag)
            if not _is_ip_only_ruleset_tag_or_url(u):
                dns_rs_tags.append(rtag)

        parsed_dom = _parse_simple_domain_entries(r.get("domains") or [])
        for dk, dv in parsed_dom.items():
            dom_vals[dk].extend(dv)
        if r.get("ips"):
            ip_cidrs.extend(r["ips"])

        # Deduplicate matchers
        for dk in dom_vals:
            dom_vals[dk] = list(dict.fromkeys(dom_vals[dk]))
        ip_cidrs = list(dict.fromkeys(ip_cidrs))
        route_rs_tags = list(dict.fromkeys(route_rs_tags))
        dns_rs_tags = list(dict.fromkeys(dns_rs_tags))

        r_entry = {}
        if ip_is_private:
            r_entry["ip_is_private"] = True
        for dk in ("domain", "domain_suffix", "domain_keyword", "domain_regex"):
            if dom_vals[dk]:
                r_entry[dk] = dom_vals[dk] if len(dom_vals[dk]) > 1 else dom_vals[dk][0]
        if ip_cidrs:
            r_entry["ip_cidr"] = ip_cidrs if len(ip_cidrs) > 1 else ip_cidrs[0]
        if route_rs_tags:
            r_entry["rule_set"] = route_rs_tags if len(route_rs_tags) > 1 else route_rs_tags[0]

        if not r_entry:
            continue

        if is_block:
            if is_111:
                r_entry["action"] = "reject"
            else:
                r_entry["outbound"] = "block"
        else:
            r_entry["outbound"] = rule_ob
        sr_route_rules.append(r_entry)

        # Corresponding DNS rule for domain-capable matchers
        d_entry = {}
        for dk in ("domain", "domain_suffix", "domain_keyword", "domain_regex"):
            if dom_vals[dk]:
                d_entry[dk] = dom_vals[dk] if len(dom_vals[dk]) > 1 else dom_vals[dk][0]
        if dns_rs_tags:
            d_entry["rule_set"] = dns_rs_tags if len(dns_rs_tags) > 1 else dns_rs_tags[0]
        if d_entry:
            if is_block:
                if is_111:
                    d_entry["action"] = "reject"
                    sr_dns_rules.append(d_entry)
            elif rule_ob == "direct":
                d_entry["server"] = "dns-local"
                sr_dns_rules.append(d_entry)
            elif is_112 and use_fakeip and bool(r.get("fakedns", False)):
                d_entry["query_type"] = ["A", "AAAA"]
                d_entry["server"] = "dns-fakeip"
                d_entry["rewrite_ttl"] = 1
                sr_dns_rules.append(d_entry)
            else:
                d_entry["server"] = "dns-remote"
                sr_dns_rules.append(d_entry)

    # default-mode device overrides trail the regular simple-routing rules
    # (they still land before route.final, which is a block-level key).
    _emit_dev_rules(default_devs)

    return effective_default_ob, def_is_block, sr_route_rules, sr_dns_rules, list(rs_by_url.values())


def compile_to_singbox(profile: dict, version_str: str = "", ss_share: dict = None) -> tuple:
    """Compile unified Gateway Profile into a validated sing-box JSON dict + warnings list."""
    p = sb_profile.normalize_gateway_profile(profile)
    ver = sb_common._parse_version_tuple(version_str)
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

    # 2b. Smart Select (智能优选): filter the clean-node pool into a hot-switchable
    # selector group; with takeover_default it becomes the default proxy path.
    sr_enabled = bool((p.get("simple_routing") or {}).get("enabled", False))
    smart_takeover_tag = ""
    smart_cfg = p.get("smart_select") or {}
    if smart_cfg.get("enabled"):
        ss_res = sb_profile.filter_smart_select_candidates(smart_cfg, raw_compat_nodes)
        if ss_res["candidates"]:
            ss_tag = sb_profile.SMART_SELECT_TAG
            outbounds.append({
                "type": "selector",
                "tag": ss_tag,
                "outbounds": list(ss_res["candidates"]),
                "default": ss_res["baseline"],
            })
            valid_outbound_tags.add(ss_tag)
            selector_outbounds = [ss_tag, *[t for t in selector_outbounds if t != ss_tag]]
            for ob in outbounds:
                if ob.get("type") == "selector" and ob.get("tag") == sel_tag:
                    ob["outbounds"] = list(selector_outbounds)
                    break
            if smart_cfg.get("takeover_default", True):
                smart_takeover_tag = ss_tag
        else:
            warnings.append("Smart Select enabled but 0 compatible candidate nodes matched after filtering; skipped.")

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

    sr_route_rules = []
    sr_dns_rules = []
    sr_rule_sets = []

    defined_rs_tags = {
        str(rs.get("tag") or "").strip()
        for rs in (route_cfg.get("rule_sets") or [])
        if isinstance(rs, dict) and str(rs.get("tag") or "").strip()
    }

    dns_servers = []
    dns_rules = []
    use_fakeip = bool(dns_cfg.get("fakeip_enabled"))
    mirror_route_dns = bool(dns_cfg.get("mirror_route_rules", True))

    if sr_enabled:
        final_ob, final_is_block, sr_route_rules, sr_dns_rules, sr_rule_sets = _expand_simple_routing_for_singbox(
            p=p,
            valid_outbound_tags=valid_outbound_tags,
            compiled_nodes=compiled_nodes,
            outbounds=outbounds,
            sel_tag=sel_tag,
            is_111=is_111,
            is_112=is_112,
            use_fakeip=use_fakeip,
            warnings=warnings,
            smart_takeover_tag=smart_takeover_tag,
        )
    elif smart_takeover_tag and final_ob == sel_tag:
        # Smart Select takeover without simple routing: the plain proxy selector is
        # replaced as the final/default proxy path.
        final_ob = smart_takeover_tag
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
    if sr_enabled:
        dns_rules.extend(sr_dns_rules)
    elif mirror_route_dns:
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

    # Static DNS Hosts (#6): LAN-resolvable domains served locally with the
    # highest rule priority (ahead of FakeIP / remote resolvers).
    hosts_map = {}
    for h in (dns_cfg.get("hosts") or []):
        if not isinstance(h, dict) or h.get("enabled") is False:
            continue
        dom = str(h.get("domain") or "").strip().lower()
        ips = [str(x).strip() for x in (h.get("ips") or []) if str(x).strip()]
        if dom and ips:
            hosts_map[dom] = ips
    if hosts_map:
        if is_112:
            dns_servers.append({"type": "hosts", "tag": "dns-hosts", "predefined": hosts_map})
            dns_rules.insert(0, {"domain": list(hosts_map.keys()), "server": "dns-hosts"})
        elif is_111:
            for dom, ips in hosts_map.items():
                dns_rules.insert(0, {
                    "domain": [dom],
                    "action": "predefined",
                    "rcode": "NOERROR",
                    "answer": [f"{dom}. 60 IN {'AAAA' if ':' in ip else 'A'} {ip}" for ip in ips],
                })
        else:
            warnings.append("Static DNS hosts (dns.hosts) require sing-box >= 1.11; entries were ignored.")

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

    if sr_enabled:
        route_rules.extend(sr_route_rules)
        if final_is_block and is_111:
            route_rules.append({"action": "reject"})
        seen_rs = {rs["tag"] for rs in sr_rule_sets if isinstance(rs, dict) and rs.get("tag")}
        rule_sets = list(sr_rule_sets)
        for rs in route_cfg.get("rule_sets") or []:
            if isinstance(rs, dict) and rs.get("tag") and rs["tag"] not in seen_rs:
                rule_sets.append(copy.deepcopy(rs))
                seen_rs.add(rs["tag"])
    else:
        for r in route_cfg.get("rules") or []:
            if not isinstance(r, dict) or r.get("enabled") is False:
                continue
            kind = str(r.get("kind") or r.get("action") or "route").lower()
            if kind == "sniff":
                continue
            if kind == "hijack-dns" and r.get("protocol") in ("dns", ["dns"]):
                continue
            # geosite/geoip are mirage-rs-native matchers; sing-box route rules have no
            # such keys. Emitting the rule without its matcher would silently turn it
            # into a catch-all, so skip such rules with an explicit warning instead.
            if r.get("geosite") or r.get("geoip"):
                has_sb_matcher = any(
                    r.get(mk) not in (None, "", [])
                    for mk in ("protocol", "inbound", "domain", "domain_suffix",
                               "domain_keyword", "domain_regex", "ip_cidr", "port", "rule_set")
                ) or bool(r.get("ip_is_private"))
                if not has_sb_matcher:
                    warnings.append(
                        "Route rule using geosite/geoip matchers is not supported by sing-box "
                        "route rules and was skipped (use domain/rule_set matchers or mirage-rs)"
                    )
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

def compile_to_mirage(profile: dict, ss_share: dict = None) -> tuple:
    """Compile unified Gateway Profile into Mirage-rs schema_version=1 JSON + warnings list."""
    p = sb_profile.normalize_gateway_profile(profile)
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
            ib_iface = str(ib.get("interface") or "").strip()
            if ib_iface.lower() in ("", "auto"):
                ib_iface = sb_common.detect_primary_egress_iface() or "br-lan"
            inbounds.append({
                "type": "transparent",
                "tag": tag,
                "listen": listen,
                "port": port,
                "interface": ib_iface,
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

    # 2b. Smart Select (智能优选): mirrors the sing-box behaviour — clean-pool
    # selector group, baseline first, optional default-path takeover.
    smart_takeover_tag = ""
    smart_cfg = p.get("smart_select") or {}
    if smart_cfg.get("enabled"):
        ss_res = sb_profile.filter_smart_select_candidates(smart_cfg, raw_compat_nodes)
        if ss_res["candidates"]:
            ss_tag = sb_profile.SMART_SELECT_TAG
            ss_candidates = list(ss_res["candidates"])
            ss_baseline = str(ss_res.get("baseline") or "")
            if ss_baseline in ss_candidates:
                ss_candidates.remove(ss_baseline)
                ss_candidates.insert(0, ss_baseline)
            outbounds.append({"type": "selector", "tag": ss_tag, "outbounds": ss_candidates})
            valid_ob_tags.add(ss_tag)
            for ob in outbounds:
                if ob.get("type") == "selector" and ob.get("tag") == sel_tag:
                    ob["outbounds"] = [ss_tag, *[t for t in ob.get("outbounds", []) if t != ss_tag]]
                    break
            if smart_cfg.get("takeover_default", True):
                smart_takeover_tag = ss_tag
        else:
            warnings.append("Smart Select enabled but 0 compatible candidate nodes matched after filtering; skipped.")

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
    m_hosts_map = {}
    for h in (dns_cfg.get("hosts") or []):
        if not isinstance(h, dict) or h.get("enabled") is False:
            continue
        dom = str(h.get("domain") or "").strip().lower()
        ips = [str(x).strip() for x in (h.get("ips") or []) if str(x).strip()]
        if dom and ips:
            m_hosts_map[dom] = ips
    if m_hosts_map:
        advanced_dns["hosts"] = m_hosts_map

    # 4. Routing
    m_rules = []
    sr = p.get("simple_routing") or {}
    if [d for d in (sr.get("device_overrides") or []) if isinstance(d, dict) and d.get("enabled") is not False]:
        warnings.append(
            "Mirage-rs does not compile source_ip_cidr device-level overrides "
            "(simple_routing.device_overrides); enabled entries were skipped."
        )
    if sr.get("enabled"):
        raw_def = str(sr.get("default_outbound") or fallback_ob).strip() or fallback_ob
        if raw_def in ("block", "__reject__", "__drop__"):
            def_ob = "block"
        elif raw_def in valid_ob_tags:
            def_ob = raw_def
        else:
            warnings.append(f"Simple routing default outbound '{raw_def}' not found in Mirage-rs; using '{fallback_ob}'.")
            def_ob = fallback_ob
        if smart_takeover_tag and def_ob != "block":
            # Smart Select takeover: default-path rules go through the pool selector.
            def_ob = smart_takeover_tag
        h_int_sec = _interval_to_seconds(sr.get("health_interval"), 300)
        h_url = str(sr.get("health_url") or "https://www.gstatic.com/generate_204")
        h_tol = int(sr.get("health_tolerance") if sr.get("health_tolerance") is not None else 50)
        if def_ob not in ("direct", "block") and not smart_takeover_tag:
            valid_fbs = [
                fb for fb in (sr.get("fallback_outbounds") or [])
                if fb in valid_ob_tags and fb != def_ob and fb not in ("block", "__reject__", "__drop__")
            ]
            if valid_fbs:
                auto_tag = "sr-default-auto"
                seq = 2
                while auto_tag in valid_ob_tags:
                    auto_tag = f"sr-default-auto-{seq}"
                    seq += 1
                outbounds.append({
                    "type": "urltest",
                    "tag": auto_tag,
                    "outbounds": [def_ob, *valid_fbs],
                    "url": h_url,
                    "interval": h_int_sec,
                    "tolerance": h_tol,
                })
                valid_ob_tags.add(auto_tag)
                def_ob = auto_tag
        for r in sr.get("rules") or []:
            if not isinstance(r, dict) or r.get("enabled") is False:
                continue
            rid = str(r.get("id") or "sr").strip()
            rname = str(r.get("name") or rid).strip()
            if r.get("custom_ruleset_urls"):
                warnings.append(f"Simple rule '{rname}': custom .srs/.json rule-set URLs are not supported by Mirage-rs and were ignored.")
            if r.get("detour"):
                warnings.append(f"Simple rule '{rname}': per-rule pre-proxy detour is not supported by Mirage-rs and was ignored.")
            raw_tgt = str(r.get("target") or "default").strip() or "default"
            if raw_tgt == "default":
                tgt = def_ob
            elif raw_tgt in ("block", "__reject__", "__drop__"):
                tgt = "block"
            elif raw_tgt in valid_ob_tags:
                tgt = raw_tgt
            else:
                warnings.append(f"Simple rule '{rname}' target '{raw_tgt}' not found in Mirage-rs; routed to '{def_ob}'.")
                tgt = def_ob
            fb_tag = str(r.get("fallback") or "").strip()
            if tgt not in ("direct", "block") and fb_tag and fb_tag in valid_ob_tags and fb_tag not in ("block", "__reject__", "__drop__") and fb_tag != tgt:
                fb_grp = f"sr-fb-{rid}"
                seq = 2
                while fb_grp in valid_ob_tags:
                    fb_grp = f"sr-fb-{rid}-{seq}"
                    seq += 1
                outbounds.append({
                    "type": "urltest",
                    "tag": fb_grp,
                    "outbounds": [tgt, fb_tag],
                    "url": h_url,
                    "interval": h_int_sec,
                    "tolerance": h_tol,
                })
                valid_ob_tags.add(fb_grp)
                tgt = fb_grp

            item = {}
            dom_vals = {"domain": [], "domain_suffix": [], "domain_keyword": [], "domain_regex": []}
            ip_cidrs = []
            geosites = []
            geoips = []
            for bkey in r.get("builtin_sets") or []:
                meta = sb_profile.SIMPLE_BUILTIN_SETS.get(bkey)
                if not meta:
                    continue
                if meta.get("ip_is_private"):
                    ip_cidrs.extend(["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"])
                if meta.get("domain_suffix"):
                    dom_vals["domain_suffix"].extend(meta["domain_suffix"])
                if meta.get("ip_cidr"):
                    ip_cidrs.extend(meta["ip_cidr"])
                if meta.get("geosite"):
                    geosites.extend(meta["geosite"])
                if meta.get("geoip"):
                    geoips.extend(meta["geoip"])
            parsed_dom = _parse_simple_domain_entries(r.get("domains") or [])
            for dk, dv in parsed_dom.items():
                dom_vals[dk].extend(dv)
            if r.get("ips"):
                ip_cidrs.extend(r["ips"])

            for dk in ("domain", "domain_suffix", "domain_keyword", "domain_regex"):
                dedup = list(dict.fromkeys(dom_vals[dk]))
                if dedup:
                    item[dk] = dedup
            if geosites:
                item["geosite"] = list(dict.fromkeys(geosites))
            if geoips:
                item["geoip"] = list(dict.fromkeys(geoips))
            if ip_cidrs:
                item["ip_cidr"] = list(dict.fromkeys(ip_cidrs))
            if item:
                item["outbound"] = tgt
                m_rules.append(item)
    else:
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
        if smart_takeover_tag and def_ob == sel_tag:
            # Smart Select takeover without simple routing.
            def_ob = smart_takeover_tag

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
    cfg, _ = compile_to_singbox(sb_profile.default_gateway_profile("sing-box"), version_str=version_str)
    return cfg
