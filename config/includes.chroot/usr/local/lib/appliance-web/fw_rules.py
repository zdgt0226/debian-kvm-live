"""
Firewall rule model: config defaults/loading, WG & SS-share linked rules, nftables statement validators and rule compiler.
"""

import ipaddress
import json
import re

import wg_common
import wg_core
import fw_nft


SS_SHARE_CONF = wg_common.APP_CONF_DIR / "proxy" / "ss-share.json"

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
    if fw_nft.FW_JSON.exists():
        try:
            data = json.loads(fw_nft.FW_JSON.read_text(encoding="utf-8"))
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
    wg_cfg = wg_core.load_wg_config()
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

def build_plugin_linked_rules(fw_cfg: dict):
    """Auto-linked input allow rules for v5 plugin-declared firewall ports.

    Reads plugin_mgr.get_enabled_firewall_ports() (enabled plugins only):
      - scope "lan": restricted to RFC1918 / link-local sources (same posture as
        the anti-lockout management rules);
      - scope "any": open to all sources, but only because the plugin manifest
        explicitly declared it (audited via the plugin:<id> comment).
    Fail-soft by contract: any exception from the plugin subsystem yields no
    rules and must never break the main firewall.
    """
    try:
        import plugin_mgr
        ports = plugin_mgr.get_enabled_firewall_ports()
    except Exception:
        return []
    linked = []
    for item in ports:
        try:
            pid = str(item.get("plugin_id") or "").strip()
            proto = str(item.get("proto") or "").strip().lower()
            port = item.get("port")
            scope = str(item.get("scope") or "lan").strip().lower() or "lan"
            if proto not in ("tcp", "udp") or not isinstance(port, int) or not (1 <= port <= 65535):
                continue
            custom = re.sub(r'["\\\n\r]', "", str(item.get("comment") or "").strip())[:24]
            tag = f"plugin:{pid}:{proto}:{port}"
            nft_comment = f"{tag} - {custom}" if custom else tag
            nft_comment = nft_comment[:48]
            if scope == "any":
                linked.append({
                    "plugin_id": pid,
                    "kind": "input_port",
                    "chain": "input",
                    "nft": f'{proto} dport {port} counter name plugin_fw accept comment "{nft_comment}"',
                    "desc": f"Allow plugin {pid} {proto.upper()}/{port} from any source (explicit plugin declaration)",
                })
            else:
                linked.append({
                    "plugin_id": pid,
                    "kind": "input_port",
                    "chain": "input",
                    "nft": (f'ip saddr {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 }} '
                            f'{proto} dport {port} counter name plugin_fw accept comment "{nft_comment}"'),
                    "desc": f"Allow plugin {pid} {proto.upper()}/{port} from RFC1918/link-local sources",
                })
                linked.append({
                    "plugin_id": pid,
                    "kind": "input_port",
                    "chain": "input",
                    "nft": f'ip6 saddr fe80::/10 {proto} dport {port} accept comment "{nft_comment}-ll"',
                    "desc": f"Allow plugin {pid} {proto.upper()}/{port} from IPv6 link-local sources",
                })
        except Exception:
            # Per-entry paranoia: one bad plugin declaration must not sink the ruleset.
            continue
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
    res = fw_nft.apply_firewall_config(cfg, safe_mode=False, preserve_rollback=True)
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
