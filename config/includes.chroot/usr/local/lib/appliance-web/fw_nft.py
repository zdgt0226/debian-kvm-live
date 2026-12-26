"""
nftables rendering, application with rollback, ruleset introspection/parsing, live set mutation, bounded nftrace and firewall overview.
"""

import difflib
import ipaddress
import json
import os
import re
import subprocess
import tempfile
import threading
import time
from pathlib import Path

import wg_common
import fw_rollback
import fw_rules
import persistence_mgr


FW_JSON = wg_common.APP_CONF_DIR / "firewall.json"

NFT_CONF = Path("/etc/nftables.conf")

def _atomic_write_text(path: Path, text: str, mode: int = 0o644) -> None:
    """Crash-safe write: stage in the same directory, fsync, chmod, then os.replace."""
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

def render_nftables_conf(fw_cfg: dict) -> str:
    input_pol = fw_cfg.get("input_policy", "drop")
    fwd_pol = fw_cfg.get("forward_policy", "accept")
    if input_pol not in ("accept", "drop") or fwd_pol not in ("accept", "drop"):
        raise ValueError("input_policy and forward_policy must be accept or drop")

    wan_if = fw_rules._safe_iface(fw_cfg.get("wan_iface", ""))
    lan_if = fw_rules._safe_iface(fw_cfg.get("lan_iface", ""))
    transit_if = fw_rules._safe_iface(fw_cfg.get("transit_iface", "br-transit"))
    nat_lan_to_wan = bool(fw_cfg.get("nat_lan_to_wan", False))
    protect_wan_mgmt = bool(fw_cfg.get("protect_wan_mgmt", True))
    rfc1918_only = bool(fw_cfg.get("rfc1918_mgmt_only", True))

    wg_linked = fw_rules.build_wg_linked_rules(fw_cfg)
    ss_linked = fw_rules.build_ss_share_linked_rules()
    try:
        # v5 plugin linkage: fail-soft — plugin subsystem errors must never
        # break the main firewall rendering.
        plugin_linked = fw_rules.build_plugin_linked_rules(fw_cfg)
    except Exception:
        plugin_linked = []

    # 1. Named Sets
    set_blocks = []
    seen_sets = set()
    for s in fw_cfg.get("sets") or []:
        sname = fw_rules._safe_ident(s.get("name", ""), "set name")
        if sname in seen_sets:
            raise ValueError(f"Duplicate set name: {sname}")
        seen_sets.add(sname)
        stype = str(s.get("type", "ipv4_addr")).strip()
        if stype not in ("ipv4_addr", "ipv6_addr", "inet_service", "ifname", "iface_index"):
            raise ValueError(f"Set '{sname}': unsupported type '{stype}'")
        flags = [f.strip() for f in (s.get("flags") or []) if f.strip() in ("interval", "dynamic", "timeout")]
        timeout = fw_rules._safe_timeout(s.get("timeout", ""))
        if timeout and "timeout" not in flags:
            flags.append("timeout")
        elems = []
        for raw_el in s.get("elements") or []:
            e_str = str(raw_el).strip()
            if e_str:
                elems.append(fw_rules._validate_set_element(e_str, stype))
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
        sc_name = fw_rules._safe_ident(sc.get("name", ""), "sub-chain name")
        if sc_name in ("input", "forward", "output", "prerouting", "postrouting"):
            raise ValueError(f"Sub-chain name '{sc_name}' conflicts with a base chain")
        if sc_name not in subchain_rules:
            subchain_rules[sc_name] = []
            subchain_order.append(sc_name)

    # 3. Verdict Maps (vmaps)
    vmap_blocks = []
    vmap_hooks = {"input": [], "forward": []}
    for vm in fw_cfg.get("vmaps") or []:
        vname = fw_rules._safe_ident(vm.get("name", ""), "vmap name")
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
            k_fmt = fw_rules._validate_set_element(raw_k, ktype)
            if raw_v in ("accept", "drop", "return", "continue"):
                v_fmt = raw_v
            elif raw_v.startswith(("jump ", "goto ")):
                op, tgt = raw_v.split(" ", 1)
                tgt_id = fw_rules._safe_ident(tgt.strip(), "vmap target chain")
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
    if plugin_linked:
        counter_decls.append("counter plugin_fw {}")
    if ft_cfg.get("enabled"):
        ft_name = fw_rules._safe_ident(ft_cfg.get("name", "fastpath") or "fastpath", "flowtable name")
        ft_devs = [fw_rules._safe_iface(d) for d in (ft_cfg.get("devices") or []) if str(d).strip()]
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
        'meta l4proto { tcp, udp } socket transparent 1 accept comment "transparent-proxy"',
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
    for r in plugin_linked:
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
        c, expr = fw_rules._format_custom_rule(raw_rule, counter_name=cname, valid_subchains=subchain_order, named_counters_out=used_cnames)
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
        tname = fw_rules._safe_ident(tbl.get("name", ""), "table name")
        tkey = (fam, tname)
        if tkey in reserved_tables:
            raise ValueError(f"Table '{fam} {tname}' is reserved by the appliance")
        if tkey in seen_custom_tables:
            raise ValueError(f"Duplicate custom table '{fam} {tname}'")
        seen_custom_tables.add(tkey)

        tbl_chains = tbl.get("chains") or []
        sub_names_in_tbl = {
            fw_rules._safe_ident(c.get("name", ""), "chain name")
            for c in tbl_chains
            if not c.get("is_base", True)
        }
        tbl_blocks = []

        # Per-table Sets (full parity with appliance_fw!)
        seen_tsets = set()
        for s in tbl.get("sets") or []:
            sname = fw_rules._safe_ident(s.get("name", ""), "set name")
            if sname in seen_tsets:
                raise ValueError(f"Duplicate set '{sname}' in {fam} {tname}")
            seen_tsets.add(sname)
            stype = str(s.get("type", "ipv4_addr")).strip()
            if stype not in ("ipv4_addr", "ipv6_addr", "inet_service", "ifname", "iface_index"):
                raise ValueError(f"Set '{sname}': unsupported type '{stype}'")
            flags = [f.strip() for f in (s.get("flags") or []) if f.strip() in ("interval", "dynamic", "timeout")]
            timeout = fw_rules._safe_timeout(s.get("timeout", ""))
            if timeout and "timeout" not in flags:
                flags.append("timeout")
            elems = [fw_rules._validate_set_element(str(e).strip(), stype) for e in (s.get("elements") or []) if str(e).strip()]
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
            vname = fw_rules._safe_ident(vm.get("name", ""), "map name")
            ktype = str(vm.get("key_type", "ifname")).strip()
            if ktype not in ("ifname", "ipv4_addr", "inet_service"):
                raise ValueError(f"map '{vname}': unsupported key_type '{ktype}'")
            m_elems = []
            for ent in vm.get("entries") or []:
                raw_k = str(ent.get("key", "")).strip()
                raw_v = str(ent.get("verdict", "")).strip()
                if not raw_k or not raw_v:
                    continue
                k_fmt = fw_rules._validate_set_element(raw_k, ktype)
                if raw_v in ("accept", "drop", "return", "continue"):
                    v_fmt = raw_v
                elif raw_v.startswith(("jump ", "goto ")):
                    op_j, tgt_j = raw_v.split(" ", 1)
                    tgt_id = fw_rules._safe_ident(tgt_j.strip(), "map target chain")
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
            ftn = fw_rules._safe_ident(ft.get("name", "fastpath"), "flowtable name")
            fdevs = [fw_rules._safe_iface(d) for d in (ft.get("devices") or []) if str(d).strip()]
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
            cname = fw_rules._safe_ident(ch.get("name", ""), "chain name")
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
                    dev = fw_rules._safe_iface(ch.get("device", ""))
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
                    expr = fw_rules._compile_statement_list(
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
                    _, expr = fw_rules._format_custom_rule(r_copy, counter_name="", valid_subchains=sub_names_in_tbl)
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
    r = wg_common._run(["nft", "-j", "list", "table", "inet", table_name], timeout=8)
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
    with wg_common._config_lock():
        # M4 (If-Match): reject stale applies before any write; "revision" is
        # transport-only and must never land in firewall.json.
        persistence_mgr.check_expected_revision(FW_JSON, (fw_cfg or {}).get("revision"), "firewall")
        existing = fw_rules.load_fw_config()
        cfg = fw_rules.default_fw_config()
        if isinstance(existing.get("policy_routing"), dict):
            cfg["policy_routing"] = existing["policy_routing"]
        clean_in = dict(fw_cfg or {})
        clean_in.pop("safe_mode", None)
        clean_in.pop("revision", None)
        cfg.update(clean_in)

        rendered = render_nftables_conf(cfg)
        tmp_dir = "/run" if os.access("/run", os.W_OK) else None
        fd, tmp_nft = tempfile.mkstemp(prefix="nft-check-", suffix=".conf", dir=tmp_dir)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(rendered)
            chk = wg_common._run(["nft", "-c", "-f", tmp_nft])
            if chk.returncode != 0:
                raise ValueError(f"nftables syntax check failed:\n{chk.stderr.strip()}")
        finally:
            try:
                os.unlink(tmp_nft)
            except OSError:
                pass

        fw_rollback._apply_ip_forward(bool(cfg.get("ip_forward", True)))

        wg_common.APP_CONF_DIR.mkdir(parents=True, exist_ok=True)
        prev_nft = NFT_CONF.read_text(encoding="utf-8") if NFT_CONF.is_file() else None
        prev_json = FW_JSON.read_text(encoding="utf-8") if FW_JSON.is_file() else None

        _atomic_write_text(NFT_CONF, rendered)
        _atomic_write_text(FW_JSON, json.dumps(cfg, ensure_ascii=False, indent=2) + "\n")

        app = wg_common._run(["nft", "-f", str(NFT_CONF)])
        if app.returncode != 0:
            if prev_nft is not None:
                _atomic_write_text(NFT_CONF, prev_nft)
            else:
                NFT_CONF.unlink(missing_ok=True)
            if prev_json is not None:
                _atomic_write_text(FW_JSON, prev_json)
            else:
                FW_JSON.unlink(missing_ok=True)
            raise RuntimeError(f"Failed to apply nftables ruleset:\n{app.stderr.strip()}")

        fw_rollback._reapply_ebpf_fw_if_active()

        # Clean up any user-defined custom tables that were removed from firewall.json
        try:
            prev_parsed = json.loads(prev_json) if prev_json else {}
            prev_ct = {(t.get("family", "inet"), t.get("name", "")) for t in (prev_parsed.get("custom_tables") or []) if t.get("name")}
            new_ct = {(t.get("family", "inet"), t.get("name", "")) for t in (cfg.get("custom_tables") or []) if t.get("name")}
            for fam, tname in sorted(prev_ct - new_ct):
                if (fam, tname) not in {("inet", "appliance_fw"), ("inet", "appliance_proxy"), ("inet", "appliance_ss_guard")}:
                    wg_common._run(["nft", "delete", "table", fam, tname], timeout=8)
        except Exception:
            pass

    if not preserve_rollback:
        fw_rollback._stop_fw_rollback_unit()
        fw_rollback._unlink_fw_rollback_state_file()
        external = False
        state_ok = False
        if safe_mode:
            try:
                fw_rollback._write_fw_rollback_state_file({
                    "pending": True,
                    "deadline_epoch": time.time() + rollback_sec,
                    "prev_nft": prev_nft,
                    "prev_json": prev_json,
                })
                state_ok = True
                external = fw_rollback._arm_fw_systemd_rollback(rollback_sec)
            except OSError:
                external = False
        with fw_rollback._FW_ROLLBACK_LOCK:
            old_t = fw_rollback._FW_ROLLBACK_STATE.get("timer")
            if old_t:
                old_t.cancel()
            if safe_mode:
                if external:
                    fw_rollback._FW_ROLLBACK_STATE["timer"] = None
                else:
                    timer = threading.Timer(rollback_sec, fw_rollback._perform_fw_rollback)
                    timer.daemon = True
                    fw_rollback._FW_ROLLBACK_STATE["timer"] = timer
                fw_rollback._FW_ROLLBACK_STATE["pending"] = True
                fw_rollback._FW_ROLLBACK_STATE["deadline"] = time.monotonic() + rollback_sec
                fw_rollback._FW_ROLLBACK_STATE["prev_nft"] = prev_nft
                fw_rollback._FW_ROLLBACK_STATE["prev_json"] = prev_json
                fw_rollback._FW_ROLLBACK_STATE["has_state_file"] = bool(state_ok)
                if not external:
                    timer.start()
            else:
                fw_rollback._FW_ROLLBACK_STATE["pending"] = False
                fw_rollback._FW_ROLLBACK_STATE["deadline"] = 0.0
                fw_rollback._FW_ROLLBACK_STATE["timer"] = None
                fw_rollback._FW_ROLLBACK_STATE["prev_nft"] = None
                fw_rollback._FW_ROLLBACK_STATE["prev_json"] = None
                fw_rollback._FW_ROLLBACK_STATE["has_state_file"] = False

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
    r = wg_common._run(["nft", "-j", "list", "ruleset"], timeout=10)
    if r.returncode != 0:
        return {"hooks": {h: [] for h in ("ingress", "prerouting", "input", "forward", "output", "postrouting")}, "tables": [], "error": r.stderr.strip()}
    cfg = fw_rules.load_fw_config()
    custom_keys = {(t.get("family", "inet"), t.get("name", "")) for t in (cfg.get("custom_tables") or []) if t.get("name")}
    return parse_nft_json_ruleset(r.stdout, custom_table_keys=custom_keys)

def preview_firewall_diff(fw_cfg: dict) -> dict:
    """Validate candidate nftables config with `nft -c -f` and return unified diff against active /etc/nftables.conf."""
    cfg = fw_rules.default_fw_config()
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
        chk = wg_common._run(["nft", "-c", "-f", tmp_nft])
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
    tname = fw_rules._safe_ident(table or "appliance_fw", "table name")
    if (fam, tname) == ("inet", "appliance_proxy"):
        raise ValueError("table inet appliance_proxy is read-only (managed by sing-box).")
    sname = fw_rules._safe_ident(set_name, "set name")
    if action not in ("add", "delete"):
        raise ValueError("action must be 'add' or 'delete'")
    with wg_common._config_lock():
        cfg = fw_rules.load_fw_config()
        if (fam, tname) == ("inet", "appliance_fw"):
            set_list = cfg.get("sets") or []
        else:
            ct = next((t for t in (cfg.get("custom_tables") or []) if t.get("family") == fam and t.get("name") == tname), None)
            set_list = (ct.get("sets") or []) if ct else []
        target_set = next((s for s in set_list if s.get("name") == sname), None)
        stype = target_set.get("type", "ipv4_addr") if target_set else "ipv4_addr"
        el_fmt = fw_rules._validate_set_element(element, stype)
        to_fmt = fw_rules._safe_timeout(timeout) if action == "add" else ""
        el_expr = f"{el_fmt} timeout {to_fmt}" if to_fmt else el_fmt

        r = wg_common._run(["nft", action, "element", fam, tname, sname, "{", el_expr, "}"], timeout=10)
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
            # Audit A-04: atomic tmp + fsync + replace (no partial firewall.json
            # / nftables.conf on crash); NFT_CONF stays a plain 0644 config file.
            _atomic_write_text(FW_JSON, json.dumps(cfg, ensure_ascii=False, indent=2) + "\n", mode=0o644)
            try:
                rendered = render_nftables_conf(cfg)
                _atomic_write_text(NFT_CONF, rendered, mode=0o644)
            except Exception:
                pass

    return {"ok": True, "message": f"Hot-{action}ed '{element}' on {fam} {tname} @{sname} (zero reload)."}

def delete_live_nft_table(family: str, name: str) -> dict:
    """Explicitly delete a live nftables table (including built-in appliance_fw / appliance_proxy) after user warning."""
    fam = str(family or "inet").strip().lower()
    if fam not in ("inet", "ip", "ip6", "bridge", "netdev"):
        raise ValueError(f"Unsupported table family: {fam}")
    tname = fw_rules._safe_ident(name, "table name")
    r = wg_common._run(["nft", "delete", "table", fam, tname], timeout=8)
    if r.returncode != 0 and "No such file or directory" not in (r.stderr or ""):
        raise RuntimeError(f"Failed to delete table {fam} {tname}: {r.stderr.strip()}")
    if (fam, tname) == ("inet", "appliance_fw"):
        cfg = fw_rules.load_fw_config()
        cfg["enabled"] = False
        # Audit A-04: atomic writes (FW_JSON + NFT_CONF as plain 0644 config).
        _atomic_write_text(FW_JSON, json.dumps(cfg, ensure_ascii=False, indent=2) + "\n", mode=0o644)
        rendered = render_nftables_conf(cfg)
        _atomic_write_text(NFT_CONF, rendered, mode=0o644)
    return {"ok": True, "message": f"Table '{fam} {tname}' deleted from kernel."}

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
        load_r = wg_common._run(["nft", "-f", "-"], input_text=tmp_nft_body, timeout=10)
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
        wg_common._run(["nft", "delete", "table", "inet", "appliance_trace_tmp"], timeout=5)
        _TRACE_LOCK.release()

def get_firewall_overview():
    cfg = fw_rules.load_fw_config()
    live = wg_common._run(["nft", "list", "table", "inet", "appliance_fw"])
    proxy_live = wg_common._run(["nft", "list", "table", "inet", "appliance_proxy"])
    return {
        "config": cfg,
        "revision": persistence_mgr.config_file_revision(FW_JSON),
        "builtin_rules": fw_rules.get_system_builtin_rules(cfg),
        "wg_linked_rules": fw_rules.build_wg_linked_rules(cfg),
        "counters": _read_table_counters("appliance_fw"),
        "proxy_table": {
            "active": proxy_live.returncode == 0,
            "ruleset": proxy_live.stdout if proxy_live.returncode == 0 else "(table inet appliance_proxy inactive — start sing-box to load TPROXY rules)",
            "counters": _read_table_counters("appliance_proxy") if proxy_live.returncode == 0 else {},
        },
        "pipeline": get_nft_pipeline(),
        "rollback": fw_rollback.get_firewall_rollback_status(),
        "rendered": render_nftables_conf(cfg),
        "live_ruleset": live.stdout if live.returncode == 0 else "(table inet appliance_fw not loaded)",
    }
