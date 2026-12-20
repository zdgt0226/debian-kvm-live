"""
Policy routing (ip rule/route) validation, application and state reporting driven by the firewall config.
"""

import ipaddress
import json
import re

import persistence_mgr
import wg_common
import fw_rules
import fw_nft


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
    iif = fw_rules._safe_iface(rule.get("iif", ""), allow_wildcard=False)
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
    dev = fw_rules._safe_iface(route.get("dev", ""), allow_wildcard=False)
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
    # Audit A-19: optional If-Match revision token (transport-only — never
    # persisted into firewall.json). Checked INSIDE the config lock so
    # check-then-write stays atomic; stale clients get a 409 before any
    # kernel rule/route mutation happens.
    expected_revision = str(raw.get("revision") or "").strip()
    new_rules = [_validate_pr_rule(r) for r in (raw.get("rules") or []) if isinstance(r, dict)]
    new_routes = [_validate_pr_route(r) for r in (raw.get("routes") or []) if isinstance(r, dict)]

    with wg_common._config_lock():
        persistence_mgr.check_expected_revision(fw_nft.FW_JSON, expected_revision, "firewall")
        cfg = fw_rules.load_fw_config()
        prev_pr = cfg.get("policy_routing") if isinstance(cfg.get("policy_routing"), dict) else {"rules": [], "routes": []}

        # 1. Remove previously managed rules & routes first (clean reconcile without touching unmanaged kernel entries)
        for old_r in prev_pr.get("rules") or []:
            try:
                vr = _validate_pr_rule(old_r)
                if vr.get("enabled", True):
                    wg_common._run(_build_ip_rule_cmd(vr, "del"), timeout=6)
            except Exception:
                pass
        for old_rt in prev_pr.get("routes") or []:
            try:
                vrt = _validate_pr_route(old_rt)
                if vrt.get("enabled", True):
                    wg_common._run(_build_ip_route_cmd(vrt, "del"), timeout=6)
            except Exception:
                pass

        applied_new_routes = []
        applied_new_rules = []
        try:
            # 2. Apply enabled routes first (so tables exist before rules direct traffic into them)
            for rt in new_routes:
                if not rt.get("enabled", True):
                    continue
                res = wg_common._run(_build_ip_route_cmd(rt, "replace"), timeout=8)
                if res.returncode != 0:
                    raise RuntimeError(f"Failed to apply route ({' '.join(_build_ip_route_cmd(rt, 'replace'))}): {res.stderr.strip()}")
                applied_new_routes.append(rt)

            # 3. Apply enabled ip rules (idempotent del + add)
            for rl in new_rules:
                if not rl.get("enabled", True):
                    continue
                wg_common._run(_build_ip_rule_cmd(rl, "del"), timeout=6)
                res = wg_common._run(_build_ip_rule_cmd(rl, "add"), timeout=8)
                if res.returncode != 0:
                    raise RuntimeError(f"Failed to apply rule ({' '.join(_build_ip_rule_cmd(rl, 'add'))}): {res.stderr.strip()}")
                applied_new_rules.append(rl)
        except Exception:
            for rl in applied_new_rules:
                wg_common._run(_build_ip_rule_cmd(rl, "del"), timeout=6)
            for rt in applied_new_routes:
                wg_common._run(_build_ip_route_cmd(rt, "del"), timeout=6)
            for old_rt in prev_pr.get("routes") or []:
                try:
                    vrt = _validate_pr_route(old_rt)
                    if vrt.get("enabled", True):
                        wg_common._run(_build_ip_route_cmd(vrt, "replace"), timeout=6)
                except Exception:
                    pass
            for old_r in prev_pr.get("rules") or []:
                try:
                    vr = _validate_pr_rule(old_r)
                    if vr.get("enabled", True):
                        wg_common._run(_build_ip_rule_cmd(vr, "add"), timeout=6)
                except Exception:
                    pass
            raise

        cfg["policy_routing"] = {"rules": new_rules, "routes": new_routes}
        # Audit A-16/A-19: crash-safe atomic write (tmp + fsync + replace).
        fw_nft._atomic_write_text(fw_nft.FW_JSON, json.dumps(cfg, ensure_ascii=False, indent=2) + "\n", mode=0o644)

    return {
        "ok": True,
        "applied_rules": len(applied_new_rules),
        "applied_routes": len(applied_new_routes),
        "message": f"Policy routing applied ({len(applied_new_rules)} rules, {len(applied_new_routes)} routes) and saved to firewall.json.",
        "state": get_policy_routing_state(),
    }

def restore_policy_routing_from_config():
    """Re-apply persisted custom policy routing on appliance boot."""
    cfg = fw_rules.load_fw_config()
    pr = cfg.get("policy_routing")
    if isinstance(pr, dict) and ((pr.get("rules") or []) or (pr.get("routes") or [])):
        apply_policy_routing_config(pr)

def get_policy_routing_state() -> dict:
    """Return editable policy_routing config + live Linux IPv4/IPv6 `ip rule` and policy routing tables."""
    rules = []
    non_main_tables = {"4": set(), "6": set()}
    for fam in ("4", "6"):
        r = wg_common._run(["ip", "-j", f"-{fam}", "rule", "show"], timeout=8)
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
            rt = wg_common._run(["ip", f"-{fam}", "route", "show", "table", tbl], timeout=8)
            lines = [ln.strip() for ln in (rt.stdout or "").splitlines() if ln.strip()]
            key = f"IPv{fam} table {tbl}"
            tables_out[key] = lines

    main_rt = wg_common._run(["ip", "-4", "route", "show", "table", "main"], timeout=8)
    cfg = fw_rules.load_fw_config()
    pr_cfg = cfg.get("policy_routing") if isinstance(cfg.get("policy_routing"), dict) else {"rules": [], "routes": []}
    return {
        "ok": True,
        "config": {"rules": pr_cfg.get("rules") or [], "routes": pr_cfg.get("routes") or []},
        "rules": rules,
        "policy_tables": tables_out,
        "main_routes": [ln.strip() for ln in (main_rt.stdout or "").splitlines() if ln.strip()][:30],
    }
