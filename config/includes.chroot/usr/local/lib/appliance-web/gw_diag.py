"""
Gateway diagnostics: instant routing-target trace (simple-routing / DNS hosts /
device overrides / Smart Select simulation), Tier 2 ruleset & geo-cache
inspection, and the policy-routing + BIRD bypass overview. Read-only views —
never mutates the profile or the live datapath.
"""

import bisect
import ipaddress
import json
import re
import threading
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

import gw_bird
import gw_common
import gw_profile
import gw_telemetry
import metrics_logs_mgr
import pm_boot
import sb_profile


BIRD_NCHNROUTES_FILE = Path("/etc/bird/nchnroutes.conf")

DYNAMIC_DIR = Path("/etc/appliance/proxy/dynamic")

SINGBOX_CONFIG_FILE = Path("/etc/appliance/proxy/sing-box/config.json")

_BLOCK_OUTBOUNDS = ("direct", "block", "__reject__", "__drop__")

# Builtin-set heuristic hints (match_confidence="ruleset_hint"): suffix maps for
# the common service sets plus Telegram's official IP ranges.
_BUILTIN_HINT_SUFFIXES = {
    "openai": ("openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com"),
    "anthropic": ("anthropic.com", "claude.ai"),
    "gemini": ("gemini.google.com", "aistudio.google.com", "generativelanguage.googleapis.com"),
    "youtube": ("youtube.com", "youtu.be", "googlevideo.com", "ytimg.com"),
    "netflix": ("netflix.com", "nflxvideo.net"),
    "telegram": ("t.me", "telegram.org", "tdesktop.com"),
}

_BUILTIN_HINT_NETWORKS = {
    "telegram": ("149.154.160.0/20", "91.108.4.0/22", "91.108.8.0/22",
                 "91.108.12.0/22", "91.108.16.0/22", "91.108.56.0/22"),
}

_CN_BUILTIN_KEYS = ("geolocation-cn", "cn", "geoip-cn")

_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

# nchnroutes parse cache: keyed by (path, mtime_ns, size) so repeated traces
# never re-parse the 8000+ line file (and stale files never serve stale data).
_NCHN_LOCK = threading.Lock()

_NCHN_CACHE = {"key": None, "by_plen": {}, "total": 0}


def _reset_nchn_cache():
    with _NCHN_LOCK:
        _NCHN_CACHE["key"] = None
        _NCHN_CACHE["by_plen"] = {}
        _NCHN_CACHE["total"] = 0


def _load_nchnroutes_networks():
    """Return (by_plen, total): {prefixlen: [(network_int, prefix_str), ...]} for
    the IPv4 prefixes declared in BIRD_NCHNROUTES_FILE, cached in memory."""
    try:
        st = BIRD_NCHNROUTES_FILE.stat()
    except OSError:
        return {}, 0
    key = (str(BIRD_NCHNROUTES_FILE), st.st_mtime_ns, st.st_size)
    with _NCHN_LOCK:
        if _NCHN_CACHE["key"] == key:
            return _NCHN_CACHE["by_plen"], _NCHN_CACHE["total"]
    by_plen = {}
    total = 0
    try:
        text = BIRD_NCHNROUTES_FILE.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return {}, 0
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#") or not s.startswith("route "):
            continue
        parts = s.split()
        if len(parts) < 2:
            continue
        try:
            net = ipaddress.ip_network(parts[1], strict=False)
        except ValueError:
            continue
        if net.version != 4:
            continue
        total += 1
        by_plen.setdefault(net.prefixlen, []).append((int(net.network_address), str(net)))
    for lst in by_plen.values():
        lst.sort()
    with _NCHN_LOCK:
        _NCHN_CACHE["key"] = key
        _NCHN_CACHE["by_plen"] = by_plen
        _NCHN_CACHE["total"] = total
    return by_plen, total


def _bird_lookup_ipv4(ip_obj):
    """Most-specific-prefix match of an IPv4 address against nchnroutes.
    Returns (matched, prefix_str, total_prefixes)."""
    by_plen, total = _load_nchnroutes_networks()
    if not by_plen:
        return False, "", total
    target = int(ip_obj)
    for plen in range(32, -1, -1):
        lst = by_plen.get(plen)
        if not lst:
            continue
        idx = bisect.bisect_right(lst, (target,))
        if idx <= 0:
            continue
        # Same-prefixlen networks are disjoint, so the candidate with the
        # largest network address <= target is the only possible hit.
        net_int, prefix_str = lst[idx - 1]
        if net_int > target:
            continue
        try:
            net = ipaddress.ip_network(prefix_str)
        except ValueError:
            continue
        if ip_obj in net:
            return True, prefix_str, total
    return False, "", total


def _clean_target(raw: str) -> str:
    """Strip scheme / port / whitespace from a user-supplied target and return
    the bare lowercase hostname or IP literal. Raises ValueError when empty,
    oversized or containing illegal whitespace/control characters."""
    s = str(raw or "").strip()
    if not s:
        raise ValueError("target is required")
    if s.lower().startswith(("http://", "https://")):
        try:
            host = (urllib.parse.urlsplit(s).hostname or "").strip()
        except ValueError as exc:
            raise ValueError(f"invalid target URL: {exc}")
    else:
        host = s
    if not host:
        raise ValueError("target has no hostname")
    # Strip [ipv6]:port / host:port port suffixes.
    if host.startswith("["):
        close = host.find("]")
        if close != -1:
            tail = host[close + 1:]
            if tail and not tail.startswith(":"):
                raise ValueError(f"invalid target: {host}")
            if tail[1:] and not tail[1:].isdigit():
                raise ValueError(f"invalid port in target: {host}")
            host = host[1:close]
    elif host.count(":") == 1:
        head, _, port = host.partition(":")
        if not port.isdigit():
            raise ValueError(f"invalid port in target: {host}")
        host = head
    elif host.count(":") > 1 and not re.match(r"^[0-9a-fA-F:.:]+$", host):
        raise ValueError(f"invalid target: {host}")
    if not host:
        raise ValueError("target has no hostname")
    if len(host) > 253 or re.search(r"[\s\x00-\x1f\x7f]", host):
        raise ValueError(f"invalid target: {host[:80]}")
    host = host.rstrip(".").lower()
    if not host:
        raise ValueError("target has no hostname")
    return host


def _classify_target(host: str):
    """Return ("ip", ipaddress object) or ("domain", None); ValueError otherwise."""
    try:
        return "ip", ipaddress.ip_address(host)
    except ValueError:
        pass
    labels = host.split(".")
    if not host or len(host) > 253 or len(labels) > 126:
        raise ValueError(f"invalid target: {host[:80]}")
    for lab in labels:
        if not _DOMAIN_LABEL_RE.match(lab):
            raise ValueError(f"invalid target: {host[:80]}")
    return "domain", None


def _rule_domain_hit(entry: str, host: str) -> bool:
    """Evaluate one simple-routing domains[] matcher (full:/keyword:/regex(p):/
    bare suffix) against a lowercase target hostname."""
    s = str(entry or "").strip()
    if not s:
        return False
    low = s.lower()
    if low.startswith("full:"):
        v = low[5:].strip().lstrip(".")
        return bool(v) and host == v
    if low.startswith("keyword:"):
        kw = low[8:].strip()
        return bool(kw) and kw in host
    if low.startswith("regex:") or low.startswith("regexp:"):
        pat = s[6:].strip() if low.startswith("regex:") else s[7:].strip()
        if not pat:
            return False
        try:
            return re.search(pat, host, re.I) is not None
        except re.error:
            return False
    v = low.lstrip(".")
    return bool(v) and (host == v or host.endswith("." + v))


def _builtin_hint_match(builtin: str, kind: str, host: str, ip_obj, bird_matched: bool) -> bool:
    """Heuristic builtin-set evaluation (best-effort, never authoritative)."""
    key = str(builtin or "").strip().lower()
    if not key:
        return False
    if key == "private":
        return bool(ip_obj is not None and (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local))
    if key in _CN_BUILTIN_KEYS:
        if kind == "domain":
            return host.endswith(".cn")
        if kind == "ip" and ip_obj is not None and ip_obj.version == 4 and not ip_obj.is_private \
                and not ip_obj.is_loopback and not ip_obj.is_link_local:
            # Public IPv4 absent from the non-China route table => China-side IP.
            return not bird_matched
        return False
    if key.startswith("ip:"):
        key = key[3:]
    suffixes = _BUILTIN_HINT_SUFFIXES.get(key)
    if suffixes and kind == "domain":
        for suf in suffixes:
            if host == suf or host.endswith("." + suf):
                return True
    nets = _BUILTIN_HINT_NETWORKS.get(key)
    if nets and kind == "ip" and ip_obj is not None:
        for cidr in nets:
            try:
                if ip_obj in ipaddress.ip_network(cidr):
                    return True
            except ValueError:
                continue
    return False


def _rule_outbound(rule: dict, sr: dict, selector_tag: str) -> str:
    tgt = str(rule.get("target") or "").strip() or "default"
    if tgt == "default":
        return str(sr.get("default_outbound") or selector_tag or "proxy").strip() or "proxy"
    return tgt


def _resolve_effective_node(final_outbound: str, prof_eng: str, prof: dict,
                            telemetry: dict, warnings: list) -> str:
    """Map the decided outbound tag to the node actually serving traffic."""
    fo = str(final_outbound or "").strip()
    if not fo or fo in _BLOCK_OUTBOUNDS:
        return fo
    if fo == sb_profile.SMART_SELECT_TAG:
        node = ""
        try:
            import gw_smartselect  # deferred: avoid circular import at module load time
            ss = gw_smartselect.get_smart_select_status(prof_eng) or {}
            snap = ss.get("state") if isinstance(ss.get("state"), dict) else {}
            node = str(snap.get("active_node") or snap.get("current_node") or "").strip()
        except Exception:
            node = ""
        if not node:
            node = str((telemetry.get("group_now") or {}).get(sb_profile.SMART_SELECT_TAG) or "").strip()
        if not node:
            node = str(telemetry.get("selected_now") or "").strip()
        if not node:
            warnings.append(f"smart-select outbound '{fo}' has no active node yet (daemon idle or pool empty)")
            return fo
        return node
    group_now = telemetry.get("group_now") if isinstance(telemetry.get("group_now"), dict) else {}
    if fo in group_now and str(group_now.get(fo) or "").strip():
        return str(group_now[fo]).strip()
    sel_tag = str((prof.get("groups") or {}).get("selector_tag") or "proxy").strip() or "proxy"
    if fo == sel_tag:
        node = str(telemetry.get("selected_now") or "").strip()
        if not node:
            warnings.append(f"selector group '{fo}' has no selected node yet (proxy stopped or first election pending)")
        return node or fo
    # urltest group or plain node tag: warn when the group resolves to zero members.
    allowed_tags = {str(g.get("tag") or "").strip() for g in (prof.get("urltest_groups") or [])
                    if isinstance(g, dict) and str(g.get("tag") or "").strip()}
    for g in prof.get("urltest_groups") or []:
        if not isinstance(g, dict) or str(g.get("tag") or "").strip() != fo:
            continue
        try:
            members = sb_profile.match_urltest_group_nodes(g, prof.get("nodes") or [], allowed_tags - {fo})
        except Exception:
            members = []
        if not members:
            warnings.append(f"urltest group '{fo}' currently matches zero nodes")
        break
    return fo


def trace_routing_target(target: str, source_ip: str = "", engine: str = "") -> dict:
    """Simulate the full gateway routing decision for one target (dry-run trace):
    DNS hosts -> private-IP direct -> force device overrides -> simple-routing
    rules (exact + builtin hints) -> default device overrides -> final fallback,
    then resolve the effective node from live telemetry / Smart Select state."""
    clean = _clean_target(target)
    kind, ip_obj = _classify_target(clean)
    src_ip = str(source_ip or "").strip()
    src_obj = None
    if src_ip:
        try:
            src_obj = ipaddress.ip_address(src_ip)
        except ValueError as exc:
            raise ValueError(f"invalid source_ip: {exc}")
        src_ip = str(src_obj)

    prof_eng = "mirage-rs" if str(engine or "").strip() == "mirage-rs" else "sing-box"
    prof = gw_profile.load_gateway_profile(prof_eng)
    telemetry = {}
    try:
        telemetry = gw_telemetry.get_proxy_telemetry(prof_eng) or {}
    except Exception:
        telemetry = {}

    # --- BIRD nchnroutes cross-check (IPv4 only) ---
    bird_st = {}
    try:
        bird_st = metrics_logs_mgr.read_bird_status() or {}
    except Exception:
        bird_st = {}
    bird_enabled = bool(bird_st.get("running")) or (
        bool(bird_st.get("available")) and str(bird_st.get("state") or "").strip().lower() == "established"
    )
    if kind == "ip" and ip_obj is not None and ip_obj.version == 4:
        matched, prefix, total = _bird_lookup_ipv4(ip_obj)
        bird_info = {
            "checked": True,
            "matched": matched,
            "prefix": prefix,
            "action": "gateway_via_bird" if matched else "direct_to_router",
            "bird_enabled": bird_enabled,
            "total_prefixes": total,
        }
    elif kind == "ip":
        _, total = _load_nchnroutes_networks()
        bird_info = {
            "checked": True,
            "matched": False,
            "prefix": "",
            "action": "direct_to_router",
            "bird_enabled": bird_enabled,
            "total_prefixes": total,
            "note": "BIRD nchnroutes currently manages IPv4 prefixes only",
        }
    else:
        bird_info = {
            "checked": False,
            "matched": False,
            "prefix": "",
            "action": "depends_on_dns_ip",
            "bird_enabled": bird_enabled,
            "total_prefixes": 0,
            "note": "domain target: BIRD verdict depends on the resolved IPv4 address",
        }

    dns_hosts = (prof.get("dns") or {}).get("hosts") or []
    sr = prof.get("simple_routing") if isinstance(prof.get("simple_routing"), dict) else {}
    smart = prof.get("smart_select") if isinstance(prof.get("smart_select"), dict) else {}
    selector_tag = str((prof.get("groups") or {}).get("selector_tag") or "proxy").strip() or "proxy"

    steps = []
    warnings = []
    dns_host_match = None
    matched_rule = None
    final_outbound = ""
    bird_matched = bool(bird_info.get("matched"))

    def _add_step(stage, matched, outbound, detail):
        steps.append({"stage": stage, "matched": bool(matched),
                      "outbound": str(outbound or ""), "detail": str(detail or "")})

    # 1. Static DNS hosts (domain targets only).
    if kind == "domain":
        for h in dns_hosts:
            if not isinstance(h, dict) or not h.get("enabled", True):
                continue
            if str(h.get("domain") or "").strip().lower() == clean:
                ips = [str(x) for x in (h.get("ips") or []) if str(x).strip()]
                dns_host_match = {"domain": clean, "ips": ips}
                _add_step("dns_hosts", True, "", f"static DNS host resolves to {', '.join(ips) or '(no IP)'}")
                break
        if dns_host_match is None:
            _add_step("dns_hosts", False, "", "no static DNS host entry matches this domain")

    # 2. Private / loopback / link-local IPs go direct.
    if kind == "ip" and ip_obj is not None and (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local):
        _add_step("private_ip", True, "direct", f"{clean} is private/loopback/link-local -> direct")
        final_outbound = "direct"

    # 3. Force-mode device overrides (source-CIDR), first hit wins.
    if src_obj is not None and sr.get("enabled") and not final_outbound:
        dev_hit = None
        for d in sr.get("device_overrides") or []:
            if not isinstance(d, dict) or not d.get("enabled", True):
                continue
            if str(d.get("mode") or "force").strip().lower() != "force":
                continue
            hit = False
            for cidr in d.get("source_ip_cidr") or []:
                try:
                    if src_obj in ipaddress.ip_network(str(cidr)):
                        hit = True
                        break
                except ValueError:
                    continue
            if hit:
                dev_hit = d
                break
        if dev_hit is not None:
            tgt = str(dev_hit.get("target") or "default").strip() or "default"
            final_outbound = tgt if tgt != "default" else str(sr.get("default_outbound") or selector_tag)
            _add_step("device_override_force", True, final_outbound,
                      f"source {src_ip} in device override '{dev_hit.get('name') or dev_hit.get('id') or '?'}' -> {final_outbound}")
        else:
            _add_step("device_override_force", False, "", "no force-mode device override matches this source IP")

    # 4. Simple-routing rules (exact matchers, then builtin-set hints).
    if not final_outbound and sr.get("enabled"):
        for rule in sr.get("rules") or []:
            if not isinstance(rule, dict) or not rule.get("enabled", True):
                continue
            r_id = str(rule.get("id") or "").strip()
            r_name = str(rule.get("name") or r_id or "?").strip()
            hit_conf = ""
            hit_detail = ""
            for entry in rule.get("domains") or []:
                if kind == "domain" and _rule_domain_hit(entry, clean):
                    hit_conf, hit_detail = "exact", f"domains entry '{entry}'"
                    break
            if not hit_conf and kind == "ip" and ip_obj is not None:
                for cidr in rule.get("ips") or []:
                    try:
                        if ip_obj in ipaddress.ip_network(str(cidr)):
                            hit_conf, hit_detail = "exact", f"ips entry '{cidr}'"
                            break
                    except ValueError:
                        continue
            if not hit_conf:
                for b in rule.get("builtin_sets") or []:
                    if _builtin_hint_match(b, kind, clean, ip_obj, bird_matched):
                        hit_conf, hit_detail = "ruleset_hint", f"builtin set '{b}' (heuristic)"
                        break
            if hit_conf:
                out = _rule_outbound(rule, sr, selector_tag)
                matched_rule = {
                    "id": r_id,
                    "name": r_name,
                    "target": str(rule.get("target") or "").strip(),
                    "outbound": out,
                    "match_confidence": hit_conf,
                }
                _add_step("simple_rules", True, out, f"rule '{r_name}' ({hit_conf}: {hit_detail}) -> {out}")
                final_outbound = out
                break

    # 5. Default-mode device overrides (source-CIDR), first hit wins.
    if src_obj is not None and sr.get("enabled") and not final_outbound:
        dev_hit = None
        for d in sr.get("device_overrides") or []:
            if not isinstance(d, dict) or not d.get("enabled", True):
                continue
            if str(d.get("mode") or "").strip().lower() != "default":
                continue
            hit = False
            for cidr in d.get("source_ip_cidr") or []:
                try:
                    if src_obj in ipaddress.ip_network(str(cidr)):
                        hit = True
                        break
                except ValueError:
                    continue
            if hit:
                dev_hit = d
                break
        if dev_hit is not None:
            tgt = str(dev_hit.get("target") or "default").strip() or "default"
            final_outbound = tgt if tgt != "default" else str(sr.get("default_outbound") or selector_tag)
            _add_step("device_override_default", True, final_outbound,
                      f"source {src_ip} in device override '{dev_hit.get('name') or dev_hit.get('id') or '?'}' (default mode) -> {final_outbound}")
        else:
            _add_step("device_override_default", False, "", "no default-mode device override matches this source IP")

    # 6. Final fallback: Smart Select takeover, simple-routing default, selector.
    if not final_outbound:
        if smart.get("enabled") and smart.get("takeover_default", True):
            final_outbound = sb_profile.SMART_SELECT_TAG
            _add_step("final", True, final_outbound, "smart-select takeover of the default outbound")
        elif sr.get("enabled"):
            final_outbound = str(sr.get("default_outbound") or selector_tag).strip() or selector_tag
            _add_step("final", True, final_outbound, f"simple-routing default outbound '{final_outbound}'")
        else:
            final_outbound = selector_tag
            _add_step("final", True, final_outbound, f"selector group '{selector_tag}' (simple routing disabled)")

    effective_node = _resolve_effective_node(final_outbound, prof_eng, prof, telemetry, warnings)

    return {
        "target": clean,
        "kind": kind,
        "source_ip": src_ip,
        "engine": prof_eng,
        "simple_routing_enabled": bool(sr.get("enabled")),
        "bird": bird_info,
        "dns_host_match": dns_host_match,
        "matched_rule": matched_rule,
        "final_outbound": final_outbound,
        "effective_node": effective_node,
        "steps": steps,
        "warnings": warnings,
    }


def _iso_ts(epoch_s) -> str:
    try:
        return datetime.fromtimestamp(float(epoch_s), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OSError, OverflowError, ValueError):
        return ""


def get_ruleset_cache_status(engine: str = "") -> dict:
    """Tier 2 inspection: nchnroutes prefix table, sing-box declared rule_sets and
    the local dynamic-cache files (sing-box cache.db / *.srs geo data)."""
    bird_routes = {"exists": False, "size_bytes": 0, "mtime": "", "mtime_ts": 0, "prefixes": 0}
    try:
        st = BIRD_NCHNROUTES_FILE.stat()
        text = BIRD_NCHNROUTES_FILE.read_text(encoding="utf-8", errors="ignore")
        prefixes, _invalid = gw_bird.count_nchnroutes_prefixes(text)
        bird_routes = {
            "exists": True,
            "size_bytes": int(st.st_size),
            "mtime": _iso_ts(st.st_mtime),
            "mtime_ts": int(st.st_mtime),
            "prefixes": int(prefixes),
        }
    except Exception:
        pass

    declared = []
    try:
        cfg = json.loads(SINGBOX_CONFIG_FILE.read_text(encoding="utf-8"))
        raw_rs = (cfg.get("route") or {}).get("rule_sets") or []
        if isinstance(raw_rs, list):
            for item in raw_rs:
                if isinstance(item, str):
                    tag = item.strip()
                    if tag:
                        declared.append({"tag": tag, "url": "", "format": "", "download_detour": ""})
                elif isinstance(item, dict):
                    tag = str(item.get("tag") or "").strip()
                    if not tag:
                        continue
                    declared.append({
                        "tag": tag,
                        "url": str(item.get("url") or "").strip(),
                        "format": str(item.get("format") or "").strip(),
                        "download_detour": str(item.get("download_detour") or "").strip(),
                    })
    except Exception:
        declared = []

    dynamic_files = []
    total_bytes = 0
    try:
        if DYNAMIC_DIR.is_dir():
            for p in sorted(DYNAMIC_DIR.rglob("*")):
                if not p.is_file():
                    continue
                try:
                    st = p.stat()
                except OSError:
                    continue
                try:
                    name = str(p.relative_to(DYNAMIC_DIR))
                except ValueError:
                    name = p.name
                dynamic_files.append({"name": name, "size_bytes": int(st.st_size), "mtime": _iso_ts(st.st_mtime)})
                total_bytes += int(st.st_size)
    except Exception:
        pass

    for rs in declared:
        tag = str(rs.get("tag") or "")
        cache_hit = None
        if tag:
            for f in dynamic_files:
                if tag in str(f.get("name") or ""):
                    cache_hit = f
                    break
        rs["cached"] = bool(cache_hit)
        rs["cache_file"] = str(cache_hit["name"]) if cache_hit else ""
        rs["cache_size_bytes"] = int(cache_hit["size_bytes"]) if cache_hit else 0
        rs["cache_mtime"] = str(cache_hit["mtime"]) if cache_hit else ""

    return {
        "dynamic_dir": str(DYNAMIC_DIR),
        "bird_routes": bird_routes,
        "declared_rule_sets": declared,
        "dynamic_files": dynamic_files,
        "total_bytes": int(total_bytes),
    }


def refresh_ruleset_cache(engine: str = "") -> dict:
    """Force a Tier 2 cache sync, then re-inspect. Sync failures degrade to a
    warning inside the result instead of breaking the API."""
    sync_result = {"ok": False, "changed": False, "message": ""}
    try:
        sync_result = pm_boot.sync_cache(force=True) or sync_result
    except Exception as exc:
        sync_result = {"ok": False, "changed": False, "message": f"sync failed: {str(exc)[:200]}"}
    res = {"sync_result": sync_result}
    res.update(get_ruleset_cache_status(engine=engine))
    return res


def _ip_route_json(args, cap: int = 100):
    """`ip -j ...` helper: [] on any failure (missing iproute2, timeout, bad JSON)."""
    try:
        r = gw_common._run(args, timeout=3)
        if getattr(r, "returncode", 1) != 0:
            return []
        data = json.loads(r.stdout or "[]")
        if not isinstance(data, list):
            return []
        return data[:cap]
    except Exception:
        return []


def get_bypass_route_overview() -> dict:
    """Policy-routing & BIRD bypass overview: ip-rule / table-200 / main routes,
    BIRD eBGP state, proxy engine state and the TPROXY readiness verdict."""
    ip_rules = _ip_route_json(["ip", "-j", "rule", "show"])
    table_200 = _ip_route_json(["ip", "-j", "route", "show", "table", "200"])
    main_routes = _ip_route_json(["ip", "-j", "route", "show", "table", "main"])

    bird_overview = {}
    try:
        bird_overview = gw_bird.get_bird_overview() or {}
    except Exception:
        bird_overview = {}
    bird_status = {}
    try:
        bird_status = metrics_logs_mgr.read_bird_status() or {}
    except Exception:
        bird_status = {}
    proxy_st = {}
    try:
        proxy_st = metrics_logs_mgr.read_proxy_status() or {}
    except Exception:
        proxy_st = {}

    tproxy_ready = bool(table_200) or any(
        (isinstance(r, dict) and (str(r.get("lookup") or "").split(".")[0] == "200" or r.get("fwmark")))
        for r in ip_rules
    ) or (str(proxy_st.get("active_engine") or "") == "sing-box-ebpf" and bool(proxy_st.get("running")))

    return {
        "ip_rules": ip_rules,
        "table_200": table_200,
        "main_routes": main_routes,
        "bird": {"overview": bird_overview, "status": bird_status},
        "proxy": proxy_st,
        "tproxy_ready": bool(tproxy_ready),
    }
