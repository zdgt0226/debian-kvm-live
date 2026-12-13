"""
Unified 5-layer gateway profile (/etc/appliance/proxy/profile.json): load/save/compile, live proxy-firewall reconciliation and profile application.
"""

import hashlib
import json
import os
from pathlib import Path

import applog
import gw_common
import gw_binaries
import gw_proxy
import gw_ssshare
import gw_splitrules
import metrics_logs_mgr
import persistence_mgr
import sb_profile
import sb_compile



log = applog.get_logger(__name__)

PROFILE_CONF = Path("/etc/appliance/proxy/profile.json")

MIRAGE_PROFILE_CONF = Path("/etc/appliance/proxy/mirage-rs/profile.json")

SB_EBPF_STATE = Path("/run/appliance-sb-ebpf.json")

EBPF_FW_HELPER = Path("/usr/local/sbin/appliance-ebpf-fw")

EBPF_FW_STATE = Path("/run/appliance-ebpf-fw.json")

def _profile_path_for(engine: str = "") -> Path:
    return MIRAGE_PROFILE_CONF if str(engine or "").strip() == "mirage-rs" else PROFILE_CONF


class ProfileRevisionConflict(Exception):
    """Raised when an apply carries an ``expected_revision`` that no longer
    matches the on-disk profile (subscription refresh or another session
    wrote it first). honk's If-Match semantics: the client must re-read and
    merge (via the Diff preview) before retrying. Carries the current
    revision so the UI can show '39 -> 40'-style transition info."""

    def __init__(self, current_revision: str):
        super().__init__(f"profile revision conflict (current: {current_revision})")
        self.revision = current_revision


def _profile_revision(engine: str = "") -> str:
    """16-hex revision token of the current on-disk profile (first 16 chars
    of sha256 over the raw file). Missing file -> deterministic hash of the
    default profile, so first-save flows still see a stable token."""
    path = _profile_path_for(engine)
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()[:16]
    except OSError:
        default = (sb_profile.default_mirage_profile() if str(engine or "").strip() == "mirage-rs"
                   else sb_profile.default_gateway_profile("sing-box"))
        return hashlib.sha256(
            json.dumps(default, sort_keys=True, ensure_ascii=False).encode("utf-8")
        ).hexdigest()[:16]

def load_gateway_profile(engine: str = "") -> dict:
    eng = str(engine or "").strip()
    path = _profile_path_for(eng)
    if path.is_file():
        try:
            norm = sb_profile.normalize_gateway_profile(json.loads(path.read_text(encoding="utf-8")))
            if eng == "mirage-rs":
                norm["engine"] = "mirage-rs"
            elif norm.get("engine") == "mirage-rs":
                norm["engine"] = "sing-box"
            return norm
        except Exception as exc:
            log.warning("Corrupt gateway profile (%s), falling back to defaults: %s", eng, exc)
    if eng == "mirage-rs":
        return sb_profile.default_mirage_profile()
    return sb_profile.default_gateway_profile("sing-box")

def save_gateway_profile(profile: dict, engine: str = "") -> dict:
    norm = sb_profile.normalize_gateway_profile(profile)
    eng = str(engine or norm.get("engine") or "sing-box").strip()
    if eng == "mirage-rs":
        norm["engine"] = "mirage-rs"
    elif norm.get("engine") == "mirage-rs":
        norm["engine"] = "sing-box"
    path = _profile_path_for(eng)
    with gw_common._config_lock():
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(norm, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    return norm

def compile_gateway_profile(profile: dict, engine: str = "") -> dict:
    norm = sb_profile.normalize_gateway_profile(profile)
    eng = engine if engine in sb_profile.SUPPORTED_ENGINES else norm["engine"]
    norm["engine"] = eng
    # Merge user-managed split-tunnel rules (分流规则). Insertion point (audit F-07/R-08):
    #   front (ip_is_private / DNS-hijack / sniff positioning)
    #   + split reject rules (ads first)
    #   + manual SPECIFIC rules (domain/keyword/cidr — never preempted by splits)
    #   + split route rules
    #   + manual CATCH-ALL rules (geosite/geoip/rule_set — e.g. geosite:cn -> direct)
    # so ad-blocking/AI presets are not preempted AND hand-written specific rules
    # keep priority over broad split rules.
    try:
        # Audit E-05 (was P2-1): surface silently-dropped split rules as
        # compile warnings instead of swallowing them in a log line.
        extra, split_warnings = gw_splitrules.expand_split_rules_with_warnings(norm)
        warnings_pre = list(split_warnings)
        if extra:
            rules = norm.setdefault("route", {}).setdefault("rules", [])
            front, specific, catchall = [], [], []
            for r in rules:
                if isinstance(r, dict):
                    # Audit V-06.2: mirror sb_compile's rule classification
                    # exactly — protocol may be a string OR a list (e.g. ["dns"]),
                    # and the kind key may double as an "action" key.
                    kind_or_act = str(r.get("kind") or r.get("action") or "").lower()
                    proto = r.get("protocol")
                    is_dns_proto = (
                        (isinstance(proto, str) and proto.lower() == "dns")
                        or (isinstance(proto, list) and any(str(x).lower() == "dns" for x in proto))
                    )
                    if r.get("ip_is_private") or is_dns_proto or kind_or_act in ("sniff", "hijack-dns"):
                        front.append(r)
                    elif isinstance(r, dict) and (r.get("geosite") or r.get("geoip") or r.get("rule_set")):
                        catchall.append(r)
                    else:
                        specific.append(r)
                else:
                    specific.append(r)
            splits_block = [e for e in extra if e.get("kind") == "reject"]
            splits_route = [e for e in extra if e.get("kind") != "reject"]
            norm["route"]["rules"] = front + splits_block + specific + splits_route + catchall
    except Exception as exc:
        log.warning("split-rule merge failed (%s); compiling without split rules", exc)
        warnings_pre = [f"Split-rule merge failed ({exc}); compiled without split rules"]
    ss_share = gw_ssshare.load_ss_share_config()
    if eng in ("sing-box", "sing-box-ebpf"):
        ver = gw_binaries.get_binary_info("sing-box").get("version", "")
        compiled, warnings = sb_compile.compile_to_singbox(norm, version_str=ver, ss_share=ss_share)
    else:
        compiled, warnings = sb_compile.compile_to_mirage(norm, ss_share=ss_share)
    return {
        "ok": True,
        "engine": eng,
        "compiled": compiled,
        "content": json.dumps(compiled, indent=2, ensure_ascii=False) + "\n",
        "warnings": warnings_pre + warnings,
    }

def resolve_active_engine(requested: str = "") -> str:
    """Resolve the engine split-rule/UI callers should operate on.

    Priority: explicit valid request -> running engine -> autostart engine ->
    profile default. Mirrors get_gateway_profile_overview() so split rules never
    silently switch a running mirage-rs install back to sing-box (audit F-05).
    """
    eng = str(requested or "").strip()
    if eng in sb_profile.SUPPORTED_ENGINES:
        return eng
    st = metrics_logs_mgr.read_proxy_status()
    if st.get("running") and st.get("active_engine") in sb_profile.SUPPORTED_ENGINES:
        return str(st.get("active_engine"))
    autostart_eng = str(persistence_mgr.load_autostart().get("proxy_engine", "")).strip()
    if autostart_eng in sb_profile.SUPPORTED_ENGINES:
        return autostart_eng
    fallback = str(load_gateway_profile("sing-box").get("engine") or "sing-box").strip()
    return fallback if fallback in sb_profile.SUPPORTED_ENGINES else "sing-box"


def _read_proxy_firewall_state() -> dict:
    """Return live TPROXY nftables, sing-box eBPF datapath, & eBPF redundant-firewall trim status."""
    tproxy_active = gw_common._run(["nft", "list", "table", "inet", "appliance_proxy"], timeout=5).returncode == 0
    ebpf_st = {"active": False, "removed_tables": [], "removed_chains": [], "removed_rules": []}
    if EBPF_FW_STATE.is_file():
        try:
            raw = json.loads(EBPF_FW_STATE.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                ebpf_st.update(raw)
        except Exception:
            pass
    sb_ebpf_active = Path("/sys/fs/bpf/appliance_sb_ebpf/tc_tproxy_ingress").exists()
    sb_ebpf_st = {"ifaces": [], "fakeip_range": "", "fakeip_enabled": False}
    if SB_EBPF_STATE.is_file():
        try:
            raw2 = json.loads(SB_EBPF_STATE.read_text(encoding="utf-8"))
            if isinstance(raw2, dict):
                sb_ebpf_st.update(raw2)
        except Exception:
            pass
    return {
        "tproxy_table_active": tproxy_active,
        "sb_ebpf_active": sb_ebpf_active,
        "sb_ebpf_ifaces": list(sb_ebpf_st.get("ifaces") or []),
        "sb_ebpf_fakeip_range": str(sb_ebpf_st.get("fakeip_range") or "") if sb_ebpf_st.get("fakeip_enabled") else "",
        "ebpf_fw_trimmed": bool(ebpf_st.get("active")),
        "ebpf_removed_tables": list(ebpf_st.get("removed_tables") or []),
        "ebpf_removed_chains": list(ebpf_st.get("removed_chains") or []),
        "ebpf_removed_rules": list(ebpf_st.get("removed_rules") or []),
    }

def _reconcile_live_proxy_firewall(engine: str) -> str:
    """Live-sync TPROXY nftables, sing-box eBPF LPM maps (custom FakeIP CIDR), or eBPF FW trim."""
    st = metrics_logs_mgr.read_proxy_status()
    if not st.get("running"):
        return ""
    active = str(st.get("active_engine") or "")
    if engine == "sing-box" and active == "sing-box":
        if EBPF_FW_HELPER.is_file():
            gw_common._run([str(EBPF_FW_HELPER), "restore"], timeout=10)
        if gw_common.TPROXY_HELPER.is_file():
            gw_common._run([str(gw_common.TPROXY_HELPER), "up"], timeout=10)
        fw = _read_proxy_firewall_state()
        return "TPROXY nftables active" if fw["tproxy_table_active"] else "TPROXY nftables disabled (manual mode)"
    if engine == "sing-box-ebpf" and active == "sing-box-ebpf":
        if EBPF_FW_HELPER.is_file():
            gw_common._run([str(EBPF_FW_HELPER), "apply", "--engine", "sing-box-ebpf"], timeout=10)
        if gw_common.SB_EBPF_HELPER.is_file():
            gw_common._run([str(gw_common.SB_EBPF_HELPER), "reload-maps"], timeout=10)
        fw = _read_proxy_firewall_state()
        fk = f" (FakeIP {fw['sb_ebpf_fakeip_range']})" if fw["sb_ebpf_fakeip_range"] else ""
        return f"sing-box eBPF maps synced{fk}"
    if engine == "mirage-rs" and active == "mirage-rs":
        if EBPF_FW_HELPER.is_file():
            gw_common._run([str(EBPF_FW_HELPER), "apply", "--engine", "mirage-rs"], timeout=10)
        fw = _read_proxy_firewall_state()
        n_trimmed = len(fw["ebpf_removed_tables"]) + len(fw["ebpf_removed_chains"]) + len(fw["ebpf_removed_rules"])
        return f"eBPF trimmed {n_trimmed} redundant FW items" if n_trimmed else "eBPF zero-TPROXY FW synced"
    return ""

def get_gateway_profile_overview(engine: str = "") -> dict:
    st = metrics_logs_mgr.read_proxy_status()
    autostart_eng = persistence_mgr.load_autostart().get("proxy_engine", "")
    req = str(engine or "").strip()
    if req in sb_profile.SUPPORTED_ENGINES:
        eng = req
    elif st.get("running") and st.get("active_engine") in sb_profile.SUPPORTED_ENGINES:
        eng = st["active_engine"]
    elif autostart_eng in sb_profile.SUPPORTED_ENGINES:
        eng = autostart_eng
    else:
        eng = load_gateway_profile("sing-box")["engine"]
    prof = load_gateway_profile(eng)
    prof["engine"] = eng
    comp = compile_gateway_profile(prof, engine=eng)
    bins = {
        "sing-box": gw_binaries.get_binary_info("sing-box"),
        "mirage-rs": gw_binaries.get_binary_info("mirage-rs"),
    }
    return {
        "profile": prof,
        "engine": eng,
        "revision": _profile_revision(eng),
        "status": st,
        "fw_state": _read_proxy_firewall_state(),
        "binary": bins["sing-box"] if eng in ("sing-box", "sing-box-ebpf") else bins["mirage-rs"],
        "binaries": bins,
        "compiled_content": comp["content"],
        "compiled_warnings": comp["warnings"],
        "configured_autostart": autostart_eng,
    }

def _validate_group_finals(profile: dict) -> None:
    """honk's ``invalid-group-final-target`` semantics at save time: a group
    ``final`` must be 'direct', 'block', or an enabled engine-routable node
    tag of the same profile. Unknown targets are rejected instead of being
    silently ignored at compile time."""
    allowed = {"direct", "block"}
    for n in profile.get("nodes") or []:
        if not isinstance(n, dict) or n.get("enabled") is False:
            continue
        if str(n.get("type") or "").lower() == "shadowtls":
            continue
        tag = str(n.get("tag") or "").strip()
        if tag:
            allowed.add(tag)
    for g in profile.get("urltest_groups") or []:
        if not isinstance(g, dict):
            continue
        fin = str(g.get("final") or "").strip()
        if fin and fin not in allowed:
            raise ValueError(
                f"invalid group final target '{fin}' for group "
                f"'{g.get('tag') or '?'}' (allowed: direct, block, or an existing node tag)"
            )


def apply_gateway_profile(profile: dict, engine: str = "", activate: bool = False,
                          expected_revision: str = "") -> dict:
    norm = sb_profile.normalize_gateway_profile(profile)
    eng = engine if engine in sb_profile.SUPPORTED_ENGINES else norm["engine"]
    norm["engine"] = eng
    # Phase 2 P4 (honk If-Match): optimistic concurrency. Only enforced when
    # the client supplies a revision; legacy callers stay compatible.
    expected_revision = str(expected_revision or "").strip()
    if expected_revision:
        current = _profile_revision(eng)
        if expected_revision != current:
            raise ProfileRevisionConflict(current)
    # Phase 2 P5 (honk invalid-group-final-target): reject unknown group
    # final targets before anything is written.
    _validate_group_finals(norm)
    save_gateway_profile(norm, engine=eng)

    comp = compile_gateway_profile(norm, engine=eng)
    check_msgs = []
    bin_eng = "sing-box" if eng in ("sing-box", "sing-box-ebpf") else "mirage-rs"
    gw_proxy.save_proxy_config(bin_eng, comp["content"])
    bin_info = gw_binaries.get_binary_info(bin_eng)
    if bin_info["installed"]:
        check_msgs.append(gw_proxy.check_proxy_config(bin_eng).get("message", "ok"))
    elif activate:
        raise ValueError(f"{bin_eng} binary is not installed. Click Manage Binary to download or upload it first.")

    if activate:
        sw = gw_proxy.switch_proxy_engine(eng)
        return {
            "ok": True,
            "engine": eng,
            "profile": norm,
            "fw_state": _read_proxy_firewall_state(),
            "compiled_content": comp["content"],
            "warnings": comp["warnings"],
            "revision": _profile_revision(eng),
            "message": sw.get("message", f"Compiled and activated {eng}."),
        }

    fw_note = _reconcile_live_proxy_firewall(eng)
    if fw_note:
        check_msgs.append(fw_note)
    chk_str = " | ".join(m for m in check_msgs if m)
    return {
        "ok": True,
        "engine": eng,
        "profile": norm,
        "fw_state": _read_proxy_firewall_state(),
        "compiled_content": comp["content"],
        "warnings": comp["warnings"],
        "revision": _profile_revision(eng),
        "message": f"Saved profile & compiled {eng} config" + (f" ({chk_str})" if chk_str else "."),
    }

def create_urltest_group(name: str, member_tags, engine: str = "") -> dict:
    """Create a manual-membership urltest group (测速组) from checked nodes.

    Powers the split-rules quick-group widget: check nodes -> form a group ->
    the group becomes a first-class target for split rules and routing.
    Membership is frozen via ``match_mode="manual"`` + ``manual_nodes`` so
    subscription churn cannot silently reshape the group. Members are filtered
    to enabled, engine-routable nodes; raises ValueError on empty input.
    """
    raw_members = member_tags if isinstance(member_tags, list) else []
    wanted = []
    for t in raw_members:
        ts = str(t or "").strip()
        if ts and ts not in wanted:
            wanted.append(ts)
    if not wanted:
        raise ValueError("At least one node must be selected")
    if len(wanted) > 64:
        raise ValueError("Too many nodes (max 64 per group)")
    gname = str(name or "").strip()[:80] or "Speed-test Group"

    profile = load_gateway_profile(engine)
    node_tags = set()
    for n in profile.get("nodes") or []:
        if not isinstance(n, dict) or n.get("enabled") is False:
            continue
        tag = str(n.get("tag") or "").strip()
        ntype = str(n.get("type") or "").lower()
        if tag and ntype != "shadowtls":
            node_tags.add(tag)
    members = [t for t in wanted if t in node_tags]
    if not members:
        raise ValueError("None of the selected nodes exist in the current profile")

    groups = profile.get("urltest_groups")
    if not isinstance(groups, list):
        groups = []
        profile["urltest_groups"] = groups
    existing_tags = {str(g.get("tag") or "").strip() for g in groups if isinstance(g, dict)}
    import re as _re
    slug = _re.sub(r"[^a-z0-9]+", "-", gname.lower()).strip("-")[:24] or "ut"
    tag = slug
    i = 2
    while tag in existing_tags:
        tag = f"{slug}-{i}"
        i += 1
    group = {"tag": tag, "name": gname, "match_mode": "manual", "manual_nodes": members}
    groups.append(group)
    save_gateway_profile(profile, engine)
    return group
