"""Split-tunneling rule manager (分流规则).

Manages a curated, user-selectable set of routing rules that are merged into
the gateway profile's ``route.rules`` at compile time. Covers one-click
presets (ad blocking, AI services, overseas streaming, domestic video) plus
user-defined domain/keyword/CIDR rules with a per-rule target (node tag,
``direct`` or ``block``).

Storage: /etc/appliance/proxy/split-rules.json (Tier 1 persisted, atomic
tmp+replace writes, strict validation). Expansion is fail-open: a corrupt or
oversized file degrades to "no split rules" with a logged warning instead of
breaking profile compilation.
"""

import copy
import ipaddress
import json
import os
import re
import tempfile
from pathlib import Path

import applog
import gw_common
import metrics_logs_mgr

log = applog.get_logger(__name__)

SPLIT_RULES_PATH = Path("/etc/appliance/proxy/split-rules.json")
MAX_SPLIT_RULES_BYTES = 64 * 1024
MAX_RULE_COUNT = 64
MAX_LIST_ENTRIES = 512
MAX_NAME_LEN = 80
MAX_DOMAIN_LEN = 253
MAX_KEYWORD_LEN = 64
SCHEMA_VERSION = 1

DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
KEYWORD_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
RULE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")

SPECIAL_TARGETS = ("direct", "block")

# ---------------------------------------------------------------------------
# Curated presets (domain-suffix lists, engine-agnostic: sing-box & mirage-rs
# both match domain_suffix natively; no runtime rule-set downloads required).
# ---------------------------------------------------------------------------
PRESETS = {
    "adblock": {
        "default_target": "block",
        "domains": [
            "doubleclick.net", "googlesyndication.com", "googleadservices.com",
            "google-analytics.com", "googletagmanager.com", "googleads.com",
            "adservice.google.com", "adnxs.com", "adnxs.net", "admob.com",
            "applovin.com", "appsflyer.com", "branch.io", "adjust.com",
            "tenjin.io", "singular.net", "cnzz.com", "umeng.com",
            "umengeng.com", "umengcloud.com", "jpush.cn", "getui.com",
            "algovidacloud.com", "openx.net", "rubiconproject.com",
            "pubmatic.com", "amazon-adsystem.com", "adsafeprotected.com",
            "doubleverify.com", "moatads.com", "scorecardresearch.com",
            "quantserve.com", "mathtag.com", "smartadserver.com",
            "adsterra.com", "popads.net", "propellerads.com", "taboola.com",
            "outbrain.com", "revcontent.com", "zergnet.com",
        ],
    },
    "ai": {
        "default_target": "",
        "domains": [
            "chatgpt.com", "openai.com", "openai.org", "openai.com.cn",
            "oaiusercontent.com", "sora.com", "claude.ai", "anthropic.com",
            "claudeusercontent.com", "gemini.google.com", "ai.google.dev",
            "aistudio.google.com", "deepmind.google", "copilot.microsoft.com",
            "copilot.cloud.microsoft", "perplexity.ai", "mistral.ai",
            "deepseek.com", "x.ai", "grok.com", "meta.ai", "character.ai",
            "cursor.com", "githubcopilot.com", "midjourney.com",
            "stability.ai", "runwayml.com", "suno.ai", "pika.art",
        ],
    },
    "overseas_stream": {
        "default_target": "",
        "domains": [
            "netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.net",
            "disneyplus.com", "disney-plus.net", "bamgrid.com", "hbomax.com",
            "max.com", "primevideo.com", "media-amazon.com", "youtube.com",
            "googlevideo.com", "ytimg.com", "youtu.be", "tiktok.com",
            "tiktokcdn.com", "twitch.tv", "ttvnw.net", "spotify.com",
            "scdn.co", "hulu.com", "hbogo.com",
        ],
    },
    "domestic_video": {
        "default_target": "direct",
        "domains": [
            "bilibili.com", "hdslb.com", "bilivideo.com", "iqiyi.com",
            "iqiyipic.com", "qy.net", "youku.com", "ykimg.com", "mgtv.com",
            "pptv.com", "sohu.com", "le.com", "wasu.cn", "baomitu.com",
            "qpic.cn", "qlogo.cn", "gtimg.cn", "gtimg.com",
        ],
    },
}

PRESET_KEYS = tuple(PRESETS)


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------
def _valid_domain_list(raw, field: str):
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError(f"{field} must be a list")
    out = []
    for item in raw[:MAX_LIST_ENTRIES]:
        if not isinstance(item, str):
            raise ValueError(f"{field}: non-string entry")
        dom = item.strip().lower().lstrip(".")
        if not dom or len(dom) > MAX_DOMAIN_LEN or not DOMAIN_RE.match(dom):
            raise ValueError(f"{field}: invalid domain '{item}'")
        out.append(dom)
    if len(raw) > MAX_LIST_ENTRIES:
        raise ValueError(f"{field}: too many entries (max {MAX_LIST_ENTRIES})")
    return list(dict.fromkeys(out))


def _valid_keyword_list(raw, field: str):
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError(f"{field} must be a list")
    if len(raw) > MAX_LIST_ENTRIES:
        raise ValueError(f"{field}: too many entries (max {MAX_LIST_ENTRIES})")
    out = []
    for item in raw:
        if not isinstance(item, str) or not KEYWORD_RE.match(item.strip()):
            raise ValueError(f"{field}: invalid keyword '{item}'")
        out.append(item.strip())
    return list(dict.fromkeys(out))


def _valid_cidr_list(raw, field: str):
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError(f"{field} must be a list")
    if len(raw) > MAX_LIST_ENTRIES:
        raise ValueError(f"{field}: too many entries (max {MAX_LIST_ENTRIES})")
    out = []
    for item in raw:
        try:
            net = ipaddress.ip_network(str(item).strip(), strict=False)
        except ValueError as exc:
            raise ValueError(f"{field}: invalid CIDR '{item}'") from exc
        out.append(str(net))
    return list(dict.fromkeys(out))


def _valid_target(raw, valid_tags):
    tgt = str(raw or "").strip()
    if not tgt:
        raise ValueError("target is required")
    if tgt in SPECIAL_TARGETS:
        return tgt
    if tgt in valid_tags:
        return tgt
    raise ValueError(f"target '{tgt}' is not a known node, 'direct' or 'block'")


def validate_rule(rule, valid_tags):
    """Validate/normalize one rule dict; raises ValueError on bad input."""
    if not isinstance(rule, dict):
        raise ValueError("rule must be an object")
    rid = str(rule.get("id") or "").strip()
    if not rid or not RULE_ID_RE.match(rid):
        raise ValueError("rule id must match [a-z0-9][a-z0-9_-]{0,63}")
    name = str(rule.get("name") or "").strip()[:MAX_NAME_LEN]
    if not name:
        raise ValueError("rule name is required")
    preset = str(rule.get("preset") or "").strip()
    if preset and preset not in PRESET_KEYS:
        raise ValueError(f"unknown preset '{preset}'")
    match = rule.get("match")
    if not isinstance(match, dict):
        raise ValueError("rule.match must be an object")
    norm = {
        "domain_suffix": _valid_domain_list(match.get("domain_suffix"), "match.domain_suffix"),
        "domain": _valid_domain_list(match.get("domain"), "match.domain"),
        "domain_keyword": _valid_keyword_list(match.get("domain_keyword"), "match.domain_keyword"),
        "ip_cidr": _valid_cidr_list(match.get("ip_cidr"), "match.ip_cidr"),
    }
    if not any(norm.values()):
        raise ValueError("rule must define at least one match criterion")
    target = _valid_target(rule.get("target"), valid_tags)
    return {
        "id": rid,
        "name": name,
        "enabled": bool(rule.get("enabled", True)),
        "preset": preset,
        "match": norm,
        "target": target,
    }


# ---------------------------------------------------------------------------
# Storage
# ---------------------------------------------------------------------------
def load_split_rules() -> dict:
    """Return {"schema_version": N, "rules": [...]}; corrupt files degrade to empty."""
    try:
        if not SPLIT_RULES_PATH.is_file():
            return {"schema_version": SCHEMA_VERSION, "rules": []}
        raw = SPLIT_RULES_PATH.read_bytes()
        if len(raw) > MAX_SPLIT_RULES_BYTES:
            log.warning("split-rules.json exceeds %d bytes; ignoring", MAX_SPLIT_RULES_BYTES)
            return {"schema_version": SCHEMA_VERSION, "rules": []}
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("rules"), list):
            raise ValueError("bad schema")
        rules = [r for r in data["rules"] if isinstance(r, dict) and str(r.get("id") or "")]
        return {"schema_version": int(data.get("schema_version") or SCHEMA_VERSION), "rules": rules[:MAX_RULE_COUNT]}
    except Exception as exc:
        log.warning("split-rules load failed (%s); continuing without split rules", exc)
        return {"schema_version": SCHEMA_VERSION, "rules": []}


def _atomic_save(cfg: dict):
    SPLIT_RULES_PATH.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(cfg, indent=2, ensure_ascii=False) + "\n"
    if len(payload.encode("utf-8")) > MAX_SPLIT_RULES_BYTES:
        raise ValueError("split-rules payload too large")
    fd, tmp_name = tempfile.mkstemp(dir=str(SPLIT_RULES_PATH.parent), prefix=".split-rules-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, 0o640)
        os.replace(tmp_name, SPLIT_RULES_PATH)
        dir_fd = os.open(str(SPLIT_RULES_PATH.parent), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def _effective_targets(profile) -> dict:
    """Outbound tags that actually exist after engine compilation (audit R-04).

    Mirrors ``sb_compile`` exactly: per-engine protocol whitelist, node enabled
    flags, urltest group resolution (first-group fallback / zero-member skip)
    and mirage-rs dropping selector+urltest when no compatible node exists.
    Returns ``{"valid": set[str], "nodes": [dict], "groups": [dict]}``.
    """
    import sb_compile
    import sb_profile as _sbp

    try:
        p = _sbp.normalize_gateway_profile(profile)
    except Exception:
        p = profile if isinstance(profile, dict) else {}
    eng = str(p.get("engine") or "sing-box").strip()
    if eng not in ("sing-box", "sing-box-ebpf", "mirage-rs"):
        eng = "sing-box"
    supported = (sb_compile.MIRAGE_SUPPORTED_NODE_TYPES if eng == "mirage-rs"
                 else sb_compile.SINGBOX_SUPPORTED_NODE_TYPES)
    compat = []
    nodes_out = []
    for n in p.get("nodes") or []:
        if not isinstance(n, dict) or n.get("enabled") is False:
            continue
        tag = str(n.get("tag") or "").strip()
        if not tag:
            continue
        ntype = str(n.get("type") or "").lower()
        nodes_out.append({
            "tag": tag,
            "name": str(n.get("name") or tag).strip(),
            "type": ntype,
            "enabled": True,
            "routable": ntype in supported and ntype != "shadowtls",
        })
        if ntype in supported:
            compat.append(n)
    # urltest groups: identical resolution call as compile_to_singbox/mirage()
    ut_tags = set()
    has_compat = bool(compat)
    try:
        if eng == "mirage-rs":
            # mirage-rs emits NO selector/urltest when no compatible node exists
            if has_compat:
                _, active_ut, _w = sb_compile._resolve_all_urltest_groups(
                    p.get("urltest_groups") or [], compat,
                    fallback_first=[str(compat[0].get("tag") or "").strip()])
                ut_tags = set(active_ut)
        else:
            _, active_ut, _w = sb_compile._resolve_all_urltest_groups(
                p.get("urltest_groups") or [], compat, fallback_first=["direct"])
            ut_tags = set(active_ut)
    except Exception as exc:
        log.warning("urltest target resolution failed (%s); falling back to node tags", exc)
    sel_valid = has_compat if eng == "mirage-rs" else True
    groups = p.get("groups") if isinstance(p.get("groups"), dict) else {}
    sel_tag = str(groups.get("selector_tag") or "").strip()
    groups_out = []
    if sel_tag and sel_valid:
        groups_out.append({"tag": sel_tag, "name": sel_tag, "kind": "selector"})
    for g in p.get("urltest_groups") or []:
        if isinstance(g, dict):
            gtag = str(g.get("tag") or "").strip()
            if gtag and gtag in ut_tags:
                groups_out.append({"tag": gtag, "name": str(g.get("name") or gtag).strip() or gtag, "kind": "urltest"})
    valid = {n["tag"] for n in nodes_out if n["routable"]} | ut_tags
    if sel_tag and sel_valid:
        valid.add(sel_tag)
    return {"valid": valid, "nodes": nodes_out, "groups": groups_out}


def _node_tags(profile) -> set:
    """Valid split-rule targets, mirroring what the engine actually compiles.

    Audit F-09/R-04: only enabled nodes whose protocol the active engine
    supports (shadowtls underlay excluded), plus selector/urltest groups that
    survive compilation. Subscriptions churn node names constantly — groups
    stay stable, but dead groups are filtered by ``_effective_targets``.
    """
    return _effective_targets(profile)["valid"]


def _profile_groups(profile) -> list:
    """Selectable proxy groups (selector + urltest) that exist post-compile."""
    return _effective_targets(profile)["groups"]


# ---------------------------------------------------------------------------
# Mutations (each returns the new full config; callers decide on re-apply)
# ---------------------------------------------------------------------------
def upsert_split_rule(rule, profile) -> dict:
    with gw_common._config_lock():
        cfg = load_split_rules()
        valid_tags = _node_tags(profile)
        rid = str((rule or {}).get("id") or "").strip()
        existing = next((r for r in cfg["rules"] if str(r.get("id") or "") == rid), None) if rid else None
        allowed = valid_tags | set(SPECIAL_TARGETS)
        if existing is not None and not bool((rule or {}).get("enabled", True)):
            # Audit V-04: toggling an EXISTING (possibly orphaned) rule off must
            # succeed without re-validating its vanished target; re-enabling a
            # rule still requires a valid target.
            allowed.add(str(existing.get("target") or ""))
        norm = validate_rule(rule, allowed)
        if existing is not None:
            # Audit V-06.1: replace IN PLACE — editing a rule must never move it
            # to the end of the list and thereby change match precedence.
            rules = [norm if str(r.get("id") or "") == rid else r for r in cfg["rules"]]
        else:
            rules = cfg["rules"] + [norm]
        if len(rules) > MAX_RULE_COUNT:
            raise ValueError(f"too many split rules (max {MAX_RULE_COUNT})")
        cfg["rules"] = rules
        _atomic_save(cfg)
    return cfg


def delete_split_rule(rule_id, profile) -> dict:
    with gw_common._config_lock():
        cfg = load_split_rules()
        rid = str(rule_id or "").strip()
        before = len(cfg["rules"])
        cfg["rules"] = [r for r in cfg["rules"] if str(r.get("id") or "") != rid]
        if len(cfg["rules"]) == before:
            raise ValueError(f"unknown split rule id '{rid}'")
        _atomic_save(cfg)
    return cfg


def set_preset(key, target, enabled, profile) -> dict:
    """Enable/update/disable/remove a preset rule (one rule per preset key)."""
    if key not in PRESET_KEYS:
        raise ValueError(f"unknown preset '{key}'")
    with gw_common._config_lock():
        cfg = load_split_rules()
        existing = next((r for r in cfg["rules"] if str(r.get("preset") or "") == key), None)
        if not enabled:
            if existing:
                existing["enabled"] = False
                _atomic_save(cfg)
            return cfg
        preset = PRESETS[key]
        tgt = str(target or preset["default_target"] or "").strip()
        if not tgt:
            raise ValueError("target is required for this preset (pick a node)")
        rule = {
            "id": f"preset-{key.replace('_', '-')}",
            "name": f"preset:{key}",
            "enabled": True,
            "preset": key,
            "match": {"domain_suffix": list(preset["domains"])},
            "target": _valid_target(tgt, _node_tags(profile) | set(SPECIAL_TARGETS)),
        }
        # Audit V-06.1: update presets in place (list order = match precedence).
        idx = next((i for i, r in enumerate(cfg["rules"]) if str(r.get("id") or "") == rule["id"]), None)
        if idx is None:
            if len(cfg["rules"]) >= MAX_RULE_COUNT:
                raise ValueError(f"too many split rules (max {MAX_RULE_COUNT})")
            cfg["rules"] = cfg["rules"] + [rule]
        else:
            cfg["rules"][idx] = rule
        _atomic_save(cfg)
    return cfg


def replace_all_rules(rules, profile) -> dict:
    valid_tags = _node_tags(profile) | set(SPECIAL_TARGETS)
    if not isinstance(rules, list):
        raise ValueError("rules must be a list")
    if len(rules) > MAX_RULE_COUNT:
        raise ValueError(f"too many split rules (max {MAX_RULE_COUNT})")
    seen = set()
    out = []
    for raw in rules:
        norm = validate_rule(raw, valid_tags)
        if norm["id"] in seen:
            raise ValueError(f"duplicate rule id '{norm['id']}'")
        seen.add(norm["id"])
        out.append(norm)
    with gw_common._config_lock():
        cfg = {"schema_version": SCHEMA_VERSION, "rules": out}
        _atomic_save(cfg)
    return cfg


# ---------------------------------------------------------------------------
# Compile-time expansion
# ---------------------------------------------------------------------------
def expand_split_rules_with_warnings(profile) -> tuple:
    """Return (route_entries, dropped_warnings) derived from split-rules.json.

    Audit E-05 (was P2-1/P2-6): rules skipped because their target vanished
    (subscription churn / engine switch) are now reported instead of silently
    dropped — compile_gateway_profile() folds the warnings into its result so
    the UI can toast them and the engine-switch flow can pre-check impact.
    Fail-open: a corrupt file degrades to (no entries, one warning).
    """
    entries = []
    dropped = []
    try:
        cfg = load_split_rules()
        valid_tags = _node_tags(profile)
        for r in cfg["rules"]:
            if not isinstance(r, dict) or r.get("enabled") is False:
                continue
            rid = str(r.get("id") or "?")
            rname = str(r.get("name") or rid)
            try:
                norm = validate_rule(r, valid_tags | set(SPECIAL_TARGETS))
            except ValueError as exc:
                log.warning("skipping invalid split rule '%s': %s", rid, exc)
                dropped.append(f"Split rule '{rname}' skipped: {exc}")
                continue
            match = norm["match"]
            if not any(match.values()):
                continue
            target = norm["target"]
            entry = {"kind": "reject" if target == "block" else "route",
                     "enabled": True,
                     "outbound": "block" if target == "block" else target,
                     "_split": norm["preset"] or norm["id"]}
            for mk in ("domain_suffix", "domain", "domain_keyword", "ip_cidr"):
                if match[mk]:
                    entry[mk] = match[mk]
            entries.append(entry)
    except Exception as exc:
        log.warning("split-rule expansion failed (%s); continuing without split rules", exc)
        dropped.append(f"Split-rule expansion failed ({exc}); compiled without split rules")
    return entries, dropped


def expand_split_rules(profile) -> list:
    """Return route.rules entries derived from split-rules.json (fail-open)."""
    return expand_split_rules_with_warnings(profile)[0]


def preview_engine_switch(target_engine: str) -> dict:
    """Audit E-05 (was P2-6): pre-flight what would break when switching engines.

    Returns {"engine": target, "affected": [{id,name,target}], "count": N,
             "warnings": [...]} — rules whose target exists on the CURRENT
    engine but not on the target engine. Pure read-only; the caller (UI)
    decides whether to require confirmation.
    """
    import gw_profile

    target_engine = str(target_engine or "").strip()
    result = {"engine": target_engine, "affected": [], "count": 0, "warnings": []}
    try:
        cfg = load_split_rules()
        current_eng = gw_profile.resolve_active_engine("")
        prof = gw_profile.load_gateway_profile(current_eng)
        current_valid = _effective_targets(prof)["valid"] | set(SPECIAL_TARGETS)
        # Normalized copy carrying the TARGET engine so _effective_targets sees
        # the right protocol whitelist.
        tgt_profile = copy.deepcopy(prof)
        tgt_profile["engine"] = target_engine if target_engine in ("sing-box", "sing-box-ebpf", "mirage-rs") else current_eng
        target_valid = _effective_targets(tgt_profile)["valid"] | set(SPECIAL_TARGETS)
        for r in cfg["rules"]:
            if not isinstance(r, dict) or r.get("enabled") is False:
                continue
            tgt = str(r.get("target") or "").strip()
            if tgt in current_valid and tgt not in target_valid:
                result["affected"].append({
                    "id": str(r.get("id") or ""),
                    "name": str(r.get("name") or r.get("id") or "?"),
                    "target": tgt,
                })
        result["count"] = len(result["affected"])
        names = ", ".join(a["name"] for a in result["affected"][:5])
        if result["count"]:
            more = f" (+{result['count'] - 5} more)" if result["count"] > 5 else ""
            result["warnings"].append(
                f"Switching to {target_engine}: {result['count']} split rule(s) will be disabled: {names}{more}")
    except Exception as exc:
        log.warning("split-rule switch preview failed (%s)", exc)
        result["warnings"].append(f"Split-rule switch preview failed: {exc}")
    return result


# ---------------------------------------------------------------------------
# Overview / orchestration
# ---------------------------------------------------------------------------
def get_split_overview(engine: str = "") -> dict:
    import gw_profile

    eng = gw_profile.resolve_active_engine(engine)
    profile = gw_profile.load_gateway_profile(eng)
    cfg = load_split_rules()
    eff = _effective_targets(profile)
    valid_tags = eff["valid"] | set(SPECIAL_TARGETS)
    nodes = eff["nodes"]
    rules_out = []
    for r in cfg["rules"]:
        if not isinstance(r, dict):
            continue
        try:
            rules_out.append(validate_rule(r, valid_tags))
        except ValueError as exc:
            # Audit F-09: keep rules whose target node vanished (subscription
            # churn) visible with a flag so the UI can warn/fix/remove them.
            # Audit V-10.1: only unknown TARGETS get target_missing; other
            # validation failures (corrupt match fields) are flagged invalid.
            match = r.get("match") if isinstance(r.get("match"), dict) else {}
            entry = {
                "id": str(r.get("id") or ""),
                "name": str(r.get("name") or r.get("id") or "?"),
                "enabled": bool(r.get("enabled", True)),
                "preset": str(r.get("preset") or ""),
                "match": match,
                "target": str(r.get("target") or ""),
            }
            if str(r.get("target") or "").strip() not in valid_tags:
                entry["target_missing"] = True
            else:
                entry["invalid"] = True
                log.warning("split rule '%s' failed validation (%s)", entry.get("id") or "?", exc)
            rules_out.append(entry)
    return {
        "engine": eng,
        "rules": rules_out,
        "nodes": nodes,
        "groups": eff["groups"],
        "presets": [
            {"key": k, "default_target": v["default_target"], "domain_count": len(v["domains"])}
            for k, v in PRESETS.items()
        ],
    }


def apply_split_action(payload, engine: str = "", activate: bool = True) -> dict:
    """Mutate split rules, recompile the profile and (optionally) activate.

    payload actions:
      {"action": "upsert", "rule": {...}}
      {"action": "delete", "id": "..."}
      {"action": "preset", "key": "...", "target": "...", "enabled": bool}
      {"action": "replace_all", "rules": [...]}
    """
    import gw_binaries
    import gw_profile
    import gw_proxy

    if not isinstance(payload, dict):
        raise ValueError("payload must be an object")
    action = str(payload.get("action") or "").strip()
    eng = gw_profile.resolve_active_engine(str(engine or payload.get("engine") or "").strip())

    result = {"ok": True, "engine": eng, "rules": [], "applied": False,
              "engine_running": False, "warnings": []}
    # Audit R-01: ONE lock scope around read -> mutate -> compile -> persist so
    # concurrent save-config / subscription refreshes cannot interleave.
    with gw_common._config_lock():
        profile = gw_profile.load_gateway_profile(eng)

        if action == "upsert":
            cfg = upsert_split_rule(payload.get("rule"), profile)
        elif action == "delete":
            cfg = delete_split_rule(payload.get("id"), profile)
        elif action == "preset":
            cfg = set_preset(str(payload.get("key") or ""), payload.get("target"),
                             bool(payload.get("enabled", True)), profile)
        elif action == "replace_all":
            cfg = replace_all_rules(payload.get("rules"), profile)
        else:
            raise ValueError(f"unknown split-rule action '{action}'")
        result["rules"] = cfg["rules"]

        try:
            st = metrics_logs_mgr.read_proxy_status()
            result["engine_running"] = bool(st.get("running")) and st.get("active_engine") == eng
        except Exception as exc:
            log.warning("proxy status read failed (%s)", exc)
            result["engine_running"] = False
        live = bool(activate) and result["engine_running"]
        bin_eng = "sing-box" if eng in ("sing-box", "sing-box-ebpf") else "mirage-rs"
        # Audit V-03: ONE compile+persist path for both live and down engines.
        # profile.json is NEVER rewritten here (R-01) — only the engine's
        # config.json is refreshed, then hot-activated when the engine runs.
        try:
            comp = gw_profile.compile_gateway_profile(profile, engine=eng)
            gw_proxy.save_proxy_config(bin_eng, comp["content"])
            result["warnings"].extend(comp.get("warnings") or [])
        except Exception as exc:
            log.warning("split-rule recompile failed (%s)", exc)
            result["warnings"].append(f"rules saved but recompile failed: {exc}")
            return result

        if not gw_binaries.get_binary_info(bin_eng).get("installed"):
            result["warnings"].append(
                f"{bin_eng} binary is not installed yet; rules will apply on first start after install.")
            return result
        # Audit V-01/V-10.2: check_proxy_config() RAISES on failure and returns
        # {"ok": True, "message": ...} on success — never echo its success text
        # as a user warning; real check failures get their own clear label.
        try:
            gw_proxy.check_proxy_config(bin_eng)
        except Exception as exc:
            log.warning("split-rule config check failed (%s)", exc)
            result["warnings"].append(f"rules saved and compiled, but config check failed: {exc}")
            return result
        if live:
            # Audit F-06: hot-apply only when the target engine is running.
            try:
                sw = gw_proxy.switch_proxy_engine(eng)
                result["applied"] = bool(sw.get("ok", True))
                sw_msg = str(sw.get("message") or "").strip()
                if sw_msg:
                    result["warnings"].append(sw_msg)
            except Exception as exc:
                log.warning("split-rule hot-apply failed (%s)", exc)
                result["warnings"].append(f"rules saved but hot-apply failed: {exc}")
    return result
