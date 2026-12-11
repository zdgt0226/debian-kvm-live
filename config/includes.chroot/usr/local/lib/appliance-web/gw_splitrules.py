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

import ipaddress
import json
import os
import re
import tempfile
from pathlib import Path

import applog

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


def _node_tags(profile) -> set:
    tags = set()
    for n in profile.get("nodes") or []:
        if isinstance(n, dict):
            tag = str(n.get("tag") or "").strip()
            if tag:
                tags.add(tag)
    return tags


# ---------------------------------------------------------------------------
# Mutations (each returns the new full config; callers decide on re-apply)
# ---------------------------------------------------------------------------
def upsert_split_rule(rule, profile) -> dict:
    cfg = load_split_rules()
    valid_tags = _node_tags(profile)
    norm = validate_rule(rule, valid_tags | set(SPECIAL_TARGETS))
    rules = [r for r in cfg["rules"] if r.get("id") != norm["id"]]
    rules.append(norm)
    if len(rules) > MAX_RULE_COUNT:
        raise ValueError(f"too many split rules (max {MAX_RULE_COUNT})")
    cfg["rules"] = rules
    _atomic_save(cfg)
    return cfg


def delete_split_rule(rule_id, profile) -> dict:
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
    rules = [r for r in cfg["rules"] if str(r.get("id") or "") != rule["id"]]
    rules.append(rule)
    if len(rules) > MAX_RULE_COUNT:
        raise ValueError(f"too many split rules (max {MAX_RULE_COUNT})")
    cfg["rules"] = rules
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
    cfg = {"schema_version": SCHEMA_VERSION, "rules": out}
    _atomic_save(cfg)
    return cfg


# ---------------------------------------------------------------------------
# Compile-time expansion
# ---------------------------------------------------------------------------
def expand_split_rules(profile) -> list:
    """Return route.rules entries derived from split-rules.json (fail-open)."""
    try:
        cfg = load_split_rules()
        valid_tags = _node_tags(profile)
        out = []
        for r in cfg["rules"]:
            if not isinstance(r, dict) or r.get("enabled") is False:
                continue
            try:
                norm = validate_rule(r, valid_tags | set(SPECIAL_TARGETS))
            except ValueError as exc:
                log.warning("skipping invalid split rule '%s': %s", r.get("id"), exc)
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
            out.append(entry)
        return out
    except Exception as exc:
        log.warning("split-rule expansion failed (%s); continuing without split rules", exc)
        return []


# ---------------------------------------------------------------------------
# Overview / orchestration
# ---------------------------------------------------------------------------
def get_split_overview(engine: str = "") -> dict:
    import gw_profile

    eng = str(engine or "").strip()
    if eng not in ("sing-box", "sing-box-ebpf", "mirage-rs"):
        eng = gw_profile.load_gateway_profile("sing-box").get("engine", "sing-box")
        if eng not in ("sing-box", "sing-box-ebpf", "mirage-rs"):
            eng = "sing-box"
    profile = gw_profile.load_gateway_profile(eng)
    cfg = load_split_rules()
    valid_tags = _node_tags(profile) | set(SPECIAL_TARGETS)
    nodes = []
    for n in profile.get("nodes") or []:
        if isinstance(n, dict) and str(n.get("tag") or "").strip():
            nodes.append({
                "tag": str(n.get("tag") or "").strip(),
                "name": str(n.get("name") or n.get("tag") or "").strip(),
                "type": str(n.get("type") or "").strip(),
                "enabled": bool(n.get("enabled", True)),
            })
    rules_out = []
    for r in cfg["rules"]:
        try:
            norm = validate_rule(r, valid_tags)
        except ValueError:
            continue
        rules_out.append(norm)
    return {
        "engine": eng,
        "rules": rules_out,
        "nodes": nodes,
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
    import gw_profile

    if not isinstance(payload, dict):
        raise ValueError("payload must be an object")
    action = str(payload.get("action") or "").strip()
    eng = str(engine or payload.get("engine") or "").strip()
    if eng not in ("sing-box", "sing-box-ebpf", "mirage-rs"):
        eng = gw_profile.load_gateway_profile("sing-box").get("engine", "sing-box")
        if eng not in ("sing-box", "sing-box-ebpf", "mirage-rs"):
            eng = "sing-box"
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

    result = {"ok": True, "engine": eng, "rules": cfg["rules"], "applied": False, "warnings": []}
    try:
        full = gw_profile.load_gateway_profile(eng)
        comp = gw_profile.compile_gateway_profile(full, engine=eng)
        result["warnings"] = list(comp.get("warnings") or [])
        if activate:
            ap = gw_profile.apply_gateway_profile(full, engine=eng, activate=True)
            result["applied"] = bool(ap.get("ok"))
            result["activation"] = ap
    except Exception as exc:
        log.warning("split-rule post-apply failed (%s)", exc)
        result["warnings"].append(f"rules saved but apply failed: {exc}")
    return result
