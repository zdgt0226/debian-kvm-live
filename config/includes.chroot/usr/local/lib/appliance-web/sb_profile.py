"""
Gateway profile defaults, normalization and urltest-group node matching (pure functions, no side effects).
"""

import copy
import ipaddress
import re


SUPPORTED_ENGINES = ("sing-box", "sing-box-ebpf", "mirage-rs")

SMART_SELECT_TAG = "smart-select"

# Clean-pool filter: CN/EN info/traffic/expiry/announcement node names that must
# never enter the Smart Select candidate pool (case-insensitive).
SMART_SELECT_INFO_RE = re.compile(
    r"剩余流量|套餐到期|到期|过期|重置|官网|失联|防失联|最新地址|群组|频道|通知|公告|维护|余额|续费|客服|教程|expire|traffic|remain|reset|website|channel|notice|support|billing|\binfo\b",
    re.I,
)

# Clean-pool filter: >1x multiplier tags (1.5x, 2x, 3×, 5倍, 高倍率, 倍率) without
# false-matching 1x / 1.0x / 0.5x / 100Mbps / IP:port numbers (case-insensitive).
SMART_SELECT_HIGH_MULT_RE = re.compile(
    r"(?<![0-9a-zA-Z.])(?:(?:[2-9]|\d{2,})(?:\.\d+)?|1\.[1-9]\d*)\s*(?:[xX×]|倍)(?![0-9a-zA-Z])|高倍率|(?<![\w])倍率(?![\w])",
    re.I,
)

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

SIMPLE_BUILTIN_SETS = {
    "private": {
        "label_zh": "私有网络 (RFC1918)",
        "label_en": "Private LAN (private)",
        "category": "basic",
        "kind": "private",
        "ip_is_private": True,
        "ip_only": True,
    },
    "geolocation-cn": {
        "label_zh": "国内域名 (geolocation-cn)",
        "label_en": "China Domains (geolocation-cn)",
        "category": "basic",
        "kind": "ruleset",
        "srs_tag": "geosite-geolocation-cn",
        "srs_url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-geolocation-cn.srs",
        "geosite": ["geolocation-cn"],
    },
    "cn": {
        "label_zh": "CN 域名 (cn)",
        "label_en": "CN Domains (cn)",
        "category": "basic",
        "kind": "ruleset",
        "srs_tag": "geosite-cn",
        "srs_url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs",
        "geosite": ["cn"],
    },
    "geoip-cn": {
        "label_zh": "国内 IP (geoip-cn)",
        "label_en": "China IP (geoip-cn)",
        "category": "basic",
        "kind": "ruleset",
        "srs_tag": "geoip-cn",
        "srs_url": "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs",
        "geoip": ["cn"],
        "ip_only": True,
    },
    "domestic_video": {
        "label_zh": "国内视频 (B站/爱奇艺/优酷)",
        "label_en": "Domestic Video (Bilibili/iQiyi)",
        "category": "basic",
        "kind": "domain_suffix",
        "domain_suffix": ["bilibili.com", "hdslb.com", "bilivideo.com", "iqiyi.com", "youku.com", "mgtv.com", "sohu.com", "gtimg.com"],
    },
    "category-ai-!cn": {
        "label_zh": "AI 服务集合 (category-ai-!cn)",
        "label_en": "AI Services (category-ai-!cn)",
        "category": "ai",
        "kind": "ruleset",
        "srs_tag": "geosite-category-ai-!cn",
        "srs_url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ai-!cn.srs",
        "geosite": ["category-ai-!cn"],
    },
    "openai": {
        "label_zh": "OpenAI / ChatGPT",
        "label_en": "OpenAI / ChatGPT",
        "category": "ai",
        "kind": "domain_suffix",
        "domain_suffix": ["openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com", "sora.com", "openai.org"],
    },
    "anthropic": {
        "label_zh": "Anthropic / Claude",
        "label_en": "Anthropic / Claude",
        "category": "ai",
        "kind": "domain_suffix",
        "domain_suffix": ["anthropic.com", "claude.ai", "claudeusercontent.com"],
    },
    "gemini": {
        "label_zh": "Google Gemini / AI Studio",
        "label_en": "Google Gemini / AI Studio",
        "category": "ai",
        "kind": "domain_suffix",
        "domain_suffix": ["gemini.google.com", "aistudio.google.com", "ai.google.dev", "deepmind.google", "generativelanguage.googleapis.com"],
    },
    "youtube": {
        "label_zh": "YouTube",
        "label_en": "YouTube",
        "category": "streaming",
        "kind": "domain_suffix",
        "domain_suffix": ["youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "yt3.ggpht.com"],
    },
    "netflix": {
        "label_zh": "Netflix",
        "label_en": "Netflix",
        "category": "streaming",
        "kind": "domain_suffix",
        "domain_suffix": ["netflix.com", "netflix.net", "nflxvideo.net", "nflximg.net", "nflxext.net", "nflxso.net"],
    },
    "disney": {
        "label_zh": "Disney+",
        "label_en": "Disney+",
        "category": "streaming",
        "kind": "domain_suffix",
        "domain_suffix": ["disneyplus.com", "disney-plus.net", "bamgrid.com", "dssott.com", "disneystreaming.com"],
    },
    "tiktok": {
        "label_zh": "TikTok",
        "label_en": "TikTok",
        "category": "streaming",
        "kind": "domain_suffix",
        "domain_suffix": ["tiktok.com", "tiktokv.com", "tiktokcdn.com", "musical.ly"],
    },
    "spotify": {
        "label_zh": "Spotify",
        "label_en": "Spotify",
        "category": "streaming",
        "kind": "domain_suffix",
        "domain_suffix": ["spotify.com", "scdn.co", "spoti.fi", "spotifycdn.com"],
    },
    "twitch": {
        "label_zh": "Twitch",
        "label_en": "Twitch",
        "category": "streaming",
        "kind": "domain_suffix",
        "domain_suffix": ["twitch.tv", "ttvnw.net", "jtvnw.net"],
    },
    "telegram": {
        "label_zh": "Telegram 域名",
        "label_en": "Telegram Domains",
        "category": "apps",
        "kind": "domain_suffix",
        "domain_suffix": ["t.me", "telegram.org", "telegram.me", "tdesktop.com", "telegra.ph", "telesco.pe"],
    },
    "ip:telegram": {
        "label_zh": "Telegram IP 段",
        "label_en": "Telegram IPs (ip:telegram)",
        "category": "apps",
        "kind": "ip_cidr",
        "ip_cidr": ["91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22", "91.108.16.0/22", "91.108.56.0/22", "91.105.192.0/23", "149.154.160.0/20", "185.76.151.0/24"],
        "ip_only": True,
    },
    "github": {
        "label_zh": "GitHub",
        "label_en": "GitHub",
        "category": "apps",
        "kind": "ruleset",
        "srs_tag": "geosite-github",
        "srs_url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-github.srs",
        "geosite": ["github"],
    },
    "google": {
        "label_zh": "Google",
        "label_en": "Google",
        "category": "apps",
        "kind": "ruleset",
        "srs_tag": "geosite-google",
        "srs_url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-google.srs",
        "geosite": ["google"],
    },
    "apple": {
        "label_zh": "Apple",
        "label_en": "Apple",
        "category": "apps",
        "kind": "ruleset",
        "srs_tag": "geosite-apple",
        "srs_url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-apple.srs",
        "geosite": ["apple"],
    },
    "microsoft": {
        "label_zh": "Microsoft",
        "label_en": "Microsoft",
        "category": "apps",
        "kind": "ruleset",
        "srs_tag": "geosite-microsoft",
        "srs_url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-microsoft.srs",
        "geosite": ["microsoft"],
    },
    "adblock": {
        "label_zh": "广告拦截 (category-ads-all)",
        "label_en": "Ad Blocking (category-ads-all)",
        "category": "apps",
        "kind": "ruleset",
        "srs_tag": "geosite-category-ads-all",
        "srs_url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs",
        "geosite": ["category-ads-all"],
    },
    "geolocation-!cn": {
        "label_zh": "非中国域名 (geolocation-!cn)",
        "label_en": "Non-China Domains (geolocation-!cn)",
        "category": "apps",
        "kind": "ruleset",
        "srs_tag": "geosite-geolocation-!cn",
        "srs_url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-geolocation-!cn.srs",
        "geosite": ["geolocation-!cn"],
    },
}


def list_simple_builtin_sets() -> list:
    return [
        {
            "key": k,
            "label_zh": v["label_zh"],
            "label_en": v["label_en"],
            "category": v["category"],
            "ip_only": bool(v.get("ip_only", False)),
        }
        for k, v in SIMPLE_BUILTIN_SETS.items()
    ]


def default_simple_routing() -> dict:
    return {
        "enabled": False,
        "default_outbound": "proxy",
        "fallback_outbounds": [],
        "ruleset_mirror": "",
        "health_url": "https://www.gstatic.com/generate_204",
        "health_interval": "5m",
        "health_tolerance": 50,
        "rules": [
            {
                "id": "sr-cn-direct",
                "name": "国内直连",
                "enabled": True,
                "target": "direct",
                "fallback": "",
                "fakedns": False,
                "detour": "",
                "builtin_sets": ["private", "geolocation-cn", "cn", "geoip-cn"],
                "custom_ruleset_urls": [],
                "domains": [],
                "ips": [],
            },
            {
                "id": "sr-ai",
                "name": "AI 服务",
                "enabled": True,
                "target": "default",
                "fallback": "",
                "fakedns": True,
                "detour": "",
                "builtin_sets": ["category-ai-!cn", "openai", "anthropic", "gemini"],
                "custom_ruleset_urls": [],
                "domains": [],
                "ips": [],
            },
            {
                "id": "sr-streaming",
                "name": "流媒体",
                "enabled": True,
                "target": "default",
                "fallback": "",
                "fakedns": True,
                "detour": "",
                "builtin_sets": ["youtube", "netflix", "disney", "tiktok", "spotify", "twitch"],
                "custom_ruleset_urls": [],
                "domains": [],
                "ips": [],
            },
            {
                "id": "sr-telegram",
                "name": "Telegram",
                "enabled": True,
                "target": "default",
                "fallback": "",
                "fakedns": True,
                "detour": "",
                "builtin_sets": ["telegram", "ip:telegram"],
                "custom_ruleset_urls": [],
                "domains": [],
                "ips": [],
            },
        ],
        "device_overrides": [],
    }


def default_smart_select() -> dict:
    return {
        "enabled": False,
        "strategy": "latency_failover",
        "baseline_node": "",
        "takeover_default": True,
        "pool_scope": "all",
        "custom_nodes": [],
        "filter_info_nodes": True,
        "exclude_high_multiplier": True,
        "health_interval_sec": 30,
        "fail_threshold": 2,
        "comfort_ms": 130,
        "high_bw_kbps": 512,
        "optimize_interval_sec": 600,
        "improve_percent": 35,
        "improve_ms": 60,
        "consecutive_wins": 2,
        "failback_stable_rounds": 3,
        "probe_url": "https://www.gstatic.com/generate_204",
        "probe_timeout_ms": 4000,
        "backoff_enabled": True,
        "stall_trigger_enabled": False,
        "close_conns_on_switch": False,
    }


def _clamp_smart_int(raw_val, default: int, lo: int, hi: int) -> int:
    try:
        v = int(raw_val)
    except (TypeError, ValueError):
        v = default
    return max(lo, min(hi, v))


def _normalize_smart_select(raw) -> dict:
    """Safe type coercion & bounds clamping for the smart_select profile block."""
    base = default_smart_select()
    if not isinstance(raw, dict):
        return base
    out = copy.deepcopy(base)
    out["enabled"] = bool(raw.get("enabled", False))
    strategy = str(raw.get("strategy") or "").strip().lower()
    out["strategy"] = strategy if strategy in ("latency_failover", "failover_sticky") else base["strategy"]
    out["baseline_node"] = str(raw.get("baseline_node") or "").strip()[:128]
    out["takeover_default"] = bool(raw.get("takeover_default", True))
    pool_scope = str(raw.get("pool_scope") or "").strip().lower()
    out["pool_scope"] = pool_scope if pool_scope in ("all", "custom") else "all"
    out["custom_nodes"] = _normalize_str_list(raw.get("custom_nodes"), max_items=512)
    out["filter_info_nodes"] = bool(raw.get("filter_info_nodes", True))
    out["exclude_high_multiplier"] = bool(raw.get("exclude_high_multiplier", True))
    out["health_interval_sec"] = _clamp_smart_int(raw.get("health_interval_sec"), base["health_interval_sec"], 10, 300)
    out["fail_threshold"] = _clamp_smart_int(raw.get("fail_threshold"), base["fail_threshold"], 1, 5)
    out["comfort_ms"] = _clamp_smart_int(raw.get("comfort_ms"), base["comfort_ms"], 20, 2000)
    out["high_bw_kbps"] = _clamp_smart_int(raw.get("high_bw_kbps"), base["high_bw_kbps"], 0, 1048576)
    out["optimize_interval_sec"] = _clamp_smart_int(raw.get("optimize_interval_sec"), base["optimize_interval_sec"], 60, 86400)
    out["improve_percent"] = _clamp_smart_int(raw.get("improve_percent"), base["improve_percent"], 5, 90)
    out["improve_ms"] = _clamp_smart_int(raw.get("improve_ms"), base["improve_ms"], 10, 2000)
    out["consecutive_wins"] = _clamp_smart_int(raw.get("consecutive_wins"), base["consecutive_wins"], 1, 10)
    out["failback_stable_rounds"] = _clamp_smart_int(raw.get("failback_stable_rounds"), base["failback_stable_rounds"], 1, 20)
    out["probe_timeout_ms"] = _clamp_smart_int(raw.get("probe_timeout_ms"), base["probe_timeout_ms"], 1000, 10000)
    probe_url = str(raw.get("probe_url") or "").strip()
    if re.match(r"^https?://\S+$", probe_url):
        out["probe_url"] = probe_url
    out["backoff_enabled"] = bool(raw.get("backoff_enabled", True))
    out["stall_trigger_enabled"] = bool(raw.get("stall_trigger_enabled", False))
    out["close_conns_on_switch"] = bool(raw.get("close_conns_on_switch", False))
    return out


def filter_smart_select_candidates(smart_cfg: dict, compat_nodes: list) -> dict:
    """Filter the clean-node candidate pool for Smart Select (智能优选).

    Considers only enabled, non-shadowtls nodes with a non-empty tag, then applies
    (in order) the optional custom pool scope, the info/announcement name regex and
    the >1x multiplier regex. A configured baseline node that exists among enabled
    compatible nodes is always pinned to index 0 (rescued from filters with
    ``baseline_pinned=True``). Returns candidates/baseline/excluded/total_compat.
    """
    cfg = {**default_smart_select(), **(smart_cfg if isinstance(smart_cfg, dict) else {})}
    scope = str(cfg.get("pool_scope") or "all").strip().lower()
    custom_set = {str(x).strip() for x in (cfg.get("custom_nodes") or []) if str(x).strip()}
    filter_info = bool(cfg.get("filter_info_nodes", True))
    excl_mult = bool(cfg.get("exclude_high_multiplier", True))
    baseline_want = str(cfg.get("baseline_node") or "").strip()

    compat_tags = []
    compat_by_tag = {}
    for n in compat_nodes or []:
        if not isinstance(n, dict):
            continue
        if n.get("enabled") is False:
            continue
        if str(n.get("type") or "").lower() == "shadowtls":
            continue
        tag = str(n.get("tag") or "").strip()
        if not tag or tag in compat_by_tag:
            continue
        compat_tags.append(tag)
        compat_by_tag[tag] = n

    candidates = []
    excluded = []
    for tag in compat_tags:
        reason = ""
        if scope == "custom" and tag not in custom_set:
            reason = "scope"
        elif filter_info and SMART_SELECT_INFO_RE.search(tag):
            reason = "info"
        elif excl_mult and SMART_SELECT_HIGH_MULT_RE.search(tag):
            reason = "multiplier"
        if reason:
            excluded.append({"tag": tag, "reason": reason})
        else:
            candidates.append(tag)

    baseline = ""
    baseline_pinned = False
    if baseline_want and baseline_want in compat_by_tag:
        if baseline_want not in candidates:
            # Pin the baseline even when scope/regex filtering would have dropped it.
            candidates.insert(0, baseline_want)
            excluded = [e for e in excluded if e.get("tag") != baseline_want]
            baseline_pinned = True
        elif candidates[0] != baseline_want:
            candidates.remove(baseline_want)
            candidates.insert(0, baseline_want)
        baseline = baseline_want
    elif candidates:
        baseline = candidates[0]

    return {
        "candidates": candidates,
        "baseline": baseline,
        "excluded": excluded,
        "total_compat": len(compat_tags),
        "baseline_pinned": baseline_pinned,
    }


def _normalize_cidr_list(raw, max_items: int = 64) -> list:
    """Normalize a list of IPv4/IPv6 CIDR strings (bare single IPs become /32 or /128)."""
    out = []
    seen = set()
    for item in _normalize_str_list(raw, max_items=max_items):
        try:
            net_str = str(ipaddress.ip_network(item, strict=False))
        except ValueError:
            continue
        if net_str not in seen:
            seen.add(net_str)
            out.append(net_str)
    return out


def _normalize_domain_like(raw) -> str:
    """Lowercase-validate a domain or single-label hostname; '' when invalid."""
    s = str(raw or "").strip().lower().rstrip(".")
    if not s or len(s) > 253:
        return ""
    labels = s.split(".")
    if len(labels) > 126:
        return ""
    for lab in labels:
        if not re.match(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", lab):
            return ""
    return s


def _normalize_host_ips(raw, max_items: int = 16) -> list:
    """Normalize a list of bare IPv4/IPv6 address strings (dedup, canonical form)."""
    out = []
    seen = set()
    if not isinstance(raw, list):
        return out
    for item in raw[:max_items]:
        s = str(item or "").strip()
        try:
            addr = str(ipaddress.ip_address(s))
        except ValueError:
            continue
        if addr not in seen:
            seen.add(addr)
            out.append(addr)
    return out


def _normalize_device_overrides(raw) -> list:
    """Normalize simple_routing device_overrides (LAN source-CIDR routing overrides).

    Entries without at least one valid source CIDR are dropped; names/notes are
    length-clamped; ids are sanitized & deduplicated like simple-routing rules.
    """
    out = []
    if not isinstance(raw, list):
        return out
    seen_ids = set()
    for idx, d in enumerate(raw[:128]):
        if not isinstance(d, dict):
            continue
        raw_id = re.sub(r"[^a-z0-9_-]", "-", str(d.get("id") or f"sr-dev-{idx + 1}").strip().lower()).strip("-")[:64]
        if not raw_id or not re.match(r"^[a-z0-9]", raw_id):
            raw_id = f"sr-dev-{idx + 1}"
        rid = raw_id
        seq = 2
        while rid in seen_ids:
            rid = f"{raw_id[:56]}-{seq}"
            seq += 1
        seen_ids.add(rid)
        name = str(d.get("name") or rid).strip()[:64] or rid
        cidrs = _normalize_cidr_list(d.get("source_ip_cidr"), max_items=64)
        if not cidrs:
            continue
        target = str(d.get("target") or "default").strip() or "default"
        mode = str(d.get("mode") or "force").strip().lower()
        if mode not in ("force", "default"):
            mode = "force"
        out.append({
            "id": rid,
            "name": name,
            "source_ip_cidr": cidrs,
            "target": target,
            "mode": mode,
            "enabled": bool(d.get("enabled", True)),
            "note": str(d.get("note") or "").strip()[:128],
        })
    return out


def _normalize_str_list(raw, max_items: int = 256) -> list:
    if not isinstance(raw, list):
        return []
    out = []
    seen = set()
    for item in raw:
        s = str(item or "").strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
            if len(out) >= max_items:
                break
    return out


def _normalize_simple_routing(raw) -> dict:
    base = default_simple_routing()
    if not isinstance(raw, dict):
        return base
    out = copy.deepcopy(base)
    out["enabled"] = bool(raw.get("enabled", False))
    def_ob = str(raw.get("default_outbound") or "proxy").strip()
    out["default_outbound"] = def_ob or "proxy"
    out["fallback_outbounds"] = [
        x for x in _normalize_str_list(raw.get("fallback_outbounds"), max_items=32)
        if x != out["default_outbound"] and x not in ("block", "__reject__", "__drop__")
    ]
    mirror = str(raw.get("ruleset_mirror") or "").strip()
    if mirror and not re.match(r"^https?://\S+$", mirror):
        mirror = ""
    out["ruleset_mirror"] = mirror.rstrip("/") if mirror else ""
    h_url = str(raw.get("health_url") or base["health_url"]).strip()
    out["health_url"] = h_url if re.match(r"^https?://\S+$", h_url) else base["health_url"]
    h_int = str(raw.get("health_interval") or base["health_interval"]).strip()
    out["health_interval"] = h_int if re.match(r"^\d+[smh]?$", h_int.lower()) else base["health_interval"]
    try:
        out["health_tolerance"] = max(0, int(raw.get("health_tolerance") if raw.get("health_tolerance") is not None else 50))
    except (TypeError, ValueError):
        out["health_tolerance"] = 50

    if isinstance(raw.get("rules"), list):
        norm_rules = []
        seen_ids = set()
        for idx, r in enumerate(raw["rules"][:64]):
            if not isinstance(r, dict):
                continue
            raw_id = re.sub(r"[^a-z0-9_-]", "-", str(r.get("id") or f"sr-{idx + 1}").strip().lower()).strip("-")[:64]
            if not raw_id or not re.match(r"^[a-z0-9]", raw_id):
                raw_id = f"sr-{idx + 1}"
            rid = raw_id
            seq = 2
            while rid in seen_ids:
                rid = f"{raw_id[:56]}-{seq}"
                seq += 1
            seen_ids.add(rid)
            name = str(r.get("name") or rid).strip()[:80] or rid
            tgt = str(r.get("target") or "default").strip() or "default"
            fb = str(r.get("fallback") or "").strip()
            if fb in ("default", "block", "__reject__", "__drop__", tgt):
                fb = ""
            detour = str(r.get("detour") or "").strip()
            if detour in ("default", "direct", "block", "__reject__", "__drop__", tgt):
                detour = ""
            builtins = [b for b in _normalize_str_list(r.get("builtin_sets"), max_items=64) if b in SIMPLE_BUILTIN_SETS]
            urls = [u for u in _normalize_str_list(r.get("custom_ruleset_urls"), max_items=32) if re.match(r"^https?://\S+$", u)]
            domains = _normalize_str_list(r.get("domains"), max_items=512)
            ips_norm = []
            seen_ip = set()
            for ip_raw in _normalize_str_list(r.get("ips"), max_items=512):
                try:
                    net_str = str(ipaddress.ip_network(ip_raw, strict=False))
                    if net_str not in seen_ip:
                        seen_ip.add(net_str)
                        ips_norm.append(net_str)
                except ValueError:
                    continue
            norm_rules.append({
                "id": rid,
                "name": name,
                "enabled": bool(r.get("enabled", True)),
                "target": tgt,
                "fallback": fb,
                "fakedns": bool(r.get("fakedns", False)) if tgt not in ("direct", "block", "__reject__", "__drop__") else False,
                "detour": detour,
                "builtin_sets": builtins,
                "custom_ruleset_urls": urls,
                "domains": domains,
                "ips": ips_norm,
            })
        out["rules"] = norm_rules
    out["device_overrides"] = _normalize_device_overrides(raw.get("device_overrides"))
    return out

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
            "hosts": [],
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
        "simple_routing": default_simple_routing(),
        "smart_select": default_smart_select(),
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
        hosts_raw = out["dns"].get("hosts")
        hosts_out = []
        seen_dom = set()
        if isinstance(hosts_raw, list):
            for h in hosts_raw[:256]:
                if not isinstance(h, dict):
                    continue
                dom = _normalize_domain_like(h.get("domain"))
                if not dom or dom in seen_dom:
                    continue
                ips = _normalize_host_ips(h.get("ips"))
                if not ips:
                    continue
                seen_dom.add(dom)
                hosts_out.append({
                    "domain": dom,
                    "ips": ips,
                    "enabled": bool(h.get("enabled", True)),
                })
        out["dns"]["hosts"] = hosts_out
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
    out["simple_routing"] = _normalize_simple_routing(raw.get("simple_routing"))
    out["smart_select"] = _normalize_smart_select(raw.get("smart_select"))
    # Lock appliance infrastructure misc settings (monitor API, Tier 2 cache, TFO)
    out["misc"] = copy.deepcopy(base["misc"])
    return out
