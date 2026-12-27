"""
Runtime APT software mirror manager (Debian 13 Trixie).

Defaults to official Debian HTTPS mirrors (`deb.debian.org` + `security.debian.org`)
so both CI builds and bare-metal boots work globally without hardcoded regional
mirrors. Users can switch between built-in China/official presets or specify a
custom mirror URL from Web UI -> System Maintenance, persisted via Tier 1
(`etc/appliance/apt-mirror.json` and `etc/apt/sources.list`).
"""

import json
import os
import re
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

import persistence_mgr

APT_MIRROR_CONF = Path("/etc/appliance/apt-mirror.json")
APT_SOURCES_LIST = Path("/etc/apt/sources.list")
APT_SOURCES_DIR = Path("/etc/apt/sources.list.d")

APT_SUITE = "trixie"
APT_COMPONENTS = "main contrib non-free non-free-firmware"

APT_MIRROR_PRESETS = [
    {
        "id": "debian-official",
        "label_zh": "Debian 官方源 (deb.debian.org)",
        "label_en": "Debian Official (deb.debian.org)",
        "mirror_url": "https://deb.debian.org/debian",
        "security_url": "https://security.debian.org/debian-security",
    },
    {
        "id": "tuna",
        "label_zh": "清华大学 TUNA (mirrors.tuna.tsinghua.edu.cn)",
        "label_en": "Tsinghua TUNA (mirrors.tuna.tsinghua.edu.cn)",
        "mirror_url": "https://mirrors.tuna.tsinghua.edu.cn/debian",
        "security_url": "https://mirrors.tuna.tsinghua.edu.cn/debian-security",
    },
    {
        "id": "ustc",
        "label_zh": "中科大 USTC (mirrors.ustc.edu.cn)",
        "label_en": "USTC Mirror (mirrors.ustc.edu.cn)",
        "mirror_url": "https://mirrors.ustc.edu.cn/debian",
        "security_url": "https://mirrors.ustc.edu.cn/debian-security",
    },
    {
        "id": "aliyun",
        "label_zh": "阿里云 (mirrors.aliyun.com)",
        "label_en": "Alibaba Cloud (mirrors.aliyun.com)",
        "mirror_url": "https://mirrors.aliyun.com/debian",
        "security_url": "https://mirrors.aliyun.com/debian-security",
    },
    {
        "id": "tencent",
        "label_zh": "腾讯云 (mirrors.cloud.tencent.com)",
        "label_en": "Tencent Cloud (mirrors.cloud.tencent.com)",
        "mirror_url": "https://mirrors.cloud.tencent.com/debian",
        "security_url": "https://mirrors.cloud.tencent.com/debian-security",
    },
]

_PRESET_MAP = {p["id"]: p for p in APT_MIRROR_PRESETS}
_FORBIDDEN_URL_RE = re.compile(r"[\s#\"'`\\;\x00-\x1f\x7f]")


def _validate_mirror_url(raw: str, field: str) -> str:
    s = str(raw or "").strip().rstrip("/")
    if not s:
        raise ValueError(f"{field} is required.")
    if len(s) > 256 or _FORBIDDEN_URL_RE.search(s):
        raise ValueError(f"{field} contains invalid characters or exceeds 256 characters.")
    parsed = urllib.parse.urlsplit(s)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"{field} must start with http:// or https:// with a valid hostname.")
    if parsed.query or parsed.fragment or parsed.username or parsed.password:
        raise ValueError(f"{field} must not contain credentials, query strings, or fragments.")
    return s


def _default_security_url(mirror_url: str) -> str:
    if mirror_url.endswith("/debian"):
        return mirror_url + "-security"
    return "https://security.debian.org/debian-security"


def render_sources_list(mirror_url: str, security_url: str, preset: str = "debian-official") -> str:
    m_url = _validate_mirror_url(mirror_url, "mirror_url")
    s_url = _validate_mirror_url(security_url, "security_url")
    tag = re.sub(r"[^a-zA-Z0-9._-]", "", str(preset or "custom"))[:32] or "custom"
    lines = [
        f"# Managed by Debian KVM Appliance (preset: {tag})",
        f"deb {m_url} {APT_SUITE} {APT_COMPONENTS}",
        f"deb {m_url} {APT_SUITE}-updates {APT_COMPONENTS}",
        f"deb {s_url} {APT_SUITE}-security {APT_COMPONENTS}",
        "",
    ]
    return "\n".join(lines)


def _atomic_write_text(path: Path, text: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.tmp"
    with tmp.open("w", encoding="utf-8") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def _infer_from_sources_list() -> dict:
    default = dict(_PRESET_MAP["debian-official"])
    base = {
        "preset": default["id"],
        "mirror_url": default["mirror_url"],
        "security_url": default["security_url"],
        "suite": APT_SUITE,
        "components": APT_COMPONENTS,
        "updated_at": "",
    }
    try:
        text = APT_SOURCES_LIST.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return base
    mirror_url = ""
    security_url = ""
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split()
        if len(parts) < 3 or parts[0] != "deb":
            continue
        url = parts[1].rstrip("/")
        suite = parts[2]
        if suite.endswith("-security") and not security_url:
            security_url = url
        elif not suite.endswith("-updates") and not suite.endswith("-security") and not mirror_url:
            mirror_url = url
    if not mirror_url:
        return base
    if not security_url:
        security_url = _default_security_url(mirror_url)
    matched = "custom"
    for p in APT_MIRROR_PRESETS:
        if p["mirror_url"] == mirror_url and p["security_url"] == security_url:
            matched = p["id"]
            break
    base.update({"preset": matched, "mirror_url": mirror_url, "security_url": security_url})
    return base


def load_apt_mirror_config() -> dict:
    if APT_MIRROR_CONF.is_file():
        try:
            raw = json.loads(APT_MIRROR_CONF.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and raw.get("mirror_url"):
                preset = str(raw.get("preset") or "custom").strip()
                m_url = _validate_mirror_url(raw.get("mirror_url", ""), "mirror_url")
                s_url = _validate_mirror_url(raw.get("security_url") or _default_security_url(m_url), "security_url")
                if preset != "custom" and preset not in _PRESET_MAP:
                    preset = "custom"
                return {
                    "preset": preset,
                    "mirror_url": m_url,
                    "security_url": s_url,
                    "suite": APT_SUITE,
                    "components": APT_COMPONENTS,
                    "updated_at": str(raw.get("updated_at") or ""),
                }
        except (OSError, ValueError):
            pass
    return _infer_from_sources_list()


def get_apt_mirror_status() -> dict:
    current = load_apt_mirror_config()
    try:
        preview = APT_SOURCES_LIST.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        preview = render_sources_list(current["mirror_url"], current["security_url"], current["preset"])
    return {
        "ok": True,
        "current": current,
        "presets": APT_MIRROR_PRESETS,
        "sources_preview": preview,
    }


def apply_apt_mirror(payload: dict) -> dict:
    if not isinstance(payload, dict):
        raise ValueError("APT mirror payload must be a JSON object.")
    preset = str(payload.get("preset") or "").strip().lower()
    if not preset:
        raise ValueError("preset is required.")
    if preset in _PRESET_MAP:
        p = _PRESET_MAP[preset]
        mirror_url = p["mirror_url"]
        security_url = p["security_url"]
    elif preset == "custom":
        mirror_url = _validate_mirror_url(payload.get("mirror_url", ""), "mirror_url")
        sec_raw = str(payload.get("security_url") or "").strip()
        security_url = _validate_mirror_url(sec_raw, "security_url") if sec_raw else _default_security_url(mirror_url)
    else:
        raise ValueError(f"Unsupported APT mirror preset: {preset!r}")

    rendered = render_sources_list(mirror_url, security_url, preset)
    state = {
        "preset": preset,
        "mirror_url": mirror_url,
        "security_url": security_url,
        "suite": APT_SUITE,
        "components": APT_COMPONENTS,
        "updated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }

    with persistence_mgr.config_lock():
        _atomic_write_text(APT_SOURCES_LIST, rendered, mode=0o644)
        # Remove conflicting default deb822 debian.sources if present to prevent duplicate target warnings
        deb822 = APT_SOURCES_DIR / "debian.sources"
        if deb822.is_file():
            try:
                deb822.unlink()
            except OSError:
                pass
        _atomic_write_text(
            APT_MIRROR_CONF,
            json.dumps(state, indent=2, ensure_ascii=False, sort_keys=True) + "\n",
            mode=0o644,
        )

    return {
        "ok": True,
        "current": state,
        "sources_preview": rendered,
    }
