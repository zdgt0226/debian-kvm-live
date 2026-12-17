"""
Shared low-level helpers for the proxy subscription/profile codec modules.
"""

import base64
import json
import re
import subprocess
from pathlib import Path


def _b64_decode_text(s: str) -> str:
    raw = str(s or "").strip().replace("-", "+").replace("_", "/")
    pad = (-len(raw)) % 4
    if pad:
        raw += "=" * pad
    return base64.b64decode(raw).decode("utf-8", errors="replace")

def _parse_version_tuple(ver: str) -> tuple:
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", str(ver or ""))
    if not m:
        return (1, 12, 0)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


def detect_primary_egress_iface() -> str:
    """Role-based primary egress interface (lowest-metric default route); returns empty string when undetectable."""
    exclude = ("lo", "wg", "tun", "tap", "vnet", "virbr", "docker", "tailscale")

    def _ok(dev: str) -> bool:
        return bool(dev) and dev != "lo" and not dev.startswith(exclude) and Path(f"/sys/class/net/{dev}").exists()

    routes = []
    try:
        r = subprocess.run(["ip", "-4", "-j", "route", "show", "default"], capture_output=True, text=True, timeout=5, check=False)
        if r.returncode == 0 and (r.stdout or "").strip():
            items = json.loads(r.stdout)
            if isinstance(items, list):
                routes = [it for it in items if isinstance(it, dict)]
    except Exception:
        routes = []

    def _metric(rt: dict) -> int:
        try:
            return int(rt.get("metric") or 0)
        except (TypeError, ValueError):
            return 0

    for rt in sorted(routes, key=_metric):
        dev = str(rt.get("dev") or "").strip()
        if _ok(dev):
            return dev

    # Fallback: first interface carrying a global (non-link-local) IPv4, bridges preferred
    try:
        a = subprocess.run(["ip", "-4", "-j", "addr", "show"], capture_output=True, text=True, timeout=6, check=False)
        addrs = json.loads(a.stdout) if (a.returncode == 0 and (a.stdout or "").strip()) else []
    except Exception:
        return ""
    if not isinstance(addrs, list):
        return ""
    fallback = ""
    for iface in addrs:
        if not isinstance(iface, dict):
            continue
        name = str(iface.get("ifname") or "").strip()
        if not name or name == "lo" or name.startswith(("wg", "vnet", "virbr")):
            continue
        has_global = False
        for ai in (iface.get("addr_info") or []):
            if not isinstance(ai, dict):
                continue
            loc = str(ai.get("local") or "").strip()
            if loc and not loc.startswith(("127.", "169.254.")):
                has_global = True
                break
        if not has_global:
            continue
        if Path(f"/sys/class/net/{name}/bridge").exists():
            return name
        if not fallback:
            fallback = name
    return fallback
