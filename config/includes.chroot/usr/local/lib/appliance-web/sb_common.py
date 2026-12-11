"""
Shared low-level helpers for the proxy subscription/profile codec modules.
"""

import base64
import re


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
