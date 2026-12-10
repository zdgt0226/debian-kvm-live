"""Appliance version single source of truth.

The canonical version lives in /etc/appliance/version (baked into the read-only
SquashFS at build time; updatable at runtime via Tier 1 persistence). All
backend components (Web UI status / discovery payloads, OTA & remote-backup
User-Agent headers, generated RouterOS companion scripts) and the frontend
(title, sidebar badge, brand subtitle, OTA URL placeholder) must derive from
here -- never hardcode a version literal.
"""

from pathlib import Path

VERSION_FILE = Path("/etc/appliance/version")
FALLBACK_VERSION = "0.0.0"


def get_raw_version() -> str:
    """Return the version exactly as stored in /etc/appliance/version (e.g. 'vX.Y.Z')."""
    try:
        if VERSION_FILE.is_file():
            raw = VERSION_FILE.read_text(encoding="utf-8").strip()
            if raw:
                return raw
    except OSError:
        pass
    return f"v{FALLBACK_VERSION}"


def get_version() -> str:
    """Return the bare version without a leading 'v' (e.g. 'X.Y.Z')."""
    return get_raw_version().lstrip("vV")


def user_agent() -> str:
    """HTTP User-Agent string derived from the canonical version file."""
    return f"Debian-KVM-Appliance-{get_raw_version()}"