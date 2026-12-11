"""
Shared helpers for the side-router gateway domain modules (config lock, subprocess runner, host-arch & mirror-prefix utilities).
"""

import contextlib
import platform
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import persistence_mgr


@contextlib.contextmanager
def _config_lock():
    fn = getattr(persistence_mgr, "config_lock", None)
    if callable(fn):
        with fn():
            yield
    else:
        yield

TPROXY_HELPER = Path("/usr/local/sbin/appliance-proxy-tproxy")

SB_EBPF_HELPER = Path("/usr/local/sbin/appliance-sb-ebpf")

def _run(cmd, timeout=30):
    return subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)

def _host_go_arch() -> str:
    m = platform.machine().lower()
    if m in ("x86_64", "amd64"):
        return "amd64"
    if m in ("aarch64", "arm64"):
        return "arm64"
    return m

def _apply_mirror_prefix(url: str, mirror_prefix: str) -> str:
    mp = str(mirror_prefix or "").strip()
    if not mp:
        return url
    parsed = urllib.parse.urlsplit(mp)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Mirror prefix must start with http:// or https://")
    if not mp.endswith("/"):
        mp += "/"
    return mp + url
