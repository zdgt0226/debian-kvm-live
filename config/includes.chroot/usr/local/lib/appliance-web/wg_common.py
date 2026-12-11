"""
Shared helpers for the WireGuard/firewall domain modules (config lock, input sanitizer, subprocess runner).
"""

import contextlib
import subprocess
from pathlib import Path
import persistence_mgr

persistence_mgr


APP_CONF_DIR = Path("/etc/appliance")

@contextlib.contextmanager
def _config_lock():
    fn = getattr(persistence_mgr, "config_lock", None)
    if callable(fn):
        with fn():
            yield
    else:
        yield

def _no_ctrl(val: str, label: str = "value") -> str:
    s = str(val or "").strip()
    if any(ch in s for ch in ("\r", "\n", "\x00")):
        raise ValueError(f"Invalid {label}: control characters/newlines are not allowed.")
    return s

def _run(cmd, *, input_text=None, timeout=30):
    return subprocess.run(cmd, input=input_text, text=True, capture_output=True, timeout=timeout)
