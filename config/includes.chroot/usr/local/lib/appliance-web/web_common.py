"""
Shared helpers for the appliance-web script split-out modules (version, subprocess runner, host IPs, SSH paths).
"""

import json
import subprocess
from pathlib import Path
import appinfo


SSHD_CONF = Path("/etc/ssh/sshd_config.d/10-appliance-init.conf")

INIT_MARKER = Path("/etc/appliance/initialized")
SSH_AUTH_KEYS = Path("/root/.ssh/authorized_keys")

def get_appliance_version() -> str:
    """Single source of truth: /etc/appliance/version (see appinfo.py)."""
    return appinfo.get_version()

def run_cmd(cmd, *, input_text=None, timeout=60):
    return subprocess.run(cmd, input=input_text, text=True, capture_output=True, timeout=timeout)

def get_host_ips():
    global_ips = []
    link_local_ips = []
    try:
        res = run_cmd(["ip", "-j", "-4", "addr", "show"])
        if res.returncode == 0 and res.stdout.strip():
            for entry in json.loads(res.stdout):
                if entry.get("ifname") == "lo":
                    continue
                for a in entry.get("addr_info", []):
                    if a.get("family") != "inet":
                        continue
                    ip = a.get("local", "")
                    if not ip:
                        continue
                    if ip.startswith("169.254."):
                        link_local_ips.append(ip)
                    else:
                        global_ips.append(ip)
    except Exception:
        pass
    return global_ips or link_local_ips
