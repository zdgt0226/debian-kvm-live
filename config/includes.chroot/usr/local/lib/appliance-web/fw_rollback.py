"""
Firewall change rollback safety net: RAM/persisted rollback state, systemd transient rollback unit arming, eBPF fw reapply and IP forwarding management.
"""

import json
import os
import shutil
import subprocess
import threading
import time
from pathlib import Path

import applog
import wg_common
import fw_rules
import fw_nft

log = applog.get_logger(__name__)


SYSCTL_FWD = Path("/etc/sysctl.d/99-appliance-forwarding.conf")

EBPF_FW_HELPER = Path("/usr/local/sbin/appliance-ebpf-fw")

SB_EBPF_PIN = Path("/sys/fs/bpf/appliance_sb_ebpf/tc_tproxy_ingress")

_FW_ROLLBACK_LOCK = threading.Lock()

_FW_ROLLBACK_STATE = {
    "pending": False,
    "deadline": 0.0,
    "timer": None,
    "prev_nft": None,
    "prev_json": None,
    "has_state_file": False,
}

FW_ROLLBACK_STATE_FILE = Path("/run/appliance-web/rollback-fw.json")

FW_ROLLBACK_UNIT = "appliance-fw-rollback"

SAFE_ROLLBACK_BIN = "/usr/local/sbin/appliance-safe-rollback"

def _read_fw_rollback_state_file():
    try:
        data = json.loads(FW_ROLLBACK_STATE_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) and data.get("pending") else None
    except (OSError, ValueError):
        return None

def _write_fw_rollback_state_file(data):
    FW_ROLLBACK_STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = FW_ROLLBACK_STATE_FILE.with_name(FW_ROLLBACK_STATE_FILE.name + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, FW_ROLLBACK_STATE_FILE)

def _unlink_fw_rollback_state_file():
    try:
        FW_ROLLBACK_STATE_FILE.unlink()
    except OSError:
        pass

def _stop_fw_rollback_unit():
    if not shutil.which("systemctl"):
        return
    for suffix in (".timer", ".service"):
        try:
            subprocess.run(
                ["systemctl", "stop", FW_ROLLBACK_UNIT + suffix],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10, check=False,
            )
        except (OSError, subprocess.SubprocessError):
            pass

def _arm_fw_systemd_rollback(rollback_sec) -> bool:
    if not shutil.which("systemd-run") or not os.path.isdir("/run/systemd/system"):
        return False
    try:
        r = subprocess.run(
            [
                "systemd-run", f"--unit={FW_ROLLBACK_UNIT}", f"--on-active={int(rollback_sec)}s",
                "--timer-property=AccuracySec=1s",
                "--description=Appliance firewall safe-mode rollback",
                SAFE_ROLLBACK_BIN, "fw",
            ],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15, check=False,
        )
        return r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False

def get_firewall_rollback_status() -> dict:
    with _FW_ROLLBACK_LOCK:
        if _FW_ROLLBACK_STATE["pending"]:
            if _FW_ROLLBACK_STATE.get("has_state_file") and not FW_ROLLBACK_STATE_FILE.is_file():
                _FW_ROLLBACK_STATE["pending"] = False
                _FW_ROLLBACK_STATE["deadline"] = 0.0
                _FW_ROLLBACK_STATE["timer"] = None
                _FW_ROLLBACK_STATE["prev_nft"] = None
                _FW_ROLLBACK_STATE["prev_json"] = None
                _FW_ROLLBACK_STATE["has_state_file"] = False
                return {"pending": False, "remaining_sec": 0}
            rem = max(0, int(_FW_ROLLBACK_STATE["deadline"] - time.monotonic()))
            return {"pending": rem > 0, "remaining_sec": rem}
    st = _read_fw_rollback_state_file()
    if st:
        rem = max(0, int(float(st.get("deadline_epoch", 0)) - time.time()))
        return {"pending": rem > 0, "remaining_sec": rem}
    return {"pending": False, "remaining_sec": 0}

def confirm_firewall_changes() -> dict:
    _stop_fw_rollback_unit()
    _unlink_fw_rollback_state_file()
    with _FW_ROLLBACK_LOCK:
        t = _FW_ROLLBACK_STATE.get("timer")
        if t:
            t.cancel()
        _FW_ROLLBACK_STATE["pending"] = False
        _FW_ROLLBACK_STATE["deadline"] = 0.0
        _FW_ROLLBACK_STATE["timer"] = None
        _FW_ROLLBACK_STATE["prev_nft"] = None
        _FW_ROLLBACK_STATE["prev_json"] = None
        _FW_ROLLBACK_STATE["has_state_file"] = False
    return {"ok": True, "message": "Firewall rules confirmed; 60s auto-rollback canceled."}

def _reapply_ebpf_fw_if_active():
    """Keep eBPF redundant-chain trim intact after reloading /etc/nftables.conf."""
    if not EBPF_FW_HELPER.is_file() or not Path("/run/systemd/system").is_dir():
        return
    if wg_common._run(["systemctl", "is-active", "--quiet", "mirage-rs.service"], timeout=5).returncode == 0:
        wg_common._run([str(EBPF_FW_HELPER), "apply", "--engine", "mirage-rs"], timeout=10)
    elif (
        wg_common._run(["systemctl", "is-active", "--quiet", "sing-box.service"], timeout=5).returncode == 0
        and SB_EBPF_PIN.exists()
    ):
        wg_common._run([str(EBPF_FW_HELPER), "apply", "--engine", "sing-box-ebpf"], timeout=10)

def run_persisted_fw_rollback():
    """Entry point for the external systemd timer (fresh process)."""
    st = _read_fw_rollback_state_file()
    if not st:
        return
    with _FW_ROLLBACK_LOCK:
        _FW_ROLLBACK_STATE["pending"] = True
        _FW_ROLLBACK_STATE["prev_nft"] = st.get("prev_nft")
        _FW_ROLLBACK_STATE["prev_json"] = st.get("prev_json")
    _perform_fw_rollback()

def _apply_ip_forward(enabled: bool):
    fwd_val = "1" if enabled else "0"
    SYSCTL_FWD.parent.mkdir(parents=True, exist_ok=True)
    SYSCTL_FWD.write_text(f"net.ipv4.ip_forward = {fwd_val}\n", encoding="utf-8")
    wg_common._run(["sysctl", "-w", f"net.ipv4.ip_forward={fwd_val}"])

def _perform_fw_rollback():
    with _FW_ROLLBACK_LOCK:
        if not _FW_ROLLBACK_STATE["pending"]:
            return
    # Audit A-16 (rollback lock-order fix): acquire the CONFIG lock FIRST and
    # only clear the in-memory pending flag / unlink the state file while
    # holding it. The old order cleared both before taking the lock, so a
    # config-lock timeout silently lost the rollback state (the systemd timer
    # retry then found nothing to roll back to).
    with wg_common._config_lock():
        with _FW_ROLLBACK_LOCK:
            if not _FW_ROLLBACK_STATE["pending"]:
                return
            prev_nft = _FW_ROLLBACK_STATE.get("prev_nft")
            prev_json = _FW_ROLLBACK_STATE.get("prev_json")
            _FW_ROLLBACK_STATE["pending"] = False
            _FW_ROLLBACK_STATE["deadline"] = 0.0
            _FW_ROLLBACK_STATE["timer"] = None
            _FW_ROLLBACK_STATE["prev_nft"] = None
            _FW_ROLLBACK_STATE["prev_json"] = None
            _FW_ROLLBACK_STATE["has_state_file"] = False
        _unlink_fw_rollback_state_file()

        if prev_json is not None:
            # Audit A-15: crash-safe restore writes (tmp + fsync + replace).
            fw_nft._atomic_write_text(fw_nft.FW_JSON, prev_json, mode=0o644)
        else:
            fw_nft.FW_JSON.unlink(missing_ok=True)
        restored_cfg = fw_rules.load_fw_config()
        _apply_ip_forward(bool(restored_cfg.get("ip_forward", True)))
        if prev_nft is not None:
            fw_nft._atomic_write_text(fw_nft.NFT_CONF, prev_nft, mode=0o644)
            nft_res = wg_common._run(["nft", "-f", str(fw_nft.NFT_CONF)])
            if nft_res.returncode != 0:
                # A failed kernel reload must stay visible: the persisted
                # ruleset is restored, but the live dataplane may still carry
                # the unconfirmed changes until the next apply/reboot.
                log.warning(
                    "Firewall rollback: 'nft -f %s' failed (rc=%d): %s",
                    fw_nft.NFT_CONF, nft_res.returncode,
                    (nft_res.stderr or nft_res.stdout or "").strip()[:300],
                )
            _reapply_ebpf_fw_if_active()
        else:
            fw_nft.NFT_CONF.unlink(missing_ok=True)
            wg_common._run(["nft", "delete", "table", "inet", "appliance_fw"])
