"""
USB stick power management: boot device discovery, sysfs/USB autosuspend configuration, suspend-wake verification with dmesg error guard and runtime application.
"""

import json
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path

import persistence_mgr
import pm_boot


def _read_sysfs(path: Path, default: str = "") -> str:
    try:
        if path and path.is_file():
            return path.read_text(encoding="utf-8", errors="ignore").strip()
    except OSError:
        pass
    return default

def _write_sysfs(path: Path, value: str) -> bool:
    try:
        if path and path.is_file():
            path.write_text(str(value) + "\n", encoding="utf-8")
            return True
    except OSError:
        pass
    return False

def _resolve_parent_disk_name(part_dev: str) -> str:
    """Resolve partition device (e.g. /dev/sda3, /dev/nvme0n1p3) to parent block disk name (sda, nvme0n1)."""
    if not part_dev:
        return ""
    r = persistence_mgr._run(["lsblk", "-no", "PKNAME", part_dev], timeout=10)
    if r.returncode == 0:
        for ln in r.stdout.splitlines():
            s = ln.strip()
            if s:
                return s
    base = Path(part_dev).name
    sys_p = Path("/sys/class/block") / base
    if sys_p.exists():
        real = sys_p.resolve()
        parent_name = real.parent.name
        if (Path("/sys/block") / parent_name).exists():
            return parent_name
    return base

def discover_usb_boot_pm() -> dict:
    """Locate the three-layer sysfs PM tree (block -> scsi_device -> usb_device) for the USB boot drive."""
    part_dev = persistence_mgr.find_persistence_device()
    if not part_dev:
        return {
            "is_usb": False,
            "part_dev": "",
            "disk": "",
            "reason": "Persistence partition (LABEL=persistence) not found.",
        }
    disk = _resolve_parent_disk_name(part_dev)
    blk_dir = Path("/sys/block") / disk
    if not disk or not blk_dir.exists():
        return {
            "is_usb": False,
            "part_dev": part_dev,
            "disk": disk,
            "reason": f"Block device /sys/block/{disk} not found.",
        }

    dev_real = (blk_dir / "device").resolve() if (blk_dir / "device").exists() else blk_dir.resolve()
    usb_dir = None
    scsi_dev_dir = None
    scsi_target_dir = None
    scsi_host_dir = None

    cur = dev_real
    while cur != cur.parent and str(cur) != "/sys":
        name = cur.name
        if scsi_dev_dir is None and re.match(r"^[0-9]+:[0-9]+:[0-9]+:[0-9]+$", name):
            scsi_dev_dir = cur
        elif scsi_target_dir is None and name.startswith("target"):
            scsi_target_dir = cur
        elif scsi_host_dir is None and re.match(r"^host[0-9]+$", name):
            scsi_host_dir = cur
        if usb_dir is None and (cur / "idVendor").is_file() and (cur / "idProduct").is_file() and (cur / "power" / "control").is_file():
            usb_dir = cur
            break
        cur = cur.parent

    if usb_dir is None:
        return {
            "is_usb": False,
            "part_dev": part_dev,
            "disk": disk,
            "reason": f"Boot storage /dev/{disk} is not a USB drive (SATA/NVMe/eMMC); USB autosuspend is not applicable.",
        }

    vid = _read_sysfs(usb_dir / "idVendor")
    pid = _read_sysfs(usb_dir / "idProduct")
    mfr = _read_sysfs(usb_dir / "manufacturer")
    prod = _read_sysfs(usb_dir / "product")
    serial = _read_sysfs(usb_dir / "serial")
    speed = _read_sysfs(usb_dir / "speed")
    usb_ver = _read_sysfs(usb_dir / "version")
    model = " ".join(x for x in (mfr, prod) if x).strip() or _read_sysfs(blk_dir / "device" / "model") or f"USB {vid}:{pid}"
    dev_fp = f"{vid}:{pid}:{serial}" if serial else f"{vid}:{pid}"

    return {
        "is_usb": True,
        "part_dev": part_dev,
        "disk": disk,
        "vid_pid": f"{vid}:{pid}",
        "serial": serial,
        "device_fp": dev_fp,
        "model": model,
        "speed_mbps": speed,
        "usb_version": usb_ver,
        "usb_port": usb_dir.name,
        "usb_dir": usb_dir,
        "scsi_dev_dir": scsi_dev_dir,
        "scsi_target_dir": scsi_target_dir,
        "scsi_host_dir": scsi_host_dir,
        "events_poll_path": blk_dir / "events_poll_msecs",
    }

def load_usb_pm_config() -> dict:
    base = {
        "enabled": False,
        "delay_ms": 5000,
        "verified": False,
        "unsupported": False,
        "verified_device_fp": "",
        "last_test_ok": None,
        "last_test_at": "",
        "last_test_message": "",
    }
    if persistence_mgr.USB_PM_JSON.is_file():
        try:
            raw = json.loads(persistence_mgr.USB_PM_JSON.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                base["enabled"] = bool(raw.get("enabled", False))
                dly = int(raw.get("delay_ms", 5000) or 5000)
                base["delay_ms"] = max(2000, min(300000, dly))
                base["verified"] = bool(raw.get("verified", False))
                base["unsupported"] = bool(raw.get("unsupported", False))
                base["verified_device_fp"] = str(raw.get("verified_device_fp") or "").strip()
                base["last_test_ok"] = raw.get("last_test_ok", None)
                base["last_test_at"] = str(raw.get("last_test_at") or "").strip()
                base["last_test_message"] = str(raw.get("last_test_message") or "").strip()
        except Exception as exc:
            persistence_mgr.log.warning("Corrupt usb-pm.json, falling back to defaults: %s", exc)
    return base

def save_usb_pm_config(cfg: dict) -> dict:
    clean = {
        "enabled": bool(cfg.get("enabled", False)),
        "delay_ms": max(2000, min(300000, int(cfg.get("delay_ms", 5000) or 5000))),
        "verified": bool(cfg.get("verified", False)),
        "unsupported": bool(cfg.get("unsupported", False)),
        "verified_device_fp": str(cfg.get("verified_device_fp") or "").strip(),
        "last_test_ok": cfg.get("last_test_ok", None),
        "last_test_at": str(cfg.get("last_test_at") or "").strip(),
        "last_test_message": str(cfg.get("last_test_message") or "").strip(),
    }
    with persistence_mgr.config_lock():
        persistence_mgr.APP_CONF_DIR.mkdir(parents=True, exist_ok=True)
        tmp = persistence_mgr.USB_PM_JSON.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(clean, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, persistence_mgr.USB_PM_JSON)
    return clean

def apply_usb_pm_runtime(hw: dict, enabled: bool, delay_ms: int = 5000) -> dict:
    """Apply or revert three-layer USB runtime PM (block events_poll_msecs + SCSI + USB)."""
    if not hw or not hw.get("is_usb"):
        raise ValueError("Boot storage is not a USB drive.")
    dly = max(2000, min(300000, int(delay_ms or 5000)))
    usb_dir = Path(hw["usb_dir"])
    scsi_dev = Path(hw["scsi_dev_dir"]) if hw.get("scsi_dev_dir") else None
    scsi_tgt = Path(hw["scsi_target_dir"]) if hw.get("scsi_target_dir") else None
    scsi_host = Path(hw["scsi_host_dir"]) if hw.get("scsi_host_dir") else None
    poll_p = Path(hw["events_poll_path"]) if hw.get("events_poll_path") else None

    if enabled:
        if poll_p:
            _write_sysfs(poll_p, "0")
        for node in (scsi_dev, scsi_tgt, scsi_host, usb_dir):
            if node is None:
                continue
            _write_sysfs(node / "power" / "autosuspend_delay_ms", str(dly))
            _write_sysfs(node / "power" / "control", "auto")
    else:
        _write_sysfs(usb_dir / "power" / "control", "on")
        if scsi_dev is not None:
            _write_sysfs(scsi_dev / "power" / "control", "on")
        if poll_p:
            _write_sysfs(poll_p, "-1")
    return {
        "control": _read_sysfs(usb_dir / "power" / "control", "unknown"),
        "runtime_status": _read_sysfs(usb_dir / "power" / "runtime_status", "unknown"),
        "events_poll_msecs": _read_sysfs(poll_p, "-1") if poll_p else "-1",
    }

def get_usb_pm_status() -> dict:
    hw = discover_usb_boot_pm()
    cfg = load_usb_pm_config()
    if not hw.get("is_usb"):
        return {
            "ok": True,
            "is_usb": False,
            "disk": hw.get("disk", ""),
            "reason": hw.get("reason", "Not a USB boot device."),
            "enabled": False,
            "delay_ms": cfg["delay_ms"],
            "verified": False,
            "unsupported": False,
            "last_test_ok": cfg["last_test_ok"],
            "last_test_at": cfg["last_test_at"],
            "last_test_message": cfg["last_test_message"],
        }

    usb_dir = Path(hw["usb_dir"])
    scsi_dev = Path(hw["scsi_dev_dir"]) if hw.get("scsi_dev_dir") else None
    same_dev = bool(cfg["verified_device_fp"] and cfg["verified_device_fp"] == hw["device_fp"])
    verified = bool(cfg["verified"] and same_dev)
    unsupported = bool(cfg["unsupported"] and same_dev)
    enabled = bool(cfg["enabled"] and verified and not unsupported)

    try:
        susp_ms = int(_read_sysfs(usb_dir / "power" / "runtime_suspended_time", "0") or 0)
    except ValueError:
        susp_ms = 0

    return {
        "ok": True,
        "is_usb": True,
        "disk": hw["disk"],
        "part_dev": hw["part_dev"],
        "vid_pid": hw["vid_pid"],
        "model": hw["model"],
        "speed_mbps": hw["speed_mbps"],
        "usb_version": hw["usb_version"],
        "usb_port": hw["usb_port"],
        "device_fp": hw["device_fp"],
        "control": _read_sysfs(usb_dir / "power" / "control", "on"),
        "runtime_status": _read_sysfs(usb_dir / "power" / "runtime_status", "active"),
        "scsi_status": _read_sysfs(scsi_dev / "power" / "runtime_status", "unknown") if scsi_dev else "unknown",
        "suspended_sec": round(susp_ms / 1000.0, 1),
        "events_poll_msecs": _read_sysfs(Path(hw["events_poll_path"]), "-1"),
        "enabled": enabled,
        "delay_ms": cfg["delay_ms"],
        "verified": verified,
        "unsupported": unsupported,
        "device_changed": bool(cfg["verified_device_fp"] and not same_dev),
        "last_test_ok": cfg["last_test_ok"] if same_dev else None,
        "last_test_at": cfg["last_test_at"] if same_dev else "",
        "last_test_message": cfg["last_test_message"] if same_dev else "",
    }

def _dmesg_lines() -> list:
    r = persistence_mgr._run(["dmesg"], timeout=10)
    if r.returncode != 0:
        return []
    return r.stdout.splitlines()

def _find_usb_dmesg_errors(lines: list) -> list:
    hits = []
    for ln in lines:
        low = ln.lower()
        if any(pat in low for pat in persistence_mgr.USB_PM_ERR_PATTERNS):
            hits.append(ln.strip())
    return hits

def test_usb_pm_suspend_wake(delay_ms: int = 5000) -> dict:
    """
    Live zero-write hardware compatibility verification (~10s):
      1. Enable 3-layer autosuspend with 2000ms test delay and wait for USB U3 'suspended'.
      2. Wake device cleanly via blkid + read-only mount + state.tar.gz checksum check + umount.
      3. Verify zero USB/SCSI reset or I/O errors in dmesg and clean re-suspend afterwards.
      4. If ANY step fails: immediately revert to 'on', mark this USB drive as unsupported,
         and advise a host reboot to guarantee clean USB controller state.
    """
    hw = discover_usb_boot_pm()
    if not hw.get("is_usb"):
        raise ValueError(hw.get("reason") or "Boot storage is not a USB drive.")

    cfg = load_usb_pm_config()
    dly = max(2000, min(300000, int(delay_ms or cfg.get("delay_ms") or 5000)))
    usb_dir = Path(hw["usb_dir"])
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    fail_reason = ""
    reboot_recommended = False

    with persistence_mgr.appliance_lock():
        before_dmesg = _dmesg_lines()
        try:
            sm0 = int(_read_sysfs(usb_dir / "power" / "runtime_suspended_time", "0") or 0)
        except ValueError:
            sm0 = 0

        try:
            # Phase 1: Enable 3-layer autosuspend (2000ms test delay) and wait up to 7s for U3 suspended
            apply_usb_pm_runtime(hw, True, delay_ms=2000)
            entered_suspend = False
            for _ in range(14):
                time.sleep(0.5)
                st_now = _read_sysfs(usb_dir / "power" / "runtime_status")
                try:
                    sm_now = int(_read_sysfs(usb_dir / "power" / "runtime_suspended_time", "0") or 0)
                except ValueError:
                    sm_now = sm0
                if st_now == "suspended" and sm_now > sm0:
                    entered_suspend = True
                    break
            if not entered_suspend:
                fail_reason = (
                    f"USB device {hw['model']} ({hw['vid_pid']}) failed to enter U3 suspended state within 7s "
                    f"(status={_read_sysfs(usb_dir / 'power' / 'runtime_status', 'unknown')})."
                )
                reboot_recommended = True
            else:
                # Phase 2: Wake + read-only persistence verify (zero writes)
                dev_after = persistence_mgr.find_persistence_device()
                if not dev_after:
                    fail_reason = "USB persistence partition disappeared after suspend (wake failure)."
                    reboot_recommended = True
                else:
                    with persistence_mgr.mount_persistence("ro") as (mnt, _dev):
                        v2 = mnt / "v2"
                        st_arc = v2 / "state.tar.gz"
                        if st_arc.is_file():
                            if not pm_boot._verify_file_sha256(st_arc):
                                fail_reason = "SHA-256 verification of /v2/state.tar.gz failed after USB wake."
                                reboot_recommended = True
                        else:
                            list(mnt.iterdir())

                # Phase 3: Check dmesg for USB resets / disconnects / I/O errors
                if not fail_reason:
                    after_dmesg = _dmesg_lines()
                    delta = after_dmesg[len(before_dmesg):] if len(after_dmesg) >= len(before_dmesg) else after_dmesg[-30:]
                    errs = _find_usb_dmesg_errors(delta)
                    if errs:
                        fail_reason = f"Kernel reported USB/SCSI errors during suspend/wake: {errs[0]}"
                        reboot_recommended = True

                # Phase 4: Verify clean re-suspend after unmount (up to 6s)
                if not fail_reason:
                    resuspended = False
                    for _ in range(12):
                        time.sleep(0.5)
                        if _read_sysfs(usb_dir / "power" / "runtime_status") == "suspended":
                            resuspended = True
                            break
                    if not resuspended:
                        fail_reason = "USB drive woke up successfully but failed to re-enter suspended state after unmount."
                        reboot_recommended = True
        except Exception as exc:
            fail_reason = f"USB suspend/wake test error: {exc}"
            reboot_recommended = True

        if fail_reason:
            try:
                apply_usb_pm_runtime(hw, False)
            except Exception:
                pass
            cfg.update({
                "enabled": False,
                "delay_ms": dly,
                "verified": False,
                "unsupported": True,
                "verified_device_fp": hw["device_fp"],
                "last_test_ok": False,
                "last_test_at": now_utc,
                "last_test_message": fail_reason,
            })
            save_usb_pm_config(cfg)
            return {
                "ok": True,
                "passed": False,
                "reboot_recommended": reboot_recommended,
                "message": fail_reason,
                "status": get_usb_pm_status(),
            }

        keep_enabled = bool(cfg.get("enabled") and cfg.get("verified_device_fp") == hw["device_fp"])
        apply_usb_pm_runtime(hw, keep_enabled, delay_ms=dly)
        ok_msg = f"Verified U3 suspend -> wake RO read -> re-suspend on {hw['model']} ({hw['vid_pid']}) with 0 kernel errors."
        cfg.update({
            "enabled": keep_enabled,
            "delay_ms": dly,
            "verified": True,
            "unsupported": False,
            "verified_device_fp": hw["device_fp"],
            "last_test_ok": True,
            "last_test_at": now_utc,
            "last_test_message": ok_msg,
        })
        save_usb_pm_config(cfg)
        return {
            "ok": True,
            "passed": True,
            "reboot_recommended": False,
            "message": ok_msg,
            "status": get_usb_pm_status(),
        }

def set_usb_pm_config(enabled: bool, delay_ms: int = 5000) -> dict:
    hw = discover_usb_boot_pm()
    if not hw.get("is_usb"):
        raise ValueError(hw.get("reason") or "Boot storage is not a USB drive.")
    cfg = load_usb_pm_config()
    dly = max(2000, min(300000, int(delay_ms or cfg.get("delay_ms") or 5000)))
    same_dev = bool(cfg["verified_device_fp"] and cfg["verified_device_fp"] == hw["device_fp"])

    if enabled:
        if same_dev and cfg.get("unsupported"):
            raise ValueError(
                "USB autosuspend is marked unavailable for this drive after a failed compatibility test."
            )
        if not (same_dev and cfg.get("verified")):
            raise ValueError(
                "Run the USB autosuspend compatibility test first before enabling idle suspend on this drive."
            )

    with persistence_mgr.appliance_lock():
        apply_usb_pm_runtime(hw, bool(enabled), delay_ms=dly)
        cfg["enabled"] = bool(enabled)
        cfg["delay_ms"] = dly
        save_usb_pm_config(cfg)

    return {
        "ok": True,
        "message": (
            f"USB idle autosuspend enabled ({dly // 1000}s delay) for {hw['model']}. Click Save to USB to persist."
            if enabled
            else f"USB idle autosuspend disabled for {hw['model']} (always active). Click Save to USB to persist."
        ),
        "status": get_usb_pm_status(),
    }

def apply_saved_usb_pm_on_boot() -> dict:
    """Called at boot by appliance-usb-pm.service; strictly applies only if enabled + verified for THIS exact USB drive."""
    cfg = load_usb_pm_config()
    if not cfg.get("enabled") or not cfg.get("verified") or cfg.get("unsupported"):
        return {"ok": True, "applied": False, "reason": "disabled or unverified"}
    hw = discover_usb_boot_pm()
    if not hw.get("is_usb"):
        return {"ok": True, "applied": False, "reason": "not a USB boot drive"}
    if cfg.get("verified_device_fp") != hw.get("device_fp"):
        return {"ok": True, "applied": False, "reason": "USB device changed; re-verification required"}
    apply_usb_pm_runtime(hw, True, delay_ms=cfg["delay_ms"])
    return {"ok": True, "applied": True, "disk": hw["disk"], "delay_ms": cfg["delay_ms"]}
