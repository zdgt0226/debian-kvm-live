#!/bin/bash
set -euo pipefail

AUTO_JSON="/etc/appliance/autostart.json"
[ -f "${AUTO_JSON}" ] || exit 0

python3 - "${AUTO_JSON}" <<'PYEOF'
import json, os, subprocess, sys
from pathlib import Path

try:
    data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
except Exception:
    sys.exit(0)

# 1. Recreate libvirt VM autostart symlinks (avoids storing symlinks in state.tar.gz)
autostart_dir = Path("/etc/libvirt/qemu/autostart")
autostart_dir.mkdir(parents=True, exist_ok=True)
desired_vms = {str(x).strip() for x in (data.get("vms") or []) if str(x).strip()}
for existing in autostart_dir.glob("*.xml"):
    if existing.stem not in desired_vms:
        try:
            existing.unlink()
        except OSError:
            pass
for vm in sorted(desired_vms):
    xml = Path(f"/etc/libvirt/qemu/{vm}.xml")
    link = autostart_dir / f"{vm}.xml"
    if xml.is_file() and not link.exists():
        try:
            link.symlink_to(xml)
        except OSError:
            pass

# 2. Start enabled WireGuard clients (non-blocking)
for wg in (data.get("wg_clients") or []):
    wg = str(wg).strip()
    if wg and Path(f"/etc/wireguard/{wg}.conf").is_file():
        subprocess.run(["systemctl", "start", "--no-block", f"wg-quick@{wg}.service"], check=False)

# 3. Start selected proxy engine if configured & binary present
proxy = str(data.get("proxy_engine") or "").strip()
if proxy in ("sing-box", "sing-box-ebpf"):
    subprocess.run(["systemctl", "start", "--no-block", "sing-box.service"], check=False)
elif proxy == "mirage-rs":
    subprocess.run(["systemctl", "start", "--no-block", "mirage-rs.service"], check=False)

# 4. Sync persisted Shadowsocks share client blacklist nftables guard if configured
if Path("/etc/appliance/proxy/ss-share.json").is_file():
    try:
        sys.path.insert(0, "/usr/local/lib/appliance-web")
        import gw_ssshare
        gw_ssshare.sync_ss_blacklist_nft(gw_ssshare.load_ss_share_config())
    except Exception:
        pass

# 5. Reconcile scheduled BIRD 2 non-China route systemd timer in RAM (/run/systemd/system)
if Path("/etc/appliance/bird-routes.json").is_file():
    try:
        if "/usr/local/lib/appliance-web" not in sys.path:
            sys.path.insert(0, "/usr/local/lib/appliance-web")
        import gw_bird
        cfg = gw_bird.load_bird_route_config()
        if cfg.get("schedule_enabled"):
            gw_bird.apply_bird_route_schedule(cfg)
    except Exception:
        pass

# 6. Reconcile scheduled proxy subscription systemd timer in RAM if any sub has auto-update cycle
try:
    if "/usr/local/lib/appliance-web" not in sys.path:
        sys.path.insert(0, "/usr/local/lib/appliance-web")
    import gw_subs
    gw_subs.reconcile_sub_sync_timer()
except Exception:
    pass

# 7. Reconcile scheduled remote Tier 1 backup systemd timer in RAM if enabled
if Path("/etc/appliance/remote-backup.json").is_file():
    try:
        if "/usr/local/lib/appliance-web" not in sys.path:
            sys.path.insert(0, "/usr/local/lib/appliance-web")
        import remote_backup_mgr
        remote_backup_mgr.reconcile_remote_backup_timer()
    except Exception:
        pass

# 8. Reconcile v5 plugins: render whitelisted controlled units for enabled
#    service/socket-service plugins and start them (best-effort, || true style:
#    plugin failures must never block boot).
try:
    if "/usr/local/lib/appliance-web" not in sys.path:
        sys.path.insert(0, "/usr/local/lib/appliance-web")
    import plugin_mgr
    plugin_mgr.reconcile_enabled_plugins()
except Exception:
    pass
PYEOF
