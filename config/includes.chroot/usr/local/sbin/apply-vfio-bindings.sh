#!/bin/bash
set -euo pipefail

# Dynamically bind PCIe BDF devices marked role=="vfio-passthrough" in /etc/appliance/network.json
# (and all non-bridge peers in their IOMMU groups) to vfio-pci before networkd and libvirtd start.
# Single source of truth: /etc/appliance/network.json (schema_version: 2).

NET_JSON="/etc/appliance/network.json"
[ -f "${NET_JSON}" ] || exit 0

for mod in vfio vfio_iommu_type1 vfio_pci; do
    modprobe -q "${mod}" 2>/dev/null || true
done

python3 - "${NET_JSON}" <<'PYEOF'
import json, os, sys
from pathlib import Path

cfg_path = Path(sys.argv[1])
try:
    data = json.loads(cfg_path.read_text(encoding="utf-8"))
except Exception:
    sys.exit(0)

selected_bdfs = []
for nic in (data.get("nics") or []):
    if isinstance(nic, dict) and nic.get("role") == "vfio-passthrough":
        bdf = str(nic.get("bdf") or "").strip().lower()
        if bdf:
            selected_bdfs.append(bdf)

# Also allow non-NIC PCI passthrough entries stored under optional extra_vfio_bdfs
for bdf in (data.get("extra_vfio_bdfs") or []):
    b = str(bdf).strip().lower()
    if b and b not in selected_bdfs:
        selected_bdfs.append(b)

if not selected_bdfs:
    sys.exit(0)

targets = []
seen = set()
for bdf in selected_bdfs:
    dev_path = Path(f"/sys/bus/pci/devices/{bdf}")
    if not dev_path.exists():
        print(f"[appliance-vfio] WARN: PCI device {bdf} not present, skipping.")
        continue
    grp_dir = dev_path / "iommu_group" / "devices"
    peers = [p.name for p in sorted(grp_dir.iterdir())] if grp_dir.is_dir() else [bdf]
    group_candidates = []
    blocked_peers = []
    for peer in peers:
        pdir = Path(f"/sys/bus/pci/devices/{peer}")
        cls = ""
        try:
            cls = (pdir / "class").read_text().strip().lower()
        except OSError:
            pass
        if cls.startswith("0x06"):
            continue
        if cls.startswith("0x01") or cls.startswith("0x0c03"):
            blocked_peers.append(f"{peer}({cls})")
            continue
        group_candidates.append(peer)
    if blocked_peers:
        print(
            f"[appliance-vfio] BLOCKED: {bdf} shares IOMMU group with protected storage/USB controller(s) "
            f"{', '.join(blocked_peers)}; skipping entire group.",
            file=sys.stderr,
        )
        continue
    for peer in group_candidates:
        if peer in seen:
            continue
        seen.add(peer)
        targets.append(peer)

for dev in targets:
    pdir = Path(f"/sys/bus/pci/devices/{dev}")
    cur_drv = ""
    drv_link = pdir / "driver"
    if drv_link.is_symlink():
        cur_drv = drv_link.resolve().name
    if cur_drv == "vfio-pci":
        print(f"[appliance-vfio] {dev} already bound to vfio-pci")
        continue
    try:
        (pdir / "driver_override").write_text("vfio-pci\n")
        if cur_drv:
            (drv_link / "unbind").write_text(f"{dev}\n")
        Path("/sys/bus/pci/drivers_probe").write_text(f"{dev}\n")
        new_drv = drv_link.resolve().name if drv_link.is_symlink() else "none"
        print(f"[appliance-vfio] Bound {dev}: {cur_drv or 'none'} -> {new_drv}")
    except OSError as exc:
        print(f"[appliance-vfio] ERROR binding {dev}: {exc}", file=sys.stderr)
PYEOF
