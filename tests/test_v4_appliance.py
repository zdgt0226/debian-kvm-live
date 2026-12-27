#!/usr/bin/env python3
"""
Phase 1 unit tests for Debian KVM Live Appliance v4.
Covers:
  - persistence_mgr: manifest loading, path traversal/symlink rejection, atomic save/import with .prev,
    unsaved_diff, sync_credentials_shadow, mark_factory_reset, streaming image upload.
  - network_mgr: v2 exclusive PCI-BDF role validation, v1->v2 migration, br-lan & physical NIC
    anti-lockout, skip_rollback override, unassigned/macvtap-wan IP-less .network rendering.
  - vm_mgr: /run/vm cache='writeback', macvtap WAN XML generation, UUID/MAC preservation,
    session-aware VFIO via network.json.
  - wg_* modules: client-only WG defaults + FwMark=0xca6c, management AllowedIPs, RFC1918 blank-USB
    firewall + BGP 179 + named counters.
  - appliance-web: HTTP 403 on /ws/terminal/* pre-init, 404 on removed /api/files/*.
"""
import sys

sys.dont_write_bytecode = True


import ast
import importlib.machinery
import importlib.util
import io
import json
import os
import re
import signal
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
LIB_DIR = REPO_ROOT / "config/includes.chroot/usr/local/lib/appliance-web"
SBIN_DIR = REPO_ROOT / "config/includes.chroot/usr/local/sbin"
if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

import gw_common
import appinfo
import web_auth
import web_common
import web_sshkeys
import web_system
import gw_binaries
import gw_diag
import gw_profile
import gw_subs
import gw_telemetry
import gw_bird
import gw_proxy
import gw_ssshare
import ota_mgr
import pty_ws
import net_diag_mgr
import network_mgr
import persistence_mgr
import pm_backup_stream
import pm_boot
import pm_usb_pm

import sb_profile
import sb_compile
import sb_nodes
import vm_mgr
import wg_common
import wg_core
import fw_rollback
import fw_rules
import fw_nft
import fw_routing
import metrics_logs_mgr
import logs_policy_mgr
import backup_crypto
import remote_backup_mgr
import gw_smartselect
import alerts_mgr


def _load_appliance_web():
    loader = importlib.machinery.SourceFileLoader("appliance_web_mod", str(SBIN_DIR / "appliance-web"))
    spec = importlib.util.spec_from_loader("appliance_web_mod", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


WEB_SHARE_DIR = REPO_ROOT / "config/includes.chroot/usr/local/share/appliance-web"


def read_frontend_js(web_share: Path = None) -> str:
    """M5b: the frontend business JS is split across js/*.js classic-script
    modules (zero bundler) and wired into index.html in dependency order.
    Read and concatenate them in that exact declaration order so every
    historical static UI regression assertion (token presence, TDZ scan,
    i18n wiring, data-action coverage, ...) keeps working verbatim against
    the whole frontend instead of a single app.js."""
    base = Path(web_share) if web_share is not None else WEB_SHARE_DIR
    html = (base / "index.html").read_text(encoding="utf-8")
    chunks = []
    for m in re.finditer(r'<script src="/static/js/([^"]+\.js)"></script>', html):
        chunk = (base / "js" / m.group(1)).read_text(encoding="utf-8")
        if not chunk.endswith("\n"):
            chunk += "\n"
        chunks.append(chunk)
    if not chunks:
        raise AssertionError("no /static/js/*.js modules referenced by index.html")
    return "".join(chunks)


class TestPersistenceMgr(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "root"
        self.usb = Path(self.tmp.name) / "usb"
        self.run_vm = Path(self.tmp.name) / "run_vm"
        self.root.mkdir()
        self.usb.mkdir()
        self.run_vm.mkdir()
        (self.root / "etc/appliance").mkdir(parents=True)
        (self.root / "etc/hostname").write_text("test-kvm\n", encoding="utf-8")
        (self.root / "etc/appliance/initialized").write_text("initialized_at=now\n", encoding="utf-8")
        (self.root / "etc/appliance/network.json").write_text('{"schema_version":2}\n', encoding="utf-8")
        real_manifest = REPO_ROOT / "config/includes.chroot/etc/appliance/persist.manifest"
        self.manifest_path = self.root / "etc/appliance/persist.manifest"
        self.manifest_path.write_text(real_manifest.read_text(encoding="utf-8"), encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_tar_build_validate_and_reject_traversal(self):
        with mock.patch.object(persistence_mgr, "MANIFEST_FILE", self.manifest_path):
            raw, sha, meta = persistence_mgr.build_tar_bytes("tier1", root_dir=self.root)
            self.assertGreaterEqual(meta["file_count"], 3)
            self.assertEqual(len(sha), 64)
            v = persistence_mgr.validate_tar_bytes(raw, "tier1")
            self.assertTrue(v["ok"])
            self.assertEqual(v["file_count"], meta["file_count"])

            bad_buf = io.BytesIO()
            with tarfile.open(fileobj=bad_buf, mode="w:gz") as tf:
                info = tarfile.TarInfo("../etc/passwd")
                info.size = 4
                tf.addfile(info, io.BytesIO(b"evil"))
            with self.assertRaises(ValueError):
                persistence_mgr.validate_tar_bytes(bad_buf.getvalue(), "tier1")

            sym_buf = io.BytesIO()
            with tarfile.open(fileobj=sym_buf, mode="w:gz") as tf:
                info = tarfile.TarInfo("etc/appliance/evil-link")
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/shadow"
                tf.addfile(info)
            with self.assertRaises(ValueError):
                persistence_mgr.validate_tar_bytes(sym_buf.getvalue(), "tier1")

            oop_buf = io.BytesIO()
            with tarfile.open(fileobj=oop_buf, mode="w:gz") as tf:
                info = tarfile.TarInfo("usr/bin/backdoor")
                info.size = 2
                tf.addfile(info, io.BytesIO(b"hi"))
            with self.assertRaises(ValueError):
                persistence_mgr.validate_tar_bytes(oop_buf.getvalue(), "tier1")

    def test_unsaved_diff_and_sync_credentials_shadow(self):
        snap = Path(self.tmp.name) / "last-saved.json"
        with mock.patch.object(persistence_mgr, "MANIFEST_FILE", self.manifest_path):
            persistence_mgr.write_last_saved_snapshot(root_dir=self.root, snapshot_file=snap)
            d0 = persistence_mgr.unsaved_diff(root_dir=self.root, snapshot_file=snap)
            self.assertFalse(d0["has_unsaved"])

            (self.root / "etc/hostname").write_text("renamed-kvm\n", encoding="utf-8")
            d1 = persistence_mgr.unsaved_diff(root_dir=self.root, snapshot_file=snap)
            self.assertTrue(d1["has_unsaved"])
            self.assertIn("etc/hostname", d1["modified"])

        fake_shadow = Path(self.tmp.name) / "shadow"
        fake_shadow.write_text("root:$y$j9T$abc:19900:0:99999:7:::\nuser:!:19900:0:99999:7:::\n", encoding="utf-8")
        cred_out = Path(self.tmp.name) / "credentials.shadow"
        self.assertTrue(persistence_mgr.sync_credentials_shadow(fake_shadow, cred_out))
        self.assertEqual(cred_out.read_text(encoding="utf-8"), "root:$y$j9T$abc\n")
        self.assertEqual(os.stat(cred_out).st_mode & 0o777, 0o600)

    def test_atomic_save_prev_and_factory_reset_marker(self):
        v2 = self.usb / "v2"
        v2.mkdir()
        target = v2 / "state.tar.gz"
        persistence_mgr._atomic_write_with_prev(target, b"first-payload", persistence_mgr._sha256_bytes(b"first-payload"))
        self.assertEqual(target.read_bytes(), b"first-payload")
        self.assertTrue((v2 / "state.tar.gz.sha256").exists())

        persistence_mgr._atomic_write_with_prev(target, b"second-payload", persistence_mgr._sha256_bytes(b"second-payload"))
        self.assertEqual(target.read_bytes(), b"second-payload")
        self.assertEqual((v2 / "state.tar.gz.prev").read_bytes(), b"first-payload")

        stream = io.BytesIO(b"QFI\xfb" + b"\x00" * 1020)
        with mock.patch.object(persistence_mgr, "RAM_VM_DIR", self.run_vm), \
             mock.patch.object(persistence_mgr, "appliance_lock"), \
             mock.patch.object(persistence_mgr, "mount_persistence") as m_mnt:
            m_mnt.return_value.__enter__.return_value = (self.usb, "/dev/fake1")
            res = pm_backup_stream.stream_image_upload("chr.qcow2", stream, 1024)
            self.assertTrue(res["ok"])
            self.assertTrue((v2 / "images/chr.qcow2").is_file())
            self.assertTrue((v2 / "images/chr.qcow2.sha256").is_file())
            self.assertTrue((self.run_vm / "chr.qcow2").is_file())

        with mock.patch.object(persistence_mgr, "appliance_lock"), \
             mock.patch.object(persistence_mgr, "mount_persistence") as m_mnt:
            m_mnt.return_value.__enter__.return_value = (self.usb, "/dev/fake1")
            res = pm_boot.mark_factory_reset()
            self.assertTrue(res["ok"])
            self.assertTrue((v2 / ".factory-reset").is_file())

    def test_image_upload_duplicate_guard_and_overwrite_rotation(self):
        """UI overwrite-confirmation backend contract: a duplicate upload without
        overwrite=True is rejected with FileExistsError BEFORE a single payload
        byte is read (no tmp file left behind); overwrite=True replaces the image
        and atomically rotates the previous copy to .prev (sidecar .sha256
        updated in lockstep)."""
        payload_a = b"A" * 1024
        payload_b = b"B" * 1024
        with mock.patch.object(persistence_mgr, "RAM_VM_DIR", self.run_vm), \
             mock.patch.object(persistence_mgr, "appliance_lock"), \
             mock.patch.object(persistence_mgr, "mount_persistence") as m_mnt:
            m_mnt.return_value.__enter__.return_value = (self.usb, "/dev/fake1")
            # 1. Fresh upload succeeds with the default overwrite=False.
            res = pm_backup_stream.stream_image_upload("chr.qcow2", io.BytesIO(payload_a), len(payload_a))
            self.assertTrue(res["ok"])
            dst = self.usb / "v2" / "images" / "chr.qcow2"
            self.assertEqual(dst.read_bytes(), payload_a)

            # 2. Duplicate without overwrite -> FileExistsError, zero bytes read.
            class _CountingStream(io.BytesIO):
                reads = 0
                def read(self, size=-1):
                    _CountingStream.reads += 1
                    return super().read(size)
            stream = _CountingStream(payload_b)
            with self.assertRaises(FileExistsError):
                pm_backup_stream.stream_image_upload("chr.qcow2", stream, len(payload_b))
            self.assertEqual(_CountingStream.reads, 0, "duplicate upload must not read the request body")
            self.assertEqual(dst.read_bytes(), payload_a, "existing image must stay untouched")
            self.assertFalse((self.usb / "v2" / "images" / ".chr.qcow2.tmp").exists(),
                             "rejected upload must not leave a tmp file behind")

            # 3. overwrite=True replaces and rotates the previous copy to .prev.
            res2 = pm_backup_stream.stream_image_upload("chr.qcow2", io.BytesIO(payload_b), len(payload_b), overwrite=True)
            self.assertTrue(res2["ok"])
            self.assertEqual(dst.read_bytes(), payload_b)
            self.assertEqual((self.usb / "v2" / "images" / "chr.qcow2.prev").read_bytes(), payload_a)
            sha_sidecar = (self.usb / "v2" / "images" / "chr.qcow2.sha256").read_text(encoding="utf-8")
            self.assertTrue(sha_sidecar.startswith(persistence_mgr._sha256_bytes(payload_b)))


class TestNetworkMgrV2(unittest.TestCase):
    def setUp(self):
        self.live_ifaces = [
            {"name": "enp1s0", "bdf": "0000:01:00.0", "kind": "physical", "state": "up", "mac": "aa:bb:cc:dd:ee:01", "driver": "r8168", "speed": "1000 Mbps", "master": "", "ports": [], "ipv4": []},
            {"name": "enp2s0", "bdf": "0000:02:00.0", "kind": "physical", "state": "up", "mac": "aa:bb:cc:dd:ee:02", "driver": "r8168", "speed": "1000 Mbps", "master": "br-lan", "ports": [], "ipv4": []},
            {"name": "br-lan", "bdf": "", "kind": "bridge", "state": "up", "mac": "aa:bb:cc:dd:ee:02", "driver": "bridge", "speed": "", "master": "", "ports": ["enp2s0"], "ipv4": ["192.168.88.2/24"]},
        ]

    def test_v2_exclusive_roles_and_anti_lockout(self):
        cfg = {
            "schema_version": 2,
            "nics": [
                {"bdf": "0000:01:00.0", "iface": "enp1s0", "role": "macvtap-wan"},
                {"bdf": "0000:02:00.0", "iface": "enp2s0", "role": "bridge-member", "bridge": "br-lan"},
            ],
            "bridges": [
                {"name": "br-lan", "internal": False, "mode": "static", "address": "192.168.88.2/24", "gateway": "192.168.88.1", "dns": "192.168.88.1"},
                {"name": "br-transit", "internal": True, "mode": "static", "address": "10.254.0.2/30"},
            ],
            "vlans": [],
        }
        with mock.patch.object(network_mgr, "list_interfaces", return_value=self.live_ifaces):
            norm = network_mgr.validate_and_normalize(cfg, active_host_ip="192.168.88.2")
            self.assertEqual(len(norm["nics"]), 2)
            self.assertEqual(norm["_vfio_bdfs"], [])

            bad_cfg = json.loads(json.dumps(cfg))
            bad_cfg["nics"][1]["role"] = "vfio-passthrough"
            bad_cfg["nics"][1]["bridge"] = ""
            with self.assertRaises(ValueError) as ctx:
                network_mgr.validate_and_normalize(bad_cfg, active_host_ip="192.168.88.2")
            self.assertIn("Anti-Lockout", str(ctx.exception))

            vfio_cfg = json.loads(json.dumps(cfg))
            vfio_cfg["nics"][0]["role"] = "vfio-passthrough"
            norm2 = network_mgr.validate_and_normalize(vfio_cfg, active_host_ip="192.168.88.2")
            self.assertEqual(norm2["_vfio_bdfs"], ["0000:01:00.0"])

    def test_v1_migration_and_networkd_rendering(self):
        v1 = {
            "vlans": [],
            "bridges": [{"name": "br-lan", "ports": ["enp2s0"], "mode": "dhcp"}],
            "direct": [{"iface": "enp1s0", "mode": "dhcp"}],
        }
        with mock.patch.object(network_mgr, "list_interfaces", return_value=self.live_ifaces):
            v2 = network_mgr._migrate_v1_to_v2(v1)
            self.assertEqual(v2["schema_version"], 2)
            roles = {n["iface"]: n["role"] for n in v2["nics"]}
            self.assertEqual(roles["enp2s0"], "bridge-member")
            self.assertEqual(roles["enp1s0"], "host-direct")

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            net_dir = td_p / "network"
            run_net_dir = td_p / "run-network"
            net_dir.mkdir()
            run_net_dir.mkdir()
            app_dir = td_p / "appliance"
            app_dir.mkdir()
            cfg = {
                "schema_version": 2,
                "nics": [
                    {"bdf": "0000:01:00.0", "iface": "enp1s0", "role": "macvtap-wan"},
                    {"bdf": "0000:02:00.0", "iface": "enp2s0", "role": "unassigned"},
                ],
                "bridges": [
                    {"name": "br-transit", "internal": True, "mode": "static", "address": "10.254.0.2/30"},
                ],
                "vlans": [],
            }
            with mock.patch.object(network_mgr, "list_interfaces", return_value=self.live_ifaces), \
                 mock.patch.object(network_mgr, "NET_DIR", net_dir), \
                 mock.patch.object(network_mgr, "RUN_NET_DIR", run_net_dir), \
                 mock.patch.object(network_mgr, "APP_CONF_DIR", app_dir), \
                 mock.patch.object(network_mgr, "NET_JSON", app_dir / "network.json"):
                norm = network_mgr.validate_and_normalize(cfg, active_host_ip="", allow_active_drop=True)
                network_mgr._write_networkd_files(norm)
                f1 = next(net_dir.glob("14-appliance-phys-*-enp1s0.network")).read_text(encoding="utf-8")
                f2 = next(net_dir.glob("14-appliance-phys-*-enp2s0.network")).read_text(encoding="utf-8")
                self.assertIn("ConfigureWithoutCarrier=yes", f1)
                self.assertIn("DHCP=no", f1)
                self.assertIn("DHCP=no", f2)
                self.assertIn("LinkLocalAddressing=no", f2)
                self.assertTrue(any(net_dir.glob("10-appliance-br-*-br-transit.netdev")))

    def test_v43_simple_nic_vlan_and_stats(self):
        captured = {}

        def fake_apply(cfg, **kwargs):
            captured["cfg"] = cfg
            captured["kwargs"] = kwargs
            return {"ok": True}

        with mock.patch.object(network_mgr, "list_interfaces", return_value=self.live_ifaces), \
             mock.patch.object(network_mgr, "load_network_config", return_value={
                 "schema_version": 2,
                 "nics": [
                     {"bdf": "0000:01:00.0", "iface": "enp1s0", "mac": "aa:bb:cc:dd:ee:01", "role": "host-direct", "bridge": "", "mode": "dhcp", "address": "", "gateway": "", "dns": ""},
                     {"bdf": "0000:02:00.0", "iface": "enp2s0", "mac": "aa:bb:cc:dd:ee:02", "role": "bridge-member", "bridge": "br-lan", "mode": "none", "address": "", "gateway": "", "dns": ""},
                 ],
                 "bridges": [{"name": "br-lan", "internal": False, "vlan_filtering": False, "mode": "static", "address": "192.168.88.2/24", "gateway": "", "dns": ""}],
                 "vlans": [],
                 "extra_vfio_bdfs": [],
             }), \
             mock.patch.object(network_mgr, "apply_network_config_async", side_effect=fake_apply):
            network_mgr.update_physical_nic_simple({"iface": "enp1s0", "role": "macvtap-wan"}, active_host_ip="192.168.88.2")
            roles = {n["iface"]: n["role"] for n in captured["cfg"]["nics"]}
            self.assertEqual(roles["enp1s0"], "macvtap-wan")
            self.assertEqual(roles["enp2s0"], "bridge-member")

            network_mgr.upsert_vlan_simple({"parent": "enp2s0", "id": 100, "name": "vlan100", "mode": "static", "address": "10.100.0.2/24"})
            self.assertEqual(len(captured["cfg"]["vlans"]), 1)
            self.assertEqual(captured["cfg"]["vlans"][0]["name"], "vlan100")
            self.assertEqual(captured["cfg"]["vlans"][0]["id"], 100)
            self.assertEqual(captured["cfg"]["vlans"][0]["address"], "10.100.0.2/24")

            network_mgr.add_bridge_simple({"name": "br-jumbo", "ports": ["enp1s0"], "mode": "dhcp", "mtu": "9000", "stp": True})
            br_j = next(b for b in captured["cfg"]["bridges"] if b["name"] == "br-jumbo")
            self.assertEqual(br_j["mtu"], "9000")
            self.assertTrue(br_j["stp"])

            with tempfile.TemporaryDirectory() as td:
                td_p = Path(td)
                net_dir = td_p / "network"
                run_net_dir = td_p / "run-network"
                app_dir = td_p / "appliance"
                net_dir.mkdir(); run_net_dir.mkdir(); app_dir.mkdir()
                with mock.patch.object(network_mgr, "NET_DIR", net_dir), \
                     mock.patch.object(network_mgr, "RUN_NET_DIR", run_net_dir), \
                     mock.patch.object(network_mgr, "APP_CONF_DIR", app_dir), \
                     mock.patch.object(network_mgr, "NET_JSON", app_dir / "network.json"):
                    norm = network_mgr.validate_and_normalize({
                        "schema_version": 2,
                        "nics": [
                            {"bdf": "0000:01:00.0", "iface": "enp1s0", "role": "bridge-member", "bridge": "br-jumbo"},
                            {"bdf": "0000:02:00.0", "iface": "enp2s0", "role": "host-direct", "mode": "dhcp"},
                        ],
                        "bridges": [{"name": "br-jumbo", "mode": "dhcp", "mtu": 9000, "stp": True}],
                        "vlans": [{"name": "vlan100", "parent": "enp2s0", "id": 100, "mode": "static", "address": "10.100.0.2/24"}],
                    }, active_host_ip="", allow_active_drop=True)
                    network_mgr._write_networkd_files(norm)
                    ndev = next(net_dir.glob("10-appliance-br-*-br-jumbo.netdev")).read_text(encoding="utf-8")
                    self.assertIn("MTUBytes=9000", ndev)
                    self.assertIn("STP=yes", ndev)
                    self.assertIn("ForwardDelaySec=4", ndev)
                    pnet = next(net_dir.glob("14-appliance-phys-*-enp1s0.network")).read_text(encoding="utf-8")
                    self.assertIn("MTUBytes=9000", pnet)
                    vdev = next(net_dir.glob("12-appliance-vlan-*-vlan100.netdev")).read_text(encoding="utf-8")
                    self.assertIn("Name=vlan100", vdev)
                    self.assertIn("Id=100", vdev)

        with mock.patch.object(network_mgr, "load_network_config", return_value={
                 "schema_version": 2, "nics": [], "bridges": [],
                 "vlans": [{"name": "vlan100", "parent": "enp2s0", "id": 100, "bridge": "", "mode": "dhcp", "address": "", "gateway": "", "dns": ""}],
                 "extra_vfio_bdfs": [],
             }), \
             mock.patch.object(network_mgr, "apply_network_config_async", side_effect=fake_apply):
            network_mgr.delete_vlan_simple("vlan100")
            self.assertEqual(captured["cfg"]["vlans"], [])

        stats = network_mgr.get_interface_stats()
        self.assertIn("ts", stats)
        self.assertIsInstance(stats["stats"], dict)


class TestVmMgr(unittest.TestCase):
    def test_xml_writeback_macvtap_and_uuid_preservation(self):
        with tempfile.TemporaryDirectory() as td:
            run_vm = Path(td)
            img = run_vm / "chr.img"
            img.write_bytes(b"\x00" * 4096)

            existing_xml = """<domain type='kvm'>
              <name>routeros-chr</name>
              <uuid>11111111-2222-3333-4444-555555555555</uuid>
              <devices>
                <interface type='direct'><mac address='52:54:00:aa:bb:01'/><source dev='enp1s0' mode='passthrough'/><model type='virtio'/></interface>
                <interface type='bridge'><mac address='52:54:00:aa:bb:02'/><source bridge='br-lan'/><model type='virtio'/></interface>
              </devices>
            </domain>"""

            captured_xml = {}

            def fake_run(cmd, timeout=60):
                if cmd[:2] == ["virsh", "dumpxml"]:
                    return mock.Mock(returncode=0, stdout=existing_xml, stderr="")
                if cmd[:2] == ["virsh", "define"]:
                    captured_xml["xml"] = Path(cmd[2]).read_text(encoding="utf-8")
                    return mock.Mock(returncode=0, stdout="", stderr="")
                return mock.Mock(returncode=0, stdout="", stderr="")

            orig_is_dir = Path.is_dir

            def fake_is_dir(self_p):
                s = str(self_p)
                if s in ("/sys/class/net/enp1s0", "/sys/class/net/br-lan/bridge", "/sys/class/net/br-transit/bridge"):
                    return True
                return orig_is_dir(self_p)

            with mock.patch.object(vm_mgr, "RAM_VM_DIR", run_vm), \
                 mock.patch.object(vm_mgr, "_run", side_effect=fake_run), \
                 mock.patch.object(vm_mgr, "_sync_vm_autostart"), \
                 mock.patch.object(Path, "is_dir", fake_is_dir):
                res = vm_mgr.create_or_update_vm({
                    "name": "routeros-chr",
                    "template": "chr.img",
                    "memory_mb": 512,
                    "sockets": 1, "cores": 2, "threads": 1,
                    "nics": [
                        {"type": "macvtap", "target": "enp1s0", "model": "virtio"},
                        {"type": "bridge", "target": "br-lan", "model": "virtio"},
                        {"type": "bridge", "target": "br-transit", "model": "virtio"},
                    ],
                    "autostart": True,
                    "start_now": False,
                })
                self.assertTrue(res["ok"])
                xml = captured_xml["xml"]
                self.assertIn("cache='writeback'", xml)
                self.assertNotIn("cache='none'", xml)
                self.assertIn("<interface type='direct'>", xml)
                self.assertIn("<source dev='enp1s0' mode='passthrough'/>", xml)
                self.assertIn("<uuid>11111111-2222-3333-4444-555555555555</uuid>", xml)
                self.assertIn("52:54:00:aa:bb:01", xml)
                self.assertIn("52:54:00:aa:bb:02", xml)

                # Missing bridge must fail fast with a clear actionable error
                with self.assertRaises(ValueError) as ctx:
                    vm_mgr.create_or_update_vm({
                        "name": "test-missing-br",
                        "template": "chr.img",
                        "memory_mb": 256,
                        "nics": [{"type": "bridge", "target": "br-nonexistent", "model": "virtio"}],
                        "start_now": False,
                    })
                self.assertIn("does not exist yet", str(ctx.exception))

    def test_parse_virsh_domstats_cpu_and_ram(self):
        sample = """Domain: 'routeros-chr'
  cpu.time=123456789000
  vcpu.current=2
  balloon.current=524288
  balloon.maximum=524288
  balloon.rss=262144
  net.0.rx.bytes=1000
  net.0.tx.bytes=2000
  net.1.rx.bytes=3000
  net.1.tx.bytes=4000

Domain: 'alpine-svc'
  cpu.time=5500000000
  vcpu.current=1
  balloon.current=262144
"""
        parsed = vm_mgr.parse_virsh_domstats(sample)
        self.assertIn("routeros-chr", parsed)
        self.assertEqual(parsed["routeros-chr"]["cpu_time_ns"], 123456789000)
        self.assertEqual(parsed["routeros-chr"]["vcpu_count"], 2)
        self.assertEqual(parsed["routeros-chr"]["mem_rss_mb"], 256.0)
        self.assertEqual(parsed["routeros-chr"]["net_rx_bytes"], 4000)
        self.assertEqual(parsed["routeros-chr"]["net_tx_bytes"], 6000)
        self.assertEqual(parsed["alpine-svc"]["mem_rss_mb"], 256.0)


class TestWgFwMgr(unittest.TestCase):
    def test_wg_client_defaults_and_fwmark(self):
        with tempfile.TemporaryDirectory() as td:
            wg_dir = Path(td)
            with mock.patch.object(wg_common, "APP_CONF_DIR", wg_dir), \
                 mock.patch.object(wg_core, "WG_DIR", wg_dir), \
                 mock.patch.object(wg_core, "WG_JSON", wg_dir / "wireguard.json"), \
                 mock.patch.object(wg_core, "derive_wg_pubkey", return_value="PUBKEY_A="), \
                 mock.patch.object(wg_core, "_sync_wg_autostart"), \
                 mock.patch.object(wg_common, "_run", return_value=subprocess.CompletedProcess(["systemctl"], 0, "", "")), \
                 mock.patch.object(fw_nft, "apply_firewall_config"):
                res = wg_core.upsert_wg_interface({
                    "name": "wg0",
                    "address": "10.10.0.2/24",
                    "private_key": "PRIVKEY_A=",
                    "peers": [{"name": "hub", "public_key": "HUB_PUB=", "allowed_ips": "10.10.0.0/24", "endpoint": "vpn.example:51820"}],
                })
                self.assertTrue(res["ok"])
                conf = (wg_dir / "wg0.conf").read_text(encoding="utf-8")
                self.assertIn("FwMark = 0xca6c", conf)
                self.assertNotIn("ListenPort", conf)
                self.assertEqual(os.stat(wg_dir / "wg0.conf").st_mode & 0o777, 0o600)

    def test_nftables_rfc1918_bgp_and_counters(self):
        with mock.patch.object(wg_core, "load_wg_config", return_value={"interfaces": []}):
            cfg = fw_rules.default_fw_config()
            cfg["custom_rules"] = [
                {"enabled": True, "chain": "input", "proto": "tcp", "dport": "443", "in_iface": "br-lan", "action": "accept", "comment": "https"},
                {"enabled": True, "chain": "dnat", "proto": "tcp", "dport": "8443", "in_iface": "br-wan", "dnat_target": "192.168.88.10:443", "comment": "web"},
            ]
            rendered = fw_nft.render_nftables_conf(cfg)
            self.assertIn("counter mgmt_in", rendered)
            self.assertIn("counter bgp_in", rendered)
            self.assertIn("counter rule_0 {}", rendered)
            self.assertIn("counter rule_1 {}", rendered)
            self.assertIn("counter name rule_0 accept", rendered)
            self.assertIn("counter name rule_1 dnat ip to 192.168.88.10:443", rendered)
            self.assertIn("tcp dport 179", rendered)
            self.assertIn("10.0.0.0/8", rendered)
            self.assertIn("192.168.0.0/16", rendered)
            self.assertIn("drop-non-rfc1918-mgmt", rendered)
            builtins = fw_rules.get_system_builtin_rules(cfg)
            self.assertTrue(any(r["counter"] == "bgp_in" for r in builtins))
            self.assertTrue(any(r["counter"] == "mgmt_in" for r in builtins))

    def test_v43_firewall_rollback_and_counters_parser(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            nft_conf = td_p / "nftables.conf"
            fw_json = td_p / "firewall.json"
            sysctl_fwd = td_p / "99-fwd.conf"
            nft_conf.write_text("# old nft\n", encoding="utf-8")
            fw_json.write_text('{"input_policy":"accept"}\n', encoding="utf-8")

            with mock.patch.object(wg_common, "APP_CONF_DIR", td_p), \
                 mock.patch.object(fw_nft, "NFT_CONF", nft_conf), \
                 mock.patch.object(fw_nft, "FW_JSON", fw_json), \
                 mock.patch.object(fw_rollback, "SYSCTL_FWD", sysctl_fwd), \
                 mock.patch.object(wg_core, "load_wg_config", return_value={"interfaces": []}), \
                 mock.patch.object(wg_common, "_run", return_value=mock.Mock(returncode=0, stdout="", stderr="")):
                cfg = fw_rules.default_fw_config()
                cfg["input_policy"] = "drop"
                res = fw_nft.apply_firewall_config(cfg, safe_mode=True, rollback_sec=60)
                self.assertTrue(res["ok"])
                self.assertTrue(res["safe_mode"])
                st = fw_rollback.get_firewall_rollback_status()
                self.assertTrue(st["pending"])
                self.assertGreater(st["remaining_sec"], 0)

                # Simulate rollback firing
                fw_rollback._perform_fw_rollback()
                self.assertFalse(fw_rollback.get_firewall_rollback_status()["pending"])
                self.assertEqual(nft_conf.read_text(encoding="utf-8"), "# old nft\n")
                self.assertIn('"accept"', fw_json.read_text(encoding="utf-8"))

                # Apply again and confirm to cancel timer
                fw_nft.apply_firewall_config(cfg, safe_mode=True, rollback_sec=60)
                self.assertTrue(fw_rollback.get_firewall_rollback_status()["pending"])
                fw_rollback.confirm_firewall_changes()
                self.assertFalse(fw_rollback.get_firewall_rollback_status()["pending"])

        fake_nft_json = json.dumps({
            "nftables": [
                {"counter": {"name": "mgmt_in", "packets": 42, "bytes": 4096}},
                {"counter": {"name": "rule_0", "packets": 7, "bytes": 512}},
            ]
        })
        with mock.patch.object(wg_common, "_run", return_value=mock.Mock(returncode=0, stdout=fake_nft_json, stderr="")):
            cnt = fw_nft._read_table_counters("appliance_fw")
            self.assertEqual(cnt["mgmt_in"], {"packets": 42, "bytes": 4096})
            self.assertEqual(cnt["rule_0"], {"packets": 7, "bytes": 512})

    def test_nftables_pro_sets_subchains_vmap_flowtable_and_pipeline_parser(self):
        with mock.patch.object(wg_core, "load_wg_config", return_value={"interfaces": []}):
            cfg = fw_rules.default_fw_config()
            cfg["sets"] = [
                {"name": "trusted_lan", "type": "ipv4_addr", "flags": ["interval"], "elements": ["10.0.0.0/8", "192.168.0.0/16"]},
                {"name": "banned_ips", "type": "ipv4_addr", "flags": ["dynamic", "timeout"], "timeout": "10m", "elements": []},
            ]
            cfg["subchains"] = [{"name": "zone_lan", "comment": "LAN rules"}]
            cfg["vmaps"] = [{
                "name": "zone_dispatch", "key_type": "ifname", "attach_chain": "input",
                "entries": [{"key": "br-lan", "verdict": "jump zone_lan"}, {"key": "wg0", "verdict": "accept"}],
            }]
            cfg["flowtable"] = {"enabled": True, "name": "fastpath", "devices": ["enp1s0", "enp2s0"]}
            cfg["custom_tables"] = [{
                "family": "inet", "name": "user_mangle", "comment": "custom mangle",
                "chains": [
                    {"name": "mark_sub", "is_base": False, "rules": [{"enabled": True, "proto": "tcp", "dport": "8080", "action": "mark", "set_mark": "0x20"}]},
                    {"name": "pre_mark", "is_base": True, "type": "filter", "hook": "prerouting", "prio": -150, "policy": "accept", "rules": [{"enabled": True, "proto": "any", "action": "jump", "jump_target": "mark_sub"}]},
                ],
            }]
            cfg["custom_rules"] = [
                {"enabled": True, "chain": "sub:zone_lan", "proto": "tcp", "dport": "443", "src": "@trusted_lan", "action": "accept", "comment": "https-lan"},
                {"enabled": True, "chain": "input", "proto": "tcp", "dport": "22", "rate_mode": "over", "rate_limit": "5/minute", "action": "add_to_set", "target_set": "banned_ips", "set_timeout": "10m", "post_verdict": "drop", "log_prefix": "SSH-BAN"},
            ]
            rendered = fw_nft.render_nftables_conf(cfg)
            self.assertIn("set trusted_lan {", rendered)
            self.assertIn("set banned_ips {", rendered)
            self.assertIn("flags dynamic, timeout", rendered)
            self.assertIn("map zone_dispatch {", rendered)
            self.assertIn('iifname vmap @zone_dispatch comment "vmap:zone_dispatch"', rendered)
            self.assertIn("flowtable fastpath {", rendered)
            self.assertIn("flow offload @fastpath counter name flow_offload", rendered)
            self.assertIn("chain zone_lan {", rendered)
            self.assertIn("ip saddr @trusted_lan tcp dport 443 counter name rule_0 accept", rendered)
            self.assertIn("limit rate over 5/minute counter name rule_1", rendered)
            self.assertIn("add @banned_ips { ip saddr timeout 10m } drop", rendered)
            self.assertIn("table inet user_mangle {", rendered)
            self.assertIn("type filter hook prerouting priority -150; policy accept;", rendered)
            self.assertIn("jump mark_sub", rendered)
            self.assertIn("meta mark set 0x20", rendered)

        sample_ruleset_json = json.dumps({
            "nftables": [
                {"table": {"family": "inet", "name": "appliance_proxy"}},
                {"table": {"family": "inet", "name": "appliance_fw"}},
                {"counter": {"family": "inet", "table": "appliance_fw", "name": "mgmt_in", "packets": 12, "bytes": 1200}},
                {"chain": {"family": "inet", "table": "appliance_proxy", "name": "prerouting", "type": "filter", "hook": "prerouting", "prio": -150, "policy": "accept"}},
                {"chain": {"family": "inet", "table": "appliance_fw", "name": "prerouting", "type": "nat", "hook": "prerouting", "prio": -100, "policy": "accept"}},
                {"chain": {"family": "inet", "table": "appliance_fw", "name": "input", "type": "filter", "hook": "input", "prio": 0, "policy": "accept"}},
                {"chain": {"family": "inet", "table": "appliance_fw", "name": "zone_lan"}},
                {"rule": {"family": "inet", "table": "appliance_fw", "chain": "input", "handle": 5, "expr": [{"counter": "mgmt_in"}, {"jump": {"target": "zone_lan"}}]}},
            ]
        })
        parsed = fw_nft.parse_nft_json_ruleset(sample_ruleset_json)
        # Priority order in prerouting: appliance_proxy (-150) MUST precede appliance_fw (-100)
        pre = parsed["hooks"]["prerouting"]
        self.assertEqual([c["table"] for c in pre], ["appliance_proxy", "appliance_fw"])
        self.assertEqual(parsed["hooks"]["input"][0]["total_packets"], 12)
        fw_tbl = next(t for t in parsed["tables"] if t["name"] == "appliance_fw")
        self.assertEqual(fw_tbl["owner"], "managed")
        in_ch = next(c for c in fw_tbl["chains"] if c["name"] == "input")
        self.assertEqual(in_ch["rules"][0]["jump_target"], "zone_lan")

    def test_nftables_v2_statements_ast_negation_and_custom_table_sets(self):
        with mock.patch.object(wg_core, "load_wg_config", return_value={"interfaces": []}):
            cfg = fw_rules.default_fw_config()
            cfg["sets"] = [
                {"name": "ssh_meter", "type": "ipv4_addr", "flags": ["dynamic", "timeout"], "timeout": "1m", "elements": []},
                {"name": "ssh_banned", "type": "ipv4_addr", "flags": ["dynamic", "timeout"], "timeout": "10m", "elements": []},
            ]
            cfg["custom_rules"] = [
                {
                    "enabled": True, "chain": "input", "comment": "per-ip-ban",
                    "statements": [
                        {"op": "iifname", "neg": True, "val": "lo"},
                        {"op": "proto_port", "proto": "tcp", "dir": "dport", "port": "22"},
                        {"op": "ct_state", "val": "new"},
                        {"op": "meter_add", "set": "ssh_meter", "timeout": "1m", "mode": "over", "rate": "5/minute", "burst": 3},
                        {"op": "set_add", "set": "ssh_banned", "timeout": "10m"},
                        {"op": "log", "prefix": "SSH-BAN"},
                        {"op": "drop"},
                    ],
                },
                {
                    "enabled": True, "chain": "forward", "comment": "mss-and-dnat",
                    "statements": [
                        {"op": "tcp_flags", "val": "syn / syn,rst"},
                        {"op": "mss_clamp"},
                    ],
                },
                {
                    "enabled": True, "chain": "forward", "comment": "allow-dnat",
                    "statements": [
                        {"op": "ct_status", "val": "dnat"},
                        {"op": "accept"},
                    ],
                },
            ]
            cfg["custom_tables"] = [{
                "family": "inet", "name": "policy_mangle",
                "sets": [{"name": "vip_clients", "type": "ipv4_addr", "flags": ["interval"], "elements": ["192.168.88.50/32"]}],
                "chains": [{
                    "name": "prerouting", "is_base": True, "type": "filter", "hook": "prerouting", "prio": -150, "policy": "accept",
                    "rules": [
                        {"enabled": True, "statements": [{"op": "ct_mark", "neg": True, "val": "0"}, {"op": "meta_mark_set", "val": "ct mark"}]},
                        {"enabled": True, "statements": [{"op": "src", "val": "@vip_clients"}, {"op": "ct_state", "val": "new"}, {"op": "meta_mark_set", "val": "0x10"}, {"op": "ct_mark_set", "val": "meta mark"}]},
                    ],
                }],
            }]
            rendered = fw_nft.render_nftables_conf(cfg)
            self.assertIn('iifname != "lo" tcp dport 22 ct state new add @ssh_meter { ip saddr timeout 1m limit rate over 5/minute burst 3 packets } add @ssh_banned { ip saddr timeout 10m } limit rate 5/second log prefix "SSH-BAN " counter name rule_0 drop', rendered)
            self.assertIn("tcp flags syn / syn,rst tcp option maxseg size set rt mtu counter name rule_1", rendered)
            self.assertIn("ct status dnat counter name rule_2 accept", rendered)
            self.assertIn("table inet policy_mangle {", rendered)
            self.assertIn("set vip_clients {", rendered)
            self.assertIn("ct mark != 0 meta mark set ct mark counter", rendered)
            self.assertIn("ip saddr @vip_clients ct state new meta mark set 0x10 ct mark set meta mark counter", rendered)

    def test_nftables_v2_custom_tproxy_subchain_and_daddr_set(self):
        with mock.patch.object(wg_core, "load_wg_config", return_value={"interfaces": []}):
            cfg = fw_rules.default_fw_config()
            cfg["custom_tables"] = [{
                "family": "inet", "name": "tproxy_user",
                "sets": [
                    {"name": "private_addr", "type": "ipv4_addr", "flags": ["interval"], "elements": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]},
                    {"name": "direct_addr", "type": "ipv4_addr", "flags": ["dynamic"], "timeout": "", "elements": []},
                ],
                "chains": [
                    {
                        "name": "v2", "is_base": False,
                        "rules": [
                            {"enabled": True, "statements": [{"op": "dst", "val": "@private_addr"}, {"op": "return"}]},
                            {"enabled": True, "statements": [
                                {"op": "proto_port", "proto": "tcp_udp"},
                                {"op": "meta_mark_set", "val": "0x00000064"},
                                {"op": "tproxy", "family": "", "addr": "", "port": 12345},
                                {"op": "accept"},
                            ]},
                        ],
                    },
                    {
                        "name": "prerouting", "is_base": True, "type": "filter", "hook": "prerouting", "prio": -150, "policy": "accept",
                        "rules": [
                            {"enabled": True, "statements": [{"op": "proto_port", "neg": True, "proto": "l4proto", "port": "53"}, {"op": "jump", "target": "v2"}]},
                        ],
                    },
                    {
                        "name": "output", "is_base": True, "type": "route", "hook": "output", "prio": -150, "policy": "accept",
                        "rules": [
                            {"enabled": True, "statements": [
                                {"op": "meta_mark", "val": "0x00000457"},
                                {"op": "dst", "neg": True, "val": "@private_addr"},
                                {"op": "set_add", "set": "direct_addr", "key": "ip daddr", "timeout": ""},
                            ]},
                        ],
                    },
                ],
            }]
            rendered = fw_nft.render_nftables_conf(cfg)
            self.assertIn("table inet tproxy_user {", rendered)
            self.assertIn("set direct_addr {\n        type ipv4_addr\n        flags dynamic\n    }", rendered)
            self.assertIn("ip daddr @private_addr counter return", rendered)
            self.assertIn("meta l4proto { tcp, udp } meta mark set 0x00000064 tproxy to :12345 counter accept", rendered)
            self.assertIn("meta l4proto != 53 counter jump v2", rendered)
            self.assertIn("meta mark 0x00000457 ip daddr != @private_addr add @direct_addr { ip daddr } counter", rendered)

            # Verify explicit counter positioning, counter omission, and iifname/oifname multi/set forms
            cfg["custom_tables"][0]["sets"].append({"name": "wan_ifs", "type": "ifname", "flags": [], "elements": ["enp1s0"]})
            cfg["custom_tables"][0]["chains"][2]["rules"] = [
                {
                    "enabled": True, "explicit_counter": True,
                    "statements": [
                        {"op": "iifname", "neg": False, "val": "{ br-lan, wg0 }"},
                        {"op": "oifname", "neg": True, "val": "@wan_ifs"},
                        {"op": "meta_mark", "val": "0x00000457"},
                        {"op": "dst", "neg": True, "val": "@private_addr"},
                        {"op": "counter", "val": ""},
                        {"op": "set_add", "set": "direct_addr", "key": "ip daddr", "timeout": ""},
                    ],
                },
                {
                    "enabled": True, "explicit_counter": True,
                    "statements": [
                        {"op": "iif", "neg": False, "val": "lo"},
                        {"op": "oif", "neg": True, "val": "lo"},
                        {"op": "accept"},
                    ],
                },
            ]
            rendered2 = fw_nft.render_nftables_conf(cfg)
            self.assertIn('iifname { "br-lan", "wg0" } oifname != @wan_ifs meta mark 0x00000457 ip daddr != @private_addr counter add @direct_addr { ip daddr }', rendered2)
            self.assertIn('        iif "lo" oif != "lo" accept\n', rendered2)
            self.assertNotIn('iif "lo" oif != "lo" counter accept', rendered2)
            # Verify explicit comment block, named counter auto-declaration in core & custom tables, and counter removal in core table
            cfg_cc = fw_rules.default_fw_config()
            cfg_cc["custom_rules"] = [
                {
                    "enabled": True, "chain": "input", "explicit_counter": True, "comment": "SSH named hit",
                    "statements": [
                        {"op": "proto_port", "proto": "tcp", "dir": "dport", "port": "22"},
                        {"op": "counter", "val": "ssh_hit"},
                        {"op": "accept"},
                        {"op": "comment", "val": "SSH named hit"},
                    ],
                },
                {
                    "enabled": True, "chain": "input", "explicit_counter": True, "comment": "No counter rule",
                    "statements": [
                        {"op": "iif", "val": "lo"},
                        {"op": "accept"},
                        {"op": "comment", "val": "No counter rule"},
                    ],
                },
            ]
            cfg_cc["custom_tables"] = [{
                "family": "inet", "name": "policy_mangle",
                "sets": [],
                "chains": [{
                    "name": "prerouting", "is_base": True, "type": "filter", "hook": "prerouting", "prio": -150, "policy": "accept",
                    "rules": [{
                        "enabled": True, "explicit_counter": True, "comment": "Restore conn mark",
                        "statements": [
                            {"op": "ct_mark", "neg": True, "val": "0"},
                            {"op": "counter", "val": "vip_cnt"},
                            {"op": "meta_mark_set", "val": "ct mark"},
                            {"op": "comment", "val": "Restore conn mark"},
                        ],
                    }],
                }],
            }]
            rendered_cc = fw_nft.render_nftables_conf(cfg_cc)
            self.assertIn("    counter ssh_hit {}", rendered_cc)
            self.assertNotIn("    counter rule_0 {}", rendered_cc)
            self.assertNotIn("    counter rule_1 {}", rendered_cc)
            self.assertIn('tcp dport 22 counter name ssh_hit accept comment "SSH named hit"', rendered_cc)
            self.assertNotIn('comment "SSH named hit" comment', rendered_cc)
            self.assertIn('iif "lo" accept comment "No counter rule"', rendered_cc)
            self.assertIn("table inet policy_mangle {\n    counter vip_cnt {}", rendered_cc)
            self.assertIn('ct mark != 0 counter name vip_cnt meta mark set ct mark comment "Restore conn mark"', rendered_cc)

            # Verify standalone meta_l4proto, meta_nfproto, meta_pkttype statements
            cfg_cc["custom_tables"][0]["chains"][0]["rules"].append({
                "enabled": True, "explicit_counter": True,
                "statements": [
                    {"op": "meta_nfproto", "neg": False, "val": "ipv4"},
                    {"op": "meta_pkttype", "neg": True, "val": "multicast"},
                    {"op": "meta_l4proto", "neg": False, "val": "tcp, udp"},
                    {"op": "meta_l4proto", "neg": True, "val": "53"},
                    {"op": "counter", "val": ""},
                    {"op": "accept"},
                ],
            })
            # Verify multiple counters in a single rule (e.g. pre-limit + post-limit)
            cfg_cc["custom_tables"][0]["chains"][0]["rules"].append({
                "enabled": True, "explicit_counter": True,
                "statements": [
                    {"op": "proto_port", "proto": "tcp", "dir": "dport", "port": "22"},
                    {"op": "counter", "val": "ssh_pre", "slot": "guard"},
                    {"op": "limit", "mode": "over", "rate": "5/minute"},
                    {"op": "counter", "val": "ssh_over"},
                    {"op": "drop"},
                ],
            })
            rendered_cc = fw_nft.render_nftables_conf(cfg_cc)
            self.assertIn("meta nfproto ipv4 meta pkttype != multicast meta l4proto { tcp, udp } meta l4proto != 53 counter accept", rendered_cc)
            self.assertIn("    counter ssh_pre {}\n    counter ssh_over {}", rendered_cc)
            self.assertIn("tcp dport 22 counter name ssh_pre limit rate over 5/minute counter name ssh_over drop", rendered_cc)

            # iif / oif must reject wildcard '*' (only valid on iifname / oifname)
            bad_cfg = json.loads(json.dumps(cfg))
            bad_cfg["custom_tables"][0]["chains"][2]["rules"] = [
                {"enabled": True, "statements": [{"op": "iif", "val": "wg*"}, {"op": "accept"}]}
            ]
            with self.assertRaises(ValueError):
                fw_nft.render_nftables_conf(bad_cfg)

    def test_builtin_table_removal_decoupling_and_policy_routing(self):
        with mock.patch.object(wg_core, "load_wg_config", return_value={"interfaces": []}):
            cfg = fw_rules.default_fw_config()
            cfg["enabled"] = False
            cfg["custom_tables"] = [{
                "family": "inet", "name": "user_only",
                "sets": [],
                "chains": [{
                    "name": "prerouting", "is_base": True, "type": "filter", "hook": "prerouting", "prio": -150, "policy": "accept",
                    "rules": [{"enabled": True, "explicit_counter": True, "statements": [{"op": "meta_l4proto", "val": "{ tcp, udp }"}, {"op": "tproxy", "port": 12345}, {"op": "accept"}]}],
                }],
            }]
            rendered = fw_nft.render_nftables_conf(cfg)
            self.assertIn("delete table inet appliance_fw", rendered)
            self.assertNotIn("table inet appliance_fw {", rendered)
            self.assertIn("table inet user_only {", rendered)
            self.assertIn("tproxy to :12345 accept", rendered)

        # Policy routing validation guards
        with self.assertRaises(ValueError):
            fw_routing._validate_pr_rule({"family": "4", "priority": 0, "fwmark": "0x64", "table": 100})
        with self.assertRaises(ValueError):
            fw_routing._validate_pr_rule({"family": "4", "priority": 100, "fwmark": "0x64", "table": 254})
        with self.assertRaises(ValueError):
            fw_routing._validate_pr_rule({"family": "4", "priority": 100, "table": 100})  # missing selector

        with tempfile.TemporaryDirectory() as td:
            fw_json = Path(td) / "firewall.json"
            calls = []

            def fake_run(cmd, timeout=8, input_text=None):
                calls.append(cmd)
                m = mock.MagicMock()
                m.returncode = 0
                m.stdout = "[]" if "-j" in cmd else ""
                m.stderr = ""
                return m

            with mock.patch.object(wg_common, "APP_CONF_DIR", Path(td)), \
                 mock.patch.object(fw_nft, "FW_JSON", fw_json), \
                 mock.patch.object(wg_common, "_run", side_effect=fake_run):
                res = fw_routing.apply_policy_routing_config({
                    "rules": [{"family": "4", "priority": 100, "fwmark": "0x64", "table": 100, "comment": "TPROXY v2"}],
                    "routes": [{"family": "4", "table": 100, "route_type": "local", "dst": "0.0.0.0/0", "dev": "lo", "comment": "Loopback TPROXY"}],
                })
                self.assertTrue(res["ok"])
                self.assertEqual(res["applied_rules"], 1)
                self.assertEqual(res["applied_routes"], 1)
                self.assertIn(["ip", "-4", "route", "replace", "local", "0.0.0.0/0", "dev", "lo", "table", "100"], calls)
                self.assertIn(["ip", "-4", "rule", "add", "fwmark", "0x64", "lookup", "100", "pref", "100"], calls)
                saved = json.loads(fw_json.read_text(encoding="utf-8"))
                self.assertEqual(saved["policy_routing"]["rules"][0]["fwmark"], "0x64")
                self.assertEqual(saved["policy_routing"]["routes"][0]["route_type"], "local")


class TestApplianceWebGuards(unittest.TestCase):
    def test_ws_route_parser_and_no_file_manager_routes(self):
        mod = _load_appliance_web()
        self.assertEqual(mod.parse_ws_terminal_route("/ws/terminal/host"), ("host", ""))
        self.assertEqual(mod.parse_ws_terminal_route("/ws/terminal/vm/routeros-chr"), ("vm", "routeros-chr"))
        self.assertIsNone(mod.parse_ws_terminal_route("/ws/terminal/vm/../../etc"))
        with self.assertRaises(ValueError):
            mod.parse_ws_terminal_route("/ws/terminal/vm/..badname")
        self.assertEqual(mod.INIT_MARKER, Path("/etc/appliance/initialized"))

        handler_cls = mod.make_handler(8080)
        with tempfile.TemporaryDirectory() as td:
            missing_marker = Path(td) / "initialized"
            with mock.patch.object(mod, "INIT_MARKER", missing_marker):
                inst = handler_cls.__new__(handler_cls)
                inst.path = "/ws/terminal/host"
                inst.headers = {"Upgrade": "websocket"}
                sent = {}
                inst._send_json = lambda code, payload, extra_headers=None: sent.update({"code": code, "payload": payload})
                inst.do_GET()
                self.assertEqual(sent["code"], 403)

            inst2 = handler_cls.__new__(handler_cls)
            inst2.path = "/api/files/list"
            inst2.headers = {}
            codes = []
            inst2.send_response = lambda c: codes.append(c)
            inst2.send_header = lambda k, v: None
            inst2.end_headers = lambda: None
            inst2.do_GET()
            self.assertEqual(codes, [404])

    def test_image_upload_http_409_guard_and_overwrite_200(self):
        """PUT /api/images/upload duplicate contract: first upload 200; a second
        upload of the same name without overwrite=1 returns 409 + code
        IMAGE_EXISTS (image untouched); with overwrite=1 it returns 200 and
        rotates the previous image to .prev."""
        mod = _load_appliance_web()
        handler_cls = mod.make_handler(8080)
        payload = b"C" * 512
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            init_m = td / "initialized"
            init_m.write_text("initialized_at=now\n", encoding="utf-8")
            usb = td / "usb"
            run_vm = td / "run_vm"
            usb.mkdir()
            run_vm.mkdir()
            codes = []

            def _put(qs_suffix, body):
                inst = handler_cls.__new__(handler_cls)
                inst.path = f"/api/images/upload?name=chr.qcow2{qs_suffix}"
                inst.headers = {"Cookie": f"appliance_sid={tok}", "Content-Length": str(len(body))}
                inst.rfile = io.BytesIO(body)
                inst.wfile = io.BytesIO()
                inst.request_version = "HTTP/1.1"
                inst.requestline = f"PUT {inst.path} HTTP/1.1"
                inst.client_address = ("127.0.0.1", 12345)
                inst.close_connection = True
                # Audit A-08 added connection.settimeout(300.0) to the image
                # upload stream; a real socketserver handler always carries
                # `.connection`, so the bare fake needs one too.
                inst.connection = mock.Mock()
                inst.send_response = lambda c: codes.append(c)
                inst.send_header = lambda k, v: None
                inst.end_headers = lambda: None
                inst.do_PUT()
                resp_body = json.loads(inst.wfile.getvalue().decode("utf-8"))
                return codes[-1], resp_body

            dst = usb / "v2" / "images" / "chr.qcow2"
            with mock.patch.object(mod, "INIT_MARKER", init_m), \
                 mock.patch.object(web_auth, "SESSION_STORE", td / "sessions.json"), \
                 mock.patch.object(persistence_mgr, "RAM_VM_DIR", run_vm), \
                 mock.patch.object(persistence_mgr, "appliance_lock"), \
                 mock.patch.object(persistence_mgr, "mount_persistence") as m_mnt:
                m_mnt.return_value.__enter__.return_value = (usb, "/dev/fake1")
                tok = web_auth.create_session()

                # 1. Fresh upload -> 200
                st, body = _put("", payload)
                self.assertEqual(st, 200)
                self.assertTrue(body["ok"])
                self.assertEqual(dst.read_bytes(), payload)

                # 2. Duplicate without overwrite=1 -> 409 IMAGE_EXISTS, untouched
                st, body = _put("", b"D" * 512)
                self.assertEqual(st, 409)
                self.assertEqual(body.get("code"), "IMAGE_EXISTS")
                self.assertIn("already exists", body.get("error", ""))
                self.assertEqual(dst.read_bytes(), payload)

                # 3. overwrite=1 -> 200 with .prev rotation
                st, body = _put("&overwrite=1", b"E" * 512)
                self.assertEqual(st, 200)
                self.assertTrue(body["ok"])
                self.assertEqual(dst.read_bytes(), b"E" * 512)
                self.assertEqual((usb / "v2" / "images" / "chr.qcow2.prev").read_bytes(), payload)

            # cleanup: drop the temp session entry from the shared store
            web_auth.SESSIONS.pop(tok, None)


class TestLogAuditDisconnectHardening(unittest.TestCase):
    """2026-12-15 11-day test-host log-audit batch (P2-1/P2-2/P2-7/P2-8):
    client aborts and idle keep-alive timeouts must stay quiet (no
    tracebacks, no fake 500s, no noisy log_error lines), favicon probes
    answer 204 instead of 404, and remote-backup failures must leave a
    server-side WARNING trail without leaking secrets."""

    def _make_inst(self, mod):
        handler_cls = mod.make_handler(8080)
        inst = handler_cls.__new__(handler_cls)
        inst.path = "/x"
        inst.headers = {}
        inst.request_version = "HTTP/1.1"
        inst.requestline = "GET /x HTTP/1.1"
        inst.client_address = ("127.0.0.1", 1234)
        inst.close_connection = False
        codes = []
        hdrs = []
        inst.send_response = lambda c: codes.append(c)
        inst.send_header = lambda k, v: hdrs.append((k, v))
        inst.end_headers = lambda: None
        inst.wfile = io.BytesIO()
        return inst, codes, hdrs

    def test_send_helpers_suppress_client_disconnects(self):
        """P2-1: every response writer swallows BrokenPipe/ConnectionReset/
        ConnectionAborted on end_headers + wfile.write — the exception must
        never escape into route except-blocks (fake 500 on a dead socket)."""
        mod = _load_appliance_web()
        disconnect_errors = (
            BrokenPipeError(32, "Broken pipe"),
            ConnectionResetError(104, "Connection reset by peer"),
            ConnectionAbortedError(103, "Connection aborted"),
        )
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            asset = td / "asset.txt"
            asset.write_bytes(b"hello-asset")
            dump = td / "dump.bin"
            dump.write_bytes(b"X" * 200000)
            for exc in disconnect_errors:
                # _send_json: body write aborts -> quiet close, no fake 500
                inst, codes, _ = self._make_inst(mod)
                inst.wfile = mock.Mock()
                inst.wfile.write.side_effect = exc
                inst._send_json(200, {"ok": True})
                self.assertTrue(inst.close_connection)
                self.assertEqual(codes, [200])
                self.assertNotIn(500, codes)

                # _send_json: end_headers itself aborts -> quiet close
                inst, codes, _ = self._make_inst(mod)
                inst.end_headers = mock.Mock(side_effect=exc)
                inst._send_json(200, {"ok": True})
                self.assertTrue(inst.close_connection)
                self.assertEqual(codes, [200])

                # _send_bytes_download: mid-download abort
                inst, codes, _ = self._make_inst(mod)
                inst.wfile = mock.Mock()
                inst.wfile.write.side_effect = exc
                inst._send_bytes_download(b"Z" * 100, "dump.gz")
                self.assertTrue(inst.close_connection)
                self.assertEqual(codes, [200])

                # _stream_file_download: mid-stream abort
                inst, codes, _ = self._make_inst(mod)
                inst.wfile = mock.Mock()
                inst.wfile.write.side_effect = exc
                inst._stream_file_download(dump, "dump.bin")
                self.assertTrue(inst.close_connection)
                self.assertEqual(codes, [200])

                # _send_file_asset: 200 body path abort
                inst, codes, _ = self._make_inst(mod)
                inst.wfile = mock.Mock()
                inst.wfile.write.side_effect = exc
                inst._send_file_asset(asset)
                self.assertTrue(inst.close_connection)
                self.assertEqual(codes, [200])

                # _send_file_asset: 304 revalidation path, end_headers aborts
                inst, codes, _ = self._make_inst(mod)
                inst.headers = {"If-None-Match": "*"}
                inst.end_headers = mock.Mock(side_effect=exc)
                inst._send_file_asset(asset)
                self.assertTrue(inst.close_connection)
                self.assertEqual(codes, [304])

                # _send_static: 404 path, end_headers aborts
                inst, codes, _ = self._make_inst(mod)
                inst.end_headers = mock.Mock(side_effect=exc)
                with mock.patch.object(mod, "STATIC_DIR", td):
                    inst._send_static("nope.html")
                self.assertTrue(inst.close_connection)
                self.assertEqual(codes, [404])

    def test_handle_one_request_swallows_disconnects_without_fake_500(self):
        """P2-1: handle_one_request catches client disconnects around
        rfile.readline, method() and wfile.flush() — nothing escapes, no
        response (hence no fake 500) is emitted for an abort."""
        mod = _load_appliance_web()

        def _base_inst():
            inst, codes, _ = self._make_inst(mod)
            inst.rfile = io.BytesIO(b"GET /x HTTP/1.1\r\n\r\n")
            inst._deadline_raw = None
            inst._header_deadline = None
            inst.command = "GET"
            inst.parse_request = lambda: True
            return inst, codes

        # (a) unguarded abort inside the route handler: no exception escapes
        # and no response (thus no fake 500) is emitted
        inst, codes = _base_inst()

        def _boom():
            raise BrokenPipeError(32, "Broken pipe")

        inst.do_GET = _boom
        inst.handle_one_request()
        self.assertTrue(inst.close_connection)
        self.assertEqual(codes, [])

        # (b) route-level except Exception -> _send_json(500) on the dead
        # socket: the fake-500 write itself must be suppressed (no second
        # escape) and the connection marked closed
        inst, codes = _base_inst()

        def _route_like():
            try:
                raise ConnectionResetError(104, "Connection reset by peer")
            except Exception as inner:
                inst._send_json(500, {"error": str(inner)})

        inst.do_GET = _route_like
        inst.wfile = mock.Mock()
        inst.wfile.write.side_effect = BrokenPipeError(32, "Broken pipe")
        inst.handle_one_request()  # must not raise
        self.assertTrue(inst.close_connection)

        # (c) abort surfaces at wfile.flush() after a successful route
        inst, codes = _base_inst()
        inst.do_GET = lambda: None
        inst.wfile = mock.Mock()
        inst.wfile.flush.side_effect = ConnectionResetError(104, "reset by peer")
        inst.handle_one_request()
        self.assertTrue(inst.close_connection)
        self.assertEqual(codes, [])

        # (d) client resets while the server idles between keep-alive
        # requests: quiet close, no log_error noise
        inst, codes, _ = self._make_inst(mod)

        class _ResetRfile:
            def readline(self, size):
                raise ConnectionResetError(104, "reset by peer")

        inst.rfile = _ResetRfile()
        inst._deadline_raw = None
        inst._header_deadline = None
        inst.log_error = mock.Mock()
        inst.handle_one_request()
        self.assertTrue(inst.close_connection)
        inst.log_error.assert_not_called()

    def test_idle_zero_byte_timeout_silent_partial_still_408(self):
        """P2-2: a 0-byte read timeout on an idle preconnect/keep-alive
        socket closes quietly (no log_error), while a partial-header stall
        (Slowloris) still answers 408."""
        import socket

        mod = _load_appliance_web()

        class _StubRaw:
            def __init__(self):
                self.bytes_read = 0
                self.deadline = None

        class _TimeoutRfile:
            """Emulates _DeadlineSocketIO: bytes_read counts whatever arrived
            before the header deadline fires, then the timeout propagates."""

            def __init__(self, raw, nbytes):
                self._raw = raw
                self._nbytes = nbytes

            def readline(self, size):
                self._raw.bytes_read = self._nbytes
                raise socket.timeout("idle read timed out")

        # (a) 0 bytes read (browser preconnect / idle keep-alive socket):
        # close quietly — no log_error, no 408
        raw_a = _StubRaw()
        inst, codes, _ = self._make_inst(mod)
        inst.rfile = _TimeoutRfile(raw_a, 0)
        inst._deadline_raw = raw_a
        inst._header_deadline = None
        inst.log_error = mock.Mock()
        inst.send_error = mock.Mock()
        inst.handle_one_request()
        self.assertTrue(inst.close_connection)
        inst.log_error.assert_not_called()
        inst.send_error.assert_not_called()

        # (b) partial request line/headers then stall (Slowloris): keep 408
        raw_b = _StubRaw()
        inst, codes, _ = self._make_inst(mod)
        inst.rfile = _TimeoutRfile(raw_b, 23)
        inst._deadline_raw = raw_b
        inst._header_deadline = None
        inst.log_error = mock.Mock()
        inst.send_error = mock.Mock()
        inst.handle_one_request()
        self.assertTrue(inst.close_connection)
        inst.send_error.assert_called_once_with(408, "Request Header Timeout")
        inst.log_error.assert_not_called()

    def test_server_handle_error_suppresses_disconnect_tracebacks(self):
        """P2-1: the server-level catch-all never prints a traceback for
        client aborts; genuine errors keep the default stderr logging."""
        mod = _load_appliance_web()
        srv = mod.ReusableThreadingHTTPServer.__new__(mod.ReusableThreadingHTTPServer)

        buf = io.StringIO()
        with mock.patch("sys.stderr", new=buf):
            try:
                raise BrokenPipeError(32, "Broken pipe")
            except BrokenPipeError:
                srv.handle_error(None, ("127.0.0.1", 1234))
            self.assertEqual(buf.getvalue(), "")

        buf2 = io.StringIO()
        with mock.patch("sys.stderr", new=buf2):
            try:
                raise RuntimeError("genuine bug")
            except RuntimeError:
                srv.handle_error(None, ("127.0.0.1", 1234))
        self.assertIn("RuntimeError", buf2.getvalue())
        self.assertIn("genuine bug", buf2.getvalue())

    def test_favicon_returns_204_publicly_without_auth(self):
        """P2-7: GET /favicon.ico answers 204 (cached, security headers)
        without auth and without touching first-boot state — no 404 spam."""
        mod = _load_appliance_web()
        with tempfile.TemporaryDirectory() as td:
            inst, codes, hdrs = self._make_inst(mod)
            inst.path = "/favicon.ico"
            inst.headers = {}  # no session cookie: unauthenticated probe
            # pre-init state must not change the answer (public static route)
            with mock.patch.object(mod, "INIT_MARKER", Path(td) / "absent"):
                inst.do_GET()
        self.assertEqual(codes, [204])
        self.assertNotIn(404, codes)
        hd = dict(hdrs)
        self.assertEqual(hd.get("Cache-Control"), "public, max-age=86400")
        self.assertEqual(hd.get("Content-Length"), "0")
        self.assertEqual(hd.get("X-Frame-Options"), "DENY")
        self.assertEqual(hd.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(hd.get("Referrer-Policy"), "same-origin")
        self.assertIn("Content-Security-Policy", hd)

    def test_locale_conf_bird_env_and_inline_favicon_present(self):
        """P2-3/P2-4/P2-7 static gates: /etc/locale.conf exists for the
        /etc/default/locale symlink target, bird override defines BIRD_ARGS
        empty, and index.html carries an inline SVG data-URI favicon."""
        # P2-3: /etc/default/locale -> ../locale.conf must resolve
        locale_conf = REPO_ROOT / "config/includes.chroot/etc/locale.conf"
        self.assertTrue(locale_conf.is_file(),
                        "/etc/locale.conf target must exist (dangling-symlink fix)")
        raw = locale_conf.read_bytes()
        self.assertNotIn(b"\r", raw, "locale.conf must be pure LF")
        self.assertEqual(raw, b"LANG=C.UTF-8\n")

        # P2-4: BIRD_ARGS defined empty so systemd stops warning on every start
        bird_ovr = (REPO_ROOT / "config/includes.chroot/etc/systemd/system/"
                    "bird.service.d/override.conf").read_text(encoding="utf-8")
        self.assertIn('Environment="BIRD_ARGS="', bird_ovr)

        # P2-7: inline SVG data-URI favicon in the Rosé Pine Moon palette
        idx = (REPO_ROOT / "config/includes.chroot/usr/local/share/"
               "appliance-web/index.html").read_text(encoding="utf-8")
        self.assertIn('<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,', idx)
        self.assertIn("%23232136", idx)  # #232136 base
        self.assertIn("%239ccfd8", idx)  # #9ccfd8 accent
        self.assertIn("%233e8fb0", idx)  # #3e8fb0 accent

    def test_remote_backup_test_failure_logs_server_side_warning(self):
        """P2-8: a failing /api/backup/remote/test still answers 400 to the
        client AND records exactly one applog WARNING server-side (action +
        the safe client-visible error only — no secrets)."""
        mod = _load_appliance_web()
        handler_cls = mod.make_handler(8080)
        boom = RuntimeError("rsync: connection unexpectedly closed (audit)")
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            init_m = td / "initialized"
            init_m.write_text("initialized_at=now\n", encoding="utf-8")
            with mock.patch.object(web_auth, "SESSION_STORE", td / "sessions.json"):
                tok = web_auth.create_session()
                try:
                    inst = handler_cls.__new__(handler_cls)
                    inst.path = "/api/backup/remote/test"
                    inst.headers = {"Cookie": f"appliance_sid={tok}", "Content-Length": "2"}
                    inst.rfile = io.BytesIO(b"{}")
                    inst.wfile = io.BytesIO()
                    inst.request_version = "HTTP/1.1"
                    inst.requestline = "POST /api/backup/remote/test HTTP/1.1"
                    inst.client_address = ("127.0.0.1", 1234)
                    inst.close_connection = True
                    codes = []
                    inst.send_response = lambda c: codes.append(c)
                    inst.send_header = lambda k, v: None
                    inst.end_headers = lambda: None
                    with mock.patch.object(mod, "INIT_MARKER", init_m), \
                         mock.patch.object(remote_backup_mgr, "test_remote_backup",
                                           side_effect=boom), \
                         mock.patch.object(mod.APP_LOG, "warning") as m_warn:
                        inst.do_POST()
                    self.assertEqual(codes, [400])
                    body = json.loads(inst.wfile.getvalue().decode("utf-8"))
                    self.assertIn("rsync", body["error"])
                    m_warn.assert_called_once()
                    fmt, action, logged_exc = m_warn.call_args[0]
                    self.assertEqual(fmt, "remote backup %s failed: %s")
                    self.assertEqual(action, "test")
                    self.assertIs(logged_exc, boom)
                finally:
                    web_auth.SESSIONS.pop(tok, None)


class TestPhase2Gateway(unittest.TestCase):
    def test_nchnroutes_validation_and_bounds(self):
        with tempfile.TemporaryDirectory() as td:
            nchn = Path(td) / "nchnroutes.conf"
            with mock.patch.object(gw_bird, "NCHNROUTES_CONF", nchn), \
                 mock.patch.object(gw_bird, "BIRD_CONF", Path(td) / "bird.conf"):
                # Reject invalid line syntax
                with self.assertRaises(ValueError):
                    gw_bird.update_nchnroutes("route 1.1.1.0/24; rm -rf /")
                # Reject below min_prefixes (e.g. 3 routes)
                few = "\n".join(f"route 1.0.{i}.0/24 unreachable;" for i in range(3))
                with self.assertRaises(ValueError):
                    gw_bird.update_nchnroutes(few)
                # Accept >= 100 valid routes including dndx/nchnroutes quoted-interface syntax
                good = "\n".join(
                    f'route 1.{i // 256}.{i % 256}.0/24 via "br-transit";' if i % 2 == 0
                    else f"route 1.{i // 256}.{i % 256}.0/24 unreachable;"
                    for i in range(120)
                )
                res = gw_bird.update_nchnroutes(good)
                self.assertTrue(res["ok"])
                self.assertEqual(res["prefix_count"], 120)
                # Allow 0 routes (explicit clear)
                res0 = gw_bird.update_nchnroutes("# cleared\n")
                self.assertTrue(res0["ok"])
                self.assertEqual(res0["prefix_count"], 0)

    def test_proxy_config_validation_and_tproxy_isolation(self):
        with tempfile.TemporaryDirectory() as td:
            sb = Path(td) / "sing-box" / "config.json"
            with mock.patch.object(gw_proxy, "SINGBOX_CONF", sb):
                with self.assertRaises(ValueError):
                    gw_proxy.save_proxy_config("sing-box", "{bad json")
                res = gw_proxy.save_proxy_config("sing-box", '{"inbounds": []}')
                self.assertTrue(res["ok"])
                self.assertTrue(sb.is_file())

        tproxy_script = (SBIN_DIR / "appliance-proxy-tproxy").read_text(encoding="utf-8")
        self.assertIn("table inet appliance_proxy", tproxy_script)
        self.assertNotIn("appliance_fw", tproxy_script.split("do_up()", 1)[1])
        self.assertIn("0xca6c", tproxy_script)
        self.assertIn("birdc disable ros_chr", tproxy_script)

        bird_conf = (REPO_ROOT / "config/includes.chroot/etc/bird/bird.conf").read_text(encoding="utf-8")
        self.assertIn("disabled;", bird_conf)
        self.assertIn("neighbor 10.254.0.1 as 65001;", bird_conf)
        self.assertIn("local 10.254.0.2 as 65002;", bird_conf)
        self.assertIn("bgp_next_hop = gw;", bird_conf)
        self.assertIn("bgp_next_hop = 10.254.0.2;", bird_conf)

        # Verify init-bottom/appliance-hydrate uses BusyBox-compatible tar flags (no -p, no --exclude)
        hydrate_sh = (REPO_ROOT / "config/includes.chroot/etc/initramfs-tools/scripts/init-bottom/appliance-hydrate").read_text(encoding="utf-8")
        self.assertIn('tar -xzf "${tar_path}" -C "${rootmnt}"', hydrate_sh)
        self.assertNotIn("tar -xzpf", hydrate_sh)
        self.assertNotIn("--exclude=", hydrate_sh)


class TestNetDiagMgr(unittest.TestCase):
    def test_sysctl_validation_rendering_and_apply(self):
        cleaned = net_diag_mgr.validate_sysctl_values(
            {
                "net.ipv4.ip_forward": "1",
                "net.ipv4.conf.all.rp_filter": "2",
                "net.netfilter.nf_conntrack_max": "131072",
                "net.ipv4.tcp_congestion_control": "bbr",
                "net.core.default_qdisc": "fq",
                "net.ipv4.ip_local_port_range": "1024  65535",
                "kernel.panic": "10",
            },
            available_cc=["bbr", "cubic"],
        )
        self.assertEqual(cleaned["net.ipv4.conf.all.rp_filter"], "2")
        self.assertEqual(cleaned["net.ipv4.ip_local_port_range"], "1024 65535")
        self.assertIn("net_transport", net_diag_mgr.SYSCTL_PRESETS)
        self.assertIn("high_load", net_diag_mgr.SYSCTL_PRESETS)
        with self.assertRaises(ValueError):
            net_diag_mgr.validate_sysctl_values({"net.ipv4.ip_local_port_range": "60000 10000"})
        rendered = net_diag_mgr.render_sysctl_conf(cleaned)
        self.assertIn("net.ipv4.ip_forward = 1", rendered)
        self.assertIn("net.ipv4.tcp_congestion_control = bbr", rendered)

        with self.assertRaises(ValueError):
            net_diag_mgr.validate_sysctl_values({"net.netfilter.nf_conntrack_max": "100"})
        with self.assertRaises(ValueError):
            net_diag_mgr.validate_sysctl_values({"kernel.sysrq": "1"})

        with tempfile.TemporaryDirectory() as td:
            conf_path = Path(td) / "99-appliance-net.conf"
            called = []

            def fake_read(key):
                if key.startswith("net.bridge."):
                    return None
                return "1"

            def fake_run(cmd, timeout=15):
                called.append(cmd)
                return mock.Mock(returncode=0, stdout="", stderr="")

            with mock.patch.object(net_diag_mgr, "SYSCTL_CONF", conf_path), \
                 mock.patch.object(net_diag_mgr, "read_sysctl_value", side_effect=fake_read), \
                 mock.patch.object(net_diag_mgr, "_run", side_effect=fake_run):
                res = net_diag_mgr.apply_sysctl_config({
                    "net.ipv4.ip_forward": "1",
                    "net.bridge.bridge-nf-call-iptables": "0",
                })
                self.assertTrue(res["ok"])
                self.assertIn("net.ipv4.ip_forward=1", res["applied"])
                self.assertTrue(any("bridge-nf-call-iptables" in w for w in res["warnings"]))
                self.assertTrue(conf_path.is_file())
                self.assertIn("net.ipv4.ip_forward = 1", conf_path.read_text(encoding="utf-8"))

    def test_conntrack_parser_and_filter(self):
        sample = "\n".join([
            "ipv4     2 tcp      6 431999 ESTABLISHED src=172.16.0.10 dst=172.16.0.148 sport=52341 dport=8080 packets=12 bytes=1420 src=172.16.0.148 dst=172.16.0.10 sport=8080 dport=52341 packets=10 bytes=8920 [ASSURED] mark=255 zone=0 use=2",
            "ipv4     2 udp      17 29 src=192.168.1.5 dst=1.1.1.1 sport=44112 dport=53 packets=1 bytes=64 src=1.1.1.1 dst=192.168.1.5 sport=53 dport=44112 packets=1 bytes=128 [ASSURED] mark=0 use=2",
        ])
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "nf_conntrack"
            p.write_text(sample + "\n", encoding="utf-8")
            with mock.patch.object(net_diag_mgr, "PROC_CONNTRACK", p), \
                 mock.patch.object(net_diag_mgr, "read_sysctl_value", side_effect=lambda k: "2" if "count" in k else "131072"):
                st = net_diag_mgr.get_conntrack_state(proto="tcp", port="8080", mark="0xff")
                self.assertEqual(st["count"], 2)
                self.assertEqual(st["total_matched"], 1)
                self.assertEqual(st["entries"][0]["src"], "172.16.0.10")
                self.assertEqual(st["entries"][0]["bytes"], 10340)

    def test_bpf_sanitizer_and_ss_parser(self):
        self.assertEqual(net_diag_mgr.validate_bpf_filter("tcp port 443 and host 1.1.1.1"), ["tcp", "port", "443", "and", "host", "1.1.1.1"])
        for bad in ("tcp; id", "port 80 | cat /etc/shadow", "$(reboot)", "port 80 && ls"):
            with self.assertRaises(ValueError):
                net_diag_mgr.validate_bpf_filter(bad)

        row = net_diag_mgr.parse_ss_line('tcp   LISTEN 0      128    0.0.0.0:8080   0.0.0.0:*   users:(("appliance-web",pid=412,fd=5))')
        self.assertEqual(row["port"], "8080")
        self.assertEqual(row["process"], "appliance-web")
        self.assertEqual(row["pid"], "412")

    def test_ethtool_parsers_persistence_and_manifest(self):
        info = net_diag_mgr.parse_ethtool_info("Settings for enp1s0:\n\tSpeed: 1000Mb/s\n\tDuplex: Full\n\tAuto-negotiation: on\n\tLink detected: yes\n")
        self.assertEqual(info["speed"], "1000Mb/s")
        self.assertEqual(info["link_detected"], "yes")
        feat = net_diag_mgr.parse_ethtool_features("generic-receive-offload: on\ntcp-segmentation-offload: off [fixed]\nrx-checksumming: on\n")
        self.assertTrue(feat["gro"]["enabled"])
        self.assertFalse(feat["gro"]["fixed"])
        self.assertFalse(feat["tso"]["enabled"])
        self.assertTrue(feat["tso"]["fixed"])
        eee = net_diag_mgr.parse_ethtool_eee("EEE settings for enp1s0:\n\tEEE status: enabled - inactive\n")
        self.assertTrue(eee["supported"])
        self.assertTrue(eee["enabled"])
        errs = net_diag_mgr.parse_ethtool_stats_errors("NIC statistics:\n     rx_packets: 9999\n     rx_crc_errors: 3\n     tx_dropped: 0\n")
        self.assertEqual(errs[0], {"name": "rx_crc_errors", "value": 3})

        # Single-queue r8168 vs multi-queue NIC channels & ring buffer
        ch_single = net_diag_mgr.parse_ethtool_channels("Pre-set maximums:\nRX:\t1\nTX:\t1\nCombined:\tn/a\nCurrent hardware settings:\nRX:\t1\nTX:\t1\nCombined:\tn/a\n")
        self.assertTrue(ch_single["supported"])
        self.assertFalse(ch_single["adjustable"])
        ch_multi = net_diag_mgr.parse_ethtool_channels("Pre-set maximums:\nCombined:\t4\nCurrent hardware settings:\nCombined:\t2\n")
        self.assertTrue(ch_multi["adjustable"])
        self.assertEqual(ch_multi["max"]["combined"], 4)
        self.assertEqual(ch_multi["current"]["combined"], 2)
        rg = net_diag_mgr.parse_ethtool_ring("Pre-set maximums:\nRX:\t1024\nTX:\t1024\nCurrent hardware settings:\nRX:\t512\nTX:\t1024\n")
        self.assertTrue(rg["adjustable"])
        self.assertEqual(rg["current"]["rx"], 512)

        manifest = json.loads((REPO_ROOT / "config/includes.chroot/etc/appliance/persist.manifest").read_text(encoding="utf-8"))
        self.assertIn("etc/sysctl.d/99-appliance-net.conf", manifest["tier1_paths"])
        self.assertIn("etc/appliance/ethtool.json", manifest["tier1_paths"])


class TestSingboxCodecAndBinaryMgr(unittest.TestCase):
    def test_version_aware_templates(self):
        t14 = sb_compile.build_default_singbox_template("sing-box version 1.14.4")
        self.assertEqual(t14["dns"]["servers"][0]["type"], "udp")
        self.assertEqual(t14["route"]["default_domain_resolver"], "dns-local")

        t11 = sb_compile.build_default_singbox_template("sing-box version 1.11.4")
        self.assertEqual(t11["inbounds"][0]["listen_port"], 7893)
        self.assertTrue(any(r.get("action") == "sniff" for r in t11["route"]["rules"]))
        self.assertTrue(any(r.get("action") == "hijack-dns" for r in t11["route"]["rules"]))

        t10 = sb_compile.build_default_singbox_template("sing-box version 1.10.7")
        self.assertTrue(any(o.get("type") == "dns" for o in t10["outbounds"]))

    def test_share_uris_base64_and_clash_yaml_parsing(self):
        import base64
        vmess_payload = base64.b64encode(json.dumps({
            "v": "2", "ps": "VMess-SG", "add": "sg.example.com", "port": "443",
            "id": "11111111-2222-3333-4444-555555555555", "aid": "0", "net": "ws",
            "path": "/ws", "host": "sg.example.com", "tls": "tls"
        }).encode()).decode()
        ss_userinfo = base64.b64encode(b"aes-128-gcm:secretpw").decode()
        raw_uris = "\n".join([
            "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@hk.example.com:443?security=reality&pbk=PUBKEY123&sid=a1b2&sni=www.microsoft.com&fp=chrome&flow=xtls-rprx-vision#HK-Reality",
            f"vmess://{vmess_payload}",
            "trojan://mypass@jp.example.com:443?sni=jp.example.com#JP-Trojan",
            f"ss://{ss_userinfo}@us.example.com:8388#US-SS",
            "hy2://hy2pass@eu.example.com:443?sni=eu.example.com&obfs=salamander&obfs-password=obfspw#EU-HY2",
            "tuic://11111111-1111-1111-1111-111111111111:tuicpw@kr.example.com:443?sni=kr.example.com&alpn=h3#KR-TUIC",
        ])
        res = sb_nodes.parse_nodes_payload(raw_uris)
        self.assertTrue(res["ok"])
        self.assertEqual(res["count"], 6)
        types = [o["type"] for o in res["outbounds"]]
        self.assertEqual(types, ["vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic"])
        self.assertEqual(res["outbounds"][0]["tls"]["reality"]["public_key"], "PUBKEY123")

        # Base64-wrapped subscription
        b64_sub = base64.b64encode(raw_uris.encode()).decode()
        res_b64 = sb_nodes.parse_nodes_payload(b64_sub)
        self.assertEqual(res_b64["count"], 6)

        # Clash YAML inline proxies
        clash_yaml = """proxies:
  - {name: "Clash-SS", type: ss, server: 1.2.3.4, port: 443, cipher: aes-256-gcm, password: "pw"}
  - {name: "Clash-HY2", type: hysteria2, server: 5.6.7.8, port: 8443, password: "pw2", sni: example.com}
"""
        res_c = sb_nodes.parse_nodes_payload(clash_yaml)
        self.assertEqual(res_c["format"], "clash-yaml")
        self.assertEqual(res_c["count"], 2)

    def test_binary_extractor_elf_and_targz(self):
        fake_elf = b"\x7fELF" + b"\x00" * 128
        self.assertEqual(gw_binaries._extract_engine_binary_from_bytes("sing-box", "sing-box", fake_elf), fake_elf)

        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            ti = tarfile.TarInfo("sing-box-1.11.4-linux-amd64/sing-box")
            ti.size = len(fake_elf)
            tf.addfile(ti, io.BytesIO(fake_elf))
        extracted = gw_binaries._extract_engine_binary_from_bytes("sing-box", "sing-box.tar.gz", buf.getvalue())
        self.assertEqual(extracted, fake_elf)

        with self.assertRaises(ValueError):
            gw_binaries._extract_engine_binary_from_bytes("sing-box", "bad.bin", b"not an elf or tarball" * 5)

    def test_dual_engine_profile_compiler_mirage_uri_and_telemetry(self):
        # 1. mirage:// URI parsing
        m_res = sb_nodes.parse_nodes_payload("mirage://my%21pass@1.2.3.4:443?sni=www.apple.com&pfs=1#Mirage-HK")
        self.assertTrue(m_res["ok"])
        self.assertEqual(m_res["count"], 1)
        m_node = m_res["outbounds"][0]
        self.assertEqual(m_node["type"], "mirage")
        self.assertEqual(m_node["tag"], "Mirage-HK")
        self.assertEqual(m_node["password"], "my!pass")
        self.assertEqual(m_node["camouflage_host"], "www.apple.com")
        self.assertTrue(m_node["pfs"])

        # 2. Unified profile with both sing-box & Mirage nodes + enabled LAN DNS toggle
        prof = sb_profile.default_gateway_profile("sing-box")
        prof["urltest_groups"][0]["match_mode"] = "all"
        prof["transparent"]["lan_dns_enabled"] = True  # Enable LAN DNS 53
        prof["nodes"] = [
            {
                "type": "vless", "tag": "HK-VLESS", "server": "hk.example.com", "server_port": 443,
                "uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "in_selector": True, "in_urltest": True,
            },
            {
                "type": "shadowsocks", "tag": "SG-SS", "server": "sg.example.com", "server_port": 8388,
                "method": "aes-256-gcm", "password": "pw", "in_selector": True, "in_urltest": False,
            },
            dict(m_node, in_selector=True, in_urltest=True),
        ]
        prof["route"]["rules"].append({"kind": "route", "geosite": ["cn"], "geoip": ["cn"], "outbound": "direct", "enabled": True})

        # Compile to sing-box 1.14
        sb_cfg, sb_warn = sb_compile.compile_to_singbox(prof, version_str="sing-box version 1.14.4")
        self.assertTrue(any("Mirage-HK" in w for w in sb_warn))
        self.assertEqual(sb_cfg["dns"]["servers"][0]["type"], "udp")
        self.assertEqual(sb_cfg["route"]["default_domain_resolver"], "dns-local")
        self.assertTrue(any(ib["type"] == "direct" and ib["listen_port"] == 53 for ib in sb_cfg["inbounds"]))
        self.assertTrue(any(r.get("inbound") == "dns-in" and r.get("action") == "hijack-dns" for r in sb_cfg["route"]["rules"]))
        sel = next(o for o in sb_cfg["outbounds"] if o["type"] == "selector")
        urlt = next(o for o in sb_cfg["outbounds"] if o["type"] == "urltest")
        self.assertEqual(sel["outbounds"], ["auto", "HK-VLESS", "SG-SS", "direct"])
        self.assertEqual(urlt["outbounds"], ["HK-VLESS"])
        self.assertEqual(sb_cfg["experimental"]["clash_api"]["external_controller"], "127.0.0.1:9090")

        # Compile to Mirage-rs schema_version: 1
        mr_cfg, mr_warn = sb_compile.compile_to_mirage(prof)
        self.assertEqual(mr_cfg["schema_version"], 1)
        self.assertTrue(any("HK-VLESS" in w for w in mr_warn))
        self.assertTrue(any(ib["type"] == "transparent" and ib["port"] == 7893 for ib in mr_cfg["inbounds"]))
        self.assertTrue(any(ib["type"] == "dns" and ib["port"] == 53 for ib in mr_cfg["inbounds"]))
        self.assertEqual(mr_cfg["gui"]["listen"], "127.0.0.1:9090")
        mr_sel = next(o for o in mr_cfg["outbounds"] if o["type"] == "selector")
        mr_url = next(o for o in mr_cfg["outbounds"] if o["type"] == "urltest")
        self.assertEqual(mr_sel["outbounds"], ["auto", "SG-SS", "Mirage-HK", "direct"])
        self.assertEqual(mr_url["outbounds"], ["Mirage-HK"])
        self.assertEqual(mr_url["interval"], 300)
        self.assertTrue(any(r.get("geosite") == ["cn"] and r.get("outbound") == "direct" for r in mr_cfg["routing"]["rules"]))

        # 3. Connection traffic accumulator & stale connection pruning
        gw_telemetry._CONN_SEEN.clear()
        gw_telemetry._NODE_TOTALS.clear()
        t1 = gw_telemetry._accumulate_singbox_connections([
            {"id": "c1", "upload": 100, "download": 500, "chains": ["HK-VLESS", "proxy"]},
        ])
        self.assertEqual(t1["HK-VLESS"], {"upload": 100, "download": 500})
        t2 = gw_telemetry._accumulate_singbox_connections([
            {"id": "c1", "upload": 250, "download": 900, "chains": ["HK-VLESS", "proxy"]},
        ])
        self.assertEqual(t2["HK-VLESS"], {"upload": 250, "download": 900})
        # Connection c1 closed -> pruned from _CONN_SEEN, totals preserved
        t3 = gw_telemetry._accumulate_singbox_connections([])
        self.assertEqual(len(gw_telemetry._CONN_SEEN), 0)
        self.assertEqual(t3["HK-VLESS"], {"upload": 250, "download": 900})

        # 4. Tier 1 manifest persists unified profile.json
        manifest = json.loads((REPO_ROOT / "config/includes.chroot/etc/appliance/persist.manifest").read_text(encoding="utf-8"))
        self.assertIn("etc/appliance/proxy/profile.json", manifest["tier1_paths"])

    def test_anytls_shadowtls_parsing_and_large_gzip_releases(self):
        import base64
        import gzip
        ss_ui = base64.b64encode(b"2022-blake3-aes-128-gcm:sskey12345678901").decode()
        uris = "\n".join([
            "anytls://anypw@hk.example.com:443?sni=hk.example.com&fp=chrome&idle_session_check_interval=30s&min_idle_session=2#AnyTLS-HK",
            "shadowtls://stlspw@jp.example.com:443?version=3&sni=www.apple.com#STLS-JP",
            f"ss://{ss_ui}@sg.example.com:443?plugin=shadow-tls%3Bhost%3Dwww.microsoft.com%3Bpassword%3Dmysec%3Bversion%3D3#SS-STLS-SG",
        ])
        res = sb_nodes.parse_nodes_payload(uris)
        self.assertEqual(res["count"], 4)
        by_tag = {o["tag"]: o for o in res["outbounds"]}
        self.assertEqual(by_tag["AnyTLS-HK"]["type"], "anytls")
        self.assertEqual(by_tag["AnyTLS-HK"]["min_idle_session"], 2)
        self.assertEqual(by_tag["STLS-JP"]["type"], "shadowtls")
        self.assertEqual(by_tag["STLS-JP"]["version"], 3)
        self.assertFalse(by_tag["STLS-JP"]["in_selector"])
        self.assertEqual(by_tag["SS-STLS-SG"]["detour"], "SS-STLS-SG-stls")
        self.assertEqual(by_tag["SS-STLS-SG-stls"]["type"], "shadowtls")

        prof = sb_profile.default_gateway_profile("sing-box")
        prof["nodes"] = res["outbounds"]
        cfg, warns = sb_compile.compile_to_singbox(prof, version_str="sing-box version 1.14.4")
        self.assertEqual(warns, [])
        sel = next(o for o in cfg["outbounds"] if o["type"] == "selector")
        self.assertIn("AnyTLS-HK", sel["outbounds"])
        self.assertIn("SS-STLS-SG", sel["outbounds"])
        self.assertNotIn("STLS-JP", sel["outbounds"])
        self.assertNotIn("SS-STLS-SG-stls", sel["outbounds"])

        # Verify list_engine_releases handles >2MiB gzipped GitHub JSON without truncation
        huge_payload = json.dumps([{
            "tag_name": "v1.14.4", "draft": False, "prerelease": False, "published_at": "2026-11-01T00:00:00Z",
            "body": "x" * (2_400_000),
            "assets": [{"name": "sing-box-1.14.4-linux-amd64.tar.gz", "browser_download_url": "https://example.com/sb.tar.gz", "size": 12345}],
        }]).encode("utf-8")
        gz_blob = gzip.compress(huge_payload)

        class _FakeResp:
            headers = {"Content-Encoding": "gzip"}
            def read(self, n=-1): return gz_blob[:n] if n >= 0 else gz_blob
            def __enter__(self): return self
            def __exit__(self, *a): pass

        with mock.patch("urllib.request.urlopen", return_value=_FakeResp()), \
             mock.patch.object(gw_common, "_host_go_arch", return_value="amd64"):
            rels = gw_binaries.list_engine_releases("sing-box")
            self.assertTrue(rels["ok"])
            self.assertEqual(rels["releases"][0]["version"], "1.14.4")

    def test_persisted_subscription_sync_and_delete(self):
        with tempfile.TemporaryDirectory() as td:
            prof_p = Path(td) / "profile.json"
            # Seed a manual node
            base_prof = sb_profile.default_gateway_profile("sing-box")
            base_prof["nodes"] = [
                {"type": "anytls", "tag": "Manual-1", "server": "m.example.com", "server_port": 443, "password": "pw"}
            ]
            with mock.patch.object(gw_profile, "PROFILE_CONF", prof_p):
                gw_profile.save_gateway_profile(base_prof)
                sub_res_v1 = {
                    "ok": True, "format": "share-uri", "count": 2, "warnings": [],
                    "outbounds": [
                        {"type": "anytls", "tag": "Sub-HK", "server": "hk.ex", "server_port": 443, "password": "p1"},
                        {"type": "anytls", "tag": "Sub-JP", "server": "jp.ex", "server_port": 443, "password": "p2"},
                    ],
                }
                with mock.patch.object(sb_nodes, "fetch_and_parse_subscription", return_value=sub_res_v1):
                    r1 = gw_subs.sync_subscription(name="AirportA", url="https://sub.example.com/a")
                self.assertTrue(r1["ok"])
                sid = r1["subscription"]["id"]
                self.assertEqual(len(r1["profile"]["nodes"]), 3)

                # User unchecks Sub-JP from urltest; refreshing subscription should preserve that preference
                p_cur = gw_profile.load_gateway_profile()
                for n in p_cur["nodes"]:
                    if n["tag"] == "Sub-JP":
                        n["in_urltest"] = False
                gw_profile.save_gateway_profile(p_cur)

                sub_res_v2 = {
                    "ok": True, "format": "share-uri", "count": 2, "warnings": [],
                    "outbounds": [
                        {"type": "anytls", "tag": "Sub-JP", "server": "jp2.ex", "server_port": 443, "password": "p2"},
                        {"type": "anytls", "tag": "Sub-SG", "server": "sg.ex", "server_port": 443, "password": "p3"},
                    ],
                }
                with mock.patch.object(sb_nodes, "fetch_and_parse_subscription", return_value=sub_res_v2):
                    r2 = gw_subs.sync_subscription(sub_id=sid)
                tags = [n["tag"] for n in r2["profile"]["nodes"]]
                self.assertEqual(tags, ["Manual-1", "Sub-JP", "Sub-SG"])
                jp_node = next(n for n in r2["profile"]["nodes"] if n["tag"] == "Sub-JP")
                self.assertFalse(jp_node["in_urltest"])

                # Delete subscription removes only its nodes, keeping Manual-1 intact
                r3 = gw_subs.delete_subscription(sid)
                self.assertEqual(r3["removed_nodes"], 2)
                self.assertEqual([n["tag"] for n in r3["profile"]["nodes"]], ["Manual-1"])
                # sub_id must never leak into compiled sing-box JSON
                comp_sb, _ = sb_compile.compile_to_singbox(r2["profile"], version_str="1.14.4")
                self.assertTrue(all("sub_id" not in o for o in comp_sb["outbounds"]))

    def test_multi_urltest_groups_and_singbox_ebpf_custom_fakeip(self):
        # Legacy mirage-singbox profile migrates cleanly to native sing-box-ebpf
        migrated = sb_profile.normalize_gateway_profile({"engine": "mirage-singbox"})
        self.assertEqual(migrated["engine"], "sing-box-ebpf")
        self.assertNotIn("mirage-singbox", sb_profile.SUPPORTED_ENGINES)

        prof = sb_profile.default_gateway_profile("sing-box-ebpf")
        prof["transparent"]["lan_dns_enabled"] = True
        prof["dns"]["fakeip_enabled"] = True
        prof["dns"]["fakeip_range"] = "10.128.0.5/16"  # non-canonical custom CIDR inside RFC1918!
        prof["nodes"] = [
            {"type": "anytls", "tag": "🇭🇰 香港-01 IPLC", "server": "hk1.ex", "server_port": 443, "password": "p"},
            {"type": "vless", "tag": "HK-02 过期提示", "server": "hk2.ex", "server_port": 443, "uuid": "11111111-1111-1111-1111-111111111111"},
            {"type": "anytls", "tag": "🇯🇵 日本-东京-01", "server": "jp1.ex", "server_port": 443, "password": "p"},
            {"type": "trojan", "tag": "US-LA-01", "server": "us1.ex", "server_port": 443, "password": "p"},
        ]
        prof["urltest_groups"] = [
            {"tag": "auto", "match_mode": "all", "pattern": "", "exclude": "过期", "url": "https://www.gstatic.com/generate_204", "interval": "5m", "tolerance": 50},
            {"tag": "auto-hk", "match_mode": "region", "pattern": "hk", "exclude": "过期", "url": "https://www.gstatic.com/generate_204", "interval": "3m", "tolerance": 30},
            {"tag": "auto-jp", "match_mode": "regex", "pattern": "日本|JP", "exclude": "", "url": "https://www.gstatic.com/generate_204", "interval": "5m", "tolerance": 50},
            {"tag": "auto-iplc", "match_mode": "keyword", "pattern": "IPLC, IEPL", "exclude": "", "url": "https://www.gstatic.com/generate_204", "interval": "5m", "tolerance": 50},
        ]
        prof["route"]["rules"].append({"kind": "route", "domain_suffix": ["openai.com"], "outbound": "auto-jp", "enabled": True})

        sb_cfg, warns = sb_compile.compile_to_singbox(prof, version_str="sing-box version 1.14.4")
        self.assertEqual(warns, [])

        # Native sing-box-ebpf binds IPv4 0.0.0.0:7893 TPROXY socket for AF_INET bpf_sk_lookup + optional DNS 53
        self.assertEqual([i["type"] for i in sb_cfg["inbounds"]], ["tproxy", "direct"])
        sb_in = sb_cfg["inbounds"][0]
        self.assertEqual(sb_in["listen"], "0.0.0.0")
        self.assertEqual(sb_in["listen_port"], 7893)

        # Custom FakeIP CIDR normalized cleanly in compiled sing-box DNS server
        fk_srv = next(s for s in sb_cfg["dns"]["servers"] if s.get("type") == "fakeip")
        self.assertEqual(fk_srv["inet4_range"], "10.128.0.0/16")

        # Multi-urltest groups & selector
        ut_by_tag = {o["tag"]: o for o in sb_cfg["outbounds"] if o["type"] == "urltest"}
        self.assertEqual(set(ut_by_tag.keys()), {"auto", "auto-hk", "auto-jp", "auto-iplc"})
        self.assertEqual(ut_by_tag["auto-hk"]["outbounds"], ["🇭🇰 香港-01 IPLC"])
        self.assertEqual(ut_by_tag["auto-jp"]["outbounds"], ["🇯🇵 日本-东京-01"])
        self.assertEqual(ut_by_tag["auto-iplc"]["outbounds"], ["🇭🇰 香港-01 IPLC"])
        self.assertNotIn("HK-02 过期提示", ut_by_tag["auto"]["outbounds"])

        sel = next(o for o in sb_cfg["outbounds"] if o["type"] == "selector")
        for gt in ("auto", "auto-hk", "auto-jp", "auto-iplc"):
            self.assertIn(gt, sel["outbounds"])
        self.assertTrue(any(r.get("outbound") == "auto-jp" for r in sb_cfg["route"]["rules"]))

        # Verify compiled eBPF bytecode exists and LPM Trie prioritizes custom FakeIP CIDR inside RFC1918
        # while keeping host /32 IPs protected as ACTION_BYPASS!
        bpf_obj = REPO_ROOT / "config/includes.chroot/usr/local/lib/appliance-ebpf/sb_tproxy.bpf.o"
        self.assertTrue(bpf_obj.is_file() and bpf_obj.stat().st_size > 1024)

        loader = importlib.machinery.SourceFileLoader("appliance_sb_ebpf", str(SBIN_DIR / "appliance-sb-ebpf"))
        spec = importlib.util.spec_from_loader("appliance_sb_ebpf", loader)
        ebpf_ctl = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ebpf_ctl)
        lpm = ebpf_ctl.build_lpm_entries(True, "10.128.0.5/16", ["10.128.0.2", "172.16.0.148"])
        self.assertEqual(lpm[(8, "10.0.0.0")], ebpf_ctl.ACTION_BYPASS)
        self.assertEqual(lpm[(16, "10.128.0.0")], ebpf_ctl.ACTION_FORCE_PROXY)
        self.assertEqual(lpm[(32, "10.128.0.2")], ebpf_ctl.ACTION_BYPASS)
        self.assertEqual(lpm[(32, "172.16.0.148")], ebpf_ctl.ACTION_BYPASS)

        # Exact-prefix overlap (e.g. CGNAT 100.64.0.0/10) overwrites bypass -> force_proxy
        lpm_cgnat = ebpf_ctl.build_lpm_entries(True, "100.64.0.0/10", ["172.16.0.148"])
        self.assertEqual(lpm_cgnat[(10, "100.64.0.0")], ebpf_ctl.ACTION_FORCE_PROXY)

        # Ensure br-transit is NOT auto-appended to eBPF TC ingress interfaces
        sb_ebpf_src = (SBIN_DIR / "appliance-sb-ebpf").read_text(encoding="utf-8")
        self.assertNotIn('candidates.append("br-transit")', sb_ebpf_src)
        # Ensure TPROXY host-local output chain is optional (gated by PROXY_LOCAL)
        tproxy_src = (SBIN_DIR / "appliance-proxy-tproxy").read_text(encoding="utf-8")
        self.assertIn('if [ "${PROXY_LOCAL}" = "1" ]', tproxy_src)

    def test_github_ruleset_repo_parser_and_indexer(self):
        s1 = gw_proxy.parse_github_repo_spec("https://github.com/SagerNet/sing-geosite")
        self.assertEqual(s1, {"owner": "SagerNet", "repo": "sing-geosite", "branch": "", "subpath": ""})
        s2 = gw_proxy.parse_github_repo_spec("https://github.com/MetaCubeX/meta-rules-dat/tree/sing/geo/geosite")
        self.assertEqual(s2, {"owner": "MetaCubeX", "repo": "meta-rules-dat", "branch": "sing", "subpath": "geo/geosite"})
        s3 = gw_proxy.parse_github_repo_spec("SagerNet/sing-geoip@rule-set")
        self.assertEqual(s3, {"owner": "SagerNet", "repo": "sing-geoip", "branch": "rule-set", "subpath": ""})

        # Directory-aware tag derivation avoids geosite/cn vs geoip/cn collisions
        self.assertEqual(gw_proxy._derive_ruleset_tag("geo/geosite/openai.srs"), "geosite-openai")
        self.assertEqual(gw_proxy._derive_ruleset_tag("geo/geoip/cn.srs"), "geoip-cn")
        self.assertEqual(gw_proxy._derive_ruleset_tag("geosite-cn.srs"), "geosite-cn")

        fake_shallow = {
            "tree": [
                {"type": "tree", "path": "asn"},
                {"type": "tree", "path": "geo"},
            ]
        }
        fake_tree = {
            "tree": [
                {"type": "blob", "path": "geosite/openai.srs", "size": 2048},
                {"type": "blob", "path": "geoip/cn.srs", "size": 90000},
                {"type": "blob", "path": "geosite/openai.json", "size": 4096},
                {"type": "blob", "path": "README.md", "size": 500},
                {"type": "blob", "path": "package.json", "size": 300},
            ]
        }
        gw_proxy._RULESET_REPO_CACHE.clear()
        with mock.patch.object(gw_proxy, "_github_api_get_json", side_effect=[fake_shallow, fake_tree]):
            res = gw_proxy.fetch_ruleset_repo_index(
                "https://github.com/MetaCubeX/meta-rules-dat/tree/sing",
                mirror_prefix="https://gh-proxy.com/",
                force_refresh=True,
            )
        self.assertTrue(res["ok"])
        self.assertEqual(res["count"], 3)
        self.assertEqual(res["items"][0]["format"], "binary")
        tags = {it["tag"] for it in res["items"]}
        self.assertEqual(tags, {"geosite-openai", "geoip-cn"})
        self.assertTrue(res["items"][0]["url"].startswith("https://gh-proxy.com/https://raw.githubusercontent.com/"))

    def test_anytls_and_clash_yaml_reality_parsing(self):
        uris = "\n".join([
            "anytls://secretpw@1.2.3.4:443?security=reality&sni=www.apple.com&pbk=PUBKEY_ANYTLS&sid=0123abcd&fp=firefox#AnyTLS-Reality",
            "vless://11111111-1111-1111-1111-111111111111@2.3.4.5:443?publicKey=PUBKEY_VLESS&shortId=00ff&sni=www.microsoft.com#VLESS-Camel",
            "trojan://trpass@3.4.5.6:443?security=reality&pbk=PUBKEY_TR&sid=deadbeef&sni=cdn.example.com#Trojan-R",
        ])
        parsed = sb_nodes.parse_nodes_payload(uris)
        self.assertEqual(parsed["count"], 3)
        by_tag = {n["tag"]: n for n in parsed["outbounds"]}
        any_n = by_tag["AnyTLS-Reality"]
        self.assertEqual(any_n["tls"]["server_name"], "www.apple.com")
        self.assertEqual(any_n["tls"]["reality"], {"enabled": True, "public_key": "PUBKEY_ANYTLS", "short_id": "0123abcd"})
        self.assertEqual(any_n["tls"]["utls"], {"enabled": True, "fingerprint": "firefox"})

        vl_n = by_tag["VLESS-Camel"]
        self.assertEqual(vl_n["tls"]["reality"], {"enabled": True, "public_key": "PUBKEY_VLESS", "short_id": "00ff"})
        self.assertEqual(vl_n["tls"]["utls"]["fingerprint"], "chrome")

        tr_n = by_tag["Trojan-R"]
        self.assertEqual(tr_n["tls"]["reality"], {"enabled": True, "public_key": "PUBKEY_TR", "short_id": "deadbeef"})

        # Multi-line nested YAML + single-line flow-map YAML with leading-zero short-id
        clash_yaml = """proxies:
  - name: YAML-AnyTLS-R
    type: anytls
    server: 5.6.7.8
    port: 8443
    password: pw1
    sni: www.icloud.com
    client-fingerprint: safari
    reality-opts:
      public-key: YAML_PBK_1
      short-id: 00123456
  - {name: Flow-VLESS-R, type: vless, server: 9.8.7.6, port: 443, uuid: 22222222-2222-2222-2222-222222222222, tls: true, servername: www.bing.com, reality-opts: {public-key: FLOW_PBK_2, short-id: 00abcd}}
"""
        yp = sb_nodes.parse_nodes_payload(clash_yaml)
        self.assertEqual(yp["format"], "clash-yaml")
        self.assertEqual(yp["count"], 2)
        y_by_tag = {n["tag"]: n for n in yp["outbounds"]}
        self.assertEqual(y_by_tag["YAML-AnyTLS-R"]["tls"]["reality"], {"enabled": True, "public_key": "YAML_PBK_1", "short_id": "00123456"})
        self.assertEqual(y_by_tag["YAML-AnyTLS-R"]["tls"]["utls"]["fingerprint"], "safari")
        self.assertEqual(y_by_tag["Flow-VLESS-R"]["tls"]["reality"], {"enabled": True, "public_key": "FLOW_PBK_2", "short_id": "00abcd"})

    def test_urltest_group_manual_node_selection(self):
        prof = sb_profile.default_gateway_profile()
        prof["nodes"] = [
            {"type": "anytls", "tag": "HK-1", "server": "1.1.1.1", "server_port": 443, "password": "p", "tls": {"enabled": True}},
            {"type": "vless", "tag": "JP-1", "server": "2.2.2.2", "server_port": 443, "uuid": "u", "tls": {"enabled": True}},
            {"type": "vless", "tag": "US-1", "server": "3.3.3.3", "server_port": 443, "uuid": "u", "tls": {"enabled": True}},
            {"type": "shadowtls", "tag": "STLS-U", "server": "4.4.4.4", "server_port": 443, "version": 3, "tls": {"enabled": True}},
        ]
        prof["urltest_groups"] = [
            {"tag": "auto", "match_mode": "all", "mode": "http", "url": "https://www.gstatic.com/generate_204", "interval": "5m", "tolerance": 50},
            {"tag": "manual-pick", "match_mode": "manual", "manual_nodes": ["US-1", "HK-1", "STLS-U", "DELETED-NODE"], "mode": "http", "url": "https://www.gstatic.com/generate_204", "interval": "3m", "tolerance": 30},
        ]
        sb_cfg, _ = sb_compile.compile_to_singbox(prof, version_str="1.14.4")
        ut_by_tag = {o["tag"]: o for o in sb_cfg["outbounds"] if o["type"] == "urltest"}
        self.assertEqual(ut_by_tag["manual-pick"]["outbounds"], ["US-1", "HK-1"])

    def test_ephemeral_singbox_probe_config_and_stopped_engine_http_probe(self):
        all_nodes = [
            {"type": "shadowsocks", "tag": "SS-Chain", "server": "1.2.3.4", "server_port": 443, "method": "2022-blake3-aes-128-gcm", "password": "pw", "detour": "SS-Chain-stls", "in_selector": True},
            {"type": "shadowtls", "tag": "SS-Chain-stls", "server": "1.2.3.4", "server_port": 443, "version": 3, "password": "st", "tls": {"enabled": True, "server_name": "www.apple.com"}, "in_selector": False},
        ]
        cfg = gw_telemetry._build_ephemeral_probe_config([all_nodes[0]], all_nodes, port=19999, version_str="1.14.4")
        self.assertEqual(cfg["inbounds"], [])
        self.assertEqual(cfg["experimental"]["clash_api"]["external_controller"], "127.0.0.1:19999")
        self.assertEqual(cfg["route"]["default_domain_resolver"], "dns-local")
        tags = [o["tag"] for o in cfg["outbounds"]]
        self.assertEqual(tags, ["SS-Chain-stls", "SS-Chain", "direct"])
        self.assertNotIn("in_selector", cfg["outbounds"][1])

        # Verify stopped engine in mode="http" uses ephemeral sing-box probe, NEVER falls back to fake TCPing
        any_node = {"type": "anytls", "tag": "AnyTLS-Test", "server": "1.2.3.4", "server_port": 443, "password": "pw", "tls": {"enabled": True}}
        fake_bin = mock.MagicMock()
        fake_bin.is_file.return_value = True
        with mock.patch.object(gw_profile, "load_gateway_profile", return_value=sb_profile.default_gateway_profile()), \
             mock.patch.object(gw_telemetry.metrics_logs_mgr, "read_proxy_status", return_value={"running": False, "active_engine": "none"}), \
             mock.patch.object(gw_binaries, "resolve_engine_bin", return_value=fake_bin), \
             mock.patch.object(gw_telemetry, "_probe_via_ephemeral_singbox", return_value=({"AnyTLS-Test": 142}, "")) as mock_ephem, \
             mock.patch.object(gw_telemetry, "_tcping_ms", side_effect=AssertionError("Must not call _tcping_ms when sing-box is installed")):
            res = gw_telemetry.test_nodes_delay([any_node], mode="http")
        mock_ephem.assert_called_once()
        self.assertEqual(res["mode"], "http (ephemeral)")
        self.assertEqual(res["results"][0]["delay_ms"], 142)
        self.assertEqual(res["results"][0]["mode"], "http")

    def test_wireguard_singbox_114_endpoint_and_shadowtls_v3_utls(self):
        # WireGuard compiles into top-level endpoints[] on sing-box >= 1.11
        wg_res = sb_nodes.parse_nodes_payload(
            "wireguard://cHVibGljS2V5VGVzdDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI=@198.51.100.2:51820?publickey=cHVibGljS2V5VGVzdDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI=&address=10.0.0.2/32&mtu=1280#WG-114"
        )
        prof = sb_profile.default_gateway_profile()
        prof["nodes"] = wg_res["outbounds"]
        cfg14, _ = sb_compile.compile_to_singbox(prof, version_str="1.14.4")
        self.assertIn("endpoints", cfg14)
        self.assertEqual(len(cfg14["endpoints"]), 1)
        ep = cfg14["endpoints"][0]
        self.assertEqual(ep["type"], "wireguard")
        self.assertEqual(ep["tag"], "WG-114")
        self.assertEqual(ep["address"], ["10.0.0.2/32"])
        self.assertEqual(ep["peers"][0]["address"], "198.51.100.2")
        self.assertEqual(ep["peers"][0]["port"], 51820)
        self.assertFalse(any(o.get("type") == "wireguard" for o in cfg14["outbounds"]))
        sel = next(o for o in cfg14["outbounds"] if o["type"] == "selector")
        self.assertIn("WG-114", sel["outbounds"])

        # ShadowTLS v3 SIP003 auto-injects uTLS fingerprint chrome
        ss_stls = sb_nodes.parse_nodes_payload(
            "ss://YWVzLTI1Ni1nY206cHc=@1.2.3.4:443?plugin=shadow-tls%3Bversion%3D3%3Bpassword%3Dpw%3Bhost%3Dwww.apple.com#SS-STLS"
        )
        stls_ob = next(o for o in ss_stls["outbounds"] if o["type"] == "shadowtls")
        self.assertEqual(stls_ob["tls"]["utls"], {"enabled": True, "fingerprint": "chrome"})

    def test_composite_urltest_batch_disable_reject_drop_and_oom_fixes(self):
        # 1. New profile defaults auto to manual (does NOT auto-dump all nodes into auto)
        prof = sb_profile.default_gateway_profile()
        self.assertEqual(prof["urltest_groups"][0]["match_mode"], "manual")
        prof["nodes"] = [
            {"type": "vless", "tag": "HK-01", "server": "1.1.1.1", "server_port": 443, "uuid": "u", "enabled": True},
            {"type": "vless", "tag": "JP-01", "server": "2.2.2.2", "server_port": 443, "uuid": "u", "enabled": True},
            {"type": "vless", "tag": "US-Disabled", "server": "3.3.3.3", "server_port": 443, "uuid": "u", "enabled": False},
        ]
        # Composite auto selecting child groups auto-hk + auto-jp
        prof["urltest_groups"] = [
            {"tag": "auto", "match_mode": "manual", "manual_nodes": ["auto-hk", "auto-jp", "US-Disabled"], "mode": "http", "url": "https://www.gstatic.com/generate_204", "interval": "5m", "tolerance": 50},
            {"tag": "auto-hk", "match_mode": "region", "pattern": "hk", "mode": "http", "url": "https://www.gstatic.com/generate_204", "interval": "5m", "tolerance": 50},
            {"tag": "auto-jp", "match_mode": "manual", "manual_nodes": ["JP-01", "auto"], "mode": "http", "url": "https://www.gstatic.com/generate_204", "interval": "5m", "tolerance": 50},
        ]
        prof["route"]["rules"] = [
            {"kind": "reject", "domain_suffix": ["ads.example"], "enabled": True},
            {"kind": "reject", "reject_method": "drop", "domain_suffix": ["drop.example"], "enabled": True},
            {"kind": "route", "domain_suffix": ["blk.example"], "outbound": "block", "enabled": True},
        ]
        cfg, _ = sb_compile.compile_to_singbox(prof, version_str="1.14.4")
        ob_tags = {o["tag"] for o in cfg["outbounds"]}
        self.assertNotIn("US-Disabled", ob_tags)
        ut_map = {o["tag"]: o["outbounds"] for o in cfg["outbounds"] if o["type"] == "urltest"}
        self.assertEqual(ut_map["auto-hk"], ["HK-01"])
        self.assertEqual(ut_map["auto-jp"], ["JP-01"])  # cycle back to auto rejected safely
        self.assertEqual(ut_map["auto"], ["auto-hk", "auto-jp"])
        rej_rules = [r for r in cfg["route"]["rules"] if r.get("action") == "reject"]
        self.assertEqual(len(rej_rules), 3)
        self.assertTrue(any(r.get("method") == "drop" for r in rej_rules))

        # 2. Group delay probe returns fastest node and populates _GROUP_BEST
        fake_bin = mock.MagicMock()
        fake_bin.is_file.return_value = True
        with mock.patch.object(gw_profile, "load_gateway_profile", return_value=prof), \
             mock.patch.object(gw_telemetry.metrics_logs_mgr, "read_proxy_status", return_value={"running": False, "active_engine": "none"}), \
             mock.patch.object(gw_binaries, "resolve_engine_bin", return_value=fake_bin), \
             mock.patch.object(gw_telemetry, "_probe_via_ephemeral_singbox", return_value=({"HK-01": 180, "JP-01": 95}, "")):
            res = gw_telemetry.test_nodes_delay(prof["nodes"][:2], mode="http", group_tag="auto")
        self.assertEqual(res["best_node"], "JP-01")
        self.assertEqual(res["best_delay_ms"], 95)
        self.assertEqual(gw_telemetry._GROUP_BEST["auto"]["node"], "JP-01")

        # 3. Verify appliance-web.service OOM protection & streaming binary extractor
        unit = (REPO_ROOT / "config/includes.chroot/etc/systemd/system/appliance-web.service").read_text(encoding="utf-8")
        self.assertIn("MemoryMax=192M", unit)
        self.assertIn("PrivateTmp=yes", unit)
        self.assertIn("OOMPolicy=continue", unit)
        self.assertIn("OOMScoreAdjust=-200", unit)
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "bin.elf"
            dst = Path(td) / "out.elf"
            src.write_bytes(b"\x7fELF" + b"\x00" * 128)
            sz = gw_binaries._extract_engine_binary_to_file("mirage-rs", "mirage-rs", src, dst)
            self.assertEqual(sz, 132)
            self.assertEqual(dst.read_bytes()[:4], b"\x7fELF")

    def test_singbox_114_fakeip_default_server_domain_regex_and_dns_mirroring(self):
        prof = sb_profile.default_gateway_profile()
        prof["dns"]["fakeip_enabled"] = True
        prof["dns"]["mirror_route_rules"] = True
        prof["nodes"] = [
            {"type": "socks", "tag": "S1", "server": "1.2.3.4", "server_port": 1080, "enabled": True},
        ]
        prof["route"]["rule_sets"] = [
            {"tag": "geosite-cn", "type": "remote", "format": "binary", "url": "https://example.com/geosite-cn.srs"},
            {"tag": "geoip-cn", "type": "remote", "format": "binary", "url": "https://example.com/geoip-cn.srs"},
            {"tag": "geosite-ads", "type": "remote", "format": "binary", "url": "https://example.com/ads.srs"},
        ]
        prof["route"]["rules"] = [
            {"kind": "route", "ip_is_private": True, "outbound": "direct", "enabled": True},
            {"kind": "reject", "reject_method": "drop", "rule_set": ["geosite-ads"], "domain_regex": [r"^ad\d+\.example\.com$"], "enabled": True},
            {"kind": "route", "rule_set": ["geosite-cn", "geoip-cn"], "domain_suffix": ["cn"], "outbound": "direct", "enabled": True},
            {"kind": "route", "domain": ["api.openai.com"], "domain_regex": [r"^.*\.claude\.ai$"], "outbound": "proxy", "enabled": True},
        ]
        cfg, _ = sb_compile.compile_to_singbox(prof, version_str="1.14.7")

        # 1. Default DNS server MUST NOT be fakeip (sing-box 1.14 forbids default server = fakeip)
        self.assertEqual(cfg["dns"]["final"], "dns-remote")
        self.assertTrue(any(s.get("type") == "fakeip" and s.get("tag") == "dns-fakeip" for s in cfg["dns"]["servers"]))
        self.assertTrue(cfg["experimental"]["cache_file"]["store_fakeip"])

        # 2. domain_regex & domain compiled into route.rules
        self.assertTrue(any(r.get("domain_regex") == r"^.*\.claude\.ai$" and r.get("domain") == "api.openai.com" for r in cfg["route"]["rules"]))

        # 3. Mirrored DNS rules: ads->reject(drop), cn(geosite-cn ONLY, geoip-cn skipped)->dns-local, proxy->dns-fakeip, trailing A/AAAA->dns-fakeip
        dns_rules = cfg["dns"]["rules"]
        self.assertTrue(any(r.get("action") == "reject" and r.get("method") == "drop" and r.get("rule_set") == "geosite-ads" and r.get("domain_regex") == r"^ad\d+\.example\.com$" for r in dns_rules))
        self.assertTrue(any(r.get("server") == "dns-local" and r.get("rule_set") == "geosite-cn" and r.get("domain_suffix") == "cn" for r in dns_rules))
        self.assertFalse(any("geoip-cn" in str(r.get("rule_set") or "") for r in dns_rules))
        self.assertTrue(any(r.get("server") == "dns-fakeip" and r.get("domain") == "api.openai.com" and r.get("query_type") == ["A", "AAAA"] for r in dns_rules))
        self.assertEqual(dns_rules[-1], {"query_type": ["A", "AAAA"], "server": "dns-fakeip", "rewrite_ttl": 1})

    def test_tproxy_auto_nftables_and_ebpf_fw_cleanup(self):
        # 1. Profile defaults & normalization preserve auto_tproxy_nft and ebpf_clean_fw
        prof = sb_profile.default_gateway_profile()
        self.assertTrue(prof["transparent"]["auto_tproxy_nft"])
        self.assertTrue(prof["transparent"]["ebpf_clean_fw"])

        prof["transparent"]["auto_tproxy_nft"] = False
        prof["transparent"]["ebpf_clean_fw"] = False
        norm = sb_profile.normalize_gateway_profile(prof)
        self.assertFalse(norm["transparent"]["auto_tproxy_nft"])
        self.assertFalse(norm["transparent"]["ebpf_clean_fw"])

        # 2. TPROXY script & mirage-rs.service wiring
        tproxy_txt = (SBIN_DIR / "appliance-proxy-tproxy").read_text(encoding="utf-8")
        self.assertIn("AUTO_TPROXY_NFT", tproxy_txt)
        self.assertIn("socket transparent 1", tproxy_txt)
        self.assertIn("do_clean", tproxy_txt)
        self.assertNotIn("appliance_fw", tproxy_txt.split("do_up()", 1)[1])

        mr_unit = (REPO_ROOT / "config/includes.chroot/etc/systemd/system/mirage-rs.service").read_text(encoding="utf-8")
        self.assertIn("appliance-ebpf-fw apply", mr_unit)
        self.assertIn("appliance-ebpf-fw restore", mr_unit)

        # 3. eBPF firewall analyzer detects conflicting tproxy tables, empty NAT chains,
        #    no-op forward conntrack chain, and input `ct state invalid drop`, while preserving mgmt protection.
        loader = importlib.machinery.SourceFileLoader("appliance_ebpf_fw", str(SBIN_DIR / "appliance-ebpf-fw"))
        spec = importlib.util.spec_from_loader("appliance_ebpf_fw", loader)
        ebpf_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ebpf_mod)
        sample_ruleset = {
            "nftables": [
                {"table": {"family": "inet", "name": "appliance_fw"}},
                {"chain": {"family": "inet", "table": "appliance_fw", "name": "input", "type": "filter", "hook": "input", "prio": 0, "policy": "accept"}},
                {"chain": {"family": "inet", "table": "appliance_fw", "name": "forward", "type": "filter", "hook": "forward", "prio": 0, "policy": "accept"}},
                {"chain": {"family": "inet", "table": "appliance_fw", "name": "prerouting", "type": "nat", "hook": "prerouting", "prio": -100, "policy": "accept"}},
                {"chain": {"family": "inet", "table": "appliance_fw", "name": "postrouting", "type": "nat", "hook": "postrouting", "prio": 100, "policy": "accept"}},
                # input rules: invalid drop (remove) + mgmt drop (MUST keep)
                {"rule": {"family": "inet", "table": "appliance_fw", "chain": "input", "handle": 11, "expr": [
                    {"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": "invalid"}},
                    {"drop": None},
                ]}},
                {"rule": {"family": "inet", "table": "appliance_fw", "chain": "input", "handle": 12, "expr": [
                    {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": {"set": [22, 8080]}}},
                    {"drop": None},
                ]}},
                # forward rule: redundant ct state established,related accept under policy accept
                {"rule": {"family": "inet", "table": "appliance_fw", "chain": "forward", "handle": 21, "expr": [
                    {"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": ["established", "related"]}},
                    {"accept": None},
                ]}},
                # custom user mangle table with tproxy rule (must be flagged for removal in eBPF mode)
                {"table": {"family": "inet", "name": "mangle"}},
                {"rule": {"family": "inet", "table": "mangle", "chain": "v2", "handle": 31, "expr": [
                    {"tproxy": {"port": 12345}},
                ]}},
                # custom non-tproxy table (must NOT be removed)
                {"table": {"family": "inet", "name": "custom_safe"}},
                {"rule": {"family": "inet", "table": "custom_safe", "chain": "c1", "handle": 41, "expr": [
                    {"accept": None},
                ]}},
            ]
        }
        plan = ebpf_mod.analyze_nft_ruleset(sample_ruleset)
        self.assertEqual(plan["remove_tables"], [("inet", "mangle")])
        self.assertEqual(plan["remove_chains"], ["forward", "postrouting", "prerouting"])
        self.assertEqual([r["handle"] for r in plan["remove_rules"]], [11])

        # Non-empty custom forward rule must NOT delete forward chain
        sample_ruleset["nftables"].append({
            "rule": {"family": "inet", "table": "appliance_fw", "chain": "forward", "handle": 22, "expr": [
                {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "wg0"}},
                {"accept": None},
            ]}
        })
        plan2 = ebpf_mod.analyze_nft_ruleset(sample_ruleset)
        self.assertNotIn("forward", plan2["remove_chains"])

    def test_mirage_isolated_profile_and_singbox_114_schema(self):
        # 1. sing-box >= 1.14.0 injects official $schema; < 1.14 omits it
        sb_prof = sb_profile.default_gateway_profile("sing-box")
        cfg114, _ = sb_compile.compile_to_singbox(sb_prof, version_str="sing-box version 1.14.4")
        self.assertEqual(cfg114.get("$schema"), "https://sing-box.sagernet.org/schema.json")
        cfg112, _ = sb_compile.compile_to_singbox(sb_prof, version_str="sing-box version 1.12.0")
        self.assertNotIn("$schema", cfg112)

        # 2. Mirage-rs profile is completely isolated from sing-box profile on disk
        with tempfile.TemporaryDirectory() as td:
            sb_path = Path(td) / "profile.json"
            mr_path = Path(td) / "mirage-rs" / "profile.json"
            with mock.patch.object(gw_profile, "PROFILE_CONF", sb_path), \
                 mock.patch.object(gw_profile, "MIRAGE_PROFILE_CONF", mr_path):
                sb_p = gw_profile.load_gateway_profile("sing-box")
                sb_p["nodes"] = [{"type": "anytls", "tag": "sb-node-1", "server": "1.2.3.4", "server_port": 443, "password": "p"}]
                gw_profile.save_gateway_profile(sb_p, engine="sing-box")

                mr_p = gw_profile.load_gateway_profile("mirage-rs")
                self.assertEqual(mr_p["engine"], "mirage-rs")
                self.assertEqual(mr_p["nodes"], [])
                self.assertTrue(mr_p["dns"]["fakeip_enabled"])

                # Syncing a Mirage subscription writes ONLY to mirage-rs/profile.json & skips non-Mirage protocols
                fake_fetch = {
                    "format": "uri-list",
                    "outbounds": [
                        {"type": "mirage", "tag": "Mirage-HK", "server": "5.6.7.8", "server_port": 443, "password": "secret", "camouflage_host": "www.apple.com"},
                        {"type": "vless", "tag": "Ignored-VLESS", "server": "9.9.9.9", "server_port": 443, "uuid": "11111111-1111-1111-1111-111111111111"},
                    ],
                    "warnings": [],
                }
                with mock.patch.object(sb_nodes, "fetch_and_parse_subscription", return_value=fake_fetch):
                    res = gw_subs.sync_subscription(name="MyMirage", url="https://example.com/mirage-sub", engine="mirage-rs")
                self.assertEqual(res["added_count"], 1)
                self.assertTrue(any("Skipped 1 non-Mirage" in w for w in res["warnings"]))
                self.assertTrue(mr_path.is_file())

                # Verify zero cross-contamination between sing-box & mirage-rs profiles
                reloaded_sb = gw_profile.load_gateway_profile("sing-box")
                reloaded_mr = gw_profile.load_gateway_profile("mirage-rs")
                self.assertEqual([n["tag"] for n in reloaded_sb["nodes"]], ["sb-node-1"])
                self.assertEqual(reloaded_sb["subscriptions"], [])
                self.assertEqual([n["tag"] for n in reloaded_mr["nodes"]], ["Mirage-HK"])
                self.assertEqual(len(reloaded_mr["subscriptions"]), 1)

                # Compile Mirage profile cleanly
                mr_cfg, mr_warns = sb_compile.compile_to_mirage(reloaded_mr)
                self.assertEqual(mr_warns, [])
                self.assertEqual(mr_cfg["schema_version"], 1)
                self.assertTrue(any(o.get("tag") == "Mirage-HK" and o.get("camouflage_host") == "www.apple.com" for o in mr_cfg["outbounds"]))

    def test_cross_engine_ss_share_fingerprint_and_blacklist_guard(self):
        # 1. Universal SIP004 SS share injects cleanly into BOTH sing-box and mirage-rs inbounds
        ss_cfg = {
            "enabled": True, "listen": "0.0.0.0", "port": 8388,
            "method": "aes-128-gcm", "password": "test-password-123",
            "blacklist": [
                {"ip": "1.2.3.4", "family": 4, "reason": "abuse", "added_at": "2026-12-05"},
                {"ip": "198.51.100.0/24", "family": 4, "reason": "scanner", "added_at": "2026-12-05"},
                {"ip": "2001:db8::1", "family": 6, "reason": "v6ban", "added_at": "2026-12-05"},
            ],
        }
        sb_cfg, sb_w = sb_compile.compile_to_singbox(sb_profile.default_gateway_profile("sing-box"), version_str="1.14.4", ss_share=ss_cfg)
        self.assertTrue(any(i.get("tag") == "ss-share-in" and i.get("type") == "shadowsocks" and i.get("listen_port") == 8388 for i in sb_cfg["inbounds"]))
        mr_cfg, mr_w = sb_compile.compile_to_mirage(sb_profile.default_mirage_profile(), ss_share=ss_cfg)
        self.assertTrue(any(i.get("tag") == "ss-share-in" and i.get("type") == "shadowsocks" and i.get("port") == 8388 for i in mr_cfg["inbounds"]))

        # SIP022 on Mirage-rs emits explicit compatibility warning instead of invalid config
        ss_sip022 = dict(ss_cfg, method="2022-blake3-aes-128-gcm", password="AAAAAAAAAAAAAAAAAAAAAA==")
        mr_cfg2, mr_w2 = sb_compile.compile_to_mirage(sb_profile.default_mirage_profile(), ss_share=ss_sip022)
        self.assertFalse(any(i.get("tag") == "ss-share-in" for i in mr_cfg2["inbounds"]))
        self.assertTrue(any("SIP022" in w for w in mr_w2))

        # 2. Isolated nftables guard table rendering
        nft_txt = gw_ssshare.render_ss_guard_nft(ss_cfg)
        self.assertIn("table inet appliance_ss_guard", nft_txt)
        self.assertIn("1.2.3.4, 198.51.100.0/24", nft_txt)
        self.assertIn("2001:db8::1", nft_txt)
        self.assertIn("th dport 8388 counter name blocked_pkts drop", nft_txt)
        self.assertEqual(gw_ssshare.render_ss_guard_nft(dict(ss_cfg, enabled=False)), "")
        self.assertEqual(gw_ssshare.render_ss_guard_nft(dict(ss_cfg, blacklist=[])), "")

        # 3. `ss -tin` TCP stack fingerprint parser & passive clue
        sample_ss = (
            "Recv-Q Send-Q Local Address:Port Peer Address:Port\n"
            "0 0 172.16.0.148:8388 172.16.0.120:50540\n"
            "\t cubic wscale:7,6 rto:204 rtt:3.5/1.2 mss:1448 pmtu:1500 bytes_sent:4096 bytes_received:1024 minrtt:0.5\n"
        )
        fps = gw_ssshare._parse_ss_tin_output(sample_ss)
        self.assertIn("172.16.0.120", fps)
        self.assertEqual(fps["172.16.0.120"]["mss"], 1448)
        self.assertEqual(fps["172.16.0.120"]["wscale"], "7,6")
        self.assertEqual(fps["172.16.0.120"]["rtt_ms"], 3.5)
        self.assertIn("Apple", gw_ssshare._infer_passive_client_clue(fps["172.16.0.120"], ["gateway.icloud.com"]))

        # 4. Port collision & SIP022 key validation + ban/unban persistence
        with tempfile.TemporaryDirectory() as td:
            ss_path = Path(td) / "ss-share.json"
            with mock.patch.object(gw_ssshare, "SS_SHARE_CONF", ss_path), \
                 mock.patch.object(gw_ssshare, "sync_ss_blacklist_nft", return_value={"ok": True}), \
                 mock.patch.object(gw_ssshare.metrics_logs_mgr, "read_proxy_status", return_value={"running": False, "active_engine": "none"}):
                with self.assertRaises(ValueError):
                    gw_ssshare.update_ss_share_config({"enabled": True, "port": 8080, "method": "aes-128-gcm", "password": "abc"})
                with self.assertRaises(ValueError):
                    gw_ssshare.update_ss_share_config({"enabled": True, "port": 8388, "method": "2022-blake3-aes-128-gcm", "password": "not-base64-16bytes"})
                ov = gw_ssshare.update_ss_share_config({"enabled": True, "port": 8388, "method": "aes-128-gcm", "password": "strong-password"})
                self.assertTrue(ov["config"]["enabled"])
                ov_ban = gw_ssshare.ban_ss_share_client("192.0.2.55", "test-ban")
                self.assertEqual([b["ip"] for b in ov_ban["config"]["blacklist"]], ["192.0.2.55"])
                ov_unban = gw_ssshare.unban_ss_share_client("192.0.2.55")
                self.assertEqual(ov_unban["config"]["blacklist"], [])

        # 5. Direct public IP extractor rejects private/FakeIP & share URI prefers custom domain over public IP
        self.assertEqual(gw_ssshare._extract_public_ipv4("Current IP Address: 117.85.40.67"), "117.85.40.67")
        self.assertEqual(gw_ssshare._extract_public_ipv4("198.18.0.5"), "")
        self.assertEqual(gw_ssshare._extract_public_ipv4("192.168.1.1"), "")
        uri_ip = gw_ssshare._build_ss_share_uri(dict(ss_cfg, public_host=""), public_ip="117.85.40.67")
        self.assertIn("@117.85.40.67:8388#", uri_ip)
        uri_dom = gw_ssshare._build_ss_share_uri(dict(ss_cfg, public_host="home.example.com"), public_ip="117.85.40.67")
        self.assertIn("@home.example.com:8388#", uri_dom)

    def test_bird_online_bgp_complement_generator(self):
        import ipaddress
        import subprocess
        # 1. Exact O(N log N) CIDR complement excludes CN + reserved + extra direct, and optionally includes FakeIP
        cn_sample = ["114.114.0.0/16", "223.5.5.0/24"]
        res_with_fk = gw_bird.compute_non_china_cidrs(
            cn_sample, include_fakeip_cidr="198.18.0.0/15", extra_exclude_cidrs=["1.2.3.0/24"]
        )
        nets_fk = [ipaddress.IPv4Network(c) for c in res_with_fk]
        self.assertTrue(any(ipaddress.IPv4Address("8.8.8.8") in n for n in nets_fk))
        self.assertTrue(any(ipaddress.IPv4Address("198.18.0.5") in n for n in nets_fk))
        self.assertFalse(any(ipaddress.IPv4Address("114.114.114.114") in n for n in nets_fk))
        self.assertFalse(any(ipaddress.IPv4Address("223.5.5.5") in n for n in nets_fk))
        self.assertFalse(any(ipaddress.IPv4Address("10.0.0.1") in n for n in nets_fk))
        self.assertFalse(any(ipaddress.IPv4Address("1.2.3.4") in n for n in nets_fk))

        res_no_fk = gw_bird.compute_non_china_cidrs(cn_sample, include_fakeip_cidr="")
        nets_no_fk = [ipaddress.IPv4Network(c) for c in res_no_fk]
        self.assertFalse(any(ipaddress.IPv4Address("198.18.0.5") in n for n in nets_no_fk))

        # 2. Every generated BIRD route line uses `route <cidr> via <gateway_ip>;` and passes ROUTE_LINE_RE
        for c in res_with_fk[:20]:
            self.assertRegex(f"route {c} via 172.16.0.148;", gw_bird.ROUTE_LINE_RE)

        # 3. End-to-end generate_and_apply_bird_routes writes `route <cidr> via <gw>;` & validates next_hop
        fake_cn_body = "\n".join(f"114.{i // 256}.{i % 256}.0/24" for i in range(600)).encode("utf-8")

        class _FakeResp:
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
            def read(self, _n=-1):
                return fake_cn_body

        with tempfile.TemporaryDirectory() as td:
            nchn = Path(td) / "nchnroutes.conf"
            cfg_p = Path(td) / "bird-routes.json"
            last_p = Path(td) / "bird-routes-last.json"
            dropin_p = Path(td) / "run-systemd" / "appliance-bird-routes.timer.d" / "override.conf"
            with mock.patch.object(gw_bird, "NCHNROUTES_CONF", nchn), \
                 mock.patch.object(gw_bird, "BIRD_CONF", Path(td) / "bird.conf"), \
                 mock.patch.object(gw_bird, "BIRD_ROUTES_CONF", cfg_p), \
                 mock.patch.object(gw_bird, "BIRD_ROUTES_LAST_FILE", last_p), \
                 mock.patch.object(gw_bird, "BIRD_TIMER_DROPIN", dropin_p), \
                 mock.patch.object(gw_ssshare, "_detect_primary_lan_ip", return_value="172.16.0.148"), \
                 mock.patch("urllib.request.urlopen", return_value=_FakeResp()):
                with self.assertRaises(ValueError):
                    gw_bird.generate_and_apply_bird_routes(next_hop="127.0.0.1")
                res = gw_bird.generate_and_apply_bird_routes(include_fakeip=False)
                self.assertTrue(res["ok"])
                self.assertEqual(res["next_hop"], "172.16.0.148")
                written = nchn.read_text(encoding="utf-8")
                route_lines = [ln for ln in written.splitlines() if ln.startswith("route ")]
                self.assertGreaterEqual(len(route_lines), 100)
                self.assertTrue(all(ln.endswith(" via 172.16.0.148;") for ln in route_lines))
                self.assertNotIn("unreachable;", written)
                self.assertEqual(gw_bird._detect_bird_next_hop(), "172.16.0.148")
                self.assertTrue(cfg_p.is_file())
                self.assertTrue(last_p.is_file())

                # 4. Scheduled RAM-only systemd timer drop-in & validation
                with mock.patch.object(gw_common, "_run", return_value=subprocess.CompletedProcess([], 0, "", "")):
                    with self.assertRaises(ValueError):
                        gw_bird.save_and_apply_bird_schedule(
                            {"schedule_enabled": True, "schedule_preset": "custom", "on_calendar": "bad\nExecStart=evil"}
                        )
                    s_on = gw_bird.save_and_apply_bird_schedule(
                        {
                            "schedule_enabled": True,
                            "schedule_preset": "weekly",
                            "schedule_dow": "Wed",
                            "schedule_hour": 3,
                            "schedule_minute": 30,
                            "next_hop": "172.16.0.148",
                            "include_fakeip": False,
                        }
                    )
                    self.assertTrue(s_on["ok"])
                    self.assertTrue(dropin_p.is_file())
                    dtxt = dropin_p.read_text(encoding="utf-8")
                    self.assertIn("OnCalendar=Wed *-*-* 03:30:00", dtxt)
                    self.assertIn("Persistent=false", dtxt)

                    s_mon = gw_bird.save_and_apply_bird_schedule(
                        {
                            "schedule_enabled": True,
                            "schedule_preset": "monthly",
                            "schedule_dom": 15,
                            "schedule_hour": 5,
                            "schedule_minute": 15,
                        }
                    )
                    self.assertEqual(s_mon["route_config"]["on_calendar"], "*-*-15 05:15:00")
                    with self.assertRaises(ValueError):
                        gw_bird.save_and_apply_bird_schedule({"schedule_dom": 31})

                    # Timer run must not mutate Tier 1 bird-routes.json
                    cfg_before = cfg_p.read_text(encoding="utf-8")
                    sync_res = gw_bird.run_scheduled_bird_route_sync()
                    self.assertTrue(sync_res["ok"])
                    self.assertEqual(cfg_p.read_text(encoding="utf-8"), cfg_before)
                    last_data = json.loads(last_p.read_text(encoding="utf-8"))
                    self.assertEqual(last_data["trigger"], "timer")

                    # Disabling removes RAM drop-in
                    s_off = gw_bird.save_and_apply_bird_schedule({"schedule_enabled": False})
                    self.assertTrue(s_off["ok"])
                    self.assertFalse(dropin_p.is_file())

        # 5. Static units & manifest persistence check
        manifest = json.loads((REPO_ROOT / "config/includes.chroot/etc/appliance/persist.manifest").read_text(encoding="utf-8"))
        self.assertIn("etc/appliance/bird-routes.json", manifest["tier1_paths"])
        timer_unit = (REPO_ROOT / "config/includes.chroot/etc/systemd/system/appliance-bird-routes.timer").read_text(encoding="utf-8")
        self.assertIn("Persistent=false", timer_unit)
        reconcile_sh = (SBIN_DIR / "appliance-reconcile-autostart.sh").read_text(encoding="utf-8")
        self.assertIn("apply_bird_route_schedule", reconcile_sh)
        self.assertIn("reconcile_sub_sync_timer", reconcile_sh)

    def test_ss_share_auto_appliance_fw_and_sub_schedule(self):
        import subprocess
        with tempfile.TemporaryDirectory() as td:
            ss_conf = Path(td) / "ss-share.json"
            with mock.patch.object(fw_rules, "SS_SHARE_CONF", ss_conf):
                fw_cfg = fw_rules.default_fw_config()
                # Disabled / missing -> no ss_share_in
                nft_off = fw_nft.render_nftables_conf(fw_cfg)
                self.assertNotIn("ss_share_in", nft_off)
                self.assertNotIn("ss-share-tcp", nft_off)

                # Enabled on 0.0.0.0:8388 TCP+UDP -> both rules & counter injected into appliance_fw
                ss_conf.write_text(json.dumps({"enabled": True, "listen": "0.0.0.0", "port": 8388, "udp": True}), encoding="utf-8")
                nft_on = fw_nft.render_nftables_conf(fw_cfg)
                self.assertIn("counter ss_share_in {}", nft_on)
                self.assertIn('tcp dport 8388 counter name ss_share_in accept comment "ss-share-tcp"', nft_on)
                self.assertIn('udp dport 8388 counter name ss_share_in accept comment "ss-share-udp"', nft_on)
                builtins = fw_rules.get_system_builtin_rules(fw_cfg)
                self.assertTrue(any(r.get("counter") == "ss_share_in" and r.get("dport") == "8388" for r in builtins))

                # Scoped listen IP + TCP only
                ss_conf.write_text(json.dumps({"enabled": True, "listen": "172.16.0.148", "port": 9443, "udp": False}), encoding="utf-8")
                nft_tcp = fw_nft.render_nftables_conf(fw_cfg)
                self.assertIn('ip daddr 172.16.0.148 tcp dport 9443 counter name ss_share_in accept comment "ss-share-tcp"', nft_tcp)
                self.assertNotIn("ss-share-udp", nft_tcp)

            # Subscription update_schedule + RAM-only appliance-sub-sync.timer reconciliation
            sb_prof = Path(td) / "sb-profile.json"
            mr_prof = Path(td) / "mr-profile.json"
            sub_dropin = Path(td) / "run-systemd" / "appliance-sub-sync.timer.d" / "override.conf"
            fake_sub = {"format": "uri", "outbounds": [{"type": "shadowsocks", "tag": "HK-1", "server": "1.2.3.4", "server_port": 443, "method": "aes-128-gcm", "password": "pw"}], "warnings": []}
            with mock.patch.object(gw_profile, "PROFILE_CONF", sb_prof), \
                 mock.patch.object(gw_profile, "MIRAGE_PROFILE_CONF", mr_prof), \
                 mock.patch.object(gw_subs, "SUB_SYNC_TIMER_DROPIN", sub_dropin), \
                 mock.patch.object(gw_subs.sb_nodes, "fetch_and_parse_subscription", return_value=fake_sub), \
                 mock.patch.object(gw_common, "_run", return_value=subprocess.CompletedProcess([], 0, "", "")):
                r1 = gw_subs.sync_subscription(name="Main", url="https://example.com/sub", engine="sing-box", update_schedule="weekly")
                self.assertEqual(r1["subscription"]["update_schedule"], "weekly")
                self.assertTrue(sub_dropin.is_file())
                self.assertIn("Persistent=false", sub_dropin.read_text(encoding="utf-8"))
                # Re-syncing without passing update_schedule preserves "weekly"
                r2 = gw_subs.sync_subscription(sub_id=r1["subscription"]["id"], engine="sing-box")
                self.assertEqual(r2["subscription"]["update_schedule"], "weekly")
                # Deleting subscription cleans up RAM timer drop-in
                gw_subs.delete_subscription(r1["subscription"]["id"], engine="sing-box")
                self.assertFalse(sub_dropin.is_file())

    def test_round1_security_and_regression_fixes(self):
        import socket
        import subprocess
        import threading
        import pty_ws

        # 1. net_diag_mgr: reject CLI flag injection in BPF filter & insert `--`
        for bad_bpf in ("-w /tmp/x", "-G 1 -z /bin/sh", "tcp port 80 -r /etc/passwd", "--"):
            with self.assertRaises(ValueError):
                net_diag_mgr.validate_bpf_filter(bad_bpf)
        self.assertEqual(net_diag_mgr.validate_bpf_filter("tcp portrange 1000-2000"), ["tcp", "portrange", "1000-2000"])
        captured_cmds = []
        with tempfile.TemporaryDirectory() as td:
            pcap_p = Path(td) / "cap.pcap"
            def _fake_popen(cmd, **_kw):
                captured_cmds.append(cmd)
                pcap_p.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
                m = mock.MagicMock()
                m.communicate.return_value = ("", "")
                m.returncode = 0
                return m
            with mock.patch.object(net_diag_mgr, "PCAP_PATH", pcap_p), \
                 mock.patch.object(net_diag_mgr.shutil, "which", return_value="/usr/bin/tcpdump"), \
                 mock.patch("subprocess.Popen", side_effect=_fake_popen):
                net_diag_mgr.run_bounded_tcpdump(iface="any", bpf_filter="tcp port 443", duration=2, max_packets=5)
        self.assertIn("--", captured_cmds[0])
        self.assertEqual(captured_cmds[0][-4:], ["--", "tcp", "port", "443"])

        # 2. wg_*/fw_* modules: WG config injection rejected + table 200 reserved + policy routing rollback + set sync
        with tempfile.TemporaryDirectory() as td:
            wg_json = Path(td) / "wireguard.json"
            wg_dir = Path(td) / "wireguard"
            auto_json = Path(td) / "autostart.json"
            with mock.patch.object(wg_core, "WG_JSON", wg_json), \
                 mock.patch.object(wg_core, "WG_DIR", wg_dir), \
                 mock.patch.object(persistence_mgr, "AUTOSTART_JSON", auto_json), \
                 mock.patch.object(wg_core, "derive_wg_pubkey", return_value="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="):
                for bad_patch in (
                    {"fwmark": "0xca6c\nPostUp = id"},
                    {"dns": "1.1.1.1\nPostUp = id"},
                    {"peers": [{"public_key": "not-a-wg-key", "allowed_ips": "10.0.0.2/32"}]},
                    {"peers": [{"public_key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=", "allowed_ips": "10.0.0.2/32", "endpoint": "1.2.3.4:51820\nPostUp=id"}]},
                ):
                    base = {"name": "wg0", "address": "10.10.0.2/24", "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "bring_up": False}
                    base.update(bad_patch)
                    with self.assertRaises(ValueError):
                        wg_core.upsert_wg_interface(base)

        with self.assertRaises(ValueError):
            fw_routing._validate_pr_rule({"family": "4", "priority": 100, "table": 200, "fwmark": "0x1"})
        with self.assertRaises(ValueError):
            fw_routing._validate_pr_route({"family": "4", "table": 200, "route_type": "local", "dst": "default"})

        with tempfile.TemporaryDirectory() as td:
            fw_j = Path(td) / "firewall.json"
            nft_c = Path(td) / "nftables.conf"
            init_cfg = fw_rules.default_fw_config()
            init_cfg["sets"] = [{"name": "blocklist", "type": "ipv4_addr", "flags": [], "elements": ["1.1.1.1"]}]
            init_cfg["policy_routing"] = {
                "rules": [{"family": "4", "priority": 100, "fwmark": "0x64", "table": 100, "enabled": True}],
                "routes": [{"family": "4", "table": 100, "route_type": "local", "dst": "default", "dev": "lo", "enabled": True}],
            }
            fw_j.write_text(json.dumps(init_cfg), encoding="utf-8")
            with mock.patch.object(fw_nft, "FW_JSON", fw_j), \
                 mock.patch.object(fw_nft, "NFT_CONF", nft_c), \
                 mock.patch.object(wg_common, "APP_CONF_DIR", Path(td)), \
                 mock.patch.object(wg_common, "_run", return_value=subprocess.CompletedProcess([], 0, "", "")):
                fw_nft.mutate_live_set_element("blocklist", "2.2.2.2", action="add")
                self.assertIn("2.2.2.2", nft_c.read_text(encoding="utf-8"))

            # sync_ss_share_firewall preserves active 60s rollback timer
            dummy_timer = threading.Timer(60.0, lambda: None)
            with mock.patch.object(fw_nft, "FW_JSON", fw_j), \
                 mock.patch.object(fw_nft, "NFT_CONF", nft_c), \
                 mock.patch.object(wg_common, "APP_CONF_DIR", Path(td)), \
                 mock.patch.object(fw_rollback, "SYSCTL_FWD", Path(td) / "99-fwd.conf"), \
                 mock.patch.object(wg_common, "_run", return_value=subprocess.CompletedProcess([], 0, "", "")), \
                 mock.patch.dict(fw_rollback._FW_ROLLBACK_STATE, {"pending": True, "deadline": 999999.0, "timer": dummy_timer, "prev_nft": "x", "prev_json": "y"}):
                fw_rules.sync_ss_share_firewall()
                self.assertTrue(fw_rollback._FW_ROLLBACK_STATE["pending"])
                self.assertIs(fw_rollback._FW_ROLLBACK_STATE["timer"], dummy_timer)

            # apply_policy_routing_config restores prev_pr when a new route fails
            ran_cmds = []
            def _pr_run(cmd, **_kw):
                ran_cmds.append(cmd)
                if "replace" in cmd and "192.0.2.99" in cmd:
                    return subprocess.CompletedProcess(cmd, 1, "", "Nexthop has invalid gateway")
                return subprocess.CompletedProcess(cmd, 0, "", "")
            with mock.patch.object(fw_nft, "FW_JSON", fw_j), \
                 mock.patch.object(wg_common, "_run", side_effect=_pr_run):
                with self.assertRaises(RuntimeError):
                    fw_routing.apply_policy_routing_config({
                        "rules": [{"family": "4", "priority": 100, "fwmark": "0x64", "table": 101, "enabled": True}],
                        "routes": [{"family": "4", "table": 101, "route_type": "unicast", "dst": "default", "via": "192.0.2.99", "enabled": True}],
                    })
                self.assertTrue(any("replace" in c and "table" in c and "100" in c for c in ran_cmds))

        # 3. sb_* codec: Mirage resolver dedup + __reject__/__drop__ -> block + 1.14 remote_server URL + hex default_mark + detour dedup
        prof_mr = sb_profile.default_mirage_profile()
        prof_mr["nodes"] = [{"type": "mirage", "tag": "HK-M", "server": "1.2.3.4", "server_port": 443, "password": "pw", "camouflage_host": "www.apple.com"}]
        prof_mr["route"]["rules"] = [
            {"kind": "route", "domain_suffix": ["ads.example.com"], "outbound": "__reject__", "enabled": True},
            {"kind": "route", "domain_suffix": ["drop.example.com"], "outbound": "__drop__", "enabled": True},
        ]
        prof_mr["route"]["final"] = "__reject__"
        mr_cfg, _ = sb_compile.compile_to_mirage(prof_mr)
        res_tags = [r["tag"] for r in mr_cfg["advanced_dns"]["resolvers"]]
        self.assertEqual(len(res_tags), len(set(res_tags)))
        self.assertEqual(res_tags, ["direct", "direct-2", "remote"])
        self.assertTrue(all(r["outbound"] == "block" for r in mr_cfg["routing"]["rules"]))
        self.assertEqual(mr_cfg["routing"]["default_outbound"], "block")

        prof_sb = sb_profile.default_gateway_profile("sing-box")
        prof_sb["dns"]["remote_server"] = "https://1.1.1.1:8443/custom-dns"
        prof_sb["route"]["default_mark"] = "0x200"
        sb_cfg, _ = sb_compile.compile_to_singbox(prof_sb, version_str="sing-box version 1.14.4")
        rem_srv = next(s for s in sb_cfg["dns"]["servers"] if s["tag"] == "dns-remote")
        self.assertEqual(rem_srv["server"], "1.1.1.1")
        self.assertEqual(rem_srv["server_port"], 8443)
        self.assertEqual(rem_srv["path"], "/custom-dns")
        self.assertEqual(sb_cfg["route"]["default_mark"], 0x200)

        parsed_dup = sb_nodes.parse_nodes_payload(
            "ss://YWVzLTEyOC1nY206cGFzcw@1.1.1.1:443?plugin=shadow-tls%3Bhost%3Dcdn1.com%3Bpassword%3Dp1#HK\n"
            "ss://YWVzLTEyOC1nY206cGFzcw@2.2.2.2:443?plugin=shadow-tls%3Bhost%3Dcdn2.com%3Bpassword%3Dp2#HK\n"
        )
        obs = {o["tag"]: o for o in parsed_dup["outbounds"]}
        self.assertEqual(obs["HK"]["detour"], "HK-stls")
        self.assertEqual(obs["HK-2"]["detour"], "HK-stls-2")

        # 4. gw_* gateway modules: SS share mirage-rs no double-count, sync_subscription post-fetch re-read, switch_proxy_engine recompile
        with tempfile.TemporaryDirectory() as td:
            ss_path = Path(td) / "ss-share.json"
            mr_path = Path(td) / "mirage-rs" / "profile.json"
            ss_path.write_text(json.dumps({"enabled": True, "port": 8388, "method": "aes-128-gcm", "password": "pw"}), encoding="utf-8")
            fake_ss_tin = "Recv-Q Send-Q Local Peer\n0 0 10.0.0.1:8388 203.0.113.5:50000\n\t cubic wscale:7,6 mss:1448 bytes_sent:100 bytes_received:50\n"
            fake_mr_conns = {"connections": [{"inbound": "ss-share-in", "source": "203.0.113.5:50000", "upload": 300, "download": 700, "host": "example.com"}]}
            with mock.patch.object(gw_ssshare, "SS_SHARE_CONF", ss_path), \
                 mock.patch.object(gw_profile, "MIRAGE_PROFILE_CONF", mr_path), \
                 mock.patch.object(gw_ssshare.metrics_logs_mgr, "read_proxy_status", return_value={"running": True, "active_engine": "mirage-rs"}), \
                 mock.patch.object(gw_ssshare, "detect_direct_public_ip", return_value={"ip": "203.0.113.1", "source": "mock"}), \
                 mock.patch.object(gw_common, "_run", return_value=subprocess.CompletedProcess([], 0, fake_ss_tin, "")), \
                 mock.patch.object(gw_telemetry, "_http_json", return_value=fake_mr_conns):
                ov = gw_ssshare.get_ss_share_overview()
            cli = next(c for c in ov["clients"] if c["ip"] == "203.0.113.5")
            self.assertEqual(cli["active_conns"], 1)
            self.assertEqual(cli["upload"], 300)
            self.assertEqual(cli["download"], 700)

        with tempfile.TemporaryDirectory() as td:
            sb_prof = Path(td) / "profile.json"
            sb_conf = Path(td) / "sing-box" / "config.json"
            mr_prof = Path(td) / "mirage-rs" / "profile.json"
            sub_drop = Path(td) / "sub.conf"
            p0 = sb_profile.default_gateway_profile("sing-box")
            p0["nodes"] = [{"type": "shadowsocks", "tag": "Manual-Node", "server": "9.9.9.9", "server_port": 443, "method": "aes-128-gcm", "password": "pw"}]
            sb_prof.parent.mkdir(parents=True, exist_ok=True)
            sb_prof.write_text(json.dumps(p0), encoding="utf-8")

            def _fetch_and_mutate_concurrent(_url):
                cur = json.loads(sb_prof.read_text(encoding="utf-8"))
                cur["nodes"].append({"type": "shadowsocks", "tag": "Concurrent-Edit", "server": "8.8.8.8", "server_port": 443, "method": "aes-128-gcm", "password": "pw"})
                sb_prof.write_text(json.dumps(cur), encoding="utf-8")
                return {"format": "uri", "outbounds": [{"type": "shadowsocks", "tag": "Sub-Node", "server": "1.2.3.4", "server_port": 443, "method": "aes-128-gcm", "password": "pw"}], "warnings": []}

            with mock.patch.object(gw_profile, "PROFILE_CONF", sb_prof), \
                 mock.patch.object(gw_profile, "MIRAGE_PROFILE_CONF", mr_prof), \
                 mock.patch.object(gw_proxy, "SINGBOX_CONF", sb_conf), \
                 mock.patch.object(gw_subs, "SUB_SYNC_TIMER_DROPIN", sub_drop), \
                 mock.patch.object(gw_subs.sb_nodes, "fetch_and_parse_subscription", side_effect=_fetch_and_mutate_concurrent), \
                 mock.patch.object(gw_common, "_run", return_value=subprocess.CompletedProcess([], 0, "", "")):
                r_sub = gw_subs.sync_subscription(name="S1", url="https://example.com/s", engine="sing-box", reconcile_timer=False)
                tags_after = {n["tag"] for n in r_sub["profile"]["nodes"]}
                self.assertEqual(tags_after, {"Manual-Node", "Concurrent-Edit", "Sub-Node"})

                # switch_proxy_engine("sing-box-ebpf") recompiles SINGBOX_CONF with listen="0.0.0.0"
                with mock.patch.object(gw_proxy, "check_proxy_config", return_value={"ok": True}), \
                     mock.patch.object(gw_ssshare, "sync_ss_blacklist_nft", return_value={"ok": True}), \
                     mock.patch.object(persistence_mgr, "APP_CONF_DIR", Path(td)), \
                     mock.patch.object(persistence_mgr, "AUTOSTART_JSON", Path(td) / "autostart.json"):
                    gw_proxy.switch_proxy_engine("sing-box-ebpf")
                compiled_doc = json.loads(sb_conf.read_text(encoding="utf-8"))
                tp_in = next(i for i in compiled_doc["inbounds"] if i["type"] == "tproxy")
                self.assertEqual(tp_in["listen"], "0.0.0.0")

        # 5. vm_mgr: commit_vm_async validates synchronously before returning
        with self.assertRaises(ValueError):
            vm_mgr.commit_vm_async("bad/name")
        with mock.patch.object(vm_mgr, "_run", return_value=subprocess.CompletedProcess([], 0, "<domain><name>vm1</name><devices></devices></domain>", "")):
            with self.assertRaises(ValueError):
                vm_mgr.commit_vm_async("vm1")

        # 6. persistence_mgr: empty .sha256 sidecar returns False instead of IndexError, and config_lock is re-entrant
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "state.tar.gz"
            s = Path(td) / "state.tar.gz.sha256"
            f.write_bytes(b"abc")
            s.write_text("", encoding="utf-8")
            self.assertFalse(pm_boot._verify_file_sha256(f))
        with persistence_mgr.config_lock():
            with persistence_mgr.config_lock():
                pass

        # 7. pty_ws: non-blocking socket burst does not crash on BlockingIOError
        c_sock, s_sock = socket.socketpair()
        try:
            s_sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
            fake_handler = mock.MagicMock()
            fake_handler.headers = {"Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="}
            fake_handler.connection = s_sock
            c_sock.settimeout(2.0)

            def _client_drain():
                # Read 101 Switching Protocols + streamed frames until EOF/Close
                total = b""
                while len(total) < 65536:
                    try:
                        chunk = c_sock.recv(4096)
                        if not chunk:
                            break
                        total += chunk
                    except OSError:
                        break
                return total

            t_cli = threading.Thread(target=_client_drain, daemon=True)
            t_cli.start()
            with mock.patch.object(pty_ws, "build_command", return_value=["/bin/sh", "-c", "dd if=/dev/zero bs=4096 count=16 2>/dev/null | tr '\\0' 'A'"]):
                pty_ws.handle_pty_websocket(fake_handler, "host", "")
            t_cli.join(timeout=2.0)
        finally:
            c_sock.close()
            s_sock.close()

        # 8. appliance-web: malformed Content-Length and non-dict JSON body return 400 cleanly
        app_mod = _load_appliance_web()
        handler_cls = app_mod.make_handler(8080)
        with tempfile.TemporaryDirectory() as td:
            init_m = Path(td) / "initialized"
            init_m.write_text("initialized_at=now\n", encoding="utf-8")
            with mock.patch.object(app_mod, "INIT_MARKER", init_m):
                raw_req = b"POST /api/auth/login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n[]"
                h = handler_cls.__new__(handler_cls)
                h.rfile = io.BytesIO(raw_req.split(b"\r\n\r\n", 1)[1])
                h.wfile = io.BytesIO()
                h.path = "/api/auth/login"
                h.headers = {"Content-Type": "application/json", "Content-Length": "2"}
                h.request_version = "HTTP/1.1"
                h.requestline = "POST /api/auth/login HTTP/1.1"
                h.client_address = ("127.0.0.1", 12345)
                h.close_connection = True
                h.do_POST()
                out_resp = h.wfile.getvalue().decode("utf-8", errors="ignore")
                self.assertIn("400", out_resp.splitlines()[0])
                self.assertIn("JSON body must be an object", out_resp)

                # Pre-init headless access (no Setup PIN required over RFC1918 LAN) -> reaches Content-Length parser -> 400
                with mock.patch.object(app_mod, "INIT_MARKER", Path(td) / "missing"):
                    h2 = handler_cls.__new__(handler_cls)
                    h2.rfile = io.BytesIO(b"")
                    h2.wfile = io.BytesIO()
                    h2.path = "/api/backup/restore"
                    h2.headers = {"Content-Length": "abc"}
                    h2.request_version = "HTTP/1.1"
                    h2.requestline = "PUT /api/backup/restore HTTP/1.1"
                    h2.client_address = ("127.0.0.1", 12345)
                    h2.close_connection = True
                    h2.do_PUT()
                out_resp2 = h2.wfile.getvalue().decode("utf-8", errors="ignore")
                self.assertIn("400", out_resp2.splitlines()[0])
                self.assertIn("Invalid Content-Length", out_resp2)

                # Post-init unauthenticated access MUST return 401 (both backup restore and OTA upload)
                init_f = Path(td) / "initialized"
                init_f.write_text("ok\n", encoding="utf-8")
                with mock.patch.object(app_mod, "INIT_MARKER", init_f):
                    for protected_path in ("/api/backup/restore", "/api/ota/upload"):
                        h3 = handler_cls.__new__(handler_cls)
                        h3.rfile = io.BytesIO(b"")
                        h3.wfile = io.BytesIO()
                        h3.path = protected_path
                        h3.headers = {"Content-Length": "10"}
                        h3.request_version = "HTTP/1.1"
                        h3.requestline = f"PUT {protected_path} HTTP/1.1"
                        h3.client_address = ("127.0.0.1", 12345)
                        h3.close_connection = True
                        h3.do_PUT()
                        self.assertIn("401", h3.wfile.getvalue().decode("utf-8", errors="ignore").splitlines()[0])

                # Pre-init /api/ota/upload reaches Content-Length parser without 401/403
                with mock.patch.object(app_mod, "INIT_MARKER", Path(td) / "missing"):
                    h4 = handler_cls.__new__(handler_cls)
                    h4.rfile = io.BytesIO(b"")
                    h4.wfile = io.BytesIO()
                    h4.path = "/api/ota/upload"
                    h4.headers = {"Content-Length": "abc"}
                    h4.request_version = "HTTP/1.1"
                    h4.requestline = "PUT /api/ota/upload HTTP/1.1"
                    h4.client_address = ("127.0.0.1", 12345)
                    h4.close_connection = True
                    h4.do_PUT()
                self.assertIn("400", h4.wfile.getvalue().decode("utf-8", errors="ignore").splitlines()[0])

    def test_remote_backup_rsync_provider(self):
        import subprocess as _sp
        import remote_backup_mgr as rbm

        # 1. Provider registration & default config keys
        self.assertIn("rsync", rbm.VALID_PROVIDERS)
        d = rbm._default_config()
        for k in ("rsync_target", "rsync_ssh_port", "rsync_ssh_key", "rsync_compress"):
            self.assertIn(k, d)
        self.assertEqual(d["rsync_ssh_port"], 22)
        self.assertTrue(d["rsync_compress"])

        # 2. Target validation: accept legit forms, reject injection attempts
        ok_targets = [
            "rsync://backup.lan/kvm/",
            "rsync://backup.lan:873/kvm",
            "alice@nas.example.com::kvm/",
            "alice@nas.example.com:/volume1/backup/kvm/",
            "root@10.0.0.5:/backups",
        ]
        for t in ok_targets:
            self.assertEqual(rbm._validate_rsync_target(t), t)
        bad_targets = [
            "-eevil/host:/x",
            "user@host:/path; rm -rf /",
            "user@host:/path`id`",
            "user@host:/path$(id)",
            "user@host:/path|tee",
            "user@host:/pa th",
            "ftp://host/path",
            "rs://host/mod",
            "user@host::mod name",
            "",
        ]
        for t in bad_targets:
            with self.assertRaises(ValueError, msg=t):
                rbm._validate_rsync_target(t)

        # 3. ssh -e builder: TOFU + BatchMode, port & key; key path validation
        cfg = dict(d)
        cfg.update({"provider": "rsync", "rsync_target": "alice@nas::kvm/", "rsync_ssh_port": 2222,
                    "rsync_ssh_key": "/root/.ssh/id_ed25519", "rsync_compress": True})
        args = rbm._rsync_ssh_e_args(cfg)
        self.assertEqual(args[0], "-e")
        e = args[1]
        self.assertIn("BatchMode=yes", e)
        self.assertIn("StrictHostKeyChecking=accept-new", e)
        self.assertIn("-p 2222", e)
        self.assertIn("-i /root/.ssh/id_ed25519", e)
        with self.assertRaises(ValueError):
            rbm._rsync_ssh_e_args(dict(cfg, rsync_ssh_key="/root/.ssh/key; touch /tmp/pwned"))

        # 4. argv assembly: daemon targets get no ssh/compression flags
        cmd_d = rbm._rsync_cmd(dict(cfg, rsync_target="rsync://backup.lan/kvm/"), ["--list-only"])
        self.assertEqual(cmd_d[0], "rsync")
        self.assertIn("--list-only", cmd_d)
        self.assertNotIn("-e", cmd_d)
        self.assertNotIn("-z", cmd_d)
        cmd_s = rbm._rsync_cmd(cfg, ["--list-only"])
        self.assertIn("-z", cmd_s)
        self.assertIn("-e", cmd_s)
        cmd_nz = rbm._rsync_cmd(dict(cfg, rsync_compress=False), ["--list-only"])
        self.assertNotIn("-z", cmd_nz)

        # 5. list parsing: real rsync 3.x emits 5 columns with comma'd sizes;
        # legacy 7-column output must also parse (audit F-02)
        out = ("-rw-r--r--        12,345 2026-12-11 08:00:00 state-host-20260101.tar.gz\n"
               "-rw-r--r--           12345 2026-12-11 08:00:00 state-host-20251231.tar.gz\n"
               "drwxr-xr-x               0 2026-12-10 08:00:00 olddir/\n"
               "-rw-r--r--             999 2026-12-09 08:00:00 notes.txt\n"
               "-rw-r--r--             500 2026-12-08 08:00:00 .push-state.tar.gz\n"
               "-rw-r--r-- root root 12345 2026-12-07 08:00:00 state-host-20251207.tar.gz\n")
        items = rbm._parse_rsync_list(out)
        names = [i["name"] for i in items]
        self.assertEqual(names, ["state-host-20260101.tar.gz", "state-host-20251231.tar.gz", "state-host-20251207.tar.gz"])
        self.assertEqual(items[0]["size"], 12345)
        self.assertEqual(items[0]["last_modified"], "2026-12-11 08:00:00")
        self.assertNotIn("notes.txt", names)
        self.assertNotIn(".push-state.tar.gz", names)  # dotfiles excluded (audit F-02/F-18)

        # 5b. daemon target regex requires a non-empty module path (audit F-18)
        with self.assertRaises(ValueError):
            rbm._validate_rsync_target("rsync://backup.lan/")
        self.assertEqual(rbm._validate_rsync_target("rsync://backup.lan/kvm/"), "rsync://backup.lan/kvm/")

        # 5c. ssh -e carries ConnectTimeout (audit F-11)
        self.assertIn("ConnectTimeout=10", rbm._rsync_ssh_e_args(cfg)[1])

        # 6. test_remote_backup: daemon success, missing-dir tolerated, hard failure raises
        calls = []
        def fake_run_ok(cmd, timeout=15):
            calls.append(cmd)
            return _sp.CompletedProcess(cmd, 0, "", "")
        with mock.patch.object(rbm, "_run_rsync", side_effect=fake_run_ok):
            res = rbm.test_remote_backup({"provider": "rsync", "rsync_target": "rsync://backup.lan/kvm"})
            self.assertTrue(res["ok"])
            self.assertIn("--list-only", calls[-1])
            self.assertNotIn("-e", calls[-1])
            self.assertTrue(calls[-1][-1].endswith("/kvm/"))

        def fake_run_nodir(cmd, timeout=15):
            return _sp.CompletedProcess(cmd, 1, "", "rsync: change_dir \"/kvm\" failed: No such file or directory (2)\n")
        with mock.patch.object(rbm, "_run_rsync", side_effect=fake_run_nodir):
            res = rbm.test_remote_backup({"provider": "rsync", "rsync_target": "rsync://backup.lan/kvm"})
            self.assertTrue(res["ok"])
            self.assertEqual(res["status"], 404)

        def fake_run_fail(cmd, timeout=15):
            return _sp.CompletedProcess(cmd, 10, "", "rsync: connection unexpectedly closed\n")
        with mock.patch.object(rbm, "_run_rsync", side_effect=fake_run_fail):
            with self.assertRaises(RuntimeError):
                rbm.test_remote_backup({"provider": "rsync", "rsync_target": "rsync://backup.lan/kvm"})

        # 7. list_remote_backups parses saved config + mock output (5-column real format)
        listing_out = "-rw-r--r--         123 2026-12-11 08:00:00 state-host-20260101.tar.gz\n"
        def fake_list_run(cmd, timeout=15):
            self.assertIn("--list-only", cmd)
            return _sp.CompletedProcess(cmd, 0, listing_out, "")
        with tempfile.TemporaryDirectory() as td:
            rb_conf = Path(td) / "remote-backup.json"
            rb_conf.write_text(json.dumps({"enabled": True, "provider": "rsync", "rsync_target": "rsync://backup.lan/kvm/", "rsync_compress": False}), encoding="utf-8")
            with mock.patch.object(rbm, "REMOTE_BACKUP_CONF", rb_conf), \
                 mock.patch.object(rbm, "_run_rsync", side_effect=fake_list_run):
                listing = rbm.list_remote_backups()
                self.assertEqual(len(listing["items"]), 1)
                self.assertEqual(listing["items"][0]["name"], "state-host-20260101.tar.gz")
                # Successful rsync listing returns cleanly (no redundant warning message)
                self.assertNotIn("message", listing)
                self.assertNotIn("message_key", listing)

            # 7b. rsync remote directory not yet created -> structured i18n message
            def fake_list_missing(cmd, timeout=15):
                return _sp.CompletedProcess(cmd, 1, "", "rsync: change_dir \"/kvm\" failed: No such file or directory (2)\n")
            with tempfile.TemporaryDirectory() as td:
                rb_conf2 = Path(td) / "remote-backup.json"
                rb_conf2.write_text(json.dumps({"enabled": True, "provider": "rsync", "rsync_target": "rsync://backup.lan/kvm/", "rsync_compress": False}), encoding="utf-8")
                with mock.patch.object(rbm, "REMOTE_BACKUP_CONF", rb_conf2), \
                     mock.patch.object(rbm, "_run_rsync", side_effect=fake_list_missing):
                    listing2 = rbm.list_remote_backups()
                    self.assertTrue(listing2["ok"])
                    self.assertEqual(listing2["items"], [])
                    self.assertEqual(listing2["message_key"], "rb_list_dir_missing")
                    self.assertEqual(listing2["params"], {"target": "rsync://backup.lan/kvm/"})
                    self.assertIn("Remote directory not present yet", listing2["message"])

            # 7c. Custom HTTP storage does not support listing -> structured i18n message
            with tempfile.TemporaryDirectory() as td:
                rb_conf3 = Path(td) / "remote-backup.json"
                rb_conf3.write_text(json.dumps({"enabled": True, "provider": "http", "http_url": "https://backup.example.com/upload"}), encoding="utf-8")
                with mock.patch.object(rbm, "REMOTE_BACKUP_CONF", rb_conf3):
                    listing3 = rbm.list_remote_backups()
                    self.assertTrue(listing3["ok"])
                    self.assertEqual(listing3["provider"], "http")
                    self.assertEqual(listing3["items"], [])
                    self.assertEqual(listing3["message_key"], "rb_list_http_unsupported")
                    self.assertEqual(listing3["params"], {})
                    self.assertIn("does not support directory listing", listing3["message"])

        # 8. push_remote_backup: tmpfs staging, --mkpath, sidecar, cleanup
        with tempfile.TemporaryDirectory() as td:
            rb_conf = Path(td) / "remote-backup.json"
            rb_conf.write_text(json.dumps({"enabled": True, "provider": "rsync", "rsync_target": "alice@nas::kvm/backups", "rsync_compress": True}), encoding="utf-8")
            rb_last = Path(td) / "remote-backup-last.json"
            work = Path(td) / "rsync-work"
            push_calls = []
            def fake_push_run(cmd, timeout=15):
                push_calls.append(cmd)
                return _sp.CompletedProcess(cmd, 0, "", "")
            with mock.patch.object(rbm, "REMOTE_BACKUP_CONF", rb_conf), \
                 mock.patch.object(rbm, "REMOTE_BACKUP_LAST_FILE", rb_last), \
                 mock.patch.object(rbm, "RSYNC_WORK_DIR", work), \
                 mock.patch.object(rbm, "_run_rsync", side_effect=fake_push_run), \
                 mock.patch.object(persistence_mgr, "sync_credentials_shadow", return_value=None), \
                 mock.patch.object(persistence_mgr, "build_tar_bytes", return_value=(b"\x1f\x8bFAKE_TAR", "deadbeef" * 8, ["etc/hostname"])):
                res = rbm.push_remote_backup("manual")
                self.assertTrue(res["ok"])
                self.assertEqual(res["provider"], "rsync")
                self.assertTrue(res["remote_ref"].endswith(res["filename"]))
                self.assertTrue(res["remote_ref"].startswith("alice@nas::kvm/backups/"))
                self.assertGreaterEqual(len(push_calls), 2)
                self.assertIn("--mkpath", push_calls[0])
                self.assertEqual(push_calls[0][0], "rsync")
                self.assertIn("-e", push_calls[0])
                # Audit F-03: staged source must carry the REAL filename so the
                # remote object lands at remote_dir/filename (not .push-*)
                staged = Path(push_calls[0][-2])
                self.assertEqual(staged.name, res["filename"])
                self.assertFalse(staged.name.startswith("."))
                # tmp staging files cleaned up
                self.assertFalse(work.exists() and any(work.iterdir()))

        # 8b. restore_remote_backup: rsync:// URL target, bare filename, invalid
        # name rejection, --max-size guard (audit F-04/F-11)
        with tempfile.TemporaryDirectory() as td:
            rb_conf = Path(td) / "remote-backup.json"
            rb_conf.write_text(json.dumps({"enabled": True, "provider": "rsync", "rsync_target": "rsync://backup.lan/kvm/", "rsync_compress": False}), encoding="utf-8")
            restore_calls = []
            def fake_restore_run(cmd, timeout=15):
                restore_calls.append(cmd)
                Path(cmd[-1]).write_bytes(b"\x1f\x8bRESTORED")
                return _sp.CompletedProcess(cmd, 0, "", "")
            with mock.patch.object(rbm, "REMOTE_BACKUP_CONF", rb_conf), \
                 mock.patch.object(rbm, "RSYNC_WORK_DIR", Path(td) / "rsync-work"), \
                 mock.patch.object(rbm, "_run_rsync", side_effect=fake_restore_run), \
                 mock.patch.object(pm_backup_stream, "import_state_bytes", return_value={"ok": True, "device": "/dev/sda2", "file_count": 1}):
                raw = rbm.restore_remote_backup("state-host-20260101.tar.gz")
                self.assertTrue(raw["ok"])
                self.assertIn(f"--max-size={persistence_mgr.MAX_STATE_UPLOAD_BYTES}", restore_calls[0])
                # full rsync:// URL target must not crash (was AttributeError before F-04 fix)
                restore_calls.clear()
                raw2 = rbm.restore_remote_backup("rsync://backup.lan/kvm/state-host-20260101.tar.gz")
                self.assertTrue(raw2["ok"])
                self.assertIn("rsync://backup.lan/kvm/state-host-20260101.tar.gz", restore_calls[0])
            with mock.patch.object(rbm, "REMOTE_BACKUP_CONF", rb_conf):
                with self.assertRaises(ValueError):
                    rbm.restore_remote_backup("bad name; rm -rf /")
                with self.assertRaises(ValueError):
                    rbm.restore_remote_backup("")

        # 9. Pruning skipped for rsync (no remote delete API)
        cfg_r = dict(d, provider="rsync", filename_mode="timestamped", keep_count=3)
        self.assertEqual(rbm._prune_old_backups(cfg_r), 0)

        # 10. rsync packaged + UI wiring + i18n keys
        share = REPO_ROOT / "config/includes.chroot/usr/local/share/appliance-web"
        pkg = (REPO_ROOT / "config/package-lists/kvm-host.list.chroot").read_text(encoding="utf-8")
        self.assertIn("rsync", pkg.split())
        idx = (share / "index.html").read_text(encoding="utf-8")
        self.assertIn('value="rsync"', idx)
        self.assertIn('id="rbPaneRsync"', idx)
        js = read_frontend_js(share)
        self.assertIn("rsync_target:", js)
        self.assertIn("rbPaneRsync", js)
        i18n = (share / "i18n.js").read_text(encoding="utf-8")
        for k in ("rb_prov_rsync", "rb_rsync_target", "rb_rsync_ssh_port", "rb_rsync_ssh_key", "rb_rsync_compress", "rb_rsync_note", "rb_list_dir_missing", "rb_list_http_unsupported"):
            self.assertEqual(i18n.count(k + ":"), 2, f"i18n key {k} must exist in en+zh")
        # rb_list_dir_missing carries the {target} placeholder in BOTH locales
        import re
        m_zh = re.search(r"\bzh\s*:\s*\{", i18n)
        m_en = re.search(r"\ben\s*:\s*\{", i18n)
        self.assertTrue(m_en and m_zh)
        a, b = sorted([m_en.start(), m_zh.start()])
        en_sec, zh_sec = i18n[a:b], i18n[b:]
        self.assertRegex(re.search(r"rb_list_dir_missing:\s*\"([^\"]*)\"", en_sec).group(1), r"\{target\}")
        self.assertRegex(re.search(r"rb_list_dir_missing:\s*\"([^\"]*)\"", zh_sec).group(1), r"\{target\}")

    def test_rsync_list_parse_edges_and_restore_guards(self):
        # Audit V-08: persist the R-02/R-03 boundary regressions as unit tests.
        import subprocess as _sp
        import remote_backup_mgr as rbm

        # 1. list parsing: single space + ACL '+' + slash dates + mixed formats
        out = ("-rw-r--r-- 12,345,678,901 2026/12/11 08:00:00 state-big.tar.gz\n"
               "-rw-r--r--+ 12345 2026-12-10 08:00:00 state-acl.tar.gz\n"
               "-rw-r--r-- root root 999 2026-12-09 08:00:00 state-legacy.tar.gz\n")
        items = rbm._parse_rsync_list(out)
        self.assertEqual([i["name"] for i in items], ["state-big.tar.gz", "state-acl.tar.gz", "state-legacy.tar.gz"])
        self.assertEqual(items[0]["last_modified"], "2026-12-11 08:00:00", "slash date normalized to ISO (R-03)")
        self.assertEqual(items[0]["size"], 12345678901)

        # 2. target validation: empty module name and '..' traversal rejected
        for bad in ["rsync://host/", "user@host::", "user@host::/../etc", "rsync://h/../mod", "rsync://h/mod/../x", "rsync://h/-bad"]:
            with self.assertRaises(ValueError, msg=bad):
                rbm._validate_rsync_target(bad)

        # 3. filename regex rejects ".", "..", "-rf" (V-07)
        for bad in [".", "..", "-rf", ".hidden"]:
            self.assertIsNone(rbm.SAFE_FILENAME_RE.match(bad), bad)

        # 4. restore: SSH config + full rsync:// URL -> NO -z and NO -e in argv
        with tempfile.TemporaryDirectory() as td:
            rb_conf = Path(td) / "remote-backup.json"
            rb_conf.write_text(json.dumps({"enabled": True, "provider": "rsync", "rsync_target": "alice@nas::kvm/", "rsync_compress": True}), encoding="utf-8")
            calls = []
            def fake_run(cmd, timeout=15):
                calls.append(cmd)
                Path(cmd[-1]).write_bytes(b"\x1f\x8bRESTORED")
                return _sp.CompletedProcess(cmd, 0, "", "")
            with mock.patch.object(rbm, "REMOTE_BACKUP_CONF", rb_conf), \
                 mock.patch.object(rbm, "RSYNC_WORK_DIR", Path(td) / "work"), \
                 mock.patch.object(rbm, "_run_rsync", side_effect=fake_run), \
                 mock.patch.object(pm_backup_stream, "import_state_bytes", return_value={"ok": True, "device": "/dev/sda2", "file_count": 1}):
                rbm.restore_remote_backup("rsync://backup.lan/kvm/state-x.tar.gz")
                self.assertNotIn("-z", calls[0], "daemon restore must not compress via ssh flags")
                self.assertNotIn("-e", calls[0], "daemon restore must not use ssh -e")
                rbm.restore_remote_backup("state-y.tar.gz")
                self.assertIn("-z", calls[1])
                self.assertIn("-e", calls[1])
                # 5. rsync --max-size silent skip (rc=0, no file) -> explicit error
                calls.clear()
                def silent_run(cmd, timeout=15):
                    calls.append(cmd)
                    return _sp.CompletedProcess(cmd, 0, "", "")
                with mock.patch.object(rbm, "_run_rsync", side_effect=silent_run):
                    with self.assertRaises(ValueError) as ctx:
                        rbm.restore_remote_backup("state-z.tar.gz")
                    self.assertIn("empty", str(ctx.exception))
                # 6. dangerous names rejected before any transport
                for bad in [".", "..", "-rf"]:
                    with self.assertRaises(ValueError):
                        rbm.restore_remote_backup(bad)
                # 7. RSYNC_SSH_DIR is patchable (no host pollution) and 0700
                sshdir = Path(td) / "rsync-ssh"
                with mock.patch.object(rbm, "RSYNC_SSH_DIR", sshdir), \
                     mock.patch.object(rbm, "reconcile_remote_backup_timer", return_value={}):
                    rbm.save_remote_backup_config({"enabled": True, "provider": "rsync", "rsync_target": "alice@nas::kvm/"})
                self.assertTrue(sshdir.is_dir())
                self.assertEqual(sshdir.stat().st_mode & 0o777, 0o700)

    def test_china_apt_mirrors_and_remote_backup(self):
        import datetime as _dt
        import http.server
        import subprocess
        import threading
        import remote_backup_mgr

        # 1. Default Debian official APT mirror in auto/config, config/bootstrap, and hook
        #    (with DEBIAN_MIRROR_HOST override and runtime Web UI mirror switching)
        auto_cfg = (REPO_ROOT / "auto/config").read_text(encoding="utf-8")
        self.assertIn("DEBIAN_MIRROR_HOST:-deb.debian.org", auto_cfg)
        self.assertIn("--mirror-binary", auto_cfg)
        boot_cfg = (REPO_ROOT / "config/bootstrap").read_text(encoding="utf-8")
        self.assertIn("deb.debian.org/debian/", boot_cfg)
        self.assertIn("security.debian.org/debian-security/", boot_cfg)
        hook_path = REPO_ROOT / "config/hooks/live/0090-china-apt-mirror.hook.chroot"
        self.assertTrue(hook_path.is_file())
        hook_txt = hook_path.read_text(encoding="utf-8")
        self.assertIn("debian-security", hook_txt)
        self.assertNotIn("MIRROR_HOST=\"${DEBIAN_MIRROR_HOST:-mirrors.tuna.tsinghua.edu.cn}\"", hook_txt)

        # 2. Manifest parity includes remote-backup.json and devices.json
        manifest = json.loads((REPO_ROOT / "config/includes.chroot/etc/appliance/persist.manifest").read_text(encoding="utf-8"))
        self.assertIn("etc/appliance/remote-backup.json", manifest["tier1_paths"])
        self.assertIn("etc/appliance/devices.json", manifest["tier1_paths"])
        self.assertEqual(manifest, persistence_mgr.DEFAULT_MANIFEST)

        # 3. AWS SigV4 signing for Cloudflare R2 (region=auto)
        u, hdrs = remote_backup_mgr._sign_s3_v4(
            "PUT",
            "https://acct123.r2.cloudflarestorage.com",
            "kvm-backups",
            "debian-kvm/state-host.tar.gz",
            "AKIA_TEST",
            "SECRET_TEST",
            region="auto",
            body=b"payload",
            now_utc=_dt.datetime(2026, 12, 6, 3, 30, 0, tzinfo=_dt.timezone.utc),
        )
        self.assertEqual(u, "https://acct123.r2.cloudflarestorage.com/kvm-backups/debian-kvm/state-host.tar.gz")
        self.assertIn("AWS4-HMAC-SHA256 Credential=AKIA_TEST/20261206/auto/s3/aws4_request", hdrs["Authorization"])
        self.assertIn("SignedHeaders=host;x-amz-content-sha256;x-amz-date", hdrs["Authorization"])

        # 4. End-to-end local HTTP server testing WebDAV, S3/R2, Custom HTTP, secret masking, & RAM timer
        store = {}
        last_reqs = []

        class _MockStorage(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass
            def _read_body(self):
                n = int(self.headers.get("Content-Length") or 0)
                return self.rfile.read(n) if n > 0 else b""
            def do_PROPFIND(self):
                last_reqs.append(("PROPFIND", self.path, dict(self.headers)))
                if self.headers.get("Depth") == "0":
                    self.send_response(207); self.end_headers(); return
                rows = []
                for k, v in store.items():
                    if k.startswith("/dav/"):
                        rows.append(
                            f"<D:response><D:href>{k}</D:href><D:propstat><D:prop>"
                            f"<D:getcontentlength>{len(v)}</D:getcontentlength>"
                            f"<D:getlastmodified>Sun, 06 Dec 2026 03:30:00 GMT</D:getlastmodified>"
                            f"</D:prop></D:propstat></D:response>"
                        )
                xml = ('<?xml version="1.0"?><D:multistatus xmlns:D="DAV:">' + "".join(rows) + "</D:multistatus>").encode("utf-8")
                self.send_response(207); self.send_header("Content-Length", str(len(xml))); self.end_headers(); self.wfile.write(xml)
            def do_PUT(self):
                data = self._read_body()
                last_reqs.append(("PUT", self.path, dict(self.headers)))
                store[self.path] = data
                self.send_response(201); self.end_headers()
            def do_POST(self):
                data = self._read_body()
                last_reqs.append(("POST", self.path, dict(self.headers), data))
                store[self.path] = data
                self.send_response(200); self.end_headers()
            def do_GET(self):
                last_reqs.append(("GET", self.path, dict(self.headers)))
                if "?list-type=2" in self.path:
                    xml = (
                        '<?xml version="1.0"?><ListBucketResult>'
                        '<Contents><Key>debian-kvm/state-host-20261206.tar.gz</Key><Size>123</Size>'
                        '<LastModified>2026-12-06T03:30:00Z</LastModified></Contents>'
                        '</ListBucketResult>'
                    ).encode("utf-8")
                    self.send_response(200); self.send_header("Content-Length", str(len(xml))); self.end_headers(); self.wfile.write(xml)
                    return
                if self.path in store:
                    b = store[self.path]
                    self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
                else:
                    self.send_response(404); self.end_headers()
            def do_HEAD(self):
                last_reqs.append(("HEAD", self.path, dict(self.headers)))
                self.send_response(200); self.end_headers()
            def do_DELETE(self):
                store.pop(self.path, None)
                self.send_response(204); self.end_headers()

        srv = http.server.HTTPServer(("127.0.0.1", 0), _MockStorage)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                rb_conf = Path(td) / "remote-backup.json"
                rb_last = Path(td) / "remote-backup-last.json"
                rb_drop = Path(td) / "run-systemd" / "appliance-remote-backup.timer.d" / "override.conf"
                with mock.patch.object(remote_backup_mgr, "REMOTE_BACKUP_CONF", rb_conf), \
                     mock.patch.object(remote_backup_mgr, "REMOTE_BACKUP_LAST_FILE", rb_last), \
                     mock.patch.object(remote_backup_mgr, "REMOTE_TIMER_DROPIN", rb_drop), \
                     mock.patch.object(remote_backup_mgr, "_run", return_value=subprocess.CompletedProcess([], 0, "", "")), \
                     mock.patch.object(persistence_mgr, "sync_credentials_shadow", return_value=None), \
                     mock.patch.object(persistence_mgr, "build_tar_bytes", return_value=(b"\x1f\x8bFAKE_TAR", "deadbeef" * 8, ["etc/hostname"])):
                    # Save WebDAV config -> 0600 mode, masked in overview, secret preserved on blank update
                    res = remote_backup_mgr.save_remote_backup_config({
                        "enabled": True, "provider": "webdav", "schedule": "weekly",
                        "webdav_url": f"http://127.0.0.1:{port}/dav/",
                        "webdav_username": "alice", "webdav_password": "secret-pw",
                    })
                    self.assertTrue(res["ok"])
                    self.assertEqual(os.stat(rb_conf).st_mode & 0o777, 0o600)
                    self.assertEqual(res["config"]["webdav_password"], "")
                    self.assertTrue(res["config"]["has_secrets"]["webdav_password"])
                    self.assertTrue(rb_drop.is_file())
                    self.assertIn("Persistent=false", rb_drop.read_text(encoding="utf-8"))

                    # Blank password preserves saved secret
                    remote_backup_mgr.save_remote_backup_config({"webdav_password": "", "keep_count": 5})
                    self.assertEqual(remote_backup_mgr.load_remote_backup_config()["webdav_password"], "secret-pw")

                    # Test + Push + List WebDAV
                    t_res = remote_backup_mgr.test_remote_backup()
                    self.assertTrue(t_res["ok"])
                    p_res = remote_backup_mgr.push_remote_backup(trigger="manual")
                    self.assertTrue(p_res["ok"])
                    self.assertIn(f"/dav/{p_res['filename']}", store)
                    self.assertIn(f"/dav/{p_res['filename']}.sha256", store)
                    l_res = remote_backup_mgr.list_remote_backups()
                    self.assertEqual([x["name"] for x in l_res["items"]], [p_res["filename"]])

                    # Restore calls import_state_bytes with exact downloaded bytes
                    with mock.patch.object(pm_backup_stream, "import_state_bytes", return_value={"ok": True, "device": "/dev/sda2", "file_count": 1}) as imp_m:
                        r_res = remote_backup_mgr.restore_remote_backup(p_res["filename"])
                        self.assertTrue(r_res["ok"])
                        imp_m.assert_called_once_with(b"\x1f\x8bFAKE_TAR")

                    # S3 / Cloudflare R2 push + list
                    remote_backup_mgr.save_remote_backup_config({
                        "enabled": True, "provider": "s3", "schedule": "disabled",
                        "s3_endpoint": f"http://127.0.0.1:{port}",
                        "s3_bucket": "r2-bucket", "s3_region": "auto", "s3_prefix": "debian-kvm/",
                        "s3_access_key": "AK1", "s3_secret_key": "SK1",
                    })
                    self.assertFalse(rb_drop.is_file())
                    s3_p = remote_backup_mgr.push_remote_backup(trigger="timer")
                    self.assertTrue(s3_p["ok"])
                    self.assertIn(f"/r2-bucket/debian-kvm/{s3_p['filename']}", store)
                    s3_l = remote_backup_mgr.list_remote_backups()
                    self.assertEqual(s3_l["items"][0]["name"], "state-host-20261206.tar.gz")

                    # Custom HTTP POST multipart + Custom Header auth
                    remote_backup_mgr.save_remote_backup_config({
                        "enabled": True, "provider": "http",
                        "http_url": f"http://127.0.0.1:{port}/upload",
                        "http_method": "POST", "http_body_mode": "multipart", "http_field_name": "archive",
                        "http_auth_type": "header", "http_header_name": "X-API-Key", "http_header_value": "tok123",
                    })
                    h_p = remote_backup_mgr.push_remote_backup(trigger="manual")
                    self.assertTrue(h_p["ok"])
                    self.assertIn(b'name="archive"', store["/upload"])
                    self.assertIn(b"\x1f\x8bFAKE_TAR", store["/upload"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_batch1_hardening_persistence_vm_vfio_security_and_boot(self):
        import contextlib
        import gzip as _gzip
        import hashlib
        import time

        # 1. Deterministic Tier 2 cache tar.gz (identical SHA-256 across calls -> zero redundant USB writes)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "etc/bird").mkdir(parents=True)
            (root / "etc/bird/nchnroutes.conf").write_text("route 1.1.1.0/24 via 172.16.0.148;\n", encoding="utf-8")
            raw1, sha1, meta1 = persistence_mgr.build_tar_bytes("tier2", root_dir=root)
            time.sleep(0.05)
            raw2, sha2, meta2 = persistence_mgr.build_tar_bytes("tier2", root_dir=root)
            self.assertEqual(meta1["file_count"], 1)
            self.assertEqual(meta2["file_count"], 1)
            self.assertEqual(sha1, sha2)
            self.assertEqual(raw1, raw2)

            # 2. Tar member limit rejection in streaming validate_tar_bytes()
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as tf:
                for i in range(6):
                    ti = tarfile.TarInfo(f"etc/appliance/f{i}")
                    ti.size = 1
                    tf.addfile(ti, io.BytesIO(b"x"))
            with mock.patch.object(persistence_mgr, "MAX_TAR_MEMBERS", 3):
                with self.assertRaises(ValueError):
                    persistence_mgr.validate_tar_bytes(buf.getvalue())

            # 3. Degraded-boot overwrite guard + /v2/history/ rollback in save_state()
            usb = Path(td) / "usb"
            v2 = usb / "v2"
            v2.mkdir(parents=True)
            (root / "etc/appliance").mkdir(parents=True, exist_ok=True)
            (root / "etc/appliance/network.json").write_text('{"schema_version":2,"nics":[]}\n', encoding="utf-8")
            golden_raw, golden_sha, _ = persistence_mgr.build_tar_bytes("tier1", root_dir=root)
            (v2 / "state.tar.gz").write_bytes(golden_raw)
            (v2 / "state.tar.gz.sha256").write_text(f"{golden_sha}  state.tar.gz\n", encoding="utf-8")

            boot_st = Path(td) / "boot-status.json"
            boot_st.write_text('{"status":"blank","tier1_source":"none"}\n', encoding="utf-8")

            @contextlib.contextmanager
            def _fake_mount(mode="ro", device=""):
                yield usb, "/dev/fakeusb2"

            @contextlib.contextmanager
            def _fake_lock():
                yield

            (root / "etc/appliance/network.json").write_text('{"schema_version":2,"nics":[{"iface":"eth0"}]}\n', encoding="utf-8")
            new_raw, new_sha, _ = persistence_mgr.build_tar_bytes("tier1", root_dir=root)

            with mock.patch.object(persistence_mgr, "BOOT_STATUS_FILE", boot_st), \
                 mock.patch.object(persistence_mgr, "write_last_saved_snapshot", return_value=None), \
                 mock.patch.object(persistence_mgr, "find_persistence_device", return_value="/dev/fakeusb2"), \
                 mock.patch.object(persistence_mgr, "mount_persistence", side_effect=_fake_mount), \
                 mock.patch.object(persistence_mgr, "appliance_lock", side_effect=_fake_lock), \
                 mock.patch.object(persistence_mgr, "sync_credentials_shadow", return_value=True), \
                 mock.patch.object(persistence_mgr, "build_tar_bytes", side_effect=lambda tier="tier1", **kw: (new_raw, new_sha, {"file_count": 1})):
                with self.assertRaises(ValueError) as ctx:
                    persistence_mgr.save_state(force=False)
                self.assertIn("Refusing to overwrite", str(ctx.exception))

                # Force save succeeds and archives previous golden state to /v2/history/
                res = persistence_mgr.save_state(force=True)
                self.assertTrue(res["ok"])
                self.assertEqual((v2 / "state.tar.gz").read_bytes(), new_raw)
                hist = persistence_mgr.list_usb_history()
                self.assertEqual(len(hist["items"]), 1)
                snap_name = hist["items"][0]["name"]

                # Rollback restores previous golden snapshot cleanly
                rb = persistence_mgr.rollback_usb_history(snap_name)
                self.assertTrue(rb["ok"])
                self.assertEqual((v2 / "state.tar.gz").read_bytes(), golden_raw)

            # 4. Tier 3 .prev automatic fallback on corrupt primary image during boot hydration
            img_dir = v2 / "images"
            img_dir.mkdir(parents=True, exist_ok=True)
            good_img = b"ROUTEROS_CHR_VALID_IMAGE_DATA" * 16
            good_sha = hashlib.sha256(good_img).hexdigest()
            (img_dir / "chr.img").write_bytes(b"CORRUPTED_BYTES")
            (img_dir / "chr.img.sha256").write_text(f"{good_sha}  chr.img\n", encoding="utf-8")
            (img_dir / "chr.img.prev").write_bytes(good_img)
            (img_dir / "chr.img.prev.sha256").write_text(f"{good_sha}  chr.img.prev\n", encoding="utf-8")

            ram_vm = Path(td) / "run_vm"
            ram_vm.mkdir()
            with mock.patch.object(persistence_mgr, "RAM_VM_DIR", ram_vm), \
                 mock.patch.object(persistence_mgr, "find_persistence_device", return_value="/dev/fakeusb2"), \
                 mock.patch.object(persistence_mgr, "mount_persistence", side_effect=_fake_mount), \
                 mock.patch.object(persistence_mgr, "appliance_lock", side_effect=_fake_lock):
                hyd = pm_boot.hydrate_boot_tier2_tier3()
            self.assertIn("chr.img", hyd["images"])
            self.assertTrue(any(".prev" in w for w in hyd["warnings"]))
            self.assertEqual((ram_vm / "chr.img").read_bytes(), good_img)

        # 5. vm_mgr: paused VM resumes before ACPI shutdown + VFIO blocks USB/storage groups
        virsh_calls = []
        states = iter(["shut off", "shut off", "shut off"])

        def _fake_vm_run(cmd, timeout=60):
            virsh_calls.append(cmd)
            if cmd[:2] == ["virsh", "domstate"]:
                return mock.Mock(returncode=0, stdout=next(states, "shut off") + "\n", stderr="")
            return mock.Mock(returncode=0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as td:
            cstatus = Path(td) / "commit-status.json"
            with mock.patch.object(vm_mgr, "_run", side_effect=_fake_vm_run), \
                 mock.patch.object(vm_mgr, "COMMIT_STATUS_FILE", cstatus), \
                 mock.patch.object(persistence_mgr, "atomic_copy_to_usb", return_value={"ok": True}):
                res = vm_mgr._execute_commit_vm("chr", [Path("/run/vm/chr.img")], "paused", acpi_timeout=5)
            self.assertTrue(res["ok"])
            self.assertIn(["virsh", "resume", "chr"], virsh_calls)
            self.assertIn(["virsh", "shutdown", "chr"], virsh_calls)
            self.assertIn(["virsh", "start", "chr"], virsh_calls)
            self.assertTrue(cstatus.is_file())

        fake_iommu = {
            "iommu_enabled": True,
            "configured_vfio_bdfs": [],
            "groups": [{
                "group": "7",
                "viable": False,
                "group_has_active_nic": False,
                "group_has_protected_ctrl": True,
                "non_bridge_count": 2,
                "devices": [
                    {"bdf": "0000:00:15.0", "class": "0x0c0330", "risk": "critical"},
                    {"bdf": "0000:00:15.1", "class": "0x020000", "risk": "safe"},
                ],
            }],
        }
        with mock.patch.object(vm_mgr, "list_iommu_groups", return_value=fake_iommu):
            with self.assertRaises(ValueError) as vctx:
                vm_mgr.configure_vfio_binding(["0000:00:15.1"])
            self.assertIn("USB or storage controller", str(vctx.exception))

        # 6. appliance-web: version derived from /etc/appliance/version (single source of truth),
        #    Origin CSRF block, security headers, gzip + ETag 304
        app_mod = _load_appliance_web()
        ver_file = REPO_ROOT / "config/includes.chroot/etc/appliance/version"
        expected_ver = ver_file.read_text(encoding="utf-8").strip().lstrip("vV")
        with mock.patch.object(appinfo, "VERSION_FILE", ver_file):
            self.assertEqual(app_mod.get_appliance_version(), expected_ver)
        handler_cls = app_mod.make_handler(8080)

        # Cross-origin POST blocked with 403
        h_csrf = handler_cls.__new__(handler_cls)
        h_csrf.rfile = io.BytesIO(b"{}")
        h_csrf.wfile = io.BytesIO()
        h_csrf.path = "/api/save-config"
        h_csrf.headers = {"Host": "172.16.0.148:8080", "Origin": "https://evil.example", "Content-Length": "2"}
        h_csrf.request_version = "HTTP/1.1"
        h_csrf.requestline = "POST /api/save-config HTTP/1.1"
        h_csrf.client_address = ("127.0.0.1", 12345)
        h_csrf.close_connection = True
        h_csrf.do_POST()
        csrf_raw = h_csrf.wfile.getvalue().decode("utf-8", errors="ignore")
        self.assertIn("403", csrf_raw.splitlines()[0])
        self.assertIn("X-Frame-Options: DENY", csrf_raw)
        self.assertIn("X-Content-Type-Options: nosniff", csrf_raw)

        # Static gzip + ETag 304
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            (sd / "sample.js").write_text("console.log('hello');\n" * 60, encoding="utf-8")
            with mock.patch.object(app_mod, "STATIC_DIR", sd):
                h_gz = handler_cls.__new__(handler_cls)
                h_gz.rfile = io.BytesIO(b"")
                h_gz.wfile = io.BytesIO()
                h_gz.path = "/static/sample.js"
                h_gz.headers = {"Accept-Encoding": "gzip, deflate"}
                h_gz.request_version = "HTTP/1.1"
                h_gz.requestline = "GET /static/sample.js HTTP/1.1"
                h_gz.client_address = ("127.0.0.1", 12345)
                h_gz.close_connection = True
                h_gz._send_static("sample.js")
                raw_gz = h_gz.wfile.getvalue()
                hdr_part, body_part = raw_gz.split(b"\r\n\r\n", 1)
                hdr_txt = hdr_part.decode("utf-8")
                self.assertIn("200 OK", hdr_txt.splitlines()[0])
                self.assertIn("Content-Encoding: gzip", hdr_txt)
                self.assertIn("X-Frame-Options: DENY", hdr_txt)
                self.assertEqual(_gzip.decompress(body_part).decode("utf-8"), "console.log('hello');\n" * 60)
                etag_line = [ln for ln in hdr_txt.splitlines() if ln.lower().startswith("etag:")][0]
                etag_val = etag_line.split(":", 1)[1].strip()

                h_304 = handler_cls.__new__(handler_cls)
                h_304.rfile = io.BytesIO(b"")
                h_304.wfile = io.BytesIO()
                h_304.path = "/static/sample.js"
                h_304.headers = {"If-None-Match": etag_val}
                h_304.request_version = "HTTP/1.1"
                h_304.requestline = "GET /static/sample.js HTTP/1.1"
                h_304.client_address = ("127.0.0.1", 12345)
                h_304.close_connection = True
                h_304._send_static("sample.js")
                self.assertIn("304 Not Modified", h_304.wfile.getvalue().decode("utf-8").splitlines()[0])

        # 7. Default-drop baseline firewall, event-driven single-port 10.254.1.2 watcher, mDNS/LLMNR, watchdog, no eval
        nft_txt = (REPO_ROOT / "config/includes.chroot/etc/nftables.conf").read_text(encoding="utf-8")
        self.assertIn("policy drop;", nft_txt)
        self.assertIn("udp dport { 5353, 5355, 18899 }", nft_txt)
        self.assertIn("ip6 saddr fe80::/10 udp dport { 5353, 5355 }", nft_txt)
        self.assertEqual(fw_rules.default_fw_config()["input_policy"], "drop")
        fb_txt = (REPO_ROOT / "config/includes.chroot/usr/local/sbin/appliance-fallback-ip.sh").read_text(encoding="utf-8")
        self.assertIn("10.254.1.2/24", fb_txt)
        self.assertIn("ip monitor link address", fb_txt)
        self.assertNotIn("Name=br-lan", fb_txt)
        fb_svc = (REPO_ROOT / "config/includes.chroot/etc/systemd/system/appliance-fallback-ip.service").read_text(encoding="utf-8")
        self.assertIn("ConditionPathExists=!/etc/appliance/network.json", fb_svc)
        self.assertEqual((REPO_ROOT / "config/includes.chroot/etc/hostname").read_text(encoding="utf-8").strip(), "debian-kvm")
        mod_lines = [ln.strip() for ln in (REPO_ROOT / "config/includes.chroot/etc/modules-load.d/appliance.conf").read_text(encoding="utf-8").splitlines() if ln.strip() and not ln.strip().startswith("#")]
        self.assertEqual(mod_lines, ["nf_conntrack"])
        self.assertIn("RuntimeWatchdogSec=30s", (REPO_ROOT / "config/includes.chroot/etc/systemd/system.conf.d/10-watchdog.conf").read_text(encoding="utf-8"))
        self.assertIn("time-sync.target", (REPO_ROOT / "config/includes.chroot/etc/systemd/system/sing-box.service").read_text(encoding="utf-8"))
        self.assertNotIn("systemd-udev-settle", (REPO_ROOT / "config/includes.chroot/etc/systemd/system/appliance-vfio.service").read_text(encoding="utf-8"))
        self.assertNotIn("eval ", (REPO_ROOT / "config/includes.chroot/usr/local/sbin/appliance-proxy-tproxy").read_text(encoding="utf-8"))
        self.assertIn("-lt 20", (REPO_ROOT / "config/includes.chroot/etc/initramfs-tools/scripts/init-bottom/appliance-hydrate").read_text(encoding="utf-8"))

    def test_batch2_routeros_script_upstream_sha256_and_build_hook(self):
        import hashlib

        # 1. RouterOS v7 .rsc generator: lan-direct vs transit-symmetric
        r_lan = gw_bird.generate_routeros_bgp_script(
            mode="lan-direct",
            lan_ip="172.16.0.148",
            transit_ros_cidr="10.254.0.1/30",
            transit_host_ip="10.254.0.2",
            transit_iface="ether3",
            wan_iface="pppoe-out1",
        )
        self.assertTrue(r_lan["ok"])
        self.assertEqual(r_lan["filename"], "routeros-v7-bird-lan-direct.rsc")
        self.assertIn("set gw 172.16.0.148; set scope 30; set target-scope 10; accept;", r_lan["script"])
        self.assertIn("src-address=172.16.0.148/32 action=lookup-only-in-table table=direct-wan", r_lan["script"])
        self.assertIn("remote.address=10.254.0.2", r_lan["script"])
        self.assertIn("fasttrack-connection", r_lan["script"])

        r_tr = gw_bird.generate_routeros_bgp_script(
            mode="transit-symmetric",
            lan_ip="172.16.0.148",
            transit_ros_cidr="10.254.0.1/30",
            transit_host_ip="10.254.0.2",
        )
        self.assertEqual(r_tr["filename"], "routeros-v7-bird-transit-symmetric.rsc")
        self.assertIn("set gw 10.254.0.2; accept;", r_tr["script"])
        self.assertIn("src-address=10.254.0.2/32 action=lookup-only-in-table table=direct-wan", r_tr["script"])

        # 2. Upstream SHA-256 checksum verifier (pass and mismatch reject)
        with tempfile.TemporaryDirectory() as td:
            fp = Path(td) / "sing-box-1.14.4-linux-amd64.tar.gz"
            blob = b"TEST_BINARY_ARCHIVE_CONTENT" * 32
            fp.write_bytes(blob)
            good_sha = hashlib.sha256(blob).hexdigest()

            class _FakeResp:
                def __init__(self, txt):
                    self._b = txt.encode("utf-8")
                def __enter__(self):
                    return self
                def __exit__(self, *a):
                    return False
                def read(self, n=-1):
                    return self._b

            with mock.patch("urllib.request.urlopen", return_value=_FakeResp(f"{good_sha}  sing-box-1.14.4-linux-amd64.tar.gz\n")):
                got = gw_binaries._verify_upstream_sha256(fp, fp.name, "https://example.invalid/checksums.txt")
            self.assertEqual(got, good_sha)

            bad_sha = "0" * 64
            with mock.patch("urllib.request.urlopen", return_value=_FakeResp(f"{bad_sha}  sing-box-1.14.4-linux-amd64.tar.gz\n")):
                with self.assertRaises(ValueError):
                    gw_binaries._verify_upstream_sha256(fp, fp.name, "https://example.invalid/checksums.txt")

        # 3. Build-time eBPF + build-info.json hook and staged source present
        hook = REPO_ROOT / "config/hooks/live/0190-ebpf-buildinfo.hook.chroot"
        self.assertTrue(hook.is_file())
        htxt = hook.read_text(encoding="utf-8")
        self.assertIn("clang -O2 -g -target bpf", htxt)
        self.assertIn("/etc/appliance/build-info.json", htxt)
        self.assertTrue((REPO_ROOT / "config/includes.chroot/usr/local/share/appliance-ebpf/sb_tproxy.bpf.c").is_file())
        self.assertEqual(
            (REPO_ROOT / "src/ebpf/sb_tproxy.bpf.c").read_bytes(),
            (REPO_ROOT / "config/includes.chroot/usr/local/share/appliance-ebpf/sb_tproxy.bpf.c").read_bytes(),
        )

    def test_v47_unified_ab_ota_streaming_emmc_and_multiplatform(self):
        import contextlib
        import gzip as _gzip
        import hashlib
        import shutil
        import subprocess
        import ota_mgr

        # 1. Pure-Python 1024-byte grubenv codec matches grub-editenv
        ge_bytes = ota_mgr.render_grubenv({"active_slot": "a", "try_slot": "b", "boot_ok": "0"})
        self.assertEqual(len(ge_bytes), 1024)
        parsed_ge = ota_mgr.parse_grubenv(ge_bytes)
        self.assertEqual(parsed_ge, {"active_slot": "a", "try_slot": "b", "boot_ok": "0"})
        if shutil.which("grub-editenv"):
            with tempfile.TemporaryDirectory() as td:
                ge_file = Path(td) / "grubenv"
                ge_file.write_bytes(ge_bytes)
                r = subprocess.run(["grub-editenv", str(ge_file), "list"], text=True, capture_output=True)
                self.assertEqual(r.returncode, 0)
                self.assertIn("active_slot=a", r.stdout)
                self.assertIn("try_slot=b", r.stdout)
                self.assertIn("boot_ok=0", r.stdout)

        # 2. End-to-end streaming GPT + FAT32 extraction from a real gzipped unified disk image
        if shutil.which("sgdisk") and shutil.which("mkfs.vfat") and shutil.which("mmd") and shutil.which("mcopy"):
            with tempfile.TemporaryDirectory() as td:
                td_p = Path(td)
                disk = td_p / "test-unified.img"
                # 134 MiB raw GPT disk with P1 (1M BIOSBOOT) + P2 (130M FAT32 APPLIANCE).
                # NOTE: -s 4 (2 KiB clusters, like the production builder's 4 KiB family) so
                # the /slots/a directory never needs a second cluster — a split directory
                # cluster landing after the file data clusters breaks streaming extraction.
                disk.write_bytes(b"\x00" * (134 * 1024 * 1024))
                subprocess.run(["sgdisk", "-Z", str(disk)], check=True, capture_output=True)
                subprocess.run([
                    "sgdisk",
                    "-n", "1:2048:+1M", "-t", "1:ef02", "-c", "1:BIOSBOOT",
                    "-n", "2:4096:+130M", "-t", "2:ef00", "-c", "2:APPLIANCE",
                    str(disk),
                ], check=True, capture_output=True)

                p2_img = td_p / "p2.fat"
                p2_img.write_bytes(b"\x00" * (130 * 1024 * 1024))
                subprocess.run(["mkfs.vfat", "-F", "32", "-s", "4", "-S", "512", "-n", "APPLIANCE", str(p2_img)], check=True, capture_output=True)
                subprocess.run(["mmd", "-i", str(p2_img), "::/slots", "::/slots/a"], check=True, capture_output=True)

                payloads = {
                    "vmlinuz": b"FAKE_VMLINUZ_KERNEL_BYTES_" * 400,
                    "initrd.img": b"FAKE_INITRD_ZSTD_BYTES_" * 600,
                    "filesystem.squashfs": b"hsqs" + (b"SQUASHFS_DATA_BLOCK_" * 2000),
                    "slot.cfg": b'set slot_version="v4.7"\nset slot_kargs="boot=live toram"\n',
                    "build-info.json": b'{"version":"v4.7","kernel":"6.12.118+deb13-amd64","built_at":"2026-12-07T08:00:00Z"}\n',
                }
                manifest_lines = []
                for fname, blob in payloads.items():
                    fp = td_p / fname
                    fp.write_bytes(blob)
                    manifest_lines.append(f"{hashlib.sha256(blob).hexdigest()}  {fname}")
                (td_p / "manifest.sha256").write_text("\n".join(manifest_lines) + "\n", encoding="utf-8")

                # P1-1: sign the manifest with a throwaway Ed25519 test key and
                # embed the matching public key as the runtime trust anchor.
                test_key = td_p / "ota-test-key.pem"
                test_pub = td_p / "ota-test-pub.pem"
                subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(test_key)], check=True, capture_output=True)
                subprocess.run(["openssl", "pkey", "-in", str(test_key), "-pubout", "-out", str(test_pub)], check=True, capture_output=True)
                subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(test_key), "-rawin", "-in", str(td_p / "manifest.sha256"),
                                "-out", str(td_p / "manifest.sha256.sig")], check=True, capture_output=True)

                for fname in (*payloads.keys(), "manifest.sha256", "manifest.sha256.sig"):
                    subprocess.run(["mcopy", "-i", str(p2_img), str(td_p / fname), f"::/slots/a/{fname}"], check=True, capture_output=True)

                # Embed P2 FAT32 image at sector 4096 (2 MiB) into GPT disk image & gzip-compress
                with disk.open("r+b") as df:
                    df.seek(4096 * 512)
                    df.write(p2_img.read_bytes())
                gz_bytes = _gzip.compress(disk.read_bytes(), compresslevel=1)

                # Stream-extract into fresh destination dir and verify exact byte parity
                out_dir = td_p / "extracted_slot_b"
                with mock.patch.object(ota_mgr, "OTA_BUILTIN_PUBKEY_PATH", test_pub), \
                     mock.patch.object(ota_mgr, "OTA_PUBKEY_PATH", test_pub):
                    res = ota_mgr.extract_slot_a_from_unified_stream(io.BytesIO(gz_bytes), out_dir, total_bytes=len(gz_bytes))
                self.assertTrue(res["ok"])
                self.assertEqual(res["version"], "v4.7")
                self.assertEqual(res["kernel"], "6.12.118+deb13-amd64")
                for fname, blob in payloads.items():
                    self.assertEqual((out_dir / fname).read_bytes(), blob)

                # Full OTA lifecycle: install -> status -> confirm -> switch
                boot_mnt = td_p / "boot_mnt"
                (boot_mnt / "boot/grub").mkdir(parents=True)
                (boot_mnt / "slots/a").mkdir(parents=True)
                (boot_mnt / "slots/b").mkdir(parents=True)
                (boot_mnt / "boot/grub/grubenv").write_bytes(ota_mgr.render_grubenv({"active_slot": "a", "try_slot": "", "boot_ok": "1"}))
                for fname in (*payloads.keys(), "manifest.sha256", "manifest.sha256.sig"):
                    shutil.copy2(td_p / fname, boot_mnt / "slots/a" / fname)

                @contextlib.contextmanager
                def _fake_boot_mount(mode="ro", device=""):
                    yield boot_mnt, "/dev/mmcblk0p2"

                @contextlib.contextmanager
                def _fake_lock():
                    yield

                with mock.patch.object(ota_mgr, "find_boot_device", return_value="/dev/mmcblk0p2"), \
                     mock.patch.object(ota_mgr, "get_running_slot", return_value="a"), \
                     mock.patch.object(ota_mgr, "mount_boot_partition", side_effect=_fake_boot_mount), \
                     mock.patch.object(ota_mgr.persistence_mgr, "appliance_lock", side_effect=_fake_lock), \
                     mock.patch.object(ota_mgr, "OTA_STATUS_FILE", td_p / "ota-status.json"), \
                     mock.patch.object(ota_mgr, "OTA_BUILTIN_PUBKEY_PATH", test_pub), \
                     mock.patch.object(ota_mgr, "OTA_PUBKEY_PATH", test_pub):
                    st_res = ota_mgr.install_ota_from_stream(io.BytesIO(gz_bytes), total_bytes=len(gz_bytes), source_label="test.img.gz")
                    self.assertTrue(st_res["ok"])
                    self.assertEqual(st_res["target_slot"], "b")
                    ge_after = ota_mgr.parse_grubenv((boot_mnt / "boot/grub/grubenv").read_bytes())
                    self.assertEqual(ge_after["try_slot"], "b")
                    self.assertEqual(ge_after["boot_ok"], "0")

                    # Verify running Slot A with Slot B staged -> pending_reboot=True, pending_confirm=False
                    st_after = ota_mgr.get_ota_status()
                    self.assertTrue(st_after["pending_reboot"])
                    self.assertFalse(st_after["pending_confirm"])
                    self.assertEqual(st_after["try_slot"], "b")
                    self.assertEqual(st_after["progress"]["phase"], "done")

                    # Simulate healthy boot on Slot B -> confirm_current_slot promotes B to active_slot
                    with mock.patch.object(ota_mgr, "get_running_slot", return_value="b"):
                        cf = ota_mgr.confirm_current_slot()
                        self.assertTrue(cf["changed"])
                        self.assertEqual(cf["active_slot"], "b")
                        ge_conf = ota_mgr.parse_grubenv((boot_mnt / "boot/grub/grubenv").read_bytes())
                        self.assertEqual(ge_conf["active_slot"], "b")
                        self.assertEqual(ge_conf["try_slot"], "")
                        self.assertEqual(ge_conf["boot_ok"], "1")

                        # Switch back to standby Slot A
                        sw = ota_mgr.switch_to_standby_slot("a")
                        self.assertEqual(sw["target_slot"], "a")
                        ge_sw = ota_mgr.parse_grubenv((boot_mnt / "boot/grub/grubenv").read_bytes())
                        self.assertEqual(ge_sw["try_slot"], "a")
                        self.assertEqual(ge_sw["boot_ok"], "0")

        # 3. eMMC + NVMe + Intel/AMD + 2048 MiB P2 + auto-grow verification
        init_mods = (REPO_ROOT / "config/includes.chroot/etc/initramfs-tools/modules").read_text(encoding="utf-8")
        for m in ("mmc_core", "mmc_block", "sdhci_pci", "sdhci_acpi", "nvme", "vfat"):
            self.assertIn(m, init_mods)
        hyd_txt = (REPO_ROOT / "config/includes.chroot/etc/initramfs-tools/scripts/init-bottom/appliance-hydrate").read_text(encoding="utf-8")
        self.assertIn("mmc_block", hyd_txt)
        self.assertIn("sdhci_pci", hyd_txt)
        grow_txt = (REPO_ROOT / "config/includes.chroot/usr/local/sbin/appliance-grow-persistence.sh").read_text(encoding="utf-8")
        self.assertIn("sfdisk --relocate gpt-bak-std", grow_txt)
        self.assertIn("resize2fs", grow_txt)
        bimg_txt = (REPO_ROOT / "tools/build-disk-image.sh").read_text(encoding="utf-8")
        self.assertIn('P2_SIZE_MIB="${P2_SIZE_MIB:-2048}"', bimg_txt)
        self.assertIn("set timeout=3", bimg_txt)
        self.assertIn("dosfstools", (REPO_ROOT / "config/package-lists/kvm-host.list.chroot").read_text(encoding="utf-8"))

    def test_v47_streaming_backup_bundle_with_vm_images(self):
        import contextlib
        import io
        import tarfile

        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "root"
            usb_mnt = Path(td) / "usb"
            ram_vm = Path(td) / "run_vm"
            (root / "etc/appliance").mkdir(parents=True)
            (root / "etc/appliance/network.json").write_text('{"schema_version":2}\n', encoding="utf-8")
            (root / "etc/hostname").write_text("my-kvm-box\n", encoding="utf-8")
            (usb_mnt / "v2/images").mkdir(parents=True)
            img_payload = b"QFI\xfb" + (b"\x42" * 4096)
            (usb_mnt / "v2/images/chr.qcow2").write_bytes(img_payload)
            ram_vm.mkdir(parents=True)

            @contextlib.contextmanager
            def _fake_mount(_mode="ro"):
                yield usb_mnt, "/dev/fakeusb3"

            @contextlib.contextmanager
            def _fake_lock():
                yield

            with mock.patch.object(persistence_mgr, "mount_persistence", side_effect=_fake_mount), \
                 mock.patch.object(persistence_mgr, "appliance_lock", side_effect=_fake_lock), \
                 mock.patch.object(persistence_mgr, "find_persistence_device", return_value="/dev/fakeusb3"), \
                 mock.patch.object(persistence_mgr, "RAM_VM_DIR", ram_vm), \
                 mock.patch.object(persistence_mgr, "MANIFEST_FILE", Path(td) / "no-manifest"):
                listed = pm_backup_stream.list_exportable_vm_images()
                self.assertEqual(listed["count"], 1)
                self.assertEqual(listed["images"][0]["name"], "chr.qcow2")
                self.assertEqual(listed["images"][0]["size"], len(img_payload))

                # 1. Stream full backup bundle (config + VM image)
                bundle_buf = io.BytesIO()
                meta = pm_backup_stream.stream_backup_export(bundle_buf, include_images=True, root_dir=root)
                self.assertTrue(meta["includes_images"])
                self.assertEqual(meta["image_count"], 1)
                bundle_bytes = bundle_buf.getvalue()

                # Verify bundle contains both Tier 1 config and v2/images/chr.qcow2
                with tarfile.open(fileobj=io.BytesIO(bundle_bytes), mode="r:gz") as tf:
                    names = tf.getnames()
                self.assertIn("etc/appliance/network.json", names)
                self.assertIn("v2/images/chr.qcow2", names)

                # 2. Import bundle onto a brand-new clean USB & verify separation (Tier 1 -> state.tar.gz, Tier 3 -> /v2/images + /run/vm)
                usb_new = Path(td) / "usb_new"
                (usb_new / "v2").mkdir(parents=True)
                ram_vm_new = Path(td) / "run_vm_new"
                ram_vm_new.mkdir(parents=True)

                @contextlib.contextmanager
                def _fake_mount_new(_mode="rw"):
                    yield usb_new, "/dev/newusb3"

                with mock.patch.object(persistence_mgr, "mount_persistence", side_effect=_fake_mount_new), \
                     mock.patch.object(persistence_mgr, "RAM_VM_DIR", ram_vm_new):
                    res = pm_backup_stream.import_backup_stream(io.BytesIO(bundle_bytes), len(bundle_bytes))
                    self.assertTrue(res["ok"])
                    self.assertEqual(res["image_count"], 1)
                    self.assertEqual(res["images"][0]["name"], "chr.qcow2")
                    # /v2/state.tar.gz must be pure Tier 1 config (no VM images inside)
                    state_raw = (usb_new / "v2/state.tar.gz").read_bytes()
                    with tarfile.open(fileobj=io.BytesIO(state_raw), mode="r:gz") as stf:
                        snames = stf.getnames()
                    self.assertIn("etc/appliance/network.json", snames)
                    self.assertNotIn("v2/images/chr.qcow2", snames)
                    # VM image restored cleanly to /v2/images/ + .sha256 + synced to /run/vm/
                    self.assertEqual((usb_new / "v2/images/chr.qcow2").read_bytes(), img_payload)
                    self.assertTrue((usb_new / "v2/images/chr.qcow2.sha256").is_file())
                    self.assertEqual((ram_vm_new / "chr.qcow2").read_bytes(), img_payload)

                    # 3. Reject nested/traversal image member inside a malicious archive
                    bad_buf = io.BytesIO()
                    with tarfile.open(fileobj=bad_buf, mode="w:gz") as btf:
                        ti = tarfile.TarInfo("v2/images/sub/evil.qcow2")
                        ti.size = 4
                        btf.addfile(ti, io.BytesIO(b"evil"))
                    bad_raw = bad_buf.getvalue()
                    with self.assertRaises(ValueError):
                        pm_backup_stream.import_backup_stream(io.BytesIO(bad_raw), len(bad_raw))

    def test_v472_multinic_bootstrap_bridge_antilockout_and_vfio(self):
        # 4-port blank-USB bootstrap br-lan: ONLY enp2s0 has cable (up), enp1s0/enp3s0/enp4s0 are down
        fake_live_1up = [
            {"name": "enp1s0", "kind": "physical", "bdf": "0000:01:00.0", "mac": "aa:00:00:00:00:01", "state": "down", "ipv4": [], "master": "br-lan"},
            {"name": "enp2s0", "kind": "physical", "bdf": "0000:02:00.0", "mac": "aa:00:00:00:00:02", "state": "up", "ipv4": [], "master": "br-lan"},
            {"name": "enp3s0", "kind": "physical", "bdf": "0000:03:00.0", "mac": "aa:00:00:00:00:03", "state": "down", "ipv4": [], "master": "br-lan"},
            {"name": "enp4s0", "kind": "physical", "bdf": "0000:04:00.0", "mac": "aa:00:00:00:00:04", "state": "down", "ipv4": [], "master": "br-lan"},
            {"name": "br-lan", "kind": "bridge", "state": "up", "ipv4": ["192.168.1.50/24", "10.254.1.2/24"], "ports": ["enp1s0", "enp2s0", "enp3s0", "enp4s0"]},
        ]

        # 1. _resolve_active_mgmt_nic & vm_mgr._active_session_netdevs protect ONLY the UP member (enp2s0)
        br_name, up_set = network_mgr._resolve_active_mgmt_nic(fake_live_1up, "192.168.1.50")
        self.assertEqual(br_name, "br-lan")
        self.assertEqual(up_set, {"enp2s0"})
        with mock.patch.object(network_mgr, "list_interfaces", return_value=fake_live_1up):
            self.assertEqual(vm_mgr._active_session_netdevs("192.168.1.50"), {"enp2s0"})

            # 2. Moving unplugged ports (enp1s0 -> macvtap-wan, enp3s0 -> vfio-passthrough, enp4s0 -> unassigned)
            # while keeping enp2s0 on br-lan (DHCP) MUST succeed
            cfg_ok = {
                "schema_version": 2,
                "bridges": [{"name": "br-lan", "mode": "dhcp", "stp": True}],
                "vlans": [],
                "nics": [
                    {"bdf": "0000:01:00.0", "iface": "enp1s0", "role": "macvtap-wan"},
                    {"bdf": "0000:02:00.0", "iface": "enp2s0", "role": "bridge-member", "bridge": "br-lan"},
                    {"bdf": "0000:03:00.0", "iface": "enp3s0", "role": "vfio-passthrough"},
                    {"bdf": "0000:04:00.0", "iface": "enp4s0", "role": "unassigned"},
                ],
            }
            norm = network_mgr.validate_and_normalize(cfg_ok, active_host_ip="192.168.1.50")
            self.assertEqual(norm["_bridge_ports"]["br-lan"], ["enp2s0"])

            # 3. Trying to strip the ONLY UP port (enp2s0) to macvtap-wan MUST still be blocked
            cfg_bad = {
                "schema_version": 2,
                "bridges": [{"name": "br-lan", "mode": "dhcp"}],
                "vlans": [],
                "nics": [
                    {"bdf": "0000:01:00.0", "iface": "enp1s0", "role": "bridge-member", "bridge": "br-lan"},
                    {"bdf": "0000:02:00.0", "iface": "enp2s0", "role": "macvtap-wan"},
                ],
            }
            with self.assertRaises(ValueError) as ctx_bad:
                network_mgr.validate_and_normalize(cfg_bad, active_host_ip="192.168.1.50")
            self.assertIn("Anti-Lockout Guard", str(ctx_bad.exception))

        # 4. Multi-UP-port bridge (both enp1s0 and enp2s0 plugged in): detaching enp1s0 while keeping enp2s0 MUST succeed,
        # while detaching BOTH UP ports MUST be blocked
        fake_live_2up = [dict(x, state="up") if x["name"] == "enp1s0" else dict(x) for x in fake_live_1up]
        with mock.patch.object(network_mgr, "list_interfaces", return_value=fake_live_2up):
            norm2 = network_mgr.validate_and_normalize(cfg_ok, active_host_ip="192.168.1.50")
            self.assertEqual(norm2["_bridge_ports"]["br-lan"], ["enp2s0"])
            cfg_strip_both = {
                "schema_version": 2,
                "bridges": [{"name": "br-lan", "mode": "dhcp"}],
                "vlans": [],
                "nics": [
                    {"bdf": "0000:01:00.0", "iface": "enp1s0", "role": "macvtap-wan"},
                    {"bdf": "0000:02:00.0", "iface": "enp2s0", "role": "unassigned"},
                    {"bdf": "0000:03:00.0", "iface": "enp3s0", "role": "bridge-member", "bridge": "br-lan"},
                ],
            }
            with self.assertRaises(ValueError) as ctx_both:
                network_mgr.validate_and_normalize(cfg_strip_both, active_host_ip="192.168.1.50")
            self.assertIn("Anti-Lockout Guard", str(ctx_both.exception))

    def test_v473_ssh_pubkey_manager_and_antilockout(self):
        import base64
        import struct

        app_mod = _load_appliance_web()
        # Construct a valid RFC 4253 ssh-ed25519 key blob (uint32 len + "ssh-ed25519" + uint32 32 + 32-byte pubkey)
        ktype = b"ssh-ed25519"
        pub32 = bytes(range(1, 33))
        blob = struct.pack(">I", len(ktype)) + ktype + struct.pack(">I", len(pub32)) + pub32
        valid_key = f"ssh-ed25519 {base64.b64encode(blob).decode('ascii')} admin@workstation"
        pub32_b = bytes(range(33, 65))
        blob_b = struct.pack(">I", len(ktype)) + ktype + struct.pack(">I", len(pub32_b)) + pub32_b
        valid_key_b = f"ssh-ed25519 {base64.b64encode(blob_b).decode('ascii')} phone@ios"

        with tempfile.TemporaryDirectory() as td:
            ak = Path(td) / ".ssh" / "authorized_keys"
            sshd_cf = Path(td) / "10-appliance-init.conf"
            sshd_cf.write_text("PermitRootLogin yes\nPasswordAuthentication yes\n", encoding="utf-8")
            with mock.patch.object(web_common, "SSH_AUTH_KEYS", ak), \
                 mock.patch.object(web_common, "SSHD_CONF", sshd_cf):
                # 1. Add key + duplicate skip + file mode 0600
                r1 = app_mod.add_ssh_keys(valid_key + "\n" + valid_key + "\n")
                self.assertEqual(r1["added"], 1)
                self.assertEqual(r1["skipped"], 0)
                self.assertEqual(len(r1["keys"]), 1)
                self.assertTrue(r1["keys"][0]["fingerprint"].startswith("SHA256:"))
                self.assertEqual(r1["keys"][0]["comment"], "admin@workstation")
                self.assertEqual(ak.stat().st_mode & 0o777, 0o600)
                self.assertEqual(ak.parent.stat().st_mode & 0o777, 0o700)

                r2 = app_mod.add_ssh_keys(valid_key + "\n" + valid_key_b)
                self.assertEqual(r2["added"], 1)
                self.assertEqual(r2["skipped"], 1)
                self.assertEqual(len(r2["keys"]), 2)

                # 2. Reject options injection & malformed key header
                with self.assertRaises(ValueError):
                    app_mod.add_ssh_keys(f'command="/bin/sh" {valid_key}')
                with self.assertRaises(ValueError):
                    app_mod.add_ssh_keys("ssh-ed25519 AAAAnotvalidkey!!!")

                # 3. Pubkey-only mode blocks deleting the last remaining key
                sshd_cf.write_text("PermitRootLogin prohibit-password\nPasswordAuthentication no\n", encoding="utf-8")
                fp1 = r2["keys"][0]["fingerprint"]
                fp2 = r2["keys"][1]["fingerprint"]
                rd = app_mod.delete_ssh_key(fp1)
                self.assertEqual(len(rd["keys"]), 1)
                with self.assertRaises(ValueError) as del_ctx:
                    app_mod.delete_ssh_key(fp2)
                self.assertIn("last SSH public key", str(del_ctx.exception))

    def test_v475_usb_pm_autosuspend_verify_and_fail_guard(self):
        import contextlib

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            usb_dir = td_p / "usb2-1"
            scsi_dir = td_p / "0-0-0-0"
            poll_p = td_p / "events_poll_msecs"
            usb_pm_json = td_p / "usb-pm.json"
            usb_mnt = td_p / "mnt"
            (usb_dir / "power").mkdir(parents=True)
            (scsi_dir / "power").mkdir(parents=True)
            (usb_mnt / "v2").mkdir(parents=True)

            (usb_dir / "power/control").write_text("on\n", encoding="utf-8")
            (usb_dir / "power/autosuspend_delay_ms").write_text("2000\n", encoding="utf-8")
            (usb_dir / "power/runtime_status").write_text("active\n", encoding="utf-8")
            (usb_dir / "power/runtime_suspended_time").write_text("0\n", encoding="utf-8")
            (scsi_dir / "power/control").write_text("on\n", encoding="utf-8")
            (scsi_dir / "power/autosuspend_delay_ms").write_text("-1\n", encoding="utf-8")
            (scsi_dir / "power/runtime_status").write_text("active\n", encoding="utf-8")
            poll_p.write_text("-1\n", encoding="utf-8")

            fake_hw = {
                "is_usb": True,
                "part_dev": "/dev/sda3",
                "disk": "sda",
                "vid_pid": "0781:5583",
                "serial": "SER123",
                "device_fp": "0781:5583:SER123",
                "model": "USB SanDisk 3.2Gen1",
                "speed_mbps": "5000",
                "usb_version": "3.20",
                "usb_port": "2-1",
                "usb_dir": usb_dir,
                "scsi_dev_dir": scsi_dir,
                "scsi_target_dir": None,
                "scsi_host_dir": None,
                "events_poll_path": poll_p,
            }

            @contextlib.contextmanager
            def _fake_lock():
                yield

            @contextlib.contextmanager
            def _fake_mount(_mode="ro"):
                yield usb_mnt, "/dev/sda3"

            with mock.patch.object(pm_usb_pm, "discover_usb_boot_pm", return_value=fake_hw), \
                 mock.patch.object(persistence_mgr, "USB_PM_JSON", usb_pm_json), \
                 mock.patch.object(persistence_mgr, "APP_CONF_DIR", td_p), \
                 mock.patch.object(persistence_mgr, "appliance_lock", side_effect=_fake_lock), \
                 mock.patch.object(persistence_mgr, "config_lock", side_effect=_fake_lock), \
                 mock.patch.object(persistence_mgr, "mount_persistence", side_effect=_fake_mount), \
                 mock.patch.object(persistence_mgr, "find_persistence_device", return_value="/dev/sda3"), \
                 mock.patch.object(persistence_mgr.time, "sleep", return_value=None):
                # 1. Cannot enable before passing compatibility test
                with self.assertRaises(ValueError):
                    pm_usb_pm.set_usb_pm_config(True, delay_ms=5000)

                # 2. Failed test (drive never suspends) -> marks unsupported + reboot_recommended + reverts to 'on'
                with mock.patch.object(pm_usb_pm, "_dmesg_lines", return_value=[]):
                    res_fail = pm_usb_pm.test_usb_pm_suspend_wake(delay_ms=5000)
                self.assertFalse(res_fail["passed"])
                self.assertTrue(res_fail["reboot_recommended"])
                self.assertTrue(res_fail["status"]["unsupported"])
                self.assertFalse(res_fail["status"]["enabled"])
                self.assertEqual((usb_dir / "power/control").read_text(encoding="utf-8").strip(), "on")
                self.assertEqual(poll_p.read_text(encoding="utf-8").strip(), "-1")
                with self.assertRaises(ValueError):
                    pm_usb_pm.set_usb_pm_config(True, delay_ms=5000)

                # 3. Passing test -> marks verified, allows enabling, boot apply honors exact device fingerprint
                (usb_dir / "power/runtime_status").write_text("suspended\n", encoding="utf-8")
                (usb_dir / "power/runtime_suspended_time").write_text("4200\n", encoding="utf-8")
                orig_apply = pm_usb_pm.apply_usb_pm_runtime

                def _sim_apply(hw, enabled, delay_ms=5000):
                    r = orig_apply(hw, enabled, delay_ms=delay_ms)
                    if enabled:
                        (usb_dir / "power/runtime_status").write_text("suspended\n", encoding="utf-8")
                        (usb_dir / "power/runtime_suspended_time").write_text("8800\n", encoding="utf-8")
                    else:
                        (usb_dir / "power/runtime_status").write_text("active\n", encoding="utf-8")
                    return r

                with mock.patch.object(pm_usb_pm, "apply_usb_pm_runtime", side_effect=_sim_apply), \
                     mock.patch.object(pm_usb_pm, "_dmesg_lines", return_value=["[1.0] EXT4-fs mounted"]):
                    res_ok = pm_usb_pm.test_usb_pm_suspend_wake(delay_ms=10000)
                    self.assertTrue(res_ok["passed"])
                    self.assertFalse(res_ok["reboot_recommended"])
                    self.assertTrue(res_ok["status"]["verified"])
                    self.assertFalse(res_ok["status"]["unsupported"])

                    en = pm_usb_pm.set_usb_pm_config(True, delay_ms=10000)
                    self.assertTrue(en["status"]["enabled"])
                    self.assertEqual((usb_dir / "power/control").read_text(encoding="utf-8").strip(), "auto")
                    self.assertEqual((scsi_dir / "power/control").read_text(encoding="utf-8").strip(), "auto")
                    self.assertEqual(poll_p.read_text(encoding="utf-8").strip(), "0")

                    boot_ok = pm_usb_pm.apply_saved_usb_pm_on_boot()
                    self.assertTrue(boot_ok["applied"])

                # 4. Different USB drive swapped in -> boot apply refuses until re-verified
                other_hw = dict(fake_hw, device_fp="0951:1666:OTHER")
                with mock.patch.object(pm_usb_pm, "discover_usb_boot_pm", return_value=other_hw):
                    boot_skip = pm_usb_pm.apply_saved_usb_pm_on_boot()
                    self.assertFalse(boot_skip["applied"])

                # 5. dmesg USB reset error during wake -> fails & marks unsupported + reboot_recommended
                dmesg_seq = [["[1.0] boot"], ["[1.0] boot", "[2.0] usb 2-1: reset SuperSpeed USB device number 2 using xhci_hcd"]]
                with mock.patch.object(pm_usb_pm, "apply_usb_pm_runtime", side_effect=_sim_apply), \
                     mock.patch.object(pm_usb_pm, "_dmesg_lines", side_effect=dmesg_seq):
                    res_err = pm_usb_pm.test_usb_pm_suspend_wake(delay_ms=5000)
                self.assertFalse(res_err["passed"])
                self.assertTrue(res_err["reboot_recommended"])
                self.assertTrue(res_err["status"]["unsupported"])


class TestBatch1SecurityHardening(unittest.TestCase):
    def _req(self, port, method, path, headers=None, body=None):
        import http.client

        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            h = dict(headers or {})
            data = None
            if body is not None:
                data = json.dumps(body).encode() if not isinstance(body, bytes) else body
                h.setdefault("Content-Length", str(len(data)))
                if not isinstance(body, bytes):
                    h.setdefault("Content-Type", "application/json")
            conn.request(method, path, body=data, headers=h)
            r = conn.getresponse()
            r.read()
            return r.status, r
        finally:
            conn.close()

    def test_batch1_security_auth_matrix_and_hardening(self):
        import contextlib
        import gzip
        import lzma
        import threading

        web = _load_appliance_web()
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            marker = td / "initialized"
            store = td / "run" / "sessions.json"
            httpd = web.ReusableThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(0))
            port = httpd.server_address[1]
            th = threading.Thread(target=httpd.serve_forever, daemon=True)
            th.start()
            saved = (web.INIT_MARKER, web_auth.SESSION_STORE, web._PREINIT_REBOOT_ARMED,
                     dict(web_auth.SESSIONS), dict(web_auth.FAILED_ATTEMPTS))
            try:
                web.INIT_MARKER = marker
                web_auth.SESSION_STORE = store
                web._PREINIT_REBOOT_ARMED = False
                web_auth.SESSIONS.clear()
                web_auth.FAILED_ATTEMPTS.clear()

                # --- pre-init matrix ---
                for m, p in (("PUT", "/api/images/upload?name=test.img"),
                             ("POST", "/api/ota/install-url"),
                             ("POST", "/api/system/reboot"),
                             ("GET", "/ws/terminal/host"),
                             ("GET", "/api/status")):
                    st, _ = self._req(port, m, p, body=b"" if m != "GET" else None)
                    self.assertEqual(st, 403, f"pre-init {m} {p}")

                # --- post-init unauthenticated matrix ---
                marker.write_text("1")
                for m, p in (("PUT", "/api/images/upload?name=test.img"),
                             ("POST", "/api/ota/install-url"),
                             ("POST", "/api/system/reboot"),
                             ("PUT", "/api/backup/restore"),
                             ("PUT", "/api/ota/upload"),
                             ("GET", "/ws/terminal/host")):
                    st, _ = self._req(port, m, p, body=b"" if m != "GET" else None)
                    self.assertEqual(st, 401, f"post-init {m} {p}")

                # --- headers & origin ---
                st, r = self._req(port, "GET", "/api/auth/state")
                csp = r.getheader("Content-Security-Policy") or ""
                self.assertIn("default-src 'self'", csp)
                self.assertIn("frame-ancestors 'none'", csp)
                for origin in ("null", "http://evil.example"):
                    st, _ = self._req(port, "POST", "/api/auth/logout", {"Origin": origin}, body={})
                    self.assertEqual(st, 403, origin)
                tok = web.create_session()
                for origin in ("http://evil.example", "null"):
                    st, _ = self._req(port, "GET", "/ws/terminal/host",
                                      {"Cookie": f"appliance_sid={tok}", "Origin": origin,
                                       "Upgrade": "websocket", "Connection": "Upgrade"})
                    self.assertEqual(st, 403, origin)

                # --- 413 Connection: close ---
                big = web.MAX_BACKUP_BUNDLE_UPLOAD_BYTES + 1
                st, r = self._req(port, "PUT", "/api/backup/restore",
                                  {"Cookie": f"appliance_sid={tok}", "Content-Length": str(big)})
                self.assertEqual(st, 413)
                self.assertEqual((r.getheader("Connection") or "").lower(), "close")

                # --- password change revokes others ---
                other = web.create_session()
                fake = mock.Mock(returncode=0, stdout="", stderr="")
                with mock.patch.object(web, "verify_root_password", return_value=True), \
                     mock.patch.object(web, "run_cmd", return_value=fake), \
                     mock.patch.object(persistence_mgr, "sync_credentials_shadow"):
                    st, r = self._req(port, "POST", "/api/ssh/password",
                                      {"Cookie": f"appliance_sid={tok}"},
                                      body={"old_password": "oldpass", "new_password": "newpass1"})
                self.assertEqual(st, 200)
                sc = r.getheader("Set-Cookie") or ""
                self.assertIn("appliance_sid=", sc)
                new_tok = sc.split("appliance_sid=")[1].split(";")[0]
                self.assertNotIn(new_tok, (tok, other))
                self.assertFalse(web.check_session(tok))
                self.assertFalse(web.check_session(other))
                self.assertTrue(web.check_session(new_tok))

                # --- login backoff ---
                web_auth.FAILED_ATTEMPTS.clear()
                with mock.patch.object(web, "verify_root_password", return_value=False), \
                     mock.patch.object(web.time, "sleep"):
                    for _ in range(5):
                        st, _ = self._req(port, "POST", "/api/auth/login", body={"password": "x"})
                        self.assertEqual(st, 401)
                    ip = "127.0.0.1"
                    cnt, until = web_auth.FAILED_ATTEMPTS[ip]
                    self.assertEqual(cnt, 5)
                    self.assertGreater(until - __import__("time").monotonic(), 10)
                    st, _ = self._req(port, "POST", "/api/auth/login", body={"password": "x"})
                    self.assertEqual(st, 429)
                    web_auth.FAILED_ATTEMPTS[ip] = (cnt, 0.0)  # lockout expired
                    st, _ = self._req(port, "POST", "/api/auth/login", body={"password": "x"})
                    self.assertEqual(st, 401)
                    cnt2, until2 = web_auth.FAILED_ATTEMPTS[ip]
                    self.assertEqual(cnt2, 6)
                    self.assertGreater(until2 - __import__("time").monotonic(), 20)
            finally:
                httpd.shutdown()
                httpd.server_close()
                web.INIT_MARKER, web_auth.SESSION_STORE, web._PREINIT_REBOOT_ARMED = saved[:3]
                web_auth.SESSIONS.clear()
                web_auth.SESSIONS.update(saved[3])
                web_auth.FAILED_ATTEMPTS.clear()
                web_auth.FAILED_ATTEMPTS.update(saved[4])

            # --- session TTL / legacy / cap ---
            time_mod = __import__("time")
            saved = (web_auth.SESSION_STORE, dict(web_auth.SESSIONS), web_auth.SESSION_TTL_SEC,
                     web_auth.SESSION_ABS_TTL_SEC, web_auth.MAX_SESSIONS)
            try:
                web_auth.SESSION_STORE = td / "s2" / "sessions.json"
                web_auth.SESSIONS.clear()
                t = web.create_session()
                self.assertTrue(web.check_session(t))
                web_auth.SESSIONS[t]["abs"] = time_mod.time() - 1
                self.assertFalse(web.check_session(t))
                t = web.create_session()
                web_auth.SESSIONS[t]["idle"] = time_mod.time() - 1
                self.assertFalse(web.check_session(t))
                web_auth.SESSIONS.clear()
                web_auth.SESSION_STORE.write_text(json.dumps({"legacy": time_mod.time() + 100,
                                                         "dead": time_mod.time() - 5}))
                self.assertTrue(web.check_session("legacy"))
                self.assertFalse(web.check_session("dead"))
                self.assertIn("abs", web_auth.SESSIONS["legacy"])
                web_auth.SESSIONS.clear()
                web_auth.MAX_SESSIONS = 3
                for _ in range(8):
                    web.create_session()
                self.assertLessEqual(len(web_auth.SESSIONS), 3)
                web.revoke_all_sessions()
                self.assertEqual(len(web_auth.SESSIONS), 0)
            finally:
                web_auth.SESSION_STORE = saved[0]
                web_auth.SESSIONS.clear()
                web_auth.SESSIONS.update(saved[1])
                web_auth.SESSION_TTL_SEC, web_auth.SESSION_ABS_TTL_SEC, web_auth.MAX_SESSIONS = saved[2:]

            # --- websocket frames ---
            def _frame(fin, op, payload, mask=True):
                b0 = (0x80 if fin else 0) | op
                if not mask:
                    return bytes([b0, len(payload)]) + payload
                key = b"\x01\x02\x03\x04"
                return bytes([b0, 0x80 | len(payload)]) + key + bytes(c ^ key[i & 3] for i, c in enumerate(payload))

            with self.assertRaises(ValueError):
                pty_ws.ws_decode_frames(bytearray(_frame(True, 1, b"hi", mask=False)), require_masked=True)
            buf = bytearray(_frame(False, 1, b"hel") + _frame(True, 0, b"lo"))
            self.assertEqual(pty_ws.ws_decode_frames(buf, require_masked=True, frag={}), [(1, b"hello")])

            # --- OTA SSRF + bounded decompression ---
            for u in ("http://127.0.0.1/a.img.gz", "http://[::ffff:127.0.0.1]/a.img.gz",
                      "http://169.254.169.254/latest"):
                with self.assertRaises(ValueError, msg=u):
                    ota_mgr._check_ota_url_host(u)
            payload = os.urandom(ota_mgr.MAX_DECOMP_CHUNK * 2 + 512 * 1024)
            for comp in (gzip.compress(payload), lzma.compress(payload)):
                def _drain():
                    s = ota_mgr._DecompressingStream(io.BytesIO(comp), total_bytes=len(comp))
                    return s.read_exact(len(payload))
                self.assertEqual(_drain(), payload)
                old = ota_mgr.MAX_OTA_UNCOMPRESSED_BYTES
                ota_mgr.MAX_OTA_UNCOMPRESSED_BYTES = len(payload) - 1
                try:
                    with self.assertRaises(ValueError):
                        _drain()
                finally:
                    ota_mgr.MAX_OTA_UNCOMPRESSED_BYTES = old

            # --- tar SUID stripping ---
            usb = td / "usb"
            (usb / "v2").mkdir(parents=True)

            @contextlib.contextmanager
            def _fake_mount(_mode="rw"):
                yield usb, "/dev/fakeusb"

            @contextlib.contextmanager
            def _fake_lock():
                yield

            bb = io.BytesIO()
            with tarfile.open(fileobj=bb, mode="w:gz") as tf:
                ti = tarfile.TarInfo("etc/appliance/network.json")
                ti.mode = 0o4755
                ti.size = 2
                tf.addfile(ti, io.BytesIO(b"{}"))
            raw = bb.getvalue()
            with mock.patch.object(persistence_mgr, "mount_persistence", side_effect=_fake_mount), \
                 mock.patch.object(persistence_mgr, "appliance_lock", side_effect=_fake_lock), \
                 mock.patch.object(persistence_mgr, "MANIFEST_FILE", td / "no-manifest"), \
                 mock.patch.object(persistence_mgr, "RAM_VM_DIR", td / "ramvm"):
                pm_backup_stream.import_backup_stream(io.BytesIO(raw), len(raw))
            with tarfile.open(usb / "v2/state.tar.gz", "r:gz") as tf:
                mem = tf.getmember("etc/appliance/network.json")
                self.assertEqual(mem.mode, 0o755)

        # --- static hygiene ---
        chroot = REPO_ROOT / "config/includes.chroot"
        ssh = (chroot / "etc/ssh/sshd_config.d/10-appliance-init.conf").read_text()
        self.assertRegex(ssh, r"(?m)^\s*PermitRootLogin no\b")
        self.assertRegex(ssh, r"(?m)^\s*PasswordAuthentication no\b")
        self.assertRegex(ssh, r"(?m)^\s*AllowUsers root\s*$")
        init = (SBIN_DIR / "appliance-init").read_text()
        self.assertIn("10.254.1.2", init)
        self.assertNotIn("10.254.0.2", init)
        self.assertNotIn('"mirage-singbox"', (SBIN_DIR / "appliance-reconcile-autostart.sh").read_text())
        self.assertIn("command -v sfdisk", (SBIN_DIR / "appliance-grow-persistence.sh").read_text())

    def test_ota_url_host_fail_closed_hardening(self):
        # P1-1: OTA URLs are https-only by default and private (RFC1918/ULA/CGNAT)
        # targets are rejected unless the expert escape hatch is enabled.
        for u in ("http://192.168.1.10/a.img.gz", "https://192.168.1.10/a.img.gz",
                  "https://10.0.0.1/a.img.gz", "https://172.16.5.5/a.img.gz"):
            with self.assertRaises(ValueError, msg=u):
                ota_mgr._check_ota_url_host(u)
        # The escape hatch relaxes scheme + private-address rules ...
        ota_mgr._check_ota_url_host("http://192.168.1.10/a.img.gz", allow_insecure=True)
        # ... but loopback / link-local / IPv4-mapped loopback stay HARD-blocked.
        for u in ("http://127.0.0.1/a.img.gz", "http://[::ffff:127.0.0.1]/a.img.gz",
                  "https://169.254.169.254/latest", "http://[::1]/a.img.gz",
                  "https://0.0.0.0/a.img.gz"):
            with self.assertRaises(ValueError, msg=u):
                ota_mgr._check_ota_url_host(u, allow_insecure=True)


class TestBatch2ReliabilityAndCrypto(unittest.TestCase):
    WEB_SHARE = REPO_ROOT / "config/includes.chroot/usr/local/share/appliance-web"

    # ---- rollback persistence ----
    def _rollback_roundtrip(self, mod, attr, status_fn, confirm_fn, reset_state):
        with tempfile.TemporaryDirectory() as td:
            sf = Path(td) / "rb.json"
            sf.write_text(json.dumps({"pending": True, "deadline_epoch": __import__("time").time() + 60}))
            with mock.patch.object(mod, attr, sf), mock.patch.object(mod.subprocess, "run"):
                reset_state()  # simulated restart: no in-memory state
                st = status_fn()
                self.assertTrue(st["pending"])
                self.assertGreater(st["remaining_sec"], 0)
                confirm_fn()
                self.assertFalse(sf.exists())
                self.assertFalse(status_fn()["pending"])

    def test_network_rollback_state_persists_and_confirm_cleans(self):
        def reset():
            network_mgr._ROLLBACK_STATE.update({"pending": False, "deadline": 0.0, "timer": None})
        self._rollback_roundtrip(network_mgr, "NET_ROLLBACK_STATE_FILE",
                                 network_mgr.get_rollback_status, network_mgr.confirm_network_changes, reset)
        self.assertEqual(str(network_mgr.NET_ROLLBACK_STATE_FILE), "/run/appliance-web/rollback-net.json")

    def test_fw_rollback_state_persists_and_confirm_cleans(self):
        def reset():
            fw_rollback._FW_ROLLBACK_STATE.update({"pending": False, "deadline": 0.0, "timer": None})
        self._rollback_roundtrip(fw_rollback, "FW_ROLLBACK_STATE_FILE",
                                 fw_rollback.get_firewall_rollback_status, fw_rollback.confirm_firewall_changes, reset)
        self.assertEqual(str(fw_rollback.FW_ROLLBACK_STATE_FILE), "/run/appliance-web/rollback-fw.json")

    def test_rollback_state_write_is_0600_atomic(self):
        with tempfile.TemporaryDirectory() as td:
            sf = Path(td) / "sub" / "rollback-net.json"
            with mock.patch.object(network_mgr, "NET_ROLLBACK_STATE_FILE", sf):
                network_mgr._write_rollback_state_file({"pending": True, "deadline_epoch": 1})
                self.assertEqual(sf.stat().st_mode & 0o777, 0o600)
                self.assertFalse(sf.with_name(sf.name + ".tmp").exists())

    def test_safe_rollback_script_cli(self):
        import subprocess
        p = SBIN_DIR / "appliance-safe-rollback"
        self.assertTrue(os.access(p, os.X_OK))
        src = p.read_text()
        compile(src, str(p), "exec")
        r = subprocess.run([sys.executable, "-B", str(p)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertIn("usage", r.stderr)
        r = subprocess.run([sys.executable, "-B", str(p), "bogus"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)

    # ---- pty ----
    def test_pty_no_preexec_and_wrapper(self):
        src = (LIB_DIR / "pty_ws.py").read_text()
        self.assertNotIn("preexec_fn=", src)
        ex = SBIN_DIR / "appliance-pty-exec"
        self.assertTrue(ex.is_file() and os.access(ex, os.X_OK))
        import subprocess
        self.assertEqual(subprocess.run(["sh", "-n", str(ex)]).returncode, 0)

    def test_build_spawn_command_variants(self):
        cmd = ["/bin/bash", "-l"]
        with mock.patch.object(pty_ws.shutil, "which", lambda n: "/usr/bin/" + n), \
             mock.patch.object(pty_ws.os.path, "isfile", return_value=True), \
             mock.patch.object(pty_ws.os.path, "isdir", return_value=True):
            out = pty_ws.build_spawn_command(cmd)
            self.assertEqual(out[:3], ["systemd-run", "--scope", "--quiet"])
            self.assertFalse(any("OOMScoreAdjust" in a for a in out))
            self.assertEqual(out[-2:], cmd)
            self.assertIn(pty_ws.PTY_EXEC, out)
            self.assertEqual(pty_ws.build_spawn_command(cmd, use_systemd_scope=False), [pty_ws.PTY_EXEC, *cmd])
        with mock.patch.object(pty_ws.shutil, "which", lambda n: "/usr/bin/setsid" if n == "setsid" else None), \
             mock.patch.object(pty_ws.os.path, "isfile", return_value=False):
            self.assertEqual(pty_ws.build_spawn_command(cmd), ["setsid", "-w", "-c", *cmd])
        with mock.patch.object(pty_ws.shutil, "which", lambda n: None), \
             mock.patch.object(pty_ws.os.path, "isfile", return_value=False):
            self.assertEqual(pty_ws.build_spawn_command(cmd), cmd)

    # ---- OTA ----
    def test_ota_layout_version_gate(self):
        self.assertEqual(ota_mgr.CURRENT_LAYOUT_VERSION, 1)
        src = (LIB_DIR / "ota_mgr.py").read_text()
        self.assertIn("img_layout > CURRENT_LAYOUT_VERSION", src)
        self.assertIn("re-flash", src)
        self.assertIn("manifest.sha256.sig", src)

    def test_ota_manifest_signature(self):
        import subprocess
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            key, pub, man, sig = td / "k.pem", td / "p.pem", td / "manifest.sha256", td / "manifest.sha256.sig"
            subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key)], check=True, capture_output=True)
            subprocess.run(["openssl", "pkey", "-in", str(key), "-pubout", "-out", str(pub)], check=True, capture_output=True)
            man.write_text("a" * 64 + "  file\n")
            subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(key), "-rawin", "-in", str(man),
                            "-out", str(sig)], check=True, capture_output=True)
            r = ota_mgr.verify_manifest_signature(man, sig, pub)
            self.assertTrue(r["enforced"] and r["verified"])
            self.assertEqual(r["reason"], "ok")
            self.assertTrue(r.get("key_fingerprint"))
            # Tampered manifest -> verification fails (even with the unsigned escape hatch)
            man.write_text("b" * 64 + "  file\n")
            with self.assertRaises(ValueError):
                ota_mgr.verify_manifest_signature(man, sig, pub)
            with self.assertRaises(ValueError):
                ota_mgr.verify_manifest_signature(man, sig, pub, allow_unsigned=True)
            # Missing signature file: fail-closed by default, explicit override only
            with self.assertRaises(ValueError):
                ota_mgr.verify_manifest_signature(man, td / "missing.sig", pub)
            r = ota_mgr.verify_manifest_signature(man, td / "missing.sig", pub, allow_unsigned=True)
            self.assertFalse(r["enforced"])
            self.assertEqual(r["reason"], "unsigned_override_missing_sig")

    def test_ota_signature_fail_closed_without_pubkey(self):
        # P1-1: with no trusted public key installed the default is fail-closed;
        # only the explicit allow_unsigned escape hatch downgrades to "not enforced".
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            man, sig = td / "manifest.sha256", td / "manifest.sha256.sig"
            man.write_text("a" * 64 + "  file\n")
            sig.write_bytes(b"\x00" * 64)
            missing = td / "no-such-pubkey.pem"
            with mock.patch.object(ota_mgr, "OTA_BUILTIN_PUBKEY_PATH", missing), \
                 mock.patch.object(ota_mgr, "OTA_PUBKEY_PATH", missing):
                with self.assertRaises(ValueError):
                    ota_mgr.verify_manifest_signature(man, sig)
                r = ota_mgr.verify_manifest_signature(man, sig, allow_unsigned=True)
                self.assertFalse(r["enforced"])
                self.assertFalse(r["verified"])
                self.assertEqual(r["reason"], "unsigned_override_no_pubkey")

    def test_ota_pubkey_rotation_multi_pem(self):
        import subprocess
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            keys, pubs = [], []
            for name in ("k1", "k2"):
                kp, pp = td / f"{name}.pem", td / f"{name}.pub"
                subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(kp)], check=True, capture_output=True)
                subprocess.run(["openssl", "pkey", "-in", str(kp), "-pubout", "-out", str(pp)], check=True, capture_output=True)
                keys.append(kp)
                pubs.append(pp.read_text(encoding="utf-8"))
            combined = td / "combined.pem"
            combined.write_text(pubs[0] + "\n" + pubs[1], encoding="utf-8")
            loaded = ota_mgr.load_ota_pubkeys(combined)
            self.assertEqual(len(loaded), 2)
            self.assertEqual(len({k["fingerprint"] for k in loaded}), 2)
            # Duplicate PEM blocks in one file are de-duplicated by fingerprint
            dup = td / "dup.pem"
            dup.write_text(pubs[0] + "\n" + pubs[0], encoding="utf-8")
            self.assertEqual(len(ota_mgr.load_ota_pubkeys(dup)), 1)
            # A manifest signed with EITHER key verifies against the rotated pair
            man = td / "manifest.sha256"
            sig = td / "manifest.sha256.sig"
            man.write_text("c" * 64 + "  file\n")
            for kp in keys:
                subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(kp), "-rawin", "-in", str(man),
                                "-out", str(sig)], check=True, capture_output=True)
                r = ota_mgr.verify_manifest_signature(man, sig, combined)
                self.assertTrue(r["enforced"] and r["verified"])
                self.assertEqual(r["reason"], "ok")
            # Explicit missing pubkey path -> empty list (caller decides policy)
            self.assertEqual(ota_mgr.load_ota_pubkeys(td / "none.pem"), [])

    def test_ota_signing_toolchain_and_ui_wiring(self):
        import subprocess
        keygen = REPO_ROOT / "tools/ota-keygen.sh"
        builder = REPO_ROOT / "tools/build-disk-image.sh"
        self.assertTrue(os.access(keygen, os.X_OK), "tools/ota-keygen.sh must be executable")
        for p in (keygen, builder):
            r = subprocess.run(["bash", "-n", str(p)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
        ksrc = keygen.read_text()
        self.assertIn("genpkey", ksrc)
        self.assertIn("ED25519", ksrc)
        self.assertIn("pkey", ksrc)
        self.assertIn("--force", ksrc)
        self.assertIn("--append", ksrc)
        self.assertIn("Refusing to write the signing PRIVATE key inside the repository", ksrc)
        bsrc = builder.read_text()
        self.assertIn("ALLOW_UNSIGNED_BUILD", bsrc)
        self.assertIn("OTA_SIGNING_KEY", bsrc)
        self.assertIn('"signed"', bsrc)
        self.assertIn("manifest.sha256.sig", bsrc)
        self.assertIn("ota-pubkey.pem", bsrc)
        # Runtime fail-closed wiring
        osrc = (LIB_DIR / "ota_mgr.py").read_text()
        self.assertIn("OTA_BUILTIN_PUBKEY_PATH", osrc)
        self.assertIn("fail-closed", osrc)
        self.assertIn("allow_unsigned", osrc)
        self.assertIn("load_ota_pubkeys", osrc)
        # HTTP route wiring (upload / install-url / switch)
        wsrc = (SBIN_DIR / "appliance-web").read_text()
        self.assertIn("allow_unsigned", wsrc)
        self.assertIn("allow_insecure_url", wsrc)
        self.assertIn("(not was_preinit)", wsrc)
        # Web UI expert escape hatches + i18n parity
        html = (self.WEB_SHARE / "index.html").read_text(encoding="utf-8")
        js = read_frontend_js(self.WEB_SHARE)
        i18n = (self.WEB_SHARE / "i18n.js").read_text(encoding="utf-8")
        for token in ('id="otaAllowUnsigned"', 'id="otaAllowInsecureUrl"'):
            self.assertIn(token, html)
        for token in ("otaAllowUnsigned", "otaAllowInsecureUrl", "allow_insecure_url", "allow_unsigned",
                      "pubkey_installed", "pubkey_fingerprints", "&allow_unsigned=1"):
            self.assertIn(token, js)
        for k in ("ota_allow_unsigned", "ota_allow_insecure_url", "ota_sig_enforced", "ota_sig_unsigned"):
            self.assertEqual(i18n.count(k + ":"), 2, f"i18n key {k} must exist in en+zh")

    # ---- persistence ----
    def test_preload_status_reads_warnings(self):
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "s.json"
            f.write_text(json.dumps({"tier2": "ok", "warnings": ["w1"]}))
            with mock.patch.object(persistence_mgr, "PRELOAD_STATUS_FILE", f):
                st = pm_boot.get_preload_status()
                self.assertEqual(st["warnings"], ["w1"])
                self.assertEqual(st["images"], [])
            with mock.patch.object(persistence_mgr, "PRELOAD_STATUS_FILE", Path(td) / "none.json"):
                self.assertEqual(pm_boot.get_preload_status()["tier2"], "unknown")

    def test_small_import_validates_before_lock(self):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            data = b"x"
            ti = tarfile.TarInfo("../evil")
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        raw = buf.getvalue()
        with mock.patch.object(persistence_mgr, "appliance_lock", side_effect=AssertionError("lock taken")) as lk:
            with self.assertRaises(ValueError):
                pm_backup_stream.import_backup_stream(io.BytesIO(raw), len(raw))
            junk = b"not a tarball" * 10
            with self.assertRaises((ValueError, tarfile.ReadError)):
                pm_backup_stream.import_backup_stream(io.BytesIO(junk), len(junk))
            lk.assert_not_called()

    # ---- appliance-web ----
    def test_status_cache_ttl_and_invalidate(self):
        mod = _load_appliance_web()
        mod.invalidate_status_cache()
        with mock.patch.object(web_system, "_compute_system_status", side_effect=[{"n": 1}, {"n": 2}]) as c:
            self.assertEqual(mod.get_system_status()["n"], 1)
            self.assertEqual(mod.get_system_status()["n"], 1)
            self.assertEqual(c.call_count, 1)
            mod.invalidate_status_cache()
            self.assertEqual(mod.get_system_status()["n"], 2)
        mod.invalidate_status_cache()

    def test_self_signed_tls_cert_and_cookie_secure(self):
        import subprocess
        mod = _load_appliance_web()
        with tempfile.TemporaryDirectory() as td:
            crt, key = mod.ensure_self_signed_tls_cert(Path(td), "debian-kvm.local")
            self.assertTrue(crt.is_file() and key.is_file())
            self.assertEqual(key.stat().st_mode & 0o777, 0o600)
            r = subprocess.run(["openssl", "x509", "-in", str(crt), "-noout", "-subject"], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0)
            crt2, _ = mod.ensure_self_signed_tls_cert(Path(td), "debian-kvm.local")
            self.assertEqual(crt2, crt)
        H = None
        for v in vars(mod).values():
            if isinstance(v, type) and hasattr(v, "_cookie_header"):
                H = v
        if H is None:
            # handler is defined inside a factory; assert at source level
            src = (SBIN_DIR / "appliance-web").read_text()
            self.assertIn('is_tls', src)
            return
        for tls in (True, False):
            fake = mock.Mock()
            fake.server.is_tls = tls
            hdr = H._cookie_header(fake, "sid")
            self.assertEqual("; Secure" in hdr, tls)

    # ---- hydrate ----
    def test_hydrate_sh_and_sha_verified(self):
        import subprocess
        p = REPO_ROOT / "config/includes.chroot/etc/initramfs-tools/scripts/init-bottom/appliance-hydrate"
        self.assertEqual(subprocess.run(["sh", "-n", str(p)]).returncode, 0)
        s = p.read_text()
        self.assertIn('"sha_verified":%s', s)
        self.assertIn('SHA_VERIFIED="false"', s)
        self.assertIn('SHA_VERIFIED="true"', s)
        self.assertIn('if ! command -v sha256sum', s)

    # ---- WireGuard legacy .conf import parser (pure JS fn, exercised via node) ----
    def test_wg_conf_parser_imports_legacy_keys(self):
        import re
        import shutil
        import subprocess
        node = shutil.which("node")
        if not node:
            self.skipTest("node not available")
        src = read_frontend_js(self.WEB_SHARE)
        m = re.search(r"// \[WG-CONFPARSER-START\][^\n]*\n(.*?)// \[WG-CONFPARSER-END\]", src, re.S)
        self.assertIsNotNone(m, "WG-CONFPARSER markers missing in frontend js")
        sample = (
            "# legacy wg0.conf\n"
            "[Interface]\n"
            "Address = 10.10.0.2/24, fd42:42::2/64\n"
            "ListenPort = 51820\n"
            "PrivateKey = YMc6E9ZKCkgJ9HTOI5n+1SRNk6SdOYmf7BOnoAYWl34=\n"
            "MTU = 1420\n"
            "DNS = 1.1.1.1\n"
            "FwMark = 0xca6c\n"
            "Table = off\n"
            "PostUp = iptables -A FORWARD -i %i -j ACCEPT\n"
            "\n"
            "[Peer]\n"
            "PublicKey = bmXOC+F1FxEMF9dyiK2H5/1SU7t2ExH8GE2fFowEmGQ=\n"
            "PresharedKey = gBrkbY1xW1j7T5UFkPl8k0nI+R0h1IemY2tj4dBN+1Q=\n"
            "AllowedIPs = 10.10.0.0/24, 0.0.0.0/0\n"
            "Endpoint = vpn.example.com:51820\n"
            "PersistentKeepalive = 30\n"
            "\n"
            "[Peer]\n"
            "  publickey = BMOO+7YqLNXbxWFMuToq5C6Xt1iL42FzqBH/9p+L1Vw=\n"
            "AllowedIPs = 192.168.50.0/24\n"
            "Endpoint = [2001:db8::1]:51820\n"
            "PersistentKeepalive = notanumber\n"
        )
        harness = (
            "const L = (zh, en) => en;\n"
            + m.group(1)
            + "\nconst out = parseWgQuickConf(" + json.dumps(sample) + ");\n"
            + "process.stdout.write(JSON.stringify(out));"
        )
        r = subprocess.run([node, "-e", harness], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(r.stdout)
        # Interface fields
        self.assertEqual(out["iface"]["address"], "10.10.0.2/24, fd42:42::2/64")
        self.assertEqual(out["iface"]["listen_port"], "51820")
        self.assertEqual(out["iface"]["private_key"], "YMc6E9ZKCkgJ9HTOI5n+1SRNk6SdOYmf7BOnoAYWl34=")
        self.assertEqual(out["iface"]["mtu"], "1420")
        self.assertEqual(out["iface"]["dns"], "1.1.1.1")
        self.assertEqual(out["iface"]["fwmark"], "0xca6c")
        # Unknown interface keys (Table / PostUp) recorded as ignored, not errors
        self.assertTrue(any("Table" in s for s in out["ignored"]))
        self.assertTrue(any("PostUp" in s for s in out["ignored"]))
        self.assertEqual(out["errors"], [])
        # Two peers, case-insensitive keys, invalid keepalive falls back to 25
        self.assertEqual(len(out["peers"]), 2)
        p0, p1 = out["peers"]
        self.assertEqual(p0["public_key"], "bmXOC+F1FxEMF9dyiK2H5/1SU7t2ExH8GE2fFowEmGQ=")
        self.assertEqual(p0["preshared_key"], "gBrkbY1xW1j7T5UFkPl8k0nI+R0h1IemY2tj4dBN+1Q=")
        self.assertEqual(p0["allowed_ips"], "10.10.0.0/24, 0.0.0.0/0")
        self.assertEqual(p0["endpoint"], "vpn.example.com:51820")
        self.assertEqual(p0["keepalive"], 30)
        self.assertEqual(p1["public_key"], "BMOO+7YqLNXbxWFMuToq5C6Xt1iL42FzqBH/9p+L1Vw=")
        self.assertEqual(p1["endpoint"], "[2001:db8::1]:51820")
        self.assertEqual(p1["keepalive"], 25)

    def test_wg_conf_parser_rejects_invalid_numeric_fields(self):
        import re
        import shutil
        import subprocess
        node = shutil.which("node")
        if not node:
            self.skipTest("node not available")
        src = read_frontend_js(self.WEB_SHARE)
        m = re.search(r"// \[WG-CONFPARSER-START\][^\n]*\n(.*?)// \[WG-CONFPARSER-END\]", src, re.S)
        self.assertIsNotNone(m)
        sample_off = "[Interface]\nListenPort = 99999\nMTU = abc\nFwMark = off\n"
        sample_bad = "[Interface]\nFwMark = not-a-mark\n"
        harness = (
            "const L = (zh, en) => en;\n"
            + m.group(1)
            + "\nconst res = { off: parseWgQuickConf(" + json.dumps(sample_off)
            + "), bad: parseWgQuickConf(" + json.dumps(sample_bad) + ") };\n"
            + "process.stdout.write(JSON.stringify(res));"
        )
        r = subprocess.run([node, "-e", harness], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        res = json.loads(r.stdout)
        out_off, out_bad = res["off"], res["bad"]
        self.assertNotIn("listen_port", out_off["iface"])
        self.assertNotIn("mtu", out_off["iface"])
        # 'off' is ignored with a note (the sample's invalid ListenPort/MTU still error, as intended)
        self.assertTrue(any("off" in s.lower() for s in out_off["ignored"]), out_off["ignored"])
        self.assertFalse(any("FwMark" in s for s in out_off["errors"]), out_off["errors"])
        # an invalid literal mark is rejected with an error
        self.assertNotIn("fwmark", out_bad["iface"])
        self.assertTrue(any("Invalid FwMark" in s for s in out_bad["errors"]), out_bad["errors"])

    def test_wg_conf_parser_merges_multiline_fields(self):
        # Audit F-13: wg-quick allows repeated Address/DNS/AllowedIPs lines
        # (IPv4 + IPv6 dual stack); they must be merged, not overwritten.
        # Audit F-12: import errors/derivation failures must reach the user.
        import re
        import shutil
        import subprocess
        node = shutil.which("node")
        if not node:
            self.skipTest("node not available")
        src = read_frontend_js(self.WEB_SHARE)
        m = re.search(r"// \[WG-CONFPARSER-START\][^\n]*\n(.*?)// \[WG-CONFPARSER-END\]", src, re.S)
        self.assertIsNotNone(m)
        sample = (
            "[Interface]\n"
            "Address = 10.10.0.2/24\n"
            "Address = fd42:42::2/64\n"
            "DNS = 1.1.1.1\n"
            "DNS = 2606:4700:1111::1111\n"
            "[Peer]\n"
            "PublicKey = bmXOC+F1FxEMF9dyiK2H5/1SU7t2ExH8GE2fFowEmGQ=\n"
            "AllowedIPs = 10.10.0.0/24\n"
            "AllowedIPs = fd42:42::/64\n"
            "AllowedIPs = 0.0.0.0/0\n"
        )
        harness = (
            "const L = (zh, en) => en;\n"
            + m.group(1)
            + "\nconst out = parseWgQuickConf(" + json.dumps(sample) + ");\n"
            + "process.stdout.write(JSON.stringify(out));"
        )
        r = subprocess.run([node, "-e", harness], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(r.stdout)
        self.assertEqual(out["iface"]["address"], "10.10.0.2/24, fd42:42::2/64")
        self.assertEqual(out["iface"]["dns"], "1.1.1.1, 2606:4700:1111::1111")
        self.assertEqual(out["peers"][0]["allowed_ips"], "10.10.0.0/24, fd42:42::/64, 0.0.0.0/0")
        self.assertEqual(out["errors"], [])
        # F-12 wiring: errors surfaced in the import summary, derive failure kept
        self.assertIn("deriveErr", src)
        self.assertIn("parsed.errors.join", src)
        self.assertIn("PrivateKey + PublicKey", src)

    def test_wg_derive_route_and_import_wiring(self):
        # Source-level wiring checks for the legacy .conf import feature
        html = (self.WEB_SHARE / "index.html").read_text()
        js = read_frontend_js(self.WEB_SHARE)
        web = (REPO_ROOT / "config/includes.chroot/usr/local/sbin/appliance-web").read_text()
        self.assertIn('id="btnWgImportConf"', html)
        self.assertIn('id="wgConfFile"', html)
        self.assertIn('id="wgDns"', html)
        self.assertIn('api("/api/wg/derive"', js)
        self.assertIn("dns: $(\"wgDns\").value.trim()", js)
        self.assertIn('fwmark: wgImportedFwmark || undefined', js)
        self.assertIn('/api/wg/derive', web)
        self.assertIn("derive_wg_pubkey(priv)", web)

    def test_hydrate_fail_closed_without_sha256sum_or_sidecar(self):
        import hashlib
        import shutil
        import subprocess
        import tarfile

        p = REPO_ROOT / "config/includes.chroot/etc/initramfs-tools/scripts/init-bottom/appliance-hydrate"
        src = p.read_text()
        start = src.index("extract_verified_tar()")
        end = src.index("\nif mount -n -t ext4", start)
        fn_src = src[start:end]

        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            payload = tdp / "hello.txt"
            payload.write_text("ok\n")
            arc = tdp / "state.tar.gz"
            with tarfile.open(arc, "w:gz") as tf:
                tf.add(payload, arcname="etc/appliance/hello.txt")
            digest = hashlib.sha256(arc.read_bytes()).hexdigest()
            sha_file = tdp / "state.tar.gz.sha256"

            # (a) Missing sidecar -> rejected
            out_a = tdp / "root_a"
            out_a.mkdir()
            script = f'klog() {{ :; }}\nrootmnt="{out_a}"\n{fn_src}\nextract_verified_tar "{arc}" "{sha_file}"\n'
            r_a = subprocess.run(["sh", "-c", script], capture_output=True, text=True)
            self.assertNotEqual(r_a.returncode, 0)
            self.assertFalse((out_a / "etc/appliance/hello.txt").exists())

            # (b) Valid sidecar but sha256sum missing from PATH -> fail-closed
            sha_file.write_text(f"{digest}  state.tar.gz\n")
            out_b = tdp / "root_b"
            out_b.mkdir()
            bin_dir = tdp / "bin_no_sha"
            bin_dir.mkdir()
            for tool in ("tar", "gzip", "awk", "grep", "rm"):
                found = shutil.which(tool)
                if found:
                    os.symlink(found, bin_dir / tool)
            script_b = f'klog() {{ :; }}\nrootmnt="{out_b}"\n{fn_src}\nextract_verified_tar "{arc}" "{sha_file}"\n'
            r_b = subprocess.run(
                ["/bin/sh", "-c", script_b],
                env={"PATH": str(bin_dir)},
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(r_b.returncode, 0)
            self.assertFalse((out_b / "etc/appliance/hello.txt").exists())

            # (c) Valid sidecar + sha256sum available -> extracts and sets SHA_VERIFIED=true
            out_c = tdp / "root_c"
            out_c.mkdir()
            script_c = f'klog() {{ :; }}\nrootmnt="{out_c}"\n{fn_src}\nextract_verified_tar "{arc}" "{sha_file}" && echo "VER=$SHA_VERIFIED"\n'
            r_c = subprocess.run(["sh", "-c", script_c], capture_output=True, text=True)
            self.assertEqual(r_c.returncode, 0, r_c.stderr)
            self.assertIn("VER=true", r_c.stdout)
            self.assertTrue((out_c / "etc/appliance/hello.txt").is_file())

    def test_http_header_total_deadline_blocks_single_line_slowloris(self):
        import socket
        import threading
        import time

        mod = _load_appliance_web()
        with mock.patch.object(mod, "HEADER_READ_TIMEOUT", 0.45), \
             mock.patch.object(mod, "REQUEST_SOCKET_TIMEOUT", 2.0):
            srv = mod.ReusableThreadingHTTPServer(("127.0.0.1", 0), mod.make_handler(0))
            port = srv.server_address[1]
            th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            th.start()
            try:
                # (a) Request-line single-line byte trickle must be cut off with 408
                t0 = time.monotonic()
                resp_a = b""
                with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
                    for ch in b"GET /api/auth/state HTTP/1.1\r\n":
                        try:
                            s.sendall(bytes([ch]))
                        except OSError:
                            break
                        time.sleep(0.08)
                        if time.monotonic() - t0 > 1.0:
                            break
                    s.settimeout(1.5)
                    while True:
                        try:
                            chunk = s.recv(4096)
                            if not chunk:
                                break
                            resp_a += chunk
                        except OSError:
                            break
                dt_a = time.monotonic() - t0
                self.assertIn(b"408", resp_a, f"Expected 408 on slow request line, got: {resp_a!r}")
                self.assertLess(dt_a, 1.8)

                # (b) Single-header-line byte trickle must also be cut off with 408
                t1 = time.monotonic()
                resp_b = b""
                with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
                    s.sendall(b"GET /api/auth/state HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Slow: ")
                    for _ in range(20):
                        try:
                            s.sendall(b"a")
                        except OSError:
                            break
                        time.sleep(0.08)
                        if time.monotonic() - t1 > 1.0:
                            break
                    s.settimeout(1.5)
                    while True:
                        try:
                            chunk = s.recv(4096)
                            if not chunk:
                                break
                            resp_b += chunk
                        except OSError:
                            break
                dt_b = time.monotonic() - t1
                self.assertIn(b"408", resp_b, f"Expected 408 on slow single header line, got: {resp_b!r}")
                self.assertLess(dt_b, 1.8)

                # (c) Normal HTTP/1.1 keep-alive requests still succeed back-to-back
                with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
                    for _ in range(2):
                        s.sendall(b"GET /api/auth/state HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n")
                        buf = b""
                        while b"\r\n\r\n" not in buf:
                            buf += s.recv(4096)
                        hdr_part, body_part = buf.split(b"\r\n\r\n", 1)
                        self.assertIn(b"200 OK", hdr_part)
                        cl = 0
                        for line in hdr_part.split(b"\r\n")[1:]:
                            if line.lower().startswith(b"content-length:"):
                                cl = int(line.split(b":", 1)[1].strip())
                        while len(body_part) < cl:
                            body_part += s.recv(4096)
                        self.assertIn(b'"version"', body_part)
            finally:
                srv.shutdown()
                srv.server_close()

    # ---- UI ----
    def test_ui_preload_banner_and_i18n_parity(self):
        import re
        self.assertIn("preloadWarnBanner", (self.WEB_SHARE / "index.html").read_text())
        self.assertIn("preloadWarnBanner", read_frontend_js(self.WEB_SHARE))
        js = (self.WEB_SHARE / "i18n.js").read_text()
        m = re.search(r"\bzh\s*:\s*\{", js)
        m_en = re.search(r"\ben\s*:\s*\{", js)
        self.assertTrue(m and m_en)
        a, b = sorted([m.start(), m_en.start()])
        first, second = js[a:b], js[b:]
        key_re = re.compile(r"^\s*[\"']?([A-Za-z0-9_]+)[\"']?\s*:", re.M)
        k1, k2 = set(key_re.findall(first)) - {"en", "zh"}, set(key_re.findall(second)) - {"en", "zh"}
        self.assertEqual(k1 ^ k2, set())
        self.assertIn("ov_preload_warn", k1)

    def test_no_bytecode_in_includes(self):
        root = REPO_ROOT / "config/includes.chroot"
        self.assertEqual([p for p in root.rglob("*") if p.name == "__pycache__" or p.suffix == ".pyc"], [])


class TestGatewayProfileAndUi(unittest.TestCase):
    """Gateway profile resolution, node table, font assets, and legacy split-rule removal."""

    WEB_SHARE = REPO_ROOT / "config/includes.chroot/usr/local/share/appliance-web"

    def test_singbox_geosite_only_rule_not_catchall(self):
        profile = sb_profile.default_gateway_profile("sing-box")
        profile = sb_profile.normalize_gateway_profile(profile)
        profile["route"]["rules"].append({"kind": "route", "geosite": ["cn"], "geoip": ["cn"], "outbound": "direct", "enabled": True})
        compiled, warnings = sb_compile.compile_to_singbox(profile, version_str="1.12.0", ss_share={})
        rules = compiled["route"]["rules"]
        catchalls = [r for r in rules if set(r.keys()) == {"outbound"}]
        self.assertEqual(catchalls, [])
        self.assertTrue(any("geosite/geoip" in w for w in warnings))

    def test_resolve_active_engine_priority(self):
        # Audit F-05: explicit request -> running engine -> autostart -> profile default.
        self.assertEqual(gw_profile.resolve_active_engine("mirage-rs"), "mirage-rs")
        self.assertEqual(gw_profile.resolve_active_engine("sing-box-ebpf"), "sing-box-ebpf")
        with mock.patch.object(metrics_logs_mgr, "read_proxy_status", return_value={"running": True, "active_engine": "mirage-rs"}), \
             mock.patch.object(persistence_mgr, "load_autostart", return_value={"proxy_engine": "sing-box"}):
            self.assertEqual(gw_profile.resolve_active_engine(""), "mirage-rs")
            self.assertEqual(gw_profile.resolve_active_engine("bogus-engine"), "mirage-rs")
        with mock.patch.object(metrics_logs_mgr, "read_proxy_status", return_value={"running": False, "active_engine": ""}), \
             mock.patch.object(persistence_mgr, "load_autostart", return_value={"proxy_engine": "mirage-rs"}):
            self.assertEqual(gw_profile.resolve_active_engine(""), "mirage-rs")
        with mock.patch.object(metrics_logs_mgr, "read_proxy_status", return_value={"running": False, "active_engine": ""}), \
             mock.patch.object(persistence_mgr, "load_autostart", return_value={}):
            self.assertIn(gw_profile.resolve_active_engine(""), sb_profile.SUPPORTED_ENGINES)

    def test_empty_group_warning_wired(self):
        """honk's empty-subgroup diagnostic: a zero-member urltest group must
        be explicitly warned in both the group card and the editor preview
        (matching our compile-time zero-member skip)."""
        js = read_frontend_js(self.WEB_SHARE)
        self.assertIn("renderGwUrltestGroups", js)
        self.assertIn("updateGwGroupPreview", js)
        # group card warning (cnt === 0 branch) + editor preview warning
        self.assertEqual(js.count("emptyWarn"), 2, "empty-group warning must render in the card")
        self.assertEqual(js.count("emptyNote"), 2, "empty-group warning must render in the preview")
        self.assertIn("编译时该组将被跳过", js)
        self.assertIn("编译时被跳过", js)

    def test_node_table_phase15_wired(self):
        """Phase 1.5 quick wins (doona-lite parity): source-grouped node table
        headers, protocol filter dropdown and result counter."""
        html = (self.WEB_SHARE / "index.html").read_text()
        js = read_frontend_js(self.WEB_SHARE)
        css = (self.WEB_SHARE / "app.css").read_text()
        self.assertIn('id="gwNodeProtoFilter"', html)
        self.assertIn('id="mrNodeProtoFilter"', html)
        self.assertIn('id="gwNodeResultCount"', html)
        self.assertIn('id="mrNodeResultCount"', html)
        self.assertIn("gwNodeGroupHeaderHtml", js)
        self.assertIn("gw-node-grp-head", js)
        self.assertIn("gw-node-grp-head", css)
        # Regression (node rows vanished, only headers rendered): the row body
        # inside filtered.forEach must PUSH to rowHtmls — a leftover map-era
        # `return` would be discarded by forEach.
        block = js.split("const rowHtmls = [];")[1].split('tbody.innerHTML = rowHtmls.join("");')[0]
        self.assertIn("rowHtmls.push(`", block)
        self.assertNotIn("return `", block)
        # filter logic consumes the protocol select + change bindings exist
        self.assertIn('wsEl("gwNodeProtoFilter", "mrNodeProtoFilter")', js)
        self.assertIn('$("gwNodeProtoFilter").addEventListener("change", renderGwNodesTable)', js)
        self.assertIn('$("mrNodeProtoFilter").addEventListener("change", renderGwNodesTable)', js)

    def test_bundled_inter_font_and_legacy_split_removed(self):
        """The UI bundles the OFL Inter font and the deprecated Split Rules
        (Advanced) module, routes, DOM, and manifest entry are completely removed."""
        html = (self.WEB_SHARE / "index.html").read_text()
        js = read_frontend_js(self.WEB_SHARE)
        css = (self.WEB_SHARE / "app.css").read_text()
        sbin = (SBIN_DIR / "appliance-web").read_text()
        manifest = (REPO_ROOT / "config/includes.chroot/etc/appliance/persist.manifest").read_text()
        self.assertFalse((LIB_DIR / "gw_splitrules.py").exists())
        for tok in ('id="modalGwSplit"', 'id="btnGwSplitOpen"', 'id="gwSplitComplement"', 'data-sub="gw-split"'):
            self.assertNotIn(tok, html)
        for tok in ("modalGwSplit", "openSplitModal", "/api/proxy/split-rules", "/api/proxy/urltest-groups"):
            self.assertNotIn(tok, js)
        for tok in ("gw_splitrules", "/api/proxy/split-rules", "/api/proxy/urltest-groups"):
            self.assertNotIn(tok, sbin)
        self.assertNotIn("etc/appliance/proxy/split-rules.json", manifest)
        # bundled open fonts (Inter, OFL) + woff2 MIME + CJK system fallback
        self.assertIn('fonts/inter-latin-400.woff2', css)
        self.assertIn('"Inter"', css)
        self.assertIn("PingFang SC", css)
        self.assertIn('".woff2": "font/woff2"', sbin)
        for f in ("inter-latin-400.woff2", "inter-latin-600.woff2", "LICENSE-OFL.txt"):
            self.assertTrue((self.WEB_SHARE / "fonts" / f).is_file(), f"missing bundled font asset {f}")

    def test_rsync_pane_ssh_key_standard_ctrl_height(self):
        """UI regression: #rbRsyncSshKey must render at the standard --ctrl-h
        height, matching #rbRsyncSshPort/#rbRsyncTarget. app.css's
        .row:has(> .btn-sm) input auto-shrink rule only fires when the row
        contains a .btn-sm, so #btnRbGenKey must keep the standard .btn
        height; the input also needs min-width:0 so it stays flush with the
        button, and the pane row uses .rb-rsync-grid (Port | key path |
        Compress ratio grid, single-column stack on <=768px)."""
        html = (self.WEB_SHARE / "index.html").read_text(encoding="utf-8")
        css = (self.WEB_SHARE / "app.css").read_text(encoding="utf-8")
        import re as _re
        btn = _re.search(r'<button\b[^>]*id="btnRbGenKey"[^>]*>', html)
        self.assertIsNotNone(btn, "#btnRbGenKey missing from index.html")
        self.assertNotIn("btn-sm", btn.group(0),
                         "#btnRbGenKey must use the standard .btn height (--ctrl-h), not .btn-sm")
        inp = _re.search(r'<input\b[^>]*id="rbRsyncSshKey"[^>]*>', html)
        self.assertIsNotNone(inp, "#rbRsyncSshKey missing from index.html")
        self.assertIn("min-width:0", _re.sub(r"\s+", "", inp.group(0)),
                      "#rbRsyncSshKey needs min-width:0 flex sizing next to #btnRbGenKey")
        self.assertIn("grid-3 rb-rsync-grid", html,
                      "rsync pane row must use the .rb-rsync-grid ratio layout")
        self.assertIn(".rb-rsync-grid {", css)
        self.assertIn(".grid-3.rb-rsync-grid { grid-template-columns: minmax(0, 1fr); }", css,
                      ".rb-rsync-grid mobile single-column stack rule missing")

    def test_stable_width_vm_action_grid_toast_feedback_and_overwrite_keys(self):
        """UI regression gate for the 2026-12-15 UX batch:
        (1) stable scrollbar gutter + locked .content track => no horizontal
            width jumping when switching tabs with/without a scrollbar;
        (2) desktop .vm-actions is a neat equal-width 3-column grid with the
            stopped-VM Start button spanning the full row;
        (3) unified 2-second auto-dismiss toast with dedup + fade-out, and
            showAlert routing transient feedback to toasts while preserving
            inline banners for persistent/ongoing states only;
        (4) EN/ZH-symmetric overwrite-confirmation i18n keys."""
        import re as _re
        css = (self.WEB_SHARE / "app.css").read_text(encoding="utf-8")
        js = read_frontend_js(self.WEB_SHARE)
        i18n = (self.WEB_SHARE / "i18n.js").read_text(encoding="utf-8")

        # --- Item 2: stable scrollbar gutter + locked content width ---
        html_rule = _re.search(r"\nhtml \{(.*?)\n\}", css, _re.S)
        self.assertIsNotNone(html_rule, "top-level html rule missing")
        self.assertIn("scrollbar-gutter: stable;", html_rule.group(1),
                      "html must reserve a stable scrollbar gutter")
        self.assertIn("@supports not (scrollbar-gutter: stable)", css,
                      "fallback overflow-y:scroll for engines without scrollbar-gutter missing")
        content_rule = _re.search(r"\n\.content \{(.*?)\n\}", css, _re.S)
        self.assertIsNotNone(content_rule, ".content rule missing")
        self.assertIn("min-width: 0; overflow-x: clip;", content_rule.group(1),
                      ".content must lock its track width against tab-panel growth")
        self.assertIn('.content > [id^="tab-"] { width: 100%; min-width: 0; }', css,
                      "tab panels must be pinned to the full content width")

        # --- Item 3: neat desktop VM action grid ---
        vm_rule = _re.search(r"\n\.vm-actions \{(.*?)\n\}", css, _re.S)
        self.assertIsNotNone(vm_rule, "desktop .vm-actions rule missing")
        desktop = vm_rule.group(1)
        self.assertIn("display: grid;", desktop, "desktop .vm-actions must be a CSS Grid")
        self.assertIn("grid-template-columns: repeat(3, minmax(68px, 1fr));", desktop,
                      "desktop .vm-actions must use an equal-width 3-column grid")
        self.assertIn("min-width: 214px; max-width: 264px;", desktop)
        self.assertIn(".vm-actions > .btn-ok:first-child { grid-column: 1 / -1; }", css,
                      "stopped-VM Start button must span the full first row")
        mobile_vm = _re.search(r"\.vm-actions \{[^}]*min-width: 0; max-width: none;[^}]*\}", css)
        self.assertIsNotNone(mobile_vm, "mobile .vm-actions full-width override rule missing")
        mobile = mobile_vm.group(0)
        self.assertIn("grid-template-columns: repeat(3, minmax(0, 1fr));", mobile,
                      "mobile .vm-actions must keep the 3-col grid")
        self.assertIn("gap: 6px;", mobile)
        self.assertIn("width: 100%;", mobile)

        # --- Item 4: unified 2s toast + showAlert routing ---
        self.assertIn("const ttl = Number(durationMs) > 0 ? Number(durationMs) : 2000;", js,
                      "showToast default TTL must be 2000 ms")
        self.assertIn("el.dataset.toastText === msg", js, "toast dedup by message text missing")
        self.assertIn(".toast-item.is-leaving {", css, "toast fade-out class missing")
        self.assertIn("transition: opacity 160ms var(--ease-out)", css)
        self.assertRegex(js, r"function showAlert\(id, type, text, opts\) \{")
        self.assertIn("opts.inline === true", js, "explicit inline-alert opt-in missing")
        self.assertIn('textStr.startsWith("\u23f3")', js, "ongoing (\u23f3) tasks must keep inline banners")
        self.assertIn('id === "vmListMsg" && /libvirtd/i.test(textStr)', js,
                      "persistent libvirtd-unavailable notice must stay inline")
        self.assertRegex(js, r"hideAlert\(id\);\s*\n\s*if \(textStr\) showToast\(type, textStr, 2000\);",
                         "transient feedback must clear the inline banner and emit a 2s toast")

        # --- Item 1 frontend: overwrite confirmation wiring ---
        self.assertRegex(js, r"async function uploadVmImage\(")
        self.assertIn('overwrite ? "&overwrite=1" : ""', js,
                      "confirmed overwrite must append overwrite=1 to the upload URL")
        self.assertIn("xhr.status === 409", js, "HTTP 409 duplicate conflict must be handled")
        self.assertIn('t("img_upload_conflict")', js)
        self.assertIn('tf("img_upload_dup_inuse"', js, "running-VM mount warning variant missing")

        # --- Item 1 i18n: EN/ZH symmetric overwrite keys ---
        for k in ("img_upload_dup_title", "img_upload_dup_confirm", "img_upload_dup_inuse",
                  "img_upload_dup_replace_btn", "img_upload_conflict"):
            self.assertEqual(i18n.count(k + ":"), 2, f"i18n key {k} must exist in en+zh")
        m_zh = _re.search(r"\bzh\s*:\s*\{", i18n)
        m_en = _re.search(r"\ben\s*:\s*\{", i18n)
        self.assertTrue(m_en and m_zh)
        a, b = sorted([m_en.start(), m_zh.start()])
        en_sec, zh_sec = i18n[a:b], i18n[b:]
        for k, ph in (("img_upload_dup_confirm", {"name", "size"}), ("img_upload_dup_inuse", {"name", "size", "vms"})):
            en_ph = set(_re.findall(r"\{(\w+)\}", _re.search(rf"{k}:\s*\"([^\"]*)\"", en_sec).group(1)))
            zh_ph = set(_re.findall(r"\{(\w+)\}", _re.search(rf"{k}:\s*\"([^\"]*)\"", zh_sec).group(1)))
            self.assertEqual(en_ph, ph, f"EN placeholders mismatch for {k}")
            self.assertEqual(zh_ph, ph, f"ZH placeholders mismatch for {k}")

        # --- Mobile topbar unsaved balanced 2-row grid (no diagonal flex-wrap staircase) ---
        self.assertIn(".topbar:has(#unsavedWrap:not(.hidden)) {", css)
        self.assertIn(":root:has(#unsavedWrap:not(.hidden)) { --topbar-h: 96px; }", css)
        self.assertIn("grid-row: 2; grid-column: 2 / 4;", css)

    def test_typography_hierarchy_seamless_scrollbars_and_tightened_copy(self):
        """UI regression gate for the 2026-12-16 typography / scrollbar / copy
        refinement pass:
        (1) .muted is de-emphasized (weight 300, 11.5px) while inline
            warn/err-colored warnings keep authoritative weight;
        (2) seamless theme-matched thin scrollbars (standard + webkit) coexist
            with the preserved scrollbar-gutter: stable and the hidden
            .subtabs scrollbar;
        (3) focal hierarchy: card h2 and KPI values >= 16px with tabular-nums;
        (4) zero hardcoded hex colors outside the :root token blocks;
        (5) tightened ZH copy drops colloquialisms while EN/ZH key parity and
            every {placeholder} invariant stay intact."""
        import re as _re
        css = (self.WEB_SHARE / "app.css").read_text(encoding="utf-8")
        i18n = (self.WEB_SHARE / "i18n.js").read_text(encoding="utf-8")

        # --- (1) lightweight de-emphasized descriptions ---
        muted_rule = _re.search(r"\n\.muted \{(.*?)\n\}", css, _re.S)
        self.assertIsNotNone(muted_rule, ".muted rule missing")
        self.assertIn("font-weight: 300;", muted_rule.group(1),
                      ".muted must be de-emphasized with thin weight 300")
        self.assertIn("font-size: 11.5px;", muted_rule.group(1))
        guard = _re.search(r"\.muted\[style\*=\"--warn-text\"\][^{]*\{([^}]*)\}", css)
        self.assertIsNotNone(guard,
                             "warn/err-colored inline warnings must keep authoritative weight")
        self.assertIn("font-weight: 400;", guard.group(1))
        for helper in (".sr-form-hint", ".brand-sub", ".sidebar-footer",
                       ".kbd-hint", ".ov-deg-detail"):
            self.assertIn(helper, css, f"helper class {helper} missing")

        # --- (2) seamless minimalist scrollbars ---
        self.assertIn("scrollbar-width: thin;", css,
                      "thin standard-engine scrollbar width missing")
        self.assertIn("scrollbar-color:", css)
        self.assertIn("::-webkit-scrollbar { width: 6px; height: 6px; }", css)
        self.assertIn("html::-webkit-scrollbar { width: 7px; height: 7px; }", css)
        self.assertIn("::-webkit-scrollbar-track { background: transparent; }", css)
        self.assertIn("::-webkit-scrollbar-thumb {", css)
        self.assertIn("::-webkit-scrollbar-thumb:hover", css)
        self.assertIn("::-webkit-scrollbar-thumb:active", css)
        # preserved invariants from the stable-width batch
        html_rule = _re.search(r"\nhtml \{(.*?)\n\}", css, _re.S)
        self.assertIsNotNone(html_rule)
        self.assertIn("scrollbar-gutter: stable;", html_rule.group(1),
                      "scrollbar-gutter: stable must survive the scrollbar pass")
        self.assertIn("@supports not (scrollbar-gutter: stable)", css)
        self.assertIn(".subtabs::-webkit-scrollbar { display: none; }", css,
                      ".subtabs hidden scrollbar must stay intact")

        # --- (3) focal typography hierarchy ---
        h2_rule = _re.search(r"\n\.card h2 \{([^}]*)\}", css)
        self.assertIsNotNone(h2_rule)
        m = _re.search(r"font-size: ([\d.]+)px;", h2_rule.group(1))
        self.assertIsNotNone(m)
        self.assertGreaterEqual(float(m.group(1)), 16.0, ".card h2 must be >= 16px")
        statv_rule = _re.search(r"\n\.stat \.v \{([^}]*)\}", css)
        self.assertIsNotNone(statv_rule)
        m = _re.search(r"font-size: ([\d.]+)px;", statv_rule.group(1))
        self.assertIsNotNone(m)
        self.assertGreaterEqual(float(m.group(1)), 16.0, ".stat .v KPI must be >= 16px")
        self.assertIn("font-variant-numeric: tabular-nums;", statv_rule.group(1))

        # --- (4) zero hardcoded hex colors outside :root token blocks ---
        stripped = _re.sub(r':root(?:\[data-theme="light"\])?\s*\{[^}]*\}', '', css)
        self.assertEqual(_re.findall(r"#[0-9a-fA-F]{3,8}\b", stripped), [],
                         "hardcoded hex color found outside :root token blocks")

        # --- (5) tightened copy + i18n invariants ---
        m_zh = _re.search(r"\bzh\s*:\s*\{", i18n)
        m_en = _re.search(r"\ben\s*:\s*\{", i18n)
        self.assertTrue(m_en and m_zh)
        a, b = sorted([m_en.start(), m_zh.start()])
        en_sec, zh_sec = i18n[a:b], i18n[b:]

        def _val(sec, key):
            hit = _re.search(rf'{key}:\s*"([^"]*)"', sec)
            self.assertIsNotNone(hit, f"i18n key {key} missing")
            return hit.group(1)

        self.assertNotIn("一键", _val(zh_sec, "bird_gen_btn"),
                         "colloquial 一键 must be gone from bird_gen_btn")
        self.assertNotIn("请确认", _val(zh_sec, "confirm_title"),
                         "colloquial 请确认 must be gone from confirm_title")
        self.assertNotIn("请使用", _val(zh_sec, "login_desc"))

        # EN/ZH key parity
        key_re = _re.compile(r"^\s*([A-Za-z0-9_]+)\s*:", _re.M)
        k_en = set(key_re.findall(en_sec)) - {"en", "zh"}
        k_zh = set(key_re.findall(zh_sec)) - {"en", "zh"}
        self.assertEqual(k_en ^ k_zh, set(), "i18n EN/ZH key parity broken")

        # {placeholder} invariants across every parametric key
        ph_keys = ("brand_sub", "rollback_banner", "fw_rollback_banner",
                   "ota_layout_badge", "bird_bypass_more",
                   "log_pol_saved_restart", "rb_list_dir_missing",
                   "img_upload_dup_confirm", "img_upload_dup_inuse",
                   "ov_deg_preload_detail", "ov_deg_boot_detail",
                   "ov_deg_bird_detail", "ov_deg_proxy_down_active_detail",
                   "ov_deg_proxy_down_autostart_detail", "ov_deg_ebpf_detail",
                   "ov_deg_urltest_empty_detail", "ov_deg_oom_title",
                   "ov_deg_oom_detail", "ov_deg_mem_high_title",
                   "ov_deg_mem_high_detail", "ov_deg_mem_low_detail")
        for k in ph_keys:
            en_ph = set(_re.findall(r"\{(\w+)\}", _val(en_sec, k)))
            zh_ph = set(_re.findall(r"\{(\w+)\}", _val(zh_sec, k)))
            self.assertEqual(en_ph, zh_ph, f"EN/ZH placeholder mismatch for {k}")
        self.assertEqual(set(_re.findall(r"\{(\w+)\}", _val(en_sec, "rollback_banner"))), {"sec"})
        self.assertEqual(set(_re.findall(r"\{(\w+)\}", _val(zh_sec, "img_upload_dup_inuse"))),
                         {"name", "size", "vms"})


class TestStaticIntegrity(unittest.TestCase):
    """Audit F-01/F-08/F-16/F-17: structural gates against refactor regressions."""

    WEB_SHARE = REPO_ROOT / "config/includes.chroot/usr/local/share/appliance-web"

    def test_appliance_web_shebang_and_tls_wiring(self):
        src = (SBIN_DIR / "appliance-web").read_text()
        self.assertTrue(src.splitlines()[0].startswith("#!"),
                        "appliance-web must keep its shebang on line 1 (audit F-01)")
        # F-08: per-connection TLS handshake in the worker thread, never on the listen socket
        self.assertIn("self._ssl_context.wrap_socket(request, server_side=True)", src)
        self.assertNotIn("ctx.wrap_socket(tls_httpd.socket", src)
        # F-17: listeners are closed in the finally block
        self.assertIn("server_close()", src)

    def test_app_js_no_temporal_dead_zone_regressions(self):
        """Regression gate for the runDelayProbe TDZ bug ("Cannot access 'eng'
        before initialization" on every node delay test): a `const`/`let`
        re-declaration inside a nested block puts earlier same-name references
        in that block into the temporal dead zone.

        Heuristic detector: for every `const X`/`let X` declaration, scan the
        lines above it within the same brace block (char-level depth tracking,
        sibling if/else blocks handled via per-line minimum depth) for a bare
        use of X. Known-safe module-level forward references (functions defined
        before the `let` but invoked only after module init) are whitelisted.
        """
        import re as _re
        lines = read_frontend_js(self.WEB_SHARE).splitlines()

        # Whitelist: module-scope `let`s referenced from hoisted function
        # bodies that only run after the declaration statement executed.
        ALLOWED = {"gwProfile", "gwProfileDirty", "gwSingboxProfile", "gwSingboxDirty",
                   "gwMirageProfile", "gwMirageDirty", "gwLoadedOnce", "gwEditSubId",
                   "pendingDelBuiltinTbl", "el", "inp"}

        def _strip(code):
            code = _re.sub(r'"(?:[^"\\]|\\.)*"', '""', code)
            code = _re.sub(r"'(?:[^'\\]|\\.)*'", "''", code)
            code = _re.sub(r"`(?:[^`\\]|\\.)*`", "``", code)
            return _re.sub(r"//.*$", "", code)

        depth_after, depth_min, depth_start = [], [], []
        d = 0
        for line in lines:
            c = _strip(line)
            depth_start.append(d)
            mn = d
            for ch in c:
                if ch == "{":
                    d += 1
                elif ch == "}":
                    d -= 1
                    mn = min(mn, d)
            depth_after.append(d)
            depth_min.append(mn)

        token = _re.compile(r"\b(const|let)\s+([A-Za-z_$][\w$]*)\s*=")
        issues = []
        for i, line in enumerate(lines):
            m = token.search(_strip(line))
            if not m:
                continue
            name = m.group(2)
            if name in ALLOWED:
                continue
            decl_depth = depth_start[i]  # block level the declaration lives in
            j = i - 1
            while j >= 0:
                if depth_min[j] < decl_depth:
                    break  # a block closed between the use and the declaration
                cj = _strip(lines[j])
                # Only references whose OWN block level equals the declaration's
                # block level can hit this declaration's TDZ (nested references
                # resolve to inner declarations; sibling blocks are separated by
                # a closing line caught above).
                if (depth_start[j] == decl_depth
                        and _re.search(r"(?<![.\w$'\"`])" + _re.escape(name) + r"(?![\w$])", cj)
                        and not token.search(cj)
                        and not _re.search(r"\b(const|let|var|function|class)\s+" + _re.escape(name) + r"\b", cj)):
                    issues.append((i + 1, name, j + 1))
                    break
                j -= 1
        self.assertEqual(issues, [], f"frontend js TDZ regressions (decl line, name, use line): {issues}")

        # Targeted assertion: runDelayProbe must declare `eng` exactly once.
        src_blob = "\n".join(lines)
        fn_start = src_blob.index("async function runDelayProbe(")
        fn_end = src_blob.index("\n  window._testGwNode", fn_start)
        fn_body = src_blob[fn_start:fn_end]
        self.assertEqual(len(_re.findall(r"\b(?:const|let)\s+eng\s*=", fn_body)), 1,
                         "runDelayProbe must not redeclare `eng` (TDZ regression)")


    def test_cross_module_symbol_references(self):
        # Audit F-16/R-07.4: every `module.attr` reference to a sibling lib module
        # must resolve — catches split-refactor regressions, including names used
        # inside f-strings (Python 3.11 tokenizer blind spot). Covers the
        # python3-shebang scripts under usr/local/sbin too, plus `import x as y`
        # aliases and `from mod import sym` existence.
        import ast
        modules = {}
        for py in sorted(LIB_DIR.glob("*.py")):
            modules[py.stem] = importlib.import_module(py.stem)
        targets = sorted(LIB_DIR.glob("*.py"))
        for py in sorted(SBIN_DIR.iterdir()):
            if not py.is_file():
                continue
            try:
                first = py.read_text(encoding="utf-8", errors="ignore").splitlines()[:1]
            except OSError:
                continue
            if first and "python3" in first[0]:
                targets.append(py)
        missing = []
        for py in targets:
            tree = ast.parse(py.read_text(encoding="utf-8"), filename=str(py))
            aliases = {}
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for a in node.names:
                        if a.name in modules:
                            aliases[a.asname or a.name] = a.name
                elif isinstance(node, ast.ImportFrom) and node.module in modules:
                    m = modules[node.module]
                    for a in node.names:
                        if a.name != "*" and not hasattr(m, a.name):
                            missing.append(f"{py.name}:{node.lineno}: from {node.module} import {a.name}")
            for node in ast.walk(tree):
                if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                    mname = aliases.get(node.value.id) or (node.value.id if node.value.id in modules else None)
                    if mname and not hasattr(modules[mname], node.attr):
                        missing.append(f"{py.name}:{node.lineno}: {node.value.id}.{node.attr}")
        self.assertEqual(missing, [], "missing cross-module symbols:\n" + "\n".join(missing))

    def test_tls_handshake_does_not_block_accept_loop(self):
        # Audit R-07.1: a stalled TLS client (connected, sends nothing) must NOT
        # freeze the accept loop — a second TLS request completes promptly and
        # the connection semaphore is not leaked.
        import socket as _sock
        import ssl as _ssl
        import threading
        import time
        mod = _load_appliance_web()
        with tempfile.TemporaryDirectory() as td:
            crt, key = mod.ensure_self_signed_tls_cert(Path(td), "localhost")
            ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = _ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(str(crt), str(key))
            handler = mod.make_handler(80)
            srv = mod.ReusableThreadingHTTPServer(("127.0.0.1", 0), handler, ssl_context=ctx)
            port = srv.server_address[1]
            with mock.patch.object(mod, "REQUEST_SOCKET_TIMEOUT", 5):
                t = threading.Thread(target=srv.serve_forever, daemon=True)
                t.start()
                stalled = None
                tls2 = None
                try:
                    stalled = _sock.create_connection(("127.0.0.1", port))
                    stalled.settimeout(8)
                    c2 = _ssl.create_default_context()
                    c2.check_hostname = False
                    c2.verify_mode = _ssl.CERT_NONE
                    s2 = _sock.create_connection(("127.0.0.1", port))
                    s2.settimeout(5)
                    tls2 = c2.wrap_socket(s2, server_hostname="localhost")
                    t0 = time.monotonic()
                    tls2.sendall(b"GET /api/auth/state HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                    data = tls2.recv(4096)
                    elapsed = time.monotonic() - t0
                    self.assertIn(b"HTTP/1.1", data, "second TLS request must be served")
                    self.assertLess(elapsed, 2.5, f"accept loop blocked by stalled handshake ({elapsed:.2f}s)")
                finally:
                    if tls2 is not None:
                        try:
                            tls2.close()
                        except OSError:
                            pass
                    srv.shutdown()
                    srv.server_close()
                    if stalled is not None:
                        try:
                            stalled.close()
                        except OSError:
                            pass

    def test_tls_saturated_listener_no_plaintext_503(self):
        # Audit R-06/V-09: with the connection semaphore exhausted, a TLS
        # listener must NOT reply with a plaintext "HTTP/1.1 503".
        import socket as _sock
        import ssl as _ssl
        import threading
        mod = _load_appliance_web()
        with tempfile.TemporaryDirectory() as td:
            crt, key = mod.ensure_self_signed_tls_cert(Path(td), "localhost")
            ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = _ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(str(crt), str(key))
            handler = mod.make_handler(80)
            with mock.patch.object(mod, "MAX_CONCURRENT_CONNS", 1):
                srv = mod.ReusableThreadingHTTPServer(("127.0.0.1", 0), handler, ssl_context=ctx)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            # Occupy the single semaphore slot with a stalled raw connection,
            # then connect once more: the busy-path must close silently.
            busy = _sock.create_connection(("127.0.0.1", port))
            busy.settimeout(3)
            try:
                extra = _sock.create_connection(("127.0.0.1", port))
                extra.settimeout(3)
                data = extra.recv(4096)
                self.assertEqual(data, b"", "busy TLS connection must be closed, not plaintext 503")
                extra.close()
            finally:
                srv.shutdown()
                srv.server_close()
                try:
                    busy.close()
                except OSError:
                    pass


class TestExternalAuditFixes(unittest.TestCase):
    """AUDIT-EXTERNAL-REVIEW-2026-12-12: E-01..E-14 regression coverage."""

    WEB_SHARE = REPO_ROOT / "config/includes.chroot/usr/local/share/appliance-web"

    # ---- E-08: openssl envelope encryption --------------------------------
    def test_backup_crypto_roundtrip_and_wrong_passphrase(self):
        data = os.urandom(4096)
        enc = backup_crypto.encrypt_bytes(data, "correct horse battery")
        self.assertTrue(backup_crypto.is_encrypted(enc))
        self.assertFalse(backup_crypto.is_encrypted(data))
        self.assertTrue(enc.startswith(backup_crypto.MAGIC))
        # M1: encrypt_bytes now emits APPLNC2 (Encrypt-then-MAC) envelopes.
        self.assertEqual(backup_crypto.MAGIC, backup_crypto.MAGIC_V2)
        info = backup_crypto.inspect_envelope(enc)
        self.assertTrue(info["encrypted"])
        self.assertEqual(info["version"], 2)
        self.assertTrue(info["authenticated"])
        self.assertEqual(backup_crypto.decrypt_bytes(enc, "correct horse battery"), data)
        with self.assertRaises(ValueError):
            backup_crypto.decrypt_bytes(enc, "wrong-passphrase")
        with self.assertRaises(ValueError):
            backup_crypto.encrypt_bytes(data, "short")

    def test_backup_crypto_stream_headed_roundtrip(self):
        data = os.urandom(70000)
        buf = io.BytesIO()
        backup_crypto.encrypt_stream_headed(io.BytesIO(data), buf, "stream-secret-1")
        raw = buf.getvalue()
        self.assertTrue(backup_crypto.is_encrypted(raw))
        # M1: APPLNC2 envelopes carry a trailing 32-byte HMAC tag after the ciphertext.
        self.assertTrue(raw.startswith(backup_crypto.MAGIC_V2))
        self.assertGreaterEqual(len(raw), len(backup_crypto.MAGIC_V2) + len(data) + backup_crypto.MAC_LEN)
        # decrypt the payload half manually through openssl (same as import path)
        import subprocess as _sp
        body = raw[len(backup_crypto.MAGIC):-backup_crypto.MAC_LEN]
        env = {**os.environ, backup_crypto._PASS_ENV: "stream-secret-1"}
        p = _sp.run(backup_crypto._OSSL_BASE + ["-d", "-in", "-", "-out", "-"],
                    input=body, env=env, stdout=_sp.PIPE, stderr=_sp.PIPE)
        self.assertEqual(p.returncode, 0)
        self.assertEqual(p.stdout, data)

    def test_stream_restore_encrypted_wrong_passphrase_and_roundtrip(self):
        # P3-1: bundles above STREAM_RESTORE_THRESHOLD stream through openssl;
        # a wrong passphrase or corrupted ciphertext must be reported as a
        # decryption failure BEFORE anything is committed (never the misleading
        # "not a gzip file"), and the unencrypted streaming branch must not drop
        # the leading bytes it already consumed for envelope detection.
        import contextlib

        pass_ok = "stream-secret-1"
        pass_bad = "definitely-not-the-passphrase"

        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "root"
            (root / "etc").mkdir(parents=True)
            (root / "etc/hostname").write_text("p3-stream-box\n", encoding="utf-8")

            enc_buf = io.BytesIO()
            pm_backup_stream.stream_backup_export(enc_buf, include_images=False, root_dir=root, passphrase=pass_ok)
            enc_blob = enc_buf.getvalue()
            plain_buf = io.BytesIO()
            pm_backup_stream.stream_backup_export(plain_buf, include_images=False, root_dir=root)
            plain_blob = plain_buf.getvalue()
            # Both bundles must exceed the patched 64-byte threshold so the
            # large-streaming branch (not the buffered one) is exercised.
            self.assertGreater(len(enc_blob), 64)
            self.assertGreater(len(plain_blob), 64)

            usb = Path(td) / "usb"
            (usb / "v2").mkdir(parents=True)
            sentinel = b"SENTINEL-PRE-EXISTING-STATE"
            (usb / "v2/state.tar.gz").write_bytes(sentinel)

            @contextlib.contextmanager
            def _fake_mount(_mode="rw"):
                yield usb, "/dev/fakeusb"

            @contextlib.contextmanager
            def _fake_lock():
                yield

            def _import(blob, pw=""):
                with mock.patch.object(pm_backup_stream, "STREAM_RESTORE_THRESHOLD", 64), \
                     mock.patch.object(persistence_mgr, "mount_persistence", side_effect=_fake_mount), \
                     mock.patch.object(persistence_mgr, "appliance_lock", side_effect=_fake_lock), \
                     mock.patch.object(persistence_mgr, "MANIFEST_FILE", Path(td) / "no-manifest"), \
                     mock.patch.object(persistence_mgr, "RAM_VM_DIR", Path(td) / "ramvm"):
                    return pm_backup_stream.import_backup_stream(io.BytesIO(blob), len(blob), passphrase=pw)

            # 1. Encrypted large stream + wrong passphrase -> decryption error,
            #    nothing written or rewritten on the target.
            with self.assertRaises(ValueError) as cm:
                _import(enc_blob, pw=pass_bad)
            msg = str(cm.exception)
            self.assertIn("Decryption failed", msg)
            self.assertIn("wrong passphrase", msg)
            self.assertNotIn("gzip", msg)
            self.assertEqual((usb / "v2/state.tar.gz").read_bytes(), sentinel)
            self.assertEqual(sorted(pp.name for pp in (usb / "v2").iterdir()), ["state.tar.gz"])

            # 2. Encrypted large stream + corrupted ciphertext (magic intact) ->
            #    same decryption error, target directory stays clean.
            corrupted = backup_crypto.MAGIC + bytes(b ^ 0x5A for b in enc_blob[len(backup_crypto.MAGIC):])
            with self.assertRaises(ValueError) as cm:
                _import(corrupted, pw=pass_ok)
            self.assertIn("Decryption failed", str(cm.exception))
            self.assertEqual((usb / "v2/state.tar.gz").read_bytes(), sentinel)
            self.assertEqual(sorted(pp.name for pp in (usb / "v2").iterdir()), ["state.tar.gz"])

            # 3. Encrypted large stream + correct passphrase -> successful restore.
            res = _import(enc_blob, pw=pass_ok)
            self.assertTrue(res["ok"])
            self.assertGreaterEqual(res["file_count"], 1)
            with tarfile.open(fileobj=io.BytesIO((usb / "v2/state.tar.gz").read_bytes()), mode="r:gz") as stf:
                self.assertIn("etc/hostname", stf.getnames())

            # 4. Unencrypted large stream -> _PrefixedReader must re-attach the
            #    consumed head (no lost first 8 bytes).
            res = _import(plain_blob)
            self.assertTrue(res["ok"])
            self.assertGreaterEqual(res["file_count"], 1)
            with tarfile.open(fileobj=io.BytesIO((usb / "v2/state.tar.gz").read_bytes()), mode="r:gz") as stf:
                names = stf.getnames()
            self.assertIn("etc/hostname", names)
            self.assertIn("manifest.json", names)

    # ---- E-08: remote backup config surface -------------------------------
    def test_remote_backup_encrypt_config_fields(self):
        d = remote_backup_mgr._default_config()
        self.assertIn("encrypt", d)
        self.assertIn("encryption_passphrase", d)
        self.assertIn("encryption_passphrase", remote_backup_mgr.SECRET_FIELDS)
        masked = remote_backup_mgr._mask_config_for_ui({**d, "encryption_passphrase": "s3cr3tpass"})
        self.assertEqual(masked["encryption_passphrase"], "")
        self.assertTrue(masked["has_secrets"]["encryption_passphrase"])
        with self.assertRaises(ValueError):
            remote_backup_mgr._validate_provider_fields(
                {"provider": "webdav", "webdav_url": "https://x.example/d/", "encrypt": True, "encryption_passphrase": ""})

    # ---- E-10: OTA status TTL cache & read-only confirm -------------------
    def test_ota_status_cache_invalidated_on_writes(self):
        # The cache helpers exist and invalidation is wired into every state
        # transition that mutates grubenv.
        self.assertTrue(hasattr(ota_mgr, "invalidate_ota_status_cache"))
        self.assertGreaterEqual(ota_mgr._OTA_STATUS_TTL_SEC, 1.0)
        src = (REPO_ROOT / "config/includes.chroot/usr/local/sbin/appliance-ota-confirm").read_text()
        self.assertIn("/api/auth/state", src)  # E-13.2 liveness probe

    def test_confirm_current_slot_reads_grubenv_readonly_first(self):
        src = (REPO_ROOT / "config/includes.chroot/usr/local/lib/appliance-web/ota_mgr.py").read_text()
        fn = src[src.index("def confirm_current_slot"):]
        fn = fn[:fn.index("\ndef ", 10)]
        # E-01: the steady-state early return must happen BEFORE any rw mount
        ro_idx = fn.index('mount_boot_partition("ro"')
        rw_idx = fn.find('mount_boot_partition("rw"')
        self.assertGreater(rw_idx, ro_idx, "rw mount must come after the read-only stability check")
        early_return = fn.index("return", ro_idx)
        self.assertLess(early_return, rw_idx, "steady state must return before any rw mount")
        self.assertIn("invalidate_ota_status_cache", fn)

    # ---- E-11: POST pre-auth & backoff eviction ---------------------------
    def test_post_preauth_whitelist_and_eviction_order(self):
        src = (REPO_ROOT / "config/includes.chroot/usr/local/sbin/appliance-web").read_text()
        self.assertIn('path not in ("/api/first-boot", "/api/auth/login")', src)
        # eviction prefers non-banned, lowest (until, cnt)
        self.assertIn("FAILED_ATTEMPTS[k][1] > now else 0", src)

    # ---- E-13.1: pty_ws spawns before 101 ---------------------------------
    def test_pty_ws_handshake_after_spawn(self):
        src = (LIB_DIR / "pty_ws.py").read_text()
        popen_idx = src.index("subprocess.Popen")
        hs_idx = src.index("sock.sendall(handshake)")
        self.assertGreater(hs_idx, popen_idx, "101 must be sent only after Popen succeeds")

    # ---- E-04/E-03: build & release gates ---------------------------------
    def test_build_disk_image_stamps_fresh_build_info(self):
        src = (REPO_ROOT / "tools/build-disk-image.sh").read_text()
        self.assertIn("version mismatch", src)
        self.assertIn("squashfs_sha256", src)
        self.assertIn("built_at", src)

    def test_verify_release_img_freshness_and_pkg_gate(self):
        src = (REPO_ROOT / "tools/verify-release.sh").read_text()
        self.assertIn("img.gz", src)
        self.assertIn("-ot", src)  # staleness comparison
        self.assertIn("package-lists", src)

    # ---- E-02: hydrate factory-reset truthfulness --------------------------
    def test_hydrate_factory_reset_reports_failure(self):
        src = (REPO_ROOT / "config/includes.chroot/etc/initramfs-tools/scripts/init-bottom/appliance-hydrate").read_text()
        self.assertIn("factory-reset-failed", src)
        self.assertIn("degraded", src)
        # persistence_mgr must refuse silent overwrite after a failed reset
        pm_src = (LIB_DIR / "persistence_mgr.py").read_text()
        self.assertIn('("blank", "error", "degraded")', pm_src)

    # ---- E-07: HTTPS exposure surface --------------------------------------
    def test_https_surface_wiring(self):
        ws_src = (LIB_DIR / "web_system.py").read_text()
        self.assertIn("TLS_PORT", ws_src)
        self.assertIn("https_url", ws_src)
        sbin_src = (REPO_ROOT / "config/includes.chroot/usr/local/sbin/appliance-web").read_text()
        self.assertIn("web_system.TLS_PORT = args.tls_port", sbin_src)
        self.assertIn("https_url", sbin_src)
        app_js = read_frontend_js(self.WEB_SHARE)
        self.assertIn("proto_https_available", app_js)

    # ---- E-14: rsync key generation ----------------------------------------
    def test_rsync_genkey_endpoint_wiring(self):
        self.assertTrue(hasattr(remote_backup_mgr, "generate_rsync_ssh_key"))
        sbin_src = (REPO_ROOT / "config/includes.chroot/usr/local/sbin/appliance-web").read_text()
        self.assertIn("/api/backup/remote/genkey", sbin_src)
        app_js = read_frontend_js(self.WEB_SHARE)
        self.assertIn("btnRbGenKey", app_js)

    # ---- E-12: hostname-change cert rotation -------------------------------
    def test_tls_cert_rotation_wiring(self):
        src = (REPO_ROOT / "config/includes.chroot/usr/local/sbin/appliance-web").read_text()
        self.assertIn("def ensure_self_signed_tls_cert(cert_dir: Path, hostname: str = \"\", force: bool = False)", src)
        self.assertIn("_tls_cert_matches_hostname", src)
        self.assertIn("ensure_self_signed_tls_cert(TLS_CERT_DIR, hostname, force=True)", src)
        self.assertIn("TLS_CERT_DIR = Path(args.tls_cert_dir)", src)

    # ---- E-08: export token bridge ------------------------------------------
    def test_export_token_single_use(self):
        sbin_src = (REPO_ROOT / "config/includes.chroot/usr/local/sbin/appliance-web").read_text()
        self.assertIn("_issue_export_token", sbin_src)
        self.assertIn("_consume_export_token", sbin_src)
        # token never lands in a persistent query string — only single use
        self.assertIn("_EXPORT_TOKENS.pop(token, None)", sbin_src)


class TestPhase2ConcurrencyAndFinal(unittest.TestCase):
    """Phase 2 (honk absorption): P4 revision/If-Match optimistic concurrency
    + P5 per-group `final` (honk invalid-group-final-target semantics)."""

    def test_revision_in_overview_and_conflict_on_apply(self):
        with tempfile.TemporaryDirectory() as td:
            prof_p = Path(td) / "profile.json"
            with mock.patch.object(gw_profile, "PROFILE_CONF", prof_p):
                # overview exposes a revision token
                prof_p.write_text(json.dumps(sb_profile.default_gateway_profile("sing-box")))
                ov = gw_profile.get_gateway_profile_overview("sing-box")
                self.assertRegex(ov["revision"], r"^[0-9a-f]{16}$")
                rev = ov["revision"]
                # wrong revision -> 409-style conflict carrying the current one
                with self.assertRaises(gw_profile.ProfileRevisionConflict) as ctx:
                    gw_profile.apply_gateway_profile(
                        sb_profile.default_gateway_profile("sing-box"),
                        engine="sing-box", activate=False, expected_revision="deadbeef")
                self.assertEqual(ctx.exception.revision, rev)
                # correct revision -> passes
                res = gw_profile.apply_gateway_profile(
                    sb_profile.default_gateway_profile("sing-box"),
                    engine="sing-box", activate=False, expected_revision=rev)
                self.assertTrue(res["ok"])
                self.assertRegex(res["revision"], r"^[0-9a-f]{16}$")
                # legacy callers (no revision) stay compatible
                res2 = gw_profile.apply_gateway_profile(
                    sb_profile.default_gateway_profile("sing-box"), engine="sing-box", activate=False)
                self.assertTrue(res2["ok"])

    def test_group_final_validation_and_compile_emulation(self):
        with tempfile.TemporaryDirectory() as td:
            prof_p = Path(td) / "profile.json"
            with mock.patch.object(gw_profile, "PROFILE_CONF", prof_p):
                prof = sb_profile.default_gateway_profile("sing-box")
                prof["nodes"] = [
                    {"tag": "n-hk", "name": "HK", "enabled": True, "type": "shadowsocks",
                     "server": "10.0.0.1", "server_port": 8388, "method": "aes-256-gcm", "password": "x"},
                ]
                # unknown final target -> rejected at apply time (honk semantics)
                prof["urltest_groups"] = [{"tag": "g1", "match_mode": "all", "final": "ghost-group"}]
                with self.assertRaises(ValueError):
                    gw_profile.apply_gateway_profile(prof, engine="sing-box", activate=False)
                # valid finals accepted; empty group + final compiles as
                # single-member urltest instead of being silently dropped
                prof["urltest_groups"] = [{"tag": "g1", "match_mode": "all", "final": "direct"}]
                res = gw_profile.apply_gateway_profile(prof, engine="sing-box", activate=False)
                content = json.loads(res["compiled_content"])
                ut = [o for o in content.get("outbounds", [])
                      if o.get("type") == "urltest" and o.get("tag") == "g1"]
                self.assertEqual(len(ut), 1)
                self.assertEqual(ut[0]["outbounds"], ["direct"])
                # node-tag final also compiles
                prof["urltest_groups"] = [{"tag": "g2", "match_mode": "all", "final": "n-hk"}]
                res = gw_profile.apply_gateway_profile(prof, engine="sing-box", activate=False)
                content = json.loads(res["compiled_content"])
                ut2 = [o for o in content.get("outbounds", [])
                       if o.get("type") == "urltest" and o.get("tag") == "g2"]
                self.assertEqual(len(ut2), 1)
                self.assertEqual(ut2[0]["outbounds"], ["n-hk"])
                # empty group WITHOUT final: idx 0 keeps the legacy
                # fallback_first behaviour ([direct]); idx>0 is skipped.
                prof["urltest_groups"] = [{"tag": "g3", "match_mode": "all"}]
                res = gw_profile.apply_gateway_profile(prof, engine="sing-box", activate=False)
                content = json.loads(res["compiled_content"])
                g3 = [o for o in content.get("outbounds", [])
                      if o.get("type") == "urltest" and o.get("tag") == "g3"]
                self.assertEqual(len(g3), 1)
                self.assertEqual(g3[0]["outbounds"], ["direct"])  # legacy first-group fallback
                prof["urltest_groups"] = [{"tag": "gA", "match_mode": "all", "final": "direct"},
                                           {"tag": "gB", "match_mode": "all"}]
                res = gw_profile.apply_gateway_profile(prof, engine="sing-box", activate=False)
                content = json.loads(res["compiled_content"])
                self.assertFalse([o for o in content.get("outbounds", [])
                                  if o.get("type") == "urltest" and o.get("tag") == "gB"])

    def test_phase2_wiring(self):
        sbin_src = (SBIN_DIR / "appliance-web").read_text()
        js = read_frontend_js(TestGatewayProfileAndUi.WEB_SHARE)
        html = (TestGatewayProfileAndUi.WEB_SHARE / "index.html").read_text()
        # sbin: apply route forwards revision + catches the conflict as 409
        self.assertIn('data.get("revision", "")', sbin_src)
        self.assertIn("gw_profile.ProfileRevisionConflict", sbin_src)
        self.assertIn("_send_json(409", sbin_src)
        # frontend: revision tracked, sent, and handled on 409
        self.assertIn("gwProfileRevision", js)
        self.assertIn("e.status === 409", js)
        # group editor has the final field, save/load wired
        self.assertIn('id="gwGrpFinal"', html)
        self.assertIn('final: ($("gwGrpFinal")', js)


class TestSimpleRoutingMode(unittest.TestCase):
    """Simple Routing (简洁分流): presets, dual-engine compilation, apply API, UI/i18n wiring."""

    WEB_SHARE = REPO_ROOT / "config/includes.chroot/usr/local/share/appliance-web"

    @staticmethod
    def _sample_nodes():
        return [
            {
                "tag": "n-hk", "name": "HK 01", "enabled": True, "in_urltest": True,
                "type": "shadowsocks", "server": "10.10.0.1", "server_port": 8388,
                "method": "aes-256-gcm", "password": "secret",
            },
            {
                "tag": "n-us", "name": "US 01", "enabled": True, "in_urltest": True,
                "type": "shadowsocks", "server": "10.10.0.2", "server_port": 8388,
                "method": "aes-256-gcm", "password": "secret",
            },
            {
                "tag": "n-jp", "name": "JP 01", "enabled": True, "in_urltest": True,
                "type": "shadowsocks", "server": "10.10.0.3", "server_port": 8388,
                "method": "aes-256-gcm", "password": "secret",
            },
        ]

    def test_default_simple_routing_disabled_preserves_legacy_compile(self):
        prof = sb_profile.default_gateway_profile("sing-box")
        sr = prof["simple_routing"]
        self.assertFalse(sr["enabled"])
        self.assertEqual(
            [r["id"] for r in sr["rules"]],
            ["sr-cn-direct", "sr-ai", "sr-streaming", "sr-telegram"],
        )
        catalog = sb_profile.list_simple_builtin_sets()
        self.assertGreaterEqual(len(catalog), 20)
        self.assertIn("openai", {c["key"] for c in catalog})

        prof["nodes"] = self._sample_nodes()
        sb_cfg, _ = sb_compile.compile_to_singbox(prof, version_str="1.14.0")
        sb_ob_tags = [o["tag"] for o in sb_cfg["outbounds"]]
        self.assertNotIn("sr-default-auto", sb_ob_tags)
        self.assertFalse(any(t.startswith("sr-fb-") or t.startswith("sr-detour-") for t in sb_ob_tags))

        m_cfg, _ = sb_compile.compile_to_mirage(prof)
        m_ob_tags = [o["tag"] for o in m_cfg["outbounds"]]
        self.assertNotIn("sr-default-auto", m_ob_tags)

    def test_simple_routing_singbox_compile_order_failover_fakedns_mirror_detour(self):
        prof = sb_profile.default_gateway_profile("sing-box")
        prof["nodes"] = self._sample_nodes()
        prof["dns"]["fakeip_enabled"] = True
        prof["simple_routing"] = {
            "enabled": True,
            "default_outbound": "n-hk",
            "fallback_outbounds": ["n-us", "n-jp"],
            "ruleset_mirror": "https://gh-proxy.test/",
            "health_url": "https://www.gstatic.com/generate_204",
            "health_interval": "3m",
            "health_tolerance": 80,
            "rules": [
                {
                    "id": "sr-cn-direct",
                    "name": "CN Direct",
                    "enabled": True,
                    "target": "direct",
                    "fallback": "",
                    "fakedns": False,
                    "builtin_sets": ["private", "geolocation-cn", "cn", "geoip-cn"],
                    "custom_ruleset_urls": [],
                    "domains": [],
                    "ips": [],
                },
                {
                    "id": "sr-ai",
                    "name": "AI",
                    "enabled": True,
                    "target": "n-us",
                    "fallback": "n-jp",
                    "fakedns": True,
                    "builtin_sets": ["openai"],
                    "custom_ruleset_urls": [
                        "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-anthropic.srs",
                    ],
                    "domains": ["full:api.openai.com", "keyword:claude", r"regexp:^gemini\..*$", "chatgpt.com"],
                    "ips": ["198.51.100.0/24"],
                },
                {
                    "id": "sr-ai-block-fb",
                    "name": "Block Fallback Ignored",
                    "enabled": True,
                    "target": "n-us",
                    "fallback": "block",
                    "fakedns": False,
                    "domains": ["fb-ignore.example"],
                },
                {
                    "id": "sr-detour",
                    "name": "Chain Detour",
                    "enabled": True,
                    "target": "n-jp",
                    "detour": "n-hk",
                    "fakedns": False,
                    "domains": ["example.org"],
                },
                {
                    "id": "sr-disabled",
                    "name": "Disabled Rule",
                    "enabled": False,
                    "target": "block",
                    "domains": ["disabled-should-not-exist.example"],
                },
            ],
        }
        cfg, warnings = sb_compile.compile_to_singbox(prof, version_str="1.14.0")
        ob_map = {o["tag"]: o for o in cfg["outbounds"]}

        self.assertIn("sr-default-auto", ob_map)
        self.assertEqual(ob_map["sr-default-auto"]["type"], "urltest")
        self.assertEqual(ob_map["sr-default-auto"]["outbounds"], ["n-hk", "n-us", "n-jp"])
        self.assertEqual(cfg["route"]["final"], "sr-default-auto")

        self.assertIn("sr-fb-sr-ai", ob_map)
        self.assertEqual(ob_map["sr-fb-sr-ai"]["outbounds"], ["n-us", "n-jp"])
        self.assertNotIn("sr-fb-sr-ai-block-fb", ob_map)

        self.assertIn("sr-detour-sr-detour", ob_map)
        self.assertEqual(ob_map["sr-detour-sr-detour"]["detour"], "n-hk")

        r_rules = cfg["route"]["rules"]
        idx_cn = next(i for i, r in enumerate(r_rules) if r.get("ip_is_private") is True and r.get("outbound") == "direct")
        idx_ai = next(i for i, r in enumerate(r_rules) if r.get("outbound") == "sr-fb-sr-ai")
        idx_det = next(i for i, r in enumerate(r_rules) if r.get("outbound") == "sr-detour-sr-detour")
        self.assertLess(idx_cn, idx_ai)
        self.assertLess(idx_ai, idx_det)

        ai_rule = r_rules[idx_ai]
        self.assertEqual(ai_rule["domain"], "api.openai.com")
        self.assertEqual(ai_rule["domain_keyword"], "claude")
        self.assertEqual(ai_rule["domain_regex"], r"^gemini\..*$")
        self.assertIn("chatgpt.com", ai_rule["domain_suffix"])
        self.assertIn("openai.com", ai_rule["domain_suffix"])
        self.assertEqual(ai_rule["ip_cidr"], "198.51.100.0/24")

        all_json = json.dumps(cfg)
        self.assertNotIn("disabled-should-not-exist.example", all_json)

        rs_list = cfg["route"]["rule_set"]
        rs_urls = [rs["url"] for rs in rs_list]
        self.assertEqual(len(rs_urls), len(set(rs_urls)), "rule_set entries must be deduplicated")
        self.assertTrue(all(u.startswith("https://gh-proxy.test/https://raw.githubusercontent.com/") for u in rs_urls))

        dns_rules = cfg["dns"]["rules"]
        self.assertTrue(any(r.get("server") == "dns-fakeip" and r.get("domain") == "api.openai.com" for r in dns_rules))
        self.assertTrue(any(r.get("server") == "dns-remote" and r.get("domain_suffix") == "example.org" for r in dns_rules))
        self.assertTrue(any(r.get("server") == "dns-local" and r.get("rule_set") for r in dns_rules))

    def test_simple_routing_mirage_compile_and_warnings(self):
        prof = sb_profile.default_gateway_profile("mirage-rs")
        prof["nodes"] = self._sample_nodes()
        prof["simple_routing"] = {
            "enabled": True,
            "default_outbound": "n-hk",
            "fallback_outbounds": ["n-us"],
            "rules": [
                {
                    "id": "sr-cn", "name": "CN Direct", "enabled": True,
                    "target": "direct", "builtin_sets": ["private", "cn", "geoip-cn"],
                },
                {
                    "id": "sr-ai", "name": "AI", "enabled": True,
                    "target": "n-us", "fallback": "n-jp", "detour": "n-hk",
                    "builtin_sets": ["category-ai-!cn", "openai"],
                    "custom_ruleset_urls": ["https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-openai.srs"],
                    "domains": ["claude.ai", "keyword:perplexity"],
                    "ips": ["198.51.100.0/24"],
                },
            ],
        }
        cfg, warnings = sb_compile.compile_to_mirage(prof)
        ob_map = {o["tag"]: o for o in cfg["outbounds"]}
        self.assertIn("sr-default-auto", ob_map)
        self.assertEqual(cfg["routing"]["default_outbound"], "sr-default-auto")
        self.assertIn("sr-fb-sr-ai", ob_map)
        rules = cfg["routing"]["rules"]
        self.assertEqual(rules[0]["outbound"], "direct")
        self.assertIn("cn", rules[0]["geosite"])
        self.assertIn("cn", rules[0]["geoip"])
        self.assertEqual(rules[1]["outbound"], "sr-fb-sr-ai")
        self.assertIn("category-ai-!cn", rules[1]["geosite"])
        self.assertIn("openai.com", rules[1]["domain_suffix"])
        self.assertIn("claude.ai", rules[1]["domain_suffix"])
        self.assertIn("perplexity", rules[1]["domain_keyword"])
        self.assertIn("198.51.100.0/24", rules[1]["ip_cidr"])
        self.assertTrue(any(".srs/.json" in w for w in warnings))
        self.assertTrue(any("pre-proxy detour" in w for w in warnings))

    def test_simple_routing_apply_and_http_route(self):
        with tempfile.TemporaryDirectory() as td:
            prof_p = Path(td) / "profile.json"
            mir_prof_p = Path(td) / "mirage-profile.json"
            sb_conf_p = Path(td) / "sb-config.json"
            mir_conf_p = Path(td) / "mirage-config.json"
            with mock.patch.object(gw_profile, "PROFILE_CONF", prof_p), \
                 mock.patch.object(gw_profile, "MIRAGE_PROFILE_CONF", mir_prof_p), \
                 mock.patch.object(gw_proxy, "SINGBOX_CONF", sb_conf_p), \
                 mock.patch.object(gw_proxy, "MIRAGE_CONF", mir_conf_p), \
                 mock.patch.object(gw_profile, "resolve_active_engine", return_value="sing-box"), \
                 mock.patch.object(gw_profile, "_reconcile_live_proxy_firewall", return_value=""), \
                 mock.patch.object(gw_binaries, "get_binary_info", return_value={"installed": False, "version": "1.14.0"}):
                init_prof = sb_profile.default_gateway_profile("sing-box")
                init_prof["nodes"] = self._sample_nodes()
                gw_profile.save_gateway_profile(init_prof, "sing-box")
                ov = gw_profile.get_gateway_profile_overview("sing-box")
                rev1 = ov["revision"]
                self.assertIn("simple_builtin_sets", ov)

                res = gw_profile.apply_simple_routing(
                    {
                        "engine": "sing-box",
                        "simple_routing": {
                            "enabled": True,
                            "default_outbound": "n-hk",
                            "fallback_outbounds": ["n-us"],
                            "rules": [
                                {"id": "sr-custom", "name": "Custom", "enabled": True, "target": "n-us", "domains": ["openai.com"]},
                            ],
                        },
                    },
                    engine="sing-box",
                    activate=False,
                    expected_revision=rev1,
                )
                self.assertTrue(res["ok"])
                self.assertTrue(res["profile"]["simple_routing"]["enabled"])
                self.assertRegex(res["revision"], r"^[0-9a-f]{16}$")
                self.assertNotEqual(res["revision"], rev1)
                self.assertTrue(sb_conf_p.is_file())
                self.assertIn("sr-default-auto", res["compiled_content"])

                with self.assertRaises(gw_profile.ProfileRevisionConflict) as ctx:
                    gw_profile.apply_simple_routing(
                        {"simple_routing": {"enabled": False}},
                        engine="sing-box", activate=False, expected_revision=rev1,
                    )
                self.assertEqual(ctx.exception.revision, res["revision"])

                res_reset = gw_profile.apply_simple_routing(
                    {"action": "reset_presets"},
                    engine="sing-box", activate=False, expected_revision=res["revision"],
                )
                self.assertEqual(
                    [r["id"] for r in res_reset["profile"]["simple_routing"]["rules"]],
                    ["sr-cn-direct", "sr-ai", "sr-streaming", "sr-telegram"],
                )

        sbin_src = (SBIN_DIR / "appliance-web").read_text(encoding="utf-8")
        idx = sbin_src.find('if path == "/api/proxy/simple-routing/apply":')
        self.assertNotEqual(idx, -1)
        block = sbin_src[idx:idx + 600]
        self.assertIn("gw_profile.apply_simple_routing", block)
        self.assertIn("gw_profile.ProfileRevisionConflict", block)
        self.assertIn("_send_json(409", block)
        # Ensure it lives inside the authenticated POST branch (never _require_preinit_or_auth)
        pre_slice = sbin_src[max(0, idx - 600):idx]
        self.assertNotIn("_require_preinit_or_auth", pre_slice[-250:])

    def test_simple_routing_apply_with_urltest_groups(self):
        """Quick-Add URLTest groups: apply_simple_routing must accept a
        `urltest_groups` payload list, persist it, and both engines must
        compile cleanly when simple-routing rules target those groups."""
        ut_groups = [
            {"tag": "auto-hk", "match_mode": "region", "pattern": "hk"},
            {"tag": "auto-us", "match_mode": "region", "pattern": "us"},
        ]
        sr_cfg = {
            "enabled": True,
            "default_outbound": "auto-hk",
            "fallback_outbounds": [],
            "rules": [
                {"id": "sr-ai", "name": "AI", "enabled": True, "target": "auto-us",
                 "builtin_sets": ["openai"], "domains": ["openai.com"]},
                {"id": "sr-streaming", "name": "Streaming", "enabled": True, "target": "auto-hk",
                 "builtin_sets": ["youtube"], "domains": ["youtube.com"]},
            ],
        }
        with tempfile.TemporaryDirectory() as td:
            prof_p = Path(td) / "profile.json"
            mir_prof_p = Path(td) / "mirage-profile.json"
            sb_conf_p = Path(td) / "sb-config.json"
            mir_conf_p = Path(td) / "mirage-config.json"
            ss_conf_p = Path(td) / "ss-share.json"
            lock_p = Path(td) / "appliance-config.lock"
            with mock.patch.object(gw_profile, "PROFILE_CONF", prof_p), \
                 mock.patch.object(gw_profile, "MIRAGE_PROFILE_CONF", mir_prof_p), \
                 mock.patch.object(gw_proxy, "SINGBOX_CONF", sb_conf_p), \
                 mock.patch.object(gw_proxy, "MIRAGE_CONF", mir_conf_p), \
                 mock.patch.object(gw_ssshare, "SS_SHARE_CONF", ss_conf_p), \
                 mock.patch.object(persistence_mgr, "CONFIG_LOCK_FILE", lock_p), \
                 mock.patch.object(gw_profile, "resolve_active_engine", return_value="sing-box"), \
                 mock.patch.object(gw_profile, "_reconcile_live_proxy_firewall", return_value=""), \
                 mock.patch.object(gw_binaries, "get_binary_info", return_value={"installed": False, "version": "1.14.0"}):
                init_prof = sb_profile.default_gateway_profile("sing-box")
                init_prof["nodes"] = self._sample_nodes()
                gw_profile.save_gateway_profile(init_prof, "sing-box")

                # Non-list urltest_groups must be rejected before any write.
                with self.assertRaises(ValueError):
                    gw_profile.apply_simple_routing({"urltest_groups": "not-a-list"}, engine="sing-box", activate=False)

                # --- sing-box engine ---
                res = gw_profile.apply_simple_routing(
                    {"engine": "sing-box", "urltest_groups": ut_groups, "simple_routing": sr_cfg},
                    engine="sing-box", activate=False,
                )
                self.assertTrue(res["ok"])
                self.assertEqual({g["tag"] for g in res["profile"]["urltest_groups"]}, {"auto-hk", "auto-us"})
                cfg = json.loads(res["compiled_content"])
                ob_map = {o["tag"]: o for o in cfg["outbounds"]}
                self.assertEqual(ob_map["auto-hk"]["type"], "urltest")
                self.assertEqual(ob_map["auto-hk"]["outbounds"], ["n-hk"])
                self.assertEqual(ob_map["auto-us"]["type"], "urltest")
                self.assertEqual(ob_map["auto-us"]["outbounds"], ["n-us"])
                r_outs = {r.get("outbound") for r in cfg["route"]["rules"]}
                self.assertIn("auto-us", r_outs)
                self.assertIn("auto-hk", r_outs)
                self.assertTrue(sb_conf_p.is_file())

                # --- mirage-rs engine ---
                with mock.patch.object(gw_profile, "resolve_active_engine", return_value="mirage-rs"):
                    init_m = sb_profile.default_mirage_profile()
                    init_m["nodes"] = self._sample_nodes()
                    gw_profile.save_gateway_profile(init_m, "mirage-rs")
                    res_m = gw_profile.apply_simple_routing(
                        {"engine": "mirage-rs", "urltest_groups": ut_groups, "simple_routing": sr_cfg},
                        engine="mirage-rs", activate=False,
                    )
                    self.assertTrue(res_m["ok"])
                    self.assertEqual({g["tag"] for g in res_m["profile"]["urltest_groups"]}, {"auto-hk", "auto-us"})
                    m_cfg = json.loads(res_m["compiled_content"])
                    m_ob = {o["tag"]: o for o in m_cfg["outbounds"]}
                    self.assertEqual(m_ob["auto-hk"]["type"], "urltest")
                    self.assertEqual(m_ob["auto-hk"]["outbounds"], ["n-hk"])
                    self.assertEqual(m_ob["auto-us"]["outbounds"], ["n-us"])
                    m_rule_outs = {r.get("outbound") for r in m_cfg["routing"]["rules"]}
                    self.assertIn("auto-us", m_rule_outs)
                    self.assertIn("auto-hk", m_rule_outs)
                    self.assertTrue(mir_conf_p.is_file())

    def test_simple_routing_ui_and_i18n_wiring(self):
        import re
        html = (self.WEB_SHARE / "index.html").read_text(encoding="utf-8")
        js = read_frontend_js(self.WEB_SHARE)
        i18n = (self.WEB_SHARE / "i18n.js").read_text(encoding="utf-8")

        for token in ('data-sub="gw-simple"', 'id="sub-gw-simple"', 'id="modalSrRule"', 'id="srRulesBody"', 'id="btnSrSaveApply"'):
            self.assertIn(token, html)
        for token in ('id="srGroupsCard"', 'id="btnSrAddGroup"', 'id="srQuickRegBar"',
                      'id="srGroupsList"', 'id="btnSrEditQuickGroup"'):
            self.assertIn(token, html, f"index.html missing {token}")

        for token in ('"gw-simple"', "loadSimpleRouting", "saveSimpleRouting", '"modalSrRule"', "/api/proxy/simple-routing/apply"):
            self.assertIn(token, js)
        for token in ("renderSrGroupsSection", "gwGroupAfterSaveCb", "btnSrEditQuickGroup"):
            self.assertIn(token, js, f"frontend js missing {token}")

        css = (self.WEB_SHARE / "app.css").read_text(encoding="utf-8")
        for token in (".sr-groups-grid", ".sr-group-item", ".sr-quick-reg-bar", ".sr-target-row"):
            self.assertIn(token, css, f"app.css missing {token}")

        m_zh = re.search(r"\bzh\s*:\s*\{", i18n)
        m_en = re.search(r"\ben\s*:\s*\{", i18n)
        self.assertTrue(m_zh and m_en)
        a, b = sorted([m_zh.start(), m_en.start()])
        key_re = re.compile(r"^\s*[\"']?([A-Za-z0-9_]+)[\"']?\s*:", re.M)
        k1 = set(key_re.findall(i18n[a:b])) - {"en", "zh"}
        k2 = set(key_re.findall(i18n[b:])) - {"en", "zh"}
        self.assertEqual(k1 ^ k2, set())
        for k in ("sub_gw_simple", "sr_btn_enable_apply", "sr_btn_save_apply", "sr_modal_title", "sr_adv_fakedns",
                  "sr_groups_title", "sr_btn_add_group", "sr_grp_test", "sr_grp_edit", "sr_grp_del", "sr_grp_nodes_unit"):
            self.assertIn(k, k1, f"en locale missing {k}")
            self.assertIn(k, k2, f"zh locale missing {k}")


class TestSmartSelectCore(unittest.TestCase):
    """Stage 1: Smart Select (智能优选) schema, clean-pool filter, dual-engine compile & decision engine."""

    @staticmethod
    def _node(tag, ntype="shadowsocks", enabled=True, **extra):
        n = {
            "type": ntype,
            "tag": tag,
            "server": f"{tag.lower().replace(' ', '-')}.example.com",
            "server_port": 8388,
            "method": "aes-256-gcm",
            "password": "pw123",
            "enabled": enabled,
        }
        n.update(extra)
        return n

    @staticmethod
    def _profile(nodes, engine="sing-box", **ss):
        prof = sb_profile.default_gateway_profile(engine)
        prof["nodes"] = nodes
        smart = sb_profile.default_smart_select()
        smart.update(ss)
        prof["smart_select"] = smart
        return prof

    # ------------------------------------------------------------------ schema
    def test_default_and_normalize_smart_select(self):
        base = sb_profile.default_smart_select()
        self.assertFalse(base["enabled"])
        self.assertEqual(base["strategy"], "latency_failover")
        self.assertEqual(base["comfort_ms"], 130)
        self.assertIn("smart_select", sb_profile.default_gateway_profile())
        # Missing block -> defaults survive normalization
        norm0 = sb_profile.normalize_gateway_profile({"nodes": []})
        self.assertEqual(norm0["smart_select"], sb_profile.default_smart_select())
        # Bounds clamping & safe coercion
        norm = sb_profile.normalize_gateway_profile({"nodes": [], "smart_select": {
            "enabled": True,
            "strategy": "bogus",
            "pool_scope": "weird",
            "baseline_node": "  HK-01  ",
            "takeover_default": False,
            "health_interval_sec": 9999,
            "fail_threshold": "0",
            "comfort_ms": None,
            "high_bw_kbps": -5,
            "optimize_interval_sec": "abc",
            "improve_percent": 150,
            "improve_ms": 1,
            "consecutive_wins": 99,
            "failback_stable_rounds": -3,
            "probe_timeout_ms": 50,
            "probe_url": "ftp://nope",
            "custom_nodes": ["a", "a", "b"],
        }})
        ss = norm["smart_select"]
        self.assertTrue(ss["enabled"])
        self.assertEqual(ss["strategy"], "latency_failover")
        self.assertEqual(ss["pool_scope"], "all")
        self.assertEqual(ss["baseline_node"], "HK-01")
        self.assertFalse(ss["takeover_default"])
        self.assertEqual(ss["health_interval_sec"], 300)
        self.assertEqual(ss["fail_threshold"], 1)
        self.assertEqual(ss["comfort_ms"], 130)
        self.assertEqual(ss["high_bw_kbps"], 0)
        self.assertEqual(ss["optimize_interval_sec"], 600)
        self.assertEqual(ss["improve_percent"], 90)
        self.assertEqual(ss["improve_ms"], 10)
        self.assertEqual(ss["consecutive_wins"], 10)
        self.assertEqual(ss["failback_stable_rounds"], 1)
        self.assertEqual(ss["probe_timeout_ms"], 1000)
        self.assertEqual(ss["probe_url"], "https://www.gstatic.com/generate_204")
        self.assertEqual(ss["custom_nodes"], ["a", "b"])
        # Garbage input falls back to defaults entirely
        self.assertEqual(sb_profile._normalize_smart_select("nonsense"), sb_profile.default_smart_select())

    # ------------------------------------------------------------------ filters
    def test_info_regex_edge_cases(self):
        for tag in ("剩余流量查询", "套餐到期提醒", "官网失联", "最新地址发布", "群组频道",
                    "官方公告维护", "客服教程", "节点重置", "余额不足", "JP-Expire-01",
                    "SG-Traffic-Reset", "US-Website-Info", "Notice-Channel", "billing support"):
            self.assertTrue(sb_profile.SMART_SELECT_INFO_RE.search(tag), tag)
        for tag in ("HK-01", "SG-Launch", "US-Game-01", "TW-Native", "Deep-Learning-Node", "IEPL-02"):
            self.assertIsNone(sb_profile.SMART_SELECT_INFO_RE.search(tag), tag)

    def test_high_multiplier_regex_edge_cases(self):
        for tag in ("HK 1.5x", "2x Speed", "3× Turbo", "5倍加速", "高倍率专线", "10x Premium",
                    "2.5x Large", "12倍", "专线 倍率 "):
            self.assertTrue(sb_profile.SMART_SELECT_HIGH_MULT_RE.search(tag), tag)
        self.assertTrue(sb_profile.SMART_SELECT_HIGH_MULT_RE.search("倍率"))
        for tag in ("1x", "1.0x", "0.5x", "100Mbps", "192.168.100.1:8443", "HK-01",
                    "1x-HK", "node-0.5x", "2000Mbps-TW"):
            self.assertIsNone(sb_profile.SMART_SELECT_HIGH_MULT_RE.search(tag), tag)

    def test_filter_candidates_scope_info_multiplier_and_baseline_pin(self):
        nodes = [
            self._node("HK-01"),
            self._node("剩余流量"),
            self._node("官网发布"),
            self._node("2x-HK"),
            self._node("JP-3×"),
            self._node("US-5倍"),
            self._node("1x-SG"),
            self._node("100Mbps-TW"),
            self._node("高倍率-IEPL"),
            self._node("STLS-Underlay", ntype="shadowtls"),
            self._node("Disabled-01", enabled=False),
        ]
        cfg = sb_profile.default_smart_select()
        res = sb_profile.filter_smart_select_candidates(cfg, nodes)
        self.assertEqual(res["candidates"], ["HK-01", "1x-SG", "100Mbps-TW"])
        self.assertEqual(res["baseline"], "HK-01")
        self.assertEqual(res["total_compat"], 9)  # 11 nodes - shadowtls - disabled
        reasons = {e["tag"]: e["reason"] for e in res["excluded"]}
        self.assertEqual(reasons["剩余流量"], "info")
        self.assertEqual(reasons["官网发布"], "info")
        self.assertEqual(reasons["2x-HK"], "multiplier")
        self.assertEqual(reasons["JP-3×"], "multiplier")
        self.assertEqual(reasons["US-5倍"], "multiplier")
        self.assertEqual(reasons["高倍率-IEPL"], "multiplier")
        self.assertNotIn("STLS-Underlay", reasons)
        self.assertNotIn("Disabled-01", reasons)
        self.assertFalse(res["baseline_pinned"])

        # custom scope: only listed nodes pass; baseline pinned even when regex-filtered
        cfg2 = dict(cfg)
        cfg2["pool_scope"] = "custom"
        cfg2["custom_nodes"] = ["HK-01", "官网发布"]
        cfg2["baseline_node"] = "官网发布"
        res2 = sb_profile.filter_smart_select_candidates(cfg2, nodes)
        self.assertEqual(res2["candidates"][0], "官网发布")
        self.assertIn("HK-01", res2["candidates"])
        self.assertEqual(res2["baseline"], "官网发布")
        self.assertTrue(res2["baseline_pinned"])
        self.assertNotIn("官网发布", {e["tag"] for e in res2["excluded"]})
        scope_excluded = {e["tag"] for e in res2["excluded"] if e["reason"] == "scope"}
        self.assertIn("剩余流量", scope_excluded)
        self.assertIn("1x-SG", scope_excluded)
        self.assertNotIn("HK-01", scope_excluded)

        # baseline already a clean candidate -> moved to index 0, not 'pinned'
        cfg3 = dict(cfg)
        cfg3["baseline_node"] = "1x-SG"
        res3 = sb_profile.filter_smart_select_candidates(cfg3, nodes)
        self.assertEqual(res3["candidates"][0], "1x-SG")
        self.assertEqual(res3["baseline"], "1x-SG")
        self.assertFalse(res3["baseline_pinned"])

        # unknown baseline node -> falls back to first candidate
        cfg4 = dict(cfg)
        cfg4["baseline_node"] = "Ghost-Node"
        res4 = sb_profile.filter_smart_select_candidates(cfg4, nodes)
        self.assertEqual(res4["baseline"], "HK-01")
        self.assertEqual(res4["candidates"][0], "HK-01")

        # empty pool
        res5 = sb_profile.filter_smart_select_candidates(cfg, [self._node("公告节点")])
        self.assertEqual(res5["candidates"], [])
        self.assertEqual(res5["baseline"], "")

    # ------------------------------------------------------------------ compile
    def test_compile_singbox_smart_select_takeover(self):
        nodes = [self._node("HK-01"), self._node("SG-02"), self._node("JP-03")]

        # (a) simple_routing disabled + takeover on -> route.final switches to smart-select
        prof = self._profile(nodes, enabled=True)
        prof["simple_routing"]["enabled"] = False
        cfg, warns = sb_compile.compile_to_singbox(prof, version_str="1.14.4")
        self.assertEqual(warns, [])
        ss_ob = next(o for o in cfg["outbounds"] if o.get("tag") == "smart-select")
        self.assertEqual(ss_ob["type"], "selector")
        self.assertEqual(ss_ob["outbounds"], ["HK-01", "SG-02", "JP-03"])
        self.assertEqual(ss_ob["default"], "HK-01")
        sel = next(o for o in cfg["outbounds"] if o.get("type") == "selector" and o.get("tag") == "proxy")
        self.assertEqual(sel["outbounds"][0], "smart-select")
        self.assertIn("HK-01", sel["outbounds"])
        self.assertEqual(cfg["route"]["final"], "smart-select")

        # (b) simple_routing enabled + takeover on -> default-target rules use the pool,
        #     no redundant sr-default-auto urltest even with fallback_outbounds configured
        prof2 = self._profile(nodes, enabled=True)
        prof2["simple_routing"]["enabled"] = True
        prof2["simple_routing"]["default_outbound"] = "proxy"
        prof2["simple_routing"]["fallback_outbounds"] = ["SG-02"]
        cfg2, warns2 = sb_compile.compile_to_singbox(prof2, version_str="1.14.4")
        self.assertEqual(warns2, [])
        self.assertNotIn("sr-default-auto", [o["tag"] for o in cfg2["outbounds"]])
        self.assertEqual(cfg2["route"]["final"], "smart-select")
        # Exactly the three target="default" rules (AI / streaming / Telegram) move to the pool
        smart_rules = [r for r in cfg2["route"]["rules"] if r.get("outbound") == "smart-select"]
        self.assertEqual(len(smart_rules), 3)
        cn_rule = next(r for r in cfg2["route"]["rules"] if r.get("ip_is_private"))
        self.assertEqual(cn_rule["outbound"], "direct")  # explicit direct untouched
        ai_rule = next(r for r in cfg2["route"]["rules"]
                       if any(str(d).endswith("openai.com") for d in (r.get("domain_suffix") or [])))
        self.assertEqual(ai_rule["outbound"], "smart-select")
        ss_ob2 = next(o for o in cfg2["outbounds"] if o.get("tag") == "smart-select")
        self.assertEqual(ss_ob2["default"], "HK-01")

        # (c) simple_routing enabled + takeover off -> legacy behaviour preserved
        prof3 = self._profile(nodes, enabled=True, takeover_default=False)
        prof3["simple_routing"]["enabled"] = True
        prof3["simple_routing"]["fallback_outbounds"] = ["SG-02"]
        cfg3, _ = sb_compile.compile_to_singbox(prof3, version_str="1.14.4")
        self.assertIn("sr-default-auto", [o["tag"] for o in cfg3["outbounds"]])
        # Legacy behaviour untouched: the sr-default-auto failover chain stays the default
        self.assertEqual(cfg3["route"]["final"], "sr-default-auto")
        ss_ob3 = next(o for o in cfg3["outbounds"] if o.get("tag") == "smart-select")
        self.assertEqual(ss_ob3["outbounds"], ["HK-01", "SG-02", "JP-03"])
        sel3 = next(o for o in cfg3["outbounds"] if o.get("type") == "selector" and o.get("tag") == "proxy")
        self.assertEqual(sel3["outbounds"][0], "smart-select")

        # (d) takeover off + simple_routing disabled -> final stays proxy, pool still exposed
        prof4 = self._profile(nodes, enabled=True, takeover_default=False)
        cfg4, _ = sb_compile.compile_to_singbox(prof4, version_str="1.14.4")
        self.assertEqual(cfg4["route"]["final"], "proxy")
        self.assertIn("smart-select", [o["tag"] for o in cfg4["outbounds"]])

        # (e) empty filtered pool -> warning, no smart-select outbound
        prof5 = self._profile([self._node("官网发布节点"), self._node("2x-加速")], enabled=True)
        cfg5, warns5 = sb_compile.compile_to_singbox(prof5, version_str="1.14.4")
        self.assertIn("Smart Select enabled but 0 compatible candidate nodes matched after filtering; skipped.", warns5)
        self.assertNotIn("smart-select", [o["tag"] for o in cfg5["outbounds"]])
        self.assertEqual(cfg5["route"]["final"], "proxy")

        # (f) disabled smart select -> nothing changes
        prof6 = self._profile(nodes)
        cfg6, warns6 = sb_compile.compile_to_singbox(prof6, version_str="1.14.4")
        self.assertEqual(warns6, [])
        self.assertNotIn("smart-select", [o["tag"] for o in cfg6["outbounds"]])

    def test_compile_mirage_smart_select_takeover(self):
        nodes = [self._node("HK-01"), self._node("SG-02"), self._node("JP-03")]

        # (a) simple_routing disabled + takeover on
        prof = self._profile(nodes, engine="mirage-rs", enabled=True)
        cfg, warns = sb_compile.compile_to_mirage(prof)
        self.assertEqual(warns, [])
        ss_ob = next(o for o in cfg["outbounds"] if o.get("tag") == "smart-select")
        self.assertEqual(ss_ob["type"], "selector")
        self.assertEqual(ss_ob["outbounds"], ["HK-01", "SG-02", "JP-03"])
        sel = next(o for o in cfg["outbounds"] if o.get("type") == "selector" and o.get("tag") == "proxy")
        self.assertEqual(sel["outbounds"][0], "smart-select")
        self.assertEqual(cfg["routing"]["default_outbound"], "smart-select")

        # (b) simple_routing enabled + takeover on -> no sr-default-auto, default_outbound = pool
        prof2 = self._profile(nodes, engine="mirage-rs", enabled=True)
        prof2["simple_routing"]["enabled"] = True
        prof2["simple_routing"]["default_outbound"] = "proxy"
        prof2["simple_routing"]["fallback_outbounds"] = ["SG-02"]
        cfg2, warns2 = sb_compile.compile_to_mirage(prof2)
        self.assertEqual(warns2, [])
        self.assertNotIn("sr-default-auto", [o["tag"] for o in cfg2["outbounds"]])
        self.assertEqual(cfg2["routing"]["default_outbound"], "smart-select")
        cn_rule = next(r for r in cfg2["routing"]["rules"] if r.get("ip_cidr"))
        self.assertEqual(cn_rule["outbound"], "direct")  # explicit direct untouched
        ai_rule = next(r for r in cfg2["routing"]["rules"]
                       if any(str(d).endswith("openai.com") for d in (r.get("domain_suffix") or [])))
        self.assertEqual(ai_rule["outbound"], "smart-select")

        # (c) takeover off -> legacy defaults preserved, pool still exposed
        prof3 = self._profile(nodes, engine="mirage-rs", enabled=True, takeover_default=False)
        prof3["simple_routing"]["enabled"] = True
        prof3["simple_routing"]["fallback_outbounds"] = ["SG-02"]
        cfg3, _ = sb_compile.compile_to_mirage(prof3)
        self.assertIn("sr-default-auto", [o["tag"] for o in cfg3["outbounds"]])
        # Legacy behaviour untouched: the sr-default-auto failover chain stays the default
        self.assertEqual(cfg3["routing"]["default_outbound"], "sr-default-auto")
        self.assertIn("smart-select", [o["tag"] for o in cfg3["outbounds"]])

        prof4 = self._profile(nodes, engine="mirage-rs", enabled=True, takeover_default=False)
        cfg4, _ = sb_compile.compile_to_mirage(prof4)
        self.assertEqual(cfg4["routing"]["default_outbound"], "proxy")

        # (d) empty filtered pool -> warning, no selector
        prof5 = self._profile([self._node("最新地址")], engine="mirage-rs", enabled=True)
        cfg5, warns5 = sb_compile.compile_to_mirage(prof5)
        self.assertIn("Smart Select enabled but 0 compatible candidate nodes matched after filtering; skipped.", warns5)
        self.assertNotIn("smart-select", [o["tag"] for o in cfg5["outbounds"]])
        self.assertEqual(cfg5["routing"]["default_outbound"], "proxy")

    # ------------------------------------------------------------------ controller
    class _FakeAdapter:
        def __init__(self, snap=None, probe_results=None):
            self.snap = snap if snap is not None else {"active_node": "HK-01", "total_bytes": 0, "nodes": {}}
            self.probe_results = probe_results or {}
            self.switch_calls = []
            self.probe_pool_calls = 0
            self.probe_node_calls = []

        def read_runtime_snapshot(self, engine, api_base, group_tag):
            return dict(self.snap)

        def probe_node(self, engine, api_base, node_obj, probe_url, timeout_ms, snap_nodes=None, force_active=False):
            tag = str((node_obj or {}).get("tag") or "")
            self.probe_node_calls.append(tag)
            return self.probe_results.get(tag, (None, "clash_http"))

        def probe_pool(self, engine, api_base, candidate_nodes, probe_url, timeout_ms, snap_nodes=None, force_active=False, on_progress=None):
            self.probe_pool_calls += 1
            out = {}
            tags = []
            for n in candidate_nodes or []:
                tag = n if isinstance(n, str) else str((n or {}).get("tag") or "")
                tags.append(tag)
                out[tag] = self.probe_results.get(tag, (None, None))
            if callable(on_progress):
                for i, tag in enumerate(tags, 1):
                    ms, method = out[tag]
                    on_progress(i, len(tags), tag, ms, method)
            return out

        def switch_node(self, engine, api_base, group_tag, node_tag):
            self.switch_calls.append((group_tag, node_tag))
            self.snap["active_node"] = node_tag  # live API would reflect this immediately

    def _controller(self, nodes, clock, adapter=None, **ss):
        ss.setdefault("enabled", True)
        prof = self._profile(nodes, **ss)
        ctl = gw_smartselect.SmartSelectController(
            adapter=adapter or self._FakeAdapter(),
            time_fn=lambda: clock[0],
        )
        return prof, ctl

    def test_controller_failover_after_threshold_and_no_profile_write(self):
        nodes = [self._node("HK-01"), self._node("SG-02"), self._node("JP-03")]
        clock = [1000.0]
        adapter = self._FakeAdapter(probe_results={
            "HK-01": (None, "clash_http"),
            "SG-02": (100, "clash_http"),
            "JP-03": (80, "clash_http"),
        })
        prof, ctl = self._controller(nodes, clock, adapter=adapter)
        with mock.patch.object(gw_profile, "save_gateway_profile") as m_save:
            # Step 1: first failure below threshold -> retry, no switch yet
            snap = ctl.step(prof, "sing-box", True, now_ts=1000.0)
            self.assertEqual(snap["state_mode"], "probing_retry")
            self.assertEqual(snap["fail_streak"], 1)
            self.assertEqual(adapter.switch_calls, [])
            # Step 2: threshold reached -> failover to fastest healthy standby
            snap = ctl.step(prof, "sing-box", True, now_ts=1030.0)
            self.assertEqual(snap["state_mode"], "running")
            self.assertEqual(snap["current_node"], "JP-03")
            self.assertEqual(snap["current_delay_ms"], 80)
            self.assertEqual(snap["fail_streak"], 0)
            self.assertEqual(adapter.switch_calls, [("smart-select", "JP-03")])
            self.assertEqual(snap["logs"][-1]["event"], "failover")
            # Decision engine must never rewrite the gateway profile
            self.assertEqual(m_save.call_count, 0)

    def test_controller_comfort_zone_silence(self):
        nodes = [self._node("HK-01"), self._node("SG-02"), self._node("JP-03")]
        clock = [1000.0]
        adapter = self._FakeAdapter(probe_results={"HK-01": (100, "clash_http"), "SG-02": (30, "clash_http"), "JP-03": (40, "clash_http")})
        prof, ctl = self._controller(nodes, clock, adapter=adapter)
        for i, ts in enumerate((1000.0, 1060.0, 1120.0)):
            snap = ctl.step(prof, "sing-box", True, now_ts=ts)
            self.assertEqual(snap["state_mode"], "comfort_silent", f"step {i}")
            self.assertEqual(snap["current_node"], "HK-01")
        # Comfort zone (<= 130 ms) must never probe the pool
        self.assertEqual(adapter.probe_pool_calls, 0)
        self.assertEqual(adapter.switch_calls, [])

    def test_controller_high_bandwidth_silence(self):
        nodes = [self._node("HK-01"), self._node("SG-02"), self._node("JP-03")]
        clock = [1000.0]
        adapter = self._FakeAdapter(probe_results={"HK-01": (250, "clash_http"), "SG-02": (30, "clash_http"), "JP-03": (40, "clash_http")})
        prof, ctl = self._controller(nodes, clock, adapter=adapter)
        # Step 1: seed traffic counter (comfort-silent, 100 ms)
        adapter.probe_results["HK-01"] = (100, "clash_http")
        snap = ctl.step(prof, "sing-box", True, now_ts=1000.0)
        self.assertEqual(snap["state_mode"], "comfort_silent")
        # Step 2: 10 MiB in 10 s = 1024 KB/s >= 512 KB/s threshold, even at 250 ms delay
        adapter.probe_results["HK-01"] = (250, "clash_http")
        adapter.snap["total_bytes"] = 10 * 1024 * 1024
        snap = ctl.step(prof, "sing-box", True, now_ts=1010.0)
        self.assertEqual(snap["state_mode"], "bw_silent")
        self.assertGreaterEqual(snap["bw_kbps"], 512)
        self.assertEqual(adapter.probe_pool_calls, 0)
        self.assertEqual(adapter.switch_calls, [])
        self.assertEqual(snap["win_streak"], 0)
        self.assertEqual(snap["win_candidate"], "")
        # Rate-limited info log: at most one per 60 s
        info_logs = [e for e in snap["logs"] if e["event"] == "info"]
        self.assertEqual(len(info_logs), 1)
        adapter.snap["total_bytes"] = 20 * 1024 * 1024  # keep ~1024 KB/s flowing
        snap = ctl.step(prof, "sing-box", True, now_ts=1020.0)
        self.assertEqual(snap["state_mode"], "bw_silent")
        self.assertEqual(len([e for e in snap["logs"] if e["event"] == "info"]), 1)
        self.assertEqual(adapter.probe_pool_calls, 0)

    def test_controller_latency_hysteresis_dual_threshold(self):
        nodes = [self._node("HK-01"), self._node("SG-02"), self._node("JP-03")]

        def mk(hk_ms, sg_ms, jp_ms):
            adapter = self._FakeAdapter(probe_results={
                "HK-01": (hk_ms, "clash_http"),
                "SG-02": (sg_ms, "clash_http"),
                "JP-03": (jp_ms, "clash_http"),
            })
            prof, ctl = self._controller(nodes, [1000.0], adapter=adapter, optimize_interval_sec=60)
            return prof, ctl, adapter

        # Qualifying: 250 -> 150 ms = -100 ms (-40%) meets both >=60ms and >=35%;
        # 2 consecutive wins required.
        prof, ctl, adapter = mk(250, 150, 200)
        snap = ctl.step(prof, "sing-box", True, now_ts=1000.0, force_optimize=True)
        self.assertEqual(snap["state_mode"], "optimizing")
        self.assertEqual(snap["win_candidate"], "SG-02")
        self.assertEqual(snap["win_streak"], 1)
        self.assertEqual(adapter.switch_calls, [])  # hold at 1st win
        self.assertEqual(snap["logs"][-1]["event"], "hysteresis_hold")
        snap = ctl.step(prof, "sing-box", True, now_ts=1120.0, force_optimize=True)
        self.assertEqual(snap["state_mode"], "running")
        self.assertEqual(adapter.switch_calls, [("smart-select", "SG-02")])
        self.assertEqual(snap["current_node"], "SG-02")
        self.assertEqual(snap["logs"][-1]["event"], "optimize_switch")

        # Reject: absolute gain 40 ms < improve_ms 60
        prof, ctl, adapter = mk(100, 60, 80)
        snap = ctl.step(prof, "sing-box", True, now_ts=1000.0, force_optimize=True)
        self.assertEqual(snap["state_mode"], "running")
        self.assertEqual(snap["win_candidate"], "")
        self.assertEqual(snap["win_streak"], 0)
        self.assertEqual(adapter.switch_calls, [])

        # Reject: relative gain 30% < improve_percent 35 (absolute gain 300 ms would pass alone)
        prof, ctl, adapter = mk(1000, 700, 900)
        snap = ctl.step(prof, "sing-box", True, now_ts=1000.0, force_optimize=True)
        self.assertEqual(snap["state_mode"], "running")
        self.assertEqual(adapter.switch_calls, [])

        # A single qualifying win then a disqualifying one resets the streak
        prof, ctl, adapter = mk(250, 150, 200)
        ctl.step(prof, "sing-box", True, now_ts=1000.0, force_optimize=True)
        self.assertEqual(ctl.win_streak, 1)
        adapter.probe_results["SG-02"] = (230, "clash_http")  # best becomes JP-03 200 ms: -50 ms < 60
        snap = ctl.step(prof, "sing-box", True, now_ts=1120.0, force_optimize=True)
        self.assertEqual(snap["win_candidate"], "")
        self.assertEqual(snap["win_streak"], 0)
        self.assertEqual(adapter.switch_calls, [])

    def test_controller_failover_sticky_strategy(self):
        nodes = [self._node("HK-01"), self._node("SG-02"), self._node("JP-03")]
        clock = [1000.0]
        adapter = self._FakeAdapter(probe_results={
            "HK-01": (200, "clash_http"),
            "SG-02": (100, "clash_http"),
            "JP-03": (90, "clash_http"),
        })
        prof, ctl = self._controller(nodes, clock, adapter=adapter, strategy="failover_sticky",
                                     health_interval_sec=30, failback_stable_rounds=3)
        # Baseline is the slow node but sticky mode never abandons it for a faster standby
        snap = ctl.step(prof, "sing-box", True, now_ts=1000.0)
        self.assertEqual(snap["state_mode"], "comfort_silent")
        self.assertEqual(snap["current_node"], "HK-01")
        self.assertEqual(adapter.probe_pool_calls, 0)
        self.assertEqual(adapter.switch_calls, [])

        # Outage: baseline dies -> failover to fastest standby after fail_threshold
        adapter.probe_results["HK-01"] = (None, "clash_http")
        snap = ctl.step(prof, "sing-box", True, now_ts=1030.0)
        self.assertEqual(snap["state_mode"], "probing_retry")
        snap = ctl.step(prof, "sing-box", True, now_ts=1060.0)
        self.assertEqual(snap["current_node"], "JP-03")
        self.assertEqual(adapter.switch_calls[-1], ("smart-select", "JP-03"))
        self.assertEqual(snap["logs"][-1]["event"], "failover")

        # Standby active while baseline health is re-checked every health_interval_sec
        adapter.probe_results["HK-01"] = (200, "clash_http")  # healthy but slower
        for ts in (1090.0, 1120.0):
            snap = ctl.step(prof, "sing-box", True, now_ts=ts)
            self.assertEqual(snap["state_mode"], "standby_active")
            self.assertEqual(snap["current_node"], "JP-03")
        self.assertEqual(len(adapter.switch_calls), 1)

        # 3rd healthy baseline round (failback_stable_rounds=3) -> fail back to baseline
        snap = ctl.step(prof, "sing-box", True, now_ts=1150.0)
        self.assertEqual(snap["state_mode"], "comfort_silent")
        self.assertEqual(snap["current_node"], "HK-01")
        self.assertEqual(snap["failback_streak"], 0)
        self.assertEqual(adapter.switch_calls[-1], ("smart-select", "HK-01"))
        self.assertEqual(snap["logs"][-1]["event"], "failback")

        # Unhealthy baseline resets the failback streak
        adapter.probe_results["HK-01"] = (None, "clash_http")
        adapter.snap["active_node"] = "JP-03"
        snap = ctl.step(prof, "sing-box", True, now_ts=1180.0)
        self.assertEqual(snap["state_mode"], "standby_active")
        self.assertEqual(snap["failback_streak"], 0)

    def test_controller_gate_states(self):
        nodes = [self._node("HK-01"), self._node("SG-02")]
        clock = [1000.0]
        adapter = self._FakeAdapter()
        prof, ctl = self._controller(nodes, clock, adapter=adapter, enabled=False)
        snap = ctl.step(prof, "sing-box", True, now_ts=1000.0)
        self.assertEqual(snap["state_mode"], "disabled")
        prof["smart_select"]["enabled"] = True
        snap = ctl.step(prof, "sing-box", False, now_ts=1000.0)
        self.assertEqual(snap["state_mode"], "stopped")
        prof["nodes"] = [self._node("官网发布")]
        snap = ctl.step(prof, "sing-box", True, now_ts=1000.0)
        self.assertEqual(snap["state_mode"], "no_candidates")
        self.assertEqual(adapter.probe_node_calls, [])
        self.assertEqual(adapter.probe_pool_calls, 0)
        self.assertEqual(adapter.switch_calls, [])

    def test_controller_step_records_delays_streams_progress_and_summarizes(self):
        nodes = [self._node("HK-01"), self._node("SG-02"), self._node("JP-03")]
        adapter = self._FakeAdapter(probe_results={
            "HK-01": (200, "clash_http"),
            "SG-02": (250, "clash_http"),
            "JP-03": (300, "clash_http"),
        })
        prof, ctl = self._controller(nodes, [1000.0], adapter=adapter)
        seen = []
        snap = ctl.step(prof, "sing-box", True, now_ts=1000.0, force_optimize=True,
                        on_progress=lambda s: seen.append((s["probing"]["active"], s["probing"]["done"])))
        # Step 4: the active-node probe result is ALWAYS recorded in node_delays
        self.assertEqual(ctl.node_delays["HK-01"], {"delay_ms": 200, "method": "clash_http", "ts": 1000.0})
        # Progress streams: starts at (active, 0), climbs 1..3, all while active
        self.assertEqual([d for a, d in seen], [0, 1, 2, 3])
        self.assertTrue(all(a for a, d in seen))
        # Returned snapshot always shows probing finished (active reset before return)
        self.assertFalse(snap["probing"]["active"])
        self.assertEqual(snap["probing"]["done"], 3)
        self.assertEqual(snap["probing"]["total"], 3)
        # Current node is the fastest -> probe_summary says so; nothing switched
        summaries = [e for e in snap["logs"] if e["event"] == "probe_summary"]
        self.assertEqual(len(summaries), 1)
        self.assertIn("3/3 reachable", summaries[0]["message"])
        self.assertIn("current node is fastest", summaries[0]["message"])
        self.assertEqual(snap["current_node"], "HK-01")
        self.assertEqual(adapter.switch_calls, [])

    def test_controller_latency_probe_summary_and_suppression(self):
        nodes = [self._node("HK-01"), self._node("SG-02"), self._node("JP-03")]

        # (a) gain below both thresholds -> probe_summary explains the hold
        adapter = self._FakeAdapter(probe_results={
            "HK-01": (250, "clash_http"), "SG-02": (200, "clash_http"), "JP-03": (None, "clash_http"),
        })
        prof, ctl = self._controller(nodes, [1000.0], adapter=adapter)
        snap = ctl.step(prof, "sing-box", True, now_ts=1000.0, force_optimize=True)
        summaries = [e for e in snap["logs"] if e["event"] == "probe_summary"]
        self.assertEqual(len(summaries), 1)
        self.assertIn("2/3 reachable", summaries[0]["message"])
        self.assertIn("'HK-01' (250 ms)", summaries[0]["message"])
        self.assertIn("'SG-02' (200 ms)", summaries[0]["message"])
        self.assertIn("gain 50 ms / 20% below threshold 60 ms / 35%", summaries[0]["message"])
        self.assertEqual(snap["state_mode"], "running")

        # (b) qualifying winner -> hysteresis_hold logged; probe_summary suppressed
        adapter = self._FakeAdapter(probe_results={
            "HK-01": (250, "clash_http"), "SG-02": (150, "clash_http"), "JP-03": (300, "clash_http"),
        })
        prof, ctl = self._controller(nodes, [1000.0], adapter=adapter, optimize_interval_sec=60)
        snap = ctl.step(prof, "sing-box", True, now_ts=1000.0, force_optimize=True)
        events = [e["event"] for e in snap["logs"]]
        self.assertIn("hysteresis_hold", events)
        self.assertNotIn("probe_summary", events)
        # (c) second qualifying round switches -> optimize_switch logged; summary suppressed
        snap = ctl.step(prof, "sing-box", True, now_ts=1120.0, force_optimize=True)
        events = [e["event"] for e in snap["logs"]]
        self.assertIn("optimize_switch", events)
        self.assertNotIn("probe_summary", events)
        self.assertEqual(adapter.switch_calls, [("smart-select", "SG-02")])

    def test_controller_sticky_force_optimize_pool_check(self):
        nodes = [self._node("HK-01"), self._node("SG-02"), self._node("JP-03")]

        # Without force_optimize the baseline stays put and the pool is untouched
        adapter = self._FakeAdapter(probe_results={"HK-01": (200, "c"), "SG-02": (120, "c"), "JP-03": (90, "c")})
        prof, ctl = self._controller(nodes, [1000.0], adapter=adapter, strategy="failover_sticky")
        snap = ctl.step(prof, "sing-box", True, now_ts=1000.0)
        self.assertEqual(snap["state_mode"], "comfort_silent")
        self.assertEqual(adapter.probe_pool_calls, 0)
        self.assertNotIn("probe_summary", [e["event"] for e in snap["logs"]])

        # force_optimize: pool re-probed (streaming progress), current node pinned on baseline
        seen = []
        snap = ctl.step(prof, "sing-box", True, now_ts=1060.0, force_optimize=True,
                        on_progress=lambda s: seen.append(s["probing"]["done"]))
        self.assertEqual(adapter.probe_pool_calls, 1)
        self.assertEqual(snap["state_mode"], "comfort_silent")
        self.assertEqual(snap["current_node"], "HK-01")
        self.assertEqual(adapter.switch_calls, [])
        self.assertEqual(set(ctl.node_delays), {"HK-01", "SG-02", "JP-03"})
        self.assertIn(0, seen)  # progress streamed from 0 up to total
        summaries = [e for e in snap["logs"] if e["event"] == "probe_summary"]
        self.assertEqual(len(summaries), 1)
        self.assertIn("Sticky check: baseline 'HK-01' healthy (200 ms)", summaries[0]["message"])
        self.assertIn("3/3 reachable, fastest 'JP-03' (90 ms)", summaries[0]["message"])

        # 0 reachable pool -> summary stays clean, baseline still pinned
        class _DeadPoolAdapter(self._FakeAdapter):
            def probe_pool(self, engine, api_base, candidate_nodes, probe_url, timeout_ms,
                           snap_nodes=None, force_active=False, on_progress=None):
                self.probe_pool_calls += 1
                out = {}
                tags = []
                for n in candidate_nodes or []:
                    tag = n if isinstance(n, str) else str((n or {}).get("tag") or "")
                    tags.append(tag)
                    out[tag] = (None, "clash_http")
                if callable(on_progress):
                    for i, tag in enumerate(tags, 1):
                        on_progress(i, len(tags), tag, None, "clash_http")
                return out

        adapter = _DeadPoolAdapter(probe_results={"HK-01": (200, "c")})
        prof, ctl = self._controller(nodes, [1000.0], adapter=adapter, strategy="failover_sticky")
        snap = ctl.step(prof, "sing-box", True, now_ts=1000.0, force_optimize=True)
        summaries = [e for e in snap["logs"] if e["event"] == "probe_summary"]
        self.assertEqual(len(summaries), 1)
        self.assertIn("0/3 reachable", summaries[0]["message"])
        self.assertEqual(snap["current_node"], "HK-01")
        self.assertEqual(snap["state_mode"], "comfort_silent")

    def test_controller_switch_failures_mirrored_into_logs(self):
        nodes = [self._node("HK-01"), self._node("SG-02"), self._node("JP-03")]

        class _SwitchFailAdapter(self._FakeAdapter):
            def __init__(self, *a, **kw):
                super().__init__(*a, **kw)
                self.fail_tags = set()
            def switch_node(self, engine, api_base, group_tag, node_tag):
                if node_tag in self.fail_tags:
                    raise RuntimeError("engine api down")
                super().switch_node(engine, api_base, group_tag, node_tag)

        # (a) failover switch failure -> warn log + probing_retry
        adapter = _SwitchFailAdapter(probe_results={"HK-01": (None, "c"), "SG-02": (100, "c"), "JP-03": (80, "c")})
        adapter.fail_tags.add("JP-03")
        prof, ctl = self._controller(nodes, [1000.0], adapter=adapter)
        snap = ctl.step(prof, "sing-box", True, now_ts=1000.0, force_optimize=True)
        warns = [e for e in snap["logs"] if e["event"] == "warn"]
        self.assertTrue(any("Failover switch to 'JP-03' failed" in e["message"] for e in warns))
        self.assertEqual(snap["state_mode"], "probing_retry")

        # (b) no healthy standby -> warn log
        adapter = _SwitchFailAdapter(probe_results={t: (None, "c") for t in ("HK-01", "SG-02", "JP-03")})
        prof, ctl = self._controller(nodes, [1000.0], adapter=adapter)
        snap = ctl.step(prof, "sing-box", True, now_ts=1000.0, force_optimize=True)
        warns = [e for e in snap["logs"] if e["event"] == "warn"]
        self.assertTrue(any("no healthy standby found" in e["message"] for e in warns))

        # (c) optimize switch failure -> warn log after 2 qualifying wins
        adapter = _SwitchFailAdapter(probe_results={"HK-01": (250, "c"), "SG-02": (150, "c"), "JP-03": (300, "c")})
        adapter.fail_tags.add("SG-02")
        prof, ctl = self._controller(nodes, [1000.0], adapter=adapter, optimize_interval_sec=60)
        snap = ctl.step(prof, "sing-box", True, now_ts=1000.0, force_optimize=True)
        self.assertEqual(ctl.win_streak, 1)
        snap = ctl.step(prof, "sing-box", True, now_ts=1120.0, force_optimize=True)
        warns = [e for e in snap["logs"] if e["event"] == "warn"]
        self.assertTrue(any("Optimize switch to 'SG-02' failed" in e["message"] for e in warns))
        self.assertEqual(snap["state_mode"], "optimizing")

        # (d) failback switch failure -> warn log + standby_active
        adapter = _SwitchFailAdapter(probe_results={"HK-01": (100, "c"), "JP-03": (90, "c")})
        adapter.fail_tags.add("HK-01")
        adapter.snap["active_node"] = "JP-03"
        prof, ctl = self._controller(nodes, [1000.0], adapter=adapter, strategy="failover_sticky",
                                     failback_stable_rounds=1)
        snap = ctl.step(prof, "sing-box", True, now_ts=1000.0)
        warns = [e for e in snap["logs"] if e["event"] == "warn"]
        self.assertTrue(any("Failback switch to 'HK-01' failed" in e["message"] for e in warns))
        self.assertEqual(snap["state_mode"], "standby_active")

    def test_controller_logs_bounded(self):
        import logging
        ctl = gw_smartselect.SmartSelectController(adapter=self._FakeAdapter())
        lg = logging.getLogger("appliance.gw_smartselect")
        old_level = lg.level
        lg.setLevel(logging.ERROR)  # keep 200 synthetic entries out of the test log
        try:
            for i in range(200):
                ctl._log("tick", f"entry {i}", now=1000.0 + i)
        finally:
            lg.setLevel(old_level)
        self.assertEqual(len(ctl.logs), gw_smartselect.MAX_LOG_ENTRIES)
        self.assertEqual(ctl.logs[-1]["event"], "tick")
        self.assertEqual(ctl.logs[0]["event"], "tick")  # deque evicted oldest first

    # ------------------------------------------------------------------ adapter
    def test_mirage_adapter_snapshot_probe_and_switch(self):
        calls = []

        def fake_http(url, method="GET", body=None, timeout=4.0):
            calls.append((url, method, body))
            if url.endswith("/api/proxies"):
                return {"groups": [{
                    "tag": "smart-select",
                    "now": "m-hk",
                    "members": [
                        {"tag": "m-hk", "healthy": True, "rtt_ms": 45},
                        {"tag": "m-sg", "healthy": False, "rtt_ms": None},
                        {"tag": "m-jp", "healthy": True, "delay_ms": 77},
                    ],
                }]}
            if url.endswith("/api/overview"):
                return {"tx_bytes": 1000, "rx_bytes": 2000}
            raise AssertionError(f"unexpected url {url}")

        adapter = gw_smartselect.SmartSelectAdapter()
        with mock.patch.object(gw_telemetry, "_http_json", side_effect=fake_http):
            snap = adapter.read_runtime_snapshot("mirage-rs", "http://127.0.0.1:9090", "smart-select")
        self.assertEqual(snap["active_node"], "m-hk")
        self.assertEqual(snap["total_bytes"], 3000)
        self.assertEqual(snap["nodes"]["m-hk"], {"alive": True, "delay_ms": 45})
        self.assertEqual(snap["nodes"]["m-sg"], {"alive": False, "delay_ms": None})
        self.assertEqual(snap["nodes"]["m-jp"], {"alive": True, "delay_ms": 77})

        # upload/download fallback field names
        with mock.patch.object(gw_telemetry, "_http_json", side_effect=lambda url, **kw: (
            {"groups": []} if url.endswith("/api/proxies") else {"upload_bytes": 5, "download_bytes": 7}
        )):
            snap2 = adapter.read_runtime_snapshot("mirage-rs", "http://x", "smart-select")
        self.assertEqual(snap2["total_bytes"], 12)

        # Healthy snapshot RTT reuse -> no probe call at all
        with mock.patch.object(gw_telemetry, "_probe_via_ephemeral_mirage") as m_eph, \
             mock.patch.object(gw_telemetry, "_tcping_ms") as m_tcp:
            res = adapter.probe_node("mirage-rs", "http://x", {"type": "mirage", "tag": "m-hk"},
                                     "https://www.gstatic.com/generate_204", 4000,
                                     snap_nodes={"m-hk": {"alive": True, "delay_ms": 42}})
        self.assertEqual(res, (42, "mirage_api"))
        m_eph.assert_not_called()
        m_tcp.assert_not_called()

        # Unhealthy/missing snapshot -> native mirage ephemeral probe
        with mock.patch.object(gw_telemetry, "_probe_via_ephemeral_mirage", return_value={"m-x": 123}) as m_eph:
            res = adapter.probe_node("mirage-rs", "http://x", {"type": "mirage", "tag": "m-x"},
                                     "https://www.gstatic.com/generate_204", 4000, snap_nodes={})
        self.assertEqual(res, (123, "mirage_test"))
        m_eph.assert_called_once()
        # force_active bypasses healthy RTT reuse
        with mock.patch.object(gw_telemetry, "_probe_via_ephemeral_mirage", return_value={"m-hk": 31}):
            res = adapter.probe_node("mirage-rs", "http://x", {"type": "mirage", "tag": "m-hk"},
                                     "https://www.gstatic.com/generate_204", 4000,
                                     snap_nodes={"m-hk": {"alive": True, "delay_ms": 42}}, force_active=True)
        self.assertEqual(res, (31, "mirage_test"))

        # Non-mirage type -> TCPing fallback
        with mock.patch.object(gw_telemetry, "_tcping_ms", return_value=55) as m_tcp:
            res = adapter.probe_node("mirage-rs", "http://x", {"type": "shadowsocks", "tag": "ss-1", "server": "1.2.3.4", "server_port": 8388},
                                     "https://www.gstatic.com/generate_204", 4000, snap_nodes={})
        self.assertEqual(res, (55, "tcping"))
        m_tcp.assert_called_once()

        # probe_pool reuses healthy RTTs and caps active probes (2 workers)
        with mock.patch.object(gw_telemetry, "_probe_via_ephemeral_mirage", return_value={}) as m_eph:
            out = adapter.probe_pool("mirage-rs", "http://x", [
                {"type": "mirage", "tag": "m-hk"},
                {"type": "mirage", "tag": "m-sg"},
            ], "https://www.gstatic.com/generate_204", 4000,
                snap_nodes={"m-hk": {"alive": True, "delay_ms": 42}, "m-sg": {"alive": False}})
        self.assertEqual(out["m-hk"], (42, "mirage_api"))
        self.assertEqual(m_eph.call_count, 1)  # only the unhealthy one probed

        # sing-box engine path uses the live Clash API delay test (detail variant)
        with mock.patch.object(gw_telemetry, "_probe_clash_delay_detail", return_value=(88, "")) as m_cd:
            res = adapter.probe_node("sing-box", "http://x", {"type": "shadowsocks", "tag": "HK-01"},
                                     "https://www.gstatic.com/generate_204", 4000)
        self.assertEqual(res, (88, "clash_http"))
        m_cd.assert_called_once()
        # Failure reasons other than timeout/bad_delay must be mirrored as warnings
        with mock.patch.object(gw_telemetry, "_probe_clash_delay_detail", return_value=(None, "http_502")), \
             self.assertLogs("appliance.gw_smartselect", level="WARNING") as cm:
            res = adapter.probe_node("sing-box", "http://x", {"type": "shadowsocks", "tag": "HK-01"},
                                     "https://www.gstatic.com/generate_204", 4000)
        self.assertEqual(res, (None, "clash_http"))
        self.assertTrue(any("http_502" in m for m in cm.output))
        # timeout / bad_delay are benign: no warning, result still (None, "clash_http")
        with mock.patch.object(gw_telemetry, "_probe_clash_delay_detail", return_value=(None, "timeout")), \
             self.assertNoLogs("appliance.gw_smartselect", level="WARNING"):
            res = adapter.probe_node("sing-box", "http://x", {"type": "shadowsocks", "tag": "HK-01"},
                                     "https://www.gstatic.com/generate_204", 4000)
        self.assertEqual(res, (None, "clash_http"))

        # Hot-switch APIs (runtime only — never touches profile.json)
        with mock.patch.object(gw_telemetry, "_http_json") as m_http, \
             mock.patch.object(gw_profile, "save_gateway_profile") as m_save:
            adapter.switch_node("sing-box", "http://127.0.0.1:9090", "smart select", "HK 01")
            url, method, body = m_http.call_args[0][0], m_http.call_args[1]["method"], m_http.call_args[1]["body"]
            self.assertEqual(url, "http://127.0.0.1:9090/proxies/smart%20select")
            self.assertEqual(method, "PUT")
            self.assertEqual(body, {"name": "HK 01"})
            adapter.switch_node("mirage-rs", "http://127.0.0.1:9090", "smart-select", "m-hk")
            url, method, body = m_http.call_args[0][0], m_http.call_args[1]["method"], m_http.call_args[1]["body"]
            self.assertEqual(url, "http://127.0.0.1:9090/api/proxies/select")
            self.assertEqual(method, "POST")
            self.assertEqual(body, {"group": "smart-select", "selected": "m-hk"})
            self.assertEqual(m_save.call_count, 0)

    # ------------------------------------------------------------------ probe detail & progress
    def test_probe_clash_delay_detail_reasons(self):
        import urllib.error as _ue

        def run(side):
            with mock.patch.object(gw_telemetry, "_http_json", side_effect=side):
                return gw_telemetry._probe_clash_delay_detail("http://127.0.0.1:9090", "HK-01",
                                                              "http://x/generate_204", 4000)

        # valid positive delay -> (ms, "")
        self.assertEqual(run(lambda *a, **k: {"delay": 123.7}), (123, ""))
        # HTTP 404 vs other HTTP errors
        self.assertEqual(run(_ue.HTTPError("http://x", 404, "Not Found", {}, None)), (None, "http_404"))
        self.assertEqual(run(_ue.HTTPError("http://x", 502, "Bad Gateway", {}, None)), (None, "http_502"))
        self.assertEqual(run(_ue.HTTPError("http://x", 504, "Gateway Timeout", {}, None)), (None, "http_504"))
        # connection refused (URLError-wrapped)
        self.assertEqual(run(_ue.URLError(ConnectionRefusedError(111, "Connection refused"))), (None, "conn_refused"))
        # timeouts (raw + URLError-wrapped)
        self.assertEqual(run(TimeoutError("timed out")), (None, "timeout"))
        self.assertEqual(run(_ue.URLError(TimeoutError("timed out"))), (None, "timeout"))
        # 200 OK but no positive numeric delay
        self.assertEqual(run(lambda *a, **k: {"delay": 0}), (None, "bad_delay"))
        self.assertEqual(run(lambda *a, **k: {"delay": "abc"}), (None, "bad_delay"))
        self.assertEqual(run(lambda *a, **k: {}), (None, "bad_delay"))
        # anything else
        self.assertEqual(run(ValueError("boom")), (None, "error"))
        # legacy wrapper keeps the int|None contract
        with mock.patch.object(gw_telemetry, "_probe_clash_delay_detail", return_value=(55, "")) as m_d:
            self.assertEqual(gw_telemetry._probe_clash_delay("http://x", "t", "u", 1000), 55)
            m_d.assert_called_once_with("http://x", "t", "u", 1000)
        with mock.patch.object(gw_telemetry, "_probe_clash_delay_detail", return_value=(None, "timeout")):
            self.assertIsNone(gw_telemetry._probe_clash_delay("http://x", "t", "u", 1000))

    def test_probe_pool_streams_on_progress(self):
        adapter = gw_smartselect.SmartSelectAdapter()
        nodes = [{"type": "shadowsocks", "tag": t, "server": "10.0.0.1", "server_port": 8388}
                 for t in ("HK-01", "SG-02", "JP-03")]
        delays = {"HK-01": 120, "SG-02": 80, "JP-03": None}
        seen = []

        def fake_detail(base, tag, test_url, timeout_ms):
            ms = delays[tag]
            return (ms, "" if ms is not None else "timeout")

        with mock.patch.object(gw_telemetry, "_probe_clash_delay_detail", side_effect=fake_detail):
            res = adapter.probe_pool("sing-box", "http://127.0.0.1:9090", nodes, "http://x/g204", 4000,
                                     on_progress=lambda d, t, tag, ms, m: seen.append((d, t, tag, ms, m)))
        self.assertEqual(res["HK-01"], (120, "clash_http"))
        self.assertEqual(res["JP-03"], (None, "clash_http"))
        self.assertEqual(len(seen), 3)
        # done climbs 1..3 against the FULL candidate count, one event per tag
        # (as_completed order is nondeterministic -> compare as sets)
        self.assertEqual(sorted(d for d, t, tag, ms, m in seen), [1, 2, 3])
        self.assertEqual({tag for d, t, tag, ms, m in seen}, {"HK-01", "SG-02", "JP-03"})
        self.assertTrue(all(t == 3 for d, t, tag, ms, m in seen))
        self.assertTrue(all(m == "clash_http" for d, t, tag, ms, m in seen))

        # mirage-rs: cached healthy RTTs ALSO stream progress alongside live probes
        seen2 = []
        with mock.patch.object(gw_telemetry, "_probe_via_ephemeral_mirage", return_value={"m-sg": 66}):
            res2 = adapter.probe_pool("mirage-rs", "http://x",
                                      [{"type": "mirage", "tag": "m-hk"}, {"type": "mirage", "tag": "m-sg"}],
                                      "http://x/g204", 4000,
                                      snap_nodes={"m-hk": {"alive": True, "delay_ms": 42}, "m-sg": {"alive": False}},
                                      on_progress=lambda d, t, tag, ms, m: seen2.append((d, t, tag, ms, m)))
        self.assertEqual(res2["m-hk"], (42, "mirage_api"))
        self.assertEqual(res2["m-sg"], (66, "mirage_test"))
        self.assertEqual(len(seen2), 2)
        # cached RTT fires first (done=1), then the live probe (done=2); total=2
        self.assertEqual([(d, tag, ms) for d, t, tag, ms, m in seen2], [(1, "m-hk", 42), (2, "m-sg", 66)])
        self.assertEqual({m for d, t, tag, ms, m in seen2}, {"mirage_api", "mirage_test"})

    def test_probe_via_ephemeral_singbox_on_progress(self):
        """Ephemeral sing-box probing streams on_progress(done, total, tag, ms, 'http_ephemeral')."""

        class _FakeProc:
            def __init__(self):
                self.stderr = None
                self._rc = None
            def poll(self):
                return self._rc
            def terminate(self):
                self._rc = 0
            def wait(self, timeout=None):
                return 0
            def kill(self):
                self._rc = -9

        def fake_http_json(url, method="GET", body=None, timeout=4.0):
            # /proxies/<tag>/delay -> deterministic delays per tag
            import urllib.parse as _up
            tag = _up.unquote(url.split("/proxies/")[1].split("/")[0])
            return {"delay": {"HK-01": 120, "SG-02": 80}.get(tag, 50)}

        seen = []
        with tempfile.TemporaryDirectory() as td:
            fake_bin = Path(td) / "sing-box"
            fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            with mock.patch.object(gw_binaries, "SINGBOX_LOCAL_BIN", fake_bin), \
                 mock.patch.object(gw_binaries, "SINGBOX_LEGACY_BIN", fake_bin), \
                 mock.patch.object(gw_binaries, "get_binary_info", return_value={"installed": True, "version": "1.14.0"}), \
                 mock.patch.object(gw_telemetry, "_http_json", side_effect=fake_http_json), \
                 mock.patch.object(gw_telemetry, "_alloc_free_loopback_port", return_value=39999), \
                 mock.patch.object(gw_telemetry.socket, "create_connection") as m_conn, \
                 mock.patch.object(gw_telemetry.subprocess, "Popen", return_value=_FakeProc()):
                # readiness loop: first create_connection succeeds -> Clash API "up"
                # (the loop uses it as a context manager, so return a MagicMock)
                m_conn.side_effect = [mock.MagicMock()] + [OSError("x")] * 50
                res, err = gw_telemetry._probe_via_ephemeral_singbox(
                    [{"type": "shadowsocks", "tag": "HK-01", "server": "10.0.0.1", "server_port": 8388},
                     {"type": "shadowsocks", "tag": "SG-02", "server": "10.0.0.2", "server_port": 8388}],
                    [], "http://x/g204", 4000,
                    on_progress=lambda d, t, tag, ms, m: seen.append((d, t, tag, ms, m)))
        self.assertEqual(err, "")
        self.assertEqual(res, {"HK-01": 120, "SG-02": 80})
        self.assertEqual(len(seen), 2)
        self.assertEqual({(d, tag) for d, t, tag, ms, m in seen}, {(1, "HK-01"), (2, "SG-02")})
        self.assertTrue(all(t == 2 for d, t, tag, ms, m in seen))
        self.assertTrue(all(m == "http_ephemeral" for d, t, tag, ms, m in seen))

    # ------------------------------------------------------------------ preview probe pool
    def test_probe_preview_pool_offline_singbox_ephemeral(self):
        nodes = [self._node("HK-01"), self._node("SG-02"), self._node("JP-03")]
        prof = self._profile(nodes)
        adapter = gw_smartselect.SmartSelectAdapter()
        seen = []
        delays = {"HK-01": 120, "SG-02": 80, "JP-03": 200}

        def fake_ephem(probe_nodes, all_nodes, test_url, timeout_ms, on_progress=None):
            out = {}
            for i, n in enumerate(probe_nodes, 1):
                tag = str(n.get("tag"))
                out[tag] = delays[tag]
                if callable(on_progress):
                    on_progress(i, len(probe_nodes), tag, out[tag], "http_ephemeral")
            return out, ""

        with tempfile.TemporaryDirectory() as td:
            fake_bin = Path(td) / "sing-box"
            fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            with mock.patch.object(gw_binaries, "SINGBOX_LOCAL_BIN", fake_bin), \
                 mock.patch.object(gw_binaries, "SINGBOX_LEGACY_BIN", fake_bin), \
                 mock.patch.object(gw_telemetry, "_probe_via_ephemeral_singbox", side_effect=fake_ephem) as m_eph:
                res = adapter.probe_preview_pool("sing-box", prof, ["HK-01", "SG-02", "JP-03"],
                                                 "http://x/g204", 4000, False,
                                                 on_progress=lambda d, t, tag, ms, m: seen.append((d, t, tag, ms, m)))
        self.assertEqual(res, {"HK-01": (120, "http_ephemeral"), "SG-02": (80, "http_ephemeral"),
                               "JP-03": (200, "http_ephemeral")})
        m_eph.assert_called_once()
        # offline engine: the ephemeral probe receives the profile's full node list for detours
        self.assertEqual([n["tag"] for n in m_eph.call_args[0][0]], ["HK-01", "SG-02", "JP-03"])
        self.assertEqual([n["tag"] for n in m_eph.call_args[0][1]], ["HK-01", "SG-02", "JP-03"])
        # cumulative progress 1..3 against total 3, method http_ephemeral
        self.assertEqual([d for d, t, tag, ms, m in seen], [1, 2, 3])
        self.assertTrue(all(t == 3 for d, t, tag, ms, m in seen))
        self.assertTrue(all(m == "http_ephemeral" for d, t, tag, ms, m in seen))

    def test_probe_preview_pool_offline_singbox_no_binary_tcping(self):
        nodes = [self._node("HK-01"), self._node("SG-02")]
        prof = self._profile(nodes)
        adapter = gw_smartselect.SmartSelectAdapter()
        seen = []
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "no-sing-box"
            with mock.patch.object(gw_binaries, "SINGBOX_LOCAL_BIN", missing), \
                 mock.patch.object(gw_binaries, "SINGBOX_LEGACY_BIN", missing), \
                 mock.patch.object(gw_telemetry, "_tcping_ms",
                                   side_effect=lambda h, p, timeout_s=3.0: 33 if h.endswith("hk-01.example.com") else 44):
                res = adapter.probe_preview_pool("sing-box", prof, ["HK-01", "SG-02"],
                                                 "http://x/g204", 4000, False,
                                                 on_progress=lambda d, t, tag, ms, m: seen.append((d, tag, ms, m)))
        self.assertEqual(res["HK-01"], (33, "tcping"))
        self.assertEqual(res["SG-02"], (44, "tcping"))
        self.assertEqual([d for d, tag, ms, m in seen], [1, 2])
        self.assertTrue(all(m == "tcping" for d, tag, ms, m in seen))

    def test_probe_preview_pool_offline_mirage(self):
        mr_nodes = [
            {"type": "mirage", "tag": "m-hk", "server": "hk.m.example", "server_port": 8443, "password": "x"},
            {"type": "shadowsocks", "tag": "ss-fallback", "server": "10.9.0.9", "server_port": 8388,
             "method": "aes-256-gcm", "password": "s"},
        ]
        prof = self._profile(mr_nodes, engine="mirage-rs")
        adapter = gw_smartselect.SmartSelectAdapter()
        seen = []
        with tempfile.TemporaryDirectory() as td:
            fake_mr = Path(td) / "mirage-rs"
            fake_mr.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            with mock.patch.object(gw_binaries, "MIRAGE_BIN", fake_mr), \
                 mock.patch.object(gw_telemetry, "_probe_via_ephemeral_mirage",
                                   return_value={"m-hk": 55}) as m_eph, \
                 mock.patch.object(gw_telemetry, "_tcping_ms", return_value=33):
                res = adapter.probe_preview_pool("mirage-rs", prof, ["m-hk", "ss-fallback"],
                                                 "http://x/g204", 4000, False,
                                                 on_progress=lambda d, t, tag, ms, m: seen.append((d, tag, ms, m)))
        self.assertEqual(res["m-hk"], (55, "mirage_test"))
        self.assertEqual(res["ss-fallback"], (33, "tcping"))
        m_eph.assert_called_once()
        # mirage nodes are probed one-by-one through the ephemeral mirage runner
        self.assertEqual(m_eph.call_args[0][0][0]["tag"], "m-hk")
        self.assertEqual([d for d, tag, ms, m in seen], [1, 2])
        self.assertEqual({m for d, tag, ms, m in seen}, {"mirage_test", "tcping"})

    def test_probe_preview_pool_running_live_and_extra_split(self):
        nodes = [self._node("HK-01"), self._node("SG-02"), self._node("JP-03")]
        prof = self._profile(nodes)
        adapter = gw_smartselect.SmartSelectAdapter()
        seen = []
        with tempfile.TemporaryDirectory() as td:
            fake_bin = Path(td) / "sing-box"
            fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")

            def fake_ephem(probe_nodes, all_nodes, test_url, timeout_ms, on_progress=None):
                out = {}
                for i, n in enumerate(probe_nodes, 1):
                    tag = str(n.get("tag"))
                    out[tag] = 80
                    if callable(on_progress):
                        on_progress(i, len(probe_nodes), tag, out[tag], "http_ephemeral")
                return out, ""

            with mock.patch.object(gw_binaries, "SINGBOX_LOCAL_BIN", fake_bin), \
                 mock.patch.object(gw_binaries, "SINGBOX_LEGACY_BIN", fake_bin), \
                 mock.patch.object(adapter, "_snapshot_singbox",
                                   return_value={"nodes": {"HK-01": {"alive": True, "delay_ms": 120}}}), \
                 mock.patch.object(gw_telemetry, "_probe_clash_delay_detail", return_value=(120, "")), \
                 mock.patch.object(gw_telemetry, "_probe_via_ephemeral_singbox", side_effect=fake_ephem):
                res = adapter.probe_preview_pool("sing-box", prof, ["HK-01", "SG-02", "JP-03"],
                                                 "http://x/g204", 4000, True,
                                                 on_progress=lambda d, t, tag, ms, m: seen.append((d, tag, ms, m)))
        # HK-01 is live-loaded -> Clash API; SG-02/JP-03 extra -> ephemeral sing-box
        self.assertEqual(res["HK-01"], (120, "clash_http"))
        self.assertEqual(res["SG-02"], (80, "http_ephemeral"))
        self.assertEqual(res["JP-03"], (80, "http_ephemeral"))
        # cumulative progress spans BOTH sub-pools: done climbs 1..3 against total 3
        self.assertEqual([d for d, tag, ms, m in seen], [1, 2, 3])
        self.assertEqual(sorted(tag for d, tag, ms, m in seen), ["HK-01", "JP-03", "SG-02"])

    # ------------------------------------------------------------------ state io
    def test_state_snapshot_write_read_roundtrip(self):
        import contextlib
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "state.json"
            with mock.patch.object(gw_smartselect, "STATE_FILE", state_path), \
                 mock.patch.object(gw_common, "_config_lock", side_effect=lambda: contextlib.nullcontext()):
                gw_smartselect.write_state_snapshot({"state_mode": "running", "current_node": "HK-01"})
                self.assertTrue(state_path.is_file())
                self.assertEqual(state_path.stat().st_mode & 0o777, 0o644)
                raw = json.loads(state_path.read_text(encoding="utf-8"))
                self.assertEqual(raw["state_mode"], "running")
                snap = gw_smartselect.read_state_snapshot()
                self.assertEqual(snap["current_node"], "HK-01")
                # Corrupt / missing file -> safe defaults
                state_path.write_text("{not json", encoding="utf-8")
                safe = gw_smartselect.read_state_snapshot()
                self.assertEqual(safe["state_mode"], "idle")
                state_path.unlink()
                safe2 = gw_smartselect.read_state_snapshot()
                self.assertEqual(safe2["candidates"], [])


class TestSmartSelectApiAndService(unittest.TestCase):
    """Stage 2: smart-select daemon script, systemd unit + wants symlink,
    authenticated Web API routes, and the notify/apply/probe-now API helpers."""

    SYSTEMD_DIR = REPO_ROOT / "config/includes.chroot/etc/systemd/system"

    # ------------------------------------------------------------------ daemon
    def test_daemon_script_present_executable_and_parses(self):
        daemon = SBIN_DIR / "appliance-smart-select"
        self.assertTrue(daemon.is_file())
        self.assertTrue(os.access(str(daemon), os.X_OK))
        src = daemon.read_text(encoding="utf-8")
        self.assertNotIn("\r", src, "daemon script must be pure LF")
        self.assertTrue(src.startswith("#!/usr/bin/python3"))
        tree = ast.parse(src)  # syntax gate, never executed here
        # sys.path bootstrap for the appliance-web library
        self.assertIn('LIB_DIR = "/usr/local/lib/appliance-web"', src)
        self.assertIn("sys.path.insert(0, LIB_DIR)", src)
        # PID lifecycle: publish on startup, remove in finally only when own PID
        self.assertIn("gw_smartselect.PID_FILE", src)
        self.assertIn("_write_pid()", src)
        self.assertIn("_remove_pid()", src)
        self.assertIn("holder != os.getpid()", src)
        # All four signals wired to dedicated events
        for sig in ("SIGTERM", "SIGINT", "SIGHUP", "SIGUSR1"):
            self.assertIn(sig, src)
        self.assertIn("stop_event.set()", src)
        self.assertIn("reload_event.set()", src)
        self.assertIn("probe_now_event.set()", src)
        # Loop: engine resolution, decision step, snapshot persistence, force probe
        self.assertIn("metrics_logs_mgr.read_proxy_status()", src)
        self.assertIn("sb_profile.SUPPORTED_ENGINES", src)
        self.assertIn("gw_profile.resolve_active_engine(\"\")", src)
        self.assertIn("gw_profile.load_gateway_profile(prof_eng)", src)
        self.assertIn("controller.step(prof, engine=eng, running=running, force_optimize=force_now", src)
        # Live probe progress is streamed into the persisted state snapshot
        self.assertIn("on_progress=gw_smartselect.write_state_snapshot", src)
        self.assertIn("gw_smartselect.write_state_snapshot(snap)", src)
        self.assertIn("max(10, int(smart_cfg.get(\"health_interval_sec\") or 30))", src)
        calls = {n.func.attr for n in ast.walk(tree)
                 if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)}
        self.assertIn("step", calls)
        self.assertIn("write_state_snapshot", calls)

    def test_service_unit_and_wants_symlink(self):
        unit = self.SYSTEMD_DIR / "appliance-smart-select.service"
        self.assertTrue(unit.is_file())
        text = unit.read_text(encoding="utf-8")
        self.assertNotIn("\r", text, "unit file must be pure LF")
        self.assertIn("[Unit]", text)
        self.assertIn("[Service]", text)
        self.assertIn("[Install]", text)
        self.assertIn("After=network-online.target appliance-web.service sing-box.service mirage-rs.service", text)
        self.assertIn("Wants=network-online.target", text)
        self.assertIn("Type=simple", text)
        self.assertIn("ExecStart=/usr/bin/python3 -B /usr/local/sbin/appliance-smart-select", text)
        self.assertIn("ExecReload=/bin/kill -HUP $MAINPID", text)
        self.assertIn("MemoryHigh=48M", text)
        self.assertIn("MemoryMax=64M", text)
        self.assertIn("Restart=on-failure", text)
        self.assertIn("RestartSec=5s", text)
        self.assertIn("PrivateTmp=yes", text)
        self.assertIn("WantedBy=multi-user.target", text)
        link = self.SYSTEMD_DIR / "multi-user.target.wants" / "appliance-smart-select.service"
        self.assertTrue(link.is_symlink())
        self.assertEqual(os.readlink(str(link)), "/etc/systemd/system/appliance-smart-select.service")

    # ------------------------------------------------------------------ web api
    def test_smart_select_routes_are_authenticated(self):
        src = (SBIN_DIR / "appliance-web").read_text(encoding="utf-8")
        self.assertIn("import gw_smartselect", src)
        # GET /api/proxy/smart-select/status: self-guarded, right after telemetry
        t_idx = src.find('if path == "/api/proxy/telemetry":')
        g_idx = src.find('if path == "/api/proxy/smart-select/status":')
        self.assertNotEqual(t_idx, -1)
        self.assertGreater(g_idx, t_idx)
        g_block = src[g_idx:g_idx + 400]
        self.assertIn("self._require_auth()", g_block)
        self.assertIn("gw_smartselect.get_smart_select_status", g_block)
        self.assertIn("qs.get(\"engine\")", g_block)
        self.assertNotIn("_require_preinit_or_auth", g_block)
        # POST routes: behind the global auth gate (Audit E-11), never whitelisted,
        # never routed through _require_preinit_or_auth
        gate = src.find('if path not in ("/api/first-boot", "/api/auth/login")')
        self.assertNotEqual(gate, -1)
        self.assertNotIn("smart-select", src[gate:gate + 300])
        for route, fn in (("/api/proxy/smart-select/apply", "apply_smart_select"),
                          ("/api/proxy/smart-select/probe-now", "trigger_probe_now")):
            idx = src.find(f'if path == "{route}":')
            self.assertGreater(idx, gate, route)
            block = src[idx:idx + 900]
            self.assertIn(f"gw_smartselect.{fn}", block)
            self.assertNotIn("_require_preinit_or_auth", block)
            if route.endswith("/apply"):
                self.assertIn("gw_profile.ProfileRevisionConflict", block)
                self.assertIn("_send_json(409", block)
                self.assertIn("_send_json(400", block)
                self.assertIn("_send_json(500", block)

    # ------------------------------------------------------------------ helpers
    def test_apply_smart_select_conflict_merge_and_daemon_notify(self):
        import contextlib
        nodes = [
            {"tag": "n-hk", "name": "HK 01", "enabled": True, "type": "shadowsocks",
             "server": "10.10.0.1", "server_port": 8388, "method": "aes-256-gcm", "password": "s"},
            {"tag": "n-us", "name": "US 01", "enabled": True, "type": "shadowsocks",
             "server": "10.10.0.2", "server_port": 8388, "method": "aes-256-gcm", "password": "s"},
        ]
        with tempfile.TemporaryDirectory() as td:
            prof_p = Path(td) / "profile.json"
            mir_p = Path(td) / "mirage-profile.json"
            sb_conf_p = Path(td) / "sb-config.json"
            mir_conf_p = Path(td) / "mirage-config.json"
            state_p = Path(td) / "ss-state.json"
            probe_p = Path(td) / "ss-probe.json"
            pid_p = Path(td) / "ss.pid"
            with mock.patch.object(gw_profile, "PROFILE_CONF", prof_p), \
                 mock.patch.object(gw_profile, "MIRAGE_PROFILE_CONF", mir_p), \
                 mock.patch.object(gw_proxy, "SINGBOX_CONF", sb_conf_p), \
                 mock.patch.object(gw_proxy, "MIRAGE_CONF", mir_conf_p), \
                 mock.patch.object(gw_smartselect, "STATE_FILE", state_p), \
                 mock.patch.object(gw_smartselect, "PROBE_FILE", probe_p), \
                 mock.patch.object(gw_smartselect, "PID_FILE", pid_p), \
                 mock.patch.object(gw_common, "_config_lock", side_effect=lambda: contextlib.nullcontext()), \
                 mock.patch.object(metrics_logs_mgr, "read_proxy_status",
                                   return_value={"running": False, "active_engine": "none"}), \
                 mock.patch.object(gw_binaries, "get_binary_info",
                                   return_value={"installed": False, "version": "1.14.0"}), \
                 mock.patch.object(gw_smartselect, "notify_daemon", return_value=True) as m_notify:
                init_prof = sb_profile.default_gateway_profile("sing-box")
                init_prof["nodes"] = nodes
                gw_profile.save_gateway_profile(init_prof, "sing-box")
                rev = gw_profile._profile_revision("sing-box")

                # Stale revision -> ProfileRevisionConflict (409 at the API layer)
                with self.assertRaises(gw_profile.ProfileRevisionConflict):
                    gw_smartselect.apply_smart_select(
                        {"smart_select": {"enabled": True}},
                        engine="sing-box", activate=False, expected_revision="deadbeef00000000")

                # Non-object smart_select -> ValueError (400 at the API layer)
                with self.assertRaises(ValueError):
                    gw_smartselect.apply_smart_select(
                        {"smart_select": "on"}, engine="sing-box", activate=False)

                # Valid apply: merged into the existing block, compiled with the
                # smart-select pool, daemon pinged with ensure_started following state
                res = gw_smartselect.apply_smart_select(
                    {"smart_select": {"enabled": True, "comfort_ms": 90}},
                    engine="sing-box", activate=False, expected_revision=rev)
                self.assertTrue(res["ok"])
                ss = res["profile"]["smart_select"]
                self.assertTrue(ss["enabled"])
                self.assertEqual(ss["comfort_ms"], 90)
                self.assertEqual(ss["strategy"], "latency_failover")  # preserved from defaults
                self.assertIn('"tag": "smart-select"', res["compiled_content"])
                self.assertTrue(sb_conf_p.is_file())
                m_notify.assert_called()
                self.assertEqual(m_notify.call_args[0][0], "HUP")
                self.assertTrue(m_notify.call_args[1].get("ensure_started"))
                self.assertIn("smart_select_status", res)
                self.assertTrue(res["smart_select_status"]["enabled"])

                # Disabling again -> ensure_started=False on the next apply
                m_notify.reset_mock()
                res2 = gw_smartselect.apply_smart_select(
                    {"smart_select": {"enabled": False}},
                    engine="sing-box", activate=False, expected_revision=res["revision"])
                self.assertFalse(res2["profile"]["smart_select"]["enabled"])
                self.assertFalse(m_notify.call_args[1].get("ensure_started"))

    def test_trigger_probe_now_daemon_and_inline_modes(self):
        import contextlib
        nodes = [
            {"tag": "HK-01", "enabled": True, "type": "shadowsocks",
             "server": "10.10.0.1", "server_port": 8388, "method": "aes-256-gcm", "password": "s"},
            {"tag": "SG-02", "enabled": True, "type": "shadowsocks",
             "server": "10.10.0.2", "server_port": 8388, "method": "aes-256-gcm", "password": "s"},
        ]
        with tempfile.TemporaryDirectory() as td:
            state_p = Path(td) / "ss-state.json"
            probe_p = Path(td) / "ss-probe.json"
            pid_p = Path(td) / "ss.pid"
            prof_p = Path(td) / "profile.json"
            mir_p = Path(td) / "mirage-profile.json"
            with mock.patch.object(gw_smartselect, "STATE_FILE", state_p), \
                 mock.patch.object(gw_smartselect, "PROBE_FILE", probe_p), \
                 mock.patch.object(gw_smartselect, "PID_FILE", pid_p), \
                 mock.patch.object(gw_profile, "PROFILE_CONF", prof_p), \
                 mock.patch.object(gw_profile, "MIRAGE_PROFILE_CONF", mir_p), \
                 mock.patch.object(gw_common, "_config_lock", side_effect=lambda: contextlib.nullcontext()), \
                 mock.patch.object(metrics_logs_mgr, "read_proxy_status",
                                   return_value={"running": True, "active_engine": "sing-box"}):
                init_prof = sb_profile.default_gateway_profile("sing-box")
                init_prof["nodes"] = nodes
                init_prof["smart_select"]["enabled"] = True
                gw_profile.save_gateway_profile(init_prof, "sing-box")

                # (a) live daemon mode: saved config enabled + engine running + live PID
                #     -> delegate via SIGUSR1, no inline state write
                pid_p.write_text("4242\n", encoding="utf-8")
                # Audit B-08: notify_daemon() now validates /proc/<pid>/cmdline
                # before signaling (PID-reuse guard), so the daemon-mode test
                # simulates the daemon cmdline under a fake proc root.
                fake_proc = Path(td) / "proc"
                (fake_proc / "4242").mkdir(parents=True)
                (fake_proc / "4242" / "cmdline").write_bytes(
                    b"/usr/local/sbin/appliance-smart-select\x00\x00")
                with mock.patch.object(gw_smartselect, "SMART_SELECT_PROC_ROOT", fake_proc), \
                     mock.patch.object(os, "kill") as m_kill:
                    res = gw_smartselect.trigger_probe_now()
                self.assertTrue(res["ok"])
                self.assertEqual(res["mode"], "live")
                self.assertEqual(res["triggered"], "daemon")
                m_kill.assert_any_call(4242, signal.SIGUSR1)
                self.assertFalse(state_p.exists())
                self.assertEqual(res["status"]["daemon_pid"], 4242)
                self.assertTrue(res["status"]["daemon_alive"])

                # (b) inline live fallback: no daemon -> force-optimize cycle persists a snapshot
                pid_p.unlink()
                with mock.patch.object(os, "kill", side_effect=ProcessLookupError), \
                     mock.patch.object(gw_telemetry, "_http_json",
                                       side_effect=ConnectionRefusedError("no engine")), \
                     mock.patch.object(gw_telemetry, "_probe_clash_delay_detail",
                                       return_value=(None, "conn_refused")):
                    res2 = gw_smartselect.trigger_probe_now(sync=True)
                self.assertTrue(res2["ok"])
                self.assertEqual(res2["mode"], "live")
                self.assertEqual(res2["triggered"], "inline")
                self.assertTrue(state_p.is_file())
                snap = json.loads(state_p.read_text(encoding="utf-8"))
                self.assertEqual(snap["engine"], "sing-box")
                self.assertEqual(snap["state_mode"], "probing_retry")
                self.assertFalse(snap["probing"]["active"])
                # The active-node probe result is always recorded, even on failure
                self.assertIn("HK-01", snap["node_delays"])
                self.assertIsNone(snap["node_delays"]["HK-01"]["delay_ms"])

    def test_trigger_probe_now_preview_disabled_running(self):
        """Preview dry-run with saved config disabled + engine running: streams
        done/total progress to PROBE_FILE, computes best_node & median_delay_ms,
        and NEVER hot-switches or rewrites profile.json."""
        import contextlib
        import time as _time
        nodes = [
            {"tag": "HK-01", "enabled": True, "type": "shadowsocks",
             "server": "10.10.0.1", "server_port": 8388, "method": "aes-256-gcm", "password": "s"},
            {"tag": "SG-02", "enabled": True, "type": "shadowsocks",
             "server": "10.10.0.2", "server_port": 8388, "method": "aes-256-gcm", "password": "s"},
            {"tag": "JP-03", "enabled": True, "type": "shadowsocks",
             "server": "10.10.0.3", "server_port": 8388, "method": "aes-256-gcm", "password": "s"},
        ]
        recorded = []
        real_write = gw_smartselect.write_probe_snapshot

        def _rec(data):
            recorded.append(json.loads(json.dumps(data)))
            real_write(data)

        def fake_ephem(probe_nodes, all_nodes, test_url, timeout_ms, on_progress=None):
            out = {}
            delays = {"HK-01": 120, "SG-02": 80, "JP-03": 200}
            for i, n in enumerate(probe_nodes, 1):
                tag = str(n.get("tag"))
                out[tag] = delays[tag]
                if callable(on_progress):
                    on_progress(i, len(probe_nodes), tag, out[tag], "http_ephemeral")
            return out, ""

        with tempfile.TemporaryDirectory() as td:
            fake_bin = Path(td) / "sing-box"
            fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            state_p = Path(td) / "ss-state.json"
            probe_p = Path(td) / "ss-probe.json"
            pid_p = Path(td) / "ss.pid"
            prof_p = Path(td) / "profile.json"
            mir_p = Path(td) / "mirage-profile.json"
            with mock.patch.object(gw_profile, "PROFILE_CONF", prof_p), \
                 mock.patch.object(gw_profile, "MIRAGE_PROFILE_CONF", mir_p), \
                 mock.patch.object(gw_smartselect, "STATE_FILE", state_p), \
                 mock.patch.object(gw_smartselect, "PROBE_FILE", probe_p), \
                 mock.patch.object(gw_smartselect, "PID_FILE", pid_p), \
                 mock.patch.object(gw_common, "_config_lock", side_effect=lambda: contextlib.nullcontext()), \
                 mock.patch.object(gw_binaries, "SINGBOX_LOCAL_BIN", fake_bin), \
                 mock.patch.object(gw_binaries, "SINGBOX_LEGACY_BIN", fake_bin), \
                 mock.patch.object(gw_smartselect, "write_probe_snapshot", side_effect=_rec), \
                 mock.patch.object(metrics_logs_mgr, "read_proxy_status",
                                   return_value={"running": True, "active_engine": "sing-box"}), \
                 mock.patch.object(gw_telemetry, "_http_json",
                                   side_effect=ConnectionRefusedError("engine api down")), \
                 mock.patch.object(gw_telemetry, "_probe_via_ephemeral_singbox",
                                   side_effect=fake_ephem) as m_eph:
                init_prof = sb_profile.default_gateway_profile("sing-box")
                init_prof["nodes"] = nodes
                gw_profile.save_gateway_profile(init_prof, "sing-box")  # smart_select disabled by default
                with mock.patch.object(gw_smartselect, "live_switch_selector") as m_switch, \
                     mock.patch.object(gw_profile, "save_gateway_profile") as m_save:
                    res = gw_smartselect.trigger_probe_now()  # async daemon-thread mode
                    self.assertTrue(res["ok"])
                    self.assertTrue(res["probed"])
                    self.assertEqual(res["mode"], "preview")
                    self.assertTrue(res["proxy_running"])
                    # Wait for the worker thread to persist the final snapshot
                    final = None
                    deadline = _time.monotonic() + 15
                    while _time.monotonic() < deadline:
                        try:
                            data = json.loads(probe_p.read_text(encoding="utf-8"))
                            if not data.get("active"):
                                final = data
                                break
                        except (OSError, ValueError):
                            pass
                        _time.sleep(0.05)
                    self.assertIsNotNone(final, "preview worker did not finish in time")
            self.assertEqual(m_switch.call_count, 0)
            self.assertEqual(m_save.call_count, 0)
            m_eph.assert_called_once()
            # Initial + incremental + final snapshots all persisted (mode preview)
            self.assertTrue(recorded)
            self.assertTrue(all(r["mode"] == "preview" for r in recorded))
            self.assertEqual(recorded[0]["active"], True)
            self.assertEqual(recorded[0]["done"], 0)
            self.assertEqual(recorded[0]["total"], 3)
            self.assertEqual(sorted({r["done"] for r in recorded if r["active"]}), [0, 1, 2, 3])
            self.assertFalse(final["active"])
            self.assertEqual(final["done"], 3)
            self.assertEqual(final["total"], 3)
            self.assertEqual(final["reachable_count"], 3)
            self.assertEqual(final["best_node"], "SG-02")
            self.assertEqual(final["best_delay_ms"], 80)
            self.assertEqual(final["median_delay_ms"], 120)
            self.assertIn("3/3 reachable", final["summary"])
            self.assertIn("active traffic untouched", final["summary"])
            self.assertEqual(set(final["node_delays"]), {"HK-01", "SG-02", "JP-03"})
            self.assertEqual(final["node_delays"]["SG-02"]["method"], "http_ephemeral")
            self.assertEqual(final["candidates"], ["HK-01", "SG-02", "JP-03"])
            # The file on disk matches the finished snapshot
            self.assertEqual(json.loads(probe_p.read_text(encoding="utf-8"))["best_node"], "SG-02")

    def test_trigger_probe_now_preview_with_unsaved_draft(self):
        """An unsaved draft forces preview mode even when smart select is enabled:
        the dry-run runs against the draft pool without touching live traffic."""
        import contextlib
        nodes = [
            {"tag": "HK-01", "enabled": True, "type": "shadowsocks",
             "server": "10.10.0.1", "server_port": 8388, "method": "aes-256-gcm", "password": "s"},
            {"tag": "SG-02", "enabled": True, "type": "shadowsocks",
             "server": "10.10.0.2", "server_port": 8388, "method": "aes-256-gcm", "password": "s"},
            {"tag": "JP-03", "enabled": True, "type": "shadowsocks",
             "server": "10.10.0.3", "server_port": 8388, "method": "aes-256-gcm", "password": "s"},
        ]

        def fake_ephem(probe_nodes, all_nodes, test_url, timeout_ms, on_progress=None):
            out = {}
            for i, n in enumerate(probe_nodes, 1):
                tag = str(n.get("tag"))
                out[tag] = 80
                if callable(on_progress):
                    on_progress(i, len(probe_nodes), tag, out[tag], "http_ephemeral")
            return out, ""

        with tempfile.TemporaryDirectory() as td:
            fake_bin = Path(td) / "sing-box"
            fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            state_p = Path(td) / "ss-state.json"
            probe_p = Path(td) / "ss-probe.json"
            pid_p = Path(td) / "ss.pid"
            prof_p = Path(td) / "profile.json"
            mir_p = Path(td) / "mirage-profile.json"
            init_prof = sb_profile.default_gateway_profile("sing-box")
            init_prof["nodes"] = nodes
            init_prof["smart_select"]["enabled"] = True  # would be LIVE mode without the draft
            with mock.patch.object(gw_profile, "PROFILE_CONF", prof_p), \
                 mock.patch.object(gw_profile, "MIRAGE_PROFILE_CONF", mir_p), \
                 mock.patch.object(gw_smartselect, "STATE_FILE", state_p), \
                 mock.patch.object(gw_smartselect, "PROBE_FILE", probe_p), \
                 mock.patch.object(gw_smartselect, "PID_FILE", pid_p), \
                 mock.patch.object(gw_common, "_config_lock", side_effect=lambda: contextlib.nullcontext()), \
                 mock.patch.object(gw_binaries, "SINGBOX_LOCAL_BIN", fake_bin), \
                 mock.patch.object(gw_binaries, "SINGBOX_LEGACY_BIN", fake_bin), \
                 mock.patch.object(metrics_logs_mgr, "read_proxy_status",
                                   return_value={"running": True, "active_engine": "sing-box"}), \
                 mock.patch.object(gw_telemetry, "_http_json",
                                   side_effect=ConnectionRefusedError("engine api down")), \
                 mock.patch.object(gw_telemetry, "_probe_via_ephemeral_singbox", side_effect=fake_ephem):
                gw_profile.save_gateway_profile(init_prof, "sing-box")
                with mock.patch.object(gw_smartselect, "live_switch_selector") as m_switch, \
                     mock.patch.object(gw_profile, "save_gateway_profile") as m_save:
                    res = gw_smartselect.trigger_probe_now(
                        mode="auto", draft={"pool_scope": "custom", "custom_nodes": ["SG-02"]}, sync=True)
                # Saved profile untouched: still the original all-scope config
                saved = gw_profile.load_gateway_profile("sing-box")
            self.assertTrue(res["ok"])
            self.assertEqual(res["mode"], "preview")  # draft present -> dry-run, never live
            self.assertEqual(m_switch.call_count, 0)
            self.assertEqual(m_save.call_count, 0)
            final = json.loads(probe_p.read_text(encoding="utf-8"))
            self.assertEqual(final["candidates"], ["SG-02"])  # draft pool scope applied
            self.assertEqual(final["total"], 1)
            self.assertEqual(final["done"], 1)
            self.assertEqual(final["best_node"], "SG-02")
            self.assertEqual(final["best_delay_ms"], 80)
            self.assertFalse(final["active"])
            self.assertIn("active traffic untouched", final["summary"])
            self.assertEqual(saved["smart_select"]["pool_scope"], "all")
            self.assertTrue(saved["smart_select"]["enabled"])

    def test_trigger_probe_now_preview_offline_singbox(self):
        """Engine stopped -> preview still works: ephemeral sing-box probe for
        supported nodes with cumulative progress; proxy_running recorded False."""
        import contextlib
        nodes = [
            {"tag": "HK-01", "enabled": True, "type": "shadowsocks",
             "server": "10.10.0.1", "server_port": 8388, "method": "aes-256-gcm", "password": "s"},
            {"tag": "SG-02", "enabled": True, "type": "shadowsocks",
             "server": "10.10.0.2", "server_port": 8388, "method": "aes-256-gcm", "password": "s"},
        ]

        def fake_ephem(probe_nodes, all_nodes, test_url, timeout_ms, on_progress=None):
            out = {}
            delays = {"HK-01": 90, "SG-02": 150}
            for i, n in enumerate(probe_nodes, 1):
                tag = str(n.get("tag"))
                out[tag] = delays[tag]
                if callable(on_progress):
                    on_progress(i, len(probe_nodes), tag, out[tag], "http_ephemeral")
            return out, ""

        with tempfile.TemporaryDirectory() as td:
            fake_bin = Path(td) / "sing-box"
            fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            state_p = Path(td) / "ss-state.json"
            probe_p = Path(td) / "ss-probe.json"
            pid_p = Path(td) / "ss.pid"
            prof_p = Path(td) / "profile.json"
            mir_p = Path(td) / "mirage-profile.json"
            init_prof = sb_profile.default_gateway_profile("sing-box")
            init_prof["nodes"] = nodes
            init_prof["smart_select"]["enabled"] = True
            with mock.patch.object(gw_profile, "PROFILE_CONF", prof_p), \
                 mock.patch.object(gw_profile, "MIRAGE_PROFILE_CONF", mir_p), \
                 mock.patch.object(gw_smartselect, "STATE_FILE", state_p), \
                 mock.patch.object(gw_smartselect, "PROBE_FILE", probe_p), \
                 mock.patch.object(gw_smartselect, "PID_FILE", pid_p), \
                 mock.patch.object(gw_common, "_config_lock", side_effect=lambda: contextlib.nullcontext()), \
                 mock.patch.object(gw_binaries, "SINGBOX_LOCAL_BIN", fake_bin), \
                 mock.patch.object(gw_binaries, "SINGBOX_LEGACY_BIN", fake_bin), \
                 mock.patch.object(metrics_logs_mgr, "read_proxy_status",
                                   return_value={"running": False, "active_engine": "none"}), \
                 mock.patch.object(gw_telemetry, "_http_json",
                                   side_effect=ConnectionRefusedError("engine api down")), \
                 mock.patch.object(gw_telemetry, "_probe_via_ephemeral_singbox",
                                   side_effect=fake_ephem) as m_eph:
                gw_profile.save_gateway_profile(init_prof, "sing-box")
                with mock.patch.object(gw_smartselect, "live_switch_selector") as m_switch, \
                     mock.patch.object(gw_profile, "save_gateway_profile") as m_save:
                    res = gw_smartselect.trigger_probe_now(sync=True)
            self.assertEqual(res["mode"], "preview")  # stopped engine -> preview even when enabled
            self.assertFalse(res["proxy_running"])
            self.assertEqual(m_switch.call_count, 0)
            self.assertEqual(m_save.call_count, 0)
            m_eph.assert_called_once()
            final = json.loads(probe_p.read_text(encoding="utf-8"))
            self.assertFalse(final["active"])
            self.assertEqual(final["proxy_running"], False)
            self.assertEqual(final["candidates"], ["HK-01", "SG-02"])
            self.assertEqual(final["total"], 2)
            self.assertEqual(final["done"], 2)
            self.assertEqual(final["reachable_count"], 2)
            self.assertEqual(final["best_node"], "HK-01")
            self.assertEqual(final["best_delay_ms"], 90)
            self.assertEqual(final["median_delay_ms"], 120)
            self.assertEqual({r["method"] for r in final["node_delays"].values()}, {"http_ephemeral"})

    def test_trigger_probe_now_preview_offline_singbox_no_binary(self):
        """Offline preview WITHOUT the sing-box binary falls back to TCPing."""
        import contextlib
        nodes = [
            {"tag": "HK-01", "enabled": True, "type": "shadowsocks",
             "server": "10.10.0.1", "server_port": 8388, "method": "aes-256-gcm", "password": "s"},
            {"tag": "SG-02", "enabled": True, "type": "shadowsocks",
             "server": "10.10.0.2", "server_port": 8388, "method": "aes-256-gcm", "password": "s"},
        ]
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "no-sing-box"
            state_p = Path(td) / "ss-state.json"
            probe_p = Path(td) / "ss-probe.json"
            pid_p = Path(td) / "ss.pid"
            prof_p = Path(td) / "profile.json"
            mir_p = Path(td) / "mirage-profile.json"
            init_prof = sb_profile.default_gateway_profile("sing-box")
            init_prof["nodes"] = nodes
            with mock.patch.object(gw_profile, "PROFILE_CONF", prof_p), \
                 mock.patch.object(gw_profile, "MIRAGE_PROFILE_CONF", mir_p), \
                 mock.patch.object(gw_smartselect, "STATE_FILE", state_p), \
                 mock.patch.object(gw_smartselect, "PROBE_FILE", probe_p), \
                 mock.patch.object(gw_smartselect, "PID_FILE", pid_p), \
                 mock.patch.object(gw_common, "_config_lock", side_effect=lambda: contextlib.nullcontext()), \
                 mock.patch.object(gw_binaries, "SINGBOX_LOCAL_BIN", missing), \
                 mock.patch.object(gw_binaries, "SINGBOX_LEGACY_BIN", missing), \
                 mock.patch.object(metrics_logs_mgr, "read_proxy_status",
                                   return_value={"running": False, "active_engine": "none"}), \
                 mock.patch.object(gw_telemetry, "_tcping_ms", side_effect=lambda h, p, timeout_s=3.0:
                                   33 if h == "10.10.0.1" else 44) as m_tcp, \
                 mock.patch.object(gw_smartselect, "live_switch_selector") as m_switch:
                gw_profile.save_gateway_profile(init_prof, "sing-box")
                res = gw_smartselect.trigger_probe_now(sync=True)
            self.assertEqual(res["mode"], "preview")
            self.assertEqual(m_switch.call_count, 0)
            self.assertEqual(m_tcp.call_count, 2)
            final = json.loads(probe_p.read_text(encoding="utf-8"))
            self.assertEqual(final["node_delays"]["HK-01"]["method"], "tcping")
            self.assertEqual(final["node_delays"]["SG-02"]["method"], "tcping")
            self.assertEqual(final["best_node"], "HK-01")
            self.assertEqual(final["best_delay_ms"], 33)
            self.assertEqual(final["done"], 2)

    def test_trigger_probe_now_preview_offline_mirage(self):
        """mirage-rs offline preview: mirage nodes via the ephemeral mirage runner,
        other protocols via TCPing, cumulative progress via on_progress."""
        import contextlib
        nodes = [
            {"tag": "m-hk", "enabled": True, "type": "mirage",
             "server": "hk.m.example", "server_port": 8443, "password": "x"},
            {"tag": "m-ss", "enabled": True, "type": "shadowsocks",
             "server": "10.20.0.2", "server_port": 8388, "method": "aes-256-gcm", "password": "s"},
        ]
        with tempfile.TemporaryDirectory() as td:
            fake_mr = Path(td) / "mirage-rs"
            fake_mr.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            state_p = Path(td) / "ss-state.json"
            probe_p = Path(td) / "ss-probe.json"
            pid_p = Path(td) / "ss.pid"
            prof_p = Path(td) / "profile.json"
            mir_p = Path(td) / "mirage-profile.json"
            init_prof = sb_profile.default_gateway_profile("mirage-rs")
            init_prof["nodes"] = nodes
            with mock.patch.object(gw_profile, "PROFILE_CONF", prof_p), \
                 mock.patch.object(gw_profile, "MIRAGE_PROFILE_CONF", mir_p), \
                 mock.patch.object(gw_smartselect, "STATE_FILE", state_p), \
                 mock.patch.object(gw_smartselect, "PROBE_FILE", probe_p), \
                 mock.patch.object(gw_smartselect, "PID_FILE", pid_p), \
                 mock.patch.object(gw_common, "_config_lock", side_effect=lambda: contextlib.nullcontext()), \
                 mock.patch.object(gw_binaries, "MIRAGE_BIN", fake_mr), \
                 mock.patch.object(metrics_logs_mgr, "read_proxy_status",
                                   return_value={"running": False, "active_engine": "none"}), \
                 mock.patch.object(gw_telemetry, "_http_json",
                                   side_effect=ConnectionRefusedError("engine api down")), \
                 mock.patch.object(gw_telemetry, "_probe_via_ephemeral_mirage",
                                   return_value={"m-hk": 55}) as m_eph, \
                 mock.patch.object(gw_telemetry, "_tcping_ms", return_value=33) as m_tcp, \
                 mock.patch.object(gw_smartselect, "live_switch_selector") as m_switch:
                gw_profile.save_gateway_profile(init_prof, "mirage-rs")
                res = gw_smartselect.trigger_probe_now(engine="mirage-rs", sync=True)
            self.assertTrue(res["ok"])
            self.assertEqual(res["mode"], "preview")
            self.assertFalse(res["proxy_running"])
            self.assertEqual(m_switch.call_count, 0)
            m_eph.assert_called_once()
            self.assertEqual(m_tcp.call_count, 1)  # only the shadowsocks node
            final = json.loads(probe_p.read_text(encoding="utf-8"))
            self.assertEqual(final["candidates"], ["m-hk", "m-ss"])
            self.assertEqual(final["total"], 2)
            self.assertEqual(final["done"], 2)
            self.assertEqual(final["reachable_count"], 2)
            self.assertEqual(final["node_delays"]["m-hk"]["method"], "mirage_test")
            self.assertEqual(final["node_delays"]["m-hk"]["delay_ms"], 55)
            self.assertEqual(final["node_delays"]["m-ss"]["method"], "tcping")
            self.assertEqual(final["node_delays"]["m-ss"]["delay_ms"], 33)
            self.assertEqual(final["best_node"], "m-ss")  # fastest overall (33 < 55 ms)
            self.assertEqual(final["best_delay_ms"], 33)
            self.assertEqual(final["median_delay_ms"], 44)

    def test_trigger_probe_now_preview_no_candidates(self):
        """Empty filtered pool -> clean no_candidates preview result + PROBE_FILE."""
        nodes = [
            {"tag": "官网发布", "enabled": True, "type": "shadowsocks",
             "server": "10.10.0.9", "server_port": 8388, "method": "aes-256-gcm", "password": "s"},
        ]
        with tempfile.TemporaryDirectory() as td:
            probe_p = Path(td) / "ss-probe.json"
            state_p = Path(td) / "ss-state.json"
            prof_p = Path(td) / "profile.json"
            mir_p = Path(td) / "mirage-profile.json"
            init_prof = sb_profile.default_gateway_profile("sing-box")
            init_prof["nodes"] = nodes
            with mock.patch.object(gw_profile, "PROFILE_CONF", prof_p), \
                 mock.patch.object(gw_profile, "MIRAGE_PROFILE_CONF", mir_p), \
                 mock.patch.object(gw_smartselect, "STATE_FILE", state_p), \
                 mock.patch.object(gw_smartselect, "PROBE_FILE", probe_p), \
                 mock.patch.object(gw_smartselect, "PID_FILE", Path(td) / "absent.pid"), \
                 mock.patch.object(metrics_logs_mgr, "read_proxy_status",
                                   return_value={"running": True, "active_engine": "sing-box"}), \
                 mock.patch.object(gw_telemetry, "_probe_via_ephemeral_singbox") as m_eph:
                gw_profile.save_gateway_profile(init_prof, "sing-box")
                res = gw_smartselect.trigger_probe_now(sync=True)
            self.assertTrue(res["ok"])
            self.assertFalse(res["probed"])
            self.assertEqual(res["mode"], "preview")
            self.assertEqual(res["reason"], "no_candidates")
            m_eph.assert_not_called()
            final = json.loads(probe_p.read_text(encoding="utf-8"))
            self.assertFalse(final["active"])
            self.assertEqual(final["reason"], "no_candidates")
            self.assertEqual(final["candidates"], [])
            self.assertEqual([e["tag"] for e in final["excluded"]], ["官网发布"])

    def test_trigger_probe_now_preview_single_flight_guard(self):
        """A second concurrent preview request is rejected without a second run."""
        nodes = [
            {"tag": "HK-01", "enabled": True, "type": "shadowsocks",
             "server": "10.10.0.1", "server_port": 8388, "method": "aes-256-gcm", "password": "s"},
        ]
        with tempfile.TemporaryDirectory() as td:
            probe_p = Path(td) / "ss-probe.json"
            state_p = Path(td) / "ss-state.json"
            prof_p = Path(td) / "profile.json"
            mir_p = Path(td) / "mirage-profile.json"
            init_prof = sb_profile.default_gateway_profile("sing-box")
            init_prof["nodes"] = nodes
            with mock.patch.object(gw_profile, "PROFILE_CONF", prof_p), \
                 mock.patch.object(gw_profile, "MIRAGE_PROFILE_CONF", mir_p), \
                 mock.patch.object(gw_smartselect, "STATE_FILE", state_p), \
                 mock.patch.object(gw_smartselect, "PROBE_FILE", probe_p), \
                 mock.patch.object(gw_smartselect, "PID_FILE", Path(td) / "absent.pid"), \
                 mock.patch.object(metrics_logs_mgr, "read_proxy_status",
                                   return_value={"running": True, "active_engine": "sing-box"}), \
                 mock.patch.object(gw_telemetry, "_probe_via_ephemeral_singbox") as m_eph, \
                 mock.patch.object(gw_smartselect, "_PREVIEW_ACTIVE", True):
                gw_profile.save_gateway_profile(init_prof, "sing-box")
                res = gw_smartselect.trigger_probe_now(sync=True)
            self.assertTrue(res["ok"])
            self.assertTrue(res["probed"])
            self.assertEqual(res["mode"], "preview")
            self.assertTrue(res["already_running"])
            m_eph.assert_not_called()
            self.assertFalse(probe_p.exists())  # guard short-circuits before any snapshot write

    def test_status_merges_state_and_probe_node_delays(self):
        """get_smart_select_status merges state + probe node delays (newest ts wins)
        and exposes a unified probe_progress view."""
        import contextlib
        nodes = [
            {"tag": "HK-01", "enabled": True, "type": "shadowsocks",
             "server": "10.10.0.1", "server_port": 8388, "method": "aes-256-gcm", "password": "s"},
        ]
        with tempfile.TemporaryDirectory() as td:
            state_p = Path(td) / "ss-state.json"
            probe_p = Path(td) / "ss-probe.json"
            prof_p = Path(td) / "profile.json"
            mir_p = Path(td) / "mirage-profile.json"
            init_prof = sb_profile.default_gateway_profile("sing-box")
            init_prof["nodes"] = nodes
            with mock.patch.object(gw_profile, "PROFILE_CONF", prof_p), \
                 mock.patch.object(gw_profile, "MIRAGE_PROFILE_CONF", mir_p), \
                 mock.patch.object(gw_smartselect, "STATE_FILE", state_p), \
                 mock.patch.object(gw_smartselect, "PROBE_FILE", probe_p), \
                 mock.patch.object(gw_smartselect, "PID_FILE", Path(td) / "absent.pid"), \
                 mock.patch.object(gw_common, "_config_lock", side_effect=lambda: contextlib.nullcontext()), \
                 mock.patch.object(metrics_logs_mgr, "read_proxy_status",
                                   return_value={"running": True, "active_engine": "sing-box"}):
                gw_profile.save_gateway_profile(init_prof, "sing-box")
                gw_smartselect.write_state_snapshot({
                    **gw_smartselect._empty_state(),
                    "engine": "sing-box",
                    "node_delays": {
                        "HK-01": {"delay_ms": 100, "method": "clash_http", "ts": 1000.0},
                        "SG-02": {"delay_ms": 95, "method": "clash_http", "ts": 900.0},
                    },
                    "probing": {"active": False, "mode": "live", "done": 2, "total": 2, "started_at": 990.0},
                })
                gw_smartselect.write_probe_snapshot({
                    **gw_smartselect._default_probe_snapshot(),
                    "active": False,
                    "mode": "preview",
                    "done": 2,
                    "total": 2,
                    "started_at": 1900.0,
                    "finished_at": 2100.0,
                    "proxy_running": True,
                    "candidates": ["HK-01", "SG-02"],
                    "node_delays": {
                        "HK-01": {"delay_ms": 50, "method": "http_ephemeral", "ts": 2000.0},
                        "JP-03": {"delay_ms": 61, "method": "tcping", "ts": 500.0},
                    },
                    "reachable_count": 2,
                    "best_node": "HK-01",
                    "best_delay_ms": 50,
                    "median_delay_ms": 55,
                    "summary": "Preview probe complete (2/2 reachable).",
                })
                st = gw_smartselect.get_smart_select_status(engine="sing-box")
                merged = st["merged_node_delays"]
                self.assertEqual(merged["HK-01"]["delay_ms"], 50)   # probe ts newer -> wins
                self.assertEqual(merged["HK-01"]["method"], "http_ephemeral")
                self.assertEqual(merged["SG-02"]["delay_ms"], 95)   # state-only tag survives
                self.assertEqual(merged["JP-03"]["delay_ms"], 61)   # probe-only tag survives
                pp = st["probe_progress"]
                self.assertFalse(pp["active"])
                self.assertEqual(pp["mode"], "preview")
                self.assertEqual(pp["best_node"], "HK-01")
                self.assertEqual(pp["best_delay_ms"], 50)
                self.assertEqual(pp["reachable_count"], 2)
                self.assertEqual(pp["median_delay_ms"], 55)
                self.assertTrue(pp["proxy_running"])

                # An ACTIVE state probing run takes precedence over a finished probe file
                state2 = gw_smartselect.read_state_snapshot()
                state2["probing"] = {"active": True, "mode": "live", "done": 1, "total": 3, "started_at": 5000.0}
                gw_smartselect.write_state_snapshot(state2)
                st2 = gw_smartselect.get_smart_select_status(engine="sing-box")
                self.assertTrue(st2["probe_progress"]["active"])
                self.assertEqual(st2["probe_progress"]["mode"], "live")
                self.assertEqual(st2["probe_progress"]["done"], 1)
                self.assertEqual(st2["probe_progress"]["total"], 3)

                # A state node_delay with a newer ts than the probe file wins the merge
                gw_smartselect.write_state_snapshot({
                    **gw_smartselect._empty_state(),
                    "engine": "sing-box",
                    "node_delays": {"HK-01": {"delay_ms": 77, "method": "clash_http", "ts": 9000.0}},
                })
                st3 = gw_smartselect.get_smart_select_status(engine="sing-box")
                self.assertEqual(st3["merged_node_delays"]["HK-01"]["delay_ms"], 77)

    def test_status_payload_exposes_full_config_and_runtime(self):
        """get_smart_select_status carries config + runtime state in one request."""
        with tempfile.TemporaryDirectory() as td:
            prof_p = Path(td) / "profile.json"
            mir_p = Path(td) / "mirage-profile.json"
            state_p = Path(td) / "ss-state.json"
            probe_p = Path(td) / "ss-probe.json"
            pid_p = Path(td) / "ss.pid"
            with mock.patch.object(gw_profile, "PROFILE_CONF", prof_p), \
                 mock.patch.object(gw_profile, "MIRAGE_PROFILE_CONF", mir_p), \
                 mock.patch.object(gw_smartselect, "STATE_FILE", state_p), \
                 mock.patch.object(gw_smartselect, "PROBE_FILE", probe_p), \
                 mock.patch.object(gw_smartselect, "PID_FILE", pid_p), \
                 mock.patch.object(metrics_logs_mgr, "read_proxy_status",
                                   return_value={"running": True, "active_engine": "sing-box"}):
                prof = sb_profile.default_gateway_profile("sing-box")
                prof["nodes"] = [{"tag": "HK-01", "enabled": True, "type": "shadowsocks",
                                  "server": "10.0.0.1", "server_port": 8388,
                                  "method": "aes-256-gcm", "password": "s"}]
                prof["smart_select"]["enabled"] = True
                gw_profile.save_gateway_profile(prof, "sing-box")
                st = gw_smartselect.get_smart_select_status(engine="sing-box")
                self.assertTrue(st["smart_select"]["enabled"])
                self.assertEqual(st["managed_entry"], "global")  # simple_routing disabled
                self.assertTrue(st["takeover_active"])
                self.assertEqual(st["managed_target"]["baseline"], "HK-01")
                prof["simple_routing"]["enabled"] = True
                gw_profile.save_gateway_profile(prof, "sing-box")
                st2 = gw_smartselect.get_smart_select_status(engine="sing-box")
                self.assertEqual(st2["managed_entry"], "simple_routing")

    # ------------------------------------------------------------------ imports
    def test_gateway_modules_import_without_circular_errors(self):
        """gw_smartselect hooks in gw_proxy/gw_profile must stay deferred imports;
        all four gateway modules import cleanly in any order (fresh interpreters)."""
        for mod_name in ("gw_proxy.py", "gw_profile.py"):
            tree = ast.parse((LIB_DIR / mod_name).read_text(encoding="utf-8"))
            module_level = any(
                isinstance(n, ast.Import) and any(a.name == "gw_smartselect" for a in n.names)
                for n in tree.body
            )
            self.assertFalse(module_level, f"{mod_name}: gw_smartselect must NOT be a module-level import")
            deferred = [n for n in ast.walk(tree)
                        if isinstance(n, ast.Import) and any(a.name == "gw_smartselect" for a in n.names)]
            self.assertTrue(deferred, f"{mod_name}: expected a deferred `import gw_smartselect` inside a function")
        orders = [
            ("gw_profile", "gw_proxy", "gw_telemetry", "gw_smartselect"),
            ("gw_proxy", "gw_profile", "gw_smartselect", "gw_telemetry"),
            ("gw_smartselect", "gw_proxy", "gw_profile", "gw_telemetry"),
            ("gw_telemetry", "gw_smartselect", "gw_profile", "gw_proxy"),
        ]
        for order in orders:
            code = (f"import sys; sys.path.insert(0, {str(LIB_DIR)!r}); "
                    + "; ".join(f"import {m}" for m in order))
            r = subprocess.run([sys.executable, "-B", "-c", code],
                               capture_output=True, text=True, timeout=120)
            self.assertEqual(r.returncode, 0, f"import order {order} failed: {r.stderr}")


class TestSmartSelectUiAndI18n(unittest.TestCase):
    """Stage 3: Smart Select (智能优选) Web UI wiring, bilingual i18n parity
    and pure-LF hygiene for the appliance-web front-end assets."""

    WEB_SHARE = REPO_ROOT / "config/includes.chroot/usr/local/share/appliance-web"

    def test_smart_select_html_controls_present(self):
        html = (self.WEB_SHARE / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("\r", html, "index.html must stay pure LF")
        for token in ('data-sub="gw-smart"', 'id="sub-gw-smart"', 'id="btnSsSaveApply"',
                      'id="btnSsProbeNow"', 'id="modalSsLogs"', 'id="ssStrategy"', 'id="ssComfortMs"',
                      'id="ssProbeProgressWrap"', 'id="ssProbeProgressFill"', 'id="ssProbeProgressText"'):
            self.assertIn(token, html, f"index.html missing {token}")

    def test_smart_select_js_wiring(self):
        js = read_frontend_js(self.WEB_SHARE)
        self.assertNotIn("\r", js, "frontend js must stay pure LF")
        for token in ('"gw-smart"', '"modalSsLogs"', "loadSmartSelectStatus", "saveSmartSelect",
                      "triggerSmartSelectProbe", "/api/proxy/smart-select/status",
                      "/api/proxy/smart-select/apply", "/api/proxy/smart-select/probe-now",
                      "visibilitychange",
                      # Stage 2 dual-mode Probe Now wiring
                      "merged_node_delays", '"gw-smart-probe"', "ssIsPreviewMode",
                      "ssProbeProgressWrap", "ssProbeFastActive", "ssProbeWaitUntilTs"):
            self.assertIn(token, js, f"frontend js missing {token}")

    def test_smart_select_css_scope_styles(self):
        css = (self.WEB_SHARE / "app.css").read_text(encoding="utf-8")
        self.assertNotIn("\r", css, "app.css must stay pure LF")
        for token in (".ss-kpi-grid", ".ss-kpi-card", ".ss-kpi-lbl", ".ss-kpi-val", ".ss-kpi-meta",
                      ".ss-pool-drawer", ".ss-pool-chips", ".ss-pool-chip", ".ss-last-log",
                      ".ss-custom-nodes", ".ss-log-list", ".ss-log-row", ".ss-log-lvl",
                      ".sr-status-pill.is-running", ".sr-status-pill.is-silent",
                      ".sr-status-pill.is-warning", ".sr-status-pill.is-disabled",
                      # Stage 2 dual-mode Probe Now styles
                      ".ss-probe-progress", ".ss-probe-head", ".ss-probe-bar", ".ss-probe-fill",
                      ".is-probing", ".ss-pool-chip.is-best", ".ss-pool-chip.is-timeout"):
            self.assertIn(token, css, f"app.css missing {token}")

    def test_smart_select_i18n_parity_and_keys(self):
        import re as _re
        i18n = (self.WEB_SHARE / "i18n.js").read_text(encoding="utf-8")
        self.assertNotIn("\r", i18n, "i18n.js must stay pure LF")
        m_zh = _re.search(r"\bzh\s*:\s*\{", i18n)
        m_en = _re.search(r"\ben\s*:\s*\{", i18n)
        self.assertTrue(m_zh and m_en)
        a, b = sorted([m_zh.start(), m_en.start()])
        key_re = _re.compile(r"^\s*[\"']?([A-Za-z0-9_]+)[\"']?\s*:", _re.M)
        k_first = set(key_re.findall(i18n[a:b])) - {"en", "zh"}
        k_second = set(key_re.findall(i18n[b:])) - {"en", "zh"}
        self.assertEqual(k_first ^ k_second, set(), "i18n EN/ZH key parity broken (zero missing keys in either locale)")
        for k in ("sub_gw_smart", "ss_btn_save_apply", "ss_btn_probe", "ss_btn_logs", "ss_logs_title",
                  # Stage 2 dual-mode Probe Now keys
                  "ss_btn_probe_preview", "ss_btn_probing", "ss_status_probing_round",
                  "ss_probe_mode_preview", "ss_probe_mode_offline", "ss_probe_mode_live",
                  "ss_probe_timeout", "ss_probe_done_toast", "ss_probe_preview_empty",
                  "ss_probe_started_preview", "ss_probe_started_live"):
            self.assertIn(k, k_first, f"en locale missing {k}")
            self.assertIn(k, k_second, f"zh locale missing {k}")


class TestGatewayObservabilityAndSmartEnhancements(unittest.TestCase):
    """Batch 1 (Layer 0+1): LAN device aliases & live-connection observability,
    device-level routing overrides, static DNS hosts, and the Smart Select
    failure-backoff / stall-trigger / close-on-switch enhancements."""

    # ------------------------------------------------------------------ manifest
    def test_devices_json_in_persist_manifest(self):
        manifest = json.loads(
            (REPO_ROOT / "config/includes.chroot/etc/appliance/persist.manifest").read_text(encoding="utf-8"))
        self.assertIn("etc/appliance/devices.json", manifest["tier1_paths"])
        self.assertEqual(manifest["tier1_paths"].count("etc/appliance/devices.json"), 1)

    # ------------------------------------------------------------------ schema
    def test_device_overrides_normalization(self):
        prof = sb_profile.default_gateway_profile("sing-box")
        self.assertEqual(prof["simple_routing"]["device_overrides"], [])
        self.assertEqual(prof["dns"]["hosts"], [])
        prof["simple_routing"]["device_overrides"] = [
            # valid: bare single IPs normalize to /32; bogus CIDR dropped; name/note clamped
            {"id": "TV Room!!", "name": "n" * 100, "source_ip_cidr": ["192.168.1.50", "192.168.1.51", "not-an-ip"],
             "target": "block", "mode": "force", "enabled": True, "note": "x" * 300},
            # default mode; dedup + IPv6 single IP -> /128
            {"source_ip_cidr": ["192.168.1.99/32", "192.168.1.99", "fe80::1"], "target": "n-hk", "mode": "default"},
            # dropped: no valid CIDR at all
            {"id": "ghost", "source_ip_cidr": ["garbage"], "target": "direct"},
            # dropped: source_ip_cidr missing entirely
            {"id": "empty", "target": "direct"},
            # invalid mode coerced to force
            {"id": "m", "source_ip_cidr": ["10.0.0.1/32"], "target": "direct", "mode": "bogus"},
        ]
        norm = sb_profile.normalize_gateway_profile(prof)
        do = norm["simple_routing"]["device_overrides"]
        self.assertEqual(len(do), 3)  # ghost/empty dropped, tv/d2/m kept
        first = do[0]
        self.assertEqual(first["id"], "tv-room")
        self.assertEqual(len(first["name"]), 64)
        self.assertEqual(first["source_ip_cidr"], ["192.168.1.50/32", "192.168.1.51/32"])
        self.assertEqual(first["target"], "block")
        self.assertEqual(first["mode"], "force")
        self.assertTrue(first["enabled"])
        self.assertEqual(len(first["note"]), 128)
        second = do[1]
        self.assertEqual(second["source_ip_cidr"], ["192.168.1.99/32", "fe80::1/128"])
        self.assertEqual(second["mode"], "default")
        self.assertNotIn("ghost", {d["id"] for d in do})
        self.assertNotIn("empty", {d["id"] for d in do})
        self.assertEqual(do[2]["id"], "m")
        self.assertEqual(do[2]["mode"], "force")
        # 128-item cap (all-valid input so the cap is observable exactly)
        prof2 = sb_profile.default_gateway_profile("sing-box")
        prof2["simple_routing"]["device_overrides"] = [
            {"id": f"pad-{i}", "source_ip_cidr": [f"10.{i}.0.1/32"], "target": "direct"} for i in range(130)
        ]
        do2 = sb_profile.normalize_gateway_profile(prof2)["simple_routing"]["device_overrides"]
        self.assertEqual(len(do2), 128)
        self.assertEqual(do2[-1]["id"], "pad-127")
        # defaults & garbage input keep the key empty
        self.assertEqual(sb_profile.default_simple_routing()["device_overrides"], [])
        self.assertEqual(sb_profile._normalize_simple_routing("garbage")["device_overrides"], [])

    def test_dns_hosts_normalization(self):
        prof = sb_profile.default_gateway_profile("sing-box")
        prof["dns"]["hosts"] = [
            {"domain": "NAS.LAN", "ips": ["192.168.1.10", "192.168.1.10", "fe80::1", "bogus", "::1/128"], "enabled": True},
            {"domain": "nas.lan", "ips": ["10.0.0.1"]},  # duplicate domain dropped
            {"domain": "Bad Domain!", "ips": ["1.2.3.4"]},  # invalid domain dropped
            {"domain": "noips.host", "ips": []},  # no valid IP dropped
            {"domain": "router.lan", "ips": ["2001:db8::1"], "enabled": False},
        ]
        norm = sb_profile.normalize_gateway_profile(prof)
        hosts = norm["dns"]["hosts"]
        self.assertEqual(len(hosts), 2)
        self.assertEqual(hosts[0], {"domain": "nas.lan", "ips": ["192.168.1.10", "fe80::1"], "enabled": True})
        self.assertEqual(hosts[1], {"domain": "router.lan", "ips": ["2001:db8::1"], "enabled": False})
        # 256-item cap
        prof2 = sb_profile.default_gateway_profile("sing-box")
        prof2["dns"]["hosts"] = [{"domain": f"h{i}.lan", "ips": ["10.9.0.1"]} for i in range(300)]
        hosts2 = sb_profile.normalize_gateway_profile(prof2)["dns"]["hosts"]
        self.assertEqual(len(hosts2), 256)
        self.assertEqual(hosts2[-1]["domain"], "h255.lan")
        # defaults & garbage input
        self.assertEqual(sb_profile.default_gateway_profile()["dns"]["hosts"], [])
        self.assertEqual(sb_profile.normalize_gateway_profile({"dns": {"hosts": "nope"}})["dns"]["hosts"], [])

    # ------------------------------------------------------------------ compile: device overrides
    def test_compile_singbox_device_overrides(self):
        nodes = [{"tag": "n-hk", "type": "shadowsocks", "server": "10.0.0.1", "server_port": 8388,
                  "method": "aes-256-gcm", "password": "s", "enabled": True}]
        prof = sb_profile.default_gateway_profile("sing-box")
        prof["nodes"] = nodes
        prof["simple_routing"]["enabled"] = True
        prof["simple_routing"]["default_outbound"] = "proxy"
        prof["simple_routing"]["rules"] = []
        prof["simple_routing"]["device_overrides"] = [
            {"id": "tv", "name": "TV", "source_ip_cidr": ["192.168.1.50", "192.168.1.51"],
             "target": "block", "mode": "force"},
            {"id": "console", "name": "Console", "source_ip_cidr": ["192.168.1.99/32"],
             "target": "n-hk", "mode": "default"},
            {"id": "off", "name": "Off", "source_ip_cidr": ["192.168.1.77/32"],
             "target": "block", "mode": "force", "enabled": False},
        ]
        cfg, warns = sb_compile.compile_to_singbox(prof, version_str="1.14.0")
        self.assertEqual(warns, [])
        rules = cfg["route"]["rules"]
        # force block rule: the private-direct loopback guard leads the force rules
        idx_guard = next(i for i, r in enumerate(rules) if r.get("ip_is_private") and r.get("outbound") == "direct")
        idx_tv = next(i for i, r in enumerate(rules) if r.get("source_ip_cidr") == ["192.168.1.50/32", "192.168.1.51/32"])
        self.assertEqual(rules[idx_tv], {"source_ip_cidr": ["192.168.1.50/32", "192.168.1.51/32"], "action": "reject"})
        self.assertEqual(idx_guard + 1, idx_tv)
        # disabled overrides never compile
        self.assertNotIn(["192.168.1.77/32"], [r.get("source_ip_cidr") for r in rules])
        # default-mode rule trails the regular simple-routing rules, still before final
        prof["simple_routing"]["rules"] = [
            {"id": "r1", "name": "R1", "target": "direct", "builtin_sets": ["private"]},
        ]
        cfg, warns = sb_compile.compile_to_singbox(prof, version_str="1.14.0")
        rules = cfg["route"]["rules"]
        idx_r1 = max(i for i, r in enumerate(rules) if r.get("ip_is_private") and r.get("outbound") == "direct")
        idx_console = next(i for i, r in enumerate(rules) if r.get("source_ip_cidr") == ["192.168.1.99/32"])
        self.assertGreater(idx_console, idx_r1)
        self.assertEqual(rules[idx_console], {"source_ip_cidr": ["192.168.1.99/32"], "outbound": "n-hk"})
        self.assertEqual(cfg["route"]["final"], "proxy")
        # unknown target -> effective default + warning
        prof["simple_routing"]["rules"] = []
        prof["simple_routing"]["device_overrides"] = [
            {"id": "x", "source_ip_cidr": ["10.1.1.0/24"], "target": "ghost-group"},
        ]
        cfg, warns = sb_compile.compile_to_singbox(prof, version_str="1.14.0")
        self.assertTrue(any("Device override 'x' target 'ghost-group' not found" in w for w in warns))
        rule = next(r for r in cfg["route"]["rules"] if r.get("source_ip_cidr") == ["10.1.1.0/24"])
        self.assertEqual(rule["outbound"], "proxy")
        # pre-1.11: block device rules use outbound "block" instead of action reject
        prof["simple_routing"]["device_overrides"] = [
            {"id": "b", "source_ip_cidr": ["10.2.0.0/16"], "target": "block"},
        ]
        cfg, _ = sb_compile.compile_to_singbox(prof, version_str="1.10.0")
        self.assertIn({"source_ip_cidr": ["10.2.0.0/16"], "outbound": "block"}, cfg["route"]["rules"])

    def test_compile_mirage_device_overrides_and_hosts(self):
        prof = sb_profile.default_mirage_profile()
        prof["nodes"] = [{"tag": "m-hk", "type": "mirage", "server": "hk.m.example", "server_port": 8443,
                          "password": "x", "enabled": True}]
        prof["simple_routing"]["enabled"] = True
        prof["simple_routing"]["device_overrides"] = [
            {"id": "d1", "source_ip_cidr": ["192.168.1.50/32"], "target": "direct"},
        ]
        prof["dns"]["hosts"] = [{"domain": "nas.lan", "ips": ["192.168.1.10"], "enabled": True}]
        cfg, warns = sb_compile.compile_to_mirage(prof)
        # explicit warning: mirage-rs cannot compile source_ip_cidr device overrides
        self.assertTrue(any("device-level overrides" in w for w in warns))
        # static hosts land in the mirage DNS block without breaking existing fields
        self.assertEqual(cfg["advanced_dns"]["hosts"], {"nas.lan": ["192.168.1.10"]})
        self.assertIn("resolvers", cfg["advanced_dns"])
        self.assertIn("fakeip", cfg["advanced_dns"])
        self.assertIn("auto_classify", cfg["advanced_dns"])
        self.assertIn("routing", cfg)
        self.assertEqual(cfg["schema_version"], 1)
        # disabled override -> no warning; disabled hosts -> no hosts key
        prof["simple_routing"]["device_overrides"][0]["enabled"] = False
        prof["dns"]["hosts"][0]["enabled"] = False
        cfg, warns = sb_compile.compile_to_mirage(prof)
        self.assertFalse(any("device-level overrides" in w for w in warns))
        self.assertNotIn("hosts", cfg["advanced_dns"])

    # ------------------------------------------------------------------ compile: dns hosts
    def test_compile_singbox_dns_hosts(self):
        prof = sb_profile.default_gateway_profile("sing-box")
        prof["dns"]["hosts"] = [
            {"domain": "nas.lan", "ips": ["192.168.1.10", "fe80::1"], "enabled": True},
            {"domain": "printer.lan", "ips": ["192.168.1.20"], "enabled": False},
        ]
        # sing-box >= 1.12: dedicated hosts server + highest-priority dns rule
        cfg, warns = sb_compile.compile_to_singbox(prof, version_str="1.12.0")
        self.assertEqual(warns, [])
        srv = [s for s in cfg["dns"]["servers"] if s.get("tag") == "dns-hosts"]
        self.assertEqual(srv, [{"type": "hosts", "tag": "dns-hosts",
                                "predefined": {"nas.lan": ["192.168.1.10", "fe80::1"]}}])
        self.assertEqual(cfg["dns"]["rules"][0], {"domain": ["nas.lan"], "server": "dns-hosts"})
        # sing-box 1.11.x: per-domain predefined answers, no hosts server
        cfg, warns = sb_compile.compile_to_singbox(prof, version_str="1.11.5")
        self.assertEqual(warns, [])
        self.assertFalse(any(s.get("tag") == "dns-hosts" for s in cfg["dns"]["servers"]))
        r0 = cfg["dns"]["rules"][0]
        self.assertEqual(r0, {"domain": ["nas.lan"], "action": "predefined", "rcode": "NOERROR",
                              "answer": ["nas.lan. 60 IN A 192.168.1.10", "nas.lan. 60 IN AAAA fe80::1"]})
        # pre-1.11: explicit warning, no hosts output
        cfg, warns = sb_compile.compile_to_singbox(prof, version_str="1.10.0")
        self.assertTrue(any("1.11" in w for w in warns))
        self.assertNotIn("dns-hosts", [s.get("tag") for s in cfg["dns"]["servers"]])
        self.assertFalse(any(r.get("action") == "predefined" for r in cfg["dns"]["rules"]))
        # disabled entries compile to nothing
        prof["dns"]["hosts"] = [{"domain": "x.lan", "ips": ["1.2.3.4"], "enabled": False}]
        cfg, warns = sb_compile.compile_to_singbox(prof, version_str="1.12.0")
        self.assertNotIn("dns-hosts", [s.get("tag") for s in cfg["dns"]["servers"]])
        self.assertFalse(any(r.get("server") == "dns-hosts" for r in cfg["dns"]["rules"]))

    # ------------------------------------------------------------------ telemetry: aliases
    def test_save_and_load_device_aliases(self):
        import contextlib
        with tempfile.TemporaryDirectory() as td:
            dev_file = Path(td) / "nested" / "devices.json"
            with mock.patch.object(gw_telemetry, "DEVICES_FILE", dev_file), \
                 mock.patch.object(gw_common, "_config_lock", side_effect=lambda: contextlib.nullcontext()):
                # missing file -> safe empty doc
                self.assertEqual(gw_telemetry.load_device_aliases(), {"schema_version": 1, "aliases": {}})
                # save creates parent dirs + normalizes MAC key case
                out = gw_telemetry.save_device_alias("AA:BB:CC:DD:EE:FF", "Living TV", "smart tv")
                self.assertTrue(dev_file.is_file())
                self.assertEqual(out["aliases"]["aa:bb:cc:dd:ee:ff"], {"alias": "Living TV", "note": "smart tv"})
                self.assertEqual(json.loads(dev_file.read_text(encoding="utf-8"))["aliases"]["aa:bb:cc:dd:ee:ff"]["alias"], "Living TV")
                # IPv4/IPv6 keys + alias/note clamping
                gw_telemetry.save_device_alias("192.168.1.50", "a" * 100, "n" * 200)
                gw_telemetry.save_device_alias("2001:DB8::1", "v6box")
                recs = gw_telemetry.load_device_aliases()["aliases"]
                self.assertEqual(len(recs["192.168.1.50"]["alias"]), 64)
                self.assertEqual(len(recs["192.168.1.50"]["note"]), 128)
                self.assertIn("2001:db8::1", recs)
                # blank alias AND note deletes the key
                out = gw_telemetry.save_device_alias("aa:bb:cc:dd:ee:ff", "   ", "")
                self.assertNotIn("aa:bb:cc:dd:ee:ff", out["aliases"])
                self.assertIn("192.168.1.50", out["aliases"])
                # invalid keys raise ValueError
                for bad in ("", "not-a-key", "192.168.1", "gg:hh::", "fe80::1/64", "192.168.1.256"):
                    with self.assertRaises(ValueError):
                        gw_telemetry.save_device_alias(bad)
                # corrupt file -> safe defaults on load
                dev_file.write_text("{broken", encoding="utf-8")
                self.assertEqual(gw_telemetry.load_device_aliases(), {"schema_version": 1, "aliases": {}})

    def test_read_kernel_neighbors_parsing(self):
        # `ip -j neigh show` with iproute2 key variants; entries without MAC dropped
        out = mock.MagicMock(returncode=0, stdout=json.dumps([
            {"dev": "br-lan", "lladdr": "AA:BB:CC:DD:EE:FF", "state": "REACHABLE", "dst": "192.168.1.50"},
            {"ifname": "eth0", "lladdr": "aa:bb:cc:dd:ee:02", "state": "STALE", "ip": "10.0.0.5"},
            {"dev": "br-lan", "lladdr": "", "state": "INCOMPLETE", "dst": "192.168.1.99"},
        ]))
        with mock.patch.object(gw_common, "_run", return_value=out) as m_run:
            res = gw_telemetry._read_kernel_neighbors()
        m_run.assert_called_once_with(["ip", "-j", "neigh", "show"], timeout=3)
        self.assertEqual(res[0], {"ip": "192.168.1.50", "mac": "aa:bb:cc:dd:ee:ff", "iface": "br-lan", "state": "REACHABLE"})
        self.assertEqual(res[1], {"ip": "10.0.0.5", "mac": "aa:bb:cc:dd:ee:02", "iface": "eth0", "state": "STALE"})
        self.assertEqual(len(res), 2)
        # command failure / unparseable output / missing binary -> []
        with mock.patch.object(gw_common, "_run", return_value=mock.MagicMock(returncode=2, stdout="")):
            self.assertEqual(gw_telemetry._read_kernel_neighbors(), [])
        with mock.patch.object(gw_common, "_run", return_value=mock.MagicMock(returncode=0, stdout="<html>")):
            self.assertEqual(gw_telemetry._read_kernel_neighbors(), [])
        with mock.patch.object(gw_common, "_run", side_effect=FileNotFoundError("no ip")):
            self.assertEqual(gw_telemetry._read_kernel_neighbors(), [])

    # ------------------------------------------------------------------ telemetry: live connections
    def test_get_live_connections_filters_and_aliases(self):
        conns = {"connections": [
            {"id": "c1", "metadata": {"network": "TCP", "source_ip": "192.168.1.50", "source_port": 51000,
                                      "host": "YouTube.com", "destination_ip": "142.250.0.1", "destination_port": 443,
                                      "rule": "Match", "rulePayload": "youtube.com"},
             "chains": ["HK-01", "auto"], "upload": 5000, "download": 100, "start": "2026-12-14 10:00:00"},
            {"id": "c2", "metadata": {"network": "udp", "source_ip": "192.168.1.51", "source_port": 51001,
                                      "host": "dns.google", "destination_ip": "8.8.8.8", "destination_port": 53,
                                      "rule": "Match", "rulePayload": ""},
             "chains": ["JP-02", "auto"], "upload": 10, "download": 20, "start": "2026-12-14 10:01:00"},
            {"id": "c3", "metadata": {"network": "tcp", "source_ip": "192.168.1.52",
                                      "host": "example.org", "destination_ip": "93.184.216.34", "destination_port": 443,
                                      "rule": "Match", "rulePayload": ""},
             "chains": [], "upload": 0, "download": 0, "start": ""},
        ]}
        neigh = mock.MagicMock(returncode=0, stdout=json.dumps([
            {"dev": "br-lan", "lladdr": "AA:BB:CC:DD:EE:FF", "state": "REACHABLE", "dst": "192.168.1.50"},
            {"dev": "br-lan", "lladdr": "aa:bb:cc:dd:ee:01", "state": "STALE", "ip": "192.168.1.51"},
        ]))
        with mock.patch.object(metrics_logs_mgr, "read_proxy_status",
                               return_value={"running": True, "active_engine": "sing-box"}), \
             mock.patch.object(gw_profile, "load_gateway_profile",
                               return_value={"misc": {"api_listen": "0.0.0.0:9090"}, "groups": {}, "nodes": []}), \
             mock.patch.object(gw_telemetry, "_http_json", return_value=conns), \
             mock.patch.object(gw_common, "_run", return_value=neigh), \
             mock.patch.object(gw_telemetry, "load_device_aliases", return_value={
                 "schema_version": 1,
                 "aliases": {"192.168.1.50": {"alias": "TV", "note": ""},
                             "aa:bb:cc:dd:ee:01": {"alias": "Laptop", "note": ""}}}):
            res = gw_telemetry.get_live_connections()
            self.assertTrue(res["running"])
            self.assertEqual(res["engine"], "sing-box")
            self.assertEqual(res["total_count"], 3)
            self.assertEqual(res["filtered_count"], 3)
            self.assertEqual(res["upload_total"], 5010)
            self.assertEqual(res["download_total"], 120)
            self.assertEqual(set(res["outbounds"]), {"HK-01", "auto", "JP-02"})
            self.assertEqual(res["sources"], ["192.168.1.50", "192.168.1.51", "192.168.1.52"])
            by_id = {c["id"]: c for c in res["connections"]}
            # traffic-descending order
            self.assertEqual([c["id"] for c in res["connections"]], ["c1", "c2", "c3"])
            c1 = by_id["c1"]
            self.assertEqual(c1["outbound"], "auto")  # chains last item
            self.assertEqual(c1["node"], "HK-01")     # chains first item (leaf)
            self.assertEqual(c1["device_alias"], "TV")  # direct source_ip alias
            self.assertEqual(c1["source_port"], 51000)
            self.assertEqual(c1["network"], "tcp")
            self.assertEqual(c1["rule_payload"], "youtube.com")
            self.assertEqual(c1["dst_port"], 443)
            # MAC-based alias fallback (no alias keyed by the IP itself)
            self.assertEqual(by_id["c2"]["device_alias"], "Laptop")
            self.assertEqual(by_id["c3"]["device_alias"], "")
            self.assertEqual(by_id["c3"]["outbound"], "")
            self.assertEqual(by_id["c3"]["node"], "")
            # q filter: case-insensitive across host/dst_ip/source_ip/alias/rule/chains
            self.assertEqual(gw_telemetry.get_live_connections(q="LAPTOP")["filtered_count"], 1)
            self.assertEqual(gw_telemetry.get_live_connections(q="142.250.0.1")["filtered_count"], 1)
            self.assertEqual(gw_telemetry.get_live_connections(q="HK-01")["filtered_count"], 1)
            self.assertEqual(gw_telemetry.get_live_connections(q="zzz-no-match")["filtered_count"], 0)
            # outbound filter: membership in chains
            self.assertEqual(gw_telemetry.get_live_connections(outbound="JP-02")["filtered_count"], 1)
            self.assertEqual(gw_telemetry.get_live_connections(outbound="auto")["filtered_count"], 2)
            # source_ip exact filter
            r = gw_telemetry.get_live_connections(source_ip="192.168.1.50")
            self.assertEqual(r["filtered_count"], 1)
            self.assertEqual(r["connections"][0]["id"], "c1")
            # limit clamped to 1..500
            self.assertEqual(len(gw_telemetry.get_live_connections(limit=1)["connections"]), 1)
            self.assertEqual(len(gw_telemetry.get_live_connections(limit=9999)["connections"]), 3)
            self.assertEqual(len(gw_telemetry.get_live_connections(limit=0)["connections"]), 1)
        # stopped engine -> empty, never touches the API
        with mock.patch.object(metrics_logs_mgr, "read_proxy_status",
                               return_value={"running": False, "active_engine": "none"}), \
             mock.patch.object(gw_profile, "load_gateway_profile", return_value={"misc": {}, "groups": {}, "nodes": []}), \
             mock.patch.object(gw_telemetry, "_http_json", side_effect=AssertionError("must not be called")), \
             mock.patch.object(gw_common, "_run", return_value=mock.MagicMock(returncode=0, stdout="[]")):
            res = gw_telemetry.get_live_connections()
            self.assertFalse(res["running"])
            self.assertEqual(res["total_count"], 0)
            self.assertEqual(res["connections"], [])
        # mirage-rs: /api/connections unsupported -> safe empty fallback
        with mock.patch.object(metrics_logs_mgr, "read_proxy_status",
                               return_value={"running": True, "active_engine": "mirage-rs"}), \
             mock.patch.object(gw_profile, "load_gateway_profile", return_value={"misc": {}, "groups": {}, "nodes": []}), \
             mock.patch.object(gw_telemetry, "_http_json", side_effect=OSError("404")), \
             mock.patch.object(gw_common, "_run", return_value=mock.MagicMock(returncode=0, stdout="[]")):
            res = gw_telemetry.get_live_connections()
            self.assertEqual(res["total_count"], 0)
            self.assertEqual(res["engine"], "mirage-rs")

    # ------------------------------------------------------------------ telemetry: close
    def test_close_connections_modes(self):
        conns = {"connections": [
            {"id": "c1", "metadata": {"source_ip": "192.168.1.50"}, "chains": ["HK-01", "auto"]},
            {"id": "c2", "metadata": {"source_ip": "192.168.1.51"}, "chains": ["JP-02", "auto"]},
            {"id": "c3", "metadata": {"source_ip": "192.168.1.50"}, "chains": ["SG-03"]},
        ]}
        calls = []

        def fake_http(url, method="GET", body=None, timeout=4.0):
            calls.append((url, method))
            if method == "GET":
                return conns
            return {}

        def failing_delete(url, method="GET", body=None, timeout=4.0):
            calls.append((url, method))
            if method == "GET":
                return conns
            raise OSError("boom")

        with mock.patch.object(metrics_logs_mgr, "read_proxy_status",
                               return_value={"running": True, "active_engine": "sing-box"}), \
             mock.patch.object(gw_profile, "load_gateway_profile",
                               return_value={"misc": {"api_listen": "127.0.0.1:9090"}, "groups": {}, "nodes": []}), \
             mock.patch.object(gw_telemetry, "_http_json", side_effect=fake_http):
            # single conn id (URL-quoted)
            calls.clear()
            res = gw_telemetry.close_connections(conn_id="c 1/x")
            self.assertEqual(res, {"ok": True, "closed": 1, "errors": []})
            self.assertEqual(calls[-1], ("http://127.0.0.1:9090/connections/c%201%2Fx", "DELETE"))
            # group tag -> every matching id deleted one by one
            calls.clear()
            res = gw_telemetry.close_connections(group_tag="auto")
            self.assertEqual(res["closed"], 2)
            self.assertEqual([u for u, m in calls if m == "DELETE"],
                             ["http://127.0.0.1:9090/connections/c1", "http://127.0.0.1:9090/connections/c2"])
            # group + source_ip: both conditions must hold
            calls.clear()
            res = gw_telemetry.close_connections(group_tag="auto", source_ip="192.168.1.50")
            self.assertEqual(res["closed"], 1)
            self.assertEqual([u for u, m in calls if m == "DELETE"], ["http://127.0.0.1:9090/connections/c1"])
            # source_ip only
            calls.clear()
            res = gw_telemetry.close_connections(source_ip="192.168.1.50")
            self.assertEqual(res["closed"], 2)
            # close_all -> DELETE /connections, closed = current connection count
            calls.clear()
            res = gw_telemetry.close_connections(close_all=True)
            self.assertEqual(res["closed"], 3)
            self.assertEqual(calls[-1], ("http://127.0.0.1:9090/connections", "DELETE"))
            # no selectors -> no-op, zero API calls
            calls.clear()
            res = gw_telemetry.close_connections()
            self.assertEqual(res["closed"], 0)
            self.assertEqual(calls, [])
        # per-id DELETE failure recorded in errors, never raised
        with mock.patch.object(metrics_logs_mgr, "read_proxy_status",
                               return_value={"running": True, "active_engine": "sing-box"}), \
             mock.patch.object(gw_profile, "load_gateway_profile",
                               return_value={"misc": {"api_listen": "127.0.0.1:9090"}, "groups": {}, "nodes": []}), \
             mock.patch.object(gw_telemetry, "_http_json", side_effect=failing_delete):
            res = gw_telemetry.close_connections(conn_id="c1")
            self.assertEqual(res["closed"], 0)
            self.assertEqual(len(res["errors"]), 1)
            self.assertTrue(res["ok"])
        # stopped engine / mirage-rs -> safe no-op, API never touched
        for st in ({"running": False, "active_engine": "none"},
                   {"running": True, "active_engine": "mirage-rs"}):
            with mock.patch.object(metrics_logs_mgr, "read_proxy_status", return_value=st), \
                 mock.patch.object(gw_profile, "load_gateway_profile", return_value={}), \
                 mock.patch.object(gw_telemetry, "_http_json", side_effect=AssertionError("must not be called")):
                res = gw_telemetry.close_connections(close_all=True, conn_id="c1", group_tag="auto")
                self.assertEqual(res, {"ok": True, "closed": 0, "errors": []})

    # ------------------------------------------------------------------ telemetry: lan devices
    def test_list_lan_devices_merge_and_sort(self):
        conns = {"connections": [
            {"id": "c1", "metadata": {"source_ip": "192.168.1.50", "host": "youtube.com"},
             "chains": ["HK-01"], "upload": 5000, "download": 100},
            {"id": "c2", "metadata": {"source_ip": "192.168.1.50", "host": "youtube.com"},
             "chains": ["HK-01"], "upload": 100, "download": 0},
            {"id": "c3", "metadata": {"source_ip": "192.168.1.50", "host": "bilibili.com"},
             "chains": ["HK-01"], "upload": 0, "download": 50},
            {"id": "c4", "metadata": {"source_ip": "192.168.1.51", "host": "dns.google"},
             "chains": ["JP-02"], "upload": 10, "download": 10},
            {"id": "c5", "metadata": {"source_ip": "192.168.1.99", "host": "stale.host"},
             "chains": ["auto"], "upload": 0, "download": 0},
        ]}
        neigh_out = mock.MagicMock(returncode=0, stdout=json.dumps([
            {"dev": "br-lan", "lladdr": "aa:bb:cc:dd:ee:ff", "state": "REACHABLE", "dst": "192.168.1.50"},
            {"dev": "br-lan", "lladdr": "aa:bb:cc:dd:ee:02", "state": "STALE", "dst": "192.168.1.51"},
        ]))
        with mock.patch.object(metrics_logs_mgr, "read_proxy_status",
                               return_value={"running": True, "active_engine": "sing-box"}), \
             mock.patch.object(gw_profile, "load_gateway_profile",
                               return_value={"misc": {"api_listen": "127.0.0.1:9090"}, "groups": {}, "nodes": []}), \
             mock.patch.object(gw_telemetry, "_http_json", return_value=conns), \
             mock.patch.object(gw_common, "_run", return_value=neigh_out), \
             mock.patch.object(gw_telemetry, "load_device_aliases", return_value={
                 "schema_version": 1,
                 "aliases": {"192.168.1.50": {"alias": "TV", "note": "tv box"},
                             "10:20:30:40:50:60": {"alias": "Ghost", "note": "alias-only"}}}):
            res = gw_telemetry.list_lan_devices()
        devs = {d["ip"]: d for d in res["devices"] if d["ip"]}
        tv = devs["192.168.1.50"]
        self.assertEqual(tv["mac"], "aa:bb:cc:dd:ee:ff")
        self.assertEqual(tv["iface"], "br-lan")
        self.assertEqual(tv["state"], "REACHABLE")
        self.assertEqual(tv["alias"], "TV")
        self.assertEqual(tv["note"], "tv box")
        self.assertEqual(tv["active_conns"], 3)
        self.assertEqual(tv["upload"], 5100)
        self.assertEqual(tv["download"], 150)
        # top domains frequency-ranked, capped at 3
        self.assertEqual(tv["top_domains"], ["youtube.com", "bilibili.com"])
        self.assertEqual(devs["192.168.1.51"]["top_domains"], ["dns.google"])
        # connection source without a neighbor entry still appears
        self.assertIn("192.168.1.99", devs)
        self.assertEqual(devs["192.168.1.99"]["mac"], "")
        self.assertEqual(devs["192.168.1.99"]["active_conns"], 1)
        # alias-only key (MAC never seen in the neighbor table) is included
        ghost = [d for d in res["devices"] if d["ip"] == "" and d["mac"] == "10:20:30:40:50:60"]
        self.assertEqual(len(ghost), 1)
        self.assertEqual(ghost[0]["alias"], "Ghost")
        # sorting: active devices first, then traffic desc, then ip asc
        active = [d for d in res["devices"] if d["active_conns"] > 0]
        self.assertEqual(len(active), 3)
        self.assertEqual([d["ip"] for d in active], ["192.168.1.50", "192.168.1.51", "192.168.1.99"])
        self.assertEqual(res["devices"][-1]["ip"], "")  # alias-only ghost last
        self.assertEqual(res["aliases"]["192.168.1.50"]["alias"], "TV")

    # ------------------------------------------------------------------ telemetry: select_proxy_node
    def test_select_proxy_node_close_conns(self):
        with mock.patch.object(metrics_logs_mgr, "read_proxy_status",
                               return_value={"running": True, "active_engine": "sing-box"}), \
             mock.patch.object(gw_profile, "load_gateway_profile",
                               return_value={"misc": {"api_listen": "127.0.0.1:9090"},
                                             "groups": {"selector_tag": "proxy"}, "nodes": []}), \
             mock.patch.object(gw_profile, "save_gateway_profile"), \
             mock.patch.object(gw_telemetry, "_http_json", return_value={}) as m_http, \
             mock.patch.object(gw_telemetry, "close_connections",
                               return_value={"ok": True, "closed": 3, "errors": []}) as m_close:
            res = gw_telemetry.select_proxy_node("proxy", "HK-01", close_conns=True)
            self.assertTrue(res["ok"])
            self.assertTrue(res["live_switched"])
            self.assertEqual(res["closed_connections"], 3)
            m_http.assert_called_once_with(
                "http://127.0.0.1:9090/proxies/proxy", method="PUT", body={"name": "HK-01"}, timeout=3.0)
            m_close.assert_called_once_with(group_tag="proxy", engine="")
            # default close_conns=False -> backward compatible, no close call
            res = gw_telemetry.select_proxy_node("proxy", "SG-02")
            self.assertTrue(res["ok"])
            self.assertNotIn("closed_connections", res)
            self.assertEqual(m_close.call_count, 1)
            # close failure must not break the switch
            m_close.side_effect = RuntimeError("api down")
            res = gw_telemetry.select_proxy_node("proxy", "JP-03", close_conns=True)
            self.assertTrue(res["ok"])
            self.assertEqual(res["closed_connections"], 0)

    # ------------------------------------------------------------------ smart select
    class _FakeAdapter:
        def __init__(self, snap=None, probe_results=None, traffic=None):
            self.snap = snap if snap is not None else {"active_node": "HK-01", "total_bytes": 0, "nodes": {}}
            self.probe_results = probe_results or {}
            self.traffic = traffic if traffic is not None else {"active_conns": 0, "tx_bytes": 0, "rx_bytes": 0}
            self.switch_calls = []
            self.probe_pool_calls = 0
            self.probe_pool_seen = []

        def read_runtime_snapshot(self, engine, api_base, group_tag):
            return dict(self.snap)

        def probe_node(self, engine, api_base, node_obj, probe_url, timeout_ms, snap_nodes=None, force_active=False):
            tag = str((node_obj or {}).get("tag") or "")
            return self.probe_results.get(tag, (None, "clash_http"))

        def probe_pool(self, engine, api_base, candidate_nodes, probe_url, timeout_ms,
                       snap_nodes=None, force_active=False, on_progress=None):
            self.probe_pool_calls += 1
            out = {}
            tags = []
            for n in candidate_nodes or []:
                tag = n if isinstance(n, str) else str((n or {}).get("tag") or "")
                tags.append(tag)
                out[tag] = self.probe_results.get(tag, (None, None))
            self.probe_pool_seen.append(tags)
            if callable(on_progress):
                for i, tag in enumerate(tags, 1):
                    ms, method = out[tag]
                    on_progress(i, len(tags), tag, ms, method)
            return out

        def switch_node(self, engine, api_base, group_tag, node_tag):
            self.switch_calls.append((group_tag, node_tag))
            self.snap["active_node"] = node_tag

        def read_active_node_traffic(self, engine, api_base, group_tag, node_tag):
            return dict(self.traffic)

    @staticmethod
    def _nodes():
        def node(tag):
            return {"type": "shadowsocks", "tag": tag, "server": f"{tag}.example.com", "server_port": 8388,
                    "method": "aes-256-gcm", "password": "pw", "enabled": True}
        return [node("HK-01"), node("SG-02"), node("JP-03")]

    @staticmethod
    def _profile(nodes, **ss):
        prof = sb_profile.default_gateway_profile("sing-box")
        prof["nodes"] = nodes
        smart = sb_profile.default_smart_select()
        smart["enabled"] = True
        smart.update(ss)
        prof["smart_select"] = smart
        return prof

    def test_smart_select_node_backoff_skip_and_reset(self):
        # JP-03 stays slower than HK-01 so no optimize-switch interferes with the backoff assertions
        nodes = self._nodes()
        adapter = self._FakeAdapter(probe_results={"HK-01": (200, "c"), "SG-02": (None, "c"), "JP-03": (300, "c")})
        prof = self._profile(nodes, optimize_interval_sec=60)
        ctl = gw_smartselect.SmartSelectController(adapter=adapter, time_fn=lambda: 1000.0)
        # force round: SG-02 fails -> 300 s backoff (ladder step 1)
        snap = ctl.step(prof, "sing-box", True, now_ts=1000.0, force_optimize=True)
        bo = snap["node_backoff"]
        self.assertIn("SG-02", bo)
        self.assertEqual(bo["SG-02"]["fails"], 1)
        self.assertEqual(bo["SG-02"]["until"], 1300.0)
        self.assertEqual(bo["SG-02"]["remaining_sec"], 300.0)
        # regular optimize round: backoff node skipped from the probe pool
        adapter.probe_pool_seen.clear()
        snap = ctl.step(prof, "sing-box", True, now_ts=1061.0)
        self.assertEqual(adapter.probe_pool_calls, 2)
        self.assertEqual(set(adapter.probe_pool_seen[-1]), {"HK-01", "JP-03"})
        self.assertIn("SG-02", snap["node_backoff"])
        # backoff expired at t=2000 -> node re-probed, fails again -> ladder step 2 (900 s)
        snap = ctl.step(prof, "sing-box", True, now_ts=2000.0)
        self.assertIn("SG-02", set(adapter.probe_pool_seen[-1]))
        self.assertEqual(snap["node_backoff"]["SG-02"]["fails"], 2)
        self.assertEqual(snap["node_backoff"]["SG-02"]["until"], 2900.0)
        # ladder step 3 (3600 s) and the cap at step 3+
        ctl._node_backoff_until["SG-02"] = 0.0
        snap = ctl.step(prof, "sing-box", True, now_ts=3000.0)
        self.assertEqual(snap["node_backoff"]["SG-02"]["fails"], 3)
        self.assertEqual(snap["node_backoff"]["SG-02"]["until"], 6600.0)
        ctl._node_fail_streaks["SG-02"] = 4
        ctl._node_backoff_until["SG-02"] = 0.0
        snap = ctl.step(prof, "sing-box", True, now_ts=7000.0)
        self.assertEqual(snap["node_backoff"]["SG-02"]["fails"], 5)
        self.assertEqual(snap["node_backoff"]["SG-02"]["until"], 10600.0)  # capped at 3600 s
        # a successful probe clears the node's streak/backoff
        adapter2 = self._FakeAdapter(probe_results={"HK-01": (200, "c"), "SG-02": (50, "c"), "JP-03": (300, "c")})
        ctl2 = gw_smartselect.SmartSelectController(adapter=adapter2, time_fn=lambda: 1000.0)
        ctl2._node_fail_streaks["SG-02"] = 3
        snap = ctl2.step(self._profile(nodes, optimize_interval_sec=60), "sing-box", True, now_ts=2000.0)
        self.assertNotIn("SG-02", ctl2._node_fail_streaks)
        self.assertNotIn("SG-02", ctl2._node_backoff_until)
        self.assertNotIn("SG-02", snap["node_backoff"])
        # manual force_optimize resets ALL backoff state (fresh probe failure starts the streak anew)
        adapter.probe_pool_seen.clear()
        snap = ctl.step(prof, "sing-box", True, now_ts=8000.0, force_optimize=True)
        self.assertEqual(set(adapter.probe_pool_seen[-1]), {"HK-01", "SG-02", "JP-03"})
        self.assertEqual(ctl._node_fail_streaks, {"SG-02": 1})
        self.assertEqual(snap["node_backoff"]["SG-02"]["fails"], 1)
        # backoff_enabled=False -> never skip
        adapter3 = self._FakeAdapter(probe_results={"HK-01": (200, "c"), "SG-02": (50, "c"), "JP-03": (60, "c")})
        prof3 = self._profile(nodes, optimize_interval_sec=60, backoff_enabled=False)
        ctl3 = gw_smartselect.SmartSelectController(adapter=adapter3, time_fn=lambda: 1000.0)
        ctl3._node_backoff_until["SG-02"] = 5000.0
        ctl3.step(prof3, "sing-box", True, now_ts=1000.0)
        self.assertIn("SG-02", adapter3.probe_pool_seen[-1])
        # reloaded (changed) smart_select config clears backoff state
        adapter4 = self._FakeAdapter(probe_results={"HK-01": (200, "c"), "SG-02": (50, "c"), "JP-03": (60, "c")})
        prof4 = self._profile(nodes, optimize_interval_sec=60)
        ctl4 = gw_smartselect.SmartSelectController(adapter=adapter4, time_fn=lambda: 1000.0)
        ctl4.step(prof4, "sing-box", True, now_ts=1000.0)
        ctl4._node_backoff_until["SG-02"] = 99999.0
        prof4["smart_select"]["comfort_ms"] = 140  # simulate config reload
        ctl4.step(prof4, "sing-box", True, now_ts=1010.0)
        self.assertEqual(ctl4._node_backoff_until, {})

    def test_smart_select_backoff_emergency_fallback(self):
        nodes = self._nodes()
        # ALL standbys in backoff -> nothing left to probe -> emergency full-pool probe
        adapter = self._FakeAdapter(probe_results={"HK-01": (200, "c"), "SG-02": (50, "c"), "JP-03": (60, "c")})
        prof = self._profile(nodes, optimize_interval_sec=60)
        ctl = gw_smartselect.SmartSelectController(adapter=adapter, time_fn=lambda: 1000.0)
        ctl._node_backoff_until["SG-02"] = 5000.0
        ctl._node_backoff_until["JP-03"] = 5000.0
        ctl.step(prof, "sing-box", True, now_ts=1000.0)
        self.assertEqual(set(adapter.probe_pool_seen[-1]), {"HK-01", "SG-02", "JP-03"})
        # partial backoff -> backoff node skipped, the rest probed (no emergency needed)
        adapter2 = self._FakeAdapter(probe_results={"HK-01": (200, "c"), "SG-02": (50, "c"), "JP-03": (60, "c")})
        prof2 = self._profile(nodes, optimize_interval_sec=60)
        ctl2 = gw_smartselect.SmartSelectController(adapter=adapter2, time_fn=lambda: 1000.0)
        ctl2._node_backoff_until["JP-03"] = 5000.0
        ctl2.step(prof2, "sing-box", True, now_ts=1000.0)
        self.assertEqual(set(adapter2.probe_pool_seen[-1]), {"HK-01", "SG-02"})

    def test_smart_select_stall_trigger(self):
        nodes = self._nodes()
        adapter = self._FakeAdapter(
            probe_results={"HK-01": (100, "c"), "SG-02": (50, "c"), "JP-03": (60, "c")},
            traffic={"active_conns": 3, "tx_bytes": 10000, "rx_bytes": 5000})
        # comfort zone (100 ms <= 130 ms) + huge optimize interval: normally never probes
        prof = self._profile(nodes, optimize_interval_sec=86400, stall_trigger_enabled=True, comfort_ms=130)
        ctl = gw_smartselect.SmartSelectController(adapter=adapter, time_fn=lambda: 1000.0)
        snap = ctl.step(prof, "sing-box", True, now_ts=1000.0)
        self.assertEqual(snap["state_mode"], "comfort_silent")
        self.assertEqual(adapter.probe_pool_calls, 0)
        # cycle 2: +2000 B tx, 0 rx -> streak 1, still silent
        adapter.traffic = {"active_conns": 3, "tx_bytes": 12000, "rx_bytes": 5000}
        snap = ctl.step(prof, "sing-box", True, now_ts=1030.0)
        self.assertEqual(snap["state_mode"], "comfort_silent")
        self.assertEqual(adapter.probe_pool_calls, 0)
        self.assertEqual(ctl._stall_streak, 1)
        # cycle 3: another tx-only cycle -> streak 2 -> stall_hint + forced evaluation
        adapter.traffic = {"active_conns": 3, "tx_bytes": 14000, "rx_bytes": 5000}
        snap = ctl.step(prof, "sing-box", True, now_ts=1060.0)
        warns = [e for e in snap["logs"] if e["event"] == "warn" and "stall_hint" in e["message"]]
        self.assertEqual(len(warns), 1)
        self.assertIn("HK-01", warns[0]["message"])
        self.assertEqual(adapter.probe_pool_calls, 1)  # interval & comfort zone bypassed
        # healthy rx resumes -> streak resets
        adapter.traffic = {"active_conns": 3, "tx_bytes": 16000, "rx_bytes": 9000}
        ctl.step(prof, "sing-box", True, now_ts=1090.0)
        self.assertEqual(ctl._stall_streak, 0)
        # stall disabled by default: identical traffic never forces a probe
        adapter2 = self._FakeAdapter(probe_results={"HK-01": (100, "c")},
                                     traffic={"active_conns": 3, "tx_bytes": 99999, "rx_bytes": 0})
        prof2 = self._profile(nodes, optimize_interval_sec=86400)
        ctl2 = gw_smartselect.SmartSelectController(adapter=adapter2, time_fn=lambda: 1000.0)
        for i, ts in enumerate((1000.0, 1030.0, 1060.0)):
            snap = ctl2.step(prof2, "sing-box", True, now_ts=ts)
            self.assertEqual(snap["state_mode"], "comfort_silent")
        self.assertEqual(adapter2.probe_pool_calls, 0)
        self.assertEqual(ctl2._stall_streak, 0)
        # zero active connections -> stall logic stays dormant
        adapter3 = self._FakeAdapter(probe_results={"HK-01": (100, "c")},
                                     traffic={"active_conns": 0, "tx_bytes": 50000, "rx_bytes": 0})
        prof3 = self._profile(nodes, optimize_interval_sec=86400, stall_trigger_enabled=True)
        ctl3 = gw_smartselect.SmartSelectController(adapter=adapter3, time_fn=lambda: 1000.0)
        ctl3.step(prof3, "sing-box", True, now_ts=1000.0)
        ctl3.step(prof3, "sing-box", True, now_ts=1030.0)
        self.assertEqual(ctl3._stall_streak, 0)
        self.assertEqual(adapter3.probe_pool_calls, 0)

    def test_smart_select_read_active_node_traffic(self):
        adapter = gw_smartselect.SmartSelectAdapter()
        fake_conns = {"connections": [
            {"chains": ["HK-01", "auto"], "upload": 100, "download": 50},
            {"chains": ["HK-01"], "upload": 200, "download": 0},
            {"chains": ["SG-02"], "upload": 999, "download": 999},
        ]}
        with mock.patch.object(gw_telemetry, "_http_json", return_value=fake_conns):
            tr = adapter.read_active_node_traffic("sing-box", "http://127.0.0.1:9090", "smart-select", "HK-01")
        self.assertEqual(tr, {"active_conns": 2, "tx_bytes": 300, "rx_bytes": 50})
        # API failure / empty node tag -> safe zeros
        with mock.patch.object(gw_telemetry, "_http_json", side_effect=OSError("down")):
            tr = adapter.read_active_node_traffic("sing-box", "http://x", "smart-select", "HK-01")
        self.assertEqual(tr, {"active_conns": 0, "tx_bytes": 0, "rx_bytes": 0})
        tr = adapter.read_active_node_traffic("sing-box", "http://x", "smart-select", "")
        self.assertEqual(tr, {"active_conns": 0, "tx_bytes": 0, "rx_bytes": 0})

    def test_smart_select_close_conns_on_switch(self):
        nodes = self._nodes()
        with mock.patch.object(gw_smartselect.gw_telemetry, "close_connections",
                               return_value={"ok": True, "closed": 4, "errors": []}) as m_close:
            # failover path: threshold reached -> switch -> close old connections
            adapter = self._FakeAdapter(probe_results={"HK-01": (None, "c"), "SG-02": (100, "c"), "JP-03": (80, "c")})
            prof = self._profile(nodes, close_conns_on_switch=True)
            ctl = gw_smartselect.SmartSelectController(adapter=adapter, time_fn=lambda: 1000.0)
            snap = ctl.step(prof, "sing-box", True, now_ts=1000.0)  # fail 1/2
            self.assertEqual(snap["state_mode"], "probing_retry")
            self.assertFalse(m_close.called)
            snap = ctl.step(prof, "sing-box", True, now_ts=1030.0)  # fail 2/2 -> failover
            self.assertEqual(snap["current_node"], "JP-03")
            m_close.assert_called_once_with(group_tag="smart-select", engine="sing-box")
            self.assertTrue(any("closed 4 connection" in e["message"] for e in snap["logs"]))
            # close failure must NEVER break the switch
            m_close.reset_mock()
            m_close.side_effect = RuntimeError("api down")
            adapter2 = self._FakeAdapter(probe_results={"HK-01": (None, "c"), "SG-02": (100, "c"), "JP-03": (80, "c")})
            prof2 = self._profile(nodes, close_conns_on_switch=True)
            ctl2 = gw_smartselect.SmartSelectController(adapter=adapter2, time_fn=lambda: 1000.0)
            ctl2.step(prof2, "sing-box", True, now_ts=1000.0)
            snap = ctl2.step(prof2, "sing-box", True, now_ts=1030.0)
            self.assertEqual(snap["current_node"], "JP-03")
            m_close.side_effect = None
            # optimize_switch path
            m_close.reset_mock()
            adapter3 = self._FakeAdapter(probe_results={"HK-01": (250, "c"), "SG-02": (150, "c"), "JP-03": (300, "c")})
            prof3 = self._profile(nodes, close_conns_on_switch=True, optimize_interval_sec=60)
            ctl3 = gw_smartselect.SmartSelectController(adapter=adapter3, time_fn=lambda: 1000.0)
            ctl3.step(prof3, "sing-box", True, now_ts=1000.0, force_optimize=True)  # win 1
            snap = ctl3.step(prof3, "sing-box", True, now_ts=1120.0, force_optimize=True)  # win 2 -> switch
            self.assertEqual(ctl3.current_node, "SG-02")
            m_close.assert_called_with(group_tag="smart-select", engine="sing-box")
            # failback path (sticky strategy)
            m_close.reset_mock()
            adapter4 = self._FakeAdapter(snap={"active_node": "JP-03", "total_bytes": 0, "nodes": {}},
                                         probe_results={"HK-01": (100, "c"), "JP-03": (90, "c")})
            prof4 = self._profile([n for n in nodes if n["tag"] in ("HK-01", "JP-03")],
                                  strategy="failover_sticky", close_conns_on_switch=True,
                                  failback_stable_rounds=1)
            ctl4 = gw_smartselect.SmartSelectController(adapter=adapter4, time_fn=lambda: 1000.0)
            snap = ctl4.step(prof4, "sing-box", True, now_ts=1000.0)
            self.assertEqual(ctl4.current_node, "HK-01")
            m_close.assert_called_with(group_tag="smart-select", engine="sing-box")
            # disabled by default -> no close calls at all
            m_close.reset_mock()
            adapter5 = self._FakeAdapter(probe_results={"HK-01": (None, "c"), "SG-02": (100, "c"), "JP-03": (80, "c")})
            prof5 = self._profile(nodes)
            ctl5 = gw_smartselect.SmartSelectController(adapter=adapter5, time_fn=lambda: 1000.0)
            ctl5.step(prof5, "sing-box", True, now_ts=1000.0)
            ctl5.step(prof5, "sing-box", True, now_ts=1030.0)
            self.assertEqual(ctl5.current_node, "JP-03")
            self.assertFalse(m_close.called)


class TestDiagHealthAndApiEndpoints(unittest.TestCase):
    """Batch 2 (Layer 2+3): gw_diag routing trace / ruleset cache / bypass route
    overview, web_system health aggregation & cgroup memory budget, and the
    authenticated diag API routes on appliance-web."""

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _nodes():
        return [
            {"tag": "n-hk", "name": "HK 01", "enabled": True, "in_urltest": True,
             "type": "shadowsocks", "server": "10.10.0.1", "server_port": 8388,
             "method": "aes-256-gcm", "password": "s"},
            {"tag": "n-us", "name": "US 01", "enabled": True, "in_urltest": True,
             "type": "shadowsocks", "server": "10.10.0.2", "server_port": 8388,
             "method": "aes-256-gcm", "password": "s"},
        ]

    @staticmethod
    def _profile():
        prof = sb_profile.default_gateway_profile("sing-box")
        prof["nodes"] = TestDiagHealthAndApiEndpoints._nodes()
        return sb_profile.normalize_gateway_profile(prof)

    def _stack(self, prof, telemetry=None, bird_state=None, nchn_text=None, ss_status=None):
        import contextlib
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(gw_profile, "load_gateway_profile", return_value=prof))
        stack.enter_context(mock.patch.object(gw_telemetry, "get_proxy_telemetry",
                                              return_value=telemetry if telemetry is not None else {}))
        stack.enter_context(mock.patch.object(metrics_logs_mgr, "read_bird_status",
                                              return_value=bird_state or {"available": False, "state": "stopped"}))
        if ss_status is not None:
            stack.enter_context(mock.patch.object(gw_smartselect, "get_smart_select_status", return_value=ss_status))
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        nchn = tmp / "nchnroutes.conf"
        if nchn_text is not None:
            nchn.write_text(nchn_text, encoding="utf-8")
        stack.enter_context(mock.patch.object(gw_diag, "BIRD_NCHNROUTES_FILE", nchn))
        return stack

    # ------------------------------------------------------------------ trace: inputs
    def test_trace_input_validation_and_url_stripping(self):
        prof = self._profile()
        for bad in ("", "   ", "bad host!", "ex ample.com", "x" * 260, "http://[bad"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                gw_diag.trace_routing_target(bad)
        with self.assertRaises(ValueError):
            gw_diag.trace_routing_target("example.com", source_ip="not-an-ip")
        # Scheme / port / bracket stripping + case folding
        self.assertEqual(gw_diag._clean_target("https://Example.COM:443/a/b"), "example.com")
        self.assertEqual(gw_diag._clean_target("http://10.0.0.1:8443/"), "10.0.0.1")
        self.assertEqual(gw_diag._clean_target("[2001:DB8::1]:80"), "2001:db8::1")
        self.assertEqual(gw_diag._clean_target("nas.lan:8080"), "nas.lan")
        with self._stack(prof):
            res = gw_diag.trace_routing_target("https://API.OpenAI.com:443/v1/chat", source_ip="192.168.1.5")
            self.assertEqual(res["target"], "api.openai.com")
            self.assertEqual(res["source_ip"], "192.168.1.5")
            self.assertEqual(res["kind"], "domain")
            self.assertEqual(res["engine"], "sing-box")

    # ------------------------------------------------------------------ trace: stages
    def test_trace_dns_hosts_hit_and_miss(self):
        prof = self._profile()
        prof["dns"]["hosts"] = [
            {"domain": "nas.lan", "ips": ["192.168.1.10", "10.0.0.5"], "enabled": True},
            {"domain": "off.lan", "ips": ["10.0.0.9"], "enabled": False},
        ]
        with self._stack(prof):
            res = gw_diag.trace_routing_target("http://NAS.LAN:8080/share")
            self.assertEqual(res["target"], "nas.lan")
            self.assertEqual(res["dns_host_match"], {"domain": "nas.lan", "ips": ["192.168.1.10", "10.0.0.5"]})
            step = next(s for s in res["steps"] if s["stage"] == "dns_hosts")
            self.assertTrue(step["matched"])
            self.assertIn("192.168.1.10", step["detail"])
            # disabled host entry never matches
            res2 = gw_diag.trace_routing_target("off.lan")
            self.assertIsNone(res2["dns_host_match"])
            step2 = next(s for s in res2["steps"] if s["stage"] == "dns_hosts")
            self.assertFalse(step2["matched"])
            # simple routing disabled -> selector fallback
            self.assertFalse(res2["simple_routing_enabled"])
            self.assertEqual(res2["final_outbound"], "proxy")

    def test_trace_private_ip_goes_direct(self):
        prof = self._profile()
        prof["simple_routing"]["enabled"] = True
        with self._stack(prof, telemetry={"selected_now": "n-us", "group_now": {}}):
            res = gw_diag.trace_routing_target("192.168.1.5")
            self.assertEqual(res["kind"], "ip")
            self.assertEqual(res["final_outbound"], "direct")
            self.assertEqual(res["effective_node"], "direct")
            self.assertTrue(next(s for s in res["steps"] if s["stage"] == "private_ip")["matched"])
            # [ipv6]:port loopback form -> direct too
            res2 = gw_diag.trace_routing_target("[::1]:8080")
            self.assertEqual(res2["final_outbound"], "direct")
            self.assertEqual(res2["effective_node"], "direct")

    def test_trace_force_device_override_truncates(self):
        prof = self._profile()
        sr = prof["simple_routing"]
        sr["enabled"] = True
        sr["rules"] = []
        sr["device_overrides"] = [
            {"id": "tv", "name": "TV", "source_ip_cidr": ["192.168.1.50/32"],
             "target": "block", "mode": "force", "enabled": True},
            {"id": "off", "name": "Off", "source_ip_cidr": ["192.168.1.51/32"],
             "target": "n-us", "mode": "force", "enabled": False},
        ]
        with self._stack(prof):
            res = gw_diag.trace_routing_target("example.com", source_ip="192.168.1.50")
            self.assertEqual(res["final_outbound"], "block")
            self.assertEqual(res["effective_node"], "block")
            step = next(s for s in res["steps"] if s["stage"] == "device_override_force")
            self.assertTrue(step["matched"])
            self.assertEqual(step["outbound"], "block")
            # disabled override is skipped -> falls through to the simple-routing default
            res2 = gw_diag.trace_routing_target("example.com", source_ip="192.168.1.51")
            self.assertEqual(res2["final_outbound"], "proxy")
            step2 = next(s for s in res2["steps"] if s["stage"] == "device_override_force")
            self.assertFalse(step2["matched"])

    def test_trace_simple_rules_exact_and_builtin_hint(self):
        prof = self._profile()
        sr = prof["simple_routing"]
        sr["enabled"] = True
        sr["default_outbound"] = "proxy"
        sr["rules"] = [{
            "id": "sr-test", "name": "Test Rule", "enabled": True, "target": "n-us",
            "fallback": "", "fakedns": True, "detour": "",
            "builtin_sets": ["openai"], "custom_ruleset_urls": [],
            "domains": ["full:api.openai.com", "keyword:claude", "regexp:^api\\.(openai|chatgpt)\\.com$", "youtube.com"],
            "ips": ["1.1.1.0/24"],
        }]
        telemetry = {"selected_now": "n-us", "group_now": {}, "nodes": {}}
        with self._stack(prof, telemetry=telemetry):
            # exact full: domain
            res = gw_diag.trace_routing_target("https://api.openai.com/v1/chat")
            self.assertEqual(res["final_outbound"], "n-us")
            self.assertEqual(res["effective_node"], "n-us")
            self.assertEqual(res["matched_rule"]["id"], "sr-test")
            self.assertEqual(res["matched_rule"]["match_confidence"], "exact")
            # exact bare-suffix domain (www.youtube.com matches youtube.com)
            res_yt = gw_diag.trace_routing_target("www.youtube.com")
            self.assertEqual(res_yt["final_outbound"], "n-us")
            self.assertEqual(res_yt["matched_rule"]["match_confidence"], "exact")
            # exact IP-in-CIDR (1.1.1.1 is public; 198.51.100.0/24 would hit the private-direct guard)
            res_ip = gw_diag.trace_routing_target("1.1.1.1")
            self.assertEqual(res_ip["final_outbound"], "n-us")
            self.assertEqual(res_ip["matched_rule"]["match_confidence"], "exact")
            # builtin-set heuristic (chatgpt.com is in the openai suffix map)
            res_h = gw_diag.trace_routing_target("chatgpt.com")
            self.assertEqual(res_h["final_outbound"], "n-us")
            self.assertEqual(res_h["matched_rule"]["match_confidence"], "ruleset_hint")
            # no match -> simple-routing default outbound
            res_n = gw_diag.trace_routing_target("example.org")
            self.assertIsNone(res_n["matched_rule"])
            self.assertEqual(res_n["final_outbound"], "proxy")

    def test_trace_builtin_cn_and_private_hints(self):
        prof = self._profile()
        sr = prof["simple_routing"]
        sr["enabled"] = True
        sr["rules"] = [{
            "id": "sr-cn", "name": "CN Direct", "enabled": True, "target": "direct",
            "builtin_sets": ["geolocation-cn", "geoip-cn"], "domains": [], "ips": [],
        }]
        nchn = "route 8.8.8.0/24 unreachable;\n"
        with self._stack(prof, nchn_text=nchn):
            # .cn suffix heuristic
            res = gw_diag.trace_routing_target("www.taobao.cn")
            self.assertEqual(res["final_outbound"], "direct")
            self.assertEqual(res["matched_rule"]["match_confidence"], "ruleset_hint")
            # public IPv4 absent from nchnroutes => China-side heuristic hit
            res2 = gw_diag.trace_routing_target("223.5.5.5")
            self.assertEqual(res2["final_outbound"], "direct")
            self.assertEqual(res2["matched_rule"]["match_confidence"], "ruleset_hint")
            # public IPv4 present in nchnroutes (non-China) => no hint
            res3 = gw_diag.trace_routing_target("8.8.8.8")
            self.assertEqual(res3["final_outbound"], "proxy")
            self.assertIsNone(res3["matched_rule"])

    def test_trace_default_device_override(self):
        prof = self._profile()
        sr = prof["simple_routing"]
        sr["enabled"] = True
        sr["rules"] = []
        sr["device_overrides"] = [
            {"id": "console", "name": "Console", "source_ip_cidr": ["192.168.1.99/32"],
             "target": "n-hk", "mode": "default", "enabled": True},
        ]
        with self._stack(prof):
            res = gw_diag.trace_routing_target("example.com", source_ip="192.168.1.99")
            self.assertEqual(res["final_outbound"], "n-hk")
            self.assertEqual(res["effective_node"], "n-hk")
            self.assertTrue(next(s for s in res["steps"] if s["stage"] == "device_override_default")["matched"])
            # unmatched source -> default outbound
            res2 = gw_diag.trace_routing_target("example.com", source_ip="192.168.1.98")
            self.assertEqual(res2["final_outbound"], "proxy")
            self.assertFalse(next(s for s in res2["steps"] if s["stage"] == "device_override_default")["matched"])

    def test_trace_final_smart_select_takeover_and_node_resolution(self):
        prof = self._profile()
        prof["smart_select"]["enabled"] = True
        prof["smart_select"]["takeover_default"] = True
        # state snapshot active node wins
        with self._stack(prof, telemetry={"group_now": {}, "selected_now": ""},
                         ss_status={"state": {"active_node": "n-us", "current_node": "n-us"}}):
            res = gw_diag.trace_routing_target("example.com")
            self.assertEqual(res["final_outbound"], "smart-select")
            self.assertEqual(res["effective_node"], "n-us")
        # telemetry group_now fallback when the state snapshot is empty
        with self._stack(prof, telemetry={"group_now": {"smart-select": "n-hk"}, "selected_now": ""},
                         ss_status={"state": {}}):
            res2 = gw_diag.trace_routing_target("example.com")
            self.assertEqual(res2["effective_node"], "n-hk")
        # no active node anywhere -> warning + group tag kept
        with self._stack(prof, telemetry={"group_now": {}, "selected_now": ""},
                         ss_status={"state": {}}):
            res3 = gw_diag.trace_routing_target("example.com")
            self.assertEqual(res3["effective_node"], "smart-select")
            self.assertTrue(any("smart-select" in w for w in res3["warnings"]))
        # takeover disabled -> selector fallback with telemetry selected node
        prof["smart_select"]["takeover_default"] = False
        with self._stack(prof, telemetry={"group_now": {}, "selected_now": "n-us"},
                         ss_status={"state": {"active_node": "n-hk"}}):
            res4 = gw_diag.trace_routing_target("example.com")
            self.assertEqual(res4["final_outbound"], "proxy")
            self.assertEqual(res4["effective_node"], "n-us")

    def test_trace_urltest_group_resolution_and_empty_warning(self):
        prof = self._profile()
        sr = prof["simple_routing"]
        sr["enabled"] = True
        sr["default_outbound"] = "auto"
        # healthy group: telemetry reports the elected node
        with self._stack(prof, telemetry={"group_now": {"auto": "n-hk"}, "selected_now": ""}):
            res = gw_diag.trace_routing_target("example.com")
            self.assertEqual(res["final_outbound"], "auto")
            self.assertEqual(res["effective_node"], "n-hk")
        # empty manual group (default 'auto' has no manual_nodes) -> warning
        prof_empty = self._profile()
        prof_empty["urltest_groups"] = [
            {"tag": "empty-grp", "match_mode": "manual", "pattern": "", "exclude": "",
             "manual_nodes": [], "mode": "http", "url": "https://www.gstatic.com/generate_204",
             "interval": "5m", "tolerance": 50, "final": ""},
        ]
        prof_empty["simple_routing"]["enabled"] = True
        prof_empty["simple_routing"]["default_outbound"] = "empty-grp"
        with self._stack(prof_empty, telemetry={"group_now": {}, "selected_now": ""}):
            res2 = gw_diag.trace_routing_target("example.com")
            self.assertEqual(res2["final_outbound"], "empty-grp")
            self.assertTrue(any("empty-grp" in w for w in res2["warnings"]))

    def test_trace_bird_nchnroutes_prefix_matching(self):
        prof = self._profile()
        nchn = (
            "# managed by appliance\n"
            "route 8.8.8.0/24 unreachable;\n"
            'route 8.8.0.0/16 via "br-transit";\n'
            "route 1.0.0.0/24 via 10.254.0.2;\n"
            "garbage line should be skipped\n"
        )
        bird_state = {"running": True, "available": True, "state": "established", "prefixes_exported": 3}
        with self._stack(prof, bird_state=bird_state, nchn_text=nchn):
            res = gw_diag.trace_routing_target("8.8.8.5")
            b = res["bird"]
            self.assertTrue(b["checked"])
            self.assertTrue(b["matched"])
            self.assertEqual(b["prefix"], "8.8.8.0/24")  # most-specific wins
            self.assertEqual(b["action"], "gateway_via_bird")
            self.assertTrue(b["bird_enabled"])
            self.assertEqual(b["total_prefixes"], 3)
            # less-specific /16 hit (8.8.200.5 is inside 8.8.0.0/16 but not 8.8.8.0/24)
            res2 = gw_diag.trace_routing_target("8.8.200.5")
            self.assertEqual(res2["bird"]["prefix"], "8.8.0.0/16")
            # no hit -> direct to router
            res3 = gw_diag.trace_routing_target("9.9.9.9")
            self.assertFalse(res3["bird"]["matched"])
            self.assertEqual(res3["bird"]["action"], "direct_to_router")
            # domain target -> BIRD verdict deferred to the resolved IP
            res4 = gw_diag.trace_routing_target("example.com")
            self.assertFalse(res4["bird"]["checked"])
            self.assertEqual(res4["bird"]["action"], "depends_on_dns_ip")
            # IPv6 target -> nchnroutes is IPv4-only
            res5 = gw_diag.trace_routing_target("2606:4700::1111")
            self.assertTrue(res5["bird"]["checked"])
            self.assertFalse(res5["bird"]["matched"])
            self.assertIn("IPv4", res5["bird"].get("note", ""))

    # ------------------------------------------------------------------ ruleset cache
    def test_get_ruleset_cache_status(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            dyn = td / "dynamic"
            (dyn / "geosite").mkdir(parents=True)
            (dyn / "geoip-cn.srs").write_bytes(b"x" * 1234)
            (dyn / "cache.db").write_bytes(b"db")
            (dyn / "geosite" / "cn.srs").write_bytes(b"cn" * 10)
            sbcfg = td / "config.json"
            sbcfg.write_text(json.dumps({"route": {"rule_sets": [
                {"tag": "geoip-cn", "format": "binary", "url": "https://example.org/geoip-cn.srs",
                 "download_detour": "auto"},
                {"tag": "missing-rs", "url": "https://example.org/missing.srs"},
                "string-tag",
            ]}}), encoding="utf-8")
            nchn = td / "nchnroutes.conf"
            nchn.write_text("route 1.0.0.0/24 unreachable;\nroute 2.0.0.0/24 via \"br-transit\";\n",
                            encoding="utf-8")
            with mock.patch.object(gw_diag, "DYNAMIC_DIR", dyn), \
                 mock.patch.object(gw_diag, "SINGBOX_CONFIG_FILE", sbcfg), \
                 mock.patch.object(gw_diag, "BIRD_NCHNROUTES_FILE", nchn):
                st = gw_diag.get_ruleset_cache_status()
            self.assertEqual(st["dynamic_dir"], str(dyn))
            self.assertTrue(st["bird_routes"]["exists"])
            self.assertEqual(st["bird_routes"]["prefixes"], 2)
            self.assertEqual(st["bird_routes"]["size_bytes"], nchn.stat().st_size)
            rs = {r["tag"]: r for r in st["declared_rule_sets"]}
            self.assertEqual(rs["geoip-cn"]["url"], "https://example.org/geoip-cn.srs")
            self.assertTrue(rs["geoip-cn"]["cached"])
            self.assertEqual(rs["geoip-cn"]["cache_size_bytes"], 1234)
            self.assertFalse(rs["missing-rs"]["cached"])
            self.assertEqual(rs["string-tag"]["tag"], "string-tag")
            names = {f["name"] for f in st["dynamic_files"]}
            self.assertIn("geoip-cn.srs", names)
            self.assertIn("cache.db", names)
            self.assertIn(os.path.join("geosite", "cn.srs"), names)
            self.assertEqual(st["total_bytes"], 1234 + 2 + 20)

    def test_refresh_ruleset_cache_sync_ok_and_sync_error(self):
        with tempfile.TemporaryDirectory() as td:
            dyn = Path(td) / "dynamic"
            dyn.mkdir()
            (dyn / "cache.db").write_bytes(b"db", )
            sbcfg = Path(td) / "missing-config.json"
            nchn = Path(td) / "missing.conf"
            with mock.patch.object(gw_diag, "DYNAMIC_DIR", dyn), \
                 mock.patch.object(gw_diag, "SINGBOX_CONFIG_FILE", sbcfg), \
                 mock.patch.object(gw_diag, "BIRD_NCHNROUTES_FILE", nchn), \
                 mock.patch.object(pm_boot, "sync_cache", return_value={"ok": True, "changed": True, "message": "synced"}) as m_sync:
                res = gw_diag.refresh_ruleset_cache(engine="sing-box")
            m_sync.assert_called_once_with(force=True)
            self.assertEqual(res["sync_result"], {"ok": True, "changed": True, "message": "synced"})
            self.assertEqual(res["dynamic_dir"], str(dyn))
            self.assertFalse(nchn.exists())
            self.assertFalse(res["bird_routes"]["exists"])
            # sync failure degrades to a warning instead of breaking the API
            with mock.patch.object(gw_diag, "DYNAMIC_DIR", dyn), \
                 mock.patch.object(gw_diag, "SINGBOX_CONFIG_FILE", sbcfg), \
                 mock.patch.object(gw_diag, "BIRD_NCHNROUTES_FILE", nchn), \
                 mock.patch.object(pm_boot, "sync_cache", side_effect=RuntimeError("usb gone")):
                res2 = gw_diag.refresh_ruleset_cache()
            self.assertFalse(res2["sync_result"]["ok"])
            self.assertIn("usb gone", res2["sync_result"]["message"])

    # ------------------------------------------------------------------ bypass overview
    def test_get_bypass_route_overview(self):
        def make_run(table200, rules, malformed=False, main_count=0):
            def _run(cmd, timeout=30):
                import subprocess as sp
                argv = [str(c) for c in cmd]
                if malformed:
                    return sp.CompletedProcess(argv, 0, "not json", "")
                if argv[:3] == ["ip", "-j", "rule"]:
                    payload = rules
                elif argv[:5] == ["ip", "-j", "route", "show", "table"] and argv[5] == "200":
                    payload = table200
                elif argv[:5] == ["ip", "-j", "route", "show", "table"] and argv[5] == "main":
                    payload = [{"dst": "default", "prefix": 0}] * main_count
                else:
                    payload = []
                return sp.CompletedProcess(argv, 0, json.dumps(payload), "")
            return _run

        bird_overview = {"status": {"available": True, "state": "established"}, "nchnroutes_prefixes": 5}
        with mock.patch.object(gw_common, "_run", side_effect=make_run(
                [{"dst": "default", "table": 200}], [{"dst": "all", "priority": 0, "lookup": "200"}])), \
             mock.patch.object(gw_bird, "get_bird_overview", return_value=bird_overview), \
             mock.patch.object(metrics_logs_mgr, "read_bird_status", return_value={"state": "established"}), \
             mock.patch.object(metrics_logs_mgr, "read_proxy_status", return_value={"active_engine": "none", "running": False}):
            ov = gw_diag.get_bypass_route_overview()
        self.assertTrue(ov["tproxy_ready"])
        self.assertEqual(len(ov["table_200"]), 1)
        self.assertEqual(ov["bird"]["overview"], bird_overview)
        self.assertEqual(ov["bird"]["status"]["state"], "established")
        self.assertEqual(ov["proxy"]["active_engine"], "none")

        # empty table 200 + no fwmark/lookup-200 rule + no engine -> not ready
        with mock.patch.object(gw_common, "_run", side_effect=make_run(
                [], [{"dst": "all", "priority": 0, "lookup": "main"}])), \
             mock.patch.object(gw_bird, "get_bird_overview", return_value={}), \
             mock.patch.object(metrics_logs_mgr, "read_bird_status", return_value={}), \
             mock.patch.object(metrics_logs_mgr, "read_proxy_status", return_value={"active_engine": "none", "running": False}):
            ov2 = gw_diag.get_bypass_route_overview()
        self.assertFalse(ov2["tproxy_ready"])

        # sing-box-ebpf running counts as ready even with empty routing tables
        with mock.patch.object(gw_common, "_run", side_effect=make_run([], [])), \
             mock.patch.object(gw_bird, "get_bird_overview", return_value={}), \
             mock.patch.object(metrics_logs_mgr, "read_bird_status", return_value={}), \
             mock.patch.object(metrics_logs_mgr, "read_proxy_status",
                               return_value={"active_engine": "sing-box-ebpf", "running": True}):
            ov3 = gw_diag.get_bypass_route_overview()
        self.assertTrue(ov3["tproxy_ready"])

        # malformed `ip -j` output degrades to empty lists without raising
        with mock.patch.object(gw_common, "_run", side_effect=make_run([], [], malformed=True)), \
             mock.patch.object(gw_bird, "get_bird_overview", return_value={}), \
             mock.patch.object(metrics_logs_mgr, "read_bird_status", return_value={}), \
             mock.patch.object(metrics_logs_mgr, "read_proxy_status", return_value={}):
            ov4 = gw_diag.get_bypass_route_overview()
        self.assertEqual(ov4["ip_rules"], [])
        self.assertEqual(ov4["table_200"], [])
        self.assertEqual(ov4["main_routes"], [])

        # main route list is capped at 100 entries
        with mock.patch.object(gw_common, "_run", side_effect=make_run([], [], main_count=150)), \
             mock.patch.object(gw_bird, "get_bird_overview", return_value={}), \
             mock.patch.object(metrics_logs_mgr, "read_bird_status", return_value={}), \
             mock.patch.object(metrics_logs_mgr, "read_proxy_status", return_value={}):
            ov5 = gw_diag.get_bypass_route_overview()
        self.assertEqual(len(ov5["main_routes"]), 100)

    # ------------------------------------------------------------------ web_system health
    def test_get_cgroup_memory_budget(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            cg = td / "system.slice"
            cg.mkdir()
            u1 = cg / "appliance-web.service"
            u1.mkdir()
            (u1 / "memory.current").write_text("1048576\n", encoding="utf-8")
            (u1 / "memory.max").write_text("67108864\n", encoding="utf-8")
            (u1 / "memory.events").write_text("high 3\nlow 0\noom 1\noom_kill 2\n", encoding="utf-8")
            u2 = cg / "sing-box.service"
            u2.mkdir()
            (u2 / "memory.current").write_text("20971520\n", encoding="utf-8")
            (u2 / "memory.max").write_text("max\n", encoding="utf-8")
            (u2 / "memory.events").write_text("oom_kill 0\n", encoding="utf-8")
            meminfo = td / "meminfo"
            meminfo.write_text("MemTotal:       16384000 kB\nMemFree:        1000 kB\nMemAvailable:  8192000 kB\n",
                               encoding="utf-8")
            fake_sv = mock.Mock(f_frsize=4096, f_bsize=4096, f_blocks=1000000, f_bavail=600000, f_bfree=700000)
            with mock.patch.object(web_system, "CGROUP_SLICE_DIR", cg), \
                 mock.patch.object(web_system, "PROC_MEMINFO_FILE", meminfo), \
                 mock.patch.object(os, "statvfs", return_value=fake_sv):
                b = web_system.get_cgroup_memory_budget()
            host = b["host"]
            self.assertEqual(host["total_bytes"], 16384000 * 1024)
            self.assertEqual(host["available_bytes"], 8192000 * 1024)
            self.assertEqual(host["used_bytes"], (16384000 - 8192000) * 1024)
            self.assertEqual(host["used_pct"], 50.0)
            self.assertEqual(len(b["tmpfs"]), 2)
            self.assertEqual(b["tmpfs"][0]["path"], "/run/vm")
            self.assertEqual(b["tmpfs"][0]["total_bytes"], 1000000 * 4096)
            self.assertEqual(b["tmpfs"][0]["free_bytes"], 600000 * 4096)
            svc = {s["unit"]: s for s in b["services"]}
            aw = svc["appliance-web.service"]
            self.assertTrue(aw["active"])
            self.assertEqual(aw["current_bytes"], 1048576)
            self.assertEqual(aw["max_bytes"], 67108864)
            self.assertEqual(aw["pct"], 1.6)
            self.assertEqual(aw["oom"], 1)
            self.assertEqual(aw["oom_kill"], 2)
            sb = svc["sing-box.service"]
            self.assertTrue(sb["active"])
            self.assertIsNone(sb["max_bytes"])
            self.assertIsNone(sb["pct"])
            # units without a cgroup directory degrade to inactive zeros
            bird = svc["bird.service"]
            self.assertFalse(bird["active"])
            self.assertEqual(bird["current_bytes"], 0)
            self.assertEqual(bird["pct"], None)
            self.assertEqual(len(b["services"]), 6)

    def test_get_runtime_degradations_all_blocks(self):
        prof = self._profile()
        prof["simple_routing"]["enabled"] = True
        # mid/late group matching zero nodes (no `final` rescue) -> empty-group warn;
        # the stock first 'auto' group is exempt (compile-time fallback semantics).
        prof["urltest_groups"].append({
            "tag": "extra-grp", "match_mode": "manual", "pattern": "", "exclude": "",
            "manual_nodes": [], "mode": "http", "url": "https://www.gstatic.com/generate_204",
            "interval": "5m", "tolerance": 50, "final": "",
        })
        with tempfile.TemporaryDirectory() as td:
            bird_conf = Path(td) / "bird.conf"
            bird_conf.write_text("", encoding="utf-8")
            mem_budget = {
                "host": {"total_bytes": 16 * 1024 ** 3, "available_bytes": 100 * 1024 * 1024,
                         "used_bytes": 0, "used_pct": 0.0},
                "tmpfs": [],
                "services": [
                    {"unit": "sing-box.service", "active": True, "current_bytes": 90,
                     "max_bytes": 100, "pct": 90.0, "oom": 0, "oom_kill": 3},
                    {"unit": "bird.service", "active": False, "current_bytes": 0,
                     "max_bytes": None, "pct": None, "oom": 0, "oom_kill": 0},
                ],
            }
            with mock.patch.object(pm_boot, "get_preload_status",
                                   return_value={"tier2": "none", "bins": [], "images": [],
                                                 "warnings": ["Tier 2 cache.tar.gz skipped: corrupt"]}), \
                 mock.patch.object(metrics_logs_mgr, "read_boot_status",
                                   return_value={"status": "degraded", "degraded": True, "message": "USB slow"}), \
                 mock.patch.object(metrics_logs_mgr, "read_bird_status",
                                   return_value={"available": True, "state": "stopped", "prefixes_exported": 0}), \
                 mock.patch.object(metrics_logs_mgr, "read_proxy_status",
                                   return_value={"active_engine": "none", "running": False,
                                                 "sing_box_installed": True, "mirage_rs_installed": False,
                                                 "bpffs_mounted": True, "sb_ebpf_ready": True}), \
                 mock.patch.object(persistence_mgr, "load_autostart",
                                   return_value={"vms": [], "wg_clients": [], "proxy_engine": "sing-box"}), \
                 mock.patch.object(gw_profile, "load_gateway_profile", return_value=prof), \
                 mock.patch.object(ota_mgr, "get_ota_status",
                                   return_value={"signature_enforced": False, "pubkey_count": 0}), \
                 mock.patch.object(web_system, "BIRD_CONF_FILE", bird_conf), \
                 mock.patch.object(web_system, "get_cgroup_memory_budget", return_value=mem_budget):
                degs = web_system.get_runtime_degradations()
            by_id = {}
            for d in degs:
                by_id.setdefault(d["id"], []).append(d)
            self.assertIn("preload-warn-1", by_id)
            self.assertEqual(by_id["preload-warn-1"][0]["severity"], "warn")
            self.assertEqual(by_id["preload-warn-1"][0]["tab"], "system")
            self.assertEqual(by_id["preload-warn-1"][0]["subtab"], "sys-backup")
            self.assertEqual(by_id["boot-degraded"][0]["severity"], "err")
            self.assertEqual(by_id["boot-degraded"][0]["tab"], "system")
            bird_d = by_id["bird-not-established"][0]
            self.assertEqual(bird_d["severity"], "warn")
            self.assertEqual((bird_d["tab"], bird_d["subtab"]), ("gateway", "gw-bird"))
            proxy_d = by_id["proxy-not-running"][0]
            self.assertEqual(proxy_d["severity"], "err")
            self.assertEqual((proxy_d["tab"], proxy_d["subtab"]), ("gateway", "gw-proxy"))
            self.assertIn("ota-sig-not-enforced", by_id)
            self.assertEqual(by_id["ota-sig-not-enforced"][0]["severity"], "info")
            self.assertEqual(by_id["ota-sig-not-enforced"][0]["subtab"], "sys-ota")
            # empty urltest group (gateway/gw-simple); first 'auto' group exempt
            self.assertNotIn("urltest-empty-auto", by_id)
            empty_grp = [d for d in by_id.get("urltest-empty-extra-grp", []) if d["subtab"] == "gw-simple"]
            self.assertTrue(empty_grp)
            self.assertEqual(empty_grp[0]["severity"], "warn")
            # memory: oom_kill err + pct>=85 warn + low available warn, all overview tab
            oom_d = by_id["oom-kill-sing-box.service"][0]
            self.assertEqual(oom_d["severity"], "err")
            self.assertEqual(oom_d["tab"], "overview")
            pct_d = by_id["mem-high-sing-box.service"][0]
            self.assertEqual(pct_d["severity"], "warn")
            self.assertEqual(pct_d["tab"], "overview")
            self.assertIn("mem-low", by_id)
            self.assertEqual(by_id["mem-low"][0]["severity"], "warn")
            for d in degs:
                self.assertIn(d["severity"], ("err", "warn", "info"))
                self.assertIn("tab", d)
                self.assertIn("subtab", d)

    def test_get_runtime_degradations_clean_and_failing_block_isolation(self):
        # clean fleet -> empty list
        prof = self._profile()
        healthy_budget = {
            "host": {"total_bytes": 16 * 1024 ** 3, "available_bytes": 8 * 1024 ** 3,
                     "used_bytes": 0, "used_pct": 0.0},
            "tmpfs": [],
            "services": [
                {"unit": "appliance-web.service", "active": True, "current_bytes": 10,
                 "max_bytes": 1000, "pct": 1.0, "oom": 0, "oom_kill": 0},
            ],
        }
        with tempfile.TemporaryDirectory() as td:
            bird_conf = Path(td) / "bird.conf"
            bird_conf.write_text("", encoding="utf-8")
            with mock.patch.object(pm_boot, "get_preload_status",
                                   return_value={"tier2": "ok", "bins": [], "images": [], "warnings": []}), \
                 mock.patch.object(metrics_logs_mgr, "read_boot_status",
                                   return_value={"status": "ok", "degraded": False, "message": ""}), \
                 mock.patch.object(metrics_logs_mgr, "read_bird_status",
                                   return_value={"available": True, "state": "established", "prefixes_exported": 9}), \
                 mock.patch.object(metrics_logs_mgr, "read_proxy_status",
                                   return_value={"active_engine": "sing-box", "running": True,
                                                 "bpffs_mounted": True, "sb_ebpf_ready": True}), \
                 mock.patch.object(persistence_mgr, "load_autostart",
                                   return_value={"vms": [], "wg_clients": [], "proxy_engine": "sing-box"}), \
                 mock.patch.object(gw_profile, "load_gateway_profile", return_value=prof), \
                 mock.patch.object(ota_mgr, "get_ota_status",
                                   return_value={"signature_enforced": True, "pubkey_count": 1}), \
                 mock.patch.object(web_system, "BIRD_CONF_FILE", bird_conf), \
                 mock.patch.object(web_system, "get_cgroup_memory_budget", return_value=healthy_budget):
                degs = web_system.get_runtime_degradations()
            self.assertEqual(degs, [])
        # a single exploding collector must not block the rest
        with mock.patch.object(pm_boot, "get_preload_status", side_effect=RuntimeError("boom")), \
             mock.patch.object(metrics_logs_mgr, "read_boot_status",
                               return_value={"degraded": True, "message": "x"}), \
             mock.patch.object(metrics_logs_mgr, "read_bird_status", return_value={}), \
             mock.patch.object(metrics_logs_mgr, "read_proxy_status", return_value={"active_engine": "none", "running": False}), \
             mock.patch.object(persistence_mgr, "load_autostart", return_value={"proxy_engine": ""}), \
             mock.patch.object(gw_profile, "load_gateway_profile", side_effect=RuntimeError("nope")), \
             mock.patch.object(ota_mgr, "get_ota_status", return_value={"signature_enforced": True}), \
             mock.patch.object(web_system, "BIRD_CONF_FILE", Path("/nonexistent-bird.conf")), \
             mock.patch.object(web_system, "get_cgroup_memory_budget", side_effect=RuntimeError("nope")):
            degs = web_system.get_runtime_degradations()
        ids = {d["id"] for d in degs}
        self.assertIn("boot-degraded", ids)
        self.assertNotIn("preload-warn-1", ids)

    def test_get_system_health_cache_and_invalidate(self):
        calls = {"deg": 0, "mb": 0}

        def fake_deg():
            calls["deg"] += 1
            return [{"id": "x", "severity": "warn"}]

        def fake_mb():
            calls["mb"] += 1
            return {"host": {}, "tmpfs": [], "services": []}

        web_system.invalidate_status_cache()
        with mock.patch.object(web_system, "get_runtime_degradations", fake_deg), \
             mock.patch.object(web_system, "get_cgroup_memory_budget", fake_mb):
            h1 = web_system.get_system_health()
            self.assertEqual(set(h1.keys()), {"degradations", "memory_budget", "ts"})
            self.assertIsInstance(h1["ts"], int)
            h2 = web_system.get_system_health()
            self.assertEqual((calls["deg"], calls["mb"]), (1, 1))  # cached within TTL
            self.assertEqual(h2, h1)
            h3 = web_system.get_system_health(force_refresh=True)
            self.assertEqual((calls["deg"], calls["mb"]), (2, 2))  # force bypasses cache
            web_system.invalidate_status_cache()
            web_system.get_system_health()
            self.assertEqual((calls["deg"], calls["mb"]), (3, 3))  # invalidation clears health cache
            # returned payload is a deep copy (mutation cannot poison the cache)
            h3["degradations"].append({"id": "poison"})
            h4 = web_system.get_system_health()
            self.assertEqual(len(h4["degradations"]), 1)

    # ------------------------------------------------------------------ HTTP API matrix
    def _http_req(self, port, method, path, headers=None, body=None):
        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            h = dict(headers or {})
            data = None
            if body is not None:
                data = json.dumps(body).encode() if not isinstance(body, bytes) else body
                h.setdefault("Content-Length", str(len(data)))
                if not isinstance(body, bytes):
                    h.setdefault("Content-Type", "application/json")
            conn.request(method, path, body=data, headers=h)
            r = conn.getresponse()
            payload = json.loads(r.read().decode()) if r.getheader("Content-Type", "").startswith("application/json") else None
            return r.status, payload
        finally:
            conn.close()

    def test_diag_api_auth_matrix_and_payloads(self):
        import threading
        web = _load_appliance_web()
        get_routes = (
            "/api/system/health",
            "/api/proxy/connections",
            "/api/proxy/devices",
            "/api/proxy/rulesets",
            "/api/gateway/routes-overview",
        )
        post_routes = (
            "/api/proxy/connections/close",
            "/api/proxy/devices/alias",
            "/api/proxy/routing/trace",
            "/api/proxy/rulesets/sync",
            "/api/proxy/select",
        )
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            marker = td / "initialized"
            store = td / "run" / "sessions.json"
            httpd = web.ReusableThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(0))
            port = httpd.server_address[1]
            th = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            th.start()
            saved = (web.INIT_MARKER, web_auth.SESSION_STORE, dict(web_auth.SESSIONS))
            try:
                web.INIT_MARKER = marker
                web_auth.SESSION_STORE = store
                web_auth.SESSIONS.clear()

                # --- unauthenticated: every new route must be rejected (401) ---
                marker.write_text("1")
                for p in get_routes:
                    st, _ = self._http_req(port, "GET", p)
                    self.assertEqual(st, 401, f"unauth GET {p}")
                for p in post_routes:
                    st, _ = self._http_req(port, "POST", p, body=b"")
                    self.assertEqual(st, 401, f"unauth POST {p}")

                tok = web.create_session()
                cookie = {"Cookie": f"appliance_sid={tok}"}

                # --- authenticated: all routes return 200 JSON through mocks ---
                with mock.patch.object(web_system, "get_system_health",
                                       return_value={"degradations": [], "memory_budget": {}, "ts": 7}) as m_health, \
                     mock.patch.object(gw_telemetry, "get_live_connections",
                                       return_value={"connections": []}) as m_conns, \
                     mock.patch.object(gw_telemetry, "list_lan_devices",
                                       return_value={"devices": []}) as m_devices, \
                     mock.patch.object(gw_diag, "get_ruleset_cache_status",
                                       return_value={"dynamic_dir": "/x"}) as m_rulesets, \
                     mock.patch.object(gw_diag, "get_bypass_route_overview",
                                       return_value={"tproxy_ready": True}), \
                     mock.patch.object(gw_telemetry, "close_connections",
                                       return_value={"ok": True, "closed": 0}) as m_close, \
                     mock.patch.object(gw_telemetry, "save_device_alias",
                                       return_value={"aliases": {}}) as m_alias, \
                     mock.patch.object(gw_diag, "trace_routing_target",
                                       return_value={"target": "example.com", "kind": "domain"}) as m_trace, \
                     mock.patch.object(gw_diag, "refresh_ruleset_cache",
                                       return_value={"sync_result": {"ok": True}}) as m_sync, \
                     mock.patch.object(gw_telemetry, "select_proxy_node",
                                       return_value={"ok": True}) as m_select:
                    st, payload = self._http_req(port, "GET", "/api/system/health?force=1", cookie)
                    self.assertEqual(st, 200)
                    self.assertIn("degradations", payload)
                    m_health.assert_called_with(force_refresh=True)
                    st, _ = self._http_req(port, "GET", "/api/system/health", cookie)
                    self.assertEqual(st, 200)
                    m_health.assert_called_with(force_refresh=False)

                    st, payload = self._http_req(
                        port, "GET",
                        "/api/proxy/connections?q=chat&outbound=n-us&source_ip=192.168.1.5&limit=5&engine=sing-box",
                        cookie)
                    self.assertEqual(st, 200)
                    m_conns.assert_called_with(engine="sing-box", q="chat", outbound="n-us",
                                               source_ip="192.168.1.5", limit=5)

                    st, _ = self._http_req(port, "GET", "/api/proxy/devices?engine=sing-box", cookie)
                    self.assertEqual(st, 200)
                    m_devices.assert_called_with(engine="sing-box")

                    st, payload = self._http_req(port, "GET", "/api/proxy/rulesets?engine=sing-box", cookie)
                    self.assertEqual(st, 200)
                    self.assertEqual(payload, {"dynamic_dir": "/x"})
                    m_rulesets.assert_called_with(engine="sing-box")

                    st, payload = self._http_req(port, "GET", "/api/gateway/routes-overview", cookie)
                    self.assertEqual(st, 200)
                    self.assertTrue(payload["tproxy_ready"])

                    st, payload = self._http_req(port, "POST", "/api/proxy/connections/close",
                                                 cookie, body={"id": "c1", "group_tag": "auto",
                                                               "source_ip": "192.168.1.5",
                                                               "all": False, "engine": "sing-box"})
                    self.assertEqual(st, 200)
                    m_close.assert_called_with(conn_id="c1", group_tag="auto", source_ip="192.168.1.5",
                                               close_all=False, engine="sing-box")

                    st, _ = self._http_req(port, "POST", "/api/proxy/devices/alias",
                                           cookie, body={"key": "192.168.1.5", "alias": "TV", "note": "living room"})
                    self.assertEqual(st, 200)
                    m_alias.assert_called_with(key="192.168.1.5", alias="TV", note="living room")

                    st, payload = self._http_req(port, "POST", "/api/proxy/routing/trace",
                                                 cookie, body={"target": "example.com",
                                                               "source_ip": "192.168.1.5", "engine": ""})
                    self.assertEqual(st, 200)
                    self.assertEqual(payload["kind"], "domain")
                    m_trace.assert_called_with(target="example.com", source_ip="192.168.1.5", engine="")

                    st, _ = self._http_req(port, "POST", "/api/proxy/rulesets/sync",
                                           cookie, body={"engine": "sing-box"})
                    self.assertEqual(st, 200)
                    m_sync.assert_called_with(engine="sing-box")

                    st, _ = self._http_req(port, "POST", "/api/proxy/select",
                                           cookie, body={"group": "proxy", "node": "n-hk",
                                                         "engine": "", "close_conns": True})
                    self.assertEqual(st, 200)
                    m_select.assert_called_with(group_tag="proxy", node_tag="n-hk", engine="",
                                                close_conns=True)
                    # close_conns omitted -> defaults to False
                    st, _ = self._http_req(port, "POST", "/api/proxy/select",
                                           cookie, body={"group": "proxy", "node": "n-us"})
                    self.assertEqual(st, 200)
                    m_select.assert_called_with(group_tag="proxy", node_tag="n-us", engine="",
                                                close_conns=False)
            finally:
                httpd.shutdown()
                th.join(timeout=5)
                httpd.server_close()
                web.INIT_MARKER, web_auth.SESSION_STORE, saved_sessions = saved
                web_auth.SESSIONS.clear()
                web_auth.SESSIONS.update(saved_sessions)

    def test_diag_routes_source_scan(self):
        src = (SBIN_DIR / "appliance-web").read_text(encoding="utf-8")
        self.assertIn("import gw_diag", src)
        for route in ("/api/system/health", "/api/proxy/connections", "/api/proxy/devices",
                      "/api/proxy/rulesets", "/api/gateway/routes-overview",
                      "/api/proxy/connections/close", "/api/proxy/devices/alias",
                      "/api/proxy/routing/trace", "/api/proxy/rulesets/sync"):
            idx = src.find(f'if path == "{route}":')
            self.assertGreater(idx, -1, route)
            block = src[idx:idx + 1400]
            self.assertIn("self._require_auth()", block, route)
            self.assertNotIn("_require_preinit_or_auth", block, route)
        self.assertIn("gw_diag.trace_routing_target", src)
        self.assertIn("gw_diag.get_ruleset_cache_status", src)
        self.assertIn("gw_diag.refresh_ruleset_cache", src)
        self.assertIn("gw_diag.get_bypass_route_overview", src)
        self.assertIn("close_conns=bool(data.get(\"close_conns\", False))", src)


class TestObservabilityAndRoutingUi(unittest.TestCase):
    """Batch 3 (Layer 4): Overview degradations/cgroup memory budget, Gateway Activity
    (trace/connections/LAN devices), Simple Routing device overrides / static DNS hosts /
    ruleset cache, Smart Select backoff/stall/close toggles, and BIRD bypass overview."""

    WEB_SHARE = REPO_ROOT / "config/includes.chroot/usr/local/share/appliance-web"

    def test_observability_and_routing_html_ids_present(self):
        html = (self.WEB_SHARE / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("\r", html, "index.html must stay pure LF")
        for hid in (
            "ovDegradationsCard", "ovDegCount", "ovDegList",
            "ovMemBudgetCard", "ovMemServicesGrid",
            "sub-gw-activity", "gwTraceCard", "gwTraceTarget", "gwTraceSource", "btnGwTrace", "gwTraceResult",
            "gwConnsCard", "gwConnSearch", "gwConnOutFilter", "gwConnSrcFilter",
            "btnGwConnPause", "btnGwConnRefresh", "btnGwConnCloseAll", "gwConnsBody",
            "gwDevicesCard", "btnGwDevRefresh", "gwDevicesBody", "modalDevAlias",
            "srDevicesCard", "srDeviceCountPill", "btnSrAddDevice", "srDevicesBody", "modalSrDevice",
            "srDnsHostsWrap", "srHostDomain", "srHostIps", "btnSrAddHost", "srDnsHostsList",
            "srRulesetsCard", "btnSrRefreshRulesets", "btnSrSyncRulesets", "srRulesetsBody",
            "ssBackoffEnabled", "ssStallTriggerEnabled", "ssCloseConnsOnSwitch",
            "gwSelCloseConns", "birdBypassCard", "btnBirdBypassRefresh", "birdBypassBody",
        ):
            self.assertIn(f'id="{hid}"', html, f"index.html missing id={hid}")
        self.assertIn('data-sub="gw-activity"', html)

    def test_observability_and_routing_js_wiring(self):
        js = read_frontend_js(self.WEB_SHARE)
        self.assertNotIn("\r", js, "frontend js must stay pure LF")
        for token in (
            "/api/system/health",
            "/api/proxy/connections",
            "/api/proxy/connections/close",
            "/api/proxy/devices",
            "/api/proxy/devices/alias",
            "/api/proxy/routing/trace",
            "/api/proxy/rulesets",
            "/api/proxy/rulesets/sync",
            "/api/gateway/routes-overview",
            '"gw-activity"',
            "device_overrides",
            "srDnsHostsDraft",
            "ssBackoffEnabled",
            "ssStallTriggerEnabled",
            "ssCloseConnsOnSwitch",
            "gwSelCloseConns",
            "close_conns",
        ):
            self.assertIn(token, js, f"frontend js missing {token}")

    def test_observability_css_and_rose_pine_palette_clean(self):
        css = (self.WEB_SHARE / "app.css").read_text(encoding="utf-8")
        self.assertNotIn("\r", css, "app.css must stay pure LF")
        for cls in (
            ".ov-deg-list", ".ov-deg-item", ".ov-mem-grid", ".ov-mem-svc",
            ".gw-trace-steps", ".gw-trace-step", ".bird-bypass-grid",
            ".sr-dns-hosts-wrap", ".sr-dns-host-row", ".ss-pool-chip.is-backoff",
        ):
            self.assertIn(cls, css, f"app.css missing {cls}")
        for legacy in ("#2563eb", "#3b82f6", "#0a0f17", "#10b981", "#ef4444", "#fca5a5"):
            self.assertNotIn(legacy, css.lower(), f"app.css leaked legacy hex {legacy}")

    def test_i18n_parity_and_zero_missing_html_js_keys(self):
        import re as _re
        i18n = (self.WEB_SHARE / "i18n.js").read_text(encoding="utf-8")
        html = (self.WEB_SHARE / "index.html").read_text(encoding="utf-8")
        js = read_frontend_js(self.WEB_SHARE)
        self.assertNotIn("\r", i18n, "i18n.js must stay pure LF")
        m_zh = _re.search(r"\bzh\s*:\s*\{", i18n)
        m_en = _re.search(r"\ben\s*:\s*\{", i18n)
        self.assertTrue(m_zh and m_en)
        a, b = sorted([m_zh.start(), m_en.start()])
        key_re = _re.compile(r"^\s*[\"']?([A-Za-z0-9_]+)[\"']?\s*:", _re.M)
        k_first = set(key_re.findall(i18n[a:b])) - {"en", "zh"}
        k_second = set(key_re.findall(i18n[b:])) - {"en", "zh"}
        self.assertEqual(k_first ^ k_second, set(), "i18n EN/ZH parity broken")
        used = set(_re.findall(r'data-i18n(?:-placeholder|-title)?="([a-zA-Z0-9_]+)"', html))
        used |= set(_re.findall(r"""\bt\(\s*["']([a-zA-Z0-9_]+)["']\s*\)""", js))
        used |= {"gw_conns_empty", "gw_conns_engine_stopped"}
        self.assertEqual(sorted(used - k_first), [], "Missing EN keys referenced in HTML/JS")
        self.assertEqual(sorted(used - k_second), [], "Missing ZH keys referenced in HTML/JS")


class TestLogsPolicyAndDegradationI18n(unittest.TestCase):
    """Batch A: degradation i18n key payloads, the volatile-journald / per-service
    LogNamespace policy manager (logs_policy_mgr), namespace/since log query
    filters, and the authenticated log policy/maintenance HTTP API routes."""

    # ---------------------------------------------------------------- helpers
    @staticmethod
    def _profile():
        prof = sb_profile.default_gateway_profile("sing-box")
        prof["nodes"] = [
            {"tag": "n-hk", "name": "HK 01", "enabled": True, "in_urltest": True,
             "type": "shadowsocks", "server": "10.10.0.1", "server_port": 8388,
             "method": "aes-256-gcm", "password": "s"},
        ]
        prof["urltest_groups"].append({
            "tag": "extra-grp", "match_mode": "manual", "pattern": "", "exclude": "",
            "manual_nodes": [], "mode": "http", "url": "https://www.gstatic.com/generate_204",
            "interval": "5m", "tolerance": 50, "final": "",
        })
        return sb_profile.normalize_gateway_profile(prof)

    @staticmethod
    def _http_req(port, method, path, headers=None, body=None):
        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            h = dict(headers or {})
            data = None
            if body is not None:
                data = json.dumps(body).encode() if not isinstance(body, bytes) else body
                h.setdefault("Content-Length", str(len(data)))
                if not isinstance(body, bytes):
                    h.setdefault("Content-Type", "application/json")
            conn.request(method, path, body=data, headers=h)
            r = conn.getresponse()
            payload = json.loads(r.read().decode()) if r.getheader("Content-Type", "").startswith("application/json") else None
            return r.status, payload
        finally:
            conn.close()

    # ------------------------------------------------- degradation i18n payloads
    def test_runtime_degradations_carry_i18n_keys_and_params(self):
        prof = self._profile()
        mem_budget = {
            "host": {"total_bytes": 16 * 1024 ** 3, "available_bytes": 100 * 1024 * 1024,
                     "used_bytes": 0, "used_pct": 0.0},
            "tmpfs": [],
            "services": [
                {"unit": "sing-box.service", "active": True, "current_bytes": 90,
                 "max_bytes": 100, "pct": 90.0, "oom": 0, "oom_kill": 3},
            ],
        }
        with tempfile.TemporaryDirectory() as td:
            bird_conf = Path(td) / "bird.conf"
            bird_conf.write_text("", encoding="utf-8")
            with mock.patch.object(pm_boot, "get_preload_status",
                                   return_value={"tier2": "none", "bins": [], "images": [],
                                                 "warnings": ["Tier 2 cache.tar.gz skipped: corrupt"]}), \
                 mock.patch.object(metrics_logs_mgr, "read_boot_status",
                                   return_value={"status": "degraded", "degraded": True, "message": "USB slow"}), \
                 mock.patch.object(metrics_logs_mgr, "read_bird_status",
                                   return_value={"available": True, "state": "stopped", "prefixes_exported": 0}), \
                 mock.patch.object(metrics_logs_mgr, "read_proxy_status",
                                   return_value={"active_engine": "none", "running": False,
                                                 "bpffs_mounted": True, "sb_ebpf_ready": True}), \
                 mock.patch.object(persistence_mgr, "load_autostart",
                                   return_value={"vms": [], "wg_clients": [], "proxy_engine": "sing-box"}), \
                 mock.patch.object(gw_profile, "load_gateway_profile", return_value=prof), \
                 mock.patch.object(ota_mgr, "get_ota_status",
                                   return_value={"signature_enforced": False, "pubkey_count": 0}), \
                 mock.patch.object(web_system, "BIRD_CONF_FILE", bird_conf), \
                 mock.patch.object(web_system, "get_cgroup_memory_budget", return_value=mem_budget):
                degs = web_system.get_runtime_degradations()
        by_id = {}
        for d in degs:
            by_id.setdefault(d["id"], []).append(d)
        self.assertTrue(degs)
        for d in degs:
            # legacy fields stay for backward compatibility
            self.assertIsInstance(d.get("title"), str)
            self.assertTrue(d["title"], d["id"])
            self.assertIsInstance(d.get("detail"), str)
            self.assertTrue(d["detail"], d["id"])
            # new i18n triplet is always present and well-formed
            self.assertIsInstance(d.get("title_key"), str)
            self.assertTrue(d["title_key"], d["id"])
            self.assertIsInstance(d.get("detail_key"), str)
            self.assertTrue(d["detail_key"], d["id"])
            self.assertIsInstance(d.get("params"), dict)
        # per-collector key mappings
        pw = by_id["preload-warn-1"][0]
        self.assertEqual((pw["title_key"], pw["detail_key"]), ("ov_deg_preload_title", "ov_deg_preload_detail"))
        self.assertEqual(pw["params"], {"message": "Tier 2 cache.tar.gz skipped: corrupt"})
        bd = by_id["boot-degraded"][0]
        self.assertEqual((bd["title_key"], bd["detail_key"]), ("ov_deg_boot_title", "ov_deg_boot_detail"))
        self.assertEqual(bd["params"], {"message": "USB slow"})
        br = by_id["bird-not-established"][0]
        self.assertEqual((br["title_key"], br["detail_key"]), ("ov_deg_bird_title", "ov_deg_bird_detail"))
        self.assertEqual(br["params"], {"state": "stopped", "prefixes": 0})
        pr = by_id["proxy-not-running"][0]
        self.assertEqual(pr["title_key"], "ov_deg_proxy_down_title")
        self.assertEqual(pr["detail_key"], "ov_deg_proxy_down_autostart_detail")
        self.assertEqual(pr["params"], {"engine": "sing-box"})
        ut = by_id["urltest-empty-extra-grp"][0]
        self.assertEqual((ut["title_key"], ut["detail_key"]),
                         ("ov_deg_urltest_empty_title", "ov_deg_urltest_empty_detail"))
        self.assertEqual(ut["params"], {"group": "extra-grp", "mode": "manual"})
        ota = by_id["ota-sig-not-enforced"][0]
        self.assertEqual((ota["title_key"], ota["detail_key"]),
                         ("ov_deg_ota_unsigned_title", "ov_deg_ota_unsigned_detail"))
        self.assertEqual(ota["params"], {})
        oom = by_id["oom-kill-sing-box.service"][0]
        self.assertEqual((oom["title_key"], oom["detail_key"]), ("ov_deg_oom_title", "ov_deg_oom_detail"))
        self.assertEqual(oom["params"], {"unit": "sing-box.service", "oom_kill": 3, "oom": 0})
        mh = by_id["mem-high-sing-box.service"][0]
        self.assertEqual((mh["title_key"], mh["detail_key"]),
                         ("ov_deg_mem_high_title", "ov_deg_mem_high_detail"))
        self.assertEqual(mh["params"], {"unit": "sing-box.service", "pct": 90.0})
        ml = by_id["mem-low"][0]
        self.assertEqual((ml["title_key"], ml["detail_key"]),
                         ("ov_deg_mem_low_title", "ov_deg_mem_low_detail"))
        self.assertEqual(ml["params"], {"avail_mb": 100.0})

    def test_boot_degraded_generic_key_when_message_empty(self):
        prof = self._profile()
        prof["urltest_groups"] = []
        healthy_budget = {
            "host": {"total_bytes": 16 * 1024 ** 3, "available_bytes": 8 * 1024 ** 3,
                     "used_bytes": 0, "used_pct": 0.0},
            "tmpfs": [],
            "services": [],
        }
        with tempfile.TemporaryDirectory() as td:
            bird_conf = Path(td) / "bird.conf"
            bird_conf.write_text("", encoding="utf-8")
            with mock.patch.object(pm_boot, "get_preload_status",
                                   return_value={"warnings": []}), \
                 mock.patch.object(metrics_logs_mgr, "read_boot_status",
                                   return_value={"status": "", "message": "", "degraded": True}), \
                 mock.patch.object(metrics_logs_mgr, "read_bird_status",
                                   return_value={"available": True, "state": "established", "prefixes_exported": 9}), \
                 mock.patch.object(metrics_logs_mgr, "read_proxy_status",
                                   return_value={"active_engine": "none", "running": False}), \
                 mock.patch.object(persistence_mgr, "load_autostart", return_value={"proxy_engine": ""}), \
                 mock.patch.object(gw_profile, "load_gateway_profile", return_value=prof), \
                 mock.patch.object(ota_mgr, "get_ota_status",
                                   return_value={"signature_enforced": True, "pubkey_count": 1}), \
                 mock.patch.object(web_system, "BIRD_CONF_FILE", bird_conf), \
                 mock.patch.object(web_system, "get_cgroup_memory_budget", return_value=healthy_budget):
                degs = web_system.get_runtime_degradations()
        ids = {d["id"]: d for d in degs}
        self.assertEqual(set(ids), {"boot-degraded"})
        bd = ids["boot-degraded"]
        self.assertEqual(bd["title_key"], "ov_deg_boot_title")
        self.assertEqual(bd["detail_key"], "ov_deg_boot_detail_generic")
        self.assertEqual(bd["params"], {})
        self.assertEqual(bd["detail"], "boot hydration reported degraded state")

    # ------------------------------------------------- logs_policy_mgr: validation
    def test_default_log_policy_and_validation_boundaries(self):
        mgr = logs_policy_mgr
        pol = mgr.default_log_policy()
        self.assertEqual(pol["schema_version"], 1)
        self.assertEqual(pol["global"]["max_size_mb"], 24)
        self.assertEqual(pol["global"]["shard_size_mb"], 4)
        self.assertEqual(pol["global"]["max_shards"], 16)
        self.assertEqual(pol["global"]["max_level"], "info")
        self.assertTrue(pol["global"]["compress"])
        self.assertEqual(pol["services"], {})
        # defaults round-trip through validation untouched
        self.assertEqual(mgr.validate_log_policy(pol), pol)
        # managed registry shape
        self.assertEqual(list(mgr.MANAGED_LOG_SERVICES)[0], "sing-box")
        self.assertEqual(len(mgr.MANAGED_LOG_SERVICES), 9)
        for key, spec in mgr.MANAGED_LOG_SERVICES.items():
            self.assertTrue(spec["unit"].endswith(".service"))
            self.assertTrue(spec["namespace"].startswith("app-"))
            self.assertEqual(len(spec["defaults"]), 3)
        # happy path with one enabled service: omitted fields fall back to service defaults
        raw = {
            "global": {"max_size_mb": 32, "shard_size_mb": 4, "max_shards": 16,
                       "rotate_interval": "1day", "retention": "7day", "max_level": "warning",
                       "compress": False},
            "services": {"sing-box": {"enabled": True}},
        }
        ok = mgr.validate_log_policy(raw)
        rule = ok["services"]["sing-box"]
        self.assertTrue(rule["enabled"])
        self.assertEqual((rule["max_size_mb"], rule["shard_size_mb"], rule["max_shards"]), (16, 2, 8))
        self.assertEqual(rule["rotate_interval"], "")
        self.assertEqual(rule["retention"], "")
        self.assertEqual(rule["max_level"], "info")
        self.assertTrue(rule["compress"])
        # RAM cap: exactly 256 MB passes, 320 MB rejected
        mgr.validate_log_policy({"global": {"max_size_mb": 128},
                                 "services": {"sing-box": {"enabled": True, "max_size_mb": 64},
                                              "mirage-rs": {"enabled": True, "max_size_mb": 64}}})
        with self.assertRaises(ValueError):
            mgr.validate_log_policy({"global": {"max_size_mb": 128},
                                     "services": {"sing-box": {"enabled": True, "max_size_mb": 64},
                                                  "mirage-rs": {"enabled": True, "max_size_mb": 64},
                                                  "appliance-web": {"enabled": True, "max_size_mb": 64}}})
        # disabled services do not count against the cap
        mgr.validate_log_policy({"global": {"max_size_mb": 128},
                                 "services": {k: {"enabled": False, "max_size_mb": 64}
                                              for k in ("sing-box", "mirage-rs", "appliance-web")}})
        # shard > max rejected (global + service level)
        with self.assertRaises(ValueError):
            mgr.validate_log_policy({"global": {"max_size_mb": 4, "shard_size_mb": 8}})
        with self.assertRaises(ValueError):
            mgr.validate_log_policy({"services": {"bird": {"enabled": True, "max_size_mb": 2,
                                                           "shard_size_mb": 4}}})
        # unknown service / enum / range violations
        with self.assertRaises(ValueError):
            mgr.validate_log_policy({"services": {"nginx": {"enabled": True}}})
        for bad in ({"rotate_interval": "2h"}, {"retention": "1month"}, {"max_level": "trace"},
                    {"max_size_mb": 3}, {"max_size_mb": 129}, {"shard_size_mb": 33},
                    {"max_shards": 1}, {"max_shards": 101}, {"compress": "yes"},
                    {"max_size_mb": "24"}, {"max_size_mb": True}):
            with self.assertRaises(ValueError, msg=repr(bad)):
                mgr.validate_log_policy({"global": bad})
        for bad in ({"max_size_mb": 65}, {"max_size_mb": 1}, {"max_shards": 51}, {"max_shards": 1},
                    {"rotate_interval": "30m"}, {"retention": "30day"}, {"max_level": "panic"},
                    {"shard_size_mb": 17}):
            with self.assertRaises(ValueError, msg=repr(bad)):
                mgr.validate_log_policy({"services": {"ssh": {"enabled": True, **bad}}})
        # structural rejections
        with self.assertRaises(ValueError):
            mgr.validate_log_policy([])
        with self.assertRaises(ValueError):
            mgr.validate_log_policy({"global": "x"})
        with self.assertRaises(ValueError):
            mgr.validate_log_policy({"services": []})
        with self.assertRaises(ValueError):
            mgr.validate_log_policy({"services": {"ssh": "x"}})

    def test_load_log_policy_falls_back_on_missing_or_corrupt(self):
        with tempfile.TemporaryDirectory() as td:
            pf = Path(td) / "log-policy.json"
            with mock.patch.object(logs_policy_mgr, "LOG_POLICY_FILE", pf):
                self.assertEqual(logs_policy_mgr.load_log_policy(), logs_policy_mgr.default_log_policy())
                pf.write_text("{not json", encoding="utf-8")
                self.assertEqual(logs_policy_mgr.load_log_policy(), logs_policy_mgr.default_log_policy())
                pf.write_text(json.dumps({"global": {"max_size_mb": 999}, "services": {}}), encoding="utf-8")
                self.assertEqual(logs_policy_mgr.load_log_policy(), logs_policy_mgr.default_log_policy())
                good = logs_policy_mgr.validate_log_policy({"services": {"ssh": {"enabled": True}}})
                pf.write_text(json.dumps(good), encoding="utf-8")
                loaded = logs_policy_mgr.load_log_policy()
                self.assertTrue(loaded["services"]["ssh"]["enabled"])

    # ------------------------------------------------- logs_policy_mgr: rendering
    def test_render_journald_conf_always_volatile(self):
        txt = logs_policy_mgr.render_journald_conf(
            {"max_size_mb": 16, "shard_size_mb": 2, "max_shards": 8,
             "rotate_interval": "", "retention": "1day", "max_level": "err", "compress": False})
        self.assertIn("[Journal]", txt)
        self.assertIn("Storage=volatile", txt)
        self.assertIn("RuntimeMaxUse=16M", txt)
        self.assertIn("RuntimeMaxFileSize=2M", txt)
        self.assertIn("RuntimeMaxFiles=8", txt)
        self.assertIn("MaxFileSec=0", txt)
        self.assertIn("MaxRetentionSec=1day", txt)
        self.assertIn("MaxLevelStore=err", txt)
        self.assertIn("Compress=no", txt)
        txt2 = logs_policy_mgr.render_journald_conf({"max_size_mb": 4}, comment="hello")
        self.assertTrue(txt2.startswith("# hello\n"))
        self.assertIn("Storage=volatile", txt2)
        self.assertIn("Compress=yes", txt2)
        self.assertIn("MaxFileSec=0", txt2)

    # ------------------------------------------------- logs_policy_mgr: files
    def test_apply_log_policy_files_only_create_and_cleanup(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            etc_systemd = root / "etc" / "systemd"
            unit_dir = etc_systemd / "system"
            with mock.patch.object(logs_policy_mgr, "ETC_SYSTEMD_DIR", etc_systemd), \
                 mock.patch.object(logs_policy_mgr, "SYSTEMD_UNIT_DIR", unit_dir), \
                 mock.patch.object(logs_policy_mgr, "JOURNALD_VOLATILE_CONF", root / "volatile.conf"):
                policy = logs_policy_mgr.validate_log_policy({
                    "global": {"max_size_mb": 24},
                    "services": {"sing-box": {"enabled": True}, "ssh": {"enabled": False}},
                })
                res = logs_policy_mgr.apply_log_policy_files_only(policy)
                # global volatile conf is always materialized
                gconf = root / "volatile.conf"
                self.assertTrue(gconf.is_file())
                self.assertIn("Storage=volatile", gconf.read_text(encoding="utf-8"))
                self.assertIn(str(gconf), res["written"])
                # enabled service: instance conf + LogNamespace drop-in
                ns_conf = etc_systemd / "journald@app-sing-box.conf"
                dropin = unit_dir / "sing-box.service.d" / "90-appliance-log-policy.conf"
                self.assertTrue(ns_conf.is_file())
                self.assertIn("Storage=volatile", ns_conf.read_text(encoding="utf-8"))
                self.assertEqual(dropin.read_text(encoding="utf-8"),
                                 "[Service]\nLogNamespace=app-sing-box\n")
                # stale files of a disabled service are cleaned, foreign drop-ins survive
                stale_ns = etc_systemd / "journald@app-ssh.conf"
                stale_d = unit_dir / "ssh.service.d"
                stale_d.mkdir(parents=True)
                stale_ns.write_text("stale", encoding="utf-8")
                (stale_d / "90-appliance-log-policy.conf").write_text("stale", encoding="utf-8")
                (stale_d / "oom.conf").write_text("[Service]\nOOMScoreAdjust=-500\n", encoding="utf-8")
                res2 = logs_policy_mgr.apply_log_policy_files_only(policy)
                self.assertFalse(stale_ns.exists())
                self.assertFalse((stale_d / "90-appliance-log-policy.conf").exists())
                self.assertTrue((stale_d / "oom.conf").is_file())  # non-empty dir must survive
                self.assertTrue(stale_d.is_dir())
                self.assertIn(str(stale_ns), res2["removed"])
                # flip sing-box off: drop-in removed and empty .d dir pruned
                policy["services"]["sing-box"]["enabled"] = False
                logs_policy_mgr.apply_log_policy_files_only(policy)
                self.assertFalse(ns_conf.exists())
                self.assertFalse(dropin.exists())
                self.assertFalse((unit_dir / "sing-box.service.d").exists())

    # ------------------------------------------------- logs_policy_mgr: RAM scan
    def test_scan_journal_ram_usage_buckets(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            jdir = root / "journal"
            mid = "0123456789abcdef0123456789abcdef"
            mid_file = root / "machine-id"
            mid_file.write_text(mid + "\n", encoding="utf-8")
            dflt = jdir / mid
            nsdir = jdir / f"{mid}.app-sing-box"
            other = jdir / "unrelated-dir"
            for d in (dflt, nsdir, other):
                d.mkdir(parents=True)
            (dflt / "system.journal").write_bytes(b"x" * 1000)
            (dflt / "system@aaaa.journal").write_bytes(b"x" * 2000)
            (dflt / "notes.txt").write_bytes(b"ignored")
            (nsdir / "sing-box.journal").write_bytes(b"x" * 500)
            (nsdir / "sing-box@bbbb.journal").write_bytes(b"x" * 1500)
            (other / "junk.journal").write_bytes(b"x" * 9999)
            with mock.patch.object(logs_policy_mgr, "RUN_JOURNAL_DIR", jdir), \
                 mock.patch.object(logs_policy_mgr, "MACHINE_ID_FILE", mid_file):
                usage = logs_policy_mgr.scan_journal_ram_usage()
            self.assertEqual(set(usage["by_namespace"]), {"default", "app-sing-box"})
            d = usage["by_namespace"]["default"]
            self.assertEqual(d["total_shards"], 2)
            self.assertEqual(d["active_shards"], 1)
            self.assertEqual(d["archived_shards"], 1)
            self.assertEqual(d["logical_bytes"], 3000)
            self.assertGreaterEqual(d["used_bytes"], 3000)
            self.assertGreater(d["oldest_ts"], 0)
            self.assertGreaterEqual(d["newest_ts"], d["oldest_ts"])
            n = usage["by_namespace"]["app-sing-box"]
            self.assertEqual(n["total_shards"], 2)
            self.assertEqual(n["active_shards"], 1)
            self.assertEqual(n["archived_shards"], 1)
            self.assertEqual(usage["total_shards"], 4)
            self.assertGreaterEqual(usage["total_used_bytes"], 5000)
            # missing machine-id: any <32-hex> dir maps to default, <32-hex>.<ns> to its namespace
            mid_file.unlink()
            fake = jdir / ("a" * 32)
            fake.mkdir()
            (fake / "system.journal").write_bytes(b"x" * 10)
            with mock.patch.object(logs_policy_mgr, "RUN_JOURNAL_DIR", jdir), \
                 mock.patch.object(logs_policy_mgr, "MACHINE_ID_FILE", root / "missing-machine-id"):
                usage2 = logs_policy_mgr.scan_journal_ram_usage()
            self.assertEqual(set(usage2["by_namespace"]),
                             {"default", "app-sing-box"})  # "unrelated-dir" still skipped
            self.assertEqual(usage2["by_namespace"]["default"]["total_shards"], 3)
            # empty / missing journal dir degrades to zeros
            with mock.patch.object(logs_policy_mgr, "RUN_JOURNAL_DIR", root / "nope"), \
                 mock.patch.object(logs_policy_mgr, "MACHINE_ID_FILE", root / "missing-machine-id"):
                usage3 = logs_policy_mgr.scan_journal_ram_usage()
            self.assertEqual(usage3, {"by_namespace": {}, "total_used_bytes": 0, "total_shards": 0})

    # ------------------------------------------------- logs_policy_mgr: maintenance
    def test_run_log_maintenance_builds_journalctl_commands(self):
        calls = []
        fake_sub = mock.Mock()

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, "ok", "")

        fake_sub.run.side_effect = fake_run
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with mock.patch.object(logs_policy_mgr, "subprocess", fake_sub), \
                 mock.patch.object(logs_policy_mgr, "RUN_JOURNAL_DIR", root / "no-journal"), \
                 mock.patch.object(logs_policy_mgr, "MACHINE_ID_FILE", root / "no-machine-id"), \
                 mock.patch.object(logs_policy_mgr, "get_log_storage_overview",
                                   return_value={"summary": {"storage_mode": "volatile"}}):
                res = logs_policy_mgr.run_log_maintenance("default", "rotate")
                self.assertTrue(res["ok"])
                self.assertEqual((res["target"], res["action"]), ("default", "rotate"))
                self.assertEqual(res["overview"]["summary"]["storage_mode"], "volatile")
                self.assertEqual(calls, [["journalctl", "--rotate"]])
                calls.clear()
                # specific managed namespace -> --namespace=<ns>
                res = logs_policy_mgr.run_log_maintenance("app-sing-box", "vacuum_size", 8)
                self.assertEqual(calls, [["journalctl", "--namespace=app-sing-box", "--vacuum-size=8M"]])
                calls.clear()
                logs_policy_mgr.run_log_maintenance("default", "vacuum_files", 3)
                self.assertEqual(calls, [["journalctl", "--vacuum-files=3"]])
                calls.clear()
                # "all" with nothing in RAM -> default only
                logs_policy_mgr.run_log_maintenance("all", "rotate")
                self.assertEqual(calls, [["journalctl", "--rotate"]])
                calls.clear()
                # "all" fans out to default + every namespace present in RAM
                jdir = root / "journal"
                fake_mid = "b" * 32
                (jdir / fake_mid).mkdir(parents=True)
                (jdir / f"{fake_mid}.app-bird").mkdir(parents=True)
                (jdir / "garbage").mkdir()
                with mock.patch.object(logs_policy_mgr, "RUN_JOURNAL_DIR", jdir), \
                     mock.patch.object(logs_policy_mgr, "MACHINE_ID_FILE", root / "no-machine-id"):
                    logs_policy_mgr.run_log_maintenance("all", "rotate")
                self.assertEqual(calls, [["journalctl", "--rotate"],
                                         ["journalctl", "--namespace=app-bird", "--rotate"]])
                calls.clear()
                # clear: rotate, then vacuum-files=1, falling back to vacuum-size=1M
                def fail_files_vacuum(cmd, **kwargs):
                    calls.append(list(cmd))
                    if "--vacuum-files=1" in cmd:
                        return subprocess.CompletedProcess(cmd, 1, "", "vacuum failed")
                    return subprocess.CompletedProcess(cmd, 0, "ok", "")
                fake_sub.run.side_effect = fail_files_vacuum
                res = logs_policy_mgr.run_log_maintenance("default", "clear")
                self.assertTrue(res["ok"])
                self.assertEqual(calls, [["journalctl", "--rotate"],
                                         ["journalctl", "--vacuum-files=1"],
                                         ["journalctl", "--vacuum-size=1M"]])
                calls.clear()
                fake_sub.run.side_effect = fake_run
                # validation: bad target / action / values
                for bad in (("nope", "rotate", None), ("default", "wipe", None),
                            ("default", "vacuum_size", 0), ("default", "vacuum_size", 257),
                            ("default", "vacuum_size", "abc"), ("default", "vacuum_size", None),
                            ("default", "vacuum_files", 0), ("default", "vacuum_files", 101)):
                    with self.assertRaises(ValueError, msg=repr(bad)):
                        logs_policy_mgr.run_log_maintenance(*bad)
                self.assertEqual(calls, [])  # rejected calls never reach journalctl

    # ------------------------------------------------- logs_policy_mgr: restart
    def test_restart_managed_service(self):
        # appliance-web is restarted via a detached systemd-run timer (deferred)
        fake_sub = mock.Mock()
        fake_sub.run.return_value = subprocess.CompletedProcess([], 0, "", "")
        with mock.patch.object(logs_policy_mgr, "subprocess", fake_sub):
            res = logs_policy_mgr.restart_managed_service("appliance-web")
            self.assertTrue(res["ok"])
            self.assertTrue(res["deferred"])
            args = fake_sub.run.call_args[0][0]
            self.assertEqual(args[:3], ["systemd-run", "--on-active=1s", "--unit=appliance-web-logns-restart"])
            self.assertIn("systemctl", args)
            self.assertIn("appliance-web.service", args)
        # systemd-run unavailable -> graceful --no-block fallback
        fake_sub = mock.Mock()
        fake_sub.run.side_effect = FileNotFoundError("no systemd-run")
        with mock.patch.object(logs_policy_mgr, "subprocess", fake_sub):
            res = logs_policy_mgr.restart_managed_service("appliance-web")
            self.assertTrue(res["deferred"])
            fake_sub.Popen.assert_called_once()
            self.assertEqual(fake_sub.Popen.call_args[0][0][:3],
                             ["systemctl", "restart", "--no-block"])
        # regular service: synchronous restart + overview; clean failure -> RuntimeError
        fake_sub = mock.Mock()
        fake_sub.run.return_value = subprocess.CompletedProcess([], 0, "", "")
        with mock.patch.object(logs_policy_mgr, "subprocess", fake_sub), \
             mock.patch.object(logs_policy_mgr, "get_log_storage_overview", return_value={"summary": {}}):
            res = logs_policy_mgr.restart_managed_service("sing-box")
            self.assertFalse(res["deferred"])
            self.assertEqual(res["unit"], "sing-box.service")
            self.assertIn("overview", res)
            self.assertEqual(fake_sub.run.call_args[0][0], ["systemctl", "restart", "sing-box.service"])
        fake_sub = mock.Mock()
        fake_sub.run.return_value = subprocess.CompletedProcess([], 1, "", "Job failed")
        with mock.patch.object(logs_policy_mgr, "subprocess", fake_sub):
            with self.assertRaises(RuntimeError):
                logs_policy_mgr.restart_managed_service("bird")
        with self.assertRaises(ValueError):
            logs_policy_mgr.restart_managed_service("nginx")

    # ------------------------------------------------- logs_policy_mgr: save/apply
    def test_save_and_apply_log_policy_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            policy_file = root / "log-policy.json"
            etc_systemd = root / "etc" / "systemd"
            unit_dir = etc_systemd / "system"
            fake_sub = mock.Mock()
            fake_sub.run.return_value = subprocess.CompletedProcess([], 0, "", "")
            with mock.patch.object(logs_policy_mgr, "LOG_POLICY_FILE", policy_file), \
                 mock.patch.object(logs_policy_mgr, "ETC_SYSTEMD_DIR", etc_systemd), \
                 mock.patch.object(logs_policy_mgr, "SYSTEMD_UNIT_DIR", unit_dir), \
                 mock.patch.object(logs_policy_mgr, "JOURNALD_VOLATILE_CONF", root / "volatile.conf"), \
                 mock.patch.object(logs_policy_mgr, "RUN_JOURNAL_DIR", root / "no-journal"), \
                 mock.patch.object(logs_policy_mgr, "MACHINE_ID_FILE", root / "no-machine-id"), \
                 mock.patch.object(logs_policy_mgr, "get_service_live_namespace",
                                   return_value={"active": False, "active_state": "", "live_namespace": ""}), \
                 mock.patch.object(persistence_mgr, "CONFIG_LOCK_FILE", root / "config.lock"), \
                 mock.patch.object(logs_policy_mgr, "subprocess", fake_sub):
                res = logs_policy_mgr.save_and_apply_log_policy({
                    "global": {"max_size_mb": 24},
                    "services": {"sing-box": {"enabled": True}},
                })
            self.assertTrue(res["saved"])
            self.assertEqual(res["restart_pending_services"], [])
            self.assertEqual(len(res["services"]), 9)
            self.assertEqual(res["summary"]["storage_mode"], "volatile")
            self.assertTrue(policy_file.is_file())
            saved = json.loads(policy_file.read_text(encoding="utf-8"))
            self.assertTrue(saved["services"]["sing-box"]["enabled"])
            ns_conf = etc_systemd / "journald@app-sing-box.conf"
            dropin = unit_dir / "sing-box.service.d" / "90-appliance-log-policy.conf"
            self.assertTrue(ns_conf.is_file())
            self.assertIn("Storage=volatile", ns_conf.read_text(encoding="utf-8"))
            self.assertIn("LogNamespace=app-sing-box", dropin.read_text(encoding="utf-8"))
            # invalid payload is rejected before anything is written
            with self.assertRaises(ValueError):
                logs_policy_mgr.save_and_apply_log_policy({"services": {"nginx": {"enabled": True}}})

    # ------------------------------------------------- metrics_logs_mgr.query_logs
    def test_query_logs_namespace_and_since_filters(self):
        captured = {}

        def fake_run(cmd, timeout=8):
            captured["cmd"] = list(cmd)
            return subprocess.CompletedProcess(cmd, 0, "line one\nline two\n", "")

        with mock.patch.object(metrics_logs_mgr, "_run", side_effect=fake_run):
            res = metrics_logs_mgr.query_logs(namespace="all", since="all")
            self.assertIn("--namespace=*", captured["cmd"])
            self.assertNotIn("--since", captured["cmd"])
            self.assertEqual((res["since"], res["namespace"]), ("all", "all"))
            self.assertEqual(res["line_count"], 2)
            self.assertEqual(res["content"], "line one\nline two\n")
            res = metrics_logs_mgr.query_logs(namespace="default", since="1h")
            self.assertNotIn("--namespace", captured["cmd"])
            self.assertNotIn("--namespace=*", captured["cmd"])
            self.assertEqual(captured["cmd"][captured["cmd"].index("--since") + 1], "1 hour ago")
            res = metrics_logs_mgr.query_logs(namespace="app-sing-box", since="6h")
            idx = captured["cmd"].index("--namespace")
            self.assertEqual(captured["cmd"][idx + 1], "app-sing-box")
            self.assertEqual(captured["cmd"][captured["cmd"].index("--since") + 1], "6 hours ago")
            self.assertEqual((res["since"], res["namespace"]), ("6h", "app-sing-box"))
            # appliance-smart-select unit mapping
            metrics_logs_mgr.query_logs(unit="appliance-smart-select")
            self.assertIn("appliance-smart-select.service", captured["cmd"])
            # None / empty inputs normalize to defaults
            res = metrics_logs_mgr.query_logs(since=None, namespace=None)
            self.assertEqual((res["since"], res["namespace"]), ("all", "all"))
            # response contract (legacy keys preserved)
            self.assertEqual(set(res), {"unit", "priority", "since", "namespace", "lines",
                                        "line_count", "content"})
            # bad namespace / since rejected
            with self.assertRaises(ValueError):
                metrics_logs_mgr.query_logs(namespace="bogus-ns")
            with self.assertRaises(ValueError):
                metrics_logs_mgr.query_logs(since="90d")
            # empty journal -> placeholder + zero line_count
            with mock.patch.object(metrics_logs_mgr, "_run",
                                   return_value=subprocess.CompletedProcess([], 0, "", "")):
                res = metrics_logs_mgr.query_logs()
            self.assertEqual(res["line_count"], 0)
            self.assertEqual(res["content"], "(no matching log entries)")

    # ------------------------------------------------- HTTP API integration
    def test_logs_policy_api_auth_and_payloads(self):
        import threading
        web = _load_appliance_web()
        get_routes = ("/api/logs/policy",)
        post_routes = ("/api/logs/policy", "/api/logs/maintenance", "/api/logs/policy/restart-unit")
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            marker = td / "initialized"
            store = td / "run" / "sessions.json"
            httpd = web.ReusableThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(0))
            port = httpd.server_address[1]
            th = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            th.start()
            saved = (web.INIT_MARKER, web_auth.SESSION_STORE, dict(web_auth.SESSIONS))
            try:
                web.INIT_MARKER = marker
                web_auth.SESSION_STORE = store
                web_auth.SESSIONS.clear()
                marker.write_text("1")

                # --- unauthenticated: every log route must be rejected (401) ---
                for p in get_routes:
                    st, _ = self._http_req(port, "GET", p)
                    self.assertEqual(st, 401, f"unauth GET {p}")
                for p in post_routes:
                    st, _ = self._http_req(port, "POST", p, body=b"")
                    self.assertEqual(st, 401, f"unauth POST {p}")
                st, _ = self._http_req(port, "GET", "/api/logs?since=1h&namespace=app-sing-box")
                self.assertEqual(st, 401)

                tok = web.create_session()
                cookie = {"Cookie": f"appliance_sid={tok}"}

                overview = {"policy": {}, "summary": {"storage_mode": "volatile"}, "services": []}
                with mock.patch.object(logs_policy_mgr, "get_log_storage_overview",
                                       return_value=overview) as m_get, \
                     mock.patch.object(logs_policy_mgr, "save_and_apply_log_policy",
                                       return_value={"saved": True, "restart_pending_services": []}) as m_save, \
                     mock.patch.object(logs_policy_mgr, "run_log_maintenance",
                                       return_value={"ok": True, "target": "all",
                                                     "action": "rotate"}) as m_maint, \
                     mock.patch.object(logs_policy_mgr, "restart_managed_service",
                                       return_value={"ok": True, "deferred": True}) as m_restart, \
                     mock.patch.object(metrics_logs_mgr, "query_logs",
                                       return_value={"unit": "all", "content": "x"}) as m_qlogs:
                    # GET /api/logs/policy
                    st, payload = self._http_req(port, "GET", "/api/logs/policy", cookie)
                    self.assertEqual(st, 200)
                    self.assertEqual(payload, overview)
                    m_get.assert_called_once()

                    # POST /api/logs/policy (save + apply)
                    st, payload = self._http_req(port, "POST", "/api/logs/policy", cookie,
                                                 body={"global": {"max_size_mb": 32}, "services": {}})
                    self.assertEqual(st, 200)
                    m_save.assert_called_once()
                    self.assertEqual(m_save.call_args[0][0]["global"]["max_size_mb"], 32)
                    # invalid policy body -> 400
                    m_save.side_effect = ValueError("Unknown managed log service: nginx")
                    st, _ = self._http_req(port, "POST", "/api/logs/policy", cookie,
                                           body={"services": {"nginx": {"enabled": True}}})
                    self.assertEqual(st, 400)
                    m_save.side_effect = None
                    m_save.return_value = {"saved": True}
                    # malformed JSON body -> 400 (global E-11 auth-before-parse gate)
                    st, _ = self._http_req(port, "POST", "/api/logs/policy", cookie, body=b"{bad json")
                    self.assertEqual(st, 400)

                    # POST /api/logs/maintenance
                    st, payload = self._http_req(port, "POST", "/api/logs/maintenance", cookie,
                                                 body={"target": "all", "action": "rotate"})
                    self.assertEqual(st, 200)
                    self.assertEqual(m_maint.call_args[0], ("all", "rotate", None))
                    st, payload = self._http_req(port, "POST", "/api/logs/maintenance", cookie,
                                                 body={"target": "app-sing-box", "action": "vacuum_size",
                                                       "value": 8})
                    self.assertEqual(st, 200)
                    self.assertEqual(m_maint.call_args[0], ("app-sing-box", "vacuum_size", 8))
                    m_maint.side_effect = ValueError("Unsupported log maintenance target: nope")
                    st, _ = self._http_req(port, "POST", "/api/logs/maintenance", cookie,
                                           body={"target": "nope", "action": "rotate"})
                    self.assertEqual(st, 400)
                    m_maint.side_effect = None

                    # POST /api/logs/policy/restart-unit
                    st, payload = self._http_req(port, "POST", "/api/logs/policy/restart-unit", cookie,
                                                 body={"service": "sing-box"})
                    self.assertEqual(st, 200)
                    m_restart.assert_called_with("sing-box")
                    m_restart.side_effect = RuntimeError("systemctl restart failed")
                    st, _ = self._http_req(port, "POST", "/api/logs/policy/restart-unit", cookie,
                                           body={"service": "sing-box"})
                    self.assertEqual(st, 500)
                    m_restart.side_effect = ValueError("Unknown managed log service: nginx")
                    st, _ = self._http_req(port, "POST", "/api/logs/policy/restart-unit", cookie,
                                           body={"service": "nginx"})
                    self.assertEqual(st, 400)
                    m_restart.side_effect = None

                    # GET /api/logs passthrough of since/namespace query params
                    st, payload = self._http_req(port, "GET", "/api/logs?since=1h&namespace=app-sing-box", cookie)
                    self.assertEqual(st, 200)
                    kwargs = m_qlogs.call_args[1]
                    self.assertEqual(kwargs["since"], "1h")
                    self.assertEqual(kwargs["namespace"], "app-sing-box")
                    # invalid since -> 400 via query_logs ValueError
                    m_qlogs.side_effect = ValueError("Unsupported since filter: 90d")
                    st, _ = self._http_req(port, "GET", "/api/logs?since=90d", cookie)
                    self.assertEqual(st, 400)
                    m_qlogs.side_effect = None
                    # download route also receives since/namespace
                    st, _ = self._http_req(port, "GET", "/api/logs/download?since=24h&namespace=default", cookie)
                    self.assertEqual(st, 200)
                    kwargs = m_qlogs.call_args[1]
                    self.assertEqual(kwargs["since"], "24h")
                    self.assertEqual(kwargs["namespace"], "default")
            finally:
                httpd.shutdown()
                th.join(timeout=5)
                httpd.server_close()
                web.INIT_MARKER, web_auth.SESSION_STORE, saved_sessions = saved
                web_auth.SESSIONS.clear()
                web_auth.SESSIONS.update(saved_sessions)

    # ------------------------------------------------- Batch B: frontend UI
    def test_batch_b_html_ids_present_and_legacy_removed(self):
        html = (REPO_ROOT / "config/includes.chroot/usr/local/share/appliance-web/index.html").read_text(encoding="utf-8")
        self.assertNotIn("\r", html, "index.html must stay pure LF")
        for hid in (
            "modalWebTerminal", "modalWebTerminalDialog", "termStatusBadge", "termTargetSel",
            "btnConnectTerm", "btnDisconnectTerm", "btnTermMaximize", "btnTermClose",
            "termContainer", "termKeysBar", "termLiveDot", "btnQuickTerm", "btnMobileTerm",
            "modalLogPolicy", "modalLogPolicyTitle", "lpServiceKey", "lpEnabled", "lpMaxMb",
            "lpShardMb", "lpMaxShards", "lpRotate", "lpRetention", "lpLevel", "lpCompress",
            "lpBudgetHint", "lpModalMsg", "btnCancelLogPolicyModal", "btnSaveServiceLogPolicy",
            "btnCloseLogPolicyModal",
            "sub-con-logs", "sub-con-log-policy", "logsSummaryStrip", "logsSumUsed",
            "logsSumBudget", "logsSumShards", "logsSumIsolated", "btnGoLogPolicy",
            "logLiveTail", "logWrapToggle", "btnCopyLogs", "btnRefreshLogs", "btnDownloadLogs",
            "logUnit", "logNamespace", "logPriority", "logSince", "logLines", "logQuery",
            "logMetaLine", "logViewer",
            "logBudgetCard", "logStorageModeBadge", "btnLogRotateAll", "btnLogClearAll",
            "logBudgetText", "logBudgetBar",
            "logGlobalPolicyCard", "logGlobalUsage", "btnLogRotateDefault", "btnLogClearDefault",
            "btnSaveLogGlobal", "logGlobMaxMb", "logGlobShardMb", "logGlobMaxShards",
            "logGlobRotate", "logGlobRetention", "logGlobLevel", "logGlobCompress", "logPolicyMsg",
            "logServicesPolicyCard", "btnRefreshLogPolicy", "logServicesPolicyTable",
            "logServicesPolicyBody",
        ):
            self.assertIn(f'id="{hid}"', html, f"index.html missing id={hid}")
        self.assertNotIn('id="sub-con-term"', html, "legacy inline terminal subtab must be gone")
        self.assertIn('data-sub="con-logs"', html)
        self.assertIn('data-sub="con-log-policy"', html)
        self.assertIn('data-i18n="nav_console"', html)
        # the log explorer exposes every managed namespace + the smart-select unit
        for ns in ("app-sing-box", "app-mirage-rs", "app-web", "app-smart-select", "app-bird",
                   "app-libvirtd", "app-nftables", "app-networkd", "app-ssh"):
            self.assertIn(f'<option value="{ns}">', html, f"index.html missing namespace option {ns}")
        self.assertIn('<option value="appliance-smart-select">appliance-smart-select</option>', html)

    def test_batch_b_app_js_wiring(self):
        js = read_frontend_js()
        self.assertNotIn("\r", js, "frontend js must stay pure LF")
        for token in (
            "/api/logs/policy",
            "/api/logs/maintenance",
            "/api/logs/policy/restart-unit",
            "openTerminalModal",
            "closeTerminalModal",
            "isTerminalModalOpen",
            "updateTermStatusUi",
            "renderLogPolicyOverview",
            "openLogPolicyModal",
            "restartLogService",
            "runLogMaint",
            "title_key",
            "detail_key",
            "i18nKeyExists",
        ):
            self.assertIn(token, js, f"frontend js missing {token}")
        # xterm Escape/Tab passthrough guards: the terminal modal must not
        # swallow Escape (vim/less) or Tab (shell completion) while focused.
        self.assertGreaterEqual(js.count('activeModalId === "modalWebTerminal" && _inXterm'), 2)
        self.assertIn('closest(".xterm")', js)
        # Alt+T global toggle for the terminal modal
        self.assertIn('e.key.toLowerCase() === "t"', js)

    def test_batch_b_css_classes_and_palette(self):
        css = (REPO_ROOT / "config/includes.chroot/usr/local/share/appliance-web/app.css").read_text(encoding="utf-8")
        self.assertNotIn("\r", css, "app.css must stay pure LF")
        for cls in (
            ".term-quick-btn", ".term-btn-dot", ".modal-dialog.modal-terminal",
            ".is-maximized", ".term-modal-head", ".logs-summary-strip",
            ".logs-summary-item", ".log-filter-grid", ".log-viewer.is-wrap",
            ".log-viewer.is-nowrap", ".log-policy-rule-pill",
        ):
            self.assertIn(cls, css, f"app.css missing {cls}")
        for legacy in ("#2563eb", "#3b82f6", "#0a0f17", "#10b981", "#ef4444", "#fca5a5"):
            self.assertNotIn(legacy, css.lower(), f"app.css leaked legacy hex {legacy}")
        # Modal/auth input surface override must use background-color (never background
        # shorthand), otherwise it resets <select> chevron repeat/size/position in light
        # mode and wipes the chevron in dark mode.
        import re as _re
        m_modal_ctrl = _re.search(
            r"\.modal-dialog\s+:is\(input,\s*select,\s*textarea\)[^{]*\{([^}]*)\}",
            css,
        )
        self.assertIsNotNone(m_modal_ctrl, "missing modal control surface rule")
        self.assertIn("background-color:", m_modal_ctrl.group(1))
        self.assertIsNone(
            _re.search(r"(?<![-\w])background\s*:", m_modal_ctrl.group(1)),
            "modal control rule must not use background shorthand (clobbers select chevron)",
        )

    def test_batch_b_i18n_parity_and_degradation_keys(self):
        import re as _re
        share = REPO_ROOT / "config/includes.chroot/usr/local/share/appliance-web"
        i18n = (share / "i18n.js").read_text(encoding="utf-8")
        html = (share / "index.html").read_text(encoding="utf-8")
        js = read_frontend_js(share)
        self.assertNotIn("\r", i18n, "i18n.js must stay pure LF")
        m_zh = _re.search(r"\bzh\s*:\s*\{", i18n)
        m_en = _re.search(r"\ben\s*:\s*\{", i18n)
        self.assertTrue(m_zh and m_en)
        a, b = sorted([m_zh.start(), m_en.start()])
        key_re = _re.compile(r"^\s*[\"']?([A-Za-z0-9_]+)[\"']?\s*:", _re.M)
        k_first = set(key_re.findall(i18n[a:b])) - {"en", "zh"}
        k_second = set(key_re.findall(i18n[b:])) - {"en", "zh"}
        self.assertEqual(k_first ^ k_second, set(), "i18n EN/ZH parity broken")
        # zero missing data-i18n / t(...) keys referenced from HTML/JS
        used = set(_re.findall(r'data-i18n(?:-placeholder|-title)?="([a-zA-Z0-9_]+)"', html))
        used |= set(_re.findall(r"""\bt\(\s*["']([a-zA-Z0-9_]+)["']\s*\)""", js))
        self.assertEqual(sorted(used - k_first), [], "Missing EN keys referenced in HTML/JS")
        self.assertEqual(sorted(used - k_second), [], "Missing ZH keys referenced in HTML/JS")
        # every degradation title_key/detail_key emitted by web_system.py exists
        # in BOTH en and zh, with matching {param} placeholders
        src = (LIB_DIR / "web_system.py").read_text(encoding="utf-8")
        deg_keys = set(_re.findall(r'"(ov_deg_[a-z0-9_]+)"', src))
        self.assertTrue(deg_keys)
        for k in sorted(deg_keys):
            self.assertIn(k, k_first, f"missing EN degradation key {k}")
            self.assertIn(k, k_second, f"missing ZH degradation key {k}")
        for k in ("ov_deg_sev_err", "ov_deg_sev_warn", "ov_deg_sev_info"):
            self.assertIn(k, k_first)
            self.assertIn(k, k_second)
        # placeholder parity: {x} tokens in EN and ZH values must match per key
        en_vals = dict(_re.findall(r"^\s*([a-z0-9_]+):\s*\"((?:[^\"\\]|\\.)*)\"", i18n[a:b], _re.M))
        zh_vals = dict(_re.findall(r"^\s*([a-z0-9_]+):\s*\"((?:[^\"\\]|\\.)*)\"", i18n[b:], _re.M))
        for k in sorted(deg_keys | {"ov_deg_sev_err", "ov_deg_sev_warn", "ov_deg_sev_info"}):
            en_ph = set(_re.findall(r"\{(\w+)\}", en_vals.get(k, "")))
            zh_ph = set(_re.findall(r"\{(\w+)\}", zh_vals.get(k, "")))
            self.assertEqual(en_ph, zh_ph, f"placeholder mismatch for {k}")
        # backend params are all covered by the EN template placeholders
        backend_params = {
            "ov_deg_preload_detail": {"message"},
            "ov_deg_boot_detail": {"message"},
            "ov_deg_bird_detail": {"state", "prefixes"},
            "ov_deg_proxy_down_active_detail": {"engine"},
            "ov_deg_proxy_down_autostart_detail": {"engine"},
            "ov_deg_ebpf_detail": {"bpffs", "ready"},
            "ov_deg_urltest_empty_detail": {"group", "mode"},
            "ov_deg_oom_detail": {"unit", "oom_kill", "oom"},
            "ov_deg_mem_high_detail": {"unit", "pct"},
            "ov_deg_mem_low_detail": {"avail_mb"},
            "ov_deg_oom_title": {"unit"},
            "ov_deg_mem_high_title": {"unit"},
        }
        for k, params in backend_params.items():
            en_ph = set(_re.findall(r"\{(\w+)\}", en_vals.get(k, "")))
            self.assertEqual(en_ph, params, f"EN placeholders for {k} do not match web_system.py params")

    # ------------------------------------------------- route source scan
    def test_logs_routes_source_scan(self):
        src = (SBIN_DIR / "appliance-web").read_text(encoding="utf-8")
        self.assertIn("import logs_policy_mgr", src)
        for route in ("/api/logs/policy", "/api/logs/maintenance", "/api/logs/policy/restart-unit"):
            idx = src.find(f'if path == "{route}":')
            self.assertGreater(idx, -1, route)
            block = src[idx:idx + 900]
            self.assertIn("self._require_auth()", block, route)
            self.assertNotIn("_require_preinit_or_auth", block, route)
        self.assertIn("logs_policy_mgr.get_log_storage_overview()", src)
        self.assertIn("logs_policy_mgr.save_and_apply_log_policy(data)", src)
        self.assertIn("logs_policy_mgr.run_log_maintenance(", src)
        self.assertIn("logs_policy_mgr.restart_managed_service(", src)
        self.assertIn('since=(qs.get("since") or ["all"])[0]', src)
        self.assertIn('namespace=(qs.get("namespace") or ["all"])[0]', src)
        # boot hook reconciles the persisted policy before journald starts
        hook = (SBIN_DIR / "appliance-apply-credentials.sh").read_text(encoding="utf-8")
        self.assertIn("logs_policy_mgr.apply_log_policy_files_only()", hook)
        self.assertIn("log-policy.json", hook)
        # manifest parity: log-policy.json sits right after devices.json in both copies
        manifest = json.loads((REPO_ROOT / "config/includes.chroot/etc/appliance/persist.manifest").read_text(encoding="utf-8"))
        paths = manifest["tier1_paths"]
        self.assertIn("etc/appliance/log-policy.json", paths)
        self.assertEqual(paths[paths.index("etc/appliance/devices.json") + 1], "etc/appliance/log-policy.json")
        self.assertEqual(manifest, persistence_mgr.DEFAULT_MANIFEST)


class TestTransparentProxyInputPolicy(unittest.TestCase):
    """2026-12-16 P1-2: transparent-proxy (sing-box TPROXY / sing-box-ebpf /
    mirage-rs) local-in flows carry `socket transparent 1` and pass through
    NF_INET_LOCAL_IN with the original dport; under `input_policy: drop` they
    must be explicitly accepted in `chain input` before the policy verdict."""

    TRANSPARENT_RULE = 'meta l4proto { tcp, udp } socket transparent 1 accept comment "transparent-proxy"'

    def test_render_keeps_policy_drop_and_transparent_accept(self):
        with mock.patch.object(wg_core, "load_wg_config", return_value={"interfaces": []}):
            cfg = fw_rules.default_fw_config()
            self.assertEqual(cfg["input_policy"], "drop")
            rendered = fw_nft.render_nftables_conf(cfg)
            self.assertIn("policy drop;", rendered)
            self.assertIn(self.TRANSPARENT_RULE, rendered)
            # The rule must live in `chain input`, right after `ct state invalid drop`
            input_chain = rendered.split("chain input {", 1)[1].split("chain forward {", 1)[0]
            self.assertIn("policy drop;", input_chain)
            self.assertGreater(input_chain.index(self.TRANSPARENT_RULE), input_chain.index("ct state invalid drop"))

    def test_baseline_nftables_conf_has_policy_drop_and_transparent_accept(self):
        txt = (REPO_ROOT / "config/includes.chroot/etc/nftables.conf").read_text(encoding="utf-8")
        self.assertIn("policy drop;", txt)
        self.assertIn(self.TRANSPARENT_RULE, txt)
        input_chain = txt.split("chain input {", 1)[1].split("chain forward {", 1)[0]
        self.assertIn("policy drop;", input_chain)
        self.assertGreater(input_chain.index(self.TRANSPARENT_RULE), input_chain.index("ct state invalid drop"))


class TestBridgeOccupancyAndGlobalConfirmModal(unittest.TestCase):
    """2026-12-16 batch: (1) #modalConfirm moved to <body> root so confirmAction()/
    promptAction() stay reachable from every tab; (2) bridge occupancy detection
    (network_mgr.inspect_bridge_usage), the 409 BRIDGE_IN_USE gate on
    POST /api/network/bridge-delete, and confirmed force_cleanup detach of VM
    vNICs / VLANs; (3) the 双网口旁路由 quick preset is fully removed while
    EN/ZH i18n key parity stays 100% symmetric."""

    # ------------------------------------------------------------- helpers
    @staticmethod
    def _http_req(port, method, path, headers=None, body=None):
        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            h = dict(headers or {})
            data = None
            if body is not None:
                data = json.dumps(body).encode() if not isinstance(body, bytes) else body
                h.setdefault("Content-Length", str(len(data)))
                if not isinstance(body, bytes):
                    h.setdefault("Content-Type", "application/json")
            conn.request(method, path, body=data, headers=h)
            r = conn.getresponse()
            payload = json.loads(r.read().decode()) if r.getheader("Content-Type", "").startswith("application/json") else None
            return r.status, payload
        finally:
            conn.close()

    @staticmethod
    def _ancestor_chain_of(html_text: str, target_id: str):
        """Return the ancestor (tag, id) stack of the element carrying target_id."""
        from html.parser import HTMLParser

        void = {"area", "base", "br", "col", "embed", "hr", "img", "input",
                "link", "meta", "param", "source", "track", "wbr"}

        class _P(HTMLParser):
            def __init__(self):
                super().__init__(convert_charrefs=True)
                self.stack = []
                self.found = None

            def handle_starttag(self, tag, attrs):
                a = dict(attrs)
                if a.get("id") == target_id and self.found is None:
                    self.found = list(self.stack)
                if tag not in void:
                    self.stack.append((tag, a.get("id", "")))

            def handle_startendtag(self, tag, attrs):
                a = dict(attrs)
                if a.get("id") == target_id and self.found is None:
                    self.found = list(self.stack)

            def handle_endtag(self, tag):
                for i in range(len(self.stack) - 1, -1, -1):
                    if self.stack[i][0] == tag:
                        del self.stack[i:]
                        break

        p = _P()
        p.feed(html_text)
        return p.found

    # ------------------------------------------- Fix 1: global confirm modal
    def test_modal_confirm_is_body_root_not_nested_in_tabs(self):
        html = (REPO_ROOT / "config/includes.chroot/usr/local/share/appliance-web/index.html").read_text(encoding="utf-8")
        self.assertNotIn("\r", html, "index.html must stay pure LF")
        chain = self._ancestor_chain_of(html, "modalConfirm")
        self.assertIsNotNone(chain, "#modalConfirm missing from index.html")
        # Direct parent must be <body>: outside .app-shell and every #tab-*/#sub-* container
        self.assertEqual(chain[-1][0], "body", "#modalConfirm must sit at <body> root level")
        for tag, eid in chain:
            self.assertFalse(eid.startswith("tab-") or eid.startswith("sub-"),
                             f"#modalConfirm must not be nested inside #{eid}")
        # It must live next to the other root-level popups, right before #toastStack
        self.assertLess(html.index('id="modalConfirm"'), html.index('id="toastStack"'))
        # Every interactive element the shared modal relies on stays intact
        for eid in ("modalConfirmTitle", "modalConfirmMsg", "modalConfirmTypedWrap",
                    "modalConfirmTypedInput", "btnConfirmCancel", "btnConfirmOk"):
            self.assertIn(f'id="{eid}"', html)

    # ------------------------------- Fix 3: preset removal + i18n symmetry
    def test_dual_macvtap_preset_removed_and_i18n_parity(self):
        import re as _re
        share = REPO_ROOT / "config/includes.chroot/usr/local/share/appliance-web"
        html = (share / "index.html").read_text(encoding="utf-8")
        js = read_frontend_js(share)
        i18n = (share / "i18n.js").read_text(encoding="utf-8")
        for txt, label in ((html, "index.html"), (js, "frontend js"), (i18n, "i18n.js")):
            self.assertNotIn("btnPresetDualMacvtap", txt, f"preset button id left in {label}")
            self.assertNotIn("net_preset_dual_macvtap", txt, f"preset i18n key left in {label}")
        self.assertNotIn("\r", i18n, "i18n.js must stay pure LF")
        # EN/ZH key parity stays 100% symmetric after the removal
        m_zh = _re.search(r"\bzh\s*:\s*\{", i18n)
        m_en = _re.search(r"\ben\s*:\s*\{", i18n)
        self.assertTrue(m_zh and m_en)
        a, b = sorted([m_zh.start(), m_en.start()])
        key_re = _re.compile(r"^\s*[\"']?([A-Za-z0-9_]+)[\"']?\s*:", _re.M)
        k_first = set(key_re.findall(i18n[a:b])) - {"en", "zh"}
        k_second = set(key_re.findall(i18n[b:])) - {"en", "zh"}
        self.assertEqual(k_first ^ k_second, set(), "i18n EN/ZH key parity broken")
        # New bridge-delete copy keys exist in both locales with matching placeholders
        new_keys = ("bridge_del_title", "bridge_del_msg", "bridge_del_confirm",
                    "bridge_del_inuse_title", "bridge_del_inuse_msg", "bridge_del_inuse_confirm",
                    "bridge_usage_vms", "bridge_usage_vlans", "bridge_usage_vports",
                    "bridge_usage_services", "bridge_usage_members")
        en_vals = dict(_re.findall(r"^\s*([a-z0-9_]+):\s*\"((?:[^\"\\]|\\.)*)\"", i18n[a:b], _re.M))
        zh_vals = dict(_re.findall(r"^\s*([a-z0-9_]+):\s*\"((?:[^\"\\]|\\.)*)\"", i18n[b:], _re.M))
        for k in new_keys:
            self.assertIn(k, k_first, f"missing EN key {k}")
            self.assertIn(k, k_second, f"missing ZH key {k}")
            en_ph = set(_re.findall(r"\{(\w+)\}", en_vals.get(k, "")))
            zh_ph = set(_re.findall(r"\{(\w+)\}", zh_vals.get(k, "")))
            self.assertEqual(en_ph, zh_ph, f"placeholder mismatch for {k}")

    # ------------------------------- Fix 2a: inspect_bridge_usage detection
    def test_inspect_bridge_usage_detects_all_reference_kinds(self):
        cfg = {
            "schema_version": 2,
            "nics": [
                {"bdf": "0000:01:00.0", "iface": "enp1s0", "role": "host-direct", "bridge": "", "mode": "dhcp"},
                {"bdf": "0000:02:00.0", "iface": "enp2s0", "role": "bridge-member", "bridge": "br-lan", "mode": "none"},
            ],
            "bridges": [{"name": "br-lan", "internal": False, "mode": "dhcp"}],
            "vlans": [
                {"name": "vlan100", "parent": "enp2s0", "id": 100, "bridge": "br-lan", "mode": "none"},
                {"name": "vlan200", "parent": "enp2s0", "id": 200, "bridge": "br-other", "mode": "none"},
            ],
            "extra_vfio_bdfs": [],
        }
        live = [
            {"name": "enp1s0", "kind": "physical", "master": ""},
            {"name": "enp2s0", "kind": "physical", "master": "br-lan"},
            {"name": "br-lan", "kind": "bridge", "master": ""},
            {"name": "vnet0", "kind": "virtual", "master": "br-lan"},
            {"name": "tap0", "kind": "virtual", "master": "br-lan"},
            {"name": "vnet1", "kind": "virtual", "master": "br-other"},
        ]
        vms = [
            {"name": "vm-router", "state": "running", "nics": [
                {"type": "bridge", "target": "br-lan", "mac": "52:54:00:aa:bb:01", "model": "virtio"},
                {"type": "direct", "target": "enp1s0", "mac": "52:54:00:aa:bb:02", "model": "virtio"},
            ]},
            {"name": "vm-idle", "state": "shut off", "nics": [
                {"type": "bridge", "target": "br-other", "mac": "52:54:00:aa:bb:03", "model": "virtio"},
            ]},
        ]
        fw_cfg = {"lan_iface": "br-lan", "wan_iface": "enp1s0", "transit_iface": "br-transit"}
        proxy_profile = {"transparent": {"lan_iface": "br-lan"}}
        with mock.patch.object(network_mgr, "load_network_config", return_value=cfg), \
             mock.patch.object(network_mgr, "list_interfaces", return_value=live):
            usage = network_mgr.inspect_bridge_usage("br-lan", vms=vms, fw_cfg=fw_cfg, proxy_profile=proxy_profile)
        self.assertTrue(usage["ok"])
        self.assertEqual(usage["bridge"], "br-lan")
        self.assertTrue(usage["in_use"])
        self.assertTrue(usage["has_blocking_virtual"])
        self.assertEqual(usage["vm_nics"], [
            {"vm": "vm-router", "state": "running", "mac": "52:54:00:aa:bb:01", "model": "virtio"},
        ])
        self.assertEqual(usage["vlans"], ["vlan100"])
        self.assertEqual(usage["member_nics"], ["enp2s0"])
        self.assertEqual(usage["live_virtual_ports"], ["vnet0", "tap0"])
        self.assertEqual(usage["service_refs"], ["firewall:lan_iface", "proxy:transparent.lan_iface"])

        # A bridge referenced only by a member NIC (no VLAN, no VM, no live port) is NOT in use
        member_only_cfg = json.loads(json.dumps(cfg))
        member_only_cfg["vlans"] = []
        quiet_live = [i for i in live if i["name"] not in ("vnet0", "tap0")]
        with mock.patch.object(network_mgr, "load_network_config", return_value=member_only_cfg), \
             mock.patch.object(network_mgr, "list_interfaces", return_value=quiet_live):
            usage2 = network_mgr.inspect_bridge_usage("br-lan")
        self.assertFalse(usage2["in_use"])
        self.assertFalse(usage2["has_blocking_virtual"])
        self.assertEqual(usage2["vm_nics"], [])
        self.assertEqual(usage2["vlans"], [])
        self.assertEqual(usage2["member_nics"], ["enp2s0"])

        # VLAN entries without an explicit name fall back to parent.id
        cfg_novlannames = json.loads(json.dumps(cfg))
        cfg_novlannames["vlans"][0].pop("name")
        with mock.patch.object(network_mgr, "load_network_config", return_value=cfg_novlannames), \
             mock.patch.object(network_mgr, "list_interfaces", return_value=live):
            usage3 = network_mgr.inspect_bridge_usage("br-lan")
        self.assertEqual(usage3["vlans"], ["enp2s0.100"])

        with self.assertRaises(ValueError):
            network_mgr.inspect_bridge_usage("  ")

    # ------------------- Fix 2b: delete_bridge_simple VLAN guard and detach
    def test_delete_bridge_simple_vlan_guard_and_detach(self):
        def make_cfg():
            return {
                "schema_version": 2,
                "nics": [
                    {"bdf": "0000:02:00.0", "iface": "enp2s0", "role": "bridge-member", "bridge": "br-lan", "mode": "none", "address": "", "gateway": "", "dns": ""},
                ],
                "bridges": [{"name": "br-lan", "internal": False, "mode": "dhcp"}],
                "vlans": [
                    {"name": "vlan100", "parent": "enp2s0", "id": 100, "bridge": "br-lan", "mode": "none",
                     "address": "10.100.0.2/24", "gateway": "10.100.0.1", "dns": "10.100.0.1"},
                ],
                "extra_vfio_bdfs": [],
            }

        captured = {}

        def fake_apply(cfg, **kwargs):
            captured["cfg"] = cfg
            captured["kwargs"] = kwargs
            return {"ok": True, "safe_mode": True, "rollback_sec": 90, "message": "applied"}

        # Enslaved VLAN without detach_vlans -> hard refusal, nothing applied
        with mock.patch.object(network_mgr, "load_network_config", return_value=make_cfg()), \
             mock.patch.object(network_mgr, "apply_network_config_async", side_effect=fake_apply) as m_apply:
            with self.assertRaises(ValueError) as ctx:
                network_mgr.delete_bridge_simple("br-lan")
        self.assertIn("vlan100", str(ctx.exception))
        m_apply.assert_not_called()

        # detach_vlans=True -> VLAN unbound (bridge="", mode="none"), members reverted, summary attached
        with mock.patch.object(network_mgr, "load_network_config", return_value=make_cfg()), \
             mock.patch.object(network_mgr, "apply_network_config_async", side_effect=fake_apply):
            res = network_mgr.delete_bridge_simple("br-lan", detach_vlans=True)
        v = captured["cfg"]["vlans"][0]
        self.assertEqual(v["bridge"], "")
        self.assertEqual(v["mode"], "none")
        self.assertEqual((v["address"], v["gateway"], v["dns"]), ("", "", ""))
        nic = captured["cfg"]["nics"][0]
        self.assertEqual((nic["role"], nic["bridge"], nic["mode"]), ("host-direct", "", "dhcp"))
        self.assertEqual(captured["cfg"]["bridges"], [])
        self.assertEqual(res["detached_vlans"], ["vlan100"])
        self.assertTrue(captured["kwargs"]["safe_mode"])

        # Bridge without VLANs -> detached_vlans stays empty
        clean_cfg = make_cfg()
        clean_cfg["vlans"] = []
        with mock.patch.object(network_mgr, "load_network_config", return_value=clean_cfg), \
             mock.patch.object(network_mgr, "apply_network_config_async", side_effect=fake_apply):
            res2 = network_mgr.delete_bridge_simple("br-lan")
        self.assertEqual(res2["detached_vlans"], [])

        with self.assertRaises(ValueError):
            network_mgr.delete_bridge_simple("")

    # ------------------------- Fix 2c: HTTP bridge-usage / bridge-delete API
    def test_bridge_usage_and_delete_http_routes(self):
        import threading
        web = _load_appliance_web()
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            marker = td / "initialized"
            store = td / "run" / "sessions.json"
            httpd = web.ReusableThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(0))
            port = httpd.server_address[1]
            th = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            th.start()
            saved = (web.INIT_MARKER, web_auth.SESSION_STORE, dict(web_auth.SESSIONS))
            try:
                web.INIT_MARKER = marker
                web_auth.SESSION_STORE = store
                web_auth.SESSIONS.clear()
                marker.write_text("1")

                # --- unauthenticated: both routes rejected with 401 ---
                st, _ = self._http_req(port, "GET", "/api/network/bridge-usage?name=br-lan")
                self.assertEqual(st, 401)
                st, _ = self._http_req(port, "POST", "/api/network/bridge-delete", body=b"{}")
                self.assertEqual(st, 401)

                tok = web.create_session()
                cookie = {"Cookie": f"appliance_sid={tok}"}

                usage_payload = {
                    "ok": True, "bridge": "br-lan", "in_use": True, "has_blocking_virtual": True,
                    "vm_nics": [{"vm": "vm-router", "state": "running", "mac": "52:54:00:aa:bb:01", "model": "virtio"}],
                    "vlans": ["vlan100"], "member_nics": ["enp2s0"],
                    "live_virtual_ports": ["vnet0"], "service_refs": [],
                }

                with mock.patch.object(vm_mgr, "list_vms", return_value={"vms": [{"name": "vm-router"}]}) as m_vms, \
                     mock.patch.object(fw_rules, "load_fw_config", return_value={"lan_iface": "br-lan"}) as m_fw, \
                     mock.patch.object(gw_profile, "load_gateway_profile", return_value={"transparent": {"lan_iface": "br-lan"}}) as m_prof, \
                     mock.patch.object(network_mgr, "inspect_bridge_usage", return_value=usage_payload) as m_inspect, \
                     mock.patch.object(network_mgr, "delete_bridge_simple", return_value={
                         "ok": True, "safe_mode": True, "rollback_sec": 90, "message": "Bridge deleted.",
                         "detached_vlans": ["vlan100"],
                     }) as m_del, \
                     mock.patch.object(vm_mgr, "detach_vm_nic", return_value={"ok": True}) as m_detach, \
                     mock.patch.object(web, "update_console_issue", return_value=None):

                    # --- GET /api/network/bridge-usage: 200 + collected snapshots ---
                    st, payload = self._http_req(port, "GET", "/api/network/bridge-usage?name=br-lan", cookie)
                    self.assertEqual(st, 200)
                    self.assertEqual(payload, usage_payload)
                    m_vms.assert_called_once()
                    m_fw.assert_called_once()
                    m_prof.assert_called_once_with("sing-box")
                    self.assertEqual(m_inspect.call_args.args, ("br-lan",))
                    self.assertEqual(m_inspect.call_args.kwargs["vms"], [{"name": "vm-router"}])
                    self.assertEqual(m_inspect.call_args.kwargs["fw_cfg"], {"lan_iface": "br-lan"})
                    self.assertEqual(m_inspect.call_args.kwargs["proxy_profile"], {"transparent": {"lan_iface": "br-lan"}})

                    # best-effort degradation: libvirtd / fw / profile failures never block the check
                    m_inspect.reset_mock()
                    m_vms.side_effect = RuntimeError("libvirtd unavailable")
                    m_fw.side_effect = RuntimeError("corrupt firewall.json")
                    m_prof.side_effect = RuntimeError("corrupt profile")
                    st, _ = self._http_req(port, "GET", "/api/network/bridge-usage?name=br-lan", cookie)
                    self.assertEqual(st, 200)
                    self.assertEqual(m_inspect.call_args.kwargs["vms"], [])
                    self.assertIsNone(m_inspect.call_args.kwargs["fw_cfg"])
                    self.assertIsNone(m_inspect.call_args.kwargs["proxy_profile"])
                    m_vms.side_effect = None
                    m_fw.side_effect = None
                    m_prof.side_effect = None

                    # empty name -> ValueError surfaced as 400
                    m_inspect.side_effect = ValueError("Bridge name is required.")
                    st, _ = self._http_req(port, "GET", "/api/network/bridge-usage?name=", cookie)
                    self.assertEqual(st, 400)
                    m_inspect.side_effect = None

                    # --- POST bridge-delete without force_cleanup on occupied bridge: 409 ---
                    st, payload = self._http_req(port, "POST", "/api/network/bridge-delete",
                                                 cookie, body={"name": "br-lan", "safe_mode": True})
                    self.assertEqual(st, 409)
                    self.assertEqual(payload.get("code"), "BRIDGE_IN_USE")
                    self.assertIn("br-lan", payload.get("error", ""))
                    self.assertEqual(payload.get("usage"), usage_payload)
                    m_del.assert_not_called()
                    m_detach.assert_not_called()

                    # --- POST bridge-delete with force_cleanup: detach VM NICs + VLANs, 200 ---
                    st, payload = self._http_req(port, "POST", "/api/network/bridge-delete",
                                                 cookie, body={"name": "br-lan", "safe_mode": True,
                                                               "force_cleanup": True})
                    self.assertEqual(st, 200)
                    m_detach.assert_called_once_with("vm-router", "bridge", "52:54:00:aa:bb:01")
                    self.assertEqual(m_del.call_args.args, ("br-lan",))
                    self.assertEqual(m_del.call_args.kwargs["safe_mode"], True)
                    self.assertEqual(m_del.call_args.kwargs["detach_vlans"], True)
                    self.assertEqual(payload["detached_vms"], ["vm-router"])
                    self.assertEqual(payload["detached_vlans"], ["vlan100"])
                    self.assertEqual(payload["warnings"], [])

                    # --- force_cleanup with a missing MAC and a failing detach: non-fatal warnings ---
                    m_detach.reset_mock()
                    mixed_usage = json.loads(json.dumps(usage_payload))
                    mixed_usage["vm_nics"] = [
                        {"vm": "vm-nomac", "state": "running", "mac": "", "model": "virtio"},
                        {"vm": "vm-fail", "state": "running", "mac": "52:54:00:aa:bb:09", "model": "virtio"},
                    ]
                    m_inspect.return_value = mixed_usage
                    m_detach.side_effect = RuntimeError("detach-interface failed")
                    st, payload = self._http_req(port, "POST", "/api/network/bridge-delete",
                                                 cookie, body={"name": "br-lan", "force_cleanup": True})
                    self.assertEqual(st, 200)
                    m_detach.assert_called_once_with("vm-fail", "bridge", "52:54:00:aa:bb:09")
                    self.assertEqual(payload["detached_vms"], [])
                    self.assertEqual(len(payload["warnings"]), 2)
                    self.assertIn("vm-nomac", payload["warnings"][0])
                    self.assertIn("vm-fail", payload["warnings"][1])
                    m_detach.side_effect = None

                    # --- race guard: force_cleanup=False but occupancy appeared after the dialog ---
                    m_inspect.return_value = usage_payload
                    m_del.reset_mock()
                    st, payload = self._http_req(port, "POST", "/api/network/bridge-delete",
                                                 cookie, body={"name": "br-lan"})
                    self.assertEqual(st, 409)
                    m_del.assert_not_called()
            finally:
                httpd.shutdown()
                th.join(timeout=5)
                httpd.server_close()
                web.INIT_MARKER, web_auth.SESSION_STORE, saved_sessions = saved
                web_auth.SESSIONS.clear()
                web_auth.SESSIONS.update(saved_sessions)

    # --------------------- Fix 2d: module boundary guard (no circular import)
    def test_network_mgr_never_imports_vm_mgr(self):
        import ast
        src = (LIB_DIR / "network_mgr.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                self.assertNotIn("vm_mgr", [a.name for a in node.names],
                                 "network_mgr must not import vm_mgr (circular-import guard)")
            elif isinstance(node, ast.ImportFrom):
                self.assertNotEqual(node.module, "vm_mgr",
                                    "network_mgr must not import vm_mgr (circular-import guard)")


class TestMacvtapTransitAndBridgeDhcpFixes(unittest.TestCase):
    """Regression suite for:
      1. Direct (macvtap) attach on bridge-enslaved NIC & zombie --config fallback guard
      2. br-transit in-place upsert & idempotent no-op short-circuit
      3. br-lan TX checksum offload disable, Netlink DHCP self-healing watcher & manual DHCP renew
    """

    WEB_SHARE = REPO_ROOT / "config/includes.chroot/usr/local/share/appliance-web"

    def _http_req(self, port, method, path, cookie=None, body=None):
        import http.client

        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            data = json.dumps(body).encode("utf-8") if body is not None else None
            headers = {}
            if data is not None:
                headers["Content-Type"] = "application/json"
            if cookie:
                headers["Cookie"] = cookie
            conn.request(method, path, body=data, headers=headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, (json.loads(raw) if raw.strip() else {})
        finally:
            conn.close()

    # --------------------- Issue 1: vm_mgr.attach_vm_nic guards & no silent fallback
    def test_attach_vm_nic_rejects_bridge_member_and_dup_passthrough_no_silent_fallback(self):
        # 1a. Bridge-enslaved lowerdev rejected for BOTH passthrough and bridge macvtap modes
        orig_is_dir = Path.is_dir
        orig_exists = Path.exists

        def fake_is_dir(p):
            s = str(p)
            if s in ("/sys/class/net/enp1s0", "/sys/class/net/br-wan/bridge"):
                return True
            return orig_is_dir(p)

        def fake_exists(p):
            if str(p) == "/sys/class/net/enp1s0/master":
                return True
            return orig_exists(p)

        with mock.patch.object(Path, "is_dir", fake_is_dir), \
             mock.patch.object(Path, "exists", fake_exists), \
             mock.patch("os.path.realpath", return_value="/sys/devices/virtual/net/br-wan"), \
             mock.patch.object(vm_mgr, "_run") as m_run:
            for mt_mode in ("passthrough", "bridge"):
                with self.assertRaises(ValueError) as ctx:
                    vm_mgr.attach_vm_nic("routeros-chr", "direct", "enp1s0", mode=mt_mode)
                self.assertIn("br-wan", str(ctx.exception))
            m_run.assert_not_called()

        # 1b. Duplicate passthrough in persistent (--inactive) XML rejected before virsh attach-device
        inactive_xml = (
            "<domain><devices>"
            "<interface type='direct'><source dev='enp1s0' mode='passthrough'/>"
            "<model type='virtio'/><mac address='52:54:00:aa:bb:cc'/></interface>"
            "</devices></domain>"
        )

        def fake_run_dup(cmd, timeout=20):
            if cmd[:3] == ["virsh", "list", "--all"]:
                return subprocess.CompletedProcess(cmd, 0, "routeros-chr\n", "")
            if cmd == ["virsh", "dumpxml", "routeros-chr"]:
                return subprocess.CompletedProcess(cmd, 0, "<domain><devices></devices></domain>", "")
            if cmd == ["virsh", "domstate", "routeros-chr"]:
                return subprocess.CompletedProcess(cmd, 0, "running\n", "")
            if cmd == ["virsh", "dumpxml", "--inactive", "routeros-chr"]:
                return subprocess.CompletedProcess(cmd, 0, inactive_xml, "")
            raise AssertionError(f"unexpected virsh call: {cmd}")

        with mock.patch.object(Path, "is_dir", lambda p: str(p) == "/sys/class/net/enp1s0"), \
             mock.patch.object(Path, "exists", lambda p: False), \
             mock.patch.object(Path, "is_symlink", lambda p: False), \
             mock.patch.object(vm_mgr, "_run", side_effect=fake_run_dup):
            with self.assertRaises(ValueError) as ctx:
                vm_mgr.attach_vm_nic("routeros-chr", "direct", "enp1s0", mode="passthrough")
            self.assertIn("routeros-chr", str(ctx.exception))

        # 1c. Running VM: attach-device --config --live failure MUST raise RuntimeError
        #     and NEVER silently fall back to --config-only 200 OK
        attach_calls = []

        def fake_run_fail(cmd, timeout=30):
            if cmd[:3] == ["virsh", "list", "--all"]:
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if cmd == ["virsh", "domstate", "routeros-chr"]:
                return subprocess.CompletedProcess(cmd, 0, "running\n", "")
            if cmd[:2] == ["virsh", "attach-device"]:
                attach_calls.append(list(cmd))
                return subprocess.CompletedProcess(cmd, 1, "", "error: Device or resource busy")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(Path, "is_dir", lambda p: str(p) == "/sys/class/net/enp1s0"), \
             mock.patch.object(Path, "exists", lambda p: False), \
             mock.patch.object(Path, "is_symlink", lambda p: False), \
             mock.patch.object(vm_mgr, "_run", side_effect=fake_run_fail):
            with self.assertRaises(RuntimeError) as ctx:
                vm_mgr.attach_vm_nic("routeros-chr", "direct", "enp1s0", mode="passthrough")
            self.assertIn("Device or resource busy", str(ctx.exception))
        self.assertEqual(len(attach_calls), 1, "must never retry --config only after --live fails")
        self.assertIn("--live", attach_calls[0])

    # --------------------- Issue 1: network_mgr membership + synchronous release
    def test_nic_bridge_membership_and_release_for_macvtap(self):
        cfg = {
            "schema_version": 2,
            "nics": [
                {"bdf": "0000:01:00.0", "iface": "enp1s0", "mac": "aa:bb:cc:dd:ee:01",
                 "role": "bridge-member", "bridge": "br-wan", "mode": "none", "address": "", "gateway": "", "dns": ""},
                {"bdf": "0000:02:00.0", "iface": "enp2s0", "mac": "aa:bb:cc:dd:ee:02",
                 "role": "bridge-member", "bridge": "br-lan", "mode": "none", "address": "", "gateway": "", "dns": ""},
            ],
            "bridges": [
                {"name": "br-lan", "internal": False, "vlan_filtering": False, "stp": False, "mtu": None,
                 "mode": "dhcp", "address": "", "gateway": "", "dns": ""},
                {"name": "br-wan", "internal": False, "vlan_filtering": False, "stp": False, "mtu": None,
                 "mode": "dhcp", "address": "", "gateway": "", "dns": ""},
            ],
            "vlans": [],
            "extra_vfio_bdfs": [],
        }
        live_ifaces = [
            {"name": "enp1s0", "kind": "physical", "bdf": "0000:01:00.0", "mac": "aa:bb:cc:dd:ee:01",
             "master": "br-wan", "state": "up", "ipv4": []},
            {"name": "enp2s0", "kind": "physical", "bdf": "0000:02:00.0", "mac": "aa:bb:cc:dd:ee:02",
             "master": "br-lan", "state": "up", "ipv4": []},
            {"name": "br-lan", "kind": "bridge", "state": "up", "ipv4": ["172.16.0.148/24"], "master": "", "ports": ["enp2s0"]},
            {"name": "br-wan", "kind": "bridge", "state": "up", "ipv4": [], "master": "", "ports": ["enp1s0"]},
        ]

        with mock.patch.object(network_mgr, "load_network_config", return_value=json.loads(json.dumps(cfg))), \
             mock.patch.object(network_mgr, "list_interfaces", return_value=live_ifaces), \
             mock.patch.object(Path, "exists", lambda p: False), \
             mock.patch.object(Path, "is_symlink", lambda p: False):
            m_wan = network_mgr.get_nic_bridge_membership("enp1s0", active_host_ip="172.16.0.148")
            self.assertTrue(m_wan["in_bridge"])
            self.assertEqual(m_wan["bridge"], "br-wan")
            self.assertFalse(m_wan["is_active_mgmt"])

            m_lan = network_mgr.get_nic_bridge_membership("enp2s0", active_host_ip="172.16.0.148")
            self.assertTrue(m_lan["in_bridge"])
            self.assertEqual(m_lan["bridge"], "br-lan")
            self.assertTrue(m_lan["is_active_mgmt"])

        import contextlib
        with tempfile.TemporaryDirectory() as td:
            net_dir = Path(td) / "network"
            net_dir.mkdir()
            net_json = Path(td) / "network.json"
            run_cmds = []

            def fake_run(cmd, **kw):
                run_cmds.append(list(cmd))
                return subprocess.CompletedProcess(cmd, 0, "", "")

            with mock.patch.object(network_mgr, "NET_DIR", net_dir), \
                 mock.patch.object(network_mgr, "NET_JSON", net_json), \
                 mock.patch.object(network_mgr, "_config_lock", return_value=contextlib.nullcontext()), \
                 mock.patch.object(network_mgr, "load_network_config", return_value=json.loads(json.dumps(cfg))), \
                 mock.patch.object(network_mgr, "list_interfaces", return_value=live_ifaces), \
                 mock.patch.object(network_mgr, "_run", side_effect=fake_run), \
                 mock.patch.object(network_mgr, "_apply_networkd_now") as m_apply:
                res = network_mgr.release_nic_for_macvtap("enp1s0", active_host_ip="172.16.0.148")
                self.assertTrue(res["ok"])
                self.assertEqual(res["detached_from"], "br-wan")
                saved = json.loads(net_json.read_text(encoding="utf-8"))
                enp1 = next(n for n in saved["nics"] if n["iface"] == "enp1s0")
                self.assertEqual(enp1["role"], "macvtap-wan")
                self.assertEqual(enp1["bridge"], "")
                br_wan = next(b for b in saved["bridges"] if b["name"] == "br-wan")
                self.assertTrue(br_wan["internal"], "emptied DHCP bridge must remain valid as internal")
                self.assertIn(["ip", "link", "set", "enp1s0", "nomaster"], run_cmds)
                self.assertIn(["ip", "addr", "flush", "dev", "enp1s0"], run_cmds)
                self.assertIn(["ip", "link", "set", "enp1s0", "up"], run_cmds)
                m_apply.assert_called_once()

    # --------------------- Issue 1 & 3: HTTP routes (/api/vms/list, nic-attach, dhcp-renew)
    def test_nic_attach_and_dhcp_renew_http_routes(self):
        import threading
        web = _load_appliance_web()
        with tempfile.TemporaryDirectory() as td:
            marker = Path(td) / "initialized"
            marker.write_text("ok\n", encoding="utf-8")
            sess_file = Path(td) / "sessions.json"
            saved = (web.INIT_MARKER, web_auth.SESSION_STORE, dict(web_auth.SESSIONS))
            web.INIT_MARKER = marker
            web_auth.SESSION_STORE = sess_file
            web_auth.SESSIONS.clear()
            token = web.create_session()
            cookie = f"appliance_sid={token}"
            httpd = web.ReusableThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(0))
            port = httpd.server_address[1]
            th = threading.Thread(target=httpd.serve_forever, daemon=True)
            th.start()
            try:
                # Unauthenticated /api/network/dhcp-renew -> 401
                st, _ = self._http_req(port, "POST", "/api/network/dhcp-renew", body={"iface": "br-lan"})
                self.assertEqual(st, 401)

                # GET /api/vms/list includes macvtap_nic_details
                live = [
                    {"name": "enp1s0", "kind": "physical", "master": "br-wan"},
                    {"name": "enp2s0", "kind": "physical", "master": "br-lan"},
                    {"name": "br-lan", "kind": "bridge", "master": ""},
                ]
                ncfg = {
                    "nics": [
                        {"iface": "enp1s0", "role": "bridge-member", "bridge": "br-wan"},
                        {"iface": "enp2s0", "role": "bridge-member", "bridge": "br-lan"},
                    ],
                    "bridges": [{"name": "br-lan"}],
                    "vlans": [],
                }
                with mock.patch.object(vm_mgr, "list_vms", return_value={"available": True, "vms": []}), \
                     mock.patch.object(vm_mgr, "list_templates", return_value=[]), \
                     mock.patch.object(network_mgr, "list_interfaces", return_value=live), \
                     mock.patch.object(network_mgr, "load_network_config", return_value=ncfg):
                    st, payload = self._http_req(port, "GET", "/api/vms/list", cookie)
                    self.assertEqual(st, 200)
                    details = {d["name"]: d for d in payload.get("macvtap_nic_details") or []}
                    self.assertEqual(details["enp1s0"]["bridge"], "br-wan")
                    self.assertEqual(details["enp2s0"]["bridge"], "br-lan")

                # POST /api/vms/nic-attach on bridged NIC -> 409 NIC_IN_BRIDGE
                with mock.patch.object(network_mgr, "get_nic_bridge_membership", return_value={
                    "iface": "enp1s0", "in_bridge": True, "bridge": "br-wan",
                    "role": "bridge-member", "is_active_mgmt": False,
                }) as m_mem, \
                     mock.patch.object(network_mgr, "release_nic_for_macvtap", return_value={
                         "ok": True, "iface": "enp1s0", "detached_from": "br-wan",
                     }) as m_rel, \
                     mock.patch.object(vm_mgr, "attach_vm_nic", return_value={
                         "ok": True, "message": "Attached direct:enp1s0 (virtio) to 'routeros-chr'.",
                     }) as m_att:
                    st, payload = self._http_req(port, "POST", "/api/vms/nic-attach", cookie, body={
                        "name": "routeros-chr", "type": "direct", "target": "enp1s0", "mode": "passthrough",
                    })
                    self.assertEqual(st, 409)
                    self.assertEqual(payload.get("code"), "NIC_IN_BRIDGE")
                    self.assertEqual(payload.get("bridge"), "br-wan")
                    m_att.assert_not_called()
                    m_rel.assert_not_called()

                    # force_detach_bridge=True -> release + attach -> 200
                    st, payload = self._http_req(port, "POST", "/api/vms/nic-attach", cookie, body={
                        "name": "routeros-chr", "type": "direct", "target": "enp1s0",
                        "mode": "passthrough", "force_detach_bridge": True,
                    })
                    self.assertEqual(st, 200)
                    self.assertEqual(payload.get("detached_from_bridge"), "br-wan")
                    m_rel.assert_called_once()
                    m_att.assert_called_once()

                    # Active management NIC + force_detach_bridge=True -> 400
                    m_mem.return_value = {
                        "iface": "enp2s0", "in_bridge": True, "bridge": "br-lan",
                        "role": "bridge-member", "is_active_mgmt": True,
                    }
                    st, payload = self._http_req(port, "POST", "/api/vms/nic-attach", cookie, body={
                        "name": "routeros-chr", "type": "direct", "target": "enp2s0",
                        "mode": "passthrough", "force_detach_bridge": True,
                    })
                    self.assertEqual(st, 400)
                    self.assertIn("active management", payload.get("error", ""))

                # POST /api/network/dhcp-renew -> 200 / 400
                with mock.patch.object(network_mgr, "renew_dhcp", return_value={
                    "ok": True, "iface": "br-lan", "message": "DHCP renewal triggered for 'br-lan'.",
                }) as m_ren:
                    st, payload = self._http_req(port, "POST", "/api/network/dhcp-renew", cookie, body={"iface": "br-lan"})
                    self.assertEqual(st, 200)
                    self.assertEqual(payload.get("iface"), "br-lan")
                    m_ren.assert_called_once_with("br-lan")

                    m_ren.side_effect = ValueError("not a managed DHCP interface")
                    st, payload = self._http_req(port, "POST", "/api/network/dhcp-renew", cookie, body={"iface": "br-transit"})
                    self.assertEqual(st, 400)
            finally:
                httpd.shutdown()
                th.join(timeout=5)
                httpd.server_close()
                web.INIT_MARKER, web_auth.SESSION_STORE, saved_sessions = saved
                web_auth.SESSIONS.clear()
                web_auth.SESSIONS.update(saved_sessions)

    # --------------------- Issue 2: add_bridge_simple in-place order & idempotent no-op
    def test_add_bridge_simple_inplace_order_and_idempotent_noop(self):
        import contextlib
        base_cfg = {
            "schema_version": 2,
            "nics": [
                {"bdf": "0000:02:00.0", "iface": "enp2s0", "mac": "aa:bb:cc:dd:ee:02",
                 "role": "bridge-member", "bridge": "br-lan", "mode": "none", "address": "", "gateway": "", "dns": ""},
            ],
            "bridges": [
                {"name": "br-transit", "internal": True, "vlan_filtering": False, "stp": False, "mtu": "",
                 "mode": "static", "address": "10.254.0.2/30", "gateway": "", "dns": ""},
                {"name": "br-lan", "internal": False, "vlan_filtering": False, "stp": False, "mtu": "",
                 "mode": "dhcp", "address": "", "gateway": "", "dns": ""},
            ],
            "vlans": [],
            "extra_vfio_bdfs": [],
        }
        live_phys = [{"name": "enp2s0", "kind": "physical", "bdf": "0000:02:00.0", "mac": "aa:bb:cc:dd:ee:02"}]

        # 2a. Identical br-transit already live with 10.254.0.2/30 -> unchanged=True, NO apply_network_config_async
        with mock.patch.object(network_mgr, "_config_lock", return_value=contextlib.nullcontext()), \
             mock.patch.object(network_mgr, "load_network_config", return_value=json.loads(json.dumps(base_cfg))), \
             mock.patch.object(network_mgr, "list_interfaces", return_value=live_phys), \
             mock.patch.object(Path, "is_dir", lambda p: str(p) == "/sys/class/net/br-transit"), \
             mock.patch.object(network_mgr, "_bridge_live_has_addr", return_value=True), \
             mock.patch.object(network_mgr, "apply_network_config_async") as m_apply:
            res = network_mgr.add_bridge_simple({
                "name": "br-transit", "ports": [], "internal": True,
                "mode": "static", "address": "10.254.0.2/30", "safe_mode": False,
            })
            self.assertTrue(res["ok"])
            self.assertTrue(res.get("unchanged"))
            m_apply.assert_not_called()

        # 2b. Modifying br-transit preserves index 0 (never deletes & appends to tail!)
        captured = {}

        def fake_apply(cfg, **kw):
            captured["bridges"] = [b["name"] for b in cfg["bridges"]]
            return {"ok": True, "config": cfg}

        with mock.patch.object(network_mgr, "_config_lock", return_value=contextlib.nullcontext()), \
             mock.patch.object(network_mgr, "load_network_config", return_value=json.loads(json.dumps(base_cfg))), \
             mock.patch.object(network_mgr, "list_interfaces", return_value=live_phys), \
             mock.patch.object(Path, "is_dir", lambda p: False), \
             mock.patch.object(network_mgr, "apply_network_config_async", side_effect=fake_apply):
            network_mgr.add_bridge_simple({
                "name": "br-transit", "ports": [], "internal": True,
                "mode": "static", "address": "10.254.0.6/30", "safe_mode": False,
            })
        self.assertEqual(captured["bridges"], ["br-transit", "br-lan"],
                         "updating existing bridge must preserve array index")

    # --------------------- Issue 3: udev offload rule, live tx off, renew_dhcp
    def test_bridge_tx_offload_udev_and_renew_dhcp(self):
        import threading
        udev_rule = REPO_ROOT / "config/includes.chroot/etc/udev/rules.d/81-appliance-bridge-offload.rules"
        self.assertTrue(udev_rule.is_file(), "81-appliance-bridge-offload.rules must exist")
        rule_txt = udev_rule.read_text(encoding="utf-8")
        self.assertNotIn("\r", rule_txt)
        self.assertIn('ATTR{bridge/stp_state}=="*"', rule_txt)
        self.assertIn("ethtool -K %k tx off", rule_txt)

        # _migrate_port_to_bridge_live disables bridge TX checksum offload
        cmds = []
        with mock.patch.object(Path, "is_dir", lambda p: str(p) == "/sys/class/net/br-lan"), \
             mock.patch.object(network_mgr, "_run", side_effect=lambda c, **kw: (cmds.append(list(c)), subprocess.CompletedProcess(c, 0, "", ""))[1]):
            network_mgr._migrate_port_to_bridge_live("br-lan", [], {"name": "br-lan", "mode": "dhcp"}, {})
        self.assertIn(["ethtool", "-K", "br-lan", "tx", "off"], cmds)

        # renew_dhcp validates DHCP-managed interfaces and rejects static bridges
        cfg = {
            "bridges": [
                {"name": "br-lan", "mode": "dhcp"},
                {"name": "br-transit", "mode": "static"},
            ],
            "vlans": [],
            "nics": [],
        }
        with mock.patch.object(Path, "is_dir", lambda p: str(p) in ("/sys/class/net/br-lan", "/sys/class/net/br-lan/bridge", "/sys/class/net/br-transit")), \
             mock.patch.object(network_mgr, "load_network_config", return_value=cfg), \
             mock.patch.object(threading, "Thread") as m_th:
            res = network_mgr.renew_dhcp("br-lan")
            self.assertTrue(res["ok"])
            m_th.assert_called_once()
            with self.assertRaises(ValueError):
                network_mgr.renew_dhcp("br-transit")

    # --------------------- Issue 3: appliance-bridge-dhcp-watch script & unit probe logic
    def test_bridge_dhcp_watch_service_and_probe_logic(self):
        script = REPO_ROOT / "config/includes.chroot/usr/local/sbin/appliance-bridge-dhcp-watch.sh"
        unit = REPO_ROOT / "config/includes.chroot/etc/systemd/system/appliance-bridge-dhcp-watch.service"
        wants = REPO_ROOT / "config/includes.chroot/etc/systemd/system/multi-user.target.wants/appliance-bridge-dhcp-watch.service"

        self.assertTrue(script.is_file())
        self.assertTrue(os.access(script, os.X_OK), "appliance-bridge-dhcp-watch.sh must be +x")
        self.assertTrue(unit.is_file())
        self.assertTrue(wants.is_symlink())
        self.assertEqual(os.readlink(wants), "../appliance-bridge-dhcp-watch.service")
        unit_txt = unit.read_text(encoding="utf-8")
        self.assertNotIn("LogNamespace=", unit_txt, "must not alter the 9 managed LogNamespace services")
        self.assertIn("/usr/local/sbin/appliance-bridge-dhcp-watch.sh", unit_txt)

        r_syn = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
        self.assertEqual(r_syn.returncode, 0, r_syn.stderr)

        # Functional test of --check-bridge with stub ip/ping/networkctl
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            sys_net = root / "sys_net"
            (sys_net / "br-lan").mkdir(parents=True)
            (sys_net / "br-lan" / "ifindex").write_text("5\n", encoding="utf-8")
            lease_dir = root / "leases"
            lease_dir.mkdir()
            (lease_dir / "5").write_text("SERVER_ADDRESS=172.16.0.1\nROUTER=172.16.0.1\n", encoding="utf-8")
            net_json = root / "network.json"
            net_json.write_text(json.dumps({"bridges": [{"name": "br-lan", "mode": "dhcp"}]}), encoding="utf-8")
            reconf_log = root / "reconf.log"
            neigh_log = root / "neigh.log"

            # Stub `ip`
            (fake_bin / "ip").write_text(
                "#!/bin/bash\n"
                "if [ \"$1\" = \"-4\" ] && [ \"$2\" = \"-o\" ]; then\n"
                "  [ \"${FAKE_HAS_IP:-1}\" = \"1\" ] && echo '5: br-lan inet 172.16.0.148/24 brd 172.16.0.255 scope global dynamic br-lan'\n"
                "  exit 0\n"
                "fi\n"
                "if [ \"$1\" = \"neigh\" ] && [ \"$2\" = \"del\" ]; then\n"
                "  echo \"$*\" >> \"" + str(neigh_log) + "\"\n"
                "  exit 0\n"
                "fi\n"
                "if [ \"$1\" = \"neigh\" ] && [ \"$2\" = \"show\" ]; then\n"
                "  [ \"${FAKE_ARP_OK:-0}\" = \"1\" ] && echo '172.16.0.1 lladdr 52:54:00:b5:b3:e1 REACHABLE'\n"
                "  exit 0\n"
                "fi\n"
                "exit 0\n",
                encoding="utf-8",
            )
            (fake_bin / "ping").write_text(
                "#!/bin/bash\n[ \"${FAKE_PING_OK:-0}\" = \"1\" ] && exit 0 || exit 1\n",
                encoding="utf-8",
            )
            (fake_bin / "networkctl").write_text(
                "#!/bin/bash\necho \"$*\" >> \"" + str(reconf_log) + "\"\nexit 0\n",
                encoding="utf-8",
            )
            for b in ("ip", "ping", "networkctl"):
                os.chmod(fake_bin / b, 0o755)

            base_env = {
                **os.environ,
                "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}",
                "APPLIANCE_BRIDGE_DHCP_NET_JSON": str(net_json),
                "APPLIANCE_BRIDGE_DHCP_SYS_NET": str(sys_net),
                "APPLIANCE_BRIDGE_DHCP_LEASE_DIR": str(lease_dir),
                "APPLIANCE_BRIDGE_DHCP_COOLDOWN_SEC": "0",
            }

            # Case 1: old gateway reachable -> evicts stale ARP first, pings OK -> NO reconfigure
            env1 = {**base_env, "APPLIANCE_BRIDGE_DHCP_STATE_DIR": str(root / "st1"),
                    "FAKE_HAS_IP": "1", "FAKE_PING_OK": "1", "FAKE_ARP_OK": "0"}
            r1 = subprocess.run([str(script), "--check-bridge", "br-lan"], env=env1, capture_output=True, text=True)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertTrue(neigh_log.is_file(), "must evict stale neighbor entry before probing")
            self.assertFalse(reconf_log.exists(), "must NOT reconfigure when old DHCP server is still reachable")

            # Case 2: old gateway unreachable -> triggers `networkctl reconfigure br-lan`
            env2 = {**base_env, "APPLIANCE_BRIDGE_DHCP_STATE_DIR": str(root / "st2"),
                    "FAKE_HAS_IP": "1", "FAKE_PING_OK": "0", "FAKE_ARP_OK": "0"}
            r2 = subprocess.run([str(script), "--check-bridge", "br-lan"], env=env2, capture_output=True, text=True)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertIn("reconfigure br-lan", reconf_log.read_text(encoding="utf-8"))

            # Case 3: bridge has NO global IPv4 -> triggers `networkctl reconfigure br-lan`
            reconf_log.unlink()
            env3 = {**base_env, "APPLIANCE_BRIDGE_DHCP_STATE_DIR": str(root / "st3"),
                    "FAKE_HAS_IP": "0", "FAKE_PING_OK": "0", "FAKE_ARP_OK": "0"}
            r3 = subprocess.run([str(script), "--check-bridge", "br-lan"], env=env3, capture_output=True, text=True)
            self.assertEqual(r3.returncode, 0, r3.stderr)
            self.assertIn("reconfigure br-lan", reconf_log.read_text(encoding="utf-8"))

    # --------------------- Frontend wiring + i18n parity + module boundary
    def test_frontend_macvtap_transit_and_dhcp_renew_wiring(self):
        js = read_frontend_js(self.WEB_SHARE)
        i18n = (self.WEB_SHARE / "i18n.js").read_text(encoding="utf-8")
        for tok in (
            "macvtap_nic_details", "NIC_IN_BRIDGE", "force_detach_bridge",
            "window._openConfirm", "quickTransitExists", "net_transit_exists",
            "window._renewDhcp", "/api/network/dhcp-renew",
        ):
            self.assertIn(tok, js, f"frontend js missing {tok}")
        for key in (
            "nic_in_bridge_title", "nic_in_bridge_msg", "nic_in_bridge_confirm",
            "nic_in_bridge_active_err", "net_transit_exists",
        ):
            self.assertIn(f"{key}:", i18n, f"i18n.js missing {key}")


class TestAuditImmediateFixes(unittest.TestCase):
    """Audit remediation batch: remote-backup sort/prune isolation, blank-USB
    rollback fallback-IP recovery, eBPF/nft FakeIP management-port blackhole,
    fail-closed binary checksums + dropped-privilege probes, IPv6 bypass guidance,
    WireGuard/USB-unmount/nftables atomic-write hardening, and the OTA pubkey gate.
    """

    # ---- A-04 + OP-01: remote backup chronological sort & prune prefix isolation
    def test_remote_backup_rfc1123_sort_and_prune_prefix_isolation(self):
        # RFC1123 string comparison orders "Sun, 03 Jan 2027" BEFORE
        # "Sun, 29 Nov 2026" by day-of-month; our key must put 2027 first.
        k_new = remote_backup_mgr._backup_sort_key({"name": "state-host-20270103-033000.tar.gz", "last_modified": "Sun, 03 Jan 2027 03:30:00 GMT"})
        k_old = remote_backup_mgr._backup_sort_key({"name": "state-host-20261129-033000.tar.gz", "last_modified": "Sun, 29 Nov 2026 03:30:00 GMT"})
        self.assertGreater(k_new[0], k_old[0])
        # Fallback to parsed last_modified (no filename timestamp) is also chronological
        a = remote_backup_mgr._backup_sort_key({"name": "backup-a.tar.gz", "last_modified": "Sun, 03 Jan 2027 03:30:00 GMT"})
        b = remote_backup_mgr._backup_sort_key({"name": "backup-b.tar.gz", "last_modified": "Sun, 29 Nov 2026 03:30:00 GMT"})
        self.assertGreater(a[0], b[0])
        # ISO-8601 (S3 LastModified) also parses
        iso = remote_backup_mgr._parse_http_timestamp("2027-01-03T03:30:00.000Z")
        self.assertIsNotNone(iso)

        # Prune must delete ONLY this host's timestamped snapshots.
        cfg = {"provider": "webdav", "filename_mode": "timestamped", "keep_count": 2,
               "webdav_url": "https://example.invalid/dav/", "tls_verify": True}
        items = [
            {"name": "state-host1-20270101-000000.tar.gz"},
            {"name": "state-host1-20261201-000000.tar.gz"},
            {"name": "state-host1-20261101-000000.tar.gz"},
            {"name": "state-otherhost-20261201-000000.tar.gz"},
            {"name": "state-host1.tar.gz"},
            {"name": "manual-backup.tar.gz"},
        ]
        deleted = []
        def fake_list():
            return {"ok": True, "provider": "webdav", "items": list(items)}
        def fake_http(method, url, headers=None, body=b"", tls_verify=True, timeout=30, max_resp_bytes=20 * 1024 * 1024):
            if method == "DELETE":
                deleted.append(url)
            return 204, {}, b""
        with mock.patch.object(remote_backup_mgr, "_safe_hostname", return_value="host1"), \
             mock.patch.object(remote_backup_mgr, "list_remote_backups", side_effect=fake_list), \
             mock.patch.object(remote_backup_mgr, "_http_request", side_effect=fake_http):
            pruned = remote_backup_mgr._prune_old_backups(cfg)
        self.assertEqual(pruned, 1)
        self.assertEqual(len(deleted), 2)  # main archive + .sha256 sidecar
        self.assertIn("state-host1-20261101-000000.tar.gz", deleted[0])
        joined = "\n".join(deleted)
        self.assertNotIn("state-otherhost-20261201-000000.tar.gz", joined)
        self.assertNotIn("state-host1.tar.gz", joined)
        self.assertNotIn("manual-backup.tar.gz", joined)

    # ---- B-02: blank-USB rollback must recover appliance-fallback-ip.service
    def test_rollback_restarts_fallback_ip_when_no_network_json(self):
        import contextlib
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            net_json = td_p / "network.json"
            net_dir = td_p / "netdir"
            net_dir.mkdir()
            rollback_dir = td_p / "rollback"
            rollback_dir.mkdir()
            state_file = td_p / "rollback-net.json"
            restart_calls = []
            def fake_run(cmd, timeout=30, log_err=False):
                restart_calls.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, "", "")

            def _patch_ctx(**overrides):
                ctx = {
                    "NET_JSON": mock.patch.object(network_mgr, "NET_JSON", net_json),
                    "NET_DIR": mock.patch.object(network_mgr, "NET_DIR", net_dir),
                    "ROLLBACK_DIR": mock.patch.object(network_mgr, "ROLLBACK_DIR", rollback_dir),
                    "NET_ROLLBACK_STATE_FILE": mock.patch.object(network_mgr, "NET_ROLLBACK_STATE_FILE", state_file),
                    "list_interfaces": mock.patch.object(network_mgr, "list_interfaces", return_value=[]),
                    "_apply_networkd_now": mock.patch.object(network_mgr, "_apply_networkd_now"),
                    "_config_lock": mock.patch.object(network_mgr, "_config_lock", return_value=contextlib.nullcontext()),
                    "_run": mock.patch.object(network_mgr, "_run", side_effect=fake_run),
                    "_log": mock.patch.object(network_mgr, "_log"),
                }
                ctx.update(overrides)
                return ctx

            # Case A: no network.json -> fallback-ip service must restart
            network_mgr._ROLLBACK_STATE["pending"] = True
            ctx = _patch_ctx()
            with contextlib.ExitStack() as stack:
                for v in ctx.values():
                    stack.enter_context(v)
                network_mgr._perform_rollback([])
            self.assertTrue(any(c == ["systemctl", "restart", "appliance-fallback-ip.service"] for c in restart_calls), restart_calls)

            # Case B: rollback restores a backed-up network.json -> no fallback-ip restart
            restart_calls.clear()
            rollback_dir.mkdir(parents=True, exist_ok=True)
            (rollback_dir / "network.json").write_text('{"nics": []}\n', encoding="utf-8")
            norm = {"_bridge_ports": {}, "bridges": [], "_phys_by_name": {}, "nics": []}
            network_mgr._ROLLBACK_STATE["pending"] = True
            ctx = _patch_ctx(
                load_network_config=mock.patch.object(network_mgr, "load_network_config", return_value={}),
                validate_and_normalize=mock.patch.object(network_mgr, "validate_and_normalize", return_value=norm),
            )
            with contextlib.ExitStack() as stack:
                for v in ctx.values():
                    stack.enter_context(v)
                network_mgr._perform_rollback([])
            self.assertFalse(any(c == ["systemctl", "restart", "appliance-fallback-ip.service"] for c in restart_calls), restart_calls)
            network_mgr._ROLLBACK_STATE["pending"] = False

    # ---- C-05: eBPF & nft TPROXY FakeIP 22/8080 blackhole removal
    def test_ebpf_mgmt_port_removed_and_tproxy_pre_routing_guard(self):
        import re
        src_c = (REPO_ROOT / "src/ebpf/sb_tproxy.bpf.c").read_text(encoding="utf-8")
        share_c = (REPO_ROOT / "config/includes.chroot/usr/local/share/appliance-ebpf/sb_tproxy.bpf.c").read_text(encoding="utf-8")
        self.assertEqual(src_c, share_c, "two sb_tproxy.bpf.c copies must be byte-identical")
        self.assertNotIn("is_mgmt_tcp_port", src_c)
        for tok in ("bpf_htons(22)", "bpf_htons(179)", "bpf_htons(8080)"):
            self.assertNotIn(tok, src_c)
        bpf_o = REPO_ROOT / "config/includes.chroot/usr/local/lib/appliance-ebpf/sb_tproxy.bpf.o"
        bpf_c = REPO_ROOT / "src/ebpf/sb_tproxy.bpf.c"
        self.assertTrue(bpf_o.is_file() and bpf_o.stat().st_size > 1024)
        # Fresh git checkouts write files in alphabetical order ('config/' before 'src/'),
        # so compare git commit timestamps when both files are clean in the working tree,
        # and fall back to filesystem mtime when either file has local edits.
        git_dirty = True
        try:
            git_base = ["git", "-c", "safe.directory=*", "-C", str(REPO_ROOT)]
            st = subprocess.run(
                git_base + ["status", "--porcelain", "--", str(bpf_c), str(bpf_o)],
                capture_output=True, text=True, timeout=10,
            )
            if st.returncode == 0 and not st.stdout.strip():
                ct_o = subprocess.run(
                    git_base + ["log", "-1", "--format=%ct", "--", str(bpf_o)],
                    capture_output=True, text=True, timeout=10,
                )
                ct_c = subprocess.run(
                    git_base + ["log", "-1", "--format=%ct", "--", str(bpf_c)],
                    capture_output=True, text=True, timeout=10,
                )
                if ct_o.returncode == 0 and ct_c.returncode == 0 and ct_o.stdout.strip() and ct_c.stdout.strip():
                    self.assertGreaterEqual(int(ct_o.stdout.strip()), int(ct_c.stdout.strip()))
                    git_dirty = False
        except OSError:
            pass
        if git_dirty:
            self.assertGreaterEqual(bpf_o.stat().st_mtime, bpf_c.stat().st_mtime)

        tproxy = (SBIN_DIR / "appliance-proxy-tproxy").read_text(encoding="utf-8")
        m = re.search(r"chain prerouting \{.*?\n    \}", tproxy, re.S)
        self.assertTrue(m, "prerouting chain block not found")
        pre_block = m.group(0)
        self.assertNotIn("tcp dport { 22, 179, 8080 } return", pre_block)
        self.assertNotIn("tcp sport { 22, 179, 8080 } return", pre_block)
        self.assertIn("fib daddr type local return", pre_block)

    # ---- C-01 + C-08: fail-closed checksums, dropped-privilege probe, dead code
    def test_binary_checksum_fail_closed_and_dropped_probe(self):
        with tempfile.TemporaryDirectory() as td:
            fp = Path(td) / "sing-box-1.14.4-linux-amd64.tar.gz"
            fp.write_bytes(b"DATA" * 32)
            # Missing checksum URL -> fail-closed; allow_unverified downgrades
            with self.assertRaises(ValueError):
                gw_binaries._verify_upstream_sha256(fp, fp.name, "")
            self.assertEqual(gw_binaries._verify_upstream_sha256(fp, fp.name, "", allow_unverified=True), "")
            # Fetch failure -> fail-closed; allow_unverified downgrades
            with mock.patch("urllib.request.urlopen", side_effect=OSError("boom")):
                with self.assertRaises(ValueError):
                    gw_binaries._verify_upstream_sha256(fp, fp.name, "https://example.invalid/c.txt")
            with mock.patch("urllib.request.urlopen", side_effect=OSError("boom")):
                self.assertEqual(gw_binaries._verify_upstream_sha256(fp, fp.name, "https://example.invalid/c.txt", allow_unverified=True), "")
            # Checksum file without matching entry -> fail-closed; allow_unverified downgrades
            class _FakeResp:
                def __init__(self, txt): self._b = txt.encode("utf-8")
                def __enter__(self): return self
                def __exit__(self, *a): return False
                def read(self, n=-1): return self._b
            other = "a" * 64
            with mock.patch("urllib.request.urlopen", return_value=_FakeResp(f"{other}  other.tar.gz\n")):
                with self.assertRaises(ValueError):
                    gw_binaries._verify_upstream_sha256(fp, fp.name, "https://example.invalid/c.txt")
            with mock.patch("urllib.request.urlopen", return_value=_FakeResp(f"{other}  other.tar.gz\n")):
                self.assertEqual(gw_binaries._verify_upstream_sha256(fp, fp.name, "https://example.invalid/c.txt", allow_unverified=True), "")
            # Mismatch is ALWAYS hard-rejected, even with allow_unverified=True
            bad = "0" * 64
            with mock.patch("urllib.request.urlopen", return_value=_FakeResp(f"{bad}  {fp.name}\n")):
                with self.assertRaises(ValueError):
                    gw_binaries._verify_upstream_sha256(fp, fp.name, "https://example.invalid/c.txt", allow_unverified=True)

        # Dropped-privilege probe: root -> subprocess.run(user=proxy, group=proxy)
        with mock.patch.object(gw_binaries.os, "geteuid", return_value=0), \
             mock.patch.object(gw_binaries.subprocess, "run", return_value=subprocess.CompletedProcess(["x"], 0, "v1\n", "")) as sp:
            gw_binaries._run_dropped(["/tmp/sb", "version"], timeout=10)
        self.assertTrue(sp.called)
        self.assertEqual(sp.call_args.kwargs.get("user"), "proxy")
        self.assertEqual(sp.call_args.kwargs.get("group"), "proxy")
        # Non-root -> gw_common._run (unit-test / mocked path)
        with mock.patch.object(gw_binaries.os, "geteuid", return_value=1000), \
             mock.patch.object(gw_binaries.gw_common, "_run", return_value=subprocess.CompletedProcess(["x"], 0, "", "")) as grun:
            gw_binaries._run_dropped(["/tmp/sb", "version"], timeout=10)
        self.assertTrue(grun.called)
        # Dead code removed
        self.assertFalse(hasattr(gw_binaries, "install_engine_binary_bytes"))
        self.assertFalse(hasattr(gw_binaries, "_install_validated_binary"))

    def test_install_engine_from_github_fail_closed_and_unverified_flag(self):
        class _FakeResp:
            headers = {}
            def __init__(self, data): self._d = data; self._done = False
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self, n=-1):
                if self._done:
                    return b""
                self._done = True
                return self._d if n < 0 else self._d[:n]
        blob = b"\x1f\x8bFAKE"
        # Pinned version + checksum resolution failure is fail-closed by default
        with mock.patch.object(gw_binaries.gw_common, "_host_go_arch", return_value="amd64"), \
             mock.patch.object(gw_binaries, "_find_singbox_checksum_url", side_effect=RuntimeError("no checksum")):
            with self.assertRaises(RuntimeError):
                gw_binaries.install_engine_from_github("sing-box", version="1.14.4", persist_usb=False)
        # allow_unverified=True proceeds and flags sha256_unverified
        with mock.patch.object(gw_binaries.gw_common, "_host_go_arch", return_value="amd64"), \
             mock.patch.object(gw_binaries, "_find_singbox_checksum_url", side_effect=RuntimeError("no checksum")), \
             mock.patch.object(gw_binaries, "_verify_upstream_sha256", return_value=""), \
             mock.patch.object(gw_binaries, "_extract_engine_binary_to_file", return_value=len(blob)), \
             mock.patch.object(gw_binaries, "_install_validated_binary_file", return_value={"ok": True, "version": "1.14.4"}), \
             mock.patch("urllib.request.urlopen", return_value=_FakeResp(blob)):
            res = gw_binaries.install_engine_from_github("sing-box", version="1.14.4", persist_usb=False, allow_unverified=True)
        self.assertTrue(res["ok"])
        self.assertTrue(res.get("sha256_unverified"))

    # ---- C-03: IPv6 bypass guidance i18n symmetry
    def test_ipv4_only_guidance_wiring_and_i18n(self):
        share = REPO_ROOT / "config/includes.chroot/usr/local/share/appliance-web"
        idx = (share / "index.html").read_text(encoding="utf-8")
        js = read_frontend_js(share)
        i18n = (share / "i18n.js").read_text(encoding="utf-8")
        self.assertIn("ipv4_only", idx)
        self.assertIn("gw_dns_strategy_note", idx)
        self.assertIn("srAdvDnsStrategy", idx)
        self.assertIn("srAdvDnsStrategy", js)
        self.assertEqual(i18n.count("gw_dns_strategy_note:"), 2, "IPv6 bypass note must exist in en+zh")
        self.assertEqual(i18n.count("gw_bin_allow_unverified:"), 2, "allow-unverified label must exist in en+zh")

    # ---- B-05: WireGuard bring-up failure must not silently return ok
    def test_wg_upsert_bring_up_failure_raises(self):
        with tempfile.TemporaryDirectory() as td:
            wg_dir = Path(td)
            with mock.patch.object(wg_common, "APP_CONF_DIR", wg_dir), \
                 mock.patch.object(wg_core, "WG_DIR", wg_dir), \
                 mock.patch.object(wg_core, "WG_JSON", wg_dir / "wireguard.json"), \
                 mock.patch.object(wg_core, "derive_wg_pubkey", return_value="PUBKEY_A="), \
                 mock.patch.object(wg_core, "_sync_wg_autostart"), \
                 mock.patch.object(fw_nft, "apply_firewall_config"), \
                 mock.patch.object(wg_common, "_run", return_value=subprocess.CompletedProcess(["systemctl"], 1, "", "boom")):
                with self.assertRaises(RuntimeError):
                    wg_core.upsert_wg_interface({
                        "name": "wg0", "address": "10.10.0.2/24", "private_key": "PRIVKEY_A=",
                        "peers": [{"name": "hub", "public_key": "HUB_PUB=", "allowed_ips": "10.10.0.0/24", "endpoint": "vpn.example:51820"}],
                    })

    # ---- A-02: persistence mount lazy-unmount fallback after 5 failures
    def test_mount_persistence_lazy_unmount_fallback(self):
        calls = []
        def rec_run(cmd, timeout=60):
            calls.append(cmd)
            if cmd[0] == "mount":
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if len(cmd) >= 2 and cmd[0] == "umount" and cmd[1] == "-l":
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if cmd[0] == "umount":
                return subprocess.CompletedProcess(cmd, 1, "", "device is busy")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        with tempfile.TemporaryDirectory() as td:
            mnt = Path(td) / "mnt"
            with mock.patch.object(persistence_mgr, "find_persistence_device", return_value="/dev/sda3"), \
                 mock.patch.object(persistence_mgr, "USB_MNT_DIR", mnt), \
                 mock.patch.object(persistence_mgr, "_run", side_effect=rec_run), \
                 mock.patch.object(persistence_mgr.os, "sync"):
                with persistence_mgr.mount_persistence("rw"):
                    pass
        normal = [c for c in calls if c[0] == "umount" and (len(c) < 2 or c[1] != "-l")]
        lazy = [c for c in calls if len(c) >= 2 and c[0] == "umount" and c[1] == "-l"]
        self.assertEqual(len(normal), 5, calls)
        self.assertEqual(len(lazy), 1, calls)

    # ---- OP-04: nftables.conf write must be atomic (tmp + fsync + chmod 0o644 + os.replace)
    def test_fw_nft_atomic_write_helper(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sub" / "nftables.conf"
            fw_nft._atomic_write_text(p, "hello\n", mode=0o644)
            self.assertEqual(p.read_text(encoding="utf-8"), "hello\n")
            self.assertEqual(p.stat().st_mode & 0o777, 0o644)
            self.assertEqual([x.name for x in p.parent.iterdir()], ["nftables.conf"])
            fw_nft._atomic_write_text(p, "world\n")
            self.assertEqual(p.read_text(encoding="utf-8"), "world\n")
            self.assertEqual([x.name for x in p.parent.iterdir()], ["nftables.conf"])

    def test_apply_firewall_config_writes_atomically(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            nft_conf = td_p / "nftables.conf"
            fw_json = td_p / "firewall.json"
            written = {}
            def fake_atomic(path, text, mode=0o644):
                written[str(path)] = text
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
                os.chmod(path, mode)
            def fake_run(cmd, timeout=30):
                return subprocess.CompletedProcess(cmd, 0, "", "")
            cfg_in = {"input_policy": "drop", "forward_policy": "accept", "ip_forward": True, "custom_tables": []}
            with mock.patch.object(fw_nft, "NFT_CONF", nft_conf), \
                 mock.patch.object(fw_nft, "FW_JSON", fw_json), \
                 mock.patch.object(fw_nft, "_atomic_write_text", side_effect=fake_atomic), \
                 mock.patch.object(fw_nft, "render_nftables_conf", return_value="# rendered\n"), \
                 mock.patch.object(fw_nft.wg_common, "_run", side_effect=fake_run), \
                 mock.patch.object(fw_nft.wg_common, "APP_CONF_DIR", td_p), \
                 mock.patch.object(fw_nft.fw_rules, "load_fw_config", return_value={}), \
                 mock.patch.object(fw_nft.fw_rules, "default_fw_config", return_value={"input_policy": "drop", "forward_policy": "accept", "ip_forward": True, "custom_tables": []}), \
                 mock.patch.object(fw_nft.fw_rollback, "_apply_ip_forward"), \
                 mock.patch.object(fw_nft.fw_rollback, "_reapply_ebpf_fw_if_active"), \
                 mock.patch.object(wg_core, "load_wg_config", return_value={"interfaces": []}):
                fw_nft.apply_firewall_config(cfg_in, safe_mode=False)
            self.assertIn(str(nft_conf), written)
            self.assertEqual(written[str(nft_conf)], "# rendered\n")
            self.assertIn(str(fw_json), written)
            self.assertEqual(nft_conf.stat().st_mode & 0o777, 0o644)

    # ---- A-05: verify-release.sh gates the OTA embedded public key
    def test_verify_release_has_ota_pubkey_gate(self):
        vrs = (REPO_ROOT / "tools/verify-release.sh").read_text(encoding="utf-8")
        self.assertIn("ota-pubkey.pem", vrs)
        self.assertIn("openssl pkey -pubin", vrs)
        self.assertIn("build-info.json", vrs)
        pubkey = REPO_ROOT / "config/includes.chroot/usr/share/appliance/ota-pubkey.pem"
        self.assertTrue(pubkey.is_file() and pubkey.stat().st_size > 0)


class TestRoleBasedEbpfInterfaceResolution(unittest.TestCase):
    """eBPF TC ingress & LAN IP detection must follow the kernel primary-route role, never a hardcoded br-lan/br-transit name."""

    def _load_sb_ebpf_ctl(self, name: str = "appliance_sb_ebpf_role"):
        loader = importlib.machinery.SourceFileLoader(name, str(SBIN_DIR / "appliance-sb-ebpf"))
        spec = importlib.util.spec_from_loader(name, loader)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    @staticmethod
    def _fake_run(routes: list, addrs: list):
        def _run(cmd, timeout=12):
            argv = [str(c) for c in (cmd or [])]
            if argv[:5] == ["ip", "-4", "-j", "route", "show"] and "default" in argv:
                return subprocess.CompletedProcess(cmd, 0, json.dumps(routes), "")
            if argv[:5] == ["ip", "-4", "-j", "addr", "show"]:
                return subprocess.CompletedProcess(cmd, 0, json.dumps(addrs), "")
            return subprocess.CompletedProcess(cmd, 1, "", "unexpected command")
        return _run

    @staticmethod
    def _patch_net_exists(devs):
        allowed = {f"/sys/class/net/{d}" for d in devs}
        real_exists = Path.exists

        def _side(p, *args):
            s = str(p)
            if real_exists(p):
                return True
            return s in allowed or (s.endswith("/bridge") and s.split("/")[-2] in allowed)

        return mock.patch.object(Path, "exists", autospec=True, side_effect=_side)

    def test_auto_resolves_primary_egress_by_min_metric(self):
        mod = self._load_sb_ebpf_ctl()
        routes = [
            {"dev": "wg0", "metric": 0},
            {"dev": "enp3s0", "metric": 200},
            {"dev": "br-custom", "metric": 50},
        ]
        mod._run = self._fake_run(routes, [])
        with self._patch_net_exists(["wg0", "enp3s0", "br-custom"]):
            self.assertEqual(mod.resolve_attach_ifaces("auto"), ["br-custom"])
            self.assertEqual(mod._detect_primary_egress_iface(), "br-custom")

    def test_legacy_br_lan_spec_falls_back_to_primary_route_iface(self):
        mod = self._load_sb_ebpf_ctl()
        routes = [{"dev": "vmbr0", "metric": 100}]
        mod._run = self._fake_run(routes, [])
        with self._patch_net_exists(["vmbr0"]):
            # "br-lan" no longer exists -> smooth migration to the role-based primary egress iface
            self.assertEqual(mod.resolve_attach_ifaces("br-lan"), ["vmbr0"])

    def test_explicit_multi_iface_spec_preserved(self):
        mod = self._load_sb_ebpf_ctl()
        mod._run = self._fake_run([], [])
        with self._patch_net_exists(["br-custom", "br-iot", "lo"]):
            self.assertEqual(mod.resolve_attach_ifaces("br-custom,br-iot"), ["br-custom", "br-iot"])
            self.assertEqual(mod.resolve_attach_ifaces("br-custom; br-iot , lo"), ["br-custom", "br-iot"])

    def test_bird_transit_symmetric_iface_appended_by_transit_host_ip(self):
        mod = self._load_sb_ebpf_ctl()
        routes = [{"dev": "br-custom", "metric": 50}]
        addrs = [
            {"ifname": "lo", "addr_info": [{"local": "127.0.0.1"}]},
            {"ifname": "br-custom", "addr_info": [{"local": "192.168.5.1"}]},
            {"ifname": "tr-sym0", "addr_info": [{"local": "10.254.0.2"}]},
        ]
        mod._run = self._fake_run(routes, addrs)
        with tempfile.TemporaryDirectory() as td:
            bird_json = Path(td) / "bird.json"
            bird_json.write_text(json.dumps({"enabled": True, "mode": "transit-symmetric", "transit_host_ip": "10.254.0.2"}), encoding="utf-8")
            with mock.patch.object(mod, "BIRD_JSON", bird_json), self._patch_net_exists(["br-custom", "tr-sym0"]):
                self.assertEqual(mod.resolve_attach_ifaces("auto"), ["br-custom", "tr-sym0"])
        # Symmetric iface must be resolved by IP, never a hardcoded bridge name
        sb_src = (SBIN_DIR / "appliance-sb-ebpf").read_text(encoding="utf-8")
        self.assertNotIn('candidates.append("br-transit")', sb_src)
        self.assertIn("transit_host_ip", sb_src)

    def test_reconcile_migrates_or_refreshes(self):
        mod = self._load_sb_ebpf_ctl()
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            pin = tmp / "bpf"
            pin.mkdir()
            (pin / "tc_tproxy_ingress").write_text("x", encoding="utf-8")
            state = tmp / "state.json"
            mod.PIN_DIR = pin
            mod.STATE_FILE = state
            mod.PROFILE_JSON = tmp / "profile.json"
            mod.SINGBOX_JSON = tmp / "singbox.json"

            # Case 1: active iface list changed -> do_up() migration
            state.write_text(json.dumps({"active": True, "ifaces": ["br-old"]}), encoding="utf-8")
            mod._run = self._fake_run([{"dev": "br-new", "metric": 10}], [])
            up_calls, reload_calls = [], []
            mod.do_up = lambda: (up_calls.append(1), {"ifaces": ["br-new"]})[1]
            mod.do_reload_maps = lambda: (reload_calls.append(1), {"lpm_entries": 7})[1]
            with self._patch_net_exists(["br-new"]):
                out = mod.do_reconcile()
            self.assertTrue(out["ok"] and out["changed"] and out["ifaces"] == ["br-new"])
            self.assertEqual(len(up_calls), 1)
            self.assertEqual(len(reload_calls), 0)

            # Case 2: iface unchanged -> only refresh LPM maps
            state.write_text(json.dumps({"active": True, "ifaces": ["br-new"]}), encoding="utf-8")
            up_calls.clear()
            reload_calls.clear()
            with self._patch_net_exists(["br-new"]):
                out = mod.do_reconcile()
            self.assertTrue(out["ok"] and not out["changed"])
            self.assertEqual(len(up_calls), 0)
            self.assertEqual(len(reload_calls), 1)

            # Case 3: eBPF inactive -> quiet no-op
            (pin / "tc_tproxy_ingress").unlink()
            up_calls.clear()
            reload_calls.clear()
            out = mod.do_reconcile()
            self.assertEqual(out, {"ok": True, "active": False, "changed": False})
            self.assertEqual(len(up_calls) + len(reload_calls), 0)

    def test_mirage_compile_resolves_auto_to_real_iface(self):
        import sb_common
        with mock.patch.object(sb_common, "detect_primary_egress_iface", return_value="br0"):
            cfg, _warnings = sb_compile.compile_to_mirage({"transparent": {"lan_iface": "auto"}})
            iface = cfg["inbounds"][0]["interface"]
            self.assertEqual(iface, "br0")
            self.assertNotEqual(iface, "auto")
        # Explicit user interface is preserved verbatim
        cfg2, _w2 = sb_compile.compile_to_mirage({"transparent": {"lan_iface": "br0"}})
        self.assertEqual(cfg2["inbounds"][0]["interface"], "br0")
        # Default profile ships lan_iface=auto
        self.assertEqual(sb_profile.default_gateway_profile()["transparent"]["lan_iface"], "auto")

    def test_primary_lan_ip_follows_default_route_iface(self):
        routes = [{"dev": "br0", "metric": 100}]
        addrs = [
            {"ifname": "lo", "addr_info": [{"local": "127.0.0.1"}]},
            {"ifname": "br-lan", "addr_info": [{"local": "192.168.1.1"}]},
            {"ifname": "br0", "addr_info": [{"local": "10.0.0.1"}]},
        ]

        def _run(cmd, timeout=30, log_err=False):
            argv = [str(c) for c in (cmd or [])]
            if argv[:5] == ["ip", "-4", "-j", "route", "show"] and "default" in argv:
                return subprocess.CompletedProcess(cmd, 0, json.dumps(routes), "")
            if argv[:5] == ["ip", "-4", "-j", "addr", "show"]:
                return subprocess.CompletedProcess(cmd, 0, json.dumps(addrs), "")
            return subprocess.CompletedProcess(cmd, 1, "", "unexpected command")

        with mock.patch.object(gw_common, "_run", side_effect=_run), \
                mock.patch.object(Path, "exists", autospec=True, return_value=False):
            self.assertEqual(gw_ssshare._detect_primary_lan_ip(), "10.0.0.1")

    def test_frontend_auto_defaults_and_i18n_parity(self):
        import re
        html = (REPO_ROOT / "config/includes.chroot/usr/local/share/appliance-web/index.html").read_text(encoding="utf-8")
        self.assertIn('id="gwLanIface"', html)
        lan_input = next(ln for ln in html.splitlines() if 'id="gwLanIface"' in ln)
        self.assertIn('value="auto"', lan_input)
        self.assertIn('placeholder="auto"', lan_input)

        js = read_frontend_js()
        self.assertIn('lan_iface: "auto"', js)
        self.assertIn('value.trim() || "auto"', js)
        self.assertIn('(p.transparent && p.transparent.lan_iface) || "auto"', js)
        self.assertIn("auto \\u2192", js)  # badge shows `auto → <resolved ifaces>`

        i18n = (REPO_ROOT / "config/includes.chroot/usr/local/share/appliance-web/i18n.js").read_text(encoding="utf-8")
        self.assertIn("gw_lan_iface_auto_hint:", i18n)
        self.assertEqual(i18n.count("gw_lan_iface_auto_hint:"), 2)
        m_zh = re.search(r"\bzh\s*:\s*\{", i18n)
        m_en = re.search(r"\ben\s*:\s*\{", i18n)
        self.assertTrue(m_en and m_zh and m_en.start() < m_zh.start())
        en_sec, zh_sec = i18n[m_en.end():m_zh.start()], i18n[m_zh.end():]
        en_keys = set(re.findall(r"^\s*([A-Za-z0-9_]+)\s*:", en_sec, re.M))
        zh_keys = set(re.findall(r"^\s*([A-Za-z0-9_]+)\s*:", zh_sec, re.M))
        self.assertEqual(en_keys, zh_keys)


class TestCgroupTmpfsIsolationFixes(unittest.TestCase):
    """toram tmpfs hardening: cgroup v2 charges tmpfs (shmem) writes to the
    writing process's cgroup, so heavy engine-binary work and /run/vm syncs must
    never pile into appliance-web.service's 192M limit. Covers zero-copy
    same-directory installs, transient-unit isolation via systemd-run, the
    --isolated-op child entrypoint and the MemoryHigh headroom bump."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    # ---- zero-copy atomic replace in _install_validated_binary_file
    def test_install_validated_binary_zero_copy_same_dir(self):
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        target = bin_dir / "sing-box"
        tmp_p = bin_dir / ".sing-box-elf-xyz"
        payload = b"\x7fELF" + b"\x00" * 256
        tmp_p.write_bytes(payload)
        with mock.patch.object(gw_binaries, "SINGBOX_LOCAL_BIN", target), \
             mock.patch.object(gw_binaries, "_run_dropped",
                               return_value=subprocess.CompletedProcess(["v"], 0, "1.14.4\n", "")), \
             mock.patch.object(gw_binaries.gw_common, "_run",
                               return_value=subprocess.CompletedProcess(["sys"], 0, "inactive\n", "")), \
             mock.patch.object(gw_binaries, "get_binary_info", return_value={"installed": True}), \
             mock.patch.object(gw_binaries.shutil, "copy2") as m_copy:
            res = gw_binaries._install_validated_binary_file("sing-box", tmp_p, persist_usb=False)
        self.assertTrue(res["ok"])
        self.assertEqual(target.read_bytes(), payload)
        self.assertFalse((bin_dir / "sing-box.new").exists(),
                         "same-dir install must not create a .new staging copy (shmem double-charge)")
        m_copy.assert_not_called()
        self.assertEqual(target.stat().st_mode & 0o777, 0o755, "chmod 0o755 must survive the replace")

    def test_install_validated_binary_cross_dir_failure_cleans_staging(self):
        src_dir = self.root / "src"
        tgt_dir = self.root / "tgt"
        src_dir.mkdir()
        tgt_dir.mkdir()
        tmp_p = src_dir / ".mirage-rs-elf-abc"
        tmp_p.write_bytes(b"\x7fELF" + b"\x01" * 128)
        target = tgt_dir / "mirage-rs"
        with mock.patch.object(gw_binaries, "MIRAGE_BIN", target), \
             mock.patch.object(gw_binaries, "_run_dropped",
                               return_value=subprocess.CompletedProcess(["v"], 0, "1.0\n", "")), \
             mock.patch.object(gw_binaries.gw_common, "_run",
                               return_value=subprocess.CompletedProcess(["sys"], 0, "inactive\n", "")), \
             mock.patch.object(gw_binaries.os, "replace", side_effect=OSError("boom")):
            with self.assertRaises(OSError):
                gw_binaries._install_validated_binary_file("mirage-rs", tmp_p, persist_usb=False)
        self.assertFalse((tgt_dir / "mirage-rs.new").exists(),
                         "failed cross-dir install must not leave a .new zombie (70 MiB tmpfs leak)")
        self.assertFalse(target.exists())

    # ---- _should_isolate_cgroup gating
    def test_should_isolate_cgroup_gating(self):
        cg = self.root / "cgroup"
        sysdir = self.root / "systemd-system"
        sysdir.mkdir()
        # Inside appliance-web.service with systemd-run available -> isolate
        cg.write_text("0::/system.slice/appliance-web.service\n1:name=systemd:/\n", encoding="utf-8")
        with mock.patch.object(gw_binaries, "_SELF_CGROUP_PATH", cg), \
             mock.patch.object(gw_binaries, "_SYSTEMD_SYSTEM_DIR", sysdir), \
             mock.patch.object(gw_binaries.shutil, "which", return_value="/usr/bin/systemd-run"), \
             mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("APPLIANCE_BIN_ISOLATED", None)
            self.assertTrue(gw_binaries._should_isolate_cgroup())
        # Already inside the APPLIANCE_BIN_ISOLATED=1 child -> never recurse
        with mock.patch.object(gw_binaries, "_SELF_CGROUP_PATH", cg), \
             mock.patch.object(gw_binaries, "_SYSTEMD_SYSTEM_DIR", sysdir), \
             mock.patch.object(gw_binaries.shutil, "which", return_value="/usr/bin/systemd-run"), \
             mock.patch.dict(os.environ, {"APPLIANCE_BIN_ISOLATED": "1"}):
            self.assertFalse(gw_binaries._should_isolate_cgroup())
        # Not inside appliance-web.service -> direct in-process path
        cg.write_text("0::/user.slice/user-0.slice/session.scope\n", encoding="utf-8")
        with mock.patch.object(gw_binaries, "_SELF_CGROUP_PATH", cg), \
             mock.patch.object(gw_binaries, "_SYSTEMD_SYSTEM_DIR", sysdir), \
             mock.patch.object(gw_binaries.shutil, "which", return_value="/usr/bin/systemd-run"), \
             mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("APPLIANCE_BIN_ISOLATED", None)
            self.assertFalse(gw_binaries._should_isolate_cgroup())
        # systemd-run unavailable -> direct in-process path
        cg.write_text("0::/system.slice/appliance-web.service\n", encoding="utf-8")
        with mock.patch.object(gw_binaries, "_SELF_CGROUP_PATH", cg), \
             mock.patch.object(gw_binaries, "_SYSTEMD_SYSTEM_DIR", sysdir), \
             mock.patch.object(gw_binaries.shutil, "which", return_value=None), \
             mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("APPLIANCE_BIN_ISOLATED", None)
            self.assertFalse(gw_binaries._should_isolate_cgroup())

    # ---- install_engine_from_github / install_engine_binary_file isolation dispatch
    def test_install_from_github_isolated_transient_unit(self):
        ok_payload = {"ok": True, "engine": "sing-box", "version": "1.14.4",
                      "path": "/usr/local/bin/sing-box"}
        recorded = {}
        def fake_run(cmd, **kwargs):
            recorded["cmd"] = cmd
            return subprocess.CompletedProcess(cmd, 0, json.dumps(ok_payload).encode("utf-8"), b"")
        with mock.patch.object(gw_binaries, "_should_isolate_cgroup", return_value=True), \
             mock.patch.object(gw_binaries.subprocess, "run", side_effect=fake_run):
            res = gw_binaries.install_engine_from_github("sing-box", version="1.14.4", persist_usb=False)
        self.assertEqual(res, ok_payload)
        cmd = recorded["cmd"]
        self.assertEqual(cmd[0], "systemd-run")
        for flag in ("--quiet", "--wait", "--collect", "--pipe"):
            self.assertIn(flag, cmd)
        self.assertTrue(any(c.startswith("--unit=appliance-bin-github-") for c in cmd), cmd)
        self.assertIn("--setenv=APPLIANCE_BIN_ISOLATED=1", cmd)
        here = Path(gw_binaries.__file__).resolve()
        self.assertIn(f"--setenv=PYTHONPATH={here.parent}", cmd)
        self.assertIn("/usr/bin/python3", cmd)
        self.assertIn("-B", cmd)
        self.assertEqual(cmd[cmd.index("--isolated-op") + 1], "github")
        self.assertEqual(
            cmd[cmd.index("--payload-json") + 1],
            json.dumps({"engine": "sing-box", "version": "1.14.4", "mirror_prefix": "",
                        "persist_usb": False, "allow_unverified": False}, ensure_ascii=False),
        )

    def test_install_from_github_isolated_error_restoration(self):
        def fake_run_factory(rc, stdout):
            def fake_run(cmd, **kwargs):
                return subprocess.CompletedProcess(cmd, rc, stdout, b"")
            return fake_run
        cases = [
            (1, json.dumps({"ok": False, "error_type": "ValueError",
                            "error": "Invalid sing-box version format: 'bad'"}).encode("utf-8"), ValueError),
            (1, json.dumps({"ok": False, "error_type": "RuntimeError",
                            "error": "No matching sing-box GitHub Release found"}).encode("utf-8"), RuntimeError),
            (1, b"Failed to enqueue unit: connection refused", RuntimeError),  # non-JSON garbage
        ]
        for rc, stdout, exc_type in cases:
            with mock.patch.object(gw_binaries, "_should_isolate_cgroup", return_value=True), \
                 mock.patch.object(gw_binaries.subprocess, "run",
                                   side_effect=fake_run_factory(rc, stdout)):
                with self.assertRaises(exc_type):
                    gw_binaries.install_engine_from_github("sing-box", version="bad")

    def test_install_binary_file_isolated_streams_stdin(self):
        src = self.root / "upload.bin"
        blob = b"\x7fELF" + b"\x00" * 128
        src.write_bytes(blob)
        captured = {}
        def fake_run(cmd, stdin=None, capture_output=True, timeout=180):
            captured["cmd"] = cmd
            captured["piped"] = stdin.read() if stdin is not None else None
            return subprocess.CompletedProcess(
                cmd, 0, json.dumps({"ok": True, "version": "1.14.4"}).encode("utf-8"), b"")
        with mock.patch.object(gw_binaries, "_should_isolate_cgroup", return_value=True), \
             mock.patch.object(gw_binaries.subprocess, "run", side_effect=fake_run):
            res = gw_binaries.install_engine_binary_file("sing-box", "sing-box.tar.gz", src, persist_usb=True)
        self.assertTrue(res["ok"])
        self.assertEqual(captured["piped"], blob, "upload must be piped through the transient unit's stdin")
        cmd = captured["cmd"]
        self.assertEqual(cmd[0], "systemd-run")
        self.assertIn("--pipe", cmd)
        self.assertTrue(any(c.startswith("--unit=appliance-bin-stream-file-") for c in cmd), cmd)
        self.assertEqual(cmd[cmd.index("--isolated-op") + 1], "stream-file")
        self.assertEqual(
            json.loads(cmd[cmd.index("--payload-json") + 1]),
            {"engine": "sing-box", "filename": "sing-box.tar.gz", "persist_usb": True},
        )

    # ---- --isolated-op child entrypoint (main_isolated)
    def test_isolated_op_main_handlers(self):
        import contextlib
        blob = b"\x7fELF" + b"\x02" * 256

        class _FakeStdin:
            def __init__(self, data):
                self.buffer = io.BytesIO(data)

        # stream-file: pipes stdin into a /tmp staging file, then reuses install_engine_binary_file
        staged = {}
        def fake_install(engine, filename, src_path, persist_usb=True):
            staged["src"] = Path(src_path).read_bytes()
            staged["args"] = (engine, filename, persist_usb)
            staged["staged_exists"] = Path(src_path).is_file()
            return {"ok": True, "version": "9.9.9"}
        before_tmp = set(Path("/tmp").glob(".sing-box-elf-*"))
        buf = io.StringIO()
        with mock.patch.object(gw_binaries.sys, "stdin", _FakeStdin(blob)), \
             mock.patch.object(gw_binaries, "install_engine_binary_file", side_effect=fake_install), \
             contextlib.redirect_stdout(buf):
            rc = gw_binaries.main_isolated([
                "--isolated-op", "stream-file", "--payload-json",
                json.dumps({"engine": "sing-box", "filename": "sing-box.tar.gz", "persist_usb": False}),
            ])
        self.assertEqual(rc, 0)
        self.assertEqual(staged["src"], blob)
        self.assertEqual(staged["args"], ("sing-box", "sing-box.tar.gz", False))
        self.assertEqual(json.loads(buf.getvalue()), {"ok": True, "version": "9.9.9"})
        self.assertTrue(staged["staged_exists"], "stdin must be staged to a real file before install")
        self.assertEqual(set(Path("/tmp").glob(".sing-box-elf-*")), before_tmp,
                         "staging file must be cleaned up after the isolated op")

        # github: delegates to install_engine_from_github with the full payload
        buf2 = io.StringIO()
        with mock.patch.object(gw_binaries, "install_engine_from_github",
                               return_value={"ok": True, "version": "1.14.4"}) as m_gi, \
             contextlib.redirect_stdout(buf2):
            rc = gw_binaries.main_isolated([
                "--isolated-op", "github", "--payload-json",
                json.dumps({"engine": "sing-box", "version": "1.14.4",
                            "mirror_prefix": "https://mirror.local/", "persist_usb": True,
                            "allow_unverified": True}),
            ])
        self.assertEqual(rc, 0)
        m_gi.assert_called_once_with(engine="sing-box", version="1.14.4",
                                     mirror_prefix="https://mirror.local/",
                                     persist_usb=True, allow_unverified=True)
        self.assertEqual(json.loads(buf2.getvalue()), {"ok": True, "version": "1.14.4"})

        # failure path: rc 1 + {"ok": false, error_type, error} JSON on stdout
        buf3 = io.StringIO()
        with mock.patch.object(gw_binaries, "install_engine_from_github",
                               side_effect=ValueError("Invalid version")), \
             contextlib.redirect_stdout(buf3):
            rc = gw_binaries.main_isolated(["--isolated-op", "github", "--payload-json", "{}"])
        self.assertEqual(rc, 1)
        err = json.loads(buf3.getvalue())
        self.assertFalse(err["ok"])
        self.assertEqual(err["error_type"], "ValueError")
        self.assertEqual(err["error"], "Invalid version")

        # unknown mode -> rc 1 ValueError JSON
        buf4 = io.StringIO()
        with contextlib.redirect_stdout(buf4):
            rc = gw_binaries.main_isolated(["--isolated-op", "bogus", "--payload-json", "{}"])
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(buf4.getvalue())["error_type"], "ValueError")

    # ---- pm_backup_stream /run/vm sync isolation
    def _run_image_upload(self, isolated):
        usb = self.root / "usb"
        run_vm = self.root / "run_vm"
        usb.mkdir()
        run_vm.mkdir()
        calls = []
        def rec_run(cmd, timeout=60):
            calls.append(cmd)
            if "cp" in cmd and len(cmd) >= 2:
                # Emulate the real cp materialising its destination so the
                # post-copy ram_tmp.is_file() check + os.replace can proceed.
                Path(cmd[-1]).write_bytes(b"Q" * 512)
            return subprocess.CompletedProcess(cmd, 0, "", "")
        with mock.patch.object(persistence_mgr, "RAM_VM_DIR", run_vm), \
             mock.patch.object(persistence_mgr, "appliance_lock"), \
             mock.patch.object(persistence_mgr, "mount_persistence") as m_mnt, \
             mock.patch.object(pm_backup_stream, "_should_isolate_vm_sync", return_value=isolated), \
             mock.patch.object(persistence_mgr, "_run", side_effect=rec_run):
            m_mnt.return_value.__enter__.return_value = (usb, "/dev/fake1")
            res = pm_backup_stream.stream_image_upload("chr.qcow2", io.BytesIO(b"Q" * 512), 512)
        self.assertTrue(res["ok"])
        cp_calls = [c for c in calls if "cp" in c]
        self.assertEqual(len(cp_calls), 1, calls)
        return cp_calls[0], run_vm

    def test_vm_sync_isolated_wraps_cp_in_systemd_run(self):
        cmd, run_vm = self._run_image_upload(isolated=True)
        # F1/A-01: the shared _copy_image_to_ram_tmp helper emits the unit as a
        # single `--unit=<prefix>-<ms>` argument.
        self.assertEqual(cmd[:4], ["systemd-run", "--quiet", "--wait", "--collect"])
        self.assertTrue(cmd[4].startswith("--unit=appliance-vm-sync-"), cmd)
        dst = self.root / "usb" / "v2" / "images" / "chr.qcow2"
        self.assertEqual(cmd[5:], ["cp", "--sparse=always", "-p", str(dst),
                                   str(run_vm / ".chr.qcow2.tmp")])
        self.assertTrue((run_vm / "chr.qcow2").is_file(), "synced image must land in /run/vm")

    def test_vm_sync_direct_cp_when_not_isolated(self):
        cmd, run_vm = self._run_image_upload(isolated=False)
        dst = self.root / "usb" / "v2" / "images" / "chr.qcow2"
        self.assertEqual(cmd[0], "cp")
        self.assertEqual(cmd[1:], ["--sparse=always", "-p", str(dst), str(run_vm / ".chr.qcow2.tmp")])
        self.assertTrue((run_vm / "chr.qcow2").is_file())

    # ---- appliance-web.service memory headroom
    def test_appliance_web_service_memory_headroom(self):
        unit = (REPO_ROOT / "config/includes.chroot/etc/systemd/system/appliance-web.service").read_text(encoding="utf-8")
        self.assertIn("MemoryHigh=160M", unit)
        self.assertIn("MemoryMax=192M", unit)
        self.assertIn("PrivateTmp=yes", unit)


class TestEncryptThenMacAndRemoteDryRun(unittest.TestCase):
    """M1: APPLNC2 Encrypt-then-MAC envelopes + lossless remote dry-run verification."""

    # ---- APPLNC2 buffered envelope ----------------------------------------
    def test_applnc2_roundtrip_and_tamper_rejected(self):
        data = os.urandom(5000)
        enc = backup_crypto.encrypt_bytes(data, "etm-passphrase-1")
        self.assertTrue(enc.startswith(backup_crypto.MAGIC_V2))
        self.assertFalse(enc.startswith(backup_crypto.MAGIC_V1))
        info = backup_crypto.inspect_envelope(enc)
        self.assertEqual(info, {"encrypted": True, "version": 2, "authenticated": True})
        self.assertEqual(backup_crypto.decrypt_bytes(enc, "etm-passphrase-1"), data)

        # Wrong passphrase: the MAC mismatch must be rejected BEFORE decryption.
        with self.assertRaises(ValueError) as cm:
            backup_crypto.decrypt_bytes(enc, "wrong-passphrase")
        self.assertIn("authentication tag mismatch", str(cm.exception))

        # Any 1-bit flip (magic / Salted__ header / ciphertext / tag) must be rejected.
        flip_positions = (
            0,                                        # magic
            len(backup_crypto.MAGIC_V2) + 3,          # inside 'Salted__'
            len(backup_crypto.MAGIC_V2) + 40,         # ciphertext body
            len(enc) - backup_crypto.MAC_LEN // 2,    # MAC tag
        )
        for pos in flip_positions:
            bad = bytearray(enc)
            bad[pos] ^= 0x01
            with self.assertRaises(ValueError, msg=f"flip at offset {pos}"):
                backup_crypto.decrypt_bytes(bytes(bad), "etm-passphrase-1")

        # Truncated APPLNC2 envelope must be rejected, never fed to openssl.
        with self.assertRaises(ValueError):
            backup_crypto.decrypt_bytes(enc[:-backup_crypto.MAC_LEN], "etm-passphrase-1")

    def test_applnc2_mac_key_domain_separation(self):
        salt = b"\x01\x02\x03\x04\x05\x06\x07\x08"
        key = backup_crypto.derive_mac_key("some-passphrase", salt)
        self.assertEqual(len(key), backup_crypto.MAC_LEN)
        # Deterministic and salt/passphrase dependent.
        self.assertEqual(key, backup_crypto.derive_mac_key("some-passphrase", salt))
        self.assertNotEqual(key, backup_crypto.derive_mac_key("other-passphrase", salt))
        self.assertNotEqual(key, backup_crypto.derive_mac_key("some-passphrase", salt + b"x"))

    # ---- APPLNC1 legacy backward compatibility ------------------------------
    def test_applnc1_backward_compat(self):
        data = os.urandom(2048)
        enc = backup_crypto._encrypt_bytes_v1(data, "legacy-pass-1")
        self.assertTrue(enc.startswith(backup_crypto.MAGIC_V1))
        self.assertTrue(backup_crypto.is_encrypted(enc))
        info = backup_crypto.inspect_envelope(enc)
        self.assertEqual(info, {"encrypted": True, "version": 1, "authenticated": False})
        self.assertEqual(backup_crypto.decrypt_bytes(enc, "legacy-pass-1"), data)
        with self.assertRaises(ValueError):
            backup_crypto.decrypt_bytes(enc, "wrong-legacy-pass")
        # Plaintext inspection
        self.assertEqual(
            backup_crypto.inspect_envelope(data),
            {"encrypted": False, "version": 0, "authenticated": False},
        )

    # ---- streaming APPLNC2 roundtrip via encrypt_stream_headed --------------
    def test_encrypt_stream_headed_v2_roundtrip_and_tamper(self):
        data = os.urandom(100000)
        buf = io.BytesIO()
        backup_crypto.encrypt_stream_headed(io.BytesIO(data), buf, "stream-etm-1")
        raw = buf.getvalue()
        self.assertTrue(raw.startswith(backup_crypto.MAGIC_V2))
        self.assertEqual(backup_crypto.decrypt_bytes(raw, "stream-etm-1"), data)
        bad = bytearray(raw)
        bad[len(raw) // 2] ^= 0x01
        with self.assertRaises(ValueError):
            backup_crypto.decrypt_bytes(bytes(bad), "stream-etm-1")

    # ---- streaming import via pm_backup_stream.import_backup_stream ---------
    def test_import_stream_applnc2_roundtrip_and_zero_commit_on_tamper(self):
        import contextlib

        pass_ok = "stream-etm-import-1"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "root"
            (root / "etc").mkdir(parents=True)
            (root / "etc/hostname").write_text("m1-box\n", encoding="utf-8")

            enc_buf = io.BytesIO()
            pm_backup_stream.stream_backup_export(enc_buf, include_images=False, root_dir=root, passphrase=pass_ok)
            enc_blob = enc_buf.getvalue()
            self.assertTrue(enc_blob.startswith(backup_crypto.MAGIC_V2))
            self.assertGreater(len(enc_blob), 64)  # exercises the streaming branch

            usb = Path(td) / "usb"
            (usb / "v2").mkdir(parents=True)
            sentinel = b"SENTINEL-PRE-EXISTING-STATE"
            (usb / "v2/state.tar.gz").write_bytes(sentinel)

            @contextlib.contextmanager
            def _fake_mount(_mode="rw"):
                yield usb, "/dev/fakeusb"

            @contextlib.contextmanager
            def _fake_lock():
                yield

            def _import(blob, pw=""):
                with mock.patch.object(pm_backup_stream, "STREAM_RESTORE_THRESHOLD", 64), \
                     mock.patch.object(persistence_mgr, "mount_persistence", side_effect=_fake_mount), \
                     mock.patch.object(persistence_mgr, "appliance_lock", side_effect=_fake_lock), \
                     mock.patch.object(persistence_mgr, "MANIFEST_FILE", Path(td) / "no-manifest"), \
                     mock.patch.object(persistence_mgr, "RAM_VM_DIR", Path(td) / "ramvm"):
                    return pm_backup_stream.import_backup_stream(io.BytesIO(blob), len(blob), passphrase=pw)

            # 1. Tag-only tamper (ciphertext intact): decrypts fine, tar parses
            #    fine, but the fail-closed MAC gate must reject BEFORE commit.
            tag_bad = bytearray(enc_blob)
            tag_bad[-1] ^= 0x01
            with self.assertRaises(ValueError) as cm:
                _import(bytes(tag_bad), pw=pass_ok)
            self.assertIn("authentication tag mismatch", str(cm.exception))
            self.assertEqual((usb / "v2/state.tar.gz").read_bytes(), sentinel)
            self.assertEqual(sorted(pp.name for pp in (usb / "v2").iterdir()), ["state.tar.gz"])

            # 2. Ciphertext tamper (magic + tag intact region irrelevant): still
            #    rejected, target directory stays clean.
            ct_bad = bytearray(enc_blob)
            mid = len(backup_crypto.MAGIC_V2) + 16 + (len(enc_blob) - len(backup_crypto.MAGIC_V2) - backup_crypto.MAC_LEN) // 2
            ct_bad[mid] ^= 0x01
            with self.assertRaises(ValueError) as cm:
                _import(bytes(ct_bad), pw=pass_ok)
            self.assertIn("Decryption failed", str(cm.exception))
            self.assertEqual((usb / "v2/state.tar.gz").read_bytes(), sentinel)
            self.assertEqual(sorted(pp.name for pp in (usb / "v2").iterdir()), ["state.tar.gz"])

            # 3. Happy path: intact APPLNC2 stream restores normally.
            res = _import(enc_blob, pw=pass_ok)
            self.assertTrue(res["ok"])
            self.assertGreaterEqual(res["file_count"], 1)
            with tarfile.open(fileobj=io.BytesIO((usb / "v2/state.tar.gz").read_bytes()), mode="r:gz") as stf:
                self.assertIn("etc/hostname", stf.getnames())

    # ---- remote backup dry-run ----------------------------------------------
    def test_dry_run_remote_backup_variants(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "root"
            (root / "etc").mkdir(parents=True)
            (root / "etc/hostname").write_text("dryrun-box\n", encoding="utf-8")
            raw_tgz, _sha, _meta = persistence_mgr.build_tar_bytes("tier1", root_dir=root)

            rb_conf = Path(td) / "remote-backup.json"
            rb_conf.write_text(json.dumps({
                "enabled": True, "provider": "webdav", "tls_verify": False,
                "webdav_url": "https://remote.example/dav/",
            }), encoding="utf-8")

            payload = {"data": b""}

            def _fake_http(method, url, headers=None, body=b"", tls_verify=True, timeout=30,
                           max_resp_bytes=20 * 1024 * 1024):
                self.assertEqual(method, "GET")
                return 200, {}, payload["data"]

            with mock.patch.object(remote_backup_mgr, "REMOTE_BACKUP_CONF", rb_conf), \
                 mock.patch.object(remote_backup_mgr, "_http_request", side_effect=_fake_http), \
                 mock.patch.object(pm_backup_stream, "import_state_bytes",
                                   side_effect=AssertionError("dry-run must never import")) as imp_m, \
                 mock.patch.object(persistence_mgr, "appliance_lock",
                                   side_effect=AssertionError("dry-run must never lock")) as lock_m:

                # 1. Plaintext archive
                payload["data"] = raw_tgz
                res = remote_backup_mgr.dry_run_remote_backup("state-x.tar.gz")
                self.assertTrue(res["ok"])
                self.assertFalse(res["encrypted"])
                self.assertEqual(res["envelope_version"], 0)
                self.assertFalse(res["mac_verified"])
                self.assertGreaterEqual(res["file_count"], 1)
                self.assertEqual(res["download_bytes"], len(raw_tgz))
                self.assertEqual(len(res["sha256"]), 64)
                self.assertGreater(res["uncompressed_bytes"], 0)
                self.assertTrue(isinstance(res["sample_files"], list) and res["sample_files"])
                self.assertEqual(res["warnings"], [])

                # 2. APPLNC2 encrypted: EtM verified (using configured passphrase)
                rb_conf.write_text(json.dumps({
                    "enabled": True, "provider": "webdav", "tls_verify": False,
                    "webdav_url": "https://remote.example/dav/",
                    "encryption_passphrase": "dry-pw-123",
                }), encoding="utf-8")
                payload["data"] = backup_crypto.encrypt_bytes(raw_tgz, "dry-pw-123")
                res = remote_backup_mgr.dry_run_remote_backup("state-x.tar.gz")
                self.assertTrue(res["ok"])
                self.assertTrue(res["encrypted"])
                self.assertEqual(res["envelope_version"], 2)
                self.assertTrue(res["mac_verified"])
                self.assertGreaterEqual(res["file_count"], 1)

                # 3. APPLNC1 legacy encrypted: works but flagged as unauthenticated
                payload["data"] = backup_crypto._encrypt_bytes_v1(raw_tgz, "dry-pw-123")
                res = remote_backup_mgr.dry_run_remote_backup("state-x.tar.gz")
                self.assertTrue(res["ok"])
                self.assertEqual(res["envelope_version"], 1)
                self.assertFalse(res["mac_verified"])
                self.assertTrue(res["warnings"])

                # 4. Explicit passphrase wins over (missing) configured one
                rb_conf.write_text(json.dumps({
                    "enabled": True, "provider": "webdav", "tls_verify": False,
                    "webdav_url": "https://remote.example/dav/",
                }), encoding="utf-8")
                payload["data"] = backup_crypto.encrypt_bytes(raw_tgz, "dry-pw-456")
                res = remote_backup_mgr.dry_run_remote_backup("state-x.tar.gz", passphrase="dry-pw-456")
                self.assertTrue(res["ok"])
                self.assertTrue(res["mac_verified"])

                # 5. Encrypted but no passphrase anywhere -> ValueError
                with self.assertRaises(ValueError):
                    remote_backup_mgr.dry_run_remote_backup("state-x.tar.gz")

                # 6. Corrupt archive -> ValueError (never touches local state)
                payload["data"] = b"definitely-not-a-gzip-tarball"
                with self.assertRaises(ValueError):
                    remote_backup_mgr.dry_run_remote_backup("state-x.tar.gz")

                imp_m.assert_not_called()
                lock_m.assert_not_called()

    # ---- POST /api/backup/remote/dry-run HTTP surface ------------------------
    def test_dry_run_endpoint_auth_and_payloads(self):
        import http.client
        import threading

        web = _load_appliance_web()
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            marker = td / "initialized"
            marker.write_text("1")
            store = td / "run" / "sessions.json"
            httpd = web.ReusableThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(0))
            port = httpd.server_address[1]
            th = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            th.start()
            saved = (web.INIT_MARKER, web_auth.SESSION_STORE, dict(web_auth.SESSIONS))

            def _req(body, cookie=None):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                try:
                    h = {"Content-Type": "application/json"}
                    if cookie:
                        h["Cookie"] = cookie
                    data = json.dumps(body).encode()
                    conn.request("POST", "/api/backup/remote/dry-run", body=data, headers=h)
                    r = conn.getresponse()
                    payload = json.loads(r.read().decode()) if r.getheader("Content-Type", "").startswith("application/json") else None
                    return r.status, payload
                finally:
                    conn.close()

            try:
                web.INIT_MARKER = marker
                web_auth.SESSION_STORE = store
                web_auth.SESSIONS.clear()

                # Unauthenticated -> 401
                st, _ = _req({"filename": "x.tar.gz"})
                self.assertEqual(st, 401)

                tok = web.create_session()
                cookie = f"appliance_sid={tok}"

                fake_res = {"ok": True, "provider": "webdav", "source": "x.tar.gz", "file_count": 3}
                with mock.patch.object(remote_backup_mgr, "dry_run_remote_backup", return_value=fake_res) as m_dry, \
                     mock.patch.object(remote_backup_mgr, "_http_request",
                                       side_effect=AssertionError("must not hit network")):
                    st, payload = _req({"filename": "x.tar.gz"}, cookie)
                    self.assertEqual(st, 200)
                    self.assertEqual(payload["ok"], True)
                    m_dry.assert_called_once_with("x.tar.gz", "")

                # Explicit passphrase is forwarded
                with mock.patch.object(remote_backup_mgr, "dry_run_remote_backup", return_value=fake_res) as m_dry2:
                    st, payload = _req({"filename": "x.tar.gz", "passphrase": "pw12345678"}, cookie)
                    self.assertEqual(st, 200)
                    m_dry2.assert_called_once_with("x.tar.gz", "pw12345678")

                # ValueError -> 400 with the error message
                with mock.patch.object(remote_backup_mgr, "dry_run_remote_backup",
                                       side_effect=ValueError("authentication tag mismatch")):
                    st, payload = _req({"filename": "x.tar.gz"}, cookie)
                    self.assertEqual(st, 400)
                    self.assertIn("authentication tag mismatch", payload["error"])

                # RuntimeError -> 500
                with mock.patch.object(remote_backup_mgr, "dry_run_remote_backup",
                                       side_effect=RuntimeError("WebDAV GET failed (HTTP 500).")):
                    st, payload = _req({"filename": "x.tar.gz"}, cookie)
                    self.assertEqual(st, 500)
                    self.assertIn("WebDAV GET failed", payload["error"])
            finally:
                httpd.shutdown()
                th.join(timeout=5)
                httpd.server_close()
                web.INIT_MARKER, web_auth.SESSION_STORE, saved_sessions = saved
                web_auth.SESSIONS.clear()
                web_auth.SESSIONS.update(saved_sessions)

    # ---- UI wiring ------------------------------------------------------------
    def test_app_js_recognizes_both_envelope_magics_and_dry_run_button(self):
        src = read_frontend_js()
        # Upload-side envelope detection accepts APPLNC1 and APPLNC2 magic.
        self.assertIn("0x43, 0x31, 0x0a", src)  # 'C1\n' tail of APPLNC1
        self.assertIn("0x43, 0x32, 0x0a", src)  # 'C2\n' tail of APPLNC2
        self.assertIn("magicV1.every((b, i) => headBuf[i] === b) || magicV2.every((b, i) => headBuf[i] === b)", src)
        # Remote list exposes the dry-run action and calls the new endpoint.
        self.assertIn("window._dryRunRemoteBackup(", src)
        self.assertIn("/api/backup/remote/dry-run", src)


class TestAlertsMgrAndHooks(unittest.TestCase):
    """M2 (mid-term evolution batch 2): proactive alert push — alerts_mgr config
    persistence & secret hygiene, webhook HMAC-SHA256 signature + custom header
    and Telegram delivery, per-event cooldown, boot-anomaly detection
    (watchdog card reset / OTA auto-rollback), the hook sites in
    remote_backup_mgr & gw_smartselect, and the authenticated /api/alerts/*
    HTTP routes."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.conf_path = root / "alerts.json"
        self.state_path = root / "alert-state.json"
        self.hist_path = root / "alert-history.json"
        self.wd_root = root / "sys-class-watchdog"
        self.boot_status = root / "boot-status.json"
        for target, attr, value in (
            (alerts_mgr, "ALERTS_CONF", self.conf_path),
            (alerts_mgr, "ALERTS_STATE_FILE", self.state_path),
            (alerts_mgr, "ALERTS_HISTORY_FILE", self.hist_path),
            (alerts_mgr, "WATCHDOG_SYSFS_DIR", self.wd_root),
            (persistence_mgr, "BOOT_STATUS_FILE", self.boot_status),
        ):
            p = mock.patch.object(target, attr, value)
            p.start()
            self.addCleanup(p.stop)
        # Keep config writes off the real /run lock file.
        p = mock.patch.object(persistence_mgr, "config_lock")
        p.start()
        self.addCleanup(p.stop)

    # ------------------------------------------------------------- manifest sync
    def test_alerts_json_in_persist_manifest_and_default_manifest(self):
        manifest = json.loads(
            (REPO_ROOT / "config/includes.chroot/etc/appliance/persist.manifest").read_text(encoding="utf-8")
        )
        self.assertIn("etc/appliance/alerts.json", manifest["tier1_paths"])
        self.assertIn("etc/appliance/alerts.json", persistence_mgr.DEFAULT_MANIFEST["tier1_paths"])

    # ---------------------------------------------------- save / load / sanitize
    def test_save_load_sanitize_roundtrip_and_validation(self):
        res = alerts_mgr.save_alerts_config({
            "enabled": True,
            "cooldown_sec": 600,
            "events": {"watchdog_reboot": False},
            "webhook": {
                "enabled": True,
                "url": "https://hooks.example.com/alerts",
                "secret": "whsec-1",
                "header_name": "X-Custom-Auth",
                "header_value": "hv-1",
                "tls_verify": False,
            },
            "telegram": {"enabled": True, "bot_token": "tg-token-1", "chat_id": "424242"},
        })
        self.assertTrue(res["ok"])
        # Config file is written atomically with 0600 permissions.
        self.assertEqual(self.conf_path.stat().st_mode & 0o777, 0o600)
        # API-facing payloads never echo secrets — only *_set flags.
        sanitized = res["config"]
        self.assertEqual(sanitized["webhook"]["secret"], "")
        self.assertTrue(sanitized["webhook"]["secret_set"])
        self.assertEqual(sanitized["webhook"]["header_value"], "")
        self.assertTrue(sanitized["webhook"]["header_value_set"])
        self.assertEqual(sanitized["telegram"]["bot_token"], "")
        self.assertTrue(sanitized["telegram"]["bot_token_set"])
        # Round-trip through disk keeps the raw secrets for delivery.
        loaded = alerts_mgr.load_alerts_config()
        self.assertEqual(loaded["webhook"]["secret"], "whsec-1")
        self.assertEqual(loaded["webhook"]["header_value"], "hv-1")
        self.assertEqual(loaded["telegram"]["bot_token"], "tg-token-1")
        self.assertEqual(loaded["events"]["watchdog_reboot"], False)
        self.assertEqual(loaded["webhook"]["tls_verify"], False)
        snap = alerts_mgr.sanitize_alerts_config(loaded)
        self.assertEqual(snap["webhook"]["secret"], "")
        self.assertTrue(snap["telegram"]["bot_token_set"])
        # Blank secret submissions preserve the stored values.
        alerts_mgr.save_alerts_config({
            "webhook": {"secret": "", "header_value": ""},
            "telegram": {"bot_token": ""},
        })
        loaded2 = alerts_mgr.load_alerts_config()
        self.assertEqual(loaded2["webhook"]["secret"], "whsec-1")
        self.assertEqual(loaded2["webhook"]["header_value"], "hv-1")
        self.assertEqual(loaded2["telegram"]["bot_token"], "tg-token-1")
        # Illegal URLs / header names / half-filled channels are rejected.
        with self.assertRaises(ValueError):
            alerts_mgr.save_alerts_config({"webhook": {"url": "ftp://hooks.example.com/x"}})
        with self.assertRaises(ValueError):
            alerts_mgr.save_alerts_config({"webhook": {"header_name": "Bad Header Name"}})
        with self.assertRaises(ValueError):
            alerts_mgr.save_alerts_config({"webhook": {"enabled": True, "url": ""}})
        # clear_secrets wipes the stored secrets; disabling Telegram first lets
        # the wipe succeed, then re-enabling without a token fails the gate.
        alerts_mgr.save_alerts_config({"clear_secrets": True, "telegram": {"enabled": False}})
        with self.assertRaises(ValueError):
            alerts_mgr.save_alerts_config({"telegram": {"enabled": True}})
        # Cooldown clamps into the legal range.
        alerts_mgr.save_alerts_config({"cooldown_sec": 5})
        self.assertEqual(alerts_mgr.load_alerts_config()["cooldown_sec"], alerts_mgr.COOLDOWN_MIN_SEC)

    # ------------------------------------------------------- delivery transports
    def test_emit_alert_webhook_signature_and_telegram_delivery(self):
        import hashlib
        import hmac as hmac_mod
        alerts_mgr.save_alerts_config({
            "enabled": True,
            "cooldown_sec": 30,
            "webhook": {"enabled": True, "url": "https://hooks.example.com/alerts",
                        "secret": "whsec-1", "header_name": "X-Custom-Auth", "header_value": "hv-1"},
            "telegram": {"enabled": True, "bot_token": "tg-token-1", "chat_id": "424242"},
        })
        calls = []

        def fake_post(url, body, headers, tls_verify=True, timeout=alerts_mgr.DELIVERY_TIMEOUT_SEC):
            calls.append({"url": url, "body": body, "headers": headers, "tls_verify": tls_verify})
            return 200

        with mock.patch.object(alerts_mgr, "_http_post", side_effect=fake_post):
            res = alerts_mgr.emit_alert("watchdog_reboot", "Watchdog reset", "card reset detected", severity="critical")
        self.assertTrue(res["ok"])
        self.assertTrue(res["sent"])
        self.assertEqual(len(calls), 2)
        wh = next(c for c in calls if c["url"] == "https://hooks.example.com/alerts")
        payload = json.loads(wh["body"].decode("utf-8"))
        self.assertEqual(payload["event"], "watchdog_reboot")
        self.assertEqual(payload["severity"], "critical")
        # Webhook signing secret -> X-Appliance-Signature-256 HMAC-SHA256.
        expected = "sha256=" + hmac_mod.new(b"whsec-1", wh["body"], hashlib.sha256).hexdigest()
        self.assertEqual(wh["headers"].get("X-Appliance-Signature-256"), expected)
        # Custom header name/value are attached verbatim.
        self.assertEqual(wh["headers"].get("X-Custom-Auth"), "hv-1")
        # Telegram delivery hits the bot sendMessage endpoint.
        tg = next(c for c in calls if c["url"].endswith("/sendMessage"))
        self.assertEqual(tg["url"], "https://api.telegram.org/bottg-token-1/sendMessage")
        tg_body = json.loads(tg["body"].decode("utf-8"))
        self.assertEqual(tg_body["chat_id"], "424242")
        self.assertIn("Watchdog reset", tg_body["text"])
        # Successful delivery is recorded in the volatile history.
        hist = alerts_mgr._read_run_json(self.hist_path)
        self.assertEqual(len(hist), 1)
        self.assertEqual(hist[0]["event"], "watchdog_reboot")
        self.assertTrue(hist[0]["sent"])
        # Non-2xx responses are reported as delivery failures (not raised).
        with mock.patch.object(alerts_mgr, "_http_post", return_value=500):
            res2 = alerts_mgr.emit_alert("ota_rollback", "rollback", "details")
        self.assertFalse(res2["sent"])
        self.assertEqual(len(res2["channels"]), 2)
        self.assertFalse(any(c["ok"] for c in res2["channels"]))

    # --------------------------------------------- cooldown & forced test alert
    def test_emit_alert_cooldown_and_send_test_alert_force(self):
        alerts_mgr.save_alerts_config({
            "enabled": True,
            "cooldown_sec": 3600,
            "webhook": {"enabled": True, "url": "https://hooks.example.com/alerts"},
        })
        with mock.patch.object(alerts_mgr, "_http_post", return_value=200):
            r1 = alerts_mgr.emit_alert("backup_failed", "t", "d")
            self.assertTrue(r1["sent"])
            # Same event inside the cooldown window is suppressed.
            r2 = alerts_mgr.emit_alert("backup_failed", "t", "d")
            self.assertFalse(r2["sent"])
            self.assertEqual(r2["suppressed"], "cooldown")
            self.assertGreaterEqual(r2["retry_after_sec"], 1)
            # Per-event switch off.
            alerts_mgr.save_alerts_config({"events": {"backup_failed": False}})
            r3 = alerts_mgr.emit_alert("backup_failed", "t", "d")
            self.assertEqual(r3["suppressed"], "event_disabled")
            # Global disable.
            alerts_mgr.save_alerts_config({"enabled": False})
            r4 = alerts_mgr.emit_alert("backup_failed", "t", "d")
            self.assertEqual(r4["suppressed"], "disabled")
            # The manual test button bypasses every gate via force=True.
            r5 = alerts_mgr.send_test_alert()
            self.assertTrue(r5["sent"])
            self.assertEqual(r5["message"], "Test alert delivered.")
        st = alerts_mgr._read_run_json(self.state_path)
        self.assertIn("test", st.get("events", {}))

    # ------------------------------------------------------ boot anomaly scan
    def test_check_boot_anomalies_watchdog_and_ota_rollback(self):
        wd = self.wd_root / "watchdog0"
        wd.mkdir(parents=True)
        # WDIOF_CARDRESET (0x20) set + rolled-back confirm result -> both events.
        (wd / "bootstatus").write_text("0x20\n", encoding="utf-8")
        res = alerts_mgr.check_boot_anomalies({"rolled_back": True})
        self.assertEqual(res["triggered"], ["watchdog_reboot", "ota_rollback"])
        # Clean watchdog -> OTA rollback only (from the confirm result).
        (wd / "bootstatus").write_text("0x0\n", encoding="utf-8")
        res2 = alerts_mgr.check_boot_anomalies({"rolled_back": True})
        self.assertEqual(res2["triggered"], ["ota_rollback"])
        # Fallback: the volatile boot-status file carries the rolled_back flag.
        self.boot_status.write_text(json.dumps({"rolled_back": True}), encoding="utf-8")
        res3 = alerts_mgr.check_boot_anomalies()
        self.assertEqual(res3["triggered"], ["ota_rollback"])
        # Everything clean -> nothing triggered.
        self.boot_status.write_text(json.dumps({"rolled_back": False}), encoding="utf-8")
        res4 = alerts_mgr.check_boot_anomalies({"rolled_back": False})
        self.assertEqual(res4["triggered"], [])
        # With a configured channel, a triggered anomaly is actually delivered.
        alerts_mgr.save_alerts_config({
            "enabled": True,
            "webhook": {"enabled": True, "url": "https://hooks.example.com/alerts"},
        })
        posted = []
        (wd / "bootstatus").write_text("0x20\n", encoding="utf-8")
        self.boot_status.unlink()
        with mock.patch.object(alerts_mgr, "_http_post",
                               side_effect=lambda url, body, headers, **kw: posted.append(url) or 200):
            res5 = alerts_mgr.check_boot_anomalies({"rolled_back": False})
        self.assertEqual(res5["triggered"], ["watchdog_reboot"])
        self.assertEqual(posted, ["https://hooks.example.com/alerts"])

    # ----------------------------------------------------------- hook sites
    def test_remote_backup_push_failure_emits_backup_failed_alert(self):
        cfg = {"enabled": True, "provider": "webdav", "webdav_url": "https://dav.example.com/b/", "tls_verify": True}
        with mock.patch.object(remote_backup_mgr, "load_remote_backup_config", return_value=cfg), \
             mock.patch.object(remote_backup_mgr, "_write_last_run"), \
             mock.patch.object(persistence_mgr, "sync_credentials_shadow"), \
             mock.patch.object(persistence_mgr, "build_tar_bytes", side_effect=RuntimeError("tar build blew up")), \
             mock.patch.object(alerts_mgr, "emit_alert_best_effort") as m_alert:
            with self.assertRaises(RuntimeError):
                remote_backup_mgr.push_remote_backup("timer")
        m_alert.assert_called_once()
        args, kwargs = m_alert.call_args
        self.assertEqual(args[0], "backup_failed")
        self.assertIn("webdav", str(args[1]))
        self.assertEqual(kwargs.get("severity"), "error")

    def test_smartselect_all_nodes_offline_emits_alert(self):
        class _AllDownAdapter:
            def __init__(self):
                self.snap = {"active_node": "HK-01", "total_bytes": 0}
                self.switch_calls = []

            def read_runtime_snapshot(self, engine, api_base, group_tag):
                return dict(self.snap)

            def read_active_node_traffic(self, engine, api_base, group_tag, node_tag):
                return {"active_conns": 0, "tx_bytes": 0, "rx_bytes": 0}

            def probe_node(self, engine, api_base, node_obj, probe_url, timeout_ms, snap_nodes=None, force_active=False):
                return (None, "clash_http")

            def probe_pool(self, engine, api_base, candidate_nodes, probe_url, timeout_ms, snap_nodes=None, force_active=False, on_progress=None):
                return {str((n or {}).get("tag") or ""): (None, None) for n in (candidate_nodes or [])}

            def switch_node(self, engine, api_base, group_tag, node_tag):
                self.switch_calls.append(node_tag)

        nodes = [
            {"type": "shadowsocks", "tag": "HK-01", "server": "hk-01.example.com", "server_port": 8388,
             "method": "aes-256-gcm", "password": "pw", "enabled": True},
            {"type": "shadowsocks", "tag": "SG-02", "server": "sg-02.example.com", "server_port": 8388,
             "method": "aes-256-gcm", "password": "pw", "enabled": True},
        ]
        prof = sb_profile.default_gateway_profile("sing-box")
        prof["nodes"] = nodes
        smart = sb_profile.default_smart_select()
        smart.update({"enabled": True, "fail_threshold": 1})
        prof["smart_select"] = smart
        ctl = gw_smartselect.SmartSelectController(adapter=_AllDownAdapter())
        with mock.patch.object(alerts_mgr, "emit_alert_best_effort") as m_alert:
            snap = ctl.step(prof, "sing-box", True, now_ts=1000.0)
        self.assertEqual(snap["state_mode"], "probing_retry")
        m_alert.assert_called_once()
        args, kwargs = m_alert.call_args
        self.assertEqual(args[0], "all_nodes_offline")
        self.assertEqual(kwargs.get("severity"), "error")

    # ----------------------------------------------------------- HTTP surface
    def test_alerts_http_routes_auth_and_success(self):
        import http.client
        import threading

        web = _load_appliance_web()
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            marker = td / "initialized"
            marker.write_text("1", encoding="utf-8")
            store = td / "run" / "sessions.json"
            httpd = web.ReusableThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(0))
            port = httpd.server_address[1]
            th = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            th.start()
            saved = (web.INIT_MARKER, web_auth.SESSION_STORE, dict(web_auth.SESSIONS))

            def _req(method, path, body=None, cookie=None):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                try:
                    h = {"Content-Type": "application/json"}
                    if cookie:
                        h["Cookie"] = cookie
                    data = json.dumps(body).encode() if body is not None else None
                    conn.request(method, path, body=data, headers=h)
                    r = conn.getresponse()
                    payload = json.loads(r.read().decode()) if r.getheader("Content-Type", "").startswith("application/json") else None
                    return r.status, payload
                finally:
                    conn.close()

            try:
                web.INIT_MARKER = marker
                web_auth.SESSION_STORE = store
                web_auth.SESSIONS.clear()

                # Unauthenticated -> 401 on all three routes.
                for method, path, body in (
                    ("GET", "/api/alerts/overview", None),
                    ("POST", "/api/alerts/config", {"enabled": True}),
                    ("POST", "/api/alerts/test", {}),
                ):
                    st, _ = _req(method, path, body)
                    self.assertEqual(st, 401, f"{method} {path}")

                tok = web.create_session()
                cookie = f"appliance_sid={tok}"

                # GET overview (authenticated): sanitized config + history list.
                st, payload = _req("GET", "/api/alerts/overview", None, cookie)
                self.assertEqual(st, 200)
                self.assertIn("config", payload)
                self.assertEqual(payload["config"]["webhook"]["secret"], "")
                self.assertIsInstance(payload["history"], list)

                # POST config (authenticated): persists and echoes the sanitized config.
                st, payload = _req("POST", "/api/alerts/config", {
                    "enabled": True,
                    "cooldown_sec": 120,
                    "webhook": {"enabled": True, "url": "https://hooks.example.com/alerts", "secret": "sec-1"},
                }, cookie)
                self.assertEqual(st, 200)
                self.assertTrue(payload["ok"])
                self.assertEqual(payload["config"]["cooldown_sec"], 120)
                self.assertEqual(payload["config"]["webhook"]["secret"], "")
                self.assertTrue(payload["config"]["webhook"]["secret_set"])
                stored = json.loads(self.conf_path.read_text(encoding="utf-8"))
                self.assertEqual(stored["webhook"]["secret"], "sec-1")

                # Illegal URL -> 400 with the validation message.
                st, payload = _req("POST", "/api/alerts/config", {"webhook": {"url": "gopher://x"}}, cookie)
                self.assertEqual(st, 400)
                self.assertIn("http", payload["error"].lower())

                # POST test (authenticated): forced delivery through the mocked transport.
                with mock.patch.object(alerts_mgr, "_http_post", return_value=200) as m_post:
                    st, payload = _req("POST", "/api/alerts/test", {}, cookie)
                self.assertEqual(st, 200)
                self.assertTrue(payload["sent"])
                m_post.assert_called_once()

                # Blank secret in the test override keeps the stored secret.
                with mock.patch.object(alerts_mgr, "_http_post", return_value=200) as m_post2:
                    st, payload = _req("POST", "/api/alerts/test", {"config": {"webhook": {"secret": ""}}}, cookie)
                self.assertEqual(st, 200)
                self.assertTrue(payload["sent"])
                m_post2.assert_called_once()
            finally:
                httpd.shutdown()
                th.join(timeout=5)
                httpd.server_close()
                web.INIT_MARKER, web_auth.SESSION_STORE, saved_sessions = saved
                web_auth.SESSIONS.clear()
                web_auth.SESSIONS.update(saved_sessions)

    # ------------------------------------------------------------- UI wiring
    def test_alerts_ui_card_and_i18n_parity(self):
        share = REPO_ROOT / "config/includes.chroot/usr/local/share/appliance-web"
        html = (share / "index.html").read_text(encoding="utf-8")
        js = read_frontend_js(share)
        i18n_src = (share / "i18n.js").read_text(encoding="utf-8")
        for txt in (html, js, i18n_src):
            self.assertNotIn("\r", txt, "web assets must stay pure LF")
        # Card + required control ids exist in the HTML.
        self.assertIn('id="alertsCard"', html)
        for el_id in ("alEnabled", "alCooldown", "alEvWd", "alEvOta", "alEvBackup", "alEvNodes",
                      "alWhEnabled", "alWhUrl", "alWhSecret", "alWhHdrName", "alWhHdrVal", "alWhTls",
                      "alTgEnabled", "alTgToken", "alTgChatId", "alTgApiBase",
                      "btnAlSave", "btnAlTest", "alMsg", "alHistTbody"):
            self.assertIn(f'id="{el_id}"', html, f"index.html missing #{el_id}")
        # frontend js exposes the M2 functions and hooks the overview into the maintenance tab.
        for fn in ("loadAlertsOverview", "collectAlertsPayload", "saveAlertsConfig", "sendTestAlert"):
            self.assertIn(f"function {fn}(", js, f"frontend js missing {fn}()")
        self.assertIn('api("/api/alerts/overview")', js)
        self.assertIn('api("/api/alerts/config"', js)
        self.assertIn('api("/api/alerts/test"', js)
        # Secret inputs advertise the stored-secret convention via placeholder.
        self.assertIn("al_secret_kept", js)
        # EN/ZH i18n key parity (same regex as the global parity gate).
        import re as _re
        m_en = _re.search(r"\ben\s*:\s*\{", i18n_src)
        m_zh = _re.search(r"\bzh\s*:\s*\{", i18n_src)
        self.assertTrue(m_en and m_zh)
        a, b = sorted([m_en.start(), m_zh.start()])
        key_re = _re.compile(r"^\s*[\"']?([A-Za-z0-9_]+)[\"']?\s*:", _re.M)
        k_en = set(key_re.findall(i18n_src[a:b])) - {"en", "zh"}
        k_zh = set(key_re.findall(i18n_src[b:])) - {"en", "zh"}
        self.assertEqual(k_en ^ k_zh, set(), "i18n EN/ZH parity broken")
        al_keys = {k for k in k_en if k.startswith("al_")}
        self.assertIn("al_title", al_keys)
        self.assertIn("al_secret_kept", al_keys)
        # Every statically-referenced al_ key resolves in both locales.
        used_al = set(_re.findall(r'\bt\(\s*["\']([a-zA-Z0-9_]+)["\']\s*\)', js))
        used_al |= set(_re.findall(r'data-i18n(?:-placeholder|-title)?="([a-zA-Z0-9_]+)"', html))
        used_al = {k for k in used_al if k.startswith("al_")}
        self.assertTrue(used_al)
        self.assertEqual(sorted(used_al - k_en), [])
        self.assertEqual(sorted(used_al - k_zh), [])


class TestM3ObservabilityAndOtaDowngrade(unittest.TestCase):
    """M3: BIRD dataplane fail-open health gate, /run/vm + P3 + S.M.A.R.T. observability,
    and the fail-closed OTA version downgrade confirmation gate."""

    # ==================== 1. BIRD dataplane health gate ====================

    def test_bird_health_gate_fail_open_and_recovery(self):
        # Static artifacts: executable CLI with shebang + Persistent=false timer.
        sbin = SBIN_DIR / "appliance-bird-health"
        self.assertTrue(sbin.is_file())
        self.assertTrue(os.access(sbin, os.X_OK), "appliance-bird-health must be +x")
        self.assertTrue(sbin.read_text().splitlines()[0].startswith("#!"))
        sys_dir = REPO_ROOT / "config/includes.chroot/etc/systemd/system"
        timer_txt = (sys_dir / "appliance-bird-health.timer").read_text(encoding="utf-8")
        self.assertIn("Persistent=false", timer_txt)
        self.assertIn("OnBootSec=45s", timer_txt)
        self.assertIn("OnUnitActiveSec=30s", timer_txt)
        svc_txt = (sys_dir / "appliance-bird-health.service").read_text(encoding="utf-8")
        self.assertIn("Type=oneshot", svc_txt)
        self.assertIn("/usr/local/sbin/appliance-bird-health", svc_txt)

        with tempfile.TemporaryDirectory() as td:
            state_file = Path(td) / "bird-health.json"
            birdc_calls = []

            def fake_run(cmd, timeout=30):
                if "birdc" in str(cmd[0]):
                    birdc_calls.append(list(cmd[1:]))
                return subprocess.CompletedProcess(cmd, 0, "", "")

            unhealthy = {"healthy": False, "engine": "sing-box", "target": "127.0.0.1:7893", "reason": "probe refused"}
            healthy = {"healthy": True, "engine": "sing-box", "target": "127.0.0.1:7893", "reason": "ok"}

            with mock.patch.object(gw_bird, "BIRD_HEALTH_STATE_FILE", state_file), \
                 mock.patch.object(gw_common, "_run", side_effect=fake_run), \
                 mock.patch.object(gw_bird, "_birdc_bin", return_value="/usr/sbin/birdc"), \
                 mock.patch.object(alerts_mgr, "emit_alert_best_effort") as m_alert:
                # 3 consecutive failures -> fail-open (disable ros_chr) + one alert
                with mock.patch.object(gw_bird, "_probe_proxy_dataplane", return_value=dict(unhealthy)):
                    r1 = gw_bird.run_bird_dataplane_health_check()
                    self.assertEqual(r1["failures"], 1)
                    self.assertFalse(r1["tripped"])
                    r2 = gw_bird.run_bird_dataplane_health_check()
                    self.assertEqual(r2["failures"], 2)
                    self.assertFalse(r2["tripped"])
                    self.assertEqual(birdc_calls, [])
                    r3 = gw_bird.run_bird_dataplane_health_check()
                    self.assertTrue(r3["tripped"])
                    self.assertEqual(r3["failures"], 3)
                    self.assertEqual(birdc_calls, [["disable", "ros_chr"]])
                    m_alert.assert_called_once()
                    self.assertEqual(m_alert.call_args[0][0], "bird_failopen")
                # Recovery -> re-enable ros_chr, reset counters
                with mock.patch.object(gw_bird, "_probe_proxy_dataplane", return_value=dict(healthy)):
                    r4 = gw_bird.run_bird_dataplane_health_check()
                    self.assertFalse(r4["tripped"])
                    self.assertEqual(r4["failures"], 0)
                    self.assertEqual(birdc_calls[-1], ["enable", "ros_chr"])

            # State persisted atomically and readable through the gate status API
            self.assertTrue(state_file.is_file())
            with mock.patch.object(gw_bird, "BIRD_HEALTH_STATE_FILE", state_file):
                gate = gw_bird.get_bird_health_gate_status()
                self.assertFalse(gate["tripped"])
                self.assertEqual(gate["failures"], 0)
                self.assertTrue(gate["healthy"])
            # overview embeds the health gate
            with mock.patch.object(gw_bird, "get_bird_health_gate_status", return_value=gate):
                self.assertIn("health_gate", gw_bird.get_bird_overview())

            # bird.service down -> skipped without touching birdc
            def fake_run_bird_down(cmd, timeout=30):
                return subprocess.CompletedProcess(cmd, 3, "inactive\n", "")

            with mock.patch.object(gw_bird, "BIRD_HEALTH_STATE_FILE", state_file), \
                 mock.patch.object(gw_common, "_run", side_effect=fake_run_bird_down), \
                 mock.patch.object(gw_bird, "_birdc_bin", return_value="/usr/sbin/birdc"):
                r5 = gw_bird.run_bird_dataplane_health_check()
                self.assertEqual(r5.get("skipped"), "bird_inactive")

    # ==================== 2. Storage water-level / P3 cache / SMART ====================

    def test_storage_stats_warn_levels_and_p3_cache_never_mounts(self):
        self.assertEqual(metrics_logs_mgr._used_pct_warn_level(79.9), "ok")
        self.assertEqual(metrics_logs_mgr._used_pct_warn_level(80), "warn")
        self.assertEqual(metrics_logs_mgr._used_pct_warn_level(89.9), "warn")
        self.assertEqual(metrics_logs_mgr._used_pct_warn_level(90), "crit")
        self.assertEqual(metrics_logs_mgr._used_pct_warn_level(None), "ok")
        # Parent block-device parsing (SATA / NVMe / eMMC partitions)
        self.assertEqual(metrics_logs_mgr._parent_block_device("/dev/sda3"), "/dev/sda")
        self.assertEqual(metrics_logs_mgr._parent_block_device("/dev/nvme0n1p3"), "/dev/nvme0n1")
        self.assertEqual(metrics_logs_mgr._parent_block_device("/dev/mmcblk0p3"), "/dev/mmcblk0")

        with tempfile.TemporaryDirectory() as td:
            cache_file = Path(td) / "p3-usage.json"
            cache_file.write_text(json.dumps({
                "device": "/dev/sda3", "used_mb": 900.0, "avail_mb": 100.0,
                "total_mb": 1000.0, "used_pct": 91.0, "updated_at": "2026-12-18T00:00:00+00:00",
            }), encoding="utf-8")

            def _no_mount(*a, **k):
                raise AssertionError("read_storage_stats must never fork mount/blkid (USB stays detached)")

            with mock.patch.object(persistence_mgr, "P3_USAGE_CACHE_FILE", cache_file), \
                 mock.patch.object(persistence_mgr, "_run", side_effect=_no_mount), \
                 mock.patch.object(metrics_logs_mgr, "read_disk_smart_health", return_value={"available": False}):
                stats = metrics_logs_mgr.read_storage_stats()

            p3 = stats["persistence"]
            self.assertTrue(p3["cached"], "P3 usage must be merged from the /run cache")
            self.assertEqual(p3["used_pct"], 91.0)
            self.assertEqual(p3["warn_level"], "crit")
            self.assertEqual(p3["cache_updated_at"], "2026-12-18T00:00:00+00:00")
            self.assertIn("smart", stats)
            for key in ("overlay", "ram_vm"):
                self.assertIn("warn_level", stats[key])
                self.assertFalse(stats[key]["cached"])

    def test_disk_smart_health_parse_and_graceful_degrade(self):
        cache = {"ts": 0.0, "data": None}
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            part = td_p / "sda3"
            part.write_text("x", encoding="utf-8")
            link = td_p / "persistence"
            link.symlink_to(part)

            # 1. smartctl missing -> graceful degradation
            with mock.patch.object(metrics_logs_mgr, "PERSIST_BY_LABEL", link), \
                 mock.patch.object(metrics_logs_mgr, "_SMART_CACHE", cache), \
                 mock.patch.object(metrics_logs_mgr.shutil, "which", return_value=None):
                res = metrics_logs_mgr.read_disk_smart_health(force=True)
            self.assertFalse(res["available"])
            self.assertEqual(res["status"], "unavailable")
            self.assertEqual(res["device"], "/dev/sda")

            # 2. smartctl -j success -> parsed health summary
            smart_json = json.dumps({
                "smart_status": {"passed": True},
                "temperature": {"current": 38},
                "power_on_hours": 1234,
                "model_name": "TESTDISK",
                "nvme_smart_health_information_log": {"percentage_used": 3},
            })
            fake_cp = subprocess.CompletedProcess([], 0, smart_json, "")
            with mock.patch.object(metrics_logs_mgr, "PERSIST_BY_LABEL", link), \
                 mock.patch.object(metrics_logs_mgr, "_SMART_CACHE", cache), \
                 mock.patch.object(metrics_logs_mgr.shutil, "which", return_value="/usr/sbin/smartctl"), \
                 mock.patch.object(metrics_logs_mgr.subprocess, "run", return_value=fake_cp):
                res = metrics_logs_mgr.read_disk_smart_health(force=True)
            self.assertTrue(res["available"])
            self.assertEqual(res["status"], "passed")
            self.assertEqual(res["temperature_c"], 38.0)
            self.assertEqual(res["power_on_hours"], 1234)
            self.assertEqual(res["wear_pct"], 3)

            # 3. 600 s in-memory cache: a non-forced re-read must not re-run smartctl
            with mock.patch.object(metrics_logs_mgr, "PERSIST_BY_LABEL", link), \
                 mock.patch.object(metrics_logs_mgr, "_SMART_CACHE", cache), \
                 mock.patch.object(metrics_logs_mgr.shutil, "which", return_value="/usr/sbin/smartctl"), \
                 mock.patch.object(metrics_logs_mgr.subprocess, "run", side_effect=AssertionError("smart cache miss")):
                res2 = metrics_logs_mgr.read_disk_smart_health()
            self.assertEqual(res2["status"], "passed")

            # 4. SMART-unsupported device (plain USB stick) -> graceful degradation
            cache.update({"ts": 0.0, "data": None})
            bad_cp = subprocess.CompletedProcess([], 2, "Smartctl open device: /dev/sdb failed\n", "")
            with mock.patch.object(metrics_logs_mgr, "PERSIST_BY_LABEL", link), \
                 mock.patch.object(metrics_logs_mgr, "_SMART_CACHE", cache), \
                 mock.patch.object(metrics_logs_mgr.shutil, "which", return_value="/usr/sbin/smartctl"), \
                 mock.patch.object(metrics_logs_mgr.subprocess, "run", return_value=bad_cp):
                res3 = metrics_logs_mgr.read_disk_smart_health(force=True)
            self.assertFalse(res3["available"])
            self.assertEqual(res3["status"], "unavailable")
            self.assertIn("failed", res3["reason"])

    # ==================== 3. OTA version downgrade gate ====================

    def test_ota_compare_versions(self):
        self.assertEqual(ota_mgr.compare_versions("v4.7.6", "v4.7.7"), -1)
        self.assertEqual(ota_mgr.compare_versions("v4.8", "v4.7.7"), 1)
        self.assertEqual(ota_mgr.compare_versions("v4.7.7", "v4.7.7"), 0)
        self.assertEqual(ota_mgr.compare_versions("v4.7.7.1", "v4.7.7"), 1)
        self.assertIsNone(ota_mgr.compare_versions("unknown", "v4.7.7"))
        self.assertIsNone(ota_mgr.compare_versions("", "v4.7.7"))

    def test_ota_downgrade_http_409_and_allow_downgrade(self):
        mod = _load_appliance_web()
        handler_cls = mod.make_handler(8080)
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            init_m = td / "initialized"
            init_m.write_text("initialized_at=now\n", encoding="utf-8")
            captured = {}

            def fake_install(stream, total_bytes=0, source_label="", allow_unsigned=False, allow_downgrade=False):
                captured["allow_downgrade"] = allow_downgrade
                raise ota_mgr.DowngradeRequiredError(
                    "Target firmware v4.6.0 is older than running v4.7.7; explicit downgrade confirmation is required.",
                    current_version="v4.7.7", target_version="v4.6.0",
                )

            codes = []

            def _put(qs_suffix):
                inst = handler_cls.__new__(handler_cls)
                inst.path = f"/api/ota/upload?filename=old.img.gz{qs_suffix}"
                inst.headers = {"Cookie": f"appliance_sid={tok}", "Content-Length": "4"}
                inst.rfile = io.BytesIO(b"DATA")
                inst.wfile = io.BytesIO()
                inst.request_version = "HTTP/1.1"
                inst.requestline = f"PUT {inst.path} HTTP/1.1"
                inst.client_address = ("127.0.0.1", 12345)
                inst.connection = mock.Mock()
                inst.close_connection = True
                inst.send_response = lambda c: codes.append(c)
                inst.send_header = lambda k, v: None
                inst.end_headers = lambda: None
                inst.do_PUT()
                return json.loads(inst.wfile.getvalue().decode("utf-8"))

            tok = web_auth.create_session()
            try:
                with mock.patch.object(mod, "INIT_MARKER", init_m), \
                     mock.patch.object(web_auth, "SESSION_STORE", td / "sessions.json"), \
                     mock.patch.object(ota_mgr, "install_ota_from_stream", side_effect=fake_install):
                    body = _put("")
                    self.assertEqual(codes[-1], 409)
                    self.assertEqual(body.get("code"), "DOWNGRADE_CONFIRM_REQUIRED")
                    self.assertEqual(body.get("current_version"), "v4.7.7")
                    self.assertEqual(body.get("target_version"), "v4.6.0")
                    self.assertFalse(captured["allow_downgrade"])
                    # Explicit allow_downgrade=1 is passed through to the installer
                    _put("&allow_downgrade=1")
                    self.assertTrue(captured["allow_downgrade"])
            finally:
                web_auth.SESSIONS.pop(tok, None)

    def test_ota_stream_downgrade_gate_end_to_end(self):
        """Full streaming path: an older image is refused (DowngradeRequiredError,
        grubenv untouched) until allow_downgrade=True explicitly releases it."""
        import contextlib
        import gzip as _gzip
        import hashlib
        import shutil as _shutil
        if not (_shutil.which("sgdisk") and _shutil.which("mkfs.vfat") and _shutil.which("mmd") and _shutil.which("mcopy")):
            self.skipTest("disk image toolchain unavailable")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            disk = td_p / "test-downgrade.img"
            disk.write_bytes(b"\x00" * (134 * 1024 * 1024))
            subprocess.run(["sgdisk", "-Z", str(disk)], check=True, capture_output=True)
            subprocess.run([
                "sgdisk",
                "-n", "1:2048:+1M", "-t", "1:ef02", "-c", "1:BIOSBOOT",
                "-n", "2:4096:+130M", "-t", "2:ef00", "-c", "2:APPLIANCE",
                str(disk),
            ], check=True, capture_output=True)

            p2_img = td_p / "p2.fat"
            p2_img.write_bytes(b"\x00" * (130 * 1024 * 1024))
            subprocess.run(["mkfs.vfat", "-F", "32", "-s", "4", "-S", "512", "-n", "APPLIANCE", str(p2_img)], check=True, capture_output=True)
            subprocess.run(["mmd", "-i", str(p2_img), "::/slots", "::/slots/a"], check=True, capture_output=True)

            payloads = {
                "vmlinuz": b"FAKE_VMLINUZ_KERNEL_BYTES_" * 400,
                "initrd.img": b"FAKE_INITRD_ZSTD_BYTES_" * 600,
                "filesystem.squashfs": b"hsqs" + (b"SQUASHFS_DATA_BLOCK_" * 2000),
                "slot.cfg": b'set slot_version="v4.6"\nset slot_kargs="boot=live toram"\n',
                "build-info.json": b'{"version":"v4.6.0","kernel":"6.12.118+deb13-amd64","built_at":"2026-11-01T08:00:00Z"}\n',
            }
            manifest_lines = []
            for fname, blob in payloads.items():
                fp = td_p / fname
                fp.write_bytes(blob)
                manifest_lines.append(f"{hashlib.sha256(blob).hexdigest()}  {fname}")
            (td_p / "manifest.sha256").write_text("\n".join(manifest_lines) + "\n", encoding="utf-8")

            test_key = td_p / "ota-test-key.pem"
            test_pub = td_p / "ota-test-pub.pem"
            subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(test_key)], check=True, capture_output=True)
            subprocess.run(["openssl", "pkey", "-in", str(test_key), "-pubout", "-out", str(test_pub)], check=True, capture_output=True)
            subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(test_key), "-rawin", "-in", str(td_p / "manifest.sha256"),
                            "-out", str(td_p / "manifest.sha256.sig")], check=True, capture_output=True)

            for fname in (*payloads.keys(), "manifest.sha256", "manifest.sha256.sig"):
                subprocess.run(["mcopy", "-i", str(p2_img), str(td_p / fname), f"::/slots/a/{fname}"], check=True, capture_output=True)

            with disk.open("r+b") as df:
                df.seek(4096 * 512)
                df.write(p2_img.read_bytes())
            gz_bytes = _gzip.compress(disk.read_bytes(), compresslevel=1)

            boot_mnt = td_p / "boot_mnt"
            (boot_mnt / "boot/grub").mkdir(parents=True)
            (boot_mnt / "slots/a").mkdir(parents=True)
            (boot_mnt / "boot/grub/grubenv").write_bytes(
                ota_mgr.render_grubenv({"active_slot": "a", "try_slot": "", "boot_ok": "1"})
            )
            ver_file = td_p / "version"
            ver_file.write_text("v4.7.7\n", encoding="utf-8")

            @contextlib.contextmanager
            def _fake_boot_mount(mode="ro", device=""):
                yield boot_mnt, "/dev/mmcblk0p2"

            @contextlib.contextmanager
            def _fake_lock():
                yield

            with mock.patch.object(ota_mgr, "find_boot_device", return_value="/dev/mmcblk0p2"), \
                 mock.patch.object(ota_mgr, "get_running_slot", return_value="a"), \
                 mock.patch.object(ota_mgr, "mount_boot_partition", side_effect=_fake_boot_mount), \
                 mock.patch.object(ota_mgr.persistence_mgr, "appliance_lock", side_effect=_fake_lock), \
                 mock.patch.object(ota_mgr, "OTA_STATUS_FILE", td_p / "ota-status.json"), \
                 mock.patch.object(ota_mgr, "OTA_BUILTIN_PUBKEY_PATH", test_pub), \
                 mock.patch.object(ota_mgr, "OTA_PUBKEY_PATH", test_pub), \
                 mock.patch.object(appinfo, "VERSION_FILE", ver_file):
                # 1. Downgrade refused fail-closed, grubenv untouched
                with self.assertRaises(ota_mgr.DowngradeRequiredError) as ctx:
                    ota_mgr.install_ota_from_stream(io.BytesIO(gz_bytes), total_bytes=len(gz_bytes))
                self.assertEqual(ctx.exception.current_version, "v4.7.7")
                self.assertEqual(ctx.exception.target_version, "v4.6.0")
                ge = ota_mgr.parse_grubenv((boot_mnt / "boot/grub/grubenv").read_bytes())
                self.assertEqual(ge.get("try_slot", ""), "")
                self.assertEqual(ge.get("boot_ok"), "1")
                self.assertFalse((boot_mnt / "slots/b").exists())

                # 2. Explicit allow_downgrade releases the gate
                res = ota_mgr.install_ota_from_stream(
                    io.BytesIO(gz_bytes), total_bytes=len(gz_bytes), allow_downgrade=True
                )
                self.assertTrue(res["ok"])
                self.assertTrue(res["is_downgrade"])
                self.assertEqual(res["version"], "v4.6.0")
                self.assertEqual(res["target_slot"], "b")
                ge2 = ota_mgr.parse_grubenv((boot_mnt / "boot/grub/grubenv").read_bytes())
                self.assertEqual(ge2["try_slot"], "b")
                self.assertEqual(ge2["boot_ok"], "0")


class TestM4RevisionLocks(unittest.TestCase):
    """M4: revision optimistic locking (If-Match semantics, mirroring
    gw_profile.ProfileRevisionConflict) for the network / firewall /
    WireGuard write APIs: shared helpers in persistence_mgr, per-entry
    conflict guards inside config_lock(), HTTP 409 REVISION_CONFLICT and
    frontend revision tracking."""

    def test_config_revision_helpers(self):
        import hashlib
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "cfg.json"
            p.write_text('{"a": 1}\n', encoding="utf-8")
            rev = persistence_mgr.config_file_revision(p)
            self.assertRegex(rev, r"^[0-9a-f]{16}$")
            self.assertEqual(rev, hashlib.sha256(p.read_bytes()).hexdigest()[:16])
            # missing file -> deterministic "absent" token
            missing = Path(td) / "missing.json"
            self.assertEqual(persistence_mgr.config_file_revision(missing), "absent")
            # empty / None expected -> no-op (legacy caller compatibility)
            persistence_mgr.check_expected_revision(p, "", "x")
            persistence_mgr.check_expected_revision(p, None, "x")
            persistence_mgr.check_expected_revision(missing, "", "x")
            # matching revision -> passes
            persistence_mgr.check_expected_revision(p, rev, "x")
            # mismatch -> conflict carrying current revision + resource
            with self.assertRaises(persistence_mgr.ConfigRevisionConflict) as ctx:
                persistence_mgr.check_expected_revision(p, "0" * 16, "firewall")
            self.assertEqual(ctx.exception.revision, rev)
            self.assertEqual(ctx.exception.resource, "firewall")
            # absent file + any expected revision -> conflict ("absent" token)
            with self.assertRaises(persistence_mgr.ConfigRevisionConflict) as ctx:
                persistence_mgr.check_expected_revision(missing, rev, "network")
            self.assertEqual(ctx.exception.revision, "absent")

    def test_network_apply_revision_lock(self):
        with tempfile.TemporaryDirectory() as td:
            net_json = Path(td) / "network.json"
            net_json.write_text('{"schema_version": 2, "nics": []}\n', encoding="utf-8")
            before = net_json.read_bytes()
            rev1 = persistence_mgr.config_file_revision(net_json)
            norm = {
                "schema_version": 2, "nics": [], "bridges": [], "vlans": [],
                "extra_vfio_bdfs": [], "_bridge_ports": {}, "_vlan_by_parent": {},
                "_phys_by_name": {}, "_vfio_bdfs": [],
            }
            clean_cfg = {"schema_version": 2, "nics": [], "bridges": [], "vlans": [], "extra_vfio_bdfs": []}

            def fake_write(_norm):
                net_json.write_text(json.dumps(clean_cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                return clean_cfg

            with mock.patch.object(network_mgr, "NET_JSON", net_json), \
                 mock.patch.object(network_mgr, "validate_and_normalize", return_value=norm), \
                 mock.patch.object(network_mgr, "_write_networkd_files", side_effect=fake_write), \
                 mock.patch.object(network_mgr, "_backup_for_rollback"), \
                 mock.patch.object(network_mgr, "_stop_rollback_unit"), \
                 mock.patch.object(network_mgr, "_apply_networkd_now"), \
                 mock.patch.object(network_mgr, "_write_rollback_state_file"), \
                 mock.patch.object(network_mgr, "_arm_systemd_rollback", return_value=False):
                # stale revision -> conflict, file bytes untouched
                with self.assertRaises(persistence_mgr.ConfigRevisionConflict) as ctx:
                    network_mgr.apply_network_config_async({"revision": "f" * 16})
                self.assertEqual(ctx.exception.resource, "network")
                self.assertEqual(ctx.exception.revision, rev1)
                self.assertEqual(net_json.read_bytes(), before)
                # legacy caller (no revision) stays compatible
                res = network_mgr.apply_network_config_async({"schema_version": 2})
                self.assertTrue(res["ok"])
                # correct (current) revision passes
                rev2 = persistence_mgr.config_file_revision(net_json)
                res = network_mgr.apply_network_config_async({"revision": rev2, "schema_version": 2})
                self.assertTrue(res["ok"])
                # "revision" is transport-only: never persisted into network.json
                stored = json.loads(net_json.read_text(encoding="utf-8"))
                self.assertNotIn("revision", stored)

    def test_firewall_apply_revision_lock(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            nft_conf = td_p / "nftables.conf"
            fw_json = td_p / "firewall.json"
            fw_json.write_text('{"input_policy": "accept"}\n', encoding="utf-8")
            before = fw_json.read_bytes()
            rev1 = persistence_mgr.config_file_revision(fw_json)
            with mock.patch.object(wg_common, "APP_CONF_DIR", td_p), \
                 mock.patch.object(fw_nft, "NFT_CONF", nft_conf), \
                 mock.patch.object(fw_nft, "FW_JSON", fw_json), \
                 mock.patch.object(fw_rollback, "SYSCTL_FWD", td_p / "99-fwd.conf"), \
                 mock.patch.object(wg_core, "load_wg_config", return_value={"interfaces": []}), \
                 mock.patch.object(wg_common, "_run", return_value=mock.Mock(returncode=0, stdout="", stderr="")):
                # stale revision -> conflict, firewall.json bytes untouched
                with self.assertRaises(persistence_mgr.ConfigRevisionConflict) as ctx:
                    fw_nft.apply_firewall_config({"revision": "e" * 16, "input_policy": "drop"})
                self.assertEqual(ctx.exception.resource, "firewall")
                self.assertEqual(ctx.exception.revision, rev1)
                self.assertEqual(fw_json.read_bytes(), before)
                # legacy caller (no revision) stays compatible
                res = fw_nft.apply_firewall_config(fw_rules.default_fw_config(), safe_mode=True, rollback_sec=60)
                self.assertTrue(res["ok"])
                # correct revision passes; revision never leaks into firewall.json
                rev2 = persistence_mgr.config_file_revision(fw_json)
                cfg = fw_rules.default_fw_config()
                cfg["revision"] = rev2
                res = fw_nft.apply_firewall_config(cfg, safe_mode=True, rollback_sec=60)
                self.assertTrue(res["ok"])
                stored = json.loads(fw_json.read_text(encoding="utf-8"))
                self.assertNotIn("revision", stored)
                # overview exposes the revision token
                ov = fw_nft.get_firewall_overview()
                self.assertRegex(ov["revision"], r"^[0-9a-f]{16}$")

    def test_wg_upsert_revision_lock(self):
        with tempfile.TemporaryDirectory() as td:
            wg_dir = Path(td)
            wg_json = wg_dir / "wireguard.json"
            with mock.patch.object(wg_common, "APP_CONF_DIR", wg_dir), \
                 mock.patch.object(wg_core, "WG_DIR", wg_dir), \
                 mock.patch.object(wg_core, "WG_JSON", wg_json), \
                 mock.patch.object(wg_core, "derive_wg_pubkey", return_value="PUBKEY_A="), \
                 mock.patch.object(wg_core, "_sync_wg_autostart"), \
                 mock.patch.object(wg_common, "_run", return_value=subprocess.CompletedProcess(["systemctl"], 0, "", "")):
                wg_json.write_text('{"interfaces": []}\n', encoding="utf-8")
                before = wg_json.read_bytes()
                rev1 = persistence_mgr.config_file_revision(wg_json)
                payload = {
                    "name": "wg0", "address": "10.10.0.2/24", "private_key": "PRIVKEY_A=",
                    "bring_up": False,
                    "peers": [{"name": "hub", "public_key": "HUB_PUB=", "allowed_ips": "10.10.0.0/24"}],
                }
                # stale revision -> conflict, wireguard.json bytes untouched
                with self.assertRaises(persistence_mgr.ConfigRevisionConflict) as ctx:
                    wg_core.upsert_wg_interface({**payload, "revision": "d" * 16})
                self.assertEqual(ctx.exception.resource, "wireguard")
                self.assertEqual(ctx.exception.revision, rev1)
                self.assertEqual(wg_json.read_bytes(), before)
                # legacy caller (no revision) stays compatible
                res = wg_core.upsert_wg_interface({**payload})
                self.assertTrue(res["ok"])
                # correct revision passes; revision never leaks into wireguard.json
                rev2 = persistence_mgr.config_file_revision(wg_json)
                res = wg_core.upsert_wg_interface({**payload, "revision": rev2})
                self.assertTrue(res["ok"])
                stored = json.loads(wg_json.read_text(encoding="utf-8"))
                self.assertNotIn("revision", stored)
                # overview exposes the revision token
                ov = wg_core.get_wg_overview()
                self.assertRegex(ov["revision"], r"^[0-9a-f]{16}$")

    def test_http_routes_revision_conflict_409(self):
        mod = _load_appliance_web()
        handler_cls = mod.make_handler(8080)
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            init_m = td / "initialized"
            init_m.write_text("initialized_at=now\n", encoding="utf-8")
            net_json = td / "network.json"
            net_json.write_text('{"schema_version": 2}\n', encoding="utf-8")
            fw_json = td / "firewall.json"
            fw_json.write_text('{"input_policy": "accept"}\n', encoding="utf-8")
            wg_json = td / "wireguard.json"
            wg_json.write_text('{"interfaces": []}\n', encoding="utf-8")

            def _post(path, body):
                inst = handler_cls.__new__(handler_cls)
                inst.path = path
                inst.headers = {"Cookie": f"appliance_sid={tok}", "Content-Length": str(len(body))}
                inst.rfile = io.BytesIO(body)
                inst.wfile = io.BytesIO()
                inst.request_version = "HTTP/1.1"
                inst.requestline = f"POST {path} HTTP/1.1"
                inst.client_address = ("127.0.0.1", 1234)
                inst.connection = mock.Mock(getsockname=lambda: ("127.0.0.1", 0))
                inst.close_connection = True
                codes = []
                inst.send_response = lambda c: codes.append(c)
                inst.send_header = lambda k, v: None
                inst.end_headers = lambda: None
                inst.do_POST()
                return codes[-1], json.loads(inst.wfile.getvalue().decode("utf-8"))

            tok = web_auth.create_session()
            try:
                with mock.patch.object(mod, "INIT_MARKER", init_m), \
                     mock.patch.object(web_auth, "SESSION_STORE", td / "sessions.json"), \
                     mock.patch.object(network_mgr, "NET_JSON", net_json), \
                     mock.patch.object(fw_nft, "FW_JSON", fw_json), \
                     mock.patch.object(fw_nft, "NFT_CONF", td / "nftables.conf"), \
                     mock.patch.object(wg_core, "WG_JSON", wg_json), \
                     mock.patch.object(wg_core, "derive_wg_pubkey", return_value="PUBKEY_A="), \
                     mock.patch.object(wg_common, "_run", return_value=mock.Mock(returncode=0, stdout="", stderr="")):
                    for path, body, resource in (
                        ("/api/network/apply", {"revision": "9" * 16}, "network"),
                        ("/api/firewall/apply", {"revision": "8" * 16}, "firewall"),
                        ("/api/wg/upsert", {"name": "wg0", "address": "10.10.0.2/24", "private_key": "PRIV=", "revision": "7" * 16}, "wireguard"),
                    ):
                        st, resp = _post(path, json.dumps(body).encode("utf-8"))
                        self.assertEqual(st, 409, path)
                        self.assertEqual(resp.get("code"), "REVISION_CONFLICT")
                        self.assertEqual(resp.get("resource"), resource)
                        self.assertRegex(resp.get("revision", ""), r"^[0-9a-f]{16}$")
            finally:
                web_auth.SESSIONS.pop(tok, None)

    def test_frontend_revision_wiring(self):
        js = read_frontend_js()
        # revisions tracked when the three configs load
        self.assertIn("netRevision = netState.revision", js)
        self.assertIn("wgRevision = netState.wireguard_revision", js)
        self.assertIn("fwRevision = fwState.revision", js)
        # firewall + wireguard submissions carry the revision token
        self.assertIn("revision: fwRevision", js)
        self.assertIn("revision: wgRevision", js)
        # success paths adopt the server-issued revision
        self.assertIn("if (res && res.revision) fwRevision = res.revision;", js)
        self.assertIn("if (r && r.revision) wgRevision = r.revision;", js)
        # 409 REVISION_CONFLICT handled in both submit paths (toast + auto reload)
        self.assertGreaterEqual(js.count('e.data.code === "REVISION_CONFLICT"'), 2)
        self.assertIn("防火墙配置已在其他会话中被修改", js)
        self.assertIn("WireGuard configuration was changed in another session; reloaded — review and retry.", js)


class TestM5aCspAndEventDelegation(unittest.TestCase):
    """M5a: CSP `script-src 'self'` hardening — every inline <script> moved to
    /static/js/theme-init.js and every inline event-handler attribute replaced
    by the unified data-action / data-change delegation in the modular
    frontend (js/*.js). Guards:
    (1) no inline script/handler regressions in the web assets,
    (2) every referenced data-action/data-change has an ACTION_HANDLERS key
        (a typo silently kills the button),
    (3) the server actually serves the CSP + the externalized theme script."""

    WEB_SHARE = REPO_ROOT / "config/includes.chroot/usr/local/share/appliance-web"

    def test_index_html_theme_script_externalized(self):
        import re
        import shutil
        html = (self.WEB_SHARE / "index.html").read_text(encoding="utf-8")
        # every <script> tag must carry src= — zero inline scripts
        for m in re.finditer(r"<script\b[^>]*>", html):
            self.assertIn("src=", m.group(0), f"inline <script> without src: {m.group(0)}")
        self.assertIn('<script src="/static/js/theme-init.js"></script>', html)
        theme_js = self.WEB_SHARE / "js" / "theme-init.js"
        self.assertTrue(theme_js.is_file(), "js/theme-init.js must exist (externalized theme bootstrap)")
        theme_src = theme_js.read_text(encoding="utf-8")
        self.assertIn("appliance_theme", theme_src)
        self.assertIn("metaThemeColor", theme_src)
        node = shutil.which("node")
        if node:
            proc = subprocess.run([node, "--check", str(theme_js)], capture_output=True)
            self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))

    def test_zero_inline_event_handler_attributes(self):
        import re
        html = (self.WEB_SHARE / "index.html").read_text(encoding="utf-8")
        js = read_frontend_js(self.WEB_SHARE)
        # index.html: no inline on* handler attributes whatsoever
        self.assertIsNone(re.search(r"\bon[a-z]+\s*=", html),
                          "index.html must not carry inline on* handler attributes")
        # frontend js templates: no quoted inline handlers. Native JS property
        # assignments (ws.onmessage = ..., typedInp.oninput = ...) never quote
        # the value and stay unaffected.
        pat = re.compile(
            r"\b(?:onclick|onchange|oninput|onsubmit|onkeydown|onkeyup|"
            r"onmouseover|onfocus|onblur)\s*=\s*[\"']")
        self.assertIsNone(pat.search(js),
                          "frontend js templates must not carry inline event-handler attributes")

    def test_every_data_action_has_dispatch_key(self):
        import re
        html = (self.WEB_SHARE / "index.html").read_text(encoding="utf-8")
        js = read_frontend_js(self.WEB_SHARE)

        # -- registered keys: the ACTION_HANDLERS object literal + ApplianceSDK.registerActions() --
        m = re.search(r"const ACTION_HANDLERS = \{(.*?)\n  \};", js, re.S)
        self.assertIsNotNone(m, "ACTION_HANDLERS registry missing in frontend js (core.js)")
        registered = set(re.findall(r"^    ([A-Za-z_][A-Za-z0-9_]*)\s*:", m.group(1), re.M))
        for m_sdk in re.finditer(r"ApplianceSDK\.registerActions\(\{(.*?)\n  \}\);", js, re.S):
            registered |= set(re.findall(r"^\s+([A-Za-z_][A-Za-z0-9_]*)\s*:", m_sdk.group(1), re.M))
        self.assertTrue(registered, "ACTION_HANDLERS registry parsed empty")
        self.assertIn("window.__applianceRegisterAction", js)

        # -- names referenced from index.html (all static) --
        used = set(re.findall(r'\bdata-(?:action|change)="([^"$]+)"', html))
        # -- static names in frontend js templates --
        used |= set(re.findall(r'\bdata-(?:action|change)="([A-Za-z_][A-Za-z0-9_]*)"', js))
        # -- dynamic ones: data-action="${ <expr> }" — quoted names inside --
        for m2 in re.finditer(r'data-(?:action|change)="\$\{', js):
            end = js.find("}", m2.end())
            self.assertGreater(end, m2.end(), "unterminated dynamic data-action expression")
            used |= set(re.findall(r'"([A-Za-z_][A-Za-z0-9_]*)"', js[m2.end():end]))
        # -- ruleActAttr("name", ...) helper call sites --
        used |= set(re.findall(r'\bruleActAttr\("([A-Za-z_][A-Za-z0-9_]*)"', js))

        missing = sorted(used - registered)
        self.assertEqual(missing, [],
                         f"data-action/data-change names without ACTION_HANDLERS keys: {missing}")
        # sanity: index.html-only actions and representative migrated ones wired
        for name in ("closeAllModals", "closeNetDrawers", "gotoTab",
                     "toggleFwRule", "syncGwSub", "hotAddSetFromInput"):
            self.assertIn(name, registered)
            self.assertIn(name, used)

    def test_csp_script_src_and_theme_init_static_serving(self):
        import http.client
        import threading

        web = _load_appliance_web()
        httpd = web.ReusableThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(0))
        port = httpd.server_address[1]
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        try:
            # STATIC_DIR is an appliance absolute path; point it at the repo
            # web assets (same pattern as the other static-serving tests).
            with mock.patch.object(web, "STATIC_DIR", self.WEB_SHARE):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                try:
                    # externalized theme bootstrap is served (200 + JS mime)
                    conn.request("GET", "/static/js/theme-init.js")
                    r = conn.getresponse()
                    body = r.read()
                    self.assertEqual(r.status, 200)
                    self.assertIn("javascript", r.getheader("Content-Type") or "")
                    self.assertTrue(body)
                    # CSP: script-src 'self', NO 'unsafe-inline' for scripts;
                    # style-src keeps 'unsafe-inline' (dynamic inline style= bars).
                    csp = r.getheader("Content-Security-Policy") or ""
                    self.assertIn("script-src 'self'", csp)
                    script_src = csp.split("script-src")[1].split(";")[0]
                    self.assertNotIn("unsafe-inline", script_src)
                    self.assertIn("style-src 'self' 'unsafe-inline'", csp)
                    # index.html still served and references the external script
                    conn.request("GET", "/")
                    r2 = conn.getresponse()
                    html_body = r2.read().decode("utf-8")
                    self.assertEqual(r2.status, 200)
                    self.assertIn('/static/js/theme-init.js', html_body)
                finally:
                    conn.close()
        finally:
            httpd.shutdown()
            httpd.server_close()
            th.join(timeout=5)


# Node `vm` smoke harness for M5b: executes every <script src="/static/...">
# of index.html in document order inside one shared context under a minimal
# DOM/window shim. Duplicate top-level let/const declarations across modules,
# TDZ violations and missing cross-module names surface immediately as
# SyntaxError/ReferenceError/TypeError here instead of dying silently in a
# real browser. The fake fetch makes every API call fail with HTTP 500 so
# bootCheck() deterministically lands in its catch path (showShell +
# showAlert) without exercising deep rendering code.
_M5B_VM_SMOKE_JS = r"""
"use strict";
const fs = require("fs");
const path = require("path");
const vm = require("vm");

process.on("unhandledRejection", (e) => {
  console.error("UNHANDLED REJECTION:", e && (e.stack || e));
  process.exit(1);
});

const share = process.argv[1];
const html = fs.readFileSync(path.join(share, "index.html"), "utf8");
const srcs = Array.from(html.matchAll(/<script src="\/static\/([^"]+)"><\/script>/g), (m) => m[1]);
if (!srcs.length) { console.error("no <script src> found in index.html"); process.exit(1); }

function makeClassList() {
  const s = new Set();
  return {
    add: (...c) => c.forEach((x) => s.add(x)),
    remove: (...c) => c.forEach((x) => s.delete(x)),
    toggle: (c, force) => {
      if (force === undefined) { if (s.has(c)) s.delete(c); else s.add(c); }
      else if (force) s.add(c); else s.delete(c);
    },
    contains: (c) => s.has(c),
  };
}
function makeEl(tag) {
  return {
    tagName: String(tag || "div").toUpperCase(),
    children: [],
    style: {},
    dataset: {},
    value: "",
    textContent: "",
    innerHTML: "",
    title: "",
    type: "",
    checked: false,
    disabled: false,
    selected: false,
    options: [],
    files: null,
    offsetParent: null,
    isConnected: false,
    classList: makeClassList(),
    setAttribute() {},
    getAttribute() { return null; },
    removeAttribute() {},
    addEventListener() {},
    removeEventListener() {},
    appendChild(c) { this.children.push(c); return c; },
    removeChild(c) { return c; },
    insertBefore(c) { this.children.push(c); return c; },
    contains() { return false; },
    closest() { return null; },
    matches() { return false; },
    querySelector() { return null; },
    querySelectorAll() { return []; },
    getBoundingClientRect() { return { top: 0, bottom: 0, left: 0, right: 0, width: 0, height: 0 }; },
    scrollIntoView() {},
    focus() {},
    blur() {},
    remove() {},
    click() {},
  };
}

const registry = Object.create(null);
const docListeners = Object.create(null);
const winListeners = Object.create(null);
const document = {
  documentElement: { dataset: {}, lang: "" },
  body: makeEl("body"),
  head: makeEl("head"),
  activeElement: null,
  hidden: false,
  getElementById: (id) => registry[id] || (registry[id] = makeEl("div")),
  createElement: (tag) => makeEl(tag),
  createTextNode: (txt) => ({ textContent: txt }),
  querySelector: () => null,
  querySelectorAll: () => [],
  addEventListener: (type, fn) => { (docListeners[type] = docListeners[type] || []).push(fn); },
  removeEventListener: () => {},
  dispatchEvent: () => true,
};

function fakeFetch() {
  return Promise.resolve({
    ok: false,
    status: 500,
    json: () => Promise.resolve({ error: "m5b-smoke" }),
    text: () => Promise.resolve(""),
  });
}

const sandbox = {
  console,
  setTimeout, clearTimeout, setInterval, clearInterval, queueMicrotask,
  Promise, JSON, Math, Date, RegExp,
  Set, Map, WeakSet, WeakMap,
  Object, Array, String, Number, Boolean, Error, TypeError, RangeError,
  SyntaxError, ReferenceError, isNaN, parseInt, parseFloat,
  encodeURIComponent, decodeURIComponent,
  fetch: fakeFetch,
  localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
  history: { replaceState() {}, pushState() {} },
  location: { protocol: "http:", hash: "", href: "http://m5b-smoke.local/" },
  requestAnimationFrame: () => 1,
  cancelAnimationFrame: () => {},
  navigator: { userAgent: "node-m5b-smoke" },
  performance: { now: () => Date.now() },
  innerWidth: 1280,
  innerHeight: 800,
  devicePixelRatio: 1,
  document,
  addEventListener: (type, fn) => { (winListeners[type] = winListeners[type] || []).push(fn); },
  removeEventListener: () => {},
  dispatchEvent: () => true,
};
sandbox.window = sandbox;

const ctx = vm.createContext(sandbox);
let failed = null;
let ran = 0;
for (const rel of srcs) {
  const file = path.join(share, rel);
  if (!fs.existsSync(file)) continue; // build-time vendored assets (xterm/*)
  const code = fs.readFileSync(file, "utf8");
  try {
    vm.runInContext(code, ctx, { filename: rel });
    ran += 1;
  } catch (e) {
    failed = rel + ": " + (e && e.stack ? e.stack : String(e));
    break;
  }
}
if (failed) { console.error("SCRIPT EXECUTION FAILED:\n" + failed); process.exit(1); }

// --- post-conditions -------------------------------------------------------
if (typeof sandbox.window.__applianceRegisterAction !== "function") {
  console.error("window.__applianceRegisterAction was not registered by core.js");
  process.exit(1);
}
const clicks = docListeners.click || [];
const changes = docListeners.change || [];
if (!clicks.length || !changes.length) {
  console.error("unified event delegation listeners missing (click/change)");
  process.exit(1);
}
// Prove the delegation dispatches: register a probe action, then feed a
// synthetic click through the FIRST document click listener (core.js loads
// before every other listener-registering script).
let fired = null;
sandbox.window.__applianceRegisterAction("m5bSmokeAction", (args) => { fired = args; });
const syntheticTarget = {
  closest: (sel) => (sel === "[data-action]"
    ? { dataset: { action: "m5bSmokeAction", arg: "x1" } }
    : null),
};
try {
  clicks[0]({ target: syntheticTarget, stopPropagation() {} });
} catch (e) {
  console.error("delegation dispatch threw: " + (e && e.stack ? e.stack : e));
  process.exit(1);
}
if (!fired || fired[0] !== "x1") {
  console.error("event delegation did not dispatch the registered action: " + JSON.stringify(fired));
  process.exit(1);
}
// Let bootCheck()'s async chain (api -> catch -> showShell/showAlert) settle.
setTimeout(() => {
  console.log("SMOKE OK: " + ran + "/" + srcs.length + " scripts executed, "
    + Object.keys(docListeners).length + " document listener types registered");
  process.exit(0);
}, 150);
"""


class TestM5bModularFrontend(unittest.TestCase):
    """M5b: the ~15k-line monolithic app.js is split into js/*.js classic
    scripts (zero bundler, CSP script-src 'self'). Guards:
    (1) the monolith is gone, every module exists, is pure LF and parses;
    (2) index.html wires the modules in dependency order (core.js first,
        bootstrap.js last) with zero inline <script> / on* handlers;
    (3) a Node `vm` sandbox executes the real script chain in index.html
        order — duplicate top-level declarations, TDZ violations and missing
        cross-module names explode as SyntaxError/ReferenceError/TypeError,
        and the unified event delegation is proven to dispatch."""

    WEB_SHARE = REPO_ROOT / "config/includes.chroot/usr/local/share/appliance-web"
    MODULES = ["core.js", "tab-overview.js", "tab-network.js", "tab-firewall.js",
               "tab-gateway.js", "tab-vms.js", "tab-diag.js", "tab-system.js",
               "tab-plugins.js", "bootstrap.js"]

    def test_monolith_removed_and_modules_present(self):
        self.assertFalse((self.WEB_SHARE / "app.js").exists(),
                         "monolithic app.js must be removed by M5b")
        self.assertTrue((self.WEB_SHARE / "js" / "theme-init.js").is_file(),
                        "js/theme-init.js must remain (M5a head bootstrap)")
        for name in self.MODULES:
            p = self.WEB_SHARE / "js" / name
            self.assertTrue(p.is_file(), f"js/{name} must exist after the M5b split")
            txt = p.read_text(encoding="utf-8")
            self.assertNotIn("\r", txt, f"js/{name} must stay pure LF")
            self.assertTrue(txt.strip(), f"js/{name} must not be empty")

    def test_modules_pass_node_check(self):
        import shutil
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        # `node --check` validates only its FIRST file argument, so every
        # module gets its own process (same discipline as gate 5 in
        # tools/verify-release.sh).
        for name in ["i18n.js", "js/theme-init.js"] + ["js/" + n for n in self.MODULES]:
            p = self.WEB_SHARE / name
            proc = subprocess.run([node, "--check", str(p)],
                                  capture_output=True, timeout=60)
            self.assertEqual(proc.returncode, 0,
                             f"node --check failed on {name}: "
                             f"{proc.stderr.decode('utf-8', 'replace')}")

    def test_index_html_wires_modules_in_dependency_order(self):
        html = (self.WEB_SHARE / "index.html").read_text(encoding="utf-8")
        # zero inline <script> and zero inline on* handler attributes
        for m in re.finditer(r"<script\b[^>]*>", html):
            self.assertIn("src=", m.group(0), f"inline <script> without src: {m.group(0)}")
        self.assertIsNone(re.search(r"\bon[a-z]+\s*=", html),
                          "index.html must not carry inline on* handler attributes")
        self.assertNotIn("/static/app.js", html, "removed monolith must not be referenced")
        srcs = re.findall(r'<script src="/static/([^"]+)"></script>', html)
        # theme-init.js stays the synchronous <head> bootstrap (M5a)
        self.assertEqual(srcs[0], "js/theme-init.js")
        # business modules: exactly the expected set, in dependency order
        body = [s for s in srcs if s.startswith("js/") and s != "js/theme-init.js"]
        self.assertEqual(body, ["js/" + n for n in self.MODULES],
                         "index.html must wire core.js first .. bootstrap.js last")

    def test_node_vm_executes_full_script_chain(self):
        import shutil
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        proc = subprocess.run([node, "-e", _M5B_VM_SMOKE_JS, str(self.WEB_SHARE)],
                              capture_output=True, timeout=180)
        out = (proc.stdout + proc.stderr).decode("utf-8", "replace")
        self.assertEqual(proc.returncode, 0, f"M5b frontend vm smoke failed:\n{out}")
        self.assertIn("SMOKE OK", out)


class TestAuditFixBatch1(unittest.TestCase):
    """F1 code-audit batch 1 — five cross-verified P1/high-risk P2 fixes:
    (A-01)  /run/vm sync cgroup isolation via the shared _copy_image_to_ram_tmp
            helper (restore + upload paths);
    (A-18/DF-01) engine binary version/config probes run dropped to `proxy`
            instead of root; mirage-rs config stays 0640 root:proxy;
    (A-02/DF-02) buffered-restore image caps + .sha256/.prev sidecar bomb
            limits in both buffered and streaming import branches;
    (A-17/B-03) orphan transient-unit cleanup when the isolated engine install
            times out + explicit 185 s frontend timeout for /api/proxy/install;
    (A-10/B-01/B-02/B-09) BIRD dataplane health gate closure: live
            config.json TPROXY port, sing-box-ebpf TC attach probe, birdc rc
            gating of `tripped`, tripped-aware ros_chr re-enable and the
            bird_failopen alert event wiring (backend + UI + i18n)."""

    WEB_SHARE = REPO_ROOT / "config/includes.chroot/usr/local/share/appliance-web"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    # ---- 1. A-01: /run/vm sync cgroup isolation shared helper
    def test_copy_image_to_ram_tmp_isolated_and_direct(self):
        src = self.root / "src.qcow2"
        src.write_bytes(b"Q" * 512)
        ram_tmp = self.root / ".chr.qcow2.tmp"
        calls = []

        def fake_run(cmd, timeout=60):
            calls.append(list(cmd))
            Path(cmd[-1]).write_bytes(b"Q" * 512)
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(persistence_mgr, "_run", side_effect=fake_run):
            # Direct mode: plain `cp` untouched
            with mock.patch.object(pm_backup_stream, "_should_isolate_vm_sync", return_value=False):
                r = pm_backup_stream._copy_image_to_ram_tmp(src, ram_tmp)
            self.assertEqual(r.returncode, 0)
            self.assertEqual(calls[-1], ["cp", "--sparse=always", "-p", str(src), str(ram_tmp)])
            # Isolated mode: transient systemd unit keeps the tmpfs shmem out of
            # appliance-web.service's cgroup (MemoryMax=192M)
            with mock.patch.object(pm_backup_stream, "_should_isolate_vm_sync", return_value=True):
                r = pm_backup_stream._copy_image_to_ram_tmp(src, ram_tmp, unit_prefix="appliance-vm-sync", timeout=99)
            self.assertEqual(r.returncode, 0)
            cmd = calls[-1]
            self.assertEqual(cmd[:4], ["systemd-run", "--quiet", "--wait", "--collect"])
            self.assertRegex(cmd[4], r"^--unit=appliance-vm-sync-\d+$")
            self.assertEqual(cmd[5:], ["cp", "--sparse=always", "-p", str(src), str(ram_tmp)])

    def test_sync_image_to_ram_uses_isolated_helper(self):
        src = self.root / "src.qcow2"
        src.write_bytes(b"Q" * 512)
        ram_dir = self.root / "run_vm"
        ram_dir.mkdir()
        calls = []

        def fake_run(cmd, timeout=60):
            calls.append(list(cmd))
            Path(cmd[-1]).write_bytes(b"Q" * 512)
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(persistence_mgr, "RAM_VM_DIR", ram_dir), \
             mock.patch.object(pm_boot, "_mem_available_bytes", return_value=8 * 1024 * 1024 * 1024), \
             mock.patch.object(pm_backup_stream, "_should_isolate_vm_sync", return_value=True), \
             mock.patch.object(persistence_mgr, "_run", side_effect=fake_run):
            warn = pm_backup_stream._sync_image_to_ram_best_effort(src, "chr.qcow2")
        self.assertEqual(warn, "")
        self.assertEqual(len(calls), 1, calls)
        cmd = calls[0]
        self.assertEqual(cmd[:4], ["systemd-run", "--quiet", "--wait", "--collect"])
        self.assertRegex(cmd[4], r"^--unit=appliance-vm-sync-\d+$")
        self.assertTrue((ram_dir / "chr.qcow2").is_file(), "image must land in /run/vm")

    # ---- 2. A-18 + DF-01: dropped-privilege engine probes & mirage config perms
    def test_get_binary_info_probes_version_dropped(self):
        fake_bin = self.root / "sing-box"
        fake_bin.write_bytes(b"\x7fELF" + b"\x00" * 64)
        os.chmod(fake_bin, 0o755)
        recorded = {}

        def fake_dropped(cmd, timeout=10):
            recorded["cmd"] = list(cmd)
            return subprocess.CompletedProcess(cmd, 0, "1.14.4\n", "")

        def fail_root_run(*a, **k):
            raise AssertionError("get_binary_info must not probe the binary as root via gw_common._run")

        with mock.patch.object(gw_binaries, "resolve_engine_bin", return_value=fake_bin), \
             mock.patch.object(gw_binaries, "_run_dropped", side_effect=fake_dropped), \
             mock.patch.object(gw_binaries.gw_common, "_run", side_effect=fail_root_run):
            info = gw_binaries.get_binary_info("sing-box")
        self.assertEqual(info["version"], "1.14.4")
        self.assertEqual(recorded["cmd"], [str(fake_bin), "version"])

    def test_check_proxy_config_uses_dropped_runner(self):
        fake_bin = self.root / "mirage-rs"
        fake_bin.write_bytes(b"\x7fELF" + b"\x00" * 64)
        os.chmod(fake_bin, 0o755)
        conf = self.root / "config.json"
        conf.write_text("{}\n", encoding="utf-8")
        recorded = {}

        def fake_dropped(cmd, timeout=10):
            recorded["cmd"] = list(cmd)
            recorded["timeout"] = timeout
            return subprocess.CompletedProcess(cmd, 0, "", "configuration is valid")

        def fail_root_run(*a, **k):
            raise AssertionError("check_proxy_config must not run the engine as root via gw_common._run")

        with mock.patch.object(gw_proxy, "_engine_paths", return_value=(fake_bin, conf)), \
             mock.patch.object(gw_binaries, "_run_dropped", side_effect=fake_dropped), \
             mock.patch.object(gw_proxy.gw_common, "_run", side_effect=fail_root_run):
            res = gw_proxy.check_proxy_config("mirage-rs")
        self.assertTrue(res["ok"])
        self.assertEqual(recorded["cmd"], [str(fake_bin), "check", "-c", str(conf)])

    def test_save_proxy_config_mirage_readable_by_proxy_group(self):
        # DF-01: mirage-rs config must be 0640 root:proxy like sing-box — a
        # dropped-privilege `proxy` account cannot read a 0600 root-owned file.
        mr_conf = self.root / "mirage-rs" / "config.json"
        with mock.patch.object(gw_proxy, "MIRAGE_CONF", mr_conf):
            res = gw_proxy.save_proxy_config("mirage-rs", '{"inbounds": []}')
        self.assertTrue(res["ok"])
        self.assertEqual(mr_conf.stat().st_mode & 0o777, 0o640)
        sb_conf = self.root / "sing-box" / "config.json"
        with mock.patch.object(gw_proxy, "SINGBOX_CONF", sb_conf):
            gw_proxy.save_proxy_config("sing-box", "{}")
        self.assertEqual(sb_conf.stat().st_mode & 0o777, 0o640)

    # ---- 3. A-02 + DF-02: buffered restore caps & sidecar bomb limits
    def _make_bundle(self, extra_members):
        """Bundle with one valid Tier 1 file plus the given (name, bytes) members."""
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            ti = tarfile.TarInfo("etc/appliance/network.json")
            payload = b"{}\n"
            ti.size = len(payload)
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(payload))
            for name, payload in extra_members:
                ti = tarfile.TarInfo(name)
                ti.size = len(payload)
                ti.mode = 0o644
                tf.addfile(ti, io.BytesIO(payload))
        return buf.getvalue()

    def _import_bundle(self, raw, usb_dir):
        import contextlib

        @contextlib.contextmanager
        def _fake_mount(_mode="rw"):
            yield usb_dir, "/dev/fakeusb"

        @contextlib.contextmanager
        def _fake_lock():
            yield

        with mock.patch.object(persistence_mgr, "mount_persistence", side_effect=_fake_mount), \
             mock.patch.object(persistence_mgr, "appliance_lock", side_effect=_fake_lock), \
             mock.patch.object(persistence_mgr, "MANIFEST_FILE", self.root / "no-manifest"), \
             mock.patch.object(persistence_mgr, "RAM_VM_DIR", self.root / "ramvm"):
            return pm_backup_stream.import_backup_stream(io.BytesIO(raw), len(raw))

    def test_buffered_restore_rejects_oversized_image_member(self):
        # A-02: a single image member beyond MAX_BUFFERED_IMAGE_BYTES is rejected
        raw = self._make_bundle([("v2/images/big.qcow2", b"Z" * 200)])
        usb = self.root / "usb1"
        (usb / "v2").mkdir(parents=True)
        with mock.patch.object(pm_backup_stream, "MAX_BUFFERED_IMAGE_BYTES", 64):
            with self.assertRaises(ValueError) as cm:
                self._import_bundle(raw, usb)
        self.assertIn("buffered-restore limit", str(cm.exception))

    def test_buffered_restore_rejects_cumulative_image_cap(self):
        # Two 48-byte images individually fit, but the cumulative cap (64 B) rejects
        raw = self._make_bundle([
            ("v2/images/a.qcow2", b"A" * 48),
            ("v2/images/b.qcow2", b"B" * 48),
        ])
        usb = self.root / "usb2"
        (usb / "v2").mkdir(parents=True)
        with mock.patch.object(pm_backup_stream, "MAX_BUFFERED_IMAGE_BYTES", 64):
            with self.assertRaises(ValueError) as cm:
                self._import_bundle(raw, usb)
        self.assertIn("cumulative", str(cm.exception))

    def test_buffered_restore_rejects_oversized_sidecar(self):
        # DF-02: a .sha256/.prev sidecar beyond MAX_SIDECAR_MEMBER_BYTES is rejected
        raw = self._make_bundle([("v2/images/chr.qcow2.sha256", b"S" * 128)])
        usb = self.root / "usb3"
        (usb / "v2").mkdir(parents=True)
        with mock.patch.object(pm_backup_stream, "MAX_SIDECAR_MEMBER_BYTES", 16):
            with self.assertRaises(ValueError) as cm:
                self._import_bundle(raw, usb)
        self.assertIn("Sidecar member", str(cm.exception))

    def test_buffered_restore_small_bundle_still_imports(self):
        # Regression guard: small images + sidecars under the caps still restore
        raw = self._make_bundle([
            ("v2/images/chr.qcow2", b"Q" * 32),
            ("v2/images/chr.qcow2.sha256", b"deadbeef\n"),
        ])
        usb = self.root / "usb4"
        (usb / "v2").mkdir(parents=True)
        res = self._import_bundle(raw, usb)
        self.assertTrue(res["ok"])
        self.assertEqual(res["image_count"], 1)
        self.assertEqual((usb / "v2" / "images" / "chr.qcow2").read_bytes(), b"Q" * 32)

    def test_streaming_restore_rejects_sidecar_bomb(self):
        # DF-02 streaming branch: an oversized .prev sidecar is rejected
        # mid-stream without committing anything.
        import contextlib
        raw = self._make_bundle([("v2/images/chr.qcow2.prev", b"P" * 200)])
        self.assertGreater(len(raw), 64, "bundle must exceed the patched stream threshold")
        usb = self.root / "usb5"
        (usb / "v2").mkdir(parents=True)
        sentinel = b"PRE-EXISTING-STATE"
        (usb / "v2" / "state.tar.gz").write_bytes(sentinel)

        @contextlib.contextmanager
        def _fake_mount(_mode="rw"):
            yield usb, "/dev/fakeusb"

        @contextlib.contextmanager
        def _fake_lock():
            yield

        with mock.patch.object(pm_backup_stream, "STREAM_RESTORE_THRESHOLD", 64), \
             mock.patch.object(pm_backup_stream, "MAX_SIDECAR_MEMBER_BYTES", 16), \
             mock.patch.object(persistence_mgr, "mount_persistence", side_effect=_fake_mount), \
             mock.patch.object(persistence_mgr, "appliance_lock", side_effect=_fake_lock), \
             mock.patch.object(persistence_mgr, "MANIFEST_FILE", self.root / "no-manifest"), \
             mock.patch.object(persistence_mgr, "RAM_VM_DIR", self.root / "ramvm6"):
            with self.assertRaises(ValueError) as cm:
                pm_backup_stream.import_backup_stream(io.BytesIO(raw), len(raw))
        self.assertIn("Sidecar member", str(cm.exception))
        self.assertEqual((usb / "v2" / "state.tar.gz").read_bytes(), sentinel,
                         "failed sidecar restore must not commit state")

    # ---- 4. A-17 + B-03: isolated install timeout cleanup + frontend timeout
    def test_run_isolated_cli_timeout_stops_orphan_unit(self):
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append((list(cmd), kwargs))
            if cmd[0] == "systemd-run":
                raise subprocess.TimeoutExpired(cmd, 180)
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(gw_binaries.subprocess, "run", side_effect=fake_run):
            with self.assertRaises(RuntimeError) as cm:
                gw_binaries._run_isolated_cli("github", {"engine": "sing-box"}, timeout=180)
        self.assertIn("Engine installation timed out after 180s.", str(cm.exception))
        # The orphan transient unit spawned by systemd-run must be stopped.
        self.assertEqual(len(calls), 2, calls)
        stop_cmd, stop_kw = calls[1]
        self.assertEqual(stop_cmd[0], "systemctl")
        self.assertEqual(stop_cmd[1], "stop")
        self.assertRegex(stop_cmd[2], r"^appliance-bin-github-\d+$")
        self.assertEqual(stop_kw.get("timeout"), 10)
        # The cleanup unit name matches the one handed to systemd-run.
        run_cmd = calls[0][0]
        unit_arg = next(c for c in run_cmd if c.startswith("--unit=appliance-bin-github-"))
        self.assertEqual(unit_arg[len("--unit="):], stop_cmd[2])

    def test_frontend_install_uses_long_timeout(self):
        # B-03: /api/proxy/install must pass an explicit 185 s timeout so slow
        # CN links are not aborted by the 25 s api() default.
        js = (self.WEB_SHARE / "js" / "tab-gateway.js").read_text(encoding="utf-8")
        idx = js.index('api("/api/proxy/install"')
        window = js[idx:idx + 600]
        self.assertIn("timeoutMs: 185000", window)

    # ---- 5. A-10 + B-01 + B-02 + B-09: BIRD health gate closure
    def test_active_tproxy_port_prefers_live_config(self):
        conf_dir = self.root / "proxy-conf"
        (conf_dir / "sing-box").mkdir(parents=True)
        (conf_dir / "sing-box" / "config.json").write_text(json.dumps({
            "inbounds": [
                {"type": "mixed", "listen_port": 2080},
                {"type": "tproxy", "listen": "0.0.0.0", "listen_port": 9001},
            ]
        }), encoding="utf-8")
        (conf_dir / "mirage-rs").mkdir()
        (conf_dir / "mirage-rs" / "config.json").write_text(json.dumps({
            "inbounds": [
                {"type": "transparent", "listen": "0.0.0.0", "port": 9100},
            ]
        }), encoding="utf-8")
        with mock.patch.object(gw_bird, "PROXY_CONF_DIR", conf_dir), \
             mock.patch.object(gw_profile, "load_gateway_profile", return_value={"inbounds": []}):
            self.assertEqual(gw_bird._active_tproxy_port("sing-box"), 9001)
            self.assertEqual(gw_bird._active_tproxy_port("mirage-rs"), 9100)

    def test_active_tproxy_port_falls_back_to_profile_then_default(self):
        empty_dir = self.root / "empty-conf"  # no config.json at all
        prof = {"inbounds": [{"kind": "tproxy", "port": 7001, "enabled": True}]}
        with mock.patch.object(gw_bird, "PROXY_CONF_DIR", empty_dir), \
             mock.patch.object(gw_profile, "load_gateway_profile", return_value=prof):
            self.assertEqual(gw_bird._active_tproxy_port("sing-box"), 7001)
        # Both sources missing -> per-engine defaults
        with mock.patch.object(gw_bird, "PROXY_CONF_DIR", empty_dir), \
             mock.patch.object(gw_profile, "load_gateway_profile", side_effect=RuntimeError("no profile")):
            self.assertEqual(gw_bird._active_tproxy_port("sing-box"), 7893)
            self.assertEqual(gw_bird._active_tproxy_port("mirage-rs"), 12345)

    def test_probe_ebpf_tc_attached_fail_closed(self):
        pin_dir = self.root / "bpffs" / "appliance_sb_ebpf"
        pin_dir.mkdir(parents=True)
        pin = pin_dir / "tc_tproxy_ingress"
        state = self.root / "sb-ebpf.json"

        # Missing pin -> unhealthy
        with mock.patch.object(gw_bird, "SB_EBPF_TC_PIN", pin), \
             mock.patch.object(gw_bird, "SB_EBPF_STATE", state):
            ok, reason = gw_bird._probe_ebpf_tc_attached()
        self.assertFalse(ok)
        self.assertIn("pin missing", reason)

        pin.write_text("")  # pin exists now
        # Pin present but no iface record -> unhealthy (fail-closed)
        with mock.patch.object(gw_bird, "SB_EBPF_TC_PIN", pin), \
             mock.patch.object(gw_bird, "SB_EBPF_STATE", state):
            ok, reason = gw_bird._probe_ebpf_tc_attached()
        self.assertFalse(ok)
        self.assertIn("attach record missing", reason)

        # Recorded ifaces + TC filter attached -> healthy
        state.write_text(json.dumps({"ifaces": ["br-lan", "enp2s0"]}), encoding="utf-8")

        def fake_run(cmd, timeout=30):
            return subprocess.CompletedProcess(cmd, 0,
                f"filter ingress prio 1 handle 1 bpf da object-pinned {pin}\n", "")

        with mock.patch.object(gw_bird, "SB_EBPF_TC_PIN", pin), \
             mock.patch.object(gw_bird, "SB_EBPF_STATE", state), \
             mock.patch.object(gw_common, "_run", side_effect=fake_run):
            ok, reason = gw_bird._probe_ebpf_tc_attached()
        self.assertTrue(ok)
        self.assertEqual(reason, "")

        # One iface detached (tc shows no bpf filter) -> unhealthy
        def fake_run_detached(cmd, timeout=30):
            if cmd[4] == "enp2s0":
                return subprocess.CompletedProcess(cmd, 0, "", "")
            return subprocess.CompletedProcess(cmd, 0, "filter ingress prio 1 bpf da object-pinned x\n", "")

        with mock.patch.object(gw_bird, "SB_EBPF_TC_PIN", pin), \
             mock.patch.object(gw_bird, "SB_EBPF_STATE", state), \
             mock.patch.object(gw_common, "_run", side_effect=fake_run_detached):
            ok, reason = gw_bird._probe_ebpf_tc_attached()
        self.assertFalse(ok)
        self.assertIn("detached on enp2s0", reason)

    def test_probe_proxy_dataplane_ebpf_tc_detached_unhealthy(self):
        st = {"active_engine": "sing-box-ebpf"}
        # TC detached -> unhealthy even though systemd is active and the port
        # would otherwise answer (B-02 blackhole guard).
        with mock.patch.object(metrics_logs_mgr, "read_proxy_status", return_value=dict(st)), \
             mock.patch.object(gw_common, "_run", return_value=subprocess.CompletedProcess([], 0, "", "")), \
             mock.patch.object(gw_bird, "_probe_ebpf_tc_attached", return_value=(False, "TC ingress filter detached on br-lan")):
            res = gw_bird._probe_proxy_dataplane()
        self.assertFalse(res["healthy"])
        self.assertEqual(res["engine"], "sing-box")
        self.assertIn("detached on br-lan", res["reason"])

        # Healthy ebpf dataplane: TC attached + TCP probe succeeds
        with mock.patch.object(metrics_logs_mgr, "read_proxy_status", return_value=dict(st)), \
             mock.patch.object(gw_common, "_run", return_value=subprocess.CompletedProcess([], 0, "", "")), \
             mock.patch.object(gw_bird, "_probe_ebpf_tc_attached", return_value=(True, "")), \
             mock.patch.object(gw_bird, "_active_tproxy_port", return_value=7893), \
             mock.patch.object(gw_bird.socket, "create_connection") as m_cc:
            res = gw_bird._probe_proxy_dataplane()
        self.assertTrue(res["healthy"])
        self.assertEqual(res["target"], "127.0.0.1:7893")
        m_cc.assert_called_once()

    def test_health_gate_birdc_failure_keeps_tripped(self):
        with tempfile.TemporaryDirectory() as td:
            state_file = Path(td) / "bird-health.json"
            unhealthy = {"healthy": False, "engine": "sing-box", "target": "127.0.0.1:7893", "reason": "probe refused"}
            healthy = {"healthy": True, "engine": "sing-box", "target": "127.0.0.1:7893", "reason": "ok"}

            # disable ros_chr fails (rc=1): tripped must NOT be written
            def fake_run_disable_fail(cmd, timeout=30):
                if "birdc" in str(cmd[0]) and cmd[1:2] == ["disable"]:
                    return subprocess.CompletedProcess(cmd, 1, "", "permission denied")
                return subprocess.CompletedProcess(cmd, 0, "", "")

            with mock.patch.object(gw_bird, "BIRD_HEALTH_STATE_FILE", state_file), \
                 mock.patch.object(gw_common, "_run", side_effect=fake_run_disable_fail), \
                 mock.patch.object(gw_bird, "_birdc_bin", return_value="/usr/sbin/birdc"), \
                 mock.patch.object(alerts_mgr, "emit_alert_best_effort") as m_alert, \
                 mock.patch.object(gw_bird, "_probe_proxy_dataplane", return_value=dict(unhealthy)), \
                 mock.patch.object(gw_bird.log, "warning") as m_warn:
                r1 = gw_bird.run_bird_dataplane_health_check()
                r2 = gw_bird.run_bird_dataplane_health_check()
                r3 = gw_bird.run_bird_dataplane_health_check()
            self.assertFalse(r1["tripped"])
            self.assertFalse(r2["tripped"])
            self.assertFalse(r3["tripped"], "tripped must stay False while birdc disable keeps failing")
            self.assertEqual(r3["failures"], 3)
            self.assertIn("birdc failed (rc=1)", r3["action"])
            m_alert.assert_not_called()
            self.assertTrue(m_warn.called)

            # Pre-tripped state + enable ros_chr fails (rc=1): tripped must stay True
            state_file.write_text(json.dumps({"tripped": True, "failures": 5, "threshold": 3}), encoding="utf-8")

            def fake_run_enable_fail(cmd, timeout=30):
                if "birdc" in str(cmd[0]) and cmd[1:2] == ["enable"]:
                    return subprocess.CompletedProcess(cmd, 1, "", "connection refused")
                return subprocess.CompletedProcess(cmd, 0, "", "")

            with mock.patch.object(gw_bird, "BIRD_HEALTH_STATE_FILE", state_file), \
                 mock.patch.object(gw_common, "_run", side_effect=fake_run_enable_fail), \
                 mock.patch.object(gw_bird, "_birdc_bin", return_value="/usr/sbin/birdc"), \
                 mock.patch.object(gw_bird, "_probe_proxy_dataplane", return_value=dict(healthy)):
                r4 = gw_bird.run_bird_dataplane_health_check()
                self.assertTrue(r4["tripped"], "tripped must stay True while birdc enable keeps failing")
                self.assertIn("birdc failed (rc=1)", r4["action"])
                gate = gw_bird.get_bird_health_gate_status()
                self.assertTrue(gate["tripped"])

    def test_update_nchnroutes_respects_tripped_gate(self):
        # B-09: never re-arm ros_chr while the M3 health gate is tripped —
        # that would drag traffic back into the blackhole the gate just
        # withdrew routes for.
        nchn = self.root / "nchnroutes.conf"
        calls = []

        def fake_run(cmd, timeout=30):
            calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(gw_bird, "NCHNROUTES_CONF", nchn), \
             mock.patch.object(gw_bird, "BIRD_CONF", self.root / "bird.conf"), \
             mock.patch.object(gw_bird.shutil, "which", return_value="/usr/sbin/birdc"), \
             mock.patch.object(gw_common, "_run", side_effect=fake_run), \
             mock.patch.object(gw_bird, "get_bird_health_gate_status", return_value={"tripped": True}):
            res = gw_bird.update_nchnroutes("# cleared\n")
        self.assertTrue(res["ok"])
        self.assertTrue(res["reloaded"])
        self.assertFalse(any(c[1:3] == ["enable", "ros_chr"] for c in calls),
                         "tripped gate must suppress birdc enable ros_chr")

        # Gate not tripped -> enable proceeds
        calls.clear()
        with mock.patch.object(gw_bird, "NCHNROUTES_CONF", nchn), \
             mock.patch.object(gw_bird, "BIRD_CONF", self.root / "bird.conf"), \
             mock.patch.object(gw_bird.shutil, "which", return_value="/usr/sbin/birdc"), \
             mock.patch.object(gw_common, "_run", side_effect=fake_run), \
             mock.patch.object(gw_bird, "get_bird_health_gate_status", return_value={"tripped": False}):
            res = gw_bird.update_nchnroutes("# cleared\n")
        self.assertTrue(res["ok"])
        self.assertTrue(any(c[1:3] == ["enable", "ros_chr"] for c in calls),
                        "untripped gate must allow birdc enable ros_chr")

    def test_bird_failopen_alert_event_and_ui_wiring(self):
        # Backend: event registered -> defaults + config merge know it
        self.assertIn("bird_failopen", alerts_mgr.ALERT_EVENTS)
        self.assertTrue(alerts_mgr.default_alerts_config()["events"]["bird_failopen"])

        # Frontend: checkbox + i18n keys + render wiring
        html = (self.WEB_SHARE / "index.html").read_text(encoding="utf-8")
        i18n_src = (self.WEB_SHARE / "i18n.js").read_text(encoding="utf-8")
        tab_system = (self.WEB_SHARE / "js" / "tab-system.js").read_text(encoding="utf-8")
        tab_gateway = (self.WEB_SHARE / "js" / "tab-gateway.js").read_text(encoding="utf-8")

        self.assertIn('id="alEvBird"', html)
        self.assertIn('data-i18n="al_ev_bird"', html)
        self.assertIn('id="birdHealthGateBadge"', html)
        # EN/ZH symmetric i18n keys (exactly one per locale section)
        self.assertEqual(i18n_src.count("al_ev_bird:"), 2)
        # tab-system: history label map, overview hydration + payload collection
        self.assertIn('bird_failopen: "al_ev_bird"', tab_system)
        self.assertIn('ev.bird_failopen !== false', tab_system)
        self.assertIn('bird_failopen: !!($("alEvBird")', tab_system)
        # tab-gateway: health gate badge rendering from b.health_gate
        self.assertIn("function renderBirdHealthGate(", tab_gateway)
        self.assertIn("renderBirdHealthGate(b.health_gate)", tab_gateway)


class TestAuditFixBatch2(unittest.TestCase):
    """F2 code-audit batch 2 — closing the remaining atomic-write / lock /
    boundary gaps:
    (A-03/B-04)  gw_profile apply: revision check + save inside ONE config
                 lock scope;
    (DF-04①/A-22/B-07) alerts_mgr: read-merge-write under config_lock +
                 _RUN_STATE_LOCK-serialized /run state with unique tmp names;
    (DF-04②)     gw_proxy.save_proxy_config: lock + flush/fsync before replace;
    (DF-04③)     gw_bird nchnroutes rollback: tmp + fsync + os.replace;
    (A-04/A-15/A-16/A-19/A-20) fw_nft / fw_rollback / fw_routing / wg_core /
                 network_mgr atomic 0644/0600 writes, rollback lock-order fix,
                 policy-routing If-Match revision, vm_mgr VFIO fail-fast;
    (B-05)       fine-grained network revision passthrough + HTTP 409;
    (A-06/A-07)  bounded conntrack scan + sysctl merge-persist;
    (A-09/A-24)  boot-partition lazy-umount fallback + 420 MiB OTA headroom;
    (A-08/A-12/A-21) image-upload socket timeout, access-log token redaction,
                 first-boot lock;
    (A-13/B-08/B-17) sshd directive normalization, smart-select PID-reuse
                 guard, eBPF reconcile set-comparison;
    (B-06/B-12/B-14/B-10/B-11) alert clear-secrets UI, esc(detail) fix, OTA
                 downgrade re-transfer hint, release-gate blind spots."""

    WEB_SHARE = REPO_ROOT / "config/includes.chroot/usr/local/share/appliance-web"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    # ---- 1. A-03/B-04: gw_profile revision check inside the lock ------------
    def test_apply_gateway_profile_revision_check_under_lock(self):
        import contextlib
        depth = {"n": 0}
        held_at_check = []

        @contextlib.contextmanager
        def _fake_lock():
            depth["n"] += 1
            try:
                yield
            finally:
                depth["n"] -= 1

        prof_p = self.root / "profile.json"
        prof_p.write_text(json.dumps(sb_profile.default_gateway_profile("sing-box")))
        real_revision = gw_profile._profile_revision

        def spy_revision(engine=""):
            held_at_check.append(depth["n"])
            return real_revision(engine)

        with mock.patch.object(gw_profile, "PROFILE_CONF", prof_p), \
             mock.patch.object(gw_common, "_config_lock", side_effect=_fake_lock), \
             mock.patch.object(gw_profile, "_profile_revision", side_effect=spy_revision), \
             mock.patch.object(gw_proxy, "save_proxy_config", return_value={"ok": True}), \
             mock.patch.object(metrics_logs_mgr, "read_proxy_status", return_value={"running": False}):
            # stale revision -> conflict, and the check ran INSIDE the lock
            with self.assertRaises(gw_profile.ProfileRevisionConflict):
                gw_profile.apply_gateway_profile(
                    sb_profile.default_gateway_profile("sing-box"),
                    engine="sing-box", activate=False, expected_revision="f" * 16)
            self.assertGreaterEqual(held_at_check[0], 1)
            # correct revision -> applies cleanly (regression guard)
            rev = gw_profile._profile_revision("sing-box")
            res = gw_profile.apply_gateway_profile(
                sb_profile.default_gateway_profile("sing-box"),
                engine="sing-box", activate=False, expected_revision=rev)
            self.assertTrue(res["ok"])

    # ---- 2. DF-04①/A-22/B-07: alerts_mgr locking ------------------------------
    def test_alerts_save_read_merge_write_under_config_lock(self):
        import contextlib
        conf = self.root / "alerts.json"
        held = {"v": False}
        observed = []

        @contextlib.contextmanager
        def _fake_lock():
            held["v"] = True
            try:
                yield
            finally:
                held["v"] = False

        real_read = alerts_mgr._read_conf
        real_write = alerts_mgr._write_conf

        def spy_read():
            observed.append(held["v"])
            return real_read()

        def spy_write(cfg):
            observed.append(held["v"])
            return real_write(cfg)

        with mock.patch.object(alerts_mgr, "ALERTS_CONF", conf), \
             mock.patch.object(alerts_mgr, "ALERTS_STATE_FILE", self.root / "state.json"), \
             mock.patch.object(alerts_mgr, "ALERTS_HISTORY_FILE", self.root / "hist.json"), \
             mock.patch.object(persistence_mgr, "config_lock", side_effect=_fake_lock), \
             mock.patch.object(alerts_mgr, "_read_conf", side_effect=spy_read), \
             mock.patch.object(alerts_mgr, "_write_conf", side_effect=spy_write):
            res = alerts_mgr.save_alerts_config({"enabled": True, "cooldown_sec": 120})
        self.assertTrue(res["ok"])
        self.assertTrue(observed, "_read_conf/_write_conf must be observed")
        self.assertTrue(all(observed), "read+merge+write must run inside config_lock()")
        self.assertEqual(conf.stat().st_mode & 0o777, 0o600)

    def test_alerts_run_state_serialized_and_unique_tmp(self):
        import threading
        state_f = self.root / "state.json"
        hist_f = self.root / "hist.json"
        with mock.patch.object(alerts_mgr, "ALERTS_STATE_FILE", state_f), \
             mock.patch.object(alerts_mgr, "ALERTS_HISTORY_FILE", hist_f):
            threads = []

            def _worker(k):
                alerts_mgr._record_state(f"ev{k}", float(k))
                alerts_mgr._append_history(
                    {"timestamp": f"ts{k}", "event": f"ev{k}", "severity": "info",
                     "title": "t", "detail": "d"},
                    [{"channel": "webhook", "ok": True, "error": ""}], True)

            for i in range(8):
                t = threading.Thread(target=_worker, args=(i,))
                threads.append(t)
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            hist = json.loads(hist_f.read_text(encoding="utf-8"))
            st = json.loads(state_f.read_text(encoding="utf-8"))
        self.assertEqual(len(hist), 8, "concurrent appends must not lose entries")
        self.assertEqual(len(st["events"]), 8)
        # no leftover per-thread tmp files (unique pid.tid names + os.replace)
        leftovers = [p.name for p in self.root.iterdir() if p.name.endswith(".tmp")]
        self.assertEqual(leftovers, [])

    # ---- 3. DF-04②: gw_proxy locked + fsynced save -----------------------------
    def test_save_proxy_config_locked_and_fsynced(self):
        import contextlib
        conf = self.root / "config.json"
        events = []

        @contextlib.contextmanager
        def _fake_lock():
            events.append("lock")
            try:
                yield
            finally:
                events.append("unlock")

        real_replace = os.replace

        def spy_replace(src, dst):
            events.append("replace")
            return real_replace(src, dst)

        with mock.patch.object(gw_proxy, "_engine_paths", return_value=(self.root / "sing-box", conf)), \
             mock.patch.object(gw_common, "_config_lock", side_effect=_fake_lock), \
             mock.patch.object(os, "replace", side_effect=spy_replace):
            res = gw_proxy.save_proxy_config("sing-box", '{"inbounds": []}')
        self.assertTrue(res["ok"])
        self.assertEqual(conf.read_text(encoding="utf-8"), '{"inbounds": []}\n')
        self.assertEqual(conf.stat().st_mode & 0o777, 0o640)
        self.assertIn("replace", events)
        self.assertLess(events.index("lock"), events.index("replace"))
        self.assertGreater(events.index("unlock"), events.index("replace"))

    # ---- 4. DF-04③: nchnroutes rollback write is atomic -----------------------
    def test_update_nchnroutes_validation_rollback_atomic(self):
        nchn = self.root / "nchnroutes.conf"
        nchn.write_text("# old\nroute 1.1.1.0/24 via 172.16.0.148;\n", encoding="utf-8")
        bird_conf = self.root / "bird.conf"
        bird_conf.write_text("# bird conf\n", encoding="utf-8")

        def fake_run(cmd, timeout=30):
            if "-p" in cmd:
                return subprocess.CompletedProcess(cmd, 1, "", "syntax error near line 3")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(gw_bird, "NCHNROUTES_CONF", nchn), \
             mock.patch.object(gw_bird, "BIRD_CONF", bird_conf), \
             mock.patch.object(gw_bird.shutil, "which", return_value=None), \
             mock.patch.object(gw_common, "_run", side_effect=fake_run):
            with self.assertRaises(ValueError):
                gw_bird.update_nchnroutes("# new\nroute 2.2.2.0/24 via 172.16.0.148;\n")
        # old content restored byte-identically, no tmp leftovers
        self.assertEqual(
            nchn.read_text(encoding="utf-8"),
            "# old\nroute 1.1.1.0/24 via 172.16.0.148;\n")
        self.assertEqual([p.name for p in self.root.iterdir() if p.name.endswith(".tmp")], [])

    # ---- 5. A-04: fw_nft live-mutation atomic writes (0644, no 0755) ----------
    def test_delete_live_table_and_set_mutation_atomic_0644(self):
        # delete_live_nft_table(inet appliance_fw) -> atomic 0644 writes
        fw_json = self.root / "firewall.json"
        fw_json.write_text('{"input_policy": "drop"}\n', encoding="utf-8")
        nft_conf = self.root / "nftables.conf"
        with mock.patch.object(fw_nft, "FW_JSON", fw_json), \
             mock.patch.object(fw_nft, "NFT_CONF", nft_conf), \
             mock.patch.object(wg_common, "_run", return_value=subprocess.CompletedProcess([], 0, "", "")):
            res = fw_nft.delete_live_nft_table("inet", "appliance_fw")
        self.assertTrue(res["ok"])
        stored = json.loads(fw_json.read_text(encoding="utf-8"))
        self.assertFalse(stored["enabled"])
        self.assertEqual(fw_json.stat().st_mode & 0o777, 0o644)
        self.assertTrue(nft_conf.is_file())
        self.assertEqual(nft_conf.stat().st_mode & 0o777, 0o644, "NFT_CONF must not stay 0755")

        # mutate_live_set_element -> element persisted atomically
        fw_json2 = self.root / "firewall2.json"
        nft_conf2 = self.root / "nftables2.conf"
        base = fw_rules.default_fw_config()
        base["sets"] = [{"name": "blocked_hosts", "type": "ipv4_addr", "elements": ["10.9.0.0/24"]}]
        with mock.patch.object(fw_nft, "FW_JSON", fw_json2), \
             mock.patch.object(fw_nft, "NFT_CONF", nft_conf2), \
             mock.patch.object(fw_rules, "load_fw_config", return_value=base), \
             mock.patch.object(wg_common, "_run", return_value=subprocess.CompletedProcess([], 0, "", "")):
            res2 = fw_nft.mutate_live_set_element("blocked_hosts", "10.9.0.5", action="add")
        self.assertTrue(res2["ok"])
        stored2 = json.loads(fw_json2.read_text(encoding="utf-8"))
        self.assertIn("10.9.0.5", stored2["sets"][0]["elements"])
        self.assertEqual(fw_json2.stat().st_mode & 0o777, 0o644)
        self.assertEqual(nft_conf2.stat().st_mode & 0o777, 0o644)

    # ---- 6. A-15/A-16: fw_rollback lock order + nft -f rc warning -------------
    def test_fw_rollback_keeps_state_on_config_lock_timeout(self):
        state_file = self.root / "rollback-fw.json"
        state_file.write_text(json.dumps({"pending": True}), encoding="utf-8")
        saved = dict(fw_rollback._FW_ROLLBACK_STATE)

        def _boom():
            raise TimeoutError("config lock busy")

        try:
            with mock.patch.object(fw_rollback, "FW_ROLLBACK_STATE_FILE", state_file), \
                 mock.patch.object(wg_common, "_config_lock", side_effect=_boom):
                fw_rollback._FW_ROLLBACK_STATE["pending"] = True
                fw_rollback._FW_ROLLBACK_STATE["prev_nft"] = None
                fw_rollback._FW_ROLLBACK_STATE["prev_json"] = None
                with self.assertRaises(TimeoutError):
                    fw_rollback._perform_fw_rollback()
            # A-16: a lock timeout must NOT lose the rollback state
            self.assertTrue(state_file.is_file())
            self.assertTrue(fw_rollback._FW_ROLLBACK_STATE["pending"])
        finally:
            fw_rollback._FW_ROLLBACK_STATE.clear()
            fw_rollback._FW_ROLLBACK_STATE.update(saved)

    def test_fw_rollback_success_unlinks_and_warns_on_nft_failure(self):
        import contextlib
        state_file = self.root / "rollback-fw.json"
        fw_json = self.root / "firewall.json"
        fw_json.write_text('{"input_policy": "drop"}\n', encoding="utf-8")
        nft_conf = self.root / "nftables.conf"
        saved = dict(fw_rollback._FW_ROLLBACK_STATE)
        try:
            with mock.patch.object(fw_rollback, "FW_ROLLBACK_STATE_FILE", state_file), \
                 mock.patch.object(fw_rollback, "SYSCTL_FWD", self.root / "99-fwd.conf"), \
                 mock.patch.object(fw_nft, "FW_JSON", fw_json), \
                 mock.patch.object(fw_nft, "NFT_CONF", nft_conf), \
                 mock.patch.object(wg_common, "_config_lock", side_effect=lambda: contextlib.nullcontext()), \
                 mock.patch.object(wg_common, "_run", return_value=subprocess.CompletedProcess([], 1, "", "nft: load failed")), \
                 mock.patch.object(fw_rollback.log, "warning") as m_warn:
                fw_rollback._FW_ROLLBACK_STATE.update({
                    "pending": True,
                    "prev_nft": "table inet x {}\n",
                    "prev_json": '{"input_policy": "accept"}\n',
                })
                fw_rollback._perform_fw_rollback()
            self.assertTrue(m_warn.called, "failed 'nft -f' during rollback must log.warning")
            self.assertIn("nft -f", m_warn.call_args[0][0])
            self.assertFalse(state_file.is_file())
            self.assertFalse(fw_rollback._FW_ROLLBACK_STATE["pending"])
            self.assertEqual(json.loads(fw_json.read_text(encoding="utf-8"))["input_policy"], "accept")
            self.assertEqual(nft_conf.read_text(encoding="utf-8"), "table inet x {}\n")
            self.assertEqual(nft_conf.stat().st_mode & 0o777, 0o644)
        finally:
            fw_rollback._FW_ROLLBACK_STATE.clear()
            fw_rollback._FW_ROLLBACK_STATE.update(saved)

    # ---- 7. A-16: network rollback lock order ---------------------------------
    def test_network_rollback_keeps_state_on_config_lock_timeout(self):
        state_file = self.root / "rollback-net.json"
        state_file.write_text("{}", encoding="utf-8")
        saved = dict(network_mgr._ROLLBACK_STATE)

        def _boom():
            raise TimeoutError("config lock busy")

        try:
            with mock.patch.object(network_mgr, "NET_ROLLBACK_STATE_FILE", state_file), \
                 mock.patch.object(network_mgr, "_config_lock", side_effect=_boom):
                network_mgr._ROLLBACK_STATE["pending"] = True
                with self.assertRaises(TimeoutError):
                    network_mgr._perform_rollback(["br-x"])
            self.assertTrue(state_file.is_file())
            self.assertTrue(network_mgr._ROLLBACK_STATE["pending"])
        finally:
            network_mgr._ROLLBACK_STATE.clear()
            network_mgr._ROLLBACK_STATE.update(saved)

    # ---- 8. A-19: policy routing If-Match revision ----------------------------
    def test_policy_routing_revision_lock(self):
        fw_json = self.root / "firewall.json"
        fw_json.write_text('{"input_policy": "drop"}\n', encoding="utf-8")
        rev = persistence_mgr.config_file_revision(fw_json)
        before = fw_json.read_bytes()
        with mock.patch.object(fw_nft, "FW_JSON", fw_json), \
             mock.patch.object(fw_routing, "get_policy_routing_state", return_value={"ok": True}), \
             mock.patch.object(wg_common, "_run", return_value=subprocess.CompletedProcess([], 1, "", "")):
            with self.assertRaises(persistence_mgr.ConfigRevisionConflict) as ctx:
                fw_routing.apply_policy_routing_config({"revision": "a" * 16})
            self.assertEqual(ctx.exception.resource, "firewall")
            self.assertEqual(fw_json.read_bytes(), before, "stale apply must not touch firewall.json")
            res = fw_routing.apply_policy_routing_config({"revision": rev})
        self.assertTrue(res["ok"])
        stored = json.loads(fw_json.read_text(encoding="utf-8"))
        self.assertNotIn("revision", stored, "revision is transport-only")
        self.assertIn("policy_routing", stored)
        self.assertEqual(fw_json.stat().st_mode & 0o777, 0o644)

    # ---- 9. A-20: networkd files + NET_JSON atomic 0644 ------------------------
    def test_write_networkd_files_atomic_0644(self):
        net_dir = self.root / "net"
        run_net = self.root / "run-net"
        net_json = self.root / "network.json"
        norm = {
            "bridges": [{"name": "br-lan", "mode": "dhcp", "address": "", "gateway": "", "dns": "",
                         "internal": False, "vlan_filtering": False, "stp": False, "mtu": ""}],
            "vlans": [],
            "nics": [{"iface": "eth0", "role": "host-direct", "bridge": "", "mode": "dhcp",
                      "address": "", "gateway": "", "dns": "", "bdf": "", "mac": ""}],
            "extra_vfio_bdfs": [],
            "_bridge_ports": {"br-lan": []},
            "_vlan_by_parent": {},
            "_phys_by_name": {},
        }
        with mock.patch.object(network_mgr, "NET_DIR", net_dir), \
             mock.patch.object(network_mgr, "RUN_NET_DIR", run_net), \
             mock.patch.object(network_mgr, "NET_JSON", net_json):
            clean = network_mgr._write_networkd_files(norm)
        self.assertTrue(clean["bridges"])
        written = list(net_dir.iterdir())
        self.assertTrue(written)
        for f in written:
            self.assertEqual(f.stat().st_mode & 0o777, 0o644, f.name)
            self.assertFalse(f.name.endswith(".tmp"))
        self.assertEqual(net_json.stat().st_mode & 0o777, 0o644)

    # ---- 10. A-19: wg_core save_wg_json atomic 0600 ----------------------------
    def test_save_wg_json_atomic_0600(self):
        wg_json = self.root / "wireguard.json"
        app_dir = self.root / "etc-appliance"
        with mock.patch.object(wg_core, "WG_JSON", wg_json), \
             mock.patch.object(wg_common, "APP_CONF_DIR", app_dir):
            wg_core.save_wg_json({"interfaces": [{"name": "wg0"}]})
        self.assertEqual(wg_json.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(wg_json.read_text(encoding="utf-8"))["interfaces"][0]["name"], "wg0")
        self.assertEqual([p.name for p in self.root.iterdir() if p.name.endswith(".tmp")], [])

    # ---- 11. B-05: fine-grained network revision passthrough -------------------
    def test_network_fine_grained_revision_conflict(self):
        net_json = self.root / "network.json"
        net_json.write_text(json.dumps({
            "schema_version": 2,
            "nics": [],
            "bridges": [{"name": "br-lan", "mode": "dhcp", "address": "", "gateway": "", "dns": "",
                         "internal": False, "vlan_filtering": False, "stp": False, "mtu": ""}],
            "vlans": [{"name": "vlan10", "parent": "eth0", "id": 10, "bridge": "", "mode": "dhcp",
                       "address": "", "gateway": "", "dns": ""}],
            "extra_vfio_bdfs": [],
        }), encoding="utf-8")
        rev = persistence_mgr.config_file_revision(net_json)
        clean_cfg = {"schema_version": 2, "nics": [], "bridges": [], "vlans": [], "extra_vfio_bdfs": []}
        empty_norm = {
            "schema_version": 2, "nics": [], "bridges": [], "vlans": [],
            "extra_vfio_bdfs": [], "_bridge_ports": {}, "_vlan_by_parent": {},
            "_phys_by_name": {}, "_vfio_bdfs": [],
        }

        def fake_write(_norm):
            return clean_cfg

        with mock.patch.object(network_mgr, "NET_JSON", net_json), \
             mock.patch.object(network_mgr, "list_interfaces", return_value=[]), \
             mock.patch.object(network_mgr, "validate_and_normalize", return_value=empty_norm), \
             mock.patch.object(network_mgr, "_write_networkd_files", side_effect=fake_write), \
             mock.patch.object(network_mgr, "_backup_for_rollback"), \
             mock.patch.object(network_mgr, "_stop_rollback_unit"), \
             mock.patch.object(network_mgr, "_apply_networkd_now"), \
             mock.patch.object(network_mgr, "_write_rollback_state_file"), \
             mock.patch.object(network_mgr, "_arm_systemd_rollback", return_value=False):
            # stale revision -> conflict on every fine-grained writer
            with self.assertRaises(persistence_mgr.ConfigRevisionConflict):
                network_mgr.add_bridge_simple({"name": "br-lan", "ports": [], "safe_mode": False},
                                              expected_revision="f" * 16)
            with self.assertRaises(persistence_mgr.ConfigRevisionConflict):
                network_mgr.delete_bridge_simple("br-lan", expected_revision="f" * 16)
            with self.assertRaises(persistence_mgr.ConfigRevisionConflict):
                network_mgr.update_physical_nic_simple({"iface": "eth0"}, expected_revision="f" * 16)
            with self.assertRaises(persistence_mgr.ConfigRevisionConflict):
                network_mgr.upsert_vlan_simple({"parent": "eth0", "id": 20}, expected_revision="f" * 16)
            with self.assertRaises(persistence_mgr.ConfigRevisionConflict):
                network_mgr.delete_vlan_simple("vlan10", expected_revision="f" * 16)
            # correct revision -> ok, and the response carries the fresh token
            res = network_mgr.add_bridge_simple({"name": "br-lan", "ports": [], "safe_mode": False},
                                                expected_revision=rev)
            self.assertTrue(res["ok"])
            self.assertEqual(res["revision"], persistence_mgr.config_file_revision(net_json))

    def test_network_routes_revision_conflict_409(self):
        mod = _load_appliance_web()
        handler_cls = mod.make_handler(8080)
        init_m = self.root / "initialized"
        init_m.write_text("initialized_at=now\n", encoding="utf-8")
        net_json = self.root / "network.json"
        net_json.write_text(json.dumps({
            "schema_version": 2, "nics": [], "bridges": [],
            "vlans": [{"name": "vlan10", "parent": "eth0", "id": 10}],
            "extra_vfio_bdfs": [],
        }), encoding="utf-8")
        fw_json = self.root / "firewall.json"
        fw_json.write_text('{"input_policy": "drop"}\n', encoding="utf-8")

        tok = web_auth.create_session()
        try:
            with mock.patch.object(mod, "INIT_MARKER", init_m), \
                 mock.patch.object(web_auth, "SESSION_STORE", self.root / "sessions.json"), \
                 mock.patch.object(network_mgr, "NET_JSON", net_json), \
                 mock.patch.object(network_mgr, "list_interfaces", return_value=[]), \
                 mock.patch.object(fw_nft, "FW_JSON", fw_json), \
                 mock.patch.object(wg_common, "_run", return_value=mock.Mock(returncode=0, stdout="", stderr="")):

                def _post(path, body):
                    inst = handler_cls.__new__(handler_cls)
                    inst.path = path
                    inst.headers = {"Cookie": f"appliance_sid={tok}", "Content-Length": str(len(body))}
                    inst.rfile = io.BytesIO(body)
                    inst.wfile = io.BytesIO()
                    inst.request_version = "HTTP/1.1"
                    inst.requestline = f"POST {path} HTTP/1.1"
                    inst.client_address = ("127.0.0.1", 1234)
                    inst.connection = mock.Mock(getsockname=lambda: ("127.0.0.1", 0))
                    inst.close_connection = True
                    codes = []
                    inst.send_response = lambda c: codes.append(c)
                    inst.send_header = lambda k, v: None
                    inst.end_headers = lambda: None
                    inst.do_POST()
                    return codes[-1], json.loads(inst.wfile.getvalue().decode("utf-8"))

                for path, body, resource in (
                    ("/api/network/bridge-add", {"name": "br-lan", "ports": [], "revision": "9" * 16}, "network"),
                    ("/api/network/vlan-delete", {"name": "vlan10", "revision": "9" * 16}, "network"),
                    ("/api/firewall/routing/apply", {"revision": "9" * 16}, "firewall"),
                ):
                    st, resp = _post(path, json.dumps(body).encode("utf-8"))
                    self.assertEqual(st, 409, path)
                    self.assertEqual(resp.get("code"), "REVISION_CONFLICT", path)
                    self.assertEqual(resp.get("resource"), resource, path)
                    self.assertRegex(resp.get("revision", ""), r"^[0-9a-f]{16}$", path)
        finally:
            web_auth.SESSIONS.pop(tok, None)

    # ---- 12. A-20: vm_mgr VFIO validation fails fast ---------------------------
    def test_configure_vfio_binding_rejects_invalid_config(self):
        net_json = self.root / "network.json"
        net_json.write_text('{"schema_version": 2, "nics": []}\n', encoding="utf-8")
        before = net_json.read_bytes()
        fake_iommu = {"iommu_enabled": True, "configured_vfio_bdfs": [], "groups": []}
        with mock.patch.object(network_mgr, "NET_JSON", net_json), \
             mock.patch.object(vm_mgr, "list_iommu_groups", return_value=fake_iommu), \
             mock.patch.object(vm_mgr, "get_configured_vfio_bdfs", return_value=[]), \
             mock.patch.object(network_mgr, "validate_and_normalize", side_effect=ValueError("bad nic role")), \
             mock.patch.object(network_mgr, "_write_networkd_files") as m_wnf:
            with self.assertRaises(ValueError):
                vm_mgr.configure_vfio_binding(["0000:00:15.1"])
        self.assertEqual(net_json.read_bytes(), before, "no fallback write of un-normalized network.json")
        m_wnf.assert_not_called()

    # ---- 13. A-06: bounded conntrack scan --------------------------------------
    def test_conntrack_scan_bounded_and_truncated(self):
        ct_line = ("ipv4     2 tcp      6 431999 ESTABLISHED src=172.16.0.10 dst=172.16.0.148 "
                   "sport=52341 dport=8080 packets=12 bytes=1420 src=172.16.0.148 dst=172.16.0.10 "
                   "sport=8080 dport=52341 packets=10 bytes=8920 [ASSURED] mark=255 zone=0 use=2\n")
        proc_ct = self.root / "nf_conntrack"
        proc_ct.write_text(ct_line * 20, encoding="utf-8")
        with mock.patch.object(net_diag_mgr, "PROC_CONNTRACK", proc_ct), \
             mock.patch.object(net_diag_mgr, "read_sysctl_value", side_effect=lambda k: "20" if "count" in k else "1000"), \
             mock.patch.object(net_diag_mgr, "CONNTRACK_SCAN_MAX_LINES", 5):
            res = net_diag_mgr.get_conntrack_state()
        self.assertEqual(res["source"], "/proc/net/nf_conntrack")
        self.assertTrue(res["truncated"], "scan cap must flag truncation")
        with mock.patch.object(net_diag_mgr, "PROC_CONNTRACK", proc_ct), \
             mock.patch.object(net_diag_mgr, "read_sysctl_value", side_effect=lambda k: "20" if "count" in k else "1000"):
            res2 = net_diag_mgr.get_conntrack_state()
        self.assertFalse(res2["truncated"])
        self.assertEqual(res2["total_matched"], 20)

    # ---- 14. A-07: sysctl merge-persist under config_lock ----------------------
    def test_apply_sysctl_config_merges_persisted_keys(self):
        import contextlib
        conf = self.root / "99-appliance-net.conf"
        conf.write_text("net.core.default_qdisc = fq_codel\n", encoding="utf-8")
        with mock.patch.object(net_diag_mgr, "SYSCTL_CONF", conf), \
             mock.patch.object(net_diag_mgr, "_run", return_value=subprocess.CompletedProcess([], 0, "", "")), \
             mock.patch.object(persistence_mgr, "config_lock", side_effect=lambda: contextlib.nullcontext()):
            res = net_diag_mgr.apply_sysctl_config({"net.core.rmem_max": 8388608})
        self.assertTrue(res["ok"])
        text = conf.read_text(encoding="utf-8")
        # A-07: the single-key update kept the other persisted tuning AND landed atomically
        self.assertIn("net.core.default_qdisc = fq_codel", text)
        self.assertIn("net.core.rmem_max = 8388608", text)
        self.assertEqual(conf.stat().st_mode & 0o777, 0o644)

    # ---- 15. A-09/A-24: boot mount lazy umount + 420 MiB gate ------------------
    def test_mount_boot_partition_lazy_umount_fallback(self):
        calls = []

        def fake_run(cmd, timeout=15):
            calls.append([str(c) for c in cmd])
            if str(cmd[0]) == "mount":
                return subprocess.CompletedProcess(cmd, 0, "", "")
            return subprocess.CompletedProcess(cmd, 1, "", "target is busy")

        mnt = self.root / "boot-mnt"
        with mock.patch.object(ota_mgr, "find_boot_device", return_value="/dev/fakeboot"), \
             mock.patch.object(ota_mgr, "BOOT_MOUNT_DIR", mnt), \
             mock.patch.object(ota_mgr, "_run", side_effect=fake_run), \
             mock.patch.object(ota_mgr.log, "warning") as m_warn:
            with ota_mgr.mount_boot_partition("ro"):
                pass
        umount_calls = [c for c in calls if c[0] == "umount"]
        # 5 plain retries + 1 lazy fallback
        self.assertEqual(len(umount_calls), 6)
        self.assertEqual(umount_calls[-1], ["umount", "-l", str(mnt)], "lazy umount fallback after 5 busy retries")
        self.assertTrue(all(c == ["umount", str(mnt)] for c in umount_calls[:-1]))
        self.assertTrue(m_warn.called)

    def test_ota_staging_threshold_raised_to_420(self):
        src = (LIB_DIR / "ota_mgr.py").read_text(encoding="utf-8")
        self.assertIn("if free_mb < 420:", src)
        self.assertIn("need >= 420 MiB for atomic staging", src)
        self.assertNotIn("380 MiB", src)

    # ---- 16. A-08/A-12/A-21: appliance-web hardening ---------------------------
    def test_image_upload_sets_socket_timeout(self):
        src = (SBIN_DIR / "appliance-web").read_text(encoding="utf-8")
        idx = src.index("def _handle_image_upload")
        seg = src[idx:idx + 2200]
        self.assertIn("self.connection.settimeout(300.0)", seg)

    def test_log_message_redacts_token_query(self):
        import contextlib
        mod = _load_appliance_web()
        handler_cls = mod.make_handler(8080)
        h = handler_cls.__new__(handler_cls)
        h.client_address = ("10.0.0.5", 5555)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            h.log_message("GET %s HTTP/1.1", "/api/images/export?token=SEKRET123&name=x")
        out = buf.getvalue()
        self.assertIn("token=***", out)
        self.assertNotIn("SEKRET123", out)

    def test_first_boot_lock_serializes_and_409s(self):
        import threading
        mod = _load_appliance_web()
        self.assertIsInstance(mod._FIRST_BOOT_LOCK, type(threading.Lock()))
        handler_cls = mod.make_handler(8080)
        inst = handler_cls.__new__(handler_cls)
        body = json.dumps({"hostname": "test"}).encode("utf-8")
        inst.path = "/api/first-boot"
        inst.headers = {"Content-Length": str(len(body))}
        inst.rfile = io.BytesIO(body)
        inst.wfile = io.BytesIO()
        inst.request_version = "HTTP/1.1"
        inst.requestline = "POST /api/first-boot HTTP/1.1"
        inst.client_address = ("127.0.0.1", 1234)
        inst.connection = mock.Mock()
        inst.close_connection = True
        codes = []
        inst.send_response = lambda c: codes.append(c)
        inst.send_header = lambda k, v: None
        inst.end_headers = lambda: None
        mod._FIRST_BOOT_LOCK.acquire()
        try:
            inst.do_POST()
        finally:
            mod._FIRST_BOOT_LOCK.release()
        self.assertEqual(codes[-1], 409)
        self.assertIn("already in progress", json.loads(inst.wfile.getvalue().decode("utf-8")).get("error", ""))

    # ---- 17. A-13: sshd directive normalization --------------------------------
    def test_ssh_status_strips_comments_and_lowercases(self):
        sshd = self.root / "sshd_config"
        sshd.write_text(
            "PermitRootLogin prohibit-password\n"
            "PasswordAuthentication no   # disabled after key setup\n",
            encoding="utf-8")
        with mock.patch.object(web_common, "SSHD_CONF", sshd):
            st = web_sshkeys.get_ssh_status()
        self.assertEqual(st["permit_root_login"], "prohibit-password")
        self.assertEqual(st["password_authentication"], "no", "trailing comment must be stripped")
        sshd.write_text("PasswordAuthentication  NO # reason\n", encoding="utf-8")
        with mock.patch.object(web_common, "SSHD_CONF", sshd):
            st2 = web_sshkeys.get_ssh_status()
        self.assertEqual(st2["password_authentication"], "no", "uppercase NO must normalize to no")

    def test_delete_last_key_refused_when_pw_auth_no(self):
        auth_keys = self.root / "authorized_keys"
        auth_keys.write_text("ssh-ed25519 AAAA not-a-real-key\n", encoding="utf-8")
        sshd = self.root / "sshd_config"
        sshd.write_text("PasswordAuthentication NO # comment\n", encoding="utf-8")
        with mock.patch.object(web_common, "SSH_AUTH_KEYS", auth_keys), \
             mock.patch.object(web_common, "SSHD_CONF", sshd), \
             mock.patch.object(web_sshkeys, "parse_ssh_pubkey_line", return_value={"fingerprint": "FP1"}):
            with self.assertRaises(ValueError) as vctx:
                web_sshkeys.delete_ssh_key("FP1")
        self.assertIn("last SSH public key", str(vctx.exception))

    # ---- 18. B-08: smart-select PID-reuse guard --------------------------------
    def test_notify_daemon_checks_pid_cmdline(self):
        pid_p = self.root / "smart.pid"
        proc = self.root / "proc"
        # (a) PID file points at a process that is NOT the daemon -> skip signal
        pid_p.write_text("4321\n", encoding="utf-8")
        with mock.patch.object(gw_smartselect, "PID_FILE", pid_p), \
             mock.patch.object(gw_smartselect, "SMART_SELECT_PROC_ROOT", proc), \
             mock.patch.object(os, "kill") as m_kill, \
             mock.patch.object(gw_smartselect.log, "warning") as m_warn:
            self.assertFalse(gw_smartselect.notify_daemon("HUP"))
            m_kill.assert_not_called()
            self.assertTrue(m_warn.called)
        # (b) cmdline matches the daemon -> signal delivered
        (proc / "4321").mkdir(parents=True)
        (proc / "4321" / "cmdline").write_bytes(b"/usr/local/sbin/appliance-smart-select\x00")
        with mock.patch.object(gw_smartselect, "PID_FILE", pid_p), \
             mock.patch.object(gw_smartselect, "SMART_SELECT_PROC_ROOT", proc), \
             mock.patch.object(os, "kill") as m_kill:
            self.assertTrue(gw_smartselect.notify_daemon("HUP"))
            m_kill.assert_called_once_with(4321, signal.SIGHUP)

    # ---- 19. B-17: eBPF reconcile set-comparison --------------------------------
    def test_sb_ebpf_reconcile_order_only_change_reloads(self):
        loader = importlib.machinery.SourceFileLoader("appliance_sb_ebpf_b2", str(SBIN_DIR / "appliance-sb-ebpf"))
        spec = importlib.util.spec_from_loader("appliance_sb_ebpf_b2", loader)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        pin = self.root / "bpf"
        pin.mkdir()
        (pin / "tc_tproxy_ingress").write_text("x", encoding="utf-8")
        state = self.root / "state.json"
        state.write_text(json.dumps({"active": True, "ifaces": ["br-a", "br-b"]}), encoding="utf-8")
        up_calls, reload_calls = [], []
        mod.PIN_DIR = pin
        mod.STATE_FILE = state
        mod.read_runtime_settings = lambda: {"lan_iface": "auto"}
        # same iface SET, different ORDER -> must only refresh LPM maps
        mod.resolve_attach_ifaces = lambda _spec: ["br-b", "br-a"]
        mod.do_up = lambda: (up_calls.append(1), {"ifaces": ["br-b", "br-a"]})[1]
        mod.do_reload_maps = lambda: (reload_calls.append(1), {"lpm_entries": 3})[1]
        out = mod.do_reconcile()
        self.assertTrue(out["ok"])
        self.assertFalse(out["changed"])
        self.assertEqual(len(up_calls), 0)
        self.assertEqual(len(reload_calls), 1)
        # genuine set change still triggers full re-attach
        state.write_text(json.dumps({"active": True, "ifaces": ["br-a"]}), encoding="utf-8")
        mod.resolve_attach_ifaces = lambda _spec: ["br-c"]
        up_calls.clear()
        reload_calls.clear()
        out2 = mod.do_reconcile()
        self.assertTrue(out2["changed"])
        self.assertEqual(len(up_calls), 1)

    # ---- 20. B-06/B-12/B-14: frontend wiring -----------------------------------
    def test_alerts_clear_secrets_and_esc_fix(self):
        html = (self.WEB_SHARE / "index.html").read_text(encoding="utf-8")
        i18n_src = (self.WEB_SHARE / "i18n.js").read_text(encoding="utf-8")
        tab_system = (self.WEB_SHARE / "js" / "tab-system.js").read_text(encoding="utf-8")
        # B-06: clear-secrets checkbox + i18n parity + payload + one-shot uncheck
        self.assertIn('id="alClearSecrets"', html)
        self.assertIn('data-i18n="al_clear_secrets"', html)
        self.assertEqual(i18n_src.count("al_clear_secrets:"), 2)
        self.assertIn('clear_secrets: Boolean($("alClearSecrets")?.checked)', tab_system)
        self.assertIn('if ($("alClearSecrets")) $("alClearSecrets").checked = false;', tab_system)
        # B-12: history badge title uses the HTML escaper (esc), not escJsStr
        self.assertIn('title="${esc(detail)}"', tab_system)
        self.assertNotIn('title="${escJsStr(detail)}"', tab_system)
        # B-14: downgrade confirmations warn about the full re-transfer
        self.assertIn("确认后将重新传输完整固件", tab_system)
        self.assertIn("Confirming will re-transfer the firmware", tab_system)

    def test_network_revision_frontend_wiring(self):
        js = read_frontend_js()
        # B-05: the five fine-grained writers (plus quick-transit) carry netRevision
        self.assertGreaterEqual(js.count("revision: netRevision"), 6)
        self.assertGreaterEqual(js.count("if (res && res.revision) netRevision = res.revision;"), 6)
        # 409 REVISION_CONFLICT -> notify + auto reloadNetwork()
        self.assertIn("网络配置已在其他会话中被修改", js)
        self.assertGreaterEqual(js.count('e.data.code === "REVISION_CONFLICT"'), 7)

    # ---- 21. B-10/B-11: release-gate blind spots --------------------------------
    def test_release_gate_layout_version_and_lf_coverage(self):
        bdi = (REPO_ROOT / "tools/build-disk-image.sh").read_text(encoding="utf-8")
        ota_src = (LIB_DIR / "ota_mgr.py").read_text(encoding="utf-8")
        vsrc = (REPO_ROOT / "tools/verify-release.sh").read_text(encoding="utf-8")
        # single canonical LAYOUT_VERSION in the builder, aligned with ota_mgr
        m_bdi = re.search(r'^LAYOUT_VERSION="\$\{LAYOUT_VERSION:-([0-9]+)\}"', bdi, re.M)
        m_ota = re.search(r'^CURRENT_LAYOUT_VERSION = ([0-9]+)', ota_src, re.M)
        self.assertTrue(m_bdi, "build-disk-image.sh must define a canonical LAYOUT_VERSION")
        self.assertTrue(m_ota, "ota_mgr.py must define CURRENT_LAYOUT_VERSION")
        self.assertEqual(m_bdi.group(1), m_ota.group(1), "layout_version contract must agree")
        self.assertIn("layout_version mismatch", vsrc, "verify-release.sh must gate the contract")
        self.assertIn("CURRENT_LAYOUT_VERSION", vsrc)
        # B-11: python3 is a hard build dependency; metadata backfill no longer swallows errors
        self.assertIn("losetup gzip sha256sum python3; do", bdi)
        self.assertIn('python3 - "${SLOT_A}/build-info.json" <<PYEOF\n', bdi)
        self.assertNotIn('<<PYEOF || true', bdi)
        # B-10: gate 3 now scans the whole text tree (incl. tests/docs)
        self.assertIn("find auto config/hooks config/includes.chroot tools tests docs -type f", vsrc)
        self.assertIn("*.woff2", vsrc)  # binary-extension skip list present

    def test_system_backup_and_maintenance_subtabs_split(self):
        share = REPO_ROOT / "config/includes.chroot/usr/local/share/appliance-web"
        html = (share / "index.html").read_text(encoding="utf-8")
        js = read_frontend_js(share)
        i18n_src = (share / "i18n.js").read_text(encoding="utf-8")
        # Both subtabs exist independently inside #tab-system
        self.assertIn('data-sub="sys-backup" data-i18n="sub_sys_backup"', html)
        self.assertIn('data-sub="sys-maint" data-i18n="sub_sys_maint"', html)
        b_start = html.index('<div id="sub-sys-backup">')
        m_start = html.index('<div id="sub-sys-maint" class="hidden">')
        o_start = html.index('<div id="sub-sys-ota" class="hidden">')
        self.assertLess(b_start, m_start)
        self.assertLess(m_start, o_start)
        backup_pane = html[b_start:m_start]
        maint_pane = html[m_start:o_start]
        # Backup pane owns Tier 1 export/restore, USB history, remote backup, and Tier 3 VM images
        for token in ('id="unsavedDiffBox"', 'id="usbHistBody"', 'id="rbListBody"', 'id="imgTableBody"'):
            self.assertIn(token, backup_pane)
            self.assertNotIn(token, maint_pane)
        # Maintenance pane owns proactive alerts, SSH/password, USB U3 PM, and reboot/factory-reset
        for token in ('id="alertsCard"', 'id="sshKeysBody"', 'id="usbPmCard"', 'id="btnReboot"', 'id="modalFactoryReset"'):
            self.assertIn(token, maint_pane)
            self.assertNotIn(token, backup_pane)
        # Independent loaders and i18n keys exist
        self.assertIn("function loadSystemBackupTab(", js)
        self.assertIn("function loadSystemMaintTab(", js)
        self.assertIn('system: ["sys-backup", "sys-maint", "sys-ota", "sys-sysctl"]', js)
        self.assertIn("sub_sys_backup:", i18n_src)
        self.assertIn("sub_sys_maint:", i18n_src)


class TestV5PluginFrameworkBackend(unittest.TestCase):
    """v5 P1: plugin_mgr backend, Ed25519 Fail-Closed .apkg, systemd sandbox, Unix socket proxy, FW/boot hooks."""

    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name)
        import plugin_mgr
        self.pm = plugin_mgr

    def tearDown(self):
        self._td.cleanup()

    @staticmethod
    def _gen_ed25519_keypair(tmp: Path):
        priv = tmp / "test-ota.key"
        pub = tmp / "test-ota.pub"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)],
                       check=True, capture_output=True)
        subprocess.run(["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)],
                       check=True, capture_output=True)
        return priv, pub

    @staticmethod
    def _build_apkg(meta: dict, extra_files: dict = None, priv_key: Path = None,
                    tamper_sig: bool = False, raw_members: list = None) -> bytes:
        import hashlib as _hl
        import tarfile as _tf
        files = {"plugin.json": json.dumps(meta, indent=2).encode("utf-8")}
        for k, v in (extra_files or {}).items():
            files[k] = v if isinstance(v, bytes) else str(v).encode("utf-8")
        manifest_lines = []
        for rel in sorted(files):
            h = _hl.sha256(files[rel]).hexdigest()
            manifest_lines.append(f"{h}  {rel}")
        manifest_bytes = ("\n".join(manifest_lines) + "\n").encode("utf-8")
        files["manifest.sha256"] = manifest_bytes

        if priv_key is not None:
            with tempfile.TemporaryDirectory() as td:
                mp = Path(td) / "manifest.sha256"
                sp = Path(td) / "manifest.sha256.sig"
                mp.write_bytes(manifest_bytes)
                subprocess.run(
                    ["openssl", "pkeyutl", "-sign", "-inkey", str(priv_key),
                     "-rawin", "-in", str(mp), "-out", str(sp)],
                    check=True, capture_output=True,
                )
                sig_bytes = sp.read_bytes()
                if tamper_sig:
                    sig_bytes = bytes([sig_bytes[0] ^ 0xFF]) + sig_bytes[1:]
                files["manifest.sha256.sig"] = sig_bytes
        elif tamper_sig:
            files["manifest.sha256.sig"] = b"forged-signature-bytes"

        buf = io.BytesIO()
        with _tf.open(fileobj=buf, mode="w:gz") as tf:
            for rel, data in files.items():
                ti = _tf.TarInfo(name=rel)
                ti.size = len(data)
                ti.mode = 0o755 if rel.startswith("bin/") else 0o644
                tf.addfile(ti, io.BytesIO(data))
            for ti, data in (raw_members or []):
                tf.addfile(ti, io.BytesIO(data) if data is not None else None)
        return buf.getvalue()

    def test_tier1_manifest_sync_includes_plugins(self):
        manifest_file = REPO_ROOT / "config/includes.chroot/etc/appliance/persist.manifest"
        file_paths = json.loads(manifest_file.read_text(encoding="utf-8"))["tier1_paths"]
        code_paths = persistence_mgr.DEFAULT_MANIFEST["tier1_paths"]
        self.assertEqual(file_paths, code_paths)
        self.assertIn("etc/appliance/plugins.json", file_paths)
        self.assertIn("etc/appliance/plugins", file_paths)

    def test_manifest_validation_and_version_compat(self):
        valid = self.pm.validate_plugin_manifest({
            "id": "demo-ddns",
            "name": {"en": "Demo DDNS", "zh": "演示 DDNS"},
            "version": "1.2.3",
            "api_version": 1,
            "run_mode": "socket-service",
            "entrypoint": "bin/demo-ddns",
            "args": ["--sock=/run/appliance-plugins/demo-ddns/api.sock"],
            "memory_max_mb": 48,
            "run_user": "dynamic",
            "capabilities": ["CAP_NET_BIND_SERVICE"],
            "min_appliance_version": "v4.7.0",
            "firewall_ports": [{"proto": "udp", "port": 5353, "scope": "lan", "comment": "mDNS"}],
            "ui_schema": [
                {"key": "token", "type": "password", "label": "API Token"},
                {"key": "notes", "type": "textarea", "label": "Notes"},
            ],
            "ui_script": "ui/panel.js",
        })
        self.assertEqual(valid["id"], "demo-ddns")
        self.assertEqual(valid["memory_max_mb"], 48)
        # Reject shell metacharacters in args, disallowed capability, bad entrypoint, bad api_version
        for bad in (
            {"id": "demo-ddns", "name": "X", "version": "1.0", "api_version": 2},
            {"id": "demo-ddns", "name": "X", "version": "1.0", "api_version": 1, "run_mode": "service",
             "entrypoint": "bin/x", "args": ["; rm -rf /"]},
            {"id": "demo-ddns", "name": "X", "version": "1.0", "api_version": 1, "run_mode": "service",
             "entrypoint": "bin/x", "capabilities": ["CAP_SYS_ADMIN"]},
            {"id": "demo-ddns", "name": "X", "version": "1.0", "api_version": 1, "run_mode": "service",
             "entrypoint": "etc/x"},
            {"id": "demo-ddns", "name": "X", "version": "1.0", "api_version": 1, "run_user": "root"},
        ):
            with self.assertRaises(ValueError):
                self.pm.validate_plugin_manifest(bad)

        # Version compatibility direction: host v4.7.7 accepts min v4.7.0 and v4.7.7, rejects v5.0.0
        with mock.patch.object(appinfo, "get_raw_version", return_value="v4.7.7"):
            self.pm._check_version_compatibility({"id": "demo-ddns", "min_appliance_version": "v4.7.0"})
            self.pm._check_version_compatibility({"id": "demo-ddns", "min_appliance_version": "v4.7.7"})
            with self.assertRaises(self.pm.PluginVersionIncompatible):
                self.pm._check_version_compatibility({"id": "demo-ddns", "min_appliance_version": "v5.0.0"})

    def test_apkg_fail_closed_ed25519_and_extraction_safety(self):
        priv, pub = self._gen_ed25519_keypair(self.root)
        meta = {
            "id": "demo-svc",
            "name": "Demo Service",
            "version": "1.0.0",
            "api_version": 1,
            "run_mode": "service",
            "entrypoint": "bin/demo",
            "min_appliance_version": "v4.7.0",
        }
        with mock.patch.object(ota_mgr, "OTA_BUILTIN_PUBKEY_PATH", pub), \
             mock.patch.object(ota_mgr, "OTA_PUBKEY_PATH", self.root / "no-override.pem"), \
             mock.patch.object(appinfo, "get_raw_version", return_value="v4.7.7"):
            # 1. Valid signed package succeeds
            signed_pkg = self._build_apkg(meta, {"bin/demo": b"#!/bin/sh\nexit 0\n"}, priv_key=priv)
            res = self.pm.extract_and_verify_apkg(signed_pkg, self.root / "ok-signed")
            self.assertTrue(res["ok"])
            self.assertTrue(res["signature"]["verified"])
            self.assertEqual((self.root / "ok-signed/bin/demo").stat().st_mode & 0o777, 0o755)

            # 2. Unsigned package rejected by default, allowed with allow_unsigned=True
            unsigned_pkg = self._build_apkg(meta, {"bin/demo": b"#!/bin/sh\nexit 0\n"}, priv_key=None)
            with self.assertRaises(ValueError):
                self.pm.extract_and_verify_apkg(unsigned_pkg, self.root / "fail-unsigned", allow_unsigned=False)
            res_u = self.pm.extract_and_verify_apkg(unsigned_pkg, self.root / "ok-unsigned", allow_unsigned=True)
            self.assertFalse(res_u["signature"]["verified"])

            # 3. Corrupted/forged signature ALWAYS rejected even with allow_unsigned=True
            forged_pkg = self._build_apkg(meta, {"bin/demo": b"#!/bin/sh\nexit 0\n"}, priv_key=priv, tamper_sig=True)
            with self.assertRaises(ValueError):
                self.pm.extract_and_verify_apkg(forged_pkg, self.root / "fail-forged", allow_unsigned=True)

            # 4. Path traversal & symlink rejected
            import tarfile as _tf
            bad_ti = _tf.TarInfo(name="../escape.txt")
            bad_ti.size = 3
            bad_pkg = self._build_apkg(meta, {"bin/demo": b"x"}, priv_key=priv, raw_members=[(bad_ti, b"abc")])
            with self.assertRaises(ValueError):
                self.pm.extract_and_verify_apkg(bad_pkg, self.root / "fail-trav", allow_unsigned=True)

            sym_ti = _tf.TarInfo(name="bin/link")
            sym_ti.type = _tf.SYMTYPE
            sym_ti.linkname = "/etc/shadow"
            sym_pkg = self._build_apkg(meta, {"bin/demo": b"x"}, priv_key=priv, raw_members=[(sym_ti, None)])
            with self.assertRaises(ValueError):
                self.pm.extract_and_verify_apkg(sym_pkg, self.root / "fail-sym", allow_unsigned=True)

    def test_render_whitelisted_systemd_unit(self):
        meta = {
            "id": "demo-sock",
            "name": "Demo Socket",
            "version": "1.0.0",
            "api_version": 1,
            "run_mode": "socket-service",
            "entrypoint": "bin/server",
            "args": ["--listen=/run/appliance-plugins/demo-sock/api.sock"],
            "memory_max_mb": 96,
            "run_user": "dynamic",
            "capabilities": ["CAP_NET_BIND_SERVICE"],
        }
        unit = self.pm.render_plugin_systemd_unit(meta, Path("/run/appliance-plugins"))
        self.assertIn("ExecStart=/run/appliance-plugins/demo-sock/bin/server --listen=/run/appliance-plugins/demo-sock/api.sock", unit)
        self.assertIn("NoNewPrivileges=yes", unit)
        self.assertIn("PrivateTmp=yes", unit)
        self.assertIn("ProtectSystem=strict", unit)
        self.assertIn("MemoryMax=96M", unit)
        self.assertIn("LogNamespace=app-plugin-demo-sock", unit)
        self.assertIn("DynamicUser=yes", unit)
        self.assertIn("AmbientCapabilities=CAP_NET_BIND_SERVICE", unit)

    def test_config_crud_optimistic_locking_and_isolated_stdin_bytes(self):
        conf = self.root / "plugins.json"
        conf_dir = self.root / "plugins"
        run_dir = self.root / "run-plugins"
        unit_dir = self.root / "systemd"
        meta = {
            "id": "cfg-only",
            "name": "Config Only",
            "version": "0.1.0",
            "api_version": 1,
            "run_mode": "config-only",
        }
        pkg = self._build_apkg(meta)
        with mock.patch.object(self.pm, "PLUGINS_CONF", conf), \
             mock.patch.object(self.pm, "PLUGINS_CONF_DIR", conf_dir), \
             mock.patch.object(self.pm, "PLUGINS_RUN_DIR", run_dir), \
             mock.patch.object(self.pm, "PLUGINS_UNIT_DIR", unit_dir), \
             mock.patch.object(self.pm, "_should_isolate_plugin_install", return_value=False), \
             mock.patch.object(self.pm, "_sync_firewall", return_value={"ok": True}):
            ins = self.pm.install_plugin_bytes(pkg, allow_unsigned=True, persist_usb=False, enable=True)
            self.assertTrue(ins["ok"])
            g1 = self.pm.get_plugin_config("cfg-only")
            self.assertEqual(g1["config"], {})
            rev1 = g1["revision"]
            # Save with envelope payload + expected_revision (does not leak 'id' into config.json)
            s1 = self.pm.save_plugin_config("cfg-only", {
                "id": "cfg-only",
                "expected_revision": rev1,
                "config": {"token": "abc", "interval": 60},
            })
            self.assertTrue(s1["ok"])
            self.assertNotEqual(s1["revision"], rev1)
            stored = json.loads((conf_dir / "cfg-only/config.json").read_text(encoding="utf-8"))
            self.assertEqual(stored, {"interval": 60, "token": "abc"})
            # Stale revision triggers ConfigRevisionConflict
            with self.assertRaises(persistence_mgr.ConfigRevisionConflict):
                self.pm.save_plugin_config("cfg-only", {"expected_revision": rev1, "config": {"token": "stale"}})

        # Verify _run_isolated_plugin_install uses input=bytes (never io.BytesIO as stdin)
        captured = {}

        def fake_run(cmd, **kwargs):
            captured["cmd"] = cmd
            captured["kwargs"] = kwargs
            return subprocess.CompletedProcess(cmd, 0, stdout=b'{"ok":true,"id":"cfg-only"}', stderr=b"")

        with mock.patch.object(subprocess, "run", side_effect=fake_run):
            out = self.pm._run_isolated_plugin_install({"enable": False}, stdin_bytes=b"pkdata")
        self.assertTrue(out["ok"])
        self.assertEqual(captured["kwargs"].get("input"), b"pkdata")
        self.assertNotIn("stdin", captured["kwargs"])

    def test_unix_socket_reverse_proxy_end_to_end(self):
        import http.server
        import socketserver
        import threading

        conf = self.root / "plugins.json"
        run_dir = self.root / "run-plugins"
        sock_dir = run_dir / "echo-rs"
        sock_dir.mkdir(parents=True)
        sock_path = sock_dir / "api.sock"

        class _UnixServer(socketserver.UnixStreamServer):
            allow_reuse_address = True

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def _reply(self, method):
                ln = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(ln) if ln > 0 else b""
                payload = json.dumps({
                    "method": method,
                    "path": self.path,
                    "plugin_hdr": self.headers.get("X-Appliance-Plugin-Id"),
                    "body": raw.decode("utf-8", errors="replace"),
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_GET(self):
                self._reply("GET")

            def do_POST(self):
                self._reply("POST")

            def do_DELETE(self):
                self._reply("DELETE")

        srv = _UnixServer(str(sock_path), _Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            conf.write_text(json.dumps({
                "schema_version": 1,
                "plugins": {
                    "echo-rs": {
                        "id": "echo-rs",
                        "enabled": True,
                        "meta": {
                            "id": "echo-rs", "name": "Echo", "version": "1.0.0", "api_version": 1,
                            "run_mode": "socket-service", "entrypoint": "bin/echo-rs",
                        },
                    }
                },
            }), encoding="utf-8")
            with mock.patch.object(self.pm, "PLUGINS_CONF", conf), \
                 mock.patch.object(self.pm, "PLUGINS_RUN_DIR", run_dir):
                st, hdrs, body = self.pm.proxy_plugin_unix_request("echo-rs", "POST", "v1/ping", query="a=1", body=b"hello")
                self.assertEqual(st, 200)
                parsed = json.loads(body.decode("utf-8"))
                self.assertEqual(parsed["method"], "POST")
                self.assertEqual(parsed["path"], "/v1/ping?a=1")
                self.assertEqual(parsed["plugin_hdr"], "echo-rs")
                self.assertEqual(parsed["body"], "hello")

                st2, _, body2 = self.pm.proxy_plugin_unix_request("echo-rs", "DELETE", "v1/item/7")
                self.assertEqual(st2, 200)
                self.assertEqual(json.loads(body2.decode("utf-8"))["method"], "DELETE")
        finally:
            srv.shutdown()
            srv.server_close()

        # Missing socket -> FileNotFoundError (maps to 502 in appliance-web)
        sock_path.unlink(missing_ok=True)
        with mock.patch.object(self.pm, "PLUGINS_CONF", conf), \
             mock.patch.object(self.pm, "PLUGINS_RUN_DIR", run_dir):
            with self.assertRaises(FileNotFoundError):
                self.pm.proxy_plugin_unix_request("echo-rs", "GET", "v1/ping")

    def test_firewall_linkage_and_reconcile_reload_ordering(self):
        import fw_nft
        import fw_rules

        conf = self.root / "plugins.json"
        run_dir = self.root / "run-plugins"
        unit_dir = self.root / "systemd"
        (run_dir / "web-tool/bin").mkdir(parents=True)
        (run_dir / "web-tool/bin/srv").write_bytes(b"#!/bin/sh\n")
        conf.write_text(json.dumps({
            "schema_version": 1,
            "plugins": {
                "web-tool": {
                    "id": "web-tool",
                    "enabled": True,
                    "meta": {
                        "id": "web-tool", "name": "Web Tool", "version": "1.0.0", "api_version": 1,
                        "run_mode": "service", "entrypoint": "bin/srv",
                        "firewall_ports": [{"proto": "tcp", "port": 9091, "scope": "lan", "comment": "ui"}],
                    },
                },
                "disabled-tool": {
                    "id": "disabled-tool",
                    "enabled": False,
                    "meta": {
                        "id": "disabled-tool", "name": "Disabled", "version": "1.0.0", "api_version": 1,
                        "run_mode": "config-only",
                        "firewall_ports": [{"proto": "tcp", "port": 9999, "scope": "any"}],
                    },
                },
            },
        }), encoding="utf-8")

        with mock.patch.object(self.pm, "PLUGINS_CONF", conf), \
             mock.patch.object(self.pm, "PLUGINS_RUN_DIR", run_dir), \
             mock.patch.object(self.pm, "PLUGINS_UNIT_DIR", unit_dir):
            linked = fw_rules.build_plugin_linked_rules(fw_rules.default_fw_config())
            self.assertEqual(len(linked), 2)
            self.assertIn("tcp dport 9091", linked[0]["nft"])
            self.assertIn("plugin:web-tool:tcp:9091", linked[0]["nft"])
            self.assertIn("ip6 saddr fe80::/10 tcp dport 9091", linked[1]["nft"])
            rendered = fw_nft.render_nftables_conf(fw_rules.default_fw_config())
            self.assertIn("counter plugin_fw {}", rendered)
            self.assertIn("tcp dport 9091", rendered)
            self.assertNotIn("9999", rendered)

            # Verify reconcile_enabled_plugins runs daemon-reload BEFORE start
            calls = []

            def fake_sc(args, timeout=20):
                calls.append(list(args))
                if args[0] == "is-active":
                    return subprocess.CompletedProcess(args, 3, "", "")
                return subprocess.CompletedProcess(args, 0, "", "")

            with mock.patch.object(self.pm, "_systemctl", side_effect=fake_sc), \
                 mock.patch.object(self.pm, "_sync_firewall", return_value={"ok": True}):
                rec = self.pm.reconcile_enabled_plugins()
            self.assertEqual(rec["started"], ["web-tool"])
            reload_idx = next(i for i, c in enumerate(calls) if c == ["daemon-reload"])
            start_idx = next(i for i, c in enumerate(calls) if c[0] == "start")
            self.assertLess(reload_idx, start_idx, "daemon-reload must happen before systemctl start")

    def test_appliance_web_plugin_routes_wired(self):
        src = (SBIN_DIR / "appliance-web").read_text(encoding="utf-8")
        for tok in (
            "/api/plugins/overview",
            "/api/plugins/catalog",
            "/api/plugins/config",
            "/api/plugins/settings",
            "/api/plugins/install-url",
            "/api/plugins/upload",
            "/api/plugins/action",
            "/api/plugins/uninstall",
            "/static/plugins/",
            "def _proxy_plugin_request(",
            "def _serve_plugin_asset(",
            "def do_DELETE(",
        ):
            self.assertIn(tok, src, f"appliance-web missing {tok}")


class TestV5PluginFrameworkFrontendAndTooling(unittest.TestCase):
    """v5 P2: window.ApplianceSDK, tab-plugins.js UI, i18n parity, build-plugin-pkg.sh & hello-ddns end-to-end."""

    WEB_SHARE = REPO_ROOT / "config/includes.chroot/usr/local/share/appliance-web"

    def test_appliance_sdk_and_tab_plugins_wiring(self):
        core = (self.WEB_SHARE / "js/core.js").read_text(encoding="utf-8")
        tab_plug = (self.WEB_SHARE / "js/tab-plugins.js").read_text(encoding="utf-8")
        tab_ov = (self.WEB_SHARE / "js/tab-overview.js").read_text(encoding="utf-8")
        html = (self.WEB_SHARE / "index.html").read_text(encoding="utf-8")
        i18n_src = (self.WEB_SHARE / "i18n.js").read_text(encoding="utf-8")

        # 1. ApplianceSDK in core.js + navKeyMap + activeSub
        for tok in ("window.ApplianceSDK = Object.freeze(", "registerActions(map)",
                    "registerPlugin(pluginId, lifecycle)", "getPlugin(pluginId)",
                    'plugins: "plug-installed"', 'plugins: "nav_plugins"',
                    '"modalPluginConfig"'):
            self.assertIn(tok, core, f"core.js missing {tok}")

        # 2. tab-plugins.js zero inline on*= handlers + key components
        self.assertIsNone(re.search(r"\bon[a-z]+\s*=", tab_plug),
                          "tab-plugins.js must not embed inline on*= handlers")
        for tok in ("const SchemaFormRenderer", "renderPluginSchemaForm", "collectPluginSchemaForm",
                    "async function mountPluginCustomUi(", "loadPluginsInstalledTab",
                    "loadPluginsStoreTab", "window.ApplianceSDK.registerActions({",
                    "REVISION_CONFLICT"):
            self.assertIn(tok, tab_plug, f"tab-plugins.js missing {tok}")

        # 3. index.html & tab-overview.js wiring
        for tok in ('data-tab="plugins"', 'data-sheet-tab="plugins"', 'id="tab-plugins"',
                    'data-sub="plug-installed"', 'data-sub="plug-store"',
                    'id="modalPluginConfig"', '<script src="/static/js/tab-plugins.js"></script>'):
            self.assertIn(tok, html, f"index.html missing {tok}")
        self.assertIn('plugins: ["plug-installed", "plug-store"]', tab_ov)
        self.assertIn('else if (subId === "plug-installed") loadPluginsInstalledTab();', tab_ov)
        self.assertIn('else if (subId === "plug-store") loadPluginsStoreTab();', tab_ov)
        self.assertIn('p === "etc/appliance/plugins.json" || p.startsWith("etc/appliance/plugins/")', tab_ov)
        # All plugin mutating actions refresh topbar unsaved indicator
        self.assertGreaterEqual(tab_plug.count("refreshOverview()"), 7)
        # Store Save Settings button lives inside .card-head (top-right, not inline with labeled inputs)
        store_head_start = html.index('<div id="sub-plug-store" class="hidden">')
        store_head_end = html.index('</div>', html.index('<div class="card-head">', store_head_start) + 20)
        store_head_block = html[store_head_start:store_head_end + 300]
        self.assertIn('id="btnPlugStoreSave"', store_head_block)

        # 4. EN/ZH i18n symmetry
        m_zh = re.search(r"\bzh\s*:\s*\{", i18n_src)
        m_en = re.search(r"\ben\s*:\s*\{", i18n_src)
        self.assertTrue(m_zh and m_en)
        a, b = sorted([m_zh.start(), m_en.start()])
        key_re = re.compile(r"^\s*[\"']?([A-Za-z0-9_]+)[\"']?\s*:", re.M)
        k1 = set(key_re.findall(i18n_src[a:b])) - {"en", "zh"}
        k2 = set(key_re.findall(i18n_src[b:])) - {"en", "zh"}
        self.assertEqual(k1 ^ k2, set(), f"i18n EN/ZH mismatch: {k1 ^ k2}")
        for k in ("nav_plugins", "sub_plug_installed", "sub_plug_store", "plug_installed_title",
                  "plug_upload_btn", "plug_cfg_save", "plug_store_title", "plug_install_btn"):
            self.assertIn(k, k1, f"i18n missing {k}")

    def test_node_vm_exposes_appliance_sdk_and_plugin_registry(self):
        import shutil
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        smoke = _M5B_VM_SMOKE_JS.replace(
            'console.log("SMOKE OK");',
            '''
if (!ctx.window.ApplianceSDK) throw new Error("window.ApplianceSDK missing");
for (const k of ["api", "esc", "confirmAction", "promptAction", "showToast", "Pollers", "SearchSelect", "registerActions", "registerPlugin", "getPlugin", "t"]) {
  if (!(k in ctx.window.ApplianceSDK)) throw new Error("ApplianceSDK missing " + k);
}
if (!ctx.window.ApplianceSDK.registerPlugin("demo-p", { mount() {}, unmount() {} })) throw new Error("registerPlugin failed");
const reg = ctx.window.ApplianceSDK.getPlugin("demo-p");
if (!reg || typeof reg.mount !== "function" || typeof reg.unmount !== "function") throw new Error("getPlugin failed");
console.log("SMOKE OK");
''',
        )
        proc = subprocess.run([node, "-e", smoke, str(self.WEB_SHARE)],
                              capture_output=True, timeout=180)
        out = (proc.stdout + proc.stderr).decode("utf-8", "replace")
        self.assertEqual(proc.returncode, 0, f"ApplianceSDK vm smoke failed:\n{out}")
        self.assertIn("SMOKE OK", out)

    def test_build_plugin_pkg_end_to_end_with_hello_ddns(self):
        import plugin_mgr
        tool = REPO_ROOT / "tools/build-plugin-pkg.sh"
        example = REPO_ROOT / "examples/plugins/hello-ddns"
        self.assertTrue(tool.is_file())
        self.assertTrue(os.access(tool, os.X_OK), "tools/build-plugin-pkg.sh must be +x")
        self.assertTrue((example / "plugin.json").is_file())

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            out_dir = root / "dist"
            # 1. Fail-Closed without OTA_SIGNING_KEY or ALLOW_UNSIGNED_PLUGIN=1
            env_clean = {k: v for k, v in os.environ.items()
                         if k not in ("OTA_SIGNING_KEY", "ALLOW_UNSIGNED_PLUGIN")}
            r_fail = subprocess.run(
                ["bash", str(tool), str(example), str(out_dir)],
                env=env_clean, capture_output=True, text=True, timeout=60,
            )
            self.assertNotEqual(r_fail.returncode, 0, "packager must fail closed without key")

            # 2. Signed build with fresh Ed25519 keypair -> verify directly via plugin_mgr
            priv = root / "ed25519.key"
            pub = root / "ed25519.pub"
            subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)],
                           check=True, capture_output=True)
            subprocess.run(["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)],
                           check=True, capture_output=True)

            env_signed = dict(env_clean)
            env_signed["OTA_SIGNING_KEY"] = str(priv)
            r_ok = subprocess.run(
                ["bash", str(tool), str(example), str(out_dir)],
                env=env_signed, capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(r_ok.returncode, 0, f"build-plugin-pkg.sh failed:\n{r_ok.stderr}\n{r_ok.stdout}")
            apkg = out_dir / "hello-ddns-1.0.0-amd64.apkg"
            sha_file = out_dir / "hello-ddns-1.0.0-amd64.apkg.sha256"
            self.assertTrue(apkg.is_file())
            self.assertTrue(sha_file.is_file())

            with mock.patch.object(ota_mgr, "OTA_BUILTIN_PUBKEY_PATH", pub), \
                 mock.patch.object(ota_mgr, "OTA_PUBKEY_PATH", root / "no-override.pem"), \
                 mock.patch.object(appinfo, "get_raw_version", return_value="v4.7.7"):
                res = plugin_mgr.extract_and_verify_apkg(apkg.read_bytes(), root / "extracted", allow_unsigned=False)
            self.assertTrue(res["ok"])
            self.assertTrue(res["signature"]["verified"])
            self.assertEqual(res["meta"]["id"], "hello-ddns")
            self.assertEqual(len(res["meta"]["ui_schema"]), 6)


class TestGitHubActionsWorkflows(unittest.TestCase):
    """Validate GitHub Actions CI & automated unified firmware build workflows."""

    def test_workflows_and_container_build_script(self):
        ci_yml = REPO_ROOT / ".github/workflows/ci.yml"
        build_yml = REPO_ROOT / ".github/workflows/build-image.yml"
        build_sh = REPO_ROOT / "tools/ci-build-in-container.sh"

        for p in (ci_yml, build_yml, build_sh):
            self.assertTrue(p.is_file(), f"Missing CI file: {p}")
            raw = p.read_bytes()
            self.assertNotIn(b"\r", raw, f"CRLF found in {p}")

        self.assertTrue(os.access(build_sh, os.X_OK), "tools/ci-build-in-container.sh must be +x")
        r_sh = subprocess.run(["bash", "-n", str(build_sh)], capture_output=True, text=True)
        self.assertEqual(r_sh.returncode, 0, f"bash -n failed on ci-build-in-container.sh: {r_sh.stderr}")

        ci_txt = ci_yml.read_text(encoding="utf-8")
        self.assertIn("debian:trixie", ci_txt)
        self.assertIn("bash tools/verify-release.sh --pre-build", ci_txt)

        bld_txt = build_yml.read_text(encoding="utf-8")
        for tok in (
            "secrets.OTA_SIGNING_KEY",
            "ota-pubkey.pem",
            "debian:trixie",
            "/work/tools/ci-build-in-container.sh",
            "shred -u",
            "actions/upload-artifact@v4",
            "gh release",
            "Formal release builds are Fail-Closed",
        ):
            self.assertIn(tok, bld_txt, f"build-image.yml missing {tok}")
        # Never interpolate secrets directly inside bash command lines
        self.assertNotIn('echo "${{ secrets.', bld_txt)

        sh_txt = build_sh.read_text(encoding="utf-8")
        for tok in ("lb clean --purge", "lb config", "lb build", "tools/build-disk-image.sh", "bash tools/verify-release.sh", "umount -lf"):
            self.assertIn(tok, sh_txt, f"ci-build-in-container.sh missing {tok}")


class TestAptMirrorManager(unittest.TestCase):
    """Runtime APT mirror presets + custom URL switching in System Maintenance (Tier 1 persisted)."""

    def test_presets_custom_validation_and_atomic_write(self):
        import apt_mirror_mgr
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            conf = root / "apt-mirror.json"
            src_list = root / "sources.list"
            src_dir = root / "sources.list.d"
            src_dir.mkdir()
            deb822 = src_dir / "debian.sources"
            deb822.write_text("Types: deb\nURIs: http://deb.debian.org/debian\n", encoding="utf-8")
            with mock.patch.object(apt_mirror_mgr, "APT_MIRROR_CONF", conf), \
                 mock.patch.object(apt_mirror_mgr, "APT_SOURCES_LIST", src_list), \
                 mock.patch.object(apt_mirror_mgr, "APT_SOURCES_DIR", src_dir):
                # Default is Debian official
                st0 = apt_mirror_mgr.get_apt_mirror_status()
                self.assertEqual(st0["current"]["preset"], "debian-official")
                self.assertIn("deb.debian.org/debian", st0["sources_preview"])

                # Switch to built-in China preset (tuna)
                res_tuna = apt_mirror_mgr.apply_apt_mirror({"preset": "tuna"})
                self.assertTrue(res_tuna["ok"])
                self.assertEqual(res_tuna["current"]["preset"], "tuna")
                self.assertIn("https://mirrors.tuna.tsinghua.edu.cn/debian trixie", src_list.read_text(encoding="utf-8"))
                self.assertFalse(deb822.exists(), "conflicting debian.sources must be removed")

                # Switch to custom URL (security URL auto-derived for /debian suffix)
                res_custom = apt_mirror_mgr.apply_apt_mirror({
                    "preset": "custom",
                    "mirror_url": "https://mirror.corp.local/debian",
                })
                self.assertEqual(res_custom["current"]["security_url"], "https://mirror.corp.local/debian-security")
                self.assertIn("deb https://mirror.corp.local/debian trixie", src_list.read_text(encoding="utf-8"))

                # Reject injection / invalid schemes
                for bad in (
                    {"preset": "custom", "mirror_url": "ftp://bad.example/debian"},
                    {"preset": "custom", "mirror_url": "https://bad.example/debian\ndeb http://evil/"},
                    {"preset": "custom", "mirror_url": "https://bad.example/debian ; rm -rf /"},
                    {"preset": "nonexistent"},
                ):
                    with self.assertRaises(ValueError):
                        apt_mirror_mgr.apply_apt_mirror(bad)

    def test_apt_mirror_ui_manifest_and_routes_wired(self):
        manifest = json.loads((REPO_ROOT / "config/includes.chroot/etc/appliance/persist.manifest").read_text(encoding="utf-8"))
        self.assertIn("etc/appliance/apt-mirror.json", manifest["tier1_paths"])
        self.assertIn("etc/apt/sources.list", manifest["tier1_paths"])
        self.assertEqual(manifest, persistence_mgr.DEFAULT_MANIFEST)

        web_src = (SBIN_DIR / "appliance-web").read_text(encoding="utf-8")
        self.assertIn('"/api/system/apt-mirror"', web_src)

        share = REPO_ROOT / "config/includes.chroot/usr/local/share/appliance-web"
        html = (share / "index.html").read_text(encoding="utf-8")
        maint_start = html.index('<div id="sub-sys-maint" class="hidden">')
        ota_start = html.index('<div id="sub-sys-ota" class="hidden">')
        self.assertIn('id="aptMirrorCard"', html[maint_start:ota_start])
        js = (share / "js/tab-system.js").read_text(encoding="utf-8")
        self.assertIn("loadAptMirror()", js)
        self.assertIn("saveAptMirror", js)
        i18n_src = (share / "i18n.js").read_text(encoding="utf-8")
        for k in ("apt_mirror_title", "apt_mirror_save", "apt_mirror_preset_lbl", "apt_mirror_custom"):
            self.assertEqual(i18n_src.count(k + ":"), 2, f"i18n EN/ZH parity broken for {k}")


if __name__ == "__main__":
    unittest.main()
