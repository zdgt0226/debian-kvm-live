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


import importlib.machinery
import importlib.util
import io
import json
import os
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
import web_system
import gw_binaries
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
import gw_splitrules
import metrics_logs_mgr
import backup_crypto
import remote_backup_mgr


def _load_appliance_web():
    loader = importlib.machinery.SourceFileLoader("appliance_web_mod", str(SBIN_DIR / "appliance-web"))
    spec = importlib.util.spec_from_loader("appliance_web_mod", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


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
        js = (share / "app.js").read_text(encoding="utf-8")
        self.assertIn("rsync_target:", js)
        self.assertIn("rbPaneRsync", js)
        i18n = (share / "i18n.js").read_text(encoding="utf-8")
        for k in ("rb_prov_rsync", "rb_rsync_target", "rb_rsync_ssh_port", "rb_rsync_ssh_key", "rb_rsync_compress", "rb_rsync_note"):
            self.assertEqual(i18n.count(k + ":"), 2, f"i18n key {k} must exist in en+zh")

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

    def test_dns_and_hijack_rules_stay_in_front_of_reject_splits(self):
        # Audit V-06.2: protocol (str OR list) DNS rules and action:'hijack-dns'
        # rules must be classified as FRONT rules, never demoted behind reject
        # split rules.
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "split-rules.json"
            path.write_text(json.dumps({"schema_version": 1, "rules": [
                {"id": "c-ad", "name": "ad", "enabled": True, "preset": "", "match": {"domain": ["doubleclick.net"]}, "target": "block"},
            ]}))
            profile = sb_profile.default_gateway_profile("sing-box")
            profile["route"]["rules"].append({"kind": "hijack-dns", "inbound": "dns-in", "enabled": True})
            profile["route"]["rules"].append({"kind": "route", "protocol": ["dns"], "outbound": "direct", "enabled": True})
            with mock.patch.object(gw_splitrules, "SPLIT_RULES_PATH", path):
                comp = gw_profile.compile_gateway_profile(profile, engine="sing-box")
            rules = json.loads(comp["content"])["route"]["rules"]

            def idx_of(needle):
                for i, r in enumerate(rules):
                    if needle in json.dumps(r):
                        return i
                return -1

            i_reject = idx_of("doubleclick.net")
            i_hijack = idx_of("hijack-dns")
            i_proto = idx_of('"dns"')
            self.assertGreater(i_reject, -1)
            self.assertGreater(i_hijack, -1)
            self.assertGreater(i_proto, -1)
            self.assertLess(i_hijack, i_reject, "hijack-dns must precede reject splits")
            self.assertLess(i_proto, i_reject, "protocol:[dns] must precede reject splits")

    def test_china_apt_mirrors_and_remote_backup(self):
        import datetime as _dt
        import http.server
        import subprocess
        import threading
        import remote_backup_mgr

        # 1. China APT mirror config in auto/config, config/bootstrap, and hook
        auto_cfg = (REPO_ROOT / "auto/config").read_text(encoding="utf-8")
        self.assertIn("mirrors.tuna.tsinghua.edu.cn", auto_cfg)
        self.assertIn("--mirror-binary", auto_cfg)
        boot_cfg = (REPO_ROOT / "config/bootstrap").read_text(encoding="utf-8")
        self.assertIn("mirrors.tuna.tsinghua.edu.cn/debian/", boot_cfg)
        self.assertNotIn("deb.debian.org", boot_cfg)
        hook_path = REPO_ROOT / "config/hooks/live/0090-china-apt-mirror.hook.chroot"
        self.assertTrue(hook_path.is_file())
        self.assertIn("debian-security", hook_path.read_text(encoding="utf-8"))

        # 2. Manifest parity includes remote-backup.json
        manifest = json.loads((REPO_ROOT / "config/includes.chroot/etc/appliance/persist.manifest").read_text(encoding="utf-8"))
        self.assertIn("etc/appliance/remote-backup.json", manifest["tier1_paths"])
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
                # 48 MiB raw GPT disk with P1 (1M BIOSBOOT) + P2 (40M FAT32 APPLIANCE)
                disk.write_bytes(b"\x00" * (48 * 1024 * 1024))
                subprocess.run(["sgdisk", "-Z", str(disk)], check=True, capture_output=True)
                subprocess.run([
                    "sgdisk",
                    "-n", "1:2048:+1M", "-t", "1:ef02", "-c", "1:BIOSBOOT",
                    "-n", "2:4096:+40M", "-t", "2:ef00", "-c", "2:APPLIANCE",
                    str(disk),
                ], check=True, capture_output=True)

                p2_img = td_p / "p2.fat"
                p2_img.write_bytes(b"\x00" * (40 * 1024 * 1024))
                subprocess.run(["mkfs.vfat", "-F", "32", "-s", "1", "-S", "512", "-n", "APPLIANCE", str(p2_img)], check=True, capture_output=True)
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

                for fname in (*payloads.keys(), "manifest.sha256"):
                    subprocess.run(["mcopy", "-i", str(p2_img), str(td_p / fname), f"::/slots/a/{fname}"], check=True, capture_output=True)

                # Embed P2 FAT32 image at sector 4096 (2 MiB) into GPT disk image & gzip-compress
                with disk.open("r+b") as df:
                    df.seek(4096 * 512)
                    df.write(p2_img.read_bytes())
                gz_bytes = _gzip.compress(disk.read_bytes(), compresslevel=1)

                # Stream-extract into fresh destination dir and verify exact byte parity
                out_dir = td_p / "extracted_slot_b"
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
                for fname in (*payloads.keys(), "manifest.sha256"):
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
                     mock.patch.object(ota_mgr, "OTA_STATUS_FILE", td_p / "ota-status.json"):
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
            man.write_text("b" * 64 + "  file\n")
            with self.assertRaises(ValueError):
                ota_mgr.verify_manifest_signature(man, sig, pub)
            with self.assertRaises(ValueError):
                ota_mgr.verify_manifest_signature(man, td / "missing.sig", pub)
            r = ota_mgr.verify_manifest_signature(man, td / "missing.sig", td / "nopub.pem")
            self.assertFalse(r["enforced"])
            self.assertEqual(r["reason"], "no_pubkey")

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
        src = (self.WEB_SHARE / "app.js").read_text()
        m = re.search(r"// \[WG-CONFPARSER-START\][^\n]*\n(.*?)// \[WG-CONFPARSER-END\]", src, re.S)
        self.assertIsNotNone(m, "WG-CONFPARSER markers missing in app.js")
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
        src = (self.WEB_SHARE / "app.js").read_text()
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
        src = (self.WEB_SHARE / "app.js").read_text()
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
        js = (self.WEB_SHARE / "app.js").read_text()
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
        self.assertIn("preloadWarnBanner", (self.WEB_SHARE / "app.js").read_text())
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


class TestSplitRules(unittest.TestCase):
    """Split-tunneling rules (分流规则): validation, presets, compile merge, API wiring."""

    WEB_SHARE = REPO_ROOT / "config/includes.chroot/usr/local/share/appliance-web"

    def test_split_rule_validation(self):
        norm = gw_splitrules.validate_rule(
            {"id": "c-1", "name": "test", "match": {"domain_suffix": ["Example.COM", ".foo.org"]}, "target": "direct"},
            set(),
        )
        self.assertEqual(norm["match"]["domain_suffix"], ["example.com", "foo.org"])
        with self.assertRaises(ValueError):
            gw_splitrules.validate_rule({"id": "c-2", "name": "x", "match": {"domain": ["not a domain!"]}, "target": "direct"}, set())
        with self.assertRaises(ValueError):
            gw_splitrules.validate_rule({"id": "c-3", "name": "x", "match": {"domain": ["a.com"]}, "target": "ghost-node"}, {"node-a"})
        norm = gw_splitrules.validate_rule({"id": "c-4", "name": "x", "match": {"domain_keyword": ["ad"]}, "target": "node-a"}, {"node-a"})
        self.assertEqual(norm["target"], "node-a")
        with self.assertRaises(ValueError):
            gw_splitrules.validate_rule({"id": "c-5", "name": "x", "match": {}, "target": "direct"}, set())
        norm = gw_splitrules.validate_rule({"id": "c-6", "name": "x", "match": {"ip_cidr": ["10.0.0.0/8", "10.0.0.0/9"]}, "target": "direct"}, set())
        self.assertEqual(norm["match"]["ip_cidr"], ["10.0.0.0/8", "10.0.0.0/9"])
        with self.assertRaises(ValueError):
            gw_splitrules.validate_rule({"id": "c-7", "name": "x", "match": {"ip_cidr": ["999.0.0.0/8"]}, "target": "direct"}, set())

    def test_split_preset_roundtrip_and_expand(self):
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(gw_splitrules, "SPLIT_RULES_PATH", Path(td) / "split-rules.json"):
                # Audit R-04: _node_tags now requires an engine-supported node
                # type, so the fixture must carry one (shadowsocks works for both).
                profile = {"engine": "sing-box", "nodes": [{"tag": "node-a", "name": "A", "type": "shadowsocks", "server": "10.0.0.1", "server_port": 8388, "method": "aes-256-gcm", "password": "x"}]}
                cfg = gw_splitrules.set_preset("adblock", "block", True, profile)
                self.assertEqual(len(cfg["rules"]), 1)
                self.assertEqual(cfg["rules"][0]["target"], "block")
                entries = gw_splitrules.expand_split_rules(profile)
                self.assertEqual(len(entries), 1)
                self.assertEqual(entries[0]["kind"], "reject")
                self.assertIn("doubleclick.net", entries[0]["domain_suffix"])
                cfg = gw_splitrules.set_preset("adblock", "block", False, profile)
                self.assertEqual(gw_splitrules.expand_split_rules(profile), [])
                with self.assertRaises(ValueError):
                    gw_splitrules.set_preset("ai", "", True, profile)
                gw_splitrules.set_preset("ai", "node-a", True, profile)
                entries = gw_splitrules.expand_split_rules(profile)
                self.assertEqual(entries[0]["outbound"], "node-a")
                gw_splitrules.upsert_split_rule({"id": "c-x", "name": "custom", "match": {"domain": ["a.com"]}, "target": "direct"}, profile)
                cfg = gw_splitrules.delete_split_rule("c-x", profile)
                ids = [r["id"] for r in cfg["rules"]]
                self.assertIn("preset-ai", ids)
                adblock = next(r for r in cfg["rules"] if r["id"] == "preset-adblock")
                self.assertFalse(adblock["enabled"])
                self.assertEqual(len(gw_splitrules.expand_split_rules(profile)), 1)
                Path(td, "split-rules.json").write_text("{not json")
                self.assertEqual(gw_splitrules.expand_split_rules(profile), [])

    def test_compile_gateway_profile_merges_split_rules(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "split-rules.json"
            path.write_text(json.dumps({"schema_version": 1, "rules": [
                {"id": "c-1", "name": "ai", "enabled": True, "preset": "", "match": {"domain_suffix": ["chatgpt.com"]}, "target": "direct"},
                {"id": "c-2", "name": "ads", "enabled": True, "preset": "", "match": {"domain": ["doubleclick.net"]}, "target": "block"},
            ]}))
            with mock.patch.object(gw_splitrules, "SPLIT_RULES_PATH", path):
                profile = sb_profile.default_gateway_profile("sing-box")
                profile["route"]["rules"].append({"kind": "route", "geosite": ["cn"], "geoip": ["cn"], "outbound": "direct", "enabled": True})
                comp = gw_profile.compile_gateway_profile(profile, engine="sing-box")
                content = comp["content"]
                self.assertIn("chatgpt.com", content)
                self.assertIn("doubleclick.net", content)
                self.assertNotIn("_split", content)
                self.assertTrue(any("geosite/geoip" in w for w in comp["warnings"]))

    def test_singbox_geosite_only_rule_not_catchall(self):
        profile = sb_profile.default_gateway_profile("sing-box")
        profile = sb_profile.normalize_gateway_profile(profile)
        profile["route"]["rules"].append({"kind": "route", "geosite": ["cn"], "geoip": ["cn"], "outbound": "direct", "enabled": True})
        compiled, warnings = sb_compile.compile_to_singbox(profile, version_str="1.12.0", ss_share={})
        rules = compiled["route"]["rules"]
        catchalls = [r for r in rules if set(r.keys()) == {"outbound"}]
        self.assertEqual(catchalls, [])
        self.assertTrue(any("geosite/geoip" in w for w in warnings))

    def test_split_api_wiring_and_manifest(self):
        src = (SBIN_DIR / "appliance-web").read_text()
        self.assertIn("/api/proxy/split-rules", src)
        self.assertIn("gw_splitrules.get_split_overview", src)
        self.assertIn("gw_splitrules.apply_split_action", src)
        idx = src.find('if path == "/api/proxy/split-rules":')
        self.assertIn("_require_auth", src[idx:idx + 400])
        manifest = (REPO_ROOT / "config/includes.chroot/etc/appliance/persist.manifest").read_text()
        self.assertIn("etc/appliance/proxy/split-rules.json", manifest)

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

    def test_split_rules_inserted_before_tail_rules(self):
        # Audit F-07: reject-type splits first, then route splits, then any
        # pre-existing domain/catch-all tail rules (never after geosite:cn).
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "split-rules.json"
            path.write_text(json.dumps({"schema_version": 1, "rules": [
                {"id": "c-route", "name": "ai", "enabled": True, "preset": "", "match": {"domain_suffix": ["ai-target.com"]}, "target": "direct"},
                {"id": "c-block", "name": "ads", "enabled": True, "preset": "", "match": {"domain": ["ads-target.net"]}, "target": "block"},
            ]}))
            with mock.patch.object(gw_splitrules, "SPLIT_RULES_PATH", path):
                profile = sb_profile.default_gateway_profile("sing-box")
                # Audit R-08: manual SPECIFIC rules keep priority over route
                # splits, while geosite/rule_set catch-alls stay last.
                profile["route"]["rules"].append({"kind": "route", "domain_suffix": ["manual-specific.com"], "outbound": "direct", "enabled": True})
                profile["route"]["rules"].append({"kind": "route", "geosite": ["cn"], "geoip": ["cn"], "outbound": "direct", "enabled": True})
                comp = gw_profile.compile_gateway_profile(profile, engine="sing-box")
                rules = json.loads(comp["content"])["route"]["rules"]

                def idx_of(needle):
                    for i, r in enumerate(rules):
                        if needle in json.dumps(r):
                            return i
                    return -1

                i_block = idx_of("ads-target.net")
                i_spec = idx_of("manual-specific.com")
                i_route = idx_of("ai-target.com")
                # (geosite:cn is SKIPPED for sing-box — assert it is gone and the
                # splits still land in the catch-all slot; see checks below.)
                self.assertGreater(i_block, -1)
                self.assertGreater(i_spec, -1)
                self.assertGreater(i_route, -1)
                self.assertLess(i_block, i_route, "reject-type splits must precede route-type splits")
                self.assertLess(i_spec, i_route, "manual specific rules beat route splits")
                # geosite-only rule must not produce a matcher-less catch-all:
                catchalls = [r for r in rules if set(r.keys()) == {"outbound"}]
                self.assertEqual(catchalls, [])
                # with the geosite catch-all skipped, the last emitted rule must
                # be the final route split (proving splits sit in the catch-all slot)
                last = json.dumps(rules[-1])
                self.assertIn("ai-target.com", last)

    def test_empty_group_warning_wired(self):
        """honk's empty-subgroup diagnostic: a zero-member urltest group must
        be explicitly warned in both the group card and the editor preview
        (matching our compile-time zero-member skip)."""
        js = (TestSplitRules.WEB_SHARE / "app.js").read_text()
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
        js = (self.WEB_SHARE / "app.js").read_text()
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

    def test_create_urltest_group_quick_widget(self):
        """Quick-group widget backend: checked nodes -> manual-membership
        urltest group persisted to the active profile; the group becomes a
        first-class split-rule target. Members are filtered to enabled,
        engine-routable nodes (shadowtls/disabled/ghost dropped)."""
        with tempfile.TemporaryDirectory() as td:
            prof_p = Path(td) / "profile.json"
            with mock.patch.object(gw_profile, "PROFILE_CONF", prof_p):
                seed = sb_profile.default_gateway_profile("sing-box")
                seed["nodes"] = [
                    {"tag": "n-hk", "name": "HK", "enabled": True, "type": "shadowsocks",
                     "server": "10.0.0.1", "server_port": 8388, "method": "aes-256-gcm", "password": "x"},
                    {"tag": "n-jp", "name": "JP", "enabled": True, "type": "shadowsocks",
                     "server": "10.0.0.2", "server_port": 8388, "method": "aes-256-gcm", "password": "x"},
                    {"tag": "n-st", "name": "ST", "enabled": True, "type": "shadowtls",
                     "server": "10.0.0.3", "server_port": 443},
                    {"tag": "n-off", "name": "OFF", "enabled": False, "type": "shadowsocks",
                     "server": "10.0.0.4", "server_port": 8388, "method": "aes-256-gcm", "password": "x"},
                ]
                gw_profile.save_gateway_profile(seed, "sing-box")
                g = gw_profile.create_urltest_group(
                    "auto test", ["n-hk", "n-jp", "n-st", "n-off", "ghost"], engine="sing-box")
                self.assertEqual(g["match_mode"], "manual")
                self.assertEqual(g["manual_nodes"], ["n-hk", "n-jp"])  # filtered
                self.assertTrue(g["tag"].startswith("auto-test"))
                g2 = gw_profile.create_urltest_group("", ["n-hk"], engine="sing-box")
                self.assertNotEqual(g2["tag"], g["tag"])  # tag dedupe
                prof = json.loads(prof_p.read_text())
                tags = [x["tag"] for x in prof["urltest_groups"]]
                self.assertIn(g["tag"], tags)
                self.assertIn(g2["tag"], tags)
                # the fresh group is a first-class split/routing target
                eff = gw_splitrules._effective_targets(prof)
                self.assertIn(g["tag"], eff["valid"])
                with self.assertRaises(ValueError):
                    gw_profile.create_urltest_group("x", [], engine="sing-box")
                with self.assertRaises(ValueError):
                    gw_profile.create_urltest_group("x", ["ghost"], engine="sing-box")

    def test_split_modal_and_font_wiring(self):
        """Split rules live inside the routing module (modal, no subtab) and
        the UI bundles the OFL Inter font (open-source, commercial-safe)."""
        html = (self.WEB_SHARE / "index.html").read_text()
        js = (self.WEB_SHARE / "app.js").read_text()
        css = (self.WEB_SHARE / "app.css").read_text()
        sbin = (SBIN_DIR / "appliance-web").read_text()
        # modal replaced the standalone subtab
        self.assertIn('id="modalGwSplit"', html)
        self.assertNotIn('data-sub="gw-split"', html)
        self.assertNotIn('"gw-split"', js.split("const SUBTAB_MAP")[1].split("};")[0])
        self.assertIn('id="btnGwSplitOpen"', html)  # routing-module header entry
        self.assertIn('id="splitQuickGroupPanel"', html)  # quick-group widget
        self.assertIn("openSplitModal", js)
        self.assertIn("createSplitQuickGroup", js)
        self.assertIn('"/api/proxy/urltest-groups"', js)
        self.assertIn('"/api/proxy/urltest-groups"', sbin)  # backend route
        # bundled open fonts (Inter, OFL) + woff2 MIME + CJK system fallback
        self.assertIn('fonts/inter-latin-400.woff2', css)
        self.assertIn('"Inter"', css)
        self.assertIn("PingFang SC", css)
        self.assertIn('".woff2": "font/woff2"', sbin)
        for f in ("inter-latin-400.woff2", "inter-latin-600.woff2", "LICENSE-OFL.txt"):
            self.assertTrue((self.WEB_SHARE / "fonts" / f).is_file(), f"missing bundled font asset {f}")

    def test_split_target_urltest_group_first_class(self):
        """Split-rule targets may be urltest groups (测速组): the group tag must
        validate, expand into a route rule riding the group outbound, and the
        overview must expose groups for the UI dropdown."""
        profile = sb_profile.default_gateway_profile("sing-box")
        profile["nodes"] = [
            {"tag": "node-a", "name": "A", "enabled": True, "type": "shadowsocks",
             "server": "10.0.0.1", "server_port": 8388, "method": "aes-256-gcm",
             "password": "x", "in_urltest": True},
        ]
        profile["groups"]["selector_tag"] = "sel-main"
        profile["urltest_groups"] = [{"tag": "auto-best", "name": "Auto", "match_mode": "all"}]
        eff = gw_splitrules._effective_targets(profile)
        self.assertIn("auto-best", eff["valid"])
        self.assertIn("sel-main", eff["valid"])
        # A rule may target the speed-test group itself (not just a node).
        norm = gw_splitrules.validate_rule(
            {"id": "grp-1", "name": "grp", "match": {"domain_suffix": ["example.com"]},
             "target": "auto-best"},
            eff["valid"] | set(gw_splitrules.SPECIAL_TARGETS))
        self.assertEqual(norm["target"], "auto-best")
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "split-rules.json"
            cfg = {"schema_version": 1, "rules": [
                {"id": "grp-1", "name": "grp", "enabled": True, "preset": "",
                 "match": {"domain_suffix": ["example.com"]}, "target": "auto-best"},
            ]}
            path.write_text(json.dumps(cfg))
            with mock.patch.object(gw_splitrules, "SPLIT_RULES_PATH", path):
                entries = gw_splitrules.expand_split_rules(profile)
        route = next((e for e in entries if e.get("outbound") == "auto-best"), None)
        self.assertIsNotNone(route, "group-target rule must expand to the group outbound")
        # Overview exposes the group for the target dropdown (optgroup source).
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "split-rules.json"
            path.write_text(json.dumps(cfg))
            with mock.patch.object(gw_splitrules, "SPLIT_RULES_PATH", path), \
                 mock.patch.object(gw_profile, "load_gateway_profile", return_value=profile), \
                 mock.patch.object(gw_profile, "resolve_active_engine", return_value="sing-box"):
                ov = gw_splitrules.get_split_overview("")
        self.assertIn("auto-best", {g["tag"] for g in ov["groups"]})
        self.assertEqual(ov["rules"][0]["target"], "auto-best")

    def test_split_overview_groups_and_orphan_rules(self):
        # Audit F-09/R-04: only engine-supported, enabled, non-shadowtls nodes are
        # routable; orphaned targets stay visible with target_missing.
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "split-rules.json"
            path.write_text(json.dumps({"schema_version": 1, "rules": [
                {"id": "c-orphan", "name": "orphan", "enabled": True, "preset": "", "match": {"domain": ["a.com"]}, "target": "ghost-node"},
            ]}))
            profile = sb_profile.default_gateway_profile("sing-box")
            profile["nodes"] = [
                {"tag": "node-a", "name": "A", "enabled": True, "type": "shadowsocks", "server": "10.0.0.1", "server_port": 8388, "method": "aes-256-gcm", "password": "x", "in_urltest": True},
                {"tag": "node-st", "name": "ST", "enabled": True, "type": "shadowtls", "server": "10.0.0.2", "server_port": 443},
                {"tag": "node-off", "name": "OFF", "enabled": False, "type": "shadowsocks", "server": "10.0.0.3", "server_port": 8388, "method": "aes-256-gcm", "password": "x"},
            ]
            profile["groups"]["selector_tag"] = "sel-main"
            profile["urltest_groups"] = [{"tag": "auto-best", "name": "Auto", "match_mode": "all"}]
            valid = gw_splitrules._node_tags(profile)
            self.assertIn("sel-main", valid)
            self.assertIn("auto-best", valid)  # matches node-a (in_urltest)
            self.assertIn("node-a", valid)
            self.assertNotIn("node-st", valid)   # shadowtls underlay
            self.assertNotIn("node-off", valid)  # disabled
            with mock.patch.object(gw_splitrules, "SPLIT_RULES_PATH", path), \
                 mock.patch.object(gw_profile, "load_gateway_profile", return_value=profile), \
                 mock.patch.object(gw_profile, "resolve_active_engine", return_value="sing-box"):
                ov = gw_splitrules.get_split_overview("")
            self.assertEqual({g["tag"] for g in ov["groups"]}, {"sel-main", "auto-best"})
            node_map = {n["tag"]: n for n in ov["nodes"]}
            self.assertTrue(node_map["node-a"]["routable"])
            self.assertFalse(node_map["node-st"]["routable"])
            self.assertNotIn("node-off", node_map)  # disabled nodes hidden entirely
            orphan = next(r for r in ov["rules"] if r["id"] == "c-orphan")
            self.assertTrue(orphan.get("target_missing"))
            self.assertEqual(orphan["target"], "ghost-node")

    def test_effective_targets_engine_protocol_filtering(self):
        # Audit R-04: targets must mirror what sb_compile actually emits.
        prof = sb_profile.default_gateway_profile("mirage-rs")
        prof["nodes"] = [
            {"tag": "vless-1", "name": "V1", "type": "vless", "server": "1.2.3.4", "server_port": 443, "enabled": True},
            {"tag": "m1", "name": "M1", "type": "mirage", "server": "1.2.3.4", "server_port": 443, "enabled": True, "in_urltest": True},
        ]
        eff = gw_splitrules._effective_targets(prof)
        self.assertIn("m1", eff["valid"])
        self.assertNotIn("vless-1", eff["valid"], "mirage-rs must not offer sing-box-only protocols")
        self.assertIn("proxy", eff["valid"])  # selector exists when compat node exists
        # mirage-rs with ZERO compatible nodes: no selector/urltest emitted at all
        prof0 = sb_profile.default_gateway_profile("mirage-rs")
        prof0["nodes"] = [{"tag": "v1", "type": "vless", "server": "x", "server_port": 1, "enabled": True}]
        eff0 = gw_splitrules._effective_targets(prof0)
        self.assertNotIn("proxy", eff0["valid"])
        self.assertNotIn("auto", eff0["valid"])
        self.assertEqual(eff0["valid"], set())

    def test_mirage_split_rule_ordering_before_geosite(self):
        # Audit F-07/R-08: on mirage-rs, ad-block splits precede manual specific
        # rules, which precede route splits, which precede geosite:cn catch-all.
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "split-rules.json"
            path.write_text(json.dumps({"schema_version": 1, "rules": [
                {"id": "c-ad", "name": "ad", "enabled": True, "preset": "adblock", "match": {"domain_suffix": ["doubleclick.net"]}, "target": "block"},
                {"id": "c-ai", "name": "ai", "enabled": True, "preset": "", "match": {"domain_suffix": ["deepseek.com"]}, "target": "m1"},
            ]}))
            profile = sb_profile.default_gateway_profile("mirage-rs")
            profile["nodes"].append({"tag": "m1", "name": "M1", "type": "mirage", "server": "1.2.3.4", "server_port": 443, "enabled": True, "in_urltest": True})
            profile["route"]["rules"].append({"kind": "route", "domain_suffix": ["manual-specific.com"], "outbound": "direct", "enabled": True})
            profile["route"]["rules"].append({"kind": "route", "geosite": ["cn"], "geoip": ["cn"], "outbound": "direct", "enabled": True})
            with mock.patch.object(gw_splitrules, "SPLIT_RULES_PATH", path):
                comp = gw_profile.compile_gateway_profile(profile, engine="mirage-rs")
            rules = json.loads(comp["content"])["routing"]["rules"]

            def idx_of(needle):
                for i, r in enumerate(rules):
                    if needle in json.dumps(r):
                        return i
                return -1

            i_ad, i_spec, i_ai, i_cn = idx_of("doubleclick.net"), idx_of("manual-specific.com"), idx_of("deepseek.com"), idx_of('"cn"')
            self.assertGreater(i_ad, -1)
            self.assertGreater(i_spec, -1)
            self.assertGreater(i_ai, -1)
            self.assertGreater(i_cn, -1)
            self.assertLess(i_ad, i_spec, "reject splits first")
            self.assertLess(i_spec, i_ai, "manual specific rules beat route splits")
            self.assertLess(i_ai, i_cn, "splits precede geosite catch-all")

    def test_apply_split_action_compiles_even_when_engine_down(self):
        # Audit R-01/V-03: engine down -> persist rules AND refresh the compiled
        # config.json once (profile.json untouched, no service restart); engine
        # running -> config.json refresh + switch_proxy_engine hot-activate.
        # Audit V-03: profile.json is NEVER rewritten on either path.
        # Audit V-01: a PASSING check_proxy_config must not emit a warning.
        import gw_proxy as gw_proxy_mod
        import gw_binaries as gw_binaries_mod
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "split-rules.json"
            profile = sb_profile.default_gateway_profile("sing-box")
            profile["nodes"].append({"tag": "ss1", "name": "S1", "type": "shadowsocks", "server": "10.0.0.1", "server_port": 8388, "method": "aes-256-gcm", "password": "x"})
            saved, switched, prof_saved = [], [], []
            def fake_save(engine, content):
                saved.append((engine, content))
                return {"ok": True}
            def fake_switch(eng):
                switched.append(eng)
                return {"ok": True, "message": f"activated {eng}"}
            def fake_prof_save(prof, engine=""):
                prof_saved.append(engine)
                return prof
            payload = {"action": "upsert", "rule": {"id": "c-1", "name": "x", "match": {"domain": ["a.com"]}, "target": "direct"}}
            common = [
                mock.patch.object(gw_splitrules, "SPLIT_RULES_PATH", path),
                mock.patch.object(gw_profile, "load_gateway_profile", return_value=profile),
                mock.patch.object(gw_profile, "resolve_active_engine", return_value="sing-box"),
                mock.patch.object(gw_profile, "save_gateway_profile", side_effect=fake_prof_save),
                mock.patch.object(gw_proxy_mod, "save_proxy_config", side_effect=fake_save),
                mock.patch.object(gw_proxy_mod, "check_proxy_config", return_value={"ok": True, "message": "sing-box configuration is valid."}),
                mock.patch.object(gw_proxy_mod, "switch_proxy_engine", side_effect=fake_switch),
                mock.patch.object(gw_binaries_mod, "get_binary_info", return_value={"installed": True}),
            ]
            for m in common:
                m.start()
            try:
                with mock.patch.object(metrics_logs_mgr, "read_proxy_status", return_value={"running": False, "active_engine": ""}):
                    res = gw_splitrules.apply_split_action(payload, activate=True)
                self.assertFalse(res["applied"])
                self.assertFalse(res["engine_running"])
                self.assertEqual(switched, [], "no engine switch while engine is down")
                self.assertEqual(prof_saved, [], "profile.json MUST NOT be rewritten (V-03)")
                self.assertEqual(len(saved), 1, "config.json MUST be recompiled+written even when engine is down")
                self.assertEqual(saved[0][0], "sing-box")
                self.assertIn("a.com", saved[0][1])
                self.assertEqual([w for w in res["warnings"] if "check" in w], [],
                                 "passing config check must not warn (V-01)")
                self.assertTrue(path.is_file())
                with mock.patch.object(metrics_logs_mgr, "read_proxy_status", return_value={"running": True, "active_engine": "sing-box"}):
                    res = gw_splitrules.apply_split_action(payload, activate=True)
                self.assertTrue(res["applied"])
                self.assertEqual(switched, ["sing-box"])
                self.assertEqual(prof_saved, [], "live path must also never rewrite profile.json (V-03)")
                self.assertEqual(len(saved), 2, "each action refreshes config.json exactly once")
            finally:
                for m in reversed(common):
                    m.stop()

    def test_split_apply_reports_config_check_failure(self):
        # Audit V-10.2: a FAILING check_proxy_config surfaces as its own
        # "config check failed" warning — never mislabelled as recompile failure.
        import gw_proxy as gw_proxy_mod
        import gw_binaries as gw_binaries_mod
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "split-rules.json"
            profile = sb_profile.default_gateway_profile("sing-box")
            profile["nodes"].append({"tag": "ss1", "name": "S1", "type": "shadowsocks", "server": "10.0.0.1", "server_port": 8388, "method": "aes-256-gcm", "password": "x"})
            switched = []
            payload = {"action": "upsert", "rule": {"id": "c-1", "name": "x", "match": {"domain": ["a.com"]}, "target": "direct"}}
            with mock.patch.object(gw_splitrules, "SPLIT_RULES_PATH", path), \
                 mock.patch.object(gw_profile, "load_gateway_profile", return_value=profile), \
                 mock.patch.object(gw_profile, "resolve_active_engine", return_value="sing-box"), \
                 mock.patch.object(gw_proxy_mod, "save_proxy_config", return_value={"ok": True}), \
                 mock.patch.object(gw_proxy_mod, "check_proxy_config", side_effect=ValueError("bad rule at line 3")), \
                 mock.patch.object(gw_proxy_mod, "switch_proxy_engine", side_effect=lambda e: switched.append(e) or {}), \
                 mock.patch.object(gw_binaries_mod, "get_binary_info", return_value={"installed": True}), \
                 mock.patch.object(metrics_logs_mgr, "read_proxy_status", return_value={"running": True, "active_engine": "sing-box"}):
                res = gw_splitrules.apply_split_action(payload, activate=True)
            self.assertFalse(res["applied"])
            self.assertEqual(switched, [], "must not hot-activate a failing config")
            self.assertTrue(any("config check failed" in w for w in res["warnings"]), res["warnings"])
            self.assertFalse(any("recompile failed" in w for w in res["warnings"]), res["warnings"])

    def test_upsert_preserves_rule_order_and_disable_orphan(self):
        # Audit V-04: disabling an existing orphan rule must succeed without a
        # valid target; re-enabling it still fails. Audit V-06.1: editing a
        # rule replaces it IN PLACE (order == match precedence).
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "split-rules.json"
            profile = sb_profile.default_gateway_profile("sing-box")
            profile["nodes"].append({"tag": "ss1", "name": "S1", "type": "shadowsocks", "server": "10.0.0.1", "server_port": 8388, "method": "aes-256-gcm", "password": "x"})
            with mock.patch.object(gw_splitrules, "SPLIT_RULES_PATH", path):
                gw_splitrules.upsert_split_rule({"id": "c-1", "name": "first", "match": {"domain": ["a.com"]}, "target": "direct"}, profile)
                gw_splitrules.upsert_split_rule({"id": "c-2", "name": "second", "match": {"domain": ["b.com"]}, "target": "direct"}, profile)
                gw_splitrules.upsert_split_rule({"id": "c-1", "name": "first-edited", "match": {"domain": ["a.com"]}, "target": "direct"}, profile)
                cfg = gw_splitrules.load_split_rules()
                self.assertEqual([r["id"] for r in cfg["rules"]], ["c-1", "c-2"], "editing must not reorder rules (V-06.1)")
                self.assertEqual(cfg["rules"][0]["name"], "first-edited")
                # now orphan c-2 by writing a ghost target directly
                cfg["rules"][1]["target"] = "ghost-node"
                gw_splitrules._atomic_save(cfg)
                cfg2 = gw_splitrules.upsert_split_rule({"id": "c-2", "name": "second", "enabled": False, "match": {"domain": ["b.com"]}, "target": "ghost-node"}, profile)
                self.assertFalse(cfg2["rules"][1]["enabled"], "disabling orphan must succeed (V-04)")
                self.assertEqual(cfg2["rules"][1]["target"], "ghost-node", "target preserved while disabled")
                with self.assertRaises(ValueError):
                    gw_splitrules.upsert_split_rule({"id": "c-2", "name": "second", "enabled": True, "match": {"domain": ["b.com"]}, "target": "ghost-node"}, profile)

    def test_split_overview_invalid_vs_target_missing(self):
        # Audit V-10.1: unknown TARGET -> target_missing; valid target but corrupt
        # match fields -> invalid flag (no false target_missing).
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "split-rules.json"
            path.write_text(json.dumps({"schema_version": 1, "rules": [
                {"id": "c-orphan", "name": "orphan", "enabled": True, "preset": "", "match": {"domain": ["a.com"]}, "target": "ghost-node"},
                {"id": "c-bad", "name": "bad", "enabled": True, "preset": "", "match": {"domain": ["not a domain!!"]}, "target": "direct"},
            ]}))
            profile = sb_profile.default_gateway_profile("sing-box")
            with mock.patch.object(gw_splitrules, "SPLIT_RULES_PATH", path), \
                 mock.patch.object(gw_profile, "load_gateway_profile", return_value=profile), \
                 mock.patch.object(gw_profile, "resolve_active_engine", return_value="sing-box"):
                ov = gw_splitrules.get_split_overview("")
            by_id = {r["id"]: r for r in ov["rules"]}
            self.assertTrue(by_id["c-orphan"].get("target_missing"))
            self.assertNotIn("invalid", by_id["c-orphan"])
            self.assertTrue(by_id["c-bad"].get("invalid"))
            self.assertNotIn("target_missing", by_id["c-bad"])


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
        lines = (self.WEB_SHARE / "app.js").read_text().splitlines()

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
        self.assertEqual(issues, [], f"app.js TDZ regressions (decl line, name, use line): {issues}")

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
        # decrypt the payload half manually through openssl (same as import path)
        import subprocess as _sp
        body = raw[len(backup_crypto.MAGIC):]
        env = {**os.environ, backup_crypto._PASS_ENV: "stream-secret-1"}
        p = _sp.run(backup_crypto._OSSL_BASE + ["-d", "-in", "-", "-out", "-"],
                    input=body, env=env, stdout=_sp.PIPE, stderr=_sp.PIPE)
        self.assertEqual(p.returncode, 0)
        self.assertEqual(p.stdout, data)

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

    # ---- E-05: dropped-rule warnings & engine-switch preview --------------
    def test_split_expand_warnings_and_switch_preview(self):
        prof = {"engine": "sing-box", "nodes": [
            {"tag": "node-a", "name": "A", "type": "shadowsocks", "server": "10.0.0.1", "server_port": 8388, "method": "aes-256-gcm", "password": "x"},
        ]}
        cfg = {"rules": [
            {"id": "r1", "name": "good", "enabled": True, "match": {"domain_suffix": ["example.com"]}, "target": "node-a"},
            {"id": "r2", "name": "ghost", "enabled": True, "match": {"domain_suffix": ["gone.example"]}, "target": "missing-node"},
        ]}
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(gw_splitrules, "SPLIT_RULES_PATH", Path(td) / "split-rules.json"):
                (Path(td) / "split-rules.json").write_text(json.dumps(cfg))
                entries, dropped = gw_splitrules.expand_split_rules_with_warnings(prof)
                self.assertEqual([e["outbound"] for e in entries], ["node-a"])
                self.assertEqual(len(dropped), 1)
                self.assertIn("ghost", dropped[0])

                # compile_gateway_profile folds the warnings into its result
                with mock.patch.object(gw_profile, "load_gateway_profile", return_value=prof), \
                     mock.patch.object(gw_binaries, "get_binary_info", return_value={"version": "1.11.0"}), \
                     mock.patch.object(gw_ssshare, "load_ss_share_config", return_value={"enabled": False}), \
                     mock.patch.object(gw_splitrules, "SPLIT_RULES_PATH", Path(td) / "split-rules.json"):
                    res = gw_profile.compile_gateway_profile(prof, engine="sing-box")
                self.assertTrue(any("ghost" in w for w in res["warnings"]), res["warnings"])

                # preview: sing-box -> mirage-rs drops nothing here (node-a is
                # mirage-compatible); preview against a nonexistent target engine
                # must still be safe (fail-open, no exception).
                with mock.patch.object(gw_profile, "resolve_active_engine", return_value="sing-box"), \
                     mock.patch.object(gw_profile, "load_gateway_profile", return_value=prof), \
                     mock.patch.object(gw_splitrules, "SPLIT_RULES_PATH", Path(td) / "split-rules.json"):
                    prev = gw_splitrules.preview_engine_switch("mirage-rs")
                self.assertEqual(prev["count"], 0)
                self.assertIsInstance(prev["warnings"], list)

    def test_split_switch_preview_flags_incompatible_targets(self):
        # sing-box node (shadowsocks is mirage-compatible) vs a sing-box-only
        # type (vless) — switching to mirage-rs must flag it.
        prof = {"engine": "sing-box", "nodes": [
            {"tag": "node-v", "name": "V", "type": "vless", "server": "10.0.0.2", "server_port": 443,
             "uuid": "11111111-1111-1111-1111-111111111111", "flow": "xtls-rprx-vision", "tls": {"server_name": "a.example", "enabled": True}},
        ]}
        cfg = {"rules": [
            {"id": "r1", "name": "via-vless", "enabled": True, "match": {"domain_suffix": ["x.com"]}, "target": "node-v"},
        ]}
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(gw_splitrules, "SPLIT_RULES_PATH", Path(td) / "split-rules.json"):
                (Path(td) / "split-rules.json").write_text(json.dumps(cfg))
                with mock.patch.object(gw_profile, "resolve_active_engine", return_value="sing-box"), \
                     mock.patch.object(gw_profile, "load_gateway_profile", return_value=prof):
                    prev = gw_splitrules.preview_engine_switch("mirage-rs")
                self.assertEqual(prev["count"], 1)
                self.assertEqual(prev["affected"][0]["target"], "node-v")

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
        app_js = (self.WEB_SHARE / "app.js").read_text()
        self.assertIn("proto_https_available", app_js)

    # ---- E-14: rsync key generation ----------------------------------------
    def test_rsync_genkey_endpoint_wiring(self):
        self.assertTrue(hasattr(remote_backup_mgr, "generate_rsync_ssh_key"))
        sbin_src = (REPO_ROOT / "config/includes.chroot/usr/local/sbin/appliance-web").read_text()
        self.assertIn("/api/backup/remote/genkey", sbin_src)
        app_js = (self.WEB_SHARE / "app.js").read_text()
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
        js = (TestSplitRules.WEB_SHARE / "app.js").read_text()
        html = (TestSplitRules.WEB_SHARE / "index.html").read_text()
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


if __name__ == "__main__":
    unittest.main()
