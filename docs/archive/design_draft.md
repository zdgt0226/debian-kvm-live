# Stripped-Down RAM-Resident Debian 13 (Trixie) KVM & Transparent Gateway Appliance

*   **Author:** lunksana
*   **Status:** Draft
*   **Date:** 2026-11-25

--------------------------------------------------------------------------------

## Overview

This document defines the architecture and implementation plan for redesigning `debian-kvm-live` (`/opt/debian-kvm-live`) into a minimal, RAM-resident Debian 13 (Trixie) Live virtualization host and transparent side-router appliance.

The target deployment runs diskless from a USB flash drive on constrained x86_64 hardware (baseline: Intel Celeron N3340 2-core/2-thread CPU, 4 GB RAM, dual Realtek RTL8111E/RTL8168E 1 GbE NICs, with future expansion to 2.5 GbE RTL8125 platforms). On a single machine, the host runs a MikroTik RouterOS CHR virtual machine as the primary network router (WAN exit and LAN DHCP) while the Debian host operates as a transparent gateway side-router running a swappable proxy engine (`sing-box` initially, `/opt/Mirage-rs` with eBPF later), BIRD eBGP advertising `nchnroutes` overseas prefixes to RouterOS over an isolated internal transit bridge, host `nftables`, and WireGuard strictly for remote management access.

To protect cheap USB flash media from random write wear and to prevent OS upgrades from breaking boot, the appliance eliminates full-root OverlayFS persistence in favor of an OpenWrt `sysupgrade`-style three-tier manifest model loaded into RAM at boot, leaving the USB drive unmounted during normal operation and unifying persistence with headless Web UI export/import for fast USB replacement.

## The Problem

The current setup faces four concrete operational failures that prevent reliable day-to-day router operation on 4 GB diskless hardware:

1.  **Upgrades break boot or erase customizations:** The prior Alpine diskless workflow met CPU and memory limits, but system upgrades frequently discarded local changes or produced unbootable states when old overlay files collided with upgraded base binaries. The current Debian Live v3.1 build repeats the same structural flaw by persisting the entire root filesystem (`/ union`) with a blacklist (`save-config`), allowing stale `/etc/*`, `/var/lib/*`, and OverlayFS whiteouts to shadow upgraded Debian and kernel files.
2.  **898 MB SquashFS consumes too much RAM on 4 GB diskless hosts:** Loading an 898 MB SquashFS into `toram` tmpfs plus decompressed page cache, KVM guest RAM, `/run/vm/` RAM disk templates, and proxy rule-sets leaves an unsafe OOM margin on 4 GB hardware (~3.7–3.8 GiB usable with zero swap). Most of that footprint is accidental build bloat: `LB_APT_RECOMMENDS="true"` pulls desktop/multimedia/Ceph/LVM packages (`libgtk-3`, `mesa`, `libllvm19`, `pocketsphinx-en-us`, `librbd1`), `--firmware-chroot true` pulls unrelated GPU and Wi-Fi firmware (inflating `initrd.img` to 108 MB), and `build-essential`/`linux-headers-amd64`/`dkms` stay baked inside SquashFS after compiling one NIC driver.
3.  **Real-hardware networking, VFIO, and VM disk defects block basic setup:**
    *   Assigning a physical NIC (`enp2s0`) to `br-lan` fails with `"Interface 'enp2s0' is already bridged to br-lan"` because the UI leaves the NIC inside the separate `direct[]` list.
    *   The VFIO passthrough page grays out `enp1s0` whenever it holds an incidental DHCP or `169.254.x.x` link-local IP from default `systemd-networkd` matching, even when the management session uses `enp2s0`.
    *   Generated VM XML specifies `cache='none'` (`O_DIRECT`) on `/run/vm/*` tmpfs disks, which Linux `tmpfs` rejects with `EINVAL`.
    *   Passing a Realtek RTL8111E/8168E via VFIO into RouterOS CHR faces missing bare-metal guest drivers and RTL8168E PCIe FLR reset hangs; WAN on N3340 needs `macvtap` as the primary path while retaining VFIO for future compatible platforms.
4.  **Core transparent side-router capabilities are missing:** The existing v3.1 appliance has no BIRD dynamic routing integration for `nchnroutes`, no isolated Host <-> CHR transit link to prevent same-subnet asymmetric routing and proxy loops, no proxy-liveness route withdrawal (fail-open), no eBPF runtime preparation (`/sys/fs/bpf`) for `/opt/Mirage-rs`, and no clean persistence path for auto-updated subscriptions or crash-consistent RouterOS CHR disk commits.

## Goals

*   **Image & Memory Ceiling:** Reduce `filesystem.squashfs` from 898 MB to `<=320 MB` (and shrink `initrd.img` by removing non-Realtek firmware) so total steady-state host + CHR + proxy + BIRD memory stays within `1.2–1.7 GiB` on a 4 GB N3340 host, protected by `OOMScoreAdjust` and cgroup `MemoryMax`/`GOMEMLIMIT` bounds.
*   **Upgrade-Safe Three-Tier Persistence:** Remove `live-boot` `persistence` kernel arguments and replace `/ union` OverlayFS with an early-boot manifest loader hydrating three artifacts from `LABEL=persistence` (`state.tar.gz` golden config, weekly validated `cache.tar.gz` dynamic subscriptions/routes, and `images/` VM disks), then immediately unmount the USB partition before normal operation.
*   **Unified Headless USB-Swap Recovery:** Use the exact same `state.tar.gz` schema (+ optional `images/` upload via streaming HTTP, never exhausting `/run` tmpfs) for both runtime persistence and Web UI backup export/import, with deterministic unconfigured fallback networking so a freshly flashed USB can be restored without a monitor.
*   **Multi-VM Headless Virtualization & Safe CHR Disk Commit:** Retain stripped `libvirt` (`--no-install-recommends`) + `qemu-system-x86_64` to run RouterOS CHR and future headless Linux VMs, fix `/run/vm/` tmpfs disk caching (`cache='writeback'`), default CHR WAN to `macvtap`, retain session-aware VFIO passthrough, support wired Realtek 1G (`r8168`) and 2.5G (`r8125`, `aspm=0`) drivers without shipping compilers, and provide an explicit quiesced ACPI shutdown-commit-restart action for CHR disk changes that preserves VM SMBIOS UUID and MACs.
*   **Loop-Free Side-Router Data Plane & Swappable Proxy:** Connect Host and CHR over a dedicated internal `br-transit` (`10.254.0.0/30`), export unchanged `nchnroutes` prefixes via BIRD 2 eBGP with proxy-liveness fail-open gating, enforce RouterOS source-IP `direct-wan` anti-loop rules, isolate proxy capture in `table inet appliance_proxy`, mount `/sys/fs/bpf` (`bpffs`) + include `bpftool` for `/opt/Mirage-rs`, and keep WireGuard (`wg0`) strictly for remote management exempted from proxy capture.
*   **Eliminate Real-Hardware NIC/VFIO UX Lockouts:** Replace separate bridge/direct lists with a single mutually-exclusive per-NIC role state machine keyed by PCI BDF, restrict VFIO locking to the active management session NIC and its IOMMU peers, enforce a 60–90s commit-or-auto-revert timer on network changes, and retain the browser terminal (`libjs-xterm` + `pty_ws.py`) plus single-glance pipeline diagnostics.

## Non-Goals

*   **Desktop/GUI Virtualization or Enterprise Storage:** No QEMU GUI/GTK/SPICE/OpenGL/Mesa, no Ceph/GlusterFS/iSCSI/LVM storage pools, and no Windows desktop VM tooling (`virtinst` removed).
*   **Wireless Networking or GPU Firmware:** No Wi-Fi drivers, `wireless-regdb`, or AMD/Intel/NVIDIA GPU firmware blobs in SquashFS or `initrd.img`.
*   **Custom Out-of-Tree Linux Kernels:** No custom kernel builds or `pcie_acs_override` patches to force-split hardware IOMMU groups.
*   **Immediate Rust Rewrite of `appliance-web`:** Keep the trimmed single-process Python 3 stdlib control plane (optionally `systemd.socket`-activated) until `/opt/Mirage-rs` and manifest persistence are proven in production.
*   **Proxy-Specific Form Builders or Arbitrary Root File Manager:** No `sing-box`-specific JSON form editors in Web UI (use raw config edit + engine syntax check), no full-root Web File Manager, and no continuous background historical chart database.
*   **Host-Side WireGuard Exit-Node / LAN-to-WAN NAT:** WireGuard on the Debian host is restricted to remote management access; RouterOS CHR remains the main router and NAT gateway.

## Open Questions

*   **Question 1 (`r8125-dkms` Packaging in Debian Trixie):** Confirm during implementation prep whether `r8125-dkms` is available directly from Debian Trixie `non-free` / `contrib` repositories (like `r8168-dkms`) or requires fetching/vendoring the Realtek `r8125` DKMS source package during image build.
*   **Question 2 (`nchnroutes` Update Trigger & Script Ownership):** Confirm whether the `nchnroutes` route-table generator runs directly on the host via a scheduled systemd timer (fetching APNIC/delegated lists in RAM) or whether precomputed `nchnroutes.conf` files are pulled from a user-hosted URL / uploaded via Web UI.

## Critical User Journeys (CUJs)

### CUJ 1: Headless Fresh-USB Replacement & Fast State Restore

*   **Given:** The original USB flash drive failed or is being replaced. The operator flashes a fresh USB with the v4 ISO, creates `LABEL=persistence`, plugs it into the headless N3340 box connected to LAN, and powers on without a monitor.
*   **When:** The appliance boots into RAM with no `state.tar.gz` present on `LABEL=persistence`, bringing up a deterministic fallback IP on the management NIC and exposing the unauthenticated first-boot Web UI. The operator uploads their previously exported `state.tar.gz` (and optionally `chr.img`) in the browser and confirms reboot.
*   **Then:** The Web UI validates the archive SHA-256, schema version, and allowlisted paths (streaming directly to USB staging without exhausting `/run` tmpfs), writes `state.tar.gz` and `images/chr.img` atomically, and reboots. On restart, early boot hydrates the full config and CHR image into RAM, unmounts the USB drive, starts RouterOS CHR with its original UUID/MAC (preserving CHR licensing), brings up `br-lan`, `br-transit`, BIRD eBGP, proxy engine, and management WireGuard with zero manual reconfiguration.

### CUJ 2: Conflict-Free NIC Role Assignment (`macvtap` WAN + `br-lan` + Optional VFIO)

*   **Given:** A freshly initialized appliance with two physical NICs (`enp1s0`, `enp2s0`), accessed via Web UI over `enp2s0`.
*   **When:** The operator opens Network configuration, assigns `enp1s0` to role `macvtap-wan` (or `vfio-passthrough` on compatible hardware) and `enp2s0` to `bridge-member (br-lan)` with static host IP `192.168.88.2/24`, and clicks Apply with 90s Safe-Mode enabled.
*   **Then:** The mutually-exclusive per-NIC model automatically prevents duplicate bridge/direct bindings (no `"already bridged"` errors) and allows selecting `enp1s0` even if it previously acquired an incidental DHCP/link-local IP. If the operator breaks reachability, the 90s watchdog automatically reverts to the previous network config and restores Web access.

### CUJ 3: Safe RouterOS CHR Configuration Edit & Disk Commit

*   **Given:** RouterOS CHR is running from `/run/vm/chr.img` in RAM (`cache='writeback'`) with USB unmounted.
*   **When:** The operator changes firewall or DHCP settings inside RouterOS (via WinBox/SSH or the retained browser `virsh console` terminal) and clicks **Commit CHR to USB** in the Web UI (or runs `commit-vm routeros-chr`).
*   **Then:** The host sends an ACPI shutdown to CHR (~5–8s), waits for clean guest exit, mounts `LABEL=persistence` RW, writes `/run/vm/chr.img` to `images/chr.img.tmp` -> `fsync` -> atomic rename (retaining `images/chr.img.prev`), unmounts USB, and immediately restarts CHR. Total connectivity interruption is ~10–15 seconds, the persisted disk image is crash-consistent, and all RouterOS changes survive future reboots.

### CUJ 4: Overseas Traffic Routing via BIRD eBGP, Proxy Fail-Open & Engine Swap (`sing-box` -> `/opt/Mirage-rs`)

*   **Given:** RouterOS CHR owns WAN via `macvtap`, peers eBGP with host BIRD over `br-transit` (`10.254.0.1` <-> `10.254.0.2`), and has `direct-wan` routing rules exempting Host source IPs. `sing-box` is active on the host.
*   **When:** (a) A LAN client accesses an overseas destination; (b) `sing-box` unexpectedly crashes or is stopped; or (c) the operator switches the active proxy unit from `sing-box.service` to `mirage-rs.service` (using `/sys/fs/bpf`).
*   **Then:** (a) CHR forwards overseas packets to `10.254.0.2` over `br-transit`, the host proxy forwards outbound connections through CHR `direct-wan` with zero routing loops, and replies return symmetrically over `br-transit`. (b) On proxy crash, `ExecStopPost` disables the BIRD BGP session within seconds, withdrawing overseas routes from CHR so LAN traffic fails open instead of blackholing, while `wg0` management stays reachable. (c) Switching to `mirage-rs.service` flushes `table inet appliance_proxy` cleanly and attaches eBPF programs to `/sys/fs/bpf` without modifying `br-transit`, BIRD config, `nchnroutes.conf`, or `table inet appliance_fw`.

### CUJ 5: Clean OS/Kernel Upgrade & Weekly Validated Cache Persistence

*   **Given:** A host running continuously for weeks with automated subscription/rule updates and a newly built Debian Trixie SquashFS + kernel update.
*   **When:** (a) The weekly cache sync timer fires; or (b) the operator replaces `filesystem.squashfs`, `vmlinuz`, and `initrd.img` on the boot partition while keeping `LABEL=persistence` intact.
*   **Then:** (a) If dynamic subscriptions or `nchnroutes.conf` changed (SHA-256 diff) and pass `sing-box check`/`mirage --check` + `bird -p` + minimum prefix count validation, the timer briefly mounts USB RW (~1s), atomically updates `cache.tar.gz` (keeping `.prev`), and immediately unmounts USB—never touching golden `state.tar.gz`. (b) On OS upgrade boot, the fresh immutable SquashFS hydrates `state.tar.gz` + `cache.tar.gz` + `images/` cleanly into fresh tmpfs with zero stale `/etc` or `/var` overlay conflicts, preserving root password (`chpasswd -e`), SSH keys, CHR image, and proxy rules.

## Technical Plan (Architecture)

### 1. System & Data-Plane Topology

The appliance separates physical WAN attachment, LAN bridging, and Host <-> RouterOS CHR dynamic routing into distinct network planes so domestic traffic bypasses the host proxy while overseas traffic flows symmetrically without Layer-2 hairpin or Layer-3 routing loops.

```text
                       +-----------------------------------------------------+
                       |         Intel N3340 (2C/2T, 4 GB RAM, Diskless)     |
                       |          Debian 13 (Trixie) Live (toram)            |
                       |                                                     |
  [ISP / WAN]          |   +---------------------------------------------+   |
       |               |   |  KVM Guest: RouterOS CHR (/run/vm/chr.img)  |   |
   enp1s0 (r8168) =====+==>|-- macvtap0 (virtio-net + vhost-net) [WAN]   |   |
   (or VFIO on         |   |     * Default route -> WAN                  |   |
    future hw)         |   |     * eBGP AS 65001 (10.254.0.1/30)         |   |
                       |   |     * Routing Rule: src=Host -> direct-wan  |   |
                       |   |     * LAN DHCP + NAT + FastTrack            |   |
                       |   +--------+-------------------------+----------+   |
                       |            | virtio (LAN)            | virtio       |
                       |            v                         v              |
  [LAN Clients] <======+=== enp2s0 === [ br-lan ]      [ br-transit ]        |
                       |           192.168.88.2/24     10.254.0.2/30         |
                       |                 |                    |              |
                       |                 |         +----------+----------+   |
                       |                 |         | BIRD 2 (AS 65002)   |   |
                       |                 |         | nchnroutes.conf     |   |
                       |                 |         | (BGP gated on proxy)|   |
                       |                 |         +----------+----------+   |
                       |                 |                    |              |
                       |                 |         +----------v----------+   |
                       |                 |         | Swappable Proxy     |   |
                       |                 |         | * sing-box (TPROXY/ |   |
                       |                 |         |   appliance_proxy)  |   |
                       |                 |         | * OR Mirage-rs      |   |
                       |                 |         |   (eBPF /sys/fs/bpf)|   |
                       |                 |         +---------------------+   |
                       |                 |                                   |
                       |   +-------------v-------------------------------+   |
                       |   | Host Control & Management Plane             |   |
                       |   | * table inet appliance_fw (LAN/WG/BGP 179)  |   |
                       |   | * wg0 (Remote Management ONLY, no forward)  |   |
                       |   | * stripped libvirtd + qemu-system-x86_64    |   |
                       |   | * appliance-web (HTTP + PTY WS, single proc)|   |
                       |   +---------------------------------------------+   |
                       +------------------------+----------------------------+
                                                | (Unmounted 99.99% of time)
                                                v
                       +-----------------------------------------------------+
                       | USB Flash (LABEL=persistence, ext4)                 |
                       | /v2/state.tar.gz (+ .prev, .sha256)  [Golden Cfg]   |
                       | /v2/cache.tar.gz (+ .prev, .sha256)  [Weekly Cache] |
                       | /v2/images/chr.img (+ .prev, .sha256)[VM Disks]     |
                       +-----------------------------------------------------+
```

**Packet Flow Guarantees:**

1.  **Domestic LAN -> WAN:** `LAN -> br-lan -> CHR -> macvtap0 (enp1s0) -> WAN`. The Debian host proxy and `br-transit` are never touched.
2.  **Overseas LAN -> WAN (Proxied):** `LAN -> br-lan -> CHR (matches BGP prefix next-hop 10.254.0.2) -> br-transit -> Host Proxy Engine -> Host outbound socket -> br-transit -> CHR (matches src=Host direct-wan rule, bypasses BGP table) -> macvtap0 (enp1s0) -> WAN`. Return packets follow the exact reverse path symmetrically through `br-transit`, eliminating same-subnet ICMP redirects and stateful conntrack drops.
3.  **Management WireGuard (`wg0`):** Enters via CHR UDP DST-NAT (or Host outbound `PersistentKeepalive=25`), terminates on Host `wg0`. `table inet appliance_fw` permits `wg0` to reach Host SSH/Web UI (`input` chain) and drops `wg0` forwarding (`forward` chain). Policy routing and proxy capture explicitly exempt `wg0` and LAN management subnets.

---

### 2. Image Slimming & Build-and-Strip Driver Pipeline (`<=320 MB` SquashFS)

The `live-build` configuration is restructured to eliminate accidental desktop, firmware, and compiler bloat without sacrificing multi-VM headless KVM or wired Realtek NIC support:

1.  **Disable Recommends, Apt Indices, and Bulk Firmware:**
    *   Set `LB_APT_RECOMMENDS="false"` in `config/common` (prevents `qemu-system-gui`, `mesa`, `libllvm19`, `libgtk-3`, `gstreamer1.0`, `pocketsphinx-en-us`, Ceph, GlusterFS, `lvm2`, `open-iscsi`, `swtpm`, `apparmor`, `polkitd`, and `dnsmasq-base` from entering SquashFS).
    *   Set `--firmware-chroot false --firmware-binary false` in `auto/config` and install only `firmware-realtek` (wired NIC firmware, zero Wi-Fi or GPU blobs).
    *   Set `LB_APT_INDICES="false"` and `LB_APT_SOURCE_ARCHIVES="false"`.
    *   Exclude duplicated `/boot/vmlinuz*` and `/boot/initrd.img*` from `filesystem.squashfs` via `MKSQUASHFS_OPTIONS` (`-comp xz -b 1M -Xbcj x86 -e boot/vmlinuz* boot/initrd.img*` or `zstd -Xcompression-level 19`).
2.  **Build-and-Strip Wired NIC Driver Hook (`0200-dkms-initramfs.hook.chroot`):**
    *   Compile `r8168-dkms` (RTL8111E/8168E) and `r8125-dkms` (RTL8125 2.5G, accompanied by `/etc/modprobe.d/r8125.conf` setting `options r8125 aspm=0` and `blacklist-r8169.conf` blacklisting `r8169`).
    *   Copy the compiled `r8168.ko*` and `r8125.ko*` binaries out of `/lib/modules/<kver>/updates/dkms/` into a temporary staging directory **before** purging packages (preventing DKMS `prerm` scripts from deleting the compiled `.ko` files).
    *   Purge `build-essential`, `linux-headers-*`, `linux-kbuild-*`, `dkms`, `r8168-dkms`, `r8125-dkms`, `gcc*`, `g++*`, `cpp*`, `binutils*`, `libc6-dev`, and strip `/usr/share/{doc,man,locale}`.
    *   Install the staged `.ko*` files into `/lib/modules/<kver>/extra/`, run `depmod -a <kver>`, verify `modinfo -k <kver> r8168` and `modinfo -k <kver> r8125` (hard build gate), and run `update-initramfs -u -k all` with `MODULES=dep` or targeted firmware pruning so `initrd.img` drops well below 50 MB.
3.  **Stripped Virtualization & Runtime Package Set:**
    *   Keep `qemu-system-x86` (excluding `qemu-system-i386` and GUI modules), `qemu-utils`, `libvirt-daemon-system`, `libvirt-daemon-driver-qemu`, `libvirt-clients` (no `virtinst`, no `ovmf` unless UEFI guest explicitly requested).
    *   Add `bird2`, `bpftool` (for eBPF diagnostics). Keep `nftables`, `wireguard-tools`, `iproute2`, `ethtool`, `tcpdump`, `openssh-server`, `python3`, `libjs-xterm`, `curl`, `ca-certificates`, `e2fsprogs`, `pciutils`.
    *   Remove `wireless-regdb`, `smartmontools`, `lm-sensors`, `parted`, `gdisk`, `lsof`, `iotop`, `htop`, `tmux`, `wget`, `bridge-utils`, `avahi-daemon`, `irqbalance`, `ifupdown`, `dhcpcd-base`, and `attr` (no longer needed without OverlayFS xattr syncing).
    *   Disable `networking.service` so `systemd-networkd` is the sole host network manager.
4.  **Remove `live-boot` Persistence Kernel Arguments:**
    *   Update `LB_BOOTAPPEND_LIVE` in `auto/config` to `boot=live components toram rootdelay=5 intel_iommu=on amd_iommu=on iommu=pt hostname=debian-kvm quiet` (dropping `persistence persistence-read-only`).

---

### 3. Three-Tier Manifest Persistence & Early-Boot Hydration

All runtime state is decoupled from `live-boot` OverlayFS unions and persisted as three explicit artifacts on `LABEL=persistence` (ext4):

| Tier | USB Path (`LABEL=persistence`) | Purpose & Update Frequency | Security & Atomicity |
| :--- | :--- | :--- | :--- |
| **Tier 1: Golden Config** | `/v2/state.tar.gz` (+ `.prev`, `.sha256`) | Manual explicit saves (`save-config` / Web `Save to USB`). Contains `/etc/appliance/*` (network roles, VFIO BDFs, credentials shadow hash, proxy configs, manifest), `/etc/ssh/ssh_host_*`, `/etc/machine-id`, `/etc/hostname`, `/etc/systemd/network/*`, `/etc/wireguard/*`, `/etc/nftables.d/*`, `/etc/bird/bird.conf`, `/etc/libvirt/qemu/*.xml` (with fixed SMBIOS UUID & MACs). | Same exact file used for Web UI Config Export/Import. Atomic `tmp -> fsync -> mv`. Root password stored as shadow hash only (applied via `chpasswd -e`), never raw `/etc/passwd` or `/etc/shadow`. |
| **Tier 2: Dynamic Cache** | `/v2/cache.tar.gz` (+ `.prev`, `.sha256`) | Auto-updated runtime data: `/etc/bird/nchnroutes.conf`, proxy subscription profiles, GeoIP/Rule-Sets under `/etc/appliance/proxy/dynamic/`. | Refreshes in RAM immediately. Weekly systemd timer checks SHA-256 diff -> validates (`sing-box check`/`mirage --check`, `bird -p`, prefix count >= 100) -> mounts USB RW ~1s -> atomic replace -> unmounts USB. Never modifies Tier 1. |
| **Tier 3: VM Disk Store** | `/v2/images/<name>.{img,qcow2,raw}` (+ `.prev`, `.sha256`) | RouterOS CHR disk and additional headless VM disk templates. | Loaded directly from USB into `/run/vm/` once at boot (1x RAM copy, zero double-caching). Updated only via explicit quiesced ACPI shutdown-commit-restart (`commit-vm`). Streamed directly during Web upload/download without `/run` tmpfs buffering. |

**Manifest Bundle Schema (`/v2/manifest.json` embedded inside `state.tar.gz`):**

```json
{
  "schema_version": 2,
  "created_at": "2026-11-25T08:00:00Z",
  "hostname": "debian-kvm",
  "files": [
    {"path": "etc/appliance/network.json", "sha256": "...", "mode": "0644"},
    {"path": "etc/appliance/credentials.shadow", "sha256": "...", "mode": "0600"},
    {"path": "etc/libvirt/qemu/routeros-chr.xml", "sha256": "...", "mode": "0644"}
  ]
}
```

**Strict Safety Rules for Hydration & Import:**
*   Reject any archive member containing `..`, leading `/`, symlinks escaping destination, device nodes, or paths outside `/etc/appliance/persist.manifest` allowlist prefixes.
*   Never wipe existing state before SHA-256 and `tar -tzf` verification succeeds.
*   On legacy USB drives containing v3 `/rw/`, `live-boot` no longer mounts `/rw/`. A CLI migration helper (`appliancectl migrate-v3`) can extract allowlisted files from legacy `rw/` into `/v2/state.tar.gz` and rename `rw/` -> `rw.legacy/`.

---

### 4. Boot Dependency DAG

Hydrating `/etc/*` before `switch_root` guarantees `systemd`, `modprobe`, `sysctl`, `machine-id`, SSH keys, and `systemd-networkd` see persisted configs natively, while loading `/v2/images/*` directly into `/run/vm/` avoids double RAM allocation (since systemd mounts a fresh `/run` tmpfs after `switch_root`):

```text
[initramfs: init-bottom/appliance-hydrate]
  1. Probe LABEL=persistence, mount RO
  2. If /v2/.factory-reset: remount RW, archive/clear state+cache+marker, remount RO
  3. Validate & extract /v2/state.tar.gz (fallback .prev) -> ${rootmnt}
  4. Validate & extract /v2/cache.tar.gz (fallback .prev) -> ${rootmnt}
  5. Write /etc/appliance/.boot-status.json inside ${rootmnt}
  6. umount USB immediately -> switch_root to PID 1
       |
       v
[systemd Early Boot]
  +--> sys-fs-bpf.mount (/sys/fs/bpf for Mirage-rs eBPF)
  +--> appliance-apply-credentials.service (inject credentials.shadow via chpasswd -e, move boot-status -> /run/)
  +--> appliance-vfio.service (bind configured PCI BDFs + IOMMU peers, Before=systemd-networkd.service)
       |
       v
  +--> systemd-networkd.service (configure br-lan, br-transit, physical NICs, fallback IP if unconfigured)
  +--> vm-ram-preload.service (mount LABEL=persistence RO ~1-2s, copy /v2/images/* -> /run/vm/*, umount immediately)
       |
       v
  +--> libvirtd.service (autostart RouterOS CHR from /run/vm/chr.img with cache='writeback', OOMScoreAdjust=-900)
  +--> nftables.service (load table inet appliance_fw: LAN/WG/BGP 179)
  +--> wg-quick@wg0.service (remote management tunnel only)
       |
       v
  +--> appliance-proxy.service (active engine: sing-box.service OR mirage-rs.service, Conflicts= each other)
       |  * ExecStartPost: enable BIRD BGP session (birdc enable ros_chr)
       |  * ExecStopPost:  disable BIRD BGP session (birdc disable ros_chr) + flush table inet appliance_proxy
       v
  +--> bird.service (eBGP AS 65002 <-> CHR 10.254.0.1 over br-transit, exporting /etc/bird/nchnroutes.conf)
  +--> appliance-web.service (single-process HTTP + PTY WS + UDP discovery, optional socket activation)
  +--> appliance-cache-sync.timer (weekly SHA-256 + syntax-gated atomic /v2/cache.tar.gz sync)
```

---

### 5. Mutually-Exclusive NIC Ownership State Machine & Session-Aware VFIO

To eliminate both real-hardware UI/backend bugs structurally, network configuration is driven by a single authoritative schema (`/etc/appliance/network.json`, `schema_version: 2`) keyed by **PCI BDF** (`0000:xx:yy.z`) rather than mutable netdev names:

```json
{
  "schema_version": 2,
  "nics": [
    {"bdf": "0000:01:00.0", "mac": "aa:bb:cc:dd:ee:01", "role": "macvtap-wan"},
    {"bdf": "0000:02:00.0", "mac": "aa:bb:cc:dd:ee:02", "role": "bridge-member", "bridge": "br-lan"}
  ],
  "bridges": [
    {"name": "br-lan", "mode": "static", "address": "192.168.88.2/24", "gateway": "192.168.88.1", "dns": "192.168.88.1"},
    {"name": "br-transit", "internal": true, "mode": "static", "address": "10.254.0.2/30", "gateway": "", "dns": ""}
  ],
  "vlans": []
}
```

**Invariants Enforced by `appliancectl` / `network_mgr.py`:**

1.  **Exclusive Role Assignment:** Each physical NIC holds exactly one role in `{macvtap-wan, vfio-passthrough, bridge-member, host-direct, unassigned}`. Checking a NIC into `br-lan` automatically replaces its prior role; `"already bridged"` conflicts become impossible.
2.  **`macvtap-wan` Behavior:** Generates an unaddressed link-up `.network` file (`DHCP=no`, `LinkLocalAddressing=no`, `IPv6AcceptRA=no`, `ConfigureWithoutCarrier=yes`) so the host acquires zero IPv4/IPv6 addresses on the WAN port while `libvirt` attaches `<interface type='direct'><source dev='enp1s0' mode='passthrough'/>` (or `mode='bridge'`) with `<model type='virtio'/>` and `<driver name='vhost'/>` to RouterOS CHR.
3.  **Session-Aware Management Guard (Fixing Grayed-Out `enp1s0`):** Identify the active management interface from the HTTP socket's local address (`request.getsockname()[0]`), resolving bridge membership (`br-lan` -> enslaved physical port BDF) and its IOMMU group. Lock **only** the active management interface (and any device sharing its IOMMU group); allow `enp1s0` to be assigned to `macvtap-wan` or `vfio-passthrough` even if it holds an incidental DHCP or `169.254.x.x` address (auto-flushing its IP before applying).
4.  **Deterministic Unconfigured Fallback:** On a blank USB with no `state.tar.gz`, `99-appliance-default-dhcp.network` runs DHCP on wired ports **plus** configures a deterministic secondary fallback IP (`192.168.100.2/24`) so headless operators can always reach `http://192.168.100.2:8080` directly from a laptop to upload a restore bundle even without a DHCP server.
5.  **Safe-Mode Auto-Rollback:** Network changes run with a 90-second commit-or-revert timer; every `ip`/`networkctl` command exit code and stderr is logged to `journald`.

---

### 6. Pluggable Proxy Seam (`sing-box` <-> `/opt/Mirage-rs`) & BIRD eBGP Contract

*   **Engine-Agnostic OS Seam:**
    *   `table inet appliance_fw` (owned by host): handles host input/forward policy, allows BGP (`tcp dport 179` on `br-transit`), SSH/Web UI on `br-lan` + `wg0`, drops `wg0` forwarding, and sets `send_redirects=0`, `rp_filter=2`.
    *   `table inet appliance_proxy` (owned by `sing-box.service`): isolated transparent capture rules (TPROXY/TUN + `meta skuid proxy` loop bypass), flushed completely in `ExecStopPost`.
    *   `/sys/fs/bpf` (`bpffs` via `sys-fs-bpf.mount`) + `bpftool`: enables `/opt/Mirage-rs` (`--no-default-features --features ebpf`, using `sk_lookup`, `tc_divert`, and XDP DNS) to run with zero changes to `appliance_fw`, `br-transit`, or BIRD.
    *   Mutually exclusive systemd units (`sing-box.service` and `mirage-rs.service` declare `Conflicts=` with each other) switched via `appliancectl proxy switch <engine>`, each supplying a `validate` hook (`sing-box check` / `mirage --check`) before activation.
*   **BIRD 2 eBGP & RouterOS v7 Anti-Loop Contract:**
    *   `protocol static overseas_routes` includes `/etc/bird/nchnroutes.conf` unchanged.
    *   `protocol bgp ros_chr` peers `10.254.0.2` (AS `65002`) <-> `10.254.0.1` (AS `65001`) over `br-transit` with `hold time 15`, `keepalive time 5`, `import none`, and `export filter` rewriting `bgp_next_hop = 10.254.0.2;`.
    *   RouterOS v7 requires routing table `direct-wan` + `/routing rule` matching Host source IPs (`10.254.0.2/32` and Host `br-lan` IP) -> `lookup-only-in-table direct-wan`, preventing host proxy outbound connections from looping back into BGP overseas routes.

---

### 7. Control Plane (`appliancectl` + `appliance-web`), Memory Guardrails & 3 AM Observability

*   **Single Control Core (`appliancectl`):** Consolidate manifest pack/unpack, USB atomic mount/write/umount, NIC/VFIO apply, proxy switch/validate, CHR quiesced disk commit (`commit-vm`), and weekly cache sync behind one Python package serialized by `/run/appliance.lock`. CLI wrappers (`save-config`, `firstboot`, `commit-vm`) and `appliance-web` call the same functions, eliminating drift.
*   **Single-Process Web & Streaming Uploads:** Merge `appliance-discovery.service` into `appliance-web` (`--mode both`), removing ~25–35 MiB of duplicate Python RSS. Remove the 2-second `blkid`/`findmnt` polling loop and full-root Web File Manager; stream Web backup/image uploads and downloads directly to/from brief USB staging instead of buffering inside `/run` tmpfs.
*   **Retained Emergency Console & Single-Glance Pipeline Status:** Keep `libjs-xterm` (456 KB) + `pty_ws.py` for browser Host shell and `virsh console` recovery. Replace historical Canvas chart polling with on-demand pipeline health cards reading `/run/appliance-boot-status.json`, `virsh list`, `birdc show protocols all ros_chr` (BGP state + advertised prefix count), active proxy engine status/RSS, `nft list counters`, `wg show` latest handshake age, `/run` tmpfs & `MemAvailable` low-water warnings, and a live SHA-256 **"Unsaved Changes"** badge comparing active manifest paths against the last persisted `state.tar.gz`.
*   **4 GB RAM Protection Guardrails:**
    *   `qemu-system-x86_64` / `libvirtd` CHR slice: `OOMScoreAdjust=-900` (last to be OOM-killed).
    *   `sshd`, `bird`, `wg0`: `OOMScoreAdjust=-500`.
    *   `sing-box.service`: `Environment=GOMEMLIMIT=200MiB`, `MemoryHigh=256M`, `MemoryMax=320M`.
    *   `mirage-rs.service`: `MemoryHigh=128M`, `MemoryMax=192M`.
    *   `appliance-web.service`: `MemoryMax=128M`; `systemd-journald`: `RuntimeMaxUse=24M`.

## Alternatives Considered

### Alternative A: Retain Full-Root `/ union` OverlayFS Persistence with Blacklist

*   **Pros**: Already implemented in v3.1 (`save-config` rsync + exclusions); transparently captures edits anywhere under `/`.
*   **Cons**: Runtime files, `/etc/passwd`, `/etc/ld.so.cache`, systemd unit links, and OverlayFS whiteout markers accumulate in USB `rw/` over time. When `filesystem.squashfs` is upgraded, stale files from `rw/` shadow updated binaries and configs—reproducing the exact Alpine diskless upgrade-brick failure mode. It also keeps the USB partition mounted as an active OverlayFS lowerdir, causing `remount,ro` busy errors and preventing physical USB hot-swap.
*   **Reason for Rejection**: Rejected by author: fails the primary requirement of clean OS/kernel upgrades without stale overlay pollution and prevents unmounted-USB operation.

### Alternative B: `live-boot` Per-Directory `persistence.conf` Whitelist

*   **Pros**: Uses native Debian `live-boot` persistence parsing without a custom initramfs hydration script.
*   **Cons**: `live-boot` only binds or overlays whole directories, not individual files. Persisting `/etc` reproduces Alternative A's stale-file hazard, while splitting into 15 separate directory overlays still cannot cleanly persist the root password without overwriting newly added Debian system users in `/etc/passwd` and `/etc/shadow`. It also leaves the USB drive mounted during runtime.
*   **Reason for Rejection**: Rejected: cannot isolate single-file credentials cleanly across Debian upgrades and keeps the USB drive mounted at runtime.

### Alternative C: VFIO-Only WAN Attachment for RouterOS CHR

*   **Pros**: Completely bypasses the host network stack for WAN frames.
*   **Cons**: RouterOS CHR strips bare-metal Realtek NIC drivers in favor of paravirtualized drivers (`virtio-net`, `e1000`, `vmxnet3`), so a passed-through RTL8111E/RTL8168E is often undetected inside CHR. Even if detected, RTL8168E chips suffer PCIe FLR reset hangs on VM restart, Apollo Lake PCH root ports often share IOMMU groups without ACS isolation, and VFIO bypasses the host's `r8168-dkms` stability fix.
*   **Reason for Rejection**: Rejected by author: switched default CHR WAN attachment to `macvtap` (`virtio-net` + `vhost-net`), while retaining session-aware VFIO passthrough as an optional mode for future compatible hardware platforms.

### Alternative D: Pure `qemu-system-x86_64` Systemd Units Without `libvirt`

*   **Pros**: Saves an additional ~25–35 MB of compressed SquashFS and ~30–40 MiB of runtime RAM compared to stripped `libvirt` (`--no-install-recommends`), with simpler boot-unit ordering for a single VM.
*   **Cons**: Loses standard `virsh` lifecycle management, `virsh console` integration (used by the retained browser Web terminal), and declarative XML handling for `macvtap`/VFIO—requiring custom wrapper code to manage additional headless VMs planned for the future.
*   **Reason for Rejection**: Rejected by author: the appliance must support adding other headless VMs later, and disabling `LB_APT_RECOMMENDS` already eliminates the vast majority of `libvirt`'s bloat.

### Alternative E: BIRD OSPF Over `br-transit` for `nchnroutes`

*   **Pros**: Familiar setup matching the user's prior Alpine deployment; already uses `nchnroutes` output in BIRD `protocol static`.
*   **Cons**: Injecting 5,000–12,000+ prefixes as OSPF Type-5 External LSAs triggers heavy LSDB memory use, 30-minute periodic `LSRefreshTime` CPU storms, and hello dead-timer flap risks on a 2-core/2-thread Celeron N3340. Switching BIRD to eBGP reuses the exact same `nchnroutes.conf` static file with incremental TCP updates and lower CPU/RAM overhead.
*   **Reason for Rejection**: Rejected by author: switched dynamic route export over `br-transit` to BIRD 2 eBGP while preserving the existing `nchnroutes.conf` route format unchanged.

### Alternative F: Pure RAM-Only Auto-Updates Without Periodic Cache Write-Back

*   **Pros**: Zero background writes to USB flash after manual `save-config`.
*   **Cons**: Because the router runs continuously for months without reboot, subscription URLs or tokens stored in the last manual `state.tar.gz` can expire before a future power cycle, leaving the appliance unable to fetch fresh profiles on reboot.
*   **Reason for Rejection**: Rejected by author: replaced with a weekly, SHA-256 and validation-gated atomic `cache.tar.gz` write-back (~52 writes/year, <0.002% annual flash wear, physically isolated from golden `state.tar.gz`).

### Alternative G: Remove Browser Web Terminal (`libjs-xterm` + `pty_ws.py`) for SSH-Only Rescue

*   **Pros**: Removes ~456 KB of JavaScript/CSS assets and 256 lines of WebSocket PTY code.
*   **Cons**: Eliminates browser-based emergency access to the host shell and RouterOS CHR serial console (`virsh console`) when troubleshooting from a phone or a workstation without an SSH client.
*   **Reason for Rejection**: Rejected by author: 456 KB on disk and 0 idle RAM is an acceptable cost for browser emergency recovery.

### Alternative H: Immediate Rust Rewrite of `appliance-web` Control Plane

*   **Pros**: Removes the Python 3 interpreter (~15–20 MB compressed in SquashFS) and provides a single static binary.
*   **Cons**: Delays fixing real-hardware network, VFIO, image-size, persistence, and side-router data-plane bugs by weeks, while yielding a fraction of the RAM savings achieved by `LB_APT_RECOMMENDS="false"` (~600 MB saved) and migrating the proxy data plane from Go `sing-box` to Rust `/opt/Mirage-rs` (~100–200 MiB RAM saved).
*   **Reason for Rejection**: Deferred to a future release after three-tier persistence, stripped `libvirt`, and `/opt/Mirage-rs` are verified on hardware.

--------------------------------------------------------------------------------

## Non-Functional Requirements

*   **Security & Privacy**:
    *   **No Secrets in SquashFS**: The read-only SquashFS image contains zero real passwords, WireGuard private keys, proxy subscription secrets, or per-device SSH host keys. First clean boot generates unique SSH host keys and `/etc/machine-id` into RAM and persists them solely inside `/v2/state.tar.gz`.
    *   **Credential Handling**: Root password hashes are stored in `/etc/appliance/credentials.shadow` (`0600`) inside `state.tar.gz` and injected into fresh `/etc/shadow` via `chpasswd -e`.
    *   **Network Exposure**: `appliance-web` is permitted by `table inet appliance_fw` only on `br-lan` and `wg0` (never WAN). `wg0` forwarding is dropped by default (`input` allowed for Host SSH/Web UI only).
    *   **Archive Sanitization**: All imported `state.tar.gz` and `cache.tar.gz` archives are validated for SHA-256 integrity, `schema_version`, allowlisted destination prefixes, and absence of `..`, absolute paths, symlinks, or device nodes before staging.
*   **Performance & Resource Budgets (4 GB RAM / 2C2T Celeron N3340)**:
    *   **Image Size**: `filesystem.squashfs <= 320 MB`; `initrd.img <= 50 MB`.
    *   **Steady-State Memory**: Total host + CHR + proxy + BIRD <= `1.7 GiB` (leaving `>= 2.0 GiB` headroom).
    *   **OOM Protection**: QEMU/CHR `OOMScoreAdjust=-900`; `sshd`/`bird`/`wg` `OOMScoreAdjust=-500`; `sing-box` `GOMEMLIMIT=200MiB` & `MemoryMax=320M`; `mirage-rs` `MemoryMax=192M`; `appliance-web` `MemoryMax=128M`; `systemd-journald` `RuntimeMaxUse=24M`.
    *   **Zero tmpfs Buffering for Large Files**: CHR image upload/export streams directly to/from brief USB staging rather than staging copies inside `/run` tmpfs.
    *   **CPU Hygiene**: Remove 2-second `blkid`/`findmnt` polling and merge `appliance-discovery.service` into `appliance-web`. Limit `enable-nic-rps.sh` to avoid fighting KVM vCPU scheduling on 2C/2T hosts.
*   **Rollout, Upgrade & Rollback**:
    *   **Atomic USB Persistence**: Every write to `state.tar.gz`, `cache.tar.gz`, and `images/*.img` uses `write .tmp -> fsync -> atomic mv` while keeping a `.prev` backup and `.sha256` checksum.
    *   **Automatic Boot Fallback**: If `state.tar.gz` or `cache.tar.gz` fails checksum or extraction in `init-bottom`, the loader automatically falls back to `.prev` and logs status to `/dev/kmsg` and `/run/appliance-boot-status.json`.
    *   **Live Network Rollback**: Applying NIC/bridge/VLAN changes triggers a 90-second commit-or-auto-revert timer; unconfirmed changes revert automatically with full command stderr logged to `journald`.
    *   **Legacy v3 Compatibility**: Dropping `persistence` from `LB_BOOTAPPEND_LIVE` guarantees legacy `/rw/` directories on existing USB sticks cannot shadow new SquashFS files; `appliancectl migrate-v3` provides explicit one-time migration to `/v2/`.

--------------------------------------------------------------------------------

### Additional Resources

*   Project architectural constraints and hardware baseline: `./AGENTS.md`
*   Aligned brainstorm brief: `./concepts_brief.md`
*   Target Rust eBPF proxy engine: `/opt/Mirage-rs` (`Cargo.toml`, `README.md`)
*   Current live-build configuration: `./auto/config`, `./config/common`, `./config/binary`, `./config/package-lists/kvm-host.list.chroot`

### Future Improvements

*   **A/B Dual-Slot Signed OTA Sysupgrade**: Partition boot media with dual `/slot-a` and `/slot-b` immutable SquashFS/kernel slots, Ed25519 signature verification, and GRUB `try_once` automatic boot rollback so OS/kernel updates can be uploaded directly from the Web UI without removing the USB stick.
*   **Optional Rust Control Plane**: Once `/opt/Mirage-rs` and three-tier manifest persistence stabilize on hardware, evaluate replacing `appliance-web` + `appliancectl` with a single static Rust binary if removing the Python 3 runtime (~15–20 MB SquashFS) becomes a priority.
*   **Automated RouterOS `.rsc` Text Snapshot**: Optionally pull RouterOS `/export` text configs via SSH/API into `state.tar.gz` as a zero-downtime disaster-recovery supplement to quiesced `chr.img` commits.

--------------------------------------------------------------------------------

## Detailed Implementation Plan

### Target Files to Create, Modify, or Delete

#### Build Configuration, Image Slimming & Wired NIC Drivers

#### 1. `auto/config` (Modify)
*   **Type / Scope**: `live-build` Configuration Script
*   **Proposed Changes**: Disable bulk firmware (`--firmware-chroot false --firmware-binary false`), disable apt recommends and indices (`--apt-recommends false --apt-indices false --apt-source-archives false`), remove `persistence persistence-read-only` from `--bootappend-live` (final args: `boot=live components toram rootdelay=5 intel_iommu=on amd_iommu=on iommu=pt hostname=debian-kvm quiet`), and pass `--chroot-squashfs-compression-type xz` (or `zstd`) so regenerated `config/common`, `config/binary`, and `config/chroot` enforce the `<=320 MB` target.

#### 2. `config/chroot` (Modify)
*   **Type / Scope**: `live-build` Chroot Options
*   **Proposed Changes**: Set `LB_CHROOT_SQUASHFS_COMPRESSION_TYPE="xz"` and export `MKSQUASHFS_OPTIONS="-comp xz -b 1M -Xbcj x86 -e boot/vmlinuz* boot/initrd.img*"` (excluding duplicated kernel/initrd copies from inside `filesystem.squashfs`, reclaiming ~120 MB).

#### 3. `config/package-lists/kvm-host.list.chroot` (Modify)
*   **Type / Scope**: Chroot Package Manifest
*   **Proposed Changes**:
    *   **Keep**: `qemu-system-x86`, `qemu-utils`, `libvirt-daemon-system`, `libvirt-daemon-driver-qemu`, `libvirt-clients`, `iproute2`, `nftables`, `wireguard`, `wireguard-tools`, `tcpdump`, `ethtool`, `firmware-realtek`, `e2fsprogs`, `pciutils`, `usbutils`, `openssh-server`, `python3`, `libjs-xterm`, `curl`, `rsync`, `ca-certificates`, plus build-time-only `linux-headers-amd64`, `build-essential`, `dkms`, `r8168-dkms` (and `r8125-dkms` per Open Question 1).
    *   **Add**: `bird2`, `bpftool`.
    *   **Remove**: `virtinst`, `ovmf`, `bridge-utils`, `irqbalance`, `wireless-regdb`, `attr`, `parted`, `gdisk`, `smartmontools`, `lm-sensors`, `lsof`, `iotop`, `htop`, `tmux`, `avahi-daemon`, `wget`.

#### 4. `config/hooks/live/0100-fix-keys.hook.chroot` (Modify)
*   **Type / Scope**: Chroot Build Hook
*   **Proposed Changes**: Remove build-time `ssh-keygen -A` and `dbus-uuidgen` (keeping SquashFS stateless and removing the `dbus` dependency). Create required runtime directories (`/etc/appliance`, `/etc/appliance/proxy/sing-box`, `/etc/appliance/proxy/mirage-rs`, `/etc/appliance/proxy/dynamic`, `/etc/bird`, `/etc/nftables.d`, `/etc/wireguard` mode `0700`, `/run/vm`), create system user `proxy` (for UID-based loop bypass), remove `qemu-system-i386` binary if co-installed, and disable `networking.service` so `systemd-networkd` is the sole network daemon.

#### 5. `config/hooks/live/0200-dkms-initramfs.hook.chroot` (Modify)
*   **Type / Scope**: Chroot Driver Build-and-Strip Hook
*   **Proposed Changes**: Build `r8168` and `r8125` modules via `dkms autoinstall -k <kver>`; copy compiled `r8168.ko*` and `r8125.ko*` to a temporary directory before purging `build-essential`, `linux-headers-*`, `linux-kbuild-*`, `dkms`, `r8168-dkms`, `r8125-dkms`, `gcc*`, `g++*`, `binutils*`, `libc6-dev`, and `ifupdown`/`dhcpcd-base`; move staged `.ko*` files into `/lib/modules/<kver>/extra/`; run `depmod -a <kver>`; enforce hard build gate verifying `modinfo -k <kver> r8168` and `modinfo -k <kver> r8125`; prune `/usr/share/{doc,man,info,locale}`; rebuild initramfs via `update-initramfs -u -k all` with pruned firmware so `initrd.img <= 50 MB`.

#### 6. `config/includes.chroot/etc/modprobe.d/r8125.conf` (Create)
*   **Type / Scope**: Kernel Module Options
*   **Proposed Changes**: Add `options r8125 aspm=0` alongside existing `blacklist-r8169.conf` so 2.5G RTL8125 NICs disable PCIe ASPM power-saving hangs.

#### 7. `config/includes.chroot/etc/avahi/services/appliance-setup.service` (Delete)
*   **Type / Scope**: Unused Service Advertisement
*   **Proposed Changes**: Delete because `avahi-daemon` is removed during image slimming.

---

#### Early-Boot Hydration & Three-Tier Manifest Persistence

#### 8. `config/includes.chroot/etc/initramfs-tools/scripts/init-premount/factory-reset` & `hooks/factory-reset-deps` (Delete)
*   **Type / Scope**: Legacy OverlayFS Initramfs Scripts
*   **Proposed Changes**: Delete legacy `/ union` `rw/` wipe/restore hooks replaced by `init-bottom/appliance-hydrate`.

#### 9. `config/includes.chroot/etc/initramfs-tools/scripts/init-bottom/appliance-hydrate` (Create)
*   **Type / Scope**: Initramfs Early-Boot Manifest Loader
*   **Proposed Changes**: Runs after `live-boot` mounts `${rootmnt}` and before `switch_root`. Loads USB/ext4 modules, probes `LABEL=persistence` (with bounded retry), mounts read-only, checks `/v2/.factory-reset` (if present, briefly remounts RW to archive/remove `state.tar.gz`, `cache.tar.gz`, and marker, then returns RO). Validates SHA-256 and archive member paths (rejecting `..`, absolute paths, symlinks) before extracting `/v2/state.tar.gz` (fallback `.prev`) and `/v2/cache.tar.gz` (fallback `.prev`) into `${rootmnt}`. Writes structured boot diagnostics to `/dev/kmsg` and `${rootmnt}/etc/appliance/.boot-status.json`, then unconditionally runs `umount` on the USB partition before exiting.

#### 10. `config/includes.chroot/etc/initramfs-tools/hooks/appliance-hydrate-deps` (Create)
*   **Type / Scope**: Initramfs Dependency Hook
*   **Proposed Changes**: Bundles `ext4`, `sd_mod`, `usb-storage`, `uas`, `xhci_hcd`, `ehci_hcd`, and binaries `blkid`, `tar`, `gzip`, `sha256sum` into `initrd.img`.

#### 11. `config/includes.chroot/etc/appliance/persist.manifest` (Create)
*   **Type / Scope**: Declarative Persistence Allowlist
*   **Proposed Changes**: Defines Tier 1 (`state.tar.gz`) allowlist prefixes (`etc/appliance/`, `etc/hostname`, `etc/hosts`, `etc/machine-id`, `etc/ssh/ssh_host_*`, `etc/ssh/sshd_config.d/`, `etc/systemd/network/`, `etc/wireguard/`, `etc/nftables.d/`, `etc/bird/bird.conf`, `etc/libvirt/qemu/`) and Tier 2 (`cache.tar.gz`) allowlist prefixes (`etc/bird/nchnroutes.conf`, `etc/appliance/proxy/dynamic/`), excluding raw `/etc/passwd` and `/etc/shadow`.

#### 12. `config/includes.chroot/usr/local/sbin/appliance-apply-credentials.sh` & `etc/systemd/system/appliance-apply-credentials.service` (+ `multi-user.target.wants/` symlink) (Create)
*   **Type / Scope**: Early-Boot Credential & Identity Unit
*   **Proposed Changes**: Ordered `Before=ssh.service appliance-web.service systemd-networkd.service`. Moves `/etc/appliance/.boot-status.json` to `/run/appliance-boot-status.json`; if `/etc/machine-id` or `/etc/ssh/ssh_host_ed25519_key` is absent (first clean boot), generates unique host identity into RAM; if `/etc/appliance/credentials.shadow` (`0600`) exists, applies the root password hash onto fresh SquashFS `/etc/shadow` via `chpasswd -e` and locks default `user`.

#### 13. `config/includes.chroot/usr/local/sbin/preload-ram-vms.sh` & `etc/systemd/system/vm-ram-preload.service` (Modify)
*   **Type / Scope**: Direct USB-to-RAM VM Image Loader
*   **Proposed Changes**: Ordered `After=appliance-apply-credentials.service` and `Before=libvirtd.service`. Mounts `LABEL=persistence` read-only, copies `/v2/images/*.{img,qcow2,raw,vmdk}` directly into `/run/vm/` (1x RAM copy, verifying optional `.sha256`), and immediately unmounts the USB drive.

#### 14. `config/includes.chroot/etc/systemd/system/appliance-cache-sync.service` & `appliance-cache-sync.timer` (+ `timers.target.wants/` symlink) (Create)
*   **Type / Scope**: Weekly Validated Tier 2 Cache Sync
*   **Proposed Changes**: Weekly systemd timer (`OnCalendar=weekly`, `RandomizedDelaySec=1h`) invoking `appliancectl sync-cache`. Exits with zero USB writes if Tier 2 SHA-256 is unchanged; otherwise validates active proxy config (`sing-box check` / `mirage --check`) and BIRD config (`bird -p` + minimum prefix count >= 100) before atomically updating `/v2/cache.tar.gz` (retaining `.prev`) and immediately unmounting USB.

---

#### Unified Control Core (`appliancectl`) & CLI Wrappers

#### 15. `config/includes.chroot/usr/local/lib/appliance-web/appliancectl.py` (Create)
*   **Type / Scope**: Shared Control-Plane Core Module
*   **Proposed Changes**: Serializes all state mutations via `/run/appliance.lock` (`fcntl.flock`). Exposes programmatic API and CLI subcommands:
    *   `save-state()`: Packs Tier 1 manifest paths + embedded `manifest.json` (`schema_version: 2`) -> mounts `LABEL=persistence` RW -> writes `/v2/state.tar.gz.tmp` + `.sha256` -> `fsync` -> rotates `.prev` -> atomic rename -> `sync` -> `umount`.
    *   `sync-cache()`: Validates Tier 2 dynamic files, checks SHA-256 drift, and atomically updates `/v2/cache.tar.gz` -> `umount`.
    *   `unsaved-diff()`: Compares live Tier 1 manifest paths against the recorded digest in `/run/appliance-last-saved.json` and reports modified/untracked status.
    *   `export-stream(include_images)` / `import-stream(stream)`: Streams archives directly from/to brief USB staging with strict path-traversal, symlink, size, and SHA-256 validation (zero `/run` tmpfs buffering).
    *   `commit-vm(name)`: Sends ACPI `virsh shutdown <name>` (bounded wait), mounts USB RW, atomically copies `/run/vm/<disk>` -> `/v2/images/<disk>.tmp` -> `fsync` -> rotates `.prev` -> rename -> `umount`, and runs `virsh start <name>`.
    *   `firstboot-mark()`: Writes `/v2/.factory-reset` atomically and unmounts USB.
    *   `migrate-v3()`: One-time helper importing allowlisted files from legacy USB `/rw/` into `/v2/state.tar.gz` and renaming `/rw/` -> `/rw.legacy/`.
    *   `proxy-switch(engine)` / `proxy-validate(engine)`: Validates and switches between `sing-box.service` and `mirage-rs.service`.

#### 16. `config/includes.chroot/usr/local/sbin/save-config`, `firstboot`, `appliance-init` (Modify) & `commit-vm` (Create)
*   **Type / Scope**: CLI Administration Scripts
*   **Proposed Changes**: Refactor `save-config` and `firstboot` into thin wrappers invoking `appliancectl` (removing all OverlayFS xattr/`drop_caches` remount code). Add `commit-vm` CLI wrapper for `appliancectl commit-vm`. Update `appliance-init` to write `/etc/appliance/credentials.shadow` (`0600`) alongside `chpasswd` and invoke `appliancectl save-state`.

---

#### Networking, VFIO, eBPF, BIRD eBGP, Proxy Seam & OOM Guardrails

#### 17. `config/includes.chroot/etc/sysctl.d/99-appliance-forwarding.conf` (Modify)
*   **Type / Scope**: Kernel Sysctl Tuning
*   **Proposed Changes**: Retain `net.ipv4.ip_forward = 1`, add `net.ipv4.conf.all.send_redirects = 0`, `net.ipv4.conf.default.send_redirects = 0`, `net.ipv4.conf.all.rp_filter = 2`, `net.ipv4.conf.default.rp_filter = 2`, and `net.core.bpf_jit_enable = 1`.

#### 18. `config/includes.chroot/etc/systemd/network/99-appliance-default-dhcp.network` (Modify)
*   **Type / Scope**: Unconfigured Boot Fallback Network Unit
*   **Proposed Changes**: Keep DHCP on wired interfaces when no `/etc/appliance/network.json` is hydrated, and add a deterministic secondary recovery address (`Address=192.168.100.2/24`) so headless operators can reach the first-boot Web UI without an upstream DHCP server.

#### 19. `config/includes.chroot/etc/systemd/system/appliance-vfio.service` (Modify)
*   **Type / Scope**: VFIO Boot Ordering Unit
*   **Proposed Changes**: Add `Before=systemd-networkd.service` (in addition to `Before=libvirtd.service`) so VFIO PCI BDF unbinding completes before `systemd-networkd` touches physical NICs.

#### 20. `config/includes.chroot/usr/local/sbin/enable-nic-rps.sh` & `etc/systemd/system/nic-rps-tuning.service` (Modify)
*   **Type / Scope**: NIC Queue Tuning
*   **Proposed Changes**: Replace inline `python3` bitmask calculation with pure shell arithmetic, order `After=appliance-vfio.service systemd-networkd.service`, and avoid indiscriminate cross-core RPS spraying on 2C/2T hosts when KVM vCPUs share the same 2 threads.

#### 21. `config/includes.chroot/etc/systemd/system/sys-fs-bpf.mount` (+ `sysinit.target.wants/` symlink) (Create)
*   **Type / Scope**: eBPF Filesystem Mount Unit
*   **Proposed Changes**: Mounts `bpffs` at `/sys/fs/bpf` during early boot (`DefaultDependencies=no`) so `/opt/Mirage-rs` can pin eBPF maps and attach `sk_lookup`/`tc_divert`/XDP programs.

#### 22. `config/includes.chroot/etc/bird/bird.conf` & `etc/bird/nchnroutes.conf` (Create)
*   **Type / Scope**: BIRD 2 eBGP Configuration Baseline
*   **Proposed Changes**: Ship default BIRD 2 eBGP config (`router id 10.254.0.2`, `protocol static overseas_routes` including `/etc/bird/nchnroutes.conf`, `protocol bgp ros_chr` peering `10.254.0.2` AS `65002` <-> `10.254.0.1` AS `65001` with `hold time 15`, `keepalive time 5`, `import none`, and `export filter` setting `bgp_next_hop = 10.254.0.2;`), plus an empty placeholder `/etc/bird/nchnroutes.conf`.

#### 23. `config/includes.chroot/etc/systemd/system/sing-box.service` & `mirage-rs.service` (Create)
*   **Type / Scope**: Mutually-Exclusive Swappable Proxy Units
*   **Proposed Changes**: Both run under `User=proxy` with `AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW`, declare `Conflicts=` with each other, and hook `ExecStartPost` (`birdc enable ros_chr`) and `ExecStopPost` (`birdc disable ros_chr` + flush `table inet appliance_proxy`) for fail-open route withdrawal. `sing-box.service` sets `Environment=GOMEMLIMIT=200MiB`, `MemoryHigh=256M`, `MemoryMax=320M`; `mirage-rs.service` requires `sys-fs-bpf.mount` and sets `MemoryHigh=128M`, `MemoryMax=192M`.

#### 24. `config/includes.chroot/etc/systemd/system/{libvirtd,bird,ssh}.service.d/oom.conf` (Create) & `etc/systemd/journald.conf.d/volatile.conf` (Modify)
*   **Type / Scope**: 4 GB RAM OOM & Log Guardrails
*   **Proposed Changes**: Set `OOMScoreAdjust=-900` on `libvirtd.service`, `OOMScoreAdjust=-500` on `bird.service` and `ssh.service`, and lower `RuntimeMaxUse=24M` in `volatile.conf`.

---

#### Control Plane (`appliance-web`), Managers & Frontend UI

#### 25. `config/includes.chroot/etc/systemd/system/appliance-discovery.service` (+ `multi-user.target.wants/` symlink) (Delete) & `appliance-web.service` (Modify)
*   **Type / Scope**: Single-Process Web & Discovery Service
*   **Proposed Changes**: Delete the standalone `appliance-discovery.service` (eliminating ~25–35 MiB duplicate Python RSS) and run `appliance-web --mode both` with `MemoryMax=128M`.

#### 26. `config/includes.chroot/usr/local/lib/appliance-web/network_mgr.py` (Modify)
*   **Type / Scope**: NIC Role & Networkd Manager
*   **Proposed Changes**: Migrate `/etc/appliance/network.json` to `schema_version: 2` keyed by PCI BDF with exclusive `role` (`macvtap-wan`, `vfio-passthrough`, `bridge-member`, `host-direct`, `unassigned`). Support `br-transit` (`internal: true`, `10.254.0.2/30`) and IP-less `macvtap-wan` `.network` generation. Extend session-aware anti-lockout to inspect both physical NICs and `br-lan` enslaved ports, flush incidental DHCP/link-local IPs when switching a NIC to `macvtap-wan` or `vfio-passthrough`, and log all `ip`/`networkctl` apply and rollback stderr to `journald`.

#### 27. `config/includes.chroot/usr/local/lib/appliance-web/vm_mgr.py` (Modify)
*   **Type / Scope**: KVM / libvirt & VFIO Manager
*   **Proposed Changes**: Fix `/run/vm/*` disk XML driver to `cache='writeback'` (resolving tmpfs `EINVAL`); support `<interface type='direct'>` `macvtap` attachment (`vhost-net`); preserve SMBIOS `<uuid>` and fixed MAC addresses across VM re-definitions (protecting CHR licenses); replace `_active_ip_netdevs()` with session-aware active management NIC + IOMMU group peer locking (fixing grayed-out `enp1s0`); delegate disk commit action to `appliancectl.commit_vm()`.

#### 28. `config/includes.chroot/usr/local/lib/appliance-web/wg_fw_mgr.py` (Modify)
*   **Type / Scope**: WireGuard & nftables Manager
*   **Proposed Changes**: Default WireGuard to management-only (`auto_fw_forward=False`, `auto_fw_nat=False`); restrict `table inet appliance_fw` to host/management policy (allowing SSH/Web UI on `br-lan` + `wg0`, allowing BGP TCP/179 on `br-transit`, dropping `wg0` forwarding, exempting `wg0` and LAN management from proxy capture); never flush or overwrite `table inet appliance_proxy`.

#### 29. `config/includes.chroot/usr/local/lib/appliance-web/backup_mgr.py` (Modify)
*   **Type / Scope**: Backup & Restore API Module
*   **Proposed Changes**: Remove `/run` tmpfs staging and `tempfile.mktemp` calls; delegate Tier 1 (`state.tar.gz`) and optional Tier 3 (`images/`) streaming export/import directly to `appliancectl`.

#### 30. `config/includes.chroot/usr/local/lib/appliance-web/metrics_logs_mgr.py` (Modify)
*   **Type / Scope**: On-Demand Pipeline Telemetry & Log Reader
*   **Proposed Changes**: Remove the continuous 2-second `blkid`/`findmnt` polling thread. Implement on-demand snapshot queries reading `/proc/mounts`, `os.statvfs`, `/run/appliance-boot-status.json`, `birdc show protocols all ros_chr` (BGP session state + prefix count), active proxy engine status/RSS, `nft list counters`, `wg show` handshake age, and `appliancectl.unsaved_diff()`. Add `bird`, `sing-box`, `mirage-rs`, and `appliance-cache-sync` to `LOG_UNITS`.

#### 31. `config/includes.chroot/usr/local/sbin/appliance-web` & `usr/local/share/appliance-web/{index.html,app.js,app.css,i18n.js}` (Modify)
*   **Type / Scope**: Web Backend & Frontend UI
*   **Proposed Changes**:
    *   Remove full-root `/api/files/*` endpoints and File Manager tab (eliminating arbitrary filesystem exposure) and remove continuous Canvas chart polling; rate-limit UDP discovery replies without spawning `virsh`/`blkid`.
    *   Pass `active_host_ip` (`request.getsockname()[0]`) to both network and VFIO endpoints.
    *   Add endpoints and UI controls for: single-glance side-router pipeline status + **Unsaved Changes** badge, mutually-exclusive per-NIC role editor (`macvtap-wan` / `vfio` / `br-lan` / `br-transit`), **Commit CHR to USB** button, Proxy Engine switcher + raw config editor + syntax check (`sing-box` / `mirage-rs`), BIRD eBGP + `nchnroutes` status/upload, and unified `state.tar.gz` + `images/` streaming backup/restore.
    *   Retain `libjs-xterm` + `pty_ws.py` browser emergency terminal (`Host Shell` and `virsh console`).

---

#### Tests & Documentation

#### 32. `tests/test_v4_appliance.py` (Create)
*   **Type / Scope**: Unit & Invariant Test Suite
*   **Proposed Changes**: Automated Python tests covering: `appliancectl` manifest pack/unpack, SHA-256 verification, `.prev` fallback, path-traversal/symlink rejection, `unsaved-diff`; `network_mgr` v2 exclusive PCI-BDF role state machine, `macvtap-wan` + `br-transit` rendering, session-aware anti-lockout (both physical NIC and `br-lan`); `vm_mgr` `cache='writeback'` XML, `macvtap` `<interface type='direct'>`, session-aware VFIO locking; `wg_fw_mgr` `table inet appliance_fw` isolation + BGP TCP/179 + management-only `wg0`.

#### 33. `AGENTS.md` (Modify)
*   **Type / Scope**: Project Engineering Instructions
*   **Proposed Changes**: Update architecture baseline from legacy `/ union` `persistence-read-only` to the v4 three-tier manifest model (`state.tar.gz` / `cache.tar.gz` / `images/`), wired `r8168` + `r8125` build-and-strip hook, and BIRD eBGP + swappable proxy seam.

---

### Verification Plan

*   **Compilation / Build Gates**:
    *   `lb clean && lb config && lb build` exits `0`.
    *   **Image Size Gate**: `binary/live/filesystem.squashfs <= 320 MB` and `binary/live/initrd.img-* <= 50 MB`.
    *   **Initramfs & Driver Gate**: `TMPDIR=/tmp lsinitramfs binary/live/initrd.img-*` confirms `r8168.ko*`, `r8125.ko*`, `scripts/init-bottom/appliance-hydrate`, `blkid`, `tar`, `gzip`, `sha256sum`; zero `gcc`/`linux-headers`/`qemu-system-gui`/`firmware-amd-graphics` packages in `live-image-amd64.packages`.
    *   **Bootloader Gate**: `binary/boot/grub/grub.cfg` and `binary/isolinux/live.cfg` contain `toram rootdelay=5 intel_iommu=on amd_iommu=on iommu=pt` with 3-second timeout and **no** `persistence persistence-read-only`.
*   **Static Analysis & Linting**:
    *   `bash -n` on all shell scripts, hooks, and `init-bottom/appliance-hydrate`.
    *   `PYTHONDONTWRITEBYTECODE=1 python3 -m py_compile` on `appliance-web` and all modules under `usr/local/lib/appliance-web/`.
    *   `node --check` on `i18n.js` and `app.js`, i18n key completeness check, zero CRLF check, zero `__pycache__` in `config/includes.chroot/`.
*   **Unit Tests**:
    *   Run `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v` (100% pass across all persistence, NIC role, VFIO lock, VM XML `cache='writeback'`, and `nftables`/BGP invariants).
*   **E2E / Real-Hardware Acceptance (Intel N3340 4 GB + USB Flash)**:
    1.  **CUJ 1 (Headless Fresh-USB Restore)**: Boot blank USB without monitor; reach fallback IP `192.168.100.2:8080` (or DHCP), upload `state.tar.gz` + `chr.img`, reboot, verify `findmnt /dev/sd*` shows `LABEL=persistence` is **unmounted** and `/run/appliance-boot-status.json` reports healthy hydration.
    2.  **CUJ 2 (NIC Roles & VFIO)**: Assign `enp1s0` -> `macvtap-wan` and `enp2s0` -> `br-lan` without `"already bridged"` error; verify `enp1s0` is selectable in VFIO UI when session is on `enp2s0`; verify intentional lockout triggers 90s auto-rollback.
    3.  **CUJ 3 (CHR Boot & Quiesced Commit)**: Verify RouterOS CHR boots cleanly from `/run/vm/chr.img` (`cache='writeback'`), retains P1/P10 UUID/MAC, and `Commit CHR to USB` persists changes across reboot in ~10–15s.
    4.  **CUJ 4 (BGP + Proxy Fail-Open + eBPF)**: Verify `birdc show protocols all ros_chr` reaches `Established` over `br-transit` with `nchnroutes` prefix count exported; verify overseas traffic succeeds with zero loop; stop `sing-box` and confirm BIRD withdraws routes within seconds; verify `/sys/fs/bpf` is mounted (`mount | grep bpffs`) and `bpftool prog list` runs cleanly for `/opt/Mirage-rs`.
    5.  **CUJ 5 (RAM Budget & Weekly Cache Sync)**: Verify steady-state `free -m` stays `<= 1.7 GiB` used (`>= 2.0 GiB` available) under active CHR + proxy + BIRD load, and `systemctl start appliance-cache-sync.service` validates and atomically writes `/v2/cache.tar.gz` then leaves USB unmounted.

--------------------------------------------------------------------------------

*Drafted with EGM*
