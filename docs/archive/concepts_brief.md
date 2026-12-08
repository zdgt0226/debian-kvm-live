# Stripped-Down RAM-Resident Debian 13 (Trixie) KVM & Transparent Gateway Appliance

* **Author:** lunksana
* **Date:** 2026-11-25

## Overview

This redesign reshapes `debian-kvm-live` (`/opt/debian-kvm-live`) into a minimal, RAM-resident Debian 13 (Trixie) appliance built for low-power, diskless USB hosts (current target: Intel Celeron N3340, 2 cores / 2 threads, 4 GB RAM, dual Realtek RTL8111E/RTL8168E GbE ports; future targets include 2.5G RTL8125 platforms and additional headless VMs).

The appliance replaces an earlier Alpine diskless setup that met CPU and memory limits but lost edits or failed to boot after OS upgrades. In the finalized target architecture:

* **Main Router & Additional Headless VMs (KVM):** MikroTik RouterOS CHR runs in RAM (`/run/vm/`) as the primary router (WAN exit, LAN DHCP) managed by **stripped `libvirt` (`--no-install-recommends`) + `qemu-system-x86_64`** so future headless VMs remain supported with minimal footprint. WAN attaches to CHR via **`macvtap`** (default on N3340) while **VFIO PCIe passthrough** remains supported for future compatible hardware platforms.
* **Transparent Gateway Side-Router (Debian Host):** The host runs a swappable proxy engine (initially `sing-box`, later `/opt/Mirage-rs` with eBPF), connects to RouterOS over an internal point-to-point `br-transit` link (`10.254.0.0/30`), exports `nchnroutes`-generated overseas routes to RouterOS via **BIRD eBGP**, enforces host `nftables`, runs WireGuard strictly for remote management access, and provides minimal status monitoring, a browser emergency terminal (`libjs-xterm` + `pty_ws.py`), and a lightweight headless Web UI for unified config/image export and import.
* **Upgrade-Safe Three-Tier Persistence:** Full-root OverlayFS (`/ union` with a blacklist) is replaced by an OpenWrt `sysupgrade`-style explicit manifest whitelist split into three artifacts on `LABEL=persistence` (`state.tar.gz` golden config, weekly validated `cache.tar.gz` for auto-updated subscriptions/routes, and `images/` VM disks), loaded at early boot with the USB partition immediately unmounted during runtime.

## Analysis

Seven independent review lenses (`egm-design`, `egm-codebase-details`, `egm-zoom-out`, `egm-comprehension`, `egm-implementation-readiness`, `egm-structural`, `egm-inventive-catalyst`) audited the hypothesis and `/opt/debian-kvm-live` (including `/opt/Mirage-rs`), followed by iterative author alignment. Below is the finalized technical analysis.

### 1. Network Attachment (`macvtap` WAN, `br-lan`, `br-transit`) & Hardware Drivers (`r8168` + `r8125`)

* **`macvtap` WAN Contract & Caveat:** Attaching physical WAN (`enp1s0`) to RouterOS CHR via `macvtap` (`virtio-net` + `vhost-net`) avoids host bridge overhead, retains host `r8168`/`r8125` driver stability, avoids CHR bare-metal Realtek driver gaps, and avoids Apollo Lake IOMMU grouping and RTL8168E FLR reset hangs. **Constraint:** Linux `macvtap` does not allow direct Host <-> Guest communication over the same physical interface; therefore, `macvtap` is used strictly for WAN, LAN (`enp2s0`) stays on Linux Bridge `br-lan`, and Host <-> CHR dynamic routing + proxied traffic uses a dedicated internal bridge `br-transit` (`10.254.0.0/30`, no physical NIC attached).
* **Retaining VFIO for Future Platforms:** Keep `apply-vfio-bindings.sh` + `appliance-vfio.service` (ordered `Before=systemd-networkd.service` to fix the boot race) and replace `_active_ip_netdevs()` (`vm_mgr.py:526-544`) with a **session-aware management lock** that locks only the interface carrying the active Web/SSH session (plus true IOMMU group peers of that interface), rather than locking every NIC carrying an incidental DHCP or `169.254.x.x` link-local IP.
* **Fix Bridge vs. Direct NIC Mutual Exclusion:** Replace the separate `bridges[]` and `direct[]` lists in `network_mgr.py` and `app.js` with a **single mutually-exclusive per-NIC role model** keyed by PCI BDF (`macvtap-wan` | `vfio-passthrough` | `bridge-member` | `host-direct` | `unassigned`). This makes `"Interface 'enp2s0' is already bridged to br-lan"` unrepresentable. Disable legacy `networking.service` (`ifupdown` + `dhcpcd-base`) so `systemd-networkd` is the sole network manager, and extend the anti-lockout guard to cover management sessions running over `br-lan`.
* **Wired-Only Dual Driver Support (`r8168` + `r8125`):** Build both `r8168-dkms` (RTL8111E/8168E) and `r8125-dkms` (RTL8125 2.5G, with `options r8125 aspm=0` and `r8169` blacklisted) during the chroot hook, extract both compiled `.ko*` modules (~300 KB total), purge `build-essential`/`linux-headers-amd64`/`dkms`, restore the `.ko*` modules, and run `depmod -a` + `update-initramfs -u`. Ship only `firmware-realtek` (no Wi-Fi or GPU firmware).

### 2. Image Slimming, 4 GB RAM Budget & Stripped `libvirt` Stack

* **Verified Bloat Sources in Current 898 MB SquashFS (`live-image-amd64.packages`, 744 packages):**
  * `LB_APT_RECOMMENDS="true"` (`config/common:16`) pulls `qemu-system-gui`, `mesa`, `libllvm19`, `libgtk-3`, `gstreamer1.0`, `pocketsphinx-en-us`, Ceph (`librados2`/`librbd1`), GlusterFS, `lvm2`, `open-iscsi`, `swtpm`, `apparmor`, `polkitd`, and unused `virtinst`.
  * `--firmware-chroot true` (`auto/config:11`) pulls ~250–400 MB of GPU/Wi-Fi firmware and bloats `initrd.img` to 108 MB.
  * `build-essential` / `gcc-14` / `g++-14` / `lto-dump-14` / `linux-headers-amd64` / `dkms` (~400+ MB uncompressed) remain inside SquashFS after building `r8168.ko`.
  * `LB_APT_INDICES="true"` (`config/binary:10`) bakes ~28 MB of apt lists; `/boot/vmlinuz*` and `/boot/initrd.img*` (~120 MB) are duplicated inside `filesystem.squashfs`; `qemu-system-i386` (29 MB), `smartmontools`, `parted`, `gdisk`, `avahi-daemon`, `bridge-utils`, `wget`, and `lm-sensors` are unneeded.
  * `appliance-discovery.service` runs a redundant second Python 3 interpreter (~25–35 MiB RSS) when `appliance-web` already supports `--mode both`.
* **Headless Multi-VM Virtualization Stack (Locked):**
  * Use **stripped `libvirt-daemon-system` + `libvirt-daemon-driver-qemu` + `libvirt-clients` + `qemu-system-x86_64`** installed with `LB_APT_RECOMMENDS="false"` (excluding `qemu-system-gui`, `qemu-system-i386`, `virtinst`, `lvm2`, `open-iscsi`, `swtpm`, `apparmor`, `polkitd`, `dnsmasq-base`). This adds only ~25–35 MB compressed to SquashFS and ~30–40 MiB RAM while preserving `virsh`, `macvtap` (`<interface type='direct'>`), VFIO `<hostdev>`, `virsh console` (for the retained Web terminal), and multi-VM headless support without rewriting `vm_mgr.py`.
  * **Mandatory Fix (`vm_mgr.py:383`):** Change `/run/vm/*` tmpfs disk driver from `cache='none'` (`O_DIRECT`, which returns `EINVAL` on Linux `tmpfs`) to `cache='writeback'` (or `cache='unsafe'`).
* **Target 4 GB RAM Budget (SquashFS ~240–320 MB with `xz`/`zstd`):**
  * `toram` SquashFS: ~240–320 MiB
  * Kernel + systemd + active page cache + conntrack: ~250–350 MiB
  * RouterOS CHR (256–512 MiB guest + 64–128 MiB `/run/vm` single copy + QEMU + stripped `libvirtd`): ~480–740 MiB
  * Proxy engine (`sing-box` with `GOMEMLIMIT=200MiB`, later `Mirage-rs` ~30–80 MiB) + BIRD (~30–60 MiB) + `journald` (`24M`) + single-process/socket-activated Python Web UI (0–30 MiB): ~150–320 MiB
  * **Steady-state total:** ~1.2–1.7 GiB, leaving ~2.0–2.6 GiB headroom, protected by `OOMScoreAdjust=-900` on QEMU/CHR and `MemoryMax=` caps on proxy/Web units.

### 3. `nchnroutes` + BIRD eBGP + `br-transit` + eBPF Readiness (`/opt/Mirage-rs`)

* **`nchnroutes` -> BIRD eBGP Contract (Locked):**
  * `nchnroutes` continues generating its standard BIRD `protocol static` include file (`/etc/bird/nchnroutes.conf`) with **no route-file format change**.
  * BIRD 2 exports `overseas_routes` to RouterOS CHR over **`br-transit` (`10.254.0.0/30`)** using eBGP (Host `10.254.0.2` AS `65002` <-> CHR `10.254.0.1` AS `65001`, `hold time 15`, `keepalive time 5`, `import none`, `export filter` rewriting `bgp_next_hop = 10.254.0.2;`). BGP sends incremental TCP updates instead of OSPF's 30-minute Type-5 LSA floods, lowering CPU and RAM load on 2C/2T N3340 hardware.
  * **Mandatory RouterOS v7 Anti-Loop Contract:** Create a dedicated `direct-wan` routing table with WAN default route, and add routing rules matching Host source IPs (`10.254.0.2/32` and Host `br-lan` static IP) with `action=lookup-only-in-table table=direct-wan`. This guarantees outbound connections initiated by `sing-box`/`Mirage-rs` always exit WAN directly and never loop back into the BGP overseas routes.
  * **Fail-Open Proxy Liveness Gating:** Bind BIRD BGP session export to proxy readiness (`ExecStopPost` disables `ros_chr` / `overseas_routes` via `birdc` or stops BGP session on proxy failure), withdrawing overseas routes from RouterOS within seconds instead of blackholing traffic.
  * **Host Sysctl & Firewall Rules:** Set `send_redirects=0` and loose `rp_filter=2` on `br-transit`/`br-lan`; allow TCP port `179` (BGP) on `br-transit` in `table inet appliance_fw`; exempt management WireGuard (`wg0`) and LAN management subnets from proxy capture.
* **eBPF Readiness for `/opt/Mirage-rs`:** Verified in `/opt/Mirage-rs/Cargo.toml` and `README.md`: `Mirage-rs` headless mode (`--no-default-features --features ebpf`) uses `sk_lookup`, `tc_divert`, and XDP DNS. Debian Trixie kernel `6.12` already includes BPF/BTF CO-RE support; the base image mounts `/sys/fs/bpf` (`bpffs` via `sys-fs-bpf.mount`), keeps `iproute2`, and includes `bpftool` (~1 MB) for 3 AM diagnostics—zero runtime LLVM/clang. Isolate proxy capture rules in `table inet appliance_proxy` (flushed on `ExecStopPost`) and use mutually exclusive systemd units (`Conflicts=`) between `sing-box.service` and `mirage-rs.service`.

### 4. Three-Tier Persistence, Weekly Validated Cache Sync & CHR Disk Commit

* **Drop `live-boot` `persistence` Completely:** Remove `persistence persistence-read-only` from `LB_BOOTAPPEND_LIVE`. Hydrate state during `initramfs` `init-bottom` (or earliest pre-network stage) from `LABEL=persistence` into RAM tmpfs, log structured restore diagnostics to `/dev/kmsg` and `/run/appliance-boot-status.json`, and **immediately unmount the USB partition** before normal operation.
* **Three-Tier Layout on `LABEL=persistence`:**
  1. **`state.tar.gz` (+ `.prev` rollback + `.sha256`, <5 MB):** Manual golden config bundle driven by `/etc/appliance/persist.manifest` (NIC roles, VM XMLs with pinned SMBIOS UUID & MACs, BIRD config, proxy config, WireGuard keys, SSH host keys & `machine-id`, and root password hash injected via `chpasswd -e`—never raw `/etc/passwd` or `/etc/shadow`). **Web UI Config Export/Import uses this exact bundle format.**
  2. **`cache.tar.gz` (+ `.prev` + `.sha256`, weekly validated atomic write-back):** Stores auto-updated proxy subscriptions, GeoIP/Rule-Sets, and `nchnroutes` prefix tables. Runtime updates refresh in RAM immediately; a **weekly** systemd timer checks SHA-256 drift, runs mandatory pre-write validation (`sing-box check`/`mirage --check`, `bird -p`, non-empty prefix floor), and only if valid and changed briefly mounts USB RW (~1s), atomically writes `cache.tar.gz.tmp` -> `fsync` -> `mv` (keeping `.prev`), and immediately unmounts USB. At ~52 writes/year (~250 MB/year), flash wear is negligible while preventing stale/expired subscription URLs after long uptimes and never risking golden `state.tar.gz`.
  3. **`images/` (VM Disk Templates, e.g. `chr.img` + `chr.img.prev`):** Loaded directly from USB into `/run/vm/` at boot (single RAM copy, zero double-caching), keeping config saves instant and avoiding `/run` tmpfs `ENOSPC` during Web backup streaming.
* **Safe RouterOS CHR Disk Commit Workflow:** Live RouterOS changes run in `/run/vm/chr.img` RAM with zero USB wear. After editing RouterOS, an explicit **"Commit CHR to USB"** action (Web UI + CLI) cleanly shuts down CHR via ACPI (~5–8s), atomically writes `/run/vm/chr.img` -> USB `images/chr.img.tmp` -> `fsync` -> `rename` (preserving `chr.img.prev`), unmounts USB, and restarts CHR (~10–15s total blip, 100% crash-consistent, preserves CHR P1/P10 license). Optionally supplement with zero-downtime RouterOS `/export` `.rsc` snapshots inside `state.tar.gz`.

### 5. Inventive Contradictions & Ideal Final Result (IFR)

| Contradiction | Suggested Catalog Pattern / Transform | Secondary Trade-Offs | Ideal Final Result (IFR) |
| :--- | :--- | :--- | :--- |
| **Unmounted USB vs. Auto-Updated Subscriptions & `nchnroutes`:** Unmounting USB prevents flash wear and enables hot-swap, but long uptimes risk stale subscription URLs on reboot. | **Separation in Space (Golden State vs. Dynamic Cache) + Weekly Validated Action:** Isolate dynamic artifacts in `cache.tar.gz`, synced weekly only after passing syntax/prefix validation + SHA-256 change check via brief mount-write-umount. | Up to 7 days of cache lag if rebooted offline mid-week (immediately refreshed once WAN returns). | USB stays unmounted 99.99% of the time (~52 writes/year); auto-updates can never corrupt golden `state.tar.gz`; reboots never fail on expired baseline subscriptions. |
| **Immutable OS vs. Mutable User State:** Full-root `/ union` OverlayFS shadows upgraded Debian/kernel files. | **Separation in Space + Prior Action:** Hydrate explicit manifest `state.tar.gz` + `chpasswd -e` root hash into pure tmpfs in `init-bottom`; unmount USB before `switch_root`. | Files edited outside the manifest do not survive reboot; requires an "Unsaved / Untracked Changes" check in CLI & Web UI. | OS/kernel SquashFS upgrades never collide with stale `/etc` or `/var`; Web backup *is* the persistence bundle. |
| **Out-of-Tree `r8168` + `r8125` Drivers vs. 4 GB `toram` RAM:** DKMS drags ~400 MB of compiler/headers into RAM. | **Separation in Time (Build vs. Run):** Build both `.ko` modules in chroot hook, extract them, purge toolchain/headers/DKMS, restore modules, run `depmod` + `update-initramfs`. | Live host cannot compile kernel modules on the fly. | Zero compiler bytes in SquashFS or RAM while supporting both 1G (`r8168`) and 2.5G (`r8125`) NICs out of the box. |
| **Multi-VM Flexibility vs. 4 GB RAM Budget:** Full `libvirt` with Debian Recommends pulls desktop/Ceph/LVM bloat. | **Extraction / Taking Out:** Disable `LB_APT_RECOMMENDS`, keep headless `qemu-system-x86_64` + stripped `libvirt` (~25–35 MB SquashFS) and `libjs-xterm` (456 KB) for emergency serial console. | Drops GUI/SPICE/OVMF desktop features (unneeded for headless VMs). | Multi-VM headless capability and browser serial rescue preserved inside a <=320 MB SquashFS. |
| **Proxy Failure / Engine Swap vs. Dynamic Routing:** BIRD keeps steering overseas traffic to a dead or swapping proxy. | **Feedback / Self-Service + Intermediary:** Dedicated `br-transit`, BIRD eBGP, isolated `table inet appliance_proxy`, `bpffs` mounted for `Mirage-rs`, and BIRD export gated on proxy readiness. | Needs short hold-down timer to prevent BGP flaps on rapid restarts. | Proxy crash or `sing-box` -> `Mirage-rs` swap withdraws routes in seconds (fail-open) while LAN, CHR WAN, and management WireGuard stay up. |

## Goals vs. Non-Goals

* **In-Scope Goals:**
  * Slim SquashFS from 898 MB to <=320 MB (`LB_APT_RECOMMENDS="false"`, `--firmware-chroot false` with `firmware-realtek` only, wired-only `r8168` + `r8125` build-and-strip hook, exclude duplicated `/boot` kernel/initrd, drop unused packages/daemons, `xz`/`zstd` compression, merge `appliance-discovery` into `appliance-web`).
  * Implement three-tier manifest persistence (`state.tar.gz` + `.prev` + `.sha256` unified with Web UI export/import, weekly validated `cache.tar.gz`, separate `images/`), loaded at early boot with immediate USB unmount and deterministic unconfigured fallback IP.
  * Retain stripped `libvirt` (`--no-install-recommends`) + `qemu-system-x86_64` for headless multi-VM support, with `macvtap` WAN default, fixed session-aware VFIO passthrough for future platforms, mutually-exclusive per-NIC role model, tmpfs `cache='writeback'` fix, and safe quiesced CHR disk commit workflow (preserving UUID/MAC).
  * Deliver the side-router data plane: `br-transit` (`10.254.0.0/30`), BIRD eBGP exporting `nchnroutes` with proxy-liveness fail-open gating, isolated `table inet appliance_proxy` + `table inet appliance_fw`, `/sys/fs/bpf` (`bpffs`) + `bpftool` for `/opt/Mirage-rs`, and management-only WireGuard (`wg0`) exempted from proxy capture.
  * Retain browser Web Terminal (`libjs-xterm` + `pty_ws.py`) for emergency host shell and VM serial console recovery, paired with single-glance pipeline monitoring (CHR, BIRD BGP session/prefix count, active proxy engine/RSS, `nftables` counters, WG handshake, unsaved-config digest) and 4 GB RAM OOM/streaming upload guardrails.

* **Out-of-Scope Non-Goals:**
  * Desktop/GUI virtualization (QEMU GUI/GTK/SPICE/OpenGL/Mesa, Ceph/GlusterFS storage backends, Windows desktop VMs).
  * Wi-Fi hardware support or non-Realtek GPU/wireless firmware blobs.
  * Custom out-of-tree Linux kernel builds (such as `pcie_acs_override`).
  * Immediate Rust rewrite of `appliance-web` (keep stripped Python 3 stdlib; focus Rust effort on `/opt/Mirage-rs`).
  * `sing-box`-specific JSON form editors in Web UI or full-root arbitrary Web File Manager.
  * Host-side general-purpose WireGuard NAT exit routing (CHR handles main NAT/routing).

## Alternatives Weighed

1. **WAN Attachment to RouterOS CHR**
   * *`macvtap` (`virtio-net` + `vhost-net`) default + VFIO retained for future platforms:* **Selected by author.** Avoids Apollo Lake IOMMU/FLR traps and CHR Realtek guest driver gaps on N3340 while preserving VFIO for compatible hardware.
   * *VFIO-only:* Rejected because RTL8111E/8168E lacks reliable CHR guest driver and FLR reset support.

2. **Virtualization Suite (CHR + Future Headless VMs)**
   * *Stripped `libvirt` (`--no-install-recommends`) + `qemu-system-x86_64`:* **Selected by author.** Adds only ~25–35 MB compressed SquashFS and ~30–40 MiB RAM while keeping standard `virsh`, `macvtap`, VFIO, `virsh console`, and multi-VM support.
   * *Pure `qemu-system-x86_64` systemd units:* Rejected by author to preserve standard multi-VM headless management without writing custom QEMU orchestration scripts.

3. **BIRD Routing Protocol (`nchnroutes` -> RouterOS CHR)**
   * *BIRD eBGP over `br-transit`:* **Selected by author.** Reuses the existing `nchnroutes` static route file unchanged, sends incremental TCP updates, and avoids OSPF 30-minute Type-5 LSA floods on 2C/2T N3340.
   * *BIRD OSPF:* Rejected for large `nchnroutes` tables due to periodic LSA refresh overhead and hello-flap risk under CPU load.

4. **Auto-Updated Subscriptions & Route Lists with Unmounted USB**
   * *Weekly validated atomic `cache.tar.gz` write-back (with `.prev` rollback and SHA-256 diff check):* **Selected by author.** Prevents subscription URL expiry after long uptimes while keeping USB unmounted 99.99% of the time (~52 writes/year) and isolated from golden `state.tar.gz`.
   * *Pure RAM-only updates without periodic cache write-back:* Rejected by author because long uptimes without reboot can leave baseline subscription URLs expired on next reboot.
   * *Always-mounted USB (`live-boot` persistence):* Rejected due to flash wear, `remount,ro` busy failures, and inability to hot-swap USB.

5. **Web Terminal (`libjs-xterm` + `pty_ws.py`)**
   * *Keep:* **Selected by author.** Costs 456 KB on disk and 0 idle RAM; preserves browser emergency console access.
   * *Drop (SSH-only):* Rejected by author.

6. **Control Plane Language (`appliance-web`)**
   * *Keep stripped Python 3 stdlib (single process, optional `systemd.socket` activation):* **Selected.** Low footprint (~15–20 MB compressed, 0 MiB idle if socket-activated); keeps engineering effort focused on image slimming, persistence, and `/opt/Mirage-rs`.
   * *Rewrite Web backend in Rust now:* Deferred until `/opt/Mirage-rs` data plane and manifest persistence are proven on hardware.

## Key Decisions & Staging for Next Steps

All architectural decisions are locked and ready to carry forward into `/egm:egm-draft`:

1. **Virtualization & Hardware:** Stripped `libvirt` (`--no-install-recommends`) + `qemu-system-x86_64` (tmpfs disk `cache='writeback'`); `macvtap` default WAN + session-aware VFIO retained + `br-lan` + `br-transit` (`10.254.0.0/30`); wired-only build-and-strip `r8168.ko` + `r8125.ko` (`aspm=0`) + `firmware-realtek` only.
2. **Routing & Proxy Data Plane:** BIRD 2 eBGP (`AS 65002` <-> CHR `AS 65001`) exporting `nchnroutes` over `br-transit` with RouterOS source-IP `direct-wan` anti-loop rules and proxy-liveness fail-open gating; `bpffs` (`/sys/fs/bpf`) + `bpftool` baked in for `/opt/Mirage-rs`; isolated `table inet appliance_proxy` + `table inet appliance_fw`; management-only WireGuard (`wg0`).
3. **Persistence & Recovery:** Three-tier explicit manifest on `LABEL=persistence` (`state.tar.gz` unified with Web UI export/import + weekly validated `cache.tar.gz` + `images/`), early-boot hydration with immediate USB unmount, explicit quiesced CHR disk commit (preserving UUID/MAC), and retained `libjs-xterm` + `pty_ws.py` emergency terminal.
4. **Control Plane & Image Budget:** SquashFS <=320 MB, 4 GB RAM OOM/streaming guardrails, single-process trimmed Python 3 stdlib `appliance-web` with mutually-exclusive per-NIC role state machine, 60–90s network rollback timer, and single-glance pipeline monitoring.
