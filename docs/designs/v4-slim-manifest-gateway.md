# Stripped-Down RAM-Resident Debian 13 (Trixie) KVM & Transparent Gateway Appliance (v4.7)

*   **Author:** lunksana
*   **Status:** Active Architecture Baseline (v4.7)
*   **Updated:** 2026-12-07

---

## Overview

This document defines the live architecture baseline for `debian-kvm-live` (v4.7): a minimal, RAM-resident Debian 13 (Trixie) Live virtualization host and transparent gateway side-router appliance designed for cross-platform **Intel & AMD x86_64** hardware booting from **USB, SATA/AHCI, NVMe, or eMMC** storage (tested on Intel Celeron N3340 2C/2T 4 GB RAM as well as broader Intel/AMD platforms, supporting Realtek RTL8111E/RTL8168E 1 GbE, RTL8125 2.5 GbE, and mainline Intel/VirtIO NICs).

On one host, a MikroTik RouterOS CHR virtual machine acts as the main router (WAN exit and LAN DHCP) while the Debian host runs a swappable transparent proxy gateway (`sing-box` 1.14+ TPROXY, `sing-box-ebpf` native kernel TC/sk_lookup eBPF, or `mirage-rs` Rust eBPF), BIRD 2 eBGP exporting online-computed non-China routes (`nchnroutes.conf`) over `br-transit`, cross-engine shared Shadowsocks access with kernel IP blacklist protection, host `nftables`, and WireGuard as a remote-management client.

Full-root OverlayFS persistence is replaced by an explicit three-tier manifest model hydrated at boot so the USB flash drive stays unmounted during normal operation, local & remote backup/restore share one unified `state.tar.gz` format, and OS upgrades re-flash the boot media cleanly without stale overlay conflicts.

---

## Goals

*   **Image, Storage & Memory Budget (Cross-Platform Intel/AMD + eMMC/NVMe/USB):** Keep `filesystem.squashfs <= 320 MB` (~204 MB) and `initrd.img <= 50 MB` (~40 MB), defaulting `live-build` bootstrap/chroot/binary APT mirrors to Tsinghua TUNA (`mirrors.tuna.tsinghua.edu.cn`, overridable via `DEBIAN_MIRROR_HOST`). Preload USB, SATA/AHCI, NVMe, and eMMC/SDHCI (`mmc_core`, `mmc_block`, `sdhci_*`) + FAT32/ext4 modules into `initrd.img`. Keep steady-state RAM usage within `1.2–1.7 GiB` on 4 GB hardware, guarded by `OOMScoreAdjust`, systemd `MemoryMax`/`GOMEMLIMIT`, and auto-probed hardware watchdogs (Intel `iTCO_wdt` / AMD `sp5100_tco` via PCI modalias with `RuntimeWatchdogSec=30s`).
*   **Unified Single-Artifact Firmware & A/B Dual-Slot OTA (`tools/build-disk-image.sh`):**
    *   Produce **one unified firmware file** (`debian-kvm-v4.7-amd64.img.gz`, ~270 MB) serving BOTH bare-metal flashing (`dd`/Rufus/BalenaEtcher onto USB/SATA/NVMe/eMMC with UEFI + Legacy BIOS GRUB2) and online Web UI OTA upgrades (**Backup & System -> System Upgrade (OTA)**).
    *   GPT layout: `P1` `1 MiB` (`EF02` BIOS Boot) + `P2` **`2048 MiB`** (`EF00` FAT32 `LABEL=APPLIANCE`, holding unified GRUB2, `/slots/a/`, `/slots/b/`, per-slot `slot.cfg`, and 1024-byte `grubenv`) + `P3` `64 MiB` (`8300` ext4 `LABEL=persistence`, idempotently auto-expanded to 100% disk space on first boot by `appliance-grow-persistence.service`).
    *   OTA backend (`ota_mgr.py`) stream-parses GPT + FAT32 directly out of `.img` / `.img.gz` / `.img.xz` / `.img.zst` uploads or URL pulls using `< 8 MiB` peak RAM (zero temporary disk copies), verifies every file against `manifest.sha256`, arms GRUB Try-Once (`try_slot` + `boot_ok=0`), auto-confirms healthy boots via `appliance-ota-confirm.service`, and auto-rolls back to the golden slot on boot failure or hardware watchdog reset.
*   **Crash-Safe Three-Tier Persistence & Remote Backup:**
    *   Remove `live-boot` `persistence` kernel arguments and hydrate three explicit tiers from `LABEL=persistence` (`/v2/state.tar.gz` golden config, deterministic weekly `/v2/cache.tar.gz`, and `/v2/images/` + `/v2/bin/`).
    *   Protect against degraded-boot overwrites (guard `save_state()` when `/run/appliance-boot-status.json` is `blank`/`error`), retain `N` timestamped local Tier 1 snapshots (`/v2/history/`, default 8) alongside `.prev`, rotate Tier 3 `.prev` via atomic hard-link + pre-rename `.sha256` with boot-time `.prev` fallback, and bound tar validation via streaming iteration (anti-tar-bomb).
    *   Support zero-dependency **Remote Configuration Backup** to **WebDAV**, **Cloudflare R2 / S3-compatible (AWS SigV4)**, and **Custom HTTP Storage**, with RAM-only `systemd` timer scheduling and one-click remote restore.
*   **Hardened Blank-USB Setup & Default-Drop Firewall:**
    *   Unconfigured host runs default-drop `table inet appliance_fw`, restricts SSH `22` / Web `8080` / discovery `5353, 5355, 18899` strictly to RFC1918 / link-local LAN sources, keeps all physical wired NICs L2-isolated with independent `DHCPv4` + `MulticastDNS=yes` + `LLMNR=yes` (default hostname `debian-kvm`), runs an event-driven `ip monitor link address` watcher (`appliance-fallback-ip.service`, zero polling overhead) that binds `10.254.1.2/24` onto the first UP NIC (preferring direct-connected non-DHCP ports and migrating on replug, exiting cleanly once `network.json` is saved), allows headless LAN first-boot setup (with optional SSH `.pub` key), direct backup import (skipping password setup + auto-reboot), or pre-init OTA upgrade, and blocks `/ws/terminal/*` (`403`) until initialized.
    *   Initialized boots stamp `/var/lib/live/config/{user-setup,live-debconfig_passwd,sudo,login}` before `live-config.service` so default `user`/`live` sudo access is never recreated on reboot.
*   **Multi-VM Headless Virtualization & Resilient CHR Commit:**
    *   Retain stripped `libvirt` + `qemu-system-x86_64` on dedicated `512M` `/run/vm/` tmpfs (`cache='writeback'`), default CHR WAN to `macvtap` (`mode='passthrough'`), preserve SMBIOS UUID & stable NIC MACs, enforce hard VFIO block on USB (`0x0c03`) and storage (`0x01`) controllers, bake wired `r8168` + `r8125` (`aspm=0`) without leaving compilers in SquashFS, and run `commit-vm` as an isolated `systemd-run` transient unit (surviving `appliance-web` restarts and quiescing `paused` VMs cleanly).
*   **Flexible Side-Router Data Plane & Swappable Proxy Engines:**
    *   **BIRD 2 eBGP**: Fixed `br-transit` (`10.254.0.1/30` <-> `10.254.0.2/30`) carries eBGP control peering (`AS 65001 <-> AS 65002`). Online BGP route generator computes minimal collapsed non-China IPv4 prefixes (+ active FakeIP CIDR) and writes `route <cidr> via <next_hop>;` (defaulting to the host's transparent gateway LAN IP on `br-lan`, with `bird.conf` `bgp_next_hop = gw;` preserving that next hop — and optional `br-transit` `10.254.0.2` symmetric mode supported via selectable next-hop + RouterOS `.rsc` generator). Scheduled updates run via RAM-only `appliance-bird-routes.timer` (`Persistent=false`).
    *   **Three Mutually Exclusive Proxy Modes** (legacy `mirage-singbox` hybrid removed):
        1. **`sing-box` (TPROXY)**: On-demand GitHub Release binary (`/v2/bin/sing-box`, SHA-256 verified when available) supporting `sing-box 1.14+` (`$schema`), isolated `table inet appliance_proxy` + reserved policy routing `table 200`, optional `proxy_local` toggle, and fail-open BGP withdrawal.
        2. **`sing-box-ebpf` (Native Kernel eBPF)**: Compiles `src/ebpf/sb_tproxy.bpf.c` -> `sb_tproxy.bpf.o` during image build (`TC ingress` + `bpf_sk_assign`, full TCP/UDP, LPM Trie supporting custom FakeIP ranges, host `/32` bypass, attaches strictly to `br-lan` — never `br-transit`), with optional `appliance-ebpf-fw` live conntrack/NAT overhead trimming.
        3. **`mirage-rs` (Rust eBPF)**: Fully isolated profile store (`/etc/appliance/proxy/mirage-rs/profile.json`) and dedicated WebUI workspace (nodes, subscriptions, routing rules, native handshake RTT probe).
    *   **Cross-Engine Shared Shadowsocks Access**: Persisted in `/etc/appliance/proxy/ss-share.json`, auto-injected into both `sing-box` and `mirage-rs`, auto-opens `ss-share-tcp`/`ss-share-udp` in `table inet appliance_fw` (`priority 0`), enforces IPv4/IPv6 kernel blacklist in `table inet appliance_ss_guard` (`priority -5`), auto-detects direct WAN IPv4 via domestic echo endpoints, and inspects TCP stack fingerprints via `ss -tin`.
    *   **Scheduled Subscription Auto-Update**: Per-subscription `manual`/`daily`/`weekly`/`monthly` cycle driven by RAM-only `appliance-sub-sync.timer`.
*   **Single-Source Control Plane & Modern Responsive WebUI:**
    *   Single version source (`/etc/appliance/version` + build-time `/etc/appliance/build-info.json`), bounded concurrency/timeouts + `gzip`/`ETag` static serving + security headers in `appliance-web`, Light/Dark themes, full EN/ZH i18n, SearchSelect portal overlay, `escJsStr()` XSS protection, collapsible mobile Kernel Tuning (`sysctl`), and RouterOS CHR `.rsc` script generator.

---

## Non-Goals

*   **Desktop/GUI Virtualization or Enterprise Storage:** No QEMU GUI/GTK/SPICE/OpenGL/Mesa, no Ceph/GlusterFS/iSCSI/LVM storage pools, no `ovmf` UEFI firmware.
*   **Wireless Hardware or GPU Firmware:** No Wi-Fi drivers, `wireless-regdb`, Bluetooth firmware, or GPU firmware blobs.
*   **Custom Out-of-Tree Linux Kernels:** No custom kernel builds or `pcie_acs_override` patches.
*   **In-Place Legacy ISO9660 Overwrite:** Legacy `iso-hybrid` builds remain optional for optical/Ventoy boot; online A/B OTA upgrades require booting from the unified GPT disk image (`LABEL=APPLIANCE`).
*   **Host-Side WireGuard Server/NAT Routing:** WireGuard defaults to a lightweight remote-management client (`FwMark = 0xca6c`); RouterOS CHR remains the main WAN/LAN router.

---

## System & Data-Plane Topology

`br-transit` carries environment-independent BIRD 2 eBGP control peering (`10.254.0.1/30` on RouterOS CHR <-> `10.254.0.2/30` on Debian host). Data-plane routing supports two explicit, selectable modes (both paired with a generated RouterOS `.rsc` script):
1. **LAN Transparent Gateway Mode (Default)**: `nchnroutes.conf` emits `route <cidr> via <host_br_lan_ip>;` and `bird.conf` exports `bgp_next_hop = gw;`, directing LAN overseas traffic directly to the host on `br-lan` (RouterOS `.rsc` exempts `br-lan` gateway flows from FastTrack / asymmetric invalid drops, keeping `br-transit` strictly for BGP control plane and avoiding unnecessary `tc ingress` binding on `br-transit`).
2. **Symmetric Transit Mode (Optional)**: Setting BIRD Next-Hop to `10.254.0.2` routes overseas data symmetrically across `br-transit` with RouterOS `direct-wan` source rules for host outbound traffic.

```text
                       +-----------------------------------------------------+
                       |      Intel N3340 (2C/2T, 4 GB RAM, Diskless USB)    |
                       |           Debian 13 (Trixie) Live (toram)           |
                       |                                                     |
  [ISP / WAN]          |   +---------------------------------------------+   |
       |               |   |  KVM Guest: RouterOS CHR (/run/vm/chr.img)  |   |
   enp1s0 (r8168/8125)=+==>|-- macvtap0 (virtio-net + vhost-net) [WAN]   |   |
   (or VFIO on         |   |     * Default route -> WAN                  |   |
    compatible hw)     |   |     * eBGP AS 65001 (10.254.0.1/30)         |   |
                       |   |     * direct-wan rule: src=Host -> WAN      |   |
                       |   |     * FastTrack excludes gateway/br-transit |   |
                       |   +--------+-------------------------+----------+   |
                       |            | virtio (LAN)            | virtio       |
                       |            v                         v              |
  [LAN Clients] <======+=== enp2s0 === [ br-lan ]      [ br-transit ]        |
                       |        (Transparent GW IP)    10.254.0.2/30 (BGP)   |
                       |                 |                    |              |
                       |                 |         +----------+----------+   |
                       |                 |         | BIRD 2 (AS 65002)   |   |
                       |                 |         | nchnroutes.conf     |   |
                       |                 |         | (via <gw_ip>;       |   |
                       |                 |         |  ros_chr fail-open) |   |
                       |                 |         +----------+----------+   |
                       |                 |                    |              |
                       |                 v                    v              |
                       |   +---------------------------------------------+   |
                       |   | Swappable Proxy Engine (Mutually Exclusive) |   |
                       |   | * sing-box (TPROXY table 200 / nftables)    |   |
                       |   | * sing-box-ebpf (TC ingress sb_tproxy.bpf.o)|   |
                       |   | * mirage-rs (Rust eBPF, isolated profile)   |   |
                       |   | + Shared Shadowsocks (appliance_ss_guard)   |   |
                       |   +---------------------------------------------+   |
                       |                 |                                   |
                       |   +-------------v-------------------------------+   |
                       |   | Host Control & Management Plane             |   |
                       |   | * table inet appliance_fw (default drop)    |   |
                       |   | * wg0 (Remote Mgmt Client, FwMark 0xca6c)   |   |
                       |   | * stripped libvirtd + qemu-system-x86_64    |   |
                       |   | * appliance-web (HTTP + PTY WS + UDP disc.) |   |
                       |   +---------------------------------------------+   |
                       +------------------------+----------------------------+
                                                | (Mounted only on boot, save,
                                                |  commit-vm, weekly cache sync)
                                                v
                       +-----------------------------------------------------+
                       | USB Flash Drive (LABEL=persistence, ext4)           |
                       | /v2/state.tar.gz (+ .prev, .sha256, /v2/history/*)  |
                       | /v2/cache.tar.gz (+ .prev, .sha256) [Deterministic] |
                       | /v2/images/*.img (+ .prev, .sha256) [VM Disks]      |
                       | /v2/bin/*        (+ .sha256)        [Proxy Binaries]|
                       +------------------------+----------------------------+
                                                | (Optional scheduled/manual)
                                                v
                       [ Remote Backup: WebDAV / Cloudflare R2-S3 / HTTP ]
```

---

## Three-Tier Persistence & Boot Lifecycle

Persistence uses schema version 2 (`/v2/` on `LABEL=persistence`) managed by `persistence_mgr.py` (USB lock `/run/appliance.lock`; config lock `/run/appliance-config.lock`):

| Tier | USB Path (`LABEL=persistence`) | Purpose & Update Cadence | Crash-Safety & Atomicity |
| :--- | :--- | :--- | :--- |
| **Tier 1: Golden Config** | `/v2/state.tar.gz` (+ `.prev`, `.sha256`, `/v2/history/state-*.tar.gz`) | Manual saves (`save-config` / Web UI), local export/import, and remote backup (WebDAV/R2/HTTP). Covers `etc/appliance/*` (including `network.json`, `autostart.json`, `firewall.json`, `wireguard.json`, `ethtool.json`, `bird-routes.json`, `remote-backup.json`, `credentials.shadow`, `proxy/*`), `etc/sysctl.d/99-appliance-*.conf`, `etc/hostname`, `etc/hosts`, `etc/machine-id`, `etc/ssh/*`, `root/.ssh/authorized_keys`, `etc/live/config.conf.d/99-appliance-noautologin.conf`, `etc/systemd/network/`, `etc/wireguard/`, `etc/nftables.conf`, `etc/bird/bird.conf`, `etc/libvirt/qemu/*.xml`. | Streaming tar validation (`<= 16 MiB`, max 2,000 members, max 64 MiB uncompressed, no `..`/symlinks/devices). Refuses overwriting existing USB state from a degraded (`blank`/`error`) boot unless explicitly confirmed (`force=True`, archiving old state to `/v2/history/` first). Keeps last 8 timestamped snapshots for one-click rollback. |
| **Tier 2: Dynamic Cache** | `/v2/cache.tar.gz` (+ `.prev`, `.sha256`) | Auto-updated `/etc/bird/nchnroutes.conf` and `/etc/appliance/proxy/dynamic/`. | Deterministic gzip packing (`mtime=0`, no `created_at` timestamp in Tier 2 manifest) so unchanged content produces an identical SHA-256 and triggers **true 0-byte USB no-op**. Weekly timer validates `bird -p` + active proxy config before atomic write. |
| **Tier 3: VM Disks & Binaries** | `/v2/images/*.{img,qcow2,raw,vmdk}` (+ `.prev`, `.sha256`) & `/v2/bin/*` (+ `.sha256`) | RouterOS CHR disks and downloaded `sing-box`/`mirage-rs` binaries. | Writes `.sha256` before atomic rename + hard-link `.prev` rotation + parent directory `fsync`. Missing `.sha256` fails verification when sidecar policy is strict; boot loader automatically falls back to `<name>.prev` if primary image is missing or corrupt. Preloads into `/run/vm` tmpfs via atomic `.tmp` with free-RAM and tmpfs space checks. |

**RAM-Only Systemd Timers (Zero USB Wear, `Persistent=false`):**
*   `appliance-cache-sync.timer` — Weekly validated Tier 2 cache sync.
*   `appliance-bird-routes.timer` — Scheduled online BGP non-China route sync (drop-in in `/run/systemd/system/`, reconciled on boot).
*   `appliance-sub-sync.timer` — Per-subscription daily/weekly/monthly refresh across `sing-box` & `mirage-rs`.
*   `appliance-remote-backup.timer` — Scheduled remote Tier 1 backup push to WebDAV / Cloudflare R2 / Custom HTTP.

---

## Security & Operational Baseline

*   **Stateless Base Image**: Build hooks strip SSH host keys, truncate `/etc/machine-id`, and exclude `__pycache__`/`*.pyc`. Initialized boots stamp `/var/lib/live/config/{user-setup,live-debconfig_passwd,sudo,login}` before `live-config.service` so default `user` (`live`) sudo is never recreated.
*   **Headless First-Boot & Unified Backup Bundle**: Uninitialized boots do not require a physical monitor / TTY1 PIN (protected by the default-drop RFC1918 / link-local firewall); importing a backup bundle in First-Boot Web UI automatically skips password setup and reboots into the restored config. Exporting backups prompts whether to stream-bundle existing VM disk images (`v2/images/*`) alongside Tier 1 config, and importing automatically separates Tier 1 config into `/v2/state.tar.gz` while staging bundled VM images into `/v2/images/` (+ `.sha256` and best-effort `/run/vm/` sync).
*   **Default-Drop Firewall**: Baseline `/etc/nftables.conf` (`table inet appliance_fw`) sets `input policy drop`, explicitly accepting `lo`, `established,related`, `icmp`/`ipv6-icmp`, `br-transit:179`, RFC1918 & link-local `{22, 8080}` + UDP `{5353, 5355, 18899}`, and auto-linked WireGuard / Shadowsocks Share ports (with `appliance_ss_guard` at `priority -5` blocking banned client IPs before `appliance_fw`).
*   **Hardened Control Plane**: `appliance-web` enforces socket timeouts, max concurrent connection semaphore, `Origin`/`Host` check, security response headers (`X-Frame-Options`, `X-Content-Type-Options`, `Content-Security-Policy`), streaming binary upload, `gzip` + `ETag` static asset caching, and `MemoryMax=192M`.
*   **Hardware Watchdog & Clean Boot Ordering**: `RuntimeWatchdogSec=30s` (udev auto-loads Intel `iTCO_wdt` / AMD `sp5100_tco`), `appliance-hydrate` retries slow USB/eMMC/NVMe drives up to 20 s with per-iteration `udevadm trigger`, `sing-box.service` orders `After=time-sync.target`, and `appliance-vfio`/`nic-rps-tuning` drop deprecated `systemd-udev-settle.service`.
*   **OS Upgrade Procedure**: Upload the unified `debian-kvm-v4.7-amd64.img.gz` in Web UI **Backup & System -> System Upgrade (OTA)** for zero-downtime A/B slot switching, or flash onto a new disk and restore a unified backup bundle (with or without VM images) directly in First-Boot Web UI.

---

## Verification Gates

1.  **Source-to-Artifact Parity**: `find config -type f -newer binary/live/filesystem.squashfs | wc -l` == `0`; `/etc/appliance/build-info.json` matches built ISO; single version string from `/etc/appliance/version`.
2.  **Size & Package Gate**: `filesystem.squashfs <= 320 MB`; `initrd.img <= 50 MB` (`COMPRESS=zstd`); `r8168.ko*`, `r8125.ko*`, `sb_tproxy.bpf.o` compiled during build with zero compilers (`gcc-14`, `clang`, `linux-headers`, `dkms`, `binutils`) remaining in SquashFS (`gcc-14-base` preserved).
3.  **China Mirror Gate**: `binary` APT sources reference China mirror (`mirrors.tuna.tsinghua.edu.cn` or configured `DEBIAN_MIRROR_HOST`), zero `deb.debian.org` leaks.
4.  **Static & Unit Test Gate**: `py_compile`, `bash -n`, `node --check`, `en == zh` i18n parity, `0` `__pycache__`/`.pyc` in `config/includes.chroot/`, `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v` passing 100%.
5.  **Live Hardware Acceptance**: Boot with `findmnt /dev/sd*` empty, `/run/appliance-boot-status.json` `ok`, RouterOS CHR running from `/run/vm/`, BIRD `ros_chr` `Established` with expected prefixes, `commit-vm` detached via `systemd-run`, and remote backup push/restore verified.
