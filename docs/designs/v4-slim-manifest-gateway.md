# Stripped-Down RAM-Resident Debian 13 (Trixie) KVM & Transparent Gateway Appliance (v4.7.7)

*   **Author:** lunksana
*   **Status:** Active Architecture Baseline (`v4.7.7`, including Batch 1–2 Hardening, Mid-Term Evolution M1–M5, and Two-Stage Audit Remediation F1–F2)
*   **Updated:** 2026-12-20
*   **Companion Guide:** [COLLABORATION_DESIGN.md](../COLLABORATION_DESIGN.md) · [AGENTS.md](../../AGENTS.md)

---

## Overview

This document defines the live architecture baseline for `debian-kvm-live` (`v4.7.7+`): a minimal, RAM-resident Debian 13 (Trixie) Live virtualization host and transparent gateway side-router appliance designed for cross-platform **Intel & AMD x86_64** hardware booting from **USB, SATA/AHCI, NVMe, or eMMC** storage (tested on Intel Celeron N3340 2C/2T 4 GB RAM as well as broader Intel/AMD platforms, supporting Realtek RTL8111E/RTL8168E 1 GbE, RTL8125 2.5 GbE, and mainline Intel/VirtIO NICs).

On one host, a MikroTik RouterOS CHR virtual machine acts as the main router (WAN exit and LAN DHCP) while the Debian host runs a swappable IPv4 transparent proxy gateway (`sing-box` 1.14+ TPROXY, `sing-box-ebpf` native kernel TC/sk_lookup eBPF, or `mirage-rs` Rust eBPF), BIRD 2 eBGP exporting online-computed non-China IPv4 routes (`nchnroutes.conf`) over `br-transit`, cross-engine shared Shadowsocks access with dual-stack (`inet`) kernel IP blacklist protection, host dual-stack `nftables`, and WireGuard as a remote-management client.

Full-root OverlayFS persistence is replaced by an explicit three-tier manifest model hydrated at boot so both the boot partition (`LABEL=APPLIANCE`) and persistence partition (`LABEL=persistence`) stay completely unmounted during normal operation (enabling verified USB U3 idle autosuspend on USB boot drives), local & remote backup/restore share one unified `state.tar.gz` format, and OS upgrades either stream into the standby A/B slot online or re-flash the boot media cleanly without stale overlay conflicts.

---

## Goals

*   **Image, Storage & Memory Budget (Cross-Platform Intel/AMD + eMMC/NVMe/SATA/USB):** Keep `filesystem.squashfs <= 320 MB` (~204 MB) and `initrd.img <= 50 MB` (~40 MB), defaulting `live-build` bootstrap/chroot/binary APT mirrors to Tsinghua TUNA (`mirrors.tuna.tsinghua.edu.cn`, overridable via `DEBIAN_MIRROR_HOST`). Preload USB, SATA/AHCI, NVMe, and eMMC/SDHCI (`mmc_core`, `mmc_block`, `sdhci_*`) + FAT32/ext4 modules into `initrd.img`. Keep steady-state RAM usage within `1.2–1.7 GiB` on 4 GB hardware, guarded by `OOMScoreAdjust`, systemd `MemoryMax`/`GOMEMLIMIT`, and auto-probed hardware watchdogs (Intel `iTCO_wdt` / AMD `sp5100_tco` via PCI modalias with `RuntimeWatchdogSec=30s`).
*   **Unified Single-Artifact Firmware & Verified A/B Dual-Slot OTA (`tools/build-disk-image.sh`):**
    *   Produce **one unified firmware file** (`debian-kvm-v4.7.7-amd64.img.gz`, ~270 MB) serving BOTH bare-metal flashing (`dd`/Rufus/BalenaEtcher onto USB/SATA/NVMe/eMMC with UEFI + Legacy BIOS GRUB2, 3-second boot menu timeout) and online Web UI OTA upgrades (**Backup & System -> System Upgrade (OTA)**).
    *   GPT layout: `P1` `1 MiB` (`EF02` BIOS Boot) + `P2` **`2048 MiB`** (`EF00` FAT32 `LABEL=APPLIANCE`, holding unified GRUB2, `/slots/a/`, `/slots/b/`, per-slot `slot.cfg`, `build-info.json` with `"layout_version": 1`, `manifest.sha256`, optional `manifest.sha256.sig`, and 1024-byte `grubenv`) + `P3` `64 MiB` (`8300` ext4 `LABEL=persistence`, idempotently auto-expanded to 100% disk space on first boot by `appliance-grow-persistence.service`, with graceful `command -v sfdisk` guard).
    *   OTA backend (`ota_mgr.py`) stream-parses GPT + FAT32 directly out of `.img` / `.img.gz` / `.img.xz` / `.img.zst` uploads (`<= 2 GiB` compressed stream cap) or URL pulls using `< 8 MiB` peak decompressor/parser working RAM (zero temporary disk copies; `.staging` writes directly onto the FAT32 standby slot after checking true `free_mb >= 420 MiB`).
    *   **Bounded Decompression, Layout Gate, Fail-Closed Ed25519 Signature, Downgrade Gate & SSRF Guard:** `_DecompressingStream` bounds gzip/xz output to `1 MiB` chunks (`MAX_DECOMP_CHUNK`) and enforces a `4 GiB` decompressed cap (`MAX_OTA_UNCOMPRESSED_BYTES`); `extract_slot_a_from_unified_stream()` enforces `layout_version <= CURRENT_LAYOUT_VERSION` (`1`, cross-checked in lockstep against `tools/build-disk-image.sh` by `tools/verify-release.sh` gate 5e), verifies every file against `manifest.sha256`, and enforces **Fail-Closed Ed25519 signature verification by default** against the embedded read-only public key `/usr/share/appliance/ota-pubkey.pem` (with optional Tier 1 override/multi-key rotation in `/etc/appliance/ota-pubkey.pem`; missing key/signature rejected unless explicit `allow_unsigned=True`, forged/corrupt signatures always rejected). Target firmware versions older than the running `/etc/appliance/version` raise `DowngradeRequiredError` (`HTTP 409 DOWNGRADE_CONFIRM_REQUIRED`), requiring explicit confirmation (`allow_downgrade=1` / re-transfer notice) before replacing the standby slot or arming `grubenv`. Boot partition unmounts (`mount_boot_partition()`) mirror `mount_persistence()` with a warning log and `umount -l` fallback if still busy after 5 retries. Remote OTA URL pulls (`POST /api/ota/install-url`, restricted to post-init authenticated admins) validate initial and every redirected target (`_SafeRedirectHandler`), blocking loopback (`127.0.0.0/8`, `::1`, `::ffff:127.0.0.1`), link-local/metadata (`169.254.0.0/16`, `fe80::/10`), unspecified, and multicast IPs while allowing RFC1918 LAN servers.
    *   Arms GRUB Try-Once (`try_slot` + `boot_ok=0`), auto-confirms healthy boots via `appliance-ota-confirm.service` (which also reports `rolled_back` state and triggers best-effort boot anomaly alerts via `alerts_mgr.check_boot_anomalies()`), and auto-rolls back to the golden slot on boot failure or hardware watchdog reset.
*   **Crash-Safe Three-Tier Persistence, USB U3 Idle Autosuspend & Remote Backup:**
    *   Remove `live-boot` `persistence` kernel arguments and hydrate three explicit tiers from `LABEL=persistence` (`/v2/state.tar.gz` golden config, deterministic weekly `/v2/cache.tar.gz`, and `/v2/images/` + `/v2/bin/`).
    *   `init-bottom/appliance-hydrate` (BusyBox POSIX `/bin/sh`) strictly verifies `.sha256` sidecars (fail-closed: a state archive missing its sidecar—or an initramfs missing `sha256sum`—is rejected; on validation failure the loader falls back to the verified `state.tar.gz.prev`), records `"sha_verified": true|false` with JSON-sanitized fields into `.boot-status.json` -> `/run/appliance-boot-status.json`, and unmounts `LABEL=persistence` before `switch_root`. Known hardening gap (tracked): initramfs extraction enforces no member-count/uncompressed-size caps (asymmetric with the Python-side `validate_tar_bytes` bounds).
    *   `vm-ram-preload.service` records Tier 2/3 hydration results and any warnings atomically to `/run/appliance-preload-status.json`, surfaced in `get_system_status()["preload_status"]` and the Overview UI warning banner (`#preloadWarnBanner`).
    *   Protect against degraded-boot overwrites (guard `save_state()` when `/run/appliance-boot-status.json` is `blank`/`error`), retain `N` timestamped local Tier 1 snapshots (`/v2/history/`, default 8) alongside `.prev`, strip SUID/SGID/Sticky bits on imported tar members (`(mode & 0o777) or 0o644`), bound buffered image & sidecar decompression (`MAX_BUFFERED_IMAGE_BYTES = 16 MiB` with `read(size+1)` forged-size guard, `MAX_SIDECAR_MEMBER_BYTES = 64 KiB` on both buffered and streaming paths), decouple `/run/appliance.lock` from slow network I/O for `<= 16 MiB` config restores and stream full backup exports lock-free from `/run/vm` tmpfs whenever images are RAM-resident, record `/run/appliance-p3-usage.json` opportunistically inside `mount_persistence()` (zero extra mounts during polling), fall back to `umount -l` with warning if busy after 5 retries, and rotate Tier 3 `.prev` via atomic hard-link + pre-rename `.sha256` with boot-time `.prev` fallback.
    *   **Encrypt-then-MAC (`APPLNC2`) Backup Encryption & Non-Destructive Dry-Run Verification:** `backup_crypto.py` wraps encrypted local/remote backups in `APPLNC2\n` (`openssl` AES-256-CBC PBKDF2-SHA256 200k + domain-separated PBKDF2 `APPLNC2-MAC:` HMAC-SHA256 32-byte trailer), verifying the MAC with `hmac.compare_digest` **before** decryption or streaming commit (100% backward compatible with legacy `APPLNC1\n` backups). `POST /api/backup/remote/dry-run` validates remote backups (download, EtM/decrypt, gzip/tar & manifest allowlist) entirely in RAM without locking or modifying USB/live state.
    *   **Verified USB Boot Drive Idle Autosuspend (U3 Power Saving):** Managed via `/etc/appliance/usb-pm.json` (Tier 1) and `appliance-usb-pm.service` across three linked sysfs layers (block `events_poll_msecs=0` + SCSI `power/control=auto` + USB parent `power/control=auto`). Requires passing a non-destructive compatibility self-test (`POST /api/system/usb-pm/test`: enter U3 suspend -> wake & read-only mount check -> verify zero USB/I/O errors in `dmesg` -> re-enter suspend) keyed to the exact USB drive `vid:pid:serial`; failed drives automatically revert to `power/control=on` and prompt for a controller reset reboot.
    *   Support zero-dependency **Remote Configuration Backup** to **WebDAV**, **Cloudflare R2 / S3-compatible (AWS SigV4)**, **Custom HTTP Storage**, and **rsync** (SSH remote-shell or rsync daemon), with RAM-only `systemd` timer scheduling, timestamp-parsed + host-prefix (`state-<host>-`) retention pruning, one-click Dry-Run verification, and one-click remote restore.
*   **Hardened Blank-USB Setup, Pre-Init Isolation & Default-Drop Firewall:**
    *   Unconfigured host runs default-drop `table inet appliance_fw`, restricts SSH `22` / Web `8080` / discovery `5353, 5355, 18899` strictly to RFC1918 / link-local LAN sources, keeps all physical wired NICs L2-isolated with independent `DHCPv4` + `MulticastDNS=yes` + `LLMNR=yes` (default hostname `debian-kvm`), and runs an event-driven `ip monitor link address` watcher (`appliance-fallback-ip.service`, zero polling overhead) that binds `10.254.1.2/24` onto the first UP NIC (preferring direct-connected non-DHCP ports and migrating on replug, exiting cleanly once `network.json` is saved).
    *   **Pre-Init Attack-Surface Closure:** Pre-init `/etc/ssh/sshd_config.d/10-appliance-init.conf` enforces `PermitRootLogin no`, `PasswordAuthentication no`, `PubkeyAuthentication yes`, and `AllowUsers root` (eliminating remote SSH login via Debian Live's temporary `user` account before initialization). Pre-init HTTP blocks `/ws/terminal/*`, `PUT /api/images/upload`, and `POST /api/ota/install-url` (`403`), and gates `POST /api/system/reboot` behind `_PREINIT_REBOOT_ARMED` (armed only after a successful pre-init backup restore or local OTA upload).
    *   Initialized boots stamp `/var/lib/live/config/{user-setup,live-debconfig_passwd,sudo,login}` before `live-config.service` and persist `/etc/live/config.conf.d/99-appliance-noautologin.conf` so default `user`/`live` sudo access and console autologin are never recreated on reboot.
*   **Multi-VM Headless Virtualization & Detached Systemd Operations:**
    *   Retain stripped `libvirt` + `qemu-system-x86_64` on dedicated `512M` `/run/vm/` tmpfs (`cache='writeback'`), default CHR WAN to `macvtap` (`mode='passthrough'`), preserve SMBIOS UUID & stable NIC MACs, enforce hard VFIO block on active management NICs, USB (`0x0c03`), and storage (`0x01`) controllers, and bake wired `r8168` + `r8125` (`aspm=0`) without leaving compilers in SquashFS.
    *   Run long-lived and anti-lockout tasks outside `appliance-web`'s process/cgroup lifecycle via `systemd-run`:
        *   `commit-vm` runs as a transient unit (`appliance-commit-vm-*` under `/run/appliance-commit.lock`), quiescing running or `paused` VMs cleanly.
        *   Network (`90s`) and Firewall (`60s`) safe-mode rollbacks persist state atomically (`0600`) to `/run/appliance-web/rollback-{net,fw}.json` and arm external transient timers (`appliance-{net,fw}-rollback` invoking `/usr/local/sbin/appliance-safe-rollback net|fw`), surviving `appliance-web` restarts or OOM events (acquiring the config lock **before** clearing pending/state files so lock contention never silently drops a rollback, and verifying `nft -f` return code).
        *   Web PTY terminals spawn without `preexec_fn` (eliminating multithreaded Python `fork()` deadlocks) inside transient `appliance-pty-<hex>.scope` units (`MemoryMax=1536M`) via `/usr/local/sbin/appliance-pty-exec` (`setsid -c`).
        *   **Heavy tmpfs Writer Cgroup Isolation (`toram` shmem Guard):** Because `/`, `/tmp`, and `/run/vm` reside on swapless tmpfs whose pages are charged as unreclaimable `shmem` to the writing cgroup, engine binary installs (`gw_binaries.py` -> `appliance-bin-{mode}-*` with same-dir zero-copy `os.replace` and `systemctl stop` cleanup on timeout) and `/run/vm` image syncs (`pm_backup_stream._copy_image_to_ram_tmp` -> `appliance-vm-sync-*` for both upload and restore) execute inside detached transient `systemd-run` units so `appliance-web.service` (`MemoryHigh=160M`, `MemoryMax=192M`) never hits `MemoryHigh` throttling storms.
*   **Flexible Side-Router Data Plane, Swappable Proxy Engines & Dataplane Health Gate (IPv4 Transparent Data Plane):**
    *   **BIRD 2 eBGP & Dataplane Health Gate**: Fixed `br-transit` (`10.254.0.1/30` <-> `10.254.0.2/30`) carries eBGP control peering (`AS 65001 <-> AS 65002`). Online BGP route generator computes minimal collapsed non-China IPv4 prefixes (+ active FakeIP CIDR) and writes `route <cidr> via <next_hop>;` (defaulting to the host's primary LAN gateway IP, with optional `br-transit` `10.254.0.2` symmetric mode + RouterOS `.rsc` generator). Scheduled route sync runs via RAM-only `appliance-bird-routes.timer` (`Persistent=false`). In addition, `appliance-bird-health.timer` (every 30s, `Persistent=false`) probes the active engine's systemd state, live `config.json` transparent port (`_active_tproxy_port()`), and—in `sing-box-ebpf` mode—bpffs pin + per-interface `tc filter show ingress` attachment; after 3 consecutive failures it executes `birdc disable ros_chr` (verifying rc=0, emitting `bird_failopen` alert, respected by `update_nchnroutes()`), and auto-re-enables `ros_chr` upon recovery.
    *   **Three Mutually Exclusive Proxy Modes** (legacy `mirage-singbox` removed everywhere including `appliance-reconcile-autostart.sh`):
        1. **`sing-box` (TPROXY)**: On-demand GitHub Release or manual-upload binary (`/v2/bin/sing-box`, **Fail-Closed** SHA-256 verification with explicit `allow_unverified` opt-in, installed in an isolated transient cgroup; all `version` probes and `check_proxy_config()` validations execute dropped-privilege via `_run_dropped`, never as root) supporting `sing-box 1.14+` (`$schema`), isolated IPv4 TPROXY `table inet appliance_proxy` + reserved policy routing `table 200` (FakeIP forced-proxy rule ordered before local-only bypass, no blanket `dport {22,179,8080}` exemption), DNS `ipv4_only` toggle, optional `proxy_local` toggle, and fail-open BGP withdrawal.
        2. **`sing-box-ebpf` (Native Kernel eBPF)**: Compiles `src/ebpf/sb_tproxy.bpf.c` -> `sb_tproxy.bpf.o` during image build (`TC ingress` + `bpf_sk_assign`, IPv4 TCP/UDP, LPM Trie supporting custom FakeIP ranges, host `/32` bypass, **role-based `auto` interface resolution** decoupled from fixed `br-lan` bridge naming, with set-based `do_reconcile` avoiding order-only reloads), with optional `appliance-ebpf-fw` live conntrack/NAT overhead trimming.
        3. **`mirage-rs` (Rust eBPF)**: Fully isolated profile store (`/etc/appliance/proxy/mirage-rs/profile.json`, `0640 root:proxy` config) and dedicated WebUI workspace (nodes, subscriptions, routing rules, native handshake RTT probe).
    *   **Simple Routing, Smart Select & Diagnostics**: Supports `simple_routing` (per-device overrides in `devices.json` + static `dns.hosts`), `appliance-smart-select.service` autonomous node optimization (exponential bad-node backoff, stall detection, connection close on switch, `/proc/<pid>/cmdline`-validated `notify_daemon` signals, `all_nodes_offline` alert trigger), and live connection/ruleset/route-trace diagnostics (`gw_diag.py`).
    *   **Cross-Engine Shared Shadowsocks Access**: Persisted in `/etc/appliance/proxy/ss-share.json`, auto-injected into both `sing-box` and `mirage-rs`, auto-opens `ss-share-tcp`/`ss-share-udp` in `table inet appliance_fw` (`priority 0`), enforces dual-stack IPv4/IPv6 kernel blacklist in `table inet appliance_ss_guard` (`priority -5`), auto-detects direct WAN IPv4 via domestic echo endpoints, and inspects TCP stack fingerprints via `ss -tin`.
    *   **Scheduled Subscription Auto-Update**: Per-subscription `manual`/`daily`/`weekly`/`monthly` cycle driven by RAM-only `appliance-sub-sync.timer`.
*   **Proactive Alerts, Volatile Log Sharding & Storage/Network Observability:**
    *   **Proactive Alert Push (`alerts_mgr.py`)**: Pure stdlib `urllib.request` delivery to Webhook (optional `X-Appliance-Signature-256` HMAC-SHA256, custom header, TLS verify toggle) and/or Telegram Bot; config persisted in Tier 1 `/etc/appliance/alerts.json` (`0600`, secret masking + UI `clear_secrets` support), cooldown & 50-entry delivery history kept volatile in `/run` under `_RUN_STATE_LOCK`. Covers 5 first-class events: `watchdog_reboot`, `ota_rollback`, `backup_failed`, `all_nodes_offline`, and `bird_failopen`.
    *   **Volatile Per-Process Journald Sharding (`logs_policy_mgr.py`)**: Enforces `Storage=volatile` (zero disk writes), 256 MB global RAM hard cap, and 9 isolated `LogNamespace=app-*` namespaces persisted via `/etc/appliance/log-policy.json`.
    *   **Storage, S.M.A.R.T. & Bounded Network Diagnostics (`metrics_logs_mgr.py`, `net_diag_mgr.py`)**: Reports `/run/vm` and `/` watermark levels (`warn >= 80%`, `crit >= 90%`), cached P3 space (`/run/appliance-p3-usage.json`, zero polling mounts), 10-minute cached `smartctl -j` (graceful sysfs degradation) via `/api/status` & `GET /api/system/storage-health`; bounds `/proc/net/nf_conntrack` scans (50k lines / 16 MiB streaming cap) and merges `sysctl` updates cumulatively with atomic `tmp + fsync + os.replace`.
*   **Single-Source Control Plane, Lock-Protected Optimistic Concurrency, Strict CSP & Modular Vanilla JS WebUI:**
    *   Single version source (`/etc/appliance/version` = `v4.7.7` via `appinfo.py`; zero version literals in web assets, enforced by `verify-release.sh` gate 5b), 3-second TTL `get_system_status()` cache invalidated on every `POST`/`PUT`, optional `--tls-port` self-signed ECDSA P-256 HTTPS listener, root SSH public-key manager with case/comment-normalized pubkey-only anti-lockout check.
    *   **Unified Atomic Writes & Optimistic Revision Locking**: All mutable configs (`network.json`, `firewall.json`, `wireguard.json`, `alerts.json`, `profile.json`, `config.json`, `99-appliance-net.conf`, `/etc/nftables.conf` `0644`) use `tmp + fsync + os.replace` inside `config_lock()`. Gateway profile, network (full & 5 fine-grained ops), firewall, policy routing, and WireGuard validate `expected_revision` **inside** `config_lock()` and return `HTTP 409 REVISION_CONFLICT` on stale writes.
    *   **Strict CSP & Modular Zero-Bundler Frontend**: `Content-Security-Policy` enforces `script-src 'self'` (zero `'unsafe-inline'`, zero inline `<script>`, zero inline `on*=` attributes via unified `data-action`/`data-change` delegation); monolithic `app.js` is replaced by 10 ordered classic scripts under `usr/local/share/appliance-web/js/` (`theme-init.js`, `core.js`, `tab-{overview,network,firewall,gateway,vms,diag,system}.js`, `bootstrap.js`) with Light/Dark Rosé Pine themes, 100% EN/ZH `i18n.js` parity, `SearchSelect` portal overlay, `esc()` XSS protection, and RouterOS CHR `.rsc` script generator.

---

## Non-Goals & Known Operational Boundaries

*   **Desktop/GUI Virtualization or Enterprise Storage:** No QEMU GUI/GTK/SPICE/OpenGL/Mesa, no Ceph/GlusterFS/iSCSI/LVM storage pools, no `ovmf` UEFI firmware.
*   **Wireless Hardware or GPU Firmware:** No Wi-Fi drivers, `wireless-regdb`, Bluetooth firmware, or GPU firmware blobs.
*   **Custom Out-of-Tree Linux Kernels or UEFI Secure Boot:** Uses Debian 13 stock kernel with out-of-tree `r8168`/`r8125` DKMS modules and unsigned GRUB `BOOTX64.EFI`; UEFI Secure Boot must be disabled in BIOS.
*   **IPv6 Transparent Proxy Interception:** Host `nftables` (`appliance_fw` and `appliance_ss_guard`) are full dual-stack `inet`, whereas BIRD non-China BGP routes (`nchnroutes.conf`), `appliance-proxy-tproxy`, and `sb_tproxy.bpf.c` intercept **IPv4** traffic. Environments with native ISP IPv6 that wish to prevent direct IPv6 bypass should manage LAN IPv6 RA/forwarding on the main RouterOS CHR router.
*   **Default Plain HTTP LAN Transport (Optional `--tls-port` HTTPS):** Default port `8080` serves HTTP restricted to RFC1918/link-local LAN and WireGuard management peers; encrypted HTTPS with auto-generated self-signed ECDSA certificates is opt-in via `--tls-port <port>` (`--tls-cert-dir /etc/appliance/tls`).
*   **In-Place Legacy ISO9660 Overwrite:** Legacy `iso-hybrid` builds remain optional for optical/Ventoy boot; online A/B OTA upgrades require booting from the unified GPT disk image (`LABEL=APPLIANCE`).
*   **Host-Side WireGuard Server/NAT Routing:** WireGuard defaults to a lightweight remote-management client (`FwMark = 0xca6c`); RouterOS CHR remains the main WAN/LAN router.

---

## System & Data-Plane Topology

`br-transit` carries environment-independent BIRD 2 eBGP control peering (`10.254.0.1/30` on RouterOS CHR <-> `10.254.0.2/30` on Debian host). Data-plane routing supports two explicit, selectable modes (both paired with a generated RouterOS `.rsc` script):
1. **LAN Transparent Gateway Mode (Default)**: `nchnroutes.conf` emits `route <cidr> via <host_br_lan_ip>;` and `bird.conf` exports `bgp_next_hop = gw;`, directing LAN overseas IPv4 traffic directly to the host on `br-lan` (RouterOS `.rsc` exempts `br-lan` gateway flows from FastTrack / asymmetric invalid drops, keeping `br-transit` strictly for BGP control plane and avoiding unnecessary `tc ingress` binding on `br-transit`).
2. **Symmetric Transit Mode (Optional)**: Setting BIRD Next-Hop to `10.254.0.2` routes overseas data symmetrically across `br-transit` with RouterOS `direct-wan` source rules for host outbound traffic.

```text
                       +-----------------------------------------------------+
                       |   Intel / AMD x86_64 (4 GB+ RAM, Diskless Runtime)  |
                       |           Debian 13 (Trixie) Live (toram)           |
                       |                                                     |
  [ISP / WAN]          |   +---------------------------------------------+   |
       |               |   |  KVM Guest: RouterOS CHR (/run/vm/chr.img)  |   |
   enp1s0 (r8168/8125)=+==>|-- macvtap0 (virtio-net + vhost-net) [WAN]   |   |
   (or VFIO on         |   |     * Default route -> WAN                  |   |
    isolated IOMMU)    |   |     * eBGP AS 65001 (10.254.0.1/30)         |   |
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
                       |   | * appliance-web (:8080 / opt TLS / :18899)  |   |
                       |   | * systemd-run rollback, commit-vm & PTY     |   |
                       |   +---------------------------------------------+   |
                       +------------------------+----------------------------+
                                                | (Unmounted at runtime; USB U3
                                                |  autosuspend after self-test)
                                                v
                       +-----------------------------------------------------+
                       | Unified GPT Boot Disk (USB / SATA / NVMe / eMMC)    |
                       | P1: 1M BIOSBOOT | P2: 2048M FAT32 (LABEL=APPLIANCE) |
                       |   /slots/a, /slots/b, grubenv, manifest.sha256(.sig)|
                       | P3: Auto-grown ext4 (LABEL=persistence)             |
                       |   /v2/state.tar.gz (+ .prev, .sha256, /v2/history/*)|
                       |   /v2/cache.tar.gz (+ .prev, .sha256) [mtime=0]     |
                       |   /v2/images/*.img (+ .prev, .sha256) & /v2/bin/*   |
                       +------------------------+----------------------------+
                                                | (Optional scheduled/manual)
                                                v
                       [ Remote Backup: WebDAV / Cloudflare R2-S3 / HTTP / rsync ]
```

---

## Three-Tier Persistence & Boot Lifecycle

Persistence uses schema version 2 (`/v2/` on `LABEL=persistence`) managed by `persistence_mgr.py` with a strict lock hierarchy: memory config lock `/run/appliance-config.lock` (`config_lock()`) is always acquired **before** physical disk mount lock `/run/appliance.lock` (`appliance_lock()`).

| Tier | Disk Path (`LABEL=persistence`) | Purpose & Update Cadence | Crash-Safety & Atomicity |
| :--- | :--- | :--- | :--- |
| **Tier 1: Golden Config** | `/v2/state.tar.gz` (+ `.prev`, `.sha256`, `/v2/history/state-*.tar.gz`) | Manual saves (`save-config` / Web UI), local export/import (optional `APPLNC2` Encrypt-then-MAC), and remote backup + Dry-Run verification (WebDAV/R2/HTTP/rsync). Covers `etc/appliance/*` (`initialized`, `credentials.shadow`, `network.json`, `autostart.json`, `firewall.json`, `wireguard.json`, `ethtool.json`, `bird-routes.json`, `remote-backup.json`, `alerts.json`, `usb-pm.json`, `devices.json`, `log-policy.json`, `tls/`, `ota-pubkey.pem`, `rsync-ssh/`, `proxy/*`), `etc/sysctl.d/99-appliance-*.conf`, `etc/hostname`, `etc/hosts`, `etc/machine-id`, `etc/ssh/*` (including `10-appliance-init.conf`), `root/.ssh/{authorized_keys,known_hosts}`, `etc/live/config.conf.d/99-appliance-noautologin.conf`, `etc/systemd/network/`, `etc/wireguard/`, `etc/nftables.conf`, `etc/bird/bird.conf`, `etc/libvirt/qemu/*.xml`. | Streaming tar validation (`<= 16 MiB` config tier, max 2,000 members, max 64 MiB uncompressed, `MAX_BUFFERED_IMAGE_BYTES = 16 MiB`, `MAX_SIDECAR_MEMBER_BYTES = 64 KiB`, no `..`/symlinks/devices, SUID/SGID/Sticky bits stripped via `mode & 0o777`). `<= 16 MiB` imports buffer and validate in RAM outside `appliance_lock()`. Refuses overwriting existing state from a degraded (`blank`/`error`) boot unless explicitly confirmed (`force=True`, archiving old state to `/v2/history/` first). Keeps last 8 timestamped snapshots for one-click rollback. |
| **Tier 2: Dynamic Cache** | `/v2/cache.tar.gz` (+ `.prev`, `.sha256`) | Auto-updated `/etc/bird/nchnroutes.conf` and `/etc/appliance/proxy/dynamic/`. | Deterministic gzip packing (`mtime=0`, no `created_at` timestamp in Tier 2 manifest) so unchanged content produces an identical SHA-256 and triggers **true 0-byte disk no-op**. Weekly timer validates `bird -p` + active proxy config before atomic write. |
| **Tier 3: VM Disks & Binaries** | `/v2/images/*.{img,qcow2,raw,vmdk}` (+ `.prev`, `.sha256`) & `/v2/bin/*` (+ `.sha256`) | RouterOS CHR disks and downloaded `sing-box`/`mirage-rs` binaries. | Writes `.sha256` before atomic rename + hard-link `.prev` rotation + parent directory `fsync`. Boot loader automatically falls back to `<name>.prev` if primary image is missing or corrupt, preloads into `/run/vm` tmpfs via atomic `.tmp` with free-RAM and tmpfs space checks, and writes structured hydration status/warnings to `/run/appliance-preload-status.json`. |

**RAM-Only Systemd Timers (Zero Disk Wear, `Persistent=false`):**
*   `appliance-cache-sync.timer` — Weekly validated Tier 2 cache sync.
*   `appliance-bird-routes.timer` — Scheduled online BGP non-China route sync (drop-in in `/run/systemd/system/`, reconciled on boot).
*   `appliance-bird-health.timer` — Periodic 30s BIRD dataplane health gate (live port + `sing-box-ebpf` bpffs/TC check, 3-strike fail-open & auto-recovery).
*   `appliance-sub-sync.timer` — Per-subscription daily/weekly/monthly refresh across `sing-box` & `mirage-rs`.
*   `appliance-remote-backup.timer` — Scheduled remote Tier 1 backup push to WebDAV / Cloudflare R2 / Custom HTTP / rsync.

---

## Security & Operational Baseline

*   **Stateless Base Image & Hardened Pre-Init SSH**: Build hooks strip SSH host keys, truncate `/etc/machine-id`, and exclude `__pycache__`/`*.pyc`. Pre-init `/etc/ssh/sshd_config.d/10-appliance-init.conf` disables password login and restricts `AllowUsers root` (`PermitRootLogin no`) until first-boot setup completes. Initialized boots stamp `/var/lib/live/config/{user-setup,live-debconfig_passwd,sudo,login}` before `live-config.service` so default `user` (`live`) sudo is never recreated, and Web UI / First-Boot support RFC 4253 + `ssh-keygen`-validated root SSH public keys with pubkey-only anti-lockout protection.
*   **Headless First-Boot & Lock-Minimized Unified Backup Bundle**: Uninitialized boots do not require a physical monitor / TTY1 PIN (protected by the default-drop RFC1918 / link-local firewall); pre-init HTTP exposes only first-boot setup, local backup restore, and local OTA upload (arming `_PREINIT_REBOOT_ARMED` upon completion while blocking pre-init image upload, URL OTA fetch, un-armed reboot, and WebSocket terminals). Exporting backups prompts whether to stream-bundle VM disk images (`v2/images/*`, streamed lock-free from `/run/vm` tmpfs when RAM-resident), and importing separates Tier 1 config into `/v2/state.tar.gz` while staging bundled VM images into `/v2/images/`.
*   **Default-Drop Firewall**: Baseline `/etc/nftables.conf` (`table inet appliance_fw`) sets `input policy drop`, explicitly accepting `lo`, `established,related`, `icmp`/`ipv6-icmp`, DHCPv4 client, `br-transit:179`, RFC1918 & link-local `{22, 8080}` + UDP `{5353, 5355, 18899}`, and auto-linked WireGuard / Shadowsocks Share ports (with `appliance_ss_guard` at `priority -5` blocking banned client IPs before `appliance_fw`).
*   **Hardened Control Plane (`appliance-web` & `pty_ws.py`)**:
    *   **Concurrency & Caching**: `MAX_CONCURRENT_CONNS = 32` HTTP semaphore, dedicated `WS_CONN_SEM = 8` WebSocket terminal semaphore (`503` when full), `REQUEST_SOCKET_TIMEOUT = 30s` (extended to `300s` on restore/OTA/image uploads), `http.client._MAXHEADERS = 100`, UDP discovery rate limit (`15` replies/s), `MemoryHigh=160M`, `MemoryMax=192M`, `PrivateTmp=yes`, `_FIRST_BOOT_LOCK` serializing `/api/first-boot`, `token=` access-log redaction, `gzip` + `ETag` static asset caching, and 3-second TTL `get_system_status()` caching invalidated on every `POST`/`PUT`.
    *   **Headers, CSRF & CSWSH**: Enforces strict `Content-Security-Policy` (`default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'` — zero `'unsafe-inline'` in `script-src`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, rejects `Origin: null` and mismatched `Origin` vs `Host` (`403`) on all `POST`/`PUT` and `/ws/terminal/*` upgrades, and closes connections cleanly (`Connection: close`) on `400`/`411`/`413` upload rejections.
    *   **Sessions, Login Backoff & RFC 6455 Framing**: `HttpOnly; SameSite=Strict` cookies (`+ Secure` when served via `--tls-port`), `4h` idle TTL + `24h` absolute TTL (`MAX_SESSIONS = 64`), full session revocation + cookie rotation on root password change, exponential per-IP login backoff after 5 failed attempts (`15s..300s`, capped at `1024` IPs), strict client frame mask enforcement + fragment reassembly in `pty_ws.ws_decode_frames()`, 30-second live session re-checks, and 30-minute PTY idle timeout.
*   **Hardware Watchdog & Clean Boot Ordering**: `RuntimeWatchdogSec=30s` (udev auto-loads Intel `iTCO_wdt` / AMD `sp5100_tco`), `appliance-hydrate` retries slow USB/eMMC/NVMe drives up to 20 s with periodic `udevadm trigger`, `sing-box.service` and `mirage-rs.service` order `After=time-sync.target`, and `appliance-vfio`/`nic-rps-tuning` avoid deprecated `systemd-udev-settle.service`.
*   **OS Upgrade Procedure**: Upload the unified `debian-kvm-v4.7.7-amd64.img.gz` (or pull from an authenticated LAN/HTTPS URL) in Web UI **Backup & System -> System Upgrade (OTA)** for zero-downtime verified A/B slot switching, or flash onto a new disk and restore a unified backup bundle (with or without VM images) directly in First-Boot Web UI.

---

## Verification Gates

1.  **Source-to-Artifact Parity**: `find config -type f -newer binary/live/filesystem.squashfs | wc -l` == `0`; `/etc/appliance/build-info.json` includes `"layout_version": 1` and matches built artifact; single version string from `/etc/appliance/version` (`v4.7.7`), with zero version literals hardcoded in web assets (`tools/verify-release.sh` gate 5b).
2.  **Size & Package Gate**: `filesystem.squashfs <= 320 MB`; `initrd.img <= 50 MB` (`COMPRESS=zstd`); `r8168.ko*`, `r8125.ko*`, `sb_tproxy.bpf.o` compiled during build with zero compilers (`gcc-14`, `clang`, `linux-headers`, `dkms`, `binutils`) remaining in SquashFS (`gcc-14-base` preserved).
3.  **China Mirror Gate**: `binary` APT sources reference China mirror (`mirrors.tuna.tsinghua.edu.cn` or configured `DEBIAN_MIRROR_HOST`), zero `deb.debian.org` leaks.
4.  **Static, Line-Ending, Contract & Unit Test Gate**: Pure Unix LF line endings across all non-binary text files (`auto/`, `config/`, `tools/`, `tests/`, `docs/`); `pyflakes` zero warnings across all Python files, POSIX `sh -n`, `bash -n`, per-file `node --check` on `i18n.js` and `js/*.js` + Node `vm` full-chain load smoke test, 100% `en == zh` i18n key parity, 0 version literals in web assets, 0 inline `<script>`/`on*=` attributes & strict CSP `script-src 'self'`, embedded `ota-pubkey.pem` validity, lockstep `layout_version` cross-check (`tools/build-disk-image.sh` <-> `ota_mgr.CURRENT_LAYOUT_VERSION`), `0` `__pycache__`/`.pyc` in `config/includes.chroot/`, and `python3 -m unittest -v tests/test_v4_appliance.py` (355+ tests covering Batch 1–2, M1–M5, and F1–F2) passing 100% without `-B`. One-shot equivalent: `tools/verify-release.sh --pre-build`.
5.  **Live Hardware & Streaming OTA Gate**: Streaming extraction of `debian-kvm-v4.7.7-amd64.img.gz` via `ota_mgr.extract_slot_a_from_unified_stream()` + Ed25519 signature verification checks pass; booted host shows `findmnt` empty for boot/persistence partitions, `/run/appliance-boot-status.json` `ok` (`sha_verified: true`), `/run/appliance-preload-status.json` clean, RouterOS CHR running from `/run/vm/`, BIRD `ros_chr` `Established`, detached `systemd-run` rollback/commit/PTY operational, and remote backup push/restore verified.
