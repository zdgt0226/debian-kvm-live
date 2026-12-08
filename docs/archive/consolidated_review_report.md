# Consolidated Multi-Stage Review Report: `v4-slim-manifest-gateway.md`

* **Target Document:** `/opt/debian-kvm-live/docs/designs/v4-slim-manifest-gateway.md` (585 lines; `FeatureRange`: 1–387, `DetailedRange`: 388–585)
* **Mode:** Uninterrupted Full Flow (Stages 5 -> 6 -> 7 -> 8 -> 9)
* **Individual Stage Reports:**
  * Stage 5 (Initial Zoom Out + Inventive Catalyst): `zoom_out_report.md`
  * Stage 6 (Comprehension Test): `comprehension_report.md`
  * Stage 7 (Design Critic + Structural + Style): `critic_report.md`
  * Stage 8 (Intermediate Zoom Out / Scope-Creep Triage): `intermediate_zoom_out_report.md`
  * Stage 9 (Implementation Readiness + Codebase Details + Style): `implementation_readiness_report.md`

---

## Executive Verdict

**VERDICT: NOT READY FOR IMPLEMENTATION (13 Blockers, 11 Majors, 6 Nits consolidated after deduplication and Stage 8 Zoom-Out scope-creep triage).**

All five stages converged on the core architecture being sound in direction (three-tier manifest persistence with unmounted USB, `<=320 MB` SquashFS via disabling `LB_APT_RECOMMENDS` and bulk firmware, `macvtap` WAN + `br-transit` + BIRD eBGP + `sing-box` -> `Mirage-rs` seam), **but** direct inspection of `live-build`, `initramfs-tools`, Debian Trixie packages, `/opt/Mirage-rs`, and `/opt/debian-kvm-live` exposed **13 concrete Blockers** that would cause unbootable builds, chroot destruction during build, broken proxied return traffic, auth/SSH lockout on reboot, WAN-exposed unauthenticated setup, and proxy/BIRD startup failures if implemented as written.

Stage 8 (`egm-zoom-out`) also triaged and **rejected 6 over-engineered remediation proposals** from earlier stages (standalone proxy watchdog daemon, TLS PKI, early-boot Python config reconciler, per-VM systemd slice hierarchy, async RAM-snapshot `commit-vm`, and shutdown-target USB cache sync), keeping every recommended fix minimal and aligned with Debian/systemd/live-build native mechanics.

---

## Prioritized Consolidated Action Items

### 🔴 Blockers (Must Fix Before Implementation)

* **A-01 [Blocker] Fix Asymmetric Return Routing, Host Default Gateway, and RouterOS FastTrack Bypass**
  * *Problem*: Host has `192.168.88.2/24` with `gateway: 192.168.88.1` on `br-lan`. Host proxy replies to LAN clients (`192.168.88.x`) take the metric-0 connected route on `br-lan` directly instead of returning via `br-transit`, causing RouterOS CHR stateful firewall to drop flows as `connection-state=invalid`. Host outbound sockets also exit `br-lan` instead of `br-transit`, and RouterOS v7 FastTrack skips `/routing rule` (`direct-wan`).
  * *Required Fix*: Set Host default gateway to `10.254.0.1` (`br-transit`); choose **one** clean symmetry option—either (a) leave Host `br-lan` L2-only (manage Host via `10.254.0.2` routed through CHR + `wg0`) or (b) keep `192.168.88.2/24` on `br-lan` (no default gateway) + add one RouterOS `srcnat masquerade` rule on `out-interface=br-transit`; add the RouterOS v7 FastTrack exclusion rule for `br-transit`/`direct-wan`.

* **A-02 [Blocker] Fix `live-build` Overwrite Trap (`config/chroot`), Duplicate `-comp`, and Destructive `gcc*` Purge**
  * *Problem*: (1) `lb config` overwrites `config/chroot` (wiping manual `MKSQUASHFS_OPTIONS`), `binary_rootfs:314–319` already prepends `-comp`, and `-e` globs fail without `-wildcards`. (2) `apt-get purge ... gcc*` matches `gcc-14-base:amd64` (required by `libgcc-s1` and `libstdc++6`), destroying the chroot. (3) `MODULES=dep` inspects the build host's `/sys` tree and produces an unbootable USB ISO on target N3340 hardware.
  * *Required Fix*: Put all `live-build` overrides in `auto/config` (lock single compression format: `zstd` or `xz`); use `live-build`'s native **`config/rootfs/excludes`** to exclude `boot/vmlinuz*` and `boot/initrd.img*`; purge explicit compiler packages (`build-essential`, `gcc`, `g++`, `cpp`, `gcc-14`, `g++-14`, `cpp-14`, `binutils*`, `libc6-dev`, `linux-headers-*`, `linux-kbuild-*`, `dkms`, `r8168-dkms`, `r8125-dkms`), never `gcc*`; mandate `MODULES=most` + `COMPRESS=zstd` and prune only wireless/BT dirs inside `firmware-realtek` (`/lib/firmware/{rtlwifi,rtw88,rtw89,rtl_bt}`, keeping `/lib/firmware/rtl_nic`).

* **A-03 [Blocker] Prevent `live-config` (`components` + `hostname=debian-kvm`) From Clobbering Hydrated State**
  * *Problem*: `components` and `hostname=debian-kvm` in `LB_BOOTAPPEND_LIVE` run `live-config` during `sysinit.target` *after* `init-bottom/appliance-hydrate`, overwriting `/etc/hostname`, `/etc/hosts`, users, and SSH host keys on every boot.
  * *Required Fix*: Drop `hostname=debian-kvm` from `LB_BOOTAPPEND_LIVE` and pass `live-config.nocomponents=hostname,openssh-server,user-setup` (or disable/mask conflicting `live-config` components). Explicitly `rm -f /etc/ssh/ssh_host_*_key*` and truncate `/etc/machine-id` in `0100-fix-keys.hook.chroot` (removing `openssh-server.postinst` build-time keys), and run `appliance-apply-credentials.service` with `DefaultDependencies=no` (`Before=sysinit.target`, `WantedBy=sysinit.target`) so `/etc/machine-id` exists before `systemd-journald` and `systemd-networkd`.

* **A-04 [Blocker] Fix `init-bottom/appliance-hydrate` `PREREQ`, Dirty ext4 Journal, PCI Glue Modules, and `.factory-reset` `.prev` Bug**
  * *Problem*: (1) `init-bottom/appliance-hydrate` must declare `PREREQ=""` so it runs *before* `init-bottom/udev` moves `/dev` to `${rootmnt}/dev`. (2) Dirty ext4 journals after power loss break raw `mount -o ro` without `e2fsck -p`. (3) `appliance-hydrate-deps` omits x86_64 PCI glue modules (`xhci_pci`, `ehci_pci`, `ohci_pci`). (4) `.factory-reset` fails to delete `state.tar.gz.prev` / `cache.tar.gz.prev` / `.sha256`, causing immediate `.prev` restoration right after a reset. (5) Implementing full JSON/per-file-SHA256 tar validation in BusyBox `sh` is fragile.
  * *Required Fix*: Declare `PREREQ=""`; bundle `e2fsck`, `xhci_pci`, `ehci_pci`, `ohci_pci`, `blkid`, `tar`, `gzip`, `sha256sum`; run `e2fsck -p` before RO mount; have `.factory-reset` delete `state.tar.gz*` and `cache.tar.gz*` (including `.prev` and `.sha256`); keep `init-bottom` strictly minimal (validate Tier 1 `state.tar.gz` via `sha256sum -c` + 3-line `tar -tzf` check rejecting leading `/` or `..`), and move Tier 2 `cache.tar.gz` extraction into the single post-`switch_root` Python pass alongside `/v2/images/*`.

* **A-05 [Blocker] Complete `persist.manifest`, Fix `appliance-web` Credential Sync, and Resolve Autostart Symlinks**
  * *Problem*: Five runtime-persisted items are broken or missing: (1) `/etc/.appliance-initialized` (`INIT_MARKER`) missing -> reverts to unauthenticated first-boot on reboot; (2) `/root/.ssh/authorized_keys` missing -> locks out pubkey-only SSH; (3) `/etc/live/config.conf.d/99-appliance-noautologin.conf` + `/etc/sudoers.d/live` cleanup missing; (4) `wg_fw_mgr.py:22` writes `/etc/nftables.conf`, NOT `/etc/nftables.d/`; (5) `appliance-web` (`POST /api/first-boot`, `POST /api/ssh/password`) and `save-config` do not sync `/etc/shadow` root hash to `/etc/appliance/credentials.shadow`; (6) Blanket symlink ban breaks `virsh autostart` (`/etc/libvirt/qemu/autostart/*.xml`) and enabled systemd unit symlinks (`wg-quick@wg0`, `nftables`, active proxy).
  * *Required Fix*: Relocate `INIT_MARKER` to `/etc/appliance/initialized` (or persist it), add `root/.ssh/authorized_keys`, `etc/nftables.conf` (drop `/etc/nftables.d/`), and `etc/live/config.conf.d/99-appliance-noautologin.conf` to `persist.manifest`; make `appliance-web` password endpoints and `save-state()` extract/sync live `root` hash from `/etc/shadow` into `/etc/appliance/credentials.shadow`; persist VM/WG/proxy autostart intent declaratively in `/etc/appliance/` (reconciled on boot) or explicitly allow validated intra-tree symlinks under `etc/libvirt/qemu/autostart/`.

* **A-06 [Blocker] Fix `wg_fw_mgr.py:587` Sysctl Clobbering of `99-appliance-forwarding.conf`**
  * *Problem*: `wg_fw_mgr.py:587` overwrites `/etc/sysctl.d/99-appliance-forwarding.conf` with only `net.ipv4.ip_forward = ...`, erasing `send_redirects=0`, `rp_filter=2`, and `bpf_jit_enable=1` on every firewall/WG apply.
  * *Required Fix*: Move static gateway sysctls (`send_redirects=0`, `rp_filter=2`, `bpf_jit_enable=1`) into a separate read-only file `/etc/sysctl.d/98-appliance-gateway.conf` (or update `wg_fw_mgr.py` to preserve them).

* **A-07 [Blocker] Specify Proxy Binary Provisioning, Fix Boot Order, `bird.conf` `disabled;`, `+` Root Prefix, and Real `/opt/Mirage-rs` CLI/Caps**
  * *Problem*: (1) Neither `sing-box` (not in Debian Trixie apt) nor `mirage-rs` binary installation/persistence is specified. (2) Boot DAG orders proxy before `bird.service` while `ExecStartPost` runs `birdc enable ros_chr`; `bird.conf` omits `disabled;` on `ros_chr` (causing startup blackhole). (3) `ExecStartPost`/`ExecStopPost` under `User=proxy` fail `EACCES` on `birdc` and `nft` without systemd `+` prefix. (4) `table inet appliance_proxy` + `ip rule` startup loader is unspecified. (5) Verified `/opt/Mirage-rs` CLI is `/usr/local/bin/mirage-rs check -c <cfg>` and `mirage-rs client -c <cfg>` (not `mirage --check`) and requires `CAP_BPF`, `CAP_PERFMON`, `LimitMEMLOCK=infinity`.
  * *Required Fix*: Install pinned `sing-box` release binary (with SHA-256 verification) into `/usr/local/bin/sing-box` via build hook; order `bird.service` **before** `sing-box.service` with `disabled;` in `bird.conf` (plus 1-line `ExecStartPost` on `bird.service` to re-enable `ros_chr` if `sing-box` is active); use `+` prefix on `ExecStartPre`/`ExecStartPost`/`ExecStopPost` calling a tiny `appliance-proxy-nft up/down` helper (loading/flushing `table inet appliance_proxy`, `ip rule`, and `meta mark 0xca6c` WG underlay bypass); use native systemd `RestartSec=5s`, `StartLimitBurst=3`, `StartLimitIntervalSec=60s` for anti-flap (no custom watchdog daemon); remove non-existent `appliance-proxy.service` from Boot DAG; defer unshipped `mirage-rs.service` / switcher UI until binary ships while documenting exact verified `mirage-rs` CLI/capabilities in the OS seam.

* **A-08 [Blocker] Eliminate VFIO Split Source of Truth (`vfio.json` vs `network.json` v2)**
  * *Problem*: `apply-vfio-bindings.sh:8` and `vm_mgr.py:24` still read/write `/etc/appliance/vfio.json`, and `apply-vfio-bindings.sh` is omitted from Target Files.
  * *Required Fix*: Delete `/etc/appliance/vfio.json`; add `apply-vfio-bindings.sh` to Target Files and update both `apply-vfio-bindings.sh` and `vm_mgr.py` to derive VFIO PCI BDFs solely from `role == "vfio-passthrough"` in `/etc/appliance/network.json`; add `DefaultDependencies=no` and `Before=network-pre.target systemd-networkd.service libvirtd.service` to `appliance-vfio.service`.

* **A-09 [Blocker] Refactor `vm_mgr.py` Off `/var/lib/libvirt/templates` & Update `.sha256` on `commit-vm`**
  * *Problem*: (1) `vm_mgr.py` (`list_templates`, `create_or_update_vm`, `vm_action`) hardcodes `/var/lib/libvirt/templates`, which is empty under v4 direct `/v2/images/* -> /run/vm/*` loading. (2) `commit-vm` replaces `/v2/images/<disk>` without updating `/v2/images/<disk>.sha256`, causing next boot's `preload-ram-vms.sh` to reject the committed image. (3) `/run` tmpfs from initramfs is `10%` of RAM (~370 MiB on 4 GB RAM), risking `ENOSPC` with `/run/vm/` images + journald.
  * *Required Fix*: Refactor `vm_mgr.py` to read/manage disks directly from `/run/vm/` (and handle removed `ovmf` gracefully); require `commit-vm` to atomically update `.sha256` (and `.prev.sha256`), run detached from HTTP request thread (immune to `wg0` `SIGHUP`), bound ACPI shutdown to 30s (abort safely on timeout), and guarantee `try ... finally: virsh start`; mount a dedicated `tmpfs` at `/run/vm` (or size `initramfs.runsize=`) and copy with `--sparse=always` + pre-copy free-RAM check.

* **A-10 [Blocker] Close Blank-USB WAN Exposure, Fix Dual-NIC Fallback IP Collision, and Document Unconfigured Auth Gate**
  * *Problem*: (1) Adding `Address=192.168.100.2/24` to `99-appliance-default-dhcp.network` (`Name=en* eth*`) assigns identical IP/subnet to both NICs and collides with cable-modem `192.168.100.1/24`. (2) `table inet appliance_fw` restricts port `8080`/`22` to `br-lan`/`wg0` (which don't exist on blank USB), contradicting CUJ 1, while allowing all ports exposes an unauthenticated root-equivalent Web UI + PTY shell to ISP WAN. (3) `unassigned` NICs still match `99-appliance-default-dhcp.network` post-config.
  * *Required Fix*: Permit port `8080`/`22` in unconfigured `table inet appliance_fw` strictly from RFC1918 private source CIDRs (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`); bind static fallback IP `192.168.254.2/24` on a single recovery bridge/interface (not `Name=en* eth*`); emit explicit unaddressed `.network` files for `unassigned` NICs; block `/ws/terminal/*` with HTTP 403 until `INIT_MARKER` exists; document exact unauthenticated first-boot restore routes and HTTP-on-LAN / encrypted-`wg0` threat model (no custom TLS PKI).

* **A-11 [Blocker] Add Phased Implementation Checkpoints, Complete Write Allowlist, and Lock Exact API/Schema Contracts**
  * *Problem*: Flat 33-file inventory violates `Phasing & Checkpoints`; missing `config/common`, `config/binary`, `config/rootfs/excludes`, `usr/local/sbin/appliancectl`, `etc/initramfs-tools/conf.d/appliance-initramfs.conf`, and explicit systemd symlinks; omits REST route/JSON schemas, streaming `application/octet-stream` upload framing, `network.json` v2 `host-direct`/`vlans[]` fields, and `appliancectl` CLI flags.
  * *Required Fix*: Partition into **Phase 1** (Slim Base Appliance + `state.tar.gz`/`images/` + NIC/VFIO/CHR/fallback fixes) and **Phase 2** (`br-transit` + BIRD eBGP + `sing-box` + weekly `cache.tar.gz`) with per-phase build/test gates; enumerate every missing file in Target Files; document exact REST endpoints, streaming upload framing (buffer Tier 1 `state.tar.gz <= 16 MiB` in RAM to validate before locking/mounting USB RW; stream only Tier 3 `images/*` to USB), and `network.json` v2 full schema.

* **A-12 [Blocker] Add Required `## Risks & Mitigations` Section (`feature-spec-standard.md`)**
  * *Problem*: Both `egm-structural` and `egm-design` flagged the missing `## Risks & Limits` / `## Risks & Mitigations` section mandated by `feature-spec-standard.md:23–27, 38`.
  * *Required Fix*: Add a concise `## Risks & Mitigations` section (table covering dirty USB/power loss, asymmetric routing/FastTrack, `commit-vm` downtime, 4 GB RAM/OOM, blank-USB WAN exposure, RTL8168E VFIO FLR limits, and 2C/2T throughput ceiling).

* **A-13 [Blocker] Fix Alternatives Attribution Rule Violation (`feature-spec-standard.md:19–21`)**
  * *Problem*: Six alternatives (A, C, D, E, F, G) state `"Rejected by author:"` without a linked issue, discussion, or PR, violating `The Alternatives Rule`.
  * *Required Fix*: Remove `"Rejected by author:"` prefixes and lead directly with concrete technical/scope trade-offs across all 8 alternatives.

---

### 🟡 Majors (Should Fix Before Implementation)

* **A-14 [Major] Simplify Control Plane Boundaries (Replace God Module `appliancectl.py` & Dead `backup_mgr.py`)**: Replace `backup_mgr.py` with a focused `persistence_mgr.py` (USB lock, atomic mount/write/umount, manifest pack/unpack, streaming `images/`), keep `commit_vm()` inside `vm_mgr.py` (reusing `virsh`/XML helpers), remove `appliancectl migrate-v3` (YAGNI), keep `manifest.json` minimal (`schema_version`, `created_at`, `hostname`), and initialize `/run/appliance-last-saved.json` in `appliance-apply-credentials.sh` and `save-state`.
* **A-15 [Major] Close Open Questions & Lock Inline Design Hedges**: (1) `r8125-dkms` is confirmed in Debian Trixie `non-free` (`9.015.00-1`), and parameterize `0200-dkms-initramfs.hook.chroot` over a driver list; (2) lock `nchnroutes.conf` as Web-uploaded or user-URL-fetched (validated `100 <= prefixes <= 50000`, skip prefix gate if placeholder); (3) lock SquashFS compression (`zstd` or `xz`), `MODULES=most`, drop `ovmf` (update `vm_mgr.py`/`index.html`), lock `macvtap` `mode='passthrough'`, lock 90s rollback timer, and define `enable-nic-rps.sh` on `nproc <= 2` as `exit 0`.
* **A-16 [Major] Fix WireGuard Underlay Exemption, Client `AllowedIPs`, and `nftables` Counters**: Configure `FwMark = 0xca6c` on `wg0` and exempt `meta mark 0xca6c` in `appliance_proxy` + CHR `direct-wan`; restrict `wg_fw_mgr.py:309` client `AllowedIPs` to management subnets (not `0.0.0.0/0, ::/0`); add named `counter` statements in `render_nftables_conf()` so `nft list counters` returns data.
* **A-17 [Major] Fix QEMU OOM Scope Protection, `libvirt` `default` Network, and `systemd-timesyncd`**: Libvirt runs QEMU in `machine-qemu-*.scope` under `machine.slice` (not inheriting `libvirtd.service` `OOMScoreAdjust`); protect CHR via `machine.slice` / libvirt QEMU hook and set `libvirtd.service` to `-500`; remove `libvirt`'s unused `default` NAT network in build hook (avoids errors without `dnsmasq-base`); add `systemd-timesyncd` for diskless boot clock sync.
* **A-18 [Major] Remove Platform Reinventions & Contradictory Controls**: Delete bespoke `sys-fs-bpf.mount` (native in Debian 13 systemd); delete contradictory `systemd.socket` proposal (`appliance-web` already uses `ReusableThreadingHTTPServer` + `--mode both`); refactor `appliance-web:707` `PUT /api/backup/restore` to stream `self.rfile` directly instead of `tempfile.mktemp(..., dir="/run")`; add PCI `bdf` resolution to `network_mgr.list_interfaces()`.
* **A-19 [Major] Document Existing Auth/Discovery Components & `nchnroutes` Format**: Briefly define `appliance-init` (dropping its dead port-8899 server), UDP discovery (`--mode both`), Web UI first-boot-to-auth transition, `live-config` `user` account locking, and expected BIRD `static` syntax for `/etc/bird/nchnroutes.conf`.
* **A-20 [Major] Calibrate Timings, Durability Stats, Savings Projections, and Measurable E2E Criteria**: Reframe `~5–8s`, `~10–15s`, `~1s`, `~1–2s`, `99.99%`, `<0.002%`, `~600 MB`, `~100–200 MiB`, and `~120 MB` as target bounds/estimates with explicit assumptions; narrow absolute claims (`never exhausting`, `eliminating all conntrack drops`, `always reach` without laptop static IP, `eliminating arbitrary filesystem exposure`); replace subjective E2E phrases (`healthy hydration`, `boots cleanly`, `runs cleanly`, `within seconds`) with concrete JSON fields, exit codes, BGP hold-timer bounds, and MiB units matching `free -m`.
* **A-21 [Major] Fix Heading Hierarchy (`Additional Resources` & `Future Improvements`)**: Promote `### Additional Resources` (line 373) and `### Future Improvements` (line 380) to H2 (`##`), and fix flat H4 category vs item numbering in Detailed Implementation Plan.
* **A-22 [Major] Add Itemized 4 GB RAM Budget, USB 3x Space Budget, and Cross-Subnet / VFIO Rollback Rules**: Include an explicit RAM breakdown table (including secondary headless VM headroom), state >=3x VM image size requirement on `LABEL=persistence`, handle cross-subnet transition safely (keep fallback IP briefly or opt-out rollback on intentional subnet change), and require reboot (not live rollback) for `vfio-passthrough` transitions on RTL8168E.
* **A-23 [Major] Expand Unit Test Cases & Mock Boundaries (Item 32)**: Enumerate concrete happy-path and edge-case tests (`flock`, `.prev` fallback, `.factory-reset` wiping `.prev`, path traversal/symlink rejection, `commit-vm` `.sha256` update & ACPI timeout, `credentials.shadow` Web sync, `wg_fw_mgr` sysctl preservation, deleted `/api/files/*` returning 404).
* **A-24 [Major] Trim Unneeded Packages & Legacy v3.1 Dead References**: Drop `rsync` and redundant `wireguard` metapackage from `kvm-host.list.chroot`; remove stale `"avahi"` from `LOG_UNITS` and update `index.html` `<select id="logUnit">`; remove `.local` / `MulticastDNS=yes` references; explicitly document `/usr/bin/qemu-system-i386` hook deletion.

---

### 🟢 Nits (Polish)

* **A-25 [Nit] Altitude Control in Technical Plan (§2, §5, §7)**: Move exact CLI flags, INI keys, Python method calls, and raw libvirt XML attributes out of high-level Technical Plan sections into Detailed Implementation Plan.
* **A-26 [Nit] Markdown Formatting & Link Consistency**: Convert backtick paths in `Additional Resources` to clickable Markdown links, standardize horizontal rules to `---` symmetrically, align bold colon placement (`**Label:**`), and add missing blank line at line 198–199.
* **A-27 [Nit] Style & Terminology Cleanup**: Replace informalisms (`3 AM Observability`, `single-glance`, `CPU Hygiene`, `upgrade-brick`, `Guardrails`, `Swappable`, `headless operators`), trim redundancies (`exact same`, `cleanly`, `minimum ... >=`), standardize on `"USB flash drive"`, split long Overview sentences, fix `MetricsSampler` vs `read_storage_stats()` attribution, and clarify `/v2/` schema version vs v4 release and RouterOS license tiers.
* **A-28 [Nit] Document Existing 3-Second Bootloader Timeout & `AGENTS.md` Deviations**: Mention retaining the 3-second GRUB/ISOLINUX timeout before testing it in Verification Plan, and explicitly list intentional `AGENTS.md` updates.
* **A-29 [Nit] Acquire `/run/appliance.lock` in `preload-ram-vms.sh`**: Serialize early USB RO mount with `persistence_mgr` locking.
* **A-30 [Nit] Define Streaming Export/Import Container Format**: Clarify whether `include_images` uses a single combined archive or separate `/api/backup/export` + `/api/images/upload` endpoints, and clarify upload checksum verification (internal `manifest.json` vs external `.sha256`).

---

## Traceability Matrix (Raw Stage Findings -> Consolidated Actions)

| Stage / Reviewer | Raw Finding ID(s) | Mapped Consolidated Action(s) | Disposition / Triage Note |
| :--- | :--- | :--- | :--- |
| **Stage 5 (`egm-zoom-out`)** | #1, #2 | A-07, A-08 | Accepted (Blockers) |
| **Stage 5 (`egm-zoom-out`)** | #3, #4, #5, #6, #7, #8 | A-04, A-10, A-11, A-14, A-15, A-18, A-24, A-25 | Accepted |
| **Stage 5 (`egm-inventive-catalyst`)** | #4 | A-11 | Accepted (RAM-buffer Tier 1 `<=16 MiB`, stream Tier 3) |
| **Stage 5 (`egm-inventive-catalyst`)** | #1, #2, #3, #5, #6 | *Triaged out by Stage 8* (simpler fixes in A-07, A-09, A-17) | Rejected as scope creep (no early-boot Python reconciler, watchdog daemon, async RAM-snapshot flush, per-VM slices, or shutdown USB writes) |
| **Stage 6 (`egm-comprehension`)** | #1, #2, #3, #4, #5 | A-05, A-07, A-10, A-16 | Accepted |
| **Stage 6 (`egm-comprehension`)** | #6, #7, #8, #9, #10, #11, #12 | A-14, A-15, A-18, A-19, A-27, A-28, A-30 | Accepted |
| **Stage 7 (`egm-design`)** | Blockers #1, #2, #3, #4, #5 | A-01, A-02, A-03, A-04, A-10 | Accepted (TLS PKI sub-recommendation triaged out by Stage 8) |
| **Stage 7 (`egm-design`)** | Majors #6–#15 | A-02, A-05, A-07, A-09, A-12, A-15, A-16, A-17, A-18, A-22 | Accepted (native systemd anti-flap & `ReusableThreadingHTTPServer` reused) |
| **Stage 7 (`egm-design`)** | Nits #16–#18 | A-13, A-17, A-28 | Accepted |
| **Stage 7 (`egm-structural`)** | #1, #2, #3, #4, #5, #6 | A-12, A-13, A-21, A-26 | Accepted |
| **Stage 7 (`egm-style`)** | Majors #1–#7, Nits #8–#11 | A-15, A-20, A-27 | Accepted |
| **Stage 8 (`egm-zoom-out`)** | #1–#12 | A-01 through A-28 | Authoritative simplicity triage applied across all items |
| **Stage 9 (`egm-implementation-readiness`)** | Blockers #1–#5, Majors #6–#11, Nits #12–#13 | A-02, A-04, A-05, A-06, A-07, A-08, A-09, A-10, A-11, A-15, A-16, A-23, A-24 | Accepted |
| **Stage 9 (`egm-codebase-details`)** | Blockers #1–#10, Majors #11–#18, Nit #19 | A-02, A-03, A-04, A-05, A-06, A-07, A-08, A-09, A-10, A-11, A-15, A-16, A-17, A-18, A-23, A-24, A-27, A-29 | Accepted (`r8125-dkms` & `/opt/Mirage-rs` CLI/caps verified directly) |
| **Stage 9 (`egm-style`)** | Majors #1–#4, Nits #5–#7 | A-15, A-20, A-21, A-27 | Accepted |
