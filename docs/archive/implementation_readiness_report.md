# Stage 9: Implementation Readiness Test Report (`DetailedRange`, Lines 388–585)

* **Target Document:** `/opt/debian-kvm-live/docs/designs/v4-slim-manifest-gateway.md` (DetailedRange: Lines 388–585)
* **Standard:** `/root/.gemini/config/plugins/egm/resources/document_standards/implementation-readiness-standard.md`
* **Reviewers:** `egm-implementation-readiness` (`agents/implementation_readiness.md`), `egm-codebase-details` (`agents/codebase_details.md`), `egm-style` (`agents/style.md`)

---

## Part A: Pragmatic Tech Lead Audit (`egm-implementation-readiness`) — Verdict: FAIL (5 Blockers, 6 Majors, 2 Nits)

### Blockers
1. **[Blocker] Missing Phasing & Incremental Checkpoints** (lines 388–585): Flat 33-file inventory with only one end-of-project Verification Plan. Split into ordered buildable/testable phases with per-phase verification commands.
2. **[Blocker] Unresolved Build & Packaging Decisions** (lines 50–51, 396, 400, 405, 415): `r8125-dkms` source vs hard gate; `xz` vs `zstd` and `lb config` overwriting `config/chroot` (`MKSQUASHFS_OPTIONS`); Open Question 2 (`nchnroutes` refresh ownership) unresolved.
3. **[Blocker] Missing Persisted State & Symlink Ban Breakage** (lines 435, 443, 447, 475, 531, 541–547): `persist.manifest` omits `/etc/.appliance-initialized`, `/root/.ssh/authorized_keys`, `/etc/live/config.conf.d/99-appliance-noautologin.conf`, `/etc/nftables.conf` (vs `/etc/nftables.d/`), and systemd unit enablement; `appliance-web` password endpoints omit writing `/etc/appliance/credentials.shadow`; blanket symlink ban breaks `/etc/libvirt/qemu/autostart/*.xml`.
4. **[Blocker] Boot-Order, Permission & Initramfs Logic Failures** (lines 433–435, 445, 489, 501–507): Proxy `ExecStartPost`/`ExecStopPost` under `User=proxy` lacks `+` root prefix (`birdc`/`nft` fail); `mirage-rs.service` lacks `CAP_BPF`/`CAP_PERFMON`/`LimitMEMLOCK=infinity`; `sing-box`/`mirage-rs` binaries not installed; `bird.conf` lacks `disabled;` on `ros_chr` + inverted boot order; `.factory-reset` does not delete `.prev` files (causing immediate `.prev` restore); `appliance-apply-credentials.service` / `appliance-vfio.service` systemd early-boot ordering cycles; `apply-vfio-bindings.sh` still reads `/etc/appliance/vfio.json`.
5. **[Blocker] Missing HTTP API, Auth-Exemption, Streaming Framing & CLI Contracts** (lines 461–471, 533, 537, 541–547): Missing REST route/schema specs, first-boot unauthenticated restore exemption rules, chunked `application/octet-stream` streaming upload framing, incomplete `network.json` v2 (`host-direct`, `vlans[]`, v1->v2 migration), and `appliancectl` CLI flags/exit codes.

### Majors
6. **[Major] Incomplete Target Files Write Allowlist** (lines 390–560): Missing `config/common`, `config/binary`, `usr/local/sbin/appliancectl`, `usr/local/sbin/apply-vfio-bindings.sh`, `etc/nftables.conf`, `etc/initramfs-tools/conf.d/appliance-initramfs.conf` (`MODULES=most`, never `MODULES=dep`), explicit systemd enablement symlinks, and expanded `oom.conf` paths.
7. **[Major] `wg_fw_mgr.py:587` Clobbers `99-appliance-forwarding.conf` & Missing `nftables` Counters/Exemption Spec** (lines 481, 529–531).
8. **[Major] `vm_mgr.py` Hardcodes `/var/lib/libvirt/templates/` & Underspecified `commit-vm` Timeout/Failure Mechanics** (lines 449, 468, 525–527).
9. **[Major] Dual-NIC Fallback IP `192.168.100.2/24` Collision Across `Name=en* eth*`** (lines 485–487).
10. **[Major] Unspecified 2C/2T RPS Behavior in `enable-nic-rps.sh`** (lines 493–495).
11. **[Major] Concrete Unit Test Cases & Mock Boundaries Missing in Item 32** (lines 553–555).

### Nits
12. **[Nit] Unused `rsync` & `wireguard` Metapackage; Explicit `/usr/bin/qemu-system-i386` Path** (lines 405, 411).
13. **[Nit] Stale `"avahi"` in `LOG_UNITS` & `.local`/mDNS References** (line 539).

---

## Part B: Codebase Details Audit (`egm-codebase-details`) — Verdict: FAIL (10 Blockers, 8 Majors, 1 Nit)

### Blockers
1. **[Blocker] `lb config` Overwrites `config/chroot` & `binary_rootfs` Duplicate `-comp` / Non-Glob `-e`** (lines 394–400, 566 vs `/usr/lib/live/build/config:1156–1191`, `binary_rootfs:313–336`): Use `live-build`'s native `config/rootfs/excludes` (passes `-wildcards -ef /excludes` without touching `chroot/boot/*`) instead of `MKSQUASHFS_OPTIONS` in `config/chroot`. Add `config/common`, `config/binary`, `config/rootfs/excludes` to Target Files.
2. **[Blocker] `apt-get purge ... gcc*` Destroys Chroot by Matching `gcc-14-base:amd64`** (lines 413–415 vs `live-image-amd64.packages:86`): Purge explicit compiler packages (`gcc`, `g++`, `cpp`, `gcc-14`, `g++-14`, `cpp-14`, `build-essential`, `binutils*`, `libc6-dev`, `linux-headers-*`, `linux-kbuild-*`, `dkms`, `r8168-dkms`, `r8125-dkms`), never `gcc*`.
3. **[Blocker] Five Critical Runtime States Missing from `persist.manifest`** (lines 441–447, 529–531, 541–547): `/etc/.appliance-initialized` (`appliance-web:57`), `/root/.ssh/authorized_keys` (`appliance-web:180`), `/etc/live/config.conf.d/99-appliance-noautologin.conf` + `/etc/sudoers.d/live` cleanup, `/etc/nftables.conf` vs `/etc/nftables.d/`, and enabled systemd symlinks (`wg-quick@wg0`, `nftables`, active proxy).
4. **[Blocker] `appliance-web` Password Endpoints Omit Writing `/etc/appliance/credentials.shadow`** (lines 445–447, 473–475, 541–547 vs `appliance-web:806,1051`).
5. **[Blocker] `wg_fw_mgr.py:587` Overwrites `/etc/sysctl.d/99-appliance-forwarding.conf`** (lines 481–483, 529–531).
6. **[Blocker] Blanket Symlink Ban Breaks `virsh autostart` (`/etc/libvirt/qemu/autostart/*.xml`)** (lines 199, 358, 435, 443, 467 vs `vm_mgr.py:402,468`).
7. **[Blocker] `init-bottom/appliance-hydrate` Must Declare `PREREQ=""` (Not `"udev"`)** (lines 433–435 vs `/usr/share/initramfs-tools/init:267–268`): Otherwise it runs after `init-bottom/udev` moves `/dev` to `${rootmnt}/dev`, breaking `blkid`, `mount`, and `/dev/kmsg`.
8. **[Blocker] `vm_mgr.py` Hardcodes `/var/lib/libvirt/templates` Across `list_templates`, `create_or_update_vm`, `vm_action`** (lines 449–451, 525–527, 544).
9. **[Blocker] Proxy / BIRD Contract Defects Verified Against `/opt/Mirage-rs`** (lines 83, 180, 234–238, 280, 455, 501–507 vs `/opt/Mirage-rs/README.md:311`, `install.sh:1553–1570`): Actual CLI is `/usr/local/bin/mirage-rs` (`mirage-rs check -c <config>`, `mirage-rs client -c <config>`), not `mirage --check`; needs `CAP_BPF`, `CAP_PERFMON`, `LimitMEMLOCK=infinity`; needs `+` prefix on `ExecStartPost`/`ExecStopPost` for `birdc`/`nft`; `bird.service` must start before proxy with `disabled;` on `ros_chr`; neither `sing-box` nor `mirage-rs` binary provisioning is specified.
10. **[Blocker] `commit-vm` Does Not Update `/v2/images/<disk>.sha256`** (lines 451, 468): Next boot's `preload-ram-vms.sh` checksum verification will reject the newly committed `chr.img`.

### Majors
11. **[Major] Missing Implementation Phasing & Checkpoints** (lines 388–585).
12. **[Major] Zero-Decision Rule Violations** (missing HTTP API contracts; note `r8125-dkms` IS available in Debian Trixie `non-free` `9.015.00-1`; Open Question 2 unaddressed; `xz`/`zstd` conflict; `firmware-realtek` prune paths `/lib/firmware/{rtlwifi,rtw88,rtw89,rtl_bt}` vs keep `/lib/firmware/rtl_nic`; RPS 2C/2T rule; `macvtap` mode & `ovmf` cleanup; `commit-vm` timeout & partial Tier 2 cache gating).
13. **[Major] `0100-fix-keys.hook.chroot` Must Explicitly Delete `openssh-server.postinst` Host Keys & Truncate `/etc/machine-id`** (lines 355, 409–411); `mkdir -p /run/vm` in chroot hook is a runtime no-op.
14. **[Major] Dual-NIC Fallback IP `192.168.100.2/24` Collision & `unassigned` NICs Matching `99-appliance-default-dhcp.network`** (lines 485–487).
15. **[Major] `apply-vfio-bindings.sh` Still Reads `vfio.json`, `appliance-vfio.service` Needs `DefaultDependencies=no` + `Before=network-pre.target`, and `appliance-apply-credentials.service` in `multi-user.target` Runs Too Late for `/etc/machine-id`** (lines 445–447, 489–491, 521–527).
16. **[Major] Libvirt Spawns QEMU in `machine-qemu-*.scope` Under `machine.slice`, NOT Inheriting `libvirtd.service` `OOMScoreAdjust=-900`** (lines 294, 362, 509–511).
17. **[Major] `appliance-hydrate-deps` Missing PCI Glue Modules (`xhci_pci`, `ehci_pci`, `ohci_pci`) & `/run` Tmpfs Is `10%` of RAM (~370 MiB) Moved From Initramfs** (lines 207, 437–439 vs `/usr/share/initramfs-tools/init:208,272`): `/run/vm` needs its own tmpfs mount (or `initramfs.runsize=`) to avoid `ENOSPC`.
18. **[Major] Missing `/usr/local/sbin/appliancectl` Binary, `appliance-web:707` `tempfile.mktemp(..., dir="/run")`, Missing PCI `bdf` in `network_mgr.list_interfaces()`, `vlans[]` Bridge Binding Schema, and `wg_fw_mgr.py:309` Full-Tunnel `AllowedIPs = 0.0.0.0/0, ::/0`** (lines 461–475, 521–535).

### Nits
19. **[Nit] Minor Codebase Accuracy & Cleanup**: `MetricsSampler` reads `/proc/*` while `blkid`/`findmnt` are in `read_storage_stats()` (`GET /api/metrics/history`); remove stale `"avahi"` from `LOG_UNITS` & update `<select id="logUnit">` in `index.html`; remove non-existent `appliance-proxy.service` from Boot DAG; drop `rsync` & `wireguard` metapackage; acquire `/run/appliance.lock` in `preload-ram-vms.sh`; expand unit test list.

---

## Part C: Style Copy-Edit Audit (`egm-style`, DetailedRange Lines 388–585) — 0 Blockers, 4 Majors, 3 Nits

### Majors
1. **[Major] Unresolved Inline Hedges Contradicting Locked Requirements** (lines 396, 400, 405): Remove `(and r8125-dkms per Open Question 1)` and `(or zstd)`.
2. **[Major] Uncalibrated Capability/Impact Claims** (lines 396, 400, 415, 544): Replace `"enforce the <=320 MB target"` with `"target"`; qualify `"reclaiming ~120 MB"` as pre-slimming uncompressed size; clarify firmware pruning in Item 1 vs `update-initramfs` in Item 5; narrow `"eliminating arbitrary filesystem exposure"` (Host Shell terminal remains for authenticated users).
3. **[Major] Subjective & Uncalibrated E2E Acceptance Criteria** (lines 577–581): Replace `"healthy hydration"`, `"boots cleanly"`, `"P1/P10"`, `"~10–15s"`, `"zero loop"`, `"within seconds"`, `"runs cleanly"`, and match `free -m` output units (MiB).
4. **[Major] Ambiguous Behavior Wording** (lines 435, 495): Specify exact `.factory-reset` action (delete vs archive) and exact 2C/2T RPS policy (`nproc <= 2`).

### Nits
5. **[Nit] Buzzwords & Misplaced Modifiers** (lines 479, 487, 506, 510, 538, 546): Replace `"single-glance"`, `"pipeline"`, `"Guardrails"`, `"Swappable"`, `"headless operators"`.
6. **[Nit] Redundancies & Filler Words** (lines 415, 419, 435, 447, 451, 455, 467, 491, 523, 527, 568, 575).
7. **[Nit] Flat H4 Hierarchy, `-ly` Adverb Hyphenation & Dense Sentences** (lines 392–560).
