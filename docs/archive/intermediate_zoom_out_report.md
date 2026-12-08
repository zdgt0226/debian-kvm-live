# Stage 8: Intermediate Zoom Out Review Report (`egm-zoom-out`, Mode: REVIEW)

* **Target Document:** `/opt/debian-kvm-live/docs/designs/v4-slim-manifest-gateway.md` (Lines 1–585)
* **Cross-Audited Reports:** `zoom_out_report.md` (Stage 5), `comprehension_report.md` (Stage 6), `critic_report.md` (Stage 7)
* **Standard:** `/root/.gemini/config/plugins/egm/resources/document_standards/zoom-out-standard.md`

---

## Executive Verdict & Context Sufficiency Check

**Prerequisite Check (Context Sufficiency):** Pass.
**Overall Simplicity Verdict:** **FAIL (5 Blockers, 6 Majors, 2 Nits).**
Stages 6 and 7 surfaced genuine correctness bugs (asymmetric return routing, `MODULES=dep`, `live-config` clobbering, missing `sing-box` binary delivery, dirty ext4 journals, blank-USB WAN exposure), while several proposed remediations across prior reports risk over-engineering (standalone watchdog daemon, custom initramfs JSON/tar validators, early-boot Python config reconciler, per-VM systemd slices, TLS PKI, dual-path RAM-snapshot flushing, shutdown USB write hooks). Direct codebase inspection also revealed `wg_fw_mgr.py` path/sysctl conflicts and confirmed `appliance-web` already implements `ReusableThreadingHTTPServer` and `--mode both`.

---

## Part A: Architectural & Codebase Findings (Design + Simplest Blocker Fixes)

### 1. [Blocker] Asymmetric Return Routing & Gateway Contradiction — Fix at Topology Level, Not via Linux Policy-Routing Hacks
* **Affected Scope:** `Technical Plan §1, §5, §6` (lines 102–107, 144, 257–258, 284); `critic_report.md` Part A Blocker #1.
* **Simplest Resolution:** Set Host default gateway to `10.254.0.1` (`br-transit`), pick **one** simple symmetry option — either (A) Host `br-lan` L2-only (management via `10.254.0.2` + `wg0`) or (B) keep `192.168.88.2/24` on `br-lan` (no default gateway) + one RouterOS `srcnat masquerade` on `out-interface=br-transit` — and add the single RouterOS v7 FastTrack exclusion rule for `br-transit`/`direct-wan`.

### 2. [Blocker] Codebase Reuse Mismatch in `wg_fw_mgr.py` (`/etc/nftables.conf` vs. `/etc/nftables.d/` & Sysctl Clobbering)
* **Affected Scope:** `Technical Plan §3` (line 179), `Detailed Implementation Plan §11, §17, §28`.
* **Simplest Resolution:** Keep `wg_fw_mgr.py` writing `/etc/nftables.conf` (already isolates `table inet appliance_fw`) and persist `etc/nftables.conf` in `persist.manifest` (drop `/etc/nftables.d/`). Place static gateway sysctls (`send_redirects=0`, `rp_filter=2`, `bpf_jit_enable=1`) in `/etc/sysctl.d/98-appliance-gateway.conf` so `wg_fw_mgr.py:587` never overwrites them.

### 3. [Blocker] Over-Engineered Initramfs Hydration & Validation (Split USB Mounts + BusyBox Validator Creep)
* **Affected Scope:** `Technical Plan §3–§4`, `Detailed Implementation Plan §9–§14`; `critic_report.md` Part A Blocker #5.
* **Simplest Resolution:** Keep `init-bottom/appliance-hydrate` minimal (~35 lines POSIX `sh`, bundling `e2fsck` to run `e2fsck -p` before RO mount, validating only Tier 1 `/v2/state.tar.gz` via `sha256sum -c` + 3-line `tar -tzf` path check, dropping initramfs JSON/per-file SHA-256 parsing). Combine Tier 2 (`cache.tar.gz`) and Tier 3 (`/v2/images/*`) into one post-`switch_root` Python pass in `vm-ram-preload.service` (reusing `tarfile` + `--sparse=always` + RAM check).

### 4. [Blocker] Unresolved Core Blockers With One-Line Platform Fixes
* **Affected Scope:** `Technical Plan §2, §4, §5, §6`; `Detailed Implementation Plan §1, §3, §5, §19, §22, §23, §26, §27`.
* **Simplest Resolution:** (1) Fetch pinned `sing-box` release binary (with SHA-256 verification) into `/usr/local/bin/sing-box` in a build hook; (2) delete `/etc/appliance/vfio.json` and read VFIO BDFs from `/etc/appliance/network.json` in `apply-vfio-bindings.sh` and `vm_mgr.py`; (3) keep `MODULES=most` + `COMPRESS=zstd` (never `MODULES=dep`); (4) drop `hostname=debian-kvm` from `LB_BOOTAPPEND_LIVE` and pass `live-config.nocomponents=hostname,openssh-server,user-setup`.

---

## Part B: Scope-Creep & Over-Engineering Triage of Prior Stage Recommendations

### 5. [Blocker] REJECT Scope Creep: Standalone Proxy-Liveness Watchdog Daemon (Catalyst #2, Critic Major #7)
* **Simplest Resolution:** Order `bird.service` before `sing-box.service` with `protocol bgp ros_chr { disabled; ... }`; use systemd's `+` root prefix for `ExecStartPre`/`ExecStartPost`/`ExecStopPost` (`appliance-proxy-nft up/down` including `meta mark` WG underlay exemption and `birdc enable/disable`); prevent BGP flap storms via native systemd `Restart=on-failure`, `RestartSec=5s`, `StartLimitBurst=3`, `StartLimitIntervalSec=60s`; add 1-line `ExecStartPost` on `bird.service` to re-enable `ros_chr` if `sing-box` is active.

### 6. [Major] REJECT Scope Creep: TLS PKI, Custom Bootstrap Auth, or Dual-NIC Static Fallback IP (Critic Blocker #4, Comprehension #2 & #7)
* **Simplest Resolution:** Explicitly document HTTP-only on trusted LAN (`br-lan`) and encrypted WireGuard (`wg0`); restrict default unconfigured `table inet appliance_fw` port `8080`/`22` to RFC1918 private sources (blocking public ISP WAN IPs); bind fallback IP `192.168.254.2/24` (avoiding `192.168.100.0/24` cable modems) on a single recovery bridge/interface; gate `/terminal/*` on `INIT_MARKER.exists()` (403 before init); document existing `appliance-web` + `appliance-init` auth flow and drop `appliance-init`'s dead port-8899 server.

### 7. [Major] REJECT Scope Creep: Intent-Only Early-Boot Python Reconciler (Catalyst #1), Per-VM Systemd Slices (Catalyst #5), RAM-Snapshot Dual-Path `commit-vm` (Catalyst #3), and Shutdown Cache Sync Hook (Catalyst #6)
* **Simplest Resolution:** Keep rendered `.network`/`nftables.conf` in `state.tar.gz` (new hardware falls through to `99-appliance-default-dhcp.network` naturally); set `libvirtd.service` `OOMScoreAdjust=-500` (skip per-VM slices); run `commit-vm` detached from HTTP request thread with 30s ACPI timeout and `try ... finally: virsh start`; skip shutdown-target USB writes; **ACCEPT Catalyst #4** (buffer small Tier 1 `state.tar.gz <= 16 MiB` in RAM and validate before locking/mounting USB RW; stream only Tier 3 `images/*` directly to USB).

### 8. [Major] Remove Remaining YAGNI Features & Platform Reinventions
* **Simplest Resolution:** Parameterize `0200-dkms-initramfs.hook.chroot` driver list (default `r8168`, optional `r8125`); cut unshipped `mirage-rs.service` / switcher UI / `mirage --check` while keeping OS seam (`table inet appliance_proxy`, native `/sys/fs/bpf`, `bpftool`); delete `appliancectl migrate-v3`; delete bespoke `sys-fs-bpf.mount` (native in Trixie systemd); delete contradictory `systemd.socket` proposal (`appliance-web` already uses `ReusableThreadingHTTPServer` + `--mode both`); keep `/etc/bird/nchnroutes.conf` upload/URL-fetched (`100 <= N <= 50000` prefix bounds).

### 9. [Major] Eliminate God Module `appliancectl.py`, Dead `backup_mgr.py`, and Redundant Integrity Metadata
* **Simplest Resolution:** Replace `backup_mgr.py` with focused `persistence_mgr.py` (USB lock/mount/atomic-write/pack-unpack/image streaming); keep `commit_vm()` inside `vm_mgr.py`; keep `manifest.json` minimal (`schema_version`, `created_at`, `hostname`); initialize `/run/appliance-last-saved.json` in `appliance-apply-credentials.sh` and on every `save-state`.

### 10. [Major] Phase the 33-File Rewrite & Clean Up Dead Packaging Artifacts
* **Simplest Resolution:** Split into Phase 1 (Slim Base Appliance + `state.tar.gz`/`images/` + NIC/VFIO/CHR/fallback fixes) and Phase 2 (`br-transit` + BIRD eBGP + `sing-box` + weekly `cache.tar.gz`). Remove `rsync` and redundant `wireguard` metapackage; add `systemd-timesyncd`; put all `live-build` overrides in `auto/config` (never manual `config/common`/`config/binary` edits); disable `libvirt` `default` NAT network in build hook.

---

## Part C: Altitude, Structure & Style Cleanups

### 11. [Nit] Enforce Altitude Control & Resolve Structural/Style Blockers Without Bloat
* Add concise 6–8 row `## Risks & Mitigations` table, promote `## Additional Resources`/`## Future Improvements` to H2 with clickable links, remove `"Rejected by author:"` phrasing, lock hedges (`zstd` SquashFS, `MODULES=most`, drop `ovmf`, `macvtap` `mode='passthrough'`, `enable-nic-rps.sh` `exit 0` on `nproc <= 2`, `90s` rollback), and calibrate timings/savings as targets.

### 12. [Nit] Clarify `AGENTS.md` Baseline Updates & Remove Legacy v3.1 Terminology
* Document intentional deviations from `AGENTS.md` (preserving 3s GRUB/ISOLINUX timeout) and strip dead `.local` mDNS / `P1/P10` / `/v2/`-vs-v4 naming confusion.
