# Stage 5: Initial Zoom Out & Inventive Catalyst Review Report

* **Target Document:** `/opt/debian-kvm-live/docs/designs/v4-slim-manifest-gateway.md` (Lines 1–585)
* **Standard:** `/root/.gemini/config/plugins/egm/resources/document_standards/zoom-out-standard.md`
* **Reviewers:** `egm-zoom-out` (`agents/zoom_out.md`), `egm-inventive-catalyst` (`agents/inventive_catalyst.md`)

---

## Part A: Zoom Out Review (`egm-zoom-out`)

**Prerequisite Check (Context Sufficiency):** Pass. The document establishes the hardware target (4 GB N3340 diskless USB host), root operational failures, resource ceilings, and user journeys, but fails the Zoom-Out bar on simplicity, YAGNI, single source of truth, and codebase reuse (2 Blockers, 5 Majors, 1 Nit).

### 1. [Blocker] Missing Proxy Runtime Provisioning & Inverted Boot/Privilege Order for BIRD Fail-Open
* **Affected Scope:** `Technical Plan §4 (Boot Dependency DAG)` (lines 234–238), `§6` (lines 274–285), `Detailed Implementation Plan §3 & §23` (lines 402–407, 505–508).
* **Simplicity Rationale:**
  1. **Missing binary delivery:** Neither `kvm-host.list.chroot` (lines 402–407) nor any build hook installs `sing-box` (or `mirage-rs`) or generates `/etc/nftables.d/` proxy capture rules.
  2. **Inverted boot DAG and broken privilege boundary:** The Boot DAG orders `appliance-proxy.service` *before* `bird.service`, yet `sing-box.service` runs `ExecStartPost` (`birdc enable ros_chr`) before BIRD's control socket exists. Item 23 runs as `User=proxy` while calling `birdc` and `nft flush table inet appliance_proxy` without systemd's `+` root prefix.
* **Simpler Alternative:** Order `bird.service` *before* `sing-box.service` with `protocol bgp ros_chr` configured `disabled;` by default, use systemd's `+` privileged prefix on `ExecStartPost`/`ExecStopPost`, and specify how the `sing-box` binary enters the image.

### 2. [Blocker] Split Source of Truth for VFIO (`network.json` v2 vs. Retained `vfio.json`)
* **Affected Scope:** `Technical Plan §5` (lines 247–266), `Detailed Implementation Plan §19, §26, §27` (lines 489–491, 521–527).
* **Simplicity Rationale:** `apply-vfio-bindings.sh` (line 8) and `vm_mgr.py` (line 24) still read/write `/etc/appliance/vfio.json`, and Items 19, 26, and 27 never remove `vfio.json` or update `apply-vfio-bindings.sh` to consume `network.json` v2.
* **Simpler Alternative:** Delete `/etc/appliance/vfio.json` and have `apply-vfio-bindings.sh` and `vm_mgr.py` derive VFIO PCI BDFs directly from `role == "vfio-passthrough"` in `/etc/appliance/network.json`.

### 3. [Major] YAGNI Violations: Speculative `r8125-dkms` Hard Gate, Unshipped `mirage-rs` Switcher/Unit, and One-Off `migrate-v3`
* **Affected Scope:** `Open Questions` (line 50), `Technical Plan §2` (lines 159–162), `§3` (line 201), `§6` (lines 279–280), `Detailed Implementation Plan §3, §5, §6, §15, §23, §31`, `Verification Plan` (line 568).
* **Simplicity Rationale:**
  1. `r8125-dkms` hard build gate adds fragile build complexity for nonexistent current hardware when Debian Trixie packaging is unverified.
  2. Shipping an untestable `mirage-rs.service` unit, Web UI engine switcher, and `mirage --check` branches before `/opt/Mirage-rs` is packaged violates YAGNI (keep the OS seam, defer unit/UI until binary ships).
  3. `appliancectl migrate-v3` scraping legacy OverlayFS `/rw/` with whiteouts/opaque xattrs adds maintenance risk for a one-off single-operator transition.
* **Simpler Alternative:** Parameterize `0200-dkms-initramfs.hook.chroot` over a driver list (defaulting to `r8168`); defer `mirage-rs.service`, switcher UI, and `migrate-v3` until needed.

### 4. [Major] Monolithic God Module `appliancectl.py`, Dead Pass-Through `backup_mgr.py`, and Duplicated VM Logic
* **Affected Scope:** `Technical Plan §7` (line 290), `Detailed Implementation Plan §15, §16, §27, §29`.
* **Simplicity Rationale:** `appliancectl.py` merges 8 unrelated domains, `backup_mgr.py` becomes a dead pass-through wrapper, and `appliancectl.commit_vm()` duplicates `vm_mgr.py`'s `virsh`/XML logic.
* **Simpler Alternative:** Replace `backup_mgr.py` with a focused `persistence_mgr.py` owning USB lock/mount/atomic-write/manifest streaming; keep `commit_vm()` in `vm_mgr.py` reusing its existing `virsh`/XML helpers.

### 5. [Major] Over-Engineered Persistence Plumbing: Dual USB Mounts, Duplicated Tar Security Checks in Initramfs `/bin/sh`, Redundant Integrity Metadata, and Misplaced Cache Validation
* **Affected Scope:** `Technical Plan §3 & §4` (lines 177–200, 210–226, 292), `Detailed Implementation Plan §9–§14`.
* **Simplicity Rationale:** Hydrating `cache.tar.gz` in initramfs `/bin/sh` duplicates Python `tarfile` validation and bloats `initrd.img`, while `vm-ram-preload.service` mounts USB a second time. Maintaining `.sha256` sidecars + per-file `sha256`/`mode` in `manifest.json` + `/run/appliance-last-saved.json` is triple-layered redundancy. Engine validation belongs at RAM update time, not inside the weekly storage timer.
* **Simpler Alternative:** Hydrate `cache.tar.gz` + `/v2/images/*` together in a single post-`switch_root` Python mount-read-umount pass sharing one archive validator; keep `manifest.json` minimal (`schema_version`, `created_at`, `hostname`); validate dynamic lists when fetched into RAM.

### 6. [Major] Reinventing Platform Standards, Dual-NIC Fallback IP Collision, and Uncleaned Legacy v3.1 Artifacts
* **Affected Scope:** `Detailed Implementation Plan §3, §16, §18, §21, §26`.
* **Simplicity Rationale:** Debian 13 `systemd` natively mounts `/sys/fs/bpf` (`sys-fs-bpf.mount` reinvents platform behavior); adding `Address=192.168.100.2/24` to `Name=en* eth*` assigns the identical IP/subnet to both NICs and collides with cable modem `192.168.100.1/24`; `rsync`, `wireguard` metapackage, `.local`/mDNS references, and `appliance-init`'s standalone port-8899 HTTP server are uncleaned dead artifacts.
* **Simpler Alternative:** Rely on native Trixie `/sys/fs/bpf`; bind fallback IP on a single deterministic interface or setup bridge; drop `rsync`, `wireguard` metapackage, `.local` references, and redundant port-8899 HTTP server.

### 7. [Major] Monolithic 33-File Rewrite Without Phased Rollout Boundaries
* **Affected Scope:** `Detailed Implementation Plan` (lines 388–560), `Verification Plan` (lines 563–582).
* **Simplicity Rationale:** Combining four independent workstreams and two unresolved Open Questions into one 33-file delivery maximizes integration risk.
* **Simpler Alternative:** Split into Phase 1 (Image slimming + NIC/VFIO/tmpfs-VM fixes + `state.tar.gz`/`images/`), Phase 2 (`br-transit` + BIRD eBGP + `sing-box`), and Phase 3 (weekly cache sync + `Mirage-rs`/`r8125`).

### 8. [Nit] Altitude Drops (Weeds) in High-Level Technical Plan Sections
* **Affected Scope:** `Technical Plan §2, §5, §7` (lines 157–162, 267–270, 290–298).
* **Simplicity Rationale:** High-level sections include exact CLI flags, glob lists, Python methods, INI key-value pairs, and XML snippets that duplicate the Detailed Implementation Plan.
* **Simpler Alternative:** Keep Sections 2, 5, and 7 at component/contract altitude and confine implementation syntax to the Detailed Implementation Plan.

---

## Part B: Inventive Catalyst Review (`egm-inventive-catalyst`)

Six uneliminated technical contradictions / false compromises were identified (4 Major, 2 Nit):

### 1. [Major] Persisting Both Declarative Intent (`network.json`) and Rendered OS Files (`/etc/systemd/network/*`, `/etc/nftables.d/*`)
* **Affected Scope:** Section 3, Section 5, Items 11, 26, 27, 28.
* **False Compromise:** Persisting machine-generated `/etc/systemd/network/*` and `/etc/nftables.d/*` inside `state.tar.gz` shadows upgraded generator logic across OS updates and breaks hardware portability (different PCI topology on replacement hardware suppresses fallback IP).
* **Proposed Resolution:** Persist canonical intent only (`/etc/appliance/*.json`, keys, raw proxy/BIRD configs); run an idempotent early-boot reconciler (`appliance-render-config.service`) against live `sysfs`, automatically falling back to recovery networking if zero configured NIC BDFs/MACs exist on the live PCI bus.
* **Secondary Liabilities:** Adds ~0.2–0.5s to boot; ad-hoc edits directly under `/etc/systemd/network/*` or `/etc/nftables.d/*` require an explicit `custom/` drop-in directory to persist.

### 2. [Major] Imperative Proxy Unit Hooks (`ExecStartPost`/`ExecStopPost`) for BIRD Fail-Open
* **Affected Scope:** Section 4, Section 6, Item 23.
* **False Compromise:** Coupling `birdc enable/disable` solely to proxy unit start/stop fails on boot ordering races, independent `bird.service` restarts, deadlocked/OOM-throttled live processes, and crash-loop 12k-prefix BGP flap storms.
* **Proposed Resolution:** Replace imperative unit hooks with a decoupled local-readiness reconciler/watchdog that probes actual local TPROXY/eBPF readiness and reconciles `ros_chr` with a short sustained-healthy hold-down window (10–15s).
* **Secondary Liabilities:** Adds a small watchdog process and deliberate 10–15s recovery hold-down; health probes must check local listeners only (never remote WAN).

### 3. [Major] Holding RouterOS CHR Powered Off Across Full USB Flash `fsync` in `commit-vm`
* **Affected Scope:** CUJ 3, Section 3, Item 15 (`commit-vm`).
* **False Compromise:** Keeping CHR off during slow USB 2.0 write + `fsync` needlessly stretches LAN/WAN and remote `wg0` downtime (30–60s+ on aged flash) and risks leaving CHR offline if USB I/O fails before `virsh start`.
* **Proposed Resolution:** After ACPI shutdown, copy `/run/vm/chr.img` to a transient RAM snapshot (`/run/vm/.chr.img.commit`, ~50ms if `MemAvailable >= 512 MiB`), immediately execute `virsh start routeros-chr` inside `try/finally`, then flush the snapshot to USB while CHR boots.
* **Secondary Liabilities:** Transiently uses 64–128 MiB extra RAM during flush; falls back to synchronous flush when `MemAvailable` is constrained.

### 4. [Major] Streaming Small Unvalidated Configs (`state.tar.gz`) Directly to RW USB Under Global Lock
* **Affected Scope:** CUJ 1, Section 3, Section 7, Items 15 & 29.
* **False Compromise:** Streaming both `<5 MB` `state.tar.gz` and large `images/*` directly to RW USB keeps `LABEL=persistence` mounted RW and `/run/appliance.lock` held during slow HTTP uploads and writes untrusted archives to flash before validation.
* **Proposed Resolution:** Buffer Tier 1 `state.tar.gz` (`<=16 MiB`) in memory and validate SHA-256/schema/allowlist/paths *before* acquiring `/run/appliance.lock` or mounting USB RW; restrict direct USB streaming to large Tier 3 `images/*` uploads with pre-flight free-space checks and read-idle timeouts.
* **Secondary Liabilities:** Two upload code paths (memory-buffered Tier 1 vs. USB-streamed Tier 3).

### 5. [Nit] Blanket `OOMScoreAdjust=-900` on `libvirtd.service` Inherited by Secondary VMs
* **Affected Scope:** Section 7, Item 24.
* **False Compromise:** Applying `OOMScoreAdjust=-900` to `libvirtd.service` makes future non-critical headless VMs unkillable alongside RouterOS CHR, forcing OOM kills of `sshd`/`bird`/`sing-box` first.
* **Proposed Resolution:** Keep `libvirtd.service` at `-500` and partition VMs via systemd slices (`machine-critical.slice` + per-domain `-900` for CHR vs. `machine-guests.slice` at `0` with `MemoryMax` for secondary VMs).
* **Secondary Liabilities:** Requires per-VM criticality classification and two slice drop-ins.

### 6. [Nit] Mid-Week Cache Staleness Across Planned Reboots/Upgrades
* **Affected Scope:** CUJ 5, Section 3, Alternative F, Item 14.
* **False Compromise:** Relying solely on a weekly timer drops mid-week subscription or `nchnroutes` updates across planned reboots and OS upgrades.
* **Proposed Resolution:** Keep the weekly timer as a power-loss safety net and add a bounded graceful-shutdown sync (`Before=shutdown.target reboot.target`, `TimeoutStopSec=15s`) invoking `appliancectl sync-cache` (no-op if SHA-256 unchanged).
* **Secondary Liabilities:** Adds ~1–2s to graceful reboots when Tier 2 cache drifted.
