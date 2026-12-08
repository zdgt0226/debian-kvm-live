# Stage 6: Comprehension Test Report (`egm-comprehension`)

* **Target Document:** `/opt/debian-kvm-live/docs/designs/v4-slim-manifest-gateway.md`
* **Ranges Audited:** `FeatureRange` (Lines 1–387), `DetailedRange` (Lines 388–585)
* **Context Isolation:** Document read standalone (no `GoldfishContext`, no external repository files, no document standard).

---

**What this proposes**

This document proposes redesigning `debian-kvm-live` into a stripped-down, RAM-resident Debian 13 (Trixie) KVM host and transparent side-router appliance sized for 4 GB diskless USB hardware (baseline Intel Celeron N3340 with dual Realtek 1 GbE NICs, expandable to 2.5 GbE RTL8125). It slims the boot image to `<=320 MB` SquashFS and `<=50 MB` initrd by disabling apt recommends and bulk firmware and using a build-and-strip hook for `r8168`/`r8125` kernel modules, while replacing `live-boot` full-root OverlayFS persistence with a three-tier manifest model (`state.tar.gz`, weekly validated `cache.tar.gz`, and `images/` VM disks) hydrated in initramfs and early boot so the USB drive stays unmounted at runtime. To enable loop-free transparent side-routing alongside a RouterOS CHR virtual machine, it introduces a mutually-exclusive PCI-BDF NIC role state machine (defaulting CHR WAN to `macvtap` with session-aware VFIO passthrough), fixes tmpfs VM disk caching (`cache='writeback'`) with quiesced ACPI shutdown disk commits, connects Host and CHR over an isolated `br-transit` link running BIRD 2 eBGP with proxy-liveness fail-open, and prepares a swappable proxy seam (`sing-box` and eBPF-based `/opt/Mirage-rs`) with management-only WireGuard and cgroup/OOM guardrails. In the detailed plan, these changes are mapped across 33 concrete file additions, modifications, and deletions spanning `live-build` configuration, initramfs hydration, systemd units, a unified `appliancectl` Python core, refactored `appliance-web` managers/UI, unit tests, and hardware verification gates.

**How the existing system works, per this document**

Per this document, the existing `debian-kvm-live` v3.1 appliance boots an 898 MB SquashFS and 108 MB initrd into RAM using `live-boot` (`toram persistence persistence-read-only`), persisting the entire root filesystem (`/ union`) onto a USB `LABEL=persistence` `rw/` directory via a blacklist-based `save-config` rsync script and resetting it via an `init-premount/factory-reset` hook. Its build configuration enables `LB_APT_RECOMMENDS="true"` and `--firmware-chroot true`, pulling desktop/multimedia/enterprise-storage packages and unrelated GPU/Wi-Fi firmware while leaving compilers, headers, and DKMS inside SquashFS, and it uses `ifupdown`/`networking.service` alongside `systemd-networkd` and `avahi-daemon`. At runtime, it runs a Python `appliance-web` control plane (with a full-root Web File Manager, continuous Canvas chart polling, a 2-second `blkid`/`findmnt` polling loop, and a `libjs-xterm`/`pty_ws.py` browser terminal), a separate `appliance-discovery.service`, and `libvirt` VMs whose `/run/vm/*` tmpfs disks are configured with `cache='none'`. Its current network and VFIO managers store bridge bindings separately from a `direct[]` list, gray out any NIC holding an incidental IP (`_active_ip_netdevs()`), buffer backups in `/run` tmpfs, and lack BIRD dynamic routing, an isolated Host-to-CHR transit bridge, proxy-liveness route withdrawal, or eBPF runtime setup.

---

### Comprehension Findings

#### Finding 1
1. **Severity**: Blocker
2. **Affected Scope**: Installation/deployment of `sing-box` and `/opt/Mirage-rs` binaries (Technical Plan §2 & §6, lines 149–170, 274–285; Detailed Implementation Plan Items 3, 4, 11, 23, lines 402–412, 441–444, 505–508)
3. **Discrepancy Description & Rationale**: Neither `sing-box` nor `mirage-rs` appears in the package list (Item 3), build hooks (Items 4–5), or `persist.manifest` (Item 11). A new engineer cannot tell how the proxy executables are obtained, built, installed into SquashFS, or persisted across reboots.

#### Finding 2
1. **Severity**: Major
2. **Affected Scope**: Blank-USB fallback Web UI vs. `table inet appliance_fw` allowlist (CUJ 1, line 58; Technical Plan §5, line 269; NFR, line 357; Detailed Plan Items 18 & 28)
3. **Discrepancy Description & Rationale**: `99-appliance-default-dhcp.network` assigns DHCP + fallback `192.168.100.2/24` on physical wired NICs on a blank USB, yet NFR line 357 and Item 28 permit `appliance-web` and SSH **only** on `br-lan` and `wg0` (`br-lan` does not exist on a blank USB). First-boot firewall behavior is unspecified.

#### Finding 3
1. **Severity**: Major
2. **Affected Scope**: `appliance-proxy.service` existence and persistence of active proxy engine selection (Boot DAG, line 234; Technical Plan §6, line 280; Detailed Plan Items 11, 15, 23)
3. **Discrepancy Description & Rationale**: The Boot DAG names `appliance-proxy.service`, whereas Section 6 and Item 23 only define `sing-box.service` and `mirage-rs.service`. `/etc/systemd/system/` is absent from `persist.manifest`, leaving engine-selection persistence unspecified.

#### Finding 4
1. **Severity**: Major
2. **Affected Scope**: Boot DAG ordering and initial BGP session state between proxy units and `bird.service` (Boot DAG, lines 234–238; Items 22 & 23)
3. **Discrepancy Description & Rationale**: The Boot DAG places `appliance-proxy.service` (`ExecStartPost: birdc enable ros_chr`) *before* `bird.service`, and Item 22 omits `disabled;` by default on `protocol bgp ros_chr`.

#### Finding 5
1. **Severity**: Major
2. **Affected Scope**: Ownership and startup loading of `table inet appliance_proxy` and `wg0`/LAN exemptions (Technical Plan §1 & §6; Items 23 & 28)
3. **Discrepancy Description & Rationale**: Nothing explains what creates/loads `table inet appliance_proxy` and accompanying `ip rule`/`ip route` rules on `sing-box.service` start, nor how `wg_fw_mgr.py` exempts `wg0` and LAN from proxy capture without modifying `table inet appliance_proxy`.

#### Finding 6
1. **Severity**: Major
2. **Affected Scope**: Provenance of `/run/appliance-last-saved.json` (Technical Plan §7, line 292; Items 9, 12, 15)
3. **Discrepancy Description & Rationale**: `unsaved-diff()` reads `/run/appliance-last-saved.json`, but neither `appliance-hydrate` nor `appliance-apply-credentials.sh` creates it at boot.

#### Finding 7
1. **Severity**: Major
2. **Affected Scope**: Undefined project-specific components and auth lifecycle (`appliance-init`, `appliance-discovery.service`/UDP discovery, `--mode both`, Web UI auth activation, default `user` account)
3. **Discrepancy Description & Rationale**: `appliance-init`, UDP discovery protocol/port, Web UI first-boot-to-authenticated transition, and the origin/lifecycle of the live `user` account are referenced without definition.

#### Finding 8
1. **Severity**: Major
2. **Affected Scope**: Undefined concept and format for `nchnroutes` / `/etc/bird/nchnroutes.conf` (Overview, Open Question 2, §6, Alternative E, Items 14, 22, 31)
3. **Discrepancy Description & Rationale**: Neither a definition of `nchnroutes` nor the expected BIRD static route syntax inside `nchnroutes.conf` is provided.

#### Finding 9
1. **Severity**: Nit
2. **Affected Scope**: Streaming backup/restore bundle format and upload SHA-256 verification (CUJ 1, NFR, Item 15)
3. **Discrepancy Description & Rationale**: Ambiguous whether `include_images` produces one combined stream or separate endpoints, and whether browser upload verifies internal `manifest.json` digests or an external `.sha256`.

#### Finding 10
1. **Severity**: Nit
2. **Affected Scope**: Vague RPS tuning rule on 2C/2T hosts (NFR line 364, Item 20)
3. **Discrepancy Description & Rationale**: Does not define exact behavior when `nproc <= 2`.

#### Finding 11
1. **Severity**: Nit
2. **Affected Scope**: Unstated 3-second bootloader timeout prerequisite (Verification Plan line 569)
3. **Discrepancy Description & Rationale**: Bootloader timeout gate is checked in Verification Plan without being mentioned in FeatureRange or Implementation Plan.

#### Finding 12
1. **Severity**: Nit
2. **Affected Scope**: Minor naming, jargon, and scope inconsistencies (lines 44, 135–137, 239, 517–519, 579)
3. **Discrepancy Description & Rationale**: `/v2/` & `schema_version: 2` vs v4 release naming, undefined `"P1/P10"` RouterOS license tiers, and optional `systemd.socket` mentioned in FeatureRange with no `.socket` unit in Item 25.
