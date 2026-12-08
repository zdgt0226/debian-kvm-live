# Stage 7: Critic Review Report (`FeatureRange`, Lines 1–387)

* **Target Document:** `/opt/debian-kvm-live/docs/designs/v4-slim-manifest-gateway.md` (Lines 1–387)
* **Standard:** `/root/.gemini/config/plugins/egm/resources/document_standards/feature-spec-standard.md`
* **Reviewers:** `egm-design` (`agents/design_critic.md`), `egm-structural` (`agents/structural.md`), `egm-style` (`agents/style.md`)

---

## Part A: Design Critic Review (`egm-design`) — Verdict: FAIL (5 Blockers, 10 Majors, 3 Nits)

### Blockers
1. **[Blocker] Asymmetric Return Routing & Default Gateway Contradiction Breaks Transparent Proxying** (lines 102, 106–107, 144, 257–258, 284): Host has `192.168.88.2/24` on `br-lan` (same subnet as LAN clients), so Host proxy replies go directly over `br-lan` (metric 0) bypassing `br-transit` and CHR -> CHR stateful firewall drops flows as `connection-state=invalid`. Line 257 also sets Host default gateway to `192.168.88.1` (`br-lan`) instead of `10.254.0.1` (`br-transit`), contradicting line 144. Additionally, RouterOS v7 FastTrack (line 102) skips `/routing rule` (`direct-wan`) unless explicitly excluded.
2. **[Blocker] `MODULES=dep` in Chroot Build Produces Unbootable ISO on Bare-Metal USB Hardware** (line 162): `MODULES=dep` inspects the build host's `/sys` tree and strips USB/storage/squashfs/overlay modules needed on N3340. Must mandate `MODULES=most` + `zstd`/`xz` initramfs compression + pruned firmware.
3. **[Blocker] `components` + `hostname=debian-kvm` in `LB_BOOTAPPEND_LIVE` Clobbers Hydrated State After `init-bottom`** (lines 169, 179, 210–221): `live-config` runs during early systemd boot *after* `init-bottom` and overwrites `/etc/hostname`, `/etc/hosts`, users, and SSH keys unless disabled/masked.
4. **[Blocker] Unauthenticated First-Boot Web UI Contradicts Firewall Rules and Exposes Pre-Auth Root Takeover on WAN** (lines 58, 269, 354–358): Blank-USB fallback binds DHCP + `192.168.100.2/24` on all wired ports (including WAN `enp1s0`), while NFR restricts port 8080 to `br-lan`/`wg0` (which don't exist yet). Must restrict first-boot Web UI strictly to local recovery subnet (never ISP/public WAN IPs), disable PTY terminal until initialized, and document TLS/initial-auth policy.
5. **[Blocker] `init-bottom` Hydration Fails on Dirty ext4 Journals & Underspecified BusyBox `initramfs` Sanitization** (lines 198–200, 210–216, 358): Power loss leaves ext4 journal dirty (requiring `e2fsck`/`fsck.ext4` in initramfs), and strict tar/symlink/JSON/per-file-SHA256 validation in BusyBox `sh` lacks Python/`jq`.

### Majors
6. **[Major] Missing Dedicated `Risks & Limits` / `Risks & Mitigations` Section** (`feature-spec-standard.md` compliance).
7. **[Major] Proxy-Liveness BGP Fail-Open Boot-Order Inversion, Missing Readiness Probe, and Leaked `ip rule` / eBPF State on Crash** (lines 234–238, 278–280).
8. **[Major] `commit-vm` Kills Remote `wg0` Mid-Request & Lacks ACPI Shutdown Timeout / `try/finally` Restart Safety** (lines 70–71, 145, 290).
9. **[Major] Unverified Itemized 4 GB RAM Budget, Unbounded `/v2/images/*` Preload (`--sparse=always` / free-RAM check), USB 3x Space Budget, and `xz -b 1M` Cold-Read Latency** (lines 32, 157, 181, 226, 360–363).
10. **[Major] Build-and-Strip Packaging Inaccuracies (`r8125-dkms` hard gate vs Open Question 1; `auto/config` overwriting `config/common`/`config/binary`; `qemu-system-i386` inside `qemu-system-x86` deb; `libvirt` `default` network error without `dnsmasq-base`; custom bootloader templates)** (lines 50, 154–169).
11. **[Major] First-Boot Local Console/SSH Lockout, Missing `/root/.ssh/authorized_keys`, `passwd` CLI Drift vs `credentials.shadow`, and Unpersisted First-Boot Host Keys** (lines 179, 190–194, 221, 355–356).
12. **[Major] `appliance-web` Single-Process Blocking I/O Risk (must mandate `ThreadingHTTPServer`) & `systemd.socket` Contradiction with Always-Listening UDP Discovery** (lines 44, 239, 291–292).
13. **[Major] WireGuard (`wg0`) Underlay Encrypted UDP Traffic Vulnerable to Proxy Capture/Loops Without `FwMark` Exemption** (lines 145, 278).
14. **[Major] 90s Network Auto-Rollback Fails on Cross-Subnet IP Changes & Risks RTL8168E VFIO Live-Rollback FLR Hangs** (lines 27, 64–65, 270).
15. **[Major] `macvtap` Mode Ambiguity (`passthrough` vs `bridge`), Weak `nchnroutes` Prefix Floor (`>=100` without upper cap), USB Unplugged Handling, and Open Question 2 Chicken-and-Egg Fetch** (lines 51, 180, 267, 290, 329).

### Nits
16. **[Nit] Alternatives Rule Phrasing**: Remove `"Rejected by author:"` prefix without linked issue/PR (`feature-spec-standard.md:19–21`).
17. **[Nit] Missing NTP / Clock-Sync Specification**: Explicitly include `systemd-timesyncd` (or `chrony`) for diskless boot TLS/WG validity.
18. **[Nit] Unacknowledged `AGENTS.md` Deviations & `ovmf` Trade-Off**: Explicitly note `AGENTS.md` updates and confirm dropping `ovmf`.

---

## Part B: Structural Review (`egm-structural`) — Verdict: FAIL (2 Blockers, 1 Major, 3 Nits)

1. **[Blocker] Missing Required `## Risks & Limits` (or `## Risks & Mitigations`) Section** (`feature-spec-standard.md:23–27, 38`).
2. **[Blocker] Alternatives Attribution Violation** (lines 306, 318, 324, 330, 336, 342): Six alternatives attribute rejection to `"Rejected by author:"` without a linked issue, discussion, or PR (`feature-spec-standard.md:19–21`).
3. **[Major] Heading Misnesting** (lines 373, 380): `### Additional Resources` and `### Future Improvements` are H3 under `## Non-Functional Requirements`; promote both to H2.
4. **[Nit] Non-Clickable Relative Paths in `Additional Resources`** (lines 373–378): Convert backtick paths (`../../AGENTS.md`, etc.) to standard Markdown links and normalize path style.
5. **[Nit] Inconsistent Horizontal Rule Syntax** (lines 7–386): Standardize mixed 80-hyphen and 3-hyphen dividers to `---` applied symmetrically by heading level.
6. **[Nit] Bold List Label Colon Placement & Blank Line Spacing** (lines 3–298 vs 304–384; line 198–199).

---

## Part C: Style Copy-Edit Review (`egm-style`) — 0 Blockers, 7 Majors, 4 Nits

### Majors
1. **[Major] Uncalibrated Wall-Clock I/O & Lifecycle Timings** (lines 71, 83, 180, 226): Reframe `~5–8s`, `~10–15 seconds`, `~1s`, `~1-2s` as hardware-dependent estimates/targets.
2. **[Major] Pseudo-Precise Durability Statistics** (lines 131, 336): Replace `Unmounted 99.99% of time` and `<0.002% annual flash wear` with mount policy and verifiable write ceiling (`at most 52 scheduled writes/year`).
3. **[Major] Unverified Implementation Savings Stated as Achieved Facts** (lines 162, 347): Reframe `~600 MB saved`, `~100–200 MiB RAM saved`, and `well below 50 MB` as projected targets.
4. **[Major] Absolute Claims Outrunning Mechanism** (lines 34, 141, 144, 266, 269): Narrow `"never exhausting /run tmpfs"`, `"eliminating ... stateful conntrack drops"`, `"always reach http://192.168.100.2:8080"` (state laptop static IP precondition), and `"become impossible"`.
5. **[Major] Parameter Inconsistency (`60–90s` vs `90s`)** (line 37 vs lines 64–65, 270, 368): Standardize on `90s`.
6. **[Major] Unresolved Inline Design Hedges** (lines 157, 162, 164, 267): Lock defaults or state exact selection flags for `xz`/`zstd`, `MODULES=dep`/pruning, `ovmf`, and `macvtap` `passthrough`/`bridge`.
7. **[Major] Unqualified Hardware/VFIO Assertions** (lines 27, 317): Distinguish observed N3340 behavior from documented upstream CHR/Apollo Lake limitations.

### Nits
8. **[Nit] Informalisms & Buzzwords** (lines 37, 288, 290, 292, 305, 364, 376): Replace `"3 AM Observability"`, `"single-glance"`, `"CPU Hygiene"`, `"upgrade-brick"`, `"eliminating drift"`, `"Aligned brainstorm brief"`.
9. **[Nit] Subjective Adjectives** (lines 15, 22, 44, 55, 151, 324, 383): Replace `"cheap"`, `"fast"`, `"accidental ... bloat"`, `"proven in production"`.
10. **[Nit] Synonym Redundancies & Filler** (lines 34, 144, 179, 181, 198, 207, 247, 306–342): Cut `"exact same"`, `"exact reverse path symmetrically"`, `"cleanly"`, `"Reason for Rejection: Rejected by author:"`.
11. **[Nit] Long Sentences & Terminology Consistency** (lines 13, 15, 59, 77, 342, 355): Split 73/55-word Overview sentences; standardize USB media naming (`USB flash drive`).
