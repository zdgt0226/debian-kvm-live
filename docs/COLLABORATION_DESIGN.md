# Debian KVM Live (v4.7.7) 多人/多智能体协同开发与架构设计指南

* **适用版本：** `v4.7.7`（含 Batch 1 & 2 加固、Ed25519 Fail-Closed OTA 签名、Smart Select / 易失性日志分片、中期演进 M1–M5 及双模型审计修复 F1–F2）
* **更新日期：** `2026-12-20`
* **关联基线文档：** [AGENTS.md](../AGENTS.md) · [v4-slim-manifest-gateway.md](designs/v4-slim-manifest-gateway.md)

本指南面向维护 `debian-kvm-live` 的工程师，以及并行参与开发的多个 Agent。内容以源码里的真实符号、锁协议、HTTP 鉴权边界和文件所有权为准，目的是让并行开发互不踩脚。

---

## 1. 总体架构与核心不变量（Architectural Invariants）

任何功能迭代、Bug 修复或重构，**严禁打破**以下 4 类系统级不变量：

### 1.1 只读 SquashFS + 全量内存运行（`toram`）+ 运行时零挂载存储
1. **无状态全内存启动**：内核引导参数固定携带 `boot=live components toram rootdelay=5 intel_iommu=on amd_iommu=on iommu=pt live-config.nocomponents=hostname,openssh-server quiet`，**严禁**加回 `live-boot` 的 `persistence` 参数。系统启动后 `filesystem.squashfs` 全量驻留内存。
2. **启动介质零常驻挂载**：在正常稳态运行期间，`LABEL=APPLIANCE`（FAT32 引导与 A/B 槽分区）与 `LABEL=persistence`（ext4 三层持久化分区）**均处于完全卸载（`umount`）状态**，从而消除 Flash 写入磨损并允许 USB 启动盘进入 U3 硬件休眠。仅在显式触发 `save-config`、`commit-vm`、`sync_cache`、备份导入/回滚、OTA 写入或 USB 节能唤醒自检时，在互斥锁保护下短暂挂载并在 `finally` 块立即卸载。`mount_persistence()` 与 `mount_boot_partition()` 在 `umount` 重试 5 次仍忙时均记录告警并自动执行 `umount -l` 兜底；`mount_persistence()` 顺带记录 `/run/appliance-p3-usage.json` 缓存供存储监控只读复用，绝不在稳态轮询期间主动挂载启动介质。
3. **无状态镜像红线**：`config/includes.chroot/` 中**严禁**固化真实 SSH Host Key、非空 `/etc/machine-id`、root 密码哈希、WireGuard 私钥、远端备份凭证或代理节点密钥。所有机器身份均由首启生成并纳入 Tier 1 持久化。
4. **日志与定时任务全内存化**：`systemd-journald` 强制 `Storage=volatile`（绝不写盘；由 `logs_policy_mgr.py` 统一管理 256 MB 总硬顶、默认命名空间与 9 服务 `LogNamespace=app-*` 隔离，策略持久化于 `etc/appliance/log-policy.json` 并由 `appliance-apply-credentials.sh` 开机重应用）；所有周期性 `systemd` Timer（`appliance-cache-sync.timer`、`appliance-bird-routes.timer`、`appliance-bird-health.timer`、`appliance-sub-sync.timer`、`appliance-remote-backup.timer`）必须设置 `Persistent=false`，其动态调度覆盖文件仅写入 `/run/systemd/system/*.timer.d/override.conf`。

### 1.2 单一数据源（Single Source of Truth）
1. **版本号单一数据源**：`config/includes.chroot/etc/appliance/version`（运行时 `/etc/appliance/version`，当前 `v4.7.7`）。后端一律经共享模块 `usr/local/lib/appliance-web/appinfo.py`（`get_version()` / `user_agent()`）读取：`appliance-web`（status / UDP 发现载荷）、`ota_mgr` / `remote_backup_mgr`（HTTP User-Agent）、`gw_bird`（生成的 RouterOS 脚本头注释）、构建钩子 `0190-ebpf-buildinfo.hook.chroot`（生成 `/etc/appliance/build-info.json`）与 `tools/build-disk-image.sh`。Web UI 严禁硬编码版本字面量：版本经 `/api/auth/state` / `/api/status` 的 `version` 字段运行时注入（登录页标题、侧栏徽标、品牌副标题与 OTA URL 占位符均由 `js/core.js` 与对应 Tab 模块填充），`tools/verify-release.sh` 门禁 5b 禁止 web 资产出现当前版本字面量。
2. **网络拓扑单一数据源**：`/etc/appliance/network.json`（`schema_version: 2`）。按物理网卡 PCI BDF 互斥分配五种角色：`macvtap-wan`、`vfio-passthrough`、`bridge-member`、`host-direct`、`unassigned`。空盘无 `network.json` 时保持各物理网口二层隔离，运行独立 DHCPv4 + mDNS + LLMNR 及零轮询回退 IP 守护进程 `appliance-fallback-ip.service`（`10.254.1.2/24`）。
3. **持久化清单单一数据源**：`config/includes.chroot/etc/appliance/persist.manifest` 与 `persistence_mgr.py` 内的回退常量 `DEFAULT_MANIFEST` **必须保持 100% 同步**。任何未列入 `tier1_paths`（或被 `tier1_excludes` 排除）的路径在重启后都会回归 SquashFS 初始状态；同时严禁在验证与打包时接受清单白名单外的路径、符号链接、设备节点或 `..` 目录穿越。

### 1.3 纯 Python 标准库（Zero External Python Dependencies）
* 控制面守护进程 `appliance-web` 及 `/usr/local/lib/appliance-web/*.py` 下的全部模块、CLI 脚本与单元测试，**仅允许使用 Python 3 标准库**（`http.server`、`socketserver`、`ssl`、`urllib`、`tarfile`、`zlib`、`lzma`、`hashlib`、`hmac`、`fcntl`、`pty`、`selectors`、`ipaddress`、`xml.etree.ElementTree` 等）配合系统内置二进制工具（`ip`、`nft`、`virsh`、`birdc`、`wg`、`bpftool`、`tc`、`openssl`、`systemd-run`、`setsid`、`blkid`、`sfdisk`、`resize2fs`）。
* **严禁**引入 `pip` 第三方包（如 `requests`、`flask`、`fastapi`、`cryptography`、`pyyaml`、`paramiko` 等），确保极小镜像体积与离线可重现构建。

### 1.4 零编译工具链与零字节码残留
* **构建期编译、发布前净空**：`0190-ebpf-buildinfo.hook.chroot`（用 `clang` 编译 `sb_tproxy.bpf.o`）与 `0200-dkms-initramfs.hook.chroot`（用 `dkms` 编译 `r8168.ko*` 与 `r8125.ko*`）在产物落盘校验后，**必须显式卸载** `clang`、`llvm-*`、`build-essential`、`dkms`、`linux-headers-*`、`gcc-14`、`binutils` 等编译工具链，保持 `filesystem.squashfs <= 320 MB`（注意：**严禁**执行通配符 `apt-get purge gcc*`，必须保留系统基础运行库 `gcc-14-base`）。
* **零 `.pyc` / `__pycache__` 污染**：`config/includes.chroot/` 下任何时候均不得出现 `__pycache__` 或 `*.pyc`（`tests/test_v4_appliance.py` 顶部已置 `sys.dont_write_bytecode = True`，日常单独执行 Python 检查必须加 `PYTHONDONTWRITEBYTECODE=1 python3 -B`）。

---

## 2. 模块边界与文件所有权矩阵（Module Ownership & Parallel Work Matrix）

多开发者或多 Agent 并行协作时，**按以下 10 个独立业务域切分任务**。每个源码文件归属唯一业务域；若任务需跨模块联动，优先通过调用目标模块的**公开 Python 函数或 CLI 接口**完成，避免两个并行工作者同时编辑同一文件。

| 业务域 | 独占源码文件（相对 `config/includes.chroot/` 或仓库根） | 核心公开接口 / 函数 | 关联配置文件（`/etc/appliance/*` 及系统路径） | 关联 Systemd 单元 | 跨模块依赖方向 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1. Web 控制面、会话认证与终端桥接** | `usr/local/sbin/appliance-web`<br>`usr/local/lib/appliance-web/web_common.py`<br>`usr/local/lib/appliance-web/web_auth.py`<br>`usr/local/lib/appliance-web/web_sshkeys.py`<br>`usr/local/lib/appliance-web/web_system.py`<br>`usr/local/lib/appliance-web/applog.py`<br>`usr/local/lib/appliance-web/pty_ws.py`<br>`usr/local/lib/appliance-web/appinfo.py`<br>`usr/local/sbin/appliance-init`<br>`usr/local/sbin/appliance-apply-credentials.sh`<br>`usr/local/sbin/appliance-pty-exec`<br>`etc/ssh/sshd_config.d/10-appliance-init.conf`<br>`REPO:tools/discover-appliance.py` | `create_session()`, `check_session()`, `revoke_all_sessions()`, `invalidate_status_cache()`, `get_system_status()`, `ensure_self_signed_tls_cert()`, `add_ssh_keys()`, `delete_ssh_key()`, `write_sshd_policy()`<br>`pty_ws`: `ws_decode_frames()`, ` ws_encode_frame()`, `build_spawn_command()`, `handle_pty_websocket()` | `/etc/appliance/initialized`<br>`/etc/appliance/version`<br>`/etc/appliance/credentials.shadow`<br>`/etc/appliance/tls/{server.crt,server.key}`<br>`/etc/ssh/sshd_config.d/10-appliance-init.conf`<br>`/root/.ssh/authorized_keys`<br>`/etc/live/config.conf.d/99-appliance-noautologin.conf`<br>`/run/appliance-web/sessions.json` | `appliance-web.service`<br>`appliance-apply-credentials.service`<br>瞬态：`appliance-pty-<hex>.scope` | **顶层路由聚合器**：向下调用其余所有 `*_mgr.py`；底层 `*_mgr.py` **反向禁止** import `appliance-web`；共享版本模块 `appinfo.py` 供域 1/2/3/6 只读依赖 |
| **2. 三层持久化、加密备份、远端备份与 USB U3 节能** | `usr/local/lib/appliance-web/persistence_mgr.py`<br>`usr/local/lib/appliance-web/pm_backup_stream.py`<br>`usr/local/lib/appliance-web/pm_boot.py`<br>`usr/local/lib/appliance-web/pm_usb_pm.py`<br>`usr/local/lib/appliance-web/backup_crypto.py`<br>`usr/local/lib/appliance-web/remote_backup_mgr.py`<br>`usr/local/sbin/save-config`<br>`usr/local/sbin/firstboot`<br>`usr/local/sbin/preload-ram-vms.sh`<br>`usr/local/sbin/appliance-usb-pm`<br>`usr/local/sbin/appliance-remote-backup`<br>`etc/appliance/persist.manifest` | `persistence_mgr`: `config_lock()`, `appliance_lock()`, `ConfigRevisionConflict`, `config_file_revision()`, `check_expected_revision()`, `save_state()`, `unsaved_diff()`, `list_usb_history()`, `rollback_usb_history()`, `sync_cache()`, `mark_factory_reset()`<br>`pm_backup_stream`: `stream_backup_export()`, `import_backup_stream()`, `stream_image_upload()`, `_copy_image_to_ram_tmp()`（瞬态 cgroup 隔离 + 解压炸弹硬上限）<br>`backup_crypto`: `APPLNC2` Encrypt-then-MAC（兼容 `APPLNC1`）`encrypt_bytes()`, `decrypt_bytes()`, `encrypt_stream_headed()`, `inspect_envelope()`<br>`remote_backup_mgr`: `save_remote_backup_config()`, `test_remote_backup()`, `list_remote_backups()`, `push_remote_backup()`, `dry_run_remote_backup()`, `restore_remote_backup()` | `/etc/appliance/persist.manifest`<br>`/etc/appliance/autostart.json`<br>`/etc/appliance/usb-pm.json`<br>`/etc/appliance/remote-backup.json`<br>`/run/appliance-boot-status.json`<br>`/run/appliance-preload-status.json`<br>`/run/appliance-last-saved.json`<br>`/run/appliance-p3-usage.json`<br>`/run/appliance-remote-backup-last.json`<br>`/run/appliance-remote-backup/`（rsync 推送/恢复 tmpfs 暂存，用后即删） | `vm-ram-preload.service`<br>`run-vm.mount`<br>`appliance-cache-sync.{service,timer}`<br>`appliance-remote-backup.{service,timer}`<br>`appliance-usb-pm.service`<br>瞬态：`appliance-vm-sync-*` | **基础底座层**：向全系统提供 `config_lock()`、`appliance_lock()`、`ConfigRevisionConflict` / `check_expected_revision()`、`load_autostart()` / `save_autostart()` 与 `atomic_copy_to_usb()`；`remote_backup_mgr` 依赖 `persistence_mgr`、`backup_crypto` 与（失败告警延迟导入）`alerts_mgr` |
| **3. A/B 双槽 OTA 与统一 GPT 镜像** | `usr/local/lib/appliance-web/ota_mgr.py`<br>`usr/local/sbin/appliance-ota-confirm`<br>`usr/local/sbin/appliance-grow-persistence.sh`<br>`usr/share/appliance/ota-pubkey.pem`<br>`REPO:tools/ota-keygen.sh`<br>`REPO:tools/build-disk-image.sh`<br>`REPO:config/bootloaders/*` | `get_ota_status()`, `get_ota_progress()`, `load_ota_pubkeys()`, `extract_slot_a_from_unified_stream()`, `install_ota_from_stream()`, `install_ota_from_url_async()`, `verify_manifest_signature()`, `confirm_current_slot()`, `switch_to_standby_slot()`, `parse_grubenv()`, `write_grubenv_atomic()` | `/etc/appliance/build-info.json`<br>`/usr/share/appliance/ota-pubkey.pem`（只读内置信任锚）<br>`/etc/appliance/ota-pubkey.pem`（Tier 1 覆盖/轮换）<br>`/run/appliance-ota-status.json`<br>`APPLIANCE:/boot/grub/grubenv`<br>`APPLIANCE:/slots/{a,b}/*` | `appliance-ota-confirm.service`<br>`appliance-grow-persistence.service` | 依赖 `persistence_mgr.appliance_lock()` 互斥访问底层启动介质；默认 Fail-Closed Ed25519 验签，无其他业务模块耦合 |
| **4. 物理网络、网桥、VLAN 与安全回滚** | `usr/local/lib/appliance-web/network_mgr.py`<br>`usr/local/sbin/appliance-fallback-ip.sh`<br>`usr/local/sbin/appliance-safe-rollback`（与域 5 共用 CLI 分发） | `list_interfaces()`, `get_interface_stats()`, `load_network_config()`, `validate_and_normalize()`, `apply_network_config_async()`, `confirm_network_changes()`, `get_rollback_status()`, `run_persisted_rollback()`, `add_bridge_simple()`, `delete_bridge_simple()`, `update_physical_nic_simple()`, `upsert_vlan_simple()`, `delete_vlan_simple()` | `/etc/appliance/network.json`<br>`/etc/systemd/network/*`<br>`/run/appliance-web/rollback-net.json` | `appliance-fallback-ip.service`<br>`systemd-networkd.service`<br>瞬态：`appliance-net-rollback.{timer,service}` | 依赖 `persistence_mgr.config_lock()`；向 `vm_mgr` 与 `gw_*` 网关模块提供 `network.json` 与网卡/网桥拓扑读取 |
| **5. 默认拒绝防火墙、策略路由与 WireGuard** | `usr/local/lib/appliance-web/wg_common.py`<br>`usr/local/lib/appliance-web/wg_core.py`<br>`usr/local/lib/appliance-web/fw_rollback.py`<br>`usr/local/lib/appliance-web/fw_rules.py`<br>`usr/local/lib/appliance-web/fw_nft.py`<br>`usr/local/lib/appliance-web/fw_routing.py`<br>`etc/nftables.conf` | `wg_core`: `load_wg_config()`, `save_wg_json()`, `generate_wg_keypair()`, `derive_wg_pubkey()`, `get_wg_runtime_status()`, `upsert_wg_interface()`, `wg_action()`, `get_wg_overview()`, `build_peer_client_conf()`<br>`fw_rules`: `default_fw_config()`, `load_fw_config()`, `build_wg_linked_rules()`, `sync_ss_share_firewall()`<br>`fw_nft`: `render_nftables_conf()`, `apply_firewall_config()`, `get_firewall_overview()`, `get_nft_pipeline()`, `preview_firewall_diff()`, `mutate_live_set_element()`, `run_bounded_nftrace()`<br>`fw_rollback`: `get_firewall_rollback_status()`, `confirm_firewall_changes()`, `run_persisted_fw_rollback()`<br>`fw_routing`: `apply_policy_routing_config()`, `restore_policy_routing_from_config()`, `get_policy_routing_state()` | `/etc/appliance/firewall.json`<br>`/etc/appliance/wireguard.json`<br>`/etc/wireguard/*.conf`<br>`/etc/nftables.conf`<br>`/etc/sysctl.d/99-appliance-forwarding.conf`<br>`/run/appliance-web/rollback-fw.json` | `nftables.service`<br>`wg-quick@<iface>.service`<br>瞬态：`appliance-fw-rollback.{timer,service}` | 依赖 `persistence_mgr`（`config_lock` + `autostart.json`）；读取 `/etc/appliance/proxy/ss-share.json` 自动生成 `ss-share-tcp/udp` 放行规则，并与 `appliance-ebpf-fw` 协同 |
| **6. 透明网关引擎、eBPF 数据面与 BIRD 2 控制面** | `usr/local/lib/appliance-web/gw_{common,binaries,profile,subs,telemetry,bird,proxy,ssshare,smartselect,diag}.py`<br>`usr/local/lib/appliance-web/sb_{common,profile,compile,nodes}.py`<br>`usr/local/sbin/appliance-proxy-tproxy`<br>`usr/local/sbin/appliance-sb-ebpf`<br>`usr/local/sbin/appliance-ebpf-fw`<br>`usr/local/sbin/appliance-smart-select`<br>`usr/local/sbin/appliance-bird-routes-sync`<br>`usr/local/sbin/appliance-bird-health`<br>`usr/local/sbin/appliance-sub-sync`<br>`etc/bird/bird.conf`<br>`REPO:src/ebpf/{Makefile,sb_tproxy.bpf.c}` | `gw_binaries`: `list_engine_releases()`, `install_engine_from_github()`, `install_engine_binary_file()`, `uninstall_engine_binary()`, `get_binary_info()`, `_run_dropped()`（瞬态 cgroup 隔离 + 超时 `systemctl stop` + 全程降权执行）<br>`gw_profile`: `get_gateway_profile_overview()`, `compile_gateway_profile()`, `apply_gateway_profile()`（锁内 `expected_revision`）, `apply_simple_routing()`<br>`gw_subs`: `sync_subscription()`, `run_scheduled_subscription_sync()`<br>`gw_telemetry`: `get_proxy_telemetry()`, `test_nodes_delay()`, `select_proxy_node()`, `list_lan_devices()`, `get_live_connections()`, `close_connections()`<br>`gw_smartselect`: `get_smart_select_status()`, `run_smart_select_cycle()`, `probe_smart_select_preview()`, `notify_daemon()`（校验 `/proc/<pid>/cmdline`）<br>`gw_diag`: `trace_routing_target()`, `get_ruleset_cache_status()`, `refresh_ruleset_cache()`, `get_bypass_route_overview()`<br>`gw_proxy`: `get_proxy_overview()`, `save_proxy_config()`（锁+fsync+`0640 root:proxy`）, `check_proxy_config()`（降权执行）, `switch_proxy_engine()`<br>`gw_ssshare`: `get_ss_share_overview()`, `update_ss_share_config()`, `ban_ss_share_client()`<br>`gw_bird`: `get_bird_overview()`, `generate_and_apply_bird_routes()`, `run_bird_dataplane_health_check()`, `get_bird_health_gate_status()`, `save_and_apply_bird_schedule()`, `generate_routeros_bgp_script()`<br>`sb_*`: 纯函数编解码、双引擎编译与主力接口 `auto` 识别 | `/etc/appliance/proxy/profile.json`<br>`/etc/appliance/proxy/mirage-rs/profile.json`<br>`/etc/appliance/proxy/ss-share.json`<br>`/etc/appliance/proxy/sing-box/config.json`<br>`/etc/appliance/proxy/mirage-rs/config.json`<br>`/etc/appliance/proxy/dynamic/*`<br>`/etc/appliance/devices.json`<br>`/etc/appliance/bird-routes.json`<br>`/etc/bird/{bird.conf,nchnroutes.conf}`<br>`/run/appliance-sb-ebpf.json`<br>`/run/appliance-ebpf-fw.json`<br>`/run/appliance-bird-health.json` | `sing-box.service`<br>`mirage-rs.service`<br>`appliance-smart-select.service`<br>`bird.service`<br>`appliance-bird-routes.{service,timer}`<br>`appliance-bird-health.{service,timer}`<br>`appliance-sub-sync.{service,timer}`<br>瞬态：`appliance-bin-*` | `sb_*` 四模块为纯函数无副作用编解码层；`gw_*` 十模块按域拆分，跨模块引用一律模块限定晚绑定（`gw_x.func()`），保证测试 `mock.patch.object` 在定义模块级生效；依赖 `sb_*`、`persistence_mgr`、`fw_rules.sync_ss_share_firewall()`、`network_mgr.load_network_config()` 与（告警延迟导入）`alerts_mgr` |
| **7. KVM 虚拟化、VFIO 直通与脱离式镜像提交** | `usr/local/lib/appliance-web/vm_mgr.py`<br>`usr/local/sbin/commit-vm`<br>`usr/local/sbin/apply-vfio-bindings.sh`<br>`usr/local/sbin/appliance-reconcile-autostart.sh` | `list_vms()`, `get_vm_stats()`, `list_templates()`, `create_or_update_vm()`, `define_vm_xml()`, `get_vm_xml()`, `vm_action()`, `attach_vm_nic()`, `detach_vm_nic()`, `commit_vm_async()`, `commit_vm_to_usb()`, `list_iommu_groups()`, `configure_vfio_binding()`（校验失败即拒绝写盘） | `/etc/libvirt/qemu/*.xml`<br>`/etc/appliance/autostart.json`<br>`/run/vm/*`（512M tmpfs）<br>`/run/appliance-commit.lock`<br>`/run/appliance-commit-status.json` | `libvirtd.service`<br>`appliance-vfio.service`<br>`appliance-reconcile-autostart.service`<br>瞬态：`appliance-commit-vm-<name>-<ts>.service` | 依赖 `persistence_mgr`（`config_lock`、`appliance_lock`、`atomic_copy_to_usb`、`autostart.json`）与 `network_mgr`（同步 VFIO `role=="vfio-passthrough"` 及管理口防锁死判定） |
| **8. 内核调优、网络诊断、运行观测、日志策略与主动告警** | `usr/local/lib/appliance-web/net_diag_mgr.py`<br>`usr/local/lib/appliance-web/metrics_logs_mgr.py`<br>`usr/local/lib/appliance-web/logs_policy_mgr.py`<br>`usr/local/lib/appliance-web/alerts_mgr.py`<br>`usr/local/sbin/enable-nic-rps.sh` | `net_diag_mgr`: `get_sysctl_state()`, `apply_sysctl_config()`（合并原配置 + 锁内原子写）, `get_conntrack_state()`（50k 行 / 16 MiB 流式有界）, `delete_conntrack_flows()`, `get_listening_sockets()`, `get_neighbors()`, `delete_neighbor()`, `run_bounded_tcpdump()`, `get_nic_ethtool()`, `apply_nic_ethtool()`, `restore_ethtool_from_config()`<br>`metrics_logs_mgr`: `read_cpu_temp_c()`, `read_storage_stats()`（含 `/run/vm` 水位、P3 缓存、10min 缓存 S.M.A.R.T.）, `read_disk_smart_health()`, `get_pipeline_status()`, `query_logs()`<br>`logs_policy_mgr`: `load_log_policy()`, `save_and_apply_log_policy()`, `scan_journal_ram_usage()`, `run_log_maintenance()`, `restart_managed_service()`<br>`alerts_mgr`: `load_alerts_config()`, `save_alerts_config()`（锁内合并 + `0600` + `clear_secrets`）, `emit_alert()`, `emit_alert_best_effort()`, `send_test_alert()`, `check_boot_anomalies()`, `get_alerts_overview()` | `/etc/sysctl.d/99-appliance-net.conf`<br>`/etc/appliance/ethtool.json`<br>`/etc/appliance/log-policy.json`<br>`/etc/appliance/alerts.json`（`0600`）<br>`/run/appliance-capture.pcap`<br>`/run/appliance-alerts-{state,history}.json`<br>`/run/log/journal*`（RAM 分片） | `nic-rps-tuning.service`<br>`systemd-journald.service`<br>`systemd-journald@app-*.service` | `metrics_logs_mgr` 为只读采集；`logs_policy_mgr`、`net_diag_mgr` 与 `alerts_mgr` 均通过 `persistence_mgr.config_lock()` 原子写盘；`alerts_mgr` 纯 `urllib.request` 推送 Webhook / Telegram（5 类事件：`watchdog_reboot`、`ota_rollback`、`backup_failed`、`all_nodes_offline`、`bird_failopen`） |
| **9. 模块化前端 SPA、严格 CSP、`ApplianceSDK` 与双语国际化（EN/ZH）** | `usr/local/share/appliance-web/index.html`<br>`usr/local/share/appliance-web/app.css`<br>`usr/local/share/appliance-web/i18n.js`<br>`usr/local/share/appliance-web/js/{theme-init,core,tab-overview,tab-network,tab-firewall,tab-gateway,tab-vms,tab-diag,tab-system,tab-plugins,bootstrap}.js` | 零打包器 11 文件顺序加载；`js/core.js` 提供 `api()`、`SearchSelect`、`esc()`、统一 `data-action`/`data-change` 事件委托、`window.__applianceRegisterAction`、`window.ApplianceSDK`（`registerActions`/`registerPlugin`/`getPlugin`）、`confirmAction()` / `promptAction()`、`showToast()`、`Pollers`、墙钟对齐回滚倒计时；`js/tab-plugins.js` 实现插件商店、`SchemaFormRenderer` 与同源 `ui_script` 动态挂载；严格兼容 CSP `script-src 'self'`（零内联 `<script>` 与内联 `on*=` 句柄）；Doona Rosé Pine Moon/Dawn 双主题与弹窗 `xterm.js` 终端（`#modalWebTerminal`） | 浏览器 `localStorage`（仅存主题与语言偏好，**不存会话凭证**；会话完全托管于 `HttpOnly` Cookie `appliance_sid`） | 由 `appliance-web.service` 静态托管（含 `ETag` / `304` 与 `gzip` 压缩） | 纯 HTTP JSON / 二进制流 / RFC 6455 WebSocket 消费 `appliance-web` 接口；`i18n.js` 的 `en` 与 `zh` 字典键集合必须 100% 一致；CSS 覆盖控件底色须用 `background-color:` |
| **10. v5 统一插件框架与按需插件商店** | `usr/local/lib/appliance-web/plugin_mgr.py`<br>`REPO:tools/build-plugin-pkg.sh`<br>`REPO:examples/plugins/hello-ddns/*`<br>`REPO:docs/designs/v5-plugin-framework.md` | `validate_plugin_manifest()`, `extract_and_verify_apkg()`（Ed25519 Fail-Closed）, `render_plugin_systemd_unit()`（白名单沙箱）, `install_plugin_bytes()` / `install_plugin_from_url()`（瞬态 cgroup 隔离）, `uninstall_plugin()`, `plugin_action()`, `reconcile_enabled_plugins()`, `get_plugin_config()` / `save_plugin_config()`（锁内 `expected_revision`）, `fetch_plugin_catalog()`, `list_plugins_overview()`, `get_enabled_firewall_ports()`, `proxy_plugin_unix_request()`（`AF_UNIX` 反向代理） | `/etc/appliance/plugins.json`<br>`/etc/appliance/plugins/<id>/config.json`（`0600`）<br>`/run/appliance-plugins/<id>/{bin,ui,api.sock}`<br>`/run/systemd/system/appliance-plugin-<id>.service`<br>`persistence:/v2/plugins/<id>.apkg{,.sha256}` | 托管瞬态/动态服务：`appliance-plugin-<id>.service`（`LogNamespace=app-plugin-<id>`）<br>安装隔离：`appliance-plugin-install-*.service` | 语言无关宿主（支持 Rust/Go 单二进制或纯配置插件）；复用 `ota_mgr.verify_manifest_signature`、`persistence_mgr.{config_lock,appliance_lock}`、`pm_boot` 单次只读挂载窗口与 `fw_rules`/`fw_nft` Fail-Soft 端口联动 |
| **11. 构建流水线、Chroot 钩子、Initramfs 与测试门禁** | `REPO:auto/config`<br>`REPO:config/bootstrap`<br>`REPO:config/hooks/live/*.hook.chroot`<br>`REPO:config/package-lists/*.list.chroot`<br>`REPO:config/rootfs/excludes`<br>`etc/initramfs-tools/hooks/appliance-hydrate-deps`<br>`etc/initramfs-tools/scripts/init-bottom/appliance-hydrate`<br>`REPO:tools/verify-release.sh`<br>`REPO:tests/test_v4_appliance.py` | 构建入口：`lb config`、`lb build`、`tools/build-disk-image.sh`、`tools/build-plugin-pkg.sh`、`tools/verify-release.sh`<br>早期水合：`appliance-hydrate`（`extract_verified_tar()`, `write_status()`）<br>回归测试套件：`TestPersistenceMgr`, `TestNetworkMgrV2`, `TestVmMgr`, `TestWgFwMgr`, `TestApplianceWebGuards`, `TestPhase2Gateway`, `TestNetDiagMgr`, `TestSingboxCodecAndBinaryMgr`, `TestBatch1SecurityHardening`, `TestBatch2ReliabilityAndCrypto`, `TestLogsPolicyAndDegradationI18n`, `TestV5PluginFrameworkBackend`, `TestV5PluginFrameworkFrontendAndTooling` 等 | `/etc/apt/sources.list`<br>`/etc/appliance/.boot-status.json`（切换根目录后移至 `/run/appliance-boot-status.json`）<br>`/etc/modprobe.d/*` | 构建期与 `initramfs` `init-bottom` 阶段（早于 `systemd` PID 1 启动） | 负责镜像裁剪、DKMS/eBPF 编译与工具链清理、早期 Tier 1 水合及全栈 367+ 单元测试与发布门禁 |

---

## 3. 关键运行时序与状态机

### 3.1 启动、水合与 A/B OTA 转正生命周期

从上电引导到业务就绪、存储卸载进入 U3 休眠及 OTA 试启动自动转正的完整时序如下：

```mermaid
flowchart TD
    A["UEFI BOOTX64.EFI / Legacy BIOS GRUB2<br/>读取 P2 (LABEL=APPLIANCE) /boot/grub/grubenv"] --> B{"try_slot 非空<br/>且 boot_ok == 0 ?"}
    B -- "是 (OTA Try-Once)" --> C["临时选定 boot_slot = try_slot<br/>立即清空 grubenv 中 try_slot 并落盘<br/>(若本次崩溃/看门狗重启则下次自动回退 active_slot)"]
    B -- "否 (常规启动)" --> D["选定 boot_slot = active_slot"]
    C --> E["加载 /slots/{boot_slot}/vmlinuz + initrd.img<br/>传入 toram + live-media-path + appliance.slot={boot_slot}"]
    D --> E
    E --> F["live-boot 将 filesystem.squashfs 全量拷入内存 (toram)<br/>立即释放底层引导分区挂载"]
    F --> G["initramfs init-bottom/appliance-hydrate<br/>按需加载 USB/NVMe/AHCI/eMMC/ext4 模块，最多重试 20s 探测 LABEL=persistence"]
    G --> H{"检测 /v2/.factory-reset<br/>与 /v2/state.tar.gz"}
    H -- "存在 .factory-reset" --> I["短暂 rw 挂载清理 state.tar.gz* 与 cache.tar.gz*<br/>保留 /v2/images/*，写 status=blank"]
    H -- "存在 state.tar.gz / .prev" --> J["校验 .sha256 (若主包缺 sidecar 且 .prev 可校验则拒绝主包)<br/>检查路径无穿越/无特殊文件 -> 解压 Tier 1 至 rootmnt<br/>写 .boot-status.json (含 sha_verified)"]
    H -- "空盘首次启动" --> K["写 status=blank，准备进入空盘隔离恢复模式"]
    I --> L["umount LABEL=persistence -> switch_root 进入 systemd"]
    J --> L
    K --> L

    L --> M["sysinit 早期阶段 (并发有序):<br/>1. appliance-apply-credentials.service (迁移 /run/appliance-boot-status.json,<br/>恢复 root shadow / machine-id / SSH Host Keys, 打 live-config 防重建印记)<br/>2. appliance-vfio.service (在 networkd/libvirtd 前绑定 vfio-pci)<br/>3. nftables.service (加载默认 drop 防火墙)"]
    M --> N["appliance-grow-persistence.service<br/>每次启动幂等检查：GPT 盘、P3 为最后分区且尾部未分配空间 ≥ 64 MiB 时，<br/>将 P3 扩展至磁盘剩余空间（当前未持 appliance_lock，为已知待修复缺陷）"]
    N --> O["run-vm.mount (512M tmpfs /run/vm) + systemd-networkd.service<br/>(若无 network.json 则启动 appliance-fallback-ip.service 监听网口热插拔绑定 10.254.1.2/24)"]
    O --> P["vm-ram-preload.service (单次只读挂载 LABEL=persistence, 持 /run/appliance.lock):<br/>1. 解压 Tier 2 /v2/cache.tar.gz (nchnroutes.conf + 规则缓存)<br/>2. 恢复 /v2/bin/* 至 /usr/local/bin/{sing-box,mirage-rs}<br/>3. 校验预载 /v2/images/* (损坏自动回退 .prev) 至 /run/vm/ tmpfs<br/>4. 写出 /run/appliance-preload-status.json 并立即 umount U 盘"]
    P --> Q["appliance-reconcile-autostart.service<br/>按 /etc/appliance/autostart.json 协调 VM autostart 软链、wg-quick@、sing-box / mirage-rs 及内存 Timer"]
    Q --> R["业务服务就绪:<br/>libvirtd (RouterOS CHR) + bird (eBGP) + 代理引擎 + appliance-web (:8080 / UDP :18899)"]
    R --> S["appliance-usb-pm.service:<br/>核对当前 USB 盘 vid:pid:serial 已通过自检 -> 开启三层联动 U3 空闲自动挂起"]
    R --> T["appliance-ota-confirm.service (After=appliance-web.service):<br/>若当前运行槽 != active_slot 或 boot_ok==0 -> 原子更新 grubenv active_slot=running, boot_ok=1 完成转正"]
```

### 3.2 锁层级、并发模型与脱离式长任务

为了在多线程 `ReusableThreadingHTTPServer`、定时任务子进程与外部 CLI（`save-config`、`commit-vm`）并存时彻底杜绝死锁、IO 饥饿与守护进程重启中断，系统严格执行以下并发协议：

```mermaid
flowchart LR
    subgraph HTTP["appliance-web 并发与缓存边界 (MemoryHigh=160M / MemoryMax=192M)"]
        C1["全局连接信号量<br/>MAX_CONCURRENT_CONNS = 32<br/>Socket 超时 = 30s (恢复/OTA/镜像上传调至 300s)"]
        C2["WebSocket 终端独立信号量<br/>WS_CONN_SEM = 8 (满额立即返回 503)<br/>每 30s 复验会话 + 1800s 空闲超时"]
        C3["系统状态 3s TTL 缓存<br/>_STATUS_CACHE (STATUS_CACHE_TTL_SEC = 3.0)<br/>所有 do_POST / do_PUT 前后强制 invalidate_status_cache()"]
    end

    subgraph LOCKS["全局跨进程/跨线程锁层级 (严格单向加锁顺序)"]
        L0["模块内轻量线程锁<br/>network_mgr._NET_LOCK (RLock) / _FIRST_BOOT_LOCK"]
        L1["第一层：内存配置互斥锁<br/>persistence_mgr.config_lock()<br/>/run/appliance-config.lock<br/>(_CONFIG_THREAD_LOCK + 同线程可重入计数 + flock)<br/>锁内校验 expected_revision + 原子写盘"]
        L2["第二层：物理存储挂载互斥锁<br/>persistence_mgr.appliance_lock()<br/>/run/appliance.lock (flock)<br/>保护 LABEL=persistence 与 LABEL=APPLIANCE 挂载/卸载"]
        L0 --> L1 --> L2
    end

    subgraph DETACHED["systemd-run 脱离式瞬态单元 (免疫 appliance-web 重启/OOM 与 tmpfs shmem 限流)"]
        D1["VM 镜像落盘: appliance-commit-vm-*<br/>(/usr/local/sbin/commit-vm + /run/appliance-commit.lock)"]
        D2["安全模式自动回滚: appliance-{net,fw}-rollback.timer<br/>(/usr/local/sbin/appliance-safe-rollback net|fw<br/>先取锁再清状态文件 /run/appliance-web/rollback-{net,fw}.json)"]
        D3["Web 终端会话隔离: appliance-pty-<hex>.scope<br/>(MemoryMax=1536M, 经 /usr/local/sbin/appliance-pty-exec setsid -c 启动，零 preexec_fn)"]
        D4["重型 tmpfs 写隔离: appliance-bin-* & appliance-vm-sync-*<br/>(引擎安装含超时 systemctl stop + 同目录零拷贝替换；/run/vm 上传与恢复同步)"]
    end

    HTTP --> LOCKS
    HTTP --> DETACHED
```

**锁开发铁律：**
1. **严禁逆序加锁**：任何同时需要修改 `/etc/appliance/*` 配置并挂载物理分区（USB/SSD/eMMC）的代码路径，**必须先获取 `config_lock()`，再在内部获取 `appliance_lock()`**（例如 `persistence_mgr.save_state()`、`gw_binaries.uninstall_engine_binary()`）。**严禁**在已持有 `appliance_lock()` 的代码块内反向申请 `config_lock()`。
2. **慢速网络 I/O 与物理磁盘锁解耦**：
   * 导入常规配置备份（`<= 16 MiB`）时，`import_backup_stream()` 先在 `appliance_lock()` **外部**将受限字节流读入内存并完成 tar 安全校验与成员过滤，仅在最终原子写盘瞬间加 `appliance_lock()`，防止慢客户端或半开连接长时间挂死持久化锁。
   * 导出含 VM 镜像的全量备份（`stream_backup_export(include_images=True)`）时，优先直接从 `/run/vm` tmpfs 无锁流式读取镜像；仅当存在未加载进 `/run/vm`（或大小不一致）的磁盘专有镜像时，才在流式传输期间持有 `appliance_lock()`。
   * 在线 OTA 流式刷写（`ota_mgr.install_ota_from_stream()`）期间，`get_ota_status()` 通过 `_OTA_LOCK` 检测活跃写入任务并直接返回缓存的槽位快照（`_LAST_SLOTS_CACHE`），绝不阻塞轮询线程去争抢 `appliance_lock()`。
3. **长耗时或防锁死任务必须脱离 `appliance-web` 进程组**：
   * `commit-vm` 通过 `systemd-run --unit=appliance-commit-vm-...` 运行，并用 `/run/appliance-commit.lock` 保证单实例。
   * 网络（默认 90s）与防火墙（默认 60s）安全模式倒计时回滚优先通过 `systemd-run --on-active=<sec>s /usr/local/sbin/appliance-safe-rollback net|fw` 托管于 PID 1，并将回滚快照以 `0600` 原子写入 `/run/appliance-web/rollback-{net,fw}.json`（仅在无 systemd 的单元测试容器内自动降级回进程内 `threading.Timer`）。执行回滚时**先获取 `config_lock()`，持锁后再清理 pending 与删除回滚状态文件**，避免锁竞争导致回滚丢失；空盘态网络回滚后自动重拉 `appliance-fallback-ip.service`。
   * WebSocket PTY 终端**严禁使用 `subprocess.Popen(..., preexec_fn=...)`**（在 Python 多线程下 `fork` 后执行 Python 函数易引发死锁），必须通过 `pty_ws.build_spawn_command()` 包装为 `systemd-run --scope --property=MemoryMax=1536M ... /usr/local/sbin/appliance-pty-exec`（脱离 `appliance-web.service` 的 `MemoryHigh=160M / MemoryMax=192M` cgroup 限制）。
   * **重型 tmpfs 写隔离与配置乐观锁**：在 `toram` 无 Swap 环境下，写入 `/usr/local/bin` 与 `/run/vm` 的 tmpfs 页会以不可回收 `shmem` 计入调用者 cgroup。引擎二进制安装（`gw_binaries._run_isolated_cli`，超时主动 `systemctl stop` 瞬态单元）与 `/run/vm` 镜像同步（`pm_backup_stream._copy_image_to_ram_tmp`，覆盖上传与备份恢复双路径）均隔离至独立瞬态 `systemd-run` 单元执行。所有配置写接口（网关 Profile、网络全量与 5 项细粒度操作、防火墙、策略路由、WireGuard）均在 `config_lock()` 内执行 `expected_revision` 校验，过时写入返回 `HTTP 409 REVISION_CONFLICT`；所有配置落盘统一使用 `tmp + fsync + os.replace`（权限 `0644` 或含凭据 `0600`）。

---

### 3.3 Smart Select（智能优选）运行时与控制面

智能优选是透明网关的自主节点优化引擎（Stage 1-3），**只读网关 Profile、只在运行时热切换选择器**，绝不回写 `profile.json`；唯一持久化路径是 Web UI「Save & Apply」→ `apply_smart_select()` → `apply_gateway_profile()`（Tier 1 落盘仍需显式「保存到 U 盘」）。

* **控制面**：`usr/local/lib/appliance-web/gw_smartselect.py` —— `SmartSelectController` 决策状态机（探测活动节点 → 故障转移 → 高带宽静默 → 延迟滞回优化 / 粘性稳定回切），`SmartSelectAdapter` 经引擎本地 API（sing-box 系 Clash API / mirage-rs `/api/proxies`）读取快照、探测与热切换；最新决策快照经 tmp + `os.replace` 原子写入 `/run/appliance-smart-select.json`（`MAX_LOG_ENTRIES=150` 有界决策日志）。
* **运行时**：`usr/local/sbin/appliance-smart-select` 守护进程（`appliance-smart-select.service`，`Type=simple`，`MemoryMax=64M`，PID 文件 `/run/appliance-smart-select.pid`）：`SIGHUP` 热重载、`SIGUSR1` 立即强制探测、`SIGTERM/SIGINT` 优雅退出；启用且引擎运行时按 `health_interval_sec`（下限 10s）步进，否则 5s 近零 CPU 空转。`gw_profile.apply_gateway_profile()` / `gw_proxy.switch_proxy_engine()` 以**延迟 import** 调用 `notify_daemon("HUP", ensure_started=...)`，配置/引擎变更后守护进程 <=1s 感知。
* **API**（均位于全局鉴权门之后）：`GET /api/proxy/smart-select/status`（单请求聚合 Profile 候选池 + 决策快照 + 守护进程 PID 健康 + `managed_entry`/`takeover_active`）、`POST /api/proxy/smart-select/apply`（honk If-Match `revision` 并发语义，409 冲突/400/500 分级，成功后通知守护进程）、`POST /api/proxy/smart-select/probe-now`（守护进程存活走 SIGUSR1 委托，否则内联同步探测并落盘快照）。
* **Web UI**：网关 Tab `gw-smart` 子页（`index.html #sub-gw-smart`，i18n `sub_gw_smart`/`ss_*` 双语键）；`js/tab-gateway.js` Smart Select 模块（`loadSmartSelectStatus`/`renderSmartSelect`/`collectSmartSelectForm`/`saveSmartSelect`/`triggerSmartSelectProbe` + 决策日志模态 `#modalSsLogs`）经 5s `Pollers` 轮询（`visibilitychange` 自动暂停、仅子页激活时运行）；**表单脏保护**：`ssFormDirty` 期间轮询只刷新 KPI/日志/候选池，不覆盖用户未保存输入；保存携带当前 `gwProfileRevision`，409 时自动重载 Profile 并提示重试。
* **测试门禁**：`tests/test_v4_appliance.py::TestSmartSelectCore`（Schema/过滤/双引擎编译/决策引擎）、`TestSmartSelectApiAndService`（守护进程/单元/API/通知链）、`TestSmartSelectUiAndI18n`（UI 接线/i18n 键对称/纯 LF）。

---

## 4. HTTP API 鉴权矩阵与安全红线（Auth Matrix & Security Boundaries）

### 4.1 HTTP / WebSocket 路由鉴权矩阵

`appliance-web` 以 `/etc/appliance/initialized`（`INIT_MARKER`）是否存在划分 **Pre-Init（首启未初始化阶段）** 与 **Post-Init（生产运行阶段）**。**默认所有新增 API 必须调用 `self._require_auth()`**，严禁无意暴露在 Pre-Init 阶段。

| 鉴权等级 | 守卫函数 / 判定条件 | 包含路由 | Pre-Init 行为（无 `initialized`） | Post-Init 未登录行为 | Post-Init 已登录行为 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **公开静态资源与认证探针** | 无鉴权拦截（静态目录严格 `Path.is_relative_to` 防穿越） | `GET /`, `GET /index.html`, `GET /static/*`, `GET /static/xterm/*`<br>`GET /api/auth/state`<br>`POST /api/auth/logout` | `200`（`/api/auth/state` 返回 `initialized: false` 及首启引导所需系统概览） | `200`（**脱敏**：`/api/auth/state` 仅返回 `{"hostname": ..., "version": ..., "initialized": true}`，不泄露内部拓扑与状态；`version` 为非敏感信息，UDP 发现亦全网广播） | `200`（返回完整 `status`） |
| **仅限首启初始化接口** | `not INIT_MARKER.exists()` + `_check_origin()` | `POST /api/first-boot` | `200`（设置主机名、root 密码、可选 SSH 公钥、禁用 `user` 账户与自动登录、落盘 `initialized` 并签发首个会话 Cookie） | `403`（已初始化后永久拒绝） | `403` |
| **Pre-Init 免登允许 / Post-Init 强鉴权** | `self._require_preinit_or_auth()` + `_check_origin()`（写操作） | `GET /api/ota/status`<br>`GET /api/ota/progress`<br>`PUT /api/backup/restore`<br>`PUT /api/ota/upload` | `200`（支持无显示器首启直接导入备份恢复或上传最新本地固件 OTA；成功后置位 `_PREINIT_REBOOT_ARMED = True`） | `401` | `200` |
| **Pre-Init 条件触发式重启** | Pre-Init 需 `_preinit_reboot_armed() == True`；Post-Init 需 `_require_auth()` | `POST /api/system/reboot` | 未完成备份导入或 OTA 刷写前返回 **`403`**（防止局域网未授权恶意循环重启）；导入/刷写成功后返回 `200` | `401` | `200` |
| **仅限 Post-Init 登录入口** | `INIT_MARKER.exists()` + `_check_origin()` + 指数退避限流 | `POST /api/auth/login` | `403`（提示先完成首启初始化） | 校验 root 密码：成功 `200` + `Set-Cookie`；失败 `401`；同 IP 连续失败 ≥ 5 次返回 **`429`**（退避步长 `15s → 30s → 60s → 120s → 300s`，容量上限 `1024` IP） | `200` |
| **强鉴权业务 API（默认全覆盖）** | `self._require_auth()` + `_check_origin()`（所有 `POST`/`PUT`） | `GET /api/status`、`GET /api/system/storage-health`、`PUT /api/images/upload`、`POST /api/ota/install-url`、`POST /api/save-config`、`POST /api/system/firstboot` 及全部 `/api/network/*`、`/api/vms/*`、`/api/pci/*`、`/api/wg/*`、`/api/firewall/*`、`/api/net/*`、`/api/bird/*`、`/api/proxy/*`、`/api/backup/*`（含 `/api/backup/remote/dry-run`）、`/api/alerts/*`、`/api/ssh/*`、`/api/system/usb-pm*` | **`403`**（Pre-Init 严禁上传 VM 镜像、严禁触发外部 URL OTA 拉取、严禁操作网络/VM/防火墙/SSH/告警） | **`401`** | `200` / `202` / `409` |
| **强鉴权 WebSocket 交互终端** | `self._require_auth()` + `self._check_origin()` + `WS_CONN_SEM`（上限 8） | `GET /ws/terminal/host`<br>`GET /ws/terminal/vm/<name>` | **`403`** | **`401`** | `101 Switching Protocols`（超 8 路并发返回 `503`） |

### 4.2 Origin / CSP / WebSocket CSWSH / 会话安全基线
1. **全响应安全头**：所有 JSON、下载与静态响应统一注入：
   * `X-Frame-Options: DENY`
   * `X-Content-Type-Options: nosniff`
   * `Referrer-Policy: same-origin`
   * `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`（`script-src` 严禁 `'unsafe-inline'`，全站零内联 `<script>` 与零内联 `on*=` 事件句柄；访问日志 `log_message` 自动将 `token=` 查询参数脱敏为 `token=***`）
2. **CSRF 与 CSWSH 防护（`_check_origin()`）**：
   * 一切 `POST` / `PUT` 请求以及 `/ws/terminal/*` WebSocket 握手均强制执行 `_check_origin()`。
   * 显式拒绝沙箱 iframe / `file:` 触发的 **`Origin: null`**（直接返回 `403` 并断开连接）。
   * 当携带 `Origin` 头时，其 `netloc` 必须与请求 `Host` 头完全一致，否则返回 `403`。
3. **WebSocket 协议层加固（`pty_ws.py`）**：
   * `ws_decode_frames(..., require_masked=True)` 严格按 RFC 6455 强制校验客户端掩码帧（未掩码帧立即抛错断连）并支持分片帧（`FIN=0` + `opcode=0x0` 延续帧）重组，单消息上限 `1 MiB`。
   * 终端存活期间每 `30s` 复验一次 `session_token`，一旦后台登出、会话过期或改密吊销，立即关闭 PTY；无操作满 `1800s`（30 分钟）自动超时回收。
4. **双寿命会话与改密全吊销**：
   * Cookie 属性：`appliance_sid=<token>; Path=/; HttpOnly; SameSite=Strict`；当通过 `--tls-port` HTTPS 实例访问时（`server.is_tls == True`），自动追加 `; Secure`。
   * 每个会话同时维护 **4 小时滑动空闲超时**（`SESSION_TTL_SEC = 14400`）与 **24 小时绝对寿命上限**（`SESSION_ABS_TTL_SEC = 86400`），全局最多保留 `MAX_SESSIONS = 64` 个活跃会话，持久化于内存盘 `/run/appliance-web/sessions.json`（权限 `0600`）。
   * 调用 `POST /api/ssh/password` 修改 root 密码成功后，同步更新 `/etc/appliance/credentials.shadow`，立即调用 `revoke_all_sessions()` **吊销所有其他终端/浏览器的旧会话**，仅向当前请求签发新 Cookie。
5. **Pre-Init SSH 硬收口**：
   * `config/includes.chroot/etc/ssh/sshd_config.d/10-appliance-init.conf` 默认设为 `PermitRootLogin no`、`PasswordAuthentication no`、`PubkeyAuthentication yes`、`AllowUsers root`，彻底封堵首启前利用 Debian Live 默认 `user`（密码 `live`）账户从局域网远程 SSH 登录的路径。初始化完成后由 `write_sshd_policy()` 按用户策略覆写，并在切换为「仅公钥登录」前强制校验 `/root/.ssh/authorized_keys` 至少存在 1 把合法公钥以防锁死。

### 4.3 OTA 流式边界、SSRF 防护与 Ed25519 签名验证
1. **防解压炸弹与零临时盘流式解包**：
   * 上传流总大小上限 `MAX_OTA_STREAM_BYTES = 2 GiB`（超限返回 `413` 并附 `Connection: close`）。
   * `_DecompressingStream` 对 `gzip`/`xz` 每次解压块严格限制为 `MAX_DECOMP_CHUNK = 1 MiB`（正确排空 `zlib.unconsumed_tail` 与 `lzma` 内部缓冲），并强制追踪总解压字节数不超过 `MAX_OTA_UNCOMPRESSED_BYTES = 4 GiB`。
   * 写入备用槽 `.staging` 前直接按引导分区真实剩余空间校验 `free_mb >= 420 MiB`（不虚加旧备用槽占用空间，因为原子替换是先写完 `.staging` 再删旧目录）。
2. **OTA URL 拉取 SSRF 守卫（`_check_ota_url_host` + `_SafeRedirectHandler`）**：
   * 仅允许 `http://` 与 `https://` 协议；在初始请求及**每一跳 HTTP 重定向**时解析目标主机名全部 IPv4/IPv6 地址（含 IPv4-mapped IPv6 如 `::ffff:127.0.0.1`），严格拒绝回环地址（`127.0.0.0/8`, `::1`）、链路本地/云元数据地址（`169.254.0.0/16`, `fe80::/10`）、未指定地址（`0.0.0.0`）与组播地址；保留 RFC1918 私网地址段（`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`）以支持从局域网 NAS/PC 拉取固件。
3. **磁盘布局版本门禁、防降级门槛与 Fail-Closed Ed25519 固件验签**：
   * 校验 `/slots/a/build-info.json` 中的 `layout_version <= CURRENT_LAYOUT_VERSION`（当前为 `1`，`tools/verify-release.sh` 门禁 5e 强制校验 `tools/build-disk-image.sh` 与 `ota_mgr.py` 数值一致）；若新固件要求更高分区布局版本，明确拒绝在线 OTA 并提示整盘重刷。**引导层契约**：在线 OTA 不覆写 P1/P2 共享引导文件（`core.img`/`BOOTX64.EFI`/`grub.cfg`），`slot.cfg` 仅限设置 `slot_version` 与 `slot_kargs`（禁用 `BOOTX64.EFI` 固定模块集外语法）；任何改动 GPT 布局、P2 约定、`grubenv` 字段或必需 GRUB 模块的破兼容变更必须同步递增 `layout_version` 与 `CURRENT_LAYOUT_VERSION`。
   * **版本防降级确认门槛**：目标固件版本低于当前 `/etc/appliance/version` 时默认抛出 `DowngradeRequiredError`（HTTP `409 DOWNGRADE_CONFIRM_REQUIRED`），前端弹窗明确提示版本号差异及确认后将重新传输完整固件，用户确认后附带 `allow_downgrade=1` 放行。
   * 运行时以双信任锚加载公钥：只读内置公钥 `/usr/share/appliance/ota-pubkey.pem` 与 Tier 1 覆盖/轮换公钥 `/etc/appliance/ota-pubkey.pem`（单文件支持多 PEM 块轮换）。`verify_manifest_signature()` 默认 **Fail-Closed**：无公钥或缺 `manifest.sha256.sig` 一律拒绝（仅显式 `allow_unsigned=True` 降级放行），公钥与签名均存在时通过 `openssl pkeyutl -verify -pubin -rawin` 逐把验签，损坏或伪造签名即使开启 `allow_unsigned` 也绝不放行。

### 4.4 已知能力与安全边界（Known Operational Boundaries）
在编写文档、评审方案或答复用户时，须诚实声明以下架构边界：
* **默认局域网 HTTP + 可选 `--tls-port` 自签 HTTPS**：因局域网 IP / `.local` 域名无法签发公共 CA 证书，默认管理端口 `8080` 运行明文 HTTP（由 `table inet appliance_fw` 严格限制仅 RFC1918 / 链路本地源 IP 或 WireGuard 管理隧道可访问）；如需浏览器传输层加密，可通过 `--tls-port <port>`（如 `8443`）启用基于 ECDSA P-256 的自签证书 HTTPS 双栈监听。
* **需关闭 UEFI Secure Boot**：镜像内置自定义编译的 `r8168`、`r8125` DKMS 驱动及无签名 GRUB `BOOTX64.EFI`，目标机器 BIOS 需关闭 Secure Boot。
* **透明代理流量范围为 IPv4**：当前 BIRD 2 在线非中国路由生成（`nchnroutes.conf`）、`appliance-proxy-tproxy`（`table 200`）与 `sb_tproxy.bpf.c`（`ETH_P_IP` + IPv4 LPM Trie）仅劫持透明转发 **IPv4** 流量；宿主机自身防火墙（`table inet appliance_fw`）与 Shadowsocks 共享黑名单（`table inet appliance_ss_guard`）均为 `inet` 双栈（同时防护 IPv4 与 IPv6）。若局域网存在 IPv6 公网直出且不希望绕过代理，应在主路由 RouterOS CHR 侧按需管控局域网 IPv6 RA/DHCPv6。

---

## 5. 高频协作开发手册（Step-by-Step Playbooks）

### 5.1 Playbook A：新增一个需要跨重启持久化的配置项（5 步清单）

假设新增模块配置文件 `/etc/appliance/foo.json`：

1. **定义路径与原子写入**：在所属 `*_mgr.py` 中定义 `FOO_CONF = Path("/etc/appliance/foo.json")`。写入时在 `with persistence_mgr.config_lock():` 保护下先写同目录 `.foo.json.tmp`，设置显式权限（含敏感信息必须 `0o600`，普通配置 `0o644`），`f.flush()` + `os.fsync()` 后 `os.replace()` 原子替换。
2. **同步注册两处清单（缺一不可）**：
   * 在 `config/includes.chroot/etc/appliance/persist.manifest` 的 `"tier1_paths"` 数组中加入 `"etc/appliance/foo.json"`（不带前导 `/`）。
   * 在 `config/includes.chroot/usr/local/lib/appliance-web/persistence_mgr.py` 顶部的 `DEFAULT_MANIFEST["tier1_paths"]` 中加入完全相同的字符串 `"etc/appliance/foo.json"`。
3. **处理备份导入权限脱敏**：`persistence_mgr.import_backup_stream()` 会自动剥离 tar 成员的 SUID/SGID/Sticky 位（`safe_mode = (member.mode & 0o777) or 0o644`）；若该文件需要特定属组（例如 `bird` 或 `proxy` 可读），在对应服务的 `ExecStartPre` 或模块加载函数中进行幂等 `chown`/`chmod` 兜底。
4. **开机自愈 / 协调（如需）**：若该配置需要在开机启动服务前转化为运行时状态（如 systemd timer drop-in 或 sysctl），接入 `appliance-reconcile-autostart.sh` 或专属 `oneshot` 服务，且必须兼容「文件不存在时使用安全默认值静默跳过」。
5. **补充单测**：在 `tests/test_v4_appliance.py` 中断言 `persist.manifest` 与 `persistence_mgr.DEFAULT_MANIFEST` 一致包含该路径，并测试 `build_tar_bytes("tier1")` -> `validate_tar_bytes()` 往返正常。

### 5.2 Playbook B：新增一个 Web HTTP API 与前端 UI 面板（6 步清单）

1. **后端业务逻辑下沉**：在职责对应的 `/usr/local/lib/appliance-web/<domain>_mgr.py` 中实现纯业务逻辑与参数校验（严禁拼接 shell 字符串，外部命令一律走 `subprocess.run([...], shell=False)` 并设 `timeout`），**不要**把长段业务代码直接塞进 `appliance-web`。
2. **注册 HTTP 路由与鉴权**：在 `config/includes.chroot/usr/local/sbin/appliance-web` 的 `do_GET` / `_do_POST_impl` / `_do_PUT_impl` 中挂载 `/api/<domain>/<action>`：
   * 读接口开头必须 `if not self._require_auth(): return`；
   * 写接口位于 `_do_POST_impl` / `_do_PUT_impl`（外层 `do_POST` / `do_PUT` 已自动执行 `_check_origin()` 与前后双次 `invalidate_status_cache()`）；若接口返回内嵌最新 `status` 字段，调用 `get_system_status(web_port=web_port, force_refresh=True)`。
3. **HTML 结构与无障碍语义**：在 `config/includes.chroot/usr/local/share/appliance-web/index.html` 对应 Tab 添加语义化节点，所有静态可见文案统一使用 `data-i18n="key_name"`（占位符使用 `data-i18n-placeholder`），`<select>` 若需支持搜索增强可接入 `SearchSelect`。
4. **前端交互、事件委托与防 XSS 铁律**：在对应业务域模块 `js/tab-*.js`（公共能力放 `js/core.js`）中通过统一的 `api("/api/...", { method: "POST", body: ... })` 调用后端：
   * 动态插入 DOM 优先使用 `el.textContent = ...`；
   * 若拼接 HTML 模板，所有动态字段与属性（含 `title`、`data-*`）**必须**包裹 `esc(val)`；**严禁**在 HTML 或模板字符串中写入任何内联 `<script>` 或 `onclick=`/`onchange=`/`oninput=` 等内联事件属性（会被 CSP `script-src 'self'` 阻断），统一使用 `data-action` / `data-change` 并注册到 `ACTION_HANDLERS` / `window.__applianceRegisterAction`；
   * **严禁使用原生 `confirm()` / `prompt()` / `alert()`**：确认类弹窗一律使用统一组件 `confirmAction({ title?, message, confirmText?, cancelText?, danger?=true, requireTyped?:{label,value} })`（返回 `Promise<boolean>`，主题化、支持 `{zh, en}` 双语对象、高危操作可用 `requireTyped` 要求键入资源名确认）；输入类弹窗使用 `promptAction({ ... })`（返回 `Promise<string|null>`）；轻量提示使用 `showToast()` / `showAlert()`。两者复用 `#modalConfirm` 模态框，自动继承焦点陷阱 / Escape 关闭 / 双主题样式。
   * **严禁直接裸用 `setInterval` 做轮询**：所有周期性拉取一律经统一管理器 `Pollers.start(name, { fn, intervalMs, isActive, immediate?, initialDelayMs?, pauseWhenHidden?, onResume? })` 注册（基于递归 `setTimeout` 避免慢网请求堆积，页面不可见时自动暂停并在切回前台时立即刷新，切页由 `Pollers.pruneInactive()` 自动收口，登出/401/pagehide 由 `Pollers.stopAll()` 统一销毁）；倒计时类展示必须以墙钟截止时间戳 `deadlineMs` 计算剩余秒数以防后台节流漂移。
5. **中英双语键 100% 对齐**：在 `config/includes.chroot/usr/local/share/appliance-web/i18n.js` 的 `en` 与 `zh` 对象中**成对添加**全部新文案键（单测 `test_ui_preload_banner_and_i18n_parity` 会对 `en` 与 `zh` 键集做严格对称差集断言，漏任何一个键都会阻断合入）。
6. **端到端接口与语法验证**：逐文件运行 `node --check` 校验 `i18n.js` 与 `js/*.js`，并在 `tests/test_v4_appliance.py` 中补充未登录 `401`、Pre-Init `403` 及正常业务载荷的断言（包含 Node `vm` 全链实装加载与 `data-action` 注册一致性校验）。

### 5.3 Playbook C：新增/修改 Systemd 服务与 Initramfs 脚本

1. **Systemd 自启动软链规范**：在无状态 SquashFS 镜像中，不能依赖运行时 `systemctl enable`。凡需默认开机自启的单元，必须在 `config/includes.chroot/etc/systemd/system/multi-user.target.wants/`（或 `sysinit.target.wants/`、`timers.target.wants/`、`local-fs.target.wants/`）下创建指向 `/etc/systemd/system/<unit>` 的符号链接；按需由用户开关的单元（如 `sing-box.service`、`mirage-rs.service`、`wg-quick@*.service`）**不要**放静态软链，统一交由 `appliance-reconcile-autostart.sh` 根据 `/etc/appliance/autostart.json` 动态拉起。
2. **禁止依赖已废弃单元**：不要在 `[Unit]` 中引用 `systemd-udev-settle.service`；需要等待慢速块设备时采用有限次 `blkid` 循环配合 `udevadm trigger`。
3. **Initramfs BusyBox POSIX 铁律**：`etc/initramfs-tools/scripts/init-bottom/appliance-hydrate` 与 `hooks/appliance-hydrate-deps` 运行在 `initramfs` 的 BusyBox `/bin/sh` 环境：
   * Shebang 必须为 `#!/bin/sh`，严禁使用 Bash 专属语法（如 `[[ ... ]]`、数组、`pipefail`、`${var:0:5}`），修改后必须通过 **`sh -n`**（Dash/POSIX）语法检查；
   * BusyBox `tar` **不支持** GNU 专属参数（如 `-p`、`--exclude`），且新调用的任何外部命令必须确认已在 `hooks/appliance-hydrate-deps` 的 `copy_exec` 列表中显式打入 `initrd.img`。
4. **文件权限与纯 LF 换行符**：所有可执行脚本（`usr/local/sbin/*`、`config/hooks/live/*.hook.chroot`、`initramfs-tools/*`）必须执行 `chmod 0755`，且**严禁包含 `\r\n` (CRLF)**（Linux 内核执行 `#!/usr/bin/env python3\r\n` 会直接报 `No such file or directory` 致命错误！）。

### 5.4 Playbook D：本地快速迭代与统一固件发布流程

1. **全量标准构建（首次或包列表/DKMS/内核变更时）**：
   ```bash
   # 默认使用清华 TUNA 源；可通过 DEBIAN_MIRROR_HOST=mirrors.ustc.edu.cn 覆盖
   # 涉及内核/DKMS/包列表变更时必须 --purge，防止脏缓存与旧阶段标记导致双内核 DKMS 失败（见 5.4.1）
   sudo lb clean --purge
   sudo lb config
   sudo lb build
   ```
2. **增量快速重建 SquashFS（仅修改 `config/includes.chroot/` 下 Python/JS/Shell/Unit 文件且已有完整 `chroot/` 时）**：
   * 先在工作区完成修改并通过全部单元测试与静态门禁（确保 `config/includes.chroot/` 内零 `.pyc`、纯 LF）。
   * 将增量文件同步至 `chroot/`（注意保持可执行位与软链），按 `config/rootfs/excludes` 排除重复内核、`__pycache__` 及 `var/cache/apt/archives/*.deb` 后使用 `mksquashfs`（`-comp xz`）重建 `binary/live/filesystem.squashfs`，并同步更新 `chroot/etc/appliance/build-info.json`。
   * 校验产物新旧一致性：`find config/includes.chroot -type f -newer binary/live/filesystem.squashfs | wc -l` 必须为 `0`，且 `filesystem.squashfs <= 320 MB`。
3. **打包统一单包 GPT A/B 固件（默认 Fail-Closed Ed25519 签名）**：
   ```bash
   # 更新版本号单一数据源（发布新版本唯一需要手改之处；UI/UA/脚本注释经 appinfo.py 与 /api 注入自动跟随，门禁 5b 防硬编码回潮）
   echo "v4.7.7" > config/includes.chroot/etc/appliance/version

   # 首次初始化 Ed25519 签名密钥对（私钥写仓库外 /root/.config/debian-kvm-live/ota-signing.key，公钥写只读层）
   sudo bash tools/ota-keygen.sh

   # 正式签名构建（默认强制要求有效 OTA_SIGNING_KEY，并交叉验签镜像内置公钥）
   sudo OTA_SIGNING_KEY=/root/.config/debian-kvm-live/ota-signing.key bash tools/build-disk-image.sh

   # 仅限本地临时测试（严禁用于正式发布）
   sudo ALLOW_UNSIGNED_BUILD=1 bash tools/build-disk-image.sh
   ```
4. **离线流式 OTA 自检（发版必做）**：使用 `ota_mgr.extract_slot_a_from_unified_stream()` 对刚生成的 `debian-kvm-<ver>-amd64.img.gz` 执行一次完整流式解包校验，确认 GPT/FAT32 解析、`manifest.sha256`、`layout_version` 及签名状态全部返回 `ok`。

#### 5.4.1 已知构建陷阱与恢复手册（v4.7.6 双内核 DKMS 事故复盘）

> 2026-12-10 全量重建时 `lb build` 在 `0200-dkms-initramfs.hook.chroot` 阶段失败：`Your kernel headers for kernel 6.12.118+deb13-amd64 cannot be found`。根因与预防/恢复措施如下，后续必须遵守。

* **根因**：`cache/packages.chroot/` 跨多次构建累积了 6.12.113/118/121 三个内核版本。live-build 复用缓存安装时，`linux-image-amd64` 元包在不同构建间漂移，导致 `chroot/lib/modules/` 下同时残留 6.12.118 与 6.12.121 两个内核目录；但 `linux-headers-amd64` 只安装了最新 121 的 headers。DKMS 钩子遍历**所有** `/lib/modules/*` 并对每个内核 `dkms autoinstall`，遇到无 headers 的 118 即报错退出（`set -euo pipefail`）。
* **预防（已落地）**：
  * `0200-dkms-initramfs.hook.chroot` 已加固：遍历 `/lib/modules/*` 时先检查 `/lib/modules/<kver>/build` 或 `/usr/src/linux-headers-<kver>` 是否存在，**无匹配 headers 的陈旧内核目录直接 `rm -rf` 并跳过**，不再对其执行 DKMS；
  * 任何涉及包列表/DKMS/内核变更的构建，**必须先 `sudo lb clean --purge`**（清空 `chroot/`、`binary/` 与 `.build/` 阶段标记），杜绝脏缓存与旧阶段标记混用；
  * 严禁在不清理的情况下直接 `lb build`：`.build/` 下的 `bootstrap`/`chroot_*`/`binary_*` 标记会让 live-build 跳过应重跑的阶段，造成「构建成功但产物未更新」的假象（本次首跑即因此跳过了 chroot 安装，chroot 内仍是旧源码）。
* **恢复（本次实际采用）**：
  1. 清理过期内核缓存：`rm -f cache/packages.chroot/linux-{image,headers,kbuild,libc-dev}*6.12.113* cache/packages.chroot/linux-*6.12.118*`（仅保留目标 6.12.121）；
  2. 彻底重置：`rm -rf chroot && rm -f .build/bootstrap* .build/chroot_* .build/binary_*`；
  3. 清理 `binary/live/` 残留的旧内核文件（`vmlinuz-6.12.118*`、`initrd.img-6.12.118*`），确保 `build-disk-image.sh` 仅打包单一内核；
  4. `lb build` 全量重建后校验：`ls chroot/lib/modules/` 必须**只含一个**内核目录，`binary/live/vmlinuz` 与 `initrd.img` 的 inode 必须与目标内核文件相同（`stat -c '%i'`）。
* **构建后强制校验（新增门禁建议）**：发版前执行 `find binary/live -name 'vmlinuz-*' | wc -l` 与 `ls chroot/lib/modules/ | wc -l`，两者均应为 `1`；若 `> 1` 说明缓存污染，回到上述恢复流程。

#### 5.4.2 已知构建陷阱：增量 `lb build` 静默跳过重建（2026-12-12 热部署实测复盘）

> 2026-12-12 修复 `app.js` 的 TDZ 崩溃后直接重跑 `lb build`（未清理），日志显示 `Build completed successfully` 仅用时 ~2 分钟，但产物完全未更新——已发布的 `v4.7.7` 镜像因此包含了修复前的有缺陷 `app.js`，直到测试机热部署实测暴露。

* **症状**（三者同时出现即可确诊）：
  1. 日志出现 `W: Skipping binary_rootfs, already done`，`binary/live/filesystem.squashfs` mtime 保持不变；
  2. `lb chroot_cache restore` 还原的 `chroot/` **不包含**最新 `config/includes.chroot/` 内容（实测 `chroot/usr/local/share/appliance-web/` 回退到只剩基础目录）；
  3. 构建耗时异常短（正常全量 ~11 分钟，增量假成功仅 ~2 分钟）。
* **根因**：live-build 的 `.build/` 阶段标记与 `chroot_cache`  tar 快照会把「上次构建完成」当作幂等依据；`config/includes.chroot/` 的内容变更**不会**使这些标记失效，于是 `binary_rootfs`（squashfs 打包）被跳过、chroot 被旧快照覆盖——产生「构建成功但产物未更新」的假象（与 5.4.1 中 `.build/` 标记导致跳过 chroot 安装同源，但触发面更广：任何 includes 变更都会中招，不限于包/DKMS/内核）。
* **强制规则**：
  * 凡修改过 `config/includes.chroot/` 下任何文件，**禁止直接增量 `lb build`**；必须 `lb clean`（仅当涉及包列表/DKMS/内核变更时才需要 `--purge`）后全量 `lb build`；
  * 只想快速验证单个文件时，走 5.4 步骤 2 的手动 `mksquashfs` 增量路径（先同步到 `chroot/` 再重建 squashfs），不要依赖 `lb build` 的幂等性；
  * 发版前必须做**产物内容抽检**（不能只看 `Build completed successfully`）：
    ```bash
    # 1) chroot 内源文件 md5 必须与 config/includes.chroot/ 一致
    md5sum chroot/usr/local/share/appliance-web/js/core.js \
           config/includes.chroot/usr/local/share/appliance-web/js/core.js
    # 2) squashfs 内单文件抽取抽检（unsquashfs 属开发工具，不入运行时镜像）
    unsquashfs -d /tmp/sqcheck -f binary/live/filesystem.squashfs \
        usr/local/share/appliance-web/js/core.js && md5sum /tmp/sqcheck/usr/local/share/appliance-web/js/core.js
    # 3) 重新打包后完整跑一遍 tools/verify-release.sh（不带 --pre-build）
    ```
* **关联门禁修正**：live-build 会将产物 mtime 规范化到构建起始秒，而 `lb config` 每次都会重写 `config/{binary,bootstrap,chroot,common,source}` 5 个确定性片段（时间戳必然晚于 squashfs）——`verify-release.sh` 的「Stale build」门禁已排除这 5 个路径，避免每次全新构建后必然误报；若未来新增同类 lb 托管文件，需同步维护该排除列表。
* **教训归档**：任何「构建成功」结论在发版前都必须以**产物内容校验**（md5/unsquashfs 抽检/门禁全绿）为准，日志文本不构成证据。

---

## 6. Git 协同规范、测试门禁与后续演进路线图

### 6.1 分支与提交规范（Conventional Commits）
* **分支命名**：按业务域短名切分特性或修复分支，例如 `feat/ota-ed25519`、`fix/web-session-ttl`、`feat/gateway-bird-schedule`、`docs/collaboration-guide`。
* **提交信息格式**：采用 `<type>(<scope>): <summary>`，其中：
  * `<type>`：`feat` | `fix` | `sec` | `perf` | `refactor` | `test` | `build` | `docs`
  * `<scope>`：`web` | `persist` | `ota` | `network` | `fw-wg` | `gateway` | `vm` | `diag` | `ui` | `build`
* **变更追溯记录**：每次实质性代码、架构或安全/UX 变更在合入前，必须向 `docs/designs/CHANGELOG.md` 顶部按日期倒序追加一条简洁记录（含变更项、原因、关键文件与验证结果）。
* **`.gitignore` 边界**：构建中间产物（`chroot/`、`binary/`、`cache/`、`.build/`、`*.iso`、`*.img`、`*.img.gz`、`build*.log`、`__pycache__/`）严禁提交入 Git 仓库。

### 6.2 合入前必须 100% 通过的 6 项本地门禁（PR Gate Checklist）

任何 PR 或多 Agent 交付在标记 `[done]` 前，必须逐条跑通以下验收命令（`tools/verify-release.sh --pre-build` 会自动跑完单元测试与静态检查，但不含产物新鲜度与体积门禁，门禁 6 也需人工核对）：

```bash
# 门禁 1：全量单元测试（注意：故意不加 -B，同时检验测试自身绝不向 config/ 写入字节码）
python3 -m unittest -v tests/test_v4_appliance.py

# 门禁 2：config/includes.chroot 零字节码污染与 Python 语法全检
test -z "$(find config/includes.chroot -name '*.pyc' -o -name '__pycache__')"
PYTHONDONTWRITEBYTECODE=1 python3 -B -m py_compile \
  config/includes.chroot/usr/local/sbin/appliance-web \
  config/includes.chroot/usr/local/sbin/appliance-safe-rollback \
  config/includes.chroot/usr/local/sbin/appliance-usb-pm \
  config/includes.chroot/usr/local/sbin/appliance-sb-ebpf \
  config/includes.chroot/usr/local/sbin/appliance-ebpf-fw \
  config/includes.chroot/usr/local/sbin/appliance-bird-routes-sync \
  config/includes.chroot/usr/local/sbin/appliance-sub-sync \
  config/includes.chroot/usr/local/sbin/appliance-remote-backup \
  config/includes.chroot/usr/local/lib/appliance-web/*.py \
  tools/discover-appliance.py

# 门禁 3：前端 JS 语法（逐文件检查）、EN/ZH i18n 100% 键对齐与版本字面量门禁
node --check config/includes.chroot/usr/local/share/appliance-web/i18n.js
for f in config/includes.chroot/usr/local/share/appliance-web/js/*.js; do
  node --check "$f"
done
WEB_VER="$(tr -d '[:space:]' < config/includes.chroot/etc/appliance/version)"
! grep -q "${WEB_VER}" config/includes.chroot/usr/local/share/appliance-web/index.html \
  && ! grep -q "${WEB_VER}" config/includes.chroot/usr/local/share/appliance-web/i18n.js \
  && ! grep -q "${WEB_VER}" config/includes.chroot/usr/local/share/appliance-web/js/*.js

# 门禁 4：POSIX sh 与 Bash 脚本语法全检
sh -n config/includes.chroot/etc/initramfs-tools/scripts/init-bottom/appliance-hydrate
sh -n config/includes.chroot/etc/initramfs-tools/hooks/appliance-hydrate-deps
sh -n config/includes.chroot/usr/local/sbin/appliance-proxy-tproxy
sh -n config/includes.chroot/usr/local/sbin/appliance-pty-exec
sh -n auto/config
for s in config/includes.chroot/usr/local/sbin/*.sh \
         config/includes.chroot/usr/local/sbin/appliance-init \
         config/includes.chroot/usr/local/sbin/appliance-ota-confirm \
         config/includes.chroot/usr/local/sbin/commit-vm \
         config/includes.chroot/usr/local/sbin/firstboot \
         config/includes.chroot/usr/local/sbin/save-config \
         config/hooks/live/*.hook.chroot \
         tools/build-disk-image.sh; do
  [ -L "$s" ] && continue
  bash -n "$s"
done

# 门禁 5：纯 Unix LF 换行符检查（排除二进制 .bpf.o，输出必须为空）
python3 -c '
import pathlib, sys
bad = []
for root in ("config/includes.chroot", "config/hooks/live", "tools", "tests", "docs", "auto"):
    p = pathlib.Path(root)
    if not p.exists(): continue
    for f in p.rglob("*"):
        if f.is_symlink() or not f.is_file() or f.suffix in (".o", ".png", ".ico", ".woff2", ".gz"):
            continue
        if b"\r\n" in f.read_bytes():
            bad.append(str(f))
if bad:
    sys.exit("CRLF detected in:\n" + "\n".join(bad))
print("LF gate OK")
'

# 门禁 6：AGENTS.md 安全红线核查
# - 确认未引入任何硬编码密钥/密码/生产 SSH Key
# - 确认未在 hook 中使用 apt-get purge gcc*
# - 确认未直接执行 dd / sgdisk / parted / mkfs 操作宿主机真实物理盘
```

### 6.3 后续演进路线图（Batch 3 规划）

在当前 `v4.7.7` + Batch 1 & 2 完成安全与可靠性收口后，下一阶段（Batch 3）聚焦可维护性解耦与自动化工程效率，规划如下：

1. **前端 `app.js`（~15k 行）按 Tab 模块化拆分**：✅ **已完成（2026-12-20）**：
   * 在保持零前端重型打包器（无需 Webpack/Vite/npm 运行时依赖）的前提下，将单体 `usr/local/share/appliance-web/app.js`（15,083 行）拆分为 9 个经典 `<script src="/static/js/...">` 模块（index.html 按依赖顺序加载，严格兼容 CSP `script-src 'self'`，零内联 `<script>`/`on*=`），并删除单体 `app.js`：`js/core.js`（共享状态、`api()`、i18n/esc 工具、统一 `data-action`/`data-change` 事件委托与 `window.__applianceRegisterAction`、Toast/Alert、`Pollers`、Rollback 横幅、通用模态/抽屉辅助、`SearchSelect`）、`js/tab-overview.js`（总览/认证登录/首启向导/顶栏状态/导航与 Tab 切换编排）、`js/tab-network.js`（统一接口表、网桥/VLAN/物理口抽屉、WireGuard 抽屉与 `.conf` 解析导入）、`js/tab-firewall.js`（防火墙 v2 工作台：Pipeline、Tables/Chains 树、规则表、Sets/Maps/Flowtables、Recipes、nftrace、策略路由、Diff 预览应用）、`js/tab-gateway.js`（透明网关 TPROXY/Mirage eBPF、Telemetry、Batch 3 活动观测、URLTest、订阅/节点/路由规则与规则集、二进制管理、简洁分流、Shadowsocks 共享、Smart Select、BIRD 2 与 RouterOS `.rsc`）、`js/tab-vms.js`（KVM 虚拟机、NIC 管理、PCIe/VFIO 选择器、镜像上传与提交）、`js/tab-diag.js`（conntrack/tcpdump/ss/neighbors 诊断、sysctl 内核调优、ethtool 硬件调优）、`js/tab-system.js`（Web 终端、系统日志与日志策略、本地/远端备份、主动告警、SSH 公钥、USB PM、统一 A/B OTA 与首启 OTA）、`js/bootstrap.js`（全部 Tab 函数定义后的启动入口 `bootCheck()`）；`js/theme-init.js`（M5a）保留在 `<head>` 同步加载。
   * **约定**：跨文件共享的顶层名字只在 `core.js` 先行声明一次，各模块顶层严禁同名 `let`/`const` 重复声明（否则经典脚本全局词法环境直接 `SyntaxError`）；`tests/test_v4_appliance.py` 提供 `read_frontend_js()` 按 index.html 声明顺序拼接读取全部前端 JS，既有静态 UI 回归断言（token 存在性、TDZ 扫描、i18n 接线、data-action 覆盖）整体保持有效；新增 Node `vm` 沙箱冒烟测试按真实顺序执行整条脚本链，重复声明/TDZ/跨模块缺名会以 `SyntaxError`/`ReferenceError`/`TypeError` 立即暴露；`tools/verify-release.sh` 门禁 5 逐文件 `node --check` 全部 `js/*.js`（空目录即 fail），门禁 5b 版本硬编码检查覆盖 `index.html`/`i18n.js`/`js/*.js`。
2. **后端 `gateway_mgr.py`（~3.5k 行）职责解耦**：✅ **已完成（2026-12-10）**：
   * 原 `gateway_mgr.py`（3502 行）已拆分为八个按域模块：`gw_common`（共享锁/子进程/架构探测助手）、`gw_binaries`（GitHub Release 查询、流式下载、SHA-256 校验与 `/v2/bin/` 安装）、`gw_profile`（统一五层网关 Profile 编排与活动防火墙对齐）、`gw_subs`（订阅同步与 `appliance-sub-sync` 定时器）、`gw_telemetry`（连接/节点流量聚合、HTTP/TCPing 测速与节点热切换）、`gw_bird`（BIRD 2 状态、非中国路由补集、定时调度与 RouterOS `.rsc` 脚本）、`gw_proxy`（引擎配置、引擎切换与 GitHub 规则集索引）、`gw_ssshare`（Shadowsocks 共享、公网 IP 探测、TCP 栈指纹与 `appliance_ss_guard` 黑名单）；
   * **约定**：跨模块引用一律使用模块限定晚绑定（`gw_profile.load_gateway_profile(...)` 而非 `from ... import`），使 `mock.patch.object(定义模块, 名称)` 对调用方始终生效；模块间循环依赖仅经裸 `import gw_x` + 调用期属性解析容忍；
   * 调用方（`appliance-web`、`appliance-bird-routes-sync`、`appliance-sub-sync`、`appliance-reconcile-autostart.sh`、测试集）已全部迁移，`gateway_mgr.py` 已删除；`appliance-web` 对外路由契约完全不变。
3. **后端可维护性治理批次**：✅ **已完成（2026-12-10）**：
   * 新增 `applog.py`（仅标准库 `logging` 的统一日志封装，`APPLIANCE_LOG_LEVEL` 环境变量可调级别）；清理 9 处包裹写操作/配置变更的高危静默 `except Exception: pass`（改为 `log.warning` 可观测）；
   * `singbox_codec.py`（2129 行）拆分为 `sb_{common,profile,compile,nodes}` 四模块；`wg_fw_mgr.py`（2704 行）拆分为 `wg_{common,core}` + `fw_{rollback,rules,nft,routing}` 六模块；`persistence_mgr.py`（2125 行）拆分为核心 + `pm_{backup_stream,boot,usb_pm}`；`appliance-web` 脚本（~2900 行）拆出 `web_{common,auth,sshkeys,system}` 四模块（脚本本体降至 ~2300 行，路由契约不变，`from web_x import ...` 保持测试 `patch.object(appliance_web_mod, X)` 可用）；
   * 拆分后全树 `pyflakes` 零告警；`tools/verify-release.sh` 新增门禁 5c（pyflakes 静态检查，未安装 `python3-pyflakes` 时跳过并提示）；
   * **约定**：与 `gw_*` 相同，跨模块引用一律模块限定晚绑定；f-string 内的跨模块名称同样必须限定（Python 3.11 tokenize 盲区，已由全树扫描验证）。
4. **自动化 CI 流水线（GitHub Actions / Gitea Actions）**：
   * 每次 Push / PR 自动运行 6.2 节全部 6 项静态与单元测试门禁（218+ 单测、`node --check`、`sh -n`/`bash -n`、LF 检查、i18n 对齐）；
   * Release Tag 触发容器化/特权 Runner 自动执行 `lb build` + `tools/build-disk-image.sh`（注入 CI Secrets 中的 `OTA_SIGNING_KEY`），自动验证 SquashFS 体积门禁（`<= 320 MB`）与流式 OTA 自检，产出带 `.sha256` 与 Ed25519 签名的统一 `.img.gz` 固件制品。
5. **IPv6 透明代理与防泄漏策略开关**：
   * 在现有 `inet` 双栈防火墙基础上，提供显式「局域网 IPv6 防直出泄漏开关」（一键阻断转发面非期望 IPv6 直连或下发 RouterOS IPv6 协同脚本），并按需扩展 `appliance-proxy-tproxy`（`ip -6 rule` + `nftables` IPv6 TPROXY）与 `sb_tproxy.bpf.c`（`ETH_P_IPV6` + 128-bit LPM Trie）以支持原生双栈透明网关。
