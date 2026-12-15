# 任务指令：Debian Live (Trixie) KVM 虚拟化宿主机工程（v4.7 架构基准）

你现在作为资深 Linux 系统工程师与 `live-build` 自动化构建专家，维护 **Debian 13 (Trixie) Live KVM 虚拟化宿主机 + 透明网关旁路由（v4.7 Slim Manifest-Persistence & Unified A/B OTA Appliance）** 项目。请严格遵循以下规范开展工作。

---

## 一、v4.7 核心架构与设计基准（必须遵守）

本项目打造类似 OpenWrt/Alpine LBU 存储模型的只读防磨损 KVM 宿主机与透明网关旁路由（完整架构规格见 `docs/designs/v4-slim-manifest-gateway.md`），分四层：

### 1. 底层精简只读层（无状态 SquashFS & 中国源）

- **构建**：`live-build` 参数 `--apt-recommends false --apt-indices false --firmware-chroot false --firmware-binary false --chroot-squashfs-compression-type xz`，产出无状态 `/live/filesystem.squashfs`；通过 `config/rootfs/excludes` 排除重复内核/initrd，SquashFS 目标 `<= 320 MB`。
- **APT 源**：默认清华 TUNA（`mirrors.tuna.tsinghua.edu.cn`，可用 `DEBIAN_MIRROR_HOST` 覆盖），由 `auto/config`、`config/bootstrap`、`0090-china-apt-mirror.hook.chroot` 统一配置。
- **内核引导参数**：`boot=live components toram rootdelay=5 intel_iommu=on amd_iommu=on iommu=pt live-config.nocomponents=hostname,openssh-server quiet`。
  - 严禁重新加入 `live-boot` 的 `persistence` 参数（全量加载进内存并释放 U 盘）。
  - 首启保留 `user` 自动登录引导初始化；初始化后由 `/etc/live/config.conf.d/99-appliance-noautologin.conf` 持久化关闭自动登录，并用 `/var/lib/live/config/` 印记防止 `live-config` 重建 `user`/`live` 账户。
- **禁止固化**：SquashFS 内严禁固化 SSH Host Key 或 `/etc/machine-id`（首启生成并随 Tier 1 持久化）。
- **版本号单一数据源**：`/etc/appliance/version`（当前 `v4.7.7`），由 `appliance-web`、UDP 发现、OTA 元信息与 Web UI 统一读取。
- **统一单包磁盘镜像 & A/B 在线升级（OTA）**：
  - `tools/build-disk-image.sh` 产出唯一固件包 `debian-kvm-v4.7.7-amd64.img.gz`。
  - GPT 分区：`P1 1M EF02 BIOS Boot` + `P2 2048M FAT32 LABEL=APPLIANCE` + `P3 64M ext4 LABEL=persistence`。
  - 同一文件同时用于：全新刷盘（UEFI + Legacy BIOS 统一 GRUB2 引导，首启 `appliance-grow-persistence.service` 幂等扩满 P3）；Web UI「备份与系统 -> 系统升级 (OTA)」流式提取 `/slots/a/*` 写入备用槽（峰值内存 < 8 MiB，GRUB `grubenv` Try-Once 试启动 + `appliance-ota-confirm.service` 自动转正 + 硬件看门狗故障回滚）。

### 2. 三层清单持久化机制（运行时 U 盘完全卸载）

- **Tier 1（`/v2/state.tar.gz` + `.sha256` + `.prev` + `/v2/history/`）**：
  - 托管于 `/etc/appliance/persist.manifest`；`initramfs` `init-bottom/appliance-hydrate`（支持慢 U 盘 20 次重试）校验解压至内存并立即 `umount` U 盘。
  - 运行时通过 `save-config`（含 `--force`）或 Web 面板，经硬链接 `.prev` 原子替换 + 目录 `fsync` 写入。
  - 自带降级启动防覆写保护与最近 8 份本地历史快照（`/v2/history/`）回滚。
  - 支持 WebDAV / Cloudflare R2 (S3 SigV4) / 自定义 HTTP 远程备份。
- **Tier 2（`/v2/cache.tar.gz` + `.sha256`）**：可再生规则与订阅缓存（`sing-box` 规则集、BIRD `nchnroutes.conf` 等），确定性 `mtime=0` 打包；`appliance-cache-sync.timer`（每周一次）比对 SHA-256，无变更零写入。
- **Tier 3（`/v2/images/` & `/v2/bin/`）**：
  - RouterOS CHR 等 VM 镜像开机校验（主镜像损坏自动回退 `.prev`）并预加载至 512M tmpfs `/run/vm/`（`cache='writeback'`）。
  - 手动修改后经 `systemd-run` 脱离进程执行 `commit-vm`（支持运行/暂停状态先 resume 再 ACPI 关机，原子更新 `.prev` + `.sha256`）。
  - `sing-box` 与 `mirage-rs` 二进制通过 `/v2/bin/` 持久化。
- **出厂重置**：`firstboot` 在 U 盘写入 `/v2/.factory-reset`（保留 `/v2/images/`），由 `init-bottom/appliance-hydrate` 在启动早期清理 `state.tar.gz*` 与 `cache.tar.gz*`。
- **USB 启动盘空闲挂起（U3 节能）**：
  - 由 `persistence_mgr`（`/etc/appliance/usb-pm.json`，纳入 Tier 1）与 `appliance-usb-pm.service` 实现三层联动：块设备 `events_poll_msecs=0` + SCSI `power/control=auto` + USB `power/control=auto`。
  - Web 面板「备份与系统」提供兼容性自测（进入 U3 休眠 -> 唤醒只读挂载校验 -> 检测内核 `dmesg` 无报错 -> 二次休眠），须按当前 U 盘 `vid:pid:serial` 验证通过后才允许开启。
  - 自测不通过时自动回退 `power/control=on`、标记不可用并提示用户重启复位 USB 控制器。

### 3. 多平台硬件、驱动与网络/网关模型

- **平台与介质**：通用支持 Intel 与 AMD x86_64（不再绑定单一 N3340 测试平台），全面支持 USB、SATA/AHCI、NVMe 与 eMMC（`mmc_block`/`sdhci_*`）存储介质引导与持久化。
- **硬件看门狗与温度**：看门狗由 udev 按主板 PCI modalias 自动加载（Intel `iTCO_wdt` / AMD `sp5100_tco`，配合 `RuntimeWatchdogSec=30s`），不硬编码单一厂商模块；温度采样兼容 Intel `coretemp`/`x86_pkg_temp` 与 AMD `k10temp`/`zenpower`。
- **屏蔽 `r8169`**：构建期编译 `r8168-dkms` + `r8125-dkms`（设置 `options r8125 aspm=0`），暂存 `.ko*` 后精准卸载编译器包（严禁 `apt purge gcc*` 误删 `gcc-14-base`），并裁剪无线/蓝牙固件（保留 `rtl_nic`）；`initramfs` 保持 `MODULES=most` + `COMPRESS=zstd`。
- **单一数据源网络模型（`network.json` `schema_version: 2`）**：
  - 按 PCI BDF 互斥分配每块网卡角色：`macvtap-wan`、`vfio-passthrough`、`bridge-member`、`host-direct`、`unassigned`。
  - VFIO 严格硬拒绝与活动管理 NIC、USB（`0x0c03`）或存储控制器（`0x01`）同 IOMMU 组的设备。
  - 空盘首启（无 `network.json`）时各物理有线网口保持二层隔离，独立运行 `DHCPv4` + mDNS（`debian-kvm.local`）+ LLMNR；由零轮询开销的 Netlink 事件守护 `appliance-fallback-ip.service`（`ip monitor link address`）监听热插拔，一旦有网口 `CARRIER UP` 自动将 `10.254.1.2/24` 绑定到优先无 DHCP 的 `UP` 网口（拔线自动跟随）；保存 `network.json` 后自动停止守护并清理临时回退 IP。
- **透明网关 & BIRD 2 控制面**：
  - 透明引擎：`sing-box`（nftables TPROXY，独立策略路由 `table 200`）、`sing-box-ebpf`（内核 TC BPF）、`mirage-rs`，以及 Shadowsocks 共享入口（自动注入 `table inet appliance_fw` 并保留 `appliance_ss_guard`）。
  - BIRD 2 经 `br-transit`（`10.254.0.1/30` <-> `10.254.0.2/30`）与 RouterOS CHR 建立 eBGP；默认将非中国路由以 `route <cidr> via <br-lan_ip>;` 宣告（fail-open，`disabled;` 默认关闭，由代理引擎健康状态联动启停）。
  - 纯内存定时器驱动 BIRD 路由与代理订阅定时更新。
- **默认拒绝防火墙 & 面板安全**：
  - `/etc/nftables.conf` 与防火墙模块（`fw_rules`/`fw_nft`）默认 `input` 策略 `policy drop`；放行：回环、已建立连接、ICMP/ICMPv6、DHCP 客户端、`br-transit` BGP/179、仅限 RFC1918/链路本地的 SSH/WebUI 22/8080、mDNS/LLMNR/发现 5353/5355/18899。
  - 首启无显示器友好设计：不强制本机 TTY1 PIN，由 RFC1918 局域网边界保护；支持直接初始化含可选 SSH 公钥、导入备份跳过密码设置并自动重启生效、或首启直接导入最新系统固件 OTA。
  - Web 面板「备份与系统」与首启界面均支持上传/粘贴/管理 root SSH 公钥（RFC 4253 + `ssh-keygen` 校验与仅公钥模式防锁死）。
  - 备份导出支持询问并流式一并打包虚拟机镜像（导入时自动流式分离配置至 `/v2/state.tar.gz` 并将镜像恢复至 `/v2/images/`）。
  - `appliance-web` 限制最大并发连接数（32）、`MemoryMax=192M`、`PrivateTmp=yes`、跨源 `Origin` 校验、流式二进制上传与 `gzip`/`ETag` 静态加速。
- **日志**：`systemd-journald` 强制 `Storage=volatile`（`RuntimeMaxUse=24M`）。

### 4. 无人值守启动

- UEFI（GRUB）与 Legacy BIOS（ISOLINUX）引导菜单必须保持 **3 秒超时自动启动默认项**（`set timeout=3` / `timeout 30`）。

---

## 二、Web UI 设计原则

- **以布局自解释，避免冗余次级标签与描述**（`Avoid unnecessary secondary labels and descriptions. Let the layout do the explaining.`）：面板与首启界面的语义优先由视觉层级、间距、分组与控件状态形态传达，而非叠加次级标签或重复说明文字；能用布局说清的，不再追加文字。
- 落地时保持与既有 Doona Rosé Pine 令牌体系一致，且 EN/ZH 文案键 100% 对称。

---

## 三、绝对禁止的操作（安全红线）

1. **严禁自动执行高危磁盘写操作**：涉及 `dd`、`sgdisk`、`parted`、`mkfs` 的命令，只能先做只读探测并生成命令由用户确认设备号（`/dev/sdX`）后执行，绝不擅自运行。
2. **严禁硬编码敏感密钥**：不得将真实的 WireGuard 私钥、root 密码、代理节点订阅/密钥、远端备份凭证或生产 SSH Host Key 写入 `config/includes.chroot/`（只读 SquashFS 层）。
3. **严禁直接删除运行中的 OverlayFS 增量层**：恢复出厂必须通过写入 `/v2/.factory-reset` 标记并在 `initramfs` 阶段清理。
4. **严禁在 chroot 钩子中使用通配符 `apt-get purge gcc*`**：必须仅卸载显式编译工具链包，保留 `gcc-14-base`。
5. **严禁在 `config/includes.chroot/` 中遗留 `__pycache__` 或 `.pyc` 缓存文件**：语法校验时必须使用临时输出路径或在完成后清理。

---

## 四、变更追溯规范

- 每次完成实质性代码、架构、安全或 UI/UX 变更后，必须在 `docs/designs/CHANGELOG.md` 顶部按日期倒序追加一条简洁记录（包含：**原因**、**变更**、**关键文件**、**验证**），便于后续追溯定位。
