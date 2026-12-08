# Debian KVM Live Appliance (`v4.7.6`)

**全内存驻留（RAM-Resident）的 Debian 13 (Trixie) Live KVM 虚拟化宿主机 + 透明网关旁路由固件**

`debian-kvm-live` 将精简无状态 SquashFS（`toram`）、显式三层清单持久化（运行时引导盘零挂载）、统一单包 GPT A/B 双槽在线升级（OTA）、KVM 虚拟化（MikroTik RouterOS CHR 主路由）以及可热切换的高性能透明网关控制面（BIRD 2 eBGP + `sing-box` / `sing-box-ebpf` / `mirage-rs`）整合进单一固件镜像（`debian-kvm-v4.7.6-amd64.img.gz`，约 270 MB）。

---

## 一、 项目简介与核心特性

### 1. 全内存驻留与零磨损运行（RAM-Resident & Zero Runtime Mount）
- 基于 Debian 13 (Trixie) `live-build` 构建极简只读 `/live/filesystem.squashfs`（`xz` 压缩，体积 `<= 320 MB`），默认构建与运行时 APT 源均配置为清华 TUNA（支持 `DEBIAN_MIRROR_HOST` 覆盖）。
- 内核以 `boot=live components toram` 启动，开机将系统全量载入内存并**彻底卸载引导介质**，不使用全盘 OverlayFS `persistence`，从根源消除 U 盘 / eMMC 日常读写磨损与断电文件系统损坏。
- `systemd-journald` 强制 `Storage=volatile`（`RuntimeMaxUse=24M`），所有定时同步任务均采用纯内存 `systemd` Timer。

### 2. 三层清单持久化与多端备份（Three-Tier Manifest Persistence）
引导介质上的 `LABEL=persistence`（`ext4`）仅在开机水合、手动保存、虚拟机落盘或低频缓存同步时短暂挂载：
- **Tier 1 — 黄金配置（`/v2/state.tar.gz` + `.sha256` + `.prev`）**：由 `/etc/appliance/persist.manifest` 显式托管系统与业务配置，在 `initramfs` `init-bottom/appliance-hydrate`（含慢速介质 20 次重试）校验 SHA-256 解压还原后立即 `umount`。运行时通过 `save-config` 或 Web 面板经硬链接 `.prev` 原子替换 + 目录 `fsync` 落盘，内置降级启动防覆写保护、最近 **8 份本地历史快照**（`/v2/history/`）一键回滚，以及零外部依赖的 **WebDAV / Cloudflare R2 (S3 SigV4) / 自定义 HTTP** 远端自动备份与恢复。支持流式导出/导入含虚拟机磁盘镜像的完整备份包。
- **Tier 2 — 确定性可再生缓存（`/v2/cache.tar.gz` + `.sha256`）**：托管 `sing-box` 规则集与 BIRD `nchnroutes.conf` 等缓存，固定 `mtime=0` 确定性打包，由 `appliance-cache-sync.timer` 每周比对哈希，无变更零写入。
- **Tier 3 — 虚拟机镜像与二进制（`/v2/images/` & `/v2/bin/`）**：开机校验 VM 镜像（主镜像损坏自动回退 `.prev`）并预加载至 `512M` 专用内存盘 `/run/vm/`（`cache='writeback'`）；修改 VM 后通过 `systemd-run` 脱离式瞬态单元执行 `commit-vm`（自动唤醒 `paused` 状态并发送 ACPI 优雅关机，原子轮转 `.prev` + `.sha256`，不受 `appliance-web` 重启影响）；代理核心二进制持久化于 `/v2/bin/`。
- **安全恢复出厂**：`firstboot` 写入 `/v2/.factory-reset` 标记（默认保留 `/v2/images/`），在下次启动 `initramfs` 阶段安全清理配置与缓存。

### 3. 统一单包 GPT 固件与 A/B 双槽在线 OTA
- `tools/build-disk-image.sh` 产出**唯一固件文件** `debian-kvm-v4.7.6-amd64.img.gz`（含 `.sha256`），同时适用于**裸机全新刷盘**与 **Web UI 在线 A/B 系统升级（OTA）**。
- **GPT 分区布局（UEFI + Legacy BIOS 双引导）**：
  - `P1`（`1 MiB`, `EF02` BIOS Boot）+ `P2`（`2048 MiB`, `EF00` FAT32 `LABEL=APPLIANCE`，承载 GRUB2、`/slots/a`、`/slots/b` 与 `grubenv`）+ `P3`（初始 `64 MiB`, `8300` ext4 `LABEL=persistence`，首启由 `appliance-grow-persistence.service` 幂等自动扩满剩余磁盘空间）。
- **流式零暂存 OTA 与防变砖回滚**：支持上传 `.img` / `.img.gz` / `.img.xz` / `.img.zst` 或通过 URL 拉取（内置 SSRF 地址拦截与分块解压上限保护），以 `< 8 MiB` 峰值内存直接流式解析 GPT + FAT32 提取 `/slots/a/*` 写入备用槽；强制校验 `layout_version` 门禁、`manifest.sha256` 完整性及**可选 Ed25519 分离签名**（`/etc/appliance/ota-pubkey.pem` + `manifest.sha256.sig`）；结合 GRUB `grubenv` Try-Once 试启动、`appliance-ota-confirm.service` 健康转正与硬件看门狗（`RuntimeWatchdogSec=30s`）实现启动失败自动回滚黄金槽位。

### 4. 透明网关、BIRD 2 eBGP 与多代理引擎
- **KVM 主路由 + 宿主机旁路网关架构**：宿主机通过裁剪版 Headless `libvirt` + `qemu-system-x86_64` 运行 RouterOS CHR（默认 `macvtap` 直通 WAN），宿主机与 CHR 之间通过固定内网桥 `br-transit`（`10.254.0.1/30 <-> 10.254.0.2/30`）建立 **BIRD 2 eBGP**（`AS 65001 <-> AS 65002`）控制面，动态计算并宣告精简非中国 IPv4 路由（`nchnroutes.conf`，默认下一跳指向 `br-lan` 透明网关 IP，支持对称 `br-transit` 模式并内置 RouterOS `.rsc` 脚本生成器），代理异常时自动撤销 BGP 宣告实现 **Fail-Open** 旁路兜底。
- **三种互斥透明代理引擎一键热切换**：
  1. **`sing-box`（nftables TPROXY）**：适配 `sing-box 1.14+`，使用独立 `table inet appliance_proxy` 与策略路由 `table 200`，支持本机流量代理开关。
  2. **`sing-box-ebpf`（原生内核 TC eBPF）**：构建期编译 `src/ebpf/sb_tproxy.bpf.c`（`TC ingress` + `bpf_sk_assign` + LPM Trie，严格挂载于 `br-lan`），可选开启 `appliance-ebpf-fw` 裁剪连接跟踪开销。
  3. **`mirage-rs`（Rust eBPF）**：独立配置存储（`/etc/appliance/proxy/mirage-rs/profile.json`）与专属节点/订阅/规则管理面板。
- **跨引擎 Shadowsocks 共享与内核黑名单防护**：持久化于 `/etc/appliance/proxy/ss-share.json`，自动注入当前代理引擎并在 `table inet appliance_fw` 动态放行端口，配合 `table inet appliance_ss_guard`（`priority -5`）实现内核级 IP 黑名单封禁与 `ss -tin` TCP 指纹观测。
- **WireGuard 远程管理客户端**：独立 `wg0`（`FwMark = 0xca6c`）轻量化异地运维接入。

### 5. 多平台硬件兼容与 USB 引导盘 U3 节能
- **跨平台支持**：通用兼容 **Intel 与 AMD x86_64** 处理器（udev 按主板 PCI modalias 自动匹配 `iTCO_wdt` / `sp5100_tco` 硬件看门狗，传感器兼容 `coretemp` / `k10temp` / `zenpower`），支持 **USB、SATA/AHCI、NVMe 与 eMMC（`mmc_block`/`sdhci_*`）** 介质引导。
- **有线网卡驱动开箱即用**：屏蔽内核 `r8169`，构建期预编译集成 `r8168-dkms`（1 GbE）与 `r8125-dkms`（2.5 GbE，默认 `aspm=0`）并彻底剥离编译工具链，同时完整支持 Intel / VirtIO 主线网卡。
- **单一数据源网络分配（`network.json` v2）**：按 PCI BDF 互斥分配网口角色（`macvtap-wan`、`vfio-passthrough`、`bridge-member`、`host-direct`、`unassigned`）；VFIO 直通硬性拒绝与活动管理口、USB 控制器（`0x0c03`）或存储控制器（`0x01`）同处一个 IOMMU 组的设备。
- **USB 引导盘 U3 空闲自动挂起**：通过 `appliance-usb-pm.service` 实现块设备轮询抑制（`events_poll_msecs=0`）、SCSI 与 USB 三层电源联动；Web 面板提供按当前 U 盘 `vid:pid:serial` 绑定的**零写入兼容性自检**（休眠 → 只读挂载校验 → `dmesg` 错误扫描 → 二次休眠），自检通过方可启用，失败自动回退 `power/control=on` 并防锁死。

### 6. 纵深安全与工程可靠性加固
- **默认拒绝防火墙与预初始化收口**：`table inet appliance_fw` 默认 `input policy drop`，仅向 RFC1918 / 链路本地局域网开放 SSH `22`、Web `8080` 及发现端口 `5353/5355/18899`，仅在 `br-transit` 放行 BGP `179`。未初始化阶段 SSH 强制 `PermitRootLogin no`、`PasswordAuthentication no`、`AllowUsers root`，Web 终端与受控管理 API 严格返回 `403`，首启初始化后持久化关闭控制台自动登录并写入 `live-config` 印记防止重建默认 `user`/`live` 账户。
- **Web 控制面防护与可选 TLS**：内置严格 `Content-Security-Policy`、跨源 `Origin` 校验（拦截 `Origin: null` 与跨站请求，防御 WebSocket CSWSH）、登录失败指数退避限流、会话双超时（4 小时滑动 / 24 小时绝对过期，改密自动吊销其余会话）、连接数并发隔离（32 HTTP 槽 + 8 WebSocket 槽、`MemoryMax=192M`），并支持通过 `--tls-port` 启用自签名 HTTPS（自动附加 `Secure` Cookie 属性）。
- **外部进程安全模式回滚与隔离终端**：网络与防火墙变更由外部 `systemd-run` 瞬态定时器（`appliance-safe-rollback` + `/run/appliance-web/rollback-*.json`）兜底，即使面板断联或重启仍可在超时未确认时自动回滚；Web PTY 终端通过 `systemd-run --scope` + `appliance-pty-exec` 独立隔离运行（无多线程 `preexec_fn` 风险）。

### 系统架构拓扑

```mermaid
flowchart TB
    WAN["ISP / WAN"] === NIC_WAN["物理 WAN 口 (r8168 / r8125 / Intel)<br/>macvtap passthrough 或 VFIO"]
    LAN["LAN 终端设备"] === NIC_LAN["物理 LAN 口"]

    subgraph HOST["Debian 13 (Trixie) Live 宿主机 (toram 全内存运行 / 引导盘运行时零挂载)"]
        NIC_WAN --> CHR["KVM 虚拟机: RouterOS CHR (/run/vm/*.img)<br/>主路由 WAN 出口 / LAN DHCP / eBGP AS 65001"]
        NIC_LAN --- BRLAN["br-lan (透明网关 IP)"]
        CHR <==>|"virtio-net (LAN)"| BRLAN
        CHR <==>|"br-transit 10.254.0.1/30 <-> 10.254.0.2/30"| BIRD["BIRD 2 (AS 65002)<br/>nchnroutes.conf 动态路由 & Fail-Open"]
        BRLAN --> PROXY["互斥透明代理引擎 (三选一)<br/>1. sing-box (nftables TPROXY table 200)<br/>2. sing-box-ebpf (TC ingress sb_tproxy.bpf.o)<br/>3. mirage-rs (Rust eBPF)<br/>+ 跨引擎 Shadowsocks 共享 (appliance_ss_guard)"]
        BIRD -.->|"健康联动启停"| PROXY
        MGMT["控制与安全平面<br/>nftables 默认拒绝防火墙 | WireGuard 客户端 (wg0)<br/>appliance-web (:8080 / 可选 --tls-port / PTY WS / UDP :18899)"]
    end

    HOST -.->|"仅开机水合 / save-config / commit-vm / 每周缓存同步时短暂挂载"| DISK["引导介质 (USB / SATA / NVMe / eMMC)<br/>P2: APPLIANCE (GRUB2 A/B 双槽 + grubenv)<br/>P3: persistence (/v2/state.tar.gz, history/, cache.tar.gz, images/, bin/)"]
    DISK -.->|"可选定时 / 手动同步"| REMOTE["远端备份: WebDAV / Cloudflare R2 (S3) / Custom HTTP"]
```

---

## 二、 硬件要求与能力边界

| 维度 | 规格要求 / 当前能力边界 |
| :--- | :--- |
| **处理器架构** | `x86_64`（Intel / AMD 64 位处理器），需在 BIOS 中开启虚拟化（Intel VT-x / AMD-V）；如需 PCIe 网卡 VFIO 直通需开启 VT-d / AMD-Vi |
| **内存容量** | **建议 `>= 4 GB` RAM**（全内存 `toram` 驻留 + `/run/vm/` `512M` 虚拟机内存盘 + 代理引擎，4 GB 机型稳态占用约 `1.2 ~ 1.7 GiB`） |
| **存储与引导介质** | 容量 `>= 4 GB`（推荐 `8 GB+`）的 **USB 闪存盘、SATA/AHCI SSD、NVMe SSD 或板载 eMMC**；支持 **UEFI 与 Legacy BIOS** 双模引导 |
| **Secure Boot** | **必须在主板 BIOS/UEFI 中关闭 Secure Boot**（包含自编译 `r8168`/`r8125` DKMS 驱动模块与自定义 GRUB2 A/B 引导链，未签发微软 UEFI Shim 签名） |
| **有线网络** | 建议 `>= 2` 个有线网口（单臂旁路由模式 `1` 个网口亦可运行）；内置 Realtek `r8168` / `r8125` 及主流 Intel / VirtIO 有线驱动，**不含 Wi-Fi / 蓝牙无线驱动与固件** |
| **透明代理协议栈** | 透明网关与 BIRD 2 eBGP 分流当前**覆盖 IPv4 流量**（`nchnroutes.conf` 非中国 IPv4 前缀 + FakeIP）；宿主机防火墙与 SS 黑名单同时支持 IPv4/IPv6 防护 |
| **Web 管理平面传输** | 默认在局域网（RFC1918 / Link-Local）监听 HTTP `8080` 端口；支持为 `appliance-web` 配置 `--tls-port <port>` 开启自动自签证书 HTTPS（含 `Secure` 会话 Cookie），公网异地运维建议通过内置 WireGuard 隧道访问 |

---

## 三、 快速上手

### 1. 固件刷写（全新安装）

> **高危操作提示**：`dd` 会直接覆盖目标磁盘全部数据！执行写盘前**必须**先通过只读命令确认目标磁盘设备号（例如 `/dev/sdX` 或 `/dev/nvme0n1`），切勿误写宿主机系统盘。Windows / macOS 用户也可直接使用 Rufus 或 BalenaEtcher 刷入 `debian-kvm-v4.7.6-amd64.img.gz`。

```bash
# 1. 校验固件 SHA-256 完整性
sha256sum -c debian-kvm-v4.7.6-amd64.img.gz.sha256

# 2. 只读探测：插入目标 U 盘/磁盘前后对比型号、容量与挂载点，确认真实设备号
lsblk -d -o NAME,MODEL,SIZE,TRAN,RM,RO

# 3. 确认目标设备无误且所有分区已卸载后，将 /dev/sdX 替换为实际目标整盘设备号再执行刷写：
# sudo gzip -dc debian-kvm-v4.7.6-amd64.img.gz | sudo dd of=/dev/sdX bs=4M conv=fsync status=progress
```

刷写完成后接入目标主机，在 BIOS 中**关闭 Secure Boot** 并从该介质启动（引导菜单默认 **3 秒**自动进入系统，首次启动会自动将 `P3` `persistence` 分区无损扩展至整盘剩余容量）。

### 2. 首次启动发现与访问

空盘首次启动（尚未生成 `network.json`）时，所有物理有线网口保持二层隔离并独立开启以下接入方式，任选其一即可打开 Web 管理面板：

1. **上游路由器 DHCP 地址**：将任一网口接入现有局域网，通过路由器分配的 IP 访问 `http://<DHCP-IP>:8080`（本机接显示器时 TTY1 顶部也会实时显示当前所有可用管理 URL）。
2. **mDNS / LLMNR 零配置域名**：同一局域网内直接访问 `http://debian-kvm.local:8080`。
3. **免路由直连回退 IP**：无 DHCP 环境（电脑网线直连设备任一网口）时，`appliance-fallback-ip.service` 会自动在首个 `CARRIER UP` 的无 DHCP 网口绑定 `10.254.1.2/24`（拔插网线自动跟随迁移，保存网络配置后自动退出并清理），将电脑网卡设为 `10.254.1.x/24` 后访问 `http://10.254.1.2:8080`。
4. **跨平台局域网 UDP 扫描工具**（零第三方依赖，支持 Linux / macOS / Windows）：
   ```bash
   python3 tools/discover-appliance.py
   # 指定网段扫描并自动在浏览器打开面板：
   python3 tools/discover-appliance.py --subnet 192.168.1.0/24 --open
   ```

### 3. 首启初始化（三种无头开局方式）

首次打开 Web 面板会进入无显示器友好的向导界面（仅限 RFC1918 / 链路本地源访问），支持三种开局路径：
- **全新初始化**：设置 `root` 登录密码，并可同时粘贴/上传 `root` SSH 公钥（经 RFC 4253 与 `ssh-keygen` 双重校验），提交后立即解锁完整控制台并持久化至 Tier 1。
- **直接导入备份包恢复**：上传已有的 `state.tar.gz`（或包含虚拟机镜像的完整备份归档），无需重复设置密码，校验落盘后自动触发系统重启并完整还原网络、网关与虚拟机环境。
- **首启直接在线升级（Pre-Init OTA）**：在初始化前直接上传最新 `.img.gz` 固件写入备用槽并重启切槽。

---

## 四、 源码构建与本地测试

### 1. 构建环境准备与 ISO / RootFS 构建

推荐在 **Debian 13 (Trixie) `amd64`** 宿主机或容器环境中以 `root` 权限执行完整构建：

```bash
# 安装 live-build、GPT/文件系统工具、GRUB 双引导组件、eBPF Clang 工具链与测试依赖
sudo apt-get update
sudo apt-get install -y \
  live-build debootstrap squashfs-tools xorriso \
  gdisk dosfstools e2fsprogs grub-pc-bin grub-efi-amd64-bin grub-common \
  clang llvm libbpf-dev linux-libc-dev \
  openssl pigz python3 nodejs

# 生成 live-build 配置（默认使用清华 TUNA 源，可通过 DEBIAN_MIRROR_HOST 覆盖）
sudo lb clean --purge
sudo lb config
# 如需切换其他镜像源（例如中科大源）：
# sudo DEBIAN_MIRROR_HOST=mirrors.ustc.edu.cn lb config

# 执行全量构建（产出 binary/live/{vmlinuz,initrd.img,filesystem.squashfs} 与 hybrid ISO）
sudo lb build
```

### 2. 打包统一单包 GPT A/B 固件（含可选 Ed25519 OTA 签名）

`lb build` 完成后，使用 `tools/build-disk-image.sh` 生成支持全新刷盘与在线 A/B OTA 的统一固件包：

```bash
# 标准打包（产出 debian-kvm-<version>-amd64.img.gz 及 .sha256）
sudo bash tools/build-disk-image.sh
```

如需启用 **OTA 固件 Ed25519 分离签名验证**：
1. 构建前将公钥部署于 `config/includes.chroot/etc/appliance/ota-pubkey.pem`（设备存在该公钥时将强制要求所有 OTA 固件携带合法 `manifest.sha256.sig`）；
2. 使用私钥签名打包（**切勿**将私钥放入仓库或 `config/includes.chroot/`）：
   ```bash
   # 生成密钥对（私钥妥善离线保管）：
   # openssl genpkey -algorithm ED25519 -out /secure/path/ota-signing.key
   # openssl pkey -in /secure/path/ota-signing.key -pubout -out config/includes.chroot/etc/appliance/ota-pubkey.pem

   sudo OTA_SIGNING_KEY=/secure/path/ota-signing.key bash tools/build-disk-image.sh
   ```

### 3. 本地单元测试与静态门禁检查

项目包含 **66 项**覆盖持久化、A/B 流式 OTA、Ed25519 验签、鉴权矩阵、防火墙/网络回滚、USB U3 电源管理、前端 XSS/i18n 对齐与构建钩子的自动化单元测试（纯 Python 标准库即可运行）：

```bash
# 1. 运行全部 66 项单元测试（内置 sys.dont_write_bytecode = True 并校验 config/includes.chroot/ 零 .pyc 残留）
python3 -m unittest -v tests/test_v4_appliance.py

# 2. Web 前端 JS 语法检查
node --check config/includes.chroot/usr/local/share/appliance-web/i18n.js
node --check config/includes.chroot/usr/local/share/appliance-web/app.js

# 3. Shell 脚本与 Initramfs 钩子语法检查
sh -n config/includes.chroot/etc/initramfs-tools/scripts/init-bottom/appliance-hydrate
sh -n config/includes.chroot/usr/local/sbin/appliance-pty-exec
bash -n tools/build-disk-image.sh
for f in config/hooks/live/*.chroot config/includes.chroot/usr/local/sbin/*.sh; do
  bash -n "$f"
done
```

---

## 五、 目录结构与文档导航

```text
.
├── AGENTS.md                         # 工程架构基准、核心约束与安全红线规范
├── README.md                         # 项目总览、快速上手与构建测试指南（本文档）
├── auto/
│   └── config                        # live-build 自动化参数与国内 APT 镜像源配置入口
├── config/
│   ├── hooks/live/                   # 构建期 chroot 钩子（DKMS 驱动编译裁剪、eBPF 编译、国内源等）
│   ├── package-lists/                # Headless KVM、网络/BGP/防火墙与基础系统软件包清单
│   ├── rootfs/excludes               # SquashFS 瘦身排除规则
│   └── includes.chroot/              # 注入只读根文件系统的核心服务与管理平面代码
│       ├── etc/appliance/            # 版本号单一数据源 (version) 与 Tier 1 持久化清单 (persist.manifest)
│       ├── etc/initramfs-tools/      # initramfs 模块预载与 init-bottom/appliance-hydrate 水合脚本
│       ├── etc/nftables.conf         # 默认拒绝宿主机防火墙基线规则
│       ├── etc/systemd/system/       # 系统守护进程、A/B 转正、USB 节能与纯内存定时任务单元
│       ├── usr/local/sbin/           # appliance-web 主进程、save-config、commit-vm、回滚与运维 CLI
│       ├── usr/local/lib/appliance-web/   # 模块化后端管理器（OTA、持久化、网络、网关、VM、防火墙、PTY）
│       └── usr/local/share/appliance-web/ # 响应式双语（ZH/EN）Web 管理前端（index.html, app.js, i18n.js）
├── src/ebpf/
│   ├── Makefile                      # 原生 TC TPROXY eBPF 字节码编译规则
│   └── sb_tproxy.bpf.c               # sing-box-ebpf 内核态 TC ingress 分流程序源码
├── tools/
│   ├── build-disk-image.sh           # 统一单包 GPT A/B 双引导固件打包与可选 Ed25519 签名脚本
│   └── discover-appliance.py         # 跨平台零依赖局域网设备 UDP 发现脚本
├── tests/
│   └── test_v4_appliance.py          # 66 项全链路自动化单元与回归测试套件
└── docs/
    ├── COLLABORATION_DESIGN.md       # 多人/多智能体协同开发指南、模块所有权矩阵与合入门禁
    └── designs/
        └── v4-slim-manifest-gateway.md # v4.7+ 精简内存驻留宿主机与透明网关完整架构设计基线
```

### 核心文档导航

- **[协同开发与架构设计文档 (`docs/COLLABORATION_DESIGN.md`)](docs/COLLABORATION_DESIGN.md)**：面向多人与多 Agent 并行协作的模块文件所有权矩阵、锁层级与启动时序状态机、HTTP API 鉴权矩阵、常见功能开发手册（Playbooks）及 PR 合入验收门禁。
- **[v4 架构基线设计文档 (`docs/designs/v4-slim-manifest-gateway.md`)](docs/designs/v4-slim-manifest-gateway.md)**：内存与镜像体积预算、三层持久化数据模型、统一 GPT A/B OTA 协议、BIRD 2 eBGP 与三引擎数据面拓扑等底层技术规格。
- **[工程规范与安全红线 (`AGENTS.md`)](AGENTS.md)**：开发与自动化维护过程中必须遵守的 v4.7 架构不变量与高危操作禁令。
