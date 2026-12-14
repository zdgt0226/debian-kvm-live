# Debian KVM Live Appliance (v4.7.7)

全内存驻留的 Debian 13 (Trixie) KVM 虚拟化宿主机 + 透明网关旁路由固件。基于 `live-build` 构建只读 SquashFS，采用三层清单持久化、A/B 双槽在线升级与可热切换的透明代理引擎，全部功能整合为单一固件镜像（`debian-kvm-v4.7.7-amd64.img.gz`，约 270 MB）。

---

## 核心特性

**全内存零磨损运行** — 系统经 `toram` 开机全量载入内存，随后彻底卸载引导介质；journald 仅存内存、定时任务全部为纯内存 Timer，从根源消除存储磨损与断电损坏。

**三层清单持久化** — 引导盘 `LABEL=persistence` 分区仅在开机水合、手动保存、VM 落盘与每周缓存同步时短暂挂载：

| 层级 | 内容 | 机制 |
| :--- | :--- | :--- |
| Tier 1 | 黄金配置 `/v2/state.tar.gz` | SHA-256 校验、原子写入 + `.prev` 回退、8 份历史快照、WebDAV / R2 / HTTP / rsync 远程备份 |
| Tier 2 | 可再生缓存 `/v2/cache.tar.gz` | 确定性打包，每周比对哈希，无变更零写入 |
| Tier 3 | VM 镜像与二进制 `/v2/images/`、`/v2/bin/` | 开机预加载至 `/run/vm/` 内存盘，`commit-vm` 脱离式原子落盘 |

恢复出厂通过 `.factory-reset` 标记在 initramfs 阶段安全清理，不触碰运行中的系统。

**统一单包固件与 A/B OTA** — 同一份 `.img.gz` 既用于裸机刷盘，也用于 Web UI 在线升级。GPT 三分区：BIOS Boot（1 MiB）+ FAT32 `APPLIANCE`（2 GiB，GRUB2 双槽 + `grubenv`）+ ext4 `persistence`（首启自动扩满整盘）。OTA 以 < 8 MiB 峰值内存直接流式解析 GPT + FAT32 写入备用槽，校验 SHA-256 并**默认强制** Ed25519 固件签名（Fail-Closed：未置入受信任公钥或签名缺失/损坏一律拒绝安装），配合 GRUB Try-Once、健康转正与硬件看门狗实现防变砖自动回滚。

**透明网关与多代理引擎** — KVM 运行 RouterOS CHR 作为主路由，宿主机经 `br-transit`（`10.254.0.1/30 <-> 10.254.0.2/30`）与其建立 BIRD 2 eBGP 控制面，动态宣告非中国 IPv4 路由，代理异常时自动撤销宣告（Fail-Open）。三种透明代理引擎一键热切换：`sing-box`（nftables TPROXY）、`sing-box-ebpf`（内核 TC eBPF）、`mirage-rs`（Rust eBPF）；附跨引擎 Shadowsocks 共享、内核级 IP 黑名单与 WireGuard 远程管理客户端。

**硬件兼容与 USB 节能** — 支持 Intel / AMD x86_64 与 USB、SATA、NVMe、eMMC 介质，UEFI + Legacy BIOS 双引导；构建期集成 Realtek `r8168` / `r8125` 驱动；USB 引导盘支持 U3 空闲挂起（须经 Web 面板兼容性自检通过方可启用）。

**安全加固** — 防火墙默认拒绝，仅向局域网开放 SSH / Web / 发现端口；面板具备跨源校验、登录退避、双超时会话与自签名 HTTPS；网络与防火墙变更由外部瞬态定时器安全模式回滚兜底。**设计边界**：首启初始化阶段（`/etc/appliance/initialized` 不存在，含出厂重置后）为无显示器即插即用场景，`restore` / `OTA` / `reboot` 接口有意不加凭据，仅限维护者管控的局域网首启窗口使用；初始化完成后全部切换为强制会话认证。

## 系统架构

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
        MGMT["控制与安全平面<br/>nftables 默认拒绝防火墙 | WireGuard 客户端 (wg0)<br/>appliance-web (:8080 + --tls-port 8443 / PTY WS / UDP :18899)"]
    end

    HOST -.->|"仅开机水合 / save-config / commit-vm / 每周缓存同步时短暂挂载"| DISK["引导介质 (USB / SATA / NVMe / eMMC)<br/>P2: APPLIANCE (GRUB2 A/B 双槽 + grubenv)<br/>P3: persistence (/v2/state.tar.gz, history/, cache.tar.gz, images/, bin/)"]
    DISK -.->|"可选定时 / 手动同步"| REMOTE["远端备份: WebDAV / Cloudflare R2 (S3) / Custom HTTP / rsync"]
```

---

## 硬件要求

| 维度 | 要求 |
| :--- | :--- |
| 处理器 | x86_64（Intel / AMD），BIOS 开启 VT-x / AMD-V；VFIO 直通需 VT-d / AMD-Vi |
| 内存 | ≥ 4 GB（稳态占用约 1.2 – 1.7 GiB） |
| 存储 | ≥ 4 GB（推荐 8 GB+）USB 盘 / SATA / NVMe / eMMC，支持 UEFI 与 Legacy BIOS |
| Secure Boot | **必须关闭**（自编译 DKMS 驱动与自定义 GRUB 链未签名） |
| 网络 | 建议 ≥ 2 个有线网口（单臂旁路由 1 口即可）；不含 Wi-Fi / 蓝牙驱动 |
| 说明 | 透明代理与 BGP 分流当前覆盖 IPv4；管理面板默认 HTTP 8080 + 自签 HTTPS 8443 |

---

## 快速上手

### 1. 刷写固件

> ⚠️ `dd` 会覆盖目标磁盘全部数据。写入前务必用 `lsblk` 确认设备号，切勿误写系统盘。Windows / macOS 用户可使用 Rufus 或 BalenaEtcher。

```bash
# 校验固件完整性
sha256sum -c debian-kvm-v4.7.7-amd64.img.gz.sha256

# 只读探测，确认目标设备号（如 /dev/sdX 或 /dev/nvme0n1）
lsblk -d -o NAME,MODEL,SIZE,TRAN,RM,RO

# 确认无误后刷写（将 /dev/sdX 替换为实际目标整盘设备号）：
# sudo gzip -dc debian-kvm-v4.7.7-amd64.img.gz | sudo dd of=/dev/sdX bs=4M conv=fsync status=progress
```

刷写后从该介质启动（BIOS 需关闭 Secure Boot）。引导菜单 3 秒自动进入系统；首次启动自动将 persistence 分区无损扩满整盘。

### 2. 访问管理面板

空盘首启时各物理网口保持二层隔离，以下任一方式均可打开面板：

1. **DHCP**：接入现有局域网，用路由器分配的 IP 访问 `http://<DHCP-IP>:8080`；
2. **mDNS**：同局域网内访问 `http://debian-kvm.local:8080`；
3. **直连回退 IP**：无 DHCP 环境（电脑直连设备网口）时自动绑定 `10.254.1.2/24`，将电脑网卡设为 `10.254.1.x/24` 后访问 `http://10.254.1.2:8080`；
4. **UDP 扫描**：`python3 tools/discover-appliance.py`（可加 `--subnet 192.168.1.0/24 --open`）。

### 3. 首启初始化

首次打开面板进入初始化向导（仅限局域网源访问），三种路径任选：

- **全新初始化**：设置 root 密码，可选导入 SSH 公钥；
- **导入备份恢复**：上传已有 `state.tar.gz` 或含 VM 镜像的完整备份包，校验落盘后自动重启还原；
- **直接 OTA**：初始化前上传最新固件写入备用槽，重启切槽。

---

## 源码构建

### 1. 环境准备与构建

推荐 Debian 13 (Trixie) amd64，root 权限执行：

```bash
sudo apt-get update
sudo apt-get install -y \
  live-build debootstrap squashfs-tools xorriso \
  gdisk dosfstools e2fsprogs grub-pc-bin grub-efi-amd64-bin grub-common \
  clang llvm libbpf-dev linux-libc-dev \
  openssl pigz python3 nodejs

sudo lb clean --purge
sudo lb config     # 默认清华 TUNA 源；切换：sudo DEBIAN_MIRROR_HOST=mirrors.ustc.edu.cn lb config
sudo lb build      # 产出 binary/live/{vmlinuz,initrd.img,filesystem.squashfs} 与 hybrid ISO
```

### 2. 打包统一固件

```bash
# 1. 生成 Ed25519 OTA 签名密钥对（私钥默认写入 /root/.config/debian-kvm-live/，
#    权限 600，脚本拒绝把私钥写入仓库；公钥导出到只读 SquashFS 层）
sudo bash tools/ota-keygen.sh
#    密钥轮换：tools/ota-keygen.sh --append 可追加第二把公钥（旧固件仍可验签）

# 2. 带签名打包（默认强制：未提供有效 OTA_SIGNING_KEY 时直接报错退出）
sudo OTA_SIGNING_KEY=/root/.config/debian-kvm-live/ota-signing.key bash tools/build-disk-image.sh
#    产出 debian-kvm-<version>-amd64.img.gz + .sha256，build-info.json 记录 "signed": true
```

签名安全策略（P1-1）：

- **构建期**：`build-disk-image.sh` 用私钥对 `manifest.sha256` 做 Ed25519 detached 签名（`manifest.sha256.sig`），并立即用镜像内置公钥交叉验签防锁死——用错私钥签出的固件会直接中止构建。
- **运行时**：`ota_mgr` 默认 **Fail-Closed** 验签，信任锚为只读内置公钥 `/usr/share/appliance/ota-pubkey.pem` 与 Tier 1 覆盖公钥 `/etc/appliance/ota-pubkey.pem`（单文件可含多把 PEM 公钥，按 SHA-256 指纹去重，支持轮换）；无公钥、缺签名或验签失败一律拒绝，**损坏/伪造签名即使显式放行也绝不通过**。
- **URL 加固**：OTA 固件下载地址默认仅允许 `https://` 且禁止解析到回环/链路本地/组播/保留/私网（RFC1918/ULA/CGNAT）地址；重定向逐跳复验。
- **专家逃生开关**（默认关闭，Web UI 勾选后需 danger 二次确认）：`allow_unsigned` 允许未签名固件（仅限本地测试；首启未初始化阶段服务端强制禁用）、`allow_insecure_url` 允许局域网 HTTP/私网源。
- 临时本地测试可跳过签名构建：`ALLOW_UNSIGNED_BUILD=1 sudo bash tools/build-disk-image.sh`（产出 `"signed": false`，默认会被 Fail-Closed 运行时拒绝安装）。

### 3. 测试与发布门禁

```bash
tools/verify-release.sh --pre-build   # 语法检查 + 66 项单元测试 + 体积门禁
```

单独运行单元测试：`python3 -m unittest -v tests/test_v4_appliance.py`。

---

## 目录结构

```text
.
├── AGENTS.md                          # 架构基准、核心约束与安全红线
├── auto/config                        # live-build 参数与 APT 镜像源入口
├── config/
│   ├── hooks/live/                    # 构建期钩子（DKMS 驱动、eBPF 编译、国内源）
│   ├── package-lists/                 # KVM / 网络 / 系统软件包清单
│   ├── rootfs/excludes                # SquashFS 瘦身规则
│   └── includes.chroot/               # 注入只读根文件系统的服务与管理平面
│       ├── etc/appliance/             # 版本号单一数据源与持久化清单
│       ├── etc/initramfs-tools/       # 开机水合脚本 (appliance-hydrate)
│       ├── etc/systemd/system/        # 守护进程、OTA 转正、USB 节能等单元
│       ├── usr/local/sbin/            # appliance-web、save-config、commit-vm 等
│       ├── usr/local/lib/appliance-web/   # 后端模块（OTA、持久化、网络、网关、VM…）
│       └── usr/local/share/appliance-web/ # 双语 Web 前端
├── src/ebpf/                          # TC TPROXY eBPF 源码与编译规则
├── tools/
│   ├── build-disk-image.sh            # 统一 GPT A/B 固件打包（默认强制 Ed25519 签名）
│   ├── ota-keygen.sh                  # Ed25519 OTA 签名密钥对生成（私钥拒绝入仓库）
│   ├── verify-release.sh              # 发布门禁检查
│   └── discover-appliance.py          # 跨平台局域网发现工具
├── tests/test_v4_appliance.py         # 全链路单元与回归测试
└── docs/
    ├── COLLABORATION_DESIGN.md              # 协同开发指南与合入门禁
    └── designs/
        ├── v4-slim-manifest-gateway.md      # 完整架构设计基线
        └── CHANGELOG.md                     # 设计与实现变更记录
```

---

## 文档导航

- **[docs/COLLABORATION_DESIGN.md](docs/COLLABORATION_DESIGN.md)** — 模块所有权矩阵、API 鉴权矩阵、开发手册与合入验收门禁。
- **[docs/designs/v4-slim-manifest-gateway.md](docs/designs/v4-slim-manifest-gateway.md)** — 内存与体积预算、持久化数据模型、OTA 协议与网关拓扑的完整技术规格。
- **[docs/designs/CHANGELOG.md](docs/designs/CHANGELOG.md)** — 每次架构/功能/安全/UX 变更的简洁追溯记录。
- **[AGENTS.md](AGENTS.md)** — 开发维护必须遵守的架构不变量与高危操作禁令。