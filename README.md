# Debian KVM Live Appliance (v4.7.7)

Debian 13 (Trixie) 的只读 live 固件，一张盘同时充当 KVM 宿主机和透明网关旁路由。开机把整个系统读进内存后卸载引导盘，配置分三层清单持久化，A/B 双槽在线升级，透明代理引擎可在线切换。产物只有一份 `debian-kvm-v4.7.7-amd64.img.gz`（约 270 MB），裸机刷盘和 Web UI 在线升级都用它。

---

## 核心特性

**全内存运行** — 内核带 `toram` 参数，启动时一次性读完引导介质随即卸载；journald 固定 `Storage=volatile`，所有定时任务都是纯内存 Timer。稳定运行时引导盘不挂载、不写入。

**三层清单持久化** — 引导盘 `LABEL=persistence` 分区只在开机水合、手动保存、VM 写回、每周缓存同步时短暂挂载：

| 层级 | 内容 | 机制 |
| :--- | :--- | :--- |
| Tier 1 | 黄金配置 `/v2/state.tar.gz` | SHA-256 校验、原子写入 + `.prev` 回退、8 份历史快照、WebDAV / R2 / HTTP / rsync 远程备份 |
| Tier 2 | 可再生缓存 `/v2/cache.tar.gz` | 确定性打包，每周比对哈希，无变更零写入 |
| Tier 3 | VM 镜像、二进制与插件 `/v2/images/`、`/v2/bin/`、`/v2/plugins/` | 开机预加载到内存盘，运行时不常驻挂载引导介质；VM 经 `commit-vm` 脱离进程原子写回 |

恢复出厂只需写入 `/v2/.factory-reset` 标记，由 initramfs 在下次启动早期清理，不碰运行中的系统。

**统一镜像与 A/B OTA** — 同一份 `.img.gz` 既用于刷盘，也用于 Web UI 在线升级。GPT 三分区：BIOS Boot（1 MiB）、FAT32 `APPLIANCE`（2 GiB，GRUB2 双槽 + `grubenv`）、ext4 `persistence`（首启自动扩满整盘）。OTA 流式解析 GPT 和 FAT32 写入备用槽，峰值内存 < 8 MiB；校验 SHA-256 并强制 Ed25519 签名（Fail-Closed，没有受信任公钥、缺签名或签名损坏一律拒绝安装）；新槽经 GRUB Try-Once 试启动后自动转正，没起来由硬件看门狗回滚。

**透明网关与代理引擎** — KVM 里跑 RouterOS CHR 当主路由，宿主机通过 `br-transit`（`10.254.0.1/30 <-> 10.254.0.2/30`）与它建立 BIRD 2 eBGP 会话，动态宣告非中国 IPv4 路由；代理不可用时撤销宣告，流量改走 RouterOS 直连（Fail-Open）。三个透明引擎可在线切换：`sing-box`（nftables TPROXY）、`sing-box-ebpf`（内核 TC eBPF）、`mirage-rs`（Rust eBPF），另有跨引擎的 Shadowsocks 共享、内核级 IP 黑名单和 WireGuard 远程管理客户端。

**硬件兼容与 USB 节能** — Intel / AMD x86_64，USB、SATA、NVMe、eMMC 均可引导，UEFI 与 Legacy BIOS 双支持；构建期编入 Realtek `r8168` / `r8125` 驱动。USB 引导盘支持 U3 空闲挂起，需先在 Web 面板通过兼容性自检。

**按需插件框架与商店（v5）** — 可选功能以 `.apkg` 归档按需安装，不膨胀只读 SquashFS，支持纯声明式 `ui_schema` 配置或 Rust / Go 单二进制后台服务（经 Unix Domain Socket `/run/appliance-plugins/<id>/api.sock` 与面板鉴权反向代理通信，强制 Ed25519 Fail-Closed 签名校验、systemd 白名单沙箱与严格 CSP `window.ApplianceSDK`）。详见[《v5 统一插件开发框架架构规格》](docs/designs/v5-plugin-framework.md)与[《v5 插件开发手册》](docs/PLUGIN_DEVELOPMENT.md)。

**安全边界** — 防火墙默认拒绝，只向局域网开放 SSH / Web / 发现端口；面板有跨源校验、登录退避、双超时会话和自签名 HTTPS；改网络或防火墙会先进入安全模式等待确认，超时自动回滚。首启阶段（`/etc/appliance/initialized` 不存在，含出厂重置后）按无显示器即插即用设计，`restore` / `OTA` / `reboot` 接口有意不校验凭据，只依赖局域网边界保护；初始化完成后所有接口改成强制会话认证。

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
- **导入备份恢复**：上传已有 `state.tar.gz` 或含 VM 镜像的完整备份包，校验通过后自动重启还原；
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

签名规则：

- **构建期**：`build-disk-image.sh` 用私钥对 `manifest.sha256` 做 Ed25519 detached 签名（`manifest.sha256.sig`），再用镜像内置公钥回验一遍，私钥不匹配直接中止构建。
- **运行时**：`ota_mgr` 默认 Fail-Closed。信任锚是只读内置的 `/usr/share/appliance/ota-pubkey.pem` 和 Tier 1 覆盖的 `/etc/appliance/ota-pubkey.pem`（一个文件可放多把 PEM 公钥，按 SHA-256 指纹去重，方便轮换）；没有公钥、缺签名或验签失败一律拒绝，损坏或伪造的签名即使显式放行也不通过。
- **下载地址**：默认只接受 `https://`，并禁止解析到回环、链路本地、组播、保留和私网（RFC1918 / ULA / CGNAT）地址，重定向逐跳复验。
- **测试开关**（默认关闭，Web UI 勾选后需二次确认）：`allow_unsigned` 放行未签名固件（首启未初始化阶段服务端强制禁用），`allow_insecure_url` 放行局域网 HTTP / 私网源。
- 本地测试也可以 `ALLOW_UNSIGNED_BUILD=1` 直接构建，产物 `"signed": false`，运行时仍会被默认拒绝。

### 3. 测试与发布门禁

```bash
tools/verify-release.sh --pre-build   # 静态检查 + 全量单元测试（跳过产物新鲜度与体积门禁）
tools/verify-release.sh               # 发布前全量门禁（含产物新鲜度、SquashFS / initrd 体积与 .img.gz 对齐）
```

单独运行单元测试：`python3 -m unittest -v tests/test_v4_appliance.py`。

### 4. GitHub Actions 自动构建与发布

仓库已配置两条自动化工作流，推送代码后即可在云端完成校验与统一固件镜像构建：

- **[.github/workflows/ci.yml](.github/workflows/ci.yml)**：所有分支推送与 PR 自动运行 `tools/verify-release.sh --pre-build`（约 1 至 2 分钟）。
- **[.github/workflows/build-image.yml](.github/workflows/build-image.yml)**：推送至 `main`（自动忽略纯文档改动）、推送 `v*` 标签或手动触发（`workflow_dispatch`）时，先通过预检门禁，再在特权 `debian:trixie` 容器中调用 [tools/ci-build-in-container.sh](tools/ci-build-in-container.sh) 执行完整 `lb build` → 统一 GPT A/B 固件打包 → 全量 `tools/verify-release.sh` 门禁，并将 `debian-kvm-<ver>-amd64.img.gz` 与 `.sha256` 上传为 Actions 产物；推送 `v*` 标签或手动勾选 `publish_release` 时自动发布至 GitHub Releases。

**配置云端 Ed25519 签名（推荐）**：

1. 在 GitHub 仓库打开 **Settings → Secrets and variables → Actions → New repository secret**。
2. 新建名为 `OTA_SIGNING_KEY` 的 Secret，粘贴本机 `/root/.config/debian-kvm-live/ota-signing.key` 的完整 PEM 内容（切勿提交私钥至仓库）。
3. 构建启动前会自动核对 `OTA_SIGNING_KEY` 与镜像内置公钥 `config/includes.chroot/usr/share/appliance/ota-pubkey.pem` 是否成对匹配；未配置该 Secret 时，`main` 分支仅产出标注 `unsigned-test` 的测试产物（不可用于正式发布），`v*` 标签发布将按 Fail-Closed 策略直接拒绝。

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
├── examples/plugins/hello-ddns/       # v5 插件开发参考示例（plugin.json + 打包说明）
├── tools/
│   ├── build-disk-image.sh            # 统一 GPT A/B 固件打包（默认强制 Ed25519 签名）
│   ├── build-plugin-pkg.sh            # v5 插件 .apkg 打包与 Ed25519 签名工具
│   ├── ota-keygen.sh                  # Ed25519 OTA 签名密钥对生成（私钥拒绝入仓库）
│   ├── verify-release.sh              # 发布门禁检查
│   └── discover-appliance.py          # 跨平台局域网发现工具
├── tests/test_v4_appliance.py         # 单元与回归测试
└── docs/
    ├── COLLABORATION_DESIGN.md              # 协同开发指南与合入门禁
    ├── PLUGIN_DEVELOPMENT.md                # v5 插件开发手册（清单、SDK、打包与排障）
    └── designs/
        ├── v4-slim-manifest-gateway.md      # 完整架构设计基线
        ├── v5-plugin-framework.md           # v5 统一插件框架与商店架构规格
        └── CHANGELOG.md                     # 设计与实现变更记录
```

---

## 文档导航

- **[docs/COLLABORATION_DESIGN.md](docs/COLLABORATION_DESIGN.md)** — 模块所有权矩阵、API 鉴权矩阵、开发手册与合入验收门禁。
- **[docs/PLUGIN_DEVELOPMENT.md](docs/PLUGIN_DEVELOPMENT.md)** — v5 插件开发手册（`.apkg` 格式、`plugin.json` 字段、Unix Domain Socket 协议、`window.ApplianceSDK`、签名打包与故障排查）。
- **[docs/designs/v4-slim-manifest-gateway.md](docs/designs/v4-slim-manifest-gateway.md)** — 内存与体积预算、持久化数据模型、OTA 协议与网关拓扑。
- **[docs/designs/v5-plugin-framework.md](docs/designs/v5-plugin-framework.md)** — v5 统一插件框架与按需插件商店架构规格。
- **[docs/designs/CHANGELOG.md](docs/designs/CHANGELOG.md)** — 每次架构/功能/安全/UX 变更的记录。
- **[AGENTS.md](AGENTS.md)** — 开发维护必须遵守的架构不变量与高危操作禁令。
