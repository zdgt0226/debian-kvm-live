# 任务指令与开发准则：Debian Live (Trixie) KVM 虚拟化宿主机工程（v4.7 基准）

你作为资深 Linux 系统工程师与 `live-build` 自动化构建专家，维护 **Debian 13 (Trixie) Live KVM 虚拟化宿主机 + 透明网关旁路由（v4.7 Slim Manifest-Persistence & Unified A/B OTA Appliance）** 项目。所有开发、评审、构建与排障工作必须严格遵循以下准则（完整架构规格见 `docs/designs/v4-slim-manifest-gateway.md` 与 `docs/designs/v5-plugin-framework.md`，模块归属与锁协议见 `docs/COLLABORATION_DESIGN.md`）。

---

## 一、v4.7 核心架构与系统不变量（必须遵守）

### 1. 底层精简只读层、统一镜像与签名 A/B OTA

- **无状态 SquashFS & 软件源**：`live-build` 参数固定 `--apt-recommends false --apt-indices false --firmware-chroot false --firmware-binary false --chroot-squashfs-compression-type xz`，经 `config/rootfs/excludes` 排除重复内核/initrd，目标 `filesystem.squashfs <= 320 MiB`、`initrd <= 50 MiB`。构建期默认使用 Debian 官方源（`deb.debian.org` + `security.debian.org`，可用 `DEBIAN_MIRROR_HOST` 覆盖），运行时在 Web 面板「系统维护」提供 APT 软件源管理（`apt_mirror_mgr.py`：内置官方/清华 TUNA/中科大/阿里云/腾讯云模板与自定义 URL，经 Tier 1 持久化）。
- **内核引导参数与无状态红线**：固定 `boot=live components toram rootdelay=5 intel_iommu=on amd_iommu=on iommu=pt live-config.nocomponents=hostname,openssh-server quiet`。
  - 严禁加回 `live-boot` 的 `persistence` 参数（必须全量加载进内存并释放启动介质）。
  - 首启保留 `user` 自动登录；初始化后由 `/etc/live/config.conf.d/99-appliance-noautologin.conf` 持久关闭自动登录，并用 `/var/lib/live/config/` 印记防止 `live-config` 重建 `user`/`live` 账户。
  - SquashFS 内严禁固化 SSH Host Key 或 `/etc/machine-id`（首启生成并纳入 Tier 1）。
- **版本号单一数据源**：`config/includes.chroot/etc/appliance/version`（当前 `v4.7.7`），后端经 `appinfo.py` 读取，前端经 `/api` 注入，严禁在 Web 资产硬编码版本号。
- **统一单包 GPT 镜像 & Fail-Closed Ed25519 OTA**：
  - `tools/build-disk-image.sh` 产出唯一固件包 `debian-kvm-<ver>-amd64.img.gz`（GPT：`P1 1M EF02 BIOS Boot` + `P2 2048M FAT32 LABEL=APPLIANCE` + `P3 64M ext4 LABEL=persistence`，首启 `appliance-grow-persistence.service` 幂等扩满 P3）。
  - 同一文件兼用于全新刷盘（UEFI + Legacy BIOS 统一 GRUB2 引导）与 Web UI 流式 OTA（提取 `/slots/a/*` 写入备用槽，峰值内存 `< 8 MiB`，GRUB `grubenv` Try-Once + `appliance-ota-confirm.service` 自动转正 + 硬件看门狗故障回滚）。
  - **Fail-Closed 固件签名链与防降级门禁**：私钥由 `tools/ota-keygen.sh` 存于仓库外 `/root/.config/debian-kvm-live/ota-signing.key`（mode 600）；内置公钥固化于 `config/includes.chroot/usr/share/appliance/ota-pubkey.pem`（支持 Tier 1 `/etc/appliance/ota-pubkey.pem` 覆盖与多公钥轮换）。`ota_mgr.py` 默认 Fail-Closed 验签（损坏/伪造签名一律拒绝），目标版本低于当前运行版本时默认拦截返回 `409 DOWNGRADE_CONFIRM_REQUIRED`（需前端二次确认携带 `allow_downgrade` 放行），空闲空间门限 `420 MiB`，卸载失败自动 `umount -l` 兜底。
  - **引导层冻结与 `layout_version` 契约**：在线 OTA 严禁覆写 A/B 共享的 P1（BIOS `core.img`）与 P2 引导文件（`/EFI/BOOT/BOOTX64.EFI`、`/boot/grub/grub.cfg`），避免断电双槽变砖；每槽 `slot.cfg` 仅限设置 `slot_version` 与 `slot_kargs`（严禁使用 `BOOTX64.EFI` 固定模块集之外的 GRUB 语法）；凡改动 GPT 分区布局、P2 目录约定、`grubenv` 字段或必需 GRUB 模块的破兼容变更，**必须同步递增** `tools/build-disk-image.sh` 的 `LAYOUT_VERSION` 与 `ota_mgr.CURRENT_LAYOUT_VERSION`（受 `verify-release.sh` 门禁 5e 跨文件强制校验），由旧机熔断拦截并提示整盘重刷。

### 2. 三层清单持久化机制（运行时 U 盘完全卸载）

- **Tier 1（`/v2/state.tar.gz` + `.sha256` + `.prev` + `/v2/history/`）**：
  - 托管于 `config/includes.chroot/etc/appliance/persist.manifest`；**强约束：任何 `persist.manifest` 增删必须与 `persistence_mgr.DEFAULT_MANIFEST` 保持 100% 同步**。
  - `initramfs` `init-bottom/appliance-hydrate`（慢 U 盘 20 次重试）校验解压至内存并立即 `umount`；运行时经 `save-config` 或 Web 面板硬链接 `.prev` 原子替换 + 目录 `fsync`，自带降级防覆写与 8 份本地历史快照；加密备份默认使用 `APPLNC2` Encrypt-then-MAC（域分离 PBKDF2 + 尾部 32B HMAC-SHA256，解密/提交前强制验签，100% 向后兼容旧版 `APPLNC1`），缓冲恢复对镜像与 sidecar 实施严格解压体积上限；支持 WebDAV / R2 (S3 SigV4) / 自定义 HTTP / rsync 远端备份、按本机前缀时间戳清理与无损 Dry-Run 试恢复校验；`mount_persistence()` 顺带刷新 `/run/appliance-p3-usage.json` 缓存并带 `umount -l` 兜底。
- **Tier 2（`/v2/cache.tar.gz` + `.sha256`）**：可再生规则与订阅缓存（`sing-box` 规则集、BIRD `nchnroutes.conf` 等），确定性 `mtime=0` 打包，`appliance-cache-sync.timer` 每周比对 SHA-256，无变更零写入。
- **Tier 3（`/v2/images/` & `/v2/bin/`）**：VM 镜像开机校验（损坏回退 `.prev`）预加载至 512M tmpfs `/run/vm/`（`cache='writeback'`），手动修改经 `systemd-run` 脱离进程执行 `commit-vm`；`sing-box` / `mirage-rs` 二进制通过 `/v2/bin/` 持久化。
- **出厂重置 & U3 节能**：`firstboot` 写 `/v2/.factory-reset`（保留 `/v2/images/`）由 `initramfs` 早期清理；USB 空闲挂起（`/etc/appliance/usb-pm.json` + `appliance-usb-pm.service`）须按当前 U 盘 `vid:pid:serial` 兼容性自测通过后才允许开启，失败自动回退 `power/control=on`。

### 3. 硬件、网络、透明网关与日志模型

- **平台与驱动**：通用支持 Intel / AMD x86_64 与 USB / SATA / NVMe / eMMC；udev 按 PCI modalias 加载看门狗（`iTCO_wdt` / `sp5100_tco`，`RuntimeWatchdogSec=30s`）；温度采样兼容 Intel/AMD；构建期编译 `r8168-dkms` + `r8125-dkms`（`options r8125 aspm=0`）屏蔽 `r8169` 并精准清理编译工具链；`initramfs` 保持 `MODULES=most` + `COMPRESS=zstd`。
- **网络单一数据源（`network.json` `schema_version: 2`）**：按 PCI BDF 互斥分配角色（`macvtap-wan`、`vfio-passthrough`、`bridge-member`、`host-direct`、`unassigned`）；VFIO 硬拒绝与活动管理 NIC、USB（`0x0c03`）或存储控制器（`0x01`）同 IOMMU 组的设备；空盘首启保持各网口二层隔离，由 Netlink 事件守护 `appliance-fallback-ip.service` 动态绑定 `10.254.1.2/24`。
- **透明网关、Smart Select、BIRD 2 健康门与主动告警**：支持 `sing-box`（TPROXY `table 200`）、`sing-box-ebpf`（TC BPF，按主力路由角色 `auto` 自动识别网卡解耦固定网桥命名，FakeIP 强制代理优先且无全局 `22/179/8080` 豁免）、`mirage-rs` 及 Shadowsocks 共享入口（自动维护 `appliance_fw` / `appliance_ss_guard`）；引擎安装支持 Fail-Closed SHA-256 校验、独立瞬态 cgroup 隔离（超时自动 `systemctl stop`）及全程 `_run_dropped` 降权执行（含 `version` 探测与 `check_proxy_config`）；支持「简洁分流」`simple_routing`（含设备覆写与 `dns.hosts`）、DNS `ipv4_only` 开关、`appliance-smart-select.service` 智能优选（坏节点指数退避、停滞触发、切节点断连、发信号前校验 `/proc/<pid>/cmdline`）、`gw_diag.py` 诊断观测；BIRD 2 经 `br-transit`（`10.254.0.1/30` <-> `10.254.0.2/30`）eBGP 宣告非中国路由，并由 `appliance-bird-health.timer`（30s、`Persistent=false`）周期探测实机配置端口及 `sing-box-ebpf` bpffs pin/TC 挂载，3 连败自动 `birdc disable ros_chr` fail-open 并在恢复后自动重宣告；`alerts_mgr.py` 提供纯标准库 Webhook（HMAC-SHA256）/ Telegram 主动告警推送（覆盖 `watchdog_reboot`、`ota_rollback`、`backup_failed`、`all_nodes_offline`、`bird_failopen`）。
- **防火墙、面板、乐观锁与终端安全**：`/etc/nftables.conf` 与 `fw_rules`/`fw_nft` 默认 `input` `policy drop`，管理口（22/8080）仅放行 RFC1918/链路本地与 WireGuard 管理隧道；所有配置写盘（网络/防火墙/策略路由/WG/网关/告警/sysctl）统一在 `config_lock()` 内原子 `tmp + fsync + os.replace`（权限 `0644`/`0600`），网关/网络/防火墙/策略路由/WG 均在锁内执行 `expected_revision` 乐观锁（过期返回 `409`）；首启免 TTY1 PIN（`/api/first-boot` 由 `_FIRST_BOOT_LOCK` 串行化），支持 SSH 公钥管理（防仅公钥锁死兼容大小写与尾注释）、流式含镜像备份/恢复与首启 OTA；`appliance-web` 限制 32 并发、`MemoryHigh=160M`、`MemoryMax=192M`、`PrivateTmp=yes`、跨源 `Origin` / WebSocket CSWSH 校验、访问日志 `token=` 脱敏、重型 `/run/vm` 与引擎安装 tmpfs 写经 `systemd-run` 瞬态 cgroup 隔离；Web 终端（`#modalWebTerminal`，`appliance-pty-*.scope` `MemoryMax=1536M`）与「系统日志」（`#tab-console`）解耦；`conntrack` 观测流式有界扫描、存储监控覆盖 `/run/vm` 水位 + P3 缓存 + S.M.A.R.T. 健康。
- **全内存易失性日志策略**：`systemd-journald` 强制 `Storage=volatile`（绝不写盘）；由 `logs_policy_mgr.py` 管理全局 RAM 预算（256 MB 总硬顶）与 9 个受管服务的 `LogNamespace=app-*` 隔离分片，策略经 Tier 1 `etc/appliance/log-policy.json` 持久化并由 `appliance-apply-credentials.sh` 在 `systemd-journald.service` 启动前重应用。

### 4. 无人值守启动

- UEFI 与 Legacy BIOS 统一 GRUB2 引导菜单保持 **3 秒超时自动启动默认项**（`set timeout=3`；兼容 live-build ISO 的 ISOLINUX `timeout 30`）。

---

## 二、代码与工程开发规范

### 1. Python 后端与 API

- **零外部依赖**：`appliance-web` 及 `usr/local/lib/appliance-web/*.py`、CLI 脚本与单元测试**仅允许使用 Python 3 标准库** + 系统内置命令，严禁引入 `pip` 第三方包。
- **薄路由与清晰边界**：`usr/local/sbin/appliance-web` 仅负责 HTTP/WS 路由与参数解包，业务逻辑下沉至 `usr/local/lib/appliance-web/*.py`；底层模块严禁反向 `import appliance-web`，跨模块调用避免循环依赖。
- **原子写盘与脱离式长任务**：配置文件与状态落盘必须 `tmp` + `fsync` + `os.replace`；共享配置与底层存储访问严格遵守 `config_lock()` / `appliance_lock()` 锁层级；耗时或影响 Web 进程生命周期的任务（`commit-vm`、`appliance-web` 自重启、OTA 重启）必须经 `systemd-run` 脱离进程执行。
- **HTTP/WS 安全与流式边界**：管理接口默认 Fail-Closed 鉴权；大文件上传/导出（OTA、含镜像备份、VM 镜像）必须全程流式处理（严禁整包读入内存）；`BaseHTTPRequestHandler` 对 `HEAD` 返回 `501`，探测一律使用 `GET`；面向用户的运行状态与告警消息优先提供结构化 `title_key`/`detail_key`/`params`（保留旧英文字段兼容），确保 EN/ZH 完整本地化。

### 2. Shell、Systemd 与 `live-build`

- **换行符与权限**：全仓库文本文件强制纯 Unix LF（`\n`，零 `\r`）；`config/includes.chroot/usr/local/sbin/` 下所有常规文件必须具备 `+x` 权限与有效 shebang；Bash 脚本启用 `set -euo pipefail`。
- **派生配置禁手改**：`config/{binary,bootstrap,chroot,common,source}` 由 `lb config` 自动生成，所有构建配置变更统一修改 `auto/config`；修改 `config/package-lists/*.list.chroot` 时须确保对应包实际安装到 chroot（受 `verify-release.sh` dpkg 交叉校验）。
- **静态分析零告警**：所有修改涉及的 Python 文件必须 `pyflakes` 零告警，Shell 脚本通过 `sh -n` / `bash -n`；执行任何 Python 校验或测试必须使用 `PYTHONDONTWRITEBYTECODE=1` 或 `python3 -B`。

---

## 三、Web UI 设计与前端开发准则

- **以布局自解释，避免冗余次级标签与描述**（`Avoid unnecessary secondary labels and descriptions. Let the layout do the explaining.`）：面板与首启界面的语义优先由视觉层级、间距、分组与控件状态形态传达，而非叠加次级标签或重复说明文字；能用布局说清的，不再追加文字。
- **视觉令牌与离线自托管**：严格遵循 Doona Rosé Pine Moon（暗）/ Dawn（亮）语义令牌与 Shell 表面层级反转，严禁在 `:root`/`:root[data-theme="light"]` 外硬编码颜色值；同步维护 `xterm.js` 主题与 `#metaThemeColor`；严禁引入外部 CDN（字体与脚本全离线自托管）。
- **CSS 避坑规则**：覆盖 `select`/`input`/`textarea` 背景色时**必须使用 `background-color:`**（严禁使用 `background:` 简写，防止重置 `<select>` 下拉箭头或复选/单选控件的 SVG `background-image`/`no-repeat`/`position`/`size`）；保持统一控件高度令牌（`--ctrl-h*`）与花括号配平；弹窗与终端保持 `.xterm` `Escape`/`Tab` 键盘透传守卫。
- **模块化 Vanilla JS、严格 CSP 与 i18n 强对称**：保持零前端打包工具链，前端已拆分为 `js/{theme-init,core,tab-overview,tab-network,tab-firewall,tab-gateway,tab-vms,tab-diag,tab-system,tab-plugins,bootstrap}.js` 11 个经典顺序脚本（`i18n.js` 与每个 `js/*.js` 逐文件 `node --check` 零错误；`js/core.js` 暴露 `window.ApplianceSDK` 供同源插件脚本调用）；CSP `script-src 'self'` 严禁 `'unsafe-inline'`，HTML 与 JS 模板严禁任何内联 `<script>` 与内联 `on*=` 句柄（统一走 `data-action`/`data-change` 事件委托）；严禁在 `index.html`/`i18n.js`/`js/*.js` 中硬编码版本号；`i18n.js` 的 EN/ZH 键必须 100% 对称且与 HTML/JS 引用零缺失。

---

## 四、测试、构建与发布门禁

- **提交前强制预检**：每次实质性修改提交前，必须运行并全量通过：
  ```bash
  bash tools/verify-release.sh --pre-build
  ```
  （依次校验零 `.pyc`、纯 LF、shebang/`+x`、`sh -n`/`bash -n`、`node --check`、无硬编码版本、`pyflakes` 与全量 `tests/test_v4_appliance.py`）。
- **测试随改随补**：任何功能新增、接口变更或 Bug 修复，均须在 `tests/test_v4_appliance.py` 补充对应的单元测试或 UI 回归断言。
- **正式固件构建与签名发布流程**：
  1. `lb clean && lb config && lb build`（日志写入 gitignore 的 `build-YYYYMMDD-HHMMSS.log`，检查退出码）；
  2. 使用 `unsquashfs -cat` 抽检核心变更文件 MD5 与 `config/includes.chroot/` 一致；
  3. 签名打包：`OTA_SIGNING_KEY=/root/.config/debian-kvm-live/ota-signing.key bash tools/build-disk-image.sh`（正式发布严禁使用 `ALLOW_UNSIGNED_BUILD=1`）；
  4. 发布前运行全量门禁 `bash tools/verify-release.sh`（产物新鲜度、SquashFS `<= 320 MiB`、initrd `<= 50 MiB`、`.img.gz` 新于 SquashFS、`package-lists` ↔ `chroot` dpkg 对齐）。

---

## 五、绝对禁止的操作（安全红线）

1. **严禁自动执行高危物理盘写操作**：涉及 `dd`、`sgdisk`、`parted`、`mkfs` 操作真实物理块设备时，只能先做只读探测并生成命令由用户确认设备号（`/dev/sdX`）后执行，绝不擅自运行（`tools/build-disk-image.sh` 仅限 `/tmp` 稀疏文件 loop 设备）。
2. **严禁硬编码或泄漏敏感密钥与凭据**：不得将真实 WireGuard 私钥、root 密码、代理订阅/密钥、远端备份凭证、生产 SSH Host Key、TLS 私钥、OTA 签名私钥（`ota-signing.key`）或测试宿主机 IP/凭据写入仓库或 `config/includes.chroot/`（只读层仅允许内置公钥 `ota-pubkey.pem`），且严禁在命令输出或日志中打印私钥内容。
3. **严禁未经授权改动线上测试宿主机**：除非用户明确指令或处于当前显式联调流程中，否则不得擅自向局域网测试机推送文件、修改配置或重启服务。
4. **严禁直接删除运行中的 OverlayFS 增量层**：恢复出厂必须通过写入 `/v2/.factory-reset` 标记并在 `initramfs` 阶段清理。
5. **严禁在 chroot 钩子中使用通配符 `apt-get purge gcc*`**：必须仅卸载显式编译工具链包，保留 `gcc-14-base`。
6. **严禁在 `config/includes.chroot/` 中遗留 `__pycache__` 或 `.pyc` 缓存文件**：语法校验与测试必须使用 `PYTHONDONTWRITEBYTECODE=1` / `python3 -B` 或临时路径并清理。
7. **严禁破坏全内存只读防磨损不变量**：不得将 `systemd-journald` 改为 `persistent`/`auto`、不得在内核参数加回 `live-boot` 的 `persistence`、不得在运行时保留 U 盘常驻挂载。

---

## 六、Git 提交与变更追溯规范

- **Conventional Commits**：提交信息使用规范前缀（`feat(...)`/`fix(...)`/`build(...)`/`refactor(...)`/`docs(...)`/`test(...)`）；提交前确认 `git status` 不含 `*.key`、`*.log`、`*.img.gz` 与临时产物。
- **变更追溯**：每次完成实质性代码、架构、安全、构建或 UI/UX 变更后，必须在 `docs/designs/CHANGELOG.md` 顶部按日期倒序追加一条简洁记录（包含：**原因**、**变更**、**关键文件**、**验证**），便于后续追溯定位。
