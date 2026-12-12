# 外部审计报告（DeepSeek-flash v4.1）逐项核验评估与修复指导（2026-12-12）

- **评估基线**：仓库提交 `e19b536`（`93/93` 单测通过，`tools/verify-release.sh --pre-build` 全绿）。
- **核验范围**：逐条实证复核外部报告提出的全部 **20 项发现**（`P1-1 ~ P1-2`、`P2-1 ~ P2-9`、`P3-1 ~ P3-9`），以源码行号、文件系统现状与实测结果为依据，区分 **完全属实 / 部分夸大或误判 / 架构权衡**，并给出符合本项目架构红线（零外部运行依赖、只读防磨损、无显示器局域网首启友好）的修复指导。

---

## 一、 总体评估结论

这份外部报告整体质量**很高**，尤其抓出了多处此前三轮内部审计未覆盖的系统级/全链路问题（最突出的是 **P2-2 每次开机 rw+fsck 启动分区违背防磨损基准**、**P2-9 hydrate 出厂重置失败仍谎报成功**、**P1-1 缺 `.img.gz` 与包清单差集门禁**、**P2-1/P2-6 分流规则静默丢弃**、**P2-8 `build-info.json` 陈旧源**）。

同时，核验中也发现报告存在 **4 处事实偏差或与项目基准冲突的建议**，修复前必须先校正，避免“修出新回归”：

1. **P2-3（夸大）**：报告称在“系统升级”页会每 1.5s 反复 `mount/umount` 并抢 `appliance_lock`。源码核实：`app.js:10293-10299` **仅在 `prog.running === true`（正在升级）时才启动 1.5s 轮询**，空闲即 `Pollers.stop("ota")`；且升级期间 `ota_mgr.py:336` 直接走 `_LAST_SLOTS_CACHE` **不加锁、不挂载 FAT32**。真实残留问题是：`find_boot_device()` 位于 fast-path 之前（升级中仍每 1.5s fork `blkid`）以及非运行态缺少 TTL 缓存。
2. **P3-1（逻辑方向反了）**：报告称 `min(until)` 会把已封禁条目挤出表。实测推导：未封禁 IP 的 `wait_s = 0`（`until = now`），已封禁 IP 的 `until = now + 15..300`，因此 `min(until)` 淘汰的是 `until` **最小**的条目，实际上**保护**了已封禁条目；真正受影响的是 `u <= now` 清理会抹掉未满 5 次阈值的慢速尝试计数。
3. **P1-2（已拍板：保持现状 / Won't Fix，不再讨论）**：报告建议将 pre-init 限定到回退网段 `10.254.1.0/24` / `169.254/16`，这会破坏无显示器 DHCP 首启流程；经产品维护者确认，pre-init 本身属于维护人员管控下的首次初始化操作，无需复杂化，**明确保留现状，后续审计不再重复提议或讨论**。
4. **P2-5（方案建议违背零外部依赖/精简红线）**：报告建议引入 `age`/`gpg` 加密。本项目已内置 `openssl` 且严控 SquashFS 体积与外部依赖，备份加密应直接复用 `openssl enc -aes-256-cbc -pbkdf2`（或 PBKDF2 + HMAC），且仅作用于**手动导出下载与远端备份**（本地 U 盘 `/v2/state.tar.gz` 需支持 `initramfs` 无人值守启动水合，不能要求开机输口令）。

> 另附两处微小事实勘误：`verify-release.sh` 的 `Stale build` 门禁早在 `627c831` 已存在（非 `e19b536` 新增，仅因尚未执行重建）；`app.js:105` + `i18n.js:607/1229` 的 `protoBadge` 已在 tooltip 中提及 HTTPS `:8443`（但主入口确实全部只展示 HTTP `:8080`）。

---

## 一·五、修复状态（2026-12-12 全量执行完毕）

**E-01 ~ E-14 除 E-09（已拍板 Won't Fix）外全部修复完成**，新增回归测试 `TestExternalAuditFixes`（单测 93 → **109 全绿**，`verify-release.sh --pre-build` 全门禁通过）：

| 项 | 状态 | 落地摘要 |
| :-- | :-- | :-- |
| E-01 | ✅ | `confirm_current_slot()` 先 `ro` 读 `grubenv` 判稳早退；仅真正提升 slot 才 `rw + fsck`；新增 `invalidate_ota_status_cache()` |
| E-02 | ✅ | `appliance-hydrate` 仅在 `remount,rw` 成功且标记确删后写 `blank/factory-reset`；失败写 `degraded/factory-reset-failed`；`save_state()` 拒绝名单扩为 `("blank", "error", "degraded")` |
| E-03 | ✅ | `verify-release.sh` 新增 7b（`.img.gz` 不得旧于 `filesystem.squashfs`）与 7c（包清单 ↔ `chroot` dpkg 差集门禁，白名单豁免故意剔除的编译工具链）；已实测能抓出 `rsync` 缺失 |
| E-04 | ✅ | `build-disk-image.sh` 校验 chroot ↔ 源码版本号一致；`build-info.json` 无条件重打 `version/built_at` 并追加 `squashfs/vmlinuz/initrd` SHA-256 与 `layout_version` |
| E-05 | ✅ | 新增 `expand_split_rules_with_warnings()`（丢弃规则并入 `compile_gateway_profile()["warnings"]`，前端 toast）+ `preview_engine_switch()` 与 `GET /api/proxy/split-rules/switch-preview`；`#gwEngineSel` 跨桶切换前弹确认，取消则回退选择 |
| E-06 | ✅ | `#splitNewType` change 联动：编辑多类型规则时展示目标类型既有值；域↔CIDR 跨族切换清空并切换 i18n placeholder（同族保留文本） |
| E-07 | ✅ | `web_system.TLS_PORT` 全局（main 注入）；状态 JSON / `/run/issue.d` / UDP 发现 / `discover-appliance.py` 全链路输出 `tls_port` + `https_url`；`protoBadge` 显示 “HTTP + HTTPS” 且可点击直开 |
| E-08 | ✅ | 新模块 `backup_crypto.py`（`openssl enc -aes-256-cbc -pbkdf2 -iter 200000`，`APPLNC1` 信封魔数，口令经 `-pass env:` 不落命令行/磁盘）；导出/远端推送可选加密（流式，镜像包不全量入内存）；导入自动识别信封并提示口令（`X-Backup-Passphrase`）；`<a>` 下载经一次性 `export-token` 桥接（过期/无效 → 410，绝不静默降级明文）；远端配置新增 `encrypt/encryption_passphrase`（入 `SECRET_FIELDS`）；导出弹窗增加敏感内容警告；本地 `/v2/state.tar.gz` 仍永不加密 |
| E-09 | ⛔ | **已拍板 Won't Fix，永久关闭** |
| E-10 | ✅ | `get_ota_status()` fast-path 不再 fork `blkid`；空闲路径 10s TTL 快照缓存（`verify_standby_hashes=True` 永不读/写缓存）；`_set_ota_state()` 内部统一失效缓存（覆盖 start/staged/error 全部迁移） |
| E-11 | ✅ | `_do_POST_impl()` 在 `_read_json()` 前对非白名单路径 `_require_auth()`；`FAILED_ATTEMPTS` 满表淘汰键改为 `(未封禁优先, until, cnt)`，绝不误伤高频攻击者记录 |
| E-12 | ✅ | `ensure_self_signed_tls_cert(..., force=False)`；first-boot 改名后若证书 SAN 不含 `<new>.local` 则强制轮换（`_tls_cert_matches_hostname` 解析失败视为不匹配 → 轮换） |
| E-13 | ✅ | `pty_ws` 先 `Popen` 成功再发 101（失败回 500，无幻影 WebSocket）；`appliance-ota-confirm` 增加 `http://127.0.0.1:8080/api/auth/state` 探活（5×3s，可选服务不作否决）；3 处 `wg_fw_mgr.py` 过期注释改为 `fw_nft.py / fw_rules.py` |
| E-14 | ✅ | `generate_rsync_ssh_key()`（`ssh-keygen -t ed25519`，0700/0600，拒绝覆盖既有密钥）+ `POST /api/backup/remote/genkey`；UI「生成密钥」按钮自动回填路径并展示公钥供复制 |

**验证**：`PYTHONDONTWRITEBYTECODE=1 python3 -W error::ResourceWarning -m unittest tests.test_v4_appliance` → 109/109 OK、零 `ResourceWarning`；`bash tools/verify-release.sh --pre-build` → ALL GATES PASSED；`backup_crypto` 加解密/错误口令/流式往返实测通过；全部 shell/JS 语法检查通过；`config/includes.chroot/` 无 `__pycache__`/`.pyc` 残留。

---

## 二、 20 项发现逐条核验矩阵

| 报告项 | 核验结果 | 校准级别 | 实证摘要 |
| :--- | :--- | :--- | :--- |
| **P1-1** 旧固件 + 缺门禁 | **核心属实** | **P1（发布阻塞）** | `filesystem.squashfs`（12-11 07:48）、`debian-kvm-v4.7.6-amd64.img.gz`（12-11 08:01）、`chroot` 仅 12 旧模块且无 `usr/bin/rsync`；`verify-release.sh` 确实不检 `.img.gz` 与包清单差集 |
| **P2-2** 每次开机 rw+fsck 启动盘 | **100% 属实** | **升格 P1（违背防磨损红线）** | `ota_mgr.py:1057` 先 `mount_boot_partition("rw")` → `:194` 先跑 `fsck.vfat -a` + `rw,flush` + `os.sync()`，早退判断放在 rw 挂载之后 |
| **P2-9** hydrate 重置谎报成功 | **100% 属实** | **高优先 P2** | `appliance-hydrate:129-136` 的 `write_status "blank" "factory-reset"` 在 `if mount -o remount,rw` 块外，写保护盘失败时仍报成功且残留 `.factory-reset` |
| **P1-2** pre-init 免认证写 + 自开重启闸门 | **已拍板：保持现状（Won't Fix）** | **不修改 / 永久关闭** | 维护人员管控下的初始化操作，刻意保持无显示器即插即用简洁流程，**后续不再讨论** |
| **P2-1** 失效分流规则静默丢弃 | **100% 属实** | **P2** | `gw_splitrules.py:452` 仅 `log.warning + continue`，`compile_gateway_profile()` 未将丢弃规则汇入 `warnings` |
| **P2-6** 切换引擎静默禁用分流规则 | **100% 属实** | **P2** | `split-rules.json` 双引擎共享，`sing-box ↔ mirage-rs` 切换时无预检提示（与 P2-1 联动修复） |
| **P2-4** HTTPS 已开但全站只宣传 HTTP | **基本属实** | **P2** | `web_system.py:132`、`update_console_issue()`、`appliance-web:2260`、`discover-appliance.py:132` 仅输出 `http://...:8080`；8443 登录拿 `Secure` Cookie 切 8080 看似掉线 |
| **P2-7** 分流切 `#splitNewType` 不处理 textarea | **100% 属实** | **P2** | `app.js` 无 `#splitNewType` 的 `change` 事件；跨类切换（域名 → CIDR）残留旧文本直接报 `invalid CIDR` |
| **P2-8** `build-info.json` 取自 chroot 可能陈旧 | **100% 属实** | **P2** | `build-disk-image.sh:51,200` 直接拷 `${CHROOT_DIR}/etc/appliance/build-info.json`，重跑 `lb binary` 或单跑脚本时可能与 `binary/live/` 脱节 |
| **P2-5** 导出/远端备份含大量私钥无加密 | **100% 属实** | **P2（用 openssl 实现）** | `persist.manifest` 含 `credentials.shadow`、`wireguard`、`remote-backup.json`、`etc/appliance/tls`、`etc/appliance/rsync-ssh`，导出与远端推送均为明文 tar |
| **P2-3** OTA 状态轮询 1.5s 挂载抖动 | **部分夸大** | **降级 P3** | 空闲不轮询、升级中不加锁不挂载；仅需把 `find_boot_device()` 挪到 fast-path 后 + 非运行态加 10s TTL 缓存 |
| **P3-1** `FAILED_ATTEMPTS` 驱逐稀释封禁 | **方向误判** | **低 P3** | `min(until)` 实际保护已封禁条目；仅优化为优先淘汰过期且低计数条目即可 |
| **P3-2** `_read_json()` 早于 `_require_auth()` | **100% 属实** | **P3** | `appliance-web:1318` 在认证前即解析最多 1 MiB JSON，可提前做认证门卫（白名单 `/api/first-boot`、`/api/auth/login`） |
| **P3-3** 3 处注释残留 `wg_fw_mgr.py` | **100% 属实** | **P3（快修）** | `nftables.conf:2`、`98-appliance-gateway.conf:2`、`appliance-proxy-tproxy:5` |
| **P3-4** `verify-release.sh` 不核包清单 | **100% 属实** | **并入 P1-1** | 归入发行门禁补齐 |
| **P3-5** 改主机名后 TLS 证书不重签 | **100% 属实** | **P3** | `apply_hostname()` 不轮换 `/etc/appliance/tls/server.crt`，`ensure_self_signed_tls_cert()` 见文件即复用 |
| **P3-6** `pty_ws.py` 先发 101 再起 scope | **100% 属实** | **P3** | `pty_ws.py:171-208` 先发 `101 Switching Protocols` 再 `Popen`，启动失败只能闪断 |
| **P3-7** `ota-confirm` 判据单一 | **属实（需谨慎）** | **P3** | 仅查 `appliance-web` active；可增加本机 HTTP `/api/auth/state` 200 探活，但**不可**把可选业务服务纳入否决项 |
| **P3-8** `rsync-ssh` 无 UI 密钥入口 | **100% 属实** | **P3（UX 增强）** | 建议提供「一键生成专用 ed25519 密钥对并展示公钥」，避免用户手动搬运私钥 |
| **P3-9** `switch_proxy_engine` 回写 `profile.json` | **设计行为（非缺陷）** | **不修改** | `sing-box` 与 `sing-box-ebpf` 共用一份 `profile.json`，切换时同步 `engine` 字段为预期行为 |

---

## 三、 分批次可执行修复指导（编号 E-01 ~ E-14）

### 批次 A：P1 / 架构红线与启动可靠性（重建固件前必做）

#### E-01（对应 P2-2，升格 P1）：`confirm_current_slot()` 改为先只读判稳、按需才 `rw + fsck`
- **位置**：`config/includes.chroot/usr/local/lib/appliance-web/ota_mgr.py:1051-1071`
- **修复步骤**：
  1. 在 `with persistence_mgr.appliance_lock():` 内，**首先**以 `mount_boot_partition("ro", device=boot_dev)` 只读挂载读取 `grubenv`；
  2. 若 `ge.get("active_slot") == running and ge.get("boot_ok") == "1" and not ge.get("try_slot")`，**立即返回** `{"ok": True, "changed": False, ...}`（整个正常开机周期对启动分区零写、零 `fsck.vfat`）；
  3. 仅当确实需要转正（`try_slot` 非空或 `boot_ok != "1"` 或 `active_slot != running`）时，退出 `ro` 上下文后再进入 `mount_boot_partition("rw", device=boot_dev)` 写入 `grubenv`；
  4. 同步失效 OTA 状态缓存（配合 E-08）。
- **单测**：mock `mount_boot_partition`，断言已确认状态只调用一次 `mode="ro"`、**零次 `mode="rw"`**；待确认状态先 `"ro"` 后 `"rw"` 并写 `boot_ok=1`。

#### E-02（对应 P2-9，高优先 P2）：`appliance-hydrate` 出厂重置失败不谎报成功
- **位置**：`config/includes.chroot/etc/initramfs-tools/scripts/init-bottom/appliance-hydrate:127-138`
- **修复步骤**：
  1. 将 `write_status "blank" "factory-reset" "${DEV}" "Factory reset completed"` 移入 `if mount -n -o remount,rw "${MNT}" 2>/dev/null; then` 成功分支内部，并在 `rm -f` 与 `sync` 成功后检查 `[ ! -f "${V2}/.factory-reset" ]`；
  2. 新增 `else` 分支：写 `write_status "degraded" "factory-reset-failed" "${DEV}" "Factory reset failed: persistence partition is read-only or write-protected"` 并 `klog` 告警（保持现有 state 不被假装清空，用户和 `save_state()` 都能看到真实原因）。
- **验证**：`sh -n` 通过；在 `tests/test_v4_appliance.py` 中用静态断言 + shell 子进程模拟检查 `write_status` 位于 `if ... else` 两支内。

#### E-03（对应 P1-1 + P3-4）：补齐 `verify-release.sh` 两条发布门禁 + 升版重建流程
- **位置**：`tools/verify-release.sh`（第 7 节 Full-mode gates）、`config/includes.chroot/etc/appliance/version`
- **修复步骤**：
  1. **门禁 7b（`.img.gz` 新鲜度）**：Full-mode（非 `--pre-build`）下，根据 `config/includes.chroot/etc/appliance/version` 定位 `debian-kvm-${VER}-amd64.img.gz`：
     - 文件必须存在；
     - 文件 mtime 必须 `>= binary/live/filesystem.squashfs`（用 `[ "${IMG}" -nt "${SQUASHFS}" ] || [ "${IMG}" -ef ... ]` 或 `stat -c '%Y'` 比较），防止重建了 squashfs 却忘跑 `build-disk-image.sh` 发出陈旧 `.img.gz`；
  2. **门禁 7c（包清单 ↔ chroot 差集校验）**：Full-mode 下若 `chroot/var/lib/dpkg/status` 存在，解析 `config/package-lists/*.list.chroot` 中去除注释/空行/条件行后的包名，对比 `dpkg-query --admindir=chroot/var/lib/dpkg -W -f='${Package}\n'`（排除构建钩子刻意卸载的过渡包如 `build-essential`、`dkms`、`r8168-dkms`、`r8125-dkms`、`linux-headers-amd64`、`ifupdown`、`dhcpcd-base`），差集非空直接 `fail`（本次就能第一时间抓到缺失的 `rsync`）；
  3. **版本号升级（待用户确认重建时执行）**：将 `config/includes.chroot/etc/appliance/version` 升至 `v4.7.7`（避免与已外发的 12-11 `v4.7.6` 镜像同名不同物），然后按红线执行：
     `sudo lb clean --purge && sudo lb build && sudo bash tools/build-disk-image.sh && bash tools/verify-release.sh`。

#### E-04（对应 P2-8）：`build-disk-image.sh` 生成新鲜、与 `binary/live/` 对齐的 `build-info.json`
- **位置**：`tools/build-disk-image.sh:46-55, 195-218`
- **修复步骤**：
  1. 版本号校验：若 `chroot/etc/appliance/version` 与 `config/includes.chroot/etc/appliance/version` 不一致，直接中止报错（防止打包版本错乱）；
  2. `build-info.json` 必须包含来自当前 `binary/live/` 的实时字段：`version`、`layout_version: 1`、`built_at`（取 `filesystem.squashfs` 的 UTC mtime 或当前打包时间，而非陈旧 chroot 时间）、`kernel`（优先从 `binary/live/vmlinuz` 指向/解析或 `chroot/lib/modules` 核验）、`squashfs_sha256`、`vmlinuz_sha256`、`initrd_sha256`；若 `chroot/etc/appliance/build-info.json` 含 `ebpf_sha256` 等额外元数据可合并保留，但版本与时间戳以当前 `binary/live/` 为准。

---

### 批次 B：P2 核心功能、分流一致性与安全体验

#### E-05（对应 P2-1 + P2-6）：失效分流规则显式告警 + 切换引擎前预检
- **位置**：`gw_splitrules.py`（`expand_split_rules`）、`gw_profile.py`（`compile_gateway_profile`）、`gw_proxy.py`（`switch_proxy_engine` 或新增预览接口）、`app.js`
- **修复步骤**：
  1. `gw_splitrules.py` 新增 `expand_split_rules_with_warnings(profile) -> tuple[list, list]`（保持原 `expand_split_rules(profile) -> list` 向后兼容现有单测），每条因目标不在 `valid_tags` 而跳过的已启用规则产出清晰 warning：`Split rule '{name}' skipped: target '{target}' is unavailable on engine '{eng}'`；
  2. `gw_profile.compile_gateway_profile()` 改调 `expand_split_rules_with_warnings(norm)`，将跳过告警合并到返回的 `warnings` 列表（于是总览、保存、分流应用、订阅刷新都会通过 API + UI toast 明确提示）；
  3. 切换引擎时（`gw_proxy.switch_proxy_engine` 返回体增加 `dropped_split_rules` 列表与数量，或前端在切换前用 `/api/proxy/split-rules?engine=<target>` 预检）：若有规则将在目标引擎失效，通过 `confirmAction()` 弹窗告知具体数量与名称后再执行切换。

#### E-06（对应 P2-7）：分流表单 `#splitNewType` 切换联动处理
- **位置**：`config/includes.chroot/usr/local/share/appliance-web/app.js`、`index.html`、`i18n.js`
- **修复步骤**：
  1. 为 `#splitNewType` 绑定 `change` 事件：
     - 若处于编辑态且 `splitEditingRule.match[newType]` 已有值，加载对应值（让多类型规则可查看/编辑其他类型）；
     - 否则，当发生跨类切换（`ip_cidr` ↔ 域名类 `domain`/`domain_suffix`/`domain_keyword`）时，清空 `#splitNewValues`（避免域名残留触发 `invalid CIDR`），并更新 `placeholder` 为对应示例（如 `example.com` vs `1.2.3.0/24`）；
     - 域名三类之间互切（如 `domain_suffix` ↔ `domain`）保留当前输入值（这正是用户最常见的“把后缀匹配改为精确域名”操作！）。
  2. 同步中英文 `i18n.js` placeholder 键（保持 `en`/`zh` 100% 对齐）。

#### E-07（对应 P2-4）：全链路暴露 HTTPS `:8443` 地址并避免 8443→8080 误掉线
- **位置**：`web_system.py`、`sbin/appliance-web`、`tools/discover-appliance.py`、`app.js`、`i18n.js`
- **修复步骤**：
  1. `appliance-web` 启动时把 `tls_port`（如 `8443`）透传给 `update_console_issue(web_port, tls_port)`、`get_system_status(web_port, tls_port)` 和 `run_discovery_responder(udp_port, web_port, tls_port)`；
  2. `/run/issue.d/50-appliance.issue`、UDP 发现 JSON（新增 `tls_port`、`https_url`，保留 `web_url` 向后兼容）、`tools/discover-appliance.py` 同时打印 `https://<ip>:8443`（标注自签名证书）与 `http://<ip>:8080`；
  3. Web UI 顶部 `protoBadge` 在 HTTP 访问且后端启用了 `tls_port > 0` 时设为可点击链接，一键跳转到 `https://<host>:8443`；在 HTTPS 访问时不提供会触发 `Secure` Cookie 丢失的明文 `http://` 链接。

#### E-08（对应 P2-5）：Tier-1 导出与远端备份支持可选 `openssl` 加密 + 敏感内容提示
- **位置**：`pm_backup_stream.py`、`remote_backup_mgr.py`、`sbin/appliance-web`、`app.js`、`i18n.js`
- **设计约束（严格遵守项目红线）**：
  - **零新增外部依赖**：复用系统已安装的 `openssl`（`verify-release.sh` gate 1 已强制要求存在），使用 `openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -salt`（标准 `Salted__` 魔数头，导入时自动识别）；
  - **绝不加密本地 U 盘 `/v2/state.tar.gz`**：保证 `initramfs` 无人值守启动水合无需交互口令；
- **修复步骤**：
  1. 导出备份对话框：明确警示“备份包含 root 密码哈希、WireGuard/TLS/rsync 私钥与远端凭证，请妥善保管”，并提供可选加密口令输入框；若填写口令则经 `openssl enc` 加密输出 `.tar.gz.enc`；
  2. 备份导入：检测前 8 字节 `Salted__`，若为加密包则前端 `promptAction()` 提示输入解密口令，后端解密后再流式校验写入 `/v2/state.tar.gz`；
  3. 远端备份设置（`remote-backup.json`）：新增可选 `encrypt_passphrase`（保存时遮蔽回显），非空时推送前加密、拉取恢复时自动解密。

#### E-09（对应 P1-2）— `[已拍板：保持现状 / Won't Fix · 后续不再讨论]`
- **位置**：`config/includes.chroot/usr/local/sbin/appliance-web:447, 571, 599, 1452`
- **最终决策（2026-12-12，维护者拍板）**：
  - `pre-init` 阶段属于维护人员受控环境下的首次部署/初始化操作，保持当前无显示器即插即用的简洁交互，**不引入**额外令牌、来源网段限制或时间窗复杂度；
  - 维持现有设计现状（保留已有的 RFC1918 防火墙边界与 `_arm_preinit_reboot()` 逻辑），**本项永久归档关闭，后续审计与迭代不再重复讨论**。

---

### 批次 C：P3 健壮性、卫生与体验打磨

#### E-10（对应 P2-3 残留项）：`get_ota_status()` 优化 `blkid` 位置并增加 10s TTL 缓存
- **位置**：`config/includes.chroot/usr/local/lib/appliance-web/ota_mgr.py:311-395`
- **修复步骤**：
  1. 将 `if _OTA_LOCK.locked() or progress.get("running"):` 判断移到 `find_boot_device()` **之前**（升级期间缓存 `boot_device`，不再每 1.5s fork `blkid`）；
  2. 为非运行态的 `get_ota_status(verify_standby_hashes=False)` 增加 10s 内存 TTL 缓存（复用 `_LAST_SLOTS_CACHE` + monotonic timestamp），在 `confirm_current_slot()`、`switch_to_standby_slot()`、OTA 写入结束时立即失效，避免反复切入 OTA 页面唤醒已 U3 挂起的 U 盘。

#### E-11（对应 P3-2 + P3-1）：POST 认证前置与登录失败表淘汰微调
- **位置**：`config/includes.chroot/usr/local/sbin/appliance-web:1318-1326, 1430-1435`
- **修复步骤**：
  1. 在 `_do_POST_impl()` 调用 `self._read_json()` 之前，对除白名单路径（`/api/first-boot`、`/api/auth/login`；以及未初始化且 `_preinit_reboot_armed()` 时的 `/api/system/reboot`）外的所有 POST 路径先执行 `if not self._require_auth(): return`，杜绝未认证 1 MiB JSON 解析；
  2. 登录失败表（`FAILED_ATTEMPTS`）达上限时，先清理已过期且超过窗口的条目；若仍满，按 `(until > now, until, cnt)` 优先淘汰未封禁且计数最低的条目，避免误伤高频尝试记录。

#### E-12（对应 P3-5）：修改主机名后轮换自签名 TLS 证书
- **位置**：`web_system.py`（`apply_hostname`）、`sbin/appliance-web`（`ensure_self_signed_tls_cert`）
- **修复步骤**：
  1. `ensure_self_signed_tls_cert()` 新增 `force: bool = False` 参数；
  2. `apply_hostname(new_hostname)` 改名成功后，若当前自签名证书 CN/SAN 不含 `new_hostname.local`，重新生成自签名证书并提示用户“TLS 证书已按新主机名更新，重启 Web 服务或下次开机生效”（或热重载 `SSLContext`）。

#### E-13（对应 P3-6 + P3-7 + P3-3）：终端握手顺序、OTA 转正探活与过期注释清理
- **位置**：`pty_ws.py:165-215`、`sbin/appliance-ota-confirm`、`nftables.conf:2`、`98-appliance-gateway.conf:2`、`appliance-proxy-tproxy:5`
- **修复步骤**：
  1. `pty_ws.py`：先 `pty.openpty()` + `subprocess.Popen(spawn_cmd, ...)` 确认进程拉起成功，**再**发送 `HTTP/1.1 101 Switching Protocols`；若 `Popen` 失败则关闭 fd 并返回标准 `500` JSON 错误；
  2. `appliance-ota-confirm`：除 `systemctl is-active appliance-web.service` 外，增加本机 `http://127.0.0.1:8080/api/auth/state` 200 HTTP 探活（确认 Python 进程未假死/能正常响应），**严禁**把可选服务（`sing-box`/`mirage-rs`/`libvirtd`）作为转正否决条件；
  3. 清理 3 处注释中的旧模块名 `wg_fw_mgr.py` → 改为对应现行模块 `fw_nft.py` / `fw_rules.py`。

#### E-14（对应 P3-8，可选 UX 增强）：rsync 专用 SSH 密钥一键生成入口
- **位置**：`remote_backup_mgr.py`、`sbin/appliance-web`、`app.js`、`index.html`、`i18n.js`
- **修复步骤**：在远端备份 rsync 配置面板增加「生成专用 SSH 密钥」按钮（后端用 `ssh-keygen -t ed25519 -N "" -f /etc/appliance/rsync-ssh/id_ed25519`），自动填入 `rsync_ssh_key` 路径并只读展示 `.pub` 公钥供用户复制到远端 `authorized_keys`。

---

## 四、 推荐执行顺序与验收门槛

1. **阶段 1（防磨损 & 启动正确性，立即修）**：`E-01`（OTA 只读先判稳）→ `E-02`（hydrate 重置状态）→ `E-04`（build-info 新鲜源）→ `E-03`（verify-release.sh 新门禁）。
2. **阶段 2（分流 & HTTPS & 安全卫生）**：`E-05`（失效分流告警 + 切换预检）→ `E-06`（分流类型切换）→ `E-07`（HTTPS 8443 展示）→ `E-10` / `E-11` / `E-13`。
3. **阶段 3（增强项）**：`E-08`（openssl 可选备份加密）→ `E-12`（改名轮换证书）→ `E-14`（rsync SSH 密钥生成）。*（`E-09` 已拍板保持现状、不再实施）*
4. **阶段 4（升版重建 & 全门禁放行）**：
   - `PYTHONDONTWRITEBYTECODE=1 python3 -W default -m unittest tests.test_v4_appliance` 全绿、零 `ResourceWarning`；
   - `bash tools/verify-release.sh --pre-build` 全绿；
   - 升版至 `v4.7.7` → `sudo lb clean --purge && sudo lb build` → `sudo bash tools/build-disk-image.sh`；
   - **完整执行 `bash tools/verify-release.sh`（不带 `--pre-build`）全绿**后再发布固件。
