# 设计与实现变更记录（Changelog）

本文件位于 `docs/designs/`，记录每次实质性代码、架构或文档变更的简洁摘要，便于后续追溯与问题定位。

## 记录规范

- 按日期倒序追加，**每次实质性提交/变更**补充一条；
- 每条保持简练，写清四要素：**变更项**、**原因/动机**、**关键文件**、**验证结果**；
- 仅记录架构/功能/安全/UX 变更，不粘贴大段代码或冗余过程。

---

## 2026-12-10 (`v4.7.6` · 未提交工作区)

### 安全加固：彻底修复 P1-H 慢连接单行滴灌绕过 & P1-F 水合 fail-closed
- **原因**：
  - `appliance-web` 先前的 `_HeaderDeadlineReader` 仅在 `parse_request()` 中包裹 `BufferedReader.readline()`，请求行阶段未受控且单行慢速字节滴灌可绕过 30s 总超时；
  - `appliance-hydrate` 在 initramfs 缺少 `sha256sum` 时会静默跳过校验（fail-open），且残留无用参数 `alt_tar`/`alt_sha`。
- **变更**：
  - `appliance-web` 新增底层 `_DeadlineSocketIO(io.RawIOBase)` 包装无缓冲 socket I/O，在每次 `readinto()` 前按单调时钟 `HEADER_READ_TIMEOUT`（30s）重算 socket timeout，并在 `handle_one_request()` 入口即启用、覆盖「请求行 + 全部 Header」（部分慢发返回 `408`，空连接超时静默关闭，进入请求体/WebSocket 前解除）；
  - `appliance-hydrate` 显式要求 `command -v sha256sum`，缺失即拒绝解压（fail-closed），清理死参数 `alt_tar`/`alt_sha`；
  - 新增 2 项回归测试（单行请求行/Header 字节滴灌 408 + keep-alive 正常复用、`appliance-hydrate` 缺 sidecar/缺 `sha256sum` 拒绝解压），并同步 `v4-slim-manifest-gateway.md`。
- **关键文件**：`config/includes.chroot/usr/local/sbin/appliance-web`、`config/includes.chroot/etc/initramfs-tools/scripts/init-bottom/appliance-hydrate`、`tests/test_v4_appliance.py`、`docs/designs/v4-slim-manifest-gateway.md`。
- **验证**：`tools/verify-release.sh --pre-build` 全门禁通过（68/68 单测）。

### UI/UX：P1 轮询生命周期治理与墙钟对齐倒计时
- **原因**：`app.js` 存在 11 处分散的裸 `setInterval`，后台标签页持续轮询、慢网下请求易堆积、`con-logs` 切子页不停止且切回不恢复、回滚横幅在后台节流时倒计时漂移。
- **变更**：
  - 引入集中式 `Pollers` 管理器（递归 `setTimeout` + `inFlight` 守卫 + 代际号 `gen`），收口全部 8 个异步轮询（`ifaceStats`/`gwTel`/`ssShare`/`vmStats`/`vmCommit`/`logs`/`ota`/`otaUpload`）；
  - 接入 `visibilitychange`（隐藏暂停、回前台立即刷新并经 `onResume` 重置速率基准）与 `pagehide` 统一销毁；
  - `switchTab`/`switchSubTab` 统一改为 `Pollers.pruneInactive()`，修复 `con-logs` Live Tail 生命周期泄漏与恢复失效；
  - 网络 90s / 防火墙 60s 回滚横幅及首启 4s 自动重启倒计时改为墙钟截止时间戳 `deadlineMs` 计算，登出/401 同步清理。
- **关键文件**：`config/includes.chroot/usr/local/share/appliance-web/app.js`、`docs/COLLABORATION_DESIGN.md`。
- **验证**：`app.js` 剩余 `setInterval` = 0；Node 行为测试通过；`tools/verify-release.sh --pre-build` 全门禁通过（66/66 单测）。

### UI/UX：P0 统一主题化确认/输入弹窗（清除原生对话框）
- **原因**：27 处原生 `confirm()` + 1 处 `prompt()` + 1 处 `alert()` 破坏主题一致性，且其中 6 处为硬编码英文，高危删除无防误触保护。
- **变更**：
  - 新增复用 `#modalConfirm` 的 Promise 组件 `confirmAction()` 与 `promptAction()`（支持 `{zh, en}` 双语对象、危险/中性样式、焦点陷阱、Escape/遮罩关闭自动 resolve）；
  - 替换全部 30 处原生弹窗（JSON 语法错误改为 `showToast`），补齐双语；
  - 删除自定义 nftables 表与删除虚拟机启用 `requireTyped`（需键入资源名确认）。
- **关键文件**：`index.html`、`app.css`、`app.js`、`i18n.js`、`docs/COLLABORATION_DESIGN.md`。
- **验证**：原生 `confirm`/`prompt`/`alert` 残留 = 0；`node --check` + 66/66 单测（含 i18n 键对齐）通过。

### 文档同步与 README 精简
- **原因**：两份设计文档仍含 `v4.7.5` 旧引用、失效符号 `escHtml()`、过时 `/api/auth/state` 载荷及与现状有偏差的理想化描述；`README.md` 偏冗长。
- **变更**：
  - 精简重写 `README.md`（182 行，保留核心特性、三层模型表、架构图、快速上手、源码构建与文档导航）；
  - 同步 `docs/designs/v4-slim-manifest-gateway.md` 与 `docs/COLLABORATION_DESIGN.md` 至 `v4.7.6`（`appinfo.py`、门禁 5b、`esc()`、`TestApplianceWebGuards`、`/api/auth/state` 返回 `version`），并如实标注待加固项（水合 fail-open、无 tar 上限、umount 静默失败、grow-persistence 未持锁）。
- **关键文件**：`README.md`、`docs/designs/v4-slim-manifest-gateway.md`、`docs/COLLABORATION_DESIGN.md`。
- **验证**：两文档 `v4.7.5`/`escHtml` 残留 = 0；LF 检查与围栏配对通过。

### 版本号单一数据源收口（Issue #16）
- **原因**：版本号硬编码散落在后端回退值、User-Agent、RouterOS 脚本注释及 3 个前端文件中，升版极易遗漏。
- **变更**：
  - 新增共享模块 `usr/local/lib/appliance-web/appinfo.py`（统一读取 `/etc/appliance/version`，回退 `0.0.0`），供 `appliance-web`、`ota_mgr`、`remote_backup_mgr`、`gateway_mgr` 调用；
  - Web UI 清除全部版本字面量，经 `/api/auth/state` 与 `/api/status` 运行时注入（含 `i18n.js` `{ver}` 占位替换）；
  - 新增发布门禁 `tools/verify-release.sh`（门禁 5b 阻断 web 资产中出现版本字面量）。
- **关键文件**：`usr/local/lib/appliance-web/appinfo.py`、`usr/local/sbin/appliance-web`、`ota_mgr.py`、`remote_backup_mgr.py`、`gateway_mgr.py`、`index.html`、`i18n.js`、`app.js`、`tools/verify-release.sh`、`tests/test_v4_appliance.py`。
- **验证**：`config/includes.chroot/` 内仅 `/etc/appliance/version` 含版本字面量；66/66 单测通过。

### 安全性与发布前加固（HTTPS 8443 / 严格校验 / 回滚同步 / PTY 内存上限）
- **原因**：补齐 `v4.7.6` 镜像构建前的安全边界与回滚状态一致性。
- **变更**：
  - `appliance-web.service` 默认启用双栈 `--port 8080 --tls-port 8443`，`nftables.conf` 与 `wg_fw_mgr.py` 放行 RFC1918/链路本地 8443，`kvm-host.list.chroot` 加入 `openssl`；
  - `persist.manifest` 与 `DEFAULT_MANIFEST` 纳入 `etc/appliance/tls` 和 `etc/appliance/ota-pubkey.pem`；
  - `appliance-hydrate` 与 `persistence_mgr._verify_file_sha256(strict=True)` 缺 `.sha256` sidecar 一律拒绝；
  - `network_mgr` / `wg_fw_mgr` 通过 `has_state_file` 同步外部 systemd 回滚状态文件；
  - `pty_ws.py` 将瞬态终端 scope 内存上限从 `infinity` 收紧为 `1536M`。
- **关键文件**：`appliance-web.service`、`nftables.conf`、`persist.manifest`、`appliance-hydrate`、`persistence_mgr.py`、`network_mgr.py`、`wg_fw_mgr.py`、`pty_ws.py`、`kvm-host.list.chroot`。
- **验证**：`tools/verify-release.sh --pre-build` 全门禁通过。

---

## 历史基线提交（Git History）

- `308fbf2` — **fix(pty,ui)**：移除 `systemd-run --scope` 无效的 `OOMScoreAdjust` 参数，全局 `ok` 提示支持自动隐藏。
- `d04ba02` — **chore(release)**：`/etc/appliance/version` 升级至 `v4.7.6`。
- `6c5a710` — **docs**：新增 `README.md` 与 `docs/COLLABORATION_DESIGN.md`，同步 `v4.7.5+` 基线文档。
- `ad434d2` — **feat**：初始导入 Debian KVM Live Appliance（`v4.7.5` + Batch 1 & 2 安全、可靠性与密码学加固基线）。
