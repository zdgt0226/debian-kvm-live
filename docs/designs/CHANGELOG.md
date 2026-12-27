# 设计与实现变更记录（Changelog）

本文件位于 `docs/designs/`，记录每次实质性代码、架构或文档变更的简洁摘要，便于后续追溯与问题定位。

## 记录规范

- 按日期倒序追加，**每次实质性提交/变更**补充一条；
- 每条保持简练，写清四要素：**变更项**、**原因/动机**、**关键文件**、**验证结果**；
- 仅记录架构/功能/安全/UX 变更，不粘贴大段代码或冗余过程。

---

## 2026-12-27 (默认改用 Debian 官方源修复 GitHub CI 钩子断网，并在「系统维护」新增 APT 软件源管理)

- **原因**：`0090-china-apt-mirror.hook.chroot` 无条件将 chroot `/etc/apt/sources.list` 覆写为 `mirrors.tuna.tsinghua.edu.cn`，导致 GitHub Actions 云端构建在执行 `0190-ebpf-buildinfo.hook.chroot` 安装 `clang`/`libbpf-dev` 时解析清华源失败；同时用户希望镜像默认使用 Debian 官方源，并能在运行期按需通过 Web 面板切换内置国内源模板或自定义源。
- **变更**：
  - **构建期默认官方源**：`auto/config` 与 `config/bootstrap` 默认改用 `deb.debian.org` + `security.debian.org`（仍支持本地构建传入 `DEBIAN_MIRROR_HOST=...` 覆盖）；`0090-china-apt-mirror.hook.chroot` 默认仅将官方源升级为 HTTPS，不再硬编码覆写清华源。
  - **运行期 APT 软件源管理**：新增纯标准库模块 `apt_mirror_mgr.py`，内置 5 套模板（Debian 官方源、清华 TUNA、中科大 USTC、阿里云、腾讯云）与严格防注入校验的自定义 URL 模式；原子写入 `/etc/apt/sources.list`（同时移除冲突的默认 `debian.sources`）与 `/etc/appliance/apt-mirror.json`，并将两路径同步纳入 Tier 1 `persist.manifest` 与 `persistence_mgr.DEFAULT_MANIFEST`。
  - **面板接线与回归测试**：`appliance-web` 新增鉴权接口 `GET/POST /api/system/apt-mirror`；`index.html`/`js/tab-system.js`/`i18n.js`/`js/tab-overview.js` 在「系统维护」（`#sub-sys-maint`）新增 `#aptMirrorCard`（右上角应用按钮、内置模板下拉、主源/安全源输入框、实时 `sources.list` 预览，保存后自动触发顶栏「未保存」提示）；`tests/test_v4_appliance.py` 更新镜像默认源断言并新增 `TestAptMirrorManager`。
- **关键文件**：`auto/config`、`config/bootstrap`、`config/hooks/live/0090-china-apt-mirror.hook.chroot`、`config/includes.chroot/etc/appliance/persist.manifest`、`config/includes.chroot/usr/local/lib/appliance-web/{apt_mirror_mgr.py,persistence_mgr.py}`、`config/includes.chroot/usr/local/sbin/appliance-web`、`config/includes.chroot/usr/local/share/appliance-web/{index.html,i18n.js,js/tab-system.js,js/tab-overview.js}`、`AGENTS.md`、`tests/test_v4_appliance.py`、`docs/designs/CHANGELOG.md`。
- **验证**：`bash tools/verify-release.sh --pre-build` 全量 370 项单测与所有门禁通过。

---

## 2026-12-27 (新增 GitHub Actions 自动化预检与统一固件镜像构建发布流水线)

- **原因**：此前固件镜像完全依赖本地手工运行 `lb build`、`tools/build-disk-image.sh` 与 `tools/verify-release.sh`，每次提交后缺乏云端自动验证与自动出包能力。
- **变更**：
  - 新增 `.github/workflows/ci.yml`：对全部分支推送与 PR 在 `debian:trixie` 容器中执行 `tools/verify-release.sh --pre-build`（约 1 至 2 分钟快速反馈）。
  - 新增 `.github/workflows/build-image.yml` 与 `tools/ci-build-in-container.sh`：推送至 `main`（自动忽略纯文档改动）、推送 `v*` 标签或手动 `workflow_dispatch` 时，先跑预检门禁，再于特权 `debian:trixie` 容器内执行 `lb clean --purge && lb config && lb build`、SquashFS 版本抽检、`tools/build-disk-image.sh` 打包与全量 `tools/verify-release.sh` 门禁；构建前预校验 `secrets.OTA_SIGNING_KEY` 与镜像内置 `ota-pubkey.pem` 匹配并在结束时强制 `shred` 清理临时私钥；自动上传 `.img.gz`、`.sha256` 与构建日志产物，`v*` 标签或手动开启 `publish_release` 时仅对已签名固件自动发布 GitHub Release（`v*` 标签无私钥按 Fail-Closed 拦截）。
  - `.gitignore` 追加 `/dist/`；`README.md` 补充 GitHub Actions 自动构建与 `OTA_SIGNING_KEY` Secret 配置说明；`tests/test_v4_appliance.py` 新增 `TestGitHubActionsWorkflows` 回归校验。
- **关键文件**：`.github/workflows/{ci.yml,build-image.yml}`、`tools/ci-build-in-container.sh`、`.gitignore`、`README.md`、`tests/test_v4_appliance.py`、`docs/designs/CHANGELOG.md`。
- **验证**：`tools/ci-build-in-container.sh` 通过 `bash -n` 与纯 LF 检查，YAML 语法经 Python/结构核验，`bash tools/verify-release.sh --pre-build` 全量 368 项单测与所有门禁通过。

---

## 2026-12-27 (标准化 v5 插件开发文档：新建开发手册并统一架构规格与示例排版)

- **原因**：v5 插件框架合入后，面向插件开发者的字段定义、systemd 沙箱约束、Unix Domain Socket 协议、`window.ApplianceSDK` 契约、签名打包与排障步骤分散在架构规格和双语示例中，缺少一份按中文技术文档规范编排的标准开发手册。
- **变更**：
  - 新建 `docs/PLUGIN_DEVELOPMENT.md`：按中文技术文档规范完整沉淀运行模式、持久化边界、`.apkg` 安全限制、`plugin.json`（`api_version: 1`）全量字段表、systemd 沙箱与 Rust/Go Unix Domain Socket 接入骨架、`window.ApplianceSDK` 接口表、受控操作步骤（打包/签名/安装/商店目录发布）、管理接口状态码表与故障排查指南。
  - 标准化改写 `docs/designs/v5-plugin-framework.md`（更新已完成状态、清除空泛黑话、统一标点与留白并关联开发手册）与 `examples/plugins/hello-ddns/README.md`（转为统一中文示例步骤并去除冗余双语重复）；同步更新根目录 `README.md` 的目录结构与文档导航。
- **关键文件**：`docs/PLUGIN_DEVELOPMENT.md`、`docs/designs/v5-plugin-framework.md`、`examples/plugins/hello-ddns/README.md`、`README.md`、`docs/designs/CHANGELOG.md`。
- **验证**：`tech-doc-style-chinese` 排版检查脚本 `lint_copy_rules.py --typography` 全部 3 份插件文档 0 条告警；纯 LF 与 `tools/verify-release.sh --pre-build` 回归通过。

---

## 2026-12-25 (v5 统一插件开发框架与按需插件商店 P1+P2：语言无关宿主、Fail-Closed `.apkg`、`ApplianceSDK` 与打包工具)

- **原因**：用户希望在不膨胀只读 SquashFS、不重写 Python 3 标准库控制面的前提下，提供类似 iStoreOS 的按需插件商店与统一开发框架，使新插件可使用 Rust/Go 单二进制或纯声明式配置接入。
- **变更**：
  - **后端核心与宿主契约（P1）**：新增 `plugin_mgr.py`（纯标准库），实现 `.apkg` 有界安全解压、复用 `ota_mgr.verify_manifest_signature()` 的 Fail-Closed Ed25519 验签、`min_appliance_version` 兼容性门禁、瞬态 cgroup 安装隔离（`systemd-run` + 超时清理）、白名单硬化 systemd unit 渲染（`DynamicUser`/`NoNewPrivileges`/`ProtectSystem=strict`/`MemoryMax`/`LogNamespace=app-plugin-<id>`）、Tier 1 配置 `expected_revision` 乐观锁与纯标准库 `AF_UNIX` HTTP 反向代理（`/run/appliance-plugins/<id>/api.sock`）。
  - **持久化、启动与防火墙联动**：`persist.manifest` 与 `persistence_mgr.DEFAULT_MANIFEST` 同步登记 `etc/appliance/plugins.json` 与 `etc/appliance/plugins`；`pm_boot.py` 在既有开机单次只读 U 盘窗口内水合 `/v2/plugins/*.apkg` 至 `/run/appliance-plugins/<id>/`（不兼容标记 `paused_incompatible`）；`appliance-reconcile-autostart.sh` best-effort 拉起已启用插件（先写 unit、单次 `daemon-reload` 再启动）；`fw_rules.py`/`fw_nft.py` Fail-Soft 联动插件声明端口与 `counter plugin_fw {}`；`appliance-web` 挂载 `/api/plugins/*`、`GET/POST/PUT/DELETE /api/plugins/<id>/x/<subpath>` 与 `/static/plugins/<id>/<relpath>`（strict `is_relative_to`）。
  - **前端 SDK、插件商店 UI 与打包工具（P2）**：`js/core.js` 暴露冻结全局 `window.ApplianceSDK`（含 `registerActions`/`registerPlugin`/`getPlugin`）；新增 `js/tab-plugins.js` 实现已安装插件管理、本地 `.apkg` 上传（缺签名二次确认）、`SchemaFormRenderer` 声明式表单、同源 `ui_script` 动态加载/卸载与远程商店浏览安装；`index.html`/`js/tab-overview.js`/`i18n.js` 完成导航、模态与 EN/ZH 100% 对称接线；新增 Fail-Closed 打包签名脚手架 `tools/build-plugin-pkg.sh` 与参考示例 `examples/plugins/hello-ddns/`；新增架构规格 `docs/designs/v5-plugin-framework.md` 并同步 `docs/COLLABORATION_DESIGN.md` 与 `AGENTS.md`。
- **关键文件**：`config/includes.chroot/usr/local/lib/appliance-web/{plugin_mgr.py,persistence_mgr.py,pm_boot.py,fw_rules.py,fw_nft.py}`、`config/includes.chroot/etc/appliance/persist.manifest`、`config/includes.chroot/usr/local/sbin/{appliance-web,appliance-reconcile-autostart.sh}`、`config/includes.chroot/usr/local/share/appliance-web/{index.html,i18n.js,js/core.js,js/tab-overview.js,js/tab-plugins.js}`、`tools/build-plugin-pkg.sh`、`examples/plugins/hello-ddns/{plugin.json,README.md}`、`docs/designs/{v5-plugin-framework.md,CHANGELOG.md}`、`docs/COLLABORATION_DESIGN.md`、`AGENTS.md`、`tests/test_v4_appliance.py`。
- **验证**：`tests/test_v4_appliance.py` 更新 `TestM5bModularFrontend` 模块链并新增 `TestV5PluginFrameworkBackend`（8 项）与 `TestV5PluginFrameworkFrontendAndTooling`（3 项，含 Node `vm` `ApplianceSDK` 冒烟与 `build-plugin-pkg.sh` -> Ed25519 签名 -> `plugin_mgr.extract_and_verify_apkg` 端到端闭环），`bash tools/verify-release.sh --pre-build` 全量 367 项单测与所有门禁通过。

---

## 2026-12-25 (拆分「备份恢复」与「系统维护」独立子页，简化系统管理信息架构)

- **原因**：原 `#sub-sys-maint` 将 Tier 1 本地备份、U 盘快照、远端备份、Tier 3 虚拟机镜像、主动告警推送、SSH/密码/公钥、USB U3 休眠与系统重启/恢复出厂共 8 张大卡片堆叠于同一页面，滚动过长且每次切页并发触发 6 路接口请求。
- **变更**：
  - `index.html` 与 `i18n.js`：`#tab-system` 子页栏拆分为 `sys-backup`（「备份恢复 / Backup & Restore」，默认激活：Tier 1 导出/恢复、U 盘历史快照、远端配置备份、Tier 3 虚拟机镜像）与 `sys-maint`（「系统维护 / Maintenance」：主动告警推送、SSH 与 Root 密码/公钥、USB 启动盘空闲挂起 U3、重启主机与恢复出厂）四个独立子页（连同 `sys-ota`、`sys-sysctl`）。
  - `js/core.js`、`js/tab-overview.js`、`js/tab-system.js`：将原 `loadSystemBackupTab()` 拆分为 `loadSystemBackupTab()`（备份/快照/远端/镜像）与 `loadSystemMaintTab()`（告警/SSH 公钥/USB PM），按激活子页按需加载；`web_system.py` 将持久化预加载/降级告警深链指向 `sys-backup`。
- **关键文件**：`config/includes.chroot/usr/local/share/appliance-web/{index.html,i18n.js,js/core.js,js/tab-overview.js,js/tab-system.js}`、`config/includes.chroot/usr/local/lib/appliance-web/web_system.py`、`tests/test_v4_appliance.py`。
- **验证**：`tests/test_v4_appliance.py` 新增 `test_system_backup_and_maintenance_subtabs_split` 并同步预加载深链断言；`bash tools/verify-release.sh --pre-build` 全量 356 项单测与所有门禁通过。

---

## 2026-12-20 (代码审计修复第二批 F2：配置原子写与锁内乐观锁收口、网络细粒度 revision、内存/介质/安全边界加固与发布门禁补盲)

- **原因**：第二批交叉审计发现若干残留缺口：`gw_profile.apply_gateway_profile()` 的 revision 校验与落盘分属两个锁域，check-then-write 非原子（A-03/B-04）；`alerts_mgr` 读-合并-写与 `/run` 状态并发读写无锁保护（DF-04①/A-22/B-07）；`gw_proxy.save_proxy_config()` 无锁且缺 fsync（DF-04②）；`gw_bird` nchnroutes 校验失败回滚用非原子 `write_text`（DF-04③）；`fw_nft`/`fw_rollback`/`fw_routing`/`wg_core`/`network_mgr` 仍存在裸 `write_text` 与 `NFT_CONF` 0755 残留（A-04/A-15/A-16/A-19）；`fw_rollback`/`network_mgr` 回滚先清 pending 再拿配置锁，锁超时即丢失回滚状态（A-16）；网络 UI 5 个细粒度写接口缺 revision 贯通（B-05）；`vm_mgr` VFIO 校验失败时静默落盘未规范化 `network.json`（A-20）；conntrack 全量读入 `/proc` 文件与 sysctl 单键更新抹掉其他持久化调优（A-06/A-07）；OTA 启动分区卸载无 lazy 兜底、staging 空间门限偏低（A-09/A-24）；镜像上传无 socket 超时、访问日志泄漏 `token=`、first-boot 无串行锁（A-08/A-12/A-21）；sshd 指令尾注释/大小写可骗过 `== "no"` 守卫（A-13）；smart-select PID 文件复用可误杀无关进程（B-08）；eBPF reconcile 有序比较导致纯顺序变化触发完整重挂（B-17）；告警卡片缺清除密钥入口、历史徽章 title 误用 `escJsStr`、OTA 降级弹窗未提示重新传输（B-06/B-12/B-14）；发布门禁纯 LF 校验只覆盖可执行脚本、`layout_version` 两侧无一致性门禁（B-10/B-11）。
- **变更**：
  - **原子写与锁内乐观锁收口**：`gw_profile.apply_gateway_profile()` 的 `expected_revision` 校验与 `save_gateway_profile()` 合并进同一个 `gw_common._config_lock()` 锁域（依赖 `config_lock()` 同线程重入）；`alerts_mgr.save_alerts_config()` 的 `_read_conf()+_merge_into()+_write_conf()` 全部纳入 `persistence_mgr.config_lock()`，新增模块级 `_RUN_STATE_LOCK` 串行化 `_last_event_epoch`/`_record_state`/`_append_history` 的读改写，`_write_run_json` 改用 `{name}.{pid}.{tid}.tmp` 防并发撞名；`gw_proxy.save_proxy_config()` 整体入锁并 `flush()+fsync()` 后再 `os.replace`；`gw_bird.update_nchnroutes()` 校验失败回滚改为 tmp+fsync+`os.replace`；`fw_nft.mutate_live_set_element`/`delete_live_nft_table`、`fw_rollback._perform_fw_rollback`、`fw_routing.apply_policy_routing_config` 统一改用 `fw_nft._atomic_write_text(..., mode=0o644)`（彻底消除 `write_text` 与 0755 残留），`_perform_fw_rollback` 检查 `nft -f` 返回码并 `log.warning`；`wg_core.save_wg_json()` 改 tmp+fsync+chmod 0600+`os.replace`；`network_mgr` 新增 `_atomic_write_text` helper，`_write_networkd_files` 的全部 `.netdev`/`.network`/`NET_JSON` 统一原子 0644 落盘；**回滚锁序修复**：`fw_rollback._perform_fw_rollback` 与 `network_mgr._perform_rollback` 先取配置锁、持锁后再清 pending 并 unlink 状态文件（锁超时不丢状态）；`fw_routing` 支持锁内可选 `expected_revision`（`check_expected_revision(FW_JSON, ..., "firewall")`，`revision` 仅传输不落盘），`vm_mgr.configure_vfio_binding` 校验失败直接抛 `ValueError`、移除非原子 fallback 写盘。
  - **网络细粒度 revision 贯通（B-05）**：`network_mgr` 的 `add_bridge_simple`/`delete_bridge_simple`/`update_physical_nic_simple`/`upsert_vlan_simple`/`delete_vlan_simple` 接受 `expected_revision` 并透传 `cfg["revision"]` 给 `apply_network_config_async`，响应与幂等 no-op 路径均附最新 `revision`；`appliance-web` 对应 5 个 `/api/network/*` 路由透传 `data.get("revision")` 并捕获 `ConfigRevisionConflict` 返回 409 `REVISION_CONFLICT`（`/api/firewall/routing/apply` 同步补齐）；`js/tab-network.js` 5 项操作（含 quick-transit）提交 `netRevision`、成功后更新、409 时提示并自动 `loadNetwork()`。
  - **内存/介质/安全/体验边界**：`net_diag_mgr.get_conntrack_state` 改逐行流式扫描并设 50,000 行 / 16 MiB 上限（超限标记 `truncated: True`）；`apply_sysctl_config` 在 `config_lock()` 下合并已有 `parse_sysctl_conf(SYSCTL_CONF)` 后原子写盘；`ota_mgr.mount_boot_partition` 5 次 umount 仍忙时 `log.warning` + `umount -l` 兜底（与 `mount_persistence` 对齐），OTA staging 空间门限 380→420 MiB（同步更新两处设计文档）；`appliance-web._handle_image_upload` 设 `settimeout(300.0)`、`log_message` 将 `token=<val>` 脱敏为 `token=***`、新增 `_FIRST_BOOT_LOCK` 串行化 first-boot 检查到写标记全流程（并发请求 409）；`web_sshkeys` 解析 `PasswordAuthentication`/`PermitRootLogin` 先剥 `#` 尾注释、取首 token 并转小写；`gw_smartselect.notify_daemon` 发信号前校验 `/proc/<pid>/cmdline` 含 `appliance-smart-select`（防 PID 复用）；`appliance-sb-ebpf.do_reconcile` 改集合比较，纯顺序变化只走 `do_reload_maps()`；前端 `#alertsCard` 新增 `#alClearSecrets` 复选框（`i18n.js` 补对称键 `al_clear_secrets`，保存后自动取消勾选），`js/tab-system.js` 历史徽章 `title` 改 `esc(detail)`，OTA 降级确认弹窗（URL 拉取与文件上传两处）补充「确认后将重新传输完整固件」提示。
  - **发布门禁补盲**：`tools/verify-release.sh` 门禁 3 扩展为 `auto`/`config/hooks`/`config/includes.chroot`/`tools`/`tests`/`docs` 全部非二进制文本文件的纯 LF 校验（按扩展名跳过 `.o`/`.png`/`.ico`/`.woff2`/`.gz`/`.jpg`/`.svg` 等）；新增门禁 5e 交叉校验 `tools/build-disk-image.sh` 的 `LAYOUT_VERSION` 与 `ota_mgr.CURRENT_LAYOUT_VERSION` 数值一致（pre-build 与 full 双模式均拦截）；`tools/build-disk-image.sh` 将 `python3` 加入前置依赖检查、`build-info.json` 元数据回填块移除 `|| true`，并引入单一 `LAYOUT_VERSION` 变量供两处 JSON 生成复用。
  - **测试同步**：新增 `TestAuditFixBatch2` 29 项；同步更新 2 项既有单测——镜像上传 409/200 测试的伪 handler 补 `connection`（A-08 新增 `settimeout` 需要，真实 socketserver handler 恒有该属性）、smart-select 守护进程模式测试补假 `/proc/<pid>/cmdline` 目录（B-08 PID 复用守卫需要）；全仓无断言 OTA 380 MiB 或 `vm_mgr` 旧 fallback 行为的旧单测。
- **关键文件**：`config/includes.chroot/usr/local/lib/appliance-web/{gw_profile.py,alerts_mgr.py,gw_proxy.py,gw_bird.py,fw_nft.py,fw_rollback.py,fw_routing.py,wg_core.py,network_mgr.py,vm_mgr.py,net_diag_mgr.py,ota_mgr.py,web_sshkeys.py,gw_smartselect.py}`、`config/includes.chroot/usr/local/sbin/{appliance-web,appliance-sb-ebpf}`、`config/includes.chroot/usr/local/share/appliance-web/{index.html,i18n.js,js/tab-network.js,js/tab-system.js}`、`tools/{verify-release.sh,build-disk-image.sh}`、`tests/test_v4_appliance.py`、`docs/{COLLABORATION_DESIGN.md,designs/v4-slim-manifest-gateway.md,designs/CHANGELOG.md}`。
- **验证**：新增 `TestAuditFixBatch2` 29 项单测全绿（锁内 revision、原子写与 0644/0600 权限、回滚锁序、网络细粒度 409 路由、conntrack 有界扫描、sysctl 合并持久化、lazy umount 兜底、`token=` 脱敏、first-boot 锁、sshd 尾注释/大小写、PID cmdline 校验、eBPF 无序集合比较、告警清除密钥与 `esc(detail)`、`layout_version` 对齐门禁），全量 355 项回归零失败，`pyflakes` 零告警，`node --check` 全部模块零错误，`bash tools/verify-release.sh --pre-build` 全量门禁通过（含新增 LF 全覆盖与 layout_version 对齐门禁，且已验证不一致时正确 fail）。

---

## 2026-12-20 (代码审计修复第一批 F1：/run/vm 同步隔离、降权探测、恢复硬上限、安装超时清理与 BIRD 健康门闭环)

- **原因**：双模型交叉审计证实 5 组 P1/高危 P2 缺陷：备份恢复阶段数百 MiB `/run/vm` shmem 会记入 `appliance-web.service`（MemoryMax=192M）cgroup 触发限流/OOM（A-01）；引擎二进制定制探测与 `check` 以 root 执行违反降权原则，且 `mirage-rs` 配置 0600 使降权到 `proxy` 后不可读（A-18/DF-01）；缓冲恢复路径对 image 成员与 `.sha256`/`.prev` sidecar 成员无硬上限，解密后的解压炸弹可耗尽面板内存（A-02/DF-02）；引擎在线安装超时后孤儿瞬态单元 `appliance-bin-*` 残留，且前端 25 s 默认超时会在国内慢网下提前中止健康安装（A-17/B-03）；BIRD 数据面健康门存在多处未闭环：TPROXY 端口只读 profile 而非活动 `config.json`（A-10）、`sing-box-ebpf` TC 脱落不判不健康（B-02）、`birdc` 失败仍改写 `tripped`（B-01）、`update_nchnroutes` 会在门已熔断时重新 `enable ros_chr` 把流量引回黑洞（B-09），且 `bird_failopen` 告警事件未纳入前端配置与历史展示。
- **变更**：
  - `pm_backup_stream.py` 抽取共享 helper `_copy_image_to_ram_tmp(src, ram_tmp, unit_prefix="appliance-vm-sync", timeout=120)`：`_should_isolate_vm_sync()` 为真时经 `systemd-run --quiet --wait --collect --unit={unit_prefix}-{ms}` 执行 `cp --sparse=always -p`，否则直跑 `cp`；`_sync_image_to_ram_best_effort()`（备份恢复）与 `stream_image_upload()`（镜像上传）统一复用，彻底消除恢复阶段 shmem 计入面板 cgroup 的隐患。新增 `MAX_BUFFERED_IMAGE_BYTES = 16 MiB` 与 `MAX_SIDECAR_MEMBER_BYTES = 64 KiB`：`_import_backup_buffered()` 对 image 成员校验单成员与累计上限（读取用 `fobj.read(size + 1)` 防伪造 tar size），对 sidecar 成员先行校验；`import_backup_stream()` 流式分支对 sidecar 成员同样校验声明大小并在 drain 循环累计超限时立即抛 `ValueError`，失败路径不提交任何状态。
  - `gw_binaries.get_binary_info()` 的 `version`/`--version` 探测改由 `_run_dropped(...)` 执行（root 下以 `proxy`/`nobody` 账户运行）；`gw_proxy.check_proxy_config()` 的 `check -c` 同样改走 `gw_binaries._run_dropped(...)`；`save_proxy_config()` 对 `mirage-rs` 配置统一为 `0640 root:proxy`（与 `sing-box` 一致，降权后可读）。
  - `gw_binaries._run_isolated_cli()` 捕获 `subprocess.TimeoutExpired` 后 best-effort 执行 `systemctl stop appliance-bin-{mode}-{ms}` 清理孤儿瞬态单元，再抛 `RuntimeError("Engine installation timed out after {timeout}s.")`；前端 `js/tab-gateway.js` 调用 `/api/proxy/install` 显式传入 `timeoutMs: 185000`（后端隔离安装 180 s 超时之上留 5 s 余量）。
  - `gw_bird.py`：`_active_tproxy_port()` 优先解析活动引擎实际运行配置 `/etc/appliance/proxy/<engine>/config.json` 中 `tproxy`/`transparent` inbound 的端口，缺失/不可解析时回退 `gw_profile.load_gateway_profile()` 与默认值 7893/12345；新增 `_probe_ebpf_tc_attached()` helper 校验 `/sys/fs/bpf/appliance_sb_ebpf/tc_tproxy_ingress` pin 存在且 `/run/appliance-sb-ebpf.json` 记录的网卡在 `tc filter show dev <iface> ingress` 中仍挂有 bpf 过滤器（fail-closed），`_probe_proxy_dataplane()` 在活动引擎为 `sing-box-ebpf` 时叠加该校验，脱落即返回 `healthy=False` 并附 `reason`；`run_bird_dataplane_health_check()` 检查 `birdc disable/enable ros_chr` 返回码，仅 `returncode == 0` 时更新 `tripped`，否则保持原状态、记录 `action = "birdc failed (rc=N)"` 并 `log.warning`；`update_nchnroutes()` 自动 `birdc enable ros_chr` 前先查 `get_bird_health_gate_status()["tripped"]`，已熔断则跳过（保持 fail-open）。
  - `alerts_mgr.ALERT_EVENTS` 加入 `bird_failopen`（自动纳入 `default_alerts_config()["events"]` 与配置读写）；前端 `index.html` BIRD 卡片头新增 `#birdHealthGateBadge` 紧凑健康门徽章（healthy / tripped·fail-open / skipped + 时间戳与失败计数 tooltip），`#alertsCard` 事件行新增 `#alEvBird`；`js/tab-gateway.js` 新增 `renderBirdHealthGate()` 渲染 `b.health_gate`；`js/tab-system.js` 的 `evKeys`、`renderAlertsOverview` 水合与 `collectAlertsPayload` 补齐 `bird_failopen`；`i18n.js` 新增对称 EN/ZH 键 `al_ev_bird`。
- **关键文件**：`config/includes.chroot/usr/local/lib/appliance-web/{pm_backup_stream.py,gw_binaries.py,gw_proxy.py,gw_bird.py,alerts_mgr.py}`、`config/includes.chroot/usr/local/share/appliance-web/{index.html,i18n.js,js/tab-gateway.js,js/tab-system.js}`、`tests/test_v4_appliance.py`。
- **验证**：新增 `TestAuditFixBatch1` 19 项单测全绿（隔离 helper 双模式、降权探测与 mirage 配置权限、缓冲/流式恢复上限与 sidecar 炸弹拒绝、超时清理孤儿单元与前端 185 s 超时、健康门五组闭环与 `bird_failopen` 全链路接线），全量 326 项回归零失败，`pyflakes` 零告警，`node --check` 通过，`bash tools/verify-release.sh --pre-build` 全量门禁通过。

---

## 2026-12-20 (中期演进 M5b：单体 app.js 拆分为 js/*.js 多文件经典脚本模块)

- **原因**：15,083 行的单体 `app.js` 使多 Agent/多开发者并行修改不同 Tab 时必然同文件冲突，且 M5a 的统一事件委托骨架需要按功能域分文件落地；拆分必须保持零前端打包工具链与 CSP `script-src 'self'` 不变量。
- **变更**：
  - 单体 `app.js` 按原样（逐行 verbatim，零代码改写）拆分为 `js/` 下 9 个经典脚本模块并删除原文件：`core.js`（共享状态、`api()`、i18n/esc 工具、统一 `data-action`/`data-change` 事件委托、Toast/Alert、`Pollers`、Rollback 横幅、通用模态/抽屉辅助、`SearchSelect`）、`tab-overview.js`、`tab-network.js`（含 `WG-CONFPARSER` 标记）、`tab-firewall.js`、`tab-gateway.js`、`tab-vms.js`、`tab-diag.js`、`tab-system.js`、`bootstrap.js`（启动入口 `bootCheck()`）；`index.html` 移除 `/static/app.js` 引用，按 core → overview → network → firewall → gateway → vms → diag → system → bootstrap 依赖顺序加载（`theme-init.js` 保留在 `<head>`）。
  - 作用域约束：不再使用外层 IIFE，跨文件共享的顶层名字全部在 `core.js` 先行声明（511 个顶层声明唯一性经脚本校验，且无危险 window 全局遮蔽）；加载期即时语句只引用同文件已提升的函数或惰性箭头函数，跨文件调用一律运行期解析，无 TDZ/ReferenceError 风险。
  - `tools/verify-release.sh` 门禁 5 改为逐文件 `node --check` `i18n.js` 与全部 `js/*.js`（`js/*.js` 为空即 fail；`node --check` 多参数只检首文件，故必须逐个进程）；门禁 5b 版本硬编码检查去掉已删除的 `app.js` 引用。
  - `tests/test_v4_appliance.py` 新增共享辅助 `read_frontend_js()`（按 `index.html` `<script src="/static/js/...">` 声明顺序拼接读取），30 处原 `(share / "app.js").read_text(...)` 静态回归断言统一改用它（TDZ 扫描、i18n 接线、data-action 覆盖等断言语义不变）；新增 `TestM5bModularFrontend` 4 项：单体已删/模块齐全纯 LF/逐文件 `node --check`、index.html 依赖顺序引用且零内联 `<script>`/`on*=`、Node `vm` 沙箱按真实顺序执行整条脚本链（模拟最小 DOM/window，断言零 SyntaxError/ReferenceError/TypeError 且 `window.__applianceRegisterAction` 与事件委托分发可用）。
  - `docs/COLLABORATION_DESIGN.md` 6.3 节第 1 项标注已完成并同步实际拆分文件列表与约定。
- **关键文件**：`config/includes.chroot/usr/local/share/appliance-web/{app.js(删除),index.html,js/*.js}`、`tools/verify-release.sh`、`tests/test_v4_appliance.py`、`docs/COLLABORATION_DESIGN.md`。
- **验证**：`read_frontend_js()` 拼接内容与原 IIFE 体逐行一致（拆分校验脚本含覆盖连续性/重叠/重组校验）；新增 `TestM5bModularFrontend` 4 项单测全绿，全量 307 项回归零失败，`node --check` 全部模块零错误，`bash tools/verify-release.sh --pre-build` 全量门禁通过。

---

## 2026-12-20 (中期演进 M5a：消除内联 <script> 与 on* 事件句柄，CSP script-src 收紧为 'self')

- **原因**：Web UI 仍依赖 CSP `script-src 'self' 'unsafe-inline'` 放行内联主题初始化脚本与 168 处内联 `onclick=`/`onchange=` 句柄，XSS 攻击面偏大；M5b 计划按功能拆分 app.js，需要先建立统一的声明式事件分发骨架。
- **变更**：
  - `index.html` 顶部内联主题初始化 `<script>` 外置为新文件 `js/theme-init.js`（`<script src="/static/js/theme-init.js">`，`/static/*` 路由的 `Path.is_relative_to` 已原生支持子目录）；全部 63 处 `onclick=` 迁移为 `data-action="closeAllModals|closeNetDrawers"`。
  - `app.js` 新建统一全局事件委托分发器：`document` 级 `click`/`change` 监听按最近的 `[data-action]`/`[data-change]` 分发至内部 `ACTION_HANDLERS` 映射（数值参数显式 `Number()` 转换、`el.checked` 经 change 处理器读取），对外暴露 `window.__applianceRegisterAction(name, fn)` 供 M5b 模块注册；模板字符串中 98 处 `onclick=` 与 7 处 `onchange=` 全部迁移（`renderRuleRowActs` 改为 `ruleActAttr(name, ...args)` 属性构造、`editFn`/`isMrEngine()` 三元改为静态动作名烘焙、原 `event.stopPropagation()` 场景改用 `data-stop="1"`、复合跳转注册为 `jumpToNftChain`）；动态 `data-*` 值统一 `esc()` HTML 属性转义（不再嵌套 `escJsStr()`）。
  - `appliance-web` 的 `Content-Security-Policy` 中 `script-src` 由 `'self' 'unsafe-inline'` 收紧为 `'self'`（`style-src` 保留 `'unsafe-inline'`，动态进度条等仍用内联 `style=`）。
  - `tools/verify-release.sh` 门禁 5 增加 `js/*.js` 的 `node --check`，门禁 5b 版本硬编码检查同步覆盖 `js/*.js`。
- **关键文件**：`config/includes.chroot/usr/local/share/appliance-web/{index.html,app.js,js/theme-init.js}`、`config/includes.chroot/usr/local/sbin/appliance-web`、`tools/verify-release.sh`、`tests/test_v4_appliance.py`。
- **验证**：新增 `TestM5aCspAndEventDelegation` 4 项单测全绿（index.html 零内联 `<script>`/零 `on*` 属性、`js/theme-init.js` 存在且过 `node --check`、HTML/JS 引用的全部 `data-action`/`data-change` 均在 `ACTION_HANDLERS` 有处理键、实机 HTTP 断言 CSP `script-src 'self'` 不含 `'unsafe-inline'` 且 `GET /static/js/theme-init.js` 返回 200），`node --check` 三文件零错误，全量单测与 `tools/verify-release.sh --pre-build` 通过。

---

## 2026-12-18 (中期演进 M4：网络 / 防火墙 / WireGuard 写接口 revision 乐观锁（If-Match）)

- **原因**：多会话（或外部脚本）同时修改 `network.json` / `firewall.json` / `wireguard.json` 时，后提交者会静默覆盖先提交者的变更（lost update）；代理 profile 已有 `gw_profile.ProfileRevisionConflict` If-Match 机制，但网络 / 防火墙 / WireGuard 三条写路径缺失同类保护。
- **变更**：
  - `persistence_mgr.py` 新增共享 revision 助手（零新依赖）：`ConfigRevisionConflict`（携带 `revision` / `resource`）、`config_file_revision(path)`（sha256 前 16 位，文件缺失返回固定 `"absent"`）与 `check_expected_revision(path, expected, resource)`（expected 为空/None 直接放行，保证旧调用方兼容）。
  - 三个写入口在各自 `config_lock()` 内、写盘之前校验：`network_mgr.apply_network_config_async()` 针对 `NET_JSON`、`fw_nft.apply_firewall_config()` 针对 `FW_JSON`（并显式从落盘配置中剔除 `revision` 键）、`wg_core.upsert_wg_interface()` 针对 `WG_JSON`，保证 check-then-write 原子；`get_firewall_overview()` / `get_wg_overview()` 与 `GET /api/network/state`（新增 `revision` + `wireguard_revision` 字段）向前端暴露 revision 令牌。
  - `appliance-web` 的 `/api/network/apply`、`/api/firewall/apply`、`/api/wg/upsert` 捕获 `ConfigRevisionConflict` 返回 HTTP 409 `{"error", "code": "REVISION_CONFLICT", "resource", "revision"}`（先于通用 400 捕获），成功响应附带最新 `revision`。
  - 前端 `app.js` 新增加载时保存 `netRevision` / `fwRevision` / `wgRevision`，防火墙 apply 与 WireGuard upsert 提交携带 `revision` 并在成功后采纳服务器返回的新 revision；收到 409 `REVISION_CONFLICT` 时经现有 toast 提示「配置已在其他会话中被修改，已重新加载，请核对后重试」并自动重载对应配置（内联 `L(zh, en)`，`i18n.js` EN/ZH 保持 100% 对称、零新增键）。注：`/api/network/apply` 为整快照提交接口，当前仅后端/外部脚本调用，UI 网络变更走细粒度端点（服务端锁内重读，无 lost-update 窗口），故前端仅跟踪 `netRevision` 不做提交携带。
- **关键文件**：`config/includes.chroot/usr/local/lib/appliance-web/{persistence_mgr.py,network_mgr.py,fw_nft.py,wg_core.py}`、`config/includes.chroot/usr/local/sbin/appliance-web`、`config/includes.chroot/usr/local/share/appliance-web/app.js`、`tests/test_v4_appliance.py`。
- **验证**：新增 `TestM4RevisionLocks` 6 项单测全绿（助手函数四态、三入口过期 revision 抛冲突且配置文件字节未变/无 revision 兼容/正确 revision 成功且 `revision` 键不落盘、HTTP 三路由 409 `REVISION_CONFLICT`、前端 revision 接线静态断言），全量 299 项回归零失败，`pyflakes` 零告警，`node --check` 通过。

---

## 2026-12-18 (中期演进 M3：BIRD 数据面周期健康门、/run/vm 与 P3 空间/S.M.A.R.T. 观测、OTA 版本防降级确认门槛)

- **原因**：透明代理引擎崩溃/挂死时 BIRD 仍会持续向外宣告非中国路由，造成“有路由无数据面”的黑洞；`/run/vm` tmpfs 与 P3 持久分区缺乏水位预警与磁盘健康观测；OTA 误上传旧版本固件会直接降级现网系统且无确认环节。
- **变更**：
  - **BIRD 数据面健康门**：`gw_bird.py` 新增 `_probe_proxy_dataplane()`（活动引擎 systemd `is-active` + 从 profile 读 TPROXY 端口做 2s 本地 TCP 探测）与 `run_bird_dataplane_health_check()`：连续 3 次探测失败自动执行 `birdc disable ros_chr` 撤回外网 BGP 路由（数据面 fail-open）并经 `alerts_mgr.emit_alert_best_effort("bird_failopen", ...)` 推送告警，恢复后自动 `birdc enable ros_chr` 复位；状态原子写入 `/run/appliance-bird-health.json`（易失，绝不挂载 U 盘），`get_bird_overview()` 附带 `health_gate` 字段。新增 `appliance-bird-health` CLI、`appliance-bird-health.service`（oneshot）与 `appliance-bird-health.timer`（`Persistent=false`，`OnBootSec=45s` / `OnUnitActiveSec=30s`）。
  - **存储观测**：`persistence_mgr.mount_persistence()` 挂载成功窗口内顺便 `statvfs` 刷新 `/run/appliance-p3-usage.json` P3 用量缓存（绝不新增挂载）；`metrics_logs_mgr.read_storage_stats()` 为 overlay/ram_vm/persistence 增加 `warn_level`（≥90% crit、≥80% warn）与 `cached` 标记并合并 P3 缓存，新增 `read_disk_smart_health()`（解析 LABEL=persistence 父块设备 model/vendor，有 `smartctl` 时 `-H -A -j` 4s 超时解析 SMART 通过/温度/通电小时/损耗，无 smartctl 或设备不支持时优雅降级，600s 内存缓存）；`appliance-web` 新增鉴权接口 `GET /api/system/storage-health`（`?refresh=1` 强刷 SMART 缓存）；总览页 `/run/vm` 水位高亮徽标 + P3/SMART 单行摘要。
  - **OTA 防降级门槛**：`ota_mgr.py` 新增 `DowngradeRequiredError` 与 `compare_versions()`；`extract_slot_a_from_unified_stream` / `install_ota_from_stream` / `install_ota_from_url_async` 新增 `allow_downgrade` 参数：目标 `build-info.json` 版本低于 `appinfo.get_raw_version()` 时在替换槽位与写 `grubenv` 之前 Fail-Closed 抛错（结果附带 `is_downgrade`）；URL 异步拉取失败时额外写入 `error_code=DOWNGRADE_CONFIRM_REQUIRED`。`PUT /api/ota/upload` 解析 `allow_downgrade=1` 并对该错误返回 HTTP 409 结构化 JSON；前端上传收到 409 或 URL 拉取出现该错误码时经 `confirmAction` 明确展示当前/目标版本，确认后分别以 `allow_downgrade=1` / `allow_downgrade: true` 自动重试一次。
- **关键文件**：`config/includes.chroot/usr/local/lib/appliance-web/{gw_bird.py,metrics_logs_mgr.py,persistence_mgr.py,ota_mgr.py}`、`config/includes.chroot/usr/local/sbin/{appliance-bird-health,appliance-web}`、`config/includes.chroot/etc/systemd/system/appliance-bird-health.{service,timer}`（含 `timers.target.wants` 符号链接）、`config/includes.chroot/usr/local/share/appliance-web/{app.js,index.html}`、`tests/test_v4_appliance.py`。
- **验证**：新增 `TestM3ObservabilityAndOtaDowngrade` 6 项单测全绿（健康门 fail-open/恢复/跳过、P3 缓存合并零挂载、SMART 解析与降级、防降级 409 与端到端流式安装放行），`pyflakes` 零告警，`node --check` 通过。

---

## 2026-12-18 (中期演进 M2：纯标准库主动告警推送 Webhook / Telegram)

- **原因**：系统采用全内存易失性日志（`Storage=volatile`），无主动告警出口时，硬件看门狗重启、OTA 自动回滚、定时远端备份失败或全代理节点离线均难以第一时间察觉。
- **变更**：
  - 新增 `alerts_mgr.py`（纯 Python 3 标准库 `urllib.request`，配置持久化于 `/etc/appliance/alerts.json` 权限 `0600` 并同步注册至 `persist.manifest` 与 `persistence_mgr.DEFAULT_MANIFEST`；冷却状态与最近 50 条投递历史仅存 `/run` 内存），支持 Webhook（可选 `X-Appliance-Signature-256` HMAC-SHA256 签名、自定义 Header、TLS 校验开关）与 Telegram Bot 推送、按事件开关、冷却防刷屏与脱敏配置读写。
  - 接入 4 类关键事件触发点：`remote_backup_mgr.push_remote_backup()` 失败触发 `backup_failed`；`gw_smartselect.py` 全节点不可达触发 `all_nodes_offline`；`ota_mgr.confirm_current_slot()` 识别回滚态并由 `appliance-ota-confirm` 末尾 best-effort 调用 `alerts_mgr.check_boot_anomalies()` 检测看门狗重启（`WDIOF_CARDRESET` `0x20`）与 OTA 回滚。
  - `appliance-web` 新增鉴权接口 `GET /api/alerts/overview`、`POST /api/alerts/config`、`POST /api/alerts/test`；前端系统维护页（`#sub-sys-maint`）新增简洁「主动告警推送」配置卡片与历史表，`i18n.js` EN/ZH 键保持 100% 对称。
- **关键文件**：`config/includes.chroot/usr/local/lib/appliance-web/{alerts_mgr.py,ota_mgr.py,remote_backup_mgr.py,gw_smartselect.py,persistence_mgr.py}`、`config/includes.chroot/etc/appliance/persist.manifest`、`config/includes.chroot/usr/local/sbin/{appliance-ota-confirm,appliance-web}`、`config/includes.chroot/usr/local/share/appliance-web/{index.html,app.js,i18n.js}`、`tests/test_v4_appliance.py`。
- **验证**：新增 `TestAlertsMgrAndHooks` 9 项单测全绿，`bash tools/verify-release.sh --pre-build` 全量门禁通过。

---

## 2026-12-18 (中期演进 M1：备份加密升级 Encrypt-then-MAC + 远端备份无损 Dry-Run 试恢复)

- **原因**：旧版 `APPLNC1` 仅使用无认证 AES-256-CBC（仅靠 gzip/tar 解包间接检错，存在约 1/256 CBC 填充误判与静默篡改风险）；同时远端备份缺乏“不改现网、不挂 U 盘”的无损恢复演练手段。
- **变更**：
  - `backup_crypto.py`：引入 `APPLNC2\n` Encrypt-then-MAC 信封格式（与 `openssl` AES-256-CBC 密钥域分离的 `PBKDF2-HMAC-SHA256` 派生 MAC 密钥 + 尾部 32B `HMAC-SHA256` 认证标签，覆及魔数与全部密文），解密前强制 `hmac.compare_digest` 验签并 100% 向后兼容旧版 `APPLNC1\n`；`encrypt_stream_headed` 同步支持 O(1) 内存流式计算并追加 EtM 标签。
  - `pm_backup_stream.py`：流式恢复路径同步识别 `APPLNC1` / `APPLNC2`，在提交任何暂存文件至 U 盘前强制校验流式 EtM 标签，篡改或错口令零提交。
  - `remote_backup_mgr.py` & `appliance-web` & `app.js`：抽取 `_download_remote_backup_bytes()` 共享下载逻辑，新增 `dry_run_remote_backup()` 与 `POST /api/backup/remote/dry-run`（全内存完成下载、解密/EtM 验签、tar/manifest 白名单安全校验，绝不加 `appliance_lock` 或写入本地状态）；前端远端备份列表新增「试恢复校验 / Verify (Dry-Run)」操作，且本地上传魔数检测同时识别 `APPLNC1\n` / `APPLNC2\n`。
- **关键文件**：`config/includes.chroot/usr/local/lib/appliance-web/{backup_crypto.py,pm_backup_stream.py,remote_backup_mgr.py}`、`config/includes.chroot/usr/local/sbin/appliance-web`、`config/includes.chroot/usr/local/share/appliance-web/app.js`、`tests/test_v4_appliance.py`。
- **验证**：新增 `TestEncryptThenMacAndRemoteDryRun` 8 项单测全绿，`bash tools/verify-release.sh --pre-build` 全量门禁通过。

---

## 2026-12-17 (根治 toram tmpfs 写入撞穿 appliance-web.service cgroup 内存限流导致的安装失败与负载飙升)

- **原因**：`toram` 下 `/`（OverlayFS upper）、`/tmp`（`PrivateTmp=yes`）与 `/run/vm` 全在无 Swap 的 tmpfs 上，cgroup v2 将进程写入 tmpfs 的 shmem 页永久计入其所在 cgroup。安装 sing-box 1.14.4（解压后 ~70 MiB）时旧流程先在 `/tmp` 解压 ELF（+70M），再 `shutil.copy2` 跨挂载点复制到 `/usr/local/bin/sing-box.new`（再 +70M），叠加 Python 常驻 ~35M 达 ~187M，撞穿 `MemoryHigh=128M` 后触发上万次 `mem_cgroup_handle_over_high` 限流睡眠：拷贝卡死、`systemctl`/`nft`/`birdc` 等子进程堆积 `D` 状态、系统负载飙升至 5.89+；`stream_image_upload` 将 VM 镜像同步到 `/run/vm` 的大块 `cp` 同样在面板 cgroup 内分配 shmem。
- **变更**：
  - `gw_binaries.py`：`_install_validated_binary_file` 当暂存文件与目标同目录时改为零拷贝 `os.chmod` + `os.replace`（消除 70M 双重拷贝），异目录分支异常时 `finally` 清理 `.new` 僵尸文件；新增 `_should_isolate_cgroup()` 与 `_run_isolated_cli()`：仅当运行于 `appliance-web.service` cgroup、`systemd-run` 可用且未处于 `APPLIANCE_BIN_ISOLATED=1` 子进程时，`install_engine_from_github` / `install_engine_binary_file` 改经 `systemd-run --quiet --wait --collect --pipe --unit=appliance-bin-{mode}-*` 在独立瞬态 cgroup 中完成下载/校验/解压/安装，上传文件以 stdin 管道流入瞬态单元的宿主 `/tmp`（跨过 `PrivateTmp` 挂载命名空间隔离），子进程 stdout JSON 按 `error_type` 还原抛出 `ValueError`/`RuntimeError`；新增 `--isolated-op github|stream-file` 子进程入口 `main_isolated`（单行 JSON 输出、失败退出码 1）。ELF 暂存文件优先创建于目标目录（前缀 `.{engine}-elf-`，校验通过后可直接零拷贝 `os.replace`），目标目录不可写时回退 `/tmp`。
  - `pm_backup_stream.py`：新增 `_should_isolate_vm_sync()`；为真时将 `/run/vm` 同步的 `cp --sparse=always -p` 包装为 `systemd-run --quiet --wait --collect --unit=appliance-vm-sync-*`，数百 MiB 的 tmpfs 页不再计入面板 cgroup；为假时保持直接 `cp`（单元测试路径不变）。
  - `appliance-web.service`：`MemoryHigh=128M` → `160M`，为瞬态峰值留出余量（`MemoryMax=192M` 与 `PrivateTmp=yes` 保持不变）。
- **关键文件**：`config/includes.chroot/usr/local/lib/appliance-web/{gw_binaries.py,pm_backup_stream.py}`、`config/includes.chroot/etc/systemd/system/appliance-web.service`、`tests/test_v4_appliance.py`。
- **验证**：`tests/test_v4_appliance.py` 新增 `TestCgroupTmpfsIsolationFixes` 10 项回归测试（同目录零拷贝不产生 `.new`、异目录失败清理僵尸文件、`_should_isolate_cgroup` 四态门控、两个安装入口的 `systemd-run` 命令构造与 JSON/异常还原、`--isolated-op` 子进程 stdin 流式与清理、`/run/vm` 同步隔离包装与直接 cp 双路径、服务内存配额断言）；`bash tools/verify-release.sh --pre-build` 全量门禁通过。

---

## 2026-12-17 (eBPF 与透明网关接入接口解耦固定网桥命名，按主力路由角色 auto 自动识别)

- **原因**：eBPF TC ingress 挂载、mirage-rs inbound 与主 LAN IP 探测均硬编码 `br-lan`，用户将主力网桥改名为 `br0`/`vmbr0`/`lan-sw` 或直接使用物理口时开箱即黑洞；旧配置升级后亦无法平滑迁移。
- **变更**：
  - `appliance-sb-ebpf`：`lan_iface` 默认值改为 `auto`；新增 `_detect_primary_egress_iface()`（`ip -4 -j route show default` 按最小 metric 取非回环/非隧道主出接口，依次回退纯文本路由与全局 IPv4 接口，网桥优先）与 `_detect_bird_symmetric_iface()`（读取 `/etc/appliance/bird.json`，仅 `transit-symmetric` 模式按 `transit_host_ip` 反查接口，不硬编码 `br-transit`）；`resolve_attach_ifaces()` 支持 `auto` 与逗号/分号分隔多接口，显式接口全部不存在时自动回退主力出接口（旧 `br-lan` 配置平滑迁移）；state 新增 `lan_iface_spec`；新增 `reconcile` 子命令：激活态接口集合变化时 `do_up()` 迁移并卸载旧接口残留 TC，未变化时仅 `do_reload_maps()` 同步宿主 /32 至 LPM Trie。
  - `sb_common.py` 新增只读 `detect_primary_egress_iface()`；`sb_profile.py` 默认 profile 与 `normalize_gateway_profile` 的 `lan_iface`/inbound `interface` 默认改为 `auto`；`sb_compile.py` mirage-rs 编译段在接口为空或 `auto` 时解析为主力出接口（绝不把字面量 `auto` 写入 mirage 配置）。
  - `gw_ssshare.py`：`_detect_primary_lan_ip()` 优先取默认路由主出接口的全局 IPv4，无默认路由时网桥优先回退（BIRD 与 SS 共享入口随之摆脱 `br-lan` 硬编码）；`network_mgr.py`：`_apply_networkd_now` 末尾在 eBPF 激活时静默调用 `appliance-sb-ebpf reconcile`，网络变更后 TC ingress 自动迁移。
  - 前端：`#gwLanIface` 默认值与占位符改为 `auto`（新增 EN/ZH 对称提示键 `gw_lan_iface_auto_hint`）；`app.js` 默认 `lan_iface: "auto"`，固定模式徽标在 `auto` 且已挂载时展示实际解析接口（如 `sing-box eBPF (auto → br0) · 零防火墙`）。
- **关键文件**：`config/includes.chroot/usr/local/sbin/appliance-sb-ebpf`、`config/includes.chroot/usr/local/lib/appliance-web/{sb_common.py,sb_profile.py,sb_compile.py,gw_ssshare.py,network_mgr.py}`、`config/includes.chroot/usr/local/share/appliance-web/{index.html,app.js,i18n.js}`、`tests/test_v4_appliance.py`。
- **验证**：`tests/test_v4_appliance.py` 新增 `TestRoleBasedEbpfInterfaceResolution` 8 项回归测试（auto 最小 metric 选接口、旧 `br-lan` 回退、多接口保留、BIRD 对称路由反查、reconcile 迁移/刷新、mirage `auto` 解析、主 LAN IP 跟随默认路由、前端默认值与 i18n 对称）；全量 260 项测试与 `bash tools/verify-release.sh --pre-build` 门禁通过。

---

## 2026-12-17 (落地全局审计「立即可做」高 ROI 修复包：备份排序/清理隔离、空盘回滚自愈、FakeIP 管理端口黑洞、二进制校验 fail-closed、IPv6 旁路提示、启动/卸载/原子写盘加固与 OTA 公钥门禁)

- **原因**：① WebDAV/S3 远端备份列表按 `last_modified` 原始字符串排序，RFC1123 按星期/日号字典序会在月初误删最新快照，且清理未限定本机前缀会误删其他主机/fixed/手工归档；② 空盘态 90s 安全回滚删除 `network.json` 并清空物理口 IP 后未恢复 `appliance-fallback-ip.service`，无 DHCP 时彻底失联；③ eBPF 与 nft TPROXY 的无条件 `dport {22,179,8080}` 放行排在 FakeIP/LPM 之前，使 `ssh git@github.com` 等 FakeIP 22/8080 流量直连出网成黑洞；④ 引擎二进制下载缺失/拉取失败/未命中条目时静默 fail-open，且 root 进程直接执行未验签二进制；⑤ DNS `prefer_ipv4` 在双栈 LAN 下可能经 IPv6 直连绕过代理；⑥ WireGuard 启动失败静默返回 ok、U 盘 5 次卸载失败静默吞掉、`/etc/nftables.conf` 非原子且权限 0o755；⑦ 缺少 OTA 内置公钥发布门禁。
- **变更**：
  - `remote_backup_mgr.py`：新增 `_filename_timestamp` / `_parse_http_timestamp` / `_backup_sort_key` 统一按文件名 `YYYYMMDD-HHMMSS` 时间戳（回退 RFC1123/ISO `last_modified`、再回退文件名）倒序；`_parse_webdav_propfind` / `_parse_s3_list_v2` 复用该键；`_prune_old_backups` 仅匹配本机 `state-<safe_host>-YYYYMMDD-HHMMSS.tar.gz` 前缀（`_safe_hostname` 与 `_backup_filename` 同源）。
  - `network_mgr.py`：`_perform_rollback` 在 `_apply_networkd_now` 后若 `not NET_JSON.is_file()` 立即 `systemctl restart appliance-fallback-ip.service` 并记录日志。
  - `src/ebpf/sb_tproxy.bpf.c`（同步 `config/includes.chroot/usr/local/share/appliance-ebpf/sb_tproxy.bpf.c` 并 `make -C src/ebpf` 更新 `.o`）：移除全局 `is_mgmt_tcp_port` 放行，保留宿主 `/32` LPM `ACTION_BYPASS`、RFC1918 旁路与 WireGuard/default_bypass_mark 豁免；`appliance-proxy-tproxy` 移除 prerouting 链无条件 `tcp dport/sport {22,179,8080} return`，保留 `meta mark != ... fib daddr type local return`。
  - `gw_binaries.py` / `appliance-web` / `index.html` / `app.js` / `i18n.js`：`install_engine_from_github(..., allow_unverified=False)` 指定版本时经 `releases/tags/v{ver}` 解析 `checksum_url`；`_verify_upstream_sha256` 对缺 URL/拉取失败/未命中条目 fail-closed（`allow_unverified=True` 才降级并标记 `sha256_unverified`，哈希不匹配一律硬拒绝）；`_run_dropped` 以 `proxy`/`nobody` 降权探测；删除死代码 `install_engine_binary_bytes` / `_install_validated_binary`；`/api/proxy/install` 透传 `allow_unverified`，前端新增默认不勾选的「无上游 SHA-256 时仍允许安装 / Allow unverified download」复选框。
  - `index.html` / `app.js` / `i18n.js`：DNS 策略旁新增 `.muted` IPv6 旁路说明（EN/ZH 对称），简洁分流高级参数区新增 `srAdvDnsStrategy` 以便切换 `ipv4_only`。
  - `wg_core.py`：`upsert_wg_interface` 启动 `wg-quick@` 非 0 时抛 `RuntimeError`（携带 stderr/stdout）。`persistence_mgr.py`：`mount_persistence` 5 次普通 `umount` 失败后 WARNING 日志并 `umount -l` 兜底，仍失败记 ERROR。`fw_nft.py`：新增 `_atomic_write_text`（tmp + fsync + chmod 0o644 + `os.replace`），`apply_firewall_config` 写 `/etc/nftables.conf`/`firewall.json` 及失败回滚写回统一原子化。
  - `tools/verify-release.sh`：新增 OTA 内置公钥门禁（存在、非空、`openssl pkey -pubin -noout` 合法；正式发布且 `build-info.json` 存在时额外检查 `signed=true`），`--pre-build` 与全量模式均生效。
- **关键文件**：`config/includes.chroot/usr/local/lib/appliance-web/{remote_backup_mgr.py,network_mgr.py,gw_binaries.py,wg_core.py,persistence_mgr.py,fw_nft.py}`、`src/ebpf/sb_tproxy.bpf.c`、`config/includes.chroot/usr/local/share/appliance-ebpf/sb_tproxy.bpf.c`、`config/includes.chroot/usr/local/lib/appliance-ebpf/sb_tproxy.bpf.o`、`config/includes.chroot/usr/local/sbin/{appliance-proxy-tproxy,appliance-web}`、`config/includes.chroot/usr/local/share/appliance-web/{index.html,app.js,i18n.js}`、`tools/verify-release.sh`、`tests/test_v4_appliance.py`。
- **验证**：`tests/test_v4_appliance.py` 新增 `TestAuditImmediateFixes` 11 项回归测试；`make -C src/ebpf`（`-Werror`）与 `bash tools/verify-release.sh --pre-build` 全量门禁通过。

---

## 2026-12-17 (修复 Direct/macvtap 网桥冲突、br-transit 重复重配与 br-lan DHCP 自愈)

- **原因**：① 虚拟机网卡管理对已加入网桥的物理网卡挂载 `Direct (macvtap)` 时，内核 `macvlan_port_create()` 因 `netdev_is_rx_handler_busy()` 返回 `-EBUSY`，而 `vm_mgr.attach_vm_nic()` 静默回退至 `--config` 返回 HTTP 200，导致运行中 VM 列表无变化并在持久化 XML 中堆积重复 `passthrough` 僵尸条目；② 点击 `+ br-transit` 无条件调用 `add_bridge_simple()`，后者将已有网桥从数组移除后追加到尾部，触发 `*-appliance-*` 编号重排与全量 `networkctl reload`；③ `br-lan` 同时桥接物理口 `enp2s0` 与 RouterOS CHR 的 `vnet4`，拔插线缆换网时因 `vnet4` 保持 `LOWER_UP` 遮蔽网桥载波跌落，导致 `systemd-networkd` 死守旧租约（T1 4 小时）不发 DHCP Discover，同时网桥默认开启 TX 校验和卸载易在宿主机 ↔ KVM virtio 路径触发 `CHECKSUM_PARTIAL` 校验和问题。
- **变更**：
  - `vm_mgr.py` / `network_mgr.py` / `appliance-web` / `app.js` / `i18n.js`：`attach_vm_nic()` 在调用 `virsh` 前拦截网桥成员（全模式）及重复 `passthrough`（含运行中 VM 的 `--inactive` XML），移除静默 `--config` 回退；新增 `get_nic_bridge_membership()` 与同步释放 `release_nic_for_macvtap()`；`GET /api/vms/list` 增补 `macvtap_nic_details`；`POST /api/vms/nic-attach` 对网桥成员返回 `409 NIC_IN_BRIDGE`，确认后携 `force_detach_bridge=true` 自动将网卡移出网桥切换为 `macvtap-wan` 并立即挂载（活动管理网口硬拦截）。
  - `network_mgr.py` / `app.js` / `i18n.js`：`add_bridge_simple()` 改为原地索引更新，新增幂等无变更短路（配置一致且网桥及静态 CIDR 已在线时直接返回 `unchanged: true`，零文件重写、零 `networkctl reload`）；前端 `#btnQuickTransit` 同步增加存在检测与提示。
  - `81-appliance-bridge-offload.rules` / `network_mgr.py` / `appliance-bridge-dhcp-watch.sh` / `.service` / `appliance-web` / `app.js`：托管网桥启动与变更时关闭 TX 校验和卸载（`ethtool -K <br> tx off`）；新增零轮询 `ip -o monitor link` 守护 `appliance-bridge-dhcp-watch.service`，在物理成员口重获载波时先清旧 ARP 再主动探测旧 DHCP 服务器/网关（仅不可达或无全局 IPv4 时执行 `networkctl reconfigure`，旧网关仍可达则零中断），并在 `vnet*/tap*` 上线且网桥无 IPv4 时打破 DHCP 指数退避；新增 `POST /api/network/dhcp-renew` 与接口表“重新获取 DHCP / Renew DHCP”按钮。
- **关键文件**：`config/includes.chroot/usr/local/lib/appliance-web/vm_mgr.py`、`config/includes.chroot/usr/local/lib/appliance-web/network_mgr.py`、`config/includes.chroot/usr/local/sbin/appliance-web`、`config/includes.chroot/usr/local/sbin/appliance-bridge-dhcp-watch.sh`、`config/includes.chroot/etc/systemd/system/appliance-bridge-dhcp-watch.service`、`config/includes.chroot/etc/systemd/system/multi-user.target.wants/appliance-bridge-dhcp-watch.service`、`config/includes.chroot/etc/udev/rules.d/81-appliance-bridge-offload.rules`、`config/includes.chroot/usr/local/share/appliance-web/app.js`、`config/includes.chroot/usr/local/share/appliance-web/i18n.js`、`tests/test_v4_appliance.py`。
- **验证**：`tests/test_v4_appliance.py` 新增 `TestMacvtapTransitAndBridgeDhcpFixes` 7 项回归测试，`bash tools/verify-release.sh --pre-build` 全量门禁通过。

---

## 2026-12-16 (网桥删除占用检测与全局确认弹窗修复，移除双网口旁路由预设)

- **原因**：① 全局确认弹窗 `#modalConfirm` 嵌套在 `#tab-system` -> `#sub-sys-maint` 内，用户处于其他标签页时该容器 `display: none`，`confirmAction()` / `promptAction()` 弹窗不可见，各标签页的确认按钮（含删除网桥）点击后无任何反馈；② 删除网桥前不检测 VM 桥接网卡、VLAN 绑定等占用情况，直接删除会造成 VM 网卡悬空、VLAN 配置断裂；③ 按产品决定移除「双网口旁路由」快捷预设。
- **变更**：
  - `index.html`：`#modalConfirm` 移出 `#tab-system`，置于 `<body>` 根级（`#toastStack` 之前，与 `#modalWebTerminal`、`#modalLogPolicy` 并列）；删除 `btnPresetDualMacvtap` 按钮。
  - `network_mgr.py`：新增只读探测 `inspect_bridge_usage()`，汇总 VM 桥接网卡、VLAN 绑定、成员物理网卡、存活虚拟端口与防火墙 / 透明网关引用；`delete_bridge_simple()` 新增 `detach_vlans` 参数——存在 VLAN 绑定时默认拒绝删除，显式确认后才解绑（`bridge=""`、`mode="none"`）并随结果返回 `detached_vlans`。
  - `appliance-web`：新增鉴权路由 `GET /api/network/bridge-usage?name=<bname>`，VM / 防火墙 / 网关快照均尽力收集，任一后端不可用不阻断探测；`POST /api/network/bridge-delete` 先探测占用，存在 VM 网卡或 VLAN 且未带 `force_cleanup=true` 时返回 `409 BRIDGE_IN_USE` 及完整占用清单；`force_cleanup=true` 时先经 `vm_mgr.detach_vm_nic()` 逐一卸载 VM 桥接网卡（MAC 缺失或卸载失败仅记入 `warnings`，不中断），再解绑 VLAN 并删除网桥，响应附 `detached_vms` / `detached_vlans` / `warnings`。
  - `app.js` / `i18n.js`：`_delBridgeLive` 删除前先拉取占用清单——被占用时逐项列出虚拟机（名称 / 状态 / MAC）、VLAN、虚拟端口、防火墙 / 网关引用与成员物理网卡，说明确认后的调整动作，确认按钮为「清理并删除 / Detach & Delete」；未被占用时简洁确认。成功提示附已卸载网卡与已解绑 VLAN 摘要，`409` 竞态给出刷新重试提示；新增 11 个 EN/ZH 对称 i18n 键，同步移除 `net_preset_dual_macvtap` 键与对应事件处理。
- **关键文件**：`config/includes.chroot/usr/local/share/appliance-web/index.html`、`config/includes.chroot/usr/local/share/appliance-web/app.js`、`config/includes.chroot/usr/local/share/appliance-web/i18n.js`、`config/includes.chroot/usr/local/lib/appliance-web/network_mgr.py`、`config/includes.chroot/usr/local/sbin/appliance-web`、`tests/test_v4_appliance.py`。
- **验证**：`tests/test_v4_appliance.py` 新增 `TestBridgeOccupancyAndGlobalConfirmModal` 6 项回归测试（`#modalConfirm` 位于 `<body>` 根级且无 `#tab-*` / `#sub-*` 祖先、预设按钮与 i18n 键彻底移除且 EN/ZH 键 100% 对称、`inspect_bridge_usage()` 五类引用检测、`delete_bridge_simple()` VLAN 拒绝 / 解绑、`bridge-usage` 与 `bridge-delete` 路由 401 / 409 / 200 及降级行为、`network_mgr` 不导入 `vm_mgr` 的循环依赖守卫）；`bash tools/verify-release.sh --pre-build` 全部门禁通过。

---

## 2026-12-16 (UI 排版层级、无缝滚动条与界面文案精简)

- **原因**：主标题与关键数据指标的视觉层级不够突出，次要说明文字与正文对比过强；系统默认滚动条粗重且与 Rosé Pine Moon/Dawn 主题割裂；部分中英文案存在「一键」「请确认」「请使用」「即可」等口语化或冗余表述。
- **变更**：
  - `app.css` 排版层级：`.muted` 降为 11.5px / `font-weight: 300`，warn/err 内联警告经 `[style*="--warn-text"]` / `[style*="--err-text"]` 守卫保持 400 字重不被弱化；`.sr-form-hint`、`.brand-sub`、`.sidebar-footer`、`.kbd-hint`、`.ov-deg-detail` 等辅助文字同步轻量化；`.lbl`、`th`、`.stat .k`、`.kv-item .k`、`.logs-summary-item .k` 统一为 11.5px / 400 元数据样式；`.topbar-title` 17px / 600，`.card h2` 与弹窗 `h2` 16px / 600（`letter-spacing: -0.01em`），`.stat .v` 16px / 600 tabular-nums（移动端 <=960px 14.5px），`.logs-summary-item .v` 17px，`.bento-title` 降为 12px / 500 弱化标签，`.kv-item .v` 14px / 600 tabular-nums；单选按钮点阵的硬编码 `#191724` / `#fffaf3` 改用 `var(--on-accent)`，实现 `:root` 外零硬编码色值。
  - `app.css` 无缝滚动条：`html` 增加 `scrollbar-width: thin` + `scrollbar-color`（`--hl-high` 38% 透明）；`.sidebar`、`.table-wrap`、`.modal-dialog`、`.unsaved-pop-body`、`.ssel-list`、`.gw-nodes-wrap`、`.ss-log-list`、`.log-viewer`、`.nft-tree`、`.sb-palette`、`pre`、`textarea` 静息态 22% `--hl-high`、悬停/聚焦态 52% `--muted`；Chromium/Safari `::-webkit-scrollbar*` 6px（页面 7px）圆角透明轨道与拇指；保留 `scrollbar-gutter: stable`、`@supports` 回退与 `.subtabs` 隐藏滚动条。
  - `i18n.js` 与 `index.html` 文案精简：去除「一键」（`bird_gen_btn`）、「请确认」→「确认操作」（`confirm_title`）、「请使用…」→「输入…」（`login_desc`、`sr_rule_name_required` 等）、「即可」「强力」等口语词，以及 EN 侧 "Please Confirm"、"Would you like"、"chatty"、"aggressively" 等冗余表述；`rollback_banner`、`log_pol_saved_restart` 等占位符与 `ov_deg_*`、`img_upload_dup_*`、`rb_list_dir_missing` 全部 `{param}` 保持 EN/ZH 对称；`export_sensitive_warn`、`reset_modal_warn` 等安全警告事实原样保留；`index.html` 六处静态 `p.muted` / `.muted` 英文说明压缩为单句正式表述。
- **关键文件**：`config/includes.chroot/usr/local/share/appliance-web/app.css`、`config/includes.chroot/usr/local/share/appliance-web/i18n.js`、`config/includes.chroot/usr/local/share/appliance-web/index.html`、`tests/test_v4_appliance.py`。
- **验证**：`tests/test_v4_appliance.py` 新增 `test_typography_hierarchy_seamless_scrollbars_and_tightened_copy`（`.muted` 300 字重与警告守卫、thin 滚动条与 `scrollbar-gutter: stable` / `.subtabs` 隐藏滚动条保留、`h2` 与 `.stat .v` >= 16px、`:root` 外零硬编码 hex、ZH 口语词清除、EN/ZH 键对称与全部 `{placeholder}` 不变量）；`bash tools/verify-release.sh --pre-build` 全部门禁通过。

---

## 2026-12-16 (P1-2 防火墙：input policy drop 下显式放行透明代理回注流量)

- **原因**：sing-box（TPROXY）、sing-box-ebpf（`tc_tproxy_ingress` + `bpf_sk_assign`）与 mirage-rs 将局域网 TCP/UDP 流量重定向到本机 `IP_TRANSPARENT` 套接字（`:7893`），该流量经 `NF_INET_LOCAL_IN` 进入 `table inet appliance_fw` 的 `chain input`，携带原始目的端口（443/80/53 等）。`chain input` 此前无 `socket transparent 1` 放行规则，一旦 `input_policy: drop` 生效，新建透明代理流会被策略静默丢弃，透明代理中断。
- **变更**：`fw_nft.render_nftables_conf()` 的 `input_rules` 在 `ct state invalid drop` 之后新增 `meta l4proto { tcp, udp } socket transparent 1 accept comment "transparent-proxy"`；出厂基线 `/etc/nftables.conf` 同步加入同一规则，保持两者一致。
- **关键文件**：`config/includes.chroot/usr/local/lib/appliance-web/fw_nft.py`、`config/includes.chroot/etc/nftables.conf`、`tests/test_v4_appliance.py`。
- **验证**：`tests/test_v4_appliance.py` 新增 `TestTransparentProxyInputPolicy`（渲染结果与基线配置均含 `policy drop;` + `transparent-proxy` 规则，且位于 `chain input` 内 `ct state invalid drop` 之后）；测试宿主机 `nft -c -f` 干跑校验通过后经 `apply_firewall_config(safe_mode=False)` 应用，SSH/Web/sing-box/BIRD/eBPF 均正常。

---

## 2026-12-16 (日志审计修复批次：客户端断连静默化、空闲超时降噪、locale/BIRD 告警清理、favicon 204 与远端备份服务端告警)

- **原因**：11 天测试宿主机日志审计确认 6 项代码/配置缺陷：① 浏览器中途断连（BrokenPipe/ConnectionReset/ConnectionAborted）冒泡到路由级 `except Exception:`，向已死 socket 回发假 500 并打印完整 Python traceback（11 天 89 次）；② 空闲 keep-alive/preconnect 套接字 0 字节读超时被记为 `Request timed out` 错误（11 天 543 行噪音）；③ `/etc/default/locale -> ../locale.conf` 悬空符号链接导致 pam_env 每小时告警（526 次）；④ `bird.service` 每次启动打印 `Referenced but unset environment variable ... BIRD_ARGS` 警告；⑤ `/favicon.ico` 404 刷屏（24 次）；⑥ 远端备份 400 失败仅返回客户端，服务端无任何日志痕迹。
- **变更**：
  - `appliance-web` 新增模块级 `_CLIENT_DISCONNECT_ERRORS` 元组；`_send_json`/`_send_bytes_download`/`_stream_file_download`/`_send_file_asset`（200 与 304 路径）/`_send_static`（404 路径）的 `end_headers`+`wfile.write` 全部包裹断连捕获，置 `close_connection=True` 静默返回，不再向路由 except 块抛异常；`handle_one_request` 在 `rfile.readline`、`method()` 与 `wfile.flush()` 三处捕获断连错误并静默关闭连接；`ReusableThreadingHTTPServer` 覆写 `handle_error`，断连异常不再打印 traceback。
  - `handle_one_request` 读头超时分支拆分：`had_partial=False`（0 字节空闲套接字）直接静默关闭，不再 `log_error`；`had_partial=True`（Slowloris 式半截请求）保持 408 响应；活动请求执行期超时仍记录简短错误。
  - 新增 `config/includes.chroot/etc/locale.conf`（`LANG=C.UTF-8`，纯 LF，644），使 `/etc/default/locale -> ../locale.conf` 符号链接可解析。
  - `bird.service.d/override.conf` 增加 `Environment="BIRD_ARGS="`，消除 systemd 未设变量告警。
  - `index.html` `<head>` 内联 Rosé Pine Moon 配色 SVG data-URI favicon（`<link rel="icon">`）；`do_GET` 对 `/favicon.ico` 免鉴权直接返回 `204`（`Cache-Control: public, max-age=86400` + 安全头），不再产生 404。
  - `/api/backup/remote/test|push|restore` 的 400 失败分支经 `applog.get_logger("appliance-web")` 记录 WARNING（仅记录返回给客户端的安全错误消息，不落任何凭据）。
- **关键文件**：`config/includes.chroot/usr/local/sbin/appliance-web`、`config/includes.chroot/etc/locale.conf`、`config/includes.chroot/etc/systemd/system/bird.service.d/override.conf`、`config/includes.chroot/usr/local/share/appliance-web/index.html`、`tests/test_v4_appliance.py`。
- **验证**：`tests/test_v4_appliance.py` 新增 `TestLogAuditDisconnectHardening` 7 项回归测试（断连静默 ×5 类响应写入器、`handle_one_request` 三处捕获、空闲 0 字节超时静默 + Slowloris 408 保持、`handle_error` traceback 抑制、favicon 204、静态文件门禁、远端备份 WARNING）；`GET /favicon.ico` 实测返回 204；`bash tools/verify-release.sh --pre-build` 全部门禁通过（225 项单测 OK）。

---

## 2026-12-15 (文档：README 精简重写，去除宣传式修辞与冗余表述)

- **原因**：README 开头一段与「核心特性」堆叠宣传式词汇（「从根源消除」「一键热切换」「兜底」「安全加固」等），单句过长，读起来像模板文案；协同开发指南开头的口号式表述与 6.2 节的门禁说明也不够直接。
- **变更**：重写 `README.md` 的开头、「核心特性」六段与签名规则，改为短句直述事实（去掉「从根源消除」「一键」「兜底」「防变砖」等说法）；删除审计编号「（P1-1）」；将 `.factory-reset` 路径、`toram` / `Storage=volatile` 等关键信息补到句子里。`docs/COLLABORATION_DESIGN.md` 改写入头介绍与 6.2 节门禁说明（原文称 `--pre-build` 覆盖「门禁 1–4 与发布体积门禁」，实际该模式会跳过产物新鲜度与体积门禁）。
- **关键文件**：`README.md`、`docs/COLLABORATION_DESIGN.md`、`docs/designs/CHANGELOG.md`。
- **验证**：两份文档 `lint_copy_rules.py --typography` 均 0 条提示；命令、路径、分区参数、端口与门禁命令行未改动；单测 218 项与脚本实际行为核对一致。

---

## 2026-12-15 (文档校对：统一中文排版与术语，校正过时的事实数据)

- **原因**：`README.md`、协同开发指南与技术说明文档中，花引号与直角引号混用，中英留白、全角括号与标点旁空格不统一；`README.md` 与 `COLLABORATION_DESIGN.md` 的门禁说明仍写「66 项单元测试 + 体积门禁」，与实际脚本（`--pre-build` 跳过产物新鲜度与体积门禁）及当前 218 项单测不符，路线图基线仍写 `v4.7.6`。
- **变更**：
  - 6 份文档共 48 处中文花引号改为直角引号「」；修正中英/代码留白、全角括号与全角标点旁多余空格，裸写的 `--pre-build` 改为行内代码（`docs/designs/CHANGELOG.md`、`docs/COLLABORATION_DESIGN.md`）；
  - `README.md` 门禁示例拆为 `--pre-build`（静态检查 + 全量单元测试）与无参全量门禁（含产物新鲜度、SquashFS / initrd 体积与 `.img.gz` 对齐）两条；
  - 单测数量校正为 218+（`README.md`、`docs/COLLABORATION_DESIGN.md`），路线图基线版本由 `v4.7.6` 改为 `v4.7.7`。
- **关键文件**：`README.md`、`docs/COLLABORATION_DESIGN.md`、`docs/designs/*.md`。
- **验证**：`lint_copy_rules.py --typography` 对 `README.md`、`COLLABORATION_DESIGN.md`、`v4-slim-manifest-gateway.md`、`DOONA-GROUPS-UX-2026-12-13.md` 均 0 条提示（`CHANGELOG.md` 余 2 条为已标行内代码的 `node --check` 行级跳过提示）；实际运行 `python3 -B -m unittest tests.test_v4_appliance` 为 218 tests OK，`logs_policy_mgr` 为 9 个受管服务 / 256 MB 总预算，与文档描述一致。

---

## 2026-12-15 (UI 优化：移动端顶栏未保存状态双行对称网格布局，消除斜向错位换行)

- **原因**：在手机端（`<=640px`），顶栏存在未保存变更时，`.topbar-left` 内的标题 + `HTTP` + `未保存 (N) ▾` 与 `.topbar-actions` 内的按钮总宽超出屏宽，`flex-wrap: wrap` + `margin-left: auto` 将整个右侧操作区挤到第二行右端，形成左上+右下的斜向错位，且未同步增高 `--topbar-h` 导致弹窗/Toast 遮挡第二行。
- **变更**：
  - `app.css`：`<=768px` 隐藏冗余的 `#topProtoBadge`（协议由浏览器地址栏指示）；`<=640px` 隐藏 `#topBadge`/`#btnQuickTerm`/`#btnLogoutTop`（均已在底部导航「更多」面板提供），常规态保持单行不换行；当存在未保存变更（`.topbar:has(#unsavedWrap:not(.hidden))`）时自动切换为对称 2 行 CSS Grid（第 1 行：左标题 + 右主题/语言切换；第 2 行：左 `未保存 (N) ▾` 与右 `保存到 U 盘` 等高 36px 对齐，且按钮跨列严格对齐上方主题 + 语言宽度），并同步上调 `--topbar-h: 96px` 防止弹出层重叠。
  - `tests/test_v4_appliance.py`：在 `test_stable_width_vm_action_grid_toast_feedback_and_overwrite_keys` 补充移动端顶栏双行网格与 `--topbar-h: 96px` 回归断言。
- **关键文件**：`config/includes.chroot/usr/local/share/appliance-web/app.css`、`tests/test_v4_appliance.py`、`docs/designs/CHANGELOG.md`。
- **验证**：回归单测通过，纯 LF 与 CSS 花括号配平校验通过。

---

## 2026-12-15 (UX 批次：镜像上传覆盖确认 + 409 防护、标签切换零宽度跳动、桌面 VM 操作三列网格、统一 2 秒 Toast 反馈)

- **原因**：四项用户体验与后端安全缺陷：① VM 镜像重名上传会静默覆写 `/v2/images/` 既有镜像（仅事后 `.prev` 兜底），无确认交互也无后端拦截；② 侧边栏在短页签（无滚动条）与长页签（有滚动条）间切换时，滚动条出现/消失导致 `.app-shell`/`.content` 横向宽度跳动；③ 桌面端 `.vm-actions` 为左对齐 flex 换行，按钮参差拥挤，不如移动端 3 列网格整齐；④ `showAlert` 内联横幅与 Toast 双轨并行且默认停留 4.2–6.5 秒，操作反馈拖沓且残留常驻横幅。
- **变更**：
  - **镜像覆盖确认（后端）**：`pm_backup_stream.stream_image_upload()` 新增 `overwrite: bool = False` 参数，在 `mount_persistence("rw")` 内解析 `dst` 后、读取请求体/创建 tmp 前检查重名，未授权覆写时抛出 `FileExistsError`（零字节读取、无 tmp 残留）；`appliance-web._handle_image_upload()` 解析 `overwrite` 查询参数（`1/true/yes`）并透传，捕获 `FileExistsError` 返回 `409 {"code": "IMAGE_EXISTS"}`（不再落入 500）。
  - **镜像覆盖确认（前端）**：`uploadVmImage()` 改为 `async`，上传前经 `/api/vms/list` 尽力查询 `templates` 重名镜像：命中则弹 `confirmAction` 危险确认（EN/ZH i18n 文案含镜像名/大小、运行中 VM 挂载提示、`.prev` 轮转说明），确认后追加 `&overwrite=1`，取消则中止；`xhr.onload` 新增 409 分支显示本地化冲突提示。`i18n.js` 新增 5 个 EN/ZH 对称键（`img_upload_dup_title`/`img_upload_dup_confirm`/`img_upload_dup_inuse`/`img_upload_dup_replace_btn`/`img_upload_conflict`，占位符 `{name}/{size}/{vms}` 双语文一致）。
  - **零宽度跳动**：`app.css` `html` 新增 `scrollbar-gutter: stable` + `@supports not` 回落 `overflow-y: scroll`；`.content` 锁定 `min-width: 0; overflow-x: clip`；新增 `.content > [id^="tab-"] { width: 100%; min-width: 0; }` 钉死页签面板宽度，页签切换不再挤压/拉伸内容轨道。
  - **桌面 VM 操作网格**：桌面 `.vm-actions` 由 flex 换行升级为等宽 3 列网格（`repeat(3, minmax(68px, 1fr))`，`min-width: 214px; max-width: 264px`），`.vm-actions > .btn-ok:first-child` 整行 spanning 使停止态 VM 呈现「全宽启动 + 2×3」、运行态呈现整齐 3×3；移动端 `<=960px` 保持全宽 3 列（补 `min-width: 0; max-width: none` 覆盖桌面约束）。
  - **统一 2 秒 Toast**：`showToast` 默认 TTL 改为 2000ms，按消息文本去重（重复消息原地刷新计时/重播入场动画而非堆叠），自动消失增加 `.toast-item.is-leaving` 160ms 淡出过渡（点击关闭仍即时移除）；`showAlert(id, type, text, opts)` 重构：仅持久/进行中状态保留内联 `.alert`（`opts.inline === true`、`⏳` 前缀后台任务、`vmListMsg` 的 libvirtd 未运行通告），其余瞬时反馈一律 `hideAlert(id)` + 2 秒 Toast，后台任务完成后自动清除旧内联横幅并以 Toast 呈现结果；`#toastStack`（`z-index: 160`）在登录/首启界面与模态框之上均可见。
  - **测试**：`tests/test_v4_appliance.py` 新增 3 个回归测试——`TestPersistenceMgr.test_image_upload_duplicate_guard_and_overwrite_rotation`（重名 `FileExistsError` 零读取 + `overwrite=True` 替换并轮转 `.prev`/`.sha256`）、`TestApplianceWebGuards.test_image_upload_http_409_guard_and_overwrite_200`（HTTP 200/409 IMAGE_EXISTS/200+`.prev` 全链路）、`TestGatewayProfileAndUi.test_stable_width_vm_action_grid_toast_feedback_and_overwrite_keys`（scrollbar-gutter/`.content` 锁宽/页签钉宽、桌面 3 列网格与移动端覆盖、2000ms TTL/去重/淡出/showAlert 路由、5 个覆盖确认 i18n 键双语对称与占位符一致）。
- **关键文件**：`config/includes.chroot/usr/local/lib/appliance-web/pm_backup_stream.py`、`config/includes.chroot/usr/local/sbin/appliance-web`、`config/includes.chroot/usr/local/share/appliance-web/app.js`、`config/includes.chroot/usr/local/share/appliance-web/app.css`、`config/includes.chroot/usr/local/share/appliance-web/i18n.js`、`tests/test_v4_appliance.py`。
- **验证**：`bash tools/verify-release.sh --pre-build` 全部门禁通过（纯 LF、shebang/`+x`、`sh -n`/`bash -n`、`node --check`、无硬编码版本、pyflakes、全量 unittest、零 `.pyc`）。

---

## 2026-12-15 (远端备份列表：移除 rsync 冗余警告横幅并结构化 i18n 本地化剩余提示)

- **原因**：`list_remote_backups()` 在 rsync 成功列举时附带固定警告文案（retention pruning 提示），与 rsync 卡片既有说明（`rb_rsync_note`）重复，且 `#btnRbList` 直接渲染英文 `message` 无法本地化；剩余两条提示（rsync 远端目录未创建、自定义 HTTP 不支持列举）同样为硬编码英文。
- **变更**：
  - `remote_backup_mgr.py`：rsync 成功返回精简为 `{"ok", "provider", "items"}`（与 webdav/s3 对齐，不再输出 `message`）；rsync 目录未创建分支新增 `message_key="rb_list_dir_missing"` + `params={"target": ...}`；自定义 HTTP 分支新增 `message_key="rb_list_http_unsupported"` + `params={}`；两处均保留旧英文 `message` 向后兼容。
  - `i18n.js`：新增 EN/ZH 对称键 `rb_list_dir_missing`（含 `{target}` 占位符）与 `rb_list_http_unsupported`；`app.js` `#btnRbList` 处理器优先经 `i18nKeyExists`/`tf` 渲染 `message_key`（回落 `message`），仅在消息非空时 `showAlert("rbMsg", "warn", ...)`。
  - `tests/test_v4_appliance.py`：扩展 rsync 列举断言（成功返回不含 `message`/`message_key`；目录缺失分支校验 `message_key`/`params`/legacy `message`；http 分支校验 `rb_list_http_unsupported`），并在 i18n 键计数检查中追加两个新键的 EN/ZH 双存在性与 `{target}` 占位符断言。
- **关键文件**：`config/includes.chroot/usr/local/lib/appliance-web/remote_backup_mgr.py`、`config/includes.chroot/usr/local/share/appliance-web/i18n.js`、`config/includes.chroot/usr/local/share/appliance-web/app.js`、`tests/test_v4_appliance.py`。
- **验证**：`bash tools/verify-release.sh --pre-build` 全部门禁通过（纯 LF、shebang/`+x`、`sh -n`/`bash -n`、`node --check`、pyflakes、全量 unittest、零 `.pyc`）。

---

## 2026-12-15 (UI 修复：rsync 面板 SSH 私钥路径输入框被 `.btn-sm` 压缩，高度与标准控件不一致)

- **原因**：「远程备份」→ `rsync (SSH / Daemon)` 面板（`#rbPaneRsync`）中 `#rbRsyncSshKey` 与 `.btn-sm` 按钮 `#btnRbGenKey` 同处一个 `.row`，触发 `app.css` 紧凑对齐规则 `.row:has(> .btn-sm) > input[type=text]:not(.ctrl-md)`，输入框被压缩为 `--ctrl-h-sm`（32px），明显小于 `#rbRsyncSshPort`/`#rbRsyncTarget` 等标准 `--ctrl-h`（38px）兄弟控件；且该输入框 `flex:1` 无 `min-width:0`，在等三分栏 `.grid-3` 中与极窄的 SSH Port 列同排，路径输入框被横向挤压。Shadowsocks 共享卡片存在同类问题：`#ssSharePubHost`/`#ssShareUri` 与标准 `--ctrl-h` 输入框 `#ssShareRemark` 同排却被相邻 `.btn-sm` 按钮压缩。
- **变更**：
  - `index.html`：`#btnRbGenKey`、`#btnDetectSsPubIp`、`#btnCopySsUri` 移除 `.btn-sm`（恢复标准 `.btn` 高度，紧凑对齐规则不再触发）；`#rbRsyncSshKey`、`#ssShareUri` 补 `min-width:0` 正确 flex 收缩；rsync 面板三栏行改用 `grid-3 rb-rsync-grid`，Compress 字段移除内联 `align-items:flex-end`（基线对齐改由 CSS 统一处理）。
  - `app.css`：新增 `.rb-rsync-grid` 比例网格（Port `minmax(150px,1fr)` | 密钥路径 `minmax(0,2.2fr)` | Compress `auto`）与字段拉伸基线对齐规则（`margin-top:auto`，消除标签换行导致的高度错位）；`<=768px` 媒体块新增 `.grid-3.rb-rsync-grid` 单列堆叠（双类选择器优先于 `<=960px` 的 `.grid-3` 两列规则），`<=960px` 沿用既有 `.grid-3` 两列 + Compress 整行行为；工具栏/卡片头紧凑行均未改动。
  - `tests/test_v4_appliance.py`：新增 `TestGatewayProfileAndUi.test_rsync_pane_ssh_key_standard_ctrl_height` 回归断言（`#btnRbGenKey` 无 `.btn-sm`、`#rbRsyncSshKey` 具备 `min-width:0`、`.rb-rsync-grid` 接线与移动端单列堆叠规则存在）。
- **关键文件**：`config/includes.chroot/usr/local/share/appliance-web/index.html`、`config/includes.chroot/usr/local/share/appliance-web/app.css`、`tests/test_v4_appliance.py`。
- **验证**：`bash tools/verify-release.sh --pre-build` 全部门禁通过（纯 LF、shebang/`+x`、shell/JS/Python 语法、pyflakes、全量 unittest、零 `.pyc`）；CSS 花括号配平与新回归断言单独复核通过。

---

## 2026-12-15 (文档治理：重构规范 `AGENTS.md` 开发准则并同步 `COLLABORATION_DESIGN.md`)

- **原因**：原 `AGENTS.md` 侧重架构摘要，缺少与 `v4.7.7` 现网能力对齐的条目（Fail-Closed Ed25519 OTA 签名、Smart Select/诊断观测、全内存 `LogNamespace` 日志策略）以及可执行的后端/Shell/前端/测试门禁与测试宿主机安全准则；`docs/COLLABORATION_DESIGN.md` 仍停留在 `v4.7.6` 且缺少新增模块与 Fail-Closed 验签描述。
- **变更**：
  - `AGENTS.md` 重构为 6 大精炼章节：v4.7 架构与不变量（含 Ed25519 OTA、引导层冻结与 `slot.cfg`/`layout_version` 兼容性契约、Manifest 双写同步、`simple_routing`/`gw_diag`/`logs_policy_mgr`）、代码与工程规范（纯标准库/薄路由/原子写盘/流式边界/LF+shebang+`auto/config`/pyflakes）、Web UI 准则（保留布局自解释原则、Rosé Pine 令牌、`background-color:` 避坑、Vanilla JS & i18n 强对称）、测试与签名构建发布门禁（`verify-release.sh --pre-build` 与全量门禁）、7 条绝对安全红线（新增禁止未授权改动线上测试机与禁止破坏 RAM-only 防磨损不变量）、Git Conventional Commits 与变更追溯规范。
  - `docs/COLLABORATION_DESIGN.md` 同步版本头至 `v4.7.7`，更新模块所有权矩阵（补齐 `gw_smartselect.py`、`gw_diag.py`、`logs_policy_mgr.py`、`tools/ota-keygen.sh`、`tools/verify-release.sh`、内置 `ota-pubkey.pem` 与 214+ 单测规模）以及 Fail-Closed Ed25519 签名验证、引导层 `layout_version` 契约与构建说明。
- **关键文件**：`AGENTS.md`、`docs/COLLABORATION_DESIGN.md`、`docs/designs/CHANGELOG.md`。
- **验证**：`bash tools/verify-release.sh --pre-build` 全部门禁通过；三份文档纯 LF（零 `\r`）与引用路径存在性核验通过。

---

## 2026-12-15 (构建发布：v4.7.7 首个 Ed25519 签名固件镜像与 OTA 公钥入库)

- **原因**：交付 P1-1 固件签名供应链：生成官方 Ed25519 OTA 签名密钥对，将公钥固化进只读 SquashFS 信任锚（`/usr/share/appliance/ota-pubkey.pem`），并以该密钥签名重建统一磁盘镜像，使 fail-closed OTA 策略下的设备可验证升级链。
- **变更**：
  - `tools/ota-keygen.sh` 生成密钥对：私钥仅存于仓库外 `/root/.config/debian-kvm-live/ota-signing.key`（mode 600，未入库）；公钥写入 `config/includes.chroot/usr/share/appliance/ota-pubkey.pem`（mode 644），`.gitignore` 新增 `!config/includes.chroot/usr/share/appliance/ota-pubkey.pem` 白名单放行。
  - 公钥 SHA-256 (DER) 指纹：`0a99d4196bf79ac3dd431e28d1d998098aa77f4a5bf8a7c3c8d3620aabfe2bad`。
  - `lb clean && lb config` 后全量 `lb build`（日志 `build-20261215-100935.log`，退出 0，「Build completed successfully」）；`OTA_SIGNING_KEY=... bash tools/build-disk-image.sh` 产出签名镜像：`signed: true`，`manifest.sha256.sig` 对内置公钥交叉验证 OK。
- **关键文件**：`config/includes.chroot/usr/share/appliance/ota-pubkey.pem`、`.gitignore`、`docs/designs/CHANGELOG.md`。
- **验证**：
  - `binary/live/filesystem.squashfs` 214,396,928 字节（204 MiB ≤ 320 MiB 目标）；`unsquashfs -cat` MD5 与 `config/includes.chroot/` 源文件逐一比对全部 MATCH：`ota-pubkey.pem`、`appliance-web/app.css`、`app.js`、`logs_policy_mgr.py`、`gw_diag.py`（5/5）。
  - `debian-kvm-v4.7.7-amd64.img.gz` 270,833,173 字节（≈258.3 MiB），SHA-256 `9f1871ee70b5424ce06449e8f9c2bf79c15de8d0c5116623928d6ba3a5a82e47`（`.sha256` 同步生成）。
  - `tools/verify-release.sh` 全部门禁通过（ALL RELEASE GATES PASSED，退出 0）：零 `.pyc`/`__pycache__`、脚本 LF/shebang/shell+node 语法、版本硬编码扫描、pyflakes 50 文件、Python 单测 214/214 OK、构建产物与 `config/` 同步、squashfs/initrd 尺寸、镜像新于 squashfs、package-lists↔chroot dpkg 交叉核对。

---

## 2026-12-15 (文档：确立 Web UI 设计原则「以布局自解释，减少冗余标签」)

- **原因**：梳理 `AGENTS.md` 时误删了末尾的 UI 设计理念句（`Avoid unnecessary secondary labels and descriptions. Let the layout do the explaining.`）；该理念对 Web 面板 UI 打磨仍有指导价值，应作为正式设计原则沉淀。
- **变更**：在 `AGENTS.md` 新增「二、Web UI 设计原则」章节（原「绝对禁止的操作」「变更追溯规范」顺延为三、四），并同步至 `docs/designs/DOONA-GROUPS-UX-2026-12-13.md` 作为全局设计原则。
- **关键文件**：`AGENTS.md`、`docs/designs/DOONA-GROUPS-UX-2026-12-13.md`、`docs/designs/CHANGELOG.md`。
- **验证**：两处文档渲染检查通过，章节编号与交叉引用一致，未改动任何技术内容。

---

## 2026-12-15 (UI 修复：弹窗内 `<select>` 浅色模式箭头平铺与深色模式箭头丢失)

- **原因**：`app.css` 中 `.modal-dialog :is(input, select, textarea)` 与 `.auth-wrap :is(input, select, textarea)` 使用了 `background: var(--bg)` 简写属性，其优先级 `(0,1,1)` 高于基础 `select` `(0,0,1)`，导致弹窗/登录卡片内所有 `<select>`（包括网页终端弹窗 `#termTargetSel`）的 `background-repeat`、`background-size`、`background-position` 与深色模式 `background-image` 被重置；浅色模式下 `:root[data-theme="light"] select` `(0,2,1)` 仅覆写了 `background-image`，进而导致下拉箭头以原始高度横向平铺覆满整个下拉框。
- **变更**：将 `app.css` 中 `.modal-dialog`/`.auth-wrap` 输入控件及基础控件的背景声明改为 `background-color`，保留 `<select>` 自定义箭头的 `background-image`/`no-repeat`/`position`/`size`；在 `tests/test_v4_appliance.py` 新增回归断言防止再次引入 `background:` 简写覆盖。
- **关键文件**：`config/includes.chroot/usr/local/share/appliance-web/app.css`、`tests/test_v4_appliance.py`、`docs/designs/CHANGELOG.md`。
- **验证**：`tests.test_v4_appliance`（含 `TestLogsPolicyAndDegradationI18n.test_batch_b_css_classes_and_palette`）通过，纯 LF 与花括号配平校验通过。

---

## 2026-12-14 (Batch A+B：运行时降级全量 i18n / 网页终端弹窗化解耦 / 专用日志管理与易失性分片存储策略)

- **原因**：总览降级告警此前仅能渲染后端硬编码英文文案，无法随 EN/中 切换本地化；内嵌式终端子页占用宝贵的「日志管理」导航位且无法后台保活；journald 日志与所有服务共享同一 RAM 缓冲，单一高频服务可挤占其他服务日志且无按服务隔离/轮转/清理能力。本次交付 Batch A（后端结构化降级 i18n 载荷 + `logs_policy_mgr` 易失性日志策略引擎）与 Batch B（前端终端弹窗 + 专用日志管理/存储策略 UI + 降级 i18n + UI 测试）。
- **变更**：
  - **Batch A（后端）**：`web_system.get_runtime_degradations` 为每条降级告警附加 `title_key`/`detail_key`/`params` 三元组（旧英文字段保留兼容）；新增 `logs_policy_mgr.py`：`Storage=volatile` 强制 RAM-only、全局 RAM 预算 + 9 个受管服务 `LogNamespace` 隔离（`/etc/appliance/log-policy.json` Tier 1 持久化、256MB 总预算硬顶、`appliance-apply-credentials.sh` 开机重应用钩子）、`scan_journal_ram_usage` 按命名空间统计分片、`run_log_maintenance`（rotate/vacuum/clear）与 `restart_managed_service`（appliance-web 走 systemd-run 延迟自重启）；`appliance-web` 新增全鉴权 `GET/POST /api/logs/policy`、`POST /api/logs/maintenance`、`POST /api/logs/policy/restart-unit`，`/api/logs(.download)` 透传 `since`/`namespace` 过滤。
  - **Batch B（前端）**：`index.html` 侧栏 console 图标改日志文档、顶栏 `#btnQuickTerm` 增加实时会话绿点、移动 sheet 新增 `#btnMobileTerm`；`#tab-console` 重构为「System Logs + Storage & Rotation」双子页（RAM 摘要条、命名空间/时间范围过滤、行内换行/复制/下载、策略三卡片：全局预算/默认命名空间/按服务隔离表），彻底移除 `#sub-con-term`；新增 `#modalWebTerminal` 弹窗终端（最大化、Esc/Tab 直透 xterm、Alt+T 全局开关、隐藏不杀会话、VM 串口 Console 一键拉起）与 `#modalLogPolicy` 服务策略弹窗；`app.js` 新增 `tf`/`i18nKeyExists` 本地化渲染降级告警、`updateTermStatusUi`/`openTerminalModal`/`closeTerminalModal` 终端弹窗解耦、`loadLogPolicy`/`renderLogPolicyOverview`/`runLogMaint`/`restartLogService` 日志策略 UI 全链路；`i18n.js` 新增全部 `ov_deg_*`（含 `{param}` 占位符与后端严格对齐）、`term_*`、`logs_*`、`log_pol_*` 键并保持 EN/ZH 100% 对称（移除废弃 `sub_term`）；`app.css` 全部新增样式复用 Rosé Pine Moon/Dawn 令牌（零旧版硬编码色值）。
  - **测试**：`tests/test_v4_appliance.py` 新增 `TestLogsPolicyAndDegradationI18n` 四组 Batch B UI 校验（HTML ID/legacy 移除、JS 接线与 xterm 守卫、CSS 类与调色板、i18n 对称性 + 后端 `title_key`/`detail_key`/占位符全覆盖）。
- **关键文件**：`config/includes.chroot/usr/local/lib/appliance-web/{web_system,logs_policy_mgr,metrics_logs_mgr,persistence_mgr}.py`、`config/includes.chroot/usr/local/sbin/{appliance-web,appliance-apply-credentials.sh}`、`config/includes.chroot/etc/appliance/persist.manifest`、`config/includes.chroot/usr/local/share/appliance-web/{index.html,app.css,app.js,i18n.js}`、`tests/test_v4_appliance.py`、`docs/designs/CHANGELOG.md`。
- **验证**：`node --check app.js/i18n.js` 过；全文件纯 LF；`python3 -B -m unittest` 三个相关测试类 40/40 通过；i18n EN/ZH 910 键全对称、HTML/JS 引用零缺失、降级键占位符与 `web_system.py` 后端参数严格一致；`app.css` 零旧版硬编码色值。

---

## 2026-12-14 (透明网关与系统观测增强：实时连接/分流试算/设备分流/降级与内存预算/Smart Select 退避/规则集与旁路视图)

- **原因**：参考 `honk`（Doona 活动/流诊断/Score 退避）与 `landscape`（设备维度观测/规则与自监控），在不引入数据库与重型前端框架前提下补齐透明旁路由排障与控制面闭环（排除链式多跳，仅覆盖 #1/#2/#3/#4/#5/#6/#8）。
- **变更**：
  - **Batch 1（Schema / 编译 / 核心观测）**：`persist.manifest` 与 `persistence_mgr.DEFAULT_MANIFEST` 纳入 `etc/appliance/devices.json`；`sb_profile.py` 与 `sb_compile.py` 新增 `simple_routing.device_overrides`（`force` 前置 `ip_is_private: direct` 防回环，`default` 置于规则后）、`dns.hosts`（sing-box `>=1.12` `type: hosts` / `1.11` `predefined` 规则，Mirage-rs 透传并提示 CIDR 差异）及 `smart_select.{backoff_enabled,stall_trigger_enabled,close_conns_on_switch}`；`gw_telemetry.py` 新增设备别名持久化、内核邻居融合 `list_lan_devices`、`get_live_connections`、`close_connections` 与 `select_proxy_node(..., close_conns=...)`；`gw_smartselect.py` 新增坏节点指数退避（5m→15m→1h + 全挂兜底 + 手动重置）、活跃流有发无收停滞提前评估、以及切节点可选自动断开旧连接。
  - **Batch 2（诊断服务 / 健康监控 / 鉴权 API）**：新增 `gw_diag.py` 实现 `trace_routing_target`（静态 Hosts → 私有直连 → 强制设备覆写 → 简洁分流精确/规则集提示 → 默认设备覆写 → Final/Smart Select 实际节点解析与 BIRD `nchnroutes.conf` IPv4 前缀交叉检查）、`get_ruleset_cache_status`/`refresh_ruleset_cache` 与 `get_bypass_route_overview`；`web_system.py` 新增 `get_cgroup_memory_budget`、`get_runtime_degradations` 与 3s TTL `get_system_health`；`appliance-web` 接入 9 个全鉴权接口与 `/api/proxy/select` `close_conns` 透传。
  - **Batch 3（Doona Rosé Pine UI 与国际化）**：`index.html`/`app.css`/`app.js`/`i18n.js` 新增总览 `#ovDegradationsCard` + `#ovMemBudgetCard`、透明网关 `#sub-gw-activity`（规则试算/3s 可暂停实时连接表与断连/局域网设备与别名弹窗）、简洁分流 `#srDevicesCard`/`#modalSrDevice` + `#srDnsHostsWrap` + `#srRulesetsCard`、Smart Select 3 开关与退避角标、代理节点 `#gwSelCloseConns` 勾选及 BIRD `#birdBypassCard`；全部样式严格复用 Rosé Pine 令牌并保持 EN/ZH 100% 键对称。
- **关键文件**：`config/includes.chroot/etc/appliance/persist.manifest`、`config/includes.chroot/usr/local/lib/appliance-web/{sb_profile,sb_compile,gw_telemetry,gw_smartselect,gw_diag,web_system,persistence_mgr}.py`、`config/includes.chroot/usr/local/sbin/appliance-web`、`config/includes.chroot/usr/local/share/appliance-web/{index.html,app.css,app.js,i18n.js}`、`tests/test_v4_appliance.py`、`docs/designs/CHANGELOG.md`。
- **验证**：`node --check app.js/i18n.js` 过；Python 语法/纯 LF/零 `__pycache__`/零旧版蓝绿硬编码/i18n EN-ZH 全键对齐检验全过；相关 8 个测试类 96/96 通过。

---

## 2026-12-14 (UI/UX：Doona / Rosé Pine 视觉体系与 Shell 层级反转重构)

- **原因**：原 UI 采用冷蓝/Slate 深色配色与传统「深色侧栏 + 扁平内容区」外壳，与目标产品形态（Doona demo.daeuniverse.org 风格）不一致，且明暗主题存在大量硬编码遗留色值导致亮色主题对比度与一致性不足。本次交付：全量迁移至 Rosé Pine 设计令牌（暗色 Moon `#232136` 基底 / 亮色 Dawn `#faf4ed` 基底），并采用 Shell 表面层级反转布局（Options 1A + 2A）：侧栏回落页面底色、`.content` 主舞台抬升为 `--surface` 圆角面板、内部 `.card`/`.bento-card` 回落 `--bg`，形成 Doona 式三层表面纵深。
- **变更**：
  - `app.css`：`:root` 与 `:root[data-theme="light"]` 全量重写为 Rosé Pine Moon/Dawn 令牌（新增 `--hl-low/med/high`、`--subtle`、`--on-accent/ok/warn/err`、`--iris`、`--rose`、`--rp-c1..c6`、`--radius-xs/xl`、`--shadow-elevated/lg`、`--underlay`；`--border` 改为 `color-mix` 半透明描边；保留 `--ctrl-h*`/`--topbar-h`/`--ease-out`/`--font`/`--mono` 与全部 `@font-face`）。Shell 反转：`.app-shell` 限宽 1600px 居中、`.sidebar` 240px 回落 `--bg` 无边线、`.brand-mark` 改实心描边块、`.brand-name` 应用 `--rp-c1→c3→c6` 三色渐变字标、`.nav-item` 40px 高/悬停 `--hl-low`/激活 `color-mix(accent 14%, surface-2)`、`.topbar` 去底边线、`.content` 抬升 `--surface` + `--radius-xl` 顶部圆角（≤960px 同步适配）。组件迁移：`.subtabs` 分段控件（`--surface-2` 底 + 激活 `--surface`/accent 描边/`--shadow`）、`.badge` 改 `--radius-xs` + 36% `color-mix` 语义边线、`.btn-primary/ok` 去假高光改 `--on-accent/--on-ok` 实色、输入框默认 `--surface`/`--border-strong`（`.modal-dialog`/`.auth-wrap` 内回落 `--bg`）+ accent 26% focus 环、`<select>` 箭头 SVG 与 checkbox/radio checked 图形按明暗主题切换 `--on-accent` 对比色（`#191724`/`#fffaf3`）、`.modal-backdrop`/`.toast-item`/`.modal-dialog` 改用 `--underlay`/`--surface`+`--shadow-elevated`/`--shadow-lg`、`.auth-wrap .card` 显式保持 `--surface` 抬升。全量清理 `:root` 之外全部硬编码冷蓝/翠绿/Slate 色值（含 `.bento-*`、`.core-tile`、`.meter-*`、`.topo-*`、`.nft-*`、`.sb-*` Scratch 画布/调色板/迷你芯片、`.gw-*`、`.sr-*`、`.ssel-*` 及亮色覆写规则），统一迁移为 `var(--*)` 与 `color-mix(in srgb, ...)`；`.sb-block` 类别色板改为 `color-mix(类别色 30%, --surface-2)` 双主题自适应 tint（dnat 类别因无橙色令牌映射至 `--rose`）。
  - `index.html`：`#metaThemeColor` 默认值与首启预设脚本改为 `#232136`/`#faf4ed`；删除确认标题 `#fca5a5` → `var(--err-text)`（2 处）；导出敏感警告 `var(--warn, #d97706)` → `var(--warn-text)`。
  - `app.js`：`applyTheme` 的 `metaThemeColor` 同步切换 `#faf4ed`/`#232136`；两处 xterm.js 终端配色统一为 Rosé Pine Dawn/Moon（`#f4ede8`/`#191724` 底 + `#286983`/`#9ccfd8` 光标）；内联色值迁移（`#fcd34d`/`#fbbf24` → `var(--warn-text)`，`#fca5a5`/`#f87171` → `var(--err-text)`，`#93c5fd` → `var(--accent-text)`，节点组行 `rgba(59,130,246,…)`/`rgba(15,23,42,…)` → `color-mix`/`var(--panel-subtle)`）。
- **关键文件**：`config/includes.chroot/usr/local/share/appliance-web/{app.css,app.js,index.html}`、`docs/designs/CHANGELOG.md`。
- **验证**：`node --check app.js` 零语法错误；`TestSimpleRoutingMode` + `TestSmartSelectCore` + `TestSmartSelectApiAndService` + `TestSmartSelectUiAndI18n` + `TestGatewayProfileAndUi` 56/56 通过；全量 `tests.test_v4_appliance` 157/157 通过；Python 扫描确认 `app.css`（`:root` 外）与 `app.js`/`index.html` 零残留旧版 `#2563eb`/`#3b82f6`/`#1d4ed8`/`#0a0f17`/`#10b981`/`#059669`/`#ef4444`/`#fca5a5` 及 `rgba(37, 99, 235`/`rgba(59, 130, 246`/`rgba(16, 185, 129`；三个文件纯 LF（零 `\r`）；CSS 花括号配平；`--ctrl-h*`/`--topbar-h`/`@font-face`/Inter/PingFang SC 与全部既有类名/ID 保留。

## 2026-12-14 (简洁分流：URLTest 测速组快速添加与规则弹窗联动适配)

- **原因**：简洁分流（gw-simple）面板此前无法直接管理 URLTest 测速组：用户需切到「透明网关 -> 代理节点」标签页才能新建/测速/编辑/删除测速组，规则弹窗中也缺少快速建组入口，导致「为 AI/流媒体规则一键绑定地区测速组」这类常见操作路径过长。本次交付：简洁分流内嵌测速组卡片网格 + 地区一键添加条 + 规则弹窗内快速建组联动，并打通后端 `apply_simple_routing` 对 `urltest_groups` 的整体替换能力。
- **变更**：
  - `gw_profile.py`：`apply_simple_routing` 新增 `urltest_groups` 载荷处理（非 list 抛 `ValueError`），与 `simple_routing`/`dns`/`transparent` 并列，整体替换档案测速组后统一编译激活。
  - `index.html`：`#sub-gw-simple` 在 `#srControlCard` 与 `#srRulesCard` 之间插入紧凑卡片 `#srGroupsCard`（标题 + `#srGroupCountPill` 计数徽标 + `#btnSrAddGroup` 新建按钮 + `#srQuickRegBar` 一键地区添加条 + `#srGroupsList` 网格）；`#modalSrRule` 的 Outbound 字段改为 `.sr-target-row`（`#srEditTarget` + `#btnSrEditQuickGroup` 快速建组「+」按钮）。
  - `app.css`：新增 `.sr-quick-reg-bar`（flex wrap，`:empty` 自动隐藏）、`.sr-groups-grid`（`auto-fill minmax(230px,1fr)` 响应式网格）、`.sr-group-item`/`.sr-group-head`/`.sr-group-tag`/`.sr-group-meta`/`.sr-group-best`/`.sr-group-actions` 卡片样式（全部复用 `--surface-2`/`--border`/`--radius-md` 等既有设计令牌，明暗主题双兼容）与 `.sr-target-row`（select 弹性 + 按钮不收缩，不自带高度/内边距覆盖，遵循 `--ctrl-h`/`--ctrl-h-sm` 令牌）。
  - `app.js`：新增 `gwGroupAfterSaveCb` 保存回调钩子；`window._editGwGroup(idx, opts)` 支持 `defaultTag`/`defaultMatchMode`/`onSaved` 可选项（旧调用方 100% 兼容）；`#btnSaveGwGroup` 保存后触发回调并在 gw-simple 激活时刷新简洁分流；`submitGatewayProfile` 成功后在 gw-simple 激活时同步刷新简洁分流 UI（`srDraft` 未保存草稿不丢失）；`window._delGwGroup` 同步清理 `srDraft` 中对被删组的引用（默认出站回退 selector、规则 target/fallback/detour 复位）并按需重渲染；`window._testGwGroup` 警告提示按当前子页路由到 `srAlert`/`gwProxyMsg`，同时更新 `#btnTestGrp-` 与 `#btnSrTestGrp-` 双按钮状态，测速完成后刷新简洁分流；`pollGwTelemetry` 在 gw-simple 激活时追加 `renderSrGroupsSection()`；新增 `renderSrGroupsSection()`（渲染计数徽标、`GW_REGION_PRESETS` + `matchUrltestGroupNodes` 驱动的「+ auto-xx (N)」一键地区添加条、含标签/叶节点数/匹配模式/间隔/容差/`group_now`/`group_best` 最快节点与测速/编辑/删除操作的组卡片，全部 `esc()` 转义）与 `quickAddSrRegionGroup()`（一键建组 → `submitGatewayProfile(false)` 持久化 → 刷新下拉与网格 → toast）；`#btnSrAddGroup` 接线 `_editGwGroup(-1, { defaultMatchMode: "region" })`；`#btnSrEditQuickGroup` 接线（快照规则弹窗输入 → 快速建组 → `onSaved` 重开规则弹窗、恢复输入、刷新 `#srEditTarget`/`#srEditFallback` 选项并选中新组）。
  - `i18n.js`：EN/ZH 各新增 6 键（`sr_groups_title`/`sr_btn_add_group`/`sr_grp_test`/`sr_grp_edit`/`sr_grp_del`/`sr_grp_nodes_unit`），100% 键对称（689 keys）。
  - `tests/test_v4_appliance.py`：`TestSimpleRoutingMode` 新增 `test_simple_routing_apply_with_urltest_groups`（sing-box 与 mirage-rs 双引擎下 `urltest_groups` 载荷应用 + 规则目标 `auto-us`/`auto-hk` 编译断言，全部路径 mock 至 `TemporaryDirectory`）；扩展 `test_simple_routing_ui_and_i18n_wiring`（HTML/JS/CSS/i18n 六键双语接线断言）。
- **关键文件**：`config/includes.chroot/usr/local/lib/appliance-web/gw_profile.py`、`config/includes.chroot/usr/local/share/appliance-web/{index.html,app.css,app.js,i18n.js}`、`tests/test_v4_appliance.py`、`docs/designs/CHANGELOG.md`。
- **验证**：`TestSimpleRoutingMode` + `TestSmartSelectCore` + `TestSmartSelectApiAndService` + `TestSmartSelectUiAndI18n` + `TestGatewayProfileAndUi` 56/56 通过；全量 `tests.test_v4_appliance` 157/157 通过；`gw_profile.py` `ast.parse` 零错误；`node --check` app.js/i18n.js 零语法错误；i18n EN/ZH 键对称校验 689 keys 通过；`config/includes.chroot` 零 `__pycache__`/`.pyc` 残留；全部改动文件纯 LF。

## 2026-12-14 (Stage 2 前端：Smart Select 双模式「立即探测」UX——预览/实时进度条、最优/超时节点高亮、双语 i18n)

- **原因**：承接 Stage 1 续（双模式探测后端），Web UI 的 Probe Now 此前只有单一「live」语义且无进度反馈：未启用/未保存草稿/引擎停机时点击会直接扰动活动流量，探测期间用户也看不到任何进展。本次交付前端双模式 UX：按运行态自动选择「预览测速（零副作用）」或「实时巡检」，提供 1 秒级进度条、候选池最优/超时节点高亮与完成 toast，中英双语 100% 对齐。
- **变更**：
  - `index.html`：`#ssStatusCard` 的 KPI 网格与候选池抽屉之间新增紧凑进度条块 `#ssProbeProgressWrap`（`#ssProbeProgressText` 模式标签+done/total、`#ssProbeProgressPct` 百分比、`#ssProbeProgressFill` 填充条），默认 `hidden`。
  - `app.css`：新增 `.sr-status-pill.is-probing`（accent 软底 + `.dot` 脉冲动画，`prefers-reduced-motion: no-preference` 门控）；`.ss-probe-progress`/`.ss-probe-head`/`.ss-probe-bar`（6px 圆角 `--surface-3` 轨道）/`.ss-probe-fill`（`--accent` + `width 0.2s ease` 过渡）；`.ss-pool-chip.is-best`（`--ok` 边框 + `--ok-soft` 底）与 `.ss-pool-chip.is-timeout`（0.78 透明度 + `--err` 边框）及 `.ss-pool-delay-timeout`（`--err-text`）；全部复用既有设计令牌，明暗主题双兼容。
  - `i18n.js`：EN/ZH 各新增 11 键（`ss_btn_probe_preview`/`ss_btn_probing`/`ss_status_probing_round`/`ss_probe_mode_preview`/`ss_probe_mode_offline`/`ss_probe_mode_live`/`ss_probe_timeout`/`ss_probe_done_toast`/`ss_probe_preview_empty`/`ss_probe_started_preview`/`ss_probe_started_live`），保留既有 `ss_btn_probe`/`ss_status_probing`，100% 键对称（683 keys）。
  - `app.js`：新增 `ssIsPreviewMode(d)`（未启用/有未保存草稿/代理停机 → 预览模式）与 `ssProbeWaitUntilTs`/`ssProbeSeenActive` 跟踪 + 1s 快速轮询器 `gw-smart-probe`（`ssProbeFastActive()` 门控：`probe_progress.active` 或守护进程唤醒宽限窗内持续轮询，观测到完成后清理状态、停止轮询并 toast `prog.summary` 兜底 `ss_probe_done_toast`）；`renderSmartSelect` 新增 Probe Now 按钮双模式文案/禁用态（`Probing... X/Y`）、进度条渲染（preview/offline/live 三态标签 + 百分比）、候选池 chips 按 `merged_node_delays` 最快优先重排并标注 `is-best`/`is-timeout`（超时显示「超时」徽标）、基准节点下拉选项标签随延迟签名刷新（`tag (123 ms)`/`tag (超时)`，保持 value 精确 tag 与选中值）、最新日志条在决策日志与 `d.probe.summary` 间按时间戳取新；`ssStatusPillState` 探测中优先返回 `is-probing`/`ss_status_probing_round`；`triggerSmartSelectProbe` 改为双模式 POST（`mode: preview|live` + 预览时携带 `draft`），无候选时 warn toast（非绿色成功），否则自动展开候选池抽屉、启动快速轮询并给出对应启动 toast；`finally` 仅在无活动探测轮时恢复按钮可用态。
  - `tests/test_v4_appliance.py`：`TestSmartSelectUiAndI18n` 扩展——HTML 新增 `ssProbeProgressWrap`/`ssProbeProgressFill`/`ssProbeProgressText` 断言；app.js 新增 `merged_node_delays`/`"gw-smart-probe"`/`ssIsPreviewMode`/`ssProbeProgressWrap`/`ssProbeFastActive`/`ssProbeWaitUntilTs` 接线断言；app.css 新增 `.ss-probe-progress`/`.ss-probe-head`/`.ss-probe-bar`/`.ss-probe-fill`/`.is-probing`/`.ss-pool-chip.is-best`/`.ss-pool-chip.is-timeout` 断言；i18n 必备键扩至 16 个（含全部 Stage 2 新键）且 EN/ZH 对称校验不变。
- **关键文件**：`config/includes.chroot/usr/local/share/appliance-web/{index.html,app.css,app.js,i18n.js}`、`tests/test_v4_appliance.py`、`docs/designs/CHANGELOG.md`。
- **验证**：`TestSmartSelectCore` + `TestSmartSelectApiAndService` + `TestSmartSelectUiAndI18n` + `TestSimpleRoutingMode` + `TestGatewayProfileAndUi` 55/55 通过；全量 `tests.test_v4_appliance` 156/156 通过；`node --check` app.js/i18n.js 零语法错误；i18n EN/ZH 键对称校验 683 keys 通过；`config/includes.chroot` 零 `__pycache__`/`.pyc` 残留；全部改动文件纯 LF。

## 2026-12-14 (Stage 1 续：Smart Select 双模式「立即探测」后端——预览 dry-run、离线探测、实时进度与强制探测摘要)

- **原因**：Web UI 的 Probe Now 此前只能触发实时（live）强制探测：当智能优选未启用/未保存草稿/引擎停机时要么静默空转、要么直接扰动活动流量。本次交付「预览 dry-run + 实时」双模式后端：任何非 live 场景自动转为零副作用预览探测（候选池逐节点探测并实时落盘进度），live 场景补齐逐节点进度流与强制探测摘要日志，便于 UI 展示「探测中 X/Y」与「为何保持当前节点」。
- **变更**：
  - `gw_telemetry.py`：新增 `_probe_clash_delay_detail()` 返回 `(delay_ms, reason)`，reason 精确区分 `http_404`/`http_<code>`/`conn_refused`/`timeout`/`bad_delay`/`error`（`_probe_clash_delay()` 保持 `int|None` 契约不变，仅透传首元素）；`_probe_via_ephemeral_singbox()` 新增 `on_progress` 参数，`ex.map` 改为 `submit + as_completed` 逐 tag 回调 `(done, total, tg, ms, "http_ephemeral")`（异常吞没）。
  - `gw_smartselect.py`：新增 `PROBE_FILE`（`/run/appliance-smart-select-probe.json`）与 `_PREVIEW_LOCK/_PREVIEW_ACTIVE/_PROBE_WRITE_LOCK` 并发门闩；`write_probe_snapshot()/read_probe_snapshot()` 原子写入（mkdir + 唯一临时文件 + `os.replace` + 0644 + 写锁串行化，OSError 安全吞没）与缺省合并读取；`SmartSelectAdapter.probe_node()` 改用 detail 变体并对非 `timeout/bad_delay` 失败记录 warning；`probe_pool()` 改 `as_completed` 并新增 `on_progress(done, total, tag, ms, method)`（缓存 RTT 与 live 探测统一计数）；新增 `probe_preview_pool()`——运行中引擎按 `live_tags` 拆分 live（Clash API）/extra（ephemeral sing-box，未安装则 TCPing）子池，引擎停机走离线探测（ephemeral sing-box + TCPing 兜底；mirage-rs 走 ephemeral mirage 测试 + TCPing 兜底），全部子池共用累计 `done/total` 进度回调；`SmartSelectController` 新增 `probing` 状态（`_snapshot`/`_empty_state` 均暴露）、`step()` 新增 `on_progress` 且 `finally` 强制复位 `active`、第 4 步活动节点探测结果无条件写入 `node_delays`、failover/failback/optimize 切换失败与「无健康备用」告警镜像进 `self._log("warn")`、`_probe_pool_tracked()` 统一进度流；sticky 策略 `force_optimize` 时刷新候选池但钉住 baseline 并输出 `probe_summary`（含 0 可达兜底）；latency 策略未发生 `optimize_switch/hysteresis_hold` 时强制输出 `probe_summary`（可达数/当前/最优/保持原因）；`trigger_probe_now(engine, mode, draft, sync)` 双模式——`preview`（未启用/有草稿/引擎停机/显式 preview）在 `_PREVIEW_LOCK` 单飞保护下后台/同步执行 `probe_preview_pool` 并增量落盘 `done/total/best_node/median_delay_ms/summary`（零 live 切换、零 profile 写入），`live` 保持 daemon SIGUSR1 委托 + 内联兜底（初始 `probing.active=True` 快照 + `on_progress=write_state_snapshot` 进度流）；`get_smart_select_status()` 新增 `probe`/`merged_node_delays`（state+probe 按 ts 取新合并）/`probe_progress`（活动优先，否则最近完成快照）。
  - `usr/local/sbin/appliance-smart-select`：`controller.step(...)` 传入 `on_progress=gw_smartselect.write_state_snapshot`，live 探测进度实时落盘。
  - `usr/local/sbin/appliance-web`：`POST /api/proxy/smart-select/probe-now` 解析 `mode` 与 `draft`（仅 dict）并透传 `trigger_probe_now`。
  - `tests/test_v4_appliance.py`：`TestSmartSelectCore` 新增 detail reason 分类、probe_pool/ephemeral sing-box 进度流、preview_pool 离线路径（sing-box ephemeral/无二进制 TCPing/mirage 混合）与运行中 live+extra 拆分、控制器 node_delays 记录/进度流/probe_summary（最快保持、低于阈值、hysteresis/optimize 抑制、sticky 强制探测含 0 可达）、四类切换失败 warn 镜像等测试；`TestSmartSelectApiAndService` 新增 preview（未启用+运行中、未保存草稿、引擎停机 sing-box/mirage-rs、无候选、单飞保护）与 `merged_node_delays`/`probe_progress` 合并测试，并重写 daemon/inline 触发测试适配双模式——全部 mock 至 `TemporaryDirectory`，零真实 /etc、/run 访问。
- **关键文件**：`config/includes.chroot/usr/local/lib/appliance-web/{gw_telemetry.py,gw_smartselect.py}`、`config/includes.chroot/usr/local/sbin/{appliance-smart-select,appliance-web}`、`tests/test_v4_appliance.py`、`docs/designs/CHANGELOG.md`。
- **验证**：`TestSmartSelectCore` + `TestSmartSelectApiAndService` + `TestSimpleRoutingMode` + `TestGatewayProfileAndUi` 51/51 通过；全量 `tests.test_v4_appliance` 156/156 通过；四文件 `ast.parse` 语法零错误；`config/includes.chroot` 零 `__pycache__`/`.pyc` 残留；全部改动文件纯 LF。

## 2026-12-13 (Stage 3 / 收官：Smart Select 智能优选 Web UI、双语 i18n、UI 测试与文档)

- **原因**：承接 Stage 1（Schema/编译/决策引擎）与 Stage 2（守护进程/systemd/Web API），为智能优选交付完整的 Web 控制面板：状态总览（KPI、候选节点池、最新决策日志）、策略与候选池配置、迟滞与探测参数调优、一键保存应用与立即探测，中英双语 100% 对齐，并以 UI 接线测试固化门禁。
- **变更**：
  - `index.html`：网关 Tab 新增 `gw-smart` 子页签按钮与 `#sub-gw-smart` 面板——状态摘要卡 `#ssStatusCard`（状态 pill `#ssStatusPill`/策略徽标 `#ssStrategyBadge`/引擎探测提示 `#ssEngineBadge`+`#ssEngineHint`、3 个 KPI 瓦片（基准节点 `#ssKpiBaseline` + 托管入口 `#ssKpiManagedTag`、活动节点 `#ssKpiActive`+延迟/带宽 `#ssKpiMetrics`、候选池 `#ssKpiPoolCount` + 展开按钮 `#btnSsTogglePool`）、可折叠候选池抽屉 `#ssPoolDrawer`（候选 chips 含延迟徽标与探测方式 + 排除原因汇总）、最新决策日志预览条 `#ssLastLogLine`、未保存提示 pill `#ssUnsavedPill` 与 Probe Now/Decision Logs/Save & Apply 三按钮）；策略卡 `#ssCardStrategy`（启用/自动接管双开关、策略与基准节点 select、池范围 select + 条件自定义节点复选列表 `#ssCustomNodesWrap`/`#ssCustomNodesList`、资讯/高倍率过滤开关）；参数卡 `#ssCardTuning`（9 个迟滞/探测参数 + 探测 URL）；决策日志模态 `#modalSsLogs`（刷新 + 滚动列表 `#ssLogsBody`）。
  - `app.css`：新增作用域 `.ss-*` 样式——KPI 网格（桌面 3 列、<=820px 单列）、状态 pill 四态（`is-running`/`is-silent`/`is-warning`/`is-disabled`）、候选 chips、自定义节点滚动列表、日志行级别徽标、未保存 pill；全部复用既有设计令牌（`--ctrl-h`/`--radius-*`/surface/border/accent/ok/warn/err），明暗主题双兼容，无任何控件 inline `height:`/`padding:` 覆盖。
  - `i18n.js`：新增 `sub_gw_smart` 与 46 个 `ss_*` 键（EN/ZH 各 47 键，100% 对称零缺失）；文件头新增 Node 兼容导出 shim（`typeof window === "undefined"` 时回退 `globalThis`），使工具链/测试可以 `new Function` 直接解析 i18n 做键对称校验（浏览器行为不变）。
  - `app.js`：`ALL_MODAL_IDS` 纳入 `"modalSsLogs"`；`switchSubTab`/`SUBTAB_MAP` 网关子页签映射插入 `"gw-smart"`；新增 Smart Select 模块——`ssStatusData`/`ssFormDirty` 状态与 5s `Pollers`（`pauseWhenHidden`，仅网关 gw-smart 子页激活时轮询，`visibilitychange` 由 Pollers 统一托管）、`loadSmartSelectStatus`（首载自动同步 `gwProfile`/`gwProfileRevision`）、`renderSmartSelect`（状态卡/徽标/3 KPI/引擎探测提示/候选池抽屉/最新日志/表单回填/自定义节点复选，全部 `escHtml` 安全转义）、`collectSmartSelectForm`（与后端 `_normalize_smart_select` Schema 对齐的规范化载荷）、`saveSmartSelect`（携带 `revision` 的 honk If-Match 语义，409 冲突自动重载 Profile 并提示重试，成功 clears dirty + 更新 revision + 刷新状态/未保存指示）、`triggerSmartSelectProbe`、`openSmartSelectLogsModal`/`renderSmartSelectLogsModal`（有界 150 条倒序渲染）；表单脏保护——`ssFormDirty` 期间轮询只刷新 KPI/日志/节点池，绝不覆盖用户未保存输入；语言切换与网关 Tab 切换自动重渲染。
  - `tests/test_v4_appliance.py`：新增 `TestSmartSelectUiAndI18n` 4 项测试——HTML 控件令牌（`data-sub="gw-smart"`/`id="sub-gw-smart"`/`btnSsSaveApply`/`btnSsProbeNow`/`modalSsLogs`/`ssStrategy`/`ssComfortMs`）、app.js 接线令牌（三 API 路径 + 模块函数 + `visibilitychange`）、`.ss-*` CSS 令牌、i18n EN/ZH 键 100% 对称 + 5 个必备键，并附带三前端资产纯 LF 断言。
  - 文档：本文件追加 Stage 3 记录；`docs/COLLABORATION_DESIGN.md` 新增 3.3 节「Smart Select（智能优选）运行时与控制面」。
- **关键文件**：`config/includes.chroot/usr/local/share/appliance-web/{index.html,app.css,app.js,i18n.js}`、`tests/test_v4_appliance.py`、`docs/designs/CHANGELOG.md`、`docs/COLLABORATION_DESIGN.md`。
- **验证**：`TestSmartSelectCore` + `TestSmartSelectApiAndService` + `TestSmartSelectUiAndI18n` + `TestSimpleRoutingMode` + `TestGatewayProfileAndUi` 全部通过；`node --check` app.js/i18n.js 零语法错误；i18n EN/ZH 键对称校验 672 keys 通过；`config/includes.chroot` 零 `__pycache__`/`.pyc` 残留；全部改动文件纯 LF。

## 2026-12-13 (Stage 2：Smart Select 智能优选独立守护进程、systemd 集成与 Web API)

- **原因**：承接 Stage 1（Schema/编译/决策引擎），为智能优选提供 7×24 无人值守运行时：独立守护进程周期性驱动决策状态机（故障转移/延迟滞回/粘性回切/高带宽静默）并持久化快照，Web API 一键应用配置与立即探测，引擎切换/配置落盘时自动通知守护进程热加载，形成完整的「配置 -> 编译 -> 热切换 -> 观测」闭环。
- **变更**：
  - `usr/local/sbin/appliance-smart-select`（新建，0755）：纯 stdlib 守护进程主循环——`SIGTERM/SIGINT` 优雅退出、`SIGHUP` 立即重载 Profile 并执行普通步进、`SIGUSR1` 立即执行 `force_optimize` 探测步进；启动时写入 `/run/appliance-smart-select.pid`（`finally` 中仅当 PID 匹配自身时清理，防误删继任者）；每轮经 `read_proxy_status()` 解析活动引擎（`SUPPORTED_ENGINES` 命中直用，否则 `resolve_active_engine("")` 回退）；启用且运行时按 `health_interval_sec`（下限 10s）步进，否则 5s 保守空转（近零 CPU）；1s 轮询分片睡眠保证信号 <=1s 唤醒；迭代异常 `applog` 告警吞没，瞬时 HTTP 超时绝不打崩守护进程。
  - `etc/systemd/system/appliance-smart-select.service`（新建）+ `multi-user.target.wants/` 符号链接：`Type=simple`、`ExecStart=/usr/bin/python3 -B ...`、`ExecReload=kill -HUP`、`MemoryHigh=48M/MemoryMax=64M`、`Restart=on-failure`（5s）、`PrivateTmp=yes`，`After=network-online.target appliance-web.service sing-box.service mirage-rs.service`。
  - `gw_smartselect.py`：新增 `notify_daemon()`（读取 PID 文件定向 `SIGHUP/SIGUSR1`，`ensure_started` 时兜底 `systemctl start`，绝不抛异常）、`apply_smart_select()`（`smart_select` 块校验合并 -> `apply_gateway_profile` If-Match 修订并发语义 -> 按启用状态通知守护进程 -> 返回内嵌 `smart_select_status`）、`trigger_probe_now()`（守护进程存活走 SIGUSR1 委托，否则内联同步强制探测并落盘快照）；`get_smart_select_status()` 增补 `smart_select` 完整配置、`managed_entry`（simple_routing/global）与 `takeover_active` 运行时标志，UI/API 单请求即得全量状态。
  - `gw_proxy.py` `switch_proxy_engine()` 与 `gw_profile.py` `apply_gateway_profile()`（activate 与非 activate 双路径）：以**延迟 import**（规避模块级循环依赖）调用 `notify_daemon("HUP", ensure_started=...)`，引擎切换/配置应用后守护进程 <=1s 内感知新配置。
  - `usr/local/sbin/appliance-web`：新增三条**鉴权后**路由——`GET /api/proxy/smart-select/status`（`_require_auth` 自守卫，紧随 telemetry 路由）、`POST /api/proxy/smart-select/apply`（409 修订冲突/400 参数/500 内部错误分级）、`POST /api/proxy/smart-select/probe-now`（400/500 分级）；均位于 Audit E-11 全局鉴权门之后，绝不进入 `_require_preinit_or_auth` 白名单。
  - `tests/test_v4_appliance.py`：新增 `TestSmartSelectApiAndService` 7 项测试——守护进程脚本可执行位/`ast.parse` 语法/信号与 PID 生命周期接线、unit 文件字段与 wants 符号链接、三条路由鉴权位置（含全局门白名单排除断言）、`apply_smart_select` 陈旧修订冲突/非对象 `smart_select` 拒绝/合并编译/`notify_daemon` 调用与 `ensure_started` 联动、`trigger_probe_now` daemon（mocked PID+`os.kill` 断言 SIGUSR1）与 inline（快照落盘 mock STATE_FILE）双模式、`get_smart_select_status` 配置+运行时单请求聚合、四模块任意顺序全新解释器导入零循环依赖（AST 断言延迟 import）——全部 mock 至 `TemporaryDirectory`，零真实 /etc、/run 访问。
- **关键文件**：`config/includes.chroot/usr/local/sbin/appliance-smart-select`、`config/includes.chroot/etc/systemd/system/appliance-smart-select.service`（+ `multi-user.target.wants/` 链接）、`config/includes.chroot/usr/local/lib/appliance-web/{gw_smartselect.py,gw_proxy.py,gw_profile.py}`、`config/includes.chroot/usr/local/sbin/appliance-web`、`tests/test_v4_appliance.py`。
- **验证**：`TestSmartSelectCore` + `TestSmartSelectApiAndService` + `TestSimpleRoutingMode` + `TestGatewayProfileAndUi` 32/32 通过；全量 `tests.test_v4_appliance` 133/133 通过；`test -x` 守护进程与 `test -L` 符号链接就位；`config/includes.chroot` 零 `__pycache__`/`.pyc` 残留；全部改动文件纯 LF、`ast.parse` 语法零错误。

---

## 2026-12-13 (Stage 1：Smart Select 智能优选核心 Schema、净选池过滤、双引擎编译与决策引擎)

- **原因**：为 v4.8 规划中的「智能优选 (Smart Select)」透明网关选路能力落地第一阶段基础：在统一 Profile 中新增可持久化的 `smart_select` 配置块，编译期从订阅节点中自动剔除信息/公告类与高倍率节点形成净选候选池并注入 `smart-select` 选择器组，同时提供纯内存决策引擎（故障转移、延迟滞回优选、粘性回切、高带宽静默），为后续 Stage 2 守护进程与 Web UI 做好 Schema/编译/运行时三层准备。
- **变更**：
  - `sb_profile.py`：新增 `SMART_SELECT_TAG`、中英双语信息节点正则 `SMART_SELECT_INFO_RE`、高倍率正则 `SMART_SELECT_HIGH_MULT_RE`（精确排除 `1x`/`1.0x`/`0.5x`/`100Mbps`/IP 端口误匹配）、`default_smart_select()` 19 项默认参数、`_normalize_smart_select()` 安全类型转换与边界钳制（含 `probe_url` 协议校验回退）、`filter_smart_select_candidates()` 净选池过滤（scope→info→multiplier 三级原因标记 + baseline 置顶钉住 `baseline_pinned` 救援）；`default_gateway_profile()`/`normalize_gateway_profile()` 接入 `smart_select` 块。
  - `sb_compile.py`：`compile_to_singbox()`/`compile_to_mirage()` 双引擎镜像注入 `smart-select` selector（baseline 置于首位、主 selector 前置候选池）；`takeover_default=True` 时简单分流默认出口改指净选池且跳过冗余 `sr-default-auto` urltest（每规则显式目标/direct/block/detour/fallback 不受影响），未启用简单分流时 `final`/`default_outbound` 同步接管；净选池为空时输出明确告警并安全跳过。
  - `gw_smartselect.py`（新建）：`live_switch_selector()` 纯运行时热切换（sing-box PUT `/proxies/<tag>` / mirage-rs POST `/api/proxies/select`，绝不写 profile.json）；`SmartSelectAdapter` 运行时快照（Clash API / Mirage `/api/proxies`+`/api/overview`）、单节点/候选池并发探测（sing-box 6 并发 Clash 延迟测试、mirage-rs 2 并发 + 健康 RTT 复用）；`SmartSelectController.step()` 决策状态机（disabled/stopped/no_candidates 门禁、故障阈值转移、舒适区静默零探测、高带宽静默 60s 限速日志、`latency_failover` 双阈值滞回 `improve_ms`+`improve_percent`+`consecutive_wins`、`failover_sticky` 稳定轮次回切）；`write_state_snapshot`/`read_state_snapshot` 原子状态持久化（tmp+os.replace、0644、损坏安全回退）与 `get_smart_select_status()` UI 聚合。
  - `tests/test_v4_appliance.py`：新增 `TestSmartSelectCore` 15 项测试覆盖正则边界、净选池过滤/baseline 钉住、双引擎编译 4 种 takeover 组合与空池告警、决策引擎故障转移/舒适区/高带宽/滞回/粘性回切/门禁/日志上限、Mirage 适配器与状态文件读写（全部 mock 至临时目录，无真实 /etc、/run 访问）。
- **关键文件**：`config/includes.chroot/usr/local/lib/appliance-web/{sb_profile.py,sb_compile.py,gw_smartselect.py}`、`tests/test_v4_appliance.py`。
- **验证**：`TestSmartSelectCore` 15/15 通过；全量 `tests.test_v4_appliance` 126/126 通过；`pyflakes` 三个库文件零告警；`config/includes.chroot` 零 `__pycache__`/`.pyc` 残留；全部改动文件纯 LF。

---

## 2026-12-13 (UX/UI：全站按钮/选择框/输入框/文件框/复选框/开关控件高度与风格统一重构)

### UI：控件尺寸 Token 化与全站控件风格统一（消除高度参差与风格割裂）
- **原因**：旧版 `app.css` 全局 `input, select` 强制 `min-height: 44px`，与 `.btn-sm`(36px)、`input[type=file]`(40px)、`.vm-actions .btn`(27px)、`.nft-search-input`(32px)、`.sysctl-inp`(36px) 严重冲突；`index.html` 20+ 处工具栏/表头控件内联 `height:30px/32px/36px; padding:4px 8px` 等脏样式被全局规则撑回 44px，导致与并排 `.btn-sm` 按钮高度参差不齐；原生 `<select>` 箭头/内边距跨浏览器与暗/亮主题不一致；表格内裸 `<input type=checkbox>` 无统一样式；`.sr-switch` 缺焦点环。
- **变更**：
  - `app.css` `:root` 新增统一控件高度 Token：`--ctrl-h: 38px`（标准 `.btn`/文本类 `input`/`select`/`input[type=file]`）、`--ctrl-h-sm: 32px`（`.btn-sm`/`.ctrl-sm`/工具栏·卡片头·表格内控件）、`--ctrl-h-xs: 28px`（`.vm-actions .btn`/`.iface-actions .btn`/`.nft-act-btn`/`.nft-act-icon`/`.nft-icon-btn`/`.sr-drag-handle`/`.gw-ut-actions .btn`）；`@media (max-width: 768px)` 覆盖为 `42/36/32px`（移动端输入框保留 `font-size: 16px` 防 iOS 缩放，复选框/单选框放大至 18px）；同一行并排控件严格等高（`height` 与 `min-height` 一致，`box-sizing: border-box`）；
  - 按钮：`.btn` 38px/`padding: 0 14px`/`font-size: 13px`，`.btn-sm` 32px/`padding: 0 11px`/`font-size: 12.5px`；`.theme-toggle` 与 topbar `.btn-sm` 完全等高对齐（32×32，移动端 36×36），移除 960px 块中 34px 硬编码覆盖；`input[type=file]` 与标准 `.btn` 严格等高（flex 垂直居中，`::file-selector-button` 高度自适应不撑破外框，与 `#btnOtaUpload`/`#btnImgUpload` 等并排按钮严丝合缝）；
  - 选择框/输入框：标准尺寸 38px/`font-size: 13.5px`，`textarea` 保留多行弹性高度（`min-height: 96px`）；新增全局紧凑类 `.ctrl-sm` 与 `.ctrl-md`（显式回退标准尺寸），并通过上下文选择器自动对齐 `.card-head`/`.gw-node-toolbar`/`.gw-sel-controls`/`.sr-rules-table`/`.nft-cmdbar`/`.sb-modal-head`/`.row:has(> .btn-sm)` 内的 `select` 与 `input`（与 `.btn-sm` 同行自动等高，`.sb-block` 语法块 24px 胶囊样式不受影响）；`<select>` 统一 `appearance: none` + SVG 下拉箭头（暗色 `#94a3b8` / 亮色主题 `#475569` 双色），右侧预留 30px（紧凑 26px）箭头位，统一 hover/focus-visible 表现；`select.ssel-open`（SearchSelect Portal 触发器）与 `.sb-block select`（保留原生箭头）专项核对未破坏；
  - 复选框/单选框：全站 `input[type=checkbox]`（含表格裸复选框、`.gw-cb-wrap`、`.nft-safe-pill`、`.check-row`）统一 16×16 自定义外观（移动端 18×18）：4px 圆角、`--border-strong` 边框、hover 高亮、`:checked` 主色+白色 SVG 对勾、`:indeterminate` 主色+白色短横线、`:disabled` 半透明；`input[type=radio]` 同源圆形样式；`.check-row` 统一 `min-height: var(--ctrl-h-sm)`/`gap: 8px`；`.sr-switch input:focus-visible + .sr-switch-track` 补充蓝色焦点环；
  - `index.html` 清理 25 处内联脏样式（`#gwEngineSel`/`#gwNodeSubFilter`/`#gwNodeSearch`/`#gwNodeProtoFilter`/`#sbRouteFinal`/`#mrRouteFinal`/`#mrNode*`/`#gwDnsFakeipRange`/`#gwLanIface`/`#srAdvFakeipRange`/`#ssBlIpInput`/`#ssBlReasonInput`/`#binEngineSwitch`/`#gwGrpManualSearch`/`#sbRsSearch`/`#sbRsFmtFilter`/`#sbRsBatchDetour`/`#sbRsBatchInterval`/`#sbRsAutoRuleOut`/`#termTargetSel`/`#usbPmDelay`/`#btnUnsavedClose`/`#logLiveTail` 等）：移除全部 `height:30/32/36px`、`min-height:36px`、`padding:2/4/6px…` 内联值，仅保留必要的 `width`/`min-width`/`flex` 布局宽度，紧凑场景改用 `class="ctrl-sm"` 或上下文选择器；`#btnUnsavedClose` 迷你 ✕ 按钮改为作用域 CSS `.unsaved-pop-head .btn`；
  - `app.js` 同步清理动态生成控件：`renderSrRulesTable` 目标/后备下拉框显式加 `.ctrl-sm`（与同行 `.btn-sm` 按钮等高）；防火墙/诊断表格 `check-row` 内联 `min-height:22/24px`、集合热添加入口 `min-height:36px`、规则移动按钮 `padding:2px 7px` 等内联脏样式全部移除（`.sr-move-btns .btn` 改作用域 CSS）；`renderGwNodesTable`/`renderVmTable` 按钮均为 `.btn-sm`/xs 层，行内控件与按钮完全等高。
- **关键文件**：`config/includes.chroot/usr/local/share/appliance-web/{app.css,index.html,app.js}`。
- **验证**：`node --check` app.js/i18n.js 通过；`TestGatewayProfileAndUi` + `TestSimpleRoutingMode` + `TestBatch2ReliabilityAndCrypto` 34/34 通过，全量 111/111 通过；`config/includes.chroot/` 零 `.pyc`/`__pycache__`；修改文件零 CRLF；grep 确认 `index.html`/`app.js` 无残留 `<select`/`<input`/`<button` 内联 `height:30px/32px`/`padding` 脏样式；CSS 花括号配平，`gw-node-grp-head`/Inter 字体等既有测试断言不受影响。

---

## 2026-12-13 (修复 P1-1：OTA 固件签名默认强制 Fail-Closed 验签 + OTA URL 加固)

### 安全：OTA 固件 Ed25519 签名全链路默认强制（构建期签名 + 运行时验签 + URL 加固 + Web 专家逃生开关）
- **原因**：外部审计 P1-1——旧版 OTA 验签仅在已装公钥时才强制执行（无公钥即静默放行），且固件下载地址默认允许明文 `http://` 与私网/回环目标，存在中间人替换固件与 SSRF 风险。
- **变更**：
  - 新增 `tools/ota-keygen.sh`：生成 Ed25519 OTA 签名密钥对，私钥默认 `/root/.config/debian-kvm-live/ota-signing.key`（umask 077 / 600，拒绝写入仓库目录，无 `--force` 不覆盖），公钥导出到只读层 `config/includes.chroot/usr/share/appliance/ota-pubkey.pem`（644，`--append` 支持多公钥平滑轮换），输出公钥 SHA-256 指纹与后续构建命令示例；
  - `tools/build-disk-image.sh`：构建早期（建镜像/挂 loop 前）强制签名策略门禁——无有效 `OTA_SIGNING_KEY` 且未显式 `ALLOW_UNSIGNED_BUILD=1` 直接报错退出；`build-info.json` 写入 `"signed": true/false`；签名后用镜像内置公钥（chroot `/usr/share` → chroot `/etc` → 仓库 `config/includes.chroot/usr/share` 三级优先）逐 PEM 块交叉验签，不匹配立即中止构建（防用错私钥签出无法再次 OTA 的固件）；修复 re-stamp heredoc 中 Python 无 `false` 字面量导致 `build-info.json` 静默不更新的缺陷（改 `json.loads`）；
  - `ota_mgr.py`：新增双信任锚常量 `OTA_BUILTIN_PUBKEY_PATH=/usr/share/appliance/ota-pubkey.pem` 与 `OTA_PUBKEY_PATH=/etc/appliance/ota-pubkey.pem`、`load_ota_pubkeys()`（单文件多 PEM 块轮换、SHA-256 指纹去重）；`verify_manifest_signature()` 默认 **Fail-Closed**：无公钥/缺签名抛 `ValueError`，仅 `allow_unsigned=True` 降级为 `unsigned_override_no_pubkey`/`unsigned_override_missing_sig`，公钥与签名均存在时逐把验签，全部失败无论 `allow_unsigned` 一律抛错；`allow_unsigned` 透传 `extract_slot_a_from_unified_stream`/`install_ota_from_stream`/`install_ota_from_url_async`/`verify_slot_dir`/`switch_to_standby_slot`；`get_ota_status()` 新增 `pubkey_installed`/`pubkey_count`/`pubkey_fingerprints`/`signature_policy="fail-closed"`（保留 `signature_enforced` 向后兼容）；
  - OTA URL 加固 `_check_ota_url_host(url, allow_insecure)`：默认强制 `https` 并拒绝解析到 loopback/link-local/unspecified/multicast/reserved（**永久硬拒绝**）与私网 RFC1918/ULA/CGNAT（默认拒绝）；`_SafeRedirectHandler` 重定向逐跳复验；`install_ota_from_url_async` 透传 `allow_insecure_url`/`allow_unsigned`；
  - `appliance-web` 路由接线：`/api/ota/upload` 解析 `allow_unsigned`（首启未初始化阶段强制禁用）、`/api/ota/install-url` 与 `/api/ota/switch` 透传对应字段；
  - Web UI：`#otaSigBadge` 按 `pubkey_installed` 显示「已启用 Ed25519 验签」（title 展示指纹列表）或「未置入公钥（默认拦截）」；新增默认不勾选的专家复选框 `#otaAllowUnsigned`（上传/URL 拉取/切换备用槽前强制 danger 二次确认）与 `#otaAllowInsecureUrl`（未勾选时前端仅放行 `https://`）；`i18n.js` 中英键 100% 对齐；
  - 固件工件重建：因签名门禁与 re-stamp 修复，`debian-kvm-v4.7.7-amd64.img.gz` 以 `ALLOW_UNSIGNED_BUILD=1` 重新打包（尚无私钥，维护者运行 `tools/ota-keygen.sh` 后应重新签名构建），新 sha256 **`c891bbff5133e7e4c605922e4958f0de24c42221b1218e38837347e16222aa7b`**（270,750,921 字节，`build-info.json` 含 `"signed": false` 与完整校验和）。注：验证构建门禁时曾意外触发一次全量重建，覆盖了当日 11:16 的旧工件（sha256 `eb67a828…`，未签名且不含 re-stamp 校验和，git-ignored 无法逐字节恢复）；旧工件本身即属于新 Fail-Closed 策略应拒绝的未签名固件，故以本次重建为准。
- **关键文件**：`tools/ota-keygen.sh`（新增）、`tools/build-disk-image.sh`、`config/includes.chroot/usr/local/lib/appliance-web/ota_mgr.py`、`config/includes.chroot/usr/local/sbin/appliance-web`、`config/includes.chroot/usr/local/share/appliance-web/{index.html,app.js,i18n.js}`、`tests/test_v4_appliance.py`、`README.md`。
- **验证**：`bash -n` 双脚本通过；`node --check` 双 JS 通过；`pyflakes` 零告警；新增/更新单测覆盖——无公钥默认 fail-closed 抛错与 `allow_unsigned` 放行、篡改 `.sig` 即使放行仍抛错、双公钥轮换分别验签通过、`load_ota_pubkeys` 去重、`_check_ota_url_host` 默认拒 `http://`/私网且永久硬拒回环/链路本地、`tools/ota-keygen.sh` 与 `tools/build-disk-image.sh` 语法与 UI/API/i18n 接线断言；端到端 OTA 流式提取测试改用 Ed25519 测试密钥签名并 mock 双信任锚（FAT 目录簇改 2 KiB 避免 7 文件目录分裂破坏流式前置条件）；全量 111/111 单测通过；`config/includes.chroot/` 无 `.pyc`/`__pycache__` 残留。

---

## 2026-12-13 (修复 P3-1：大流式加密备份恢复误报与未加密大流式分支丢头)

### 修复：`import_backup_stream()` >16 MiB 流式分支三处直接耦合缺陷
- **原因**：外部审计 P3-1——超过流式阈值的加密备份在口令错误/密文损坏时，`tarfile` 先把 openssl 产出的空/乱码明文报为误导性的 "not a gzip file"，且旧代码的事后 rc 检查发生在提交之后，已篡改/截断的明文可能先落盘；同时未加密大流式分支丢弃了信封检测已消耗的 `head` 8 字节，导致未加密 >16 MiB 备份必然恢复失败；`openssl` 子进程在异常路径缺乏确定性回收（僵尸进程/管道死锁风险）。
- **变更**：
  - 抽取模块级常量 `STREAM_RESTORE_THRESHOLD = 16 * 1024 * 1024`（单测可 `mock.patch.object` 覆盖大流式分支，无需分配 17 MiB）；
  - 新增 `_PrefixedReader`：未加密大流式分支将已消耗的 `head` 重新前置，修复丢失前 8 字节；
  - 新增 `_finish_decrypt_proc(proc, abort)`：优雅路径先排空/关闭 stdout 再 `wait(30)`（避免残留尾字节 SIGPIPE 误杀健康进程），中止路径关闭 stdout + `terminate()/kill()` 有界回收；
  - 提交前校验（commit-before-verify）：`tarfile` 循环结束后、`_archive_state_to_history` / `_atomic_write_with_prev` / 镜像替换之前确认 `openssl` 退出码，非 0 立即抛 `ValueError("Decryption failed — wrong passphrase or corrupted backup.")`；`if not tier1_entries:` 路径同样先检查解密返回码；
  - 捕获 `tarfile.TarError / EOFError / OSError / zlib.error`：加密流下若 `total_members == 0` 或解密 rc != 0，统一报解密失败而非 "not a gzip file"；新增 `try/finally` 确保任何异常路径不遗留未回收的 `openssl` 进程；移除旧的事后 rc 检查死代码。
- **关键文件**：`config/includes.chroot/usr/local/lib/appliance-web/pm_backup_stream.py`、`tests/test_v4_appliance.py`、`docs/designs/CHANGELOG.md`。
- **验证**：新增 `TestExternalAuditFixes.test_stream_restore_encrypted_wrong_passphrase_and_roundtrip` 覆盖 4 场景（错误口令不落盘/损坏密文目标目录干净/正确口令恢复成功/未加密大流式 `_PrefixedReader` 不丢头）；`TestExternalAuditFixes` 15/15 通过，`test_v47_streaming_backup_bundle_with_vm_images`、`test_batch1_security_auth_matrix_and_hardening`（SUID 剥离）、`test_small_import_validates_before_lock` 回归通过；`pyflakes` 零告警，`config/includes.chroot/` 无 `.pyc`/`__pycache__` 残留。

---

## 2026-12-13 (移除旧版「分流规则（高级）」及关联组件)

### 移除：淘汰 `gw_splitrules`、`modalGwSplit`、`/api/proxy/split-rules` 与快速建组弹窗入口
- **原因**：新版「简洁分流」(`gw-simple`) 已全面取代早期过渡方案「分流规则（高级）」，消除双套分流入口、冗余状态文件（`split-rules.json`）及切换引擎/弹窗状态同步的历史复杂度。
- **变更**：
  - 删除后端模块 `config/includes.chroot/usr/local/lib/appliance-web/gw_splitrules.py`；
  - `appliance-web` / `gw_profile.py`：移除 `GET/POST /api/proxy/split-rules`、`GET /api/proxy/split-rules/switch-preview`、`POST /api/proxy/urltest-groups`、`compile_gateway_profile()` 旧分流合并逻辑及 `create_urltest_group()`；
  - `persist.manifest` / `persistence_mgr.py`：从 Tier 1 持久化清单移除 `etc/appliance/proxy/split-rules.json`；
  - `index.html` / `app.js` / `i18n.js`：移除 `#gwSplitComplement` 提示条、`#btnGwSplitOpen` 按钮、`#modalGwSplit` 弹窗及其 JS 控制器、引擎切换影响预检和 63 个 `split_*` 旧字典键（为「简洁分流」补充 `sr_rule_edit` / `sr_rule_delete` / `sr_rule_name_required` 三项独立键）；
  - `tests/test_v4_appliance.py` / `docs/COLLABORATION_DESIGN.md`：移除旧分流单测，将无关核心测试迁入 `TestGatewayProfileAndUi` 并增加残留防回归断言。
- **关键文件**：`gw_splitrules.py`（已删）、`gw_profile.py`、`persistence_mgr.py`、`persist.manifest`、`appliance-web`、`{index.html,app.js,i18n.js}`、`tests/test_v4_appliance.py`、`docs/COLLABORATION_DESIGN.md`。
- **验证**：`TestGatewayProfileAndUi` 与 `TestSimpleRoutingMode` 全数通过；`tools/verify-release.sh --pre-build` 静态门禁（含 `pyflakes`、`node --check`、零 `.pyc`/`__pycache__`、纯 LF）全部通过；并已热部署至 `172.16.0.148` 清理远端旧文件并重启生效。

---

## 2026-12-13 (透明网关「简洁分流」模式与 UI 升级)

### 新增：PassWall2 风格「简洁分流」双引擎分流模式与独立 UI 标签页
- **原因**：原透明网关分流配置在规则较多时需同时跨标准 JSON 规则与独立分流子面板操作，缺少「默认出站 + 有序后备容灾 + 自上而下拖拽优先级 + 按规则 FakeDNS 与内置常用集合」的一体化简洁操作入口。
- **变更**：
  - `sb_profile.py`：新增 `SIMPLE_BUILTIN_SETS`（23 项内置集合，涵盖 `private`/`cn`/`geoip-cn`/AI/流媒体/Telegram/GitHub/Google/Apple/Microsoft/广告拦截等）、`list_simple_builtin_sets()`、`default_simple_routing()` 与 `_normalize_simple_routing()`，并将其纳入 `default_gateway_profile()` / `normalize_gateway_profile()`（默认 `enabled: false`，兼容旧配置）；
  - `sb_compile.py`：为 `sing-box`（1.14+/1.12+，含 `sr-default-auto` 容灾组、单规则 `sr-fb-*` 容灾组、前置代理节点克隆 `sr-detour-*`、按规则 `fakedns`→`dns-fakeip`/`dns-remote`/`dns-local`、GitHub 规则集镜像前缀及 URL 去重）与 `mirage-rs`（原生 `geosite`/`geoip`/内联域与 IP、容灾组、不支持项编译告警）实现简洁分流双引擎编译器；
  - `gw_profile.py` / `appliance-web`：当 `simple_routing.enabled=true` 时跳过旧版 `gw_splitrules` 合并；新增 `apply_simple_routing()` 与受 `_require_auth()` 保护的 `POST /api/proxy/simple-routing/apply` 接口（支持 `If-Match` 乐观并发 `409` 与 `reset_presets` 恢复默认预设）；
  - `index.html` / `app.css` / `app.js` / `i18n.js`：在透明网关下新增独立「简洁分流」子标签页与规则编辑弹窗（状态横幅、默认出站实时优选提示、有序后备列表、可折叠高级参数、`FakeDNS` 琥珀强调列、桌面端 HTML5 拖拽排序与移动端上/下移及卡片化适配，切换引擎桶时重置草稿避免串引擎污染，EN/ZH 683 键全对齐）；
  - `tests/test_v4_appliance.py`：新增 `TestSimpleRoutingMode`（5 个单元测试，覆盖默认向后兼容、sing-box 与 mirage-rs 编译/优先级/FakeDNS/镜像/链式代理、保存并发控制与预设重置、HTTP 鉴权路由及 UI/i18n 接线）。
- **关键文件**：`config/includes.chroot/usr/local/lib/appliance-web/{sb_profile.py,sb_compile.py,gw_profile.py}`、`config/includes.chroot/usr/local/sbin/appliance-web`、`config/includes.chroot/usr/local/share/appliance-web/{index.html,app.css,app.js,i18n.js}`、`tests/test_v4_appliance.py`、`docs/designs/CHANGELOG.md`。
- **验证**：`TestSimpleRoutingMode` `5/5` 通过（沙盒内全套 123 项单测中 121 项通过，仅既有 `TestPhase2ConcurrencyAndFinal` 2 项因沙盒 `/etc` 只读报错）；`node --check app.js` / `i18n.js` 与 Python AST / 零字节码 / 纯 LF 检查全部通过。

---

## 2026-12-12 (外部审计建议收尾 + v4.7.7 固件重建)

### 修复：监听器绑定解耦、pre-build 门禁提示、pre-init 边界文档化、固件重建
- **原因**：外部审计收尾阶段发现 `btnGwSplitManage` 监听器绑定被误放进 `btnGwPreviewJson` 存在性判断内（未来任一按钮移除会静默失效）；`verify-release.sh --pre-build` 模式不校验发行物新鲜度导致「热部署类」提交可留下 stale 发行物；pre-init 免认证是产品决策但未在面向用户的文档中明示。
- **变更**：
  - `app.js`：`btnGwSplitManage` 与 `btnGwPreviewJson` 监听器拆分为两个独立 `if` 块；
  - `verify-release.sh`：`--pre-build` 模式结束前输出 NOTE，明示本模式跳过产物新鲜度/体积/`.img.gz` 门禁，发布前需无参重跑；
  - `README.md`：安全加固段落补充首启阶段（含出厂重置后）`restore`/`OTA`/`reboot` 免凭据为维护者管控场景的有意设计边界；
  - **v4.7.7 固件重建**：`lb clean` + `lb config` + `lb build` + `build-disk-image.sh`，把 `cb14dc5`（测速组一等目标 UI）与上述修复一并封入发行物。
- **关键文件**：`config/includes.chroot/usr/local/share/appliance-web/app.js`、`tools/verify-release.sh`、`README.md`、`docs/designs/CHANGELOG.md`。
- **验证**：`111/111` 单测通过；`tools/verify-release.sh`（无参）`ALL RELEASE GATES PASSED`（含 `Build artifact up-to-date`、`.img.gz` 新于 squashfs、包清单↔chroot dpkg 差集）；`unsquashfs` 抽取 squashfs 内 `app.js` md5 与 `config/includes.chroot` 源完全一致（`90f6c87c...`）；新固件 `debian-kvm-v4.7.7-amd64.img.gz`（270,693,211 字节）生成。

---

## 2026-12-13 (v4.7.7 镜像重烘：含 TDZ 修复 + 分流升级 + 字体 + Phase 1/1.5/2 + 节点行热修)

### 变更
- 旧 `debian-kvm-v4.7.7-amd64.img.gz`（sha256 `cdae69f2…`）早于多个已验证提交，按 §5.4.2 执行 `lb clean && lb build` 全量重烘（日志 `build-20261213-110420.log`），新镜像 sha256 **`eb67a828c7fb506b7f55a2f4dcee4f5fe133451a741f410aaeddef786c85cac4`**（259 MB）。
- squashfs 内容抽检（unsquashfs 单文件提取）：`app.js` md5 `8f5ff2f3…`（与源码/测试机三方一致，含节点行热修）、`gw_profile.py` 含 `expected_revision`（5 处）、`sb_compile.py` 含 `final_ok`（2 处）、Inter 字体三件齐全。

### 验证
- 全量 `verify-release.sh` **14 项 ALL PASSED**（含「镜像新于 squashfs」「squashfs ≤ 320 MiB」）。
- 测试机 172.16.0.148 仍为热补丁运行（重启回退 v4.7）；永久固化需用户确认后刷盘。

---

## 2026-12-13 (热修：Phase 1.5 节点行消失（仅分组头可见）)

### 修复：`renderGwNodesTable` 节点行从未渲染
- **原因**：Phase 1.5 将 `filtered.map(...).join("")` 转换为 `forEach` 时，回调体仍保留 map 时代的 `return \`<tr>…</tr>\`;`——**forEach 丢弃返回值**，节点行从未被 push 进 `rowHtmls`，只有分组头行被渲染。测试机症状：分组头带计数可见、节点不可见、无处可点。
- **变更**：行体改为 `rowHtmls.push(\`…\`)`；`test_node_table_phase15_wired` 新增回归断言（forEach 块内必须含 `rowHtmls.push(` 且不得含 `return \``）。
- **关键文件**：`app.js`、`tests/test_v4_appliance.py`。
- **验证**：118/118 单测 OK；`--pre-build` 门禁全绿；热部署至 172.16.0.148（md5 `8f5ff2f3…` 一致）。
- **教训**：map→forEach 转换必须同步把 `return` 改为 `push`；`node --check` 与结构断言无法捕获此类语义错误，后续集合转换类重构应补功能性断言。

---

## 2026-12-13 (Phase 2：revision 乐观并发 + 组级 final 兜底)

### P4 乐观并发（honk If-Match 语义）
- **原因**：整 profile 保存时订阅刷新/其他会话可能互相覆盖；honk 的受限 PATCH 要求强 If-Match。
- **变更**：`gw_profile._profile_revision()`（磁盘原始字节 sha256 前 16 位，缺文件时默认 profile 确定性哈希）；overview/apply 响应携带 `revision`；`apply_gateway_profile(expected_revision=...)` 不匹配抛 `ProfileRevisionConflict`（携带当前 revision）；sbin 捕获 → **409**；前端 `gwProfileRevision` 跟踪并在 409 时提示「rev X→Y」+ 自动重新加载引导 Diff 合并；旧客户端（无 revision）保持兼容。
- **关键文件**：`gw_profile.py`、`appliance-web`（sbin）、`app.js`。

### P5 组级 `final`（honk invalid-group-final-target 语义）
- **变更**：urltest 组新增可选 `final`（direct/block/节点 tag）；`sb_profile._normalize_urltest_groups` 透传 final（修复了 normalize 丢弃新字段的隐患）；`_validate_group_finals` 在 apply 期拒绝未知目标；`_resolve_all_urltest_groups` 中**显式 final 优先于隐式首组兜底**（零成员组编译为单成员 urltest 兜底到 final，而非静默跳过/回退 direct）；sing-box 与 mirage-rs 共享该解析器（mirage 也有 block 出站）；组卡片显示 `final:X`，编辑器新增 final 输入框，空组预览文案同步更新。
- **健康兜底不模拟**：sing-box 无组级健康兜底原语，final 仅覆盖零成员场景（文档已说明）。
- **关键文件**：`gw_profile.py`、`sb_compile.py`、`sb_profile.py`、`app.js`、`index.html`、`i18n.js`（`gw_grp_final`）。

### 验证
- 新增 `TestPhase2ConcurrencyAndFinal`（3 测试：revision 冲突/兼容/旧客户端、final 验证/编译兜底/首组兜底保留/idx>0 跳过、sbin + 前端接线）；118/118 单测 OK；`--pre-build` 门禁全绿；热部署至 172.16.0.148（服务 active，三模块导入 OK）。

---

## 2026-12-13 (Phase 1.5：节点表 doona-lite 对齐三快赢项)

### 功能：节点表来源分组表头 + 协议筛选 + 结果计数
- **原因**：`DOONA-GROUPS-UX-2026-12-13.md` v3 截图对照提炼的三个低成本高感知快赢项，用户批准执行。
- **变更**：
  - **来源分组表头**：`renderGwNodesTable` 改为按 `sub_id` 分组渲染，「手动 / 粘贴节点 (N)」与订阅名 (N) 分组头（`gwNodeGroupHeaderHtml`，订阅组附「随订阅更新自动刷新」说明），样式 `.gw-node-grp-head`；
  - **协议筛选下拉**：`gwNodeProtoFilter`/`mrNodeProtoFilter`，选项随引擎自动切换（sing-box 14 种 / mirage 3 种），`getFilteredGwNodes` 新增协议过滤；
  - **结果计数**：`gwNodeResultCount`/`mrNodeResultCount` 徽章显示「N / 总数 个节点」（筛选态）或「N 个节点」，对应 doona「125 results」。
  - sing-box 与 mirage-rs 双工作区同步实现（wsEl 双 ID 模式）。
- **关键文件**：`app.js`、`index.html`、`i18n.js`（`gw_node_proto_all`）、`app.css`。
- **验证**：新增 `test_node_table_phase15_wired`；115/115 单测 OK；`--pre-build` 门禁全绿；四文件热部署至 172.16.0.148（md5 全部一致）。

---

## 2026-12-13 (DOONA-GROUPS-UX 文档 v3：基于截图实测解析的视觉对照)

### 文档：`DOONA-GROUPS-UX-2026-12-13.md` 升级 v3
- **原因**：视觉模型（deepseek-flash）修复并验证通过后，对 doona 官方两张截图（lite 节点页 + 活动仪表盘）做了实测解析，需以真实视觉证据修正/补充设计吸收方案。
- **变更**：新增 §四「截图视觉对照」——lite 节点页的来源分组表头/订阅节点不可单独编辑提示/协议筛选/结果计数，活动仪表盘的全局搜索/路由模式快捷条/指标卡/按组流量环形图/Top traffic 等元素逐一与我们现状对照；结论：编辑能力已对齐，差距集中在浏览/聚合视图，提炼出三个低成本快赢项（节点表来源分组头、协议筛选下拉、结果计数）建议并入 Phase 1.5；P4 revision 机制获得截图佐证（激活通知「39 to 40」）。
- **关键文件**：`docs/designs/DOONA-GROUPS-UX-2026-12-13.md`。
- **验证**：解析原文存于会话记录；文档要点可追溯。

---

## 2026-12-13 (honk/doona 策略组交互吸收：设计文档 + 空组显式诊断)

### 设计文档：`DOONA-GROUPS-UX-2026-12-13.md`（v2 修订版）
- **原因**：用户要求参考 `/opt/reference/honk` 的前端设计（尤其策略组添加/修改方案）吸收进透明代理模块交互。honk 仓库不含前端源码（其 UI 为独立项目 doona/zashboard），但 `groups.md`/`api.md` 完整定义了策略组语义与编辑 API 契约。
- **变更**：逐行核实现状后修正 v1 误判——实时成员预览（`updateGwGroupPreview`）、interval/tolerance/每组测试 URL（`gwGrpUrl/gwGrpInterval/gwGrpTol`）、嵌套组显示（`renderGwUrltestGroups` 卡片）**均已存在**；真正缺口收敛为 honk `empty-subgroup` 式空组显式诊断（本次落地）与 Phase 2 后端项（revision/If-Match 并发控制、组级 final）。明确不吸收 score/exit 链/双栈独立选择（引擎不匹配）。
- **关键文件**：`docs/designs/DOONA-GROUPS-UX-2026-12-13.md`。

### 功能：空组显式诊断（honk empty-subgroup 语义）
- **原因**：零成员 urltest 组在编译期被静默跳过，用户无感知；honk 将 `empty-subgroup` 作为一等诊断。
- **变更**：组卡片 `renderGwUrltestGroups()` 在 `cnt === 0` 时渲染「⚠ 空组：未匹配到任何节点，编译时该组将被跳过」警示条；编辑器预览 `updateGwGroupPreview()` 零命中时追加同语义提示。
- **验证**：新增 `test_empty_group_warning_wired`；114/114 单测 OK；`--pre-build` 门禁全绿；热部署至 172.16.0.148（md5 一致）。

---

## 2026-12-12 (分流规则融入路由模块 + 快速组建测速组 + 开源字体 Inter)

### 1. 分流规则弹窗化：入驻「路由分流与规则集」模块作为高级选项
- **原因**：用户反馈分流规则不应是独立子页签，而应作为路由分流与规则集模块的补充存在，并依赖订阅/出口节点中已有的 selector 与自定义测速组。
- **变更**：`gw-split` 子页签移除；分流规则 UI 整体迁入 `modalGwSplit` 弹窗（复用 openModal/ALL_MODAL_IDS/_closeAllModals 体系）；「路由分流与规则集」卡片头部新增「分流规则（高级）」入口按钮；gw-proxy 补充栏的管理按钮改为打开弹窗；语言切换刷新逻辑改按弹窗可见性判定。
- **关键文件**：`index.html`、`app.js`、`i18n.js`。

### 2. 高级选项：快速勾选节点组建测速组并设为当前规则目标
- **后端**：`gw_profile.create_urltest_group(name, member_tags, engine)` — 勾选节点 → `match_mode="manual"` + `manual_nodes` 冻结成员（订阅漂移不会重塑组），过滤 shadowtls/禁用/不存在节点，slug 去重生成 tag，Tier 1 持久化；sbin 新增 `POST /api/proxy/urltest-groups`（E-11 鉴权先行）。
- **前端**：分流表单内折叠面板「快速组建测速组」：节点复选框 + 组名 + 创建 → 成功后自动加入 `splitState.groups` 并设为当前编辑规则的目标。
- **测试**：`test_create_urltest_group_quick_widget`（成员过滤/去重 tag/持久化/成为合法分流目标/空输入报错）、`test_split_modal_and_font_wiring`（弹窗化结构 + 字体资产门禁）。

### 3. 字体：内置 Inter（SIL OFL 1.1，开源免费可商用）
- **原因**：避免后续字体授权麻烦，同时保证多平台浏览器观感。
- **变更**：打包 Inter 拉丁子集 woff2（400/600 共 ~48 KB，`fonts/LICENSE-OFL.txt` 随附）；`--font` 栈改为 `"Inter", -apple-system, …, "PingFang SC", "Microsoft YaHei", "Noto Sans CJK SC", "WenQuanYi Micro Hei", sans-serif`；中文有意回退各平台系统字体（原生 CJK 渲染优于任何 webfont，且避免向只读 SquashFS 注入 ~10 MB CJK 字体）；`STATIC_MIME` 增加 `.woff2: font/woff2`；无第三方字体 CDN（离线/气隙环境安全）。
- **验证**：113/113 单测 OK；`--pre-build` 门禁全绿；热部署至 172.16.0.148：woff2 以 `font/woff2` 200 返回、弹窗/入口/快速组建面板上线、urltest-groups 端点未鉴权 401、app.js md5 三方一致。

---

## 2026-12-12 (分流规则升级：路由/规则集补充层 + 测速组一等目标)

### 功能：分流规则融入路由体系，目标支持测速组/代理组
- **原因**：分流规则此前是独立孤岛；按设计它应是路由与规则集的补充层，且目标应能直接选用测速组（urltest/selector），让分流流量riding延迟测试后的最优组——与主路由规则共享同一出站体系。
- **变更**：
  - **后端**：`_effective_targets` 的 `valid` 集已包含活跃 urltest 组与 selector tag（R-04 遗留能力），本次确认全链路可用：组目标可通过 `validate_rule`/`upsert_split_rule`，`expand_split_rules` 生成 `outbound=<组 tag>` 路由规则，sing-box（urltest 出站）与 mirage-rs（`valid_ob_tags` 含全部编译出站）均原生支持，无需引擎特判。
  - **UI**：目标下拉改为 `<optgroup>` 分层——「测速组 / 代理组」/「节点」/「直连/屏蔽」，测速组作为一等目标显式呈现；`gw-proxy`（路由）子页新增分流规则补充栏（启用/总数/失效目标计数 + 「管理」跳转 `gw-split`），语言切换同步刷新。
  - **i18n**：新增 `gw_split_complement_*` 与 `split_optgroup_*` 共 7 键，en/zh 对齐。
  - **测试**：新增 `test_split_target_urltest_group_first_class`（组目标验证 + 展开为组出站 + overview 暴露组）。
- **关键文件**：`config/includes.chroot/usr/local/share/appliance-web/{app.js,i18n.js,index.html}`、`tests/test_v4_appliance.py`。
- **验证**：111/111 单测 OK；`--pre-build` 门禁全绿；三文件热部署至 172.16.0.148（md5 一致，补充栏/新函数已上线）。

---

## 2026-12-12 (开发文档：增量 lb build 陷阱归档)

### 文档：`COLLABORATION_DESIGN.md` 新增 5.4.2「增量 `lb build` 静默跳过重建」陷阱条目
- **原因**：v4.7.7 发版后才发现增量 `lb build` 会跳过 `binary_rootfs` 并用旧 chroot 缓存覆盖 includes 变更，导致已发布镜像携带缺陷代码——该陷阱必须沉淀为强制规则防止重蹈。
- **变更**：新增 5.4.2 小节：症状三特征（`Skipping binary_rootfs, already done` / chroot 回退 / 耗时异常短）、根因（`.build/` 标记与 `chroot_cache` 快照对 includes 变更不敏感）、强制规则（includes 变更必须 `lb clean` 后全量重建；快速验证走手动 mksquashfs 路径）、发版前产物内容抽检命令（md5 + `unsquashfs` 单文件抽取 + 完整门禁）、以及 live-build mtime 规范化与 7a 门禁排除列表的关联说明。
- **关键文件**：`docs/COLLABORATION_DESIGN.md`。
- **验证**：纯 LF；与 5.4.1（双内核 DKMS 事故）及 `verify-release.sh` 7a 门禁修正互相引用一致。

---

## 2026-12-12 (热部署实测回归：节点测速 TDZ 崩溃修复)

### 修复：`runDelayProbe()` 重复声明 `const eng` 导致节点测速必崩
- **原因**：测试机 `172.16.0.148` 热部署 v4.7.7 后实测节点测速报 `Cannot access 'eng' before initialization`——`runDelayProbe()` 函数体内 `try` 块重复声明了 `const eng`（函数开头已声明一次），使 `try` 块内先于二次声明的 `engine: eng` 引用落入 TDZ。
- **变更**：删除 `try` 块内的冗余 `const eng` 声明；新增回归门禁 `test_app_js_no_temporal_dead_zone_regressions`（字符级深度追踪的 TDZ 检测器：仅当引用行与声明行同块深度且中间无块闭合时才告警，已用 buggy/fixed/sibling/nested 四种模式验证检测器灵敏度；另断言 `runDelayProbe` 内 `eng` 声明唯一）。
- **关键文件**：`config/includes.chroot/usr/local/share/appliance-web/app.js`、`tests/test_v4_appliance.py`。
- **验证**：单测 110/110 OK；修复后 `app.js` 已热部署至测试机（md5 三方一致：源/目标机/HTTP 服务）；全文件 TDZ 扫描零告警。
- **后续**：发现已发布 `v4.7.7` 镜像构建于修复之前 → `lb clean && lb build` 彻底重建（增量构建会错误跳过 `binary_rootfs`，必须 clean；已用 `unsquashfs` 单文件抽取验证新 squashfs 内 `app.js` md5 为修复版）→ 重新打包 `debian-kvm-v4.7.7-amd64.img.gz`（sha256 `cdae69f2...`）→ 完整 `verify-release.sh` 14 项门禁全绿。

---

## 2026-12-12 (阶段 4：v4.7.7 升版重建与全门禁放行)

### 发布：v4.7.7 固件构建 + 完整发布门禁全绿
- **原因**：E-01~E-14 修复完成后按既定流程升版重建，产出可发布的统一固件包。
- **变更**：
  - 版本号升版 `v4.7.6` → `v4.7.7`（单一数据源 `config/includes.chroot/etc/appliance/version`；README/AGENTS/设计文档同步）；
  - `lb clean --purge && lb build` 全新构建（TUNA 源，chroot 含 `rsync` 与 37 个 appliance-web 模块，修复 P1-1 的包清单缺失）；`build-disk-image.sh` 产出 `debian-kvm-v4.7.7-amd64.img.gz`（259 MB，GPT 三分区，UEFI+Legacy 双引导）；
  - 镜像内 `/slots/a/build-info.json` 实测为新鲜源（`built_at=2026-12-12T04:27:06Z`，三产物 SHA-256 与 `binary/live/` 逐一吻合，E-04 实机验证）；
  - 删除陈旧 `debian-kvm-v4.7.6-amd64.img.gz`（即 P1-1 所指陈旧固件）；
  - **门禁自审修复**：`verify-release.sh` 7a「Stale build」对 `lb config` 每次重写的 5 个确定性片段（`config/{binary,bootstrap,chroot,common,source}`）加入排除——live-build 将产物 mtime 规范化到构建起始秒，不排除则每次全新构建后必然误报。
- **关键文件**：`config/includes.chroot/etc/appliance/version`、`README.md`、`AGENTS.md`、`docs/designs/v4-slim-manifest-gateway.md`、`tools/verify-release.sh`、`debian-kvm-v4.7.7-amd64.img.gz{,.sha256}`。
- **验证**：`sha256sum -c` 通过；完整 `bash tools/verify-release.sh`（不带 `--pre-build`）**14 项门禁全部通过**（含新增 7b `.img.gz` 新鲜度与 7c 包清单↔dpkg 差集）；单测 109/109；squashfs 204 MiB ≤ 320 MiB、initrd 40 MiB ≤ 50 MiB。

---

## 2026-12-12 (外部审计修复批次：E-01 ~ E-14 全部完成，E-09 Won't Fix)

### 修复：`AUDIT-EXTERNAL-REVIEW-2026-12-12.md` 全量可修复项
- **原因**：DeepSeek-flash v4.1 外部审计报告经逐项核验后提出 14 项可修复发现（含 1 项升格 P1 的防磨损违背与 1 项发布阻塞门禁缺失），需全部闭环并附回归测试。
- **变更**：
  - **E-01/E-10**：`ota_mgr.py` — `confirm_current_slot()` 先只读判稳早退（稳态零 `fsck`/零 rw 挂载）；`get_ota_status()` fast-path 不再 fork `blkid`，新增 10s TTL 快照缓存；`_set_ota_state()` 统一失效缓存；
  - **E-02**：`appliance-hydrate` 出厂重置仅在真实写入成功后报 `blank`，失败写 `degraded/factory-reset-failed`；`save_state()` 拒绝名单扩含 `degraded`；
  - **E-03/E-04**：`verify-release.sh` 新增 `.img.gz` 新鲜度与包清单↔dpkg 差集两条门禁；`build-disk-image.sh` 校验版本一致性并无条件重打 `build-info.json`（含内核/三产物 SHA-256）；
  - **E-05/E-06**：分流规则丢弃告警上抛到编译 warnings + 引擎切换预检 API/确认弹窗；`#splitNewType` 切换联动（同族保留/跨族清空/多类型展示）；
  - **E-07**：`web_system.TLS_PORT` 全链路暴露 HTTPS（状态 JSON/issue.d/UDP 发现/发现工具/可点击 protoBadge）；
  - **E-08**：新模块 `backup_crypto.py`（openssl AES-256-CBC + PBKDF2，`APPLNC1` 信封），导出/远端备份可选加密（流式）、导入自动识别、一次性 export-token 桥接 `<a>` 下载（过期→410 不降级明文）、远端配置 `encrypt/encryption_passphrase` 入 `SECRET_FIELDS`、敏感内容警告；本地 U 盘 `state.tar.gz` 仍永不加密；
  - **E-11**：POST 统一在解析 body 前 `_require_auth()`（白名单仅 first-boot/login/pre-init reboot）；`FAILED_ATTEMPTS` 满表淘汰改为未封禁优先；
  - **E-12**：改名后自签名证书 SAN 不匹配则强制轮换；
  - **E-13**：`pty_ws` 先 spawn 后发 101；`appliance-ota-confirm` 增加 HTTP 探活；清理 3 处 `wg_fw_mgr` 过期注释；
  - **E-14**：rsync 专用 ed25519 密钥一键生成（`generate_rsync_ssh_key` + UI 按钮）。
- **关键文件**：`ota_mgr.py`、`appliance-hydrate`、`persistence_mgr.py`、`tools/verify-release.sh`、`tools/build-disk-image.sh`、`gw_splitrules.py`、`gw_profile.py`、`web_system.py`、`backup_crypto.py`（新）、`pm_backup_stream.py`、`remote_backup_mgr.py`、`pty_ws.py`、`sbin/appliance-web`、`sbin/appliance-ota-confirm`、`app.js`、`index.html`、`i18n.js`、`tools/discover-appliance.py`、`tests/test_v4_appliance.py`、`docs/designs/AUDIT-EXTERNAL-REVIEW-2026-12-12.md`。
- **验证**：新增 `TestExternalAuditFixes` 16 项回归；单测 **109/109 OK**（`-W error::ResourceWarning` 零告警）；`verify-release.sh --pre-build` ALL GATES PASSED；`backup_crypto` 加解密/错误口令/流式往返实测；shell/JS 语法全过；无 `__pycache__`/`.pyc` 残留；E-09 按拍板永久关闭。

---

## 2026-12-12 (三次审计修复批次：V-01 ~ V-10 全部完成)

### 修复：`AUDIT-REVIEW-2026-12-12.md` 全量问题（P1×3 + P2×5 + P3×2）
- **原因**：对 R-01~R-11 落地代码的第三轮审查发现 10 项实质问题，含 2 项新引入 P1 回归（V-01 误报校验警告、V-02 编辑单类型规则无法切换匹配类型）与 1 项 R-01 未闭环遗漏（V-03 运行中路径仍重写 `profile.json`）。
- **变更**：
  - **V-01/V-10.2**：`apply_split_action()` 统一编译+落盘单路径；`check_proxy_config()` 成功不再弹 warning，失败归因为独立的 `config check failed`；
  - **V-03**：两条路径均不再调用 `apply_gateway_profile()`/`save_gateway_profile()`，仅 `compile_gateway_profile` + `save_proxy_config`，`live` 时追加 `switch_proxy_engine` 热激活；
  - **V-02**：新增 `splitEditingOrigType`，编辑时可正常替换匹配类型且多类型规则的其余匹配器仍保留；
  - **V-04**：已存在规则的「仅禁用」操作放行原 target（孤儿规则可关闭，重新启用仍严格校验）；
  - **V-05**：失联预设下拉回滚、删除编辑中规则自动退出编辑态、语言切换保留编辑失联目标标签；
  - **V-06**：`upsert_split_rule`/`set_preset` 原地替换保留顺序；front 判定对齐 `sb_compile`（`protocol` 字符串/列表、`kind`/`action` 合并）；
  - **V-07**：`SAFE_FILENAME_RE` 首字符收紧；`RSYNC_SSH_DIR` 模块常量可 mock；恢复下载补回大小纵深复核；
  - **V-08/V-09**：rsync 边界与 TLS 满载/停摆行为正式入库为单测（+6 项），TLS 测试关闭 `tls2` 消除 `ResourceWarning`，apply 测试不再依赖宿主机环境；
  - **V-10**：`get_split_overview()` 区分 `target_missing` 与 `invalid`。
- **关键文件**：`gw_splitrules.py`、`gw_profile.py`、`remote_backup_mgr.py`、`share/appliance-web/app.js`、`tests/test_v4_appliance.py`。
- **验证**：`93/93` 单测通过；`verify-release.sh --pre-build` 全部通过；`node --check` 通过；零 `.pyc`/`__pycache__`；文档纯 LF。

---

## 2026-12-12 (二次审计修复批次：R-01 ~ R-11 全部完成)

### 修复：`AUDIT-FOLLOWUP-2026-12-12.md` 全量剩余纰漏（P1×4 + P2×4 + P3×3）
- **原因**：对 F-01~F-18 落地代码的二次全量审查（含真实 rsync 3.2.7 实测与真实 `compile_gateway_profile` 验证）发现 11 项残留缺陷，其中 R-01 为首轮修复引入的回归（引擎停机时分流规则不写入运行配置，下次启动全部失效）。
- **变更**：
  - **R-01**：`apply_split_action()` 重写 —— 单锁包裹全流程；引擎停机时仍编译一次并经 `gw_proxy.save_proxy_config` 写入 config.json（附 `check_proxy_config` 语法校验，不动 `profile.json`、不拉服务）；仅引擎运行时热应用；
  - **R-02/03**：rsync 恢复不再预建 0 字节目标（`mkdtemp`+显式路径，`rc=0` 但文件空直接报错提示 `--max-size` 静默跳过）；`_rsync_cmd(target_override=)` 按实际 URL 决定传输参数；解析正则 `[.+\s]\s+`→`[.+]?)\s+` 兼容单空格/ACL，日期 `/`→`-` 归一 ISO 后再排序；`..` 路径段硬拒绝；补 `applog` 句柄；
  - **R-04**：新增 `gw_splitrules._effective_targets()` 镜像 `sb_compile` 实际编译产物（按引擎协议白名单、禁用/shadowtls 过滤、urltest 不动点解析、mirage-rs 零兼容节点不产出 proxy/auto），根治「规则目标静默降级 direct 流量泄漏」；
  - **R-05**：分流 UI 5 处边界（编辑失联规则下拉直达、语言切换同步编辑态按钮、失联目标复选框/下拉拒绝+回滚、失联预设红色 ⚠ 徽标、编辑保留其余匹配类型）；
  - **R-06**：`wrap_socket` 移入 `try...finally`（任意异常不泄漏连接信号量）；TLS 端口满载静默断开、仅明文端口发 503；
  - **R-07**：新增真实 socket TLS 停摆测试、mirage-rs 规则序测试、rsync 解析边界测试；AST 门禁扩展至 `sbin/` python 脚本 + `as`/`from` 导入；
  - **R-08**：`compile_gateway_profile` 尾段拆为「手工精准规则（splits_route 之前）/ 手工兜底规则（之后）」，宽泛分流不再覆盖手写精准路由；
  - **R-09**：前端 `appendCsv()` 统一多行合并（去双逗号/尾逗号）；英文导入摘要补 `, ` 分隔符；
  - **R-10**：DKMS 清理收窄为精确 4 文件名、`update-initramfs` 改逐存活内核循环；gate 3b 覆盖 `auto/`+全部 hooks 子目录，新增 sbin `+x` 位检查；
  - **R-11**：`.gitignore` 移除 `/docs/designs/`（审计文档可追踪）；rsync 场景预建 `/etc/appliance/rsync-ssh`（0700）。
- **关键文件**：`gw_splitrules.py`、`gw_profile.py`、`remote_backup_mgr.py`、`sbin/appliance-web`、`share/appliance-web/app.js`、`0200-dkms-initramfs.hook.chroot`、`verify-release.sh`、`.gitignore`、`tests/test_v4_appliance.py`。
- **验证**：`87/87` 单测通过（含 5 项新增回归：effective_targets 协议过滤、双引擎规则序、engine-down 仍写 config、TLS 不阻 accept 循环、AST 门禁扩展）；`verify-release.sh --pre-build` 全部通过；`node --check` 全部通过；无 `.pyc`/`__pycache__`；文档纯 LF。

---

## 2026-12-12 (审计修复批次：F-01 ~ F-18 全部完成)

### 修复：`AUDIT-REMEDIATION-2026-12-11.md` 全量缺陷（P0×1 + P1×8 + P2×6 + P3×3）
- **原因**：对 `627c831`→`17d23a7`→`a89a4fb` 三次提交的深度审计发现开机即瘫痪的 P0（`appliance-web` 丢失 shebang）与多项 P1 高危缺陷（rsync 解析/推送/恢复、分流规则引擎误切、TLS 握手阻塞 accept），HEAD 严禁直接构建固件，须先修复。
- **变更（批次 A，P0+P1）**：
  - **F-01**：恢复 `sbin/appliance-web` 首行 `#!/usr/bin/env python3`；`verify-release.sh` 新增 gate 3b（四棵树全部可执行脚本必须带 `#!`，杜绝再次静默逃逸门禁）；
  - **F-02/03/04/18**：`remote_backup_mgr.py` rsync 列表解析改为真实 5 列 + 千分位逗号（兼容 7 列回退），排除目录/点文件/非法名；推送改为每推送独立 `tempfile` 暂存目录 + 真实文件名（远端不再落地 `.push-*` 隐藏文件，并发不冲突）；`restore_remote_backup()` 先校验/构造 `rsync://` URL 再落盘（修复 `AttributeError` 500），加 `--max-size` 防 tmpfs OOM；`SAFE_RSYNC_DAEMON_RE` 要求非空模块名；
  - **F-05/06/07/09**：`gw_profile.resolve_active_engine()`（显式请求 → 运行中引擎 → autostart → 默认）；分流规则写入包裹 `gw_common._config_lock()`；仅引擎运行且匹配时才热应用；规则插入移到 `ip_is_private`/DNS 定位规则之后、`geosite`/`geoip`/`rule_set` 兜底之前（reject 先于 route）；目标支持 selector/urltest 代理组，禁用/shadowtls 节点不再放行，订阅删节点后规则以 `target_missing` 标记可见可删；
  - **F-08/17**：TLS 握手从监听套接字移入 `process_request_thread()` 逐连接执行（单慢连接不再冻结 8443），`finally` 同步关闭 `tls_httpd`。
- **变更（批次 B，P2+P3）**：
  - **F-10/15**：分流 UI —— 已启用预设可直接换节点（onChange 即时更新）、空/失联目标显示占位项不再默认 `direct`、`splitPost` 返回布尔且失败不清空表单、语言切换重绘分流 DOM、自定义规则「编辑」回填表单（含取消按钮）；`apply_split_action` 引擎停机时不再重复编译/重写 `profile.json`；
  - **F-11**：rsync SSH 加 `ConnectTimeout=10`；`persist.manifest`/`DEFAULT_MANIFEST` 纳入 `root/.ssh/known_hosts` 与 `etc/appliance/rsync-ssh`（私钥专用持久化目录），UI 提示同步更新；
  - **F-12/13**：WG 导入 —— `parseWgQuickConf` 多行 `Address`/`DNS`/`AllowedIPs` 逗号合并（双栈配置不再被覆盖）；`applyWgConfImport` 显式拼接 `parsed.errors` 与公钥推导失败原因（err 级展示，不再被后续 `showAlert` 覆盖），推导成功文案改为 `PrivateKey + PublicKey`；`wgImportedFwmark` 声明前移；
  - **F-14**：DKMS 钩子清理无 headers 内核时同步删除 `/boot/{vmlinuz,initrd.img,config,System.map}-<kver>` 与 `/var/lib/initramfs-tools/<kver>`，避免断链内核入包；
  - **F-16**：gate 5c 纳入 `tools/*.py`；新增单测 `test_cross_module_symbol_references`（AST 全量导入 36 个 lib 模块并校验所有 `mod.attr` 引用存在，覆盖 f-string 内名称）。
- **关键文件**：`usr/local/sbin/appliance-web`、`usr/local/lib/appliance-web/{remote_backup_mgr,gw_splitrules,gw_profile}.py`、`usr/local/share/appliance-web/{app.js,i18n.js,index.html}`、`etc/appliance/persist.manifest`、`config/hooks/live/0200-dkms-initramfs.hook.chroot`、`tools/verify-release.sh`、`tests/test_v4_appliance.py`、`docs/designs/AUDIT-REMEDIATION-2026-12-11.md`。
- **验证**：84/84 单测通过（新增 7 项回归：rsync 5/7 列解析与真实文件名推送、`rsync://` URL 恢复、引擎解析优先级、分流规则插入顺序、代理组/失联节点、停机不编译、WG 多行合并、shebang/TLS 布线、跨模块符号）；`bash tools/verify-release.sh --pre-build` 全门禁通过；无 `__pycache__` 残留。固件重建待用户确认。

---

## 2026-12-10 (`v4.7.6` · 未提交工作区)

### 功能：透明网关分流规则（Split-Tunneling Rules）
- **原因**：用户需要在 Web 面板以简洁界面选择节点并自动生成分流规则，覆盖广告过滤、AI 专用节点、大流量应用等常见场景，而无需手工编辑 sing-box/mirage-rs 路由 JSON。
- **变更**：
  - 新增 `gw_splitrules.py`：分流规则管理模块（存储 `/etc/appliance/proxy/split-rules.json`，Tier 1 持久化，原子写入 + 64 KiB 上限 + 严格验证，损坏文件 fail-open 降级）；
  - 四个一键预设（域名后缀列表内置，零运行时下载依赖，sing-box 与 mirage-rs 双引擎兼容）：广告过滤（默认拦截）、AI 专用节点（ChatGPT/Claude/Gemini/Copilot/DeepSeek 等 29 域）、海外流媒体（Netflix/Disney+/YouTube 等 23 域）、国内视频（哔哩哔哩/爱奇艺/优酷等 18 域，默认直连）；
  - 自定义规则：域名后缀 / 完整域名 / 关键字 / IP CIDR 四种匹配，目标可选任意节点、`direct` 或 `block`；规则在 `gw_profile.compile_gateway_profile` 编译时自动并入 `route.rules`（手工规则之后）；
  - 修复 sing-box 编译缺陷：仅含 `geosite`/`geoip` 匹配器的路由规则在 sing-box 下会被静默编译成无匹配器的 catch-all 规则（导致后续所有规则失效），现改为跳过并输出显式警告（mirage-rs 原生支持不受影响）；
  - API：`GET /api/proxy/split-rules`（概览：规则/预设/节点列表）与 `POST /api/proxy/split-rules`（upsert/delete/preset/replace_all，保存后自动重编译并激活，`activate=false` 可仅保存）；
  - UI：网关页新增「分流规则」子页（预设卡片 + 目标节点选择 + 启用/停用 + 自定义规则列表 + 添加表单，en/zh i18n 键 36 组对齐）；
  - `persist.manifest` 与 `persistence_mgr.DEFAULT_MANIFEST` 同步新增 `etc/appliance/proxy/split-rules.json`；
  - 新增 5 项回归测试（验证正/反例、预设往返与展开、编译并入、geosite catch-all 回归、API/清单接线）。
- **关键文件**：`usr/local/lib/appliance-web/gw_splitrules.py`（新增）、`gw_profile.py`、`sb_compile.py`、`persistence_mgr.py`、`usr/local/sbin/appliance-web`、`usr/local/share/appliance-web/{index.html,app.js,i18n.js}`、`etc/appliance/persist.manifest`、`tests/test_v4_appliance.py`、`docs/COLLABORATION_DESIGN.md`。
- **验证**：77/77 单测通过；`bash tools/verify-release.sh --pre-build` 全门禁通过；`node --check` 前端语法通过；无 `__pycache__` 残留。

### 重构：后端可维护性治理批次（日志封装 / 静默异常清理 / 四大巨物拆分 / 静态门禁）
- **原因**：可维护性评估发现四个超 2000 行巨物文件、109 处静默异常与零日志基础设施，多 Agent 并行开发冲突风险高、故障不可观测。
- **变更**：
  - 新增 `applog.py`：仅标准库 `logging` 的统一日志封装（`get_logger(name)` 输出 `appliance.<leaf>` 命名空间，`APPLIANCE_LOG_LEVEL` 可调级，stderr handler 由 systemd/journald 捕获）；
  - 清理 9 处包裹写操作/配置变更的高危静默 `except Exception: pass`（`gw_bird`×2、`gw_proxy`、`gw_ssshare`、`gw_profile`、`gw_subs`、`persistence_mgr`×3），改为 `log.warning` 可观测；
  - `singbox_codec.py`（2129 行）→ `sb_{common,profile,compile,nodes}` 四模块；`wg_fw_mgr.py`（2704 行）→ `wg_{common,core}` + `fw_{rollback,rules,nft,routing}` 六模块；`persistence_mgr.py`（2125 行）→ 核心（756 行）+ `pm_{backup_stream,boot,usb_pm}`；`sbin/appliance-web`（~2900 行）→ 拆出 `web_{common,auth,sshkeys,system}` 四模块（脚本本体降至 2301 行）；四个原文件删除，全部调用方（含 systemd 单元、shell 内嵌 Python、测试集）同步迁移；
  - `appliance-web` 拆分后以 `from web_x import ...` 重导出，路由契约与测试 `patch.object(appliance_web_mod, X)` 兼容性不变；
  - 拆分过程修复 5 处 Python 3.11 f-string 盲区缺陷（`pm_backup_stream` 4 处、`web_sshkeys` 1 处未限定的跨模块名称，运行时会 NameError）；
  - `tools/verify-release.sh` 新增门禁 5c：全树 `pyflakes` 静态检查（未定义名称/未用导入/重定义零容忍；未安装 `python3-pyflakes` 时跳过并提示）；清理全树 10 处未用导入（含门禁上线即拦截的 `appliance-usb-pm` 陈旧导入）；
  - 文档同步：`COLLABORATION_DESIGN.md` 所有权矩阵更新域 1/2/5/6 模块清单与函数归属，§6.3 新增第 3 条治理批次完成记录；`AGENTS.md` 防火墙模块名更新。
- **关键文件**：`usr/local/lib/appliance-web/{applog,web_common,web_auth,web_sshkeys,web_system,sb_common,sb_profile,sb_compile,sb_nodes,wg_common,wg_core,fw_rollback,fw_rules,fw_nft,fw_routing,pm_backup_stream,pm_boot,pm_usb_pm}.py`（新增）、`usr/local/sbin/appliance-web`、`tools/verify-release.sh`、`tests/test_v4_appliance.py`、`docs/COLLABORATION_DESIGN.md`、`AGENTS.md`。
- **验证**：72/72 单测通过；`bash tools/verify-release.sh --pre-build` 全门禁通过（含新 pyflakes 门禁）；全树无 `__pycache__`；f-string 盲区全树扫描零残留。

### 重构：`gateway_mgr.py`（3502 行）按域拆分为八个 `gw_*` 模块
- **原因**：单文件 3.5k 行、七个职责域复合，多 Agent/多人并行修改时合并冲突与审阅成本极高（Batch 3 路线图第 2 条）。
- **变更**：
  - 拆分为 `gw_common`（共享锁/子进程/架构探测）、`gw_binaries`（引擎二进制生命周期）、`gw_profile`（五层 Profile 编排）、`gw_subs`（订阅同步）、`gw_telemetry`（遥测/测速/热切换）、`gw_bird`（BIRD 2 控制面）、`gw_proxy`（引擎配置/规则集索引）、`gw_ssshare`（Shadowsocks 共享入口）；最大单文件降至 868 行；
  - **跨模块引用约定**：一律模块限定晚绑定（`gw_x.func()`，禁止 `from gw_x import`），保证 `mock.patch.object(定义模块, 名称)` 对调用方始终生效；模块间循环依赖仅靠裸 `import` + 调用期属性解析容忍（已验证任意导入顺序可加载）；
  - 调用方全部迁移：`appliance-web`（~40 处）、`appliance-bird-routes-sync`、`appliance-sub-sync`、`appliance-reconcile-autostart.sh`（3 处内嵌 Python）、测试集（~120 处引用 + patch 目标）；`gateway_mgr.py` 删除，无残留引用；
  - 拆分过程修复一个隐蔽缺陷：AST 切片曾丢失 `_config_lock` 的 `@contextlib.contextmanager` 装饰器（导致 `save_bird_route_config` 的 TypeError 被 `except Exception: pass` 吞掉、bird-routes.json 静默不写入），已恢复并回归验证。
- **关键文件**：`usr/local/lib/appliance-web/gw_{common,binaries,profile,subs,telemetry,bird,proxy,ssshare}.py`（新增）、`usr/local/sbin/{appliance-web,appliance-bird-routes-sync,appliance-sub-sync,appliance-reconcile-autostart.sh}`、`tests/test_v4_appliance.py`、`docs/COLLABORATION_DESIGN.md`（域 6 所有权矩阵 + 6.3 路线图第 2 条标记完成）。
- **验证**：72/72 单测通过；`tools/verify-release.sh --pre-build` 全门禁通过；全仓无 `gateway_mgr` 残留引用；无 `__pycache__`。

### 功能：远程配置备份新增 rsync 后端（SSH / 守护进程）
- **原因**：WebDAV / R2-S3 / 自建 HTTP 之外，大量 NAS、运维跳板机与内网备份服务器只提供 rsync（rsyncd 模块或 SSH），需要原生支持以覆盖这类场景。
- **变更**：
  - `remote_backup_mgr` 新增 `rsync` provider：支持 `rsync://host[:port]/module/path`（守护进程）、`user@host::module/path` 与 `[user@]host:/path/`（SSH）三种目标形式；测试连接 / 列表（`--list-only`）/ 推送 / 恢复全链路打通；
  - 推送经 tmpfs `/run/appliance-remote-backup/` 暂存（0600，用后即删，不触碰持久层），`--mkpath` 自动建目录（旧版 rsync 失败时自动降级重试），`.sha256` 旁车尽力推送；恢复下载限制 `MAX_STATE_UPLOAD_BYTES` 后入 RAM 校验；
  - 安全约束：目标字符串白名单字符集校验（拒绝空格 / 控制符 / 前导 `-` / 非 rsync 协议头 / shell 元字符），SSH 私钥路径强制绝对路径白名单；SSH 传输固定 `BatchMode=yes` + `StrictHostKeyChecking=accept-new`（TOFU），不接受命令行密码（防 `ps` 泄露）；全程 argv 列表调用、不经 shell；
  - rsync 不支持保留份数自动清理（无远端删除 API），`_prune_old_backups` 对 rsync 跳过，UI 与列表消息明确提示；
  - `kvm-host.list.chroot` 新增 `rsync` 包；UI「配置文件备份」新增 rsync 面板（目标 / SSH 端口 / 私钥路径 / `-z` 压缩开关 + 说明文案），en/zh i18n 键 6 组对齐；
  - 新增 1 项回归测试（目标校验正/反例、`-e` 构造、argv 组装、列表解析、测试/推送/恢复 mock 链路、清理跳过、打包与 UI 接线断言）。
- **关键文件**：`usr/local/lib/appliance-web/remote_backup_mgr.py`、`usr/local/share/appliance-web/{index.html,app.js,i18n.js}`、`config/package-lists/kvm-host.list.chroot`、`tests/test_v4_appliance.py`。
- **验证**：72/72 单测通过；`node --check` 前端语法通过；无 `__pycache__` 残留。

### 功能：WireGuard 接口新增导入老 wg-quick 配置文件
- **原因**：从旧设备迁移时用户手里只有 `wg0.conf`，需手动逐项抄录密钥对与 Peer 信息，易错且繁琐。
- **变更**：
  - WG 编辑抽屉新增「导入 wg-quick 配置」按钮与隐藏文件选择器，纯前端 `parseWgQuickConf()` 解析器（`[Interface]`/`[Peer]` 段、大小写不敏感键、注释/游离行容错）自动填充 Address/ListenPort/MTU/DNS/PrivateKey 与全部 Peer（含 PresharedKey/Endpoint/PersistentKeepalive）；
  - 私钥导入后经新增后端路由 `POST /api/wg/derive`（调用已有 `wg_fw_mgr.derive_wg_pubkey`）推导公钥回显；
  - 抽屉新增可选 DNS 字段；配置文件中的 `FwMark` 经 `wgImportedFwmark` 透传至 `/api/wg/upsert`（`off` 与非法值分别记忽略/错误）；`Table`/`PostUp`/`PostDown` 等本面板不适用项汇总为警告而非静默丢弃；
  - 解析器以 `// [WG-CONFPARSER-START/END]` 标记包裹，新增 3 项 node 驱动的回归测试（legacy 配置全字段导入、非法数值/FwMark 拒绝、前后端接线源码断言）。
- **关键文件**：`usr/local/share/appliance-web/{index.html,app.js,i18n.js}`、`usr/local/sbin/appliance-web`、`tests/test_v4_appliance.py`。
- **验证**：`tools/verify-release.sh --pre-build` 全门禁通过（71/71 单测）。

### 构建加固：DKMS 钩子防双内核崩溃 + 构建事故复盘入档
- **原因**：本次全量重建遭遇双内核 DKMS 失败（apt 缓存累积 6.12.113/118/121，chroot 内残留 118 与 121 两个内核目录但 headers 仅装 121），需从钩子与文档两层防复发。
- **变更**：
  - `0200-dkms-initramfs.hook.chroot` 加固：遍历 `/lib/modules/*` 时先检查 `/lib/modules/<kver>/build` 或 `/usr/src/linux-headers-<kver>`，无匹配 headers 的陈旧内核目录直接删除并跳过，不再对其执行 DKMS；
  - `docs/COLLABORATION_DESIGN.md` 新增 5.4.1「已知构建陷阱与恢复手册」，完整记录根因、预防措施（涉及内核变更必须 `lb clean --purge`、严禁不清缓存直接 `lb build`）、恢复步骤与构建后单内核校验；Playbook D 第 1 步同步改为 `lb clean --purge`。
- **关键文件**：`config/hooks/live/0200-dkms-initramfs.hook.chroot`、`docs/COLLABORATION_DESIGN.md`。
- **验证**：`bash -n` 钩子语法通过。

### 构建：全量重建 v4.7.6 镜像（修复双内核 DKMS 冲突）
- **原因**：apt 缓存累积了 6.12.113/118/121 三个内核版本，live-build 复用缓存导致 chroot 内同时存在 6.12.118 与 6.12.121 两个内核目录，而 `linux-headers-amd64` 仅安装 121 头文件，`0200-dkms-initramfs.hook.chroot` 遍历到无 headers 的 118 内核时 DKMS 构建失败。
- **变更**：
  - 清理 `cache/packages.chroot/` 中过期的 6.12.113/118 内核 deb，仅保留 6.12.121；
  - 清空 `chroot/` 与全部 `.build/` 阶段标记（bootstrap/chroot_/binary_），强制从 bootstrap 全新安装单一 6.12.121 内核；
  - 清理 `binary/live/` 残留的 6.12.118 vmlinuz/initrd，确保 `build-disk-image.sh` 仅打包 121 内核。
- **关键文件**：`cache/packages.chroot/`、`chroot/`、`.build/`、`binary/live/`、`debian-kvm-v4.7.6-amd64.img.gz`。
- **验证**：chroot 内仅存 `6.12.121+deb13-amd64` 单一内核；`tools/verify-release.sh`（含产物新鲜度与体积门禁）全过，68/68 单测通过；产出 `debian-kvm-v4.7.6-amd64.img.gz`（258 MiB）+ `.sha256`。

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
