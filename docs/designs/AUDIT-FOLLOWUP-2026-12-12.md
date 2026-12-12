# 审计修复二次审查报告与修复指导（2026-12-12）

- **审查范围**：针对 `docs/designs/AUDIT-REMEDIATION-2026-12-11.md`（F-01 ~ F-18）在本工作区落地的全部改动（14 个文件，`+693 / -146`）。
- **审查方法**：逐文件全量 `git diff` 走查、真实二进制实测（Debian `rsync 3.2.7`、`compile_gateway_profile(..., engine="mirage-rs")`）、跨模块 44 文件 AST 引用扫描、对照原审计文档验收门槛逐项核验。
- **总体结论**：
  - F-01（`appliance-web` shebang）、F-03（rsync 真实文件名推送）、F-04（`rsync://` 恢复防 500）、F-05（`resolve_active_engine`）、F-08（TLS 移入工作线程）、F-12/F-13（WG 导入主体）、F-17（`tls_httpd.server_close()`）核心方向正确且已基本修复；
  - 但二次审查仍发现 **4 项 P1 高危纰漏（含 1 项本次修复新引入的回归）、4 项 P2 中危纰漏、3 项 P3 低危/工程项**（编号 **R-01 ~ R-11**）。建议在重建固件前优先修复 **R-01 ~ R-08**。

---

## 一、 纰漏总览

| 编号 | 级别 | 关联原项 | 涉及文件 | 摘要 |
| :--- | :--- | :--- | :--- | :--- |
| **R-01** | **P1 高危（新回归）** | F-06 / F-15 | `gw_splitrules.py`、`gw_proxy.py`、`gw_profile.py` | 引擎停机时 `apply_split_action()` 完全跳过编译写入 `config.json`，导致后续启动代理时分流规则**全部不生效**；运行时仍无谓重写 `profile.json` 且未全流程持锁 |
| **R-02** | **P1 高危（实测复现）** | F-04 / F-11 / F-18 | `remote_backup_mgr.py` | `mkstemp` 预建 0 字节文件 + `rsync --max-size` 超限静默返回 `rc=0`，导致把 0 字节喂给 tar 报诡异错误；`rsync://` 恢复误套 SSH 参数；SSH module 正则仍允许空模块名与 `..` |
| **R-03** | **P1 高危（实测复现）** | F-02 | `remote_backup_mgr.py` | `RSYNC_LIST_RE` 的 `[.+\s]\s+` 要求至少 2 个空格，单空格行直接漏解析（返回 `[]`）；真实 rsync 斜杠日期 `2026/12/11` 未统一为 ISO `-` 导致混合排序错乱 |
| **R-04** | **P1 高危（实测复现）** | F-05 / F-09 | `gw_splitrules.py` | `_node_tags()` / `_profile_groups()` 未按当前引擎过滤协议、未过滤禁用/空成员 urltest 组，且 `mirage-rs` 无兼容节点时仍放行不存在的 `proxy`/`auto`，编译时静默降级为 `direct` 致流量泄漏 |
| **R-05** | **P2 中危** | F-09 / F-10 / F-15 | `app.js` | 分流 UI 5 处边界缺陷：切到编辑失联规则下拉变空白、语言切换重置编辑按钮文案、失联规则复选框报错且失败不回滚、预设失联仍亮 `Active`、编辑多类型规则丢其余匹配器 |
| **R-06** | **P2 中危** | F-08 | `sbin/appliance-web` | `process_request_thread` 中 `wrap_socket` 在 `try...finally` 之外（非预期异常泄漏信号量）；TLS 端口并发满时发送明文 HTTP 503 |
| **R-07** | **P2 中危（验收缺口）** | F-02/07/08/16 | `tests/test_v4_appliance.py` | 缺 F-08 真实 socket 行为测试、缺 `mirage-rs` 下规则在 `geosite:cn` 之前测试、跨模块 AST 测试漏扫 `sbin/` 8 个 Python 脚本及 `as`/`from` 导入 |
| **R-08** | **P2 中危** | F-07 | `gw_profile.py` | `compile_gateway_profile` 将所有非 private/dns/sniff 规则扔入 `tail`，导致手工精准路由规则被宽泛分流规则覆盖 |
| **R-09** | **P3 低危** | F-12 / F-13 | `app.js` | WG 多行合并遇空值/尾逗号拼出双逗号；英文导入提示 `MTU2 peer(s).` 缺分隔符 |
| **R-10** | **P3 低危** | F-14 / F-16 | `0200-dkms-initramfs.hook.chroot`、`verify-release.sh` | DKMS 清理 `initrd.img-${kver}*` 通配符过宽且仍跑 `-k all`；gate 3b 漏 `auto/`、`config/hooks` 其余子目录及丢失 `+x` 的 sbin 脚本 |
| **R-11** | **P3 低危（工程）** | F-11 / 文档 | `.gitignore`、`i18n.js` / `remote_backup_mgr.py` | `.gitignore` 新增 `/docs/designs/` 导致新审计/指导文档被 git 静默忽略；`/etc/appliance/rsync-ssh` 未预建目录 |

---

## 一·五、修复状态（2026-12-12 全量执行完毕）

R-01 ~ R-11 **全部已修复并验证**：`87/87` 单测通过（含 5 项新回归测试），`tools/verify-release.sh --pre-build` 全部门禁通过，`node --check` 通过，无 `.pyc`/`__pycache__` 残留，文档纯 LF。

| 编号 | 落地方式 |
| :--- | :--- |
| R-01 | `apply_split_action()` 全流程单锁（`persistence_mgr.config_lock` 可重入）；引擎停机时仍 `compile_gateway_profile` + `gw_proxy.save_proxy_config`（不动 `profile.json`、不拉服务）并运行 `check_proxy_config`；引擎运行时走 `apply_gateway_profile(activate=True)` 热生效。测试 `test_apply_split_action_compiles_even_when_engine_down` 双路径验证 |
| R-02 | 恢复下载改用 `tempfile.mkdtemp` + 显式目标路径（不再 `mkstemp` 预建 0 字节文件）；`rc==0` 后文件缺失/为空直接抛 `ValueError`（提示 `--max-size` 静默跳过）；`_rsync_cmd(..., target_override=url)` 按实际目标 URL 决定是否加 `-z`/ssh 参数；`SAFE_RSYNC_*` 正则首字符禁 `/`、`..` 段硬拒绝 |
| R-03 | 两个正则 `[.+\s]\s+` → `[.+]?)\s+`（单空格 + ACL `+` 均可解析）；解析后 `date.replace("/", "-")` 归一化 ISO 再倒序。测试覆盖单空格/逗号大小/斜杠日期/7 列混合排序 |
| R-04 | 新增 `gw_splitrules._effective_targets(profile)`：镜像 `sb_compile` 的按引擎协议白名单、`enabled` 过滤、shadowtls 排除、`_resolve_all_urltest_groups()` 不动点解析及 mirage-rs 零兼容节点时不产出 `proxy`/`auto`；`_node_tags`/`_profile_groups`/`get_split_overview`/`expand_split_rules` 全部改用。测试 `test_effective_targets_engine_protocol_filtering` |
| R-05 | `startSplitEdit` 经 `refreshSplitNewTargetSelect(rule.target)` 直达目标；语言切换补 `updateSplitFormButtons()`；复选框/下拉在失联目标与失败时回滚 DOM；失联预设徽标改为红色 ⚠；编辑时保留其余匹配类型并剥离 `target_missing` 回传 |
| R-06 | `wrap_socket` 移入 `try...finally`（任意异常都释放信号量）；TLS 端口满载时静默关闭连接、仅明文 HTTP 端口发送 503 |
| R-07 | 新增 3 项行为测试：TLS 停摆客户端下第二请求 2.5s 内完成（真实 socket）、mirage-rs 规则序（ad < manual-specific < ai < 无匹配器空 catch-all）、rsync 解析边界；AST 门禁扩展至 `sbin/` python 脚本 + `import x as y` 别名 + `from mod import sym` 存在性 |
| R-08 | `compile_gateway_profile` 尾段拆分：手工精准规则（domain/keyword/cidr）插入 splits_route **之前**，geosite/geoip/rule_set 兜底仍在其后；sing-box 与 mirage-rs 双引擎测试 |
| R-09 | 前端新增 `appendCsv()` 统一合并（去首尾逗号、跳空值）；英文摘要 `L("，共 N 个 Peer。", ", N peer(s).")` 补分隔符 |
| R-10 | DKMS 清理通配符收窄为精确 `${kver}` 4 文件名；`update-initramfs -k all` 改为遍历存活内核数组；gate 3b 覆盖 `auto/` 与全部 `config/hooks/*`，新增 sbin 文件 `+x` 位检查 |
| R-11 | `.gitignore` 移除 `/docs/designs/`（两份审计文档现已可被 git 追踪）；`save_remote_backup_config()` 在 rsync 场景下预建 `/etc/appliance/rsync-ssh`（0700，尽力而为） |

> 备注：全局复审（三轮）中额外发现并修复了 `remote_backup_mgr` 缺失的 `log` 句柄、`apply_split_action` 停机路径未做 `check_proxy_config` 语法校验两处小问题，均已补测试。

---

## 二、 逐项根因分析与修复指导

### R-01（P1）：分流规则在引擎停机时未编译进运行配置，且运行时无谓重写 `profile.json`

- **问题位置**：`config/includes.chroot/usr/local/lib/appliance-web/gw_splitrules.py:477-508`
- **根因**：
  1. 当前 `apply_split_action()` 仅在 `live == True` 时调用 `gw_profile.apply_gateway_profile(...)`，引擎停机时只保存了 `split-rules.json`，完全未重新编译写出 `sing-box/config.json` 或 `mirage-rs/config.json`。
  2. 查看 `gw_proxy.switch_proxy_engine()`（`gw_proxy.py:126`）：`sing-box` 仅在 `engine_changed or not SINGBOX_CONF.is_file()` 时重编译，`mirage-rs` 甚至不重编译。因此用户在引擎停机时配置完分流规则，再点启动（或开机自启）时，**分流规则完全不会生效**。
  3. 当 `live == True` 时调用 `apply_gateway_profile()`，该函数第 226 行仍会执行 `save_gateway_profile()` 重写未修改的 `profile.json`；且读 `profile` → 写 `split-rules.json` → 编译写配置三步不在同一把锁内。
- **修复指导**：
  1. 在 `apply_split_action()` 中，用单个 `with gw_common._config_lock():`（可重入）包裹整个「读 profile → 执行 mutation → 编译写入 proxy config →（条件）激活」流程。
  2. **无论引擎是否运行**，mutation 成功后都调用**一次** `comp = gw_profile.compile_gateway_profile(profile, engine=eng)`，并将 `comp["content"]` 写入 `gw_proxy.save_proxy_config(bin_eng, comp["content"])`（**不调用** `save_gateway_profile()`，保持 `profile.json` 原封不动），同时收集 `result["warnings"] = list(comp.get("warnings") or [])`。
  3. 判断 `st = metrics_logs_mgr.read_proxy_status()`、`running_match = bool(st.get("running")) and st.get("active_engine") == eng`、`live = bool(activate) and running_match`：
     - 若 `live` 为 `True`：仅当对应二进制已安装时调用 `gw_proxy.check_proxy_config(bin_eng)` + `gw_proxy.switch_proxy_engine(eng)`，成功置 `result["applied"] = True`。
     - 若 `live` 为 `False`：`config.json` 已提前同步就绪，不拉起服务、不报错，下次启动即自动带分流规则生效。
  4. 对应更新单测 `test_apply_split_action_skips_compile_when_engine_down` → 改为验证：引擎停机时**写更新后的编译产物**（调用 `save_proxy_config` 一次、不写 `profile.json`、不调用 `switch_proxy_engine`）；引擎运行时才调用 `switch_proxy_engine`。

---

### R-02（P1）：rsync `--max-size` 超限返回 `rc=0` 留 0 字节文件 + `rsync://` 恢复误加 SSH 参数 + 正则收紧

- **问题位置**：`config/includes.chroot/usr/local/lib/appliance-web/remote_backup_mgr.py:70-73, 144-152, 1118-1155`
- **实测证据**：
  ```text
  # Debian rsync 3.2.7 实测（dst 为 mkstemp 预建的 0 字节文件，src 为 4096B）：
  rsync --times --max-size=1024 src dst
  -> rc=0, stdout='', stderr='', dst.stat().st_size == 0
  ```
  随后 `restore_remote_backup()` 认为下载成功并把 `b""` 交给 `import_state_bytes(b"")`，抛出莫名其妙的 tar/gzip 解压错误而非大小超限提示。
- **修复指导**：
  1. **不预建 0 字节目标文件**：在 `restore_remote_backup()` 的 `rsync` 分支改用 `stage = Path(tempfile.mkdtemp(prefix="restore-", dir=str(work)))`、`tmp = stage / "state.tar.gz"`（调用 `rsync` 前该文件不存在），`finally` 中 `shutil.rmtree(stage, ignore_errors=True)`。
  2. `rsync` 返回 `0` 后检查：
     ```python
     if not tmp.is_file() or tmp.stat().st_size == 0:
         raise ValueError(
             f"Remote backup was skipped or empty (may exceed limit of {persistence_mgr.MAX_STATE_UPLOAD_BYTES} bytes)."
         )
     ```
  3. **按实际 `url` 决定传输参数**（而非按 `cfg["rsync_target"]`）：给 `_rsync_cmd(cfg, args, target_override: str = "")` 增加 `target_override` 参数，若 `effective_target = target_override or cfg["rsync_target"]` 以 `rsync://` 开头，则不加 `-z`/`-e ssh`。更进一步，若当前 `cfg["rsync_target"]` 不是 `rsync://`，拒绝非预期的跨协议 `rsync://` 目标或明确按 `url` 走无 SSH 参数。
  4. **收紧正则与防路径穿越**：
     - `SAFE_RSYNC_DAEMON_RE`: 模块名首字符必须为 `[A-Za-z0-9_]`（不以 `.` 或 `-` 开头）：`r"^rsync://[A-Za-z0-9._-]{1,253}(:\d{1,5})?/[A-Za-z0-9_][A-Za-z0-9._/-]{0,399}$"`；
     - `SAFE_RSYNC_SSH_MODULE_RE`: 模块名至少 1 个合法字符：`r"^[A-Za-z0-9._-]{1,64}@[A-Za-z0-9._-]{1,253}::[A-Za-z0-9_][A-Za-z0-9._/-]{0,399}$"`；
     - 在 `_validate_rsync_target()` 中显式拒绝包含 `..` 路径片段（`if "/../" in t or t.endswith("/..") or "::.." in t`）。

---

### R-03（P1）：rsync 5 列解析单空格失配与斜杠/连字符日期混排错乱

- **问题位置**：`config/includes.chroot/usr/local/lib/appliance-web/remote_backup_mgr.py:168-207`
- **实测证据**：
  - `rbm._parse_rsync_list("-rw-r--r-- 12,345,678,901 2026/12/11 08:00:00 state-big.tar.gz\n")` → `[]`（`[.+\s]\s+` 吃掉唯一空格后 `\s+` 失配）。
  - 真实 Debian `rsync 3.2.7 --list-only` 输出日期为 `2026/12/11`，因 `'/' (0x2f) > '-' (0x2d)`，若与 `-` 格式共存会打乱倒序排序。
- **修复指导**：
  1. 修正两个正则：
     ```python
     RSYNC_LIST_RE = re.compile(
         r"^(?P<perms>[-dlwsuxtSTgcos][rwxsStT-]{9}[.+]?)\s+"
         r"(?P<size>[\d,]+)\s+(?P<date>\d{4}[/\-]\d{2}[/\-]\d{2})\s+(?P<time>\d{2}:\d{2}(?::\d{2})?)\s+(?P<name>\S.*)$"
     )
     RSYNC_LIST_RE7 = re.compile(
         r"^(?P<perms>[-dlwsuxtSTgcos][rwxsStT-]{9}[.+]?)\s+(?P<owner>\S+)\s+(?P<group>\S+)\s+"
         r"(?P<size>[\d,]+)\s+(?P<date>\d{4}[/\-]\d{2}[/\-]\d{2})\s+(?P<time>\d{2}:\d{2}(?::\d{2})?)\s+(?P<name>\S.*)$"
     )
     ```
  2. 规范化输出日期为 ISO-8601：
     ```python
     norm_date = m.group("date").replace("/", "-")
     items.append({"name": name, "size": size, "last_modified": f"{norm_date} {m.group('time')}"})
     ```
  3. 单测同时断言：单空格大文件行、ACL `+` 标记行、`2026/12/11` 规范化为 `2026-12-11` 且与 `2026-12-10` 正确按新到旧排序。

---

### R-04（P1）：分流规则目标与实际编译 `outbounds` 脱节（`mirage-rs` 流量泄漏风险）

- **问题位置**：`config/includes.chroot/usr/local/lib/appliance-web/gw_splitrules.py:252-291, 415-460`
- **实测证据**：
  - 在 `mirage-rs` profile 含 `vless-1`（`mirage-rs` 不支持）+ `ut-off`（`enabled: False`）时：
    - 当前 `_node_tags()` 返回 `{'auto', 'proxy', 'ut-off', 'vless-1'}`；
    - 实际 `compile_to_mirage()` 生成的 `outbounds` 仅有 `['direct', 'block']`；
    - 指向 `proxy` / `vless-1` 的分流规则被静默编译成 `outbound: 'direct'`，用户以为走代理实则全走直连。
- **修复指导**：
  1. 在 `gw_splitrules.py` 新增与 `sb_compile` 同源的辅助函数 `_effective_targets(profile) -> tuple[set, list, set]`，返回 `(valid_tags, groups_list, routable_node_tags)`：
     - 根据 `eng = str(profile.get("engine") or "sing-box")` 选择协议白名单：`sb_compile.MIRAGE_SUPPORTED_NODE_TYPES`（`mirage-rs`）或 `sb_compile.SINGBOX_SUPPORTED_NODE_TYPES`（`sing-box` / `sing-box-ebpf`）；
     - `compat_nodes` 仅收录 `enabled is not False` 且 `type in allowed_types` 且 `type != "shadowtls"` 的节点；
     - 调用 `sb_compile._resolve_all_urltest_groups(profile.get("urltest_groups") or [], compat_nodes, fallback_first=["direct"] if eng != "mirage-rs" else [])` 计算真实会被编译进配置的 `active_ut_tags`（自动跳过 `enabled: False` 和 0 成员组）；
     - `selector_tag` 仅在 `eng != "mirage-rs" or bool(compat_nodes)` 时加入有效目标与 `groups_list`（镜像 `compile_to_mirage` 逻辑；且对 `sing-box` 也可考虑无节点时仍标记或仅在 `bool(compat_nodes)` 时展示，避免空转）。
  2. `_node_tags(profile)`、`_profile_groups(profile)` 与 `get_split_overview()` 的 `node["routable"]` 全部统一调用 `_effective_targets(profile)`。
  3. 对 `expand_split_rules(profile)` 同样基于 `_effective_targets(profile)` 校验，确保绝不向 `sb_compile` 输送已失效或引擎不支持的目标。

---

### R-05（P2）：分流规则 UI 5 处边界交互修复

- **问题位置**：`config/includes.chroot/usr/local/share/appliance-web/app.js:161-166, 7449-7470, 7505-7685`
- **修复指导**：
  1. **`refreshSplitNewTargetSelect(preferredTarget)`**：接受可选参数 `preferredTarget`，`const cur = preferredTarget !== undefined ? preferredTarget : nt.value;`；在 `startSplitEdit(rule)` 中直接调用 `refreshSplitNewTargetSelect(rule.target || "")`，不再在外部对不存在的 option 硬赋 `nt.value`，彻底解决从有效规则切编辑失联规则时下拉变空白的问题。
  2. **语言切换保持编辑态按钮**：在 `app.js:162-166` 的语言切换分支补调用 `updateSplitFormButtons();`。
  3. **列表项失败回滚与失联拦截**：
     - 自定义规则行 `en` 复选框：`change` 回调改为 `async`，若 `rule.target_missing && en.checked` 直接 `en.checked = false; showToast("warn", t("split_target_required")); return;`；否则 `const ok = await splitPost(...); if (!ok) en.checked = !en.checked;`（且清理 `rule` 中的 `target_missing` 键再 POST）。
     - 自定义规则行 `sel` 下拉框：`onChange` 改为 `async (v) => { if (!v) { showToast("warn", t("split_target_required")); sel.value = rule.target_missing ? "" : rule.target; return; } const ok = await splitPost(...); if (!ok) sel.value = rule.target_missing ? "" : rule.target; }`。
     - 预设卡片 `sel` 下拉框同理：选回 `""` 或 `splitPost` 失败时复位 `sel.value`。
  4. **预设卡片失联警示**：在 `renderSplitPresetGrid()` 中，若 `existing && existing.target_missing`，将头部徽章改为告警样式 `⚠ ${t("split_target_missing")}`（替代绿色的 `Active`），避免误导。
  5. **编辑多类型规则防数据丢失**：在 `startSplitEdit(rule)` 检测若 `rule.match` 含多于 1 个非空类型，在 `submitSplitRule()` 合并保留原有其他 match 键（`const match = Object.assign({}, origMatch); match[type] = values;`），而非直接新建空 `{}` 抹掉。

---

### R-06（P2）：`appliance-web` TLS 工作线程异常信号量保护与 503 明文防护

- **问题位置**：`config/includes.chroot/usr/local/sbin/appliance-web:188-226`
- **修复指导**：
  1. 将 `process_request_thread()` 整个主体放入单一 `try ... finally: self._conn_sem.release()`：
     ```python
     def process_request_thread(self, request, client_address):
         try:
             if self._ssl_context is not None:
                 try:
                     request = self._ssl_context.wrap_socket(request, server_side=True)
                 except (ssl.SSLError, OSError, ValueError):
                     try:
                         self.shutdown_request(request)
                     except OSError:
                         pass
                     return
             super().process_request_thread(request, client_address)
         finally:
             self._conn_sem.release()
     ```
  2. 在 `process_request()` 信号量获取失败时，仅在 `self._ssl_context is None` 时发送明文 HTTP 503；TLS 端口直接 `self.shutdown_request(request)` 关闭，避免向 TLS 客户端发原始明文。

---

### R-07（P2）：补齐验收级行为回归测试

- **问题位置**：`tests/test_v4_appliance.py`
- **修复指导**：补充以下 4 项实质行为测试：
  1. **TLS 非阻塞真实 socket 测试**：用 `ensure_self_signed_tls_cert` 生成临时自签证书，在随机本地端口启动 `ReusableThreadingHTTPServer(("127.0.0.1", 0), handler, ssl_context=ctx)`（将 `REQUEST_SOCKET_TIMEOUT` mock 为 `0.6s`）：
     - 打开第 1 条裸 TCP 连接 `s1` 且**不发送任何字节**；
     - 立即打开第 2 条 TLS 连接完成 `GET /api/auth/state`（或任意 200 路由），断言在 `< 1.0s` 内拿到 HTTP 200；
     - 等待 `s1` 超时后断言 `_conn_sem._value == MAX_CONCURRENT_CONNS`（无信号量泄漏），并在 `finally` 调用 `server.shutdown(); server.server_close()`。
  2. **`mirage-rs` 分流规则排序 + 目标过滤测试**：
     - `compile_gateway_profile(prof, engine="mirage-rs")` 同时存在 `adblock`、`ai`、手工精准规则与 `geosite:cn` 时，断言 `doc["routing"]["rules"]` 顺序为：`ip_is_private < adblock < 手工精准 < ai < geosite:cn`；
     - `mirage-rs` profile 含不支持的 `vless` 节点和禁用 `urltest` 组时，断言 `_node_tags()` 不包含 `vless` / 禁用组 / 无节点时的 `proxy`。
  3. **rsync 边界实测桩**：
     - `_parse_rsync_list` 覆盖单空格行（`-rw-r--r-- 12,345,678,901 2026/12/11 08:00:00 ...`）、ACL `+` 标记、`2026/12/11` 规范化为 `2026-12-11`；
     - `restore_remote_backup` 模拟 `rsync --max-size` 静默跳过（返回 `rc=0` 且不写入目标文件），断言抛出 `ValueError`（包含 `exceed` / `empty` 提示），而非把 0 字节送进 `import_state_bytes`。
  4. **扩展 `test_cross_module_symbol_references`**：
     - 除 `LIB_DIR.glob("*.py")` 外，同时纳入 `SBIN_DIR` 下全部带 `python3` shebang 的脚本；
     - 解析 `import mod as alias` 与 `from mod import sym`（校验导入符号真实存在且属性引用有效）。

---

### R-08（P2）：分流规则插槽保护手工精准路由规则

- **问题位置**：`config/includes.chroot/usr/local/lib/appliance-web/gw_profile.py:80-95`
- **修复指导**：
  - 将 `profile["route"]["rules"]` 分为三段：
    1. `front`：`ip_is_private` / `protocol == "dns"` / `kind in ("sniff", "hijack-dns")`；
    2. `manual_specific`：手工精准规则（不含 `geosite`、`geoip`、`rule_set`）；
    3. `manual_catchall`：含 `geosite`、`geoip` 或 `rule_set` 的宽泛兜底规则。
  - 合并顺序定为：`front + splits_block + manual_specific + splits_route + manual_catchall`。
  - 这样既满足“广告拦截优先、分流规则在 `geosite:cn`/`geoip:cn`/`rule_set` 之前”，又不覆盖用户手工添加的精准域名/IP 特例规则。

---

### R-09（P3）：WireGuard `wg-quick` 导入边界清理

- **问题位置**：`config/includes.chroot/usr/local/share/appliance-web/app.js:1855-1867, 1998`
- **修复指导**：
  1. 新增 2 行局部拼接函数 `const appendCsv = (prev, v) => { const c = v.replace(/^,+\s*|,\s*$/g, ""); if (!c) return prev || ""; return prev ? `${prev.replace(/,\s*$/, "")}, ${c}` : c; };`，用于 `address` / `dns` / `allowedips`。
  2. 修正英文摘要分隔符：`L(\`，共 ${parsed.peers.length} 个 Peer。\`, \`, ${parsed.peers.length} peer(s).\`)`。

---

### R-10（P3）：DKMS 钩子通配符收窄与 `verify-release.sh` gate 3b 补全

- **问题位置**：
  - `config/hooks/live/0200-dkms-initramfs.hook.chroot:25-29, 100`
  - `tools/verify-release.sh:58-67`
- **修复指导**：
  1. DKMS 钩子：
     - 将 `"/boot/initrd.img-${kver}"*` 改为显式 `"/boot/initrd.img-${kver}" "/boot/initrd.img-${kver}.bak"`；
     - 末尾 `update-initramfs -u -k all` 改为：
       ```bash
       for kver in "${KDIRS[@]}"; do
           update-initramfs -u -k "${kver}"
       done
       ```
  2. `verify-release.sh` gate 3b：
     - 搜索目录补全为 `auto config/hooks config/includes.chroot/usr/local/sbin config/includes.chroot/etc/initramfs-tools tools`；
     - 额外断言 `config/includes.chroot/usr/local/sbin` 下**所有常规文件**均同时具备 `+x` 权限和 `#!` shebang（防止丢失可执行位逃逸 gate 3 / 3b / 4 / 5c）。

---

### R-11（P3）：工程与仓库 Hygiene

1. **`.gitignore` 检查**：当前工作区 `.gitignore` 末尾多了一行 `/docs/designs/`，导致 `docs/designs/AUDIT-REMEDIATION-2026-12-11.md` 及本文件 `AUDIT-FOLLOWUP-2026-12-12.md` 均被 git 忽略。若非刻意本地私有化，请移除 `.gitignore` 中的 `/docs/designs/`（或仅忽略临时草稿文件），使设计/审计文档受版本控制。
2. **`/etc/appliance/rsync-ssh` 目录预建**：当前已纳入 `persist.manifest`，但镜像中默认不存在该目录。建议在 `remote_backup_mgr.save_remote_backup_config()`（当 `provider == "rsync"` 时）尝试 `Path("/etc/appliance/rsync-ssh").mkdir(mode=0o700, parents=True, exist_ok=True)`（`OSError` 容错），并在 `i18n.js` 提示中说明权限 `chmod 600`。

---

## 三、 建议执行顺序与收口验收

1. **优先修复 P1（R-01 ~ R-04）**：全部为已实测复现或代码路径铁证的真实功能/数据流缺陷。
2. **修复 P2（R-05 ~ R-08）**：消除分流 UI 边界 bug、补齐 TLS 信号量兜底与真实行为回归测试。
3. **收尾 P3（R-09 ~ R-11）**：细节清理与门禁补全。
4. **验收标准**：
   - `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_v4_appliance` 全绿（含新增 R-07 四组行为测试）；
   - `bash tools/verify-release.sh --pre-build` 全绿；
   - 更新 `docs/designs/CHANGELOG.md` 补充本轮二次审查修复记录；
   - 确认 `.gitignore` 后执行 `sudo lb clean --purge && sudo lb build` + `tools/build-disk-image.sh` + 全量 `tools/verify-release.sh`。
