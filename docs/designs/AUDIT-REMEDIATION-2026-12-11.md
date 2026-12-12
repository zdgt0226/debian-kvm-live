# 近期提交与功能实现审计及修复方案（`627c831` → `17d23a7` → `a89a4fb`）

- **审计基准**：`HEAD = a89a4fb`（`v4.7.6`）
- **审计范围**：近三次提交覆盖的全部新功能与架构改造
  1. `627c831`：版本单一数据源、`appliance-hydrate` fail-closed、TLS 8443、`_DeadlineSocketIO`、前端 P0/P1（`confirmAction`/`Pollers`）、`verify-release.sh`
  2. `17d23a7`：WireGuard `wg-quick` 配置导入、远程备份 `rsync` 后端、`gateway_mgr` 拆分为 8 模块、DKMS 双内核防御钩子
  3. `a89a4fb`：日志封装 `applog`、静默异常清理、`singbox_codec`/`wg_fw_mgr`/`persistence_mgr`/`appliance-web` 拆分、pyflakes 静态门禁、分流规则（`gw_splitrules` + UI）
- **审计方法**：全仓 AST 符号/引用校验、真实二进制输出比对（`rsync 3.2.7`）、锁协议与状态机走查、HTTP/TLS 并发链路审计、前后端交互走查。
- **总体结论**：静态语法与 77 项现有单测全绿，但**存在 1 项开机即瘫痪的 P0 阻断缺陷、8 项 P1 高危功能/安全缺陷、6 项 P2 中危缺陷与 3 项 P3 加固项**。**当前 HEAD 严禁直接构建发布固件**，须先完成至少 P0 + P1 修复。

> **修复状态（2026-12-12 更新）**：F-01 ~ F-18 **全部修复完成**（批次 A + 批次 B）。
> 验证结果：`PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_v4_appliance` → **84/84 OK**（新增 7 项回归测试：rsync 5 列/7 列解析与真实文件名推送、`rsync://` URL 恢复与 `--max-size`、引擎解析优先级、分流规则插入顺序、代理组/失联节点可视化、引擎停机不编译、WG 多行字段合并、shebang/TLS 布线、跨模块符号 AST 校验）；
> `bash tools/verify-release.sh --pre-build` → **ALL RELEASE GATES PASSED**（含新增 gate 3b shebang 门禁、`tools/*.py` 纳入 pyflakes）。
> 详细变更见 `docs/designs/CHANGELOG.md` 2026-12-12 条目。固件重建（`lb clean --purge && lb build`）待用户确认后执行。

---

## 一、 缺陷总览（按优先级）

| 编号 | 级别 | 所属模块 | 一句话摘要 |
| :--- | :--- | :--- | :--- |
| **F-01** | **P0 阻断** | `sbin/appliance-web` / `verify-release.sh` | `appliance-web` 丢失首行 `#!/usr/bin/env python3` shebang，systemd 启动 100% 崩溃循环（`203/EXEC`），且静默逃逸 pyflakes 门禁 |
| **F-02** | **P1 高危** | `remote_backup_mgr.py` (rsync) | `_parse_rsync_list()` 按 7 列解析，真实 Debian `rsync --list-only` 为 5 列且带千分位逗号，列表恒为空 `[]` |
| **F-03** | **P1 高危** | `remote_backup_mgr.py` (rsync) | `push_remote_backup()` 传 `.push-<filename>` 到目录目标，远端落地为隐藏文件 `.push-state.tar.gz`，导致标准恢复失败 |
| **F-04** | **P1 高危** | `remote_backup_mgr.py` (rsync) | `restore_remote_backup()` 在校验 `rsync://` 之前对 `SAFE_FILENAME_RE.match(...).group(0)` 解包，传入 `rsync://` URL 或非法文件名直接 `AttributeError` 500 崩溃 |
| **F-05** | **P1 高危** | `gw_splitrules.py` | 未读取实时运行引擎与 `autostart.json`，`mirage-rs` 运行时编辑分流规则会读错 `sing-box` 节点并强行 `switch_proxy_engine("sing-box")` 杀死 `mirage-rs` |
| **F-06** | **P1 高危** | `gw_splitrules.py` / `gw_profile.py` | 写 `split-rules.json` 未加 `persistence_mgr.config_lock()`（与 `save-config` 并发竞态），且 `activate=True` 在引擎停机/未装二进制时强制拉起或报保存后应用失败 |
| **F-07** | **P1 高危** | `gw_splitrules.py` / `gw_profile.py` | 分流规则追加在 `route.rules` 末尾，位于 `geosite:cn`/`geoip:cn`/`rule_set` 之后，国内广告过滤与 DeepSeek 等规则被提前截胡失效 |
| **F-08** | **P1 高危** | `sbin/appliance-web` (TLS 8443) | `ctx.wrap_socket(tls_httpd.socket)` 包裹监听套接字，TLS 握手阻塞在单一 accept 线程且无超时，单个慢连接即可永久冻结 8443 HTTPS 服务 |
| **F-09** | **P1 高危** | `gw_splitrules.py` + `app.js` | 分流目标不支持代理组（`urltest_groups` / `selector`），却放行禁用/underlay 节点；订阅刷新删节点后对应分流规则从 UI 静默消失且无法删除 |
| **F-10** | **P2 中危** | `app.js` (分流规则 UI) | 已启用预设无法切换目标节点（改下拉不触发、点按钮反而停用）；无节点时启用 AI/流媒体预设默认选中 `direct`；提交失败仍清空已填表单 |
| **F-11** | **P2 中危** | `remote_backup_mgr.py` / `persist.manifest` | rsync SSH 恢复缺少 `--max-size` 防 tmpfs OOM、缺 `ConnectTimeout`；`/root/.ssh/known_hosts` 与客户端私钥未纳入 Tier 1 持久化，重启即失效 |
| **F-12** | **P2 中危** | `app.js` (WG 配置导入) | `applyWgConfImport()` 计算了 `parsed.errors` 却从未拼进提示文本，且 `/api/wg/derive` 报错会被后续 `showAlert` 立即覆盖 |
| **F-13** | **P2 中危** | `app.js` (WG 配置解析) | `parseWgQuickConf()` 遇到多行 `Address`/`DNS`/`AllowedIPs` 时后者覆盖前者而非逗号合并；私钥推导成功后仍显示“公钥推导中…” |
| **F-14** | **P2 中危** | `0200-dkms-initramfs.hook.chroot` | 清理无 headers 的旧 `/lib/modules/<kver>` 时未同步删除 `/boot/{vmlinuz,initrd.img}-<kver>`，后续 `update-initramfs -u -k all` 会产生断链内核 |
| **F-15** | **P2 中危** | `gw_splitrules.py` / `app.js` | `apply_split_action` 重复调用 `compile_gateway_profile` 且无谓重写 `profile.json`；切换中英文时分流规则动态 DOM 不刷新；自定义规则无法查看/编辑域名 |
| **F-16** | **P3 加固** | `tools/verify-release.sh` | 缺可执行脚本 shebang 门禁；gate 5c 未纳入 `tools/*.py`；可加跨模块 `mod.attr` 静态存在性检查 |
| **F-17** | **P3 加固** | `sbin/appliance-web` (TLS) | `finally:` 仅调用 `httpd.server_close()`，遗漏 `tls_httpd.server_close()` |
| **F-18** | **P3 加固** | `remote_backup_mgr.py` (rsync) | `SAFE_RSYNC_DAEMON_RE` 允许空模块名 `rsync://host/`；并发推送共用固定临时名 `.push-<filename>`；测试未覆盖 `restore_remote_backup` 与真实 5 列输出 |

---

## 二、 详细分析与修复方案

### F-01（P0 阻断）：`appliance-web` 丢失 shebang，服务无法启动

- **位置**：`config/includes.chroot/usr/local/sbin/appliance-web:1`、`config/includes.chroot/etc/systemd/system/appliance-web.service:8`、`tools/verify-release.sh:92`
- **根因**：`a89a4fb` 使用 AST 脚本重写 `appliance-web` 时，仅输出 `tree.body` 节点，丢弃了文件首行 `#!/usr/bin/env python3`。
- **后果**：
  1. `appliance-web.service` 以 `ExecStart=/usr/local/sbin/appliance-web ...` 直接 `execve`，内核无 `#!` 解释器直接返回 `ENOEXEC`（systemd `status=203/EXEC`），Web 面板与 UDP 发现永久崩溃循环。
  2. `verify-release.sh` gate 5c 通过 `head -n 1 "$f" | grep -q "python3"` 发现 Python 脚本，导致 `appliance-web` 静默跳过 pyflakes 检查。
- **修复方案**：
  1. 在 `config/includes.chroot/usr/local/sbin/appliance-web` 第 1 行恢复 `#!/usr/bin/env python3`。
  2. 在 `tools/verify-release.sh` 新增门禁（如 gate 3b）：扫描 `usr/local/sbin`、`config/hooks/live`、`etc/initramfs-tools/{hooks,scripts}`、`tools/` 下所有可执行常规文件，强制校验首行匹配 `^#!/`（ELF 二进制除外）。

---

### F-02（P1 高危）：rsync 列表解析按 7 列解析，真实输出为 5 列 + 千分位逗号

- **位置**：`config/includes.chroot/usr/local/lib/appliance-web/remote_backup_mgr.py:167-186`、`tests/test_v4_appliance.py:2376,2414`
- **实测证据**：在 Debian 宿主机实测 `rsync 3.2.7 --list-only` 输出：
  ```text
  -rwxr-xr-x        100,884 2026/12/11 19:09:18 appliance-web
  ```
  共 **5 列**（`perms size date time name`），且大于 999 字节时带 `,` 分隔符。当前代码 `parts = line.split(None, 6); if len(parts) < 7: continue` 会丢弃全部真实条目。
- **修复方案**：
  1. 在 `_rsync_cmd` 或列表调用中传入 `--no-h`（禁用人类可读格式），同时在 `_parse_rsync_list()` 中兼容 5 列标准输出（并兼容 7 列回退）：
     - 跳过以 `d` 开头的目录行；
     - 用正则 `r"^[-\w@.+]{10}\s+([\d,]+)\s+(\d{4}/\d{2}/\d{2})\s+(\d{2}:\d{2}:\d{2})\s+(.+)$"` 匹配 5 列，去掉 `,` 转 `int`；
     - 仅保留匹配 `SAFE_FILENAME_RE` 且不以 `.` 开头的 `*.tar.gz`（排除隐藏临时文件）。
  2. 回归测试 `test_remote_backup_rsync_provider` 改用真实 `rsync 3.2.7` 5 列带逗号输出（如 `-rw-r--r--        12,345 2026/12/11 08:00:00 state-host-20260101.tar.gz`）。

---

### F-03（P1 高危）：rsync 推送将 `.push-<filename>` 写入远端目录

- **位置**：`config/includes.chroot/usr/local/lib/appliance-web/remote_backup_mgr.py:994-1015`
- **根因**：本地暂存路径为 `.push-<filename>`，而 rsync 目标传的是目录 `remote_dir`（以 `/` 结尾），rsync 会在远端创建 `remote_dir/.push-<filename>`，但返回的 `remote_ref` 却是 `remote_dir + filename`，后续恢复请求 `filename` 必然 404/不存在。
- **修复方案**：
  1. 使用 `tempfile.TemporaryDirectory(prefix="push-", dir=work)` 创建隔离临时目录，内部以**真实文件名** `filename` / `filename + ".sha256"` 暂存（同时消除 F-18 并发命名冲突），或者显式指定远端目标路径 `remote_dir + filename`（推荐两者结合）。
  2. 在 `test_remote_backup_rsync_provider` 中显式断言 `push_calls[0][-2]` 的 basename 或 `push_calls[0][-1]` 精确落盘为 `filename`（而非 `.push-*`）。

---

### F-04（P1 高危）：rsync 恢复传入 `rsync://` URL 或非法文件名触发 500 崩溃

- **位置**：`config/includes.chroot/usr/local/lib/appliance-web/remote_backup_mgr.py:1089-1097`
- **根因**：第 1091 行先执行 `SAFE_FILENAME_RE.match((target_name or "state.tar.gz")).group(0)`，当 `target_name` 为 `rsync://host/mod/state.tar.gz`（含 `:`、`/`）或非法字符时 `.match()` 返回 `None`，`.group(0)` 立即抛出 `AttributeError`。
- **修复方案**：
  1. 先校验并构造 `url`（`rsync://` 走 `_validate_rsync_target`，否则校验 `SAFE_FILENAME_RE`），再用 `tempfile.NamedTemporaryFile(dir=work, prefix=".restore-", suffix=".tar.gz", delete=False)` 生成本地临时文件（完全不依赖用户输入拼本地文件名）。
  2. 补充 `restore_remote_backup` 单测：覆盖普通文件名、完整 `rsync://` URL、非法文件名（断言 `ValueError`）、超限体积拒绝。

---

### F-05（P1 高危）：分流规则忽略运行中引擎，在 `mirage-rs` 下会杀死并切换引擎

- **位置**：`config/includes.chroot/usr/local/lib/appliance-web/gw_splitrules.py:376-384, 424-431`
- **根因**：`get_split_overview()` 与 `apply_split_action()` 仅调用 `gw_profile.load_gateway_profile("sing-box").get("engine", "sing-box")`，忽略了 `metrics_logs_mgr.read_proxy_status()` 和 `persistence_mgr.load_autostart()`。
- **后果**：当 `mirage-rs` 处于活动状态时，分流页展示的是 `sing-box` 节点；点击任意分流开关会触发 `apply_gateway_profile(..., engine="sing-box", activate=True)` → `switch_proxy_engine("sing-box")`，直接停掉 `mirage-rs` 并改写 `autostart.json`。
- **修复方案**：
  1. 在 `gw_profile.py` 抽取公共函数 `resolve_active_engine(requested: str = "") -> str`（复用 `get_gateway_profile_overview` 的优先级：显式参数 → 运行中 `active_engine` → `autostart.proxy_engine` → profile 默认值）。
  2. `gw_splitrules.get_split_overview()` 与 `apply_split_action()` 统一调用 `gw_profile.resolve_active_engine(engine)`；前端 `loadSplitRules()` / `splitPost()` 也可透传当前引擎。

---

### F-06（P1 高危）：分流规则缺少 `config_lock()` 且无条件 `activate=True`

- **位置**：`config/includes.chroot/usr/local/lib/appliance-web/gw_splitrules.py:263-336, 439-449`
- **根因**：
  1. 写 `/etc/appliance/proxy/split-rules.json` 未加 `gw_common._config_lock()`（即 `persistence_mgr.config_lock()`），违反协作规范 §3.1 锁协议，与并发请求及 `save-config` 打包存在读-改-写竞态。
  2. `apply_split_action(..., activate=True)` 无条件触发 `apply_gateway_profile(..., activate=True)`：若引擎当前未运行或尚未安装二进制，要么意外启动代理服务、要么因缺二进制报错。
- **修复方案**：
  1. 将 `upsert_split_rule`、`delete_split_rule`、`set_preset`、`replace_all_rules` 的读-改-写包裹在 `with gw_common._config_lock():` 中。
  2. `apply_split_action` 中先查 `st = metrics_logs_mgr.read_proxy_status()`：仅当 `activate and st.get("running") and st.get("active_engine") == eng` 时才重启/重载活动引擎；若引擎未运行，则仅编译落盘配置文件（二进制存在时执行 `check_proxy_config`），返回 `applied: False, saved: True, engine_running: False`（不报错，UI 温和提示“规则已保存，将在启动引擎后生效”）。

---

### F-07（P1 高危）：分流规则顺序错误，位于 `geosite:cn`/`geoip:cn` 之后导致规则被截胡

- **位置**：`config/includes.chroot/usr/local/lib/appliance-web/gw_profile.py:74-80`
- **根因**：`norm.setdefault("route", {}).setdefault("rules", []).extend(extra)` 将分流规则追加到 `route.rules` 末尾。由于路由为首条命中生效，位于其前的 `geosite:cn -> direct`（Mirage-rs 默认自带）或 `rule_set: geosite-cn -> direct`（sing-box 常见配置）会提前命中 `umeng.com`/`cnzz.com`/`jpush.cn`/`deepseek.com` 等域名，使广告拦截与 AI 专用节点失效。
- **修复方案**：
  1. 插入位置应紧跟在 `ip_is_private`（局域网直连）及 `protocol: dns`/`hijack-dns`/`sniff` 规则之后、在任何 `geosite`/`geoip`/`rule_set`/兜底规则之前。
  2. 展开 `extra` 时对分流规则做确定性排序：`block`（广告拦截）优先于指定节点/直连规则，保持同类规则的用户顺序。
  3. 增加回归测试：在包含 `geosite:cn -> direct`（mirage-rs）与 `rule_set: geosite-cn -> direct`（sing-box）的 profile 中编译，断言 `adblock` 与 `ai` 规则位于 `geosite-cn` 规则**之前**、`ip_is_private` **之后**。

---

### F-08（P1 高危）：HTTPS 8443 在监听套接字上做同步 TLS 握手，可被单连接冻结

- **位置**：`config/includes.chroot/usr/local/sbin/appliance-web:2308-2312`
- **根因**：`tls_httpd.socket = ctx.wrap_socket(tls_httpd.socket, server_side=True)` 默认 `do_handshake_on_connect=True`。`socketserver.TCPServer.get_request()` 在主 accept 循环内调用 `accept()`，同步执行 TLS 握手且此时尚未调用 `request.settimeout(REQUEST_SOCKET_TIMEOUT)`。
- **后果**：单个建立 TCP 连接但不发 `ClientHello` 的客户端会永久阻塞 `tls_httpd.serve_forever()`，导致全站 HTTPS 8443 拒绝服务。
- **修复方案**：
  1. 在 `ReusableThreadingHTTPServer` 中支持可选参数 `ssl_context=None`（不包裹监听 socket）。
  2. 在 `process_request_thread(self, request, client_address)` 内部（此时已在工作线程且已设置 `REQUEST_SOCKET_TIMEOUT`）执行：
     ```python
     if self._ssl_context is not None:
         try:
             request = self._ssl_context.wrap_socket(request, server_side=True)
         except (ssl.SSLError, OSError):
             self.shutdown_request(request)
             return
     ```
  3. 在 `main()` 的 `finally:` 中补充关闭 `tls_httpd.server_close()`（顺带解决 F-17）。
  4. 增加单测：向 TLS 端口建立空 TCP 连接不发握手字节，验证第二条并发 HTTPS 请求仍能正常响应（不被阻塞）。

---

### F-09（P1 高危）：分流目标不支持代理组、放行无效节点、订阅删节点后规则从 UI 隐身

- **位置**：`config/includes.chroot/usr/local/lib/appliance-web/gw_splitrules.py:250-258, 388-404`
- **根因**：
  1. `_node_tags(profile)` 未包含 `groups.selector_tag`（如 `proxy`）和 `urltest_groups`（如 `auto`、地区自动测速组），而订阅节点在自动更新时极易改名/上下线，绑定代理组才是透明网关的主流用法。
  2. `_node_tags(profile)` 把 `enabled: False` 和 `type == "shadowtls"`（底层传输节点，非可路由出站）也当作合法目标。
  3. `get_split_overview()` 中 `except ValueError: continue` 将目标节点已不存在的规则直接过滤丢弃，导致规则残留在 `split-rules.json` 中却在前端不可见、无法修改也无法删除。
- **修复方案**：
  1. 扩展 `_valid_outbound_targets(profile)` 返回：启用且非 `shadowtls` 的节点 + `groups.selector_tag` + 所有 `urltest_groups[].tag` + `direct`/`block`；`get_split_overview()` 同步返回 `groups: [...]`（前端下拉分组展示：代理组 / 节点 / 特殊动作）。
  2. `get_split_overview()` 不再静默跳过失联目标的规则，而是保留展示并附带 `"target_missing": True` 标记，前端高亮橙色提示“目标节点已失效，请重新选择或删除”。

---

### F-10（P2 中危）：分流规则 UI 交互缺陷（预设改节点、空节点默认直连、失败清表单）

- **位置**：`config/includes.chroot/usr/local/share/appliance-web/app.js:7416-7575`
- **问题清单**：
  1. **已启用预设无法切换目标**：`renderSplitPresetGrid()` 给 `sel` 传的 `onChange` 为 `null`，且按钮在已启用时写死为“停用”，用户改了下拉框后点按钮反而把规则关掉。
  2. **无节点时预设误选 `direct`**：AI/海外流媒体预设的 `default_target` 为 `""`，但 `splitBuildTargetSelect("")` 没有空占位项，浏览器默认选中第一项 `direct`，导致用户一键启用后把 AI 流量导到直连。
  3. **提交失败清空表单**：`splitPost()` 内部吞掉异常不返回状态，`submitSplitRule()` 总是清空 `#splitNewName` 和 `#splitNewValues`，校验报错时用户输入全丢。
- **修复方案**：
  1. 预设卡片已启用时，给 `sel` 绑定 `onChange`（或显示“更新目标”+“停用”双按钮），选择新节点即可直接更新。
  2. 当 `default_target === ""` 且无可用节点/组时，插入 `<option value="" disabled selected>` 占位提示“请先添加节点/代理组”。
  3. `splitPost()` 返回布尔值 `true/false`，`submitSplitRule()` 仅在 `const ok = await splitPost(...)` 为 `true` 时清空表单。

---

### F-11（P2 中危）：rsync 备份防 OOM、SSH 超时与重启持久化缺失

- **位置**：`config/includes.chroot/usr/local/lib/appliance-web/remote_backup_mgr.py:130, 1098`、`config/includes.chroot/etc/appliance/persist.manifest`、`persistence_mgr.py`
- **问题**：
  1. `restore_remote_backup()` 未传 `--max-size`，远端异常大文件会先写满 `/run` tmpfs 后才做 Python 体积检查。
  2. `_rsync_ssh_e_args()` 未传 `-o ConnectTimeout=10`，网络黑洞时挂起到进程超时。
  3. `persist.manifest` 仅持久化 `root/.ssh/authorized_keys`，未持久化 `root/.ssh/known_hosts`（及用户存放私钥的专用路径如 `etc/appliance/rsync-ssh`），导致全内存运行重启后 SSH TOFU 与定时 rsync 备份密钥全部丢失。
- **修复方案**：
  1. 恢复命令加入 `f"--max-size={persistence_mgr.MAX_STATE_UPLOAD_BYTES}"`；`_rsync_ssh_e_args` 加入 `"-o", "ConnectTimeout=10"`。
  2. `persist.manifest` 与 `persistence_mgr.DEFAULT_MANIFEST` 同步加入 `"root/.ssh/known_hosts"` 与 `"etc/appliance/rsync-ssh"`，UI 提示用户将 rsync SSH 私钥放在 `/etc/appliance/rsync-ssh/`（权限 0600）以确保重启持久化。

---

### F-12 & F-13（P2 中危）：WireGuard `wg-quick` 配置导入报错被吞、多行字段覆盖

- **位置**：`config/includes.chroot/usr/local/share/appliance-web/app.js:1849-1865, 1956-1990`
- **问题**：
  1. `applyWgConfImport()` 忘了把 `parsed.errors` 拼接到 `parts`，导致语法错误/非法端口/非法 MTU 仅弹黄色框但不显示原因。
  2. `api("/api/wg/derive")` 失败时写的 `err` 提示会被紧随其后的 `showAlert("wgSaveMsg", ...)` 覆盖掉。
  3. 私钥推导成功后 `applied` 仍残留 `"PrivateKey（公钥推导中…）"`。
  4. `wg-quick` 允许多个 `Address = ...`、`DNS = ...`、`AllowedIPs = ...` 行（常见于 IPv4 + IPv6 双栈配置），当前 `case` 直接覆盖前值。
- **修复方案**：
  1. `parseWgQuickConf()` 对 `address`/`dns`/`allowedips` 采用增量拼接（`prev ? prev + ", " + val : val`）。
  2. `applyWgConfImport()` 收集 `deriveErr`；推导成功将文案改为 `"PrivateKey + PublicKey"`；将 `parsed.errors`（以及 `deriveErr`）显式拼入 `parts`，有任意错误时使用 `"err"` 级别。
  3. `let wgImportedFwmark = ""` 移至首次引用它的事件处理器之前。
  4. 在现有 Node 驱动的 WG 解析单测中补充多行 `Address`/`AllowedIPs` 合并断言。

---

### F-14（P2 中危）：DKMS 钩子删除无 headers 内核模块树但遗留 `/boot/vmlinuz-*`

- **位置**：`config/hooks/live/0200-dkms-initramfs.hook.chroot:19-23, 93`
- **根因**：仅 `rm -rf "/lib/modules/${kver}"`，保留了 `/boot/vmlinuz-${kver}`、`/boot/initrd.img-${kver}` 与 `/var/lib/initramfs-tools/${kver}`。末尾 `update-initramfs -u -k all` 会尝试为已被删空模块树的旧内核重建 initramfs，且 `live-build` 仍会把孤立内核打进 `binary/live/`。
- **修复方案**：在跳过无 headers 内核分支中同步清理：
  ```bash
  rm -rf "${kdir}" "/boot/vmlinuz-${kver}" "/boot/initrd.img-${kver}"* \
         "/boot/config-${kver}" "/boot/System.map-${kver}" \
         "/var/lib/initramfs-tools/${kver}"
  ```
  或将末尾改为仅对有效内核列表循环执行 `for kver in "${KDIRS[@]}"; do update-initramfs -u -k "${kver}"; done`。

---

### F-15（P2 中危）：分流规则重复编译、切换语言未刷新 DOM、自定义规则不可编辑

- **位置**：`gw_splitrules.py:441-447`、`app.js:66-87, 7480-7525`
- **修复方案**：
  1. `apply_split_action()` 直接复用编译结果，避免调用两次 `compile_gateway_profile()`，且不重写未修改的 `profile.json`。
  2. 在 `applyI18n()` 中若 `activeTab === "gateway" && activeSub.gateway === "gw-split"`，调用 `renderSplitPresetGrid()` 与 `renderSplitRulesList()`（并刷新 `#splitNewTarget` 中 Direct/Block 标签）。
  3. 自定义规则行增加「编辑」按钮，点击后将规则回填到底部表单（带原 `id` 覆盖保存），并可查看完整域名/CIDR 列表。

---

### F-16 ~ F-18（P3 加固项）

1. **F-16（`tools/verify-release.sh`）**：
   - 新增 gate 3b：校验 `usr/local/sbin`、`config/hooks/live`、`etc/initramfs-tools`、`tools` 下全部可执行脚本均以 `#!` 开头；
   - gate 5c 的 `PY_TARGETS` 纳入 `tools/*.py`；
   - 新增轻量 AST 校验门禁（或单测）：导入全部 `lib/appliance-web/*.py`，校验所有 `local_mod.attr` 引用均真实存在，杜绝模块拆分回归。
2. **F-17（`sbin/appliance-web:2318`）**：`finally:` 块遍历 `tls_httpd_ref` 调用 `server_close()`。
3. **F-18（`remote_backup_mgr.py:70`）**：`SAFE_RSYNC_DAEMON_RE` 要求至少 1 个非空模块名字符（`r"^rsync://[A-Za-z0-9._-]{1,253}(:\d{1,5})?/[A-Za-z0-9._-]{1,128}(?:/[A-Za-z0-9._/-]{0,300})?$"`）；推送使用 `TemporaryDirectory` 避免并发冲突。

---

## 三、 建议修复批次与验证清单

### 批次 A（发布前必做：P0 + P1）
1. 修复 **F-01**（恢复 `appliance-web` shebang + `verify-release.sh` shebang 门禁）
2. 修复 **F-02 / F-03 / F-04 / F-11 / F-18**（rsync 5 列解析、真实文件名推送、恢复防崩与 `--max-size`、`known_hosts` 持久化）
3. 修复 **F-05 / F-06 / F-07 / F-09**（分流规则活动引擎解析、`config_lock`、条件激活、规则插入优先级、支持代理组与失联节点可视化）
4. 修复 **F-08 / F-17**（TLS 移入工作线程握手防 accept 阻塞 + `server_close()`）

### 批次 B（体验与构建鲁棒性：P2 + P3）
5. 修复 **F-10 / F-15**（分流规则 UI：已启用预设可换节点、无节点占位、失败不清空表单、语言切换重绘、自定义规则编辑）
6. 修复 **F-12 / F-13**（WG 配置导入显示 `parsed.errors` 与推导错误、支持多行 `Address`/`DNS`/`AllowedIPs`）
7. 修复 **F-14 / F-16**（DKMS 钩子同步清理孤立 `/boot/*-<kver>`、`verify-release.sh` 纳入 `tools/*.py` 与跨模块符号检查）

### 验收门槛
- `bash tools/verify-release.sh --pre-build` 全部门禁通过（含新增 shebang 门禁与 `appliance-web` 实打实进入 pyflakes）；
- 新增针对 F-01 ~ F-13 的回归单测（真实 5 列带逗号 rsync 列表、rsync 推送目标文件名断言、rsync `rsync://` URL 恢复、TLS 慢连接不阻塞第二请求、分流规则在 `mirage-rs` 下不切引擎且位于 `geosite:cn` 之前、WG 多行 `Address` 合并）；
- 更新 `docs/designs/CHANGELOG.md`，随后执行 `sudo lb clean --purge && sudo lb build` + `tools/build-disk-image.sh` + 全量 `tools/verify-release.sh` 验证固件制品。
