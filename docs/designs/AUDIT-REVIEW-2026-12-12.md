# 二次修复落地评估与修复指导（2026-12-12）

- **评估对象**：针对 `docs/designs/AUDIT-FOLLOWUP-2026-12-12.md`（R-01 ~ R-11）落地后的全部工作区改动（相对 `HEAD` 共 13 个已跟踪文件 `+1094 / -210` 及 2 份设计审计文档）。
- **评估方法**：逐文件全量 `git diff` 审查、对照 `sb_compile.py` / `gw_proxy.py` 真实契约走查、针对性边界实测脚本复现、前端状态流走查、测试套件与文档宣称项逐一核对。
- **总体结论**：
  - **已扎实落地的项**：R-02（`mkdtemp` 恢复路径、`target_override`、正则收紧主体）、R-03（单空格/ACL 正则与斜杠日期归一）、R-04（`_effective_targets` 与 `sb_compile` 协议/urltest 对齐，实测 shadowtls-only 场景一致）、R-06（`wrap_socket` 移入 `try...finally` + TLS 满载静默断连）、R-09（`appendCsv` + 英文分隔符）、R-10（DKMS 精确清理与逐核循环 + `verify-release.sh` gate 3b/+x 检查）、R-11（`.gitignore` 移除 `/docs/designs/`）。
  - **仍存在的问题**：本轮评估发现 **10 项实质问题（3×P1、5×P2、2×P3，编号 V-01 ~ V-10）**，其中包含 **2 项本轮修复新引入的 P1 回归**（V-01 误报校验警告、V-02 编辑单类型规则无法更换匹配类型）及 **1 项 R-01 未闭环的 P1 遗漏**（V-03 运行中路径仍无谓重写 `profile.json`），以及文档宣称已补齐但实际未入库的 R-07.3 rsync 边界测试（V-08）。建议完成 **V-01 ~ V-08** 修复后再重建固件。

---

## 一、 问题总览

| 编号 | 级别 | 关联项 | 涉及文件 | 摘要 |
| :--- | :--- | :--- | :--- | :--- |
| **V-01** | **P1（新回归，实测复现）** | R-01 / 全局补丁 | `gw_splitrules.py` | 误判 `check_proxy_config()` 成功返回值契约，引擎停机且二进制已安装时**每次合法保存都弹 8s 误报 warning** |
| **V-02** | **P1（新回归）** | R-05.5 | `app.js` | `submitSplitRule` 无条件保留 `k !== type` 的旧匹配器，导致**单类型规则永远无法在 UI 中切换匹配类型** |
| **V-03** | **P1（未闭环，实测复现）** | R-01 | `gw_splitrules.py` | `apply_split_action` 运行中分支仍调用 `apply_gateway_profile()`，**每次改分流规则仍重写 `profile.json`**，与文档宣称不符 |
| **V-04** | **P2（实测复现）** | R-05.3 | `app.js`、`gw_splitrules.py` | 已启用的失联自定义规则**无法通过复选框取消勾选禁用**（后端 400 弹回），与预设行为割裂 |
| **V-05** | **P2** | R-05 | `app.js` | 分流 UI 3 处状态同步残余：失联预设下拉回滚变空白、删除正在编辑的规则未退出编辑态、编辑失联规则切语言丢节点名 |
| **V-06** | **P2（实测复现）** | R-08 / F-15.3 | `gw_splitrules.py`、`gw_profile.py` | 编辑自定义规则会将其移至末尾改变优先级；`compile_gateway_profile` 漏判 `protocol: ["dns"]` 与 `action: "hijack-dns"/"sniff"` |
| **V-07** | **P2（实测复现）** | R-02 / R-11 | `remote_backup_mgr.py` | `SAFE_FILENAME_RE` 放行 `"."` / `".."` / `"-rf"`；`save_remote_backup_config` 硬编码 `/etc/appliance/rsync-ssh` 不可测试且污染宿主机；下载后缺少纵深大小复核 |
| **V-08** | **P2（验收缺口）** | R-07.3 | `tests/test_v4_appliance.py`、文档 | 文档宣称已补齐的 rsync 单空格/斜杠日期/`--max-size` 静音跳过/`target_override`/`..` 拒绝单测**并未写入测试文件** |
| **V-09** | **P3** | R-07 | `tests/test_v4_appliance.py` | `test_tls_handshake_does_not_block_accept_loop` 泄漏 `SSLSocket`（`ResourceWarning`）且含无效 mock；`test_apply_split_action_*` 依赖宿主机未安装 `sing-box` |
| **V-10** | **P3** | F-09 / R-01 | `gw_splitrules.py` | `get_split_overview` 将所有 `ValueError` 一概标为 `target_missing`；停机路径 `check_proxy_config` 失败时文案误报为 `recompile failed` |

---

## 一·五、修复状态（2026-12-12 全量执行完毕）

V-01 ~ V-10 **全部已修复并验证**：`93/93` 单测通过（含 6 项新增回归测试）、`tools/verify-release.sh --pre-build` 全部门禁通过、`node --check` 通过、无 `.pyc`/`__pycache__`、文档纯 LF、无 `ResourceWarning`。

| 编号 | 落地方式 |
| :--- | :--- |
| V-01/V-10.2 | `apply_split_action()` 统一单路径：编译+写 config.json → 未安装则提示并返回 → `check_proxy_config()` 成功（返回 `ok=True`）不产生任何 warning，失败抛异常时归因为独立的 `config check failed` 文案（不再误报 `recompile failed`）；新增 `test_split_apply_reports_config_check_failure` |
| V-02 | 新增 `splitEditingOrigType` 状态：`startSplitEdit` 记录载入的匹配类型、`cancelSplitEdit` 清空；`submitSplitRule` 保留其余匹配器时同时排除原类型，单类型规则可正常切换匹配类型 |
| V-03 | 运行中分支不再调用 `apply_gateway_profile()`，两条路径均只 `compile_gateway_profile` + `save_proxy_config`（单测断言 `save_gateway_profile` 零调用），仅 `live` 时额外 `switch_proxy_engine` 热激活；单测同步重写 |
| V-04 | `upsert_split_rule()` 对已存在规则的“仅禁用”操作放行原 target（允许孤儿规则一键关闭；重新启用仍严格校验）；前端复选框阻断孤儿规则启用并提示 |
| V-05 | ① 失联预设下拉回滚改为 `target_missing ? "" : target`（与自定义行一致，不再出现 `selectedIndex=-1` 空白）；② 删除正在编辑的规则成功后若 `splitEditingId === rule.id` 自动 `cancelSplitEdit()`；③ `refreshSplitNewTargetSelect()` 无参调用且处于编辑态时回落 `splitEditingRule.target`，语言切换保留本地化失联标签 |
| V-06 | ① `upsert_split_rule`/`set_preset` 原地替换保留规则顺序（编辑不再改变匹配优先级）；② `compile_gateway_profile` front 判定对齐 `sb_compile`：`protocol` 支持字符串/列表、`kind`/`action` 合并判定，`protocol:["dns"]` 与 `action:"hijack-dns"` 归入 front；新增 `test_dns_and_hijack_rules_stay_in_front_of_reject_splits` 与顺序保留测试 |
| V-07 | ① `SAFE_FILENAME_RE` 首字符收紧为 `[A-Za-z0-9_]`（拒绝 `.`/`..`/`-rf`）；② 新增模块常量 `RSYNC_SSH_DIR`（可 mock，不再硬编码污染宿主机）；③ 恢复下载补回 `size > MAX_STATE_UPLOAD_BYTES` 纵深复核；新增 `test_rsync_list_parse_edges_and_restore_guards` 七段断言 |
| V-08 | R-02/R-03 边界正式入库：单空格+ACL `+`+斜杠日期混合解析与排序、空模块名/`..` 段/`-bad` 模块拒绝、SSH 配置下 `rsync://` 恢复 argv 不含 `-z`/`-e`、`--max-size` 静音跳过报 `empty` 错误、危险文件名拒绝、`RSYNC_SSH_DIR` 0700 创建 |
| V-09 | TLS 测试补 `tls2.close()`（零 `ResourceWarning`）、删除无效 patch；新增 `test_tls_saturated_listener_no_plaintext_503`（满载时 TLS 端口静默断连不发 503）；`test_apply_split_action_*` 显式 mock `gw_binaries`/`check_proxy_config`/`switch_proxy_engine`/`save_gateway_profile`，不再依赖宿主机未装 sing-box |
| V-10 | `get_split_overview()` 仅未知 target 标 `target_missing`，其余校验失败标 `invalid` 并日志告警；新增 `test_split_overview_invalid_vs_target_missing` |

---

## 二、 逐项根因分析与修复指导

### V-01（P1 新回归）：`apply_split_action` 误判 `check_proxy_config()` 返回契约，合法保存恒弹警告

- **位置**：`config/includes.chroot/usr/local/lib/appliance-web/gw_splitrules.py:567-571`
- **根因**：
  查看 `gw_proxy.check_proxy_config()`（`gw_proxy.py:85-94`）的真实实现：
  - 失败时直接 **`raise ValueError(...)`**（从不返回 `{"ok": False}`）；
  - 成功时返回 `{"ok": True, "engine": engine, "message": out or f"{engine} configuration is valid."}`。
  本轮在停机路径新增的代码判断 `if msg and msg not in ("ok", "OK"): result["warnings"].append(f"compiled config check: {msg}")`，由于真实成功文案 `"sing-box configuration is valid."` 不在 `("ok", "OK")` 中，只要二进制已安装，每次保存合法规则都会向用户弹出 8 秒 warning toast。
- **实测复现**：
  `down-path warnings on VALID config: ['compiled config check: sing-box configuration is valid.']`
- **修复指导**：
  1. `gw_splitrules.py` 中直接调用 `gw_proxy.check_proxy_config(bin_eng)`，成功返回不追加 warning（仅在 `not chk.get("ok")` 的防御分支才追加）；
  2. 为 `check_proxy_config()` 单独捕获异常并追加清晰文案 `f"rules saved and compiled, but config check failed: {exc}"`（同时顺带解决 V-10.2）；
  3. 单测按 `check_proxy_config` 真实契约（成功返回 `{"ok": True, "message": "sing-box configuration is valid."}`、失败抛 `ValueError`）覆盖两条分支，断言成功分支 `warnings == []`。

---

### V-02（P1 新回归）：编辑单类型分流规则时无法更换匹配类型

- **位置**：`config/includes.chroot/usr/local/share/appliance-web/app.js:7676-7689, 7715-7726`
- **根因**：
  R-05.5 为了避免编辑多类型规则（如同时含 `domain_suffix` + `ip_cidr`）时丢失未展示的类型，在 `submitSplitRule()` 中保留了 `origMatch` 里所有 `k !== type` 的非空数组。
  当用户编辑一条普通的单类型规则（如 `domain_suffix: ["foo.com"]`）并把 `#splitNewType` 下拉框从 `domain_suffix` 改为 `domain`（想切换为精确域名匹配）后保存：
  - `origMatch["domain_suffix"]` 因 `k !== "domain"` 被保留；
  - `match["domain"]` 同时被写入；
  - 规则静默变成双类型 `{domain_suffix: ["foo.com"], domain: ["foo.com"]}`；下次再点编辑时 `["domain_suffix", "domain", ...].find(...)` 又优先选中 `domain_suffix`，用户**永远无法从 UI 移除旧匹配类型**。
- **修复指导**：
  1. 新增状态变量 `let splitEditingOrigType = "";`，在 `startSplitEdit(rule)` 中赋值为载入表单的 `typeKey`，在 `cancelSplitEdit()` 中清空为 `""`；
  2. 在 `submitSplitRule()` 构造 `match` 时改为仅保留**既不是原编辑类型也不是当前目标类型**的字段：
     ```js
     ["domain_suffix", "domain", "domain_keyword", "ip_cidr"].forEach((k) => {
       if (k !== type && k !== splitEditingOrigType && Array.isArray(origMatch[k]) && origMatch[k].length) {
         match[k] = origMatch[k];
       }
     });
     ```
     - 单类型规则切换类型：`splitEditingOrigType` 被替换，不再残留；
     - 多类型规则仅编辑当前类型值：其余未触及类型完整保留。

---

### V-03（P1 未闭环）：`apply_split_action` 运行中路径仍调用 `apply_gateway_profile()` 重写 `profile.json`

- **位置**：`config/includes.chroot/usr/local/lib/appliance-web/gw_splitrules.py:544-575`
- **根因**：
  R-01 要求无论引擎是否运行都不调用 `save_gateway_profile()`，保持 `profile.json` 原封不动。但 `gw_splitrules.py:547` 在 `if live:` 分支仍直接调用 `gw_profile.apply_gateway_profile(profile, engine=eng, activate=True)`，而 `gw_profile.py:232` 无条件调用 `save_gateway_profile()`。
- **实测复现**：
  `save_gateway_profile calls on live path: 1`
- **修复指导**：
  统一 `apply_split_action()` 中的编译与落盘流程（都在同一个 `gw_common._config_lock()` 内）：
  1. **只执行一次** `comp = gw_profile.compile_gateway_profile(profile, engine=eng)` + `gw_proxy.save_proxy_config(bin_eng, comp["content"])`（绝不调用 `save_gateway_profile()`）；
  2. `result["warnings"] = list(comp.get("warnings") or [])`；
  3. 检查 `bin_installed = bool(gw_binaries.get_binary_info(bin_eng).get("installed"))`：
     - 若已安装：执行 `gw_proxy.check_proxy_config(bin_eng)`；随后若 `live` 为 `True`，调用 `gw_proxy.switch_proxy_engine(eng)` 并置 `result["applied"] = True`；
     - 若未安装：追加未安装提示 warning，不尝试拉起服务；
  4. 更新单测：在 `running=True` 与 `running=False` 双路径均 mock `save_gateway_profile` 并断言调用次数 **均为 0**，同时断言 `save_proxy_config` 各调用 1 次、`switch_proxy_engine` 仅在 `running=True` 时调用 1 次。

---

### V-04（P2）：已启用的失联自定义规则无法通过复选框取消勾选禁用

- **位置**：`config/includes.chroot/usr/local/lib/appliance-web/gw_splitrules.py:343-355`、`app.js:7614-7627`
- **根因**：
  预设规则在 `set_preset(key, target, enabled=False, profile)` 时只置 `existing["enabled"] = False`、不重新校验 `target`，因此失联预设可以被一键关闭；但自定义规则取消勾选时走 `upsert_split_rule()`，该函数无条件调用 `validate_rule()` 强校验 `target` 导致返回 400 `ValueError`，前端随即把复选框弹回勾选态。
- **实测复现**：
  `disabling orphan custom rule failed with: target 'ghost' is not a known node, 'direct' or 'block'`
- **修复指导**：
  在 `gw_splitrules.py` 中允许“关闭已存在的失联规则”（或新增轻量 `toggle` action）：
  - 方案（推荐，最小侵入）：在 `apply_split_action` 新增 `{"action": "toggle", "id": "...", "enabled": bool}`（或 `upsert_split_rule` 检测到 `rule.get("enabled") is False` 且同 `id` 规则已存在且 `target` 未变化时，放行原 `target` 仅更新 `enabled = False`）；若 `enabled` 为 `True` 仍严格校验 `target` 必须有效；
  - 前端复选框（`app.js:7614`）改调该路径，即可实现：失联规则允许取消勾选禁用，禁止勾选启用（提示先换目标节点）。

---

### V-05（P2）：分流 UI 3 处残余状态同步缺陷

- **位置**：`config/includes.chroot/usr/local/share/appliance-web/app.js:165, 7555-7557, 7648-7652, 7668`
- **问题清单**：
  1. **失联预设下拉回滚变空白（`app.js:7555, 7557`）**：应与自定义规则行（`app.js:7631`）保持一致，改为 `sel.value = existing.target_missing ? "" : (existing.target || "")`，避免给 `<select>` 赋不存在的节点名导致 `selectedIndex = -1` 空白框。
  2. **删除正在编辑的规则未退出编辑态（`app.js:7648-7652`）**：删除确认成功（`const okDelPost = await splitPost({ action: "delete", id: rule.id })`）后，若 `okDelPost && splitEditingId === rule.id`，应调用 `cancelSplitEdit()` 复位表单与按钮。
  3. **编辑失联规则时切语言/刷新丢失失联目标名（`app.js:165, 7668`）**：`refreshSplitNewTargetSelect(preferredTarget)` 无参调用时，若当前处于编辑态且 DOM 值为空（`!nt.value && splitEditingRule && splitEditingRule.target`），应优先回落 `splitEditingRule.target`，这样语言切换后仍显示本地化的 `目标节点已失效: <old_tag>` 而非退化为通用占位符。

---

### V-06（P2）：编辑自定义规则改变其顺序 + `compile_gateway_profile` 漏判两类 DNS 规则

- **位置**：`config/includes.chroot/usr/local/lib/appliance-web/gw_splitrules.py:348-349, 393-394`、`gw_profile.py:86-97`
- **实测复现**：
  1. 对 `[c-1, c-2]` 编辑 `c-1` 后顺序变为 `['c-2', 'c-1']`（每次编辑都被 `append` 到末尾，改变规则先后匹配优先级）；
  2. 当 profile 中存在 `{"action": "hijack-dns", "inbound": "dns-in"}` 或 `{"kind": "route", "protocol": ["dns"], "outbound": "direct"}` 时，`compile_gateway_profile` 将它们归入 `specific`，排在了 `splits_block`（reject）之后（`rule[3]: reject`, `rule[4]: hijack-dns`, `rule[5]: protocol: dns`）。
- **修复指导**：
  1. `upsert_split_rule()` 与 `set_preset()` 在目标 `id` 已存在时**原地替换**保留原索引位置，仅新增时才 `append`；
  2. `gw_profile.py:87-92` 的 `front` 判定改为与 `sb_compile.py:428-432` 完全对齐：
     ```python
     kind_or_act = str(r.get("kind") or r.get("action") or "").lower()
     proto = r.get("protocol")
     is_dns_proto = (
         (isinstance(proto, str) and proto.lower() == "dns")
         or (isinstance(proto, list) and any(str(x).lower() == "dns" for x in proto))
     )
     if r.get("ip_is_private") or is_dns_proto or kind_or_act in ("sniff", "hijack-dns"):
         front.append(r)
     ```
  3. 补充单测断言：编辑 `c-1` 后顺序仍为 `['c-1', 'c-2']`；`protocol: ["dns"]` 与 `action: "hijack-dns"` 位于 `splits_block` 之前。

---

### V-07（P2）：`SAFE_FILENAME_RE` 放行 `"."`/`".."`/`"-rf"` + 硬编码 `/etc/appliance/rsync-ssh` 路径

- **位置**：`config/includes.chroot/usr/local/lib/appliance-web/remote_backup_mgr.py:66, 540, 1152-1170`
- **实测复现**：
  - `SAFE_FILENAME_RE.match('.') == True`、`SAFE_FILENAME_RE.match('..') == True`、`SAFE_FILENAME_RE.match('-rf') == True`；
  - `save_remote_backup_config()` 第 540 行硬编码 `Path("/etc/appliance/rsync-ssh").mkdir(...)`，未走可 patch 的模块常量，若测试调用 `save_remote_backup_config({"provider": "rsync", ...})` 会直接写入真实宿主机 `/etc/appliance/rsync-ssh`；
  - `restore_remote_backup()` 删除了读取前的 `size > persistence_mgr.MAX_STATE_UPLOAD_BYTES` 检查。
- **修复指导**：
  1. 收紧 `SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,159}$")`，并在文件名校验辅助函数（或正则负向前瞻 `(?!.*\.\.)`）中拒绝 `".."`；
  2. 定义模块级常量 `RSYNC_SSH_DIR = Path("/etc/appliance/rsync-ssh")`，在 `save_remote_backup_config()` 中改用 `RSYNC_SSH_DIR`（使单测可直接 `mock.patch.object(rbm, "RSYNC_SSH_DIR", ...)` 验证 0700 目录创建且不碰宿主机）；
  3. 在 `restore_remote_backup()` 校验 `tmp.stat().st_size == 0` 之后补回 `if size > persistence_mgr.MAX_STATE_UPLOAD_BYTES: raise ValueError(...)` 纵深防御检查。

---

### V-08（P2 验收缺口）：R-07.3 的 rsync 边界回归测试未落盘到 `tests/test_v4_appliance.py`

- **位置**：`tests/test_v4_appliance.py:2377-2505`、`docs/designs/AUDIT-FOLLOWUP-2026-12-12.md`、`docs/designs/CHANGELOG.md`
- **根因**：
  上轮仅在临时命令行脚本中验证了 R-02/R-03，未将这些断言写入持久化测试套件，导致文档宣称的“新增 rsync 解析边界测试”在 `tests/test_v4_appliance.py` 中实际缺失。
- **修复指导**：
  在 `tests/test_v4_appliance.py` 的 `test_rsync_provider_config_and_validation`（或独立测试方法）中正式补充以下 6 项断言：
  1. `_parse_rsync_list` 单空格大文件（`-rw-r--r-- 12,345,678,901 2026/12/11 08:00:00 ...`）+ ACL 扩展位（`-rw-r--r--+`）+ 斜杠/连字符混合日期正确归一并倒序排序；
  2. `_validate_rsync_target` 拒绝 `user@host::`（空模块名）、`user@host::/../etc`、`rsync://h/mod/../x`、`rsync://h/-bad`；
  3. `restore_remote_backup` 在已保存 SSH 配置下传入 `rsync://...` URL 时，实际 argv **不含 `-e` 且不含 `-z`**（`target_override` 验证）；
  4. `restore_remote_backup` 模拟 `--max-size` 静音跳过（`rc=0` 且目标文件未生成或 0 字节）→ 抛出明确 `ValueError`；
  5. `restore_remote_backup("..")` / `"."` / `"-rf"` 被 `ValueError` 拒绝；
  6. `save_remote_backup_config({"provider": "rsync", ...})`（mock `REMOTE_BACKUP_CONF` 与 `RSYNC_SSH_DIR`）创建 `0700` 目录。

---

### V-09（P3）：新单测存在 `ResourceWarning`、无效 mock 与宿主机环境依赖

- **位置**：`tests/test_v4_appliance.py:4385-4425, 4450-4490`
- **问题清单**：
  1. `test_tls_handshake_does_not_block_accept_loop` 未在 `finally` 中关闭 `tls2`（每次运行输出 `ResourceWarning: unclosed <ssl.SSLSocket ...>`）；且 `mock.patch.object(mod, "MAX_CONCURRENT_CONNS", mod.MAX_CONCURRENT_CONNS)` 是无意义空补丁；同时未覆盖 R-06（并发满载时 TLS 端口不吐出明文 `HTTP/1.1 503` 且关闭后信号量归还）；
  2. `test_apply_split_action_compiles_even_when_engine_down` 未 mock `gw_binaries.get_binary_info` 和 `gw_proxy.check_proxy_config`，仅因当前开发机未装 `/usr/local/bin/sing-box` 才碰巧通过，在装有 `sing-box` 的宿主机上会误触真实二进制。
- **修复指导**：
  1. 在 `test_tls_handshake_does_not_block_accept_loop` 的 `finally` 中关闭 `tls2`/`s2`，删除无效 patch，并补测 `MAX_CONCURRENT_CONNS=1` 时第二连接在 TLS 端口收到 EOF 而非 `HTTP/1.1 503`；
  2. 在 `test_apply_split_action_compiles_even_when_engine_down` 中显式 mock `gw_binaries.get_binary_info`、`gw_proxy.check_proxy_config`、`gw_profile.save_gateway_profile`、`gw_proxy.switch_proxy_engine`。

---

### V-10（P3）：`get_split_overview` 异常归因过宽 + 停机校验报错文案不准确

- **位置**：`config/includes.chroot/usr/local/lib/appliance-web/gw_splitrules.py:473-490, 565-575`
- **细节与修复指导**：
  1. `get_split_overview()` 的 `except ValueError:` 目前把所有非法规则都标成 `"target_missing": True`。改为先判断 `tgt = str(r.get("target") or "").strip()`，仅当 `tgt not in valid_tags` 时设 `"target_missing": True`，其余损坏（如 `match` 损坏）可记 `"invalid": True` 并日志告警；
  2. 停机路径中将 `compile_gateway_profile` / `save_proxy_config` 与 `check_proxy_config` 的异常提示区分开（见 V-01）。

---

## 三、 建议修复顺序与验收门槛

1. **第一批（P1，立即修复）**：V-01 → V-03 → V-02
2. **第二批（P2，重建镜像前完成）**：V-04 → V-05 → V-06 → V-07 → V-08
3. **第三批（P3，顺带清理）**：V-09 → V-10
4. **验收门槛**：
   - `PYTHONDONTWRITEBYTECODE=1 python3 -W default -m unittest tests.test_v4_appliance` **全部通过且零 `ResourceWarning`**；
   - `bash tools/verify-release.sh --pre-build` **全部门禁通过**；
   - `node --check` 全部 JS 通过；`config/includes.chroot/` 内零 `.pyc`/`__pycache__`；
   - `docs/designs/CHANGELOG.md` 与本文档补充修复状态记录，文档保持纯 LF；
   - 本次若准备重建固件，因 `0200-dkms-initramfs.hook.chroot` 有变更，仍须执行 `sudo lb clean --purge && sudo lb build`。
