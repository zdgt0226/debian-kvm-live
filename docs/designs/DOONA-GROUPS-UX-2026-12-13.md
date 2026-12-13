# honk/doona 策略组交互设计吸收方案（透明代理模块）

> 日期：2026-12-13（修订版 v2，同日） · 状态：Phase 1 已落地
> 信息源：`/opt/reference/honk/doc/en/reference/groups.md`（368 行，策略组全语义）、
> `api.md`（组编辑 API 契约）、`README.md`（UI 架构：doona 原生 API / zashboard Clash API）。
> **注意**：honk 仓库不含前端源码——其 Web UI 为独立项目 [doona](https://github.com/Zakkaus/doona)
> 与 [zashboard](https://github.com/Zephyruso/zashboard)。本方案基于 honk 的**策略组语义模型与
> API 契约文档**（比截图更可靠的交互依据）；doona 截图因本环境视觉模型未配置未能解析。
>
> **v2 修订说明**：初版误判了现状——经逐行核对 `app.js`，Phase 1 所列能力大多**已存在**
> （见下文各节「现状」锚点）。本版修正对照表、将已实现项归档、并把真正缺口收敛为
> 空组显式诊断（已落地）与 Phase 2/3 后端项。

---

## 一、honk 策略组设计与我们的现状对照（v2 核实版）

| 维度 | honk（dae 系） | 我们（sing-box/mirage-rs 双引擎）· 现状 |
| --- | --- | --- |
| 组成员资格 | `filter: name()/subtag()/group()` 声明式过滤，订阅刷新后重解析，UUID 防陈旧 | `match_mode`: all/region/keyword/regex/manual ✓；manual 成员冻结 ✓（2026-12-12）；**无 subtag（订阅来源）过滤** |
| 选择策略 | selector / urltest / loadbalance / fallback / score 五种 | selector（`groups.selector_tag`）+ urltest 组 ✓ |
| 组级兜底 | `final`：无合格成员时的目标，启动期校验拒绝未知目标 | ✗ 无；空组编译期跳过 + 首组回退（`fallback_first`） |
| 切换阈值 | `tolerance`（ms） | ✓ **已可编辑**：`gwGrpTol`（默认 50ms，`sb_compile` L259-260/L623-624） |
| 探测周期 | `check_interval`（实际用全局） | ✓ **已可编辑**：`gwGrpInterval`（默认 5m，`_interval_to_seconds`） |
| 探测目标 | `check_url` 每组独立 | ✓ **部分已有**：`gwGrpUrl` 每组测试 URL（用于延迟探测；honk 的 TCP 健康门控语义未实现） |
| 实时成员预览 | filter 重解析 + 诊断 | ✓ **已有**：`updateGwGroupPreview()`（`app.js` ~L5597）实时 chips + 计数 + 嵌套展开数 |
| 组卡片 | doona 组详情（选择/健康/延迟） | ✓ **已有**：`renderGwUrltestGroups()` 卡片（规则标签/当前选择+延迟/全超时态/选用/测速/编辑/删除） |
| 空组诊断 | `empty-subgroup` 一等公民 | ✓ **本次落地**：组卡片与编辑器预览的 `⚠ 空组` 显式警示（2026-12-13） |
| 嵌套组 | 深度 ≤8、环边切除、嵌套贡献单叶 | ✓ 部分：`match_urltest_group_nodes` 的 `allowed_group_tags` + 卡片「自由组合（含 N 组）」显示 |
| 运行时选择 | `PUT /groups/{id}/selection`（tcp/udp/both 钉选） | ✗ 无运行时 API；selector 默认值属配置层 |
| 编辑并发 | `PATCH` 需强 `If-Match` ETag、组级 revision | ✗ 整 profile 草稿 + Diff 预览；无 revision 冲突检测 |
| 空闲/断连 | `idle_timeout` / `interrupt_connections` | ✗ 无（sing-box 无对应原语，见「不吸收」） |

## 二、设计点处置状态（v2）

### 已存在（v1 误判为缺口，现归档）
- **P1 组编辑器三段式 + interval/tolerance**：`modalGwGroup` 已含身份（tag）→ 成员
  （match mode/region chips/pattern/exclude/manual 勾选框）→ 策略行为（`gwGrpUrl`/
  `gwGrpInterval`/`gwGrpTol`），保存路径 L5690-5699 全字段回写。
- **P2 实时成员预览**：`updateGwGroupPreview()` 用与后端 `sb_profile.match_urltest_group_nodes`
  同语义的 JS 镜像（`matchUrltestGroupNodes` + `expandUrltestGroupLeafNodes`）在输入时实时
  渲染命中节点 chips、计数与嵌套展开数；`gwGrpMatchMode/gwGrpPattern/gwGrpExclude`
  的 input/change 事件均触发。
- **P6（部分）每组探测目标**：`gwGrpUrl` 已存在。

### 本次落地（2026-12-13）
- **P3 空组显式诊断**（对应 honk `empty-subgroup`）：
  - 组卡片 `renderGwUrltestGroups()`：`cnt === 0` 时渲染 `⚠ 空组：未匹配到任何节点，
    编译时该组将被跳过` 警示条（与我们编译期零成员跳过语义一致）；
  - 编辑器预览 `updateGwGroupPreview()`：零命中时追加 `⚠ 当前无匹配节点——保存后该组
    将在编译时被跳过`。
  - 验证：结构性单测断言（见 `tests/test_v4_appliance.py`）。

### Phase 2（后端，待执行）
- **P4 乐观并发（If-Match/revision）**：`GET /api/proxy/profile` 携带 `revision`
  （profile JSON sha256 前 16 位）；`apply` 携带 revision，不匹配 → **409**，前端引导
  Diff 合并。防止订阅刷新与组编辑互相覆盖。
- **P5 组级 `final`**：urltest 组可选 `final`（节点/组/direct/block）；保存期校验未知目标
  （对应 honk `invalid-group-final-target` 启动期拒绝语义）；空组时按 `final` 注入前置
  路由规则（复用 `compile_gateway_profile` 的 F-07/R-08 插入点）而非静默跳过。

### Phase 3（长期，按需）
- **P7 嵌套组深化**：组编辑器成员区增加「引用其他组」显式模式（一层即可，UI 禁自引用）。
- **P8 运行时选择可视化**：组卡片只读展示当前选中成员来源说明（sing-box 无运行时钉选
  API，只做观测展示，对应 doona 组详情页）。
- **subtag 过滤**：按订阅来源（`sub_id` → 订阅名）过滤成员，对应 honk `subtag()`。

## 三、明确不吸收（引擎模型不匹配）

- **score 策略**：honk 的 score 是纯内存 LRU 证据系统（文档大半篇幅），sing-box/mirage
  无对应原语，成本与收益不成比例；
- **exit 代理链（front→land 2-4 跳）**：sing-box relay 语义不同，旁路由场景不需要多跳；
- **TCP/UDP 独立选择与钉选**：透明网关以 TCP 为主，无 honk 双栈独立需求；
- **idle_timeout/interrupt_connections**：Clash lazy 语义，sing-box urltest 无对应字段。

## 四、验证记录（Phase 1 / P3）

- `node --check` 通过；结构性单测断言空组警示已接线（组卡片 + 编辑器预览两处）；
- 测试机 172.16.0.148 热部署后人工验证路径：建一个 pattern 永不命中的组 → 卡片出现
  `⚠ 空组` 警示条；编辑器清空匹配 → 预览出现 `⚠ 当前无匹配节点`；保存后编译日志与
  sing-box 配置中该组缺席（与警示一致）。