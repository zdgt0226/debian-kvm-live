# honk/doona 策略组交互设计吸收方案（透明代理模块）

> 日期：2026-12-13（v3） · 状态：Phase 1 已落地；v3 新增截图视觉对照
> 信息源：
> - `/opt/reference/honk/doc/en/reference/groups.md`（368 行，策略组全语义）、`api.md`（组编辑 API 契约）；
> - **v3 新增**：doona 官方截图实测解析（视觉模型 deepseek-flash 已验证可用）——
>   `lite-nodes-light.webp`（节点页）与 `activity-light.webp`（活动仪表盘），
>   解析全文见 §五。
> **注意**：honk 仓库不含前端源码——其 Web UI 为独立项目 [doona](https://github.com/Zakkaus/doona)
> 与 [zashboard](https://github.com/Zephyruso/zashboard)。

---

## 〇、UI 设计原则（全局）

- **以布局自解释，避免冗余次级标签与描述**（`Avoid unnecessary secondary labels and descriptions. Let the layout do the explaining.`）：界面语义优先由视觉层级、间距、分组与控件状态形态传达，而非叠加次级标签或重复说明文字；能用布局说清的，不再追加文字。
- 落地时保持与既有 Doona Rosé Pine 令牌体系一致，且 EN/ZH 文案键 100% 对称。

---

## 一、honk 策略组语义与我们的现状对照

| 维度 | honk（dae 系） | 我们（sing-box/mirage-rs 双引擎）· 现状 |
| --- | --- | --- |
| 组成员资格 | `filter: name()/subtag()/group()` 声明式过滤，订阅刷新后重解析，UUID 防陈旧 | `match_mode`: all/region/keyword/regex/manual ✓；manual 成员冻结 ✓（2026-12-12）；**无 subtag（订阅来源）过滤** |
| 选择策略 | selector / urltest / loadbalance / fallback / score 五种 | selector（`groups.selector_tag`）+ urltest 组 ✓ |
| 组级兜底 | `final`：无合格成员时的目标，启动期校验拒绝未知目标 | ✗ 无；空组编译期跳过 + 首组回退（`fallback_first`） |
| 切换阈值 | `tolerance`（ms） | ✓ **已可编辑**：`gwGrpTol`（默认 50ms，`sb_compile` L259-260/L623-624） |
| 探测周期 | `check_interval`（实际用全局） | ✓ **已可编辑**：`gwGrpInterval`（默认 5m，`_interval_to_seconds`） |
| 探测目标 | `check_url` 每组独立 | ✓ **部分已有**：`gwGrpUrl` 每组测试 URL |
| 实时成员预览 | filter 重解析 + 诊断 | ✓ **已有**：`updateGwGroupPreview()` 实时 chips + 计数 + 嵌套展开数 |
| 组卡片 | doona 组详情（选择/健康/延迟） | ✓ **已有**：`renderGwUrltestGroups()` 卡片（规则标签/当前选择+延迟/全超时态/选用/测速/编辑/删除） |
| 空组诊断 | `empty-subgroup` 一等公民 | ✓ **已落地**（2026-12-13）：组卡片与编辑器预览的 `⚠ 空组` 显式警示 |
| 嵌套组 | 深度 ≤8、环边切除、嵌套贡献单叶 | ✓ 部分：`allowed_group_tags` + 卡片「自由组合（含 N 组）」显示 |
| 运行时选择 | `PUT /groups/{id}/selection`（tcp/udp/both 钉选） | ✗ 无运行时 API；selector 默认值属配置层 |
| 编辑并发 | `PATCH` 需强 `If-Match` ETag、组级 revision | ✗ 整 profile 草稿 + Diff 预览；无 revision 冲突检测 |
| 空闲/断连 | `idle_timeout` / `interrupt_connections` | ✗ 无（sing-box 无对应原语，见「不吸收」） |

## 二、设计点处置状态

### 已存在（归档）
- **P1 组编辑器三段式 + interval/tolerance**：`modalGwGroup` 身份→成员→策略行为三区已齐，保存路径 L5690-5699 全字段回写。
- **P2 实时成员预览**：`updateGwGroupPreview()` 与后端 `sb_profile.match_urltest_group_nodes` 同语义 JS 镜像，输入即渲染。
- **P6（部分）每组探测目标**：`gwGrpUrl` 已存在。

### 已落地（2026-12-13）
- **P3 空组显式诊断**（honk `empty-subgroup`）：组卡片 `cnt === 0` 警示条 + 编辑器预览零命中提示；结构性单测 `test_empty_group_warning_wired`。

### Phase 2（后端，待执行）
- **P4 乐观并发（If-Match/revision）**：`GET /api/proxy/profile` 携带 `revision`（profile JSON sha256 前 16 位）；`apply` 携带 revision，不匹配 → **409** + Diff 合并引导。截图证据：doona 通知面板显示「Configuration activated: **39 to 40**」——revision 递增是其配置激活通知的一等公民。
- **P5 组级 `final`**：urltest 组可选 `final`；保存期校验未知目标（对应 honk `invalid-group-final-target`）；空组按 `final` 注入前置路由规则（复用 F-07/R-08 插入点）而非静默跳过。

### Phase 3（长期，按需）
- **P7 嵌套组深化**、**P8 运行时选择可视化**、**subtag 过滤**（见 v2）。

## 三、明确不吸收（引擎模型不匹配）

- **score 策略**（纯内存 LRU 证据系统，sing-box/mirage 无原语）；
- **exit 代理链**（sing-box relay 语义不同，旁路由不需要多跳）；
- **TCP/UDP 独立选择与钉选**；**idle_timeout/interrupt_connections**（Clash lazy 语义无对应字段）。

---

## 四、截图视觉对照（v3 新增）

### 4.1 doona lite 节点页（`lite-nodes-light.webp`）解析要点

- **来源分组表格**：节点按「Manually added (5)」/「harbor (40)（订阅名）」分组展示，组头带计数；
- **订阅节点不可单独编辑**：组头下显式灰字「Subscription nodes update with their subscription and cannot be edited or deleted individually」；
- 列：复选框 / Name / Protocol / Address / **Source** / Latency / 行末 ⋯ 菜单；
- 工具栏：搜索框「Search nodes」+ **协议下拉「All protocols」** + 「125 results」计数 + 全局「Test latency」+「Add node」；
- 左侧导航把 **Groups / Nodes / Subscriptions 拆为独立页面**（我们把订阅/节点/组收敛在 gw-proxy 单页分区——信息密度换导航深度，保留现状）。

### 4.2 doona 活动仪表盘（`activity-light.webp`）解析要点

- **全局搜索**（顶栏长条，Ctrl K）：覆盖 pages / connections / nodes / groups / node sources 全实体；
- **路由模式快捷条**：Rule / Direct / Global 三态 + Apply；「Global outbound」下拉 + Apply——**运行时切换与配置编辑分离**；
- 五张指标卡（带迷你趋势图）：Download / Upload / Active connections / Latency / CPU；
- **Traffic 图**：Live / 10 min / 1 h / 6 h / 24 h / 7 d 时间范围切换，下载/上传双区域图；
- **Outbound downloads 环形图**：按组（direct/proxy/gaming/auto/block）展示流量占比（GB + %），中心总量「1.9 TB」；
- **Top traffic**：Devices / Domains 双标签页，按 IP/域名横向条形图 + 百分比；
- Memory（resident + cgroup 双线）与 Notifications 面板（操作事件、配置激活 revision）。

### 4.3 可吸收项与我们现状的差距

| doona 视觉元素 | 我们的现状 | 吸收建议（按性价比排序） |
| --- | --- | --- |
| 节点表**来源分组头 + 计数** | `getFilteredGwNodes` 有订阅筛选下拉，但表格**平铺无分组** | ★前端小改：按 `sub_id` 分组渲染 + 组头计数 + 订阅组「不可单独删除」提示（与我们的订阅语义一致） |
| **协议筛选下拉**（All protocols） | 无（只有订阅来源 + 搜索） | ★前端小改：节点表工具栏加协议下拉（选项取自 `NODE_TYPES`） |
| 「N results」计数 | 无 | ★前端小改：筛选/搜索时显示命中计数（`gwNodeTotalPill` 已有总数，可复用样式） |
| 全局「Test latency」按钮 | 已有批量测速（`testAllEnabledNodes`），但入口分散 | 现状可接受，不重复建设 |
| 按组流量占比环形图 | 有 per-group 延迟遥测，**无 per-group 流量** | Phase 2 评估：`metrics_logs_mgr` 是否已有 per-outbound 流量计数；无则列为长期项（sing-box 流量按 outbound 统计需解析日志/连接，成本中等） |
| Top traffic Devices/Domains | 无（我们有连接日志但无聚合视图） | 长期项，价值存疑（旁路由场景下设备维度已有防火墙流量日志） |
| 通知面板（配置激活 revision） | 我们有 journal 日志页 | 与 P4 revision 机制合并考虑：激活通知携带 `rev: 39→40` 信息 |
| 全局搜索 Ctrl K | 无 | 长期项；对 40+ 节点/多组的 appliance 价值中等 |

### 4.4 结论

截图视觉层验证了文档既有判断：**我们的 gw-proxy 工作区在「编辑能力」上已对齐 doona lite，
差距集中在「浏览/聚合视图」**（来源分组、协议筛选、流量占比）。前者（§4.3 前三行 ★）是
低成本高感知的快赢项，建议并入 Phase 1.5；后者依赖流量统计后端，维持长期项定位。

---

## 五、截图解析原始记录（供追溯）

> 视觉模型：deepseek-flash（`~/.pi/agent/vision-config.json`，2026-12-13 验证通过：
> 纯色测试图 + 两张 doona 截图均正确解析）。解析全文存于本次会话记录，
> 要点已提炼至 §四；如需逐字记录可重新解析 `/tmp/doona-*.webp`。

## 六、验证记录

- Phase 1（P3 空组诊断）：`node --check` 通过；`test_empty_group_warning_wired` 接线断言；114/114 单测 OK；热部署 172.16.0.148（md5 一致）。
- v3 视觉解析：describe_image 双图验证通过（webp 格式支持确认）。