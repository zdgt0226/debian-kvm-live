# 设计与实现变更记录（Changelog）

本文件位于 `docs/designs/`，记录每次实质性代码、架构或文档变更的简洁摘要，便于后续追溯与问题定位。

## 记录规范

- 按日期倒序追加，**每次实质性提交/变更**补充一条；
- 每条保持简练，写清四要素：**变更项**、**原因/动机**、**关键文件**、**验证结果**；
- 仅记录架构/功能/安全/UX 变更，不粘贴大段代码或冗余过程。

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
- **验证**：118/118 单测 OK；--pre-build 门禁全绿；热部署至 172.16.0.148（md5 `8f5ff2f3…` 一致）。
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
- 新增 `TestPhase2ConcurrencyAndFinal`（3 测试：revision 冲突/兼容/旧客户端、final 验证/编译兜底/首组兜底保留/idx>0 跳过、sbin+前端接线）；118/118 单测 OK；--pre-build 门禁全绿；热部署至 172.16.0.148（服务 active，三模块导入 OK）。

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
- **验证**：新增 `test_node_table_phase15_wired`；115/115 单测 OK；--pre-build 门禁全绿；四文件热部署至 172.16.0.148（md5 全部一致）。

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
- **验证**：新增 `test_empty_group_warning_wired`；114/114 单测 OK；--pre-build 门禁全绿；热部署至 172.16.0.148（md5 一致）。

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
- **验证**：113/113 单测 OK；--pre-build 门禁全绿；热部署至 172.16.0.148：woff2 以 `font/woff2` 200 返回、弹窗/入口/快速组建面板上线、urltest-groups 端点未鉴权 401、app.js md5 三方一致。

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
  - **门禁自审修复**：`verify-release.sh` 7a “Stale build” 对 `lb config` 每次重写的 5 个确定性片段（`config/{binary,bootstrap,chroot,common,source}`）加入排除——live-build 将产物 mtime 规范化到构建起始秒，不排除则每次全新构建后必然误报。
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
  - **V-04**：已存在规则的“仅禁用”操作放行原 target（孤儿规则可关闭，重新启用仍严格校验）；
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
  - `docs/COLLABORATION_DESIGN.md` 新增 5.4.1 「已知构建陷阱与恢复手册」，完整记录根因、预防措施（涉及内核变更必须 `lb clean --purge`、严禁不清缓存直接 `lb build`）、恢复步骤与构建后单内核校验；Playbook D 第 1 步同步改为 `lb clean --purge`。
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
