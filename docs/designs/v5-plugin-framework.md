# v5 统一插件开发框架与按需插件商店架构规格

> 状态：已完成（P1 后端核心、P2 前端 `window.ApplianceSDK` / 插件商店 UI 与打包工具均已合入并通过预检门禁）
> 基准版本：v4.7 Slim Manifest-Persistence & Unified A/B OTA Appliance
> 开发者手册：插件字段、接口与打包操作见[《v5 插件开发手册》](../PLUGIN_DEVELOPMENT.md)

## 1. 设计目标与技术选型

本项目面向全内存运行的无状态 Debian Live KVM 宿主机（SquashFS ≤ 320 MiB，运行时 U 盘完全卸载，`appliance-web` 受 `MemoryMax=192M` 约束）。引入按需插件商店时需同时满足四项硬约束：

1. **只读根文件系统保持精简**：不将可选插件打包进 SquashFS，避免默认系统体积和启动时间增加。
2. **控制面保持零外部依赖**：宿主机 Web 面板继续使用 Python 3 标准库实现（实测常驻 RSS 约 29 MiB，支持秒级热部署与 360+ 单元测试），不因引入插件能力重写控制面。
3. **插件实现语言无关**：通过标准化的进程与通信边界（Unix Domain Socket HTTP 反向代理、声明式 `ui_schema` 与同源前端脚本），允许新插件使用 Rust、Go 或任意可编译为静态单文件的语言实现，或仅使用声明式配置。
4. **继承 v4.7 安全与防磨损不变量**：强制 Ed25519 Fail-Closed 签名校验、systemd 白名单沙箱、零运行时常驻 U 盘挂载、配置乐观锁与严格 CSP `script-src 'self'`。

---

## 2. `.apkg` 插件包格式与签名契约

`.apkg` 是一个标准 `.tar.gz` 压缩归档，目录结构如下：

```text
<plugin-id>-<version>-<arch>.apkg
├── plugin.json             # 必填：v1 插件元数据与权限声明
├── manifest.sha256         # 必填：包内全部受保护文件的 SHA-256 清单（必须包含 plugin.json）
├── manifest.sha256.sig     # 正式发布必填：对 manifest.sha256 的 Ed25519 独立签名
├── bin/                    # 可选：service / socket-service 入口二进制（解压后设为 0755）
└── ui/                     # 可选：自定义前端脚本与同源静态资产（解压后设为 0644）
```

### 安全边界（`plugin_mgr.extract_and_verify_apkg`）

- **体积与成员上限**：压缩归档 ≤ `64 MiB`，解压后累计体积 ≤ `192 MiB`，归档成员数 ≤ `512`。
- **路径与文件类型拦截**：拒绝绝对路径、`..` 路径穿越、重复条目、符号链接、硬链接、字符或块设备与 FIFO；剥离 SUID / SGID / Sticky 位（仅 `bin/*` 赋予 `0755`，其余常规文件赋予 `0644`）。
- **Fail-Closed 签名校验**：复用 `ota_mgr.verify_manifest_signature()`，校验内置公钥 `/usr/share/appliance/ota-pubkey.pem` 与 Tier 1 覆盖公钥 `/etc/appliance/ota-pubkey.pem`。签名缺失时默认拒绝，仅在用户显式确认 `allow_unsigned=True` 后放行本地开发测试包；**一旦存在损坏或伪造签名，即使传入 `allow_unsigned=True` 仍然拒绝安装**。
- **版本兼容性门禁**：基于 `ota_mgr.compare_versions(current, min_ver)` 校验 `min_appliance_version`。宿主机版本低于最低要求时，在线安装直接拒绝；开机预加载阶段将其标记为 `paused_incompatible` 并跳过启动，不阻塞宿主机引导。

`plugin.json`（`api_version: 1`）的完整字段类型、默认值与取值范围见[《v5 插件开发手册》第 3 节](../PLUGIN_DEVELOPMENT.md#3-pluginjson-清单规范api_version-1)。

---

## 3. 三层持久化与启动水合流程

- **Tier 1（`/v2/state.tar.gz`）**：
  - `etc/appliance/plugins.json`：保存插件注册表、启用状态、`catalog_url`、`mirror_prefix` 与签名来源记录。
  - `etc/appliance/plugins/<id>/config.json`（权限 `0600`，上限 `256 KiB`）：保存各插件配置，在 `config_lock()` 内校验 `expected_revision`（兼容 `revision`）乐观锁后以 `tmp + fsync + os.replace` 原子写入。
  - 以上两路径已同步登记至 `config/includes.chroot/etc/appliance/persist.manifest` 与 `persistence_mgr.DEFAULT_MANIFEST["tier1_paths"]`；面板前端在每次插件变更后刷新顶栏「未保存」徽章，并将这两类路径归类为「应用插件」。
- **Tier 3（`/v2/plugins/<id>.apkg` 与 `.apkg.sha256`）**：
  - 在线安装或上传时在 `appliance_lock()` 内短暂挂载持久化分区，原子写入归档与校验文件后立即卸载。
  - 开机阶段由 `pm_boot.hydrate_boot_tier2_tier3()` 在**既有单次只读挂载窗口**内校验 SHA-256 并解压已启用插件至 tmpfs `/run/appliance-plugins/<id>/`，不增加额外挂载次数，运行时不常驻挂载 U 盘。
  - `appliance-reconcile-autostart.sh` 末尾以尽力而为（best-effort）方式调用 `plugin_mgr.reconcile_enabled_plugins()`：先为已启用服务插件生成缺失的 systemd 单元文件，执行一次 `systemctl daemon-reload`，再启动未运行的服务并同步刷新防火墙规则。

---

## 4. 沙箱隔离与资源治理

- **严禁执行包内自定义 `.service`**：`render_plugin_systemd_unit()` 由宿主统一生成 `/run/systemd/system/appliance-plugin-<id>.service`，强制注入以下硬化指令：
  - `NoNewPrivileges=yes`、`PrivateTmp=yes`、`ProtectSystem=strict`、`ProtectHome=yes`
  - `ReadWritePaths=/etc/appliance/plugins/<id> /run/appliance-plugins/<id>`
  - `MemoryMax=<memory_max_mb>M`（范围 `16` 至 `512`）
  - `LogNamespace=app-plugin-<id>`（全内存 journald 分片隔离）
  - `DynamicUser=yes`（或白名单账户 `proxy` / `nobody`）与白名单 `CapabilityBoundingSet` / `AmbientCapabilities`（仅限 `CAP_NET_BIND_SERVICE`、`CAP_NET_ADMIN`、`CAP_NET_RAW`）
- **安装期瞬态 cgroup 隔离**：在 `appliance-web.service` 进程内安装插件时，经 `systemd-run --quiet --wait --collect --pipe --unit=appliance-plugin-install-*` 派生独立瞬态 cgroup 执行解压与持久化写入，防止 tmpfs 页缓存计入面板 `MemoryMax=192M`；超时自动执行 `systemctl stop` 清理残留单元。
- **防火墙 Fail-Soft 端口规则**：`fw_rules.build_plugin_linked_rules()` 读取已启用插件声明的 `firewall_ports` 并由 `fw_nft.py` 注入 `input` 链（`scope=lan` 放行 RFC 1918 私网与 IPv4/IPv6 链路本地源地址，配独立 `counter plugin_fw {}`）。任何插件子系统异常自动降级为空规则，绝不阻断主防火墙渲染。

---

## 5. 语言无关通信与前端扩展契约

### 5.1 Unix Domain Socket 反向代理

`run_mode == "socket-service"` 的插件监听 `/run/appliance-plugins/<id>/api.sock`。面板在完成会话认证与 `Origin` 校验后提供统一转发入口：

- `GET | POST | PUT | DELETE /api/plugins/<id>/x/<subpath>`
- 后端通过纯标准库 `http.client.HTTPConnection` 与 `AF_UNIX` 转发请求，注入 `X-Appliance-Plugin-Id`，限制请求体 ≤ `8 MiB`、响应体 ≤ `4 MiB`、超时 `15` 秒；插件未运行或异常时返回 `502` / `504`，不影响主面板运行。

### 5.2 前端两级扩展模型（严格遵守 CSP `script-src 'self'`）

1. **声明式 `ui_schema`（免写前端）**：后端在 `/api/plugins/overview` 返回 `ui_schema`，面板内置 `SchemaFormRenderer` 自动渲染 `string` / `text` / `textarea` / `number` / `boolean` / `password` / `select` 表单并执行 `expected_revision` 乐观锁保存。
2. **自定义脚本 `ui_script`（复杂交互）**：
   - 同源托管路径：`GET /static/plugins/<id>/<relpath>`（要求已登录认证，且经 `.resolve().is_relative_to(ui_root)` 严格限定在 `/run/appliance-plugins/<id>/ui/`）。
   - 全局冻结接口 `window.ApplianceSDK` 提供 `api`、`esc`、`escHtml`、`confirmAction`、`promptAction`、`showToast`、`Pollers`、`SearchSelect`、`registerActions`、`registerPlugin`、`getPlugin`、`t`。
   - 插件脚本调用 `ApplianceSDK.registerPlugin(id, { mount(container, ctx), unmount() })`，禁止内联 `<script>` 或 `on*=` 属性，所有交互统一经 `data-action` 委托注册，弹窗关闭或切换时自动调用 `unmount()`。

---

## 6. 管理接口清单

| 方法与路径 | 说明 |
| --- | --- |
| `GET /api/plugins/overview` | 返回已安装插件列表、运行态、内存占用、健康检查、宿主版本与可用内存 |
| `GET /api/plugins/catalog` | 拉取远程插件目录（Ed25519 Fail-Closed 验签，支持 `mirror_prefix`） |
| `GET /api/plugins/config?id=<id>` | 读取插件配置与当前 `revision` |
| `POST /api/plugins/config` | 原子保存插件配置（校验 `expected_revision` / `revision`，冲突返回 `409`） |
| `POST /api/plugins/settings` | 保存 `catalog_url` 与 `mirror_prefix` |
| `POST /api/plugins/install-url` | 从 URL 或镜像前缀下载并校验安装 `.apkg` |
| `PUT /api/plugins/upload` | 上传本地 `.apkg` 并安装（支持 `allow_unsigned`、`enable` 查询参数） |
| `POST /api/plugins/action` | 执行 `enable`、`disable`、`start`、`stop` 或 `restart` |
| `POST /api/plugins/uninstall` | 停止服务、清理单元、tmpfs 与持久化分区归档，可选 `purge_config` |
| `GET \| POST \| PUT \| DELETE /api/plugins/<id>/x/<subpath>` | Unix Domain Socket HTTP 反向代理 |
| `GET /static/plugins/<id>/<relpath>` | 同源插件 UI 静态资产 |
