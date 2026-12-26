# v5 统一插件开发框架与按需插件商店架构规格

> 状态：已落地（P1 后端与宿主契约已完成；P2 前端 SDK、商店 UI 与打包工具同步跟进）
> 基准版本：v4.7 Slim Manifest-Persistence & Unified A/B OTA Appliance

## 1. 设计目标与技术选型

本项目面向全内存运行的无状态 Debian Live KVM 宿主机（SquashFS <= 320 MiB，运行时 U 盘完全卸载，`appliance-web` 受 `MemoryMax=192M` 约束）。引入按需插件商店时需同时满足四项硬约束：

1. **只读根文件系统保持精简**：不将可选插件打入 SquashFS，默认系统体积与启动时间不膨胀。
2. **控制面零外部依赖**：宿主机 Web 面板继续沿用 Python 3 标准库实现（实测常驻 RSS ~29 MiB，支持秒级热部署与 350+ 单元测试），不因引入插件能力重写主控面。
3. **插件实现语言无关**：通过标准化进程与通信边界（Unix Domain Socket HTTP 反向代理 + 声明式 `ui_schema` + 同源前端脚本），允许新插件用 Rust、Go 或任意可编译为静态单文件的语言实现，或仅使用声明式配置。
4. **继承 v4.7 全部安全与防磨损不变量**：Ed25519 Fail-Closed 签名校验、systemd 白名单沙箱、零运行时常驻 U 盘挂载、乐观锁防覆盖与严格 CSP `script-src 'self'`。

---

## 2. `.apkg` 插件包格式与签名契约

`.apkg` 是一个标准 `.tar.gz` 压缩归档，目录结构如下：

```text
<plugin-id>-<version>-<arch>.apkg
├── plugin.json             # 必需：v1 插件元数据与权限声明
├── manifest.sha256         # 必需：包内全部受保护文件的 SHA-256 清单（必须包含 plugin.json）
├── manifest.sha256.sig     # 正式发布必需：对 manifest.sha256 的 Ed25519 独立签名
├── bin/                    # 可选：service / socket-service 入口二进制（解压后 0755）
└── ui/                     # 可选：自定义前端脚本与同源静态资产（解压后 0644）
```

### 安全边界（`plugin_mgr.extract_and_verify_apkg`）

- **体积与条目上限**：压缩包 `<= 64 MiB`，解压总大小 `<= 192 MiB`，文件成员数 `<= 512`。
- **路径与文件类型拦截**：拒绝绝对路径、`..` 穿越、重复条目、符号链接、硬链接、字符/块设备与 FIFO；强制剔除 SUID/SGID/Sticky 位（仅 `bin/*` 赋予 `0755`，其余 `0644`）。
- **Fail-Closed 签名链**：复用 `ota_mgr.verify_manifest_signature()`，校验内置 `/usr/share/appliance/ota-pubkey.pem`（及 Tier 1 覆盖公钥）。签名缺失时默认拒绝，仅在用户显式确认 `allow_unsigned=True` 后放行本地开发/测试包；**一旦存在损坏或伪造签名，即便传入 `allow_unsigned=True` 仍一律拒绝**。
- **版本兼容性门禁**：校验 `min_appliance_version`（基于 `ota_mgr.compare_versions(current, min_ver)`）；若宿主版本过低，在线安装直接拒绝，开机预加载标记为 `paused_incompatible` 不阻塞启动。

### `plugin.json`（`api_version: 1`）核心字段

| 字段 | 必需 | 说明 |
| --- | --- | --- |
| `id` | 是 | `^[a-z0-9][a-z0-9-]{1,31}$` |
| `name` | 是 | 字符串或 `{ "en": "...", "zh": "..." }` |
| `version` | 是 | 版本号（如 `1.0.0`） |
| `api_version` | 是 | 固定整数 `1` |
| `run_mode` | 否 | `config-only`（默认）\| `service` \| `socket-service` |
| `entrypoint` | 条件 | `service`/`socket-service` 必需，必须位于 `bin/` 下 |
| `args` | 否 | 字符串数组，严格限定字符集 `[A-Za-z0-9._/=@:%+,-]` |
| `memory_max_mb` | 否 | 整数 `16..512`（默认 `64`），直接映射至 systemd `MemoryMax` |
| `run_user` | 否 | `dynamic`（默认，`DynamicUser=yes`）\| `proxy` \| `nobody` |
| `capabilities` | 否 | 仅允许白名单：`CAP_NET_BIND_SERVICE`、`CAP_NET_ADMIN`、`CAP_NET_RAW` |
| `min_appliance_version` | 否 | 最低宿主机固件版本（如 `v4.7.7`） |
| `firewall_ports` | 否 | 端口联动列表：`{ proto: tcp\|udp, port: 1..65535, scope: lan\|any, comment }` |
| `ui_schema` | 否 | 声明式表单定义（`string`/`text`/`textarea`/`number`/`boolean`/`password`/`select`） |
| `ui_script` | 否 | 自定义前端扩展脚本（位于 `ui/*.js`，通过同源 `/static/plugins/<id>/` 加载） |
| `healthcheck` | 否 | `{ type: unix\|tcp\|http, target, path }` |

---

## 3. 三层持久化与启动链路

- **Tier 1（`/v2/state.tar.gz`）**：
  - `etc/appliance/plugins.json`：插件注册表、启用态、`catalog_url`、`mirror_prefix` 与签名来源记录。
  - `etc/appliance/plugins/<id>/config.json`（权限 `0600`）：各插件配置，经 `config_lock()` + `expected_revision` 乐观锁原子落盘。
  - 以上两路径已同步登记至 `config/includes.chroot/etc/appliance/persist.manifest` 与 `persistence_mgr.DEFAULT_MANIFEST["tier1_paths"]`。
- **Tier 3（`/v2/plugins/<id>.apkg` + `.apkg.sha256`）**：
  - 在线安装/上传时在 `appliance_lock()` 内原子写入持久化分区并立即卸载。
  - 开机阶段由 `pm_boot.hydrate_boot_tier2_tier3()` 在**既有单次只读挂载窗口**内校验 SHA-256 并解压已启用插件至 tmpfs `/run/appliance-plugins/<id>/`，零额外挂载次数、运行时不常驻 U 盘。
  - `appliance-reconcile-autostart.sh` 末尾 best-effort 调用 `plugin_mgr.reconcile_enabled_plugins()`：先渲染缺失 unit，单次 `daemon-reload` 后启动已启用服务插件并联动刷新防火墙。

---

## 4. 沙箱隔离与资源治理

- **严禁执行包内自定义 `.service`**：`render_plugin_systemd_unit()` 由宿主统一生成 `/run/systemd/system/appliance-plugin-<id>.service`，强制注入：
  - `NoNewPrivileges=yes`、`PrivateTmp=yes`、`ProtectSystem=strict`、`ProtectHome=yes`
  - `ReadWritePaths=/etc/appliance/plugins/<id> /run/appliance-plugins/<id>`
  - `MemoryMax=<memory_max_mb>M`
  - `LogNamespace=app-plugin-<id>`（全内存 journald 分片隔离）
  - `DynamicUser=yes`（或白名单用户）与最小权限 `CapabilityBoundingSet`/`AmbientCapabilities`
- **安装期瞬态 cgroup 隔离**：在 `appliance-web.service` 进程内执行大包安装时，经 `systemd-run --unit=appliance-plugin-install-*` 派生独立瞬态 cgroup 落盘，防止 tmpfs 页缓存计入面板 `MemoryMax=192M`；超时自动 `systemctl stop` 清理。
- **防火墙联动（Fail-Soft）**：`fw_rules.build_plugin_linked_rules()` 读取已启用插件声明的 `firewall_ports` 并由 `fw_nft.py` 注入 `input` 链（`scope=lan` 限定 RFC1918/链路本地，配独立 `counter plugin_fw {}`）；任何插件子系统异常自动降级为空规则，绝不阻断主防火墙渲染。

---

## 5. 语言无关通信与前端扩展契约

### 5.1 Unix Domain Socket 反向代理

`run_mode == "socket-service"` 的插件监听 `/run/appliance-plugins/<id>/api.sock`。面板提供统一鉴权与 Origin 校验入口：

- `GET | POST | PUT | DELETE /api/plugins/<id>/x/<subpath>`
- 后端通过纯标准库 `http.client.HTTPConnection` + `AF_UNIX` 转发请求，注入 `X-Appliance-Plugin-Id`，限制请求体 `<= 8 MiB`、响应体 `<= 4 MiB`、默认超时 15 秒；插件未运行或异常时返回 `502` / `504`，绝不拖垮主面板。

### 5.2 前端两级扩展模型（严格遵守 CSP `script-src 'self'`）

1. **声明式 `ui_schema`（免写前端）**：后端在 `/api/plugins/overview` 返回插件 `ui_schema`，面板内置 `SchemaFormRenderer` 自动渲染配置表单并完成 `expected_revision` 乐观锁保存。
2. **自定义脚本 `ui_script`（复杂交互）**：
   - 同源托管路径：`GET /static/plugins/<id>/<relpath>`（必须通过鉴权，且经 `.resolve().is_relative_to(ui_root)` 严格限定在 `/run/appliance-plugins/<id>/ui/`）。
   - 全局宿主接口 `window.ApplianceSDK` 提供 `api`、`esc`、`confirmAction`、`promptAction`、`showToast`、`Pollers`、`SearchSelect`、`registerActions`、`registerPlugin`、`t`。
   - 插件脚本调用 `ApplianceSDK.registerPlugin(id, { mount(container, ctx), unmount() })`，严禁内联 `<script>` 或 `on*=` 事件句柄，所有交互统一走事件委托。

---

## 6. 管理接口清单

| 方法与路径 | 说明 |
| --- | --- |
| `GET /api/plugins/overview` | 已安装插件列表、运行态、内存占用、健康检查、宿主版本与可用内存 |
| `GET /api/plugins/catalog` | 拉取远程插件目录（Ed25519 Fail-Closed 验签，支持 `mirror_prefix`） |
| `GET /api/plugins/config?id=<id>` | 读取插件配置与当前 `revision` |
| `POST /api/plugins/config` | 原子保存插件配置（校验 `expected_revision` / `revision`，冲突返回 `409`） |
| `POST /api/plugins/settings` | 保存 `catalog_url` 与 `mirror_prefix` |
| `POST /api/plugins/install-url` | 从 URL/镜像前缀下载并校验安装 `.apkg` |
| `PUT /api/plugins/upload` | 流式上传本地 `.apkg` 并安装（支持 `allow_unsigned`、`enable` 查询参数） |
| `POST /api/plugins/action` | 执行 `enable` / `disable` / `start` / `stop` / `restart` |
| `POST /api/plugins/uninstall` | 停止服务、清理 unit/tmpfs/USB 拷贝，可选 `purge_config` |
| `GET/POST/PUT/DELETE /api/plugins/<id>/x/<subpath>` | Unix Socket 反向代理 |
| `GET /static/plugins/<id>/<relpath>` | 同源插件 UI 静态资产 |
