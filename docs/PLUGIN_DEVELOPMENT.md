# v5 插件开发手册

本手册面向为 Debian KVM Live Appliance（v4.7 及以上基准）编写功能插件的开发者与系统维护人员，涵盖 `.apkg` 打包格式、`plugin.json` 清单字段、systemd 沙箱规则、Unix Domain Socket 反向代理协议、`window.ApplianceSDK` 前端扩展接口、签名发布步骤与故障排查方法。架构设计背景与宿主机内部实现见[《v5 统一插件开发框架与按需插件商店架构规格》](designs/v5-plugin-framework.md)，参考源码见 `examples/plugins/hello-ddns/`。

---

## 1. 运行模式与生命周期边界

宿主机 Web 管理面板保持纯 Python 3 标准库实现，不将可选插件打包进只读 SquashFS。插件以独立 `.apkg` 归档按需安装，实现语言不限（例如 Rust 或 Go 编译的静态单文件二进制，或纯配置模板）。

### 1.1 三种运行模式

插件通过 `plugin.json` 中的 `run_mode` 字段声明运行模式，三种模式的适用范围与资源边界如下：

| 运行模式（`run_mode`） | 是否运行独立进程 | 是否需要 `entrypoint` | 适用场景 |
| --- | --- | --- | --- |
| `config-only`（默认） | 否 | 否 | 纯配置模板、参数管理、不需要后台常驻进程的扩展 |
| `service` | 是 | 是（须位于 `bin/`） | 独立运行的后台守护进程（例如定时同步客户端、独立监听端口服务） |
| `socket-service` | 是 | 是（须位于 `bin/`） | 需要通过宿主机 Web 面板鉴权并暴露自定义 HTTP API 的后台服务 |

### 1.2 文件存储与持久化边界

宿主机全内存运行且运行时不常驻挂载 U 盘。插件在运行时和持久化介质上的目录分工固定如下：

| 路径 | 介质层级 | 权限与生命周期 | 用途 |
| --- | --- | --- | --- |
| `/etc/appliance/plugins.json` | Tier 1（`/v2/state.tar.gz`） | `0644`，需用户执行「保存到 U 盘」后持久化 | 插件注册表、启用状态、`catalog_url`、`mirror_prefix` 与签名状态 |
| `/etc/appliance/plugins/<id>/config.json` | Tier 1（`/v2/state.tar.gz`） | `0600`，单文件上限 256 KiB | 各插件的配置数据，写入时校验 `expected_revision` 乐观锁 |
| `/v2/plugins/<id>.apkg` 与 `.apkg.sha256` | Tier 3（持久化分区） | 安装或卸载时短暂挂载写入，运行时卸载 | 插件归档副本；开机阶段由 `pm_boot` 在既有只读挂载窗口内校验并解压 |
| `/run/appliance-plugins/<id>/` | tmpfs（易失内存盘） | 每次开机重建，卸载时清空 | 已解压的插件运行时文件（`bin/`、`ui/`）与 `api.sock` |
| `/run/systemd/system/appliance-plugin-<id>.service` | tmpfs（易失内存盘） | 启用时由宿主模板生成，停用或卸载时删除 | 宿主生成的受控 systemd 单元文件 |

> [!IMPORTANT]
> 安装、配置、启用、停用或卸载插件后，Tier 1 配置更改仅先保存在内存中，Web 面板顶栏会出现「未保存」提示。在重启宿主机前，必须点击顶栏「保存到 U 盘」或运行 `save-config`，否则重启后插件注册状态和配置改动会丢失。

---

## 2. 插件包格式与安全限制

`.apkg` 是一个标准 gzip 压缩的 tar 归档（命名约定为 `<id>-<version>-<arch>.apkg`），归档内部必须使用相对路径且不得包含前导 `/`：

```text
<id>-<version>-<arch>.apkg
├── plugin.json             # 必填：v1 插件元数据与权限声明
├── manifest.sha256         # 必填：归档内全部受保护文件的 SHA-256 清单（必须包含 plugin.json）
├── manifest.sha256.sig     # 正式发布必填：对 manifest.sha256 的 Ed25519 独立签名
├── bin/                    # 可选：service / socket-service 可执行文件（解压后强制设为 0755）
└── ui/                     # 可选：自定义前端脚本与同源静态资产（解压后强制设为 0644）
```

宿主机解压与校验入口 `plugin_mgr.extract_and_verify_apkg()` 强制执行以下硬限制，任一项不满足即拒绝安装：

- **体积与成员上限**：压缩归档大小不得超过 `64 MiB`（`67108864` 字节），解压后累计体积不得超过 `192 MiB`（`201326592` 字节），归档成员总数不得超过 `512` 个。
- **路径与文件类型拦截**：拒绝绝对路径、`..` 路径穿越、重复文件名、符号链接、硬链接、字符设备、块设备与 FIFO 管道；解压时仅对 `bin/` 下的常规文件赋予 `0755`，其余常规文件一律赋予 `0644`，从机制上剥离 SUID、SGID 与 Sticky 位。
- **哈希完整性校验**：`manifest.sha256` 不能为空且必须列出 `plugin.json`；清单中每一条相对路径都必须存在于归档中且 SHA-256 摘要完全一致。
- **Fail-Closed Ed25519 签名校验**：宿主机使用内置公钥 `/usr/share/appliance/ota-pubkey.pem` 及 Tier 1 覆盖公钥 `/etc/appliance/ota-pubkey.pem` 校验 `manifest.sha256.sig`。缺少签名文件时默认拒绝，仅在用户显式二次确认传入 `allow_unsigned=True` 后放行本地测试包；**当存在损坏或伪造的签名文件时，即使传入 `allow_unsigned=True` 仍然拒绝安装**。
- **版本兼容性校验**：宿主机通过 `ota_mgr.compare_versions(current, min_appliance_version)` 比较版本号。当宿主机固件版本低于 `min_appliance_version` 时，在线安装直接拒绝；开机预加载阶段将其记录为 `paused_incompatible` 并跳过启动，不阻塞宿主机引导。

---

## 3. `plugin.json` 清单规范（`api_version: 1`）

### 3.1 顶层字段

| 字段名 | 类型 | 必填 | 默认值 | 允许值与格式限制 | 说明 |
| --- | --- | --- | --- | --- | --- |
| `id` | `string` | 是 | 无 | 正则 `^[a-z0-9][a-z0-9-]{1,31}$`（2 至 32 字符） | 插件唯一标识，同时用作目录名、systemd 单元名与 API 路由段 |
| `name` | `string` 或 `object` | 是 | 无 | 非空单行字符串（≤ 128 字符），或含 `en` / `zh` 至少一项的对象 | 插件展示名称；提供 `{ "en": "...", "zh": "..." }` 时随面板语言自动切换 |
| `version` | `string` | 是 | 无 | 正则 `^[0-9A-Za-z][0-9A-Za-z.+\-~]{0,31}$`（≤ 32 字符） | 插件版本号，例如 `1.0.0` |
| `api_version` | `integer` | 是 | 无 | 固定整数 `1` | 清单架构版本；布尔值或其他整数均被拒绝 |
| `run_mode` | `string` | 否 | `"config-only"` | `"config-only"`、`"service"`、`"socket-service"` | 插件运行模式 |
| `description` | `string` 或 `object` | 否 | 无 | 非空单行字符串（≤ 512 字符），或 `{ "en": "...", "zh": "..." }` | 插件简要说明 |
| `category` | `string` | 否 | `""` | 正则 `^[a-z0-9-]{1,32}$` | 商店分类标签，例如 `network`、`storage`、`monitoring` |
| `arch` | `string` | 否 | `"amd64"` | 正则 `^[a-z0-9_-]{1,16}$` | 目标架构标识，打包脚本用于生成 `.apkg` 文件名 |
| `min_appliance_version` | `string` | 否 | `""` | 同 `version` 格式（≤ 32 字符） | 要求的最低宿主机固件版本，例如 `v4.7.7` |
| `entrypoint` | `string` | 条件必填 | `null` | 相对路径，必须以 `bin/` 开头，禁止 `..` 或 `\` | `run_mode` 为 `service` 或 `socket-service` 时必填 |
| `args` | `array<string>` | 否 | `[]` | 最多 64 项；每项匹配 `^[A-Za-z0-9._/=@:%+,-]{1,256}$` | 传递给 `entrypoint` 的命令行参数；禁止空白、引号、分号等 shell 元字符 |
| `memory_max_mb` | `integer` | 否 | `64` | `16` 至 `512`（单位：MiB） | 直接写入 systemd 单元的 `MemoryMax=<memory_max_mb>M` |
| `run_user` | `string` | 否 | `"dynamic"` | `"dynamic"`、`"proxy"`、`"nobody"` | 运行账户；`"dynamic"` 对应 `DynamicUser=yes`，禁止指定 `root` |
| `capabilities` | `array<string>` | 否 | `[]` | 最多 8 项；仅允许 `CAP_NET_BIND_SERVICE`、`CAP_NET_ADMIN`、`CAP_NET_RAW` | 进程额外 Linux 能力白名单，同时写入 `CapabilityBoundingSet` 与 `AmbientCapabilities` |
| `firewall_ports` | `array<object>` | 否 | `[]` | 最多 32 项（字段结构见 3.2 节） | 插件启用时自动加入 nftables `input` 链的入站放行端口 |
| `ui_schema` | `array<object>` | 否 | `null` | 最多 64 项（字段结构见 3.3 节） | 声明式配置表单定义；配置后无需编写前端脚本 |
| `ui_script` | `string` | 否 | `null` | 相对 `.js` 路径，禁止 `..` 或 `\`，例如 `ui/panel.js` | 自定义前端扩展脚本，由面板按同源 `/static/plugins/<id>/` 加载 |
| `healthcheck` | `object` | 否 | `null` | 字段结构见 3.4 节 | 面板概览页查询运行态插件健康状态的探测配置 |
| `i18n` | `object` | 否 | `null` | 最多 8 个键值对，每项值 ≤ 512 字符的单行字符串 | 插件附加多语言文本映射 |

### 3.2 `firewall_ports` 条目字段

| 字段名 | 类型 | 必填 | 默认值 | 允许值与限制 | 说明 |
| --- | --- | --- | --- | --- | --- |
| `proto` | `string` | 是 | 无 | `"tcp"`、`"udp"` | 传输层协议 |
| `port` | `integer` | 是 | 无 | `1` 至 `65535` | 入站监听端口号 |
| `scope` | `string` | 否 | `"lan"` | `"lan"`、`"any"` | `"lan"` 仅放行 RFC 1918 私网与 IPv4/IPv6 链路本地源地址；`"any"` 放行任意来源 |
| `comment` | `string` | 否 | `""` | ≤ 48 字符（剔除 `"`、`\` 与换行） | 规则备注；实际写入 nftables 注释为 `plugin:<id>:<proto>:<port>`（附备注） |

宿主机仅对**已启用**插件生成防火墙入站规则，并在主表内附带 `counter plugin_fw {}` 计数器。插件子系统发生异常时，防火墙渲染自动降级为空插件规则，不会阻断主防火墙生效。

### 3.3 `ui_schema` 表单字段对象

| 字段名 | 类型 | 必填 | 默认值 | 允许值与限制 | 说明 |
| --- | --- | --- | --- | --- | --- |
| `key` | `string` | 是 | 无 | 正则 `^[A-Za-z][A-Za-z0-9_]{0,31}$`，同一清单内不得重复 | 保存到 `config.json` 的 JSON 键名 |
| `type` | `string` | 否 | `"string"` | `"string"`、`"text"`、`"textarea"`、`"number"`、`"boolean"`、`"password"`、`"select"` | 表单控件类型 |
| `label` | `string` | 否 | 同 `key` | 单行字符串（≤ 128 字符） | 界面字段展示名称 |
| `placeholder` | `string` | 否 | 无 | 单行字符串（≤ 128 字符） | 输入框占位提示文本 |
| `default` | `string \| number \| boolean` | 否 | 无 | 标量类型 | `config.json` 中缺少该键时的默认初值 |
| `options` | `array<string \| number>` | 否 | 无 | 最多 64 项标量 | `type` 为 `"select"` 时的候选项列表；全为数字时提交自动转回数值类型 |

### 3.4 `healthcheck` 对象字段

| 字段名 | 类型 | 必填 | 允许值与限制 | 说明 |
| --- | --- | --- | --- | --- |
| `type` | `string` | 是 | `"unix"`、`"tcp"`、`"http"` | 探测方式，单次超时固定 `3` 秒 |
| `target` | `string` | 条件必填 | 单行字符串（≤ 256 字符） | `unix` 模式必填 socket 路径；`tcp` / `http` 模式格式为 `host:port`（缺省 host 时使用 `127.0.0.1`） |
| `path` | `string` | 否 | 以 `/` 开头的单行路径（≤ 256 字符） | 仅 `http` 模式生效，默认 `/`；响应状态码在 `200` 至 `499` 之间视为健康 |

---

## 4. 后端服务、沙箱与 Unix Domain Socket 协议

### 4.1 systemd 白名单沙箱

宿主机绝不执行插件包内携带的 `.service` 文件。启用 `service` 或 `socket-service` 插件时，`plugin_mgr.render_plugin_systemd_unit()` 统一生成 `/run/systemd/system/appliance-plugin-<id>.service`，强制写入以下硬化配置：

```ini
[Unit]
Description=Appliance plugin: <id> (<name>)
After=network.target

[Service]
Type=simple
ExecStart=/run/appliance-plugins/<id>/<entrypoint> <args...>
Restart=on-failure
RestartSec=3
TimeoutStopSec=30
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/etc/appliance/plugins/<id> /run/appliance-plugins/<id>
MemoryMax=<memory_max_mb>M
LogNamespace=app-plugin-<id>
DynamicUser=yes
```

开发后台服务插件时，必须满足以下运行约束：

- **可写目录限制**：除 `/tmp`（由 `PrivateTmp=yes` 隔离）外，进程仅对 `/etc/appliance/plugins/<id>` 和 `/run/appliance-plugins/<id>` 具备写权限；配置文件路径固定为 `/etc/appliance/plugins/<id>/config.json`。
- **配置文件权限**：宿主创建的默认 `config.json` 权限为 `0600`。当 `run_user` 为 `"dynamic"` 时，若服务进程需要直接读取 `config.json`，请由插件通过宿主配置管理接口或将运行时所需的非敏感参数传入 `/run/appliance-plugins/<id>`，并在目标宿主机上实测文件访问权限〔动态用户读取 `0600` 配置文件的共享组方案待确认〕。
- **内存与日志隔离**：进程内存上限由 `MemoryMax` 硬限制，超出上限会被内核 OOM 终止，不影响主面板；标准输出与标准错误写入独立的易失性内存日志命名空间 `app-plugin-<id>`，不写入磁盘。

### 4.2 Unix Domain Socket 反向代理规范

当 `run_mode` 为 `"socket-service"` 时，插件进程应监听 `/run/appliance-plugins/<id>/api.sock` 并提供标准 HTTP/1.1 服务。宿主机 Web 面板在完成会话认证（`HttpOnly` Cookie）与 `Origin` 跨源校验后，将下列请求转发至该 socket：

- **请求路径映射**：客户端访问 `/api/plugins/<id>/x/<subpath>?<query>`，插件收到的请求路径为 `/<subpath>?<query>`。
- **支持方法**：`GET`、`POST`、`PUT`、`DELETE`。
- **请求头处理**：宿主机自动注入 `Host: localhost` 与 `X-Appliance-Plugin-Id: <id>`，并过滤 `connection`、`keep-alive`、`transfer-encoding`、`upgrade` 等逐跳头（hop-by-hop headers）。
- **体积与超时上限**：单次请求体不得超过 `8 MiB`（超限返回 `413`），插件单次响应体不得超过 `4 MiB`（超限拦截），单次转发超时固定为 `15` 秒。
- **错误状态码映射**：
  - `404`：插件未安装、非 `socket-service` 模式、路径非法或响应超出 `4 MiB` 限制。
  - `502`：`/run/appliance-plugins/<id>/api.sock` 不存在或连接被拒绝（插件未启动或崩溃）。
  - `504`：插件在 `15` 秒内未返回响应。

#### Rust 最小接入骨架

```rust
use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::UnixListener;

fn main() -> std::io::Result<()> {
    let sock_path = "/run/appliance-plugins/my-plugin/api.sock";
    let _ = fs::remove_file(sock_path);
    let listener = UnixListener::bind(sock_path)?;

    for stream in listener.incoming() {
        if let Ok(mut conn) = stream {
            let mut buf = [0u8; 4096];
            let _ = conn.read(&mut buf);
            let body = r#"{"ok":true,"service":"my-plugin"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = conn.write_all(resp.as_bytes());
        }
    }
    Ok(())
}
```

#### Go 最小接入骨架

```go
package main

import (
	"net"
	"net/http"
	"os"
)

func main() {
	sockPath := "/run/appliance-plugins/my-plugin/api.sock"
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		panic(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/ping", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"plugin":"` + r.Header.Get("X-Appliance-Plugin-Id") + `"}`))
	})
	panic(http.Serve(ln, mux))
}
```

---

## 5. 前端扩展与 `window.ApplianceSDK` 规范

宿主机 Web 面板强制执行内容安全策略 `Content-Security-Policy: script-src 'self'`，不包含 `'unsafe-inline'`。所有插件前端代码必须遵守以下安全边界：

- 禁止在生成的 HTML 模板中写入内联 `<script>` 标签。
- 禁止使用 `onclick=`、`onchange=`、`onload=` 等内联事件属性；所有按钮与表单交互必须通过 `data-action` / `data-change` 事件委托或 `addEventListener` 绑定。
- 禁止引用外部 CDN 的字体、图标或脚本（宿主机可能运行在无外网环境）。
- 优先复用面板已有的 Rosé Pine 语义 CSS 变量与组件类（`.card`、`.field`、`.btn`、`.badge`、`.row` 等），不硬编码明暗色值。

### 5.1 方式一：声明式 `ui_schema`（无需编写前端代码）

在 `plugin.json` 中提供 `ui_schema` 数组后，点击「配置」时面板内置的 `SchemaFormRenderer` 会自动渲染表单。保存时面板发送 `POST /api/plugins/config`，附带 `{ id, expected_revision, config }`；若配置同时被其他会话修改，后端返回 `409 REVISION_CONFLICT`，面板自动提示并重新加载最新配置。

当插件同时未提供 `ui_schema` 与 `ui_script` 时，配置弹窗回退为原始 JSON 编辑器。

### 5.2 方式二：自定义脚本 `ui_script`

当需要表格、状态轮询或调用 `socket-service` 接口时，可将脚本放入归档的 `ui/` 目录（例如 `ui/panel.js`），并在 `plugin.json` 中声明 `"ui_script": "ui/panel.js"`。

打开该插件配置弹窗时，面板动态创建同源 `<script src="/static/plugins/<id>/<relpath>">` 标签加载脚本。后端严格校验目标文件位于 `/run/appliance-plugins/<id>/ui/` 目录之内（`resolve().is_relative_to(ui_root)`），越界路径返回 `403`。

#### `window.ApplianceSDK` 冻结接口表

面板在 `js/core.js` 中暴露只读对象 `window.ApplianceSDK`：

| 成员 | 签名 | 说明 |
| --- | --- | --- |
| `api` | `api(url, opts?) => Promise<object>` | 宿主机封装的 JSON HTTP 客户端，自动携带同源 Cookie 与错误处理，支持 `opts.timeoutMs` |
| `esc` / `escHtml` | `esc(str) => string` | HTML 文本与属性转义函数，拼接模板字符串前必须对动态数据转义 |
| `confirmAction` | `confirmAction({ message, confirmText?, danger? }) => Promise<boolean>` | 统一样式确认弹窗（替代浏览器原生 `confirm()`） |
| `promptAction` | `promptAction(opts) => Promise<string \| null>` | 统一样式输入弹窗（替代浏览器原生 `prompt()`） |
| `showToast` | `showToast(kind, message)` | 顶部轻提示，`kind` 支持 `"ok"`、`"warn"`、`"err"` |
| `Pollers` | `{ register, start, stop, pruneInactive, ... }` | 统一轮询调度器，切出当前页面时自动暂停非活动轮询 |
| `SearchSelect` | `{ close(), refresh() }` | 搜索下拉组件辅助控制 |
| `t` | `t(key) => string` | 读取宿主当前语言的国际化文案 |
| `registerActions` | `registerActions(map)` | 将 `{ actionName: (args, el, ev) => void }` 注册到全局 `data-action` 委托表 |
| `registerPlugin` | `registerPlugin(pluginId, { mount, unmount }) => boolean` | 注册插件视图生命周期回调 |
| `getPlugin` | `getPlugin(pluginId) => { mount, unmount } \| null` | 获取已注册的插件生命周期对象 |

#### `mount(container, ctx)` 上下文与 `unmount()` 规范

脚本加载后，面板调用 `mount(container, ctx)`，其中 `ctx` 包含以下属性：

- `ctx.id`：插件 ID 字符串。
- `ctx.meta`：`/api/plugins/overview` 返回的插件元数据对象。
- `ctx.apiPrefix`：Unix Socket 反向代理前缀，固定为 `"/api/plugins/" + id + "/x"`。
- `ctx.getConfig()`：调用 `GET /api/plugins/config?id=<id>`，返回 `{ ok, id, config, revision }`。
- `ctx.saveConfig(payload)`：调用 `POST /api/plugins/config` 并自动刷新顶栏未保存状态提示；调用方应传入 `{ expected_revision, config }`。
- `ctx.sdk`：指向 `window.ApplianceSDK`。

当配置弹窗关闭或切换到其他插件时，面板自动调用 `unmount()`。插件必须在 `unmount()` 中清理自己创建的定时器、轮询器与额外事件监听，避免内存泄漏。

#### 自定义脚本示例（`ui/panel.js`）

```js
(() => {
  let timer = null;

  window.ApplianceSDK.registerActions({
    myPlugPing: async () => {
      try {
        const res = await window.ApplianceSDK.api("/api/plugins/my-plugin/x/v1/ping");
        window.ApplianceSDK.showToast("ok", "响应正常：" + JSON.stringify(res));
      } catch (e) {
        window.ApplianceSDK.showToast("err", e.message);
      }
    },
  });

  window.ApplianceSDK.registerPlugin("my-plugin", {
    async mount(container, ctx) {
      const cfg = await ctx.getConfig();
      container.innerHTML =
        `<div class="row" style="justify-content:space-between; margin-bottom:10px;">` +
        `<span class="muted mono">revision: ${ctx.sdk.esc(cfg.revision || "-")}</span>` +
        `<button type="button" class="btn btn-secondary btn-sm" data-action="myPlugPing">测试接口</button>` +
        `</div>`;
    },
    unmount() {
      if (timer) {
        clearInterval(timer);
        timer = null;
      }
    },
  });
})();
```

---

## 6. 打包、签名、安装与商店发布步骤

### 6.1 使用 `tools/build-plugin-pkg.sh` 打包并签名

#### 前置条件

- 宿主机或构建机已安装 `bash`、`python3`、`sha256sum`、`tar` 与 `openssl`。
- 插件源码目录中已准备好有效的 `plugin.json`（若为 `service` / `socket-service`，`bin/` 下已放入目标架构静态可执行文件）。
- 正式发布时，已通过 `tools/ota-keygen.sh` 在仓库外部生成 Ed25519 私钥（默认路径 `/root/.config/debian-kvm-live/ota-signing.key`，权限 `0600`），且对应公钥已写入宿主机内置公钥或 Tier 1 覆盖公钥。

#### 风险与限制

- 严禁将 Ed25519 私钥文件提交到 Git 仓库或放入 `.apkg` 归档。
- 打包脚本默认采用 Fail-Closed 策略：未提供可读的 `OTA_SIGNING_KEY` 且未设置 `ALLOW_UNSIGNED_PLUGIN=1` 时，脚本直接报错退出。
- 使用 `ALLOW_UNSIGNED_PLUGIN=1` 生成的未签名包仅供本地开发验证，Fail-Closed 宿主机默认拒绝安装，需要用户在界面中二次确认放行。

#### 操作步骤

1. 在仓库根目录执行正式签名打包命令（以参考插件 `examples/plugins/hello-ddns` 为例）：

   ```bash
   OTA_SIGNING_KEY=/root/.config/debian-kvm-live/ota-signing.key \
     bash tools/build-plugin-pkg.sh examples/plugins/hello-ddns /tmp/plugin-dist
   ```

   仅本地开发测试且无签名私钥时，改用未签名开关：

   ```bash
   ALLOW_UNSIGNED_PLUGIN=1 \
     bash tools/build-plugin-pkg.sh examples/plugins/hello-ddns /tmp/plugin-dist
   ```

2. 检查命令输出。脚本依次调用 `plugin_mgr.validate_plugin_manifest()` 校验 `plugin.json`、过滤 `.git` / `__pycache__` / `*.pyc` / 旧清单文件、生成排序后的 `manifest.sha256`、执行 Ed25519 签名，并输出最终归档路径与 SHA-256 摘要。

#### 预期结果

目标目录中生成两份文件：

- `<id>-<version>-<arch>.apkg`
- `<id>-<version>-<arch>.apkg.sha256`

#### 失败停止与恢复

- 输出 `plugin.json validation failed: ...` 时，停止打包，按报错字段对照第 3 节修正 `plugin.json` 后重试。
- 输出 `OTA signing key required` 时，检查 `OTA_SIGNING_KEY` 路径与读取权限；本地测试请显式设置 `ALLOW_UNSIGNED_PLUGIN=1`。

### 6.2 通过 Web 面板安装与持久化

1. 登录宿主机 Web 管理面板，在左侧导航选择「插件」，进入「已安装」子页。
2. 在「本地 `.apkg` 包」卡片选择打包生成的 `.apkg` 文件，按需勾选「安装后启用」，点击「上传并安装」。
3. 若上传的是未签名测试包，面板弹出危险操作确认框；仅在确认包来源可信时点击「仍要安装未签名包」。
4. 安装完成后，面板列表显示新插件卡片，同时顶栏显示「未保存」提示（归类为「应用插件」）。
5. 点击插件卡片的「配置」填写参数并保存；若需长期保留，点击顶栏「保存到 U 盘」将 Tier 1 注册表与配置写入持久化分区。

### 6.3 发布远程插件商店目录（`catalog.json`）

远程插件商店由一份静态 JSON 文件 `catalog.json` 和同路径下的 Ed25519 独立签名文件 `catalog.json.sig` 组成。

#### `catalog.json` 结构示例

```json
{
  "schema_version": 1,
  "items": [
    {
      "id": "hello-ddns",
      "name": { "en": "Hello DDNS", "zh": "Hello DDNS 动态域名" },
      "version": "1.0.0",
      "description": { "en": "Reference DDNS plugin", "zh": "参考动态域名示例插件" },
      "category": "network",
      "run_mode": "config-only",
      "memory_max_mb": 32,
      "min_appliance_version": "v4.7.7",
      "url": "https://example.com/plugins/hello-ddns-1.0.0-amd64.apkg"
    }
  ]
}
```

#### 目录限制与签名步骤

- `items` 列表最多包含 `256` 项，单个 `catalog.json` 下载上限为 `4 MiB`。
- 每项 `id` 必须符合 `^[a-z0-9][a-z0-9-]{1,31}$`，`url` 必须使用 `http://` 或 `https://`。
- 发布前使用与固件一致的 Ed25519 私钥生成独立签名：

  ```bash
  openssl pkeyutl -sign -inkey /root/.config/debian-kvm-live/ota-signing.key \
    -rawin -in catalog.json -out catalog.json.sig
  ```

- 将 `catalog.json`、`catalog.json.sig` 与各 `.apkg` 文件部署到 HTTPS 静态服务器后，在 Web 面板「插件 → 插件商店」填入「目录地址」（可选填「镜像前缀」）并点击右上角「保存设置」。

---

## 7. 管理接口与错误码参考

以下所有管理接口均要求已完成会话登录（未登录返回 `401`）；所有写操作（`POST`、`PUT`、`DELETE`）均校验同源 `Origin`（跨源返回 `403`）。

| 方法与路径 | 关键参数 | 成功响应（`200`） | 典型错误与恢复方式 |
| --- | --- | --- | --- |
| `GET /api/plugins/overview` | 无 | `{ ok, host_version, plugins, catalog_url, mirror_prefix, memory_budget }` | `500`：检查 `appliance-web.service` 日志 |
| `GET /api/plugins/catalog` | 查询参数可选 `url`、`mirror`、`allow_unsigned` | 未配置目录地址时返回 `{ ok: true, source: "local", items: [] }`；配置后返回 `{ ok, source, items, signature }` | `400`：目录地址无效、网络不可达、JSON 语法错误或 Ed25519 验签未通过 |
| `GET /api/plugins/config?id=<id>` | 查询参数 `id`（必填） | `{ ok, id, config, revision }` | `404`：插件 ID 格式有误或尚未安装 |
| `POST /api/plugins/config` | JSON `{ id, expected_revision, config }`（兼容 `revision`） | `{ ok, id, revision }` | `400`：非 JSON 对象或超过 `256 KiB` 上限；`409`（`code: "REVISION_CONFLICT"`）：重新调用 `GET /api/plugins/config` 获取最新 `revision` 后重试 |
| `POST /api/plugins/settings` | JSON `{ catalog_url, mirror_prefix }` | `{ ok, catalog_url, mirror_prefix }` | `400`：地址未使用 `http://` 或 `https://` |
| `POST /api/plugins/install-url` | JSON `{ url, mirror_prefix?, allow_unsigned?, persist_usb?, enable? }` | `{ ok, id, version, run_mode, enabled, started, usb_persist, signature, sha256, file_count }` | `400`：下载超限、清单校验失败、缺少或损坏签名、宿主版本低于 `min_appliance_version` |
| `PUT /api/plugins/upload` | 原始二进制 `.apkg` 请求体；查询参数 `enable=0\|1`、`allow_unsigned=0\|1` | 同 `/api/plugins/install-url` | `411`：缺少 `Content-Length`；`413`：包体积超过 `64 MiB`；`400`：上传中断、解压校验或签名未通过 |
| `POST /api/plugins/action` | JSON `{ id, action }`，`action` 限 `enable` / `disable` / `start` / `stop` / `restart` | `{ ok, id, action, ... }` | `400`：插件未安装、`config-only` 插件调用启停动作或 `systemctl` 执行失败 |
| `POST /api/plugins/uninstall` | JSON `{ id, purge_config? }` | `{ ok, id, removed_unit, purged_config, message }` | `404`：插件未安装 |
| `GET\|POST\|PUT\|DELETE /api/plugins/<id>/x/<subpath>` | 原始请求体（≤ `8 MiB`）与查询参数 | 原样返回插件 HTTP 状态码、响应头与响应体（≤ `4 MiB`） | `404`：插件未安装或非 `socket-service`；`413`：请求体超限；`502`：socket 不可用；`504`：插件 15 秒超时 |
| `GET /static/plugins/<id>/<relpath>` | 路径参数 `id`、`relpath` | 返回 `/run/appliance-plugins/<id>/ui/` 下的静态文件（`Cache-Control: no-cache`） | `403`：路径越出 `ui/` 目录；`404`：插件未安装或文件不存在 |

---

## 8. 故障排查指南

排查期间不要手动删除 `/run/appliance-plugins/<id>` 下的文件，以免丢失运行现场证据。按以下顺序优先执行低风险、只读检查。

### 8.1 上传或拉取 `.apkg` 报错「signature required」或验签失败

1. **查看错误信息**：区分「缺少签名（`manifest.sha256.sig missing`）」与「签名校验未通过（`signature verification failed`）」。
2. **检查宿主公钥**：在宿主机执行 `ls -l /usr/share/appliance/ota-pubkey.pem /etc/appliance/ota-pubkey.pem`，确认至少存在一份有效 PEM 公钥。
3. **检查归档内容**：在构建机执行 `tar -tzf <pkg>.apkg`，确认根目录包含 `plugin.json`、`manifest.sha256` 与 `manifest.sha256.sig`。
4. **判断与恢复**：
   - 若归档缺少 `.sig` 且属于本地开发包，可在面板二次确认未签名安装，或使用 `OTA_SIGNING_KEY` 重新签名打包。
   - 若 `.sig` 存在但报错 `signature verification failed`，说明签名私钥与宿主机内置公钥不匹配，或归档在签名后被修改；必须使用与宿主机公钥成对的私钥重新打包，不要尝试通过 `allow_unsigned=1` 绕过（宿主对损坏签名恒定拒绝）。

### 8.2 `service` / `socket-service` 启动失败或反向代理返回 `502` / `504`

1. **查看插件单元状态**：

   ```bash
   systemctl status appliance-plugin-<id>.service --no-pager
   ```

2. **查看插件独立内存日志**：

   ```bash
   journalctl --namespace=app-plugin-<id> -n 100 --no-pager
   ```

3. **检查运行时文件与 socket**：

   ```bash
   ls -la /run/appliance-plugins/<id>/ /run/appliance-plugins/<id>/bin/
   ```

4. **判断与恢复**：
   - 若 `status` 显示 `OOMKilled`，说明进程超过 `memory_max_mb` 上限；优化插件内存占用或将 `plugin.json` 的 `memory_max_mb` 调高（最高 `512`）后重新打包。
   - 若日志显示 `Permission denied`，检查进程是否尝试写入 `/etc/appliance/plugins/<id>` 与 `/run/appliance-plugins/<id>` 之外的路径，或缺少白名单能力（`CAP_NET_BIND_SERVICE` / `CAP_NET_ADMIN` / `CAP_NET_RAW`）。
   - 若 `api.sock` 不存在，确认二进制确实绑定到 `/run/appliance-plugins/<id>/api.sock`，并在启动绑定前先移除残留旧 socket 文件。
   - 若接口返回 `504`，说明插件未在 `15` 秒内回写完整 HTTP 响应，检查插件是否存在阻塞操作或未写入 `Content-Length` / `Connection: close`。

### 8.3 重启宿主机后插件消失或未自动启动

1. **检查开机预加载状态**：查看 `/run/appliance-preload-status.json` 中的 `plugins`、`plugins_paused` 与 `warnings` 字段。
2. **检查持久化配置**：查看 `/etc/appliance/plugins.json` 中是否包含该插件条目及 `"enabled": true`。
3. **判断与恢复**：
   - 若 `/etc/appliance/plugins.json` 中无该插件记录，说明安装后未执行「保存到 U 盘」；重新安装后点击顶栏「保存到 U 盘」。
   - 若该插件出现在 `plugins_paused` 列表，说明宿主机当前固件版本低于插件的 `min_appliance_version`；升级宿主机固件或更换兼容版本的插件包。
   - 若 `warnings` 提示 `failed SHA-256`，说明持久化分区 `/v2/plugins/<id>.apkg` 与 `.sha256` 校验不一致；重新上传安装覆盖即可。

### 8.4 自定义 `ui_script` 页面空白或按钮无响应

1. 打开浏览器开发者工具的「控制台（Console）」与「网络（Network）」面板。
2. 检查 `/static/plugins/<id>/<relpath>` 请求状态码是否为 `200`；若为 `404` 或 `403`，核对 `plugin.json` 的 `ui_script` 路径是否确实位于归档 `ui/` 目录内。
3. 若控制台出现 `Refused to execute inline script` 或 `Refused to execute inline event handler`，说明脚本中存在违反 CSP `script-src 'self'` 的内联脚本或 `on*=` 属性，改用 `window.ApplianceSDK.registerActions()` 与 `data-action` 委托后重新打包。
