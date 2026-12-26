# hello-ddns — v5 插件开发参考示例 / Reference Plugin Example

演示 v5 统一插件框架（规格见 `docs/designs/v5-plugin-framework.md`）的两种扩展形态：
Demonstrates both extension shapes of the v5 plugin framework (spec:
`docs/designs/v5-plugin-framework.md`):

1. **config-only + 声明式 `ui_schema`**（本目录）：零前端代码，面板自动渲染表单并以
   `expected_revision` 乐观锁保存配置。
   **config-only + declarative `ui_schema`** (this directory): zero frontend code —
   the panel renders the form automatically and saves with `expected_revision`
   optimistic locking.
2. **`service` / `socket-service` + 自定义 `ui/` 脚本**：任意语言实现的单二进制进程，
   通过 `window.ApplianceSDK` 挂载同源自定义 UI（见下文）。
   **`service` / `socket-service` + custom `ui/` script**: a single static binary in
   any language, with a same-origin custom UI mounted through
   `window.ApplianceSDK` (see below).

## 打包与签名 / Packaging & Signing

```bash
# 正式发布（Fail-Closed）：必须持有仓库外的 Ed25519 私钥
# Official release (fail-closed): an out-of-repo Ed25519 private key is required
OTA_SIGNING_KEY=/root/.config/debian-kvm-live/ota-signing.key \
  bash tools/build-plugin-pkg.sh examples/plugins/hello-ddns dist/
# -> dist/hello-ddns-1.0.0-amd64.apkg (+ .apkg.sha256)

# 本地测试逃生门（产物默认会被 fail-closed 宿主机拒绝安装）
# Local-testing escape hatch (the appliance rejects the result by default)
ALLOW_UNSIGNED_PLUGIN=1 bash tools/build-plugin-pkg.sh examples/plugins/hello-ddns dist/
```

打包器会：校验 `plugin.json`（复用运行时 `plugin_mgr.validate_plugin_manifest`）、
剔除 `.git`/`__pycache__`/`*.pyc`/旧签名产物、生成确定性排序的 `manifest.sha256`
（包含 `plugin.json` 自身）、用 `openssl pkeyutl -sign -rawin` 对清单做 Ed25519
独立签名，最后压成相对路径、无 `/` 前缀的 gzip tar（`bin/*` 保持可执行位）。

The packager validates `plugin.json` with the runtime validator, strips
`.git`/`__pycache__`/`*.pyc`/stale signature artifacts, writes a deterministic
sorted `manifest.sha256` (covering `plugin.json` itself), signs it with
`openssl pkeyutl -sign -rawin` (Ed25519), and packs a relative-path gzip tar
(`bin/*` stays executable).

安装：Web 面板「插件 → 已安装」上传 `.apkg`，或配置目录后经商店安装；开机时
`pm_boot` 从 Tier 3 `/v2/plugins/` 校验 SHA-256 并解压到
`/run/appliance-plugins/<id>/`。

Install via the Web UI (Plugins → Installed → upload `.apkg`) or through the
store; at boot `pm_boot` verifies the SHA-256 from Tier 3 `/v2/plugins/` and
extracts to `/run/appliance-plugins/<id>/`.

## Rust/Go socket-service 插件如何接入 / Socket-service integration

`run_mode: "socket-service"` 的插件在 systemd 沙箱内运行（`DynamicUser`、
`ProtectSystem=strict`、`MemoryMax`、`LogNamespace=app-plugin-<id>`），必须监听
Unix Domain Socket **`/run/appliance-plugins/<id>/api.sock`**，以 HTTP 语义响应面板
经 `/api/plugins/<id>/x/<subpath>` 反向代理转发的请求（注入头
`X-Appliance-Plugin-Id`；请求体 ≤ 8 MiB，响应体 ≤ 4 MiB）。

A `run_mode: "socket-service"` plugin runs inside the systemd sandbox
(`DynamicUser`, `ProtectSystem=strict`, `MemoryMax`, `LogNamespace=app-plugin-<id>`)
and MUST serve HTTP semantics on the Unix domain socket
**`/run/appliance-plugins/<id>/api.sock`**, which the panel proxies via
`/api/plugins/<id>/x/<subpath>` (header `X-Appliance-Plugin-Id` injected; request
body ≤ 8 MiB, response body ≤ 4 MiB).

Rust（std 即可，或任意静态单文件框架）示例骨架 / skeleton:

```rust
// bin/hello-ddns 的 main()：绑定 /run/appliance-plugins/hello-ddns/api.sock
use std::os::unix::net::UnixListener;
fn main() {
    let path = "/run/appliance-plugins/hello-ddns/api.sock";
    let _ = std::fs::remove_file(path);
    let l = UnixListener::bind(path).expect("bind api.sock");
    for stream in l.incoming() { /* 解析 HTTP 请求并回写响应 */ }
}
```

Go 同理：`net.Listen("unix", "/run/appliance-plugins/<id>/api.sock")` + `http.Serve`。

前端扩展（可选）：在 `plugin.json` 声明 `"ui_script": "ui/panel.js"`，脚本经同源
`/static/plugins/<id>/ui/panel.js` 加载（严格 CSP，零内联 JS），调用
`window.ApplianceSDK` 完成交互：

Frontend extension (optional): declare `"ui_script": "ui/panel.js"` in
`plugin.json`; the script loads same-origin (strict CSP, zero inline JS) and uses
`window.ApplianceSDK`:

```js
window.ApplianceSDK.registerActions({ helloRefresh: () => { /* ... */ } });
window.ApplianceSDK.registerPlugin("hello-ddns", {
  mount(container, ctx) {
    // ctx = { id, meta, apiPrefix: "/api/plugins/hello-ddns/x",
    //         getConfig, saveConfig, sdk }
    // 交互一律走 data-action 委托（ApplianceSDK.registerActions），禁止 on*= 句柄。
  },
  unmount() { /* 清理定时器 / 事件 */ },
});
```

`manifest.sha256.sig` 由宿主以 Fail-Closed 方式校验：签名损坏或伪造时即便
`allow_unsigned=1` 也一律拒绝；`min_appliance_version` 高于宿主版本时在线安装直接
拒绝。`manifest.sha256.sig` is verified fail-closed by the host: a corrupt or
forged signature is rejected even with `allow_unsigned=1`; a
`min_appliance_version` above the host firmware blocks online installation.
