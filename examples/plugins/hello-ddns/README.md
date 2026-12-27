# hello-ddns 参考插件示例

本目录提供 v5 统一插件框架的最小可打包参考示例，演示 `config-only` 模式下的全部声明式 `ui_schema` 字段类型（`text`、`password`、`number`、`boolean`、`select`、`textarea`）。完整的字段规范、Unix Domain Socket 协议、`window.ApplianceSDK` 接口与故障排查见[《v5 插件开发手册》](../../../docs/PLUGIN_DEVELOPMENT.md)。

## 目录内容

- `plugin.json`：v1 插件清单（`id: "hello-ddns"`、`run_mode: "config-only"`、`min_appliance_version: "v4.7.7"`），包含中英双语 `name` / `description` 与 6 个表单字段定义。

## 打包与签名

前置条件：已安装 `bash`、`python3`、`sha256sum`、`tar` 与 `openssl`；正式签名需持有仓库外的 Ed25519 私钥（由 `tools/ota-keygen.sh` 生成）。

1. 在仓库根目录执行正式签名打包：

   ```bash
   OTA_SIGNING_KEY=/root/.config/debian-kvm-live/ota-signing.key \
     bash tools/build-plugin-pkg.sh examples/plugins/hello-ddns /tmp/plugin-dist
   ```

   仅本地测试且无私钥时，使用未签名开关（Fail-Closed 宿主机默认拒绝安装，需在 Web 面板二次确认放行）：

   ```bash
   ALLOW_UNSIGNED_PLUGIN=1 \
     bash tools/build-plugin-pkg.sh examples/plugins/hello-ddns /tmp/plugin-dist
   ```

2. 确认 `/tmp/plugin-dist/` 下已生成 `hello-ddns-1.0.0-amd64.apkg` 与 `hello-ddns-1.0.0-amd64.apkg.sha256`。

打包脚本会自动调用 `plugin_mgr.validate_plugin_manifest()` 校验 `plugin.json`，生成排序后的 `manifest.sha256`，并对清单执行 Ed25519 独立签名（`manifest.sha256.sig`）。

## 安装与验证

1. 打开宿主机 Web 面板，进入左侧「插件 → 已安装」。
2. 在「本地 `.apkg` 包」卡片选择 `hello-ddns-1.0.0-amd64.apkg`，点击「上传并安装」。
3. 点击插件卡片的「配置」，验证 `SchemaFormRenderer` 自动渲染的 6 类字段及保存回显。
4. 如需在重启后保留安装记录与配置，点击面板顶栏「保存到 U 盘」。

## 扩展为 Rust / Go 后台服务插件

若需将示例扩展为带后台进程与自定义界面的 `socket-service` 插件：

1. 在 `plugin.json` 中设置 `"run_mode": "socket-service"` 与 `"entrypoint": "bin/hello-ddns"`，将编译好的静态二进制放入 `bin/hello-ddns`。
2. 让后台进程监听 `/run/appliance-plugins/hello-ddns/api.sock` 并响应标准 HTTP 请求（由面板经 `/api/plugins/hello-ddns/x/<subpath>` 鉴权转发）。
3. 如需自定义交互界面，在 `ui/panel.js` 中调用 `window.ApplianceSDK.registerPlugin("hello-ddns", { mount, unmount })` 并在 `plugin.json` 中声明 `"ui_script": "ui/panel.js"`；完整示例与安全约束见[《v5 插件开发手册》](../../../docs/PLUGIN_DEVELOPMENT.md)。
