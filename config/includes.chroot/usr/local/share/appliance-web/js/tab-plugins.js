// v5 unified plugin framework frontend (P2): the Plugins tab — installed
// plugin management with local .apkg upload, declarative ui_schema forms,
// custom ui_script mounting through window.ApplianceSDK, and the remote
// plugin store (catalog / mirror settings / search / install). Classic
// script (no modules, no bundler), strict CSP script-src 'self': every
// interaction rides through data-action/data-change delegation registered
// via ApplianceSDK.registerActions or plain addEventListener — zero inline
// <script> and zero on*= handler attributes. Spec:
// docs/designs/v5-plugin-framework.md §5-6.

  // ---- localized text helpers (plugin name/description may be {en, zh}) ----
  function _plugLocText(val) {
    if (val && typeof val === "object") return String(val[lang] || val.en || val.zh || "").trim();
    return String(val == null ? "" : val);
  }

  // ==================== declarative ui_schema form renderer ====================
  const SchemaFormRenderer = (() => {
    const _inputId = (key) => "plugf_" + key;

    function _fieldHtml(field, config) {
      const key = String(field.key || "");
      const type = String(field.type || "string");
      const label = field.label ? String(field.label) : key;
      const has = config && Object.prototype.hasOwnProperty.call(config, key);
      const val = has ? config[key] : (field.default !== undefined ? field.default : "");
      const ph = field.placeholder ? ` placeholder="${esc(String(field.placeholder))}"` : "";
      if (type === "boolean") {
        const checked = val === true || val === "true" || val === 1 || val === "1";
        return `<div class="field"><label class="check-row">`
          + `<input type="checkbox" id="${_inputId(key)}" data-plug-key="${esc(key)}" data-plug-type="boolean"${checked ? " checked" : ""}>`
          + `<span>${esc(label)}</span></label></div>`;
      }
      const attrs = `id="${_inputId(key)}" data-plug-key="${esc(key)}" data-plug-type="${esc(type)}"`;
      let ctrl;
      if (type === "textarea") {
        ctrl = `<textarea class="mono" rows="4" ${attrs}${ph}>${esc(String(val == null ? "" : val))}</textarea>`;
      } else if (type === "number") {
        ctrl = `<input type="number" step="any" ${attrs}${ph} value="${esc(String(val == null ? "" : val))}">`;
      } else if (type === "password") {
        ctrl = `<input type="password" autocomplete="new-password" ${attrs}${ph} value="${esc(String(val == null ? "" : val))}">`;
      } else if (type === "select") {
        const opts = Array.isArray(field.options) ? field.options : [];
        const numeric = opts.length > 0 && opts.every((o) => typeof o === "number");
        const cur = String(val == null ? "" : val);
        ctrl = `<select ${attrs}${numeric ? ' data-plug-num="1"' : ""}>`
          + opts.map((o) => `<option value="${esc(String(o))}"${String(o) === cur ? " selected" : ""}>${esc(String(o))}</option>`).join("")
          + `</select>`;
      } else {
        ctrl = `<input type="text" ${attrs}${ph} value="${esc(String(val == null ? "" : val))}">`;
      }
      return `<div class="field"><label class="lbl" for="${_inputId(key)}">${esc(label)}</label>${ctrl}</div>`;
    }

    function renderPluginSchemaForm(container, schema, config) {
      if (!container) return;
      const fields = Array.isArray(schema) ? schema : [];
      container.innerHTML = fields.map((f) => _fieldHtml(f, config || {})).join("");
    }

    function collectPluginSchemaForm(container, schema) {
      const out = {};
      if (!container) return out;
      (Array.isArray(schema) ? schema : []).forEach((field) => {
        const key = String(field.key || "");
        if (!key) return;
        const el = container.querySelector('[data-plug-key="' + key + '"]');
        if (!el) return;
        const type = String(field.type || "string");
        if (type === "boolean") { out[key] = Boolean(el.checked); return; }
        const raw = String(el.value == null ? "" : el.value);
        if (type === "number") {
          const trimmed = raw.trim();
          if (trimmed === "") { out[key] = null; return; }
          const n = Number(trimmed);
          out[key] = Number.isFinite(n) ? n : null;
          return;
        }
        if (type === "select" && el.getAttribute("data-plug-num") === "1") {
          const trimmed = raw.trim();
          const n = Number(trimmed);
          out[key] = (trimmed !== "" && Number.isFinite(n)) ? n : trimmed;
          return;
        }
        out[key] = raw.trim();
      });
      return out;
    }

    return { renderPluginSchemaForm, collectPluginSchemaForm };
  })();

  // ==================== custom ui_script dynamic loader ====================
  // Same-origin plugin scripts are appended as <script src> (CSP 'self'
  // allows same-origin sources; zero inline JS). The plugin registers its
  // lifecycle via ApplianceSDK.registerPlugin(id, { mount, unmount }); the
  // host then invokes mount(container, ctx) with the documented context.
  const plugUiScriptsLoaded = new Set();

  async function mountPluginCustomUi(container, plugin) {
    if (!container || !plugin) return;
    // Tear down any previously mounted plugin UI in this container first.
    if (typeof container._applianceUnmount === "function") {
      try { container._applianceUnmount(); } catch (_) {}
    }
    container._applianceUnmount = null;
    container.innerHTML = "";

    let rel = String(plugin.ui_script || "").trim();
    if (rel.startsWith("ui/")) rel = rel.slice(3);
    const src = "/static/plugins/" + encodeURIComponent(plugin.id) + "/"
      + rel.split("/").filter(Boolean).map(encodeURIComponent).join("/");
    if (!plugUiScriptsLoaded.has(src)) {
      await new Promise((resolve, reject) => {
        const s = document.createElement("script");
        s.src = src;
        s.addEventListener("load", () => resolve());
        s.addEventListener("error", () => reject(new Error(L(`插件界面脚本加载失败：${src}`, `Failed to load the plugin UI script: ${src}`))));
        container.appendChild(s);
      });
      plugUiScriptsLoaded.add(src);
    }

    const lc = window.ApplianceSDK && typeof window.ApplianceSDK.getPlugin === "function"
      ? window.ApplianceSDK.getPlugin(plugin.id) : null;
    const ctx = {
      id: plugin.id,
      meta: plugin,
      apiPrefix: "/api/plugins/" + plugin.id + "/x",
      getConfig: async () => api("/api/plugins/config?id=" + encodeURIComponent(plugin.id)),
      saveConfig: async (payload) => {
        const res = await api("/api/plugins/config", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(Object.assign({ id: plugin.id }, payload || {})),
        });
        refreshOverview();
        return res;
      },
      sdk: window.ApplianceSDK,
    };
    if (lc && typeof lc.mount === "function") {
      await lc.mount(container, ctx);
    }
    container._applianceUnmount = () => {
      if (lc && typeof lc.unmount === "function") {
        try { lc.unmount(); } catch (_) {}
      }
    };
  }

  // ==================== installed plugins subtab ====================
  let plugOverviewCache = null;

  async function loadPluginsInstalledTab() {
    hideAlert("plugInstalledMsg");
    try {
      const data = await api("/api/plugins/overview");
      plugOverviewCache = data;
      renderPluginsInstalled(data);
    } catch (e) {
      showAlert("plugInstalledMsg", "err", e.message);
    }
  }

  function _plugInstalledCard(p) {
    const pid = String(p.id || "");
    const name = esc(_plugLocText(p.name) || pid);
    const desc = _plugLocText(p.description);
    const isSvc = String(p.run_mode || "config-only") !== "config-only";
    const badges = [
      `<span class="badge mono">v${esc(p.version || "?")}</span>`,
      `<span class="badge mono">${esc(p.run_mode || "config-only")}</span>`,
      p.enabled
        ? `<span class="badge ok">${esc(t("plug_st_enabled"))}</span>`
        : `<span class="badge warn">${esc(t("plug_st_disabled"))}</span>`,
    ];
    if (isSvc) {
      badges.push(p.active
        ? `<span class="badge ok">${esc(t("plug_st_active"))}</span>`
        : `<span class="badge warn">${esc(t("plug_st_stopped"))}</span>`);
    }
    if (p.compatible === false) {
      badges.push(`<span class="badge err">${esc(t("plug_incompat"))}</span>`);
    }
    const stats = [
      `<span class="muted mono">${esc(fmtSize(p.memory_current_bytes || 0))} / ${esc(p.memory_max_mb || 64)} MB</span>`,
    ];
    if (p.health && p.health.checked) {
      stats.push(p.health.ok
        ? `<span class="badge ok">${esc(t("plug_health_ok"))}</span>`
        : `<span class="badge err" title="${esc(p.health.detail || "")}">${esc(t("plug_health_bad"))}</span>`);
    }
    (Array.isArray(p.firewall_ports) ? p.firewall_ports : []).forEach((fp) => {
      const tip = `${String(fp.comment || "")}${fp.scope === "any" ? " · any" : " · lan"}`.trim();
      stats.push(`<span class="badge mono"${tip ? ` title="${esc(tip)}"` : ""}>${esc(fp.proto)}/${esc(fp.port)}</span>`);
    });
    const acts = [];
    if (p.enabled) {
      acts.push(`<button type="button" class="btn btn-secondary btn-sm" data-action="plugDisable" data-arg="${esc(pid)}">${esc(t("plug_btn_disable"))}</button>`);
    } else {
      acts.push(`<button type="button" class="btn btn-primary btn-sm" data-action="plugEnable" data-arg="${esc(pid)}">${esc(t("plug_btn_enable"))}</button>`);
    }
    if (isSvc) {
      acts.push(`<button type="button" class="btn btn-secondary btn-sm" data-action="plugStart" data-arg="${esc(pid)}">${esc(t("plug_btn_start"))}</button>`);
      acts.push(`<button type="button" class="btn btn-secondary btn-sm" data-action="plugStop" data-arg="${esc(pid)}">${esc(t("plug_btn_stop"))}</button>`);
      acts.push(`<button type="button" class="btn btn-secondary btn-sm" data-action="plugRestart" data-arg="${esc(pid)}">${esc(t("plug_btn_restart"))}</button>`);
    }
    acts.push(`<button type="button" class="btn btn-secondary btn-sm" data-action="plugConfig" data-arg="${esc(pid)}">${esc(t("plug_btn_config"))}</button>`);
    acts.push(`<button type="button" class="btn btn-danger btn-sm" data-action="plugUninstall" data-arg="${esc(pid)}">${esc(t("plug_btn_uninstall"))}</button>`);
    return `
      <section class="card">
        <div class="card-head">
          <div class="row" style="gap:8px; flex-wrap:wrap; min-width:0;">
            <h2 style="margin:0; font-size:15px;">${name}</h2>
            ${badges.join("")}
          </div>
          <div class="row" style="gap:6px; flex-wrap:wrap;">${acts.join("")}</div>
        </div>
        ${desc ? `<p class="muted" style="margin:0 0 10px;">${esc(desc)}</p>` : ""}
        <div class="row" style="gap:6px; flex-wrap:wrap; align-items:center;">${stats.join("")}</div>
      </section>`;
  }

  function renderPluginsInstalled(data) {
    const hostVer = String((data && data.host_version) || "");
    if ($("plugHostBadge")) $("plugHostBadge").textContent = hostVer ? (hostVer.startsWith("v") ? hostVer : `v${hostVer}`) : "-";
    const avail = (data && data.memory_budget && data.memory_budget.available_bytes) || 0;
    if ($("plugRamBadge")) $("plugRamBadge").textContent = `${t("plug_ram_budget")} · ${fmtSize(avail)}`;
    const list = $("plugInstalledList");
    if (!list) return;
    const plugins = (data && data.plugins) || [];
    list.innerHTML = plugins.length
      ? plugins.map((p) => _plugInstalledCard(p)).join("")
      : `<div class="muted">${esc(t("plug_empty"))}</div>`;
  }

  // Re-render entry point for core.js applyI18n(): refresh dynamic labels of
  // the ACTIVE plugins subview from cache (no refetch) so EN/ZH switch cleanly.
  function renderPluginsView() {
    if (activeSub.plugins === "plug-store") {
      if (plugCatalogCache) renderPluginsStoreItems();
    } else if (plugOverviewCache) {
      renderPluginsInstalled(plugOverviewCache);
    }
  }

  async function _plugDoAction(pluginId, action) {
    try {
      await api("/api/plugins/action", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id: pluginId, action }),
      });
      showToast("ok", L(`插件 ${pluginId}：${action} 已执行。`, `Plugin ${pluginId}: ${action} done.`));
      refreshOverview();
    } catch (e) {
      showToast("err", e.message);
    }
    loadPluginsInstalledTab();
  }

  async function _plugUninstall(pluginId) {
    const ok = await confirmAction({
      message: tf("plug_uninstall_msg", { id: pluginId }),
      confirmText: t("plug_btn_uninstall"),
      danger: true,
    });
    if (!ok) return;
    try {
      await api("/api/plugins/uninstall", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id: pluginId, purge_config: true }),
      });
      showToast("ok", L(`插件 ${pluginId} 已卸载。`, `Plugin ${pluginId} uninstalled.`));
      refreshOverview();
    } catch (e) {
      showToast("err", e.message);
    }
    plugOverviewCache = null;
    loadPluginsInstalledTab();
  }

  // ---- local .apkg upload (fail-closed signature gate + explicit retry) ----
  async function uploadPluginApkg(allowUnsigned) {
    const inp = $("plugUploadFile");
    const file = inp && inp.files && inp.files.length ? inp.files[0] : null;
    if (!file) {
      showAlert("plugInstalledMsg", "err", L("请先选择 .apkg 插件包。", "Select a .apkg plugin package first."));
      return;
    }
    hideAlert("plugInstalledMsg");
    const enable = !!($("plugUploadEnable") && $("plugUploadEnable").checked);
    let res;
    try {
      res = await fetch("/api/plugins/upload?enable=" + (enable ? "1" : "0") + (allowUnsigned ? "&allow_unsigned=1" : ""), {
        method: "PUT",
        body: file,
      });
    } catch (_) {
      showAlert("plugInstalledMsg", "err", L("上传连接中断，请重试。", "Upload connection interrupted; retry."));
      return;
    }
    let d = {};
    try { d = await res.json(); } catch (_) {}
    if (res.ok) {
      inp.value = "";
      showToast("ok", L(`插件 ${d.id || file.name} 安装完成。`, `Plugin ${d.id || file.name} installed.`));
      plugOverviewCache = null;
      loadPluginsInstalledTab();
      refreshOverview();
      return;
    }
    if (handleUnauthorizedStatus(res.status)) return;
    // Fail-Closed signature gate: offer an unsigned retry ONLY when the
    // package was rejected for a missing signature, behind an explicit
    // danger confirmation (same pattern as the OTA downgrade gate).
    if (!allowUnsigned && res.status === 400 && /signature required/i.test(String(d.error || ""))) {
      const ok = await confirmAction({
        message: L("插件包缺少受信任的 Ed25519 签名，默认已被拒绝。允许未签名安装仅限本地测试，确认继续？",
          "The plugin package is missing a trusted Ed25519 signature and was rejected. Allowing unsigned installs is for local testing only. Continue?"),
        confirmText: L("仍要安装未签名包", "Install unsigned anyway"),
        danger: true,
      });
      if (ok) await uploadPluginApkg(true);
      return;
    }
    showAlert("plugInstalledMsg", "err", String(d.error || `HTTP ${res.status}`));
  }

  // ==================== plugin configuration modal ====================
  let plugConfigState = { id: "", revision: "", plugin: null, mode: "json" };

  async function openPluginConfigModal(pluginId) {
    const plugin = (((plugOverviewCache && plugOverviewCache.plugins) || []).find((p) => p && p.id === pluginId)) || null;
    if (!plugin) return;
    plugConfigState = {
      id: pluginId,
      revision: "",
      plugin,
      mode: plugin.ui_schema ? "schema" : (plugin.ui_script ? "custom" : "json"),
    };
    hideAlert("plugConfigMsg");
    if ($("plugConfigName")) $("plugConfigName").textContent = `${_plugLocText(plugin.name) || pluginId} · v${plugin.version || "?"}`;
    // Custom ui_script mode: the plugin owns its form and saves through
    // ctx.saveConfig(), so the host save button stays hidden.
    if ($("btnPlugConfigSave")) $("btnPlugConfigSave").classList.toggle("hidden", plugConfigState.mode === "custom");
    openModal("modalPluginConfig");
    try {
      const cfg = await api("/api/plugins/config?id=" + encodeURIComponent(pluginId));
      plugConfigState.revision = cfg.revision || "";
      await renderPluginConfigBody(cfg.config || {});
    } catch (e) {
      showAlert("plugConfigMsg", "err", e.message);
    }
  }

  async function renderPluginConfigBody(config) {
    const body = $("plugConfigBody");
    if (!body) return;
    const prevHolder = $("plugConfigCustomUi");
    if (prevHolder && typeof prevHolder._applianceUnmount === "function") {
      try { prevHolder._applianceUnmount(); } catch (_) {}
      prevHolder._applianceUnmount = null;
    }
    body.innerHTML = "";
    const st = plugConfigState;
    if (st.mode === "schema") {
      SchemaFormRenderer.renderPluginSchemaForm(body, st.plugin.ui_schema || [], config);
      return;
    }
    if (st.mode === "custom") {
      const holder = document.createElement("div");
      holder.id = "plugConfigCustomUi";
      body.appendChild(holder);
      try {
        await mountPluginCustomUi(holder, st.plugin);
      } catch (e) {
        showAlert("plugConfigMsg", "err", e.message);
      }
      return;
    }
    const wrap = document.createElement("div");
    wrap.className = "field";
    const ta = document.createElement("textarea");
    ta.id = "plugConfigJson";
    ta.className = "mono";
    ta.rows = 12;
    ta.value = JSON.stringify(config, null, 2);
    wrap.appendChild(ta);
    body.appendChild(wrap);
  }

  async function savePluginConfigModal() {
    const st = plugConfigState;
    if (!st.id) return;
    let config = {};
    if (st.mode === "schema") {
      config = SchemaFormRenderer.collectPluginSchemaForm($("plugConfigBody"), st.plugin.ui_schema || []);
    } else if (st.mode === "json") {
      const ta = $("plugConfigJson");
      try {
        config = JSON.parse(String((ta && ta.value) || "{}"));
      } catch (_) {
        showAlert("plugConfigMsg", "err", L("配置 JSON 解析失败，请检查语法。", "Failed to parse the configuration JSON; check the syntax."));
        return;
      }
      if (!config || typeof config !== "object" || Array.isArray(config)) {
        showAlert("plugConfigMsg", "err", L("配置必须是一个 JSON 对象。", "The configuration must be a JSON object."));
        return;
      }
    } else {
      return; // custom mode: the plugin script saves via ctx.saveConfig()
    }
    try {
      const r = await api("/api/plugins/config", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id: st.id, expected_revision: st.revision, config }),
      });
      st.revision = r.revision || st.revision;
      window._closeAllModals();
      showToast("ok", L("插件配置已保存。", "Plugin configuration saved."));
      loadPluginsInstalledTab();
      refreshOverview();
    } catch (e) {
      if (e.status === 409 && e.data && e.data.code === "REVISION_CONFLICT") {
        showToast("warn", L("配置已被其他会话修改，已重新加载最新配置。", "Configuration was changed by another session; the latest configuration has been reloaded."));
        openPluginConfigModal(st.id);
      } else {
        showAlert("plugConfigMsg", "err", e.message);
      }
    }
  }

  // ==================== plugin store subtab ====================
  let plugCatalogCache = null;
  let plugStoreItems = [];

  async function loadPluginsStoreTab() {
    hideAlert("plugStoreMsg");
    if (!plugOverviewCache) {
      try { plugOverviewCache = await api("/api/plugins/overview"); } catch (_) {}
    }
    if (plugOverviewCache) {
      if ($("plugStoreCatalog")) $("plugStoreCatalog").value = plugOverviewCache.catalog_url || "";
      if ($("plugStoreMirror")) $("plugStoreMirror").value = plugOverviewCache.mirror_prefix || "";
    }
    try {
      const data = await api("/api/plugins/catalog", { timeoutMs: 30000 });
      plugCatalogCache = data;
      plugStoreItems = (data && data.items) || [];
      renderPluginsStoreItems();
    } catch (e) {
      // Graceful degradation: an unreachable or invalid catalog never raises
      // an error toast — the empty state explains itself instead.
      plugCatalogCache = null;
      plugStoreItems = [];
      renderPluginsStoreItems(String(e.message || ""));
    }
  }

  function _plugPopulateCategories() {
    const sel = $("plugStoreCategory");
    if (!sel) return;
    const cats = [];
    plugStoreItems.forEach((it) => {
      const c = String(it.category || "");
      if (c && !cats.includes(c)) cats.push(c);
    });
    cats.sort();
    const prev = sel.value;
    sel.innerHTML = `<option value="">${esc(t("plug_store_cat_all"))}</option>`
      + cats.map((c) => `<option value="${esc(c)}">${esc(c)}</option>`).join("");
    if (prev && cats.includes(prev)) sel.value = prev;
  }

  function _plugStoreFiltered() {
    const q = String(($("plugStoreSearch") || {}).value || "").trim().toLowerCase();
    const cat = String(($("plugStoreCategory") || {}).value || "");
    return plugStoreItems.filter((it) => {
      if (cat && String(it.category || "") !== cat) return false;
      if (!q) return true;
      const hay = `${_plugLocText(it.name)} ${_plugLocText(it.description)} ${it.id || ""} ${it.category || ""}`.toLowerCase();
      return hay.includes(q);
    });
  }

  function _plugStoreCard(it) {
    const meta = [];
    if (it.version) meta.push(`<span class="badge mono">v${esc(it.version)}</span>`);
    if (it.category) meta.push(`<span class="badge">${esc(it.category)}</span>`);
    if (it.run_mode) meta.push(`<span class="badge mono">${esc(it.run_mode)}</span>`);
    if (typeof it.memory_max_mb === "number") meta.push(`<span class="badge mono">${esc(it.memory_max_mb)} MB</span>`);
    if (it.min_appliance_version) meta.push(`<span class="muted mono">&ge; ${esc(it.min_appliance_version)}</span>`);
    const desc = _plugLocText(it.description);
    const installable = !!it.url;
    return `
      <section class="card">
        <div class="card-head">
          <div class="row" style="gap:8px; flex-wrap:wrap; min-width:0;">
            <h2 style="margin:0; font-size:15px;">${esc(_plugLocText(it.name) || it.id || "?")}</h2>
            ${meta.join("")}
          </div>
          <button type="button" class="btn btn-primary btn-sm" data-action="plugInstall" data-arg="${esc(it.id || "")}"${installable ? "" : " disabled"}>${esc(t("plug_install_btn"))}</button>
        </div>
        ${desc ? `<p class="muted" style="margin:8px 0 0;">${esc(desc)}</p>` : ""}
      </section>`;
  }

  function renderPluginsStoreItems(errText) {
    _plugPopulateCategories();
    const list = $("plugStoreList");
    if (!list) return;
    const src = plugCatalogCache && plugCatalogCache.source ? String(plugCatalogCache.source) : "";
    let html = "";
    if (errText) {
      html = `<div class="muted">${esc(errText)}</div>`;
    } else if (src === "local") {
      html = `<div class="muted">${esc(t("plug_store_local_note"))}</div>`;
    } else {
      const filtered = _plugStoreFiltered();
      html = filtered.length
        ? filtered.map((it) => _plugStoreCard(it)).join("")
        : `<div class="muted">${esc(t("plug_store_empty"))}</div>`;
    }
    list.innerHTML = html;
  }

  async function _plugSaveStoreSettings() {
    hideAlert("plugStoreMsg");
    try {
      await api("/api/plugins/settings", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          catalog_url: String(($("plugStoreCatalog") || {}).value || "").trim(),
          mirror_prefix: String(($("plugStoreMirror") || {}).value || "").trim(),
        }),
      });
      showToast("ok", L("商店设置已保存。", "Store settings saved."));
      loadPluginsStoreTab();
      refreshOverview();
    } catch (e) {
      showAlert("plugStoreMsg", "err", e.message);
    }
  }

  async function _plugInstallFromCatalog(pluginId) {
    const item = plugStoreItems.find((it) => it && it.id === pluginId);
    if (!item || !item.url) return;
    await _plugInstallUrl(item, false);
  }

  async function _plugInstallUrl(item, allowUnsigned) {
    hideAlert("plugStoreMsg");
    try {
      await api("/api/plugins/install-url", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        timeoutMs: 185000,
        body: JSON.stringify({
          url: item.url,
          mirror_prefix: String(($("plugStoreMirror") || {}).value || "").trim(),
          allow_unsigned: allowUnsigned,
        }),
      });
      showToast("ok", L(`插件 ${item.id} 安装完成。`, `Plugin ${item.id} installed.`));
      plugOverviewCache = null;
      switchSubTab("plugins", "plug-installed");
      refreshOverview();
    } catch (e) {
      // Fail-Closed signature gate: retry unsigned ONLY after an explicit
      // danger confirmation, and ONLY for missing-signature rejections.
      if (!allowUnsigned && e.status === 400 && /signature required/i.test(String(e.message || ""))) {
        const ok = await confirmAction({
          message: L(`插件包「${item.id}」缺少受信任的 Ed25519 签名，默认已被拒绝。允许未签名安装仅限本地测试，确认继续？`,
            `Plugin package '${item.id}' is missing a trusted Ed25519 signature and was rejected. Allowing unsigned installs is for local testing only. Continue?`),
          confirmText: L("仍要安装未签名包", "Install unsigned anyway"),
          danger: true,
        });
        if (ok) await _plugInstallUrl(item, true);
        return;
      }
      showAlert("plugStoreMsg", "err", e.message);
    }
  }

  // ==================== static wiring ====================
  if ($("btnPlugRefresh")) $("btnPlugRefresh").addEventListener("click", loadPluginsInstalledTab);
  if ($("btnPlugUpload")) $("btnPlugUpload").addEventListener("click", () => { uploadPluginApkg(false); });
  if ($("btnPlugStoreSave")) $("btnPlugStoreSave").addEventListener("click", _plugSaveStoreSettings);
  if ($("btnPlugStoreRefresh")) $("btnPlugStoreRefresh").addEventListener("click", loadPluginsStoreTab);
  if ($("plugStoreSearch")) $("plugStoreSearch").addEventListener("input", () => renderPluginsStoreItems());
  if ($("plugStoreCategory")) $("plugStoreCategory").addEventListener("change", () => renderPluginsStoreItems());
  if ($("btnPlugConfigSave")) $("btnPlugConfigSave").addEventListener("click", savePluginConfigModal);

  // Dynamic list buttons ride the unified data-action delegation.
  window.ApplianceSDK.registerActions({
    plugEnable: (a) => { _plugDoAction(a[0], "enable"); },
    plugDisable: (a) => { _plugDoAction(a[0], "disable"); },
    plugStart: (a) => { _plugDoAction(a[0], "start"); },
    plugStop: (a) => { _plugDoAction(a[0], "stop"); },
    plugRestart: (a) => { _plugDoAction(a[0], "restart"); },
    plugConfig: (a) => { openPluginConfigModal(a[0]); },
    plugUninstall: (a) => { _plugUninstall(a[0]); },
    plugInstall: (a) => { _plugInstallFromCatalog(a[0]); },
  });
