// M5b: shared frontend core — split out of the former monolithic
// app.js (docs/COLLABORATION_DESIGN.md §6.3). Classic script loaded
// first (right after js/theme-init.js): shared state, i18n/esc/api
// helpers, the unified data-action / data-change event delegation
// (window.__applianceRegisterAction), toast & alert banners, Pollers,
// rollback banners, modal/drawer helpers and the universal
// searchable-select overlay. Every js/tab-*.js module relies on the
// top-level names declared here. Zero bundler, no ES modules,
// CSP script-src 'self' compatible.

  let lang = localStorage.getItem("appliance_lang") || "en";
  let theme = localStorage.getItem("appliance_theme") === "light" ? "light" : "dark";
  let appStatus = null;
  let appVersion = "";
  let activeTab = "overview";
  let activeSub = { netsec: "net-ifaces", gateway: "gw-proxy", vms: "vm-list", console: "con-logs", plugins: "plug-installed", system: "sys-backup" };
  let activeFwView = "input";
  let activeDiagTab = "conntrack";
  let diagCtState = null;
  let diagSsList = [];
  let diagNeighList = [];
  let diagPcapState = null;
  let sysctlState = null;
  let ethtoolState = null;
  let activeEthtoolIface = "";
  let latestUnsavedDiff = { has_unsaved: false, added: [], modified: [], removed: [], count: 0 };
  let fwMode = "pro";
  let activeProTab = "chains";
  let selectedNftTableKey = "inet:appliance_fw";
  let selectedNftChain = "input";
  let tracedChainsSet = new Set();
  let editingSetIdx = -1;
  let editingVmapIdx = -1;
  let editingRuleCustomCtx = null; // null = appliance_fw, or { tableKey: 'fam:name', chainName: 'ch', idx: -1 }
  let netState = { interfaces: [], config: { schema_version: 2, nics: [], bridges: [], vlans: [], extra_vfio_bdfs: [] }, rollback: { pending: false, remaining_sec: 0 }, wireguard: [] };
  let vmState = { vms: [], templates: [], bridges: [], live_bridges: [], vlans: [], physical_nics: [], macvtap_nics: [], host_cpu: {} };
  let pciState = { iommu_enabled: false, configured_vfio_bdfs: [], groups: [] };
  let fwState = { config: { custom_rules: [] }, builtin_rules: [], wg_linked_rules: [], counters: {}, proxy_table: {}, rollback: { pending: false, remaining_sec: 0 }, rendered: "", live_ruleset: "" };
  // M4 (If-Match): revision tokens of the loaded network / firewall / WireGuard
  // configs — sent back on apply/upsert so a stale snapshot gets a 409 instead
  // of silently clobbering a concurrent change.
  let netRevision = "";
  let fwRevision = "";
  let wgRevision = "";
  let birdFormHydrated = false;
  let lastBirdOverview = null;
  let lastSsShareData = null;
  let rbFormHydrated = false;
  let lastRbOverview = null;
  let alFormHydrated = false;
  let lastAlertsOverview = null;
  let prevVmStatsSample = null; // { ts, stats }
  let liveVmLoadMap = {};       // { vmName: { cpuPct, memRssMb, memCurMb } }
  let editingVmName = "";
  let editingVmNicIdx = -1;
  let vmPciDraft = [];
  let prevStatsSample = null; // { ts, stats }
  let liveRatesMap = {};      // { iface: { rxMbps, txMbps, rxBytes, txBytes, state, speed } }
  let lastOtaStatus = null;
  let editingPhysIface = "";
  let editingVlanOrigName = "";
  let editingFwRuleIdx = -1;
  let wgPeersDraft = [];
  let currentTermWs = "/ws/terminal/host";
  let xtermInst = null;
  let fitAddon = null;
  let termResizeObserver = null;
  let termSocket = null;
  let termState = "disconnected"; // "connecting" | "connected" | "disconnected"
  let termMaximized = false;
  let lastOvHealthData = null;
  let lastLogPolicyData = null;
  // Batch 3: gateway activity & observability state (declared up-front so every
  // later function body can reference them without TDZ hazards).
  let gwConnsData = null;
  let gwDevicesData = null;
  let gwConnPaused = false;
  let gwConnSearchTimer = null;
  let gwTraceBusy = false;
  let srRulesetsData = null;
  let srDeviceEditIdx = -1;
  let srDnsHostsDraft = [];
  let devAliasKey = "";

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const escJsStr = (s) => esc(String(s ?? "")
    .replace(/\\/g, "\\\\")
    .replace(/'/g, "\\'")
    .replace(/"/g, '\\"')
    .replace(/\r/g, "\\r")
    .replace(/\n/g, "\\n")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029"));
  const escHtml = esc; // HTML-escape alias (Smart Select / decision-log renderers)
  const t = (key) => (window.I18N[lang] && window.I18N[lang][key]) || (window.I18N.en && window.I18N.en[key]) || key;
  const i18nKeyExists = (key) => Boolean(
    (window.I18N[lang] && Object.prototype.hasOwnProperty.call(window.I18N[lang], key)) ||
    (window.I18N.en && Object.prototype.hasOwnProperty.call(window.I18N.en, key))
  );
  function tf(key, params) {
    const p = params || {};
    return String(t(key)).replace(/\{(\w+)\}/g, (m, k) => (Object.prototype.hasOwnProperty.call(p, k) ? String(p[k]) : m));
  }
  const L = (zh, en) => (lang === "zh" ? zh : en);

  // ===== M5a: unified event delegation (replaces inline event-handler attributes) =====
  // index.html and every rendered template below carry plain `data-action` /
  // `data-change` attributes; the two document-level listeners dispatch to
  // ACTION_HANDLERS via the nearest [data-action]/[data-change] ancestor
  // (nested actions therefore never double-fire). Arguments ride along as
  // data-arg / data-arg2 ... data-arg6 (HTML-escaped with esc() at render
  // time); data-stop="1" suppresses bubbling for handlers that used to call
  // event.stopPropagation(). Future modules (M5b splits) can register extra
  // actions through window.__applianceRegisterAction(name, fn).
  const ACTION_HANDLERS = {
    // -- global modal / drawer controls (index.html static markup) --
    closeAllModals: () => window._closeAllModals(),
    closeNetDrawers: () => window._closeNetDrawers(),
    gotoTab: (a) => { const el = document.querySelector('[data-tab="' + a[0] + '"]'); if (el) el.click(); },
    // -- network: physical / bridge / vlan interfaces --
    renewDhcp: (a) => window._renewDhcp(a[0]),
    editPhys: (a) => window._editPhys(a[0]),
    openEthtool: (a) => window._openEthtool(a[0]),
    editBridge: (a) => window._editBridge(a[0]),
    delBridgeLive: (a) => window._delBridgeLive(a[0]),
    editVlan: (a) => window._editVlan(a[0]),
    delVlanLive: (a) => window._delVlanLive(a[0]),
    // -- WireGuard --
    wgAct: (a) => window._wgAct(a[0], a[1]),
    editWg: (a) => window._editWg(a[0]),
    wgClientConf: (a) => window._wgClientConf(a[0], Number(a[1])),
    wgDel: (a) => window._wgDel(a[0]),
    delWgPeer: (a) => window._delWgPeer(Number(a[0])),
    // -- firewall: nft tables / chains / rules / sets / maps --
    selectNftNode: (a) => window._selectNftNode(a[0], a[1], a[2]),
    delChain: (a) => window._delChain(a[0], a[1]),
    openChainModalForTable: (a) => window._openChainModalForTable(a[0]),
    delCustomTable: (a) => window._delCustomTable(a[0]),
    openDeleteBuiltinTableModal: (a) => window._openDeleteBuiltinTableModal(a[0], a[1]),
    restoreCoreFwTable: () => window._restoreCoreFwTable(),
    moveFwRule: (a) => window._moveFwRule(Number(a[0]), Number(a[1])),
    editFwRule: (a) => window._editFwRule(Number(a[0])),
    cloneFwRule: (a) => window._cloneFwRule(Number(a[0])),
    delFwRule: (a) => window._delFwRule(Number(a[0])),
    toggleFwRule: (a, el) => window._toggleFwRule(Number(a[0]), el.checked),
    moveCustomRule: (a) => window._moveCustomRule(a[0], a[1], Number(a[2]), Number(a[3])),
    openCustomTableRule: (a) => window._openCustomTableRule(a[0], a[1], Number(a[2])),
    cloneCustomRule: (a) => window._cloneCustomRule(a[0], a[1], Number(a[2])),
    delCustomRule: (a) => window._delCustomRule(a[0], a[1], Number(a[2])),
    toggleCustomRule: (a, el) => window._toggleCustomRule(a[0], a[1], Number(a[2]), el.checked),
    hotSetElem: (a) => window._hotSetElem(a[0], a[1], a[2], a[3], "delete"),
    hotAddSetFromInput: (a) => window._hotAddSetFromInput(Number(a[0]), a[1], a[2], a[3], a[4] === "true"),
    editFwSet: (a) => window._editFwSet(Number(a[0])),
    delFwSet: (a) => window._delFwSet(Number(a[0])),
    editFwVmap: (a) => window._editFwVmap(Number(a[0])),
    delFwVmap: (a) => window._delFwVmap(Number(a[0])),
    applyFwRecipe: (a) => window._applyFwRecipe(a[0]),
    jumpToNftChain: (a) => { window._closeAllModals(); window._selectNftNode(a[0], "chain", a[1]); },
    // -- firewall: policy routing draft --
    prAddRule: () => window._prAddRule(),
    prDelRule: (a) => window._prDelRule(Number(a[0])),
    prToggleRule: (a, el) => window._prToggleRule(Number(a[0]), el.checked),
    prAddRoute: () => window._prAddRoute(),
    prDelRoute: (a) => window._prDelRoute(Number(a[0])),
    prToggleRoute: (a, el) => window._prToggleRoute(Number(a[0]), el.checked),
    // -- firewall: sing-box scratch builder --
    sbAddCommentQuick: () => window._sbAddCommentQuick(),
    sbToggleNeg: (a) => window._sbToggleNeg(Number(a[0])),
    sbToggleCounterSlot: (a) => window._sbToggleCounterSlot(Number(a[0])),
    sbDelStmt: (a) => window._sbDelStmt(Number(a[0])),
    // -- gateway: subscriptions / urltest groups / nodes / routing rules --
    syncGwSub: (a, el) => window._syncGwSub(a[0], el),
    editGwSub: (a) => window._editGwSub(a[0]),
    delGwSub: (a) => window._delGwSub(a[0]),
    selectGwNode: (a) => window._selectGwNode(a[0]),
    testGwGroup: (a) => window._testGwGroup(Number(a[0])),
    editGwGroup: (a) => window._editGwGroup(Number(a[0])),
    delGwGroup: (a) => window._delGwGroup(Number(a[0])),
    toggleGwNodeGrp: (a, el) => window._toggleGwNodeGrp(Number(a[0]), a[1], el.checked),
    testGwNode: (a) => window._testGwNode(Number(a[0])),
    editMrNode: (a) => window._editMrNode(Number(a[0])),
    editSbOut: (a) => window._editSbOut(Number(a[0])),
    delSbOut: (a) => window._delSbOut(Number(a[0])),
    moveSbRule: (a) => window._moveSbRule(Number(a[0]), Number(a[1])),
    editMrRule: (a) => window._editMrRule(Number(a[0])),
    editSbRule: (a) => window._editSbRule(Number(a[0])),
    delSbRule: (a) => window._delSbRule(Number(a[0])),
    editSbRs: (a) => window._editSbRs(Number(a[0])),
    delSbRs: (a) => window._delSbRs(Number(a[0])),
    // -- shadowsocks sharing --
    banSsClient: (a) => window._banSsClient(a[0]),
    unbanSsClient: (a) => window._unbanSsClient(a[0]),
    // -- VMs --
    openVmNicModal: (a) => window._openVmNicModal(Number(a[0])),
    delVmNic: (a) => window._delVmNic(Number(a[0])),
    removeVmPci: (a) => window._removeVmPci(a[0]),
    openVmConsole: (a) => window._openVmConsole(a[0]),
    vmAct: (a) => window._vmAct(a[0], a[1]),
    editVmUi: (a) => window._editVmUi(a[0]),
    manageVmNics: (a) => window._manageVmNics(a[0]),
    vmCommit: (a) => window._vmCommit(a[0]),
    editVmXml: (a) => window._editVmXml(a[0]),
    vmDel: (a) => window._vmDel(a[0]),
    vmDetachNic: (a) => window._vmDetachNic(a[0], a[1], a[2]),
    pickPciForVm: (a) => window._pickPciForVm(a[0]),
    // -- system: USB history / remote backup / SSH keys / diagnostics --
    rollbackUsbHistory: (a) => window._rollbackUsbHistory(a[0]),
    dryRunRemoteBackup: (a) => window._dryRunRemoteBackup(a[0]),
    restoreRemoteBackup: (a) => window._restoreRemoteBackup(a[0]),
    delSshKey: (a) => window._delSshKey(a[0]),
    kickCtFlow: (a) => window._kickCtFlow(Number(a[0])),
    delNeighbor: (a) => window._delNeighbor(a[0], a[1]),
  };
  window.__applianceRegisterAction = (name, fn) => { ACTION_HANDLERS[name] = fn; };

  const _actionArgs = (el) => {
    const out = [];
    for (let i = 1; i <= 6; i += 1) {
      const v = i === 1 ? el.dataset.arg : el.dataset["arg" + i];
      if (v === undefined) break;
      out.push(v);
    }
    return out;
  };

  document.addEventListener("click", (e) => {
    const tgt = e.target;
    if (!tgt || typeof tgt.closest !== "function") return;
    const el = tgt.closest("[data-action]");
    if (!el) return;
    const name = el.dataset.action;
    if (!Object.prototype.hasOwnProperty.call(ACTION_HANDLERS, name)) return;
    if (el.dataset.stop === "1") e.stopPropagation();
    ACTION_HANDLERS[name](_actionArgs(el), el);
  });

  document.addEventListener("change", (e) => {
    const tgt = e.target;
    if (!tgt || typeof tgt.closest !== "function") return;
    const el = tgt.closest("[data-change]");
    if (!el) return;
    const name = el.dataset.change;
    if (!Object.prototype.hasOwnProperty.call(ACTION_HANDLERS, name)) return;
    ACTION_HANDLERS[name](_actionArgs(el), el);
  });

  function applyI18n() {
    document.documentElement.lang = lang === "zh" ? "zh-CN" : "en";
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      let val = t(el.dataset.i18n);
      if (val && val.includes("{ver}")) val = val.replace(/\{ver\}/g, appVersion ? "v" + appVersion : "");
      if (val) el.textContent = val;
    });
    document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
      const val = t(el.dataset.i18nPlaceholder);
      if (val) el.setAttribute("placeholder", val);
    });
    document.querySelectorAll("[data-i18n-title]").forEach((el) => {
      const val = t(el.dataset.i18nTitle);
      if (val) el.setAttribute("title", val);
    });
    const navKeyMap = {
      overview: "nav_overview", netsec: "nav_netsec", gateway: "nav_gateway",
      vms: "nav_vms", console: "nav_console", plugins: "nav_plugins", system: "nav_system"
    };
    if ($("topTitle")) $("topTitle").textContent = t(navKeyMap[activeTab] || "nav_overview");
    renderProtocolBadge();
    // v5 plugin framework: re-render the active plugins view so dynamic
    // labels switch cleanly between EN and ZH (renderPluginsView lives in
    // js/tab-plugins.js; guarded because core.js loads before it).
    if (activeTab === "plugins" && typeof renderPluginsView === "function") {
      try { renderPluginsView(); } catch (_) {}
    }
  }

  function applyVersionChrome() {
    if (!appVersion) return;
    document.title = `Debian KVM Live Appliance v${appVersion}`;
    const sv = $("sidebarVersion");
    if (sv) sv.textContent = `v${appVersion}`;
    const otaUrl = $("otaUrlInput");
    if (otaUrl) otaUrl.placeholder = `https://.../debian-kvm-v${appVersion}-amd64.img.gz`;
    applyI18n();
  }

  function renderProtocolBadge() {
    const el = $("topProtoBadge");
    if (!el) return;
    const isHttps = window.location && window.location.protocol === "https:";
    // Audit E-07 (was P2-4): when the server also listens on a TLS port, make
    // it visible/clickable instead of hiding 8443 from HTTP visitors.
    const srvHttps = appStatus && Number(appStatus.tls_port) > 0;
    const httpsUrl = (appStatus && appStatus.https_url) || "";
    el.textContent = isHttps ? "HTTPS" : (srvHttps ? "HTTP + HTTPS" : "HTTP");
    el.className = isHttps ? "badge ok mono" : (srvHttps ? "badge warn mono clickable" : "bento-pill mono");
    if (srvHttps && httpsUrl && !isHttps) {
      el.title = t("proto_https_available").replace("{url}", httpsUrl);
      el.onclick = () => { window.open(httpsUrl, "_blank", "noopener"); };
      el.style.cursor = "pointer";
    } else {
      el.title = isHttps ? t("proto_https_title") : t("proto_http_title");
      el.onclick = null;
      el.style.cursor = "";
    }
  }

  const ICON_SUN = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>';
  const ICON_MOON = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>';

  function applyTheme() {
    document.documentElement.dataset.theme = theme;
    const isLight = theme === "light";
    const metaTheme = $("metaThemeColor");
    if (metaTheme) metaTheme.setAttribute("content", isLight ? "#faf4ed" : "#232136");
    const lbl = isLight ? L("切换为夜间模式", "Switch to Dark Mode") : L("切换为白天模式", "Switch to Light Mode");
    document.querySelectorAll(".theme-toggle").forEach((btn) => {
      btn.innerHTML = isLight ? ICON_MOON : ICON_SUN;
      btn.title = lbl;
      btn.setAttribute("aria-label", lbl);
    });
    if (xtermInst && xtermInst.options) {
      xtermInst.options.theme = isLight
        ? { background: "#f4ede8", foreground: "#464261", cursor: "#286983", selectionBackground: "rgba(40,105,131,0.22)" }
        : { background: "#191724", foreground: "#e0def4", cursor: "#9ccfd8", selectionBackground: "rgba(156,207,216,0.26)" };
    }
  }

  document.querySelectorAll(".theme-toggle").forEach((btn) => {
    btn.addEventListener("click", () => {
      theme = theme === "light" ? "dark" : "light";
      localStorage.setItem("appliance_theme", theme);
      applyTheme();
    });
  });
  applyTheme();

  document.querySelectorAll(".lang-toggle").forEach((btn) => {
    btn.addEventListener("click", () => {
      lang = lang === "en" ? "zh" : "en";
      localStorage.setItem("appliance_lang", lang);
      applyI18n();
      applyTheme();
      if (fwState && fwState.config) renderFwMode();
      const ruleDlg = $("drawerFwRule");
      if (ruleDlg && !ruleDlg.classList.contains("hidden")) renderScratchBuilder();
      const recDlg = $("modalFwRecipes");
      if (recDlg && !recDlg.classList.contains("hidden") && typeof renderFwRecipesGrid === "function") renderFwRecipesGrid();
      const prDlg = $("modalFwRouting");
      if (prDlg && !prDlg.classList.contains("hidden") && typeof renderPolicyRoutingEditor === "function") {
        renderPolicyRoutingEditor();
        renderPolicyRoutingLive();
      }
      const delDlg = $("modalFwDeleteTable");
      if (delDlg && !delDlg.classList.contains("hidden") && pendingDelBuiltinTbl && typeof renderDeleteBuiltinModalBody === "function") {
        renderDeleteBuiltinModalBody();
      }
      if (netState && netState.interfaces) renderInterfacesTable();
      if (activeTab === "netsec" && activeSub.netsec === "net-diag") renderActiveDiagPane();
      if (activeTab === "system" && activeSub.system === "sys-sysctl" && sysctlState) renderSysctlGroups();
      if (activeTab === "gateway" && activeSub.gateway === "gw-simple") {
        renderSimpleRouting();
      }
      if (activeTab === "gateway" && activeSub.gateway === "gw-smart") renderSmartSelect();
      if (activeTab === "gateway" && $("modalSrRule") && !$("modalSrRule").classList.contains("hidden")) {
        renderSrBuiltinChips();
      }
      const etDlg = $("modalNicEthtool");
      if (etDlg && !etDlg.classList.contains("hidden") && ethtoolState) renderEthtoolModal();
      renderUnsavedIndicator(latestUnsavedDiff);
      if (vmState && vmState.vms) {
        renderVmTable();
        renderVmNicDraft();
        renderVmPciChips();
        updateVmEditBanner();
      }
      const pciDlg = $("modalVmPickPci");
      if (pciDlg && !pciDlg.classList.contains("hidden")) renderVmPciPickerList();
      if (appStatus) {
        if (typeof renderTopology === "function") renderTopology(appStatus);
        if (typeof updateRollbackBanner === "function") updateRollbackBanner(appStatus.network_rollback);
        if (typeof updateFwRollbackBanner === "function") updateFwRollbackBanner(appStatus.firewall_rollback);
      }
      if (gwProfile && typeof renderGatewayPipeline === "function") {
        renderGatewayPipeline();
        renderGwBinBadge();
      }
      if (lastBirdOverview && typeof renderBirdRouteConfig === "function") {
        renderBirdRouteConfig(lastBirdOverview, false);
      }
      if (lastSsShareData && typeof renderSsShareView === "function") {
        renderSsShareView(lastSsShareData, true);
      }
      if (lastRbOverview && typeof renderRemoteBackupOverview === "function") {
        renderRemoteBackupOverview(lastRbOverview, false);
      }
      if (lastAlertsOverview && typeof renderAlertsOverview === "function") {
        renderAlertsOverview(lastAlertsOverview, false);
      }
      if (lastOtaStatus && typeof renderOtaStatus === "function") {
        renderOtaStatus(lastOtaStatus);
      }
      if (lastOvHealthData) renderOvHealth(lastOvHealthData);
      if (lastLogPolicyData) renderLogPolicyOverview(lastLogPolicyData);
      updateTermStatusUi(termState);
      if ($("btnTermMaximize")) $("btnTermMaximize").textContent = termMaximized ? t("term_btn_restore") : t("term_btn_maximize");
      const subDlg = $("modalGwSub");
      if (subDlg && !subDlg.classList.contains("hidden") && $("gwSubModalTitle")) {
        $("gwSubModalTitle").textContent = gwEditSubId ? L("编辑订阅源", "Edit Subscription") : L("添加订阅源", "Add Subscription");
      }
      if (typeof window._refreshSearchSelect === "function") window._refreshSearchSelect();
    });
  });

  // Toast lifecycle: per-element auto-dismiss timers (WeakMap) + a smooth
  // .is-leaving fade-out before removal; click-to-dismiss stays instant.
  const _toastTimers = new WeakMap();
  function _toastFadeOut(item) {
    if (!item || !item.parentNode || item.classList.contains("is-leaving")) return;
    clearTimeout(_toastTimers.get(item));
    _toastTimers.delete(item);
    item.classList.add("is-leaving");
    setTimeout(() => { if (item.parentNode) item.remove(); }, 180);
  }
  function showToast(type, text, durationMs) {
    const stack = $("toastStack");
    if (!stack || !text) return;
    const msg = String(text);
    const typeCls = type || "ok";
    const ttl = Number(durationMs) > 0 ? Number(durationMs) : 2000;
    // Deduplicate: if the identical message is already on screen, refresh it in
    // place (restart timer + entrance animation, retint on type change) instead
    // of stacking duplicates.
    const existing = Array.from(stack.children).find((el) => el.dataset.toastText === msg && !el.classList.contains("is-leaving"));
    if (existing) {
      if (!existing.classList.contains(typeCls)) {
        existing.classList.remove("ok", "err", "warn", "info");
        existing.classList.add(typeCls);
      }
      clearTimeout(_toastTimers.get(existing));
      _toastTimers.set(existing, setTimeout(() => _toastFadeOut(existing), ttl));
      existing.style.animation = "none";
      void existing.offsetWidth; // force reflow so toastSlideIn replays
      existing.style.animation = "";
      return;
    }
    while (stack.children.length >= 3) {
      const first = stack.firstElementChild;
      clearTimeout(_toastTimers.get(first));
      first.remove();
    }
    const item = document.createElement("div");
    item.className = "toast-item " + typeCls;
    item.dataset.toastText = msg;
    item.innerHTML = `<span class="toast-dot" aria-hidden="true"></span><span class="toast-text">${esc(text)}</span><button type="button" class="toast-close" aria-label="Dismiss">✕</button>`;
    item.addEventListener("click", () => {
      clearTimeout(_toastTimers.get(item));
      _toastTimers.delete(item);
      if (item.parentNode) item.remove();
    });
    stack.appendChild(item);
    _toastTimers.set(item, setTimeout(() => _toastFadeOut(item), ttl));
  }

  async function copyText(text) {
    if (!text) return false;
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (_) {}
    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.top = "-9999px";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      const ok = document.execCommand("copy");
      document.body.removeChild(ta);
      return !!ok;
    } catch (_) {
      return false;
    }
  }

  const _alertTimers = {};
  function showAlert(id, type, text, opts) {
    opts = opts || {};
    if (_alertTimers[id]) { clearTimeout(_alertTimers[id]); delete _alertTimers[id]; }
    const textStr = String(text ?? "");
    // Inline .alert banners are reserved for persistent / ongoing status states:
    //   - explicit opts.inline === true,
    //   - ongoing background tasks (text starting with "⏳"),
    //   - the vmListMsg libvirtd-unavailable notice.
    // Everything else is transient interactive feedback: clear any inline banner
    // (including a previous ⏳ task notice) and emit a 2-second toast instead.
    const persistent = opts.inline === true || textStr.startsWith("⏳")
      || (id === "vmListMsg" && /libvirtd/i.test(textStr));
    if (persistent) {
      const el = $(id);
      if (el) {
        el.className = "alert show " + type;
        el.textContent = textStr;
        if (id === "globalMsg") {
          el.onclick = () => hideAlert("globalMsg");
          el.style.cursor = "pointer";
        }
      }
      return;
    }
    hideAlert(id);
    if (textStr) showToast(type, textStr, 2000);
  }
  function hideAlert(id) {
    if (_alertTimers[id]) { clearTimeout(_alertTimers[id]); delete _alertTimers[id]; }
    const el = $(id);
    if (!el) return;
    el.className = "alert";
    el.textContent = "";
  }
  function fmtSize(n) {
    if (n === null || n === undefined) return "-";
    const u = ["B", "KB", "MB", "GB", "TB"];
    let v = Number(n), i = 0;
    while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
    return (i === 0 ? Math.round(v) : v.toFixed(2)) + " " + u[i];
  }
  function fmtRateMbps(mbps) {
    const v = Number(mbps) || 0;
    if (v >= 100) return `${v.toFixed(0)} Mbps`;
    if (v >= 1) return `${v.toFixed(2)} Mbps`;
    return `${(v * 1000).toFixed(0)} Kbps`;
  }
  function fmtUptime(sec) {
    const s = Number(sec) || 0;
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    return d > 0 ? `${d}d ${h}h ${m}m` : `${h}h ${m}m`;
  }
  function fmtMB(mb) {
    const v = Number(mb) || 0;
    return v >= 1024 ? `${(v / 1024).toFixed(2)} GB` : `${Math.round(v)} MB`;
  }
  function setMeter(prefix, pct, usedMb, availMb, totalMb) {
    const fill = $(prefix + "Fill");
    if (!fill) return;
    const p = Math.max(0, Math.min(100, Number(pct) || 0));
    $(prefix + "Pct").textContent = `${p}%`;
    fill.style.width = `${p}%`;
    fill.className = "meter-fill" + (p >= 85 ? " err" : (p >= 70 ? " warn" : ""));
    $(prefix + "Used").textContent = `Used ${fmtMB(usedMb)}`;
    $(prefix + "Avail").textContent = `Free ${fmtMB(availMb)} / ${fmtMB(totalMb)}`;
  }

  function resetSessionUiState() {
    stopPollers();
    stopRollbackCountdowns();
    if (typeof window._closeSearchSelect === "function") window._closeSearchSelect();
    birdFormHydrated = false;
    lastBirdOverview = null;
    lastSsShareData = null;
    rbFormHydrated = false;
    lastRbOverview = null;
    alFormHydrated = false;
    lastAlertsOverview = null;
    gwLoadedOnce = false;
    gwProfileDirty = false;
    gwSingboxProfile = null;
    gwSingboxDirty = false;
    gwMirageProfile = null;
    gwMirageDirty = false;
  }

  function handleUnauthorizedStatus(status) {
    if (status === 401 && appStatus && appStatus.initialized) {
      resetSessionUiState();
      showShell("login");
      return true;
    }
    return false;
  }

  async function api(url, opts = {}) {
    const timeoutMs = Number(opts.timeoutMs) > 0 ? Number(opts.timeoutMs) : 25000;
    const fetchOpts = Object.assign({}, opts);
    delete fetchOpts.timeoutMs;
    let timer = null;
    let ctrl = null;
    if (!fetchOpts.signal && typeof AbortController === "function") {
      ctrl = new AbortController();
      fetchOpts.signal = ctrl.signal;
      timer = setTimeout(() => ctrl.abort(), timeoutMs);
    }
    let res;
    try {
      res = await fetch(url, fetchOpts);
    } catch (e) {
      if (e && e.name === "AbortError") {
        throw new Error(L("请求超时，请检查主机连通性后重试。", "Request timed out; check host connectivity and retry."));
      }
      throw e;
    } finally {
      if (timer) clearTimeout(timer);
    }
    let data = {};
    try { data = await res.json(); } catch (_) {}
    if (handleUnauthorizedStatus(res.status)) {
      const err = new Error(data.error || "Session expired");
      err.status = res.status;
      err.data = data;
      throw err;
    }
    if (!res.ok) {
      const err = new Error(data.error || `HTTP ${res.status}`);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  // ---- Centralized Poller Lifecycle Manager ----
  // Uses recursive setTimeout (prevents overlapping in-flight HTTP requests),
  // automatically pauses while document.hidden, and prunes inactive view pollers.
  const Pollers = (() => {
    const entries = new Map();

    function _schedule(name, entry, gen, delayMs) {
      if (entries.get(name) !== entry || entry.gen !== gen || !entry.running) return;
      if (entry.pauseWhenHidden && document.hidden) return;
      entry.timerId = setTimeout(() => _runTick(name, entry, gen), delayMs);
    }

    async function _runTick(name, entry, gen) {
      if (entries.get(name) !== entry || entry.gen !== gen || !entry.running) return;
      if (entry.isActive && !entry.isActive()) { stop(name); return; }
      if (entry.pauseWhenHidden && document.hidden) { entry.timerId = null; return; }
      if (entry.inFlight) return;
      entry.timerId = null;
      entry.inFlight = true;
      try {
        await entry.fn();
      } catch (_) {}
      finally {
        entry.inFlight = false;
        if (entries.get(name) !== entry || entry.gen !== gen || !entry.running) return;
        if (entry.isActive && !entry.isActive()) { stop(name); return; }
        if (entry.pauseWhenHidden && document.hidden) return;
        const delay = (entry._useInitialDelay && entry.initialDelayMs > 0)
          ? (entry._useInitialDelay = false, entry.initialDelayMs)
          : entry.intervalMs;
        _schedule(name, entry, gen, delay);
      }
    }

    function start(name, opts) {
      stop(name);
      const entry = {
        fn: opts.fn,
        intervalMs: Math.max(250, Number(opts.intervalMs) || 3000),
        initialDelayMs: Number(opts.initialDelayMs) > 0 ? Number(opts.initialDelayMs) : 0,
        _useInitialDelay: Number(opts.initialDelayMs) > 0,
        isActive: typeof opts.isActive === "function" ? opts.isActive : null,
        pauseWhenHidden: opts.pauseWhenHidden !== false,
        onResume: typeof opts.onResume === "function" ? opts.onResume : null,
        running: true,
        inFlight: false,
        timerId: null,
        gen: 1,
      };
      entries.set(name, entry);
      if (entry.pauseWhenHidden && document.hidden) return;
      if (opts.immediate !== false) _runTick(name, entry, entry.gen);
      else _schedule(name, entry, entry.gen, entry.intervalMs);
    }

    function stop(name) {
      const entry = entries.get(name);
      if (!entry) return;
      entry.running = false;
      entry.gen += 1;
      if (entry.timerId) { clearTimeout(entry.timerId); entry.timerId = null; }
      entries.delete(name);
    }

    function stopAll() {
      Array.from(entries.keys()).forEach(stop);
    }

    function pruneInactive() {
      Array.from(entries.entries()).forEach(([name, entry]) => {
        if (entry.isActive && !entry.isActive()) stop(name);
      });
    }

    function isRunning(name) {
      const entry = entries.get(name);
      return Boolean(entry && entry.running);
    }

    function onVisibilityChange() {
      if (document.hidden) {
        entries.forEach((entry) => {
          if (entry.pauseWhenHidden && entry.timerId) {
            clearTimeout(entry.timerId);
            entry.timerId = null;
          }
        });
        pauseRollbackCountdowns();
      } else {
        syncRollbackCountdowns();
        Array.from(entries.entries()).forEach(([name, entry]) => {
          if (!entry.running || !entry.pauseWhenHidden) return;
          if (entry.isActive && !entry.isActive()) { stop(name); return; }
          if (entry.inFlight) return;
          if (entry.timerId) { clearTimeout(entry.timerId); entry.timerId = null; }
          if (entry.onResume) { try { entry.onResume(); } catch (_) {} }
          if (entry.initialDelayMs > 0) entry._useInitialDelay = true;
          _runTick(name, entry, entry.gen);
        });
      }
    }

    return { start, stop, stopAll, pruneInactive, isRunning, onVisibilityChange };
  })();

  document.addEventListener("visibilitychange", Pollers.onVisibilityChange);
  window.addEventListener("pagehide", () => {
    Pollers.stopAll();
    stopRollbackCountdowns();
  });

  function stopPollers() {
    Pollers.stopAll();
  }

  // ==================== Rollback Banners (Network 90s + Firewall 60s, wall-clock aligned) ====================
  function createRollbackCountdown(bannerId, textId, i18nKey) {
    let deadlineMs = 0;
    let timerId = null;

    function pause() {
      if (timerId) { clearTimeout(timerId); timerId = null; }
    }

    function stop() {
      pause();
      deadlineMs = 0;
      const el = $(bannerId);
      if (el) el.classList.add("hidden");
    }

    function tick() {
      pause();
      if (!deadlineMs) return;
      const remMs = deadlineMs - Date.now();
      const remSec = Math.ceil(remMs / 1000);
      if (remSec <= 0) {
        stop();
        return;
      }
      const bannerEl = $(bannerId), textEl = $(textId);
      if (bannerEl) bannerEl.classList.remove("hidden");
      if (textEl) textEl.textContent = t(i18nKey).replace("{sec}", String(remSec));
      if (!document.hidden) {
        const nextDelay = Math.max(150, Math.min(1000, remMs - (remSec - 1) * 1000 + 25));
        timerId = setTimeout(tick, nextDelay);
      }
    }

    function update(rb) {
      if (!rb || !rb.pending || rb.remaining_sec <= 0) {
        stop();
        return;
      }
      deadlineMs = Date.now() + Number(rb.remaining_sec) * 1000;
      tick();
    }

    return { update, sync: tick, pause, stop };
  }

  const netRollbackCd = createRollbackCountdown("rollbackBanner", "rollbackText", "rollback_banner");
  const fwRollbackCd = createRollbackCountdown("fwRollbackBanner", "fwRollbackText", "fw_rollback_banner");
  function updateRollbackBanner(rb) { netRollbackCd.update(rb); }
  function updateFwRollbackBanner(rb) { fwRollbackCd.update(rb); }
  function pauseRollbackCountdowns() { netRollbackCd.pause(); fwRollbackCd.pause(); }
  function syncRollbackCountdowns() { netRollbackCd.sync(); fwRollbackCd.sync(); }
  function stopRollbackCountdowns() { netRollbackCd.stop(); fwRollbackCd.stop(); }

  $("btnConfirmNet").addEventListener("click", async () => {
    try {
      await api("/api/network/confirm", { method: "POST" });
      updateRollbackBanner({ pending: false, remaining_sec: 0 });
      showAlert("globalMsg", "ok", "Network confirmed. Click Save to USB to persist.");
    } catch (e) { showAlert("globalMsg", "err", e.message); }
  });
  $("btnConfirmFw").addEventListener("click", async () => {
    try {
      await api("/api/firewall/confirm", { method: "POST" });
      updateFwRollbackBanner({ pending: false, remaining_sec: 0 });
      showAlert("globalMsg", "ok", "Firewall rules confirmed. Click Save to USB to persist.");
    } catch (e) { showAlert("globalMsg", "err", e.message); }
  });
  // ==================== 2A. UNIFIED INTERFACES TABLE + MODAL OVERLAYS ====================
  const ALL_MODAL_IDS = ["drawerBridge", "drawerVlan", "drawerPhys", "drawerWg", "modalNicEthtool", "drawerFwRule", "modalFwTable", "modalFwSet", "modalFwSubchain", "modalFwVmap", "modalFwDiff", "modalFwRecipes", "modalFwTrace", "modalFwRouting", "modalFwDeleteTable", "modalGwJsonPreview", "modalProxyBin", "modalGwSub", "modalGwGroup", "modalSbOutbound", "modalSbImport", "modalGwBatchDel", "modalSbRoute", "modalMrNode", "modalMrRoute", "modalSbRuleSet", "modalBirdRosScript", "modalExportBackup", "modalFactoryReset", "vmNicMgrCard", "vmXmlCard", "modalVmAddNic", "modalVmPickPci", "modalConfirm", "modalSrRule", "modalSsLogs", "modalDevAlias", "modalSrDevice", "modalWebTerminal", "modalLogPolicy", "modalPluginConfig"];
  const _FOCUSABLE_SEL = 'button:not([disabled]):not(.hidden), [href], input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
  let activeModalId = "";
  let lastFocusedBeforeModal = null;

  function _getModalFocusables(modalEl) {
    return Array.from(modalEl.querySelectorAll(_FOCUSABLE_SEL)).filter((el) => el.offsetParent !== null);
  }

  window._closeAllModals = () => {
    if (typeof window._closeSearchSelect === "function") window._closeSearchSelect();
    const plugHolder = $("plugConfigCustomUi");
    if (plugHolder && typeof plugHolder._applianceUnmount === "function") {
      try { plugHolder._applianceUnmount(); } catch (_) {}
      plugHolder._applianceUnmount = null;
    }
    ALL_MODAL_IDS.forEach((id) => { const el = $(id); if (el) el.classList.add("hidden"); });
    if ($("mobileSheetBackdrop")) {
      $("mobileSheetBackdrop").classList.add("hidden");
      if ($("btnMobileMore")) $("btnMobileMore").setAttribute("aria-expanded", "false");
    }
    document.body.style.overflow = "";
    const restoreEl = lastFocusedBeforeModal;
    activeModalId = "";
    lastFocusedBeforeModal = null;
    if (restoreEl && typeof restoreEl.focus === "function" && document.contains(restoreEl)) {
      try { restoreEl.focus({ preventScroll: true }); } catch (_) {}
    }
  };
  window._closeNetDrawers = window._closeAllModals;

  // ---- Unified confirmation dialog (replaces native confirm(): themeable, i18n-ready, Promise-based) ----
  let _confirmResolver = null;
  let _confirmMode = "confirm";
  const _origCloseAllModals = window._closeAllModals;
  window._closeAllModals = function () {
    const cEl = $("modalConfirm");
    if (cEl && !cEl.classList.contains("hidden") && _confirmResolver) {
      const r = _confirmResolver;
      const mode = _confirmMode;
      _confirmResolver = null;
      r(mode === "prompt" ? null : false);
    }
    return _origCloseAllModals.apply(this, arguments);
  };
  window._closeNetDrawers = window._closeAllModals;

  function _pickConfirmTxt(v) {
    if (v && typeof v === "object") return v[lang] || v.en || v.zh || "";
    return String(v == null ? "" : v);
  }

  /**
   * confirmAction({ title?, message, confirmText?, cancelText?, danger?=true, requireTyped?:{label,value} })
   * -> Promise<boolean>. message/title/confirmText accept plain strings or {zh, en} objects.
   * danger=true renders the destructive red style; requireTyped demands typing `value` before confirm enables.
   * Resolves false on Cancel / Escape / backdrop click / modal teardown.
   */
  function confirmAction(opts) {
    opts = opts || {};
    return new Promise((resolve) => {
      _confirmMode = "confirm";
      if (_confirmResolver) { const prev = _confirmResolver; _confirmResolver = null; prev(false); }
      const titleEl = $("modalConfirmTitle"), msgEl = $("modalConfirmMsg");
      const okBtn = $("btnConfirmOk"), cancelBtn = $("btnConfirmCancel");
      if (!titleEl || !msgEl || !okBtn || !cancelBtn) { resolve(false); return; }
      titleEl.textContent = _pickConfirmTxt(opts.title) || t("confirm_title");
      msgEl.textContent = _pickConfirmTxt(opts.message);
      okBtn.textContent = _pickConfirmTxt(opts.confirmText) || t("btn_confirm");
      cancelBtn.textContent = _pickConfirmTxt(opts.cancelText) || t("btn_cancel");
      okBtn.className = "btn btn-sm " + (opts.danger === false ? "btn-primary" : "btn-danger");
      cancelBtn.className = "btn btn-sm btn-secondary";
      const typedWrap = $("modalConfirmTypedWrap"), typedLbl = $("modalConfirmTypedLabel"), typedInp = $("modalConfirmTypedInput");
      const typed = opts.requireTyped ? { label: _pickConfirmTxt(opts.requireTyped.label), value: String(opts.requireTyped.value == null ? "" : opts.requireTyped.value) } : null;
      if (typed && typedWrap && typedInp) {
        typedWrap.classList.remove("hidden");
        if (typedLbl) typedLbl.textContent = typed.label;
        typedInp.value = "";
        typedInp.placeholder = "";
        const sync = () => { okBtn.disabled = typedInp.value.trim() !== typed.value; };
        typedInp.oninput = sync;
        typedInp.onkeydown = (e) => { if (e.key === "Enter" && !okBtn.disabled) { e.preventDefault(); okBtn.click(); } };
        sync();
      } else if (typedWrap) {
        typedWrap.classList.add("hidden");
        typedInp.value = "";
        typedInp.placeholder = "";
        typedInp.oninput = null;
        typedInp.onkeydown = null;
        okBtn.disabled = false;
      }
      _confirmResolver = resolve;
      openModal("modalConfirm");
      const focusEl = (typed && typedInp) || okBtn;
      requestAnimationFrame(() => { try { focusEl.focus({ preventScroll: true }); } catch (_) {} });
    });
  }
  // Global handle for feature handlers that need the unified confirmation dialog
  // (e.g. the macvtap bridge-detach flow in the VM NIC manager).
  window._openConfirm = confirmAction;

  /**
   * promptAction({ title?, message?, label?, value?, placeholder?, confirmText?, cancelText? })
   * -> Promise<string|null>. Same themed modal in input mode; resolves null on Cancel / Escape / backdrop.
   */
  function promptAction(opts) {
    opts = opts || {};
    return new Promise((resolve) => {
      _confirmMode = "prompt";
      if (_confirmResolver) { const prev = _confirmResolver; _confirmResolver = null; prev(null); }
      const titleEl = $("modalConfirmTitle"), msgEl = $("modalConfirmMsg");
      const okBtn = $("btnConfirmOk"), cancelBtn = $("btnConfirmCancel");
      const typedWrap = $("modalConfirmTypedWrap"), typedLbl = $("modalConfirmTypedLabel"), typedInp = $("modalConfirmTypedInput");
      if (!titleEl || !msgEl || !okBtn || !cancelBtn || !typedWrap || !typedInp) { resolve(null); return; }
      titleEl.textContent = _pickConfirmTxt(opts.title) || t("confirm_title");
      msgEl.textContent = _pickConfirmTxt(opts.message);
      okBtn.textContent = _pickConfirmTxt(opts.confirmText) || t("btn_confirm");
      cancelBtn.textContent = _pickConfirmTxt(opts.cancelText) || t("btn_cancel");
      okBtn.className = "btn btn-sm btn-primary";
      cancelBtn.className = "btn btn-sm btn-secondary";
      okBtn.disabled = false;
      typedWrap.classList.remove("hidden");
      if (typedLbl) typedLbl.textContent = _pickConfirmTxt(opts.label);
      typedInp.value = String(opts.value == null ? "" : opts.value);
      typedInp.placeholder = _pickConfirmTxt(opts.placeholder);
      typedInp.oninput = null;
      typedInp.onkeydown = (e) => { if (e.key === "Enter") { e.preventDefault(); okBtn.click(); } };
      _confirmResolver = resolve;
      openModal("modalConfirm");
      requestAnimationFrame(() => { try { typedInp.focus({ preventScroll: true }); typedInp.select(); } catch (_) {} });
    });
  }
  $("btnConfirmOk").addEventListener("click", () => {
    const r = _confirmResolver;
    _confirmResolver = null;
    const mode = _confirmMode;
    const typedVal = $("modalConfirmTypedInput") ? $("modalConfirmTypedInput").value : "";
    window._closeAllModals();
    if (!r) return;
    r(mode === "prompt" ? typedVal : true);
  });
  $("btnConfirmCancel").addEventListener("click", () => { window._closeAllModals(); });
  function openModal(id) {
    const prevFocus = document.activeElement;
    window._closeAllModals();
    const el = $(id);
    if (!el) return;
    lastFocusedBeforeModal = prevFocus;
    activeModalId = id;
    el.classList.remove("hidden");
    document.body.style.overflow = "hidden";
    requestAnimationFrame(() => {
      const f = _getModalFocusables(el);
      if (f.length) {
        try { f[0].focus({ preventScroll: true }); } catch (_) {}
      }
    });
  }
  const openNetDrawer = openModal;
  ALL_MODAL_IDS.forEach((id) => {
    const el = $(id);
    if (el) {
      el.setAttribute("role", "dialog");
      el.setAttribute("aria-modal", "true");
      el.addEventListener("click", (e) => { if (e.target === el) window._closeAllModals(); });
    }
  });
  document.addEventListener("keydown", (e) => {
    const _inXterm = Boolean(document.activeElement && document.activeElement.closest && document.activeElement.closest(".xterm"));
    if (e.key === "Escape") {
      // xterm owns Escape while the terminal modal has focus (vim/less/CLI
      // must receive it); every other modal closes normally.
      if (activeModalId === "modalWebTerminal" && _inXterm) return;
      window._closeAllModals();
      return;
    }
    // Alt+T: toggle the Web Terminal popup modal from anywhere (when no other
    // modal is open and focus is not inside a form control or the terminal).
    if (e.altKey && !e.ctrlKey && !e.metaKey && !e.shiftKey && e.key.toLowerCase() === "t") {
      const tag = (document.activeElement && document.activeElement.tagName || "").toLowerCase();
      const inField = tag === "input" || tag === "textarea" || tag === "select" || _inXterm;
      const shellHidden = $("appShell") && $("appShell").classList.contains("hidden");
      if (!shellHidden && !inField && (!activeModalId || activeModalId === "modalWebTerminal")) {
        e.preventDefault();
        if (activeModalId === "modalWebTerminal") closeTerminalModal();
        else openTerminalModal();
      }
      return;
    }
    // WCAG Modal Focus Trap (Tab / Shift+Tab stays inside open modal)
    if (e.key === "Tab" && activeModalId) {
      // xterm owns Tab while the terminal modal has focus (shell completion
      // must never be trapped by the modal focus loop).
      if (activeModalId === "modalWebTerminal" && _inXterm) return;
      const mEl = $(activeModalId);
      if (mEl && !mEl.classList.contains("hidden")) {
        const focusables = _getModalFocusables(mEl);
        if (focusables.length) {
          const first = focusables[0];
          const last = focusables[focusables.length - 1];
          if (e.shiftKey && (document.activeElement === first || !mEl.contains(document.activeElement))) {
            e.preventDefault();
            last.focus();
          } else if (!e.shiftKey && (document.activeElement === last || !mEl.contains(document.activeElement))) {
            e.preventDefault();
            first.focus();
          }
        }
      }
      return;
    }
    // PC Keyboard Shortcuts (disabled inside xterm terminal, login screen, or open modals)
    if ($("appShell").classList.contains("hidden") || activeModalId) return;
    if (document.activeElement && document.activeElement.closest(".xterm")) return;
    if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === "s") {
      e.preventDefault();
      doSaveUsb();
      return;
    }
    if (e.altKey && !e.ctrlKey && !e.metaKey && !e.shiftKey && /^[1-6]$/.test(e.key)) {
      const tag = (document.activeElement && document.activeElement.tagName || "").toLowerCase();
      if (tag === "input" || tag === "textarea" || tag === "select") return;
      const tabOrder = ["overview", "netsec", "gateway", "vms", "console", "system"];
      const idx = Number(e.key) - 1;
      if (tabOrder[idx]) {
        e.preventDefault();
        switchTab(tabOrder[idx]);
      }
    }
  });
  // ==================== UNIVERSAL SEARCHABLE SELECT OVERLAY ====================
  (function initSearchableSelects() {
    const SSEL_MIN_OPTIONS = 8;
    let activeSel = null;
    let activeIdx = -1;
    let visibleBtns = [];
    let touchOrigin = null;

    const pop = document.createElement("div");
    pop.className = "ssel-pop hidden";
    pop.setAttribute("role", "listbox");

    const head = document.createElement("div");
    head.className = "ssel-head";
    const inp = document.createElement("input");
    inp.type = "text";
    inp.className = "ssel-input";
    inp.autocomplete = "off";
    inp.spellcheck = false;
    const cnt = document.createElement("span");
    cnt.className = "ssel-count";
    const clr = document.createElement("button");
    clr.type = "button";
    clr.className = "ssel-clear hidden";
    clr.textContent = "×";
    clr.setAttribute("aria-label", "Clear");
    head.appendChild(inp);
    head.appendChild(cnt);
    head.appendChild(clr);

    const list = document.createElement("div");
    list.className = "ssel-list";
    pop.appendChild(head);
    pop.appendChild(list);
    document.body.appendChild(pop);

    function isSearchableSelect(el) {
      if (!el || el.tagName !== "SELECT") return false;
      if (el.multiple || el.disabled || el.dataset.noSearch === "1") return false;
      if (el.dataset.searchable === "1") return el.options.length > 0;
      return el.options.length >= SSEL_MIN_OPTIONS;
    }

    function appendHighlighted(targetEl, text, tokens) {
      if (!tokens.length) {
        targetEl.textContent = text;
        return;
      }
      const lower = text.toLowerCase();
      const ranges = [];
      for (const tok of tokens) {
        let pos = 0;
        while (pos < lower.length) {
          const hit = lower.indexOf(tok, pos);
          if (hit === -1) break;
          ranges.push([hit, hit + tok.length]);
          pos = hit + tok.length;
        }
      }
      if (!ranges.length) {
        targetEl.textContent = text;
        return;
      }
      ranges.sort((a, b) => a[0] - b[0]);
      const merged = [ranges[0]];
      for (let i = 1; i < ranges.length; i++) {
        const last = merged[merged.length - 1];
        if (ranges[i][0] <= last[1]) last[1] = Math.max(last[1], ranges[i][1]);
        else merged.push(ranges[i]);
      }
      let cur = 0;
      for (const [s, e] of merged) {
        if (s > cur) targetEl.appendChild(document.createTextNode(text.slice(cur, s)));
        const mk = document.createElement("mark");
        mk.textContent = text.slice(s, e);
        targetEl.appendChild(mk);
        cur = e;
      }
      if (cur < text.length) targetEl.appendChild(document.createTextNode(text.slice(cur)));
    }

    function positionPopover() {
      if (!activeSel || pop.classList.contains("hidden")) return;
      const rect = activeSel.getBoundingClientRect();
      if (rect.width === 0 && rect.height === 0) {
        closePopover(false);
        return;
      }
      const vw = window.innerWidth;
      const vh = window.innerHeight;
      const rawW = Math.round(rect.width);
      const popW = Math.min(rawW >= 160 ? rawW : Math.max(rawW, 184), vw - 16);
      const left = Math.max(8, Math.min(Math.round(rect.left), vw - popW - 8));
      pop.style.width = popW + "px";
      pop.style.left = left + "px";

      const spaceBelow = vh - rect.bottom - 10;
      const spaceAbove = rect.top - 10;
      const openUp = spaceBelow < 180 && spaceAbove > spaceBelow;
      const avail = Math.max(120, Math.min(280, (openUp ? spaceAbove : spaceBelow) - 46));
      list.style.maxHeight = avail + "px";

      if (openUp) {
        const estH = pop.offsetHeight || (avail + 46);
        pop.style.top = Math.max(8, Math.round(rect.top - estH - 4)) + "px";
      } else {
        pop.style.top = Math.round(rect.bottom + 4) + "px";
      }
    }

    function setActiveIndex(idx, scrollInto) {
      if (visibleBtns[activeIdx]) visibleBtns[activeIdx].classList.remove("is-active");
      if (!visibleBtns.length) {
        activeIdx = -1;
        return;
      }
      activeIdx = Math.max(0, Math.min(idx, visibleBtns.length - 1));
      const btn = visibleBtns[activeIdx];
      btn.classList.add("is-active");
      if (scrollInto) btn.scrollIntoView({ block: "nearest" });
    }

    function selectOption(opt) {
      if (!activeSel || !opt || opt.disabled) return;
      const sel = activeSel;
      const changed = sel.value !== opt.value || sel.selectedIndex !== opt.index;
      sel.value = opt.value;
      closePopover(true);
      if (changed) {
        sel.dispatchEvent(new Event("input", { bubbles: true }));
        sel.dispatchEvent(new Event("change", { bubbles: true }));
      }
    }

    function renderOptions() {
      if (!activeSel) return;
      if (!activeSel.isConnected || !isSearchableSelect(activeSel)) {
        closePopover(false);
        return;
      }
      inp.placeholder = L("搜索定位...", "Search options...");
      const q = inp.value.trim();
      clr.classList.toggle("hidden", !q);
      const tokens = q ? q.toLowerCase().split(/\s+/).filter(Boolean) : [];
      list.innerHTML = "";
      list.classList.toggle("mono", activeSel.classList.contains("mono"));
      visibleBtns = [];
      activeIdx = -1;

      const total = activeSel.options.length;
      let matched = 0;
      let selectedVisibleIdx = -1;

      function addOptionBtn(opt, groupLabel) {
        const text = (opt.textContent || "").trim();
        const hay = (text + " " + (opt.value || "") + " " + (groupLabel || "")).toLowerCase();
        if (tokens.length && !tokens.every((t) => hay.includes(t))) return false;
        matched++;
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "ssel-item" + (opt.selected ? " is-selected" : "");
        btn.disabled = !!opt.disabled;
        const lbl = document.createElement("span");
        lbl.className = "ssel-item-lbl";
        appendHighlighted(lbl, text || opt.value, tokens);
        btn.appendChild(lbl);
        if (opt.selected) {
          const chk = document.createElement("span");
          chk.className = "ssel-item-chk";
          chk.textContent = "✓";
          btn.appendChild(chk);
        }
        if (!opt.disabled) {
          const myIdx = visibleBtns.length;
          visibleBtns.push(btn);
          if (opt.selected) selectedVisibleIdx = myIdx;
          btn.addEventListener("mouseenter", () => setActiveIndex(myIdx, false));
          btn.addEventListener("mousedown", (ev) => {
            ev.preventDefault();
            selectOption(opt);
          });
        }
        list.appendChild(btn);
        return true;
      }

      for (const child of Array.from(activeSel.children)) {
        if (child.tagName === "OPTGROUP") {
          const groupOpts = Array.from(child.children).filter((c) => c.tagName === "OPTION");
          const groupFrag = [];
          for (const opt of groupOpts) {
            const text = (opt.textContent || "").trim();
            const hay = (text + " " + (opt.value || "") + " " + (child.label || "")).toLowerCase();
            if (!tokens.length || tokens.every((t) => hay.includes(t))) groupFrag.push(opt);
          }
          if (groupFrag.length) {
            const gh = document.createElement("div");
            gh.className = "ssel-group";
            gh.textContent = child.label || "";
            list.appendChild(gh);
            for (const opt of groupFrag) addOptionBtn(opt, child.label || "");
          }
        } else if (child.tagName === "OPTION") {
          addOptionBtn(child);
        }
      }

      cnt.textContent = q ? `${matched}/${total}` : `${total}`;
      if (!matched) {
        const empty = document.createElement("div");
        empty.className = "ssel-empty";
        empty.textContent = L("无匹配选项", "No matching options");
        list.appendChild(empty);
      } else {
        setActiveIndex(selectedVisibleIdx >= 0 ? selectedVisibleIdx : 0, true);
      }
      positionPopover();
    }

    const selObserver = typeof MutationObserver === "function"
      ? new MutationObserver(() => {
        if (!activeSel || pop.classList.contains("hidden")) return;
        if (!activeSel.isConnected || !isSearchableSelect(activeSel)) closePopover(false);
        else renderOptions();
      })
      : null;

    function closePopover(restoreFocus) {
      if (selObserver) selObserver.disconnect();
      if (!activeSel) {
        pop.classList.add("hidden");
        return;
      }
      const prev = activeSel;
      activeSel.classList.remove("ssel-open");
      activeSel = null;
      visibleBtns = [];
      activeIdx = -1;
      pop.classList.add("hidden");
      if (restoreFocus && prev.isConnected) {
        try { prev.focus({ preventScroll: true }); } catch (_) {}
      }
    }

    function openPopover(sel) {
      if (activeSel === sel && !pop.classList.contains("hidden")) {
        closePopover(true);
        return;
      }
      if (selObserver) selObserver.disconnect();
      if (activeSel) activeSel.classList.remove("ssel-open");
      activeSel = sel;
      activeSel.classList.add("ssel-open");
      inp.value = "";
      inp.placeholder = L("搜索定位...", "Search options...");
      pop.classList.remove("hidden");
      renderOptions();
      if (selObserver && activeSel) {
        selObserver.observe(activeSel, { childList: true, subtree: true, attributes: true, characterData: true });
      }
      requestAnimationFrame(() => {
        positionPopover();
        try { inp.focus({ preventScroll: true }); } catch (_) {}
      });
    }

    window._closeSearchSelect = () => closePopover(false);
    window._refreshSearchSelect = () => {
      if (!activeSel || pop.classList.contains("hidden")) return;
      if (!activeSel.isConnected || !isSearchableSelect(activeSel)) closePopover(false);
      else renderOptions();
    };

    inp.addEventListener("input", renderOptions);
    clr.addEventListener("mousedown", (e) => {
      e.preventDefault();
      inp.value = "";
      renderOptions();
      inp.focus();
    });
    inp.addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown") {
        e.preventDefault();
        setActiveIndex(activeIdx + 1, true);
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        setActiveIndex(activeIdx - 1, true);
      } else if (e.key === "Enter") {
        e.preventDefault();
        if (visibleBtns[activeIdx]) visibleBtns[activeIdx].dispatchEvent(new MouseEvent("mousedown", { bubbles: false }));
      } else if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        closePopover(true);
      } else if (e.key === "Tab") {
        closePopover(false);
      }
    });

    document.addEventListener("mousedown", (e) => {
      if (pop.contains(e.target)) return;
      const sel = e.target && e.target.closest ? e.target.closest("select") : null;
      if (sel && e.button === 0 && isSearchableSelect(sel)) {
        e.preventDefault();
        openPopover(sel);
        return;
      }
      if (activeSel) closePopover(false);
    }, true);

    document.addEventListener("touchstart", (e) => {
      const sel = e.target && e.target.closest ? e.target.closest("select") : null;
      if (sel && isSearchableSelect(sel) && e.touches && e.touches.length === 1) {
        touchOrigin = { sel, x: e.touches[0].clientX, y: e.touches[0].clientY };
      } else {
        touchOrigin = null;
      }
    }, { passive: true, capture: true });

    document.addEventListener("touchend", (e) => {
      if (!touchOrigin) return;
      const t = e.changedTouches && e.changedTouches[0];
      const { sel, x, y } = touchOrigin;
      touchOrigin = null;
      if (!t || Math.hypot(t.clientX - x, t.clientY - y) > 10) return;
      if (isSearchableSelect(sel)) {
        e.preventDefault();
        openPopover(sel);
      }
    }, { passive: false, capture: true });

    document.addEventListener("keydown", (e) => {
      if (activeSel && !pop.classList.contains("hidden") && e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
        closePopover(true);
        return;
      }
      const el = document.activeElement;
      if (isSearchableSelect(el) && (e.key === "Enter" || e.key === " " || e.key === "ArrowDown" || e.key === "ArrowUp")) {
        e.preventDefault();
        openPopover(el);
      }
    }, true);

    window.addEventListener("resize", positionPopover);
    window.addEventListener("scroll", (e) => {
      if (!activeSel || pop.contains(e.target)) return;
      const r = activeSel.getBoundingClientRect();
      if (r.bottom < 0 || r.top > window.innerHeight) closePopover(false);
      else positionPopover();
    }, true);
  })();

  // ===== v5 unified plugin framework: global host SDK for plugin ui_script =====
  // window.ApplianceSDK is the single CSP-safe contract exposed to same-origin
  // plugin scripts served from /static/plugins/<id>/ (see
  // docs/designs/v5-plugin-framework.md §5.2): shared helpers, action
  // registration into the unified data-action/data-change delegation, and a
  // plugin lifecycle registry (registerPlugin/getPlugin keyed by plugin id).
  // Plugin scripts must stay declarative: no inline <script>, no on*=
  // handlers — interactions ride through registerActions().
  const AppliancePluginRegistry = new Map();
  window.ApplianceSDK = Object.freeze({
    api, esc, escHtml, confirmAction, promptAction, showToast, Pollers, t,
    SearchSelect: {
      close() { if (typeof window._closeSearchSelect === "function") window._closeSearchSelect(); },
      refresh() { if (typeof window._refreshSearchSelect === "function") window._refreshSearchSelect(); },
    },
    registerActions(map) {
      if (!map || typeof map !== "object") return;
      for (const [name, fn] of Object.entries(map)) {
        if (typeof fn === "function") window.__applianceRegisterAction(name, fn);
      }
    },
    registerPlugin(pluginId, lifecycle) {
      const id = String(pluginId || "").trim();
      if (!id || !lifecycle || typeof lifecycle !== "object") return false;
      AppliancePluginRegistry.set(id, {
        mount: typeof lifecycle.mount === "function" ? lifecycle.mount : null,
        unmount: typeof lifecycle.unmount === "function" ? lifecycle.unmount : null,
      });
      return true;
    },
    getPlugin(pluginId) {
      return AppliancePluginRegistry.get(String(pluginId || "").trim()) || null;
    },
  });
