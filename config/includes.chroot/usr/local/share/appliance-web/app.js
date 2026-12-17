(() => {
  let lang = localStorage.getItem("appliance_lang") || "en";
  let theme = localStorage.getItem("appliance_theme") === "light" ? "light" : "dark";
  let appStatus = null;
  let appVersion = "";
  let activeTab = "overview";
  let activeSub = { netsec: "net-ifaces", gateway: "gw-proxy", vms: "vm-list", console: "con-logs", system: "sys-maint" };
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
  let birdFormHydrated = false;
  let lastBirdOverview = null;
  let lastSsShareData = null;
  let rbFormHydrated = false;
  let lastRbOverview = null;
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
      vms: "nav_vms", console: "nav_console", system: "nav_system"
    };
    if ($("topTitle")) $("topTitle").textContent = t(navKeyMap[activeTab] || "nav_overview");
    renderProtocolBadge();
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

  function startIfaceStatsPoller() {
    prevStatsSample = null;
    Pollers.start("ifaceStats", {
      fn: pollIfaceStats,
      intervalMs: 3000,
      initialDelayMs: 1000,
      immediate: true,
      isActive: () => activeTab === "netsec" && activeSub.netsec === "net-ifaces",
      onResume: () => { prevStatsSample = null; },
    });
  }

  async function pollIfaceStats() {
    try {
      const sample = await api("/api/network/stats");
      const nowStats = sample.stats || {};
      const dt = prevStatsSample ? Math.max(0.2, sample.ts - prevStatsSample.ts) : 0;
      Object.keys(nowStats).forEach((name) => {
        const cur = nowStats[name];
        const prev = prevStatsSample && prevStatsSample.stats ? prevStatsSample.stats[name] : null;
        let rxMbps = 0, txMbps = 0;
        if (prev && dt > 0) {
          rxMbps = Math.max(0, (cur.rx_bytes - prev.rx_bytes) * 8 / dt / 1e6);
          txMbps = Math.max(0, (cur.tx_bytes - prev.tx_bytes) * 8 / dt / 1e6);
        }
        liveRatesMap[name] = {
          rxMbps, txMbps, rxBytes: cur.rx_bytes, txBytes: cur.tx_bytes,
          state: cur.state, speed: cur.speed
        };
        const rateEl = document.getElementById("rate-" + name);
        const totEl = document.getElementById("tot-" + name);
        if (rateEl) rateEl.textContent = `↓ ${fmtRateMbps(rxMbps)} / ↑ ${fmtRateMbps(txMbps)}`;
        if (totEl) totEl.textContent = `Boot ↓ ${fmtSize(cur.rx_bytes)} / ↑ ${fmtSize(cur.tx_bytes)}`;
      });
      prevStatsSample = sample;
    } catch (_) {}
  }

  function showShell(mode) {
    $("authContainer").classList.toggle("hidden", mode === "main");
    $("viewFirstBoot").classList.toggle("hidden", mode !== "firstboot");
    $("viewLogin").classList.toggle("hidden", mode !== "login");
    $("appShell").classList.toggle("hidden", mode !== "main");
    $("mobileNav").classList.toggle("hidden", mode !== "main");
  }

  function switchSubTab(group, subId) {
    if (typeof window._closeSearchSelect === "function") window._closeSearchSelect();
    activeSub[group] = subId;
    Pollers.pruneInactive();
    document.querySelectorAll(`.subtabs[data-group="${group}"]`).forEach((bar) => {
      bar.setAttribute("role", "tablist");
      bar.querySelectorAll(".subtab").forEach((b) => {
        const isAct = b.dataset.sub === subId;
        b.setAttribute("role", "tab");
        b.setAttribute("aria-selected", isAct ? "true" : "false");
        b.classList.toggle("active", isAct);
        if (isAct && window.innerWidth <= 960) {
          try { b.scrollIntoView({ behavior: "smooth", block: "nearest", inline: "center" }); } catch (_) {}
        }
      });
    });
    const map = {
      netsec: ["net-ifaces", "net-fw", "net-diag"],
      gateway: ["gw-proxy", "gw-simple", "gw-smart", "gw-ss", "gw-bird", "gw-activity"],
      vms: ["vm-list", "vm-create", "vm-pci"],
      console: ["con-logs", "con-log-policy"],
      system: ["sys-maint", "sys-ota", "sys-sysctl"]
    };
    (map[group] || []).forEach((s) => $("sub-" + s).classList.toggle("hidden", s !== subId));
    syncUrlHash(group, subId);
    if (subId === "net-ifaces") { loadNetwork(); startIfaceStatsPoller(); }
    else if (subId === "net-fw") loadFirewall();
    else if (subId === "net-diag") loadDiagnosticsTab();
    else if (subId === "gw-proxy") { loadGateway(gwProfileDirty); startGwTelemetryPoller(); }
    else if (subId === "gw-simple") { loadSimpleRouting(); loadSrRulesets(true); startGwTelemetryPoller(); }
    else if (subId === "gw-smart") { loadSmartSelectStatus(); startSmartSelectPoller(); }
    else if (subId === "gw-ss") { loadSsShare(false); startSsSharePoller(); }
    else if (subId === "gw-bird") { loadGateway(gwProfileDirty); loadBirdBypassOverview(); }
    else if (subId === "gw-activity") { gwConnPaused = false; updateGwConnPauseBtn(); loadGwActivity(); startGwActivityPoller(); }
    else if (subId === "sys-maint") { refreshOverview(); loadSystemBackupTab(); }
    else if (subId === "sys-ota") loadOtaTab();
    else if (subId === "sys-sysctl") loadSysctlTab();
    else if (subId === "vm-list") { loadVms(); startVmStatsPoller(); }
    else if (subId === "vm-create") loadVms();
    else if (subId === "vm-pci") loadPci();
    else if (subId === "con-logs") {
      if ($("logLiveTail") && $("logLiveTail").checked) startLogPoller(true);
      else loadLogs();
      loadLogPolicy(true);
    }
    else if (subId === "con-log-policy") loadLogPolicy(false);
  }

  document.querySelectorAll(".subtabs[data-group]").forEach((bar) => {
    const grp = bar.dataset.group;
    bar.querySelectorAll(".subtab").forEach((btn) => {
      btn.addEventListener("click", () => switchSubTab(grp, btn.dataset.sub));
    });
  });

  const SUBTAB_MAP = {
    netsec: ["net-ifaces", "net-fw", "net-diag"],
    gateway: ["gw-proxy", "gw-simple", "gw-smart", "gw-ss", "gw-bird", "gw-activity"],
    vms: ["vm-list", "vm-create", "vm-pci"],
    console: ["con-logs", "con-log-policy"],
    system: ["sys-maint", "sys-ota", "sys-sysctl"]
  };
  let _suppressHashSync = false;
  function syncUrlHash(tab, sub) {
    if (_suppressHashSync) return;
    const h = sub ? `#/${tab}/${sub}` : `#/${tab}`;
    if (window.location.hash !== h) {
      try { history.replaceState(null, "", h); } catch (_) {}
    }
  }
  function navigateFromHash(fallbackTab = "overview") {
    const raw = (window.location.hash || "").replace(/^#\/?/, "").trim();
    let parts = raw ? raw.split("/").filter(Boolean) : [];
    // Legacy/deep links: #/logs -> the dedicated Logs tab; #/console/con-term
    // -> the logs subtab plus the Web Terminal popup modal.
    if (parts[0] === "logs") parts = ["console", "con-logs"];
    let pendingTerm = false;
    if (parts[0] === "console" && parts[1] === "con-term") { parts = ["console", "con-logs"]; pendingTerm = true; }
    const validTabs = ["overview", "netsec", "gateway", "vms", "console", "system"];
    const tab = validTabs.includes(parts[0]) ? parts[0] : fallbackTab;
    if (parts[1] && SUBTAB_MAP[tab] && SUBTAB_MAP[tab].includes(parts[1])) {
      activeSub[tab] = parts[1];
    }
    _suppressHashSync = true;
    try { switchTab(tab); } finally { _suppressHashSync = false; }
    syncUrlHash(tab, SUBTAB_MAP[tab] ? activeSub[tab] : "");
    if (pendingTerm) setTimeout(() => { openTerminalModal(); }, 0);
  }
  window.addEventListener("hashchange", () => {
    if (!$("appShell").classList.contains("hidden")) navigateFromHash(activeTab);
  });

  function switchTab(tab) {
    if (typeof window._closeSearchSelect === "function") window._closeSearchSelect();
    activeTab = tab;
    Pollers.pruneInactive();
    document.querySelectorAll("#sideNav .nav-item").forEach((b) => {
      const isAct = b.dataset.tab === tab;
      b.classList.toggle("active", isAct);
      if (isAct) b.setAttribute("aria-current", "page");
      else b.removeAttribute("aria-current");
    });
    document.querySelectorAll("#mobileNav .mnav-btn[data-tab]").forEach((b) => {
      const isAct = b.dataset.tab === tab;
      b.classList.toggle("active", isAct);
      if (isAct) b.setAttribute("aria-current", "page");
      else b.removeAttribute("aria-current");
    });
    const isSecondary = ["gateway", "console", "system"].includes(tab);
    if ($("btnMobileMore")) {
      $("btnMobileMore").classList.toggle("active", isSecondary);
      $("btnMobileMore").setAttribute("aria-expanded", "false");
    }
    document.querySelectorAll("[data-sheet-tab]").forEach((b) => {
      b.classList.toggle("active", b.dataset.sheetTab === tab);
    });
    ["overview", "netsec", "gateway", "vms", "console", "system"].forEach((id) => {
      $("tab-" + id).classList.toggle("hidden", id !== tab);
    });
    $("mobileSheetBackdrop").classList.add("hidden");
    applyI18n();

    if (tab === "overview") { syncUrlHash("overview", ""); refreshOverview(); }
    else if (tab === "netsec") switchSubTab("netsec", activeSub.netsec);
    else if (tab === "gateway") switchSubTab("gateway", activeSub.gateway);
    else if (tab === "vms") switchSubTab("vms", activeSub.vms);
    else if (tab === "console") switchSubTab("console", activeSub.console);
    else if (tab === "system") switchSubTab("system", activeSub.system);
  }

  document.querySelectorAll("#sideNav .nav-item").forEach((b) => b.addEventListener("click", () => switchTab(b.dataset.tab)));
  document.querySelectorAll("#mobileNav .mnav-btn[data-tab]").forEach((b) => b.addEventListener("click", () => switchTab(b.dataset.tab)));
  $("btnMobileMore").addEventListener("click", () => {
    const bd = $("mobileSheetBackdrop");
    const willOpen = bd.classList.contains("hidden");
    bd.classList.toggle("hidden");
    $("btnMobileMore").setAttribute("aria-expanded", willOpen ? "true" : "false");
  });
  $("mobileSheetBackdrop").addEventListener("click", (e) => {
    if (e.target === $("mobileSheetBackdrop")) {
      $("mobileSheetBackdrop").classList.add("hidden");
      if ($("btnMobileMore")) $("btnMobileMore").setAttribute("aria-expanded", "false");
    }
  });
  document.querySelectorAll("[data-sheet-tab]").forEach((b) => b.addEventListener("click", () => switchTab(b.dataset.sheetTab)));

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

  // ==================== Overview & Auth ====================
  function renderTopology(st) {
    const box = $("topoCanvas");
    if (!box) return;
    const nics = st.nics || [];
    const vms = st.vms || [];
    const cfgNics = (st.network_config && st.network_config.nics) || [];
    const roleByIface = {};
    cfgNics.forEach((cn) => { if (cn.iface) roleByIface[cn.iface] = cn.role; });

    const bridges = nics.filter((n) => n.kind === "bridge");
    const standalone = nics.filter((n) => n.kind !== "bridge" && !n.master);
    const rows = [];

    const nicNodeHtml = (n) => {
      const role = roleByIface[n.name] || "";
      const isWan = /wan/i.test(n.name) || role === "macvtap-wan" || role === "vfio-passthrough";
      const isLan = /lan/i.test(n.name);
      const isTransit = /transit/i.test(n.name);
      return `
        <div class="topo-node" onclick="document.querySelector('[data-tab=netsec]').click()">
          <div class="topo-node-head">
            <span class="mono"><strong>${esc(n.name)}</strong></span>
            <span class="badge ${n.state === "up" ? "ok" : "warn"}">${esc(n.state)}</span>
          </div>
          <div class="muted mono">${esc((n.ipv4 && n.ipv4.length) ? n.ipv4.join(", ") : (n.mac || "-"))}</div>
          <div class="topo-tags">
            ${isWan ? '<span class="topo-tag wan">WAN</span>' : ""}
            ${isLan ? '<span class="topo-tag lan">LAN</span>' : ""}
            ${isTransit ? '<span class="topo-tag vm">BGP</span>' : ""}
            ${role ? `<span class="topo-tag">${esc(role)}</span>` : ""}
            <span class="topo-tag">${esc(n.driver)}</span>
          </div>
        </div>
      `;
    };

    bridges.forEach((br) => {
      const attachedPorts = nics.filter((n) => n.master === br.name);
      const attachedVms = vms.filter((v) => (v.nics || []).some((vn) => vn.target === br.name));
      const parts = [nicNodeHtml(br)];
      attachedPorts.forEach((p) => { parts.push('<div class="topo-link"></div>', nicNodeHtml(p)); });
      attachedVms.forEach((vm) => {
        parts.push('<div class="topo-link"></div>', `
          <div class="topo-node" onclick="document.querySelector('[data-tab=vms]').click()">
            <div class="topo-node-head">
              <span class="mono"><strong>${esc(vm.name)}</strong></span>
              <span class="badge ${vm.state === "running" ? "ok" : "warn"}">${esc(vm.state)}</span>
            </div>
            <div class="muted mono">KVM Guest</div>
            <div class="topo-tags"><span class="topo-tag vm">VM</span><span class="topo-tag">${esc(br.name)}</span></div>
          </div>
        `);
      });
      rows.push(`<div class="topo-row">${parts.join("")}</div>`);
    });

    if (standalone.length) {
      const items = standalone.map((n) => {
        const directVms = vms.filter((v) => (v.nics || []).some((vn) => vn.type === "macvtap" && vn.target === n.name));
        if (!directVms.length) return nicNodeHtml(n);
        const chain = [nicNodeHtml(n)];
        directVms.forEach((vm) => {
          chain.push('<div class="topo-link"></div>', `
            <div class="topo-node" onclick="document.querySelector('[data-tab=vms]').click()">
              <div class="topo-node-head">
                <span class="mono"><strong>${esc(vm.name)}</strong></span>
                <span class="badge ${vm.state === "running" ? "ok" : "warn"}">${esc(vm.state)}</span>
              </div>
              <div class="muted mono">macvtap passthrough</div>
              <div class="topo-tags"><span class="topo-tag wan">macvtap</span><span class="topo-tag">${esc(n.name)}</span></div>
            </div>
          `);
        });
        return chain.join("");
      });
      rows.push(`<div class="topo-row">${items.join("")}</div>`);
    }
    box.innerHTML = rows.join("") || '<div class="muted">No network interfaces discovered yet.</div>';
  }

  function renderOverview(st) {
    appStatus = st;
    renderProtocolBadge();
    $("sideHost").textContent = st.hostname || "debian-kvm";
    $("loginHostBadge").textContent = st.hostname || "debian-kvm";
    $("fbHost").value = st.hostname || "debian-kvm";
    $("stHost").textContent = st.hostname || "-";
    if ($("stKernel")) $("stKernel").textContent = st.kernel || "-";
    if ($("stUptime")) $("stUptime").textContent = fmtUptime(st.uptime_sec || 0);
    if ($("stCpuCores")) $("stCpuCores").textContent = `${st.cpu_count || 1} Cores`;
    if ($("stCpuModel")) $("stCpuModel").textContent = st.cpu_model || "x86_64";
    if ($("stCpuTemp")) $("stCpuTemp").textContent = st.cpu_temp_c !== null && st.cpu_temp_c !== undefined ? `${st.cpu_temp_c}°C` : "N/A";
    if ($("stLoadAvg")) $("stLoadAvg").textContent = st.load_avg || "-";
    if ($("stVmCount")) $("stVmCount").textContent = `${st.vms_running || 0} / ${st.vms_total || 0}`;
    if ($("stWgCount")) $("stWgCount").textContent = `${st.wg_up || 0} / ${st.wg_total || 0}`;
    if ($("stPersist")) $("stPersist").textContent = st.persistence_dev ? `USB: ${st.persistence_dev}` : "LABEL=persistence not detected";

    setMeter("mMem", st.mem_used_pct || 0, st.mem_used_mb || 0, st.mem_avail_mb || 0, st.mem_total_mb || 0);
    const storage = st.storage || {};
    if (storage.run_vm && storage.run_vm.mounted) {
      setMeter("mRunVm", storage.run_vm.used_pct, storage.run_vm.used_mb, storage.run_vm.avail_mb, storage.run_vm.total_mb);
    }
    if (storage.overlay && storage.overlay.mounted) {
      setMeter("mOverlay", storage.overlay.used_pct, storage.overlay.used_mb, storage.overlay.avail_mb, storage.overlay.total_mb);
    }
    if ($("stUsbState")) $("stUsbState").textContent = storage.usb_runtime_mounted ? "Mounted (Busy)" : "Detached (Safe)";

    const preloadBox = $("preloadWarnBanner");
    if (preloadBox) {
      const pw = st.preload_status && Array.isArray(st.preload_status.warnings) ? st.preload_status.warnings : [];
      const pl = $("preloadWarnList");
      if (pl) {
        pl.textContent = "";
        pw.forEach((w) => {
          const li = document.createElement("li");
          li.textContent = String(w);
          pl.appendChild(li);
        });
      }
      preloadBox.classList.toggle("show", pw.length > 0);
    }

    const pipe = st.pipeline || {};
    const boot = pipe.boot_status || {};
    if ($("stBootBadge")) {
      $("stBootBadge").textContent = boot.status || "live";
      $("stBootBadge").className = "badge " + (boot.status === "ok" || boot.status === "fresh" ? "ok" : "warn");
    }
    if ($("stBootDetail")) $("stBootDetail").textContent = boot.message || boot.status || "hydrated";
    const clk = pipe.clock || {};
    if ($("stClock")) $("stClock").textContent = clk.ntp_synchronized ? "NTP Synced" : "Unsynced";

    const bird = pipe.bird || {};
    if ($("stBirdState")) $("stBirdState").textContent = bird.available ? bird.state : "inactive";
    if ($("stBirdRoutes")) $("stBirdRoutes").textContent = String(bird.prefixes_exported || 0);
    const proxy = pipe.proxy || {};
    if ($("stProxyEngine")) $("stProxyEngine").textContent = proxy.active_engine || "none";
    if ($("stProxyRss")) $("stProxyRss").textContent = `${proxy.rss_mb || 0} MB`;
    if ($("stBpffs")) $("stBpffs").textContent = proxy.bpffs_mounted ? "bpffs OK" : "no bpffs";

    const cnt = pipe.nft_counters || {};
    const cntKeys = Object.keys(cnt);
    if ($("stNftCounters")) {
      $("stNftCounters").textContent = cntKeys.length
        ? cntKeys.slice(0, 3).map((k) => `${k.split(".").pop()}: ${cnt[k].packets}p`).join(" · ")
        : "nft counters: 0";
    }

    const unsaved = pipe.unsaved || {};
    renderUnsavedIndicator(unsaved);

    renderTopology(st);

    const s = st.ssh || {};
    $("stSshRoot").textContent = s.permit_root_login || "-";
    $("stSshPw").textContent = s.password_authentication || "-";
    $("stSshKeys").textContent = String(s.authorized_key_count ?? 0);

    $("ovNicBody").innerHTML = (st.nics || []).map((n) => `
      <tr>
        <td data-label="Interface" class="mono">${esc(n.name)}</td>
        <td data-label="PCI BDF" class="mono">${esc(n.bdf || "-")}</td>
        <td data-label="Driver" class="mono">${esc(n.kind)} / ${esc(n.driver)}</td>
        <td data-label="Link"><span class="badge ${n.state === "up" ? "ok" : "warn"}">${esc(n.state)}${n.speed ? " " + esc(n.speed) : ""}</span></td>
        <td data-label="Bridge" class="mono">${esc(n.master || "-")}</td>
        <td data-label="MAC" class="mono">${esc(n.mac || "-")}</td>
        <td data-label="IPv4" class="mono">${esc((n.ipv4 && n.ipv4.length) ? n.ipv4.join(", ") : "-")}</td>
      </tr>
    `).join("") || '<tr><td colspan="7" class="muted">No interfaces detected</td></tr>';
    updateRollbackBanner(st.network_rollback);
    updateFwRollbackBanner(st.firewall_rollback);
  }

  async function refreshOverview() {
    try { renderOverview(await api("/api/status")); }
    catch (e) { showAlert("globalMsg", "err", e.message || L("刷新系统状态失败", "Failed to refresh host status.")); }
    // Batch 3: runtime degradation summary + cgroup memory budget — parallel,
    // silently degraded on failure so the core status cards are never blocked.
    api("/api/system/health").then(renderOvHealth).catch(() => {});
  }

  function gotoDegTarget(tab, subtab) {
    const t0 = String(tab || "");
    if (!["overview", "netsec", "gateway", "vms", "console", "system"].includes(t0)) return;
    const s0 = String(subtab || "");
    if (s0 && SUBTAB_MAP[t0] && SUBTAB_MAP[t0].includes(s0)) activeSub[t0] = s0;
    switchTab(t0);
  }

  function renderOvHealth(data) {
    const d = (data && typeof data === "object") ? data : {};
    lastOvHealthData = d;
    const degs = Array.isArray(d.degradations) ? d.degradations : [];
    const card = $("ovDegradationsCard");
    if (card) {
      card.classList.toggle("hidden", degs.length === 0);
      const cnt = $("ovDegCount");
      if (cnt) {
        cnt.textContent = String(degs.length);
        cnt.className = "badge " + (degs.some((x) => String((x && x.severity) || "") === "err") ? "err" : "warn");
      }
      const list = $("ovDegList");
      if (list) {
        list.innerHTML = degs.map((it) => {
          const sev = String((it && it.severity) || "info");
          const sevCls = sev === "err" ? "err" : (sev === "warn" ? "warn" : "");
          const sevLabel = t("ov_deg_sev_" + sev);
          const titleText = (it && it.title_key && i18nKeyExists(it.title_key)) ? tf(it.title_key, it.params) : String((it && it.title) || "");
          const detailText = (it && it.detail_key && i18nKeyExists(it.detail_key)) ? tf(it.detail_key, it.params) : String((it && it.detail) || "");
          return `<div class="ov-deg-item">
            <span class="badge ${sevCls}">${esc(sevLabel)}</span>
            <div class="ov-deg-main">
              <div class="ov-deg-title">${esc(titleText)}</div>
              <div class="ov-deg-detail muted">${esc(detailText)}</div>
            </div>
            <button type="button" class="btn btn-secondary btn-sm" data-deg-tab="${esc(it.tab)}" data-deg-sub="${esc(it.subtab || "")}">${esc(t("ov_deg_goto"))}</button>
          </div>`;
        }).join("");
        list.querySelectorAll("[data-deg-tab]").forEach((btn) => {
          btn.addEventListener("click", () => gotoDegTarget(btn.dataset.degTab, btn.dataset.degSub));
        });
      }
    }
    const mb = (d.memory_budget && typeof d.memory_budget === "object") ? d.memory_budget : {};
    const host = (mb.host && typeof mb.host === "object") ? mb.host : {};
    const totalBytes = Number(host.total_bytes) || 0;
    if (totalBytes > 0) {
      setMeter("ovMemHost", Number(host.used_pct) || 0,
        (Number(host.used_bytes) || 0) / 1048576,
        (Number(host.available_bytes) || 0) / 1048576,
        totalBytes / 1048576);
    }
    const grid = $("ovMemServicesGrid");
    if (grid) {
      const svcs = Array.isArray(mb.services) ? mb.services : [];
      grid.innerHTML = svcs.map((s) => {
        const unit = String((s && s.unit) || "");
        const curMb = (Number(s.current_bytes) || 0) / 1048576;
        const maxB = (s && s.max_bytes != null) ? Number(s.max_bytes) : 0;
        const maxLbl = maxB > 0 ? `${(maxB / 1048576).toFixed(0)}` : t("ov_mem_no_limit");
        const pct = (s && s.pct != null) ? Number(s.pct) : null;
        const oomKill = Number((s && s.oom_kill) || 0);
        const fillCls = pct == null ? "" : (pct >= 85 ? " err" : (pct >= 70 ? " warn" : ""));
        const bar = pct == null ? "" : `<div class="meter-bar"><div class="meter-fill${fillCls}" style="width:${Math.min(100, Math.max(0, pct)).toFixed(1)}%;"></div></div>`;
        return `<div class="ov-mem-svc">
          <div class="ov-mem-svc-head"><span class="mono">${esc(unit)}</span>${oomKill > 0 ? `<span class="badge err">${esc(t("ov_mem_oom_kill"))} ×${oomKill}</span>` : ""}</div>
          ${bar}
          <div class="ov-mem-svc-meta mono">${curMb.toFixed(1)} / ${esc(maxLbl)} MB${pct == null ? "" : ` · ${pct}%`}</div>
        </div>`;
      }).join("") || `<div class="muted">-</div>`;
    }
    const tmpfsEl = $("ovMemTmpfsList");
    if (tmpfsEl) {
      const mounts = Array.isArray(mb.tmpfs) ? mb.tmpfs : [];
      tmpfsEl.innerHTML = mounts.map((m) => {
        const pct = (m && m.used_pct != null) ? Number(m.used_pct) : 0;
        const fillCls = pct >= 85 ? " err" : (pct >= 70 ? " warn" : "");
        return `<div class="meter-row">
          <div class="meter-head"><span class="mono">${esc(String((m && m.path) || ""))}</span><span class="mono">${pct}%</span></div>
          <div class="meter-bar"><div class="meter-fill${fillCls}" style="width:${Math.min(100, Math.max(0, pct))}%;"></div></div>
          <div class="meter-sub"><span>${esc(fmtMB((Number((m && m.used_bytes) || 0)) / 1048576))}</span><span>${esc(fmtMB((Number((m && m.total_bytes) || 0)) / 1048576))}</span></div>
        </div>`;
      }).join("");
    }
  }

  async function bootCheck() {
    applyI18n();
    try {
      const auth = await api("/api/auth/state");
      appStatus = auth.status;
      appVersion = String((auth.status && auth.status.version) || "").replace(/^v/i, "");
      applyVersionChrome();
      if (!auth.initialized) {
        renderOverview(auth.status);
        showShell("firstboot");
        if (typeof loadFirstBootOta === "function") loadFirstBootOta();
      } else if (!auth.authenticated) {
        $("loginHostBadge").textContent = auth.status.hostname || "debian-kvm";
        showShell("login");
      } else {
        renderOverview(auth.status);
        showShell("main");
        navigateFromHash("overview");
      }
    } catch (e) {
      showShell("login");
      showAlert("loginMsg", "err", e.message || L("无法连接宿主机管理服务", "Unable to reach appliance management API."));
    }
  }

  $("btnFirstBoot").addEventListener("click", async () => {
    hideAlert("fbMsg");
    const pw = $("fbPw").value, pw2 = $("fbPw2").value;
    if (pw.length < 6) return showAlert("fbMsg", "err", L("密码长度至少为 6 位。", "Password must be at least 6 characters."));
    if (pw !== pw2) return showAlert("fbMsg", "err", L("两次输入的密码不一致。", "Passwords do not match."));
    const btn = $("btnFirstBoot"); btn.disabled = true;
    try {
      const sshPubKey = ($("fbSshKey") && $("fbSshKey").value || "").trim();
      const res = await api("/api/first-boot", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          hostname: $("fbHost").value.trim(),
          root_password: pw,
          ssh_public_key: sshPubKey,
          persist: $("fbPersist").checked,
        })
      });
      renderOverview(res.status);
      showShell("main");
      navigateFromHash("overview");
      if (res.save_output) showAlert("globalMsg", "ok", res.save_output);
    } catch (e) { showAlert("fbMsg", "err", e.message); }
    finally { btn.disabled = false; }
  });

  async function doLogin() {
    hideAlert("loginMsg");
    try {
      const res = await api("/api/auth/login", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password: $("loginPw").value })
      });
      $("loginPw").value = "";
      renderOverview(res.status);
      showShell("main");
      navigateFromHash("overview");
    } catch (e) { showAlert("loginMsg", "err", e.message); }
  }
  $("btnLogin").addEventListener("click", doLogin);
  $("loginPw").addEventListener("keydown", (e) => { if (e.key === "Enter") doLogin(); });

  async function doLogout() {
    disconnectTerminal();
    resetSessionUiState();
    await fetch("/api/auth/logout", { method: "POST" });
    $("mobileSheetBackdrop").classList.add("hidden");
    showShell("login");
  }
  if ($("btnLogoutTop")) $("btnLogoutTop").addEventListener("click", doLogout);
  if ($("btnLogoutMobile")) $("btnLogoutMobile").addEventListener("click", doLogout);

  function classifyUnsavedPath(rel) {
    const p = String(rel || "").replace(/^\/+/, "");
    if (p === "etc/appliance/firewall.json" || p === "etc/nftables.conf") return { id: "fw", label: () => L("防火墙与策略路由", "Firewall & Policy Routing") };
    if (p === "etc/appliance/network.json" || p.startsWith("etc/systemd/network/")) return { id: "net", label: () => L("网络接口与网桥", "Network & Interfaces") };
    if (p === "etc/appliance/ethtool.json") return { id: "ethtool", label: () => L("物理网卡硬件与队列", "Physical NIC Hardware") };
    if (p.startsWith("etc/sysctl.d/")) return { id: "sysctl", label: () => L("内核调优 (sysctl)", "Kernel Tuning (sysctl)") };
    if (p === "etc/appliance/wireguard.json" || p.startsWith("etc/wireguard/")) return { id: "wg", label: () => L("WireGuard VPN", "WireGuard VPN") };
    if (p.startsWith("etc/appliance/proxy/")) return { id: "proxy", label: () => L("透明代理引擎", "Transparent Proxy") };
    if (p.startsWith("etc/bird/")) return { id: "bird", label: () => L("BIRD 2 BGP 路由", "BIRD 2 BGP") };
    if (p.startsWith("etc/libvirt/qemu/") || p === "etc/appliance/autostart.json") return { id: "vm", label: () => L("虚拟机与自启", "VMs & Autostart") };
    if (p === "etc/appliance/credentials.shadow" || p.startsWith("etc/ssh/") || p.startsWith("root/.ssh/") || p === "etc/hostname" || p === "etc/hosts" || p === "etc/machine-id" || p === "etc/appliance/initialized" || p.startsWith("etc/live/")) {
      return { id: "sys", label: () => L("系统、主机名与 SSH", "System, Hostname & SSH") };
    }
    return { id: "other", label: () => L("其他配置", "Other Config") };
  }

  function groupUnsavedEntries(diff) {
    const groups = new Map();
    const pushItem = (kind, path) => {
      const cat = classifyUnsavedPath(path);
      if (!groups.has(cat.id)) groups.set(cat.id, { title: cat.label(), items: [] });
      groups.get(cat.id).items.push({ kind, path });
    };
    (diff.added || []).forEach((p) => pushItem("add", p));
    (diff.modified || []).forEach((p) => pushItem("mod", p));
    (diff.removed || []).forEach((p) => pushItem("del", p));
    return Array.from(groups.values());
  }

  function renderUnsavedPopoverBody(diff) {
    const body = $("unsavedPopBody");
    if (!body) return;
    const grouped = groupUnsavedEntries(diff || {});
    if (!grouped.length) {
      body.innerHTML = `<div class="muted">${L("所有配置均已与 U 盘快照同步。", "All Tier 1 configs match the saved USB snapshot.")}</div>`;
      return;
    }
    const kindMeta = {
      add: { cls: "add", text: L("新增", "ADD") },
      mod: { cls: "mod", text: L("修改", "MOD") },
      del: { cls: "del", text: L("删除", "DEL") },
    };
    body.innerHTML = grouped.map((g) => `
      <div>
        <div class="unsaved-grp-title">${esc(g.title)}</div>
        ${g.items.map((it) => {
          const m = kindMeta[it.kind] || kindMeta.mod;
          return `<div class="unsaved-file"><span class="unsaved-tag ${m.cls}">${esc(m.text)}</span><span>${esc(it.path)}</span></div>`;
        }).join("")}
      </div>`).join("");
  }

  function closeUnsavedPopover() {
    if ($("unsavedPopover")) $("unsavedPopover").classList.add("hidden");
    if ($("unsavedBadge")) $("unsavedBadge").setAttribute("aria-expanded", "false");
  }

  function renderUnsavedIndicator(diff) {
    latestUnsavedDiff = diff || { has_unsaved: false, added: [], modified: [], removed: [], count: 0 };
    const dirty = !!(latestUnsavedDiff.has_unsaved ?? latestUnsavedDiff.dirty);
    const cnt = latestUnsavedDiff.count || ((latestUnsavedDiff.added || []).length + (latestUnsavedDiff.modified || []).length + (latestUnsavedDiff.removed || []).length);
    const grouped = groupUnsavedEntries(latestUnsavedDiff);
    const modNames = grouped.map((g) => g.title).join(L("、", ", "));

    if ($("unsavedWrap")) $("unsavedWrap").classList.toggle("hidden", !dirty);
    if ($("unsavedBadge")) {
      $("unsavedBadge").textContent = dirty ? L(`未保存 (${cnt}) ▾`, `Unsaved (${cnt}) ▾`) : L("已同步", "Synced");
      $("unsavedBadge").title = dirty && modNames ? L(`未保存模块：${modNames}（点击查看详情）`, `Unsaved: ${modNames} (click for details)`) : "";
    }
    if (!dirty) closeUnsavedPopover();

    if ($("stUnsavedPill")) {
      $("stUnsavedPill").textContent = dirty ? L(`未保存 (${cnt})`, `Unsaved (${cnt})`) : L("已同步", "Synced");
      $("stUnsavedPill").className = "badge " + (dirty ? "warn" : "ok");
      $("stUnsavedPill").style.cursor = dirty ? "pointer" : "";
      $("stUnsavedPill").title = dirty ? L("点击查看未保存的变更明细", "Click to inspect unsaved changes") : "";
    }
    if ($("stUnsavedSummary")) {
      $("stUnsavedSummary").textContent = dirty
        ? (modNames
          ? L(`待保存：${modNames}`, `Pending: ${modNames}`)
          : L(`${cnt} 项配置尚未写入 U 盘`, `${cnt} modified config file(s) — click Save to USB`))
        : L("所有 Tier 1 配置与 U 盘快照一致", "All Tier 1 configs match last USB snapshot");
    }
    if ($("unsavedPopover") && !$("unsavedPopover").classList.contains("hidden")) {
      renderUnsavedPopoverBody(latestUnsavedDiff);
    }
  }

  async function openUnsavedPopover(forceOpen) {
    const pop = $("unsavedPopover");
    if (!pop) return;
    const isHidden = pop.classList.contains("hidden");
    if (!forceOpen && !isHidden) {
      closeUnsavedPopover();
      return;
    }
    pop.classList.remove("hidden");
    if ($("unsavedBadge")) $("unsavedBadge").setAttribute("aria-expanded", "true");
    renderUnsavedPopoverBody(latestUnsavedDiff);
    try {
      const fresh = await api("/api/persistence/diff");
      renderUnsavedIndicator(fresh);
      if (fresh && fresh.has_unsaved) renderUnsavedPopoverBody(fresh);
    } catch (_) {}
  }

  if ($("unsavedBadge")) {
    $("unsavedBadge").addEventListener("click", (e) => { e.stopPropagation(); openUnsavedPopover(false); });
  }
  if ($("stUnsavedPill")) {
    $("stUnsavedPill").addEventListener("click", (e) => {
      if (!(latestUnsavedDiff && (latestUnsavedDiff.has_unsaved || latestUnsavedDiff.dirty))) return;
      e.stopPropagation();
      openUnsavedPopover(true);
    });
  }
  if ($("btnUnsavedClose")) $("btnUnsavedClose").addEventListener("click", closeUnsavedPopover);
  if ($("btnUnsavedRefresh")) {
    $("btnUnsavedRefresh").addEventListener("click", async () => {
      try {
        const fresh = await api("/api/persistence/diff");
        renderUnsavedIndicator(fresh);
        renderUnsavedPopoverBody(fresh);
      } catch (e) { showAlert("globalMsg", "err", e.message); }
    });
  }
  if ($("btnUnsavedSaveNow")) {
    $("btnUnsavedSaveNow").addEventListener("click", async () => {
      await doSaveUsb();
      closeUnsavedPopover();
    });
  }
  document.addEventListener("click", (e) => {
    const wrap = $("unsavedWrap");
    if (wrap && !wrap.contains(e.target)) closeUnsavedPopover();
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeUnsavedPopover();
  });

  async function doSaveUsb() {
    hideAlert("globalMsg");
    const btns = [$("btnSaveTop"), $("btnUnsavedSaveNow")].filter(Boolean);
    btns.forEach((b) => { b.disabled = true; b.textContent = t("btn_saving"); });
    try {
      // Auto-flush unsaved Transparent Gateway drafts (sing-box and/or mirage-rs) before snapshotting to USB
      syncActiveProfileCache();
      if (gwSingboxProfile && gwSingboxDirty) {
        if (!isMrEngine()) collectInlineProfileFields();
        const sbEng = gwSingboxProfile.engine === "sing-box-ebpf" ? "sing-box-ebpf" : "sing-box";
        const pr = await api("/api/proxy/profile/apply", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ profile: gwSingboxProfile, engine: sbEng, activate: false }),
        });
        if (pr && pr.profile) { gwSingboxProfile = ensureGwProfile(pr.profile); gwSingboxProfile.engine = sbEng; }
        gwSingboxDirty = false;
        if (!isMrEngine()) { gwProfile = gwSingboxProfile; gwProfileDirty = false; }
      }
      if (gwMirageProfile && gwMirageDirty) {
        if (isMrEngine()) collectInlineProfileFields();
        const pr2 = await api("/api/proxy/profile/apply", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ profile: gwMirageProfile, engine: "mirage-rs", activate: false }),
        });
        if (pr2 && pr2.profile) { gwMirageProfile = ensureGwProfile(pr2.profile); gwMirageProfile.engine = "mirage-rs"; }
        gwMirageDirty = false;
        if (isMrEngine()) { gwProfile = gwMirageProfile; gwProfileDirty = false; }
      }
      let res;
      try {
        res = await api("/api/save-config", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ force: false }),
        });
      } catch (e) {
        if (e && e.status === 409 && e.data && e.data.degraded_guard) {
          const okForce = await confirmAction({
            message: {
              zh: `${e.message}\n\n确认强制保存？（旧黄金配置将自动归档至 U 盘 /v2/history/ 以便随时回滚）`,
              en: `${e.message}\n\nForce save now? (The existing golden config will be archived to USB /v2/history/ first.)`,
            },
            confirmText: { zh: "确认强制保存", en: "Force save" },
          });
          if (!okForce) return;
          res = await api("/api/save-config", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ force: true }),
          });
        } else {
          throw e;
        }
      }
      showAlert("globalMsg", "ok", res.output || "Saved /v2/state.tar.gz to USB.");
      refreshOverview();
      if (activeTab === "system") loadSystemBackupTab();
    } catch (e) { showAlert("globalMsg", "err", e.message); }
    finally { btns.forEach((b) => { b.disabled = false; b.textContent = t("btn_save_usb"); }); }
  }
  if ($("btnSaveTop")) $("btnSaveTop").addEventListener("click", doSaveUsb);
  $("btnRefreshOverview").addEventListener("click", refreshOverview);
  if ($("btnQuickTerm")) $("btnQuickTerm").addEventListener("click", () => openTerminalModal());
  if ($("btnGoNetFromTopo")) $("btnGoNetFromTopo").addEventListener("click", () => { activeSub.netsec = "net-ifaces"; switchTab("netsec"); });

  // ==================== 2A. UNIFIED INTERFACES TABLE + MODAL OVERLAYS ====================
  const ALL_MODAL_IDS = ["drawerBridge", "drawerVlan", "drawerPhys", "drawerWg", "modalNicEthtool", "drawerFwRule", "modalFwTable", "modalFwSet", "modalFwSubchain", "modalFwVmap", "modalFwDiff", "modalFwRecipes", "modalFwTrace", "modalFwRouting", "modalFwDeleteTable", "modalGwJsonPreview", "modalProxyBin", "modalGwSub", "modalGwGroup", "modalSbOutbound", "modalSbImport", "modalGwBatchDel", "modalSbRoute", "modalMrNode", "modalMrRoute", "modalSbRuleSet", "modalBirdRosScript", "modalExportBackup", "modalFactoryReset", "vmNicMgrCard", "vmXmlCard", "modalVmAddNic", "modalVmPickPci", "modalConfirm", "modalSrRule", "modalSsLogs", "modalDevAlias", "modalSrDevice", "modalWebTerminal", "modalLogPolicy"];
  const _FOCUSABLE_SEL = 'button:not([disabled]):not(.hidden), [href], input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
  let activeModalId = "";
  let lastFocusedBeforeModal = null;

  function _getModalFocusables(modalEl) {
    return Array.from(modalEl.querySelectorAll(_FOCUSABLE_SEL)).filter((el) => el.offsetParent !== null);
  }

  window._closeAllModals = () => {
    if (typeof window._closeSearchSelect === "function") window._closeSearchSelect();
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

  function renderInterfacesTable() {
    const live = netState.interfaces || [];
    const cfg = netState.config || { nics: [], bridges: [], vlans: [] };
    const wgList = netState.wireguard || [];
    const cfgNicMap = {};
    (cfg.nics || []).forEach((n) => { if (n.iface) cfgNicMap[n.iface] = n; });
    const cfgBrMap = {};
    (cfg.bridges || []).forEach((b) => { if (b.name) cfgBrMap[b.name] = b; });
    const cfgVlanMap = {};
    (cfg.vlans || []).forEach((v) => {
      const vn = v.name || `${v.parent}.${v.id}`;
      cfgVlanMap[vn] = v;
    });
    const liveByName = {};
    live.forEach((i) => { liveByName[i.name] = i; });

    const rows = [];
    const seen = new Set();

    // Order: Bridges, Physical, VLANs, WireGuard (active + configured stopped)
    const ordered = [
      ...live.filter((i) => i.kind === "bridge"),
      ...live.filter((i) => i.kind === "physical"),
      ...live.filter((i) => i.kind === "vlan"),
      ...live.filter((i) => i.kind === "wireguard"),
    ];

    ordered.forEach((i) => {
      seen.add(i.name);
      const rt = liveRatesMap[i.name] || { rxMbps: 0, txMbps: 0, rxBytes: i.rx_bytes || 0, txBytes: i.tx_bytes || 0 };
      const kindPill = i.kind === "bridge" ? `<span class="topo-tag lan">${L("网桥", "Bridge")}</span>`
        : i.kind === "vlan" ? '<span class="topo-tag wan">VLAN</span>'
        : i.kind === "wireguard" ? '<span class="topo-tag vm">VPN</span>'
        : `<span class="topo-tag">${L("物理", "Physical")}</span>`;

      let subMeta = i.mac || i.driver;
      if (i.kind === "physical") {
        subMeta = [i.bdf, i.driver, i.mac, i.mtu ? `MTU ${i.mtu}` : ""].filter(Boolean).join(" · ");
      } else if (i.kind === "bridge") {
        const cb = cfgBrMap[i.name] || {};
        const stpOn = i.stp || cb.stp;
        const mtuVal = i.mtu || cb.mtu || 1500;
        subMeta = [
          `Ports: ${(i.ports && i.ports.length) ? i.ports.join(", ") : "internal"}`,
          `MTU ${mtuVal}`,
          stpOn ? "STP ON" : "STP OFF",
        ].join(" · ");
      } else if (i.kind === "vlan") {
        const cv = cfgVlanMap[i.name] || {};
        const parent = i.vlan_parent || cv.parent || "";
        const vid = i.vlan_id || cv.id || "";
        subMeta = [parent ? `Parent ${parent}` : "", vid ? `ID ${vid}` : "", i.mtu ? `MTU ${i.mtu}` : ""].filter(Boolean).join(" · ") || i.mac || "vlan";
      }

      let roleStr = "";
      if (i.kind === "physical") {
        const cn = cfgNicMap[i.name];
        if (i.master) roleStr = `→ Bridge ${i.master}`;
        else if (cn && cn.role) roleStr = cn.role;
      } else if (i.kind === "vlan" && i.master) {
        roleStr = `→ Bridge ${i.master}`;
      } else if (i.kind === "wireguard") {
        const w = wgList.find((x) => x.name === i.name);
        roleStr = w ? `WireGuard · FwMark ${w.fwmark || "0xca6c"}` : "WireGuard";
      }

      const ipStr = (i.ipv4 && i.ipv4.length) ? i.ipv4.join(", ") : "-";
      // Manual DHCP renewal entry point for every DHCP-managed interface
      // (bridge / unbound VLAN / host-direct physical NIC).
      let isDhcpRenewable = false;
      if (i.kind === "bridge") {
        isDhcpRenewable = String((cfgBrMap[i.name] || {}).mode || "") === "dhcp";
      } else if (i.kind === "vlan") {
        const cvRenew = cfgVlanMap[i.name] || {};
        isDhcpRenewable = !cvRenew.bridge && String(cvRenew.mode || "") === "dhcp";
      } else if (i.kind === "physical") {
        const cnRenew = cfgNicMap[i.name] || {};
        isDhcpRenewable = cnRenew.role === "host-direct" && String(cnRenew.mode || "") === "dhcp";
      }
      const dhcpRenewBtn = isDhcpRenewable
        ? `<button class="btn btn-secondary btn-sm" onclick="window._renewDhcp('${escJsStr(i.name)}')">${L("重新获取 DHCP", "Renew DHCP")}</button>`
        : "";
      let actions = "";
      if (i.kind === "physical") {
        actions = `
          ${dhcpRenewBtn}
          <button class="btn btn-secondary btn-sm" onclick="window._editPhys('${escJsStr(i.name)}')">${L("编辑", "Edit")}</button>
          <button class="btn btn-secondary btn-sm" onclick="window._openEthtool('${escJsStr(i.name)}')">${L("硬件", "Hardware")}</button>`;
      } else if (i.kind === "bridge") {
        actions = `
          ${dhcpRenewBtn}
          <button class="btn btn-secondary btn-sm" onclick="window._editBridge('${escJsStr(i.name)}')">${L("编辑", "Edit")}</button>
          <button class="btn btn-danger btn-sm" onclick="window._delBridgeLive('${escJsStr(i.name)}')">${L("删除", "Delete")}</button>`;
      } else if (i.kind === "vlan") {
        actions = `
          ${dhcpRenewBtn}
          <button class="btn btn-secondary btn-sm" onclick="window._editVlan('${escJsStr(i.name)}')">${L("编辑", "Edit")}</button>
          <button class="btn btn-danger btn-sm" onclick="window._delVlanLive('${escJsStr(i.name)}')">${L("删除", "Delete")}</button>`;
      } else if (i.kind === "wireguard") {
        const w = wgList.find((x) => x.name === i.name);
        actions = `
          <button class="btn btn-secondary btn-sm" onclick="window._wgAct('${escJsStr(i.name)}','down')">${L("停止", "Stop")}</button>
          <button class="btn btn-secondary btn-sm" onclick="window._editWg('${escJsStr(i.name)}')">${L("编辑", "Edit")}</button>
          ${w && (w.peers || []).length ? `<button class="btn btn-secondary btn-sm" onclick="window._wgClientConf('${escJsStr(i.name)}',0)">${L("导出", "Export")}</button>` : ""}
          <button class="btn btn-danger btn-sm" onclick="window._wgDel('${escJsStr(i.name)}')">${L("删除", "Delete")}</button>`;
      }

      rows.push(`
        <tr>
          <td data-label="${esc(L("接口", "Interface"))}">
            <div class="row"><strong class="mono">${esc(i.name)}</strong> ${kindPill}</div>
            <div class="muted mono" style="font-size:11px;">${esc(subMeta)}</div>
          </td>
          <td data-label="${esc(L("状态 / 速率", "Status / Speed"))}">
            <span class="badge ${i.state === "up" || i.state === "unknown" ? "ok" : "warn"}">${esc(i.state)}</span>
            ${i.speed ? `<div class="muted mono" style="margin-top:2px;">${esc(i.speed)}</div>` : ""}
          </td>
          <td data-label="${esc(L("IPv4 与角色", "IPv4 & Role"))}">
            <div class="mono">${esc(ipStr)}</div>
            ${roleStr ? `<div class="muted mono" style="font-size:11px;">${esc(roleStr)}</div>` : ""}
          </td>
          <td data-label="${esc(L("速率与流量", "Rate & Traffic"))}">
            <div class="mono" style="color:var(--cyan);" id="rate-${esc(i.name)}">↓ ${fmtRateMbps(rt.rxMbps)} / ↑ ${fmtRateMbps(rt.txMbps)}</div>
            <div class="muted mono" style="font-size:11px;" id="tot-${esc(i.name)}">Boot ↓ ${fmtSize(rt.rxBytes)} / ↑ ${fmtSize(rt.txBytes)}</div>
          </td>
          <td data-label="${esc(L("操作", "Actions"))}" class="no-label"><div class="iface-actions">${actions}</div></td>
        </tr>
      `);
    });

    // Append configured but currently DOWN WireGuard VPNs so user can Start / Edit / Delete them
    wgList.forEach((w) => {
      if (seen.has(w.name)) return;
      rows.push(`
        <tr>
          <td data-label="${esc(L("接口", "Interface"))}">
            <div class="row"><strong class="mono">${esc(w.name)}</strong> <span class="topo-tag vm">VPN</span></div>
            <div class="muted mono" style="font-size:11px;">PubKey: ${esc((w.public_key || "").slice(0, 18))}…</div>
          </td>
          <td data-label="${esc(L("状态 / 速率", "Status / Speed"))}"><span class="badge warn">DOWN</span></td>
          <td data-label="${esc(L("IPv4 与角色", "IPv4 & Role"))}">
            <div class="mono">${esc(w.address || "-")}</div>
            <div class="muted mono" style="font-size:11px;">WireGuard · FwMark ${esc(w.fwmark || "0xca6c")}</div>
          </td>
          <td data-label="${esc(L("速率与流量", "Rate & Traffic"))}"><span class="muted">-</span></td>
          <td data-label="${esc(L("操作", "Actions"))}" class="no-label">
            <div class="iface-actions">
              <button class="btn btn-ok btn-sm" onclick="window._wgAct('${escJsStr(w.name)}','up')">${L("启动", "Start")}</button>
              <button class="btn btn-secondary btn-sm" onclick="window._editWg('${escJsStr(w.name)}')">${L("编辑", "Edit")}</button>
              ${(w.peers || []).length ? `<button class="btn btn-secondary btn-sm" onclick="window._wgClientConf('${escJsStr(w.name)}',0)">${L("导出", "Export")}</button>` : ""}
              <button class="btn btn-danger btn-sm" onclick="window._wgDel('${escJsStr(w.name)}')">${L("删除", "Delete")}</button>
            </div>
          </td>
        </tr>
      `);
    });

    $("ifaceTableBody").innerHTML = rows.join("") || `<tr><td colspan="5" class="muted">${L("未检测到网络接口。", "No network interfaces found.")}</td></tr>`;
    updateQuickTransitButton();
  }

  window._renewDhcp = async (iface) => {
    hideAlert("netMsg");
    try {
      const res = await api("/api/network/dhcp-renew", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ iface })
      });
      showAlert("netMsg", "ok", res.message || L("已触发 DHCP 重新获取。", "DHCP renewal triggered."));
      setTimeout(() => { loadNetwork(); refreshOverview(); }, 2500);
    } catch (e) { showAlert("netMsg", "err", e.message); }
  };

  async function loadNetwork() {
    try {
      netState = await api("/api/network/state");
      renderInterfacesTable();
      updateRollbackBanner(netState.rollback);
    } catch (e) { showAlert("netMsg", "err", e.message); }
  }
  $("btnRefreshIfaces").addEventListener("click", () => { loadNetwork(); pollIfaceStats(); });

  // --- Bridge Drawer ---
  function toggleEbStatic() {
    const isSt = $("ebMode").value === "static";
    document.querySelectorAll(".eb-static").forEach((el) => el.classList.toggle("hidden", !isSt));
  }
  $("ebMode").addEventListener("change", toggleEbStatic);

  function openBridgeForm(existing) {
    const phys = (netState.interfaces || []).filter((i) => i.kind === "physical");
    const cfgNics = (netState.config && netState.config.nics) || [];
    const liveBr = existing ? (netState.interfaces || []).find((i) => i.kind === "bridge" && i.name === existing.name) : null;
    const bname = existing ? existing.name : "br-lan";
    $("ebName").value = bname;
    $("ebMode").value = existing ? (existing.mode || "dhcp") : "dhcp";
    $("ebMtu").value = existing ? (existing.mtu || (liveBr && liveBr.mtu && liveBr.mtu !== 1500 ? liveBr.mtu : "")) : "";
    $("ebAddr").value = existing ? (existing.address || "") : "";
    $("ebGw").value = existing ? (existing.gateway || "") : "";
    $("ebDns").value = existing ? (existing.dns || "") : "";
    $("ebStp").checked = existing ? (existing.stp !== undefined ? !!existing.stp : !!(liveBr && liveBr.stp)) : false;
    $("ebInternal").checked = existing ? !!existing.internal : false;
    $("ebVlanFilt").checked = existing ? !!existing.vlan_filtering : false;
    toggleEbStatic();

    const curMembers = existing
      ? cfgNics.filter((n) => n.role === "bridge-member" && n.bridge === bname).map((n) => n.iface)
      : [];
    $("ebPortsRow").innerHTML = phys.map((p) => `
      <label class="check-row" style="margin-right:14px;">
        <input type="checkbox" class="eb-port-cb" value="${esc(p.name)}" ${curMembers.includes(p.name) ? "checked" : ""}>
        <span class="mono">${esc(p.name)} (${esc(p.state)})</span>
      </label>
    `).join("") || '<span class="muted">No physical NICs</span>';
    openNetDrawer("drawerBridge");
  }
  $("btnOpenBridgeDrawer").addEventListener("click", () => openBridgeForm(null));
  window._editBridge = (name) => {
    const b = ((netState.config && netState.config.bridges) || []).find((x) => x.name === name)
      || { name, mode: "dhcp", address: "", gateway: "", dns: "", internal: false, vlan_filtering: false, stp: false, mtu: "" };
    openBridgeForm(b);
  };
  $("btnSaveBridge").addEventListener("click", async () => {
    hideAlert("netMsg");
    const ports = Array.from(document.querySelectorAll(".eb-port-cb:checked")).map((c) => c.value);
    const btn = $("btnSaveBridge"); btn.disabled = true;
    try {
      const res = await api("/api/network/bridge-add", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: $("ebName").value.trim(), ports,
          mode: $("ebMode").value, mtu: $("ebMtu").value.trim(),
          address: $("ebAddr").value.trim(),
          gateway: $("ebGw").value.trim(), dns: $("ebDns").value.trim(),
          stp: $("ebStp").checked,
          internal: $("ebInternal").checked, vlan_filtering: $("ebVlanFilt").checked,
          safe_mode: $("ebSafeMode").checked
        })
      });
      window._closeNetDrawers();
      showAlert("netMsg", "ok", res.message || "Bridge saved.");
      if (res.safe_mode) updateRollbackBanner({ pending: true, remaining_sec: res.rollback_sec });
      setTimeout(() => { loadNetwork(); refreshOverview(); }, 2200);
    } catch (e) { showAlert("netMsg", "err", e.message); }
    finally { btn.disabled = false; }
  });
  window._delBridgeLive = async (name) => {
    let usage = null;
    try { usage = await api(`/api/network/bridge-usage?name=${encodeURIComponent(name)}`); } catch (_) { usage = null; }
    const occupied = Boolean(usage && usage.in_use);
    if (occupied) {
      const lines = [];
      const push = (label, items) => { if (items && items.length) lines.push(`${label}: ${items.join(", ")}`); };
      push(t("bridge_usage_vms"), (usage.vm_nics || []).map((v) => {
        const nm = v.vm || "?";
        const meta = [v.state, v.mac].filter(Boolean).join(" · ");
        return meta ? `${nm} (${meta})` : nm;
      }));
      push(t("bridge_usage_vlans"), usage.vlans || []);
      push(t("bridge_usage_vports"), usage.live_virtual_ports || []);
      push(t("bridge_usage_services"), usage.service_refs || []);
      push(t("bridge_usage_members"), usage.member_nics || []);
      if (!(await confirmAction({
        title: t("bridge_del_inuse_title"),
        message: tf("bridge_del_inuse_msg", { name, items: lines.join("\n") }),
        confirmText: t("bridge_del_inuse_confirm"),
        danger: true,
      }))) return;
    } else if (!(await confirmAction({
      title: t("bridge_del_title"),
      message: tf("bridge_del_msg", { name }),
      confirmText: t("bridge_del_confirm"),
      danger: true,
    }))) return;
    hideAlert("netMsg");
    const forceCleanup = Boolean(usage && ((usage.vm_nics || []).length || (usage.vlans || []).length));
    try {
      const res = await api("/api/network/bridge-delete", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name, safe_mode: true, force_cleanup: forceCleanup })
      });
      const details = [];
      if (res.detached_vms && res.detached_vms.length) {
        details.push(L(`已卸载 VM 桥接网卡：${res.detached_vms.join(", ")}`, `Detached VM bridge vNICs: ${res.detached_vms.join(", ")}`));
      }
      if (res.detached_vlans && res.detached_vlans.length) {
        details.push(L(`已解绑 VLAN：${res.detached_vlans.join(", ")}`, `Unbound VLANs: ${res.detached_vlans.join(", ")}`));
      }
      if (res.warnings && res.warnings.length) {
        details.push(L("部分操作未完成：", "Some steps did not complete: ") + res.warnings.join("; "));
      }
      showAlert("netMsg", "ok", (res.message || `Deleted ${name}`) + (details.length ? "\n" + details.join("\n") : ""));
      if (res.safe_mode) updateRollbackBanner({ pending: true, remaining_sec: res.rollback_sec });
      const vmTouched = Boolean(res.detached_vms && res.detached_vms.length);
      setTimeout(() => { loadNetwork(); refreshOverview(); if (vmTouched) loadVms(); }, 2200);
    } catch (e) {
      if (e && e.status === 409) {
        showAlert("netMsg", "err", L("网桥占用状态已变化，请刷新接口列表后重试删除。", "Bridge occupancy changed; refresh the interface list and retry deletion."));
      } else {
        showAlert("netMsg", "err", e.message);
      }
    }
  };

  // --- VLAN Modal ---
  function toggleEvStatic() {
    const isSt = !$("evBridge").value && $("evMode").value === "static";
    document.querySelectorAll(".ev-static").forEach((el) => el.classList.toggle("hidden", !isSt));
  }
  function updateVlanNamePlaceholder() {
    const p = $("evParent").value || "enp1s0";
    const vid = $("evId").value || "10";
    $("evName").placeholder = `Auto: ${p}.${vid} (or custom e.g. vlan${vid})`;
  }
  $("evMode").addEventListener("change", toggleEvStatic);
  $("evBridge").addEventListener("change", toggleEvStatic);
  $("evParent").addEventListener("change", updateVlanNamePlaceholder);
  $("evId").addEventListener("input", updateVlanNamePlaceholder);

  function openVlanForm(existing) {
    const phys = (netState.interfaces || []).filter((i) => i.kind === "physical").map((i) => i.name);
    const brs = ((netState.config && netState.config.bridges) || []).map((b) => b.name);
    $("evParent").innerHTML = phys.map((p) => `<option value="${esc(p)}">${esc(p)}</option>`).join("");
    $("evBridge").innerHTML = '<option value="">(None - Host IP)</option>' + brs.map((b) => `<option value="${esc(b)}">${esc(b)}</option>`).join("");
    if (existing) {
      const curName = existing.name || `${existing.parent}.${existing.id}`;
      editingVlanOrigName = curName;
      $("evName").value = curName;
      $("evParent").value = existing.parent || phys[0] || "";
      $("evId").value = existing.id || 10;
      $("evBridge").value = existing.bridge || "";
      $("evMode").value = existing.mode || "none";
      $("evAddr").value = existing.address || "";
      $("evGw").value = existing.gateway || "";
      $("evDns").value = existing.dns || "";
    } else {
      editingVlanOrigName = "";
      $("evName").value = "";
      $("evId").value = 10; $("evBridge").value = ""; $("evMode").value = "dhcp";
      $("evAddr").value = ""; $("evGw").value = ""; $("evDns").value = "";
    }
    updateVlanNamePlaceholder();
    toggleEvStatic();
    openNetDrawer("drawerVlan");
  }
  $("btnOpenVlanDrawer").addEventListener("click", () => openVlanForm(null));
  window._editVlan = (vname) => {
    const liveV = (netState.interfaces || []).find((i) => i.kind === "vlan" && i.name === vname);
    const cfgV = ((netState.config && netState.config.vlans) || []).find(
      (x) => (x.name || `${x.parent}.${x.id}`) === vname
    );
    if (cfgV) {
      openVlanForm(cfgV);
    } else {
      const [parent, vid] = vname.includes(".") ? vname.split(".") : [liveV?.vlan_parent || "", String(liveV?.vlan_id || 10)];
      openVlanForm({ name: vname, parent, id: Number(vid) || 10, bridge: liveV?.master || "", mode: "dhcp" });
    }
  };
  $("btnSaveVlan").addEventListener("click", async () => {
    hideAlert("netMsg");
    try {
      const res = await api("/api/network/vlan-upsert", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: $("evName").value.trim(),
          orig_name: editingVlanOrigName,
          parent: $("evParent").value, id: Number($("evId").value),
          bridge: $("evBridge").value, mode: $("evMode").value,
          address: $("evAddr").value.trim(), gateway: $("evGw").value.trim(), dns: $("evDns").value.trim(),
          safe_mode: true
        })
      });
      window._closeNetDrawers();
      showAlert("netMsg", "ok", res.message || "VLAN applied.");
      if (res.safe_mode) updateRollbackBanner({ pending: true, remaining_sec: res.rollback_sec });
      setTimeout(() => { loadNetwork(); refreshOverview(); }, 2200);
    } catch (e) { showAlert("netMsg", "err", e.message); }
  });
  window._delVlanLive = async (vname) => {
    if (!(await confirmAction({
      message: { zh: `删除 VLAN 接口「${vname}」？`, en: `Delete VLAN interface '${vname}'?` },
      confirmText: { zh: "删除", en: "Delete" },
    }))) return;
    hideAlert("netMsg");
    try {
      const res = await api("/api/network/vlan-delete", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: vname, safe_mode: true })
      });
      showAlert("netMsg", "ok", res.message || `Deleted ${vname}`);
      setTimeout(() => { loadNetwork(); refreshOverview(); }, 2200);
    } catch (e) { showAlert("netMsg", "err", e.message); }
  };

  // --- Physical NIC Drawer ---
  function toggleEpFields() {
    const r = $("epRole").value;
    const isDirect = r === "host-direct";
    const isBr = r === "bridge-member";
    const isSt = isDirect && $("epMode").value === "static";
    document.querySelectorAll(".ep-br").forEach((el) => el.classList.toggle("hidden", !isBr));
    document.querySelectorAll(".ep-direct").forEach((el) => el.classList.toggle("hidden", !isDirect));
    document.querySelectorAll(".ep-static").forEach((el) => el.classList.toggle("hidden", !isSt));
  }
  $("epRole").addEventListener("change", toggleEpFields);
  $("epMode").addEventListener("change", toggleEpFields);

  window._editPhys = (iface) => {
    editingPhysIface = iface;
    $("epIfaceTitle").textContent = iface;
    const brs = ((netState.config && netState.config.bridges) || []).map((b) => b.name);
    $("epBridge").innerHTML = (brs.length ? brs : ["br-lan"]).map((b) => `<option value="${esc(b)}">${esc(b)}</option>`).join("");
    const cn = ((netState.config && netState.config.nics) || []).find((n) => n.iface === iface) || { role: "host-direct", mode: "dhcp" };
    $("epRole").value = cn.role || "host-direct";
    $("epBridge").value = cn.bridge || brs[0] || "br-lan";
    $("epMode").value = cn.mode === "static" ? "static" : "dhcp";
    $("epAddr").value = cn.address || "";
    $("epGw").value = cn.gateway || "";
    $("epDns").value = cn.dns || "";
    $("epSafeMode").checked = true;
    $("epSkipRollback").checked = false;
    toggleEpFields();
    openNetDrawer("drawerPhys");
  };
  $("btnSavePhys").addEventListener("click", async () => {
    hideAlert("netMsg");
    try {
      const res = await api("/api/network/nic-update", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          iface: editingPhysIface, role: $("epRole").value, bridge: $("epBridge").value,
          mode: $("epMode").value, address: $("epAddr").value.trim(),
          gateway: $("epGw").value.trim(), dns: $("epDns").value.trim(),
          safe_mode: $("epSafeMode").checked, skip_rollback: $("epSkipRollback").checked
        })
      });
      window._closeNetDrawers();
      showAlert("netMsg", "ok", res.message || "NIC updated.");
      if (res.safe_mode) updateRollbackBanner({ pending: true, remaining_sec: res.rollback_sec });
      setTimeout(() => { loadNetwork(); refreshOverview(); }, 2200);
    } catch (e) { showAlert("netMsg", "err", e.message); }
  });

  function quickTransitExists() {
    const cfgBrs = (netState.config && netState.config.bridges) || [];
    if (cfgBrs.some((b) => b && b.name === "br-transit")) return true;
    return (netState.interfaces || []).some((i) => i && i.kind === "bridge" && i.name === "br-transit");
  }
  function updateQuickTransitButton() {
    const btn = $("btnQuickTransit");
    if (!btn) return;
    if (quickTransitExists()) {
      btn.title = L("br-transit（10.254.0.2/30）已存在，无需重复创建。", "br-transit (10.254.0.2/30) already exists; no duplicate creation needed.");
    } else {
      btn.removeAttribute("title");
    }
  }

  $("btnQuickTransit").addEventListener("click", async () => {
    hideAlert("netMsg");
    if (quickTransitExists()) {
      showAlert("netMsg", "info", t("net_transit_exists"));
      return;
    }
    try {
      const res = await api("/api/network/bridge-add", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: "br-transit", ports: [], internal: true, mode: "static", address: "10.254.0.2/30", safe_mode: false })
      });
      if (res && res.unchanged) {
        showAlert("netMsg", "info", t("net_transit_exists"));
        return;
      }
      showAlert("netMsg", "ok", res.message || "Internal br-transit (10.254.0.2/30) created.");
      setTimeout(() => { loadNetwork(); refreshOverview(); }, 2000);
    } catch (e) { showAlert("netMsg", "err", e.message); }
  });

  // --- WireGuard VPN Drawer (inside Interfaces tab) ---
  // [WG-CONFPARSER-START] pure wg-quick .conf parser (unit-tested via node in tests/test_v4_appliance.py)
  function parseWgQuickConf(text) {
    const out = { iface: {}, peers: [], ignored: [], errors: [] };
    const sectionRe = /^\[\s*([A-Za-z]+)\s*\]\s*$/;
    const kvRe = /^([A-Za-z]+)\s*=\s*(.*)$/;
    let section = "";
    let peer = null;
    String(text || "").split(/\r?\n/).forEach((raw, idx) => {
      const line = raw.trim();
      if (!line || line.startsWith("#") || line.startsWith(";")) return;
      const sec = line.match(sectionRe);
      if (sec) {
        const s = sec[1].toLowerCase();
        if (s === "interface") { section = "interface"; peer = null; }
        else if (s === "peer") {
          section = "peer";
          peer = { name: "", public_key: "", preshared_key: "", allowed_ips: "", endpoint: "", keepalive: 25, enabled: true };
          out.peers.push(peer);
        } else {
          section = ""; peer = null;
          out.ignored.push(L(`未知段 [${sec[1]}]（第 ${idx + 1} 行）`, `Unknown section [${sec[1]}] (line ${idx + 1})`));
        }
        return;
      }
      const kv = line.match(kvRe);
      if (!kv) {
        out.errors.push(L(`无法解析第 ${idx + 1} 行：${line}`, `Unparseable line ${idx + 1}: ${line}`));
        return;
      }
      const key = kv[1].toLowerCase();
      const val = kv[2].trim();
      // Audit R-09: merge repeated Address/DNS/AllowedIPs lines (dual-stack),
      // trimming stray leading/trailing commas and skipping empty values so we
      // never produce double commas or a trailing separator.
      const appendCsv = (prev, v) => {
        const c = String(v || "").replace(/^,+\s*|,\s*$/g, "").trim();
        if (!c) return prev || "";
        return prev ? `${prev.replace(/,\s*$/, "")}, ${c}` : c;
      };
      if (section === "interface") {
        switch (key) {
          case "address": out.iface.address = appendCsv(out.iface.address, val); break;
          case "listenport": out.iface.listen_port = val; break;
          case "privatekey": out.iface.private_key = val; break;
          case "mtu": out.iface.mtu = val; break;
          case "dns": out.iface.dns = appendCsv(out.iface.dns, val); break;
          case "fwmark": out.iface.fwmark = val; break;
          default: out.ignored.push(L(`忽略接口配置项 ${kv[1]}（第 ${idx + 1} 行）`, `Ignored interface key ${kv[1]} (line ${idx + 1})`));
        }
      } else if (section === "peer" && peer) {
        switch (key) {
          case "publickey": peer.public_key = val; break;
          case "presharedkey": peer.preshared_key = val; break;
          case "allowedips": peer.allowed_ips = appendCsv(peer.allowed_ips, val); break;
          case "endpoint": peer.endpoint = val; break;
          case "persistentkeepalive": {
            const ka = Number(val);
            peer.keepalive = Number.isFinite(ka) && ka >= 0 && ka <= 65535 ? ka : 25;
            break;
          }
          default: out.ignored.push(L(`忽略 Peer 配置项 ${kv[1]}（第 ${idx + 1} 行）`, `Ignored peer key ${kv[1]} (line ${idx + 1})`));
        }
      } else {
        out.ignored.push(L(`忽略游离配置项 ${kv[1]}（第 ${idx + 1} 行）`, `Ignored stray key ${kv[1]} (line ${idx + 1})`));
      }
    });
    // Normalize & validate interface fields
    if (out.iface.listen_port !== undefined) {
      const lp = Number(out.iface.listen_port);
      if (!/^\d+$/.test(out.iface.listen_port) || lp < 0 || lp > 65535) {
        out.errors.push(L(`ListenPort 无效：${out.iface.listen_port}`, `Invalid ListenPort: ${out.iface.listen_port}`));
        delete out.iface.listen_port;
      }
    }
    if (out.iface.mtu !== undefined) {
      const mtu = Number(out.iface.mtu);
      if (!/^\d+$/.test(out.iface.mtu) || mtu < 576 || mtu > 9000) {
        out.errors.push(L(`MTU 无效：${out.iface.mtu}`, `Invalid MTU: ${out.iface.mtu}`));
        delete out.iface.mtu;
      }
    }
    if (out.iface.fwmark !== undefined) {
      if (/^off$/i.test(out.iface.fwmark)) {
        out.ignored.push(L("FwMark = off 不适用于本面板（TPROXY 默认 0xca6c），已忽略", "FwMark = off is not applicable here (TPROXY default 0xca6c kept); ignored"));
        delete out.iface.fwmark;
      } else if (!/^(0x[0-9a-f]+|\d+)$/i.test(out.iface.fwmark)) {
        out.errors.push(L(`FwMark 无效：${out.iface.fwmark}`, `Invalid FwMark: ${out.iface.fwmark}`));
        delete out.iface.fwmark;
      }
    }
    return out;
  }
  // [WG-CONFPARSER-END]
  window._parseWgQuickConf = parseWgQuickConf;

  function renderWgPeersDraft() {
    $("wgPeerList").innerHTML = wgPeersDraft.length ? wgPeersDraft.map((p, i) => `
      <div class="sub-card">
        <div class="grid-3">
          <div class="field"><label class="lbl">Peer Name</label><input type="text" data-wgp-i="${i}" data-k="name" value="${esc(p.name)}" placeholder="mgmt-hub"></div>
          <div class="field"><label class="lbl">AllowedIPs</label><input type="text" data-wgp-i="${i}" data-k="allowed_ips" value="${esc(p.allowed_ips)}" placeholder="10.10.0.0/24"></div>
          <div class="field"><label class="lbl">Endpoint (host:port)</label><input type="text" data-wgp-i="${i}" data-k="endpoint" value="${esc(p.endpoint)}" placeholder="vpn.example.com:51820"></div>
        </div>
        <div class="grid-2">
          <div class="field"><label class="lbl">Peer Public Key *</label><input type="text" class="mono" data-wgp-i="${i}" data-k="public_key" value="${esc(p.public_key)}"></div>
          <div class="field"><label class="lbl">Keepalive (sec)</label><input type="number" data-wgp-i="${i}" data-k="keepalive" value="${esc(p.keepalive || 25)}"></div>
        </div>
        <button type="button" class="btn btn-danger btn-sm" onclick="window._delWgPeer(${i})">Remove Peer</button>
      </div>
    `).join("") : '<p class="muted" style="margin:0 0 12px;">No peers added yet.</p>';
    document.querySelectorAll("[data-wgp-i]").forEach((el) => el.addEventListener("change", () => {
      wgPeersDraft[Number(el.dataset.wgpI)][el.dataset.k] = el.value;
    }));
  }
  window._delWgPeer = (i) => { wgPeersDraft.splice(i, 1); renderWgPeersDraft(); };
  // Audit F-12.4: declare before the first handler that touches it (TDZ safety).
  let wgImportedFwmark = "";
  $("btnAddWgPeer").addEventListener("click", () => {
    wgPeersDraft.push({ name: "", public_key: "", preshared_key: "", allowed_ips: "10.10.0.0/24", endpoint: "", keepalive: 25, enabled: true });
    renderWgPeersDraft();
  });
  $("btnOpenWgDrawer").addEventListener("click", () => {
    hideAlert("wgSaveMsg");
    $("wgName").value = "wg0"; $("wgAddr").value = ""; $("wgPort").value = 0; $("wgMtu").value = "";
    $("wgDns").value = "";
    $("wgEgress").value = ""; $("wgPriv").value = ""; $("wgPub").value = "";
    wgImportedFwmark = "";
    $("wgFwPort").checked = false; $("wgFwFwd").checked = false; $("wgFwNat").checked = false; $("wgAutostart").checked = true;
    wgPeersDraft = [];
    renderWgPeersDraft();
    openNetDrawer("drawerWg");
  });
  window._editWg = (name) => {
    hideAlert("wgSaveMsg");
    const w = (netState.wireguard || []).find((x) => x.name === name);
    if (!w) return;
    $("wgName").value = w.name; $("wgAddr").value = w.address || ""; $("wgPort").value = w.listen_port || 0;
    $("wgMtu").value = w.mtu || ""; $("wgEgress").value = w.nat_egress_iface || "";
    $("wgDns").value = w.dns || "";
    wgImportedFwmark = w.fwmark || "";
    $("wgPriv").value = w.private_key || ""; $("wgPub").value = w.public_key || "";
    $("wgFwPort").checked = !!w.auto_fw_port; $("wgFwFwd").checked = !!w.auto_fw_forward;
    $("wgFwNat").checked = !!w.auto_fw_nat; $("wgAutostart").checked = !!w.autostart;
    wgPeersDraft = JSON.parse(JSON.stringify(w.peers || []));
    renderWgPeersDraft();
    openNetDrawer("drawerWg");
  };

  // --- Import legacy wg-quick .conf file into the drawer ---
  async function applyWgConfImport(text, fileName) {
    const parsed = parseWgQuickConf(text);
    const applied = [];
    if (parsed.iface.address) { $("wgAddr").value = parsed.iface.address; applied.push(L("Address", "Address")); }
    if (parsed.iface.listen_port !== undefined) { $("wgPort").value = Number(parsed.iface.listen_port); applied.push(L("ListenPort", "ListenPort")); }
    if (parsed.iface.mtu !== undefined) { $("wgMtu").value = Number(parsed.iface.mtu); applied.push("MTU"); }
    if (parsed.iface.dns) { $("wgDns").value = parsed.iface.dns; applied.push("DNS"); }
    wgImportedFwmark = parsed.iface.fwmark || "";
    if (wgImportedFwmark) applied.push("FwMark");
    let deriveErr = "";
    if (parsed.iface.private_key) {
      $("wgPriv").value = parsed.iface.private_key;
      $("wgPub").value = "";
      applied.push(L("PrivateKey（公钥推导中…）", "PrivateKey (deriving public key…)"));
      try {
        const r = await api("/api/wg/derive", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ private_key: parsed.iface.private_key })
        });
        $("wgPub").value = r.public_key || "";
        // Audit F-12.3: replace the transient "deriving…" label on success.
        const idx = applied.indexOf(L("PrivateKey（公钥推导中…）", "PrivateKey (deriving public key…)"));
        if (idx >= 0) applied[idx] = "PrivateKey + PublicKey";
      } catch (e) {
        applied.pop();
        // Audit F-12.2: collect the error instead of showing an alert the final
        // showAlert() below would immediately overwrite.
        deriveErr = L(`私钥推导公钥失败：${e.message}（可手动点击 Generate Keypair 替换）`, `Private key derivation failed: ${e.message} (you may click Generate Keypair to replace it)`);
      }
    }
    if (parsed.peers.length) {
      wgPeersDraft = parsed.peers;
      renderWgPeersDraft();
    }
    const parts = [];
    parts.push(L(`已从「${fileName}」导入：`, `Imported from "${fileName}": `) + (applied.length ? applied.join(", ") : L("（无接口字段）", "(no interface fields)")) + L(`，共 ${parsed.peers.length} 个 Peer。`, `, ${parsed.peers.length} peer(s).`));
    // Audit F-12.1: surface parser errors and key-derivation failures explicitly
    // instead of swallowing them into a generic warning box.
    if (deriveErr) parts.push(L("错误：", "Error: ") + deriveErr);
    if (parsed.errors.length) parts.push(L("错误：", "Errors: ") + parsed.errors.join("; "));
    if (parsed.ignored.length) parts.push(L("已忽略：", "Ignored: ") + parsed.ignored.join("; "));
    const hasErr = Boolean(deriveErr) || parsed.errors.length > 0;
    const hasIssue = hasErr || parsed.ignored.length > 0 || applied.length === 0;
    showAlert("wgSaveMsg", hasErr ? "err" : (hasIssue ? "warn" : "ok"), parts.join(" "));
  }
  $("btnWgImportConf").addEventListener("click", () => { $("wgConfFile").click(); });
  $("wgConfFile").addEventListener("change", () => {
    const f = $("wgConfFile").files && $("wgConfFile").files[0];
    if (!f) return;
    const reader = new FileReader();
    reader.onload = () => applyWgConfImport(String(reader.result || ""), f.name);
    reader.onerror = () => showAlert("wgSaveMsg", "err", L("读取配置文件失败。", "Failed to read config file."));
    reader.readAsText(f);
    $("wgConfFile").value = "";
  });
  $("btnWgGenKey").addEventListener("click", async () => {
    try { const r = await api("/api/wg/genkey", { method: "POST" }); $("wgPriv").value = r.private_key; $("wgPub").value = r.public_key; }
    catch (e) { showAlert("wgSaveMsg", "err", e.message); }
  });
  $("btnSaveWg").addEventListener("click", async () => {
    hideAlert("wgSaveMsg");
    try {
      await api("/api/wg/upsert", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: $("wgName").value.trim(), address: $("wgAddr").value.trim(),
          listen_port: Number($("wgPort").value) || 0, mtu: $("wgMtu").value.trim(),
          dns: $("wgDns").value.trim(),
          fwmark: wgImportedFwmark || undefined,
          nat_egress_iface: $("wgEgress").value.trim(), private_key: $("wgPriv").value.trim(),
          auto_fw_port: $("wgFwPort").checked, auto_fw_forward: $("wgFwFwd").checked,
          auto_fw_nat: $("wgFwNat").checked, autostart: $("wgAutostart").checked,
          peers: wgPeersDraft
        })
      });
      window._closeNetDrawers();
      showAlert("netMsg", "ok", "WireGuard VPN saved.");
      loadNetwork();
    } catch (e) { showAlert("wgSaveMsg", "err", e.message); }
  });
  window._wgAct = async (name, action) => {
    hideAlert("netMsg");
    try {
      const r = await api("/api/wg/action", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name, action }) });
      showAlert("netMsg", "ok", r.message);
      loadNetwork();
    } catch (e) { showAlert("netMsg", "err", e.message); }
  };
  window._wgDel = async (name) => {
    if (await confirmAction({
      message: { zh: `删除 WireGuard 接口「${name}」？`, en: `Delete WireGuard interface ${name}?` },
      confirmText: { zh: "删除", en: "Delete" },
    })) window._wgAct(name, "delete");
  };
  window._wgClientConf = async (iface, idx) => {
    const ep = await promptAction({
      title: { zh: "生成 WireGuard 客户端配置", en: "Generate WireGuard Client Config" },
      label: { zh: "Endpoint IP 或 DDNS 域名（不含端口）：", en: "Endpoint IP or DDNS domain (without port):" },
      value: (appStatus && appStatus.ips && appStatus.ips[0]) || "",
      confirmText: { zh: "生成并下载", en: "Generate & download" },
    });
    if (ep === null) return;
    try {
      const r = await api("/api/wg/client-conf", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ iface, peer_index: idx, endpoint_host: ep.trim() })
      });
      const blob = new Blob([r.content], { type: "text/plain;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a"); a.href = url; a.download = r.filename;
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 3000);
    } catch (e) { showAlert("netMsg", "err", e.message); }
  };

  // ==================== 2B. FIREWALL (v2 Maintainer Workbench: Left Tree + Unified Table + Statements[] AST) ====================
  let proViewKind = "chain"; // "chain" | "sets" | "vmaps" | "flowtable"
  let pipelineVisible = false;
  let sbEditorMode = "blocks"; // "blocks" | "raw"
  let sbStmts = [];            // [{ op, neg?, ... }]
  let sbDragSource = null;

  function fmtCounter(cname, map) {
    if (!cname || !map || !map[cname]) return '<span class="muted">-</span>';
    const c = map[cname];
    return `<span class="mono">${c.packets} pkts · ${fmtSize(c.bytes)}</span>`;
  }

  function collectFwPayload() {
    const c = fwState.config || {};
    return {
      enabled: $("fwEnabled").checked,
      ip_forward: $("fwIpFwd").checked,
      input_policy: $("fwInputPol").value,
      forward_policy: $("fwFwdPol").value,
      wan_iface: $("fwWan").value.trim(),
      lan_iface: $("fwLan").value.trim(),
      transit_iface: $("fwTransit").value.trim(),
      rfc1918_mgmt_only: $("fwRfc1918").checked,
      nat_lan_to_wan: $("fwNat").checked,
      protect_wan_mgmt: $("fwProtectWan").checked,
      sets: c.sets || [],
      subchains: c.subchains || [],
      vmaps: c.vmaps || [],
      flowtable: c.flowtable || { enabled: false, name: "fastpath", devices: [] },
      custom_tables: c.custom_tables || [],
      custom_rules: c.custom_rules || [],
      safe_mode: $("fwSafeMode").checked
    };
  }

  function renderFwMode() {
    document.querySelectorAll("#fwModeTabs .subtab").forEach((b) => {
      b.classList.toggle("active", b.dataset.fwm === fwMode);
    });
    $("fwProPane").classList.toggle("hidden", fwMode !== "pro");
    $("fwStandardPane").classList.toggle("hidden", fwMode !== "std");
    if (fwMode === "pro") renderProWorkbench();
    else renderFirewallView();
  }
  document.querySelectorAll("#fwModeTabs .subtab").forEach((b) => {
    b.addEventListener("click", () => { fwMode = b.dataset.fwm; renderFwMode(); });
  });
  $("btnTogglePipeline").addEventListener("click", () => {
    pipelineVisible = !pipelineVisible;
    $("nftPipelineCard").classList.toggle("hidden", !pipelineVisible);
    $("btnTogglePipeline").textContent = pipelineVisible ? L("流水线 ▴", "Pipeline ▴") : L("流水线 ▾", "Pipeline ▾");
  });
  $("btnFwToolsToggle").addEventListener("click", (e) => {
    e.stopPropagation();
    $("fwToolsMenu").classList.toggle("hidden");
  });
  $("fwToolsMenu").addEventListener("click", () => $("fwToolsMenu").classList.add("hidden"));
  document.addEventListener("click", (e) => {
    const wrap = $("fwToolsWrap");
    if (wrap && !wrap.contains(e.target)) $("fwToolsMenu").classList.add("hidden");
  });
  document.querySelectorAll("#nftTableScopeTabs .nft-seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      proViewKind = btn.dataset.scope || "chain";
      renderProWorkbench();
    });
  });

  // --- Merged Table Model (Live Kernel + Draft Custom Tables) ---
  function findDraftCustomTable(tkey) {
    return ((fwState.config && fwState.config.custom_tables) || []).find((t) => `${t.family}:${t.name}` === tkey) || null;
  }
  function getScopedTableConfig(tkey) {
    if (tkey === "inet:appliance_fw") return fwState.config || {};
    return findDraftCustomTable(tkey);
  }
  function getMergedProTables() {
    const pipe = fwState.pipeline || { tables: [] };
    const liveTables = pipe.tables || [];
    const draftCustom = (fwState.config && fwState.config.custom_tables) || [];
    const byKey = {};
    const out = [];
    const coreEnabled = !fwState.config || fwState.config.enabled !== false;
    liveTables.forEach((t) => {
      const k = `${t.family}:${t.name}`;
      if (k === "inet:appliance_fw" && !coreEnabled) return;
      const copy = { ...t, chains: [...(t.chains || [])], sets: [...(t.sets || [])], maps: [...(t.maps || [])] };
      byKey[k] = copy;
      out.push(copy);
    });
    if (coreEnabled) {
      if (!byKey["inet:appliance_fw"]) {
        const core = { family: "inet", name: "appliance_fw", owner: "managed", chains: [], sets: [], maps: [] };
        byKey["inet:appliance_fw"] = core;
        out.unshift(core);
      }
      // Ensure core base chains & draft sub-chains exist in appliance_fw tree
      const coreT = byKey["inet:appliance_fw"];
      ["input", "forward", "prerouting", "postrouting"].forEach((bn) => {
        if (!coreT.chains.some((c) => c.name === bn)) {
          coreT.chains.push({ name: bn, table: "appliance_fw", family: "inet", owner: "managed", is_base: true, hook: bn, type: (bn === "prerouting" || bn === "postrouting") ? "nat" : "filter", prio: bn === "prerouting" ? -100 : (bn === "postrouting" ? 100 : 0), policy: "accept", rules: [] });
        }
      });
      if (((fwState.config && fwState.config.custom_rules) || []).some((r) => r.chain === "output") && !coreT.chains.some((c) => c.name === "output")) {
        coreT.chains.push({ name: "output", table: "appliance_fw", family: "inet", owner: "managed", is_base: true, hook: "output", type: "filter", prio: 0, policy: "accept", rules: [] });
      }
      ((fwState.config && fwState.config.subchains) || []).forEach((sc) => {
        if (!coreT.chains.some((c) => c.name === sc.name)) {
          coreT.chains.push({ name: sc.name, table: "appliance_fw", family: "inet", owner: "managed", draft: true, is_base: false, hook: "", type: "sub", prio: null, policy: "", rules: [] });
        }
      });
    }

    draftCustom.forEach((dt) => {
      const k = `${dt.family}:${dt.name}`;
      if (!byKey[k]) {
        const nt = {
          family: dt.family, name: dt.name, owner: "custom", draft: true, comment: dt.comment || "",
          chains: (dt.chains || []).map((dc) => ({
            name: dc.name, table: dt.name, family: dt.family, owner: "custom", draft: true,
            is_base: !!dc.is_base, hook: dc.hook || "", type: dc.type || "filter",
            prio: dc.is_base ? Number(dc.prio || 0) : null, policy: dc.policy || "accept",
            device: dc.device || "", rules: []
          })),
          sets: [], maps: []
        };
        byKey[k] = nt;
        out.push(nt);
      } else {
        byKey[k].owner = "custom";
        (dt.chains || []).forEach((dc) => {
          if (!byKey[k].chains.some((c) => c.name === dc.name)) {
            byKey[k].chains.push({
              name: dc.name, table: dt.name, family: dt.family, owner: "custom", draft: true,
              is_base: !!dc.is_base, hook: dc.hook || "", type: dc.type || "filter",
              prio: dc.is_base ? Number(dc.prio || 0) : null, policy: dc.policy || "accept",
              device: dc.device || "", rules: []
            });
          }
        });
      }
    });
    return out;
  }

  // --- Collapsible 6-Stage Netfilter Pipeline ---
  function renderNftPipeline() {
    const pipe = fwState.pipeline || { hooks: {}, tables: [] };
    const draftCustomTables = (fwState.config && fwState.config.custom_tables) || [];
    const stages = [
      { key: "ingress", label: "1. Ingress", sub: "NIC Early" },
      { key: "prerouting", label: "2. Prerouting", sub: "mangle / DNAT" },
      { key: "input", label: "3. Input", sub: "To Host" },
      { key: "forward", label: "4. Forward", sub: "Routing / KVM" },
      { key: "output", label: "5. Output", sub: "From Host" },
      { key: "postrouting", label: "6. Postrouting", sub: "SNAT / MASQ" }
    ];
    $("nftPipelineGrid").innerHTML = stages.map((st) => {
      const liveChains = [...((pipe.hooks && pipe.hooks[st.key]) || [])];
      const seenKeys = new Set(liveChains.map((c) => `${c.family}:${c.table}:${c.name}`));
      draftCustomTables.forEach((dt) => {
        (dt.chains || []).forEach((dc) => {
          if (dc.is_base && dc.hook === st.key) {
            const fk = `${dt.family}:${dt.name}:${dc.name}`;
            if (!seenKeys.has(fk)) {
              liveChains.push({
                family: dt.family, table: dt.name, name: dc.name, owner: "custom",
                type: dc.type || "filter", prio: Number(dc.prio || 0), policy: dc.policy || "accept",
                rule_count: (dc.rules || []).length, total_packets: 0, total_bytes: 0, draft: true
              });
            }
          }
        });
      });
      liveChains.sort((a, b) => (Number(a.prio || 0) - Number(b.prio || 0)) || a.table.localeCompare(b.table));

      const cards = liveChains.length ? liveChains.map((c) => {
        const tkey = `${c.family}:${c.table}`;
        const fullKey = `${tkey}:${c.name}`;
        const isSel = proViewKind === "chain" && selectedNftTableKey === tkey && selectedNftChain === c.name;
        const isTraced = tracedChainsSet.has(fullKey);
        const polCls = c.policy === "drop" ? "err" : "ok";
        return `
          <div class="nft-hook-card owner-${esc(c.owner)} ${isSel ? "active" : ""} ${isTraced ? "traced" : ""}"
               onclick="window._selectNftNode('${escJsStr(tkey)}','chain','${escJsStr(c.name)}')">
            <div class="nft-hook-title mono">${esc(c.table)} :: ${esc(c.name)} ${c.draft ? '<span class="badge warn" style="padding:0 5px; font-size:9px;">Draft</span>' : ""}</div>
            <div class="nft-hook-meta mono">${esc(c.family)} · ${esc(c.type)} · prio ${esc(c.prio)}</div>
            <div class="row-between" style="margin-top:5px;">
              <span class="badge ${polCls}" style="padding:1px 6px; font-size:10px;">${esc(c.policy || "accept")}</span>
              <span class="muted mono" style="font-size:10px;">${c.rule_count}r · ${c.total_packets}p</span>
            </div>
          </div>`;
      }).join("") : '<div class="muted" style="font-size:11px; padding:6px 2px;">No hook</div>';
      return `
        <div class="nft-stage">
          <div class="nft-stage-head"><span>${st.label}</span><span class="muted" style="font-size:10px;">${st.sub}</span></div>
          ${cards}
        </div>`;
    }).join("");
  }

  // --- Left Sidebar: Clean Tables → Chains Tree ---
  function renderNftObjectTree() {
    const tables = getMergedProTables();
    $("nftObjectTree").innerHTML = tables.map((t) => {
      const tkey = `${t.family}:${t.name}`;
      const isCore = t.owner === "managed";
      const isCustom = t.owner === "custom";
      const isEdit = isCore || isCustom;
      const isSelectedTbl = selectedNftTableKey === tkey;
      const dotCls = isCore ? "core" : (isCustom ? "custom" : "ro");

      const chainItems = (t.chains || []).map((c) => {
        const active = proViewKind === "chain" && isSelectedTbl && selectedNftChain === c.name;
        const canDel = (isCore && !c.is_base) || isCustom;
        const meta = c.is_base ? `${c.prio}` : "sub";
        return `
          <div class="nft-tree-item ${active ? "active" : ""}" onclick="window._selectNftNode('${escJsStr(tkey)}','chain','${escJsStr(c.name)}')">
            <span class="mono" style="overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${c.is_base ? "▸" : "↳"} ${esc(c.name)}</span>
            <span class="row" style="gap:3px; flex-shrink:0;">
              <span class="muted mono" style="font-size:10px;">${esc(meta)}</span>
              ${canDel ? `<button type="button" class="nft-icon-btn danger nft-chain-del" onclick="event.stopPropagation(); window._delChain('${escJsStr(tkey)}','${escJsStr(c.name)}')" title="${L("删除链", "Delete chain")}">×</button>` : ""}
            </span>
          </div>`;
      }).join("") || `<div class="muted" style="font-size:11px; padding:4px 8px;">${L("暂无链", "No chains")}</div>`;

      return `
        <div class="nft-tree-tbl">
          <div class="nft-tree-tbl-head ${isSelectedTbl ? "is-selected" : ""}" onclick="window._selectNftNode('${escJsStr(tkey)}','chain','')">
            <span class="row" style="gap:7px; min-width:0; overflow:hidden;">
              <span class="nft-tbl-dot ${dotCls}"></span>
              <span class="mono" style="overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${esc(t.family)} ${esc(t.name)}</span>
            </span>
            <span class="nft-tree-tbl-acts">
              ${isEdit ? `<button type="button" class="nft-icon-btn" onclick="event.stopPropagation(); window._openChainModalForTable('${escJsStr(tkey)}')" title="${L("在此表新建链", "Add chain to table")}">+</button>` : '<span class="muted" style="font-size:10px;">RO</span>'}
              ${isCustom
                ? `<button type="button" class="nft-icon-btn danger" onclick="event.stopPropagation(); window._delCustomTable('${escJsStr(tkey)}')" title="${L("删除表", "Delete table")}">×</button>`
                : `<button type="button" class="nft-icon-btn danger" onclick="event.stopPropagation(); window._openDeleteBuiltinTableModal('${escJsStr(tkey)}','${escJsStr(t.owner || "system")}')" title="${L("删除内置/系统表（含风险提示）", "Delete built-in/system table (with warning)")}">×</button>`}
            </span>
          </div>
          <div class="nft-tree-group">${chainItems}</div>
        </div>`;
    }).join("") + (fwState.config && fwState.config.enabled === false
      ? `<div style="padding-top:6px;"><button type="button" class="btn btn-secondary btn-sm" style="width:100%;" onclick="window._restoreCoreFwTable()">${L("+ 恢复内置表 appliance_fw", "+ Restore appliance_fw")}</button></div>`
      : "");
  }

  window._selectNftNode = (tkey, kind, chainName) => {
    const tblChanged = selectedNftTableKey !== tkey;
    selectedNftTableKey = tkey;
    proViewKind = kind || "chain";
    if (chainName) selectedNftChain = chainName;
    else if (tblChanged) selectedNftChain = "";
    renderProWorkbench();
  };
  window._selectNftChain = (tkey, chainName) => window._selectNftNode(tkey, "chain", chainName);

  // --- Right Pane View 1: Clean 4-Column Chain Rule Table ---
  function renderUnifiedChainView() {
    const tables = getMergedProTables();
    const curTable = tables.find((t) => `${t.family}:${t.name}` === selectedNftTableKey) || tables[0];
    if (!curTable) return;
    selectedNftTableKey = `${curTable.family}:${curTable.name}`;
    const isCore = curTable.owner === "managed";
    const isCustom = curTable.owner === "custom";
    const isEditable = isCore || isCustom;

    if (!curTable.chains.some((c) => c.name === selectedNftChain) && curTable.chains.length) {
      selectedNftChain = curTable.chains[0].name;
    }
    const curChain = curTable.chains.find((c) => c.name === selectedNftChain) || null;
    $("btnProAddRule").classList.toggle("hidden", !isEditable || !curChain);

    if (!curChain) {
      $("nftChainHeader").innerHTML = `<span class="muted">${L("当前表暂无链，点击右上角「+ 新建链」创建。", "No chains in this table. Click '+ New Chain' above.")}</span>`;
      $("nftProRulesBody").innerHTML = `<tr><td colspan="4" class="muted">${L("暂无链", "No chains")}</td></tr>`;
      return;
    }

    $("nftChainHeader").innerHTML = `
      <div class="row" style="gap:8px;">
        <strong class="mono" style="font-size:13.5px;">${esc(curChain.name)}</strong>
        ${curChain.is_base
          ? `<span class="badge ${curChain.policy === "drop" ? "err" : "ok"} mono">${esc(curChain.type)} · ${esc(curChain.hook)} · ${esc(curChain.prio)} · ${esc(curChain.policy || "accept")}</span>`
          : `<span class="badge">${L("普通子链", "Sub-Chain")}</span>`}
        ${!isEditable ? `<span class="badge warn">${L("只读", "Read-Only")}</span>` : ""}
      </div>`;

    const ruleActIcons = {
      up: '<svg viewBox="0 0 24 24"><polyline points="18 15 12 9 6 15"/></svg>',
      down: '<svg viewBox="0 0 24 24"><polyline points="6 9 12 15 18 9"/></svg>',
      edit: '<svg viewBox="0 0 24 24"><path d="M12 20h9"/><path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg>',
      copy: '<svg viewBox="0 0 24 24"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>',
      del: '<svg viewBox="0 0 24 24"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6M14 11v6"/><path d="M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/></svg>'
    };
    const renderRuleRowActs = (upExpr, downExpr, editExpr, copyExpr, delExpr) => `
      <div class="nft-row-acts">
        <button type="button" class="nft-act-icon" onclick="${upExpr}" title="${L("上移", "Move up")}" aria-label="${L("上移", "Move up")}">${ruleActIcons.up}</button>
        <button type="button" class="nft-act-icon" onclick="${downExpr}" title="${L("下移", "Move down")}" aria-label="${L("下移", "Move down")}">${ruleActIcons.down}</button>
        <span class="nft-act-sep"></span>
        <button type="button" class="nft-act-icon primary" onclick="${editExpr}" title="${L("编辑规则", "Edit rule")}" aria-label="${L("编辑", "Edit")}">${ruleActIcons.edit}</button>
        <button type="button" class="nft-act-icon" onclick="${copyExpr}" title="${L("复制规则", "Clone rule")}" aria-label="${L("复制", "Clone")}">${ruleActIcons.copy}</button>
        <button type="button" class="nft-act-icon danger" onclick="${delExpr}" title="${L("删除规则", "Delete rule")}" aria-label="${L("删除", "Delete")}">${ruleActIcons.del}</button>
      </div>`;

    const colState = L("状态", "On");
    const colRule = L("规则", "Rule");
    const colHits = L("命中", "Hits");
    const colActs = L("操作", "Actions");
    const q = ($("nftRuleSearch")?.value || "").trim().toLowerCase();
    const matchesQ = (txt) => !q || String(txt || "").toLowerCase().includes(q);
    const rows = [];
    const cntMap = fwState.counters || {};

    if (isCore) {
      const chainKey = curChain.is_base
        ? (curChain.name === "prerouting" ? "dnat" : curChain.name)
        : `sub:${curChain.name}`;

      // 1. Pinned System Anti-Lockout / WG rules
      (fwState.builtin_rules || []).filter((r) => r.chain === curChain.name).forEach((r) => {
        const searchBlob = `${r.in_iface} ${r.src} ${r.proto} ${r.dport} ${r.desc}`;
        if (!matchesQ(searchBlob)) return;
        rows.push(`
          <tr style="opacity:0.78;">
            <td data-label="${colState}"><span class="badge ok">Sys</span></td>
            <td data-label="${colRule}">
              <div class="nft-rule-cell">
                <div class="sb-mini-strip">
                  <span class="sb-mini match">iif:${esc(r.in_iface)}</span>
                  ${r.src !== "any" ? `<span class="sb-mini match">src:${esc(r.src)}</span>` : ""}
                  <span class="sb-mini match">${esc(r.proto)}${r.dport && r.dport !== "-" ? "/" + esc(r.dport) : ""}</span>
                  <span class="sb-conn">▸</span>
                  <span class="sb-mini ${r.action === "accept" ? "verdict-ok" : "verdict-err"}">${esc(r.action)}</span>
                </div>
                <div class="nft-rule-note">${esc(r.desc)}</div>
              </div>
            </td>
            <td data-label="${colHits}" style="text-align:right;">${fmtCounter(r.counter, cntMap)}</td>
            <td data-label="${colActs}" style="text-align:right;" class="muted">${L("系统保护", "Protected")}</td>
          </tr>`);
      });

      (fwState.wg_linked_rules || []).filter((r) => r.chain === curChain.name).forEach((r) => {
        if (!matchesQ(`${r.wg_iface} ${r.nft} ${r.desc}`)) return;
        rows.push(`
          <tr style="opacity:0.82;">
            <td data-label="${colState}"><span class="badge">WG</span></td>
            <td data-label="${colRule}">
              <div class="nft-rule-cell">
                <span class="mono" style="font-size:12px;">${esc(r.nft)}</span>
                <div class="nft-rule-note">${esc(r.desc)}</div>
              </div>
            </td>
            <td data-label="${colHits}" style="text-align:right;" class="muted">-</td>
            <td data-label="${colActs}" style="text-align:right;" class="muted">${L("自动联动", "Auto")}</td>
          </tr>`);
      });

      // 2. User rules
      const custom = (fwState.config && fwState.config.custom_rules) || [];
      custom.forEach((r, idx) => {
        const rch = r.chain || "input";
        const matchChain = (rch === chainKey) || (curChain.name === "prerouting" && rch === "prerouting");
        if (!matchChain) return;
        const preview = buildClientNftRulePreview(r);
        if (!matchesQ(`${preview} ${r.comment || ""}`)) return;
        const en = r.enabled !== false;
        const cap = extractRuleCapBadge(r, selectedNftTableKey);
        const cntStmt = Array.isArray(r.statements) ? r.statements.find((s) => s && s.op === "counter") : null;
        const hasCounter = cntStmt ? true : !r.explicit_counter;
        const cntKey = (cntStmt && String(cntStmt.val || "").trim()) ? String(cntStmt.val).trim() : ("rule_" + idx);
        const hasLiveCnt = hasCounter && !!cntMap[cntKey];
        const hitCell = !en ? `<span class="muted">${L("停用", "Off")}</span>` : (hasCounter ? fmtCounter(cntKey, cntMap) : '<span class="muted">-</span>');
        rows.push(`
          <tr style="${en ? "" : "opacity:0.55;"}">
            <td data-label="${colState}">
              <label class="check-row">
                <input type="checkbox" ${en ? "checked" : ""} onchange="window._toggleFwRule(${idx}, this.checked)">
                <span class="mono" style="font-size:11.5px;">#${idx + 1}</span>
                ${!hasLiveCnt && en ? `<span class="nft-draft-dot" title="${L("草稿未应用", "Unapplied draft")}"></span>` : ""}
              </label>
            </td>
            <td data-label="${colRule}">
              <div class="nft-rule-cell">
                <div class="sb-mini-strip">${renderMiniScratchBlocks(r)}<span class="sb-conn">▸</span>${cap}</div>
                ${r.comment ? `<div class="nft-rule-note">${esc(r.comment)}</div>` : ""}
              </div>
            </td>
            <td data-label="${colHits}" style="text-align:right;">${hitCell}</td>
            <td data-label="${colActs}" class="no-label" style="text-align:right;">
              ${renderRuleRowActs(
                `window._moveFwRule(${idx},-1)`,
                `window._moveFwRule(${idx},1)`,
                `window._editFwRule(${idx})`,
                `window._cloneFwRule(${idx})`,
                `window._delFwRule(${idx})`
              )}
            </td>
          </tr>`);
      });
    } else if (isCustom) {
      const draftCT = findDraftCustomTable(selectedNftTableKey);
      const draftCh = draftCT && (draftCT.chains || []).find((c) => c.name === curChain.name);
      const liveRules = curChain.rules || [];
      ((draftCh && draftCh.rules) || []).forEach((r, idx) => {
        const preview = buildClientNftRulePreview(r);
        if (!matchesQ(`${preview} ${r.comment || ""}`)) return;
        const en = r.enabled !== false;
        const liveMatch = liveRules[idx];
        const hitHtml = (liveMatch && liveMatch.packets !== null && liveMatch.packets !== undefined)
          ? `<span class="mono" style="font-size:11.5px;">${liveMatch.packets}p · ${fmtSize(liveMatch.bytes || 0)}</span>`
          : `<span class="muted" style="font-size:11px;">${L("草稿", "Draft")}</span>`;
        rows.push(`
          <tr style="${en ? "" : "opacity:0.55;"}">
            <td data-label="${colState}">
              <label class="check-row">
                <input type="checkbox" ${en ? "checked" : ""} onchange="window._toggleCustomRule('${escJsStr(selectedNftTableKey)}','${escJsStr(curChain.name)}',${idx},this.checked)">
                <span class="mono" style="font-size:11.5px;">#${idx + 1}</span>
              </label>
            </td>
            <td data-label="${colRule}">
              <div class="nft-rule-cell">
                <div class="sb-mini-strip">${renderMiniScratchBlocks(r)}<span class="sb-conn">▸</span>${extractRuleCapBadge(r, selectedNftTableKey)}</div>
                ${r.comment ? `<div class="nft-rule-note">${esc(r.comment)}</div>` : ""}
              </div>
            </td>
            <td data-label="${colHits}" style="text-align:right;">${en ? hitHtml : `<span class="muted">${L("停用", "Off")}</span>`}</td>
            <td data-label="${colActs}" class="no-label" style="text-align:right;">
              ${renderRuleRowActs(
                `window._moveCustomRule('${escJsStr(selectedNftTableKey)}','${escJsStr(curChain.name)}',${idx},-1)`,
                `window._moveCustomRule('${escJsStr(selectedNftTableKey)}','${escJsStr(curChain.name)}',${idx},1)`,
                `window._openCustomTableRule('${escJsStr(selectedNftTableKey)}','${escJsStr(curChain.name)}',${idx})`,
                `window._cloneCustomRule('${escJsStr(selectedNftTableKey)}','${escJsStr(curChain.name)}',${idx})`,
                `window._delCustomRule('${escJsStr(selectedNftTableKey)}','${escJsStr(curChain.name)}',${idx})`
              )}
            </td>
          </tr>`);
      });
    } else {
      // Read-Only table (appliance_proxy / external)
      (curChain.rules || []).forEach((r, idx) => {
        if (!matchesQ(`${r.match} ${r.verdict} ${r.comment || ""}`)) return;
        const verdictHtml = r.jump_target
          ? `<button type="button" class="nft-act-btn mono" onclick="window._selectNftNode('${escJsStr(selectedNftTableKey)}','chain','${escJsStr(r.jump_target)}')">↪ ${esc(r.verdict)}</button>`
          : `<span class="sb-mini ${r.verdict === "accept" ? "verdict-ok" : (r.verdict === "drop" || r.verdict === "reject" ? "verdict-err" : "")}">${esc(r.verdict)}</span>`;
        const hitHtml = (r.packets !== null && r.packets !== undefined)
          ? `<span class="mono" style="font-size:11.5px;">${r.packets}p · ${fmtSize(r.bytes || 0)}</span>`
          : '<span class="muted">-</span>';
        rows.push(`
          <tr>
            <td data-label="${colState}"><span class="muted mono" style="font-size:11px;">#${idx + 1}</span></td>
            <td data-label="${colRule}">
              <div class="nft-rule-cell">
                <div class="sb-mini-strip"><span class="mono" style="font-size:12px;">${esc(r.match)}</span><span class="sb-conn">▸</span>${verdictHtml}</div>
                ${r.comment ? `<div class="nft-rule-note">${esc(r.comment)}</div>` : ""}
              </div>
            </td>
            <td data-label="${colHits}" style="text-align:right;">${hitHtml}</td>
            <td data-label="${colActs}" style="text-align:right;" class="muted mono" style="font-size:11px;">#${esc(r.handle ?? "-")}</td>
          </tr>`);
      });
    }

    $("nftProRulesBody").innerHTML = rows.join("") || `<tr><td colspan="4" class="muted">${L("当前链暂无规则，点击右上角「+ 添加规则」。", "No rules in this chain. Click '+ Add Rule' above.")}</td></tr>`;
  }
  $("nftRuleSearch").addEventListener("input", renderUnifiedChainView);

  // --- Right Pane View 2: Scoped Sets & Dynamic Blacklists (Works for ANY Editable Table + RO View) ---
  function renderScopedSetsView() {
    const [fam, tname] = selectedNftTableKey.split(":");
    $("nftSetsTableTitle").textContent = `${fam} ${tname}`;
    const cfgT = getScopedTableConfig(selectedNftTableKey);
    const isEdit = !!cfgT;
    $("btnOpenSetModal").classList.toggle("hidden", !isEdit);
    $("btnPresetTrustedSet").classList.toggle("hidden", !isEdit);
    $("btnPresetBanSet").classList.toggle("hidden", !isEdit);

    const pipe = fwState.pipeline || { tables: [] };
    const liveTbl = (pipe.tables || []).find((t) => t.family === fam && t.name === tname);
    const liveSetsMap = {};
    ((liveTbl && liveTbl.sets) || []).forEach((s) => { liveSetsMap[s.name] = s; });

    const list = isEdit ? (cfgT.sets || []) : ((liveTbl && liveTbl.sets) || []);
    if (!list.length) {
      $("nftSetsList").innerHTML = '<div class="sub-card muted">No sets in this table yet. Click <strong>+ New Set</strong> or a quick preset above.</div>';
      return;
    }
    $("nftSetsList").innerHTML = list.map((s, idx) => {
      const liveS = liveSetsMap[s.name];
      const isLive = !!liveS;
      const isDyn = (s.flags || []).includes("dynamic");
      const elems = liveS ? (liveS.elements || []) : (s.elements || []).map((v) => ({ value: v, expires: null }));
      const chips = elems.length ? elems.map((el) => {
        const expTag = el.expires ? ` <span style="color:var(--warn-text);">(${Math.round(el.expires)}s)</span>` : "";
        const rmBtn = (isLive && isEdit)
          ? `<button type="button" title="Hot remove from kernel" onclick="window._hotSetElem('${escJsStr(fam)}','${escJsStr(tname)}','${escJsStr(s.name)}','${escJsStr(el.value)}','delete')">×</button>`
          : "";
        return `<span class="nft-chip">${esc(el.value)}${expTag}${rmBtn}</span>`;
      }).join("") : '<span class="muted">(empty)</span>';

      return `
        <div class="sub-card">
          <div class="row-between">
            <div class="row">
              <strong class="mono">@${esc(s.name)}</strong>
              <span class="badge">${esc(s.type || "ipv4_addr")}</span>
              ${(s.flags || []).map((f) => `<span class="topo-tag ${f === "dynamic" ? "wan" : "lan"}">${esc(f)}</span>`).join("")}
              ${s.timeout ? `<span class="topo-tag">timeout ${esc(s.timeout)}</span>` : ""}
              <span class="badge ${isLive ? "ok" : "warn"}">${isLive ? "Live in Kernel" : "Draft (Click Apply)"}</span>
            </div>
            ${isEdit ? `<div class="row">
              <button type="button" class="btn btn-secondary btn-sm" onclick="window._editFwSet(${idx})">Edit</button>
              <button type="button" class="btn btn-danger btn-sm" onclick="window._delFwSet(${idx})">Delete</button>
            </div>` : '<span class="muted">Read-Only</span>'}
          </div>
          ${s.comment ? `<div class="muted" style="margin-top:4px;">${esc(s.comment)}</div>` : ""}
          <div class="nft-chip-list">${chips}</div>
          ${isLive && isEdit ? `
            <div class="row" style="margin-top:10px;">
              <input type="text" id="hotEl-${idx}" placeholder="${s.type === "inet_service" ? "e.g. 443" : (s.type === "ifname" ? "e.g. br-lan" : "e.g. 192.168.1.99")}" style="max-width:220px;">
              ${isDyn ? `<input type="text" id="hotTo-${idx}" placeholder="timeout e.g. 10m" value="${esc(s.timeout || "10m")}" style="max-width:130px;">` : ""}
              <button type="button" class="btn btn-ok btn-sm" onclick="window._hotAddSetFromInput(${idx},'${escJsStr(fam)}','${escJsStr(tname)}','${escJsStr(s.name)}',${isDyn})">+ Hot Add (Zero Reload)</button>
            </div>` : ""}
        </div>`;
    }).join("");
  }

  window._hotSetElem = async (family, table, setName, elem, action, timeout = "") => {
    hideAlert("fwMsg");
    try {
      const r = await api("/api/firewall/set-element", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ family, table, set_name: setName, element: elem, action, timeout })
      });
      showAlert("fwMsg", "ok", r.message);
      loadFirewall();
    } catch (e) { showAlert("fwMsg", "err", e.message); }
  };
  window._hotAddSetFromInput = (idx, fam, tbl, setName, isDyn) => {
    const val = ($("hotEl-" + idx)?.value || "").trim();
    const to = isDyn ? ($("hotTo-" + idx)?.value || "").trim() : "";
    if (!val) return showAlert("fwMsg", "err", "Enter an element value first.");
    window._hotSetElem(fam, tbl, setName, val, "add", to);
  };

  function openSetModal(idx) {
    const cfgT = getScopedTableConfig(selectedNftTableKey);
    if (!cfgT) return;
    editingSetIdx = idx;
    const s = idx >= 0 ? (cfgT.sets || [])[idx] : null;
    $("fsName").value = s ? s.name : "";
    $("fsType").value = s ? (s.type || "ipv4_addr") : "ipv4_addr";
    $("fsTimeout").value = s ? (s.timeout || "") : "";
    $("fsFlagInterval").checked = s ? (s.flags || []).includes("interval") : true;
    $("fsFlagDynamic").checked = s ? (s.flags || []).includes("dynamic") : false;
    $("fsFlagTimeout").checked = s ? ((s.flags || []).includes("timeout") || !!(s.timeout)) : false;
    $("fsElements").value = s ? (s.elements || []).join(", ") : "";
    $("fsComment").value = s ? (s.comment || "") : "";
    openModal("modalFwSet");
  }
  $("btnOpenSetModal").addEventListener("click", () => openSetModal(-1));
  window._editFwSet = (idx) => openSetModal(idx);
  window._delFwSet = (idx) => {
    const cfgT = getScopedTableConfig(selectedNftTableKey);
    if (!cfgT || !cfgT.sets) return;
    cfgT.sets.splice(idx, 1);
    renderProWorkbench();
    showAlert("fwMsg", "warn", "Set removed from draft — click Apply to commit.");
  };
  $("btnSaveFwSet").addEventListener("click", () => {
    const cfgT = getScopedTableConfig(selectedNftTableKey);
    if (!cfgT) return;
    const name = $("fsName").value.trim();
    if (!/^[a-zA-Z][a-zA-Z0-9_]{0,31}$/.test(name)) return showAlert("fwMsg", "err", "Invalid set name.");
    const flags = [];
    if ($("fsFlagDynamic").checked) flags.push("dynamic");
    if ($("fsFlagTimeout").checked || $("fsTimeout").value.trim()) flags.push("timeout");
    if ($("fsFlagInterval").checked && !$("fsFlagDynamic").checked && $("fsType").value !== "ifname") flags.push("interval");
    const elems = $("fsElements").value.split(/[\n,]+/).map((x) => x.trim()).filter(Boolean);
    const obj = { name, type: $("fsType").value, flags, timeout: $("fsTimeout").value.trim(), elements: elems, comment: $("fsComment").value.trim() };
    cfgT.sets = cfgT.sets || [];
    if (editingSetIdx >= 0) cfgT.sets[editingSetIdx] = obj;
    else cfgT.sets.push(obj);
    window._closeAllModals();
    renderProWorkbench();
    showAlert("fwMsg", "warn", `Set @${name} saved to ${selectedNftTableKey} draft — click Diff Preview or Apply.`);
  });
  $("btnPresetTrustedSet").addEventListener("click", () => {
    const cfgT = getScopedTableConfig(selectedNftTableKey);
    if (!cfgT) return;
    cfgT.sets = cfgT.sets || [];
    if (cfgT.sets.some((x) => x.name === "trusted_lan")) return showAlert("fwMsg", "warn", "@trusted_lan already exists.");
    cfgT.sets.push({ name: "trusted_lan", type: "ipv4_addr", flags: ["interval"], timeout: "", elements: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"], comment: "Private RFC1918 networks" });
    renderProWorkbench();
    showAlert("fwMsg", "warn", "Added @trusted_lan preset to draft — click Apply.");
  });
  $("btnPresetBanSet").addEventListener("click", () => {
    const cfgT = getScopedTableConfig(selectedNftTableKey);
    if (!cfgT) return;
    cfgT.sets = cfgT.sets || [];
    if (cfgT.sets.some((x) => x.name === "banned_ips")) return showAlert("fwMsg", "warn", "@banned_ips already exists.");
    cfgT.sets.push({ name: "banned_ips", type: "ipv4_addr", flags: ["dynamic", "timeout"], timeout: "10m", elements: [], comment: "Dynamic auto-ban list (10m TTL)" });
    renderProWorkbench();
    showAlert("fwMsg", "warn", "Added @banned_ips dynamic set preset to draft — click Apply.");
  });

  // --- Right Pane View 3: Scoped Maps / vmaps ---
  function renderScopedVmapsView() {
    const [fam, tname] = selectedNftTableKey.split(":");
    $("nftVmapsTableTitle").textContent = `${fam} ${tname}`;
    const cfgT = getScopedTableConfig(selectedNftTableKey);
    const isEdit = !!cfgT;
    $("btnOpenVmapModal").classList.toggle("hidden", !isEdit);
    const vmaps = isEdit ? (cfgT.vmaps || []) : [];
    if (!vmaps.length) {
      $("nftVmapsList").innerHTML = '<div class="sub-card muted">No Verdict Maps in this table yet. Click <strong>+ New vmap</strong> to dispatch interfaces/subnets to sub-chains in O(1) time.</div>';
      return;
    }
    $("nftVmapsList").innerHTML = vmaps.map((vm, idx) => `
      <div class="sub-card">
        <div class="row-between" style="margin-bottom:8px;">
          <div class="row">
            <strong class="mono">@${esc(vm.name)}</strong>
            <span class="badge">${esc(vm.key_type)} → verdict</span>
            ${vm.attach_chain ? `<span class="topo-tag lan">hook: ${esc(vm.attach_chain)}</span>` : ""}
          </div>
          <div class="row">
            <button type="button" class="btn btn-secondary btn-sm" onclick="window._editFwVmap(${idx})">Edit</button>
            <button type="button" class="btn btn-danger btn-sm" onclick="window._delFwVmap(${idx})">Delete</button>
          </div>
        </div>
        <div class="nft-chip-list">
          ${(vm.entries || []).map((e) => `<span class="nft-chip">${esc(e.key)} → <strong>${esc(e.verdict)}</strong></span>`).join("") || '<span class="muted">(no entries)</span>'}
        </div>
      </div>`).join("");
  }
  function openVmapModal(idx) {
    const cfgT = getScopedTableConfig(selectedNftTableKey);
    if (!cfgT) return;
    editingVmapIdx = idx;
    const vm = idx >= 0 ? (cfgT.vmaps || [])[idx] : null;
    $("fvmName").value = vm ? vm.name : "zone_dispatch";
    $("fvmKeyType").value = vm ? (vm.key_type || "ifname") : "ifname";
    $("fvmAttach").value = vm ? (vm.attach_chain || "input") : "input";
    $("fvmEntries").value = vm ? (vm.entries || []).map((e) => `${e.key} = ${e.verdict}`).join("\n") : "";
    openModal("modalFwVmap");
  }
  $("btnOpenVmapModal").addEventListener("click", () => openVmapModal(-1));
  window._editFwVmap = (idx) => openVmapModal(idx);
  window._delFwVmap = (idx) => {
    const cfgT = getScopedTableConfig(selectedNftTableKey);
    if (!cfgT || !cfgT.vmaps) return;
    cfgT.vmaps.splice(idx, 1);
    renderProWorkbench();
    showAlert("fwMsg", "warn", "vmap removed from draft — click Apply.");
  };
  $("btnSaveFwVmap").addEventListener("click", () => {
    const cfgT = getScopedTableConfig(selectedNftTableKey);
    if (!cfgT) return;
    const name = $("fvmName").value.trim();
    if (!/^[a-zA-Z][a-zA-Z0-9_]{0,31}$/.test(name)) return showAlert("fwMsg", "err", "Invalid vmap name.");
    const entries = $("fvmEntries").value.split("\n").map((ln) => ln.trim()).filter(Boolean).map((ln) => {
      const [k, ...rest] = ln.split(/=|:/);
      return { key: (k || "").trim(), verdict: rest.join(":").trim() };
    }).filter((e) => e.key && e.verdict);
    const obj = { name, key_type: $("fvmKeyType").value, attach_chain: $("fvmAttach").value, entries };
    cfgT.vmaps = cfgT.vmaps || [];
    if (editingVmapIdx >= 0) cfgT.vmaps[editingVmapIdx] = obj;
    else cfgT.vmaps.push(obj);
    window._closeAllModals();
    renderProWorkbench();
    showAlert("fwMsg", "warn", `vmap @${name} saved to draft — click Apply.`);
  });

  // --- Right Pane View 4: Flowtable Fastpath Offload ---
  function updateFlowtablePreview() {
    const ft = fwState.config.flowtable || { enabled: false, name: "fastpath", devices: [] };
    const devs = ft.devices || [];
    $("ftPreviewPre").textContent = ft.enabled
      ? `flowtable ${ft.name || "fastpath"} {\n    hook ingress priority 0\n    devices = { ${devs.map((d) => `"${d}"`).join(", ")} }\n}\n\n# Auto-inserted at top of chain forward:\nip protocol { tcp, udp } ct state established flow offload @${ft.name || "fastpath"} counter name flow_offload`
      : "# Flowtable fastpath offload is currently disabled.\n# Enable above and select 2+ physical/VLAN NICs to accelerate forwarded TCP/UDP flows.";
  }
  async function renderProFlowtable() {
    if (!(netState.interfaces || []).length) {
      try { netState = await api("/api/network/state"); } catch (_) {}
    }
    fwState.config.flowtable = fwState.config.flowtable || { enabled: false, name: "fastpath", devices: [] };
    const ft = fwState.config.flowtable;
    $("ftEnabled").checked = !!ft.enabled;
    const cnt = (fwState.counters && fwState.counters.flow_offload) || { packets: 0, bytes: 0 };
    $("ftHitBadge").textContent = `flow_offload: ${cnt.packets} pkts / ${fmtSize(cnt.bytes)}`;
    const phys = (netState.interfaces || []).filter((i) => i.kind === "physical" || i.kind === "vlan");
    const sel = new Set(ft.devices || []);
    $("ftDevicesRow").innerHTML = phys.map((p) => `
      <label class="check-row" style="margin-right:14px;">
        <input type="checkbox" class="ft-dev-cb" value="${esc(p.name)}" ${sel.has(p.name) ? "checked" : ""}>
        <span class="mono">${esc(p.name)} (${esc(p.state)})</span>
      </label>`).join("") || '<span class="muted">No physical/VLAN interfaces discovered.</span>';
    document.querySelectorAll(".ft-dev-cb").forEach((cb) => cb.addEventListener("change", () => {
      fwState.config.flowtable.devices = Array.from(document.querySelectorAll(".ft-dev-cb:checked")).map((c) => c.value);
      updateFlowtablePreview();
    }));
    updateFlowtablePreview();
  }
  $("ftEnabled").addEventListener("change", () => {
    fwState.config.flowtable = fwState.config.flowtable || { enabled: false, name: "fastpath", devices: [] };
    fwState.config.flowtable.enabled = $("ftEnabled").checked;
    updateFlowtablePreview();
    renderNftObjectTree();
  });

  function renderProWorkbench() {
    const tables = getMergedProTables();
    const curTable = tables.find((t) => `${t.family}:${t.name}` === selectedNftTableKey) || tables[0];
    if (curTable) {
      selectedNftTableKey = `${curTable.family}:${curTable.name}`;
      const isCore = curTable.owner === "managed";
      const isEdit = isCore || curTable.owner === "custom";
      const cfgT = getScopedTableConfig(selectedNftTableKey);
      const setsCount = isEdit ? ((cfgT && cfgT.sets) || []).length : (curTable.sets || []).length;
      const mapsCount = isEdit ? ((cfgT && cfgT.vmaps) || []).length : (curTable.maps || []).length;
      $("nftActiveTableBadge").textContent = `${curTable.family} ${curTable.name}`;
      $("nftTabSetsCnt").textContent = String(setsCount);
      $("nftTabMapsCnt").textContent = String(mapsCount);
      $("nftTabFtBtn").classList.toggle("hidden", !isCore);
      if (!isCore && proViewKind === "flowtable") proViewKind = "chain";
      $("btnProNewChain").classList.toggle("hidden", !isEdit);
      document.querySelectorAll("#nftTableScopeTabs .nft-seg-btn").forEach((b) => {
        b.classList.toggle("active", b.dataset.scope === proViewKind);
      });
    } else {
      selectedNftTableKey = "";
      selectedNftChain = "";
      proViewKind = "chain";
      $("nftActiveTableBadge").textContent = L("无活动表", "No active table");
      $("nftTabSetsCnt").textContent = "0";
      $("nftTabMapsCnt").textContent = "0";
      $("nftTabFtBtn").classList.add("hidden");
      $("btnProNewChain").classList.add("hidden");
      $("btnProAddRule").classList.add("hidden");
      $("nftChainHeader").innerHTML = `<span class="muted">${L("当前无表，请点击左侧「+ 新建表」或「+ 恢复内置表 appliance_fw」。", "No tables active. Click '+ New Table' or '+ Restore appliance_fw' on the left.")}</span>`;
      $("nftProRulesBody").innerHTML = `<tr><td colspan="4" class="muted">${L("暂无表", "No tables")}</td></tr>`;
    }
    $("nftPipelineCard").classList.toggle("hidden", !pipelineVisible);
    $("btnTogglePipeline").textContent = pipelineVisible ? L("流水线 ▴", "Pipeline ▴") : L("流水线 ▾", "Pipeline ▾");
    renderNftPipeline();
    renderNftObjectTree();
    $("proViewChain").classList.toggle("hidden", proViewKind !== "chain");
    $("proViewSets").classList.toggle("hidden", proViewKind !== "sets");
    $("proViewVmaps").classList.toggle("hidden", proViewKind !== "vmaps");
    $("proViewFlowtable").classList.toggle("hidden", proViewKind !== "flowtable");
    if (proViewKind === "chain") renderUnifiedChainView();
    else if (proViewKind === "sets") renderScopedSetsView();
    else if (proViewKind === "vmaps") renderScopedVmapsView();
    else if (proViewKind === "flowtable") renderProFlowtable();
  }

  // --- Create / Delete Custom Table & Chain Modals ---
  function syncTableModalFields() {
    const fam = $("ftblFamily").value;
    const isNetdev = fam === "netdev";
    $("ftblInitChainBox").classList.toggle("hidden", !$("ftblInitChain").checked);
    $("ftblDevWrap").classList.toggle("hidden", !isNetdev);
    const curHook = $("ftblChainHook").value;
    if (isNetdev) {
      $("ftblChainHook").innerHTML = '<option value="ingress">ingress</option><option value="egress">egress</option>';
      $("ftblChainType").value = "filter";
    } else if ($("ftblChainHook").options.length !== 5) {
      $("ftblChainHook").innerHTML = '<option value="prerouting">prerouting</option><option value="input" selected>input</option><option value="forward">forward</option><option value="output">output</option><option value="postrouting">postrouting</option>';
      if (["prerouting", "input", "forward", "output", "postrouting"].includes(curHook)) $("ftblChainHook").value = curHook;
    }
  }
  $("ftblFamily").addEventListener("change", syncTableModalFields);
  $("ftblInitChain").addEventListener("change", syncTableModalFields);
  $("btnOpenTableModal").addEventListener("click", () => {
    $("ftblFamily").value = "inet"; $("ftblName").value = ""; $("ftblComment").value = "";
    $("ftblInitChain").checked = true; $("ftblChainName").value = "input_filter";
    $("ftblChainPrio").value = "0"; $("ftblChainType").value = "filter"; $("ftblChainPol").value = "accept"; $("ftblChainDev").value = "";
    syncTableModalFields();
    openModal("modalFwTable");
  });
  $("btnSaveFwTable").addEventListener("click", () => {
    const fam = $("ftblFamily").value;
    const name = $("ftblName").value.trim();
    if (!/^[a-zA-Z][a-zA-Z0-9_]{0,31}$/.test(name)) return showAlert("fwMsg", "err", "Invalid table name.");
    if (["appliance_fw", "appliance_proxy", "appliance_trace_tmp"].includes(name)) return showAlert("fwMsg", "err", `Table '${name}' is reserved.`);
    fwState.config.custom_tables = fwState.config.custom_tables || [];
    if (fwState.config.custom_tables.some((t) => t.family === fam && t.name === name)) return showAlert("fwMsg", "err", `Table '${fam} ${name}' already exists.`);
    const chains = [];
    if ($("ftblInitChain").checked) {
      const cname = $("ftblChainName").value.trim();
      if (!/^[a-zA-Z][a-zA-Z0-9_]{0,31}$/.test(cname)) return showAlert("fwMsg", "err", "Invalid chain name.");
      const dev = $("ftblChainDev").value.trim();
      if (fam === "netdev" && !dev) return showAlert("fwMsg", "err", "netdev requires a NIC device.");
      chains.push({
        name: cname, is_base: true, type: $("ftblChainType").value,
        hook: $("ftblChainHook").value, prio: Number($("ftblChainPrio").value || 0),
        policy: $("ftblChainPol").value, device: dev, rules: []
      });
    }
    fwState.config.custom_tables.push({ family: fam, name, comment: $("ftblComment").value.trim(), sets: [], vmaps: [], flowtables: [], chains });
    window._closeAllModals();
    selectedNftTableKey = `${fam}:${name}`;
    selectedNftChain = chains[0] ? chains[0].name : "";
    proViewKind = "chain";
    renderProWorkbench();
    showAlert("fwMsg", "warn", `Custom table '${fam} ${name}' created in draft — click Diff Preview or Apply.`);
  });
  window._delCustomTable = async (tkey) => {
    if (!(await confirmAction({
      title: { zh: "删除自定义 nftables 表", en: "Delete custom nftables table" },
      message: { zh: `将删除自定义表「${tkey}」及其全部链/集合/规则，此操作不可撤销。`, en: `Delete custom table '${tkey}' and all its chains/sets/rules? This cannot be undone.` },
      confirmText: { zh: "删除", en: "Delete" },
      requireTyped: { label: { zh: `请输入表名 ${tkey} 以确认：`, en: `Type ${tkey} to confirm:` }, value: tkey },
    }))) return;
    fwState.config.custom_tables = (fwState.config.custom_tables || []).filter((t) => `${t.family}:${t.name}` !== tkey);
    selectedNftTableKey = "inet:appliance_fw";
    selectedNftChain = "input";
    proViewKind = "chain";
    renderProWorkbench();
    showAlert("fwMsg", "warn", `Custom table '${tkey}' removed from draft — click Apply to delete from kernel.`);
  };

  function syncChainModalFields() {
    const isBase = $("fscKind").value === "base";
    const isNetdev = selectedNftTableKey.startsWith("netdev:");
    $("fscBaseFields").classList.toggle("hidden", !isBase);
    $("fscDevWrap").classList.toggle("hidden", !(isBase && isNetdev));
    if (isBase && isNetdev) {
      $("fscHook").innerHTML = '<option value="ingress">ingress</option><option value="egress">egress</option>';
    } else if (isBase && $("fscHook").options.length !== 5) {
      $("fscHook").innerHTML = '<option value="prerouting">prerouting</option><option value="input">input</option><option value="forward">forward</option><option value="output">output</option><option value="postrouting">postrouting</option>';
    }
  }
  $("fscKind").addEventListener("change", syncChainModalFields);
  $("fscPrioPreset").addEventListener("change", () => {
    const v = $("fscPrioPreset").value;
    if (v !== "custom") $("fscPrio").value = v;
  });
  $("fscPrio").addEventListener("input", () => {
    const v = $("fscPrio").value;
    $("fscPrioPreset").value = ["-300", "-150", "-100", "0", "100"].includes(v) ? v : "custom";
  });
  $("btnProNewChain").addEventListener("click", () => window._openChainModalForTable(selectedNftTableKey));

  window._openChainModalForTable = (tkey) => {
    selectedNftTableKey = tkey;
    const isCustom = !!findDraftCustomTable(tkey);
    $("fscTargetTableLabel").textContent = tkey.replace(":", " ");
    $("fscKind").innerHTML = isCustom
      ? `<option value="sub">${L("普通子链 Sub-Chain（无 Hook，供 jump / vmap 调用，如 v2）", "Regular Sub-Chain (no hook, called via jump / vmap)")}</option><option value="base">${L("基础钩子链 Base Hook Chain（Hook + Priority + Policy）", "Base Hook Chain (Hook + Priority + Policy)")}</option>`
      : `<option value="sub">${L("普通子链 Sub-Chain（供 appliance_fw 内 jump / vmap 调用）", "Regular Sub-Chain (called via jump / vmap in appliance_fw)")}</option>`;
    $("fscName").value = ""; $("fscComment").value = ""; $("fscPrio").value = "0"; $("fscPrioPreset").value = "0"; $("fscDev").value = "";
    syncChainModalFields();
    openModal("modalFwSubchain");
  };
  $("btnSaveFwSubchain").addEventListener("click", () => {
    const name = $("fscName").value.trim();
    if (!/^[a-zA-Z][a-zA-Z0-9_]{0,31}$/.test(name)) return showAlert("fwMsg", "err", "Invalid chain name.");
    const draftCT = findDraftCustomTable(selectedNftTableKey);
    if (draftCT) {
      draftCT.chains = draftCT.chains || [];
      if (draftCT.chains.some((x) => x.name === name)) return showAlert("fwMsg", "err", `Chain '${name}' already exists.`);
      const isBase = $("fscKind").value === "base";
      const dev = $("fscDev").value.trim();
      if (isBase && draftCT.family === "netdev" && !dev) return showAlert("fwMsg", "err", "netdev base chain requires a NIC device.");
      draftCT.chains.push({
        name, is_base: isBase,
        type: isBase ? $("fscType").value : "", hook: isBase ? $("fscHook").value : "",
        prio: isBase ? Number($("fscPrio").value || 0) : null, policy: isBase ? $("fscPol").value : "",
        device: dev, comment: $("fscComment").value.trim(), rules: []
      });
      window._closeAllModals();
      selectedNftChain = name; proViewKind = "chain";
      renderProWorkbench();
      showAlert("fwMsg", "warn", `Chain '${name}' added to '${draftCT.family} ${draftCT.name}' — click Apply.`);
      return;
    }
    fwState.config.subchains = fwState.config.subchains || [];
    if (fwState.config.subchains.some((x) => x.name === name)) return showAlert("fwMsg", "err", `Sub-chain '${name}' already exists.`);
    fwState.config.subchains.push({ name, comment: $("fscComment").value.trim() });
    window._closeAllModals();
    selectedNftTableKey = "inet:appliance_fw"; selectedNftChain = name; proViewKind = "chain";
    renderProWorkbench();
    showAlert("fwMsg", "warn", `Sub-chain '${name}' added to draft — click Diff Preview or Apply.`);
  });
  window._delChain = async (tkey, name) => {
    if (!(await confirmAction({
      message: { zh: `从表「${tkey}」中删除链「${name}」？`, en: `Delete chain '${name}' from '${tkey}'?` },
      confirmText: { zh: "删除", en: "Delete" },
    }))) return;
    const draftCT = findDraftCustomTable(tkey);
    if (draftCT) {
      draftCT.chains = (draftCT.chains || []).filter((c) => c.name !== name);
      selectedNftChain = draftCT.chains[0] ? draftCT.chains[0].name : "";
    } else {
      fwState.config.subchains = (fwState.config.subchains || []).filter((x) => x.name !== name);
      fwState.config.custom_rules = (fwState.config.custom_rules || []).filter((r) => r.chain !== `sub:${name}`);
      selectedNftChain = "input";
    }
    renderProWorkbench();
    showAlert("fwMsg", "warn", `Chain '${name}' removed from draft — click Apply.`);
  };

  // --- Utility Modal 1: Transparent Gateway Recipes Library ---
  const FW_RECIPES = [
    {
      id: "ssh_antibrute",
      title: "1. SSH 单 IP 防爆破自动封禁套装",
      title_en: "1. SSH Per-IP Brute-Force Auto-Ban",
      desc: "在 appliance_fw 创建 @ssh_meter + @ssh_banned (10m) 动态集合，并在 input 链插入 2 条积木规则：黑名单秒丢 + 单源 IP 超 5次/分 自动封禁并限频记录日志。",
      desc_en: "Creates @ssh_meter + @ssh_banned (10m) dynamic sets in appliance_fw and adds 2 input rules: instant drop for banned IPs + auto-ban & rate-limited log over 5/min per source IP.",
      apply: () => {
        fwState.config.sets = fwState.config.sets || [];
        if (!fwState.config.sets.some((s) => s.name === "ssh_meter")) {
          fwState.config.sets.push({ name: "ssh_meter", type: "ipv4_addr", flags: ["dynamic", "timeout"], timeout: "1m", elements: [], comment: "Per-IP SSH rate meter" });
        }
        if (!fwState.config.sets.some((s) => s.name === "ssh_banned")) {
          fwState.config.sets.push({ name: "ssh_banned", type: "ipv4_addr", flags: ["dynamic", "timeout"], timeout: "10m", elements: [], comment: "Auto-banned SSH attackers (10m)" });
        }
        fwState.config.custom_rules = fwState.config.custom_rules || [];
        fwState.config.custom_rules.push(
          {
            enabled: true, chain: "input", explicit_counter: true, comment: "Drop banned SSH IPs",
            statements: [
              { op: "src", neg: false, val: "@ssh_banned" },
              { op: "counter", val: "" },
              { op: "drop" },
              { op: "comment", val: "Drop banned SSH IPs" }
            ]
          },
          {
            enabled: true, chain: "input", explicit_counter: true, comment: "SSH per-IP >5/min auto-ban",
            statements: [
              { op: "proto_port", proto: "tcp", dir: "dport", port: "22" },
              { op: "ct_state", val: "new" },
              { op: "meter_add", set: "ssh_meter", timeout: "1m", mode: "over", rate: "5/minute", burst: 3 },
              { op: "set_add", set: "ssh_banned", key: "ip saddr", timeout: "10m" },
              { op: "log", prefix: "SSH-BAN" },
              { op: "counter", val: "" },
              { op: "drop" },
              { op: "comment", val: "SSH per-IP >5/min auto-ban" }
            ]
          }
        );
        selectedNftTableKey = "inet:appliance_fw"; selectedNftChain = "input"; proViewKind = "chain";
      }
    },
    {
      id: "mss_clamp",
      title: "2. PPPoE / WireGuard TCP MSS 自动钳制",
      title_en: "2. PPPoE / WireGuard TCP MSS Clamping",
      desc: "在 forward 链插入 tcp flags syn / syn,rst ▸ tcp option maxseg size set rt mtu，解决隧道/拨号链路 MTU 缩小导致部分 HTTPS 网站打不开的问题。",
      desc_en: "Inserts tcp flags syn / syn,rst ▸ tcp option maxseg size set rt mtu in forward chain to fix broken HTTPS sites over lower-MTU tunnels or PPPoE links.",
      apply: () => {
        fwState.config.custom_rules = fwState.config.custom_rules || [];
        fwState.config.custom_rules.unshift({
          enabled: true, chain: "forward", explicit_counter: true, comment: "TCP MSS clamp to path MTU",
          statements: [
            { op: "tcp_flags", val: "syn / syn,rst" },
            { op: "mss_clamp" },
            { op: "counter", val: "" },
            { op: "comment", val: "TCP MSS clamp to path MTU" }
          ]
        });
        selectedNftTableKey = "inet:appliance_fw"; selectedNftChain = "forward"; proViewKind = "chain";
      }
    },
    {
      id: "dnat_hairpin",
      title: "3. 端口映射 + 自动放行 + 内网回流 (Hairpin NAT)",
      title_en: "3. Port Forward (DNAT) + Auto-Allow + Hairpin NAT",
      desc: "一键补齐 3 条联动规则：prerouting TCP 8443 → 192.168.88.10:443、forward 放行 ct status dnat、postrouting 同网段回流伪装（导入后可直接编辑 IP/端口）。",
      desc_en: "Adds 3 linked rules: prerouting TCP 8443 → 192.168.88.10:443, forward allow ct status dnat, and postrouting LAN loopback masquerade (editable in draft).",
      apply: () => {
        const lan = $("fwLan").value.trim() || "br-lan";
        fwState.config.custom_rules = fwState.config.custom_rules || [];
        fwState.config.custom_rules.push(
          {
            enabled: true, chain: "dnat", explicit_counter: true, comment: "DNAT web 8443->443",
            statements: [
              { op: "proto_port", proto: "tcp", dir: "dport", port: "8443" },
              { op: "counter", val: "" },
              { op: "dnat", target: "192.168.88.10:443" },
              { op: "comment", val: "DNAT web 8443->443" }
            ]
          },
          {
            enabled: true, chain: "forward", explicit_counter: true, comment: "Auto-allow all DNAT flows",
            statements: [
              { op: "ct_status", val: "dnat" },
              { op: "counter", val: "" },
              { op: "accept" },
              { op: "comment", val: "Auto-allow all DNAT flows" }
            ]
          },
          {
            enabled: true, chain: "postrouting", explicit_counter: true, comment: "Hairpin NAT loopback",
            statements: [
              { op: "iifname", val: lan },
              { op: "oifname", val: lan },
              { op: "ct_status", val: "dnat" },
              { op: "counter", val: "" },
              { op: "masquerade" },
              { op: "comment", val: "Hairpin NAT loopback" }
            ]
          }
        );
        selectedNftTableKey = "inet:appliance_fw"; selectedNftChain = "prerouting"; proViewKind = "chain";
      }
    },
    {
      id: "policy_mangle",
      title: "4. 策略路由分流打标表 (inet policy_mangle)",
      title_en: "4. Policy Routing Mark Table (inet policy_mangle)",
      desc: "新建独立表 inet policy_mangle（含 @route_clients 集合、prerouting mangle -150 恢复/保存 ct mark、output type route 重路由链），配合 ip rule fwmark 0x10 使用。",
      desc_en: "Creates table inet policy_mangle with @route_clients set, prerouting mangle (-150) ct/meta mark sync, and output route chain for ip rule fwmark 0x10.",
      apply: () => {
        fwState.config.custom_tables = fwState.config.custom_tables || [];
        if (fwState.config.custom_tables.some((t) => t.family === "inet" && t.name === "policy_mangle")) {
          showAlert("fwMsg", "warn", "Table inet policy_mangle already exists."); return;
        }
        fwState.config.custom_tables.push({
          family: "inet", name: "policy_mangle", comment: "Policy routing fwmark table (0x10)",
          sets: [{ name: "route_clients", type: "ipv4_addr", flags: ["interval"], elements: ["192.168.88.50/32"], comment: "Clients routed via fwmark 0x10" }],
          vmaps: [], flowtables: [],
          chains: [
            {
              name: "prerouting", is_base: true, type: "filter", hook: "prerouting", prio: -150, policy: "accept",
              rules: [
                {
                  enabled: true, explicit_counter: true, comment: "Restore conn mark",
                  statements: [
                    { op: "ct_mark", neg: true, val: "0" },
                    { op: "meta_mark_set", val: "ct mark" },
                    { op: "counter", val: "" },
                    { op: "comment", val: "Restore conn mark" }
                  ]
                },
                {
                  enabled: true, explicit_counter: true, comment: "Mark VIP clients 0x10",
                  statements: [
                    { op: "src", val: "@route_clients" },
                    { op: "ct_state", val: "new" },
                    { op: "meta_mark_set", val: "0x10" },
                    { op: "ct_mark_set", val: "meta mark" },
                    { op: "counter", val: "" },
                    { op: "comment", val: "Mark VIP clients 0x10" }
                  ]
                }
              ]
            },
            {
              name: "output", is_base: true, type: "route", hook: "output", prio: -150, policy: "accept",
              rules: [
                {
                  enabled: true, explicit_counter: true, comment: "Skip WireGuard outer",
                  statements: [
                    { op: "meta_mark", val: "0xca6c" },
                    { op: "counter", val: "" },
                    { op: "return" },
                    { op: "comment", val: "Skip WireGuard outer" }
                  ]
                }
              ]
            }
          ]
        });
        selectedNftTableKey = "inet:policy_mangle"; selectedNftChain = "prerouting"; proViewKind = "chain";
      }
    },
    {
      id: "flowtable_fastpath",
      title: "5. Flowtable 千兆快速转发加速",
      title_en: "5. Flowtable Gigabit Fastpath Offload",
      desc: "自动勾选本机物理网卡开启 flowtable fastpath，在 forward 链顶部卸载已建立 TCP/UDP 转发流，大幅降低 N3340 CPU 占用。",
      desc_en: "Auto-selects physical NICs to enable flowtable fastpath, offloading established TCP/UDP forwarded flows at the top of forward chain to reduce CPU load.",
      apply: async () => {
        if (!(netState.interfaces || []).length) { try { netState = await api("/api/network/state"); } catch (_) {} }
        const phys = (netState.interfaces || []).filter((i) => i.kind === "physical").map((i) => i.name);
        fwState.config.flowtable = { enabled: true, name: "fastpath", devices: phys };
        selectedNftTableKey = "inet:appliance_fw"; proViewKind = "flowtable";
      }
    }
  ];

  function renderFwRecipesGrid() {
    $("nftRecipesGrid").innerHTML = FW_RECIPES.map((rc) => `
      <div class="nft-recipe-card">
        <div>
          <strong style="font-size:13px;">${esc(L(rc.title, rc.title_en || rc.title))}</strong>
          <p class="muted" style="margin:6px 0 0;">${esc(L(rc.desc, rc.desc_en || rc.desc))}</p>
        </div>
        <button type="button" class="btn btn-primary btn-sm" onclick="window._applyFwRecipe('${escJsStr(rc.id)}')">${L("导入到草稿 (可再编辑)", "Import to Draft (Editable)")}</button>
      </div>`).join("");
  }
  $("btnOpenRecipesModal").addEventListener("click", () => {
    renderFwRecipesGrid();
    openModal("modalFwRecipes");
  });
  window._applyFwRecipe = async (id) => {
    const rc = FW_RECIPES.find((x) => x.id === id);
    if (!rc) return;
    await rc.apply();
    window._closeAllModals();
    fwMode = "pro";
    renderFwMode();
    showAlert("fwMsg", "warn", `Recipe '${rc.title}' imported into draft — inspect blocks or click 'Diff Preview & Apply'.`);
  };

  // --- Utility Modal 2: Bounded Live Packet Tracer (nftrace) ---
  $("btnOpenTraceModal").addEventListener("click", () => { hideAlert("trMsg"); openModal("modalFwTrace"); });
  $("btnRunNftrace").addEventListener("click", async () => {
    hideAlert("trMsg");
    const btn = $("btnRunNftrace");
    const dur = Number($("trDur").value) || 6;
    btn.disabled = true; btn.textContent = `${dur}s...`;
    $("trHopsBody").innerHTML = `<tr><td colspan="4" class="muted">Capturing live nftrace hops for ${dur}s — send test traffic matching your filter now...</td></tr>`;
    try {
      const r = await api("/api/firewall/trace", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          src_ip: $("trSrc").value.trim(), dst_ip: $("trDst").value.trim(),
          proto: $("trProto").value, dport: $("trDport").value.trim(), duration: dur
        })
      });
      tracedChainsSet = new Set(r.touched_chains || []);
      renderNftPipeline();
      showAlert("trMsg", "ok", `Captured ${(r.hops || []).length} hop(s) across ${tracedChainsSet.size} chain(s) for [${r.filter}]. Hit chains highlighted green on Pipeline.`);
      $("trHopsBody").innerHTML = (r.hops || []).map((h) => {
        const vCls = h.verdict.includes("accept") ? "ok" : (h.verdict.includes("drop") ? "err" : "");
        return `
          <tr>
            <td data-label="Trace ID" class="mono">${esc(h.trace_id)}</td>
            <td data-label="Chain">
              <button type="button" class="btn btn-secondary btn-sm mono" onclick="window._closeAllModals(); window._selectNftNode('${escJsStr(h.family + ":" + h.table)}','chain','${escJsStr(h.chain)}')">${esc(h.table)} :: ${esc(h.chain)}</button>
            </td>
            <td data-label="Detail" class="mono" style="font-size:12px;">${esc(h.detail)}</td>
            <td data-label="Verdict">${h.verdict ? `<span class="badge ${vCls}">${esc(h.verdict)}</span>` : '<span class="muted">eval</span>'}</td>
          </tr>`;
      }).join("") || '<tr><td colspan="4" class="muted">0 packets matched your filter during the capture window.</td></tr>';
    } catch (e) { showAlert("trMsg", "err", e.message); }
    finally { btn.disabled = false; btn.textContent = "Start"; }
  });

  // --- Built-in / System Table Deletion Warning & Recovery Modal ---
  let pendingDelBuiltinTbl = null;

  function renderDeleteBuiltinModalBody() {
    if (!pendingDelBuiltinTbl) return;
    const { family, name } = pendingDelBuiltinTbl;
    const tkey = `${family}:${name}`;
    const isCore = tkey === "inet:appliance_fw";
    const isProxy = tkey === "inet:appliance_proxy";

    let impacts = [];
    let fixes = [];
    if (isCore) {
      impacts = [
        L("SSH (22) / WebUI (8080) 的 RFC1918 私网限制与 WAN 管理口防护将移除。", "RFC1918-only restriction and WAN port blocking for SSH (22) / WebUI (8080) will be removed."),
        L("BIRD 2 eBGP (TCP/179) 与 WireGuard 自动联动规则（监听口、转发、NAT）将停止生效。", "BIRD 2 eBGP (TCP/179) and WireGuard auto-linked firewall/NAT rules will stop taking effect."),
        L("LAN → WAN 转发伪装、Flowtable 快速转发加速及原本写在 appliance_fw 内的规则/集合将被卸载（你的其他自定义表不受影响，仍会正常生效）。", "LAN→WAN masquerade, Flowtable offload, and custom rules inside appliance_fw will be unloaded (your other custom tables remain active).")
      ];
      fixes = [
        L("自行接管：在你的自定义表中放行管理端口（22/8080）与 BGP（179），并按需配置 NAT/转发。", "Self-manage: allow SSH/WebUI (22/8080) and BGP (179) in your own custom table and configure NAT/forwarding as needed."),
        L("一键恢复：随时点击左侧表树底部的「+ 恢复内置表 appliance_fw」（或在标准模式重新勾选启用）并应用即可恢复。", "One-click restore: click '+ Restore appliance_fw' at the bottom of the table tree anytime (or re-enable in Standard Mode) and apply."),
        L("紧急 SSH 恢复：如自建表误写导致网络异常，可在终端执行 nft flush ruleset 或 systemctl restart nftables。", "Emergency CLI recovery: run 'nft flush ruleset' or 'systemctl restart nftables' via SSH/console.")
      ];
    } else if (isProxy) {
      impacts = [
        L("正在运行的 sing-box / mirage-rs 将立即失去 TPROXY 流量劫持能力（进程仍在运行，但流量不再导向透明代理端口）。", "Running sing-box / mirage-rs will immediately stop intercepting TPROXY traffic."),
        L("配套的内核策略路由（如 fwmark 0x1 → table 200）可能仍留在系统中，请避免与自建表标记冲突。", "Companion kernel policy routes (e.g. fwmark 0x1 -> table 200) may remain active; avoid fwmark/table collisions."),
        L("下次重启 sing-box / mirage-rs 服务时，systemd 会自动重新创建该表。", "Restarting sing-box / mirage-rs via systemd will recreate this table automatically.")
      ];
      fixes = [
        L("恢复内置代理表：在「透明网关」页重启代理引擎，或终端执行 appliance-proxy-tproxy up。", "Restore built-in proxy table: restart the proxy engine in Transparent Gateway tab, or run 'appliance-proxy-tproxy up'."),
        L("改用自建表：先停止内置代理引擎，再在「策略路由」配置你的 fwmark 规则与 local 路由表。", "Switch to custom table: stop the built-in proxy engine first, then configure your own fwmark ip rule & local route table in Policy Routing.")
      ];
    } else {
      impacts = [
        L(`表 ${family} ${name} 由外部服务或手动命令创建，删除后依赖该表的过滤/NAT/代理功能将立即中断。`, `Table ${family} ${name} is managed externally; deleting it immediately stops any filtering/NAT/proxy rules it enforces.`)
      ];
      fixes = [
        L("恢复方法：重启创建该表的对应系统服务，或通过 nft -f 重新加载其配置文件。", "Recovery: restart the owning systemd service or reload its ruleset via 'nft -f'.")
      ];
    }

    $("fwDelTblBody").innerHTML = `
      <div class="alert show err" style="margin:0 0 10px;">
        <strong>${L("即将删除表：", "About to delete table:")} <span class="mono">${esc(family)} ${esc(name)}</span></strong>
      </div>
      <div class="sub-card" style="margin-bottom:10px;">
        <strong style="display:block; margin-bottom:6px; color:var(--err-text);">${L("可能引发的功能异常", "Potential Impact")}</strong>
        <ul style="margin:0; padding-left:18px; display:flex; flex-direction:column; gap:4px; font-size:12.5px;">
          ${impacts.map((x) => `<li>${esc(x)}</li>`).join("")}
        </ul>
      </div>
      <div class="sub-card" style="margin-bottom:0;">
        <strong style="display:block; margin-bottom:6px; color:var(--accent-text);">${L("删除后的修复与恢复方法", "Remediation & Recovery")}</strong>
        <ul style="margin:0; padding-left:18px; display:flex; flex-direction:column; gap:4px; font-size:12.5px;">
          ${fixes.map((x) => `<li>${esc(x)}</li>`).join("")}
        </ul>
      </div>`;

    $("btnConfirmDelTblDraft").classList.toggle("hidden", !isCore);
  }

  window._openDeleteBuiltinTableModal = (tkey, owner) => {
    const [family, name] = String(tkey || "").split(":");
    if (!family || !name) return;
    pendingDelBuiltinTbl = { family, name, owner };
    $("fwDelAckCheck").checked = false;
    $("btnConfirmDelTblDraft").disabled = true;
    $("btnConfirmDelTblNow").disabled = true;
    renderDeleteBuiltinModalBody();
    openModal("modalFwDeleteTable");
  };
  $("fwDelAckCheck").addEventListener("change", () => {
    const ok = $("fwDelAckCheck").checked;
    $("btnConfirmDelTblDraft").disabled = !ok;
    $("btnConfirmDelTblNow").disabled = !ok;
  });
  $("btnConfirmDelTblDraft").addEventListener("click", () => {
    if (!pendingDelBuiltinTbl || pendingDelBuiltinTbl.name !== "appliance_fw") return;
    fwState.config.enabled = false;
    if ($("fwEnabled")) $("fwEnabled").checked = false;
    const remain = getMergedProTables();
    selectedNftTableKey = remain[0] ? `${remain[0].family}:${remain[0].name}` : "";
    selectedNftChain = "";
    proViewKind = "chain";
    pendingDelBuiltinTbl = null;
    window._closeAllModals();
    renderFwMode();
    showAlert("fwMsg", "warn", L("已将内置表 appliance_fw 移出草稿（其他自定义表保留）— 点击「Diff 预览」或「应用规则」生效，随时可在左侧树底部一键恢复。", "Built-in table appliance_fw removed from draft (custom tables preserved) — click Diff Preview or Apply. You can restore it anytime from the tree footer."));
  });
  $("btnConfirmDelTblNow").addEventListener("click", async () => {
    if (!pendingDelBuiltinTbl) return;
    const { family, name } = pendingDelBuiltinTbl;
    $("btnConfirmDelTblNow").disabled = true;
    try {
      const r = await api("/api/firewall/table/delete-live", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ family, name })
      });
      pendingDelBuiltinTbl = null;
      window._closeAllModals();
      await loadFirewall();
      showAlert("fwMsg", "ok", r.message || L(`已从内核删除表 ${family} ${name}`, `Deleted table ${family} ${name} from kernel`));
    } catch (e) {
      showAlert("fwMsg", "err", e.message);
      $("btnConfirmDelTblNow").disabled = !$("fwDelAckCheck").checked;
    }
  });
  window._restoreCoreFwTable = () => {
    fwState.config.enabled = true;
    if ($("fwEnabled")) $("fwEnabled").checked = true;
    selectedNftTableKey = "inet:appliance_fw";
    selectedNftChain = "input";
    proViewKind = "chain";
    renderFwMode();
    showAlert("fwMsg", "warn", L("已在草稿中恢复内置表 inet appliance_fw — 点击「应用规则」重新加载到内核。", "Restored inet appliance_fw in draft — click Apply to reload into kernel."));
  };

  // --- Utility Modal 3: Editable Policy Routing Manager (ip rule & ip route tables) ---
  let prDraft = { rules: [], routes: [] };
  let prLiveState = null;
  let prModalTab = "edit";

  function switchPrModalTab(tab) {
    prModalTab = tab || "edit";
    document.querySelectorAll("#prModalTabs .nft-seg-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.prt === prModalTab);
    });
    $("prEditPane").classList.toggle("hidden", prModalTab !== "edit");
    $("fwRoutingContent").classList.toggle("hidden", prModalTab !== "live");
  }
  document.querySelectorAll("#prModalTabs .nft-seg-btn").forEach((b) => {
    b.addEventListener("click", () => switchPrModalTab(b.dataset.prt));
  });

  function renderPolicyRoutingEditor() {
    const ruleRows = (prDraft.rules || []).map((rl, idx) => `
      <tr style="${rl.enabled !== false ? "" : "opacity:0.55;"}">
        <td><input type="checkbox" ${rl.enabled !== false ? "checked" : ""} onchange="window._prToggleRule(${idx}, this.checked)"></td>
        <td class="mono">IPv${esc(rl.family || "4")}</td>
        <td class="mono">${esc(rl.priority)}</td>
        <td class="mono">${rl.fwmark ? `<span class="badge ok">${esc(rl.fwmark)}</span>` : "-"}</td>
        <td class="mono">${esc(rl.from || "all")}${rl.to ? ` → ${esc(rl.to)}` : ""}${rl.iif ? ` (iif ${esc(rl.iif)})` : ""}</td>
        <td class="mono"><strong>table ${esc(rl.table)}</strong></td>
        <td class="muted">${esc(rl.comment || "-")}</td>
        <td style="text-align:right;"><button type="button" class="nft-act-btn danger" onclick="window._prDelRule(${idx})">${L("删除", "Del")}</button></td>
      </tr>`).join("") || `<tr><td colspan="8" class="muted">${L("暂无自定义策略规则（例如 TPROXY：fwmark 0x64 → table 100）。", "No custom ip rules yet (e.g. TPROXY: fwmark 0x64 -> table 100).")}</td></tr>`;

    const routeRows = (prDraft.routes || []).map((rt, idx) => `
      <tr style="${rt.enabled !== false ? "" : "opacity:0.55;"}">
        <td><input type="checkbox" ${rt.enabled !== false ? "checked" : ""} onchange="window._prToggleRoute(${idx}, this.checked)"></td>
        <td class="mono">IPv${esc(rt.family || "4")}</td>
        <td class="mono"><strong>table ${esc(rt.table)}</strong></td>
        <td class="mono"><span class="badge">${esc(rt.route_type || "unicast")}</span></td>
        <td class="mono">${esc(rt.dst || "default")}</td>
        <td class="mono">${rt.via ? `via ${esc(rt.via)} ` : ""}${rt.dev ? `dev ${esc(rt.dev)}` : "-"}</td>
        <td class="muted">${esc(rt.comment || "-")}</td>
        <td style="text-align:right;"><button type="button" class="nft-act-btn danger" onclick="window._prDelRoute(${idx})">${L("删除", "Del")}</button></td>
      </tr>`).join("") || `<tr><td colspan="8" class="muted">${L("暂无自定义路由表条目（例如 TPROXY：table 100 · local 0.0.0.0/0 dev lo）。", "No custom policy routes yet (e.g. TPROXY: table 100 · local 0.0.0.0/0 dev lo).")}</td></tr>`;

    $("prEditPane").innerHTML = `
      <div class="sub-card" style="margin-bottom:12px;">
        <strong style="display:block; margin-bottom:8px;">1. ${L("策略分发规则 (ip rule)", "Policy Dispatch Rules (ip rule)")}</strong>
        <div class="table-wrap" style="margin-bottom:10px;">
          <table class="resp">
            <thead><tr>
              <th style="width:42px;">${L("启", "On")}</th><th>IP</th><th>Pref</th><th>fwmark</th>
              <th>${L("匹配条件 (from / to / iif)", "Match (from / to / iif)")}</th><th>Table</th><th>${L("备注", "Note")}</th><th></th>
            </tr></thead>
            <tbody>${ruleRows}</tbody>
          </table>
        </div>
        <div class="row" style="gap:6px; flex-wrap:wrap; align-items:flex-end;">
          <select id="prNewRuleFam" style="width:78px;"><option value="4">IPv4</option><option value="6">IPv6</option></select>
          <input type="number" id="prNewRulePrio" value="100" min="1" max="32765" placeholder="Pref" style="width:78px;" title="${L("优先级 1..32765", "Priority 1..32765")}">
          <input type="text" id="prNewRuleMark" placeholder="fwmark (0x64)" class="mono" style="width:120px;">
          <input type="text" id="prNewRuleFrom" placeholder="${L("源 CIDR (可选)", "from CIDR")}" class="mono" style="width:128px;">
          <input type="text" id="prNewRuleIif" placeholder="${L("入接口 iif", "iif (opt)")}" class="mono" style="width:94px;">
          <input type="number" id="prNewRuleTbl" value="100" min="1" max="252" placeholder="Table" style="width:78px;" title="${L("路由表号 1..252（200 为透明代理保留）", "Table ID 1..252 (200 reserved for TPROXY)")}">
          <input type="text" id="prNewRuleNote" placeholder="${L("备注 (可选)", "Comment")}" style="width:126px;">
          <button type="button" class="btn btn-secondary btn-sm" onclick="window._prAddRule()">${L("+ 添加规则", "+ Add Rule")}</button>
        </div>
      </div>

      <div class="sub-card" style="margin-bottom:0;">
        <strong style="display:block; margin-bottom:8px;">2. ${L("策略路由表条目 (ip route table)", "Policy Route Table Entries (ip route table)")}</strong>
        <div class="table-wrap" style="margin-bottom:10px;">
          <table class="resp">
            <thead><tr>
              <th style="width:42px;">${L("启", "On")}</th><th>IP</th><th>Table</th><th>${L("类型", "Type")}</th>
              <th>${L("目标网段", "Destination")}</th><th>${L("下一跳 / 网卡", "Via / Dev")}</th><th>${L("备注", "Note")}</th><th></th>
            </tr></thead>
            <tbody>${routeRows}</tbody>
          </table>
        </div>
        <div class="row" style="gap:6px; flex-wrap:wrap; align-items:flex-end;">
          <select id="prNewRtFam" style="width:78px;"><option value="4">IPv4</option><option value="6">IPv6</option></select>
          <input type="number" id="prNewRtTbl" value="100" min="1" max="252" placeholder="Table" style="width:78px;" title="${L("路由表号 1..252（200 为透明代理保留）", "Table ID 1..252 (200 reserved for TPROXY)")}">
          <select id="prNewRtType" style="width:124px;">
            <option value="local">local (TPROXY)</option>
            <option value="unicast">unicast</option>
            <option value="blackhole">blackhole</option>
            <option value="unreachable">unreachable</option>
          </select>
          <input type="text" id="prNewRtDst" value="0.0.0.0/0" placeholder="0.0.0.0/0 / ::/0" class="mono" style="width:120px;">
          <input type="text" id="prNewRtVia" placeholder="${L("网关 via (unicast)", "via GW (opt)")}" class="mono" style="width:126px;">
          <input type="text" id="prNewRtDev" value="lo" placeholder="${L("接口 dev (lo/wg0)", "dev (lo/wg0)")}" class="mono" style="width:106px;">
          <input type="text" id="prNewRtNote" placeholder="${L("备注 (可选)", "Comment")}" style="width:110px;">
          <button type="button" class="btn btn-secondary btn-sm" onclick="window._prAddRoute()">${L("+ 添加路由", "+ Add Route")}</button>
        </div>
      </div>`;
  }

  function renderPolicyRoutingLive() {
    if (!prLiveState) return;
    const r = prLiveState;
    const ruleRows = (r.rules || []).map((rl) => `
      <tr>
        <td class="mono">IPv${esc(rl.family || "4")}</td>
        <td class="mono">${esc(rl.priority)}</td>
        <td class="mono">${esc(rl.src || "all")}${rl.dst ? ` → ${esc(rl.dst)}` : ""}</td>
        <td class="mono">${rl.fwmark ? `<span class="badge ok">${esc(rl.fwmark)}</span>` : "-"}</td>
        <td class="mono">${esc(rl.iif || "*")}</td>
        <td class="mono"><strong>table ${esc(rl.table)}</strong></td>
      </tr>`).join("");
    const tblBlocks = Object.entries(r.policy_tables || {}).map(([tid, lines]) => `
      <div class="sub-card">
        <strong class="mono">${esc(tid)}</strong>
        <pre class="code">${esc(lines.join("\n") || "(empty)")}</pre>
      </div>`).join("") || `<div class="sub-card muted">${L("当前尚无非 main 策略路由表生效。", "No non-main policy routing tables active yet.")}</div>`;
    $("fwRoutingContent").innerHTML = `
      <div class="sub-card">
        <strong style="display:block; margin-bottom:8px;">${L("内核生效策略规则 (ip -4/-6 rule show)", "Active Kernel Policy Rules (ip -4/-6 rule show)")}</strong>
        <div class="table-wrap"><table class="resp">
          <thead><tr><th>IP</th><th>Pref</th><th>${L("源 / 目标", "From / To")}</th><th>fwmark</th><th>iif</th><th>Table</th></tr></thead>
          <tbody>${ruleRows}</tbody>
        </table></div>
      </div>
      ${tblBlocks}
      <div class="sub-card" style="margin-bottom:0;">
        <strong class="mono">${L("主路由表 main (前 30 条)", "Main Routing Table (top 30)")}</strong>
        <pre class="code">${esc((r.main_routes || []).join("\n"))}</pre>
      </div>`;
  }

  window._prAddRule = () => {
    hideAlert("prMsg");
    const fwmark = ($("prNewRuleMark").value || "").trim();
    const from = ($("prNewRuleFrom").value || "").trim();
    const iif = ($("prNewRuleIif").value || "").trim();
    if (!fwmark && !from && !iif) {
      return showAlert("prMsg", "err", L("请至少填写 fwmark、源 CIDR 或入接口 iif 之一。", "Specify at least one selector: fwmark, from CIDR, or iif."));
    }
    prDraft.rules.push({
      family: $("prNewRuleFam").value,
      priority: Number($("prNewRulePrio").value || 100),
      fwmark,
      from,
      to: "",
      iif,
      table: Number($("prNewRuleTbl").value || 100),
      enabled: true,
      comment: ($("prNewRuleNote").value || "").trim()
    });
    renderPolicyRoutingEditor();
    showAlert("prMsg", "warn", L("已添加到策略草稿 — 点击右上角「应用并保存策略路由」立即生效。", "Added to draft — click 'Apply Policy Routing' above to enforce."));
  };
  window._prDelRule = (idx) => {
    prDraft.rules.splice(idx, 1);
    renderPolicyRoutingEditor();
    showAlert("prMsg", "warn", L("已移除规则 — 点击「应用并保存策略路由」同步到内核。", "Removed rule — click 'Apply Policy Routing' to reconcile."));
  };
  window._prToggleRule = (idx, checked) => {
    if (prDraft.rules[idx]) prDraft.rules[idx].enabled = checked;
    renderPolicyRoutingEditor();
  };
  window._prAddRoute = () => {
    hideAlert("prMsg");
    const rtype = $("prNewRtType").value;
    const via = ($("prNewRtVia").value || "").trim();
    const dev = ($("prNewRtDev").value || "").trim();
    if (rtype === "unicast" && !via && !dev) {
      return showAlert("prMsg", "err", L("unicast 路由必须填写网关 via 或接口 dev。", "Unicast route requires gateway (via) and/or device (dev)."));
    }
    prDraft.routes.push({
      family: $("prNewRtFam").value,
      table: Number($("prNewRtTbl").value || 100),
      route_type: rtype,
      dst: ($("prNewRtDst").value || "").trim() || ($("prNewRtFam").value === "6" ? "::/0" : "0.0.0.0/0"),
      via,
      dev,
      enabled: true,
      comment: ($("prNewRtNote").value || "").trim()
    });
    renderPolicyRoutingEditor();
    showAlert("prMsg", "warn", L("已添加到路由草稿 — 点击右上角「应用并保存策略路由」立即生效。", "Added to draft — click 'Apply Policy Routing' above to enforce."));
  };
  window._prDelRoute = (idx) => {
    prDraft.routes.splice(idx, 1);
    renderPolicyRoutingEditor();
    showAlert("prMsg", "warn", L("已移除路由 — 点击「应用并保存策略路由」同步到内核。", "Removed route — click 'Apply Policy Routing' to reconcile."));
  };
  window._prToggleRoute = (idx, checked) => {
    if (prDraft.routes[idx]) prDraft.routes[idx].enabled = checked;
    renderPolicyRoutingEditor();
  };

  async function loadPolicyRoutingModal() {
    hideAlert("prMsg");
    $("fwRoutingContent").innerHTML = `<div class="muted">${L("正在读取内核策略路由...", "Loading ip rule & policy routing tables...")}</div>`;
    try {
      const r = await api("/api/firewall/routing");
      prLiveState = r;
      prDraft = JSON.parse(JSON.stringify(r.config || { rules: [], routes: [] }));
      renderPolicyRoutingEditor();
      renderPolicyRoutingLive();
      switchPrModalTab(prModalTab);
    } catch (e) {
      showAlert("prMsg", "err", e.message);
    }
  }
  $("btnApplyPolicyRouting").addEventListener("click", async () => {
    hideAlert("prMsg");
    const btn = $("btnApplyPolicyRouting");
    btn.disabled = true;
    try {
      const r = await api("/api/firewall/routing/apply", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(prDraft)
      });
      if (r.state) {
        prLiveState = r.state;
        prDraft = JSON.parse(JSON.stringify(r.state.config || prDraft));
        renderPolicyRoutingEditor();
        renderPolicyRoutingLive();
      }
      if (fwState.config) fwState.config.policy_routing = JSON.parse(JSON.stringify(prDraft));
      showAlert("prMsg", "ok", L(`策略路由已应用（${r.applied_rules} 条规则、${r.applied_routes} 条路由）并写入 firewall.json。`, r.message));
    } catch (e) {
      showAlert("prMsg", "err", e.message);
    } finally {
      btn.disabled = false;
    }
  });
  $("btnOpenRoutingModal").addEventListener("click", () => { prModalTab = "edit"; openModal("modalFwRouting"); loadPolicyRoutingModal(); });
  $("btnRefreshRouting").addEventListener("click", loadPolicyRoutingModal);

  // --- Standard Mode Renderer (Preserved Cleanly) ---
  function renderFirewallView() {
    document.querySelectorAll("#fwViewTabs .subtab").forEach((b) => {
      b.classList.toggle("active", b.dataset.fwv === activeFwView);
    });
    const isTable = activeFwView === "input" || activeFwView === "forward" || activeFwView === "dnat";
    $("fwRulesTableWrap").classList.toggle("hidden", !isTable);
    $("fwProxyView").classList.toggle("hidden", activeFwView !== "proxy");
    $("fwRawView").classList.toggle("hidden", activeFwView !== "raw");

    const cntMap = fwState.counters || {};
    if (isTable) {
      const rows = [];
      (fwState.builtin_rules || []).filter((r) => r.chain === activeFwView).forEach((r) => {
        rows.push(`
          <tr style="opacity:0.86;">
            <td data-label="Scope"><span class="badge ok">System</span></td>
            <td data-label="In/Out" class="mono">${esc(r.in_iface)}</td>
            <td data-label="Source" class="mono">${esc(r.src)}</td>
            <td data-label="Proto/Port" class="mono">${esc(r.proto)}${r.dport && r.dport !== "-" ? "/" + esc(r.dport) : ""}</td>
            <td data-label="Action"><span class="badge ${r.action === "accept" ? "ok" : "err"}">${esc(r.action)}</span></td>
            <td data-label="Hits">${fmtCounter(r.counter, cntMap)}</td>
            <td data-label="Comment">${esc(r.desc)}</td>
            <td data-label="Actions" class="muted">Protected</td>
          </tr>`);
      });
      (fwState.wg_linked_rules || []).filter((r) => r.chain === activeFwView).forEach((r) => {
        rows.push(`
          <tr style="opacity:0.88;">
            <td data-label="Scope"><span class="badge">WG:${esc(r.wg_iface)}</span></td>
            <td data-label="In/Out" colspan="4" class="mono">${esc(r.nft)}</td>
            <td data-label="Hits" class="muted">-</td>
            <td data-label="Comment">${esc(r.desc)}</td>
            <td data-label="Actions" class="muted">Auto</td>
          </tr>`);
      });
      ((fwState.config && fwState.config.custom_rules) || []).forEach((r, idx) => {
        if ((r.chain || "input") !== activeFwView) return;
        const en = r.enabled !== false;
        rows.push(`
          <tr>
            <td data-label="Enabled">
              <label class="check-row">
                <input type="checkbox" ${en ? "checked" : ""} onchange="window._toggleFwRule(${idx}, this.checked)">
                <span>${en ? "ON" : "OFF"}</span>
              </label>
            </td>
            <td data-label="Rule" colspan="3"><div class="sb-mini-strip">${renderMiniScratchBlocks(r)}</div></td>
            <td data-label="Action">${extractRuleCapBadge(r, "inet:appliance_fw")}</td>
            <td data-label="Hits">${en ? fmtCounter("rule_" + idx, cntMap) : '<span class="muted">off</span>'}</td>
            <td data-label="Comment">${esc(r.comment || "-")}</td>
            <td data-label="Actions" class="no-label">
              <div class="row">
                <button class="btn btn-secondary btn-sm" onclick="window._moveFwRule(${idx},-1)">↑</button>
                <button class="btn btn-secondary btn-sm" onclick="window._moveFwRule(${idx},1)">↓</button>
                <button class="btn btn-secondary btn-sm" onclick="window._editFwRule(${idx})">Edit</button>
                <button class="btn btn-secondary btn-sm" onclick="window._cloneFwRule(${idx})">Clone</button>
                <button class="btn btn-danger btn-sm" onclick="window._delFwRule(${idx})">Del</button>
              </div>
            </td>
          </tr>`);
      });
      $("fwRulesBody").innerHTML = rows.join("") || '<tr><td colspan="8" class="muted">No rules in this chain.</td></tr>';
    } else if (activeFwView === "proxy") {
      const pt = fwState.proxy_table || {};
      $("fwProxyStatusBadge").textContent = pt.active ? "ACTIVE (TPROXY 7893)" : "INACTIVE";
      $("fwProxyStatusBadge").className = "badge " + (pt.active ? "ok" : "warn");
      const tp = (pt.counters && pt.counters.tproxy_redirected) || { packets: 0, bytes: 0 };
      $("fwProxyHitsBadge").textContent = `tproxy_redirected: ${tp.packets} pkts / ${fmtSize(tp.bytes)}`;
      $("fwProxyPre").textContent = pt.ruleset || "";
    } else {
      $("fwRulesetPre").textContent = fwState.live_ruleset || fwState.rendered || "";
    }
  }
  document.querySelectorAll("#fwViewTabs .subtab").forEach((btn) => {
    btn.addEventListener("click", () => { activeFwView = btn.dataset.fwv; renderFirewallView(); });
  });

  // --- v2 True statements[] Scratch Block Builder (Negation != + Full Gateway Primitives + Raw Mode) ---
  const SB_ZONE = {
    iif: 1, oif: 1, iifname: 1, oifname: 1, src: 1, dst: 1, proto_port: 1, tcp_flags: 1, ct_state: 1, ct_status: 1,
    ct_mark: 1, ct_count: 1, meta_l4proto: 1, meta_mark: 1, meta_nfproto: 1, meta_pkttype: 1, fib_local: 1, skuid: 1, socket_transparent: 1, raw: 1,
    meter_add: 2, limit: 2,
    counter: 3, set_add: 3, meta_mark_set: 3, ct_mark_set: 3, tproxy: 3, mss_clamp: 3, dscp_set: 3, log: 3,
    accept: 4, drop: 4, reject: 4, return: 4, jump: 4, goto: 4, vmap: 4, dnat: 4, snat: 4, masquerade: 4, flow_offload: 4,
    comment: 5
  };
  const SB_NEGATABLE = new Set(["iif", "oif", "iifname", "oifname", "src", "dst", "proto_port", "meta_l4proto", "meta_nfproto", "meta_pkttype", "ct_state", "ct_status", "ct_mark", "meta_mark", "fib_local", "skuid"]);
  const SB_PALETTE_ROWS = [
    {
      label: "匹配", label_en: "Match",
      items: [
        { op: "iif", title: "iif (入站索引)", title_en: "iif (In Idx)", cls: "sb-cat-match" },
        { op: "oif", title: "oif (出站索引)", title_en: "oif (Out Idx)", cls: "sb-cat-match" },
        { op: "iifname", title: "iifname (入站名)", title_en: "iifname (In)", cls: "sb-cat-match" },
        { op: "oifname", title: "oifname (出站名)", title_en: "oifname (Out)", cls: "sb-cat-match" },
        { op: "src", title: "源 IP/@Set", title_en: "Src IP/@Set", cls: "sb-cat-match" },
        { op: "dst", title: "目标 IP/@Set", title_en: "Dst IP/@Set", cls: "sb-cat-match" },
        { op: "proto_port", title: "协议/端口", title_en: "Proto/Port", cls: "sb-cat-match" },
        { op: "tcp_flags", title: "TCP Flags", title_en: "TCP Flags", cls: "sb-cat-match" },
        { op: "meta_l4proto", title: "meta l4proto", title_en: "meta l4proto", cls: "sb-cat-match" },
        { op: "meta_mark", title: "meta mark", title_en: "meta mark", cls: "sb-cat-match" },
        { op: "meta_nfproto", title: "meta nfproto", title_en: "meta nfproto", cls: "sb-cat-match" },
        { op: "meta_pkttype", title: "meta pkttype", title_en: "meta pkttype", cls: "sb-cat-match" },
        { op: "skuid", title: "meta skuid", title_en: "meta skuid", cls: "sb-cat-match" },
        { op: "ct_state", title: "ct state", title_en: "ct state", cls: "sb-cat-match" },
        { op: "ct_status", title: "ct status dnat", title_en: "ct status dnat", cls: "sb-cat-match" },
        { op: "ct_mark", title: "ct mark", title_en: "ct mark", cls: "sb-cat-match" },
        { op: "ct_count", title: "并发 ct count", title_en: "ct count", cls: "sb-cat-match" },
        { op: "fib_local", title: "fib local", title_en: "fib local", cls: "sb-cat-match" },
        { op: "socket_transparent", title: "socket transp", title_en: "socket transp", cls: "sb-cat-match" },
        { op: "raw", title: "原生 raw", title_en: "raw expr", cls: "sb-cat-raw" }
      ]
    },
    {
      label: "限流", label_en: "Guard",
      items: [
        { op: "meter_add", title: "单IP限速 @meter", title_en: "Per-IP @meter", cls: "sb-cat-guard" },
        { op: "limit", title: "全局限速 limit", title_en: "Global limit", cls: "sb-cat-guard" }
      ]
    },
    {
      label: "动作", label_en: "Action",
      items: [
        { op: "counter", title: "counter 计数", title_en: "counter", cls: "sb-cat-effect" },
        { op: "set_add", title: "写入集合 @set", title_en: "add @set", cls: "sb-cat-effect" },
        { op: "meta_mark_set", title: "设置 meta mark", title_en: "set meta mark", cls: "sb-cat-effect" },
        { op: "ct_mark_set", title: "设置 ct mark", title_en: "set ct mark", cls: "sb-cat-effect" },
        { op: "tproxy", title: "TPROXY 透明代理", title_en: "TPROXY", cls: "sb-cat-effect" },
        { op: "mss_clamp", title: "MSS 钳制", title_en: "MSS clamp", cls: "sb-cat-effect" },
        { op: "dscp_set", title: "DSCP QoS", title_en: "DSCP QoS", cls: "sb-cat-effect" },
        { op: "log", title: "限频日志 log", title_en: "log", cls: "sb-cat-effect" },
        { op: "comment", title: "comment 备注", title_en: "comment", cls: "sb-cat-raw" }
      ]
    },
    {
      label: "裁决", label_en: "Cap",
      items: [
        { op: "accept", title: "accept", title_en: "accept", cls: "sb-cat-accept" },
        { op: "drop", title: "drop", title_en: "drop", cls: "sb-cat-drop" },
        { op: "reject", title: "reject", title_en: "reject", cls: "sb-cat-drop" },
        { op: "return", title: "return", title_en: "return", cls: "sb-cat-raw" },
        { op: "jump", title: "jump 子链", title_en: "jump chain", cls: "sb-cat-jump" },
        { op: "goto", title: "goto 子链", title_en: "goto chain", cls: "sb-cat-jump" },
        { op: "dnat", title: "DNAT", title_en: "DNAT", cls: "sb-cat-dnat" },
        { op: "snat", title: "SNAT", title_en: "SNAT", cls: "sb-cat-dnat" },
        { op: "masquerade", title: "masquerade", title_en: "masquerade", cls: "sb-cat-dnat" },
        { op: "flow_offload", title: "flow offload", title_en: "flow offload", cls: "sb-cat-jump" }
      ]
    }
  ];

  function sbCurrentTableKey() {
    return editingRuleCustomCtx ? editingRuleCustomCtx.tableKey : "inet:appliance_fw";
  }
  function sbAvailableSubchains() {
    const tkey = sbCurrentTableKey();
    if (tkey === "inet:appliance_fw") return ((fwState.config && fwState.config.subchains) || []).map((sc) => sc.name);
    const dt = findDraftCustomTable(tkey);
    return ((dt && dt.chains) || []).filter((c) => !c.is_base).map((c) => c.name);
  }
  function sbAvailableSets() {
    const cfgT = getScopedTableConfig(sbCurrentTableKey());
    return ((cfgT && cfgT.sets) || []).map((s) => s.name);
  }

  function sbDefaultStmt(op) {
    const subs = sbAvailableSubchains();
    const sets = sbAvailableSets();
    switch (op) {
      case "iif": return { op, neg: false, val: "lo" };
      case "oif": return { op, neg: false, val: "lo" };
      case "iifname": return { op, neg: false, val: "br-lan" };
      case "oifname": return { op, neg: false, val: "enp1s0" };
      case "src": return { op, neg: false, val: sets[0] ? "@" + sets[0] : "192.168.1.0/24" };
      case "dst": return { op, neg: false, val: "" };
      case "proto_port": return { op, neg: false, proto: "tcp", dir: "dport", port: "443" };
      case "tcp_flags": return { op, val: "syn / syn,rst" };
      case "ct_state": return { op, neg: false, val: "new" };
      case "ct_status": return { op, neg: false, val: "dnat" };
      case "ct_mark": return { op, neg: true, val: "0" };
      case "ct_count": return { op, val: 30 };
      case "meta_l4proto": return { op, neg: false, val: "{ tcp, udp }" };
      case "meta_mark": return { op, neg: false, val: "0xca6c" };
      case "meta_nfproto": return { op, neg: false, val: "ipv4" };
      case "meta_pkttype": return { op, neg: false, val: "unicast" };
      case "fib_local": return { op, neg: false, val: "local" };
      case "skuid": return { op, neg: false, val: "proxy" };
      case "socket_transparent": return { op };
      case "raw": return { op, val: "" };
      case "meter_add": return { op, set: sets.find((s) => s.includes("meter")) || sets[0] || "ssh_meter", timeout: "1m", mode: "over", rate: "5/minute", burst: 3 };
      case "limit": return { op, mode: "over", rate: "10/second" };
      case "counter": return { op, val: "" };
      case "comment": return { op, val: "" };
      case "set_add": return { op, set: sets[0] || "direct_addr", key: "ip daddr", timeout: "" };
      case "meta_mark_set": return { op, val: "0x00000064" };
      case "ct_mark_set": return { op, val: "meta mark" };
      case "mss_clamp": return { op };
      case "dscp_set": return { op, val: "ef" };
      case "log": return { op, prefix: "FW-HIT" };
      case "jump":
      case "goto": return { op, target: subs[0] || "" };
      case "dnat": return { op, target: "192.168.88.10:443" };
      case "snat": return { op, target: "192.168.88.1" };
      case "tproxy": return { op, family: "", addr: "", port: 12345 };
      case "flow_offload": return { op, target: "fastpath" };
      default: return { op };
    }
  }

  function legacyRuleToStmts(r) {
    if (!r) return [{ op: "proto_port", neg: false, proto: "tcp", dir: "dport", port: "443" }, { op: "accept" }];
    if (Array.isArray(r.statements) && r.statements.length) return JSON.parse(JSON.stringify(r.statements));
    const out = [];
    if (r.in_iface) out.push({ op: "iifname", neg: false, val: r.in_iface });
    if (r.out_iface) out.push({ op: "oifname", neg: false, val: r.out_iface });
    if (r.ct_state) out.push({ op: "ct_state", neg: false, val: r.ct_state });
    if (r.meta_mark) out.push({ op: "meta_mark", neg: false, val: r.meta_mark });
    if (r.src) out.push({ op: "src", neg: false, val: r.src });
    if (r.dst) out.push({ op: "dst", neg: false, val: r.dst });
    if (r.proto && (r.proto !== "any" || r.dport)) out.push({ op: "proto_port", neg: false, proto: r.proto, dir: "dport", port: r.dport || "" });
    if (r.raw_expr) out.push({ op: "raw", val: r.raw_expr });
    if (r.rate_limit) out.push({ op: "limit", mode: r.rate_mode || "under", rate: r.rate_limit });
    if (r.log_prefix) out.push({ op: "log", prefix: r.log_prefix });
    if (r.set_mark) out.push({ op: "meta_mark_set", val: r.set_mark });
    if (r.action === "add_to_set") {
      out.push({ op: "set_add", set: r.target_set || "banned_ips", timeout: r.set_timeout || "10m" });
      if (r.post_verdict && r.post_verdict !== "continue") out.push({ op: r.post_verdict });
    } else if (r.chain === "dnat") {
      out.push({ op: "dnat", target: r.dnat_target || "" });
    } else if (r.action === "jump") {
      out.push({ op: "jump", target: r.jump_target || "" });
    } else if (r.action && r.action !== "mark") {
      out.push({ op: r.action });
    }
    return out;
  }

  function formatIfaceMatchPreview(val, field, neg) {
    const raw = String(val || "").trim();
    if (!raw) return "";
    const neq = neg ? "!= " : "";
    if (raw.startsWith("@")) return `${field} ${neq}${raw}`;
    if ((raw.startsWith("{") && raw.endsWith("}")) || raw.includes(",")) {
      const inner = (raw.startsWith("{") && raw.endsWith("}")) ? raw.slice(1, -1) : raw;
      const items = inner.split(",").map((x) => x.trim().replace(/^"|"$/g, "")).filter(Boolean).map((x) => `"${x}"`);
      return items.length ? `${field} ${neq}{ ${items.join(", ")} }` : "";
    }
    return `${field} ${neq}"${raw.replace(/^"|"$/g, "")}"`;
  }

  function formatL4ProtoPreview(val, neg) {
    const raw = String(val || "").trim().toLowerCase();
    if (!raw) return "";
    const neq = neg ? "!= " : "";
    if (raw.startsWith("@")) return `meta l4proto ${neq}${raw}`;
    if ((raw.startsWith("{") && raw.endsWith("}")) || raw.includes(",")) {
      const inner = (raw.startsWith("{") && raw.endsWith("}")) ? raw.slice(1, -1) : raw;
      const items = inner.split(",").map((x) => x.trim()).filter(Boolean);
      return items.length ? `meta l4proto ${neq}{ ${items.join(", ")} }` : "";
    }
    return `meta l4proto ${neq}${raw}`;
  }

  function compileStmtsPreview(stmts, comment, opts) {
    const pre = [];
    const cap = [];
    const capOps = new Set(["accept", "drop", "reject", "return", "jump", "goto", "vmap", "dnat", "snat", "masquerade", "flow_offload"]);
    let hasExplicitCounter = false;
    let stmtComment = "";
    (stmts || []).forEach((s) => {
      const neq = s.neg ? "!= " : "";
      switch (s.op) {
        case "iif": { const c = formatIfaceMatchPreview(s.val, "iif", s.neg); if (c) pre.push(c); break; }
        case "oif": { const c = formatIfaceMatchPreview(s.val, "oif", s.neg); if (c) pre.push(c); break; }
        case "iifname": { const c = formatIfaceMatchPreview(s.val, "iifname", s.neg); if (c) pre.push(c); break; }
        case "oifname": { const c = formatIfaceMatchPreview(s.val, "oifname", s.neg); if (c) pre.push(c); break; }
        case "src": if (s.val) pre.push(`ip saddr ${neq}${s.val}`); break;
        case "dst": if (s.val) pre.push(`ip daddr ${neq}${s.val}`); break;
        case "proto_port":
          if (s.proto === "tcp_udp") pre.push(`meta l4proto ${neq}{ tcp, udp }`);
          else if (s.proto === "icmp") pre.push(`ip protocol ${neq}icmp`);
          else if (s.proto === "l4proto") { if (s.port) pre.push(`meta l4proto ${neq}${s.port}`); }
          else if (s.port) pre.push(`${s.proto} ${s.dir || "dport"} ${neq}${s.port}`);
          else pre.push(`meta l4proto ${neq}${s.proto}`);
          break;
        case "tcp_flags": pre.push(`tcp flags ${s.val || "syn / syn,rst"}`); break;
        case "ct_state": pre.push(`ct state ${neq}${s.val}`); break;
        case "ct_status": pre.push(`ct status ${neq}${s.val || "dnat"}`); break;
        case "ct_mark": pre.push(`ct mark ${neq}${s.val}`); break;
        case "ct_count": pre.push(`ct count over ${s.val}`); break;
        case "meta_l4proto": { const c = formatL4ProtoPreview(s.val, s.neg); if (c) pre.push(c); break; }
        case "meta_mark": pre.push(`meta mark ${neq}${s.val}`); break;
        case "meta_nfproto": pre.push(`meta nfproto ${neq}${s.val || "ipv4"}`); break;
        case "meta_pkttype": pre.push(`meta pkttype ${neq}${s.val || "unicast"}`); break;
        case "fib_local": pre.push(`fib daddr type ${neq}${s.val || "local"}`); break;
        case "skuid": pre.push(`meta skuid ${neq}"${s.val}"`); break;
        case "socket_transparent": pre.push("socket transparent 1"); break;
        case "raw": if (s.val) pre.push(s.val); break;
        case "limit": if (s.rate) pre.push(`limit rate ${s.mode === "over" ? "over " : ""}${s.rate}`); break;
        case "meter_add": pre.push(`add @${s.set} { ip saddr${s.timeout ? " timeout " + s.timeout : ""} limit rate ${s.mode === "over" ? "over " : ""}${s.rate}${Number(s.burst) > 0 ? " burst " + s.burst + " packets" : ""} }`); break;
        case "counter": {
          hasExplicitCounter = true;
          const cn = String(s.val || "").trim();
          pre.push(cn ? `counter name ${cn}` : "counter");
          break;
        }
        case "comment": {
          const cm = String(s.val || "").trim();
          if (cm) stmtComment = cm;
          break;
        }
        case "set_add": pre.push(`add @${s.set} { ${s.key || "ip saddr"}${s.timeout ? " timeout " + s.timeout : ""} }`); break;
        case "meta_mark_set": pre.push(`meta mark set ${s.val}`); break;
        case "ct_mark_set": pre.push(`ct mark set ${s.val}`); break;
        case "tproxy": {
          const addr = (s.addr || "").trim();
          let fam = (s.family || "").trim();
          let tgt = `:${s.port || 12345}`;
          if (addr) {
            if (addr.includes(":")) { if (!fam) fam = "ip6"; tgt = `[${addr.replace(/^\[|\]$/g, "")}]:${s.port || 12345}`; }
            else { if (!fam) fam = "ip"; tgt = `${addr}:${s.port || 12345}`; }
          }
          pre.push(`tproxy${fam ? " " + fam : ""} to ${tgt}`);
          if (s.mark) pre.push(`meta mark set ${s.mark}`);
          break;
        }
        case "mss_clamp": pre.push("tcp option maxseg size set rt mtu"); break;
        case "dscp_set": pre.push(`ip dscp set ${s.val}`); break;
        case "log": if (s.prefix) pre.push(`limit rate 5/second log prefix "${s.prefix} "`); break;
        default:
          if (capOps.has(s.op)) {
            if (["accept", "drop", "reject", "return", "masquerade"].includes(s.op)) cap.push(s.op);
            else if (s.op === "jump" || s.op === "goto") cap.push(`${s.op} ${s.target || "<chain>"}`);
            else if (s.op === "dnat") cap.push((s.target || "").startsWith("@") ? `dnat ip addr . port to tcp dport map ${s.target}` : `dnat ip to ${s.target}`);
            else if (s.op === "snat") cap.push(`snat ip to ${s.target}`);
            else if (s.op === "flow_offload") cap.push(`flow offload @${s.target || "fastpath"}`);
          }
      }
    });
    const autoCounter = !(opts && opts.explicitCounter) && !hasExplicitCounter;
    const out = autoCounter ? [...pre, "counter", ...cap] : [...pre, ...cap];
    const finalComment = stmtComment || String(comment || "").trim();
    if (finalComment) out.push(`comment "${finalComment.replace(/["\\\r\n]/g, "")}"`);
    return out.join(" ") || "(empty rule — add blocks above)";
  }

  function buildClientNftRulePreview(r) {
    if (r.raw_line) return r.raw_line;
    return compileStmtsPreview(legacyRuleToStmts(r), r.comment, { explicitCounter: !!r.explicit_counter });
  }

  function extractRuleCapBadge(r, tkey) {
    if (r.raw_line) return '<span class="sb-mini">raw</span>';
    const stmts = legacyRuleToStmts(r);
    const cap = [...stmts].reverse().find((s) => (SB_ZONE[s.op] || 1) === 4);
    if (!cap) return '<span class="sb-mini">continue</span>';
    if (cap.op === "jump" || cap.op === "goto") {
      return `<button type="button" class="sb-mini verdict-jump" style="cursor:pointer;" onclick="window._selectNftNode('${escJsStr(tkey)}','chain','${escJsStr(cap.target)}')">↪ ${esc(cap.op)} ${esc(cap.target)}</button>`;
    }
    if (cap.op === "dnat") return `<span class="sb-mini verdict-jump">DNAT → ${esc(cap.target)}</span>`;
    if (cap.op === "snat") return `<span class="sb-mini verdict-jump">SNAT → ${esc(cap.target)}</span>`;
    const cls = cap.op === "accept" ? "verdict-ok" : ((cap.op === "drop" || cap.op === "reject") ? "verdict-err" : "verdict-jump");
    return `<span class="sb-mini ${cls}">${esc(cap.op)}</span>`;
  }

  function renderMiniScratchBlocks(r) {
    if (r.raw_line) return `<span class="sb-mini match">${esc(r.raw_line)}</span>`;
    const allStmts = legacyRuleToStmts(r);
    const stmts = allStmts.filter((s) => (SB_ZONE[s.op] || 1) < 4);
    if (!r.explicit_counter && !stmts.some((s) => s.op === "counter")) {
      stmts.push({ op: "counter", val: "" });
    }
    const chips = stmts.map((s) => {
      const z = SB_ZONE[s.op] || 1;
      const cls = z === 1 ? "match" : (z === 2 ? "guard" : "effect");
      const neq = s.neg ? "≠" : ":";
      let txt = s.op;
      if (s.op === "iif") txt = `iif${neq}${s.val}`;
      else if (s.op === "oif") txt = `oif${neq}${s.val}`;
      else if (s.op === "iifname") txt = `iifname${neq}${s.val}`;
      else if (s.op === "oifname") txt = `oifname${neq}${s.val}`;
      else if (s.op === "src") txt = `src${neq}${s.val}`;
      else if (s.op === "dst") txt = `dst${neq}${s.val}`;
      else if (s.op === "proto_port") txt = s.proto === "l4proto" ? `l4proto${neq}${s.port}` : `${s.neg ? "!" : ""}${s.proto}${s.port ? "/" + s.port : ""}`;
      else if (s.op === "tcp_flags") txt = `flags:${s.val}`;
      else if (s.op === "ct_state") txt = `ct${neq}${s.val}`;
      else if (s.op === "ct_status") txt = `ct${neq}${s.val}`;
      else if (s.op === "ct_mark") txt = `ct.mark${neq}${s.val}`;
      else if (s.op === "ct_count") txt = `conn>${s.val}`;
      else if (s.op === "meta_l4proto") txt = `l4proto${neq}${s.val}`;
      else if (s.op === "meta_mark") txt = `mark${neq}${s.val}`;
      else if (s.op === "meta_nfproto") txt = `nfproto${neq}${s.val}`;
      else if (s.op === "meta_pkttype") txt = `pkttype${neq}${s.val}`;
      else if (s.op === "fib_local") txt = `fib${neq}${s.val}`;
      else if (s.op === "skuid") txt = `uid${neq}${s.val}`;
      else if (s.op === "socket_transparent") txt = "socket:transp";
      else if (s.op === "meter_add") txt = `meter:@${s.set} >${s.rate}`;
      else if (s.op === "limit") txt = `rate ${s.mode === "over" ? ">" : "≤"}${s.rate}`;
      else if (s.op === "counter") txt = s.val ? `counter:${s.val}` : "counter";
      else if (s.op === "set_add") txt = `+@${s.set}{${s.key || "ip saddr"}${s.timeout ? " " + s.timeout : ""}}`;
      else if (s.op === "meta_mark_set") txt = `mark=${s.val}`;
      else if (s.op === "ct_mark_set") txt = `ct.mark=${s.val}`;
      else if (s.op === "tproxy") txt = `tproxy${s.family ? " " + s.family : ""} ${s.addr || ""}:${s.port || 12345}`;
      else if (s.op === "mss_clamp") txt = "MSS=rt.mtu";
      else if (s.op === "dscp_set") txt = `DSCP=${s.val}`;
      else if (s.op === "log") txt = `log:${s.prefix}`;
      else if (s.op === "raw") txt = s.val;
      return `<span class="sb-mini ${cls}">${esc(txt)}</span>`;
    });
    if (!chips.length) chips.push('<span class="sb-mini match">any</span>');
    return chips.join('<span class="sb-conn">▸</span>');
  }

  function sbCssForOp(op) {
    if (op === "raw" || op === "return" || op === "comment") return "sb-cat-raw";
    if (op === "meter_add" || op === "limit") return "sb-cat-guard";
    if ((SB_ZONE[op] || 1) === 3) return "sb-cat-effect";
    if (op === "accept") return "sb-cat-accept";
    if (op === "drop" || op === "reject") return "sb-cat-drop";
    if (["jump", "goto", "tproxy", "flow_offload", "vmap"].includes(op)) return "sb-cat-jump";
    if (["dnat", "snat", "masquerade"].includes(op)) return "sb-cat-dnat";
    return "sb-cat-match";
  }

  function sbStmtInnerHtml(s, idx) {
    const subs = sbAvailableSubchains();
    const sets = sbAvailableSets();
    const negBtn = SB_NEGATABLE.has(s.op)
      ? `<button type="button" class="sb-neg-btn ${s.neg ? "is-neg" : ""}" onclick="window._sbToggleNeg(${idx})" title="Toggle = / !=">${s.neg ? "!=" : "="}</button>`
      : "";
    switch (s.op) {
      case "iif": return `<span>iif</span>${negBtn}<input type="text" list="fwIfaceDatalist" data-sbi="${idx}" data-sbk="val" value="${esc(s.val)}" placeholder="lo / br-lan / {lo,br-lan}" style="max-width:145px;">`;
      case "oif": return `<span>oif</span>${negBtn}<input type="text" list="fwIfaceDatalist" data-sbi="${idx}" data-sbk="val" value="${esc(s.val)}" placeholder="lo / enp1s0 / {lo,br-lan}" style="max-width:145px;">`;
      case "iifname": return `<span>iifname</span>${negBtn}<input type="text" list="fwIfaceDatalist" data-sbi="${idx}" data-sbk="val" value="${esc(s.val)}" placeholder="br-lan / wg* / @set / {eth0,wg0}" style="max-width:155px;">`;
      case "oifname": return `<span>oifname</span>${negBtn}<input type="text" list="fwIfaceDatalist" data-sbi="${idx}" data-sbk="val" value="${esc(s.val)}" placeholder="enp1s0 / wg* / @set / {lo,br0}" style="max-width:155px;">`;
      case "src": return `<span>${L("源IP", "Src IP")}</span>${negBtn}<input type="text" list="fwSetDatalist" data-sbi="${idx}" data-sbk="val" value="${esc(s.val)}" placeholder="CIDR / @set">`;
      case "dst": return `<span>${L("目标IP", "Dst IP")}</span>${negBtn}<input type="text" list="fwSetDatalist" data-sbi="${idx}" data-sbk="val" value="${esc(s.val)}" placeholder="CIDR / @set">`;
      case "proto_port":
        return `<select data-sbi="${idx}" data-sbk="proto">
            <option value="tcp" ${s.proto === "tcp" ? "selected" : ""}>TCP</option>
            <option value="udp" ${s.proto === "udp" ? "selected" : ""}>UDP</option>
            <option value="tcp_udp" ${s.proto === "tcp_udp" ? "selected" : ""}>TCP+UDP</option>
            <option value="icmp" ${s.proto === "icmp" ? "selected" : ""}>ICMP</option>
            <option value="l4proto" ${s.proto === "l4proto" ? "selected" : ""}>${L("l4proto (号/名)", "l4proto (num/name)")}</option>
          </select>
          ${(s.proto === "tcp" || s.proto === "udp")
            ? `<select data-sbi="${idx}" data-sbk="dir" style="max-width:74px;"><option value="dport" ${s.dir !== "sport" ? "selected" : ""}>dport</option><option value="sport" ${s.dir === "sport" ? "selected" : ""}>sport</option></select>${negBtn}<input type="text" list="fwSetDatalist" data-sbi="${idx}" data-sbk="port" value="${esc(s.port)}" placeholder="443 / {22,80}" style="max-width:110px;">`
            : (s.proto === "l4proto"
              ? `${negBtn}<input type="text" data-sbi="${idx}" data-sbk="port" value="${esc(s.port)}" placeholder="53 / gre" style="max-width:95px;">`
              : negBtn)}`;
      case "tcp_flags": return `<span>TCP Flags</span><input type="text" data-sbi="${idx}" data-sbk="val" value="${esc(s.val)}" style="max-width:120px;">`;
      case "ct_state": return `<span>ct state</span>${negBtn}<select data-sbi="${idx}" data-sbk="val"><option value="new" ${s.val === "new" ? "selected" : ""}>new</option><option value="established,related" ${s.val === "established,related" ? "selected" : ""}>established,related</option><option value="invalid" ${s.val === "invalid" ? "selected" : ""}>invalid</option></select>`;
      case "ct_status": return `<span>ct status</span>${negBtn}<select data-sbi="${idx}" data-sbk="val"><option value="dnat" ${s.val === "dnat" ? "selected" : ""}>dnat</option><option value="snat" ${s.val === "snat" ? "selected" : ""}>snat</option></select>`;
      case "ct_mark": return `<span>ct mark</span>${negBtn}<input type="text" data-sbi="${idx}" data-sbk="val" value="${esc(s.val)}" placeholder="0 / 0x10" style="max-width:85px;">`;
      case "ct_count": return `<span>${L("并发 >", "ct count >")}</span><input type="number" data-sbi="${idx}" data-sbk="val" value="${esc(s.val)}" style="max-width:70px;">`;
      case "meta_l4proto": return `<span>meta l4proto</span>${negBtn}<input type="text" list="fwL4ProtoDatalist" data-sbi="${idx}" data-sbk="val" value="${esc(s.val)}" placeholder="{ tcp, udp } / 53 / gre" style="max-width:135px;">`;
      case "meta_mark": return `<span>meta mark</span>${negBtn}<input type="text" data-sbi="${idx}" data-sbk="val" value="${esc(s.val)}" placeholder="0xca6c" style="max-width:85px;">`;
      case "meta_nfproto": return `<span>meta nfproto</span>${negBtn}<select data-sbi="${idx}" data-sbk="val"><option value="ipv4" ${s.val !== "ipv6" ? "selected" : ""}>ipv4</option><option value="ipv6" ${s.val === "ipv6" ? "selected" : ""}>ipv6</option></select>`;
      case "meta_pkttype": return `<span>meta pkttype</span>${negBtn}<select data-sbi="${idx}" data-sbk="val"><option value="unicast" ${s.val === "unicast" ? "selected" : ""}>unicast</option><option value="broadcast" ${s.val === "broadcast" ? "selected" : ""}>broadcast</option><option value="multicast" ${s.val === "multicast" ? "selected" : ""}>multicast</option><option value="host" ${s.val === "host" ? "selected" : ""}>host</option><option value="other" ${s.val === "other" ? "selected" : ""}>other</option></select>`;
      case "fib_local": return `<span>fib type</span>${negBtn}<select data-sbi="${idx}" data-sbk="val"><option value="local" ${s.val === "local" ? "selected" : ""}>local</option><option value="unicast" ${s.val === "unicast" ? "selected" : ""}>unicast</option></select>`;
      case "skuid": return `<span>meta skuid</span>${negBtn}<input type="text" data-sbi="${idx}" data-sbk="val" value="${esc(s.val)}" placeholder="proxy" style="max-width:85px;">`;
      case "socket_transparent": return "<span>socket transparent 1</span>";
      case "raw": return `<span>raw</span><input type="text" data-sbi="${idx}" data-sbk="val" value="${esc(s.val)}" placeholder="native nft expr" style="max-width:190px;">`;
      case "meter_add":
        return `<span>${L("单IP限速 @", "meter @")}</span><input type="text" list="fwSetDatalist" data-sbi="${idx}" data-sbk="set" value="${esc(s.set)}" style="max-width:95px;">
          <input type="text" data-sbi="${idx}" data-sbk="rate" value="${esc(s.rate)}" placeholder="5/minute" style="max-width:90px;">
          <input type="text" data-sbi="${idx}" data-sbk="timeout" value="${esc(s.timeout)}" placeholder="1m" style="max-width:54px;">`;
      case "limit":
        return `<select data-sbi="${idx}" data-sbk="mode"><option value="over" ${s.mode === "over" ? "selected" : ""}>${L("速率>", "rate >")}</option><option value="under" ${s.mode !== "over" ? "selected" : ""}>${L("速率≤", "rate ≤")}</option></select><input type="text" data-sbi="${idx}" data-sbk="rate" value="${esc(s.rate)}" style="max-width:95px;">`;
      case "counter": {
        const hasGuard = (sbStmts || []).some((x) => x && (x.op === "limit" || x.op === "meter_add"));
        const inGuard = s.slot === "guard";
        const moveBtn = (hasGuard || inGuard)
          ? `<button type="button" class="sb-slot-move-btn" onclick="window._sbToggleCounterSlot(${idx})" title="${inGuard ? L("移回动作槽", "Move to Action slot") : L("移至限流门控槽（用于限流前/后计数）", "Move to Guard slot (count pre/post limit)")}">${inGuard ? L("↓动作", "↓Action") : L("↑限流", "↑Guard")}</button>`
          : "";
        return `<span>counter</span><input type="text" data-sbi="${idx}" data-sbk="val" value="${esc(s.val || "")}" placeholder="${L("匿名(留空) / 名称", "anon / name")}" style="max-width:110px;">${moveBtn}`;
      }
      case "comment":
        return `<span>comment</span><input type="text" data-sbi="${idx}" data-sbk="val" value="${esc(s.val || "")}" placeholder="${L("规则备注信息", "Rule comment")}" style="max-width:170px;">`;
      case "set_add":
        return `<span>+@</span><input type="text" list="fwSetDatalist" data-sbi="${idx}" data-sbk="set" value="${esc(s.set)}" placeholder="direct_addr" style="max-width:95px;">
          <select data-sbi="${idx}" data-sbk="key" style="max-width:92px;">
            <option value="ip saddr" ${(!s.key || s.key === "ip saddr") ? "selected" : ""}>ip saddr</option>
            <option value="ip daddr" ${s.key === "ip daddr" ? "selected" : ""}>ip daddr</option>
            <option value="ip6 saddr" ${s.key === "ip6 saddr" ? "selected" : ""}>ip6 saddr</option>
            <option value="ip6 daddr" ${s.key === "ip6 daddr" ? "selected" : ""}>ip6 daddr</option>
          </select>
          <input type="text" data-sbi="${idx}" data-sbk="timeout" value="${esc(s.timeout || "")}" placeholder="${L("永久/10m", "perm/10m")}" style="max-width:66px;">`;
      case "meta_mark_set": return `<span>meta mark =</span><input type="text" data-sbi="${idx}" data-sbk="val" value="${esc(s.val)}" placeholder="0x64 / ct mark" style="max-width:105px;">`;
      case "ct_mark_set": return `<span>ct mark =</span><input type="text" data-sbi="${idx}" data-sbk="val" value="${esc(s.val)}" placeholder="meta mark / 0x10" style="max-width:110px;">`;
      case "tproxy":
        return `<span>TPROXY</span>
          <select data-sbi="${idx}" data-sbk="family" style="max-width:68px;">
            <option value="" ${!s.family ? "selected" : ""}>${L("自动", "auto")}</option>
            <option value="ip" ${s.family === "ip" ? "selected" : ""}>ip</option>
            <option value="ip6" ${s.family === "ip6" ? "selected" : ""}>ip6</option>
          </select>
          <input type="text" data-sbi="${idx}" data-sbk="addr" value="${esc(s.addr || "")}" placeholder="${L("留空=:port", "blank=:port")}" style="max-width:96px;">
          <span>:</span><input type="number" data-sbi="${idx}" data-sbk="port" value="${esc(s.port || 12345)}" style="max-width:74px;">`;
      case "mss_clamp": return "<span>MSS = rt mtu</span>";
      case "dscp_set": return `<span>DSCP =</span><select data-sbi="${idx}" data-sbk="val"><option value="ef" ${s.val === "ef" ? "selected" : ""}>${L("ef (低延迟)", "ef (low-lat)")}</option><option value="cs6" ${s.val === "cs6" ? "selected" : ""}>cs6</option><option value="af41" ${s.val === "af41" ? "selected" : ""}>af41</option></select>`;
      case "log": return `<span>log</span><input type="text" data-sbi="${idx}" data-sbk="prefix" value="${esc(s.prefix)}" placeholder="FW-LOG" style="max-width:100px;">`;
      case "jump":
      case "goto":
        return `<span>${s.op}</span><select data-sbi="${idx}" data-sbk="target">${subs.length ? subs.map((c) => `<option value="${esc(c)}" ${s.target === c ? "selected" : ""}>${esc(c)}</option>`).join("") : `<option value="">${L("(先建子链)", "(create subchain)")}</option>`}</select>`;
      case "dnat": return `<span>DNAT →</span><input type="text" data-sbi="${idx}" data-sbk="target" value="${esc(s.target)}" placeholder="192.168.88.10:443" style="max-width:150px;">`;
      case "snat": return `<span>SNAT →</span><input type="text" data-sbi="${idx}" data-sbk="target" value="${esc(s.target)}" placeholder="IP" style="max-width:120px;">`;
      case "flow_offload": return `<span>flow offload @</span><input type="text" data-sbi="${idx}" data-sbk="target" value="${esc(s.target || "fastpath")}" style="max-width:95px;">`;
      case "accept": return "<span>✓ accept</span>";
      case "drop": return "<span>✕ drop</span>";
      case "reject": return "<span>⊘ reject</span>";
      case "return": return "<span>↩ return</span>";
      case "masquerade": return "<span>🎭 masquerade</span>";
      default: return `<span>${esc(s.op)}</span>`;
    }
  }

  function sbStmtSlot(s) {
    if (!s) return "match";
    if (s.op === "counter" && s.slot === "guard") return "guard";
    const z = SB_ZONE[s.op] || 1;
    if (z === 1) return "match";
    if (z === 2) return "guard";
    if (z === 3) return "action";
    if (z === 4) return "cap";
    return "tail";
  }
  function sbShapeClassForOp(op, s) {
    if (op === "counter" && s && s.slot === "guard") return "shape-guard";
    const z = SB_ZONE[op] || 1;
    if (z === 1) return "shape-hex";
    if (z === 2) return "shape-guard";
    if (z === 3) return "shape-stack";
    if (z === 4) return "shape-cap";
    return "shape-tail";
  }
  function sbCompatSlotsForOp(op) {
    if (op === "counter") return ["guard", "action"];
    const z = SB_ZONE[op] || 1;
    if (z === 1) return ["match"];
    if (z === 2) return ["guard"];
    if (z === 3) return ["action"];
    if (z === 4) return ["cap"];
    return ["tail"];
  }
  function sbPinCapsAtEnd(arr) {
    const slots = { match: [], guard: [], action: [], cap: [], tail: [] };
    (arr || []).forEach((s) => {
      if (!s) return;
      slots[sbStmtSlot(s)].push(s);
    });
    return [...slots.match, ...slots.guard, ...slots.action, ...slots.cap, ...slots.tail];
  }

  function getCurrentRuleChainContext() {
    if (editingRuleCustomCtx) {
      const dt = findDraftCustomTable(editingRuleCustomCtx.tableKey);
      const ch = dt && (dt.chains || []).find((c) => c.name === editingRuleCustomCtx.chainName);
      if (dt && ch) {
        return {
          family: dt.family || "inet",
          table: dt.name,
          chain: ch.name,
          is_base: !!ch.is_base,
          type: ch.type || "filter",
          hook: ch.hook || "",
          prio: ch.prio,
          policy: ch.policy || "accept"
        };
      }
    }
    const chVal = ($("frChain") && $("frChain").value) || "input";
    if (chVal.startsWith("sub:")) {
      return { family: "inet", table: "appliance_fw", chain: chVal.slice(4), is_base: false, type: "", hook: "", prio: null, policy: "" };
    }
    const coreMap = {
      input: { type: "filter", hook: "input", prio: 0 },
      forward: { type: "filter", hook: "forward", prio: 0 },
      output: { type: "filter", hook: "output", prio: 0 },
      dnat: { type: "nat", hook: "prerouting", prio: -100 },
      prerouting: { type: "nat", hook: "prerouting", prio: -100 },
      postrouting: { type: "nat", hook: "postrouting", prio: 100 }
    };
    const meta = coreMap[chVal] || { type: "filter", hook: "input", prio: 0 };
    return { family: "inet", table: "appliance_fw", chain: chVal === "dnat" ? "prerouting" : chVal, is_base: true, ...meta, policy: "accept" };
  }

  function getBlockConstraint(op, ctx) {
    if (!ctx || !ctx.is_base) return null; // Regular sub-chains stay fully open (e.g. v2)
    const hook = ctx.hook || "";
    const type = ctx.type || "filter";
    const fam = ctx.family || "inet";
    if ((op === "iif" || op === "iifname") && (hook === "output" || hook === "postrouting")) {
      return L(`${hook} 阶段由本机发出或已完成路由，不存在入站接口 (${op})`, `No input interface (${op}) exists at hook ${hook}`);
    }
    if ((op === "oif" || op === "oifname") && (hook === "prerouting" || hook === "input" || hook === "ingress")) {
      return L(`${hook} 阶段尚未完成出站路由，不存在出站接口 (${op})`, `No output interface (${op}) exists before routing at hook ${hook}`);
    }
    if (op === "dnat" && !(type === "nat" && (hook === "prerouting" || hook === "output"))) {
      return L("DNAT 仅允许在 type nat 的 prerouting 或 output 链使用", "DNAT is only valid in type nat prerouting/output chains");
    }
    if ((op === "snat" || op === "masquerade") && !(type === "nat" && (hook === "postrouting" || hook === "input"))) {
      return L(`${op.toUpperCase()} 仅允许在 type nat 的 postrouting 链使用`, `${op.toUpperCase()} is only valid in type nat postrouting chains`);
    }
    if (op === "tproxy" && !(type === "filter" && hook === "prerouting")) {
      return L("TPROXY 仅允许在 type filter hook prerouting（或其 jump 调用的普通子链）使用", "TPROXY requires type filter hook prerouting (or a subchain jumped from it)");
    }
    if (op === "flow_offload" && hook !== "forward") {
      return L("flow offload 仅允许在 forward 转发链使用", "flow offload is only valid in the forward hook");
    }
    if (op === "skuid" && ["prerouting", "input", "forward", "ingress"].includes(hook)) {
      return L(`meta skuid 仅在出向 (output / postrouting) 关联本机进程 UID，不可用于 ${hook}`, `meta skuid is only valid on egress (output/postrouting), not ${hook}`);
    }
    if (op === "socket_transparent" && (hook === "output" || hook === "postrouting")) {
      return L(`socket transparent 仅用于入向 prerouting/input 阶段，不可用于 ${hook}`, `socket transparent is only valid on ingress (prerouting/input), not ${hook}`);
    }
    if (op === "meta_nfproto" && (fam === "ip" || fam === "ip6")) {
      return L(`当前表已固定为 ${fam} 单协议族，无需再匹配 meta nfproto`, `Table family is already fixed to ${fam}`);
    }
    if (op === "dscp_set" && fam === "ip6") {
      return L("ip dscp set 仅适用于 IPv4 (ip / inet 表)", "ip dscp set only applies to IPv4 (ip / inet tables)");
    }
    return null;
  }

  function lintScratchRule(stmts, ctx) {
    const issues = [];
    const cfgT = getScopedTableConfig(sbCurrentTableKey());
    const tblSets = (cfgT && cfgT.sets) || [];
    const hasTcpMatch = (stmts || []).some((s) => s && (s.op === "tcp_flags" || (s.op === "proto_port" && s.proto === "tcp")));
    (stmts || []).forEach((s, idx) => {
      if (!s) return;
      const hookErr = getBlockConstraint(s.op, ctx);
      if (hookErr) issues.push({ idx, msg: `[${s.op}] ${hookErr}` });
      if ((s.op === "iif" || s.op === "oif") && String(s.val || "").includes("*")) {
        issues.push({ idx, msg: L(`[${s.op}] 按接口索引匹配不支持通配符 '*'，请改用 ${s.op}name`, `[${s.op}] wildcard '*' is not supported for index match; use ${s.op}name`) });
      }
      if (s.op === "meta_l4proto" && !s.neg && hasTcpMatch) {
        const lv = String(s.val || "").trim().toLowerCase();
        if (lv && !lv.includes("tcp") && !lv.startsWith("@") && lv !== "6") {
          issues.push({ idx, msg: L(`[meta l4proto] 与规则中的 TCP 匹配条件冲突（当前 l4proto=${lv}）`, `[meta l4proto] conflicts with TCP match (l4proto=${lv})`) });
        }
      }
      if (s.op === "set_add" || s.op === "meter_add") {
        const targetSet = tblSets.find((x) => x.name === s.set);
        if (targetSet && !(targetSet.flags || []).includes("dynamic")) {
          issues.push({ idx, msg: L(`集合 @${s.set} 未勾选 flags dynamic，规则无法动态 add 元素`, `Set @${s.set} is missing 'flags dynamic' and cannot be updated by rules`) });
        }
      }
      if ((s.op === "jump" || s.op === "goto") && !String(s.target || "").trim()) {
        issues.push({ idx, msg: L(`[${s.op}] 尚未选择目标子链（请先在当前表创建普通子链）`, `[${s.op}] missing target sub-chain (create a sub-chain in this table first)`) });
      }
    });
    return issues;
  }

  function syncFrCommentFromStmts() {
    const cm = (sbStmts || []).find((s) => s.op === "comment");
    $("frComment").value = cm ? String(cm.val || "") : "";
  }

  function hydrateStmtsForEdit(r) {
    let stmts = legacyRuleToStmts(r);
    const firstGuardIdx = stmts.findIndex((s) => s && (s.op === "limit" || s.op === "meter_add"));
    if (firstGuardIdx >= 0) {
      stmts.forEach((s, i) => {
        if (s && s.op === "counter" && i < firstGuardIdx) s.slot = "guard";
      });
    }
    if (!r.explicit_counter && !stmts.some((s) => s.op === "counter")) {
      stmts.push({ op: "counter", val: "" });
    }
    const existingCm = stmts.find((s) => s.op === "comment");
    if (r.comment && !existingCm) {
      stmts.push({ op: "comment", val: r.comment });
    } else if (existingCm && !r.comment) {
      $("frComment").value = existingCm.val || "";
    }
    return sbPinCapsAtEnd(stmts);
  }

  function updateScratchPreview() {
    if (sbEditorMode === "raw") {
      $("frLiveNftPreview").textContent = $("frRawLineInput").value.trim() || "(enter single-line nft rule)";
      if ($("sbLintBar")) $("sbLintBar").classList.add("hidden");
    } else {
      $("frLiveNftPreview").textContent = compileStmtsPreview(sbStmts, $("frComment").value.trim(), { explicitCounter: true });
      $("sbBlockCount").textContent = L(`${sbStmts.length} 块`, `${sbStmts.length} blk`);
      const lintBar = $("sbLintBar");
      if (lintBar) {
        const issues = lintScratchRule(sbStmts, getCurrentRuleChainContext());
        if (issues.length) {
          lintBar.innerHTML = issues.map((it) => `<div>⚠ ${esc(it.msg)}</div>`).join("");
          lintBar.classList.remove("hidden");
        } else {
          lintBar.innerHTML = "";
          lintBar.classList.add("hidden");
        }
      }
    }
  }

  function sbAddStmt(op, targetSlot) {
    const ctx = getCurrentRuleChainContext();
    const blockErr = getBlockConstraint(op, ctx);
    if (blockErr) return;
    const z = SB_ZONE[op] || 1;
    if (z === 4) {
      sbStmts = sbPinCapsAtEnd([...sbStmts.filter((s) => (SB_ZONE[s.op] || 1) !== 4), sbDefaultStmt(op)]);
    } else if (z === 5) {
      const existing = sbStmts.find((s) => s.op === "comment");
      if (!existing) {
        sbStmts = sbPinCapsAtEnd([...sbStmts, { op: "comment", val: $("frComment").value.trim() }]);
      }
    } else {
      const stmt = sbDefaultStmt(op);
      if (op === "counter" && targetSlot === "guard") stmt.slot = "guard";
      sbStmts = sbPinCapsAtEnd([...sbStmts, stmt]);
    }
    renderScratchBuilder();
  }

  function sbHighlightCompatSlots(op) {
    const compat = op ? new Set(sbCompatSlotsForOp(op)) : null;
    document.querySelectorAll("#sbTrack .sb-slot").forEach((slotEl) => {
      const sn = slotEl.dataset.slot;
      slotEl.classList.remove("slot-compat", "slot-dim", "drag-over");
      if (compat) {
        if (compat.has(sn)) slotEl.classList.add("slot-compat");
        else slotEl.classList.add("slot-dim");
      }
    });
  }

  function renderScratchBuilder() {
    $("sbVisualPane").classList.toggle("hidden", sbEditorMode !== "blocks");
    $("sbRawPane").classList.toggle("hidden", sbEditorMode !== "raw");
    $("btnSbModeBlocks").classList.toggle("active", sbEditorMode === "blocks");
    $("btnSbModeRaw").classList.toggle("active", sbEditorMode === "raw");

    if (sbEditorMode === "raw") { updateScratchPreview(); return; }

    const ctx = getCurrentRuleChainContext();
    sbStmts = sbPinCapsAtEnd(sbStmts);
    const lintIssues = lintScratchRule(sbStmts, ctx);
    const conflictIdxSet = new Set(lintIssues.map((it) => it.idx));

    $("sbPalette").innerHTML = SB_PALETTE_ROWS.map((row) => `
      <div class="sb-pal-row">
        <span class="sb-pal-lbl">${esc(L(row.label, row.label_en || row.label))}</span>
        ${row.items.map((it) => {
          const reason = getBlockConstraint(it.op, ctx);
          const shape = sbShapeClassForOp(it.op);
          const dis = reason ? "is-disabled" : "";
          const labelTxt = L(it.title, it.title_en || it.title);
          const tip = reason ? L(`当前链不可用：${reason}`, `Unavailable here: ${reason}`) : labelTxt;
          return `<div class="sb-pal-item ${it.cls} ${shape} ${dis}" draggable="${reason ? "false" : "true"}" data-pal-op="${it.op}" data-disabled="${reason ? "1" : "0"}" title="${esc(tip)}">${esc(labelTxt)}</div>`;
        }).join("")}
      </div>`).join("");
    document.querySelectorAll("#sbPalette .sb-pal-item").forEach((el) => {
      if (el.dataset.disabled === "1") return;
      el.addEventListener("click", () => sbAddStmt(el.dataset.palOp));
      el.addEventListener("dragstart", (e) => {
        sbDragSource = { type: "palette", op: el.dataset.palOp };
        e.dataTransfer.effectAllowed = "copy";
        sbHighlightCompatSlots(el.dataset.palOp);
      });
      el.addEventListener("dragend", () => { sbDragSource = null; sbHighlightCompatSlots(null); });
    });

    const indexed = sbStmts.map((s, idx) => ({ s, idx, slot: sbStmtSlot(s) }));
    const bySlot = { match: [], guard: [], action: [], cap: [], tail: [] };
    indexed.forEach((item) => bySlot[item.slot].push(item));

    const renderSlotBlocks = (items, connSym, emptyText) => {
      if (!items.length) return `<span class="sb-slot-empty">${emptyText}</span>`;
      return items.map((item, pos) => {
        const { s, idx } = item;
        const z = SB_ZONE[s.op] || 1;
        const isPinned = z >= 4;
        const shape = sbShapeClassForOp(s.op, s);
        const conflictCls = conflictIdxSet.has(idx) ? "has-conflict" : "";
        const conn = pos > 0 ? `<span class="sb-conn">${connSym}</span>` : "";
        return `${conn}<div class="sb-block ${sbCssForOp(s.op)} ${shape} ${z === 4 ? "is-cap" : ""} ${conflictCls}" draggable="${!isPinned}" data-sb-idx="${idx}" data-sb-slot="${item.slot}">
          ${!isPinned ? `<span class="sb-grip" title="${L("拖动排序", "Drag to reorder")}">⋮⋮</span>` : ""}
          ${sbStmtInnerHtml(s, idx)}
          <button type="button" class="sb-del" onclick="window._sbDelStmt(${idx})" title="${L("移除", "Remove")}">×</button>
        </div>`;
      }).join("");
    };

    const hatMeta = ctx.is_base
      ? `<span class="badge ok mono">${esc(ctx.type)} · ${esc(ctx.hook)} · prio ${esc(ctx.prio)}</span>`
      : `<span class="badge">${L("普通子链", "Sub-Chain")}</span>`;

    const showGuardSlot = bySlot.guard.length > 0;
    const track = $("sbTrack");
    track.innerHTML = `
      <div class="sb-cframe">
        <div class="sb-hat">
          <span class="mono">${esc(ctx.family)} ${esc(ctx.table)} :: ${esc(ctx.chain)}</span>
          ${hatMeta}
        </div>
        <div class="sb-cbody">
          <div class="sb-slot slot-match" data-slot="match">
            <div class="sb-slot-lbl">${L("条件", "Match")}<small>IF</small></div>
            <div class="sb-slot-items">${renderSlotBlocks(bySlot.match, L("且", "AND"), L("留空匹配全部流量", "Empty matches all traffic"))}</div>
          </div>
          <div class="sb-slot slot-guard ${showGuardSlot ? "" : "is-collapsed"}" data-slot="guard">
            <div class="sb-slot-lbl">${L("限流", "Guard")}<small>GUARD</small></div>
            <div class="sb-slot-items">${renderSlotBlocks(bySlot.guard, "▸", L("拖入 limit / @meter 或限流前 counter", "Drop limit / @meter or pre-guard counter"))}</div>
          </div>
          <div class="sb-slot slot-action" data-slot="action">
            <div class="sb-slot-lbl">${L("动作", "Action")}<small>DO</small></div>
            <div class="sb-slot-items">${renderSlotBlocks(bySlot.action, "▸", L("counter / mark / TPROXY / 写入集合 / log", "counter / mark / TPROXY / add @set / log"))}</div>
          </div>
          <div class="sb-slot slot-cap" data-slot="cap">
            <div class="sb-slot-lbl">${L("裁决", "Verdict")}<small>END</small></div>
            <div class="sb-slot-items">${renderSlotBlocks(bySlot.cap, "", L("留空继续下一条规则", "Empty continues to next rule"))}</div>
          </div>
          <div class="sb-slot slot-tail" data-slot="tail">
            <div class="sb-slot-lbl">${L("备注", "Note")}<small>NOTE</small></div>
            <div class="sb-slot-items">${renderSlotBlocks(bySlot.tail, "", `<button type="button" class="nft-act-btn" onclick="window._sbAddCommentQuick()">${L("+ 添加备注", "+ Add comment")}</button>`)}</div>
          </div>
        </div>
      </div>`;

    track.querySelectorAll("[data-sbi]").forEach((inp) => {
      const fn = () => {
        const i = Number(inp.dataset.sbi), k = inp.dataset.sbk;
        if (!sbStmts[i]) return;
        sbStmts[i][k] = inp.type === "number" ? Number(inp.value) : inp.value;
        if (sbStmts[i].op === "comment") syncFrCommentFromStmts();
        if (k === "proto") renderScratchBuilder();
        else updateScratchPreview();
      };
      inp.addEventListener("input", fn); inp.addEventListener("change", fn);
    });

    track.querySelectorAll(".sb-block[draggable='true']").forEach((el) => {
      el.addEventListener("dragstart", (e) => {
        if (e.target.tagName === "INPUT" || e.target.tagName === "SELECT" || e.target.tagName === "BUTTON") { e.preventDefault(); return; }
        const idx = Number(el.dataset.sbIdx);
        sbDragSource = { type: "track", idx, op: sbStmts[idx] ? sbStmts[idx].op : "" };
        el.classList.add("dragging");
        sbHighlightCompatSlots(sbDragSource.op);
      });
      el.addEventListener("dragend", () => {
        el.classList.remove("dragging");
        sbDragSource = null;
        sbHighlightCompatSlots(null);
      });
      el.addEventListener("dragover", (e) => e.preventDefault());
      el.addEventListener("drop", (e) => {
        e.preventDefault(); e.stopPropagation();
        if (!sbDragSource) return;
        const tgt = Number(el.dataset.sbIdx);
        const tgtSlot = el.dataset.sbSlot;
        const srcOp = sbDragSource.op;
        if (srcOp && !sbCompatSlotsForOp(srcOp).includes(tgtSlot)) {
          sbDragSource = null; sbHighlightCompatSlots(null); return;
        }
        if (sbDragSource.type === "track" && sbDragSource.idx !== tgt) {
          const [m] = sbStmts.splice(sbDragSource.idx, 1);
          if (m.op === "counter") m.slot = tgtSlot === "guard" ? "guard" : "action";
          const insIdx = sbDragSource.idx < tgt ? tgt - 1 : tgt;
          sbStmts.splice(insIdx, 0, m);
          sbStmts = sbPinCapsAtEnd(sbStmts);
          renderScratchBuilder();
        } else if (sbDragSource.type === "palette") {
          sbAddStmt(sbDragSource.op, tgtSlot);
        }
        sbDragSource = null;
        sbHighlightCompatSlots(null);
      });
    });

    track.querySelectorAll(".sb-slot").forEach((slotEl) => {
      const sn = slotEl.dataset.slot;
      slotEl.addEventListener("dragover", (e) => {
        if (!sbDragSource || !sbCompatSlotsForOp(sbDragSource.op).includes(sn)) return;
        e.preventDefault();
        slotEl.classList.add("drag-over");
      });
      slotEl.addEventListener("dragleave", () => slotEl.classList.remove("drag-over"));
      slotEl.addEventListener("drop", (e) => {
        e.preventDefault(); e.stopPropagation();
        slotEl.classList.remove("drag-over");
        if (!sbDragSource || !sbCompatSlotsForOp(sbDragSource.op).includes(sn)) {
          sbDragSource = null; sbHighlightCompatSlots(null); return;
        }
        if (sbDragSource.type === "palette") {
          sbAddStmt(sbDragSource.op, sn);
        } else if (sbDragSource.type === "track") {
          const [m] = sbStmts.splice(sbDragSource.idx, 1);
          if (m && m.op === "counter") m.slot = sn === "guard" ? "guard" : "action";
          if (m) sbStmts.push(m);
          sbStmts = sbPinCapsAtEnd(sbStmts);
          renderScratchBuilder();
        }
        sbDragSource = null;
        sbHighlightCompatSlots(null);
      });
    });

    updateScratchPreview();
  }

  window._sbAddCommentQuick = () => {
    sbAddStmt("comment");
    const cmInp = document.querySelector('#sbTrack .sb-slot.slot-tail input[data-sbk="val"]');
    if (cmInp) cmInp.focus();
  };
  window._sbToggleCounterSlot = (idx) => {
    const s = sbStmts[idx];
    if (!s || s.op !== "counter") return;
    if (s.slot === "guard") {
      s.slot = "action";
    } else {
      s.slot = "guard";
      const [m] = sbStmts.splice(idx, 1);
      const firstGuard = sbStmts.findIndex((x) => x && (x.op === "limit" || x.op === "meter_add"));
      if (firstGuard >= 0) sbStmts.splice(firstGuard, 0, m);
      else sbStmts.push(m);
    }
    sbStmts = sbPinCapsAtEnd(sbStmts);
    renderScratchBuilder();
  };
  window._sbDelStmt = (idx) => {
    const removed = sbStmts.splice(idx, 1)[0];
    if (removed && removed.op === "comment") syncFrCommentFromStmts();
    renderScratchBuilder();
  };
  window._sbToggleNeg = (idx) => { if (sbStmts[idx]) { sbStmts[idx].neg = !sbStmts[idx].neg; renderScratchBuilder(); } };
  $("frChain").addEventListener("change", () => { if (sbEditorMode === "blocks") renderScratchBuilder(); });
  $("btnSbModeBlocks").addEventListener("click", () => { sbEditorMode = "blocks"; renderScratchBuilder(); });
  $("btnSbModeRaw").addEventListener("click", () => {
    if (sbEditorMode === "blocks" && !$("frRawLineInput").value.trim() && sbStmts.length) {
      $("frRawLineInput").value = compileStmtsPreview(sbStmts, $("frComment").value.trim(), { explicitCounter: true });
    }
    sbEditorMode = "raw";
    renderScratchBuilder();
  });
  $("btnSbTplClear").addEventListener("click", () => { sbStmts = []; $("frComment").value = ""; $("frRawLineInput").value = ""; renderScratchBuilder(); });
  $("frComment").addEventListener("input", () => {
    if (sbEditorMode === "blocks") {
      const val = $("frComment").value;
      const existing = sbStmts.find((s) => s.op === "comment");
      if (val.trim()) {
        if (existing) existing.val = val;
        else sbStmts = sbPinCapsAtEnd([...sbStmts, { op: "comment", val }]);
      } else if (existing) {
        sbStmts = sbStmts.filter((s) => s.op !== "comment");
      }
      renderScratchBuilder();
      return;
    }
    updateScratchPreview();
  });
  $("frRawLineInput").addEventListener("input", updateScratchPreview);

  function populateFwRuleModalRefs() {
    const subs = (fwState.config && fwState.config.subchains) || [];
    const sets = sbAvailableSets();
    const ifaces = (netState.interfaces || []).map((i) => i.name);
    const ifaceSets = ((fwState.config && fwState.config.sets) || []).filter((s) => s.type === "ifname" || s.type === "iface_index").map((s) => "@" + s.name);
    $("frChain").innerHTML = `
      <option value="input">input (To Host)</option>
      <option value="forward">forward (Through Host)</option>
      <option value="output">output (From Host)</option>
      <option value="dnat">dnat (Prerouting NAT)</option>
      <option value="postrouting">postrouting (SNAT / Hairpin)</option>
      ${subs.map((sc) => `<option value="sub:${esc(sc.name)}">sub-chain: ${esc(sc.name)}</option>`).join("")}`;
    $("fwSetDatalist").innerHTML = sets.map((s) => `<option value="@${esc(s)}">`).join("");
    $("fwIfaceDatalist").innerHTML = [...ifaces, ...ifaceSets].map((n) => `<option value="${esc(n)}">`).join("");
  }

  window._openFwRuleForChain = (defaultChain) => {
    editingRuleCustomCtx = null; editingFwRuleIdx = -1; sbEditorMode = "blocks";
    populateFwRuleModalRefs();
    $("frChain").value = defaultChain || "input";
    $("frComment").value = ""; $("frRawLineInput").value = "";
    sbStmts = $("frChain").value === "dnat"
      ? [{ op: "proto_port", neg: false, proto: "tcp", dir: "dport", port: "8443" }, { op: "counter", val: "" }, { op: "dnat", target: "192.168.88.10:443" }]
      : [{ op: "proto_port", neg: false, proto: "tcp", dir: "dport", port: "443" }, { op: "counter", val: "" }, { op: "accept" }];
    renderScratchBuilder();
    openModal("drawerFwRule");
  };
  window._openCustomTableRule = (tkey, cname, idx) => {
    const dt = findDraftCustomTable(tkey);
    const ch = dt && (dt.chains || []).find((c) => c.name === cname);
    if (!dt || !ch) return;
    editingRuleCustomCtx = { tableKey: tkey, chainName: cname, idx };
    editingFwRuleIdx = -1;
    $("frChain").innerHTML = `<option value="input">${esc(dt.family)} ${esc(dt.name)} :: ${esc(cname)}</option>`;
    $("fwSetDatalist").innerHTML = ((dt.sets || []).map((s) => `<option value="@${esc(s.name)}">`)).join("");
    const dtIfSets = (dt.sets || []).filter((s) => s.type === "ifname" || s.type === "iface_index").map((s) => "@" + s.name);
    $("fwIfaceDatalist").innerHTML = [...(netState.interfaces || []).map((i) => i.name), ...dtIfSets].map((n) => `<option value="${esc(n)}">`).join("");
    const r = idx >= 0 && ch.rules ? ch.rules[idx] : null;
    $("frComment").value = r ? (r.comment || "") : "";
    if (r && r.raw_line) {
      sbEditorMode = "raw"; $("frRawLineInput").value = r.raw_line; sbStmts = [];
    } else if (!r) {
      sbEditorMode = "blocks"; $("frRawLineInput").value = ""; sbStmts = [];
    } else {
      sbEditorMode = "blocks"; $("frRawLineInput").value = "";
      sbStmts = hydrateStmtsForEdit(r);
    }
    renderScratchBuilder();
    openModal("drawerFwRule");
  };
  $("btnOpenFwRuleDrawer").addEventListener("click", () => {
    window._openFwRuleForChain((activeFwView === "forward" || activeFwView === "dnat") ? activeFwView : "input");
  });
  $("btnProAddRule").addEventListener("click", () => {
    const dt = findDraftCustomTable(selectedNftTableKey);
    if (dt && selectedNftChain) { window._openCustomTableRule(selectedNftTableKey, selectedNftChain, -1); return; }
    const ch = selectedNftChain === "prerouting" ? "dnat"
      : (["input", "forward", "output", "postrouting"].includes(selectedNftChain) ? selectedNftChain : `sub:${selectedNftChain}`);
    window._openFwRuleForChain(ch);
  });
  $("btnCloseFwRuleDrawer").addEventListener("click", window._closeAllModals);

  window._editFwRule = (idx) => {
    editingRuleCustomCtx = null;
    const r = (fwState.config.custom_rules || [])[idx];
    if (!r) return;
    editingFwRuleIdx = idx;
    populateFwRuleModalRefs();
    $("frChain").value = r.chain || "input";
    $("frComment").value = r.comment || "";
    if (r.raw_line) { sbEditorMode = "raw"; $("frRawLineInput").value = r.raw_line; sbStmts = []; }
    else { sbEditorMode = "blocks"; $("frRawLineInput").value = ""; sbStmts = hydrateStmtsForEdit(r); }
    renderScratchBuilder();
    openModal("drawerFwRule");
  };
  window._cloneFwRule = (idx) => {
    const r = (fwState.config.custom_rules || [])[idx];
    if (!r) return;
    const copy = JSON.parse(JSON.stringify(r));
    copy.comment = copy.comment ? `${copy.comment} (copy)` : "cloned rule";
    if (Array.isArray(copy.statements)) {
      const cm = copy.statements.find((s) => s && s.op === "comment");
      if (cm) cm.val = copy.comment;
    }
    fwState.config.custom_rules.splice(idx + 1, 0, copy);
    renderFwMode();
    showAlert("fwMsg", "warn", "Rule cloned into draft — edit or click Diff Preview & Apply.");
  };
  window._cloneCustomRule = (tkey, cname, idx) => {
    const dt = findDraftCustomTable(tkey);
    const ch = dt && (dt.chains || []).find((c) => c.name === cname);
    if (!ch || !ch.rules || !ch.rules[idx]) return;
    const copy = JSON.parse(JSON.stringify(ch.rules[idx]));
    copy.comment = copy.comment ? `${copy.comment} (copy)` : "cloned rule";
    if (Array.isArray(copy.statements)) {
      const cm = copy.statements.find((s) => s && s.op === "comment");
      if (cm) cm.val = copy.comment;
    }
    ch.rules.splice(idx + 1, 0, copy);
    renderProWorkbench();
    showAlert("fwMsg", "warn", "Custom table rule cloned into draft.");
  };
  window._toggleFwRule = (idx, checked) => { fwState.config.custom_rules[idx].enabled = checked; renderFwMode(); showAlert("fwMsg", "warn", "Draft updated — click Apply."); };
  window._moveFwRule = (idx, delta) => {
    const arr = fwState.config.custom_rules || [];
    const target = idx + delta;
    if (target < 0 || target >= arr.length) return;
    [arr[idx], arr[target]] = [arr[target], arr[idx]];
    renderFwMode();
    showAlert("fwMsg", "warn", "Rule order updated — click Apply.");
  };
  window._delFwRule = (idx) => { fwState.config.custom_rules.splice(idx, 1); renderFwMode(); showAlert("fwMsg", "warn", "Rule removed from draft — click Apply."); };
  window._toggleCustomRule = (tkey, cname, idx, checked) => {
    const dt = findDraftCustomTable(tkey); const ch = dt && (dt.chains || []).find((c) => c.name === cname);
    if (ch && ch.rules && ch.rules[idx]) ch.rules[idx].enabled = checked;
    renderProWorkbench(); showAlert("fwMsg", "warn", "Custom rule updated in draft — click Apply.");
  };
  window._delCustomRule = (tkey, cname, idx) => {
    const dt = findDraftCustomTable(tkey); const ch = dt && (dt.chains || []).find((c) => c.name === cname);
    if (ch && ch.rules) ch.rules.splice(idx, 1);
    renderProWorkbench(); showAlert("fwMsg", "warn", "Custom rule removed from draft — click Apply.");
  };
  window._moveCustomRule = (tkey, cname, idx, delta) => {
    const dt = findDraftCustomTable(tkey); const ch = dt && (dt.chains || []).find((c) => c.name === cname);
    if (!ch || !ch.rules) return;
    const tgt = idx + delta;
    if (tgt < 0 || tgt >= ch.rules.length) return;
    [ch.rules[idx], ch.rules[tgt]] = [ch.rules[tgt], ch.rules[idx]];
    renderProWorkbench(); showAlert("fwMsg", "warn", "Custom rule order updated — click Apply.");
  };

  $("btnSaveFwRule").addEventListener("click", () => {
    if (sbEditorMode === "blocks" && !sbStmts.length) {
      return showAlert("fwMsg", "err", L("请至少添加 1 个积木语句后再保存规则。", "Add at least 1 statement block before saving."));
    }
    const cleanStmts = sbPinCapsAtEnd(JSON.parse(JSON.stringify(sbStmts)));
    const cmStmt = cleanStmts.find((s) => s.op === "comment");
    const finalComment = (cmStmt ? String(cmStmt.val || "") : $("frComment").value).trim();
    const obj = sbEditorMode === "raw"
      ? { enabled: true, chain: $("frChain").value, raw_line: $("frRawLineInput").value.trim(), comment: $("frComment").value.trim() }
      : { enabled: true, chain: $("frChain").value, explicit_counter: true, statements: cleanStmts, comment: finalComment };

    if (editingRuleCustomCtx) {
      const dt = findDraftCustomTable(editingRuleCustomCtx.tableKey);
      const ch = dt && (dt.chains || []).find((c) => c.name === editingRuleCustomCtx.chainName);
      if (ch) {
        ch.rules = ch.rules || [];
        if (editingRuleCustomCtx.idx >= 0) ch.rules[editingRuleCustomCtx.idx] = obj;
        else ch.rules.push(obj);
      }
      editingRuleCustomCtx = null;
      window._closeAllModals();
      renderFwMode();
      showAlert("fwMsg", "warn", "Custom table rule saved in draft — click Diff Preview or Apply.");
      return;
    }
    fwState.config.custom_rules = fwState.config.custom_rules || [];
    if (editingFwRuleIdx >= 0) fwState.config.custom_rules[editingFwRuleIdx] = obj;
    else fwState.config.custom_rules.push(obj);
    window._closeAllModals();
    if (["input", "forward", "dnat"].includes(obj.chain)) activeFwView = obj.chain;
    renderFwMode();
    showAlert("fwMsg", "warn", "Rule saved in draft — click 'Diff Preview & Apply' or 'Validate & Apply' to enforce.");
  });

  // --- Dry-Run Unified Diff Preview & Apply ---
  $("btnFwPreviewDiff").addEventListener("click", async () => {
    hideAlert("fwMsg");
    try {
      const r = await api("/api/firewall/preview", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(collectFwPayload())
      });
      $("fwDiffStatus").className = "alert show " + (r.valid ? "ok" : "err");
      $("fwDiffStatus").textContent = r.valid
        ? "nft -c -f syntax check PASSED — ready to apply atomically."
        : `nft -c -f syntax check FAILED:\n${r.error}`;
      $("btnConfirmApplyFromDiff").disabled = !r.valid;
      $("fwDiffPre").innerHTML = (r.diff || "").split("\n").map((ln) => {
        const cls = ln.startsWith("+") && !ln.startsWith("+++") ? "diff-add"
          : (ln.startsWith("-") && !ln.startsWith("---") ? "diff-del"
          : (ln.startsWith("@@") ? "diff-hunk" : ""));
        return cls ? `<span class="${cls}">${esc(ln)}</span>` : `${esc(ln)}\n`;
      }).join("");
      openModal("modalFwDiff");
    } catch (e) { showAlert("fwMsg", "err", e.message); }
  });

  async function applyFirewallNow() {
    hideAlert("fwMsg");
    try {
      const res = await api("/api/firewall/apply", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(collectFwPayload())
      });
      window._closeAllModals();
      showAlert("fwMsg", "ok", res.message);
      if (res.safe_mode) updateFwRollbackBanner({ pending: true, remaining_sec: res.rollback_sec });
      loadFirewall();
    } catch (e) { showAlert("fwMsg", "err", e.message); }
  }
  $("btnApplyFw").addEventListener("click", applyFirewallNow);
  $("btnConfirmApplyFromDiff").addEventListener("click", applyFirewallNow);

  async function loadFirewall() {
    hideAlert("fwMsg");
    try {
      fwState = await api("/api/firewall/state");
      const c = fwState.config || {};
      $("fwEnabled").checked = !!c.enabled; $("fwIpFwd").checked = !!c.ip_forward;
      $("fwInputPol").value = c.input_policy || "accept"; $("fwFwdPol").value = c.forward_policy || "accept";
      $("fwWan").value = c.wan_iface || ""; $("fwLan").value = c.lan_iface || "";
      $("fwTransit").value = c.transit_iface || "br-transit";
      $("fwRfc1918").checked = c.rfc1918_mgmt_only !== false;
      $("fwNat").checked = !!c.nat_lan_to_wan; $("fwProtectWan").checked = !!c.protect_wan_mgmt;
      updateFwRollbackBanner(fwState.rollback);
      renderFwMode();
    } catch (e) { showAlert("fwMsg", "err", e.message); }
  }
  $("btnRefreshFw").addEventListener("click", loadFirewall);

  // ==================== 3. TRANSPARENT GATEWAY (TPROXY / Mirage eBPF / Hybrid · Subscriptions · Multi-URLTest · Routing · BIRD 2) ====================
  const MIRAGE_NODE_TYPES = new Set(["mirage", "shadowsocks", "wireguard"]);
  const SINGBOX_NODE_TYPES = new Set(["vless", "vmess", "trojan", "shadowsocks", "hysteria2", "hysteria", "tuic", "anytls", "shadowtls", "naive", "wireguard", "ssh", "socks", "http"]);
  const GW_REGION_PRESETS = {
    hk: { tag: "auto-hk", zh: "香港 HK", en: "Hong Kong", rx: "HK|Hong\\s*Kong|香港|🇭🇰" },
    tw: { tag: "auto-tw", zh: "台湾 TW", en: "Taiwan", rx: "TW|Taiwan|台湾|臺灣|台北|新北|🇹🇼" },
    jp: { tag: "auto-jp", zh: "日本 JP", en: "Japan", rx: "JP|Japan|日本|东京|東京|大阪|埼玉|🇯🇵" },
    sg: { tag: "auto-sg", zh: "新加坡 SG", en: "Singapore", rx: "SG|Singapore|新加坡|狮城|獅城|🇸🇬" },
    us: { tag: "auto-us", zh: "美国 US", en: "United States", rx: "US|USA|United\\s*States|美国|美國|洛杉矶|硅谷|圣何塞|西雅图|纽约|🇺🇸" },
    kr: { tag: "auto-kr", zh: "韩国 KR", en: "Korea", rx: "KR|Korea|韩国|韓國|首尔|首爾|🇰🇷" },
    uk: { tag: "auto-uk", zh: "英国 UK", en: "United Kingdom", rx: "UK|GB|Britain|United\\s*Kingdom|英国|英國|伦敦|倫敦|🇬🇧" },
    de: { tag: "auto-de", zh: "德国 DE", en: "Germany", rx: "DE|Germany|德国|德國|法兰克福|法蘭克福|🇩🇪" },
  };

  let gwOverview = { engine: "sing-box", status: {}, binary: {}, binaries: {}, compiled_warnings: [] };
  let gwProfile = null;
  let gwProfileDirty = false;
  let gwProfileRevision = "";  // Phase 2 P4: optimistic-concurrency token (honk If-Match)
  let gwSingboxProfile = null;
  let gwSingboxDirty = false;
  let gwMirageProfile = null;
  let gwMirageDirty = false;
  let gwActiveBucket = "sing-box";
  let gwLoadedOnce = false;

  function isMrEngine() {
    return currentGwEngine() === "mirage-rs";
  }
  function wsEl(sbId, mrId) {
    return $(isMrEngine() ? mrId : sbId);
  }
  function syncActiveProfileCache() {
    if (!gwProfile) return;
    if (gwActiveBucket === "mirage-rs") {
      gwMirageProfile = gwProfile;
      gwMirageDirty = gwProfileDirty;
    } else {
      gwSingboxProfile = gwProfile;
      gwSingboxDirty = gwProfileDirty;
    }
  }
  let gwTelemetry = { running: false, active_engine: "none", selected_now: "", urltest_now: "", group_now: {}, active_conns: 0, total_upload: 0, total_download: 0, nft_tproxy: { packets: 0, bytes: 0 }, nodes: {} };
  let gwPreviewData = { engine: "sing-box", mirage_content: "", singbox_content: "", content: "" };
  let gwEditSubId = "";
  let gwEditGroupIdx = -1;
  let gwGroupAfterSaveCb = null;
  let gwEditOutIdx = -1;
  let gwEditRuleIdx = -1;
  let gwEditRsIdx = -1;

  function ensureGwProfile(raw) {
    const p = (raw && typeof raw === "object") ? JSON.parse(JSON.stringify(raw)) : {};
    if (p.engine === "mirage-singbox") p.engine = "sing-box-ebpf";
    if (!["sing-box", "sing-box-ebpf", "mirage-rs"].includes(p.engine)) p.engine = "sing-box";
    if (!p.transparent || typeof p.transparent !== "object") {
      p.transparent = { lan_dns_enabled: false, lan_iface: "auto", proxy_local: false, auto_tproxy_nft: true, ebpf_clean_fw: true };
    } else {
      if (p.transparent.auto_tproxy_nft === undefined) p.transparent.auto_tproxy_nft = true;
      if (p.transparent.ebpf_clean_fw === undefined) p.transparent.ebpf_clean_fw = true;
    }
    if (!Array.isArray(p.subscriptions)) p.subscriptions = [];
    if (!p.dns || typeof p.dns !== "object") p.dns = {};
    if (!Array.isArray(p.dns.direct_servers)) p.dns.direct_servers = ["223.5.5.5", "114.114.114.114"];
    if (!p.groups || typeof p.groups !== "object") p.groups = {};
    p.groups.selector_tag = p.groups.selector_tag || "proxy";
    p.groups.selector_default = p.groups.selector_default || "auto";
    if (!Array.isArray(p.urltest_groups) || !p.urltest_groups.length) {
      p.urltest_groups = [{
        tag: p.groups.urltest_tag || "auto",
        match_mode: "manual",
        pattern: "",
        exclude: "",
        manual_nodes: [],
        mode: p.groups.urltest_mode || "http",
        url: p.groups.urltest_url || "https://www.gstatic.com/generate_204",
        interval: p.groups.urltest_interval || "5m",
        tolerance: p.groups.urltest_tolerance ?? 50,
      }];
    }
    if (!Array.isArray(p.nodes)) p.nodes = [];
    if (!p.route || typeof p.route !== "object") p.route = {};
    if (!Array.isArray(p.route.rules)) p.route.rules = [];
    if (!Array.isArray(p.route.rule_sets)) p.route.rule_sets = [];
    if (!p.simple_routing || typeof p.simple_routing !== "object") {
      p.simple_routing = {
        enabled: false,
        default_outbound: (p.groups && p.groups.selector_tag) || "proxy",
        fallback_outbounds: [],
        ruleset_mirror: "",
        health_url: "https://www.gstatic.com/generate_204",
        health_interval: "5m",
        health_tolerance: 50,
        rules: [],
      };
    } else {
      p.simple_routing.enabled = !!p.simple_routing.enabled;
      p.simple_routing.default_outbound = p.simple_routing.default_outbound || (p.groups && p.groups.selector_tag) || "proxy";
      if (!Array.isArray(p.simple_routing.fallback_outbounds)) p.simple_routing.fallback_outbounds = [];
      if (!Array.isArray(p.simple_routing.rules)) p.simple_routing.rules = [];
    }
    return p;
  }

  function currentGwEngine() {
    return ($("gwEngineSel") && $("gwEngineSel").value) || (gwProfile && gwProfile.engine) || "sing-box";
  }

  function isNodeCompatWithEngine(nodeType, engine) {
    const nt = String(nodeType || "").toLowerCase();
    return engine === "mirage-rs" ? MIRAGE_NODE_TYPES.has(nt) : SINGBOX_NODE_TYPES.has(nt);
  }

  function matchUrltestGroupNodes(grp, nodes, eng, allGroups) {
    const mm = String((grp && grp.match_mode) || "manual").toLowerCase();
    const selfTag = String((grp && grp.tag) || "").trim();
    if (mm === "manual") {
      const avail = new Set();
      (nodes || []).forEach((n) => {
        if (!n || !n.tag || n.enabled === false) return;
        if (String(n.type || "").toLowerCase() === "shadowtls") return;
        if (eng && !isNodeCompatWithEngine(n.type, eng)) return;
        avail.add(String(n.tag));
      });
      const grps = Array.isArray(allGroups) ? allGroups : ((gwProfile && gwProfile.urltest_groups) || []);
      grps.forEach((g0) => {
        const gt = String((g0 && g0.tag) || "").trim();
        if (gt && gt !== selfTag) avail.add(gt);
      });
      const tags = [];
      const seen = new Set();
      ((grp && grp.manual_nodes) || []).forEach((tg) => {
        const s = String(tg || "").trim();
        if (s && avail.has(s) && !seen.has(s)) {
          seen.add(s);
          tags.push(s);
        }
      });
      return { tags, error: "" };
    }
    const pat = String((grp && grp.pattern) || "").trim();
    const excl = String((grp && grp.exclude) || "").trim();

    let exclRe = null;
    let exclKws = [];
    if (excl) {
      try { exclRe = new RegExp(excl, "i"); }
      catch (_) { exclKws = excl.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean); }
    }

    let incRe = null;
    let incKws = [];
    if (mm === "region" && pat) {
      const rx = (GW_REGION_PRESETS[pat.toLowerCase()] && GW_REGION_PRESETS[pat.toLowerCase()].rx) || pat;
      try { incRe = new RegExp(rx, "i"); }
      catch (_) { incKws = [pat.toLowerCase()]; }
    } else if (mm === "regex" && pat) {
      try { incRe = new RegExp(pat, "i"); }
      catch (_) { return { tags: [], error: L("正则表达式语法无效", "Invalid regular expression") }; }
    } else if (mm === "keyword" && pat) {
      incKws = pat.split(/[,，|]+/).map((s) => s.trim().toLowerCase()).filter(Boolean);
    }

    const tags = [];
    (nodes || []).forEach((n) => {
      if (!n || !n.tag || n.enabled === false) return;
      if (String(n.type || "").toLowerCase() === "shadowtls") return;
      if (eng && !isNodeCompatWithEngine(n.type, eng)) return;
      if (mm === "all" && n.in_urltest !== true) return;
      const tg = String(n.tag);
      if (exclRe && exclRe.test(tg)) return;
      if (exclKws.length && exclKws.some((k) => tg.toLowerCase().includes(k))) return;
      if (mm === "all") tags.push(tg);
      else if (incRe) { if (incRe.test(tg)) tags.push(tg); }
      else if (incKws.length) { if (incKws.some((k) => tg.toLowerCase().includes(k))) tags.push(tg); }
    });
    return { tags, error: "" };
  }

  function expandUrltestGroupLeafNodes(grp, nodes, eng, allGroups, visited) {
    const vis = visited || new Set();
    const gtag = String((grp && grp.tag) || "").trim();
    if (gtag) {
      if (vis.has(gtag)) return [];
      vis.add(gtag);
    }
    const grps = Array.isArray(allGroups) ? allGroups : ((gwProfile && gwProfile.urltest_groups) || []);
    const grpMap = new Map(grps.map((g0) => [g0.tag, g0]));
    const nodeMap = new Map((nodes || []).map((n) => [n.tag, n]));
    const direct = matchUrltestGroupNodes(grp, nodes, eng, grps);
    const out = [];
    const seenNode = new Set();
    (direct.tags || []).forEach((tg) => {
      if (grpMap.has(tg)) {
        expandUrltestGroupLeafNodes(grpMap.get(tg), nodes, eng, grps, vis).forEach((ln) => {
          if (!seenNode.has(ln.tag)) { seenNode.add(ln.tag); out.push(ln); }
        });
      } else if (nodeMap.has(tg) && !seenNode.has(tg)) {
        seenNode.add(tg);
        out.push(nodeMap.get(tg));
      }
    });
    return out;
  }

  function collectInlineProfileFields() {
    if (!gwProfile) return;
    gwProfile.engine = currentGwEngine();
    if ($("gwLanDnsOn")) gwProfile.transparent.lan_dns_enabled = $("gwLanDnsOn").checked;
    if ($("gwLanIface")) gwProfile.transparent.lan_iface = $("gwLanIface").value.trim() || "auto";
    if ($("gwAutoTproxyNft")) gwProfile.transparent.auto_tproxy_nft = $("gwAutoTproxyNft").checked;
    if ($("gwProxyLocal")) gwProfile.transparent.proxy_local = $("gwProxyLocal").checked;
    if ($("gwEbpfCleanFw")) gwProfile.transparent.ebpf_clean_fw = $("gwEbpfCleanFw").checked;
    if ($("gwDnsDirect")) {
      const srvs = $("gwDnsDirect").value.split(",").map((s) => s.trim()).filter(Boolean);
      gwProfile.dns.direct_servers = srvs.length ? srvs : ["223.5.5.5"];
    }
    if ($("gwDnsRemote")) gwProfile.dns.remote_server = $("gwDnsRemote").value.trim() || "1.1.1.1";
    if ($("gwDnsRemoteType")) gwProfile.dns.remote_type = $("gwDnsRemoteType").value || "https";
    if ($("gwDnsStrategy")) gwProfile.dns.strategy = $("gwDnsStrategy").value || "";
    if ($("gwDnsFakeip")) gwProfile.dns.fakeip_enabled = $("gwDnsFakeip").checked;
    if ($("gwDnsFakeipRange")) gwProfile.dns.fakeip_range = $("gwDnsFakeipRange").value.trim() || "198.18.0.0/15";
    if ($("gwDnsMirrorRoute")) gwProfile.dns.mirror_route_rules = $("gwDnsMirrorRoute").checked;
    if ($("gwDnsAutoCls")) gwProfile.dns.auto_classify = $("gwDnsAutoCls").checked;
    if ($("gwDnsCache")) gwProfile.dns.cache_enabled = $("gwDnsCache").checked;
    const rf = $(gwActiveBucket === "mirage-rs" ? "mrRouteFinal" : "sbRouteFinal");
    if (rf && rf.value) gwProfile.route.final = rf.value;
    syncActiveProfileCache();
  }

  function renderGwBinBadge() {
    const el = $("gwBinBadge");
    if (!el) return;
    const eng = currentGwEngine();
    const bins = (gwOverview && gwOverview.binaries) || {};
    const fmtShort = (b) => {
      if (!b || !b.installed) return "✗";
      const m = String(b.version || "").match(/(\d+\.\d+\.\d+[^\s]*)/);
      return m ? `v${m[1]}` : "✓";
    };
    const binKey = eng === "sing-box-ebpf" ? "sing-box" : eng;
    const bin = bins[binKey] || (gwOverview && gwOverview.binary) || {};
    if (bin.installed) {
      el.textContent = fmtShort(bin);
      el.title = `${bin.path || ""} (${fmtSize(bin.size || 0)})`;
    } else {
      el.textContent = L("未安装内核", "Not Installed");
      el.title = L("点击「管理内核版本」按需下载或离线上传", "Click Binary to download or upload");
    }
  }

  function renderGwCompatWarnings(warnings) {
    const box = $("gwCompatWarn");
    if (!box) return;
    const list = Array.isArray(warnings) ? warnings.filter(Boolean) : [];
    if (!list.length) {
      box.className = "alert warn";
      box.textContent = "";
      return;
    }
    box.className = "alert show warn";
    box.textContent = list.join("  |  ");
  }

  function renderGwTelemetryHeader() {
    const el = $("gwGlobalTraffic");
    if (!el) return;
    const tl = gwTelemetry || {};
    const parts = [];
    if (tl.running) {
      if (tl.total_download || tl.total_upload) {
        parts.push(`↓ ${fmtSize(tl.total_download)} / ↑ ${fmtSize(tl.total_upload)}`);
      }
      if (tl.active_conns) parts.push(`${tl.active_conns} ${L("连接", "conns")}`);
      if (tl.rss_mb) parts.push(`${Number(tl.rss_mb).toFixed(1)} MB`);
    }
    const nftBytes = (tl.nft_tproxy && tl.nft_tproxy.bytes) || 0;
    if (nftBytes > 0 && (tl.active_engine === "sing-box" || tl.active_engine === "sing-box-ebpf")) {
      parts.push(`${tl.active_engine === "sing-box-ebpf" ? "eBPF" : "TPROXY"} ${fmtSize(nftBytes)}`);
    }
    el.textContent = parts.join(" · ");
  }

  function renderGwSubscriptions() {
    if (!gwProfile) return;
    const subs = gwProfile.subscriptions || [];
    const tbody = wsEl("gwSubBody", "mrSubBody");
    const syncAllBtn = wsEl("btnGwSyncAllSub", "btnMrSyncAllSub");
    if (syncAllBtn) syncAllBtn.classList.toggle("hidden", subs.length === 0);
    if (tbody) {
      tbody.innerHTML = subs.length ? subs.map((s) => {
        const cnt = (gwProfile.nodes || []).filter((n) => n.sub_id === s.id).length;
        const schedMap = {
          daily: L("每天", "Daily"),
          weekly: L("每周", "Weekly"),
          monthly: L("每月", "Monthly"),
        };
        const schedLbl = schedMap[s.update_schedule] || "";
        const schedBadge = schedLbl ? ` <span class="bento-pill" style="font-size:10.5px;">${esc(schedLbl)}</span>` : "";
        return `
          <tr>
            <td data-label="${esc(L("订阅名称", "Subscription"))}"><strong>${esc(s.name)}</strong>${schedBadge}</td>
            <td data-label="${esc(L("订阅地址", "URL"))}" class="mono muted" style="font-size:11.5px; max-width:280px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${esc(s.url)}">${esc(s.url)}</td>
            <td data-label="${esc(L("节点数", "Nodes"))}" class="mono">${cnt}</td>
            <td data-label="${esc(L("最近更新", "Updated"))}" class="mono muted" style="font-size:11.5px;">${esc(s.updated_at || "-")}</td>
            <td class="no-label">
              <div class="iface-actions">
                <button type="button" class="btn btn-primary btn-sm" onclick="window._syncGwSub('${escJsStr(s.id)}',this)">${L("更新", "Update")}</button>
                <button type="button" class="btn btn-secondary btn-sm" onclick="window._editGwSub('${escJsStr(s.id)}')">${L("编辑", "Edit")}</button>
                <button type="button" class="btn btn-danger btn-sm" onclick="window._delGwSub('${escJsStr(s.id)}')">${L("删除", "Delete")}</button>
              </div>
            </td>
          </tr>`;
      }).join("") : `<tr><td colspan="5" class="muted">${isMrEngine()
        ? L("尚未绑定 Mirage 订阅（支持 mirage:// 列表、Base64 或 mirage-rs export JSON 片段）。", "No Mirage subscriptions yet (supports mirage:// list, Base64, or mirage-rs export JSON).")
        : L("尚未绑定订阅链接（点击右上角「+ 添加订阅」可保存 URL 随时一键更新，或直接「粘贴链接 / JSON」导入单节点）。", "No subscriptions saved yet — click + Subscription to bind an auto-refreshable URL, or Paste URI / JSON for standalone nodes.")}</td></tr>`;
    }

    const sel = wsEl("gwNodeSubFilter", "mrNodeSubFilter");
    if (sel) {
      const prev = sel.value || "all";
      const opts = [
        `<option value="all">${esc(L("全部来源", "All Sources"))}</option>`,
        `<option value="manual">${esc(L("手动 / 粘贴节点", "Manual Nodes"))}</option>`,
        ...subs.map((s) => `<option value="${esc(s.id)}">${esc(s.name)}</option>`),
      ];
      sel.innerHTML = opts.join("");
      sel.value = Array.from(sel.options).some((o) => o.value === prev) ? prev : "all";
    }

    // Phase 1.5 (doona-lite parity): protocol filter dropdown, options follow
    // the active engine's supported node types.
    const protoSel = wsEl("gwNodeProtoFilter", "mrNodeProtoFilter");
    if (protoSel) {
      const prev = protoSel.value || "all";
      const typeSet = isMrEngine() ? MIRAGE_NODE_TYPES : SINGBOX_NODE_TYPES;
      const opts = [
        `<option value="all">${esc(L("全部协议", "All Protocols"))}</option>`,
        ...Array.from(typeSet).sort().map((t) => `<option value="${esc(t)}">${esc(t)}</option>`),
      ];
      protoSel.innerHTML = opts.join("");
      protoSel.value = Array.from(protoSel.options).some((o) => o.value === prev) ? prev : "all";
    }
  }

  let gwNodeSelectedSet = new Set();

  function updateGwBatchBar() {
    const bar = wsEl("gwNodeBatchBar", "mrNodeBatchBar");
    const cntEl = wsEl("gwBatchSelCnt", "mrBatchSelCnt");
    if (!bar) return;
    const validTags = new Set(((gwProfile && gwProfile.nodes) || []).map((n) => n.tag));
    Array.from(gwNodeSelectedSet).forEach((tg) => { if (!validTags.has(tg)) gwNodeSelectedSet.delete(tg); });
    const n = gwNodeSelectedSet.size;
    if (cntEl) cntEl.textContent = String(n);
    bar.classList.toggle("hidden", n === 0);
  }

  function renderGwUrltestGroups() {
    if (!gwProfile) return;
    const grid = wsEl("gwUrlGroupsGrid", "mrUrlGroupsGrid");
    if (!grid) return;
    const eng = currentGwEngine();
    const groups = gwProfile.urltest_groups || [];
    const nodes = gwProfile.nodes || [];
    const tl = gwTelemetry || { nodes: {}, group_now: {}, group_best: {} };
    const activeSel = tl.selected_now || gwProfile.groups.selector_default || (groups[0] && groups[0].tag) || "auto";
    const grpTagSet = new Set(groups.map((x) => x.tag));

    grid.innerHTML = groups.map((g, idx) => {
      const res = matchUrltestGroupNodes(g, nodes, eng, groups);
      const leafNodes = expandUrltestGroupLeafNodes(g, nodes, eng, groups);
      const subGrpCnt = res.tags.filter((x) => grpTagSet.has(x)).length;
      const cnt = res.tags.length;
      const gBest = (tl.group_best && tl.group_best[g.tag]) || null;
      const nowNode = (gBest && gBest.node) || (tl.group_now && tl.group_now[g.tag]) || (idx === 0 ? tl.urltest_now : "") || "";
      const nowDelay = (gBest && gBest.delay_ms) || (nowNode && tl.nodes && tl.nodes[nowNode] && tl.nodes[nowNode].delay_ms) || null;
      const isSelected = activeSel === g.tag;

      let ruleLbl = L("全部自动节点", "All Auto");
      if (g.match_mode === "region") ruleLbl = `${L("地区", "Region")}: ${g.pattern || "-"}`;
      else if (g.match_mode === "keyword") ruleLbl = `${L("关键字", "KW")}: ${g.pattern || "-"}`;
      else if (g.match_mode === "regex") ruleLbl = `Regex: ${g.pattern || "-"}`;
      else if (g.match_mode === "manual") {
        ruleLbl = subGrpCnt > 0
          ? L(`自由组合（含 ${subGrpCnt} 组 · 共 ${leafNodes.length} 节点）`, `Composite (${subGrpCnt} grp · ${leafNodes.length} nodes)`)
          : L("手动勾选节点", "Manual Pick");
      }

      let statusHtml = `<span class="muted">${esc(g.mode || "http")} · ${esc(g.interval || "5m")}</span>`;
      if (nowNode) {
        const dCls = nowDelay ? (nowDelay < 120 ? "gw-delay-ok" : (nowDelay < 350 ? "gw-delay-warn" : "gw-delay-err")) : "";
        statusHtml = `⚡ ${esc(nowNode)}${nowDelay ? ` <span class="${dCls}">(${nowDelay}ms)</span>` : ""}`;
      } else if (gBest && gBest.status === "timeout") {
        statusHtml = `<span class="gw-delay-err">${L("本组全部超时", "All timed out")}</span>`;
      }

      const countPill = subGrpCnt > 0 ? `${cnt} ${L("项", "items")}` : `${cnt} ${L("节点", "nodes")}`;
      // honk's empty-subgroup diagnostic, surfaced explicitly: a zero-member
      // urltest group is silently skipped at compile time, so warn before the
      // user ships a dead group (same semantics as our zero-member skip).
      const emptyWarn = cnt === 0
        ? `<div class="alert warn" style="padding:4px 8px; margin-top:6px; font-size:11.5px;">${L("⚠ 空组：未匹配到任何节点，编译时该组将被跳过", "⚠ Empty group: no nodes match — this group will be skipped at compile time")}</div>`
        : "";

      return `
        <div class="gw-ut-card ${isSelected ? "active" : ""}">
          <div class="row-between" style="gap:6px;">
            <div class="row" style="gap:6px; min-width:0;">
              <span class="topo-tag lan">urltest</span>
              <strong class="mono" style="overflow:hidden; text-overflow:ellipsis;">${esc(g.tag)}</strong>
            </div>
            <span class="bento-pill">${countPill}</span>
          </div>
          <div class="muted mono" style="font-size:11px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${esc(ruleLbl + (g.exclude ? ` | !${g.exclude}` : ""))}">${esc(ruleLbl)}${g.exclude ? ` · !${esc(g.exclude)}` : ""}${g.final ? ` · final:${esc(g.final)}` : ""}</div>
          ${emptyWarn}
          <div class="gw-ut-status mono" title="${esc(nowNode || "")}">${statusHtml}</div>
          <div class="gw-ut-actions">
            <button type="button" class="btn ${isSelected ? "btn-ok" : "btn-secondary"} btn-sm" onclick="window._selectGwNode('${escJsStr(g.tag)}')">${L("选用", "Use")}</button>
            <button type="button" class="btn btn-secondary btn-sm" id="btnTestGrp-${idx}" onclick="window._testGwGroup(${idx})">${L("测速", "Test")}</button>
            <button type="button" class="btn btn-secondary btn-sm" onclick="window._editGwGroup(${idx})">${L("编辑", "Edit")}</button>
            ${idx > 0 ? `<button type="button" class="btn btn-danger btn-sm" onclick="window._delGwGroup(${idx})">${L("删除", "Del")}</button>` : ""}
          </div>
        </div>`;
    }).join("");
  }

  function getFilteredGwNodes() {
    const nodes = (gwProfile && gwProfile.nodes) || [];
    const sfEl = wsEl("gwNodeSubFilter", "mrNodeSubFilter");
    const srEl = wsEl("gwNodeSearch", "mrNodeSearch");
    const pfEl = wsEl("gwNodeProtoFilter", "mrNodeProtoFilter");
    const pf = (pfEl && pfEl.value) || "all";
    const srcFilter = (sfEl && sfEl.value) || "all";
    const q = (srEl && srEl.value || "").trim().toLowerCase();
    return nodes.map((n, idx) => ({ n, idx })).filter(({ n }) => {
      if (pf !== "all" && String(n.type || "") !== pf) return false;
      if (srcFilter === "manual" && n.sub_id) return false;
      if (srcFilter !== "all" && srcFilter !== "manual" && n.sub_id !== srcFilter) return false;
      if (!q) return true;
      return `${n.tag || ""} ${n.type || ""} ${n.server || ""}`.toLowerCase().includes(q);
    });
  }

  // Phase 1.5 (doona-lite parity): source-group header rows in the node table.
  function gwNodeGroupHeaderHtml(groupKey, subMap, count) {
    if (groupKey === "manual") {
      return `<tr class="gw-node-grp-head"><td colspan="8"><strong>${esc(L("手动 / 粘贴节点", "Manually added"))}</strong> <span class="muted" style="font-size:11px;">(${count})</span></td></tr>`;
    }
    const sid = groupKey.slice(4);
    return `<tr class="gw-node-grp-head"><td colspan="8"><strong>${esc(subMap[sid] || sid)}</strong> <span class="muted" style="font-size:11px;">(${count})</span> <span class="muted" style="font-size:11px;">· ${esc(L("订阅节点随订阅更新自动刷新", "refreshed with the subscription"))}</span></td></tr>`;
  }

  function renderGwNodesTable() {
    if (!gwProfile) return;
    const eng = currentGwEngine();
    const selTag = gwProfile.groups.selector_tag || "proxy";
    const utGroups = gwProfile.urltest_groups || [];
    const utTags = utGroups.map((g) => g.tag).filter(Boolean);
    const tl = gwTelemetry || { nodes: {}, group_now: {} };
    const nodes = gwProfile.nodes || [];
    const subMap = {};
    (gwProfile.subscriptions || []).forEach((s) => { subMap[s.id] = s.name; });

    const totalPill = wsEl("gwNodeTotalPill", "mrNodeTotalPill");
    const selTagLbl = wsEl("gwSelTagLbl", "mrSelTagLbl");
    const selActivePill = wsEl("gwSelActivePill", "mrSelActivePill");
    const selQuickPick = wsEl("gwSelQuickPick", "mrSelQuickPick");
    if (totalPill) totalPill.textContent = String(nodes.length);
    if (selTagLbl) selTagLbl.textContent = selTag;
    const activeSel = tl.selected_now || gwProfile.groups.selector_default || utTags[0] || "auto";
    if (selActivePill) selActivePill.textContent = activeSel;

    const selMembers = [...utTags, ...nodes.filter((n) => n.enabled !== false && n.in_selector !== false && n.type !== "shadowtls").map((n) => n.tag), "direct"];
    const uniqueSel = Array.from(new Set(selMembers.filter(Boolean)));
    if (selQuickPick) {
      selQuickPick.innerHTML = uniqueSel.map((tg) =>
        `<option value="${esc(tg)}" ${tg === activeSel ? "selected" : ""}>${esc(tg)}</option>`
      ).join("");
    }

    renderGwUrltestGroups();
    updateGwBatchBar();

    const tbody = wsEl("gwNodeBody", "mrNodeBody");
    if (!tbody) return;
    const filtered = getFilteredGwNodes();

    // Phase 1.5: result counter (doona shows "125 results").
    const rcEl = wsEl("gwNodeResultCount", "mrNodeResultCount");
    if (rcEl) {
      const filtering = filtered.length !== nodes.length;
      rcEl.textContent = filtering
        ? L(`${filtered.length} / ${nodes.length} 个节点`, `${filtered.length} / ${nodes.length} nodes`)
        : L(`${nodes.length} 个节点`, `${nodes.length} nodes`);
      rcEl.title = L("当前筛选命中 / 节点总数", "matches under current filters / total nodes");
    }

    // Phase 1.5: group counts for the source-group headers.
    const groupCounts = {};
    filtered.forEach(({ n }) => {
      const k = n.sub_id ? `sub:${n.sub_id}` : "manual";
      groupCounts[k] = (groupCounts[k] || 0) + 1;
    });

    const selAllEl = wsEl("gwNodeSelAll", "mrNodeSelAll");
    if (selAllEl) {
      selAllEl.checked = filtered.length > 0 && filtered.every(({ n }) => gwNodeSelectedSet.has(n.tag));
    }

    if (!filtered.length) {
      tbody.innerHTML = `<tr><td colspan="8" class="muted">${nodes.length
        ? L("没有匹配的节点。", "No matching nodes.")
        : L("尚无出口节点 — 添加订阅或粘贴节点链接导入后，可在上方测速组中自由组合。", "No outbound nodes yet — add a subscription or paste share URIs, then compose groups above.")}</td></tr>`;
      return;
    }

    const bestOfSet = new Set(Object.values(tl.group_now || {}).filter(Boolean));
    if (tl.urltest_now) bestOfSet.add(tl.urltest_now);

    const rowHtmls = [];
    let lastGroupKey = null;
    filtered.forEach(({ n, idx }) => {
      const groupKey = n.sub_id ? `sub:${n.sub_id}` : "manual";
      if (groupKey !== lastGroupKey) {
        lastGroupKey = groupKey;
        rowHtmls.push(gwNodeGroupHeaderHtml(groupKey, subMap, groupCounts[groupKey] || 0));
      }
      const isEnabled = n.enabled !== false;
      const compat = isNodeCompatWithEngine(n.type, eng);
      const nt = (tl.nodes && tl.nodes[n.tag]) || {};
      const isSelected = activeSel === n.tag;
      const isUrlBest = bestOfSet.has(n.tag);
      const isBatchPicked = gwNodeSelectedSet.has(n.tag);

      let stateBadge = `<span class="badge">${L("待测", "Idle")}</span>`;
      if (!isEnabled) {
        stateBadge = `<span class="badge warn">${L("已停用", "Disabled")}</span>`;
      } else if (isSelected) {
        stateBadge = `<span class="badge ok">${L("当前出口", "Active")}</span>`;
      } else if (nt.test_status === "timeout") {
        stateBadge = `<span class="badge err">${L("超时", "Timeout")}</span>`;
      } else if (nt.alive || (typeof nt.delay_ms === "number" && nt.delay_ms > 0)) {
        stateBadge = `<span class="badge ok">${L("在线", "Online")}</span>`;
      }

      let delayHtml = `<span class="muted mono">-</span>`;
      if (typeof nt.delay_ms === "number" && nt.delay_ms > 0) {
        const cls = nt.delay_ms < 120 ? "gw-delay-ok" : (nt.delay_ms < 350 ? "gw-delay-warn" : "gw-delay-err");
        const mTag = nt.delay_mode === "tcping" ? ` <span class="muted" style="font-size:10px;">(TCP)</span>` : "";
        delayHtml = `<span class="mono ${cls}">${nt.delay_ms} ms</span>${mTag}`;
      } else if (nt.test_status === "timeout") {
        delayHtml = `<span class="mono gw-delay-err">${L("超时", "timeout")}</span>`;
      }

      const up = Number(nt.upload || 0);
      const dn = Number(nt.download || 0);
      const trafficHtml = (up > 0 || dn > 0)
        ? `<span class="mono" style="font-size:11.5px;">↓ ${fmtSize(dn)} / ↑ ${fmtSize(up)}</span>`
        : `<span class="muted mono" style="font-size:11.5px;">0 B / 0 B</span>`;

      const metaParts = [];
      if (n.server) metaParts.push(`${n.server}:${n.server_port || ""}`);
      if (n.type === "shadowtls" && n.version) metaParts.push(`v${n.version}`);
      if (n.detour) metaParts.push(`via:${n.detour}`);
      if (n.camouflage_host) metaParts.push(`SNI:${n.camouflage_host}`);
      if (n.tls && n.tls.enabled) metaParts.push(n.tls.reality && n.tls.reality.enabled ? "Reality" : "TLS");
      if (n.transport && n.transport.type) metaParts.push(n.transport.type);
      if (n.flow) metaParts.push(n.flow);
      if (n.sub_id && subMap[n.sub_id]) metaParts.push(subMap[n.sub_id]);

      const compatWarnTag = compat ? "" : `<span class="badge warn" title="${esc(L(`当前引擎 ${eng} 不支持 ${n.type}`, `${eng} does not support ${n.type}`))}">${L("不兼容", "Skip")}</span>`;
      const bestTag = isUrlBest ? `<span class="topo-tag lan" style="font-size:10px;">fastest</span>` : "";

      // Phase 1.5 hotfix: the row body lives inside filtered.forEach — pushing
      // to rowHtmls (the old `return` was map-era code whose value forEach
      // discards, which once left only group headers rendered).
      rowHtmls.push(`
        <tr style="${isEnabled ? "" : "opacity:0.55;"}">
          <td class="no-label gw-td-pick"><label class="gw-cb-wrap" title="${esc(L("批量选中", "Select for batch"))}"><input type="checkbox" class="gw-node-pick" data-tag="${esc(n.tag)}" aria-label="${esc(L("选中节点", "Select node"))} ${esc(n.tag)}" ${isBatchPicked ? "checked" : ""}></label></td>
          <td class="no-label gw-td-on"><label class="gw-cb-wrap"><input type="checkbox" ${isEnabled ? "checked" : ""} onchange="window._toggleGwNodeGrp(${idx},'enabled',this.checked)"><span class="gw-cb-lbl">${L("启用节点", "Enabled")}</span></label></td>
          <td class="no-label gw-td-sel"><label class="gw-cb-wrap"><input type="checkbox" ${n.in_selector !== false ? "checked" : ""} onchange="window._toggleGwNodeGrp(${idx},'in_selector',this.checked)"><span class="gw-cb-lbl">${L("手动选择", "Selector")}</span></label></td>
          <td class="gw-td-node" data-label="${esc(L("节点 / 协议", "Node / Protocol"))}">
            <div class="row gw-node-title-row" style="gap:6px; flex-wrap:wrap;">
              <strong class="mono">${esc(n.tag)}</strong>
              <span class="topo-tag">${esc(n.type)}</span>
              ${bestTag}${compatWarnTag}
            </div>
            <div class="muted mono gw-node-meta">${esc(metaParts.join(" · ") || "-")}</div>
          </td>
          <td class="gw-td-state" data-label="${esc(L("状态", "State"))}">${stateBadge}</td>
          <td class="gw-td-delay" data-label="${esc(L("延迟", "Delay"))}">${delayHtml}</td>
          <td class="gw-td-traffic" data-label="${esc(L("累积流量", "Traffic"))}">${trafficHtml}</td>
          <td class="no-label gw-td-acts">
            <div class="iface-actions">
              <button type="button" class="btn ${isSelected ? "btn-ok" : "btn-secondary"} btn-sm" onclick="window._selectGwNode('${escJsStr(n.tag)}')" ${isEnabled && compat && n.type !== "shadowtls" ? "" : "disabled"}>${L("选用", "Use")}</button>
              <button type="button" class="btn btn-secondary btn-sm" onclick="window._testGwNode(${idx})">${L("测速", "Test")}</button>
              <button type="button" class="btn btn-secondary btn-sm" onclick="${isMrEngine() ? `window._editMrNode(${idx})` : `window._editSbOut(${idx})`}">${L("编辑", "Edit")}</button>
              <button type="button" class="btn btn-danger btn-sm" onclick="window._delSbOut(${idx})">${L("删除", "Delete")}</button>
            </div>
          </td>
        </tr>`);
    });
    tbody.innerHTML = rowHtmls.join("");

    tbody.querySelectorAll(".gw-node-pick").forEach((cb) => {
      cb.addEventListener("change", () => {
        const tg = cb.dataset.tag;
        if (cb.checked) gwNodeSelectedSet.add(tg);
        else gwNodeSelectedSet.delete(tg);
        updateGwBatchBar();
        if (selAllEl) {
          selAllEl.checked = filtered.length > 0 && filtered.every(({ n }) => gwNodeSelectedSet.has(n.tag));
        }
      });
    });
  }

  function renderGatewayPipeline() {
    if (!gwProfile) gwProfile = ensureGwProfile({});
    const p = gwProfile;
    const eng = currentGwEngine();

    // Fixed Transparent Mode Bar
    const lanIface = (p.transparent && p.transparent.lan_iface) || "auto";
    const autoTproxyNft = !p.transparent || p.transparent.auto_tproxy_nft !== false;
    const proxyLocal = !!(p.transparent && p.transparent.proxy_local);
    const ebpfCleanFw = !p.transparent || p.transparent.ebpf_clean_fw !== false;
    const isEbpf = eng === "mirage-rs" || eng === "sing-box-ebpf";
    const fwSt = (gwOverview && gwOverview.fw_state) || {};
    if ($("gwAutoTproxyNftWrap")) $("gwAutoTproxyNftWrap").classList.toggle("hidden", isEbpf);
    if ($("gwProxyLocalWrap")) $("gwProxyLocalWrap").classList.toggle("hidden", eng === "sing-box-ebpf" || (eng === "sing-box" && !autoTproxyNft));
    if ($("gwEbpfCleanFwWrap")) $("gwEbpfCleanFwWrap").classList.toggle("hidden", !isEbpf);
    if ($("gwAutoTproxyNft")) $("gwAutoTproxyNft").checked = autoTproxyNft;
    if ($("gwProxyLocal")) $("gwProxyLocal").checked = proxyLocal;
    if ($("gwEbpfCleanFw")) $("gwEbpfCleanFw").checked = ebpfCleanFw;
    if ($("gwFixedModeBadge")) {
      const attachedIfaces = (fwSt.sb_ebpf_ifaces || []).join(",");
      const effIface = (lanIface === "auto" && attachedIfaces) ? `auto \u2192 ${attachedIfaces}` : lanIface;
      if (eng === "sing-box-ebpf") {
        $("gwFixedModeBadge").textContent = L(`sing-box eBPF (${effIface}) · 零防火墙`, `sing-box eBPF (${effIface}) · Zero FW`);
      } else if (eng === "mirage-rs") {
        $("gwFixedModeBadge").textContent = L(`Mirage eBPF (${effIface}) · 零防火墙`, `Mirage eBPF (${effIface}) · Zero FW`);
      } else {
        $("gwFixedModeBadge").textContent = autoTproxyNft
          ? L("TPROXY :7893 (自动 nftables)", "TPROXY :7893 (Auto nftables)")
          : L("TPROXY :7893 (手动 nftables)", "TPROXY :7893 (Manual nftables)");
      }
      if (isEbpf) {
        const tips = [];
        if (eng === "sing-box-ebpf" && fwSt.sb_ebpf_active) {
          tips.push(L(`内核 eBPF 已挂载: ${(fwSt.sb_ebpf_ifaces || []).join(",")}`, `Kernel eBPF attached: ${(fwSt.sb_ebpf_ifaces || []).join(",")}`));
          if (fwSt.sb_ebpf_fakeip_range) tips.push(`FakeIP: ${fwSt.sb_ebpf_fakeip_range}`);
        }
        if (fwSt.ebpf_fw_trimmed) {
          const items = [...(fwSt.ebpf_removed_tables || []), ...(fwSt.ebpf_removed_chains || []), ...(fwSt.ebpf_removed_rules || [])];
          tips.push(L(`已关闭冗余防火墙: ${items.join("; ")}`, `Auto-disabled FW: ${items.join("; ")}`));
        }
        $("gwFixedModeBadge").title = tips.join(" | ");
      } else {
        $("gwFixedModeBadge").title = fwSt.tproxy_table_active
          ? L("table inet appliance_proxy 已生效", "table inet appliance_proxy active")
          : L("table inet appliance_proxy 未加载", "table inet appliance_proxy inactive");
      }
    }
    if ($("gwLanDnsOn")) $("gwLanDnsOn").checked = !!(p.transparent && p.transparent.lan_dns_enabled);
    if ($("gwLanIface")) $("gwLanIface").value = lanIface;
    if ($("gwDnsDirect")) $("gwDnsDirect").value = (p.dns.direct_servers || ["223.5.5.5"]).join(", ");
    if ($("gwDnsRemote")) $("gwDnsRemote").value = p.dns.remote_server || "1.1.1.1";
    if ($("gwDnsRemoteType")) $("gwDnsRemoteType").value = p.dns.remote_type || "https";
    if ($("gwDnsStrategy")) $("gwDnsStrategy").value = p.dns.strategy || "";
    if ($("gwDnsFakeip")) {
      $("gwDnsFakeip").checked = !!p.dns.fakeip_enabled;
      $("gwDnsFakeip").disabled = false;
    }
    if ($("gwDnsFakeipRange")) $("gwDnsFakeipRange").value = p.dns.fakeip_range || "198.18.0.0/15";
    if ($("gwDnsMirrorRoute")) $("gwDnsMirrorRoute").checked = p.dns.mirror_route_rules !== false;
    if ($("gwDnsAutoCls")) $("gwDnsAutoCls").checked = p.dns.auto_classify !== false;
    if ($("gwDnsCache")) $("gwDnsCache").checked = p.dns.cache_enabled !== false;

    // Toggle dedicated sing-box vs Mirage-rs management workspaces & engine-specific DNS controls
    const isMr = eng === "mirage-rs";
    if ($("gwSingboxWorkspace")) $("gwSingboxWorkspace").classList.toggle("hidden", isMr);
    if ($("gwMirageWorkspace")) $("gwMirageWorkspace").classList.toggle("hidden", !isMr);
    if ($("gwDnsRemoteTypeWrap")) $("gwDnsRemoteTypeWrap").classList.toggle("hidden", isMr);
    if ($("gwDnsMirrorRouteWrap")) $("gwDnsMirrorRouteWrap").classList.toggle("hidden", isMr);
    if ($("gwDnsAutoClsWrap")) $("gwDnsAutoClsWrap").classList.toggle("hidden", !isMr);

    // Section 1: Subscriptions, Groups & Nodes
    renderGwSubscriptions();
    renderGwNodesTable();
    renderGwTelemetryHeader();

    // Section 2: Routing & Rule Sets (sing-box vs Mirage-rs)
    const visibleRules = (p.route.rules || []).map((r, idx) => ({ r, idx }))
      .filter(({ r }) => !["sniff", "hijack-dns"].includes(String(r.kind || r.action || "").toLowerCase()));
    const rulePill = wsEl("gwRuleTotalPill", "mrRuleTotalPill");
    if (rulePill) rulePill.textContent = String(visibleRules.length);

    const utTags = (p.urltest_groups || []).map((g) => g.tag).filter(Boolean);
    const allOutTags = Array.from(new Set([
      p.groups.selector_tag || "proxy",
      ...utTags,
      "direct",
      ...(isMr ? ["block"] : []),
      ...(p.nodes || []).filter((n) => n.type !== "shadowtls").map((n) => n.tag),
    ].filter(Boolean)));
    const routeFinalEl = wsEl("sbRouteFinal", "mrRouteFinal");
    if (routeFinalEl) {
      const curF = p.route.final || p.groups.selector_tag || "proxy";
      routeFinalEl.innerHTML = allOutTags.map((tg) =>
        `<option value="${esc(tg)}" ${tg === curF ? "selected" : ""}>${esc(L("默认", "Default"))}: ${esc(tg)}</option>`
      ).join("");
    }

    const routeBody = wsEl("sbRouteBody", "mrRouteBody");
    if (routeBody) {
      routeBody.innerHTML = visibleRules.length ? visibleRules.map(({ r, idx }, dispIdx) => {
        const conds = [];
        const fullConds = [];
        const keys = isMr
          ? ["geosite", "geoip", "domain_suffix", "domain", "domain_keyword", "domain_regex", "ip_cidr", "port", "inbound"]
          : ["protocol", "inbound", "domain", "domain_suffix", "domain_keyword", "domain_regex", "ip_cidr", "port", "rule_set", "geosite", "geoip"];
        keys.forEach((k) => {
          const v = r[k];
          if (v !== undefined && v !== null && v !== "" && (!Array.isArray(v) || v.length)) {
            if (Array.isArray(v) && v.length > 3) {
              conds.push(`${k}=${v.slice(0, 3).join(",")} (+${v.length - 3})`);
              fullConds.push(`${k}=${v.join(", ")}`);
            } else {
              const s = Array.isArray(v) ? v.join(",") : String(v);
              conds.push(`${k}=${s}`);
              fullConds.push(`${k}=${s}`);
            }
          }
        });
        if (r.ip_is_private) { conds.push("ip_is_private"); fullConds.push("ip_is_private"); }
        const kind = r.kind || r.action || "route";
        const isBlk = kind === "reject" || r.outbound === "block";
        const actStr = isBlk
          ? (isMr ? "→ block" : (r.reject_method === "drop" ? "reject (drop)" : "reject (block)"))
          : (kind === "route" ? `→ ${r.outbound || "proxy"}` : kind);
        const tagCls = isBlk ? "wan" : (r.outbound === "direct" ? "lan" : "vm");
        const editFn = isMr ? `window._editMrRule(${idx})` : `window._editSbRule(${idx})`;
        return `
          <tr>
            <td class="mono muted">${dispIdx + 1}</td>
            <td data-label="${esc(L("匹配条件", "Match"))}" class="mono" style="font-size:12px;" title="${esc(fullConds.join(" · "))}">${esc(conds.join(" · ") || L("(全部匹配)", "(match all)"))}</td>
            <td data-label="${esc(L("动作 / 出口", "Action"))}"><span class="topo-tag ${tagCls}">${esc(actStr)}</span></td>
            <td class="no-label">
              <div class="iface-actions">
                <button type="button" class="btn btn-secondary btn-sm" onclick="window._moveSbRule(${idx},-1)" ${dispIdx === 0 ? "disabled" : ""}>↑</button>
                <button type="button" class="btn btn-secondary btn-sm" onclick="window._moveSbRule(${idx},1)" ${dispIdx === visibleRules.length - 1 ? "disabled" : ""}>↓</button>
                <button type="button" class="btn btn-secondary btn-sm" onclick="${editFn}">${L("编辑", "Edit")}</button>
                <button type="button" class="btn btn-danger btn-sm" onclick="window._delSbRule(${idx})">${L("删除", "Delete")}</button>
              </div>
            </td>
          </tr>`;
      }).join("") : `<tr><td colspan="4" class="muted">${L("暂无分流规则，所有流量将走上方默认出口。", "No routing rules — all traffic uses the default outbound.")}</td></tr>`;
    }

    const rsList = p.route.rule_sets || [];
    if ($("gwRuleSetWrap")) $("gwRuleSetWrap").classList.toggle("hidden", rsList.length === 0);
    if ($("sbRuleSetBody")) {
      $("sbRuleSetBody").innerHTML = rsList.map((rs, idx) => `
        <tr>
          <td data-label="${esc(L("标签", "Tag"))}" class="mono"><strong>${esc(rs.tag || "-")}</strong></td>
          <td data-label="${esc(L("类型", "Type"))}" class="mono">${esc(rs.type || "remote")} / ${esc(rs.format || "binary")}</td>
          <td data-label="${esc(L("地址 / 路径", "URL / Path"))}" class="mono" style="font-size:11.5px; word-break:break-all;">${esc(rs.url || rs.path || "-")}</td>
          <td class="no-label">
            <div class="iface-actions">
              <button type="button" class="btn btn-secondary btn-sm" onclick="window._editSbRs(${idx})">${L("编辑", "Edit")}</button>
              <button type="button" class="btn btn-danger btn-sm" onclick="window._delSbRs(${idx})">${L("删除", "Delete")}</button>
            </div>
          </td>
        </tr>`).join("");
    }

    // Live compatibility notice
    const incompatNodes = (p.nodes || []).filter((n) => !isNodeCompatWithEngine(n.type, eng));
    const localWarns = [];
    if (incompatNodes.length) {
      localWarns.push(L(
        `当前引擎 ${eng} 将跳过 ${incompatNodes.length} 个不兼容节点（切换至「sing-box (内核 eBPF)」可同时享受零防火墙 eBPF 与全协议支持）。`,
        `${eng} will skip ${incompatNodes.length} incompatible node(s) — switch to 'sing-box (eBPF)' for zero-firewall eBPF with all protocols.`
      ));
    }
    if (!localWarns.length && gwOverview && Array.isArray(gwOverview.compiled_warnings) && gwOverview.compiled_warnings.length) {
      renderGwCompatWarnings(gwOverview.compiled_warnings);
    } else {
      renderGwCompatWarnings(localWarns);
    }
  }

  // Collapsible DNS Settings panel toggle
  if ($("btnGwToggleDnsAdv")) {
    $("btnGwToggleDnsAdv").addEventListener("click", () => {
      if ($("gwDnsAdvPanel")) $("gwDnsAdvPanel").classList.toggle("hidden");
    });
  }

  // Inline change listeners
  ["gwAutoTproxyNft", "gwProxyLocal", "gwEbpfCleanFw", "gwLanDnsOn", "gwLanIface", "gwDnsDirect", "gwDnsRemote", "gwDnsRemoteType", "gwDnsStrategy",
    "gwDnsFakeip", "gwDnsFakeipRange", "gwDnsMirrorRoute", "gwDnsAutoCls", "gwDnsCache", "sbRouteFinal", "mrRouteFinal"
  ].forEach((id) => {
    const el = $(id);
    if (el) el.addEventListener("change", () => {
      gwProfileDirty = true;
      collectInlineProfileFields();
      if (id === "gwLanIface" || id === "gwAutoTproxyNft" || id === "gwEbpfCleanFw") renderGatewayPipeline();
    });
  });
  if ($("gwNodeSearch")) $("gwNodeSearch").addEventListener("input", renderGwNodesTable);
  if ($("gwNodeSubFilter")) $("gwNodeSubFilter").addEventListener("change", renderGwNodesTable);
  if ($("gwNodeProtoFilter")) $("gwNodeProtoFilter").addEventListener("change", renderGwNodesTable);
  if ($("mrNodeSearch")) $("mrNodeSearch").addEventListener("input", renderGwNodesTable);
  if ($("mrNodeSubFilter")) $("mrNodeSubFilter").addEventListener("change", renderGwNodesTable);
  if ($("mrNodeProtoFilter")) $("mrNodeProtoFilter").addEventListener("change", renderGwNodesTable);

  // --- Telemetry Poller ---
  async function pollGwTelemetry() {
    try {
      const eng = currentGwEngine();
      const tl = await api(`/api/proxy/telemetry?engine=${encodeURIComponent(eng)}`);
      gwTelemetry = tl || gwTelemetry;
      if ($("gwProxyBadge")) {
        $("gwProxyBadge").textContent = tl.active_engine || "none";
        $("gwProxyBadge").className = "badge " + (tl.running ? "ok" : "warn");
      }
      renderGwTelemetryHeader();
      renderGwNodesTable();
      if (activeTab === "gateway" && activeSub.gateway === "gw-simple") {
        renderSrActivePrimaryLine();
        renderSrGroupsSection();
      }
    } catch (_) {}
  }

  function startGwTelemetryPoller() {
    Pollers.start("gwTel", {
      fn: pollGwTelemetry,
      intervalMs: 5000,
      immediate: true,
      isActive: () => activeTab === "gateway" && (activeSub.gateway === "gw-proxy" || activeSub.gateway === "gw-simple"),
    });
  }
  if ($("btnGwRefreshTel")) $("btnGwRefreshTel").addEventListener("click", pollGwTelemetry);
  if ($("btnMrRefreshTel")) $("btnMrRefreshTel").addEventListener("click", pollGwTelemetry);

  // ================= Batch 3: Gateway Activity & Observability =================
  // #1 live connections · #2 routing trace · #4 LAN devices/aliases & per-device
  // overrides · #6 static DNS hosts + Tier 2 ruleset cache · #8 BIRD bypass view.

  function loadGwActivity() {
    return Promise.allSettled([loadGwDevices(), loadGwConnections()]);
  }

  function startGwActivityPoller() {
    Pollers.start("gw-activity", {
      intervalMs: 3000,
      pauseWhenHidden: true,
      isActive: () => activeTab === "gateway" && activeSub.gateway === "gw-activity" && !gwConnPaused,
      fn: () => loadGwActivity(),
    });
  }

  // ---- #2: routing decision trace (dry-run simulator) ----
  async function runGwTrace() {
    if (gwTraceBusy) return;
    const resEl = $("gwTraceResult");
    if (!resEl) return;
    const target = (($("gwTraceTarget") && $("gwTraceTarget").value) || "").trim();
    if (!target) {
      showToast("warn", L("请输入域名、IP 或 URL。", "Enter a domain, IP or URL."));
      return;
    }
    gwTraceBusy = true;
    const btn = $("btnGwTrace");
    if (btn) btn.disabled = true;
    try {
      const r = await api("/api/proxy/routing/trace", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target,
          source_ip: (($("gwTraceSource") && $("gwTraceSource").value) || "").trim(),
          engine: currentGwEngine(),
        }),
      });
      renderGwTrace(r);
    } catch (e) {
      resEl.innerHTML = `<div class="alert err show">${escHtml(t("gw_trace_failed"))}: ${escHtml((e && e.message) || String(e))}</div>`;
    } finally {
      gwTraceBusy = false;
      if (btn) btn.disabled = false;
    }
  }

  function renderGwTrace(r) {
    const resEl = $("gwTraceResult");
    if (!resEl || !r) return;
    const bird = (r.bird && typeof r.bird === "object") ? r.bird : {};
    const parts = [];
    parts.push(`<span class="badge ok">${escHtml(t("gw_trace_final"))}: <b class="mono">${escHtml(String(r.final_outbound || "-"))}</b></span>`);
    if (r.effective_node) {
      parts.push(`<span class="bento-pill">${escHtml(t("gw_trace_effective"))}: <b class="mono">${escHtml(String(r.effective_node))}</b></span>`);
    }
    if (bird.checked) {
      const actCls = bird.matched ? "warn" : "ok";
      const prefixLbl = (bird.matched && bird.prefix) ? ` · ${escHtml(String(bird.prefix))}` : "";
      parts.push(`<span class="badge ${actCls}">${escHtml(t("gw_trace_bird_action"))}: ${escHtml(String(bird.action || "-"))}${prefixLbl}</span>`);
      parts.push(`<span class="bento-pill">${escHtml(bird.bird_enabled ? t("gw_trace_bird_on") : t("gw_trace_bird_off"))}</span>`);
    }
    if (r.dns_host_match && Array.isArray(r.dns_host_match.ips)) {
      parts.push(`<span class="badge ok">${escHtml(t("gw_trace_dns_hit"))}: ${escHtml(r.dns_host_match.ips.join(", "))}</span>`);
    }
    const steps = Array.isArray(r.steps) ? r.steps : [];
    const warnings = Array.isArray(r.warnings) ? r.warnings : [];
    resEl.innerHTML = `
      <div class="gw-trace-verdict">${parts.join("")}</div>
      ${steps.length ? `<div class="lbl" style="margin:10px 0 6px;">${escHtml(t("gw_trace_steps"))}</div>
      <div class="gw-trace-steps">${steps.map((s) => `
        <div class="gw-trace-step ${s.matched ? "is-hit" : "is-miss"}">
          <span class="gw-trace-step-stage mono">${escHtml(String(s.stage || ""))}</span>
          <span class="gw-trace-step-state">${s.matched ? "✓" : "–"}</span>
          <span class="gw-trace-step-detail">${escHtml(String(s.detail || ""))}</span>
          ${s.outbound ? `<span class="bento-pill mono">${escHtml(String(s.outbound))}</span>` : ""}
        </div>`).join("")}</div>` : ""}
      ${warnings.length ? `<div class="lbl" style="margin:10px 0 6px;">${escHtml(t("gw_trace_warnings"))}</div>${warnings.map((w) => `<div class="gw-trace-warn-item">${escHtml(String(w))}</div>`).join("")}` : ""}
    `;
  }

  // ---- #1: live connections table + one-click close ----
  async function loadGwConnections(force) {
    if (gwConnPaused && !force) return;
    try {
      const params = new URLSearchParams({
        limit: "200",
        q: (($("gwConnSearch") && $("gwConnSearch").value) || "").trim(),
        outbound: (($("gwConnOutFilter") && $("gwConnOutFilter").value) || "").trim(),
        source_ip: (($("gwConnSrcFilter") && $("gwConnSrcFilter").value) || "").trim(),
        engine: currentGwEngine(),
      });
      const data = await api(`/api/proxy/connections?${params.toString()}`);
      gwConnsData = (data && typeof data === "object") ? data : {};
      renderGwConns();
    } catch (_) { /* poller-safe: keep the last rendered table */ }
  }

  function renderGwConns() {
    const tbody = $("gwConnsBody");
    if (!tbody) return;
    const d = gwConnsData || {};
    const conns = Array.isArray(d.connections) ? d.connections : [];
    const cnt = $("gwConnsCount");
    if (cnt) cnt.textContent = String(d.filtered_count != null ? d.filtered_count : conns.length);
    const totals = $("gwConnsTotals");
    if (totals) {
      totals.textContent = conns.length
        ? `↑ ${fmtSize(d.upload_total || 0)} · ↓ ${fmtSize(d.download_total || 0)}`
        : "";
    }
    const outBounds = Array.isArray(d.outbounds) ? d.outbounds : [];
    const outSel = $("gwConnOutFilter");
    if (outSel) {
      const prev = outSel.value;
      outSel.innerHTML = [`<option value="">${escHtml(t("gw_conns_out_all"))}</option>`]
        .concat(outBounds.map((o) => `<option value="${escHtml(String(o))}">${escHtml(String(o))}</option>`)).join("");
      outSel.value = (prev && outBounds.includes(prev)) ? prev : "";
    }
    const sources = Array.isArray(d.sources) ? d.sources : [];
    const srcSel = $("gwConnSrcFilter");
    if (srcSel) {
      const prev = srcSel.value;
      srcSel.innerHTML = [`<option value="">${escHtml(t("gw_conns_src_all"))}</option>`]
        .concat(sources.map((o) => `<option value="${escHtml(String(o))}">${escHtml(String(o))}</option>`)).join("");
      srcSel.value = (prev && sources.includes(prev)) ? prev : "";
    }
    if (!conns.length) {
      const emptyKey = d.running ? "gw_conns_empty" : "gw_conns_engine_stopped";
      tbody.innerHTML = `<tr><td colspan="6" class="muted" style="text-align:center; padding:18px 8px;">${escHtml(t(emptyKey))}</td></tr>`;
      return;
    }
    tbody.innerHTML = conns.map((c) => {
      const srcIp = String(c.source_ip || "-");
      const alias = String(c.device_alias || "");
      const host = String(c.host || "");
      const port = c.dst_port ? `:${c.dst_port}` : "";
      const target = host ? `${host}${port}` : `${String(c.dst_ip || "-")}${port}`;
      const node = String(c.node || "");
      const ob = String(c.outbound || "-");
      return `<tr>
        <td data-label="${escHtml(t("gw_conns_col_source"))}"><div class="mono">${escHtml(srcIp)}${c.source_port ? `:${escHtml(String(c.source_port))}` : ""}</div>${alias ? `<div class="gw-dev-alias-line">${escHtml(alias)}</div>` : ""}</td>
        <td data-label="${escHtml(t("gw_conns_col_target"))}" class="mono" style="word-break:break-all;">${escHtml(target)}</td>
        <td data-label="${escHtml(t("gw_conns_col_rule"))}">${escHtml(String(c.rule || "-"))}</td>
        <td data-label="${escHtml(t("gw_conns_col_outbound"))}" class="mono">${escHtml(ob)}${node && node !== c.outbound ? ` → ${escHtml(node)}` : ""}</td>
        <td data-label="${escHtml(t("gw_conns_col_traffic"))}" class="mono">↑ ${escHtml(fmtSize(c.upload || 0))} · ↓ ${escHtml(fmtSize(c.download || 0))}</td>
        <td data-label="" class="no-label" style="text-align:right;">${c.id ? `<button type="button" class="btn btn-danger btn-sm" data-conn-close="${escHtml(String(c.id))}" title="${escHtml(L("断开此连接", "Close this connection"))}">✕</button>` : ""}</td>
      </tr>`;
    }).join("");
    tbody.querySelectorAll("[data-conn-close]").forEach((btn) => {
      btn.addEventListener("click", () => closeGwConn(btn.dataset.connClose));
    });
  }

  async function closeGwConn(id) {
    if (!id) return;
    try {
      const r = await api("/api/proxy/connections/close", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id, engine: currentGwEngine() }),
      });
      showToast("ok", L(`已断开 ${Number(r.closed) || 0} 条连接。`, `Closed ${Number(r.closed) || 0} connection(s).`));
      await loadGwConnections(true);
    } catch (e) { showToast("err", (e && e.message) || String(e)); }
  }

  function updateGwConnCloseAllLabel() {
    const btn = $("btnGwConnCloseAll");
    if (!btn) return;
    const ob = (($("gwConnOutFilter") && $("gwConnOutFilter").value) || "").trim();
    const sip = (($("gwConnSrcFilter") && $("gwConnSrcFilter").value) || "").trim();
    btn.textContent = (ob || sip) ? t("gw_conns_close_filtered") : t("gw_conns_close_all");
  }

  function updateGwConnPauseBtn() {
    const btn = $("btnGwConnPause");
    if (!btn) return;
    btn.textContent = gwConnPaused ? t("gw_conns_resume") : t("gw_conns_pause");
  }

  async function closeGwConnsBatch() {
    const ob = (($("gwConnOutFilter") && $("gwConnOutFilter").value) || "").trim();
    const sip = (($("gwConnSrcFilter") && $("gwConnSrcFilter").value) || "").trim();
    const body = { engine: currentGwEngine() };
    if (ob || sip) {
      if (ob) body.group_tag = ob;
      if (sip) body.source_ip = sip;
    } else {
      body.all = true;
    }
    const ok = await confirmAction({
      title: (ob || sip) ? t("gw_conns_close_filtered") : t("gw_conns_close_all"),
      message: L("将立即断开匹配的活动连接，确认继续？", "Matching live connections will be dropped immediately. Continue?"),
      danger: true,
    });
    if (!ok) return;
    try {
      const r = await api("/api/proxy/connections/close", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      showToast("ok", L(`已断开 ${Number(r.closed) || 0} 条连接。`, `Closed ${Number(r.closed) || 0} connection(s).`));
      (Array.isArray(r.errors) ? r.errors : []).forEach((x) => showToast("warn", String(x), 7500));
      await loadGwConnections(true);
    } catch (e) { showToast("err", (e && e.message) || String(e)); }
  }

  // ---- #4: LAN device roster, aliases & trace-source selector ----
  async function loadGwDevices() {
    try {
      const data = await api(`/api/proxy/devices?engine=${encodeURIComponent(currentGwEngine())}`);
      gwDevicesData = (data && typeof data === "object") ? data : {};
      renderGwDevices();
    } catch (_) { /* keep the last roster on transient errors */ }
  }

  function renderGwDevices() {
    const tbody = $("gwDevicesBody");
    if (!tbody) return;
    const devices = (gwDevicesData && Array.isArray(gwDevicesData.devices)) ? gwDevicesData.devices : [];
    const sel = $("gwTraceSource");
    if (sel) {
      const prev = sel.value;
      sel.innerHTML = `<option value="">${escHtml(t("gw_trace_any_device"))}</option>` +
        devices.filter((d) => d && d.ip).map((d) => {
          const lbl = d.alias ? `${d.alias} · ${d.ip}` : String(d.ip);
          return `<option value="${escHtml(String(d.ip))}">${escHtml(lbl)}</option>`;
        }).join("");
      sel.value = (prev && devices.some((d) => d && d.ip === prev)) ? prev : "";
    }
    if (!devices.length) {
      tbody.innerHTML = `<tr><td colspan="8" class="muted" style="text-align:center; padding:18px 8px;">${escHtml(t("gw_devices_empty"))}</td></tr>`;
      return;
    }
    tbody.innerHTML = devices.map((d) => {
      const ip = String(d.ip || "");
      const key = ip || String(d.mac || "");
      const alias = String(d.alias || "");
      const note = String(d.note || "");
      const iface = [String(d.iface || ""), String(d.state || "")].filter(Boolean).join(" · ");
      const domains = Array.isArray(d.top_domains) ? d.top_domains : [];
      return `<tr>
        <td data-label="${escHtml(t("gw_dev_col_alias"))}">${alias ? `<b>${escHtml(alias)}</b>` : `<span class="muted">-</span>`}${note ? `<div class="muted" style="font-size:11px;">${escHtml(note)}</div>` : ""}</td>
        <td data-label="${escHtml(t("gw_dev_col_ip"))}" class="mono">${escHtml(ip || "-")}</td>
        <td data-label="${escHtml(t("gw_dev_col_mac"))}" class="mono">${escHtml(String(d.mac || "-"))}</td>
        <td data-label="${escHtml(t("gw_dev_col_iface"))}" class="mono">${escHtml(iface || "-")}</td>
        <td data-label="${escHtml(t("gw_dev_col_conns"))}" class="mono">${Number(d.active_conns) || 0}</td>
        <td data-label="${escHtml(t("gw_dev_col_traffic"))}" class="mono">↑ ${escHtml(fmtSize(d.upload || 0))} · ↓ ${escHtml(fmtSize(d.download || 0))}</td>
        <td data-label="${escHtml(t("gw_dev_col_domains"))}" class="mono" style="word-break:break-all;">${domains.length ? escHtml(domains.join(", ")) : "-"}</td>
        <td data-label="" class="no-label" style="text-align:right; white-space:nowrap;">
          ${key ? `<button type="button" class="btn btn-secondary btn-sm" data-dev-alias="${escHtml(key)}" data-dev-alias-name="${escHtml(alias)}" data-dev-alias-note="${escHtml(note)}">${escHtml(t("gw_dev_btn_alias"))}</button>` : ""}
          ${ip ? `<button type="button" class="btn btn-secondary btn-sm" data-dev-routing="${escHtml(ip)}">${escHtml(t("gw_dev_btn_routing"))}</button>` : ""}
        </td>
      </tr>`;
    }).join("");
    tbody.querySelectorAll("[data-dev-alias]").forEach((btn) => {
      btn.addEventListener("click", () => openDevAliasModal(btn.dataset.devAlias, btn.dataset.devAliasName, btn.dataset.devAliasNote));
    });
    tbody.querySelectorAll("[data-dev-routing]").forEach((btn) => {
      btn.addEventListener("click", () => gotoDevRouting(btn.dataset.devRouting));
    });
  }

  function gotoDevRouting(ip) {
    const dev = ((gwDevicesData && Array.isArray(gwDevicesData.devices)) ? gwDevicesData.devices : [])
      .find((d) => d && d.ip === ip);
    switchSubTab("gateway", "gw-simple");
    openSrDeviceModal(-1, { ip, alias: (dev && dev.alias) || "" });
  }

  function openDevAliasModal(key, alias, note) {
    devAliasKey = String(key || "");
    if (!devAliasKey) return;
    if ($("devAliasKey")) $("devAliasKey").value = devAliasKey;
    if ($("devAliasName")) $("devAliasName").value = String(alias || "");
    if ($("devAliasNote")) $("devAliasNote").value = String(note || "");
    openModal("modalDevAlias");
  }

  async function saveDevAlias() {
    if (!devAliasKey) return;
    const alias = (($("devAliasName") && $("devAliasName").value) || "").trim();
    const note = (($("devAliasNote") && $("devAliasNote").value) || "").trim();
    try {
      await api("/api/proxy/devices/alias", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ key: devAliasKey, alias, note }),
      });
      window._closeAllModals();
      showToast("ok", alias ? L("设备别名已保存。", "Device alias saved.") : L("设备别名已删除。", "Device alias removed."));
      await loadGwDevices();
      await loadGwConnections(true);
    } catch (e) { showToast("err", (e && e.message) || String(e)); }
  }

  // ---- #4: per-device routing overrides (simple routing draft) ----
  function renderSrDevicesTable() {
    const tbody = $("srDevicesBody");
    const pill = $("srDeviceCountPill");
    if (!srDraft || !tbody) return;
    const devs = Array.isArray(srDraft.device_overrides) ? srDraft.device_overrides : [];
    if (pill) pill.textContent = String(devs.length);
    tbody.textContent = "";
    if (!devs.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 6;
      td.className = "muted";
      td.style.padding = "18px 8px";
      td.style.textAlign = "center";
      td.textContent = L("暂无设备级分流覆写，点击右上角「+ 添加设备」。", "No device overrides yet — click \"+ Device\" at the top right.");
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    devs.forEach((d, idx) => {
      const tr = document.createElement("tr");
      if (d.enabled === false) tr.classList.add("is-disabled");

      const tdOn = document.createElement("td");
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.checked = d.enabled !== false;
      cb.title = L("启用/停用", "Enable / Disable");
      cb.addEventListener("change", () => {
        d.enabled = cb.checked;
        srDirty = true;
        tr.classList.toggle("is-disabled", !cb.checked);
      });
      tdOn.appendChild(cb);
      tr.appendChild(tdOn);

      const tdName = document.createElement("td");
      const nameBtn = document.createElement("button");
      nameBtn.type = "button";
      nameBtn.className = "sr-rule-title";
      nameBtn.textContent = String(d.name || d.id || `#${idx + 1}`);
      nameBtn.addEventListener("click", () => openSrDeviceModal(idx));
      tdName.appendChild(nameBtn);
      if (d.note) {
        const noteEl = document.createElement("div");
        noteEl.className = "muted";
        noteEl.style.fontSize = "11px";
        noteEl.textContent = String(d.note);
        tdName.appendChild(noteEl);
      }
      tr.appendChild(tdName);

      const tdCidr = document.createElement("td");
      tdCidr.className = "mono";
      tdCidr.textContent = (Array.isArray(d.source_ip_cidr) ? d.source_ip_cidr : []).join(", ") || "-";
      tr.appendChild(tdCidr);

      const tdMode = document.createElement("td");
      const mode = String(d.mode || "force") === "default" ? "default" : "force";
      const modeBadge = document.createElement("span");
      modeBadge.className = mode === "force" ? "badge warn" : "badge";
      modeBadge.textContent = mode === "force" ? t("sr_dev_mode_force") : t("sr_dev_mode_default");
      tdMode.appendChild(modeBadge);
      tr.appendChild(tdMode);

      const tdTgt = document.createElement("td");
      tdTgt.className = "mono";
      tdTgt.textContent = String(d.target || "default");
      tr.appendChild(tdTgt);

      const tdAct = document.createElement("td");
      tdAct.style.textAlign = "right";
      tdAct.style.whiteSpace = "nowrap";
      const editBtn = document.createElement("button");
      editBtn.type = "button";
      editBtn.className = "btn btn-secondary btn-sm";
      editBtn.textContent = t("sr_rule_edit");
      editBtn.addEventListener("click", () => openSrDeviceModal(idx));
      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn btn-danger btn-sm";
      delBtn.style.marginLeft = "6px";
      delBtn.textContent = t("sr_rule_delete");
      delBtn.addEventListener("click", () => deleteSrDevice(idx));
      tdAct.appendChild(editBtn);
      tdAct.appendChild(delBtn);
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    });
  }

  function openSrDeviceModal(idx, prefill) {
    srDeviceEditIdx = (Number.isInteger(idx) && idx >= 0) ? idx : -1;
    const devs = (srDraft && Array.isArray(srDraft.device_overrides)) ? srDraft.device_overrides : [];
    const cur = srDeviceEditIdx >= 0 ? (devs[srDeviceEditIdx] || {}) : {};
    const pf = prefill || {};
    const sel = $("srDevPickKnown");
    if (sel) {
      const devices = (gwDevicesData && Array.isArray(gwDevicesData.devices)) ? gwDevicesData.devices : [];
      sel.innerHTML = `<option value="">${escHtml(t("sr_dev_pick_manual"))}</option>` +
        devices.filter((d) => d && d.ip).map((d) => {
          const lbl = d.alias ? `${d.alias} · ${d.ip}` : String(d.ip);
          return `<option value="${escHtml(String(d.ip))}">${escHtml(lbl)}</option>`;
        }).join("");
      sel.value = (pf.ip && devices.some((d) => d && d.ip === pf.ip)) ? pf.ip : "";
    }
    if ($("srDevName")) $("srDevName").value = String(cur.name || pf.alias || pf.ip || "");
    if ($("srDevCidrs")) {
      $("srDevCidrs").value = (Array.isArray(cur.source_ip_cidr) && cur.source_ip_cidr.length)
        ? cur.source_ip_cidr.join("\n")
        : (pf.ip ? `${pf.ip}/32` : "");
    }
    if ($("srDevMode")) $("srDevMode").value = String(cur.mode || "force") === "default" ? "default" : "force";
    srBuildSelectOptions($("srDevTarget"), {
      includeUseDefault: true,
      includeDirect: true,
      includeBlock: true,
      selectedValue: String(cur.target || "default"),
    });
    if ($("srDevEnabled")) $("srDevEnabled").checked = cur.enabled !== false;
    if ($("srDevNote")) $("srDevNote").value = String(cur.note || "");
    openModal("modalSrDevice");
  }

  async function saveSrDevice() {
    if (!srDraft) {
      srDraft = JSON.parse(JSON.stringify((gwProfile && gwProfile.simple_routing) || {}));
    }
    if (!Array.isArray(srDraft.device_overrides)) srDraft.device_overrides = [];
    const name = (($("srDevName") && $("srDevName").value) || "").trim();
    const cidrs = ((($("srDevCidrs") && $("srDevCidrs").value) || "").split(/[\s,;]+/)).map((s) => s.trim()).filter(Boolean);
    if (!cidrs.length) {
      showToast("warn", L("请至少填写一个源 CIDR（如 192.168.1.50/32）。", "Please provide at least one source CIDR (e.g. 192.168.1.50/32)."));
      return;
    }
    const old = srDeviceEditIdx >= 0 ? (srDraft.device_overrides[srDeviceEditIdx] || {}) : {};
    const entry = {
      id: String(old.id || "") || `dev-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
      name,
      source_ip_cidr: cidrs,
      target: (($("srDevTarget") && $("srDevTarget").value) || "default"),
      mode: (($("srDevMode") && $("srDevMode").value) === "default") ? "default" : "force",
      enabled: !!($("srDevEnabled") && $("srDevEnabled").checked),
      note: (($("srDevNote") && $("srDevNote").value) || "").trim(),
    };
    if (srDeviceEditIdx >= 0 && srDraft.device_overrides[srDeviceEditIdx]) {
      srDraft.device_overrides[srDeviceEditIdx] = entry;
    } else {
      srDraft.device_overrides.push(entry);
    }
    srDeviceEditIdx = -1;
    srDirty = true;
    window._closeAllModals();
    renderSrDevicesTable();
  }

  async function deleteSrDevice(idx) {
    if (!srDraft || !Array.isArray(srDraft.device_overrides)) return;
    const d = srDraft.device_overrides[idx] || {};
    const ok = await confirmAction({
      title: t("sr_rule_delete"),
      message: L(`确认删除设备覆写「${d.name || d.id || idx + 1}」？`, `Delete device override "${d.name || d.id || idx + 1}"?`),
      danger: true,
    });
    if (!ok) return;
    srDraft.device_overrides.splice(idx, 1);
    srDirty = true;
    renderSrDevicesTable();
  }

  // ---- #6: static DNS hosts (draft-synced, saved via dnsPatch) ----
  function renderSrDnsHosts() {
    const list = $("srDnsHostsList");
    if (!list) return;
    list.textContent = "";
    if (!srDnsHostsDraft.length) {
      const div = document.createElement("div");
      div.className = "muted";
      div.style.fontSize = "12px";
      div.textContent = t("sr_dns_hosts_empty");
      list.appendChild(div);
      return;
    }
    srDnsHostsDraft.forEach((h, idx) => {
      const row = document.createElement("div");
      row.className = "sr-dns-host-row";
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.checked = h.enabled !== false;
      cb.title = L("启用/停用", "Enable / Disable");
      cb.addEventListener("change", () => { h.enabled = cb.checked; });
      const txt = document.createElement("span");
      txt.className = "mono";
      txt.style.flex = "1";
      txt.style.minWidth = "0";
      txt.style.wordBreak = "break-all";
      txt.textContent = `${String(h.domain || "")} -> ${(Array.isArray(h.ips) ? h.ips : []).join(", ")}`;
      const del = document.createElement("button");
      del.type = "button";
      del.className = "btn btn-secondary btn-sm";
      del.textContent = t("sr_host_remove");
      del.addEventListener("click", () => {
        srDnsHostsDraft.splice(idx, 1);
        renderSrDnsHosts();
      });
      row.appendChild(cb);
      row.appendChild(txt);
      row.appendChild(del);
      list.appendChild(row);
    });
  }

  function addSrDnsHost() {
    const domain = (($("srHostDomain") && $("srHostDomain").value) || "").trim().toLowerCase();
    const ips = ((($("srHostIps") && $("srHostIps").value) || "").split(/[\s,;]+/)).map((s) => s.trim()).filter(Boolean);
    if (!domain || !ips.length) {
      showToast("warn", L("请填写域名与至少一个 IP。", "Please provide a domain and at least one IP."));
      return;
    }
    srDnsHostsDraft.push({ domain, ips, enabled: true });
    if ($("srHostDomain")) $("srHostDomain").value = "";
    if ($("srHostIps")) $("srHostIps").value = "";
    renderSrDnsHosts();
  }

  // ---- #6: Tier 2 rule-set cache inspection + forced USB sync ----
  async function loadSrRulesets(silent) {
    try {
      const data = await api(`/api/proxy/rulesets?engine=${encodeURIComponent(currentGwEngine())}`);
      srRulesetsData = (data && typeof data === "object") ? data : {};
      renderSrRulesets();
    } catch (e) {
      if (!silent) showToast("err", (e && e.message) || String(e));
    }
  }

  function renderSrRulesets() {
    const body = $("srRulesetsBody");
    if (!body) return;
    const d = srRulesetsData || {};
    const bird = (d.bird_routes && typeof d.bird_routes === "object") ? d.bird_routes : {};
    const declared = Array.isArray(d.declared_rule_sets) ? d.declared_rule_sets : [];
    const dyn = Array.isArray(d.dynamic_files) ? d.dynamic_files : [];
    if (!bird.exists && !declared.length && !dyn.length) {
      body.innerHTML = `<div class="muted">${escHtml(t("sr_rulesets_empty"))}</div>`;
      return;
    }
    const stat = (label, value) => `<div class="sr-rulesets-stat"><div class="muted" style="font-size:11px;">${escHtml(label)}</div><div class="mono" style="font-size:13px; font-weight:600;">${escHtml(value)}</div></div>`;
    const parts = [];
    if (bird.exists) {
      parts.push(stat(t("sr_rulesets_prefixes"), String(Number(bird.prefixes) || 0)));
      parts.push(stat(t("sr_rulesets_size"), fmtSize(bird.size_bytes || 0)));
      parts.push(stat(t("sr_rulesets_updated"), String(bird.mtime || "-")));
    }
    parts.push(stat(t("sr_rulesets_dynamic"), fmtSize(d.total_bytes || 0)));
    const declaredRows = declared.map((rs) => `
      <tr>
        <td data-label="${escHtml(t("sr_rulesets_col_tag"))}" class="mono">${escHtml(String(rs.tag || "-"))}</td>
        <td data-label="${escHtml(t("sr_rulesets_col_format"))}" class="mono">${escHtml(String(rs.format || "-"))}</td>
        <td data-label="${escHtml(t("sr_rulesets_col_size"))}" class="mono">${rs.cached ? escHtml(fmtSize(rs.cache_size_bytes || 0)) : `<span class="muted">${escHtml(t("sr_rulesets_not_cached"))}</span>`}</td>
        <td data-label="${escHtml(t("sr_rulesets_col_cache"))}">${rs.cached ? `<span class="badge ok">${escHtml(t("sr_rulesets_cached"))}</span>` : `<span class="badge warn">${escHtml(t("sr_rulesets_missing"))}</span>`}</td>
      </tr>`).join("");
    const dynRows = dyn.map((f) => `
      <tr>
        <td data-label="${escHtml(t("sr_rulesets_col_file"))}" class="mono" style="word-break:break-all;">${escHtml(String(f.name || "-"))}</td>
        <td data-label="${escHtml(t("sr_rulesets_col_size"))}" class="mono">${escHtml(fmtSize(f.size_bytes || 0))}</td>
        <td data-label="${escHtml(t("sr_rulesets_col_mtime"))}" class="mono">${escHtml(String(f.mtime || "-"))}</td>
      </tr>`).join("");
    body.innerHTML = `
      <div class="sr-rulesets-summary">${parts.join("")}</div>
      ${bird.exists ? "" : `<div class="muted" style="font-size:12px; margin-bottom:8px;">${escHtml(t("sr_rulesets_bird_missing"))}</div>`}
      ${declared.length ? `<div class="lbl" style="margin:8px 0 6px;">${escHtml(t("sr_rulesets_declared"))}</div>
      <div class="table-wrap"><table class="resp">
        <thead><tr><th>${escHtml(t("sr_rulesets_col_tag"))}</th><th>${escHtml(t("sr_rulesets_col_format"))}</th><th>${escHtml(t("sr_rulesets_col_size"))}</th><th>${escHtml(t("sr_rulesets_col_cache"))}</th></tr></thead>
        <tbody>${declaredRows}</tbody>
      </table></div>` : ""}
      ${dyn.length ? `<div class="lbl" style="margin:10px 0 6px;">${escHtml(t("sr_rulesets_dynamic"))} · <span class="mono">${escHtml(String(d.dynamic_dir || ""))}</span></div>
      <div class="table-wrap"><table class="resp">
        <thead><tr><th>${escHtml(t("sr_rulesets_col_file"))}</th><th>${escHtml(t("sr_rulesets_col_size"))}</th><th>${escHtml(t("sr_rulesets_col_mtime"))}</th></tr></thead>
        <tbody>${dynRows}</tbody>
      </table></div>` : ""}
    `;
  }

  async function syncSrRulesets() {
    const btn = $("btnSrSyncRulesets");
    if (btn) btn.disabled = true;
    try {
      const r = await api("/api/proxy/rulesets/sync", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ engine: currentGwEngine() }),
      });
      const sr = (r && r.sync_result && typeof r.sync_result === "object") ? r.sync_result : {};
      if (sr.ok) {
        showToast("ok", L("Tier 2 规则集缓存已同步到 U 盘。", "Tier 2 rule-set cache synced to USB."));
      } else {
        showToast("warn", L(`Tier 2 同步失败：${sr.message || "未知错误"}`, `Tier 2 sync failed: ${sr.message || "unknown error"}`), 7500);
      }
      if (r && typeof r === "object") {
        srRulesetsData = r;
        renderSrRulesets();
      }
    } catch (e) { showToast("err", (e && e.message) || String(e)); }
    finally { if (btn) btn.disabled = false; }
  }

  // ---- #8: policy routing & BIRD bypass overview ----
  async function loadBirdBypassOverview() {
    try {
      const data = await api("/api/gateway/routes-overview");
      renderBirdBypass((data && typeof data === "object") ? data : {});
    } catch (_) { /* silent: keep the last render */ }
  }

  function renderBirdBypass(d) {
    const body = $("birdBypassBody");
    if (!body) return;
    const tReady = !!d.tproxy_ready;
    const tBadge = $("birdBypassTproxy");
    if (tBadge) {
      tBadge.textContent = tReady ? t("bird_bypass_tproxy_ok") : t("bird_bypass_tproxy_bad");
      tBadge.className = "badge " + (tReady ? "ok" : "warn");
    }
    const rules = Array.isArray(d.ip_rules) ? d.ip_rules : [];
    const t200 = Array.isArray(d.table_200) ? d.table_200 : [];
    const main = Array.isArray(d.main_routes) ? d.main_routes : [];
    const CAP = 10;
    const moreLine = (n) => (n > 0 ? `<div class="muted" style="font-size:11px; margin-top:4px;">${escHtml(t("bird_bypass_more").replace("{n}", String(n)))}</div>` : "");
    const ruleRows = rules.slice(0, CAP).map((r) => {
      const prio = String((r && r.priority != null) ? r.priority : "-");
      const rest = [
        r.src ? `from ${r.src}` : "",
        (r.dst && r.dst !== "all") ? `to ${r.dst}` : "",
        r.fwmark ? `fwmark ${r.fwmark}` : "",
        (r.table != null) ? `table ${r.table}` : (r.lookup ? `lookup ${r.lookup}` : ""),
      ].filter(Boolean).join(" ");
      return `<div class="mono" style="font-size:12px; padding:1px 0;">${escHtml(prio)}: ${escHtml(rest || "-")}</div>`;
    }).join("");
    const t200Rows = t200.slice(0, CAP).map((r) => {
      const via = String(r.gateway || r.gw || "");
      const dev = String(r.dev || "");
      const viaLbl = [via ? `via ${via}` : "", dev ? `dev ${dev}` : ""].filter(Boolean).join(" ");
      return `<div class="mono" style="font-size:12px; padding:1px 0; word-break:break-all;">${escHtml(String(r.dst || "-"))}${viaLbl ? ` → ${escHtml(viaLbl)}` : ""}</div>`;
    }).join("");
    const defaults = main.filter((r) => ["default", "0.0.0.0/0", "::/0"].includes(String((r && r.dst) || "")));
    const mainRows = defaults.slice(0, 4).map((r) => {
      const via = String(r.gateway || r.gw || "");
      const dev = String(r.dev || "");
      const viaLbl = [via ? `via ${via}` : "", dev ? `dev ${dev}` : ""].filter(Boolean).join(" ");
      return `<div class="mono" style="font-size:12px; padding:1px 0; word-break:break-all;">${escHtml(String(r.dst || "-"))}${viaLbl ? ` → ${escHtml(viaLbl)}` : ""}</div>`;
    }).join("");
    const col = (title, count, inner, extra) => `
      <div class="bird-bypass-col">
        <div class="lbl" style="margin:0 0 6px;">${escHtml(title)} <span class="bento-pill">${count}</span></div>
        ${inner || `<div class="muted" style="font-size:12px;">${escHtml(t("bird_bypass_empty"))}</div>`}
        ${extra || ""}
      </div>`;
    body.innerHTML = `<div class="bird-bypass-grid">${
      col(t("bird_bypass_ip_rules"), rules.length, ruleRows, moreLine(rules.length - CAP)) +
      col(t("bird_bypass_table200"), t200.length, t200Rows, moreLine(t200.length - CAP)) +
      col(t("bird_bypass_main"), main.length, mainRows, moreLine(defaults.length - 4))
    }</div>`;
  }

  // ---- Batch 3 event wiring ----
  if ($("btnGwTrace")) $("btnGwTrace").addEventListener("click", runGwTrace);
  if ($("gwTraceTarget")) $("gwTraceTarget").addEventListener("keydown", (e) => { if (e.key === "Enter") runGwTrace(); });
  if ($("gwConnSearch")) $("gwConnSearch").addEventListener("input", () => {
    if (gwConnSearchTimer) clearTimeout(gwConnSearchTimer);
    gwConnSearchTimer = setTimeout(() => { if (!gwConnPaused) loadGwConnections(); }, 250);
  });
  if ($("gwConnOutFilter")) $("gwConnOutFilter").addEventListener("change", () => {
    updateGwConnCloseAllLabel();
    if (!gwConnPaused) loadGwConnections();
  });
  if ($("gwConnSrcFilter")) $("gwConnSrcFilter").addEventListener("change", () => {
    updateGwConnCloseAllLabel();
    if (!gwConnPaused) loadGwConnections();
  });
  if ($("btnGwConnRefresh")) $("btnGwConnRefresh").addEventListener("click", () => loadGwConnections(true));
  if ($("btnGwConnCloseAll")) $("btnGwConnCloseAll").addEventListener("click", closeGwConnsBatch);
  if ($("btnGwConnPause")) $("btnGwConnPause").addEventListener("click", () => {
    gwConnPaused = !gwConnPaused;
    updateGwConnPauseBtn();
    if (gwConnPaused) Pollers.stop("gw-activity");
    else { loadGwActivity(); startGwActivityPoller(); }
  });
  if ($("btnGwDevRefresh")) $("btnGwDevRefresh").addEventListener("click", loadGwDevices);
  if ($("btnSaveDevAlias")) $("btnSaveDevAlias").addEventListener("click", saveDevAlias);
  if ($("btnSrAddDevice")) $("btnSrAddDevice").addEventListener("click", () => openSrDeviceModal(-1));
  if ($("srDevPickKnown")) $("srDevPickKnown").addEventListener("change", () => {
    const ip = $("srDevPickKnown") ? $("srDevPickKnown").value : "";
    if (!ip) return;
    const dev = ((gwDevicesData && Array.isArray(gwDevicesData.devices)) ? gwDevicesData.devices : [])
      .find((d) => d && d.ip === ip);
    if ($("srDevCidrs")) $("srDevCidrs").value = `${ip}/32`;
    if ($("srDevName")) $("srDevName").value = (dev && dev.alias) || ip;
  });
  if ($("btnSaveSrDevice")) $("btnSaveSrDevice").addEventListener("click", saveSrDevice);
  if ($("btnSrAddHost")) $("btnSrAddHost").addEventListener("click", addSrDnsHost);
  if ($("srHostDomain")) $("srHostDomain").addEventListener("keydown", (e) => { if (e.key === "Enter") addSrDnsHost(); });
  if ($("srHostIps")) $("srHostIps").addEventListener("keydown", (e) => { if (e.key === "Enter") addSrDnsHost(); });
  if ($("btnSrRefreshRulesets")) $("btnSrRefreshRulesets").addEventListener("click", () => loadSrRulesets(false));
  if ($("btnSrSyncRulesets")) $("btnSrSyncRulesets").addEventListener("click", syncSrRulesets);
  if ($("btnBirdBypassRefresh")) $("btnBirdBypassRefresh").addEventListener("click", loadBirdBypassOverview);

  // --- Custom URLTest Proxy Group Modal (Supports Composite Groups + Individual Nodes) ---
  let gwEditGroupManualSet = new Set();

  function getGwGroupSelectableItems() {
    const eng = currentGwEngine();
    const q = (($("gwGrpManualSearch") && $("gwGrpManualSearch").value) || "").trim().toLowerCase();
    const curSelfTag = (gwEditGroupIdx >= 0 && gwProfile && gwProfile.urltest_groups[gwEditGroupIdx])
      ? gwProfile.urltest_groups[gwEditGroupIdx].tag
      : ($("gwGrpTag") ? $("gwGrpTag").value.trim() : "");

    const items = [];
    // 1. Other URLTest groups (for composite speed testing, e.g. auto = [auto-hk, auto-jp, ...])
    ((gwProfile && gwProfile.urltest_groups) || []).forEach((g0) => {
      if (!g0 || !g0.tag || g0.tag === curSelfTag) return;
      if (q && !`${g0.tag} urltest group`.toLowerCase().includes(q)) return;
      items.push({ tag: g0.tag, kind: "group", meta: "urltest" });
    });
    // 2. Enabled compatible individual nodes
    ((gwProfile && gwProfile.nodes) || []).forEach((n) => {
      if (!n || !n.tag || n.enabled === false) return;
      if (String(n.type || "").toLowerCase() === "shadowtls") return;
      if (!isNodeCompatWithEngine(n.type, eng)) return;
      if (q && !`${n.tag} ${n.type || ""} ${n.server || ""}`.toLowerCase().includes(q)) return;
      items.push({ tag: n.tag, kind: "node", meta: n.type || "" });
    });
    return items;
  }

  function renderGwGroupManualList() {
    const box = $("gwGrpManualList");
    if (!box) return;
    const list = getGwGroupSelectableItems();
    if (!list.length) {
      box.innerHTML = `<div class="muted" style="grid-column:1/-1; font-size:12px;">${L("没有可选节点或测速组（请先导入节点或创建子测速组）。", "No matching nodes or groups available.")}</div>`;
      return;
    }
    box.innerHTML = list.map((it) => {
      const checked = gwEditGroupManualSet.has(it.tag) ? "checked" : "";
      const tagBadge = it.kind === "group"
        ? `<span class="topo-tag lan" style="font-size:9.5px; margin-left:auto; flex-shrink:0;">${L("测速组", "group")}</span>`
        : `<span class="muted" style="font-size:10px; margin-left:auto; flex-shrink:0;">${esc(it.meta)}</span>`;
      const borderStyle = it.kind === "group" ? "border-color:color-mix(in srgb, var(--accent) 45%, transparent); background:color-mix(in srgb, var(--accent) 8%, transparent);" : "background:var(--panel-subtle);";
      return `
        <label class="check-row" style="margin:0; padding:5px 8px; border:1px solid var(--border); border-radius:6px; ${borderStyle} overflow:hidden;">
          <input type="checkbox" class="gw-grp-man-cb" data-tag="${esc(it.tag)}" ${checked}>
          <span class="mono" style="font-size:11.5px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${esc(it.tag)}">${esc(it.tag)}</span>
          ${tagBadge}
        </label>`;
    }).join("");
    box.querySelectorAll(".gw-grp-man-cb").forEach((cb) => {
      cb.addEventListener("change", () => {
        const tg = cb.dataset.tag;
        if (cb.checked) gwEditGroupManualSet.add(tg);
        else gwEditGroupManualSet.delete(tg);
        updateGwGroupPreview();
      });
    });
  }

  function updateGwGroupPreview() {
    const mm = $("gwGrpMatchMode").value;
    if ($("gwGrpRegionBar")) $("gwGrpRegionBar").classList.toggle("hidden", mm !== "region");
    if ($("gwGrpPatRow")) $("gwGrpPatRow").classList.toggle("hidden", mm === "all" || mm === "manual");
    if ($("gwGrpManualBox")) $("gwGrpManualBox").classList.toggle("hidden", mm !== "manual");
    if (mm === "manual") renderGwGroupManualList();
    const curSelfTag = (gwEditGroupIdx >= 0 && gwProfile && gwProfile.urltest_groups[gwEditGroupIdx])
      ? gwProfile.urltest_groups[gwEditGroupIdx].tag
      : ($("gwGrpTag") ? $("gwGrpTag").value.trim() : "");
    const draft = {
      tag: curSelfTag,
      match_mode: mm,
      pattern: $("gwGrpPattern").value.trim(),
      exclude: $("gwGrpExclude").value.trim(),
      manual_nodes: Array.from(gwEditGroupManualSet),
    };
    const allGrps = (gwProfile && gwProfile.urltest_groups) || [];
    const res = matchUrltestGroupNodes(draft, (gwProfile && gwProfile.nodes) || [], currentGwEngine(), allGrps);
    const leaves = expandUrltestGroupLeafNodes(draft, (gwProfile && gwProfile.nodes) || [], currentGwEngine(), allGrps);
    const box = $("gwGrpMatchPreview");
    if (!box) return;
    if (res.error) {
      box.innerHTML = `<span style="color:var(--err-text);">${esc(res.error)}</span>`;
      return;
    }
    const grpSet = new Set(allGrps.map((g0) => g0.tag));
    const sample = res.tags.slice(0, 8).map((x) => `<span class="topo-tag ${grpSet.has(x) ? "lan" : ""}" style="font-size:10.5px;">${esc(x)}</span>`).join(" ");
    const more = res.tags.length > 8 ? ` <span class="muted mono">+${res.tags.length - 8}</span>` : "";
    const leafNote = leaves.length !== res.tags.length ? ` (${L(`展开 ${leaves.length} 节点`, `${leaves.length} leaf`)})` : "";
    // honk's empty-subgroup diagnostic: make the zero-match case explicit
    // instead of a silent "0 selected".
    const emptyNote = res.tags.length === 0
      ? `<div style="color:var(--warn-text); font-size:11.5px; margin-top:4px;">${L("⚠ 当前无匹配节点——保存后该组将在编译时被跳过（若设置了 final 则空组兜底到 final）", "⚠ No nodes match — the group will be skipped at compile time (unless a final target is set, in which case the empty group falls back to it)")}</div>`
      : "";
    box.innerHTML = `
      <div class="row-between" style="margin-bottom:${res.tags.length ? "6px" : "0"};">
        <span class="muted" style="font-size:12px;">${L("实时匹配结果", "Live Match Preview")}</span>
        <strong class="mono">${res.tags.length} ${L("项", "selected")}${leafNote}</strong>
      </div>
      ${res.tags.length ? `<div class="row" style="gap:5px; flex-wrap:wrap;">${sample}${more}</div>` : ""}
      ${emptyNote}`;
  }

  if ($("gwGrpManualSearch")) $("gwGrpManualSearch").addEventListener("input", renderGwGroupManualList);
  if ($("btnGwGrpManAll")) {
    $("btnGwGrpManAll").addEventListener("click", () => {
      getGwGroupSelectableItems().forEach((it) => gwEditGroupManualSet.add(it.tag));
      updateGwGroupPreview();
    });
  }
  if ($("btnGwGrpManNone")) {
    $("btnGwGrpManNone").addEventListener("click", () => {
      getGwGroupSelectableItems().forEach((it) => gwEditGroupManualSet.delete(it.tag));
      updateGwGroupPreview();
    });
  }

  ["gwGrpMatchMode", "gwGrpPattern", "gwGrpExclude"].forEach((id) => {
    const el = $(id);
    if (el) {
      el.addEventListener("change", updateGwGroupPreview);
      el.addEventListener("input", updateGwGroupPreview);
    }
  });
  document.querySelectorAll(".gw-reg-chip").forEach((btn) => {
    btn.addEventListener("click", () => {
      const code = btn.dataset.reg;
      const preset = GW_REGION_PRESETS[code];
      if (!preset) return;
      $("gwGrpMatchMode").value = "region";
      $("gwGrpPattern").value = preset.rx;
      const curTag = $("gwGrpTag").value.trim();
      if (!curTag || curTag.startsWith("auto-")) $("gwGrpTag").value = preset.tag;
      updateGwGroupPreview();
    });
  });

  window._editGwGroup = (idx, opts) => {
    const o = (opts && typeof opts === "object") ? opts : {};
    gwEditGroupIdx = idx;
    const g = (gwProfile && idx >= 0) ? gwProfile.urltest_groups[idx] : null;
    if ($("gwGrpModalTitle")) $("gwGrpModalTitle").textContent = g ? L("编辑测速代理组", "Edit URLTest Group") : L("添加自定义测速代理组", "Add Custom URLTest Group");
    $("gwGrpTag").value = (g && g.tag) || (!g ? (o.defaultTag || "") : "");
    $("gwGrpMatchMode").value = (g && g.match_mode) || (!g ? (o.defaultMatchMode || "manual") : "manual");
    $("gwGrpPattern").value = (g && g.pattern) || "";
    $("gwGrpExclude").value = (g && g.exclude) || "";
    gwEditGroupManualSet = new Set((g && Array.isArray(g.manual_nodes)) ? g.manual_nodes : []);
    if ($("gwGrpManualSearch")) $("gwGrpManualSearch").value = "";
    $("gwGrpMode").value = (g && g.mode) || "http";
    $("gwGrpUrl").value = (g && g.url) || "https://www.gstatic.com/generate_204";
    $("gwGrpInterval").value = (g && g.interval) || "5m";
    $("gwGrpTol").value = (g && g.tolerance !== undefined) ? g.tolerance : 50;
    $("gwGrpFinal").value = (g && g.final) || "";
    gwGroupAfterSaveCb = (typeof o.onSaved === "function") ? o.onSaved : null;
    updateGwGroupPreview();
    openModal("modalGwGroup");
  };
  if ($("btnGwAddGroup")) $("btnGwAddGroup").addEventListener("click", () => window._editGwGroup(-1));
  if ($("btnMrAddGroup")) $("btnMrAddGroup").addEventListener("click", () => window._editGwGroup(-1));
  if ($("btnSaveGwGroup")) {
    $("btnSaveGwGroup").addEventListener("click", () => {
      if (!gwProfile) gwProfile = ensureGwProfile({});
      const tag = $("gwGrpTag").value.trim() || `auto-${gwProfile.urltest_groups.length + 1}`;
      const item = {
        tag,
        match_mode: $("gwGrpMatchMode").value || "manual",
        pattern: $("gwGrpPattern").value.trim(),
        exclude: $("gwGrpExclude").value.trim(),
        manual_nodes: Array.from(gwEditGroupManualSet),
        mode: $("gwGrpMode").value || "http",
        url: $("gwGrpUrl").value.trim() || "https://www.gstatic.com/generate_204",
        interval: $("gwGrpInterval").value.trim() || "5m",
        tolerance: Math.max(0, Number($("gwGrpTol").value) || 0),
        final: ($("gwGrpFinal") ? $("gwGrpFinal").value.trim() : ""),
      };
      if (gwEditGroupIdx >= 0) gwProfile.urltest_groups[gwEditGroupIdx] = item;
      else gwProfile.urltest_groups.push(item);
      gwProfileDirty = true;
      renderGatewayPipeline();
      window._closeAllModals();
      // Immediately persist group changes to RAM profile.json so subscription sync & topbar Save-to-USB always include them
      submitGatewayProfile(false);
      const cb = gwGroupAfterSaveCb; gwGroupAfterSaveCb = null; if (cb) cb(item.tag);
      if (activeTab === "gateway" && activeSub.gateway === "gw-simple") renderSimpleRouting();
    });
  }
  window._delGwGroup = (idx) => {
    if (!gwProfile || idx <= 0 || idx >= gwProfile.urltest_groups.length) return;
    const removedTag = gwProfile.urltest_groups[idx].tag;
    gwProfile.urltest_groups.splice(idx, 1);
    gwProfile.urltest_groups.forEach((g0) => {
      if (Array.isArray(g0.manual_nodes)) {
        g0.manual_nodes = g0.manual_nodes.filter((x) => x !== removedTag);
      }
    });
    gwProfileDirty = true;
    if (srDraft) {
      let srMod = false;
      const fbs = (srDraft.fallback_outbounds || []).filter((x) => x !== removedTag);
      if (fbs.length !== (srDraft.fallback_outbounds || []).length) { srDraft.fallback_outbounds = fbs; srMod = true; }
      const selTag = (gwProfile.groups && gwProfile.groups.selector_tag) || "proxy";
      if (srDraft.default_outbound === removedTag) { srDraft.default_outbound = selTag; srMod = true; }
      (srDraft.rules || []).forEach((r) => {
        if (!r || typeof r !== "object") return;
        if (r.target === removedTag) { r.target = "default"; srMod = true; }
        if (r.fallback === removedTag) { r.fallback = ""; srMod = true; }
        if (r.detour === removedTag) { r.detour = ""; srMod = true; }
      });
      if (srMod) srDirty = true;
      if (activeTab === "gateway" && activeSub.gateway === "gw-simple") renderSimpleRouting();
    }
    renderGatewayPipeline();
    submitGatewayProfile(false);
  };
  window._testGwGroup = async (idx) => {
    if (!gwProfile || !gwProfile.urltest_groups[idx]) return;
    const g = gwProfile.urltest_groups[idx];
    const eng = currentGwEngine();
    const list = expandUrltestGroupLeafNodes(g, gwProfile.nodes || [], eng, gwProfile.urltest_groups || []);
    if (!list.length) return showAlert(activeSub.gateway === "gw-simple" ? "srAlert" : "gwProxyMsg", "warn", L(`代理组 ${g.tag} 当前未勾选或未匹配任何已启用节点。`, `Group ${g.tag} has 0 enabled nodes.`));
    const setTestBtn = (label, disabled) => {
      [`btnTestGrp-${idx}`, `btnSrTestGrp-${idx}`].forEach((bid) => {
        const b = $(bid);
        if (b) { b.disabled = disabled; b.textContent = label; }
      });
    };
    setTestBtn(L("测速中", "..."), true);
    try {
      await runDelayProbe(list, g.mode || "http", g.url || "https://www.gstatic.com/generate_204", g.tag);
    } finally {
      setTestBtn(L("测速", "Test"), false);
      if (activeTab === "gateway" && activeSub.gateway === "gw-simple") renderSimpleRouting();
    }
  };

  // --- Persisted Subscriptions Modal & Actions ---
  function openSubModal(sub) {
    gwEditSubId = sub ? sub.id : "";
    hideAlert("gwSubModalMsg");
    if ($("gwSubModalTitle")) $("gwSubModalTitle").textContent = sub ? L("编辑订阅源", "Edit Subscription") : L("添加订阅源", "Add Subscription");
    $("gwSubName").value = (sub && sub.name) || "";
    $("gwSubUrl").value = (sub && sub.url) || "";
    if ($("gwSubSchedule")) $("gwSubSchedule").value = (sub && sub.update_schedule) || "manual";
    openModal("modalGwSub");
  }
  if ($("btnGwAddSub")) $("btnGwAddSub").addEventListener("click", () => openSubModal(null));
  if ($("btnMrAddSub")) $("btnMrAddSub").addEventListener("click", () => openSubModal(null));
  window._editGwSub = (sid) => {
    const sub = ((gwProfile && gwProfile.subscriptions) || []).find((s) => s.id === sid);
    if (sub) openSubModal(sub);
  };
  async function flushDirtyGwProfileBeforeSubOp() {
    if (!gwProfile || !gwProfileDirty) return;
    collectInlineProfileFields();
    const eng = currentGwEngine();
    const pr = await api("/api/proxy/profile/apply", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ profile: gwProfile, engine: eng, activate: false }),
    });
    if (pr && pr.profile) {
      gwProfile = ensureGwProfile(pr.profile);
      gwProfile.engine = eng;
    }
    gwProfileDirty = false;
    syncActiveProfileCache();
  }

  if ($("btnSaveGwSub")) {
    $("btnSaveGwSub").addEventListener("click", async () => {
      hideAlert("gwSubModalMsg");
      const url = $("gwSubUrl").value.trim();
      if (!url) return showAlert("gwSubModalMsg", "err", L("请输入订阅 URL。", "Enter a subscription URL."));
      const btn = $("btnSaveGwSub"); btn.disabled = true;
      const orig = btn.textContent;
      btn.textContent = L("拉取中...", "Fetching...");
      try {
        await flushDirtyGwProfileBeforeSubOp();
        const eng = currentGwEngine();
        const r = await api("/api/proxy/subscriptions/sync", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            id: gwEditSubId,
            name: $("gwSubName").value.trim(),
            url,
            update_schedule: ($("gwSubSchedule") && $("gwSubSchedule").value) || "manual",
            engine: eng,
          }),
        });
        if (r.profile) { gwProfile = ensureGwProfile(r.profile); gwProfile.engine = eng; gwProfileDirty = false; syncActiveProfileCache(); }
        renderGatewayPipeline();
        window._closeAllModals();
        showAlert("gwProxyMsg", "ok", r.message + ((r.warnings && r.warnings.length) ? ` (${r.warnings.join("; ")})` : ""));
        refreshOverview();
      } catch (e) { showAlert("gwSubModalMsg", "err", e.message); }
      finally { btn.disabled = false; btn.textContent = orig; }
    });
  }
  window._syncGwSub = async (sid, btnEl) => {
    hideAlert("gwProxyMsg");
    if (btnEl) btnEl.disabled = true;
    try {
      await flushDirtyGwProfileBeforeSubOp();
      const eng = currentGwEngine();
      const r = await api("/api/proxy/subscriptions/sync", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id: sid, engine: eng }),
      });
      if (r.profile) { gwProfile = ensureGwProfile(r.profile); gwProfile.engine = eng; gwProfileDirty = false; syncActiveProfileCache(); }
      renderGatewayPipeline();
      showAlert("gwProxyMsg", "ok", r.message + ((r.warnings && r.warnings.length) ? ` (${r.warnings.join("; ")})` : ""));
      refreshOverview();
    } catch (e) { showAlert("gwProxyMsg", "err", e.message); }
    finally { if (btnEl) btnEl.disabled = false; }
  };
  window._delGwSub = async (sid) => {
    if (!(await confirmAction({
      message: { zh: "确认删除此订阅源及其导入的所有节点？", en: "Delete this subscription and all its nodes?" },
      confirmText: { zh: "删除", en: "Delete" },
    }))) return;
    hideAlert("gwProxyMsg");
    try {
      await flushDirtyGwProfileBeforeSubOp();
      const eng = currentGwEngine();
      const r = await api("/api/proxy/subscriptions/delete", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id: sid, engine: eng }),
      });
      if (r.profile) { gwProfile = ensureGwProfile(r.profile); gwProfile.engine = eng; gwProfileDirty = false; syncActiveProfileCache(); }
      renderGatewayPipeline();
      showAlert("gwProxyMsg", "warn", r.message);
      refreshOverview();
    } catch (e) { showAlert("gwProxyMsg", "err", e.message); }
  };
  async function syncAllActiveSubs(btn) {
    const subs = (gwProfile && gwProfile.subscriptions) || [];
    if (!subs.length) return;
    hideAlert("gwProxyMsg");
    if (btn) btn.disabled = true;
    let okCnt = 0;
    const errs = [];
    try {
      await flushDirtyGwProfileBeforeSubOp();
    } catch (e) {
      if (btn) btn.disabled = false;
      return showAlert("gwProxyMsg", "err", e.message);
    }
    const eng = currentGwEngine();
    for (const s of subs) {
      try {
        const r = await api("/api/proxy/subscriptions/sync", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ id: s.id, engine: eng }),
        });
        if (r.profile) { gwProfile = ensureGwProfile(r.profile); gwProfile.engine = eng; gwProfileDirty = false; syncActiveProfileCache(); }
        okCnt += 1;
      } catch (e) { errs.push(`${s.name}: ${e.message}`); }
    }
    renderGatewayPipeline();
    refreshOverview();
    if (btn) btn.disabled = false;
    if (errs.length) showAlert("gwProxyMsg", "warn", L(`已更新 ${okCnt}/${subs.length} 个订阅；失败：${errs.join("; ")}`, `Updated ${okCnt}/${subs.length}; errors: ${errs.join("; ")}`));
    else showAlert("gwProxyMsg", "ok", L(`全部 ${okCnt} 个订阅更新完成，请点击「编译并启用」生效。`, `Updated all ${okCnt} subscription(s). Click Compile & Start to apply.`));
  }
  if ($("btnGwSyncAllSub")) $("btnGwSyncAllSub").addEventListener("click", () => syncAllActiveSubs($("btnGwSyncAllSub")));
  if ($("btnMrSyncAllSub")) $("btnMrSyncAllSub").addEventListener("click", () => syncAllActiveSubs($("btnMrSyncAllSub")));

  // --- Node Group Toggles, Hot-Switch, Delay Test & Manual Node Modal ---
  window._toggleGwNodeGrp = (idx, field, checked) => {
    if (!gwProfile || !gwProfile.nodes[idx]) return;
    gwProfile.nodes[idx][field] = !!checked;
    gwProfileDirty = true;
    syncActiveProfileCache();
    renderGwNodesTable();
  };

  async function doHotSelectNode(nodeTag) {
    if (!nodeTag) return;
    hideAlert("gwProxyMsg");
    try {
      const selTag = (gwProfile && gwProfile.groups && gwProfile.groups.selector_tag) || "proxy";
      const eng = currentGwEngine();
      const r = await api("/api/proxy/select", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ group: selTag, node: nodeTag, engine: eng, close_conns: !!($("gwSelCloseConns") && $("gwSelCloseConns").checked) }),
      });
      if (gwProfile && gwProfile.groups) gwProfile.groups.selector_default = nodeTag;
      gwTelemetry.selected_now = nodeTag;
      renderGwNodesTable();
      showAlert("gwProxyMsg", "ok", r.message);
      if (Number(r.closed_connections) > 0) {
        showToast("ok", L(`已断开 ${Number(r.closed_connections)} 条旧连接。`, `Closed ${Number(r.closed_connections)} old connection(s).`));
      }
    } catch (e) { showAlert("gwProxyMsg", "err", e.message); }
  }
  window._selectGwNode = (tag) => doHotSelectNode(tag);
  if ($("btnGwSelApply")) {
    $("btnGwSelApply").addEventListener("click", () => doHotSelectNode($("gwSelQuickPick") ? $("gwSelQuickPick").value : ""));
  }
  if ($("btnMrSelApply")) {
    $("btnMrSelApply").addEventListener("click", () => doHotSelectNode($("mrSelQuickPick") ? $("mrSelQuickPick").value : ""));
  }

  async function runDelayProbe(nodeList, modeOverride, urlOverride, groupTag) {
    if (!nodeList || !nodeList.length) return;
    const firstGrp = (gwProfile && gwProfile.urltest_groups && gwProfile.urltest_groups[0]) || {};
    const mode = modeOverride || firstGrp.mode || "http";
    const url = urlOverride || firstGrp.url || "https://www.gstatic.com/generate_204";
    const eng = currentGwEngine();
    const btn = wsEl("btnGwTestAll", "btnMrTestAll");
    const origTxt = btn ? btn.textContent : "";
    if (btn) { btn.disabled = true; btn.textContent = L("测速中...", "Testing..."); }
    try {
      const r = await api("/api/proxy/test-delay", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ nodes: nodeList, mode, url, timeout_ms: 4000, group_tag: groupTag || "", engine: eng }),
      });
      if (!gwTelemetry.nodes) gwTelemetry.nodes = {};
      if (!gwTelemetry.group_now) gwTelemetry.group_now = {};
      if (!gwTelemetry.group_best) gwTelemetry.group_best = {};
      const testedTags = new Set();
      (r.results || []).forEach((res) => {
        if (!res.tag) return;
        testedTags.add(res.tag);
        const prev = gwTelemetry.nodes[res.tag] || { upload: 0, download: 0 };
        gwTelemetry.nodes[res.tag] = Object.assign({}, prev, {
          alive: res.status === "ok",
          delay_ms: res.delay_ms,
          delay_mode: res.mode || "",
          test_status: res.status,
        });
      });

      // Recompute fastest reachable node for the tested group (and any group whose leaf nodes were tested)
      // (NB: `eng` is already declared at function scope above — a second
      // `const eng` here would put every earlier `eng` reference inside this
      // try block into the temporal dead zone and throw
      // "Cannot access 'eng' before initialization" on every delay test.)
      const allGrps = (gwProfile && gwProfile.urltest_groups) || [];
      const allNodes = (gwProfile && gwProfile.nodes) || [];
      allGrps.forEach((g0) => {
        if (groupTag && g0.tag !== groupTag) {
          // Only update child/other groups if all their leaf nodes were included in this probe
          const lvs = expandUrltestGroupLeafNodes(g0, allNodes, eng, allGrps);
          if (!lvs.length || !lvs.every((n) => testedTags.has(n.tag))) return;
        } else if (!groupTag) {
          const lvs = expandUrltestGroupLeafNodes(g0, allNodes, eng, allGrps);
          if (!lvs.length || !lvs.every((n) => testedTags.has(n.tag))) return;
        }
        const leaves = expandUrltestGroupLeafNodes(g0, allNodes, eng, allGrps);
        let best = null;
        leaves.forEach((n) => {
          const st = gwTelemetry.nodes[n.tag];
          if (st && st.test_status === "ok" && typeof st.delay_ms === "number" && st.delay_ms > 0) {
            if (!best || st.delay_ms < best.delay_ms) best = { node: n.tag, delay_ms: st.delay_ms };
          }
        });
        if (best) {
          gwTelemetry.group_now[g0.tag] = best.node;
          gwTelemetry.group_best[g0.tag] = { node: best.node, delay_ms: best.delay_ms, status: "ok" };
        } else if (groupTag && g0.tag === groupTag) {
          delete gwTelemetry.group_now[g0.tag];
          gwTelemetry.group_best[g0.tag] = { node: "", delay_ms: null, status: "timeout" };
        }
      });

      renderGwNodesTable();
      const okCnt = (r.results || []).filter((x) => x.status === "ok").length;
      const warnSuffix = r.warning ? ` (${r.warning})` : "";
      const bestSuffix = (groupTag && r.best_node)
        ? L(` · 最快节点：${r.best_node} (${r.best_delay_ms}ms)`, ` · Fastest: ${r.best_node} (${r.best_delay_ms}ms)`)
        : "";
      showAlert("gwProxyMsg", okCnt ? "ok" : "warn", L(
        `测速完成（${r.mode}）：${okCnt} / ${(r.results || []).length} 个节点可达${bestSuffix}${warnSuffix}`,
        `Delay test (${r.mode}) finished: ${okCnt} / ${(r.results || []).length} reachable${bestSuffix}${warnSuffix}`
      ));
    } catch (e) { showAlert("gwProxyMsg", "err", e.message); }
    finally {
      if (btn) { btn.disabled = false; btn.textContent = origTxt || (isMrEngine() ? t("mr_test_all") : t("gw_test_all")); }
    }
  }
  window._testGwNode = (idx) => {
    if (!gwProfile || !gwProfile.nodes[idx]) return;
    runDelayProbe([gwProfile.nodes[idx]]);
  };
  function testAllEnabledNodes() {
    const enabledNodes = ((gwProfile && gwProfile.nodes) || []).filter((n) => n.enabled !== false);
    if (!enabledNodes.length) return showAlert("gwProxyMsg", "warn", L("请先添加或启用节点。", "Add or enable nodes first."));
    runDelayProbe(enabledNodes);
  }
  if ($("btnGwTestAll")) $("btnGwTestAll").addEventListener("click", testAllEnabledNodes);
  if ($("btnMrTestAll")) $("btnMrTestAll").addEventListener("click", testAllEnabledNodes);

  // --- Batch Node Selection, Enable / Disable & Confirmed Delete ---
  function bindSelectAllCb(el) {
    if (!el) return;
    el.addEventListener("change", () => {
      const checked = el.checked;
      getFilteredGwNodes().forEach(({ n }) => {
        if (checked) gwNodeSelectedSet.add(n.tag);
        else gwNodeSelectedSet.delete(n.tag);
      });
      renderGwNodesTable();
    });
  }
  bindSelectAllCb($("gwNodeSelAll"));
  bindSelectAllCb($("mrNodeSelAll"));
  function batchSetNodeEnabled(en) {
    if (!gwProfile || !gwNodeSelectedSet.size) return;
    let changed = 0;
    (gwProfile.nodes || []).forEach((n) => {
      if (gwNodeSelectedSet.has(n.tag)) {
        n.enabled = !!en;
        changed += 1;
      }
    });
    if (changed) {
      gwProfileDirty = true;
      syncActiveProfileCache();
      renderGatewayPipeline();
      showAlert("gwProxyMsg", "ok", en
        ? L(`已批量启用 ${changed} 个节点，请点击「保存」或「编译并启用」生效。`, `Enabled ${changed} node(s). Click Save or Compile & Start.`)
        : L(`已批量停用 ${changed} 个节点，请点击「保存」或「编译并启用」生效。`, `Disabled ${changed} node(s). Click Save or Compile & Start.`));
    }
  }
  function openBatchDelModal() {
    const tags = Array.from(gwNodeSelectedSet);
    if (!tags.length) return;
    if ($("gwBatchDelSummary")) {
      $("gwBatchDelSummary").textContent = L(
        `即将删除已勾选的 ${tags.length} 个节点（同时从测速组手动列表中移除），此操作需确认：`,
        `About to delete ${tags.length} selected node(s) and remove them from manual groups:`
      );
    }
    if ($("gwBatchDelList")) {
      $("gwBatchDelList").innerHTML = tags.map((tg) => `<span class="topo-tag" style="font-size:11px;">${esc(tg)}</span>`).join("");
    }
    openModal("modalGwBatchDel");
  }
  if ($("btnGwBatchEnable")) $("btnGwBatchEnable").addEventListener("click", () => batchSetNodeEnabled(true));
  if ($("btnGwBatchDisable")) $("btnGwBatchDisable").addEventListener("click", () => batchSetNodeEnabled(false));
  if ($("btnGwBatchDelete")) $("btnGwBatchDelete").addEventListener("click", openBatchDelModal);
  if ($("btnMrBatchEnable")) $("btnMrBatchEnable").addEventListener("click", () => batchSetNodeEnabled(true));
  if ($("btnMrBatchDisable")) $("btnMrBatchDisable").addEventListener("click", () => batchSetNodeEnabled(false));
  if ($("btnMrBatchDelete")) $("btnMrBatchDelete").addEventListener("click", openBatchDelModal);
  if ($("btnConfirmGwBatchDel")) {
    $("btnConfirmGwBatchDel").addEventListener("click", () => {
      if (!gwProfile || !gwNodeSelectedSet.size) return;
      const delSet = new Set(gwNodeSelectedSet);
      const before = (gwProfile.nodes || []).length;
      gwProfile.nodes = (gwProfile.nodes || []).filter((n) => !delSet.has(n.tag));
      const removed = before - gwProfile.nodes.length;
      (gwProfile.urltest_groups || []).forEach((g0) => {
        if (Array.isArray(g0.manual_nodes)) {
          g0.manual_nodes = g0.manual_nodes.filter((x) => !delSet.has(x));
        }
      });
      gwNodeSelectedSet.clear();
      gwProfileDirty = true;
      syncActiveProfileCache();
      window._closeAllModals();
      renderGatewayPipeline();
      showAlert("gwProxyMsg", "warn", L(
        `已批量删除 ${removed} 个节点，请点击「保存」或「编译并启用」生效。`,
        `Deleted ${removed} node(s). Click Save or Compile & Start.`
      ));
    });
  }

  function toggleSbOutFields() {
    const tp = $("sbOutType").value;
    document.querySelectorAll(".sb-out-uuid").forEach((el) => el.classList.toggle("hidden", !["vless", "vmess", "tuic"].includes(tp)));
    document.querySelectorAll(".sb-out-user").forEach((el) => el.classList.toggle("hidden", !["naive", "socks", "http"].includes(tp)));
    document.querySelectorAll(".sb-out-pass").forEach((el) => el.classList.toggle("hidden", !["trojan", "shadowsocks", "hysteria2", "tuic", "anytls", "shadowtls", "naive", "mirage", "socks", "http"].includes(tp)));
    document.querySelectorAll(".sb-out-method").forEach((el) => el.classList.toggle("hidden", tp !== "shadowsocks"));
    document.querySelectorAll(".sb-out-flow").forEach((el) => el.classList.toggle("hidden", tp !== "vless"));
    document.querySelectorAll(".sb-out-stls").forEach((el) => el.classList.toggle("hidden", tp !== "shadowtls"));
    document.querySelectorAll(".sb-out-anytls").forEach((el) => el.classList.toggle("hidden", tp !== "anytls"));
    document.querySelectorAll(".sb-out-wg").forEach((el) => el.classList.toggle("hidden", tp !== "wireguard"));
    document.querySelectorAll(".sb-out-mirage").forEach((el) => el.classList.toggle("hidden", tp !== "mirage"));
    document.querySelectorAll(".sb-out-tlsbox").forEach((el) => el.classList.toggle("hidden", ["mirage", "wireguard"].includes(tp)));
    if (["anytls", "shadowtls", "trojan", "hysteria2", "tuic", "naive"].includes(tp) && gwEditOutIdx < 0 && $("sbOutTls")) {
      $("sbOutTls").checked = true;
    }
  }
  if ($("sbOutType")) $("sbOutType").addEventListener("change", toggleSbOutFields);

  window._editSbOut = (idx) => {
    gwEditOutIdx = idx;
    const o = (gwProfile && idx >= 0) ? gwProfile.nodes[idx] : null;
    if ($("sbOutModalTitle")) $("sbOutModalTitle").textContent = o ? L("编辑出口节点", "Edit Outbound Node") : L("添加出口节点", "Add Outbound Node");
    if ($("gwDetourList")) {
      const curTag = (o && o.tag) || "";
      $("gwDetourList").innerHTML = ((gwProfile && gwProfile.nodes) || [])
        .filter((n) => n.tag && n.tag !== curTag)
        .map((n) => `<option value="${esc(n.tag)}">${esc(n.type)}</option>`).join("");
    }
    $("sbOutType").value = (o && o.type) || (currentGwEngine() === "mirage-rs" ? "mirage" : "vless");
    $("sbOutTag").value = (o && o.tag) || "";
    $("sbOutServer").value = (o && o.server) || "";
    $("sbOutPort").value = (o && o.server_port) || 443;
    $("sbOutUuid").value = (o && o.uuid) || "";
    $("sbOutUser").value = (o && o.username) || "";
    $("sbOutPass").value = (o && o.password) || "";
    $("sbOutMethod").value = (o && o.method) || "aes-256-gcm";
    $("sbOutFlow").value = (o && o.flow) || "";
    $("sbOutStlsVer").value = String((o && o.version) || 3);
    $("sbOutAnyIdleChk").value = (o && o.idle_session_check_interval) || "";
    $("sbOutAnyIdleTo").value = (o && o.idle_session_timeout) || "";
    $("sbOutAnyMinIdle").value = (o && o.min_idle_session !== undefined) ? o.min_idle_session : 0;
    $("sbOutWgPriv").value = (o && o.private_key) || "";
    $("sbOutWgPub").value = (o && o.peer_public_key) || "";
    $("sbOutWgAddr").value = (o && Array.isArray(o.local_address)) ? o.local_address.join(", ") : ((o && o.local_address) || "10.0.0.2/32");
    $("sbOutCamo").value = (o && o.camouflage_host) || "www.apple.com";
    $("sbOutPool").value = (o && o.pool_size) || 50;
    $("sbOutPfs").checked = !!(o && o.pfs);
    $("sbOutDetour").value = (o && o.detour) || "";
    const tls = (o && o.tls) || {};
    $("sbOutTls").checked = !!tls.enabled;
    $("sbOutSni").value = tls.server_name || "";
    $("sbOutFp").value = (tls.utls && tls.utls.fingerprint) || "";
    $("sbOutPbk").value = (tls.reality && tls.reality.public_key) || "";
    $("sbOutSid").value = (tls.reality && tls.reality.short_id) || "";
    $("sbOutInsecure").checked = !!tls.insecure;
    const tr = (o && o.transport) || {};
    $("sbOutTrans").value = tr.type || "";
    $("sbOutPath").value = tr.path || tr.service_name || "";
    $("sbOutHost").value = (tr.headers && tr.headers.Host) || (Array.isArray(tr.host) ? tr.host.join(",") : (tr.host || ""));
    const known = new Set(["type", "tag", "server", "server_port", "uuid", "username", "password", "method", "flow", "version", "idle_session_check_interval", "idle_session_timeout", "min_idle_session", "private_key", "peer_public_key", "local_address", "camouflage_host", "pool_size", "pfs", "detour", "tls", "transport", "in_selector", "in_urltest", "enabled", "sub_id"]);
    const extra = {};
    if (o) Object.keys(o).forEach((k) => { if (!known.has(k)) extra[k] = o[k]; });
    $("sbOutExtra").value = Object.keys(extra).length ? JSON.stringify(extra, null, 2) : "";
    toggleSbOutFields();
    openModal("modalSbOutbound");
  };
  if ($("btnSbAddOut")) $("btnSbAddOut").addEventListener("click", () => window._editSbOut(-1));
  if ($("btnSaveSbOut")) {
    $("btnSaveSbOut").addEventListener("click", () => {
      if (!gwProfile) gwProfile = ensureGwProfile({});
      let extra = {};
      const exRaw = $("sbOutExtra").value.trim();
      if (exRaw) { try { extra = JSON.parse(exRaw); } catch (e) { return showToast("err", "Extra JSON error: " + e.message); } }
      const tp = $("sbOutType").value;
      const prev = gwEditOutIdx >= 0 ? gwProfile.nodes[gwEditOutIdx] : null;
      const isUnderlay = tp === "shadowtls";
      const item = Object.assign({}, extra, {
        type: tp,
        tag: $("sbOutTag").value.trim() || `${tp}-${gwProfile.nodes.length + 1}`,
        server: $("sbOutServer").value.trim(),
        server_port: Number($("sbOutPort").value) || 443,
        in_selector: prev ? (prev.in_selector !== false) : !isUnderlay,
        in_urltest: prev ? (prev.in_urltest === true) : false,
        enabled: prev ? (prev.enabled !== false) : true,
      });
      if (prev && prev.sub_id) item.sub_id = prev.sub_id;
      if (["vless", "vmess", "tuic"].includes(tp)) item.uuid = $("sbOutUuid").value.trim();
      if (["naive", "socks", "http"].includes(tp) && $("sbOutUser").value.trim()) item.username = $("sbOutUser").value.trim();
      if (["trojan", "shadowsocks", "hysteria2", "tuic", "anytls", "shadowtls", "naive", "mirage", "socks", "http"].includes(tp) && $("sbOutPass").value.trim()) {
        item.password = $("sbOutPass").value.trim();
      }
      if (tp === "shadowsocks") item.method = $("sbOutMethod").value.trim() || "aes-256-gcm";
      if (tp === "vless" && $("sbOutFlow").value.trim()) item.flow = $("sbOutFlow").value.trim();
      if (tp === "shadowtls") item.version = Number($("sbOutStlsVer").value) || 3;
      if (tp === "anytls") {
        if ($("sbOutAnyIdleChk").value.trim()) item.idle_session_check_interval = $("sbOutAnyIdleChk").value.trim();
        if ($("sbOutAnyIdleTo").value.trim()) item.idle_session_timeout = $("sbOutAnyIdleTo").value.trim();
        const mi = Number($("sbOutAnyMinIdle").value) || 0;
        if (mi > 0) item.min_idle_session = mi;
      }
      if (tp === "wireguard") {
        item.private_key = $("sbOutWgPriv").value.trim();
        item.peer_public_key = $("sbOutWgPub").value.trim();
        item.local_address = $("sbOutWgAddr").value.split(",").map((s) => s.trim()).filter(Boolean);
        if (!item.local_address.length) item.local_address = ["10.0.0.2/32"];
      }
      if ($("sbOutDetour").value.trim()) item.detour = $("sbOutDetour").value.trim();
      if (tp === "mirage") {
        item.camouflage_host = $("sbOutCamo").value.trim() || "www.apple.com";
        item.pool_size = Number($("sbOutPool").value) || 50;
        if ($("sbOutPfs").checked) item.pfs = true;
      } else if (tp !== "wireguard") {
        if ($("sbOutTls").checked || $("sbOutPbk").value.trim() || ["anytls", "shadowtls", "trojan", "hysteria2", "tuic", "naive"].includes(tp)) {
          const tls = { enabled: true };
          if ($("sbOutSni").value.trim()) tls.server_name = $("sbOutSni").value.trim();
          if ($("sbOutInsecure").checked) tls.insecure = true;
          if ($("sbOutFp").value.trim()) tls.utls = { enabled: true, fingerprint: $("sbOutFp").value.trim() };
          if ($("sbOutPbk").value.trim()) {
            tls.reality = { enabled: true, public_key: $("sbOutPbk").value.trim(), short_id: $("sbOutSid").value.trim() };
            if (!tls.utls) tls.utls = { enabled: true, fingerprint: "chrome" };
          }
          item.tls = tls;
        }
        const trType = $("sbOutTrans").value;
        if (trType) {
          const tr = { type: trType };
          const p = $("sbOutPath").value.trim();
          const h = $("sbOutHost").value.trim();
          if (trType === "grpc") { if (p) tr.service_name = p; }
          else {
            if (p) tr.path = p;
            if (h) { if (trType === "ws") tr.headers = { Host: h }; else if (trType === "http") tr.host = h.split(",").map((x) => x.trim()).filter(Boolean); else tr.host = h; }
          }
          item.transport = tr;
        }
      }
      if (gwEditOutIdx >= 0) gwProfile.nodes[gwEditOutIdx] = item; else gwProfile.nodes.push(item);
      gwProfileDirty = true;
      syncActiveProfileCache();
      renderGatewayPipeline();
      window._closeAllModals();
    });
  }
  window._delSbOut = (idx) => {
    if (!gwProfile) return;
    gwProfile.nodes.splice(idx, 1);
    gwProfileDirty = true;
    syncActiveProfileCache();
    renderGatewayPipeline();
  };

  // --- Paste Share URIs / One-Time Import Modal ---
  function openImportNodesModal() {
    hideAlert("sbImportMsg");
    if ($("sbImportText")) {
      $("sbImportText").placeholder = isMrEngine()
        ? "mirage://password@host:443?sni=www.apple.com#Mirage-HK\nss://...\n{ \"outbounds\": [...] }"
        : "anytls://...\nshadowtls://...\nvless://...\nhy2://...";
    }
    openModal("modalSbImport");
  }
  if ($("btnSbImportOpen")) $("btnSbImportOpen").addEventListener("click", openImportNodesModal);
  if ($("btnMrImportOpen")) $("btnMrImportOpen").addEventListener("click", openImportNodesModal);
  async function doImportNodes(useUrl) {
    hideAlert("sbImportMsg");
    if (!gwProfile) gwProfile = ensureGwProfile({});
    const payload = useUrl ? { url: $("sbImportUrl").value.trim() } : { text: $("sbImportText").value };
    if (useUrl && !payload.url) return showAlert("sbImportMsg", "err", L("请输入订阅 URL。", "Enter a subscription URL first."));
    if (!useUrl && !payload.text.trim()) return showAlert("sbImportMsg", "err", L("请粘贴节点链接、Base64、Clash YAML 或 JSON。", "Paste share links, Base64, Clash YAML, or JSON."));
    try {
      const r = await api("/api/proxy/parse-nodes", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const existing = new Set((gwProfile.nodes || []).map((x) => x.tag));
      const reserved = new Set(["direct", "block", "proxy", ...(gwProfile.urltest_groups || []).map((g) => g.tag)]);
      const renameMap = {};
      const imported = [];
      let skippedMr = 0;
      const mrAllowed = new Set(["mirage", "pyreality", "shadowsocks", "wireguard"]);
      (r.outbounds || []).forEach((ob) => {
        if (isMrEngine() && !mrAllowed.has(String(ob.type || "").toLowerCase())) {
          skippedMr += 1;
          return;
        }
        const origTag = ob.tag || ob.type || "node";
        let tag = origTag;
        let seq = 2;
        while (existing.has(tag) || reserved.has(tag)) { tag = `${origTag}-${seq++}`; }
        if (tag !== origTag) renameMap[origTag] = tag;
        ob.tag = tag;
        const isUnderlay = String(ob.type || "").toLowerCase() === "shadowtls";
        if (ob.in_selector === undefined) ob.in_selector = !isUnderlay;
        if (ob.in_urltest === undefined) ob.in_urltest = false;
        if (ob.enabled === undefined) ob.enabled = true;
        existing.add(tag);
        imported.push(ob);
      });
      if (isMrEngine() && !imported.length && skippedMr > 0) {
        return showAlert("sbImportMsg", "err", L(`解析到 ${skippedMr} 个节点，但均非 Mirage-rs 支持协议（仅支持 mirage / shadowsocks / wireguard）。`, `Parsed ${skippedMr} node(s), none supported by Mirage-rs (supports mirage/shadowsocks/wireguard).`));
      }
      imported.forEach((ob) => {
        if (ob.detour && renameMap[ob.detour]) ob.detour = renameMap[ob.detour];
        gwProfile.nodes.push(ob);
      });
      gwProfileDirty = true;
      syncActiveProfileCache();
      if ($("sbImportText")) $("sbImportText").value = "";
      if ($("sbImportUrl")) $("sbImportUrl").value = "";
      renderGatewayPipeline();
      window._closeAllModals();
      const skipTxt = skippedMr > 0 ? L(`（已过滤 ${skippedMr} 个非 Mirage 协议节点）`, ` (filtered ${skippedMr} non-Mirage node(s))`) : "";
      showAlert("gwProxyMsg", "ok", L(
        `已导入 ${imported.length} 个节点（格式：${r.format}）${skipTxt}，可在上方测速组中自由选择组合，点击「编译并启用」生效。`,
        `Imported ${imported.length} node(s) (${r.format})${skipTxt}. Select them in URLTest groups above and click Compile & Start.`
      ));
    } catch (e) {
      showAlert("sbImportMsg", "err", e.message);
    }
  }
  if ($("btnSbFetchSub")) $("btnSbFetchSub").addEventListener("click", () => doImportNodes(true));
  if ($("btnSbImportRun")) $("btnSbImportRun").addEventListener("click", () => doImportNodes(false));

  // --- Dedicated Mirage-rs Native Node Modal (#modalMrNode) ---
  let mrEditNodeIdx = -1;
  function toggleMrNodeFields() {
    const tp = $("mrNodeType") ? $("mrNodeType").value : "mirage";
    document.querySelectorAll(".mr-node-mirage").forEach((el) => el.classList.toggle("hidden", tp !== "mirage"));
    document.querySelectorAll(".mr-node-ss").forEach((el) => el.classList.toggle("hidden", tp !== "shadowsocks"));
    document.querySelectorAll(".mr-node-wg").forEach((el) => el.classList.toggle("hidden", tp !== "wireguard"));
  }
  if ($("mrNodeType")) $("mrNodeType").addEventListener("change", toggleMrNodeFields);

  window._editMrNode = (idx) => {
    mrEditNodeIdx = idx;
    hideAlert("mrNodeModalErr");
    const n = (gwProfile && idx >= 0) ? gwProfile.nodes[idx] : null;
    if ($("mrNodeModalTitle")) $("mrNodeModalTitle").textContent = n ? L("编辑 Mirage-rs 节点", "Edit Mirage-rs Node") : L("添加 Mirage-rs 节点", "Add Mirage-rs Node");
    const tp = (n && ["mirage", "shadowsocks", "wireguard"].includes(n.type)) ? n.type : "mirage";
    if ($("mrNodeTag")) $("mrNodeTag").value = (n && n.tag) || "";
    if ($("mrNodeType")) $("mrNodeType").value = tp;
    if ($("mrNodeServer")) $("mrNodeServer").value = (n && n.server) || "";
    if ($("mrNodePort")) $("mrNodePort").value = (n && n.server_port) || (tp === "wireguard" ? 51820 : 443);
    if ($("mrNodePwd")) $("mrNodePwd").value = (n && n.password) || "";
    if ($("mrNodeCamo")) $("mrNodeCamo").value = (n && n.camouflage_host) || "www.apple.com";
    if ($("mrNodePool")) $("mrNodePool").value = (n && n.pool_size) || 50;
    if ($("mrNodePfs")) $("mrNodePfs").checked = !!(n && n.pfs);
    if ($("mrNodeSsMethod")) $("mrNodeSsMethod").value = (n && n.method) || "2022-blake3-aes-128-gcm";
    if ($("mrNodeSsPwd")) $("mrNodeSsPwd").value = (n && n.password) || "";
    if ($("mrNodeSsUdp")) $("mrNodeSsUdp").value = (n && n.udp) || "block";
    if ($("mrNodeWgPriv")) $("mrNodeWgPriv").value = (n && n.private_key) || "";
    if ($("mrNodeWgPub")) $("mrNodeWgPub").value = (n && n.peer_public_key) || "";
    if ($("mrNodeWgAddr")) $("mrNodeWgAddr").value = (n && Array.isArray(n.local_address) ? n.local_address.join(", ") : (n && n.local_address)) || "10.0.0.2/32";
    if ($("mrNodeWgMtu")) $("mrNodeWgMtu").value = (n && n.mtu) || 1280;
    if ($("mrNodeEnabled")) $("mrNodeEnabled").checked = !n || n.enabled !== false;
    if ($("mrNodeInSel")) $("mrNodeInSel").checked = !n || n.in_selector !== false;
    toggleMrNodeFields();
    openModal("modalMrNode");
  };
  if ($("btnMrAddOut")) $("btnMrAddOut").addEventListener("click", () => window._editMrNode(-1));
  if ($("btnSaveMrNode")) {
    $("btnSaveMrNode").addEventListener("click", () => {
      hideAlert("mrNodeModalErr");
      if (!gwProfile) gwProfile = ensureGwProfile({ engine: "mirage-rs" });
      const tp = $("mrNodeType").value;
      const srv = $("mrNodeServer").value.trim();
      const port = Number($("mrNodePort").value) || 443;
      const tag = $("mrNodeTag").value.trim() || `${tp}-${srv || "node"}:${port}`;
      if (!srv) return showAlert("mrNodeModalErr", "err", L("请填写服务器地址。", "Server address is required."));
      const item = {
        type: tp,
        tag,
        server: srv,
        server_port: port,
        enabled: $("mrNodeEnabled").checked,
        in_selector: $("mrNodeInSel").checked,
        in_urltest: mrEditNodeIdx >= 0 ? !!gwProfile.nodes[mrEditNodeIdx].in_urltest : false,
      };
      if (mrEditNodeIdx >= 0 && gwProfile.nodes[mrEditNodeIdx].sub_id) item.sub_id = gwProfile.nodes[mrEditNodeIdx].sub_id;
      if (tp === "mirage") {
        const pwd = $("mrNodePwd").value.trim();
        if (!pwd) return showAlert("mrNodeModalErr", "err", L("请填写 Mirage 密码。", "Mirage password is required."));
        item.password = pwd;
        item.camouflage_host = $("mrNodeCamo").value.trim() || "www.apple.com";
        item.pool_size = Math.max(1, Math.min(256, Number($("mrNodePool").value) || 50));
        if ($("mrNodePfs").checked) item.pfs = true;
      } else if (tp === "shadowsocks") {
        const pwd = $("mrNodeSsPwd").value.trim();
        if (!pwd) return showAlert("mrNodeModalErr", "err", L("请填写 Shadowsocks 密码。", "Shadowsocks password is required."));
        item.method = $("mrNodeSsMethod").value;
        item.password = pwd;
        item.udp = $("mrNodeSsUdp").value || "block";
      } else if (tp === "wireguard") {
        item.private_key = $("mrNodeWgPriv").value.trim();
        item.peer_public_key = $("mrNodeWgPub").value.trim();
        if (!item.private_key || !item.peer_public_key) return showAlert("mrNodeModalErr", "err", L("请填写 WireGuard 私钥和服务端公钥。", "Private key and peer public key are required."));
        item.local_address = $("mrNodeWgAddr").value.split(",").map((s) => s.trim()).filter(Boolean);
        item.mtu = Number($("mrNodeWgMtu").value) || 1280;
      }
      if (mrEditNodeIdx >= 0) gwProfile.nodes[mrEditNodeIdx] = item;
      else gwProfile.nodes.push(item);
      gwProfileDirty = true;
      syncActiveProfileCache();
      renderGatewayPipeline();
      window._closeAllModals();
    });
  }

  // --- Dedicated Mirage-rs Multi-Line Routing Rule Modal (#modalMrRoute) & Presets ---
  const MR_GEOSITE_PRESETS = ["cn", "geolocation-!cn", "category-ads-all", "private", "openai", "google", "youtube", "telegram", "github", "apple", "microsoft"];
  const MR_GEOIP_PRESETS = ["cn", "private", "telegram", "google", "cloudflare", "netflix"];
  let mrEditRuleIdx = -1;

  function switchMrRuleCat(cat) {
    let activeBtn = null;
    document.querySelectorAll("#mrRuleCatNav .route-cat-btn").forEach((b) => {
      const on = b.dataset.mrcat === cat;
      b.classList.toggle("active", on);
      if (on) activeBtn = b;
    });
    if (activeBtn && typeof activeBtn.scrollIntoView === "function") {
      activeBtn.scrollIntoView({ behavior: "smooth", block: "nearest", inline: "center" });
    }
    document.querySelectorAll("#modalMrRoute .route-pane").forEach((p) => {
      p.classList.toggle("hidden", p.dataset.mrpane !== cat);
    });
  }
  document.querySelectorAll("#mrRuleCatNav .route-cat-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchMrRuleCat(btn.dataset.mrcat));
  });

  function validateMrRuleRegex() {
    const errBox = $("mrRuleRegexErr");
    if (!errBox || !$("mrRuleDomRegex")) return "";
    const lines = String($("mrRuleDomRegex").value || "").split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const ln = lines[i].trim();
      if (!ln || ln.startsWith("#")) continue;
      try { new RegExp(ln); }
      catch (e) {
        const msg = L(`第 ${i + 1} 行正则语法错误：${e.message}`, `Line ${i + 1} invalid regex: ${e.message}`);
        errBox.textContent = msg;
        errBox.className = "alert show err";
        return msg;
      }
    }
    errBox.textContent = "";
    errBox.className = "alert err";
    return "";
  }

  function renderMrGeoChips(boxId, taId, presets) {
    const box = $(boxId);
    const ta = $(taId);
    if (!box || !ta) return;
    const activeSet = new Set(parseRuleLines(ta.value, false));
    box.innerHTML = presets.map((tg) => `
      <button type="button" class="route-rs-chip ${activeSet.has(tg) ? "active" : ""}" data-gtag="${esc(tg)}">${activeSet.has(tg) ? "✓ " : "+ "}${esc(tg)}</button>
    `).join("");
    box.querySelectorAll(".route-rs-chip").forEach((btn) => {
      btn.addEventListener("click", () => {
        const tg = btn.dataset.gtag;
        const cur = parseRuleLines(ta.value, false);
        const idx = cur.indexOf(tg);
        if (idx >= 0) cur.splice(idx, 1);
        else cur.push(tg);
        ta.value = cur.join("\n");
        updateMrRuleCounts();
      });
    });
  }

  function updateMrRuleCounts() {
    const cGs = parseRuleLines($("mrRuleGeosite") ? $("mrRuleGeosite").value : "", false).length;
    const cGi = parseRuleLines($("mrRuleGeoip") ? $("mrRuleGeoip").value : "", false).length;
    const cSuf = parseRuleLines($("mrRuleDomSuf") ? $("mrRuleDomSuf").value : "", false).length;
    const cExact = parseRuleLines($("mrRuleDomExact") ? $("mrRuleDomExact").value : "", false).length;
    const cKw = parseRuleLines($("mrRuleDomKw") ? $("mrRuleDomKw").value : "", false).length;
    const cRegex = parseRuleLines($("mrRuleDomRegex") ? $("mrRuleDomRegex").value : "", true).length;
    const cIp = parseRuleLines($("mrRuleIpCidr") ? $("mrRuleIpCidr").value : "", false).length
      + parseCommaSimple($("mrRulePort") ? $("mrRulePort").value : "", true).length
      + parseCommaSimple($("mrRuleInbound") ? $("mrRuleInbound").value : "", false).length
      + ($("mrRulePrivate") && $("mrRulePrivate").checked ? 1 : 0);

    const pairs = [
      ["geosite", "mrRuleCntGs", cGs, "GeoSite"],
      ["geoip", "mrRuleCntGi", cGi, "GeoIP"],
      ["domain_suffix", "mrRuleCntSuf", cSuf, L("后缀", "suffix")],
      ["domain", "mrRuleCntExact", cExact, L("域名", "domain")],
      ["domain_keyword", "mrRuleCntKw", cKw, L("关键字", "keyword")],
      ["domain_regex", "mrRuleCntRegex", cRegex, L("正则", "regex")],
      ["ip_port", "mrRuleCntIp", cIp, "IP/Port"],
    ];
    const pills = [];
    pairs.forEach(([cat, id, cnt, lbl]) => {
      if ($(id)) $(id).textContent = String(cnt);
      const navBtn = document.querySelector(`#mrRuleCatNav .route-cat-btn[data-mrcat="${cat}"]`);
      if (navBtn) navBtn.classList.toggle("has-items", cnt > 0);
      if (cnt > 0) pills.push(`<button type="button" class="route-sum-pill" data-jump="${cat}">${esc(lbl)}: ${cnt}</button>`);
    });
    if ($("mrRuleSumChips")) {
      $("mrRuleSumChips").innerHTML = pills.length
        ? pills.join("")
        : `<span class="muted" style="font-size:11.5px;">${L("未填写匹配条件", "No match conditions")}</span>`;
      $("mrRuleSumChips").querySelectorAll(".route-sum-pill").forEach((b) => {
        b.addEventListener("click", () => switchMrRuleCat(b.dataset.jump));
      });
    }
    validateMrRuleRegex();
    renderMrGeoChips("mrRuleGsChips", "mrRuleGeosite", MR_GEOSITE_PRESETS);
    renderMrGeoChips("mrRuleGiChips", "mrRuleGeoip", MR_GEOIP_PRESETS);
  }
  ["mrRuleGeosite", "mrRuleGeoip", "mrRuleDomSuf", "mrRuleDomExact", "mrRuleDomKw", "mrRuleDomRegex", "mrRuleIpCidr", "mrRulePort", "mrRuleInbound"]
    .forEach((id) => { const el = $(id); if (el) el.addEventListener("input", updateMrRuleCounts); });
  if ($("mrRulePrivate")) $("mrRulePrivate").addEventListener("change", updateMrRuleCounts);

  document.querySelectorAll(".mr-rquick-add").forEach((btn) => {
    const inpId = btn.dataset.input;
    const tgtId = btn.dataset.target;
    const isRx = btn.dataset.regex === "1";
    const runAdd = () => {
      const inp = $(inpId); const ta = $(tgtId);
      if (!inp || !ta) return;
      const raw = inp.value.trim();
      if (!raw) return;
      const cur = parseRuleLines(ta.value, isRx);
      parseRuleLines(raw, isRx).forEach((x) => { if (!cur.includes(x)) cur.push(x); });
      ta.value = cur.join("\n");
      inp.value = "";
      updateMrRuleCounts();
      inp.focus();
    };
    btn.addEventListener("click", runAdd);
    const inp = $(inpId);
    if (inp) inp.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); runAdd(); } });
  });
  document.querySelectorAll(".mr-rclean-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const ta = $(btn.dataset.target);
      if (!ta) return;
      ta.value = parseRuleLines(ta.value, btn.dataset.regex === "1").join("\n");
      updateMrRuleCounts();
    });
  });
  document.querySelectorAll(".mr-rclear-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const ta = $(btn.dataset.target);
      if (!ta) return;
      ta.value = "";
      updateMrRuleCounts();
    });
  });

  window._editMrRule = (idx) => {
    mrEditRuleIdx = idx;
    const r = (gwProfile && idx >= 0) ? gwProfile.route.rules[idx] : null;
    if ($("mrRuleModalTitle")) $("mrRuleModalTitle").textContent = r ? L("编辑 Mirage-rs 路由规则", "Edit Mirage-rs Routing Rule") : L("添加 Mirage-rs 路由规则", "Add Mirage-rs Routing Rule");
    const utTags = ((gwProfile && gwProfile.urltest_groups) || []).map((g) => g.tag).filter(Boolean);
    const tags = Array.from(new Set([
      (gwProfile && gwProfile.groups && gwProfile.groups.selector_tag) || "proxy",
      ...utTags,
      "direct",
      "block",
      ...((gwProfile && gwProfile.nodes) || []).filter((n) => n.enabled !== false).map((n) => n.tag),
    ].filter(Boolean)));
    if ($("mrRuleOutbound")) {
      $("mrRuleOutbound").innerHTML = tags.map((tg) => `<option value="${esc(tg)}">${esc(tg)}</option>`).join("");
      const curOut = (r && r.kind === "reject") ? "block" : ((r && r.outbound) || "proxy");
      $("mrRuleOutbound").value = tags.includes(curOut) ? curOut : tags[0];
    }
    const joinLines = (v) => Array.isArray(v) ? v.join("\n") : (v !== undefined && v !== null ? String(v) : "");
    const joinComma = (v) => Array.isArray(v) ? v.join(", ") : (v !== undefined && v !== null ? String(v) : "");
    $("mrRuleGeosite").value = joinLines(r && r.geosite);
    $("mrRuleGeoip").value = joinLines(r && r.geoip);
    $("mrRuleDomSuf").value = joinLines(r && r.domain_suffix);
    $("mrRuleDomExact").value = joinLines(r && r.domain);
    $("mrRuleDomKw").value = joinLines(r && r.domain_keyword);
    $("mrRuleDomRegex").value = joinLines(r && r.domain_regex);
    $("mrRuleIpCidr").value = joinLines(r && r.ip_cidr);
    $("mrRulePort").value = joinComma(r && r.port);
    $("mrRuleInbound").value = joinComma(r && r.inbound);
    $("mrRulePrivate").checked = !!(r && r.ip_is_private);
    ["mrQuickGs", "mrQuickGi", "mrQuickSuf", "mrQuickExact", "mrQuickKw", "mrQuickRegex", "mrQuickIp"].forEach((id) => {
      if ($(id)) $(id).value = "";
    });
    updateMrRuleCounts();
    let initCat = "geosite";
    if (r) {
      if (r.geosite && r.geosite.length) initCat = "geosite";
      else if (r.geoip && r.geoip.length) initCat = "geoip";
      else if (r.domain_suffix && r.domain_suffix.length) initCat = "domain_suffix";
      else if (r.domain && r.domain.length) initCat = "domain";
      else if (r.domain_keyword && r.domain_keyword.length) initCat = "domain_keyword";
      else if (r.domain_regex && r.domain_regex.length) initCat = "domain_regex";
      else if ((r.ip_cidr && r.ip_cidr.length) || r.port || r.inbound) initCat = "ip_port";
    }
    switchMrRuleCat(initCat);
    openModal("modalMrRoute");
  };
  if ($("btnMrAddRule")) $("btnMrAddRule").addEventListener("click", () => window._editMrRule(-1));
  if ($("btnSaveMrRule")) {
    $("btnSaveMrRule").addEventListener("click", () => {
      document.querySelectorAll(".mr-rquick-add").forEach((btn) => {
        const inp = $(btn.dataset.input);
        if (inp && inp.value.trim()) btn.click();
      });
      if (validateMrRuleRegex()) { switchMrRuleCat("domain_regex"); return; }
      if (!gwProfile) gwProfile = ensureGwProfile({ engine: "mirage-rs" });
      const outTag = $("mrRuleOutbound").value || "proxy";
      const item = { kind: outTag === "block" ? "reject" : "route", outbound: outTag, enabled: true };
      [
        ["geosite", $("mrRuleGeosite").value, false],
        ["geoip", $("mrRuleGeoip").value, false],
        ["domain_suffix", $("mrRuleDomSuf").value, false],
        ["domain", $("mrRuleDomExact").value, false],
        ["domain_keyword", $("mrRuleDomKw").value, false],
        ["domain_regex", $("mrRuleDomRegex").value, true],
        ["ip_cidr", $("mrRuleIpCidr").value, false],
      ].forEach(([k, v, isRx]) => {
        const arr = parseRuleLines(v, isRx);
        if (arr.length) item[k] = arr;
      });
      const ports = parseCommaSimple($("mrRulePort").value, true);
      if (ports.length) item.port = ports;
      const inbs = parseCommaSimple($("mrRuleInbound").value, false);
      if (inbs.length) item.inbound = inbs;
      if ($("mrRulePrivate").checked) item.ip_is_private = true;
      if (mrEditRuleIdx >= 0) gwProfile.route.rules[mrEditRuleIdx] = item;
      else gwProfile.route.rules.push(item);
      gwProfileDirty = true;
      syncActiveProfileCache();
      renderGatewayPipeline();
      window._closeAllModals();
    });
  }
  if ($("btnMrPresetLan")) {
    $("btnMrPresetLan").addEventListener("click", () => {
      if (!gwProfile) gwProfile = ensureGwProfile({ engine: "mirage-rs" });
      if (!gwProfile.route.rules.some((r) => r.ip_is_private && r.outbound === "direct")) {
        gwProfile.route.rules.push({ kind: "route", ip_is_private: true, outbound: "direct", enabled: true });
        gwProfileDirty = true;
        syncActiveProfileCache();
        renderGatewayPipeline();
      }
    });
  }
  if ($("btnMrPresetCn")) {
    $("btnMrPresetCn").addEventListener("click", () => {
      if (!gwProfile) gwProfile = ensureGwProfile({ engine: "mirage-rs" });
      gwProfile.route.rules.push({ kind: "route", geosite: ["cn"], geoip: ["cn"], outbound: "direct", enabled: true });
      gwProfileDirty = true;
      syncActiveProfileCache();
      renderGatewayPipeline();
    });
  }
  if ($("btnMrPresetAds")) {
    $("btnMrPresetAds").addEventListener("click", () => {
      if (!gwProfile) gwProfile = ensureGwProfile({ engine: "mirage-rs" });
      gwProfile.route.rules.push({ kind: "reject", geosite: ["category-ads-all"], outbound: "block", enabled: true });
      gwProfileDirty = true;
      syncActiveProfileCache();
      renderGatewayPipeline();
    });
  }

  // --- Section 2: Routing Rules, Presets & Rule Sets ---
  if ($("btnGwPresetLan")) {
    $("btnGwPresetLan").addEventListener("click", () => {
      if (!gwProfile) gwProfile = ensureGwProfile({});
      if (!gwProfile.route.rules.some((r) => r.ip_is_private && r.outbound === "direct")) {
        gwProfile.route.rules.push({ kind: "route", ip_is_private: true, outbound: "direct", enabled: true });
        gwProfileDirty = true;
        syncActiveProfileCache();
        renderGatewayPipeline();
      }
    });
  }
  if ($("btnGwPresetCn")) {
    $("btnGwPresetCn").addEventListener("click", () => {
      if (!gwProfile) gwProfile = ensureGwProfile({});
      gwProfile.route.rules.push({ kind: "route", geosite: ["cn"], geoip: ["cn"], domain_suffix: ["cn"], outbound: "direct", enabled: true });
      gwProfileDirty = true;
      syncActiveProfileCache();
      renderGatewayPipeline();
    });
  }

  function toggleSbRuleOut() {
    if ($("sbRuleOutWrap")) $("sbRuleOutWrap").classList.toggle("hidden", $("sbRuleAction").value !== "route");
  }
  if ($("sbRuleAction")) $("sbRuleAction").addEventListener("change", toggleSbRuleOut);

  function parseRuleLines(raw, isRegex) {
    const out = [];
    const seen = new Set();
    String(raw || "").split(/\r?\n/).forEach((ln) => {
      const t0 = ln.trim();
      if (!t0 || t0.startsWith("#")) return;
      const parts = isRegex ? [t0] : t0.split(/[,，;\s]+/).map((s) => s.trim()).filter(Boolean);
      parts.forEach((p) => {
        if (!p || seen.has(p)) return;
        seen.add(p);
        out.push(p);
      });
    });
    return out;
  }

  function parseCommaSimple(raw, asInt) {
    const out = [];
    const seen = new Set();
    String(raw || "").split(/[\r\n,，;]+/).forEach((s) => {
      const t0 = s.trim();
      if (!t0) return;
      const val = (asInt && /^\d+$/.test(t0)) ? Number(t0) : t0;
      const key = String(val);
      if (!seen.has(key)) { seen.add(key); out.push(val); }
    });
    return out;
  }

  function switchSbRuleCat(cat) {
    let activeBtn = null;
    document.querySelectorAll("#sbRuleCatNav .route-cat-btn").forEach((b) => {
      const on = b.dataset.rcat === cat;
      b.classList.toggle("active", on);
      if (on) activeBtn = b;
    });
    if (activeBtn && typeof activeBtn.scrollIntoView === "function") {
      activeBtn.scrollIntoView({ behavior: "smooth", block: "nearest", inline: "center" });
    }
    document.querySelectorAll("#modalSbRoute .route-pane").forEach((p) => {
      p.classList.toggle("hidden", p.dataset.rpane !== cat);
    });
  }
  document.querySelectorAll("#sbRuleCatNav .route-cat-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchSbRuleCat(btn.dataset.rcat));
  });

  function validateSbRuleRegex() {
    const errBox = $("sbRuleRegexErr");
    if (!errBox || !$("sbRuleDomRegex")) return "";
    const lines = String($("sbRuleDomRegex").value || "").split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const ln = lines[i].trim();
      if (!ln || ln.startsWith("#")) continue;
      try { new RegExp(ln); }
      catch (e) {
        const msg = L(`第 ${i + 1} 行正则语法错误：${e.message}`, `Line ${i + 1} invalid regex: ${e.message}`);
        errBox.textContent = msg;
        errBox.className = "alert show err";
        return msg;
      }
    }
    errBox.textContent = "";
    errBox.className = "alert err";
    return "";
  }

  function renderSbRuleRsChips() {
    const box = $("sbRuleRsChips");
    if (!box) return;
    const allRs = ((gwProfile && gwProfile.route && gwProfile.route.rule_sets) || []).map((x) => x.tag).filter(Boolean);
    const activeSet = new Set(parseRuleLines($("sbRuleSets") ? $("sbRuleSets").value : "", false));
    if (!allRs.length) {
      box.innerHTML = `<span class="muted" style="font-size:11.5px;">${L("尚未添加规则集（可先在外部点「+ 规则集」添加，或直接在下方每行输入标签）。", "No rule sets added yet — type tags below one per line.")}</span>`;
      return;
    }
    box.innerHTML = allRs.map((tg) => `
      <button type="button" class="route-rs-chip ${activeSet.has(tg) ? "active" : ""}" data-rstag="${esc(tg)}">${activeSet.has(tg) ? "✓ " : "+ "}${esc(tg)}</button>
    `).join("");
    box.querySelectorAll(".route-rs-chip").forEach((btn) => {
      btn.addEventListener("click", () => {
        const tg = btn.dataset.rstag;
        const cur = parseRuleLines($("sbRuleSets").value, false);
        const idx = cur.indexOf(tg);
        if (idx >= 0) cur.splice(idx, 1);
        else cur.push(tg);
        $("sbRuleSets").value = cur.join("\n");
        updateSbRuleCounts();
      });
    });
  }

  function updateSbRuleCounts() {
    const cSuf = parseRuleLines($("sbRuleDomSuf") ? $("sbRuleDomSuf").value : "", false).length;
    const cExact = parseRuleLines($("sbRuleDomExact") ? $("sbRuleDomExact").value : "", false).length;
    const cKw = parseRuleLines($("sbRuleDomKw") ? $("sbRuleDomKw").value : "", false).length;
    const cRegex = parseRuleLines($("sbRuleDomRegex") ? $("sbRuleDomRegex").value : "", true).length;
    const cIp = parseRuleLines($("sbRuleIpCidr") ? $("sbRuleIpCidr").value : "", false).length + ($("sbRulePrivate") && $("sbRulePrivate").checked ? 1 : 0);
    const cRs = parseRuleLines($("sbRuleSets") ? $("sbRuleSets").value : "", false).length;
    const cAdv =
      parseCommaSimple($("sbRulePort") ? $("sbRulePort").value : "", true).length +
      parseCommaSimple($("sbRuleProto") ? $("sbRuleProto").value : "", false).length +
      parseCommaSimple($("sbRuleInbound") ? $("sbRuleInbound").value : "", false).length +
      parseCommaSimple($("sbRuleGeosite") ? $("sbRuleGeosite").value : "", false).length +
      parseCommaSimple($("sbRuleGeoip") ? $("sbRuleGeoip").value : "", false).length;

    const pairs = [
      ["domain_suffix", "sbRuleCntSuf", cSuf, L("后缀", "suffix")],
      ["domain", "sbRuleCntExact", cExact, L("域名", "domain")],
      ["domain_keyword", "sbRuleCntKw", cKw, L("关键字", "keyword")],
      ["domain_regex", "sbRuleCntRegex", cRegex, L("正则", "regex")],
      ["ip_cidr", "sbRuleCntIp", cIp, "IP"],
      ["rule_set", "sbRuleCntRs", cRs, "rule_set"],
      ["advanced", "sbRuleCntAdv", cAdv, L("高级", "adv")],
    ];
    const pills = [];
    pairs.forEach(([cat, id, cnt, lbl]) => {
      if ($(id)) $(id).textContent = String(cnt);
      const navBtn = document.querySelector(`#sbRuleCatNav .route-cat-btn[data-rcat="${cat}"]`);
      if (navBtn) navBtn.classList.toggle("has-items", cnt > 0);
      if (cnt > 0) pills.push(`<button type="button" class="route-sum-pill" data-jump="${cat}">${esc(lbl)}: ${cnt}</button>`);
    });
    if ($("sbRuleSumChips")) {
      $("sbRuleSumChips").innerHTML = pills.length
        ? pills.join("")
        : `<span class="muted" style="font-size:11.5px;">${L("未填写匹配条件（将匹配全部流量）", "No match conditions (matches all traffic)")}</span>`;
      $("sbRuleSumChips").querySelectorAll(".route-sum-pill").forEach((b) => {
        b.addEventListener("click", () => switchSbRuleCat(b.dataset.jump));
      });
    }
    validateSbRuleRegex();
    renderSbRuleRsChips();
  }

  ["sbRuleDomSuf", "sbRuleDomExact", "sbRuleDomKw", "sbRuleDomRegex", "sbRuleIpCidr", "sbRuleSets",
    "sbRulePort", "sbRuleProto", "sbRuleInbound", "sbRuleGeosite", "sbRuleGeoip"
  ].forEach((id) => {
    const el = $(id);
    if (el) el.addEventListener("input", updateSbRuleCounts);
  });
  if ($("sbRulePrivate")) $("sbRulePrivate").addEventListener("change", updateSbRuleCounts);

  function addQuickRuleItem(inputId, targetId, isRegex) {
    const inp = $(inputId);
    const ta = $(targetId);
    if (!inp || !ta) return;
    const raw = inp.value.trim();
    if (!raw) return;
    const cur = parseRuleLines(ta.value, isRegex);
    const added = parseRuleLines(raw, isRegex);
    added.forEach((x) => { if (!cur.includes(x)) cur.push(x); });
    ta.value = cur.join("\n");
    inp.value = "";
    updateSbRuleCounts();
    inp.focus();
  }
  document.querySelectorAll(".sb-rquick-add").forEach((btn) => {
    const inpId = btn.dataset.input;
    const tgtId = btn.dataset.target;
    const isRx = btn.dataset.regex === "1";
    btn.addEventListener("click", () => addQuickRuleItem(inpId, tgtId, isRx));
    const inp = $(inpId);
    if (inp) {
      inp.addEventListener("keydown", (e) => {
        if (e.key === "Enter") { e.preventDefault(); addQuickRuleItem(inpId, tgtId, isRx); }
      });
    }
  });
  document.querySelectorAll(".sb-rclean-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const ta = $(btn.dataset.target);
      if (!ta) return;
      ta.value = parseRuleLines(ta.value, btn.dataset.regex === "1").join("\n");
      updateSbRuleCounts();
    });
  });
  document.querySelectorAll(".sb-rclear-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const ta = $(btn.dataset.target);
      if (!ta) return;
      ta.value = "";
      updateSbRuleCounts();
    });
  });

  window._editSbRule = (idx) => {
    gwEditRuleIdx = idx;
    const r = (gwProfile && idx >= 0) ? gwProfile.route.rules[idx] : null;
    if ($("sbRuleModalTitle")) $("sbRuleModalTitle").textContent = r ? L("编辑路由规则", "Edit Routing Rule") : L("添加路由规则", "Add Routing Rule");
    const utTags = ((gwProfile && gwProfile.urltest_groups) || []).map((g) => g.tag).filter(Boolean);
    const tags = Array.from(new Set([
      (gwProfile && gwProfile.groups.selector_tag) || "proxy",
      ...utTags,
      "direct",
      ...((gwProfile && gwProfile.nodes) || []).filter((n) => n.enabled !== false && n.type !== "shadowtls").map((n) => n.tag),
    ].filter(Boolean)));
    $("sbRuleOutbound").innerHTML =
      tags.map((t0) => `<option value="${esc(t0)}">${esc(t0)}</option>`).join("") +
      `<option value="__reject__">${esc(L("block / reject (拦截拒绝)", "block / reject (Refuse)"))}</option>` +
      `<option value="__drop__">${esc(L("block / drop (静默丢弃)", "block / drop (Silent Drop)"))}</option>`;
    if ($("gwRuleSetDatalist")) {
      $("gwRuleSetDatalist").innerHTML = ((gwProfile && gwProfile.route && gwProfile.route.rule_sets) || [])
        .map((rs) => rs.tag ? `<option value="${esc(rs.tag)}"></option>` : "").join("");
    }
    let act = (r && (r.kind || r.action)) || "route";
    if (act === "reject" && r && r.reject_method === "drop") act = "reject-drop";
    $("sbRuleAction").value = act;
    if (r && r.outbound) $("sbRuleOutbound").value = r.outbound;
    const joinLines = (v) => Array.isArray(v) ? v.join("\n") : (v !== undefined && v !== null ? String(v) : "");
    const joinComma = (v) => Array.isArray(v) ? v.join(", ") : (v !== undefined && v !== null ? String(v) : "");
    $("sbRuleDomSuf").value = joinLines(r && r.domain_suffix);
    $("sbRuleDomExact").value = joinLines(r && r.domain);
    $("sbRuleDomKw").value = joinLines(r && r.domain_keyword);
    $("sbRuleDomRegex").value = joinLines(r && r.domain_regex);
    $("sbRuleIpCidr").value = joinLines(r && r.ip_cidr);
    $("sbRuleSets").value = joinLines(r && r.rule_set);
    $("sbRuleProto").value = joinComma(r && r.protocol);
    $("sbRuleInbound").value = joinComma(r && r.inbound);
    $("sbRulePort").value = joinComma(r && r.port);
    $("sbRuleGeosite").value = joinComma(r && r.geosite);
    $("sbRuleGeoip").value = joinComma(r && r.geoip);
    $("sbRulePrivate").checked = !!(r && r.ip_is_private);
    ["sbQuickSuf", "sbQuickExact", "sbQuickKw", "sbQuickRegex", "sbQuickIp", "sbQuickRs"].forEach((id) => {
      if ($(id)) $(id).value = "";
    });
    toggleSbRuleOut();
    updateSbRuleCounts();
    // Auto-select the first populated category when editing an existing rule
    let initCat = "domain_suffix";
    if (r) {
      if (r.domain_suffix && r.domain_suffix.length) initCat = "domain_suffix";
      else if (r.domain && r.domain.length) initCat = "domain";
      else if (r.domain_keyword && r.domain_keyword.length) initCat = "domain_keyword";
      else if (r.domain_regex && r.domain_regex.length) initCat = "domain_regex";
      else if ((r.ip_cidr && r.ip_cidr.length) || r.ip_is_private) initCat = "ip_cidr";
      else if (r.rule_set && r.rule_set.length) initCat = "rule_set";
      else if (r.port || r.protocol || r.inbound || r.geosite || r.geoip) initCat = "advanced";
    }
    switchSbRuleCat(initCat);
    openModal("modalSbRoute");
  };
  if ($("btnSbAddRule")) $("btnSbAddRule").addEventListener("click", () => window._editSbRule(-1));
  if ($("btnSaveSbRule")) {
    $("btnSaveSbRule").addEventListener("click", () => {
      // Flush any uncommitted text in quick-add inputs before validating & saving
      document.querySelectorAll(".sb-rquick-add").forEach((btn) => {
        const inp = $(btn.dataset.input);
        if (inp && inp.value.trim()) {
          addQuickRuleItem(btn.dataset.input, btn.dataset.target, btn.dataset.regex === "1");
        }
      });
      const rxErr = validateSbRuleRegex();
      if (rxErr) {
        switchSbRuleCat("domain_regex");
        return;
      }
      if (!gwProfile) gwProfile = ensureGwProfile({});
      const rawAct = $("sbRuleAction").value;
      const selOut = $("sbRuleOutbound").value;
      let act = rawAct;
      let rejectMethod = "";
      if (rawAct === "reject-drop") {
        act = "reject";
        rejectMethod = "drop";
      } else if (rawAct === "route" && (selOut === "__reject__" || selOut === "__drop__")) {
        act = "reject";
        rejectMethod = selOut === "__drop__" ? "drop" : "";
      }
      const item = { kind: act, enabled: true };
      if (act === "reject" && rejectMethod) item.reject_method = rejectMethod;

      const lineFields = [
        ["domain_suffix", $("sbRuleDomSuf").value, false],
        ["domain", $("sbRuleDomExact").value, false],
        ["domain_keyword", $("sbRuleDomKw").value, false],
        ["domain_regex", $("sbRuleDomRegex").value, true],
        ["ip_cidr", $("sbRuleIpCidr").value, false],
        ["rule_set", $("sbRuleSets").value, false],
      ];
      lineFields.forEach(([k, v, isRx]) => {
        const arr = parseRuleLines(v, isRx);
        if (arr.length) item[k] = arr;
      });
      [
        ["protocol", $("sbRuleProto").value, false],
        ["inbound", $("sbRuleInbound").value, false],
        ["port", $("sbRulePort").value, true],
        ["geosite", $("sbRuleGeosite").value, false],
        ["geoip", $("sbRuleGeoip").value, false],
      ].forEach(([k, v, asInt]) => {
        const arr = parseCommaSimple(v, asInt);
        if (arr.length) item[k] = arr;
      });
      if ($("sbRulePrivate").checked) item.ip_is_private = true;
      if (act === "route") item.outbound = selOut;
      if (gwEditRuleIdx >= 0) gwProfile.route.rules[gwEditRuleIdx] = item; else gwProfile.route.rules.push(item);
      gwProfileDirty = true;
      syncActiveProfileCache();
      renderGatewayPipeline();
      window._closeAllModals();
    });
  }
  window._moveSbRule = (idx, dir) => {
    if (!gwProfile || !Array.isArray(gwProfile.route.rules)) return;
    const visIdxs = gwProfile.route.rules
      .map((r, i) => ({ r, i }))
      .filter(({ r }) => !["sniff", "hijack-dns"].includes(String(r.kind || r.action || "").toLowerCase()))
      .map((x) => x.i);
    const pos = visIdxs.indexOf(idx);
    if (pos < 0) return;
    const targetPos = pos + dir;
    if (targetPos < 0 || targetPos >= visIdxs.length) return;
    const ni = visIdxs[targetPos];
    const tmp = gwProfile.route.rules[idx];
    gwProfile.route.rules[idx] = gwProfile.route.rules[ni];
    gwProfile.route.rules[ni] = tmp;
    gwProfileDirty = true;
    syncActiveProfileCache();
    renderGatewayPipeline();
  };
  window._delSbRule = (idx) => {
    if (!gwProfile) return;
    gwProfile.route.rules.splice(idx, 1);
    gwProfileDirty = true;
    syncActiveProfileCache();
    renderGatewayPipeline();
  };

  // --- Rule Set Modal (GitHub Repo Search + Batch Add + Manual URL) ---
  let rsRepoItems = [];
  let rsRepoMeta = { owner: "", repo: "", branch: "" };
  let rsSelectedMap = new Map(); // path -> item

  function setRsModalMode(mode) {
    const isRepo = mode === "repo";
    if ($("btnRsModeRepo")) $("btnRsModeRepo").classList.toggle("active", isRepo);
    if ($("btnRsModeManual")) $("btnRsModeManual").classList.toggle("active", !isRepo);
    if ($("sbRsRepoPane")) $("sbRsRepoPane").classList.toggle("hidden", !isRepo);
    if ($("sbRsManualPane")) $("sbRsManualPane").classList.toggle("hidden", isRepo);
  }
  if ($("btnRsModeRepo")) $("btnRsModeRepo").addEventListener("click", () => setRsModalMode("repo"));
  if ($("btnRsModeManual")) $("btnRsModeManual").addEventListener("click", () => setRsModalMode("manual"));

  function updateRsAddSelectedBtn() {
    const btn = $("btnRsAddSelected");
    if (!btn) return;
    const n = rsSelectedMap.size;
    btn.textContent = L(`批量添加 (${n})`, `Add Selected (${n})`);
    btn.disabled = n === 0;
  }

  function renderRsRepoList() {
    const tbody = $("sbRsRepoBody");
    const statsEl = $("sbRsRepoStats");
    if (!tbody) return;
    if (!rsRepoItems.length) {
      if (statsEl) statsEl.textContent = "";
      tbody.innerHTML = `<tr><td colspan="5" class="muted">${L("点击上方常用仓库芯片，或粘贴任意 GitHub 规则集仓库地址后点击「拉取列表」。", "Click a preset repo above or enter any GitHub repository URL and click Fetch List.")}</td></tr>`;
      updateRsAddSelectedBtn();
      return;
    }
    const q = ($("sbRsSearch") && $("sbRsSearch").value || "").trim().toLowerCase();
    const qToks = q ? q.split(/\s+/).filter(Boolean) : [];
    const fmtF = ($("sbRsFmtFilter") && $("sbRsFmtFilter").value) || "all";
    const existingTags = new Set(((gwProfile && gwProfile.route && gwProfile.route.rule_sets) || []).map((x) => x.tag));

    const matched = rsRepoItems.filter((it) => {
      if (fmtF !== "all" && it.format !== fmtF) return false;
      if (!qToks.length) return true;
      const hay = `${it.tag} ${it.path}`.toLowerCase();
      return qToks.every((tok) => hay.includes(tok));
    });

    const MAX_SHOW = 120;
    const shown = matched.slice(0, MAX_SHOW);
    if (statsEl) {
      statsEl.textContent = `${rsRepoMeta.owner}/${rsRepoMeta.repo}@${rsRepoMeta.branch} · ${matched.length} / ${rsRepoItems.length}` + (matched.length > MAX_SHOW ? L(` (显示前 ${MAX_SHOW})`, ` (top ${MAX_SHOW})`) : "");
    }

    if (!shown.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="muted">${L("没有匹配的规则集文件，换个关键字试试。", "No matching rule-set files for this keyword.")}</td></tr>`;
      updateRsAddSelectedBtn();
      return;
    }

    tbody.innerHTML = shown.map((it) => {
      const checked = rsSelectedMap.has(it.path) ? "checked" : "";
      const addedBadge = existingTags.has(it.tag) ? ` <span class="badge ok" style="font-size:10px; padding:1px 5px;">${L("已添加", "Added")}</span>` : "";
      const fmtBadge = it.format === "binary" ? `<span class="topo-tag lan">.srs</span>` : `<span class="topo-tag">.json</span>`;
      return `
        <tr>
          <td class="no-label"><input type="checkbox" class="rs-pick-cb" data-path="${esc(it.path)}" ${checked}></td>
          <td data-label="${esc(L("标识", "Tag"))}" class="mono"><strong>${esc(it.tag)}</strong>${addedBadge}</td>
          <td data-label="Format">${fmtBadge}</td>
          <td data-label="Path" class="mono muted" style="font-size:11.5px; word-break:break-all;">${esc(it.path)}</td>
          <td data-label="Size" class="mono muted" style="font-size:11.5px;">${fmtSize(it.size)}</td>
        </tr>`;
    }).join("");

    tbody.querySelectorAll(".rs-pick-cb").forEach((cb) => {
      cb.addEventListener("change", () => {
        const p = cb.dataset.path;
        if (cb.checked) {
          const obj = rsRepoItems.find((x) => x.path === p);
          if (obj) rsSelectedMap.set(p, obj);
        } else {
          rsSelectedMap.delete(p);
        }
        updateRsAddSelectedBtn();
      });
    });
    updateRsAddSelectedBtn();
  }

  async function fetchRsRepoIndex(force) {
    hideAlert("sbRsRepoMsg");
    const repo = ($("sbRsRepoUrl") && $("sbRsRepoUrl").value.trim()) || "";
    if (!repo) return showAlert("sbRsRepoMsg", "err", L("请输入 GitHub 项目地址。", "Enter a GitHub repository URL first."));
    const mirror = ($("sbRsRepoMirror") && $("sbRsRepoMirror").value.trim()) || "";
    const btn = $("btnRsFetchRepo");
    if (btn) { btn.disabled = true; btn.textContent = L("拉取中...", "Fetching..."); }
    try {
      const r = await api("/api/proxy/ruleset-repo/index", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ repo, mirror, force: !!force }),
      });
      rsRepoItems = r.items || [];
      rsRepoMeta = { owner: r.owner || "", repo: r.repo || "", branch: r.branch || "" };
      rsSelectedMap.clear();
      renderRsRepoList();
      if (!rsRepoItems.length) {
        showAlert("sbRsRepoMsg", "warn", L(`分支 ${r.branch} 未发现 .srs / .json 规则集文件（可指定具体分支如 .../tree/rule-set）。`, `No .srs / .json files found on branch '${r.branch}'.`));
      } else {
        showAlert("sbRsRepoMsg", "ok", L(`已索引 ${r.owner}/${r.repo} (${r.branch}) 共 ${r.count} 个规则集文件，输入关键字即可筛选。`, `Indexed ${r.count} rule-set files from ${r.owner}/${r.repo} (${r.branch}).`));
        if ($("sbRsSearch")) $("sbRsSearch").focus();
      }
    } catch (e) {
      showAlert("sbRsRepoMsg", "err", e.message);
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = t("rs_fetch_list"); }
    }
  }

  if ($("btnRsFetchRepo")) $("btnRsFetchRepo").addEventListener("click", () => fetchRsRepoIndex(false));
  if ($("sbRsSearch")) $("sbRsSearch").addEventListener("input", renderRsRepoList);
  if ($("sbRsFmtFilter")) $("sbRsFmtFilter").addEventListener("change", renderRsRepoList);
  document.querySelectorAll(".gw-rs-preset").forEach((btn) => {
    btn.addEventListener("click", () => {
      if ($("sbRsRepoUrl")) $("sbRsRepoUrl").value = btn.dataset.repo || "";
      fetchRsRepoIndex(false);
    });
  });

  if ($("btnRsAddSelected")) {
    $("btnRsAddSelected").addEventListener("click", () => {
      if (!gwProfile) gwProfile = ensureGwProfile({});
      const picked = Array.from(rsSelectedMap.values());
      if (!picked.length) return;
      const detour = ($("sbRsBatchDetour") && $("sbRsBatchDetour").value.trim()) || "direct";
      const interval = ($("sbRsBatchInterval") && $("sbRsBatchInterval").value.trim()) || "1d";
      const autoRuleTarget = ($("sbRsAutoRuleOut") && $("sbRsAutoRuleOut").value) || "";

      const existingMap = new Map((gwProfile.route.rule_sets || []).map((x, i) => [x.tag, i]));
      const addedTags = [];
      picked.forEach((it) => {
        const rec = {
          tag: it.tag,
          type: "remote",
          format: it.format,
          url: it.url,
          download_detour: detour,
          update_interval: interval,
        };
        if (existingMap.has(it.tag)) {
          gwProfile.route.rule_sets[existingMap.get(it.tag)] = rec;
        } else {
          gwProfile.route.rule_sets.push(rec);
          existingMap.set(it.tag, gwProfile.route.rule_sets.length - 1);
        }
        addedTags.push(it.tag);
      });

      if (autoRuleTarget && addedTags.length) {
        if (autoRuleTarget === "__reject__") {
          gwProfile.route.rules.push({ kind: "reject", rule_set: addedTags, enabled: true });
        } else {
          gwProfile.route.rules.push({ kind: "route", rule_set: addedTags, outbound: autoRuleTarget, enabled: true });
        }
      }

      rsSelectedMap.clear();
      gwProfileDirty = true;
      syncActiveProfileCache();
      renderGatewayPipeline();
      window._closeAllModals();
      showAlert("gwProxyMsg", "ok", L(
        `已添加 ${addedTags.length} 个规则集${autoRuleTarget ? ` 并自动生成分流规则` : ""}，请点击「保存」或「编译并启用」生效。`,
        `Added ${addedTags.length} rule set(s)${autoRuleTarget ? " + routing rule" : ""}. Click Save or Compile & Start.`
      ));
    });
  }

  window._editSbRs = (idx) => {
    gwEditRsIdx = idx;
    hideAlert("sbRsRepoMsg");
    const rs = (gwProfile && idx >= 0) ? gwProfile.route.rule_sets[idx] : null;
    if ($("sbRsModalTitle")) $("sbRsModalTitle").textContent = rs ? L("编辑规则集", "Edit Rule Set") : L("添加规则集", "Add Rule Set");
    if ($("sbRsModeSeg")) $("sbRsModeSeg").classList.toggle("hidden", !!rs);

    // Populate optional auto-rule target dropdown
    if ($("sbRsAutoRuleOut")) {
      const utTags = ((gwProfile && gwProfile.urltest_groups) || []).map((g) => g.tag).filter(Boolean);
      const targets = Array.from(new Set([
        "direct",
        (gwProfile && gwProfile.groups && gwProfile.groups.selector_tag) || "proxy",
        ...utTags,
      ].filter(Boolean)));
      $("sbRsAutoRuleOut").innerHTML =
        `<option value="">${esc(L("仅添加规则集", "Rule Set Only"))}</option>` +
        targets.map((tg) => `<option value="${esc(tg)}">${esc(L("同时建规则 → ", "+ Rule → "))}${esc(tg)}</option>`).join("") +
        `<option value="__reject__">${esc(L("同时建规则 → 拦截 (reject)", "+ Rule → reject (Block)"))}</option>`;
    }

    $("sbRsTag").value = (rs && rs.tag) || "";
    $("sbRsType").value = (rs && rs.type) || "remote";
    $("sbRsFmt").value = (rs && rs.format) || "binary";
    $("sbRsDetour").value = (rs && rs.download_detour) || "direct";
    $("sbRsSrc").value = (rs && (rs.url || rs.path)) || "";
    $("sbRsInterval").value = (rs && rs.update_interval) || "1d";

    if (rs) {
      setRsModalMode("manual");
    } else {
      rsSelectedMap.clear();
      setRsModalMode("repo");
      renderRsRepoList();
    }
    openModal("modalSbRuleSet");
  };
  if ($("btnSbAddRuleSet")) $("btnSbAddRuleSet").addEventListener("click", () => window._editSbRs(-1));
  if ($("btnSaveSbRs")) {
    $("btnSaveSbRs").addEventListener("click", () => {
      if (!gwProfile) gwProfile = ensureGwProfile({});
      const tp = $("sbRsType").value;
      const item = {
        tag: $("sbRsTag").value.trim() || `rs-${gwProfile.route.rule_sets.length + 1}`,
        type: tp,
        format: $("sbRsFmt").value,
      };
      if (tp === "remote") {
        item.url = $("sbRsSrc").value.trim();
        if ($("sbRsDetour").value.trim()) item.download_detour = $("sbRsDetour").value.trim();
        if ($("sbRsInterval").value.trim()) item.update_interval = $("sbRsInterval").value.trim();
      } else {
        item.path = $("sbRsSrc").value.trim();
      }
      if (gwEditRsIdx >= 0) gwProfile.route.rule_sets[gwEditRsIdx] = item; else gwProfile.route.rule_sets.push(item);
      gwProfileDirty = true;
      syncActiveProfileCache();
      renderGatewayPipeline();
      window._closeAllModals();
    });
  }
  window._delSbRs = (idx) => {
    if (!gwProfile) return;
    gwProfile.route.rule_sets.splice(idx, 1);
    gwProfileDirty = true;
    syncActiveProfileCache();
    renderGatewayPipeline();
  };

  // --- Preview Compiled JSON Modal (Single or Dual-Tab Hybrid) ---
  function setPreviewTab(which) {
    if ($("btnGwPrevMirage")) $("btnGwPrevMirage").classList.toggle("active", which === "mirage");
    if ($("btnGwPrevSingbox")) $("btnGwPrevSingbox").classList.toggle("active", which === "singbox");
    if ($("gwPreviewEditor")) {
      $("gwPreviewEditor").value = which === "singbox"
        ? (gwPreviewData.singbox_content || gwPreviewData.content || "")
        : (gwPreviewData.mirage_content || gwPreviewData.content || "");
    }
  }
  if ($("btnGwPrevMirage")) $("btnGwPrevMirage").addEventListener("click", () => setPreviewTab("mirage"));
  if ($("btnGwPrevSingbox")) $("btnGwPrevSingbox").addEventListener("click", () => setPreviewTab("singbox"));

  if ($("btnGwPreviewJson")) {
    $("btnGwPreviewJson").addEventListener("click", async () => {
      collectInlineProfileFields();
      const eng = currentGwEngine();
      try {
        const r = await api("/api/proxy/profile/compile", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ profile: gwProfile, engine: eng }),
        });
        gwPreviewData = r || {};
        if ($("gwPreviewEng")) $("gwPreviewEng").textContent = r.engine || eng;
        if ($("gwPreviewTabBar")) $("gwPreviewTabBar").classList.add("hidden");
        if ($("gwPreviewEditor")) $("gwPreviewEditor").value = r.content || "";
        const wbox = $("gwPreviewWarn");
        if (wbox) {
          if (r.warnings && r.warnings.length) {
            wbox.className = "alert show warn";
            wbox.textContent = r.warnings.join(" | ");
          } else {
            wbox.className = "alert warn";
            wbox.textContent = "";
          }
        }
        openModal("modalGwJsonPreview");
      } catch (e) { showAlert("gwProxyMsg", "err", e.message); }
    });
  }
  if ($("btnGwCopyJson")) {
    $("btnGwCopyJson").addEventListener("click", async () => {
      const txt = ($("gwPreviewEditor") && $("gwPreviewEditor").value) || "";
      if (!txt) return;
      const ok = await copyText(txt);
      if (ok) {
        const b = $("btnGwCopyJson");
        const old = b.textContent;
        b.textContent = L("已复制", "Copied");
        showToast("ok", L("配置已复制到剪贴板。", "Configuration copied to clipboard."), 2400);
        setTimeout(() => { b.textContent = old; }, 1200);
      } else {
        showToast("warn", L("无法自动复制，请手动选中复制。", "Copy failed; select text manually."));
      }
    });
  }

  // --- Dual-Engine On-Demand Binary Manager Modal (sing-box + Mirage-rs) ---
  function activeBinModalEngine() {
    return ($("binEngineSwitch") && $("binEngineSwitch").value) || "sing-box";
  }
  function renderBinCurrentInfo() {
    const eng = activeBinModalEngine();
    const bins = (gwOverview && gwOverview.binaries) || {};
    const bin = bins[eng] || (gwOverview && gwOverview.binary) || {};
    if ($("binOnlineCard")) $("binOnlineCard").classList.remove("hidden");
    if ($("binCurrentInfo")) {
      $("binCurrentInfo").innerHTML = `
        <div class="kv-item"><div class="k">${L("安装状态", "Status")}</div><div class="v mono">${bin.installed ? `<span class="badge ok">${L("已安装", "Installed")}</span>` : `<span class="badge warn">${L("未安装", "Not Installed")}</span>`}</div></div>
        <div class="kv-item"><div class="k">${L("当前版本", "Version")}</div><div class="v mono">${esc(bin.version || "-")}</div></div>
        <div class="kv-item"><div class="k">${L("二进制路径", "Binary Path")}</div><div class="v mono">${esc(bin.path || "-")}</div></div>
        <div class="kv-item"><div class="k">${L("大小 / 架构", "Size / Arch")}</div><div class="v mono">${bin.size ? fmtSize(bin.size) : "-"} · ${esc(bin.arch || "amd64")}</div></div>`;
    }
  }
  if ($("binEngineSwitch")) {
    $("binEngineSwitch").addEventListener("change", () => {
      hideAlert("binModalMsg");
      if ($("binRelSelect")) $("binRelSelect").innerHTML = `<option value="latest">latest (${L("最新稳定版", "Latest Stable")})</option>`;
      renderBinCurrentInfo();
    });
  }
  if ($("btnOpenProxyBin")) {
    $("btnOpenProxyBin").addEventListener("click", () => {
      hideAlert("binModalMsg");
      const eng = currentGwEngine();
      const bins = (gwOverview && gwOverview.binaries) || {};
      if ($("binEngineSwitch")) {
        $("binEngineSwitch").value = eng === "mirage-rs" ? "mirage-rs" : "sing-box";
      }
      renderBinCurrentInfo();
      openModal("modalProxyBin");
    });
  }
  if ($("btnFetchReleases")) {
    $("btnFetchReleases").addEventListener("click", async () => {
      hideAlert("binModalMsg");
      const eng = activeBinModalEngine();
      const btn = $("btnFetchReleases"); btn.disabled = true;
      try {
        const q = new URLSearchParams({ engine: eng });
        if ($("binMirrorInput").value.trim()) q.set("mirror", $("binMirrorInput").value.trim());
        if ($("binPreCb").checked) q.set("prerelease", "1");
        const r = await api(`/api/proxy/releases?${q.toString()}`);
        const sel = $("binRelSelect");
        sel.innerHTML = `<option value="latest">latest (${L("最新稳定版", "Latest Stable")})</option>` + (r.releases || []).map((rel) =>
          `<option value="${esc(rel.version)}">${esc(rel.tag)} (${esc(rel.published_at)}, ${fmtSize(rel.asset_size)})${rel.prerelease ? " [pre]" : ""}</option>`
        ).join("");
        showAlert("binModalMsg", "ok", L(`已获取 ${eng} 共 ${(r.releases || []).length} 个可用版本（${r.arch}）。`, `Loaded ${(r.releases || []).length} ${eng} release(s) (${r.arch}).`));
      } catch (e) { showAlert("binModalMsg", "err", e.message); }
      finally { btn.disabled = false; }
    });
  }
  if ($("btnInstallOnline")) {
    $("btnInstallOnline").addEventListener("click", async () => {
      hideAlert("binModalMsg");
      const eng = activeBinModalEngine();
      const btn = $("btnInstallOnline"); btn.disabled = true;
      const origTxt = btn.textContent;
      btn.textContent = L("下载安装中...", "Installing...");
      try {
        const ver = $("binCustomVer").value.trim() || $("binRelSelect").value || "latest";
        const r = await api("/api/proxy/install", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            engine: eng,
            version: ver,
            mirror: $("binMirrorInput").value.trim(),
            persist_usb: $("binPersistUsb").checked,
            allow_unverified: $("binAllowUnverified").checked,
          }),
        });
        if (!gwOverview.binaries) gwOverview.binaries = {};
        if (r.binary) gwOverview.binaries[eng] = r.binary;
        renderBinCurrentInfo(); renderGwBinBadge();
        showAlert("binModalMsg", "ok", r.message);
      } catch (e) { showAlert("binModalMsg", "err", e.message); }
      finally { btn.disabled = false; btn.textContent = origTxt; }
    });
  }
  if ($("btnUploadBin")) {
    $("btnUploadBin").addEventListener("click", () => {
      hideAlert("binModalMsg");
      const inp = $("binUploadFile");
      if (!inp.files || !inp.files.length) return showAlert("binModalMsg", "err", L("请先选择二进制文件或 .tar.gz 压缩包。", "Select an ELF binary or .tar.gz archive first."));
      const file = inp.files[0];
      const eng = activeBinModalEngine();
      const persist = $("binPersistUsb").checked ? "1" : "0";
      $("binProgWrap").classList.remove("hidden"); $("binProgBar").style.width = "0%";
      const xhr = new XMLHttpRequest();
      xhr.open("PUT", `/api/proxy/upload-binary?engine=${encodeURIComponent(eng)}&filename=${encodeURIComponent(file.name)}&persist=${persist}`, true);
      xhr.upload.onprogress = (e) => {
        if (e.lengthComputable) {
          const pct = Math.round((e.loaded / e.total) * 100);
          $("binProgBar").style.width = pct + "%";
          $("binProgText").textContent = `${pct}% (${fmtSize(e.loaded)} / ${fmtSize(e.total)})`;
        }
      };
      xhr.onload = () => {
        $("binProgWrap").classList.add("hidden");
        if (handleUnauthorizedStatus(xhr.status)) return;
        let d = {}; try { d = JSON.parse(xhr.responseText); } catch (_) {}
        if (xhr.status >= 200 && xhr.status < 300) {
          inp.value = "";
          if (!gwOverview.binaries) gwOverview.binaries = {};
          if (d.binary) gwOverview.binaries[eng] = d.binary;
          renderBinCurrentInfo(); renderGwBinBadge();
          showAlert("binModalMsg", "ok", d.message || L("安装完成。", "Installed."));
        } else showAlert("binModalMsg", "err", d.error || `Upload failed (${xhr.status})`);
      };
      xhr.onerror = () => { $("binProgWrap").classList.add("hidden"); showAlert("binModalMsg", "err", L("上传中断。", "Upload interrupted.")); };
      xhr.send(file);
    });
  }
  if ($("btnUninstallBin")) {
    $("btnUninstallBin").addEventListener("click", async () => {
      const eng = activeBinModalEngine();
      if (!(await confirmAction({
        message: { zh: `确认停止并卸载 ${eng} 二进制（同时清理 U 盘 /v2/bin/${eng}）？`, en: `Stop and uninstall ${eng} binary (and remove USB /v2/bin/${eng})?` },
        confirmText: { zh: "卸载", en: "Uninstall" },
      }))) return;
      hideAlert("binModalMsg");
      try {
        const r = await api("/api/proxy/uninstall", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ engine: eng, remove_usb: true }),
        });
        if (!gwOverview.binaries) gwOverview.binaries = {};
        if (r.binary) gwOverview.binaries[eng] = r.binary;
        renderBinCurrentInfo(); renderGwBinBadge(); loadGateway(true);
        showAlert("binModalMsg", "warn", r.message);
      } catch (e) { showAlert("binModalMsg", "err", e.message); }
    });
  }

  // --- Load Gateway Profile & BIRD 2 ---
  // --- Sub 3E: PassWall-style Simple Routing (简洁分流) ---
  let srDraft = null;
  let srDirty = false;
  let srBuiltinCatalog = [];
  let srEditIdx = -1;
  let srEditBuiltinSet = new Set();
  let srDragFromIdx = -1;

  const SR_FALLBACK_BUILTIN_CATALOG = [
    { key: "private", label_zh: "私有网络 (RFC1918)", label_en: "Private LAN (private)", category: "basic", ip_only: true },
    { key: "geolocation-cn", label_zh: "国内域名 (geolocation-cn)", label_en: "China Domains (geolocation-cn)", category: "basic", ip_only: false },
    { key: "cn", label_zh: "CN 域名 (cn)", label_en: "CN Domains (cn)", category: "basic", ip_only: false },
    { key: "geoip-cn", label_zh: "国内 IP (geoip-cn)", label_en: "China IP (geoip-cn)", category: "basic", ip_only: true },
    { key: "domestic_video", label_zh: "国内视频 (B站/爱奇艺/优酷)", label_en: "Domestic Video (Bilibili/iQiyi)", category: "basic", ip_only: false },
    { key: "category-ai-!cn", label_zh: "AI 服务集合 (category-ai-!cn)", label_en: "AI Services (category-ai-!cn)", category: "ai", ip_only: false },
    { key: "openai", label_zh: "OpenAI / ChatGPT", label_en: "OpenAI / ChatGPT", category: "ai", ip_only: false },
    { key: "anthropic", label_zh: "Anthropic / Claude", label_en: "Anthropic / Claude", category: "ai", ip_only: false },
    { key: "gemini", label_zh: "Google Gemini / AI Studio", label_en: "Google Gemini / AI Studio", category: "ai", ip_only: false },
    { key: "youtube", label_zh: "YouTube", label_en: "YouTube", category: "streaming", ip_only: false },
    { key: "netflix", label_zh: "Netflix", label_en: "Netflix", category: "streaming", ip_only: false },
    { key: "disney", label_zh: "Disney+", label_en: "Disney+", category: "streaming", ip_only: false },
    { key: "tiktok", label_zh: "TikTok", label_en: "TikTok", category: "streaming", ip_only: false },
    { key: "spotify", label_zh: "Spotify", label_en: "Spotify", category: "streaming", ip_only: false },
    { key: "twitch", label_zh: "Twitch", label_en: "Twitch", category: "streaming", ip_only: false },
    { key: "telegram", label_zh: "Telegram 域名", label_en: "Telegram Domains", category: "apps", ip_only: false },
    { key: "ip:telegram", label_zh: "Telegram IP 段", label_en: "Telegram IPs (ip:telegram)", category: "apps", ip_only: true },
    { key: "github", label_zh: "GitHub", label_en: "GitHub", category: "apps", ip_only: false },
    { key: "google", label_zh: "Google", label_en: "Google", category: "apps", ip_only: false },
    { key: "apple", label_zh: "Apple", label_en: "Apple", category: "apps", ip_only: false },
    { key: "microsoft", label_zh: "Microsoft", label_en: "Microsoft", category: "apps", ip_only: false },
    { key: "adblock", label_zh: "广告拦截 (category-ads-all)", label_en: "Ad Blocking (category-ads-all)", category: "apps", ip_only: false },
    { key: "geolocation-!cn", label_zh: "非中国域名 (geolocation-!cn)", label_en: "Non-China Domains (geolocation-!cn)", category: "apps", ip_only: false },
  ];

  function srGetTargetBuckets() {
    const p = gwProfile || ensureGwProfile({});
    const eng = currentGwEngine();
    const isMr = eng === "mirage-rs";
    const compatSet = isMr
      ? new Set(["mirage", "pyreality", "shadowsocks", "wireguard"])
      : new Set(["vless", "vmess", "trojan", "shadowsocks", "hysteria2", "hysteria", "tuic", "anytls", "naive", "wireguard", "ssh", "socks", "http"]);
    const groups = [];
    const selTag = (p.groups && p.groups.selector_tag) || "proxy";
    groups.push({ tag: selTag, label: `${selTag} (${L("手动选择组", "Selector")})` });
    (p.urltest_groups || []).forEach((g) => {
      if (g && g.tag) groups.push({ tag: g.tag, label: `${g.tag} (${L("自动测速组", "URLTest")})` });
    });
    const nodes = [];
    (p.nodes || []).forEach((n) => {
      if (!n || !n.tag || n.enabled === false) return;
      const tp = String(n.type || "").toLowerCase();
      if (tp === "shadowtls" || !compatSet.has(tp)) return;
      nodes.push({ tag: n.tag, label: `${n.tag} (${tp})`, type: tp });
    });
    return { groups, nodes };
  }

  function srBuildSelectOptions(sel, opts) {
    if (!sel) return;
    const {
      includeUseDefault = false,
      includeEmpty = false,
      emptyLabel = L("-- 请选择 --", "-- None --"),
      includeDirect = true,
      includeBlock = false,
      excludeTag = "",
      groupsFirst = true,
      nodesOnly = false,
      selectedValue = "",
    } = opts || {};
    sel.textContent = "";
    const known = new Set();
    const mkOpt = (parent, val, lbl) => {
      const o = document.createElement("option");
      o.value = val;
      o.textContent = lbl;
      parent.appendChild(o);
      known.add(val);
    };
    if (includeEmpty) mkOpt(sel, "", emptyLabel);
    if (includeUseDefault) mkOpt(sel, "default", L("使用默认出站节点", "Use Default Outbound"));
    if (includeDirect || includeBlock) {
      const ogSys = document.createElement("optgroup");
      ogSys.label = L("系统动作", "Built-in Actions");
      if (includeDirect) mkOpt(ogSys, "direct", L("直连 (direct)", "Direct (direct)"));
      if (includeBlock) mkOpt(ogSys, "block", L("阻断 (block)", "Block (block)"));
      sel.appendChild(ogSys);
    }
    const { groups, nodes } = srGetTargetBuckets();
    if (!nodesOnly && groups.length && groupsFirst) {
      const ogGrp = document.createElement("optgroup");
      ogGrp.label = L("策略组 / 测速组", "Strategy & Speed-Test Groups");
      groups.forEach((g) => { if (g.tag !== excludeTag) mkOpt(ogGrp, g.tag, g.label); });
      if (ogGrp.children.length) sel.appendChild(ogGrp);
    }
    if (nodes.length) {
      const ogNd = document.createElement("optgroup");
      ogNd.label = L("代理节点", "Proxy Nodes");
      nodes.forEach((n) => { if (n.tag !== excludeTag) mkOpt(ogNd, n.tag, n.label); });
      if (ogNd.children.length) sel.appendChild(ogNd);
    }
    if (selectedValue && !known.has(selectedValue)) {
      mkOpt(sel, selectedValue, `${selectedValue} (${L("未在当前列表", "unavailable")})`);
    }
    sel.value = selectedValue && known.has(selectedValue) ? selectedValue : (includeEmpty ? "" : (includeUseDefault ? "default" : (sel.options[0] ? sel.options[0].value : "")));
  }

  function srResolveLivePrimary(targetTag) {
    const tl = gwTelemetry || {};
    if (!tl.running) return { state: "stopped", text: L("代理引擎未运行", "Proxy engine stopped") };
    if (targetTag === "direct") return { state: "ok", text: "direct" };
    if (targetTag === "block") return { state: "ok", text: "block" };
    const p = gwProfile || {};
    const selTag = (p.groups && p.groups.selector_tag) || "proxy";
    const gMap = tl.group_now || {};
    const gTags = new Set((p.urltest_groups || []).map((g) => g.tag));
    let cur = targetTag;
    const seen = new Set();
    const chain = [];
    while (cur && !seen.has(cur) && chain.length < 5) {
      seen.add(cur);
      if (cur === selTag && tl.selected_now) {
        chain.push(cur);
        cur = tl.selected_now;
      } else if (gMap[cur]) {
        chain.push(cur);
        cur = gMap[cur];
      } else if (gTags.has(cur) && tl.urltest_now && cur === ((p.urltest_groups[0] && p.urltest_groups[0].tag) || "auto")) {
        chain.push(cur);
        cur = tl.urltest_now;
      } else {
        break;
      }
    }
    if (!chain.length && tl.group_now && tl.group_now["sr-default-auto"]) {
      return { state: "ok", text: `${tl.group_now["sr-default-auto"]} (sr-default-auto)` };
    }
    if (chain.length && cur) {
      return { state: "ok", text: `${cur} (${chain.join(" → ")})` };
    }
    return { state: "ok", text: cur || targetTag };
  }

  function renderSrActivePrimaryLine() {
    const el = $("srActivePrimaryLine");
    if (!el || !srDraft) return;
    const tgt = srDraft.default_outbound || "proxy";
    const res = srResolveLivePrimary(tgt);
    el.className = "sr-primary-live" + (res.state === "ok" ? "" : " is-idle");
    el.textContent = res.state === "ok"
      ? L(`当前自动优选主出站：${res.text}`, `Active Primary Outbound: ${res.text}`)
      : L(`运行状态：${res.text}`, `Status: ${res.text}`);
  }

  function renderSrFallbackChips() {
    const box = $("srFallbackChips");
    const addSel = $("srFallbackAddSel");
    if (!box || !srDraft) return;
    const fbs = Array.isArray(srDraft.fallback_outbounds) ? srDraft.fallback_outbounds : [];
    const defOb = srDraft.default_outbound || "proxy";
    const isDirectOrBlk = defOb === "direct" || defOb === "block";

    box.textContent = "";
    if (!fbs.length) {
      const hint = document.createElement("span");
      hint.className = "muted";
      hint.style.fontSize = "12px";
      hint.textContent = isDirectOrBlk
        ? L("当前默认出站为直连/阻断，无需配置后备节点。", "Fallback disabled when Default Outbound is direct/block.")
        : L("暂未添加后备节点（可选）", "No failover nodes configured (optional)");
      box.appendChild(hint);
    } else {
      fbs.forEach((tag, idx) => {
        const chip = document.createElement("span");
        chip.className = "sr-fb-chip";
        const idxEl = document.createElement("span");
        idxEl.className = "sr-fb-chip-idx";
        idxEl.textContent = `#${idx + 1}`;
        const lbl = document.createElement("span");
        lbl.className = "mono";
        lbl.textContent = tag;
        chip.appendChild(idxEl);
        chip.appendChild(lbl);
        if (idx > 0) {
          const up = document.createElement("button");
          up.type = "button";
          up.textContent = "↑";
          up.title = L("上移", "Move up");
          up.addEventListener("click", () => {
            const arr = srDraft.fallback_outbounds.slice();
            [arr[idx - 1], arr[idx]] = [arr[idx], arr[idx - 1]];
            srDraft.fallback_outbounds = arr;
            srDirty = true;
            renderSrFallbackChips();
          });
          chip.appendChild(up);
        }
        if (idx < fbs.length - 1) {
          const dn = document.createElement("button");
          dn.type = "button";
          dn.textContent = "↓";
          dn.title = L("下移", "Move down");
          dn.addEventListener("click", () => {
            const arr = srDraft.fallback_outbounds.slice();
            [arr[idx], arr[idx + 1]] = [arr[idx + 1], arr[idx]];
            srDraft.fallback_outbounds = arr;
            srDirty = true;
            renderSrFallbackChips();
          });
          chip.appendChild(dn);
        }
        const rm = document.createElement("button");
        rm.type = "button";
        rm.textContent = "×";
        rm.title = L("移除", "Remove");
        rm.addEventListener("click", () => {
          srDraft.fallback_outbounds = srDraft.fallback_outbounds.filter((_, j) => j !== idx);
          srDirty = true;
          renderSrFallbackChips();
        });
        chip.appendChild(rm);
        box.appendChild(chip);
      });
    }
    if (addSel) {
      addSel.disabled = isDirectOrBlk;
      srBuildSelectOptions(addSel, {
        includeEmpty: true,
        emptyLabel: L("+ 添加有序后备节点或策略组...", "+ Add failover node or group..."),
        includeDirect: true,
        includeBlock: false,
        excludeTag: defOb,
        selectedValue: "",
      });
    }
  }

  function srRuleTagsSummary(rule) {
    const tokens = [];
    (rule.builtin_sets || []).forEach((k) => tokens.push(k));
    (rule.custom_ruleset_urls || []).forEach((u) => {
      const seg = String(u || "").split("/").pop().split("?")[0] || u;
      tokens.push(seg);
    });
    const dCnt = (rule.domains || []).length;
    const iCnt = (rule.ips || []).length;
    if (dCnt) tokens.push(L(`${dCnt} 域名`, `${dCnt} domains`));
    if (iCnt) tokens.push(L(`${iCnt} IP`, `${iCnt} IPs`));
    if (!tokens.length) return L("（暂无匹配条件 — 请点击编辑配置）", "(No match conditions yet)");
    if (tokens.length <= 3) return tokens.join(", ");
    return `${tokens.slice(0, 3).join(", ")} (+${tokens.length - 3})`;
  }

  function renderSrRulesTable() {
    const tbody = $("srRulesBody");
    const cntPill = $("srRuleCountPill");
    if (!srDraft || !tbody) return;
    const rules = Array.isArray(srDraft.rules) ? srDraft.rules : [];
    if (cntPill) cntPill.textContent = String(rules.length);
    tbody.textContent = "";
    if (!rules.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 6;
      td.className = "muted";
      td.style.padding = "18px 8px";
      td.style.textAlign = "center";
      td.textContent = L("暂无简洁分流规则，点击右上角「+ 添加规则」或「恢复默认规则」。", "No rules yet — click \"+ Add Rule\" or \"Restore Defaults\".");
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    rules.forEach((rule, idx) => {
      const tr = document.createElement("tr");
      if (rule.enabled === false) tr.classList.add("is-disabled");
      tr.draggable = true;
      tr.dataset.idx = String(idx);

      tr.addEventListener("dragstart", (e) => {
        srDragFromIdx = idx;
        if (e.dataTransfer) {
          e.dataTransfer.effectAllowed = "move";
          e.dataTransfer.setData("text/plain", String(idx));
        }
      });
      tr.addEventListener("dragover", (e) => {
        if (srDragFromIdx < 0 || srDragFromIdx === idx) return;
        e.preventDefault();
        tr.classList.add("sr-drag-over");
      });
      tr.addEventListener("dragleave", () => tr.classList.remove("sr-drag-over"));
      tr.addEventListener("drop", (e) => {
        e.preventDefault();
        tr.classList.remove("sr-drag-over");
        if (srDragFromIdx < 0 || srDragFromIdx === idx) return;
        const arr = srDraft.rules.slice();
        const [moved] = arr.splice(srDragFromIdx, 1);
        arr.splice(idx, 0, moved);
        srDraft.rules = arr;
        srDragFromIdx = -1;
        srDirty = true;
        renderSrRulesTable();
      });
      tr.addEventListener("dragend", () => {
        srDragFromIdx = -1;
        tbody.querySelectorAll("tr.sr-drag-over").forEach((r) => r.classList.remove("sr-drag-over"));
      });

      // Col 1: Enabled checkbox + mobile reorder
      const tdOn = document.createElement("td");
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.checked = rule.enabled !== false;
      cb.title = L("启用/停用", "Enable / Disable");
      cb.addEventListener("change", () => {
        rule.enabled = cb.checked;
        srDirty = true;
        tr.classList.toggle("is-disabled", !cb.checked);
      });
      tdOn.appendChild(cb);
      tr.appendChild(tdOn);

      // Col 2: Rule name + tag summary
      const tdRule = document.createElement("td");
      const titleBtn = document.createElement("button");
      titleBtn.type = "button";
      titleBtn.className = "sr-rule-title";
      titleBtn.textContent = rule.name || rule.id;
      titleBtn.addEventListener("click", () => openSrRuleModal(idx));
      tdRule.appendChild(titleBtn);
      if (rule.detour) {
        const badges = document.createElement("span");
        badges.className = "sr-rule-badges";
        const b = document.createElement("span");
        b.className = "bento-pill mono";
        b.style.fontSize = "10.5px";
        b.textContent = `detour:${rule.detour}`;
        badges.appendChild(b);
        tdRule.appendChild(badges);
      }
      const sub = document.createElement("div");
      sub.className = "sr-rule-sub";
      sub.textContent = srRuleTagsSummary(rule);
      tdRule.appendChild(sub);
      tr.appendChild(tdRule);

      const isDirectOrBlk = rule.target === "direct" || rule.target === "block";

      // Col 3: Target Outbound inline select
      const tdNode = document.createElement("td");
      tdNode.setAttribute("data-lbl", t("sr_col_node"));
      const selTgt = document.createElement("select");
      selTgt.className = "ctrl-sm";
      srBuildSelectOptions(selTgt, {
        includeUseDefault: true,
        includeDirect: true,
        includeBlock: true,
        selectedValue: rule.target || "default",
      });
      selTgt.addEventListener("change", () => {
        rule.target = selTgt.value;
        if (rule.target === "direct" || rule.target === "block") {
          rule.fallback = "";
          rule.fakedns = false;
          rule.detour = "";
        }
        srDirty = true;
        renderSrRulesTable();
      });
      tdNode.appendChild(selTgt);
      tr.appendChild(tdNode);

      // Col 4: Fallback Outbound inline select
      const tdFb = document.createElement("td");
      tdFb.setAttribute("data-lbl", t("sr_col_fallback"));
      if (!isDirectOrBlk) {
        const selFb = document.createElement("select");
        selFb.className = "ctrl-sm";
        srBuildSelectOptions(selFb, {
          includeEmpty: true,
          emptyLabel: L("-- 无后备 --", "-- None --"),
          includeDirect: true,
          includeBlock: false,
          excludeTag: rule.target === "default" ? (srDraft.default_outbound || "") : (rule.target || ""),
          selectedValue: rule.fallback || "",
        });
        selFb.addEventListener("change", () => {
          rule.fallback = selFb.value;
          srDirty = true;
        });
        tdFb.appendChild(selFb);
      } else {
        const dash = document.createElement("span");
        dash.className = "muted";
        dash.textContent = "—";
        tdFb.appendChild(dash);
      }
      tr.appendChild(tdFb);

      // Col 5: FakeDNS switch
      const tdDns = document.createElement("td");
      tdDns.setAttribute("data-lbl", "FakeDNS");
      const swLab = document.createElement("label");
      swLab.className = "sr-switch";
      const swInp = document.createElement("input");
      swInp.type = "checkbox";
      swInp.checked = !isDirectOrBlk && !!rule.fakedns;
      swInp.disabled = isDirectOrBlk;
      swInp.addEventListener("change", () => {
        rule.fakedns = swInp.checked;
        srDirty = true;
      });
      const swTrk = document.createElement("span");
      swTrk.className = "sr-switch-track";
      swLab.appendChild(swInp);
      swLab.appendChild(swTrk);
      tdDns.appendChild(swLab);
      tr.appendChild(tdDns);

      // Col 6: Edit, Delete, Drag Handle (plus mobile Up/Down)
      const tdAct = document.createElement("td");
      const actWrap = document.createElement("div");
      actWrap.className = "sr-row-actions";

      const mvBox = document.createElement("div");
      mvBox.className = "sr-move-btns";
      const upBtn = document.createElement("button");
      upBtn.type = "button";
      upBtn.className = "btn btn-secondary btn-sm";
      upBtn.textContent = "↑";
      upBtn.disabled = idx === 0;
      upBtn.addEventListener("click", () => {
        const arr = srDraft.rules.slice();
        [arr[idx - 1], arr[idx]] = [arr[idx], arr[idx - 1]];
        srDraft.rules = arr;
        srDirty = true;
        renderSrRulesTable();
      });
      const dnBtn = document.createElement("button");
      dnBtn.type = "button";
      dnBtn.className = "btn btn-secondary btn-sm";
      dnBtn.textContent = "↓";
      dnBtn.disabled = idx === rules.length - 1;
      dnBtn.addEventListener("click", () => {
        const arr = srDraft.rules.slice();
        [arr[idx], arr[idx + 1]] = [arr[idx + 1], arr[idx]];
        srDraft.rules = arr;
        srDirty = true;
        renderSrRulesTable();
      });
      mvBox.appendChild(upBtn);
      mvBox.appendChild(dnBtn);
      actWrap.appendChild(mvBox);

      const editBtn = document.createElement("button");
      editBtn.type = "button";
      editBtn.className = "btn btn-secondary btn-sm";
      editBtn.textContent = t("sr_rule_edit");
      editBtn.addEventListener("click", () => openSrRuleModal(idx));
      actWrap.appendChild(editBtn);

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn btn-danger btn-sm";
      delBtn.textContent = t("sr_rule_delete");
      delBtn.addEventListener("click", async () => {
        const ok = await confirmAction({ title: t("sr_rule_delete"), message: rule.name || rule.id, danger: true });
        if (!ok) return;
        srDraft.rules = srDraft.rules.filter((_, j) => j !== idx);
        srDirty = true;
        renderSrRulesTable();
      });
      actWrap.appendChild(delBtn);

      const handle = document.createElement("button");
      handle.type = "button";
      handle.className = "sr-drag-handle";
      handle.textContent = "⠿";
      handle.title = L("拖动调整优先级", "Drag to reorder");
      actWrap.appendChild(handle);

      tdAct.appendChild(actWrap);
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    });
  }

  function renderSimpleRouting() {
    if (!gwProfile) return;
    if (!srDraft || !srDirty) {
      srDraft = JSON.parse(JSON.stringify(gwProfile.simple_routing || {}));
      if (!Array.isArray(srDraft.rules)) srDraft.rules = [];
      if (!Array.isArray(srDraft.fallback_outbounds)) srDraft.fallback_outbounds = [];
      if (!Array.isArray(srDraft.device_overrides)) srDraft.device_overrides = [];
    }
    const eng = currentGwEngine();
    if ($("srEngineBadge")) $("srEngineBadge").textContent = eng;

    const isActive = !!(gwProfile.simple_routing && gwProfile.simple_routing.enabled);
    if ($("srStatusBanner")) $("srStatusBanner").classList.toggle("is-active", isActive);
    if ($("srStatusText")) $("srStatusText").textContent = isActive ? t("sr_status_active") : t("sr_status_inactive");
    if ($("btnSrSwitchStandard")) $("btnSrSwitchStandard").classList.toggle("hidden", !isActive);

    const defTarget = (srDraft.default_outbound || (gwProfile.groups && gwProfile.groups.selector_tag) || "proxy");
    if ($("srCurrentModeText")) {
      const modeName = isActive
        ? L(`简洁分流模式（默认出站：[${defTarget}]）`, `Simple Routing Mode (Default: [${defTarget}])`)
        : L(
          `标准分流模式（当前默认出站：[${(gwProfile.route && gwProfile.route.final) || "proxy"}]）。可先调整下方节点与分流规则，再点击右侧按钮一键保存本页全部修改并切换为简洁分流模式。`,
          `Standard Mode (Default: [${(gwProfile.route && gwProfile.route.final) || "proxy"}]). Configure nodes and rules below, then click the button on the right to save and activate Simple Routing.`
        );
      $("srCurrentModeText").textContent = isActive
        ? L(`当前正在使用：${modeName}。调整下方规则或节点后点击右侧按钮即可保存并热生效。`, `Active: ${modeName}. Edit rules or outbounds below and apply.`)
        : L(`当前正在使用：${modeName}`, `Currently using: ${modeName}`);
    }
    if ($("btnSrSaveApply")) {
      $("btnSrSaveApply").textContent = isActive ? t("sr_btn_save_apply") : t("sr_btn_enable_apply");
    }

    srBuildSelectOptions($("srDefaultOutbound"), {
      includeDirect: true,
      includeBlock: true,
      selectedValue: defTarget,
    });
    renderSrActivePrimaryLine();
    renderSrFallbackChips();

    // Advanced panel fields synced from profile
    const dns = (gwProfile && gwProfile.dns) || {};
    const tr = (gwProfile && gwProfile.transparent) || {};
    if ($("srAdvFakeip")) $("srAdvFakeip").checked = !!dns.fakeip_enabled;
    if ($("srAdvLanDns")) $("srAdvLanDns").checked = !!tr.lan_dns_enabled;
    if ($("srAdvFakeipRange")) $("srAdvFakeipRange").value = dns.fakeip_range || "198.18.0.0/15";
    if ($("srAdvDnsDirect")) $("srAdvDnsDirect").value = Array.isArray(dns.direct_servers) ? dns.direct_servers.join(", ") : "223.5.5.5, 114.114.114.114";
    if ($("srAdvDnsRemote")) $("srAdvDnsRemote").value = dns.remote_server || "1.1.1.1";
    if ($("srAdvDnsRtype")) $("srAdvDnsRtype").value = dns.remote_type || "https";
    if ($("srAdvDnsStrategy")) $("srAdvDnsStrategy").value = dns.strategy || "";
    if ($("srAdvHealthUrl")) $("srAdvHealthUrl").value = srDraft.health_url || "https://www.gstatic.com/generate_204";
    if ($("srAdvHealthInterval")) $("srAdvHealthInterval").value = srDraft.health_interval || "5m";
    if ($("srAdvHealthTol")) $("srAdvHealthTol").value = String(srDraft.health_tolerance !== undefined ? srDraft.health_tolerance : 50);
    if ($("srAdvMirror")) $("srAdvMirror").value = srDraft.ruleset_mirror || "";

    renderSrRulesTable();
    renderSrGroupsSection();

    // Batch 3: per-device routing overrides + static DNS hosts (draft-synced
    // from the saved profile; saved back via dnsPatch in collectSrAdvancedFields).
    const dnsHosts0 = (gwProfile.dns && Array.isArray(gwProfile.dns.hosts)) ? gwProfile.dns.hosts : [];
    srDnsHostsDraft = JSON.parse(JSON.stringify(dnsHosts0));
    renderSrDevicesTable();
    renderSrDnsHosts();
  }

  async function quickAddSrRegionGroup(code) {
    const preset = GW_REGION_PRESETS[code];
    if (!preset || !gwProfile) return;
    if (!Array.isArray(gwProfile.urltest_groups)) gwProfile.urltest_groups = [];
    if (gwProfile.urltest_groups.some((g0) => g0 && String(g0.tag || "").trim() === preset.tag)) return;
    gwProfile.urltest_groups.push({
      tag: preset.tag,
      match_mode: "region",
      pattern: code,
      exclude: "",
      manual_nodes: [],
      mode: "http",
      url: "https://www.gstatic.com/generate_204",
      interval: "5m",
      tolerance: 50,
      final: "",
    });
    gwProfileDirty = true;
    await submitGatewayProfile(false);
    renderGatewayPipeline();
    renderSimpleRouting();
    if (!gwProfileDirty) {
      showToast("ok", L(`已一键添加测速组 ${preset.tag}。`, `Added URLTest group ${preset.tag}.`));
    }
  }

  function renderSrGroupsSection() {
    const pill = $("srGroupCountPill");
    const bar = $("srQuickRegBar");
    const list = $("srGroupsList");
    if (!pill && !bar && !list) return;
    const p = gwProfile || ensureGwProfile({});
    const groups = Array.isArray(p.urltest_groups) ? p.urltest_groups : [];
    const nodes = p.nodes || [];
    const eng = currentGwEngine();
    const tl = gwTelemetry || { nodes: {}, group_now: {}, group_best: {} };

    if (pill) pill.textContent = String(groups.length);

    if (bar) {
      bar.textContent = "";
      const existingTags = new Set(groups.map((g0) => String((g0 && g0.tag) || "").trim()));
      Object.keys(GW_REGION_PRESETS).forEach((code) => {
        const preset = GW_REGION_PRESETS[code];
        if (!preset || existingTags.has(preset.tag)) return;
        const res = matchUrltestGroupNodes(
          { tag: preset.tag, match_mode: "region", pattern: code, exclude: "", manual_nodes: [] },
          nodes, eng, groups
        );
        if (res.error || !res.tags.length) return;
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "btn btn-secondary btn-sm";
        btn.textContent = `+ ${preset.tag} (${res.tags.length})`;
        btn.title = lang === "zh" ? `一键添加 ${preset.zh} 测速组` : `One-click add ${preset.en} URLTest group`;
        btn.addEventListener("click", () => quickAddSrRegionGroup(code));
        bar.appendChild(btn);
      });
    }

    if (list) {
      list.innerHTML = groups.map((g, idx) => {
        if (!g || typeof g !== "object") return "";
        const leafNodes = expandUrltestGroupLeafNodes(g, nodes, eng, groups);
        const gBest = (tl.group_best && tl.group_best[g.tag]) || null;
        const nowNode = (gBest && gBest.node) || (tl.group_now && tl.group_now[g.tag]) || "";
        const nowDelay = (gBest && gBest.delay_ms) || (nowNode && tl.nodes && tl.nodes[nowNode] && tl.nodes[nowNode].delay_ms) || null;
        const mmMap = { all: L("全部", "All"), region: L("地区", "Region"), keyword: L("关键字", "KW"), regex: "Regex", manual: L("手动", "Manual") };
        const mmKey = String(g.match_mode || "manual");
        const mmLbl = mmMap[mmKey] || mmKey;
        const hasPat = mmKey === "region" || mmKey === "keyword" || mmKey === "regex";
        const metaTxt = `${mmLbl}${hasPat ? `: ${g.pattern || "-"}` : ""} · ${g.interval || "5m"} · ±${g.tolerance !== undefined ? g.tolerance : 50}`;
        let bestHtml;
        if (nowNode) {
          const dCls = nowDelay ? (nowDelay < 120 ? "gw-delay-ok" : (nowDelay < 350 ? "gw-delay-warn" : "gw-delay-err")) : "";
          bestHtml = `⚡ ${esc(nowNode)}${nowDelay ? ` <span class="${dCls}">(${nowDelay}ms)</span>` : ""}`;
        } else if (gBest && gBest.status === "timeout") {
          bestHtml = `<span class="gw-delay-err">${esc(L("本组全部超时", "All timed out"))}</span>`;
        } else {
          bestHtml = `<span class="muted">${esc(L("未测速", "Not tested"))}</span>`;
        }
        const delBtn = idx > 0
          ? `<button type="button" class="btn btn-danger btn-sm" onclick="window._delGwGroup(${idx})">${esc(t("sr_grp_del"))}</button>`
          : "";
        return `
          <div class="sr-group-item">
            <div class="sr-group-head">
              <strong class="sr-group-tag" title="${esc(g.tag)}">${esc(g.tag)}</strong>
              <span class="bento-pill">${leafNodes.length} ${esc(t("sr_grp_nodes_unit"))}</span>
            </div>
            <div class="sr-group-meta" title="${esc(metaTxt)}">${esc(metaTxt)}</div>
            <div class="sr-group-best" title="${esc(nowNode || "")}">${bestHtml}</div>
            <div class="sr-group-actions">
              <button type="button" class="btn btn-secondary btn-sm" id="btnSrTestGrp-${idx}" onclick="window._testGwGroup(${idx})">${esc(t("sr_grp_test"))}</button>
              <button type="button" class="btn btn-secondary btn-sm" onclick="window._editGwGroup(${idx})">${esc(t("sr_grp_edit"))}</button>
              ${delBtn}
            </div>
          </div>`;
      }).join("");
    }
  }

  function renderSrBuiltinChips() {
    const wrap = $("srEditBuiltinWrap");
    if (!wrap) return;
    const catList = srBuiltinCatalog.length ? srBuiltinCatalog : SR_FALLBACK_BUILTIN_CATALOG;
    const groups = [
      { key: "basic", lbl: L("基础 / 国内分流", "Base / Direct") },
      { key: "ai", lbl: L("AI 服务", "AI Services") },
      { key: "streaming", lbl: L("海外流媒体", "Streaming") },
      { key: "apps", lbl: L("常用应用与聚合集", "Apps & Rule-Sets") },
    ];
    wrap.textContent = "";
    groups.forEach((g) => {
      const items = catList.filter((it) => it.category === g.key);
      if (!items.length) return;
      const gDiv = document.createElement("div");
      gDiv.className = "sr-builtin-group";
      const gTit = document.createElement("div");
      gTit.className = "sr-builtin-group-title";
      gTit.textContent = g.lbl;
      gDiv.appendChild(gTit);
      const chipBox = document.createElement("div");
      chipBox.className = "sr-builtin-chips";
      items.forEach((it) => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "sr-chip" + (srEditBuiltinSet.has(it.key) ? " active" : "");
        btn.textContent = lang === "zh" ? it.label_zh : it.label_en;
        btn.addEventListener("click", () => {
          if (srEditBuiltinSet.has(it.key)) srEditBuiltinSet.delete(it.key);
          else srEditBuiltinSet.add(it.key);
          btn.classList.toggle("active", srEditBuiltinSet.has(it.key));
        });
        chipBox.appendChild(btn);
      });
      gDiv.appendChild(chipBox);
      wrap.appendChild(gDiv);
    });
  }

  function openSrRuleModal(idx) {
    if (!srDraft) return;
    srEditIdx = idx;
    const rule = idx >= 0 && srDraft.rules[idx] ? srDraft.rules[idx] : {
      id: "sr-" + Date.now().toString(36),
      name: "",
      enabled: true,
      target: "default",
      fallback: "",
      fakedns: true,
      detour: "",
      builtin_sets: [],
      custom_ruleset_urls: [],
      domains: [],
      ips: [],
    };
    if ($("srModalTitle")) $("srModalTitle").textContent = idx >= 0 ? t("sr_modal_title") : t("sr_modal_title_add");
    if ($("srEditName")) $("srEditName").value = rule.name || "";
    if ($("srEditEnabled")) $("srEditEnabled").checked = rule.enabled !== false;
    if ($("srEditFakedns")) $("srEditFakedns").checked = !!rule.fakedns;

    srBuildSelectOptions($("srEditTarget"), {
      includeUseDefault: true,
      includeDirect: true,
      includeBlock: true,
      selectedValue: rule.target || "default",
    });
    srBuildSelectOptions($("srEditFallback"), {
      includeEmpty: true,
      emptyLabel: L("-- 无后备 --", "-- None --"),
      includeDirect: true,
      includeBlock: false,
      excludeTag: rule.target === "default" ? (srDraft.default_outbound || "") : (rule.target || ""),
      selectedValue: rule.fallback || "",
    });
    srBuildSelectOptions($("srEditDetour"), {
      includeEmpty: true,
      emptyLabel: L("-- 不使用前置代理 --", "-- No Pre-Proxy Detour --"),
      includeDirect: false,
      includeBlock: false,
      excludeTag: rule.target || "",
      selectedValue: rule.detour || "",
    });
    srEditBuiltinSet = new Set(Array.isArray(rule.builtin_sets) ? rule.builtin_sets : []);
    renderSrBuiltinChips();
    if ($("srEditCustomUrls")) $("srEditCustomUrls").value = (rule.custom_ruleset_urls || []).join("\n");
    if ($("srEditDomains")) $("srEditDomains").value = (rule.domains || []).join("\n");
    if ($("srEditIps")) $("srEditIps").value = (rule.ips || []).join("\n");
    syncSrModalTargetFields();
    openModal("modalSrRule");
  }

  function saveSrRuleFromModal() {
    if (!srDraft) return;
    const name = ($("srEditName") && $("srEditName").value || "").trim();
    if (!name) { showToast("warn", t("sr_rule_name_required")); return; }
    const target = ($("srEditTarget") && $("srEditTarget").value) || "default";
    const isDirectOrBlk = target === "direct" || target === "block";
    const parseLines = (id) => ($(id) && $(id).value || "").split("\n").map((s) => s.trim()).filter(Boolean);
    const urls = parseLines("srEditCustomUrls");
    const domains = parseLines("srEditDomains");
    const ips = parseLines("srEditIps");
    const builtins = Array.from(srEditBuiltinSet);
    if (!builtins.length && !urls.length && !domains.length && !ips.length) {
      showToast("warn", L("请至少选择一个内置规则集或填写一条规则条件。", "Select at least one built-in rule-set or enter custom domains/IPs/URLs."));
      return;
    }
    const existing = srEditIdx >= 0 ? srDraft.rules[srEditIdx] : null;
    const obj = {
      id: (existing && existing.id) || ("sr-" + Date.now().toString(36) + Math.random().toString(36).slice(2, 5)),
      name,
      enabled: $("srEditEnabled") ? $("srEditEnabled").checked : true,
      target,
      fallback: isDirectOrBlk ? "" : (($("srEditFallback") && $("srEditFallback").value) || ""),
      fakedns: isDirectOrBlk ? false : ($("srEditFakedns") ? $("srEditFakedns").checked : false),
      detour: isDirectOrBlk ? "" : (($("srEditDetour") && $("srEditDetour").value) || ""),
      builtin_sets: builtins,
      custom_ruleset_urls: urls,
      domains,
      ips,
    };
    if (srEditIdx >= 0) srDraft.rules[srEditIdx] = obj;
    else srDraft.rules.push(obj);
    srDirty = true;
    closeModal("modalSrRule");
    renderSrRulesTable();
  }

  function collectSrAdvancedFields() {
    if (!srDraft) return {};
    if ($("srAdvHealthUrl")) srDraft.health_url = $("srAdvHealthUrl").value.trim() || "https://www.gstatic.com/generate_204";
    if ($("srAdvHealthInterval")) srDraft.health_interval = $("srAdvHealthInterval").value.trim() || "5m";
    if ($("srAdvHealthTol")) srDraft.health_tolerance = Math.max(0, Number($("srAdvHealthTol").value) || 50);
    if ($("srAdvMirror")) srDraft.ruleset_mirror = $("srAdvMirror").value.trim();

    const dnsPatch = {};
    if ($("srAdvFakeip")) dnsPatch.fakeip_enabled = $("srAdvFakeip").checked;
    if ($("srAdvFakeipRange")) dnsPatch.fakeip_range = $("srAdvFakeipRange").value.trim() || "198.18.0.0/15";
    if ($("srAdvDnsDirect")) {
      const ds = $("srAdvDnsDirect").value.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
      if (ds.length) dnsPatch.direct_servers = ds;
    }
    if ($("srAdvDnsRemote")) dnsPatch.remote_server = $("srAdvDnsRemote").value.trim() || "1.1.1.1";
    if ($("srAdvDnsRtype")) dnsPatch.remote_type = $("srAdvDnsRtype").value;
    if ($("srAdvDnsStrategy")) dnsPatch.strategy = $("srAdvDnsStrategy").value;
    // Batch 3: static DNS hosts travel with the DNS patch so simple-routing
    // save & compile persist them in one shot.
    dnsPatch.hosts = (Array.isArray(srDnsHostsDraft) ? srDnsHostsDraft : []).map((h) => ({
      domain: String((h && h.domain) || "").trim().toLowerCase(),
      ips: (Array.isArray(h && h.ips) ? h.ips : []).map(String),
      enabled: !(h && h.enabled === false),
    })).filter((h) => h.domain);

    const trPatch = {};
    if ($("srAdvLanDns")) trPatch.lan_dns_enabled = $("srAdvLanDns").checked;
    return { dnsPatch, trPatch };
  }

  async function saveSimpleRouting(enableMode, action) {
    hideAlert("srAlert");
    const eng = currentGwEngine();
    const { dnsPatch, trPatch } = collectSrAdvancedFields();
    const payload = action === "reset_presets"
      ? { action: "reset_presets", engine: eng, activate: !!(gwProfile && gwProfile.simple_routing && gwProfile.simple_routing.enabled), revision: gwProfileRevision }
      : {
          engine: eng,
          activate: true,
          revision: gwProfileRevision,
          simple_routing: Object.assign({}, srDraft || {}, { enabled: enableMode }),
          dns: dnsPatch,
          transparent: trPatch,
        };
    const btn = $("btnSrSaveApply");
    if (btn) btn.disabled = true;
    try {
      const r = await api("/api/proxy/simple-routing/apply", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (r.profile) {
        gwProfile = ensureGwProfile(r.profile);
        gwProfile.engine = eng;
      }
      if (r.revision) gwProfileRevision = r.revision;
      if (Array.isArray(r.simple_builtin_sets)) srBuiltinCatalog = r.simple_builtin_sets;
      gwProfileDirty = false;
      srDirty = false;
      srDraft = JSON.parse(JSON.stringify(gwProfile.simple_routing || {}));
      syncActiveProfileCache();
      renderSimpleRouting();
      renderGatewayPipeline();
      pollGwTelemetry();
      const okText = action === "reset_presets"
        ? L("已恢复默认简洁分流规则。", "Default simple routing rules restored.")
        : (enableMode
          ? L(`${r.message || "简洁分流已保存并热生效"} — 如需重启后自动保留请点击右上角「保存到 U 盘」。`, `${r.message || "Simple routing saved & applied"} — click Save to USB to persist across reboots.`)
          : L("已切换回标准分流模式并重新激活代理引擎。", "Switched back to Standard Routing mode and reactivated engine."));
      showAlert("srAlert", "ok", okText);
      showToast("ok", okText);
      (r.warnings || []).forEach((w) => showToast("warn", w, 7500));
    } catch (e) {
      if (e && e.status === 409) {
        if (e.data && e.data.revision) gwProfileRevision = e.data.revision;
        showAlert("srAlert", "warn", L("配置版本在外部发生了更新（如订阅刷新），请点击刷新后重试。", "Profile revision changed concurrently; reload and retry."));
      } else {
        showAlert("srAlert", "err", e.message || String(e));
      }
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function loadSimpleRouting() {
    hideAlert("srAlert");
    if (!gwLoadedOnce || !gwProfile) {
      await loadGateway(true);
    }
    if (gwOverview && Array.isArray(gwOverview.simple_builtin_sets) && gwOverview.simple_builtin_sets.length) {
      srBuiltinCatalog = gwOverview.simple_builtin_sets;
    }
    renderSimpleRouting();
  }

  if ($("srDefaultOutbound")) {
    $("srDefaultOutbound").addEventListener("change", () => {
      if (!srDraft) return;
      srDraft.default_outbound = $("srDefaultOutbound").value;
      srDraft.fallback_outbounds = (srDraft.fallback_outbounds || []).filter((x) => x !== srDraft.default_outbound);
      srDirty = true;
      renderSrActivePrimaryLine();
      renderSrFallbackChips();
    });
  }
  if ($("srFallbackAddSel")) {
    $("srFallbackAddSel").addEventListener("change", () => {
      if (!srDraft) return;
      const v = $("srFallbackAddSel").value;
      if (v && v !== srDraft.default_outbound && !(srDraft.fallback_outbounds || []).includes(v)) {
        srDraft.fallback_outbounds = (srDraft.fallback_outbounds || []).concat([v]);
        srDirty = true;
        renderSrFallbackChips();
      }
      $("srFallbackAddSel").value = "";
    });
  }
  if ($("btnSrToggleAdv")) {
    $("btnSrToggleAdv").addEventListener("click", () => {
      const p = $("srAdvPanel");
      if (!p) return;
      const hiddenNow = p.classList.toggle("hidden");
      $("btnSrToggleAdv").textContent = hiddenNow ? t("sr_adv_toggle") : t("sr_adv_toggle_hide");
    });
  }
  document.querySelectorAll(".sr-mirror-chip").forEach((btn) => {
    btn.addEventListener("click", () => {
      if ($("srAdvMirror")) $("srAdvMirror").value = btn.dataset.mirror || "";
      srDirty = true;
    });
  });
  if ($("btnSrSaveApply")) $("btnSrSaveApply").addEventListener("click", () => saveSimpleRouting(true));
  if ($("btnSrSwitchStandard")) {
    $("btnSrSwitchStandard").addEventListener("click", async () => {
      const ok = await confirmAction({
        title: t("sr_switch_standard"),
        message: L("切换回标准模式将按高级路由/规则集与补充规则重新编译配置，当前简洁分流规则配置会保留在档案中。", "Switch back to Standard Routing mode? Your simple routing rules will stay saved."),
      });
      if (ok) saveSimpleRouting(false);
    });
  }
  if ($("btnSrAddRule")) $("btnSrAddRule").addEventListener("click", () => openSrRuleModal(-1));
  if ($("btnSrAddGroup")) $("btnSrAddGroup").addEventListener("click", () => window._editGwGroup(-1, { defaultMatchMode: "region" }));
  if ($("btnSrResetPresets")) {
    $("btnSrResetPresets").addEventListener("click", async () => {
      const ok = await confirmAction({
        title: t("sr_btn_reset"),
        message: L("将简洁分流规则恢复为默认的 4 条精选规则（国内直连、AI 服务、流媒体、Telegram）？", "Restore Simple Routing rules to the 4 default curated presets?"),
        danger: true,
      });
      if (ok) saveSimpleRouting(!!(gwProfile && gwProfile.simple_routing && gwProfile.simple_routing.enabled), "reset_presets");
    });
  }
  if ($("btnSrSaveModal")) $("btnSrSaveModal").addEventListener("click", saveSrRuleFromModal);
  function syncSrModalTargetFields() {
    const tgt = ($("srEditTarget") && $("srEditTarget").value) || "default";
    const dis = tgt === "direct" || tgt === "block";
    if ($("srEditFallback")) $("srEditFallback").disabled = dis;
    if ($("srEditDetour")) $("srEditDetour").disabled = dis;
    if ($("srEditFakedns")) {
      if (dis) $("srEditFakedns").checked = false;
      $("srEditFakedns").disabled = dis;
    }
  }
  if ($("srEditTarget")) $("srEditTarget").addEventListener("change", syncSrModalTargetFields);
  if ($("btnSrEditQuickGroup")) {
    $("btnSrEditQuickGroup").addEventListener("click", () => {
      // Remember in-progress rule-modal inputs so they survive the quick
      // group-editor round-trip (opening modalGwGroup closes modalSrRule).
      const snap = {
        name: ($("srEditName") && $("srEditName").value) || "",
        enabled: $("srEditEnabled") ? $("srEditEnabled").checked : true,
        fakedns: $("srEditFakedns") ? $("srEditFakedns").checked : false,
        customUrls: ($("srEditCustomUrls") && $("srEditCustomUrls").value) || "",
        domains: ($("srEditDomains") && $("srEditDomains").value) || "",
        ips: ($("srEditIps") && $("srEditIps").value) || "",
        builtins: Array.from(srEditBuiltinSet),
      };
      window._editGwGroup(-1, {
        defaultMatchMode: "region",
        onSaved: (newTag) => {
          openSrRuleModal(srEditIdx);
          if ($("srEditName")) $("srEditName").value = snap.name;
          if ($("srEditEnabled")) $("srEditEnabled").checked = snap.enabled;
          if ($("srEditFakedns")) $("srEditFakedns").checked = snap.fakedns;
          if ($("srEditCustomUrls")) $("srEditCustomUrls").value = snap.customUrls;
          if ($("srEditDomains")) $("srEditDomains").value = snap.domains;
          if ($("srEditIps")) $("srEditIps").value = snap.ips;
          srEditBuiltinSet = new Set(snap.builtins);
          renderSrBuiltinChips();
          srBuildSelectOptions($("srEditTarget"), {
            includeUseDefault: true,
            includeDirect: true,
            includeBlock: true,
            selectedValue: newTag,
          });
          srBuildSelectOptions($("srEditFallback"), {
            includeEmpty: true,
            emptyLabel: L("-- 无后备 --", "-- None --"),
            includeDirect: true,
            includeBlock: false,
            excludeTag: newTag,
            selectedValue: "",
          });
          if ($("srEditTarget")) $("srEditTarget").value = newTag;
          syncSrModalTargetFields();
        },
      });
    });
  }

  async function loadGateway(preserveDraft, explicitEngine) {
    hideAlert("gwProxyMsg"); hideAlert("gwBirdMsg");
    const reqEng = explicitEngine || ((gwLoadedOnce && $("gwEngineSel")) ? $("gwEngineSel").value : "");
    try {
      const [p, b] = await Promise.all([
        api(`/api/proxy/profile${reqEng ? `?engine=${encodeURIComponent(reqEng)}` : ""}`),
        api("/api/bird/status")
      ]);
      gwOverview = p || {};
      if (Array.isArray(gwOverview.simple_builtin_sets) && gwOverview.simple_builtin_sets.length) {
        srBuiltinCatalog = gwOverview.simple_builtin_sets;
      }
      gwProfileRevision = (p && p.revision) || "";
      lastBirdOverview = b || null;
      const resolvedEng = reqEng || p.engine || "sing-box";
      const targetBucket = resolvedEng === "mirage-rs" ? "mirage-rs" : "sing-box";
      if ($("gwEngineSel")) $("gwEngineSel").value = resolvedEng;

      const cachedProf = targetBucket === "mirage-rs" ? gwMirageProfile : gwSingboxProfile;
      const cachedDirty = targetBucket === "mirage-rs" ? gwMirageDirty : gwSingboxDirty;

      if ((preserveDraft || cachedDirty) && cachedProf && cachedDirty) {
        gwProfile = cachedProf;
        gwProfile.engine = resolvedEng;
        gwProfileDirty = true;
      } else {
        gwProfile = ensureGwProfile(p.profile);
        gwProfile.engine = resolvedEng;
        gwProfileDirty = false;
      }
      if (!srDirty) {
        srDraft = JSON.parse(JSON.stringify(gwProfile.simple_routing || {}));
      }
      gwLoadedOnce = true;
      gwActiveBucket = targetBucket;
      syncActiveProfileCache();
      if (activeTab === "gateway" && activeSub.gateway === "gw-simple") {
        renderSimpleRouting();
      }

      const st = p.status || {};
      $("gwProxyBadge").textContent = st.active_engine || "none";
      $("gwProxyBadge").className = "badge " + (st.running ? "ok" : "warn");
      renderGwBinBadge();
      renderGatewayPipeline();

      const bs = b.status || {};
      $("gwBirdBadge").textContent = bs.available ? bs.state : "stopped";
      $("gwBirdBadge").className = "badge " + (bs.state === "Established" ? "ok" : "warn");
      $("gwBirdState").textContent = bs.available ? bs.state : "inactive";
      $("gwBirdExported").textContent = String(bs.prefixes_exported || 0);
      $("gwBirdFileCount").textContent = String(b.nchnroutes_prefixes || 0);
      renderBirdRouteConfig(b);
      $("gwBirdRaw").textContent = bs.raw || b.bird_conf || "";
    } catch (e) { showAlert("gwProxyMsg", "err", e.message); }
  }

  $("gwEngineSel").addEventListener("change", async () => {
    const nextEng = $("gwEngineSel").value;
    const nextBucket = nextEng === "mirage-rs" ? "mirage-rs" : "sing-box";
    // Save current engine's draft into its own bucket BEFORE switching workspace
    if (gwProfile) {
      const prevEng = gwProfile.engine;
      collectInlineProfileFields();
      gwProfile.engine = prevEng;
      syncActiveProfileCache();
    }
    if (nextBucket !== gwActiveBucket) {
      gwNodeSelectedSet.clear();
      srDirty = false;
      srDraft = null;
      gwTelemetry = { running: gwTelemetry.running, active_engine: gwTelemetry.active_engine, selected_now: "", urltest_now: "", group_now: {}, group_best: {}, active_conns: 0, total_upload: 0, total_download: 0, nft_tproxy: { packets: 0, bytes: 0 }, nodes: {} };
    } else if (gwProfile && gwProfile.engine !== nextEng) {
      gwProfile.engine = nextEng;
      gwProfileDirty = true;
      syncActiveProfileCache();
    }
    loadGateway(true, nextEng);
  });

  async function submitGatewayProfile(activate) {
    hideAlert("gwProxyMsg");
    collectInlineProfileFields();
    const eng = currentGwEngine();
    const btn = activate ? $("btnProxyActivate") : $("btnProxySave");
    if (btn) btn.disabled = true;
    try {
      const r = await api("/api/proxy/profile/apply", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ profile: gwProfile, engine: eng, activate, revision: gwProfileRevision }),
      });
      if (r.profile) { gwProfile = ensureGwProfile(r.profile); gwProfile.engine = eng; }
      if (r.revision) gwProfileRevision = r.revision;
      gwProfileDirty = false;
      syncActiveProfileCache();
      if (r.fw_state) gwOverview.fw_state = r.fw_state;
      gwOverview.compiled_warnings = r.warnings || [];
      showAlert("gwProxyMsg", "ok", activate
        ? r.message
        : L(
          `${r.message} — 已写入内存配置，如需重启后自动保留请点击右上角「保存到 U 盘」。`,
          `${r.message} — Saved to RAM. Click 'Save to USB' in the top bar to persist across reboots.`
        ));
      renderGatewayPipeline();
      pollGwTelemetry();
      if (activeTab === "gateway" && activeSub.gateway === "gw-simple") renderSimpleRouting();
      refreshOverview();
    } catch (e) {
      // Phase 2 P4 (honk If-Match): 409 revision conflict — the profile was
      // changed by a subscription refresh or another session. Reload the
      // latest profile and guide the user through the Diff preview.
      if (e && e.status === 409 && e.data && e.data.revision) {
        gwProfileDirty = true;
        showAlert("gwProxyMsg", "warn", L(
          `配置版本冲突：服务器已更新到 revision ${e.data.revision}（订阅刷新或其他会话修改）。正在重新加载最新配置——请用「Diff 预览」确认后重新保存。`,
          `Revision conflict: the server moved to revision ${e.data.revision} (subscription refresh or another session). Reloading the latest profile — review the Diff preview, then save again.`
        ));
        await loadGateway(false);
        return;
      }
      showAlert("gwProxyMsg", "err", e.message);
    }
    finally { if (btn) btn.disabled = false; }
  }
  $("btnProxySave").addEventListener("click", () => submitGatewayProfile(false));
  $("btnProxyActivate").addEventListener("click", () => submitGatewayProfile(true));
  $("btnProxyStop").addEventListener("click", async () => {
    hideAlert("gwProxyMsg");
    try {
      const r = await api("/api/proxy/switch", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ engine: "none" })
      });
      showAlert("gwProxyMsg", "warn", r.message);
      pollGwTelemetry();
      refreshOverview();
    } catch (e) { showAlert("gwProxyMsg", "err", e.message); }
  });

  // --- Sub 3C: Cross-Engine Shared Shadowsocks Access & Client Blacklist ---
  let ssShareLastPublicIp = "";
  let ssShareLastLanIp = "";

  function buildSsShareUriLive() {
    const customHost = ($("ssSharePubHost") && $("ssSharePubHost").value || "").trim();
    const host = customHost || ssShareLastPublicIp || ssShareLastLanIp || "<HOST_IP>";
    const method = ($("ssShareMethod") && $("ssShareMethod").value) || "aes-128-gcm";
    const pwd = ($("ssSharePwd") && $("ssSharePwd").value || "").trim();
    const port = Number($("ssSharePort") && $("ssSharePort").value) || 8388;
    const remark = encodeURIComponent((($("ssShareRemark") && $("ssShareRemark").value) || "Appliance-SS").trim() || "Appliance-SS");
    let userinfo = "";
    if (method.startsWith("2022-blake3-")) {
      userinfo = `${encodeURIComponent(method)}:${encodeURIComponent(pwd)}`;
    } else {
      try {
        const bytes = new TextEncoder().encode(`${method}:${pwd}`);
        let bin = "";
        bytes.forEach((b) => { bin += String.fromCharCode(b); });
        userinfo = btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
      } catch (_) {
        userinfo = btoa(`${method}:${pwd}`).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
      }
    }
    const hostFmt = (host.includes(":") && !host.startsWith("[")) ? `[${host}]` : host;
    if ($("ssShareUri")) $("ssShareUri").value = `ss://${userinfo}@${hostFmt}:${port}#${remark}`;
  }

  function genSsSecretForMethod(method) {
    const needBytes = method === "2022-blake3-aes-128-gcm" ? 16 : (method.startsWith("2022-blake3-") ? 32 : 18);
    const buf = new Uint8Array(needBytes);
    crypto.getRandomValues(buf);
    let bin = "";
    buf.forEach((b) => { bin += String.fromCharCode(b); });
    const b64 = btoa(bin);
    return method.startsWith("2022-blake3-") ? b64 : b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function renderSsShareView(data, preserveForm) {
    if (!data) return;
    lastSsShareData = data;
    const cfg = data.config || {};
    const eng = data.active_engine || "none";
    const running = !!data.engine_running;
    const active = !!cfg.enabled && running && !data.compat_warning;

    if ($("ssShareStateBadge")) {
      $("ssShareStateBadge").textContent = active
        ? L(`共享中 :${cfg.port}`, `Active :${cfg.port}`)
        : (cfg.enabled ? L("已启用 (待启动引擎)", "Enabled (Engine Stopped)") : L("已关闭", "Disabled"));
      $("ssShareStateBadge").className = "badge " + (active ? "ok" : (cfg.enabled ? "warn" : ""));
    }
    if ($("ssShareEngBadge")) {
      $("ssShareEngBadge").textContent = `${L("当前内核", "Engine")}: ${eng}`;
    }
    const blk = data.guard_blocked || { packets: 0, bytes: 0 };
    if ($("ssGuardDropBadge")) {
      $("ssGuardDropBadge").textContent = `${L("已拦截", "Blocked")}: ${blk.packets || 0} pkts`;
    }
    const wbox = $("ssShareCompatWarn");
    if (wbox) {
      if (data.compat_warning) {
        wbox.className = "alert show warn";
        wbox.textContent = data.compat_warning;
      } else {
        wbox.className = "alert warn";
        wbox.textContent = "";
      }
    }

    ssShareLastPublicIp = data.public_ip || "";
    ssShareLastLanIp = data.detected_ip || "";
    if ($("ssSharePubHost")) {
      $("ssSharePubHost").placeholder = ssShareLastPublicIp
        ? L(`留空自动用直连公网 IP: ${ssShareLastPublicIp}`, `Auto Direct Public IP: ${ssShareLastPublicIp}`)
        : L("留空自动探测公网 IP，或填域名替换", "Auto Direct Public IP or enter domain");
    }

    if (!preserveForm) {
      if ($("ssShareEnabled")) $("ssShareEnabled").checked = !!cfg.enabled;
      if ($("ssShareListen")) $("ssShareListen").value = cfg.listen || "0.0.0.0";
      if ($("ssSharePort")) $("ssSharePort").value = cfg.port || 8388;
      if ($("ssShareMethod")) $("ssShareMethod").value = cfg.method || "aes-128-gcm";
      if ($("ssSharePwd")) $("ssSharePwd").value = cfg.password || "";
      if ($("ssSharePubHost")) $("ssSharePubHost").value = cfg.public_host || "";
      if ($("ssShareRemark")) $("ssShareRemark").value = cfg.remark || "Appliance-SS";
      if ($("ssShareUri")) $("ssShareUri").value = data.share_uri || "";
    } else {
      buildSsShareUriLive();
    }

    const clients = data.clients || [];
    if ($("ssClientsCnt")) $("ssClientsCnt").textContent = String(clients.length);
    if ($("ssClientsBody")) {
      $("ssClientsBody").innerHTML = clients.length ? clients.map((c) => {
        const protoStr = (c.protocols || []).join(", ") || "tcp";
        const fpLines = [];
        if (c.tcp_fp_text) fpLines.push(`<div class="mono" style="font-size:11.5px;">${esc(c.tcp_fp_text)}</div>`);
        if (c.client_clue) fpLines.push(`<span class="topo-tag lan" style="font-size:10.5px;">${esc(c.client_clue)}</span>`);
        if (c.users && c.users.length) fpLines.push(`<span class="topo-tag vm" style="font-size:10.5px;">user:${esc(c.users.join(","))}</span>`);
        const hostPreview = (c.hosts || []).slice(0, 3).join(", ") + ((c.hosts || []).length > 3 ? ` (+${c.hosts.length - 3})` : "");
        const chainStr = (c.chains || []).join(" → ");
        return `
          <tr>
            <td data-label="${esc(L("客户端 IP", "Client IP"))}" class="mono"><strong>${esc(c.ip)}</strong></td>
            <td data-label="${esc(L("连接 / 协议", "Conns / Proto"))}" class="mono">${c.active_conns || 0} · ${esc(protoStr)}</td>
            <td data-label="${esc(L("TCP 指纹与线索", "Fingerprint"))}">${fpLines.join(" ") || `<span class="muted">-</span>`}</td>
            <td data-label="${esc(L("目标 / 出口", "Targets"))}" class="mono" style="font-size:11.5px;" title="${esc((c.hosts || []).join(", "))}">
              <div>${esc(hostPreview || "-")}</div>
              ${chainStr ? `<div class="muted" style="font-size:10.5px;">${esc(chainStr)}</div>` : ""}
            </td>
            <td data-label="${esc(L("流量", "Traffic"))}" class="mono" style="font-size:11.5px;">↓ ${fmtSize(c.download || 0)} / ↑ ${fmtSize(c.upload || 0)}</td>
            <td class="no-label">
              <button type="button" class="btn btn-danger btn-sm" onclick="window._banSsClient('${escJsStr(c.ip)}')">${L("拉黑", "Ban")}</button>
            </td>
          </tr>`;
      }).join("") : `<tr><td colspan="6" class="muted">${L("当前无活跃 Shadowsocks 共享客户端连接（注：Shadowsocks 协议本身无明文客户端版本号，已接入时将显示来源 IP、TCP 栈指纹与嗅探目标）。", "No active Shadowsocks clients connected (Shadowsocks wire protocol has no cleartext client version; TCP stack fingerprint & sniffed targets appear on connect).")}</td></tr>`;
    }

    const bl = cfg.blacklist || [];
    if ($("ssBlCnt")) $("ssBlCnt").textContent = String(bl.length);
    if ($("ssBlBody")) {
      $("ssBlBody").innerHTML = bl.length ? bl.map((b) => `
        <tr>
          <td data-label="${esc(L("客户端 IP", "Client IP"))}" class="mono"><strong>${esc(b.ip)}</strong></td>
          <td data-label="${esc(L("拉黑原因", "Reason"))}">${esc(b.reason || "-")}</td>
          <td data-label="${esc(L("拉黑时间", "Banned At"))}" class="mono muted" style="font-size:11.5px;">${esc(b.added_at || "-")}</td>
          <td class="no-label">
            <button type="button" class="btn btn-secondary btn-sm" onclick="window._unbanSsClient('${escJsStr(b.ip)}')">${L("解封", "Unban")}</button>
          </td>
        </tr>`).join("") : `<tr><td colspan="4" class="muted">${L("黑名单为空（拉黑后通过独立内核 nftables 表立即丢包并踢下线）。", "Blacklist is empty (banned IPs are dropped at kernel nftables and disconnected immediately).")}</td></tr>`;
    }
  }

  async function loadSsShare(preserveForm, refreshIp) {
    try {
      const r = await api(`/api/proxy/ss-share${refreshIp ? "?refresh_ip=1" : ""}`);
      renderSsShareView(r, !!preserveForm);
      return r;
    } catch (e) {
      if (!preserveForm) showAlert("ssShareMsg", "err", e.message);
      return null;
    }
  }

  function startSsSharePoller() {
    Pollers.start("ssShare", {
      fn: () => loadSsShare(true),
      intervalMs: 5000,
      immediate: false,
      isActive: () => activeTab === "gateway" && activeSub.gateway === "gw-ss",
    });
  }

  if ($("btnRefreshSsShare")) $("btnRefreshSsShare").addEventListener("click", () => loadSsShare(true));
  if ($("btnToggleSsPwd")) {
    $("btnToggleSsPwd").addEventListener("click", () => {
      const inp = $("ssSharePwd");
      if (inp) inp.type = inp.type === "password" ? "text" : "password";
    });
  }
  if ($("btnGenSsPwd")) {
    $("btnGenSsPwd").addEventListener("click", () => {
      const m = ($("ssShareMethod") && $("ssShareMethod").value) || "aes-128-gcm";
      if ($("ssSharePwd")) {
        $("ssSharePwd").value = genSsSecretForMethod(m);
        $("ssSharePwd").type = "text";
        buildSsShareUriLive();
      }
    });
  }
  ["ssSharePubHost", "ssSharePort", "ssShareMethod", "ssSharePwd", "ssShareRemark"].forEach((id) => {
    const el = $(id);
    if (el) {
      el.addEventListener("input", buildSsShareUriLive);
      el.addEventListener("change", buildSsShareUriLive);
    }
  });
  if ($("btnDetectSsPubIp")) {
    $("btnDetectSsPubIp").addEventListener("click", async () => {
      hideAlert("ssShareMsg");
      const btn = $("btnDetectSsPubIp"); btn.disabled = true;
      try {
        const r = await loadSsShare(true, true);
        if (r && r.public_ip) {
          showAlert("ssShareMsg", "ok", L(
            `已通过直连探测到公网 IP：${r.public_ip}（源：${r.public_ip_source || "direct"}）${($("ssSharePubHost") && $("ssSharePubHost").value.trim()) ? "；当前分享链接优先使用自定义域名" : "，已自动填入分享链接"}`,
            `Detected direct public IP: ${r.public_ip} (${r.public_ip_source || "direct"}).`
          ));
        } else {
          showAlert("ssShareMsg", "warn", L("未能探测到外网公网 IP，请检查宽带直连网络或手动填写域名。", "Could not detect direct public IP; check WAN connectivity or enter a domain."));
        }
      } finally { btn.disabled = false; }
    });
  }
  if ($("btnCopySsUri")) {
    $("btnCopySsUri").addEventListener("click", async () => {
      const v = ($("ssShareUri") && $("ssShareUri").value) || "";
      if (!v) return;
      const ok = await copyText(v);
      if (ok) {
        const b = $("btnCopySsUri"); const old = b.textContent;
        b.textContent = L("已复制", "Copied");
        showToast("ok", L("分享链接已复制到剪贴板。", "Share URI copied to clipboard."), 2400);
        setTimeout(() => { b.textContent = old; }, 1200);
      } else {
        showToast("warn", L("无法自动复制，请手动选中复制。", "Copy failed; select text manually."));
      }
    });
  }
  if ($("btnSaveSsShare")) {
    $("btnSaveSsShare").addEventListener("click", async () => {
      hideAlert("ssShareMsg");
      const btn = $("btnSaveSsShare"); btn.disabled = true;
      try {
        const payload = {
          enabled: $("ssShareEnabled").checked,
          listen: $("ssShareListen").value,
          port: Number($("ssSharePort").value) || 8388,
          method: $("ssShareMethod").value,
          password: $("ssSharePwd").value.trim(),
          public_host: $("ssSharePubHost").value.trim(),
          remark: $("ssShareRemark").value.trim() || "Appliance-SS",
          apply_live: true,
        };
        const r = await api("/api/proxy/ss-share", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        renderSsShareView(r, false);
        showAlert("ssShareMsg", "ok", r.message);
        refreshOverview();
      } catch (e) { showAlert("ssShareMsg", "err", e.message); }
      finally { btn.disabled = false; }
    });
  }
  window._banSsClient = async (ip) => {
    if (!(await confirmAction({
      message: { zh: `确认将 ${ip} 加入黑名单并立即断开连接？`, en: `Blacklist ${ip} and disconnect immediately?` },
      confirmText: { zh: "拉黑", en: "Blacklist" },
    }))) return;
    hideAlert("ssShareMsg");
    try {
      const r = await api("/api/proxy/ss-share/blacklist", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip, reason: L("手动拉黑", "Manual ban") }),
      });
      renderSsShareView(r, true);
      showAlert("ssShareMsg", "warn", r.message);
      refreshOverview();
    } catch (e) { showAlert("ssShareMsg", "err", e.message); }
  };
  window._unbanSsClient = async (ip) => {
    hideAlert("ssShareMsg");
    try {
      const r = await api("/api/proxy/ss-share/unban", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip }),
      });
      renderSsShareView(r, true);
      showAlert("ssShareMsg", "ok", r.message);
      refreshOverview();
    } catch (e) { showAlert("ssShareMsg", "err", e.message); }
  };
  if ($("btnAddSsBl")) {
    $("btnAddSsBl").addEventListener("click", async () => {
      hideAlert("ssShareMsg");
      const ip = ($("ssBlIpInput") && $("ssBlIpInput").value || "").trim();
      const reason = ($("ssBlReasonInput") && $("ssBlReasonInput").value || "").trim();
      if (!ip) return showAlert("ssShareMsg", "err", L("请输入要拉黑的 IP 或 CIDR。", "Enter an IP or CIDR to ban."));
      try {
        const r = await api("/api/proxy/ss-share/blacklist", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ ip, reason }),
        });
        if ($("ssBlIpInput")) $("ssBlIpInput").value = "";
        if ($("ssBlReasonInput")) $("ssBlReasonInput").value = "";
        renderSsShareView(r, true);
        showAlert("ssShareMsg", "warn", r.message);
        refreshOverview();
      } catch (e) { showAlert("ssShareMsg", "err", e.message); }
    });
  }

  // ==================== Smart Select (智能优选) — Stage 3 Web UI ====================
  // Read-mostly control plane for the autonomous node optimizer: status polling
  // (KPIs / candidate pool / decision logs) + form editing with dirty-state
  // protection + revision-aware save & immediate probe.
  let ssStatusData = null;
  let ssFormDirty = false;
  let ssDraft = null;          // normalized collectSmartSelectForm() snapshot while dirty
  let ssBaselineOptKey = "";   // last tag-set key used to build #ssBaselineNode options
  let ssCustomOptKey = "";     // last tag-set key used to build #ssCustomNodesList
  let ssPoolOpen = false;
  let ssProbeWaitUntilTs = 0;      // grace window until the daemon SIGUSR1 wakeup flips probe_progress.active
  let ssProbeSeenActive = false;   // probe_progress.active observed at least once (completion detector)
  let ssBaselineDelayKey = "";     // last measured-delay signature used for #ssBaselineNode option labels

  function ssSelectHasValue(sel, v) {
    if (!sel) return false;
    for (let i = 0; i < sel.options.length; i++) { if (sel.options[i].value === v) return true; }
    return false;
  }

  function ssIntVal(el, fallback, lo, hi) {
    const v = parseInt(el && el.value, 10);
    if (!Number.isFinite(v)) return fallback;
    return Math.max(lo, Math.min(hi, v));
  }

  function ssFmtBackoffSec(sec) {
    const s = Math.max(0, Math.round(Number(sec) || 0));
    if (s < 60) return `${s}s`;
    const m = Math.floor(s / 60);
    const rs = s % 60;
    return rs ? `${m}m${rs}s` : `${m}m`;
  }

  function ssPool() {
    return (ssStatusData && ssStatusData.pool && typeof ssStatusData.pool === "object") ? ssStatusData.pool : {};
  }

  function ssState() {
    return (ssStatusData && ssStatusData.state && typeof ssStatusData.state === "object") ? ssStatusData.state : {};
  }

  // Union of candidate + excluded tags = every engine-compatible node (stable order).
  function ssAllPoolTags() {
    const tags = [];
    const push = (tg) => { const s = String(tg || "").trim(); if (s && !tags.includes(s)) tags.push(s); };
    (Array.isArray(ssPool().candidates) ? ssPool().candidates : []).forEach(push);
    (Array.isArray(ssPool().excluded) ? ssPool().excluded : []).forEach((e) => push(e && e.tag));
    return tags;
  }

  async function loadSmartSelectStatus(silent) {
    try {
      if (!gwLoadedOnce || !gwProfile) await loadGateway(true);  // keep profile + revision in sync
      const eng = currentGwEngine();
      const data = await api(`/api/proxy/smart-select/status?engine=${encodeURIComponent(eng)}`);
      ssStatusData = (data && typeof data === "object") ? data : {};
      renderSmartSelect();
      const logsDlg = $("modalSsLogs");
      if (logsDlg && !logsDlg.classList.contains("hidden")) renderSmartSelectLogsModal();
    } catch (e) {
      if (!silent) showAlert("ssAlert", "err", (e && e.message) || String(e));
    }
  }

  function startSmartSelectPoller() {
    Pollers.start("gw-smart-select", {
      intervalMs: 5000,
      pauseWhenHidden: true,
      isActive: () => activeTab === "gateway" && activeSub.gateway === "gw-smart",
      fn: () => loadSmartSelectStatus(true),
    });
  }

  // Dual-mode probe: preview (dry-run) whenever Smart Select is disabled, the form has
  // unsaved edits, or the proxy engine is stopped — never disturbs live traffic then.
  function ssIsPreviewMode(d) {
    return !d || !d.enabled || ssFormDirty || !d.proxy_running;
  }

  // 1s fast-poller gate for an active probe round: true while probe_progress.active
  // or within the daemon-wakeup grace window; on observed completion it clears the
  // window, stops itself and toasts the probe summary exactly once.
  function ssProbeFastActive() {
    const d = ssStatusData;
    const prog = (d && d.probe_progress) || {};
    if (prog.active) {
      ssProbeSeenActive = true;
      return true;
    }
    if (ssProbeSeenActive) {
      ssProbeWaitUntilTs = 0;
      ssProbeSeenActive = false;
      Pollers.stop("gw-smart-probe");
      showToast("ok", prog.summary || t("ss_probe_done_toast"));
      return false;
    }
    return Date.now() < ssProbeWaitUntilTs;
  }

  function startSmartSelectProbePoller() {
    Pollers.start("gw-smart-probe", {
      intervalMs: 1000,
      pauseWhenHidden: true,
      isActive: () => activeTab === "gateway" && activeSub.gateway === "gw-smart" && ssProbeFastActive(),
      fn: () => loadSmartSelectStatus(true),
    });
  }

  function ssStatusPillState(d) {
    if (d && d.probe_progress && d.probe_progress.active) return { cls: "is-probing", key: "ss_status_probing_round" };
    if (!d || !d.enabled) return { cls: "is-disabled", key: "ss_status_disabled" };
    const mode = String(ssState().state_mode || "");
    if (mode === "stopped") return { cls: "is-warning", key: "ss_status_stopped" };
    if (mode === "no_candidates") return { cls: "is-warning", key: "ss_status_no_candidates" };
    if (mode === "comfort_silent" || mode === "bw_silent") return { cls: "is-silent", key: "ss_status_silent" };
    if (mode === "probing_retry") return { cls: "is-warning", key: "ss_status_probing" };
    return { cls: "is-running", key: "ss_status_running" };
  }

  function renderSmartSelect() {
    const d = ssStatusData;
    if (!d) return;
    const st = ssState();
    const pool = ssPool();
    const candidates = Array.isArray(pool.candidates) ? pool.candidates : [];
    const excluded = Array.isArray(pool.excluded) ? pool.excluded : [];
    // Delay source: merged controller-state + preview-probe measurements (newest ts wins per tag).
    const delays = (d.merged_node_delays && typeof d.merged_node_delays === "object")
      ? d.merged_node_delays
      : ((st.node_delays && typeof st.node_delays === "object") ? st.node_delays : {});
    const prog = (d && d.probe_progress) || {};
    const strategy = String(d.strategy || "latency_failover") === "failover_sticky" ? "failover_sticky" : "latency_failover";
    const eng = String(d.engine || "sing-box");
    const isMr = eng === "mirage-rs";

    // -- status pill + badges --
    const pill = ssStatusPillState(d);
    if ($("ssStatusPill")) $("ssStatusPill").className = "sr-status-pill " + pill.cls;
    if ($("ssStatusText")) $("ssStatusText").textContent = t(pill.key);
    if ($("ssStrategyBadge")) $("ssStrategyBadge").textContent = strategy === "failover_sticky" ? t("ss_strat_sticky") : t("ss_strat_latency");
    if ($("ssEngineBadge")) $("ssEngineBadge").textContent = eng;
    if ($("ssEngineHint")) $("ssEngineHint").textContent = isMr ? t("ss_probe_hint_mr") : t("ss_probe_hint_sb");

    // -- Probe Now button: dual-mode label + live counter while a round is active --
    const probeBtn = $("btnSsProbeNow");
    if (probeBtn) {
      if (prog.active) {
        probeBtn.disabled = true;
        probeBtn.textContent = `${t("ss_btn_probing")} ${prog.done || 0}/${prog.total || 0}`;
      } else {
        probeBtn.disabled = false;
        probeBtn.textContent = ssIsPreviewMode(d) ? t("ss_btn_probe_preview") : t("ss_btn_probe");
      }
    }

    // -- probe progress bar (preview dry-run / offline preview / live inspection) --
    const progWrap = $("ssProbeProgressWrap");
    if (progWrap) {
      if (prog.active) {
        const pTotal = Number(prog.total) || 0;
        const pDone = Number(prog.done) || 0;
        const pct = pTotal > 0 ? Math.min(100, Math.round(pDone * 100 / pTotal)) : 0;
        const modeLabel = prog.mode === "preview"
          ? (!prog.proxy_running ? t("ss_probe_mode_offline") : t("ss_probe_mode_preview"))
          : t("ss_probe_mode_live");
        progWrap.classList.remove("hidden");
        if ($("ssProbeProgressText")) $("ssProbeProgressText").textContent = `${modeLabel} · ${pDone}/${pTotal}`;
        if ($("ssProbeProgressPct")) $("ssProbeProgressPct").textContent = `${pct}%`;
        if ($("ssProbeProgressFill")) $("ssProbeProgressFill").style.width = `${pct}%`;
      } else {
        progWrap.classList.add("hidden");
      }
    }

    // -- KPI tiles --
    if ($("ssKpiBaseline")) $("ssKpiBaseline").textContent = String(pool.baseline || st.baseline_node || "-");
    if ($("ssKpiManagedTag")) $("ssKpiManagedTag").textContent = d.managed_entry === "simple_routing" ? t("ss_managed_simple") : t("ss_managed_global");
    if ($("ssKpiActive")) $("ssKpiActive").textContent = String(st.current_node || "-");
    const metricParts = [];
    const delayMs = Number(st.current_delay_ms);
    if (Number.isFinite(delayMs) && delayMs > 0) metricParts.push(Math.round(delayMs) + " ms");
    const bwKbps = Number(st.bw_kbps);
    if (Number.isFinite(bwKbps) && bwKbps > 0) metricParts.push(Math.round(bwKbps) + " KB/s");
    if ($("ssKpiMetrics")) $("ssKpiMetrics").textContent = metricParts.length ? metricParts.join(" · ") : "-";
    if ($("ssKpiPoolCount")) $("ssKpiPoolCount").textContent = String(candidates.length);

    // -- candidate pool drawer (chips: fastest-first ordering, best/timeout states) --
    const chipsEl = $("ssPoolChips");
    if (chipsEl) {
      const activeTag = String(st.current_node || "");
      // Batch 3 (#5): failure-backoff cooldowns from the controller snapshot.
      const backoffMap = (st.node_backoff && typeof st.node_backoff === "object") ? st.node_backoff : {};
      const chipRows = candidates.map((tg, idx) => {
        const rec = (delays[tg] && typeof delays[tg] === "object") ? delays[tg] : {};
        const rawMs = Number(rec.delay_ms);
        const ms = Number.isFinite(rawMs) && rawMs > 0 ? rawMs : 0;
        return { tg, idx, rec, ms };
      });
      // Reachable entries first (ascending delay), then unprobed/timeout in original order.
      chipRows.sort((a, b) => {
        const ra = a.ms > 0 ? 1 : 0;
        const rb = b.ms > 0 ? 1 : 0;
        if (ra !== rb) return rb - ra;
        if (ra && rb) return a.ms - b.ms;
        return a.idx - b.idx;
      });
      const bestRow = chipRows.find((c) => c.ms > 0) || null;
      chipsEl.innerHTML = candidates.length ? chipRows.map(({ tg, rec, ms }) => {
        const timedOut = Boolean(rec.ts) && !(ms > 0);
        const cls = ["ss-pool-chip"];
        if (tg === activeTag) cls.push("is-active");
        if (bestRow && tg === bestRow.tg) cls.push("is-best");
        if (timedOut) cls.push("is-timeout");
        const boRec = backoffMap[tg];
        const boSec = boRec ? Number(boRec.remaining_sec) : 0;
        if (boRec && boSec > 0) cls.push("is-backoff");
        const backoffBadge = (boRec && boSec > 0)
          ? `<b class="ss-pool-backoff">${escHtml(t("ss_backoff_chip") + " " + ssFmtBackoffSec(boSec))}</b>`
          : "";
        const delay = ms > 0 ? `<b class="ss-pool-delay">${escHtml(Math.round(ms) + " ms")}</b>` : "";
        const timeout = timedOut ? `<b class="ss-pool-delay-timeout">${escHtml(t("ss_probe_timeout"))}</b>` : "";
        const method = rec.method ? `<span class="ss-pool-method">${escHtml(String(rec.method))}</span>` : "";
        return `<span class="${cls.join(" ")}">${escHtml(String(tg))}${backoffBadge}${delay}${timeout}${method}</span>`;
      }).join("") : `<span class="muted">${escHtml(t("ss_pool_empty"))}</span>`;
    }
    const exEl = $("ssPoolExcluded");
    if (exEl) {
      if (!excluded.length) {
        exEl.textContent = "";
      } else {
        const counts = { info: 0, multiplier: 0, scope: 0 };
        excluded.forEach((e) => { const r = String((e && e.reason) || ""); if (Object.prototype.hasOwnProperty.call(counts, r)) counts[r] += 1; });
        const parts = [];
        if (counts.info) parts.push(L(`资讯 ${counts.info}`, `info ${counts.info}`));
        if (counts.multiplier) parts.push(L(`高倍率 ${counts.multiplier}`, `multiplier ${counts.multiplier}`));
        if (counts.scope) parts.push(L(`范围外 ${counts.scope}`, `out-of-scope ${counts.scope}`));
        exEl.textContent = L(`已排除 ${excluded.length} 个候选：`, `Excluded ${excluded.length} candidate(s): `) + parts.join(L("、", ", "));
      }
    }

    // -- latest decision log preview strip (newest of decision log vs probe summary) --
    const logs = Array.isArray(st.logs) ? st.logs : [];
    const lastLog = logs.length ? logs[logs.length - 1] : null;
    if ($("ssLastLogLine")) {
      const probe = (d && d.probe) || {};
      let line = "";
      if (probe.summary && (!lastLog || Number(probe.finished_at || 0) >= Number(lastLog.ts || 0))) {
        line = `[${probe.mode || "preview"}] ${probe.summary}`;
      } else if (lastLog) {
        line = `[${lastLog.iso || ""}] ${lastLog.event || ""}: ${lastLog.message || ""}`;
      }
      $("ssLastLogLine").textContent = line;
    }

    // -- baseline select + custom node checkboxes (rebuild on tag-set or delay-signature change) --
    const tags = ssAllPoolTags();
    const optKey = tags.join("\u0001");
    const baseSel = $("ssBaselineNode");
    if (baseSel) {
      // Rebuild when the tag set OR the measured-delay signature changes, so option
      // labels stay fresh ("tg (123 ms)" / "tg (Timeout)") while values stay exact tags.
      const delayKey = tags.map((tg) => {
        const rec = (delays[tg] && typeof delays[tg] === "object") ? delays[tg] : {};
        const rawMs = Number(rec.delay_ms);
        const sig = Number.isFinite(rawMs) && rawMs > 0 ? `+${Math.round(rawMs)}` : (rec.ts ? "-t" : "-u");
        return `${tg}:${sig}`;
      }).join("\u0001");
      if (optKey !== ssBaselineOptKey || delayKey !== ssBaselineDelayKey) {
        ssBaselineOptKey = optKey;
        ssBaselineDelayKey = delayKey;
        const prev = baseSel.value;
        baseSel.innerHTML = `<option value="" data-i18n="ss_baseline_auto">${escHtml(t("ss_baseline_auto"))}</option>` +
          tags.map((tg) => {
            const rec = (delays[tg] && typeof delays[tg] === "object") ? delays[tg] : {};
            const rawMs = Number(rec.delay_ms);
            let label = escHtml(tg);
            if (Number.isFinite(rawMs) && rawMs > 0) label += ` (${Math.round(rawMs)} ms)`;
            else if (rec.ts) label += ` (${escHtml(t("ss_probe_timeout"))})`;
            return `<option value="${escHtml(tg)}">${label}</option>`;
          }).join("");
        baseSel.value = ssSelectHasValue(baseSel, prev) ? prev : "";
      }
    }
    const customList = $("ssCustomNodesList");
    if (customList && optKey !== ssCustomOptKey) {
      ssCustomOptKey = optKey;
      const cfg0 = (d.smart_select && typeof d.smart_select === "object") ? d.smart_select : {};
      const srcSet = (ssFormDirty && ssDraft && Array.isArray(ssDraft.custom_nodes))
        ? new Set(ssDraft.custom_nodes.map(String))
        : new Set((Array.isArray(cfg0.custom_nodes) ? cfg0.custom_nodes : []).map(String));
      customList.innerHTML = tags.length ? tags.map((tg) => `
        <label class="check-row">
          <input type="checkbox" data-tag="${escHtml(tg)}"${srcSet.has(tg) ? " checked" : ""}>
          <span class="mono">${escHtml(tg)}</span>
        </label>`).join("") : `<div class="muted">${escHtml(t("ss_pool_empty"))}</div>`;
    }

    // -- form hydration (skipped while the user has unsaved edits) --
    if (!ssFormDirty) {
      const cfg = (d.smart_select && typeof d.smart_select === "object") ? d.smart_select : {};
      const num = (v, dflt) => { const n = Number(v); return Number.isFinite(n) ? String(Math.round(n)) : String(dflt); };
      if ($("ssEnabled")) $("ssEnabled").checked = !!cfg.enabled;
      if ($("ssTakeoverDefault")) $("ssTakeoverDefault").checked = cfg.takeover_default !== false;
      if ($("ssStrategy")) $("ssStrategy").value = strategy;
      if (baseSel) {
        const want = String(cfg.baseline_node || "");
        baseSel.value = ssSelectHasValue(baseSel, want) ? want : "";
      }
      if ($("ssPoolScope")) $("ssPoolScope").value = cfg.pool_scope === "custom" ? "custom" : "all";
      if ($("ssFilterInfo")) $("ssFilterInfo").checked = cfg.filter_info_nodes !== false;
      if ($("ssExcludeMult")) $("ssExcludeMult").checked = cfg.exclude_high_multiplier !== false;
      if ($("ssHealthInterval")) $("ssHealthInterval").value = num(cfg.health_interval_sec, 30);
      if ($("ssFailThreshold")) $("ssFailThreshold").value = num(cfg.fail_threshold, 2);
      if ($("ssComfortMs")) $("ssComfortMs").value = num(cfg.comfort_ms, 130);
      if ($("ssHighBwKbps")) $("ssHighBwKbps").value = num(cfg.high_bw_kbps, 512);
      if ($("ssOptimizeInterval")) $("ssOptimizeInterval").value = num(cfg.optimize_interval_sec, 600);
      if ($("ssImprovePct")) $("ssImprovePct").value = num(cfg.improve_percent, 35);
      if ($("ssImproveMs")) $("ssImproveMs").value = num(cfg.improve_ms, 60);
      if ($("ssConsecutiveWins")) $("ssConsecutiveWins").value = num(cfg.consecutive_wins, 2);
      if ($("ssFailbackRounds")) $("ssFailbackRounds").value = num(cfg.failback_stable_rounds, 3);
      if ($("ssProbeUrl")) $("ssProbeUrl").value = String(cfg.probe_url || "https://www.gstatic.com/generate_204");
      // Batch 3 (#5): backoff / stall-trigger / close-on-switch toggles.
      if ($("ssBackoffEnabled")) $("ssBackoffEnabled").checked = cfg.backoff_enabled !== false;
      if ($("ssStallTriggerEnabled")) $("ssStallTriggerEnabled").checked = !!cfg.stall_trigger_enabled;
      if ($("ssCloseConnsOnSwitch")) $("ssCloseConnsOnSwitch").checked = !!cfg.close_conns_on_switch;
      if (customList) {
        const cfgSet = new Set((Array.isArray(cfg.custom_nodes) ? cfg.custom_nodes : []).map(String));
        customList.querySelectorAll("input[type=checkbox][data-tag]").forEach((cb) => {
          cb.checked = cfgSet.has(String(cb.dataset.tag || ""));
        });
      }
    }
    syncSsVisibility();
    renderSsDirtyState();
  }

  function syncSsVisibility() {
    const strat = ($("ssStrategy") && $("ssStrategy").value) || "latency_failover";
    if ($("ssFailbackRoundsWrap")) $("ssFailbackRoundsWrap").classList.toggle("hidden", strat !== "failover_sticky");
    const scope = ($("ssPoolScope") && $("ssPoolScope").value) || "all";
    if ($("ssCustomNodesWrap")) $("ssCustomNodesWrap").classList.toggle("hidden", scope !== "custom");
  }

  function renderSsDirtyState() {
    const hint = $("ssUnsavedPill");
    if (!hint) return;
    hint.classList.toggle("hidden", !ssFormDirty);
    if (ssFormDirty) hint.textContent = t("ss_unsaved");
  }

  function collectSmartSelectForm() {
    const cfg = (ssStatusData && ssStatusData.smart_select && typeof ssStatusData.smart_select === "object") ? ssStatusData.smart_select : {};
    const custom = [];
    const list = $("ssCustomNodesList");
    if (list) {
      list.querySelectorAll('input[type="checkbox"][data-tag]:checked').forEach((cb) => {
        const tg = String(cb.dataset.tag || "").trim();
        if (tg && !custom.includes(tg)) custom.push(tg);
      });
    }
    return {
      enabled: !!($("ssEnabled") && $("ssEnabled").checked),
      strategy: ($("ssStrategy") && $("ssStrategy").value) === "failover_sticky" ? "failover_sticky" : "latency_failover",
      baseline_node: (($("ssBaselineNode") && $("ssBaselineNode").value) || "").trim(),
      takeover_default: !!($("ssTakeoverDefault") && $("ssTakeoverDefault").checked),
      pool_scope: ($("ssPoolScope") && $("ssPoolScope").value) === "custom" ? "custom" : "all",
      custom_nodes: custom,
      filter_info_nodes: !!($("ssFilterInfo") && $("ssFilterInfo").checked),
      exclude_high_multiplier: !!($("ssExcludeMult") && $("ssExcludeMult").checked),
      health_interval_sec: ssIntVal($("ssHealthInterval"), Number(cfg.health_interval_sec) || 30, 10, 300),
      fail_threshold: ssIntVal($("ssFailThreshold"), Number(cfg.fail_threshold) || 2, 1, 5),
      comfort_ms: ssIntVal($("ssComfortMs"), Number(cfg.comfort_ms) || 130, 20, 2000),
      high_bw_kbps: ssIntVal($("ssHighBwKbps"), Number(cfg.high_bw_kbps) || 512, 0, 1048576),
      optimize_interval_sec: ssIntVal($("ssOptimizeInterval"), Number(cfg.optimize_interval_sec) || 600, 60, 86400),
      improve_percent: ssIntVal($("ssImprovePct"), Number(cfg.improve_percent) || 35, 5, 90),
      improve_ms: ssIntVal($("ssImproveMs"), Number(cfg.improve_ms) || 60, 10, 2000),
      consecutive_wins: ssIntVal($("ssConsecutiveWins"), Number(cfg.consecutive_wins) || 2, 1, 10),
      failback_stable_rounds: ssIntVal($("ssFailbackRounds"), Number(cfg.failback_stable_rounds) || 3, 1, 20),
      probe_url: (($("ssProbeUrl") && $("ssProbeUrl").value) || "").trim(),
      backoff_enabled: !!($("ssBackoffEnabled") && $("ssBackoffEnabled").checked),
      stall_trigger_enabled: !!($("ssStallTriggerEnabled") && $("ssStallTriggerEnabled").checked),
      close_conns_on_switch: !!($("ssCloseConnsOnSwitch") && $("ssCloseConnsOnSwitch").checked),
    };
  }

  async function saveSmartSelect() {
    hideAlert("ssAlert");
    const btn = $("btnSsSaveApply");
    if (btn) btn.disabled = true;
    const eng = currentGwEngine();
    const payload = {
      engine: eng,
      activate: true,
      revision: gwProfileRevision,
      smart_select: collectSmartSelectForm(),
    };
    try {
      const r = await api("/api/proxy/smart-select/apply", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const fresh = (r && r.profile) ? ensureGwProfile(r.profile) : null;
      if (fresh) {
        fresh.engine = eng;
        if (gwProfileDirty && gwProfile) {
          // keep unsaved main-gateway-form edits; merge in the newly applied block
          gwProfile.smart_select = fresh.smart_select;
        } else {
          gwProfile = fresh;
        }
      }
      if (r && r.revision) gwProfileRevision = r.revision;
      if (r && r.smart_select_status) ssStatusData = r.smart_select_status;
      syncActiveProfileCache();
      ssFormDirty = false;
      ssDraft = null;
      renderSmartSelect();
      const msg = L("智能优选配置已保存并热生效。", "Smart Select configuration saved & applied.");
      showAlert("ssAlert", "ok", msg);
      showToast("ok", msg);
    } catch (e) {
      if (e && e.status === 409) {
        showAlert("ssAlert", "warn", L(
          "配置修订版本冲突（配置已在外部更新，例如订阅刷新）。已重新加载最新配置，请确认后再次点击保存。",
          "Profile revision conflict (config was updated externally, e.g. a subscription refresh). Latest config reloaded; review and save again."
        ));
        try { await loadGateway(true); } catch (_) {}
        renderSmartSelect();
      } else {
        showAlert("ssAlert", "err", (e && e.message) || String(e));
      }
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function triggerSmartSelectProbe() {
    const btn = $("btnSsProbeNow");
    if (btn) btn.disabled = true;
    try {
      const isPreview = ssIsPreviewMode(ssStatusData);
      const r = await api("/api/proxy/smart-select/probe-now", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          engine: currentGwEngine(),
          mode: isPreview ? "preview" : "live",
          draft: isPreview ? collectSmartSelectForm() : null,
        }),
      });
      if (r && r.probed === false && r.reason === "no_candidates") {
        showToast("warn", t("ss_probe_preview_empty"));
        return;
      }
      // Auto-expand the candidate pool drawer so live progress stays visible.
      ssPoolOpen = true;
      const dr = $("ssPoolDrawer");
      if (dr) dr.classList.remove("hidden");
      if ($("btnSsTogglePool")) $("btnSsTogglePool").textContent = t("ss_btn_collapse_pool");
      // Keep the fast poller alive across the daemon SIGUSR1 wakeup gap, then toast on completion.
      ssProbeWaitUntilTs = Date.now() + 8000;
      ssProbeSeenActive = !!(r && r.status && r.status.probe_progress && r.status.probe_progress.active);
      if (r && r.status) {
        ssStatusData = r.status;
        renderSmartSelect();
      }
      startSmartSelectProbePoller();
      showToast("ok", isPreview ? t("ss_probe_started_preview") : t("ss_probe_started_live"));
    } catch (e) {
      showToast("err", (e && e.message) || String(e));
    } finally {
      // Re-enable unless a probe round is (or just became) active — renderSmartSelect owns the state then.
      if (btn && !(ssStatusData && ssStatusData.probe_progress && ssStatusData.probe_progress.active)) btn.disabled = false;
    }
  }

  function openSmartSelectLogsModal() {
    openModal("modalSsLogs");
    renderSmartSelectLogsModal();
  }

  function renderSmartSelectLogsModal() {
    const body = $("ssLogsBody");
    if (!body) return;
    const logs = Array.isArray(ssState().logs) ? ssState().logs : [];
    if (!logs.length) {
      body.innerHTML = `<div class="muted" style="padding:6px 2px;">${escHtml(t("ss_logs_empty"))}</div>`;
      return;
    }
    // newest first, bounded render
    const rows = logs.slice(-150).reverse();
    body.innerHTML = rows.map((e) => {
      const ev = String((e && e.event) || "info");
      let cls = "is-info";
      if (/fail|error/i.test(ev)) cls = "is-err";
      else if (/warn/i.test(ev)) cls = "is-warn";
      else if (/switch|failback|optimize/i.test(ev)) cls = "is-ok";
      return `<div class="ss-log-row">` +
        `<span class="ss-log-time mono">${escHtml(String((e && e.iso) || ""))}</span>` +
        `<span class="ss-log-lvl ${cls}">${escHtml(ev)}</span>` +
        `<span class="ss-log-msg">${escHtml(String((e && e.message) || ""))}</span>` +
        `</div>`;
    }).join("");
  }

  const SS_FORM_IDS = ["ssEnabled", "ssTakeoverDefault", "ssStrategy", "ssBaselineNode", "ssPoolScope", "ssFilterInfo", "ssExcludeMult", "ssHealthInterval", "ssFailThreshold", "ssComfortMs", "ssHighBwKbps", "ssOptimizeInterval", "ssImprovePct", "ssImproveMs", "ssConsecutiveWins", "ssFailbackRounds", "ssProbeUrl", "ssBackoffEnabled", "ssStallTriggerEnabled", "ssCloseConnsOnSwitch"];
  function onSsFormEdit() {
    ssFormDirty = true;
    ssDraft = collectSmartSelectForm();
    renderSsDirtyState();
  }
  SS_FORM_IDS.forEach((id) => {
    const el = $(id);
    if (!el) return;
    el.addEventListener("change", () => {
      if (id === "ssStrategy" || id === "ssPoolScope") syncSsVisibility();
      onSsFormEdit();
    });
    if (el.tagName === "INPUT" && (el.type === "number" || el.type === "text")) {
      el.addEventListener("input", onSsFormEdit);
    }
  });
  if ($("ssCustomNodesList")) {
    $("ssCustomNodesList").addEventListener("change", (ev) => {
      if (ev && ev.target && ev.target.matches('input[type="checkbox"][data-tag]')) onSsFormEdit();
    });
  }
  if ($("btnSsSaveApply")) $("btnSsSaveApply").addEventListener("click", saveSmartSelect);
  if ($("btnSsProbeNow")) $("btnSsProbeNow").addEventListener("click", triggerSmartSelectProbe);
  if ($("btnSsLogs")) $("btnSsLogs").addEventListener("click", openSmartSelectLogsModal);
  if ($("btnSsLogsRefresh")) $("btnSsLogsRefresh").addEventListener("click", () => { loadSmartSelectStatus(true); });
  if ($("btnSsTogglePool")) {
    $("btnSsTogglePool").addEventListener("click", () => {
      ssPoolOpen = !ssPoolOpen;
      const dr = $("ssPoolDrawer");
      if (dr) dr.classList.toggle("hidden", !ssPoolOpen);
      const btn = $("btnSsTogglePool");
      if (btn) btn.textContent = ssPoolOpen ? t("ss_btn_collapse_pool") : t("ss_btn_expand_pool");
    });
  }

  (function populateBirdSchedSelectors() {
    if ($("birdSchedDom") && !$("birdSchedDom").options.length) {
      for (let d = 1; d <= 28; d++) {
        const opt = document.createElement("option");
        opt.value = String(d);
        opt.textContent = String(d).padStart(2, "0");
        $("birdSchedDom").appendChild(opt);
      }
    }
    if ($("birdSchedHour") && !$("birdSchedHour").options.length) {
      for (let h = 0; h < 24; h++) {
        const opt = document.createElement("option");
        opt.value = String(h);
        opt.textContent = String(h).padStart(2, "0");
        if (h === 4) opt.selected = true;
        $("birdSchedHour").appendChild(opt);
      }
    }
    if ($("birdSchedMinute") && !$("birdSchedMinute").options.length) {
      for (let m = 0; m < 60; m += 5) {
        const opt = document.createElement("option");
        opt.value = String(m);
        opt.textContent = String(m).padStart(2, "0");
        $("birdSchedMinute").appendChild(opt);
      }
    }
  })();

  function composeBirdOnCalendar() {
    const preset = ($("birdSchedPreset") && $("birdSchedPreset").value) || "weekly";
    const dow = ($("birdSchedDow") && $("birdSchedDow").value) || "Mon";
    const dom = String(Math.max(1, Math.min(28, Number(($("birdSchedDom") && $("birdSchedDom").value) || 1)))).padStart(2, "0");
    const hh = String(Math.max(0, Math.min(23, Number(($("birdSchedHour") && $("birdSchedHour").value) || 4)))).padStart(2, "0");
    const mm = String(Math.max(0, Math.min(59, Number(($("birdSchedMinute") && $("birdSchedMinute").value) || 0)))).padStart(2, "0");
    if (preset === "daily") return `*-*-* ${hh}:${mm}:00`;
    if (preset === "every3d") return `*-*-01,04,07,10,13,16,19,22,25,28 ${hh}:${mm}:00`;
    if (preset === "monthly") return `*-*-${dom} ${hh}:${mm}:00`;
    return `${dow} *-*-* ${hh}:${mm}:00`;
  }

  function syncBirdSchedPresetUi() {
    const preset = ($("birdSchedPreset") && $("birdSchedPreset").value) || "weekly";
    if ($("birdSchedDowWrap")) $("birdSchedDowWrap").classList.toggle("hidden", preset !== "weekly");
    if ($("birdSchedDomWrap")) $("birdSchedDomWrap").classList.toggle("hidden", preset !== "monthly");
    if ($("birdSchedCalPreview")) $("birdSchedCalPreview").textContent = composeBirdOnCalendar();
  }

  function renderBirdRouteConfig(b, forceHydrate) {
    const cfg = (b && b.route_config) || {};
    const ss = (b && b.schedule_status) || {};
    const nh = cfg.next_hop || (b && (b.current_next_hop || b.default_next_hop)) || "";
    if ($("birdGenNextHop") && nh) $("birdGenNextHop").placeholder = nh;

    if (!birdFormHydrated || forceHydrate) {
      birdFormHydrated = true;
      if ($("birdGenSource") && cfg.source) $("birdGenSource").value = cfg.source;
      if ($("birdGenCustomUrl")) $("birdGenCustomUrl").value = cfg.custom_url || "";
      if ($("birdGenCustomWrap")) $("birdGenCustomWrap").classList.toggle("hidden", ($("birdGenSource") && $("birdGenSource").value) !== "custom");
      if ($("birdGenNextHop")) $("birdGenNextHop").value = nh;
      if ($("birdGenMirror")) $("birdGenMirror").value = cfg.mirror || "";
      if ($("birdGenExclude")) $("birdGenExclude").value = cfg.extra_exclude || "";
      if ($("birdGenIncFakeip")) $("birdGenIncFakeip").checked = cfg.include_fakeip !== false;
      if ($("birdSchedEnabled")) $("birdSchedEnabled").checked = !!cfg.schedule_enabled;
      const preset = ["weekly", "daily", "every3d", "monthly"].includes(cfg.schedule_preset) ? cfg.schedule_preset : "weekly";
      if ($("birdSchedPreset")) $("birdSchedPreset").value = preset;
      if ($("birdSchedDow") && cfg.schedule_dow) $("birdSchedDow").value = cfg.schedule_dow;
      if ($("birdSchedDom") && cfg.schedule_dom != null) $("birdSchedDom").value = String(cfg.schedule_dom);
      if ($("birdSchedHour") && cfg.schedule_hour != null) $("birdSchedHour").value = String(cfg.schedule_hour);
      if ($("birdSchedMinute") && cfg.schedule_minute != null) {
        const mv = String(cfg.schedule_minute);
        if (!Array.from($("birdSchedMinute").options).some((o) => o.value === mv)) {
          const opt = document.createElement("option");
          opt.value = mv;
          opt.textContent = mv.padStart(2, "0");
          $("birdSchedMinute").appendChild(opt);
        }
        $("birdSchedMinute").value = mv;
      }
      if ($("birdSchedSyncUsb")) $("birdSchedSyncUsb").checked = !!cfg.sync_tier2_after;
      syncBirdSchedPresetUi();
    } else if ($("birdGenNextHop") && !$("birdGenNextHop").value.trim() && nh) {
      $("birdGenNextHop").value = nh;
    }

    if ($("birdSchedBadge")) {
      const on = !!ss.active;
      $("birdSchedBadge").textContent = on ? L("运行中", "active") : L("未启用", "disabled");
      $("birdSchedBadge").className = "badge " + (on ? "ok" : "warn");
    }
    if ($("birdSchedMeta")) {
      const parts = [];
      if (ss.active && ss.next_trigger) parts.push(L("下次: ", "Next: ") + ss.next_trigger);
      if (ss.last_run) {
        const lr = ss.last_run;
        parts.push(
          lr.ok
            ? L("上次: ", "Last: ") + (lr.ran_at || "-") + " (" + (lr.prefix_count || 0) + " · " + (lr.trigger || "manual") + ")"
            : L("上次失败: ", "Last err: ") + (lr.error || "failed")
        );
      }
      $("birdSchedMeta").textContent = parts.join(" · ");
    }
  }

  if ($("birdGenSource")) {
    $("birdGenSource").addEventListener("change", () => {
      if ($("birdGenCustomWrap")) $("birdGenCustomWrap").classList.toggle("hidden", $("birdGenSource").value !== "custom");
    });
  }
  ["birdSchedPreset", "birdSchedDow", "birdSchedDom", "birdSchedHour", "birdSchedMinute"].forEach((id) => {
    if ($(id)) $(id).addEventListener("change", syncBirdSchedPresetUi);
  });
  if ($("btnSaveBirdSched")) {
    $("btnSaveBirdSched").addEventListener("click", async () => {
      hideAlert("gwBirdMsg");
      const btn = $("btnSaveBirdSched"); btn.disabled = true;
      try {
        const preset = ($("birdSchedPreset") && $("birdSchedPreset").value) || "weekly";
        const r = await api("/api/bird/schedule", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            source: ($("birdGenSource") && $("birdGenSource").value) || "china-operator-ip",
            custom_url: ($("birdGenCustomUrl") && $("birdGenCustomUrl").value || "").trim(),
            next_hop: ($("birdGenNextHop") && $("birdGenNextHop").value || "").trim(),
            mirror: ($("birdGenMirror") && $("birdGenMirror").value || "").trim(),
            include_fakeip: !!($("birdGenIncFakeip") && $("birdGenIncFakeip").checked),
            extra_exclude: ($("birdGenExclude") && $("birdGenExclude").value || "").trim(),
            schedule_enabled: !!($("birdSchedEnabled") && $("birdSchedEnabled").checked),
            schedule_preset: preset,
            schedule_dow: ($("birdSchedDow") && $("birdSchedDow").value) || "Mon",
            schedule_dom: Number(($("birdSchedDom") && $("birdSchedDom").value) || 1),
            schedule_hour: Number(($("birdSchedHour") && $("birdSchedHour").value) || 4),
            schedule_minute: Number(($("birdSchedMinute") && $("birdSchedMinute").value) || 0),
            on_calendar: composeBirdOnCalendar(),
            sync_tier2_after: !!($("birdSchedSyncUsb") && $("birdSchedSyncUsb").checked),
          }),
        });
        lastBirdOverview = Object.assign({}, lastBirdOverview || {}, r);
        renderBirdRouteConfig(r, true);
        showAlert("gwBirdMsg", "ok", r.message);
        refreshOverview();
      } catch (e) { showAlert("gwBirdMsg", "err", e.message); }
      finally { btn.disabled = false; }
    });
  }
  if ($("btnGenBirdRoutes")) {
    $("btnGenBirdRoutes").addEventListener("click", async () => {
      hideAlert("gwBirdMsg");
      const btn = $("btnGenBirdRoutes"); btn.disabled = true;
      const orig = btn.textContent;
      btn.textContent = L("拉取反算中...", "Computing...");
      try {
        const r = await api("/api/bird/generate", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            source: ($("birdGenSource") && $("birdGenSource").value) || "china-operator-ip",
            custom_url: ($("birdGenCustomUrl") && $("birdGenCustomUrl").value || "").trim(),
            next_hop: ($("birdGenNextHop") && $("birdGenNextHop").value || "").trim(),
            mirror: ($("birdGenMirror") && $("birdGenMirror").value || "").trim(),
            include_fakeip: !!($("birdGenIncFakeip") && $("birdGenIncFakeip").checked),
            extra_exclude: ($("birdGenExclude") && $("birdGenExclude").value || "").trim(),
          }),
        });
        showAlert("gwBirdMsg", "ok", r.message);
        loadGateway(true);
      } catch (e) { showAlert("gwBirdMsg", "err", e.message); }
      finally { btn.disabled = false; btn.textContent = orig; }
    });
  }

  $("btnUploadBirdRoutes").addEventListener("click", async () => {
    hideAlert("gwBirdMsg");
    const inp = $("birdRoutesFile");
    if (!inp.files || !inp.files.length) return showAlert("gwBirdMsg", "err", "Select nchnroutes.conf first.");
    try {
      const txt = await inp.files[0].text();
      const r = await api("/api/bird/nchnroutes", {
        method: "PUT", headers: { "Content-Type": "text/plain; charset=utf-8" }, body: txt
      });
      showAlert("gwBirdMsg", "ok", r.message); loadGateway(true);
    } catch (e) { showAlert("gwBirdMsg", "err", e.message); }
  });
  $("btnSyncCacheNow").addEventListener("click", async () => {
    hideAlert("gwBirdMsg");
    try {
      const r = await api("/api/cache/sync", {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ force: false })
      });
      showAlert("gwBirdMsg", "ok", r.message || "Tier 2 cache sync completed.");
    } catch (e) { showAlert("gwBirdMsg", "err", e.message); }
  });

  // ==================== 4. VIRTUAL MACHINES, LIVE LOAD, MODAL NIC & PCIe PICKER ====================
  let vmNicDraft = [
    { type: "bridge", target: "br-lan", model: "virtio", mode: "passthrough", mac: "" }
  ];
  let vmNicDraftTouched = false;

  function startVmStatsPoller() {
    prevVmStatsSample = null;
    Pollers.start("vmStats", {
      fn: pollVmStats,
      intervalMs: 3000,
      initialDelayMs: 1000,
      immediate: true,
      isActive: () => activeTab === "vms" && activeSub.vms === "vm-list",
      onResume: () => { prevVmStatsSample = null; },
    });
  }

  function applyVmLoadDom(vmName, totalMemMb) {
    const ld = liveVmLoadMap[vmName];
    if (!ld) return;
    const cpuTxt = document.getElementById("vm-cpu-" + vmName);
    const cpuBar = document.getElementById("vm-cpu-bar-" + vmName);
    const memTxt = document.getElementById("vm-mem-" + vmName);
    const memBar = document.getElementById("vm-mem-bar-" + vmName);
    const netTxt = document.getElementById("vm-net-" + vmName);
    if (cpuTxt) cpuTxt.textContent = ld.cpuPct !== null && ld.cpuPct !== undefined ? `${ld.cpuPct.toFixed(1)}%` : "--";
    if (cpuBar) {
      const cp = Math.max(0, Math.min(100, Number(ld.cpuPct) || 0));
      cpuBar.style.width = `${cp}%`;
      cpuBar.className = "vm-mini-fill" + (cp >= 85 ? " err" : (cp >= 65 ? " warn" : ""));
    }
    const maxMb = Number(totalMemMb) || Number(ld.memCurMb) || 0;
    const rssMb = Number(ld.memRssMb) || 0;
    const mp = maxMb > 0 ? Math.max(0, Math.min(100, (rssMb / maxMb) * 100)) : 0;
    if (memTxt) memTxt.textContent = maxMb > 0 ? `${Math.round(rssMb)} / ${Math.round(maxMb)} MiB` : `${Math.round(rssMb)} MiB`;
    if (memBar) {
      memBar.style.width = `${mp.toFixed(1)}%`;
      memBar.className = "vm-mini-fill" + (mp >= 88 ? " err" : (mp >= 72 ? " warn" : ""));
    }
    if (netTxt && ld.rxMbps !== undefined && ld.txMbps !== undefined) {
      netTxt.textContent = `↓ ${fmtRateMbps(ld.rxMbps)} / ↑ ${fmtRateMbps(ld.txMbps)}`;
    }
  }

  async function pollVmStats() {
    try {
      const sample = await api("/api/vms/stats");
      const nowStats = sample.stats || {};
      const dt = prevVmStatsSample ? Math.max(0.2, sample.ts - prevVmStatsSample.ts) : 0;
      const vmMemMap = {};
      (vmState.vms || []).forEach((v) => { vmMemMap[v.name] = v.memory_mb || 0; });
      Object.keys(nowStats).forEach((name) => {
        const cur = nowStats[name];
        const prev = prevVmStatsSample && prevVmStatsSample.stats ? prevVmStatsSample.stats[name] : null;
        let cpuPct = (liveVmLoadMap[name] && liveVmLoadMap[name].cpuPct !== undefined) ? liveVmLoadMap[name].cpuPct : null;
        let rxMbps = (liveVmLoadMap[name] && liveVmLoadMap[name].rxMbps !== undefined) ? liveVmLoadMap[name].rxMbps : 0;
        let txMbps = (liveVmLoadMap[name] && liveVmLoadMap[name].txMbps !== undefined) ? liveVmLoadMap[name].txMbps : 0;
        if (prev && dt > 0) {
          if (cur.cpu_time_ns >= prev.cpu_time_ns) {
            const vcpus = Math.max(1, Number(cur.vcpu_count) || 1);
            const rawPct = ((cur.cpu_time_ns - prev.cpu_time_ns) / (dt * 1e9 * vcpus)) * 100.0;
            cpuPct = Math.max(0, Math.min(100, rawPct));
          }
          if (cur.net_rx_bytes >= prev.net_rx_bytes) {
            rxMbps = ((cur.net_rx_bytes - prev.net_rx_bytes) * 8) / dt / 1e6;
          }
          if (cur.net_tx_bytes >= prev.net_tx_bytes) {
            txMbps = ((cur.net_tx_bytes - prev.net_tx_bytes) * 8) / dt / 1e6;
          }
        }
        liveVmLoadMap[name] = {
          cpuPct,
          memRssMb: cur.mem_rss_mb || 0,
          memCurMb: cur.mem_cur_mb || 0,
          rxMbps,
          txMbps,
        };
        applyVmLoadDom(name, vmMemMap[name]);
      });
      prevVmStatsSample = sample;
    } catch (_) {}
  }

  function updateVmEditBanner() {
    const banner = $("vmEditBanner");
    const exitBtn = $("btnVmExitEdit");
    const titleEl = $("vmFormTitle");
    const submitBtn = $("btnCreateVm");
    const nameInp = $("vmName");
    if (editingVmName) {
      if (banner) {
        banner.className = "alert show warn";
        banner.textContent = L(
          `正在编辑现有虚拟机「${editingVmName}」（保存时自动保留原 UUID 与网卡 MAC，保护 RouterOS 等授权）。`,
          `Editing existing VM '${editingVmName}' (UUID and NIC MAC addresses are preserved across updates).`
        );
      }
      if (exitBtn) exitBtn.classList.remove("hidden");
      if (titleEl) titleEl.textContent = L(`编辑虚拟机 — ${editingVmName}`, `Edit VM — ${editingVmName}`);
      if (submitBtn) submitBtn.textContent = L("保存虚拟机修改", "Save VM Changes");
      if (nameInp) nameInp.readOnly = true;
    } else {
      if (banner) { banner.className = "alert warn"; banner.textContent = ""; }
      if (exitBtn) exitBtn.classList.add("hidden");
      if (titleEl) titleEl.textContent = t("vm_create_title");
      if (submitBtn) submitBtn.textContent = t("vm_define");
      if (nameInp) nameInp.readOnly = false;
    }
  }

  function resetVmFormToCreate() {
    editingVmName = "";
    vmNicDraftTouched = false;
    const defBr = (vmState.live_bridges && vmState.live_bridges[0]) || (vmState.bridges && vmState.bridges[0]) || "br-lan";
    if ($("vmName")) { $("vmName").value = "vm-01"; $("vmName").readOnly = false; }
    if ($("vmMem")) $("vmMem").value = 512;
    if ($("vmSockets")) $("vmSockets").value = 1;
    if ($("vmCores")) $("vmCores").value = 2;
    if ($("vmThreads")) $("vmThreads").value = "1";
    if ($("vmCpuMode")) $("vmCpuMode").value = "host-passthrough";
    if ($("vmCpuPin")) $("vmCpuPin").value = "";
    if ($("vmBus")) $("vmBus").value = "virtio";
    if ($("vmAutostart")) $("vmAutostart").checked = true;
    if ($("vmStartNow")) $("vmStartNow").checked = true;
    vmNicDraft = [{ type: "bridge", target: defBr, model: "virtio", mode: "passthrough", mac: "" }];
    vmPciDraft = [];
    syncVmPciInput();
    updateVmEditBanner();
    renderVmNicDraft();
    renderVmPciChips();
  }

  if ($("btnVmExitEdit")) $("btnVmExitEdit").addEventListener("click", resetVmFormToCreate);
  if ($("btnNewVmShortcut")) {
    $("btnNewVmShortcut").addEventListener("click", () => {
      resetVmFormToCreate();
      switchSubTab("vms", "vm-create");
    });
  }

  function renderVmNicDraft() {
    const liveBridges = vmState.live_bridges || vmState.bridges || [];
    const missingBridge = vmNicDraft.some((n) => n.type !== "macvtap" && n.type !== "direct" && n.target && liveBridges.length && !liveBridges.includes(n.target));
    const warnBanner = missingBridge
      ? `<div class="alert show warn" style="margin:0 0 10px;">${L("目标网桥尚未在宿主机创建，请先前往「网络与安全 → 接口」添加网桥。", "Target bridge is not active on host yet. Create it in Network & Security → Interfaces first.")}</div>`
      : "";

    if (!vmNicDraft.length) {
      $("vmNicList").innerHTML = warnBanner + `<div class="muted">${L("尚未添加虚拟网卡（若仅使用 PCIe 直通网卡可留空，或点击右上角「+ 添加网卡」）。", "No virtual NICs added yet. Click + Add vNIC or select a PCIe passthrough NIC below.")}</div>`;
      return;
    }

    $("vmNicList").innerHTML = warnBanner + `
      <div class="table-wrap">
        <table class="resp">
          <thead>
            <tr>
              <th>#</th>
              <th>${esc(L("模式", "Type"))}</th>
              <th>${esc(L("目标接口", "Target"))}</th>
              <th>${esc(L("型号", "Model"))}</th>
              <th>MAC</th>
              <th style="width:128px;">${esc(L("操作", "Actions"))}</th>
            </tr>
          </thead>
          <tbody>
            ${vmNicDraft.map((n, i) => {
              const isMt = n.type === "macvtap" || n.type === "direct";
              const typeBadge = isMt
                ? `<span class="topo-tag wan">macvtap${n.mode ? ` (${esc(n.mode)})` : ""}</span>`
                : `<span class="topo-tag lan">${L("网桥", "Bridge")}</span>`;
              return `
                <tr>
                  <td class="mono muted">${i + 1}</td>
                  <td>${typeBadge}</td>
                  <td class="mono"><strong>${esc(n.target || "-")}</strong></td>
                  <td class="mono">${esc(n.model || "virtio")}</td>
                  <td class="mono muted">${esc(n.mac || L("自动", "Auto"))}</td>
                  <td class="no-label">
                    <div class="iface-actions">
                      <button type="button" class="btn btn-secondary btn-sm" onclick="window._openVmNicModal(${i})">${L("编辑", "Edit")}</button>
                      <button type="button" class="btn btn-danger btn-sm" onclick="window._delVmNic(${i})">${L("移除", "Del")}</button>
                    </div>
                  </td>
                </tr>`;
            }).join("")}
          </tbody>
        </table>
      </div>`;
  }

  function populateVmNicModalTargets(selectedType, selectedTarget) {
    const allBridges = vmState.bridges || [];
    const liveBridges = vmState.live_bridges || allBridges;
    const bridges = allBridges.length ? allBridges : ["br-lan", "br-transit"];
    const macvtaps = (vmState.macvtap_nics && vmState.macvtap_nics.length)
      ? vmState.macvtap_nics
      : ((vmState.physical_nics && vmState.physical_nics.length) ? vmState.physical_nics : ["enp1s0"]);
    const isMt = selectedType === "macvtap";
    const pool = isMt ? macvtaps : bridges;
    const lbl = $("vnModalTargetLbl");
    if (lbl) lbl.textContent = isMt ? L("宿主机物理网卡 / VLAN", "Host NIC / VLAN") : L("Linux 网桥", "Linux Bridge");
    if ($("vnModalModeWrap")) $("vnModalModeWrap").classList.toggle("hidden", !isMt);

    const opts = pool.map((item) => {
      const tag = !isMt && allBridges.length && !liveBridges.includes(item) ? L(" (未激活)", " (pending)") : "";
      return `<option value="${esc(item)}" ${item === selectedTarget ? "selected" : ""}>${esc(item)}${tag}</option>`;
    });
    if (selectedTarget && !pool.includes(selectedTarget)) {
      opts.unshift(`<option value="${esc(selectedTarget)}" selected>${esc(selectedTarget)}${L(" (未创建)", " (not created)")}</option>`);
    }
    $("vnModalTarget").innerHTML = opts.join("");
  }

  window._openVmNicModal = (idx) => {
    editingVmNicIdx = typeof idx === "number" ? idx : -1;
    const existing = editingVmNicIdx >= 0 ? vmNicDraft[editingVmNicIdx] : null;
    const ntype = existing ? ((existing.type === "macvtap" || existing.type === "direct") ? "macvtap" : "bridge") : "bridge";
    const defTarget = existing ? existing.target : ((vmState.live_bridges && vmState.live_bridges[0]) || (vmState.bridges && vmState.bridges[0]) || "br-lan");
    if ($("modalVmNicTitle")) {
      $("modalVmNicTitle").textContent = existing ? L("编辑虚拟网卡", "Edit Virtual NIC") : L("添加虚拟网卡", "Add Virtual NIC");
    }
    $("vnModalType").value = ntype;
    populateVmNicModalTargets(ntype, defTarget);
    $("vnModalMode").value = (existing && existing.mode) || "passthrough";
    $("vnModalModel").value = (existing && existing.model) || "virtio";
    $("vnModalMac").value = (existing && existing.mac) || "";
    openModal("modalVmAddNic");
  };

  if ($("vnModalType")) {
    $("vnModalType").addEventListener("change", () => {
      populateVmNicModalTargets($("vnModalType").value, "");
    });
  }
  if ($("btnAddVmNic")) $("btnAddVmNic").addEventListener("click", () => window._openVmNicModal(-1));
  if ($("btnConfirmVmNic")) {
    $("btnConfirmVmNic").addEventListener("click", () => {
      const item = {
        type: $("vnModalType").value,
        target: $("vnModalTarget").value,
        mode: $("vnModalMode").value || "passthrough",
        model: $("vnModalModel").value || "virtio",
        mac: $("vnModalMac").value.trim(),
      };
      if (!item.target) return;
      vmNicDraftTouched = true;
      if (editingVmNicIdx >= 0 && editingVmNicIdx < vmNicDraft.length) {
        vmNicDraft[editingVmNicIdx] = item;
      } else {
        vmNicDraft.push(item);
      }
      renderVmNicDraft();
      window._closeAllModals();
    });
  }
  window._delVmNic = (i) => { vmNicDraftTouched = true; vmNicDraft.splice(i, 1); renderVmNicDraft(); };
  if ($("btnRefreshVmNics")) $("btnRefreshVmNics").addEventListener("click", loadVms);

  // --- Passthrough-Eligible PCIe Hardware Picker Modal ---
  function syncVmPciInput() {
    if ($("vmPciBdfs")) $("vmPciBdfs").value = vmPciDraft.join(", ");
  }

  function findPciDeviceMeta(bdf) {
    const low = String(bdf || "").toLowerCase();
    for (const g of (pciState.groups || [])) {
      for (const d of (g.devices || [])) {
        if ((d.bdf || "").toLowerCase() === low) return { dev: d, group: g };
      }
    }
    return null;
  }

  function renderVmPciChips() {
    const box = $("vmPciChipList");
    if (!box) return;
    if (!vmPciDraft.length) {
      box.innerHTML = `<div class="muted">${L("未选择直通硬件（可选）。点击右侧按钮仅浏览可安全直通的 PCIe 设备。", "No PCIe passthrough devices selected (optional). Click Select Hardware to pick eligible devices.")}</div>`;
      return;
    }
    box.innerHTML = `<div class="nft-chip-list" style="margin-top:0;">` + vmPciDraft.map((bdf) => {
      const meta = findPciDeviceMeta(bdf);
      const desc = meta && meta.dev ? meta.dev.description.replace(/^[0-9a-f:.]+\s+/i, "") : "";
      const vfioBadge = meta && meta.dev
        ? (meta.dev.vfio_bound ? `<span class="badge ok" style="padding:1px 5px; font-size:10px;">vfio</span>` : `<span class="badge warn" style="padding:1px 5px; font-size:10px;">${esc(meta.dev.driver)}</span>`)
        : "";
      return `<span class="nft-chip" title="${esc(desc)}">
        <strong>${esc(bdf)}</strong>${desc ? ` <span class="muted" style="max-width:220px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${esc(desc)}</span>` : ""} ${vfioBadge}
        <button type="button" onclick="window._removeVmPci('${escJsStr(bdf)}')" title="${esc(L("移除", "Remove"))}">×</button>
      </span>`;
    }).join("") + `</div>`;
  }

  window._removeVmPci = (bdf) => {
    vmPciDraft = vmPciDraft.filter((x) => x.toLowerCase() !== String(bdf).toLowerCase());
    syncVmPciInput();
    renderVmPciChips();
  };

  function isPassthroughDeviceClass(cls) {
    const c = String(cls || "").toLowerCase();
    // Allow real user hardware: Storage (01), Network (02), GPU/Display (03), Audio/Media (04),
    // SD/eMMC (0805), USB controllers (0c03). Exclude SoC internal I2C/SPI/UART (11xx), MEI/TXE (0780), SMBus (0c05), Bridges (06xx).
    return c.startsWith("0x01") || c.startsWith("0x02") || c.startsWith("0x03")
      || c.startsWith("0x04") || c.startsWith("0x0805") || c.startsWith("0x0c03");
  }

  function getEligiblePciDevices() {
    const list = [];
    for (const g of (pciState.groups || [])) {
      if (g.group_has_active_nic) continue;
      for (const d of (g.devices || [])) {
        if (d.risk === "bridge" || d.risk === "critical") continue;
        if (!d.vfio_bound && !isPassthroughDeviceClass(d.class)) continue;
        list.push({ group: g.group, viable: !!g.viable, dev: d });
      }
    }
    return list;
  }

  function renderVmPciPickerList() {
    const box = $("vmPciPickerList");
    if (!box) return;
    if (!pciState || !pciState.iommu_enabled) {
      box.innerHTML = `<div class="alert show warn">${L("当前宿主机未启用 IOMMU（请在 BIOS 中开启 VT-d / AMD-Vi），无法直通 PCIe 硬件。", "IOMMU is not enabled on this host (enable VT-d / AMD-Vi in BIOS) — PCIe passthrough is unavailable.")}</div>`;
      return;
    }
    const eligible = getEligiblePciDevices();
    if (!eligible.length) {
      box.innerHTML = `<div class="muted" style="padding:10px 0;">${L("未检测到可直通的硬件设备（PCIe 桥接器及承载当前管理会话的网卡已自动过滤隐藏）。", "No passthrough-eligible hardware devices found (PCIe bridges and active management NICs are automatically excluded).")}</div>`;
      return;
    }
    const selectedSet = new Set(vmPciDraft.map((x) => x.toLowerCase()));
    box.innerHTML = eligible.map(({ group, dev }) => {
      const checked = selectedSet.has(dev.bdf.toLowerCase()) ? "checked" : "";
      const drvBadge = dev.vfio_bound
        ? `<span class="badge ok">${L("已绑定 vfio-pci", "vfio-pci ready")}</span>`
        : `<span class="badge warn">${L("当前驱动", "Driver")}: ${esc(dev.driver)}</span>`;
      const warnTag = dev.risk === "warn" && dev.risk_note
        ? `<div class="badge warn pci-risk-note" style="margin-top:4px;">${esc(dev.risk_note)}</div>`
        : "";
      return `
        <label class="check-row pci-picker-item">
          <input type="checkbox" class="vm-pci-pick-cb" value="${esc(dev.bdf)}" ${checked} style="margin-top:3px;">
          <div class="pci-dev-body">
            <div class="pci-dev-head">
              <strong class="mono">${esc(dev.bdf)}</strong>
              <span class="topo-tag">[${esc(dev.pci_id)}]</span>
              <span class="topo-tag">IOMMU #${esc(group)}</span>
              ${drvBadge}
            </div>
            <div class="muted pci-dev-desc">${esc(dev.description)}</div>
            ${warnTag}
          </div>
        </label>`;
    }).join("");
  }

  async function openVmPciPicker() {
    hideAlert("vmPciPickerMsg");
    openModal("modalVmPickPci");
    if ($("vmPciPickerList")) $("vmPciPickerList").innerHTML = `<div class="muted">${L("正在扫描可直通 PCIe 硬件...", "Scanning passthrough-eligible PCIe devices...")}</div>`;
    try {
      pciState = await api("/api/pci/iommu");
      renderVmPciPickerList();
    } catch (e) {
      showAlert("vmPciPickerMsg", "err", e.message);
      if ($("vmPciPickerList")) $("vmPciPickerList").innerHTML = "";
    }
  }
  if ($("btnOpenVmPciPicker")) $("btnOpenVmPciPicker").addEventListener("click", openVmPciPicker);
  if ($("btnRefreshPciPicker")) $("btnRefreshPciPicker").addEventListener("click", openVmPciPicker);
  if ($("btnConfirmVmPci")) {
    $("btnConfirmVmPci").addEventListener("click", () => {
      vmPciDraft = Array.from(document.querySelectorAll(".vm-pci-pick-cb:checked")).map((c) => c.value);
      syncVmPciInput();
      renderVmPciChips();
      window._closeAllModals();
    });
  }

  $("btnVmPresetChr").addEventListener("click", () => {
    editingVmName = "";
    vmNicDraftTouched = true;
    const mt = (vmState.macvtap_nics && vmState.macvtap_nics[0]) || "enp1s0";
    $("vmName").value = "routeros-chr"; $("vmSockets").value = 1; $("vmCores").value = 2; $("vmThreads").value = "1";
    $("vmMem").value = 512; $("vmBus").value = "virtio";
    vmNicDraft = [
      { type: "macvtap", target: mt, model: "virtio", mode: "passthrough", mac: "" },
      { type: "bridge", target: "br-lan", model: "virtio", mode: "passthrough", mac: "" },
      { type: "bridge", target: "br-transit", model: "virtio", mode: "passthrough", mac: "" }
    ];
    updateVmEditBanner();
    renderVmNicDraft();
  });
  $("btnVmPresetAlpine").addEventListener("click", () => {
    editingVmName = "";
    vmNicDraftTouched = true;
    const defBr = (vmState.live_bridges && vmState.live_bridges[0]) || "br-lan";
    $("vmName").value = "alpine-svc"; $("vmSockets").value = 1; $("vmCores").value = 2; $("vmThreads").value = "1";
    $("vmMem").value = 512; $("vmBus").value = "virtio";
    vmNicDraft = [{ type: "bridge", target: defBr, model: "virtio", mode: "passthrough", mac: "" }];
    updateVmEditBanner();
    renderVmNicDraft();
  });

  function renderVmTable() {
    const tbody = $("vmTableBody");
    if (!tbody) return;
    tbody.innerHTML = (vmState.vms || []).map((v) => {
      const running = v.state === "running";
      const stLabel = running ? L("运行中", "running") : (v.state === "shut off" ? L("已关机", "shut off") : v.state);
      const topo = `${v.sockets || 1}S/${v.cores || v.vcpu}C/${v.threads || 1}T${v.cpu_pin ? ` [pin:${v.cpu_pin}]` : ""}`;
      const diskStr = (v.disks || []).map((d) => `${(d.file || "").replace(/^\/run\/vm\//, "")} [${d.bus || "virtio"}]`).join(", ") || "-";
      const attachStr = [
        ...(v.nics || []).map((n) => `${(n.type === "macvtap" || n.type === "direct") ? "macvtap:" : ""}${n.target}(${n.model})`),
        ...(v.pci_devices || []).map((p) => `PCI:${p}`)
      ].join(", ") || "-";

      const ld = liveVmLoadMap[v.name] || (v.stats ? { cpuPct: null, memRssMb: v.stats.mem_rss_mb || 0, memCurMb: v.stats.mem_cur_mb || 0 } : null);
      let loadHtml = "";
      if (running) {
        const cpuStr = ld && ld.cpuPct !== null && ld.cpuPct !== undefined ? `${ld.cpuPct.toFixed(1)}%` : "--";
        const cpuPct = ld && ld.cpuPct ? Math.max(0, Math.min(100, ld.cpuPct)) : 0;
        const rssMb = ld ? (Number(ld.memRssMb) || 0) : 0;
        const maxMb = Number(v.memory_mb) || 0;
        const memPct = maxMb > 0 ? Math.max(0, Math.min(100, (rssMb / maxMb) * 100)) : 0;
        const cpuCls = cpuPct >= 85 ? " err" : (cpuPct >= 65 ? " warn" : "");
        const memCls = memPct >= 88 ? " err" : (memPct >= 72 ? " warn" : "");
        loadHtml = `
          <div class="vm-load-box">
            <div class="muted mono" style="font-size:11px;">${esc(topo)} · ${v.memory_mb} MiB</div>
            <div>
              <div class="vm-load-row"><span class="muted">CPU</span><span class="mono" id="vm-cpu-${esc(v.name)}">${cpuStr}</span></div>
              <div class="vm-mini-bar"><div class="vm-mini-fill${cpuCls}" id="vm-cpu-bar-${esc(v.name)}" style="width:${cpuPct.toFixed(1)}%;"></div></div>
            </div>
            <div>
              <div class="vm-load-row"><span class="muted">RAM (RSS)</span><span class="mono" id="vm-mem-${esc(v.name)}">${Math.round(rssMb)} / ${maxMb} MiB</span></div>
              <div class="vm-mini-bar"><div class="vm-mini-fill${memCls}" id="vm-mem-bar-${esc(v.name)}" style="width:${memPct.toFixed(1)}%;"></div></div>
            </div>
            <div class="vm-load-row"><span class="muted">vNIC</span><span class="mono" style="color:var(--cyan);" id="vm-net-${esc(v.name)}">${ld && ld.rxMbps !== undefined ? `↓ ${fmtRateMbps(ld.rxMbps)} / ↑ ${fmtRateMbps(ld.txMbps)}` : "--"}</span></div>
          </div>`;
      } else {
        loadHtml = `
          <div class="mono">${esc(topo)} · ${v.memory_mb} MiB</div>
          <div class="muted" style="font-size:11px;">${L("未运行（无实时负载）", "Stopped (idle)")}</div>`;
      }

      return `
        <tr>
          <td data-label="${esc(L("名称", "Name"))}" class="mono"><strong>${esc(v.name)}</strong></td>
          <td data-label="${esc(L("状态", "State"))}"><span class="badge ${running ? "ok" : "warn"}">${esc(stLabel)}</span></td>
          <td data-label="${esc(L("CPU 与内存负载", "CPU & Memory Load"))}">${loadHtml}</td>
          <td data-label="${esc(L("磁盘", "Disk"))}" class="mono">${esc(diskStr)}</td>
          <td data-label="${esc(L("网卡 / 直通", "vNICs / PCI"))}" class="mono">${esc(attachStr)}</td>
          <td data-label="${esc(L("自启", "Autostart"))}"><span class="badge ${v.autostart ? "ok" : ""}">${v.autostart ? L("开启", "ON") : L("关闭", "OFF")}</span></td>
          <td data-label="${esc(L("操作", "Actions"))}" class="no-label">
            <div class="vm-actions">
              ${running
                ? `<button class="btn btn-primary btn-sm" onclick="window._openVmConsole('${escJsStr(v.name)}')">${L("终端", "Console")}</button>
                   <button class="btn btn-secondary btn-sm" onclick="window._vmAct('${escJsStr(v.name)}','shutdown')">${L("关机", "Shutdown")}</button>
                   <button class="btn btn-danger btn-sm" onclick="window._vmAct('${escJsStr(v.name)}','destroy')">${L("强关", "Force Off")}</button>`
                : `<button class="btn btn-ok btn-sm" onclick="window._vmAct('${escJsStr(v.name)}','start')">${L("启动", "Start")}</button>`
              }
              <button class="btn btn-secondary btn-sm" onclick="window._editVmUi('${escJsStr(v.name)}')">${L("编辑", "Edit")}</button>
              <button class="btn btn-secondary btn-sm" onclick="window._manageVmNics('${escJsStr(v.name)}')">${L("网卡", "NICs")}</button>
              <button class="btn btn-secondary btn-sm" onclick="window._vmCommit('${escJsStr(v.name)}')">${L("提交U盘", "Commit")}</button>
              <button class="btn btn-secondary btn-sm" onclick="window._vmAct('${escJsStr(v.name)}','${v.autostart ? "autostart_off" : "autostart_on"}')">${v.autostart ? L("自启关", "Auto OFF") : L("自启开", "Auto ON")}</button>
              <button class="btn btn-secondary btn-sm" onclick="window._editVmXml('${escJsStr(v.name)}')">XML</button>
              <button class="btn btn-danger btn-sm" onclick="window._vmDel('${escJsStr(v.name)}')">${L("删除", "Delete")}</button>
            </div>
          </td>
        </tr>`;
    }).join("") || `<tr><td colspan="7" class="muted">${L("尚未创建虚拟机。", "No VMs defined yet.")}</td></tr>`;
  }

  window._editVmUi = async (name) => {
    const v = (vmState.vms || []).find((x) => x.name === name);
    if (!v) return;
    hideAlert("vmCreateMsg");
    editingVmName = v.name;
    vmNicDraftTouched = true;
    $("vmName").value = v.name;
    $("vmSockets").value = v.sockets || 1;
    $("vmCores").value = v.cores || v.vcpu || 1;
    $("vmThreads").value = String(v.threads || 1);
    $("vmCpuMode").value = v.cpu_mode || "host-passthrough";
    $("vmCpuPin").value = v.cpu_pin || "";
    $("vmMem").value = v.memory_mb || 512;
    const d0 = (v.disks && v.disks[0]) || null;
    if (d0) {
      $("vmBus").value = d0.bus || "virtio";
      const fname = (d0.file || "").replace(/^\/run\/vm\//, "");
      if (fname) {
        const sel = $("vmTemplate");
        if (!Array.from(sel.options).some((o) => o.value === fname)) {
          const opt = document.createElement("option");
          opt.value = fname;
          opt.textContent = `${fname} (${L("当前绑定", "current")})`;
          sel.insertBefore(opt, sel.firstChild);
        }
        sel.value = fname;
      }
    }
    $("vmAutostart").checked = !!v.autostart;
    $("vmStartNow").checked = v.state !== "running";
    vmNicDraft = (v.nics || []).map((n) => ({
      type: (n.type === "direct" || n.type === "macvtap") ? "macvtap" : "bridge",
      target: n.target || "",
      mode: n.mode || "passthrough",
      model: n.model || "virtio",
      mac: n.mac || "",
    }));
    vmPciDraft = [...(v.pci_devices || [])];
    syncVmPciInput();
    updateVmEditBanner();
    renderVmNicDraft();
    renderVmPciChips();
    switchSubTab("vms", "vm-create");
    // Refresh PCI metadata in background so chips display friendly hardware names
    api("/api/pci/iommu").then((d) => { pciState = d; renderVmPciChips(); }).catch(() => {});
  };

  let vmCommitTracking = false;
  let lastShownVmCommitErr = "";

  function startVmCommitPoller() {
    Pollers.start("vmCommit", {
      fn: () => loadVms(true),
      intervalMs: 2000,
      immediate: false,
      isActive: () => activeTab === "vms" && activeSub.vms === "vm-list",
    });
  }

  function reconcileVmCommitStatus(cs) {
    if (!cs || typeof cs !== "object") return;
    if (cs.running) {
      vmCommitTracking = true;
      showAlert("vmListMsg", "warn", `⏳ ${cs.message || L("正在将虚拟机内存镜像提交至 U 盘...", "Committing VM disk to USB...")}`);
      if (!Pollers.isRunning("vmCommit") && activeTab === "vms" && activeSub.vms === "vm-list") startVmCommitPoller();
      return;
    }
    Pollers.stop("vmCommit");
    if (vmCommitTracking) {
      vmCommitTracking = false;
      if (cs.state === "error") {
        lastShownVmCommitErr = cs.message || "error";
        showAlert("vmListMsg", "err", cs.message || L("提交虚拟机镜像到 U 盘失败。", "VM disk commit failed."));
      } else if (cs.state === "ok") {
        showAlert("vmListMsg", "ok", cs.message || L("已成功提交虚拟机镜像到 U 盘。", "VM disk committed to USB."));
      }
      refreshOverview();
    } else if (cs.state === "error" && cs.message && cs.message !== lastShownVmCommitErr) {
      lastShownVmCommitErr = cs.message;
      showAlert("vmListMsg", "err", cs.message);
    }
  }

  async function loadVms(preserveMsg) {
    if (!preserveMsg && !vmCommitTracking) hideAlert("vmListMsg");
    try {
      vmState = await api("/api/vms/list");
      const hc = vmState.host_cpu || {};
      $("hostCpuBanner").textContent = L(
        `宿主机 CPU：${hc.physical_cores || "?"} 物理核心 / ${hc.logical_cpus || "?"} 逻辑线程 (0..${Math.max(0, (hc.logical_cpus || 1) - 1)})，超线程=${hc.smt_supported ? "支持" : "无"}`,
        `Host CPU: ${hc.physical_cores || "?"} physical cores / ${hc.logical_cpus || "?"} logical CPUs (0..${Math.max(0, (hc.logical_cpus || 1) - 1)}), SMT=${hc.smt_supported ? "Yes" : "No"}`
      );
      const prevTpl = $("vmTemplate").value;
      $("vmTemplate").innerHTML = (vmState.templates || []).map((tpl) =>
        `<option value="${esc(tpl.name)}">${esc(tpl.name)} (${fmtSize(tpl.size)}, ${esc(tpl.format)})</option>`
      ).join("") || `<option value="">${L("-- 请先在「备份与系统」上传虚拟机磁盘镜像 --", "-- Upload VM image in Backup & System tab first --")}</option>`;
      if (prevTpl && Array.from($("vmTemplate").options).some((o) => o.value === prevTpl)) {
        $("vmTemplate").value = prevTpl;
      }

      if (!editingVmName && !vmNicDraftTouched) {
        const defBr = (vmState.live_bridges && vmState.live_bridges[0]) || (vmState.bridges && vmState.bridges[0]) || "br-lan";
        vmNicDraft = [{ type: "bridge", target: defBr, model: "virtio", mode: "passthrough", mac: "" }];
      }

      // Seed initial RSS snapshot from list_vms() so memory usage renders immediately
      (vmState.vms || []).forEach((v) => {
        if (v.state === "running" && v.stats) {
          const prev = liveVmLoadMap[v.name] || {};
          liveVmLoadMap[v.name] = {
            cpuPct: prev.cpuPct !== undefined ? prev.cpuPct : null,
            memRssMb: v.stats.mem_rss_mb || 0,
            memCurMb: v.stats.mem_cur_mb || 0,
          };
        }
      });

      updateVmEditBanner();
      renderVmNicDraft();
      renderVmPciChips();

      if (!vmState.available) showAlert("vmListMsg", "warn", vmState.error || "libvirtd is not running.");
      else reconcileVmCommitStatus(vmState.commit_status);
      renderVmTable();
    } catch (e) { showAlert("vmListMsg", "err", e.message); }
  }

  let currentNicMgrVm = "";
  function populateAttTarget() {
    const isDirect = $("vmAttType").value === "direct";
    const targetEl = $("vmAttTarget");
    if (isDirect) {
      // Annotate bridge-enslaved physical NICs so the macvtap conflict is visible
      // before submitting (option.value stays the bare interface name).
      const details = (vmState.macvtap_nic_details && vmState.macvtap_nic_details.length)
        ? vmState.macvtap_nic_details
        : (vmState.macvtap_nics || vmState.physical_nics || []).map((x) => ({ name: x, bridge: "" }));
      targetEl.innerHTML = details.map((d) => {
        const nm = d.name || d;
        const label = d.bridge ? `${nm} (${d.bridge})` : nm;
        return `<option value="${esc(nm)}">${esc(label)}</option>`;
      }).join("") || `<option value="">-- No physical NIC / VLAN --</option>`;
      return;
    }
    const items = vmState.bridges || [];
    targetEl.innerHTML = items.map((x) => `<option value="${esc(x)}">${esc(x)}</option>`).join("")
      || `<option value="">-- No bridge (create one first) --</option>`;
  }
  function renderVmNicMgrTable() {
    const vm = (vmState.vms || []).find((x) => x.name === currentNicMgrVm);
    if (!vm) return;
    $("vmNicMgrBody").innerHTML = (vm.nics || []).map((n) => `
      <tr>
        <td data-label="Type" class="mono">${esc(n.type || "bridge")}</td>
        <td data-label="Source" class="mono">${esc(n.target || "-")}</td>
        <td data-label="Model" class="mono">${esc(n.model || "virtio")}</td>
        <td data-label="MAC" class="mono">${esc(n.mac || "-")}</td>
        <td data-label="Action" class="no-label">
          ${n.mac ? `<button class="btn btn-danger btn-sm" onclick="window._vmDetachNic('${escJsStr(vm.name)}','${escJsStr(n.type || "bridge")}','${escJsStr(n.mac)}')">Detach</button>` : "-"}
        </td>
      </tr>
    `).join("") || '<tr><td colspan="5" class="muted">No vNICs attached.</td></tr>';
    populateAttTarget();
  }
  window._manageVmNics = async (name) => {
    currentNicMgrVm = name; hideAlert("vmNicMgrMsg");
    $("vmNicMgrName").textContent = name;
    await loadVms();
    renderVmNicMgrTable();
    openModal("vmNicMgrCard");
  };
  window._vmDetachNic = async (name, type, mac) => {
    if (!(await confirmAction({
      message: { zh: `从「${name}」卸除 ${type} 网卡（${mac}）？`, en: `Detach ${type} NIC (${mac}) from '${name}'?` },
      confirmText: { zh: "卸除", en: "Detach" },
    }))) return;
    hideAlert("vmNicMgrMsg");
    try {
      const r = await api("/api/vms/nic-detach", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name, type, mac })
      });
      showAlert("vmNicMgrMsg", "ok", r.message);
      await loadVms(); renderVmNicMgrTable();
    } catch (e) { showAlert("vmNicMgrMsg", "err", e.message); }
  };
  $("vmAttType").addEventListener("change", populateAttTarget);
  $("btnCloseNicMgr").addEventListener("click", window._closeAllModals);
  $("btnVmAttachNic").addEventListener("click", async () => {
    hideAlert("vmNicMgrMsg");
    const doAttach = async (forceDetach) => {
      const r = await api("/api/vms/nic-attach", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: currentNicMgrVm, type: $("vmAttType").value,
          target: $("vmAttTarget").value, model: $("vmAttModel").value, mode: $("vmAttMode").value,
          ...(forceDetach ? { force_detach_bridge: true } : {})
        })
      });
      showAlert("vmNicMgrMsg", "ok", r.message);
      await loadVms(); renderVmNicMgrTable();
      if (forceDetach) loadNetwork();
    };
    try {
      await doAttach(false);
    } catch (e) {
      if (e && e.status === 409 && e.data && e.data.code === "NIC_IN_BRIDGE") {
        const iface = e.data.iface || $("vmAttTarget").value;
        const br = e.data.bridge || "";
        if (e.data.is_active_mgmt) {
          showAlert("vmNicMgrMsg", "err", tf("nic_in_bridge_active_err", { iface, bridge: br }));
          return;
        }
        const ok = await window._openConfirm({
          title: t("nic_in_bridge_title"),
          message: tf("nic_in_bridge_msg", { iface, bridge: br }),
          confirmText: t("nic_in_bridge_confirm"),
          danger: false,
        });
        openModal("vmNicMgrCard");
        if (!ok) return;
        try {
          await doAttach(true);
        } catch (e2) { showAlert("vmNicMgrMsg", "err", e2.message); }
        return;
      }
      showAlert("vmNicMgrMsg", "err", e.message);
    }
  });

  window._openVmConsole = (name) => openTerminalModal(`/ws/terminal/vm/${encodeURIComponent(name)}`);
  window._vmAct = async (name, action) => {
    hideAlert("vmListMsg");
    try {
      const r = await api("/api/vms/action", {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name, action })
      });
      showAlert("vmListMsg", "ok", r.message); loadVms();
    } catch (e) { showAlert("vmListMsg", "err", e.message); }
  };
  window._vmCommit = async (name) => {
    if (!(await confirmAction({
      message: { zh: `优雅关机「${name}」，将其 /run/vm 内存磁盘提交写入 U 盘 /v2/images/（更新 .sha256）并自动重启？`, en: `Gracefully stop '${name}', commit its /run/vm disk to USB /v2/images/ (updating .sha256), and restart it?` },
      confirmText: { zh: "提交并重启", en: "Commit & restart" },
      danger: false,
    }))) return;
    hideAlert("vmListMsg");
    try {
      const r = await api("/api/vms/commit", {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name })
      });
      vmCommitTracking = true;
      lastShownVmCommitErr = "";
      showAlert("vmListMsg", "warn", `⏳ ${r.message}`);
      startVmCommitPoller();
      setTimeout(() => { if (activeTab === "vms" && activeSub.vms === "vm-list") loadVms(true); }, 600);
    } catch (e) { showAlert("vmListMsg", "err", e.message); }
  };
  window._vmDel = async (name) => {
    if (await confirmAction({
      title: { zh: "删除虚拟机", en: "Delete VM" },
      message: { zh: `确认删除虚拟机「${name}」？（仅移除定义，不删除 /run/vm 镜像文件）`, en: `Delete VM '${name}'? (Removes the definition only; /run/vm image files are kept.)` },
      confirmText: { zh: "删除", en: "Delete" },
      requireTyped: { label: { zh: `请输入虚拟机名 ${name} 以确认：`, en: `Type ${name} to confirm:` }, value: name },
    })) window._vmAct(name, "delete");
  };
  window._editVmXml = async (name) => {
    hideAlert("vmXmlMsg");
    try {
      const r = await api("/api/vms/xml?name=" + encodeURIComponent(name));
      $("vmXmlName").textContent = name; $("vmXmlEditor").value = r.xml;
      openModal("vmXmlCard");
    } catch (e) { showAlert("vmListMsg", "err", e.message); }
  };
  $("btnCloseXml").addEventListener("click", window._closeAllModals);
  $("btnSaveVmXml").addEventListener("click", async () => {
    hideAlert("vmXmlMsg");
    try {
      const r = await api("/api/vms/define-xml", {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ xml: $("vmXmlEditor").value })
      });
      showAlert("vmXmlMsg", "ok", r.message); loadVms(); refreshOverview();
    } catch (e) { showAlert("vmXmlMsg", "err", e.message); }
  });
  $("btnRefreshVms").addEventListener("click", () => { loadVms(); pollVmStats(); });

  $("btnCreateVm").addEventListener("click", async () => {
    hideAlert("vmCreateMsg");
    const pciList = vmPciDraft.length ? [...vmPciDraft] : $("vmPciBdfs").value.split(",").map((s) => s.trim()).filter(Boolean);
    try {
      const res = await api("/api/vms/create", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: $("vmName").value.trim(), template: $("vmTemplate").value,
          sockets: Number($("vmSockets").value), cores: Number($("vmCores").value), threads: Number($("vmThreads").value),
          cpu_mode: $("vmCpuMode").value, cpu_pin: $("vmCpuPin").value.trim(), memory_mb: Number($("vmMem").value),
          disk_bus: $("vmBus").value, autostart: $("vmAutostart").checked, start_now: $("vmStartNow").checked,
          nics: vmNicDraft, pci_devices: pciList
        })
      });
      showAlert("vmCreateMsg", "ok", res.message); loadVms(); refreshOverview();
    } catch (e) { showAlert("vmCreateMsg", "err", e.message); }
  });

  async function loadPci() {
    hideAlert("pciMsg");
    try {
      pciState = await api("/api/pci/iommu");
      $("pciStatusBanner").innerHTML = pciState.iommu_enabled
        ? `<span class="badge ok">IOMMU Active</span> · ${pciState.groups.length} groups · Bound BDFs: <span class="mono">${esc((pciState.configured_vfio_bdfs || []).join(", ") || "none")}</span>`
        : `<span class="badge err">IOMMU Inactive</span> · Enable VT-d / AMD-Vi in BIOS.`;
      $("pciGroupList").innerHTML = (pciState.groups || []).map((g) => {
        const gBadge = g.group_has_active_nic
          ? `<span class="badge err pci-group-badge">${L("含活动管理网卡（已保护）", "Active Management NIC (Protected)")}</span>`
          : (g.viable
            ? `<span class="badge ok pci-group-badge">${L("可直通 (VFIO 就绪)", "VFIO Viable")}</span>`
            : `<span class="badge warn pci-group-badge">${L("宿主机驱动占用", "Host Drivers Active")}</span>`);
        return `
        <div class="sub-card pci-group-card">
          <div class="pci-group-head">
            <span class="lbl mono" style="margin:0;">IOMMU Group ${esc(g.group)} (${g.devices.length} ${L("个设备", g.devices.length > 1 ? "devices" : "device")})</span>
            ${gBadge}
          </div>
          ${g.devices.map((d) => {
            const locked = d.risk === "critical" || d.risk === "bridge" || g.group_has_active_nic;
            const riskCls = d.risk === "critical" ? "err" : (d.risk === "bridge" ? "" : "warn");
            const drvTag = d.vfio_bound
              ? `<span class="topo-tag vm">vfio-pci</span>`
              : `<span class="topo-tag">${esc(d.driver || "none")}</span>`;
            return `
            <div class="pci-dev-row">
              <label class="check-row pci-dev-main">
                <input type="checkbox" class="vfio-cb" value="${esc(d.bdf)}" ${d.vfio_configured || d.vfio_bound ? "checked" : ""} ${locked ? "disabled" : ""}>
                <div class="pci-dev-body">
                  <div class="pci-dev-head">
                    <strong class="mono">${esc(d.bdf)}</strong>
                    <span class="topo-tag">[${esc(d.pci_id)}]</span>
                    ${drvTag}
                  </div>
                  <div class="muted pci-dev-desc">${esc(d.description)}</div>
                  ${d.risk_note ? `<div class="badge ${riskCls} pci-risk-note">${esc(d.risk_note)}</div>` : ""}
                </div>
              </label>
              ${!locked ? `<button type="button" class="btn btn-secondary btn-sm pci-use-btn" onclick="window._pickPciForVm('${escJsStr(d.bdf)}')">${L("直通到 VM", "Use in VM")}</button>` : ""}
            </div>`;
          }).join("")}
        </div>`;
      }).join("") || `<p class="muted">${L("未检测到 IOMMU 分组。", "No IOMMU groups found.")}</p>`;
    } catch (e) { showAlert("pciMsg", "err", e.message); }
  }
  window._pickPciForVm = (bdf) => {
    if (!vmPciDraft.some((x) => x.toLowerCase() === String(bdf).toLowerCase())) {
      vmPciDraft.push(bdf);
    }
    syncVmPciInput();
    renderVmPciChips();
    switchSubTab("vms", "vm-create");
  };
  $("btnRefreshPci").addEventListener("click", loadPci);
  $("btnSaveVfio").addEventListener("click", async () => {
    hideAlert("pciMsg");
    const bdfs = Array.from(document.querySelectorAll(".vfio-cb:checked")).map((c) => c.value);
    try {
      const r = await api("/api/pci/vfio", {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ bdfs })
      });
      showAlert("pciMsg", "ok", r.message + (r.output ? "\n" + r.output : "")); loadPci();
    } catch (e) { showAlert("pciMsg", "err", e.message); }
  });

  // ==================== 5. TERMINAL & LOGS ====================
  function isTerminalModalOpen() {
    return Boolean($("modalWebTerminal") && !$("modalWebTerminal").classList.contains("hidden"));
  }
  function updateTermStatusUi(st) {
    termState = (st === "connected" || st === "connecting") ? st : "disconnected";
    const badge = $("termStatusBadge");
    if (badge) {
      badge.className = "badge" + (termState === "connected" ? " ok" : (termState === "connecting" ? " warn" : ""));
      badge.textContent = t("term_status_" + termState);
    }
    if ($("btnQuickTerm")) $("btnQuickTerm").classList.toggle("is-live", termState === "connected");
  }
  function sendTermResize() {
    if (!xtermInst) return;
    if (fitAddon) { try { fitAddon.fit(); } catch (_) {} }
    const cols = xtermInst.cols || 80, rows = xtermInst.rows || 24;
    if (termSocket && termSocket.readyState === WebSocket.OPEN) {
      termSocket.send(new TextEncoder().encode("\x00" + JSON.stringify({ cols, rows })));
    }
  }
  function disconnectTerminal() {
    if (termSocket) { try { termSocket.close(); } catch (_) {} termSocket = null; }
    updateTermStatusUi("disconnected");
  }
  function connectTerminal(wsPath) {
    currentTermWs = wsPath || "/ws/terminal/host";
    if (termSocket) { try { termSocket.close(); } catch (_) {} termSocket = null; }
    const container = $("termContainer");
    if (!xtermInst) {
      if (typeof window.Terminal === "undefined") {
        container.innerHTML = '<div class="muted" style="padding:12px;">xterm.js failed to load.</div>';
        return;
      }
      xtermInst = new window.Terminal({
        cursorBlink: true, fontSize: window.innerWidth < 640 ? 12 : 13,
        fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
        theme: theme === "light"
          ? { background: "#f4ede8", foreground: "#464261", cursor: "#286983", selectionBackground: "rgba(40,105,131,0.22)" }
          : { background: "#191724", foreground: "#e0def4", cursor: "#9ccfd8", selectionBackground: "rgba(156,207,216,0.26)" }
      });
      if (window.FitAddon && window.FitAddon.FitAddon) {
        fitAddon = new window.FitAddon.FitAddon(); xtermInst.loadAddon(fitAddon);
      }
      xtermInst.open(container);
      if (typeof ResizeObserver !== "undefined") {
        termResizeObserver = new ResizeObserver(() => {
          if (isTerminalModalOpen()) sendTermResize();
        });
        termResizeObserver.observe(container);
      }
      xtermInst.onData((data) => {
        if (termSocket && termSocket.readyState === WebSocket.OPEN) termSocket.send(new TextEncoder().encode(data));
      });
    } else {
      xtermInst.clear();
    }
    updateTermStatusUi("connecting");
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${window.location.host}${currentTermWs}`);
    ws.binaryType = "arraybuffer";
    termSocket = ws;
    xtermInst.writeln(`\x1b[36m[Connecting to ${currentTermWs}...]\x1b[0m`);
    ws.onopen = () => {
      if (termSocket !== ws) return;
      updateTermStatusUi("connected");
      setTimeout(() => { if (termSocket === ws) { sendTermResize(); xtermInst.focus(); } }, 60);
    };
    ws.onmessage = (ev) => { if (termSocket !== ws) return; xtermInst.write(ev.data instanceof ArrayBuffer ? new Uint8Array(ev.data) : String(ev.data)); };
    ws.onclose = () => {
      if (termSocket !== ws) return;
      termSocket = null;
      updateTermStatusUi("disconnected");
      if (xtermInst) xtermInst.writeln("\r\n\x1b[33m[Session closed. Click Connect to reconnect.]\x1b[0m");
    };
    ws.onerror = () => {
      if (termSocket !== ws) return;
      updateTermStatusUi("disconnected");
      if (xtermInst) xtermInst.writeln("\r\n\x1b[31m[WebSocket error]\x1b[0m");
    };
  }
  window.addEventListener("resize", () => { if (isTerminalModalOpen()) sendTermResize(); });

  const SHORTCUT_MAP = { esc: "\x1b", tab: "\t", ctrlc: "\x03", ctrld: "\x04", ctrlbracket: "\x1d", up: "\x1b[A", down: "\x1b[B", enter: "\r" };
  document.querySelectorAll("#termKeysBar [data-tkey]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const k = btn.dataset.tkey;
      if (k === "clear") { if (xtermInst) xtermInst.clear(); return; }
      const seq = SHORTCUT_MAP[k];
      if (seq && termSocket && termSocket.readyState === WebSocket.OPEN) termSocket.send(new TextEncoder().encode(seq));
      if (xtermInst) xtermInst.focus();
    });
  });

  async function refreshTermTargets(wsPath) {
    let vms = [];
    try { const d = await api("/api/vms/list"); vms = d.vms || []; } catch (_) {}
    const sel = $("termTargetSel");
    if (sel) {
      const opts = ['<option value="/ws/terminal/host">Host Shell (root)</option>'];
      vms.forEach((v) => opts.push(`<option value="/ws/terminal/vm/${encodeURIComponent(v.name)}">VM Console: ${esc(v.name)} (${esc(v.state)})</option>`));
      sel.innerHTML = opts.join(""); sel.value = currentTermWs;
    }
    const socketOpen = termSocket && termSocket.readyState === WebSocket.OPEN;
    if (wsPath && (wsPath !== currentTermWs || !socketOpen)) connectTerminal(wsPath);
    else if (socketOpen) sendTermResize();
    else if (!wsPath) connectTerminal(currentTermWs);
  }

  function openTerminalModal(wsPath) {
    openModal("modalWebTerminal");
    refreshTermTargets(wsPath || null);
    requestAnimationFrame(() => { sendTermResize(); if (xtermInst) xtermInst.focus(); });
    setTimeout(sendTermResize, 120);
  }
  function closeTerminalModal() {
    // Hide the popup WITHOUT touching the WebSocket: the session stays alive
    // in the background (green live dot on the >_ topbar button) and can be
    // resumed instantly. Clicking #btnDisconnectTerm is the explicit kill.
    window._closeAllModals();
  }
  $("btnConnectTerm").addEventListener("click", () => connectTerminal($("termTargetSel").value));
  $("btnDisconnectTerm").addEventListener("click", disconnectTerminal);
  $("btnTermClose").addEventListener("click", closeTerminalModal);
  $("btnTermMaximize").addEventListener("click", () => {
    termMaximized = !termMaximized;
    const dlg = $("modalWebTerminalDialog");
    if (dlg) dlg.classList.toggle("is-maximized", termMaximized);
    const btn = $("btnTermMaximize");
    if (btn) btn.textContent = termMaximized ? t("term_btn_restore") : t("term_btn_maximize");
    requestAnimationFrame(sendTermResize);
  });
  if ($("btnMobileTerm")) $("btnMobileTerm").addEventListener("click", () => {
    const bd = $("mobileSheetBackdrop");
    if (bd) bd.classList.add("hidden");
    if ($("btnMobileMore")) $("btnMobileMore").setAttribute("aria-expanded", "false");
    openTerminalModal();
  });

  function logLogPolicyQs() {
    const u = $("logUnit").value, p = $("logPriority").value, l = $("logLines").value;
    const ns = $("logNamespace").value, since = $("logSince").value, q = $("logQuery").value.trim();
    return `unit=${encodeURIComponent(u)}&priority=${encodeURIComponent(p)}&lines=${encodeURIComponent(l)}` +
      `&namespace=${encodeURIComponent(ns)}&since=${encodeURIComponent(since)}&q=${encodeURIComponent(q)}`;
  }
  async function loadLogs() {
    const qs = logLogPolicyQs();
    $("btnDownloadLogs").href = `/api/logs/download?${qs}`;
    try {
      const res = await api(`/api/logs?${qs}`);
      const box = $("logViewer"); box.textContent = res.content; box.scrollTop = box.scrollHeight;
      const meta = $("logMetaLine");
      if (meta) {
        const sinceLbl = i18nKeyExists("logs_since_" + res.since) ? t("logs_since_" + res.since) : String(res.since);
        meta.textContent = `${res.line_count} ${L("行日志", "log lines")} · ${t("logs_lbl_namespace")}: ${res.namespace} · ${t("logs_lbl_since")}: ${sinceLbl}`;
      }
    } catch (e) { $("logViewer").textContent = "Error: " + e.message; }
  }
  ["logUnit", "logPriority", "logLines", "logNamespace", "logSince"].forEach((id) => $(id).addEventListener("change", loadLogs));
  $("logQuery").addEventListener("keydown", (e) => { if (e.key === "Enter") loadLogs(); });
  $("btnRefreshLogs").addEventListener("click", loadLogs);
  $("btnGoLogPolicy").addEventListener("click", () => switchSubTab("console", "con-log-policy"));
  function applyLogWrap() {
    const box = $("logViewer");
    if (!box) return;
    const wrap = Boolean($("logWrapToggle") && $("logWrapToggle").checked);
    box.classList.toggle("is-wrap", wrap);
    box.classList.toggle("is-nowrap", !wrap);
  }
  $("logWrapToggle").addEventListener("change", applyLogWrap);
  $("btnCopyLogs").addEventListener("click", async () => {
    const txt = $("logViewer") ? $("logViewer").textContent : "";
    try {
      if (!navigator.clipboard || !navigator.clipboard.writeText) throw new Error("clipboard unavailable");
      await navigator.clipboard.writeText(txt);
      showToast("ok", t("logs_copied"));
    } catch (_) {
      showToast("err", L("复制失败，请手动选择日志文本。", "Copy failed; select the log text manually."));
    }
  });
  function startLogPoller(immediate = true) {
    Pollers.start("logs", {
      fn: loadLogs,
      intervalMs: 3000,
      immediate,
      isActive: () => activeTab === "console" && activeSub.console === "con-logs" && Boolean($("logLiveTail") && $("logLiveTail").checked),
    });
  }
  $("logLiveTail").addEventListener("change", () => {
    if ($("logLiveTail").checked) startLogPoller(true);
    else Pollers.stop("logs");
  });

  // ---- Dedicated Logs Management & Volatile Per-Process Storage/Sharding ----
  function logPolicyServiceEntry(key) {
    const d = (lastLogPolicyData && typeof lastLogPolicyData === "object") ? lastLogPolicyData : {};
    return (Array.isArray(d.services) ? d.services : []).find((s) => s && s.key === key) || null;
  }
  async function loadLogPolicy(lite = false) {
    try {
      const data = await api("/api/logs/policy");
      lastLogPolicyData = data;
      renderLogPolicyOverview(data);
      if (!lite) fillLogGlobalForm(data);
    } catch (e) {
      if (!lite) showAlert("logPolicyMsg", "err", e.message);
    }
  }
  function fillLogGlobalForm(data) {
    const d = (data && typeof data === "object") ? data : {};
    const g = (d.policy && d.policy.global) || {};
    const setVal = (id, v) => { const el = $(id); if (el && v != null) el.value = String(v); };
    setVal("logGlobMaxMb", g.max_size_mb != null ? g.max_size_mb : 24);
    setVal("logGlobShardMb", g.shard_size_mb != null ? g.shard_size_mb : 4);
    setVal("logGlobMaxShards", g.max_shards != null ? g.max_shards : 16);
    setVal("logGlobRotate", g.rotate_interval || "");
    setVal("logGlobRetention", g.retention || "");
    setVal("logGlobLevel", g.max_level || "info");
    if ($("logGlobCompress")) $("logGlobCompress").checked = g.compress !== false;
  }
  function renderLogPolicyOverview(data) {
    const d = (data && typeof data === "object") ? data : {};
    const sum = d.summary || {};
    const gu = d.global_usage || {};
    const services = Array.isArray(d.services) ? d.services : [];
    let activeShards = Number(gu.active_shards) || 0;
    let archivedShards = Number(gu.archived_shards) || 0;
    services.forEach((s) => {
      const u = (s && s.usage) || {};
      activeShards += Number(u.active_shards) || 0;
      archivedShards += Number(u.archived_shards) || 0;
    });
    if ($("logsSumUsed")) $("logsSumUsed").textContent = fmtSize(Number(sum.total_used_bytes) || 0);
    if ($("logsSumBudget")) $("logsSumBudget").textContent = `${Number(sum.total_budget_mb) || 0} / ${Number(sum.max_budget_cap_mb) || 256} MB`;
    if ($("logsSumShards")) $("logsSumShards").textContent = `${activeShards} / ${archivedShards}`;
    if ($("logsSumIsolated")) $("logsSumIsolated").textContent = String(Number(sum.isolated_count) || 0);
    const cap = Number(sum.max_budget_cap_mb) || 256;
    const used = Number(sum.total_budget_mb) || 0;
    const bar = $("logBudgetBar");
    if (bar) {
      const pct = Math.max(0, Math.min(100, cap > 0 ? (used / cap) * 100 : 0));
      bar.style.width = `${pct.toFixed(1)}%`;
      bar.className = "meter-fill" + (pct >= 90 ? " err" : (pct >= 70 ? " warn" : ""));
    }
    if ($("logBudgetText")) $("logBudgetText").textContent = `${t("logs_sum_budget")}: ${used} / ${cap} MB`;
    if ($("logGlobalUsage")) {
      $("logGlobalUsage").textContent = `${fmtSize(Number(gu.used_bytes) || 0)} · ${(Number(gu.active_shards) || 0) + (Number(gu.archived_shards) || 0)} ${L("分片", "shards")}`;
    }
    renderLogServicesPolicyTable(services);
  }
  function renderLogServicesPolicyTable(services) {
    const tbody = $("logServicesPolicyBody");
    if (!tbody) return;
    if (!services.length) { tbody.innerHTML = `<tr><td colspan="5" class="muted">-</td></tr>`; return; }
    tbody.innerHTML = services.map((s) => {
      const key = String(s.key || "");
      const rule = s.rule || {};
      const usage = s.usage || {};
      const live = s.live || {};
      const enabled = Boolean(rule.enabled);
      let stateBadge;
      if (!enabled) stateBadge = `<span class="badge">${esc(t("log_pol_state_shared"))}</span>`;
      else if (live.restart_pending) stateBadge = `<span class="badge warn">${esc(t("log_pol_state_restart"))}</span>`;
      else stateBadge = `<span class="badge ok">${esc(t("log_pol_state_isolated"))}</span>`;
      const nsLine = enabled ? esc(String(s.namespace || "")) : esc(L("共享默认命名空间", "shared default namespace"));
      const pills = [
        `${Number(rule.max_size_mb) || 0}M`,
        `${Number(rule.shard_size_mb) || 0}M × ${Number(rule.max_shards) || 0}`,
        rule.rotate_interval ? esc(String(rule.rotate_interval)) : "",
        rule.retention ? esc(String(rule.retention)) : "",
        esc(String(rule.max_level || "info")),
      ].filter(Boolean).map((p) => `<span class="log-policy-rule-pill">${p}</span>`).join("");
      const restartCls = live.restart_pending ? "btn btn-primary btn-sm" : "btn btn-secondary btn-sm";
      return `<tr>
        <td data-label="${esc(L("服务 / 单元", "Service / Unit"))}"><span class="mono">${esc(key)}</span><div class="muted mono" style="font-size:11px;">${esc(String(s.unit || ""))}</div></td>
        <td data-label="${esc(L("命名空间与实时状态", "Namespace & Live State"))}">${stateBadge}<div class="muted mono" style="font-size:11px;">${nsLine}${live.active_state ? " · " + esc(String(live.active_state)) : ""}</div></td>
        <td data-label="${esc(L("RAM 占用与分片", "RAM Usage & Shards"))}" class="mono">${esc(fmtSize(Number(usage.used_bytes) || 0))}<div class="muted" style="font-size:11px;">${(Number(usage.active_shards) || 0)}A / ${(Number(usage.archived_shards) || 0)}R</div></td>
        <td data-label="${esc(L("容量与分片规则", "Size & Sharding Rule"))}">${pills}</td>
        <td data-label="${esc(L("操作", "Actions"))}">
          <div class="row" style="gap:4px; flex-wrap:wrap;">
            <button type="button" class="btn btn-secondary btn-sm" data-log-act="edit" data-log-key="${esc(key)}">${esc(t("log_pol_act_edit"))}</button>
            <button type="button" class="btn btn-secondary btn-sm" data-log-act="logs" data-log-key="${esc(key)}">${esc(t("log_pol_act_logs"))}</button>
            <button type="button" class="btn btn-secondary btn-sm" data-log-act="rotate" data-log-key="${esc(key)}">${esc(t("log_pol_act_rotate"))}</button>
            <button type="button" class="btn btn-danger btn-sm" data-log-act="clear" data-log-key="${esc(key)}">${esc(t("log_pol_act_clear"))}</button>
            <button type="button" class="${restartCls}" data-log-act="restart" data-log-key="${esc(key)}">${esc(t("log_pol_act_restart"))}</button>
          </div>
        </td>
      </tr>`;
    }).join("");
  }
  $("logServicesPolicyBody").addEventListener("click", (e) => {
    const btn = e.target.closest("[data-log-act]");
    if (!btn) return;
    const key = btn.dataset.logKey;
    const act = btn.dataset.logAct;
    const svc = logPolicyServiceEntry(key);
    if (act === "edit") openLogPolicyModal(key);
    else if (act === "logs") {
      if ($("logNamespace") && svc) $("logNamespace").value = String(svc.namespace || "default");
      switchSubTab("console", "con-logs");
      loadLogs();
    }
    else if (act === "rotate") runLogMaint(svc ? String(svc.namespace || "default") : "default", "rotate");
    else if (act === "clear") runLogMaint(svc ? String(svc.namespace || "default") : "default", "clear");
    else if (act === "restart") restartLogService(key);
  });

  function updateLpBudgetHint() {
    const hint = $("lpBudgetHint");
    if (!hint) return;
    const d = (lastLogPolicyData && typeof lastLogPolicyData === "object") ? lastLogPolicyData : {};
    const g = (d.policy && d.policy.global) || {};
    const cap = Number((d.summary && d.summary.max_budget_cap_mb) || 256);
    const selfKey = $("lpServiceKey") ? $("lpServiceKey").value : "";
    let total = Number(g.max_size_mb) || 0;
    (Array.isArray(d.services) ? d.services : []).forEach((s) => {
      if (!s || s.key === selfKey) return;
      const r = s.rule || {};
      if (r.enabled) total += Number(r.max_size_mb) || 0;
    });
    total += Number($("lpMaxMb") && $("lpMaxMb").value) || 0;
    hint.textContent = `${t("log_pol_budget_hint")} ${total} / ${cap} MB`;
    hint.style.color = total > cap ? "var(--err-text)" : "";
  }
  function openLogPolicyModal(key) {
    const svc = logPolicyServiceEntry(key);
    if (!svc) return;
    const defaults = svc.defaults || {};
    const rule = (svc.rule && Object.keys(svc.rule).length) ? svc.rule : {
      enabled: true,
      max_size_mb: defaults.max_size_mb != null ? defaults.max_size_mb : 8,
      shard_size_mb: defaults.shard_size_mb != null ? defaults.shard_size_mb : 2,
      max_shards: defaults.max_shards != null ? defaults.max_shards : 6,
      rotate_interval: "", retention: "", max_level: "info", compress: true,
    };
    if ($("lpServiceKey")) $("lpServiceKey").value = key;
    if ($("modalLogPolicyTitle")) $("modalLogPolicyTitle").textContent = `${key} · ${t("log_pol_modal_title")}`;
    hideAlert("lpModalMsg");
    if ($("lpEnabled")) $("lpEnabled").checked = Boolean(rule.enabled);
    if ($("lpMaxMb")) $("lpMaxMb").value = String(rule.max_size_mb != null ? rule.max_size_mb : (defaults.max_size_mb != null ? defaults.max_size_mb : 8));
    if ($("lpShardMb")) $("lpShardMb").value = String(rule.shard_size_mb != null ? rule.shard_size_mb : (defaults.shard_size_mb != null ? defaults.shard_size_mb : 2));
    if ($("lpMaxShards")) $("lpMaxShards").value = String(rule.max_shards != null ? rule.max_shards : (defaults.max_shards != null ? defaults.max_shards : 6));
    if ($("lpRotate")) $("lpRotate").value = rule.rotate_interval || "";
    if ($("lpRetention")) $("lpRetention").value = rule.retention || "";
    if ($("lpLevel")) $("lpLevel").value = rule.max_level || "info";
    if ($("lpCompress")) $("lpCompress").checked = rule.compress !== false;
    updateLpBudgetHint();
    openModal("modalLogPolicy");
  }
  $("lpMaxMb").addEventListener("input", updateLpBudgetHint);
  $("lpEnabled").addEventListener("change", updateLpBudgetHint);
  $("btnCloseLogPolicyModal").addEventListener("click", () => window._closeAllModals());
  $("btnCancelLogPolicyModal").addEventListener("click", () => window._closeAllModals());

  function buildFullLogPolicy(globalOverride, serviceKey, serviceRule) {
    const d = (lastLogPolicyData && typeof lastLogPolicyData === "object") ? lastLogPolicyData : {};
    const cur = (d.policy && d.policy.global) || {};
    const policy = {
      schema_version: 1,
      global: globalOverride || {
        max_size_mb: Number(cur.max_size_mb) || 24,
        shard_size_mb: Number(cur.shard_size_mb) || 4,
        max_shards: Number(cur.max_shards) || 16,
        rotate_interval: cur.rotate_interval || "",
        retention: cur.retention || "",
        max_level: cur.max_level || "info",
        compress: cur.compress !== false,
      },
      services: {},
    };
    (Array.isArray(d.services) ? d.services : []).forEach((s) => {
      if (!s || !s.key) return;
      if (serviceKey && s.key === serviceKey) return;
      const r = s.rule || {};
      if (Object.keys(r).length) {
        policy.services[s.key] = {
          enabled: Boolean(r.enabled),
          max_size_mb: Number(r.max_size_mb) || 0,
          shard_size_mb: Number(r.shard_size_mb) || 0,
          max_shards: Number(r.max_shards) || 0,
          rotate_interval: r.rotate_interval || "",
          retention: r.retention || "",
          max_level: r.max_level || "info",
          compress: r.compress !== false,
        };
      }
    });
    if (serviceKey && serviceRule) policy.services[serviceKey] = serviceRule;
    return policy;
  }
  $("btnSaveLogGlobal").addEventListener("click", async () => {
    hideAlert("logPolicyMsg");
    const g = {
      max_size_mb: Number($("logGlobMaxMb").value) || 0,
      shard_size_mb: Number($("logGlobShardMb").value) || 0,
      max_shards: Number($("logGlobMaxShards").value) || 0,
      rotate_interval: $("logGlobRotate").value || "",
      retention: $("logGlobRetention").value || "",
      max_level: $("logGlobLevel").value || "info",
      compress: Boolean($("logGlobCompress").checked),
    };
    try {
      const res = await api("/api/logs/policy", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(buildFullLogPolicy(g, null, null)),
      });
      lastLogPolicyData = res;
      renderLogPolicyOverview(res);
      fillLogGlobalForm(res);
      showAlert("logPolicyMsg", "ok", t("log_pol_saved"));
    } catch (e) { showAlert("logPolicyMsg", "err", e.message); }
  });
  $("btnSaveServiceLogPolicy").addEventListener("click", async () => {
    const key = $("lpServiceKey") ? $("lpServiceKey").value : "";
    if (!key) return;
    hideAlert("lpModalMsg");
    const rule = {
      enabled: Boolean($("lpEnabled").checked),
      max_size_mb: Number($("lpMaxMb").value) || 0,
      shard_size_mb: Number($("lpShardMb").value) || 0,
      max_shards: Number($("lpMaxShards").value) || 0,
      rotate_interval: $("lpRotate").value || "",
      retention: $("lpRetention").value || "",
      max_level: $("lpLevel").value || "info",
      compress: Boolean($("lpCompress").checked),
    };
    try {
      const res = await api("/api/logs/policy", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(buildFullLogPolicy(null, key, rule)),
      });
      lastLogPolicyData = res;
      renderLogPolicyOverview(res);
      fillLogGlobalForm(res);
      window._closeAllModals();
      const pending = Array.isArray(res.restart_pending_services) && res.restart_pending_services.includes(key);
      showAlert("logPolicyMsg", pending ? "warn" : "ok",
        pending ? tf("log_pol_saved_restart", { service: key }) : t("log_pol_saved"));
    } catch (e) { showAlert("lpModalMsg", "err", e.message); }
  });

  async function runLogMaint(target, action) {
    if (action === "clear") {
      const ok = await confirmAction({
        title: t("log_pol_clear_title"),
        message: t("log_pol_clear_confirm"),
        confirmText: t("log_pol_clear_all"),
        danger: true,
      });
      if (!ok) return;
    }
    try {
      const res = await api("/api/logs/maintenance", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: String(target || "all"), action: String(action || "rotate") }),
      });
      if (res && res.overview) {
        lastLogPolicyData = res.overview;
        renderLogPolicyOverview(res.overview);
      }
      showToast("ok", action === "clear" ? t("log_pol_cleared") : t("log_pol_rotated"));
      if (activeTab === "console" && activeSub.console === "con-logs") loadLogs();
    } catch (e) {
      showAlert("logPolicyMsg", "err", e.message);
      showToast("err", e.message);
    }
  }
  $("btnLogRotateAll").addEventListener("click", () => runLogMaint("all", "rotate"));
  $("btnLogClearAll").addEventListener("click", () => runLogMaint("all", "clear"));
  $("btnLogRotateDefault").addEventListener("click", () => runLogMaint("default", "rotate"));
  $("btnLogClearDefault").addEventListener("click", () => runLogMaint("default", "clear"));
  $("btnRefreshLogPolicy").addEventListener("click", () => loadLogPolicy(false));

  async function restartLogService(key) {
    const isWeb = key === "appliance-web";
    const ok = await confirmAction({
      title: t("log_pol_restart_title"),
      message: isWeb ? t("log_pol_restart_web_confirm") : t("log_pol_restart_confirm"),
      confirmText: t("log_pol_act_restart"),
      danger: false,
    });
    if (!ok) return;
    try {
      const res = await api("/api/logs/policy/restart-unit", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ service: String(key || "") }),
      });
      showToast("ok", t("log_pol_restart_done"));
      if (res && res.overview) { lastLogPolicyData = res.overview; renderLogPolicyOverview(res.overview); }
      else loadLogPolicy(false);
    } catch (e) { showToast("err", e.message); }
  }

  // ==================== 6. BACKUP, IMAGES, SSH & MAINTENANCE ====================
  async function loadUsbHistory() {
    hideAlert("usbHistMsg");
    const tbody = $("usbHistBody");
    if (!tbody) return;
    try {
      const r = await api("/api/backup/history");
      const items = r.items || [];
      tbody.innerHTML = items.length ? items.map((it) => `
        <tr>
          <td data-label="${esc(L("快照文件名", "Snapshot"))}" class="mono">${esc(it.name)}</td>
          <td data-label="${esc(L("大小", "Size"))}" class="mono">${fmtSize(it.size || 0)}</td>
          <td data-label="${esc(L("归档时间", "Saved At"))}" class="mono muted" style="font-size:11.5px;">${esc(it.mtime || "-")}</td>
          <td class="no-label">
            <button type="button" class="btn btn-secondary btn-sm" onclick="window._rollbackUsbHistory('${escJsStr(it.name)}')">${L("回滚到此版本", "Rollback")}</button>
          </td>
        </tr>
      `).join("") : `<tr><td colspan="4" class="muted">${L("U 盘 /v2/history/ 暂无历史快照。", "No local USB history snapshots yet.")}</td></tr>`;
    } catch (e) {
      showAlert("usbHistMsg", "err", e.message || L("读取 U 盘历史快照失败", "Failed to load USB history."));
    }
  }
  if ($("btnRefreshUsbHist")) $("btnRefreshUsbHist").addEventListener("click", loadUsbHistory);

  window._rollbackUsbHistory = async (filename) => {
    if (!(await confirmAction({
      message: { zh: `确认将 U 盘 /v2/state.tar.gz 回滚到历史快照「${filename}」？`, en: `Roll back USB /v2/state.tar.gz to snapshot "${filename}"?` },
      confirmText: { zh: "回滚", en: "Roll back" },
    }))) return;
    hideAlert("usbHistMsg");
    try {
      const r = await api("/api/backup/history/rollback", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ filename }),
      });
      showAlert("usbHistMsg", "ok", r.message);
      loadUsbHistory();
      if (await confirmAction({
        title: { zh: "重启以生效", en: "Reboot to activate" },
        message: { zh: "历史快照已写入 U 盘！是否立即重启以生效？", en: "Snapshot staged to USB! Reboot now to activate?" },
        confirmText: { zh: "立即重启", en: "Reboot now" },
        danger: false,
      })) {
        await api("/api/system/reboot", { method: "POST" });
      }
    } catch (e) { showAlert("usbHistMsg", "err", e.message); }
  };

  async function loadSystemBackupTab() {
    try {
      const diff = await api("/api/persistence/diff");
      const box = $("unsavedDiffBox");
      if (diff.has_unsaved) {
        const lines = [];
        if ((diff.added || []).length) lines.push("Added: " + diff.added.join(", "));
        if ((diff.modified || []).length) lines.push("Modified: " + diff.modified.join(", "));
        if ((diff.removed || []).length) lines.push("Removed: " + diff.removed.join(", "));
        box.textContent = `Unsaved changes (${diff.count}): ` + lines.join(" | ");
      } else {
        box.textContent = "All Tier 1 configuration files match the last saved USB snapshot.";
      }
    } catch (e) { showAlert("backupMsg", "err", e.message || "Failed to check unsaved diff."); }
    loadUsbHistory();
    loadSshKeys();
    loadUsbPmStatus();
    try {
      const rb = await api("/api/backup/remote");
      renderRemoteBackupOverview(rb, false);
    } catch (e) { showAlert("rbMsg", "err", e.message || "Failed to load remote backup config."); }
    try {
      const vd = await api("/api/vms/list");
      const imgs = vd.templates || [];
      $("imgTableBody").innerHTML = imgs.length ? imgs.map((im) => `
        <tr>
          <td data-label="Image Name" class="mono">${esc(im.name)}</td>
          <td data-label="Format" class="mono">${esc(im.format)}</td>
          <td data-label="Size" class="mono">${fmtSize(im.size)}</td>
          <td data-label="Actions" class="no-label">
            <a class="btn btn-secondary btn-sm" href="/api/images/download?name=${encodeURIComponent(im.name)}">Download</a>
          </td>
        </tr>
      `).join("") : '<tr><td colspan="4" class="muted">No VM disk images currently in /run/vm.</td></tr>';
    } catch (e) { showAlert("imgMsg", "err", e.message || "Failed to load VM disk images."); }
  }
  $("btnRefreshDiff").addEventListener("click", loadSystemBackupTab);
  $("btnRefreshImages").addEventListener("click", loadSystemBackupTab);

  // --- RouterOS v7 eBGP Companion Script Generator (.rsc) ---
  let lastRosScriptFilename = "routeros-v7-bird-lan-direct.rsc";
  async function generateRosScript() {
    hideAlert("rosScriptMsg");
    const btn = $("btnGenRosScript");
    if (btn) btn.disabled = true;
    try {
      const r = await api("/api/bird/ros-script", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mode: ($("rosMode") && $("rosMode").value) || "lan-direct",
          lan_ip: ($("rosLanIp") && $("rosLanIp").value || "").trim(),
          transit_ros_cidr: ($("rosTrCidr") && $("rosTrCidr").value || "10.254.0.1/30").trim(),
          transit_host_ip: ($("rosTrHost") && $("rosTrHost").value || "10.254.0.2").trim(),
          transit_iface: ($("rosTrIf") && $("rosTrIf").value || "ether3").trim(),
          wan_iface: ($("rosWanIf") && $("rosWanIf").value || "ether1").trim(),
          wan_gw: ($("rosWanGw") && $("rosWanGw").value || "").trim(),
        }),
      });
      lastRosScriptFilename = r.filename || "routeros-v7-bird.rsc";
      if ($("rosLanIp") && r.params && r.params.lan_ip) $("rosLanIp").value = r.params.lan_ip;
      if ($("rosScriptOut")) $("rosScriptOut").value = r.script || "";
    } catch (e) {
      showAlert("rosScriptMsg", "err", e.message);
    } finally {
      if (btn) btn.disabled = false;
    }
  }
  if ($("btnOpenRosScript")) {
    $("btnOpenRosScript").addEventListener("click", () => {
      if ($("rosLanIp") && !$("rosLanIp").value.trim() && $("birdGenNextHop") && $("birdGenNextHop").value.trim()) {
        $("rosLanIp").value = $("birdGenNextHop").value.trim();
      }
      openModal("modalBirdRosScript");
      generateRosScript();
    });
  }
  if ($("btnGenRosScript")) $("btnGenRosScript").addEventListener("click", generateRosScript);
  if ($("rosMode")) $("rosMode").addEventListener("change", generateRosScript);
  if ($("btnCopyRosScript")) {
    $("btnCopyRosScript").addEventListener("click", async () => {
      const txt = ($("rosScriptOut") && $("rosScriptOut").value) || "";
      if (!txt) return;
      const ok = await copyText(txt);
      if (ok) {
        showAlert("rosScriptMsg", "ok", L("RouterOS v7 脚本已复制到剪贴板。", "RouterOS v7 script copied to clipboard."));
        showToast("ok", L("RouterOS v7 脚本已复制到剪贴板。", "RouterOS v7 script copied to clipboard."), 2400);
      } else {
        showAlert("rosScriptMsg", "warn", L("无法自动复制，请手动选中复制。", "Copy failed; please select and copy manually."));
      }
    });
  }
  if ($("btnDlRosScript")) {
    $("btnDlRosScript").addEventListener("click", () => {
      const txt = ($("rosScriptOut") && $("rosScriptOut").value) || "";
      if (!txt) return;
      const blob = new Blob([txt], { type: "text/plain;charset=utf-8" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = lastRosScriptFilename;
      document.body.appendChild(a);
      a.click();
      setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
    });
  }

  let fbAutoRebootTimer = null;
  function clearFbAutoReboot() {
    if (fbAutoRebootTimer) { clearTimeout(fbAutoRebootTimer); fbAutoRebootTimer = null; }
  }
  async function triggerPostRestoreReboot(msgId) {
    clearFbAutoReboot();
    if ($("fbRestoreRebootBar")) $("fbRestoreRebootBar").classList.add("hidden");
    try {
      await api("/api/system/reboot", { method: "POST" });
      showAlert(
        msgId,
        "ok",
        L("宿主机正在重启并加载备份配置（含原密码与镜像），约 20–40 秒后刷新页面并使用原密码登录。",
          "Host is rebooting to activate the restored configuration (and original password). Refresh in ~20–40 seconds to sign in.")
      );
    } catch (e) {
      showAlert(msgId, "err", e.message || L("触发重启失败，请手动重启设备。", "Failed to trigger reboot."));
    }
  }
  if ($("btnFbRebootNow")) $("btnFbRebootNow").addEventListener("click", () => triggerPostRestoreReboot("fbRestoreMsg"));
  if ($("btnFbRebootCancel")) {
    $("btnFbRebootCancel").addEventListener("click", () => {
      clearFbAutoReboot();
      if ($("fbRestoreRebootBar")) $("fbRestoreRebootBar").classList.add("hidden");
      showAlert(
        "fbRestoreMsg",
        "ok",
        L("已取消自动重启。备份已写入持久化分区，无需设置密码；如需继续上传虚拟机镜像可完成后点击重启。",
          "Auto-reboot cancelled. Backup is staged on persistence (no password setup needed); reboot whenever ready.")
      );
    });
  }

  // Audit E-08 (was P2-5): when the encryption checkbox is set, mint a
  // one-time export token (passphrase sent via header, never in the URL) and
  // append it to the download URL so the <a> navigation can consume it.
  async function getExportTokenIfNeeded() {
    const chk = $("exportEncryptChk");
    if (!chk || !chk.checked) return "";
    const pw = await promptAction({
      title: { zh: "加密备份导出", en: "Encrypted backup export" },
      message: { zh: "将使用 openssl AES-256（PBKDF2）加密导出包。请设置口令并妥善保存——忘记口令将无法恢复备份。", en: "The export will be encrypted with openssl AES-256 (PBKDF2). Set a passphrase and keep it safe — a lost passphrase means an unrecoverable backup." },
      label: { zh: "加密口令（至少 8 位）", en: "Passphrase (min 8 chars)" },
      placeholder: "••••••••",
    });
    if (!pw || pw.length < 8) {
      showAlert("backupMsg", "err", L("已取消导出或口令不足 8 位。", "Export cancelled or passphrase shorter than 8 characters."));
      return null;
    }
    try {
      const r = await api("/api/backup/export-token", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Backup-Passphrase": pw },
        body: JSON.stringify({}),
      });
      return (r && r.token) || null;
    } catch (e) {
      showAlert("backupMsg", "err", e.message);
      return null;
    }
  }

  async function triggerBackupDownload(includeImages, encrypt) {
    let url = includeImages ? "/api/backup/export?include_images=1" : "/api/backup/export?include_images=0";
    if (encrypt) {
      const tok = await getExportTokenIfNeeded();
      if (tok === null) return;
      if (tok) url += "&token=" + encodeURIComponent(tok);
    }
    if (includeImages) {
      showToast("ok", L("正在流式打包配置文件与虚拟机镜像，请等待浏览器开始下载…", "Streaming configuration + VM disk images; download will start shortly..."), 5000);
    }
    const a = document.createElement("a");
    a.href = url;
    document.body.appendChild(a);
    a.click();
    setTimeout(() => a.remove(), 500);
  }
  if ($("btnExportBackup")) {
    $("btnExportBackup").addEventListener("click", async () => {
      const btn = $("btnExportBackup");
      btn.disabled = true;
      try {
        const info = await api("/api/backup/export-info");
        const imgs = (info && info.images) || [];
        const encOn = !!($("exportEncryptChk") && $("exportEncryptChk").checked);
        if (!imgs.length) {
          window._closeAllModals();
          await triggerBackupDownload(false, encOn);
          return;
        }
        const totalStr = fmtSize(info.total_size || 0);
        if ($("exportVmImgList")) {
          $("exportVmImgList").innerHTML = imgs.map((im) =>
            `<div class="row-between" style="padding:3px 0; border-bottom:1px solid var(--border);"><span>${esc(im.name)}</span><span class="muted">${esc(fmtSize(im.size))}</span></div>`
          ).join("") + `<div class="row-between" style="padding-top:6px; font-weight:600;"><span>${L("镜像总体积", "Total VM Image Size")}</span><span>${esc(totalStr)}</span></div>`;
        }
        openModal("modalExportBackup");
      } catch (_) {
        await triggerBackupDownload(false, false);
      } finally {
        btn.disabled = false;
      }
    });
  }
  if ($("btnExportCfgOnly")) {
    $("btnExportCfgOnly").addEventListener("click", async () => {
      const encOn = !!($("exportEncryptChk") && $("exportEncryptChk").checked);
      window._closeAllModals();
      await triggerBackupDownload(false, encOn);
    });
  }
  if ($("btnExportWithImgs")) {
    $("btnExportWithImgs").addEventListener("click", async () => {
      const encOn = !!($("exportEncryptChk") && $("exportEncryptChk").checked);
      window._closeAllModals();
      await triggerBackupDownload(true, encOn);
    });
  }

  // Audit E-08 (was P2-5): make uploadRestoreArchive async so an encrypted
  // backup (APPLNC1 envelope) can prompt for its passphrase before sending.
  async function uploadRestoreArchive(fileInputId, msgId, progWrapId, progBarId, progTextId) {
    hideAlert(msgId);
    const inp = $(fileInputId);
    if (!inp.files || !inp.files.length) return showAlert(msgId, "err", L("请先选择备份归档文件（.tar.gz）。", "Select a backup archive (.tar.gz) first."));
    const isPreInit = !appStatus || !appStatus.initialized;
    const file = inp.files[0];
    // Detect the openssl envelope magic ("APPLNC1\n") in the first 8 bytes.
    let uploadPassphrase = "";
    try {
      const headBuf = new Uint8Array(await file.slice(0, 8).arrayBuffer());
      const magic = [0x41, 0x50, 0x50, 0x4c, 0x4e, 0x43, 0x31, 0x0a]; // APPLNC1\n
      if (magic.every((b, i) => headBuf[i] === b)) {
        uploadPassphrase = (await promptAction({
          title: { zh: "备份已加密", en: "Backup is encrypted" },
          message: { zh: "该备份使用 openssl AES-256 加密，请输入解密口令。", en: "This backup is encrypted with openssl AES-256. Enter the decryption passphrase." },
          label: { zh: "解密口令", en: "Passphrase" },
          placeholder: "••••••••",
        })) || "";
        if (!uploadPassphrase) return;
      }
    } catch (_) { /* unreadable head → treat as plaintext */ }
    if (progWrapId && $(progWrapId)) { $(progWrapId).classList.remove("hidden"); $(progBarId).style.width = "0%"; }
    const xhr = new XMLHttpRequest();
    xhr.open("PUT", "/api/backup/restore", true);
    if (uploadPassphrase) xhr.setRequestHeader("X-Backup-Passphrase", uploadPassphrase);
    xhr.upload.onprogress = (e) => {
      if (progWrapId && $(progWrapId) && e.lengthComputable) {
        const pct = Math.round((e.loaded / e.total) * 100);
        $(progBarId).style.width = pct + "%";
        $(progTextId).textContent = L(
          `正在上传备份包：${pct}%（${fmtSize(e.loaded)} / ${fmtSize(e.total)}）`,
          `Uploading backup archive: ${pct}% (${fmtSize(e.loaded)} / ${fmtSize(e.total)})`
        );
      }
    };
    xhr.onload = async () => {
      if (progWrapId && $(progWrapId)) $(progWrapId).classList.add("hidden");
      if (handleUnauthorizedStatus(xhr.status)) return;
      let d = {}; try { d = JSON.parse(xhr.responseText); } catch (_) {}
      if (xhr.status >= 200 && xhr.status < 300) {
        inp.value = "";
        const imgList = (d.images || []).map((x) => x.name);
        const imgTxt = imgList.length
          ? L(`，并恢复 ${imgList.length} 个虚拟机镜像（${imgList.join(", ")}）`, ` and ${imgList.length} VM image(s) (${imgList.join(", ")})`)
          : "";
        if (isPreInit) {
          if ($("btnFirstBoot")) $("btnFirstBoot").disabled = true;
          if ($("fbRestoreRebootBar")) $("fbRestoreRebootBar").classList.remove("hidden");
          const deadlineMs = Date.now() + 4000;
          const tickCd = () => {
            const secs = Math.max(0, Math.ceil((deadlineMs - Date.now()) / 1000));
            if (secs <= 0) {
              triggerPostRestoreReboot(msgId);
              return;
            }
            showAlert(
              msgId,
              "ok",
              L(`已导入 ${d.file_count} 项配置${imgTxt}至持久化分区，将自动跳过密码设置并在 ${secs} 秒后重启以载入备份配置…`,
                `Imported ${d.file_count} config file(s)${imgTxt}. Skipping password setup — rebooting in ${secs}s to activate restored backup...`)
            );
            fbAutoRebootTimer = setTimeout(tickCd, 500);
          };
          clearFbAutoReboot();
          tickCd();
        } else {
          showAlert(
            msgId,
            "ok",
            L(`已校验并写入 ${d.file_count} 项配置${imgTxt}至持久化分区。`,
              `Validated & staged ${d.file_count} config file(s)${imgTxt} to persistence.`)
          );
          if (await confirmAction({
            title: { zh: "重启以载入配置", en: "Reboot to load config" },
            message: { zh: "备份包已恢复到持久化分区！是否立即重启以完整载入配置？", en: "Backup imported to persistence! Reboot now to activate?" },
            confirmText: { zh: "立即重启", en: "Reboot now" },
            danger: false,
          })) {
            await api("/api/system/reboot", { method: "POST" });
          }
        }
      } else showAlert(msgId, "err", d.error || `Restore failed (${xhr.status})`);
    };
    xhr.onerror = () => { if (progWrapId && $(progWrapId)) $(progWrapId).classList.add("hidden"); showAlert(msgId, "err", L("上传中断，请重试。", "Upload interrupted.")); };
    xhr.send(file);
  }
  $("btnRestore").addEventListener("click", () => uploadRestoreArchive("restoreFile", "backupMsg", "restoreProgWrap", "restoreProgBar", "restoreProgText"));
  $("btnFbRestore").addEventListener("click", () => uploadRestoreArchive("fbRestoreFile", "fbRestoreMsg", "fbRestoreProgWrap", "fbRestoreProgBar", "fbRestoreProgText"));

  // --- Remote Configuration Backup (WebDAV / Cloudflare R2-S3 / Custom HTTP) ---
  function syncRemoteBackupPanes() {
    const prov = ($("rbProvider") && $("rbProvider").value) || "webdav";
    if ($("rbPaneWebdav")) $("rbPaneWebdav").classList.toggle("hidden", prov !== "webdav");
    if ($("rbPaneS3")) $("rbPaneS3").classList.toggle("hidden", prov !== "s3");
    if ($("rbPaneHttp")) $("rbPaneHttp").classList.toggle("hidden", prov !== "http");
    if ($("rbPaneRsync")) $("rbPaneRsync").classList.toggle("hidden", prov !== "rsync");
    if ($("btnRbList")) $("btnRbList").classList.toggle("hidden", prov === "http");
    const hm = ($("rbHttpMethod") && $("rbHttpMethod").value) || "PUT";
    const bm = ($("rbHttpBodyMode") && $("rbHttpBodyMode").value) || "raw";
    if ($("rbHttpBodyWrap")) $("rbHttpBodyWrap").classList.toggle("hidden", hm !== "POST");
    if ($("rbHttpFieldWrap")) $("rbHttpFieldWrap").classList.toggle("hidden", !(hm === "POST" && bm === "multipart"));
    const auth = ($("rbHttpAuth") && $("rbHttpAuth").value) || "none";
    if ($("rbHttpBearerWrap")) $("rbHttpBearerWrap").classList.toggle("hidden", auth !== "bearer");
    if ($("rbHttpBasicWrap")) $("rbHttpBasicWrap").classList.toggle("hidden", auth !== "basic");
    if ($("rbHttpHeaderWrap")) $("rbHttpHeaderWrap").classList.toggle("hidden", auth !== "header");
    if ($("rbKeepCount") && $("rbNameMode")) {
      $("rbKeepCount").disabled = $("rbNameMode").value === "fixed" || prov === "http" || prov === "rsync";
    }
  }

  function collectRemoteBackupPayload() {
    return {
      enabled: !!($("rbEnabled") && $("rbEnabled").checked),
      provider: ($("rbProvider") && $("rbProvider").value) || "webdav",
      schedule: ($("rbSchedule") && $("rbSchedule").value) || "disabled",
      filename_mode: ($("rbNameMode") && $("rbNameMode").value) || "timestamped",
      keep_count: Number(($("rbKeepCount") && $("rbKeepCount").value) || 0),
      tls_verify: !!($("rbTlsVerify") && $("rbTlsVerify").checked),
      webdav_url: ($("rbWebdavUrl") && $("rbWebdavUrl").value || "").trim(),
      webdav_username: ($("rbWebdavUser") && $("rbWebdavUser").value || "").trim(),
      webdav_password: ($("rbWebdavPass") && $("rbWebdavPass").value) || "",
      s3_endpoint: ($("rbS3Endpoint") && $("rbS3Endpoint").value || "").trim(),
      s3_bucket: ($("rbS3Bucket") && $("rbS3Bucket").value || "").trim(),
      s3_region: ($("rbS3Region") && $("rbS3Region").value || "auto").trim(),
      s3_prefix: ($("rbS3Prefix") && $("rbS3Prefix").value || "").trim(),
      s3_access_key: ($("rbS3Ak") && $("rbS3Ak").value || "").trim(),
      s3_secret_key: ($("rbS3Sk") && $("rbS3Sk").value) || "",
      http_url: ($("rbHttpUrl") && $("rbHttpUrl").value || "").trim(),
      http_method: ($("rbHttpMethod") && $("rbHttpMethod").value) || "PUT",
      http_body_mode: ($("rbHttpBodyMode") && $("rbHttpBodyMode").value) || "raw",
      http_field_name: ($("rbHttpField") && $("rbHttpField").value || "file").trim(),
      http_auth_type: ($("rbHttpAuth") && $("rbHttpAuth").value) || "none",
      http_username: ($("rbHttpUser") && $("rbHttpUser").value || "").trim(),
      http_password: ($("rbHttpPass") && $("rbHttpPass").value) || "",
      http_token: ($("rbHttpToken") && $("rbHttpToken").value) || "",
      http_header_name: ($("rbHttpHName") && $("rbHttpHName").value || "X-API-Key").trim(),
      http_header_value: ($("rbHttpHVal") && $("rbHttpHVal").value) || "",
      rsync_target: ($("rbRsyncTarget") && $("rbRsyncTarget").value || "").trim(),
      rsync_ssh_port: Number(($("rbRsyncSshPort") && $("rbRsyncSshPort").value) || 22),
      rsync_ssh_key: ($("rbRsyncSshKey") && $("rbRsyncSshKey").value || "").trim(),
      rsync_compress: !!($("rbRsyncCompress") && $("rbRsyncCompress").checked),
      // Audit E-08 (was P2-5): optional openssl envelope encryption
      encrypt: !!($("rbEncrypt") && $("rbEncrypt").checked),
      encryption_passphrase: ($("rbEncryptPass") && $("rbEncryptPass").value) || "",
    };
  }

  function renderRemoteBackupOverview(data, forceHydrate) {
    lastRbOverview = data || lastRbOverview;
    const cfg = (data && data.config) || {};
    const ss = (data && data.schedule_status) || {};
    const hs = cfg.has_secrets || {};
    const keptPh = L("已保存（留空保持不变）", "Saved (leave blank to keep)");

    if (!rbFormHydrated || forceHydrate) {
      rbFormHydrated = true;
      if ($("rbEnabled")) $("rbEnabled").checked = !!cfg.enabled;
      if ($("rbProvider")) $("rbProvider").value = cfg.provider || "webdav";
      if ($("rbSchedule")) $("rbSchedule").value = cfg.schedule || "disabled";
      if ($("rbNameMode")) $("rbNameMode").value = cfg.filename_mode || "timestamped";
      if ($("rbKeepCount")) $("rbKeepCount").value = String(cfg.keep_count ?? 7);
      if ($("rbTlsVerify")) $("rbTlsVerify").checked = cfg.tls_verify !== false;
      if ($("rbWebdavUrl")) $("rbWebdavUrl").value = cfg.webdav_url || "";
      if ($("rbWebdavUser")) $("rbWebdavUser").value = cfg.webdav_username || "";
      if ($("rbWebdavPass")) { $("rbWebdavPass").value = ""; $("rbWebdavPass").placeholder = hs.webdav_password ? keptPh : ""; }
      if ($("rbS3Endpoint")) $("rbS3Endpoint").value = cfg.s3_endpoint || "";
      if ($("rbS3Bucket")) $("rbS3Bucket").value = cfg.s3_bucket || "";
      if ($("rbS3Region")) $("rbS3Region").value = cfg.s3_region || "auto";
      if ($("rbS3Prefix")) $("rbS3Prefix").value = cfg.s3_prefix || "debian-kvm/";
      if ($("rbS3Ak")) $("rbS3Ak").value = cfg.s3_access_key || "";
      if ($("rbS3Sk")) { $("rbS3Sk").value = ""; $("rbS3Sk").placeholder = hs.s3_secret_key ? keptPh : ""; }
      if ($("rbHttpUrl")) $("rbHttpUrl").value = cfg.http_url || "";
      if ($("rbHttpMethod")) $("rbHttpMethod").value = cfg.http_method || "PUT";
      if ($("rbHttpBodyMode")) $("rbHttpBodyMode").value = cfg.http_body_mode || "raw";
      if ($("rbHttpField")) $("rbHttpField").value = cfg.http_field_name || "file";
      if ($("rbHttpAuth")) $("rbHttpAuth").value = cfg.http_auth_type || "none";
      if ($("rbHttpUser")) $("rbHttpUser").value = cfg.http_username || "";
      if ($("rbHttpPass")) { $("rbHttpPass").value = ""; $("rbHttpPass").placeholder = hs.http_password ? keptPh : ""; }
      if ($("rbHttpToken")) { $("rbHttpToken").value = ""; $("rbHttpToken").placeholder = hs.http_token ? keptPh : ""; }
      if ($("rbHttpHName")) $("rbHttpHName").value = cfg.http_header_name || "X-API-Key";
      if ($("rbHttpHVal")) { $("rbHttpHVal").value = ""; $("rbHttpHVal").placeholder = hs.http_header_value ? keptPh : ""; }
      if ($("rbRsyncTarget")) $("rbRsyncTarget").value = cfg.rsync_target || "";
      if ($("rbRsyncSshPort")) $("rbRsyncSshPort").value = String(cfg.rsync_ssh_port ?? 22);
      if ($("rbRsyncSshKey")) $("rbRsyncSshKey").value = cfg.rsync_ssh_key || "";
      if ($("rbRsyncCompress")) $("rbRsyncCompress").checked = cfg.rsync_compress !== false;
      if ($("rbEncrypt")) {
        $("rbEncrypt").checked = !!cfg.encrypt;
        const ep = $("rbEncryptPass");
        if (ep) {
          ep.style.display = cfg.encrypt ? "" : "none";
          ep.value = "";
          ep.placeholder = hs.encryption_passphrase ? keptPh : "";
        }
      }
      syncRemoteBackupPanes();
    }

    if ($("rbStateBadge")) {
      const on = !!cfg.enabled;
      const provTag = (cfg.provider || "webdav").toUpperCase();
      $("rbStateBadge").textContent = on ? `${provTag}${ss.active ? " · " + L("定时", "timer") : ""}` : L("未启用", "disabled");
      $("rbStateBadge").className = "badge " + (on ? "ok" : "warn");
    }
    if ($("rbMeta")) {
      const parts = [];
      if (ss.active && ss.next_trigger) parts.push(L("下次: ", "Next: ") + ss.next_trigger);
      if (ss.last_run) {
        const lr = ss.last_run;
        parts.push(
          lr.ok
            ? L("上次: ", "Last: ") + (lr.ran_at || "-") + " (" + fmtSize(lr.size || 0) + ")"
            : L("上次失败: ", "Last err: ") + (lr.error || "failed")
        );
      }
      $("rbMeta").textContent = parts.join(" · ");
    }
  }

  ["rbProvider", "rbHttpMethod", "rbHttpBodyMode", "rbHttpAuth", "rbNameMode"].forEach((id) => {
    if ($(id)) $(id).addEventListener("change", syncRemoteBackupPanes);
  });

  // Audit E-08: show/hide the passphrase field with the encryption checkbox.
  if ($("rbEncrypt")) {
    $("rbEncrypt").addEventListener("change", () => {
      const ep = $("rbEncryptPass");
      if (ep) ep.style.display = $("rbEncrypt").checked ? "" : "none";
    });
  }

  // Audit E-14 (was P3-8): one-click dedicated ed25519 keypair for rsync SSH.
  if ($("btnRbGenKey")) {
    $("btnRbGenKey").addEventListener("click", async () => {
      hideAlert("rbMsg");
      const btn = $("btnRbGenKey"); btn.disabled = true;
      try {
        const r = await api("/api/backup/remote/genkey", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
        if ($("rbRsyncSshKey")) $("rbRsyncSshKey").value = r.private_key_path || "/etc/appliance/rsync-ssh/id_ed25519";
        const pubEl = $("rbGenKeyPub");
        if (pubEl && r.public_key) {
          pubEl.textContent = r.public_key;
          pubEl.classList.remove("hidden");
        }
        showAlert("rbMsg", "ok", L(
          `密钥已生成。请把下面的公钥追加到远端主机的 ~/.ssh/authorized_keys：\n${r.public_key}`,
          `Key generated. Append this public key to the remote host's ~/.ssh/authorized_keys:\n${r.public_key}`,
        ));
      } catch (e) { showAlert("rbMsg", "err", e.message); }
      finally { btn.disabled = false; }
    });
  }

  if ($("btnRbSave")) {
    $("btnRbSave").addEventListener("click", async () => {
      hideAlert("rbMsg");
      const btn = $("btnRbSave"); btn.disabled = true;
      try {
        const r = await api("/api/backup/remote/config", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify(collectRemoteBackupPayload()),
        });
        renderRemoteBackupOverview(r, true);
        showAlert("rbMsg", "ok", r.message);
        refreshOverview();
      } catch (e) { showAlert("rbMsg", "err", e.message); }
      finally { btn.disabled = false; }
    });
  }

  if ($("btnRbTest")) {
    $("btnRbTest").addEventListener("click", async () => {
      hideAlert("rbMsg");
      const btn = $("btnRbTest"); btn.disabled = true;
      try {
        const r = await api("/api/backup/remote/test", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify(collectRemoteBackupPayload()),
        });
        showAlert("rbMsg", "ok", r.message);
      } catch (e) { showAlert("rbMsg", "err", e.message); }
      finally { btn.disabled = false; }
    });
  }

  if ($("btnRbPush")) {
    $("btnRbPush").addEventListener("click", async () => {
      hideAlert("rbMsg");
      const btn = $("btnRbPush"); btn.disabled = true;
      const orig = btn.textContent;
      btn.textContent = L("上传中...", "Uploading...");
      try {
        const r = await api("/api/backup/remote/push", { method: "POST" });
        showAlert("rbMsg", "ok", r.message);
        loadSystemBackupTab();
      } catch (e) { showAlert("rbMsg", "err", e.message); }
      finally { btn.disabled = false; btn.textContent = orig; }
    });
  }

  if ($("btnRbList")) {
    $("btnRbList").addEventListener("click", async () => {
      hideAlert("rbMsg");
      const btn = $("btnRbList"); btn.disabled = true;
      try {
        const r = await api("/api/backup/remote/list");
        const items = r.items || [];
        if ($("rbListWrap")) $("rbListWrap").classList.remove("hidden");
        if ($("rbListBody")) {
          $("rbListBody").innerHTML = items.length ? items.map((it) => `
            <tr>
              <td data-label="${esc(L("备份文件名", "Backup File"))}" class="mono">${esc(it.name)}</td>
              <td data-label="${esc(L("大小", "Size"))}" class="mono">${fmtSize(it.size || 0)}</td>
              <td data-label="${esc(L("修改时间", "Modified"))}" class="mono muted" style="font-size:11.5px;">${esc(it.last_modified || "-")}</td>
              <td class="no-label">
                <button type="button" class="btn btn-secondary btn-sm" onclick="window._restoreRemoteBackup('${escJsStr(it.name)}')">${L("恢复到 U 盘", "Restore to USB")}</button>
              </td>
            </tr>`).join("") : `<tr><td colspan="4" class="muted">${L("远端暂无配置备份文件。", "No remote backup files found.")}</td></tr>`;
        }
        let rbListMsg = "";
        if (r.message_key && i18nKeyExists(r.message_key)) rbListMsg = tf(r.message_key, r.params);
        else if (r.message) rbListMsg = r.message;
        if (rbListMsg) showAlert("rbMsg", "warn", rbListMsg);
      } catch (e) { showAlert("rbMsg", "err", e.message); }
      finally { btn.disabled = false; }
    });
  }

  window._restoreRemoteBackup = async (filename) => {
    if (!(await confirmAction({
      message: { zh: `确认下载并恢复远端备份「${filename}」到 U 盘 /v2/state.tar.gz？`, en: `Download and restore remote backup "${filename}" to USB /v2/state.tar.gz?` },
      confirmText: { zh: "恢复", en: "Restore" },
    }))) return;
    hideAlert("rbMsg");
    try {
      const r = await api("/api/backup/remote/restore", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ filename }),
      });
      showAlert("rbMsg", "ok", `${r.message} (${r.file_count} entries)`);
      if (await confirmAction({
        title: { zh: "重启以生效", en: "Reboot to activate" },
        message: { zh: "配置已恢复到 U 盘！是否立即重启以生效？", en: "Backup staged to USB! Reboot now to activate?" },
        confirmText: { zh: "立即重启", en: "Reboot now" },
        danger: false,
      })) {
        await api("/api/system/reboot", { method: "POST" });
      }
    } catch (e) { showAlert("rbMsg", "err", e.message); }
  };

  async function uploadVmImage(fileInputId, renameInputId, msgId, progWrapId, progBarId, progTextId, onDone) {
    hideAlert(msgId);
    const inp = $(fileInputId);
    if (!inp.files || !inp.files.length) return showAlert(msgId, "err", L("请先选择 .img / .qcow2 / .raw 磁盘镜像。", "Select a .img / .qcow2 / .raw image first."));
    const file = inp.files[0];
    const targetName = (renameInputId && $(renameInputId).value.trim()) || file.name;
    // Duplicate-overwrite guard: if /v2/images already holds an image with the
    // same name, ask for explicit confirmation before streaming (the backend
    // independently enforces this with a 409 IMAGE_EXISTS when overwrite=1 is
    // missing). Best-effort lookup: if /api/vms/list is unreachable we fall
    // through and let the server-side 409 guard surface the conflict.
    let overwrite = false;
    try {
      const lst = await api("/api/vms/list");
      const tpl = (lst.templates || []).find((im) => im && im.name === targetName);
      if (tpl) {
        const users = (lst.vms || []).filter((v) => v && v.state === "running" && Array.isArray(v.disks)
          && v.disks.some((d) => d && (d.file === `/run/vm/${targetName}` || String(d.file || "").split("/").pop() === targetName)));
        const sizeTxt = fmtSize(tpl.size);
        const ok = await confirmAction({
          title: t("img_upload_dup_title"),
          message: users.length
            ? tf("img_upload_dup_inuse", { name: targetName, size: sizeTxt, vms: users.map((v) => v.name).join(", ") })
            : tf("img_upload_dup_confirm", { name: targetName, size: sizeTxt }),
          confirmText: t("img_upload_dup_replace_btn"),
          cancelText: t("btn_cancel"),
          danger: true,
        });
        if (!ok) return;
        overwrite = true;
      }
    } catch (_) { /* best-effort; server still answers 409 without overwrite=1 */ }
    $(progWrapId).classList.remove("hidden"); $(progBarId).style.width = "0%";
    const xhr = new XMLHttpRequest();
    xhr.open("PUT", `/api/images/upload?name=${encodeURIComponent(targetName)}${overwrite ? "&overwrite=1" : ""}`, true);
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable) {
        const pct = Math.round((e.loaded / e.total) * 100);
        $(progBarId).style.width = pct + "%";
        $(progTextId).textContent = `Streaming ${targetName} to USB: ${pct}% (${fmtSize(e.loaded)} / ${fmtSize(e.total)})`;
      }
    };
    xhr.onload = () => {
      $(progWrapId).classList.add("hidden");
      if (handleUnauthorizedStatus(xhr.status)) return;
      let d = {}; try { d = JSON.parse(xhr.responseText); } catch (_) {}
      if (xhr.status >= 200 && xhr.status < 300) {
        inp.value = ""; if (renameInputId && $(renameInputId)) $(renameInputId).value = "";
        showAlert(msgId, "ok", d.message || `Uploaded ${targetName} (${fmtSize(d.size)})`);
        if (onDone) onDone();
      } else if (xhr.status === 409) {
        // Server-side duplicate guard fired (e.g. list lookup was unavailable):
        // surface the localized conflict notice instead of a raw error.
        showAlert(msgId, "warn", t("img_upload_conflict"));
      } else showAlert(msgId, "err", d.error || `Upload failed (${xhr.status})`);
    };
    xhr.onerror = () => { $(progWrapId).classList.add("hidden"); showAlert(msgId, "err", "Image upload interrupted."); };
    xhr.send(file);
  }
  $("btnImgUpload").addEventListener("click", () => uploadVmImage("imgUploadInput", "imgUploadRename", "imgMsg", "imgProgWrap", "imgProgBar", "imgProgText", loadSystemBackupTab));

  $("btnChangePw").addEventListener("click", async () => {
    hideAlert("sshMsg");
    if ($("newPw").value.length < 6) return showAlert("sshMsg", "err", "New password must be >= 6 chars.");
    if ($("newPw").value !== $("newPw2").value) return showAlert("sshMsg", "err", "Passwords do not match.");
    try {
      await api("/api/ssh/password", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ old_password: $("oldPw").value, new_password: $("newPw").value })
      });
      $("oldPw").value = $("newPw").value = $("newPw2").value = "";
      showAlert("sshMsg", "ok", "Root password updated. Click Save to USB to persist.");
      refreshOverview();
    } catch (e) { showAlert("sshMsg", "err", e.message); }
  });
  async function setSshPolicy(allowPw) {
    hideAlert("sshMsg");
    try {
      const r = await api("/api/ssh/policy", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ password_auth: allowPw }) });
      renderOverview(r.status); showAlert("sshMsg", "ok", r.message);
    } catch (e) { showAlert("sshMsg", "err", e.message); }
  }
  $("btnSshAllowPw").addEventListener("click", () => setSshPolicy(true));
  $("btnSshKeyOnly").addEventListener("click", () => setSshPolicy(false));

  // --- Authorized SSH Public Key Manager (System Tab + Optional First-Boot) ---
  function bindSshPubFilePicker(btnId, fileId, textareaId, msgId) {
    const btn = $(btnId), finp = $(fileId), ta = $(textareaId);
    if (!btn || !finp || !ta) return;
    btn.addEventListener("click", () => { finp.value = ""; finp.click(); });
    finp.addEventListener("change", () => {
      if (!finp.files || !finp.files.length) return;
      const f = finp.files[0];
      if (f.size > 64 * 1024) {
        if (msgId) showAlert(msgId, "err", L("公钥文件过大（上限 64 KiB），请确认选择了 .pub 公钥而非私钥或镜像。", "Key file exceeds 64 KiB; make sure you selected a .pub public key."));
        return;
      }
      const reader = new FileReader();
      reader.onload = () => {
        const txt = String(reader.result || "").trim();
        if (!txt) return;
        ta.value = ta.value.trim() ? (ta.value.trim() + "\n" + txt) : txt;
        ta.focus();
      };
      reader.readAsText(f);
    });
  }
  bindSshPubFilePicker("btnFbSshKeyFile", "fbSshKeyFile", "fbSshKey", "fbMsg");
  bindSshPubFilePicker("btnSshKeyFile", "sshKeyFile", "sshKeyInput", "sshKeyMsg");

  function renderSshKeysTable(keys) {
    const tbody = $("sshKeysBody");
    if (!tbody) return;
    const rows = keys || [];
    if (!rows.length) {
      tbody.innerHTML = `<tr><td colspan="4" class="muted">${L("尚未导入 SSH 公钥（粘贴或上传 .pub 文件后可开启「仅公钥登录」）。", "No SSH public keys authorized yet. Paste or load a .pub file to enable Pubkey-Only SSH.")}</td></tr>`;
      return;
    }
    tbody.innerHTML = rows.map((k) => `
      <tr>
        <td data-label="${esc(L("类型", "Type"))}" class="mono"><span class="topo-tag">${esc(k.type)}</span></td>
        <td data-label="${esc(L("SHA-256 指纹", "SHA-256 Fingerprint"))}" class="mono" style="font-size:11.5px; word-break:break-all;">${esc(k.fingerprint)}</td>
        <td data-label="${esc(L("备注", "Comment"))}" class="mono" style="word-break:break-word;">${esc(k.comment || "-")}</td>
        <td class="no-label">
          <div class="iface-actions">
            <button type="button" class="btn btn-danger btn-sm" onclick="window._delSshKey('${escJsStr(k.fingerprint)}')">${L("删除", "Delete")}</button>
          </div>
        </td>
      </tr>`).join("");
  }

  async function loadSshKeys() {
    if (!$("sshKeysBody")) return;
    try {
      const r = await api("/api/ssh/keys");
      renderSshKeysTable(r.keys || []);
      if (r.ssh && $("stSshKeys")) $("stSshKeys").textContent = String(r.ssh.authorized_key_count ?? (r.keys || []).length);
    } catch (e) {
      showAlert("sshKeyMsg", "err", e.message || L("加载 SSH 公钥列表失败。", "Failed to load SSH keys."));
    }
  }

  if ($("btnAddSshKey")) {
    $("btnAddSshKey").addEventListener("click", async () => {
      hideAlert("sshKeyMsg");
      const raw = ($("sshKeyInput") && $("sshKeyInput").value || "").trim();
      if (!raw) return showAlert("sshKeyMsg", "err", L("请先粘贴公钥内容或点击「选择 .pub 文件」导入。", "Paste a public key or load a .pub file first."));
      const btn = $("btnAddSshKey"); btn.disabled = true;
      try {
        const r = await api("/api/ssh/keys", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ public_key: raw }),
        });
        if ($("sshKeyInput")) $("sshKeyInput").value = "";
        renderSshKeysTable(r.keys || []);
        if (r.status) renderOverview(r.status);
        showAlert("sshKeyMsg", "ok", L(
          `已添加 ${r.added} 把 SSH 公钥${r.skipped ? `（跳过 ${r.skipped} 条重复）` : ""}，请点击顶栏「保存到 U 盘」持久化。`,
          r.message || "SSH public key added."
        ));
      } catch (e) {
        showAlert("sshKeyMsg", "err", e.message);
      } finally { btn.disabled = false; }
    });
  }

  window._delSshKey = async (fp) => {
    hideAlert("sshKeyMsg");
    if (!(await confirmAction({
      message: { zh: `确认移除指纹为 ${fp} 的 SSH 公钥？`, en: `Remove SSH public key ${fp}?` },
      confirmText: { zh: "移除", en: "Remove" },
    }))) return;
    try {
      const r = await api("/api/ssh/keys/delete", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ fingerprint: fp }),
      });
      renderSshKeysTable(r.keys || []);
      if (r.status) renderOverview(r.status);
      showAlert("sshKeyMsg", "ok", L("已移除该 SSH 公钥，请点击顶栏「保存到 U 盘」持久化。", r.message || "SSH public key removed."));
    } catch (e) {
      showAlert("sshKeyMsg", "err", e.message);
    }
  };

  // --- USB Boot Drive Idle Suspend (Three-Layer Runtime PM + Hardware Verification) ---
  let lastUsbPmStatus = null;
  function fmtDurationSec(sec) {
    const s = Math.max(0, Math.round(Number(sec || 0)));
    if (s < 60) return `${s}s`;
    const m = Math.floor(s / 60), remS = s % 60;
    if (m < 60) return `${m}m ${remS}s`;
    const h = Math.floor(m / 60), remM = m % 60;
    return `${h}h ${remM}m`;
  }

  function renderUsbPmStatus(st) {
    lastUsbPmStatus = st;
    if (!st || !$("usbPmCard")) return;
    const badge = $("usbPmBadge");
    const devEl = $("usbPmDev");
    const stEl = $("usbPmState");
    const tmEl = $("usbPmSuspTime");
    const selDly = $("usbPmDelay");
    const btnTest = $("btnUsbPmTest");
    const btnTog = $("btnUsbPmToggle");
    const rebRow = $("usbPmRebootRow");

    if (!st.is_usb) {
      if (badge) { badge.textContent = L("非 USB 启动盘", "Non-USB"); badge.className = "badge"; }
      if (devEl) devEl.textContent = st.disk ? `/dev/${st.disk}` : "-";
      if (stEl) stEl.textContent = "N/A";
      if (tmEl) tmEl.textContent = "-";
      if (selDly) selDly.disabled = true;
      if (btnTest) btnTest.disabled = true;
      if (btnTog) { btnTog.disabled = true; btnTog.textContent = L("不适用", "N/A"); }
      if (rebRow) rebRow.classList.add("hidden");
      showAlert("usbPmMsg", "warn", L("当前宿主机使用内置 SATA / NVMe / eMMC 启动，无需 USB 空闲挂起。", st.reason || "Not a USB boot device."));
      return;
    }

    if (devEl) {
      const spd = st.speed_mbps ? ` · ${st.speed_mbps} Mbps` : "";
      devEl.textContent = `${st.model || st.vid_pid} (/dev/${st.disk}${spd})`;
    }
    if (stEl) {
      stEl.textContent = st.runtime_status === "suspended"
        ? L("suspended（U3 休眠中）", "suspended (U3)")
        : `${st.runtime_status || "active"} (${st.control || "on"})`;
    }
    if (tmEl) tmEl.textContent = fmtDurationSec(st.suspended_sec || 0);
    if (selDly) {
      selDly.disabled = !!st.unsupported;
      const dStr = String(st.delay_ms || 5000);
      if (Array.from(selDly.options).some((o) => o.value === dStr)) selDly.value = dStr;
    }

    if (st.unsupported) {
      if (badge) { badge.textContent = L("不可用（测试未通过）", "Unavailable"); badge.className = "badge err"; }
      if (btnTest) { btnTest.disabled = false; btnTest.textContent = L("重新测试", "Re-test"); }
      if (btnTog) {
        btnTog.disabled = true;
        btnTog.className = "btn btn-secondary btn-sm";
        btnTog.textContent = L("不可用", "Unavailable");
      }
      if (rebRow) rebRow.classList.remove("hidden");
      showAlert(
        "usbPmMsg",
        "err",
        L(`当前 U 盘未通过挂起/唤醒兼容性测试，已标记为不可用并自动关闭。为避免 USB 控制器残留异常状态，建议立即重启宿主机。详情：${st.last_test_message || "-"}`,
          `This USB drive failed suspend/wake verification and is marked unavailable. Reboot host to reset the USB controller cleanly. Detail: ${st.last_test_message || "-"}`)
      );
    } else if (st.enabled) {
      if (badge) {
        badge.textContent = st.runtime_status === "suspended"
          ? L("已开启 · U3 休眠中", "Active · Suspended")
          : L("已开启 · 运行中", "Enabled · Active");
        badge.className = "badge ok";
      }
      if (btnTest) { btnTest.disabled = false; btnTest.textContent = L("测试兼容性", "Test Compatibility"); }
      if (btnTog) {
        btnTog.disabled = false;
        btnTog.className = "btn btn-secondary btn-sm";
        btnTog.textContent = L("关闭空闲挂起", "Disable Idle Suspend");
      }
      if (rebRow) rebRow.classList.add("hidden");
    } else if (st.verified) {
      if (badge) { badge.textContent = L("已验证支持 · 未开启", "Verified · Off"); badge.className = "badge ok"; }
      if (btnTest) { btnTest.disabled = false; btnTest.textContent = L("重新测试", "Re-test"); }
      if (btnTog) {
        btnTog.disabled = false;
        btnTog.className = "btn btn-ok btn-sm";
        btnTog.textContent = L("开启空闲挂起", "Enable Idle Suspend");
      }
      if (rebRow) rebRow.classList.add("hidden");
    } else {
      if (badge) { badge.textContent = L("未验证 · 未开启", "Unverified · Off"); badge.className = "badge warn"; }
      if (btnTest) { btnTest.disabled = false; btnTest.textContent = L("测试兼容性", "Test Compatibility"); }
      if (btnTog) {
        btnTog.disabled = true;
        btnTog.className = "btn btn-primary btn-sm";
        btnTog.textContent = L("需先通过测试", "Test Required First");
      }
      if (rebRow) rebRow.classList.add("hidden");
      if (st.device_changed) {
        showAlert("usbPmMsg", "warn", L("检测到更换了新的 USB 启动盘，请先点击「测试兼容性」验证后再开启空闲挂起。", "New USB boot drive detected; run compatibility test before enabling idle suspend."));
      }
    }
  }

  async function loadUsbPmStatus() {
    if (!$("usbPmCard")) return;
    try {
      const st = await api("/api/system/usb-pm");
      renderUsbPmStatus(st);
    } catch (e) {
      showAlert("usbPmMsg", "err", e.message || L("获取 USB 电源状态失败。", "Failed to load USB PM status."));
    }
  }
  if ($("btnRefreshUsbPm")) $("btnRefreshUsbPm").addEventListener("click", loadUsbPmStatus);

  if ($("btnUsbPmTest")) {
    $("btnUsbPmTest").addEventListener("click", async () => {
      hideAlert("usbPmMsg");
      const btn = $("btnUsbPmTest");
      const btnTog = $("btnUsbPmToggle");
      btn.disabled = true;
      if (btnTog) btnTog.disabled = true;
      showAlert(
        "usbPmMsg",
        "warn",
        L("正在执行约 10 秒零写入硬件验证：进入 U3 休眠 → 唤醒只读校验 → 检测内核日志 → 二次休眠，请稍候…",
          "Running ~10s zero-write hardware test: U3 suspend -> wake RO verify -> dmesg check -> re-suspend...")
      );
      try {
        const dly = Number(($("usbPmDelay") && $("usbPmDelay").value) || 5000);
        const r = await api("/api/system/usb-pm/test", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ delay_ms: dly }),
          timeoutMs: 55000,
        });
        if (r.status) renderUsbPmStatus(r.status);
        if (r.passed) {
          showAlert("usbPmMsg", "ok", L(
            `兼容性验证通过！该 U 盘完整支持 U3 休眠与无错唤醒，现在可以点击「开启空闲挂起」并保存到 U 盘。`,
            `Compatibility test PASSED! This USB drive supports U3 suspend & clean wake. You can now enable Idle Suspend.`
          ));
          showToast("ok", L("USB 启动盘 U3 休眠兼容性验证通过！", "USB idle suspend test passed!"), 4500);
        } else {
          showToast("err", L("USB 休眠测试未通过，已标记不可用，建议立即重启宿主机！", "USB suspend test FAILED; marked unavailable. Reboot recommended!"), 7000);
        }
      } catch (e) {
        showAlert("usbPmMsg", "err", e.message || L("兼容性测试失败，建议重启宿主机检查 USB 状态。", "Compatibility test failed; consider rebooting host."));
        if ($("usbPmRebootRow")) $("usbPmRebootRow").classList.remove("hidden");
      } finally {
        btn.disabled = false;
      }
    });
  }

  if ($("btnUsbPmToggle")) {
    $("btnUsbPmToggle").addEventListener("click", async () => {
      if (!lastUsbPmStatus || !lastUsbPmStatus.is_usb || lastUsbPmStatus.unsupported) return;
      hideAlert("usbPmMsg");
      const wantEnable = !lastUsbPmStatus.enabled;
      const dly = Number(($("usbPmDelay") && $("usbPmDelay").value) || 5000);
      const btn = $("btnUsbPmToggle"); btn.disabled = true;
      try {
        const r = await api("/api/system/usb-pm", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ enabled: wantEnable, delay_ms: dly }),
        });
        if (r.status) renderUsbPmStatus(r.status);
        showAlert("usbPmMsg", "ok", L(
          wantEnable
            ? `已开启 USB 启动盘空闲挂起（闲置 ${Math.round(dly / 1000)} 秒自动进入 U3 休眠），请点击顶栏「保存到 U 盘」使其重启后继续生效。`
            : "已关闭 USB 启动盘空闲挂起（恢复常亮），请点击顶栏「保存到 U 盘」保存更改。",
          r.message || "Updated USB idle suspend setting."
        ));
        setTimeout(loadUsbPmStatus, Math.min(dly + 1500, 8000));
      } catch (e) {
        showAlert("usbPmMsg", "err", e.message);
      } finally {
        btn.disabled = false;
      }
    });
  }

  if ($("usbPmDelay")) {
    $("usbPmDelay").addEventListener("change", async () => {
      if (!lastUsbPmStatus || !lastUsbPmStatus.enabled) return;
      try {
        const dly = Number($("usbPmDelay").value || 5000);
        const r = await api("/api/system/usb-pm", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ enabled: true, delay_ms: dly }),
        });
        if (r.status) renderUsbPmStatus(r.status);
        showAlert("usbPmMsg", "ok", L(`已更新挂起等待时长为 ${Math.round(dly / 1000)} 秒，请保存到 U 盘。`, `Updated idle delay to ${Math.round(dly / 1000)}s.`));
      } catch (e) { showAlert("usbPmMsg", "err", e.message); }
    });
  }

  if ($("btnUsbPmReboot")) {
    $("btnUsbPmReboot").addEventListener("click", async () => {
      if (!(await confirmAction({
        message: { zh: "确认立即重启宿主机以复位 USB 控制器状态？", en: "Reboot host now to reset USB controller state?" },
        confirmText: { zh: "立即重启", en: "Reboot now" },
      }))) return;
      try {
        const r = await api("/api/system/reboot", { method: "POST" });
        showAlert("usbPmMsg", "ok", r.message);
      } catch (e) { showAlert("usbPmMsg", "err", e.message); }
    });
  }

  $("btnReboot").addEventListener("click", async () => {
    if (!(await confirmAction({
      message: latestUnsavedDiff && latestUnsavedDiff.has_unsaved
        ? {
            zh: `警告：当前仍有 ${latestUnsavedDiff.count} 项未保存到 U 盘的配置更改，重启后将会丢失！\n\n确定要立即重启宿主机吗？`,
            en: `WARNING: You have ${latestUnsavedDiff.count} unsaved change(s) in RAM that will be LOST on reboot!\n\nReboot the host anyway?`,
          }
        : { zh: "确定要立即重启宿主机吗？", en: "Reboot the host now?" },
      confirmText: { zh: "立即重启", en: "Reboot now" },
    }))) return;
    try { const r = await api("/api/system/reboot", { method: "POST" }); showAlert("sysMsg", "ok", r.message); }
    catch (e) { showAlert("sysMsg", "err", e.message); }
  });
  $("btnFirstbootReset").addEventListener("click", () => {
    hideAlert("factoryResetModalMsg");
    if ($("factoryResetConfirmInput")) $("factoryResetConfirmInput").value = "";
    openModal("modalFactoryReset");
    if ($("factoryResetConfirmInput")) $("factoryResetConfirmInput").focus();
  });
  if ($("btnConfirmFactoryReset")) {
    $("btnConfirmFactoryReset").addEventListener("click", async () => {
      hideAlert("factoryResetModalMsg");
      const typed = ($("factoryResetConfirmInput") && $("factoryResetConfirmInput").value || "").trim();
      if (typed !== "RESET") {
        return showAlert("factoryResetModalMsg", "err", L("请准确输入大写 RESET 后再确认。", "Type RESET in uppercase to confirm."));
      }
      const btn = $("btnConfirmFactoryReset"); btn.disabled = true;
      try {
        const r = await api("/api/system/firstboot", { method: "POST" });
        window._closeAllModals();
        showAlert("sysMsg", "warn", r.message);
      } catch (e) {
        showAlert("factoryResetModalMsg", "err", e.message);
      } finally {
        btn.disabled = false;
      }
    });
  }

  // ==================== 6B. SYSTEM UPGRADE (UNIFIED A/B OTA) ====================
  function formatOtaPhaseText(prog, elapsedSec) {
    const p = prog || {};
    const phase = String(p.phase || "").toLowerCase();
    const pct = Math.max(0, Math.min(100, Number(p.progress_pct || 0)));
    const elapsedTag = elapsedSec > 0 ? ` · ${elapsedSec}s` : "";
    const detail = String(p.message || "");
    if (phase === "downloading") {
      return L(`阶段 1/5 · 正在下载固件 (${pct}%${elapsedTag}) — ${detail}`, `Stage 1/5 · Downloading (${pct}%${elapsedTag}) — ${detail}`);
    }
    if (phase === "extracting") {
      return L(`阶段 1/5 · 流式解压写入备用槽 (${pct}%${elapsedTag}) — ${detail}`, `Stage 1/5 · Extracting (${pct}%${elapsedTag}) — ${detail}`);
    }
    if (phase === "flushing") {
      return L(`阶段 2/5 · 正在落盘刷写启动盘，请勿刷新页面 (${pct}%${elapsedTag}) — ${detail}`, `Stage 2/5 · Flushing to flash storage, do not refresh (${pct}%${elapsedTag}) — ${detail}`);
    }
    if (phase === "verifying") {
      return L(`阶段 3/5 · 正在校验 SHA-256 完整性 (${pct}%${elapsedTag}) — ${detail}`, `Stage 3/5 · Verifying SHA-256 (${pct}%${elapsedTag}) — ${detail}`);
    }
    if (phase === "switching") {
      return L(`阶段 4/5 · 正在原子替换备用槽并配置 GRUB Try-Once (${pct}%${elapsedTag})`, `Stage 4/5 · Arming GRUB Try-Once (${pct}%${elapsedTag})`);
    }
    if (phase === "unmounting") {
      return L(`阶段 5/5 · 正在同步并安全卸载启动分区 (${pct}%${elapsedTag})`, `Stage 5/5 · Syncing & unmounting boot partition (${pct}%${elapsedTag})`);
    }
    if (phase === "done" || p.state === "staged") {
      return L(`固件写入与校验已完成 (100%${elapsedTag})`, `Firmware staged and verified (100%${elapsedTag})`);
    }
    return `${detail || L("正在处理固件升级...", "Processing firmware upgrade...")} (${pct}%${elapsedTag})`;
  }

  function renderOtaStatus(st) {
    lastOtaStatus = st;
    if (!st) return;
    const supported = !!st.ota_supported;
    if ($("otaBootDev")) $("otaBootDev").textContent = st.boot_device || L("传统 ISO 模式", "Legacy ISO");
    if ($("otaSigBadge")) {
      const sigInstalled = st.pubkey_installed !== undefined ? !!st.pubkey_installed : !!st.signature_enforced;
      $("otaSigBadge").textContent = sigInstalled ? t("ota_sig_enforced") : t("ota_sig_unsigned");
      $("otaSigBadge").className = sigInstalled ? "badge ok" : "badge warn";
      const fps = Array.isArray(st.pubkey_fingerprints) ? st.pubkey_fingerprints : [];
      $("otaSigBadge").title = sigInstalled
        ? L(`已启用 Ed25519 验签 · 受信任公钥指纹: ${fps.join(", ") || "-"}`, `Ed25519 signature verification enabled · trusted key fingerprints: ${fps.join(", ") || "-"}`)
        : L("未置入公钥：默认拦截所有未签名固件（Fail-Closed）", "No public key installed: unsigned firmware is rejected by default (fail-closed)");
    }
    if ($("otaLayoutBadge")) {
      const lv = st.layout_version !== undefined && st.layout_version !== null ? st.layout_version : 1;
      $("otaLayoutBadge").textContent = t("ota_layout_badge").replace("{v}", String(lv));
    }
    if ($("otaModeBadge")) {
      if (!supported) {
        $("otaModeBadge").textContent = L("不支持 OTA", "ISO Mode");
        $("otaModeBadge").className = "badge warn";
      } else if (st.pending_confirm) {
        $("otaModeBadge").textContent = L(`Slot ${st.running_slot.toUpperCase()} · 试启动待确认`, `Slot ${st.running_slot.toUpperCase()} · Try-Once`);
        $("otaModeBadge").className = "badge warn";
      } else if (st.pending_reboot && st.try_slot) {
        $("otaModeBadge").textContent = L(`Slot ${st.running_slot.toUpperCase()} · 待重启切入 Slot ${st.try_slot.toUpperCase()}`, `Slot ${st.running_slot.toUpperCase()} · Reboot to Slot ${st.try_slot.toUpperCase()}`);
        $("otaModeBadge").className = "badge warn";
      } else {
        $("otaModeBadge").textContent = L(`Slot ${st.running_slot.toUpperCase()} · 已确认`, `Slot ${st.running_slot.toUpperCase()} · Confirmed`);
        $("otaModeBadge").className = "badge ok";
      }
    }
    if ($("otaSupportBanner")) {
      if (!supported) showAlert("otaSupportBanner", "warn", st.message || L("当前从只读 ISO 引导；刷入 v4.7+ 统一磁盘镜像后即可启用 A/B 在线升级。", "Booted from read-only ISO; flash unified v4.7+ disk image to enable A/B OTA."));
      else hideAlert("otaSupportBanner");
    }
    if ($("btnOtaConfirm")) $("btnOtaConfirm").classList.toggle("hidden", !(supported && st.pending_confirm));
    if ($("btnOtaSwitch")) $("btnOtaSwitch").disabled = !supported || !(st.slots && st.slots[st.target_slot] && st.slots[st.target_slot].valid);
    if ($("btnOtaUpload")) $("btnOtaUpload").disabled = !supported;
    if ($("btnOtaPullUrl")) $("btnOtaPullUrl").disabled = !supported;
    if ($("otaTargetHint")) {
      $("otaTargetHint").textContent = supported ? L(`写入目标: Slot ${st.target_slot.toUpperCase()}`, `Target: Slot ${st.target_slot.toUpperCase()}`) : "-";
    }

    ["a", "b"].forEach((s) => {
      const cap = s.toUpperCase();
      const info = (st.slots && st.slots[s]) || {};
      const isRunning = supported && st.running_slot === s;
      const isTryNext = supported && st.try_slot === s && !st.boot_ok;
      const bEl = $(`otaSlot${cap}Badge`);
      if (bEl) {
        if (isRunning) { bEl.textContent = L("当前运行", "Active"); bEl.className = "badge ok"; }
        else if (isTryNext) { bEl.textContent = L("下次试启动", "Next Try"); bEl.className = "badge warn"; }
        else if (info.valid) { bEl.textContent = L("备用就绪", "Standby Ready"); bEl.className = "badge ok"; }
        else { bEl.textContent = L("空槽 / 未就绪", "Empty"); bEl.className = "badge warn"; }
      }
      if ($(`otaSlot${cap}Ver`)) $(`otaSlot${cap}Ver`).textContent = info.version || (info.valid ? "ready" : "-");
      if ($(`otaSlot${cap}Size`)) $(`otaSlot${cap}Size`).textContent = info.squashfs_size ? fmtSize(info.squashfs_size) : "-";
      if ($(`otaSlot${cap}Meta`)) {
        $(`otaSlot${cap}Meta`).textContent = info.kernel || info.built_at
          ? `${info.kernel || "-"}${info.built_at ? " · " + info.built_at : ""}`
          : (info.error || "-");
      }
    });

    if ($("otaRebootRow")) {
      $("otaRebootRow").classList.toggle("hidden", !(supported && (st.pending_reboot || (st.progress && st.progress.state === "staged"))));
    }

    const prog = st.progress || {};
    if (prog.running) {
      if ($("otaProgWrap")) $("otaProgWrap").classList.remove("hidden");
      if ($("otaProgBar")) $("otaProgBar").style.width = `${Math.min(100, prog.progress_pct || 5)}%`;
      if ($("otaProgText")) $("otaProgText").textContent = formatOtaPhaseText(prog, 0);
      startOtaPoller();
    } else {
      Pollers.stop("ota");
      if (prog.state === "staged") {
        if ($("otaProgWrap")) $("otaProgWrap").classList.add("hidden");
        showAlert("otaInstallMsg", "ok", prog.message || L("新固件已写入备用槽并校验通过，请重启切入新槽位。", "Upgrade staged and verified. Reboot to boot into the new slot."));
        if ($("otaRebootRow")) $("otaRebootRow").classList.remove("hidden");
      } else if (prog.state === "error" && prog.message) {
        if ($("otaProgWrap")) $("otaProgWrap").classList.add("hidden");
        showAlert("otaInstallMsg", "err", prog.message);
      }
    }
  }

  function startOtaPoller() {
    if (Pollers.isRunning("ota")) return;
    Pollers.start("ota", {
      fn: async () => {
        const st = await api("/api/ota/status");
        renderOtaStatus(st);
      },
      intervalMs: 1500,
      immediate: false,
      isActive: () => activeTab === "system" && activeSub.system === "sys-ota",
    });
  }

  async function loadOtaTab() {
    hideAlert("otaActionMsg");
    try {
      renderOtaStatus(await api("/api/ota/status"));
    } catch (e) {
      showAlert("otaActionMsg", "err", e.message || L("获取 OTA 状态失败", "Failed to load OTA status."));
    }
  }
  if ($("btnOtaRefresh")) $("btnOtaRefresh").addEventListener("click", loadOtaTab);

  if ($("btnOtaConfirm")) {
    $("btnOtaConfirm").addEventListener("click", async () => {
      hideAlert("otaActionMsg");
      try {
        const r = await api("/api/ota/confirm", { method: "POST" });
        showAlert("otaActionMsg", "ok", r.message);
        loadOtaTab();
      } catch (e) { showAlert("otaActionMsg", "err", e.message); }
    });
  }

  if ($("btnOtaSwitch")) {
    $("btnOtaSwitch").addEventListener("click", async () => {
      if (!lastOtaStatus || !lastOtaStatus.target_slot) return;
      const tgt = lastOtaStatus.target_slot.toUpperCase();
      if (!(await confirmAction({
        message: { zh: `确认在下次重启时试启动备用槽 Slot ${tgt}？（若异常将自动回滚原槽）`, en: `Arm Try-Once switch to standby Slot ${tgt} on next reboot?` },
        confirmText: { zh: "确认切换", en: "Arm switch" },
        danger: false,
      }))) return;
      const allowUnsigned = !!($("otaAllowUnsigned") && $("otaAllowUnsigned").checked);
      if (allowUnsigned && !(await confirmAction({
        message: { zh: "已勾选「允许未签名固件」：备用槽将跳过 Ed25519 验签直接切换启动，仅限本地测试！确认继续？", en: "'Allow unsigned firmware' is enabled: the standby slot will be armed WITHOUT Ed25519 signature verification. Local testing only. Continue?" },
        confirmText: { zh: "仍要切换未验签槽位", en: "Switch unsigned anyway" },
        danger: true,
      }))) return;
      hideAlert("otaActionMsg");
      try {
        const r = await api("/api/ota/switch", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ target_slot: lastOtaStatus.target_slot, allow_unsigned: allowUnsigned }),
        });
        showAlert("otaActionMsg", "ok", r.message);
        if ($("otaRebootRow")) $("otaRebootRow").classList.remove("hidden");
        loadOtaTab();
      } catch (e) { showAlert("otaActionMsg", "err", e.message); }
    });
  }

  function runOtaUploadFlow(opts) {
    const { fileInputId, btnId, progWrapId, progBarId, progTextId, msgId, rebootRowId, onDone } = opts;
    hideAlert(msgId);
    const inp = $(fileInputId);
    if (!inp || !inp.files || !inp.files.length) {
      return showAlert(msgId, "err", L("请先选择统一系统固件包（.img.gz / .img.xz / .img.zst / .img）。", "Select a unified firmware image (.img.gz / .img.xz / .img.zst / .img) first."));
    }
    const file = inp.files[0];
    const btn = $(btnId);
    if (btn) btn.disabled = true;
    if ($(progWrapId)) $(progWrapId).classList.remove("hidden");
    if ($(progBarId)) $(progBarId).style.width = "2%";
    if ($(progTextId)) $(progTextId).textContent = L(`阶段 1/5 · 正在上传并流式解压：${file.name}...`, `Stage 1/5 · Streaming firmware: ${file.name}...`);

    const startedMs = Date.now();
    let uploadLoaded = 0;
    let uploadTotal = file.size || 0;
    let uploadDone = false;
    let lastServerProg = null;

    function updateProgressUi() {
      const elapsedSec = Math.max(1, Math.round((Date.now() - startedMs) / 1000));
      const sp = lastServerProg;
      if (sp && sp.running && sp.phase && sp.phase !== "extracting") {
        // Post-extraction server phases: flushing / verifying / switching / unmounting (66% -> 99%)
        const pct = Math.max(66, Math.min(99, Number(sp.progress_pct || 66)));
        if ($(progBarId)) $(progBarId).style.width = pct + "%";
        if ($(progTextId)) $(progTextId).textContent = formatOtaPhaseText(sp, elapsedSec);
        return;
      }
      if (sp && sp.running && sp.phase === "extracting") {
        const upPct = uploadTotal > 0 ? Math.min(65, Math.round((uploadLoaded / uploadTotal) * 65)) : 10;
        const pct = Math.max(upPct, Math.min(65, Number(sp.progress_pct || 0)));
        if ($(progBarId)) $(progBarId).style.width = pct + "%";
        if ($(progTextId)) {
          $(progTextId).textContent = uploadDone
            ? L(`阶段 2/5 · 上传完毕，正在解压落盘至启动盘，请勿刷新 (${pct}% · ${elapsedSec}s)`, `Stage 2/5 · Uploaded, extracting & flushing to flash (${pct}% · ${elapsedSec}s)`)
            : L(`阶段 1/5 · 上传与流式解压：${pct}%（${fmtSize(uploadLoaded)} / ${fmtSize(uploadTotal)} · ${elapsedSec}s）`,
                `Stage 1/5 · Uploading & extracting: ${pct}% (${fmtSize(uploadLoaded)} / ${fmtSize(uploadTotal)} · ${elapsedSec}s)`);
        }
        return;
      }
      if (uploadDone) {
        if ($(progBarId)) $(progBarId).style.width = "70%";
        if ($(progTextId)) {
          $(progTextId).textContent = L(
            `阶段 2/5 · 固件已传完，正在刷写启动盘并校验 SHA-256（请勿刷新 · ${elapsedSec}s）`,
            `Stage 2/5 · Upload complete, flushing to boot disk & verifying SHA-256 (${elapsedSec}s)...`
          );
        }
      } else if (uploadTotal > 0) {
        const pct = Math.max(2, Math.min(65, Math.round((uploadLoaded / uploadTotal) * 65)));
        if ($(progBarId)) $(progBarId).style.width = pct + "%";
        if ($(progTextId)) {
          $(progTextId).textContent = L(
            `阶段 1/5 · 上传与流式解压：${pct}%（${fmtSize(uploadLoaded)} / ${fmtSize(uploadTotal)} · ${elapsedSec}s）`,
            `Stage 1/5 · Uploading & extracting: ${pct}% (${fmtSize(uploadLoaded)} / ${fmtSize(uploadTotal)} · ${elapsedSec}s)`
          );
        }
      }
    }

    Pollers.start("otaUpload", {
      fn: async () => {
        try {
          const r = await api("/api/ota/progress", { timeoutMs: 4000 });
          if (r && r.progress) lastServerProg = r.progress;
        } catch (_) {}
        updateProgressUi();
      },
      intervalMs: 700,
      immediate: false,
      pauseWhenHidden: true,
    });

    const stopPoller = () => Pollers.stop("otaUpload");

    const xhr = new XMLHttpRequest();
    let uploadUrl = `/api/ota/upload?filename=${encodeURIComponent(file.name)}`;
    if (opts.allowUnsigned) uploadUrl += "&allow_unsigned=1";
    xhr.open("PUT", uploadUrl, true);
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable) {
        uploadLoaded = e.loaded;
        uploadTotal = e.total;
        if (e.loaded >= e.total) uploadDone = true;
        updateProgressUi();
      }
    };
    xhr.upload.onload = () => {
      uploadDone = true;
      updateProgressUi();
    };
    xhr.onload = async () => {
      stopPoller();
      if (btn) btn.disabled = false;
      if (handleUnauthorizedStatus(xhr.status)) {
        if ($(progWrapId)) $(progWrapId).classList.add("hidden");
        return;
      }
      let d = {}; try { d = JSON.parse(xhr.responseText); } catch (_) {}
      if (xhr.status >= 200 && xhr.status < 300) {
        inp.value = "";
        const elapsedSec = Math.max(1, Math.round((Date.now() - startedMs) / 1000));
        if ($(progBarId)) $(progBarId).style.width = "100%";
        if ($(progTextId)) $(progTextId).textContent = L(`全部完成 (100% · 用时 ${elapsedSec}s)`, `Complete (100% · ${elapsedSec}s)`);
        const ver = d.version || "";
        const slot = (d.target_slot || "").toUpperCase();
        const okMsg = L(
          `新固件 ${ver} 已完成写入、SHA-256 校验并配置为下次试启动（Slot ${slot}，用时 ${elapsedSec}s）。点击下方按钮即可立即重启切入新槽位。`,
          `Firmware ${ver} verified and armed for Try-Once boot in Slot ${slot} (${elapsedSec}s). Click below to reboot into the new slot.`
        );
        if (onDone) await onDone(d);
        showAlert(msgId, "ok", okMsg);
        showToast("ok", okMsg, 6000);
        if (rebootRowId && $(rebootRowId)) {
          $(rebootRowId).classList.remove("hidden");
          try { $(rebootRowId).scrollIntoView({ behavior: "smooth", block: "nearest" }); } catch (_) {}
        }
        setTimeout(() => { if ($(progWrapId)) $(progWrapId).classList.add("hidden"); }, 2500);
      } else {
        if ($(progWrapId)) $(progWrapId).classList.add("hidden");
        showAlert(msgId, "err", d.error || L(`固件升级失败 (${xhr.status})`, `OTA failed (${xhr.status})`));
      }
    };
    xhr.onerror = async () => {
      stopPoller();
      if (btn) btn.disabled = false;
      if ($(progWrapId)) $(progWrapId).classList.add("hidden");
      // Check if server actually completed staging despite transient transport error
      try {
        const st = await api("/api/ota/status", { timeoutMs: 6000 });
        if (st && st.progress && st.progress.state === "staged") {
          if (onDone) await onDone({ status: st, version: st.progress.version, target_slot: st.progress.target_slot });
          showAlert(msgId, "ok", st.progress.message || L("新固件已写入备用槽，请点击下方按钮重启切入新槽位。", "Firmware staged. Click below to reboot."));
          if (rebootRowId && $(rebootRowId)) $(rebootRowId).classList.remove("hidden");
          return;
        }
      } catch (_) {}
      showAlert(msgId, "err", L("上传连接中断，请检查网络后重试。", "Firmware upload interrupted."));
    };
    xhr.onabort = () => {
      stopPoller();
      if (btn) btn.disabled = false;
      if ($(progWrapId)) $(progWrapId).classList.add("hidden");
    };
    xhr.send(file);
  }

  if ($("btnOtaUpload")) {
    $("btnOtaUpload").addEventListener("click", async () => {
      const allowUnsigned = !!($("otaAllowUnsigned") && $("otaAllowUnsigned").checked);
      if (allowUnsigned && !(await confirmAction({
        message: { zh: "已勾选「允许未签名固件」：上传的固件将跳过 Ed25519 验签直接写入启动分区，仅限本地测试！确认继续？", en: "'Allow unsigned firmware' is enabled: the uploaded firmware will bypass Ed25519 signature verification. Local testing only. Continue?" },
        confirmText: { zh: "仍要上传未签名固件", en: "Upload unsigned anyway" },
        danger: true,
      }))) return;
      runOtaUploadFlow({
        fileInputId: "otaFileInput",
        btnId: "btnOtaUpload",
        progWrapId: "otaProgWrap",
        progBarId: "otaProgBar",
        progTextId: "otaProgText",
        msgId: "otaInstallMsg",
        rebootRowId: "otaRebootRow",
        allowUnsigned,
        onDone: async (d) => {
          if (d && d.status) renderOtaStatus(d.status);
          else await loadOtaTab();
        },
      });
    });
  }

  if ($("btnOtaPullUrl")) {
    $("btnOtaPullUrl").addEventListener("click", async () => {
      hideAlert("otaInstallMsg");
      const url = ($("otaUrlInput") && $("otaUrlInput").value || "").trim();
      if (!/^https?:\/\/\S+$/i.test(url)) {
        return showAlert("otaInstallMsg", "err", L("请输入有效的 http:// 或 https:// 固件下载地址。", "Enter a valid http:// or https:// firmware URL."));
      }
      const allowInsecureUrl = !!($("otaAllowInsecureUrl") && $("otaAllowInsecureUrl").checked);
      const allowUnsigned = !!($("otaAllowUnsigned") && $("otaAllowUnsigned").checked);
      if (!allowInsecureUrl && !/^https:\/\//i.test(url)) {
        return showAlert("otaInstallMsg", "err", L("默认仅允许 https:// 固件源；如为可信局域网源，请勾选「允许局域网 HTTP / 私网源」。", "Only https:// firmware sources are allowed by default; tick 'Allow LAN HTTP / private sources' for a trusted LAN server."));
      }
      if (allowUnsigned && !(await confirmAction({
        message: { zh: "已勾选「允许未签名固件」：从 URL 拉取的固件将跳过 Ed25519 验签直接写入启动分区，仅限本地测试！确认继续？", en: "'Allow unsigned firmware' is enabled: firmware pulled from the URL will bypass Ed25519 signature verification. Local testing only. Continue?" },
        confirmText: { zh: "仍要拉取未签名固件", en: "Pull unsigned anyway" },
        danger: true,
      }))) return;
      try {
        const r = await api("/api/ota/install-url", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url, allow_insecure_url: allowInsecureUrl, allow_unsigned: allowUnsigned }),
        });
        showAlert("otaInstallMsg", "ok", r.message);
        if ($("otaProgWrap")) $("otaProgWrap").classList.remove("hidden");
        if ($("otaProgBar")) $("otaProgBar").style.width = "5%";
        startOtaPoller();
      } catch (e) { showAlert("otaInstallMsg", "err", e.message); }
    });
  }

  if ($("btnOtaRebootNow")) {
    $("btnOtaRebootNow").addEventListener("click", async () => {
      if (latestUnsavedDiff && latestUnsavedDiff.has_unsaved) {
        if (!(await confirmAction({
          message: { zh: `当前有 ${latestUnsavedDiff.count} 项未保存到 U 盘的配置更改，仍要立即重启试启动新槽位吗？`, en: `You have ${latestUnsavedDiff.count} unsaved change(s) in RAM. Reboot into new slot anyway?` },
          confirmText: { zh: "仍要重启", en: "Reboot anyway" },
        }))) return;
      } else if (!(await confirmAction({
        message: { zh: "确认立即重启并试启动新槽位？", en: "Reboot now to try the new firmware slot?" },
        confirmText: { zh: "立即重启", en: "Reboot now" },
        danger: false,
      }))) {
        return;
      }
      try {
        const r = await api("/api/system/reboot", { method: "POST" });
        showAlert("otaInstallMsg", "ok", r.message);
      } catch (e) { showAlert("otaInstallMsg", "err", e.message); }
    });
  }

  // --- First-Boot Pre-Init OS Firmware Import (OTA) ---
  async function loadFirstBootOta(preloadedSt) {
    if (!$("fbOtaCard")) return;
    try {
      const st = preloadedSt || await api("/api/ota/status");
      const supported = !!(st && st.ota_supported);
      const runSlot = (st && st.running_slot) || "a";
      const runInfo = (st && st.slots && st.slots[runSlot]) || {};
      const curVer = runInfo.version || (appStatus && appStatus.version) || "-";
      const tgt = supported && st.target_slot ? st.target_slot.toUpperCase() : "";
      if ($("fbOtaSlotBadge")) {
        if (!supported) {
          $("fbOtaSlotBadge").textContent = L("只读 ISO（不支持 OTA）", "Read-only ISO");
        } else if (st.pending_reboot && st.try_slot) {
          const nxtInfo = (st.slots && st.slots[st.try_slot]) || {};
          $("fbOtaSlotBadge").textContent = L(
            `Slot ${st.try_slot.toUpperCase()} (${nxtInfo.version || "new"}) 已就绪 · 待重启`,
            `Slot ${st.try_slot.toUpperCase()} (${nxtInfo.version || "new"}) Staged · Reboot`
          );
        } else {
          $("fbOtaSlotBadge").textContent = L(
            `当前 v${String(curVer).replace(/^v/i, "")} (Slot ${runSlot.toUpperCase()}) · 写入 Slot ${tgt}`,
            `v${String(curVer).replace(/^v/i, "")} (Slot ${runSlot.toUpperCase()}) · Target Slot ${tgt}`
          );
        }
      }
      if ($("btnFbOtaUpload")) $("btnFbOtaUpload").disabled = !supported;
      if ($("fbOtaFile")) $("fbOtaFile").disabled = !supported;
      if ($("fbOtaRebootRow")) {
        $("fbOtaRebootRow").classList.toggle("hidden", !(supported && (st.pending_reboot || (st.progress && st.progress.state === "staged"))));
      }
      if (!supported) {
        showAlert("fbOtaMsg", "warn", (st && st.message) || L("当前从只读 ISO 引导，仅统一磁盘镜像（v4.7+）支持直接导入最新系统固件。", "Booted from read-only ISO; flash unified v4.7+ disk image to enable A/B OTA."));
      } else if (!preloadedSt) {
        hideAlert("fbOtaMsg");
      }
    } catch (_) {}
  }

  if ($("btnFbOtaUpload")) {
    $("btnFbOtaUpload").addEventListener("click", () => runOtaUploadFlow({
      fileInputId: "fbOtaFile",
      btnId: "btnFbOtaUpload",
      progWrapId: "fbOtaProgWrap",
      progBarId: "fbOtaProgBar",
      progTextId: "fbOtaProgText",
      msgId: "fbOtaMsg",
      rebootRowId: "fbOtaRebootRow",
      onDone: async (d) => {
        await loadFirstBootOta(d && d.status ? d.status : null);
      },
    }));
  }

  if ($("btnFbOtaReboot")) {
    $("btnFbOtaReboot").addEventListener("click", async () => {
      const btn = $("btnFbOtaReboot"); btn.disabled = true;
      try {
        await api("/api/system/reboot", { method: "POST" });
        showAlert("fbOtaMsg", "ok", L("宿主机正在重启进入新版本系统，约 30–60 秒后刷新页面继续初始化或导入备份。", "Host is rebooting into the new OS version. Refresh in ~30–60 seconds to continue."));
      } catch (e) {
        btn.disabled = false;
        showAlert("fbOtaMsg", "err", e.message || L("重启触发失败。", "Failed to trigger reboot."));
      }
    });
  }

  // ==================== 2C/2D. DIAGNOSTICS, KERNEL TUNING (sysctl) & NIC ETHTOOL ====================
  function setDiagSubTab(tab) {
    activeDiagTab = tab;
    document.querySelectorAll("#diagSegTabs .nft-seg-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.dt === tab);
    });
    const paneMap = {
      conntrack: "diagPaneConntrack",
      tcpdump: "diagPaneTcpdump",
      sockets: "diagPaneSockets",
      neighbors: "diagPaneNeighbors",
    };
    Object.keys(paneMap).forEach((k) => {
      const el = $(paneMap[k]);
      if (el) el.classList.toggle("hidden", k !== tab);
    });
  }

  document.querySelectorAll("#diagSegTabs .nft-seg-btn").forEach((b) => {
    b.addEventListener("click", () => {
      setDiagSubTab(b.dataset.dt);
      loadDiagnosticsTab();
    });
  });

  if ($("btnJumpConntrack")) {
    $("btnJumpConntrack").addEventListener("click", () => {
      if ($("fwToolsMenu")) $("fwToolsMenu").classList.add("hidden");
      setDiagSubTab("conntrack");
      switchSubTab("netsec", "net-diag");
    });
  }

  function renderActiveDiagPane() {
    if (activeDiagTab === "conntrack" && diagCtState) renderConntrackTable();
    else if (activeDiagTab === "tcpdump") renderPcapTable();
    else if (activeDiagTab === "sockets") renderSocketsTable();
    else if (activeDiagTab === "neighbors") renderNeighborsTable();
  }

  async function loadDiagnosticsTab() {
    hideAlert("diagMsg");
    setDiagSubTab(activeDiagTab);
    if (activeDiagTab === "conntrack") await loadConntrack();
    else if (activeDiagTab === "tcpdump") await populateDiagIfaceLists();
    else if (activeDiagTab === "sockets") await loadSockets();
    else if (activeDiagTab === "neighbors") await loadNeighbors();
  }

  if ($("btnDiagRefresh")) $("btnDiagRefresh").addEventListener("click", loadDiagnosticsTab);

  async function populateDiagIfaceLists() {
    if (!netState.interfaces || !netState.interfaces.length) {
      try { netState = await api("/api/network/state"); } catch (_) {}
    }
    const ifaces = (netState.interfaces || []).map((i) => i.name).filter(Boolean);
    const pcapSel = $("pcapIface");
    if (pcapSel) {
      const prev = pcapSel.value || "any";
      pcapSel.innerHTML = `<option value="any">any</option>` + ifaces.map((n) => `<option value="${esc(n)}">${esc(n)}</option>`).join("");
      if (prev === "any" || ifaces.includes(prev)) pcapSel.value = prev;
    }
    renderPcapTable();
  }

  // --- Conntrack ---
  function renderConntrackTable() {
    const st = diagCtState || { count: 0, max: 0, pct: 0, entries: [], has_conntrack_cli: false, total_matched: 0, truncated: false };
    const pct = Math.max(0, Math.min(100, Number(st.pct) || 0));
    if ($("ctStatsText")) {
      const truncNote = st.truncated ? L(` · 仅展示前 ${st.entries.length} / ${st.total_matched} 条`, ` · showing ${st.entries.length} / ${st.total_matched}`) : "";
      $("ctStatsText").textContent = `${st.count} / ${st.max || "-"} (${pct}%)${truncNote}`;
    }
    const fill = $("ctMeterFill");
    if (fill) {
      fill.style.width = `${pct}%`;
      fill.className = "meter-fill" + (pct >= 85 ? " err" : (pct >= 70 ? " warn" : ""));
    }
    const hasCli = !!st.has_conntrack_cli;
    const kickFilteredBtn = $("btnCtKickFiltered");
    const flushBtn = $("btnCtFlushAll");
    if (kickFilteredBtn) {
      kickFilteredBtn.disabled = !hasCli;
      kickFilteredBtn.title = hasCli ? "" : L("当前镜像未安装 conntrack 工具", "conntrack CLI not installed on current image");
    }
    if (flushBtn) {
      flushBtn.disabled = !hasCli;
      flushBtn.title = hasCli ? "" : L("当前镜像未安装 conntrack 工具", "conntrack CLI not installed on current image");
    }
    const tbody = $("ctTableBody");
    if (!tbody) return;
    const rows = st.entries || [];
    if (!rows.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="muted">${L("当前无匹配的连接跟踪记录。", "No matching conntrack entries.")}</td></tr>`;
      return;
    }
    tbody.innerHTML = rows.map((r, idx) => {
      const src = r.sport ? `${r.src}:${r.sport}` : r.src;
      const dst = r.dport ? `${r.dst}:${r.dport}` : r.dst;
      const stBadge = r.state ? `<span class="badge ${r.state === "ESTABLISHED" || r.state === "ASSURED" ? "ok" : "warn"}">${esc(r.state)}</span>` : "-";
      const ttl = r.timeout ? `<span class="muted mono" style="margin-left:4px;">${r.timeout}s</span>` : "";
      const markVal = r.mark && r.mark !== "0" ? `<span class="topo-tag vm">${esc(r.mark)}</span>` : '<span class="muted">0</span>';
      const traf = r.packets || r.bytes ? `${r.packets} pkts · ${fmtSize(r.bytes)}` : "-";
      const kickBtn = hasCli
        ? `<button type="button" class="btn btn-danger btn-sm" onclick="window._kickCtFlow(${idx})">${L("断开", "Kick")}</button>`
        : `<button type="button" class="btn btn-secondary btn-sm" disabled title="${esc(L("需安装 conntrack", "Requires conntrack CLI"))}">${L("断开", "Kick")}</button>`;
      return `
        <tr>
          <td data-label="${esc(L("协议", "Proto"))}" class="mono">${esc(r.proto)}</td>
          <td data-label="${esc(L("源地址", "Source"))}" class="mono">${esc(src)}</td>
          <td data-label="${esc(L("目标地址", "Destination"))}" class="mono">${esc(dst)}</td>
          <td data-label="${esc(L("状态", "State"))}">${stBadge}${ttl}</td>
          <td data-label="${esc(L("标记", "Mark"))}" class="mono">${markVal}</td>
          <td data-label="${esc(L("流量", "Traffic"))}" class="mono">${esc(traf)}</td>
          <td data-label="${esc(L("操作", "Actions"))}" class="no-label">${kickBtn}</td>
        </tr>`;
    }).join("");
  }

  async function loadConntrack() {
    const q = new URLSearchParams();
    if ($("ctProto") && $("ctProto").value) q.set("proto", $("ctProto").value);
    if ($("ctIp") && $("ctIp").value.trim()) q.set("ip", $("ctIp").value.trim());
    if ($("ctPort") && $("ctPort").value.trim()) q.set("port", $("ctPort").value.trim());
    if ($("ctMark") && $("ctMark").value.trim()) q.set("mark", $("ctMark").value.trim());
    try {
      diagCtState = await api(`/api/net/conntrack?${q.toString()}`);
      renderConntrackTable();
    } catch (e) {
      showAlert("diagMsg", "err", e.message);
    }
  }

  window._kickCtFlow = async (idx) => {
    const r = diagCtState && diagCtState.entries && diagCtState.entries[idx];
    if (!r) return;
    hideAlert("diagMsg");
    try {
      const payload = { proto: r.proto, src: r.src, dst: r.dst };
      if (r.proto === "tcp" || r.proto === "udp") {
        if (r.sport) payload.sport = r.sport;
        if (r.dport) payload.dport = r.dport;
      }
      const res = await api("/api/net/conntrack/delete", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      showAlert("diagMsg", "ok", res.message || L("已清理该连接。", "Flow removed."));
      await loadConntrack();
    } catch (e) {
      showAlert("diagMsg", "err", e.message);
    }
  };

  if ($("btnCtSearch")) $("btnCtSearch").addEventListener("click", loadConntrack);
  ["ctIp", "ctPort", "ctMark"].forEach((id) => {
    if ($(id)) $(id).addEventListener("keydown", (e) => { if (e.key === "Enter") loadConntrack(); });
  });
  if ($("ctProto")) $("ctProto").addEventListener("change", loadConntrack);

  if ($("btnCtKickFiltered")) {
    $("btnCtKickFiltered").addEventListener("click", async () => {
      hideAlert("diagMsg");
      const proto = ($("ctProto") && $("ctProto").value) || "";
      const src = ($("ctIp") && $("ctIp").value.trim()) || "";
      const dport = ($("ctPort") && $("ctPort").value.trim()) || "";
      const mark = ($("ctMark") && $("ctMark").value.trim()) || "";
      if (!proto && !src && !dport && !mark) {
        return showAlert("diagMsg", "warn", L("请先填写至少一项筛选条件（协议、IP、端口或 Mark）。", "Specify at least one filter (proto, IP, port, or mark) first."));
      }
      if (!(await confirmAction({
        message: { zh: "确认踢除匹配当前筛选条件的 Conntrack 连接流？", en: "Delete conntrack flows matching the current filter?" },
        confirmText: { zh: "踢除", en: "Delete" },
      }))) return;
      try {
        const res = await api("/api/net/conntrack/delete", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ proto, src, dport, mark }),
        });
        showAlert("diagMsg", "ok", res.message || L("已清理匹配流。", "Matching flows removed."));
        await loadConntrack();
      } catch (e) {
        showAlert("diagMsg", "err", e.message);
      }
    });
  }

  if ($("btnCtFlushAll")) {
    $("btnCtFlushAll").addEventListener("click", async () => {
      hideAlert("diagMsg");
      if (!(await confirmAction({
        message: { zh: "清空全表会中断当前所有 NAT / 透明代理活跃连接（含正在进行的 SSH），确认继续？", en: "Flushing the entire conntrack table drops all active NAT / proxy sessions. Continue?" },
        confirmText: { zh: "清空全表", en: "Flush all" },
      }))) return;
      try {
        const res = await api("/api/net/conntrack/delete", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ flush_all: true }),
        });
        showAlert("diagMsg", "ok", res.message || L("已清空 Conntrack 表。", "Conntrack table flushed."));
        await loadConntrack();
      } catch (e) {
        showAlert("diagMsg", "err", e.message);
      }
    });
  }

  // --- Bounded tcpdump ---
  function renderPcapTable() {
    const tbody = $("pcapTableBody");
    const meta = $("pcapMeta");
    const dl = $("btnPcapDownload");
    if (!tbody) return;
    if (!diagPcapState) {
      if (meta) meta.textContent = L("选择接口并点击开始抓包（最长 15s / 最多 200 包，仅在 RAM 中暂存）。", "Select an interface and click Capture (max 15s / 200 packets, stored in RAM only).");
      if (dl) dl.classList.add("hidden");
      tbody.innerHTML = `<tr><td colspan="2" class="muted">${L("尚未抓包。", "No packets captured yet.")}</td></tr>`;
      return;
    }
    if (meta) {
      meta.textContent = `${diagPcapState.cmd} · ${diagPcapState.count} ${L("个数据包", "packets")} · ${fmtSize(diagPcapState.pcap_size)}`;
    }
    if (dl) dl.classList.toggle("hidden", !diagPcapState.pcap_ready);
    const pkts = diagPcapState.packets || [];
    if (!pkts.length) {
      tbody.innerHTML = `<tr><td colspan="2" class="muted">${L("抓包窗口内未捕获到匹配数据包。", "No matching packets captured in window.")}</td></tr>`;
      return;
    }
    tbody.innerHTML = pkts.map((p) => `
      <tr>
        <td data-label="${esc(L("时间戳", "Timestamp"))}" class="mono">${esc(p.ts)}</td>
        <td data-label="${esc(L("数据包摘要", "Packet Summary"))}" class="mono" style="word-break:break-all;">${esc(p.detail)}</td>
      </tr>`).join("");
  }

  if ($("btnPcapRun")) {
    $("btnPcapRun").addEventListener("click", async () => {
      hideAlert("diagMsg");
      const btn = $("btnPcapRun");
      btn.disabled = true;
      btn.textContent = L("抓包中...", "Capturing...");
      try {
        diagPcapState = await api("/api/net/diag/tcpdump", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            iface: ($("pcapIface") && $("pcapIface").value) || "any",
            bpf: ($("pcapBpf") && $("pcapBpf").value.trim()) || "",
            duration: Number(($("pcapDur") && $("pcapDur").value) || 8),
            max_packets: Number(($("pcapMax") && $("pcapMax").value) || 120),
          }),
        });
        renderPcapTable();
      } catch (e) {
        showAlert("diagMsg", "err", e.message);
      } finally {
        btn.disabled = false;
        btn.textContent = t("pcap_start");
      }
    });
  }

  // --- Listening Sockets (ss) ---
  function renderSocketsTable() {
    const tbody = $("ssTableBody");
    if (!tbody) return;
    const q = (($("ssFilter") && $("ssFilter").value) || "").trim().toLowerCase();
    const list = (diagSsList || []).filter((s) => {
      if (!q) return true;
      return `${s.proto} ${s.local} ${s.port} ${s.process} ${s.pid}`.toLowerCase().includes(q);
    });
    if ($("ssCount")) $("ssCount").textContent = `${list.length} / ${(diagSsList || []).length}`;
    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="muted">${L("无匹配的监听端口。", "No matching listening sockets.")}</td></tr>`;
      return;
    }
    tbody.innerHTML = list.map((s) => `
      <tr>
        <td data-label="${esc(L("协议", "Proto"))}" class="mono">${esc(s.proto)}</td>
        <td data-label="${esc(L("监听地址", "Local Address"))}" class="mono">${esc(s.addr || s.local)}</td>
        <td data-label="${esc(L("端口", "Port"))}" class="mono"><strong>${esc(s.port || "-")}</strong></td>
        <td data-label="${esc(L("状态", "State"))}"><span class="badge ${s.state === "LISTEN" ? "ok" : "warn"}">${esc(s.state)}</span></td>
        <td data-label="${esc(L("进程 / PID", "Process / PID"))}" class="mono">${s.process ? `${esc(s.process)}${s.pid ? ` (${esc(s.pid)})` : ""}` : '<span class="muted">-</span>'}</td>
      </tr>`).join("");
  }

  async function loadSockets() {
    try {
      const res = await api("/api/net/diag/sockets");
      diagSsList = res.sockets || [];
      renderSocketsTable();
    } catch (e) {
      showAlert("diagMsg", "err", e.message);
    }
  }
  if ($("ssFilter")) $("ssFilter").addEventListener("input", renderSocketsTable);

  // --- Neighbors (ARP / NDP) ---
  function renderNeighborsTable() {
    const tbody = $("neighTableBody");
    if (!tbody) return;
    const q = (($("neighFilter") && $("neighFilter").value) || "").trim().toLowerCase();
    const list = (diagNeighList || []).filter((n) => {
      if (!q) return true;
      return `${n.ip} ${n.lladdr} ${n.dev} ${n.state}`.toLowerCase().includes(q);
    });
    const devs = Array.from(new Set((diagNeighList || []).map((n) => n.dev).filter(Boolean)));
    const flushSel = $("neighFlushDev");
    if (flushSel) {
      const prev = flushSel.value;
      flushSel.innerHTML = devs.map((d) => `<option value="${esc(d)}">${esc(d)}</option>`).join("") || '<option value="">-</option>';
      if (devs.includes(prev)) flushSel.value = prev;
    }
    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="muted">${L("无匹配的邻居表记录。", "No matching neighbor entries.")}</td></tr>`;
      return;
    }
    tbody.innerHTML = list.map((n) => {
      const stCls = /REACHABLE|PERMANENT/.test(n.state) ? "ok" : (/FAILED|INCOMPLETE/.test(n.state) ? "err" : "warn");
      return `
        <tr>
          <td data-label="${esc(L("IP 地址", "IP Address"))}" class="mono">${esc(n.ip)}</td>
          <td data-label="${esc(L("MAC 地址", "MAC Address"))}" class="mono">${esc(n.lladdr || "-")}</td>
          <td data-label="${esc(L("接口", "Interface"))}" class="mono">${esc(n.dev)}</td>
          <td data-label="${esc(L("状态", "State"))}"><span class="badge ${stCls}">${esc(n.state || "-")}</span></td>
          <td data-label="${esc(L("操作", "Actions"))}" class="no-label">
            <button type="button" class="btn btn-danger btn-sm" onclick="window._delNeighbor('${escJsStr(n.ip)}','${escJsStr(n.dev)}')">${L("删除", "Del")}</button>
          </td>
        </tr>`;
    }).join("");
  }

  async function loadNeighbors() {
    try {
      const res = await api("/api/net/diag/neighbors");
      diagNeighList = res.neighbors || [];
      renderNeighborsTable();
    } catch (e) {
      showAlert("diagMsg", "err", e.message);
    }
  }
  if ($("neighFilter")) $("neighFilter").addEventListener("input", renderNeighborsTable);

  window._delNeighbor = async (ip, dev) => {
    hideAlert("diagMsg");
    try {
      const res = await api("/api/net/diag/neighbors/delete", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip, dev }),
      });
      showAlert("diagMsg", "ok", res.message || L("已删除邻居项。", "Neighbor deleted."));
      await loadNeighbors();
    } catch (e) {
      showAlert("diagMsg", "err", e.message);
    }
  };

  if ($("btnNeighFlush")) {
    $("btnNeighFlush").addEventListener("click", async () => {
      hideAlert("diagMsg");
      const dev = ($("neighFlushDev") && $("neighFlushDev").value) || "";
      if (!dev) return;
      if (!(await confirmAction({
        message: { zh: `确认清空接口 ${dev} 的全部 ARP/NDP 邻居缓存？`, en: `Flush all ARP/NDP neighbors on ${dev}?` },
        confirmText: { zh: "清空", en: "Flush" },
      }))) return;
      try {
        const res = await api("/api/net/diag/neighbors/delete", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ flush_dev: dev }),
        });
        showAlert("diagMsg", "ok", res.message || L("已清空邻居缓存。", "Neighbor cache flushed."));
        await loadNeighbors();
      } catch (e) {
        showAlert("diagMsg", "err", e.message);
      }
    });
  }

  // --- #2 System Kernel Tuning (sysctl) ---
  const SYSCTL_LABELS = {
    "net.ipv4.tcp_congestion_control": () => L("TCP 拥塞控制算法", "TCP Congestion Control"),
    "net.core.default_qdisc": () => L("默认队列调度器 (qdisc)", "Default Queue Discipline"),
    "net.core.rmem_max": () => L("Socket 接收缓冲区上限 (bytes)", "Socket Recv Buffer Max (bytes)"),
    "net.core.wmem_max": () => L("Socket 发送缓冲区上限 (bytes)", "Socket Send Buffer Max (bytes)"),
    "net.core.netdev_max_backlog": () => L("网卡接收队列积压上限", "NIC Ingress Backlog Max"),
    "net.ipv4.tcp_fastopen": () => L("TCP Fast Open (TFO)", "TCP Fast Open (TFO)"),
    "net.ipv4.tcp_mtu_probing": () => L("TCP 路径 MTU 自动探测", "TCP MTU Probing"),
    "net.ipv4.tcp_slow_start_after_idle": () => L("连接空闲后重新慢启动", "Slow Start After Idle"),
    "net.netfilter.nf_conntrack_max": () => L("连接跟踪表最大容量", "Max Conntrack Entries"),
    "net.core.somaxconn": () => L("Listen 全连接队列上限", "Socket Listen Backlog (somaxconn)"),
    "net.ipv4.tcp_max_syn_backlog": () => L("SYN 半连接队列上限", "TCP SYN Backlog Max"),
    "net.ipv4.tcp_tw_reuse": () => L("TIME_WAIT 端口复用", "TIME_WAIT Socket Reuse"),
    "net.ipv4.tcp_fin_timeout": () => L("FIN_WAIT_2 超时时间 (秒)", "TCP FIN Timeout (sec)"),
    "net.ipv4.ip_local_port_range": () => L("本地出站临时端口范围", "Local Ephemeral Port Range"),
    "fs.file-max": () => L("系统最大打开文件句柄数", "System Max File Descriptors"),
    "net.ipv4.ip_forward": () => L("IPv4 路由转发", "IPv4 Forwarding"),
    "net.ipv6.conf.all.forwarding": () => L("IPv6 路由转发", "IPv6 Forwarding"),
    "net.ipv4.conf.all.rp_filter": () => L("反向路径校验 (all)", "Reverse Path Filter (all)"),
    "net.ipv4.conf.default.rp_filter": () => L("反向路径校验 (default)", "Reverse Path Filter (default)"),
    "net.ipv4.conf.all.route_localnet": () => L("允许本机环回路由 (TPROXY/DNAT)", "Route Localnet (TPROXY/DNAT)"),
    "net.ipv4.conf.all.accept_redirects": () => L("接受 ICMP 路由重定向", "Accept ICMP Redirects"),
    "net.ipv4.conf.all.send_redirects": () => L("发送 ICMP 路由重定向", "Send ICMP Redirects"),
    "vm.swappiness": () => L("Swap 交换倾向 (0-100)", "VM Swappiness (0-100)"),
    "vm.vfs_cache_pressure": () => L("VFS 目录/inode 缓存回收倾向", "VFS Cache Pressure"),
    "vm.dirty_ratio": () => L("内存脏页同步刷写上限 (%)", "Dirty Page Ratio (%)"),
    "vm.dirty_background_ratio": () => L("后台异步刷写脏页阈值 (%)", "Dirty Background Ratio (%)"),
    "vm.overcommit_memory": () => L("内存过量分配策略", "Memory Overcommit Policy"),
    "kernel.panic": () => L("内核 Panic 自动重启延迟 (秒)", "Auto-Reboot on Kernel Panic (sec)"),
    "net.ipv4.tcp_syncookies": () => L("SYN Cookies 防洪保护", "TCP SYN Cookies"),
    "net.ipv4.icmp_echo_ignore_broadcasts": () => L("忽略广播 Ping (防 Smurf)", "Ignore Broadcast ICMP Echo"),
    "kernel.kptr_restrict": () => L("内核指针地址暴露限制", "Kernel Pointer Restriction"),
    "kernel.dmesg_restrict": () => L("限制非特权用户读取 dmesg", "Restrict Unprivileged dmesg"),
    "net.bridge.bridge-nf-call-iptables": () => L("br_netfilter 网桥过 IPv4 钩子", "br_netfilter Bridge IPv4 Hook"),
    "net.bridge.bridge-nf-call-ip6tables": () => L("br_netfilter 网桥过 IPv6 钩子", "br_netfilter Bridge IPv6 Hook"),
  };

  function sysctlEnumLabel(key, v) {
    if (key.endsWith(".rp_filter")) {
      if (v === "0") return L("0 - 关闭", "0 - Disabled");
      if (v === "1") return L("1 - 严格", "1 - Strict");
      return L("2 - 宽松（旁路由推荐）", "2 - Loose (Rec)");
    }
    if (key === "net.ipv4.tcp_fastopen") {
      if (v === "0") return L("0 - 关闭", "0 - Off");
      if (v === "1") return L("1 - 仅客户端", "1 - Client only");
      return L("3 - 客户端 + 服务端", "3 - Client + Server");
    }
    if (key === "net.ipv4.tcp_mtu_probing") {
      if (v === "0") return L("0 - 关闭", "0 - Off");
      if (v === "1") return L("1 - 遇黑洞自动探测", "1 - On black hole");
      return L("2 - 始终探测", "2 - Always");
    }
    if (key === "net.ipv4.tcp_tw_reuse") {
      if (v === "0") return L("0 - 关闭", "0 - Off");
      if (v === "1") return L("1 - 全局启用", "1 - Global");
      return L("2 - 仅本机回环", "2 - Loopback only");
    }
    if (key === "vm.overcommit_memory") {
      if (v === "0") return L("0 - 启发式默认", "0 - Heuristic");
      if (v === "1") return L("1 - 总是允许", "1 - Always");
      return L("2 - 严格限制", "2 - Strict");
    }
    if (key === "kernel.kptr_restrict") {
      if (v === "0") return L("0 - 不限制", "0 - Unrestricted");
      if (v === "1") return L("1 - 仅特权可见", "1 - Privileged only");
      return L("2 - 全部隐藏", "2 - Always hidden");
    }
    return v;
  }

  function renderSysctlGroups() {
    const wrap = $("sysctlGroupsWrap");
    if (!wrap || !sysctlState) return;
    if ($("sysctlConfPath") && sysctlState.conf_path) $("sysctlConfPath").textContent = sysctlState.conf_path;

    const groups = [
      { id: "net_transport", title: L("网络传输与吞吐优化", "Network Transport & Throughput") },
      { id: "concurrency", title: L("高并发与负载能力", "High Concurrency & Load Capacity") },
      { id: "routing", title: L("路由与旁路由转发", "Routing & Side-Router Forwarding") },
      { id: "memory_host", title: L("内存管理与宿主机稳定性", "Memory & Host Stability") },
      { id: "hardening", title: L("内核安全加固", "Kernel Hardening") },
    ];
    const items = sysctlState.items || [];

    const isMobile = window.innerWidth <= 768;
    wrap.innerHTML = groups.map((g, gIdx) => {
      const gItems = items.filter((it) => it.group === g.id);
      if (!gItems.length) return "";
      const rows = gItems.map((it) => {
        const curVal = it.live !== null && it.live !== undefined ? String(it.live) : (it.saved || it.recommended);
        const label = SYSCTL_LABELS[it.key] ? SYSCTL_LABELS[it.key]() : it.key;
        const disabledAttr = !it.available && it.optional ? "disabled" : "";
        let ctrl = "";
        if (it.kind === "bool01") {
          ctrl = `<select class="sysctl-inp" data-key="${esc(it.key)}" ${disabledAttr}>
            <option value="1" ${curVal === "1" ? "selected" : ""}>1 (${L("开启", "On")})</option>
            <option value="0" ${curVal === "0" ? "selected" : ""}>0 (${L("关闭", "Off")})</option>
          </select>`;
        } else if (it.kind === "int") {
          ctrl = `<input type="number" class="sysctl-inp" data-key="${esc(it.key)}" value="${esc(curVal)}" min="${it.min ?? 0}" max="${it.max ?? 4194304}" ${disabledAttr}>`;
        } else if (it.kind === "port_range") {
          ctrl = `<input type="text" class="sysctl-inp mono" data-key="${esc(it.key)}" value="${esc(curVal)}" placeholder="1024 65535" ${disabledAttr}>`;
        } else {
          ctrl = `<select class="sysctl-inp" data-key="${esc(it.key)}" ${disabledAttr}>` +
            (it.options || []).map((o) => `<option value="${esc(o)}" ${curVal === o ? "selected" : ""}>${esc(sysctlEnumLabel(it.key, o))}</option>`).join("") +
            `</select>`;
        }
        const statusBadge = !it.available
          ? `<span class="badge warn">${L("模块未加载", "Module unloaded")}</span>`
          : (it.saved && it.saved === it.live
            ? `<span class="badge ok">${L("已持久化", "Persisted")}</span>`
            : `<span class="muted mono" style="font-size:11px;">${L("推荐", "Rec")}: ${esc(it.recommended)}</span>`);
        return `
          <div class="sysctl-item">
            <div class="sysctl-meta">
              <div class="sysctl-name">${esc(label)}</div>
              <div class="sysctl-key mono">${esc(it.key)}</div>
            </div>
            <div class="sysctl-ctrl">${ctrl}</div>
            <div class="sysctl-stat">${statusBadge}</div>
          </div>`;
      }).join("");

      const openAttr = (!isMobile || gIdx === 0) ? " open" : "";
      return `
        <details class="sysctl-group"${openAttr}>
          <summary>
            <span>${esc(g.title)}</span>
            <span class="row" style="gap:8px; flex-wrap:nowrap;">
              <span class="bento-pill mono">${gItems.length}</span>
              <span class="sysctl-chev">▶</span>
            </span>
          </summary>
          <div class="sysctl-list">${rows}</div>
        </details>`;
    }).join("");
  }

  async function loadSysctlTab() {
    hideAlert("sysctlMsg");
    try {
      sysctlState = await api("/api/net/sysctl");
      renderSysctlGroups();
    } catch (e) {
      showAlert("sysctlMsg", "err", e.message);
    }
  }
  if ($("btnSysctlRefresh")) $("btnSysctlRefresh").addEventListener("click", loadSysctlTab);

  document.querySelectorAll(".sysctl-preset-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (!sysctlState || !sysctlState.presets) return;
      const pid = btn.dataset.preset;
      const preset = sysctlState.presets[pid];
      if (!preset) return;
      let count = 0;
      document.querySelectorAll(".sysctl-inp").forEach((el) => {
        if (el.disabled) return;
        const k = el.dataset.key;
        if (preset[k] !== undefined) {
          el.value = preset[k];
          count += 1;
        }
      });
      showAlert("sysctlMsg", "ok", L(`已填入「${btn.textContent}」共 ${count} 项参数，点击「应用并持久化」生效。`, `Filled ${count} parameters for "${btn.textContent}". Click Apply & Persist to activate.`));
    });
  });

  if ($("btnSysctlApply")) {
    $("btnSysctlApply").addEventListener("click", async () => {
      hideAlert("sysctlMsg");
      const values = {};
      document.querySelectorAll(".sysctl-inp").forEach((el) => {
        if (!el.disabled) values[el.dataset.key] = el.value.trim();
      });
      const btn = $("btnSysctlApply");
      btn.disabled = true;
      try {
        const res = await api("/api/net/sysctl/apply", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ values }),
        });
        sysctlState = res.state || sysctlState;
        renderSysctlGroups();
        const warnTxt = (res.warnings || []).length ? ` (${res.warnings.join("; ")})` : "";
        showAlert("sysctlMsg", "ok", L(`已实时应用 ${(res.applied || []).length} 项并写入 99-appliance-net.conf，请点击「保存到 U 盘」持久化。`, `Applied ${(res.applied || []).length} parameters and wrote 99-appliance-net.conf. Click Save to USB to persist.`) + warnTxt);
        refreshOverview();
      } catch (e) {
        showAlert("sysctlMsg", "err", e.message);
      } finally {
        btn.disabled = false;
      }
    });
  }

  // --- #8 Physical NIC Hardware, Multi-Queue, Ring Buffer & RPS Modal (ethtool) ---
  function renderEthtoolModal() {
    const body = $("etModalBody");
    if (!body || !ethtoolState) return;
    const st = ethtoolState;
    const info = st.info || {};
    const drv = st.driver || {};
    const feat = st.features || {};
    const eee = st.eee || {};
    const ch = st.channels || { supported: false, adjustable: false, max: {}, current: {} };
    const rg = st.ring || { supported: false, adjustable: false, max: {}, current: {} };
    const rps = st.rps || { supported: false, cpu_count: 1, rx_queue_count: 0, enabled: false, current_mask: "0", all_cpu_mask: "0" };
    const errs = st.error_stats || [];

    // Hardware Channels (Multi-Queue) section
    let chanHtml = "";
    if (!ch.supported) {
      chanHtml = `<span class="badge warn">${L("驱动不支持队列查询", "Not supported by driver")}</span>`;
    } else if (!ch.adjustable) {
      const summary = ["combined", "rx", "tx"]
        .filter((k) => ch.max[k] !== null && ch.max[k] !== undefined)
        .map((k) => `${k.toUpperCase()}=${ch.current[k] ?? ch.max[k]}/${ch.max[k]}`)
        .join(" · ");
      chanHtml = `<span class="badge warn">${L("硬件单队列", "Single-Queue NIC")}</span> <span class="muted mono" style="margin-left:6px;">${esc(summary)}</span>`;
    } else {
      const fields = ["combined", "rx", "tx"].filter((k) => (ch.max[k] || 0) > 1).map((k) => `
        <div class="field" style="margin:0;">
          <label class="lbl">${k.toUpperCase()} (1-${ch.max[k]})</label>
          <input type="number" class="et-chan-inp" data-ckey="${k}" min="1" max="${ch.max[k]}" value="${ch.current[k] ?? 1}" style="width:110px;">
        </div>`).join("");
      chanHtml = `<div class="row" style="gap:12px;">${fields}</div>`;
    }

    // Ring Buffer section
    let ringHtml = "";
    if (!rg.supported) {
      ringHtml = `<span class="muted">${L("驱动不支持 Ring Buffer 查询", "Not supported by driver")}</span>`;
    } else {
      const rFields = ["rx", "tx"].filter((k) => (rg.max[k] || 0) > 0).map((k) => `
        <div class="field" style="margin:0;">
          <label class="lbl">${k.toUpperCase()} Ring (Max ${rg.max[k]})</label>
          <input type="number" class="et-ring-inp" data-rkey="${k}" min="32" max="${rg.max[k]}" value="${rg.current[k] ?? rg.max[k]}" style="width:120px;">
        </div>`).join("");
      ringHtml = `<div class="row" style="gap:12px;">${rFields}</div>`;
    }

    // Software Multi-Queue (RPS) section
    const rpsHtml = rps.supported
      ? `<div class="row-between">
          <label class="check-row" style="margin:0;">
            <input type="checkbox" id="etRpsCb" ${rps.enabled ? "checked" : ""}>
            <span>${L("启用 RPS 软件多队列（跨核分摊单队列收包软中断）", "Enable RPS Software Multi-Queue (spread RX IRQ across CPU cores)")}</span>
          </label>
          <span class="muted mono" style="font-size:11px;">${rps.cpu_count} ${L("核", "Cores")} · mask 0x${esc(rps.current_mask)}</span>
        </div>`
      : `<span class="muted">${L("单核环境或无 RX 队列，无需 RPS", "Single-core host or no RX queues")}</span>`;

    const featureRows = [
      { key: "eee", label: L("节能以太网 (EEE)", "Energy-Efficient Ethernet (EEE)"), fixed: !eee.supported, enabled: eee.enabled, note: eee.supported ? eee.status_text : L("硬件不支持", "Unsupported") },
      { key: "gro", label: "GRO (Generic Receive Offload)", fixed: !!(feat.gro && feat.gro.fixed), enabled: feat.gro ? feat.gro.enabled : null },
      { key: "gso", label: "GSO (Generic Segmentation Offload)", fixed: !!(feat.gso && feat.gso.fixed), enabled: feat.gso ? feat.gso.enabled : null },
      { key: "tso", label: "TSO (TCP Segmentation Offload)", fixed: !!(feat.tso && feat.tso.fixed), enabled: feat.tso ? feat.tso.enabled : null },
      { key: "rx", label: L("RX 校验和卸载", "RX Checksum Offload"), fixed: !!(feat.rx && feat.rx.fixed), enabled: feat.rx ? feat.rx.enabled : null },
      { key: "tx", label: L("TX 校验和卸载", "TX Checksum Offload"), fixed: !!(feat.tx && feat.tx.fixed), enabled: feat.tx ? feat.tx.enabled : null },
    ];

    const featHtml = featureRows.map((f) => {
      const checked = f.enabled ? "checked" : "";
      const dis = f.fixed || f.enabled === null ? "disabled" : "";
      const badge = f.enabled === null
        ? `<span class="badge warn">${esc(f.note || L("不可用", "N/A"))}</span>`
        : (f.fixed ? `<span class="muted mono">[fixed]</span>` : (f.note ? `<span class="muted mono" style="font-size:11px;">${esc(f.note)}</span>` : ""));
      return `
        <div class="row-between" style="padding:7px 0; border-bottom:1px solid var(--border);">
          <label class="check-row" style="margin:0;">
            <input type="checkbox" class="et-feat-cb" data-fkey="${esc(f.key)}" ${checked} ${dis}>
            <span>${esc(f.label)}</span>
          </label>
          <div>${badge}</div>
        </div>`;
    }).join("");

    const errHtml = errs.length
      ? `<div class="kv-grid" style="margin-top:8px;">` + errs.map((e) => `
          <div class="kv-item">
            <div class="k mono">${esc(e.name)}</div>
            <div class="v mono" style="${e.value > 0 ? "color:var(--err-text);" : ""}">${e.value}</div>
          </div>`).join("") + `</div>`
      : `<div class="muted" style="margin-top:6px;">${L("驱动未暴露硬件错误计数。", "No driver error counters exposed.")}</div>`;

    body.innerHTML = `
      <div class="kv-grid" style="margin-bottom:14px;">
        <div class="kv-item"><div class="k">${L("链路速率 / 双工", "Speed / Duplex")}</div><div class="v mono">${esc(info.speed || "-")} / ${esc(info.duplex || "-")}</div></div>
        <div class="kv-item"><div class="k">${L("链路状态 / 自协商", "Link / Auto-Neg")}</div><div class="v mono">${esc(info.link_detected || "-")} · ${esc(info.auto_neg || "-")}</div></div>
        <div class="kv-item"><div class="k">${L("驱动 / 版本", "Driver / Version")}</div><div class="v mono">${esc(drv.driver || "-")} ${esc(drv.version || "")}</div></div>
        <div class="kv-item"><div class="k">PCI Bus</div><div class="v mono">${esc(drv.bus_info || "-")}</div></div>
      </div>
      <div class="sub-card" style="margin-bottom:14px;">
        <div class="lbl" style="margin-bottom:8px;">${L("多队列 (Channels / RPS) 与环形缓冲 (Ring Buffer)", "Multi-Queue (Channels / RPS) & Ring Buffer")}</div>
        <div style="margin-bottom:10px;">${chanHtml}</div>
        <div style="margin-bottom:10px;">${ringHtml}</div>
        <div style="padding-top:8px; border-top:1px solid var(--border);">${rpsHtml}</div>
      </div>
      <div class="sub-card" style="margin-bottom:14px;">
        <div class="lbl" style="margin-bottom:6px;">${L("硬件卸载与省电特性", "Hardware Offloads & EEE")}</div>
        ${featHtml}
      </div>
      <div class="sub-card">
        <div class="lbl" style="margin-bottom:4px;">${L("硬件错包 / 丢包计数 (ethtool -S)", "Hardware Error & Drop Counters (ethtool -S)")}</div>
        ${errHtml}
      </div>`;
  }

  async function loadNicEthtool(iface) {
    hideAlert("etMsg");
    activeEthtoolIface = iface;
    if ($("etIfaceTitle")) $("etIfaceTitle").textContent = iface;
    if ($("etModalBody")) $("etModalBody").innerHTML = `<div class="muted">${L("读取网卡硬件信息中...", "Loading NIC hardware state...")}</div>`;
    try {
      ethtoolState = await api(`/api/net/ethtool?iface=${encodeURIComponent(iface)}`);
      renderEthtoolModal();
    } catch (e) {
      showAlert("etMsg", "err", e.message);
      if ($("etModalBody")) $("etModalBody").innerHTML = "";
    }
  }

  window._openEthtool = (iface) => {
    openModal("modalNicEthtool");
    loadNicEthtool(iface);
  };
  if ($("btnEtRefresh")) $("btnEtRefresh").addEventListener("click", () => { if (activeEthtoolIface) loadNicEthtool(activeEthtoolIface); });

  if ($("btnEtApply")) {
    $("btnEtApply").addEventListener("click", async () => {
      if (!activeEthtoolIface) return;
      hideAlert("etMsg");
      const options = {};
      document.querySelectorAll(".et-feat-cb").forEach((cb) => {
        if (!cb.disabled) options[cb.dataset.fkey] = cb.checked;
      });
      const channels = {};
      document.querySelectorAll(".et-chan-inp").forEach((inp) => {
        if (inp.value.trim() !== "") channels[inp.dataset.ckey] = Number(inp.value);
      });
      if (Object.keys(channels).length) options.channels = channels;
      const ring = {};
      document.querySelectorAll(".et-ring-inp").forEach((inp) => {
        if (inp.value.trim() !== "") ring[inp.dataset.rkey] = Number(inp.value);
      });
      if (Object.keys(ring).length) options.ring = ring;
      if ($("etRpsCb")) options.rps = $("etRpsCb").checked;

      const btn = $("btnEtApply");
      btn.disabled = true;
      try {
        const res = await api("/api/net/ethtool/apply", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ iface: activeEthtoolIface, options }),
        });
        ethtoolState = res.state || ethtoolState;
        renderEthtoolModal();
        const warnTxt = (res.warnings || []).length ? ` (${res.warnings.join("; ")})` : "";
        showAlert("etMsg", "ok", L(`已应用 ${(res.applied || []).join(", ") || "无变更"} 并写入 ethtool.json。`, `Applied ${(res.applied || []).join(", ") || "no changes"} and saved to ethtool.json.`) + warnTxt);
        refreshOverview();
      } catch (e) {
        showAlert("etMsg", "err", e.message);
      } finally {
        btn.disabled = false;
      }
    });
  }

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

  bootCheck();
})();
