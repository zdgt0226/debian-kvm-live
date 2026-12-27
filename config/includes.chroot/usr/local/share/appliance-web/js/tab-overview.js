// M5b: overview tab — topology, auth/login/first-boot wizard, top-bar
// status, unsaved-changes popover and the navigation / tab-switching
// orchestration. Split from the former monolithic app.js
// (docs/COLLABORATION_DESIGN.md §6.3); classic script, no modules.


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
      plugins: ["plug-installed", "plug-store"],
      system: ["sys-backup", "sys-maint", "sys-ota", "sys-sysctl"]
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
    else if (subId === "sys-backup") { refreshOverview(); loadSystemBackupTab(); }
    else if (subId === "sys-maint") { refreshOverview(); loadSystemMaintTab(); }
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
    else if (subId === "plug-installed") loadPluginsInstalledTab();
    else if (subId === "plug-store") loadPluginsStoreTab();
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
    plugins: ["plug-installed", "plug-store"],
    system: ["sys-backup", "sys-maint", "sys-ota", "sys-sysctl"]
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
    const validTabs = ["overview", "netsec", "gateway", "vms", "console", "plugins", "system"];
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
    const isSecondary = ["gateway", "console", "plugins", "system"].includes(tab);
    if ($("btnMobileMore")) {
      $("btnMobileMore").classList.toggle("active", isSecondary);
      $("btnMobileMore").setAttribute("aria-expanded", "false");
    }
    document.querySelectorAll("[data-sheet-tab]").forEach((b) => {
      b.classList.toggle("active", b.dataset.sheetTab === tab);
    });
    ["overview", "netsec", "gateway", "vms", "console", "plugins", "system"].forEach((id) => {
      $("tab-" + id).classList.toggle("hidden", id !== tab);
    });
    $("mobileSheetBackdrop").classList.add("hidden");
    applyI18n();

    if (tab === "overview") { syncUrlHash("overview", ""); refreshOverview(); }
    else if (tab === "netsec") switchSubTab("netsec", activeSub.netsec);
    else if (tab === "gateway") switchSubTab("gateway", activeSub.gateway);
    else if (tab === "vms") switchSubTab("vms", activeSub.vms);
    else if (tab === "console") switchSubTab("console", activeSub.console);
    else if (tab === "plugins") switchSubTab("plugins", activeSub.plugins);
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
        <div class="topo-node" data-action="gotoTab" data-arg="netsec">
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
          <div class="topo-node" data-action="gotoTab" data-arg="vms">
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
            <div class="topo-node" data-action="gotoTab" data-arg="vms">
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
    const ramVm = storage.ram_vm || storage.run_vm;
    if (ramVm && ramVm.mounted) {
      setMeter("mRunVm", ramVm.used_pct, ramVm.used_mb, ramVm.avail_mb, ramVm.total_mb);
    }
    if (storage.overlay && storage.overlay.mounted) {
      setMeter("mOverlay", storage.overlay.used_pct, storage.overlay.used_mb, storage.overlay.avail_mb, storage.overlay.total_mb);
    }
    if ($("stUsbState")) $("stUsbState").textContent = storage.usb_runtime_mounted ? "Mounted (Busy)" : "Detached (Safe)";

    // M3: /run/vm water-level badge + P3 cache / S.M.A.R.T. one-line summary.
    const ramvm = storage.ram_vm || {};
    const runVmFlag = $("mRunVmFlag");
    if (runVmFlag) {
      if (ramvm.mounted && (ramvm.warn_level === "warn" || ramvm.warn_level === "crit")) {
        runVmFlag.textContent = L("高水位", "HIGH");
        runVmFlag.className = "badge " + (ramvm.warn_level === "crit" ? "err" : "warn");
      } else {
        runVmFlag.className = "badge hidden";
      }
    }
    const shParts = [];
    if (ramvm.mounted && ramvm.warn_level !== "ok") shParts.push(`/run/vm ${ramvm.used_pct}%`);
    const p3 = storage.persistence || {};
    if (p3.cached) shParts.push(`P3 ${p3.used_pct}%`);
    const smart = storage.smart || {};
    shParts.push(smart.available ? `SMART ${smart.status === "passed" ? "ok" : "FAILED"}` : "SMART n/a");
    if ($("stStorageHealth")) $("stStorageHealth").textContent = shParts.join(" · ");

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
    if (p === "etc/appliance/plugins.json" || p.startsWith("etc/appliance/plugins/")) return { id: "plugins", label: () => L("应用插件", "Plugins") };
    if (p === "etc/appliance/credentials.shadow" || p.startsWith("etc/ssh/") || p.startsWith("root/.ssh/") || p === "etc/hostname" || p === "etc/hosts" || p === "etc/machine-id" || p === "etc/appliance/initialized" || p.startsWith("etc/live/") || p === "etc/appliance/apt-mirror.json" || p === "etc/apt/sources.list") {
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
      if (activeTab === "system" && activeSub.system === "sys-backup") loadSystemBackupTab();
    } catch (e) { showAlert("globalMsg", "err", e.message); }
    finally { btns.forEach((b) => { b.disabled = false; b.textContent = t("btn_save_usb"); }); }
  }
  if ($("btnSaveTop")) $("btnSaveTop").addEventListener("click", doSaveUsb);
  $("btnRefreshOverview").addEventListener("click", refreshOverview);
  if ($("btnQuickTerm")) $("btnQuickTerm").addEventListener("click", () => openTerminalModal());
  if ($("btnGoNetFromTopo")) $("btnGoNetFromTopo").addEventListener("click", () => { activeSub.netsec = "net-ifaces"; switchTab("netsec"); });

