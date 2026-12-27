// M5b: system tab — web terminal & logs/log policy, local & remote
// backup, active alert push (M2), SSH keys, USB power management and
// the unified A/B OTA upgrade (incl. first-boot OTA). Split from the
// former monolithic app.js (docs/COLLABORATION_DESIGN.md §6.3);
// classic script, no modules.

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
            <button type="button" class="btn btn-secondary btn-sm" data-action="rollbackUsbHistory" data-arg="${esc(it.name)}">${L("回滚到此版本", "Rollback")}</button>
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
  function loadSystemMaintTab() {
    loadAlertsOverview();
    loadSshKeys();
    loadUsbPmStatus();
    loadAptMirror();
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
  // backup (APPLNC1 / APPLNC2 envelope) can prompt for its passphrase before sending.
  async function uploadRestoreArchive(fileInputId, msgId, progWrapId, progBarId, progTextId) {
    hideAlert(msgId);
    const inp = $(fileInputId);
    if (!inp.files || !inp.files.length) return showAlert(msgId, "err", L("请先选择备份归档文件（.tar.gz）。", "Select a backup archive (.tar.gz) first."));
    const isPreInit = !appStatus || !appStatus.initialized;
    const file = inp.files[0];
    // Detect the openssl envelope magic ("APPLNC1\n" legacy or "APPLNC2\n" EtM) in the first 8 bytes.
    let uploadPassphrase = "";
    try {
      const headBuf = new Uint8Array(await file.slice(0, 8).arrayBuffer());
      const magicV1 = [0x41, 0x50, 0x50, 0x4c, 0x4e, 0x43, 0x31, 0x0a]; // APPLNC1\n
      const magicV2 = [0x41, 0x50, 0x50, 0x4c, 0x4e, 0x43, 0x32, 0x0a]; // APPLNC2\n
      if (magicV1.every((b, i) => headBuf[i] === b) || magicV2.every((b, i) => headBuf[i] === b)) {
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
                <button type="button" class="btn btn-secondary btn-sm" data-action="dryRunRemoteBackup" data-arg="${esc(it.name)}">${L("试恢复校验", "Verify (Dry-Run)")}</button>
                <button type="button" class="btn btn-secondary btn-sm" data-action="restoreRemoteBackup" data-arg="${esc(it.name)}">${L("恢复到 U 盘", "Restore to USB")}</button>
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

  // M1: lossless remote-backup verification (dry-run) — RAM-only validation,
  // never touches live configuration or USB state.
  window._dryRunRemoteBackup = async (filename) => {
    hideAlert("rbMsg");
    try {
      const r = await api("/api/backup/remote/dry-run", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ filename }),
      });
      const parts = [L(
        `校验通过：${r.file_count} 个文件，解压体积 ${fmtSize(r.uncompressed_bytes || 0)}。`,
        `Verified: ${r.file_count} files, ${fmtSize(r.uncompressed_bytes || 0)} uncompressed.`
      )];
      if (r.encrypted) {
        parts.push(r.envelope_version >= 2
          ? L("APPLNC2 加密，EtM 完整性校验通过。", "APPLNC2 encrypted, EtM integrity verified.")
          : L("APPLNC1 旧版加密（无 MAC 认证）。", "Legacy APPLNC1 encryption (no MAC)."));
      }
      const warns = Array.isArray(r.warnings) ? r.warnings : [];
      if (warns.length) parts.push(warns.join(" "));
      showAlert("rbMsg", warns.length ? "warn" : "ok", parts.join(" "));
    } catch (e) { showAlert("rbMsg", "err", e.message); }
  };

  // --- M2: Proactive alert push (webhook / Telegram) ---
  function renderAlertsHistory(hist) {
    const tbody = $("alHistTbody");
    if (!tbody) return;
    const rows = Array.isArray(hist) ? hist : [];
    const evKeys = { watchdog_reboot: "al_ev_wd", ota_rollback: "al_ev_ota", backup_failed: "al_ev_backup", all_nodes_offline: "al_ev_nodes", bird_failopen: "al_ev_bird", test: "al_ev_test" };
    const evText = (ev) => {
      const key = evKeys[String(ev)] || "al_ev_test";
      return i18nKeyExists(key) ? t(key) : String(ev || "-");
    };
    const sevText = (sev) => {
      const s = String(sev || "").toLowerCase();
      const key = "al_sev_" + s;
      return i18nKeyExists(key) ? t(key) : (s ? s.toUpperCase() : "-");
    };
    tbody.innerHTML = rows.length ? rows.map((h) => {
      const ok = !!h.sent;
      const detail = (h.channels || []).map((c) => `${c.channel}: ${c.ok ? "OK" : (c.error || "failed")}`).join(" · ");
      return `
        <tr>
          <td data-label="${esc(t("al_hist_col_time"))}" class="mono" style="font-size:11.5px;">${esc(h.ts || "-")}</td>
          <td data-label="${esc(t("al_hist_col_event"))}">${esc(evText(h.event))}</td>
          <td data-label="${esc(t("al_hist_col_severity"))}">${esc(sevText(h.severity))}</td>
          <td class="no-label">
            <span class="badge ${ok ? "ok" : "err"}" title="${esc(detail)}">${esc(ok ? t("al_sent_ok") : t("al_sent_fail"))}</span>
          </td>
        </tr>`;
    }).join("") : `<tr><td colspan="4" class="muted">${esc(t("al_hist_empty"))}</td></tr>`;
  }

  function renderAlertsOverview(data, forceHydrate) {
    lastAlertsOverview = data || lastAlertsOverview;
    const cfg = (data && data.config) || {};
    const wh = cfg.webhook || {};
    const tg = cfg.telegram || {};
    const ev = cfg.events || {};
    // Secret placeholders reflect the stored `*_set` flags on every render
    // (language-switch safe); input values are only hydrated once.
    const keptPh = t("al_secret_kept");
    const setPh = (id, isSet) => { const el = $(id); if (el) el.placeholder = isSet ? keptPh : ""; };
    setPh("alWhSecret", !!wh.secret_set);
    setPh("alWhHdrVal", !!wh.header_value_set);
    setPh("alTgToken", !!tg.bot_token_set);
    if (!alFormHydrated || forceHydrate) {
      alFormHydrated = true;
      if ($("alEnabled")) $("alEnabled").checked = !!cfg.enabled;
      if ($("alCooldown")) $("alCooldown").value = String(cfg.cooldown_sec ?? 300);
      if ($("alEvWd")) $("alEvWd").checked = ev.watchdog_reboot !== false;
      if ($("alEvOta")) $("alEvOta").checked = ev.ota_rollback !== false;
      if ($("alEvBackup")) $("alEvBackup").checked = ev.backup_failed !== false;
      if ($("alEvNodes")) $("alEvNodes").checked = ev.all_nodes_offline !== false;
      if ($("alEvBird")) $("alEvBird").checked = ev.bird_failopen !== false;
      if ($("alWhEnabled")) $("alWhEnabled").checked = !!wh.enabled;
      if ($("alWhUrl")) $("alWhUrl").value = wh.url || "";
      if ($("alWhSecret")) $("alWhSecret").value = "";
      if ($("alWhHdrName")) $("alWhHdrName").value = wh.header_name || "";
      if ($("alWhHdrVal")) $("alWhHdrVal").value = "";
      if ($("alWhTls")) $("alWhTls").checked = wh.tls_verify !== false;
      if ($("alTgEnabled")) $("alTgEnabled").checked = !!tg.enabled;
      if ($("alTgToken")) $("alTgToken").value = "";
      if ($("alTgChatId")) $("alTgChatId").value = tg.chat_id || "";
      if ($("alTgApiBase")) $("alTgApiBase").value = tg.api_base || "https://api.telegram.org";
    }
    if ($("alStateBadge")) {
      const on = !!cfg.enabled;
      $("alStateBadge").textContent = on ? L("已启用", "enabled") : L("未启用", "disabled");
      $("alStateBadge").className = "badge " + (on ? "ok" : "warn");
    }
    renderAlertsHistory((data && data.history) || []);
  }

  async function loadAlertsOverview() {
    try {
      const data = await api("/api/alerts/overview");
      renderAlertsOverview(data, false);
    } catch (e) { showAlert("alMsg", "err", e.message || L("加载告警设置失败。", "Failed to load alert settings.")); }
  }

  function collectAlertsPayload() {
    return {
      enabled: !!($("alEnabled") && $("alEnabled").checked),
      cooldown_sec: Number($("alCooldown") && $("alCooldown").value) || 300,
      // B-06: one-shot wipe of the stored webhook/Telegram secrets on save.
      clear_secrets: Boolean($("alClearSecrets")?.checked),
      events: {
        watchdog_reboot: !!($("alEvWd") && $("alEvWd").checked),
        ota_rollback: !!($("alEvOta") && $("alEvOta").checked),
        backup_failed: !!($("alEvBackup") && $("alEvBackup").checked),
        all_nodes_offline: !!($("alEvNodes") && $("alEvNodes").checked),
        bird_failopen: !!($("alEvBird") && $("alEvBird").checked),
      },
      webhook: {
        enabled: !!($("alWhEnabled") && $("alWhEnabled").checked),
        url: ($("alWhUrl") && $("alWhUrl").value || "").trim(),
        // Blank submissions keep the stored secret (backend `*_set` convention).
        secret: ($("alWhSecret") && $("alWhSecret").value) || "",
        header_name: ($("alWhHdrName") && $("alWhHdrName").value || "").trim(),
        header_value: ($("alWhHdrVal") && $("alWhHdrVal").value) || "",
        tls_verify: !!($("alWhTls") && $("alWhTls").checked),
      },
      telegram: {
        enabled: !!($("alTgEnabled") && $("alTgEnabled").checked),
        bot_token: ($("alTgToken") && $("alTgToken").value) || "",
        chat_id: ($("alTgChatId") && $("alTgChatId").value || "").trim(),
        api_base: ($("alTgApiBase") && $("alTgApiBase").value || "").trim(),
      },
    };
  }

  async function saveAlertsConfig() {
    hideAlert("alMsg");
    const btn = $("btnAlSave");
    if (btn) btn.disabled = true;
    try {
      const r = await api("/api/alerts/config", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(collectAlertsPayload()),
      });
      const prevHist = (lastAlertsOverview && lastAlertsOverview.history) || [];
      renderAlertsOverview({ config: r.config, history: prevHist }, true);
      // B-06: the clear-secrets request is one-shot — uncheck after a successful save.
      if ($("alClearSecrets")) $("alClearSecrets").checked = false;
      showAlert("alMsg", "ok", r.message || L("告警设置已保存。", "Alert settings saved."));
    } catch (e) { showAlert("alMsg", "err", e.message); }
    finally { if (btn) btn.disabled = false; }
  }

  async function sendTestAlert() {
    hideAlert("alMsg");
    const btn = $("btnAlTest");
    if (btn) btn.disabled = true;
    try {
      const r = await api("/api/alerts/test", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ config: collectAlertsPayload() }),
      });
      const delivered = !!r.sent;
      showAlert("alMsg", delivered ? "ok" : "warn", r.message || (delivered
        ? L("测试告警已发送。", "Test alert sent.")
        : L("测试告警未送达。", "Test alert not delivered.")));
      try {
        renderAlertsOverview(await api("/api/alerts/overview"), false);
      } catch (_) { /* history refresh is best-effort */ }
    } catch (e) { showAlert("alMsg", "err", e.message); }
    finally { if (btn) btn.disabled = false; }
  }

  if ($("btnAlSave")) $("btnAlSave").addEventListener("click", saveAlertsConfig);
  if ($("btnAlTest")) $("btnAlTest").addEventListener("click", sendTestAlert);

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
            <button type="button" class="btn btn-danger btn-sm" data-action="delSshKey" data-arg="${esc(k.fingerprint)}">${L("删除", "Delete")}</button>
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

  // M3: remember the last URL-pull request so a DOWNGRADE_CONFIRM_REQUIRED
  // error state can be retried once after explicit user confirmation.
  let lastOtaPullUrl = "";
  let lastOtaPullAllowInsecure = false;
  let lastOtaPullAllowUnsigned = false;
  let otaDowngradePrompted = false;

  async function submitOtaPullUrl(allowDowngrade) {
    try {
      const r = await api("/api/ota/install-url", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          url: lastOtaPullUrl,
          allow_insecure_url: lastOtaPullAllowInsecure,
          allow_unsigned: lastOtaPullAllowUnsigned,
          allow_downgrade: !!allowDowngrade,
        }),
      });
      showAlert("otaInstallMsg", "ok", r.message);
      if ($("otaProgWrap")) $("otaProgWrap").classList.remove("hidden");
      if ($("otaProgBar")) $("otaProgBar").style.width = "5%";
      startOtaPoller();
    } catch (e) { showAlert("otaInstallMsg", "err", e.message); }
  }

  async function renderOtaStatus(st) {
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
        // M3: async URL pull hit the fail-closed downgrade gate — confirm, then retry once.
        if (prog.error_code === "DOWNGRADE_CONFIRM_REQUIRED" && lastOtaPullUrl && !otaDowngradePrompted) {
          otaDowngradePrompted = true;
          Pollers.stop("ota");
          const okDown = await confirmAction({
            message: {
              zh: `目标固件 ${prog.target_version || "?"} 低于当前运行版本 ${prog.current_version || "?"}（降级安装）。降级可能导致配置不兼容，确认后将重新传输完整固件，确认仍要从 URL 拉取旧版本固件吗？`,
              en: `Target firmware ${prog.target_version || "?"} is older than the running version ${prog.current_version || "?"} (downgrade). This may break configuration compatibility. Confirming will re-transfer the firmware — pull the older firmware from the URL anyway?`,
            },
            confirmText: { zh: "确认降级拉取", en: "Downgrade anyway" },
            danger: true,
          });
          if (okDown) {
            await submitOtaPullUrl(true);
            return;
          }
        }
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
    if (opts.allowDowngrade) uploadUrl += "&allow_downgrade=1";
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
        // M3: fail-closed downgrade gate — ask for explicit confirmation, then retry once.
        if (xhr.status === 409 && d && d.code === "DOWNGRADE_CONFIRM_REQUIRED") {
          const okDown = await confirmAction({
            message: {
              zh: `目标固件 ${d.target_version || "?"} 低于当前运行版本 ${d.current_version || "?"}（降级安装）。降级可能导致配置不兼容，确认后将重新传输完整固件，确认仍要刷入旧版本固件吗？`,
              en: `Target firmware ${d.target_version || "?"} is older than the running version ${d.current_version || "?"} (downgrade). This may break configuration compatibility. Confirming will re-transfer the firmware — flash the older firmware anyway?`,
            },
            confirmText: { zh: "确认降级刷入", en: "Downgrade anyway" },
            danger: true,
          });
          if (okDown) {
            runOtaUploadFlow({ ...opts, allowDowngrade: true });
            return;
          }
          showAlert(msgId, "err", d.error || L("已取消降级安装。", "Downgrade cancelled."));
          return;
        }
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
      lastOtaPullUrl = url;
      lastOtaPullAllowInsecure = allowInsecureUrl;
      lastOtaPullAllowUnsigned = allowUnsigned;
      otaDowngradePrompted = false;
      await submitOtaPullUrl(false);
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

  // ==================== APT Software Mirror (System Maintenance) ====================
  let aptMirrorPresets = [];

  function syncAptMirrorInputs() {
    const sel = $("aptMirrorPreset");
    const mInp = $("aptMirrorUrl");
    const sInp = $("aptSecurityUrl");
    if (!sel || !mInp || !sInp) return;
    const pid = sel.value;
    const isCustom = pid === "custom";
    mInp.readOnly = !isCustom;
    sInp.readOnly = !isCustom;
    if (!isCustom) {
      const p = aptMirrorPresets.find((x) => x.id === pid);
      if (p) {
        mInp.value = p.mirror_url || "";
        sInp.value = p.security_url || "";
      }
    }
  }

  function renderAptMirror(d) {
    if (!d) return;
    aptMirrorPresets = Array.isArray(d.presets) ? d.presets : [];
    const cur = d.current || {};
    const sel = $("aptMirrorPreset");
    if (sel) {
      sel.innerHTML = aptMirrorPresets.map((p) => {
        const lbl = lang === "zh" ? (p.label_zh || p.id) : (p.label_en || p.id);
        return `<option value="${esc(p.id)}">${esc(lbl)}</option>`;
      }).join("") + `<option value="custom">${esc(t("apt_mirror_custom"))}</option>`;
      sel.value = cur.preset || "debian-official";
    }
    if ($("aptMirrorUrl")) $("aptMirrorUrl").value = cur.mirror_url || "";
    if ($("aptSecurityUrl")) $("aptSecurityUrl").value = cur.security_url || "";
    if ($("aptMirrorBadge")) $("aptMirrorBadge").textContent = cur.preset || "debian-official";
    if ($("aptSourcesPreview")) $("aptSourcesPreview").textContent = String(d.sources_preview || "").trim();
    syncAptMirrorInputs();
  }

  async function loadAptMirror() {
    if (!$("aptMirrorCard")) return;
    hideAlert("aptMirrorMsg");
    try {
      const d = await api("/api/system/apt-mirror");
      renderAptMirror(d);
    } catch (e) {
      showAlert("aptMirrorMsg", "err", e.message);
    }
  }

  async function saveAptMirror() {
    const sel = $("aptMirrorPreset");
    const mInp = $("aptMirrorUrl");
    const sInp = $("aptSecurityUrl");
    if (!sel || !mInp || !sInp) return;
    hideAlert("aptMirrorMsg");
    const btn = $("btnAptMirrorSave");
    if (btn) btn.disabled = true;
    try {
      const d = await api("/api/system/apt-mirror", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          preset: sel.value,
          mirror_url: mInp.value.trim(),
          security_url: sInp.value.trim(),
        }),
      });
      renderAptMirror(Object.assign({ presets: aptMirrorPresets }, d));
      showToast("ok", L("APT 软件源已更新。", "APT mirror updated."));
      refreshOverview();
    } catch (e) {
      showAlert("aptMirrorMsg", "err", e.message);
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  if ($("aptMirrorPreset")) $("aptMirrorPreset").addEventListener("change", syncAptMirrorInputs);
  if ($("btnAptMirrorSave")) $("btnAptMirrorSave").addEventListener("click", saveAptMirror);


