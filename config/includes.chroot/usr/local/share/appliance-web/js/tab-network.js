// M5b: network tab — unified interfaces table, bridge/VLAN/physical-
// port drawers, WireGuard VPN drawer incl. the .conf quick-import
// parser (WG-CONFPARSER) and per-interface stats polling. Split from
// the former monolithic app.js (docs/COLLABORATION_DESIGN.md §6.3);
// classic script, no modules.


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
        ? `<button class="btn btn-secondary btn-sm" data-action="renewDhcp" data-arg="${esc(i.name)}">${L("重新获取 DHCP", "Renew DHCP")}</button>`
        : "";
      let actions = "";
      if (i.kind === "physical") {
        actions = `
          ${dhcpRenewBtn}
          <button class="btn btn-secondary btn-sm" data-action="editPhys" data-arg="${esc(i.name)}">${L("编辑", "Edit")}</button>
          <button class="btn btn-secondary btn-sm" data-action="openEthtool" data-arg="${esc(i.name)}">${L("硬件", "Hardware")}</button>`;
      } else if (i.kind === "bridge") {
        actions = `
          ${dhcpRenewBtn}
          <button class="btn btn-secondary btn-sm" data-action="editBridge" data-arg="${esc(i.name)}">${L("编辑", "Edit")}</button>
          <button class="btn btn-danger btn-sm" data-action="delBridgeLive" data-arg="${esc(i.name)}">${L("删除", "Delete")}</button>`;
      } else if (i.kind === "vlan") {
        actions = `
          ${dhcpRenewBtn}
          <button class="btn btn-secondary btn-sm" data-action="editVlan" data-arg="${esc(i.name)}">${L("编辑", "Edit")}</button>
          <button class="btn btn-danger btn-sm" data-action="delVlanLive" data-arg="${esc(i.name)}">${L("删除", "Delete")}</button>`;
      } else if (i.kind === "wireguard") {
        const w = wgList.find((x) => x.name === i.name);
        actions = `
          <button class="btn btn-secondary btn-sm" data-action="wgAct" data-arg="${esc(i.name)}" data-arg2="down">${L("停止", "Stop")}</button>
          <button class="btn btn-secondary btn-sm" data-action="editWg" data-arg="${esc(i.name)}">${L("编辑", "Edit")}</button>
          ${w && (w.peers || []).length ? `<button class="btn btn-secondary btn-sm" data-action="wgClientConf" data-arg="${esc(i.name)}" data-arg2="0">${L("导出", "Export")}</button>` : ""}
          <button class="btn btn-danger btn-sm" data-action="wgDel" data-arg="${esc(i.name)}">${L("删除", "Delete")}</button>`;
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
              <button class="btn btn-ok btn-sm" data-action="wgAct" data-arg="${esc(w.name)}" data-arg2="up">${L("启动", "Start")}</button>
              <button class="btn btn-secondary btn-sm" data-action="editWg" data-arg="${esc(w.name)}">${L("编辑", "Edit")}</button>
              ${(w.peers || []).length ? `<button class="btn btn-secondary btn-sm" data-action="wgClientConf" data-arg="${esc(w.name)}" data-arg2="0">${L("导出", "Export")}</button>` : ""}
              <button class="btn btn-danger btn-sm" data-action="wgDel" data-arg="${esc(w.name)}">${L("删除", "Delete")}</button>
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
      netRevision = netState.revision || "";
      wgRevision = netState.wireguard_revision || "";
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
          safe_mode: $("ebSafeMode").checked,
          // B-05 (If-Match): fine-grained revision of the loaded network config
          revision: netRevision
        })
      });
      if (res && res.revision) netRevision = res.revision;
      window._closeNetDrawers();
      showAlert("netMsg", "ok", res.message || "Bridge saved.");
      if (res.safe_mode) updateRollbackBanner({ pending: true, remaining_sec: res.rollback_sec });
      setTimeout(() => { loadNetwork(); refreshOverview(); }, 2200);
    } catch (e) {
      if (e && e.status === 409 && e.data && e.data.code === "REVISION_CONFLICT") {
        showAlert("netMsg", "warn", L("网络配置已在其他会话中被修改，已自动刷新，请核对后重试。", "Network configuration was changed in another session; reloaded — review and retry."));
        await loadNetwork();
        return;
      }
      showAlert("netMsg", "err", e.message);
    }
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
        body: JSON.stringify({ name, safe_mode: true, force_cleanup: forceCleanup, revision: netRevision })
      });
      if (res && res.revision) netRevision = res.revision;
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
        if (e.data && e.data.code === "REVISION_CONFLICT") {
          showAlert("netMsg", "warn", L("网络配置已在其他会话中被修改，已自动刷新，请核对后重试。", "Network configuration was changed in another session; reloaded — review and retry."));
          await loadNetwork();
          return;
        }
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
          safe_mode: true,
          // B-05 (If-Match): fine-grained revision of the loaded network config
          revision: netRevision
        })
      });
      if (res && res.revision) netRevision = res.revision;
      window._closeNetDrawers();
      showAlert("netMsg", "ok", res.message || "VLAN applied.");
      if (res.safe_mode) updateRollbackBanner({ pending: true, remaining_sec: res.rollback_sec });
      setTimeout(() => { loadNetwork(); refreshOverview(); }, 2200);
    } catch (e) {
      if (e && e.status === 409 && e.data && e.data.code === "REVISION_CONFLICT") {
        showAlert("netMsg", "warn", L("网络配置已在其他会话中被修改，已自动刷新，请核对后重试。", "Network configuration was changed in another session; reloaded — review and retry."));
        await loadNetwork();
        return;
      }
      showAlert("netMsg", "err", e.message);
    }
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
        body: JSON.stringify({ name: vname, safe_mode: true, revision: netRevision })
      });
      if (res && res.revision) netRevision = res.revision;
      showAlert("netMsg", "ok", res.message || `Deleted ${vname}`);
      setTimeout(() => { loadNetwork(); refreshOverview(); }, 2200);
    } catch (e) {
      if (e && e.status === 409 && e.data && e.data.code === "REVISION_CONFLICT") {
        showAlert("netMsg", "warn", L("网络配置已在其他会话中被修改，已自动刷新，请核对后重试。", "Network configuration was changed in another session; reloaded — review and retry."));
        await loadNetwork();
        return;
      }
      showAlert("netMsg", "err", e.message);
    }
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
          safe_mode: $("epSafeMode").checked, skip_rollback: $("epSkipRollback").checked,
          // B-05 (If-Match): fine-grained revision of the loaded network config
          revision: netRevision
        })
      });
      if (res && res.revision) netRevision = res.revision;
      window._closeNetDrawers();
      showAlert("netMsg", "ok", res.message || "NIC updated.");
      if (res.safe_mode) updateRollbackBanner({ pending: true, remaining_sec: res.rollback_sec });
      setTimeout(() => { loadNetwork(); refreshOverview(); }, 2200);
    } catch (e) {
      if (e && e.status === 409 && e.data && e.data.code === "REVISION_CONFLICT") {
        showAlert("netMsg", "warn", L("网络配置已在其他会话中被修改，已自动刷新，请核对后重试。", "Network configuration was changed in another session; reloaded — review and retry."));
        await loadNetwork();
        return;
      }
      showAlert("netMsg", "err", e.message);
    }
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
        body: JSON.stringify({ name: "br-transit", ports: [], internal: true, mode: "static", address: "10.254.0.2/30", safe_mode: false, revision: netRevision })
      });
      if (res && res.revision) netRevision = res.revision;
      if (res && res.unchanged) {
        showAlert("netMsg", "info", t("net_transit_exists"));
        return;
      }
      showAlert("netMsg", "ok", res.message || "Internal br-transit (10.254.0.2/30) created.");
      setTimeout(() => { loadNetwork(); refreshOverview(); }, 2000);
    } catch (e) {
      if (e && e.status === 409 && e.data && e.data.code === "REVISION_CONFLICT") {
        showAlert("netMsg", "warn", L("网络配置已在其他会话中被修改，已自动刷新，请核对后重试。", "Network configuration was changed in another session; reloaded — review and retry."));
        await loadNetwork();
        return;
      }
      showAlert("netMsg", "err", e.message);
    }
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
        <button type="button" class="btn btn-danger btn-sm" data-action="delWgPeer" data-arg="${esc(i)}">Remove Peer</button>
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
      const r = await api("/api/wg/upsert", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: $("wgName").value.trim(), address: $("wgAddr").value.trim(),
          listen_port: Number($("wgPort").value) || 0, mtu: $("wgMtu").value.trim(),
          dns: $("wgDns").value.trim(),
          fwmark: wgImportedFwmark || undefined,
          nat_egress_iface: $("wgEgress").value.trim(), private_key: $("wgPriv").value.trim(),
          auto_fw_port: $("wgFwPort").checked, auto_fw_forward: $("wgFwFwd").checked,
          auto_fw_nat: $("wgFwNat").checked, autostart: $("wgAutostart").checked,
          peers: wgPeersDraft,
          // M4 (If-Match): optimistic-lock token of the loaded wireguard.json
          revision: wgRevision
        })
      });
      if (r && r.revision) wgRevision = r.revision;
      window._closeNetDrawers();
      showAlert("netMsg", "ok", "WireGuard VPN saved.");
      loadNetwork();
    } catch (e) {
      // M4 (If-Match): 409 — wireguard.json changed in another session; reload
      // the latest config and let the user review and retry.
      if (e && e.status === 409 && e.data && e.data.code === "REVISION_CONFLICT") {
        showAlert("wgSaveMsg", "warn", L("WireGuard 配置已在其他会话中被修改，已重新加载，请核对后重试。", "WireGuard configuration was changed in another session; reloaded — review and retry."));
        await loadNetwork();
        return;
      }
      showAlert("wgSaveMsg", "err", e.message);
    }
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

