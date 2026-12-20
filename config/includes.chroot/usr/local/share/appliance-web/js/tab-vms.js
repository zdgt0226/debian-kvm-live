// M5b: KVM virtual machines — VM list, create/edit forms, NIC
// manager, PCIe/VFIO picker, image upload & commit polling. Split
// from the former monolithic app.js
// (docs/COLLABORATION_DESIGN.md §6.3); classic script, no modules.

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
                      <button type="button" class="btn btn-secondary btn-sm" data-action="openVmNicModal" data-arg="${esc(i)}">${L("编辑", "Edit")}</button>
                      <button type="button" class="btn btn-danger btn-sm" data-action="delVmNic" data-arg="${esc(i)}">${L("移除", "Del")}</button>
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
        <button type="button" data-action="removeVmPci" data-arg="${esc(bdf)}" title="${esc(L("移除", "Remove"))}">×</button>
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
                ? `<button class="btn btn-primary btn-sm" data-action="openVmConsole" data-arg="${esc(v.name)}">${L("终端", "Console")}</button>
                   <button class="btn btn-secondary btn-sm" data-action="vmAct" data-arg="${esc(v.name)}" data-arg2="shutdown">${L("关机", "Shutdown")}</button>
                   <button class="btn btn-danger btn-sm" data-action="vmAct" data-arg="${esc(v.name)}" data-arg2="destroy">${L("强关", "Force Off")}</button>`
                : `<button class="btn btn-ok btn-sm" data-action="vmAct" data-arg="${esc(v.name)}" data-arg2="start">${L("启动", "Start")}</button>`
              }
              <button class="btn btn-secondary btn-sm" data-action="editVmUi" data-arg="${esc(v.name)}">${L("编辑", "Edit")}</button>
              <button class="btn btn-secondary btn-sm" data-action="manageVmNics" data-arg="${esc(v.name)}">${L("网卡", "NICs")}</button>
              <button class="btn btn-secondary btn-sm" data-action="vmCommit" data-arg="${esc(v.name)}">${L("提交U盘", "Commit")}</button>
              <button class="btn btn-secondary btn-sm" data-action="vmAct" data-arg="${esc(v.name)}" data-arg2="${v.autostart ? "autostart_off" : "autostart_on"}">${v.autostart ? L("自启关", "Auto OFF") : L("自启开", "Auto ON")}</button>
              <button class="btn btn-secondary btn-sm" data-action="editVmXml" data-arg="${esc(v.name)}">XML</button>
              <button class="btn btn-danger btn-sm" data-action="vmDel" data-arg="${esc(v.name)}">${L("删除", "Delete")}</button>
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
          ${n.mac ? `<button class="btn btn-danger btn-sm" data-action="vmDetachNic" data-arg="${esc(vm.name)}" data-arg2="${esc(n.type || "bridge")}" data-arg3="${esc(n.mac)}">Detach</button>` : "-"}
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
              ${!locked ? `<button type="button" class="btn btn-secondary btn-sm pci-use-btn" data-action="pickPciForVm" data-arg="${esc(d.bdf)}">${L("直通到 VM", "Use in VM")}</button>` : ""}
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

