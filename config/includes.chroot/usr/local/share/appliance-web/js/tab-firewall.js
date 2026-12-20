// M5b: firewall v2 maintainer workbench — pipeline, tables/chains
// tree, unified rule table, sets, vmaps, flowtables, recipes,
// nftrace, policy routing and diff preview/apply. Split from the
// former monolithic app.js (docs/COLLABORATION_DESIGN.md §6.3);
// classic script, no modules.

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
      safe_mode: $("fwSafeMode").checked,
      // M4 (If-Match): optimistic-lock token of the loaded firewall.json
      revision: fwRevision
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
               data-action="selectNftNode" data-arg="${esc(tkey)}" data-arg2="chain" data-arg3="${esc(c.name)}">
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
          <div class="nft-tree-item ${active ? "active" : ""}" data-action="selectNftNode" data-arg="${esc(tkey)}" data-arg2="chain" data-arg3="${esc(c.name)}">
            <span class="mono" style="overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${c.is_base ? "▸" : "↳"} ${esc(c.name)}</span>
            <span class="row" style="gap:3px; flex-shrink:0;">
              <span class="muted mono" style="font-size:10px;">${esc(meta)}</span>
              ${canDel ? `<button type="button" class="nft-icon-btn danger nft-chain-del" data-stop="1" data-action="delChain" data-arg="${esc(tkey)}" data-arg2="${esc(c.name)}" title="${L("删除链", "Delete chain")}">×</button>` : ""}
            </span>
          </div>`;
      }).join("") || `<div class="muted" style="font-size:11px; padding:4px 8px;">${L("暂无链", "No chains")}</div>`;

      return `
        <div class="nft-tree-tbl">
          <div class="nft-tree-tbl-head ${isSelectedTbl ? "is-selected" : ""}" data-action="selectNftNode" data-arg="${esc(tkey)}" data-arg2="chain" data-arg3="" >
            <span class="row" style="gap:7px; min-width:0; overflow:hidden;">
              <span class="nft-tbl-dot ${dotCls}"></span>
              <span class="mono" style="overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${esc(t.family)} ${esc(t.name)}</span>
            </span>
            <span class="nft-tree-tbl-acts">
              ${isEdit ? `<button type="button" class="nft-icon-btn" data-stop="1" data-action="openChainModalForTable" data-arg="${esc(tkey)}" title="${L("在此表新建链", "Add chain to table")}">+</button>` : '<span class="muted" style="font-size:10px;">RO</span>'}
              ${isCustom
                ? `<button type="button" class="nft-icon-btn danger" data-stop="1" data-action="delCustomTable" data-arg="${esc(tkey)}" title="${L("删除表", "Delete table")}">×</button>`
                : `<button type="button" class="nft-icon-btn danger" data-stop="1" data-action="openDeleteBuiltinTableModal" data-arg="${esc(tkey)}" data-arg2="${esc(t.owner || "system")}" title="${L("删除内置/系统表（含风险提示）", "Delete built-in/system table (with warning)")}">×</button>`}
            </span>
          </div>
          <div class="nft-tree-group">${chainItems}</div>
        </div>`;
    }).join("") + (fwState.config && fwState.config.enabled === false
      ? `<div style="padding-top:6px;"><button type="button" class="btn btn-secondary btn-sm" style="width:100%;" data-action="restoreCoreFwTable">${L("+ 恢复内置表 appliance_fw", "+ Restore appliance_fw")}</button></div>`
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
    const ruleActAttr = (name, ...args) =>
      `data-action="${name}"` + args.map((a, i) => ` data-arg${i === 0 ? "" : i + 1}="${esc(a)}"`).join("");
    const renderRuleRowActs = (upAttr, downAttr, editAttr, copyAttr, delAttr) => `
      <div class="nft-row-acts">
        <button type="button" class="nft-act-icon" ${upAttr} title="${L("上移", "Move up")}" aria-label="${L("上移", "Move up")}">${ruleActIcons.up}</button>
        <button type="button" class="nft-act-icon" ${downAttr} title="${L("下移", "Move down")}" aria-label="${L("下移", "Move down")}">${ruleActIcons.down}</button>
        <span class="nft-act-sep"></span>
        <button type="button" class="nft-act-icon primary" ${editAttr} title="${L("编辑规则", "Edit rule")}" aria-label="${L("编辑", "Edit")}">${ruleActIcons.edit}</button>
        <button type="button" class="nft-act-icon" ${copyAttr} title="${L("复制规则", "Clone rule")}" aria-label="${L("复制", "Clone")}">${ruleActIcons.copy}</button>
        <button type="button" class="nft-act-icon danger" ${delAttr} title="${L("删除规则", "Delete rule")}" aria-label="${L("删除", "Delete")}">${ruleActIcons.del}</button>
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
                <input type="checkbox" ${en ? "checked" : ""} data-change="toggleFwRule" data-arg="${esc(idx)}">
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
                ruleActAttr("moveFwRule", idx, -1),
                ruleActAttr("moveFwRule", idx, 1),
                ruleActAttr("editFwRule", idx),
                ruleActAttr("cloneFwRule", idx),
                ruleActAttr("delFwRule", idx)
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
                <input type="checkbox" ${en ? "checked" : ""} data-change="toggleCustomRule" data-arg="${esc(selectedNftTableKey)}" data-arg2="${esc(curChain.name)}" data-arg3="${esc(idx)}">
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
                ruleActAttr("moveCustomRule", selectedNftTableKey, curChain.name, idx, -1),
                ruleActAttr("moveCustomRule", selectedNftTableKey, curChain.name, idx, 1),
                ruleActAttr("openCustomTableRule", selectedNftTableKey, curChain.name, idx),
                ruleActAttr("cloneCustomRule", selectedNftTableKey, curChain.name, idx),
                ruleActAttr("delCustomRule", selectedNftTableKey, curChain.name, idx)
              )}
            </td>
          </tr>`);
      });
    } else {
      // Read-Only table (appliance_proxy / external)
      (curChain.rules || []).forEach((r, idx) => {
        if (!matchesQ(`${r.match} ${r.verdict} ${r.comment || ""}`)) return;
        const verdictHtml = r.jump_target
          ? `<button type="button" class="nft-act-btn mono" data-action="selectNftNode" data-arg="${esc(selectedNftTableKey)}" data-arg2="chain" data-arg3="${esc(r.jump_target)}">↪ ${esc(r.verdict)}</button>`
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
          ? `<button type="button" title="Hot remove from kernel" data-action="hotSetElem" data-arg="${esc(fam)}" data-arg2="${esc(tname)}" data-arg3="${esc(s.name)}" data-arg4="${esc(el.value)}">×</button>`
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
              <button type="button" class="btn btn-secondary btn-sm" data-action="editFwSet" data-arg="${esc(idx)}">Edit</button>
              <button type="button" class="btn btn-danger btn-sm" data-action="delFwSet" data-arg="${esc(idx)}">Delete</button>
            </div>` : '<span class="muted">Read-Only</span>'}
          </div>
          ${s.comment ? `<div class="muted" style="margin-top:4px;">${esc(s.comment)}</div>` : ""}
          <div class="nft-chip-list">${chips}</div>
          ${isLive && isEdit ? `
            <div class="row" style="margin-top:10px;">
              <input type="text" id="hotEl-${idx}" placeholder="${s.type === "inet_service" ? "e.g. 443" : (s.type === "ifname" ? "e.g. br-lan" : "e.g. 192.168.1.99")}" style="max-width:220px;">
              ${isDyn ? `<input type="text" id="hotTo-${idx}" placeholder="timeout e.g. 10m" value="${esc(s.timeout || "10m")}" style="max-width:130px;">` : ""}
              <button type="button" class="btn btn-ok btn-sm" data-action="hotAddSetFromInput" data-arg="${esc(idx)}" data-arg2="${esc(fam)}" data-arg3="${esc(tname)}" data-arg4="${esc(s.name)}" data-arg5="${isDyn ? "true" : "false"}">+ Hot Add (Zero Reload)</button>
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
            <button type="button" class="btn btn-secondary btn-sm" data-action="editFwVmap" data-arg="${esc(idx)}">Edit</button>
            <button type="button" class="btn btn-danger btn-sm" data-action="delFwVmap" data-arg="${esc(idx)}">Delete</button>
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
        <button type="button" class="btn btn-primary btn-sm" data-action="applyFwRecipe" data-arg="${esc(rc.id)}">${L("导入到草稿 (可再编辑)", "Import to Draft (Editable)")}</button>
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
              <button type="button" class="btn btn-secondary btn-sm mono" data-action="jumpToNftChain" data-arg="${esc(h.family + ":" + h.table)}" data-arg2="${esc(h.chain)}">${esc(h.table)} :: ${esc(h.chain)}</button>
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
        <td><input type="checkbox" ${rl.enabled !== false ? "checked" : ""} data-change="prToggleRule" data-arg="${esc(idx)}"></td>
        <td class="mono">IPv${esc(rl.family || "4")}</td>
        <td class="mono">${esc(rl.priority)}</td>
        <td class="mono">${rl.fwmark ? `<span class="badge ok">${esc(rl.fwmark)}</span>` : "-"}</td>
        <td class="mono">${esc(rl.from || "all")}${rl.to ? ` → ${esc(rl.to)}` : ""}${rl.iif ? ` (iif ${esc(rl.iif)})` : ""}</td>
        <td class="mono"><strong>table ${esc(rl.table)}</strong></td>
        <td class="muted">${esc(rl.comment || "-")}</td>
        <td style="text-align:right;"><button type="button" class="nft-act-btn danger" data-action="prDelRule" data-arg="${esc(idx)}">${L("删除", "Del")}</button></td>
      </tr>`).join("") || `<tr><td colspan="8" class="muted">${L("暂无自定义策略规则（例如 TPROXY：fwmark 0x64 → table 100）。", "No custom ip rules yet (e.g. TPROXY: fwmark 0x64 -> table 100).")}</td></tr>`;

    const routeRows = (prDraft.routes || []).map((rt, idx) => `
      <tr style="${rt.enabled !== false ? "" : "opacity:0.55;"}">
        <td><input type="checkbox" ${rt.enabled !== false ? "checked" : ""} data-change="prToggleRoute" data-arg="${esc(idx)}"></td>
        <td class="mono">IPv${esc(rt.family || "4")}</td>
        <td class="mono"><strong>table ${esc(rt.table)}</strong></td>
        <td class="mono"><span class="badge">${esc(rt.route_type || "unicast")}</span></td>
        <td class="mono">${esc(rt.dst || "default")}</td>
        <td class="mono">${rt.via ? `via ${esc(rt.via)} ` : ""}${rt.dev ? `dev ${esc(rt.dev)}` : "-"}</td>
        <td class="muted">${esc(rt.comment || "-")}</td>
        <td style="text-align:right;"><button type="button" class="nft-act-btn danger" data-action="prDelRoute" data-arg="${esc(idx)}">${L("删除", "Del")}</button></td>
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
          <button type="button" class="btn btn-secondary btn-sm" data-action="prAddRule">${L("+ 添加规则", "+ Add Rule")}</button>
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
          <button type="button" class="btn btn-secondary btn-sm" data-action="prAddRoute">${L("+ 添加路由", "+ Add Route")}</button>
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
                <input type="checkbox" ${en ? "checked" : ""} data-change="toggleFwRule" data-arg="${esc(idx)}">
                <span>${en ? "ON" : "OFF"}</span>
              </label>
            </td>
            <td data-label="Rule" colspan="3"><div class="sb-mini-strip">${renderMiniScratchBlocks(r)}</div></td>
            <td data-label="Action">${extractRuleCapBadge(r, "inet:appliance_fw")}</td>
            <td data-label="Hits">${en ? fmtCounter("rule_" + idx, cntMap) : '<span class="muted">off</span>'}</td>
            <td data-label="Comment">${esc(r.comment || "-")}</td>
            <td data-label="Actions" class="no-label">
              <div class="row">
                <button class="btn btn-secondary btn-sm" data-action="moveFwRule" data-arg="${esc(idx)}" data-arg2="-1">↑</button>
                <button class="btn btn-secondary btn-sm" data-action="moveFwRule" data-arg="${esc(idx)}" data-arg2="1">↓</button>
                <button class="btn btn-secondary btn-sm" data-action="editFwRule" data-arg="${esc(idx)}">Edit</button>
                <button class="btn btn-secondary btn-sm" data-action="cloneFwRule" data-arg="${esc(idx)}">Clone</button>
                <button class="btn btn-danger btn-sm" data-action="delFwRule" data-arg="${esc(idx)}">Del</button>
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
      return `<button type="button" class="sb-mini verdict-jump" style="cursor:pointer;" data-action="selectNftNode" data-arg="${esc(tkey)}" data-arg2="chain" data-arg3="${esc(cap.target)}">↪ ${esc(cap.op)} ${esc(cap.target)}</button>`;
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
      ? `<button type="button" class="sb-neg-btn ${s.neg ? "is-neg" : ""}" data-action="sbToggleNeg" data-arg="${esc(idx)}" title="Toggle = / !=">${s.neg ? "!=" : "="}</button>`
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
          ? `<button type="button" class="sb-slot-move-btn" data-action="sbToggleCounterSlot" data-arg="${esc(idx)}" title="${inGuard ? L("移回动作槽", "Move to Action slot") : L("移至限流门控槽（用于限流前/后计数）", "Move to Guard slot (count pre/post limit)")}">${inGuard ? L("↓动作", "↓Action") : L("↑限流", "↑Guard")}</button>`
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
          <button type="button" class="sb-del" data-action="sbDelStmt" data-arg="${esc(idx)}" title="${L("移除", "Remove")}">×</button>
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
            <div class="sb-slot-items">${renderSlotBlocks(bySlot.tail, "", `<button type="button" class="nft-act-btn" data-action="sbAddCommentQuick">${L("+ 添加备注", "+ Add comment")}</button>`)}</div>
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
      if (res && res.revision) fwRevision = res.revision;
      window._closeAllModals();
      showAlert("fwMsg", "ok", res.message);
      if (res.safe_mode) updateFwRollbackBanner({ pending: true, remaining_sec: res.rollback_sec });
      loadFirewall();
    } catch (e) {
      // M4 (If-Match): 409 — firewall.json changed in another session; reload
      // the latest config and let the user review and retry.
      if (e && e.status === 409 && e.data && e.data.code === "REVISION_CONFLICT") {
        showAlert("fwMsg", "warn", L("防火墙配置已在其他会话中被修改，已重新加载，请核对后重试。", "Firewall configuration was changed in another session; reloaded — review and retry."));
        await loadFirewall();
        return;
      }
      showAlert("fwMsg", "err", e.message);
    }
  }
  $("btnApplyFw").addEventListener("click", applyFirewallNow);
  $("btnConfirmApplyFromDiff").addEventListener("click", applyFirewallNow);

  async function loadFirewall() {
    hideAlert("fwMsg");
    try {
      fwState = await api("/api/firewall/state");
      fwRevision = fwState.revision || "";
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

