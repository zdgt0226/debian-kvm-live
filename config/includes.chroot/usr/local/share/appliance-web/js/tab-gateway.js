// M5b: transparent gateway — TPROXY / Mirage eBPF profiles,
// telemetry, Batch 3 activity & observability, URLTest,
// subscriptions, nodes, routing rules & rulesets, binaries, simple
// routing, Shadowsocks share, Smart Select and BIRD 2 / RouterOS
// .rsc scripts. Split from the former monolithic app.js
// (docs/COLLABORATION_DESIGN.md §6.3); classic script, no modules.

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
                <button type="button" class="btn btn-primary btn-sm" data-action="syncGwSub" data-arg="${esc(s.id)}">${L("更新", "Update")}</button>
                <button type="button" class="btn btn-secondary btn-sm" data-action="editGwSub" data-arg="${esc(s.id)}">${L("编辑", "Edit")}</button>
                <button type="button" class="btn btn-danger btn-sm" data-action="delGwSub" data-arg="${esc(s.id)}">${L("删除", "Delete")}</button>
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
            <button type="button" class="btn ${isSelected ? "btn-ok" : "btn-secondary"} btn-sm" data-action="selectGwNode" data-arg="${esc(g.tag)}">${L("选用", "Use")}</button>
            <button type="button" class="btn btn-secondary btn-sm" id="btnTestGrp-${idx}" data-action="testGwGroup" data-arg="${esc(idx)}">${L("测速", "Test")}</button>
            <button type="button" class="btn btn-secondary btn-sm" data-action="editGwGroup" data-arg="${esc(idx)}">${L("编辑", "Edit")}</button>
            ${idx > 0 ? `<button type="button" class="btn btn-danger btn-sm" data-action="delGwGroup" data-arg="${esc(idx)}">${L("删除", "Del")}</button>` : ""}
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
          <td class="no-label gw-td-on"><label class="gw-cb-wrap"><input type="checkbox" ${isEnabled ? "checked" : ""} data-change="toggleGwNodeGrp" data-arg="${esc(idx)}" data-arg2="enabled"><span class="gw-cb-lbl">${L("启用节点", "Enabled")}</span></label></td>
          <td class="no-label gw-td-sel"><label class="gw-cb-wrap"><input type="checkbox" ${n.in_selector !== false ? "checked" : ""} data-change="toggleGwNodeGrp" data-arg="${esc(idx)}" data-arg2="in_selector"><span class="gw-cb-lbl">${L("手动选择", "Selector")}</span></label></td>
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
              <button type="button" class="btn ${isSelected ? "btn-ok" : "btn-secondary"} btn-sm" data-action="selectGwNode" data-arg="${esc(n.tag)}" ${isEnabled && compat && n.type !== "shadowtls" ? "" : "disabled"}>${L("选用", "Use")}</button>
              <button type="button" class="btn btn-secondary btn-sm" data-action="testGwNode" data-arg="${esc(idx)}">${L("测速", "Test")}</button>
              <button type="button" class="btn btn-secondary btn-sm" data-action="${isMrEngine() ? "editMrNode" : "editSbOut"}" data-arg="${esc(idx)}">${L("编辑", "Edit")}</button>
              <button type="button" class="btn btn-danger btn-sm" data-action="delSbOut" data-arg="${esc(idx)}">${L("删除", "Delete")}</button>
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
        const editAction = isMr ? "editMrRule" : "editSbRule";
        return `
          <tr>
            <td class="mono muted">${dispIdx + 1}</td>
            <td data-label="${esc(L("匹配条件", "Match"))}" class="mono" style="font-size:12px;" title="${esc(fullConds.join(" · "))}">${esc(conds.join(" · ") || L("(全部匹配)", "(match all)"))}</td>
            <td data-label="${esc(L("动作 / 出口", "Action"))}"><span class="topo-tag ${tagCls}">${esc(actStr)}</span></td>
            <td class="no-label">
              <div class="iface-actions">
                <button type="button" class="btn btn-secondary btn-sm" data-action="moveSbRule" data-arg="${esc(idx)}" data-arg2="-1" ${dispIdx === 0 ? "disabled" : ""}>↑</button>
                <button type="button" class="btn btn-secondary btn-sm" data-action="moveSbRule" data-arg="${esc(idx)}" data-arg2="1" ${dispIdx === visibleRules.length - 1 ? "disabled" : ""}>↓</button>
                <button type="button" class="btn btn-secondary btn-sm" data-action="${editAction}" data-arg="${esc(idx)}">${L("编辑", "Edit")}</button>
                <button type="button" class="btn btn-danger btn-sm" data-action="delSbRule" data-arg="${esc(idx)}">${L("删除", "Delete")}</button>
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
              <button type="button" class="btn btn-secondary btn-sm" data-action="editSbRs" data-arg="${esc(idx)}">${L("编辑", "Edit")}</button>
              <button type="button" class="btn btn-danger btn-sm" data-action="delSbRs" data-arg="${esc(idx)}">${L("删除", "Delete")}</button>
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
          // B-03: engine downloads can run for minutes on slow CN links — give
          // the request 185 s (backend isolated install caps at 180 s) instead
          // of the 25 s default, which aborted healthy installs mid-flight.
          timeoutMs: 185000,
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
          ? `<button type="button" class="btn btn-danger btn-sm" data-action="delGwGroup" data-arg="${esc(idx)}">${esc(t("sr_grp_del"))}</button>`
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
              <button type="button" class="btn btn-secondary btn-sm" id="btnSrTestGrp-${idx}" data-action="testGwGroup" data-arg="${esc(idx)}">${esc(t("sr_grp_test"))}</button>
              <button type="button" class="btn btn-secondary btn-sm" data-action="editGwGroup" data-arg="${esc(idx)}">${esc(t("sr_grp_edit"))}</button>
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

  function renderBirdHealthGate(hg) {
    const el = $("birdHealthGateBadge");
    if (!el) return;
    hg = hg || {};
    const failures = Number(hg.failures || 0);
    const threshold = Number(hg.threshold || 3);
    let txt, cls;
    if (hg.skipped) {
      txt = L("跳过", "skipped");
      cls = "warn";
    } else if (hg.tripped) {
      txt = L("熔断·放行", "tripped·fail-open");
      cls = "err";
    } else if (hg.healthy === true) {
      txt = L("健康", "healthy");
      cls = "ok";
    } else if (hg.healthy === false) {
      txt = L("探测失败", "probe failing");
      cls = "warn";
    } else {
      txt = "-";
      cls = "warn";
    }
    const detail = [
      hg.engine ? `engine=${hg.engine}` : "",
      hg.target ? `target=${hg.target}` : "",
      hg.reason ? `reason=${hg.reason}` : "",
    ].filter(Boolean).join(" · ");
    const meta = [];
    if (hg.updated_at) meta.push(hg.updated_at);
    if (!hg.skipped) meta.push(`${L("失败 ", "failures ")}${failures}/${threshold}`);
    if (detail) meta.push(detail);
    el.textContent = txt;
    el.className = "badge " + cls;
    el.title = meta.join(" · ");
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
      renderBirdHealthGate(b.health_gate);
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
              <button type="button" class="btn btn-danger btn-sm" data-action="banSsClient" data-arg="${esc(c.ip)}">${L("拉黑", "Ban")}</button>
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
            <button type="button" class="btn btn-secondary btn-sm" data-action="unbanSsClient" data-arg="${esc(b.ip)}">${L("解封", "Unban")}</button>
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

