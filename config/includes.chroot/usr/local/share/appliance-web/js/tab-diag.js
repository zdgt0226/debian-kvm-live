// M5b: diagnostics — conntrack / tcpdump / sockets / neighbors,
// kernel tuning (sysctl) and physical-NIC ethtool hardware tuning.
// Split from the former monolithic app.js
// (docs/COLLABORATION_DESIGN.md §6.3); classic script, no modules.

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
        ? `<button type="button" class="btn btn-danger btn-sm" data-action="kickCtFlow" data-arg="${esc(idx)}">${L("断开", "Kick")}</button>`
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
            <button type="button" class="btn btn-danger btn-sm" data-action="delNeighbor" data-arg="${esc(n.ip)}" data-arg2="${esc(n.dev)}">${L("删除", "Del")}</button>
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

