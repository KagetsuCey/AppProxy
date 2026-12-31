const I18N = {
  zh: {
    connecting: "连接中...",
    ready: "已连接",
    disconnected: "未连接",
    errTitle: "未连接到 AppProxy Native Host",
    errHint: "请先在 AppProxy「系统设置 → 浏览器扩展」中点击注册。若移动了便携版目录，打开一次 AppProxy 即可自动刷新路径。",
    retry: "重试连接",
    disableAll: "关闭代理与阻断",
    permTitle: "需要授予网站访问权限",
    permHint: "Firefox MV3 需显式授权 <all_urls> 主机权限，代理拦截才会生效。",
    grantPerm: "立即授权",
    scope: "分流范围",
    defaultScope: "默认（全部标签页）",
    resetContainer: "恢复默认",
    proxyToggle: "浏览器代理",
    proxySub: "经由本地 Native Host 转发（SOCKS5 认证 + 远端 DNS + TUN 绕过）",
    containerSub: "当前 Firefox 容器独立代理与 Cookie 隔离",
    bypassCn: "绕过国内 (CN)",
    webrtc: "WebRTC 防泄露",
    failClosed: "断线阻断",
    failClosedTip: "宿主断开时阻断浏览流量，防止真实 IP/DNS 静默直连泄露",
    search: "搜索节点名称、协议或地址...",
    allGroups: "全部",
    ungrouped: "未分组",
    directNode: "直连模式 (Direct)",
    directSub: "仅应用自定义规则与 CN 直连，不走上游节点",
    noNodes: "AppProxy 配置中暂无代理节点，请先在桌面端添加。",
    testBtn: "测速",
    ipBtn: "出口",
    rulesMeta: (s) => s?.isUsingDownloadedRules ? `CN 规则: ${s.domainCount} 域名` : "CN 规则: 内置基线",
    updateRules: "更新 CN 规则",
    updatingRules: "更新中...",
    updatingSubs: "更新中...",
    subsUpdated: (d) => d.failed > 0
      ? `订阅: 成功 ${d.succeeded}/失败 ${d.failed} (+${d.totalAdded} ~${d.totalUpdated} -${d.totalRemoved})`
      : `订阅已更新 (+${d.totalAdded} ~${d.totalUpdated} -${d.totalRemoved})`,
    subsHeader: (n) => `订阅详情 (${n})`,
    subsAllBtn: "全部更新",
    subNodes: (n) => `${n} 节点`,
    subUpdatedAt: (s) => `更新于 ${s}`,
    subNever: "尚未更新",
    subExpire: (d, expired) => expired ? `已到期 ${d}` : `到期 ${d}`,
    siteDirect: "直连",
    siteProxy: "代理",
    siteReject: "阻断",
    siteReset: "清除规则",
    siteProxyLabel: "指定节点",
    siteProxyDefault: "默认节点（跟随全局）",
    siteDecision: (a, r, tp) => a === "Reject" ? "阻断" : (a === "Direct" ? (r === "CN" ? "直连(CN)" : r === "Rule" ? "直连(规则)" : r === "LAN" ? "直连(LAN)" : "直连") : (tp ? `代理 → ${tp}` : (r === "Rule" ? "代理(规则)" : "代理"))),
    statsLine: (st) => `活跃 ${st.activeConnections} · 代理 ${st.proxyCount} · 直连 ${st.directCount} · 阻断 ${st.rejectedCount}`,
    needXray: "需 Xray",
    exitFailed: "出口检测失败",
    chainBadge: "链式",
    failoverBadge: "主备"
  },
  en: {
    connecting: "Connecting...",
    ready: "Connected",
    disconnected: "Disconnected",
    errTitle: "AppProxy Native Host Unavailable",
    errHint: "Register browser extension support in AppProxy Settings → Browser Extension. If you moved a portable folder, open AppProxy once to refresh the path.",
    retry: "Retry",
    disableAll: "Disable Proxy",
    permTitle: "Site Permission Required",
    permHint: "Firefox MV3 requires granting <all_urls> host access for proxy routing to take effect.",
    grantPerm: "Grant Access",
    scope: "Scope",
    defaultScope: "Default (All Tabs)",
    resetContainer: "Reset",
    proxyToggle: "Browser Proxy",
    proxySub: "SOCKS5 auth + remote DNS + TUN bypass via Native Host",
    containerSub: "Dedicated route for this Firefox Container",
    bypassCn: "Bypass CN",
    webrtc: "WebRTC Guard",
    failClosed: "Fail-Closed",
    failClosedTip: "Block traffic if Native Host disconnects to prevent direct IP/DNS leaks",
    search: "Search nodes, protocol, or endpoint...",
    allGroups: "All",
    ungrouped: "Ungrouped",
    directNode: "Direct Mode",
    directSub: "Apply rules / CN bypass without upstream proxy",
    noNodes: "No proxy nodes found in AppProxy config. Add nodes in the desktop app.",
    testBtn: "Test",
    ipBtn: "Exit",
    rulesMeta: (s) => s?.isUsingDownloadedRules ? `CN Rules: ${s.domainCount} domains` : "CN Rules: Built-in",
    updateRules: "Update CN",
    updatingRules: "Updating...",
    updatingSubs: "Updating...",
    subsUpdated: (d) => d.failed > 0
      ? `Subs: ${d.succeeded} ok / ${d.failed} fail (+${d.totalAdded} ~${d.totalUpdated} -${d.totalRemoved})`
      : `Subs updated (+${d.totalAdded} ~${d.totalUpdated} -${d.totalRemoved})`,
    subsHeader: (n) => `Subscriptions (${n})`,
    subsAllBtn: "Update All",
    subNodes: (n) => `${n} nodes`,
    subUpdatedAt: (s) => `Updated ${s}`,
    subNever: "Never updated",
    subExpire: (d, expired) => expired ? `Expired ${d}` : `Exp ${d}`,
    siteDirect: "Direct",
    siteProxy: "Proxy",
    siteReject: "Reject",
    siteReset: "Clear",
    siteProxyLabel: "Node",
    siteProxyDefault: "Default (Follow Global)",
    siteDecision: (a, r, tp) => a === "Reject" ? "Reject" : (a === "Direct" ? (r === "CN" ? "Direct (CN)" : r === "Rule" ? "Direct (Rule)" : r === "LAN" ? "Direct (LAN)" : "Direct") : (tp ? `Proxy → ${tp}` : (r === "Rule" ? "Proxy (Rule)" : "Proxy"))),
    statsLine: (st) => `Active ${st.activeConnections} · Proxy ${st.proxyCount} · Direct ${st.directCount} · Reject ${st.rejectedCount}`,
    needXray: "Needs Xray",
    exitFailed: "Exit check failed",
    chainBadge: "Chain",
    failoverBadge: "Failover"
  }
};

let state = {
  lang: "zh",
  prefs: null,
  hostState: null,
  containers: [],
  activeScope: "default",
  selectedGroup: "__all__",
  search: "",
  statsOpen: false,
  subsOpen: false,
  isRefreshingSubs: false,
  activeHost: "",
  siteEval: null
};

const $ = (id) => document.getElementById(id);

function resolveLang(prefLang, hostLang) {
  const raw = prefLang && prefLang !== "auto" ? prefLang : (hostLang && hostLang !== "auto" ? hostLang : navigator.language);
  return String(raw || "en").toLowerCase().startsWith("zh") ? "zh" : "en";
}

function t() {
  return I18N[state.lang] || I18N.en;
}

async function sendMsg(msg) {
  try {
    return (await browser.runtime.sendMessage(msg)) || { ok: false, error: "Empty response" };
  } catch (err) {
    return { ok: false, error: err?.message || String(err) };
  }
}

function getEffectiveScopeRoute() {
  if (!state.prefs) return { enabled: false, proxyId: null, bypassCn: false };
  if (state.activeScope === "default") return state.prefs;
  const override = state.prefs.containerRoutes?.[state.activeScope];
  return override || { enabled: state.prefs.enabled, proxyId: state.prefs.proxyId, bypassCn: state.prefs.bypassCn, inherited: true };
}

function setStatus(kind, text) {
  const pill = $("statusPill");
  pill.className = `status-pill ${kind}`;
  $("statusText").textContent = text;
}

function applyStaticLabels() {
  const s = t();
  $("errorTitle").textContent = s.errTitle;
  $("errorHint").textContent = s.errHint;
  $("retryBtn").textContent = s.retry;
  $("disableAllBtn").textContent = s.disableAll;
  $("permTitle").textContent = s.permTitle;
  $("permHint").textContent = s.permHint;
  $("grantPermBtn").textContent = s.grantPerm;
  $("lblScope").textContent = s.scope;
  $("resetContainerBtn").textContent = s.resetContainer;
  $("lblProxyToggle").textContent = s.proxyToggle;
  $("lblProxySub").textContent = state.activeScope === "default" ? s.proxySub : s.containerSub;
  $("lblBypassCn").textContent = s.bypassCn;
  $("lblWebrtc").textContent = s.webrtc;
  $("lblFailClosed").textContent = s.failClosed;
  $("lblFailClosedWrap").title = s.failClosedTip;
  $("searchInput").placeholder = s.search;
  $("updateRulesBtn").textContent = s.updateRules;
  $("langBtn").textContent = state.lang === "zh" ? "EN" : "中";
  $("siteDirectBtn").textContent = s.siteDirect;
  $("siteProxyBtn").textContent = s.siteProxy;
  $("siteRejectBtn").textContent = s.siteReject;
  $("siteClearBtn").textContent = s.siteReset;
  $("lblSiteProxy").textContent = s.siteProxyLabel;
}

async function getActiveTabHost() {
  try {
    const tabs = await browser.tabs.query({ active: true, currentWindow: true });
    const raw = tabs?.[0]?.url || "";
    const u = new URL(raw);
    if (u.protocol !== "http:" && u.protocol !== "https:") return "";
    const h = u.hostname.replace(/^\[|\]$/g, "").toLowerCase();
    if (!h || h === "localhost" || h === "127.0.0.1" || h === "::1") return "";
    return h;
  } catch {
    return "";
  }
}

function renderSiteRuleCard() {
  const card = $("siteRuleCard");
  if (!state.activeHost || !state.siteEval) {
    card.classList.add("hidden");
    return;
  }
  const ev = state.siteEval;
  const s = t();
  card.classList.remove("hidden");
  $("siteHostText").textContent = ev.host || state.activeHost;
  const formatPattern = (type, pattern) =>
    type === "DomainSuffix" ? `*.${pattern}` : (type === "DomainKeyword" ? `~${pattern}` : pattern);
  $("sitePatternHint").textContent = ev.matchedRule
    ? formatPattern(ev.matchedRule.type, ev.matchedRule.pattern)
    : formatPattern(ev.suggestedType, ev.suggestedPattern);

  const badge = $("siteDecisionBadge");
  badge.textContent = s.siteDecision(ev.action, ev.reason, ev.targetProxyName || ev.matchedRule?.targetProxyName || "");
  badge.className = `badge${ev.action === "Reject" ? " err" : (ev.action === "Direct" ? " ok" : "")}`;

  const matchedAction = ev.matchedRule?.action || "";
  $("siteDirectBtn").classList.toggle("active", matchedAction === "Direct");
  $("siteProxyBtn").classList.toggle("active", matchedAction === "Proxy");
  $("siteRejectBtn").classList.toggle("active", matchedAction === "Reject");
  $("siteClearBtn").classList.toggle("hidden", !ev.matchedRule);

  const sel = $("siteProxySelect");
  const proxies = state.hostState?.proxies || [];
  const selectedId = ev.matchedRule?.action === "Proxy" ? (ev.matchedRule?.targetProxyId || "") : "";
  sel.textContent = "";
  const defOpt = document.createElement("option");
  defOpt.value = "";
  defOpt.textContent = s.siteProxyDefault;
  sel.appendChild(defOpt);
  for (const p of proxies) {
    const opt = document.createElement("option");
    opt.value = p.id;
    opt.textContent = `${p.name || p.endpoint} (${p.protocol})`;
    sel.appendChild(opt);
  }
  sel.value = selectedId;
  if (sel.value !== selectedId) sel.value = "";
}

async function refreshActiveSiteEvaluation() {
  if (!state.activeHost) {
    state.activeHost = await getActiveTabHost();
  }
  if (!state.activeHost) {
    state.siteEval = null;
    renderSiteRuleCard();
    return;
  }
  const res = await sendMsg({ cmd: "evaluateHost", host: state.activeHost, routeKey: state.activeScope });
  if (res.ok && res.data) {
    state.siteEval = res.data;
    renderSiteRuleCard();
  }
}

async function applySiteRule(action, targetProxyId = null) {
  if (!state.siteEval) return;
  const pattern = state.siteEval.matchedRule?.pattern || state.siteEval.suggestedPattern;
  const ruleType = state.siteEval.matchedRule?.type || state.siteEval.suggestedType;
  const res = await sendMsg({
    cmd: "setSiteRule",
    pattern,
    ruleType,
    action,
    targetProxyId: action === "Proxy" ? (targetProxyId || null) : null,
    host: state.activeHost,
    routeKey: state.activeScope
  });
  if (res.ok && res.data?.evaluation) {
    state.siteEval = res.data.evaluation;
    renderSiteRuleCard();
  } else if (!res.ok) {
    $("footerMeta").textContent = res.error || "Rule update failed";
    renderSiteRuleCard();
  }
}

function renderContainers() {
  const bar = $("containerBar");
  const select = $("containerSelect");
  const resetBtn = $("resetContainerBtn");
  if (!state.containers || state.containers.length === 0) {
    bar.classList.add("hidden");
    return;
  }

  bar.classList.remove("hidden");
  select.textContent = "";
  const defOpt = document.createElement("option");
  defOpt.value = "default";
  defOpt.textContent = t().defaultScope;
  select.appendChild(defOpt);

  for (const c of state.containers) {
    const opt = document.createElement("option");
    opt.value = c.id;
    const hasOverride = Boolean(state.prefs?.containerRoutes?.[c.id]);
    opt.textContent = hasOverride ? `● ${c.name}` : c.name;
    select.appendChild(opt);
  }
  select.value = state.activeScope;

  const showReset =
    state.activeScope !== "default" &&
    Boolean(state.prefs?.containerRoutes?.[state.activeScope]);
  resetBtn.classList.toggle("hidden", !showReset);
}

function renderGroups(proxies) {
  const bar = $("groupBar");
  bar.textContent = "";
  const s = t();
  const counts = new Map();
  for (const p of proxies) {
    const g = p.group?.trim() || "";
    counts.set(g, (counts.get(g) || 0) + 1);
  }

  const items = [{ key: "__all__", label: `${s.allGroups} (${proxies.length})` }];
  for (const [g, count] of counts.entries()) {
    if (g) items.push({ key: g, label: `${g} (${count})` });
  }
  if (counts.has("")) {
    items.push({ key: "__none__", label: `${s.ungrouped} (${counts.get("")})` });
  }

  for (const item of items) {
    const btn = document.createElement("button");
    btn.className = `group-chip${state.selectedGroup === item.key ? " active" : ""}`;
    btn.textContent = item.label;
    btn.addEventListener("click", () => {
      state.selectedGroup = item.key;
      renderNodes();
      renderGroups(proxies);
    });
    bar.appendChild(btn);
  }
}

function renderNodes() {
  const list = $("nodeList");
  list.textContent = "";
  const s = t();
  const proxies = state.hostState?.proxies || [];
  const scopeRoute = getEffectiveScopeRoute();
  const activeProxyId = scopeRoute.proxyId || null;
  const q = state.search.trim().toLowerCase();

  const directCard = document.createElement("div");
  directCard.className = `node-item${!activeProxyId ? " selected" : ""}`;
  const directTop = document.createElement("div");
  directTop.className = "node-top";
  const directName = document.createElement("span");
  directName.className = "node-name";
  directName.textContent = s.directNode;
  const directBadge = document.createElement("span");
  directBadge.className = "badge";
  directBadge.textContent = "DIRECT";
  directTop.appendChild(directName);
  directTop.appendChild(directBadge);
  const directMeta = document.createElement("div");
  directMeta.className = "node-meta";
  const directEp = document.createElement("span");
  directEp.className = "node-endpoint";
  directEp.textContent = s.directSub;
  directMeta.appendChild(directEp);
  directCard.appendChild(directTop);
  directCard.appendChild(directMeta);
  directCard.addEventListener("click", () => updateScopePrefs({ proxyId: null }));
  list.appendChild(directCard);

  const filtered = proxies.filter((p) => {
    const g = p.group?.trim() || "";
    if (state.selectedGroup === "__none__" && g !== "") return false;
    if (state.selectedGroup !== "__all__" && state.selectedGroup !== "__none__" && g !== state.selectedGroup) return false;
    if (!q) return true;
    return [p.name, p.group, p.protocol, p.endpoint, p.exitCountryCode, p.exitLocation]
      .some((v) => String(v || "").toLowerCase().includes(q));
  });

  if (proxies.length === 0) {
    const empty = document.createElement("div");
    empty.className = "empty-hint";
    empty.textContent = s.noNodes;
    list.appendChild(empty);
    return;
  }

  for (const p of filtered) {
    const card = document.createElement("div");
    card.className = `node-item${activeProxyId === p.id ? " selected" : ""}`;

    const top = document.createElement("div");
    top.className = "node-top";
    const name = document.createElement("span");
    name.className = "node-name";
    name.textContent = p.name || p.endpoint;
    top.appendChild(name);

    const badges = document.createElement("div");
    badges.style.display = "flex";
    badges.style.gap = "4px";
    const protoBadge = document.createElement("span");
    protoBadge.className = "badge";
    protoBadge.textContent = p.protocol;
    badges.appendChild(protoBadge);

    if (p.hasChain) {
      const chainBadge = document.createElement("span");
      chainBadge.className = "badge";
      chainBadge.textContent = s.chainBadge;
      badges.appendChild(chainBadge);
    }
    if (p.hasFailover) {
      const foBadge = document.createElement("span");
      foBadge.className = "badge";
      foBadge.textContent = s.failoverBadge;
      badges.appendChild(foBadge);
    }

    if (p.requiresXray && !state.hostState?.xrayAvailable) {
      const warnBadge = document.createElement("span");
      warnBadge.className = "badge err";
      warnBadge.textContent = s.needXray;
      badges.appendChild(warnBadge);
    } else if (typeof p.latencyMs === "number") {
      const latBadge = document.createElement("span");
      latBadge.className = `badge ${p.latencyMs < 250 ? "ok" : ""}`;
      latBadge.textContent = `${p.latencyMs} ms`;
      badges.appendChild(latBadge);
    } else if (p.testError) {
      const errBadge = document.createElement("span");
      errBadge.className = "badge err";
      errBadge.textContent = p.testError;
      badges.appendChild(errBadge);
    } else if (p.exitError) {
      const errBadge = document.createElement("span");
      errBadge.className = "badge err";
      errBadge.textContent = p.exitError;
      badges.appendChild(errBadge);
    }
    top.appendChild(badges);

    const meta = document.createElement("div");
    meta.className = "node-meta";
    const ep = document.createElement("span");
    ep.className = "node-endpoint";
    const extra = [p.exitCountryCode, p.exitIp].filter(Boolean).join(" ");
    ep.textContent = extra ? `${p.endpoint} · ${extra}` : p.endpoint;
    meta.appendChild(ep);

    const actions = document.createElement("div");
    actions.className = "node-actions";

    const testBtn = document.createElement("button");
    testBtn.className = "mini-btn";
    testBtn.textContent = s.testBtn;
    testBtn.addEventListener("click", async (ev) => {
      ev.stopPropagation();
      testBtn.disabled = true;
      testBtn.textContent = "...";
      const res = await sendMsg({ cmd: "testProxy", proxyId: p.id });
      if (res.ok && res.data) {
        p.latencyMs = res.data.latencyMs;
        p.testError = res.data.latencyMs == null ? (res.data.status || "ERR") : "";
      }
      renderNodes();
    });
    actions.appendChild(testBtn);

    const ipBtn = document.createElement("button");
    ipBtn.className = "mini-btn";
    ipBtn.textContent = s.ipBtn;
    ipBtn.addEventListener("click", async (ev) => {
      ev.stopPropagation();
      ipBtn.disabled = true;
      ipBtn.textContent = "...";
      const res = await sendMsg({ cmd: "detectExitIp", proxyId: p.id });
      if (res.ok && res.data?.ip) {
        p.exitIp = res.data.ip;
        p.exitCountryCode = res.data.countryCode || "";
        p.exitError = "";
      } else {
        p.exitError = res.data?.error || res.error || s.exitFailed;
        $("footerMeta").textContent = p.exitError;
      }
      renderNodes();
    });
    actions.appendChild(ipBtn);

    meta.appendChild(actions);
    card.appendChild(top);
    card.appendChild(meta);
    card.addEventListener("click", () => updateScopePrefs({ proxyId: p.id, enabled: true }));
    list.appendChild(card);
  }
}

function formatBytes(bytes) {
  const n = Number(bytes || 0);
  if (n >= 1024 * 1024 * 1024 * 1024) return `${(n / (1024 ** 4)).toFixed(2)} TB`;
  if (n >= 1024 * 1024 * 1024) return `${(n / (1024 ** 3)).toFixed(2)} GB`;
  if (n >= 1024 * 1024) return `${(n / (1024 ** 2)).toFixed(1)} MB`;
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${n} B`;
}

function formatShortDate(isoOrUnix, isUnixSeconds) {
  try {
    const dt = isUnixSeconds ? new Date(Number(isoOrUnix) * 1000) : new Date(isoOrUnix);
    if (Number.isNaN(dt.getTime())) return "";
    const mm = String(dt.getMonth() + 1).padStart(2, "0");
    const dd = String(dt.getDate()).padStart(2, "0");
    if (isUnixSeconds) return `${dt.getFullYear()}-${mm}-${dd}`;
    const hh = String(dt.getHours()).padStart(2, "0");
    const mi = String(dt.getMinutes()).padStart(2, "0");
    return `${mm}-${dd} ${hh}:${mi}`;
  } catch {
    return "";
  }
}

function syncSubsRefreshState() {
  const allBtn = $("subsRefreshAllBtn");
  if (allBtn) {
    allBtn.disabled = state.isRefreshingSubs;
    allBtn.textContent = state.isRefreshingSubs ? t().updatingSubs : t().subsAllBtn;
  }
  const perSubBtns = document.querySelectorAll("button[data-sub-refresh]");
  for (const btn of perSubBtns) {
    btn.disabled = state.isRefreshingSubs;
    btn.textContent = state.isRefreshingSubs ? "..." : "↻";
  }
}

async function triggerRefreshSubscriptions(subscriptionId = null) {
  if (state.isRefreshingSubs) return;
  state.isRefreshingSubs = true;
  syncSubsRefreshState();
  try {
    const payload = subscriptionId
      ? { cmd: "refreshSubscriptions", subscriptionId }
      : { cmd: "refreshSubscriptions" };
    const res = await sendMsg(payload);
    if (res.ok && res.data?.state) {
      state.hostState = res.data.state;
      if (res.prefs) state.prefs = res.prefs;
      renderAll();
      $("footerMeta").textContent = t().subsUpdated(res.data);
      await refreshActiveSiteEvaluation();
    } else {
      $("footerMeta").textContent = res.error || "Update failed";
    }
  } finally {
    state.isRefreshingSubs = false;
    syncSubsRefreshState();
  }
}

function renderSubscriptionsPanel() {
  const card = $("subsCard");
  const list = $("subsList");
  const subs = state.hostState?.subscriptions || [];
  if (subs.length === 0) {
    card.classList.add("hidden");
    return;
  }

  const s = t();
  card.classList.remove("hidden");
  $("subsSummary").textContent = s.subsHeader(subs.length);
  $("subsRefreshAllBtn").textContent = state.isRefreshingSubs ? s.updatingSubs : s.subsAllBtn;
  list.classList.toggle("hidden", !state.subsOpen);
  $("subsArrow").textContent = state.subsOpen ? "▴" : "▾";
  list.textContent = "";

  for (const sub of subs) {
    const item = document.createElement("div");
    item.className = "sub-item";

    const top = document.createElement("div");
    top.className = "sub-top";
    const titleWrap = document.createElement("div");
    titleWrap.className = "sub-title-wrap";
    const name = document.createElement("span");
    name.className = "sub-name";
    name.textContent = sub.name || sub.id;
    titleWrap.appendChild(name);
    if (sub.groupName) {
      const grp = document.createElement("span");
      grp.className = "badge";
      grp.textContent = sub.groupName;
      titleWrap.appendChild(grp);
    }
    top.appendChild(titleWrap);

    const actions = document.createElement("div");
    actions.className = "node-actions";
    const countBadge = document.createElement("span");
    countBadge.className = "badge";
    countBadge.textContent = s.subNodes(sub.nodeCount || 0);
    actions.appendChild(countBadge);
    const refreshBtn = document.createElement("button");
    refreshBtn.className = "mini-btn";
    refreshBtn.dataset.subRefresh = "1";
    refreshBtn.disabled = state.isRefreshingSubs;
    refreshBtn.textContent = state.isRefreshingSubs ? "..." : "↻";
    refreshBtn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      void triggerRefreshSubscriptions(sub.id);
    });
    actions.appendChild(refreshBtn);
    top.appendChild(actions);
    item.appendChild(top);

    const total = Number(sub.totalBytes || 0);
    const used = Math.max(0, Number(sub.uploadBytes || 0) + Number(sub.downloadBytes || 0));
    if (total > 0) {
      const pct = Math.min(100, Math.round((used * 1000) / total) / 10);
      const bar = document.createElement("div");
      bar.className = "sub-progress";
      const fill = document.createElement("div");
      fill.className = `sub-progress-fill${pct >= 95 ? " err" : (pct >= 80 ? " warn" : "")}`;
      fill.style.width = `${pct}%`;
      bar.appendChild(fill);
      item.appendChild(bar);
    }

    const meta = document.createElement("div");
    meta.className = "sub-meta";
    const leftMeta = document.createElement("span");
    leftMeta.textContent = total > 0
      ? `${formatBytes(used)} / ${formatBytes(total)}`
      : (sub.lastUpdatedUtc ? s.subUpdatedAt(formatShortDate(sub.lastUpdatedUtc, false)) : s.subNever);
    meta.appendChild(leftMeta);

    const rightMeta = document.createElement("span");
    if (sub.expireUnixSeconds > 0) {
      const expired = Number(sub.expireUnixSeconds) * 1000 < Date.now();
      rightMeta.textContent = s.subExpire(formatShortDate(sub.expireUnixSeconds, true), expired);
      if (expired) rightMeta.style.color = "var(--err)";
    } else if (total > 0 && sub.lastUpdatedUtc) {
      rightMeta.textContent = formatShortDate(sub.lastUpdatedUtc, false);
    }
    meta.appendChild(rightMeta);
    item.appendChild(meta);

    if (sub.lastError) {
      const errEl = document.createElement("div");
      errEl.className = "sub-err";
      errEl.textContent = sub.lastError;
      item.appendChild(errEl);
    }

    list.appendChild(item);
  }
}

function renderStats(stats) {
  if (!stats) return;
  $("statsSummary").textContent = t().statsLine(stats);
  const details = $("statsDetails");
  details.textContent = "";
  const recent = (stats.recentRequests || []).slice().reverse();
  for (const row of recent) {
    const el = document.createElement("div");
    el.className = "log-row";
    const host = document.createElement("span");
    host.style.overflow = "hidden";
    host.style.textOverflow = "ellipsis";
    host.style.whiteSpace = "nowrap";
    host.textContent = `${row.host}:${row.port}`;
    const act = document.createElement("span");
    act.textContent = `${row.action}(${row.reason})`;
    el.appendChild(host);
    el.appendChild(act);
    details.appendChild(el);
  }
}

function renderAll() {
  applyStaticLabels();
  if (!state.prefs) return;
  renderContainers();
  const scopeRoute = getEffectiveScopeRoute();
  $("proxyToggle").checked = Boolean(scopeRoute.enabled);
  $("bypassCnToggle").checked = Boolean(scopeRoute.bypassCn);
  $("webrtcToggle").checked = Boolean(state.prefs.webrtcProtect);
  $("failClosedToggle").checked = Boolean(state.prefs.failClosed);
  $("footerMeta").textContent = t().rulesMeta(state.hostState?.cnRules);
  const proxies = state.hostState?.proxies || [];
  renderGroups(proxies);
  renderNodes();
  renderSubscriptionsPanel();
  syncSubsRefreshState();
  renderStats(state.hostState?.stats);
}

async function loadState() {
  setStatus("connecting", t().connecting);
  const res = await sendMsg({ cmd: "getPopupState" });
  state.prefs = res.prefs || state.prefs;
  state.hostState = res.hostState || null;
  state.containers = res.containers || [];
  state.lang = resolveLang(state.prefs?.lang, state.hostState?.language);
  applyStaticLabels();

  if (!res.ok) {
    setStatus("error", t().disconnected);
    $("errorCard").classList.remove("hidden");
    $("mainContent").classList.add("hidden");
    $("errorMsg").textContent = res.error || "";
    return;
  }

  $("errorCard").classList.add("hidden");
  $("permCard").classList.toggle("hidden", res.hasAllUrlsPermission !== false);
  $("mainContent").classList.remove("hidden");
  if (res.routeError) {
    setStatus("error", res.routeError);
    $("footerMeta").textContent = res.routeError;
  } else {
    setStatus("ready", t().ready);
  }
  renderAll();
  await refreshActiveSiteEvaluation();
}

async function updateScopePrefs(partial) {
  const res = await sendMsg({ cmd: "updatePrefs", routeKey: state.activeScope, partial });
  if (res.ok) {
    state.prefs = res.prefs;
    renderAll();
    if ("enabled" in partial || "proxyId" in partial || "bypassCn" in partial) {
      await refreshActiveSiteEvaluation();
    }
  } else {
    renderAll();
    setStatus("error", res.error || "Error");
  }
}

async function updateGlobalPrefs(partial) {
  const res = await sendMsg({ cmd: "updatePrefs", routeKey: "default", partial });
  if (res.ok) {
    state.prefs = res.prefs;
    state.lang = resolveLang(state.prefs?.lang, state.hostState?.language);
    renderAll();
  } else {
    renderAll();
    setStatus("error", res.error || "Error");
  }
}

let statsPollTimer = null;

function setStatsPolling(open) {
  if (statsPollTimer !== null) {
    clearInterval(statsPollTimer);
    statsPollTimer = null;
  }
  if (open) {
    void refreshStats();
    statsPollTimer = setInterval(() => {
      void refreshStats();
    }, 2000);
  }
}

async function refreshStats() {
  if (!state.statsOpen) return;
  const res = await sendMsg({ cmd: "getStats" });
  if (res.ok) renderStats(res.data);
}

document.addEventListener("DOMContentLoaded", () => {
  $("containerSelect").addEventListener("change", (e) => {
    state.activeScope = e.target.value || "default";
    renderAll();
    void refreshActiveSiteEvaluation();
  });
  $("resetContainerBtn").addEventListener("click", async () => {
    const res = await sendMsg({ cmd: "clearContainerRoute", routeKey: state.activeScope });
    if (res.ok) {
      state.prefs = res.prefs;
      renderAll();
      await refreshActiveSiteEvaluation();
    }
  });
  $("proxyToggle").addEventListener("change", (e) => updateScopePrefs({ enabled: e.target.checked }));
  $("bypassCnToggle").addEventListener("change", (e) => updateScopePrefs({ bypassCn: e.target.checked }));
  $("webrtcToggle").addEventListener("change", (e) => updateGlobalPrefs({ webrtcProtect: e.target.checked }));
  $("failClosedToggle").addEventListener("change", (e) => updateGlobalPrefs({ failClosed: e.target.checked }));
  $("searchInput").addEventListener("input", (e) => {
    state.search = e.target.value || "";
    renderNodes();
  });
  $("retryBtn").addEventListener("click", () => loadState());
  $("disableAllBtn").addEventListener("click", async () => {
    const res = await sendMsg({ cmd: "disableAllLocal" });
    if (res.ok && res.prefs) {
      state.prefs = res.prefs;
    }
    setStatus("ready", t().ready);
    $("errorMsg").textContent = "";
    await loadState();
  });
  $("grantPermBtn").addEventListener("click", async () => {
    try {
      const granted = await browser.permissions.request({ origins: ["<all_urls>"] });
      if (granted) {
        $("permCard").classList.add("hidden");
        await loadState();
      }
    } catch {
      // ignore
    }
  });
  $("reloadBtn").addEventListener("click", async () => {
    const res = await sendMsg({ cmd: "reloadConfig" });
    if (res.ok) {
      state.hostState = res.hostState;
      renderAll();
      await refreshActiveSiteEvaluation();
    } else {
      await loadState();
    }
  });
  $("langBtn").addEventListener("click", () => {
    const next = state.lang === "zh" ? "en-US" : "zh-CN";
    updateGlobalPrefs({ lang: next });
  });
  $("statsToggle").addEventListener("click", () => {
    state.statsOpen = !state.statsOpen;
    $("statsDetails").classList.toggle("hidden", !state.statsOpen);
    $("statsArrow").textContent = state.statsOpen ? "▴" : "▾";
    setStatsPolling(state.statsOpen);
  });
  window.addEventListener("unload", () => setStatsPolling(false));
  $("subsToggle").addEventListener("click", () => {
    state.subsOpen = !state.subsOpen;
    renderSubscriptionsPanel();
  });
  $("subsRefreshAllBtn").addEventListener("click", () => {
    void triggerRefreshSubscriptions(null);
  });
  $("updateRulesBtn").addEventListener("click", async () => {
    const btn = $("updateRulesBtn");
    btn.disabled = true;
    btn.textContent = t().updatingRules;
    const scopeRoute = getEffectiveScopeRoute();
    const res = await sendMsg({ cmd: "updateCnRules", downloadProxyId: scopeRoute.proxyId || null });
    btn.disabled = false;
    btn.textContent = t().updateRules;
    if (res.ok && res.data?.cnRules && state.hostState) {
      state.hostState.cnRules = res.data.cnRules;
      renderAll();
      await refreshActiveSiteEvaluation();
    } else if (!res.ok) {
      $("footerMeta").textContent = res.error || "Update failed";
    }
  });
  $("siteDirectBtn").addEventListener("click", () => applySiteRule("Direct", null));
  $("siteProxyBtn").addEventListener("click", () => applySiteRule("Proxy", $("siteProxySelect").value || null));
  $("siteRejectBtn").addEventListener("click", () => applySiteRule("Reject", null));
  $("siteProxySelect").addEventListener("change", (e) => applySiteRule("Proxy", e.target.value || null));
  $("siteClearBtn").addEventListener("click", async () => {
    if (!state.siteEval?.matchedRule) return;
    const res = await sendMsg({
      cmd: "removeSiteRule",
      ruleId: state.siteEval.matchedRule.id,
      host: state.activeHost,
      routeKey: state.activeScope
    });
    if (res.ok && res.data?.evaluation) {
      state.siteEval = res.data.evaluation;
      renderSiteRuleCard();
    }
  });

  void loadState();
});
