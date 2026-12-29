const I18N = {
  zh: {
    connecting: "连接中...",
    ready: "已连接",
    disconnected: "未连接",
    errTitle: "未连接到 AppProxy Native Host",
    errHint: "请先在 AppProxy「系统设置 → 浏览器扩展」中点击注册。若移动了便携版目录，打开一次 AppProxy 即可自动刷新路径。",
    retry: "重试连接",
    scope: "分流范围",
    defaultScope: "默认（全部标签页）",
    resetContainer: "恢复默认",
    proxyToggle: "浏览器代理",
    proxySub: "经由本地 Native Host 转发（SOCKS5 认证 + 远端 DNS + TUN 绕过）",
    containerSub: "当前 Firefox 容器独立代理与 Cookie 隔离",
    bypassCn: "绕过国内 (CN)",
    webrtc: "WebRTC 防泄露",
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
    updateSubs: (n) => `更新订阅 (${n})`,
    updatingSubs: "更新中...",
    subsUpdated: (d) => d.failed > 0
      ? `订阅: 成功 ${d.succeeded}/失败 ${d.failed} (+${d.totalAdded} ~${d.totalUpdated} -${d.totalRemoved})`
      : `订阅已更新 (+${d.totalAdded} ~${d.totalUpdated} -${d.totalRemoved})`,
    siteDirect: "直连",
    siteProxy: "代理",
    siteReject: "阻断",
    siteReset: "清除规则",
    siteDecision: (a, r) => a === "Reject" ? "阻断" : (a === "Direct" ? (r === "CN" ? "直连(CN)" : r === "Rule" ? "直连(规则)" : r === "LAN" ? "直连(LAN)" : "直连") : (r === "Rule" ? "代理(规则)" : "代理")),
    statsLine: (st) => `活跃 ${st.activeConnections} · 代理 ${st.proxyCount} · 直连 ${st.directCount} · 阻断 ${st.rejectedCount}`,
    needXray: "需 Xray"
  },
  en: {
    connecting: "Connecting...",
    ready: "Connected",
    disconnected: "Disconnected",
    errTitle: "AppProxy Native Host Unavailable",
    errHint: "Register browser extension support in AppProxy Settings → Browser Extension. If you moved a portable folder, open AppProxy once to refresh the path.",
    retry: "Retry",
    scope: "Scope",
    defaultScope: "Default (All Tabs)",
    resetContainer: "Reset",
    proxyToggle: "Browser Proxy",
    proxySub: "SOCKS5 auth + remote DNS + TUN bypass via Native Host",
    containerSub: "Dedicated route for this Firefox Container",
    bypassCn: "Bypass CN",
    webrtc: "WebRTC Guard",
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
    updateSubs: (n) => `Update Subs (${n})`,
    updatingSubs: "Updating...",
    subsUpdated: (d) => d.failed > 0
      ? `Subs: ${d.succeeded} ok / ${d.failed} fail (+${d.totalAdded} ~${d.totalUpdated} -${d.totalRemoved})`
      : `Subs updated (+${d.totalAdded} ~${d.totalUpdated} -${d.totalRemoved})`,
    siteDirect: "Direct",
    siteProxy: "Proxy",
    siteReject: "Reject",
    siteReset: "Clear",
    siteDecision: (a, r) => a === "Reject" ? "Reject" : (a === "Direct" ? (r === "CN" ? "Direct (CN)" : r === "Rule" ? "Direct (Rule)" : r === "LAN" ? "Direct (LAN)" : "Direct") : (r === "Rule" ? "Proxy (Rule)" : "Proxy")),
    statsLine: (st) => `Active ${st.activeConnections} · Proxy ${st.proxyCount} · Direct ${st.directCount} · Reject ${st.rejectedCount}`,
    needXray: "Needs Xray"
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
  $("lblScope").textContent = s.scope;
  $("resetContainerBtn").textContent = s.resetContainer;
  $("lblProxyToggle").textContent = s.proxyToggle;
  $("lblProxySub").textContent = state.activeScope === "default" ? s.proxySub : s.containerSub;
  $("lblBypassCn").textContent = s.bypassCn;
  $("lblWebrtc").textContent = s.webrtc;
  $("searchInput").placeholder = s.search;
  $("updateRulesBtn").textContent = s.updateRules;
  $("langBtn").textContent = state.lang === "zh" ? "EN" : "中";
  $("siteDirectBtn").textContent = s.siteDirect;
  $("siteProxyBtn").textContent = s.siteProxy;
  $("siteRejectBtn").textContent = s.siteReject;
  $("siteClearBtn").textContent = s.siteReset;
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
  badge.textContent = s.siteDecision(ev.action, ev.reason);
  badge.className = `badge${ev.action === "Reject" ? " err" : (ev.action === "Direct" ? " ok" : "")}`;

  const matchedAction = ev.matchedRule?.action || "";
  $("siteDirectBtn").classList.toggle("active", matchedAction === "Direct");
  $("siteProxyBtn").classList.toggle("active", matchedAction === "Proxy");
  $("siteRejectBtn").classList.toggle("active", matchedAction === "Reject");
  $("siteClearBtn").classList.toggle("hidden", !ev.matchedRule);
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

async function applySiteRule(action) {
  if (!state.siteEval) return;
  const pattern = state.siteEval.matchedRule?.pattern || state.siteEval.suggestedPattern;
  const ruleType = state.siteEval.matchedRule?.type || state.siteEval.suggestedType;
  const res = await sendMsg({ cmd: "setSiteRule", pattern, ruleType, action, host: state.activeHost, routeKey: state.activeScope });
  if (res.ok && res.data?.evaluation) {
    state.siteEval = res.data.evaluation;
    renderSiteRuleCard();
  } else if (!res.ok) {
    $("footerMeta").textContent = res.error || "Rule update failed";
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
  $("footerMeta").textContent = t().rulesMeta(state.hostState?.cnRules);
  const subCount = state.hostState?.subscriptions?.length || 0;
  const subsBtn = $("updateSubsBtn");
  subsBtn.classList.toggle("hidden", subCount === 0);
  if (subCount > 0 && !subsBtn.disabled) {
    subsBtn.textContent = t().updateSubs(subCount);
  }
  const proxies = state.hostState?.proxies || [];
  renderGroups(proxies);
  renderNodes();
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
  $("mainContent").classList.remove("hidden");
  setStatus("ready", t().ready);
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
    setStatus("error", res.error || "Error");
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
  $("searchInput").addEventListener("input", (e) => {
    state.search = e.target.value || "";
    renderNodes();
  });
  $("retryBtn").addEventListener("click", () => loadState());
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
    if (state.statsOpen) refreshStats();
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
  $("updateSubsBtn").addEventListener("click", async () => {
    const btn = $("updateSubsBtn");
    btn.disabled = true;
    btn.textContent = t().updatingSubs;
    const res = await sendMsg({ cmd: "refreshSubscriptions" });
    btn.disabled = false;
    if (res.ok && res.data?.state) {
      state.hostState = res.data.state;
      if (res.prefs) state.prefs = res.prefs;
      renderAll();
      $("footerMeta").textContent = t().subsUpdated(res.data);
      await refreshActiveSiteEvaluation();
    } else {
      const subCount = state.hostState?.subscriptions?.length || 0;
      if (subCount > 0) btn.textContent = t().updateSubs(subCount);
      $("footerMeta").textContent = res.error || "Update failed";
    }
  });
  $("siteDirectBtn").addEventListener("click", () => applySiteRule("Direct"));
  $("siteProxyBtn").addEventListener("click", () => applySiteRule("Proxy"));
  $("siteRejectBtn").addEventListener("click", () => applySiteRule("Reject"));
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
