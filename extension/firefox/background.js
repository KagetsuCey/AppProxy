const HOST_NAME = "com.appproxy.host";
const KEEPALIVE_ALARM = "appproxy-ff-keepalive";
const REQUEST_TIMEOUT_MS = 35000;
const IDLE_DISCONNECT_MS = 15000;
const RECONNECT_DELAYS_MS = [2000, 5000, 10000, 20000];
const FAIL_CLOSED_PROXY = Object.freeze({ type: "socks", host: "127.0.0.1", port: 9, proxyDNS: true });

const DEFAULT_PREFS = {
  enabled: false,
  proxyId: null,
  bypassCn: false,
  bypassLan: true,
  webrtcProtect: true,
  failClosed: false,
  lang: "auto",
  containerRoutes: {}
};

let nativePort = null;
let hostConnected = false;
let lastHostError = "";
const intentionalPorts = new WeakSet();
let idleDisconnectTimer = null;
let reconnectTimer = null;
let reconnectAttempt = 0;
let lastDefaultResyncAt = 0;
let nextReqId = 1;
const pending = new Map();

let cachedPrefs = { ...DEFAULT_PREFS };
let cachedLocalProxy = null;
let containerUsernames = {};
const failedContainers = new Set();
let lastContainerResyncAt = 0;
let initialized = false;

async function getPrefs() {
  const data = await browser.storage.local.get("prefs");
  cachedPrefs = {
    ...DEFAULT_PREFS,
    ...(data.prefs || {}),
    containerRoutes: { ...(data.prefs?.containerRoutes || {}) }
  };
  return cachedPrefs;
}

async function savePrefs(partial) {
  const current = await getPrefs();
  const next = {
    ...current,
    ...partial,
    containerRoutes: partial.containerRoutes
      ? { ...partial.containerRoutes }
      : { ...current.containerRoutes }
  };
  cachedPrefs = next;
  await browser.storage.local.set({ prefs: next });
  return next;
}

function updateBadge(state) {
  if (state === "error") {
    browser.action.setBadgeText({ text: "!" });
    browser.action.setBadgeBackgroundColor({ color: "#D13438" });
  } else if (state === "on") {
    browser.action.setBadgeText({ text: "ON" });
    browser.action.setBadgeBackgroundColor({ color: "#107C10" });
  } else {
    browser.action.setBadgeText({ text: "" });
  }
}

async function applyWebRtcPolicy(enabled) {
  try {
    if (enabled) {
      await browser.privacy.network.webRTCIPHandlingPolicy.set({
        value: "disable_non_proxied_udp"
      });
    } else {
      await browser.privacy.network.webRTCIPHandlingPolicy.clear({});
    }
  } catch (err) {
    console.warn("Failed to update WebRTC policy:", err);
  }
}

function rejectAllPending(reason) {
  for (const [id, entry] of pending.entries()) {
    clearTimeout(entry.timer);
    entry.reject(new Error(reason));
    pending.delete(id);
  }
}

function hasAnyEnabledRoute(prefs) {
  if (!prefs) return false;
  if (prefs.enabled) return true;
  return Object.values(prefs.containerRoutes || {}).some((r) => r && r.enabled);
}

function clearIdleDisconnectTimer() {
  if (idleDisconnectTimer !== null) {
    clearTimeout(idleDisconnectTimer);
    idleDisconnectTimer = null;
  }
}

function scheduleIdleDisconnectIfUnused(prefsOverride) {
  clearIdleDisconnectTimer();
  if (hasAnyEnabledRoute(prefsOverride) || !nativePort) return;
  idleDisconnectTimer = setTimeout(async () => {
    idleDisconnectTimer = null;
    try {
      const latest = await getPrefs();
      if (!hasAnyEnabledRoute(latest) && nativePort && pending.size === 0) {
        disconnectPortSilently();
      }
    } catch {
      // ignore
    }
  }, IDLE_DISCONNECT_MS);
}

function clearReconnectTimer() {
  if (reconnectTimer !== null) {
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
}

function updateKeepaliveAlarm(prefs) {
  if (!browser.alarms) return;
  if (hasAnyEnabledRoute(prefs)) {
    browser.alarms.create?.(KEEPALIVE_ALARM, { periodInMinutes: 0.5 });
  } else {
    browser.alarms.clear?.(KEEPALIVE_ALARM);
  }
}

function scheduleAutoReconnect() {
  if (reconnectTimer !== null || reconnectAttempt >= RECONNECT_DELAYS_MS.length) return;
  const delay = RECONNECT_DELAYS_MS[reconnectAttempt++];
  reconnectTimer = setTimeout(async () => {
    reconnectTimer = null;
    try {
      const latest = await getPrefs();
      if (!hasAnyEnabledRoute(latest)) {
        reconnectAttempt = 0;
        updateKeepaliveAlarm(latest);
        return;
      }
      if (hostConnected && cachedLocalProxy && cachedLocalProxy.port) {
        reconnectAttempt = 0;
        return;
      }
      await syncAllRoutesWithHost();
    } catch {
      if (hasAnyEnabledRoute(cachedPrefs)) {
        scheduleAutoReconnect();
      }
    }
  }, delay);
}

function disconnectPortSilently() {
  clearIdleDisconnectTimer();
  clearReconnectTimer();
  if (!nativePort) return;
  const port = nativePort;
  intentionalPorts.add(port);
  nativePort = null;
  hostConnected = false;
  lastHostError = "";
  cachedLocalProxy = null;
  containerUsernames = {};
  failedContainers.clear();
  rejectAllPending("Native messaging host disconnected.");
  try {
    port.disconnect();
  } catch {
    // ignore
  }
}

function ensurePort() {
  if (nativePort) return nativePort;

  const port = browser.runtime.connectNative(HOST_NAME);
  nativePort = port;
  hostConnected = true;
  lastHostError = "";

  port.onMessage.addListener((msg) => {
    if (!msg || typeof msg.id === "undefined") return;
    const entry = pending.get(String(msg.id));
    if (!entry) return;
    pending.delete(String(msg.id));
    clearTimeout(entry.timer);
    if (msg.ok) {
      entry.resolve(msg.data);
    } else {
      entry.reject(new Error(msg.error || "Native host error"));
    }
  });

  port.onDisconnect.addListener(() => {
    const wasIntentional = intentionalPorts.has(port);
    if (nativePort !== port) {
      return;
    }
    const errText = browser.runtime.lastError?.message || "Native messaging host disconnected.";
    nativePort = null;
    hostConnected = false;
    cachedLocalProxy = null;
    containerUsernames = {};
    rejectAllPending(errText);
    if (wasIntentional) {
      lastHostError = "";
      refreshBadge();
      return;
    }
    lastHostError = errText;
    updateBadge("error");
    if (hasAnyEnabledRoute(cachedPrefs)) {
      scheduleAutoReconnect();
    }
  });

  return port;
}

function sendNative(type, payload = {}, timeoutMs = REQUEST_TIMEOUT_MS) {
  clearIdleDisconnectTimer();
  return new Promise((resolve, reject) => {
    let port;
    try {
      port = ensurePort();
    } catch (err) {
      hostConnected = false;
      lastHostError = err?.message || String(err);
      updateBadge("error");
      reject(new Error(lastHostError));
      return;
    }

    const id = String(nextReqId++);
    const timer = setTimeout(() => {
      pending.delete(id);
      reject(new Error(`Host command timed out: ${type}`));
    }, timeoutMs);

    pending.set(id, { resolve, reject, timer });
    try {
      port.postMessage({ id, type, ...payload });
    } catch (err) {
      clearTimeout(timer);
      pending.delete(id);
      reject(err);
    }
  });
}

function refreshBadge() {
  if (!hostConnected && (cachedPrefs.enabled || Object.keys(cachedPrefs.containerRoutes).length > 0)) {
    updateBadge("error");
    return;
  }
  if (failedContainers.size > 0) {
    updateBadge("error");
    return;
  }
  const hasAnyEnabled =
    cachedPrefs.enabled ||
    Object.values(cachedPrefs.containerRoutes || {}).some((r) => r && r.enabled);
  updateBadge(hasAnyEnabled ? "on" : "off");
}

async function syncAllRoutesWithHost() {
  const prefs = await getPrefs();
  await applyWebRtcPolicy(prefs.webrtcProtect);

  const defRes = await sendNative("setRoute", {
    routeKey: "default",
    enabled: Boolean(prefs.enabled),
    proxyId: prefs.proxyId || null,
    bypassCn: Boolean(prefs.bypassCn),
    bypassLan: Boolean(prefs.bypassLan)
  });
  cachedLocalProxy = defRes?.localProxy || null;
  containerUsernames = {};
  failedContainers.clear();

  for (const [key, route] of Object.entries(prefs.containerRoutes || {})) {
    if (!route) continue;
    try {
      const cRes = await sendNative("setRoute", {
        routeKey: key,
        enabled: Boolean(route.enabled),
        proxyId: route.proxyId || null,
        bypassCn: Boolean(route.bypassCn),
        bypassLan: route.bypassLan !== false
      });
      if (cRes?.localProxy?.username) {
        containerUsernames[key] = cRes.localProxy.username;
      } else if (route.enabled) {
        failedContainers.add(key);
      }
    } catch (err) {
      if (route.enabled) {
        failedContainers.add(key);
      }
      console.warn(`Failed to sync container route ${key}:`, err);
    }
  }

  clearReconnectTimer();
  reconnectAttempt = 0;
  refreshBadge();
  return defRes;
}

function isLocalhostUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
    if (!h) return false;
    if (h === "localhost" || h.endsWith(".localhost")) return true;
    if (h === "::1" || h === "::" || h === "0:0:0:0:0:0:0:1" || h === "0:0:0:0:0:0:0:0") return true;
    if (/^127(?:\.\d{1,3}){3}$/.test(h)) return true;
    if (/^0(?:\.\d{1,3}){3}$/.test(h)) return true;
    if (/^::ffff:127(?:\.\d{1,3}){3}$/.test(h)) return true;
    if (/^::ffff:7f[0-9a-f]{2}:[0-9a-f]{1,4}$/.test(h)) return true;
    if (/^::ffff:0(?:\.0){3}$/.test(h) || h === "::ffff:0:0") return true;
    return false;
  } catch {
    return false;
  }
}

browser.proxy.onRequest.addListener(
  async (details) => {
    if (!initialized) {
      try {
        await initPromise;
      } catch {
        // handled below
      }
    }
    if (isLocalhostUrl(details.url)) {
      return { type: "direct" };
    }

    const cookieStoreId = details.cookieStoreId || "";
    const containerRoute =
      cookieStoreId && cachedPrefs.containerRoutes ? cachedPrefs.containerRoutes[cookieStoreId] : null;

    if (containerRoute) {
      if (!containerRoute.enabled) {
        return { type: "direct" };
      }
      if (!hostConnected || !cachedLocalProxy || !cachedLocalProxy.port) {
        const now = Date.now();
        if (now - lastContainerResyncAt >= 5000) {
          lastContainerResyncAt = now;
          void syncAllRoutesWithHost().catch(() => {});
        }
        return cachedPrefs.failClosed ? FAIL_CLOSED_PROXY : { type: "direct" };
      }
      const user = containerUsernames[cookieStoreId];
      if (!user) {
        // Never leak isolated container traffic through the default proxy route.
        const now = Date.now();
        if (now - lastContainerResyncAt >= 5000) {
          lastContainerResyncAt = now;
          void syncAllRoutesWithHost().catch(() => {});
        }
        return FAIL_CLOSED_PROXY;
      }
      return {
        type: "socks",
        host: cachedLocalProxy.host || "127.0.0.1",
        port: Number(cachedLocalProxy.port),
        username: user,
        password: cachedLocalProxy.password,
        proxyDNS: true
      };
    }

    if (!cachedPrefs.enabled) {
      return { type: "direct" };
    }
    if (!hostConnected || !cachedLocalProxy || !cachedLocalProxy.port) {
      const now = Date.now();
      if (now - lastDefaultResyncAt >= 5000) {
        lastDefaultResyncAt = now;
        void syncAllRoutesWithHost().catch(() => {});
      }
      return cachedPrefs.failClosed ? FAIL_CLOSED_PROXY : { type: "direct" };
    }

    return {
      type: "socks",
      host: cachedLocalProxy.host || "127.0.0.1",
      port: Number(cachedLocalProxy.port),
      username: cachedLocalProxy.username,
      password: cachedLocalProxy.password,
      proxyDNS: true
    };
  },
  { urls: ["<all_urls>"] }
);

async function listContainers() {
  try {
    if (!browser.contextualIdentities) return [];
    const list = await browser.contextualIdentities.query({});
    return list.map((c) => ({
      id: c.cookieStoreId,
      name: c.name,
      color: c.colorCode || "#6B7280"
    }));
  } catch {
    return [];
  }
}

browser.runtime.onMessage.addListener((msg) => {
  return (async () => {
    try {
      await initPromise;
      const prefs = await getPrefs();
      switch (msg?.cmd) {
        case "disableAllLocal": {
          reconnectAttempt = 0;
          const clearedContainers = {};
          for (const [k, v] of Object.entries(prefs.containerRoutes || {})) {
            clearedContainers[k] = { ...v, enabled: false };
          }
          const nextPrefs = await savePrefs({
            enabled: false,
            failClosed: false,
            containerRoutes: clearedContainers
          });
          updateKeepaliveAlarm(nextPrefs);
          disconnectPortSilently();
          refreshBadge();
          return { ok: true, prefs: nextPrefs };
        }

        case "getPopupState": {
          const containers = await listContainers();
          let hasAllUrlsPermission = true;
          try {
            if (browser.permissions?.contains) {
              hasAllUrlsPermission = await browser.permissions.contains({ origins: ["<all_urls>"] });
            }
          } catch {
            hasAllUrlsPermission = true;
          }
          let hostState = null;
          let error = "";
          let routeError = "";
          try {
            hostState = await sendNative("getState");
            if (hostState?.localProxy) {
              cachedLocalProxy = hostState.localProxy;
            }
            hostConnected = true;
            lastHostError = "";
            if (hasAnyEnabledRoute(prefs)) {
              try {
                await syncAllRoutesWithHost();
              } catch (syncErr) {
                routeError = syncErr?.message || String(syncErr);
              }
            }
          } catch (err) {
            error = err?.message || lastHostError || "Failed to connect to AppProxy Native Host.";
            hostConnected = false;
            lastHostError = error;
          }
          refreshBadge();
          scheduleIdleDisconnectIfUnused(prefs);
          return { ok: !error, error, routeError, hasAllUrlsPermission, hostConnected, prefs, hostState, containers };
        }

        case "updatePrefs": {
          const routeKey = msg.routeKey || "default";
          const partial = msg.partial || {};
          if (routeKey !== "default") {
            const existing = prefs.containerRoutes[routeKey] || {
              enabled: true,
              proxyId: prefs.proxyId,
              bypassCn: prefs.bypassCn,
              bypassLan: true
            };
            const merged = { ...existing, ...partial };
            const candidateContainerRoutes = { ...prefs.containerRoutes, [routeKey]: merged };

            if (!merged.enabled) {
              if (hostConnected) {
                await sendNative("setRoute", {
                  routeKey,
                  enabled: false,
                  proxyId: merged.proxyId || null,
                  bypassCn: Boolean(merged.bypassCn),
                  bypassLan: merged.bypassLan !== false
                }).catch(() => {});
              }
              failedContainers.delete(routeKey);
              const nextPrefs = await savePrefs({ containerRoutes: candidateContainerRoutes });
              updateKeepaliveAlarm(nextPrefs);
              if (!hasAnyEnabledRoute(nextPrefs)) {
                reconnectAttempt = 0;
                disconnectPortSilently();
              }
              refreshBadge();
              return { ok: true, prefs: nextPrefs };
            }

            // Validate/sync with Native Host before persisting enabled container route.
            const routeRes = await sendNative("setRoute", {
              routeKey,
              enabled: true,
              proxyId: merged.proxyId || null,
              bypassCn: Boolean(merged.bypassCn),
              bypassLan: merged.bypassLan !== false
            });
            if (routeRes?.localProxy) {
              cachedLocalProxy = routeRes.localProxy;
            }
            if (routeRes?.localProxy?.username) {
              containerUsernames[routeKey] = routeRes.localProxy.username;
              failedContainers.delete(routeKey);
            } else {
              failedContainers.add(routeKey);
            }
            const nextPrefs = await savePrefs({ containerRoutes: candidateContainerRoutes });
            updateKeepaliveAlarm(nextPrefs);
            refreshBadge();
            return { ok: true, prefs: nextPrefs, routeRes };
          }

          const candidatePrefs = { ...prefs, ...partial };
          const routeChanged =
            "enabled" in partial ||
            "proxyId" in partial ||
            "bypassCn" in partial ||
            "bypassLan" in partial;

          if (routeChanged) {
            if (!candidatePrefs.enabled) {
              if (hostConnected) {
                await sendNative("setRoute", {
                  routeKey: "default",
                  enabled: false,
                  proxyId: candidatePrefs.proxyId || null,
                  bypassCn: Boolean(candidatePrefs.bypassCn),
                  bypassLan: Boolean(candidatePrefs.bypassLan)
                }).catch(() => {});
              }
              const nextPrefs = await savePrefs(partial);
              if (typeof partial.webrtcProtect === "boolean") {
                await applyWebRtcPolicy(nextPrefs.webrtcProtect);
              }
              updateKeepaliveAlarm(nextPrefs);
              if (!hasAnyEnabledRoute(nextPrefs)) {
                reconnectAttempt = 0;
                disconnectPortSilently();
              }
              refreshBadge();
              return { ok: true, prefs: nextPrefs };
            }

            // Validate/sync with Native Host before persisting enabled default route.
            const routeRes = await sendNative("setRoute", {
              routeKey: "default",
              enabled: true,
              proxyId: candidatePrefs.proxyId || null,
              bypassCn: Boolean(candidatePrefs.bypassCn),
              bypassLan: Boolean(candidatePrefs.bypassLan)
            });
            if (routeRes?.localProxy) cachedLocalProxy = routeRes.localProxy;
            const nextPrefs = await savePrefs(partial);
            if (typeof partial.webrtcProtect === "boolean") {
              await applyWebRtcPolicy(nextPrefs.webrtcProtect);
            }
            updateKeepaliveAlarm(nextPrefs);
            refreshBadge();
            return { ok: true, prefs: nextPrefs, routeRes };
          }

          const nextPrefs = await savePrefs(partial);
          if (typeof partial.webrtcProtect === "boolean") {
            await applyWebRtcPolicy(nextPrefs.webrtcProtect);
          }
          scheduleIdleDisconnectIfUnused(nextPrefs);
          return { ok: true, prefs: nextPrefs };
        }

        case "clearContainerRoute": {
          const routeKey = msg.routeKey;
          if (!routeKey || routeKey === "default") {
            return { ok: false, error: "Invalid container route key." };
          }
          const containerRoutes = { ...prefs.containerRoutes };
          delete containerRoutes[routeKey];
          delete containerUsernames[routeKey];
          failedContainers.delete(routeKey);
          const nextPrefs = await savePrefs({ containerRoutes });
          if (hostConnected) {
            await sendNative("clearContainerRoute", { routeKey }).catch(() => {});
          }
          updateKeepaliveAlarm(nextPrefs);
          if (!hasAnyEnabledRoute(nextPrefs)) {
            reconnectAttempt = 0;
            disconnectPortSilently();
          }
          refreshBadge();
          return { ok: true, prefs: nextPrefs };
        }

        case "reloadConfig": {
          const hostState = await sendNative("reloadConfig");
          await syncAllRoutesWithHost();
          scheduleIdleDisconnectIfUnused(cachedPrefs);
          return { ok: true, hostState, prefs: cachedPrefs };
        }

        case "testProxy": {
          const data = await sendNative("testProxy", { proxyId: msg.proxyId });
          scheduleIdleDisconnectIfUnused(prefs);
          return { ok: true, data };
        }

        case "detectExitIp": {
          const data = await sendNative("detectExitIp", { proxyId: msg.proxyId });
          scheduleIdleDisconnectIfUnused(prefs);
          return { ok: true, data };
        }

        case "updateCnRules": {
          const data = await sendNative("updateCnRules", { downloadProxyId: msg.downloadProxyId || null }, 120000);
          scheduleIdleDisconnectIfUnused(prefs);
          return { ok: true, data };
        }

        case "refreshSubscriptions": {
          const data = await sendNative("refreshSubscriptions", { subscriptionId: msg.subscriptionId || null }, 120000);
          if (data?.state) {
            const validIds = new Set((data.state.proxies || []).map((p) => p.id));
            let changed = false;
            let nextDefault = { enabled: prefs.enabled, proxyId: prefs.proxyId };
            if (nextDefault.proxyId && !validIds.has(nextDefault.proxyId)) {
              nextDefault = { enabled: false, proxyId: null };
              changed = true;
            }
            const nextContainers = { ...(prefs.containerRoutes || {}) };
            for (const [k, r] of Object.entries(nextContainers)) {
              if (r && r.proxyId && !validIds.has(r.proxyId)) {
                nextContainers[k] = { ...r, enabled: false, proxyId: null };
                changed = true;
              }
            }
            if (changed) {
              await savePrefs({ ...nextDefault, containerRoutes: nextContainers });
            }
            if (hasAnyEnabledRoute(cachedPrefs)) {
              updateKeepaliveAlarm(cachedPrefs);
              await syncAllRoutesWithHost();
            } else {
              reconnectAttempt = 0;
              updateKeepaliveAlarm(cachedPrefs);
              disconnectPortSilently();
            }
          }
          scheduleIdleDisconnectIfUnused(cachedPrefs);
          return { ok: true, data, prefs: cachedPrefs };
        }

        case "getStats": {
          const data = await sendNative("getStats");
          scheduleIdleDisconnectIfUnused(prefs);
          return { ok: true, data };
        }

        case "evaluateHost": {
          const data = await sendNative("evaluateHost", { host: msg.host, routeKey: msg.routeKey || "default" });
          scheduleIdleDisconnectIfUnused(prefs);
          return { ok: true, data };
        }

        case "setSiteRule": {
          const data = await sendNative("setSiteRule", {
            pattern: msg.pattern,
            ruleType: msg.ruleType || null,
            action: msg.action,
            targetProxyId: msg.targetProxyId || null,
            host: msg.host || msg.pattern,
            routeKey: msg.routeKey || "default"
          });
          scheduleIdleDisconnectIfUnused(prefs);
          return { ok: true, data };
        }

        case "removeSiteRule": {
          const data = await sendNative("removeSiteRule", {
            ruleId: msg.ruleId || null,
            pattern: msg.pattern || null,
            ruleType: msg.ruleType || null,
            host: msg.host || msg.pattern || "",
            routeKey: msg.routeKey || "default"
          });
          scheduleIdleDisconnectIfUnused(prefs);
          return { ok: true, data };
        }

        default:
          return { ok: false, error: `Unknown command: ${msg?.cmd}` };
      }
    } catch (err) {
      return { ok: false, error: err?.message || String(err) };
    }
  })();
});

if (browser.alarms?.onAlarm) {
  browser.alarms.onAlarm.addListener(async (alarm) => {
    if (alarm.name !== KEEPALIVE_ALARM) return;
    await initPromise;
    const prefs = await getPrefs();
    if (!hasAnyEnabledRoute(prefs)) {
      reconnectAttempt = 0;
      clearReconnectTimer();
      updateKeepaliveAlarm(prefs);
      return;
    }
    if (!hostConnected || !cachedLocalProxy || !cachedLocalProxy.port) {
      try {
        await syncAllRoutesWithHost();
        refreshBadge();
      } catch {
        scheduleAutoReconnect();
        updateBadge("error");
      }
    }
  });
}

async function initialize() {
  try {
    const prefs = await getPrefs();
    await applyWebRtcPolicy(prefs.webrtcProtect);
    if (hasAnyEnabledRoute(prefs)) {
      updateKeepaliveAlarm(prefs);
      try {
        await syncAllRoutesWithHost();
      } catch {
        scheduleAutoReconnect();
        updateBadge("error");
      }
    }
  } finally {
    initialized = true;
  }
}

const initPromise = initialize();
