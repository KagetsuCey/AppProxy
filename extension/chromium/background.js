const HOST_NAME = "com.appproxy.host";
const KEEPALIVE_ALARM = "appproxy-keepalive";
const REQUEST_TIMEOUT_MS = 35000;
const IDLE_DISCONNECT_MS = 15000;
const RECONNECT_DELAYS_MS = [2000, 5000, 10000, 20000];
const BYPASS_LIST = [
  "<local>",
  "localhost",
  "*.localhost",
  "127.0.0.0/8",
  "0.0.0.0/8",
  "[::1]",
  "[::]",
  "::1/128",
  "::/128",
  "::ffff:127.0.0.0/104"
];

const DEFAULT_PREFS = {
  enabled: false,
  proxyId: null,
  bypassCn: false,
  bypassLan: true,
  webrtcProtect: true,
  failClosed: false,
  lang: "auto"
};

let nativePort = null;
let hostConnected = false;
let lastHostError = "";
const intentionalPorts = new WeakSet();
let idleDisconnectTimer = null;
let reconnectTimer = null;
let reconnectAttempt = 0;
let nextReqId = 1;
const pending = new Map();
const authRetries = new Map();

let cachedLocalProxy = null;
let cachedEnabled = false;
let initPromise = null;
const memorySessionMap = new Map();
const sessionStore = chrome.storage.session || {
  get: async (key) => (memorySessionMap.has(key) ? { [key]: memorySessionMap.get(key) } : {}),
  set: async (obj) => {
    for (const [k, v] of Object.entries(obj)) memorySessionMap.set(k, v);
  },
  remove: async (key) => {
    memorySessionMap.delete(key);
  }
};

async function getPrefs() {
  const data = await chrome.storage.local.get("prefs");
  return { ...DEFAULT_PREFS, ...(data.prefs || {}) };
}

async function savePrefs(partial) {
  const current = await getPrefs();
  const next = { ...current, ...partial };
  await chrome.storage.local.set({ prefs: next });
  return next;
}

async function getSessionState() {
  if (cachedLocalProxy && cachedEnabled) {
    return { enabled: cachedEnabled, localProxy: cachedLocalProxy };
  }
  const data = await sessionStore.get("proxySession");
  if (data.proxySession) {
    cachedEnabled = Boolean(data.proxySession.enabled);
    cachedLocalProxy = data.proxySession.localProxy || null;
  }
  return { enabled: cachedEnabled, localProxy: cachedLocalProxy };
}

async function setSessionState(enabled, info) {
  cachedEnabled = Boolean(enabled && info && info.port);
  cachedLocalProxy = info || null;
  if (cachedLocalProxy) {
    await sessionStore.set({ proxySession: { enabled: cachedEnabled, localProxy: cachedLocalProxy } });
  } else {
    await sessionStore.remove("proxySession");
  }
}

function clearIdleDisconnectTimer() {
  if (idleDisconnectTimer !== null) {
    clearTimeout(idleDisconnectTimer);
    idleDisconnectTimer = null;
  }
}

function scheduleIdleDisconnectIfUnused(prefsOverride) {
  clearIdleDisconnectTimer();
  if (prefsOverride?.enabled || !nativePort) return;
  idleDisconnectTimer = setTimeout(async () => {
    idleDisconnectTimer = null;
    try {
      const latest = await getPrefs();
      if (!latest.enabled && nativePort && pending.size === 0) {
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

function scheduleAutoReconnect() {
  if (reconnectTimer !== null || reconnectAttempt >= RECONNECT_DELAYS_MS.length) return;
  const delay = RECONNECT_DELAYS_MS[reconnectAttempt++];
  reconnectTimer = setTimeout(async () => {
    reconnectTimer = null;
    try {
      const latest = await getPrefs();
      if (!latest.enabled) {
        reconnectAttempt = 0;
        chrome.alarms.clear(KEEPALIVE_ALARM);
        return;
      }
      if (hostConnected && cachedLocalProxy && cachedLocalProxy.port) {
        reconnectAttempt = 0;
        return;
      }
      await syncRouteWithHost(latest);
    } catch {
      try {
        const latest = await getPrefs();
        if (latest.enabled) {
          scheduleAutoReconnect();
        }
      } catch {
        // ignore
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
  rejectAllPending("Native messaging host disconnected.");
  try {
    port.disconnect();
  } catch {
    // ignore
  }
}

function updateBadge(state) {
  if (state === "error") {
    chrome.action.setBadgeText({ text: "!" });
    chrome.action.setBadgeBackgroundColor({ color: "#D13438" });
  } else if (state === "on") {
    chrome.action.setBadgeText({ text: "ON" });
    chrome.action.setBadgeBackgroundColor({ color: "#107C10" });
  } else {
    chrome.action.setBadgeText({ text: "" });
  }
}

async function applyWebRtcPolicy(enabled) {
  try {
    if (enabled) {
      await chrome.privacy.network.webRTCIPHandlingPolicy.set({
        value: "disable_non_proxied_udp"
      });
    } else {
      await chrome.privacy.network.webRTCIPHandlingPolicy.clear({});
    }
  } catch (err) {
    console.warn("Failed to update WebRTC policy:", err);
  }
}

async function applyBrowserProxy(enabled, localProxy, keepAlarmOnDisconnect = false) {
  cachedEnabled = Boolean(enabled && localProxy && localProxy.port);
  if (!cachedEnabled) {
    await chrome.proxy.settings.clear({ scope: "regular" });
    if (!keepAlarmOnDisconnect) {
      chrome.alarms.clear(KEEPALIVE_ALARM);
    } else {
      chrome.alarms.create(KEEPALIVE_ALARM, { periodInMinutes: 0.5 });
    }
    updateBadge(lastHostError ? "error" : "off");
    return;
  }

  await chrome.proxy.settings.set({
    value: {
      mode: "fixed_servers",
      rules: {
        singleProxy: {
          scheme: "http",
          host: localProxy.host || "127.0.0.1",
          port: Number(localProxy.port)
        },
        bypassList: BYPASS_LIST
      }
    },
    scope: "regular"
  });
  chrome.alarms.create(KEEPALIVE_ALARM, { periodInMinutes: 0.5 });
  updateBadge("on");
}

async function applyFailClosedBlackhole() {
  cachedEnabled = false;
  await chrome.proxy.settings.set({
    value: {
      mode: "fixed_servers",
      rules: {
        singleProxy: {
          scheme: "http",
          host: "127.0.0.1",
          port: 9
        },
        bypassList: BYPASS_LIST
      }
    },
    scope: "regular"
  });
  chrome.alarms.create(KEEPALIVE_ALARM, { periodInMinutes: 0.5 });
  updateBadge("error");
}

function rejectAllPending(reason) {
  for (const [id, entry] of pending.entries()) {
    clearTimeout(entry.timer);
    entry.reject(new Error(reason));
    pending.delete(id);
  }
}

function ensurePort() {
  if (nativePort) return nativePort;

  const port = chrome.runtime.connectNative(HOST_NAME);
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

  port.onDisconnect.addListener(async () => {
    const wasIntentional = intentionalPorts.has(port);
    if (nativePort !== port) {
      return;
    }
    const errText = chrome.runtime.lastError?.message || "Native messaging host disconnected.";
    nativePort = null;
    hostConnected = false;
    rejectAllPending(errText);
    if (wasIntentional) {
      lastHostError = "";
      return;
    }

    lastHostError = errText;
    await setSessionState(false, null);

    try {
      const prefs = await getPrefs();
      if (prefs.enabled) {
        if (prefs.failClosed) {
          await applyFailClosedBlackhole();
        } else {
          await applyBrowserProxy(false, null, true);
        }
        scheduleAutoReconnect();
      } else {
        await applyBrowserProxy(false, null);
      }
    } catch {
      // ignore
    }
    updateBadge("error");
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

async function syncRouteWithHost(prefsOverride) {
  const prefs = prefsOverride || (await getPrefs());
  await applyWebRtcPolicy(prefs.webrtcProtect);

  const res = await sendNative("setRoute", {
    routeKey: "default",
    enabled: Boolean(prefs.enabled),
    proxyId: prefs.proxyId || null,
    bypassCn: Boolean(prefs.bypassCn),
    bypassLan: Boolean(prefs.bypassLan)
  });

  if (prefs.enabled && res && res.localProxy) {
    clearReconnectTimer();
    reconnectAttempt = 0;
    await setSessionState(true, res.localProxy);
    await applyBrowserProxy(true, res.localProxy);
  } else {
    clearReconnectTimer();
    reconnectAttempt = 0;
    await setSessionState(false, null);
    await applyBrowserProxy(false, null);
    disconnectPortSilently();
  }
  return res;
}

// Always invoke callback() on every path so non-proxy HTTP 401 requests never hang!
chrome.webRequest.onAuthRequired.addListener(
  (details, callback) => {
    if (!details || !details.isProxy) {
      callback({});
      return;
    }

    const reqKey = String(details.requestId || "");
    const now = Date.now();
    const prev = authRetries.get(reqKey);
    const count = (prev ? prev.count : 0) + 1;
    if (count > 2) {
      authRetries.delete(reqKey);
      callback({ cancel: true });
      return;
    }
    authRetries.set(reqKey, { count, ts: now });
    if (authRetries.size > 64) {
      for (const [k, entry] of authRetries.entries()) {
        if (!entry || now - entry.ts > 60000) {
          authRetries.delete(k);
        }
      }
    }

    const respond = (session) => {
      const enabled = Boolean(session?.enabled);
      const localProxy = session?.localProxy || null;
      const challengerHost = details.challenger?.host || "";
      const challengerPort = Number(details.challenger?.port || 0);
      if (
        enabled &&
        localProxy &&
        localProxy.username &&
        localProxy.password &&
        (challengerHost === "127.0.0.1" || challengerHost === (localProxy.host || "127.0.0.1")) &&
        challengerPort === Number(localProxy.port)
      ) {
        callback({
          authCredentials: {
            username: localProxy.username,
            password: localProxy.password
          }
        });
      } else {
        callback({});
      }
    };

    if (cachedEnabled && cachedLocalProxy) {
      respond({ enabled: cachedEnabled, localProxy: cachedLocalProxy });
    } else {
      getSessionState()
        .then(respond)
        .catch(() => callback({}));
    }
  },
  { urls: ["<all_urls>"] },
  ["asyncBlocking"]
);

chrome.webRequest.onCompleted.addListener(
  (details) => {
    if (details?.requestId) authRetries.delete(String(details.requestId));
  },
  { urls: ["<all_urls>"] }
);

chrome.webRequest.onErrorOccurred.addListener(
  (details) => {
    if (details?.requestId) authRetries.delete(String(details.requestId));
  },
  { urls: ["<all_urls>"] }
);

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name !== KEEPALIVE_ALARM) return;
  if (initPromise) {
    try { await initPromise; } catch { }
  }
  const prefs = await getPrefs();
  if (!prefs.enabled) {
    chrome.alarms.clear(KEEPALIVE_ALARM);
    return;
  }
  try {
    if (!hostConnected || !cachedLocalProxy || !cachedLocalProxy.port) {
      await syncRouteWithHost(prefs);
      return;
    }
    const pingRes = await sendNative("ping");
    if (pingRes?.localProxy?.port && Number(pingRes.localProxy.port) !== Number(cachedLocalProxy.port)) {
      await syncRouteWithHost(prefs);
    }
  } catch {
    try {
      if (prefs.failClosed) {
        await applyFailClosedBlackhole();
      } else {
        await applyBrowserProxy(false, null, true);
      }
      scheduleAutoReconnect();
    } catch {
      // ignore
    }
    updateBadge("error");
  }
});

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  (async () => {
    if (initPromise) {
      try { await initPromise; } catch { }
    }
    const prefs = await getPrefs();
    switch (msg?.cmd) {
      case "disableAllLocal": {
        reconnectAttempt = 0;
        const nextPrefs = await savePrefs({ enabled: false, failClosed: false });
        await setSessionState(false, null);
        await applyBrowserProxy(false, null);
        disconnectPortSilently();
        updateBadge("off");
        return { ok: true, prefs: nextPrefs };
      }

      case "getPopupState": {
        let hostState = null;
        let error = "";
        let routeError = "";
        try {
          hostState = await sendNative("getState");
          hostConnected = true;
          lastHostError = "";
          if (prefs.enabled) {
            try {
              const routeRes = await syncRouteWithHost(prefs);
              if (routeRes?.localProxy) {
                hostState.localProxy = routeRes.localProxy;
              }
            } catch (syncErr) {
              routeError = syncErr?.message || String(syncErr);
              await setSessionState(false, null);
              if (prefs.failClosed) {
                await applyFailClosedBlackhole();
              } else {
                await applyBrowserProxy(false, null, true);
              }
              scheduleAutoReconnect();
              updateBadge("error");
            }
          } else {
            await applyBrowserProxy(false, null);
          }
        } catch (err) {
          error = err?.message || lastHostError || "Failed to connect to AppProxy Native Host.";
          hostConnected = false;
          lastHostError = error;
          updateBadge("error");
        }
        scheduleIdleDisconnectIfUnused(prefs);
        return { ok: !error, error, routeError, hostConnected, prefs, hostState };
      }

      case "updatePrefs": {
        const partial = msg.partial || {};
        const candidatePrefs = { ...prefs, ...partial };
        const routeChanged =
          "enabled" in partial ||
          "proxyId" in partial ||
          "bypassCn" in partial ||
          "bypassLan" in partial;

        if (routeChanged) {
          if (!candidatePrefs.enabled) {
            reconnectAttempt = 0;
            if (hostConnected) {
              await sendNative("setRoute", {
                routeKey: "default",
                enabled: false,
                proxyId: candidatePrefs.proxyId || null,
                bypassCn: Boolean(candidatePrefs.bypassCn),
                bypassLan: Boolean(candidatePrefs.bypassLan)
              }).catch(() => {});
            }
            await setSessionState(false, null);
            await applyBrowserProxy(false, null);
            disconnectPortSilently();
            const nextPrefs = await savePrefs(partial);
            if (typeof partial.webrtcProtect === "boolean") {
              await applyWebRtcPolicy(nextPrefs.webrtcProtect);
            }
            return { ok: true, prefs: nextPrefs };
          }

          // Validate/sync with Native Host before persisting enabled state to storage.
          const routeRes = await syncRouteWithHost(candidatePrefs);
          const nextPrefs = await savePrefs(partial);
          if (typeof partial.webrtcProtect === "boolean") {
            await applyWebRtcPolicy(nextPrefs.webrtcProtect);
          }
          return { ok: true, prefs: nextPrefs, routeRes };
        }

        const nextPrefs = await savePrefs(partial);
        if (typeof partial.webrtcProtect === "boolean") {
          await applyWebRtcPolicy(nextPrefs.webrtcProtect);
        }
        if ("failClosed" in partial && nextPrefs.enabled && !hostConnected) {
          if (nextPrefs.failClosed) {
            await applyFailClosedBlackhole();
          } else {
            await applyBrowserProxy(false, null, true);
          }
        }
        scheduleIdleDisconnectIfUnused(nextPrefs);
        return { ok: true, prefs: nextPrefs };
      }

      case "reloadConfig": {
        const hostState = await sendNative("reloadConfig");
        await syncRouteWithHost(prefs);
        scheduleIdleDisconnectIfUnused(prefs);
        return { ok: true, hostState, prefs };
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
        let nextPrefs = prefs;
        if (prefs.enabled && data?.state?.activeRoute) {
          const activeExists = !prefs.proxyId || (data.state.proxies || []).some((p) => p.id === prefs.proxyId);
          if (!activeExists) {
            nextPrefs = await savePrefs({ proxyId: null, enabled: false });
            await syncRouteWithHost(nextPrefs);
          }
        }
        scheduleIdleDisconnectIfUnused(nextPrefs);
        return { ok: true, data, prefs: nextPrefs };
      }

      case "getStats": {
        const data = await sendNative("getStats");
        scheduleIdleDisconnectIfUnused(prefs);
        return { ok: true, data };
      }

      case "evaluateHost": {
        const data = await sendNative("evaluateHost", { host: msg.host, routeKey: "default" });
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
          routeKey: "default"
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
          routeKey: "default"
        });
        scheduleIdleDisconnectIfUnused(prefs);
        return { ok: true, data };
      }

      default:
        return { ok: false, error: `Unknown command: ${msg?.cmd}` };
    }
  })()
    .then(sendResponse)
    .catch((err) => sendResponse({ ok: false, error: err?.message || String(err) }));
  return true;
});

function initialize() {
  if (initPromise) return initPromise;
  initPromise = (async () => {
    chrome.storage.local.remove("proxySession").catch(() => {});
    const prefs = await getPrefs();
    await applyWebRtcPolicy(prefs.webrtcProtect);
    if (prefs.enabled) {
      try {
        await syncRouteWithHost(prefs);
      } catch {
        await setSessionState(false, null);
        if (prefs.failClosed) {
          await applyFailClosedBlackhole();
        } else {
          await applyBrowserProxy(false, null, true);
        }
        scheduleAutoReconnect();
        updateBadge("error");
      }
    } else {
      await setSessionState(false, null);
      await applyBrowserProxy(false, null);
      updateBadge("off");
    }
  })().finally(() => {
    initPromise = null;
  });
  return initPromise;
}

chrome.runtime.onInstalled.addListener(() => {
  void initialize();
});

chrome.runtime.onStartup.addListener(() => {
  void initialize();
});

// Rehydrate auth/enabled state whenever Chrome wakes the MV3 Service Worker.
void initialize();
