(() => {
  "use strict";

  const api = globalThis.browser || globalThis.chrome;
  if (!api) return;

  const EXEC_RE = /\.(exe|msi|bat|cmd|ps1|vbs|scr|com|pif|hta|jar)(\?|#|$)/i;
  const pausedDownloads = new Map();
  const tabContainers = new Map();
  const isolatingTabIds = new Set();
  const sandboxTabs = new Map();
  const sandboxSessions = new Map();

  async function isolateTab(tab) {
    if (!tab || tab.id === undefined || tab.incognito) return;
    if (tab.cookieStoreId && tab.cookieStoreId.startsWith("firefox-container-")) {
      if (!tabContainers.has(tab.id)) {
        tabContainers.set(tab.id, {
          cookieStoreId: tab.cookieStoreId,
          customContainer: true,
          origins: new Set(),
        });
      }
      return;
    }
    if (isolatingTabIds.has(tab.id)) return;
    if (!api.contextualIdentities || !api.contextualIdentities.create || !api.tabs) {
      tabContainers.set(tab.id, {
        cookieStoreId: tab.cookieStoreId || "firefox-default",
        customContainer: false,
        origins: new Set(),
      });
      return;
    }

    isolatingTabIds.add(tab.id);
    try {
      const name = `BB-${tab.id}-${Date.now().toString(36)}`;
      const identity = await api.contextualIdentities.create({
        name,
        color: "orange",
        icon: "circle",
      });
      const targetUrl =
        tab.url && tab.url !== "about:blank" && !tab.url.startsWith("about:sessionrestore")
          ? tab.url
          : "about:newtab";
      const created = await api.tabs.create({
        url: targetUrl,
        cookieStoreId: identity.cookieStoreId,
        windowId: tab.windowId,
        index: tab.index,
        active: tab.active,
      });
      tabContainers.set(created.id, {
        cookieStoreId: identity.cookieStoreId,
        customContainer: true,
        origins: new Set(),
      });
      await api.tabs.remove(tab.id).catch(() => {});
    } catch (_) {
      tabContainers.set(tab.id, {
        cookieStoreId: tab.cookieStoreId || "firefox-default",
        customContainer: false,
        origins: new Set(),
      });
    } finally {
      isolatingTabIds.delete(tab.id);
    }
  }

  async function destroySandboxSession(sessionId) {
    sandboxSessions.delete(sessionId);
    try {
      const cfg = await fetch("control_config.json").then((r) => r.json());
      await fetch(`${cfg.control_url}/sandbox/destroy`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${cfg.token}`,
          "Content-Type": "text/plain",
        },
        body: JSON.stringify({ session_id: sessionId }),
      });
    } catch (_) {
      // Control server offline
    }
  }

  async function openInCloudSandbox(rawUrl) {
    const targetUrl = rawUrl && /^https?:\/\//i.test(rawUrl) ? rawUrl : "https://example.com";
    const cfg = await fetch("control_config.json").then((r) => r.json());
    const res = await fetch(`${cfg.control_url}/sandbox/create`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${cfg.token}`,
        "Content-Type": "text/plain",
      },
      body: JSON.stringify({ url: targetUrl }),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const session = await res.json();
    sandboxSessions.set(session.session_id, session);
    if (api.tabs) {
      const viewerUrl = `sandbox.html?session=${encodeURIComponent(session.session_id)}`;
      const tab = await api.tabs.create({ url: viewerUrl });
      if (tab && tab.id !== undefined) {
        sandboxTabs.set(tab.id, session.session_id);
      }
    }
    return session;
  }

  async function purgeTabPartition(tabId) {
    const sandboxId = sandboxTabs.get(tabId);
    if (sandboxId) {
      sandboxTabs.delete(tabId);
      await destroySandboxSession(sandboxId);
    }
    const entry = tabContainers.get(tabId);
    tabContainers.delete(tabId);
    if (!entry) return;

    if (api.cookies && api.cookies.getAll && api.cookies.remove) {
      try {
        const cookies = await api.cookies.getAll({ storeId: entry.cookieStoreId });
        for (const c of cookies) {
          const proto = c.secure ? "https" : "http";
          const host = c.domain.startsWith(".") ? c.domain.slice(1) : c.domain;
          await api.cookies
            .remove({
              url: `${proto}://${host}${c.path}`,
              name: c.name,
              storeId: entry.cookieStoreId,
            })
            .catch(() => {});
        }
      } catch (_) {}
    }

    if (api.browsingData && api.browsingData.remove) {
      if (entry.customContainer) {
        await api.browsingData
          .remove(
            { cookieStoreId: entry.cookieStoreId },
            {
              cookies: true,
              localStorage: true,
              indexedDB: true,
              serviceWorkers: true,
              cache: true,
            }
          )
          .catch(() => {});
      } else if (entry.origins.size > 0) {
        await api.browsingData
          .remove(
            { origins: Array.from(entry.origins) },
            {
              cookies: true,
              localStorage: true,
              indexedDB: true,
              serviceWorkers: true,
              cache: true,
            }
          )
          .catch(() => {});
      }
    }

    if (entry.customContainer && api.contextualIdentities && api.contextualIdentities.remove) {
      await api.contextualIdentities.remove(entry.cookieStoreId).catch(() => {});
    }
  }

  async function callShredControl() {
    const cfg = await fetch("control_config.json").then((r) => r.json());
    await fetch(`${cfg.control_url}/shred`, {
      method: "POST",
      headers: { Authorization: `Bearer ${cfg.token}` },
    });
  }

  async function shredBrowserState() {
    pausedDownloads.clear();
    sandboxTabs.clear();
    sandboxSessions.clear();
    if (api.downloads && api.downloads.erase) {
      await api.downloads.erase({}).catch(() => {});
    }
    if (api.browsingData && api.browsingData.remove) {
      await api.browsingData
        .remove(
          {},
          {
            cookies: true,
            localStorage: true,
            indexedDB: true,
            serviceWorkers: true,
            cache: true,
            history: true,
            formData: true,
            downloads: true,
          }
        )
        .catch(() => {});
    }
    if (api.tabs) {
      const tabs = await api.tabs.query({});
      let fresh;
      if (api.contextualIdentities && api.contextualIdentities.create) {
        try {
          const id = await api.contextualIdentities.create({
            name: `BB-shred-${Date.now().toString(36)}`,
            color: "orange",
            icon: "circle",
          });
          fresh = await api.tabs.create({
            url: "about:newtab",
            cookieStoreId: id.cookieStoreId,
          });
          tabContainers.set(fresh.id, {
            cookieStoreId: id.cookieStoreId,
            customContainer: true,
            origins: new Set(),
          });
        } catch (_) {
          fresh = await api.tabs.create({ url: "about:newtab" });
        }
      } else {
        fresh = await api.tabs.create({ url: "about:newtab" });
      }
      const toClose = tabs.filter((t) => t.id !== fresh.id).map((t) => t.id);
      if (toClose.length) {
        await api.tabs.remove(toClose).catch(() => {});
      }
    }
  }

  async function updateBadge() {
    const action = api.action || api.browserAction;
    if (!action) return;
    if (pausedDownloads.size > 0) {
      action.setBadgeText({ text: "!" });
      action.setBadgeBackgroundColor({ color: "#EF4444" });
      return;
    }
    try {
      const cfg = await fetch("control_config.json").then((r) => r.json());
      const res = await fetch(`${cfg.control_url}/stats`, {
        headers: { Authorization: `Bearer ${cfg.token}` },
      });
      if (!res.ok) return;
      const s = await res.json();
      const count = s.total_blocked > 0 ? String(s.total_blocked) : "";
      action.setBadgeText({ text: count });
      action.setBadgeBackgroundColor({
        color: s.kill_switch_engaged ? "#EF4444" : "#F59E0B",
      });
    } catch (_) {
      // Control server offline during shutdown
    }
  }

  if (api.tabs) {
    api.tabs.onCreated.addListener((tab) => {
      isolateTab(tab);
    });
    api.tabs.onUpdated.addListener((tabId, changeInfo) => {
      if (changeInfo.url) {
        try {
          const u = new URL(changeInfo.url);
          if (u.protocol === "http:" || u.protocol === "https:") {
            const entry = tabContainers.get(tabId);
            if (entry) entry.origins.add(u.origin);
          }
        } catch (_) {}
      }
    });
    api.tabs.onRemoved.addListener((tabId) => {
      purgeTabPartition(tabId);
    });
    api.tabs.query({}).then((tabs) => {
      for (const tab of tabs) isolateTab(tab);
    }).catch(() => {});
  }

  if (api.downloads && api.downloads.onCreated) {
    api.downloads.onCreated.addListener(async (item) => {
      const target = item.filename || item.url || "";
      if (EXEC_RE.test(target)) {
        try {
          await api.downloads.pause(item.id);
          const name = target.split(/[\\/]/).pop() || target;
          pausedDownloads.set(item.id, { id: item.id, name });
          updateBadge();
        } catch (_) {
          // Download may already have finished/canceled
        }
      }
    });
  }

  if (api.commands && api.commands.onCommand) {
    api.commands.onCommand.addListener(async (cmd) => {
      if (cmd === "shred-session") {
        await callShredControl().catch(() => {});
        await shredBrowserState();
      }
    });
  }

  if (api.runtime && api.runtime.onMessage) {
    api.runtime.onMessage.addListener(async (msg) => {
      if (!msg) return;
      if (msg.type === "shred_tabs") {
        await shredBrowserState();
        return { ok: true };
      }
      if (msg.type === "get_download_warnings") {
        return Array.from(pausedDownloads.values());
      }
      if (msg.type === "allow_download" && api.downloads) {
        pausedDownloads.delete(msg.id);
        await api.downloads.resume(msg.id).catch(() => {});
        updateBadge();
        return { ok: true };
      }
      if (msg.type === "cancel_download" && api.downloads) {
        pausedDownloads.delete(msg.id);
        await api.downloads.cancel(msg.id).catch(() => {});
        await api.downloads.erase({ id: msg.id }).catch(() => {});
        updateBadge();
        return { ok: true };
      }
      if (msg.type === "open_in_sandbox") {
        const session = await openInCloudSandbox(msg.url);
        return { ok: true, session };
      }
      if (msg.type === "get_sandbox_info") {
        return sandboxSessions.get(msg.sessionId) || null;
      }
      if (msg.type === "sandbox_destroyed") {
        sandboxSessions.delete(msg.sessionId);
        for (const [tId, sId] of sandboxTabs.entries()) {
          if (sId === msg.sessionId) sandboxTabs.delete(tId);
        }
        return { ok: true };
      }
    });
  }

  if (api.contextMenus) {
    try {
      api.contextMenus.removeAll(() => {
        api.contextMenus.create({
          id: "open-in-cloud-sandbox",
          title: "Open Link in Cloud Sandbox (Pro)",
          contexts: ["link"],
        });
      });
    } catch (_) {}
    if (api.contextMenus.onClicked) {
      api.contextMenus.onClicked.addListener((info) => {
        if (info && info.menuItemId === "open-in-cloud-sandbox" && info.linkUrl) {
          openInCloudSandbox(info.linkUrl).catch(() => {});
        }
      });
    }
  }

  updateBadge();
  setInterval(updateBadge, 2500);
})();
