(() => {
  "use strict";

  const api = globalThis.browser || globalThis.chrome;
  if (!api) return;

  const EXEC_RE = /\.(exe|msi|bat|cmd|ps1|vbs|scr|com|pif|hta|jar)(\?|#|$)/i;
  const pausedDownloads = new Map();

  async function callShredControl() {
    const cfg = await fetch("control_config.json").then((r) => r.json());
    await fetch(`${cfg.control_url}/shred`, {
      method: "POST",
      headers: { Authorization: `Bearer ${cfg.token}` },
    });
  }

  async function shredBrowserState() {
    pausedDownloads.clear();
    if (api.downloads && api.downloads.erase) {
      await api.downloads.erase({});
    }
    if (api.tabs) {
      const tabs = await api.tabs.query({});
      const fresh = await api.tabs.create({ url: "about:privatebrowsing" });
      const toClose = tabs.filter((t) => t.id !== fresh.id).map((t) => t.id);
      if (toClose.length) {
        await api.tabs.remove(toClose);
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
    });
  }

  updateBadge();
  setInterval(updateBadge, 2500);
})();
