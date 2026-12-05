(() => {
  "use strict";

  const api = globalThis.browser || globalThis.chrome;
  if (!api) return;

  async function updateBadge() {
    try {
      const cfg = await fetch("control_config.json").then((r) => r.json());
      const res = await fetch(`${cfg.control_url}/stats`, {
        headers: { Authorization: `Bearer ${cfg.token}` },
      });
      if (!res.ok) return;
      const s = await res.json();
      const count = s.total_blocked > 0 ? String(s.total_blocked) : "";
      const action = api.action || api.browserAction;
      if (action) {
        action.setBadgeText({ text: count });
        action.setBadgeBackgroundColor({
          color: s.kill_switch_engaged ? "#EF4444" : "#F59E0B",
        });
      }
    } catch (_) {
      // Control server offline during shutdown
    }
  }

  if (api.runtime && api.runtime.onMessage) {
    api.runtime.onMessage.addListener(async (msg) => {
      if (msg && msg.type === "shred_tabs" && api.tabs) {
        const tabs = await api.tabs.query({});
        const fresh = await api.tabs.create({ url: "about:privatebrowsing" });
        const toClose = tabs.filter((t) => t.id !== fresh.id).map((t) => t.id);
        if (toClose.length) {
          await api.tabs.remove(toClose);
        }
      }
    });
  }

  updateBadge();
  setInterval(updateBadge, 2500);
})();
