(() => {
  "use strict";

  const api = globalThis.browser || globalThis.chrome;
  let cfgPromise = null;
  let currentWarnId = null;

  async function getConfig() {
    if (!cfgPromise) {
      cfgPromise = fetch("control_config.json").then((r) => r.json());
    }
    return cfgPromise;
  }

  async function callControl(method, path, body) {
    const cfg = await getConfig();
    const res = await fetch(`${cfg.control_url}${path}`, {
      method,
      headers: {
        Authorization: `Bearer ${cfg.token}`,
        "Content-Type": "text/plain",
      },
      body,
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res.json();
  }

  function fmtBytes(n) {
    if (n < 1024) return `${n} B`;
    if (n < 1048576) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / 1048576).toFixed(2)} MB`;
  }

  function setMsg(text) {
    document.getElementById("msg").textContent = text;
  }

  function renderStats(s) {
    document.getElementById("total-blocked").textContent = String(s.total_blocked);
    document.getElementById("epoch").textContent = `epoch #${s.circuit_epoch}`;
    document.getElementById("active-conns").textContent = String(s.active_connections);
    document.getElementById("bytes-in").textContent = fmtBytes(s.bytes_in);
    document.getElementById("bytes-out").textContent = fmtBytes(s.bytes_out);
    document.getElementById("cat-breakdown").textContent =
      `Ads ${s.blocked_ads} · Trackers ${s.blocked_trackers} · Malware ${s.blocked_malware}`;

    const pill = document.getElementById("status-pill");
    if (s.kill_switch_engaged) {
      pill.textContent = "Kill Switch";
      pill.className = "pill alert";
    } else {
      pill.textContent = "Protected";
      pill.className = "pill safe";
    }

    const tog = document.getElementById("toggle-blocker");
    tog.textContent = s.blocker_enabled ? "ON" : "OFF";
    tog.className = `toggle ${s.blocker_enabled ? "on" : "off"}`;

    for (const btn of document.querySelectorAll(".mode-btn")) {
      btn.classList.toggle("active", btn.dataset.mode === s.routing_mode);
    }

    const list = document.getElementById("recent-list");
    list.textContent = "";
    const items = Array.isArray(s.recent_blocked) ? s.recent_blocked : [];
    if (items.length === 0) {
      const li = document.createElement("li");
      li.className = "empty";
      li.textContent = "No blocked hosts yet";
      list.appendChild(li);
    } else {
      for (const item of items.slice(0, 12)) {
        const li = document.createElement("li");
        const hostSpan = document.createElement("span");
        hostSpan.textContent = item.host;
        const catSpan = document.createElement("span");
        catSpan.className = "cat";
        catSpan.textContent = item.category;
        li.append(hostSpan, catSpan);
        list.appendChild(li);
      }
    }
  }

  async function refreshDownloads() {
    if (!api || !api.runtime || !api.runtime.sendMessage) return;
    try {
      const list = await api.runtime.sendMessage({ type: "get_download_warnings" });
      const box = document.getElementById("dl-warning");
      if (Array.isArray(list) && list.length > 0) {
        currentWarnId = list[0].id;
        document.getElementById("dl-filename").textContent =
          `Executable blocked for review: ${list[0].name}`;
        box.classList.remove("hidden");
      } else {
        currentWarnId = null;
        box.classList.add("hidden");
      }
    } catch (_) {
      // Ignore if background worker not ready
    }
  }

  async function refresh() {
    try {
      const stats = await callControl("GET", "/stats");
      renderStats(stats);
    } catch (_) {
      setMsg("Control API unavailable");
    }
    await refreshDownloads();
  }

  async function triggerShred() {
    try {
      await callControl("POST", "/shred", "");
      if (api && api.runtime && api.runtime.sendMessage) {
        api.runtime.sendMessage({ type: "shred_tabs" }).catch(() => {});
      }
      setMsg("Session shredded");
      await refresh();
    } catch (_) {
      setMsg("Shred failed");
    }
  }

  document.getElementById("modes").addEventListener("click", async (e) => {
    const mode = e.target && e.target.dataset && e.target.dataset.mode;
    if (!mode) return;
    if (mode === "multi_hop_pro") {
      setMsg("Configure Pro relay in settings to enable Multi-Hop");
      return;
    }
    try {
      await callControl("POST", "/mode", mode === "stealth_onion" ? "stealth" : "fast");
      setMsg(`Switched to ${mode}`);
      await refresh();
    } catch (_) {
      setMsg("Mode switch failed");
    }
  });

  document.getElementById("toggle-blocker").addEventListener("click", async () => {
    try {
      await callControl("POST", "/blocker/toggle", "");
      await refresh();
    } catch (_) {
      setMsg("Toggle failed");
    }
  });

  document.getElementById("rotate-btn").addEventListener("click", async () => {
    try {
      const res = await callControl("POST", "/rotate", "");
      setMsg(`Circuit rotated (epoch #${res.circuit_epoch})`);
      await refresh();
    } catch (_) {
      setMsg("Rotate failed");
    }
  });

  document.getElementById("shred-btn").addEventListener("click", triggerShred);

  document.getElementById("dl-keep").addEventListener("click", async () => {
    if (currentWarnId === null || !api || !api.runtime) return;
    await api.runtime.sendMessage({ type: "allow_download", id: currentWarnId });
    await refreshDownloads();
  });

  document.getElementById("dl-drop").addEventListener("click", async () => {
    if (currentWarnId === null || !api || !api.runtime) return;
    await api.runtime.sendMessage({ type: "cancel_download", id: currentWarnId });
    await refreshDownloads();
  });

  document.getElementById("open-sandbox").addEventListener("click", async () => {
    if (!api || !api.runtime || !api.tabs) return;
    try {
      const tabs = await api.tabs.query({ active: true, currentWindow: true });
      const activeUrl = (tabs && tabs[0] && tabs[0].url) || "";
      const targetUrl = /^https?:\/\//i.test(activeUrl) ? activeUrl : "https://example.com";
      await api.runtime.sendMessage({ type: "open_in_sandbox", url: targetUrl });
      window.close();
    } catch (_) {
      setMsg("Sandbox launch failed");
    }
  });

  document.getElementById("open-vault").addEventListener("click", () => {
    if (api && api.tabs) api.tabs.create({ url: "vault.html" });
  });

  document.getElementById("open-settings").addEventListener("click", () => {
    if (api && api.tabs) api.tabs.create({ url: "options.html" });
  });

  document.addEventListener("keydown", (e) => {
    if (e.ctrlKey && e.shiftKey && e.key === "Delete") {
      e.preventDefault();
      triggerShred();
    }
  });

  refresh();
  setInterval(refresh, 2000);
})();
