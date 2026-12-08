(() => {
  "use strict";

  let cfgPromise = null;

  async function callControl(method, path, payload) {
    if (!cfgPromise) cfgPromise = fetch("control_config.json").then((r) => r.json());
    const cfg = await cfgPromise;
    const res = await fetch(`${cfg.control_url}${path}`, {
      method,
      headers: {
        Authorization: `Bearer ${cfg.token}`,
        "Content-Type": typeof payload === "string" ? "text/plain" : "application/json",
      },
      body: payload === undefined ? undefined : typeof payload === "string" ? payload : JSON.stringify(payload),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res.json();
  }

  function setMsg(text) {
    document.getElementById("msg").textContent = text;
  }

  async function loadSettings() {
    try {
      const s = await callControl("GET", "/settings");
      document.getElementById("search-engine").value = s.search_engine;
      document.getElementById("https-only").value = s.https_only;
      document.getElementById("doh-url").value = s.doh_url;
      document.getElementById("bridge-line").value = s.bridge_line || "";
      document.getElementById("letterboxing").checked = !!s.letterboxing;
      document.getElementById("dom-count").textContent = String(s.blocklist_domains);
      if (s.clear_on_exit) {
        document.getElementById("c-history").checked = !!s.clear_on_exit.clear_history;
        document.getElementById("c-cookies").checked = !!s.clear_on_exit.clear_cookies;
        document.getElementById("c-cache").checked = !!s.clear_on_exit.clear_cache;
        document.getElementById("c-downloads").checked = !!s.clear_on_exit.clear_downloads;
        document.getElementById("c-vault").checked = !!s.clear_on_exit.shred_vault_ram;
      }
    } catch (_) {
      setMsg("Control API unavailable");
    }
  }

  document.getElementById("save-settings").addEventListener("click", async () => {
    try {
      const payload = {
        search_engine: document.getElementById("search-engine").value,
        https_only: document.getElementById("https-only").value,
        doh_url: document.getElementById("doh-url").value.trim(),
        bridge_line: document.getElementById("bridge-line").value.trim(),
        letterboxing: document.getElementById("letterboxing").checked,
        clear_history: document.getElementById("c-history").checked,
        clear_cookies: document.getElementById("c-cookies").checked,
        clear_cache: document.getElementById("c-cache").checked,
        clear_downloads: document.getElementById("c-downloads").checked,
        shred_vault_ram: document.getElementById("c-vault").checked,
      };
      const updated = await callControl("POST", "/settings", payload);
      document.getElementById("dom-count").textContent = String(updated.blocklist_domains);
      setMsg("Settings applied in butterbuster-core");
    } catch (_) {
      setMsg("Invalid settings (custom DoH requires literal IP https://<ip>/dns-query)");
    }
  });

  document.getElementById("update-now").addEventListener("click", async () => {
    const url = document.getElementById("blocklist-url").value.trim();
    if (!url.startsWith("https://")) {
      setMsg("Blocklist URL must start with https://");
      return;
    }
    try {
      setMsg("Updating blocklist via DoH + rustls...");
      const res = await callControl("POST", "/blocker/update", { url });
      document.getElementById("dom-count").textContent = String(res.updated_domains);
      setMsg(`Blocklist updated (${res.updated_domains} domains active)`);
    } catch (_) {
      setMsg("Blocklist update failed (check HTTPS URL or kill switch)");
    }
  });

  document.getElementById("check-updates").addEventListener("click", async () => {
    const statusEl = document.getElementById("update-status");
    try {
      statusEl.textContent = "Checking signed manifest via DoH + rustls...";
      const res = await callControl("POST", "/update/check", {});
      if (res.update_available) {
        statusEl.textContent = `Verified update v${res.version} available (${res.sha256.slice(0, 12)}...)`;
      } else {
        statusEl.textContent = `Up to date (v${res.version}, Ed25519 verified)`;
      }
    } catch (_) {
      statusEl.textContent = "Update check failed or signature rejected";
    }
  });

  document.getElementById("activate-account").addEventListener("click", async () => {
    const code = document.getElementById("account-code").value.trim();
    if (!code) return;
    try {
      const res = await callControl("POST", "/account/validate", { account_code: code, pro_active: true });
      document.getElementById("account-code").value = res.account_code;
      document.getElementById("pro-badge").textContent = res.pro_active ? "Pro Active" : "Free Tier";
      setMsg("Anonymous Pro account code verified");
    } catch (_) {
      setMsg("Invalid 16-digit account code");
    }
  });

  loadSettings();
})();
