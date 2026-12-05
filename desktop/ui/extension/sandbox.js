(() => {
  "use strict";

  const api = globalThis.browser || globalThis.chrome;
  const ALLOWED_MIMES = new Set(["image/jpeg", "image/png", "image/svg+xml"]);
  const B64_RE = /^[A-Za-z0-9+/=]+$/;

  const params = new URLSearchParams(location.search);
  const sessionId = params.get("session") || "";
  const urlInput = document.getElementById("sbx-url");
  const idEl = document.getElementById("sbx-id");
  const statusEl = document.getElementById("sbx-status");
  const backendPill = document.getElementById("sbx-backend");
  const frameEl = document.getElementById("sbx-frame");

  let ws = null;
  let destroyed = false;

  async function getControlConfig() {
    return fetch("control_config.json").then((r) => r.json());
  }

  async function resolveSessionInfo() {
    if (!sessionId) throw new Error("Missing sandbox session ID");
    if (api && api.runtime && api.runtime.sendMessage) {
      const info = await api.runtime
        .sendMessage({ type: "get_sandbox_info", sessionId })
        .catch(() => null);
      if (info && info.ws_url) return info;
    }
    const cfg = await getControlConfig();
    const res = await fetch(`${cfg.control_url}/sandbox/list`, {
      headers: { Authorization: `Bearer ${cfg.token}` },
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const match = (data.sessions || []).find((s) => s.session_id === sessionId);
    if (!match) throw new Error("Sandbox session not found or already destroyed");
    return match;
  }

  function renderFrame(msg) {
    if (!ALLOWED_MIMES.has(msg.mime) || typeof msg.data !== "string" || !B64_RE.test(msg.data)) {
      return;
    }
    frameEl.src = `data:${msg.mime};base64,${msg.data}`;
    if (msg.url) urlInput.value = msg.url;
  }

  function connectSocket(wsUrl) {
    ws = new WebSocket(wsUrl);
    ws.addEventListener("open", () => {
      statusEl.textContent = "Disposable remote container stream active";
    });
    ws.addEventListener("message", (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === "frame") {
          renderFrame(msg);
        } else if (msg.type === "error") {
          statusEl.textContent = msg.message || "Sandbox stream error";
        }
      } catch (_) {
        // Ignore malformed messages
      }
    });
    ws.addEventListener("close", () => {
      if (!destroyed) {
        statusEl.textContent = "Sandbox connection closed";
        backendPill.textContent = "Terminated";
        backendPill.className = "pill alert";
      }
    });
  }

  async function destroySandbox() {
    if (destroyed) return;
    destroyed = true;
    try {
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: "destroy" }));
      }
      if (ws) ws.close();
    } catch (_) {}

    try {
      const cfg = await getControlConfig();
      await fetch(`${cfg.control_url}/sandbox/destroy`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${cfg.token}`,
          "Content-Type": "text/plain",
        },
        body: JSON.stringify({ session_id: sessionId }),
      });
    } catch (_) {}

    statusEl.textContent = "Container destroyed & wiped";
    backendPill.textContent = "Destroyed";
    backendPill.className = "pill alert";

    if (api && api.runtime && api.runtime.sendMessage) {
      await api.runtime.sendMessage({ type: "sandbox_destroyed", sessionId }).catch(() => {});
    }
    if (api && api.tabs && api.tabs.getCurrent) {
      const tab = await api.tabs.getCurrent().catch(() => null);
      if (tab && tab.id !== undefined) {
        await api.tabs.remove(tab.id).catch(() => {});
      }
    }
  }

  document.getElementById("sbx-nav-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const target = urlInput.value.trim();
    if (!target || !ws || ws.readyState !== WebSocket.OPEN) return;
    ws.send(JSON.stringify({ type: "navigate", url: target }));
    statusEl.textContent = `Loading ${target} inside sandbox…`;
  });

  frameEl.addEventListener("click", (e) => {
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
    const rect = frameEl.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;
    const x = Math.round(((e.clientX - rect.left) / rect.width) * 1280);
    const y = Math.round(((e.clientY - rect.top) / rect.height) * 800);
    ws.send(JSON.stringify({ type: "click", x, y }));
  });

  document.getElementById("sbx-destroy").addEventListener("click", destroySandbox);
  window.addEventListener("beforeunload", () => {
    if (ws) ws.close();
  });

  (async () => {
    try {
      const info = await resolveSessionInfo();
      idEl.textContent = `session: ${info.session_id}`;
      urlInput.value = info.url || "";
      backendPill.textContent = info.backend === "docker" ? "Docker Sandbox" : "Local Sandbox Mock";
      backendPill.className = "pill safe";
      connectSocket(info.ws_url);
    } catch (err) {
      statusEl.textContent = err && err.message ? err.message : "Failed to attach sandbox";
      backendPill.textContent = "Offline";
      backendPill.className = "pill alert";
    }
  })();
})();
