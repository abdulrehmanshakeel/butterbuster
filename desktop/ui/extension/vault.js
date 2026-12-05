(() => {
  "use strict";

  const enc = new TextEncoder();
  const dec = new TextDecoder();
  let bookmarks = [];
  let cfgPromise = null;

  function toB64(bytes) {
    let bin = "";
    for (const b of bytes) bin += String.fromCharCode(b);
    return btoa(bin);
  }

  function fromB64(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function callControl(method, path, payload) {
    if (!cfgPromise) cfgPromise = fetch("control_config.json").then((r) => r.json());
    const cfg = await cfgPromise;
    const res = await fetch(`${cfg.control_url}${path}`, {
      method,
      headers: {
        Authorization: `Bearer ${cfg.token}`,
        "Content-Type": "application/json",
      },
      body: payload ? JSON.stringify(payload) : undefined,
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res.json();
  }

  function setMsg(text) {
    document.getElementById("msg").textContent = text;
  }

  function renderBookmarks() {
    const ul = document.getElementById("bm-list");
    ul.textContent = "";
    if (bookmarks.length === 0) {
      const li = document.createElement("li");
      li.className = "empty";
      li.textContent = "Vault is empty";
      ul.appendChild(li);
      return;
    }
    bookmarks.forEach((bm, idx) => {
      const li = document.createElement("li");
      const a = document.createElement("a");
      a.href = bm.url;
      a.textContent = bm.title || bm.url;
      a.rel = "noopener noreferrer";
      const del = document.createElement("button");
      del.className = "link-btn";
      del.style.flex = "0";
      del.textContent = "Remove";
      del.addEventListener("click", () => {
        bookmarks.splice(idx, 1);
        renderBookmarks();
      });
      li.append(a, del);
      ul.appendChild(li);
    });
  }

  async function initStatus() {
    try {
      const st = await callControl("GET", "/vault/status");
      if (!st.has_vault) {
        document.getElementById("vault-body").classList.remove("hidden");
        setMsg("No saved vault on disk yet — add bookmarks and click Encrypt & Save");
        renderBookmarks();
      } else {
        setMsg("Encrypted vault found — enter passphrase to unlock via Rust core");
      }
    } catch (_) {
      setMsg("Control API unavailable");
    }
  }

  document.getElementById("unlock-btn").addEventListener("click", async () => {
    const pass = document.getElementById("passphrase").value;
    if (!pass) {
      setMsg("Passphrase required");
      return;
    }
    try {
      const res = await callControl("POST", "/vault/open", {
        passphrase_b64: toB64(enc.encode(pass)),
      });
      const json = dec.decode(fromB64(res.data_b64));
      const parsed = JSON.parse(json);
      bookmarks = Array.isArray(parsed) ? parsed : [];
      document.getElementById("vault-body").classList.remove("hidden");
      renderBookmarks();
      setMsg(`Unlocked ${bookmarks.length} bookmark(s) via Argon2id + AES-256-GCM`);
    } catch (_) {
      setMsg("Decryption failed: wrong passphrase or no vault");
    }
  });

  document.getElementById("seal-btn").addEventListener("click", async () => {
    const pass = document.getElementById("passphrase").value;
    if (!pass) {
      setMsg("Passphrase required to encrypt");
      return;
    }
    try {
      const res = await callControl("POST", "/vault/seal", {
        passphrase_b64: toB64(enc.encode(pass)),
        data_b64: toB64(enc.encode(JSON.stringify(bookmarks))),
      });
      setMsg(`Encrypted ${res.bytes} bytes in Rust core (saved=${res.saved})`);
    } catch (_) {
      setMsg("Encryption failed");
    }
  });

  document.getElementById("wipe-btn").addEventListener("click", async () => {
    try {
      await callControl("POST", "/vault/wipe", {});
      bookmarks = [];
      renderBookmarks();
      setMsg("Encrypted vault wiped from disk");
    } catch (_) {
      setMsg("Wipe failed");
    }
  });

  document.getElementById("add-bm").addEventListener("click", () => {
    const title = document.getElementById("bm-title").value.trim();
    const url = document.getElementById("bm-url").value.trim();
    if (!/^https?:\/\//i.test(url)) {
      setMsg("Enter a valid http:// or https:// URL");
      return;
    }
    bookmarks.push({ title: title || url, url });
    document.getElementById("bm-title").value = "";
    document.getElementById("bm-url").value = "";
    renderBookmarks();
    setMsg("Added in RAM — click Encrypt & Save to persist encrypted vault");
  });

  initStatus();
})();
