(() => {
  "use strict";

  const state = {
    user: null,
    activeView: "dashboard",
    owned: [],
    shared: [],
    auditDocFilter: null,
    viewerObjectUrl: null,
  };

  const $ = (id) => document.getElementById(id);

  function showToast(message, kind = "ok") {
    const container = $("toast-container");
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = message;
    container.appendChild(el);
    setTimeout(() => el.remove(), 3800);
  }

  function formatBytes(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  function formatTime(iso) {
    if (!iso) return "—";
    try {
      return new Date(iso).toLocaleString();
    } catch {
      return iso;
    }
  }

  async function apiJson(url, options = {}) {
    const res = await fetch(url, {
      credentials: "same-origin",
      ...options,
    });
    let data = {};
    try {
      data = await res.json();
    } catch {
      data = {};
    }
    if (!res.ok) {
      const err = new Error(data.detail || `Request failed (${res.status})`);
      err.status = res.status;
      throw err;
    }
    return data;
  }

  // --- Password Strength UI ---
  function updatePasswordStrength(pw) {
    const checks = {
      len: pw.length >= 6,
      lower: /[a-z]/.test(pw),
      upper: /[A-Z]/.test(pw),
      num: /[0-9]/.test(pw),
      sym: /[^A-Za-z0-9]/.test(pw),
    };
    $("chk-len").classList.toggle("met", checks.len);
    $("chk-lower").classList.toggle("met", checks.lower);
    $("chk-upper").classList.toggle("met", checks.upper);
    $("chk-num").classList.toggle("met", checks.num);
    $("chk-sym").classList.toggle("met", checks.sym);

    const score = Object.values(checks).filter(Boolean).length;
    const bar = $("strength-bar");
    const label = $("strength-label");

    if (!pw) {
      bar.style.width = "0%";
      label.textContent = "Enter password";
      return;
    }
    if (!checks.len || score <= 2) {
      bar.style.width = "30%";
      bar.style.backgroundColor = "#fb7185";
      label.textContent = checks.len ? "Weak" : "Too short (min 6)";
    } else if (score === 3) {
      bar.style.width = "55%";
      bar.style.backgroundColor = "#f59e0b";
      label.textContent = "Fair";
    } else if (score === 4) {
      bar.style.width = "80%";
      bar.style.backgroundColor = "#22d3ee";
      label.textContent = "Good";
    } else {
      bar.style.width = "100%";
      bar.style.backgroundColor = "#10b981";
      label.textContent = "Strong";
    }
  }

  // --- Auth Navigation ---
  function switchAuthTab(tab) {
    document.querySelectorAll("[data-auth-tab]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.authTab === tab);
    });
    $("login-form").classList.toggle("hidden", tab !== "login");
    $("signup-form").classList.toggle("hidden", tab !== "signup");
    $("login-error").classList.add("hidden");
    $("signup-error").classList.add("hidden");
  }

  function enterApp(user) {
    state.user = user;
    $("auth-view").classList.add("hidden");
    $("app-view").classList.remove("hidden");
    $("user-email-display").textContent = user.email;
    $("user-role-badge").textContent = user.role;
    $("dash-greeting-name").textContent = user.full_name || user.email;
    switchAppView("dashboard");
  }

  function exitApp() {
    state.user = null;
    state.owned = [];
    state.shared = [];
    $("app-view").classList.add("hidden");
    $("auth-view").classList.remove("hidden");
  }

  function switchAppView(view) {
    state.activeView = view;
    document.querySelectorAll(".nav-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === view);
    });
    ["dashboard", "owned", "shared", "audit"].forEach((name) => {
      $(`view-${name}`).classList.toggle("hidden", name !== view);
    });

    if (view === "dashboard") loadDashboard();
    if (view === "owned" || view === "shared") loadDocuments();
    if (view === "audit") loadAudit();
  }

  // --- Render Helpers (DOM-safe) ---
  function makeBadge(text, kind = "neutral") {
    const span = document.createElement("span");
    span.className = `badge badge-${kind}`;
    span.textContent = text;
    return span;
  }

  function makeBtn(label, cls, onClick) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `btn btn-sm ${cls}`;
    btn.textContent = label;
    btn.addEventListener("click", onClick);
    return btn;
  }

  function emptyState(message) {
    const p = document.createElement("p");
    p.className = "muted small-text";
    p.textContent = message;
    return p;
  }

  function actionBadgeKind(action) {
    if (action === "login" || action === "upload") return "ok";
    if (action === "share" || action === "view" || action === "download") return "cyan";
    if (action === "revoke" || action === "delete") return "danger";
    return "neutral";
  }

  // --- Dashboard ---
  function renderProfileDetails(user) {
    const grid = $("profile-details-grid");
    grid.innerHTML = "";
    const items = [
      ["Account Name", user.full_name || "—"],
      ["Email", user.email],
      ["Account Type", user.role === "admin" ? "Administrator" : "Member"],
      ["Member Since", formatTime(user.created_at)],
      ["Session Status", "Protected Active Session"],
      ["Vault Mode", "Private by Default"],
    ];
    for (const [label, value] of items) {
      const box = document.createElement("div");
      box.className = "profile-item";
      const dt = document.createElement("dt");
      dt.textContent = label;
      const dd = document.createElement("dd");
      dd.textContent = value;
      box.append(dt, dd);
      grid.appendChild(box);
    }
  }

  function renderRecentActivity(entries) {
    const container = $("dash-recent-activity");
    container.innerHTML = "";
    if (!entries || !entries.length) {
      container.appendChild(emptyState("No security events recorded yet."));
      return;
    }
    for (const e of entries) {
      const row = document.createElement("div");
      row.className = "activity-item";

      const left = document.createElement("div");
      left.className = "activity-main";
      left.appendChild(makeBadge(e.action, actionBadgeKind(e.action)));
      const txt = document.createElement("span");
      txt.className = "activity-text";
      txt.title = e.details;
      txt.textContent = e.details;
      left.appendChild(txt);

      const time = document.createElement("span");
      time.className = "activity-time";
      time.textContent = formatTime(e.created_at);

      row.append(left, time);
      container.appendChild(row);
    }
  }

  function renderDashIncoming(incoming) {
    const container = $("dash-incoming-container");
    container.innerHTML = "";
    if (!incoming || !incoming.length) {
      container.appendChild(emptyState("No external documents have been shared with you yet."));
      return;
    }
    for (const doc of incoming.slice(0, 3)) {
      const item = document.createElement("div");
      item.className = "incoming-item";

      const left = document.createElement("div");
      const title = document.createElement("strong");
      title.textContent = doc.title;
      const meta = document.createElement("div");
      meta.className = "muted small-text";
      meta.textContent = `from ${doc.owner_email} · ${formatBytes(doc.size_bytes)}`;
      left.append(title, meta);

      const right = document.createElement("div");
      right.className = "action-row";
      right.appendChild(makeBadge(doc.permission, doc.permission === "download" ? "cyan" : "warn"));
      right.appendChild(makeBtn("View", "btn-ghost", () => openViewer(doc)));
      if (doc.permission === "download") {
        right.appendChild(makeBtn("Download", "btn-neon", () => triggerDownload(doc)));
      }

      item.append(left, right);
      container.appendChild(item);
    }
  }

  async function loadDashboard() {
    try {
      const data = await apiJson("/api/dashboard");
      const c = data.counts;
      const sharedOwned = Math.max(0, c.owned - (c.private_owned ?? c.owned));

      $("dash-greeting-name").textContent = data.user.full_name || data.user.email;
      $("stat-owned").textContent = c.owned;
      $("stat-owned-sub").textContent = `${c.private_owned ?? 0} private · ${sharedOwned} shared`;
      $("stat-outgoing").textContent = c.outgoing_shares;
      $("stat-outgoing-sub").textContent = `${c.outgoing_view_shares ?? 0} view · ${c.outgoing_download_shares ?? 0} download`;
      $("stat-shared").textContent = c.shared_with_me;
      $("stat-storage").textContent = formatBytes(c.storage_bytes ?? 0);
      $("stat-audit").textContent = c.audit_events;

      if (data.integrity) {
        $("stat-audit-sub").textContent = data.integrity.valid
          ? `Log verified (${data.integrity.total_entries} events)`
          : `Integrity issue detected (#${data.integrity.broken_at_id})`;
      }

      renderProfileDetails(data.user);
      renderRecentActivity(data.recent_activity);
      renderDashIncoming(data.incoming_shares);

      const gList = $("guarantees-list");
      gList.innerHTML = "";
      for (const g of data.guarantees) {
        const li = document.createElement("li");
        li.appendChild(makeBadge(g.code, "ok"));
        const span = document.createElement("span");
        span.textContent = g.label;
        li.appendChild(span);
        gList.appendChild(li);
      }

      const wrap = $("outgoing-transfers-container");
      wrap.innerHTML = "";
      if (!data.outgoing_transfers.length) {
        wrap.appendChild(emptyState("No active outgoing shares. All your documents are currently private."));
        return;
      }

      const table = document.createElement("table");
      table.innerHTML = `
        <thead>
          <tr>
            <th>Document</th>
            <th>Recipient</th>
            <th>Level</th>
            <th>Updated</th>
            <th>Action</th>
          </tr>
        </thead>
      `;
      const tbody = document.createElement("tbody");
      for (const t of data.outgoing_transfers) {
        const tr = document.createElement("tr");

        const tdDoc = document.createElement("td");
        tdDoc.textContent = t.document_title;
        const tdRec = document.createElement("td");
        tdRec.textContent = t.recipient_email;
        const tdPerm = document.createElement("td");
        tdPerm.appendChild(makeBadge(t.permission, t.permission === "download" ? "cyan" : "warn"));
        const tdTime = document.createElement("td");
        tdTime.className = "muted small-text";
        tdTime.textContent = formatTime(t.updated_at);
        const tdAct = document.createElement("td");
        tdAct.appendChild(
          makeBtn("Revoke", "btn-danger", async () => {
            await revokeShare(t.document_id, t.recipient_id);
            loadDashboard();
          })
        );

        tr.append(tdDoc, tdRec, tdPerm, tdTime, tdAct);
        tbody.appendChild(tr);
      }
      table.appendChild(tbody);
      wrap.appendChild(table);
    } catch (err) {
      if (err.status === 401) exitApp();
      else showToast(err.message, "error");
    }
  }

  // --- Documents ---
  async function loadDocuments() {
    try {
      const data = await apiJson("/api/documents");
      state.owned = data.owned || [];
      state.shared = data.shared_with_me || [];
      renderOwnedDocs();
      renderSharedDocs();
    } catch (err) {
      if (err.status === 401) exitApp();
      else showToast(err.message, "error");
    }
  }

  function renderOwnedDocs() {
    $("owned-count-label").textContent = `${state.owned.length} document(s)`;
    const wrap = $("owned-docs-container");
    wrap.innerHTML = "";
    if (!state.owned.length) {
      wrap.appendChild(emptyState("No documents uploaded yet. Upload a confidential file above."));
      return;
    }

    const table = document.createElement("table");
    table.innerHTML = `
      <thead>
        <tr>
          <th>Title &amp; File</th>
          <th>Size</th>
          <th>Shared With</th>
          <th>Actions</th>
        </tr>
      </thead>
    `;
    const tbody = document.createElement("tbody");

    for (const doc of state.owned) {
      const tr = document.createElement("tr");

      const tdName = document.createElement("td");
      const strong = document.createElement("strong");
      strong.textContent = doc.title;
      const meta = document.createElement("div");
      meta.className = "muted small-text";
      meta.textContent = `${doc.filename} · ${formatTime(doc.created_at)}`;
      tdName.append(strong, meta);

      const tdSize = document.createElement("td");
      tdSize.textContent = formatBytes(doc.size_bytes);

      const tdShares = document.createElement("td");
      if (!doc.shares || !doc.shares.length) {
        tdShares.appendChild(makeBadge("private", "neutral"));
      } else {
        const chips = document.createElement("div");
        chips.className = "share-chip-list";
        for (const s of doc.shares) {
          const chip = document.createElement("span");
          chip.className = "share-chip";
          const txt = document.createElement("span");
          txt.textContent = `${s.email} (${s.permission})`;
          const rev = document.createElement("button");
          rev.type = "button";
          rev.title = `Revoke ${s.email}`;
          rev.textContent = "×";
          rev.addEventListener("click", async () => {
            await revokeShare(doc.id, s.user_id);
            loadDocuments();
          });
          chip.append(txt, rev);
          chips.appendChild(chip);
        }
        tdShares.appendChild(chips);
      }

      const tdActions = document.createElement("td");
      const row = document.createElement("div");
      row.className = "action-row";
      row.append(
        makeBtn("View", "btn-ghost", () => openViewer(doc)),
        makeBtn("Download", "btn-ghost", () => triggerDownload(doc)),
        makeBtn("Share", "btn-neon", () => openShareModal(doc)),
        makeBtn("Audit", "btn-ghost", () => {
          state.auditDocFilter = { id: doc.id, title: doc.title };
          switchAppView("audit");
        }),
        makeBtn("Delete", "btn-danger", () => deleteDoc(doc))
      );
      tdActions.appendChild(row);

      tr.append(tdName, tdSize, tdShares, tdActions);
      tbody.appendChild(tr);
    }

    table.appendChild(tbody);
    wrap.appendChild(table);
  }

  function renderSharedDocs() {
    $("shared-count-label").textContent = `${state.shared.length} document(s)`;
    const wrap = $("shared-docs-container");
    wrap.innerHTML = "";
    if (!state.shared.length) {
      wrap.appendChild(emptyState("No documents have been shared with you yet."));
      return;
    }

    const table = document.createElement("table");
    table.innerHTML = `
      <thead>
        <tr>
          <th>Title &amp; File</th>
          <th>Owner</th>
          <th>Permission</th>
          <th>Actions</th>
        </tr>
      </thead>
    `;
    const tbody = document.createElement("tbody");

    for (const doc of state.shared) {
      const tr = document.createElement("tr");

      const tdName = document.createElement("td");
      const strong = document.createElement("strong");
      strong.textContent = doc.title;
      const meta = document.createElement("div");
      meta.className = "muted small-text";
      meta.textContent = `${doc.filename} · ${formatBytes(doc.size_bytes)}`;
      tdName.append(strong, meta);

      const tdOwner = document.createElement("td");
      tdOwner.textContent = doc.owner_email;

      const tdPerm = document.createElement("td");
      tdPerm.appendChild(makeBadge(doc.permission, doc.permission === "download" ? "cyan" : "warn"));

      const tdActions = document.createElement("td");
      const row = document.createElement("div");
      row.className = "action-row";
      row.append(makeBtn("View", "btn-neon", () => openViewer(doc)));
      if (doc.permission === "download") {
        row.appendChild(makeBtn("Download", "btn-ghost", () => triggerDownload(doc)));
      }
      tdActions.appendChild(row);

      tr.append(tdName, tdOwner, tdPerm, tdActions);
      tbody.appendChild(tr);
    }

    table.appendChild(tbody);
    wrap.appendChild(table);
  }

  async function revokeShare(docId, userId) {
    try {
      await apiJson(`/api/documents/${docId}/shares/${userId}`, { method: "DELETE" });
      showToast("Access revoked immediately");
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  async function deleteDoc(doc) {
    if (!window.confirm(`Delete '${doc.title}'? Its audit history will remain intact.`)) return;
    try {
      await apiJson(`/api/documents/${doc.id}`, { method: "DELETE" });
      showToast("Document deleted (audit trail preserved)");
      loadDocuments();
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  function triggerDownload(doc) {
    window.location.assign(`/api/documents/${encodeURIComponent(doc.id)}/download`);
  }

  // --- Share Modal ---
  function openShareModal(doc) {
    $("share-doc-id").value = doc.id;
    $("share-doc-name").textContent = `${doc.title} (${doc.filename})`;
    $("share-email").value = "";
    $("share-permission").value = "view";
    renderShareModalList(doc);
    $("share-modal").classList.remove("hidden");
  }

  function renderShareModalList(doc) {
    const container = $("share-modal-list");
    container.innerHTML = "";
    if (!doc.shares || !doc.shares.length) {
      container.appendChild(emptyState("Currently private (no external access)."));
      return;
    }
    for (const s of doc.shares) {
      const row = document.createElement("div");
      row.className = "card-head";
      const left = document.createElement("span");
      left.textContent = `${s.email} — ${s.permission}`;
      const rev = makeBtn("Revoke", "btn-danger", async () => {
        await revokeShare(doc.id, s.user_id);
        await loadDocuments();
        const refreshed = state.owned.find((d) => d.id === doc.id);
        if (refreshed) renderShareModalList(refreshed);
      });
      row.append(left, rev);
      container.appendChild(row);
    }
  }

  // --- Viewer Modal ---
  function closeViewerModal() {
    $("viewer-modal").classList.add("hidden");
    $("viewer-body").innerHTML = "";
    if (state.viewerObjectUrl) {
      URL.revokeObjectURL(state.viewerObjectUrl);
      state.viewerObjectUrl = null;
    }
  }

  async function openViewer(doc) {
    $("viewer-modal-title").textContent = doc.title;
    $("viewer-meta").textContent = `${doc.filename} · Permission: ${doc.permission}`;
    const body = $("viewer-body");
    body.innerHTML = "";
    body.appendChild(emptyState("Loading secure preview..."));
    $("viewer-modal").classList.remove("hidden");

    try {
      const res = await fetch(`/api/documents/${encodeURIComponent(doc.id)}/view`, {
        credentials: "same-origin",
      });
      if (!res.ok) {
        let msg = `Access denied (${res.status})`;
        try {
          const errData = await res.json();
          if (errData.detail) msg = errData.detail;
        } catch {}
        body.innerHTML = "";
        const errP = document.createElement("p");
        errP.className = "form-error";
        errP.textContent = msg;
        body.appendChild(errP);
        return;
      }

      const contentType = (res.headers.get("content-type") || "").toLowerCase();
      const blob = await res.blob();
      body.innerHTML = "";

      if (contentType.startsWith("text/") || contentType.includes("json")) {
        const text = await blob.text();
        const pre = document.createElement("pre");
        pre.textContent = text;
        body.appendChild(pre);
      } else if (contentType.startsWith("image/")) {
        state.viewerObjectUrl = URL.createObjectURL(blob);
        const img = document.createElement("img");
        img.src = state.viewerObjectUrl;
        img.alt = doc.filename;
        body.appendChild(img);
      } else if (contentType.includes("pdf")) {
        state.viewerObjectUrl = URL.createObjectURL(blob);
        const frame = document.createElement("iframe");
        frame.src = state.viewerObjectUrl;
        frame.title = doc.title;
        body.appendChild(frame);
      } else {
        body.appendChild(emptyState(`Preview unavailable for ${contentType}. Use Download if permitted.`));
      }
    } catch (err) {
      body.innerHTML = "";
      body.appendChild(emptyState(err.message));
    }
  }

  // --- Audit Trail ---
  function renderIntegrity(integrity) {
    const badge = $("integrity-badge");
    if (!integrity) return;
    if (integrity.valid) {
      badge.className = "badge badge-ok";
      badge.textContent = `Log Verified (${integrity.total_entries} entries)`;
    } else {
      badge.className = "badge badge-danger";
      badge.textContent = `Integrity Alert at #${integrity.broken_at_id}`;
    }
  }

  async function loadAudit() {
    try {
      const params = new URLSearchParams();
      const action = $("audit-action-filter").value;
      if (action) params.set("action", action);

      const pill = $("audit-doc-filter-pill");
      const clearBtn = $("clear-audit-filter-btn");
      if (state.auditDocFilter) {
        params.set("document_id", state.auditDocFilter.id);
        pill.textContent = `Doc: ${state.auditDocFilter.title}`;
        pill.classList.remove("hidden");
        clearBtn.classList.remove("hidden");
      } else {
        pill.classList.add("hidden");
        clearBtn.classList.add("hidden");
      }

      const qs = params.toString();
      const data = await apiJson(`/api/audit${qs ? `?${qs}` : ""}`);
      renderIntegrity(data.integrity);

      const wrap = $("audit-table-container");
      wrap.innerHTML = "";
      if (!data.entries.length) {
        wrap.appendChild(emptyState("No audit entries match the current filter."));
        return;
      }

      const table = document.createElement("table");
      table.innerHTML = `
        <thead>
          <tr>
            <th>Time</th>
            <th>Actor</th>
            <th>Action</th>
            <th>Document</th>
            <th>Activity Summary</th>
          </tr>
        </thead>
      `;
      const tbody = document.createElement("tbody");

      for (const e of data.entries) {
        const tr = document.createElement("tr");

        const tdTime = document.createElement("td");
        tdTime.textContent = formatTime(e.created_at);
        const tdActor = document.createElement("td");
        tdActor.textContent = e.actor_email;
        const tdAction = document.createElement("td");
        tdAction.appendChild(makeBadge(e.action, actionBadgeKind(e.action)));
        const tdDoc = document.createElement("td");
        tdDoc.textContent = e.document_title || "—";
        const tdSummary = document.createElement("td");
        tdSummary.textContent = e.details;

        tr.append(tdTime, tdActor, tdAction, tdDoc, tdSummary);
        tbody.appendChild(tr);
      }

      table.appendChild(tbody);
      wrap.appendChild(table);
    } catch (err) {
      if (err.status === 401) exitApp();
      else showToast(err.message, "error");
    }
  }

  async function verifyChainNow() {
    try {
      const data = await apiJson("/api/audit/verify");
      renderIntegrity(data.integrity);
      showToast(
        data.integrity.valid ? "Activity log integrity verified" : "Activity log integrity check failed!",
        data.integrity.valid ? "ok" : "error"
      );
      if (state.activeView === "dashboard") loadDashboard();
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  // --- Event Wiring ---
  function initEvents() {
    document.querySelectorAll("[data-auth-tab]").forEach((btn) => {
      btn.addEventListener("click", () => switchAuthTab(btn.dataset.authTab));
    });

    $("signup-password").addEventListener("input", (e) => updatePasswordStrength(e.target.value));

    $("login-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const errBox = $("login-error");
      errBox.classList.add("hidden");
      try {
        const data = await apiJson("/api/auth/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            email: $("login-email").value,
            password: $("login-password").value,
          }),
        });
        enterApp(data.user);
      } catch (err) {
        errBox.textContent = err.message;
        errBox.classList.remove("hidden");
      }
    });

    $("signup-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const errBox = $("signup-error");
      errBox.classList.add("hidden");
      try {
        const data = await apiJson("/api/auth/signup", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            full_name: $("signup-name").value,
            email: $("signup-email").value,
            password: $("signup-password").value,
          }),
        });
        showToast("Account created");
        enterApp(data.user);
      } catch (err) {
        errBox.textContent = err.message;
        errBox.classList.remove("hidden");
      }
    });

    $("logout-btn").addEventListener("click", async () => {
      await apiJson("/api/auth/logout", { method: "POST" }).catch(() => {});
      exitApp();
    });

    document.querySelectorAll(".nav-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchAppView(btn.dataset.view));
    });

    $("quick-upload-btn").addEventListener("click", () => switchAppView("owned"));
    $("quick-shared-btn").addEventListener("click", () => switchAppView("shared"));
    $("quick-verify-btn").addEventListener("click", verifyChainNow);
    $("dash-view-audit-btn").addEventListener("click", () => switchAppView("audit"));

    $("refresh-dashboard-btn").addEventListener("click", loadDashboard);
    $("refresh-audit-btn").addEventListener("click", loadAudit);
    $("audit-action-filter").addEventListener("change", loadAudit);
    $("clear-audit-filter-btn").addEventListener("click", () => {
      state.auditDocFilter = null;
      loadAudit();
    });

    $("verify-chain-btn").addEventListener("click", verifyChainNow);

    $("upload-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const fileInput = $("upload-file");
      if (!fileInput.files.length) return;
      const fd = new FormData();
      fd.append("file", fileInput.files[0]);
      fd.append("title", $("upload-title").value);
      try {
        await apiJson("/api/documents", { method: "POST", body: fd });
        $("upload-form").reset();
        showToast("Document uploaded privately to your vault");
        loadDocuments();
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    $("share-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const docId = $("share-doc-id").value;
      try {
        await apiJson(`/api/documents/${docId}/share`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            email: $("share-email").value,
            permission: $("share-permission").value,
          }),
        });
        showToast("Access granted");
        $("share-email").value = "";
        await loadDocuments();
        const refreshed = state.owned.find((d) => d.id === docId);
        if (refreshed) renderShareModalList(refreshed);
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    document.querySelectorAll("[data-close-modal]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const id = btn.dataset.closeModal;
        if (id === "viewer-modal") closeViewerModal();
        else $(id).classList.add("hidden");
      });
    });
  }

  async function bootstrap() {
    initEvents();
    try {
      const data = await apiJson("/api/auth/me");
      enterApp(data.user);
    } catch {
      exitApp();
    }
  }

  bootstrap();
})();
