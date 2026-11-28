// Application B — Frontend Host Controller
(function () {
  'use strict';

  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.getRegistrations().then(function (regs) {
      for (const r of regs) r.unregister();
    });
  }

  let umaiSession = null;
  let serverConfig = null;

  // DOM Elements
  const authContainer = document.getElementById('auth-container');
  const appContainer = document.getElementById('app-container');
  const loginForm = document.getElementById('login-form');
  const loginError = document.getElementById('login-error');

  const connBadge = document.getElementById('conn-badge');
  const btnSync = document.getElementById('btn-sync');
  const btnLogout = document.getElementById('btn-logout');
  const btnClearLog = document.getElementById('btn-clear-log');
  const bOriginLabel = document.getElementById('b-origin-label');
  const aOriginLabel = document.getElementById('a-origin-label');
  const bStatOutbox = document.getElementById('b-stat-outbox');
  const bStatInbox = document.getElementById('b-stat-inbox');

  const peerIframe = document.getElementById('peer-iframe');
  const btnReloadIframe = document.getElementById('btn-reload-iframe');
  const btnOpenTop = document.getElementById('btn-open-top');

  const docsList = document.getElementById('docs-list');
  const docsCount = document.getElementById('docs-count');
  const uploadDocForm = document.getElementById('upload-doc-form');
  const fileInput = document.getElementById('file-input');

  const createMsgForm = document.getElementById('create-msg-form');
  const msgSubject = document.getElementById('msg-subject');
  const msgText = document.getElementById('msg-text');
  const attachDocsContainer = document.getElementById('attach-docs-container');

  const outboxList = document.getElementById('outbox-list');
  const outboxCount = document.getElementById('outbox-count');
  const inboxList = document.getElementById('inbox-list');
  const inboxCount = document.getElementById('inbox-count');
  const logBox = document.getElementById('log-box');

  let isAuthenticated = false;

  // --- API Utilities ---
  async function api(path, options = {}) {
    options.credentials = 'include';
    options.headers = options.headers || {};
    if (options.headers instanceof Headers) {
      options.headers.set('X-UMAI-CSRF', '1');
    } else {
      options.headers['X-UMAI-CSRF'] = '1';
    }
    const res = await fetch(path, options);
    if (res.status === 401) {
      isAuthenticated = false;
      showAuth();
      throw new Error('Unauthorized');
    }
    return res;
  }

  function appendLog(level, message, details) {
    if (!logBox) return;
    const time = new Date().toLocaleTimeString();
    const entry = document.createElement('div');
    entry.className = `log-entry ${level}`;
    let text = `[${time}] ${message}`;
    if (details) {
      text += ` ${typeof details === 'object' ? JSON.stringify(details) : details}`;
    }
    entry.textContent = text;
    logBox.appendChild(entry);
    logBox.scrollTop = logBox.scrollHeight;
  }

  // --- Auth Flow ---
  async function checkAuth() {
    try {
      const res = await api('/api/auth/me');
      const data = await res.json();
      if (data.authenticated) {
        isAuthenticated = true;
        showApp();
      } else {
        isAuthenticated = false;
        showAuth();
      }
    } catch (e) {
      isAuthenticated = false;
      showAuth();
    }
  }

  function showAuth() {
    if (umaiSession) {
      umaiSession.stop();
      umaiSession = null;
    }
    authContainer.style.display = 'block';
    appContainer.style.display = 'none';
  }

  function showApp() {
    authContainer.style.display = 'none';
    appContainer.style.display = 'flex';
    initApp();
  }

  loginForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    loginError.style.display = 'none';
    const username = document.getElementById('login-username').value;
    const password = document.getElementById('login-password').value;

    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-UMAI-CSRF': '1' },
        credentials: 'include',
        body: JSON.stringify({ username, password })
      });
      const data = await res.json();
      if (res.ok && data.authenticated) {
        isAuthenticated = true;
        showApp();
      } else {
        loginError.textContent = data.error || 'Login failed';
        loginError.style.display = 'block';
      }
    } catch (err) {
      loginError.textContent = 'Network or server error';
      loginError.style.display = 'block';
    }
  });

  btnLogout.addEventListener('click', async () => {
    try {
      await api('/api/auth/logout', { method: 'POST' });
    } finally {
      isAuthenticated = false;
      showAuth();
    }
  });

  btnClearLog.addEventListener('click', () => {
    logBox.innerHTML = '';
  });

  // --- Iframe & Companion Window controls ---
  let companionWin = null;
  let companionMonitor = null;

  btnReloadIframe.addEventListener('click', () => {
    if (peerIframe && serverConfig) {
      if (companionWin && !companionWin.closed) {
        companionWin.close();
      }
      companionWin = null;
      peerIframe.src = serverConfig.peer_embed_url || serverConfig.peer_origin;
      appendLog('info', 'Reloading embedded Application A iframe');
      if (umaiSession) {
        umaiSession.setPeerWindow(null);
        umaiSession.stop();
        setTimeout(() => {
          initUmaiSession(serverConfig.peer_origin);
        }, 500);
      }
    }
  });

  function alignLoopbackUrl(rawUrl, originOnly, listenAddr) {
    if (!rawUrl) return rawUrl;
    const locHost = window.location.hostname;
    if (locHost !== 'localhost' && locHost !== '127.0.0.1') {
      return rawUrl;
    }
    try {
      const u = new URL(rawUrl);
      const listenHost = String(listenAddr || '').split(':')[0];
      if ((u.hostname === '127.0.0.1' || u.hostname === 'localhost') && (!listenHost || listenHost === u.hostname)) {
        u.hostname = locHost;
        return originOnly ? u.origin : u.toString();
      }
    } catch (e) {}
    return rawUrl;
  }

  if (btnOpenTop) {
    btnOpenTop.addEventListener('click', (e) => {
      e.preventDefault();
      if (!serverConfig || !serverConfig.peer_origin) return;
      const targetUrl = alignLoopbackUrl(serverConfig.peer_origin, false, serverConfig.listen_addr);
      companionWin = window.open(targetUrl, 'umai_companion_a', 'width=960,height=720,resizable=yes,scrollbars=yes');
      if (umaiSession && companionWin) {
        appendLog('info', 'Opened Application A in companion window; binding UMAI channel');
        umaiSession.setPeerWindow(companionWin);
      }
      if (companionMonitor) {
        clearInterval(companionMonitor);
      }
      companionMonitor = setInterval(() => {
        if (!companionWin || companionWin.closed) {
          clearInterval(companionMonitor);
          companionMonitor = null;
          companionWin = null;
          if (umaiSession) {
            appendLog('info', 'Companion window closed; reverting UMAI channel to embedded iframe');
            umaiSession.setPeerWindow(null);
          }
        }
      }, 1000);
    });
  }

  // --- Initialization ---
  async function initApp() {
    try {
      const statusRes = await api('/api/status');
      serverConfig = await statusRes.json();

      bOriginLabel.textContent = serverConfig.listen_addr;
      aOriginLabel.textContent = serverConfig.peer_origin;

      if (/^https?:\/\//i.test(serverConfig.peer_origin || '')) {
        btnOpenTop.href = serverConfig.peer_origin;
      }

      await loadDocuments();
      await loadOutbox();
      await loadInbox();

      // Periodically refresh lists so standalone tabs show incoming files in real-time
      if (!window._refreshTimer) {
        window._refreshTimer = setInterval(async () => {
          if (isAuthenticated) {
            await loadDocuments();
            await loadOutbox();
            await loadInbox();
          }
        }, 2000);
      }

      // Load App A in iframe
      const embedUrl = alignLoopbackUrl(serverConfig.peer_embed_url || serverConfig.peer_origin, false, serverConfig.listen_addr);
      const peerOrigin = alignLoopbackUrl(serverConfig.peer_origin, true, serverConfig.listen_addr);

      if (peerIframe.src !== embedUrl) {
        peerIframe.src = embedUrl;
      }

      initUmaiSession(peerOrigin);
    } catch (err) {
      appendLog('error', 'Initialization error:', err.message);
    }
  }

  // --- Document Operations ---
  let _lastDocsSignature = null;

  async function loadDocuments(forceRender = false) {
    try {
      const res = await api('/api/docs');
      const docs = await res.json();
      const sig = JSON.stringify(docs.map(d => `${d.name}:${d.size}:${d.mod_time}`));
      if (!forceRender && sig === _lastDocsSignature) {
        return;
      }
      _lastDocsSignature = sig;

      // Preserve currently checked attachments across re-renders
      const selectedDocs = new Set(
        Array.from(document.querySelectorAll('input[name="attach_doc"]:checked')).map(el => el.value)
      );

      docsCount.textContent = docs.length;

      docsList.innerHTML = '';
      attachDocsContainer.innerHTML = '';

      if (docs.length === 0) {
        docsList.innerHTML = '<li class="empty-state">No local documents yet.</li>';
        attachDocsContainer.innerHTML = '<span class="empty-state">Upload documents to attach.</span>';
        return;
      }

      docs.forEach((doc) => {
        const li = document.createElement('li');
        li.className = 'list-item';
        li.innerHTML = `
          <div>
            <div class="list-item-title">${escapeHtml(doc.name)}</div>
            <div class="list-item-sub">${formatBytes(doc.size)} • ${new Date(doc.mod_time).toLocaleTimeString()}</div>
          </div>
          <div style="display: flex; gap: 4px;">
            <a href="/api/docs/${encodeURIComponent(doc.name)}" class="btn btn-secondary btn-sm" download>Download</a>
            <button class="btn btn-danger btn-sm btn-delete-doc" data-name="${escapeHtml(doc.name)}">Delete</button>
          </div>
        `;
        docsList.appendChild(li);

        const label = document.createElement('label');
        label.style.display = 'block';
        label.style.marginBottom = '2px';
        const isChecked = selectedDocs.has(doc.name) ? 'checked' : '';
        label.innerHTML = `
          <input type="checkbox" name="attach_doc" value="${escapeHtml(doc.name)}" ${isChecked}>
          ${escapeHtml(doc.name)} (${formatBytes(doc.size)})
        `;
        attachDocsContainer.appendChild(label);
      });

      document.querySelectorAll('.btn-delete-doc').forEach((btn) => {
        btn.addEventListener('click', async (e) => {
          const docName = e.target.dataset.name;
          if (confirm(`Delete document "${docName}"?`)) {
            await api(`/api/docs/${encodeURIComponent(docName)}`, { method: 'DELETE' });
            loadDocuments(true);
          }
        });
      });
    } catch (err) {
      appendLog('error', 'Failed loading documents', err.message);
    }
  }

  uploadDocForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!fileInput.files.length) return;

    const formData = new FormData();
    formData.append('file', fileInput.files[0]);

    try {
      const res = await api('/api/docs', { method: 'POST', body: formData });
      if (res.ok) {
        fileInput.value = '';
        appendLog('info', 'Uploaded document successfully');
        await loadDocuments(true);
      }
    } catch (err) {
      appendLog('error', 'Upload failed', err.message);
    }
  });

  const _principalPreviewCache = new Map();
  async function getPrincipalPreview(box, msg) {
    const key = box + ':' + (msg.descriptor_ref || msg.id);
    if (_principalPreviewCache.has(key)) return _principalPreviewCache.get(key);
    const p = msg.principal || {};
    if (!p.size || p.size <= 0) {
      const empty = { subject: '(empty principal)', text: '' };
      _principalPreviewCache.set(key, empty);
      return empty;
    }
    if (p.size <= 65536 && (!p.media_type || p.media_type === 'application/json')) {
      try {
        const res = await api(`/api/${box}/${encodeURIComponent(msg.id)}/principal`);
        if (res.ok) {
          const parsed = JSON.parse(await res.text());
          if (parsed && typeof parsed === 'object') {
            const out = { subject: parsed.subject || 'JSON principal', text: parsed.text || '' };
            _principalPreviewCache.set(key, out);
            return out;
          }
        }
      } catch (_) {}
    }
    const bin = { subject: `Binary principal (${formatBytes(p.size)})`, text: p.media_type || '' };
    _principalPreviewCache.set(key, bin);
    return bin;
  }

  // --- Outbox & Inbox ---
  const _loggedRefusalKeys = new Set();

  async function loadOutbox() {
    try {
      const [res, refRes] = await Promise.all([
        api('/api/outbox'),
        api('/api/outbox/refusals').catch(() => null),
      ]);
      const messages = await res.json();
      const refusals = (refRes && refRes.ok) ? await refRes.json() : {};
      outboxCount.textContent = messages.length;
      bStatOutbox.textContent = `Outbox: ${messages.length}`;

      outboxList.innerHTML = '';
      if (messages.length === 0) {
        outboxList.innerHTML = '<li class="empty-state">Outbox empty.</li>';
        return;
      }

      const previews = await Promise.all(messages.map(m => getPrincipalPreview('outbox', m)));
      messages.forEach((msg, idx) => {
        const li = document.createElement('li');
        li.className = 'list-item';
        const subj = previews[idx].subject;
        const attCount = msg.attachments ? msg.attachments.length : 0;
        const ref = refusals[msg.id];
        if (ref) {
          const logKey = `${msg.id}:${ref.descriptor_ref}:${ref.outcome}`;
          if (!_loggedRefusalKeys.has(logKey)) {
            _loggedRefusalKeys.add(logKey);
            appendLog('error', `Peer refused outbox message ${msg.id}: ${ref.reason} (retry=${ref.retry})`);
          }
        }
        const statusHtml = ref
          ? `<span class="badge" style="font-size: 11px; background: #fee2e2; color: #991b1b; border: 1px solid #fca5a5;">Refused</span>`
          : `<span class="badge badge-handshaking" style="font-size: 11px;">Pending</span>`;
        const refusalNoteHtml = ref
          ? `<div style="margin-top: 4px; font-size: 12px; color: #b91c1c; font-weight: 500;">⚠️ ${escapeHtml(ref.reason)}</div>`
          : '';
        li.innerHTML = `
          <div style="flex: 1;">
            <div class="list-item-title">${escapeHtml(msg.id)}: ${escapeHtml(subj)}</div>
            <div class="list-item-sub">
              ${attCount} attachment(s) • Created ${new Date(msg.created_at).toLocaleTimeString()}
            </div>
            <div>
              ${(msg.attachments || []).map(a => `<span class="attachment-badge">${escapeHtml(a.name)} (${formatBytes(a.size)})</span>`).join('')}
            </div>
            ${refusalNoteHtml}
          </div>
          <div style="display: flex; align-items: center; gap: 6px;">
            ${statusHtml}
            <button class="btn btn-danger btn-sm btn-cancel-outbox" data-id="${escapeHtml(msg.id)}">Remove</button>
          </div>
        `;
        outboxList.appendChild(li);
      });

      outboxList.querySelectorAll('.btn-cancel-outbox').forEach((btn) => {
        btn.addEventListener('click', async (e) => {
          const id = e.currentTarget.dataset.id;
          await api(`/api/outbox/${encodeURIComponent(id)}`, { method: 'DELETE' });
          appendLog('info', `Removed outbox message ${id}`);
          await loadOutbox();
        });
      });
    } catch (err) {
      appendLog('error', 'Failed loading outbox', err.message);
    }
  }

  async function loadInbox() {
    try {
      const res = await api('/api/inbox');
      const messages = await res.json();
      inboxCount.textContent = messages.length;
      bStatInbox.textContent = `Inbox: ${messages.length}`;

      inboxList.innerHTML = '';
      if (messages.length === 0) {
        inboxList.innerHTML = '<li class="empty-state">No messages received yet.</li>';
        return;
      }

      const previews = await Promise.all(messages.map(m => getPrincipalPreview('inbox', m)));
      messages.forEach((msg, idx) => {
        const li = document.createElement('li');
        li.className = 'list-item';
        const subj = previews[idx].subject;
        const note = previews[idx].text;
        li.innerHTML = `
          <div style="flex: 1;">
            <div class="list-item-title">${escapeHtml(msg.id)}: ${escapeHtml(subj)}</div>
            <div class="list-item-sub">Received ${new Date(msg.accepted_at || msg.created_at).toLocaleTimeString()} ${note ? `• "${escapeHtml(note)}"` : ''}</div>
            <div style="margin-top: 4px;">
              ${(msg.attachments || []).map(a => `
                <a href="/api/inbox/${encodeURIComponent(msg.id)}/attachments/${encodeURIComponent(a.name)}"
                   class="attachment-badge" download style="color: var(--primary); text-decoration: none;">
                  📥 ${escapeHtml(a.name)} (${formatBytes(a.size)})
                </a>
              `).join('')}
            </div>
          </div>
          <span class="badge badge-connected" style="font-size: 11px;">Accepted</span>
        `;
        inboxList.appendChild(li);
      });
    } catch (err) {
      appendLog('error', 'Failed loading inbox', err.message);
    }
  }

  // --- Create Message ---
  createMsgForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const subject = msgSubject.value.trim();
    const text = msgText.value.trim();
    const checked = Array.from(document.querySelectorAll('input[name="attach_doc"]:checked')).map(el => el.value);

    const payload = { subject, text, timestamp: new Date().toISOString() };

    try {
      const res = await api('/api/outbox', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ payload, documents: checked })
      });
      if (res.ok) {
        const created = await res.json();
        appendLog('info', `Created outbox message: ${created.id}`);
        msgSubject.value = '';
        msgText.value = '';
        document.querySelectorAll('input[name="attach_doc"]').forEach(el => el.checked = false);
        await loadOutbox();

        // Trigger automatic sync
        if (umaiSession) {
          umaiSession.reconcile();
        }
      }
    } catch (err) {
      appendLog('error', 'Failed to create message', err.message);
    }
  });

  // --- Live mTLS Relay Adapter ---
  let _quickRefreshTimer = null;
  function scheduleQuickRefresh() {
    if (_quickRefreshTimer) return;
    _quickRefreshTimer = setTimeout(async () => {
      _quickRefreshTimer = null;
      if (isAuthenticated) {
        await loadOutbox();
        await loadInbox();
      }
    }, 250);
  }

  function createUmaiRelayAdapter() {
    return UMAI.createHttpRelayAdapter({
      baseUrl: '/api',
      onUnauthorized() {
        isAuthenticated = false;
        showAuth();
      }
    });
  }

  // --- Initialize UMAI Relay ---
  function initUmaiSession(peerOrigin) {
    if (umaiSession) {
      umaiSession.stop();
    }

    const relay = createUmaiRelayAdapter();

    umaiSession = new UMAI.UmaiRelay({
      peerOrigin: peerOrigin,
      role: 'host',
      iframe: peerIframe,
      relay: relay,
      onStatusChange({ state }) {
        connBadge.className = `badge badge-${state}`;
        connBadge.textContent = state.charAt(0).toUpperCase() + state.slice(1);
      },
      onLog({ level, message, details }) {
        appendLog(level, message, details);
      },
      onError(err) {
        appendLog('error', 'Relay Error:', err.message);
      },
      onTransfer({ direction, bytes, seq }) {
        appendLog('info', `${direction === 'incoming' ? '📥' : '📤'} TLS frame #${seq} (${formatBytes(bytes)})`);
        scheduleQuickRefresh();
      }
    });

    // When iframe fires load event, host initiates handshake
    if (!peerIframe._loadBound) {
      peerIframe._loadBound = true;
      peerIframe.addEventListener('load', () => {
        if (peerIframe.src && peerIframe.src !== 'about:blank') {
          appendLog('info', 'Iframe load event detected; starting UMAI session');
          if (umaiSession) umaiSession.start();
        }
      });
    }

    umaiSession.start();
  }

  btnSync.addEventListener('click', () => {
    if (umaiSession) {
      appendLog('info', 'Manual synchronization requested');
      umaiSession.reconcile(true);
    }
  });

  function formatBytes(bytes) {
    if (!bytes || bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
  }

  function escapeHtml(str) {
    if (!str) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  // Start
  checkAuth();
})();
