(() => {
  const state = {
    monitors: [],
    channels: [],
    notifications: [],
    authRequired: false,
    authenticated: true,
    eventSource: null,
    filterQuery: '',
    filterStatus: 'all',
    extraRulesDraft: [],
    browserStepsDraft: [],
  };

  const $ = (id) => document.getElementById(id);
  let refreshCustomSelects = () => {};

  function toast(msg, type = 'success') {
    const el = document.createElement('div');
    el.className = `toast ${type}`;
    el.textContent = msg;
    $('toast-container').appendChild(el);
    setTimeout(() => el.remove(), 3500);
  }

  async function api(url, opts = {}) {
    const res = await fetch(url, {
      headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
      ...opts,
    });
    const data = await res.json().catch(() => ({}));
    if (res.status === 401) {
      state.authenticated = false;
      renderAuthGate();
      throw new Error(data.error || 'Auth required');
    }
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function escapeHtml(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function fmtTime(iso) {
    if (!iso) return '-';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleString();
  }

  function renderAuthGate() {
    if (state.authRequired && !state.authenticated) {
      $('auth-gate').classList.remove('hidden');
      $('app-shell').classList.add('hidden');
    } else {
      $('auth-gate').classList.add('hidden');
      $('app-shell').classList.remove('hidden');
    }
    $('btn-logout').classList.toggle('hidden', !state.authRequired || !state.authenticated);
  }

  function renderStats() {
    $('stat-total').textContent = String(state.monitors.length);
    $('stat-active').textContent = String(state.monitors.filter((m) => m.enabled).length);
    $('stat-triggered').textContent = String(
      state.monitors.filter((m) => m.lastConditionMet === true).length
    );
    $('stat-notifs').textContent = String(state.notifications.length);
  }

  function getMonitorStatus(m) {
    if (!m.enabled) return 'paused';
    if (m.lastError) return 'error';
    if (m.lastConditionMet === true) return 'true';
    if (m.lastConditionMet === false) return 'false';
    return 'pending';
  }

  function renderMonitors() {
    const list = $('monitors-list');
    const empty = $('monitors-empty');
    const q = state.filterQuery.trim().toLowerCase();
    const filtered = state.monitors.filter((m) => {
      if (state.filterStatus !== 'all' && getMonitorStatus(m) !== state.filterStatus) {
        return false;
      }
      if (q && !m.name.toLowerCase().includes(q) && !m.url.toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });

    if (filtered.length === 0) {
      list.innerHTML = '';
      empty.querySelector('p').textContent =
        state.monitors.length === 0 ? 'No monitors.' : 'No matching monitors.';
      empty.classList.remove('hidden');
      return;
    }
    empty.classList.add('hidden');

    list.innerHTML = filtered
      .map((m) => {
        let statusBadge = '<span class="badge badge-muted">PENDING</span>';
        if (!m.enabled) {
          statusBadge = '<span class="badge badge-muted">PAUSED</span>';
        } else if (m.lastError) {
          const errCount = m.consecutiveErrors > 1 ? ` x${m.consecutiveErrors}` : '';
          statusBadge = `<span class="badge badge-error">ERR${errCount}</span>`;
        } else if (m.lastConditionMet === true) {
          statusBadge = '<span class="badge badge-solid">TRUE</span>';
        } else if (m.lastConditionMet === false) {
          statusBadge = '<span class="badge badge-outline">FALSE</span>';
        }

        const chNames = m.channelIds
          .map((id) => state.channels.find((c) => c.id === id)?.name)
          .filter(Boolean)
          .join(', ');

        const extraCount = (m.extraRules || []).length;
        const ruleText =
          extraCount > 0
            ? `<code>${escapeHtml(m.conditionOp)}</code> ${escapeHtml(m.conditionValue)} (+${extraCount} ${escapeHtml(m.rulesLogic || 'AND')})`
            : `<code>${escapeHtml(m.conditionOp)}</code> ${escapeHtml(m.conditionValue)}`;

        return `
          <article class="card">
            <div class="card-header">
              <div>
                <div class="card-title">${escapeHtml(m.name)}</div>
                <div class="card-url">${escapeHtml(m.url)}</div>
              </div>
              ${statusBadge}
            </div>
            <div class="card-meta">
              <div class="meta-row">
                <span class="meta-label">Inspect</span>
                <span class="meta-val"><code>${escapeHtml(m.extractMode)}</code> ${escapeHtml(m.selector || '(page)')}</span>
              </div>
              <div class="meta-row">
                <span class="meta-label">Rule</span>
                <span class="meta-val">${ruleText}</span>
              </div>
              <div class="meta-row">
                <span class="meta-label">Value</span>
                <span class="meta-val">${escapeHtml(m.lastValue ?? '-')}</span>
              </div>
              <div class="meta-row">
                <span class="meta-label">Checked</span>
                <span class="meta-val">${escapeHtml(fmtTime(m.lastCheckedAt))}${
                  m.lastStatusCode ? ` (${m.lastStatusCode})` : ''
                }</span>
              </div>
              <div class="meta-row">
                <span class="meta-label">Channels</span>
                <span class="meta-val">${escapeHtml(chNames || '-')}</span>
              </div>
              ${
                m.lastError
                  ? `<div class="error-text">ERR: ${escapeHtml(m.lastError)}</div>`
                  : ''
              }
            </div>
            <div class="card-actions">
              <button class="btn btn-secondary btn-sm" data-action="check" data-id="${m.id}">Check</button>
              <button class="btn btn-secondary btn-sm" data-action="logs" data-id="${m.id}">Logs</button>
              <button class="btn btn-secondary btn-sm" data-action="edit" data-id="${m.id}">Edit</button>
              <button class="btn btn-secondary btn-sm" data-action="clone" data-id="${m.id}">Clone</button>
              <button class="btn btn-secondary btn-sm" data-action="toggle" data-id="${m.id}">${
                m.enabled ? 'Pause' : 'Resume'
              }</button>
              <button class="btn btn-danger btn-sm" data-action="delete" data-id="${m.id}">Del</button>
            </div>
          </article>
        `;
      })
      .join('');
  }

  function renderChannels() {
    const list = $('channels-list');
    const empty = $('channels-empty');
    if (state.channels.length === 0) {
      list.innerHTML = '';
      empty.classList.remove('hidden');
      return;
    }
    empty.classList.add('hidden');

    list.innerHTML = state.channels
      .map((c) => {
        const summary = summarizeChannel(c);
        return `
          <article class="card">
            <div class="card-header">
              <div>
                <div class="card-title">${escapeHtml(c.name)}</div>
                <div class="card-url">${escapeHtml(c.type)}</div>
              </div>
              <span class="badge ${c.enabled ? 'badge-solid' : 'badge-muted'}">${
                c.enabled ? 'ON' : 'OFF'
              }</span>
            </div>
            <div class="card-meta">
              <div class="meta-row">
                <span class="meta-label">Target</span>
                <span class="meta-val">${escapeHtml(summary)}</span>
              </div>
            </div>
            <div class="card-actions">
              <button class="btn btn-secondary btn-sm" data-ch-action="test" data-id="${c.id}">Test</button>
              <button class="btn btn-secondary btn-sm" data-ch-action="edit" data-id="${c.id}">Edit</button>
              <button class="btn btn-danger btn-sm" data-ch-action="delete" data-id="${c.id}">Del</button>
            </div>
          </article>
        `;
      })
      .join('');
  }

  function summarizeChannel(c) {
    const cfg = c.config || {};
    switch (c.type) {
      case 'ntfy':
        return `${cfg.server || 'https://ntfy.sh'}/${cfg.topic || ''}`;
      case 'discord':
      case 'slack':
        return cfg.webhookUrl ? 'Webhook' : '-';
      case 'telegram':
        return cfg.chatId ? `Chat ${cfg.chatId}` : '-';
      case 'webhook':
        return String(cfg.url || '-');
      case 'email':
        return `${cfg.to || '-'} (${cfg.host || '-'})`;
      case 'web_push':
        return 'Web Push';
      default:
        return '-';
    }
  }

  function renderHistory() {
    const wrap = $('history-list');
    if (state.notifications.length === 0) {
      wrap.innerHTML = '<div class="empty-state"><p>No alerts.</p></div>';
      return;
    }

    wrap.innerHTML = `
      <table>
        <thead>
          <tr>
            <th>Time</th>
            <th>Monitor</th>
            <th>Channel</th>
            <th>Value</th>
            <th>Status</th>
            <th>Message</th>
          </tr>
        </thead>
        <tbody>
          ${state.notifications
            .map(
              (n) => `
            <tr>
              <td>${escapeHtml(fmtTime(n.sentAt))}</td>
              <td>${escapeHtml(n.monitorName)}</td>
              <td>${escapeHtml(n.channelName)} <code>${escapeHtml(n.channelType)}</code></td>
              <td><code>${escapeHtml(n.extractedValue ?? '')}</code></td>
              <td>${
                n.success
                  ? '<span class="badge badge-solid">SENT</span>'
                  : `<span class="badge badge-error" title="${escapeHtml(n.error || '')}">FAIL</span>`
              }</td>
              <td>${escapeHtml(n.message)}</td>
            </tr>
          `
            )
            .join('')}
        </tbody>
      </table>
    `;
  }

  async function refreshAll() {
    const [mRes, cRes, nRes] = await Promise.all([
      api('/api/monitors'),
      api('/api/channels'),
      api('/api/logs/notifications'),
    ]);
    state.monitors = mRes.monitors || [];
    state.channels = cRes.channels || [];
    state.notifications = nRes.logs || [];
    renderStats();
    renderMonitors();
    renderChannels();
    renderHistory();
  }

  function openModal(id) {
    $(id).classList.remove('hidden');
  }

  function closeModal(id) {
    $(id).classList.add('hidden');
  }

  function renderMonitorChannelCheckboxes(selectedIds) {
    const container = $('m-channels-boxes');
    if (state.channels.length === 0) {
      container.innerHTML = '<span class="muted">No channels configured.</span>';
      return;
    }
    container.innerHTML = state.channels
      .map(
        (c) => `
      <label class="checkbox-chip">
        <input type="checkbox" value="${escapeHtml(c.id)}" ${
          selectedIds.includes(c.id) ? 'checked' : ''
        } />
        ${escapeHtml(c.name)} <span class="muted">(${escapeHtml(c.type)})</span>
      </label>
    `
      )
      .join('');
  }

  function syncMonitorFormVisibility() {
    const extractMode = $('m-extract-mode').value;
    const conditionOp = $('m-condition-op').value;
    const fetchMode = $('m-fetch-mode').value;
    const monitorId = $('m-id').value;

    $('field-selector').classList.toggle('hidden', extractMode === 'full_text');
    $('field-fallbacks').classList.toggle('hidden', extractMode === 'full_text');
    $('field-attr-name').classList.toggle('hidden', extractMode !== 'css_attr');
    $('field-condition-value').classList.toggle(
      'hidden',
      conditionOp === 'exists' || conditionOp === 'not_exists' || conditionOp === 'changed'
    );
    $('browser-workflow-box').classList.toggle('hidden', fetchMode !== 'browser');
    $('agent-ingest-box').classList.toggle('hidden', fetchMode !== 'agent');
    $('btn-inspect-page').disabled = fetchMode === 'agent';
    $('m-agent-endpoint').textContent = monitorId
      ? `POST ${window.location.origin}/api/monitors/${monitorId}/ingest`
      : 'Save monitor first to generate ingest URL';
  }

  function renderExtraRules() {
    const container = $('m-extra-rules');
    if (state.extraRulesDraft.length === 0) {
      container.innerHTML = '';
      return;
    }
    container.innerHTML = state.extraRulesDraft
      .map(
        (r, idx) => `
      <div class="extra-rule-box" data-rule-idx="${idx}">
        <div class="extra-rule-top">
          <input type="text" data-rfield="label" placeholder="Label (e.g. S)" value="${escapeHtml(r.label || '')}" />
          <button type="button" class="icon-btn" data-remove-rule="${idx}">x</button>
        </div>
        <div class="field-row">
          <select data-rfield="extractMode" class="flex-1">
            <option value="css_text" ${r.extractMode === 'css_text' ? 'selected' : ''}>CSS Text</option>
            <option value="css_all_text" ${r.extractMode === 'css_all_text' ? 'selected' : ''}>CSS All</option>
            <option value="css_attr" ${r.extractMode === 'css_attr' ? 'selected' : ''}>CSS Attr</option>
            <option value="css_count" ${r.extractMode === 'css_count' ? 'selected' : ''}>CSS Count</option>
            <option value="script_json" ${r.extractMode === 'script_json' ? 'selected' : ''}>Script JSON</option>
            <option value="json_path" ${r.extractMode === 'json_path' ? 'selected' : ''}>JSON Path</option>
            <option value="regex" ${r.extractMode === 'regex' ? 'selected' : ''}>Regex</option>
            <option value="full_text" ${r.extractMode === 'full_text' ? 'selected' : ''}>Full Text</option>
          </select>
          <select data-rfield="transform" class="w-110">
            <option value="trim" ${r.transform === 'trim' ? 'selected' : ''}>Trim</option>
            <option value="number" ${r.transform === 'number' ? 'selected' : ''}>Number</option>
            <option value="lowercase" ${r.transform === 'lowercase' ? 'selected' : ''}>Lower</option>
            <option value="none" ${r.transform === 'none' ? 'selected' : ''}>None</option>
          </select>
        </div>
        <input type="text" data-rfield="selector" placeholder="Selector / Path / Regex" value="${escapeHtml(r.selector || '')}" />
        <div class="field-row">
          <select data-rfield="conditionOp" class="flex-1">
            <option value="contains" ${r.conditionOp === 'contains' ? 'selected' : ''}>Contains</option>
            <option value="not_contains" ${r.conditionOp === 'not_contains' ? 'selected' : ''}>Not Contains</option>
            <option value="equals" ${r.conditionOp === 'equals' ? 'selected' : ''}>Equals</option>
            <option value="not_equals" ${r.conditionOp === 'not_equals' ? 'selected' : ''}>Not Equals</option>
            <option value="lt" ${r.conditionOp === 'lt' ? 'selected' : ''}>&lt;</option>
            <option value="lte" ${r.conditionOp === 'lte' ? 'selected' : ''}>&lt;=</option>
            <option value="gt" ${r.conditionOp === 'gt' ? 'selected' : ''}>&gt;</option>
            <option value="gte" ${r.conditionOp === 'gte' ? 'selected' : ''}>&gt;=</option>
            <option value="regex" ${r.conditionOp === 'regex' ? 'selected' : ''}>Regex</option>
            <option value="exists" ${r.conditionOp === 'exists' ? 'selected' : ''}>Exists</option>
            <option value="not_exists" ${r.conditionOp === 'not_exists' ? 'selected' : ''}>Not Exists</option>
            <option value="changed" ${r.conditionOp === 'changed' ? 'selected' : ''}>Changed</option>
          </select>
          <input type="text" data-rfield="conditionValue" class="flex-1" placeholder="Target" value="${escapeHtml(r.conditionValue || '')}" />
        </div>
      </div>
    `
      )
      .join('');
    refreshCustomSelects();
  }

  function readExtraRulesFromDom() {
    return Array.from($('m-extra-rules').querySelectorAll('.extra-rule-box')).map((box) => {
      const get = (f) => box.querySelector(`[data-rfield="${f}"]`).value;
      return {
        label: get('label').trim() || undefined,
        extractMode: get('extractMode'),
        selector: get('selector').trim(),
        transform: get('transform'),
        conditionOp: get('conditionOp'),
        conditionValue: get('conditionValue'),
      };
    });
  }

  function renderBrowserSteps() {
    const container = $('m-browser-steps');
    if (state.browserStepsDraft.length === 0) {
      container.innerHTML = '';
      return;
    }
    container.innerHTML = state.browserStepsDraft
      .map(
        (s, idx) => `
      <div class="extra-rule-box" data-step-idx="${idx}">
        <div class="extra-rule-top">
          <select data-sfield="action" class="flex-1">
            <option value="wait_selector" ${s.action === 'wait_selector' ? 'selected' : ''}>Wait Selector</option>
            <option value="wait_ms" ${s.action === 'wait_ms' ? 'selected' : ''}>Wait (ms)</option>
            <option value="click" ${s.action === 'click' ? 'selected' : ''}>Click</option>
            <option value="fill" ${s.action === 'fill' ? 'selected' : ''}>Fill Input</option>
            <option value="scroll" ${s.action === 'scroll' ? 'selected' : ''}>Scroll Page</option>
          </select>
          <button type="button" class="icon-btn" data-remove-step="${idx}">x</button>
        </div>
        <div class="field-row">
          <input type="text" data-sfield="selector" class="flex-1" placeholder="CSS selector" value="${escapeHtml(s.selector || '')}" />
          <input type="text" data-sfield="value" class="flex-1" placeholder="Value / ms" value="${escapeHtml(s.value || (s.timeoutMs ? String(s.timeoutMs) : ''))}" />
        </div>
      </div>
    `
      )
      .join('');
    refreshCustomSelects();
  }

  function readBrowserStepsFromDom() {
    return Array.from($('m-browser-steps').querySelectorAll('.extra-rule-box')).map((box) => {
      const action = box.querySelector('[data-sfield="action"]').value;
      const selector = box.querySelector('[data-sfield="selector"]').value.trim();
      const rawVal = box.querySelector('[data-sfield="value"]').value.trim();
      const step = { action };
      if (selector) step.selector = selector;
      if (action === 'wait_ms') {
        const ms = Number(rawVal || 1000);
        if (Number.isFinite(ms) && ms >= 50) step.timeoutMs = Math.min(15000, Math.round(ms));
      } else if (rawVal) {
        step.value = rawVal;
      }
      return step;
    });
  }

  function openMonitorModal(monitor = null) {
    $('monitor-modal-title').textContent = monitor ? `Edit: ${monitor.name}` : 'New Monitor';
    $('m-id').value = monitor?.id || '';
    $('m-name').value = monitor?.name || '';
    $('m-url').value = monitor?.url || '';
    $('m-method').value = monitor?.method || 'GET';
    $('m-headers').value =
      monitor && Object.keys(monitor.headers || {}).length > 0
        ? JSON.stringify(monitor.headers, null, 2)
        : '';
    $('m-body').value = monitor?.body || '';
    $('m-proxy-url').value = monitor?.proxyUrl || '';
    $('m-conditional-get').checked = Boolean(monitor?.useConditionalGet);
    $('m-fetch-mode').value = monitor?.fetchMode || 'http';
    $('m-intercept-url').value = monitor?.interceptUrlPattern || '';
    state.browserStepsDraft = Array.isArray(monitor?.browserSteps)
      ? monitor.browserSteps.map((s) => ({ ...s }))
      : [];
    renderBrowserSteps();
    $('m-extract-mode').value = monitor?.extractMode || 'css_text';
    $('m-selector').value = monitor?.selector || '';
    $('m-selector-fallbacks').value = Array.isArray(monitor?.selectorFallbacks)
      ? monitor.selectorFallbacks.join('\n')
      : '';
    $('m-attr-name').value = monitor?.attrName || '';
    $('m-transform').value = monitor?.transform || 'trim';
    $('m-condition-op').value = monitor?.conditionOp || 'contains';
    $('m-condition-value').value = monitor?.conditionValue || '';
    $('m-rules-logic').value = monitor?.rulesLogic || 'AND';
    state.extraRulesDraft = Array.isArray(monitor?.extraRules)
      ? monitor.extraRules.map((r) => ({ ...r }))
      : [];
    renderExtraRules();
    $('m-trigger-mode').value = monitor?.triggerMode || 'on_transition';
    $('m-interval').value = String(monitor?.intervalSeconds ?? 300);
    $('m-cooldown').value = String(monitor?.cooldownMinutes ?? 60);
    $('m-quiet-start').value = monitor?.quietHoursStart || '';
    $('m-quiet-end').value = monitor?.quietHoursEnd || '';
    $('m-jitter').value = String(monitor?.jitterPercent ?? 10);
    $('m-message-template').value = monitor?.messageTemplate || '';
    $('m-case-sensitive').checked = Boolean(monitor?.caseSensitive);
    $('m-notify-recovery').checked = Boolean(monitor?.notifyOnRecovery);
    $('m-allow-http-error').checked = Boolean(monitor?.allowHttpError);
    $('m-warn-missing').checked = Boolean(monitor?.warnOnMissingSelector);
    $('m-enabled').checked = monitor ? monitor.enabled : true;

    renderMonitorChannelCheckboxes(monitor?.channelIds || []);
    syncMonitorFormVisibility();

    $('inspect-status').textContent = 'IDLE';
    $('inspect-status').className = 'badge badge-muted';
    $('inspect-result-box').classList.add('hidden');
    $('inspect-meta-line').textContent = '';
    $('selector-candidates').innerHTML = '';
    $('selector-candidates').classList.add('hidden');
    $('preview-placeholder').classList.remove('hidden');
    $('preview-iframe').classList.add('hidden');
    $('preview-iframe').removeAttribute('srcdoc');
    $('preview-raw').classList.add('hidden');
    $('preview-raw').textContent = '';

    openModal('monitor-modal');
  }

  async function runInspect(includePreview) {
    const url = $('m-url').value.trim();
    if (!url) {
      toast('Enter URL first', 'error');
      return;
    }

    let headers = {};
    const rawHeaders = $('m-headers').value.trim();
    if (rawHeaders) {
      try {
        headers = JSON.parse(rawHeaders);
      } catch {
        toast('Invalid JSON headers', 'error');
        return;
      }
    }

    $('inspect-status').textContent = 'LOADING';
    $('inspect-status').className = 'badge badge-outline';

    try {
      const res = await api('/api/inspect', {
        method: 'POST',
        body: JSON.stringify({
          url,
          method: $('m-method').value,
          headers,
          body: $('m-body').value.trim() || null,
          fetchMode: $('m-fetch-mode').value,
          browserSteps: readBrowserStepsFromDom(),
          interceptUrlPattern: $('m-intercept-url').value.trim() || null,
          proxyUrl: $('m-proxy-url').value.trim() || null,
          extractMode: $('m-extract-mode').value,
          selector: $('m-selector').value.trim(),
          selectorFallbacks: $('m-selector-fallbacks')
            .value.split('\n')
            .map((s) => s.trim())
            .filter(Boolean),
          attrName: $('m-attr-name').value.trim() || null,
          transform: $('m-transform').value,
          conditionOp: $('m-condition-op').value,
          conditionValue: $('m-condition-value').value,
          caseSensitive: $('m-case-sensitive').checked,
          extraRules: readExtraRulesFromDom(),
          rulesLogic: $('m-rules-logic').value,
          allowHttpError: $('m-allow-http-error').checked,
          includePreview,
        }),
      });

      $('inspect-status').textContent = `${res.statusCode} | ${res.durationMs}ms`;
      $('inspect-status').className = 'badge badge-solid';

      $('inspect-result-box').classList.remove('hidden');
      $('inspect-extracted').textContent =
        res.extractedValue !== null ? res.extractedValue : '(no match)';
      $('inspect-condition-line').innerHTML = `<strong>Condition:</strong> ${
        res.conditionMet
          ? '<span class="badge badge-solid">TRUE</span>'
          : '<span class="badge badge-outline">FALSE</span>'
      } <span class="muted">${escapeHtml(res.conditionReason || '')}</span>`;
      const metaParts = [`Matches: ${res.matchCount ?? 0}`];
      if (Array.isArray(res.structuredHints) && res.structuredHints.length > 0) {
        metaParts.push(`Embedded JSON: ${res.structuredHints.join(', ')}`);
      }
      $('inspect-meta-line').textContent = metaParts.join(' | ');

      if (includePreview) {
        $('preview-placeholder').classList.add('hidden');
        if (res.previewHtml) {
          $('preview-raw').classList.add('hidden');
          $('preview-iframe').classList.remove('hidden');
          $('preview-iframe').srcdoc = res.previewHtml;
        } else {
          $('preview-iframe').classList.add('hidden');
          $('preview-raw').classList.remove('hidden');
          try {
            $('preview-raw').textContent = JSON.stringify(JSON.parse(res.rawPreview || ''), null, 2);
          } catch {
            $('preview-raw').textContent = res.rawPreview || '(empty)';
          }
        }
      }
    } catch (err) {
      $('inspect-status').textContent = 'ERR';
      $('inspect-status').className = 'badge badge-error';
      toast(err.message, 'error');
    }
  }

  window.addEventListener('message', (event) => {
    const data = event.data;
    if (!data || data.type !== 'notifme-element-selected') return;
    $('m-selector').value = data.selector || '';
    if (
      $('m-extract-mode').value === 'full_text' ||
      $('m-extract-mode').value === 'json_path' ||
      $('m-extract-mode').value === 'script_json'
    ) {
      $('m-extract-mode').value = 'css_text';
      syncMonitorFormVisibility();
    }

    const candWrap = $('selector-candidates');
    const cands = Array.isArray(data.candidates) ? data.candidates : [];
    if (cands.length > 0) {
      candWrap.innerHTML = cands
        .map(
          (c, i) => `
        <button type="button" class="candidate-btn ${i === 0 ? 'active' : ''}" data-candidate-sel="${escapeHtml(c.selector)}" title="${escapeHtml(c.selector)}">
          ${escapeHtml(c.label)}: ${escapeHtml(c.selector)}
        </button>`
        )
        .join('');
      candWrap.classList.remove('hidden');
    } else {
      candWrap.innerHTML = '';
      candWrap.classList.add('hidden');
    }

    toast(`Picked <${data.tag}>`);
    void runInspect(false);
  });

  function renderChannelFields(type, config = {}) {
    const wrap = $('channel-dynamic-fields');
    if (type === 'ntfy') {
      wrap.innerHTML = `
        <div class="field">
          <label for="cc-server">Server</label>
          <input id="cc-server" type="url" value="${escapeHtml(config.server || 'https://ntfy.sh')}" />
        </div>
        <div class="field">
          <label for="cc-topic">Topic</label>
          <input id="cc-topic" type="text" value="${escapeHtml(config.topic || '')}" placeholder="my-topic" required />
        </div>
        <div class="field">
          <label for="cc-token">Token (optional)</label>
          <input id="cc-token" type="password" value="${escapeHtml(config.token || '')}" />
        </div>
      `;
    } else if (type === 'discord' || type === 'slack') {
      wrap.innerHTML = `
        <div class="field">
          <label for="cc-webhookUrl">Webhook URL</label>
          <input id="cc-webhookUrl" type="url" value="${escapeHtml(config.webhookUrl || '')}" placeholder="https://..." required />
        </div>
      `;
    } else if (type === 'telegram') {
      wrap.innerHTML = `
        <div class="field">
          <label for="cc-botToken">Bot Token</label>
          <input id="cc-botToken" type="text" value="${escapeHtml(config.botToken || '')}" required />
        </div>
        <div class="field">
          <label for="cc-chatId">Chat ID</label>
          <input id="cc-chatId" type="text" value="${escapeHtml(config.chatId || '')}" required />
        </div>
      `;
    } else if (type === 'webhook') {
      wrap.innerHTML = `
        <div class="field">
          <label for="cc-url">URL</label>
          <input id="cc-url" type="url" value="${escapeHtml(config.url || '')}" placeholder="https://..." required />
        </div>
        <div class="field">
          <label for="cc-secret">HMAC Secret (optional)</label>
          <input id="cc-secret" type="password" value="${escapeHtml(config.secret || '')}" />
        </div>
      `;
    } else if (type === 'email') {
      wrap.innerHTML = `
        <div class="field-row">
          <div class="field flex-1">
            <label for="cc-host">SMTP Host</label>
            <input id="cc-host" type="text" value="${escapeHtml(config.host || '')}" required />
          </div>
          <div class="field w-110">
            <label for="cc-port">Port</label>
            <input id="cc-port" type="number" value="${escapeHtml(config.port || 587)}" required />
          </div>
        </div>
        <div class="field-row">
          <div class="field flex-1">
            <label for="cc-user">User</label>
            <input id="cc-user" type="text" value="${escapeHtml(config.user || '')}" />
          </div>
          <div class="field flex-1">
            <label for="cc-pass">Password</label>
            <input id="cc-pass" type="password" value="${escapeHtml(config.pass || '')}" />
          </div>
        </div>
        <div class="field-row">
          <div class="field flex-1">
            <label for="cc-from">From</label>
            <input id="cc-from" type="text" value="${escapeHtml(config.from || '')}" required />
          </div>
          <div class="field flex-1">
            <label for="cc-to">To</label>
            <input id="cc-to" type="text" value="${escapeHtml(config.to || '')}" required />
          </div>
        </div>
      `;
    } else {
      wrap.innerHTML = `<p class="muted">Targets subscribed browsers.</p>`;
    }
  }

  function readChannelConfig(type) {
    const val = (id) => ($(id) ? $(id).value.trim() : '');
    switch (type) {
      case 'ntfy':
        return { server: val('cc-server') || 'https://ntfy.sh', topic: val('cc-topic'), token: val('cc-token') || undefined };
      case 'discord':
      case 'slack':
        return { webhookUrl: val('cc-webhookUrl') };
      case 'telegram':
        return { botToken: val('cc-botToken'), chatId: val('cc-chatId') };
      case 'webhook':
        return { url: val('cc-url'), secret: val('cc-secret') || undefined };
      case 'email':
        return {
          host: val('cc-host'),
          port: Number(val('cc-port') || 587),
          user: val('cc-user') || undefined,
          pass: val('cc-pass') || undefined,
          from: val('cc-from'),
          to: val('cc-to'),
        };
      default:
        return {};
    }
  }

  function openChannelModal(channel = null) {
    $('channel-modal-title').textContent = channel ? `Edit: ${channel.name}` : 'Add Channel';
    $('c-id').value = channel?.id || '';
    $('c-name').value = channel?.name || '';
    $('c-type').value = channel?.type || 'ntfy';
    $('c-enabled').checked = channel ? channel.enabled : true;
    renderChannelFields($('c-type').value, channel?.config || {});
    openModal('channel-modal');
  }

  async function enableBrowserPush() {
    if (!('serviceWorker' in navigator) || !('PushManager' in window)) {
      toast('Requires HTTPS or localhost', 'error');
      return;
    }
    try {
      const permission = await Notification.requestPermission();
      if (permission !== 'granted') {
        toast('Permission denied', 'error');
        return;
      }
      const reg = await navigator.serviceWorker.register('/sw.js');
      const { publicKey } = await api('/api/push/vapid-public-key');
      const appServerKey = urlBase64ToUint8Array(publicKey);
      const sub = await reg.pushManager.subscribe({
        userVisibleOnly: true,
        applicationServerKey: appServerKey,
      });
      await api('/api/push/subscribe', {
        method: 'POST',
        body: JSON.stringify(sub.toJSON()),
      });
      toast('Browser Push enabled');
      await refreshAll();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  function urlBase64ToUint8Array(base64String) {
    const padding = '='.repeat((4 - (base64String.length % 4)) % 4);
    const base64 = (base64String + padding).replace(/-/g, '+').replace(/_/g, '/');
    const rawData = window.atob(base64);
    const outputArray = new Uint8Array(rawData.length);
    for (let i = 0; i < rawData.length; ++i) {
      outputArray[i] = rawData.charCodeAt(i);
    }
    return outputArray;
  }

  function connectEvents() {
    if (state.eventSource) state.eventSource.close();
    const es = new EventSource('/api/events');
    es.addEventListener('update', () => {
      void refreshAll().catch(() => {});
    });
    state.eventSource = es;
  }

  function bindEvents() {
    document.querySelectorAll('.tab').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.tab').forEach((t) => t.classList.remove('active'));
        document.querySelectorAll('.tab-panel').forEach((p) => p.classList.remove('active'));
        btn.classList.add('active');
        $(`tab-${btn.dataset.tab}`).classList.add('active');
      });
    });

    document.querySelectorAll('[data-close]').forEach((el) => {
      el.addEventListener('click', () => closeModal(el.dataset.close));
    });

    function syncThemeButton() {
      const current = document.documentElement.dataset.theme === 'light' ? 'light' : 'dark';
      $('btn-theme-toggle').textContent = current === 'light' ? 'Dark' : 'Light';
    }
    syncThemeButton();
    $('btn-theme-toggle').addEventListener('click', () => {
      const current = document.documentElement.dataset.theme === 'light' ? 'light' : 'dark';
      const next = current === 'light' ? 'dark' : 'light';
      document.documentElement.dataset.theme = next;
      try {
        localStorage.setItem('notifme_theme', next);
      } catch {}
      syncThemeButton();
    });

    $('btn-new-monitor').addEventListener('click', () => openMonitorModal());
    $('btn-new-channel').addEventListener('click', () => openChannelModal());
    $('btn-enable-push').addEventListener('click', () => void enableBrowserPush());
    $('btn-refresh-history').addEventListener('click', () => void refreshAll());

    $('m-fetch-mode').addEventListener('change', syncMonitorFormVisibility);
    $('m-extract-mode').addEventListener('change', syncMonitorFormVisibility);
    $('m-condition-op').addEventListener('change', syncMonitorFormVisibility);
    $('btn-add-step').addEventListener('click', () => {
      state.browserStepsDraft = readBrowserStepsFromDom();
      state.browserStepsDraft.push({ action: 'wait_selector', selector: '' });
      renderBrowserSteps();
    });
    $('m-browser-steps').addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-remove-step]');
      if (!btn) return;
      const idx = Number(btn.dataset.removeStep);
      state.browserStepsDraft = readBrowserStepsFromDom();
      state.browserStepsDraft.splice(idx, 1);
      renderBrowserSteps();
    });
    $('btn-inspect-page').addEventListener('click', () => void runInspect(true));
    $('btn-test-extract').addEventListener('click', () => void runInspect(false));
    $('selector-candidates').addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-candidate-sel]');
      if (!btn) return;
      $('m-selector').value = btn.dataset.candidateSel || '';
      $('selector-candidates')
        .querySelectorAll('.candidate-btn')
        .forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      void runInspect(false);
    });

    $('monitor-search').addEventListener('input', (e) => {
      state.filterQuery = e.target.value;
      renderMonitors();
    });
    $('monitor-status-filter').addEventListener('change', (e) => {
      state.filterStatus = e.target.value;
      renderMonitors();
    });
    $('btn-check-all').addEventListener('click', async () => {
      $('btn-check-all').disabled = true;
      try {
        const res = await api('/api/monitors/check-all', { method: 'POST', body: '{}' });
        toast(`Checked ${res.checked}/${res.total}`);
        await refreshAll();
      } catch (err) {
        toast(err.message, 'error');
      } finally {
        $('btn-check-all').disabled = false;
      }
    });
    $('btn-export').addEventListener('click', async () => {
      try {
        const data = await api('/api/export');
        const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = 'notifme-backup.json';
        a.click();
        URL.revokeObjectURL(url);
      } catch (err) {
        toast(err.message, 'error');
      }
    });
    $('btn-import').addEventListener('click', () => $('import-file').click());
    $('import-file').addEventListener('change', async (e) => {
      const file = e.target.files?.[0];
      if (!file) return;
      try {
        const text = await file.text();
        const res = await api('/api/import', { method: 'POST', body: text });
        toast(`Imported ${res.importedMonitors} monitors, ${res.importedChannels} channels`);
        await refreshAll();
      } catch (err) {
        toast(err.message, 'error');
      } finally {
        e.target.value = '';
      }
    });

    $('btn-add-rule').addEventListener('click', () => {
      state.extraRulesDraft = readExtraRulesFromDom();
      state.extraRulesDraft.push({
        label: `Rule ${state.extraRulesDraft.length + 2}`,
        extractMode: $('m-extract-mode').value,
        selector: '',
        transform: $('m-transform').value,
        conditionOp: $('m-condition-op').value,
        conditionValue: $('m-condition-value').value,
      });
      renderExtraRules();
    });
    $('m-extra-rules').addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-remove-rule]');
      if (!btn) return;
      const idx = Number(btn.dataset.removeRule);
      state.extraRulesDraft = readExtraRulesFromDom();
      state.extraRulesDraft.splice(idx, 1);
      renderExtraRules();
    });

    $('c-type').addEventListener('change', () => {
      renderChannelFields($('c-type').value, {});
    });

    $('login-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      $('login-error').classList.add('hidden');
      try {
        await api('/api/auth/login', {
          method: 'POST',
          body: JSON.stringify({ password: $('login-password').value }),
        });
        state.authenticated = true;
        renderAuthGate();
        await refreshAll();
        connectEvents();
      } catch (err) {
        $('login-error').textContent = err.message;
        $('login-error').classList.remove('hidden');
      }
    });

    $('btn-logout').addEventListener('click', async () => {
      await api('/api/auth/logout', { method: 'POST' });
      state.authenticated = false;
      renderAuthGate();
    });

    $('monitor-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      let headers = {};
      const rawHeaders = $('m-headers').value.trim();
      if (rawHeaders) {
        try {
          headers = JSON.parse(rawHeaders);
        } catch {
          toast('Invalid JSON headers', 'error');
          return;
        }
      }

      const channelIds = Array.from(
        $('m-channels-boxes').querySelectorAll('input[type="checkbox"]:checked')
      ).map((cb) => cb.value);

      const payload = {
        name: $('m-name').value.trim(),
        url: $('m-url').value.trim(),
        method: $('m-method').value,
        headers,
        body: $('m-body').value.trim() || null,
        fetchMode: $('m-fetch-mode').value,
        browserSteps: readBrowserStepsFromDom(),
        interceptUrlPattern: $('m-intercept-url').value.trim() || null,
        proxyUrl: $('m-proxy-url').value.trim() || null,
        useConditionalGet: $('m-conditional-get').checked,
        jitterPercent: Number($('m-jitter').value || 0),
        quietHoursStart: $('m-quiet-start').value.trim() || null,
        quietHoursEnd: $('m-quiet-end').value.trim() || null,
        warnOnMissingSelector: $('m-warn-missing').checked,
        extractMode: $('m-extract-mode').value,
        selector: $('m-selector').value.trim(),
        selectorFallbacks: $('m-selector-fallbacks')
          .value.split('\n')
          .map((s) => s.trim())
          .filter(Boolean),
        attrName: $('m-attr-name').value.trim() || null,
        transform: $('m-transform').value,
        conditionOp: $('m-condition-op').value,
        conditionValue: $('m-condition-value').value,
        caseSensitive: $('m-case-sensitive').checked,
        extraRules: readExtraRulesFromDom(),
        rulesLogic: $('m-rules-logic').value,
        triggerMode: $('m-trigger-mode').value,
        intervalSeconds: Number($('m-interval').value || 300),
        cooldownMinutes: Number($('m-cooldown').value || 60),
        notifyOnRecovery: $('m-notify-recovery').checked,
        allowHttpError: $('m-allow-http-error').checked,
        channelIds,
        messageTemplate: $('m-message-template').value.trim() || null,
        enabled: $('m-enabled').checked,
      };

      const id = $('m-id').value;
      try {
        if (id) {
          await api(`/api/monitors/${id}`, { method: 'PATCH', body: JSON.stringify(payload) });
          toast('Saved');
        } else {
          await api('/api/monitors', { method: 'POST', body: JSON.stringify(payload) });
          toast('Created');
        }
        closeModal('monitor-modal');
        await refreshAll();
      } catch (err) {
        toast(err.message, 'error');
      }
    });

    $('channel-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const type = $('c-type').value;
      const payload = {
        name: $('c-name').value.trim(),
        type,
        config: readChannelConfig(type),
        enabled: $('c-enabled').checked,
      };
      const id = $('c-id').value;
      try {
        if (id) {
          await api(`/api/channels/${id}`, { method: 'PATCH', body: JSON.stringify(payload) });
          toast('Saved');
        } else {
          await api('/api/channels', { method: 'POST', body: JSON.stringify(payload) });
          toast('Added');
        }
        closeModal('channel-modal');
        await refreshAll();
      } catch (err) {
        toast(err.message, 'error');
      }
    });

    $('monitors-list').addEventListener('click', async (e) => {
      const btn = e.target.closest('button[data-action]');
      if (!btn) return;
      const id = btn.dataset.id;
      const action = btn.dataset.action;
      const monitor = state.monitors.find((m) => m.id === id);
      if (!monitor) return;

      try {
        if (action === 'edit') {
          openMonitorModal(monitor);
        } else if (action === 'clone') {
          await api(`/api/monitors/${id}/clone`, { method: 'POST', body: '{}' });
          toast('Cloned');
          await refreshAll();
        } else if (action === 'check') {
          btn.disabled = true;
          const res = await api(`/api/monitors/${id}/check`, { method: 'POST', body: '{}' });
          toast(
            res.error
              ? `ERR: ${res.error}`
              : `${res.extractedValue ?? '(empty)'} (${res.conditionMet ? 'TRUE' : 'FALSE'})`,
            res.error ? 'error' : 'success'
          );
          await refreshAll();
        } else if (action === 'toggle') {
          await api(`/api/monitors/${id}`, {
            method: 'PATCH',
            body: JSON.stringify({ enabled: !monitor.enabled }),
          });
          await refreshAll();
        } else if (action === 'delete') {
          if (!confirm(`Delete "${monitor.name}"?`)) return;
          await api(`/api/monitors/${id}`, { method: 'DELETE' });
          toast('Deleted');
          await refreshAll();
        } else if (action === 'logs') {
          const { logs } = await api(`/api/monitors/${id}/logs`);
          $('logs-modal-title').textContent = `Logs: ${monitor.name}`;
          $('logs-modal-content').innerHTML =
            logs.length === 0
              ? '<div class="empty-state"><p>No logs.</p></div>'
              : `
                <table>
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>HTTP</th>
                      <th>ms</th>
                      <th>Value</th>
                      <th>Cond</th>
                      <th>Sent</th>
                      <th>Error</th>
                    </tr>
                  </thead>
                  <tbody>
                    ${logs
                      .map(
                        (l) => `
                      <tr>
                        <td>${escapeHtml(fmtTime(l.checkedAt))}</td>
                        <td>${l.statusCode ?? '-'}</td>
                        <td>${l.durationMs}</td>
                        <td><code>${escapeHtml(l.extractedValue ?? '')}</code></td>
                        <td>${
                          l.conditionMet
                            ? '<span class="badge badge-solid">TRUE</span>'
                            : '<span class="badge badge-muted">FALSE</span>'
                        }</td>
                        <td>${l.notified ? 'YES' : 'NO'}</td>
                        <td class="error-text">${escapeHtml(l.error ?? '')}</td>
                      </tr>
                    `
                      )
                      .join('')}
                  </tbody>
                </table>
              `;
          openModal('logs-modal');
        }
      } catch (err) {
        toast(err.message, 'error');
      } finally {
        btn.disabled = false;
      }
    });

    $('channels-list').addEventListener('click', async (e) => {
      const btn = e.target.closest('button[data-ch-action]');
      if (!btn) return;
      const id = btn.dataset.id;
      const action = btn.dataset.chAction;
      const channel = state.channels.find((c) => c.id === id);
      if (!channel) return;

      try {
        if (action === 'edit') {
          openChannelModal(channel);
        } else if (action === 'test') {
          btn.disabled = true;
          await api(`/api/channels/${id}/test`, { method: 'POST', body: '{}' });
          toast(`Test sent: ${channel.name}`);
        } else if (action === 'delete') {
          if (!confirm(`Delete "${channel.name}"?`)) return;
          await api(`/api/channels/${id}`, { method: 'DELETE' });
          toast('Deleted');
          await refreshAll();
        }
      } catch (err) {
        toast(err.message, 'error');
      } finally {
        btn.disabled = false;
      }
    });
  }

  function initCustomSelects() {
    let activeMenu = null;
    let activeTrigger = null;

    const valueDesc = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value');

    function closeMenu() {
      if (activeMenu) {
        activeMenu.remove();
        activeMenu = null;
      }
      if (activeTrigger) {
        activeTrigger.classList.remove('open');
        activeTrigger.setAttribute('aria-expanded', 'false');
        activeTrigger = null;
      }
    }

    function syncTriggerLabel(select) {
      const trigger = select._phTrigger;
      if (!trigger) return;
      const opt = select.options[select.selectedIndex] || select.options[0];
      const nextText = opt ? opt.textContent : '';
      const labelEl = trigger.querySelector('.ph-select-label');
      if (labelEl && labelEl.textContent !== nextText) {
        labelEl.textContent = nextText;
      }
    }

    function openMenu(select, trigger) {
      if (activeTrigger === trigger) {
        closeMenu();
        return;
      }
      closeMenu();

      const menu = document.createElement('div');
      menu.className = 'ph-select-menu';
      menu.setAttribute('role', 'listbox');

      Array.from(select.options).forEach((opt) => {
        const item = document.createElement('button');
        item.type = 'button';
        item.className = 'ph-select-option' + (opt.value === select.value ? ' selected' : '');
        item.setAttribute('role', 'option');
        item.setAttribute('aria-selected', opt.value === select.value ? 'true' : 'false');
        item.innerHTML = `<span>${escapeHtml(opt.textContent)}</span>${
          opt.value === select.value ? '<span class="ph-select-check">*</span>' : ''
        }`;
        item.addEventListener('click', (e) => {
          e.stopPropagation();
          const changed = select.value !== opt.value;
          select.value = opt.value;
          syncTriggerLabel(select);
          closeMenu();
          trigger.focus();
          if (changed) {
            select.dispatchEvent(new Event('change', { bubbles: true }));
          }
        });
        menu.appendChild(item);
      });

      document.body.appendChild(menu);
      const rect = trigger.getBoundingClientRect();
      const menuRect = menu.getBoundingClientRect();
      const spaceBelow = window.innerHeight - rect.bottom - 10;
      const openUp = spaceBelow < Math.min(menuRect.height, 260) && rect.top > spaceBelow;

      menu.style.minWidth = `${Math.max(rect.width, 150)}px`;
      menu.style.left = `${Math.min(rect.left, window.innerWidth - Math.max(rect.width, 150) - 8)}px`;
      if (openUp) {
        menu.style.bottom = `${window.innerHeight - rect.top + 4}px`;
      } else {
        menu.style.top = `${rect.bottom + 4}px`;
      }

      trigger.classList.add('open');
      trigger.setAttribute('aria-expanded', 'true');
      activeMenu = menu;
      activeTrigger = trigger;

      const selectedEl = menu.querySelector('.ph-select-option.selected');
      if (selectedEl) selectedEl.scrollIntoView({ block: 'nearest' });
    }

    function enhanceSelect(select) {
      if (select.dataset.phEnhanced === '1') {
        syncTriggerLabel(select);
        return;
      }
      select.dataset.phEnhanced = '1';

      const wrap = document.createElement('div');
      wrap.className = 'ph-select';
      if (select.classList.contains('toolbar-select')) {
        wrap.classList.add('toolbar-select');
      } else if (select.classList.contains('w-110')) {
        wrap.classList.add('w-110');
      } else if (select.classList.contains('flex-1')) {
        wrap.classList.add('flex-1');
      }

      select.parentNode.insertBefore(wrap, select);
      select.classList.add('ph-select-native');
      select.tabIndex = -1;

      const trigger = document.createElement('button');
      trigger.type = 'button';
      trigger.className = 'ph-select-trigger';
      trigger.setAttribute('aria-haspopup', 'listbox');
      trigger.setAttribute('aria-expanded', 'false');
      trigger.innerHTML =
        '<span class="ph-select-label"></span>' +
        '<svg class="ph-select-chevron" width="12" height="12" viewBox="0 0 12 12" fill="none">' +
        '<path d="M2.5 4.5L6 8L9.5 4.5" stroke="currentColor" stroke-width="1.5" stroke-linecap="square"/>' +
        '</svg>';

      wrap.appendChild(trigger);
      wrap.appendChild(select);
      select._phTrigger = trigger;

      // Keep custom label synced whenever code sets select.value = '...'
      if (valueDesc && valueDesc.set && valueDesc.get) {
        Object.defineProperty(select, 'value', {
          configurable: true,
          get() {
            return valueDesc.get.call(this);
          },
          set(v) {
            valueDesc.set.call(this, v);
            syncTriggerLabel(this);
          },
        });
      }

      syncTriggerLabel(select);

      trigger.addEventListener('click', (e) => {
        e.stopPropagation();
        openMenu(select, trigger);
      });

      trigger.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ' || e.key === 'ArrowDown') {
          e.preventDefault();
          openMenu(select, trigger);
        } else if (e.key === 'Escape') {
          closeMenu();
        }
      });

      select.addEventListener('change', () => syncTriggerLabel(select));
    }

    function scan() {
      document.querySelectorAll('select').forEach(enhanceSelect);
    }

    refreshCustomSelects = scan;
    scan();

    document.addEventListener('click', (e) => {
      if (activeMenu && !activeMenu.contains(e.target) && !activeTrigger?.contains(e.target)) {
        closeMenu();
      }
    });
    document.addEventListener('keydown', (e) => {
      if (activeMenu && e.key === 'Escape') closeMenu();
    });
    window.addEventListener('resize', () => {
      if (activeMenu) closeMenu();
    });
    window.addEventListener(
      'scroll',
      (e) => {
        if (!activeMenu) return;
        if (e.target === activeMenu || activeMenu.contains(e.target)) return;
        closeMenu();
      },
      true
    );
  }

  async function init() {
    bindEvents();
    initCustomSelects();
    const auth = await api('/api/auth/status');
    state.authRequired = auth.authRequired;
    state.authenticated = auth.authenticated;
    renderAuthGate();
    if (state.authenticated) {
      await refreshAll();
      connectEvents();
    }
  }

  void init();
})();
