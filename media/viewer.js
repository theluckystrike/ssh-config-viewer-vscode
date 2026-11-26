/* global acquireVsCodeApi */
(function () {
  'use strict';
  const vscode = acquireVsCodeApi();
  const app = document.getElementById('app');

  let state = {
    name: '',
    summary: null,
    pageSize: 100,
    page: 0,
    total: 0,
    rows: [],
    selected: null,
    tab: 'hosts',
    req: 0,
  };

  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function post(msg) {
    state.req += 1;
    vscode.postMessage({ ...msg, req: state.req });
  }

  function fmtSize(n) {
    if (n >= 1048576) return `${(n / 1048576).toFixed(1)} MB`;
    if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${n} B`;
  }

  function renderShell() {
    const s = state.summary;
    const errChip = s.errorCount > 0 ? `<span class="chip bad"><b>Errors:</b> ${s.errorCount}</span>` : '<span class="chip"><b>Errors:</b> 0</span>';
    const warnChip = s.warningCount > 0 ? `<span class="chip warn"><b>Warnings:</b> ${s.warningCount}</span>` : '';

    app.innerHTML = `
      <div class="top">
        <div class="title">
          <span class="name">${esc(state.name)}</span>
          <span class="kind">${s.totalLines} lines · ${fmtSize(s.fileSize)} · 100% offline (zero network calls)</span>
        </div>
        <div class="summary">
          <span class="chip"><b>Hosts:</b> ${s.hostCount}</span>
          <span class="chip"><b>Jump Hops:</b> ${s.hopCount}</span>
          <span class="chip"><b>Forwards:</b> ${s.forwardCount}</span>
          <span class="chip"><b>Keys:</b> ${s.identityCount}</span>
          <span class="chip"><b>Security:</b> ${s.securityCount}</span>
          ${errChip}${warnChip}
        </div>
        <div class="toolbar">
          <input id="q" type="search" placeholder="Filter by host alias, IP, user, key or ProxyJump..." />
          <select id="statusFilter">
            <option value="">All hosts</option>
            <option value="jump">Uses ProxyJump / ProxyCommand</option>
            <option value="forward">Has port forwards</option>
            <option value="error">Errors</option>
            <option value="warning">Warnings</option>
            <option value="ok">Clean</option>
          </select>
          <button id="filterBtn" type="button">Filter</button>
          <span class="sep"></span>
          <div id="protools"></div>
        </div>
        <div class="tabs">
          <button class="tab on" data-tab="hosts" type="button">Hosts (${s.hostCount})</button>
          <button class="tab" data-tab="hops" type="button">Bastion / Jump Graph (${s.hopCount})</button>
          <button class="tab" data-tab="forwards" type="button">Port Forwards (${s.forwardCount})</button>
          <button class="tab" data-tab="findings" type="button">Findings (${s.errorCount + s.warningCount})</button>
        </div>
        <div id="hint" class="hint"></div>
      </div>
      <div class="main">
        <div id="leftPane" class="tablewrap"></div>
        <div id="detail" class="detail"><p class="muted">Select a host block to inspect its IdentityFile paths, forwards and security findings.</p></div>
      </div>
      <div class="pager">
        <button id="prev" type="button">Prev</button>
        <span id="pageInfo"></span>
        <button id="next" type="button">Next</button>
      </div>
    `;

    const q = document.getElementById('q');
    const stSel = document.getElementById('statusFilter');
    const runFilter = () => {
      state.page = 0;
      post({ type: 'filter', filter: { text: q.value, status: stSel.value } });
    };
    document.getElementById('filterBtn').addEventListener('click', runFilter);
    q.addEventListener('keydown', (e) => { if (e.key === 'Enter') runFilter(); });
    stSel.addEventListener('change', runFilter);

    document.querySelectorAll('.tab').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.tab').forEach((b) => b.classList.remove('on'));
        btn.classList.add('on');
        state.tab = btn.dataset.tab;
        renderPane();
      });
    });

    document.getElementById('prev').addEventListener('click', () => {
      if (state.page > 0) { state.page -= 1; loadPage(); }
    });
    document.getElementById('next').addEventListener('click', () => {
      if ((state.page + 1) * state.pageSize < state.total) { state.page += 1; loadPage(); }
    });
  }

  function loadPage() {
    post({ type: 'page', from: state.page * state.pageSize, n: state.pageSize });
  }

  function renderPane() {
    const left = document.getElementById('leftPane');
    const pager = document.querySelector('.pager');
    const s = state.summary;

    if (state.tab === 'hops') {
      pager.style.display = 'none';
      const rows = (s.hops || []).map((h) => `<tr>
        <td class="num">${h.line}</td>
        <td><strong><code>${esc(h.source)}</code></strong></td>
        <td><code>${esc(h.via)}</code></td>
        <td><strong><code>${esc(h.jumpTarget)}</code></strong></td>
        <td class="${h.resolved ? 'ok' : 'bad'}">${h.resolved ? 'resolved' : 'unresolved'}</td>
      </tr>`).join('');
      left.innerHTML = `<table id="grid">
        <thead><tr><th class="num">Line</th><th>Source Host</th><th>Via</th><th>Jump Target</th><th>Status</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="5" class="muted">No ProxyJump or ProxyCommand hops configured.</td></tr>'}</tbody>
      </table>`;
      return;
    }

    if (state.tab === 'forwards') {
      pager.style.display = 'none';
      const rows = (s.forwards || []).map((f) => `<tr>
        <td class="num">${f.line}</td>
        <td><strong><code>${esc(f.host)}</code></strong></td>
        <td><code>${esc(f.type)}</code></td>
        <td><code>${esc(f.bindAddr)}</code></td>
        <td><code>${esc(f.targetAddr)}</code></td>
      </tr>`).join('');
      left.innerHTML = `<table id="grid">
        <thead><tr><th class="num">Line</th><th>Host</th><th>Directive</th><th>Bind</th><th>Target</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="5" class="muted">No LocalForward, RemoteForward or DynamicForward tunnels configured.</td></tr>'}</tbody>
      </table>`;
      return;
    }

    if (state.tab === 'findings') {
      pager.style.display = 'none';
      const fRows = (s.findings || []).map((f) => `<tr>
        <td class="${f.severity === 'error' ? 'bad' : ''}">${esc(f.severity.toUpperCase())}</td>
        <td>${esc(f.category)}</td>
        <td><code>${esc(f.rule)}</code></td>
        <td class="num">${f.line}</td>
        <td><code>${esc(f.host)}</code></td>
        <td>${esc(f.message)}</td>
      </tr>`).join('');
      left.innerHTML = fRows
        ? `<table id="grid"><thead><tr><th>Severity</th><th>Category</th><th>Rule</th><th class="num">Line</th><th>Host</th><th>Finding</th></tr></thead><tbody>${fRows}</tbody></table>`
        : '<p class="muted" style="padding:12px;">All SSH security and hardening checks passed.</p>';
      return;
    }

    pager.style.display = 'flex';
    const body = state.rows.map((r) => {
      const sel = state.selected === r.index ? ' class="sel"' : '';
      const eBadge = r.errorCount ? `<span class="badge-mismatch">ERR (${r.errorCount})</span>` : '';
      const wBadge = r.warningCount ? `<span class="badge-muted">WARN (${r.warningCount})</span>` : '';
      const statusCls = r.status === 'error' ? 'bad' : (r.status === 'ok' ? 'ok' : '');
      return `<tr data-idx="${r.index}"${sel}>
        <td class="num">${r.line}</td>
        <td><strong><code>${esc(r.pattern)}</code></strong>${eBadge}${wBadge}</td>
        <td><code>${esc(r.hostName)}</code></td>
        <td><code>${esc(r.user)}</code></td>
        <td class="num">${esc(r.port)}</td>
        <td><code>${esc(r.proxyJump)}</code></td>
        <td class="${statusCls}">${esc(r.status.toUpperCase())}</td>
      </tr>`;
    }).join('');
    left.innerHTML = `<table id="grid">
      <thead><tr><th class="num">Line</th><th>Host Alias</th><th>HostName</th><th>User</th><th class="num">Port</th><th>ProxyJump</th><th>Status</th></tr></thead>
      <tbody>${body || '<tr><td colspan="7" class="muted">No matching hosts.</td></tr>'}</tbody>
    </table>`;

    left.querySelectorAll('tbody tr[data-idx]').forEach((tr) => {
      tr.addEventListener('click', () => {
        const idx = Number(tr.dataset.idx);
        state.selected = idx;
        left.querySelectorAll('tbody tr').forEach((row) => row.classList.toggle('sel', Number(row.dataset.idx) === idx));
        post({ type: 'detail', index: idx });
      });
    });

    const pages = Math.max(1, Math.ceil(state.total / state.pageSize));
    document.getElementById('pageInfo').textContent = `Page ${state.page + 1} of ${pages} (${state.total} hosts)`;
    document.getElementById('prev').disabled = state.page <= 0;
    document.getElementById('next').disabled = (state.page + 1) * state.pageSize >= state.total;
  }

  function renderDetail(d) {
    const el = document.getElementById('detail');
    if (!d) {
      el.innerHTML = '<p class="muted">No host selected.</p>';
      return;
    }
    const pairs = [
      ['Line', d.line],
      ['Host Pattern', d.pattern],
      ['HostName', d.hostName],
      ['User', d.user],
      ['Port', d.port],
      ['ProxyJump', d.proxyJump],
      ['IdentityFile', d.identityFiles.length ? d.identityFiles.join(', ') : '(default)'],
      ['IdentitiesOnly', d.identitiesOnly],
      ['ForwardAgent', d.forwardAgent],
      ['StrictHostKeyChecking', d.strictHostKeyChecking],
      ['UserKnownHostsFile', d.userKnownHostsFile],
    ];
    const rows = pairs.map(([k, v]) => `<tr><td><strong>${esc(k)}</strong></td><td><code>${esc(v)}</code></td></tr>`).join('');
    const fItems = (d.findings || []).map((f) => `<li class="${f.severity === 'error' ? 'bad' : ''}"><strong>[${esc(f.severity.toUpperCase())}] ${esc(f.rule)}:</strong> ${esc(f.message)}</li>`).join('');
    const fwRows = (d.forwards || []).map((f) => `<tr><td><code>${esc(f.type)}</code></td><td><code>${esc(f.spec)}</code></td></tr>`).join('');

    el.innerHTML = `
      <div class="dhead"><strong>Line ${d.line}: ${esc(d.pattern)}</strong><span class="muted">${esc(d.kind)}</span></div>
      <table class="splits"><thead><tr><th>Property</th><th>Value</th></tr></thead><tbody>${rows}</tbody></table>
      ${fItems ? `<div class="attr-head"><strong>Findings (${d.findings.length})</strong></div><ul class="findings-list">${fItems}</ul>` : ''}
      ${fwRows ? `<div class="attr-head"><strong>Port Forwards (${d.forwards.length})</strong></div><table class="splits"><thead><tr><th>Type</th><th>Rule</th></tr></thead><tbody>${fwRows}</tbody></table>` : ''}
    `;
  }

  window.addEventListener('message', (ev) => {
    const m = ev.data;
    if (!m || typeof m !== 'object') return;
    switch (m.type) {
      case 'init':
        if (m.error) {
          app.innerHTML = `<div class="error"><strong>Could not open ${esc(m.name)}</strong><p>${esc(m.error)}</p></div>`;
          return;
        }
        state.name = m.name;
        state.summary = m.summary;
        state.pageSize = m.pageSize || 100;
        state.page = 0;
        renderShell();
        loadPage();
        return;
      case 'pageResult':
        state.total = m.total;
        state.rows = m.rows || [];
        renderPane();
        if (state.rows.length && state.selected == null) {
          state.selected = state.rows[0].index;
          post({ type: 'detail', index: state.selected });
        }
        return;
      case 'filterResult':
        state.total = m.count;
        document.getElementById('hint').textContent = m.count < m.total ? `Showing ${m.count} of ${m.total} hosts.` : '';
        loadPage();
        return;
      case 'detailResult':
        renderDetail(m.detail);
        return;
      case 'zovoAlso': {
        const anchor = m.anchor && document.getElementById(m.anchor);
        if (anchor && m.html) {
          const old = document.querySelector('.zovo-also');
          if (old) old.remove();
          anchor.insertAdjacentHTML('afterend', m.html);
        }
        return;
      }
      case 'hint':
        if (document.getElementById('hint')) document.getElementById('hint').textContent = m.text || '';
        return;
      default:
    }
  });

  post({ type: 'ready' });
})();
