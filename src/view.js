'use strict';
// View model for SSH Config & Host Viewer: pagination, search/filter, hop graph, forwards and findings.

class SshConfigViewModel {
  constructor(parsed, name, fileSize) {
    this.parsed = parsed;
    this.name = name;
    this.fileSize = fileSize;
    this.filter = { text: '', status: '' };
    this.filtered = parsed.hosts.slice();
  }

  summary() {
    const p = this.parsed;
    const s = p.stats;
    return {
      name: this.name,
      fileSize: this.fileSize,
      totalLines: p.totalLines,
      hostCount: s.hostCount,
      hopCount: s.hopCount,
      forwardCount: s.forwardCount,
      identityCount: s.identityCount,
      securityCount: s.securityCount,
      errorCount: s.errorCount,
      warningCount: s.warningCount,
      hops: p.hops,
      forwards: p.forwards,
      findings: p.findings,
    };
  }

  totalCount() {
    return this.parsed.hosts.length;
  }

  count() {
    return this.filtered.length;
  }

  setFilter(f) {
    const text = f && typeof f.text === 'string' ? f.text.trim().toLowerCase() : '';
    const status = f && typeof f.status === 'string' ? f.status.trim() : '';
    this.filter = { text, status };
    this.filtered = this.parsed.hosts.filter((h) => {
      if (status === 'jump' && !h.proxyJump && !h.proxyCommand) return false;
      if (status === 'forward' && h.forwards.length === 0) return false;
      if (status === 'error' && h.status !== 'error') return false;
      if (status === 'warning' && h.status !== 'warning') return false;
      if (status === 'ok' && h.status !== 'ok') return false;
      if (text) {
        const hay = `${h.pattern} ${h.hostName} ${h.user} ${h.proxyJump} ${h.identityFiles.map((x) => x.path).join(' ')} ${h.line}`.toLowerCase();
        if (!hay.includes(text)) return false;
      }
      return true;
    });
    return this.filtered.length;
  }

  rows(from, limit) {
    const start = Math.max(0, Number(from) || 0);
    const n = Math.max(1, Math.min(500, Number(limit) || 100));
    return this.filtered.slice(start, start + n).map((h) => ({
      index: h.index,
      line: h.line,
      pattern: h.pattern,
      hostName: h.hostName || '-',
      user: h.user || '-',
      port: h.port || '22',
      proxyJump: h.proxyJump || (h.proxyCommand ? '(ProxyCommand)' : '-'),
      forwardsCount: h.forwards.length,
      errorCount: h.errorCount,
      warningCount: h.warningCount,
      status: h.status,
    }));
  }

  detail(index) {
    const h = this.parsed.hosts.find((x) => x.index === index) || this.parsed.hosts[0] || null;
    if (!h) return null;
    return {
      index: h.index,
      line: h.line,
      kind: h.kind,
      pattern: h.pattern,
      hostName: h.hostName || '(not set)',
      user: h.user || '(default)',
      port: h.port || '22',
      proxyJump: h.proxyJump || '(none)',
      proxyCommand: h.proxyCommand || '(none)',
      identityFiles: h.identityFiles.map((x) => x.path),
      identitiesOnly: h.identitiesOnly || '(default)',
      forwardAgent: h.forwardAgent || 'no',
      strictHostKeyChecking: h.strictHostKeyChecking || 'ask (default)',
      userKnownHostsFile: h.userKnownHostsFile || '(default)',
      forwards: h.forwards,
      options: h.options,
      status: h.status,
      findings: h.findings,
    };
  }
}

module.exports = { SshConfigViewModel };
