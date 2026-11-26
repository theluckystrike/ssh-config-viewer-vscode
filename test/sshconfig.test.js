'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseSshConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildReportMarkdown,
} = require('../src/sshconfig');
const { SshConfigViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

test('parses sample prod.sshconfig with hosts, ProxyJump hops, forwards and security findings', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'prod.sshconfig'));
  const parsed = parseSshConfig(buf, 'prod.sshconfig');
  assert.equal(parsed.stats.hostCount, 6);
  assert.equal(parsed.stats.hopCount, 3);
  assert.equal(parsed.stats.forwardCount, 3);
  const rules = new Set(parsed.findings.map((f) => f.rule));
  assert.ok(rules.has('strict-host-key-disabled'));
  assert.ok(rules.has('user-known-hosts-null'));
  assert.ok(rules.has('forward-agent-enabled'));
  assert.ok(rules.has('wildcard-root-login'));
  assert.ok(rules.has('missing-identities-only'));
});

test('passes clean hardened SSH config with zero findings', () => {
  const clean = [
    'Host bastion',
    '  HostName 203.0.113.5',
    '  User ops',
    '  IdentityFile ~/.ssh/id_ed25519',
    '  IdentitiesOnly yes',
    '',
    'Host web-1',
    '  HostName 10.0.0.10',
    '  User deploy',
    '  ProxyJump bastion',
    '  IdentityFile ~/.ssh/id_ed25519',
    '  IdentitiesOnly yes',
  ].join('\n');
  const parsed = parseSshConfig(clean, 'clean.sshconfig');
  assert.equal(parsed.findings.length, 0);
  assert.equal(parsed.hops.length, 1);
  assert.equal(parsed.hops[0].resolved, true);
});

test('SshConfigViewModel filters by jump hosts, forwards, errors and search text', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'prod.sshconfig'));
  const parsed = parseSshConfig(buf, 'prod.sshconfig');
  const vm = new SshConfigViewModel(parsed, 'prod.sshconfig', buf.length);
  assert.equal(vm.totalCount(), parsed.stats.hostCount);
  assert.equal(vm.setFilter({ text: '', status: 'jump' }), 3);
  assert.equal(vm.setFilter({ text: '', status: 'forward' }), 2);
  assert.ok(vm.setFilter({ text: '', status: 'error' }) >= 2);
  assert.equal(vm.setFilter({ text: 'bastion-prod', status: '' }), 3);
  const det = vm.detail(1);
  assert.equal(det.pattern, 'bastion-prod');
});

test('Pro report builders output audit, diff, CSV and bastion map Markdown', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'prod.sshconfig'));
  const left = parseSshConfig(buf, 'prod.sshconfig');
  const right = parseSshConfig('Host bastion-prod\n  HostName 203.0.113.10\n  User ops\n  IdentityFile ~/.ssh/id_ed25519\n  IdentitiesOnly yes\n', 'hardened.sshconfig');
  const audit = buildAuditMarkdown([{ fileName: 'prod.sshconfig', parsed: left }]);
  assert.match(audit, /SSH Security & Jump-Host Audit/);
  assert.match(audit, /strict-host-key-disabled/);
  const diff = buildDiffMarkdown('prod.sshconfig', left, 'hardened.sshconfig', right);
  assert.match(diff, /SSH Config Comparison Report/);
  assert.match(diff, /RESOLVED/);
  const csv = buildInventoryCsv(left);
  assert.match(csv, /^index,line,host,hostname,user,port,proxy_jump,identity_files,forwards,status/);
  const rep = buildReportMarkdown(left, 'prod.sshconfig');
  assert.match(rep, /Bastion & ProxyJump Graph/);
});

test('editorHtml enforces strict CSP with nonce and no unsafe-inline', () => {
  const html = editorHtml({ cspSource: 'vscode-webview://test', script: 'v.js', styleUri: 'v.css', title: 'prod.sshconfig', nonce: 'ssh456' });
  assert.match(html, /default-src 'none'/);
  assert.match(html, /script-src 'nonce-ssh456'/);
  assert.doesNotMatch(csp('vscode-webview://test', 'ssh456'), /unsafe-inline/);
});
