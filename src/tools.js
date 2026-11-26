'use strict';
// Pro tools for SSH Config & Host Viewer:
//   1. auditSecurity: Offline Markdown SSH security & jump-host audit for one config or folder.
//   2. diffConfigs: Compare two SSH config files in Markdown.
//   3. exportHostInventory: Non-destructive Markdown bastion map + CSV host inventory export.
const vscode = require('vscode');
const fs = require('fs');
const path = require('path');
const {
  parseSshConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildReportMarkdown,
} = require('./sshconfig');

const SSH_CONFIG_RE = /(^(ssh_config|sshd_config|config)$|\.(sshconfig|ssh\.conf|sshd_config)$)/i;

function uniquePath(targetPath) {
  if (!fs.existsSync(targetPath)) return targetPath;
  const dir = path.dirname(targetPath);
  const ext = path.extname(targetPath);
  const base = path.basename(targetPath, ext);
  for (let i = 1; i < 10000; i += 1) {
    const cand = path.join(dir, `${base}-${i}${ext}`);
    if (!fs.existsSync(cand)) return cand;
  }
  return path.join(dir, `${base}-${Date.now()}${ext}`);
}

async function resolveTargetUri(uri, provider, openLabel = 'Select SSH config file') {
  if (uri && uri.scheme) return uri;
  if (provider && provider.active && provider.active.uri) return provider.active.uri;
  const ed = vscode.window.activeTextEditor;
  if (ed && ed.document && SSH_CONFIG_RE.test(path.basename(ed.document.uri.fsPath || ed.document.uri.path))) {
    return ed.document.uri;
  }
  const picked = await vscode.window.showOpenDialog({
    canSelectMany: false,
    openLabel,
  });
  return picked && picked[0] ? picked[0] : null;
}

function listSshConfigsInDir(dirPath, maxDepth = 4) {
  const out = [];
  function walk(dir, depth) {
    if (depth > maxDepth) return;
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return; }
    for (const e of entries) {
      if (e.name === 'node_modules' || e.name === '.git') continue;
      const full = path.join(dir, e.name);
      if (e.isFile() && SSH_CONFIG_RE.test(e.name)) out.push(full);
      else if (e.isDirectory() && depth < maxDepth) walk(full, depth + 1);
    }
  }
  walk(dirPath, 0);
  return out.sort();
}

function createTools({ provider, pro, reach }) {
  async function auditSecurity(uri, opts = {}) {
    if (!(await pro.allowed('auditSecurity', opts))) return undefined;
    const target = await resolveTargetUri(uri, provider);
    if (!target) return undefined;

    const targetPath = target.fsPath;
    const isDir = target.scheme === 'file' && fs.existsSync(targetPath) && fs.statSync(targetPath).isDirectory();
    const files = isDir ? listSshConfigsInDir(targetPath) : [targetPath];
    if (!files.length) {
      vscode.window.showInformationMessage('No SSH config files were found in this folder.');
      return undefined;
    }

    const entries = [];
    for (const f of files) {
      const buf = f === targetPath && target.scheme !== 'file'
        ? Buffer.from(await vscode.workspace.fs.readFile(target))
        : fs.readFileSync(f);
      const label = isDir ? path.relative(targetPath, f) : path.basename(f);
      entries.push({ fileName: label, parsed: parseSshConfig(buf, label) });
    }
    const md = buildAuditMarkdown(entries);
    const doc = await vscode.workspace.openTextDocument({ content: md, language: 'markdown' });
    await vscode.window.showTextDocument(doc, { preview: false });
    await pro.produced('auditSecurity');
    if (reach) reach.refresh();
    return { files: files.length, markdown: md };
  }

  async function diffConfigs(uri, opts = {}) {
    if (!(await pro.allowed('diffConfigs', opts))) return undefined;
    const left = await resolveTargetUri(uri, provider, 'Select baseline SSH config');
    if (!left) return undefined;

    let right = opts.compareUri || null;
    if (!right) {
      const picked = await vscode.window.showOpenDialog({
        canSelectMany: false,
        openLabel: 'Select second SSH config to compare',
      });
      right = picked && picked[0] ? picked[0] : null;
    }
    if (!right) return undefined;

    const leftBuf = Buffer.from(await vscode.workspace.fs.readFile(left));
    const rightBuf = Buffer.from(await vscode.workspace.fs.readFile(right));
    const leftName = path.basename(left.fsPath || left.path);
    const rightName = path.basename(right.fsPath || right.path);
    const md = buildDiffMarkdown(
      leftName,
      parseSshConfig(leftBuf, leftName),
      rightName,
      parseSshConfig(rightBuf, rightName),
    );
    const doc = await vscode.workspace.openTextDocument({ content: md, language: 'markdown' });
    await vscode.window.showTextDocument(doc, { preview: false });
    await pro.produced('diffConfigs');
    if (reach) reach.refresh();
    return { markdown: md };
  }

  async function exportHostInventory(uri, opts = {}) {
    if (!(await pro.allowed('exportHostInventory', opts))) return undefined;
    const target = await resolveTargetUri(uri, provider);
    if (!target) return undefined;

    const targetPath = target.fsPath;
    const bytes = await vscode.workspace.fs.readFile(target);
    const baseName = path.basename(targetPath);
    const parsed = parseSshConfig(Buffer.from(bytes), baseName);
    const stemRaw = baseName.replace(/[^a-zA-Z0-9._-]+/g, '_') || 'ssh_config';
    const defaultOut = uniquePath(path.join(path.dirname(targetPath), `${stemRaw}.bastion-map.md`));
    const saveUri = opts.outPath
      ? vscode.Uri.file(uniquePath(opts.outPath))
      : await vscode.window.showSaveDialog({
        defaultUri: vscode.Uri.file(defaultOut),
        filters: { 'Markdown Bastion Map': ['md'] },
        saveLabel: 'Save SSH host & bastion map',
      });
    if (!saveUri) return undefined;

    const mdPath = uniquePath(saveUri.fsPath);
    const dir = path.dirname(mdPath);
    const stem = path.basename(mdPath, '.md').replace(/\.bastion-map$/i, '');
    const csvPath = uniquePath(path.join(dir, `${stem}.hosts.csv`));

    fs.writeFileSync(mdPath, buildReportMarkdown(parsed, baseName), 'utf8');
    fs.writeFileSync(csvPath, buildInventoryCsv(parsed), 'utf8');

    const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(mdPath));
    await vscode.window.showTextDocument(doc, { preview: false });
    await pro.produced('exportHostInventory');
    if (reach) reach.refresh();
    return { files: [mdPath, csvPath], hosts: parsed.stats.hostCount };
  }

  return { auditSecurity, diffConfigs, exportHostInventory };
}

module.exports = { createTools, uniquePath, listSshConfigsInDir };
