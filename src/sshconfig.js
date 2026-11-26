'use strict';
// Offline OpenSSH config parser and security analyzer. Zero dependencies, zero network calls.

function splitDirective(line) {
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith('#')) return null;
  // OpenSSH accepts Key Value or Key=Value
  const m = trimmed.match(/^([A-Za-z][A-Za-z0-9_-]*)(?:\s*=\s*|\s+)(.*)$/);
  if (!m) return null;
  let val = m[2].trim();
  // Strip trailing inline comment only if preceded by whitespace and not quoted
  if (!val.startsWith('"')) {
    const hashIdx = val.search(/\s+#/);
    if (hashIdx >= 0) val = val.slice(0, hashIdx).trim();
  }
  return { key: m[1], keyLower: m[1].toLowerCase(), value: val };
}

function isWildcardPattern(pattern) {
  return pattern === '*' || pattern.split(/\s+/).includes('*');
}

function looksLikeIpOrFqdn(host) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes('.') || host.includes(':');
}

function parseSshConfig(input, fileName = 'ssh_config') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const rawLines = text.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');

  const hosts = [];
  const includes = [];
  let current = null;

  function ensureGlobalBlock(lineNo) {
    if (!current) {
      current = {
        index: hosts.length + 1,
        line: lineNo,
        kind: 'Global',
        pattern: '(global)',
        aliases: ['(global)'],
        isWildcard: false,
        options: [],
        hostName: '',
        user: '',
        port: '',
        identityFiles: [],
        identitiesOnly: '',
        proxyJump: '',
        proxyCommand: '',
        forwardAgent: '',
        forwardX11: '',
        strictHostKeyChecking: '',
        userKnownHostsFile: '',
        permitRootLogin: '',
        passwordAuthentication: '',
        forwards: [],
        findings: [],
        errorCount: 0,
        warningCount: 0,
        status: 'ok',
      };
      hosts.push(current);
    }
  }

  for (let i = 0; i < rawLines.length; i += 1) {
    const lineNo = i + 1;
    const d = splitDirective(rawLines[i]);
    if (!d) continue;

    if (d.keyLower === 'include') {
      includes.push({ line: lineNo, path: d.value });
      continue;
    }

    if (d.keyLower === 'host' || d.keyLower === 'match') {
      const aliases = d.value.split(/\s+/).filter(Boolean);
      current = {
        index: hosts.length + 1,
        line: lineNo,
        kind: d.keyLower === 'host' ? 'Host' : 'Match',
        pattern: d.value,
        aliases: aliases.length ? aliases : [d.value],
        isWildcard: d.keyLower === 'host' && isWildcardPattern(d.value),
        options: [],
        hostName: '',
        user: '',
        port: '',
        identityFiles: [],
        identitiesOnly: '',
        proxyJump: '',
        proxyCommand: '',
        forwardAgent: '',
        forwardX11: '',
        strictHostKeyChecking: '',
        userKnownHostsFile: '',
        permitRootLogin: '',
        passwordAuthentication: '',
        forwards: [],
        findings: [],
        errorCount: 0,
        warningCount: 0,
        status: 'ok',
      };
      hosts.push(current);
      continue;
    }

    ensureGlobalBlock(lineNo);
    current.options.push({ line: lineNo, key: d.key, value: d.value });

    switch (d.keyLower) {
      case 'hostname':
        if (!current.hostName) current.hostName = d.value;
        break;
      case 'user':
        if (!current.user) current.user = d.value;
        break;
      case 'port':
        if (!current.port) current.port = d.value;
        break;
      case 'identityfile':
        current.identityFiles.push({ line: lineNo, path: d.value });
        break;
      case 'identitiesonly':
        if (!current.identitiesOnly) current.identitiesOnly = d.value.toLowerCase();
        break;
      case 'proxyjump':
        if (!current.proxyJump) current.proxyJump = d.value;
        break;
      case 'proxycommand':
        if (!current.proxyCommand) current.proxyCommand = d.value;
        break;
      case 'forwardagent':
        if (!current.forwardAgent) current.forwardAgent = d.value.toLowerCase();
        break;
      case 'forwardx11':
        if (!current.forwardX11) current.forwardX11 = d.value.toLowerCase();
        break;
      case 'stricthostkeychecking':
        if (!current.strictHostKeyChecking) current.strictHostKeyChecking = d.value.toLowerCase();
        break;
      case 'userknownhostsfile':
        if (!current.userKnownHostsFile) current.userKnownHostsFile = d.value;
        break;
      case 'permitrootlogin':
        if (!current.permitRootLogin) current.permitRootLogin = d.value.toLowerCase();
        break;
      case 'passwordauthentication':
        if (!current.passwordAuthentication) current.passwordAuthentication = d.value.toLowerCase();
        break;
      case 'localforward':
      case 'remoteforward':
      case 'dynamicforward': {
        const parts = d.value.split(/\s+/);
        current.forwards.push({
          line: lineNo,
          host: current.pattern,
          type: d.key,
          spec: d.value,
          bindAddr: parts[0] || d.value,
          targetAddr: parts.slice(1).join(' ') || '(SOCKS)',
        });
        break;
      }
      default:
    }
  }

  // Build alias lookup for ProxyJump resolution
  const definedAliases = new Set();
  for (const h of hosts) {
    for (const a of h.aliases) {
      if (!a.includes('*') && !a.includes('?') && a !== '(global)') definedAliases.add(a);
    }
  }

  const hops = [];
  const forwards = [];
  const findings = [];

  function addFinding(hostObj, severity, category, rule, line, message) {
    const f = { severity, category, rule, line, host: hostObj.pattern, message };
    findings.push(f);
    hostObj.findings.push(f);
    if (severity === 'error') hostObj.errorCount += 1;
    else hostObj.warningCount += 1;
    hostObj.status = hostObj.errorCount > 0 ? 'error' : (hostObj.warningCount > 0 ? 'warning' : 'ok');
  }

  for (const h of hosts) {
    for (const fw of h.forwards) forwards.push(fw);

    // ProxyJump hops (comma-separated chain supported by OpenSSH)
    if (h.proxyJump && h.proxyJump.toLowerCase() !== 'none') {
      const chain = h.proxyJump.split(',').map((s) => s.trim()).filter(Boolean);
      const jumpOpt = h.options.find((o) => o.key.toLowerCase() === 'proxyjump');
      const jumpLine = jumpOpt ? jumpOpt.line : h.line;
      let prev = h.pattern;
      for (let idx = 0; idx < chain.length; idx += 1) {
        const hopRaw = chain[idx];
        const hopAlias = hopRaw.replace(/^[^@]+@/, '').replace(/:\d+$/, '');
        const resolved = definedAliases.has(hopAlias);
        hops.push({
          line: jumpLine,
          source: prev,
          jumpTarget: hopRaw,
          via: 'ProxyJump',
          resolved: resolved || looksLikeIpOrFqdn(hopAlias),
          step: idx + 1,
        });
        if (!resolved && !looksLikeIpOrFqdn(hopAlias)) {
          addFinding(h, 'warning', 'topology', 'proxyjump-unresolved', jumpLine, `ProxyJump target "${hopRaw}" on Host "${h.pattern}" is not defined in this config.`);
        }
        prev = hopAlias;
      }
    } else if (h.proxyCommand && h.proxyCommand.toLowerCase() !== 'none') {
      const cmdOpt = h.options.find((o) => o.key.toLowerCase() === 'proxycommand');
      hops.push({
        line: cmdOpt ? cmdOpt.line : h.line,
        source: h.pattern,
        jumpTarget: h.proxyCommand,
        via: 'ProxyCommand',
        resolved: true,
        step: 1,
      });
    }

    // Security checks
    if (h.strictHostKeyChecking === 'no' || h.strictHostKeyChecking === 'off') {
      const opt = h.options.find((o) => o.key.toLowerCase() === 'stricthostkeychecking');
      addFinding(h, 'error', 'security', 'strict-host-key-disabled', opt ? opt.line : h.line, `StrictHostKeyChecking is disabled ("${h.strictHostKeyChecking}") on "${h.pattern}", exposing connections to MITM attacks.`);
    }

    if (h.userKnownHostsFile && (/\/dev\/null/i.test(h.userKnownHostsFile) || h.userKnownHostsFile.toLowerCase() === 'none')) {
      const opt = h.options.find((o) => o.key.toLowerCase() === 'userknownhostsfile');
      addFinding(h, 'error', 'security', 'user-known-hosts-null', opt ? opt.line : h.line, `UserKnownHostsFile is set to "${h.userKnownHostsFile}" on "${h.pattern}", disabling host key verification.`);
    }

    if (h.forwardAgent === 'yes') {
      const opt = h.options.find((o) => o.key.toLowerCase() === 'forwardagent');
      const sev = h.isWildcard ? 'error' : 'warning';
      addFinding(h, sev, 'security', 'forward-agent-enabled', opt ? opt.line : h.line, `ForwardAgent yes on "${h.pattern}" exposes your local SSH agent socket to remote hosts${h.isWildcard ? ' globally' : ''}.`);
    }

    if (h.isWildcard && h.user.toLowerCase() === 'root') {
      const opt = h.options.find((o) => o.key.toLowerCase() === 'user');
      addFinding(h, 'error', 'security', 'wildcard-root-login', opt ? opt.line : h.line, `Wildcard Host "${h.pattern}" defaults to "User root". Use a non-root user per host instead.`);
    }

    if (h.permitRootLogin === 'yes') {
      const opt = h.options.find((o) => o.key.toLowerCase() === 'permitrootlogin');
      addFinding(h, 'error', 'security', 'wildcard-root-login', opt ? opt.line : h.line, `PermitRootLogin yes allows direct root SSH login on "${h.pattern}".`);
    }

    if (h.passwordAuthentication === 'yes') {
      const opt = h.options.find((o) => o.key.toLowerCase() === 'passwordauthentication');
      addFinding(h, 'warning', 'security', 'password-auth-enabled', opt ? opt.line : h.line, `PasswordAuthentication yes on "${h.pattern}" allows password brute-force attempts.`);
    }

    if (h.forwardX11 === 'yes') {
      const opt = h.options.find((o) => o.key.toLowerCase() === 'forwardx11');
      addFinding(h, 'warning', 'security', 'forward-x11-enabled', opt ? opt.line : h.line, `ForwardX11 yes on "${h.pattern}" expands attack surface if the remote host is compromised.`);
    }

    if (h.identityFiles.length > 0 && h.identitiesOnly !== 'yes') {
      addFinding(h, 'warning', 'hardening', 'missing-identities-only', h.identityFiles[0].line, `IdentityFile set on "${h.pattern}" without "IdentitiesOnly yes"; SSH may try unrelated keys from the agent.`);
    }
  }

  const errorCount = findings.filter((f) => f.severity === 'error').length;
  const warningCount = findings.filter((f) => f.severity === 'warning').length;
  const securityCount = findings.filter((f) => f.category === 'security').length;
  const identityCount = hosts.reduce((acc, h) => acc + h.identityFiles.length, 0);

  return {
    fileName,
    totalLines: rawLines.length,
    includes,
    hosts,
    hops,
    forwards,
    findings,
    stats: {
      hostCount: hosts.length,
      hopCount: hops.length,
      forwardCount: forwards.length,
      identityCount,
      includeCount: includes.length,
      securityCount,
      errorCount,
      warningCount,
    },
  };
}

function buildAuditMarkdown(entries) {
  const lines = [
    '# SSH Security & Jump-Host Audit',
    '',
    `Generated offline by SSH Config & Host Viewer (${entries.length} config${entries.length === 1 ? '' : 's'}).`,
    '',
    '| File | Hosts | ProxyJump Hops | Port Forwards | IdentityFiles | Errors | Warnings |',
    '| --- | ---: | ---: | ---: | ---: | ---: | ---: |',
  ];
  for (const e of entries) {
    const s = e.parsed.stats;
    lines.push(`| ${e.fileName} | ${s.hostCount} | ${s.hopCount} | ${s.forwardCount} | ${s.identityCount} | ${s.errorCount} | ${s.warningCount} |`);
  }
  lines.push('');
  for (const e of entries) {
    lines.push(`## ${e.fileName}`);
    lines.push('');
    if (!e.parsed.findings.length) {
      lines.push('All static SSH security and hardening checks passed.');
      lines.push('');
      continue;
    }
    lines.push('| Severity | Category | Rule | Line | Host | Message |');
    lines.push('| --- | --- | --- | ---: | --- | --- |');
    for (const f of e.parsed.findings) {
      lines.push(`| ${f.severity.toUpperCase()} | ${f.category} | \`${f.rule}\` | ${f.line} | \`${f.host}\` | ${f.message.replace(/\|/g, '\\|')} |`);
    }
    lines.push('');
  }
  return lines.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const lines = [
    '# SSH Config Comparison Report',
    '',
    `Comparing **${leftName}** (baseline) against **${rightName}** (target).`,
    '',
    '## Summary',
    '',
    '| Metric | Baseline | Target | Delta |',
    '| --- | ---: | ---: | ---: |',
    `| Hosts | ${left.stats.hostCount} | ${right.stats.hostCount} | ${right.stats.hostCount - left.stats.hostCount} |`,
    `| ProxyJump Hops | ${left.stats.hopCount} | ${right.stats.hopCount} | ${right.stats.hopCount - left.stats.hopCount} |`,
    `| Port Forwards | ${left.stats.forwardCount} | ${right.stats.forwardCount} | ${right.stats.forwardCount - left.stats.forwardCount} |`,
    `| Errors | ${left.stats.errorCount} | ${right.stats.errorCount} | ${right.stats.errorCount - left.stats.errorCount} |`,
    `| Warnings | ${left.stats.warningCount} | ${right.stats.warningCount} | ${right.stats.warningCount - left.stats.warningCount} |`,
    '',
    '## Host Changes',
    '',
    '| Host | Baseline HostName / Jump | Target HostName / Jump | Change |',
    '| --- | --- | --- | --- |',
  ];

  const lMap = new Map(left.hosts.map((h) => [h.pattern, h]));
  const rMap = new Map(right.hosts.map((h) => [h.pattern, h]));
  const allHosts = [...new Set([...lMap.keys(), ...rMap.keys()])].sort();
  const desc = (h) => (h ? `${h.hostName || '(default)'}${h.proxyJump ? ` via ${h.proxyJump}` : ''}` : '(absent)');
  for (const name of allHosts) {
    const a = lMap.get(name);
    const b = rMap.get(name);
    const da = desc(a);
    const db = desc(b);
    const ch = da === db ? 'unchanged' : (!a ? 'ADDED' : (!b ? 'REMOVED' : 'CHANGED'));
    lines.push(`| \`${name}\` | ${da} | ${db} | ${ch} |`);
  }

  lines.push('', '## Findings Diff', '');
  const lKeys = new Set(left.findings.map((f) => `${f.rule}:${f.host}:${f.message}`));
  const rKeys = new Set(right.findings.map((f) => `${f.rule}:${f.host}:${f.message}`));
  let anyDiff = false;
  for (const f of right.findings) {
    if (!lKeys.has(`${f.rule}:${f.host}:${f.message}`)) {
      lines.push(`- **NEW [${f.severity.toUpperCase()}]** \`${f.rule}\` on \`${f.host}\` (line ${f.line}): ${f.message}`);
      anyDiff = true;
    }
  }
  for (const f of left.findings) {
    if (!rKeys.has(`${f.rule}:${f.host}:${f.message}`)) {
      lines.push(`- **RESOLVED [${f.severity.toUpperCase()}]** \`${f.rule}\` on \`${f.host}\` (line ${f.line}): ${f.message}`);
      anyDiff = true;
    }
  }
  if (!anyDiff) lines.push('No security finding differences between the two configs.');
  lines.push('');
  return lines.join('\n');
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const header = 'index,line,host,hostname,user,port,proxy_jump,identity_files,forwards,status';
  const body = parsed.hosts.map((h) => [
    h.index,
    h.line,
    csvCell(h.pattern),
    csvCell(h.hostName),
    csvCell(h.user),
    csvCell(h.port || '22'),
    csvCell(h.proxyJump),
    csvCell(h.identityFiles.map((f) => f.path).join('; ')),
    h.forwards.length,
    csvCell(h.status),
  ].join(','));
  return [header, ...body].join('\n') + '\n';
}

function buildReportMarkdown(parsed, fileName) {
  const s = parsed.stats;
  const lines = [
    `# SSH Host & Bastion Map: ${fileName}`,
    '',
    `- **Hosts**: ${s.hostCount}`,
    `- **ProxyJump Hops**: ${s.hopCount}`,
    `- **Port Forwards**: ${s.forwardCount}`,
    `- **IdentityFiles**: ${s.identityCount}`,
    `- **Findings**: ${s.errorCount} errors, ${s.warningCount} warnings`,
    '',
    '## Bastion & ProxyJump Graph',
    '',
    '| Line | Source Host | Via | Jump Target | Resolved |',
    '| ---: | --- | --- | --- | --- |',
  ];
  if (!parsed.hops.length) {
    lines.push('| - | (no jump hosts configured) | - | - | - |');
  } else {
    for (const hop of parsed.hops) {
      lines.push(`| ${hop.line} | \`${hop.source}\` | ${hop.via} | \`${hop.jumpTarget}\` | ${hop.resolved ? 'yes' : 'no'} |`);
    }
  }
  lines.push('', '## Host Inventory', '', '| Line | Host | HostName | User | Port | ProxyJump | Status |', '| ---: | --- | --- | --- | --- | --- | --- |');
  for (const h of parsed.hosts) {
    lines.push(`| ${h.line} | \`${h.pattern}\` | \`${h.hostName || '-'}\` | ${h.user || '-'} | ${h.port || '22'} | \`${h.proxyJump || '-'}\` | ${h.status.toUpperCase()} |`);
  }
  lines.push('');
  return lines.join('\n');
}

module.exports = {
  parseSshConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildReportMarkdown,
};
