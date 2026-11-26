# SSH Config & Host Viewer for VS Code

Inspect `ssh_config`, `*.sshconfig`, `*.ssh.conf`, `sshd_config` and `~/.ssh/config` files right in VS Code without opening an SSH connection. Infrastructure configs accumulate dozens of `Host` blocks, `ProxyJump` bastion chains, `IdentityFile` paths and port forwards where `StrictHostKeyChecking no`, `ForwardAgent yes`, `UserKnownHostsFile /dev/null` or wildcard `User root` rules are easy to miss. This extension parses OpenSSH configs locally in plain JavaScript with no network calls and no external binaries.

![SSH Config & Host Viewer showing host alias table, ProxyJump hop graph, port forwards and security findings](images/screenshot.png)

## What it opens

- `ssh_config`, `*.sshconfig`, `*.ssh.conf`, `sshd_config` and `*.sshd_config` files.
- Your local `~/.ssh/config` or any open SSH config file via the Command Palette (Inspect ~/.ssh/config or Open in SSH Config & Host Viewer).
- Nothing to install, no SSH connections made, nothing uploaded.

## The free part

- Host alias table: lists every `Host` and `Match` block with resolved `HostName`, `User`, `Port`, `IdentityFile`, `ProxyJump` and active forwarding counts.
- ProxyJump and bastion hop graph: maps every `ProxyJump` and `ProxyCommand` edge between host aliases and jump hosts, flagging unresolved aliases.
- IdentityFile and port forwarding overview: summarizes `LocalForward`, `RemoteForward` and `DynamicForward` tunnels alongside key paths and `IdentitiesOnly` settings.
- Security findings: flags `StrictHostKeyChecking no`, `UserKnownHostsFile /dev/null`, `ForwardAgent yes`, wildcard `User root` or `PermitRootLogin yes`, `PasswordAuthentication yes`, `ForwardX11 yes` and missing `IdentitiesOnly yes`.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown SSH security and jump-host audit for one config or a folder, compare two SSH config files in Markdown to spot host or security regressions, or export a Markdown bastion topology map and CSV host inventory locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Reading a 300-line `~/.ssh/config` as raw text makes it hard to trace multi-hop `ProxyJump` chains or notice that a `Host *` stanza turns on `ForwardAgent yes` globally. A local viewer puts the host table, hop graph, port forwards and security findings on one screen.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-ssh-config-viewer/](https://vscode.zovo.one/extensions/zovo-ssh-config-viewer/), browse all Zovo VS Code extensions at [vscode.zovo.one](https://vscode.zovo.one/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
