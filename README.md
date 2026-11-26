# WireGuard VPN Config Viewer for VS Code

Inspect `wg0.conf`, `*.wg.conf` and `*.wireguard.conf` VPN configurations right in VS Code without touching a live tunnel or uploading private keys anywhere. WireGuard configs often grow across dozens of peers, overlapping `AllowedIPs` subnets, full-tunnel `0.0.0.0/0` routes and inline `PrivateKey` or `PresharedKey` entries where a single CIDR conflict silently drops traffic. This extension parses WireGuard configs locally in plain JavaScript with zero network or cloud calls.

![WireGuard VPN Config Viewer showing Interface and Peer topology, CIDR overlap checks, masked keys and static security findings](images/screenshot.png)

## What it opens

- `wg0.conf`, `*.wg.conf` and `*.wireguard.conf` files.
- Any open WireGuard config file via the Command Palette or Explorer context menu (Open in WireGuard VPN Config Viewer).
- Nothing to install, no `wg` CLI or network access required, nothing uploaded.

## The free part

- Interface and Peer topology table: lists every `[Interface]` and `[Peer]` section with endpoints, ports, `AllowedIPs` and status in one filterable view.
- AllowedIPs CIDR overlap checker: parses IPv4 and IPv6 subnets and highlights overlapping `AllowedIPs` ranges across peers.
- Masked key display: hides `PrivateKey` and `PresharedKey` values by default with an optional local reveal toggle in the detail drawer.
- Static security findings: flags `0.0.0.0/0` and `::/0` full-tunnel routes, overlapping `AllowedIPs`, missing `PresharedKey`, inline `PrivateKey` values, missing `PersistentKeepalive` on static endpoints and invalid key or CIDR syntax.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown VPN routing and key-hygiene audit for one config or a folder, compare two WireGuard configs in Markdown for peer and `AllowedIPs` changes, or export a Markdown peer topology map (with Mermaid diagram) and CSV subnet inventory with all secret keys redacted. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Reading a 400-line `wg0.conf` as raw text exposes your `PrivateKey` during screen shares and makes it hard to spot that `10.200.10.128/25` overlaps another peer's `10.200.10.0/24` subnet. A local viewer masks keys by default and flags routing conflicts on one screen.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-wireguard-viewer/](https://vscode.zovo.one/extensions/zovo-wireguard-viewer/), browse all Zovo VS Code extensions at [vscode.zovo.one](https://vscode.zovo.one/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
