'use strict';
// Offline WireGuard VPN config parser, IPv4/IPv6 CIDR overlap checker, key masker and Pro report builders.
// Zero external dependencies, zero network or cloud calls.

const WG_KEY_RE = /^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$/;

function maskKey(value) {
  const s = String(value || '').trim();
  if (!s) return '[EMPTY]';
  const tail = s.length >= 4 ? s.slice(-4) : '****';
  return `[REDACTED ...${tail}]`;
}

function isValidWgKey(value) {
  return WG_KEY_RE.test(String(value || '').trim());
}

function parseIpv4(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let val = 0n;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    val = (val << 8n) + BigInt(n);
  }
  return val;
}

function parseIpv6(ip) {
  const s = ip.toLowerCase();
  if (!/^[0-9a-f:]+$/.test(s)) return null;
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  if (halves.length === 1 && left.length !== 8) return null;
  if (halves.length === 2 && left.length + right.length >= 8) return null;
  const fill = halves.length === 2 ? 8 - (left.length + right.length) : 0;
  const groups = [...left, ...Array(fill).fill('0'), ...right];
  if (groups.length !== 8) return null;
  let val = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    val = (val << 16n) + BigInt(parseInt(g, 16));
  }
  return val;
}

function parseCidr(raw) {
  const s = String(raw || '').trim();
  if (!s) return null;
  const slash = s.indexOf('/');
  const ipPart = slash === -1 ? s : s.slice(0, slash);
  const prefixStr = slash === -1 ? null : s.slice(slash + 1);
  if (ipPart.includes(':')) {
    const ip = parseIpv6(ipPart);
    if (ip === null) return null;
    const prefix = prefixStr === null ? 128 : Number(prefixStr);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) return null;
    const hostBits = BigInt(128 - prefix);
    const mask = prefix === 0 ? 0n : (((1n << 128n) - 1n) ^ ((1n << hostBits) - 1n));
    const start = ip & mask;
    const end = start | ((1n << hostBits) - 1n);
    return {
      raw: s,
      family: 6,
      prefix,
      start,
      end,
      isFullTunnel: prefix === 0,
    };
  }
  const ip = parseIpv4(ipPart);
  if (ip === null) return null;
  const prefix = prefixStr === null ? 32 : Number(prefixStr);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null;
  const hostBits = BigInt(32 - prefix);
  const mask = prefix === 0 ? 0n : (((1n << 32n) - 1n) ^ ((1n << hostBits) - 1n));
  const start = ip & mask;
  const end = start | ((1n << hostBits) - 1n);
  return {
    raw: s,
    family: 4,
    prefix,
    start,
    end,
    isFullTunnel: prefix === 0,
  };
}

function cidrsOverlap(a, b) {
  if (!a || !b || a.family !== b.family) return false;
  return a.start <= b.end && b.start <= a.end;
}

function splitList(val) {
  return String(val || '').split(',').map((s) => s.trim()).filter(Boolean);
}

function parseWireGuard(input, fileName = 'wg0.conf') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  if (!text.trim()) throw new Error('File is empty.');

  const lines = text.split(/\r?\n/);
  const sections = [];
  let current = null;
  let pendingComment = '';

  for (let i = 0; i < lines.length; i += 1) {
    const lineNum = i + 1;
    const rawLine = lines[i];
    const trimmed = rawLine.trim();
    if (!trimmed) {
      pendingComment = '';
      continue;
    }
    if (trimmed.startsWith('#') || trimmed.startsWith(';')) {
      pendingComment = trimmed.replace(/^[#;]+\s*/, '').trim();
      continue;
    }
    const secMatch = trimmed.match(/^\[([A-Za-z0-9_-]+)\]$/);
    if (secMatch) {
      current = {
        kind: secMatch[1],
        line: lineNum,
        label: pendingComment || '',
        fields: [],
      };
      sections.push(current);
      pendingComment = '';
      continue;
    }
    const eq = trimmed.indexOf('=');
    if (eq > 0 && current) {
      const key = trimmed.slice(0, eq).trim();
      let val = trimmed.slice(eq + 1).trim();
      // Strip inline comment only when preceded by whitespace and not inside a PostUp/PostDown command
      if (!/^(Pre|Post)(Up|Down)$/i.test(key)) {
        const hashIdx = val.search(/\s+#/);
        if (hashIdx >= 0) val = val.slice(0, hashIdx).trim();
      }
      current.fields.push({ key, value: val, line: lineNum });
    }
    pendingComment = '';
  }

  if (!sections.length) {
    throw new Error(`No [Interface] or [Peer] sections found in "${fileName}".`);
  }

  const rows = [];
  const routes = [];
  const findings = [];
  let interfaceCount = 0;
  let peerCount = 0;
  let fullTunnelCount = 0;
  let exposedKeyCount = 0;

  sections.forEach((sec, idx) => {
    const kindLower = sec.kind.toLowerCase();
    const isInterface = kindLower === 'interface';
    const isPeer = kindLower === 'peer';
    if (isInterface) interfaceCount += 1;
    if (isPeer) peerCount += 1;

    const map = {};
    const multi = {};
    for (const f of sec.fields) {
      const kl = f.key.toLowerCase();
      if (!multi[kl]) multi[kl] = [];
      multi[kl].push(f);
      map[kl] = f;
    }

    const rowIndex = idx + 1;
    const peerNum = isPeer ? peerCount : 0;
    const name = isInterface
      ? (sec.label || `Interface #${interfaceCount}`)
      : (isPeer ? (sec.label || `Peer #${peerNum}`) : sec.kind);

    const rowFindings = [];
    const attrs = [];
    const secrets = [];

    if (isInterface) {
      const addresses = (multi.address || []).flatMap((f) => splitList(f.value).map((cidr) => ({ cidr, line: f.line })));
      const listenPort = map.listenport ? map.listenport.value : '';
      const dns = (multi.dns || []).flatMap((f) => splitList(f.value));
      const mtu = map.mtu ? map.mtu.value : '';
      const priv = map.privatekey;

      if (priv) {
        exposedKeyCount += 1;
        secrets.push({ key: 'PrivateKey', masked: maskKey(priv.value), raw: priv.value, valid: isValidWgKey(priv.value) });
        attrs.push({ key: 'PrivateKey', value: maskKey(priv.value), isSecret: true, secretIndex: secrets.length - 1 });
        rowFindings.push({
          severity: 'warning',
          category: 'Key Hygiene',
          rule: 'exposed-private-key',
          line: priv.line,
          section: name,
          message: 'PrivateKey is stored inline in the config file; prefer loading from a 0600 key file via PostUp or a secrets manager.',
        });
        if (!isValidWgKey(priv.value)) {
          rowFindings.push({
            severity: 'error',
            category: 'Key Hygiene',
            rule: 'invalid-key-format',
            line: priv.line,
            section: name,
            message: 'PrivateKey does not match a 44-character base64 WireGuard key.',
          });
        }
      }
      if (addresses.length) attrs.push({ key: 'Address', value: addresses.map((a) => a.cidr).join(', ') });
      if (listenPort) attrs.push({ key: 'ListenPort', value: listenPort });
      if (dns.length) attrs.push({ key: 'DNS', value: dns.join(', ') });
      if (mtu) attrs.push({ key: 'MTU', value: mtu });
      for (const hook of ['preup', 'postup', 'predown', 'postdown']) {
        for (const f of (multi[hook] || [])) {
          attrs.push({ key: f.key, value: f.value });
        }
      }

      for (const a of addresses) {
        if (!parseCidr(a.cidr)) {
          rowFindings.push({
            severity: 'error',
            category: 'Routing',
            rule: 'invalid-cidr',
            line: a.line,
            section: name,
            message: `Invalid interface Address CIDR "${a.cidr}".`,
          });
        }
      }

      const detailText = [
        addresses.length ? addresses.map((a) => a.cidr).join(', ') : 'no address',
        listenPort ? `UDP/${listenPort}` : '',
        priv ? 'PrivateKey masked' : 'External key',
      ].filter(Boolean).join(' · ');

      for (const f of rowFindings) findings.push(f);
      rows.push({
        index: rowIndex,
        line: sec.line,
        kind: 'interface',
        name,
        endpoint: listenPort ? `:${listenPort}` : '(client)',
        allowedIps: addresses.map((a) => a.cidr),
        publicKey: '',
        hasPsk: false,
        keepalive: '',
        detailText,
        errorCount: rowFindings.filter((f) => f.severity === 'error').length,
        warningCount: rowFindings.filter((f) => f.severity === 'warning').length,
        status: rowFindings.some((f) => f.severity === 'error') ? 'error' : (rowFindings.length ? 'warning' : 'ok'),
        findings: rowFindings,
        attrs,
        secrets,
      });
    } else if (isPeer) {
      const pub = map.publickey;
      const psk = map.presharedkey;
      const endpoint = map.endpoint ? map.endpoint.value : '';
      const keepalive = map.persistentkeepalive ? map.persistentkeepalive.value : '';
      const allowedRaw = (multi.allowedips || []).flatMap((f) => splitList(f.value).map((cidr) => ({ cidr, line: f.line })));

      if (!pub || !pub.value) {
        rowFindings.push({
          severity: 'error',
          category: 'Key Hygiene',
          rule: 'missing-public-key',
          line: sec.line,
          section: name,
          message: `Peer "${name}" is missing a PublicKey.`,
        });
      } else {
        attrs.push({ key: 'PublicKey', value: pub.value });
        if (!isValidWgKey(pub.value)) {
          rowFindings.push({
            severity: 'error',
            category: 'Key Hygiene',
            rule: 'invalid-key-format',
            line: pub.line,
            section: name,
            message: `Peer "${name}" PublicKey does not match a 44-character base64 WireGuard key.`,
          });
        }
      }

      if (psk) {
        secrets.push({ key: 'PresharedKey', masked: maskKey(psk.value), raw: psk.value, valid: isValidWgKey(psk.value) });
        attrs.push({ key: 'PresharedKey', value: maskKey(psk.value), isSecret: true, secretIndex: secrets.length - 1 });
        if (!isValidWgKey(psk.value)) {
          rowFindings.push({
            severity: 'error',
            category: 'Key Hygiene',
            rule: 'invalid-key-format',
            line: psk.line,
            section: name,
            message: `Peer "${name}" PresharedKey does not match a 44-character base64 WireGuard key.`,
          });
        }
      } else {
        rowFindings.push({
          severity: 'warning',
          category: 'Key Hygiene',
          rule: 'missing-preshared-key',
          line: sec.line,
          section: name,
          message: `Peer "${name}" has no PresharedKey configured for post-quantum defense-in-depth.`,
        });
      }

      if (endpoint) attrs.push({ key: 'Endpoint', value: endpoint });
      if (keepalive) attrs.push({ key: 'PersistentKeepalive', value: `${keepalive}s` });
      if (endpoint && !keepalive) {
        rowFindings.push({
          severity: 'warning',
          category: 'Reliability',
          rule: 'missing-keepalive',
          line: map.endpoint.line,
          section: name,
          message: `Peer "${name}" sets Endpoint (${endpoint}) without PersistentKeepalive (recommended 25s behind NAT).`,
        });
      }

      if (allowedRaw.length) attrs.push({ key: 'AllowedIPs', value: allowedRaw.map((a) => a.cidr).join(', ') });

      for (const item of allowedRaw) {
        const parsedCidr = parseCidr(item.cidr);
        if (!parsedCidr) {
          rowFindings.push({
            severity: 'error',
            category: 'Routing',
            rule: 'invalid-cidr',
            line: item.line,
            section: name,
            message: `Peer "${name}" has invalid AllowedIPs CIDR "${item.cidr}".`,
          });
          continue;
        }
        if (parsedCidr.isFullTunnel) {
          fullTunnelCount += 1;
          rowFindings.push({
            severity: 'warning',
            category: 'Routing',
            rule: 'full-tunnel-routing',
            line: item.line,
            section: name,
            message: `Peer "${name}" routes all traffic (${item.cidr}) through the VPN tunnel.`,
          });
        }
        routes.push({
          peerIndex: rowIndex,
          peerName: name,
          line: item.line,
          cidr: item.cidr,
          family: parsedCidr.family,
          prefix: parsedCidr.prefix,
          start: parsedCidr.start,
          end: parsedCidr.end,
          isFullTunnel: parsedCidr.isFullTunnel,
          overlaps: [],
        });
      }

      const detailText = [
        allowedRaw.length ? allowedRaw.map((a) => a.cidr).join(', ') : 'no AllowedIPs',
        psk ? 'PSK set' : 'no PSK',
        keepalive ? `keepalive ${keepalive}s` : '',
      ].filter(Boolean).join(' · ');

      for (const f of rowFindings) findings.push(f);
      rows.push({
        index: rowIndex,
        line: sec.line,
        kind: 'peer',
        name,
        endpoint: endpoint || '(dynamic)',
        allowedIps: allowedRaw.map((a) => a.cidr),
        publicKey: pub ? pub.value : '',
        hasPsk: !!psk,
        keepalive,
        detailText,
        errorCount: rowFindings.filter((f) => f.severity === 'error').length,
        warningCount: rowFindings.filter((f) => f.severity === 'warning').length,
        status: rowFindings.some((f) => f.severity === 'error') ? 'error' : (rowFindings.length ? 'warning' : 'ok'),
        findings: rowFindings,
        attrs,
        secrets,
      });
    }
  });

  // Cross-peer CIDR overlap detection
  let overlapCount = 0;
  for (let i = 0; i < routes.length; i += 1) {
    for (let j = i + 1; j < routes.length; j += 1) {
      const a = routes[i];
      const b = routes[j];
      if (a.peerIndex === b.peerIndex) continue;
      if (cidrsOverlap(a, b)) {
        overlapCount += 1;
        a.overlaps.push(`${b.peerName} (${b.cidr})`);
        b.overlaps.push(`${a.peerName} (${a.cidr})`);
        const finding = {
          severity: 'error',
          category: 'Routing',
          rule: 'overlapping-allowed-ips',
          line: b.line,
          section: `${a.peerName} <-> ${b.peerName}`,
          message: `AllowedIPs overlap: "${a.cidr}" (${a.peerName}) overlaps "${b.cidr}" (${b.peerName}). WireGuard will drop or misroute conflicting packets.`,
        };
        findings.push(finding);
        const rowA = rows.find((r) => r.index === a.peerIndex);
        const rowB = rows.find((r) => r.index === b.peerIndex);
        if (rowA) { rowA.findings.push(finding); rowA.errorCount += 1; rowA.status = 'error'; }
        if (rowB) { rowB.findings.push(finding); rowB.errorCount += 1; rowB.status = 'error'; }
      }
    }
  }

  const routeViews = routes.map((rt) => ({
    line: rt.line,
    peerIndex: rt.peerIndex,
    peerName: rt.peerName,
    cidr: rt.cidr,
    family: `IPv${rt.family}`,
    isFullTunnel: rt.isFullTunnel,
    overlaps: rt.overlaps,
    status: rt.overlaps.length ? 'error' : (rt.isFullTunnel ? 'warning' : 'ok'),
  }));

  return {
    fileName,
    totalLines: lines.length,
    rows,
    routes: routeViews,
    findings,
    stats: {
      rowCount: rows.length,
      interfaceCount,
      peerCount,
      routeCount: routeViews.length,
      overlapCount,
      fullTunnelCount,
      exposedKeyCount,
      errorCount: findings.filter((f) => f.severity === 'error').length,
      warningCount: findings.filter((f) => f.severity === 'warning').length,
    },
  };
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  if (/[",\r\n]/.test(s)) return `"${s.replace(/"/g, '""')}"`;
  return s;
}

function buildAuditMarkdown(entries) {
  const lines = [
    '# WireGuard VPN Routing & Key-Hygiene Audit',
    '',
    `Generated offline for ${entries.length} config(s). PrivateKey and PresharedKey values are always redacted.`,
    '',
  ];
  for (const { fileName, parsed } of entries) {
    const s = parsed.stats;
    lines.push(`## ${fileName}`);
    lines.push('');
    lines.push(`- **Interfaces:** ${s.interfaceCount} | **Peers:** ${s.peerCount} | **AllowedIPs CIDRs:** ${s.routeCount}`);
    lines.push(`- **CIDR Overlaps:** ${s.overlapCount} | **Full-Tunnel Routes:** ${s.fullTunnelCount} | **Errors:** ${s.errorCount} | **Warnings:** ${s.warningCount}`);
    lines.push('');
    if (!parsed.findings.length) {
      lines.push('All static WireGuard routing and key-hygiene checks passed.');
      lines.push('');
    } else {
      lines.push('| Severity | Category | Rule | Line | Section | Finding |');
      lines.push('| --- | --- | --- | ---: | --- | --- |');
      for (const f of parsed.findings) {
        lines.push(`| ${f.severity.toUpperCase()} | ${f.category} | \`${f.rule}\` | ${f.line} | \`${f.section}\` | ${f.message.replace(/\|/g, '\\|')} |`);
      }
      lines.push('');
    }
  }
  return `${lines.join('\n')}\n`;
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const peerKey = (r) => r.publicKey || r.name;
  const lPeers = new Map(left.rows.filter((r) => r.kind === 'peer').map((r) => [peerKey(r), r]));
  const rPeers = new Map(right.rows.filter((r) => r.kind === 'peer').map((r) => [peerKey(r), r]));

  const added = [];
  const removed = [];
  const changed = [];

  for (const [k, rp] of rPeers.entries()) {
    const lp = lPeers.get(k);
    if (!lp) { added.push(rp); continue; }
    const diffs = [];
    if (lp.endpoint !== rp.endpoint) diffs.push(`Endpoint: \`${lp.endpoint}\` -> \`${rp.endpoint}\``);
    if (lp.allowedIps.join(', ') !== rp.allowedIps.join(', ')) diffs.push(`AllowedIPs: \`${lp.allowedIps.join(', ')}\` -> \`${rp.allowedIps.join(', ')}\``);
    if (lp.hasPsk !== rp.hasPsk) diffs.push(`PresharedKey: ${lp.hasPsk ? 'present' : 'missing'} -> ${rp.hasPsk ? 'present' : 'missing'}`);
    if (lp.keepalive !== rp.keepalive) diffs.push(`PersistentKeepalive: \`${lp.keepalive || 'none'}\` -> \`${rp.keepalive || 'none'}\``);
    if (diffs.length) changed.push({ name: rp.name, diffs });
  }
  for (const [k, lp] of lPeers.entries()) {
    if (!rPeers.has(k)) removed.push(lp);
  }

  const lines = [
    '# WireGuard Config Comparison (Keys Redacted)',
    '',
    `- **Baseline:** \`${leftName}\` (${left.stats.peerCount} peers, ${left.stats.overlapCount} overlaps, ${left.stats.errorCount} errors)`,
    `- **Current:** \`${rightName}\` (${right.stats.peerCount} peers, ${right.stats.overlapCount} overlaps, ${right.stats.errorCount} errors)`,
    '',
    `## Added Peers (${added.length})`,
    '',
  ];
  if (!added.length) lines.push('No peers added.');
  else for (const p of added) lines.push(`- **ADDED** \`${p.name}\` (${p.endpoint}) AllowedIPs: \`${p.allowedIps.join(', ')}\``);

  lines.push('', `## Removed Peers (${removed.length})`, '');
  if (!removed.length) lines.push('No peers removed.');
  else for (const p of removed) lines.push(`- **REMOVED** \`${p.name}\` (${p.endpoint}) AllowedIPs: \`${p.allowedIps.join(', ')}\``);

  lines.push('', `## Modified Peers (${changed.length})`, '');
  if (!changed.length) lines.push('No peer routing or endpoint changes.');
  else for (const c of changed) lines.push(`- **CHANGED** \`${c.name}\`: ${c.diffs.join('; ')}`);

  return `${lines.join('\n')}\n`;
}

function buildMermaidTopology(parsed) {
  const lines = ['flowchart LR'];
  const iface = parsed.rows.find((r) => r.kind === 'interface');
  const ifaceLabel = iface ? `${iface.name} (${iface.allowedIps.join(', ') || 'wg0'})` : 'WireGuard Interface';
  lines.push(`  IFACE["${ifaceLabel.replace(/"/g, "'")}"]`);
  parsed.rows.filter((r) => r.kind === 'peer').forEach((p, idx) => {
    const id = `P${idx + 1}`;
    const label = `${p.name}\\n${p.allowedIps.join(', ') || 'no CIDRs'}`.replace(/"/g, "'");
    lines.push(`  IFACE <--> ${id}["${label}"]`);
  });
  return lines.join('\n');
}

function buildPeerMapCsv(parsed) {
  const header = 'line,kind,name,endpoint,allowed_ips,has_preshared_key,keepalive_sec,status';
  const rows = parsed.rows.map((r) => [
    r.line,
    r.kind,
    r.name,
    r.endpoint,
    r.allowedIps.join('; '),
    r.hasPsk ? 'yes' : 'no',
    r.keepalive || '',
    r.status,
  ].map(csvCell).join(','));
  return `${[header, ...rows].join('\n')}\n`;
}

function buildPeerMapMarkdown(parsed, fileName) {
  const s = parsed.stats;
  const lines = [
    `# WireGuard Peer & Subnet Inventory: ${fileName}`,
    '',
    'PrivateKey and PresharedKey values are redacted in this export.',
    '',
    `- **Interfaces:** ${s.interfaceCount} | **Peers:** ${s.peerCount} | **CIDR Routes:** ${s.routeCount} | **Overlaps:** ${s.overlapCount}`,
    '',
    '## Topology',
    '',
    '```mermaid',
    buildMermaidTopology(parsed),
    '```',
    '',
    '## Peers & Subnets',
    '',
    '| Line | Kind | Name | Endpoint | AllowedIPs / Address | PSK | Keepalive | Status |',
    '| ---: | --- | --- | --- | --- | --- | --- | --- |',
  ];
  for (const r of parsed.rows) {
    lines.push(`| ${r.line} | ${r.kind} | \`${r.name}\` | \`${r.endpoint}\` | \`${r.allowedIps.join(', ') || '-'}\` | ${r.hasPsk ? 'redacted' : 'none'} | ${r.keepalive || '-'} | ${r.status.toUpperCase()} |`);
  }
  return `${lines.join('\n')}\n`;
}

module.exports = {
  parseWireGuard,
  parseCidr,
  cidrsOverlap,
  maskKey,
  isValidWgKey,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildMermaidTopology,
  buildPeerMapCsv,
  buildPeerMapMarkdown,
};
