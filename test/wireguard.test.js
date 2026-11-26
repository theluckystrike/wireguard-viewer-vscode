'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseWireGuard,
  parseCidr,
  cidrsOverlap,
  maskKey,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildMermaidTopology,
  buildPeerMapCsv,
  buildPeerMapMarkdown,
} = require('../src/wireguard');
const { WireGuardViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

test('parses sample wg0.conf and flags full-tunnel, CIDR overlap, exposed PrivateKey, missing PSK and missing keepalive', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'wg0.conf'));
  const parsed = parseWireGuard(buf, 'wg0.conf');
  assert.equal(parsed.stats.interfaceCount, 1);
  assert.equal(parsed.stats.peerCount, 2);
  assert.equal(parsed.stats.overlapCount, 3);
  assert.equal(parsed.stats.fullTunnelCount, 1);
  const rules = new Set(parsed.findings.map((f) => f.rule));
  assert.ok(rules.has('exposed-private-key'));
  assert.ok(rules.has('full-tunnel-routing'));
  assert.ok(rules.has('overlapping-allowed-ips'));
  assert.ok(rules.has('missing-preshared-key'));
  assert.ok(rules.has('missing-keepalive'));
  // PrivateKey and PresharedKey must be masked in attrs
  const iface = parsed.rows.find((r) => r.kind === 'interface');
  const privAttr = iface.attrs.find((a) => a.key === 'PrivateKey');
  assert.match(privAttr.value, /^\[REDACTED \.\.\./);
  assert.doesNotMatch(privAttr.value, /AAAAAAAAAAA/);
});

test('passes hardened clean.wg.conf with zero findings', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'clean.wg.conf'));
  const parsed = parseWireGuard(buf, 'clean.wg.conf');
  assert.equal(parsed.stats.interfaceCount, 1);
  assert.equal(parsed.stats.peerCount, 2);
  assert.equal(parsed.stats.overlapCount, 0);
  assert.equal(parsed.findings.length, 0);
});

test('CIDR overlap checker detects IPv4 and IPv6 subnet overlaps accurately', () => {
  assert.equal(cidrsOverlap(parseCidr('10.0.0.0/24'), parseCidr('10.0.0.128/25')), true);
  assert.equal(cidrsOverlap(parseCidr('10.0.0.0/24'), parseCidr('10.0.1.0/24')), false);
  assert.equal(cidrsOverlap(parseCidr('fd00::/48'), parseCidr('fd00:0:0:1::/64')), true);
  assert.equal(cidrsOverlap(parseCidr('fd00::/64'), parseCidr('fd01::/64')), false);
  assert.equal(maskKey('AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='), '[REDACTED ...AAA=]');
});

test('WireGuardViewModel filters by kind, status and search text', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'wg0.conf'));
  const parsed = parseWireGuard(buf, 'wg0.conf');
  const vm = new WireGuardViewModel(parsed, 'wg0.conf', buf.length);
  assert.equal(vm.setFilter({ text: '', status: 'interface' }), 1);
  assert.equal(vm.setFilter({ text: '', status: 'peer' }), 2);
  assert.equal(vm.setFilter({ text: '', status: 'error' }), 2);
  assert.equal(vm.setFilter({ text: 'exit-eu', status: '' }), 1);
  const det = vm.detail(1);
  assert.ok(det && det.secrets.length === 1);
});

test('Pro report builders redact secret keys and generate audit, diff, CSV and Mermaid map', () => {
  const left = parseWireGuard(fs.readFileSync(path.join(__dirname, '..', 'samples', 'wg0.conf')), 'wg0.conf');
  const right = parseWireGuard(fs.readFileSync(path.join(__dirname, '..', 'samples', 'clean.wg.conf')), 'clean.wg.conf');
  const audit = buildAuditMarkdown([{ fileName: 'wg0.conf', parsed: left }]);
  assert.match(audit, /WireGuard VPN Routing & Key-Hygiene Audit/);
  assert.match(audit, /overlapping-allowed-ips/);
  assert.doesNotMatch(audit, /AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=/);
  const diff = buildDiffMarkdown('wg0.conf', left, 'clean.wg.conf', right);
  assert.match(diff, /WireGuard Config Comparison/);
  assert.match(diff, /ADDED/);
  assert.match(diff, /REMOVED/);
  const csv = buildPeerMapCsv(left);
  assert.match(csv, /^line,kind,name,endpoint,allowed_ips,has_preshared_key,keepalive_sec,status/);
  assert.doesNotMatch(csv, /CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA=/);
  const md = buildPeerMapMarkdown(left, 'wg0.conf');
  assert.match(md, /```mermaid/);
  assert.match(buildMermaidTopology(left), /flowchart LR/);
});

test('editorHtml enforces strict CSP with nonce and no unsafe-inline', () => {
  const html = editorHtml({ cspSource: 'vscode-webview://test', script: 'v.js', styleUri: 'v.css', title: 'wg0.conf', nonce: 'wg123' });
  assert.match(html, /default-src 'none'/);
  assert.match(html, /script-src 'nonce-wg123'/);
  assert.doesNotMatch(csp('vscode-webview://test', 'wg123'), /unsafe-inline/);
});
