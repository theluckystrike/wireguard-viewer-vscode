'use strict';
// View model for WireGuard VPN Config Viewer: pagination, search/filter, CIDR routes and local key masking.

class WireGuardViewModel {
  constructor(parsed, name, fileSize) {
    this.parsed = parsed;
    this.name = name;
    this.fileSize = fileSize;
    this.filter = { text: '', status: '' };
    this.filtered = parsed.rows.slice();
  }

  summary() {
    const p = this.parsed;
    const s = p.stats;
    return {
      name: this.name,
      fileSize: this.fileSize,
      totalLines: p.totalLines,
      rowCount: s.rowCount,
      interfaceCount: s.interfaceCount,
      peerCount: s.peerCount,
      routeCount: s.routeCount,
      overlapCount: s.overlapCount,
      fullTunnelCount: s.fullTunnelCount,
      exposedKeyCount: s.exposedKeyCount,
      errorCount: s.errorCount,
      warningCount: s.warningCount,
      routes: p.routes,
      findings: p.findings,
    };
  }

  totalCount() {
    return this.parsed.rows.length;
  }

  count() {
    return this.filtered.length;
  }

  setFilter(f) {
    const text = f && typeof f.text === 'string' ? f.text.trim().toLowerCase() : '';
    const status = f && typeof f.status === 'string' ? f.status.trim() : '';
    this.filter = { text, status };
    this.filtered = this.parsed.rows.filter((r) => {
      if (status === 'interface' && r.kind !== 'interface') return false;
      if (status === 'peer' && r.kind !== 'peer') return false;
      if (status === 'error' && r.status !== 'error') return false;
      if (status === 'warning' && r.status !== 'warning') return false;
      if (status === 'ok' && r.status !== 'ok') return false;
      if (text) {
        const hay = `${r.kind} ${r.name} ${r.endpoint} ${r.allowedIps.join(' ')} ${r.detailText}`.toLowerCase();
        if (!hay.includes(text)) return false;
      }
      return true;
    });
    return this.filtered.length;
  }

  rows(from, limit) {
    const start = Math.max(0, Number(from) || 0);
    const n = Math.max(1, Math.min(500, Number(limit) || 100));
    return this.filtered.slice(start, start + n).map((r) => ({
      index: r.index,
      line: r.line,
      kind: r.kind,
      name: r.name,
      endpoint: r.endpoint,
      allowedIps: r.allowedIps,
      hasPsk: r.hasPsk,
      keepalive: r.keepalive,
      detailText: r.detailText,
      errorCount: r.errorCount,
      warningCount: r.warningCount,
      status: r.status,
    }));
  }

  detail(index) {
    const r = this.parsed.rows.find((x) => x.index === index) || this.parsed.rows[0] || null;
    if (!r) return null;
    return {
      index: r.index,
      line: r.line,
      kind: r.kind,
      name: r.name,
      endpoint: r.endpoint,
      allowedIps: r.allowedIps,
      status: r.status,
      findings: r.findings,
      attrs: r.attrs,
      secrets: r.secrets,
    };
  }
}

module.exports = { WireGuardViewModel };
