'use strict';
module.exports = {
  prefix: 'zovoWireGuard',
  triesKey: 'zovoWireGuard.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditSecurity', title: 'Audit WireGuard routing and keys', command: 'zovoWireGuard.auditSecurity' },
    { id: 'diffConfigs', title: 'Compare two WireGuard configs', command: 'zovoWireGuard.diffConfigs' },
    { id: 'exportPeerMap', title: 'Export redacted peer and subnet map', command: 'zovoWireGuard.exportPeerMap' },
  ],
};
