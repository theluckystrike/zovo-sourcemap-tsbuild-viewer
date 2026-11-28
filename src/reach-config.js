'use strict';
module.exports = {
  prefix: 'zovoSourceMap',
  triesKey: 'zovoSourceMap.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditSourceMap', title: 'Audit source map or tsbuildinfo', command: 'zovoSourceMap.auditSourceMap' },
    { id: 'diffSourceMap', title: 'Compare two source maps', command: 'zovoSourceMap.diffSourceMap' },
    { id: 'exportSourceMapInventory', title: 'Export source map inventory', command: 'zovoSourceMap.exportSourceMapInventory' },
  ],
};
