'use strict';
module.exports = {
  prefix: 'zovoSsh',
  triesKey: 'zovoSsh.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditSecurity', title: 'Audit SSH security and jump hosts', command: 'zovoSsh.auditSecurity' },
    { id: 'diffConfigs', title: 'Compare two SSH config files', command: 'zovoSsh.diffConfigs' },
    { id: 'exportHostInventory', title: 'Export SSH host and bastion map', command: 'zovoSsh.exportHostInventory' },
  ],
};
