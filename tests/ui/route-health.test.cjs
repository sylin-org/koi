const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

test('a route waits for its own endpoint when table snapshots arrive separately', () => {
  const catalog = {};
  const window = {};
  const document = {
    body: { classList: { add() {}, remove() {} } },
    getElementById: id => id === 'services-catalog' ? catalog : null,
    querySelectorAll: () => [],
  };
  const script = path.join(__dirname, '../../assets/ui/shared.js');
  vm.runInNewContext(fs.readFileSync(script, 'utf8'), { window, document, IS_POND: false });
  const state = window.__koiState;
  const route = {
    prefix: 'demo', fqdn: 'demo.lab.internal', upstream: '127.0.0.1:8081',
    service_id: 'svc:demo', endpoint_id: 'ep:target', source: 'operator',
  };
  state.svcFilter = 'https';
  state.expandedRowId = 'route:local:' + route.fqdn;
  state.httpsInfo = { active: true, system_trust: { split_dns_configured: true }, routes: [route] };
  state.services = [{ name: 'demo', service_id: route.service_id, ready: true, condition: 'responding' }];
  state.endpoints = [{ endpoint_id: 'ep:sibling', service_id: route.service_id, ready: true }];

  window.__koiRenderAll();
  assert.match(catalog.innerHTML, /data-explain-target="ep:target"/);
  assert.doesNotMatch(catalog.innerHTML, /UPSTREAM OK|probe succeeded/i);

  const target = { endpoint_id: route.endpoint_id, service_id: route.service_id,
    ready: false, condition: 'not_responding' };
  state.endpoints.push(target);
  window.__koiRenderAll();
  assert.match(catalog.innerHTML, /UPSTREAM DOWN/);

  Object.assign(target, { ready: true, condition: 'responding' });
  window.__koiRenderAll();
  assert.match(catalog.innerHTML, /UPSTREAM OK/);
});

test('local trust does not imply that strict revocation checks can succeed', () => {
  const grid = {};
  const window = {};
  const document = {
    body: { classList: { add() {}, remove() {} } },
    getElementById: id => id === 'status-diagnostic-grid' ? grid : null,
    querySelectorAll: () => [],
  };
  const script = path.join(__dirname, '../../assets/ui/shared.js');
  vm.runInNewContext(fs.readFileSync(script, 'utf8'), { window, document, IS_POND: false });
  const info = window.__koiState.httpsInfo = {
    active: true, web_root_available: true, web_revocation_available: false,
    system_trust: { web_root_installed: true, web_root_scope: 'machine' },
  };
  window.__koiRenderAll();
  assert.match(grid.innerHTML, /Locally trusted/);
  assert.match(grid.innerHTML, /no revocation service.*Schannel/);
  info.web_revocation_available = true;
  window.__koiRenderAll();
  assert.doesNotMatch(grid.innerHTML, /no revocation service/);
});
