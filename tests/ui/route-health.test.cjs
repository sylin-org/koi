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

test('daemon identity stays separate from state revision and supports older daemons', () => {
  const facts = {}, status = {}, window = {};
  const document = {
    body: { classList: { add() {}, remove() {} } },
    getElementById: id => ({ 'about-facts': facts, 'status-colophon': status })[id] || null,
    querySelectorAll: () => [],
  };
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../../assets/ui/shared.js'), 'utf8'),
    { window, document, IS_POND: false });
  const st = window.__koiState.status = { version: '0.1.0-dev.0', revision: 9, uptime_ms: 3000 };
  window.__koiRenderAll();
  assert.doesNotMatch(facts.innerHTML + status.textContent, /undefined|null/);
  st.instance_id = 'example-instance';
  st.build = { git_revision: '0123456789abcdef'.repeat(2) + '01234567', target: 'i686-unknown-linux-gnu', arch: 'x86', modified: true };
  window.__koiRenderAll();
  assert.match(status.textContent, /Git 0123456789ab \(modified\).*i686.*example-instance.*State revision #9/);
  for (const value of [st.version, st.instance_id, st.build.git_revision, st.build.arch, st.build.target]) {
    assert.ok(facts.innerHTML.includes(value));
  }
  st.build.git_revision = null;
  window.__koiRenderAll();
  assert.match(status.textContent, /Git unknown/);
});
