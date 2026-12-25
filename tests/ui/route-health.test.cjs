const assert = require('node:assert/strict');
const test = require('node:test');
Object.defineProperty(global, 'localStorage', {value: {getItem: () => null, setItem() {}}});

test('a route waits for its own endpoint when table snapshots arrive separately', async () => {
  const catalog = {};
  global.document = {
    body: { classList: { add() {}, remove() {} } },
    getElementById: id => ({ 'services-catalog': catalog, 'koi-boot': { textContent: '{"pond":false}' } })[id],
    querySelectorAll: () => [],
  };
  const { state } = await import('../../crates/koi/assets/ui/state.js');
  const { renderAll } = await import('../../crates/koi/assets/ui/shared.js');
  state.view = 'services';
  const route = {
    prefix: 'demo', fqdn: 'demo.lab.internal', upstream: '127.0.0.1:8081',
    service_id: 'svc:demo', endpoint_id: 'ep:target', source: 'operator',
  };
  state.svcFilter = 'https';
  state.expandedRowId = 'route:local:' + route.fqdn;
  state.httpsInfo = { active: true, system_trust: { split_dns_configured: true }, routes: [route] };
  state.services = [{ name: 'demo', service_id: route.service_id, ready: true, condition: 'responding' }];
  state.endpoints = [{ endpoint_id: 'ep:sibling', service_id: route.service_id, ready: true }];

  renderAll();
  assert.match(catalog.innerHTML, /data-explain-target="ep:target"/);
  assert.doesNotMatch(catalog.innerHTML, /UPSTREAM OK|probe succeeded/i);

  const target = { endpoint_id: route.endpoint_id, service_id: route.service_id,
    ready: false, condition: 'not_responding' };
  state.endpoints.push(target);
  renderAll();
  assert.match(catalog.innerHTML, /UPSTREAM DOWN/);

  Object.assign(target, { ready: true, condition: 'responding' });
  renderAll();
  assert.match(catalog.innerHTML, /UPSTREAM OK/);
  assert.match(catalog.innerHTML, /data-explain-route="demo\.lab\.internal"/);
  assert.match(catalog.innerHTML, /data-active-check="true"/);
  state.explainCache[state.expandedRowId] = { verdict: 'Check', steps: [
    {layer:'readiness', status:'ok', observation:'responding', last_observed_ms:123456, age_ms:0, detail:'<local>'}
  ] };
  renderAll();
  assert.match(catalog.innerHTML, /responding.*123456 ms \(0 ms old at check\).*&lt;local&gt;/);
});

test('local trust does not imply that strict revocation checks can succeed', async () => {
  const grid = {};
  global.document = {
    body: { classList: { add() {}, remove() {} } },
    getElementById: id => id === 'status-diagnostic-grid' ? grid : null,
    querySelectorAll: () => [],
  };
  const { state } = await import('../../crates/koi/assets/ui/state.js');
  const { renderAll } = await import('../../crates/koi/assets/ui/shared.js');
  state.view = 'status';
  const info = state.httpsInfo = {
    active: true, web_root_available: true, web_revocation_available: false,
    system_trust: { web_root_installed: true, web_root_scope: 'machine' },
  };
  renderAll();
  assert.match(grid.innerHTML, /Locally trusted/);
  assert.match(grid.innerHTML, /no revocation service.*Schannel/);
  info.web_revocation_available = true;
  renderAll();
  assert.doesNotMatch(grid.innerHTML, /no revocation service/);
});

test('daemon identity stays separate from state revision and supports older daemons', async () => {
  const facts = {}, status = {};
  global.document = {
    body: { classList: { add() {}, remove() {} } },
    getElementById: id => ({ 'about-facts': facts, 'status-colophon': status })[id] || null,
    querySelectorAll: () => [],
  };
  const { state } = await import('../../crates/koi/assets/ui/state.js');
  const { renderAll } = await import('../../crates/koi/assets/ui/shared.js');
  state.view = 'status';
  const st = state.status = { version: '2.0.0-rc.1', revision: 9, uptime_ms: 3000 };
  renderAll();
  state.view = 'about'; renderAll();
  state.view = 'status';
  assert.doesNotMatch(facts.innerHTML + status.textContent, /undefined|null/);
  st.instance_id = 'example-instance';
  st.build = { git_revision: '0123456789abcdef'.repeat(2) + '01234567', target: 'i686-unknown-linux-gnu', arch: 'x86', modified: true };
  renderAll();
  state.view = 'about'; renderAll();
  state.view = 'status';
  assert.match(status.textContent, /Git 0123456789ab \(modified\).*i686.*example-instance.*State revision #9/);
  for (const value of [st.version, st.instance_id, st.build.git_revision, st.build.arch, st.build.target]) {
    assert.ok(facts.innerHTML.includes(value));
  }
  st.build.git_revision = null;
  renderAll();
  assert.match(status.textContent, /Git unknown/);
});
