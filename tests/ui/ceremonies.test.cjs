const test = require('node:test');
Object.defineProperty(global, 'localStorage', {value: {getItem: () => null, setItem() {}}});
const assert = require('node:assert/strict');

const noop = () => {};
function target(id) {
  const handlers = {};
  return {
    id, value: '', dataset: {}, hidden: true, classList: { add: noop, remove: noop, toggle: noop },
    addEventListener(name, cb) { (handlers[name] ??= []).push(cb); },
    async emit(name, event = {}) {
      for (const cb of handlers[name] || []) await cb({ preventDefault: noop, target: this, ...event });
    },
    reset: noop, replaceChildren: noop,
  };
}
const nodes = {};
const field = id => nodes[id] ??= target(id);
const words = Array.from({ length: 24 }, (_, i) => 'word' + i);
const inputs = [];
global.document = {
  ...target('document'), body: target('body'), hidden: false,
  getElementById: id => id === 'notices' ? null : field(id),
  querySelectorAll: selector => selector === '.spot-input' ? inputs : [],
  querySelector: () => null,
  createElement: tag => target(tag),
};
field('koi-boot').textContent = '{"pond":false}';
const calls = [];
const fetchFixture = async (url, opts) => {
  calls.push([url, opts.method, opts.body && JSON.parse(opts.body)]);
  if (url.endsWith('/totp/preview')) return Response.json({review: JSON.parse(opts.body), roster_hash: 'before', proposal_hash: 'exact'});
  return Response.json({ words, summary: 'Remove test peer', events: [] });
};
let operator, state, shared;
test.before(async () => {
  operator = await import('../../crates/koi/assets/ui/operator.js');
  ({ state } = await import('../../crates/koi/assets/ui/state.js'));
  shared = await import('../../crates/koi/assets/ui/shared.js');
  const transport = await import('../../crates/koi/assets/ui/transport.js');
  const original = global.fetch;
  global.fetch = fetchFixture;
  transport.connect(false, noop);
  global.fetch = original;
  operator.bootOperator({ switchView: noop, renderAll: noop, refreshHttpsInfo: noop, renderLampband: noop });
  await new Promise(resolve => setImmediate(resolve));
});

test('create waits for all three distinct correct words or a confirmed card', async () => {
  const positions = operator.randomPositions({getRandomValues: bytes => bytes.set([255,240,0,0,1,23])});
  assert.deepEqual(positions, [0,1,23]);
  assert.equal(new Set(state.spotChecks).size, 3);
  assert.equal(field('cm-create-submit').disabled, true);
  for (const idx of state.spotChecks) inputs.push({ dataset: { wordIndex: String(idx) }, value: words[idx] });
  const form = field('certmesh-create-form');
  field('cm-space-name').value = 'test space';
  field('cm-space-suffix').value = 'lab.internal';
  inputs[0].value = 'wrong';
  assert.equal(operator.validateSpotCheck(), false);
  await form.emit('submit');
  assert.equal(calls.length, 1);
  state.qrCardGenerated = true;
  field('cm-qr-saved-check').checked = true;
  assert.equal(operator.validateSpotCheck(), true);
  field('cm-qr-saved-check').checked = false;
  inputs[0].value = words[state.spotChecks[0]];
  await form.emit('submit');
  assert.deepEqual(calls.at(-1), ['/v1/certmesh/create', 'POST', {
    name: 'test space', suffix: 'lab.internal', mode: 'automatic', recovery_words: words, recovery_sheet_verified: true,
  }]);
});

test('DNS submit sends the exact record DTO, including ttl_secs', async () => {
  field('dns-name').value = 'box';
  field('dns-rtype').value = 'A';
  field('dns-value').value = '192.0.2.1';
  await document.emit('submit', { target: field('dns-add-form') });
  assert.deepEqual(calls.at(-1), ['/v1/dns/records','PUT',{ name:'box', rtype:'A', value:'192.0.2.1', ttl_secs:60 }]);
});

test('fleet invitation includes only selected addresses', async () => {
  state.eligible = [{peer_addr:'a'}, {peer_addr:'b'}];
  state.uncheckedEligible.add('b');
  await document.emit('click', {target: {closest: sel => sel === '#cm-invite-fleet-btn'}});
  assert.deepEqual(calls.at(-1), ['/v1/certmesh/invite-fleet','POST',{targets:['a'],keeper_hints:[]}]);
});

test('remove preview is read-only, cancellation drops target, confirm posts once', async () => {
  await operator.openRemoveModal('node/a');
  assert.equal(calls.at(-1)[0],'/v1/certmesh/remove-preview/node%2Fa');
  assert.equal(field('cm-remove-impact').textContent,'Remove test peer');
  const count = calls.length;
  await field('cm-remove-cancel').emit('click');
  await field('cm-remove-confirm').emit('click');
  assert.equal(calls.length,count);
  await operator.openRemoveModal('node-b');
  await field('cm-remove-confirm').emit('click');
  await field('cm-remove-confirm').emit('click');
  assert.equal(calls.length,count+2);
  assert.deepEqual(calls.at(-1), ['/v1/certmesh/remove','POST',{machine_key_id:'node-b'}]);
});

test('table events leave the active input and unrelated sections alone', async () => {
  const { startUiStream } = await import('../../crates/koi/assets/ui/sse.js');
  state.view = 'network';
  const input = field('net-route-prefix');
  document.activeElement = input;
  input.value = 'unfinished';
  const pane = field('net-routes-body');
  pane.innerHTML = 'unchanged';
  const stream = startUiStream({events: () => target('stream')}, shared.renderAll);
  await stream.emit('table', { data: JSON.stringify({ source:'dns_records',answer:{value:[{fqdn:'lab',value:'192.0.2.1'}]} }) });
  assert.match(field('dns-records-list').innerHTML,/lab/);
  assert.equal(pane.innerHTML,'unchanged');
  await stream.emit('https_info', { data:'{"routes":[]}' });
  assert.doesNotMatch(pane.innerHTML,/net-route-form/);
  assert.equal(input.value,'unfinished');
  assert.equal(document.activeElement,input);
  document.hidden = true;
  await stream.emit('table', { data:'{"source":"dns_records","answer":{"value":[]}}' });
  assert.match(field('dns-records-list').innerHTML,/lab/);
  document.hidden = false;
});

test('palette filters case-insensitively, clears stale hits, and limits results', () => {
  state.dns_records = Array.from({length:30}, (_,i) => ({fqdn:'example-'+i,value:'192.0.2.1'}));
  shared.renderPaletteResults('EXample-29');
  assert.deepEqual(state.paletteHits.map(h=>h.title), ['example-29']);
  shared.renderPaletteResults('no-such-service');
  assert.deepEqual(state.paletteHits,[]);
  shared.renderPaletteResults('');
  assert.equal(state.paletteHits.length,24);
});

test('route links accept only web origins and SVG previews revoke old object URLs', async () => {
  const {webUrl, svgImage, releaseImages} = await import('../../crates/koi/assets/ui/dom.js');
  for (const url of ['javascript:alert(1)','data:text/html,1','//evil','https://user@host','file:///tmp','http:\\\\example','']) assert.equal(webUrl(url),null);
  assert.equal(webUrl('HTTPS://example.test'), 'https://example.test/');
  const parent = {};
  const old = svgImage(parent,'<svg/>','test');
  assert.equal(old.id,'img');
  assert.match(old.src,/^blob:/);
  const current = svgImage(parent,'<svg/>','test');
  await assert.rejects(fetch(old.src));
  assert.equal((await fetch(current.src)).headers.get('content-type'),'image/svg+xml');
  releaseImages();
  await assert.rejects(fetch(current.src));
});

test('activity snapshots and subsequent StreamEvent envelopes use the same history', async () => {
  const { startUiStream } = await import('../../crates/koi/assets/ui/sse.js');
  const stream = startUiStream({events: () => target('stream')}, noop);
  await stream.emit('activity', { data:'{"events":[{"seq":1}]}' });
  await stream.emit('activity', { data:'{"event":"item","data":{"seq":2}}' });
  await stream.emit('activity', { data:'{"event":"gap","data":{"missed":1}}' });
  assert.deepEqual(state.activity.map(row => row.seq), [1,2]);
});

test('hardened pending rename reviews its exact target and clears the code', async () => {
  state.governance = {totp_enabled: true};
  document.activeElement = {focus: noop};
  const modal = field('operator-question');
  const input = field('input');
  input.focus = input.setAttribute = noop;
  modal.querySelector = field;
  let accept = true;
  modal.showModal = () => {
    assert.match(field('p').textContent, /new-host/);
    assert.equal(input.type, 'password');
    input.value = '001234';
    modal.returnValue = accept ? 'accept' : 'cancel';
    modal.emit('close');
  };
  const path = '/v1/certmesh/renames/approve';
  const body = {machine_key_id: 'id'};
  assert.equal(await operator.postAction(path, body, null, 'new-host'), true);
  assert.deepEqual(calls.at(-2)[2], {action:'rename', ...body, new_name:'new-host'});
  assert.deepEqual(calls.at(-1)[2], {...body, otp:'001234', roster_hash:'before', proposal_hash:'exact'});
  assert.equal(input.value, '');
  assert.equal(field('p').textContent, '');
  accept = false;
  assert.equal(await operator.postAction(path, body, null, 'new-host'), false);
  assert.equal(calls.at(-1)[0], '/v1/certmesh/totp/preview');
  state.governance = null;
});

test('an operator without Certmesh avoids unsupported governance requests', async () => {
  const {boot} = await import('../../crates/koi/assets/ui/state.js');
  const previous = boot.certmesh;
  try {
    boot.certmesh = false;
    const before = calls.length;
    await operator.refreshOperatorExtras();
    assert.equal(calls.length, before);
  } finally { boot.certmesh = previous; }
});
