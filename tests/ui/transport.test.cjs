const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

test('hardened UI confines its bearer and parses split authenticated SSE records', async () => {
  const calls = [];
  const window = {};
  const fetch = async (url, options) => {
    calls.push([url, options]);
    const bytes = new TextEncoder().encode('event: table\r\ndata: {"v":"☀"}\r\n\r\nevent: https_info\ndata: {}\n\n');
    return new Response(new ReadableStream({
      start(controller) {
        for (const b of bytes) controller.enqueue(new Uint8Array([b]));
        controller.close();
      }
    }));
  };
  const script = path.join(__dirname, '../../assets/ui/transport.js');
  vm.runInNewContext(fs.readFileSync(script, 'utf8'), {
    window, fetch, Headers, TextDecoder, EventTarget, MessageEvent, setTimeout() {}, queueMicrotask,
  });
  const api = window.__koiHttp('fixture-secret');
  await assert.rejects(api.request('https://elsewhere.example/v1/status'));
  await assert.rejects(api.request('//elsewhere.example/v1/status'));
  await api.request('/v1/status');
  const stream = api.events('/v1/watch/ui');
  const messages = [];
  await new Promise(resolve => {
    stream.addEventListener('table', e => messages.push(e.data));
    stream.addEventListener('https_info', e => messages.push(e.data));
    stream.onerror = resolve;
  });
  assert.deepEqual(messages, ['{"v":"☀"}','{}']);
  assert.deepEqual(calls.map(([url]) => url), ['/v1/status','/v1/watch/ui']);
  for (const [, opts] of calls) {
    assert.equal(opts.headers.get('authorization'), 'Bearer fixture-secret');
    assert.equal(opts.redirect,'error');
    assert.equal(opts.mode,'same-origin');
  }
});
