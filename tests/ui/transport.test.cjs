const assert = require('node:assert/strict');
const test = require('node:test');

test('hardened UI confines its bearer and parses split authenticated SSE records', async () => {
  const calls = [];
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
  const { createHttp } = await import('../../crates/koi/assets/ui/transport.js');
  const api = createHttp('fixture-secret', fetch);
  await assert.rejects(api.request('https://elsewhere.example/v1/status'));
  await assert.rejects(api.request('//elsewhere.example/v1/status'));
  await api.request('/v1/status');
  const stream = api.events('/v1/watch/ui');
  const messages = [];
  await new Promise(resolve => {
    stream.addEventListener('table', e => messages.push(e.data));
    stream.addEventListener('https_info', e => messages.push(e.data));
    stream.onerror = () => { stream.close(); resolve(); };
  });
  assert.deepEqual(messages, ['{"v":"☀"}','{}']);
  assert.deepEqual(calls.map(([url]) => url), ['/v1/status','/v1/watch/ui']);
  for (const [, opts] of calls) {
    assert.equal(opts.headers.get('authorization'), 'Bearer fixture-secret');
    assert.equal(opts.redirect,'error');
    assert.equal(opts.mode,'same-origin');
  }
});

test('closing an authenticated stream aborts in-flight fetch without scheduling retries', async () => {
  const { createHttp } = await import('../../crates/koi/assets/ui/transport.js');
  let signal;
  const stream = createHttp('test', (_, opts) => {
    signal = opts.signal;
    return new Promise((_, reject) => signal.addEventListener('abort', () => reject(signal.reason)));
  }).events('/v1/watch/ui');
  await Promise.resolve();
  assert.equal(signal.aborted, false);
  stream.close();
  assert.equal(signal.aborted, true);
});

test('an unterminated oversized frame cancels the reader before retry', async () => {
  const { createHttp, MAX_EVENT_BYTES } = await import('../../crates/koi/assets/ui/transport.js');
  let cancelled = false;
  const stream = createHttp('test', async () => new Response(new ReadableStream({
    start(c) {
      c.enqueue(new Uint8Array(MAX_EVENT_BYTES).fill(97));
      c.enqueue(new Uint8Array([98]));
    },
    cancel() { cancelled = true; }
  }))).events('/v1/watch/ui');
  await new Promise(resolve => { stream.onerror = () => { stream.close(); resolve(); }; });
  assert.equal(cancelled, true);
});

test('closing in the first event stops dispatch of a buffered second event', async () => {
  const { createHttp } = await import('../../crates/koi/assets/ui/transport.js');
  const frame = 'event: test\ndata: hello\n\n';
  const stream = createHttp('test', async () => new Response(frame + frame)).events('/v1/watch/ui');
  let count = 0;
  await new Promise(resolve => stream.addEventListener('test', () => {
    count++;
    stream.close();
    setImmediate(resolve);
  }));
  assert.equal(count, 1);
});
