// The bearer lives only in this tab. Never put it in an EventSource URL or cookie.
export let api;

// Count raw bytes, including delimiters, before UTF-8 decoding. One read may
// contain a partial line or many complete events. Match koi-wire's frame cap.
export const MAX_EVENT_BYTES = 4 * 1024 * 1024;

function* frames(state, bytes) {
  for (const byte of bytes) {
    if (state.used === MAX_EVENT_BYTES) throw new RangeError('SSE frame limit exceeded');
    if (state.used === state.buffer.length) {
      const next = new Uint8Array(Math.min(MAX_EVENT_BYTES, state.used * 2));
      next.set(state.buffer);
      state.buffer = next;
    }
    state.buffer[state.used++] = byte;
    if (byte !== 10) {
      state.lineLength++;
      continue;
    }
    if (state.lineLength === 0 || (state.lineLength === 1 && state.buffer[state.used - 2] === 13)) {
      yield state.buffer.subarray(0, state.used);
      state.used = 0;
    }
    state.lineLength = 0;
  }
}
export function createHttp(secret, send = fetch) {
  async function request(path, options = {}) {
    if (!path.startsWith('/v1/')) throw new Error('Expected a local Koi API path');
    const headers = new Headers(options.headers);
    if (secret) headers.set('Authorization', 'Bearer ' + secret);
    return send(path, { ...options, headers, redirect: 'error', mode: 'same-origin', cache: 'no-store' });
  }

  function events(path) {
    if (!secret) return new EventSource(path);
    const target = new EventTarget();
    const controller = new AbortController();
    const { signal } = controller;
    let timer;
    target.close = () => {
      controller.abort();
      clearTimeout(timer);
    };
    async function connect() {
      if (signal.aborted) return;
      let retry = true;
      try {
        const response = await request(path, { signal, headers: { Accept: 'text/event-stream' } });
        if (response.status === 401) {
          retry = false;
          window.location.reload();
          return;
        }
        if (!response.ok) throw new Error('Stream unavailable');
        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        const state = { buffer: new Uint8Array(4096), used: 0, lineLength: 0 };
        target.onopen?.();
        try {
          while (!signal.aborted) {
            const { done, value } = await reader.read();
            if (done || signal.aborted) break;
            for (const bytes of frames(state, value)) {
              if (signal.aborted) return;
              const record = decoder.decode(bytes);
              const lines = record.split(/\r?\n/);
              const name = lines.find(line => line.startsWith('event:'))?.slice(6).trim();
              const data = lines.filter(line => line.startsWith('data:')).map(line => line.slice(5).replace(/^ /, ''));
              if (name && data.length) target.dispatchEvent(new MessageEvent(name, { data: data.join('\n') }));
            }
          }
        } finally {
          await reader.cancel().catch(() => {});
          reader.releaseLock();
        }
      } catch (_) {
        // Retry transient failures just like the native EventSource path.
      } finally {
        if (!signal.aborted) {
          target.onerror?.();
          if (retry && !signal.aborted) timer = setTimeout(connect, 3000);
        }
      }
    }
    queueMicrotask(connect);
    return target;
  }
  return { request, events };
};

export function connect(required, start) {
  if (!required) {
    api = createHttp();
    start();
    return;
  }

  const dialog = document.getElementById('operator-unlock');
  const input = document.getElementById('operator-token');
  const message = document.getElementById('operator-error');
  dialog.addEventListener('cancel', event => event.preventDefault());
  dialog.querySelector('form').addEventListener('submit', async event => {
    event.preventDefault();
    const candidate = createHttp(input.value.trim());
    input.value = '';
    try {
      const response = await candidate.request('/v1/status');
      if (!response.ok) throw new Error('Sign-in failed');
    } catch (_) {
      message.textContent = 'Cannot unlock Koi. Check the current token and try again.';
      input.focus();
      return;
    }
    api = candidate;
    dialog.close();
    document.addEventListener('click', async event => {
      const link = event.target.closest('a[download][href^="/v1/"]');
      if (!link) return;
      event.preventDefault();
      const path = link.getAttribute('href');
      const response = await api.request(path);
      if (!response.ok) return;
      const file = document.createElement('a');
      file.href = URL.createObjectURL(await response.blob());
      const customName = link.getAttribute('download');
      file.download = customName || (path.endsWith('/apple-profile')
        ? 'koi.mobileconfig'
        : (path.endsWith('/crypto/cbom') ? 'koi-cbom.cdx.json' : 'koi.crt'));
      file.click();
      setTimeout(() => URL.revokeObjectURL(file.href), 30000);
    });
    start();
  });
  dialog.showModal();
};
