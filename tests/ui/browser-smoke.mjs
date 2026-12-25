// Optional real browser gate. Node 22+, no npm, local disposable profiles only.
// Run after cargo build --locked -p koi. Override CHROME_BIN and KOI_BIN as needed.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { once } from 'node:events';
import { setTimeout as delay } from 'node:timers/promises';

const root = fileURLToPath(new URL('../../', import.meta.url));
const win = process.platform === 'win32';
const koi = process.env.KOI_BIN || resolve(root, 'target/debug', win ? 'koi.exe' : 'koi');
const chrome = process.env.CHROME_BIN || [
  join(process.env.PROGRAMFILES || 'C:/Program Files', 'Google/Chrome/Application/chrome.exe'),
  join(process.env['PROGRAMFILES(X86)'] || 'C:/Program Files (x86)', 'Microsoft/Edge/Application/msedge.exe'),
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  '/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser'
].find(existsSync);
assert.ok(chrome && existsSync(koi), 'Build Koi and set CHROME_BIN to system Chromium');
const scratch = await mkdtemp(join(tmpdir(), 'koi-browser-'));
const children = new Set();
function launch(executable, args) {
  const child = spawn(executable, args, { windowsHide:true, stdio:['ignore','pipe','pipe'] });
  children.add(child);
  child.on('error', err => { child.failure = err; });
  child.once('exit', () => children.delete(child));
  child.stderr.resume();
  return child;
}
async function stop(child) {
  if (!child.pid || child.exitCode !== null || child.signalCode) return;
  const done = once(child, 'exit');
  child.kill();
  await Promise.race([done, delay(3000, false, {ref:false})]);
  if (children.has(child)) child.kill('SIGKILL');
  await done;
}
async function until(label, check, child) {
  for (let i=0; i<200; i++) {
    if (child?.failure) throw child.failure;
    if (child && child.exitCode !== null) throw Error(label + ' process exited early with code ' + child.exitCode);
    const result = await check();
    if (result) return result;
    await delay(60);
  }
  throw Error('Timed out waiting for ' + label);
}

async function devtools(browser) {
  const port = await until('DevTools', async () => {
    try { return Number((await readFile(join(scratch, 'profile/DevToolsActivePort'), 'utf8')).split('\n')[0]); }
    catch { return false; }
  }, browser);
  const endpoint = 'http://127.0.0.1:' + port;
  const tab = await (await fetch(endpoint + '/json/new?about:blank', {method:'PUT'})).json();
  const socket = new WebSocket(tab.webSocketDebuggerUrl);
  await once(socket, 'open');
  let sequence = 0;
  const pending = new Map();
  let observe = () => {};
  socket.addEventListener('message', ({data}) => {
    const {id, result, error, method, params} = JSON.parse(data);
    if (id) {
      const reply = pending.get(id);
      pending.delete(id);
      reply?.(result, error);
    } else observe(method, params);
  });
  function call(method, params = {}) {
    const id = ++sequence;
    return new Promise((accept, reject) => {
      const timer = setTimeout(() => reject(Error('CDP timeout ' + method)), 10000);
      pending.set(id, (result, error) => {
        clearTimeout(timer);
        if (error) reject(Error(method + ' failed'));
        else accept(result);
      });
      socket.send(JSON.stringify({method,id,params}));
    });
  }
  async function evaluate(expression) {
    const response = await call('Runtime.evaluate', {expression, awaitPromise:true, returnByValue:true});
    assert.ok(!response.exceptionDetails, 'Browser evaluation failed');
    return response.result.value;
  }
  for (const name of ['Page','Runtime','Network','Log','Accessibility']) await call(name + '.enable');
  await call('Network.setCacheDisabled', {cacheDisabled:true});
  await call('Page.addScriptToEvaluateOnNewDocument', {source:`
    window.cspFailures = [];
    document.addEventListener('securitypolicyviolation', e => cspFailures.push(e.effectiveDirective));
  `});
  return {call, evaluate, watch: fn => { observe = fn; }, close: () => socket.close()};
}

async function sendKey(call, key, code, keyCode, modifiers = 0) {
  const down = { type: 'keyDown', key, code, windowsVirtualKeyCode: keyCode, modifiers };
  if (key === 'Enter') {
    down.text = '\r';
    down.unmodifiedText = '\r';
  }
  await call('Input.dispatchKeyEvent', down);
  await call('Input.dispatchKeyEvent', { type: 'keyUp', key, code, windowsVirtualKeyCode: keyCode, modifiers });
}

async function auditAccessibilityTree(call, label) {
  const { nodes } = await call('Accessibility.getFullAXTree');
  const interactive = new Set(['button', 'link', 'textbox', 'searchbox', 'checkbox', 'radio', 'combobox', 'tab']);
  const unnamed = [];
  for (const node of nodes) {
    if (node.ignored) continue;
    const role = node.role?.value;
    if (!interactive.has(role)) continue;
    const name = (node.name?.value || '').trim();
    if (!name) unnamed.push(role);
  }
  assert.deepEqual(unnamed, [], `${label}: unnamed interactive AX nodes`);
}

async function auditContrast(evaluate, label) {
  const failures = await evaluate(`(() => {
    const parseColor = (str) => {
      const m = str && str.match(/rgba?\\((\\d+),\\s*(\\d+),\\s*(\\d+)(?:,\\s*([\\d.]+))?\\)/);
      if (!m) return null;
      return [Number(m[1]), Number(m[2]), Number(m[3]), m[4] === undefined ? 1 : Number(m[4])];
    };
    const blend = (fg, bg) => {
      const a = fg[3];
      return [fg[0] * a + bg[0] * (1 - a), fg[1] * a + bg[1] * (1 - a), fg[2] * a + bg[2] * (1 - a), 1];
    };
    const lum = ([r, g, b]) => {
      const c = [r, g, b].map(v => {
        const s = v / 255;
        return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
      });
      return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
    };
    const bgOf = (el) => {
      let cur = el;
      const layers = [];
      while (cur && cur.nodeType === 1) {
        const c = parseColor(getComputedStyle(cur).backgroundColor);
        if (c && c[3] > 0) layers.push(c);
        if (c && c[3] >= 0.999) break;
        cur = cur.parentElement;
      }
      let out = [15, 14, 18, 1];
      for (let i = layers.length - 1; i >= 0; i--) out = blend(layers[i], out);
      return out;
    };
    const bad = [];
    for (const el of document.querySelectorAll('h1, h2, h3, p, button, a, label, .kicker, .state-word, .rail-label')) {
      const style = getComputedStyle(el);
      if (style.display === 'none' || style.visibility === 'hidden' || Number(style.opacity) < 0.8) continue;
      if (el.disabled) continue;
      const rect = el.getBoundingClientRect();
      if (rect.width < 4 || rect.height < 4) continue;
      const text = (el.textContent || '').trim();
      if (!text) continue;
      const fg = parseColor(style.color);
      if (!fg || fg[3] < 0.5) continue;
      const bg = bgOf(el);
      const effFg = blend(fg, bg);
      const l1 = lum(effFg), l2 = lum(bg);
      const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
      const px = parseFloat(style.fontSize) || 13;
      const bold = parseInt(style.fontWeight, 10) >= 700;
      const threshold = (px >= 24 || (px >= 18.67 && bold)) ? 3.0 : 4.5;
      if (ratio < threshold) {
        bad.push({ tag: el.tagName, cls: el.className, text: text.slice(0, 32), ratio: Number(ratio.toFixed(2)), threshold });
      }
    }
    return bad;
  })()`);
  assert.deepEqual(failures, [], `${label}: WCAG AA contrast violations: ${JSON.stringify(failures)}`);
}

async function checkPage(cdp, origin, pond, token) {
  const {call,evaluate} = cdp;
  const errors = new Set(), modules = new Set(), assets = new Set();
  let stream, bytes = 0, authenticated = false, csp = '', status = false;
  const label = (pond ? 'Pond' : 'Operator') + (token ? ' unlocked' : '');
  cdp.watch((method, event) => {
    if (method === 'Runtime.consoleAPICalled' && event.type === 'error') errors.add('console.error');
    if (method === 'Runtime.exceptionThrown') errors.add('pageerror at line ' + event.exceptionDetails.lineNumber);
    if (method === 'Log.entryAdded' && event.entry.level === 'error') errors.add('browser error ' + event.entry.source);
    if (method === 'Network.loadingFailed' && !event.canceled) errors.add('network load failed ' + event.type);
    if (method === 'Network.requestWillBeSent') {
      const {request} = event;
      if (token && request.url.includes(token)) errors.add('credential in URL');
      if (request.url === origin + '/v1/watch/ui') {
        const auth = Object.entries(request.headers).find(([k]) => k.toLowerCase() === 'authorization');
        authenticated = token ? auth?.[1] === 'Bearer ' + token : !auth;
      }
    }
    if (method === 'Network.dataReceived' && stream?.id === event.requestId) bytes += event.dataLength;
    if (method !== 'Network.responseReceived') return;
    const {response} = event;
    const path = new URL(response.url).pathname;
    if (response.status >= 400) errors.add(response.status + ' ' + path);
    if (path === '/ui') csp = Object.entries(response.headers).find(([k]) => k.toLowerCase() === 'content-security-policy')?.[1] || '';
    if (path.startsWith('/assets/')) assets.add(path);
    if (path.startsWith('/assets/ui/')) modules.add(path);
    if (path === '/v1/status' && response.status === 200) status = true;
    if (path === '/v1/watch/ui' && response.status === 200 && response.mimeType === 'text/event-stream') {
      stream = {id:event.requestId, type:event.type};
    }
  });
  const size = width => call('Emulation.setDeviceMetricsOverride', {width,height:844,mobile:true,deviceScaleFactor:1});
  await size(390);
  await call('Page.navigate', {url:origin + '/ui'});
  await until('UI document', () => evaluate(`location.origin === '${origin}' && document.readyState === 'complete'`));
  if (token) {
    assert.ok(await evaluate("document.querySelector('#operator-unlock').open && !document.querySelector('#operator-token').value"));
    assert.ok(!stream && !status, 'authenticated operations must wait for unlock');
    assert.ok(await evaluate("document.querySelector('#operator-token').type === 'password' && document.documentElement.scrollWidth <= innerWidth"));
    // Keyboard-only focus trap verification inside native <dialog id="operator-unlock">
    await evaluate("document.querySelector('#operator-token').focus()");
    await sendKey(call, 'Tab', 'Tab', 9);
    assert.ok(
      await evaluate("document.querySelector('#operator-unlock').contains(document.activeElement) && document.activeElement.tagName === 'BUTTON'"),
      'Tab inside unlock dialog must stay inside dialog on submit button'
    );
    await sendKey(call, 'Tab', 'Tab', 9, 8); // Shift+Tab back to password input
    assert.equal(await evaluate("document.activeElement?.id"), 'operator-token');
    await call('Input.insertText', {text:token});
    await sendKey(call, 'Enter', 'Enter', 13);
  }
  // The live posture can legitimately be Away or Attention even on loopback.
  await until('connected UI ' + label, async () => errors.size || (status && bytes &&
    await evaluate("['runtime-held','runtime-working','runtime-quiet','runtime-attention'].some(c => document.body.classList.contains(c))")));
  assert.deepEqual([...errors], [], label);
  assert.ok(csp.includes("script-src 'self'") && csp.includes("style-src 'self'") && !csp.includes("'unsafe-inline'"));
  assert.equal(stream.type, token ? 'Fetch' : 'EventSource');
  assert.ok(await evaluate("document.querySelector('link[rel=stylesheet]').sheet && [...document.images].every(i => i.complete && i.naturalWidth > 0)"));
  assert.ok(authenticated, 'unexpected stream authorization');
  assert.equal(await evaluate("!!document.querySelector('#pond-chip')"), pond);
  assert.ok(await evaluate("!document.querySelector('#operator-unlock').open && !document.querySelector('#operator-token').value"));
  const expected = ['dom','main','network','services','shared','sse','state','transport'];
  if (!pond) expected.push('machines','operator');
  assert.deepEqual([...modules].sort(), expected.map(name => '/assets/ui/' + name + '.js').sort());
  assert.ok(assets.has('/assets/styles.css') && assets.has('/assets/koi.png'));
  const tabs = await evaluate("Array.from(document.querySelectorAll('button.tab[data-view]'), b => b.dataset.view)");
  assert.equal(tabs.length, pond ? 4 : 6);
  for (const width of [390,360]) {
    await size(width);
    for (const tab of tabs) {
      const [inner, total, active] = await evaluate(`(async () => {
        document.querySelector('button.tab[data-view="${tab}"]').click();
        await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
        return [innerWidth, document.documentElement.scrollWidth, document.querySelector('.view.active')?.dataset.page];
      })()`);
      assert.equal(active, tab);
      assert.ok(inner === width && total <= inner, `${label} ${tab} overflows ${width}px (${total}/${inner})`);
      if (width === 390) {
        await auditAccessibilityTree(call, `${label} ${tab}`);
        await auditContrast(evaluate, `${label} ${tab}`);
      }
      if (tab === 'network') {
        const [cInner, cTotal, cRows] = await evaluate(`(async () => {
          document.querySelector('button[data-net-section="crypto"]')?.click();
          await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
          return [innerWidth, document.documentElement.scrollWidth, document.querySelectorAll('#crypto-posture-list .row').length];
        })()`);
        assert.ok(cInner === width && cTotal <= cInner, `${label} network/crypto overflows ${width}px (${cTotal}/${cInner})`);
        assert.ok(cRows >= 3, `${label} network/crypto should render live posture rows`);
        if (width === 390) {
          await auditAccessibilityTree(call, `${label} network/crypto`);
          await auditContrast(evaluate, `${label} network/crypto`);
        }
        await evaluate(`document.querySelector('button[data-net-section="routes"]')?.click()`);
      }
    }
  }
  // Keyboard-only command palette open (Enter) & close (Escape) flow on Services view
  await evaluate("document.querySelector('button.tab[data-view=\"services\"]').click()");
  await evaluate("document.querySelector('#open-palette-btn').focus()");
  await sendKey(call, 'Enter', 'Enter', 13);
  assert.ok(await evaluate("!document.querySelector('#palette').hidden && document.activeElement?.id === 'palette-query'"), `${label}: keyboard Enter opens palette with focus in query`);
  await auditAccessibilityTree(call, `${label} palette`);
  await sendKey(call, 'Escape', 'Escape', 27);
  assert.ok(await evaluate("document.querySelector('#palette').hidden"), `${label}: keyboard Escape closes palette`);
  assert.equal(await evaluate("document.activeElement?.id"), 'open-palette-btn', `${label}: Escape restores focus to palette trigger`);

  // Emulate prefers-reduced-motion: reduce and forced-colors: active
  await call('Emulation.setEmulatedMedia', {
    features: [
      { name: 'prefers-reduced-motion', value: 'reduce' },
      { name: 'forced-colors', value: 'active' },
    ],
  });
  const animName = await evaluate("getComputedStyle(document.querySelector('.lamp-halo')).animationName");
  assert.equal(animName, 'none', `${label}: prefers-reduced-motion must disable breathing animation`);
  await call('Emulation.setEmulatedMedia', { features: [] });

  assert.deepEqual(await evaluate('window.cspFailures'), []);
  assert.deepEqual([...errors], [], label);
  console.log(`PASS ${label} · ${modules.size} modules · ${stream.type} SSE · ${tabs.length} views · AXTree + WCAG AA + keyboard + reduced-motion/forced-colors · zero errors`);
  await call('Page.navigate',{url:'about:blank'});
  await until('page close', () => evaluate("location.href === 'about:blank'"));
}

async function checkMode(cdp, locked) {
  const dir = await mkdtemp(join(scratch,'state-'));
  const child = launch(koi,['serve','--no-certmesh','--no-auto-system-trust','--no-mdns','--no-oci',
    '--bind','127.0.0.1:0','--pond-bind','127.0.0.1:0','--data-dir',dir,...(locked ? ['--require-token'] : [])]);
  let output = '';
  child.stdout.on('data', chunk => { output += chunk; });
  try {
    const origin = await until('operator', () => output.match(/Koi listening on (http:\/\/127\.0\.0\.1:\d+)/)?.[1], child);
    const token = locked ? (await readFile(join(dir,'operator-127.0.0.1-' + new URL(origin).port + '.token'),'utf8')).trim() : null;
    if (locked) {
      assert.ok(token.length > 0);
      const probe = await fetch(origin + '/v1/status');
      assert.equal(probe.status,401);
      await probe.body?.cancel();
    }
    await checkPage(cdp, origin, false, token);
    const pond = await until('Pond', () => output.match(/Pond .* on (http:\/\/127\.0\.0\.1:\d+)/)?.[1], child);
    await checkPage(cdp, pond, true, null);
  } finally { await stop(child); }
}

try {
  // Edge can relaunch into a different Windows process, racing profile cleanup.
  const edge = win && /msedge\.exe$/i.test(chrome);
  const browser = launch(chrome,[...(edge ? ['--edge-skip-compat-layer-relaunch'] : []),'--headless=new','--no-first-run','--no-default-browser-check','--disable-background-networking',
    '--disable-sync','--disable-extensions','--remote-debugging-port=0','--remote-debugging-address=127.0.0.1',
    '--user-data-dir=' + join(scratch,'profile'),'about:blank']);
  browser.stdout.resume();
  const cdp = await devtools(browser);
  try {
    for (const locked of [false,true]) await checkMode(cdp, locked);
  } finally {
    await cdp.call('Browser.close').catch(() => {});
    cdp.close();
  }
} finally {
  for (const child of children) await stop(child);
  await rm(scratch, {recursive:true,force:true,maxRetries:8,retryDelay:150});
}
