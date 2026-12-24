import { state } from './state.js';

export function esc(v) {
  return String(v == null ? '' : v)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

export function showToast(msg, tone) {
  const box = document.getElementById('notices');
  if (!box) return;
  const el = document.createElement('div');
  el.className = 'toast' + (tone === 'amber' ? ' amber' : '');
  el.textContent = msg;
  box.appendChild(el);
  setTimeout(() => el.remove(), 3600);
}

export function applyPrefs() {
  const b = document.body;
  b.classList.toggle('density-compact', state.prefs.density === 'compact');
  b.classList.toggle('text-large', state.prefs.text === 'large');
  b.classList.toggle('motion-reduced', state.prefs.motion === 'reduced');

  document.querySelectorAll('#svc-group-choices button[data-group]').forEach(btn => {
    btn.classList.toggle('chosen', btn.dataset.group === state.prefs.group);
  });
  document.querySelectorAll('button[data-pref]').forEach(btn => {
    btn.classList.toggle('chosen', state.prefs[btn.dataset.pref] === btn.dataset.val);
  });
  const railScreen = document.getElementById('set-rail-screen');
  if (railScreen) {
    railScreen.textContent = `${cap(state.prefs.density)}, ${state.prefs.text} text`;
  }
}

function cap(s) { return s ? s.charAt(0).toUpperCase() + s.slice(1) : ''; }

export function formatUptime(ms) {
  const secs = Math.floor((ms || 0) / 1000);
  if (secs < 60) return secs + 's';
  const mins = Math.floor(secs / 60);
  if (mins < 60) return mins + 'm ' + (secs % 60) + 's';
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return hrs + 'h ' + (mins % 60) + 'm';
  const days = Math.floor(hrs / 24);
  return days + 'd ' + (hrs % 24) + 'h';
}

export function sanitizeLabel(name) {
  return (name || '').trim().toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '');
}


export function webUrl(value) {
  if (typeof value !== 'string' || !/^https?:\/\//i.test(value) || /[\s\\]/.test(value)) return null;
  try {
    const url = new URL(value);
    return url.hostname && !url.username && !url.password ? url.href : null;
  } catch { return null; }
}

export function webLink(value) {
  const href = webUrl(value);
  return href ? `href="${esc(href)}"` : 'aria-disabled="true"';
}

const previews = new Map();
export function releaseImage(container) {
  const url = previews.get(container);
  if (url) URL.revokeObjectURL(url);
  previews.delete(container);
}
export function releaseImages() {
  for (const target of previews.keys()) releaseImage(target);
}
export function svgImage(container, svg, alt) {
  releaseImage(container);
  const url = URL.createObjectURL(new Blob([svg], { type: 'image/svg+xml' }));
  previews.set(container, url);
  const img = document.createElement('img');
  img.alt = alt;
  img.src = url;
  return img;
}

// showModal makes the rest of the document inert, including keyboard navigation.
export function askOperator(title, message, initial, { otp = false, svg } = {}) {
  const modal = document.getElementById('operator-question');
  const input = modal.querySelector('input');
  const previous = document.activeElement;
  const editing = initial !== undefined;
  modal.querySelector('h2').textContent = title;
  modal.querySelector('p').textContent = message;
  const image = modal.querySelector('.approval-image');
  if (svg) image.replaceChildren(svgImage(image, svg, 'Authenticator enrollment QR code'));
  input.type = otp ? 'password' : 'text';
  input.inputMode = otp ? 'numeric' : 'text';
  input.autocomplete = otp ? 'one-time-code' : 'off';
  input.setAttribute('aria-label', otp ? 'Six-digit authenticator code' : 'New name');
  input.hidden = !editing;
  input.value = initial ?? '';
  modal.returnValue = '';
  return new Promise(resolve => {
    modal.addEventListener('close', () => {
      const accepted = modal.returnValue === 'accept';
      const answer = editing ? input.value : true;
      input.value = '';
      modal.querySelector('p').textContent = '';
      if (svg) {
        releaseImage(image);
        image.replaceChildren();
      }
      previous?.focus();
      resolve(accepted ? answer : null);
    }, { once: true });
    modal.showModal();
    (editing ? input : modal.querySelector('button')).focus();
  });
}
